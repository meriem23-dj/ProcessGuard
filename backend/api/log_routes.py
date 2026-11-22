"""
Routes API pour la consultation et le streaming des journaux d'événements (Logs).
"""

from datetime import datetime
from pathlib import Path
import time
from flask import Blueprint, jsonify, request

from backend.services.supervisor_service import get_supervisor
from backend.utils.logger import get_logger

logger = get_logger("LogRoutes")
log_bp = Blueprint("log_bp", __name__)


def _format_event_time(ts) -> str:
    """Convertit un timestamp float ou str en format HH:MM:SS lisible."""
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts).strftime("%H:%M:%S")
    if isinstance(ts, str):
        if "T" in ts:
            return ts.split("T")[1][:8]
        return ts[:8]
    return datetime.now().strftime("%H:%M:%S")


@log_bp.route("/logs", methods=["GET"])
def get_logs():
    """
    Retourne les dernières lignes du journal d'événements et d'audit.
    Supporte le filtre ?level=INFO|WARN|CRIT et ?limit=N.
    """
    level_filter = request.args.get("level", "all").upper()
    limit = int(request.args.get("limit", 100))
    supervisor = get_supervisor()

    formatted_logs = []
    seen_msgs = set()

    # 1. Lecture préalable du fichier de log historique (anciens logs)
    log_file = Path(__file__).resolve().parent.parent / "logs" / "processguard.log"
    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[-limit:]
                for line in lines:
                    line_clean = line.strip()
                    if line_clean and line_clean not in seen_msgs:
                        lvl = "INFO"
                        if "CRITICAL" in line_clean or "ERROR" in line_clean or "ELEV" in line_clean:
                            lvl = "CRIT"
                        elif "WARN" in line_clean:
                            lvl = "WARN"
                        formatted_logs.append({
                            "timestamp": line_clean[:19] if len(line_clean) >= 19 else datetime.now().strftime("%H:%M:%S"),
                            "level": lvl,
                            "message": line_clean
                        })
                        seen_msgs.add(line_clean)
        except Exception as e:
            logger.debug(f"Impossible de lire le fichier de log : {e}")

    # 2. Anomalies actives du détecteur (garantir la traçabilité des alertes)
    for anom in getattr(supervisor.anomaly_detector, "_anomalies", []):
        atype = anom.get("type", "ANOMALIE")
        det = anom.get("details", {})
        pid = det.get("pid")
        name = det.get("name") or "processus"
        reason = det.get("reason") or "Comportement anormal détecté"
        raw_sev = str(anom.get("severity", "INFO")).upper()
        level = "CRIT" if ("ELEV" in raw_sev or "CRIT" in raw_sev) else ("WARN" if ("MOY" in raw_sev or "WARN" in raw_sev) else "INFO")
        msg = f"[{atype}] {name} (PID {pid}) : {reason}"
        if msg not in seen_msgs:
            formatted_logs.append({
                "timestamp": _format_event_time(anom.get("timestamp", time.time())),
                "level": level,
                "message": msg
            })
            seen_msgs.add(msg)

    # 3. Événements récents en direct depuis l'EventQueue (actions en direct prioritaires)
    events = supervisor.events.history(limit=limit)
    for ev in events:
        ev_data = ev.get("data") or {}
        raw_sev = ev.get("severity") or ev_data.get("severity") or "INFO"
        sev_str = str(raw_sev).upper()
        if "ELEV" in sev_str or "CRIT" in sev_str:
            level = "CRIT"
        elif "MOY" in sev_str or "WARN" in sev_str:
            level = "WARN"
        else:
            level = "INFO"

        ev_type = ev.get("type", "EVENT")
        pid = ev_data.get("pid")
        name = ev_data.get("name") or ev_data.get("app_id") or ""
        reason = ev_data.get("reason") or ev_data.get("message") or ""

        if pid and reason:
            msg = f"[{ev_type}] {name} (PID {pid}) : {reason}"
        elif pid:
            msg = f"[{ev_type}] Processus {name} (PID {pid}) signalé"
        elif reason:
            msg = f"[{ev_type}] {reason}"
        elif ev_data:
            msg = f"[{ev_type}] {ev_data}"
        else:
            msg = f"[{ev_type}] Événement système"

        formatted_logs.append({
            "timestamp": _format_event_time(ev.get("timestamp")),
            "level": level,
            "message": msg
        })

    # Application du filtre de niveau
    if level_filter != "ALL":
        formatted_logs = [l for l in formatted_logs if level_filter in l["level"].upper()]

    return jsonify({
        "success": True,
        "count": len(formatted_logs),
        "logs": formatted_logs[-limit:],
        "data": {
            "logs": formatted_logs[-limit:]
        }
    })
