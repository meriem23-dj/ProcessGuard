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
                    if not line_clean or line_clean in seen_msgs:
                        continue
                    if "werkzeug" in line_clean or "HTTP/1.1" in line_clean:
                        continue
                    lvl = "INFO"
                    parts = [p.strip() for p in line_clean.split("|")]
                    if len(parts) >= 5:
                        ts = parts[0]
                        lvl = parts[1].upper()
                    elif "CRITICAL" in line_clean or "ERROR" in line_clean or "ELEV" in line_clean:
                        lvl = "CRITICAL"
                        ts = line_clean[:19] if len(line_clean) >= 19 else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    elif "WARN" in line_clean:
                        lvl = "WARNING"
                        ts = line_clean[:19] if len(line_clean) >= 19 else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    else:
                        lvl = "INFO"
                        ts = line_clean[:19] if len(line_clean) >= 19 else datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    formatted_logs.append({
                        "timestamp": ts,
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
        pid_str = f"PID={pid}" if pid else "PID=-"
        raw_sev = str(anom.get("severity", "INFO")).upper()
        if "ELEV" in raw_sev or "CRIT" in raw_sev:
            level = "CRITICAL"
        elif "MOY" in raw_sev or "WARN" in raw_sev or "CPU" in atype or "MEM" in atype or "CHILD" in atype:
            level = "WARNING"
        else:
            level = "INFO"

        ts_full = datetime.fromtimestamp(anom.get("timestamp", time.time())).strftime("%Y-%m-%d %H:%M:%S")
        msg = f"{ts_full} | {level} | Thread-2 | BehaviorRules | {pid_str} | {atype}"
        if msg not in seen_msgs:
            formatted_logs.append({
                "timestamp": ts_full,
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
            level = "CRITICAL"
        elif "MOY" in sev_str or "WARN" in sev_str:
            level = "WARNING"
        else:
            level = "INFO"

        ev_type = str(ev.get("type", "EVENT"))
        pid = ev_data.get("pid")
        pid_str = f"PID={pid}" if pid else "PID=-"
        ret = ev_data.get("return_code", ev_data.get("returncode"))

        # Identifier la tâche et le libellé normalisé
        if "TIMEOUT" in ev_type:
            task = "IncidentManager"
            action_desc = ev_data.get("reason") or "Délai d'exécution dépassé (Timeout)"
            level = "ERROR"
        elif "STOP" in ev_type or "KILL" in ev_type or "TERMINAT" in ev_type:
            task = "ProcessManager"
            name = ev_data.get("name") or ev_data.get("id") or ""
            action_desc = ev_data.get("reason") or (f"Arrêt processus : {name}" if name else "Processus arrêté")
        elif ev_type == "PROCESS_STARTED":
            task = "ProcessManager"
            name = ev_data.get("name") or ev_data.get("id") or ""
            action_desc = f"Démarrage : {name}" if name else "Processus démarré"
            level = "INFO"
        elif "START" in ev_type:
            task = "ResourceMonitor"
            action_desc = ev_data.get("reason") or "Initialisation de la surveillance"
        elif "RESTART" in ev_type:
            task = "RestartPolicy"
            if "LIMIT" in ev_type:
                level = "CRITICAL"
                attempts = ev_data.get("attempts", ev_data.get("restart_count", 3))
                max_r = ev_data.get("max_restarts", 3)
                action_desc = f"Max restarts reached | attempts={attempts}/{max_r}"
            else:
                level = "INFO"
                att = ev_data.get("attempt", ev_data.get("restart_count", 1))
                max_r = ev_data.get("max_restarts", 3)
                action_desc = f"Restart scheduled | attempt={att}/{max_r}"
        elif ev_type in {"HIGH_CPU", "HIGH_MEMORY", "EXCESSIVE_CHILDREN"}:
            task = "BehaviorRules"
            action_desc = ev_type
            level = "WARNING"
        elif "INCIDENT" in ev_type or "ISOLAT" in ev_type:
            task = "IncidentManager"
            action_desc = ev_data.get("reason") or ev_type
        else:
            task = "ProcessManager"
            action_desc = ev_data.get("reason") or ev_type

        ret_suffix = f" | returncode={ret}" if ret is not None else ""
        ts_full = datetime.fromtimestamp(ev.get("timestamp", time.time())).strftime("%Y-%m-%d %H:%M:%S")

        if "RESTART" in ev_type:
            thread_str = "Thread-4"
        elif "TIMEOUT" in ev_type or "STOP" in ev_type or "KILL" in ev_type or "TERMINAT" in ev_type or "INCIDENT" in ev_type:
            thread_str = "Thread-3"
        elif "START" in ev_type or "CPU" in ev_type or "MEM" in ev_type or "CHILD" in ev_type:
            thread_str = "Thread-2"
        else:
            thread_str = "Thread-2"

        msg = f"{ts_full} | {level} | {thread_str} | {task} | {pid_str} | {action_desc}{ret_suffix}"

        if msg not in seen_msgs:
            formatted_logs.append({
                "timestamp": ts_full,
                "level": level,
                "message": msg
            })
            seen_msgs.add(msg)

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
