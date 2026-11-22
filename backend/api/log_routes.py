"""
Routes API pour la consultation et le streaming des journaux d'événements (Logs).
"""

from flask import Blueprint, jsonify, request
from pathlib import Path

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

    # Lecture des événements depuis l'EventQueue
    events = supervisor.events.history(limit=limit)
    
    # Formattage pour l'interface de logs
    formatted_logs = []
    for ev in events:
        sev = ev.get("severity", "INFO")
        msg = f"[{ev.get('type')}] {ev.get('data')}"
        formatted_logs.append({
            "timestamp": ev.get("timestamp"),
            "level": sev,
            "message": msg
        })

    # Lecture complémentaire du fichier de log s'il existe
    log_file = Path(__file__).resolve().parent.parent / "logs" / "processguard.log"
    if log_file.exists():
        try:
            with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[-limit:]
                for line in lines:
                    formatted_logs.append({
                        "timestamp": line[:19] if len(line) >= 19 else "",
                        "level": "INFO" if "INFO" in line else "WARN" if "WARN" in line else "CRIT" if "ERROR" in line else "INFO",
                        "message": line.strip()
                    })
        except Exception as e:
            logger.debug(f"Impossible de lire le fichier de log : {e}")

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
