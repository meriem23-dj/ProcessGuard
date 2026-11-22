"""
Routes API pour le centre de sécurité et détection d'anomalies (Section 6.2, SEC01, SEC03).
Fournit les alertes actives, la matrice D01-D07 et les actions de confinement.
"""

from flask import Blueprint, jsonify, request

from backend.services.supervisor_service import get_supervisor
from backend.utils.logger import get_logger
from backend.utils.process_naming import resolve_process_name

logger = get_logger("SecurityRoutes")
security_bp = Blueprint("security_bp", __name__)


@security_bp.route("/security/alerts", methods=["GET"])
def get_security_alerts():
    """Retourne la liste des alertes et anomalies de sécurité détectées."""
    supervisor = get_supervisor()
    anomalies = supervisor.anomaly_detector._anomalies
    return jsonify({
        "success": True,
        "count": len(anomalies),
        "alerts": anomalies
    })


@security_bp.route("/security/isolate", methods=["POST"])
def isolate_process():
    """Isole un processus suspect (SIGSTOP / gel temporaire forensics)."""
    data = request.get_json(silent=True) or {}
    pid = data.get("pid")
    if not pid:
        return jsonify({"success": False, "error": "Paramètre 'pid' requis"}), 400

    supervisor = get_supervisor()
    proc_name = resolve_process_name(pid)
    logger.warning(f"Action de confinement de sécurité déclenchée pour le PID {pid} ({proc_name})")
    
    # 1. Gel immédiat de l'exécution (SIGSTOP)
    supervisor.incident_manager.suspend_process(pid)
    supervisor.suspend_process(pid)

    # 2. Déclenchement de la procédure officielle de réponse à incident (IncidentManager)
    report = supervisor.incident_manager.handle({
        "type": "NOT_WHITELISTED",
        "severity": "elevee",
        "pid": pid,
        "id": proc_name,
        "action": "freeze_sigstop"
    })

    supervisor.events.publish(
        "PROCESS_ISOLATED",
        {
            "pid": pid,
            "name": proc_name,
            "reason": f"Confinement de sécurité appliqué au PID {pid} (Signal SIGSTOP)",
            "severity": "CRITICAL"
        }
    )

    return jsonify({
        "success": True,
        "message": f"Processus PID {pid} ({proc_name}) placé sous confinement et gelé avec succès (SIGSTOP).",
        "report": report
    })


@security_bp.route("/security/matrix", methods=["GET"])
def get_detection_matrix():
    """Retourne le statut de conformité des 6 modules de détection D01 à D07."""
    matrix = [
        {"id": "D01", "name": "Processus inconnus (hors whitelist)", "module": "process_whitelist.py", "status": "active", "level": "N2"},
        {"id": "D02", "name": "Processus cachés (/proc vs ps)", "module": "linux_process.py, anomaly_detector.py", "status": "active", "level": "N3"},
        {"id": "D03/D04", "name": "Zombies et orphelins", "module": "process_tree.py", "status": "active", "level": "N2"},
        {"id": "D05", "name": "Création excessive de processus enfants", "module": "resource_monitor.py, behavior_rules.py", "status": "active", "level": "N2"},
        {"id": "D06", "name": "Redémarrages anormaux", "module": "restart_policy.py, anomaly_detector.py", "status": "active", "level": "N2"},
        {"id": "D07", "name": "Exécutable modifié après autorisation (SHA-256)", "module": "hash_verifier.py", "status": "active", "level": "N2"}
    ]
    return jsonify({"success": True, "matrix": matrix})
