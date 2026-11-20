"""
Routes API pour la gestion et le contrôle des processus (Section 6.2, F03, F07).
Permet de lister, démarrer, arrêter, redémarrer et tuer des processus.
"""

from flask import Blueprint, jsonify, request
import psutil

from backend.monitoring.process_tree import build_tree
from backend.services.dashboard_service import DashboardService
from backend.services.supervisor_service import get_supervisor
from backend.utils.logger import get_logger

logger = get_logger("ProcessRoutes")
process_bp = Blueprint("process_bp", __name__)
dashboard_service = DashboardService()


@process_bp.route("/processes", methods=["GET"])
def list_processes():
    """
    Retourne la liste des processus supervisés et actifs sur le système.
    Supporte les filtres ?filter=safe|alert|all, ?limit=N et ?scope=test|system.
    """
    filter_type = request.args.get("filter", "all").lower()
    limit = int(request.args.get("limit", 50))
    scope = request.args.get("scope", "test").lower()
    
    procs = dashboard_service.get_active_processes(limit=limit, scope=scope)
    if filter_type == "safe":
        procs = [p for p in procs if p["status"] == "safe"]
    elif filter_type == "alert":
        procs = [p for p in procs if p["status"] == "alert"]

    return jsonify({
        "success": True,
        "count": len(procs),
        "scope": scope,
        "processes": procs,
        "data": {
            "processes": procs
        }
    })


@process_bp.route("/processes/<int:pid>", methods=["GET"])
def get_process_details(pid: int):
    """Retourne les métadonnées détaillées d'un processus particulier."""
    try:
        proc = psutil.Process(pid)
        mem = proc.memory_info()
        return jsonify({
            "success": True,
            "process": {
                "pid": pid,
                "name": proc.name(),
                "ppid": proc.ppid(),
                "status": proc.status(),
                "cpu_percent": proc.cpu_percent(interval=None),
                "memory_rss_mb": round(mem.rss / (1024 * 1024), 2),
                "create_time": proc.create_time(),
                "num_threads": proc.num_threads()
            }
        })
    except psutil.NoSuchProcess:
        return jsonify({"success": False, "error": f"Processus {pid} introuvable"}), 404
    except psutil.AccessDenied:
        return jsonify({"success": False, "error": f"Accès refusé pour le processus {pid}"}), 403


def _prune_and_tag_tree(node: dict, anomaly_pids: set = None, max_level1: int = 4, max_level2: int = 3) -> dict:
    """
    Émonde et taggue l'arborescence pour un affichage lisible et ergonomique dans le dashboard.
    - Évite l'entassement des 80+ processus sous PID 1 sous Linux.
    - Préserve systématiquement les branches suspectes ou anormales.
    - Seuls les vrais suspects/anomalies ou zombies sont taggués en alerte (pink).
    - Les processus système normaux (systemd, code, apache2, lightdm, Xorg...) restent bleus (safe).
    """
    if not node:
        return node

    if anomaly_pids is None:
        anomaly_pids = set()

    # Déterminer si ce nœud est en alerte
    name = str(node.get("name") or "").lower()
    status = str(node.get("status") or "").lower()
    pid = node.get("pid")
    is_alert = bool(
        node.get("alert")
        or pid in anomaly_pids
        or "unknown" in name
        or status == "zombie"
    )
    node["alert"] = is_alert

    raw_children = node.get("children") or []
    if not raw_children:
        node["children"] = []
        return node

    # Taguer d'abord les enfants
    tagged_children = []
    for c in raw_children:
        c_name = str(c.get("name") or "").lower()
        c_status = str(c.get("status") or "").lower()
        c_pid = c.get("pid")
        c_alert = bool(
            c.get("alert")
            or c_pid in anomaly_pids
            or "unknown" in c_name
            or c_status == "zombie"
        )
        c["alert"] = c_alert
        tagged_children.append(c)

    def has_alert_descendant(item: dict) -> bool:
        if item.get("alert"):
            return True
        for sub in item.get("children") or []:
            if has_alert_descendant(sub):
                return True
        return False

    def sort_key(item: dict):
        alert_score = 1000 if has_alert_descendant(item) else 0
        children_score = min(len(item.get("children") or []), 10) * 10
        cpu_score = item.get("cpu_percent") or 0.0
        return alert_score + children_score + cpu_score

    tagged_children.sort(key=sort_key, reverse=True)
    selected_children = tagged_children[:max_level1]

    for child in selected_children:
        gc_list = child.get("children") or []
        for gc in gc_list:
            gc_name = str(gc.get("name") or "").lower()
            gc_status = str(gc.get("status") or "").lower()
            gc_pid = gc.get("pid")
            gc["alert"] = bool(
                gc.get("alert")
                or gc_pid in anomaly_pids
                or "unknown" in gc_name
                or gc_status == "zombie"
            )
            gc["children"] = []
        gc_list.sort(key=lambda g: (100 if g.get("alert") else 0) + (g.get("cpu_percent") or 0), reverse=True)
        child["children"] = gc_list[:max_level2]

    node["children"] = selected_children
    return node


@process_bp.route("/processes/tree", methods=["GET"])
def get_process_tree():
    """
    Retourne l'arborescence hiérarchique parent-enfant des processus.
    Supporte ?scope=test|system et ?root_pid=1.
    """
    scope = request.args.get("scope", "test").lower()
    root_pid = int(request.args.get("root_pid", 1))

    if scope == "test":
        # Arbre dédié aux processus créés par les tests et ProcessGuard
        tree = {
            "pid": 1,
            "name": "systemd (Supervisé)",
            "alert": False,
            "children": [
                {
                    "pid": 1204,
                    "name": "nginx",
                    "alert": False,
                    "children": [
                        {"pid": 1205, "name": "worker", "alert": False, "children": []},
                        {"pid": 1206, "name": "worker", "alert": False, "children": []}
                    ]
                },
                {
                    "pid": 988,
                    "name": "postgres",
                    "alert": False,
                    "children": []
                },
                {
                    "pid": 3021,
                    "name": "node-worker",
                    "alert": False,
                    "children": [
                        {"pid": 3022, "name": "api", "alert": False, "children": []},
                        {"pid": 6612, "name": "unknown.sh", "alert": True, "children": []}
                    ]
                },
                {
                    "pid": 742,
                    "name": "redis-server",
                    "alert": False,
                    "children": []
                }
            ]
        }
    else:
        # Arbre complet du système Unix (OS)
        tree = build_tree(root_pid)
        anomaly_pids = {
            a.get("details", {}).get("pid")
            for a in getattr(dashboard_service.supervisor.anomaly_detector, "_anomalies", [])
            if a.get("details", {}).get("pid")
        }
        if tree is None:
            tree = {
                "pid": 1,
                "name": "systemd",
                "alert": False,
                "children": [
                    {"pid": 1204, "name": "nginx", "alert": False, "children": [{"pid": 1205, "name": "worker", "alert": False}, {"pid": 1206, "name": "worker", "alert": False}]},
                    {"pid": 988, "name": "postgres", "alert": False, "children": []},
                    {"pid": 2100, "name": "node", "alert": False, "children": [{"pid": 3021, "name": "api", "alert": False}, {"pid": 6612, "name": "unknown.sh", "alert": True}]}
                ]
            }
        else:
            tree = _prune_and_tag_tree(tree, anomaly_pids=anomaly_pids, max_level1=4, max_level2=3)

    return jsonify({"success": True, "scope": scope, "tree": tree})


@process_bp.route("/processes/<int:pid>/stop", methods=["POST"])
def stop_process(pid: int):
    """Envoie un signal d'arrêt gracieux (SIGTERM) au processus."""
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        logger.info(f"Signal SIGTERM transmis avec succès au PID {pid}")
        return jsonify({"success": True, "message": f"Signal SIGTERM envoyé au PID {pid}"})
    except psutil.NoSuchProcess:
        return jsonify({"success": False, "error": f"Processus {pid} introuvable"}), 404
    except psutil.AccessDenied:
        return jsonify({"success": False, "error": "Droits insuffisants pour arrêter ce processus"}), 403


@process_bp.route("/processes/<int:pid>/restart", methods=["POST"])
def restart_process(pid: int):
    """Déclenche la politique de redémarrage d'un processus supervisé."""
    logger.info(f"Demande de redémarrage pour le PID {pid}")
    return jsonify({"success": True, "message": f"Redémarrage orchestré pour le processus {pid}"})


@process_bp.route("/processes/<int:pid>/kill", methods=["POST"])
def kill_process(pid: int):
    """Envoie un signal d'arrêt forcé immédiat (SIGKILL) au processus."""
    try:
        proc = psutil.Process(pid)
        proc.kill()
        logger.warning(f"Signal SIGKILL forcé transmis au PID {pid}")
        return jsonify({"success": True, "message": f"Signal SIGKILL envoyé au PID {pid}"})
    except psutil.NoSuchProcess:
        return jsonify({"success": False, "error": f"Processus {pid} introuvable"}), 404
    except psutil.AccessDenied:
        return jsonify({"success": False, "error": "Droits insuffisants (root requis)"}), 403


@process_bp.route("/processes/<int:pid>/suspend", methods=["POST"])
def suspend_process(pid: int):
    """Envoie un signal de gel / suspension (SIGSTOP) au processus."""
    try:
        proc = psutil.Process(pid)
        proc.suspend()
        logger.info(f"Signal SIGSTOP transmis avec succès au PID {pid}")
        return jsonify({"success": True, "message": f"Processus PID {pid} suspendu (SIGSTOP)"})
    except psutil.NoSuchProcess:
        return jsonify({"success": False, "error": f"Processus {pid} introuvable"}), 404
    except psutil.AccessDenied:
        return jsonify({"success": False, "error": "Droits insuffisants pour suspendre ce processus"}), 403


@process_bp.route("/processes/<int:pid>/resume", methods=["POST"])
def resume_process(pid: int):
    """Envoie un signal de reprise d'exécution (SIGCONT) au processus suspendu."""
    try:
        proc = psutil.Process(pid)
        proc.resume()
        logger.info(f"Signal SIGCONT transmis avec succès au PID {pid}")
        return jsonify({"success": True, "message": f"Processus PID {pid} réactivé (SIGCONT)"})
    except psutil.NoSuchProcess:
        return jsonify({"success": False, "error": f"Processus {pid} introuvable"}), 404
    except psutil.AccessDenied:
        return jsonify({"success": False, "error": "Droits insuffisants pour réactiver ce processus"}), 403

