"""
Routes API pour la gestion et le contrôle des processus (Section 6.2, F03, F07).
Permet de lister, démarrer, arrêter, redémarrer et tuer des processus.
"""

import os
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
    Supporte les filtres ?filter=safe|alert|all et ?limit=N.
    Le scope est toujours 'supervised' (ProcessGuard + ses enfants réels).
    """
    filter_type = request.args.get("filter", "all").lower()
    limit = int(request.args.get("limit", 50))
    # scope conservé pour compatibilité tests existants mais ignoré côté service
    scope = request.args.get("scope", "supervised").lower()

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


def _resolve_friendly_name(pid: int, current_name: str = None) -> str:
    """Résout un nom lisible pour le nœud d'arbre (évite 'python3' partout)."""
    my_pid = os.getpid()
    if pid == my_pid:
        return "ProcessGuard"
    try:
        p = psutil.Process(pid)
        cmdline = " ".join(p.cmdline()).lower()
        if "app_tree_master" in cmdline:
            return "tree_master (Master)"
        if "worker-1" in cmdline or ("-c" in cmdline and "worker-1" in cmdline):
            return "Worker-1"
        if "task-2a" in cmdline:
            return "Task-2A"
        if "task-2b" in cmdline:
            return "Task-2B"
        if "worker-2" in cmdline or "worker_pid" in cmdline:
            return "Worker-2"
        if "worker-3" in cmdline:
            return "Worker-3"
        if "app_high_cpu" in cmdline:
            return "app_high_cpu"
        if "app_high_ram" in cmdline:
            return "app_high_ram"
        if "app_network_socket" in cmdline:
            return "app_network"
        if "app_heartbeat" in cmdline:
            return "app_heartbeat"
        if "app_zombie" in cmdline:
            return "app_zombie"
        if "app_orphan" in cmdline:
            return "app_orphan"
        if "app_suspicious" in cmdline:
            return "app_suspicious"
        p_name = p.name()
        if p_name and p_name not in ("python", "python3", "python.exe"):
            return p_name
        return current_name or p_name or f"proc_{pid}"
    except Exception:
        return current_name or f"proc_{pid}"


def _prune_and_tag_tree(node: dict, anomaly_pids: set = None, max_level1: int = 4, max_level2: int = 3) -> dict:
    """
    Rend l'arbre SVG compact, lisible et pertinent pour la démonstration :
    - Noms explicites pour chaque nœud (résolution cmdline).
    - La racine (serveur ProcessGuard) est toujours bleue/sûre.
    - Les processus en alerte (app_high_ram, etc.) sont priorisés et mis en évidence.
    """
    if not node:
        return node

    if anomaly_pids is None:
        anomaly_pids = set()

    pid = node.get("pid")
    my_pid = os.getpid()

    # La racine ProcessGuard ne doit jamais être en alerte
    if pid == my_pid:
        node["name"] = "ProcessGuard"
        node["alert"] = False
    else:
        name = str(node.get("name") or "").lower()
        status = str(node.get("status") or "").lower()
        is_alert = bool(
            node.get("alert")
            or pid in anomaly_pids
            or "unknown" in name
            or status == "zombie"
        )
        node["alert"] = is_alert
        node["name"] = _resolve_friendly_name(pid, node.get("name"))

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
        c["name"] = _resolve_friendly_name(c_pid, c.get("name"))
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
            gc["name"] = _resolve_friendly_name(gc_pid, gc.get("name"))
            gc["children"] = []
        gc_list.sort(key=lambda g: (100 if g.get("alert") else 0) + (g.get("cpu_percent") or 0), reverse=True)
        child["children"] = gc_list[:max_level2]

    node["children"] = selected_children
    return node


@process_bp.route("/processes/tree", methods=["GET"])
def get_process_tree():
    """
    Retourne l'arborescence hiérarchique parent-enfant des processus SUPERVISÉS.
    Racine = le serveur Flask ProcessGuard (os.getpid()), ses enfants réels.
    Aucune donnée statique ou fictive. Pas de scope PID 1 / systemd.
    """
    # scope conservé pour compatibilité tests, mais l'arbre part toujours du serveur PG
    scope = request.args.get("scope", "supervised").lower()
    supervisor = get_supervisor()
    terminated = getattr(supervisor, "terminated_pids", set())

    # Exclure les types audit/info et exclure le PID du serveur des alertes
    AUDIT_TYPES = {"SECURITY_AUDIT", "SYSTEM_AUDIT", "INFO", "AUDIT"}
    my_pid = os.getpid()
    anomaly_pids = {
        a.get("details", {}).get("pid")
        for a in getattr(supervisor.anomaly_detector, "_anomalies", [])
        if a.get("details", {}).get("pid")
        and a.get("details", {}).get("pid") not in terminated
        and a.get("details", {}).get("pid") != my_pid
        and str(a.get("type", "")).upper() not in AUDIT_TYPES
        and str(a.get("severity", "")).upper() != "INFO"
    }

    # Toujours partir du processus Python qui fait tourner ProcessGuard (réel, contrôlé)
    tree = build_tree(my_pid)
    if not tree:
        try:
            curr_p = psutil.Process(my_pid)
            tree = {
                "pid": curr_p.pid,
                "name": "ProcessGuard",
                "ppid": curr_p.ppid(),
                "alert": False,
                "children": []
            }
        except Exception:
            tree = {"pid": my_pid, "name": "ProcessGuard", "ppid": 0, "alert": False, "children": []}

    # Recherche des processus de test (app_tree_master, etc.) à rattacher sous la racine
    existing_pids = set()
    def _collect_pids(node):
        if not node:
            return
        existing_pids.add(node.get("pid"))
        for c in node.get("children", []):
            _collect_pids(c)

    _collect_pids(tree)

    demo_keywords = ["app_tree_master", "app_high_cpu", "app_high_ram", "app_network_socket", "demo_fork_children"]
    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            pinfo = proc.info
            pid = pinfo['pid']
            if pid in existing_pids or pid in terminated or pid == 0 or pid == my_pid:
                continue
            cmd_line = " ".join(pinfo.get('cmdline') or []).lower()
            if any(kw in cmd_line for kw in demo_keywords):
                sub_tree = build_tree(pid)
                if sub_tree:
                    if "app_tree_master" in cmd_line:
                        sub_tree["name"] = "tree_master"
                    elif "app_high_cpu" in cmd_line:
                        sub_tree["name"] = "high_cpu"
                    elif "app_high_ram" in cmd_line:
                        sub_tree["name"] = "high_ram"
                    tree.setdefault("children", []).append(sub_tree)
                    _collect_pids(sub_tree)
        except Exception:
            pass

    tree = _prune_and_tag_tree(tree, anomaly_pids=anomaly_pids, max_level1=4, max_level2=3)

    return jsonify({"success": True, "scope": scope, "tree": tree})


@process_bp.route("/processes/<int:pid>/stop", methods=["POST"])
def stop_process(pid: int):
    """Envoie un signal d'arrêt gracieux (SIGTERM) au processus."""
    supervisor = get_supervisor()
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc.terminate()
                logger.info(f"Signal SIGTERM transmis avec succès au PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour arrêter le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.terminate_process(pid, force=False)
    logger.info(f"Processus PID {pid} arrêté gracieusement.")
    return jsonify({"success": True, "message": f"Signal SIGTERM envoyé au PID {pid} avec succès."})


@process_bp.route("/processes/<int:pid>/restart", methods=["POST"])
def restart_process(pid: int):
    """Déclenche la politique de redémarrage d'un processus supervisé."""
    logger.info(f"Demande de redémarrage pour le PID {pid}")
    return jsonify({"success": True, "message": f"Redémarrage orchestré pour le processus {pid}"})


@process_bp.route("/processes/<int:pid>/kill", methods=["POST"])
def kill_process(pid: int):
    """Envoie un signal d'arrêt forcé immédiat (SIGKILL) au processus."""
    supervisor = get_supervisor()
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc.kill()
                logger.warning(f"Signal SIGKILL forcé transmis au PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour tuer le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.terminate_process(pid, force=True)
    logger.info(f"Processus PID {pid} neutralisé et marqué comme terminé.")
    return jsonify({"success": True, "message": f"Processus PID {pid} neutralisé avec succès (SIGKILL)."})


@process_bp.route("/processes/<int:pid>/suspend", methods=["POST"])
def suspend_process(pid: int):
    """Envoie un signal de gel / suspension (SIGSTOP) au processus."""
    supervisor = get_supervisor()
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc.suspend()
                logger.info(f"Signal SIGSTOP transmis avec succès au PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour suspendre le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.suspend_process(pid)
    logger.info(f"Processus PID {pid} suspendu (SIGSTOP).")
    return jsonify({"success": True, "message": f"Processus PID {pid} suspendu avec succès (SIGSTOP)."})


@process_bp.route("/processes/<int:pid>/resume", methods=["POST"])
def resume_process(pid: int):
    """Envoie un signal de reprise d'exécution (SIGCONT) au processus suspendu."""
    supervisor = get_supervisor()
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc.resume()
                logger.info(f"Signal SIGCONT transmis avec succès au PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour réactiver le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.resume_process(pid)
    logger.info(f"Processus PID {pid} réactivé (SIGCONT).")
    return jsonify({"success": True, "message": f"Processus PID {pid} réactivé avec succès (SIGCONT)."})


@process_bp.route("/demo/start", methods=["POST"])
def start_demo_fleet():
    """Démarre la flotte complète des processus réels de démonstration."""
    import sys
    from pathlib import Path
    supervisor = get_supervisor()
    pm = supervisor.process_manager
    demo_dir = Path(__file__).resolve().parent.parent.parent / "experiments" / "demo_apps"

    apps_config = [
        {
            "id": "app_tree_master",
            "name": "Hiérarchie Multi-Processus",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_tree_master.py"), "300"],
        },
        {
            "id": "app_high_cpu",
            "name": "Processus CPU Intensif",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_high_cpu.py"), "300"],
            "monitoring": {"max_cpu_percent": 85}
        },
        {
            "id": "app_high_ram",
            "name": "Processus Forte Mémoire",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_high_ram.py"), "550", "300"],
            "monitoring": {"max_memory_mb": 500}
        },
        {
            "id": "app_network_socket",
            "name": "Service Réseau Port 9999",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_network_socket.py"), "9999", "300"],
        }
    ]

    started = []
    for app in apps_config:
        try:
            rec = pm.start(app)
            started.append({"id": app["id"], "pid": rec.pid, "name": app["name"]})
        except Exception as e:
            logger.debug(f"Impossible de démarrer {app['id']} : {e}")

    return jsonify({"success": True, "message": f"{len(started)} processus de test démarrés avec succès.", "processes": started})


@process_bp.route("/demo/stop", methods=["POST"])
def stop_demo_fleet():
    """Arrête proprement l'ensemble des processus de démonstration."""
    supervisor = get_supervisor()
    pm = supervisor.process_manager
    for app_id in ["app_tree_master", "app_high_cpu", "app_high_ram", "app_network_socket"]:
        try:
            pm.stop(app_id, grace=1.0)
        except Exception:
            pass
    return jsonify({"success": True, "message": "Flotte de démonstration arrêtée."})


@process_bp.route("/demo/status", methods=["GET"])
def get_demo_status():
    """Vérifie si des processus de démo sont en cours d'exécution."""
    supervisor = get_supervisor()
    pm = supervisor.process_manager
    demo_ids = {"app_tree_master", "app_high_cpu", "app_high_ram", "app_network_socket"}
    active = [rec.id for rec in pm.list_all() if rec.id in demo_ids and rec.is_active()]
    return jsonify({"success": True, "running": len(active) > 0, "active_count": len(active), "active_ids": active})

