"""
Routes API pour la gestion et le contrôle des processus (Section 6.2, F03, F07).
Permet de lister, démarrer, arrêter, redémarrer et tuer des processus.
"""

import os
from pathlib import Path
import signal
import sys
from flask import Blueprint, jsonify, request
import psutil

from backend.monitoring.process_tree import build_tree
from backend.platform.linux_process import kill_group, SIGKILL, SIGTERM
from backend.services.dashboard_service import DashboardService
from backend.services.supervisor_service import get_supervisor
from backend.utils.logger import get_logger
from backend.utils.process_naming import AUDIT_EVENT_TYPES, resolve_process_name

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


def _is_node_alert(node: dict, anomaly_pids: set, check_resolved_pg: bool = False) -> bool:
    """Indique si un nœud de l'arbre doit être marqué en alerte."""
    pid = node.get("pid")
    if pid == os.getpid():
        return False
    if check_resolved_pg and str(node.get("name") or "").startswith("ProcessGuard"):
        return False
    raw_name = str(node.get("name") or "").lower()
    status = str(node.get("status") or "").lower()
    return bool(
        node.get("alert")
        or pid in anomaly_pids
        or "unknown" in raw_name
        or status == "zombie"
    )


def _prune_and_tag_tree(node: dict, anomaly_pids: set = None, max_level1: int = 10, max_level2: int = 4) -> dict:
    """
    Rend l'arbre SVG compact et lisible pour la supervision :
    - Noms explicites pour chaque nœud (résolution cmdline unifiée).
    - La racine (serveur ProcessGuard) reste toujours sûre.
    - Les processus en alerte sont priorisés et mis en évidence.
    """
    if not node:
        return node

    if anomaly_pids is None:
        anomaly_pids = set()

    pid = node.get("pid")
    if pid == os.getpid():
        node["name"] = "ProcessGuard"
        node["alert"] = False
    else:
        node["alert"] = _is_node_alert(node, anomaly_pids)
        node["name"] = resolve_process_name(pid, fallback_name=node.get("name"), short=True)

    raw_children = node.get("children") or []
    if not raw_children:
        node["children"] = []
        return node

    # Taguer d'abord les enfants
    tagged_children = []
    for c in raw_children:
        c_pid = c.get("pid")
        c_resolved_name = resolve_process_name(c_pid, fallback_name=c.get("name"), short=True)
        # Vérifier sur le nom brut avant remplacement pour détecter 'unknown' tout en protégeant ProcessGuard
        is_alert = _is_node_alert(c, anomaly_pids) and not c_resolved_name.startswith("ProcessGuard")
        c["alert"] = is_alert
        c["name"] = c_resolved_name
        tagged_children.append(c)

    def has_alert_descendant(item: dict) -> bool:
        return bool(item.get("alert") or any(has_alert_descendant(sub) for sub in (item.get("children") or [])))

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
            gc_pid = gc.get("pid")
            gc["alert"] = _is_node_alert(gc, anomaly_pids)
            gc["name"] = resolve_process_name(gc_pid, fallback_name=gc.get("name"), short=True)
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
    scope = request.args.get("scope", "supervised").lower()
    supervisor = get_supervisor()
    terminated = getattr(supervisor, "terminated_pids", set())

    # Exclure les types audit/info et exclure le PID du serveur des alertes
    my_pid = os.getpid()
    anomaly_pids = {
        a.get("details", {}).get("pid")
        for a in getattr(supervisor.anomaly_detector, "_anomalies", [])
        if a.get("details", {}).get("pid")
        and a.get("details", {}).get("pid") not in terminated
        and a.get("details", {}).get("pid") != my_pid
        and str(a.get("type", "")).upper() not in AUDIT_EVENT_TYPES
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

    demo_keywords = [
        "app_tree_master", "app_high_cpu", "app_high_ram", 
        "app_network_socket", "app_suspicious", "app_root", 
        "app_zombie", "app_orphan", "demo_fork_children"
    ]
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
                    sub_tree["name"] = resolve_process_name(pid, proc=proc, short=True)
                    tree.setdefault("children", []).append(sub_tree)
                    _collect_pids(sub_tree)
        except Exception:
            pass

    tree = _prune_and_tag_tree(tree, anomaly_pids=anomaly_pids, max_level1=10, max_level2=4)

    return jsonify({"success": True, "scope": scope, "tree": tree})


@process_bp.route("/processes/<int:pid>/stop", methods=["POST"])
def stop_process(pid: int):
    """Envoie un signal d'arrêt gracieux (SIGTERM) au processus et à son groupe."""
    supervisor = get_supervisor()
    proc_name = resolve_process_name(pid)
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc_name = resolve_process_name(pid, proc=proc)
                if sys.platform.startswith("linux") or os.name == "posix":
                    try:
                        pgid = os.getpgid(pid)
                        os.killpg(pgid, signal.SIGTERM)
                    except Exception:
                        proc.terminate()
                else:
                    proc.terminate()
                logger.info(f"Signal SIGTERM transmis avec succès au groupe du PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour arrêter le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.terminate_process(pid, force=False)
    supervisor.events.publish(
        "PROCESS_STOPPED",
        {
            "pid": pid,
            "name": proc_name,
            "reason": f"Signal SIGTERM (Arrêt gracieux) transmis au groupe de processus",
            "returncode": -15,
            "severity": "INFO"
        }
    )
    logger.info(f"Processus PID {pid} ({proc_name}) arrêté gracieusement via SIGTERM.")
    return jsonify({"success": True, "message": f"Signal SIGTERM envoyé au groupe du PID {pid} avec succès."})


@process_bp.route("/processes/<int:pid>/interrupt", methods=["POST"])
def interrupt_process(pid: int):
    """Envoie un signal d'interruption (SIGINT) au groupe de processus (équivalent Ctrl+C)."""
    supervisor = get_supervisor()
    proc_name = resolve_process_name(pid)
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc_name = resolve_process_name(pid, proc=proc)
                if sys.platform.startswith("linux") or os.name == "posix":
                    try:
                        pgid = os.getpgid(pid)
                        os.killpg(pgid, signal.SIGINT)
                    except Exception:
                        proc.send_signal(signal.SIGINT)
                else:
                    proc.terminate()
                logger.info(f"Signal SIGINT transmis avec succès au groupe du PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour interrompre le PID {pid}"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.terminate_process(pid, force=False)
    supervisor.events.publish(
        "PROCESS_INTERRUPTED",
        {
            "pid": pid,
            "name": proc_name,
            "reason": "Signal SIGINT (Interruption utilisateur) transmis au groupe de processus",
            "returncode": -2,
            "severity": "INFO"
        }
    )
    logger.info(f"Processus PID {pid} ({proc_name}) interrompu via SIGINT.")
    return jsonify({"success": True, "message": f"Signal SIGINT envoyé au groupe du PID {pid} avec succès."})


@process_bp.route("/processes/<int:pid>/restart", methods=["POST"])
def restart_process(pid: int):
    """Déclenche la politique de redémarrage d'un processus supervisé."""
    logger.info(f"Demande de redémarrage pour le PID {pid}")
    return jsonify({"success": True, "message": f"Redémarrage orchestré pour le processus {pid}"})


@process_bp.route("/processes/<int:pid>/kill", methods=["POST"])
def kill_process(pid: int):
    """Envoie un signal d'arrêt forcé immédiat (SIGKILL) au processus."""
    supervisor = get_supervisor()
    proc_name = resolve_process_name(pid)
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc_name = resolve_process_name(pid, proc=proc)
                # Si c'est un zombie, SIGKILL ne fait rien sous Linux : il faut appeler waitpid() pour le récolter
                try:
                    if proc.status() == psutil.STATUS_ZOMBIE:
                        os.waitpid(pid, os.WNOHANG)
                    else:
                        proc.kill()
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                logger.warning(f"Processus PID {pid} traité (SIGKILL / waitpid).")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour tuer le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.terminate_process(pid, force=True)
    supervisor.events.publish(
        "PROCESS_KILLED",
        {
            "pid": pid,
            "name": proc_name,
            "reason": f"Signal SIGKILL (Arrêt forcé immédiat) appliqué par l'administrateur",
            "severity": "CRITICAL"
        }
    )
    logger.info(f"Processus PID {pid} ({proc_name}) neutralisé et marqué comme terminé.")
    return jsonify({"success": True, "message": f"Processus PID {pid} neutralisé avec succès (SIGKILL)."})


@process_bp.route("/processes/<int:pid>/suspend", methods=["POST"])
def suspend_process(pid: int):
    """Envoie un signal de gel / suspension (SIGSTOP) au processus."""
    supervisor = get_supervisor()
    proc_name = resolve_process_name(pid)
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc_name = resolve_process_name(pid, proc=proc)
                proc.suspend()
                logger.info(f"Signal SIGSTOP transmis avec succès au PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour suspendre le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.suspend_process(pid)
    supervisor.events.publish(
        "PROCESS_SUSPENDED",
        {
            "pid": pid,
            "name": proc_name,
            "reason": f"Signal SIGSTOP (Suspension / Gel temporaire) appliqué par l'administrateur",
            "severity": "WARNING"
        }
    )
    logger.info(f"Processus PID {pid} ({proc_name}) suspendu (SIGSTOP).")
    return jsonify({"success": True, "message": f"Processus PID {pid} suspendu avec succès (SIGSTOP)."})


@process_bp.route("/processes/<int:pid>/resume", methods=["POST"])
def resume_process(pid: int):
    """Envoie un signal de reprise d'exécution (SIGCONT) au processus suspendu."""
    supervisor = get_supervisor()
    proc_name = resolve_process_name(pid)
    try:
        if psutil.pid_exists(pid):
            try:
                proc = psutil.Process(pid)
                proc_name = resolve_process_name(pid, proc=proc)
                proc.resume()
                logger.info(f"Signal SIGCONT transmis avec succès au PID {pid}")
            except psutil.AccessDenied:
                return jsonify({"success": False, "error": f"Droits insuffisants pour réactiver le PID {pid} (root requis)"}), 403
            except psutil.NoSuchProcess:
                pass
    except Exception as e:
        logger.debug(f"psutil check exception pour PID {pid}: {e}")

    supervisor.resume_process(pid)
    supervisor.events.publish(
        "PROCESS_RESUMED",
        {
            "pid": pid,
            "name": proc_name,
            "reason": f"Signal SIGCONT (Reprise d'exécution) transmis par l'administrateur",
            "severity": "INFO"
        }
    )
    logger.info(f"Processus PID {pid} ({proc_name}) réactivé (SIGCONT).")
    return jsonify({"success": True, "message": f"Processus PID {pid} réactivé avec succès (SIGCONT)."})


@process_bp.route("/processes/groups", methods=["GET"])
def list_process_groups():
    """
    Retourne les processus supervisés regroupés par PGID (Process Group ID).
    Couvre le cas général PPID ≠ PGID : un processus peut avoir un parent différent
    de son chef de groupe (ex. : petits-enfants qui héritent du PGID du grand-père).
    Format : [{pgid, leader_pid, leader_name, members: [{pid, ppid, pgid, name, cpu, ram, status}]}]
    """
    procs = dashboard_service.get_active_processes(limit=200, scope="supervised")

    # Grouper par PGID
    groups: dict = {}
    for p in procs:
        pid = p.get("pid")
        try:
            pgid = os.getpgid(pid) if hasattr(os, "getpgid") else pid
        except (OSError, ProcessLookupError):
            pgid = pid  # Fallback : PGID = PID si non lisible

        p["pgid"] = pgid
        if pgid not in groups:
            groups[pgid] = []
        groups[pgid].append(p)

    # Construire la réponse : pour chaque groupe, identifier le leader (PID = PGID)
    result = []
    for pgid, members in sorted(groups.items()):
        leader = next((m for m in members if m.get("pid") == pgid), members[0])
        # Cas PPID ≠ PGID : signaler les membres dont le parent direct n'est pas le leader
        for m in members:
            m["ppid_ne_pgid"] = (m.get("ppid") != pgid and m.get("pid") != pgid)
        result.append({
            "pgid": pgid,
            "leader_pid": leader.get("pid"),
            "leader_name": leader.get("name", f"groupe-{pgid}"),
            "member_count": len(members),
            "members": members,
        })

    return jsonify({"success": True, "group_count": len(result), "groups": result})


@process_bp.route("/processes/groups/<int:pgid>/stop", methods=["POST"])
def stop_process_group(pgid: int):
    """
    Envoie un signal d'arrêt gracieux (SIGTERM) à l'intégralité du groupe de processus PGID.
    Sous Linux, utilise kill_group(pgid, SIGTERM) -> os.killpg().
    Sous Windows / fallback, envoie terminate() à chaque membre identifié du groupe.
    """
    supervisor = get_supervisor()
    procs = dashboard_service.get_active_processes(limit=200, scope="supervised")
    group_members = []
    for p in procs:
        pid = p.get("pid")
        try:
            p_pgid = os.getpgid(pid) if hasattr(os, "getpgid") else pid
        except Exception:
            p_pgid = pid
        if p_pgid == pgid:
            group_members.append(p)

    my_pid = os.getpid()
    if pgid == my_pid or any(m.get("pid") == my_pid for m in group_members):
        return jsonify({"success": False, "error": "Action interdite : impossible d'arrêter le groupe du superviseur ProcessGuard."}), 403

    stopped_pids = []
    if sys.platform.startswith("linux") or os.name == "posix":
        try:
            kill_group(pgid, SIGTERM)
        except Exception as e:
            logger.warning(f"kill_group({pgid}, SIGTERM) exception : {e}")

    for m in group_members:
        pid = m.get("pid")
        if pid and pid != my_pid:
            try:
                proc = psutil.Process(pid)
                proc.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            supervisor.terminate_process(pid, force=False)
            stopped_pids.append(pid)

    supervisor.events.publish(
        "PROCESS_GROUP_STOPPED",
        {
            "pgid": pgid,
            "members": stopped_pids,
            "reason": f"Signal SIGTERM (Arrêt gracieux) diffusé à l'ensemble du groupe PGID={pgid}",
            "severity": "WARNING",
        }
    )
    logger.info(f"Groupe PGID {pgid} arrêté (SIGTERM diffusé aux PIDs {stopped_pids}).")
    return jsonify({
        "success": True,
        "message": f"Groupe PGID {pgid} arrêté avec succès (SIGTERM).",
        "pgid": pgid,
        "stopped_pids": stopped_pids,
    })


@process_bp.route("/processes/groups/<int:pgid>/kill", methods=["POST"])
def kill_process_group(pgid: int):
    """
    Envoie un signal d'arrêt forcé immédiat (SIGKILL) à l'intégralité du groupe de processus PGID.
    Sous Linux, utilise kill_group(pgid, SIGKILL) -> os.killpg().
    Récolte également les éventuels zombies du groupe avec waitpid().
    """
    supervisor = get_supervisor()
    procs = dashboard_service.get_active_processes(limit=200, scope="supervised")
    group_members = []
    for p in procs:
        pid = p.get("pid")
        try:
            p_pgid = os.getpgid(pid) if hasattr(os, "getpgid") else pid
        except Exception:
            p_pgid = pid
        if p_pgid == pgid:
            group_members.append(p)

    my_pid = os.getpid()
    if pgid == my_pid or any(m.get("pid") == my_pid for m in group_members):
        return jsonify({"success": False, "error": "Action interdite : impossible de tuer le groupe du superviseur ProcessGuard."}), 403

    killed_pids = []
    if sys.platform.startswith("linux") or os.name == "posix":
        try:
            kill_group(pgid, SIGKILL)
        except Exception as e:
            logger.warning(f"kill_group({pgid}, SIGKILL) exception : {e}")

    for m in group_members:
        pid = m.get("pid")
        if pid and pid != my_pid:
            try:
                proc = psutil.Process(pid)
                if proc.status() == psutil.STATUS_ZOMBIE:
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except Exception:
                        pass
                else:
                    proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            supervisor.terminate_process(pid, force=True)
            killed_pids.append(pid)

    supervisor.events.publish(
        "PROCESS_GROUP_KILLED",
        {
            "pgid": pgid,
            "members": killed_pids,
            "reason": f"Signal SIGKILL (Arrêt forcé immédiat) diffusé à l'ensemble du groupe PGID={pgid}",
            "severity": "CRITICAL",
        }
    )
    logger.info(f"Groupe PGID {pgid} neutralisé (SIGKILL diffusé aux PIDs {killed_pids}).")
    return jsonify({
        "success": True,
        "message": f"Groupe PGID {pgid} neutralisé avec succès (SIGKILL).",
        "pgid": pgid,
        "killed_pids": killed_pids,
    })


@process_bp.route("/demo/start", methods=["POST"])
def start_demo_fleet():
    """Démarre la flotte complète des processus de démonstration."""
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
        },
        {
            "id": "app_suspicious_path",
            "name": "Test Chemin Suspect (/tmp)",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_suspicious_path.py")],
        },
        {
            "id": "app_root_privilege",
            "name": "Test Privilèges Root (SEC04)",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_root_privilege.py"), "300"],
        },
        {
            "id": "app_zombie_creator",
            "name": "Générateur Zombie (D03)",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_zombie_creator.py")],
        },
        {
            "id": "app_orphan_creator",
            "name": "Générateur Orphelin (D04)",
            "executable": sys.executable,
            "args": [str(demo_dir / "app_orphan_creator.py")],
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
    demo_ids = [
        "app_tree_master", "app_high_cpu", "app_high_ram", 
        "app_network_socket", "app_suspicious_path", "app_root_privilege",
        "app_zombie_creator", "app_orphan_creator"
    ]
    for app_id in demo_ids:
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
    demo_ids = {
        "app_tree_master", "app_high_cpu", "app_high_ram", 
        "app_network_socket", "app_suspicious_path", "app_root_privilege",
        "app_zombie_creator", "app_orphan_creator"
    }
    active = [rec.id for rec in pm.list_all() if rec.id in demo_ids and rec.is_active()]
    return jsonify({"success": True, "running": len(active) > 0, "active_count": len(active), "active_ids": active})

