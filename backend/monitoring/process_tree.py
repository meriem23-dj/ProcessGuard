"""
Module de gestion et d'analyse de l'arbre des processus pour ProcessGuard (Section 6.2, F14).
Permet la reconstruction de la hiérarchie parent-enfant, la détection des processus zombies
et l'identification des processus orphelins (réadoptés par le PID 1 sous Linux).
"""

import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Set, Union

import psutil

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.monitoring.process_identity import get_identity, same_process
from backend.utils.logger import get_logger

logger = get_logger("ProcessTree")


def build_tree(root_pid: int) -> Optional[Dict[str, Any]]:
    """
    Construit récursivement l'arbre généalogique parent-enfant à partir d'un PID racine.

    Chaque nœud de l'arbre contient :
    - pid : Identifiant du processus.
    - name : Nom du processus.
    - ppid : Identifiant du processus parent.
    - identity : Empreinte d'identité forte (via process_identity).
    - status : Statut courant (running, sleeping, zombie, etc.).
    - cpu_percent : Pourcentage d'utilisation CPU.
    - memory_mb : Consommation mémoire vive résidente en Mo.
    - children : Liste récursive des nœuds enfants.

    Gère les erreurs :
    - psutil.NoSuchProcess / ZombieProcess : Processus terminé en cours de parcours.
    - psutil.AccessDenied : Droits insuffisants.

    :param root_pid: PID du processus racine.
    :return: Dictionnaire représentant l'arbre hiérarchique, ou None si racine inaccessible.
    """
    try:
        proc = psutil.Process(root_pid)
        identity = get_identity(root_pid)

        # Récupération des métriques de base
        try:
            name = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            name = "unknown"

        try:
            ppid = proc.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            ppid = 0

        try:
            status = proc.status()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            status = "unknown"

        try:
            cpu = proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            cpu = 0.0

        try:
            mem_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            mem_mb = 0.0

        # Parcours récursif des processus enfants
        children_nodes: List[Dict[str, Any]] = []
        try:
            for child in proc.children(recursive=False):
                child_tree = build_tree(child.pid)
                if child_tree is not None:
                    children_nodes.append(child_tree)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        return {
            "pid": root_pid,
            "name": name,
            "ppid": ppid,
            "identity": identity,
            "status": status,
            "cpu_percent": cpu,
            "memory_mb": mem_mb,
            "children": children_nodes,
        }

    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        logger.debug(f"Processus racine PID {root_pid} inexistant pour build_tree.")
        return None

    except psutil.AccessDenied as err:
        logger.warning(f"Accès refusé sur le PID {root_pid} pour build_tree : {err}")
        return None

    except Exception as err:
        logger.error(f"Erreur inattendue dans build_tree pour le PID {root_pid} : {err}")
        return None


def find_zombies() -> List[Dict[str, Any]]:
    """
    Scanne l'ensemble du système d'exploitation pour détecter les processus zombies.

    Sous Linux / Unix, un processus devient zombie (statut 'zombie', code Z) lorsqu'il
    s'est terminé mais que son processus parent n'a pas encore lu son code de retour
    via wait() ou waitpid().

    :return: Liste de dictionnaires contenant les détails de chaque processus zombie détecté.
    """
    zombies: List[Dict[str, Any]] = []

    for proc in psutil.process_iter(["pid", "ppid", "name", "status"]):
        try:
            # Vérification du statut zombie
            if proc.info.get("status") == psutil.STATUS_ZOMBIE:
                pid = proc.info.get("pid")
                ppid = proc.info.get("ppid")
                name = proc.info.get("name")
                identity = get_identity(pid) if pid is not None else None

                zombie_info = {
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "status": "zombie",
                    "identity": identity,
                }
                zombies.append(zombie_info)
                logger.warning(f"Processus zombie détecté : PID={pid}, PPID={ppid}, Nom={name}")

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return zombies


def find_orphans(supervised_pids: Optional[Union[List[int], Set[int]]] = None) -> List[Dict[str, Any]]:
    """
    Détecte les processus orphelins.

    Sous Linux / Unix, lorsqu'un processus parent meurt avant ses enfants, le noyau
    réadopte automatiquement ces enfants orphelins sous le processus init / systemd (PID 1).

    :param supervised_pids: Optionnel. Ensemble de PIDs supervisés pour cibler uniquement
                            les orphelins issus de nos applications (par PID ou groupe PGID).
                            Si None, liste tous les processus dont le parent est le PID 1.
    :return: Liste de dictionnaires décrivant les processus orphelins détectés.
    """
    target_set: Optional[Set[int]] = set(supervised_pids) if supervised_pids is not None else None
    orphans: List[Dict[str, Any]] = []

    for proc in psutil.process_iter(["pid", "ppid", "name", "status"]):
        try:
            ppid = proc.info.get("ppid")
            pid = proc.info.get("pid")

            # Condition 1 : Un processus orphelin a pour parent le PID 1 (init/systemd)
            if ppid == 1:
                is_match = False
                if target_set is None:
                    # Tous les orphelins adoptés par PID 1
                    is_match = True
                else:
                    # Filtrage par appartenance aux PIDs supervisés
                    if pid in target_set:
                        is_match = True
                    elif hasattr(os, "getpgid") and pid is not None:
                        try:
                            pgid = os.getpgid(pid)
                            if pgid in target_set:
                                is_match = True
                        except OSError:
                            pass

                if is_match:
                    identity = get_identity(pid) if pid is not None else None
                    orphan_info = {
                        "pid": pid,
                        "ppid": ppid,
                        "name": proc.info.get("name"),
                        "identity": identity,
                        "status": proc.info.get("status"),
                    }
                    orphans.append(orphan_info)
                    logger.warning(f"Processus orphelin détecté (Parent=PID 1) : PID={pid}, Nom={proc.info.get('name')}")

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return orphans


def format_tree(tree: Optional[Dict[str, Any]], prefix: str = "", is_last: bool = True) -> str:
    """
    Formate un arbre de processus en représentation textuelle ASCII (équivalent pstree / ps --forest).

    :param tree: Dictionnaire retourné par build_tree().
    :param prefix: Préfixe d'indentation pour l'affichage récursif.
    :param is_last: Indique si le nœud est le dernier enfant de son niveau.
    :return: Chaîne de caractères formatée en arborescence.
    """
    if not tree:
        return ""

    connector = "└── " if is_last else "├── "
    line = f"{prefix}{connector}[PID {tree['pid']}] {tree['name']} (Statut: {tree['status']}, RAM: {tree['memory_mb']} Mo)\n"

    new_prefix = prefix + ("    " if is_last else "│   ")
    children = tree.get("children", [])
    for index, child in enumerate(children):
        is_child_last = (index == len(children) - 1)
        line += format_tree(child, prefix=new_prefix, is_last=is_child_last)

    return line


if __name__ == "__main__":
    print("=== Test du module process_tree ===")

    # 1. Test de build_tree sur le processus Python courant
    current_pid = os.getpid()
    print(f"\n--- 1. Construction de l'arbre pour le processus courant (PID={current_pid}) ---")
    tree = build_tree(current_pid)
    assert tree is not None
    assert tree["pid"] == current_pid
    assert "children" in tree
    print(f"[OK] Arbre construit avec succès. Racine : {tree['name']} (PID={tree['pid']})")

    # 2. Test avec des processus enfants (demo_fork_children.py)
    exp_dir = ROOT_DIR / "experiments"
    fork_script = exp_dir / "demo_fork_children.py"

    print("\n--- 2. Test de l'arborescence parent-enfants avec demo_fork_children ---")
    proc_parent = subprocess.Popen(
        [sys.executable, str(fork_script), "3", "5"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(1.2)  # Laisser le temps aux enfants d'être créés

    tree_fork = build_tree(proc_parent.pid)
    assert tree_fork is not None
    children_count = len(tree_fork["children"])
    print(f"[OK] Enfants directs détectés dans l'arbre : {children_count}")

    # Rendu visuel comparable à pstree / ps --forest
    print("\nVisualisation arborescente (équivalent pstree / ps --forest) :")
    print(format_tree(tree_fork))

    assert children_count >= 1

    # 3. Test de find_zombies()
    print("--- 3. Test de détection des processus zombies (find_zombies) ---")
    zombies_list = find_zombies()
    print(f"[OK] Scan des zombies terminé : {len(zombies_list)} zombie(s) détecté(s) sur le système.")
    assert isinstance(zombies_list, list)

    # 4. Test de find_orphans()
    print("\n--- 4. Test de détection des processus orphelins (find_orphans) ---")
    orphans_list = find_orphans(supervised_pids=[proc_parent.pid])
    print(f"[OK] Scan des orphelins supervisés terminé : {len(orphans_list)} orphelin(s) trouvé(s).")
    assert isinstance(orphans_list, list)

    # 5. Test sur PID inexistant (gestion d'erreur)
    print("\n--- 5. Test de build_tree sur un PID inexistant ---")
    ghost_tree = build_tree(99999999)
    assert ghost_tree is None
    print("[OK] PID inexistant géré proprement (retourne None sans exception)")

    # Nettoyage
    proc_parent.terminate()
    proc_parent.wait(timeout=2.0)

    print("\n[SUCCÈS] Tous les tests de process_tree sont validés avec succès !")
