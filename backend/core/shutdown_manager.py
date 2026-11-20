"""
Gestionnaire d'arrêt global et gracieux pour ProcessGuard (Section 6.2, F07).
Assure la terminaison propre et coordonnée de l'ensemble des processus supervisés
lors de la réception de signaux système (SIGINT, SIGTERM) ou à la fermeture de l'interpréteur (atexit).

Procédure d'arrêt à double palier :
1. Verrouillage des lancements (shutdown_flag activé).
2. Diffusion simultanée de SIGTERM à tous les groupes de processus (kill_group).
3. Attente active pendant le délai de grâce (grace).
4. Escalade vers SIGKILL pour tout groupe récalcitrant.
5. Contrôle final garantissant l'absence de tout processus orphelin ou résiduel.
"""

import atexit
from datetime import datetime
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import List, Optional

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.process_state import ProcessState
from backend.platform import linux_process
from backend.utils.logger import get_logger

logger = get_logger("ShutdownManager")

# Indicateur global d'arrêt du superviseur
shutdown_flag = threading.Event()

# Verrou pour assurer l'idempotence des appels à shutdown_all
_shutdown_lock = threading.Lock()


def is_shutting_down() -> bool:
    """Indique si une procédure d'arrêt global est en cours ou terminée."""
    return shutdown_flag.is_set()


def _signal_group(pid: int, proc: Optional[subprocess.Popen], force: bool = False) -> None:
    """Diffuse un signal à un groupe de processus selon la plateforme OS."""
    if sys.platform.startswith("linux") or os.name == "posix":
        sig = linux_process.SIGKILL if force else linux_process.SIGTERM
        linux_process.kill_group(pid, sig)
    else:
        # Fallback Windows
        if proc and proc.poll() is None:
            if force:
                proc.kill()
            else:
                proc.terminate()


def shutdown_all(manager, grace: float = 5.0) -> bool:
    """
    Arrête l'intégralité des processus supervisés de manière coordonnée et parallèle.

    Étapes :
    1. Active `shutdown_flag` pour interdire tout nouveau démarrage.
    2. Récupère tous les processus actifs du superviseur.
    3. Émet `SIGTERM` simultanément à tous les groupes de processus.
    4. Patiente pendant le délai de grâce (`grace`).
    5. Émet `SIGKILL` aux groupes encore en cours d'exécution (escalade).
    6. Vérifie et confirme qu'il ne reste aucun processus contrôlé actif.

    :param manager: Instance de ProcessManager.
    :param grace: Délai de grâce maximal en secondes avant escalade SIGKILL.
    :return: True si tous les processus sont éteints, False s'il reste des processus actifs.
    """
    with _shutdown_lock:
        # 1. Activation du drapeau pour bloquer les nouveaux démarrages
        shutdown_flag.set()
        if hasattr(manager, "set_shutdown_flag"):
            manager.set_shutdown_flag(True)

        logger.info(f"Début de la procédure d'arrêt global (délai de grâce: {grace}s)...")

        # 2. Récupération des processus actifs
        all_records = manager.list_all()
        active_records = [r for r in all_records if r.is_active()]

        if not active_records:
            logger.info("Aucun processus actif à arrêter.")
            return True

        logger.info(f"Arrêt global de {len(active_records)} processus actif(s) en cours...")

        # Dictionnaire des processus système (Popen)
        popen_map = getattr(manager, "_popen_objects", {})

        # Passage en état STOPPING
        for r in active_records:
            r.state = ProcessState.STOPPING

        # 3. Envoi de SIGTERM simultané à tous les groupes de processus
        for r in active_records:
            if r.pid is not None:
                proc = popen_map.get(r.id)
                logger.debug(f"Diffusion de SIGTERM au groupe du processus '{r.id}' (PID={r.pid}).")
                _signal_group(r.pid, proc, force=False)

        # 4. Attente du délai de grâce
        deadline = time.time() + max(0.0, float(grace))
        while time.time() < deadline:
            still_running = False
            for r in active_records:
                proc = popen_map.get(r.id)
                if proc and proc.poll() is None:
                    still_running = True
                    break
            if not still_running:
                logger.info("Tous les processus se sont terminés gracieusement avant l'expiration de la grâce.")
                break
            time.sleep(0.1)

        # 5. Escalade vers SIGKILL pour les groupes encore actifs
        recalcitrant = []
        for r in active_records:
            proc = popen_map.get(r.id)
            if proc and proc.poll() is None:
                recalcitrant.append(r)

        if recalcitrant:
            logger.warning(
                f"{len(recalcitrant)} processus n'ont pas répondu à SIGTERM. "
                f"Escalade immédiate vers SIGKILL..."
            )
            for r in recalcitrant:
                proc = popen_map.get(r.id)
                if r.pid is not None:
                    logger.warning(f"Envoi de SIGKILL forcé au groupe '{r.id}' (PID={r.pid}).")
                    _signal_group(r.pid, proc, force=True)

            # Brève temporisation pour laisser le kernel nettoyer les processus
            kill_deadline = time.time() + 2.0
            while time.time() < kill_deadline:
                any_alive = any(
                    popen_map.get(r.id) and popen_map.get(r.id).poll() is None
                    for r in recalcitrant
                )
                if not any_alive:
                    break
                time.sleep(0.1)

        # 6. Mise à jour finale des états et notification
        for r in active_records:
            proc = popen_map.get(r.id)
            ret = proc.poll() if proc else None
            if hasattr(manager, "_finalize_stop"):
                manager._finalize_stop(r, ret)
            else:
                r.state = ProcessState.STOPPED
                r.stopped_at = datetime.now()
                r.return_code = ret

        # 7. Vérification qu'il ne reste aucun processus contrôlé actif
        remaining_active = [r for r in manager.list_all() if r.is_active()]
        if remaining_active:
            logger.error(
                f"Échec partiel de l'arrêt global : {len(remaining_active)} processus encore actif(s) : "
                f"{[r.id for r in remaining_active]}"
            )
            return False

        logger.info("Procédure d'arrêt global achevée avec succès. Zéro processus actif.")
        return True


def register_shutdown_handlers(manager, grace: float = 5.0) -> None:
    """
    Enregistre les gestionnaires de signaux (SIGINT, SIGTERM) et la sortie atexit
    pour déclencher automatiquement shutdown_all() à l'extinction du superviseur.

    :param manager: Instance de ProcessManager.
    :param grace: Délai de grâce alloué.
    """
    def _signal_handler(signum, frame):
        logger.info(f"Signal {signum} intercepté par le superviseur. Exécution de shutdown_all...")
        shutdown_all(manager, grace=grace)
        sys.exit(0)

    # Enregistrement des signaux POSIX / système
    try:
        signal.signal(signal.SIGINT, _signal_handler)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _signal_handler)
        logger.debug("Gestionnaires de signaux SIGINT et SIGTERM installés avec succès.")
    except (ValueError, AttributeError) as err:
        logger.debug(f"Impossible d'enregistrer les signaux (thread secondaire ou non supporté) : {err}")

    # Enregistrement atexit pour arrêt propre en cas de sortie normale ou sys.exit()
    atexit.register(shutdown_all, manager, grace=grace)
    logger.debug("Gestionnaire atexit.register(shutdown_all) configuré.")


if __name__ == "__main__":
    print("=== Test du ShutdownManager ===")
    from backend.core.process_manager import ProcessManager
    from backend.utils.event_queue import EventQueue
    from backend.utils.logger import setup_logging

    setup_logging(level=10)
    exp_dir = ROOT_DIR / "experiments"

    events = EventQueue()
    pm = ProcessManager(events=events)

    # Enregistrement atexit et signaux
    register_shutdown_handlers(pm, grace=2.0)

    # 1. Test avec plusieurs processus hétérogènes :
    #    - Processus normal (demo_sleep.py)
    #    - Processus rebelle qui ignore SIGTERM (demo_ignore_sigterm.py)
    #    - Processus avec enfants (demo_fork_children.py)
    print("\n--- 1. Lancement de 3 processus de test ---")
    cfg_normal = {
        "id": "proc_normal",
        "name": "Processus Normal",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "15"],
    }
    cfg_rebel = {
        "id": "proc_rebel",
        "name": "Processus Rebelle",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_ignore_sigterm.py"), "20"],
    }
    cfg_fork = {
        "id": "proc_children",
        "name": "Processus Enfants",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_fork_children.py"), "3", "15"],
    }

    pm.start(cfg_normal)
    pm.start(cfg_rebel)
    pm.start(cfg_fork)

    print(f"[OK] 3 processus lancés. Actifs dans le superviseur : {len([r for r in pm.list_all() if r.is_active()])}")
    time.sleep(1.0)  # Laisser le temps de démarrer et de forker

    # 2. Exécution de shutdown_all avec délai de grâce de 1.5s
    print("\n--- 2. Déclenchement de shutdown_all (grace=1.5s) ---")
    t0 = time.time()
    success = shutdown_all(pm, grace=1.5)
    elapsed = time.time() - t0

    print(f"[OK] shutdown_all terminé en {elapsed:.2f}s avec succès={success}")
    assert success is True, "shutdown_all doit retourner True (tous les processus éteints)"
    assert is_shutting_down() is True, "shutdown_flag doit être activé"

    # 3. Vérification qu'aucun processus n'est encore actif
    remaining = [r for r in pm.list_all() if r.is_active()]
    assert len(remaining) == 0, "Aucun processus ne doit subsister actif"
    print(f"[OK] Zéro processus actif restant ({len(remaining)}/3)")

    # 4. Vérification que les nouveaux démarrages sont bloqués
    print("\n--- 3. Vérification du blocage des nouveaux lancements ---")
    try:
        pm.start(cfg_normal)
        assert False, "Le démarrage doit être refusé quand shutdown_flag est activé"
    except RuntimeError as e:
        print(f"[OK] Nouveau démarrage rejeté avec succès : {e}")

    print("\n[SUCCÈS] Tous les tests du ShutdownManager sont validés avec succès !")
