"""
Module de gestion des processus bas niveau sous Linux (Section 6.2, 7.3).
Fournit les primitives système spécifiques à Linux : signaux POSIX,
arbres et groupes de processus (PGID), inspection via /proc et quotas (rlimits).

Note d'architecture : Ce module est le SEUL endroit du projet autorisé à appeler os.killpg().
"""

import os
import pathlib
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import List, Optional, Tuple, Union

# Le module 'resource' est propre aux systèmes Unix / Linux
try:
    import resource
except ImportError:
    resource = None

# Assurer l'accès au package backend pour le logger
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from backend.utils.logger import get_logger
except ImportError:
    from utils.logger import get_logger

logger = get_logger("LinuxProcess")

# ==============================================================================
# Signaux POSIX essentiels (Annexe A.3) :
# - SIGINT  (2)  : Signal d'interruption (équivalent Ctrl+C au terminal). Demande
#                  une interruption douce généralement interceptée par les applications.
# - SIGTERM (15) : Demande d'arrêt gracieux. Laisse au processus le temps de libérer
#                  ses ressources et sauvegarder son état.
# - SIGKILL (9)  : Arrêt forcé et immédiat par le kernel. Ne peut être ni intercepté
#                  ni ignoré par le processus.
# - SIGSTOP (19) : Suspend l'exécution du processus (gel immédiat). Utilisé notamment
#                  lors d'anomalies de sécurité pour inspecter un processus suspect.
# - SIGCONT (18) : Reprend l'exécution d'un processus préalablement stoppé par SIGSTOP.
# ==============================================================================
SIGINT = getattr(signal, "SIGINT", 2)
SIGTERM = getattr(signal, "SIGTERM", 15)
SIGKILL = getattr(signal, "SIGKILL", 9)
SIGSTOP = getattr(signal, "SIGSTOP", 19)
SIGCONT = getattr(signal, "SIGCONT", 18)


def send_signal(pid: int, sig: int = SIGTERM) -> bool:
    """
    Envoie un signal Unix à un processus individuel identifié par son PID.

    Gère explicitement les erreurs :
    - ProcessLookupError (ESRCH) : Le processus n'existe plus ou est déjà terminé.
    - PermissionError (EPERM) : Privilèges insuffisants pour envoyer un signal à ce PID.

    :param pid: Identifiant unique du processus (PID).
    :param sig: Signal POSIX à émettre (SIGINT, SIGTERM, SIGKILL, SIGSTOP, etc.). Par défaut SIGTERM.
    :return: True si le signal a été délivré avec succès, False sinon.
    """
    try:
        os.kill(pid, sig)
        logger.debug(f"Signal {sig} délivré avec succès au processus PID={pid}.")
        return True
    except ProcessLookupError:
        logger.warning(f"Échec de l'envoi du signal {sig} : le PID {pid} n'existe pas (déjà terminé).")
        return False
    except PermissionError as err:
        logger.error(f"Permission refusée lors de l'envoi du signal {sig} au PID {pid} : {err}")
        return False
    except OSError as err:
        logger.error(f"Erreur système inattendue en ciblant le PID {pid} avec le signal {sig} : {err}")
        return False


def kill_group(pgid: int, sig: int = SIGTERM) -> bool:
    """
    Envoie un signal à l'intégralité d'un groupe de processus via son PGID.
    Conformément aux règles d'architecture, cette fonction est le SEUL endroit
    où os.killpg() est invoqué dans tout ProcessGuard.

    Gestion des groupes de processus (PID vs PGID) :
    - Lorsqu'un processus est lancé avec `start_new_session=True` (ou `os.setsid()`),
      il devient le leader de son groupe avec `PGID == PID`.
    - Envoyer un signal au groupe (équivalent à `kill -<SIG> -- -<PGID>` dans le shell)
      permet d'arrêter ou de tuer le processus père ET tous ses processus enfants,
      évitant ainsi tout processus orphelin ou fuite de processus en arrière-plan.

    :param pgid: Identifiant du groupe de processus (PGID).
    :param sig: Signal POSIX à diffuser au groupe (SIGINT, SIGTERM, SIGKILL, etc.). Par défaut SIGTERM.
    :return: True si le signal a été envoyé au groupe avec succès, False sinon.
    """
    if not hasattr(os, "killpg"):
        logger.error("os.killpg() n'est disponible que sur les environnements Linux / POSIX.")
        return False

    try:
        os.killpg(pgid, sig)
        logger.info(f"Signal {sig} transmis avec succès à tout le groupe PGID={pgid}.")
        return True
    except ProcessLookupError:
        logger.warning(f"Échec envoi au groupe : le PGID {pgid} n'existe pas (groupe déjà éteint).")
        return False
    except PermissionError as err:
        logger.error(f"Permission refusée pour envoyer le signal {sig} au groupe PGID {pgid} : {err}")
        return False
    except OSError as err:
        logger.error(f"Erreur système sur le groupe PGID {pgid} avec le signal {sig} : {err}")
        return False


def read_proc_exe(pid: int) -> Optional[str]:
    """
    Lit le chemin absolu du binaire exécutable d'un processus via le pseudo-système /proc.
    Sous Linux, /proc/<pid>/exe est un lien symbolique pointant vers l'exécutable réel.

    :param pid: Identifiant du processus (PID).
    :return: Chemin canonique de l'exécutable sous forme de chaîne, ou None si inaccessible.
    """
    proc_exe_path = Path(f"/proc/{pid}/exe")
    try:
        # os.readlink résout la destination du lien symbolique /proc/<pid>/exe
        return os.readlink(proc_exe_path)
    except (ProcessLookupError, FileNotFoundError):
        logger.debug(f"/proc/{pid}/exe introuvable (le processus {pid} n'existe plus).")
        return None
    except PermissionError as err:
        logger.warning(f"Accès refusé pour lire /proc/{pid}/exe (droits insuffisants) : {err}")
        return None
    except OSError as err:
        logger.debug(f"Impossible de lire /proc/{pid}/exe : {err}")
        return None


def list_proc_pids() -> List[int]:
    """
    Détecte tous les processus actifs du système en explorant le répertoire /proc.
    Sous Linux, chaque dossier dont le nom est entièrement numérique représente un PID actif.

    :return: Liste triée des PIDs actifs trouvés dans /proc.
    """
    proc_dir = Path("/proc")
    if not proc_dir.exists() or not proc_dir.is_dir():
        logger.warning("Le répertoire /proc n'est pas accessible (système non-Linux ou conteneur restreint).")
        return []

    pids: List[int] = []
    try:
        for entry in proc_dir.iterdir():
            if entry.name.isdigit():
                pids.append(int(entry.name))
    except PermissionError as err:
        logger.warning(f"Permissions insuffisantes pour lister /proc : {err}")
    except OSError as err:
        logger.error(f"Erreur système lors du parcours de /proc : {err}")

    return sorted(pids)


def set_process_limits(
    cpu_time_s: Optional[int] = None,
    max_memory_bytes: Optional[int] = None,
    max_open_files: Optional[int] = None,
) -> bool:
    """
    Configure les limites de ressources (rlimits) pour le processus via resource.setrlimit().
    Cette fonction est généralement appelée dans le callback `preexec_fn` lors du démarrage
    d'un processus supervisé sous Linux afin d'éviter les surconsommations.

    - RLIMIT_CPU : temps CPU maximal alloué (secondes). Déclenche SIGXCPU si dépassé.
    - RLIMIT_AS  : taille maximale de l'espace d'adressage virtuel (mémoire totale en octets).
    - RLIMIT_NOFILE : nombre maximal de descripteurs de fichiers ouverts.

    :param cpu_time_s: Limite de temps CPU en secondes.
    :param max_memory_bytes: Mémoire virtuelle maximale en octets.
    :param max_open_files: Nombre max de descripteurs de fichiers simultanés.
    :return: True si les limites ont été appliquées avec succès, False sinon.
    """
    if resource is None:
        logger.warning("Le module 'resource' n'est pas disponible sur cette plateforme.")
        return False

    try:
        if cpu_time_s is not None and hasattr(resource, "RLIMIT_CPU"):
            # Tuple (soft_limit, hard_limit)
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_time_s, cpu_time_s))
            logger.debug(f"Limite CPU fixée à {cpu_time_s}s.")

        if max_memory_bytes is not None and hasattr(resource, "RLIMIT_AS"):
            resource.setrlimit(resource.RLIMIT_AS, (max_memory_bytes, max_memory_bytes))
            logger.debug(f"Limite mémoire (RLIMIT_AS) fixée à {max_memory_bytes} octets.")

        if max_open_files is not None and hasattr(resource, "RLIMIT_NOFILE"):
            resource.setrlimit(resource.RLIMIT_NOFILE, (max_open_files, max_open_files))
            logger.debug(f"Limite descripteurs de fichiers (RLIMIT_NOFILE) fixée à {max_open_files}.")

        return True
    except (ValueError, OSError) as err:
        logger.error(f"Erreur lors de l'application de resource.setrlimit() : {err}")
        return False


if __name__ == "__main__":
    print("=== Module Linux Process - ProcessGuard ===")
    is_linux = sys.platform.startswith("linux")
    print(f"Système d'exploitation détecté : {sys.platform} (Est Linux: {is_linux})")

    if not is_linux:
        print("\n[NOTE] Ce module utilise les primitives spécifiques du noyau Linux (/proc, os.killpg, resource).")
        print("Sur un système non-Linux, les fonctions sont protégées et retournent des valeurs sécurisées.")
        print("Pour les tests opérationnels complets, exécutez ce module sous Linux ou dans un conteneur Linux.")
    else:
        print("\n--- 1. Test du listage des PIDs via /proc ---")
        pids = list_proc_pids()
        print(f"[OK] Nombre de PIDs actifs trouvés dans /proc : {len(pids)}")
        if pids:
            print(f"[OK] Premiers PIDs : {pids[:5]}")

        print("\n--- 2. Test de lecture de l'exécutable via /proc/<pid>/exe ---")
        mon_pid = os.getpid()
        exe_path = read_proc_exe(mon_pid)
        print(f"[OK] Exécutable du processus actuel (PID {mon_pid}) : {exe_path}")

        print("\n--- 3. Test de limitation des ressources (resource.setrlimit) ---")
        # Exemple : limitation à 1024 descripteurs de fichiers
        limit_ok = set_process_limits(max_open_files=1024)
        print(f"[OK] Application de resource.setrlimit : {'Succès' if limit_ok else 'Échec'}")

        print("\n--- 4. Test d'un groupe de processus et arrêt via PGID (kill -TERM -- -PGID) ---")
        # Démarrage d'un groupe de test avec 'start_new_session=True' (nouveau PGID = PID)
        proc = subprocess.Popen(
            ["sleep", "30"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        test_pid = proc.pid
        test_pgid = os.getpgid(test_pid)
        print(f"[OK] Processus de test lancé : PID={test_pid}, PGID={test_pgid}")

        # Test de pause (SIGSTOP) et reprise (SIGCONT)
        print("[TEST] Envoi de SIGSTOP pour geler le processus...")
        send_signal(test_pid, SIGSTOP)
        time.sleep(0.5)

        print("[TEST] Envoi de SIGCONT pour relancer le processus...")
        send_signal(test_pid, SIGCONT)
        time.sleep(0.5)

        # Arrêt du groupe complet via os.killpg() (équivalent à kill -TERM -- -PGID)
        print(f"[TEST] Arrêt propre du groupe complet PGID={test_pgid} via SIGTERM (killpg)...")
        kill_group(test_pgid, SIGTERM)

        # Attente et vérification de la terminaison
        proc.wait(timeout=2.0)
        print(f"[SUCCÈS] Le groupe PGID={test_pgid} a été arrêté proprement avec le code : {proc.returncode}")

        print("\n--- 5. Test de la gestion des erreurs (ProcessLookupError) ---")
        # Tentative d'envoi de signal sur un PID qui n'existe plus
        result = send_signal(test_pid, SIGTERM)
        assert result is False, "send_signal doit retourner False sur un PID inexistant"
        print("[SUCCÈS] ProcessLookupError gérée correctement sans planter.")

