"""
Module de vérification d'identité des processus pour ProcessGuard (Section 6.2, SEC02).
Fournit une empreinte d'identité forte (PID, heure de création, utilisateur, exécutable)
pour se prémunir contre les attaques de réutilisation ou recyclage de PID (PID recycling).
"""

import os
from pathlib import Path
import sys
from typing import Any, Optional, Tuple

import psutil

# Configuration du logger pour tracer les accès denied ou processus disparus
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from backend.utils.logger import get_logger
    logger = get_logger("ProcessIdentity")
except ImportError:
    logger = None


# Type alias pour l'empreinte d'un processus : (PID, create_time, username, exe)
ProcessIdentity = Tuple[int, float, str, str]


def get_identity(pid: int) -> Optional[ProcessIdentity]:
    """
    Récupère l'empreinte d'identité complète d'un processus système.

    L'empreinte se compose d'un tuple à quatre éléments :
    1. pid (int) : Identifiant du processus.
    2. create_time (float) : Horodatage précis du démarrage du processus (epoch).
    3. username (str) : Nom d'utilisateur propriétaire du processus.
    4. exe (str) : Chemin canonique vers l'exécutable réel.

    Gère explicitement les exceptions :
    - psutil.NoSuchProcess : le PID n'existe pas ou est déjà terminé.
    - psutil.AccessDenied : permissions insuffisantes pour inspecter ce processus.

    :param pid: Identifiant du processus (PID).
    :return: Tuple (pid, create_time, username, exe) ou None si inaccessible/inexistant.
    """
    try:
        proc = psutil.Process(pid)
        
        # 1. Récupération du PID
        p_pid = proc.pid
        
        # 2. Récupération de create_time (protection clé contre le PID recycling)
        p_create_time = proc.create_time()
        
        # 3. Récupération du username
        p_username = proc.username()
        
        # 4. Récupération du chemin de l'exécutable
        p_exe = proc.exe()

        return (p_pid, p_create_time, p_username, p_exe)

    except (psutil.NoSuchProcess, psutil.ZombieProcess) as err:
        if logger:
            logger.debug(f"Processus PID {pid} introuvable (terminé ou inexistant) : {err}")
        return None

    except psutil.AccessDenied as err:
        if logger:
            logger.warning(f"Accès refusé lors de l'inspection de l'identité du PID {pid} : {err}")
        return None

    except Exception as err:
        if logger:
            logger.error(f"Erreur inattendue lors de la récupération de l'identité du PID {pid} : {err}")
        return None


def same_process(a: Optional[ProcessIdentity], b: Optional[ProcessIdentity]) -> bool:
    """
    Compare deux empreintes d'identité pour déterminer si elles désignent
    rigoureusement le même processus système.

    Compare l'ensemble des 4 informations :
    (pid, create_time, username, exe).

    :param a: Première identité (tuple ou None).
    :param b: Seconde identité (tuple ou None).
    :return: True si les deux identités sont valides et identiques, False sinon.
    """
    if a is None or b is None:
        return False

    # Vérification des dimensions du tuple
    if len(a) != 4 or len(b) != 4:
        return False

    # Comparaison stricte des 4 composantes
    return (
        a[0] == b[0] and  # PID identique
        a[1] == b[1] and  # create_time identique (preuve qu'aucun recyclage n'a eu lieu)
        a[2] == b[2] and  # username identique
        a[3] == b[3]      # exe identique
    )


if __name__ == "__main__":
    print("=== Test du module process_identity ===")

    # 1. Test avec le processus actuel
    current_pid = os.getpid()
    identity = get_identity(current_pid)
    print(f"[OK] Identité du processus actuel (PID {current_pid}) : {identity}")
    assert identity is not None, "get_identity(os.getpid()) ne doit pas être None"
    assert identity[0] == current_pid
    assert isinstance(identity[1], float)
    assert isinstance(identity[2], str)
    assert isinstance(identity[3], str)

    # 2. Test avec deux identités strictement identiques
    id_ref = (1234, 1700000000.1234, "kali", "/usr/bin/python3")
    id_same = (1234, 1700000000.1234, "kali", "/usr/bin/python3")
    print("\n--- Test de comparaison d'identités identiques ---")
    assert same_process(id_ref, id_same) is True
    print(f"[OK] same_process(id_ref, id_same) == True")

    # 3. Test avec deux processus ayant le même PID mais des heures de création différentes (PID recycling)
    print("\n--- Test de détection de recyclage de PID (PID identique, create_time différent) ---")
    id_recycled = (1234, 1700000500.5678, "kali", "/usr/bin/python3")
    assert same_process(id_ref, id_recycled) is False
    print(f"[OK] same_process(id_ref, id_recycled) == False (Recyclage de PID détecté avec succès)")

    # 4. Test avec différences sur username ou exécutable
    id_diff_user = (1234, 1700000000.1234, "root", "/usr/bin/python3")
    id_diff_exe = (1234, 1700000000.1234, "kali", "/usr/bin/malware")
    assert same_process(id_ref, id_diff_user) is False
    assert same_process(id_ref, id_diff_exe) is False
    print("[OK] Différences sur username ou exe détectées avec succès")

    # 5. Test avec PID inexistant
    print("\n--- Test de gestion de psutil.NoSuchProcess ---")
    ghost_identity = get_identity(99999999)
    assert ghost_identity is None
    assert same_process(ghost_identity, identity) is False
    print("[OK] PID inexistant géré proprement (retourne None)")

    print("\n[SUCCÈS] Tous les tests de process_identity sont validés avec succès !")
