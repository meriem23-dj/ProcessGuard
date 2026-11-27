"""
Module de vérification d'identité des processus pour ProcessGuard (Section 6.2, SEC02).
Fournit une empreinte d'identité forte (PID, heure de création, utilisateur, exécutable)
pour se prémunir contre les attaques de réutilisation ou recyclage de PID (PID recycling).
"""

from pathlib import Path
import sys
from typing import Optional, Tuple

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

