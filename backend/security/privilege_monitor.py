"""
Module de surveillance des privilèges pour ProcessGuard (Section 6.2, SEC04).
Vérifie que le superviseur ProcessGuard n'est pas exécuté avec les privilèges root.
Détecte l'exécution ou l'élévation de privilèges root parmi les processus supervisés et leurs enfants.
Transmet les alertes à EventQueue et AnomalyDetector.
"""

import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import psutil

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import (
    DEFAULT_POLL_INTERVAL_S,
    EventSeverity,
    ROOT_PROCESS,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("PrivilegeMonitor")


def is_root(pid: int) -> bool:
    """
    Vérifie si un processus cible s'exécute avec les privilèges root (UID 0).

    Sous Linux / Unix :
    - Inspecte les identifiants réels et effectifs (uids.real == 0 ou uids.effective == 0).
    - Inspecte les identifiants de groupe réels et effectifs (gids.real == 0 ou gids.effective == 0).
    - Inspecte le nom de l'utilisateur (username == "root").

    Gère explicitement :
    - NoSuchProcess / ZombieProcess : Processus inexistant ou terminé -> retourne False.
    - AccessDenied : Droits d'inspection insuffisants -> journalise et retourne False.

    :param pid: Identifiant du processus (PID).
    :return: True si le processus tourne avec les privilèges root, False sinon.
    """
    try:
        proc = psutil.Process(pid)

        # 1. Vérification par UIDs sous Linux / Unix
        if hasattr(proc, "uids"):
            try:
                uids = proc.uids()
                if getattr(uids, "real", None) == 0 or getattr(uids, "effective", None) == 0:
                    return True
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        # 2. Vérification par GIDs sous Linux / Unix
        if hasattr(proc, "gids"):
            try:
                gids = proc.gids()
                if getattr(gids, "real", None) == 0 or getattr(gids, "effective", None) == 0:
                    return True
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

        # 3. Vérification par nom d'utilisateur (tous systèmes)
        try:
            username = proc.username()
            if username and username.strip().lower() == "root":
                return True
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass

        return False

    except (psutil.NoSuchProcess, psutil.ZombieProcess) as err:
        logger.debug(f"Processus PID {pid} non trouvé pour le contrôle des privilèges : {err}")
        return False

    except psutil.AccessDenied as err:
        logger.warning(f"Accès refusé pour vérifier les privilèges du PID {pid} : {err}")
        return False

    except Exception as err:
        logger.error(f"Erreur inattendue lors du contrôle des privilèges du PID {pid} : {err}")
        return False


def supervisor_is_root() -> bool:
    """
    Vérifie si le superviseur ProcessGuard lui-même est actuellement lancé avec les privilèges root.

    Sous Linux / Unix, vérifie os.geteuid() == 0 ou os.getuid() == 0.
    Sous Windows / multi-plateforme, vérifie le processus courant (os.getpid()).

    :return: True si ProcessGuard tourne en root, False sinon.
    """
    # 1. Contrôle direct POSIX via os.geteuid() ou os.getuid()
    if hasattr(os, "geteuid"):
        try:
            if os.geteuid() == 0:
                return True
        except Exception:
            pass

    if hasattr(os, "getuid"):
        try:
            if os.getuid() == 0:
                return True
        except Exception:
            pass

    # 2. Contrôle via psutil sur le PID du superviseur courant
    try:
        return is_root(os.getpid())
    except Exception:
        return False


def enforce_non_root(allow_root: bool = False) -> None:
    """
    Refuse le démarrage de ProcessGuard s'il est exécuté avec les privilèges root.
    Lève une exception PermissionError si ProcessGuard est lancé en root.

    :param allow_root: Flag de dérogation optionnel (par défaut : False).
    :raises PermissionError: Si le superviseur est exécuté en tant que root.
    """
    if supervisor_is_root() and not allow_root:
        error_msg = (
            "ProcessGuard ne doit PAS être exécuté avec les privilèges root pour "
            "des raisons de sécurité (SEC04 - Principe de moindre privilège)."
        )
        logger.critical(error_msg)
        raise PermissionError(error_msg)


def find_root_children(pid: int, recursive: bool = True) -> List[Dict[str, Any]]:
    """
    Détecte et liste les processus enfants d'un PID donné qui s'exécutent avec les privilèges root.

    :param pid: Identifiant du processus parent à inspecter.
    :param recursive: Recherche récursive dans toute la descendance (arborescence).
    :return: Liste de dictionnaires décrivant les processus enfants root détectés.
    """
    root_children: List[Dict[str, Any]] = []

    try:
        parent_proc = psutil.Process(pid)
        children = parent_proc.children(recursive=recursive)
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return []
    except psutil.AccessDenied as err:
        logger.warning(f"Accès refusé pour lister les enfants du PID {pid} : {err}")
        return []
    except Exception as err:
        logger.error(f"Erreur lors de la récupération des enfants du PID {pid} : {err}")
        return []

    for child in children:
        try:
            child_pid = child.pid
            if is_root(child_pid):
                try:
                    name = child.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    name = "inconnu"

                try:
                    username = child.username()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    username = "root"

                root_children.append({
                    "pid": child_pid,
                    "name": name,
                    "username": username,
                    "parent_pid": pid,
                })
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except psutil.AccessDenied as err:
            logger.warning(f"Accès refusé lors de l'inspection de l'enfant PID {child.pid} : {err}")
            continue

    return root_children


class PrivilegeMonitor:
    """
    Moniteur de surveillance des privilèges des processus supervisés.
    Vérifie l'identité root des processus principaux et de leur descendance.
    Publie des alertes ROOT_PROCESS dans EventQueue et AnomalyDetector.
    """

    def __init__(
        self,
        process_manager: Optional[Any] = None,
        event_queue: Optional[EventQueue] = None,
        anomaly_detector: Optional[Any] = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL_S,
    ):
        """
        Initialise le moniteur de privilèges.

        :param process_manager: Instance de ProcessManager pour récupérer les processus actifs.
        :param event_queue: File d'événements pour publier les alertes ROOT_PROCESS.
        :param anomaly_detector: Instance AnomalyDetector pour notifier les incidents.
        :param poll_interval: Intervalle d'échantillonnage en secondes.
        """
        self.pm = process_manager
        self.events = event_queue
        self.anomaly_detector = anomaly_detector
        self.poll_interval = max(0.1, float(poll_interval))

        # Synchronisation multi-thread
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Cache des processus root déjà signalés pour éviter les alertes en boucle
        self._alerted_pids: Set[int] = set()

    def check_process(
        self,
        pid: int,
        app_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Vérifie si un processus ou l'un de ses enfants s'exécute avec les privilèges root.
        Génère une alerte EventQueue et notifie AnomalyDetector si des privilèges root sont détectés.

        :param pid: Identifiant du processus à inspecter.
        :param app_id: Identifiant de l'application supervisée (optionnel).
        :return: (has_root_privileges: bool, details: Optional[Dict[str, Any]]).
        """
        app_name = app_id or f"PID_{pid}"

        # 1. Contrôle du processus principal
        proc_is_root = is_root(pid)

        # 2. Contrôle de la descendance (processus enfants)
        root_children = find_root_children(pid, recursive=True)

        if not proc_is_root and not root_children:
            return False, None

        details = {
            "id": app_id,
            "pid": pid,
            "process_is_root": proc_is_root,
            "root_children": root_children,
            "root_children_count": len(root_children),
            "timestamp": time.time(),
        }

        # Déclenchement de l'alerte
        logger.warning(
            f"Alerte de sécurité [ROOT_PROCESS] pour '{app_name}' (PID={pid}) : "
            f"processus root={proc_is_root}, {len(root_children)} enfant(s) root."
        )

        # 1. Alerte AnomalyDetector (qui publiera dans EventQueue si configuré)
        if self.anomaly_detector is not None:
            if hasattr(self.anomaly_detector, "report_root_process"):
                self.anomaly_detector.report_root_process(
                    app_id=app_name,
                    pid=pid,
                    details=details,
                )
            elif hasattr(self.anomaly_detector, "report_anomaly"):
                self.anomaly_detector.report_anomaly(
                    anomaly_type=ROOT_PROCESS,
                    details=details,
                    severity=EventSeverity.ELEVEE,
                )
        elif self.events:
            # 2. Alerte directe EventQueue si aucun AnomalyDetector dédié
            self.events.publish(
                ROOT_PROCESS,
                {**details, "severity": EventSeverity.ELEVEE},
            )

        with self._lock:
            self._alerted_pids.add(pid)
            for child in root_children:
                self._alerted_pids.add(child["pid"])

        return True, details

    def check_all(self) -> List[Dict[str, Any]]:
        """
        Vérifie l'ensemble des processus supervisés actifs.
        """
        if self.pm is None:
            return []

        active_records = [
            r for r in self.pm.list_all()
            if hasattr(r, "is_active") and r.is_active() and getattr(r, "pid", None) is not None
        ]

        incidents: List[Dict[str, Any]] = []
        for record in active_records:
            has_root, details = self.check_process(record.pid, record.id)
            if has_root and details is not None:
                incidents.append(details)

        return incidents

    def start(self) -> None:
        """
        Démarre la surveillance des privilèges dans un thread d'arrière-plan.
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="PrivilegeMonitorThread",
                daemon=True,
            )
            self._thread.start()
            logger.info("PrivilegeMonitor démarré.")

    def stop(self, timeout: float = 2.0) -> None:
        """
        Arrête le thread de surveillance des privilèges.
        """
        self._stop_event.set()
        thread = None
        with self._lock:
            thread = self._thread
            self._thread = None

        if thread and thread.is_alive():
            thread.join(timeout=timeout)
            logger.info("PrivilegeMonitor arrêté.")

    def _run(self) -> None:
        """
        Boucle d'exécution périodique du moniteur.
        """
        while not self._stop_event.is_set():
            try:
                self.check_all()
            except Exception as err:
                logger.error(f"Erreur dans la boucle PrivilegeMonitor : {err}")

            self._stop_event.wait(self.poll_interval)

