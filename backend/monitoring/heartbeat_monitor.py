"""
Module de surveillance des battements de cœur applicatifs pour ProcessGuard (Section 6.2, F13).
Surveille la réception régulière de signaux de vie (heartbeats) émis par les applications
et détecte les blocages (états UNRESPONSIVE / HEARTBEAT_LOST).
"""

from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, List, Optional

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.process_state import ProcessState
from backend.utils.constants import HEARTBEAT_LOST
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("HeartbeatMonitor")


class HeartbeatMonitor:
    """
    Moniteur de battements de cœur (Heartbeats).
    Vérifie que chaque application supervisée émet son signal de vie à intervalle régulier.
    Déclare un état UNRESPONSIVE après un nombre consécutif de battements manqués.
    """

    def __init__(
        self,
        interval: float = 2.0,
        misses: int = 3,
        event_queue: Optional[EventQueue] = None,
        process_manager: Optional[Any] = None,
    ):
        """
        Initialise le moniteur de heartbeats.

        :param interval: Période théorique attendue entre deux battements (en secondes).
        :param misses: Nombre de battements manqués consécutifs autorisés avant alerte.
        :param event_queue: File d'événements pour publier les alertes HEARTBEAT_LOST.
        :param process_manager: Gestionnaire de processus optionnel pour actualiser les statuts.
        """
        self.interval = max(0.1, float(interval))
        self.misses = max(1, int(misses))
        self.events = event_queue
        self.pm = process_manager

        # Verrou de protection des structures de suivi
        self._lock = threading.Lock()

        # Registre des applications suivies :
        # {app_id: {last_beat: float, is_unresponsive: bool, interval: float, misses: int}}
        self._tracked: Dict[str, Dict[str, Any]] = {}

        # Thread de surveillance d'arrière-plan
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def register(
        self,
        id: str,
        interval: Optional[float] = None,
        misses: Optional[int] = None,
    ) -> None:
        """
        Inscrit une application au suivi de battements de cœur.

        :param id: Identifiant de l'application.
        :param interval: Période personnalisée optionnelle (hérite de self.interval sinon).
        :param misses: Tolérance de manques personnalisée (hérite de self.misses sinon).
        """
        app_interval = max(0.1, float(interval)) if interval is not None else self.interval
        app_misses = max(1, int(misses)) if misses is not None else self.misses

        now_mono = time.monotonic()
        with self._lock:
            self._tracked[id] = {
                "last_beat": now_mono,
                "last_beat_epoch": time.time(),
                "is_unresponsive": False,
                "interval": app_interval,
                "misses": app_misses,
            }

        logger.debug(
            f"Processus '{id}' inscrit au HeartbeatMonitor "
            f"(interval={app_interval}s, misses={app_misses})."
        )

    def unregister(self, id: str) -> None:
        """
        Désinscrit une application du suivi (ex: arrêt volontaire).

        :param id: Identifiant de l'application.
        """
        with self._lock:
            removed = self._tracked.pop(id, None)

        if removed is not None:
            logger.debug(f"Processus '{id}' retiré du HeartbeatMonitor.")

    def beat(self, id: str) -> None:
        """
        Enregistre la réception d'un battement de cœur pour l'application.

        Si l'application était précédemment déclarée UNRESPONSIVE, elle est
        automatiquement réhabilitée à l'état actif (RUNNING).

        :param id: Identifiant de l'application émettrice.
        """
        now_mono = time.monotonic()
        now_epoch = time.time()
        was_unresponsive = False

        with self._lock:
            entry = self._tracked.get(id)
            if entry is None:
                # Inscription automatique au premier battement reçu
                self._tracked[id] = {
                    "last_beat": now_mono,
                    "last_beat_epoch": now_epoch,
                    "is_unresponsive": False,
                    "interval": self.interval,
                    "misses": self.misses,
                }
                logger.debug(f"Processus '{id}' auto-enregistré lors de son premier heartbeat.")
                return

            was_unresponsive = entry["is_unresponsive"]
            entry["last_beat"] = now_mono
            entry["last_beat_epoch"] = now_epoch
            entry["is_unresponsive"] = False

        # Si l'application revient à la vie après avoir été bloquée
        if was_unresponsive:
            logger.info(f"Processus '{id}' répond à nouveau : rétablissement du heartbeat.")
            if self.pm:
                record = self.pm.get(id)
                if record and record.is_active():
                    with self.pm._lock:
                        record.state = ProcessState.RUNNING

    def check(self) -> List[str]:
        """
        Vérifie l'état de l'ensemble des applications suivies.
        Détecte les absences de réponse au-delà du seuil de tolérance (interval * misses).
        Émet une alerte HEARTBEAT_LOST vers EventQueue pour chaque nouvelle application figée.

        :return: Liste des identifiants des applications actuellement déclarées UNRESPONSIVE.
        """
        now_mono = time.monotonic()
        newly_unresponsive: List[Dict[str, Any]] = []
        all_unresponsive: List[str] = []

        with self._lock:
            for app_id, data in self._tracked.items():
                elapsed = now_mono - data["last_beat"]
                allowed_silence = data["interval"] * data["misses"]

                if elapsed > allowed_silence:
                    all_unresponsive.append(app_id)
                    # Déclenchement de l'alerte uniquement lors de la première détection
                    if not data["is_unresponsive"]:
                        data["is_unresponsive"] = True
                        missed_count = int(elapsed // data["interval"])
                        newly_unresponsive.append({
                            "id": app_id,
                            "elapsed_s": round(elapsed, 2),
                            "missed": missed_count,
                            "last_beat_epoch": data["last_beat_epoch"],
                        })

        # Actions hors verrou pour éviter les deadlocks
        for item in newly_unresponsive:
            app_id = item["id"]
            logger.warning(
                f"Heartbeat perdu sur '{app_id}' : aucun signal depuis {item['elapsed_s']}s "
                f"({item['missed']} battements manqués)."
            )

            # Mise à jour du statut dans ProcessManager si disponible
            if self.pm:
                record = self.pm.get(app_id)
                if record and record.is_active():
                    with self.pm._lock:
                        record.state = ProcessState.UNRESPONSIVE

            # Publication d'alerte dans EventQueue
            if self.events:
                self.events.publish(
                    HEARTBEAT_LOST,
                    {
                        "id": app_id,
                        "elapsed_s": item["elapsed_s"],
                        "missed_beats": item["missed"],
                        "status": "UNRESPONSIVE",
                    },
                )

        return all_unresponsive

    def is_unresponsive(self, id: str) -> bool:
        """
        Indique si une application donnée est actuellement considérée comme non-répondante.

        :param id: Identifiant de l'application.
        :return: True si absente ou non-répondante, False sinon.
        """
        now_mono = time.monotonic()
        with self._lock:
            data = self._tracked.get(id)
            if data is None:
                return False

            if data["is_unresponsive"]:
                return True

            elapsed = now_mono - data["last_beat"]
            return elapsed > (data["interval"] * data["misses"])

    def reset(self, id: str) -> None:
        """
        Réinitialise le suivi d'une application lors d'un redémarrage ou d'une remise à zéro.

        :param id: Identifiant de l'application à réinitialiser.
        """
        now_mono = time.monotonic()
        now_epoch = time.time()
        with self._lock:
            entry = self._tracked.get(id)
            if entry is not None:
                entry["last_beat"] = now_mono
                entry["last_beat_epoch"] = now_epoch
                entry["is_unresponsive"] = False
                logger.debug(f"Suivi du heartbeat réinitialisé pour '{id}'.")

    def _monitor_loop(self) -> None:
        """Boucle de vérification exécutée dans le thread de surveillance."""
        # Fréquence de vérification : la moitié du plus petit intervalle (au moins 0.2s)
        check_cadence = max(0.2, self.interval / 2)
        logger.info(f"Démarrage de la boucle de monitoring Heartbeat (cadence={check_cadence:.2f}s).")

        while not self._stop_event.is_set():
            try:
                self.check()
            except Exception as err:
                logger.error(f"Erreur durant la vérification du HeartbeatMonitor : {err}")

            self._stop_event.wait(check_cadence)

        logger.info("Boucle de monitoring Heartbeat arrêtée.")

    def start(self) -> None:
        """Démarre le thread d'arrière-plan de vérification des battements."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                logger.debug("Le HeartbeatMonitor est déjà démarré.")
                return

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._monitor_loop,
                name="HeartbeatMonitor-thread",
                daemon=True,
            )
            self._thread.start()
            logger.info("HeartbeatMonitor démarré.")

    def stop(self) -> None:
        """Arrête proprement le thread de surveillance."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=self.interval * 2)
            logger.info("HeartbeatMonitor arrêté.")

