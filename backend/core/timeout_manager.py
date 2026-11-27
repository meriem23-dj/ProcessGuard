"""
Gestionnaire de délais maximaux d'exécution (Section 6.2, F08).
Surveille en arrière-plan la durée de vie de chaque processus supervisé
et déclenche leur arrêt forcé dès que leur timeout configuré est dépassé.

Principe :
- Chaque processus peut déclarer un 'timeout' (secondes) dans sa configuration.
- TimeoutManager maintient un dict {id: deadline} calculé via time.monotonic().
- Un thread démon réveillé toutes les CHECK_INTERVAL secondes compare les deadlines.
- Si un processus dépasse son délai, ProcessManager.stop() est appelé et un événement
  TIMEOUT est publié dans EventQueue.

Garanties de concurrence :
- self._lock protège _deadlines mais n'est JAMAIS gardé pendant les opérations longues
  (stop, publication d'événements) pour éviter tout deadlock avec ProcessManager.
"""

from pathlib import Path
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import DEFAULT_STOP_GRACE_S, TIMEOUT
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("TimeoutManager")

# Intervalle de vérification (secondes) entre deux passages de la boucle
CHECK_INTERVAL = 0.5


class TimeoutManager:
    """
    Gestionnaire de timeouts de processus supervisés.
    Surveille en arrière-plan les délais maximaux d'exécution et arrête
    automatiquement les processus qui les dépassent.
    """

    def __init__(self, process_manager, events: Optional[EventQueue] = None):
        """
        Initialise le gestionnaire de timeouts.

        :param process_manager: Instance de ProcessManager pour déclencher les arrêts.
        :param events: File d'événements EventQueue pour publier les alertes de timeout.
        """
        # Registre {process_id -> (deadline_monotonic, timeout_seconds)}
        self._deadlines: Dict[str, Tuple[float, float]] = {}

        # Verrou de protection du registre (accès concurrent threads)
        self._lock = threading.Lock()

        # Événement de contrôle du thread de surveillance
        self._stop_event = threading.Event()

        # Références aux composants du système
        self._pm = process_manager
        self._events = events

        # Thread de surveillance (démon : termine automatiquement avec le programme)
        self._thread: Optional[threading.Thread] = None

    def register(self, id: str, seconds: float) -> None:
        """
        Enregistre un processus avec son délai maximal d'exécution.

        La deadline est calculée via time.monotonic() (horlouge monotone
        insensible aux ajustements système, contrairement à time.time()).

        :param id: Identifiant du processus.
        :param seconds: Durée maximale d'exécution autorisée (en secondes).
        """
        if seconds <= 0:
            logger.warning(f"Timeout ignoré pour '{id}' : la valeur {seconds}s doit être strictement positive.")
            return

        deadline = time.monotonic() + seconds
        with self._lock:
            self._deadlines[id] = (deadline, seconds)

        logger.debug(f"Timeout enregistré pour '{id}' : {seconds}s (deadline monotonic={deadline:.2f}).")

    def unregister(self, id: str) -> None:
        """
        Supprime le timeout d'un processus (ex: arrêt volontaire ou redémarrage).

        :param id: Identifiant du processus à désinscrire.
        """
        with self._lock:
            removed = self._deadlines.pop(id, None)

        if removed is not None:
            logger.debug(f"Timeout annulé pour '{id}'.")

    def expired(self) -> List[str]:
        """
        Retourne la liste des identifiants de processus dont le délai est dépassé.
        Lecture thread-safe sur une copie locale des deadlines.

        :return: Liste des identifiants expirés.
        """
        now = time.monotonic()
        # Copie locale pour éviter de tenir le verrou lors du traitement
        with self._lock:
            snapshot = dict(self._deadlines)

        return [id for id, (deadline, _) in snapshot.items() if now >= deadline]

    def _watch_loop(self) -> None:
        """
        Boucle de surveillance exécutée dans le thread démon.
        Réveillée toutes les CHECK_INTERVAL secondes.
        Le verrou n'est PAS tenu pendant les appels à stop() ni pendant
        la publication d'événements (opérations potentiellement bloquantes).
        """
        logger.info("Boucle de surveillance des timeouts démarrée.")

        while not self._stop_event.is_set():
            # Détection des processus expirés (libère le verrou immédiatement)
            expired_ids = self.expired()

            for id in expired_ids:
                # Lecture du timeout configuré pour le message de log
                with self._lock:
                    entry = self._deadlines.get(id)
                timeout_s = entry[1] if entry else 0.0

                logger.warning(
                    f"Timeout de {timeout_s:.1f}s dépassé pour le processus '{id}'. "
                    f"Déclenchement de l'arrêt forcé..."
                )

                # Désinscrire le processus AVANT l'arrêt pour éviter une double détection
                # Note : verrou relâché avant les opérations longues
                self.unregister(id)

                # Publication de l'événement TIMEOUT (hors verrou)
                if self._events:
                    self._events.publish(
                        TIMEOUT,
                        {"id": id, "timeout_s": timeout_s},
                    )

                # Arrêt du processus via ProcessManager (opération potentiellement longue)
                # Le verrou self._lock n'est PAS gardé ici pour éviter le deadlock
                try:
                    self._pm.stop(id, grace=DEFAULT_STOP_GRACE_S)
                except Exception as err:
                    logger.error(f"Erreur lors de l'arrêt du processus expiré '{id}' : {err}")

            # Attente jusqu'au prochain cycle (interruptible par _stop_event)
            self._stop_event.wait(timeout=CHECK_INTERVAL)

        logger.info("Boucle de surveillance des timeouts arrêtée.")

    def start(self) -> None:
        """
        Démarre le thread démon de surveillance des timeouts.
        Idempotent : sans effet si le thread est déjà actif.
        """
        if self._thread and self._thread.is_alive():
            logger.debug("Le thread de surveillance des timeouts est déjà actif.")
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._watch_loop,
            name="TimeoutManager-watcher",
            daemon=True,
        )
        self._thread.start()
        logger.info("TimeoutManager démarré.")

    def stop(self) -> None:
        """
        Arrête le thread de surveillance proprement.
        Signale la fin de boucle via _stop_event et attend la terminaison du thread.
        """
        logger.info("Arrêt du TimeoutManager demandé...")
        self._stop_event.set()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=CHECK_INTERVAL * 3)

        logger.info("TimeoutManager arrêté.")

