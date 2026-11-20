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


if __name__ == "__main__":
    import subprocess

    from backend.core.output_collector import OutputCollector
    from backend.core.process_manager import ProcessManager
    from backend.utils.logger import setup_logging

    setup_logging(level=10)
    print("=== Test du TimeoutManager ===")
    exp_dir = ROOT_DIR / "experiments"

    events = EventQueue()
    pm = ProcessManager(events=events)
    tm = TimeoutManager(pm, events=events)
    tm.start()

    # 1. Test d'expiration automatique : processus de 10s avec timeout de 2s
    print("\n--- 1. Test expiration automatique (timeout=2s, processus=10s) ---")
    cfg = {
        "id": "app_timeout_test",
        "name": "App Timeout Test",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }
    record = pm.start(cfg)
    print(f"[OK] Processus lancé : PID={record.pid}")

    # Enregistrement du timeout de 2 secondes
    tm.register("app_timeout_test", seconds=2.0)
    print("[OK] Timeout de 2s enregistré. Attente de l'expiration...")

    # Attente que le TimeoutManager déclenche l'arrêt automatique
    deadline = time.time() + 6.0
    while time.time() < deadline:
        if record.state.is_terminal():
            break
        time.sleep(0.2)

    print(f"[OK] État du processus après expiration : {record.state.value}")
    assert record.state.is_terminal(), "Le processus doit être arrêté après expiration du timeout"

    # 2. Test de l'annulation du timeout (unregister)
    print("\n--- 2. Test annulation du timeout (unregister avant expiration) ---")
    cfg2 = {
        "id": "app_cancel_test",
        "name": "App Cancel Test",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "5"],
    }
    record2 = pm.start(cfg2)
    tm.register("app_cancel_test", seconds=2.0)
    time.sleep(0.5)
    tm.unregister("app_cancel_test")  # Annulation avant expiration
    time.sleep(2.0)  # Attente au-delà du timeout

    # Le processus doit encore être actif car le timeout a été annulé
    assert record2.is_active(), "Le processus doit rester actif après annulation du timeout"
    print(f"[OK] Processus toujours actif après annulation du timeout : {record2.state.value}")
    pm.stop("app_cancel_test", grace=1.0)

    # 3. Test de la détection des expirations via expired()
    print("\n--- 3. Test de la méthode expired() ---")
    tm.register("proc_alpha", 0.1)
    tm.register("proc_beta", 100.0)
    time.sleep(0.3)
    exps = tm.expired()
    assert "proc_alpha" in exps, "proc_alpha doit être expiré"
    assert "proc_beta" not in exps, "proc_beta ne doit pas encore être expiré"
    print(f"[OK] expired() retourne correctement : {exps}")
    tm.unregister("proc_alpha")
    tm.unregister("proc_beta")

    # 4. Vérification des événements publiés
    drained = events.drain()
    timeout_events = [e for e in drained if e["type"] == TIMEOUT]
    print(f"\n[OK] Événements TIMEOUT publiés : {len(timeout_events)}")
    for ev in timeout_events:
        print(f"     -> TIMEOUT : {ev['data']}")
    assert len(timeout_events) >= 1, "Au moins un événement TIMEOUT doit avoir été publié"

    # 5. Arrêt propre du TimeoutManager
    tm.stop()
    print("\n[SUCCÈS] Tous les tests du TimeoutManager sont validés avec succès !")
