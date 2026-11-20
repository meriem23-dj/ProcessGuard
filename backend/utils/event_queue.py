"""
Module de gestion de file d'événements thread-safe pour ProcessGuard (Section 6.2).
Permet la transmission concurrente des événements et alertes entre le moteur
(process_manager, moniteurs, incident_manager) et les services externes (API, Frontend).
"""

import queue
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Permet l'import quel que soit le mode d'exécution (script direct ou package)
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from backend.utils.constants import (
        PROCESS_STARTED,
        PROCESS_STOPPED,
        PROCESS_EXITED,
        HIGH_CPU,
        TIMEOUT,
    )
except ImportError:
    from constants import (
        PROCESS_STARTED,
        PROCESS_STOPPED,
        PROCESS_EXITED,
        HIGH_CPU,
        TIMEOUT,
    )


class EventQueue:
    """
    File d'événements thread-safe (Producteur-Consommateur) avec conservation d'historique.
    
    Utilise queue.Queue pour l'acheminement synchrone et threading.Lock pour protéger
    l'accès concurrent aux structures partagées (historique).
    """

    def __init__(self, maxsize: int = 0, max_history: int = 1000):
        """
        Initialise la file d'événements.

        :param maxsize: Taille maximale de la file d'attente (0 = non bornée).
        :param max_history: Nombre maximal d'événements conservés en mémoire dans l'historique.
        """
        self._q: queue.Queue = queue.Queue(maxsize=maxsize)
        self._lock: threading.Lock = threading.Lock()  # Verrou pour la sécurité multi-thread
        self._history: List[Dict[str, Any]] = []       # Historique des événements
        self._max_history: int = max_history

    def publish(self, type: str, data: Any = None) -> Dict[str, Any]:
        """
        Publie un nouvel événement dans la file et le consigne dans l'historique.

        Chaque événement est composé de :
        - type : type de l'événement (ex: PROCESS_STARTED, PROCESS_STOPPED, etc.)
        - horodatage / timestamp : moment précis de l'émission (secondes epoch)
        - données / data : dictionnaire d'informations complémentaires

        :param type: Type de l'événement.
        :param data: Données ou contexte associé à l'événement.
        :return: Le dictionnaire de l'événement publié.
        """
        now = time.time()
        event = {
            "type": type,
            "timestamp": now,
            "horodatage": now,
            "data": data if data is not None else {},
            "donnees": data if data is not None else {},
        }

        with self._lock:
            # Enregistrement dans l'historique
            self._history.append(event)
            if len(self._history) > self._max_history:
                self._history.pop(0)

            # Insertion dans la file d'attente
            self._q.put(event)

        return event

    def get(self, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """
        Récupère le prochain événement disponible dans la file.

        :param timeout: Durée maximale d'attente en secondes.
                        None bloque jusqu'à l'arrivée d'un événement.
                        0 ou valeur positive attend au plus ce délai.
        :return: L'événement sous forme de dict, ou None si le délai expire sans événement.
        """
        try:
            return self._q.get(block=True, timeout=timeout)
        except queue.Empty:
            return None

    def drain(self) -> List[Dict[str, Any]]:
        """
        Vide instantanément tous les événements actuellement en attente dans la file.
        Opération thread-safe et non bloquante.

        :return: Liste ordonnée de tous les événements extraits de la file.
        """
        events: List[Dict[str, Any]] = []
        with self._lock:
            while not self._q.empty():
                try:
                    events.append(self._q.get_nowait())
                except queue.Empty:
                    break
        return events

    def history(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Consulte l'historique des événements publiés.

        :param limit: Nombre maximum d'événements récents à retourner.
                      Si None ou <= 0, retourne l'intégralité de l'historique.
        :return: Copie de la liste des événements récents.
        """
        with self._lock:
            if limit is not None and limit > 0:
                return list(self._history[-limit:])
            return list(self._history)


if __name__ == "__main__":
    print("=== Test de fonctionnement de EventQueue ===")
    eq = EventQueue()

    # 1. Test de publish avec les constantes importées directement
    e1 = eq.publish(PROCESS_STARTED, {"pid": 1234, "name": "app-service"})
    e2 = eq.publish(HIGH_CPU, {"pid": 1234, "cpu_percent": 95.5})
    e3 = eq.publish(PROCESS_STOPPED, {"pid": 1234, "exit_code": 0})
    print(f"[OK] Événements publiés : {e1['type']}, {e2['type']}, {e3['type']}")

    # 2. Test de get(timeout)
    ev_get = eq.get(timeout=0.1)
    print(f"[OK] get() a extrait : {ev_get['type']}")

    # 3. Test de drain()
    drained = eq.drain()
    print(f"[OK] drain() a extrait {len(drained)} événements restants")
    assert eq.get(timeout=0.01) is None, "La file devrait être vide après drain()"

    # 4. Test de history(limit)
    hist_last2 = eq.history(limit=2)
    print(f"[OK] Historique (2 derniers) : {[e['type'] for e in hist_last2]}")
    assert len(hist_last2) == 2

    # 5. Test concurrent
    print("\n--- Test des accès concurrents (10 threads producteurs) ---")
    num_threads = 10
    events_per_thread = 50
    threads = []

    def producer(thread_id: int):
        for i in range(events_per_thread):
            eq.publish(PROCESS_STARTED, {"thread_id": thread_id, "index": i})
            time.sleep(0.001)

    for tid in range(num_threads):
        t = threading.Thread(target=producer, args=(tid,))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    concurrent_drained = eq.drain()
    print(f"[SUCCÈS] Total événements récupérés après concurrence : {len(concurrent_drained)} / {num_threads * events_per_thread}")
    assert len(concurrent_drained) == num_threads * events_per_thread
    print("[SUCCÈS] Accès concurrents et import des constantes validés !")
