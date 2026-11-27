"""
File d'événements thread-safe pour ProcessGuard.
Permet la transmission concurrente des événements et alertes entre le moteur
(ProcessManager, moniteurs, IncidentManager) et l'API / interface.
"""

import queue
import threading
import time
from typing import Any, Dict, List, Optional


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

        Chaque événement contient :
        - type : type de l'événement (ex: PROCESS_STARTED, PROCESS_STOPPED)
        - timestamp : moment d'émission (secondes epoch)
        - data : dictionnaire d'informations complémentaires

        :param type: Type de l'événement.
        :param data: Données ou contexte associé à l'événement.
        :return: Le dictionnaire de l'événement publié.
        """
        now = time.time()
        payload = data if data is not None else {}
        event = {
            "type": type,
            "timestamp": now,
            "data": payload,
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

