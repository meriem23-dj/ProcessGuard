"""
Définition des états possibles des processus (Section 6.2, 7.4 et Annexe A.2).
Contrat partagé entre le moteur (Meriem) et l'API/Frontend (Hicham).
"""

from enum import Enum


class ProcessState(str, Enum):
    """
    États possibles d'un processus supervisé selon le cahier des charges.
    """
    PENDING = "PENDING"             # Configuré, pas encore lancé.
    STARTING = "STARTING"           # Lancement en cours.
    RUNNING = "RUNNING"             # En cours d'exécution et répond normalement.
    UNRESPONSIVE = "UNRESPONSIVE"   # Plus de heartbeat dans le délai prévu (F13).
    STOPPING = "STOPPING"           # Arrêt normal demandé, en attente de terminaison.
    STOPPED = "STOPPED"             # Arrêté volontairement.
    EXITED = "EXITED"               # Terminé de lui-même, code de retour enregistré (F07).
    FAILED = "FAILED"               # Terminé en erreur ou impossible à lancer.
    TIMED_OUT = "TIMED_OUT"         # Temps maximal dépassé (F08).
    RESTART_WAIT = "RESTART_WAIT"   # En attente avant un redémarrage (F11).
    SUSPENDED = "SUSPENDED"         # Suspendu pour analyse (SIGSTOP).
    BLOCKED = "BLOCKED"             # Lancement refusé (hors liste blanche) ou redémarrages suspendus (suspect).

    def is_active(self) -> bool:
        """Indique si le processus est actuellement vivant/actif dans l'OS."""
        return self in (
            ProcessState.STARTING,
            ProcessState.RUNNING,
            ProcessState.UNRESPONSIVE,
            ProcessState.STOPPING,
            ProcessState.SUSPENDED
        )

    def is_terminal(self) -> bool:
        """Indique si le processus a terminé son cycle."""
        return self in (
            ProcessState.STOPPED,
            ProcessState.EXITED,
            ProcessState.FAILED,
            ProcessState.TIMED_OUT,
            ProcessState.BLOCKED
        )

 