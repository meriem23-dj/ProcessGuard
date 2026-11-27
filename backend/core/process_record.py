"""
Modèle d'enregistrement des métadonnées d'un processus (Section 6.2, 7.4).
Représente l'état en mémoire d'un processus supervisé par ProcessGuard.
"""

from dataclasses import dataclass, field
from datetime import datetime
import signal
from typing import Any, Dict, List, Optional

from backend.core.process_state import ProcessState


@dataclass
class ProcessRecord:
    """
    Enregistrement décrivant un processus supervisé, son état courant,
    ses attributs système et son cycle de vie.
    """
    id: str
    name: str
    executable: str = ""
    args: List[str] = field(default_factory=list)
    pid: Optional[int] = None
    state: ProcessState = ProcessState.PENDING
    created_at: Optional[datetime] = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    stopped_at: Optional[datetime] = None
    return_code: Optional[int] = None
    restart_count: int = 0
    working_directory: Optional[str] = None

    def interpret_return_code(self) -> Optional[str]:
        """
        Interprète le code de retour du processus.
        Sous Unix / POSIX, un code de retour négatif (-N) indique que le processus
        a été interrompu par le signal N (ex: -15 -> SIGTERM, -9 -> SIGKILL, -2 -> SIGINT).

        :return: Le nom du signal pour un code négatif, 'SUCCESS' pour 0,
                 'EXITED (code)' pour un code positif, ou None si non terminé.
        """
        if self.return_code is None:
            return None

        # Code négatif : processus tué par un signal
        if self.return_code < 0:
            sig_num = -self.return_code
            try:
                return signal.Signals(sig_num).name
            except (ValueError, AttributeError):
                # Fallback pour correspondances POSIX usuelles
                known_signals = {
                    1: "SIGHUP",
                    2: "SIGINT",
                    3: "SIGQUIT",
                    6: "SIGABRT",
                    9: "SIGKILL",
                    11: "SIGSEGV",
                    14: "SIGALRM",
                    15: "SIGTERM",
                    18: "SIGCONT",
                    19: "SIGSTOP",
                }
                return known_signals.get(sig_num, f"SIG_{sig_num}")

        if self.return_code == 0:
            return "SUCCESS"

        return f"EXITED ({self.return_code})"

    def to_dict(self) -> Dict[str, Any]:
        """
        Transforme l'enregistrement en un dictionnaire directement compatible JSON.
        Garantit que :
        - Les énumérations d'état (ProcessState) sont converties en chaînes (ex: "RUNNING").
        - Les dates (datetime) sont formatées en chaînes normalisées ISO 8601.
        - Le signal d'arrêt éventuel est interprété.

        :return: Dictionnaire contenant toutes les informations du processus.
        """
        # Représentation chaîne de l'état
        state_str = self.state.value if isinstance(self.state, ProcessState) else str(self.state)

        # Formatage ISO 8601 pour les dates
        created_str = self.created_at.isoformat() if isinstance(self.created_at, datetime) else self.created_at
        started_str = self.started_at.isoformat() if isinstance(self.started_at, datetime) else self.started_at
        stopped_str = self.stopped_at.isoformat() if isinstance(self.stopped_at, datetime) else self.stopped_at

        return {
            "id": self.id,
            "name": self.name,
            "executable": self.executable,
            "args": list(self.args),
            "pid": self.pid,
            "state": state_str,
            "created_at": created_str,
            "started_at": started_str,
            "stopped_at": stopped_str,
            "return_code": self.return_code,
            "exit_signal": self.interpret_return_code() if (self.return_code is not None and self.return_code < 0) else None,
            "restart_count": self.restart_count,
            "working_directory": self.working_directory,
        }

    def is_active(self) -> bool:
        """Indique si le processus est actif d'après son état courant."""
        return self.state.is_active()

    def is_terminal(self) -> bool:
        """Indique si le processus a terminé son cycle de vie."""
        return self.state.is_terminal()

