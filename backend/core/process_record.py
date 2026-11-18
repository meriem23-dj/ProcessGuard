"""
Modèle d'enregistrement des métadonnées d'un processus (Section 6.2, 7.4).
Représente l'état en mémoire d'un processus supervisé par ProcessGuard.
"""

from dataclasses import dataclass, field
from datetime import datetime
import json
import signal
import sys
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


if __name__ == "__main__":
    print("=== Test de ProcessRecord ===")

    # 1. Création d'une instance avec valeurs initiales
    record = ProcessRecord(
        id="app1",
        name="Application Test",
        executable="/usr/bin/python3",
        args=["worker.py", "--verbose"],
        working_directory="/home/kali/project",
    )
    print(f"[OK] Record initialisé : {record.id} - État: {record.state.value}")

    # 2. Simulation de démarrage
    record.pid = 4512
    record.state = ProcessState.RUNNING
    record.started_at = datetime.now()
    assert record.is_active() is True
    print(f"[OK] Processus démarré : PID={record.pid}, is_active={record.is_active()}")

    # 3. Test de traduction des codes de retour négatifs (signaux)
    record.return_code = -15
    print(f"[OK] Code -15 interprété : {record.interpret_return_code()} (attendu: SIGTERM)")
    assert record.interpret_return_code() == "SIGTERM"

    record.return_code = -9
    print(f"[OK] Code -9 interprété : {record.interpret_return_code()} (attendu: SIGKILL)")
    assert record.interpret_return_code() == "SIGKILL"

    record.return_code = -2
    print(f"[OK] Code -2 interprété : {record.interpret_return_code()} (attendu: SIGINT)")
    assert record.interpret_return_code() == "SIGINT"

    record.return_code = 0
    print(f"[OK] Code 0 interprété : {record.interpret_return_code()} (attendu: SUCCESS)")
    assert record.interpret_return_code() == "SUCCESS"

    # 4. Simulation d'arrêt et sérialisation to_dict()
    record.state = ProcessState.STOPPED
    record.stopped_at = datetime.now()
    record.return_code = -15

    data_dict = record.to_dict()
    print(f"\n[OK] Dictionnaire généré par to_dict() :\n{data_dict}")

    # Vérification compatibilité JSON stricte
    json_output = json.dumps(data_dict, indent=2)
    print(f"\n[OK] JSON sérialisé avec succès :\n{json_output}")

    # Vérifications des types dans le dictionnaire
    assert isinstance(data_dict["state"], str)
    assert data_dict["state"] == "STOPPED"
    assert isinstance(data_dict["created_at"], str)
    assert isinstance(data_dict["started_at"], str)
    assert isinstance(data_dict["stopped_at"], str)
    assert data_dict["exit_signal"] == "SIGTERM"
    print("\n[SUCCÈS] Tous les tests de ProcessRecord sont validés !")