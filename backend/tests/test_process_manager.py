"""
Tests unitaires pour le gestionnaire de processus (ProcessManager).
Valide le cycle de vie, la thread-safety, la capture d'identité et l'escalade d'arrêt.
"""

from pathlib import Path
import sys
import time
import pytest

from backend.core.process_manager import ProcessManager
from backend.core.process_state import ProcessState
from backend.utils.constants import PROCESS_STARTED, PROCESS_STOPPED
from backend.utils.event_queue import EventQueue


@pytest.fixture
def manager():
    events = EventQueue()
    pm = ProcessManager(events=events)
    return pm


def test_start_and_stop_clean(manager):
    """Vérifie le démarrage et l'arrêt propre d'un processus."""
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    cfg = {
        "id": "test_sleep",
        "name": "Test Sleep",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "5"],
    }

    record = manager.start(cfg)
    assert record.id == "test_sleep"
    assert record.pid is not None
    assert record.state == ProcessState.RUNNING
    assert record.is_active() is True

    # Vérification dans le registre
    assert manager.get("test_sleep") is not None
    assert len(manager.list_all()) == 1

    time.sleep(0.5)
    # Arrêt gracieux
    stopped = manager.stop("test_sleep", grace=2.0)
    assert stopped is True
    assert record.state == ProcessState.STOPPED
    assert record.stopped_at is not None


def test_shutdown_flag_blocks_start(manager):
    """Vérifie que l'indicateur d'arrêt global refuse les nouveaux démarrages."""
    manager.set_shutdown_flag(True)
    assert manager.is_shutting_down is True

    cfg = {
        "id": "should_fail",
        "name": "Should Fail",
        "executable": sys.executable,
        "args": ["-c", "print('hello')"],
    }
    with pytest.raises(RuntimeError) as exc_info:
        manager.start(cfg)
    assert "arrêt global" in str(exc_info.value)


def test_escalation_on_stubborn_process(manager):
    """Vérifie l'escalade vers SIGKILL sur un processus ignorant SIGTERM."""
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    cfg = {
        "id": "test_stubborn",
        "name": "Test Stubborn",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_ignore_sigterm.py"), "10"],
    }

    record = manager.start(cfg)
    time.sleep(0.5)

    # Arrêt forcé après 0.5s de grâce
    stopped = manager.stop("test_stubborn", grace=0.5)
    assert stopped is True
    assert record.state == ProcessState.STOPPED


def test_output_collector_integration(manager):
    """Vérifie que le OutputCollector capture correctement les lignes produites."""
    cfg = {
        "id": "test_output",
        "name": "Test Output",
        "executable": sys.executable,
        "args": ["-c", "import sys; print('stdout_data', flush=True); sys.stderr.write('stderr_data\\n')"],
    }

    record = manager.start(cfg)
    time.sleep(0.5)

    collector = manager.get_collector("test_output")
    assert collector is not None
    out_lines = collector.get_output("stdout")
    err_lines = collector.get_output("stderr")

    assert "stdout_data" in out_lines
    assert "stderr_data" in err_lines

    manager.stop("test_output", grace=1.0)

