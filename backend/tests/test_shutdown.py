"""
Tests unitaires pour le gestionnaire d'arrêt global (ShutdownManager).
Vérifie l'extinction coordonnée, le délai de grâce, l'escalade SIGKILL et le blocage des démarrages.
"""

from pathlib import Path
import sys
import time
import pytest

from backend.core.process_manager import ProcessManager
from backend.core.process_state import ProcessState
from backend.core.shutdown_manager import is_shutting_down, shutdown_all, shutdown_flag
from backend.utils.event_queue import EventQueue


@pytest.fixture
def manager():
    # Réinitialisation du drapeau pour chaque test
    shutdown_flag.clear()
    events = EventQueue()
    pm = ProcessManager(events=events)
    return pm


def test_shutdown_all_normal_processes(manager):
    """Vérifie l'arrêt propre simultané de processus normaux."""
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    cfg1 = {
        "id": "proc1",
        "name": "Proc 1",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }
    cfg2 = {
        "id": "proc2",
        "name": "Proc 2",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }

    manager.start(cfg1)
    manager.start(cfg2)
    assert len([r for r in manager.list_all() if r.is_active()]) == 2

    # Arrêt global
    success = shutdown_all(manager, grace=2.0)
    assert success is True
    assert is_shutting_down() is True

    # Vérification que tous les processus sont à l'état STOPPED
    for r in manager.list_all():
        assert r.state == ProcessState.STOPPED
        assert r.is_active() is False


def test_shutdown_all_with_stubborn_process(manager):
    """Vérifie l'escalade vers SIGKILL lors d'un arrêt global avec un processus récalcitrant."""
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    cfg = {
        "id": "proc_rebel",
        "name": "Proc Rebel",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_ignore_sigterm.py"), "20"],
    }

    manager.start(cfg)
    time.sleep(0.5)

    # Arrêt avec court délai de grâce (0.5s) pour forcer l'escalade SIGKILL
    success = shutdown_all(manager, grace=0.5)
    assert success is True
    assert len([r for r in manager.list_all() if r.is_active()]) == 0


def test_shutdown_all_with_children(manager):
    """Vérifie l'arrêt de groupe d'un processus ayant engendré des enfants."""
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    cfg = {
        "id": "proc_fork",
        "name": "Proc Fork",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_fork_children.py"), "2", "10"],
    }

    manager.start(cfg)
    time.sleep(1.0)

    success = shutdown_all(manager, grace=1.0)
    assert success is True
    assert len([r for r in manager.list_all() if r.is_active()]) == 0


def test_shutdown_blocks_new_processes(manager):
    """Vérifie qu'aucun nouveau processus ne peut être démarré après shutdown_all."""
    shutdown_all(manager, grace=1.0)
    assert is_shutting_down() is True

    cfg = {
        "id": "proc_blocked",
        "name": "Proc Blocked",
        "executable": sys.executable,
        "args": ["-c", "print('hello')"],
    }

    with pytest.raises(RuntimeError) as exc_info:
        manager.start(cfg)
    assert "arrêt global" in str(exc_info.value)

