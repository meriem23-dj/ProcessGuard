"""
Tests unitaires pour TimeoutManager (Section 6.2, F08).
Vérifie l'enregistrement des délais maximaux, la détection des expirations,
l'arrêt forcé automatique des processus dépassés et la publication de l'événement TIMEOUT.
"""

import os
from pathlib import Path
import sys
import time
from unittest.mock import MagicMock
import pytest

from backend.core.process_manager import ProcessManager
from backend.core.process_state import ProcessState
from backend.core.timeout_manager import TimeoutManager
from backend.utils.constants import TIMEOUT
from backend.utils.event_queue import EventQueue


@pytest.fixture
def test_setup():
    events = EventQueue()
    pm = ProcessManager(events=events)
    tm = TimeoutManager(process_manager=pm, events=events)
    yield pm, tm, events
    tm.stop()
    pm.shutdown_all(grace=1.0)


def test_register_and_unregister(test_setup):
    """Vérifie l'enregistrement, le rejet des valeurs non positives et la désinscription."""
    _, tm, _ = test_setup

    # Enregistrement valide
    tm.register("app_test", seconds=10.0)
    assert "app_test" in tm._deadlines

    # Valeur non positive ignorée
    tm.register("app_invalid", seconds=0)
    assert "app_invalid" not in tm._deadlines
    tm.register("app_negative", seconds=-5.0)
    assert "app_negative" not in tm._deadlines

    # Désinscription
    tm.unregister("app_test")
    assert "app_test" not in tm._deadlines


def test_expired_detection(test_setup):
    """Vérifie le calcul et la détection d'expiration des deadlines."""
    _, tm, _ = test_setup

    # Enregistrement d'un timeout très court et d'un long
    tm.register("app_quick", seconds=0.1)
    tm.register("app_long", seconds=100.0)

    # Immédiatement : rien n'est expiré
    assert "app_quick" not in tm.expired()
    assert "app_long" not in tm.expired()

    # Après délai : app_quick expire, app_long reste actif
    time.sleep(0.2)
    expired_list = tm.expired()
    assert "app_quick" in expired_list
    assert "app_long" not in expired_list


def test_timeout_stops_process_and_publishes_event(test_setup):
    """
    Vérifie qu'un processus dépassant son délai est automatiquement arrêté
    par le thread de surveillance et qu'un événement TIMEOUT est publié.
    """
    pm, tm, events = test_setup
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"

    cfg = {
        "id": "app_sleep_timeout",
        "name": "Sleep Timeout Test",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }
    record = pm.start(cfg)
    assert record.state == ProcessState.RUNNING

    # Démarrage du TimeoutManager avec timeout de 0.6s
    tm.start()
    tm.register("app_sleep_timeout", seconds=0.6)

    # Attente que le TimeoutManager détecte l'expiration et arrête le processus
    deadline = time.time() + 4.0
    while time.time() < deadline:
        if record.is_terminal():
            break
        time.sleep(0.2)

    assert record.is_terminal() is True

    # Vérification de l'événement TIMEOUT dans EventQueue
    drained = events.drain()
    timeout_events = [e for e in drained if e["type"] == TIMEOUT]
    assert len(timeout_events) >= 1
    assert timeout_events[0]["data"]["id"] == "app_sleep_timeout"
    assert timeout_events[0]["data"]["timeout_s"] == 0.6


def test_timeout_watcher_lifecycle(test_setup):
    """Vérifie le démarrage et l'arrêt propre du thread démon."""
    _, tm, _ = test_setup

    # Démarrage
    tm.start()
    assert tm._thread is not None
    assert tm._thread.is_alive()

    # Appel start() idempotent
    tm.start()
    assert tm._thread.is_alive()

    # Arrêt
    tm.stop()
    assert not tm._thread.is_alive()

