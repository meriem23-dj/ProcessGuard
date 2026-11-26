"""
Tests unitaires pour la politique de redémarrage (RestartPolicy).
Vérifie la détection d'échec, les plafonds de tentatives, les calculs de délais et l'anti-flapping.
"""

import time
import pytest
from backend.core.restart_policy import RestartPolicy


def test_initial_state():
    """Vérifie l'initialisation avec les valeurs par défaut."""
    policy = RestartPolicy(max_restarts=3, delay=2.0)
    assert policy.max_restarts == 3
    assert policy.delay == 2.0
    assert policy.restart_count == 0
    assert policy.enabled is True


def test_should_restart_normal_exit():
    """Un code retour normal (0 ou None) ne doit pas déclencher de redémarrage."""
    policy = RestartPolicy(max_restarts=3, delay=1.0)
    assert policy.should_restart(return_code=0) is False
    assert policy.should_restart(return_code=None) is False


def test_should_restart_on_failure_and_limits():
    """Vérifie le déclenchement sur code d'erreur et le refus au-delà de la limite."""
    policy = RestartPolicy(max_restarts=2, delay=1.0)

    # 1ère tentative (count = 0)
    assert policy.should_restart(return_code=1) is True
    policy.record_restart()
    assert policy.restart_count == 1

    # 2ème tentative (count = 1)
    assert policy.should_restart(return_code=1) is True
    policy.record_restart()
    assert policy.restart_count == 2

    # 3ème tentative (count = 2 >= max_restarts) -> Refus
    assert policy.should_restart(return_code=1) is False
    assert policy.should_restart(return_code=-15) is False


def test_next_delay_calculation():
    """Vérifie le calcul des délais fixes et avec backoff exponentiel."""
    # Délai fixe
    fixed_policy = RestartPolicy(max_restarts=3, delay=2.5, backoff=1.0)
    assert fixed_policy.next_delay(count=0) == 2.5
    assert fixed_policy.next_delay(count=1) == 2.5
    assert fixed_policy.next_delay(count=2) == 2.5

    # Délai avec backoff x2 et plafond
    backoff_policy = RestartPolicy(max_restarts=5, delay=1.0, backoff=2.0, max_delay=5.0)
    assert backoff_policy.next_delay(count=0) == 1.0
    assert backoff_policy.next_delay(count=1) == 2.0
    assert backoff_policy.next_delay(count=2) == 4.0
    assert backoff_policy.next_delay(count=3) == 5.0  # Plafonné à 5.0 au lieu de 8.0


def test_count_in_window_and_anti_flapping():
    """Vérifie le comptage en fenêtre glissante et le blocage anti-flapping."""
    policy = RestartPolicy(
        max_restarts=10,
        delay=1.0,
        window_seconds=10.0,
        max_in_window=2,
    )
    now = time.time()
    # 1er redémarrage il y a 15s (hors fenêtre)
    policy.record_restart(timestamp=now - 15)
    # 2ème redémarrage il y a 5s (dans fenêtre)
    policy.record_restart(timestamp=now - 5)

    assert policy.count_in_window(seconds=10.0, now=now) == 1
    assert policy.should_restart(return_code=1) is True

    # 3ème redémarrage à l'instant présent (dans fenêtre)
    policy.record_restart(timestamp=now)
    assert policy.count_in_window(seconds=10.0, now=now) == 2

    # max_in_window atteint (2) -> Refus
    assert policy.should_restart(return_code=1) is False


def test_disabled_policy():
    """Vérifie qu'une politique désactivée refuse tout redémarrage."""
    policy = RestartPolicy(max_restarts=5, delay=1.0, enabled=False)
    assert policy.should_restart(return_code=1) is False


def test_reset():
    """Vérifie la remise à zéro de l'historique."""
    policy = RestartPolicy(max_restarts=3, delay=1.0)
    policy.record_restart()
    policy.record_restart()
    assert policy.restart_count == 2
    policy.reset()
    assert policy.restart_count == 0
    assert policy.should_restart(return_code=1) is True


def test_restart_policy_from_dict_and_alias():
    """Vérifie l'instanciation de RestartPolicy depuis un dictionnaire de configuration."""
    cfg = {
        "restart_policy": {
            "enabled": True,
            "max_restarts": 3,
            "restart_delay": 2
        }
    }
    pol = RestartPolicy.from_dict(cfg)
    assert pol.enabled is True
    assert pol.max_restarts == 3
    assert pol.delay == 2.0
    assert pol.restart_delay == 2.0

