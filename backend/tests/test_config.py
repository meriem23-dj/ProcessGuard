"""
Tests unitaires pour le chargement et la validation de la configuration (T01, T02).
"""

import json
import os
from pathlib import Path
import sys
from backend.config import ConfigNotFoundError, ConfigValidationError
from backend.config.config_loader import load_config
from backend.config.config_validator import validate_config


def test_t01_example_config_file():
    """T01 - Chargement réussi du fichier processes.example.json."""
    example_path = Path("config/processes.example.json")
    assert example_path.exists(), "Le fichier config/processes.example.json doit exister."
    loaded = load_config(example_path)
    assert "supervisor" in loaded
    assert "processes" in loaded
    assert len(loaded["processes"]) == 2
    assert loaded["processes"][0]["id"] == "app1"
    assert loaded["processes"][1]["id"] == "app2"


def test_t02_file_not_found():
    """T02 - Erreur explicite si fichier introuvable."""
    try:
        load_config("non_existent_file.json")
        assert False, "Devrait lever ConfigNotFoundError"
    except ConfigNotFoundError as e:
        assert "introuvable" in str(e)


def test_t02_invalid_json_syntax(tmp_path):
    """T02 - Erreur de syntaxe JSON."""
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{ 'invalid': json }", encoding="utf-8")
    try:
        load_config(bad_file)
        assert False, "Devrait lever ConfigValidationError"
    except ConfigValidationError as e:
        assert "Erreur de syntaxe JSON" in str(e)


def test_t02_invalid_args_shell_forbidden():
    """T02 - Refuse une chaîne au lieu d'une liste (interdiction de shell=True)."""
    bad_cfg = {
        "supervisor": {"check_interval": 2},
        "processes": [
            {
                "id": "app-test",
                "name": "App Test",
                "executable": "/usr/bin/python3",
                "args": "script.py --arg 1"  # Doit être une liste !
            }
        ]
    }
    try:
        validate_config(bad_cfg)
        assert False, "Devrait lever ConfigValidationError"
    except ConfigValidationError as e:
        assert "shell=True interdit" in str(e)


def test_t02_duplicate_id():
    """T02 - Refuse les identifiants dupliqués."""
    bad_cfg = {
        "supervisor": {"check_interval": 2},
        "processes": [
            {"id": "app1", "name": "App 1", "executable": "/bin/echo", "args": []},
            {"id": "app1", "name": "App 1 Bis", "executable": "/bin/echo", "args": []}
        ]
    }
    try:
        validate_config(bad_cfg)
        assert False, "Devrait lever ConfigValidationError"
    except ConfigValidationError as e:
        assert "dupliqué" in str(e)


def test_t02_duplicate_name():
    """T02 - Refuse les noms de processus dupliqués même avec des IDs distincts."""
    bad_cfg = {
        "supervisor": {"check_interval": 2},
        "processes": [
            {"id": "app1", "name": "Serveur Web", "executable": sys.executable, "args": []},
            {"id": "app2", "name": "Serveur Web", "executable": sys.executable, "args": []}
        ]
    }
    try:
        validate_config(bad_cfg)
        assert False, "Devrait lever ConfigValidationError pour les noms dupliqués"
    except ConfigValidationError as e:
        assert "Serveur Web" in str(e)
        assert "dupliqué" in str(e)


def test_t02_grouped_errors():
    """T02 - Vérifie que toutes les erreurs sont collectées et listées ensemble."""
    bad_cfg = {
        "supervisor": {"check_interval": -5},  # Erreur 1 : check_interval <= 0
        "processes": [
            {
                "id": "app1",
                "name": "App 1",
                "executable": sys.executable,
                "args": "bad_args_string",      # Erreur 2 : args non-liste
                "timeout": -10                  # Erreur 3 : timeout négatif
            }
        ]
    }
    try:
        validate_config(bad_cfg)
        assert False, "Devrait lever ConfigValidationError avec plusieurs erreurs"
    except ConfigValidationError as e:
        msg = str(e)
        assert "erreur(s) de validation" in msg
        assert "check_interval" in msg
        assert "shell=True interdit" in msg
        assert "timeout" in msg


def test_t02_executable_existence_and_permissions(tmp_path):
    """T02 - Contrôle d'existence et de droits d'exécution sur les binaires avec check_paths=True."""
    # 1. Test exécutable inexistant
    bad_cfg_missing = {
        "supervisor": {"check_interval": 2},
        "processes": [
            {
                "id": "app-missing",
                "name": "App Missing",
                "executable": str(tmp_path / "non_existent_binary_xyz"),
                "args": []
            }
        ]
    }
    try:
        validate_config(bad_cfg_missing, check_paths=True)
        assert False, "Devrait refuser un exécutable inexistant"
    except ConfigValidationError as e:
        assert "n'existe pas" in str(e)

    # 2. Test exécutable existant valide (Python courant)
    valid_cfg = {
        "supervisor": {"check_interval": 2},
        "processes": [
            {
                "id": "app-valid",
                "name": "App Valid",
                "executable": sys.executable,
                "args": ["-c", "print('hello')"]
            }
        ]
    }
    validated = validate_config(valid_cfg, check_paths=True)
    assert validated["processes"][0]["id"] == "app-valid"


def test_t03_restart_policy_section_validation():
    """Vérifie la validation de la section restart_policy au niveau racine et par processus."""
    cfg = {
        "supervisor": {"check_interval": 2},
        "restart_policy": {
            "enabled": True,
            "max_restarts": 3,
            "restart_delay": 2
        },
        "processes": [
            {
                "id": "app-restart-test",
                "name": "App Restart Test",
                "executable": sys.executable,
                "args": ["-c", "pass"],
                "restart_policy": {
                    "enabled": True,
                    "max_restarts": 3,
                    "restart_delay": 2
                }
            }
        ]
    }
    validated = validate_config(cfg, check_paths=True)
    assert validated["restart_policy"]["max_restarts"] == 3
    assert validated["restart_policy"]["restart_delay"] == 2
