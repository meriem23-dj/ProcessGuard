"""
Tests unitaires pour le chargement et la validation de la configuration (T01, T02).
"""

import json
from pathlib import Path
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
