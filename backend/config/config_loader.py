"""
Module de chargement de la configuration JSON (F01).
Lit et parse le fichier JSON de configuration puis le valide.
"""

import json
from pathlib import Path
from typing import Any, Dict, Union
from backend.config import ConfigError, ConfigNotFoundError, ConfigValidationError
from backend.config.config_validator import validate_config


def load_config(file_path: Union[str, Path], check_paths: bool = False) -> Dict[str, Any]:
    """
    Charge et valide un fichier de configuration JSON.

    :param file_path: Chemin du fichier JSON (str ou Path).
    :param check_paths: Si True, valide également l'existence des chemins spécifiés.
    :return: Dictionnaire représentant la configuration validée.
    :raises ConfigNotFoundError: Si le fichier est introuvable.
    :raises ConfigValidationError: Si le JSON est malformé ou ne respecte pas le schéma.
    """
    path = Path(file_path)

    if not path.is_file():
        raise ConfigNotFoundError(f"Le fichier de configuration spécifié est introuvable : {path}")

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as err:
        raise ConfigValidationError(f"Erreur de syntaxe JSON dans le fichier {path} : {err}") from err
    except Exception as err:
        raise ConfigError(f"Erreur inattendue lors de la lecture de {path} : {err}") from err

    # Validation selon le cahier des charges (F02)
    return validate_config(data, check_paths=check_paths)

