"""
Exceptions relatives à la configuration de ProcessGuard.
"""

class ConfigError(Exception):
    """Erreur de base pour la configuration."""
    pass

class ConfigNotFoundError(ConfigError):
    """Fichier de configuration inexistant."""
    pass

class ConfigValidationError(ConfigError):
    """Configuration invalide (structure, types, valeurs ou chemins manquants)."""
    pass

