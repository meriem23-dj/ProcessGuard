"""
Package API REST pour ProcessGuard.
Fournit les blueprints de processus, métriques, sécurité, configuration et logs.
"""

from backend.api.config_routes import config_bp
from backend.api.log_routes import log_bp
from backend.api.monitoring_routes import monitoring_bp
from backend.api.process_routes import process_bp
from backend.api.security_routes import security_bp

__all__ = [
    "config_bp",
    "log_bp",
    "monitoring_bp",
    "process_bp",
    "security_bp",
]
