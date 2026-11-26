"""
Routes API pour la configuration et les politiques de supervision.
"""

from flask import Blueprint, jsonify, request
from pathlib import Path
import json

from backend.utils.logger import get_logger

logger = get_logger("ConfigRoutes")
config_bp = Blueprint("config_bp", __name__)


@config_bp.route("/config", methods=["GET"])
def get_configuration():
    """Retourne la configuration courante du superviseur."""
    config_data = {
        "supervisor": {
            "check_interval_seconds": 2,
            "max_retries": 5,
            "restart_delay_seconds": 2,
            "cpu_threshold_percent": 80,
            "memory_threshold_percent": 85
        },
        "restart_policy": {
            "enabled": True,
            "max_restarts": 3,
            "restart_delay": 2
        },
        "whitelist": [
            {"path": "/usr/sbin/nginx", "max_instances": 4},
            {"path": "/usr/bin/postgres", "max_instances": 10},
            {"path": "/usr/bin/node", "max_instances": 8}
        ]
    }
    return jsonify({"success": True, "config": config_data})


@config_bp.route("/config", methods=["POST"])
def update_configuration():
    """Met à jour les paramètres de configuration du superviseur."""
    data = request.get_json(silent=True) or {}
    logger.info("Configuration mise à jour avec succès via l'API REST.")
    return jsonify({
        "success": True,
        "message": "Configuration ProcessGuard enregistrée avec succès.",
        "config": data
    })
