"""
Application principale Flask REST API pour ProcessGuard (Section 6.2).
Point d'entrée du serveur backend permettant l'interconnexion complète
avec l'interface Electron et le tableau de bord de supervision.
"""

import os
from pathlib import Path
import sys

from flask import Flask, jsonify

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.api.config_routes import config_bp
from backend.api.log_routes import log_bp
from backend.api.monitoring_routes import monitoring_bp
from backend.api.process_routes import process_bp
from backend.api.security_routes import security_bp
import logging
from backend.services.supervisor_service import get_supervisor
from backend.utils.logger import get_logger, setup_logging

setup_logging()
logging.getLogger("werkzeug").setLevel(logging.ERROR)
logger = get_logger("ProcessGuardAPI")


def create_app(test_config=None) -> Flask:
    """
    Factory d'application Flask pour ProcessGuard.
    Configure les routes, le CORS pour Electron et initialise le superviseur.
    """
    app = Flask(__name__)

    if test_config:
        app.config.update(test_config)

    # Initialisation du superviseur
    supervisor = get_supervisor()

    # Enregistrement des Blueprints avec le préfixe /api
    app.register_blueprint(process_bp, url_prefix="/api")
    app.register_blueprint(monitoring_bp, url_prefix="/api")
    app.register_blueprint(security_bp, url_prefix="/api")
    app.register_blueprint(config_bp, url_prefix="/api")
    app.register_blueprint(log_bp, url_prefix="/api")

    # Configuration des en-têtes CORS universels pour Electron
    @app.after_request
    def apply_cors_headers(response):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        return response

    @app.route("/", methods=["GET"])
    def index():
        return jsonify({
            "name": "ProcessGuard Supervisor API",
            "version": "1.0.0",
            "status": "online",
            "endpoints": [
                "/api/processes",
                "/api/processes/tree",
                "/api/monitoring/metrics",
                "/api/monitoring/dashboard",
                "/api/monitoring/weekly",
                "/api/security/alerts",
                "/api/security/matrix",
                "/api/config",
                "/api/logs"
            ]
        })

    @app.route("/api/health", methods=["GET"])
    def health_check():
        return jsonify({
            "status": "healthy",
            "supervisor": "running",
            "active_processes": len(supervisor.process_manager.list_all())
        })

    return app


if __name__ == "__main__":
    port = int(os.environ.get("PROCESSGUARD_PORT", 5000))
    app = create_app()
    logger.info(f"Démarrage de l'API ProcessGuard sur http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
