"""
Routes API pour la télémétrie et les métriques de surveillance (Section 6.2, F12, F14).
Fournit les métriques CPU/RAM en temps réel et les données de dashboard.
"""

from flask import Blueprint, jsonify, request

from backend.services.dashboard_service import DashboardService
from backend.utils.logger import get_logger

logger = get_logger("MonitoringRoutes")
monitoring_bp = Blueprint("monitoring_bp", __name__)
dashboard_service = DashboardService()


@monitoring_bp.route("/monitoring/metrics", methods=["GET"])
def get_metrics():
    """Retourne les métriques instantanées de consommation CPU, RAM et statut."""
    metrics = dashboard_service.get_system_metrics()
    return jsonify({"success": True, "metrics": metrics})


@monitoring_bp.route("/monitoring/dashboard", methods=["GET"])
def get_dashboard_data():
    """Retourne la totalité des données consolidées pour le tableau de bord frontend."""
    scope = request.args.get("scope", "test").lower()
    summary = dashboard_service.get_dashboard_summary(scope=scope)
    return jsonify({"success": True, "data": summary})


@monitoring_bp.route("/monitoring/history", methods=["GET"])
def get_metrics_history():
    """Retourne l'historique glissant CPU et RAM (60 points × 2 s = 2 min)."""
    history = dashboard_service.get_metrics_history()
    return jsonify({"success": True, "history": history})


@monitoring_bp.route("/monitoring/weekly", methods=["GET"])
def get_weekly_stats():
    """Retourne l'historique et la disponibilité sur 7 jours."""
    summary = dashboard_service.get_dashboard_summary()
    return jsonify({"success": True, "weekly": summary["weekly"]})
