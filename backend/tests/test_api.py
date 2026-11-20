"""
Tests unitaires pour l'API REST Flask de ProcessGuard (Section 6.2).
Valide le bon fonctionnement de tous les endpoints exposés au frontend Electron.
"""

import pytest
from backend.app import create_app


@pytest.fixture
def client():
    """Crée un client de test pour l'API Flask."""
    app = create_app({"TESTING": True})
    with app.test_client() as client:
        yield client


def test_api_index(client):
    """Vérifie la racine de l'API."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.get_json()
    assert data["name"] == "ProcessGuard Supervisor API"
    assert data["status"] == "online"


def test_api_health(client):
    """Vérifie le healthcheck."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "healthy"


def test_list_processes(client):
    """Vérifie l'endpoint de liste des processus."""
    response = client.get("/api/processes")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "processes" in data
    assert isinstance(data["processes"], list)


def test_get_process_tree(client):
    """Vérifie l'arborescence des processus."""
    response = client.get("/api/processes/tree")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "tree" in data


def test_monitoring_metrics(client):
    """Vérifie la récupération des métriques CPU / RAM."""
    response = client.get("/api/monitoring/metrics")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "cpu_percent" in data["metrics"]
    assert "ram_used_gb" in data["metrics"]


def test_monitoring_dashboard(client):
    """Vérifie la synthèse complète du Dashboard."""
    response = client.get("/api/monitoring/dashboard")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "kpis" in data["data"]
    assert "weekly" in data["data"]


def test_security_alerts(client):
    """Vérifie les alertes de sécurité."""
    response = client.get("/api/security/alerts")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "alerts" in data
    assert len(data["alerts"]) >= 1


def test_security_matrix(client):
    """Vérifie la matrice de conformité D01-D07."""
    response = client.get("/api/security/matrix")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert len(data["matrix"]) == 6


def test_configuration(client):
    """Vérifie la lecture et l'enregistrement de configuration."""
    response = client.get("/api/config")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True

    update_res = client.post("/api/config", json={"supervisor": {"max_retries": 8}})
    assert update_res.status_code == 200
    assert update_res.get_json()["success"] is True


def test_logs_endpoint(client):
    """Vérifie la récupération des logs."""
    response = client.get("/api/logs")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "logs" in data
