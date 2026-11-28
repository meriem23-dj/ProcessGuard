"""
Tests unitaires pour l'API REST Flask de ProcessGuard (Section 6.2).
Valide le bon fonctionnement de tous les endpoints exposés au frontend Electron.
"""

import os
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
    """Vérifie l'endpoint de liste des processus (scopes test et system)."""
    response = client.get("/api/processes?scope=test")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "processes" in data
    assert isinstance(data["processes"], list)
    assert data["scope"] == "test"

    response_sys = client.get("/api/processes?scope=system")
    assert response_sys.status_code == 200
    data_sys = response_sys.get_json()
    assert data_sys["success"] is True
    assert data_sys["scope"] == "system"


def test_get_process_tree(client):
    """Vérifie l'arborescence des processus (scopes test et system)."""
    response = client.get("/api/processes/tree?scope=test")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "tree" in data
    assert data["scope"] == "test"

    response_sys = client.get("/api/processes/tree?scope=system")
    assert response_sys.status_code == 200
    data_sys = response_sys.get_json()
    assert data_sys["success"] is True
    assert "tree" in data_sys
    assert data_sys["scope"] == "system"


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
    """Vérifie la matrice de conformité D01-D06."""
    response = client.get("/api/security/matrix")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert len(data["matrix"]) == 5


def test_configuration(client):
    """Vérifie la lecture et l'enregistrement de configuration."""
    response = client.get("/api/config")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True

    update_res = client.post("/api/config", json={"supervisor": {"max_retries": 8}})
    assert update_res.status_code == 200
    assert update_res.get_json()["success"] is True


def test_process_actions(client):
    """Vérifie l'exécution des signaux kill, stop, suspend, resume."""
    test_pid = 6612

    # 1. Suspendre
    res_suspend = client.post(f"/api/processes/{test_pid}/suspend")
    assert res_suspend.status_code == 200
    assert res_suspend.get_json()["success"] is True

    # 2. Reprendre
    res_resume = client.post(f"/api/processes/{test_pid}/resume")
    assert res_resume.status_code == 200
    assert res_resume.get_json()["success"] is True

    # 3. Arrêter (SIGTERM)
    res_stop = client.post(f"/api/processes/{test_pid}/stop")
    assert res_stop.status_code == 200
    assert res_stop.get_json()["success"] is True

    # 4. Tuer (SIGKILL)
    res_kill = client.post(f"/api/processes/{test_pid}/kill")
    assert res_kill.status_code == 200
    assert res_kill.get_json()["success"] is True

    # 5. Interrompre (SIGINT)
    res_int = client.post(f"/api/processes/{test_pid}/interrupt")
    assert res_int.status_code == 200
    assert res_int.get_json()["success"] is True


def test_process_groups_api(client):
    """Vérifie l'endpoint /api/processes/groups et le contrôle de groupe (stop / kill)."""
    # 1. Lister les groupes de processus
    res_list = client.get("/api/processes/groups")
    assert res_list.status_code == 200
    data = res_list.get_json()
    assert data["success"] is True
    assert "groups" in data
    assert "group_count" in data

    # 2. Arrêt gracieux d'un groupe (SIGTERM)
    test_pgid = 99998
    res_stop = client.post(f"/api/processes/groups/{test_pgid}/stop")
    assert res_stop.status_code == 200
    stop_data = res_stop.get_json()
    assert stop_data["success"] is True
    assert stop_data["pgid"] == test_pgid

    # 3. Arrêt forcé d'un groupe (SIGKILL)
    test_pgid_kill = 99997
    res_kill = client.post(f"/api/processes/groups/{test_pgid_kill}/kill")
    assert res_kill.status_code == 200
    kill_data = res_kill.get_json()
    assert kill_data["success"] is True
    assert kill_data["pgid"] == test_pgid_kill

    # 4. Protection du superviseur ProcessGuard (PID du processus courant)
    my_pid = os.getpid()
    res_prot = client.post(f"/api/processes/groups/{my_pid}/kill")
    assert res_prot.status_code == 403
    assert res_prot.get_json()["success"] is False



def test_logs_endpoint(client):
    """Vérifie la récupération des logs."""
    response = client.get("/api/logs")
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert "logs" in data
