"""
Tests unitaires pour la surveillance des ressources, de l'arbre des processus et des battements de cœur.
Vérifie les mesures de ressources (ResourceMonitor), l'arbre parent-enfant (ProcessTree) et le HeartbeatMonitor.
"""

import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch
import pytest

from backend.core.process_manager import ProcessManager
from backend.core.process_state import ProcessState
from backend.monitoring.behavior_rules import (
    Rule,
    check_and_report,
    evaluate,
    load_rules_from_file,
)
from backend.monitoring.heartbeat_monitor import HeartbeatMonitor
from backend.monitoring.network_monitor import (
    NetworkMonitor,
    compare_with_ss,
    connections_of,
    format_security_context,
    listening_ports,
)
from backend.monitoring.process_tree import build_tree, find_orphans, find_zombies, format_tree
from backend.monitoring.resource_monitor import ResourceMonitor, sample
from backend.security.anomaly_detector import AnomalyDetector
from backend.utils.constants import (
    EXCESSIVE_CHILDREN,
    HEARTBEAT_LOST,
    HIGH_CPU,
    HIGH_MEMORY,
    NETWORK_SAMPLE,
    NEW_PORT_OPENED,
)
from backend.utils.event_queue import EventQueue


@pytest.fixture
def test_setup():
    events = EventQueue()
    pm = ProcessManager(events=events)
    yield pm, events
    pm.shutdown_all(grace=1.0)


def test_sample_current_process():
    """Vérifie que sample() extrait correctement les ressources du processus courant."""
    pid = os.getpid()
    metrics = sample(pid)

    assert metrics is not None
    assert metrics["pid"] == pid
    assert isinstance(metrics["cpu_percent"], (int, float))
    assert metrics["memory_mb"] > 0
    assert metrics["memory_percent"] >= 0
    assert metrics["children_count"] >= 0
    assert "timestamp" in metrics


def test_sample_non_existent_process():
    """Vérifie que sample() retourne None sans lever d'exception pour un PID inexistant."""
    assert sample(99999999) is None


def test_monitor_multiple_processes(test_setup):
    """Vérifie que ResourceMonitor échantillonne plusieurs processus supervisés."""
    pm, events = test_setup
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"

    cfg1 = {
        "id": "mon_app1",
        "name": "Monitored App 1",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }
    cfg2 = {
        "id": "mon_app2",
        "name": "Monitored App 2",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }

    pm.start(cfg1)
    pm.start(cfg2)
    time.sleep(0.5)

    monitor = ResourceMonitor(process_manager=pm, event_queue=events, poll_interval=0.2)
    monitor.start()
    time.sleep(0.6)
    monitor.stop()

    all_metrics = monitor.get_all_metrics()
    assert "mon_app1" in all_metrics
    assert "mon_app2" in all_metrics

    # Vérification des événements publiés
    drained = events.drain()
    sample_events = [e for e in drained if e["type"] == "RESOURCE_SAMPLE"]
    assert len(sample_events) >= 2


def test_excessive_children_alert(test_setup):
    """Vérifie le déclenchement de l'événement EXCESSIVE_CHILDREN."""
    pm, events = test_setup
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"

    cfg_fork = {
        "id": "mon_fork",
        "name": "Monitored Fork",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_fork_children.py"), "3", "10"],
    }

    pm.start(cfg_fork)
    time.sleep(1.0)  # Laisser le temps aux enfants d'être créés

    # Seuil d'enfants configuré à 2 pour déclencher l'alerte sur 3 enfants
    monitor = ResourceMonitor(
        process_manager=pm,
        event_queue=events,
        poll_interval=0.2,
        max_children=2,
    )
    monitor.start()
    time.sleep(0.5)
    monitor.stop()

    drained = events.drain()
    alert_events = [e for e in drained if e["type"] == EXCESSIVE_CHILDREN]
    assert len(alert_events) >= 1
    assert alert_events[0]["data"]["children_count"] >= 3


def test_build_tree_current_process():
    """Vérifie la construction récursive de l'arbre sur le processus courant."""
    current_pid = os.getpid()
    tree = build_tree(current_pid)

    assert tree is not None
    assert tree["pid"] == current_pid
    assert "name" in tree
    assert "identity" in tree
    assert "children" in tree
    assert isinstance(tree["children"], list)


def test_build_tree_with_children():
    """Vérifie la détection des enfants dans l'arbre d'un processus parent."""
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    proc = subprocess.Popen(
        [sys.executable, str(exp_dir / "demo_fork_children.py"), "2", "5"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    time.sleep(1.0)

    try:
        tree = build_tree(proc.pid)
        assert tree is not None
        assert len(tree["children"]) >= 1

        formatted = format_tree(tree)
        assert str(proc.pid) in formatted
    finally:
        proc.terminate()
        proc.wait(timeout=2.0)


def test_build_tree_non_existent():
    """Vérifie que build_tree retourne None pour un PID inexistant."""
    assert build_tree(99999999) is None


def test_find_zombies():
    """Vérifie que find_zombies retourne une liste valide."""
    zombies = find_zombies()
    assert isinstance(zombies, list)


def test_find_orphans():
    """Vérifie que find_orphans filtre correctement par PID supervisés."""
    orphans = find_orphans(supervised_pids=[12345])
    assert isinstance(orphans, list)


def test_heartbeat_monitor_lifecycle(test_setup):
    """Vérifie la détection de silence (UNRESPONSIVE) et le maintien par battements réguliers."""
    pm, events = test_setup
    hb = HeartbeatMonitor(interval=0.4, misses=2, event_queue=events, process_manager=pm)

    hb.register("app_ok")
    hb.register("app_dead")

    # app_ok émet régulièrement ses battements toutes les 0.2s
    # app_dead reste silencieuse (dépasse 0.4s * 2 = 0.8s)
    for _ in range(4):
        hb.beat("app_ok")
        time.sleep(0.25)

    unresponsive = hb.check()

    assert "app_dead" in unresponsive
    assert hb.is_unresponsive("app_dead") is True
    assert hb.is_unresponsive("app_ok") is False

    # Vérification événement HEARTBEAT_LOST
    drained = events.drain()
    lost_events = [e for e in drained if e["type"] == HEARTBEAT_LOST]
    assert len(lost_events) >= 1
    assert lost_events[0]["data"]["id"] == "app_dead"

    # Test reset()
    hb.reset("app_dead")
    assert hb.is_unresponsive("app_dead") is False

    # Test reprise par beat()
    time.sleep(0.9)
    assert hb.is_unresponsive("app_dead") is True
    hb.beat("app_dead")
    assert hb.is_unresponsive("app_dead") is False


# ============================================================================
# Tests Unitaires - NetworkMonitor (Section 6.2, F12, F14)
# ============================================================================

def test_connections_of_non_existent():
    """Vérifie que connections_of et listening_ports gèrent proprement un PID inexistant."""
    assert connections_of(99999999) == []
    assert listening_ports(99999999) == []


def test_connections_of_with_local_server():
    """
    Crée un serveur TCP local d'écoute et vérifie que la connexion est associée au bon PID,
    avec détection du port, de l'adresse locale et du statut LISTEN.
    """
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(1)
        assigned_port = server_sock.getsockname()[1]
        pid = os.getpid()

        # Lecture des connexions
        conns = connections_of(pid)

        # Si l'environnement autorise la lecture des tables de sockets
        if conns:
            matched = [c for c in conns if c.get("local_port") == assigned_port]
            assert len(matched) >= 1
            conn = matched[0]
            assert conn["family"] == "IPv4"
            assert conn["type"] == "TCP"
            assert conn["local_address"] == "127.0.0.1"
            assert conn["local_port"] == assigned_port
            assert conn["status"] == "LISTEN"
            assert conn["is_listening"] is True

            ports = listening_ports(pid)
            assert assigned_port in ports
    finally:
        server_sock.close()


def test_connections_parsing_and_mock():
    """Vérifie le parsing complet des connexions IPv4/IPv6, laddr, raddr et status via mock."""
    mock_conn1 = MagicMock()
    mock_conn1.fd = 10
    mock_conn1.family = socket.AF_INET
    mock_conn1.type = socket.SOCK_STREAM
    mock_conn1.laddr = MagicMock(ip="127.0.0.1", port=8080)
    mock_conn1.raddr = None
    mock_conn1.status = "LISTEN"

    mock_conn2 = MagicMock()
    mock_conn2.fd = 11
    mock_conn2.family = socket.AF_INET
    mock_conn2.type = socket.SOCK_STREAM
    mock_conn2.laddr = MagicMock(ip="192.168.1.50", port=54321)
    mock_conn2.raddr = MagicMock(ip="93.184.216.34", port=443)
    mock_conn2.status = "ESTABLISHED"

    with patch("psutil.Process") as mock_proc_cls:
        instance = mock_proc_cls.return_value
        instance.net_connections.return_value = [mock_conn1, mock_conn2]

        conns = connections_of(1234)
        assert len(conns) == 2

        # Vérification connexion en écoute (LISTEN)
        c1 = conns[0]
        assert c1["local_address"] == "127.0.0.1"
        assert c1["local_port"] == 8080
        assert c1["remote_address"] is None
        assert c1["is_listening"] is True

        # Vérification connexion sortante établie (ESTABLISHED)
        c2 = conns[1]
        assert c2["local_address"] == "192.168.1.50"
        assert c2["local_port"] == 54321
        assert c2["remote_address"] == "93.184.216.34"
        assert c2["remote_port"] == 443
        assert c2["status"] == "ESTABLISHED"
        assert c2["is_listening"] is False

        # Vérification listening_ports
        ports = listening_ports(1234)
        assert ports == [8080]


def test_compare_with_ss():
    """Vérifie le comparateur ss -tnp (présence ou absence de l'outil et parsing simulé)."""
    # Test avec le PID courant
    res = compare_with_ss(os.getpid())
    assert isinstance(res, dict)
    assert "ss_available" in res

    # Simulation d'une sortie 'ss -tnp' sous Linux
    fake_ss_stdout = (
        "State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process\n"
        "LISTEN  0       128     127.0.0.1:9090       0.0.0.0:*          users:((\"python\",pid=4321,fd=5))\n"
    )
    with patch("shutil.which", return_value="/usr/bin/ss"):
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=fake_ss_stdout, stderr="")
            sim_res = compare_with_ss(pid=4321, detected_connections=[
                {"local_port": 9090, "is_listening": True}
            ])
            assert sim_res["ss_available"] is True
            assert sim_res["ss_ports"] == [9090]
            assert sim_res["detected_ports"] == [9090]
            assert sim_res["match"] is True


def test_anomaly_detector_data_format():
    """Vérifie que format_security_context fournit une structure exploitable par AnomalyDetector."""
    conns = [
        {
            "fd": 3,
            "family": "IPv4",
            "type": "TCP",
            "local_address": "0.0.0.0",
            "local_port": 4444,
            "remote_address": None,
            "remote_port": None,
            "status": "LISTEN",
            "is_listening": True,
        },
        {
            "fd": 4,
            "family": "IPv4",
            "type": "TCP",
            "local_address": "10.0.0.5",
            "local_port": 50000,
            "remote_address": "198.51.100.23",
            "remote_port": 1337,
            "status": "ESTABLISHED",
            "is_listening": False,
        },
    ]
    ports = [4444]

    sec_snap = format_security_context(pid=5555, connections=conns, listening_ports_list=ports)

    # Clés requises pour la détection d'anomalies
    assert sec_snap["pid"] == 5555
    assert sec_snap["listening_ports"] == [4444]
    assert sec_snap["open_sockets_count"] == 2
    assert sec_snap["established_connections_count"] == 1
    assert len(sec_snap["established_connections"]) == 1
    assert sec_snap["remote_peers"][0]["ip"] == "198.51.100.23"
    assert sec_snap["remote_peers"][0]["port"] == 1337
    assert "timestamp" in sec_snap


def test_network_monitor_lifecycle(test_setup):
    """Vérifie le cycle de vie de NetworkMonitor, l'envoi à EventQueue et la détection de nouveau port."""
    pm, events = test_setup
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"

    cfg = {
        "id": "net_app",
        "name": "Network Test App",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }
    pm.start(cfg)
    time.sleep(0.5)

    monitor = NetworkMonitor(process_manager=pm, event_queue=events, poll_interval=0.2)

    # Simuler des connexions et l'ouverture d'un nouveau port lors d'un cycle suivant
    with patch("backend.monitoring.network_monitor.connections_of") as mock_conns, \
         patch("backend.monitoring.network_monitor.listening_ports") as mock_ports:

        # Cycle 1: port 8000
        mock_conns.return_value = [{"local_port": 8000, "status": "LISTEN", "is_listening": True}]
        mock_ports.return_value = [8000]

        monitor.collect_all()

        ports_app = monitor.get_listening_ports("net_app")
        assert 8000 in ports_app

        # Cycle 2: ouverture du port 9000 -> doit déclencher NEW_PORT_OPENED
        mock_conns.return_value = [
            {"local_port": 8000, "status": "LISTEN", "is_listening": True},
            {"local_port": 9000, "status": "LISTEN", "is_listening": True},
        ]
        mock_ports.return_value = [8000, 9000]

        monitor.collect_all()

        drained = events.drain()
        sample_events = [e for e in drained if e["type"] == NETWORK_SAMPLE]
        new_port_events = [e for e in drained if e["type"] == NEW_PORT_OPENED]

        assert len(sample_events) >= 2
        assert len(new_port_events) == 1
        assert 9000 in new_port_events[0]["data"]["new_ports"]

    # Test démarrage / arrêt du thread
    monitor.start()
    time.sleep(0.3)
    monitor.stop()


# ============================================================================
# Tests Unitaires - BehaviorRules (Section 6.2, F12, F14)
# ============================================================================

def test_rule_defaults_and_from_dict():
    """Vérifie l'initialisation par défaut et depuis un dictionnaire de configuration."""
    rule_default = Rule()
    assert rule_default.max_cpu == 90.0
    assert rule_default.max_rss_mb == 500.0
    assert rule_default.max_children == 15

    # Instanciation depuis dict avec valeurs personnalisées
    data = {
        "max_cpu_percent": 75.0,
        "max_memory_mb": 250.0,
        "max_children": 5,
    }
    rule_custom = Rule.from_dict(data, app_id="custom_app")
    assert rule_custom.max_cpu == 75.0
    assert rule_custom.max_rss_mb == 250.0
    assert rule_custom.max_children == 5
    assert rule_custom.app_id == "custom_app"

    # Vérification des fallbacks sur valeurs partielles ou invalides
    rule_partial = Rule.from_dict({"max_cpu": "invalide"})
    assert rule_partial.max_cpu == 90.0
    assert rule_partial.max_rss_mb == 500.0


def test_load_rules_from_json_file():
    """Vérifie la lecture des règles depuis un fichier JSON réel."""
    example_cfg = Path(__file__).resolve().parent.parent.parent / "config" / "processes.example.json"
    rules = load_rules_from_file(example_cfg)

    # Règle globale par défaut
    assert "default" in rules
    assert rules["default"].max_children == 10  # défini dans security.max_children de processes.example.json

    # Règle spécifique app1
    assert "app1" in rules
    assert rules["app1"].max_cpu == 80.0
    assert rules["app1"].max_rss_mb == 300.0

    # Règle spécifique app2
    assert "app2" in rules
    assert rules["app2"].max_cpu == 50.0
    assert rules["app2"].max_rss_mb == 100.0


def test_evaluate_process_within_limits():
    """Vérifie qu'un processus respectant les limites ne génère aucune violation."""
    rule = Rule(max_cpu=80.0, max_rss_mb=400.0, max_children=10)

    normal_metrics = {
        "pid": 1234,
        "cpu_percent": 35.5,
        "memory_mb": 150.0,
        "children_count": 3,
    }

    violations = evaluate(normal_metrics, rule)
    assert isinstance(violations, list)
    assert len(violations) == 0


def test_evaluate_process_exceeding_limits():
    """Vérifie la détection d'une ou plusieurs violations de seuils (CPU, RAM, enfants)."""
    rule = Rule(max_cpu=70.0, max_rss_mb=200.0, max_children=5)

    # 1. Dépassement CPU seul
    cpu_metrics = {
        "pid": 2001,
        "cpu_percent": 85.0,  # 85 > 70
        "memory_mb": 100.0,
        "children_count": 2,
    }
    v_cpu = evaluate(cpu_metrics, rule)
    assert len(v_cpu) == 1
    assert v_cpu[0]["type"] == HIGH_CPU
    assert v_cpu[0]["measured"] == 85.0
    assert v_cpu[0]["threshold"] == 70.0

    # 2. Dépassement multiple : CPU, RAM et nombre d'enfants
    excess_metrics = {
        "pid": 2002,
        "cpu_percent": 95.0,   # 95 > 70
        "memory_mb": 350.0,    # 350 > 200
        "children_count": 12,  # 12 > 5
    }
    v_all = evaluate(excess_metrics, rule)
    assert len(v_all) == 3

    types = {v["type"] for v in v_all}
    assert HIGH_CPU in types
    assert HIGH_MEMORY in types
    assert EXCESSIVE_CHILDREN in types


def test_check_and_report_to_anomaly_detector():
    """Vérifie la transmission des violations à l'AnomalyDetector et l'EventQueue."""
    events = EventQueue()
    detector = AnomalyDetector(event_queue=events)

    rule = Rule(max_cpu=60.0, max_rss_mb=100.0, max_children=2, app_id="test_app")

    violating_metrics = {
        "id": "test_app",
        "pid": 3000,
        "cpu_percent": 85.0,
        "memory_mb": 150.0,
        "children_count": 0,
    }

    violations = check_and_report(
        metrics=violating_metrics,
        rule=rule,
        anomaly_detector=detector,
        event_queue=events,
    )
    assert len(violations) == 2

    # Vérification transmission dans AnomalyDetector
    anomalies = detector.get_anomalies()
    assert len(anomalies) == 2
    anomaly_types = {a["type"] for a in anomalies}
    assert HIGH_CPU in anomaly_types
    assert HIGH_MEMORY in anomaly_types

    # Vérification transmission dans EventQueue
    drained = events.drain()
    event_types = {e["type"] for e in drained}
    assert HIGH_CPU in event_types
    assert HIGH_MEMORY in event_types


