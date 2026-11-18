"""
Tests unitaires pour les modules de sécurité de ProcessGuard (Section 6.2, SEC01, SEC03).
Vérifie la liste blanche d'exécutables (ProcessWhitelist), le rejet des binaires non autorisés,
la résolution par chemin réel (os.path.realpath), et le signalement à AnomalyDetector.
"""

import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import MagicMock, patch
import pytest

from backend.core.process_manager import ProcessManager
from backend.core.process_record import ProcessRecord
from backend.core.process_state import ProcessState
from backend.core.restart_policy import RestartPolicy
from backend.security.anomaly_detector import AnomalyDetector
from backend.security.incident_manager import IncidentManager
from backend.security.privilege_monitor import (
    PrivilegeMonitor,
    enforce_non_root,
    find_root_children,
    is_root,
    supervisor_is_root,
)
from backend.security.process_whitelist import (
    ProcessWhitelist,
    identify_unknown,
    is_allowed,
    is_unknown,
    load_whitelist,
)
from backend.security.suspicious_path import (
    DEFAULT_SUSPICIOUS_PATHS,
    SuspiciousPathDetector,
    check_path,
    get_suspicious_directory,
    is_suspicious,
)
from backend.utils.constants import (
    EXCESSIVE_CHILDREN,
    INCIDENT_REPORT_CREATED,
    NOT_WHITELISTED,
    ROOT_PROCESS,
    SUSPICIOUS_PATH,
)
from backend.utils.event_queue import EventQueue


@pytest.fixture
def test_setup():
    events = EventQueue()
    pm = ProcessManager(events=events)
    yield pm, events
    pm.shutdown_all(grace=1.0)


def test_load_whitelist_from_list():
    """Vérifie le chargement de la whitelist depuis une liste de chaînes."""
    py_exe = sys.executable
    allowed = load_whitelist([py_exe, "/bin/sleep"])

    canon_py = os.path.normcase(os.path.realpath(py_exe))
    assert canon_py in allowed


def test_load_whitelist_from_dict():
    """Vérifie le chargement depuis un dictionnaire de configuration complet."""
    py_exe = sys.executable
    cfg = {
        "security": {
            "allowed_executables": [py_exe],
        },
        "processes": [
            {"id": "test_app", "name": "Test", "executable": py_exe, "args": []}
        ],
    }
    allowed = load_whitelist(cfg)
    canon_py = os.path.normcase(os.path.realpath(py_exe))
    assert canon_py in allowed


def test_is_allowed_basic():
    """Vérifie qu'un exécutable autorisé retourne True et un inconnu retourne False."""
    py_exe = sys.executable
    allowed = [py_exe]

    assert is_allowed(py_exe, allowed) is True
    assert is_allowed("/usr/local/bin/malware_test", allowed) is False
    assert is_allowed("C:\\fake\\unauthorized.exe", allowed) is False
    assert is_unknown("/usr/local/bin/malware_test", allowed) is True


def test_is_allowed_realpath_resolution():
    """
    Vérifie que la comparaison utilise os.path.realpath pour résoudre
    les chemins redondants (. / ..) ou liens symboliques.
    """
    py_exe = sys.executable
    real_py = os.path.realpath(py_exe)

    # Chemin avec segments redondants pointant vers le même fichier binaire
    redundant_variant = os.path.join(os.path.dirname(real_py), ".", os.path.basename(real_py))
    assert is_allowed(redundant_variant, [real_py]) is True


def test_identify_unknown():
    """Vérifie la détection et l'extraction des exécutables inconnus."""
    py_exe = sys.executable
    allowed = [py_exe]
    candidates = [
        py_exe,
        "/tmp/unknown_script.sh",
        "/bin/suspicious_binary",
    ]

    unknowns = identify_unknown(candidates, allowed)
    assert len(unknowns) == 2
    assert "/tmp/unknown_script.sh" in unknowns
    assert "/bin/suspicious_binary" in unknowns


def test_process_whitelist_class():
    """Vérifie le gestionnaire orienté objet ProcessWhitelist (add, remove, check)."""
    events = EventQueue()
    detector = AnomalyDetector(event_queue=events)
    wl = ProcessWhitelist(
        allowed=[sys.executable],
        enabled=True,
        event_queue=events,
        anomaly_detector=detector,
    )

    assert wl.is_allowed(sys.executable) is True
    assert wl.is_allowed("/bad/exe") is False

    # Test check_and_alert
    ok, reason = wl.check_and_alert("app_bad", "/bad/exe")
    assert ok is False
    assert reason is not None

    # Vérification événement EventQueue
    drained = events.drain()
    not_wl_events = [e for e in drained if e["type"] == NOT_WHITELISTED]
    assert len(not_wl_events) == 1
    assert not_wl_events[0]["data"]["id"] == "app_bad"

    # Vérification notification AnomalyDetector
    anomalies = detector.get_anomalies()
    assert len(anomalies) == 1
    assert anomalies[0]["type"] == NOT_WHITELISTED
    assert anomalies[0]["details"]["id"] == "app_bad"

    # Test désactivation (enabled=False)
    wl.enabled = False
    assert wl.is_allowed("/bad/exe") is True


def test_process_manager_whitelist_allowed():
    """Vérifie que ProcessManager lance normalement un exécutable whitelisté."""
    events = EventQueue()
    detector = AnomalyDetector(event_queue=events)
    pm = ProcessManager(
        events=events,
        whitelist=[sys.executable],
        whitelist_enabled=True,
        anomaly_detector=detector,
    )

    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"
    cfg = {
        "id": "allowed_app",
        "name": "Allowed Python App",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "2"],
    }

    record = pm.start(cfg)
    assert record.state == ProcessState.RUNNING
    assert record.pid is not None

    # Nettoyage
    pm.stop("allowed_app", grace=1.0)


def test_process_manager_whitelist_blocked():
    """
    Vérifie que ProcessManager refuse le lancement d'un exécutable non autorisé :
    - PermissionError levée.
    - État ProcessRecord enregistré à BLOCKED.
    - Alerte NOT_WHITELISTED publiée sur EventQueue.
    - Incident signalé à AnomalyDetector.
    """
    events = EventQueue()
    detector = AnomalyDetector(event_queue=events)
    pm = ProcessManager(
        events=events,
        whitelist=[sys.executable],  # Seul python courant est autorisé
        whitelist_enabled=True,
        anomaly_detector=detector,
    )

    unauthorized_exe = "C:\\Windows\\System32\\calc.exe" if sys.platform == "win32" else "/bin/date"

    cfg = {
        "id": "blocked_app",
        "name": "Blocked App",
        "executable": unauthorized_exe,
        "args": [],
    }

    with pytest.raises(PermissionError) as exc_info:
        pm.start(cfg)

    assert "whitelist" in str(exc_info.value).lower()

    # Vérification de l'enregistrement en état BLOCKED
    record = pm.get("blocked_app")
    assert record is not None
    assert record.state == ProcessState.BLOCKED
    assert record.is_terminal() is True
    assert record.is_active() is False

    # Vérification de l'alerte sur EventQueue
    drained = events.drain()
    alerts = [e for e in drained if e["type"] == NOT_WHITELISTED]
    assert len(alerts) >= 1
    assert alerts[0]["data"]["id"] == "blocked_app"
    assert alerts[0]["data"]["executable"] == unauthorized_exe

    # Vérification de l'enregistrement dans AnomalyDetector
    anomalies = detector.get_anomalies()
    assert len(anomalies) >= 1
    assert any(a["details"].get("id") == "blocked_app" for a in anomalies)


def test_anomaly_detector_lifecycle():
    """Vérifie le cycle de vie d'AnomalyDetector (report, get, clear)."""
    detector = AnomalyDetector()
    detector.report_anomaly("TEST_ANOMALY", {"detail": "valeur"})
    assert len(detector.get_anomalies()) == 1

    detector.clear()
    assert len(detector.get_anomalies()) == 0


# ============================================================================
# Tests Unitaires - SuspiciousPath (Section 6.2, SEC03)
# ============================================================================

def test_suspicious_path_tmp_and_dev_shm():
    """Vérifie la détection d'exécutables situés dans /tmp et /dev/shm."""
    assert is_suspicious("/tmp/malware.sh") is True
    assert is_suspicious("/dev/shm/payload.bin") is True
    assert is_suspicious("/var/tmp/backdoor") is True
    assert is_suspicious("/tmp/subfolder/nested/script.py") is True
    assert is_suspicious("/dev/shm/nested_tool") is True

    # Vérification diagnostic
    suspicious, reason = check_path("/tmp/test.sh")
    assert suspicious is True
    assert "/tmp" in reason


def test_suspicious_path_normal_executable():
    """Vérifie qu'un exécutable situé dans un répertoire standard n'est pas jugé suspect."""
    assert is_suspicious("/usr/bin/python3") is False
    assert is_suspicious("/bin/ls") is False
    assert is_suspicious("/usr/local/bin/custom_service") is False
    assert is_suspicious(sys.executable) is False

    suspicious, reason = check_path("/usr/bin/python3")
    assert suspicious is False
    assert reason is None


def test_suspicious_path_symlink_resolution():
    """
    Vérifie que la résolution Path.resolve() démasque les liens symboliques
    pointant vers /tmp ou /dev/shm.
    """
    # 1. Test via simulation de résolution de lien symbolique (mock Path.resolve)
    fake_link = Path("/usr/local/bin/innocent_looking_tool")
    target_in_tmp = Path("/tmp/evil_target.sh")

    with patch.object(Path, "resolve", return_value=target_in_tmp):
        # innocent_looking_tool résout vers /tmp/evil_target.sh
        assert is_suspicious(fake_link) is True
        suspicious, reason = check_path(fake_link)
        assert suspicious is True
        assert "/tmp" in reason

    # 2. Test avec un lien réel si le système d'exploitation le supporte (ex: Linux)
    try:
        with tempfile.TemporaryDirectory() as tmp_dir:
            real_target = Path(tmp_dir) / "target_file.py"
            real_target.touch()

            link_file = Path(tmp_dir) / "link_file.py"
            try:
                link_file.symlink_to(real_target)
                # Si le dossier est configuré comme suspect, le lien doit être détecté
                assert is_suspicious(link_file, suspicious_dirs=[tmp_dir]) is True
            except OSError:
                # Privilèges de création de symlink restreints (ex: Windows standard)
                pass
    except Exception:
        pass


def test_suspicious_path_detector_class():
    """Vérifie le cycle de vie et les alertes émanant de SuspiciousPathDetector."""
    events = EventQueue()
    detector = AnomalyDetector(event_queue=events)

    checker = SuspiciousPathDetector(
        suspicious_paths=["/tmp", "/dev/shm"],
        event_queue=events,
        anomaly_detector=detector,
    )

    # Exécutable normal -> aucune alerte
    ok, _ = checker.check_and_alert("normal_app", "/usr/bin/python3")
    assert ok is False
    assert len(events.drain()) == 0
    assert len(detector.get_anomalies()) == 0

    # Exécutable suspect dans /dev/shm -> alerte EventQueue et AnomalyDetector
    bad, reason = checker.check_and_alert("bad_app", "/dev/shm/payload")
    assert bad is True
    assert "/dev/shm" in reason

    # Vérification EventQueue
    drained = events.drain()
    alert_events = [e for e in drained if e["type"] == SUSPICIOUS_PATH]
    assert len(alert_events) == 1
    assert alert_events[0]["data"]["id"] == "bad_app"
    assert alert_events[0]["data"]["executable"] == "/dev/shm/payload"

    # Vérification AnomalyDetector
    anomalies = detector.get_anomalies()
    assert len(anomalies) == 1
    assert anomalies[0]["type"] == SUSPICIOUS_PATH
    assert anomalies[0]["details"]["id"] == "bad_app"


# ============================================================================
# Tests Unitaires - PrivilegeMonitor (Section 6.2, SEC04)
# ============================================================================

def test_is_root_normal_user():
    """Vérifie qu'un processus utilisateur normal n'est pas détecté comme root."""
    pid = os.getpid()
    assert is_root(pid) is False


def test_is_root_non_existent():
    """Vérifie qu'un PID inexistant retourne False sans lever d'exception."""
    assert is_root(99999999) is False


def test_is_root_simulated_root():
    """Vérifie la détection de privilèges root via UIDs et username."""
    # 1. Simulation UID 0 (Linux)
    mock_proc_uid = MagicMock()
    mock_proc_uid.uids.return_value = MagicMock(real=0, effective=0)
    mock_proc_uid.username.return_value = "root"

    with patch("psutil.Process", return_value=mock_proc_uid):
        assert is_root(100) is True

    # 2. Simulation username 'root'
    mock_proc_user = MagicMock()
    del mock_proc_user.uids  # Simuler un système sans uids()
    mock_proc_user.username.return_value = "root"

    with patch("psutil.Process", return_value=mock_proc_user):
        assert is_root(101) is True


def test_supervisor_is_root_and_enforce():
    """Vérifie le contrôle du superviseur et le refus de démarrage en root."""
    # Par défaut dans l'environnement de test normal, le superviseur n'est pas root
    assert supervisor_is_root() is False

    # enforce_non_root doit s'exécuter sans erreur
    enforce_non_root(allow_root=False)

    # Simulation d'un superviseur exécuté en tant que root (os.geteuid() == 0)
    with patch("backend.security.privilege_monitor.supervisor_is_root", return_value=True):
        # Doit lever PermissionError pour refuser le démarrage
        with pytest.raises(PermissionError) as exc_info:
            enforce_non_root(allow_root=False)

        assert "root" in str(exc_info.value).lower()

        # Avec dérogation allow_root=True, l'exception n'est pas levée
        enforce_non_root(allow_root=True)


def test_find_root_children():
    """Vérifie la détection de processus enfants exécutés avec les privilèges root."""
    parent_mock = MagicMock()

    child_normal = MagicMock()
    child_normal.pid = 201
    child_normal.name.return_value = "worker"
    child_normal.username.return_value = "nobody"

    child_root = MagicMock()
    child_root.pid = 202
    child_root.name.return_value = "elevated_worker"
    child_root.username.return_value = "root"

    parent_mock.children.return_value = [child_normal, child_root]

    with patch("psutil.Process", return_value=parent_mock):
        with patch("backend.security.privilege_monitor.is_root") as mock_is_root:
            mock_is_root.side_effect = lambda pid: pid == 202

            root_children = find_root_children(pid=200, recursive=True)
            assert len(root_children) == 1
            assert root_children[0]["pid"] == 202
            assert root_children[0]["name"] == "elevated_worker"
            assert root_children[0]["parent_pid"] == 200


def test_privilege_monitor_lifecycle(test_setup):
    """Vérifie la surveillance périodique, l'alerte ROOT_PROCESS et le signalement AnomalyDetector."""
    pm, events = test_setup
    detector = AnomalyDetector(event_queue=events)

    monitor = PrivilegeMonitor(
        process_manager=pm,
        event_queue=events,
        anomaly_detector=detector,
        poll_interval=0.2,
    )

    # Simuler un processus normal (PID 500) et un processus avec enfant root (PID 600)
    record1 = MagicMock(pid=500, id="normal_proc", is_active=lambda: True)
    record2 = MagicMock(pid=600, id="escalated_proc", is_active=lambda: True)
    pm.list_all = MagicMock(return_value=[record1, record2])

    with patch("backend.security.privilege_monitor.is_root", return_value=False), \
         patch("backend.security.privilege_monitor.find_root_children") as mock_children:

        # PID 500 n'a aucun enfant root
        # PID 600 a un enfant root
        def mock_find(pid, recursive=True):
            if pid == 600:
                return [{"pid": 601, "name": "sh", "username": "root", "parent_pid": 600}]
            return []

        mock_children.side_effect = mock_find

        incidents = monitor.check_all()
        assert len(incidents) == 1
        assert incidents[0]["id"] == "escalated_proc"
        assert incidents[0]["root_children_count"] == 1

        # Vérification EventQueue
        drained = events.drain()
        root_events = [e for e in drained if e["type"] == ROOT_PROCESS]
        assert len(root_events) == 1
        assert root_events[0]["data"]["id"] == "escalated_proc"

        # Vérification AnomalyDetector
        anomalies = detector.get_anomalies()
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == ROOT_PROCESS
        assert anomalies[0]["details"]["id"] == "escalated_proc"

    # Test démarrage / arrêt du thread
    monitor.start()
    time.sleep(0.3)
    monitor.stop()


# ============================================================================
# Tests Unitaires - IncidentManager (Section 6.2, 7.4 et Annexe A.4)
# ============================================================================

def test_incident_manager_creates_reports_dir():
    """Vérifie que le dossier reports/ est créé automatiquement à l'initialisation."""
    with tempfile.TemporaryDirectory() as temp_dir:
        target_reports = Path(temp_dir) / "custom_reports_dir"
        assert not target_reports.exists()

        im = IncidentManager(reports_dir=target_reports)
        assert target_reports.exists()
        assert target_reports.is_dir()


def test_incident_manager_suspend_restarts():
    """Vérifie la suspension immédiate des redémarrages via RestartPolicy."""
    policy = RestartPolicy(max_restarts=5, enabled=True)
    assert policy.enabled is True

    im = IncidentManager()
    im.register_restart_policy("app_sec", policy)

    success = im.suspend_restarts("app_sec")
    assert success is True
    assert policy.enabled is False


def test_incident_manager_suspend_and_resume_sigstop():
    """Vérifie la suspension temporaire (SIGSTOP) et la reprise (SIGCONT) d'un processus."""
    im = IncidentManager()
    record = ProcessRecord(
        id="app_freeze",
        name="Freeze App",
        executable=sys.executable,
        args=[],
        pid=12345,
        state=ProcessState.RUNNING,
    )

    with patch("backend.platform.linux_process.kill_group", return_value=True), \
         patch("psutil.Process"):

        # Suspension SIGSTOP
        suspended = im.suspend_process(pid=12345, record=record)
        assert suspended is True
        assert record.state == ProcessState.SUSPENDED

        # Reprise SIGCONT
        resumed = im.resume_process(pid=12345, record=record)
        assert resumed is True
        assert record.state == ProcessState.RUNNING


def test_incident_manager_handle_critical_security_alert():
    """
    Vérifie la réaction complète face à une alerte critique (ROOT_PROCESS / NOT_WHITELISTED) :
    - Suspension des redémarrages.
    - Gel SIGSTOP.
    - Arrêt ordonné (SIGTERM/SIGKILL).
    - État BLOCKED.
    - Génération systématique du rapport JSON.
    """
    events = EventQueue()
    with tempfile.TemporaryDirectory() as temp_dir:
        im = IncidentManager(event_queue=events, reports_dir=temp_dir)

        policy = RestartPolicy(enabled=True)
        im.register_restart_policy("compromised_app", policy)

        record = ProcessRecord(
            id="compromised_app",
            name="Compromised App",
            executable="/tmp/malware.sh",
            args=[],
            pid=8888,
            state=ProcessState.RUNNING,
        )

        alert = {
            "type": ROOT_PROCESS,
            "severity": "élevée",
            "id": "compromised_app",
            "pid": 8888,
            "reason": "Processus enfant exécuté avec les privilèges root",
        }

        with patch("backend.platform.linux_process.kill_group", return_value=True), \
             patch("psutil.pid_exists", return_value=True), \
             patch("psutil.Process"):

            incident_res = im.handle(alert, record=record)

            # Vérification des actions
            assert "restarts_suspended" in incident_res["actions_taken"]
            assert "sigstop_suspended" in incident_res["actions_taken"]
            assert "state_set_to_blocked" in incident_res["actions_taken"]
            assert policy.enabled is False
            assert record.state == ProcessState.BLOCKED

            # Vérification du rapport JSON sur disque
            report_file = incident_res["report_path"]
            assert os.path.exists(report_file)

            with open(report_file, "r", encoding="utf-8") as f:
                report_content = json.load(f)

            assert report_content["incident_id"] == incident_res["incident_id"]
            assert report_content["type"] == ROOT_PROCESS
            assert report_content["app_id"] == "compromised_app"
            assert report_content["pid"] == 8888
            assert "restarts_suspended" in report_content["actions_taken"]

            # Vérification publication événement INCIDENT_REPORT_CREATED
            drained = events.drain()
            report_events = [e for e in drained if e["type"] == INCIDENT_REPORT_CREATED]
            assert len(report_events) == 1
            assert report_events[0]["data"]["app_id"] == "compromised_app"


def test_incident_manager_handle_resource_excess():
    """Vérifie la prise en charge d'un incident de type EXCESSIVE_CHILDREN."""
    with tempfile.TemporaryDirectory() as temp_dir:
        im = IncidentManager(reports_dir=temp_dir)
        record = ProcessRecord(
            id="fork_app",
            name="Forking App",
            executable=sys.executable,
            args=[],
            pid=7777,
            state=ProcessState.RUNNING,
        )

        alert = {
            "type": EXCESSIVE_CHILDREN,
            "severity": "élevée",
            "id": "fork_app",
            "pid": 7777,
            "measured": 45,
            "threshold": 15,
        }

        with patch("backend.platform.linux_process.kill_group", return_value=True), \
             patch("psutil.pid_exists", return_value=True), \
             patch("psutil.Process"):

            incident_res = im.handle(alert, record=record)
            assert "sigstop_suspended" in incident_res["actions_taken"]
            assert os.path.exists(incident_res["report_path"])



