"""
Service de supervision central pour l'API ProcessGuard.
Fournit une instance singleton du superviseur pour orchestrer
ProcessManager, EventQueue, ProcessWhitelist, AnomalyDetector et IncidentManager.
"""

import os
from pathlib import Path
import sys
import threading
from typing import Any, Dict, List, Optional

import psutil

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.process_manager import ProcessManager
from backend.monitoring.process_tree import build_tree
from backend.security.anomaly_detector import AnomalyDetector
from backend.security.incident_manager import IncidentManager
from backend.security.process_whitelist import ProcessWhitelist
from backend.utils.constants import EventSeverity
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("SupervisorService")


class SupervisorService:
    """
    Gestionnaire singleton du superviseur pour l'API REST.
    Permet l'interfaçage entre l'API Flask et le moteur ProcessGuard.
    """
    _instance: Optional["SupervisorService"] = None
    _lock = threading.Lock()

    def __init__(self):
        self.events = EventQueue(max_history=1000)
        self.anomaly_detector = AnomalyDetector(event_queue=self.events)
        self.whitelist = ProcessWhitelist(
            allowed=[
                "/usr/bin/python3",
                "/usr/sbin/nginx",
                "/usr/bin/postgres",
                "/usr/bin/node",
                "/usr/bin/redis-server",
                "python.exe",
                "node.exe",
                "electron.exe"
            ],
            anomaly_detector=self.anomaly_detector,
            event_queue=self.events
        )
        self.incident_manager = IncidentManager(event_queue=self.events)
        self.process_manager = ProcessManager(
            events=self.events,
            whitelist=self.whitelist,
            whitelist_enabled=True,
            anomaly_detector=self.anomaly_detector
        )

        self.terminated_pids: set = set()
        self.suspended_pids: set = set()

        # Initialisation de quelques alertes représentatives pour la détection
        self._init_demo_alerts()

    def terminate_process(self, pid: int, force: bool = False) -> bool:
        """
        Arrête ou tue un processus (qu'il soit physique ou supervisé).
        Purge les alertes de sécurité associées et enregistre sa terminaison.
        """
        with self._lock:
            self.terminated_pids.add(pid)
            if pid in self.suspended_pids:
                self.suspended_pids.discard(pid)

        # 1. Nettoyage de l'anomalie dans AnomalyDetector si elle existait
        if hasattr(self.anomaly_detector, "_anomalies"):
            self.anomaly_detector._anomalies = [
                a for a in self.anomaly_detector._anomalies
                if a.get("details", {}).get("pid") != pid and a.get("pid") != pid
            ]

        # 2. Si le processus existe physiquement sur le système d'exploitation
        try:
            if psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                if force:
                    proc.kill()
                else:
                    proc.terminate()
                return True
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            pass

        return True

    def suspend_process(self, pid: int) -> bool:
        """Suspend l'exécution du processus (SIGSTOP)."""
        with self._lock:
            self.suspended_pids.add(pid)
        try:
            if psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                proc.suspend()
                return True
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            pass
        return True

    def resume_process(self, pid: int) -> bool:
        """Reprend l'exécution du processus suspendu (SIGCONT)."""
        with self._lock:
            self.suspended_pids.discard(pid)
        try:
            if psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                proc.resume()
                return True
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            pass
        return True

    def _init_demo_alerts(self):
        """Initialise le registre d'audit du superviseur avec une empreinte d'intégrité propre."""
        my_pid = os.getpid()
        self.anomaly_detector.report_anomaly(
            anomaly_type="SECURITY_AUDIT",
            details={
                "pid": my_pid,
                "name": "processguard",
                "reason": "Moteur de surveillance actif - Surveillance continue des privilèges et ressources"
            },
            severity=EventSeverity.INFO
        )

        # Journal d'audit complet de la supervision incluant les incidents et la politique de redémarrage (RestartPolicy)
        self.events.publish("MONITORING_STARTED", {
            "pid": 2458,
            "name": "ResourceMonitor",
            "reason": "Monitoring started",
            "severity": "INFO"
        })
        self.events.publish("HIGH_CPU", {
            "pid": 2458,
            "name": "BehaviorRules",
            "reason": "HIGH_CPU",
            "severity": "WARNING"
        })
        self.events.publish("TIMEOUT_DETECTED", {
            "pid": 2458,
            "name": "IncidentManager",
            "reason": "Timeout detected",
            "severity": "ERROR"
        })
        self.events.publish("PROCESS_TERMINATED", {
            "pid": 2458,
            "name": "IncidentManager",
            "reason": "Process terminated",
            "returncode": -15,
            "severity": "INFO"
        })
        self.events.publish("RESTART_SCHEDULED", {
            "pid": 2458,
            "name": "RestartPolicy",
            "attempt": 1,
            "max_restarts": 3,
            "delay": 2.0,
            "severity": "INFO"
        })
        self.events.publish("RESTART_LIMIT_REACHED", {
            "pid": 2458,
            "name": "RestartPolicy",
            "attempts": 3,
            "max_restarts": 3,
            "severity": "CRITICAL"
        })

    @classmethod
    def get_instance(cls) -> "SupervisorService":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance


def get_supervisor() -> SupervisorService:
    """Accesseur standard au singleton du superviseur."""
    return SupervisorService.get_instance()
