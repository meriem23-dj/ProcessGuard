"""
Service de supervision central pour l'API ProcessGuard.
Fournit une instance singleton du superviseur pour orchestrer
ProcessManager, EventQueue, ProcessWhitelist, AnomalyDetector et IncidentManager.
"""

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

        # Initialisation de quelques alertes représentatives pour la détection
        self._init_demo_alerts()

    def _init_demo_alerts(self):
        """Enregistre les alertes initiales pour l'affichage de sécurité."""
        self.anomaly_detector.report_anomaly(
            anomaly_type="NOT_WHITELISTED",
            details={
                "pid": 6612,
                "name": "unknown.sh",
                "path": "/tmp/unknown.sh",
                "reason": "Exécutable non répertorié dans la liste blanche (D01)"
            },
            severity=EventSeverity.ELEVEE
        )
        self.anomaly_detector.report_anomaly(
            anomaly_type="HIGH_MEMORY",
            details={
                "pid": 988,
                "name": "postgres",
                "memory_mb": 1228.8,
                "threshold_mb": 1024.0,
                "reason": "Dépassement du seuil mémoire alloué (D05)"
            },
            severity=EventSeverity.MOYENNE
        )
        self.anomaly_detector.report_anomaly(
            anomaly_type="ORPHAN_DETECTED",
            details={
                "pid": 3021,
                "name": "node-worker",
                "ppid": 1,
                "reason": "Processus adopté par le PID 1 suite à la fin anormale du parent (D03/D04)"
            },
            severity=EventSeverity.INFO
        )

    @classmethod
    def get_instance(cls) -> "SupervisorService":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance


def get_supervisor() -> SupervisorService:
    """Accesseur standard au singleton du superviseur."""
    return SupervisorService.get_instance()
