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
        """Enregistre les alertes basées sur les processus réels du système."""
        real_procs = []
        for p in psutil.process_iter(['pid', 'name', 'memory_info', 'cpu_percent']):
            try:
                info = p.info
                if info.get('memory_info') and info.get('pid') != 0:
                    real_procs.append(info)
            except Exception:
                pass

        real_procs.sort(key=lambda x: (x.get('memory_info').rss if x.get('memory_info') else 0), reverse=True)
        top_proc = real_procs[0] if real_procs else None

        if top_proc:
            top_pid = top_proc['pid']
            top_name = top_proc['name'] or f"proc_{top_pid}"
            top_rss = round((top_proc['memory_info'].rss) / (1024 * 1024), 1)
            self.anomaly_detector.report_anomaly(
                anomaly_type="HIGH_MEMORY",
                details={
                    "pid": top_pid,
                    "name": top_name,
                    "memory_mb": top_rss,
                    "threshold_mb": 500.0,
                    "reason": f"Processus réel le plus consommateur en mémoire ({top_rss} MB mesurés)"
                },
                severity=EventSeverity.MOYENNE
            )
        else:
            self.anomaly_detector.report_anomaly(
                anomaly_type="SECURITY_AUDIT",
                details={
                    "pid": os.getpid(),
                    "name": "python",
                    "reason": "Surveillance en temps réel activée sur le processus hôte"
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
