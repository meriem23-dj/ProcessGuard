"""
Module AnomalyDetector pour ProcessGuard (Section 6.2, F12, SEC01, SEC03).
Détecte et centralise les anomalies de comportement, processus non autorisés,
chemins suspects et élévations de privilèges.
"""

from datetime import datetime
from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, List, Optional

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import (
    EventSeverity,
    NOT_WHITELISTED,
    ROOT_PROCESS,
    SUSPICIOUS_PATH,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("AnomalyDetector")


class AnomalyDetector:
    """
    Gestionnaire centralisé pour la détection et le signalement des anomalies de sécurité.
    Reçoit les alertes de whitelist, d'intégrité, de chemins suspects et de privilèges.
    """

    def __init__(self, event_queue: Optional[EventQueue] = None):
        """
        Initialise le détecteur d'anomalies.

        :param event_queue: File d'événements pour publier les alertes de sécurité.
        """
        self.events = event_queue
        self._lock = threading.Lock()
        self._anomalies: List[Dict[str, Any]] = []

    def report_anomaly(
        self,
        anomaly_type: str,
        details: Dict[str, Any],
        severity: str = EventSeverity.ELEVEE,
    ) -> Dict[str, Any]:
        """
        Enregistre une anomalie de sécurité et la transmet à EventQueue si configuré.

        :param anomaly_type: Type d'anomalie (ex: NOT_WHITELISTED, SUSPICIOUS_PATH).
        :param details: Données de contexte sur l'incident.
        :param severity: Gravité de l'événement (INFO, MOYENNE, ELEVEE).
        :return: Dictionnaire représentant l'incident consigné.
        """
        record = {
            "type": anomaly_type,
            "severity": severity,
            "timestamp": time.time(),
            "datetime": datetime.now().isoformat(),
            "details": details,
        }

        with self._lock:
            self._anomalies.append(record)

        pid = details.get("pid") if isinstance(details, dict) else None
        pid_prefix = f"PID={pid} | " if pid else ""
        logger.warning(f"{pid_prefix}{anomaly_type}")

        if self.events:
            self.events.publish(anomaly_type, {**details, "severity": severity})

        return record

    def report_unknown_process(
        self,
        app_id: str,
        executable: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Signale la tentative de lancement ou l'exécution d'un processus inconnu / non autorisé.

        :param app_id: Identifiant de l'application supervisée.
        :param executable: Chemin de l'exécutable non autorisé.
        :param details: Informations supplémentaires optionnelles.
        :return: L'enregistrement de l'anomalie.
        """
        ctx = {
            "id": app_id,
            "executable": executable,
            "reason": "Exécutable absent de la liste blanche autorisée (whitelist)",
        }
        if details:
            ctx.update(details)

        return self.report_anomaly(
            anomaly_type=NOT_WHITELISTED,
            details=ctx,
            severity=EventSeverity.ELEVEE,
        )

    def report_suspicious_path(
        self,
        app_id: str,
        executable: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Signale un exécutable situé dans un répertoire suspect (ex: /tmp, /dev/shm).

        :param app_id: Identifiant de l'application supervisée.
        :param executable: Chemin de l'exécutable suspect.
        :param details: Informations supplémentaires optionnelles.
        :return: L'enregistrement de l'anomalie.
        """
        ctx = {
            "id": app_id,
            "executable": executable,
            "reason": "Exécutable situé dans un répertoire suspect (SEC03)",
        }
        if details:
            ctx.update(details)

        return self.report_anomaly(
            anomaly_type=SUSPICIOUS_PATH,
            details=ctx,
            severity=EventSeverity.ELEVEE,
        )

    def report_root_process(
        self,
        app_id: str,
        pid: int,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Signale l'exécution d'un processus ou d'un processus enfant avec les privilèges root.

        :param app_id: Identifiant de l'application supervisée.
        :param pid: Identifiant du processus (PID).
        :param details: Informations supplémentaires optionnelles.
        :return: L'enregistrement de l'anomalie.
        """
        ctx = {
            "id": app_id,
            "pid": pid,
            "reason": "Processus ou processus enfant exécuté avec les privilèges root (SEC04)",
        }
        if details:
            ctx.update(details)

        return self.report_anomaly(
            anomaly_type=ROOT_PROCESS,
            details=ctx,
            severity=EventSeverity.ELEVEE,
        )

    def get_anomalies(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Retourne la liste des anomalies enregistrées.
        """
        with self._lock:
            if limit is not None:
                return list(self._anomalies[-limit:])
            return list(self._anomalies)

    def clear(self) -> None:
        """
        Efface l'historique des anomalies enregistrées.
        """
        with self._lock:
            self._anomalies.clear()

