"""
Module IncidentManager pour ProcessGuard (Section 6.2, 7.4 et Annexe A.4).
Gère la réaction automatisée aux incidents de sécurité et alertes :
- Suspension des redémarrages automatiques (suspend_restarts avec RestartPolicy).
- Gel temporaire des processus suspects via SIGSTOP pour analyse (forensics).
- Arrêt gracieux (SIGTERM) avec escalade vers l'arrêt forcé (SIGKILL).
- Application de limites de ressources via resource.setrlimit() si supporté.
- Génération systématique de rapports d'incidents JSON dans le dossier reports/.
"""

from datetime import datetime
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple, Union

import psutil

# Le module 'resource' est propre aux systèmes Unix / Linux
try:
    import resource
except ImportError:
    resource = None

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.process_record import ProcessRecord
from backend.core.process_state import ProcessState
from backend.core.restart_policy import RestartPolicy
from backend.platform import linux_process
from backend.utils.constants import (
    DEFAULT_STOP_GRACE_S,
    EXCESSIVE_CHILDREN,
    EventSeverity,
    HEARTBEAT_LOST,
    HIGH_CPU,
    HIGH_MEMORY,
    INCIDENT_REPORT_CREATED,
    NOT_WHITELISTED,
    ROOT_PROCESS,
    SUSPICIOUS_PATH,
    TIMEOUT,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("IncidentManager")

DEFAULT_REPORTS_DIR = ROOT_DIR / "reports"


class IncidentManager:
    """
    Gestionnaire des réponses aux incidents pour ProcessGuard.
    Assure le traitement gradué des alertes, la suspension préventive,
    l'arrêt ordonné et la journalisation d'audit en JSON.
    """

    def __init__(
        self,
        process_manager: Optional[Any] = None,
        event_queue: Optional[EventQueue] = None,
        reports_dir: Optional[Union[str, Path]] = None,
    ):
        """
        Initialise l'IncidentManager.
        Crée automatiquement le dossier reports/ s'il n'existe pas.

        :param process_manager: Instance du gestionnaire de processus (ProcessManager).
        :param event_queue: File d'événements pour publier INCIDENT_REPORT_CREATED.
        :param reports_dir: Chemin du dossier de stockage des rapports JSON (défaut : reports/).
        """
        self.pm = process_manager
        self.events = event_queue

        # Dossier de destination des rapports JSON
        self.reports_dir = Path(reports_dir) if reports_dir is not None else DEFAULT_REPORTS_DIR
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        # Politiques de redémarrage associées par app_id
        self._policies: Dict[str, RestartPolicy] = {}

        # Synchronisation et historiques
        self._lock = threading.Lock()
        self._incident_history: List[Dict[str, Any]] = []
        self._generated_reports: List[str] = []

    def register_restart_policy(self, app_id: str, policy: RestartPolicy) -> None:
        """
        Associe une politique de redémarrage à une application pour permettre sa suspension.
        """
        with self._lock:
            self._policies[app_id] = policy

    def suspend_restarts(
        self,
        app_id: str,
        policy: Optional[RestartPolicy] = None,
    ) -> bool:
        """
        Suspend immédiatement les redémarrages automatiques pour une application (SEC01/SEC04).
        Empêche toute boucle de relance infinie d'un processus suspect ou compromis.

        :param app_id: Identifiant de l'application.
        :param policy: Instance optionnelle de RestartPolicy.
        :return: True si suspendu avec succès.
        """
        target_policy = policy
        if target_policy is None:
            with self._lock:
                target_policy = self._policies.get(app_id)

        if target_policy is not None:
            if hasattr(target_policy, "suspend"):
                target_policy.suspend()
            else:
                target_policy.enabled = False
            logger.warning(f"Redémarrages automatiques suspendus pour l'application '{app_id}'.")
            return True

        # Si géré via ProcessManager
        if self.pm and hasattr(self.pm, "get_restart_policy"):
            pm_pol = self.pm.get_restart_policy(app_id)
            if pm_pol:
                if hasattr(pm_pol, "suspend"):
                    pm_pol.suspend()
                else:
                    pm_pol.enabled = False
                logger.warning(f"Redémarrages suspendus via ProcessManager pour '{app_id}'.")
                return True

        logger.debug(f"Aucune politique de redémarrage trouvée pour '{app_id}'.")
        return False

    def suspend_process(
        self,
        pid: int,
        record: Optional[ProcessRecord] = None,
    ) -> bool:
        """
        Gèle temporairement l'exécution du processus avec le signal SIGSTOP.
        Permet de neutraliser l'activité malveillante tout en conservant la mémoire
        intacte pour analyse (forensics / forensic audit).

        :param pid: Identifiant du processus (PID).
        :param record: Enregistrement ProcessRecord associé à actualiser (optionnel).
        :return: True si le processus a été suspendu avec succès, False sinon.
        """
        if not pid:
            return False

        success = False

        # 1. Sous Linux : envoi de SIGSTOP au groupe de processus
        try:
            if hasattr(signal, "SIGSTOP"):
                success = linux_process.kill_group(pid, linux_process.SIGSTOP)
        except Exception as err:
            logger.debug(f"Échec de l'envoi de SIGSTOP via kill_group au PID {pid} : {err}")

        # 2. Repli multi-plateforme via psutil.Process.suspend()
        if not success:
            try:
                proc = psutil.Process(pid)
                proc.suspend()
                success = True
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                logger.debug(f"PID {pid} introuvable lors de la suspension.")
                return False
            except psutil.AccessDenied as err:
                logger.warning(f"Accès refusé pour suspendre le PID {pid} : {err}")
                return False
            except Exception as err:
                logger.error(f"Erreur inattendue lors de la suspension du PID {pid} : {err}")
                return False

        if success:
            logger.warning(f"Processus PID {pid} suspendu avec succès (SIGSTOP).")
            if record is not None:
                record.state = ProcessState.SUSPENDED

        return success

    def resume_process(
        self,
        pid: int,
        record: Optional[ProcessRecord] = None,
    ) -> bool:
        """
        Reprend l'exécution d'un processus préalablement suspendu (SIGCONT).

        :param pid: Identifiant du processus (PID).
        :param record: Enregistrement ProcessRecord associé à actualiser.
        :return: True si le processus a repris, False sinon.
        """
        if not pid:
            return False

        success = False

        # 1. Sous Linux : envoi de SIGCONT au groupe
        try:
            if hasattr(signal, "SIGCONT"):
                success = linux_process.kill_group(pid, linux_process.SIGCONT)
        except Exception:
            pass

        # 2. Repli psutil
        if not success:
            try:
                proc = psutil.Process(pid)
                proc.resume()
                success = True
            except Exception:
                return False

        if success and record is not None:
            record.state = ProcessState.RUNNING

        return success

    def stop_process(
        self,
        app_id: str,
        pid: Optional[int] = None,
        grace: float = DEFAULT_STOP_GRACE_S,
        record: Optional[ProcessRecord] = None,
    ) -> bool:
        """
        Orchestre l'arrêt d'un processus : tentative d'arrêt normal (SIGTERM),
        délai de grâce, puis escalade vers l'arrêt forcé (SIGKILL) si encore actif.

        :param app_id: Identifiant de l'application supervisée.
        :param pid: Identifiant du processus (PID).
        :param grace: Délai de grâce en secondes avant SIGKILL.
        :param record: Enregistrement ProcessRecord à mettre à jour.
        :return: True si arrêté avec succès.
        """
        # 1. Délégation à ProcessManager si disponible
        if self.pm and hasattr(self.pm, "stop"):
            try:
                return self.pm.stop(app_id, grace=grace)
            except Exception as err:
                logger.warning(f"Erreur lors de l'arrêt de '{app_id}' via ProcessManager : {err}")

        # 2. Procédure autonome en secours si ProcessManager n'est pas lié
        target_pid = pid or (record.pid if record else None)
        if not target_pid:
            return False

        try:
            # Émission SIGTERM
            linux_process.kill_group(target_pid, linux_process.SIGTERM)
            deadline = time.time() + grace

            # Attente délai de grâce
            while time.time() < deadline:
                if not psutil.pid_exists(target_pid):
                    if record:
                        record.state = ProcessState.STOPPED
                    return True
                time.sleep(0.1)

            # Escalade SIGKILL
            logger.warning(f"Délai de grâce expiré pour PID {target_pid}. Escalade vers SIGKILL.")
            linux_process.kill_group(target_pid, linux_process.SIGKILL)
            if record:
                record.state = ProcessState.STOPPED
            return True
        except Exception as err:
            logger.error(f"Erreur lors de l'arrêt forcé du PID {target_pid} : {err}")
            return False

    def apply_resource_limits(
        self,
        pid: int,
        cpu_time_s: Optional[int] = None,
        max_memory_bytes: Optional[int] = None,
    ) -> bool:
        """
        Configure les limites de ressources (quotas) pour un processus via resource.setrlimit()
        ou resource.prlimit() sous Linux.

        :param pid: Identifiant du processus.
        :param cpu_time_s: Temps CPU alloué en secondes.
        :param max_memory_bytes: Mémoire maximale allouée en octets.
        :return: True si les limites ont été appliquées, False sinon.
        """
        if resource is None:
            logger.debug("Le module resource n'est pas disponible (système non-Unix).")
            return False

        try:
            # Sous Linux moderne avec support de prlimit (PID spécifique)
            if hasattr(resource, "prlimit"):
                if max_memory_bytes and hasattr(resource, "RLIMIT_AS"):
                    resource.prlimit(pid, resource.RLIMIT_AS, (max_memory_bytes, max_memory_bytes))
                if cpu_time_s and hasattr(resource, "RLIMIT_CPU"):
                    resource.prlimit(pid, resource.RLIMIT_CPU, (cpu_time_s, cpu_time_s))
                logger.info(f"Quotas de ressources appliqués au PID {pid} via prlimit().")
                return True
            else:
                return linux_process.set_process_limits(
                    cpu_time_s=cpu_time_s,
                    max_memory_bytes=max_memory_bytes,
                )
        except Exception as err:
            logger.warning(f"Impossible d'appliquer les limites de ressources au PID {pid} : {err}")
            return False

    def write_report(self, incident_data: Dict[str, Any]) -> str:
        """
        Génère et enregistre un rapport d'incident complet au format JSON dans reports/.
        S'assure automatiquement de la création du répertoire si nécessaire.
        Publie l'événement INCIDENT_REPORT_CREATED dans EventQueue.

        :param incident_data: Dictionnaire complet des données de l'incident.
        :return: Chemin d'accès absolu au fichier de rapport JSON généré.
        """
        # Création automatique du dossier s'il n'existe pas
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        app_id = incident_data.get("app_id", incident_data.get("id", "system"))
        inc_type = str(incident_data.get("type", "incident")).lower()
        now_ts = int(time.time() * 1000)

        filename = f"incident_{app_id}_{inc_type}_{now_ts}.json"
        report_path = self.reports_dir / filename

        try:
            with open(report_path, "w", encoding="utf-8") as f:
                json.dump(incident_data, f, indent=2, ensure_ascii=False)

            report_abs_path = str(report_path.resolve())

            with self._lock:
                self._generated_reports.append(report_abs_path)

            logger.info(f"Rapport d'incident consigné avec succès : {report_abs_path}")

            # Publication dans l'EventQueue
            if self.events:
                self.events.publish(
                    INCIDENT_REPORT_CREATED,
                    {
                        "app_id": app_id,
                        "type": incident_data.get("type"),
                        "severity": incident_data.get("severity"),
                        "report_path": report_abs_path,
                        "timestamp": incident_data.get("timestamp", time.time()),
                    },
                )

            return report_abs_path

        except Exception as err:
            logger.error(f"Échec de l'écriture du rapport d'incident {report_path} : {err}")
            return ""

    def handle(
        self,
        alert: Dict[str, Any],
        record: Optional[ProcessRecord] = None,
    ) -> Dict[str, Any]:
        """
        Traite une alerte ou anomalie de sécurité selon son type et sa gravité.
        Déclenche les réactions appropriées :
        - Menaces de sécurité : suspension des redémarrages, gel SIGSTOP, arrêt avec grâce/SIGKILL, état BLOCKED.
        - Dépassement de ressources : limitation/quotas ou gel SIGSTOP si critique.
        - Problèmes de liveness (timeout/heartbeat) : arrêt avec grâce.
        
        Génère systématiquement un rapport JSON consigné dans reports/.

        :param alert: Dictionnaire décrivant l'alerte reçue.
        :param record: Enregistrement ProcessRecord associé (optionnel).
        :return: Rapport complet de l'incident traité et des actions engagées.
        """
        alert_type = alert.get("type", alert.get("anomaly_type", "UNKNOWN"))
        severity = alert.get("severity", EventSeverity.MOYENNE)
        app_id = alert.get("id", alert.get("app_id", record.id if record else "system"))
        pid = alert.get("pid", record.pid if record else None)

        actions_taken: List[str] = []

        logger.warning(
            f"Traitement de l'incident '{alert_type}' [{severity.upper()}] pour '{app_id}' (PID={pid})."
        )

        # ----------------------------------------------------------------------
        # 1. Menaces critiques de sécurité (SEC01, SEC03, SEC04)
        #    NOT_WHITELISTED, SUSPICIOUS_PATH, ROOT_PROCESS, etc.
        # ----------------------------------------------------------------------
        security_threats = {NOT_WHITELISTED, SUSPICIOUS_PATH, ROOT_PROCESS}

        if alert_type in security_threats or severity == EventSeverity.ELEVEE:
            # A. Suspension des redémarrages automatiques
            if self.suspend_restarts(app_id):
                actions_taken.append("restarts_suspended")

            # B. Si le processus est actif, suspension immédiate SIGSTOP pour gel d'analyse
            if pid and psutil.pid_exists(pid):
                if self.suspend_process(pid, record):
                    actions_taken.append("sigstop_suspended")

                # C. Arrêt ordonné (SIGTERM -> grâce -> SIGKILL)
                if self.stop_process(app_id, pid=pid, grace=2.0, record=record):
                    actions_taken.append("process_stopped_with_grace")

            # D. Marquage de l'état en BLOCKED
            if record is not None:
                record.state = ProcessState.BLOCKED
                actions_taken.append("state_set_to_blocked")

        # ----------------------------------------------------------------------
        # 2. Violations de seuils de ressources (F12, F14)
        #    HIGH_CPU, HIGH_MEMORY, EXCESSIVE_CHILDREN
        # ----------------------------------------------------------------------
        elif alert_type in {HIGH_CPU, HIGH_MEMORY, EXCESSIVE_CHILDREN}:
            # Application de quotas ou limitation
            if pid and psutil.pid_exists(pid):
                self.apply_resource_limits(pid)
                actions_taken.append("resource_limits_evaluated")

                # Si excès d'enfants critique (fork-bomb potentielle), geler immédiatement
                if alert_type == EXCESSIVE_CHILDREN:
                    if self.suspend_process(pid, record):
                        actions_taken.append("sigstop_suspended")

        # ----------------------------------------------------------------------
        # 3. Violations opérationnelles et de liveness (F08, F13)
        #    HEARTBEAT_LOST, TIMEOUT
        # ----------------------------------------------------------------------
        elif alert_type in {HEARTBEAT_LOST, TIMEOUT}:
            logger.error(f"PID={pid} | Timeout detected")
            if pid and psutil.pid_exists(pid):
                if self.stop_process(app_id, pid=pid, grace=3.0, record=record):
                    actions_taken.append("process_stopped_with_grace")
                    logger.info(f"PID={pid} | Process terminated | returncode=-15")

        # ----------------------------------------------------------------------
        # 4. Génération systématique du rapport JSON d'incident
        # ----------------------------------------------------------------------
        incident_id = f"INC-{int(time.time())}-{len(self._incident_history) + 1}"
        incident_payload = {
            "incident_id": incident_id,
            "type": alert_type,
            "severity": severity,
            "app_id": app_id,
            "pid": pid,
            "timestamp": time.time(),
            "datetime": datetime.now().isoformat(),
            "alert_details": alert,
            "process_record": record.to_dict() if record and hasattr(record, "to_dict") else None,
            "actions_taken": actions_taken,
            "status": "HANDLED",
        }

        report_file = self.write_report(incident_payload)
        incident_payload["report_path"] = report_file

        with self._lock:
            self._incident_history.append(incident_payload)

        return incident_payload

    def get_incidents(self, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Retourne l'historique des incidents traités.
        """
        with self._lock:
            if limit is not None:
                return list(self._incident_history[-limit:])
            return list(self._incident_history)

    def get_reports(self) -> List[str]:
        """
        Retourne la liste des chemins des rapports JSON générés.
        """
        with self._lock:
            return list(self._generated_reports)

