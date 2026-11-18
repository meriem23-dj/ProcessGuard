"""
Gestionnaire central de processus pour ProcessGuard (Section 6.2, F03, F07).
Responsable du démarrage sécurisé, de la capture d'identité (anti-recyclage PID),
de la collecte asynchrone des flux (OutputCollector) et de l'arrêt gracieux
avec escalade vers SIGKILL (kill -TERM / kill -KILL group).
"""

from datetime import datetime
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Union

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.output_collector import OutputCollector
from backend.core.process_record import ProcessRecord
from backend.core.process_state import ProcessState
from backend.monitoring.process_identity import get_identity, same_process
from backend.platform import linux_process
from backend.security.process_whitelist import ProcessWhitelist
from backend.utils.constants import NOT_WHITELISTED, PROCESS_STARTED, PROCESS_STOPPED
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("ProcessManager")


class ProcessManager:
    """
    Gestionnaire responsable du cycle de vie des processus supervisés.
    Thread-safe et résilient aux attaques par réutilisation de PID.
    """

    def __init__(
        self,
        events: Optional[EventQueue] = None,
        whitelist: Optional[Union[ProcessWhitelist, Any]] = None,
        whitelist_enabled: bool = False,
        anomaly_detector: Optional[Any] = None,
    ):
        """
        Initialise le gestionnaire de processus.

        :param events: File d'événements centralisée (EventQueue) pour notifier l'API et le Frontend.
        :param whitelist: Gestionnaire ProcessWhitelist ou liste d'exécutables autorisés.
        :param whitelist_enabled: Active le filtrage strict de la liste blanche au lancement.
        :param anomaly_detector: Instance d'AnomalyDetector optionnelle pour notifier les incidents.
        """
        self._lock = threading.Lock()
        self._records: Dict[str, ProcessRecord] = {}
        self._collectors: Dict[str, OutputCollector] = {}
        self._identities: Dict[str, Any] = {}
        self._popen_objects: Dict[str, subprocess.Popen] = {}
        self._events: Optional[EventQueue] = events
        self._anomaly_detector: Optional[Any] = anomaly_detector
        self._is_shutting_down: bool = False  # Indicateur d'arrêt global

        # Configuration de la liste blanche (whitelist)
        if isinstance(whitelist, ProcessWhitelist):
            self._whitelist: Optional[ProcessWhitelist] = whitelist
            if anomaly_detector and not self._whitelist.anomaly_detector:
                self._whitelist.anomaly_detector = anomaly_detector
            if events and not self._whitelist.events:
                self._whitelist.events = events
        elif whitelist is not None or whitelist_enabled:
            self._whitelist = ProcessWhitelist(
                allowed=whitelist if whitelist is not None else None,
                enabled=whitelist_enabled or (whitelist is not None),
                event_queue=events,
                anomaly_detector=anomaly_detector,
            )
        else:
            self._whitelist = None

    @property
    def whitelist(self) -> Optional[ProcessWhitelist]:
        """Retourne le gestionnaire de liste blanche associé."""
        return self._whitelist

    def set_whitelist(
        self,
        whitelist: Union[ProcessWhitelist, Any],
        enabled: bool = True,
    ) -> None:
        """Configure ou met à jour la liste blanche de processus."""
        if isinstance(whitelist, ProcessWhitelist):
            self._whitelist = whitelist
        else:
            self._whitelist = ProcessWhitelist(
                allowed=whitelist,
                enabled=enabled,
                event_queue=self._events,
                anomaly_detector=self._anomaly_detector,
            )

    @property
    def is_shutting_down(self) -> bool:
        """Indique si le gestionnaire est en phase d'extinction générale."""
        with self._lock:
            return self._is_shutting_down

    def set_shutdown_flag(self, value: bool = True) -> None:
        """Active ou désactive l'indicateur d'arrêt global."""
        with self._lock:
            self._is_shutting_down = value

    def start(self, app_cfg: Dict[str, Any]) -> ProcessRecord:
        """
        Démarre un processus conformément à sa configuration JSON.

        Garanties techniques et de sécurité :
        - Refus si arrêt global en cours.
        - Validation de la configuration.
        - shell=False obligatoire (sécurité anti-injection).
        - start_new_session=True (création d'un groupe PGID distinct).
        - Enregistrement de l'empreinte d'identité (PID, create_time, username, exe).
        - Démarrage non-bloquant de OutputCollector.
        - Publication de l'événement PROCESS_STARTED.

        :param app_cfg: Dictionnaire de configuration du processus.
        :return: L'enregistrement ProcessRecord associé.
        :raises RuntimeError: Si arrêt global actif ou processus déjà en cours.
        :raises ValueError: Si la configuration est invalide.
        """
        # 1. Vérification que le superviseur n'est pas en arrêt global
        with self._lock:
            if self._is_shutting_down:
                raise RuntimeError("Démarrage refusé : le superviseur est en cours d'arrêt global.")

        # 2. Validation élémentaire de la configuration
        if not isinstance(app_cfg, dict):
            raise ValueError("La configuration de l'application doit être un dictionnaire.")

        app_id = app_cfg.get("id")
        app_name = app_cfg.get("name", app_id)
        executable = app_cfg.get("executable", app_cfg.get("command"))
        args = app_cfg.get("args", [])
        working_dir = app_cfg.get("working_directory", app_cfg.get("cwd"))

        if not app_id or not isinstance(app_id, str):
            raise ValueError("L'application doit posséder un identifiant 'id' valide.")
        if not executable or not isinstance(executable, str):
            raise ValueError(f"L'application '{app_id}' doit posséder un champ 'executable' non vide.")
        if not isinstance(args, list):
            raise ValueError(f"Les arguments 'args' de '{app_id}' doivent être une liste (shell=True interdit).")

        # Vérification qu'il n'est pas déjà actif
        with self._lock:
            existing = self._records.get(app_id)
            if existing and existing.is_active():
                raise RuntimeError(f"Le processus '{app_id}' est déjà en cours d'exécution (PID={existing.pid}).")

        # 3. Contrôle de sécurité par liste blanche (Whitelist / SEC01)
        if self._whitelist and self._whitelist.enabled:
            allowed, reason = self._whitelist.check_and_alert(app_id, executable)
            if not allowed:
                logger.warning(
                    f"Lancement refusé pour '{app_id}' : l'exécutable '{executable}' n'est pas dans la liste blanche (NOT_WHITELISTED)."
                )
                blocked_record = ProcessRecord(
                    id=app_id,
                    name=app_name,
                    executable=executable,
                    args=list(args),
                    state=ProcessState.BLOCKED,
                    working_directory=str(working_dir) if working_dir else None,
                )
                with self._lock:
                    self._records[app_id] = blocked_record
                raise PermissionError(f"Lancement refusé par la whitelist : {reason}")

        # 4. Préparation de la commande
        cmd = [executable] + [str(a) for a in args]
        cwd_path = str(working_dir) if working_dir and Path(working_dir).exists() else None

        logger.info(f"Démarrage du processus '{app_id}' ({app_name}) : {cmd}")

        # 5. Lancement avec subprocess.Popen (shell=False et start_new_session=True)
        try:
            # start_new_session=True crée un nouveau groupe de processus (PGID == PID sous Linux)
            proc = subprocess.Popen(
                cmd,
                cwd=cwd_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                text=True,
            )
        except Exception as err:
            logger.error(f"Échec du lancement de '{app_id}' : {err}")
            # Création d'un enregistrement en échec
            failed_record = ProcessRecord(
                id=app_id,
                name=app_name,
                executable=executable,
                args=list(args),
                state=ProcessState.FAILED,
                working_directory=cwd_path,
            )
            with self._lock:
                self._records[app_id] = failed_record
            raise

        pid = proc.pid

        # 5. Récupération de l'identité du processus (anti-recyclage)
        identity = get_identity(pid)

        # 6. Création de ProcessRecord
        record = ProcessRecord(
            id=app_id,
            name=app_name,
            executable=executable,
            args=list(args),
            pid=pid,
            state=ProcessState.RUNNING,
            created_at=datetime.now(),
            started_at=datetime.now(),
            working_directory=cwd_path,
        )

        # 7. Démarrage de OutputCollector
        collector = OutputCollector()
        collector.start(proc)

        # 8. Enregistrement sécurisé dans le registre avec le verrou
        with self._lock:
            self._records[app_id] = record
            self._collectors[app_id] = collector
            self._identities[app_id] = identity
            self._popen_objects[app_id] = proc

        # 9. Publication d'événement et journalisation
        if self._events:
            self._events.publish(
                PROCESS_STARTED,
                {"id": app_id, "name": app_name, "pid": pid, "executable": executable},
            )

        logger.info(f"Processus '{app_id}' initialisé avec succès : PID={pid}")
        return record

    def stop(self, id: str, grace: Optional[float] = None) -> bool:
        """
        Arrête un processus de façon ordonnée et sécurisée :
        1. Vérifie l'identité pour se prémunir du recyclage de PID.
        2. Émet SIGTERM à l'ensemble du groupe (kill_group).
        3. Attend la fin du processus dans la limite du délai de grâce.
        4. Si le processus résiste, escalade vers SIGKILL (kill -KILL group).
        5. Met à jour le statut, le code de retour et notifie via event_queue.

        :param id: Identifiant du processus.
        :param grace: Délai d'attente gracieux en secondes (défaut: 5.0s).
        :return: True si arrêté avec succès, False sinon.
        """
        with self._lock:
            record = self._records.get(id)
            proc = self._popen_objects.get(id)
            saved_id = self._identities.get(id)

        if not record or not proc:
            logger.warning(f"Impossible d'arrêter '{id}' : processus non trouvé dans le registre.")
            return False

        pid = record.pid
        if pid is None or proc.poll() is not None:
            # Processus déjà terminé
            self._finalize_stop(record, proc.returncode if proc else 0)
            return True

        grace_period = grace if grace is not None else 5.0
        logger.info(f"Demande d'arrêt pour '{id}' (PID={pid}) avec délai de grâce de {grace_period}s.")

        # 1. Vérification de l'identité avant d'envoyer tout signal
        current_id = get_identity(pid)
        if saved_id is not None and current_id is not None:
            if not same_process(saved_id, current_id):
                logger.error(
                    f"Alerte sécurité : Le PID {pid} a été recyclé ! "
                    f"L'identité actuelle ne correspond pas à '{id}'. Envoi de signaux bloqué."
                )
                with self._lock:
                    record.state = ProcessState.FAILED
                return False

        # Passage en état transitoire STOPPING
        with self._lock:
            record.state = ProcessState.STOPPING

        # 2. Envoi de SIGTERM au groupe de processus
        self._signal_group(pid, proc, force=False)

        # 3. Attente avec délai de grâce
        terminated = False
        t_deadline = time.time() + grace_period

        while time.time() < t_deadline:
            ret = proc.poll()
            if ret is not None:
                terminated = True
                break
            time.sleep(0.1)

        # 4. Si non terminé dans le délai imparti : escalade vers SIGKILL
        if not terminated:
            logger.warning(
                f"Le processus '{id}' (PID={pid}) n'a pas répondu à SIGTERM après {grace_period}s. "
                f"Escalade vers SIGKILL..."
            )
            self._signal_group(pid, proc, force=True)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                logger.error(f"Impossible de terminer de force '{id}' (PID={pid}).")

        # 5. Finalisation et mise à jour de l'état
        self._finalize_stop(record, proc.returncode)
        return True

    def _signal_group(self, pid: int, proc: subprocess.Popen, force: bool = False) -> None:
        """Émet un signal à l'ensemble du groupe de processus selon l'OS."""
        if sys.platform.startswith("linux") or os.name == "posix":
            sig = linux_process.SIGKILL if force else linux_process.SIGTERM
            linux_process.kill_group(pid, sig)
        else:
            # Windows fallback
            if force:
                proc.kill()
            else:
                proc.terminate()

    def _finalize_stop(self, record: ProcessRecord, return_code: Optional[int]) -> None:
        """Met à jour l'enregistrement et émet l'événement PROCESS_STOPPED."""
        with self._lock:
            record.state = ProcessState.STOPPED
            record.stopped_at = datetime.now()
            record.return_code = return_code

        logger.info(
            f"Processus '{record.id}' arrêté (Code={return_code}, "
            f"Interprétation={record.interpret_return_code()})."
        )

        if self._events:
            self._events.publish(
                PROCESS_STOPPED,
                {
                    "id": record.id,
                    "pid": record.pid,
                    "return_code": return_code,
                    "exit_signal": record.interpret_return_code(),
                },
            )

    def get(self, id: str) -> Optional[ProcessRecord]:
        """
        Récupère l'enregistrement d'un processus sous protection du verrou.

        :param id: Identifiant du processus.
        :return: Instance de ProcessRecord ou None si introuvable.
        """
        with self._lock:
            return self._records.get(id)

    def list_all(self) -> List[ProcessRecord]:
        """
        Retourne la liste de tous les enregistrements sous protection du verrou.

        :return: Copie de la liste des ProcessRecord.
        """
        with self._lock:
            return list(self._records.values())

    def get_collector(self, id: str) -> Optional[OutputCollector]:
        """Récupère le collecteur de sorties associé à un processus."""
        with self._lock:
            return self._collectors.get(id)

    def shutdown_all(self, grace: float = 3.0) -> None:
        """Arrête l'intégralité des processus actifs et active l'indicateur d'arrêt."""
        self.set_shutdown_flag(True)
        active_ids = [r.id for r in self.list_all() if r.is_active()]
        logger.info(f"Arrêt global demandé pour {len(active_ids)} processus actifs...")
        for app_id in active_ids:
            self.stop(app_id, grace=grace)


if __name__ == "__main__":
    print("=== Test du ProcessManager ===")
    from backend.utils.logger import setup_logging
    setup_logging(level=10)

    events = EventQueue()
    pm = ProcessManager(events=events)
    exp_dir = Path(__file__).resolve().parent.parent.parent / "experiments"

    # 1. Test de démarrage et d'arrêt propre (demo_sleep.py)
    print("\n--- 1. Test lancement et arrêt gracieux (demo_sleep) ---")
    cfg_sleep = {
        "id": "app_sleep",
        "name": "Application Sleep",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_sleep.py"), "10"],
    }
    rec_sleep = pm.start(cfg_sleep)
    print(f"[OK] Démarré : {rec_sleep.id} (PID={rec_sleep.pid}, État={rec_sleep.state.value})")
    assert rec_sleep.is_active() is True

    time.sleep(1.0)
    # Récupération et vérification de get() et list_all()
    assert pm.get("app_sleep") is not None
    assert len(pm.list_all()) == 1

    # Arrêt gracieux (grace=2s)
    ok_stop = pm.stop("app_sleep", grace=2.0)
    print(f"[OK] Arrêté : code={rec_sleep.return_code}, signal={rec_sleep.interpret_return_code()}")
    assert ok_stop is True
    assert rec_sleep.state == ProcessState.STOPPED

    # 2. Test d'arrêt forcé avec escalade SIGKILL (demo_ignore_sigterm.py)
    print("\n--- 2. Test escalade SIGKILL (demo_ignore_sigterm) ---")
    cfg_ignore = {
        "id": "app_rebel",
        "name": "Application Rebelle",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_ignore_sigterm.py"), "15"],
    }
    rec_rebel = pm.start(cfg_ignore)
    print(f"[OK] Processus rebelle démarré : PID={rec_rebel.pid}")
    time.sleep(1.0)

    # Demande d'arrêt avec court délai de grâce (1s) -> SIGKILL forcé
    t_start = time.time()
    pm.stop("app_rebel", grace=1.0)
    t_duration = time.time() - t_start
    print(f"[OK] Arrêt forcé après {t_duration:.2f}s (Code retour={rec_rebel.return_code})")
    assert rec_rebel.state == ProcessState.STOPPED
    assert t_duration < 5.0, "L'escalade vers SIGKILL doit s'effectuer rapidement"

    # 3. Test avec des sous-processus enfants (demo_fork_children.py)
    print("\n--- 3. Test arrêt d'un programme avec processus enfants (demo_fork_children) ---")
    cfg_fork = {
        "id": "app_parent",
        "name": "Application Parent",
        "executable": sys.executable,
        "args": [str(exp_dir / "demo_fork_children.py"), "3", "10"],
    }
    rec_fork = pm.start(cfg_fork)
    print(f"[OK] Parent démarré : PID={rec_fork.pid}")
    time.sleep(1.5)  # Laisser le temps de forker les 3 enfants

    # Vérification des sorties collectées
    col = pm.get_collector("app_parent")
    if col:
        out = col.get_output("stdout")
        print(f"[OK] Lignes capturées par OutputCollector ({len(out)}) :")
        for line in out[:4]:
            print(f"     {line}")

    # Arrêt de tout le groupe (parent + enfants)
    pm.stop("app_parent", grace=1.0)
    print(f"[OK] Groupe d'enfants neutralisé avec succès (Code={rec_fork.return_code})")
    assert rec_fork.state == ProcessState.STOPPED

    # 4. Vérification de la file d'événements
    drained_events = events.drain()
    print(f"\n[OK] Événements publiés capturés dans EventQueue ({len(drained_events)}) :")
    for ev in drained_events:
        print(f"     -> {ev['type']} : {ev['data']}")

    print("\n[SUCCÈS] Tous les tests du ProcessManager sont validés avec succès !")
