"""
Module de surveillance des ressources système pour ProcessGuard (Section 6.2, F12, F14).
Mesure périodiquement la consommation CPU, mémoire RAM et le nombre de processus enfants
des processus supervisés et transmet les métriques via EventQueue.
"""

from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, Optional

import psutil

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import (
    DEFAULT_POLL_INTERVAL_S,
    EXCESSIVE_CHILDREN,
    HIGH_CPU,
    HIGH_MEMORY,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("ResourceMonitor")


def sample(pid: int, proc_cache: Optional[Dict[int, psutil.Process]] = None) -> Optional[Dict[str, Any]]:
    """
    Mesure ponctuelle de la consommation de ressources d'un processus :
    - Utilisation du CPU (en pourcentage).
    - Mémoire vive RAM (taille résidente RSS en octets et en Mo, et pourcentage).
    - Nombre de processus enfants (arborescence descendante).

    Gère explicitement les exceptions système :
    - psutil.NoSuchProcess : Processus inexistant ou déjà terminé.
    - psutil.AccessDenied : Droits insuffisants pour inspecter le processus.
    - psutil.ZombieProcess : Processus zombie.

    :param pid: Identifiant du processus (PID).
    :param proc_cache: Cache optionnel de psutil.Process pour la précision du delta CPU.
    :return: Dictionnaire de métriques ou None si inaccessible.
    """
    try:
        # Récupération ou instanciation de l'objet Process
        if proc_cache is not None and pid in proc_cache:
            proc = proc_cache[pid]
            if not proc.is_running():
                proc_cache.pop(pid, None)
                proc = psutil.Process(pid)
                proc_cache[pid] = proc
        else:
            proc = psutil.Process(pid)
            if proc_cache is not None:
                proc_cache[pid] = proc

        # 1. Mesure de l'utilisation CPU (non-bloquante avec interval=None)
        cpu_percent = proc.cpu_percent(interval=None)

        # 2. Mesure de la mémoire RAM
        mem_info = proc.memory_info()
        rss_bytes = mem_info.rss
        rss_mb = round(rss_bytes / (1024 * 1024), 2)
        mem_percent = round(proc.memory_percent(), 2)

        # 3. Comptage des processus enfants
        try:
            children = proc.children(recursive=True)
            children_count = len(children)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            children_count = 0

        return {
            "pid": pid,
            "cpu_percent": cpu_percent,
            "memory_rss_bytes": rss_bytes,
            "memory_mb": rss_mb,
            "memory_percent": mem_percent,
            "children_count": children_count,
            "timestamp": time.time(),
        }

    except (psutil.NoSuchProcess, psutil.ZombieProcess) as err:
        if proc_cache is not None:
            proc_cache.pop(pid, None)
        logger.debug(f"Processus PID {pid} non trouvé lors de l'échantillonnage : {err}")
        return None

    except psutil.AccessDenied as err:
        if proc_cache is not None:
            proc_cache.pop(pid, None)
        logger.warning(f"Accès refusé pour mesurer les ressources du PID {pid} : {err}")
        return None

    except Exception as err:
        if proc_cache is not None:
            proc_cache.pop(pid, None)
        logger.error(f"Erreur inattendue lors de la mesure du PID {pid} : {err}")
        return None


class ResourceMonitor:
    """
    Moniteur d'arrière-plan mesurant périodiquement les ressources de tous les processus
    supervisés par le ProcessManager.
    """

    def __init__(
        self,
        process_manager: Any,
        event_queue: Optional[EventQueue] = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL_S,
        max_cpu_percent: float = 90.0,
        max_memory_mb: float = 500.0,
        max_children: int = 15,
    ):
        """
        Initialise le moniteur de ressources.

        :param process_manager: Instance du gestionnaire de processus (ProcessManager).
        :param event_queue: File d'événements pour transmettre les mesures et alertes.
        :param poll_interval: Période d'échantillonnage en secondes (défaut : 2.0s).
        :param max_cpu_percent: Seuil d'alerte CPU élevé.
        :param max_memory_mb: Seuil d'alerte consommation RAM élevée (en Mo).
        :param max_children: Seuil d'alerte nombre d'enfants excessif.
        """
        self.pm = process_manager
        self.events = event_queue
        self.poll_interval = max(0.1, float(poll_interval))

        # Seuils d'alerte
        self.max_cpu_percent = float(max_cpu_percent)
        self.max_memory_mb = float(max_memory_mb)
        self.max_children = int(max_children)

        # Synchronisation et état
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Stockage local des dernières métriques {app_id: dict_metriques}
        self._latest_samples: Dict[str, Dict[str, Any]] = {}
        self._proc_cache: Dict[int, psutil.Process] = {}
        self._monitored_pids: set = set()

    def collect_all(self) -> Dict[str, Dict[str, Any]]:
        """
        Effectue une passe de mesure sur l'ensemble des processus supervisés actifs.
        Transmet chaque mesure et génère des événements d'alerte si des seuils sont franchis.

        :return: Dictionnaire {app_id: métriques} des mesures courantes.
        """
        # Récupération des processus actifs depuis ProcessManager
        active_records = [
            r for r in self.pm.list_all()
            if r.is_active() and r.pid is not None
        ]

        current_metrics: Dict[str, Dict[str, Any]] = {}
        active_pids = set()

        for record in active_records:
            pid = record.pid
            app_id = record.id
            active_pids.add(pid)

            if pid not in self._monitored_pids:
                self._monitored_pids.add(pid)
                logger.info(f"PID={pid} | Monitoring started")

            metrics = sample(pid, proc_cache=self._proc_cache)
            if metrics is not None:
                metrics["id"] = app_id
                metrics["name"] = record.name
                current_metrics[app_id] = metrics

                with self._lock:
                    self._latest_samples[app_id] = metrics

                # 1. Envoi systématique de la mesure à EventQueue
                if self.events:
                    self.events.publish("RESOURCE_SAMPLE", metrics)

                    # 2. Détection de dépassement de seuil CPU (HIGH_CPU)
                    if metrics["cpu_percent"] > self.max_cpu_percent:
                        logger.warning(f"PID={pid} | {HIGH_CPU}")
                        self.events.publish(
                            HIGH_CPU,
                            {"id": app_id, "pid": pid, "cpu_percent": metrics["cpu_percent"]},
                        )

                    # 3. Détection de dépassement de seuil RAM (HIGH_MEMORY)
                    if metrics["memory_mb"] > self.max_memory_mb:
                        logger.warning(f"PID={pid} | {HIGH_MEMORY}")
                        self.events.publish(
                            HIGH_MEMORY,
                            {"id": app_id, "pid": pid, "memory_mb": metrics["memory_mb"]},
                        )

                    # 4. Détection d'enfants excessifs (EXCESSIVE_CHILDREN)
                    if metrics["children_count"] > self.max_children:
                        logger.warning(f"PID={pid} | {EXCESSIVE_CHILDREN}")
                        self.events.publish(
                            EXCESSIVE_CHILDREN,
                            {"id": app_id, "pid": pid, "children_count": metrics["children_count"]},
                        )

        # Nettoyage du cache psutil des processus qui ne tournent plus
        cached_pids = list(self._proc_cache.keys())
        for p in cached_pids:
            if p not in active_pids:
                self._proc_cache.pop(p, None)
                if p in self._monitored_pids:
                    self._monitored_pids.discard(p)
                    logger.info(f"PID={p} | Monitoring stopped")

        return current_metrics

    def _run_loop(self) -> None:
        """Boucle de surveillance périodique dans le thread démon."""
        logger.info(f"Démarrage de la boucle de monitoring (intervalle={self.poll_interval}s).")
        while not self._stop_event.is_set():
            try:
                self.collect_all()
            except Exception as err:
                logger.error(f"Erreur durant le cycle de surveillance des ressources : {err}")

            # Attente jusqu'au prochain intervalle (interruptible immédiatement par stop())
            self._stop_event.wait(self.poll_interval)

        logger.info("Boucle de monitoring des ressources arrêtée.")

    def start(self) -> None:
        """Démarre le thread de surveillance des ressources en arrière-plan."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                logger.debug("Le moniteur de ressources est déjà démarré.")
                return

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="ResourceMonitor-thread",
                daemon=True,
            )
            self._thread.start()
            logger.info("Moniteur de ressources démarré avec succès.")

    def stop(self) -> None:
        """Arrête proprement le thread de surveillance."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=self.poll_interval * 2)
            logger.info("Moniteur de ressources arrêté.")

    def get_metrics(self, app_id: str) -> Optional[Dict[str, Any]]:
        """Retourne la dernière mesure enregistrée pour un processus donné."""
        with self._lock:
            return self._latest_samples.get(app_id)

    def get_all_metrics(self) -> Dict[str, Dict[str, Any]]:
        """Retourne une copie de toutes les dernières mesures enregistrées."""
        with self._lock:
            return dict(self._latest_samples)

