"""
Module de surveillance réseau pour ProcessGuard (Section 6.2, F12, F14).
Surveille les sockets réseau IPv4/IPv6, adresses locales/distantes, ports en écoute
et transmet les informations collectées à EventQueue et AnomalyDetector.
"""

from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Set

import psutil

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import (
    DEFAULT_POLL_INTERVAL_S,
    EventSeverity,
    NETWORK_SAMPLE,
    NEW_PORT_OPENED,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("NetworkMonitor")


def _format_connection(conn: Any) -> Dict[str, Any]:
    """
    Convertit un objet connexion de psutil en un dictionnaire standardisé et sérialisable.

    :param conn: Objet de connexion retourné par psutil (pconn).
    :return: Dictionnaire structuré décrivant la connexion réseau.
    """
    # 1. Famille d'adresses (IPv4 / IPv6)
    family_str = "IPv4"
    if hasattr(conn, "family"):
        if conn.family == socket.AF_INET:
            family_str = "IPv4"
        elif hasattr(socket, "AF_INET6") and conn.family == socket.AF_INET6:
            family_str = "IPv6"
        else:
            family_str = str(conn.family)

    # 2. Type de protocole de transport (TCP / UDP)
    type_str = "TCP"
    if hasattr(conn, "type"):
        if conn.type == socket.SOCK_STREAM:
            type_str = "TCP"
        elif conn.type == socket.SOCK_DGRAM:
            type_str = "UDP"
        else:
            type_str = str(conn.type)

    # 3. Adresse locale (laddr: ip, port)
    local_ip = None
    local_port = None
    laddr = getattr(conn, "laddr", None)
    if laddr:
        if hasattr(laddr, "ip"):
            local_ip = laddr.ip
            local_port = getattr(laddr, "port", None)
        elif isinstance(laddr, (tuple, list)) and len(laddr) >= 2:
            local_ip = laddr[0]
            local_port = laddr[1]

    # 4. Adresse distante (raddr: ip, port)
    remote_ip = None
    remote_port = None
    raddr = getattr(conn, "raddr", None)
    if raddr:
        if hasattr(raddr, "ip"):
            remote_ip = raddr.ip
            remote_port = getattr(raddr, "port", None)
        elif isinstance(raddr, (tuple, list)) and len(raddr) >= 2:
            remote_ip = raddr[0]
            remote_port = raddr[1]

    # 5. Statut de la connexion (ex: LISTEN, ESTABLISHED, TIME_WAIT, NONE)
    status = getattr(conn, "status", "NONE")
    conn_listen = getattr(psutil, "CONN_LISTEN", "LISTEN")
    is_listening = bool(status == "LISTEN" or status == conn_listen)

    return {
        "fd": getattr(conn, "fd", -1),
        "family": family_str,
        "type": type_str,
        "local_address": local_ip,
        "local_port": local_port,
        "remote_address": remote_ip,
        "remote_port": remote_port,
        "status": status,
        "is_listening": is_listening,
    }


def connections_of(pid: int) -> List[Dict[str, Any]]:
    """
    Récupère l'ensemble des connexions réseau IPv4 et IPv6 associées à un PID.
    Utilise psutil.Process.net_connections(kind="inet").

    Gère explicitement :
    - NoSuchProcess / ZombieProcess : Processus inexistant ou terminé -> retourne [].
    - AccessDenied : Droits insuffisants de lecture sur les sockets -> retourne [].
    - RuntimeError / OSError : Restrictions de l'OS ou de l'environnement -> retourne [].

    :param pid: Identifiant du processus (PID).
    :return: Liste de dictionnaires représentant les connexions réseau actives.
    """
    try:
        proc = psutil.Process(pid)
        if hasattr(proc, "net_connections"):
            raw_conns = proc.net_connections(kind="inet")
        elif hasattr(proc, "connections"):
            raw_conns = proc.connections(kind="inet")
        else:
            return []

        return [_format_connection(c) for c in raw_conns]

    except (psutil.NoSuchProcess, psutil.ZombieProcess) as err:
        logger.debug(f"Processus PID {pid} non trouvé lors de la détection réseau : {err}")
        return []

    except psutil.AccessDenied as err:
        logger.warning(f"Accès refusé pour inspecter les connexions du PID {pid} : {err}")
        return []

    except (RuntimeError, OSError) as err:
        logger.warning(f"Restriction système lors de l'inspection réseau du PID {pid} : {err}")
        return []

    except Exception as err:
        logger.error(f"Erreur inattendue lors de l'inspection réseau du PID {pid} : {err}")
        return []


def listening_ports(pid: int) -> List[int]:
    """
    Récupère la liste triée et dédupliquée des ports locaux actuellement en écoute
    (status == 'LISTEN') pour le processus spécifié.

    :param pid: Identifiant du processus (PID).
    :return: Liste des ports en écoute (ex: [80, 443, 8080]).
    """
    try:
        conns = connections_of(pid)
        ports: Set[int] = {
            c["local_port"]
            for c in conns
            if c.get("is_listening") and c.get("local_port") is not None
        }
        return sorted(list(ports))
    except Exception as err:
        logger.warning(f"Erreur lors de la récupération des ports en écoute du PID {pid} : {err}")
        return []


def format_security_context(
    pid: int,
    connections: List[Dict[str, Any]],
    listening_ports_list: List[int],
) -> Dict[str, Any]:
    """
    Formate les métriques et métadonnées réseau collectées sous une forme
    directement exploitable par l'AnomalyDetector et le SecurityManager.

    Permet de détecter :
    - Nouveaux ports en écoute inattendus (ex: backdoors, reverse shell listeners).
    - Connexions sortantes vers des adresses distantes suspectes.
    - Sockets ouverts sur des interfaces non autorisées (0.0.0.0 vs 127.0.0.1).

    :param pid: Identifiant du processus.
    :param connections: Liste des connexions formatées.
    :param listening_ports_list: Liste des ports en écoute.
    :return: Snapshot de contexte de sécurité réseau.
    """
    established = [c for c in connections if c.get("status") == "ESTABLISHED"]
    remote_peers = [
        {"ip": c["remote_address"], "port": c["remote_port"], "type": c.get("type")}
        for c in connections
        if c.get("remote_address") is not None
    ]

    return {
        "pid": pid,
        "timestamp": time.time(),
        "listening_ports": listening_ports_list,
        "open_sockets_count": len(connections),
        "established_connections_count": len(established),
        "established_connections": established,
        "remote_peers": remote_peers,
        "all_connections": connections,
    }


def compare_with_ss(
    pid: int,
    detected_connections: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Compare les connexions et ports réseau détectés avec la commande système Linux 'ss -tnp'.

    :param pid: Identifiant du processus à analyser.
    :param detected_connections: Liste optionnelle des connexions déjà obtenues via connections_of(pid).
    :return: Dictionnaire contenant le rapport de concordance avec ss.
    """
    ss_binary = shutil.which("ss")
    if not ss_binary:
        return {
            "ss_available": False,
            "pid": pid,
            "reason": "La commande 'ss' n'est pas installée ou accessible dans le PATH.",
            "match": None,
        }

    try:
        proc_res = subprocess.run(
            ["ss", "-tnp"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc_res.returncode != 0:
            return {
                "ss_available": True,
                "pid": pid,
                "error": f"ss a échoué avec le code {proc_res.returncode} : {proc_res.stderr.strip()}",
                "match": None,
            }

        lines = proc_res.stdout.splitlines()
        matching_lines = [
            line for line in lines
            if f"pid={pid}" in line or f"pid={pid}," in line
        ]

        # Analyse des ports locaux dans la sortie de ss
        ss_ports = []
        for line in matching_lines:
            tokens = line.split()
            # Dans ss, l'adresse locale se trouve généralement en position 3 ou 4
            for token in tokens:
                if ":" in token and not token.startswith("users:"):
                    port_candidate = token.rsplit(":", 1)[1]
                    if port_candidate.isdigit():
                        ss_ports.append(int(port_candidate))

        detected = detected_connections if detected_connections is not None else connections_of(pid)
        detected_ports = sorted(list({
            c["local_port"] for c in detected if c.get("local_port") is not None
        }))
        ss_ports = sorted(list(set(ss_ports)))

        # Vérification de concordance
        match = (set(detected_ports) == set(ss_ports)) if ss_ports else (len(detected_ports) == 0)

        return {
            "ss_available": True,
            "pid": pid,
            "ss_output_lines": matching_lines,
            "ss_ports": ss_ports,
            "detected_ports": detected_ports,
            "match": match,
        }

    except Exception as err:
        logger.warning(f"Erreur lors de l'exécution de ss -tnp pour le PID {pid} : {err}")
        return {
            "ss_available": True,
            "pid": pid,
            "error": str(err),
            "match": None,
        }


class NetworkMonitor:
    """
    Moniteur d'arrière-plan surveillant périodiquement l'activité réseau
    des processus supervisés par le ProcessManager.
    Transmet les métriques à EventQueue et met les données à disposition d'AnomalyDetector.
    """

    def __init__(
        self,
        process_manager: Any,
        event_queue: Optional[EventQueue] = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL_S,
    ):
        """
        Initialise le moniteur réseau.

        :param process_manager: Instance du gestionnaire de processus (ProcessManager).
        :param event_queue: File d'événements pour publier les métriques et alertes réseau.
        :param poll_interval: Intervalle d'échantillonnage en secondes (défaut : 2.0s).
        """
        self.pm = process_manager
        self.events = event_queue
        self.poll_interval = max(0.1, float(poll_interval))

        # Synchronisation multi-thread
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Caches locaux protégés par verrou
        self._latest_connections: Dict[str, List[Dict[str, Any]]] = {}
        self._latest_snapshots: Dict[str, Dict[str, Any]] = {}
        self._known_listening_ports: Dict[str, Set[int]] = {}

    def collect_all(self) -> Dict[str, Dict[str, Any]]:
        """
        Effectue un cycle de collecte réseau sur l'ensemble des processus supervisés actifs.
        Publie les événements NETWORK_SAMPLE et NEW_PORT_OPENED si de nouveaux ports sont ouverts.

        :return: Dictionnaire {app_id: snapshot_reseau} des processus supervisés.
        """
        if self.pm is None:
            return {}

        active_records = [
            r for r in self.pm.list_all()
            if hasattr(r, "is_active") and r.is_active() and getattr(r, "pid", None) is not None
        ]

        current_results: Dict[str, Dict[str, Any]] = {}
        active_ids: Set[str] = set()

        for record in active_records:
            pid = record.pid
            app_id = record.id
            active_ids.add(app_id)

            conns = connections_of(pid)
            ports = listening_ports(pid)
            snapshot = format_security_context(pid, conns, ports)
            snapshot["id"] = app_id
            snapshot["name"] = getattr(record, "name", app_id)

            with self._lock:
                self._latest_connections[app_id] = conns
                self._latest_snapshots[app_id] = snapshot

            current_results[app_id] = snapshot

            # Publication des informations collectées dans l'EventQueue
            if self.events:
                # Événement d'échantillon réseau régulier
                self.events.publish(
                    NETWORK_SAMPLE,
                    {
                        "id": app_id,
                        "name": snapshot["name"],
                        "pid": pid,
                        "connections": conns,
                        "listening_ports": ports,
                        "security_context": snapshot,
                        "timestamp": snapshot["timestamp"],
                    },
                )

                # Détection de nouveaux ports en écoute
                current_ports_set = set(ports)
                if app_id in self._known_listening_ports:
                    prev_ports = self._known_listening_ports[app_id]
                    new_ports = current_ports_set - prev_ports
                    if new_ports:
                        logger.warning(
                            f"Nouveau(x) port(s) en écoute détecté(s) pour '{app_id}' (PID={pid}) : "
                            f"{sorted(list(new_ports))}"
                        )
                        self.events.publish(
                            NEW_PORT_OPENED,
                            {
                                "id": app_id,
                                "name": snapshot["name"],
                                "pid": pid,
                                "new_ports": sorted(list(new_ports)),
                                "all_listening_ports": ports,
                                "severity": EventSeverity.MOYENNE,
                            },
                        )

            # Mise à jour des ports connus
            self._known_listening_ports[app_id] = set(ports)

        # Nettoyage des processus arrêtés
        with self._lock:
            for dead_id in list(self._latest_connections.keys()):
                if dead_id not in active_ids:
                    self._latest_connections.pop(dead_id, None)
                    self._latest_snapshots.pop(dead_id, None)
                    self._known_listening_ports.pop(dead_id, None)

        return current_results

    def get_connections(self, app_id: str) -> List[Dict[str, Any]]:
        """
        Retourne la liste des connexions réseau les plus récentes pour une application donnée.
        """
        with self._lock:
            return list(self._latest_connections.get(app_id, []))

    def get_listening_ports(self, app_id: str) -> List[int]:
        """
        Retourne la liste des ports en écoute les plus récents pour une application donnée.
        """
        with self._lock:
            return sorted(list(self._known_listening_ports.get(app_id, set())))

    def get_security_snapshot(self, app_id: str) -> Optional[Dict[str, Any]]:
        """
        Retourne le snapshot de sécurité réseau formaté pour l'AnomalyDetector.
        """
        with self._lock:
            snap = self._latest_snapshots.get(app_id)
            return dict(snap) if snap is not None else None

    def get_all_snapshots(self) -> Dict[str, Dict[str, Any]]:
        """
        Retourne l'ensemble des snapshots de sécurité réseau pour tous les processus actifs.
        """
        with self._lock:
            return {k: dict(v) for k, v in self._latest_snapshots.items()}

    def start(self) -> None:
        """
        Démarre la boucle de surveillance réseau dans un thread d'arrière-plan.
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                logger.warning("NetworkMonitor est déjà en cours d'exécution.")
                return

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="NetworkMonitorThread",
                daemon=True,
            )
            self._thread.start()
            logger.info("Thread NetworkMonitor démarré avec succès.")

    def stop(self, timeout: float = 2.0) -> None:
        """
        Arrête la boucle de surveillance réseau en arrière-plan.
        """
        self._stop_event.set()
        thread = None
        with self._lock:
            thread = self._thread
            self._thread = None

        if thread and thread.is_alive():
            thread.join(timeout=timeout)
            logger.info("Thread NetworkMonitor arrêté.")

    def _run(self) -> None:
        """
        Boucle d'exécution périodique du thread de surveillance réseau.
        """
        logger.debug("Boucle de surveillance réseau lancée.")
        while not self._stop_event.is_set():
            try:
                self.collect_all()
            except Exception as err:
                logger.error(f"Erreur inattendue dans la boucle NetworkMonitor : {err}")

            self._stop_event.wait(self.poll_interval)
