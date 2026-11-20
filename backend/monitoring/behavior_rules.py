"""
Module de règles comportementales pour ProcessGuard (Section 6.2, F12, F14).
Définit et évalue les seuils limites de consommation CPU, mémoire RAM et nombre d'enfants.
Détecte les violations de seuils et les transmet à AnomalyDetector et EventQueue.
"""

from dataclasses import dataclass, field
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Union

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import (
    DEFAULT_POLL_INTERVAL_S,
    EXCESSIVE_CHILDREN,
    EventSeverity,
    HIGH_CPU,
    HIGH_MEMORY,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("BehaviorRules")

# Seuils par défaut
DEFAULT_MAX_CPU: float = 90.0
DEFAULT_MAX_RSS_MB: float = 500.0
DEFAULT_MAX_CHILDREN: int = 15


@dataclass
class Rule:
    """
    Règle définissant les plafonds comportementaux autorisés pour un processus.
    """
    max_cpu: float = DEFAULT_MAX_CPU          # Pourcentage CPU maximal (ex: 90.0%)
    max_rss_mb: float = DEFAULT_MAX_RSS_MB      # Mémoire RAM RSS maximale en Mo (ex: 500.0 Mo)
    max_children: int = DEFAULT_MAX_CHILDREN    # Nombre maximal de processus enfants (ex: 15)
    app_id: Optional[str] = None               # Identifiant de l'application cible (None = règle globale)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], app_id: Optional[str] = None) -> "Rule":
        """
        Instancie une règle depuis un dictionnaire de configuration.
        Utilise les valeurs par défaut pour les clés absentes ou None.

        :param data: Dictionnaire de configuration (ex: section 'monitoring' ou 'security').
        :param app_id: Identifiant optionnel de l'application.
        :return: Instance Rule initialisée.
        """
        if not isinstance(data, dict):
            return cls(app_id=app_id)

        # Extraction CPU : supporte 'max_cpu', 'max_cpu_percent', 'cpu_limit'
        cpu_val = data.get("max_cpu", data.get("max_cpu_percent", data.get("cpu_limit")))
        try:
            max_cpu = float(cpu_val) if cpu_val is not None else DEFAULT_MAX_CPU
        except (ValueError, TypeError):
            max_cpu = DEFAULT_MAX_CPU

        # Extraction RAM : supporte 'max_rss_mb', 'max_memory_mb', 'memory_limit_mb'
        mem_val = data.get("max_rss_mb", data.get("max_memory_mb", data.get("memory_limit_mb")))
        try:
            max_rss_mb = float(mem_val) if mem_val is not None else DEFAULT_MAX_RSS_MB
        except (ValueError, TypeError):
            max_rss_mb = DEFAULT_MAX_RSS_MB

        # Extraction Enfants : supporte 'max_children', 'max_child_processes'
        children_val = data.get("max_children", data.get("max_child_processes"))
        try:
            max_children = int(children_val) if children_val is not None else DEFAULT_MAX_CHILDREN
        except (ValueError, TypeError):
            max_children = DEFAULT_MAX_CHILDREN

        return cls(
            max_cpu=max_cpu,
            max_rss_mb=max_rss_mb,
            max_children=max_children,
            app_id=app_id or data.get("id"),
        )

    @classmethod
    def from_file(
        cls,
        filepath: Union[str, Path],
        app_id: Optional[str] = None,
    ) -> "Rule":
        """
        Lit les seuils d'une règle depuis un fichier JSON de configuration.

        :param filepath: Chemin vers le fichier JSON.
        :param app_id: Identifiant spécifique de l'application à extraire, ou None pour les seuils globaux.
        :return: Instance Rule correspondante.
        """
        rules_map = load_rules_from_file(filepath)
        if app_id and app_id in rules_map:
            return rules_map[app_id]
        return rules_map.get("default", cls())


def load_rules_from_file(filepath: Union[str, Path]) -> Dict[str, Rule]:
    """
    Charge l'ensemble des règles de comportement définies dans un fichier JSON.
    Gère la règle par défaut (sections globales 'security' et 'monitoring')
    et les règles spécifiques à chaque processus de la section 'processes'.

    :param filepath: Chemin du fichier JSON (str ou Path).
    :return: Dictionnaire {app_id: Rule} avec une clé 'default' pour la règle globale.
    """
    p = Path(filepath)
    if not p.exists():
        logger.warning(f"Fichier de configuration introuvable : {filepath}. Utilisation des règles par défaut.")
        return {"default": Rule()}

    try:
        with open(p, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as err:
        logger.error(f"Erreur lors de la lecture du fichier JSON {filepath} : {err}")
        return {"default": Rule()}

    rules: Dict[str, Rule] = {}

    # 1. Règle globale par défaut (sections 'security' et 'monitoring')
    global_sec = cfg.get("security", {}) if isinstance(cfg.get("security"), dict) else {}
    global_mon = cfg.get("monitoring", {}) if isinstance(cfg.get("monitoring"), dict) else {}

    default_children = global_sec.get("max_children", DEFAULT_MAX_CHILDREN)
    default_cpu = global_mon.get("max_cpu_percent", global_mon.get("max_cpu", DEFAULT_MAX_CPU))
    default_mem = global_mon.get("max_memory_mb", global_mon.get("max_rss_mb", DEFAULT_MAX_RSS_MB))

    default_rule = Rule(
        max_cpu=float(default_cpu) if default_cpu is not None else DEFAULT_MAX_CPU,
        max_rss_mb=float(default_mem) if default_mem is not None else DEFAULT_MAX_RSS_MB,
        max_children=int(default_children) if default_children is not None else DEFAULT_MAX_CHILDREN,
        app_id="default",
    )
    rules["default"] = default_rule

    # 2. Règles spécifiques par processus
    procs = cfg.get("processes", cfg.get("applications", []))
    if isinstance(procs, list):
        for proc in procs:
            if isinstance(proc, dict):
                proc_id = proc.get("id")
                if not proc_id:
                    continue

                proc_mon = proc.get("monitoring", {})
                proc_sec = proc.get("security", {})

                # Fusion des seuils spécifiques avec les valeurs par défaut globales
                c_val = proc_sec.get("max_children", proc_mon.get("max_children", default_rule.max_children))
                cpu_val = proc_mon.get("max_cpu_percent", proc_mon.get("max_cpu", default_rule.max_cpu))
                mem_val = proc_mon.get("max_memory_mb", proc_mon.get("max_rss_mb", default_rule.max_rss_mb))

                rules[proc_id] = Rule(
                    max_cpu=float(cpu_val) if cpu_val is not None else default_rule.max_cpu,
                    max_rss_mb=float(mem_val) if mem_val is not None else default_rule.max_rss_mb,
                    max_children=int(c_val) if c_val is not None else default_rule.max_children,
                    app_id=proc_id,
                )

    return rules


def evaluate(metrics: Dict[str, Any], rule: Optional[Rule] = None) -> List[Dict[str, Any]]:
    """
    Compare les métriques instantanées d'un processus avec les seuils de la règle.
    Retourne la liste des violations détectées.

    :param metrics: Dictionnaire des mesures (cpu_percent, memory_mb, children_count, etc.).
    :param rule: Règle contenant les seuils (utilise les seuils par défaut si None).
    :return: Liste de dictionnaires décrivant chaque violation détectée.
    """
    if not isinstance(metrics, dict):
        return []

    target_rule = rule if rule is not None else Rule()
    violations: List[Dict[str, Any]] = []

    # 1. Évaluation du CPU
    cpu_measured = metrics.get("cpu_percent", metrics.get("cpu", 0.0))
    try:
        cpu_val = float(cpu_measured)
        if cpu_val > target_rule.max_cpu:
            violations.append({
                "rule": "max_cpu",
                "type": HIGH_CPU,
                "measured": cpu_val,
                "threshold": target_rule.max_cpu,
                "severity": EventSeverity.MOYENNE,
                "message": f"Dépassement du seuil CPU : {cpu_val}% > {target_rule.max_cpu}%",
            })
    except (ValueError, TypeError):
        pass

    # 2. Évaluation de la mémoire RAM (en Mo)
    mem_measured = metrics.get("memory_mb", metrics.get("rss_mb", None))
    if mem_measured is None and "memory_rss_bytes" in metrics:
        try:
            mem_measured = round(metrics["memory_rss_bytes"] / (1024 * 1024), 2)
        except Exception:
            mem_measured = 0.0

    try:
        mem_val = float(mem_measured) if mem_measured is not None else 0.0
        if mem_val > target_rule.max_rss_mb:
            violations.append({
                "rule": "max_rss_mb",
                "type": HIGH_MEMORY,
                "measured": mem_val,
                "threshold": target_rule.max_rss_mb,
                "severity": EventSeverity.MOYENNE,
                "message": f"Dépassement du seuil RAM : {mem_val} Mo > {target_rule.max_rss_mb} Mo",
            })
    except (ValueError, TypeError):
        pass

    # 3. Évaluation du nombre de processus enfants
    children_measured = metrics.get("children_count", metrics.get("children", 0))
    try:
        children_val = int(children_measured)
        if children_val > target_rule.max_children:
            violations.append({
                "rule": "max_children",
                "type": EXCESSIVE_CHILDREN,
                "measured": children_val,
                "threshold": target_rule.max_children,
                "severity": EventSeverity.ELEVEE,
                "message": f"Nombre d'enfants excessif : {children_val} > {target_rule.max_children}",
            })
    except (ValueError, TypeError):
        pass

    return violations


def check_and_report(
    metrics: Dict[str, Any],
    rule: Optional[Rule] = None,
    anomaly_detector: Optional[Any] = None,
    event_queue: Optional[EventQueue] = None,
) -> List[Dict[str, Any]]:
    """
    Évalue les métriques et transmet chaque violation détectée à l'AnomalyDetector et à l'EventQueue.

    :param metrics: Dictionnaire des métriques du processus.
    :param rule: Règle de comportement appliquée.
    :param anomaly_detector: Instance AnomalyDetector pour consigner les incidents.
    :param event_queue: File d'événements pour diffuser les alertes.
    :return: Liste des violations détectées.
    """
    violations = evaluate(metrics, rule)
    if not violations:
        return []

    app_id = metrics.get("id", (rule.app_id if rule else None) or "inconnu")
    pid = metrics.get("pid", 0)

    for v in violations:
        logger.warning(
            f"Violation comportementale détectée pour '{app_id}' (PID={pid}) - {v['type']} : {v['message']}"
        )

        details = {
            "id": app_id,
            "pid": pid,
            "rule": v["rule"],
            "type": v["type"],
            "measured": v["measured"],
            "threshold": v["threshold"],
            "message": v["message"],
            "severity": v["severity"],
        }

        # 1. Alerte AnomalyDetector (qui publiera dans EventQueue si configuré)
        if anomaly_detector is not None:
            if hasattr(anomaly_detector, "report_anomaly"):
                anomaly_detector.report_anomaly(
                    anomaly_type=v["type"],
                    details=details,
                    severity=v["severity"],
                )
        elif event_queue is not None:
            # 2. Alerte directe EventQueue si aucun AnomalyDetector dédié
            event_queue.publish(v["type"], details)

    return violations
