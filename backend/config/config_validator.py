"""
Module de validation de la configuration de ProcessGuard (F02).
Prend en charge le schéma étendu complet (sections supervisor, security, monitoring, processes).
"""

from pathlib import Path
from typing import Any, Dict, List, Optional
from backend.config import ConfigValidationError


VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def validate_supervisor_section(supervisor: Any) -> None:
    """Valide la section 'supervisor'."""
    if not isinstance(supervisor, dict):
        raise ConfigValidationError("La section 'supervisor' doit être un objet JSON (dict).")

    # check_interval ou poll_interval_s
    check_interval = supervisor.get("check_interval", supervisor.get("poll_interval_s"))
    if check_interval is None:
        raise ConfigValidationError("Le champ 'check_interval' est obligatoire dans 'supervisor'.")
    if not isinstance(check_interval, (int, float)) or check_interval <= 0:
        raise ConfigValidationError("'check_interval' doit être un nombre strictement positif (> 0).")

    # shutdown_timeout
    if "shutdown_timeout" in supervisor:
        st = supervisor["shutdown_timeout"]
        if not isinstance(st, (int, float)) or st < 0:
            raise ConfigValidationError("'shutdown_timeout' doit être un nombre positif ou nul.")

    # log_level
    if "log_level" in supervisor:
        ll = str(supervisor["log_level"]).upper()
        if ll not in VALID_LOG_LEVELS:
            raise ConfigValidationError(f"'log_level' invalide ({ll}). Valeurs attendues : {VALID_LOG_LEVELS}")


def validate_security_section(security: Any) -> None:
    """Valide la section globale 'security'."""
    if not isinstance(security, dict):
        raise ConfigValidationError("La section 'security' doit être un objet JSON.")

    if "whitelist_enabled" in security and not isinstance(security["whitelist_enabled"], bool):
        raise ConfigValidationError("'whitelist_enabled' doit être un booléen.")

    if "verify_hash" in security and not isinstance(security["verify_hash"], bool):
        raise ConfigValidationError("'verify_hash' doit être un booléen.")

    if "suspicious_paths" in security:
        sp = security["suspicious_paths"]
        if not isinstance(sp, list) or not all(isinstance(p, str) for p in sp):
            raise ConfigValidationError("'suspicious_paths' doit être une liste de chaînes (chemins).")

    if "max_children" in security:
        mc = security["max_children"]
        if not isinstance(mc, int) or mc < 0:
            raise ConfigValidationError("'max_children' doit être un entier positif ou nul.")


def validate_monitoring_section(monitoring: Any) -> None:
    """Valide la section globale 'monitoring'."""
    if not isinstance(monitoring, dict):
        raise ConfigValidationError("La section 'monitoring' doit être un objet JSON.")

    boolean_fields = [
        "cpu_enabled",
        "memory_enabled",
        "network_enabled",
        "process_tree_enabled",
        "zombie_detection",
        "orphan_detection"
    ]
    for bf in boolean_fields:
        if bf in monitoring and not isinstance(monitoring[bf], bool):
            raise ConfigValidationError(f"'{bf}' dans la section 'monitoring' doit être un booléen.")


def validate_process_item(proc: Any, index: int, check_paths: bool = False) -> None:
    """Valide un élément de la liste 'processes' (ou 'applications')."""
    if not isinstance(proc, dict):
        raise ConfigValidationError(f"Le processus à l'index {index} doit être un objet JSON.")

    # Validation id
    if "id" not in proc or not isinstance(proc["id"], str) or not proc["id"].strip():
        raise ConfigValidationError(f"Le processus #{index} doit avoir un 'id' (chaîne non vide).")

    # Validation name
    if "name" not in proc or not isinstance(proc["name"], str) or not proc["name"].strip():
        raise ConfigValidationError(f"Le nom du processus '{proc.get('id')}' doit être une chaîne non vide.")

    # executable ou command
    exe = proc.get("executable", proc.get("command"))
    if not exe or not isinstance(exe, str) or not exe.strip():
        raise ConfigValidationError(f"Le champ 'executable' du processus '{proc['id']}' doit être une chaîne non vide.")

    # args -> shell=True strictement interdit
    if "args" not in proc or not isinstance(proc["args"], list) or not all(isinstance(a, str) for a in proc["args"]):
        raise ConfigValidationError(f"Les 'args' du processus '{proc['id']}' doivent être une liste de chaînes (shell=True interdit).")

    # working_directory / cwd
    work_dir = proc.get("working_directory", proc.get("cwd"))
    if work_dir is not None and not isinstance(work_dir, str):
        raise ConfigValidationError(f"'working_directory' pour '{proc['id']}' doit être une chaîne.")

    # Flags optionnels
    if "enabled" in proc and not isinstance(proc["enabled"], bool):
        raise ConfigValidationError(f"'enabled' pour '{proc['id']}' doit être un booléen.")
    if "auto_start" in proc and not isinstance(proc["auto_start"], bool):
        raise ConfigValidationError(f"'auto_start' pour '{proc['id']}' doit être un booléen.")

    # Timeouts
    timeout = proc.get("timeout", proc.get("timeout_s"))
    if timeout is not None:
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ConfigValidationError(f"'timeout' pour '{proc['id']}' doit être un nombre strictement positif.")

    grace = proc.get("stop_grace_period", proc.get("stop_grace_s"))
    if grace is not None:
        if not isinstance(grace, (int, float)) or grace < 0:
            raise ConfigValidationError(f"'stop_grace_period' pour '{proc['id']}' doit être un nombre positif ou nul.")

    # Restart
    if "restart" in proc:
        rst = proc["restart"]
        if not isinstance(rst, dict):
            raise ConfigValidationError(f"Le bloc 'restart' pour '{proc['id']}' doit être un objet.")
        if "enabled" in rst and not isinstance(rst["enabled"], bool):
            raise ConfigValidationError(f"'restart.enabled' pour '{proc['id']}' doit être un booléen.")
        
        max_att = rst.get("max_attempts", rst.get("max_restarts"))
        if max_att is not None and (not isinstance(max_att, int) or max_att < 0):
            raise ConfigValidationError(f"'restart.max_attempts' pour '{proc['id']}' doit être un entier positif ou nul.")
        
        delay = rst.get("delay", rst.get("delay_s"))
        if delay is not None and (not isinstance(delay, (int, float)) or delay < 0):
            raise ConfigValidationError(f"'restart.delay' pour '{proc['id']}' doit être un nombre positif ou nul.")

    # Monitoring par processus
    if "monitoring" in proc:
        pmon = proc["monitoring"]
        if not isinstance(pmon, dict):
            raise ConfigValidationError(f"Le bloc 'monitoring' pour '{proc['id']}' doit être un objet.")
        if "heartbeat_enabled" in pmon and not isinstance(pmon["heartbeat_enabled"], bool):
            raise ConfigValidationError(f"'heartbeat_enabled' pour '{proc['id']}' doit être un booléen.")
        if "heartbeat_timeout" in pmon:
            hbt = pmon["heartbeat_timeout"]
            if not isinstance(hbt, (int, float)) or hbt < 0:
                raise ConfigValidationError(f"'heartbeat_timeout' pour '{proc['id']}' doit être un nombre positif ou nul.")
        if "max_cpu_percent" in pmon:
            cpu = pmon["max_cpu_percent"]
            if not isinstance(cpu, (int, float)) or cpu <= 0:
                raise ConfigValidationError(f"'max_cpu_percent' pour '{proc['id']}' doit être un nombre positif.")
        if "max_memory_mb" in pmon:
            mem = pmon["max_memory_mb"]
            if not isinstance(mem, (int, float)) or mem <= 0:
                raise ConfigValidationError(f"'max_memory_mb' pour '{proc['id']}' doit être un nombre positif.")

    # Contrôle chemin physique si demandé
    if check_paths and work_dir and work_dir not in (".", ""):
        p = Path(work_dir)
        if not p.exists() or not p.is_dir():
            raise ConfigValidationError(f"Le dossier de travail '{work_dir}' pour '{proc['id']}' n'existe pas.")


def validate_config(config_data: Any, check_paths: bool = False) -> Dict[str, Any]:
    """
    Valide l'ensemble d'un dictionnaire de configuration ProcessGuard.
    Supporte les formats 'processes' et 'applications'.
    """
    if not isinstance(config_data, dict):
        raise ConfigValidationError("La configuration racine doit être un objet JSON (dict).")

    # Validation supervisor
    if "supervisor" not in config_data:
        raise ConfigValidationError("La section 'supervisor' est obligatoire.")
    validate_supervisor_section(config_data["supervisor"])

    # Validation security optionnelle ou globale
    if "security" in config_data:
        validate_security_section(config_data["security"])

    # Validation monitoring globale optionnelle
    if "monitoring" in config_data:
        validate_monitoring_section(config_data["monitoring"])

    # Validation processes / applications
    proc_list = config_data.get("processes", config_data.get("applications"))
    if proc_list is None:
        raise ConfigValidationError("La configuration doit contenir une liste 'processes' (ou 'applications').")
    if not isinstance(proc_list, list):
        raise ConfigValidationError("Le champ 'processes' doit être une liste JSON.")

    proc_ids = set()
    for index, proc in enumerate(proc_list):
        validate_process_item(proc, index, check_paths=check_paths)
        pid = proc["id"]
        if pid in proc_ids:
            raise ConfigValidationError(f"L'identifiant '{pid}' est dupliqué. Les identifiants doivent être uniques.")
        proc_ids.add(pid)

        # Validation dépendances si présentes
        for dep in proc.get("depends_on", []):
            if dep == pid:
                raise ConfigValidationError(f"Le processus '{pid}' ne peut pas dépendre de lui-même.")

    return config_data
