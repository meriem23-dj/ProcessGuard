"""
Module de validation de la configuration de ProcessGuard (F02).
Prend en charge le schéma étendu complet (sections supervisor, restart_policy, security, monitoring, processes).
Gère la collecte groupée de toutes les erreurs, le contrôle d'unicité (id et name),
et la vérification d'existence/droits d'exécution des binaires (os.access avec os.X_OK).
"""

import os
from pathlib import Path
import shutil
from typing import Any, Dict, List, Optional, Set
from backend.config import ConfigValidationError


VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def validate_supervisor_section(supervisor: Any, errors: Optional[List[str]] = None) -> None:
    """Valide la section 'supervisor'."""
    local_errors = errors if errors is not None else []

    if not isinstance(supervisor, dict):
        local_errors.append("La section 'supervisor' doit être un objet JSON (dict).")
        if errors is None:
            raise ConfigValidationError(local_errors[0])
        return

    # check_interval ou poll_interval_s
    check_interval = supervisor.get("check_interval", supervisor.get("poll_interval_s"))
    if check_interval is None:
        local_errors.append("Le champ 'check_interval' est obligatoire dans 'supervisor'.")
    elif not isinstance(check_interval, (int, float)) or check_interval <= 0:
        local_errors.append("'check_interval' doit être un nombre strictement positif (> 0).")

    # shutdown_timeout
    if "shutdown_timeout" in supervisor:
        st = supervisor["shutdown_timeout"]
        if not isinstance(st, (int, float)) or st < 0:
            local_errors.append("'shutdown_timeout' doit être un nombre positif ou nul.")

    # log_level
    if "log_level" in supervisor:
        ll = str(supervisor["log_level"]).upper()
        if ll not in VALID_LOG_LEVELS:
            local_errors.append(f"'log_level' invalide ({ll}). Valeurs attendues : {VALID_LOG_LEVELS}")

    if errors is None and local_errors:
        raise ConfigValidationError("\n".join(local_errors))


def validate_restart_policy_section(restart_policy: Any, errors: Optional[List[str]] = None) -> None:
    """Valide la section globale 'restart_policy'."""
    local_errors = errors if errors is not None else []

    if not isinstance(restart_policy, dict):
        local_errors.append("La section 'restart_policy' doit être un objet JSON.")
        if errors is None:
            raise ConfigValidationError(local_errors[0])
        return

    if "enabled" in restart_policy and not isinstance(restart_policy["enabled"], bool):
        local_errors.append("'enabled' dans 'restart_policy' doit être un booléen.")

    max_att = restart_policy.get("max_restarts", restart_policy.get("max_attempts"))
    if max_att is not None and (not isinstance(max_att, int) or max_att < 0):
        local_errors.append("'max_restarts' dans 'restart_policy' doit être un entier positif ou nul.")

    delay = restart_policy.get("restart_delay", restart_policy.get("delay", restart_policy.get("delay_s")))
    if delay is not None and (not isinstance(delay, (int, float)) or delay < 0):
        local_errors.append("'restart_delay' dans 'restart_policy' doit être un nombre positif ou nul.")

    if errors is None and local_errors:
        raise ConfigValidationError("\n".join(local_errors))


def validate_security_section(security: Any, errors: Optional[List[str]] = None) -> None:
    """Valide la section globale 'security'."""
    local_errors = errors if errors is not None else []

    if not isinstance(security, dict):
        local_errors.append("La section 'security' doit être un objet JSON.")
        if errors is None:
            raise ConfigValidationError(local_errors[0])
        return

    if "whitelist_enabled" in security and not isinstance(security["whitelist_enabled"], bool):
        local_errors.append("'whitelist_enabled' doit être un booléen.")

    if "verify_hash" in security and not isinstance(security["verify_hash"], bool):
        local_errors.append("'verify_hash' doit être un booléen.")

    if "suspicious_paths" in security:
        sp = security["suspicious_paths"]
        if not isinstance(sp, list) or not all(isinstance(p, str) for p in sp):
            local_errors.append("'suspicious_paths' doit être une liste de chaînes (chemins).")

    if "max_children" in security:
        mc = security["max_children"]
        if not isinstance(mc, int) or mc < 0:
            local_errors.append("'max_children' doit être un entier positif ou nul.")

    if errors is None and local_errors:
        raise ConfigValidationError("\n".join(local_errors))


def validate_monitoring_section(monitoring: Any, errors: Optional[List[str]] = None) -> None:
    """Valide la section globale 'monitoring'."""
    local_errors = errors if errors is not None else []

    if not isinstance(monitoring, dict):
        local_errors.append("La section 'monitoring' doit être un objet JSON.")
        if errors is None:
            raise ConfigValidationError(local_errors[0])
        return

    boolean_fields = [
        "cpu_enabled",
        "memory_enabled",
        "network_enabled",
        "process_tree_enabled",
        "zombie_detection",
        "orphan_detection",
    ]
    for bf in boolean_fields:
        if bf in monitoring and not isinstance(monitoring[bf], bool):
            local_errors.append(f"'{bf}' dans la section 'monitoring' doit être un booléen.")

    if errors is None and local_errors:
        raise ConfigValidationError("\n".join(local_errors))


def validate_process_item(
    proc: Any,
    index: int,
    check_paths: bool = False,
    errors: Optional[List[str]] = None,
) -> None:
    """Valide un élément de la liste 'processes' (ou 'applications')."""
    local_errors = errors if errors is not None else []

    if not isinstance(proc, dict):
        local_errors.append(f"Le processus à l'index {index} doit être un objet JSON.")
        if errors is None:
            raise ConfigValidationError(local_errors[0])
        return

    # Validation id
    proc_id = proc.get("id")
    if not proc_id or not isinstance(proc_id, str) or not proc_id.strip():
        local_errors.append(f"Le processus #{index} doit avoir un 'id' (chaîne non vide).")
        proc_id = f"#{index}"

    # Validation name
    if "name" not in proc or not isinstance(proc["name"], str) or not proc["name"].strip():
        local_errors.append(f"Le nom du processus '{proc_id}' doit être une chaîne non vide.")

    # executable ou command
    exe = proc.get("executable", proc.get("command"))
    if not exe or not isinstance(exe, str) or not exe.strip():
        local_errors.append(f"Le champ 'executable' du processus '{proc_id}' doit être une chaîne non vide.")
    elif check_paths:
        # Contrôle d'existence physique et des droits d'exécution (os.access avec os.X_OK)
        resolved_exe = shutil.which(exe) if not Path(exe).is_absolute() else exe
        if not resolved_exe or not Path(resolved_exe).exists():
            local_errors.append(f"L'exécutable '{exe}' du processus '{proc_id}' n'existe pas.")
        elif not os.access(resolved_exe, os.X_OK):
            local_errors.append(f"L'exécutable '{exe}' du processus '{proc_id}' n'a pas les droits d'exécution (os.X_OK manquant).")

    # args -> shell=True strictement interdit
    if "args" not in proc or not isinstance(proc["args"], list) or not all(isinstance(a, str) for a in proc["args"]):
        local_errors.append(f"Les 'args' du processus '{proc_id}' doivent être une liste de chaînes (shell=True interdit).")

    # working_directory / cwd
    work_dir = proc.get("working_directory", proc.get("cwd"))
    if work_dir is not None and not isinstance(work_dir, str):
        local_errors.append(f"'working_directory' pour '{proc_id}' doit être une chaîne.")
    elif check_paths and work_dir and work_dir not in (".", ""):
        p = Path(work_dir)
        if not p.exists() or not p.is_dir():
            local_errors.append(f"Le dossier de travail '{work_dir}' pour '{proc_id}' n'existe pas.")

    # Flags optionnels
    if "enabled" in proc and not isinstance(proc["enabled"], bool):
        local_errors.append(f"'enabled' pour '{proc_id}' doit être un booléen.")
    if "auto_start" in proc and not isinstance(proc["auto_start"], bool):
        local_errors.append(f"'auto_start' pour '{proc_id}' doit être un booléen.")

    # Timeouts
    timeout = proc.get("timeout", proc.get("timeout_s"))
    if timeout is not None:
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            local_errors.append(f"'timeout' pour '{proc_id}' doit être un nombre strictement positif.")

    grace = proc.get("stop_grace_period", proc.get("stop_grace_s"))
    if grace is not None:
        if not isinstance(grace, (int, float)) or grace < 0:
            local_errors.append(f"'stop_grace_period' pour '{proc_id}' doit être un nombre positif ou nul.")

    # Restart / RestartPolicy
    rst = proc.get("restart", proc.get("restart_policy"))
    if rst is not None:
        if not isinstance(rst, dict):
            local_errors.append(f"Le bloc 'restart' pour '{proc_id}' doit être un objet.")
        else:
            if "enabled" in rst and not isinstance(rst["enabled"], bool):
                local_errors.append(f"'restart.enabled' pour '{proc_id}' doit être un booléen.")

            max_att = rst.get("max_attempts", rst.get("max_restarts"))
            if max_att is not None and (not isinstance(max_att, int) or max_att < 0):
                local_errors.append(f"'restart.max_attempts' pour '{proc_id}' doit être un entier positif ou nul.")

            delay = rst.get("delay", rst.get("delay_s", rst.get("restart_delay")))
            if delay is not None and (not isinstance(delay, (int, float)) or delay < 0):
                local_errors.append(f"'restart.delay' pour '{proc_id}' doit être un nombre positif ou nul.")

    # Monitoring par processus
    if "monitoring" in proc:
        pmon = proc["monitoring"]
        if not isinstance(pmon, dict):
            local_errors.append(f"Le bloc 'monitoring' pour '{proc_id}' doit être un objet.")
        else:
            if "heartbeat_enabled" in pmon and not isinstance(pmon["heartbeat_enabled"], bool):
                local_errors.append(f"'heartbeat_enabled' pour '{proc_id}' doit être un booléen.")
            if "heartbeat_timeout" in pmon:
                hbt = pmon["heartbeat_timeout"]
                if not isinstance(hbt, (int, float)) or hbt < 0:
                    local_errors.append(f"'heartbeat_timeout' pour '{proc_id}' doit être un nombre positif ou nul.")
            if "max_cpu_percent" in pmon:
                cpu = pmon["max_cpu_percent"]
                if not isinstance(cpu, (int, float)) or cpu <= 0:
                    local_errors.append(f"'max_cpu_percent' pour '{proc_id}' doit être un nombre positif.")
            if "max_memory_mb" in pmon:
                mem = pmon["max_memory_mb"]
                if not isinstance(mem, (int, float)) or mem <= 0:
                    local_errors.append(f"'max_memory_mb' pour '{proc_id}' doit être un nombre positif.")

    if errors is None and local_errors:
        raise ConfigValidationError("\n".join(local_errors))


def validate_config(config_data: Any, check_paths: bool = False) -> Dict[str, Any]:
    """
    Valide l'ensemble d'un dictionnaire de configuration ProcessGuard.
    Supporte les formats 'processes' et 'applications'.
    Collecte l'intégralité des erreurs de validation avant de lever une exception groupée.

    :param config_data: Dictionnaire JSON représentant la configuration.
    :param check_paths: Si True, vérifie l'existence physique des chemins et les droits d'exécution.
    :return: Dictionnaire validé si aucune erreur n'a été trouvée.
    :raises ConfigValidationError: Si une ou plusieurs erreurs de validation sont détectées.
    """
    errors: List[str] = []

    if not isinstance(config_data, dict):
        raise ConfigValidationError("La configuration racine doit être un objet JSON (dict).")

    # 1. Validation de la section supervisor
    if "supervisor" not in config_data:
        errors.append("La section 'supervisor' est obligatoire.")
    else:
        validate_supervisor_section(config_data["supervisor"], errors=errors)

    # 2. Validation section restart_policy (optionnelle)
    if "restart_policy" in config_data:
        validate_restart_policy_section(config_data["restart_policy"], errors=errors)

    # 3. Validation section security (optionnelle)
    if "security" in config_data:
        validate_security_section(config_data["security"], errors=errors)

    # 4. Validation section monitoring (optionnelle)
    if "monitoring" in config_data:
        validate_monitoring_section(config_data["monitoring"], errors=errors)

    # 5. Validation des processus déclarés
    proc_list = config_data.get("processes", config_data.get("applications"))
    if proc_list is None:
        errors.append("La configuration doit contenir une liste 'processes' (ou 'applications').")
    elif not isinstance(proc_list, list):
        errors.append("Le champ 'processes' doit être une liste JSON.")
    else:
        proc_ids: Set[str] = set()
        proc_names: Set[str] = set()

        for index, proc in enumerate(proc_list):
            validate_process_item(proc, index, check_paths=check_paths, errors=errors)

            if isinstance(proc, dict):
                # Contrôle d'unicité sur l'ID
                pid = proc.get("id")
                if pid and isinstance(pid, str):
                    if pid in proc_ids:
                        errors.append(f"L'identifiant '{pid}' est dupliqué. Les identifiants doivent être uniques.")
                    else:
                        proc_ids.add(pid)

                # Contrôle d'unicité sur le Nom
                pname = proc.get("name")
                if pname and isinstance(pname, str):
                    if pname in proc_names:
                        errors.append(f"Le nom '{pname}' est dupliqué. Les noms de processus doivent être uniques.")
                    else:
                        proc_names.add(pname)

                # Contrôle des dépendances cycliques immédiates
                for dep in proc.get("depends_on", []):
                    if dep == pid:
                        errors.append(f"Le processus '{pid}' ne peut pas dépendre de lui-même.")

    # 6. Déclenchement de l'erreur groupée si des anomalies ont été relevées
    if errors:
        error_summary = "\n".join(f"- {err}" for err in errors)
        raise ConfigValidationError(
            f"La configuration contient {len(errors)} erreur(s) de validation :\n{error_summary}"
        )

    return config_data
