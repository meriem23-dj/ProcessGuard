"""
Utilitaires de nommage et d'identification unifiés pour les processus supervisés.
Évite la redondance entre DashboardService, ProcessRoutes et les vues de sécurité.
"""

import os
from typing import Optional
import psutil

# Types d'événements informatifs ou d'audit (ne constituant pas des alertes/menaces)
AUDIT_EVENT_TYPES = frozenset({"SECURITY_AUDIT", "SYSTEM_AUDIT", "INFO", "AUDIT"})


def resolve_process_name(pid: int, proc: Optional[psutil.Process] = None, fallback_name: Optional[str] = None, short: bool = False) -> str:
    """
    Résout un libellé clair et lisible en inspectant la ligne de commande (cmdline).
    Permet de distinguer immédiatement les composants d'arborescence et les démos sous Linux.
    
    :param pid: PID du processus
    :param proc: Instance psutil.Process optionnelle (si déjà instanciée pour éviter un double appel)
    :param fallback_name: Nom de secours si la résolution échoue
    :param short: Si True, utilise des libellés condensés pour les nœuds d'arbres SVG
    """
    my_pid = os.getpid()
    if pid == my_pid:
        return "ProcessGuard" if short else "ProcessGuard (Serveur)"

    p = proc
    if p is None:
        try:
            p = psutil.Process(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return fallback_name or f"proc_{pid}"

    try:
        cmdline = " ".join(p.cmdline()).lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        cmdline = ""

    # 1. Processus de test et de démonstration
    if "app_high_cpu" in cmdline:
        return "app_high_cpu" if short else "app_high_cpu (CPU Burner)"
    if "app_high_ram" in cmdline:
        return "app_high_ram" if short else "app_high_ram (550 Mo)"
    if "app_tree_master" in cmdline:
        return "tree_master (Master)"
    if "app_network_socket" in cmdline:
        return "app_network" if short else "app_network (TCP 9999)"
    if "app_heartbeat" in cmdline:
        return "app_heartbeat"
    if "app_zombie_creator" in cmdline or "app_zombie" in cmdline:
        return "app_zombie" if short else "app_zombie (Zombie)"
    if "app_orphan_creator" in cmdline or "app_orphan" in cmdline:
        return "app_orphan" if short else "app_orphan (Orphelin)"
    if "app_suspicious_path" in cmdline or "app_suspicious" in cmdline:
        return "app_suspicious" if short else "app_suspicious (/tmp)"
    if "app_root_privilege" in cmdline or "app_root" in cmdline:
        return "app_root" if short else "app_root (Root SEC04)"
    if "app_unauthorized" in cmdline:
        return "app_unauthorized"
    if "run_presentation" in cmdline:
        return "run_presentation"

    # Vérification zombie uniquement si aucun nom applicatif spécifique n'a pu être identifié
    try:
        if p.status() == psutil.STATUS_ZOMBIE:
            return fallback_name or ("app_zombie" if short else "app_zombie (Zombie D03)")
    except Exception:
        pass

    # 2. Hiérarchie app_tree_master (Workers et Tasks sous-jacents)
    if "task-2a" in cmdline:
        return "Task-2A"
    if "task-2b" in cmdline:
        return "Task-2B"
    if "worker-3" in cmdline:
        return "Worker-3"
    if "worker-2" in cmdline or "worker_pid" in cmdline:
        return "Worker-2"
    if "worker-1" in cmdline or ("worker" in cmdline and "-c" in cmdline):
        return "Worker-1"

    # 3. Serveurs applicatifs web et composants ProcessGuard
    if "backend.app" in cmdline or "app.py" in cmdline or "processguard" in cmdline or "flask" in cmdline or "gunicorn" in cmdline:
        return "ProcessGuard" if short else "ProcessGuard (Serveur)"

    # 4. Nom de base du processus (ex: python3, code, bash, etc.)
    try:
        base_name = p.name()
        if base_name in ("python", "python3", "python.exe") and fallback_name and fallback_name not in ("python", "python3", "python.exe"):
            return fallback_name
        return base_name or (fallback_name or f"proc_{pid}")
    except Exception:
        return fallback_name or f"proc_{pid}"
