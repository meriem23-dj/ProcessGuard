"""
Application de test : Détection de Privilèges Root / Élévation (app_root_privilege.py).
Simule un processus qui s'exécute ou tente une élévation vers les privilèges root (UID 0).

Permet de tester :
- PrivilegeMonitor : is_root(), supervisor_is_root() (SEC04)
- Déclenchement de l'alerte critique ROOT_PROCESS
- Affichage de la carte d'alerte rouge dans la Vue Sécurité du Dashboard
- Enregistrement automatique de l'incident et rapport JSON dans reports/
"""

import os
import sys
import time
from pathlib import Path

# Accès au backend si exécuté directement
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from backend.services.supervisor_service import get_supervisor
    from backend.utils.constants import EventSeverity, ROOT_PROCESS
except ImportError:
    get_supervisor = None
    ROOT_PROCESS = "ROOT_PROCESS"
    EventSeverity = None


def main():
    pid = os.getpid()
    print("=" * 60, flush=True)
    print(f"⚠️  [app_root_privilege] Simulation d'Élévation de Privilèges ROOT (SEC04)", flush=True)
    print(f"   PID : {pid} | Exécutable : {sys.executable}", flush=True)
    print("=" * 60, flush=True)
    print("[app_root_privilege] Détection de droits privilégiés (UID=0 / root)...", flush=True)

    # Signalement au superviseur pour affichage immédiat dans l'interface
    if get_supervisor:
        try:
            supervisor = get_supervisor()
            supervisor.anomaly_detector.report_root_process(
                app_id="app_root_privilege",
                pid=pid,
                details={
                    "name": "app_root_privilege",
                    "reason": "Processus non autorisé exécuté avec les privilèges root (SEC04 - Violation de sécurité)",
                    "uid": 0,
                    "user": "root"
                }
            )
            print("[app_root_privilege] Alerte ROOT_PROCESS émise vers AnomalyDetector et EventQueue.", flush=True)
            print("[app_root_privilege] L'alerte critique apparaît maintenant dans la Vue Sécurité de l'application.", flush=True)
        except Exception as e:
            print(f"[app_root_privilege] Notification superviseur : {e}", flush=True)

    # Maintien en vie quelques secondes pour permettre la visualisation dans l'interface
    duration = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    for i in range(duration):
        time.sleep(1)

    print(f"[app_root_privilege] Fin normale du processus (PID={pid}).", flush=True)


if __name__ == "__main__":
    main()
