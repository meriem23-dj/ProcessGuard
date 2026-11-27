"""
Application de test : Détection de Chemin Suspect (app_suspicious_path.py).
Simule un exécutable ou script lancé depuis un répertoire temporaire sensible
comme /tmp, /dev/shm ou /var/tmp (vecteur d'attaque classique sous Linux).

Permet de tester :
- SuspiciousPathDetector : check_path(), is_suspicious(), get_suspicious_directory()
- Résolution par Path.resolve() pour démasquer les liens symboliques (symlinks)
- Alerte SUSPICIOUS_PATH vers EventQueue et AnomalyDetector
- Blocage préventif et consignation de l'incident dans reports/
"""

import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

# Accès au backend si exécuté directement
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

try:
    from backend.services.supervisor_service import get_supervisor
except ImportError:
    get_supervisor = None


def main():
    pid = os.getpid()
    print("=" * 60, flush=True)
    print(f"⚠️  [app_suspicious_path] Démonstration de Chemin Suspect (/tmp)", flush=True)
    print(f"   PID : {pid}", flush=True)
    print("=" * 60, flush=True)

    # Répertoires surveillés par ProcessGuard
    target_dirs = ["/tmp", "/dev/shm", "/var/tmp"]
    chosen_dir = None
    for d in target_dirs:
        if os.path.exists(d) and os.access(d, os.W_OK):
            chosen_dir = d
            break

    if not chosen_dir:
        # Fallback pour environnement Windows / local
        chosen_dir = tempfile.gettempdir()

    malicious_script_name = "suspicious_payload.py"
    fake_path = os.path.join(chosen_dir, malicious_script_name)

    print(f"[app_suspicious_path] Création d'un exécutable témoin dans : {fake_path}", flush=True)
    with open(fake_path, "w", encoding="utf-8") as f:
        f.write("#!/usr/bin/env python3\nimport time\nprint('[MALWARE] Exécution depuis un dossier temporaire suspect !')\ntime.sleep(2)\n")

    print(f"[app_suspicious_path] Chemin créé. Analyse par SuspiciousPathDetector...", flush=True)
    print(f"[app_suspicious_path] Chemin analysé : {fake_path}", flush=True)

    if get_supervisor:
        try:
            supervisor = get_supervisor()
            supervisor.anomaly_detector.report_suspicious_path(
                app_id="app_suspicious_path",
                executable=fake_path,
                details={
                    "pid": pid,
                    "reason": f"Tentative d'exécution depuis un répertoire suspect : {chosen_dir} (SEC03)"
                }
            )
            print("[app_suspicious_path] Alerte SUSPICIOUS_PATH émise vers le centre de sécurité.", flush=True)
        except Exception as e:
            print(f"[app_suspicious_path] Notification superviseur : {e}", flush=True)

    # Maintien en vie (300 secondes) pour observation en direct dans le Dashboard
    duration = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    for _ in range(duration):
        time.sleep(1)

    try:
        os.remove(fake_path)
        print(f"[app_suspicious_path] Fichier témoin nettoyé avec succès.", flush=True)
    except Exception:
        pass


if __name__ == "__main__":
    main()
