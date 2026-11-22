"""
Application de test : Rejet d'Exécutable Non Autorisé (app_unauthorized.py).
Simule une tentative de lancement d'un binaire qui ne figure pas dans
la liste blanche (ProcessWhitelist) du superviseur.

Permet de tester :
- ProcessWhitelist : is_allowed(), check_and_alert()
- Refus de lancement avec ProcessState.BLOCKED
- Émission de l'alerte NOT_WHITELISTED (gravité ÉLEVÉE)
- Enregistrement automatique dans AnomalyDetector et IncidentManager
"""

import os
import sys
import time


def main():
    pid = os.getpid()
    print(f"==================================================", flush=True)
    print(f"🚫 [app_unauthorized] Tentative de lancement non autorisé", flush=True)
    print(f"   PID : {pid} | Exécutable : {sys.executable}", flush=True)
    print(f"==================================================", flush=True)
    print(f"[app_unauthorized] Ce script simule une application bannie ou inconnue.", flush=True)
    print(f"[app_unauthorized] ProcessGuard doit intercepter cette tentative et la marquer BLOCKED.", flush=True)
    time.sleep(1)


if __name__ == "__main__":
    main()
