"""
Programme de démonstration : Processus stable à longue durée de vie (demo_sleep.py).
Simule une application normale qui s'exécute paisiblement et intercepte les signaux
pour une extinction propre (F07).
"""

import os
import signal
import sys
import time


def handle_shutdown(signum, frame):
    print(f"\n[demo_sleep] Signal {signum} reçu. Arrêt gracieux en cours...", flush=True)
    sys.exit(0)


# Interception des signaux d'arrêt gracieux
signal.signal(signal.SIGINT, handle_shutdown)
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, handle_shutdown)


def main():
    pid = os.getpid()
    duration = int(sys.argv[1]) if len(sys.argv) > 1 else 5

    print(f"[demo_sleep] Démarrage du processus (PID={pid}).", flush=True)
    print(f"[demo_sleep] Durée d'exécution configurée : {duration} secondes.", flush=True)

    for i in range(1, duration + 1):
        print(f"[demo_sleep] Battement de cœur #{i}/{duration} (PID={pid})", flush=True)
        time.sleep(1)

    print(f"[demo_sleep] Fin normale de l'exécution après {duration}s.", flush=True)
    sys.exit(0)


if __name__ == "__main__":
    main()

