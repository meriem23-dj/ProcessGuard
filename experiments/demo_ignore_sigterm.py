"""
Programme de démonstration : Processus récalcitrant ignorant SIGTERM (demo_ignore_sigterm.py).
Simule un processus qui refuse de s'arrêter gracieusement pour tester la temporisation
de grâce (stop_grace_period) et l'escalade vers SIGKILL (F07).
"""

import os
import signal
import sys
import time


def on_sigterm(signum, frame):
    print(f"\n[demo_ignore_sigterm] Reçu signal {signum} (SIGTERM), mais je l'IGNORE délibérément !", flush=True)


# Configuration de l'ignorance ou du rejet de SIGTERM
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, on_sigterm)


def main():
    pid = os.getpid()
    duration = int(sys.argv[1]) if len(sys.argv) > 1 else 10

    print(f"[demo_ignore_sigterm] Démarrage du processus rebelle (PID={pid}).", flush=True)
    print(f"[demo_ignore_sigterm] ATTENTION : Ce processus capture SIGTERM et refuse de quitter !", flush=True)
    print(f"[demo_ignore_sigterm] Seul un SIGKILL (signal 9) forcé peut m'interrompre.", flush=True)

    for i in range(1, duration + 1):
        print(f"[demo_ignore_sigterm] Toujours vivant #{i}/{duration} (PID={pid})...", flush=True)
        time.sleep(1)

    print(f"[demo_ignore_sigterm] Fin programmée après {duration}s.", flush=True)
    sys.exit(0)


if __name__ == "__main__":
    main()

