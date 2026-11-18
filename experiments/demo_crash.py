"""
Programme de démonstration : Processus instable qui crash (demo_crash.py).
Simule une défaillance applicative après un court délai pour tester
la détection d'erreur et la politique de redémarrage automatique (F10, F11).
"""

import os
import sys
import time


def main():
    pid = os.getpid()
    delay = float(sys.argv[1]) if len(sys.argv) > 1 else 1.0

    print(f"[demo_crash] Démarrage du processus (PID={pid}).", flush=True)
    print(f"[demo_crash] Fonctionnement normal pendant {delay}s...", flush=True)
    time.sleep(delay)

    sys.stderr.write(f"[demo_crash] [FATAL] Exception non gérée dans le thread principal (PID={pid}) !\n")
    sys.stderr.write("[demo_crash] [TRACEBACK] ZeroDivisionError: division by zero\n")
    sys.stderr.flush()

    print("[demo_crash] Arrêt brutal du processus (Code 1).", flush=True)
    sys.exit(1)


if __name__ == "__main__":
    main()

