"""
Application de test : Consommation CPU Réelle (app_high_cpu.py).
Fait tourner des boucles de calcul intensif pour atteindre > 90% d'utilisation CPU.
Permet de tester :
- Le ResourceMonitor (mesure CPU réelle)
- Les BehaviorRules (violation seuil HIGH_CPU > 90%)
- L'IncidentManager (réaction automatique ou manuelle, limitation, SIGSTOP, SIGKILL)
- Les boutons d'action du Dashboard (Suspendre, Reprendre, Arrêter, Tuer)
"""

import math
import os
import signal
import sys
import threading
import time

running = True


def handle_signal(sig, frame):
    global running
    print(f"\n[app_high_cpu] Signal reçu ({sig}). Arrêt en cours...", flush=True)
    running = False
    sys.exit(0)


def cpu_burner(target_load: float = 0.95):
    """
    Brûleur CPU calibré : alterne calculs intensifs et micro-pauses
    pour stabiliser la charge CPU autour de la valeur cible (ex: 95%).
    """
    global running
    interval = 0.05
    on_time = interval * target_load
    off_time = interval * (1.0 - target_load)

    while running:
        start = time.perf_counter()
        # Calcul mathématique intensif
        while (time.perf_counter() - start) < on_time and running:
            _ = math.sqrt(1234567.89) * math.sin(987654.321)
        if off_time > 0 and running:
            time.sleep(off_time)


def main():
    global running
    try:
        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)
    except Exception:
        pass

    pid = os.getpid()
    duration = float(sys.argv[1]) if len(sys.argv) > 1 else 300.0  # 5 minutes par défaut

    print(f"==================================================", flush=True)
    print(f"🔥 [app_high_cpu] Démarrage du processus CPU intensif", flush=True)
    print(f"   PID : {pid} | PPID : {os.getppid()}", flush=True)
    print(f"   Objectif : Consommation CPU > 90% (Réel)", flush=True)
    print(f"   Durée maximale : {duration}s", flush=True)
    print(f"==================================================", flush=True)

    # Lance un ou plusieurs threads de calcul pour saturer un cœur CPU
    thread = threading.Thread(target=cpu_burner, args=(0.95,), daemon=True)
    thread.start()

    start_time = time.time()
    try:
        while running and (time.time() - start_time) < duration:
            elapsed = int(time.time() - start_time)
            print(f"[app_high_cpu] PID={pid} en cours d'exécution... ({elapsed}s)", flush=True)
            time.sleep(3.0)
    except KeyboardInterrupt:
        pass

    running = False
    print(f"[app_high_cpu] Fin normale du processus (PID={pid}).", flush=True)


if __name__ == "__main__":
    main()
