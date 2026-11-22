"""
Application de test : Surveillance Heartbeat et Détection de Blocage (app_heartbeat.py).
Simule une application interactive (type navigateur web, worker ou daemon) qui :
1. Émet régulièrement des battements de cœur (Heartbeats) pour signaler qu'elle est vivante.
2. Après un délai (ex: 8 secondes), entre dans une boucle bloquante / freeze complet
   (simulation du cas 'Firefox Not Responding' ou deadlock).

Permet de tester :
- Le HeartbeatMonitor (register, beat, interval, misses)
- La détection de l'absence de réponse (état UNRESPONSIVE)
- L'émission de l'alerte HEARTBEAT_LOST vers EventQueue et AnomalyDetector
- La réaction automatique de l'IncidentManager (arrêt ordonné avec délai de grâce)
"""

import os
import signal
import sys
import time

running = True


def handle_signal(sig, frame):
    global running
    print(f"\n[app_heartbeat] Signal ({sig}) reçu. Arrêt propre...", flush=True)
    running = False
    sys.exit(0)


def main():
    global running
    try:
        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)
    except Exception:
        pass

    pid = os.getpid()
    active_beats = int(sys.argv[1]) if len(sys.argv) > 1 else 5  # 5 battements normaux
    beat_interval = float(sys.argv[2]) if len(sys.argv) > 2 else 1.5  # toutes les 1.5s

    print(f"==================================================", flush=True)
    print(f"💓 [app_heartbeat] Démonstration de Surveillance Heartbeat", flush=True)
    print(f"   PID : {pid} | PPID : {os.getppid()}", flush=True)
    print(f"   Phase 1 : {active_beats} battements réguliers (intervalle: {beat_interval}s)", flush=True)
    print(f"   Phase 2 : Simulation d'un blocage applicatif (Freeze / Not Responding)", flush=True)
    print(f"==================================================", flush=True)

    # Phase 1 : Battements normaux
    print(f"\n[Phase 1] Émission des signaux de vie réguliers :", flush=True)
    for i in range(1, active_beats + 1):
        if not running:
            break
        print(f"   💓 Heartbeat #{i} envoyé à {time.strftime('%H:%M:%S')} (Statut: OK / RESPONSIVE)", flush=True)
        time.sleep(beat_interval)

    # Phase 2 : Freeze applicatif (l'application ne répond plus mais son processus tourne encore !)
    print(f"\n[Phase 2] 🛑 SIMULATION D'UN GEL APPLICATIF (Deadlock / Boucle infinie non-réactive) !", flush=True)
    print(f"   Le processus PID {pid} reste en vie dans le système, mais cesse totalement d'émettre des battements.", flush=True)
    print(f"   Le HeartbeatMonitor de ProcessGuard va détecter les battements manqués et lever l'alerte HEARTBEAT_LOST.", flush=True)

    freeze_start = time.time()
    try:
        while running and (time.time() - freeze_start) < 60:
            # Boucle de freeze (simule un thread bloqué)
            time.sleep(2.0)
            print(f"   ... [app_heartbeat bloqué depuis {int(time.time() - freeze_start)}s - Aucun heartbeat émis] ...", flush=True)
    except KeyboardInterrupt:
        pass

    print(f"[app_heartbeat] Fin du processus (PID={pid}).", flush=True)


if __name__ == "__main__":
    main()
