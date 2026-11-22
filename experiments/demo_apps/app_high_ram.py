"""
Application de test : Consommation RAM Réelle (app_high_ram.py).
Alloue réellement de la mémoire vive physique (RSS) pour dépasser le seuil de 500 Mo.
Permet de tester :
- Le ResourceMonitor (mesure mémoire RSS réelle en Mo)
- Les BehaviorRules (violation seuil HIGH_MEMORY > 500 Mo)
- L'IncidentManager (alerte, rapport d'incident JSON, limitation de mémoire)
- Les boutons d'action du Dashboard (Suspendre, Reprendre, Arrêter, Tuer)
"""

import os
import signal
import sys
import time

running = True


def handle_signal(sig, frame):
    global running
    print(f"\n[app_high_ram] Signal reçu ({sig}). Libération mémoire et arrêt...", flush=True)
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
    target_mb = int(sys.argv[1]) if len(sys.argv) > 1 else 550  # 550 Mo par défaut (> seuil 500 Mo)
    duration = float(sys.argv[2]) if len(sys.argv) > 2 else 300.0

    print(f"==================================================", flush=True)
    print(f"💾 [app_high_ram] Démarrage du processus d'allocation mémoire", flush=True)
    print(f"   PID : {pid} | PPID : {os.getppid()}", flush=True)
    print(f"   Objectif : Allocation réelle de ~{target_mb} Mo de RAM physique", flush=True)
    print(f"==================================================", flush=True)

    # Allocation progressive pour observer la montée de la RAM en temps réel
    chunks = []
    chunk_size = 50 * 1024 * 1024  # Blocs de 50 Mo
    total_allocated_mb = 0

    print(f"[app_high_ram] Début de l'allocation mémoire progressive...", flush=True)
    while total_allocated_mb < target_mb and running:
        # bytearray avec écriture pour forcer l'allocation dans les pages mémoire physiques
        block = bytearray(chunk_size)
        for i in range(0, chunk_size, 4096):
            block[i] = 1
        chunks.append(block)
        total_allocated_mb += 50
        print(f"   -> Alloué : {total_allocated_mb} Mo / {target_mb} Mo", flush=True)
        time.sleep(0.4)

    print(f"[app_high_ram] ✅ Allocation terminée : {total_allocated_mb} Mo résidents en RAM.", flush=True)
    print(f"[app_high_ram] Processus en veille active, maintenant la mémoire occupée...", flush=True)

    start_time = time.time()
    try:
        while running and (time.time() - start_time) < duration:
            elapsed = int(time.time() - start_time)
            print(f"[app_high_ram] PID={pid} conserve {total_allocated_mb} Mo de RAM ({elapsed}s)", flush=True)
            time.sleep(3.0)
    except KeyboardInterrupt:
        pass

    del chunks
    print(f"[app_high_ram] Mémoire libérée. Fin du processus (PID={pid}).", flush=True)


if __name__ == "__main__":
    main()
