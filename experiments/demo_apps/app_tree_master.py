"""
Application de test : Arborescence Hiérarchique Parent-Enfants (app_tree_master.py).
Simule un processus maître créant une généalogie complète de sous-processus :
  Master (PID parent)
   ├── Worker-1 (PID enfant)
   ├── Worker-2 (PID enfant)
   │    ├── Task-2A (PID petit-enfant)
   │    └── Task-2B (PID petit-enfant)
   └── Worker-3 (PID enfant)

Permet de tester :
- Le ProcessTree (build_tree, format_tree, arborescence multi-niveaux)
- L'affichage graphique SVG dans le Dashboard ProcessGuard
- La détection de dépassement d'enfants (EXCESSIVE_CHILDREN)
- L'arrêt en cascade de groupe de processus (kill_group via PGID)
"""

import os
import signal
import subprocess
import sys
import time

children_procs = []
running = True


def handle_signal(sig, frame):
    global running
    print(f"\n[app_tree_master] Signal ({sig}) reçu. Arrêt ordonné de tous les sous-processus...", flush=True)
    running = False
    for p in children_procs:
        try:
            p.terminate()
        except Exception:
            pass
    sys.exit(0)


def main():
    global running
    try:
        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)
    except Exception:
        pass

    master_pid = os.getpid()
    duration = float(sys.argv[1]) if len(sys.argv) > 1 else 300.0

    print(f"==================================================", flush=True)
    print(f"🌳 [app_tree_master] Démarrage du processus racine (Master)", flush=True)
    print(f"   PID : {master_pid} | PPID : {os.getppid()}", flush=True)
    print(f"   Génération d'une hiérarchie sur 3 niveaux...", flush=True)
    print(f"==================================================", flush=True)

    # 1. Worker-1 (simple)
    cmd_worker1 = [
        sys.executable, "-c",
        f"import time, os; print(f'   [Worker-1] PID={{os.getpid()}} actif (Parent={master_pid})', flush=True); time.sleep({duration})"
    ]
    p1 = subprocess.Popen(cmd_worker1)
    children_procs.append(p1)
    print(f"  ├── Lancé : Worker-1 (PID={p1.pid})", flush=True)

    # 2. Worker-2 (crée lui-même 2 sous-enfants Task-2A et Task-2B)
    script_worker2 = f"""
import subprocess, sys, time, os
worker_pid = os.getpid()
print(f'   [Worker-2] PID={{worker_pid}} actif (Parent={master_pid})', flush=True)
cmd_a = [sys.executable, '-c', f'import time, os; print(f\"      [Task-2A] PID={{os.getpid()}} (Parent={{worker_pid}})\", flush=True); time.sleep({duration})']
cmd_b = [sys.executable, '-c', f'import time, os; print(f\"      [Task-2B] PID={{os.getpid()}} (Parent={{worker_pid}})\", flush=True); time.sleep({duration})']
pa = subprocess.Popen(cmd_a)
pb = subprocess.Popen(cmd_b)
try:
    time.sleep({duration})
finally:
    pa.terminate()
    pb.terminate()
"""
    cmd_worker2 = [sys.executable, "-c", script_worker2]
    p2 = subprocess.Popen(cmd_worker2)
    children_procs.append(p2)
    print(f"  ├── Lancé : Worker-2 (PID={p2.pid}) [avec sous-enfants]", flush=True)

    # 3. Worker-3 (simple)
    cmd_worker3 = [
        sys.executable, "-c",
        f"import time, os; print(f'   [Worker-3] PID={{os.getpid()}} actif (Parent={master_pid})', flush=True); time.sleep({duration})"
    ]
    p3 = subprocess.Popen(cmd_worker3)
    children_procs.append(p3)
    print(f"  └── Lancé : Worker-3 (PID={p3.pid})", flush=True)

    print(f"\n[app_tree_master] Arbre hiérarchique déployé avec succès.", flush=True)

    start_time = time.time()
    try:
        while running and (time.time() - start_time) < duration:
            time.sleep(3.0)
    except KeyboardInterrupt:
        pass

    for p in children_procs:
        try:
            p.terminate()
        except Exception:
            pass

    print(f"[app_tree_master] Fin normale du maître (PID={master_pid}).", flush=True)


if __name__ == "__main__":
    main()
