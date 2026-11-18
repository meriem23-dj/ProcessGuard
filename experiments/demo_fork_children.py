"""
Programme de démonstration : Processus créant des enfants/sous-processus (demo_fork_children.py).
Simule un processus maître qui engendre plusieurs processus enfants pour tester :
- L'arbre des processus (F14)
- La détection de dépassement de quota d'enfants (max_children, SEC04)
- L'arrêt de groupe via PGID pour éviter les orphelins (F07)
"""

import os
import subprocess
import sys
import time


def main():
    parent_pid = os.getpid()
    num_children = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    child_duration = int(sys.argv[2]) if len(sys.argv) > 2 else 3

    print(f"[demo_fork_children] Parent démarré avec PID={parent_pid}.", flush=True)
    print(f"[demo_fork_children] Lancement de {num_children} sous-processus enfants...", flush=True)

    children = []
    for i in range(1, num_children + 1):
        # Code exécuté par chaque enfant
        child_cmd = [
            sys.executable,
            "-c",
            f"import time, os; print(f'  -> [Enfant #{i}] PID={{os.getpid()}} actif (Parent={parent_pid})', flush=True); time.sleep({child_duration})"
        ]
        proc = subprocess.Popen(child_cmd)
        children.append(proc)
        print(f"[demo_fork_children] Enfant #{i} créé avec succès (PID={proc.pid}).", flush=True)

    print(f"[demo_fork_children] Total enfants créés : {len(children)}. En attente de leur fin...", flush=True)

    # Attente de la fin de tous les enfants
    for i, proc in enumerate(children, start=1):
        proc.wait()
        print(f"[demo_fork_children] Enfant #{i} (PID={proc.pid}) s'est terminé proprement (Code {proc.returncode}).", flush=True)

    print(f"[demo_fork_children] Tous les enfants sont terminés. Sortie normale du parent (PID={parent_pid}).", flush=True)
    sys.exit(0)


if __name__ == "__main__":
    main()

