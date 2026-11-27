"""
Application de test : Création d'un Vrai Processus Orphelin (app_orphan_creator.py).
Sous Linux / Unix, lorsqu'un processus parent meurt avant ses enfants,
le noyau Linux réadopte automatiquement ces enfants orphelins sous le processus
racine init / systemd (PID 1).

Permet de tester :
- ProcessTree.find_orphans() : détection des processus ayant PPID == 1
- L'analyse d'orphelins supervisés vs orphelins système
- La gestion et l'évitement des orphelins via les groupes de processus (PGID)
"""

import os
import sys
import time


def main():
    parent_pid = os.getpid()
    print(f"==================================================", flush=True)
    print(f"👻 [app_orphan_creator] Démonstration de Processus Orphelin", flush=True)
    print(f"   PID Père initial : {parent_pid}", flush=True)
    print(f"==================================================", flush=True)

    if not hasattr(os, "fork"):
        print("[app_orphan_creator] Attention : os.fork() n'est disponible que sous Linux / Unix.", flush=True)
        print("Sous Windows, simulation d'un processus détaché.", flush=True)
        time.sleep(5)
        return

    child_pid = os.fork()

    if child_pid == 0:
        # --- CODE DU PROCESSUS ENFANT ---
        my_pid = os.getpid()
        print(f"   [Enfant] Démarré avec PID={my_pid}, PPID initial={os.getppid()}", flush=True)
        print(f"   [Enfant] En attente de la mort de mon père...", flush=True)
        time.sleep(1.5)  # Laisser le temps au père de mourir

        new_ppid = os.getppid()
        print(f"\n   [Enfant] Mon père est mort ! Mon nouveau PPID est : {new_ppid}", flush=True)
        if new_ppid == 1:
            print(f"   [Enfant] ✅ Confirmé : j'ai été adopté par PID 1 (systemd/init) ! Je suis ORPHELIN.", flush=True)
        else:
            print(f"   [Enfant] Adopté par sous-init (PID={new_ppid}).", flush=True)

        print(f"   [Enfant] ProcessGuard peut me repérer avec find_orphans() !", flush=True)
        # Maintien en vie (300 secondes) pour permettre l'observation en direct dans le Dashboard
        duration = int(sys.argv[1]) if len(sys.argv) > 1 else 300
        for _ in range(duration):
            time.sleep(1)
        print(f"   [Enfant] Fin normale de l'orphelin (PID={my_pid}).", flush=True)
        os._exit(0)
    else:
        # --- CODE DU PROCESSUS PÈRE ---
        print(f"   [Père] Enfant créé (PID={child_pid}). Le père meurt immédiatement...", flush=True)
        time.sleep(0.5)
        print(f"   [Père] Mort du père (PID={parent_pid}). L'enfant {child_pid} devient orphelin.", flush=True)
        # Mort brutale du père
        os._exit(0)


if __name__ == "__main__":
    main()
