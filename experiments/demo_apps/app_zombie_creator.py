"""
Application de test : Création d'un Vrai Processus Zombie (app_zombie_creator.py).
Sous Linux / Unix, un processus devient ZOMBIE (statut Z / <defunct>) lorsque
le processus enfant s'est terminé mais que son parent n'a pas encore appelé
wait() ou waitpid() pour lire son code de retour.

Permet de tester :
- ProcessTree.find_zombies() : détection automatique du processus défunt
- L'affichage visuel en rose/alerte dans le graphe hiérarchique et le dashboard
- La gestion des erreurs et tolérance aux processus morts
"""

import os
import signal
import sys
import time


def main():
    pid = os.getpid()
    print(f"==================================================", flush=True)
    print(f"🧟 [app_zombie_creator] Démonstration de Processus Zombie", flush=True)
    print(f"   PID Père : {pid}", flush=True)
    print(f"==================================================", flush=True)

    # Vérification du support os.fork() (Unix / Linux)
    if not hasattr(os, "fork"):
        print("[app_zombie_creator] Attention : os.fork() n'est disponible que sous Linux / Unix.", flush=True)
        print("Sous Windows, simulation d'un processus en fin de vie.", flush=True)
        time.sleep(5)
        return

    child_pid = os.fork()

    if child_pid == 0:
        # --- CODE DU PROCESSUS ENFANT ---
        my_child_pid = os.getpid()
        print(f"   [Enfant] PID={my_child_pid} démarre et se termine immédiatement...", flush=True)
        # Sortie immédiate sans nettoyage : l'enfant devient zombie tant que le père ne fait pas wait()
        os._exit(0)
    else:
        # --- CODE DU PROCESSUS PÈRE ---
        print(f"   [Père] Enfant créé avec PID={child_pid}.", flush=True)
        print(f"   [Père] L'enfant est maintenant ZOMBIE (<defunct>) car le père ne fait PAS wait().", flush=True)
        print(f"   [Père] PID Zombie = {child_pid} (Parent={pid})", flush=True)
        print(f"   [Père] ProcessGuard peut maintenant détecter ce zombie via find_zombies() !", flush=True)
        print(f"   [Père] En attente pendant 30 secondes avant de nettoyer...", flush=True)

        try:
            time.sleep(30)
        except KeyboardInterrupt:
            pass

        # Nettoyage final du zombie pour laisser le système propre
        try:
            os.waitpid(child_pid, 0)
            print(f"   [Père] waitpid() effectué, le zombie {child_pid} a été libéré de la table des processus.", flush=True)
        except Exception:
            pass

    print("[app_zombie_creator] Fin du test zombie.", flush=True)


if __name__ == "__main__":
    main()
