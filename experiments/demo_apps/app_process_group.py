"""
Application de test : Groupe de Processus avec PPID ≠ PGID (app_process_group.py).

Démontre la notion de groupe de processus (Process Group) POSIX :
- Le processus grand-père crée un nouveau groupe avec os.setpgrp() → PGID = PID du grand-père.
- Il fork un fils (PPID = grand-père, PGID = grand-père  → PPID = PGID).
- Le fils fork lui-même un petit-fils (PPID = fils, PGID = grand-père → PPID ≠ PGID).

Ce dernier cas (PPID ≠ PGID) est le cas général couvert par la vue "Groupes"
de ProcessGuard. L'arbre PPID/PGID du groupe ressemble à :

  Grand-père (PID=G, PGID=G)   ← leader du groupe
      └── Fils      (PID=F, PPID=G, PGID=G)   → PPID=PGID (cas simple)
              └── Petit-fils (PID=P, PPID=F, PGID=G)   → PPID≠PGID (cas général)

Permet de tester :
- list_process_groups() : regroupement par PGID réel
- Détection du flag ppid_ne_pgid dans l'interface
- kill_group(pgid) : extinction d'un groupe entier en un seul signal
"""

import os
import sys
import time


DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 120


def main():
    my_pid = os.getpid()
    print(f"{'='*52}", flush=True)
    print(f"🔗 [app_process_group] Démonstration Groupe POSIX", flush=True)
    print(f"   PID Grand-père : {my_pid}", flush=True)
    print(f"{'='*52}", flush=True)

    # Vérification du support os.fork() (Unix / Linux uniquement)
    if not hasattr(os, "fork") or not hasattr(os, "setpgrp"):
        print("[app_process_group] os.fork()/setpgrp() non disponibles (Windows).", flush=True)
        print(f"[app_process_group] Simulation : attente {DURATION}s.", flush=True)
        time.sleep(DURATION)
        return

    # Le grand-père devient leader d'un nouveau groupe de processus
    os.setpgrp()
    pgid = os.getpgrp()
    print(f"   [Grand-père] Nouveau groupe PGID={pgid} créé (PGID=PID={my_pid}).", flush=True)

    # Fork 1 : crée le fils
    fils_pid = os.fork()
    if fils_pid == 0:
        # --- CODE DU FILS ---
        fils = os.getpid()
        ppid_fils = os.getppid()
        pgid_fils = os.getpgrp()
        print(f"   [Fils]       PID={fils}, PPID={ppid_fils}, PGID={pgid_fils} "
              f"→ PPID {'=' if ppid_fils == pgid_fils else '≠'} PGID", flush=True)

        # Fork 2 : le fils crée le petit-fils
        petit_fils_pid = os.fork()
        if petit_fils_pid == 0:
            # --- CODE DU PETIT-FILS ---
            pf = os.getpid()
            ppid_pf = os.getppid()
            pgid_pf = os.getpgrp()
            print(f"   [Petit-fils] PID={pf},  PPID={ppid_pf},  PGID={pgid_pf} "
                  f"→ PPID {'=' if ppid_pf == pgid_pf else '≠'} PGID  ← cas général", flush=True)
            # Le petit-fils reste vivant pour être visible dans ProcessGuard
            time.sleep(DURATION)
            os._exit(0)
        else:
            # Le fils attend et reste vivant aussi
            time.sleep(DURATION)
            try:
                os.waitpid(petit_fils_pid, 0)
            except Exception:
                pass
            os._exit(0)
    else:
        # --- CODE DU GRAND-PÈRE ---
        print(f"   [Grand-père] Fils créé PID={fils_pid}.", flush=True)
        print(f"   [Grand-père] Tous les membres partagent PGID={pgid}.", flush=True)
        print(f"   [Grand-père] kill_group({pgid}) peut éliminer tout le groupe d'un coup.", flush=True)
        try:
            time.sleep(DURATION)
        except KeyboardInterrupt:
            pass
        try:
            os.waitpid(fils_pid, 0)
        except Exception:
            pass

    print("[app_process_group] Fin du test groupe de processus.", flush=True)


if __name__ == "__main__":
    main()
