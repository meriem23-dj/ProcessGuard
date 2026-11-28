"""
Tests unitaires pour la gestion des groupes de processus (PGID).

Couvre deux cas distincts :

1. test_process_group_ppid_equals_pgid :
   Cas simple — l'enfant direct du leader a PPID = PGID.
   Ex : Grand-père (PGID=G) → Fils (PPID=G, PGID=G) → PPID=PGID.
   Ce cas est inclus dans la détection générale par PGID.

2. test_process_group_ppid_ne_pgid :
   Cas général — le petit-fils a un parent (Fils) différent du leader du groupe.
   Ex : Grand-père (PGID=G) → Fils → Petit-fils (PPID=Fils≠G, PGID=G) → PPID≠PGID.
   C'est le cas que la vue "Groupes" de ProcessGuard rend visible.
"""

import os
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest


EXP_DIR = Path(__file__).resolve().parent.parent.parent / "experiments"
APP_GROUP = EXP_DIR / "demo_apps" / "app_process_group.py"
FORK_AVAILABLE = hasattr(os, "fork")


# =============================================================================
# Test 1 : PPID = PGID  (enfant direct du leader — cas simple)
# =============================================================================

@pytest.mark.skipif(not FORK_AVAILABLE, reason="os.fork() requis (Linux/macOS uniquement)")
def test_process_group_ppid_equals_pgid():
    """
    Vérifie que l'enfant direct d'un leader de groupe a bien PPID == PGID.

    Scénario :
      - On lance app_process_group.py qui fait os.setpgrp() → PGID = PID du grand-père.
      - Le grand-père fork un fils → fils.PPID = grand-père.PID = PGID du groupe.
      - On vérifie que au moins un membre du groupe a PPID == PGID (le fils direct).
    """
    proc = subprocess.Popen(
        [sys.executable, str(APP_GROUP), "8"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=False,
    )
    time.sleep(1.5)  # Laisser le temps au grand-père et au fils de démarrer

    try:
        # Lister tous les enfants du processus lancé
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
        except psutil.NoSuchProcess:
            pytest.skip("Processus terminé prématurément (environnement restreint)")

        # Chercher parmi les enfants un membre dont PPID == PGID du grand-père
        grandpa_pgid = os.getpgid(proc.pid)
        found_ppid_eq_pgid = False

        for child in children:
            try:
                child_ppid = child.ppid()
                child_pgid = os.getpgid(child.pid)
                if child_ppid == child_pgid == grandpa_pgid:
                    found_ppid_eq_pgid = True
                    break
            except (psutil.NoSuchProcess, OSError):
                continue

        assert found_ppid_eq_pgid, (
            f"Aucun enfant avec PPID == PGID trouvé dans le groupe {grandpa_pgid}. "
            f"Enfants détectés : {[c.pid for c in children]}"
        )

    finally:
        proc.terminate()
        proc.wait(timeout=5)


# =============================================================================
# Test 2 : PPID ≠ PGID  (petit-fils dans le même groupe — cas général)
# =============================================================================

@pytest.mark.skipif(not FORK_AVAILABLE, reason="os.fork() requis (Linux/macOS uniquement)")
def test_process_group_ppid_ne_pgid():
    """
    Vérifie qu'un membre indirect d'un groupe a PPID ≠ PGID (cas général).

    Scénario :
      - Grand-père (PGID=G) → Fils (PPID=G, PGID=G) → Petit-fils (PPID=Fils, PGID=G).
      - Le petit-fils appartient au même groupe que le grand-père (PGID=G),
        mais son parent direct est le fils (PPID = Fils.PID ≠ G).
      - C'est le cas que la vue "Groupes" de ProcessGuard met en évidence avec
        le flag ppid_ne_pgid=True.
    """
    proc = subprocess.Popen(
        [sys.executable, str(APP_GROUP), "8"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=False,
    )
    time.sleep(2.0)  # Laisser le temps au petit-fils de démarrer (2 forks)

    try:
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
        except psutil.NoSuchProcess:
            pytest.skip("Processus terminé prématurément (environnement restreint)")

        grandpa_pgid = os.getpgid(proc.pid)

        # Chercher un membre dont PPID ≠ PGID (petit-fils)
        found_ppid_ne_pgid = False
        ppid_ne_cases = []

        for child in children:
            try:
                child_ppid = child.ppid()
                child_pgid = os.getpgid(child.pid)
                # Même groupe, mais parent différent du leader
                if child_pgid == grandpa_pgid and child_ppid != grandpa_pgid:
                    found_ppid_ne_pgid = True
                    ppid_ne_cases.append({
                        "pid": child.pid,
                        "ppid": child_ppid,
                        "pgid": child_pgid,
                    })
            except (psutil.NoSuchProcess, OSError):
                continue

        assert found_ppid_ne_pgid, (
            f"Aucun membre avec PPID ≠ PGID trouvé dans le groupe {grandpa_pgid}. "
            f"Enfants détectés : {[c.pid for c in children]}. "
            "Vérifier que app_process_group.py crée bien 2 niveaux de fork."
        )

        # Vérifier la cohérence : ces membres ont bien le bon PGID
        for case in ppid_ne_cases:
            assert case["pgid"] == grandpa_pgid, (
                f"PID {case['pid']} a PGID={case['pgid']} mais attendait {grandpa_pgid}"
            )

    finally:
        proc.terminate()
        proc.wait(timeout=5)
