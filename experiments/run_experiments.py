"""
Script d'orchestration et de validation individuelle des programmes de démonstration.
Exécute chaque programme, valide son comportement attendu et sauvegarde
les résultats complets (stdout, stderr, code de retour) dans experiments/results/.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import time


EXPERIMENTS_DIR = Path(__file__).resolve().parent
RESULTS_DIR = EXPERIMENTS_DIR / "results"


def ensure_results_dir():
    """Crée le dossier experiments/results/ s'il n'existe pas."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def run_and_record(name: str, args: list, expected_exit_code: int = 0) -> dict:
    """Exécute un programme, enregistre ses sorties dans results/ et valide le code retour."""
    print(f"\n==================================================")
    print(f"▶ Lancement du test : {name}")
    print(f"  Commande : {[sys.executable] + args}")
    print(f"==================================================")

    t0 = time.time()
    proc = subprocess.Popen(
        [sys.executable] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout, stderr = proc.communicate()
    elapsed = time.time() - t0

    return_code = proc.returncode
    success = (return_code == expected_exit_code)

    print(f"  Durée : {elapsed:.2f}s | Code retour : {return_code} (Attendu: {expected_exit_code})")
    print(f"  Statut : {'[PASS] Succès' if success else '[FAIL] Échec'}")

    # Enregistrement du fichier de log détaillé dans experiments/results/
    log_file = RESULTS_DIR / f"{name}.txt"
    with open(log_file, "w", encoding="utf-8") as f:
        f.write(f"=== Rapport d'exécution : {name} ===\n")
        f.write(f"Date : {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Commande : {' '.join([sys.executable] + args)}\n")
        f.write(f"Code retour : {return_code}\n")
        f.write(f"Code retour attendu : {expected_exit_code}\n")
        f.write(f"Durée : {elapsed:.2f} secondes\n")
        f.write(f"Succès : {success}\n\n")
        f.write("--- STDOUT ---\n")
        f.write(stdout if stdout else "(vide)\n")
        f.write("\n--- STDERR ---\n")
        f.write(stderr if stderr else "(vide)\n")

    print(f"  -> Résultat sauvegardé dans : {log_file}")

    return {
        "name": name,
        "command": [sys.executable] + args,
        "return_code": return_code,
        "expected_exit_code": expected_exit_code,
        "elapsed_seconds": round(elapsed, 2),
        "success": success,
        "stdout_lines": len(stdout.splitlines()),
        "stderr_lines": len(stderr.splitlines()),
        "log_file": str(log_file),
    }


def main():
    ensure_results_dir()
    print("Dossier des résultats :", RESULTS_DIR)

    results = []

    # 1. Test demo_sleep.py (durée 2 secondes)
    res_sleep = run_and_record(
        name="demo_sleep",
        args=[str(EXPERIMENTS_DIR / "demo_sleep.py"), "2"],
        expected_exit_code=0,
    )
    results.append(res_sleep)

    # 2. Test demo_crash.py (crash après 0.5 seconde -> code 1 attendu)
    res_crash = run_and_record(
        name="demo_crash",
        args=[str(EXPERIMENTS_DIR / "demo_crash.py"), "0.5"],
        expected_exit_code=1,
    )
    results.append(res_crash)

    # 3. Test demo_ignore_sigterm.py (durée 2 secondes)
    res_sigterm = run_and_record(
        name="demo_ignore_sigterm",
        args=[str(EXPERIMENTS_DIR / "demo_ignore_sigterm.py"), "2"],
        expected_exit_code=0,
    )
    results.append(res_sigterm)

    # 4. Test demo_fork_children.py (3 enfants de 1 seconde)
    res_fork = run_and_record(
        name="demo_fork_children",
        args=[str(EXPERIMENTS_DIR / "demo_fork_children.py"), "3", "1"],
        expected_exit_code=0,
    )
    results.append(res_fork)

    # Sauvegarde du récapitulatif global en JSON
    summary_file = RESULTS_DIR / "summary_report.json"
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_tests": len(results),
                "all_passed": all(r["success"] for r in results),
                "tests": results,
            },
            f,
            indent=2,
        )

    print("\n==================================================")
    print("Synthèse globale des tests enregistrée dans :")
    print(f"  {summary_file}")
    print("==================================================")


if __name__ == "__main__":
    main()

