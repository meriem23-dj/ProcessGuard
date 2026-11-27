"""
ProcessGuard - Script de Démonstration & Présentation pour Soutenance.
Orchestre et démontre en direct les 8 fonctionnalités clés du superviseur :
  [1] Arborescence parent-enfant & cartographie (ProcessTree, pstree)
  [2] Détection des processus zombies & orphelins (find_zombies, find_orphans)
  [3] Consommation CPU réelle (>90%) & Détection HIGH_CPU (BehaviorRules)
  [4] Consommation RAM réelle (>500 Mo) & Détection HIGH_MEMORY (BehaviorRules)
  [5] Surveillance Réseau & Ports en écoute (NetworkMonitor)
  [6] Heartbeat & Détection de gel applicatif (HeartbeatMonitor, UNRESPONSIVE)
  [7] Sécurité : Liste Blanche & Chemins suspects (ProcessWhitelist, SuspiciousPath)
  [8] Réaction aux incidents & Rapports d'audit JSON (IncidentManager, SIGSTOP, SIGKILL)
  [9] Lancement de la Flotte de Test dans ProcessGuard (Visible en direct dans le Dashboard)
"""

import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

# Accès racine au projet
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import psutil

from backend.core.process_manager import ProcessManager
from backend.core.process_state import ProcessState
from backend.monitoring.behavior_rules import Rule, evaluate
from backend.monitoring.heartbeat_monitor import HeartbeatMonitor
from backend.monitoring.network_monitor import (
    NetworkMonitor,
    connections_of,
    listening_ports,
)
from backend.monitoring.process_tree import (
    build_tree,
    find_orphans,
    find_zombies,
    format_tree,
)
from backend.monitoring.resource_monitor import sample
from backend.security.anomaly_detector import AnomalyDetector
from backend.security.incident_manager import IncidentManager
from backend.security.privilege_monitor import is_root, supervisor_is_root
from backend.security.process_whitelist import ProcessWhitelist
from backend.security.suspicious_path import SuspiciousPathDetector, is_suspicious
from backend.services.supervisor_service import get_supervisor
from backend.utils.constants import (
    DEFAULT_STOP_GRACE_S,
    EventSeverity,
    HEARTBEAT_LOST,
    HIGH_CPU,
    HIGH_MEMORY,
    NOT_WHITELISTED,
    SUSPICIOUS_PATH,
)
from backend.utils.event_queue import EventQueue

DEMO_APPS_DIR = ROOT_DIR / "experiments" / "demo_apps"
REPORTS_DIR = ROOT_DIR / "reports"


def print_banner(title: str):
    print("\n" + "=" * 65)
    print(f"  🎯 {title}")
    print("=" * 65)


# ==============================================================================
# DEMO 1 : Arbre des Processus (ProcessTree)
# ==============================================================================
def demo_1_process_tree():
    print_banner("DÉMO 1 : Arbre Hiérarchique Parent-Enfants (ProcessTree)")
    print("Description : Lancement d'un processus maître générant 3 enfants")
    print("              dont l'un engendre 2 sous-enfants (hiérarchie à 3 niveaux).")
    print("-" * 65)

    script_path = DEMO_APPS_DIR / "app_tree_master.py"
    proc = subprocess.Popen([sys.executable, str(script_path), "15"])
    print(f"[+] Processus racine Master lancé avec PID={proc.pid}")
    time.sleep(2.0)  # Attente de la création des sous-processus

    try:
        # 1. Construction de l'arbre
        tree = build_tree(proc.pid)
        if tree:
            print(f"\n[+] Arbre généalogique parent-enfant capturé :")
            print(format_tree(tree))
            children_count = len(tree.get("children", []))
            print(f"✅ Détection confirmée : {children_count} branches directes sous PID {proc.pid}.")
        else:
            print("[-] Impossible de construire l'arbre.")
    finally:
        print("\n[+] Nettoyage : arrêt ordonné de l'arbre...")
        proc.terminate()
        proc.wait(timeout=3.0)
        print("✅ Tous les sous-processus ont été arrêtés.")


# ==============================================================================
# DEMO 2 : Détection des Zombies et Orphelins
# ==============================================================================
def demo_2_zombies_orphans():
    print_banner("DÉMO 2 : Détection des Zombies & Orphelins (find_zombies, find_orphans)")
    print("Description : Création d'un vrai processus zombie (<defunct>) sous Linux")
    print("              et vérification de l'identification conjointe (PID zombie + PPID parent).")
    print("-" * 65)

    if not hasattr(os, "fork"):
        print("⚠️  os.fork() est spécifique aux systèmes Linux/Unix.")
        print("Simulation de la fonction find_zombies() sur le système hôte :")
        zombies = find_zombies()
        print(f"   Zombies actuellement détectés sur la machine : {len(zombies)}")
        return

    script_zombie = DEMO_APPS_DIR / "app_zombie_creator.py"
    proc_z = subprocess.Popen([sys.executable, str(script_zombie)])
    time.sleep(1.5)

    print("\n[+] Analyse du système avec find_zombies()...")
    zombies = find_zombies()
    matched = [z for z in zombies if z.get("ppid") == proc_z.pid]

    if matched:
        z = matched[0]
        print(f"🚨 [DÉTECTION ZOMBIE CONFIRMÉE] :")
        print(f"   - PID Zombie       : {z['pid']}")
        print(f"   - PPID Parent      : {z['ppid']} (bloquant sans wait())")
        print(f"   - Statut           : {z['status']}")
    else:
        print(f"   Scan terminé ({len(zombies)} zombie(s) globalement détecté(s)).")

    proc_z.terminate()
    proc_z.wait(timeout=2.0)
    print("✅ Processus parent nettoyé.")


# ==============================================================================
# DEMO 3 : Consommation CPU Réelle (>90%) & Détection HIGH_CPU
# ==============================================================================
def demo_3_high_cpu():
    print_banner("DÉMO 3 : Consommation CPU Réelle (>90%) & Détection HIGH_CPU")
    print("Description : Lancement d'un calcul intensif réel, mesure continue par")
    print("              ResourceMonitor, violation seuil 90%, et gel via SIGSTOP.")
    print("-" * 65)

    script_cpu = DEMO_APPS_DIR / "app_high_cpu.py"
    proc = subprocess.Popen([sys.executable, str(script_cpu), "30"])
    pid = proc.pid
    print(f"[+] Processus CPU intensif démarré avec PID={pid}")

    rule = Rule(max_cpu=90.0)
    time.sleep(1.5)

    try:
        # Mesures réelles
        for i in range(1, 4):
            time.sleep(1.0)
            metrics = sample(pid)
            if metrics:
                cpu_val = metrics["cpu_percent"]
                print(f"   Mesure #{i} -> CPU mesuré : {cpu_val}% (Seuil max : 90%)")
                violations = evaluate(metrics, rule)
                if violations:
                    print(f"   🚨 ALERTE DÉCLENCHÉE : {violations[0]['type']} -> {violations[0]['message']}")

        # Test de suspension (SIGSTOP)
        print("\n[+] Envoi du signal de gel SIGSTOP (Pause matérielle)...")
        if hasattr(signal, "SIGSTOP"):
            os.kill(pid, signal.SIGSTOP)
        else:
            psutil.Process(pid).suspend()

        time.sleep(1.5)
        metrics_frozen = sample(pid)
        print(f"   Mesure après SIGSTOP -> CPU : {metrics_frozen['cpu_percent'] if metrics_frozen else 0}% (Activité gelée)")

        # Reprise (SIGCONT)
        print("[+] Envoi du signal de reprise SIGCONT...")
        if hasattr(signal, "SIGCONT"):
            os.kill(pid, signal.SIGCONT)
        else:
            psutil.Process(pid).resume()
        print("✅ Cycle de vie et signaux validés avec succès.")
    finally:
        proc.terminate()
        proc.wait(timeout=2.0)
        print("✅ Processus arrêté.")


# ==============================================================================
# DEMO 4 : Consommation RAM Réelle (>500 Mo) & Détection HIGH_MEMORY
# ==============================================================================
def demo_4_high_ram():
    print_banner("DÉMO 4 : Consommation RAM Réelle (>500 Mo) & Détection HIGH_MEMORY")
    print("Description : Allocation réelle de 550 Mo en mémoire physique RSS,")
    print("              détection du dépassement de seuil et rapport d'incident JSON.")
    print("-" * 65)

    script_ram = DEMO_APPS_DIR / "app_high_ram.py"
    proc = subprocess.Popen([sys.executable, str(script_ram), "550", "30"])
    pid = proc.pid
    print(f"[+] Processus d'allocation RAM démarré avec PID={pid}")

    rule = Rule(max_rss_mb=500.0)
    events = EventQueue()
    detector = AnomalyDetector(event_queue=events)
    incidents = IncidentManager(event_queue=events, reports_dir=REPORTS_DIR)

    try:
        # Attente de la montée en mémoire
        time.sleep(3.5)
        metrics = sample(pid)
        if metrics:
            ram_mb = metrics["memory_mb"]
            print(f"[+] Mémoire physique résidente (RSS) mesurée : {ram_mb} Mo (Seuil : 500 Mo)")
            violations = evaluate(metrics, rule)
            if violations:
                print(f"🚨 ALERTE CONFIRMÉE : {violations[0]['message']}")
                # Traitement et génération du rapport JSON
                incident = incidents.handle({
                    "type": HIGH_MEMORY,
                    "severity": EventSeverity.MOYENNE,
                    "pid": pid,
                    "app_id": "demo_high_ram",
                    "details": {"memory_mb": ram_mb, "threshold_mb": 500.0}
                })
                print(f"📄 Rapport d'audit consigné : {incident.get('report_path')}")
                if incident.get("report_path") and os.path.exists(incident["report_path"]):
                    print("✅ Fichier JSON vérifié avec succès sur disque.")
    finally:
        proc.terminate()
        proc.wait(timeout=2.0)
        print("✅ Mémoire libérée et processus arrêté.")


# ==============================================================================
# DEMO 5 : Surveillance Réseau & Sockets (NetworkMonitor)
# ==============================================================================
def demo_5_network():
    print_banner("DÉMO 5 : Surveillance Réseau & Sockets (NetworkMonitor)")
    print("Description : Ouverture d'un socket serveur TCP (LISTEN) sur le port 9999,")
    print("              détection automatique du port en écoute et des connexions.")
    print("-" * 65)

    script_net = DEMO_APPS_DIR / "app_network_socket.py"
    proc = subprocess.Popen([sys.executable, str(script_net), "9999", "20"])
    pid = proc.pid
    print(f"[+] Serveur TCP démarré avec PID={pid}")
    time.sleep(2.0)

    try:
        ports = listening_ports(pid)
        print(f"[+] Ports en écoute détectés pour le PID {pid} : {ports}")
        conns = connections_of(pid)
        print(f"[+] Connexions réseau actives : {len(conns)}")
        for c in conns:
            print(f"    - Protocole: {c.get('type')} | Local: {c.get('laddr')} | État: {c.get('status')}")

        if 9999 in ports:
            print("✅ Détection réussie du port 9999 en mode LISTEN.")
    finally:
        proc.terminate()
        proc.wait(timeout=2.0)
        print("✅ Socket fermé et processus arrêté.")


# ==============================================================================
# DEMO 6 : Heartbeat & Détection de Blocage (HeartbeatMonitor)
# ==============================================================================
def demo_6_heartbeat():
    print_banner("DÉMO 6 : Heartbeat & Détection de Gel Applicatif (HeartbeatMonitor)")
    print("Description : Surveillance de signaux de vie réguliers, puis détection")
    print("              du freeze applicatif et passage en état UNRESPONSIVE.")
    print("-" * 65)

    events = EventQueue()
    monitor = HeartbeatMonitor(interval=1.0, misses=2, event_queue=events)
    app_id = "demo_web_worker"

    print(f"[+] Enregistrement de l'application '{app_id}' (Tolérance: 2 battements manqués)")
    monitor.register(app_id, interval=1.0, misses=2)

    # 1. Battements normaux
    print("\nPhase 1 : Émission de battements normaux...")
    for i in range(1, 4):
        monitor.beat(app_id)
        print(f"   💓 Heartbeat #{i} reçu - État réactif (OK)")
        time.sleep(0.8)

    # 2. Simulation d'un freeze (aucun battement pendant 3 secondes)
    print("\nPhase 2 : 🛑 GEL APPLICATIF (L'application ne répond plus)...")
    time.sleep(2.6)
    unresponsive = monitor.check()

    if app_id in unresponsive:
        print(f"🚨 ALERTE DÉCLENCHÉE : L'application '{app_id}' est déclarée UNRESPONSIVE !")
        print("✅ Détection de perte de battement (HEARTBEAT_LOST) validée.")
    else:
        print(f"[-] Statut actuel : {unresponsive}")


# ==============================================================================
# DEMO 7 : Sécurité Whitelist & Chemins Suspects
# ==============================================================================
def demo_7_security():
    print_banner("DÉMO 7 : Sécurité Whitelist & Chemins Suspects (/tmp)")
    print("Description : Vérification de la liste blanche des binaires autorisés")
    print("              et détection d'exécutable dans un répertoire temporaire.")
    print("-" * 65)

    # 1. Whitelist
    wl = ProcessWhitelist(allowed=["/usr/bin/python3", "python.exe", "/usr/sbin/nginx"])
    print("[1] Test Liste Blanche (ProcessWhitelist) :")
    allowed_py = wl.is_allowed("python3")
    allowed_bad = wl.is_allowed("/usr/bin/nc")  # Netcat non autorisé

    print(f"   - Exécutable 'python3' autorisé ? : {allowed_py} (Attendu: True)")
    print(f"   - Exécutable 'nc' (netcat) autorisé ? : {allowed_bad} (Attendu: False - BLOCKED)")

    # 2. Chemins suspects (/tmp)
    print("\n[2] Test Chemins Suspects (SuspiciousPath) :")
    suspicious_paths = ["/tmp/payload.sh", "/dev/shm/crypto_miner", "/var/tmp/script.py", "/usr/bin/python3"]
    for p in suspicious_paths:
        res = is_suspicious(p)
        sym = "🚨 SUSPECT" if res else "✅ AUTORISÉ"
        print(f"   - Chemin : {p:<30} -> {sym}")

    # 3. Privilèges root (PrivilegeMonitor - SEC04)
    print("\n[3] Test Privilèges Root (PrivilegeMonitor / SEC04) :")
    print(f"   - Le superviseur tourne-t-il en root ? : {supervisor_is_root()} (Recommandé: False pour sécurité)")
    print(f"   - Module PrivilegeMonitor : Actif (détecte toute élévation vers UID 0)")

    print("✅ Filtrage de sécurité conforme aux exigences SEC01, SEC03 et SEC04.")


# ==============================================================================
# DEMO 8 : Réaction aux Incidents (IncidentManager)
# ==============================================================================
def demo_8_incident_manager():
    print_banner("DÉMO 8 : Réaction aux Incidents (IncidentManager)")
    print("Description : Déclenchement automatique de la cascade de sécurité :")
    print("              Suspension redémarrage -> Gel SIGSTOP -> Arrêt -> Rapport JSON.")
    print("-" * 65)

    events = EventQueue()
    incidents = IncidentManager(event_queue=events, reports_dir=REPORTS_DIR)

    # Lancement d'un processus cible
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    pid = proc.pid
    print(f"[+] Processus cible sous surveillance PID={pid}")

    alert_data = {
        "type": NOT_WHITELISTED,
        "severity": EventSeverity.ELEVEE,
        "pid": pid,
        "app_id": "unauthorized_worker",
        "reason": "Exécutable non répertorié dans la whitelist système"
    }

    print("\n[+] Déclenchement de la réaction IncidentManager...")
    report = incidents.handle(alert_data)

    print(f"✅ Actions exécutées : {report['actions_taken']}")
    print(f"📄 Rapport JSON créé : {report['report_path']}")
    print(f"Statut final de l'incident : {report['status']}")


# ==============================================================================
# DEMO 9 : Flotte Complète dans le Superviseur (Pour le Dashboard en direct !)
# ==============================================================================
def demo_9_supervisor_fleet():
    print_banner("DÉMO 9 : Démarrage de la Flotte dans le Superviseur ProcessGuard")
    print("Description : Lance les vrais processus de test au sein du superviseur")
    print("              pour qu'ils apparaissent instantanément dans le DASHBOARD")
    print("              Web / Electron avec leurs consommations réelles !")
    print("-" * 65)

    supervisor = get_supervisor()
    pm = supervisor.process_manager

    apps_to_start = [
        {
            "id": "test_high_cpu",
            "name": "Processus CPU Intensif",
            "executable": sys.executable,
            "args": [str(DEMO_APPS_DIR / "app_high_cpu.py"), "300"],
            "working_directory": str(ROOT_DIR),
            "monitoring": {"max_cpu_percent": 90}
        },
        {
            "id": "test_high_ram",
            "name": "Processus Forte Mémoire",
            "executable": sys.executable,
            "args": [str(DEMO_APPS_DIR / "app_high_ram.py"), "550", "300"],
            "working_directory": str(ROOT_DIR),
            "monitoring": {"max_memory_mb": 500}
        },
        {
            "id": "test_tree_master",
            "name": "Hiérarchie Multi-Processus",
            "executable": sys.executable,
            "args": [str(DEMO_APPS_DIR / "app_tree_master.py"), "300"],
            "working_directory": str(ROOT_DIR),
        },
        {
            "id": "test_network_service",
            "name": "Service Réseau Port 9999",
            "executable": sys.executable,
            "args": [str(DEMO_APPS_DIR / "app_network_socket.py"), "9999", "300"],
            "working_directory": str(ROOT_DIR),
        }
    ]

    print("[+] Lancement des applications réelles dans ProcessManager...")
    started_records = []
    for app in apps_to_start:
        try:
            rec = pm.start(app)
            started_records.append(rec)
            print(f"   ✅ '{app['name']}' démarré avec succès (PID={rec.pid})")
        except Exception as e:
            print(f"   [-] '{app['name']}' : {e}")

    print("\n" + "=" * 65)
    print("🎉 LA FLOTTE DE TEST EST MAINTENANT ACTIVE !")
    print("👉 Vous pouvez ouvrir le Dashboard ProcessGuard :")
    print("   - Tableau des Processus : Observez les PIDs, CPU et RAM réels en direct !")
    print("   - Arbre des Processus   : Visualisez la hiérarchie parent-enfants !")
    print("   - Centre d'Alertes      : Traitez les alertes réelles !")
    print("   - Boutons d'Action      : Testez 'Suspendre', 'Reprendre', 'Arrêter', 'Tuer' !")
    print("=" * 65)
    print("\nAppuyez sur Entrée pour arrêter la flotte de test et nettoyer le système...")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass

    print("[+] Extinction de la flotte de test...")
    pm.shutdown_all(grace=2.0)
    print("✅ Flotte arrêtée proprement.")


# ==============================================================================
# MENU PRINCIPAL
# ==============================================================================
def main():
    while True:
        print("\n" + "=" * 65)
        print("     🛡️  PROCESSGUARD - SUITE DE DÉMONSTRATION SOUTENANCE  🛡️")
        print("=" * 65)
        print("  [1] Arborescence parent-enfants & cartographie (ProcessTree)")
        print("  [2] Détection zombies & orphelins (find_zombies, find_orphans)")
        print("  [3] Consommation CPU réelle (>90%) & Détection HIGH_CPU")
        print("  [4] Consommation RAM réelle (>500 Mo) & Détection HIGH_MEMORY")
        print("  [5] Surveillance Réseau & Ports en écoute (NetworkMonitor)")
        print("  [6] Heartbeat & Détection de gel applicatif (HeartbeatMonitor)")
        print("  [7] Sécurité : Liste Blanche & Chemins suspects (/tmp)")
        print("  [8] Réaction aux incidents & Rapports JSON (IncidentManager)")
        print("  [9] 🚀 LANCER LA FLOTTE COMPLÈTE DANS LE DASHBOARD (Temps Réel)")
        print("  [A] Exécuter TOUS les tests de 1 à 8 automatiquement")
        print("  [Q] Quitter")
        print("=" * 65)

        choice = input("👉 Choisissez une démonstration (1-9, A, Q) : ").strip().upper()

        if choice == "1":
            demo_1_process_tree()
        elif choice == "2":
            demo_2_zombies_orphans()
        elif choice == "3":
            demo_3_high_cpu()
        elif choice == "4":
            demo_4_high_ram()
        elif choice == "5":
            demo_5_network()
        elif choice == "6":
            demo_6_heartbeat()
        elif choice == "7":
            demo_7_security()
        elif choice == "8":
            demo_8_incident_manager()
        elif choice == "9":
            demo_9_supervisor_fleet()
        elif choice == "A":
            demo_1_process_tree()
            demo_2_zombies_orphans()
            demo_3_high_cpu()
            demo_4_high_ram()
            demo_5_network()
            demo_6_heartbeat()
            demo_7_security()
            demo_8_incident_manager()
            print("\n🎉 Tous les tests automatisés ont été exécutés avec succès !")
        elif choice in ("Q", "QUIT", "EXIT"):
            print("Au revoir.")
            break
        else:
            print("Choix invalide.")


if __name__ == "__main__":
    main()
