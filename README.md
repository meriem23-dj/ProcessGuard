# ProcessGuard — Superviseur Sécurisé de Processus

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/API-Flask_REST-green.svg)](https://flask.palletsprojects.com/)
[![Electron](https://img.shields.io/badge/Desktop-Electron-47848F.svg)](https://www.electronjs.org/)
[![Tests](https://img.shields.io/badge/Tests-85_passed-brightgreen.svg)]()
[![Module](https://img.shields.io/badge/Course-Advanced_Operating_Systems-orange.svg)]()

> **Projet du module « Advanced Operating Systems »**  
> Conception et implémentation d'un système de supervision robuste, sécurisé et multi-activités concurrentes pour la gestion du cycle de vie des processus système sous Linux / Windows.

---

## 📌 1. Vue d'ensemble du Projet

**ProcessGuard** est un superviseur de niveau système conçu pour garantir la haute disponibilité, l'intégrité et la résilience d'un parc d'applications. Il orchestre le démarrage ordonné, la surveillance en temps réel des ressources, la détection précoce d'anomalies comportementales et de sécurité, ainsi que la reprise sur incident par redémarrages intelligents contrôlés.

### Objectifs principaux :
- **Supervision concurrente** : Cycle de vie complet de processus fils indépendants (`subprocess.Popen`) isolés dans leurs propres groupes de processus (`start_new_session=True`).
- **Surveillance continue non-bloquante** : Moniteurs multi-threadés pour l'utilisation CPU, RAM, sockets réseau, arborescences de processus et détection des états zombies/orphelins.
- **Sécurité proactive (D01 - D08)** : Filtrage par liste blanche d'exécutables (Whitelist), contrôle d'intégrité par empreinte cryptographique SHA-256 et détection de binaires suspects.
- **Politique de redémarrage résiliente (`RestartPolicy`)** : Gestion du délai de reprise (`restart_delay`), plafond maximal de tentatives (`max_restarts`) et mécanisme anti-flapping (fenêtre glissante).
- **Terminaison gracieuse garantie (`ShutdownManager`)** : Échelonnement SIGTERM avec temporisation de grâce avant escalade forcée vers SIGKILL pour éviter tout processus fantôme.
- **Journalisation d'audit normalisée** : Format structuré traçable avec horodatage, sévérité, identifiant de thread, tâche superviseur, PID et codes de terminaison.

---

## 🏗️ 2. Architecture Concurrente & Choix de Conception

ProcessGuard adopte une **architecture hybride concurrente** exploitant le meilleur des processus et des threads :

```
                        ┌───────────────────────────────────────┐
                        │      Interface Graphique Desktop      │
                        │        (Electron + HTML5/CSS3)        │
                        └──────────────────┬────────────────────┘
                                           │ Polling HTTP REST
                                           ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               Serveur Backend (Flask REST)                             │
│                                                                                        │
│  ┌───────────────────────┐  Événements    ┌─────────────────────────────────────────┐  │
│  │   SupervisorService   ├───────────────►│ EventQueue (Thread-Safe, threading.Lock)│  │
│  └───────────┬───────────┘                └────────────────────┬────────────────────┘  │
│              │                                                 │                       │
│      ┌───────┴───────┐                                         │ Consommation          │
│      ▼               ▼                                         ▼                       │
│ ┌─────────┐   ┌───────────────┐                  ┌───────────────────────────┐         │
│ │ Process │   │   Moniteurs   │                  │   Journalisation d'Audit  │         │
│ │ Manager │   │ Multi-Threads │                  │  (LogRoutes / Superviseur)│         │
│ └────┬────┘   └───────┬───────┘                  └───────────────────────────┘         │
└──────┼────────────────┼────────────────────────────────────────────────────────────────┘
       │                │
       │ subprocess     │ psutil / procfs
       ▼                ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        Processus Supervisés (Espace Utilisateur)                       │
│  [ app_tree_master ]    [ app_high_cpu ]    [ app_high_ram ]    [ demo_crash ]         │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Justification des choix Processus / Threads :
1. **Processus isolés (`subprocess.Popen`, `shell=False`)** : Utilisés pour les applications supervisées afin d'assurer une étanchéité mémoire totale, une isolation contre les crashs et la possibilité de leur envoyer des signaux OS (`SIGTERM`, `SIGKILL`, `SIGSTOP`, `SIGCONT`).
2. **Threads légers (`threading.Thread`)** : Déployés pour les sondes internes (`ResourceMonitor`, `HeartbeatMonitor`, `TimeoutManager`) partageant la mémoire du superviseur pour une collecte rapide sans coût de commutation lourd.
3. **Synchronisation & Données partagées** :
   - Accès aux registres de processus (`ProcessRecord`) et historiques protégés par des verrous mutuels `threading.Lock`.
   - File d'événements asynchrone découplée basée sur `queue.Queue` et `EventQueue`.
   - Gestion de précédence inter-processus via le champ `depends_on`.

---

## 📁 3. Structure du Dépôt

```text
ProcessGuard/
├── backend/                      # Moteur Python du superviseur
│   ├── api/                      # Routes REST Flask (processes, monitoring, security, config, logs)
│   ├── config/                   # Chargement & validation stricte JSON (F01, F02)
│   ├── core/                     # Cœur OS (ProcessManager, RestartPolicy, ShutdownManager, Timeouts)
│   ├── monitoring/               # Sondes concurrentes (CPU, RAM, Arbre, Réseau, Heartbeat)
│   ├── security/                 # Détecteur d'anomalies, Whitelist d'exécutables, IncidentManager
│   ├── services/                 # Service singleton d'orchestration
│   ├── tests/                    # 85 tests unitaires et d'intégration automatisés (pytest)
│   └── utils/                    # EventQueue thread-safe, journalisation, constantes
├── config/                       # Fichiers de configuration déclaratifs (processes.json)
├── experiments/                  # Scripts de test, applications démo et résultats bruts
│   ├── demo_apps/                # Applications de test (high CPU, memory, socket, zombies, etc.)
│   ├── results/                  # Données brutes expérimentales et rapports JSON
│   ├── demo_crash.py             # Démonstration d'échec contrôlé et test de RestartPolicy
│   └── run_experiments.py        # Protocole expérimental automatisé
├── frontend/                     # Interface graphique Desktop
│   ├── electron/                 # Runtime Electron Desktop
│   └── src/                      # Tableau de bord interactif (HTML, CSS moderne, JavaScript)
├── reports/                      # Rapports d'incidents de sécurité générés automatiquement
├── README.md                     # Documentation officielle du projet
├── GUIDE_PRESENTATION_PROF.md    # Guide de soutenance et fiche technique pour la démonstration
├── requirements.txt              # Dépendances Python requises
└── run_desktop.bat               # Script de lancement en 1 clic pour Windows
```

---

## ⚙️ 4. Prérequis & Installation

### Prérequis système
- **Python** : 3.10 ou supérieur
- **Node.js & npm** : requis pour le client Electron Desktop
- **Système d'exploitation** : Linux (Debian, Ubuntu, Kali) ou Windows 10/11

### Installation sous Linux (sans environnement virtuel)
```bash
sudo apt update
sudo apt install -y python3-flask python3-psutil python3-pytest python3-pytest-cov nodejs npm

# Dépendances Electron
cd frontend/electron
npm install
cd ../..
```

### Installation sous Windows / Environnement standard
```bash
# Dépendances Python
pip install -r requirements.txt

# Dépendances Electron Desktop
cd frontend\electron
npm install
cd ..\..
```

---

## 🚀 5. Lancement et Démonstration

### Option A : Lancement Desktop en 1 Clic (Recommandé)
Sous Windows, double-cliquez sur :
```bat
run_desktop.bat
```
Ce script démarre l'API Flask en arrière-plan puis ouvre instantanément l'application Electron avec le tableau de bord temps réel.

### Option B : Lancement Manuel par Composants
1. **Démarrer l'API REST Flask (Backend) :**
   ```bash
   python -m backend.app
   ```
   L'API est accessible sur `http://127.0.0.1:5000`.

2. **Démarrer le client Desktop (Frontend) :**
   ```bash
   cd frontend/electron
   npm start
   ```

---

## 🧪 6. Tests et Validation Expérimentale

### Exécution des Tests Automatisés (Pytest)
Le projet intègre une suite rigoureuse de **85 tests unitaires** couvrant l'ensemble du cahier des charges :
```bash
python -m pytest backend/tests/ -v
```

Couverture des tests :
- `test_config.py` : Validation syntaxique, détection d'erreurs groupées, interdiction de `shell=True`.
- `test_process_manager.py` : Création de processus, isolation PGID, signaux OS, dépendances.
- `test_restart.py` : Algorithme `RestartPolicy`, anti-flapping, respect des quotas `max_restarts` et délais `restart_delay`.
- `test_shutdown.py` : Escalade SIGTERM vers SIGKILL et absence de fuites de processus orphelins.
- `test_security.py` : Répression des binaires hors whitelist, détection de hash altéré, suspension de processus suspects.

### Exécution du Protocole Expérimental
Pour reproduire le protocole expérimental et régénérer les résultats bruts :
```bash
python experiments/run_experiments.py
```
Les métriques et comptes rendus sont enregistrés dans `experiments/results/`.

---

## 📄 7. Format de Configuration Déclarative

La configuration générale et la liste des processus sont définies dans `config/processes.json` :

```json
{
  "supervisor": {
    "check_interval": 2,
    "shutdown_timeout": 5,
    "log_level": "INFO"
  },

  "restart_policy": {
    "enabled": true,
    "max_restarts": 3,
    "restart_delay": 2
  },

  "security": {
    "whitelist_enabled": true,
    "verify_hash": false,
    "suspicious_paths": ["/tmp", "/dev/shm"],
    "max_children": 10
  },

  "processes": [
    {
      "id": "app_worker",
      "name": "Application Worker",
      "executable": "python",
      "args": ["experiments/demo_crash.py", "1.5"],
      "enabled": true,
      "auto_start": true,
      "timeout": 60,
      "stop_grace_period": 5,
      "restart_policy": {
        "enabled": true,
        "max_restarts": 3,
        "restart_delay": 2
      }
    }
  ]
}
```

---

## 📋 8. Format de Journalisation d'Audit (Exigence 5.3)

Conformément au cahier des charges, chaque trace de log émise respecte le standard structuré :

```text
Date et heure       | Niveau   | ID Thread | Tâche          | PID      | Description / Code de retour
-----------------------------------------------------------------------------------------------------
2026-11-25 20:10:05 | INFO     | Thread-2  | ResourceMonitor| PID=2458 | Monitoring started
2026-11-25 20:10:08 | WARNING  | Thread-2  | BehaviorRules  | PID=2458 | HIGH_CPU
2026-11-25 20:10:09 | ERROR    | Thread-3  | IncidentManager| PID=2458 | Timeout detected
2026-11-25 20:10:10 | INFO     | Thread-3  | IncidentManager| PID=2458 | Process terminated | returncode=-15
2026-11-25 20:10:12 | INFO     | Thread-4  | RestartPolicy  | PID=2458 | Restart scheduled | attempt=1/3
2026-11-25 20:10:15 | CRITICAL | Thread-4  | RestartPolicy  | PID=2458 | Max restarts reached | attempts=3/3
```

Chaque entrée est consultable et filtrable par sévérité (`INFO`, `WARNING`, `ERROR`, `CRITICAL`) dans l'interface graphique avec tuile accordéon détaillée (**Début**, **Fin**, **Erreur détectée**, **Code de retour**).

---

## 🎓 9. Conformité aux Exigences Académiques

| Critère d'évaluation | Implémentation dans ProcessGuard |
| :--- | :--- |
| **Concurrence & Threads** | Multi-processus géré (`Popen`, `start_new_session=True`) combiné à des threads de surveillance découplés. |
| **Synchronisation** | Précédence par dépendances (`depends_on`), verrous `threading.Lock`, file `queue.Queue`. |
| **Gestion des erreurs** | Tolérance aux pannes, validation d'entrées JSON, absence absolue de `except: pass` masquant. |
| **Terminaison propre** | Gestionnaire ordonné `ShutdownManager` avec délai de grâce et terminaison des sous-arbres (`psutil.Process.children`). |
| **Sécurité système** | Contrôle Whitelist strict, détection d'empreinte SHA-256, blocage des exécutables non autorisés. |
| **Couverture de tests** | 85 tests automatisés validant les cas nominaux, limites et défaillances. |

---

## 👥 Auteurs
- Projet réalisé dans le cadre du cours **Advanced Operating Systems**.
- Binôme : Djelid Meriem / Abdelkadous Hicham.
