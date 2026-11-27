# ProcessGuard

Mini-projet réalisé dans le cadre du module **Advanced Operating Systems**.

ProcessGuard est un superviseur de processus système conçu pour orchestrer, surveiller et sécuriser l'exécution d'applications concurrentes sous Linux et Windows. Il intègre un mécanisme de redémarrage automatique anti-flapping, une terminaison ordonnée à double palier (SIGTERM puis SIGKILL) et une détection d'anomalies au niveau des ressources et de la sécurité.

---

## 1. Contexte et Objectifs

L'objectif de ce projet est de mettre en pratique les concepts avancés des systèmes d'exploitation :
- Gestion du cycle de vie des processus (`fork`/`exec` via `subprocess.Popen` sans passage par le shell).
- Isolation des processus dans leurs propres sessions (`start_new_session=True` / PGID sous Linux).
- Architecture concurrente combinant processus isolés et threads légers de surveillance.
- Mécanismes de synchronisation et de communication thread-safe (verrous `threading.Lock` et files d'attente `queue.Queue`).
- Gestion rigoureuse des erreurs, des timeouts et des signaux système (`SIGTERM`, `SIGKILL`, `SIGINT`, `SIGSTOP`, `SIGCONT`).
- Journalisation structurée permettant un audit complet et continu du comportement des applications.

---

## 2. Architecture et Choix Techniques

Le superviseur repose sur une architecture hybride structurée en trois couches :

```
[ Interface Desktop Electron ]
              │  Polling HTTP REST (JSON)
              ▼
[ Serveur Backend Flask ]
    ├── EventQueue (File thread-safe avec threading.Lock)
    ├── ProcessManager (Gestion du cycle de vie des processus)
    ├── Sondes de surveillance multi-threads (CPU, RAM, sockets, arbre)
    ├── AnomalyDetector & ProcessWhitelist (Contrôles de sécurité)
    └── ShutdownManager (Arrêt gracieux et nettoyage des ressources)
              │
              ▼
[ Processus supervisés indépendants ]
    (app_tree_master, app_high_cpu, app_high_ram, demo_crash, etc.)
```

### Justification des choix Processus / Threads
- **Processus supervisés distincts** : Les applications surveillées sont exécutées dans des processus enfants séparés. Cela garantit une étanchéité mémoire absolue (le crash d'une application ne perturbe pas le superviseur) et permet de leur adresser individuellement des signaux OS.
- **Threads internes au superviseur** : Les modules de collecte (`ResourceMonitor`, `TimeoutManager`, `HeartbeatMonitor`) tournent dans des threads légers d'arrière-plan partageant la mémoire du superviseur, ce qui minimise le coût de commutation de contexte.
- **Synchronisation** :
  - Les accès concurrents aux états des processus et à l'historique des événements sont protégés par `threading.Lock`.
  - La file `EventQueue` permet un découplage propre entre les threads producteurs d'alertes et la consommation par l'API REST.
  - L'attribut de configuration `depends_on` permet de gérer des contraintes de précédence entre les processus au démarrage.

---

## 3. Fonctionnalités Principales

### Cycle de vie et terminaison propre
- **Démarrage contrôlé** : Vérification préalable des permissions d'exécution (`os.X_OK`) et interdiction formelle de l'option `shell=True` pour éviter les injections de commandes.
- **Arrêt à double palier** : Envoi initial du signal gracieux `SIGTERM`, attente active d'un délai de grâce configurable (`stop_grace_period`), puis escalade forcée vers `SIGKILL` si le processus ne répond pas. L'arborescence des processus enfants est systématiquement parcourue pour éviter la création de processus zombies ou orphelins.

### Politique de redémarrage (RestartPolicy)
- Prise en charge du format déclaratif :
  ```json
  {
    "restart_policy": {
      "enabled": true,
      "max_restarts": 3,
      "restart_delay": 2
    }
  }
  ```
- **Anti-flapping** : Limitation du nombre de relances dans une fenêtre temporelle glissante pour empêcher les boucles infinies de redémarrage lors de crashs récurrents.

### Sécurité et intégrité
- **Contrôle par liste blanche (Whitelist)** : Blocage systématique de tout binaire non référencé.
- **Détection de chemins suspects** : Alerte immédiate si un processus tente de s'exécuter depuis des répertoires sensibles (`/tmp`, `/dev/shm`).

### Journalisation d'audit normalisée
Chaque événement produit une trace au format :
`Date Heure | Niveau | ID Thread | Tâche | PID | Message / Code retour`

Exemple de traces générées :
```text
2026-11-25 20:10:05 | INFO     | Thread-2 | ResourceMonitor | PID=2458 | Monitoring started
2026-11-25 20:10:08 | WARNING  | Thread-2 | BehaviorRules   | PID=2458 | HIGH_CPU
2026-11-25 20:10:09 | ERROR    | Thread-3 | IncidentManager | PID=2458 | Timeout detected
2026-11-25 20:10:10 | INFO     | Thread-3 | IncidentManager | PID=2458 | Process terminated | returncode=-15
2026-11-25 20:10:12 | INFO     | Thread-4 | RestartPolicy   | PID=2458 | Restart scheduled | attempt=1/3
2026-11-25 20:10:15 | CRITICAL | Thread-4 | RestartPolicy   | PID=2458 | Max restarts reached | attempts=3/3
```

---

## 4. Organisation des Fichiers

```text
ProcessGuard/
├── backend/
│   ├── api/                 # Endpoints REST (processes, monitoring, security, config, logs)
│   ├── config/              # Validation stricte du JSON de configuration
│   ├── core/                # Moteur central (ProcessManager, RestartPolicy, ShutdownManager)
│   ├── monitoring/          # Sondes d'analyse des métriques (CPU, RAM, arbre, réseau)
│   ├── security/            # Whitelist et détection d'anomalies
│   ├── services/            # Service singleton d'orchestration
│   ├── tests/               # 85 tests unitaires automatisés
│   └── utils/               # EventQueue, logger, constantes d'événements
├── config/                  # Fichiers de configuration (processes.json, processes.example.json)
├── experiments/             # Applications de démonstration et protocole expérimental
│   ├── demo_apps/           # Programmes de test (consommation CPU/RAM, sockets, etc.)
│   ├── results/             # Résultats d'expérimentation bruts et récapitulatif JSON
│   ├── demo_crash.py        # Processus de test simulant une panne et déclenchant la RestartPolicy
│   ├── demo_ignore_sigterm.py # Processus ignorant SIGTERM pour tester l'escalade vers SIGKILL
│   └── run_experiments.py   # Script d'exécution des benchmarks expérimentaux
├── frontend/                # Application graphique Desktop
│   ├── electron/            # Configuration et point d'entrée Electron
│   └── src/                 # Interface Web (HTML, CSS, JavaScript)
├── reports/                 # Rapports d'incidents générés automatiquement
├── README.md                # Documentation du projet
├── requirements.txt         # Dépendances Python
└── run_desktop.bat          # Script de lancement rapide sous Windows
```

---

## 5. Installation

### Dépendances requises
- Python 3.10 ou supérieur
- Node.js et npm (pour l'interface Electron)
- Linux (Debian, Ubuntu, Kali) ou Windows

### Installation sous Linux
```bash
sudo apt update
sudo apt install -y python3-flask python3-psutil python3-pytest python3-pytest-cov nodejs npm

cd frontend/electron
npm install
cd ../..
```

### Installation sous Windows
```bash
pip install -r requirements.txt

cd frontend\electron
npm install
cd ..\..
```

---

## 6. Lancement de l'Application

### Lancement complet (Windows)
Double-cliquer sur le fichier `run_desktop.bat` ou exécuter dans le terminal :
```bat
run_desktop.bat
```
Ce script démarre l'API Flask en arrière-plan puis lance l'application Electron.

### Lancement manuel par composant
1. Démarrer le serveur backend :
   ```bash
   python -m backend.app
   ```
2. Dans un second terminal, lancer l'interface graphique :
   ```bash
   cd frontend/electron
   npm start
   ```

L'API est interrogeable directement sur `http://127.0.0.1:5000`.

---

## 7. Tests et Validation

### Tests unitaires automatisés
Le projet intègre une suite de 85 tests unitaires :
```bash
python -m pytest backend/tests/ -v
```

Les tests valident notamment :
- Le chargement et la détection d'erreurs dans les fichiers de configuration.
- L'isolation des processus et l'absence d'utilisation du shell.
- Le comportement de la `RestartPolicy` (délai, calcul du backoff, plafond maximal, anti-flapping).
- La terminaison des arborescences de processus et le respect du délai de grâce.
- La détection des violations de sécurité (binaire hors whitelist, fichier manquant).

### Protocole expérimental
Pour exécuter les scénarios de test et collecter les données d'expérimentation :
```bash
python experiments/run_experiments.py
```
Les fichiers de sortie sont enregistrés dans le répertoire `experiments/results/`.

---

## 8. Déclarations et Remarques

- **Gestion des exceptions** : Aucune exception n'est masquée silencieusement par un bloc `except: pass`. Toutes les erreurs d'exécution, de syntaxe ou de signaux font l'objet d'un traitement explicite et d'un enregistrement dans les journaux d'audit.
- **Rapports et soutenance** : Les données d'expérimentation, les fichiers de configuration et les traces d'exécution servent de base à la rédaction du rapport LaTeX et à la présentation Beamer.
