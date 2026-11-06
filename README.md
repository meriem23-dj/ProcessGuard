# ProcessGuard - Secure Process Supervisor

Supervision, surveillance et sécurité des processus Linux.
Architecture : Backend Python + Flask REST API + Electron Desktop.

## Prérequis
- Python 3.10+
- Node.js & npm (pour l'interface Electron)
- Linux (Debian / Kali) ou compatible

## Installation (sans .venv)
```bash
sudo apt update
sudo apt install -y python3-flask python3-psutil python3-pytest python3-pytest-cov
```

## Lancement
Depuis la racine du projet :
```bash
# Lancement de l'API Flask
python3 -m backend.app

# Exécution des tests unitaires
python3 -m pytest backend/tests -v
```

