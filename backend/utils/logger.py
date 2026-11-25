"""
Module de gestion centralisée des logs pour ProcessGuard (Section 6.2, SEC04).
Fournit la configuration du logging avec rotation de fichiers, affichage console
et sécurisation des permissions sous Linux.
"""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional, Union

# Format standard des logs ProcessGuard selon les spécifications :
# <Date et heure> | <Niveau> | <ID du thread> | <Tâche> | PID=<PID> | <Message> [ | returncode=<Code>]
DEFAULT_LOG_FORMAT = "%(asctime)s | %(levelname)s | %(threadName)s | %(name)s | %(message)s"
DEFAULT_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Valeurs par défaut pour la rotation
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 Mo
DEFAULT_BACKUP_COUNT = 5


class ProcessGuardFormatter(logging.Formatter):
    """
    Formateur de logs ProcessGuard conforme au format :
    %(asctime)s | %(levelname)s | %(threadName)s | %(name)s | PID=<PID> | <Message> [ | returncode=<Code>]
    """

    def format(self, record: logging.LogRecord) -> str:
        # 1. Thread name normalisé
        t_name = record.threadName or "Thread-1"
        if "(" in t_name:
            t_name = t_name.split("(")[0].strip()
        record.threadName = t_name

        # 2. Gestion PID et Code retour
        pid = getattr(record, "pid", None)
        returncode = getattr(record, "returncode", getattr(record, "return_code", None))
        orig_msg = record.getMessage()

        # Si le PID n'a pas été passé explicitement, tenter de le trouver dans le message existant
        if pid is None and "PID=" not in orig_msg:
            import re
            m = re.search(r"\(?PID[ =:]+([0-9]+)\)?", orig_msg, re.IGNORECASE)
            if m:
                pid = m.group(1)

        if "PID=" in orig_msg:
            msg_body = orig_msg
        elif pid is not None:
            msg_body = f"PID={pid} | {orig_msg}"
        else:
            msg_body = orig_msg

        if returncode is not None and "returncode=" not in msg_body:
            msg_body = f"{msg_body} | returncode={returncode}"

        record.msg = msg_body
        record.args = ()
        return super().format(record)


def setup_logging(
    log_dir: Optional[Union[str, Path]] = None,
    log_file: str = "processguard.log",
    level: int = logging.INFO,
    max_bytes: int = DEFAULT_MAX_BYTES,
    backup_count: int = DEFAULT_BACKUP_COUNT,
    log_format: str = DEFAULT_LOG_FORMAT,
    date_format: str = DEFAULT_DATE_FORMAT,
) -> logging.Logger:
    """
    Initialise et configure le système de journalisation de ProcessGuard.

    - Crée automatiquement le dossier `logs/` s'il n'existe pas.
    - Protège le dossier avec des permissions restreintes (chmod 0o700) sous Linux.
    - Configure un RotatingFileHandler pour la rotation des fichiers de log.
    - Ajoute un StreamHandler pour la sortie console (stdout).
    - Applique un formateur homogène avec timestamp, niveau et nom du logger.

    :param log_dir: Chemin du dossier des logs (par défaut: backend/logs).
    :param log_file: Nom du fichier de log principal.
    :param level: Niveau de log minimal (ex: logging.INFO, logging.DEBUG).
    :param max_bytes: Taille maximale d'un fichier avant rotation (maxBytes).
    :param backup_count: Nombre de fichiers d'archive conservés (backupCount).
    :param log_format: Format de chaîne des messages de log.
    :param date_format: Format de date et heure.
    :return: Logger racine configuré.
    """
    if log_dir is None:
        # Dossier des logs dans backend/logs
        backend_dir = Path(__file__).resolve().parent.parent
        target_dir = backend_dir / "logs"
    else:
        target_dir = Path(log_dir)

    # 1. Créer automatiquement le dossier logs/
    target_dir.mkdir(parents=True, exist_ok=True)

    # 2. Protéger logs/ avec chmod(0o700) sous Linux
    if sys.platform.startswith("linux") or os.name == "posix":
        try:
            os.chmod(target_dir, 0o700)
        except OSError:
            pass

    # 3. Définir le formateur commun ProcessGuard
    formatter = ProcessGuardFormatter(fmt=log_format, datefmt=date_format)

    # Logger racine
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Nettoyer les handlers existants pour éviter les doublons lors de ré-exécutions
    if root_logger.hasHandlers():
        root_logger.handlers.clear()

    # 4. Handler console (StreamHandler)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    # 5. Handler fichier avec rotation (RotatingFileHandler)
    log_file_path = target_dir / log_file
    file_handler = RotatingFileHandler(
        filename=str(log_file_path),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)

    # Protéger également le fichier de log sous Linux (lecture/écriture propriétaire seul)
    if (sys.platform.startswith("linux") or os.name == "posix") and log_file_path.exists():
        try:
            os.chmod(log_file_path, 0o600)
        except OSError:
            pass

    return root_logger


def get_logger(name: Optional[str] = None) -> logging.Logger:
    """
    Récupère un logger configuré avec le nom spécifié.

    :param name: Nom du logger (ex: __name__ ou nom du module).
    :return: Instance de logging.Logger.
    """
    root = logging.getLogger()
    if not root.handlers:
        setup_logging()
    return logging.getLogger(name)


if __name__ == "__main__":
    print("--- Test de la configuration du Logger ---")
    
    # Initialisation de la configuration des logs
    setup_logging(level=logging.DEBUG)

    # Récupération d'un logger de test via get_logger
    logger = get_logger("TestLogger")

    # Tests d'écriture des logs dans la console et dans le fichier
    logger.debug("Ceci est un message de test DEBUG.")
    logger.info("Ceci est un message de test INFO : ProcessGuard logger initialisé.")
    logger.warning("Ceci est un message de test WARNING : Avertissement simulé.")
    logger.error("Ceci est un message de test ERROR : Erreur simulée.")
    logger.critical("Ceci est un message de test CRITICAL : Incident critique simulé.")

    # Vérification de l'existence et contenu du fichier de log
    default_log = Path(__file__).resolve().parent.parent / "logs" / "processguard.log"
    if default_log.exists():
        print(f"\n[SUCCÈS] Fichier de log créé : {default_log}")
        print(f"[SUCCÈS] Taille du fichier : {default_log.stat().st_size} octets")
    else:
        print(f"\n[ÉCHEC] Le fichier de log n'a pas été trouvé à {default_log}")
