"""
Module de détection des chemins suspects pour ProcessGuard (Section 6.2, SEC03).
Identifie les exécutables situés dans des répertoires sensibles ou temporaires
à haut risque (ex: /tmp, /dev/shm, /var/tmp).
Résout les chemins avec Path.resolve() pour démasquer les liens symboliques et contournements.
"""

import os
from pathlib import Path
import sys
from typing import Any, Iterable, List, Optional, Set, Tuple, Union

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import (
    EventSeverity,
    SUSPICIOUS_PATH,
    SUSPICIOUS_PATHS,
)
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("SuspiciousPath")

# Répertoires suspects par défaut sous Linux (SEC03)
DEFAULT_SUSPICIOUS_PATHS: List[str] = list(SUSPICIOUS_PATHS)


def _check_relative(candidate: Path, base: Path) -> bool:
    """
    Vérifie de manière sûre si candidate est égal ou contenu dans base.
    """
    if candidate == base:
        return True
    try:
        return candidate.is_relative_to(base)
    except (ValueError, AttributeError):
        return False


def is_suspicious(
    path: Union[str, Path],
    suspicious_dirs: Optional[Iterable[Union[str, Path]]] = None,
) -> bool:
    """
    Détermine si un chemin d'exécutable est suspect en vérifiant s'il réside
    ou pointe vers un répertoire sensible (par défaut : /tmp, /dev/shm, /var/tmp).

    Résout systématiquement les chemins avec Path.resolve() pour neutraliser
    les liens symboliques (*symlinks*) pointant vers des répertoires temporaires.

    Vérifie également l'origine de l'exécutable pour bloquer les symlinks
    situés dans un dossier suspect pointant vers un binaire système légitime.

    :param path: Chemin du fichier exécutable à analyser.
    :param suspicious_dirs: Liste optionnelle de répertoires suspects (utilise DEFAULT_SUSPICIOUS_PATHS si None).
    :return: True si le chemin est jugé suspect, False sinon.
    """
    if not path:
        return False

    raw_dirs = suspicious_dirs if suspicious_dirs is not None else DEFAULT_SUSPICIOUS_PATHS
    target_path = Path(path)

    # 1. Résolution complète des liens symboliques avec Path.resolve()
    try:
        resolved_path = target_path.resolve()
    except Exception:
        resolved_path = target_path.absolute()

    # Normalisation chaîne POSIX pour portabilité multi-plateforme (ex: tests Windows)
    path_posix = str(path).replace("\\", "/").rstrip("/")

    for s_dir in raw_dirs:
        if not s_dir:
            continue

        s_path = Path(s_dir)
        try:
            resolved_s = s_path.resolve()
        except Exception:
            resolved_s = s_path.absolute()

        # A. Contrôle du chemin résolu (détecte un symlink externe pointant vers /tmp ou /dev/shm)
        if _check_relative(resolved_path, resolved_s):
            return True

        # B. Contrôle du chemin d'origine non résolu (détecte un binaire lancé depuis /tmp)
        if _check_relative(target_path, s_path) or _check_relative(target_path.absolute(), resolved_s):
            return True

        # C. Contrôle textuel POSIX pour robustesse sous Windows
        s_posix = str(s_dir).replace("\\", "/").rstrip("/")
        if path_posix == s_posix or path_posix.startswith(s_posix + "/"):
            return True

    return False


def get_suspicious_directory(
    path: Union[str, Path],
    suspicious_dirs: Optional[Iterable[Union[str, Path]]] = None,
) -> Optional[str]:
    """
    Retourne le répertoire suspect auquel le chemin appartient, ou None.

    :param path: Chemin à tester.
    :param suspicious_dirs: Répertoires suspects de référence.
    :return: Le répertoire suspect correspondant, ou None.
    """
    if not path:
        return None

    raw_dirs = suspicious_dirs if suspicious_dirs is not None else DEFAULT_SUSPICIOUS_PATHS
    target_path = Path(path)

    try:
        resolved_path = target_path.resolve()
    except Exception:
        resolved_path = target_path.absolute()

    path_posix = str(path).replace("\\", "/").rstrip("/")

    for s_dir in raw_dirs:
        if not s_dir:
            continue

        s_path = Path(s_dir)
        try:
            resolved_s = s_path.resolve()
        except Exception:
            resolved_s = s_path.absolute()

        if _check_relative(resolved_path, resolved_s) or _check_relative(target_path, s_path):
            return str(s_dir)

        s_posix = str(s_dir).replace("\\", "/").rstrip("/")
        if path_posix == s_posix or path_posix.startswith(s_posix + "/"):
            return str(s_dir)

    return None


def check_path(
    path: Union[str, Path],
    suspicious_dirs: Optional[Iterable[Union[str, Path]]] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Vérifie un chemin et retourne un diagnostic détaillé.

    :param path: Chemin d'exécutable à tester.
    :param suspicious_dirs: Répertoires suspects.
    :return: Tuple (is_suspicious: bool, reason: Optional[str]).
    """
    matched = get_suspicious_directory(path, suspicious_dirs)
    if matched:
        reason = f"L'exécutable '{path}' réside ou pointe vers un répertoire suspect ({matched})."
        return True, reason
    return False, None


class SuspiciousPathDetector:
    """
    Gestionnaire centralisé pour la détection et l'alerte sur les chemins suspects.
    Transmet les alertes à EventQueue et AnomalyDetector.
    """

    def __init__(
        self,
        suspicious_paths: Optional[Iterable[Union[str, Path]]] = None,
        event_queue: Optional[EventQueue] = None,
        anomaly_detector: Optional[Any] = None,
    ):
        """
        Initialise le détecteur de chemins suspects.

        :param suspicious_paths: Liste des répertoires suspects personnalisés.
        :param event_queue: File d'événements pour publier les alertes SUSPICIOUS_PATH.
        :param anomaly_detector: Instance AnomalyDetector pour notifier les incidents.
        """
        self.events = event_queue
        self.anomaly_detector = anomaly_detector
        self._suspicious_dirs: List[str] = (
            [str(p) for p in suspicious_paths if p]
            if suspicious_paths is not None
            else list(DEFAULT_SUSPICIOUS_PATHS)
        )

    def is_suspicious(self, path: Union[str, Path]) -> bool:
        """
        Vérifie si le chemin est suspect.
        """
        return is_suspicious(path, self._suspicious_dirs)

    def check_and_alert(
        self,
        app_id: str,
        executable: Union[str, Path],
    ) -> Tuple[bool, Optional[str]]:
        """
        Vérifie l'exécutable. S'il est suspect, émet des alertes vers EventQueue et AnomalyDetector.

        :param app_id: Identifiant de l'application supervisée.
        :param executable: Chemin de l'exécutable candidat.
        :return: (is_suspicious: bool, reason: Optional[str])
        """
        suspicious, reason = check_path(executable, self._suspicious_dirs)
        if not suspicious:
            return False, None

        logger.warning(f"Alerte sécurité [SUSPICIOUS_PATH] pour '{app_id}' : {reason}")

        # 1. Alerte AnomalyDetector (qui publiera dans EventQueue si configuré)
        if self.anomaly_detector is not None:
            if hasattr(self.anomaly_detector, "report_suspicious_path"):
                self.anomaly_detector.report_suspicious_path(
                    app_id=app_id,
                    executable=str(executable),
                    details={"reason": reason},
                )
            elif hasattr(self.anomaly_detector, "report_anomaly"):
                self.anomaly_detector.report_anomaly(
                    anomaly_type=SUSPICIOUS_PATH,
                    details={"id": app_id, "executable": str(executable), "reason": reason},
                    severity=EventSeverity.ELEVEE,
                )
        elif self.events:
            # 2. Alerte directe EventQueue si aucun AnomalyDetector dédié
            self.events.publish(
                SUSPICIOUS_PATH,
                {
                    "id": app_id,
                    "executable": str(executable),
                    "reason": reason,
                    "severity": EventSeverity.ELEVEE,
                },
            )

        return True, reason

    def add_suspicious_path(self, path: Union[str, Path]) -> None:
        """
        Ajoute un répertoire à la liste des chemins suspects.
        """
        p_str = str(path)
        if p_str and p_str not in self._suspicious_dirs:
            self._suspicious_dirs.append(p_str)

    def get_suspicious_paths(self) -> List[str]:
        """
        Retourne la liste courante des répertoires suspects.
        """
        return list(self._suspicious_dirs)

