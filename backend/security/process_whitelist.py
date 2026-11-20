"""
Module de filtrage par liste blanche des processus pour ProcessGuard (Section 6.2, SEC01).
Vérifie qu'aucun exécutable non autorisé ou inconnu n'est lancé sur le système.
Résout les chemins réels (os.path.realpath) pour neutraliser les contournements par liens symboliques.
"""

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

# Accès aux modules du projet
ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import EventSeverity, NOT_WHITELISTED
from backend.utils.event_queue import EventQueue
from backend.utils.logger import get_logger

logger = get_logger("ProcessWhitelist")


def _canonical_path(path: Union[str, Path]) -> str:
    """
    Résout un chemin de façon canonique :
    - Résolution des exécutables dans le PATH via shutil.which si chemin simple.
    - Résolution absolue et déréférencement de tous les liens symboliques (os.path.realpath).
    - Normalisation de la casse sous Windows (os.path.normcase).

    :param path: Chemin source vers l'exécutable.
    :return: Chemin canonique absolu normalisé.
    """
    path_str = str(path).strip()
    if not path_str:
        return ""

    # Si c'est un nom d'exécutable sans séparateur (ex: 'python3' ou 'sleep'), chercher dans le PATH
    if not os.path.isabs(path_str) and not any(sep in path_str for sep in (os.sep, os.altsep or os.sep)):
        resolved_which = shutil.which(path_str)
        if resolved_which:
            path_str = resolved_which

    # Résolution absolue et déréférencement de liens symboliques
    real_path = os.path.realpath(os.path.abspath(path_str))

    # Normalisation de casse pour Windows (insensible à la casse) tout en restant robuste sous Linux
    return os.path.normcase(real_path)


def load_whitelist(cfg: Any) -> Set[str]:
    """
    Charge la liste des exécutables autorisés depuis une configuration.

    Prend en charge plusieurs sources :
    - Fichier JSON de configuration (chemin str ou Path).
    - Section globale 'security': {'allowed_executables': [...]} ou {'whitelist': [...]}.
    - Liste des processus configurés 'processes' / 'applications': extrait les champs 'executable'.
    - Liste brute de chaînes d'exécutables: ['/usr/bin/python3', '/bin/sleep', ...].

    Tous les chemins sont résolus via os.path.realpath() dès le chargement.

    :param cfg: Objet de configuration ou chemin vers le fichier de config.
    :return: Ensemble (set) des chemins canoniques autorisés.
    """
    allowed_raw: List[str] = []

    # 1. Si cfg est un chemin de fichier (ex: config/processes.json)
    if isinstance(cfg, (str, Path)) and os.path.exists(str(cfg)):
        try:
            with open(str(cfg), "r", encoding="utf-8") as f:
                data = json.load(f)
                return load_whitelist(data)
        except Exception as err:
            logger.error(f"Erreur lors du chargement du fichier de configuration whitelist {cfg} : {err}")
            return set()

    # 2. Si cfg est une liste directe de chemins
    if isinstance(cfg, (list, set, tuple)):
        allowed_raw.extend([str(item) for item in cfg if item])

    # 3. Si cfg est un dictionnaire de configuration
    elif isinstance(cfg, dict):
        # A. Section security
        sec = cfg.get("security", {})
        if isinstance(sec, dict):
            sec_allowed = sec.get("allowed_executables") or sec.get("whitelist") or sec.get("allowed")
            if isinstance(sec_allowed, (list, tuple, set)):
                allowed_raw.extend([str(x) for x in sec_allowed if x])

        # B. Clé whitelist directe au premier niveau
        direct_allowed = cfg.get("allowed_executables") or cfg.get("whitelist")
        if isinstance(direct_allowed, (list, tuple, set)):
            allowed_raw.extend([str(x) for x in direct_allowed if x])

        # C. Extraction automatique depuis la section 'processes' ou 'applications'
        procs = cfg.get("processes") or cfg.get("applications") or []
        if isinstance(procs, list):
            for proc in procs:
                if isinstance(proc, dict):
                    exe = proc.get("executable") or proc.get("command")
                    if exe:
                        allowed_raw.append(str(exe))

    # 4. Résolution canonique avec os.path.realpath() pour chaque chemin
    canonical_set: Set[str] = set()
    for raw in allowed_raw:
        canon = _canonical_path(raw)
        if canon:
            canonical_set.add(canon)

    logger.info(f"Liste blanche chargée : {len(canonical_set)} exécutable(s) autorisé(s).")
    return canonical_set


def is_allowed(exe_path: Union[str, Path], allowed: Iterable[str]) -> bool:
    """
    Vérifie si un chemin d'exécutable est autorisé par la liste blanche.
    Résout les chemins avec os.path.realpath() avant la comparaison pour bloquer
    les tentatives d'évasion par liens symboliques (symlinks).

    :param exe_path: Chemin du fichier exécutable candidat.
    :param allowed: Itérable contenant les chemins autorisés.
    :return: True si le processus est autorisé, False sinon.
    """
    if not exe_path or not allowed:
        return False

    candidate_canonical = _canonical_path(exe_path)
    if not candidate_canonical:
        return False

    # Normalisation canonique des éléments de la whitelist
    allowed_canonical = {_canonical_path(a) for a in allowed if a}

    return candidate_canonical in allowed_canonical


def identify_unknown(
    executables: Iterable[Union[str, Path]],
    allowed: Iterable[str],
) -> List[str]:
    """
    Identifie et retourne la liste des exécutables inconnus ou non autorisés
    parmi un ensemble de candidats.

    :param executables: Liste des chemins d'exécutables à tester.
    :param allowed: Liste blanche de référence.
    :return: Liste des exécutables non autorisés.
    """
    unknown: List[str] = []
    allowed_canonical = {_canonical_path(a) for a in allowed if a}

    for exe in executables:
        canon = _canonical_path(exe)
        if not canon or canon not in allowed_canonical:
            unknown.append(str(exe))

    return unknown


def is_unknown(exe_path: Union[str, Path], allowed: Iterable[str]) -> bool:
    """
    Indique si un processus est inconnu (non présent dans la liste blanche).
    """
    return not is_allowed(exe_path, allowed)


class ProcessWhitelist:
    """
    Gestionnaire orienté objet de liste blanche des processus (SEC01).
    Intègre le contrôle d'accès, la résolution de liens symboliques et
    le signalement automatique à AnomalyDetector et EventQueue.
    """

    def __init__(
        self,
        allowed: Optional[Iterable[str]] = None,
        enabled: bool = True,
        event_queue: Optional[EventQueue] = None,
        anomaly_detector: Optional[Any] = None,
    ):
        """
        Initialise la whitelist de processus.

        :param allowed: Liste initiale d'exécutables autorisés.
        :param enabled: Active ou désactive le filtrage strict (défaut : True).
        :param event_queue: File d'événements pour publier les alertes de sécurité.
        :param anomaly_detector: Instance d'AnomalyDetector à alerter si processus inconnu.
        """
        self.enabled = bool(enabled)
        self.events = event_queue
        self.anomaly_detector = anomaly_detector
        self._allowed_canonical: Set[str] = set()

        if allowed is not None:
            self.load(allowed)

    def load(self, cfg: Any) -> None:
        """
        Charge et actualise les exécutables autorisés depuis une configuration.
        """
        loaded = load_whitelist(cfg)
        self._allowed_canonical.update(loaded)

    def add(self, exe_path: Union[str, Path]) -> None:
        """
        Ajoute un exécutable à la liste blanche en résolvant son chemin réel.
        """
        canon = _canonical_path(exe_path)
        if canon:
            self._allowed_canonical.add(canon)

    def remove(self, exe_path: Union[str, Path]) -> None:
        """
        Retire un exécutable de la liste blanche.
        """
        canon = _canonical_path(exe_path)
        self._allowed_canonical.discard(canon)

    def get_allowed(self) -> Set[str]:
        """
        Retourne l'ensemble des chemins d'exécutables autorisés résolus.
        """
        return set(self._allowed_canonical)

    def is_allowed(self, exe_path: Union[str, Path]) -> bool:
        """
        Vérifie si l'exécutable est autorisé.
        Si la whitelist est désactivée (enabled=False), autorise tout.
        """
        if not self.enabled:
            return True
        return is_allowed(exe_path, self._allowed_canonical)

    def check_and_alert(
        self,
        app_id: str,
        executable: Union[str, Path],
    ) -> Tuple[bool, Optional[str]]:
        """
        Vérifie l'exécutable avant lancement.
        Si non autorisé et whitelist activée, émet des alertes vers EventQueue et AnomalyDetector.

        :param app_id: Identifiant du processus.
        :param executable: Chemin de l'exécutable candidat.
        :return: (is_allowed: bool, reason: Optional[str])
        """
        if not self.enabled:
            return True, None

        allowed = self.is_allowed(executable)
        if allowed:
            return True, None

        reason = f"L'exécutable '{executable}' n'est pas autorisé par la liste blanche."
        logger.warning(f"Alerte de sécurité [NOT_WHITELISTED] pour '{app_id}' : {reason}")

        # 1. Alerte AnomalyDetector (qui publiera également dans EventQueue si configuré)
        if self.anomaly_detector is not None:
            if hasattr(self.anomaly_detector, "report_unknown_process"):
                self.anomaly_detector.report_unknown_process(
                    app_id=app_id,
                    executable=str(executable),
                    details={"reason": reason},
                )
            elif hasattr(self.anomaly_detector, "report_anomaly"):
                self.anomaly_detector.report_anomaly(
                    anomaly_type=NOT_WHITELISTED,
                    details={"id": app_id, "executable": str(executable), "reason": reason},
                    severity=EventSeverity.ELEVEE,
                )
        elif self.events:
            # 2. Alerte directe EventQueue si aucun AnomalyDetector dédié
            self.events.publish(
                NOT_WHITELISTED,
                {
                    "id": app_id,
                    "executable": str(executable),
                    "reason": reason,
                    "severity": EventSeverity.ELEVEE,
                },
            )

        return False, reason
