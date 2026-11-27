"""
Politique de redémarrage automatique des processus pour ProcessGuard (Section 6.2, F10, F11).
Gère la décision de redémarrage en cas d'échec, le respect du plafond maximal de tentatives,
le calcul des délais d'attente et la limitation des redémarrages en rafale (anti-flapping).
"""

from pathlib import Path
import sys
import time
from typing import List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.utils.constants import DEFAULT_MAX_RESTARTS, DEFAULT_RESTART_DELAY_S
from backend.utils.logger import get_logger

logger = get_logger("RestartPolicy")


class RestartPolicy:
    """
    Définit les règles de redémarrage automatique d'un processus supervisé.
    """

    def __init__(
        self,
        max_restarts: int = DEFAULT_MAX_RESTARTS,
        delay: float = DEFAULT_RESTART_DELAY_S,
        enabled: bool = True,
        backoff: float = 1.0,
        max_delay: Optional[float] = None,
        window_seconds: Optional[float] = None,
        max_in_window: Optional[int] = None,
        restart_delay: Optional[float] = None,
        max_attempts: Optional[int] = None,
    ):
        """
        Initialise la politique de redémarrage.

        :param max_restarts: Nombre maximal de tentatives de redémarrage autorisées.
        :param delay: Délai de base en secondes avant de redémarrer.
        :param enabled: Active ou désactive la politique de redémarrage.
        :param backoff: Multiplicateur exponentiel du délai à chaque échec (1.0 = délai fixe).
        :param max_delay: Plafond maximal du délai de redémarrage en secondes.
        :param window_seconds: Fenêtre glissante en secondes pour la détection de flapping.
        :param max_in_window: Nombre max de redémarrages autorisés dans la fenêtre glissante.
        :param restart_delay: Alias pour delay.
        :param max_attempts: Alias pour max_restarts.
        """
        if restart_delay is not None:
            delay = restart_delay
        if max_attempts is not None:
            max_restarts = max_attempts

        self.max_restarts = max(0, int(max_restarts))
        self.delay = max(0.0, float(delay))
        self.restart_delay = self.delay
        self.enabled = bool(enabled)
        self.backoff = max(1.0, float(backoff))
        self.max_delay = float(max_delay) if max_delay is not None else None
        self.window_seconds = float(window_seconds) if window_seconds is not None else None
        self.max_in_window = int(max_in_window) if max_in_window is not None else None

        # Historique horodaté des redémarrages effectués (timestamps epoch)
        self._history: List[float] = []

    @classmethod
    def from_dict(cls, data: dict) -> "RestartPolicy":
        """Instancie RestartPolicy directement depuis un dictionnaire de configuration."""
        if not isinstance(data, dict):
            return cls()
        cfg = data.get("restart_policy", data)
        return cls(
            max_restarts=cfg.get("max_restarts", cfg.get("max_attempts", DEFAULT_MAX_RESTARTS)),
            delay=cfg.get("restart_delay", cfg.get("delay", DEFAULT_RESTART_DELAY_S)),
            enabled=cfg.get("enabled", True),
            backoff=cfg.get("backoff", 1.0),
            max_delay=cfg.get("max_delay"),
            window_seconds=cfg.get("window_seconds"),
            max_in_window=cfg.get("max_in_window"),
        )

    def suspend(self) -> None:
        """Suspend temporairement les redémarrages automatiques (ex: suite à incident de sécurité)."""
        self.enabled = False
        logger.warning("Politique de redémarrage suspendue.")

    def resume(self) -> None:
        """Réactive la politique de redémarrage automatique."""
        self.enabled = True
        logger.info("Politique de redémarrage réactivée.")

    @property
    def restart_count(self) -> int:
        """Nombre total de redémarrages enregistrés."""
        return len(self._history)

    def record_restart(self, timestamp: Optional[float] = None) -> float:
        """
        Enregistre une nouvelle tentative de redémarrage avec son horodatage.

        :param timestamp: Horodatage optionnel (défaut : time.time()).
        :return: L'horodatage enregistré.
        """
        t = timestamp if timestamp is not None else time.time()
        self._history.append(t)
        return t

    def count_in_window(self, seconds: float, now: Optional[float] = None) -> int:
        """
        Compte le nombre de redémarrages effectués pendant une période donnée (fenêtre glissante).

        :param seconds: Durée de la fenêtre temporelle en secondes.
        :param now: Horodatage de fin de fenêtre (défaut : time.time()).
        :return: Nombre de redémarrages survenus dans l'intervalle [now - seconds, now].
        """
        if seconds <= 0:
            return 0
        current_time = now if now is not None else time.time()
        cutoff = current_time - seconds
        return sum(1 for t in self._history if t >= cutoff)

    def should_restart(self, return_code: Optional[int], count: Optional[int] = None) -> bool:
        """
        Détermine si le processus doit être redémarré.

        Règles d'évaluation :
        1. La politique de redémarrage doit être activée (`enabled`).
        2. Le code de retour doit indiquer un échec (`return_code != 0`). Un arrêt normal (code 0) n'est pas redémarré.
        3. Le nombre maximal de redémarrages (`max_restarts`) ne doit pas être atteint.
        4. Le taux de redémarrage ne doit pas dépasser le quota anti-flapping (`max_in_window` sur `window_seconds`).

        :param return_code: Code de sortie du processus (None, 0 = succès, != 0 = échec).
        :param count: Nombre de tentatives déjà effectuées (défaut : taille de l'historique).
        :return: True si le processus doit être relancé, False sinon.
        """
        # 1. Vérification si activé
        if not self.enabled:
            return False

        # 2. Vérification si le code retour indique un échec
        # (None ou 0 = fin normale sans échec, pas de redémarrage)
        if return_code is None or return_code == 0:
            return False

        # 3. Vérification du plafond maximal de redémarrages
        current_count = count if count is not None else len(self._history)
        if current_count >= self.max_restarts:
            logger.info(
                f"Limite de redémarrages atteinte ({current_count}/{self.max_restarts}). Redémarrage refusé."
            )
            return False

        # 4. Protection anti-flapping (redémarrages trop fréquents)
        if self.window_seconds and self.max_in_window:
            recent_count = self.count_in_window(self.window_seconds)
            if recent_count >= self.max_in_window:
                logger.warning(
                    f"Trop de redémarrages récents ({recent_count} en {self.window_seconds}s >= {self.max_in_window}). Redémarrage bloqué."
                )
                return False

        return True

    def next_delay(self, count: Optional[int] = None) -> float:
        """
        Calcule le délai avant le prochain redémarrage.

        Applique un facteur d'atténuation (backoff) si configuré :
        délai = base_delay * (backoff ^ count)

        :param count: Nombre de tentatives précédentes (défaut : taille de l'historique).
        :return: Durée d'attente calculée en secondes.
        """
        current_count = count if count is not None else len(self._history)
        calculated_delay = self.delay * (self.backoff ** current_count)

        if self.max_delay is not None:
            return min(calculated_delay, self.max_delay)

        return calculated_delay

    def reset(self) -> None:
        """Réinitialise l'historique des redémarrages (ex: après une longue période de stabilité)."""
        self._history.clear()

