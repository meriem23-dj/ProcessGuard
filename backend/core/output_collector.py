"""
Module de collecte asynchrone des flux de sortie standards (Section 6.2, F06).
Capture et conserve les sorties stdout et stderr des processus supervisés
de façon non-bloquante et thread-safe au moyen de tampons circulaires (deque).
"""

from collections import deque
import threading
from typing import Any, IO, List, Optional


class OutputCollector:
    """
    Collecteur asynchrone de sorties de processus (stdout et stderr).
    Utilise des threads démons pour lire les flux ligne par ligne sans bloquer
    l'ordonnanceur ou le superviseur.
    """

    def __init__(self, max_lines: int = 1000):
        """
        Initialise le collecteur de flux avec des tampons circulaires.

        :param max_lines: Nombre maximum de lignes conservées par flux (1000 par défaut).
        """
        self.max_lines: int = max_lines
        self.stdout: deque = deque(maxlen=max_lines)
        self.stderr: deque = deque(maxlen=max_lines)
        self._lock: threading.Lock = threading.Lock()
        self._threads: List[threading.Thread] = []

    def _reader(self, stream: Optional[IO[Any]], buffer: deque) -> None:
        """
        Lit un flux (stdout ou stderr) ligne par ligne jusqu'à sa fermeture.
        Chaque ligne est décodée et stockée de manière thread-safe dans le buffer circulaire.

        :param stream: Flux d'entrée/sortie (tube subprocess.PIPE).
        :param buffer: Tampon deque cible où insérer les lignes lues.
        """
        if stream is None:
            return

        try:
            for raw_line in stream:
                # Gestion du décodage selon que le flux retourne des bytes ou du texte
                if isinstance(raw_line, bytes):
                    line_str = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                else:
                    line_str = str(raw_line).rstrip("\r\n")

                with self._lock:
                    buffer.append(line_str)
        except (ValueError, OSError):
            # Interruption normale lors de la fermeture du tube ou du processus
            pass
        except Exception:
            # Sécurité pour ne jamais faire crasher le thread de lecture
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def start(self, proc: Any) -> None:
        """
        Démarre deux threads démons asynchrones pour collecter stdout et stderr du processus.
        Cette opération est strictement non-bloquante pour le superviseur.

        :param proc: Instance de processus (typiquement subprocess.Popen).
        """
        # Thread de collecte pour stdout
        if hasattr(proc, "stdout") and proc.stdout is not None:
            t_out = threading.Thread(
                target=self._reader,
                args=(proc.stdout, self.stdout),
                daemon=True,
                name=f"Collector-stdout-{getattr(proc, 'pid', 'unknown')}",
            )
            self._threads.append(t_out)
            t_out.start()

        # Thread de collecte pour stderr
        if hasattr(proc, "stderr") and proc.stderr is not None:
            t_err = threading.Thread(
                target=self._reader,
                args=(proc.stderr, self.stderr),
                daemon=True,
                name=f"Collector-stderr-{getattr(proc, 'pid', 'unknown')}",
            )
            self._threads.append(t_err)
            t_err.start()

    def get_output(self, name: str = "stdout") -> List[str]:
        """
        Retourne la liste des dernières lignes collectées pour un flux donné.

        :param name: 'stdout' ou 'stderr' (insensible à la casse).
        :return: Copie sous forme de liste des lignes contenues dans le tampon.
        :raises ValueError: Si le nom de flux n'est ni 'stdout' ni 'stderr'.
        """
        stream_name = str(name).strip().lower()

        with self._lock:
            if stream_name == "stdout":
                return list(self.stdout)
            elif stream_name == "stderr":
                return list(self.stderr)
            else:
                raise ValueError(
                    f"Nom de flux invalide : '{name}'. Valeurs attendues : 'stdout' ou 'stderr'."
                )

    def clear(self) -> None:
        """Vide l'intégralité des tampons de sortie."""
        with self._lock:
            self.stdout.clear()
            self.stderr.clear()

