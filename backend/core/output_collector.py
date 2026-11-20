"""
Module de collecte asynchrone des flux de sortie standards (Section 6.2, F06).
Capture et conserve les sorties stdout et stderr des processus supervisés
de façon non-bloquante et thread-safe au moyen de tampons circulaires (deque).
"""

from collections import deque
import io
import subprocess
import sys
import threading
import time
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


if __name__ == "__main__":
    print("=== Test du module OutputCollector ===")

    # 1. Test avec un sous-processus écrivant sur stdout et stderr
    script = (
        "import sys\n"
        "print('Ligne 1 stdout', flush=True)\n"
        "sys.stderr.write('Erreur 1 stderr\\n')\n"
        "sys.stderr.flush()\n"
        "print('Ligne 2 stdout', flush=True)\n"
        "sys.stderr.write('Erreur 2 stderr\\n')\n"
        "sys.stderr.flush()\n"
    )

    t0 = time.time()
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    collector = OutputCollector(max_lines=1000)
    collector.start(proc)

    # 2. Vérification que start() est non-bloquant (< 100ms)
    elapsed = time.time() - t0
    print(f"[OK] start() est non-bloquant (durée : {elapsed * 1000:.2f} ms)")
    assert elapsed < 0.5, "start() ne doit pas bloquer le thread principal !"

    # Attente de la fin du processus
    proc.wait(timeout=3.0)
    time.sleep(0.1)  # Laisser le temps aux threads de vider le buffer

    # 3. Récupération des flux
    stdout_lines = collector.get_output("stdout")
    stderr_lines = collector.get_output("stderr")

    print(f"[OK] Lignes stdout capturées ({len(stdout_lines)}) : {stdout_lines}")
    print(f"[OK] Lignes stderr capturées ({len(stderr_lines)}) : {stderr_lines}")

    assert "Ligne 1 stdout" in stdout_lines
    assert "Ligne 2 stdout" in stdout_lines
    assert "Erreur 1 stderr" in stderr_lines
    assert "Erreur 2 stderr" in stderr_lines

    # 4. Vérification de la gestion d'un nom de flux invalide
    try:
        collector.get_output("invalid_stream")
        assert False, "Devrait lever ValueError pour un nom de flux invalide"
    except ValueError as e:
        print(f"[OK] Nom de flux invalide correctement rejeté : {e}")

    # 5. Vérification de la conservation stricte des 1000 derniers messages (limite deque maxlen)
    print("\n--- Test du buffer circulaire (génération de 1200 lignes) ---")
    for i in range(1200):
        with collector._lock:
            collector.stdout.append(f"message_{i}")

    retained = collector.get_output("stdout")
    print(f"[OK] Nombre de messages conservés : {len(retained)} (max_lines={collector.max_lines})")
    assert len(retained) == 1000, "Le buffer doit contenir exactement 1000 lignes"
    assert retained[0] == "message_200", "Les 200 premiers messages doivent avoir été purgés"
    assert retained[-1] == "message_1199", "Le dernier message doit être le plus récent"

    print("\n[SUCCÈS] Tous les tests de OutputCollector sont validés avec succès !")
