"""
Application de test : Surveillance Réseau & Sockets (app_network_socket.py).
Ouvre un socket serveur TCP en écoute (LISTEN) sur un port dédié (par défaut 9999),
et accepte les connexions locales entrantes.

Permet de tester :
- NetworkMonitor : listening_ports(), connections_of()
- Détection d'ouverture de nouveau port (événement NEW_PORT_OPENED)
- Échantillonnage réseau (événement NETWORK_SAMPLE)
- Affichage dans le Security & Audit Center de ProcessGuard
"""

import os
import signal
import socket
import sys
import threading
import time

running = True
server_socket = None


def handle_signal(sig, frame):
    global running, server_socket
    print(f"\n[app_network_socket] Signal ({sig}) reçu. Fermeture des sockets...", flush=True)
    running = False
    if server_socket:
        try:
            server_socket.close()
        except Exception:
            pass
    sys.exit(0)


def client_pinger(port: int):
    """Client local qui se connecte périodiquement pour créer une connexion ESTABLISHED."""
    time.sleep(1.0)
    while running:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect(("127.0.0.1", port))
            s.sendall(b"PING ProcessGuard")
            time.sleep(2.0)
            s.close()
        except Exception:
            pass
        time.sleep(4.0)


def main():
    global running, server_socket
    try:
        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)
    except Exception:
        pass

    pid = os.getpid()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9999
    duration = float(sys.argv[2]) if len(sys.argv) > 2 else 300.0

    print(f"==================================================", flush=True)
    print(f"🌐 [app_network_socket] Démarrage du serveur réseau TCP", flush=True)
    print(f"   PID : {pid} | PPID : {os.getppid()}", flush=True)
    print(f"   Port en écoute (LISTEN) : 127.0.0.1:{port}", flush=True)
    print(f"==================================================", flush=True)

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_socket.bind(("127.0.0.1", port))
        server_socket.listen(5)
        server_socket.settimeout(1.0)
        print(f"[app_network_socket] Socket lié et en écoute sur le port {port} (TCP LISTEN).", flush=True)
    except Exception as e:
        print(f"[app_network_socket] Erreur d'ouverture du socket : {e}", flush=True)
        return

    # Thread client pour générer des connexions réelles
    pinger_th = threading.Thread(target=client_pinger, args=(port,), daemon=True)
    pinger_th.start()

    start_time = time.time()
    try:
        while running and (time.time() - start_time) < duration:
            try:
                conn, addr = server_socket.accept()
                data = conn.recv(1024)
                print(f"[app_network_socket] Connexion entrante acceptée depuis {addr} - Données: {data.decode(errors='ignore')}", flush=True)
                conn.close()
            except socket.timeout:
                pass
            except Exception:
                break
    except KeyboardInterrupt:
        pass

    if server_socket:
        server_socket.close()
    print(f"[app_network_socket] Fin normale du serveur réseau (PID={pid}).", flush=True)


if __name__ == "__main__":
    main()
