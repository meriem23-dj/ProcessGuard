"""
Constantes partagées pour ProcessGuard (Section 6.2, 7.4 et Annexe A.4).
Contrat partagé entre le moteur (Meriem) et l'API/Frontend (Hicham).
"""

# Délais par défaut
DEFAULT_POLL_INTERVAL_S = 2.0
DEFAULT_STOP_GRACE_S = 5.0
DEFAULT_TIMEOUT_S = 120.0
DEFAULT_RESTART_DELAY_S = 2.0
DEFAULT_MAX_RESTARTS = 3

# Chemins sensibles sous Linux (SEC03)
SUSPICIOUS_PATHS = [
    "/tmp",
    "/var/tmp",
    "/dev/shm",
]

# Types d'événements proposés (Annexe A.4)
class EventType:
    PROCESS_STARTED = "PROCESS_STARTED"
    PROCESS_EXITED = "PROCESS_EXITED"
    PROCESS_STOPPED = "PROCESS_STOPPED"
    TIMEOUT = "TIMEOUT"
    RESTART_SCHEDULED = "RESTART_SCHEDULED"
    RESTART_LIMIT_REACHED = "RESTART_LIMIT_REACHED"
    HEARTBEAT_LOST = "HEARTBEAT_LOST"
    HIGH_CPU = "HIGH_CPU"
    HIGH_MEMORY = "HIGH_MEMORY"
    EXCESSIVE_CHILDREN = "EXCESSIVE_CHILDREN"
    ZOMBIE_DETECTED = "ZOMBIE_DETECTED"
    ORPHAN_DETECTED = "ORPHAN_DETECTED"
    NOT_WHITELISTED = "NOT_WHITELISTED"
    HASH_MISMATCH = "HASH_MISMATCH"
    SUSPICIOUS_PATH = "SUSPICIOUS_PATH"
    ROOT_PROCESS = "ROOT_PROCESS"
    LOG_TAMPERED = "LOG_TAMPERED"
    INCIDENT_REPORT_CREATED = "INCIDENT_REPORT_CREATED"

# Niveaux de gravité des événements
class EventSeverity:
    INFO = "info"
    MOYENNE = "moyenne"
    ELEVEE = "élevée"

