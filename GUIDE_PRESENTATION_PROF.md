# 🛡️ Guide de Présentation & Soutenance - ProcessGuard

Ce guide contient **tout ce qu'il vous faut pour présenter ProcessGuard à votre professeur**, étape par étape, avec de **vrais processus réels**, des **consommations réelles mesurées**, et la manipulation en direct des signaux système.

---

## 📋 Sommaire des Démonstrations (Conforme au Cahier des Charges)

| N° | Module / Sujet | Ce qui est démontré | Outils & Signaux |
|:--:|:---|:---|:---|
| **1** | **ProcessTree** *(Image 1)* | Arborescence parent-enfant sur 3 niveaux, affichage type `pstree` | `build_tree`, `format_tree`, PIDs réels |
| **2** | **Zombies & Orphelins** *(Image 1)* | Création d'un vrai zombie `<defunct>` et d'un orphelin adopté par PID 1 | `find_zombies`, `find_orphans`, `waitpid` |
| **3** | **CPU Réel & HIGH_CPU** *(Image 6)* | Calcul intensif réel (>90% CPU) et réaction de sécurité | `ResourceMonitor`, `BehaviorRules`, `SIGSTOP` / `SIGCONT` |
| **4** | **RAM Réelle & HIGH_MEMORY** *(Image 6)* | Allocation réelle de 550 Mo de RAM physique résidente (RSS) | `ResourceMonitor`, `BehaviorRules`, Rapport JSON |
| **5** | **Surveillance Réseau** *(Image 2)* | Sockets TCP en écoute (LISTEN sur port 9999) et connexions | `NetworkMonitor`, `listening_ports`, `ss` |
| **6** | **Heartbeat & Gel Applicatif** *(Image 5)* | Battements réguliers puis freeze (simulation crash/blocage) | `HeartbeatMonitor`, `HEARTBEAT_LOST`, `UNRESPONSIVE` |
| **7** | **Whitelist & Chemins Suspects** *(Images 3 & 4)* | Rejet d'exécutables inconnus et détection d'exécution dans `/tmp` | `ProcessWhitelist`, `SuspiciousPathDetector`, `BLOCKED` |
| **8** | **IncidentManager & Audit** *(Images 7 & 8)* | Cascade complète : alerte → SIGSTOP → SIGTERM/SIGKILL → Rapport JSON | `IncidentManager`, `reports/incident_*.json` |
| **9** | **Dashboard Graphique Temps Réel** | Visualisation de toute la flotte dans le tableau de bord avec manipulation en direct | Frontend Electron / Web, boutons Arrêter/Suspendre/Tuer |

---

## 🚀 Comment Lancer les Démonstrations

### Option A : Le Menu Interactif Console (Recommandé pour la démonstration technique)

Ouvrez un terminal dans le dossier du projet et lancez :

```bash
# Sous Linux :
python3 experiments/run_presentation.py

# Sous Windows :
python experiments\run_presentation.py
```

Vous obtenez le menu suivant :
```text
=================================================================
     🛡️  PROCESSGUARD - SUITE DE DÉMONSTRATION SOUTENANCE  🛡️
=================================================================
  [1] Arborescence parent-enfants & cartographie (ProcessTree)
  [2] Détection zombies & orphelins (find_zombies, find_orphans)
  [3] Consommation CPU réelle (>90%) & Détection HIGH_CPU
  [4] Consommation RAM réelle (>500 Mo) & Détection HIGH_MEMORY
  [5] Surveillance Réseau & Ports en écoute (NetworkMonitor)
  [6] Heartbeat & Détection de gel applicatif (HeartbeatMonitor)
  [7] Sécurité : Liste Blanche & Chemins suspects (/tmp)
  [8] Réaction aux incidents & Rapports JSON (IncidentManager)
  [9] 🚀 LANCER LA FLOTTE COMPLÈTE DANS LE DASHBOARD (Temps Réel)
  [A] Exécuter TOUS les tests de 1 à 8 automatiquement
  [Q] Quitter
=================================================================
```

Tapez le numéro souhaité (`1`, `2`, `3`...) ou `A` pour tout exécuter à la suite.

---

### Option B : Démonstration Visuelle dans le Dashboard (Pour en mettre plein la vue)

1. Lancez ProcessGuard (API Flask + Electron Desktop) :
   ```bash
   run_desktop.bat
   # ou sous Linux : python3 -m backend.app
   ```
2. Dans un second terminal, lancez le script de présentation et choisissez l'option **`[9]`** :
   ```bash
   python experiments/run_presentation.py
   # Choisissez : 9
   ```
3. Regardez votre écran :
   - **Tableau des Processus** : vous voyez apparaître les processus avec leur consommation réelle en direct (`Processus CPU Intensif` à ~95% CPU, `Processus Forte Mémoire` à ~550 MB, etc.).
   - **Arbre des Processus** : vous visualisez la hiérarchie parent-enfants avec les nœuds et connexions !
   - **Boutons d'Action** :
     - Cliquez sur **Suspendre** : le signal `SIGSTOP` est envoyé, le processus se fige et sa consommation CPU tombe instantanément à 0%.
     - Cliquez sur **Reprendre** : le signal `SIGCONT` réactive le processus.
     - Cliquez sur **Arrêter** : le signal `SIGTERM` arrête le processus gracieusement.
     - Cliquez sur **Tuer** : le signal forcé `SIGKILL` élimine immédiatement le processus.

---

## 🎤 Scénario Détaillé à Expliquer à la Professeur

### Démo 1 : L'Arbre des Processus (ProcessTree)
- **Ce qui se passe :** Le script lance `app_tree_master.py` qui crée 3 sous-processus, et le second enfant crée lui-même 2 sous-enfants.
- **Ce que vous dites à la prof :**
  > *"Notre module `ProcessTree` reconstitue récursivement l'arborescence parent-enfant complète à partir du PID racine via `psutil`. Chaque nœud capture son identité forte, son statut et ses ressources. Le module produit également un rendu textuel indenté strictement équivalent à `pstree` et `ps --forest` sous Linux."*

### Démo 2 : Détection des Zombies et Orphelins
- **Ce qui se passe :**
  - **Zombie :** Le parent fait un `fork()` d'un enfant qui se termine tout de suite, mais le parent ne fait pas `wait()` / `waitpid()`. L'enfant devient zombie (`<defunct>`). `find_zombies()` détecte à la fois le PID zombie et le PPID du parent fautif.
  - **Orphelin :** Le parent meurt immédiatement, l'enfant continue à tourner. Le noyau Linux le réadopte sous le PID 1 (`systemd` / `init`). `find_orphans()` l'identifie grâce à son PPID égal à 1.
- **Ce que vous dites à la prof :**
  > *"Sous Linux, les processus zombies consomment des entrées dans la table des processus du noyau. `ProcessGuard` les repère conjointement avec le PID de leur parent bloquant. Pour les orphelins, nous détectons ceux qui sont réadoptés par le PID 1 suite à la disparition imprévue de leur parent."*

### Démo 3 : Consommation CPU Réelle (>90%)
- **Ce qui se passe :** `app_high_cpu.py` lance un calcul mathématique intensif. `ResourceMonitor.sample()` mesure la charge en temps réel. `BehaviorRules.evaluate()` compare au seuil de 90% et déclenche l'alerte `HIGH_CPU`. Ensuite, le script applique `SIGSTOP` (gel matériel, CPU tombe à 0%), puis `SIGCONT`.
- **Ce que vous dites à la prof :**
  > *"Il ne s'agit pas de chiffres simulés : le processus effectue un calcul mathématique réel qui mobilise le processeur. Dès que la consommation dépasse notre règle comportementale de 90%, l'alerte est publiée. Nous pouvons geler immédiatement le processus avec SIGSTOP pour analyse avant de décider de son arrêt."*

### Démo 4 : Consommation RAM Réelle (>500 Mo)
- **Ce qui se passe :** `app_high_ram.py` alloue physiquement 550 Mo en mémoire vive résidente (RSS) avec `bytearray`. `ResourceMonitor` mesure 550 Mo, déclenchant l'alerte `HIGH_MEMORY`. `IncidentManager` est alors appelé et génère un rapport JSON complet dans le dossier `reports/`.
- **Ce que vous dites à la prof :**
  > *"Le processus alloue 550 Mo résidents dans la RAM de la machine. Notre règle plafonnée à 500 Mo est violée. L'IncidentManager génère automatiquement un rapport d'audit au format JSON dans le dossier reports/ contenant l'horodatage, le PID, les métriques et les actions entreprises."*

### Démo 5 : Surveillance Réseau (NetworkMonitor)
- **Ce qui se passe :** `app_network_socket.py` ouvre une socket serveur TCP en mode `LISTEN` sur le port `9999` et un thread client établit une connexion `ESTABLISHED`. `NetworkMonitor` détecte le port et les sockets ouvertes.
- **Ce que vous dites à la prof :**
  > *"Le NetworkMonitor inspecte les descripteurs de sockets réseau ouvertes par les processus supervisés (TCP/UDP, IPv4/IPv6, LISTEN, ESTABLISHED) sans interférer avec le trafic, et lève une alerte NEW_PORT_OPENED dès qu'un processus ouvre un nouveau port."*

### Démo 6 : Heartbeat & Détection de Blocage (HeartbeatMonitor)
- **Ce qui se passe :** L'application émet 3 battements de cœur réguliers (OK), puis cesse d'émettre pendant plus de 2.5 secondes. Le `HeartbeatMonitor` constate le dépassement du délai de tolérance (interval × misses) et déclare l'application `UNRESPONSIVE` avec l'alerte `HEARTBEAT_LOST`.
- **Ce que vous dites à la prof :**
  > *"Un processus peut être actif dans le système d'exploitation mais totalement gelé (comme une fenêtre Not Responding ou un deadlock). Le HeartbeatMonitor vérifie la réactivité applicative : après un nombre paramétrable de battements manqués, l'alerte HEARTBEAT_LOST est déclenchée pour permettre un redémarrage ou un arrêt ordonné."*

### Démo 7 : Sécurité (Whitelist & Chemins Suspects)
- **Ce qui se passe :**
  - La `ProcessWhitelist` vérifie les exécutables autorisés (`python3`, `nginx`...) et bloque formellement les binaires non listés (ex: `nc`, `netcat`, scripts inconnus) avec l'état `ProcessState.BLOCKED` et l'alerte `NOT_WHITELISTED`.
  - Le `SuspiciousPathDetector` détecte les exécutions depuis `/tmp`, `/dev/shm` ou `/var/tmp` en résolvant les liens symboliques (`Path.resolve()`).
- **Ce que vous dites à la prof :**
  > *"Nous appliquons le principe de défense en profondeur : vérification d'intégrité par liste blanche canonique (os.path.realpath pour éviter les contournements par symlinks), et détection d'exécutables logés dans des répertoires temporaires sensibles comme /tmp et /dev/shm (exigence SEC01 et SEC03)."*

### Démo 8 : IncidentManager & Rapports d'Audit
- **Ce qui se passe :** Dès qu'un incident critique survient, l'IncidentManager exécute automatiquement la séquence :
  1. Suspension des redémarrages automatiques (`suspend_restarts` pour éviter une boucle de relance infinie).
  2. Gel préventif via `SIGSTOP`.
  3. Tentative d'arrêt gracieux (`SIGTERM`) avec délai de grâce de 2 secondes, suivi de `SIGKILL` si récalcitrant.
  4. Passage de l'état en `ProcessState.BLOCKED`.
  5. Écriture d'un rapport JSON complet horodaté dans `reports/incident_*.json`.
- **Ce que vous dites à la prof :**
  > *"L'IncidentManager orchestre la réaction graduée aux incidents : il évite les boucles de relance infinies, gèle le processus pour conserver les preuves en mémoire vive, applique l'arrêt avec escalade vers SIGKILL, et produit une trace d'audit JSON immuable."*

---

## 📁 Fichiers Disponibles pour la Démonstration

Tous les programmes sont situés dans `experiments/demo_apps/` :
- `app_high_cpu.py` : Calcul intensif réel (>90% CPU)
- `app_high_ram.py` : Allocation réelle de 550 Mo de RAM
- `app_tree_master.py` : Hiérarchie parent → 3 enfants → 2 petits-enfants
- `app_zombie_creator.py` : Création de vrai zombie Linux
- `app_orphan_creator.py` : Création d'orphelin adopté par PID 1
- `app_network_socket.py` : Sockets réseau TCP LISTEN sur le port 9999
- `app_heartbeat.py` : Battements puis gel applicatif
- `app_suspicious_path.py` : Exécution sous `/tmp`
- `app_unauthorized.py` : Exécutable banni rejeté par la whitelist

L'orchestrateur global est :
- **`experiments/run_presentation.py`** : Lance le menu complet de soutenance !
