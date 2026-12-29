# Guide utilisateur — Dashboard deb-slim 2.0 (L6.2)

Le **Dashboard 2.0** regroupe la supervision système, le diagnostic en lecture seule, le stockage, la sécurité, les snapshots, la maintenance planifiée et l'historique dans une interface web locale sans privilèges root (`deb-slim-web`).

## Accès et sécurité

1. Ouvrez l'adresse locale de `deb-slim-web` dans votre navigateur.
2. Saisissez le jeton local (`sudo cat /etc/deb-slim/auth.token`).
3. Le jeton de session reste dans un cookie `HttpOnly` et le jeton CSRF est conservé uniquement en mémoire.
4. Toutes les lectures et actions passent exclusivement par le worker privilégié `deb-slim-worker` via socket Unix IPC.

## Navigation (9 vues)

### 1. Vue d'ensemble (`#overview`)
Affiche en un coup d'œil :
- **Santé générale** (calculée à partir des sources réellement disponibles).
- **Espace disque (`/`)** et occupation.
- **RAM et charge système** (1, 5 et 15 minutes).
- **Alertes actives** (issues du moteur L5.3).
- **Anomalies détectées** (reprises du cache ou du dernier historique diagnostic — sans lancer d'analyse lourde automatiquement).
- **Potentiellement récupérable** (uniquement les cibles `NETTOYABLE` du Top 10 `/home/*`).
- **Dernier snapshot logique `dpkg`** (sans prétendre à une restauration système complète).
- **Prochaine maintenance** (timers `systemd` L5.2 actifs).

> **Transparence des données :** en cas d'échec de collecte ou de source absente, l'interface affiche `Indisponible` ou `Non collecté`, la date de **Dernière collecte**, et la liste explicite des **Sources indisponibles**. Aucune valeur n'est inventée.

### 2. Diagnostic système (`#diagnostics`)
- Lance les 9 modules de diagnostic en lecture seule (`Lancer l'analyse`).
- Filtrez par statut (`Tous`, `Échecs`, `Alertes`, `OK`, `Inconnus`).
- Cliquez sur un contrôle pour afficher ses détails et recommandations dans le panneau latéral.
- Consultez l'historique compact des analyses (`Historique`).

### 3. Stockage et nettoyage (`#storage`)
Trois sous-vues :
- **Explorateur disque** : scan hiérarchique en lecture seule dans `/home`, `/usr`, `/var` et `/opt` (`/` interdit).
- **Règles** : filtrage et sélection manuelle (aucune règle cochée par défaut ; les règles `BLOQUÉ` restent désactivées).
- **Simulation & application** : parcours obligatoire `dry-run` → jeton HMAC à usage unique → modale de confirmation en 2 étapes avant exécution réelle.

### 4. Gestion des paquets (`#packages`)
- Méta-paquets GNOME/KDE détectés et état du mode `gnome_minimal`.
- Règles APT bloquées pour protéger le bureau.
- Contrôles APT et noyau en lecture seule.

### 5. Sécurité et protections (`#security`)
- Séparation des privilèges (`deb-slim-web`, `deb-slim-worker`, `deb-slim-sched`).
- Listes filtrables des chemins et paquets protégés (fusion immuable entre les protections intégrées et `rules.yaml`).

### 6. Snapshots et restauration (`#snapshots`)
- **Snapshots logiques `dpkg` (v2 / v1)** : simulation préalable et modale de confirmation en 2 étapes avant réinstallation de la liste de paquets. Un snapshot `dpkg` ne permet **pas** une restauration intégrale du système (`full_system_restore_capable: false`).
- **Fournisseurs natifs système (Btrfs / LVM)** : bloc distinct indiquant leur état (`EXPERIMENTAL_DISABLED`, désactivés par défaut, jamais mélangés avec `dpkg`).

### 7. Maintenance planifiée (`#maintenance`)
- Supervision en lecture seule des 6 tâches `systemd` (L5.2) et des alertes locales actives (L5.3).
- La tâche `cache-clean` reste désactivée par défaut et protégée par son triple verrou CLI (aucun contournement depuis le web).

### 8. Historique et rapports (`#history`)
- **Exécutions manuelles** (`deb-slim-history.jsonl`).
- **Maintenance planifiée** (exécutions des timers et notifications locales).
- **Export local** : téléchargement d'une synthèse JSON côté navigateur sans secrets ni journaux bruts.

### 9. Configuration (`#config`)
- Inspection en lecture seule de `rules.yaml` (l'édition via le web est désactivée, code `403`).
- Toute modification se fait via `sudo` sur la VM.
- Synthèse de l'état des fournisseurs natifs.

## Accessibilité et mobile

- **Lien d'évitement** « Aller au contenu principal » pour la navigation clavier.
- **Touche `Échap`** : ferme les modales de confirmation et le menu mobile, puis restitue le focus.
- **Écrans étroits (`<= 820px`)** : navigation latérale repliable via le bouton `Menu` et tableaux à défilement horizontal.
- **Mouvement réduit** : respect de `prefers-reduced-motion: reduce`.
