# Guide utilisateur — Administration et export (Dashboard 2.0, L6.3)

Ce guide décrit les fonctions d'administration et d'export ajoutées à l'interface web locale de **deb-slim 2.0**.  
Cette version est strictement **mono-machine** (aucune gestion multi-machines ni accès distant).

## 1. Profil de nettoyage et politique de rétention

Dans l'onglet **Configuration** :

- **Profil de nettoyage** : sélectionnez `PRUDENT` (défaut), `ÉQUILIBRÉ` (alias `BALANCED`) ou `AVANCÉ` (alias `ADVANCED`).
- **Rétention (jours)** : durée de conservation des snapshots sains (7 à 365 jours, défaut : 30).
- **Minimum sain conservé** : nombre minimal de snapshots valides protégés lors des rotations (1 à 20, défaut : 2).
- **Plafond disque (Mo)** : limite optionnelle totale pour les snapshots (laisser vide pour désactiver, sinon entre 64 et 102 400 Mo).
- **Limite d'historique diagnostic** : nombre d'entrées conservées (20 à 500, défaut : 200).

Les paramètres sont enregistrés de façon atomique dans `/var/lib/deb-slim/admin-settings.json` (mode `0o640`, repli utilisateur local si nécessaire).  
Lors d'une mise à jour, les clés existantes ou ajoutées par une version future sont **préservées**.

> `rules.yaml` reste strictement en **lecture seule** depuis le web (`POST /api/rules/raw` renvoie `403`).

## 2. Gestion des tâches programmées

Dans l'onglet **Maintenance planifiée** :

- Les tâches en **lecture seule** (ex. `daily-diagnose`, `weekly-storage`, `monthly-report`) peuvent être activées ou désactivées depuis l'interface web avec jeton CSRF.
- La tâche destructive **`cache-clean`** reste **verrouillée en CLI root** (`uid=0` + confirmation explicite). L'interface web et tout appel non-root reçoivent un refus `PERMISSION_DENIED` (`403`).

## 3. Vérification et comparaison des snapshots

Dans l'onglet **Snapshots et restauration** :

- Cliquez sur **Vérifier** sur un snapshot pour contrôler son manifeste et ses empreintes SHA-256 sans modifier le système.
- Utilisez la barre **Comparer deux snapshots** (`référence` et `cible`) pour afficher :
  - les paquets ajoutés, retirés ou modifiés (version avant/après),
  - les écarts de sélections `manual`, `auto` et `hold`,
  - les fichiers de configuration modifiés (**chemins et empreintes SHA-256 uniquement — aucun contenu n'est exposé**),
  - les changements de noyau, de hash de règles et du nombre de sources APT.

Les snapshots logiques `dpkg` ne permettent pas une restauration système complète (`full_system_restore_capable: false`).

## 4. Historique filtrable et rapports exportables

Dans l'onglet **Historique et rapports** :

- **Exécutions manuelles** : filtrez par mode (`DRY_RUN`, `APPLY`, `RESTORE`, `RESTORE_DRY_RUN`) et par recherche texte (max 64 caractères).
- **Maintenance planifiée** : filtrez par identifiant de tâche (`task_id`) et par statut (`OK`, `WARNING`, `FAILED`, etc.).
- **Export serveur** :
  - **JSON** : rapport structuré expurgé des secrets et données personnelles.
  - **HTML** : rapport autonome généré côté serveur avec échappement complet, téléchargé directement en fichier (jamais injecté dans le DOM).

## 5. Autorisations et état des services

Dans l'onglet **Configuration** :

- Le tableau **Services systemd** affiche l'état réel de `deb-slim-worker.socket`, `deb-slim-worker.service` et `deb-slim-web.service` (ou `UNAVAILABLE` si systemd n'est pas actif).
- La **Matrice des autorisations** rappelle le rôle requis pour chaque action (session web, CSRF, jeton HMAC dry-run, ou `root` en CLI).
