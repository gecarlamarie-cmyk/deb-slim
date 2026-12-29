# Conception L6.1 — Dashboard `deb-slim` 2.0

> **Statut** : Conception uniquement (aucune modification de l'interface dans L6.1).
> **Socle conservé** : **FastAPI**, **Jinja2**, CSS/JS natifs sans bundler lourd, protections JavaScript/HTTP existantes et APIs métier actuelles.
> **Cible** : **Debian 13 (`trixie`) + GNOME** (desktop, tablette, mobile étroit `390px` et usage clavier complet).

---

## 1. État des lieux de l'interface actuelle

### 1.1 Architecture et fichiers existants
- **`app/main.py`** : serveur FastAPI non privilégié communiquant exclusivement avec `deb-slim-worker` via socket Unix IPC (`/run/deb-slim/worker.sock`).
- **`templates/index.html`** : gabarit Jinja2 unique avec barre latérale (`248px`), barre supérieure (`58px`), 7 panneaux (`dashboard`, `scan`, `rules`, `dryrun`, `snapshots`, `history`, `config`), écran d'authentification local (`#auth-overlay`) et deux modales de confirmation en 2 étapes (`#apply-modal`, `#restore-modal`).
- **`static/app.js`** : SPA vanilla IIFE centralisant `state` en mémoire (`csrfToken`, `selected`, `applyPlanToken`, `restorePlanToken`, `scanStack`).
- **`static/style.css`** : thème sombre cohérent (`--bg: #0b0f17`, `--surface: #111827`, `--accent: #0284c7`, `--safe: #4ade80`, `--warn: #fbbf24`, `--danger: #f87171`), polices `Public Sans` / `JetBrains Mono`, grilles responsives (`820px`, `560px`, `390px`).

### 1.2 Protections conservées sans affaiblissement
1. **Échappement XSS systématique** : `escapeHtml()` appliqué à toute donnée injectée via `innerHTML`, `textContent` pour les toasts et titres.
2. **Authentification locale & CSRF** :
   - cookie de session `HttpOnly` (`credentials: "same-origin"`),
   - `csrfToken` conservé **uniquement en mémoire JS** (jamais dans `localStorage` ni `sessionStorage`),
   - en-têtes `X-Requested-With: deb-slim` et `X-CSRF-Token` sur toute mutation, vérification `same-origin` et limitation de débit côté serveur (`429 Retry-After`).
3. **Chaîne obligatoire avant toute action destructive** :
   - aucune règle sélectionnée au démarrage,
   - simulation préalable (`dry-run`) obligatoire émettant un jeton à usage unique (`applyPlanToken` / `restorePlanToken`),
   - invalidation immédiate du jeton dès modification de la sélection (`invalidateApplyToken()`),
   - modale de confirmation en 2 étapes avec case à cocher explicite.
4. **Séparation web / worker** : bannière globale `#worker-banner` sur HTTP `503` ; déconnexion automatique sur `401` ; `rules.yaml` strictement en lecture seule depuis le web.

### 1.3 APIs métier existantes réutilisées
- Auth & santé : `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/config/status`
- Stockage & nettoyage : `GET /api/dashboard`, `POST /api/scan`, `GET /api/rules`, `GET /api/rules/raw`, `POST /api/rules/raw` *(refusé/lecture seule)*, `POST /api/apply`, `GET /api/jobs/{job_id}`, `GET /api/history`
- Paquets & snapshots : `GET /api/meta-packages`, `GET /api/snapshots`, `POST /api/restore`
- Diagnostics L2.3 : `GET /api/diagnostics`, `GET /api/diagnostics/history`, `GET /api/diagnostics/{category|id}`

### 1.4 Limites actuelles motivant la v2.0
- Le moteur de diagnostic L2.3, les profils intelligents L3 (`PRUDENT`/`ÉQUILIBRÉ`/`AVANCÉ`), les snapshots v2/v4.3 (4 phases), les fournisseurs natifs L4.4 (Btrfs/LVM désactivés par défaut), les timers L5.2 et les alertes/rapports L5.3 n'ont pas encore de vues dédiées.
- Les 7 onglets actuels mélangent stockage, paquets, règles et simulation sans regrouper clairement **sécurité/protections** ni **maintenance planifiée**.
- Accessibilité perfectible : manque de `role="tablist"`/`role="tab"`, gestion du focus dans les modales (piège de focus + `Escape`), `aria-busy` sur les chargements, bouton d'ouverture du menu mobile.

---

## 2. Nouvelle architecture de navigation (9 vues)

Le mécanisme existant `.nav button[data-tab="..."]` + `.panel#tab-...` + `switchTab(tab)` + fil d'Ariane `#breadcrumb` est **conservé et étendu**. L'URL utilisera le hash `#overview`, `#diagnostics`, etc. pour permettre le retour arrière navigateur sans recharger FastAPI.

| # | Clé `data-tab` | Libellé | Migration depuis v1 | Type |
| --- | --- | --- | --- | --- |
| 1 | `overview` | **Vue d'ensemble** | Évolution de `dashboard` | Lecture seule |
| 2 | `diagnostics` | **Diagnostic système** | Nouveau (consomme L2.3) | Lecture seule |
| 3 | `storage` | **Stockage et nettoyage** | Regroupe `scan` + `rules` + `dryrun` en sous-onglets | Simulation → confirmation |
| 4 | `packages` | **Gestion des paquets** | Enrichit `meta-packages` + contrôles APT/noyaux | Lecture seule (+ simulation si évolution future) |
| 5 | `security` | **Sécurité et protections** | Nouveau (protections + catégorie `security` + audit règles) | Lecture seule |
| 6 | `snapshots` | **Snapshots et restauration** | Évolution de `snapshots` (v2 + 4 phases L4.3 + état L4.4) | Vérification → plan → confirmation |
| 7 | `maintenance` | **Maintenance planifiée** | Nouveau (consomme L5.2 + alertes L5.3) | Lecture seule (activation admin locale / opt-in) |
| 8 | `history` | **Historique et rapports** | Évolution de `history` (+ exports JSON/HTML L5.3) | Lecture seule |
| 9 | `config` | **Configuration** | Évolution de `config` (`rules.yaml` + état `scheduler`/fournisseurs) | Lecture seule |

**Organisation visuelle de la barre latérale** (groupée avec titres discrets, non cliquables) :
- *Supervision* : Vue d'ensemble · Diagnostic système
- *Système* : Stockage et nettoyage · Gestion des paquets · Sécurité et protections
- *Protection & suivi* : Snapshots et restauration · Maintenance planifiée · Historique et rapports
- *Administration* : Configuration

Les anciens identifiants (`dashboard`, `scan`, `rules`, `dryrun`) sont redirigés en JS vers leur vue cible (`overview`, `storage` avec sous-onglet `scan` / `rules` / `dryrun`) pour éviter toute rupture de liens internes.

---

## 3. Spécification détaillée des 9 vues

### 3.1 Vue d'ensemble (`overview`)
- **Objectif** : synthétiser la santé réelle de la machine Debian 13 en moins de 5 secondes, sans inciter à supprimer quoi que ce soit.
- **Indicateurs (cartes KPI)** :
  - Espace disque `/` (total, utilisé, libre, occupation + barre sémantique `80 %` / `90 %`).
  - Statut global du diagnostic (`OK` / `WARNING` / `FAIL` / `INCOMPLET` + date de collecte).
  - Alertes locales actives L5.3 (nombre par gravité : critique, erreur, avertissement).
  - Dernier snapshot logique v2 (identifiant, âge, statut `COMPLETE`/`DEGRADED`/`CORRUPTED`).
  - Prochaine tâche planifiée L5.2 (nom + échéance).
- **Sections** :
  - Bandeau méta-paquets GNOME (`#meta-warning-banner` existant) si détecté.
  - Rappel explicite : *"La taille affichée ne signifie pas que tout peut être supprimé"*.
  - Résumé du volume des dossiers `/home/*` (NETTOYABLE / PROTÉGÉ / NEUTRE) + accès direct au scanner.
  - 5 dernières anomalies/alertes avec lien vers la vue concernée.
- **APIs** : `GET /api/dashboard`, `GET /api/diagnostics`, `GET /api/meta-packages`, `GET /api/snapshots` + *futures lectures* `GET /api/maintenance/status`, `GET /api/maintenance/alerts`.

### 3.2 Diagnostic système (`diagnostics`)
- **Objectif** : exploiter intégralement le moteur L2.3 en lecture seule.
- **Indicateurs** : total contrôles, `OK`, `WARNING`, `FAIL`, `INCOMPLET` / `TIMEOUT`, durée, source de collecte (`worker`).
- **Sous-sections / filtres** :
  - Barre de filtres par catégorie (`storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`), par statut et par recherche texte.
  - Accordéons par module avec badges de gravité et indicateur `[INCOMPLET]` si un contrôle a expiré.
  - Panneau de détail latéral / extensible au clic sur un contrôle (`GET /api/diagnostics/{id}`) : explication, recommandation, métriques expurgées, source, horodatage, indication `root`/`reboot`.
  - Sous-vue « Historique des diagnostics » (`GET /api/diagnostics/history`).
- **Interactions** : bouton *Relancer le diagnostic* (lecture seule, `aria-busy`, timeout géré proprement). **Aucune action destructive.**

### 3.3 Stockage et nettoyage (`storage`)
- **Structure interne** : 3 sous-onglets conservant intégralement les workflows v1 :
  1. **Explorateur disque** (`scan`) : saisie racine autorisée (`/home`, `/usr`, `/var`, `/opt` uniquement), fil d'Ariane cliquable, tableau hiérarchique (`POST /api/scan` + `pollJob`).
  2. **Règles & profils** (`rules`) :
     - Sélecteur de profil L3 (`PRUDENT` initial par défaut, `ÉQUILIBRÉ`, `AVANCÉ`) — **ne rend jamais sélectionnable une règle `BLOQUÉ`**.
     - Recherche, compteur de règles cochées, boutons *Tout cocher (SÛR)* / *Tout décocher*.
     - Cartes/lignes par règle : identifiant stable, risque, estimation **récupérable** (distinguée de la taille brute du dossier), justification, conséquences, conditions de protection.
  3. **Simulation & application** (`dryrun`) :
     - Rapport avant exécution L3.3 : actions proposées/sélectionnées, gains estimés **sans double comptage**, risques, paquets concernés, fichiers concernés, éléments protégés, motifs de blocage.
     - Bouton **APPLIQUER** désactivé tant qu'un jeton frais (`applyPlanToken`) correspondant exactement à la sélection courante n'a pas été émis par le worker.
     - Modale 2 étapes `#apply-modal` (avec case à cocher explicite, rappel de création du snapshot préalable, et confirmation renforcée pour les actions sensibles).
- **APIs** : `POST /api/scan`, `GET /api/jobs/{job_id}`, `GET /api/rules`, `POST /api/apply` *(+ future lecture `GET /api/recommendations?profile=prudent`)*.

### 3.4 Gestion des paquets (`packages`)
- **Objectif** : visibilité claire sur l'écosystème APT/`dpkg` Debian 13 sans jamais lancer de suppression aveugle.
- **Indicateurs** : méta-paquets GNOME/KDE détectés (`GET /api/meta-packages`), état du mode `gnome_minimal`, paquets retenus (`holds`), anciens noyaux détectés, paquets cassés éventuels.
- **Sections** :
  - Statut APT & verrous en cours (lecture seule, avertissement si `apt-daily` / `dpkg` actif).
  - Méta-paquets critiques et dépendances protégées (dont `libmutter-*`).
  - Anciens noyaux installés vs noyau actif (indicateur de protection du noyau courant).
  - Paquets orphelins et résultats des simulations APT (`diagnostics.category: apt` et `kernel`).
- **Interactions** : consultation et filtrage uniquement dans un premier temps. Toute future opération de retrait de paquet devra passer par le parcours **simulation APT complète → vérification protections → snapshot → confirmation 2 étapes**.

### 3.5 Sécurité et protections (`security`)
- **Objectif** : rendre lisibles et vérifiables les garde-fous de `deb-slim`.
- **Indicateurs** : intégrité SHA-256 de `rules.yaml`, mode d'authentification web, état du worker IPC, nombre de chemins protégés, nombre de paquets protégés (incl. `GNOME_CRITICAL_PACKAGES`), alertes `security` L2.
- **Sections** :
  - Contrôles de diagnostic `security` (`GET /api/diagnostics/security`).
  - Liste consultable (lecture seule, filtrable) des chemins et paquets immuables fusionnés par `deb-slim-worker`.
  - État de la séparation des privilèges (`deb-slim-web` non root, `deb-slim-worker` socket Unix, `deb-slim-sched` lecture seule) et politique de confidentialité (aucune donnée sensible, aucun appel réseau externe).
- **Interactions** : vérification en lecture seule ; aucun bouton permettant de désactiver une protection.

### 3.6 Snapshots et restauration (`snapshots`)
- **Objectif** : distinguer clairement snapshots logiques `dpkg` v2 et fournisseurs natifs système (Btrfs/LVM).
- **Avertissement permanent** : *"Un snapshot logique `dpkg` ne permet pas une restauration intégrale du système."* (`full_system_restore_capable: false`).
- **Indicateurs** : total snapshots, valides (`COMPLETE`), dégradés (`DEGRADED`), invalides (`INCOMPLETE`/`CORRUPTED`), épinglés (`pins.json`), espace utilisé.
- **Sections** :
  1. **Snapshots logiques `dpkg` v2 / legacy v1** (`GET /api/snapshots`) : tableau avec identifiant, schéma (`2.0` / `v1`), statut d'intégrité SHA-256, âge, indicateur *Épinglé*, règles appliquées, actions (*Vérifier*, *Planifier la restauration*).
  2. **Parcours de restauration contrôlée en 4 phases (L4.3)** dans une vue/modale guidée :
     - Phase 1 : Analyse & intégrité SHA-256.
     - Phase 2 : Diff (paquets/versions, `manual`/`auto`, dépôts APT, configs sauvegardées, éléments impossibles à restaurer).
     - Phase 3 : Simulation APT + détection de paquets protégés (refus si non sûr) + émission du jeton `restorePlanToken`.
     - Phase 4 : Modale `#restore-modal` en 2 étapes (case à cocher explicite, rappel des sauvegardes préalables des configs actuelles).
  3. **Fournisseurs natifs système (L4.4 — Btrfs / LVM)** : bloc visuellement **séparé** affichant `probe()` en lecture seule (`EXPERIMENTAL_DISABLED`, non testé en direct, prérequis, seuils d'espace, limites et instructions de rollback manuelles uniquement).
- **APIs** : `GET /api/snapshots`, `POST /api/restore` *(+ futures lectures `GET /api/snapshots/{id}/verify`, `GET /api/snapshots/providers`)*.

### 3.7 Maintenance planifiée (`maintenance`)
- **Objectif** : superviser les timers `systemd` L5.2 et les alertes locales L5.3 sans contourner le contrôle administrateur.
- **Indicateurs** : tâches actives / totales, tâches en pause (disjoncteur), alertes actives par gravité, dernier rapport mensuel.
- **Sections** :
  - Tableau des 6 tâches (`daily-diagnose`, `weekly-storage`, `monthly-report`, `package-check`, `disk-thresholds`, `cache-clean`) : classe (`Lecture seule` vs `Nettoyage opt-in`), planification (`OnCalendar` + étalement), prochain déclenchement, dernier statut (`OK`, `PARTIAL`, `DEFERRED_*` exit `75`, `ERROR`, `PAUSED_AFTER_FAILURES`), compteur d'échecs consécutifs.
  - Panneau **Alertes locales (L5.3)** : liste des 7 déclencheurs actifs, gravité, recommandation, indicateur de cooldown anti-répétition.
  - Encart sécurité pour `cache-clean` : rappelle le triple verrou requis (`root` + `confirm_scheduled_cleanup` + `cleanup-enabled.flag`) et affiche uniquement les commandes CLI d'activation/désactivation ; **aucun bouton web ne contourne le double opt-in**.
- **APIs futures (lecture seule)** : `GET /api/maintenance/tasks`, `GET /api/maintenance/status`, `GET /api/maintenance/alerts`.

### 3.8 Historique et rapports (`history`)
- **Objectif** : unifier la consultation des opérations passées et l'export de rapports expurgés.
- **Sous-onglets** :
  1. **Exécutions manuelles** (`GET /api/history`) : mode (`DRY-RUN` / `APPLY`), sélection, traités, ignorés, espace libéré **mesuré**.
  2. **Exécutions planifiées** (L5.2) : historique `runs.jsonl` filtrable par tâche et par statut.
  3. **Rapports mensuels & exports** (L5.3) : date, durée, état général, diagnostics, anomalies, recommandations, espace libéré mesuré, boutons *Télécharger JSON* et *Télécharger HTML* (autonome, CSP stricte, expurgé).
- **Confidentialité** : aucun secret, jeton, variable d'environnement, contenu de fichier ni chemin personnel détaillé affiché ou exporté.

### 3.9 Configuration (`config`)
- **Objectif** : transparence totale sur la configuration active, en **lecture seule**.
- **Sections** :
  - `rules.yaml` (`GET /api/rules/raw`) : chemin, SHA-256 complet, nombre de lignes, bouton *Recharger*, `textarea` readonly.
  - Résumé `scheduler.json` (L5.2, lecture seule) : horaires, seuils d'alerte disque/inodes, hystérésis, cooldown.
  - État système `deb-slim` (`GET /api/config/status`) : version, OS cible (`Debian 13 trixie`), chemin socket worker, état fournisseurs natifs (`btrfs`, `lvm`).
  - Rappel des commandes `sudo` pour modifier les fichiers de configuration hors web.

---

## 4. États transverses : chargement, vide, erreur, mode dégradé

| État | Comportement UI attendu |
| --- | --- |
| **Chargement initial / rafraîchissement** | Cartes squelettes (placeholders neutres) et `aria-busy="true"` sur le panneau actif ; spinners inline dans les boutons via `setButtonLoading()` ; aucune bascule de mise en page brutale. |
| **Opération asynchrone (`job`)** | Suivi `pollJob(jobId)` avec indicateur d'état (`En cours…`), délai maximal affiché et bouton d'actualisation si timeout. |
| **Vide légitime** | Message explicite et action sûre (ex. *"Aucun snapshot logique disponible — créez-en un avant toute application réelle"*, *"Aucune alerte active"*). |
| **Worker indisponible (`503`)** | Bannière `#worker-banner` persistante (`role="alert"`) ; boutons d'action désactivés ; données déjà chargées marquées *« Dernière lecture connue »* sans faux statut `OK`. |
| **Non authentifié (`401`)** | Réouverture immédiate de `#auth-overlay`, purge de `csrfToken`, `applyPlanToken`, `restorePlanToken` en mémoire. |
| **Limitation de débit (`429`)** | Toast `warning` affichant `Retry-After` sans boucle automatique. |
| **Diagnostic ou tâche incomplet / reporté** | Badge distinct `INCOMPLET` ou `REPORTÉ (APT occupé / batterie)` — **jamais** affiché comme un succès vert ni comme une panne critique. |
| **Erreur métier (`400` / `403` / `409` / `500`)** | Message expurgé lisible dans un bandeau local du panneau + toast `error` ; aucune trace serveur brute ni secret affiché. |

---

## 5. Responsive et accessibilité (WCAG 2.1 AA cible)

### 5.1 Points de rupture responsives
- **Desktop (`>= 1024px`)** : grille `248px / 1fr` existante, barre latérale fixe à gauche, grilles KPI en 4–5 colonnes.
- **Tablette (`640px – 1023px`)** : barre latérale compacte en grille horizontale défilable ou tiroir repliable (bouton *Menu* avec `aria-expanded` / `aria-controls`).
- **Mobile (`<= 639px`, jusqu'à `390px`)** : menu en tiroir modal accessible, cartes KPI en 1–2 colonnes, tableaux enveloppés dans un conteneur `overflow-x: auto` ou transformés en cartes empilées afin d'éviter toute coupure de texte ou débordement horizontal.

### 5.2 Exigences d'accessibilité
- **Navigation sémantique** : `nav` labellisé (`aria-label="Navigation principale"`), liens/onglets clavier (`Tab`, `Flèches Haut/Bas`, `Entrée`, `Espace`), `aria-current="page"` (ou `role="tablist"`/`aria-selected`), lien d'évitement *« Aller au contenu principal »*.
- **Focus & modales** : contour `:focus-visible` contrasté (`>= 3:1`), piège de focus à l'intérieur de `#apply-modal`, `#restore-modal` et `#auth-overlay`, fermeture via `Escape`, restauration du focus sur le bouton déclencheur.
- **Annonces dynamiques** : `aria-live="polite"` sur `#toast-container`, compteur de règles et statut de simulation ; `role="alert"` sur `#worker-banner` et erreurs bloquantes.
- **Contraste & sens non basé sur la couleur seule** : vérifier le contraste `>= 4.5:1` sur `--muted`, badges et liens ; toujours associer **icône + texte + bordure** (jamais couleur seule).
- **Mouvement réduit** : respecter `@media (prefers-reduced-motion: reduce)` pour les spinners et transitions.
- **Cibles tactiles** : hauteur minimale `40px` pour les boutons, cases à cocher et onglets sur écrans tactiles.

---

## 6. Parcours des opérations destructives (invariant de sécurité)

Toutes les opérations mutantes (nettoyage de caches/règles et restauration partielle `dpkg`) respectent **un seul parcours invariant** :

1. **Sélection explicite** (aucune sélection implicite ; règles `BLOQUÉ` désactivées et expliquées).
2. **Simulation obligatoire** (`POST /api/apply` en `dry_run: true` ou `POST /api/restore` en simulation), affichant l'impact exact, les risques, les éléments protégés et les motifs de blocage.
3. **Jeton à usage unique** lié à la sélection (`applyPlanToken` / `restorePlanToken`), invalidé automatiquement si l'utilisateur change une case à cocher, de profil, ou de snapshot.
4. **Modale de confirmation en 2 étapes** avec résumé figé, avertissements de portée et case à cocher obligatoire (*« Je comprends… »*).
5. **Revalidation serveur/worker** (CSRF, `same-origin`, verrous exclusifs, protections immuables, snapshot préalable v2, intégrité SHA-256).
6. **Rapport post-exécution** (espace **réellement libéré mesuré**, erreurs partielles éventuelles, rappel des limites, entrée journalisée dans l'historique).

---

## 7. Feuille de route d'implémentation recommandée (hors L6.1)

| Étape | Contenu | Prérequis |
| --- | --- | --- |
| **L6.2 — Endpoints API lecture seule manquants** | Exposer côté FastAPI/IPC (sans accès root direct) : recommandations L3 (`PRUDENT`/`ÉQUILIBRÉ`/`AVANCÉ`), `verify` snapshot, `providers` L4.4, `maintenance/{tasks,status,alerts,history}`, exports rapport JSON/HTML L5.3. | Validation des schémas IPC et tests FastAPI sans régression. |
| **L6.3 — Refactoring HTML/CSS/JS du Dashboard 2.0** | Déployer la navigation 9 vues, sous-onglets `storage`, modale 4 phases `snapshots`, vues `diagnostics`, `packages`, `security`, `maintenance`, `history` et `config`, menu mobile et améliorations ARIA/focus. | Tests XSS (`escapeHtml`), responsive (`390px`, `820px`, `1280px`), CSRF et parcours 2 étapes. |
| **L6.4 — Validation finale sur VM Debian 13 (`trixie`)** | Vérifier `deb-slim-web` + `deb-slim-worker` + `systemd` timers réels, navigation clavier/lecteur d'écran et coexistence `apt-daily`. | Tests manuels documentés. |
