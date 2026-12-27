# deb-slim L3.1 — Conception du nettoyage intelligent

**Statut** : Conception (aucune implémentation à cette étape)  
**Cible** : Debian 13 (Trixie) + GNOME  
**Références** : `deb_slim/rules_engine.py`, `rules/rules.yaml`, `deb_slim/meta_detector.py`, `deb_slim/executor.py`, `deb_slim/ipc_protocol.py`, `scanner/disk_scanner.py`, `docs/architecture/L1_1_SECURITY_DESIGN.md`, `docs/architecture/L1_2_IPC_PROTOCOL.md`, `docs/architecture/L2_1_DIAGNOSTICS_DESIGN.md`, `docs/diagnostics/L2_3_INTEGRATION_REPORT.md`

---

## 1. Objectifs et périmètre

Cette spécification définit l'évolution progressive du moteur de nettoyage `deb-slim` vers un moteur **intelligent, explicable, profilé et mesuré**, sans rupture avec l'architecture existante ni refonte brutale.

L'étape **L3.1** couvre exclusivement :
1. La définition de **trois profils de nettoyage** : `PRUDENT`, `ÉQUILIBRÉ`, `AVANCÉ`.
2. L'**enrichissement rétrocompatible du schéma de règles** (`rules.yaml` v1 toujours accepté tel quel).
3. La conception de **sept détecteurs / analyseurs en lecture seule** réutilisant les diagnostics L2 et le scanner disque existant.
4. L'articulation avec le protocole IPC/worker L1 et la stratégie de migration incrémentale (L3.2 → L3.4).

> **Hors périmètre L3.1** : aucune modification de code Python, de `rules/rules.yaml`, de l'interface web, de la CLI ou des unités systemd n'est effectuée à cette étape.

---

## 2. Principes directeurs et invariants hérités

Toute évolution L3 doit préserver intégralement les garanties établies en L0, L1 et L2 :

| Invariant | Règle stricte |
| --- | --- |
| **Compatibilité `rules.yaml` v1** | Les 52 identifiants de règles existants, leurs actions et leur sémantique restent valides sans modification manuelle du fichier utilisateur `/etc/deb-slim/rules.yaml`. |
| **Politique conservatrice** | Au chargement, toute règle reste désactivée (`enabled = False`). Un profil **pré-propose** une sélection pour simulation ; il ne lance **jamais** d'exécution automatique. |
| **Règles bloquées inviolables** | Aucun profil (`PRUDENT`, `ÉQUILIBRÉ` ni `AVANCÉ`) ne peut rendre automatiquement sélectionnable ou débloquer une règle `risk == "BLOQUÉ"`, `blocked_reason != ""`, ou `safe == False`. |
| **Protections immuables** | L'union matérielle entre `DEFAULT_PROTECTED_PATHS` / `DEFAULT_PROTECTED_PACKAGES` (dans `rules_engine.py`), `GNOME_CRITICAL_PACKAGES` (dans `meta_detector.py`) et le fichier YAML (`ipc_protocol.merge_immutable_protections`) reste incontournable. |
| **Séparation web / worker** | L'interface web (non privilégiée) reste incapable d'exécuter une commande privilégiée. Les analyses nécessitant des droits root passent par le worker via socket Unix. |
| **Simulation et snapshot obligatoires** | Toute application passe par `apply.dry_run` → jeton HMAC à usage unique (`plan_token`) → `apply.execute` avec `confirm_irreversible=True`, verrou exclusif et snapshot `dpkg` bloquant réussi. |
| **Zéro shell arbitraire** | Les détecteurs exécutent uniquement des lectures système bornées ou des commandes en liste d'arguments (`subprocess.run(..., shell=False)`) avec délais d'expiration stricts. |
| **Réutilisation des diagnostics L2** | Le moteur L3 consomme en lecture seule les résultats de `deb_slim/diagnostics/` sans dupliquer les collectes système (`storage`, `apt`, `kernel`, `logs`, `security`). |

---

## 3. Constats techniques sur le moteur actuel

L'inspection du code existant (`rules_engine.py`, `rules.yaml`, `meta_detector.py`, `executor.py`, `disk_scanner.py`) met en évidence 10 écarts concrets que L3 doit combler :

1. **Estimations majoritairement statiques** : `executor.py` ne mesure des octets réels (`_measure_path_bytes`) que pour les règles `file`/`dir`. Pour `apt`, `gnome_minimal`, `kernel`, `journal` et `system`, `bytes` vaut systématiquement `0` et `size_human` recopie la chaîne figée de `rules.yaml` (ex. `"650 MB"`, `"420 MB"`).
2. **Incohérence taille apparente vs taille disque** : `_measure_path_bytes` utilise `lstat().st_size` (taille logique apparente), alors que `scanner/disk_scanner.py` utilise `st_blocks * 512` (blocs réellement alloués sur disque).
3. **Couverture incomplète des anciens noyaux** : la description de `rules.yaml` mentionne la suppression de `linux-image-*` et `linux-headers-*`, mais `list_installed_kernel_packages()` ne liste que `linux-image-[0-9]*` (ni `linux-headers-*` ni `linux-modules-*`). Par ailleurs, `select_kernels_to_remove()` repose sur une clé approchée `_kernel_version_key` au lieu de `dpkg --compare-versions`.
4. **Doublons non vérifiés sur disque** : les règles `dup-fr-*` et `dup-en-*` proposent de supprimer les `.AppImage`/`.deb` dans `Téléchargements`/`Downloads` sans vérifier que `/opt/github-copilot/` ou `/opt/Vibe/` contient réellement l'application installée et fonctionnelle. Elles sont en outre figées sur Copilot/Vibe, sans vérification d'empreinte ni d'âge.
5. **Protection APT dépendante d'une liste statique** : `meta_detector.get_blocked_apt_rules()` s'appuie sur `gnome_dependent_packages`, ce qui peut diverger de l'arbre réel Debian 13 (Trixie) et ne détecte pas les dépendances inverses non-GNOME avant la simulation `apt-get remove --simulate`.
6. **ABI `libmutter` à vérifier pour Debian 13** : `GNOME_CRITICAL_PACKAGES` inclut en dur `libmutter-14-0` (alors que `rules.yaml` ne liste que `mutter` dans `preserve_always`). Debian 13 Trixie pouvant embarquer un soname plus récent (ex. `libmutter-16-0`), la détection doit couvrir `libmutter-*` dynamiquement.
7. **Orphelins APT opaques** : `apt-autoremove` exécute `apt-get autoremove --purge -y` sans détailler au préalable chaque paquet orphelin, sa taille réelle, ni séparer les fichiers de configuration résiduels (`rc`).
8. **Confusion entre cache jetable et données utilisateur** : `vibe-history` (`/home/*/.vibe/vibehistory`) est rangé dans `caches_users` avec `safe: true`, alors qu'il s'agit d'un historique de conversations non régénérable. De même, `user-trash` est irréversible et `cache-playwright` (1,1 GB) est coûteux à retélécharger en faible connectivité.
9. **Effet de bord hors ligne de `apt-lists`** : supprimer `/var/lib/apt/lists/*` impose un `apt update` ultérieur et dégrade temporairement les diagnostics hors ligne (`apt.pending_updates`).
10. **Risque réseau de `replace_with: locales`** : `apt-locales-all` déclare `replace_with: locales` ; sans vérification préalable que `locales` est déjà installé ou que les dépôts APT sont joignables, un remplacement peut dégrader la configuration de locale.

---

## 4. Les trois profils de nettoyage

### 4.1 Définition des profils

| Critère | `PRUDENT` | `ÉQUILIBRÉ` | `AVANCÉ` |
| --- | --- | --- | --- |
| **Public cible** | Tous utilisateurs, maintenance régulière sans risque | Utilisateurs souhaitant libérer un espace significatif | Administrateurs ou utilisateurs avertis sur VM Debian 13 |
| **Nature des opérations** | Caches 100 % régénérables, archive APT, rotation journaux, utilitaires idempotents | `PRUDENT` + caches lourds / navigateurs / dev, corbeille, doublons **vérifiés**, orphelins APT simulés | `ÉQUILIBRÉ` + anciens noyaux (secours conservé), `apt-lists`, historique `vibe-history`, paquets APT optionnels non bloqués |
| **Risque accepté** | Négligeable (re-téléchargement ou reconstruction automatique) | Faible à modéré (perte corbeille, retrait de paquets orphelins ou doublons vérifiés) | Modéré (redémarrage possible, impact hors ligne temporaire, modification fonctionnelle : accessibilité, polices, locales, scanner) |
| **Impact fonctionnel** | Aucun (hors ralentissement ponctuel de reconstruction de cache) | Corbeille vidée ; apps dupliquées retirées seulement si installées dans `/opt` | Dépend du choix de paquets (`orca`, `libsane1`, `locales-all`, etc.) et suppression d'anciens noyaux |
| **Snapshot `dpkg`** | Obligatoire avant exécution (invariant L1) | Obligatoire avant exécution | Obligatoire avant exécution + avertissement redémarrage si noyau concerné |
| **Prérequis supplémentaires** | Simulation obligatoire | Simulation + vérifications de présence `/opt` (doublons) et dépendances (orphelins) | Simulation + vérification réseau (`locales-all`) + vérification `/boot` et noyau actif (noyaux) |
| **Sélection automatique de règles `BLOQUÉ`** | **Interdit** | **Interdit** | **Interdit** |

### 4.2 Règle d'or de résolution d'un profil

Les profils sont **cumulatifs** : `PRUDENT ⊂ ÉQUILIBRÉ ⊂ AVANCÉ` (un utilisateur choisissant `ÉQUILIBRÉ` peut aussi désélectionner individuellement n'importe quelle règle pré-proposée).

Pour toute règle `r` et un profil demandé `P ∈ {PRUDENT, ÉQUILIBRÉ, AVANCÉ}` :

```text
eligible_for_profile(r, P) =
    (r.risk != "BLOQUÉ")
    AND (r.blocked_reason == "")
    AND (r.safe == True)
    AND (P in r.profiles)
    AND (all_protection_conditions_pass(r))
    AND (not r.requires_explicit_opt_in)
```

Conséquences garanties :
- Une règle `BLOQUÉ` (par `protected_paths`, `protected_packages`, `GNOME_CRITICAL_PACKAGES`, ou `meta_detector` lorsque `gnome_minimal.enabled == False`) **n'est jamais** retournée comme sélectionnable par un profil, quel que soit `P`.
- Une règle à activation explicite (`gnome-minimal`) **n'est incluse dans aucun profil automatique** : elle reste affichée à titre informatif et nécessite une action manuelle dédiée + simulation d'impact en cascade + snapshot + avertissement de redémarrage.
- Le résultat de la résolution de profil est **une proposition de simulation**, jamais une autorisation d'exécution. L'exécution reste verrouillée par la confirmation utilisateur et le `plan_token`.

### 4.3 Ce qui n'est JAMAIS inclus dans aucun profil

- Tout chemin correspondant à `protected_paths` (`~/.config/**`, `keyrings`, `pki`, `.git-credentials`, `.ssh/**`, `~/.vibe/config.toml`, etc.).
- Tout paquet correspondant à `protected_packages` ou `GNOME_CRITICAL_PACKAGES` (y compris `libmutter-*`).
- Le noyau en cours d'exécution (`uname -r`) et au moins un noyau de secours récent lorsqu'il existe.
- Toute règle `apt` marquée `BLOQUÉ` par `meta_detector` tant que `gnome_minimal.enabled == False`.
- La règle `gnome-minimal` (toujours `requires_explicit_opt_in: true`, hors profil par défaut).
- Les répertoires classés `NEUTRE` découverts par le détecteur de répertoires volumineux (affichage seul, jamais de suppression pré-cochée).

### 4.4 Matrice de correspondance des 52 règles existantes

Toutes les règles existantes de `rules/rules.yaml` sont classées ci-dessous. Le champ `profil minimal` indique le premier profil qui peut la pré-proposer (les profils supérieurs l'incluent si et seulement si elle reste non bloquée).

#### A. `caches_users` (15 règles)

| ID | Cible | Action | Est. v1 | Risque cible | Profil minimal | Rationale |
| --- | --- | --- | --- | --- | --- | --- |
| `cache-fontconfig` | `/home/*/.cache/fontconfig` | `dir` | 28 MB | `SÛR` | `PRUDENT` | Cache polices pur, régénération immédiate |
| `cache-thumbnails` | `/home/*/.cache/thumbnails` | `dir` | 95 MB | `SÛR` | `PRUDENT` | Miniatures GNOME, régénération transparente |
| `cache-tracker3` | `/home/*/.cache/tracker3` | `dir` | 145 MB | `SÛR` | `PRUDENT` | Index recherche GNOME, reconstruit automatiquement |
| `cache-pip` | `/home/*/.cache/pip` | `dir` | 310 MB | `SÛR` | `PRUDENT` | Cache de téléchargement pip purement régénérable |
| `cache-npm` | `/home/*/.cache/npm` | `dir` | 180 MB | `SÛR` | `PRUDENT` | Cache HTTP npm régénérable |
| `cache-uv` | `/home/*/.cache/uv` | `dir` | 850 MB | `SÛR` | `PRUDENT` | Cache Python uv régénérable |
| `cache-brave-http` | `/home/*/.cache/BraveSoftware` | `dir` | 620 MB | `SÛR` | `PRUDENT` | Cache HTTP seul (`~/.config/BraveSoftware` intact) ; alerter si Brave ouvert |
| `cache-mozilla` | `/home/*/.cache/mozilla` | `dir` | 190 MB | `SÛR` | `PRUDENT` | Cache Firefox/Thunderbird ; alerter si processus actif |
| `cache-copilot-sdk` | `/home/*/.cache/copilot-sdk` | `dir` | 240 MB | `SÛR` | `ÉQUILIBRÉ` | Re-téléchargement possible au prochain lancement dev |
| `cache-copilot-git` | `/home/*/.cache/github-copilot-git-*` | `dir` | 120 MB | `SÛR` | `ÉQUILIBRÉ` | Cache binaire Copilot git |
| `cache-copilot-desktop` | `/home/*/.cache/copilot-desktop-gh-*` | `dir` | 180 MB | `SÛR` | `ÉQUILIBRÉ` | Cache binaire Copilot desktop |
| `user-npm-global` | `/home/*/.npm` | `dir` | 210 MB | `SÛR` | `ÉQUILIBRÉ` | Cache npm hors XDG (`_cacache`/`_npx`) ; vérifier absence d'artefacts locaux |
| `cache-playwright` | `/home/*/.cache/ms-playwright` | `dir` | 1.1 GB | `ATTENTION` | `ÉQUILIBRÉ` | Régénérable mais lourd (1,1 GB) à re-télécharger |
| `user-trash` | `/home/*/.local/share/Trash/*` | `dir` | 260 MB | `ATTENTION` | `ÉQUILIBRÉ` | Suppression irréversible de fichiers jetés par l'utilisateur |
| `vibe-history` | `/home/*/.vibe/vibehistory` | `file` | 12 MB | `ATTENTION` | `AVANCÉ` | **Historique utilisateur non régénérable** (reclassé hors `PRUDENT`) |

#### B. `duplicate_apps` (6 règles)

Condition obligatoire : **vérification réelle** que l'application cible existe et est valide dans `/opt/github-copilot/`, `/opt/Vibe/` ou dans la base `dpkg`. Sans cette confirmation, la règle devient **non sélectionnable** (statut `ATTENTION` / condition non satisfaite).

| ID | Cible | Est. v1 | Risque cible | Profil minimal | Rationale |
| --- | --- | --- | --- | --- | --- |
| `dup-fr-copilot-appimage` | `/home/*/Téléchargements/*[Cc]opilot*.AppImage` | 190 MB | `ATTENTION` | `ÉQUILIBRÉ` | Installateur redondant uniquement si `/opt/github-copilot/` validé |
| `dup-fr-vibe-appimage` | `/home/*/Téléchargements/*[Vv]ibe*.AppImage` | 165 MB | `ATTENTION` | `ÉQUILIBRÉ` | Installateur redondant uniquement si `/opt/Vibe/` validé |
| `dup-fr-vibe-deb` | `/home/*/Téléchargements/*[Vv]ibe*.deb` | 130 MB | `ATTENTION` | `ÉQUILIBRÉ` | Paquet `.deb` redondant uniquement si installé via `dpkg` ou `/opt/Vibe/` |
| `dup-en-copilot-appimage` | `/home/*/Downloads/*[Cc]opilot*.AppImage` | 190 MB | `ATTENTION` | `ÉQUILIBRÉ` | Équivalent locale anglaise |
| `dup-en-vibe-appimage` | `/home/*/Downloads/*[Vv]ibe*.AppImage` | 165 MB | `ATTENTION` | `ÉQUILIBRÉ` | Équivalent locale anglaise |
| `dup-en-vibe-deb` | `/home/*/Downloads/*[Vv]ibe*.deb` | 130 MB | `ATTENTION` | `ÉQUILIBRÉ` | Équivalent locale anglaise |

#### C. `apt` (22 règles)

> **Rappel critique** : si un méta-paquet GNOME (`gnome`, `gnome-core`, `task-gnome-desktop`, `task-desktop`) est présent et `gnome_minimal.enabled == False`, toute règle APT dépendante détectée par `meta_detector` **ou** par la simulation `apt-get remove --simulate` passe en `BLOQUÉ` et est exclue de **tous** les profils.

| ID | Paquet | Est. v1 | Risque base | Profil minimal | Rationale / précaution |
| --- | --- | --- | --- | --- | --- |
| `apt-locales-all` | `locales-all` (`replace_with: locales`) | 230 MB | `ATTENTION` | `AVANCÉ` | Nécessite `locales` installé ou connectivité dépôt vérifiée |
| `apt-ibus-data` | `ibus-data` | 145 MB | `ATTENTION` | `AVANCÉ` | Impact méthodes de saisie CJK/arabe |
| `apt-gnome-user-docs` | `gnome-user-docs` | 68 MB | `ATTENTION` | `AVANCÉ` | Aide locale GNOME supprimée |
| `apt-pocketsphinx-en-us` | `pocketsphinx-en-us` | 42 MB | `ATTENTION` | `AVANCÉ` | Modèle reconnaissance vocale EN |
| `apt-orca` | `orca` | 24 MB | `ATTENTION` | `AVANCÉ` | Accessibilité : lecteur d'écran |
| `apt-speech-dispatcher` | `speech-dispatcher` | 12 MB | `ATTENTION` | `AVANCÉ` | Accessibilité : synthèse vocale |
| `apt-espeak-ng-data` | `espeak-ng-data` | 16 MB | `ATTENTION` | `AVANCÉ` | Accessibilité : voix eSpeak NG |
| `apt-libflite1` | `libflite1` | 28 MB | `ATTENTION` | `AVANCÉ` | Accessibilité : bibliothèque Flite |
| `apt-liblouis-data` | `liblouis-data` | 18 MB | `ATTENTION` | `AVANCÉ` | Accessibilité : tables braille |
| `apt-libsane1` | `libsane1` | 11 MB | `ATTENTION` | `AVANCÉ` | Impact périphériques scanner SANE |
| `apt-libsane-common` | `libsane-common` | 6 MB | `ATTENTION` | `AVANCÉ` | Impact périphériques scanner SANE |
| `apt-ipp-usb` | `ipp-usb` | 9 MB | `ATTENTION` | `AVANCÉ` | Impact impression/scan USB IPP |
| `apt-samba-libs` | `samba-libs` | 26 MB | `ATTENTION` | `AVANCÉ` | Impact partages réseau SMB/Windows |
| `apt-mythes-en-us` | `mythes-en-us` | 19 MB | `ATTENTION` | `AVANCÉ` | Thésaurus anglais LibreOffice |
| `apt-mythes-fr` | `mythes-fr` | 8 MB | `ATTENTION` | `AVANCÉ` | Thésaurus français LibreOffice |
| `apt-fonts-urw-base35` | `fonts-urw-base35` | 22 MB | `ATTENTION` | `AVANCÉ` | Polices PostScript (rendu PDF/impression) |
| `apt-fonts-droid-fallback` | `fonts-droid-fallback` | 14 MB | `ATTENTION` | `AVANCÉ` | Polices fallback caractères internationaux |
| `apt-fonts-dejavu-extra` | `fonts-dejavu-extra` | 11 MB | `ATTENTION` | `AVANCÉ` | Variantes polices DejaVu |
| `apt-xfonts-base` | `xfonts-base` | 9 MB | `ATTENTION` | `AVANCÉ` | Polices bitmap X11 héritées |
| `apt-perl-tk` | `perl-tk` | 7 MB | `ATTENTION` | `AVANCÉ` | Toolkit graphique Perl/Tk |
| `apt-ifrench-gut` | `ifrench-gut` | 4 MB | `ATTENTION` | `AVANCÉ` | Ancien dictionnaire français ispell |
| `apt-7zip` | `7zip` | 5 MB | `ATTENTION` | `AVANCÉ` | Retire la CLI `7z` |

#### D. `gnome_minimal` (1 règle optionnelle)

| ID | Cibles | Action | Risque | Profil | Rationale |
| --- | --- | --- | --- | --- | --- |
| `gnome-minimal` | `gnome`, `gnome-core`, `task-gnome-desktop`, `task-desktop` | `gnome_minimal` | `ATTENTION` | **EXCLUS (opt-in manuel)** | Modifie profondément la gestion des méta-paquets GNOME et exige un redémarrage ; ne doit jamais être coché automatiquement par un profil |

#### E. `kernel` (1 règle)

| ID | Cible | Est. v1 | Risque | Profil minimal | Rationale |
| --- | --- | --- | --- | --- | --- |
| `kernels-prune-old` | `linux-image-*` (+ `linux-headers-*` / `linux-modules-*` associés) | 650 MB | `ATTENTION` | `AVANCÉ` | Opération système sensible ; conservation stricte du noyau courant + 1 secours |

#### F. `post_cleanup.steps` (5 règles)

| ID | Commande | Action | Est. v1 | Risque | Profil minimal | Rationale |
| --- | --- | --- | --- | --- | --- | --- |
| `apt-clean` | `apt-get clean` | `system` | 420 MB | `SÛR` | `PRUDENT` | Vide `/var/cache/apt/archives` (paquets `.deb` re-téléchargeables) |
| `journal-vacuum` | `journalctl --vacuum-time=7d` | `journal` | 310 MB | `SÛR` | `PRUDENT` | Purge uniquement les journaux systemd de plus de 7 jours |
| `desktop-db` | `update-desktop-database /usr/share/applications` | `system` | 0 MB | `SÛR` | `PRUDENT` | Utilitaire idempotent, non destructif (reclassé `SÛR` en L3) |
| `apt-autoremove` | `apt-get autoremove --purge -y` | `system` | 180 MB | `ATTENTION` | `ÉQUILIBRÉ` | Pré-visualisation nominative obligatoire des paquets orphelins avant sélection |
| `apt-lists` | `rm -rf /var/lib/apt/lists/*` | `system` | 95 MB | `ATTENTION` | `AVANCÉ` | Exige un `apt update` ultérieur ; dégrade les diagnostics hors ligne |

#### G. `desktop_files` (2 règles utilitaires)

| ID | Cible | Action | Est. v1 | Risque | Profil minimal | Rationale |
| --- | --- | --- | --- | --- | --- | --- |
| `desktop-github-copilot` | `/usr/share/applications/github-copilot.desktop` | `desktop` | 0 MB | `SÛR` | `EXCLUS` (utilitaire) | Réparation de raccourci (pas du nettoyage disque) ; action dédiée |
| `desktop-vibe-fix` | `ai.mistral.lechat.desktop` | `desktop` | 0 MB | `SÛR` | `EXCLUS` (utilitaire) | Normalisation de raccourci double extension ; action dédiée |

**Bilan de répartition des 52 règles existantes** :
- `PRUDENT` : 11 règles (`8 caches_users` + `apt-clean` + `journal-vacuum` + `desktop-db`)
- `ÉQUILIBRÉ` : +13 nouvelles règles (`6 caches_users` + `6 duplicate_apps` sous réserve de vérification `/opt` + `apt-autoremove`) → 24 règles cumulées
- `AVANCÉ` : +25 nouvelles règles (`vibe-history` + `apt-lists` + `kernels-prune-old` + `22 apt` sous réserve d'absence de blocage GNOME/dépendance) → 49 règles cumulées (dont seules celles non bloquées sont éligibles)
- `EXCLUS` (manuel / utilitaire) : 3 règles (`gnome-minimal`, `desktop-github-copilot`, `desktop-vibe-fix`)

---

## 5. Schéma de règle enrichi (rétrocompatible)

### 5.1 Champs requis dans le modèle enrichi

Chaque règle exposée par le moteur (API, CLI, simulation) doit disposer des champs suivants :

| Champ | Type | Obligatoire (YAML v2) | Défaut si `rules.yaml` v1 | Description |
| --- | --- | --- | --- | --- |
| `id` | `str` | Oui | Inchangé | Identifiant stable unique (ex. `cache-uv`, `apt-orca`). |
| `category` | `str` | Oui | Inchangé | Catégorie logique (`caches_users`, `duplicate_apps`, `apt`, `kernel`, `system`, `journal`, `gnome_minimal`, `desktop`). |
| `risk` | `Literal["SÛR", "ATTENTION", "BLOQUÉ"]` | Oui | Calculé comme aujourd'hui | Niveau de risque dynamique après application des protections. |
| `profiles` | `list[Literal["PRUDENT", "ÉQUILIBRÉ", "AVANCÉ"]]` | Oui | Dérivé de la table §4.4 | Profils compatibles (toujours vide effectif si `BLOQUÉ`). |
| `reclaim_estimate` | `str` | Oui | Valeur YAML v1 | Estimation lisible (mise à jour dynamiquement quand une mesure existe). |
| `estimation` | `EstimationDetail` | Calculé à l'exécution | `confidence="STATIC"` | Mesure dynamique structurée (`bytes`, `min_bytes`, `max_bytes`, `confidence`, `source`, `measured_at`). |
| `justification` | `str` | Oui | Repris de `reason` / `description` | Explication claire de **pourquoi** cette règle peut être nettoyée. |
| `consequences` | `str` | Oui | Dérivé par catégorie / surcharge | Effets concrets attendus (re-téléchargement, perte définitive, redémarrage, impact hors ligne, accessibilité). |
| `protection_conditions` | `list[str]` | Oui | Liste par défaut selon action | Conditions vérifiées avant autorisation (ex. `not_in_protected_paths`, `target_installed_in_opt`, `keep_running_kernel`, `no_protected_rdepends`). |
| `requires_simulation` | `bool` | Oui (`true` par défaut) | `true` (forcé pour toute règle destructive) | Simulation obligatoire avant toute exécution réelle. Ne peut être `false` que pour des opérations purement idempotentes non destructives (`desktop-db`). |
| `requires_explicit_opt_in` | `bool` | Non (`false`) | `true` pour `gnome-minimal` | Empêche toute pré-sélection automatique via profil. |
| `requires_reboot` | `bool` | Non (`false`) | `true` pour `gnome-minimal` et si noyau supprimé | Signale la nécessité d'un redémarrage post-exécution. |
| `detector_id` | `str \| None` | Non | Selon catégorie | Identifiant du détecteur L3 alimentant l'analyse et la mesure. |

### 5.2 Exemple de règle au format `rules.yaml` v2 (optionnel)

```yaml
version: 2
os_target: "debian-13-trixie"

caches_users:
  targets:
    - id: "cache-brave-http"
      pattern: "/home/*/.cache/BraveSoftware"
      action: "dir"
      safe: true
      risk: "SÛR"
      profiles: ["PRUDENT", "ÉQUILIBRÉ", "AVANCÉ"]
      justification: "Cache HTTP du navigateur Brave uniquement (cookies et sessions conservés dans ~/.config/BraveSoftware)."
      consequences: "Les images et scripts web devront être re-téléchargés lors de la prochaine visite."
      protection_conditions:
        - "not_in_protected_paths"
        - "no_symlink_escape"
        - "warn_if_process_running:brave"
      requires_simulation: true
      reclaim_estimate: "620 MB"
```

### 5.3 Règles de migration automatique v1 → modèle enrichi

Lorsque `rules_engine.py` charge un fichier `version: 1` (ou sans champ `version`) :
1. Les sections v1 existantes (`caches_users`, `duplicate_apps`, `apt_packages`, `gnome_minimal`, `kernels`, `post_cleanup`, `desktop_files`) sont parsées sans erreur.
2. Les champs manquants (`profiles`, `justification`, `consequences`, `protection_conditions`, `requires_simulation`) sont complétés depuis une **table de métadonnées statique versionnée** reflétant §4.4.
3. Si une règle personnalisée (ajoutée manuellement par l'utilisateur en v1) est inconnue de la table :
   - `profiles` = `[]` (jamais pré-sélectionnée automatiquement — principe de précaution).
   - `requires_simulation` = `true`.
   - `protection_conditions` = `["not_in_protected_paths", "no_symlink_escape"]` (plus `no_protected_rdepends` pour `apt`).
   - `consequences` = `"Règle personnalisée : vérifier attentivement le rapport de simulation."`.
4. La validation refuse toute valeur `requires_simulation: false` sur une action destructive (`file`, `dir`, `apt`, `gnome_minimal`, `kernel`, `journal`, `system` sauf `desktop-db`).

### 5.4 Modèle de données Python cible (esquisse contractuelle)

```python
class CleaningProfile(str, Enum):
    PRUDENT = "PRUDENT"
    EQUILIBRE = "ÉQUILIBRÉ"
    AVANCE = "AVANCÉ"

class EstimationConfidence(str, Enum):
    EXACT = "EXACT"          # st_blocks * 512 dédupliqué
    SIMULATED = "SIMULATED"  # parsing apt-get --simulate / dpkg Installed-Size
    ESTIMATED = "ESTIMATED"  # journalctl --disk-usage / heuristique bornée
    STATIC = "STATIC"        # chaîne de repli rules.yaml
    UNKNOWN = "UNKNOWN"      # collecte échouée ou timeout

@dataclass
class EstimationDetail:
    bytes: int
    min_bytes: int
    max_bytes: int
    size_human: str
    confidence: EstimationConfidence
    source: str
    measured_at: str
    item_count: int = 0
    truncated: bool = False

@dataclass
class RuleItem:
    # Champs v1 conservés à l'identique
    id: str
    category: str
    action: str
    target: str
    safe: bool
    description: str
    reclaim_estimate: str
    risk: str
    enabled: bool = False
    blocked_reason: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    # Extensions L3
    profiles: list[str] = field(default_factory=list)
    justification: str = ""
    consequences: str = ""
    protection_conditions: list[str] = field(default_factory=list)
    requires_simulation: bool = True
    requires_explicit_opt_in: bool = False
    requires_reboot: bool = False
    detector_id: str | None = None
    estimation: EstimationDetail | None = None
    findings: list[dict[str, Any]] = field(default_factory=list)
```

---

## 6. Architecture des sept détecteurs intelligents

Les sept détecteurs forment un sous-package indépendant en lecture seule (prévu pour `deb_slim/analysis/`), sans effet de bord ni dépendance circulaire avec `executor.py`.

Chaque détecteur retourne une enveloppe uniforme :
- `detector_id`, `status` (`OK | PARTIAL | FAILED | SKIPPED`), `collected_at`, `duration_ms`
- `findings` (liste typée d'éléments découverts avec taille, preuve, risque et état de protection)
- `warnings` (processus actif, diagnostic L2 incomplet, permission manquante)
- `truncated` (booléen si un plafond de sécurité est atteint)

---

### 6.1 Détection des caches applicatifs (`cache_detector`)

- **Objectif** : recenser avec précision les caches présents sur tous les comptes `/home/*` (et `/root/.cache` exclu par défaut sauf demande explicite), en distinguant les caches **purement régénérables** des données utilisateur.
- **Sources** :
  - Parcours borné de `/home/*/.cache/*` (XDG), `/home/*/.npm`, `/home/*/.local/share/Trash/*`, et des cibles déclarées dans `rules.yaml`.
  - Détection optionnelle de caches connus hors liste (`pip`, `uv`, `yarn`, `pnpm`, `go-build`, `cargo`, `thumbnails`, `fontconfig`, `mesa_shader_cache`, `tracker3`, `BraveSoftware`, `mozilla`, `chromium`).
  - Vérification non intrusive de processus actifs via `/proc/*/comm` (uniquement noms de binaires correspondants : `brave`, `firefox`, `thunderbird`, `code`, sans jamais lire `environ` ni `cmdline` complets).
- **Contrôles de sécurité** :
  - Filtrage systématique contre `protected_paths` (exclusion absolue de `~/.config/**`, `keyrings`, `pki`, `.ssh`, `.git-credentials`).
  - `followlinks=False` et refus des liens symboliques sortant du répertoire utilisateur.
  - Exclusion par défaut des fichiers non-cache dans des répertoires mixtes (ex. ne jamais remonter `~/.vibe/config.toml`).
- **Informations produites par cache** : utilisateur, chemin, taille disque réelle (`st_blocks * 512`), nombre de fichiers, âge médian / dernier `mtime`, classification (`REGENERABLE`, `HEAVY_REGENERABLE`, `IRREVERSIBLE_TRASH`, `USER_HISTORY`), processus actif détecté (`bool`), profil minimal suggéré.
- **Limite** : les applications non standards stockant leur cache dans des dossiers propriétaires ne seront signalées que via `large_dir_detector` (jamais proposées automatiquement en suppression).

---

### 6.2 Détection des anciens noyaux (`kernel_detector`)

- **Objectif** : remplacer l'heuristique actuelle par une analyse exacte et complète des noyaux installés et de leurs paquets compagnons.
- **Sources** :
  - Réutilisation directe du diagnostic L2 `kernel.installed_images` et de `uname -r`.
  - `dpkg-query -W -f='${Package}\t${Status}\t${Version}\t${Installed-Size}\n' 'linux-image-*' 'linux-headers-*' 'linux-modules-*' 'linux-kbuild-*'` (sans shell).
  - Vérification de `/boot` (`statvfs` et espace libre) via le diagnostic `storage` ou lecture directe.
- **Algorithme de conservation inviolable** :
  1. Identifier `running_kernel = uname -r` et le paquet `linux-image-<running_kernel>` (ainsi que le méta-paquet éventuel `linux-image-amd64` / `linux-image-arm64`).
  2. Extraire la version Debian complète de chaque noyau installé (`dpkg --compare-versions <v1> lt <v2>` — fini `_kernel_version_key`).
  3. **Protéger absolument** : le noyau actif + le méta-paquet générique + les `keep_one_backup` (1 par défaut) noyaux les plus récents distincts du noyau actif.
  4. **Filet de sécurité** : si `total_installed <= 2` (1 actif + 1 secours) ou si l'identification de `uname -r` échoue, aucun noyau n'est proposé à la suppression (`status=SKIPPED`).
  5. Associer à chaque ancien `linux-image-<ver>` ses paquets strictement correspondants (`linux-headers-<ver>`, `linux-modules-<ver>`) uniquement s'ils ne sont pas requis par un noyau conservé (vérifié via simulation APT).
- **Sortie structurée** : noyau actif, noyaux conservés (secours), noyaux supprimables (avec leurs paquets compagnons), `Installed-Size` total par version, espace libre `/boot` actuel et projeté, drapeau `reboot_required` si un noyau plus récent que `uname -r` est déjà installé.

---

### 6.3 Analyse des paquets orphelins (`orphan_detector`)

- **Objectif** : rendre `apt-autoremove` entièrement transparent avant toute exécution et séparer clairement les paquets installés des résidus de configuration.
- **Sources** :
  - `apt-get autoremove --simulate` (lecture seule, sans modification d'état APT).
  - `dpkg-query -W -f='${Package}\t${Installed-Size}\t${Description}\n'` pour enrichir chaque paquet candidat.
  - `apt-mark showauto` pour confirmer le marquage automatique.
  - Réutilisation directe du diagnostic L2 `apt.residual_configs` pour lister séparément les paquets en état `rc` (fichiers de configuration résiduels uniquement).
- **Garde-fous** :
  - Vérification de chaque candidat contre `DEFAULT_PROTECTED_PACKAGES` et `GNOME_CRITICAL_PACKAGES` (y compris `libmutter-*`). Si un seul paquet protégé apparaît dans la simulation `autoremove`, la règle entière est marquée `BLOQUÉ` avec la liste des paquets concernés.
  - Si `apt.broken_packages` signale un état cassé, l'analyse passe en `PARTIAL` et bloque l'exécution jusqu'à résolution.
- **Sortie structurée** : liste nominative des paquets orphelins (`name`, `version`, `installed_size_bytes`, `short_description`, `is_protected`), taille totale récupérable (via `SIMULATED`), liste séparée des configurations résiduelles `rc` (information seule en L3, purge non incluse automatiquement).

---

### 6.4 Détection des applications en doublon (`duplicate_detector`)

- **Objectif** : ne proposer la suppression d'un installateur (`.AppImage`, `.deb`) que lorsque la présence et la validité de l'application installée sont **prouvées**.
- **Sources** :
  - Recherche dans `/home/*/Téléchargements`, `/home/*/Downloads` (extensible de façon configurable) des fichiers `*.AppImage` et `*.deb` (`followlinks=False`).
  - Vérification de l'installation cible :
    - Pour `.AppImage` : vérification d'existence, lisibilité et permission d'exécution du binaire attendu dans `/opt/github-copilot/`, `/opt/Vibe/` (ou chemin `.desktop` référencé dans `/usr/share/applications/`).
    - Pour `.deb` : extraction sécurisée des métadonnées (`dpkg-deb -f <fichier> Package Version Architecture`) et comparaison avec `dpkg-query -W -f='${Status}\t${Version}' <Package>`.
  - Calcul d'empreinte **SHA-256** (lecture bornée, ex. taille max 2 GB) pour détecter aussi les copies strictement identiques d'un même installateur dans `Téléchargements`/`Downloads` (ex. `app.AppImage` et `app (1).AppImage`).
- **Critères de décision** :
  - `DUPLICATE_CONFIRMED` : application installée et version installée ≥ version de l'installateur (ou SHA-256 identique). Éligible au profil `ÉQUILIBRÉ`.
  - `OUTDATED_INSTALLER` : version installée > version du `.deb` téléchargé. Éligible avec mention explicite.
  - `UNVERIFIED_INSTALL` : cible `/opt` absente ou paquet non installé. **Non éligible** à la pré-sélection automatique (`risk=ATTENTION`, condition non satisfaite).
  - `NEWER_INSTALLER` : l'installateur est plus récent que la version installée. **Non proposé** (potentielle mise à jour en attente).
  - Critère d'âge minimal configurable (ex. 24 h) pour ne pas proposer un fichier tout juste téléchargé.
- **Note de confidentialité** : aucune lecture de contenu hors en-tête `.deb` et hash ; aucun fichier personnel hors dossiers de téléchargement ciblés.

---

### 6.5 Analyse des dépendances APT (`apt_dependency_detector`)

- **Objectif** : dépasser la liste statique `gnome_dependent_packages` pour évaluer les conséquences réelles sur Debian 13 (Trixie).
- **Sources** :
  - Réutilisation des diagnostics L2 `apt.meta_packages`, `apt.broken_packages`, `apt.pending_updates`.
  - `apt-get remove --simulate <pkg>` pour chaque règle APT candidate (avec déduplication / cache en mémoire sur la durée d'un scan).
  - `apt-cache rdepends --installed <pkg>` pour expliquer **quels paquets installés** retiennent une cible (y compris dépendances inverses non-GNOME).
  - Résolution dynamique des paquets `libmutter-*` installés pour renforcer la liste de protection face aux transitions ABI Debian 13.
- **Logique de blocage à deux niveaux** :
  1. **Niveau 1 (méta-paquets GNOME)** : comportement existant conservé (`meta_detector`) lorsque `gnome_minimal.enabled == False`.
  2. **Niveau 2 (simulation dynamique)** : pour tout paquet `p` proposé, analyse complète de la sortie `Remv ...` de `apt-get remove --simulate`:
     - Si la suppression en cascade touche un paquet de `protected_packages`, `GNOME_CRITICAL_PACKAGES` ou `libmutter-*` → règle marquée **`BLOQUÉ`** avec la chaîne de dépendance précise.
     - Si la suppression touche des paquets supplémentaires non demandés (cascade > 1 paquet) → règle conservée en `ATTENTION`, liste exacte des paquets impactés jointe à `consequences`, et `cascade_count` affiché.
     - Si `apt-get remove --simulate` indique que `locales-all` serait retiré alors que `locales` n'est pas installé → avertissement bloquant hors ligne tant que le remplacement n'est pas confirmé réalisable.
     - Si `apt.broken_packages` est non vide → gel préventif de toutes les règles APT (`BLOQUÉ` temporaire : « État APT incohérent, réparer avant nettoyage »).

---

### 6.6 Détection des répertoires volumineux (`large_dir_detector`)

- **Objectif** : identifier les foyers de consommation disque imprévus (ex. gros dépôts, images conteneurs, dumps, logs applicatifs, venv oubliés) sans jamais proposer leur suppression automatique.
- **Sources** :
  - Réutilisation encadrée de `scanner/disk_scanner.py` (déjà basé sur `st_blocks * 512`, `followlinks=False`, budgets de temps/nœuds/profondeur).
  - Complété par les points de montage et alertes seuils issus du diagnostic L2 `storage.disk_usage`.
- **Classification stricte à 3 classes (priorité absolue à `PROTÉGÉ`)** :
  1. **`PROTÉGÉ`** : correspond à `protected_paths` ou répertoires système critiques (`/etc`, `/boot`, `/usr`, `/lib`, `/proc`, `/sys`, `/dev`, `/run`, `/var/lib/dpkg`). Affichage informatif uniquement, cadenas explicite.
  2. **`NETTOYABLE`** : correspond à une règle connue et non bloquée (`cache-*`, `/var/cache/apt/archives`, `journal`). Renvoie directement vers l'`id` de règle correspondant pour éviter tout doublon d'action.
  3. **`NEUTRE`** : tout autre dossier volumineux dépassant le seuil (ex. ≥ 250 MB dans `/home/*` ou ≥ 500 MB dans `/var`,configurable). **Jamais** pré-sélectionnable dans un profil ; affiché comme piste d'investigation manuelle.
- **Limites et performances** :
  - Profondeur maximale bornée (ex. 4 niveaux depuis la racine scannée).
  - Budget de nœuds (`max_entries`, ex. 50 000) et timeout strict (ex. 10 s), avec drapeau `truncated=True` explicite si atteint.
  - Non-traversée de systèmes de fichiers distincts (`st_dev`) pour éviter de scanner des montages réseau (NFS/SMB/FUSE).

---

### 6.7 Estimation des gains réels (`size_estimator`)

- **Objectif** : remplacer les chaînes figées de `rules.yaml` par une estimation honnête, dédupliquée, typée par niveau de confiance, et vérifiée après exécution.
- **Méthode par type d'action** :

| Type d'action | Source de mesure | Niveau de confiance | Précautions |
| --- | --- | --- | --- |
| `file`, `dir`, `duplicate_apps` | `os.lstat().st_blocks * 512` (usage disque réel) | `EXACT` | `followlinks=False` ; déduplication par `(st_dev, st_ino)` (liens durs) ; budget d'entrées et timeout |
| `apt`, `gnome_minimal`, `apt-autoremove` | Parsing `apt-get ... --simulate` + somme `dpkg-query` `Installed-Size` (en KiB × 1024) des paquets retirés | `SIMULATED` | Ne compte **que** les paquets qui seront effectivement retirés (hors paquets conservés) |
| `kernel` | Somme `Installed-Size` des `linux-image-*` + `linux-headers-*` + `linux-modules-*` retenus pour suppression | `SIMULATED` | Distingue la libération sur `/` et sur `/boot` si `/boot` est une partition séparée |
| `apt-clean` | Taille disque réelle de `/var/cache/apt/archives` (hors sous-dossier `lock` et `partial` si verrouillé) | `EXACT` | Exclut le fichier `lock` |
| `apt-lists` | Taille disque réelle de `/var/lib/apt/lists` (hors `lock`/`partial`) | `EXACT` | Mentionne qu'une part sera réoccupée au prochain `apt update` |
| `journal` | `journalctl --disk-usage` (et si possible comparaison avec la cible `--vacuum-time=7d`) | `ESTIMATED` | Fourchette `[min_bytes, max_bytes]` (la rotation conserve les journaux actifs et récents) |
| `desktop` | `0` | `EXACT` | Opération non destructive |
| Échec collecte / timeout | Valeur de repli `rules.yaml` (`min=0, max=0`) | `STATIC` ou `UNKNOWN` | **Jamais** présentée comme une mesure réelle |

- **Déduplication inter-règles (éviter le double comptage)** :
  - Si deux règles ciblent des chemins qui se chevauchent (ex. un cache parent et un sous-cache, ou `user-npm-global` et `cache-npm` sur des liens durs), le total du plan maintient un ensemble global `seen_inodes: set[tuple[int, int]]` pour que le gain affiché du plan ne surestime jamais la réalité.
  - Les estimations `apt-autoremove` calculées *après* un retrait de paquets ou `gnome-minimal` doivent être présentées comme une **fourchette** (`min_bytes` sans cascade, `max_bytes` avec cascade potentielle).
- **Mesure avant / après exécution (boucle de rétroaction)** :
  - Avant `apply.execute` et après exécution, le worker enregistre `statvfs(mount).f_bavail * f_frsize` pour chaque point de montage concerné (`/`, `/home`, `/var`, `/boot`).
  - L'historique consigne `estimated_bytes` (prévu), `confidence`, et `actual_reclaimed_bytes` (constaté) afin d'ajuster progressivement la qualité des estimations et d'informer honnêtement l'utilisateur en cas d'écart (ex. fichiers ouverts encore tenus par un processus, blocs libérés en différé sur ext4/btrfs).

---

## 7. Flux d'orchestration cible

```text
  [Diagnostics L2 (lecture seule)]
     storage / apt / kernel / logs / security
                    │
                    ▼
  [Analyse intelligente L3 (lecture seule)]
     7 détecteurs (§6.1 → §6.7)
     - cache_detector
     - kernel_detector
     - orphan_detector
     - duplicate_detector
     - apt_dependency_detector
     - large_dir_detector
     - size_estimator (déduplication inodes & Installed-Size)
                    │
                    ▼
  [Résolution de profil + protections immuables]
     Profil choisi ∈ {PRUDENT, ÉQUILIBRÉ, AVANCÉ}
     + rules.yaml (v1 ou v2)
     + merge_immutable_protections()
     ⇒ Règles BLOQUÉ / opt-in JAMAIS sélectionnées
                    │
                    ▼
  [Simulation obligatoire — IPC apply.dry_run]
     Plan détaillé : règles retenues, gains estimés + confiance,
     conséquences, cascades APT, alertes redémarrage / processus actif
     ⇒ Émission du plan_token HMAC à usage unique
                    │
                    ▼
  [Validation explicite utilisateur]
     Cases décochables + confirmation irréversible
                    │
                    ▼
  [Exécution worker — IPC apply.execute]
     Verrou exclusif → snapshot dpkg bloquant → exécution
     → mesure réelle statvfs avant/après → journalisation
```

---

## 8. Impacts IPC, API et CLI (prévisionnels)

Aucune rupture sur les opérations IPC v1.0 (`L1.2`) ni sur les routes diagnostics (`L2.3`). Les ajouts seront strictement additifs et versionnés :

- **Worker IPC (futur)** :
  - `analysis.run` : exécute les détecteurs nécessitant des privilèges (lecture `/var/cache/apt/archives`, `/var/lib/apt/lists`, `journalctl --disk-usage`, `dpkg-query` complet, `/home/*` multi-utilisateurs). Strictement en lecture seule.
  - `plan.build` : produit un plan à partir d'un `profile` (`PRUDENT | ÉQUILIBRÉ | AVANCÉ`) et des surcharges utilisateur explicites, en réappliquant les protections immuables côté worker.
  - Extension non cassante de `apply.dry_run` pour retourner les champs `estimation` (`confidence`, `min_bytes`, `max_bytes`), `consequences`, `protection_conditions` et `warnings`, et de `apply.execute` pour inclure `actual_reclaimed_bytes`.
- **API Web (future)** :
  - `GET /api/profiles` : description des 3 profils et synthèse du gain potentiel estimé par profil (filtrée de toute donnée sensible).
  - `POST /api/plan` : construction d'un plan simulé pour un profil donné (protégée par authentification locale + CSRF + rate limiting).
  - `GET /api/analysis/{detector}` : résultats détaillés en lecture seule (caches, doublons, orphelins, noyaux, gros dossiers).
- **CLI (future)** :
  - `deb-slim analyze [--detector ...] [--json]` : exécution lecture seule des détecteurs.
  - `deb-slim plan --profile prudent|equilibre|avance [--json]` : affiche le plan et les gains estimés sans rien modifier.
  - Compatibilité préservée sur `deb-slim scan`, `deb-slim apply --dry-run`, `deb-slim diagnose`.
- **Confidentialité** : aucun contenu de fichier personnel, aucune variable d'environnement, aucun token ni secret n'est retourné par les détecteurs ni par les API d'analyse.

---

## 9. Stratégie de migration incrémentale

Pour limiter les risques et valider chaque brique indépendamment :

| Étape | Contenu | Critère de validation |
| --- | --- | --- |
| **L3.2 — Analyseurs & estimation** | Création de `deb_slim/analysis/` (7 détecteurs en lecture seule + `size_estimator` basé sur `st_blocks * 512` et `dpkg --compare-versions`), consommation des diagnostics L2, tests unitaires avec mocks et intégration Debian 13. | Aucun effet de bord ; 100 % des tests L0–L2 restent verts ; `bytes` réels mesurés pour APT/noyaux/journal. |
| **L3.3 — Profils & schéma enrichi** | Enrichissement rétrocompatible de `rules_engine.py` (profils `PRUDENT`/`ÉQUILIBRÉ`/`AVANCÉ`, table de métadonnées v1→v2, `consequences`, `protection_conditions`, `requires_simulation`, reclassement `vibe-history`, `desktop-db`, blocage dynamique `libmutter-*`). | Chargement inchangé de `rules.yaml` v1 ; tests prouvant qu'aucun profil ne sélectionne jamais une règle `BLOQUÉ` ni `gnome-minimal`. |
| **L3.4 — Intégration IPC, API, CLI & UI** | Exposition worker `analysis.run` / `plan.build`, mesure réelle avant/après `statvfs` dans `executor.py`, routes `/api/profiles`, `/api/plan`, `/api/analysis/*`, commandes CLI `analyze` / `plan`, mise à jour documentaire et intégration progressive à l'interface web. | Parcours complet `analyse → profil → simulation → snapshot → exécution` validé ; écart estimé/réel journalisé. |

---

## 10. Plan de tests cible (pour L3.2 → L3.4)

1. **Rétrocompatibilité `rules.yaml` v1** : charger le fichier existant sans modification et vérifier que les 52 identifiants, les protections par défaut et `enabled=False` sont préservés.
2. **Inviolabilité des profils** :
   - Vérifier que `PRUDENT`, `ÉQUILIBRÉ` et `AVANCÉ` ne sélectionnent **jamais** une règle `BLOQUÉ`, un chemin protégé, un paquet critique (y compris `libmutter-16-0` simulé), ni `gnome-minimal`.
   - Vérifier que `vibe-history` est absent de `PRUDENT` et `ÉQUILIBRÉ`.
   - Vérifier que `dup-*` est exclu tant que la présence cible `/opt` ou `dpkg` n'est pas prouvée.
   - Vérifier qu'une règle personnalisée v1 inconnue reçoit `profiles=[]` et `requires_simulation=True`.
3. **Sécurité des détecteurs** :
   - Liens symboliques pointant vers `~/.ssh` ou `/etc` ignorés (`followlinks=False`).
   - Absence totale d'appel `shell=True` et respect strict des timeouts.
   - Gel automatique des règles APT si `apt.broken_packages` est non vide.
   - Conservation systématique du noyau actif et d'au moins un noyau de secours (et `SKIPPED` si ≤ 2 noyaux installés ou `uname -r` invalide).
   - Comparaison exacte de versions Debian (`dpkg --compare-versions`, ex. `6.12.9-1` vs `6.12.10-1`, `~rc1`).
4. **Fiabilité des estimations** :
   - Mesure en `st_blocks * 512` (gestion des fichiers creux).
   - Déduplication des liens durs `(st_dev, st_ino)` et des chemins parents/enfants.
   - Parsing fidèle des sorties `apt-get remove --simulate` et `apt-get autoremove --simulate` (locales FR/EN via `LC_ALL=C`).
   - Repli propre en `UNKNOWN` / `STATIC` en cas d'erreur de collecte (jamais de fausse mesure `0 B` présentée comme `EXACT`).
5. **Non-régression IPC & exécution** :
   - Un appel `apply.execute` sans simulation préalable ou avec `plan_token` expiré reste refusé.
   - Un échec de snapshot `dpkg` bloque toujours l'exécution.
   - Aucune route web ne peut contourner le worker pour exécuter une analyse privilégiée ou un nettoyage.
6. **Intégration Debian 13 (Trixie)** : vérification des transitions ABI (`libmutter-*`), des sorties `dpkg-query`/`apt-get`/`journalctl` réelles, des permissions multi-utilisateurs et du calcul avant/après `statvfs`.
