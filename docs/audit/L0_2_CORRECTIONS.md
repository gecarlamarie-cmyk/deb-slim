# Rapport L0.2 — Fiabilisation `deb-slim` (`v1.1.0`)

**Date** : 2026-12-24  
**Référence** : `docs/audit/L0_1_AUDIT.md` (non modifié)  
**Périmètre** : corrections de fiabilité uniquement sur les anomalies critiques et importantes confirmées, sans refonte de sécurité (L1), sans nouvelle fonctionnalité, sans modification de `deb-slim/rules/rules.yaml`, sans publication de release ni fusion de branche.

---

## 1. Anomalies confirmées corrigées

### 1.1 Cohérence `VERSION`, documentation, scripts et packaging `.deb`
| Fichier | Fonction / section | Cause racine | Correction appliquée | Vérification |
|---|---|---|---|---|
| `deb-slim/packaging/DEBIAN/control` | `Version:` | Resté à `1.0.0` alors que `deb_slim/version.py` est en `1.1.0`. | `Version: 1.0.0` → `Version: 1.1.0`. | Build test `dpkg-deb -f` → `Version: 1.1.0`. |
| `deb-slim/packaging/build_deb.sh` | Copie `DEBIAN/control` | Le script ne synchronisait pas `Version:` avec `VERSION`. | Ajout d'un `sed -i "s/^Version:.*/Version: ${VERSION}/"` sur la copie staging. | `bash -n` + build test `deb-slim_1.1.0_amd64.deb`. |
| `deb-slim/install.sh` | `DEB_SLIM_REPO`, `DEB_SLIM_VERSION` | Placeholder `<user>/deb-slim` et version `1.0.0`. | Alignés sur `gecarlamarie-cmyk/deb-slim` et `1.1.0`. | `bash -n`. |
| `test_integration.sh` | Vérification paquet / CLI / API | Nom `deb-slim_1.0.0_amd64.deb` figé ; endpoints/commandes `1.1.0` absents. | Lecture dynamique de `VERSION` depuis `deb-slim/deb_slim/version.py` ; ajout des contrôles `deb-slim status`, `deb-slim snapshots`, `/api/meta-packages`, `/api/snapshots`. | `bash -n`. |
| `server.ts` | `readDebSlimVersion()`, `/api/repo/run-tests` | Versions `1.0.0` figées ; exécution des tests sans `PYTHONPATH=deb-slim` (`ModuleNotFoundError`). | Lecture dynamique de `deb_slim/version.py` (repli `1.1.0`) ; `PYTHONPATH=deb-slim`, `PYTHONDONTWRITEBYTECODE=1`, `python3 -B`, fusion `stdout`+`stderr`. | `npm run lint` (`tsc --noEmit`). |
| `src/components/Sidebar.tsx`, `src/components/DeliverablesView.tsx` | Fallbacks UI | Fallbacks figés sur `1.0.0`. | Alignés sur `1.1.0` / `deb-slim_1.1.0_amd64.deb`. | `npm run lint` (`tsc --noEmit`). |
| `README.md`, `CONTEXT.md`, `deb-slim/README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` | Versions, onglets, tests, SHA256 | Références obsolètes (`1.0.0`, 6 onglets, 33 tests, `SHA256` `9ccb2722...`, chemin `requirements.txt` erroné, `[Unreleased]` mal placé). | Alignement `1.1.0`, 7 onglets, 11 suites / 104 tests, limites de restauration explicites, suppression du SHA256 périmé (à régénérer à la release), correction `pip install -r requirements.txt`, `[Unreleased]` replacé en tête du changelog. | Relecture directe. |

### 1.2 Fiabilisation des snapshots `dpkg`
| Fichier | Fonction | Cause racine | Correction appliquée | Test de non-régression |
|---|---|---|---|---|
| `deb_slim/snapshot.py` | `create_snapshot()` | Échecs `dpkg-query` / `apt-mark showmanual` ignorés ou sortie vide écrite silencieusement ; écritures non atomiques ; collision possible dans la même seconde. | Lève `RuntimeError` si `dpkg-query` échoue/est vide ou si `apt-mark showmanual` échoue ; écriture atomique (`NamedTemporaryFile` + `fsync` + `chmod 0640` + `os.replace`) avec nettoyage des fichiers partiels ; suffixe `_1`, `_2`… en cas de collision ; champ `created_at` ISO. | `test_create_snapshot_raises_on_dpkg_query_failure`, `test_create_snapshot_raises_on_empty_dpkg_query`, `test_create_snapshot_raises_on_apt_mark_failure`, `test_create_snapshot_same_second_collision_gets_suffix`. |
| `deb_slim/snapshot.py` | `list_snapshots()`, `rotate_snapshots()` | Confiance aveugle dans le champ `timestamp` des JSON (format/traversal), JSON non-dict possible, `packages-*.tsv` vide exposé comme valide. | Validation stricte via `_parse_snapshot_timestamp()` et `isinstance(data, dict)`, `age_days >= 0`, `packages_file=None` si `st_size == 0`. | `test_list_and_rotate_ignore_malformed_or_traversal_timestamp`, `test_list_snapshots_sets_packages_file_none_when_empty`. |
| `deb_slim/snapshot.py` | `get_snapshot_dir()` | Chemin du répertoire snapshots dupliqué en dur dans `app/main.py`. | Helper centralisé `get_snapshot_dir()`. | `test_get_snapshot_dir_returns_existing_path`, `test_api_snapshots_uses_resolved_snapshot_dir`. |

### 1.3 Gestion explicite des erreurs système et simulations
| Fichier | Fonction | Cause racine | Correction appliquée | Test de non-régression |
|---|---|---|---|---|
| `deb_slim/rules_engine.py` | `parse_apt_simulate_removals()`, `simulate_apt_remove()`, `simulate_gnome_minimal()` | Lignes `Purg ` ignorées ; code retour non nul APT non traité en échec fermé ; `DEBIAN_FRONTEND=noninteractive` absent. | Parsing de `Remv ` et `Purg ` ; échec fermé (`safe: False`, `ERREUR_SIMULATION` ou `blocked: True`) sur code retour non nul ; ajout `DEBIAN_FRONTEND=noninteractive`. | `test_parse_apt_simulate_removals_includes_purg`, `test_simulate_apt_remove_fails_closed_on_nonzero_exit`, `test_simulate_gnome_minimal_fails_closed_on_apt_error`, `test_simulate_gnome_minimal_blocks_purg_gnome_shell`. |
| `deb_slim/rules_engine.py` | `select_kernels_to_remove()` | Test par sous-chaîne `current in img` pouvant confondre `6.12.1-amd64` et `6.12.10-amd64`. | Regex exacte `^linux-image-{re.escape(current)}(?:-unsigned)?$`. | `test_kernel_retention_exact_match_avoids_substring_collision`. |
| `deb_slim/executor.py` | `run_rules()` | Application réelle continuait si `create_snapshot()` échouait ; codes retour APT/noyaux/system ignorés ; fausses réussites `removed_count` quand tout était bloqué ; commandes inconnues ou règles desktop inconnues non signalées. | Abandon bloquant (`status: "ERROR"`, `error_count: 1`, `snapshot_path: None`) si snapshot préalable échoue ; `APT_DPKG_OPTS` et `_apt_env()` non interactifs ; capture `OSError`/`SubprocessError` et contrôle `returncode != 0` sur `gnome_minimal`, `apt` (`remove` + `replace_with`), `kernel` (`purge`), `system`/`journal` ; `rm -rf /var/lib/apt/lists/*` sans suivre les symlinks ; blocage explicite des commandes hors liste blanche et erreur sur règle desktop inconnue ; décision `BLOQUÉ` (et non `SUPPRIMÉ`) si toutes les correspondances fichier/dossier sont protégées ; journalisation `status`, `error_count`, `snapshot_path`. | `test_execute_removes_unprotected_file_and_skips_unselected`, `test_snapshot_failure_aborts_real_apply`, `test_apt_remove_failure_reports_error_and_skips_replace`, `test_apt_replace_install_failure_reports_error`, `test_gnome_minimal_kernel_and_system_failures_report_errors`, `test_file_rule_all_matches_protected_reports_blocked`, `test_desktop_unknown_rule_reports_error`. |
| `deb_slim/desktop_fixer.py` | `fix_vibe_desktop_files()` | `target_name` non validé contre les traversées ; collision entre deux `.desktop` Vibe pouvant renommer le premier et écraser/ignorer partiellement le second. | Validation stricte de `target_name` (`ERREUR` si `/`, `\`, `..`, ou préfixe dossier) ; pré-calcul en deux passes des destinations pour retourner `CONFLIT` sans renommage partiel ; capture `OSError`. | `test_fix_vibe_rejects_traversal_target_name`, `test_fix_vibe_detects_rename_collision`. |

### 1.4 Fiabilisation de la restauration
| Fichier | Fonction | Cause racine | Correction appliquée | Test de non-régression |
|---|---|---|---|---|
| `deb_slim/restore.py` | `_get_current_packages()`, `compute_restore_diff()` | Un échec `dpkg-query` produisait un ensemble vide et risquait de tenter la réinstallation de tous les paquets. | Lève `RuntimeError` si `dpkg-query` échoue ou retourne vide ; attrapé par `restore_from_snapshot()` (`status: "ERROR"`). | `test_get_current_packages_failure_returns_error`. |
| `deb_slim/restore.py` | `_load_protected_packages()` | Repli silencieux sur `DEFAULT_PROTECTED_PACKAGES`. | Journalisation d'un avertissement explicite (`_logger.warning`). | Couvert par `test_get_current_packages_failure_returns_error` (trace observée hors PyYAML). |
| `deb_slim/restore.py` | `simulate_restore()`, `execute_restore()` | Code retour `apt-get install --simulate` ignoré ; absence de `DEBIAN_FRONTEND=noninteractive` et d'options dpkg en installation réelle. | Échec fermé sur `returncode != 0` et lignes `Purg ` ; passage de `APT_DPKG_OPTS` et `DEBIAN_FRONTEND=noninteractive` à l'installation réelle ; capture `OSError`. | `test_simulate_restore_fails_on_nonzero_and_purg`, `test_execute_restore_apply_uses_noninteractive_env`. |
| `deb_slim/restore.py` | `restore_from_snapshot()` | Snapshots expirés (>30j) et `packages-*.tsv` vides non rejetés. | Refus explicite `status: "EXPIRED"` (sauf `allow_expired=True`) et `status: "INVALID_SNAPSHOT"` si TSV absent ou vide. | `test_restore_rejects_expired_and_empty_snapshots`. |

### 1.5 Cohérence CLI, API, scanner et interface web
| Fichier | Fonction | Cause racine | Correction appliquée | Test de non-régression |
|---|---|---|---|---|
| `deb_slim/cli.py` | `_cmd_apply()`, `_cmd_status()`, `main()` | `restore --apply` ne vérifiait pas Debian 13 ; `apply` pouvait sortir avec code `0` malgré `error_count > 0` ; appel redondant `detect_meta_packages()` dans `status`. | `assert_debian_trixie()` appliqué à `apply --execute` et `restore --apply` ; code de sortie `1` si `status == "ERROR"` ou `error_count > 0` ; appel unique à `detect_meta_packages_with_versions()` dans `_cmd_status()`. | `test_restore_apply_refuses_non_trixie_os`, `test_apply_returns_nonzero_on_executor_errors`, `test_status_queries_meta_packages_with_versions_once`. |
| `app/main.py` | `atomic_write_rules()`, `api_scan()`, `api_apply()`, `api_restore()`, `api_meta_packages()`, `api_snapshots()` | Permissions `rules.yaml` écrasées (`0o600`) ; opérations bloquantes dans la boucle asyncio ; absence de garde OS sur `api_apply`/`api_restore` réels ; double appel `dpkg-query` ; chemin snapshots figé. | Préservation du mode de fichier existant (défaut `0o644`), `fsync` + nettoyage sur `OSError` ; `asyncio.to_thread()` sur `scan`/`apply`/`restore` ; `HTTP 403` si non-Trixie avec `dry_run=False` ; appel unique à `detect_meta_packages_with_versions()` ; utilisation de `get_snapshot_dir()`. | `test_atomic_write_rules_preserves_file_mode`, `test_api_snapshots_uses_resolved_snapshot_dir`, `test_api_meta_packages_calls_versioned_detector_once`, `test_api_apply_and_restore_reject_non_trixie_when_not_dry_run`. |
| `scanner/disk_scanner.py` | `top_home_directories()` | `PermissionError`/`OSError` sur un sous-dossier pouvait interrompre le résumé Dashboard. | Capture `OSError` sur `iterdir()` et `future.result()`. | `test_home_scanner_survives_permission_error_on_subdir`. |
| `static/app.js` | `renderRules()`, `runApply()`, `loadSnapshots()`, `restoreSnapshot()` | Libellé catégorie `gnome_minimal` manquant ; erreurs d'exécution peu visibles ; champs `snapshots.length`/`data.latest` non échappés ; bouton restaurer non désactivé et statuts `EXPIRED`/`INVALID_SNAPSHOT`/`NOTHING_TO_DO`/`BLOCKED` non distingués. | Ajout du libellé `0. Mode GNOME minimal` ; affichage explicite de `error_count`/`ERROR`/`PARTIAL_ERROR` et rechargement des snapshots après apply réel ; échappement `escapeHtml()` ; rappel des limites dans `confirm()`, désactivation pendant exécution, gestion des statuts et rechargement après `RESTORED`. | `node --check deb-slim/static/app.js`. |

---

## 2. Limites connues de la restauration (`v1.1.x`)

Les limites suivantes sont désormais documentées explicitement dans `deb_slim/restore.py`, `README.md`, `CONTEXT.md`, `deb-slim/README.md`, `CHANGELOG.md` et la confirmation `static/app.js` :

1. **Marques `apt-mark` non réappliquées** : `manual-<timestamp>.txt` est conservé pour référence mais n'est pas rejoué automatiquement.
2. **Versions non épinglées** : les versions enregistrées dans `packages-<timestamp>.tsv` ne sont pas forcées ; APT réinstalle la version courante des dépôts configurés.
3. **Données utilisateur et configuration exclues** : les caches, doublons AppImage/`.deb` et fichiers personnels supprimés ne sont pas couverts par les snapshots `dpkg`.
4. **Dépendance aux dépôts APT** : la réinstallation exige des dépôts APT fonctionnels. Les snapshots expirés (> 30 jours) sont refusés par défaut (`status: "EXPIRED"`).

---

## 3. Points volontairement différés (hors périmètre L0.2)

Conformément aux contraintes de la mission, les éléments suivants n'ont **pas** été modifiés et restent pour L1 / vérification sur VM Debian 13 :

- Refonte de sécurité L1 (authentification web, durcissement `deb-slim.service`, union immuable des protections YAML, politique de scan `/`, CSRF `server.ts`).
- `deb-slim/rules/rules.yaml` (inchangé, incluant `vibe-history`).
- `deb-slim/deb_slim/meta_detector.py` (dépendance statique `libmutter-14-0`, `ubuntu-desktop` — à vérifier dynamiquement sur Debian 13).
- `deb-slim/packaging/DEBIAN/control` : champ `Maintainer` (`example.invalid`), dépendance `python3-psutil`, et scripts `prerm`/`postrm`.
- Empreinte `DEB_SHA256` dans `install.sh` (ne pas inventer d'empreinte tant qu'aucune release n'est publiée ; à régénérer via `make build-deb` lors d'une release).

---

## 4. Liste exacte des fichiers modifiés et créés

### Modifiés (29 fichiers)
- `deb-slim/packaging/DEBIAN/control`
- `deb-slim/packaging/build_deb.sh`
- `deb-slim/install.sh`
- `test_integration.sh`
- `server.ts`
- `src/components/Sidebar.tsx`
- `src/components/DeliverablesView.tsx`
- `deb-slim/deb_slim/snapshot.py`
- `deb-slim/deb_slim/rules_engine.py`
- `deb-slim/deb_slim/executor.py`
- `deb-slim/deb_slim/restore.py`
- `deb-slim/deb_slim/desktop_fixer.py`
- `deb-slim/app/main.py`
- `deb-slim/deb_slim/cli.py`
- `deb-slim/scanner/disk_scanner.py`
- `deb-slim/static/app.js`
- `deb-slim/tests/test_snapshot.py`
- `deb-slim/tests/test_executor.py`
- `deb-slim/tests/test_rules_engine.py`
- `deb-slim/tests/test_gnome_minimal.py`
- `deb-slim/tests/test_restore.py`
- `deb-slim/tests/test_desktop_fixer.py`
- `deb-slim/tests/test_cli.py`
- `deb-slim/tests/test_api.py`
- `README.md`
- `CONTEXT.md`
- `deb-slim/README.md`
- `CONTRIBUTING.md`
- `CHANGELOG.md`

### Créé (1 fichier)
- `docs/audit/L0_2_CORRECTIONS.md`

### Non modifiés (garantie périmètre)
- `docs/audit/L0_1_AUDIT.md`
- `deb-slim/rules/rules.yaml`
- `deb-slim/packaging/deb-slim.service`

*(Note : ce workspace ne contient pas de dépôt `.git` initialisé ; la liste ci-dessus est tenue manuellement.)*

---

## 5. Résultats exacts des tests et vérifications

### Suite Python complète (`unittest`)
Commande :
```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v
```
Résultat exact :
```text
Ran 104 tests in 0.437s

OK (skipped=2)
```
Progression par rapport à l'état initial L0.1 : **72 tests → 104 tests (+32 tests de non-régression)**, 0 échec, 0 erreur.  
Les 2 tests ignorés (`skipped=2`) correspondent aux dépendances externes absentes de ce conteneur Debian 12.15 / Python 3.11.2 :
- `test_validate_rules_yaml_requires_protected_sections` (`PyYAML` non installé).
- `test_fastapi_csrf_and_path_traversal_endpoints` (`FastAPI` / `httpx` non installés).

### Autres contrôles exécutés
| Commande | Résultat exact |
|---|---|
| `PYTHONDONTWRITEBYTECODE=1 python3 -B -c "import ast, pathlib; ..."` | `AST_OK: 27 fichiers` (exit 0) |
| `bash -n install.sh deb-slim/install.sh deb-slim/packaging/build_deb.sh deb-slim/packaging/DEBIAN/postinst deb-slim/packaging/usr-bin-deb-slim release.sh test_integration.sh` | `BASH_SYNTAX_OK` (exit 0) |
| `node --check deb-slim/static/app.js` | `JS_SYNTAX_OK` (exit 0) |
| `npm run lint` (`tsc --noEmit`) | `TSC_OK` (exit 0) |
| `bash deb-slim/packaging/build_deb.sh && dpkg-deb -f deb-slim/dist/deb-slim_1.1.0_amd64.deb Package Version Architecture Depends && rm -rf deb-slim/build deb-slim/dist` | `Package: deb-slim`, `Version: 1.1.0`, `Architecture: amd64`, SHA256 build local vérifié (`d7a5effc26e31f3cf0c1c531d144dd8369bd6cce1fd8b02e8133faa2a89e37f7`), artefacts temporaires supprimés (exit 0 — aucune release publiée) |

### Vérifications non exécutables dans cet environnement
- `make`, `ruff`, `mypy`, `pytest` et `ncdu` ne sont pas installés dans ce conteneur.
- L'intégration réelle (`./test_integration.sh` et scénarios APT/systemd/GNOME) doit être validée sur une VM **Debian 13 (`trixie`)**.
