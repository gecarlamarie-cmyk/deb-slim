# Rapport de validation — Moteur de diagnostic `deb-slim` (L2.2)

Date : 2026-12-24  
Schéma JSON : `1.0`  
Mode : strictement en lecture seule (`read_only: true`)

## 1. Environnement d'exécution

- OS du conteneur de test : Debian `12.15` (`bookworm`)
- Python : `3.11.2` (bibliothèque standard uniquement)
- Note : le test d'intégration complet exigeant Debian 13 (`trixie`) est protégé par `@unittest.skipUnless(is_debian_trixie()[0], ...)` et est donc comptabilisé comme ignoré (`skipped=1`) sur cet hôte. Il s'exécute automatiquement sur une VM Debian 13.

## 2. Résultats exacts de la suite de tests

Commande :
```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v
```

Résultat :
- **157 tests exécutés en 17.319 s**
- **Statut : `OK (skipped=1)`**
  - 132 tests existants (L0.2, L1.2, L1.3) toujours verts
  - 25 nouveaux tests L2.2 (`test_diagnostics.py` et `test_diagnostics_integration.py`)
  - 1 test ignoré : `test_full_diagnostics_on_debian_13` (réservé à Debian 13 `trixie`)

Couverture ajoutée :
- Masquage des secrets (`redaction.py`) : clés privées PEM, `Bearer`, `password`/`secret`/`token`/`api_key`/`cookie`, `deb_slim_session=`, caractères de contrôle et troncature.
- Exécution bornée (`exec_utils.py`) : rejet commande vide et octet nul, commande absente (`UNAVAILABLE`), timeout avec arrêt forcé (`TIMEOUT`), code retour non nul (`ERROR`), troncature bornée, `shell=False` forcé, lecture bornée de fichiers.
- Tests unitaires avec mocks pour les 9 sous-modules : `storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`.
- Orchestrateur (`runner.py`) : validation de catégorie, capture des exceptions inattendues en `ERROR`, budget de délai global (`TIMEOUT` sur modules restants), réutilisation `apt.pending_updates` -> `security.pending_security_updates`, sérialisation JSON stricte (`allow_nan=False`).
- CLI `deb-slim diagnose` : `--json`, `--category` (répétable et séparé par virgules), `--verbose`, rejet de catégorie invalide (`EXIT=2`).
- Analyse statique AST de sécurité sur `deb_slim/diagnostics/*.py` : aucun `shell=True`, aucun appel destructeur (`system`, `popen`, `unlink`, `remove`, `rmdir`, `rmtree`, `chmod`, `chown`), aucun `open()` en écriture, aucune sous-commande mutatrice `apt`/`systemctl`/`dpkg` ni `apt-get update`.

## 3. Vérification syntaxique (AST)

```text
AST OK: 50 files
```

## 4. Tests réels en lecture seule (smoke tests)

1. `deb-slim diagnose --category cpu,memory,storage --json` :
   - `schema_version`: `"1.0"`
   - `read_only`: `true`
   - `os_supported`: `false` (`os_detail`: `"12.15"`)
   - `overall_status`: `"WARNING"`, `highest_severity`: `"WARNING"`
   - `incomplete`: `true` (`cpu.pressure_psi`, `memory.pressure_psi`, `memory.oom_events` marqués `UNAVAILABLE`)
   - `summary`: `total_checks=12`, `ok=8`, `warning=1`, `fail=0`, `unavailable=3`, `timeout=0`, `error=0`, `incomplete=3`
   - Code retour : `0`
2. `deb-slim diagnose --category cpu --verbose` :
   - Affichage détaillé des sources, horodatages ISO UTC, métriques JSON et métadonnées de remédiation.
   - Code retour : `0`
3. `deb-slim diagnose --category invalid` :
   - Message d'erreur listant les 9 catégories valides sur `stderr`.
   - Code retour : `2`

## 5. Règles de sécurité respectées

- `deb-slim/rules/rules.yaml` **non modifié**.
- Aucun effet de bord ni nettoyage automatique.
- Aucun accès réseau (`apt-get update` interdit).
- Aucune lecture de contenu des fichiers de secrets (`/etc/shadow`, `/etc/sudoers`, `auth.token`, `web-auth.hash`).
- Vérification complète sur VM Debian 13 (`trixie`) avec `systemd` actif recommandée pour valider `boot`, `services` et les contrôles PSI/journald en conditions réelles.
