# Diagnostic `logs`

Sous-module : `deb_slim.diagnostics.logs` (`run_logs_diagnostics(timeout=15.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `logs.journal_usage` | Volume disque consommé par `systemd-journald`. | `journalctl --disk-usage` | `>= 2 GiB` : `WARNING`/`CRITICAL` ; `>= 500 MiB` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`DEB_SLIM_RULE`: `journal_vacuum`) |
| `logs.recent_errors` | Regroupement par unité des entrées `err..emerg` sur 24h (max 200 entrées, top 20 unités). | `journalctl -p err..emerg --since '-24 hours' -n 200 -o json` | Priorité `0..2` ou `>= 50` entrées : `WARNING`/`CRITICAL` ; `>= 1` : `WARNING`/`WARNING` ; `0` : `OK`/`INFO` | Oui (`MANUAL`) |
| `logs.var_log_files` | Parcours borné (2000 fichiers max, `followlinks=False`, `lstat`) sous `/var/log`. | `/var/log` | Fichier `>= 500 MiB` : `WARNING`/`CRITICAL` ; `>= 100 MiB` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `logs.audit_health` | Vérifie présence, lien symbolique et permissions de `/var/log/deb-slim-audit.jsonl` (sans lire le contenu). | `os.lstat` | Lien symbolique ou bits `0o037` actifs : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) si à resserrer |

## Sécurité

- Chaque extrait de message journald est masqué via `redact_text()` (mots de passe, clés privées, jetons `Bearer`, `deb_slim_session=`) et tronqué à 160 caractères.
- Les liens symboliques sous `/var/log` ne sont jamais suivis.
