# Documentation du moteur de diagnostic `deb-slim` (L2.2)

Le moteur `deb_slim.diagnostics` fournit un diagnostic système **strictement en lecture seule** destiné à Debian 13 (`trixie`). Il ne modifie aucun fichier, ne nettoie rien automatiquement, ne lance jamais `apt-get update` et ne lit jamais le contenu des fichiers de secrets (`/etc/shadow`, `/etc/sudoers`, `auth.token`).

## Sous-modules disponibles

| Catégorie | Fichier doc | Contrôles | Timeout module |
| :--- | :--- | :--- | :---: |
| `storage` | [storage.md](storage.md) | 4 (`block_devices`, `disk_usage`, `inodes_usage`, `mount_options`) | 10 s |
| `memory` | [memory.md](memory.md) | 4 (`ram_usage`, `swap_usage`, `pressure_psi`, `oom_events`) | 5 s |
| `cpu` | [cpu.md](cpu.md) | 4 (`info`, `load_average`, `pressure_psi`, `uptime`) | 5 s |
| `boot` | [boot.md](boot.md) | 4 (`system_state`, `startup_time`, `slow_units`, `critical_chain`) | 10 s |
| `apt` | [apt.md](apt.md) | 6 (`broken_packages`, `residual_configs`, `dependency_health`, `pending_updates`, `held_packages`, `meta_packages`) | 15 s |
| `kernel` | [kernel.md](kernel.md) | 4 (`running`, `installed_images`, `reboot_required`, `modules_present`) | 5 s |
| `services` | [services.md](services.md) | 4 (`failed`, `summary`, `deb_slim_health`, `desktop_session`) | 8 s |
| `logs` | [logs.md](logs.md) | 4 (`journal_usage`, `recent_errors`, `var_log_files`, `audit_health`) | 15 s |
| `security` | [security.md](security.md) | 7 (`listening_ports`, `ssh_config`, `firewall_status`, `unattended_upgrades`, `deb_slim_permissions`, `core_files_perms`, `pending_security_updates`) | 10 s |

Total : **41 contrôles** répartis en **9 sous-modules**.

## Interface Python commune

```python
from deb_slim.diagnostics import (
    run_diagnostic,
    run_all_diagnostics,
    get_diagnostic_report,
)

# Un seul sous-module (SubmoduleReport)
storage_report = run_diagnostic("storage")

# Plusieurs ou tous les sous-modules (DiagnosticReport, budget global 60s par défaut)
full_report = run_all_diagnostics(categories=["cpu", "memory", "apt", "security"])

# Dictionnaire JSON strict (sans NaN/Infinity)
payload = get_diagnostic_report(report=full_report)
```

Lorsque `apt` et `security` sont exécutés dans un même `run_all_diagnostics()`, les métriques locales de `apt.pending_updates` sont réutilisées par `security.pending_security_updates` afin d'éviter un second appel `apt-get -s upgrade`.

## Utilisation CLI

```bash
deb-slim diagnose
deb-slim diagnose --json
deb-slim diagnose --category storage,apt
deb-slim diagnose --category cpu --category memory --verbose
```

Codes de retour :
- `0` : rapport généré (y compris si certains contrôles sont en `WARNING`, `FAIL` ou incomplets).
- `2` : catégorie invalide ou vide, ou erreur d'arguments.

## Gravités et statuts incomplets

- **Gravités (`severity`)** : `INFO`, `WARNING`, `CRITICAL`.
- **Statuts (`status`)** : `OK`, `WARNING`, `FAIL`, `UNAVAILABLE`, `TIMEOUT`, `ERROR`.
- Tout contrôle en `UNAVAILABLE`, `TIMEOUT` ou `ERROR` est explicitement marqué `"incomplete": true` et remonté dans `incomplete_checks` au niveau du module et du rapport global. Il n'est jamais présenté comme `OK`.
- Chaque rapport contient `generated_at` (ISO 8601 UTC), chaque contrôle contient `collected_at` (ISO 8601 UTC) et `duration_ms`.

## Rapport de validation

Voir [VALIDATION_REPORT.md](VALIDATION_REPORT.md).
