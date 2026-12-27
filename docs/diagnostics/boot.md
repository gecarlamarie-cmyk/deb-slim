# Diagnostic `boot`

Sous-module : `deb_slim.diagnostics.boot` (`run_boot_diagnostics(timeout=10.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `boot.system_state` | État global de `systemd` (`running`, `degraded`, `starting`, etc.). | `systemctl is-system-running` | `running` : `OK`/`INFO` ; `degraded`/`starting`/`initializing` : `WARNING`/`WARNING` ; autre état connu : `FAIL`/`CRITICAL` | Oui (`MANUAL`) |
| `boot.startup_time` | Répartition firmware/loader/kernel/initrd/userspace et temps total. | `systemd-analyze time` | `> 180s` : `FAIL`/`CRITICAL` ; `> 60s` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `boot.slow_units` | Top 20 des unités les plus longues à démarrer. | `systemd-analyze blame --no-pager` | Plus lente `>= 45s` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `boot.critical_chain` | Extrait borné (30 lignes) de la chaîne critique de démarrage. | `systemd-analyze critical-chain --no-pager` | `OK`/`INFO` | Non (`NONE`) |

## Limites

- Dans un conteneur sans PID 1 `systemd`, ces quatre contrôles sont explicitement retournés en `UNAVAILABLE` ou `ERROR` (incomplets).
