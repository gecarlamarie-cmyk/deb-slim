# Diagnostic `memory`

Sous-module : `deb_slim.diagnostics.memory` (`run_memory_diagnostics(timeout=5.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `memory.ram_usage` | Mémoire vive totale, utilisée, buffers, cache et `MemAvailable`. | `/proc/meminfo` | `MemAvailable < 4%` : `FAIL`/`CRITICAL` ; `< 15%` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `memory.swap_usage` | Taille, utilisation et périphériques swap actifs (max 16). | `/proc/meminfo` + `/proc/swaps` | Swap `== 0` : `WARNING`/`WARNING` ; `>= 80%` : `FAIL`/`CRITICAL` ; `>= 50%` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `memory.pressure_psi` | Pression mémoire noyau (`some`/`full` `avg10`, `avg60`, `avg300`). | `/proc/pressure/memory` | `full avg60 >= 5` : `FAIL`/`CRITICAL` ; `some >= 5` ou `full >= 2` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `memory.oom_events` | Lignes OOM dans les journaux noyau des 7 derniers jours (200 dernières lignes max, 10 extraits masqués). | `journalctl -k --since '-7 days' -n 200` | `>= 3` lignes : `WARNING`/`CRITICAL` ; `1-2` : `WARNING`/`WARNING` ; `0` : `OK`/`INFO` | Oui (`MANUAL`) |

## Sécurité et limites

- Les extraits OOM sont filtrés via `redact_text()` (masquage des jetons, mots de passe, clés privées et troncature à 160 caractères).
- Si PSI n'est pas exposé par le noyau, `memory.pressure_psi` est marqué `UNAVAILABLE` (incomplet).
