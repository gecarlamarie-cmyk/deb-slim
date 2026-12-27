# Diagnostic `cpu`

Sous-module : `deb_slim.diagnostics.cpu` (`run_cpu_diagnostics(timeout=5.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `cpu.info` | Architecture, modèle, cœurs logiques/physiques et indice de virtualisation (`hypervisor`). | `/proc/cpuinfo` (fallback `os.cpu_count`) | `OK`/`INFO` | Non (`NONE`) |
| `cpu.load_average` | Charge moyenne 1/5/15 min normalisée par le nombre de vCPU. | `/proc/loadavg` (fallback `os.getloadavg`) | `load15/vCPU >= 4.0` : `FAIL`/`CRITICAL` ; `load5/vCPU >= 1.0` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `cpu.pressure_psi` | Pression CPU noyau (`some` `avg10`, `avg60`, `avg300`). | `/proc/pressure/cpu` | `some avg60 >= 60` : `FAIL`/`CRITICAL` ; `>= 25` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `cpu.uptime` | Durée continue d'exécution depuis le dernier démarrage. | `/proc/uptime` | `OK`/`INFO` | Non (`NONE`) |

## Limites

- Ne nécessite aucune commande externe : fonctionne même dans des environnements minimaux sans `systemd`.
- `cpu.pressure_psi` peut être `UNAVAILABLE` si le noyau n'expose pas `/proc/pressure/cpu`.
