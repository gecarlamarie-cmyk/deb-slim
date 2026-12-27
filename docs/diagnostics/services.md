# Diagnostic `services`

Sous-module : `deb_slim.diagnostics.services` (`run_services_diagnostics(timeout=8.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `services.failed` | Liste des unités systemd en état `failed` (max 50, fallback texte si JSON absent). | `systemctl list-units --state=failed` | Unité `deb-slim-*` en échec : `FAIL`/`CRITICAL` ; autre unité : `WARNING`/`WARNING` ; aucune : `OK`/`INFO` | Oui (`MANUAL`) |
| `services.summary` | Comptage des services actifs, inactifs, en échec et autres. | `systemctl list-units --type=service --all` | `OK`/`INFO` | Non (`NONE`) |
| `services.deb_slim_health` | État de `deb-slim-worker.socket`, `deb-slim-worker.service`, `deb-slim-web.service` et présence du socket `/run/deb-slim/worker.sock`. | `systemctl show deb-slim-*` | Unités installées mais socket/web inactif : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `services.desktop_session` | État actif de `gdm`, `dbus` et `NetworkManager`. | `systemctl is-active` | `dbus` inactif : `FAIL`/`CRITICAL` ; `gdm`/`NetworkManager` inactif : `WARNING`/`WARNING` ; tous actifs : `OK`/`INFO` | Oui (`MANUAL`) |

## Limites

- Aucun service n'est démarré, arrêté, rechargé ou redémarré.
- Hors environnement `systemd`, les contrôles sont marqués `UNAVAILABLE` ou `ERROR`.
