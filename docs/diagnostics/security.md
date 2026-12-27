# Diagnostic `security`

Sous-module : `deb_slim.diagnostics.security` (`run_security_diagnostics(timeout=10.0, apt_pending_metrics=None)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `security.listening_ports` | Inventaire passif des sockets TCP/UDP en écoute (max 64). | `ss -H -tuln` | Port `8000` hors loopback : `FAIL`/`CRITICAL` ; autre port hors loopback : `WARNING`/`WARNING` ; loopback uniquement : `OK`/`INFO` | Oui (`MANUAL`) |
| `security.ssh_config` | Lecture passive de `PermitRootLogin`, `PasswordAuthentication`, `PubkeyAuthentication`. | `sshd -T` (fallback `/etc/ssh/sshd_config`) | `PermitRootLogin yes` : `FAIL`/`CRITICAL` ; `PasswordAuthentication yes` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `security.firewall_status` | Vérifie si `nftables` ou `ufw` est actif. | `systemctl is-active nftables ufw` | Aucun actif : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `security.unattended_upgrades` | Présence et état du service `unattended-upgrades`. | `dpkg-query` + `systemctl is-active` | Absent ou inactif : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `security.deb_slim_permissions` | Contrôle `lstat` (sans lecture de contenu) sur `/etc/deb-slim`, `rules.yaml`, `auth.token`, `web-auth.hash`, `/var/backups/deb-slim`, `/run/deb-slim/worker.sock`. | `os.lstat` | Lien symbolique ou bits excédant `0750/0640/0660` : `FAIL`/`CRITICAL` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `security.core_files_perms` | Contrôle `lstat` (sans lecture de contenu) sur `/etc/passwd`, `/etc/group`, `/etc/shadow`, `/etc/sudoers`. | `os.lstat` | Lien symbolique, UID != 0 ou bits excédant `0644/0640/0440` : `FAIL`/`CRITICAL` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `security.pending_security_updates` | Synthèse des correctifs de sécurité détectés localement par `apt.pending_updates`. | Métriques `apt.pending_updates` | `security_count > 0` : `WARNING`/`CRITICAL` ; `0` : `OK`/`INFO` ; absent (module `apt` non exécuté) : `UNAVAILABLE` | Oui (`MANUAL`) |

## Garanties

- **Aucune lecture de secrets** : seuls des appels `lstat()` sont effectués sur `/etc/shadow`, `/etc/sudoers`, `auth.token` et `web-auth.hash`.
- En exécution autonome (`run_diagnostic("security")`), `security.pending_security_updates` est honnêtement marqué `UNAVAILABLE` plutôt que de relancer `apt-get` en cachette.
