# Guide d'installation et d'exploitation `deb-slim` (L1.3)

Ce guide couvre l'installation de `deb-slim` avec séparation stricte entre l'interface web non privilégiée (`deb-slim-web`) et le worker privilégié (`deb-slim-worker`) sur **Debian 13 (trixie)**.

## 1. Architecture déployée

- **`deb-slim-worker.socket`** : écoute uniquement sur `/run/deb-slim/worker.sock` (`0660 root:deb-slim-ipc`).
- **`deb-slim-worker.service`** : démon `root` minimaliste, sans port HTTP, piloté par protocole IPC v1.0.
- **`deb-slim-web.service`** : interface FastAPI exécutée sous l'utilisateur système non privilégié `deb-slim-web`, liée exclusivement à `http://127.0.0.1:8000` (aucune exposition réseau externe par défaut).
- **`/usr/lib/tmpfiles.d/deb-slim.conf`** : initialise `/run/deb-slim` en `0750 root:deb-slim-ipc`.

## 2. Construction et installation du paquet `.deb`

```bash
cd deb-slim
./packaging/build_deb.sh
sudo apt install ./dist/deb-slim_1.1.0_amd64.deb
```

Lors de l'installation (`DEBIAN/postinst`) :
1. Création idempotente du groupe `deb-slim-ipc` et du compte système `deb-slim-web` (`/usr/sbin/nologin`, sans répertoire personnel).
2. Permissions strictes :
   - `/etc/deb-slim` : `0750 root:deb-slim-web`
   - `/etc/deb-slim/rules.yaml` : `0640 root:deb-slim-web` (lecture seule côté web)
   - `/etc/deb-slim/auth.token` : `0640 root:adm` (jeton local en clair, réservé aux administrateurs)
   - `/etc/deb-slim/web-auth.hash` : `0640 root:deb-slim-web` (empreinte `scrypt` uniquement)
   - `/var/backups/deb-slim` : `0750 root:adm`
   - `/var/log/deb-slim.log` et `/var/log/deb-slim-audit.jsonl` : `0640 root:adm`
3. Désactivation de l'ancien service monolithique `deb-slim.service` (s'il était actif) et activation de `deb-slim-worker.socket` et `deb-slim-web.service`.

## 3. Connexion à l'interface web

1. Récupérer le jeton d'administration local sur la VM :
   ```bash
   sudo cat /etc/deb-slim/auth.token
   ```
2. Ouvrir `http://127.0.0.1:8000` (ou via tunnel SSH depuis un poste distant) :
   ```bash
   ssh -L 8000:127.0.0.1:8000 <utilisateur>@<vm-debian13>
   ```
3. Saisir le jeton dans l'écran de connexion. Une session cookie `HttpOnly; SameSite=Strict` (TTL 1 h) et un jeton CSRF dédié en mémoire sont créés.

## 4. Rotation du jeton d'administration

```bash
sudo sh -c 'umask 0077 && python3 -c "import secrets; print(secrets.token_urlsafe(32))" > /etc/deb-slim/auth.token'
sudo sh -c 'umask 0077 && PYTHONPATH=/usr/lib/deb-slim python3 -m app.auth < /etc/deb-slim/auth.token > /etc/deb-slim/web-auth.hash'
sudo chown root:adm /etc/deb-slim/auth.token && sudo chmod 0640 /etc/deb-slim/auth.token
sudo chown root:deb-slim-web /etc/deb-slim/web-auth.hash && sudo chmod 0640 /etc/deb-slim/web-auth.hash
sudo systemctl restart deb-slim-web.service
```

## 5. Modification de `rules.yaml`

L'onglet **Configuration** de l'interface web est en **lecture seule** par sécurité. Pour modifier les règles :

```bash
sudo editor /etc/deb-slim/rules.yaml
```

Les protections système et GNOME codées en dur restent toujours fusionnées de façon immuable côté worker. Toute modification de `rules.yaml` invalide automatiquement les jetons de simulation (`plan_token`) émis avant le changement.

## 6. Diagnostic rapide

```bash
sudo systemctl status deb-slim-worker.socket deb-slim-worker.service deb-slim-web.service
sudo journalctl -u deb-slim-worker.service -u deb-slim-web.service -n 50
sudo tail -n 20 /var/log/deb-slim-audit.jsonl
```

Si l'interface affiche que le worker est indisponible (`HTTP 503`), vérifiez `deb-slim-worker.socket` et relancez `sudo systemctl restart deb-slim-worker.socket`.

## 7. Points à valider sur Debian 13 (trixie)

- `systemd-analyze verify` et `systemd-analyze security deb-slim-web.service deb-slim-worker.service`.
- Compatibilité de `PrivateUsers=yes` sur `deb-slim-web.service` avec l'UID transmis via `SO_PEERCRED` (retirer uniquement si le kernel mappe mal l'UID dans le namespace utilisateur).
- Exécution réelle d'une mise à jour APT, d'une purge noyau et d'une restauration snapshot sous le profil de capacités `deb-slim-worker.service`.

## 8. Rollback

Pour revenir temporairement au paquet antérieur :

```bash
sudo systemctl disable --now deb-slim-web.service deb-slim-worker.service deb-slim-worker.socket
sudo dpkg -i deb-slim_1.1.0_backup_amd64.deb
```
