# Guide d'installation et de désinstallation des unités `systemd` (`deb-slim` L5.2)

Ce guide décrit le déploiement propre des timers `systemd` sur **Debian 13 (`trixie`)**. **Aucune unité mutante n'est activée automatiquement.**

## 1. Prérequis : utilisateur dédié en lecture seule

Les cinq tâches d'observation (`daily-diagnose`, `weekly-storage`, `monthly-report`, `package-check`, `disk-thresholds`) s'exécutent sous l'utilisateur système non privilégié `deb-slim-sched` (membre de `deb-slim-ipc`).

```bash
sudo adduser --system --no-create-home --ingroup deb-slim-ipc --shell /usr/sbin/nologin deb-slim-sched
sudo mkdir -p /var/lib/deb-slim/scheduler
sudo chown deb-slim-sched:deb-slim-ipc /var/lib/deb-slim/scheduler
sudo chmod 0750 /var/lib/deb-slim/scheduler
```

## 2. Génération et installation des unités

```bash
# Générer les 6 paires (.service + .timer) sans rien activer
sudo deb-slim maintenance render-units --output-dir /etc/systemd/system --state-dir /var/lib/deb-slim/scheduler

# Vérifier les droits et recharger systemd
sudo chmod 0644 /etc/systemd/system/deb-slim-*.service /etc/systemd/system/deb-slim-*.timer
sudo systemd-analyze verify /etc/systemd/system/deb-slim-*.service /etc/systemd/system/deb-slim-*.timer
sudo systemctl daemon-reload
```

## 3. Activation sélective des tâches

### Tâches de diagnostic (lecture seule, disponibles immédiatement)

```bash
sudo deb-slim maintenance enable daily-diagnose --systemd
sudo deb-slim maintenance enable weekly-storage --systemd
sudo deb-slim maintenance enable monthly-report --systemd
sudo deb-slim maintenance enable package-check --systemd
sudo deb-slim maintenance enable disk-thresholds --systemd
```

### Tâche de nettoyage des caches autorisés (opt-in strict)

La tâche `cache-clean` ne nettoie **que** la liste blanche fermée (`cache-thumbnails`, `cache-fontconfig`, `apt-clean`) et exige :
1. les droits `root` ;
2. `--confirm` explicite ;
3. le drapeau physique `/var/lib/deb-slim/scheduler/cleanup-enabled.flag` (créé par `enable --confirm`) ;
4. l'alimentation secteur (`ConditionACPower=true`) et l'absence de verrous APT/dpkg/`deb-slim`.

```bash
# Simulation immédiate sans modification
deb-slim maintenance run cache-clean --dry-run

# Activation explicite (écrit cleanup-enabled.flag + active le timer)
sudo deb-slim maintenance enable cache-clean --confirm --systemd
```

## 4. Suivi et diagnostic

```bash
deb-slim maintenance list
deb-slim maintenance status
deb-slim maintenance status daily-diagnose
deb-slim maintenance history --limit 20
systemctl list-timers 'deb-slim-*'
journalctl -t deb-slim-sched-daily-diagnose -n 50
```

> Les reports propres dus à un verrou APT/dpkg, à une exécution concurrente `deb-slim` ou au fonctionnement sur batterie retournent le code `75` (`EX_TEMPFAIL`), reconnu comme neutre par `SuccessExitStatus=75`.

## 5. Désactivation et désinstallation complète

```bash
# Désactiver une tâche (retire automatiquement cleanup-enabled.flag pour cache-clean)
sudo deb-slim maintenance disable cache-clean --systemd

# Désactiver tous les timers deb-slim de maintenance
for unit in daily-diagnose weekly-storage monthly-report package-check disk-thresholds cache-clean; do
  sudo systemctl disable --now "deb-slim-${unit}.timer" 2>/dev/null || true
done

# Supprimer les unités installées et recharger systemd
sudo rm -f /etc/systemd/system/deb-slim-{daily-diagnose,weekly-storage,monthly-report,package-check,disk-thresholds,cache-clean}.{service,timer}
sudo systemctl daemon-reload
```

Pour supprimer également l'historique et l'état local (optionnel) :

```bash
sudo rm -rf /var/lib/deb-slim/scheduler
```
