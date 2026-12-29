# Rapport L5.3 — Alertes locales et rapports de maintenance

## 1. Modules ajoutés

| Fichier | Rôle |
| --- | --- |
| `deb_slim/maintenance/alerts.py` | `AlertManager`, `AlertThresholds`, `AlertEvent`, `ALERT_TRIGGERS` et `redact_private_text()`. |
| `deb_slim/maintenance/reports.py` | `build_maintenance_report()`, `render_report_html()`, `export_report_json()`, `export_report_html()`. |
| `deb_slim/maintenance/engine.py` | Enrichissement de `monthly-report` avec l'export automatique `YYYY-MM.html`. |
| `deb_slim/cli.py` | Ajout de `deb-slim maintenance alerts` et `deb-slim maintenance report`. |

## 2. Les 7 déclencheurs d'alerte

| Déclencheur | Clé | Seuils / Condition | Gravité |
| --- | --- | --- | --- |
| `disk_low` | `disk:<mount>` | Espace libre `<= 20 %` (`warning`) / `<= 10 %` (`critical`) | `warning` / `critical` |
| `inodes_low` | `inodes:<mount>` | Inodes utilisés `>= 85 %` (`warning`) / `>= 95 %` (`critical`) | `warning` / `critical` |
| `systemd_failed` | `systemd:<unit>` | Unité systemd en état d'échec | `critical` |
| `broken_packages` | `apt:broken_packages` | Paquets cassés ou contrôle `apt.*` en `FAIL` | `critical` |
| `system_errors` | `system:critical_errors` | Contrôles système critiques en `FAIL` / `ERROR` | `error` |
| `task_failed` | `task:<task_id>` | Tâche planifiée en `ERROR`, `TIMEOUT`, `BLOCKED` ou `PAUSED_AFTER_FAILURES` | `error` / `critical` |
| `snapshot_invalid` | `snapshot:health` | Aucun snapshot logique ou snapshot `INCOMPLETE` / `CORRUPTED` | `warning` |

## 3. Politique anti-répétition et hystérésis

- **Cooldown par défaut** : `86 400 s` (`24 h`) par `alert_key`.
- **Contournement d'aggravation** : un passage `warning` → `critical` notifie immédiatement même pendant le cooldown.
- **Hystérésis** : `5 %` sur les seuils disque et inodes (évite le battement autour du seuil).
- **Résolution propre** : retrait automatique d'une alerte active une fois sortie de la bande d'hystérésis.
- **Canaux locaux uniquement** : journal structuré (`deb-slim-alerts`) + fichier `notifications.jsonl` (`0640`). Aucune télémétrie ni envoi réseau externe.

## 4. Rapports JSON et HTML

Rubriques incluses :
- date et durée (`date`, `period`, `duration_ms`),
- état général (`overall_status`, `highest_severity`),
- diagnostics effectués (`diagnostics`),
- anomalies (`anomalies`),
- recommandations (`recommendations`),
- actions réalisées (`actions_performed`),
- espace libéré **mesuré** (`reclaimed_bytes`, `reclaimed_human` — ne compte **jamais** les simulations `DRY-RUN`),
- résultats et erreurs (`results_and_errors`),
- rappel explicite qu'un snapshot logique `dpkg` ne permet pas une restauration intégrale du système.

## 5. Confidentialité et sécurité HTML

- Expurgation systématique via `sanitize_diagnostic_payload()` et `redact_private_text()` (suppression des mots de passe, tokens, clés privées PEM, identifiants `user:pass@` et chemins détaillés `/home/<user>/...`).
- Export HTML autonome sans ressource externe, avec en-tête `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">` et échappement strict `html.escape()` de toutes les données dynamiques.
- Écriture atomique (fichier temporaire + `fsync` + `os.replace`, mode `0640`).

## 6. Commandes CLI

```bash
deb-slim maintenance alerts [--evaluate] [--state-dir DIR] [--json]
deb-slim maintenance report [--format json|html|both] [--output PATH] [--state-dir DIR] [--json]
```

## 7. Vérification

- Nouvelle suite : `deb-slim/tests/test_alerts_reports.py` (5 tests couvrant les 7 déclencheurs, cooldown/hystérésis/aggravation, expurgation des secrets/chemins `/home`, échappement XSS/CSP HTML, espace réellement libéré et CLI).
