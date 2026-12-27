# Rapport d'intégration — Diagnostic `deb-slim` (L2.3)

Date : 2026-12-24  
Mode : strictement en lecture seule (`read_only: true`)  
Interface graphique : aucune nouvelle UI ajoutée (données `dashboard` préparées)

## 1. Livrables réalisés

- **Protocole & client IPC** (`deb_slim/ipc_protocol.py`, `deb_slim/ipc_client.py`) :
  - Ajout des 4 opérations de lecture seule `diagnostics.run`, `diagnostics.category`, `diagnostics.get_check`, `diagnostics.history` dans la liste blanche fermée.
  - Validation stricte des paramètres (`DIAGNOSTIC_CATEGORIES`, motif `<catégorie>.<contrôle>`, rejet des clés supplémentaires et bornes entières strictes).
  - Ajout du code d'erreur stable `ERR_NOT_FOUND` (mappé en `HTTP 404`).
- **Worker privilégié** (`deb_slim/worker.py`, `packaging/deb-slim-worker.service`) :
  - Exécution des collectes privilégiées côté worker sous contrôle d'identité noyau `SO_PEERCRED`.
  - Quota dédié `diagnose` (`12/min`) pour les collectes, quota `read` (`60/min`) pour les lectures d'historique et de contrôle.
  - Cache mémoire borné (`TTL = 30 s`) pour éviter les collectes redondantes.
  - Historique compact persisté dans `/var/lib/deb-slim/diagnostics-history.jsonl` (`O_NOFOLLOW`, `0640`, borné à 200 résumés, `StateDirectory=deb-slim` `0750`).
- **Confidentialité** (`deb_slim/diagnostics/redaction.py`) :
  - Assainissement récursif `sanitize_diagnostic_payload()` retirant toute clé sensible (`password`, `secret`, `token`, `api_key`, `cookie`, `env`, `environ`, `csrf_token`, `plan_token`, `auth_hash`, etc.) et masquant les secrets dans les chaînes avant retour IPC/HTTP ou écriture d'historique.
- **API web non privilégiée** (`app/main.py`) :
  - `GET /api/diagnostics` (`refresh`, `categories`) + bloc `dashboard` prêt pour le futur tableau de bord.
  - `GET /api/diagnostics/history` (`limit`, déclaré avant la route dynamique).
  - `GET /api/diagnostics/{category}` et `GET /api/diagnostics/{id}` via un aiguilleur strict sans ambiguïté.
  - Authentification locale obligatoire (`401`), en-têtes de sécurité (`Cache-Control: no-store`), aucun import privilégié dans `app/main.py`.
- **CLI** (`deb_slim/cli.py`) :
  - `deb-slim diagnose`, `diagnose --category <cat>`, `diagnose --json`, `diagnose --verbose`.
  - Utilise le worker IPC lorsqu'il est disponible (`collected_via: "worker"`), avec repli local propre en lecture seule (`collected_via: "local"`) sinon.
- **Données pour le futur Dashboard** (`deb_slim/diagnostics/models.py`) :
  - `build_dashboard_summary()` fournit `health_score` (0..100 informatif), `counts`, `highlights` (`reboot_required`, `pending_updates`, `disk_max_used_percent`, `ram_available_percent`), `modules` et le top 5 des `alerts`.
- **Documentation** :
  - Mise à jour de `README.md` et `deb-slim/README.md`.
  - Création de `docs/diagnostics/API.md` et du présent rapport.

## 2. Résultats de vérification

- **Suite de tests complète** :
  - Commande : `PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deb-slim python3 -B -m unittest discover -s deb-slim/tests -v`
  - Résultat : **`Ran 164 tests in 22.939s — OK (skipped=1)`**
  - Détail : 157 tests L0–L2.2 + 7 nouveaux tests L2.3 (`test_diagnostics_api.py`), 1 test ignoré car réservé à Debian 13 (`trixie`).
- **Vérification syntaxique (AST)** : `AST OK: 51 files`.
- **Test CLI réel** :
  - `deb-slim diagnose --category storage --json` -> `via: local`, `read_only: True`, `modules: ['storage']`, `EXIT=0`.
  - `deb-slim diagnose --category storage --verbose` -> affichage structuré complet avec sources, horodatages et métriques, `EXIT=0`.

## 3. Remarques de déploiement

- L'historique compact `/var/lib/deb-slim/diagnostics-history.jsonl` est activé automatiquement via `StateDirectory=deb-slim` sur Debian 13 (`systemd`).
- La validation de bout en bout avec `deb-slim-worker.socket` et `deb-slim-web.service` actifs sous comptes système dédiés reste à effectuer sur une VM Debian 13 (`trixie`).
