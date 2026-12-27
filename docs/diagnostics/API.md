# Documentation API & IPC — Diagnostic `deb-slim` (L2.3)

Toutes les routes de diagnostic sont **strictement en lecture seule**, exigent une **session locale authentifiée** (cookie `HttpOnly; SameSite=Strict`) et passent exclusivement par le socket Unix IPC de `deb-slim-worker` (`app/main.py` n'importe jamais directement le moteur de diagnostic ni aucun module privilégié).

## 1. Routes HTTP

| Méthode | Route | Description | Paramètres de requête |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/diagnostics` | Rapport complet (ou filtré par catégories) + bloc `dashboard` prêt pour le futur tableau de bord + `history_entry_id`. | `refresh` (`bool`, défaut `false`), `categories` (liste séparée par virgules) |
| `GET` | `/api/diagnostics/history` | Historique compact des diagnostics précédents (résumés sans logs bruts ni secrets, max 200 entrées persistées). | `limit` (`int`, `1..100`, défaut `20`) |
| `GET` | `/api/diagnostics/{category}` | Résultat d'un sous-module unique (`storage`, `memory`, `cpu`, `boot`, `apt`, `kernel`, `services`, `logs`, `security`). | `refresh` (`bool`, défaut `false`) |
| `GET` | `/api/diagnostics/{id}` | Résultat d'un contrôle unique identifié par `<catégorie>.<contrôle>` (ex. `storage.disk_usage`). | — |

> **Résolution non ambiguë** : `/api/diagnostics/history` est déclaré avant `/api/diagnostics/{target}`. Pour `{target}`, un nom appartenant à la liste blanche des 9 catégories exécute le sous-module ; un identifiant contenant un point validé par `^[a-z]+\.[a-z0-9_]{1,64}$` (préfixe dans les 9 catégories) renvoie le contrôle ciblé ; toute autre valeur est rejetée avec `HTTP 400`.

## 2. Contrat `dashboard` (préparation futur Dashboard)

La réponse de `GET /api/diagnostics` inclut une clé `dashboard` prête à alimenter la future interface graphique (aucune nouvelle UI ajoutée en L2.3) :

```json
{
  "generated_at": "2026-12-24T12:00:00+00:00",
  "os_supported": true,
  "overall_status": "WARNING",
  "highest_severity": "WARNING",
  "health_score": 90,
  "incomplete": false,
  "counts": {
    "total": 41,
    "ok": 39,
    "warning": 2,
    "fail": 0,
    "incomplete": 0,
    "critical": 0
  },
  "highlights": {
    "reboot_required": false,
    "pending_updates": { "upgradable_count": 3, "security_count": 0 },
    "disk_max_used_percent": 42.1,
    "ram_available_percent": 64.5
  },
  "modules": [],
  "alerts": []
}
```

Le score `health_score` (0..100) est purement informatif (`100 - 20 * fail - 5 * warning`, borné entre `0` et `100`).

## 3. Opérations IPC ajoutées dans `deb-slim-worker`

| Opération IPC | Catégorie de quota | Paramètres stricts | Notes |
| :--- | :--- | :--- | :--- |
| `diagnostics.run` | `diagnose` (`12/min`) | `categories` (`list[str] \| null`), `refresh` (`bool`) | Cache TTL `30 s`, persiste un résumé dans `/var/lib/deb-slim/diagnostics-history.jsonl` (`0640`, `O_NOFOLLOW`) |
| `diagnostics.category` | `diagnose` (`12/min`) | `category` (`str` dans les 9 catégories), `refresh` (`bool`) | Cache TTL `30 s` |
| `diagnostics.get_check` | `read` (`60/min`) | `check_id` (`<catégorie>.<contrôle>`) | Consulte le cache récent avant d'exécuter la seule catégorie concernée |
| `diagnostics.history` | `read` (`60/min`) | `limit` (`1..100`, défaut `20`) | Lecture bornée des résumés les plus récents |

## 4. Codes d'erreur HTTP

- `400 Bad Request` : catégorie inconnue, paramètre `categories` vide, identifiant malformé ou clé JSON inconnue.
- `401 Unauthorized` : session web absente ou expirée.
- `403 Forbidden` : identité Unix non autorisée côté worker (`SO_PEERCRED`).
- `404 Not Found` : identifiant `<catégorie>.<contrôle>` valide en format mais inexistant (`ERR_NOT_FOUND`).
- `429 Too Many Requests` : quota worker dépassé (`ERR_RATE_LIMITED`).
- `503 Service Unavailable` : `deb-slim-worker` arrêté ou socket Unix inaccessible.
- `504 Gateway Timeout` : délai IPC dépassé.

## 5. Garanties de confidentialité

- **Assainissement récursif** (`sanitize_diagnostic_payload`) appliqué dans le worker avant toute réponse IPC/HTTP et avant écriture dans l'historique :
  - Les clés sensibles (`password`, `passwd`, `pwd`, `secret`, `token`, `auth_token`, `api_key`, `private_key`, `cookie`, `authorization`, `session_id`, `csrf_token`, `plan_token`, `env`, `environ`, `environment`, `auth_hash`, `web_auth_hash`, `credentials` et suffixes équivalents) sont remplacées par `"[REDACTED]"`.
  - Toutes les chaînes passent par `redact_text()` (masquage des clés PEM, jetons `Bearer`, cookies de session, caractères de contrôle et plafond de longueur).
- Aucune variable d'environnement, clé privée, contenu de `/etc/shadow`, `/etc/sudoers`, `auth.token` ou `web-auth.hash` n'est jamais lu ni exposé.
- En-tête `Cache-Control: no-store` appliqué sur toutes les réponses `/api/*`.

## 6. CLI `deb-slim diagnose`

```bash
deb-slim diagnose                    # Diagnostic complet (passe par worker IPC si le socket est disponible)
deb-slim diagnose --category storage # Catégorie unique (répétable ou séparée par virgules)
deb-slim diagnose --json             # Sortie JSON assainie (+ champ collected_via: "worker" | "local")
deb-slim diagnose --verbose          # Ajoute sources, horodatages, métriques et remédiation
```

Si le socket Unix du worker n'est pas présent ou est inaccessible depuis la CLI, la commande bascule proprement en exécution locale en lecture seule (`collected_via: "local"`) sans élévation de privilèges.
