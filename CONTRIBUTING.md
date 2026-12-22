# Contribuer à deb-slim

Merci de votre intérêt pour **deb-slim**.

## Installation de développement

```bash
git clone https://github.com/gecarlamarie-cmyk/deb-slim.git
cd deb-slim
pip install -r deb-slim/requirements.txt
make run
```

## Vérifications avant soumission

```bash
make test       # Exécute les 30 tests unitaires (pytest ou unittest)
make lint       # Vérifie le code Python avec ruff et mypy
make build-deb  # Vérifie la construction du paquet .deb
```

## Soumettre une Pull Request

1. Forkez le dépôt.
2. Créez une branche dédiée (`git checkout -b feature/ma-fonctionnalite`).
3. Committez vos modifications (`git commit -m 'feat: description concise'`).
4. Poussez votre branche (`git push origin feature/ma-fonctionnalite`).
5. Ouvrez une Pull Request vers `main`.

## Standards de code

- **Python** : PEP 8, typage strict (`from __future__ import annotations`), docstrings claires, vérifié par `ruff` et `mypy`.
- **Frontend Jinja2 (`deb-slim/static/`)** : HTML/CSS/JS vanilla sans framework lourd ; échapper toute donnée dynamique via `escapeHtml()`.
- **Sécurité** : ne jamais affaiblir `protected_paths`, `protected_packages`, `os_check.py`, la validation anti-path-traversal ni la protection CSRF.
- **Commits** : format conventionnel (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

## Licence

Apache-2.0
