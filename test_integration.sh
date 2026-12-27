#!/usr/bin/env bash
# =============================================================================
# test_integration.sh — Tests d'intégration de deb-slim sur VM Debian 13 (trixie)
# Usage : ./test_integration.sh
# =============================================================================
set -euo pipefail

echo "Tests d'intégration deb-slim sur Debian 13 (trixie)"
echo ""

# 1. Vérifier Debian 13
echo "1. Vérification de Debian 13..."
if ! grep -qE '^13(\.|$)|trixie' /etc/debian_version 2>/dev/null; then
  echo "ERREUR : ce script nécessite Debian 13 (trixie)." >&2
  exit 1
fi
echo "OK — Debian 13 détecté ($(cat /etc/debian_version))."

# 2. Installer les dépendances système
echo ""
echo "2. Installation des dépendances APT..."
sudo apt-get update
sudo apt-get install -y \
  python3 \
  python3-yaml \
  python3-fastapi \
  python3-uvicorn \
  python3-jinja2 \
  python3-psutil \
  ncdu \
  desktop-file-utils

# 3. Build du paquet .deb
echo ""
echo "3. Build du paquet .deb..."
make build-deb

# 4. Installation du .deb
echo ""
echo "4. Installation de deb-slim..."
VERSION="$(python3 -c "import sys; sys.path.insert(0, 'deb-slim'); from deb_slim.version import VERSION; print(VERSION)")"
sudo dpkg -i "deb-slim/dist/deb-slim_${VERSION}_amd64.deb" || sudo apt-get install -f -y

# 5. Vérifier le service systemd
echo ""
echo "5. Vérification du service systemd..."
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  sudo systemctl status deb-slim.service --no-pager
fi

# 6. Tester la CLI
echo ""
echo "6. Test de la CLI..."
deb-slim --version
deb-slim scan --path /home --json | head -n 20
deb-slim rules | head -n 20
deb-slim status
deb-slim snapshots

# 7. Tester l'API web et les protections de sécurité
echo ""
echo "7. Test de l'API web (dashboard, v1.1 et garde-fous)..."
curl -fsS http://127.0.0.1:8000/api/dashboard | python3 -m json.tool | head -n 20
curl -fsS http://127.0.0.1:8000/api/meta-packages | python3 -m json.tool | head -n 20
curl -fsS http://127.0.0.1:8000/api/snapshots | python3 -m json.tool | head -n 20

CODE_NO_CSRF="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"path":"/home"}' http://127.0.0.1:8000/api/scan)"
echo "HTTP sans header CSRF (attendu 403) : ${CODE_NO_CSRF}"
[ "${CODE_NO_CSRF}" = "403" ]

CODE_TRAV="$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H 'X-Requested-With: deb-slim' -d '{"path":"../../etc/passwd"}' http://127.0.0.1:8000/api/scan)"
echo "HTTP path traversal (attendu 403)   : ${CODE_TRAV}"
[ "${CODE_TRAV}" = "403" ]

# 8. Vérifier les fichiers de configuration et journaux
echo ""
echo "8. Vérification des fichiers installés..."
ls -lh /etc/deb-slim/rules.yaml
ls -lh /var/log/deb-slim.log

echo ""
echo "Tests d'intégration terminés avec succès !"
echo "Interface web : http://localhost:8000"
