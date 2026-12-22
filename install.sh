#!/usr/bin/env bash
# =============================================================================
# install.sh — Installation sécurisée de deb-slim sur Debian 13 (trixie)
# Usage :
#   curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
# =============================================================================
set -euo pipefail

DEB_SLIM_VERSION="1.0.0"
GITHUB_REPO="gecarlamarie-cmyk/deb-slim"
DEB_URL="https://github.com/${GITHUB_REPO}/releases/download/v${DEB_SLIM_VERSION}/deb-slim_${DEB_SLIM_VERSION}_amd64.deb"
DEB_SHA256="8a7d8b609c29fdc8a7b93e459febac740fb777f50c2439b07dc2dfad77a04613" # À mettre à jour à chaque release GitHub
TMP_DIR="$(mktemp -d)"
DEB_FILE="${TMP_DIR}/deb-slim.deb"
trap 'rm -rf "${TMP_DIR}"' EXIT

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "ERREUR : exécutez ce script avec sudo ou en root." >&2
  exit 1
fi

echo "Vérification de Debian 13 (trixie)..."
if ! grep -qE '^13(\.|$)|trixie' /etc/debian_version 2>/dev/null; then
  echo "ERREUR : cette application nécessite Debian 13 (trixie). Abandon." >&2
  exit 1
fi

echo "Téléchargement de deb-slim ${DEB_SLIM_VERSION}..."
curl -fsSL "${DEB_URL}" -o "${DEB_FILE}"

echo "Vérification de l'intégrité (SHA256)..."
ACTUAL_SHA="$(sha256sum "${DEB_FILE}" | awk '{print $1}')"
if [ "${ACTUAL_SHA}" != "${DEB_SHA256}" ]; then
  echo "ERREUR : SHA256 invalide ! Fichier corrompu ou empreinte non mise à jour." >&2
  echo "   Attendu : ${DEB_SHA256}" >&2
  echo "   Reçu    : ${ACTUAL_SHA}" >&2
  exit 1
fi

echo "Installation du paquet .deb..."
dpkg -i "${DEB_FILE}" || apt-get install -f -y

echo "Activation et démarrage du service systemd..."
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable --now deb-slim.service
fi

echo ""
echo "deb-slim installé avec succès !"
echo "Interface web : http://localhost:8000"
echo "CLI           : deb-slim scan"
echo "Règles        : /etc/deb-slim/rules.yaml"
