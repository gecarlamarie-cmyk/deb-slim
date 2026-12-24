#!/usr/bin/env bash
# =============================================================================
# install.sh — Installation et désinstallation sécurisées de deb-slim
#              sur Debian 13 (trixie)
# Usage :
#   curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash
# Désinstallation :
#   sudo bash install.sh --uninstall
# =============================================================================
set -euo pipefail

DEB_SLIM_VERSION="1.1.0"
GITHUB_REPO="gecarlamarie-cmyk/deb-slim"
DEB_URL="https://github.com/${GITHUB_REPO}/releases/download/v${DEB_SLIM_VERSION}/deb-slim_${DEB_SLIM_VERSION}_amd64.deb"
DEB_SHA256="3312bdd39bfd7114fb77c3c74b0ddc7f10f57d2f30f7655eb829349a8cc9b733" # À mettre à jour à chaque release GitHub

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "ERREUR : exécutez ce script avec sudo ou en root." >&2
  exit 1
fi

# Option de désinstallation propre
if [ "${1:-}" = "--uninstall" ]; then
  echo "Arrêt et désactivation de deb-slim.service..."
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now deb-slim.service 2>/dev/null || true
  fi
  echo "Suppression du paquet deb-slim (conserve /etc/deb-slim/rules.yaml)..."
  dpkg --remove deb-slim || true
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
  fi
  echo "deb-slim désinstallé. Pour supprimer aussi la config : sudo dpkg --purge deb-slim"
  exit 0
fi

TMP_DIR="$(mktemp -d /tmp/deb-slim-install.XXXXXX)"
DEB_FILE="${TMP_DIR}/deb-slim.deb"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Vérification de Debian 13 (trixie)..."
if ! grep -qE '^13(\.|$)|trixie' /etc/debian_version 2>/dev/null; then
  echo "ERREUR : cette application nécessite Debian 13 (trixie). Abandon." >&2
  exit 1
fi

echo "Téléchargement de deb-slim ${DEB_SLIM_VERSION}..."
curl -fL --progress-bar "${DEB_URL}" -o "${DEB_FILE}"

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
