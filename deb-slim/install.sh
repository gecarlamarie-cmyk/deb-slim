#!/usr/bin/env bash
# =============================================================================
# install.sh — Installation sécurisée de deb-slim sur Debian 13 (trixie)
# Usage :
#   curl -fsSL https://raw.githubusercontent.com/<user>/deb-slim/main/install.sh | sudo bash
# Variables d'environnement optionnelles :
#   DEB_SLIM_REPO="gecarlamarie-cmyk/deb-slim"
#   DEB_SLIM_VERSION="1.1.0"
# =============================================================================
set -euo pipefail

REPO="${DEB_SLIM_REPO:-gecarlamarie-cmyk/deb-slim}"
VERSION="${DEB_SLIM_VERSION:-1.1.0}"
PKG_FILE="deb-slim_${VERSION}_amd64.deb"
BASE_URL="https://github.com/${REPO}/releases/download/v${VERSION}"

# 1. Vérifier les privilèges root
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "ERREUR : exécutez ce script avec sudo ou en root." >&2
  exit 1
fi

# 2. Détection stricte Debian 13 (trixie) uniquement
if [ ! -f /etc/debian_version ]; then
  echo "ERREUR : /etc/debian_version introuvable. Debian 13 (trixie) requis." >&2
  exit 1
fi
DEB_VER="$(cat /etc/debian_version)"
if ! echo "${DEB_VER}" | grep -qiE '^13(\.|$)|trixie'; then
  echo "ERREUR : Version détectée '${DEB_VER}'. deb-slim requiert Debian 13 (trixie) exclusivement." >&2
  exit 1
fi
echo "OK — Debian 13 (trixie) détecté (${DEB_VER})."

# 3. Téléchargement dans un répertoire temporaire sécurisé
TMP_DIR="$(mktemp -d /tmp/deb-slim-install.XXXXXX)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "Téléchargement de ${PKG_FILE} et de son empreinte SHA256..."
curl -fsSL "${BASE_URL}/${PKG_FILE}" -o "${TMP_DIR}/${PKG_FILE}"
curl -fsSL "${BASE_URL}/${PKG_FILE}.sha256" -o "${TMP_DIR}/${PKG_FILE}.sha256"

# 4. Vérification stricte SHA256 AVANT toute installation
echo "Vérification de l'intégrité SHA256..."
(cd "${TMP_DIR}" && sha256sum -c "${PKG_FILE}.sha256")
echo "OK — Empreinte SHA256 valide."

# 5. Installation du paquet .deb + résolution éventuelle des dépendances
dpkg -i "${TMP_DIR}/${PKG_FILE}" || apt-get install -f -y

# 6. Activation du service systemd
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable --now deb-slim.service
  echo "Service deb-slim.service activé et démarré."
fi

echo ""
echo "Installation terminée."
echo "Interface web accessible sur : http://localhost:8000"
echo "Règles éditables dans        : /etc/deb-slim/rules.yaml"
echo "Version et checksum          : deb-slim --version"
