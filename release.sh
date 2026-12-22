#!/usr/bin/env bash
# =============================================================================
# release.sh — Automatise le tag Git et la publication GitHub Release de deb-slim
# Usage : ./release.sh
# Prérequis : paquet .deb généré via `make build-deb` et CLI `gh` authentifiée.
# =============================================================================
set -euo pipefail

VERSION="$(python3 -c "import sys; sys.path.insert(0, 'deb-slim'); from deb_slim.version import VERSION; print(VERSION)")"
TAG="v${VERSION}"
DEB_FILE="deb-slim/dist/deb-slim_${VERSION}_amd64.deb"
SHA_FILE="${DEB_FILE}.sha256"

echo "Release deb-slim ${VERSION}"
echo ""

# 1. Vérifier la présence du paquet .deb et de son empreinte SHA256
if [ ! -f "${DEB_FILE}" ]; then
  echo "ERREUR : paquet .deb introuvable : ${DEB_FILE}" >&2
  echo "         Exécutez d'abord : make build-deb" >&2
  exit 1
fi
if [ ! -f "${SHA_FILE}" ]; then
  (cd "$(dirname "${DEB_FILE}")" && sha256sum "$(basename "${DEB_FILE}")" > "$(basename "${SHA_FILE}")")
fi

# 2. Vérifier que gh CLI est disponible avant de créer/pousser le tag
if ! command -v gh >/dev/null 2>&1; then
  echo "ERREUR : GitHub CLI ('gh') introuvable. Installez gh et lancez 'gh auth login'." >&2
  exit 1
fi

SHA256="$(sha256sum "${DEB_FILE}" | awk '{print $1}')"
echo "SHA256 : ${SHA256}"

# 3. Créer et pousser le tag annoté si absent
if git rev-parse "${TAG}" >/dev/null 2>&1; then
  echo "Le tag ${TAG} existe déjà localement."
else
  echo "Création du tag ${TAG}..."
  git tag -a "${TAG}" -m "Release ${VERSION}"
fi
git push origin "${TAG}"

# 4. Créer la release GitHub et attacher .deb + .sha256
echo "Création de la release GitHub ${TAG}..."
gh release create "${TAG}" \
  --title "deb-slim ${VERSION}" \
  --notes "Voir CHANGELOG.md pour les détails de la release ${VERSION}." \
  "${DEB_FILE}" \
  "${SHA_FILE}"

echo ""
echo "Release ${TAG} publiée."
echo "URL : https://github.com/gecarlamarie-cmyk/deb-slim/releases/tag/${TAG}"
echo ""
echo "Pensez à mettre à jour DEB_SHA256 dans install.sh :"
echo "  DEB_SHA256=\"${SHA256}\""
