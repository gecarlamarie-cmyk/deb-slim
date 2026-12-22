#!/usr/bin/env bash
set -euo pipefail

# Construit dist/deb-slim_<VERSION>_amd64.deb et son empreinte SHA256
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c "import sys; sys.path.insert(0, '${ROOT_DIR}'); from deb_slim.version import VERSION; print(VERSION)")"
PKG_NAME="deb-slim_${VERSION}_amd64"
BUILD_ROOT="${ROOT_DIR}/build/${PKG_NAME}"
DIST_DIR="${ROOT_DIR}/dist"

rm -rf "${BUILD_ROOT}"
mkdir -p \
  "${BUILD_ROOT}/DEBIAN" \
  "${BUILD_ROOT}/usr/bin" \
  "${BUILD_ROOT}/usr/lib/deb-slim" \
  "${BUILD_ROOT}/usr/share/deb-slim/templates" \
  "${BUILD_ROOT}/usr/share/deb-slim/static" \
  "${BUILD_ROOT}/etc/deb-slim" \
  "${BUILD_ROOT}/etc/systemd/system" \
  "${DIST_DIR}"

cp "${ROOT_DIR}/packaging/DEBIAN/control" "${BUILD_ROOT}/DEBIAN/control"
cp "${ROOT_DIR}/packaging/DEBIAN/conffiles" "${BUILD_ROOT}/DEBIAN/conffiles"
cp "${ROOT_DIR}/packaging/DEBIAN/postinst" "${BUILD_ROOT}/DEBIAN/postinst"
chmod 0755 "${BUILD_ROOT}/DEBIAN/postinst"

cp "${ROOT_DIR}/packaging/usr-bin-deb-slim" "${BUILD_ROOT}/usr/bin/deb-slim"
chmod 0755 "${BUILD_ROOT}/usr/bin/deb-slim"

cp -r "${ROOT_DIR}/app" "${BUILD_ROOT}/usr/lib/deb-slim/"
cp -r "${ROOT_DIR}/deb_slim" "${BUILD_ROOT}/usr/lib/deb-slim/"
cp -r "${ROOT_DIR}/scanner" "${BUILD_ROOT}/usr/lib/deb-slim/"
find "${BUILD_ROOT}/usr/lib/deb-slim" -type d -name "__pycache__" -exec rm -rf {} +

cp -r "${ROOT_DIR}/templates/"* "${BUILD_ROOT}/usr/share/deb-slim/templates/"
cp -r "${ROOT_DIR}/static/"* "${BUILD_ROOT}/usr/share/deb-slim/static/"
cp "${ROOT_DIR}/rules/rules.yaml" "${BUILD_ROOT}/usr/share/deb-slim/rules.yaml"
chmod 0644 "${BUILD_ROOT}/usr/share/deb-slim/rules.yaml"
cp "${ROOT_DIR}/rules/rules.yaml" "${BUILD_ROOT}/etc/deb-slim/rules.yaml"
chmod 0644 "${BUILD_ROOT}/etc/deb-slim/rules.yaml"

cp "${ROOT_DIR}/packaging/deb-slim.service" "${BUILD_ROOT}/etc/systemd/system/deb-slim.service"
chmod 0644 "${BUILD_ROOT}/etc/systemd/system/deb-slim.service"

dpkg-deb --root-owner-group --build "${BUILD_ROOT}" "${DIST_DIR}/${PKG_NAME}.deb"
(cd "${DIST_DIR}" && sha256sum "${PKG_NAME}.deb" > "${PKG_NAME}.deb.sha256")

echo "Paquet généré : ${DIST_DIR}/${PKG_NAME}.deb"
cat "${DIST_DIR}/${PKG_NAME}.deb.sha256"
