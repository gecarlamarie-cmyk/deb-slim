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
  "${BUILD_ROOT}/usr/lib/tmpfiles.d" \
  "${BUILD_ROOT}/usr/share/deb-slim/templates" \
  "${BUILD_ROOT}/usr/share/deb-slim/static" \
  "${BUILD_ROOT}/etc/deb-slim" \
  "${BUILD_ROOT}/etc/systemd/system" \
  "${DIST_DIR}"

cp "${ROOT_DIR}/packaging/DEBIAN/control" "${BUILD_ROOT}/DEBIAN/control"
sed -i "s/^Version:.*/Version: ${VERSION}/" "${BUILD_ROOT}/DEBIAN/control"
cp "${ROOT_DIR}/packaging/DEBIAN/conffiles" "${BUILD_ROOT}/DEBIAN/conffiles"
for script in postinst prerm postrm; do
  cp "${ROOT_DIR}/packaging/DEBIAN/${script}" "${BUILD_ROOT}/DEBIAN/${script}"
  chmod 0755 "${BUILD_ROOT}/DEBIAN/${script}"
done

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
chmod 0640 "${BUILD_ROOT}/etc/deb-slim/rules.yaml"

for unit in deb-slim-worker.socket deb-slim-worker.service deb-slim-web.service; do
  cp "${ROOT_DIR}/packaging/${unit}" "${BUILD_ROOT}/etc/systemd/system/${unit}"
  chmod 0644 "${BUILD_ROOT}/etc/systemd/system/${unit}"
done

cp "${ROOT_DIR}/packaging/tmpfiles.d/deb-slim.conf" "${BUILD_ROOT}/usr/lib/tmpfiles.d/deb-slim.conf"
chmod 0644 "${BUILD_ROOT}/usr/lib/tmpfiles.d/deb-slim.conf"

dpkg-deb --root-owner-group --build "${BUILD_ROOT}" "${DIST_DIR}/${PKG_NAME}.deb"
(cd "${DIST_DIR}" && sha256sum "${PKG_NAME}.deb" > "${PKG_NAME}.deb.sha256")

echo "Paquet généré : ${DIST_DIR}/${PKG_NAME}.deb"
cat "${DIST_DIR}/${PKG_NAME}.deb.sha256"
