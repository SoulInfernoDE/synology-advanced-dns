#!/bin/bash
# Build the Advanced DNS DSM package (noarch SPK for DSM 7.0+).
#
#   ./build.sh   -> dist/AdvancedDNS-<version>-noarch.spk
#
# Requirements: bash, tar, gzip, python3 (build time only).
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$PWD"
PKG="AdvancedDNS"
APP="SYNO.SDS.AdvancedDNS.Application"
VERSION="$(tr -d '[:space:]' < VERSION)"
MAINTAINER="${MAINTAINER:-Advanced DNS Project}"
PROJECT_URL="https://github.com/SoulInfernoDE/synology-advanced-dns"
BUILD="$ROOT/build"
STAGE="$BUILD/stage"
OUT="$ROOT/dist"
T="$STAGE/target"

rm -rf "$BUILD"
mkdir -p "$T" "$STAGE/spk" "$OUT"

# Checks before packaging.
python3 -I tests/check_i18n.py
python3 -m py_compile src/bin/advanced-dns src/ui/api.cgi src/lib/advdns/*.py src/lib/advdns/providers/*.py

# --- package.tgz contents (installed to /var/packages/<package>/target) ---
cp -a src/bin src/lib src/ui "$T/"
find "$T" -name '__pycache__' -prune -exec rm -rf {} +
echo "$VERSION" > "$T/VERSION"
# DSM serves the UI without cache headers: version the asset URLs so browsers
# load the new files after a package update.
sed -i "s/\"\(app\.js\|app\.css\|theme\.js\)\"/\"\1?v=${VERSION}\"/" "$T/ui/index.html"
cp LICENSE "$T/LICENSE"

find "$T" -type d -exec chmod 755 {} +
find "$T" -type f -exec chmod 644 {} +
chmod 755 "$T/bin/advanced-dns" "$T/ui/api.cgi"

tar --owner=0 --group=0 --numeric-owner --sort=name -C "$T" -czf "$STAGE/spk/package.tgz" .

# --- SPK control files ---
cp -a package/conf package/scripts package/WIZARD_UIFILES "$STAGE/spk/"
chmod 755 "$STAGE"/spk/scripts/*
cp package/PACKAGE_ICON.PNG package/PACKAGE_ICON_256.PNG "$STAGE/spk/"
cp LICENSE "$STAGE/spk/LICENSE"

CHECKSUM="$(md5sum "$STAGE/spk/package.tgz" | cut -d' ' -f1)"

# Package Center descriptions: package/descriptions/<DSM language code>.txt
DESCRIPTIONS="description=\"$(tr -d '\n"' < package/descriptions/enu.txt)\""
for f in package/descriptions/*.txt; do
  code="$(basename "$f" .txt)"
  DESCRIPTIONS+=$'\n'"description_${code}=\"$(tr -d '\n"' < "$f")\""
done
cat > "$STAGE/spk/INFO" <<INFO
package="$PKG"
version="$VERSION"
os_min_ver="7.0-40000"
displayname="Advanced DNS"
$DESCRIPTIONS
maintainer="$MAINTAINER"
maintainer_url="$PROJECT_URL"
support_url="$PROJECT_URL/issues"
arch="noarch"
thirdparty="yes"
beta="yes"
dsmuidir="ui"
dsmappname="$APP"
startable="yes"
ctl_stop="yes"
silent_upgrade="yes"
support_center="no"
checksum="$CHECKSUM"
INFO

SPK="$OUT/${PKG}-${VERSION}-noarch.spk"
rm -f "$SPK"
tar --owner=0 --group=0 --numeric-owner -C "$STAGE/spk" -cf "$SPK" \
  INFO package.tgz scripts conf WIZARD_UIFILES PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG LICENSE
echo "built $SPK ($(du -h "$SPK" | cut -f1))"
