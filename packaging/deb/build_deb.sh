#!/bin/sh
# Build catflap_X.Y_all.deb (published as catflap-X.Y_all.deb) from the wheel.
# Usage: packaging/deb/build_deb.sh VERSION path/to/catflap-VERSION-py3-none-any.whl OUTDIR
# Needs only python3 and dpkg-deb (Debian/Ubuntu).
set -eu
v="$1"; whl="$2"; out="$3"
root=$(mktemp -d)
chmod 755 "$root"
site="$root/usr/lib/python3/dist-packages"
mkdir -p "$site" "$root/usr/bin" "$root/DEBIAN" "$root/usr/share/applications" \
         "$root/usr/share/icons/hicolor/scalable/apps" "$root/usr/share/doc/catflap"
python3 -m zipfile -e "$whl" "$site"
find "$site" -name '__pycache__' -prune -exec rm -rf {} +
cat > "$root/usr/bin/catflap" <<'PY'
#!/usr/bin/python3
import sys
from catflap.cli import main
sys.exit(main())
PY
cat > "$root/usr/bin/catflap-tray" <<'PY'
#!/usr/bin/python3
import sys
from catflap.launch import tray
sys.exit(tray())
PY
chmod 755 "$root/usr/bin/catflap" "$root/usr/bin/catflap-tray"
# Icon name changes every release so desktop icon caches can't show an old or missing icon.
rev=$(cat catflap/resources/catflap.svg catflap/version.py | sha256sum | cut -c1-8)
install -m644 catflap/resources/catflap.svg "$root/usr/share/icons/hicolor/scalable/apps/catflap.svg"
install -m644 catflap/resources/catflap.svg "$root/usr/share/icons/hicolor/scalable/apps/catflap-$rev.svg"
sed "s/^Icon=.*/Icon=catflap-$rev/" packaging/catflap.desktop > "$root/usr/share/applications/catflap.desktop"
cp LICENSE NOTICE README.md "$root/usr/share/doc/catflap/"
size=$(du -sk "$root/usr" | cut -f1)
cat > "$root/DEBIAN/control" <<CTL
Package: catflap
Version: $v
Architecture: all
Maintainer: CatFlap <noreply@github.com>
Installed-Size: $size
Depends: python3 (>= 3.11), python3-keyring, python3-cryptography, python3-jeepney, network-manager, iproute2, iputils-ping
Recommends: python3-pyside6.qtwidgets, python3-pyside6.qtgui, python3-pyside6.qtcore, python3-segno, wireguard-tools, libnss3-tools
Section: net
Priority: optional
Homepage: https://github.com/samschultzponsys/catflap
Description: Safe one-click WireGuard remote access to your sites
 CatFlap turns "I want remote access to site X" into a safe split-tunnel
 WireGuard connection managed by NetworkManager, provisioned through the
 UniFi gateway API or an imported .conf, and controlled from a tray icon.
CTL
cat > "$root/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
if command -v py3compile >/dev/null 2>&1; then py3compile -p catflap /usr/lib/python3/dist-packages/catflap || true; fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -q /usr/share/icons/hicolor || true; fi
SH
cat > "$root/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
find /usr/lib/python3/dist-packages/catflap -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
SH
chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"
mkdir -p "$out"
dpkg-deb --root-owner-group --build "$root" "$out/catflap-${v}_all.deb"
rm -rf "$root"
