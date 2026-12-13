#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=b2ddde41ed5bfb8a472a3337f68453b6f445642e1f402dfea52ab31ca49b0534 ;;
    aarch64-apk) hash=a989dbf8041a7345e93e2de713e500490d6d475426266753d3684efb66eda82a ;;
    x86_64-opkg) hash=6e0c8b39d6f102eca6fb4877e469eebddc819641fe8ff835451363e43ad853d9 ;;
    x86_64-apk) hash=8b04944bb98ca992d630ef94b0f742b33cdc760b90fa4a2e604f3373c84f05bf ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.30.0-beta/Atlas-0.30.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
