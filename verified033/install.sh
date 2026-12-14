#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=d70de0b664b6413531e7307fa0af30f023dd2b709f24f5c77d86173d7f8a7c7e ;;
    aarch64-apk) hash=9bcb610c3d68c70620fd0002ccb7c72c930acfafc9d3a8e93b23f5a8b3f2bf8d ;;
    x86_64-opkg) hash=cf7557e558a33b45ba71dcba1deb71be3a320b58d68c0d8013cb2ed9ff50ded5 ;;
    x86_64-apk) hash=86c1a65bab2c75894b1eb1ff49a2eedcccc8e5b826303e4cf46af2f0f3722ddf ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.33.0-beta/Atlas-0.33.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
