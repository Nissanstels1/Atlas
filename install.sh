#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=a3e6420d4ba60ef40ca4e6fe8dfd40a2e5e79d00e02ccbaa69cd82b3af3f247d ;;
    aarch64-apk) hash=a7fa784015fe8461efc613d4f04ffe58c6545ce42ab91a362d1712187f58d71d ;;
    x86_64-opkg) hash=5ccc94dfc07f179611742541c5e063e973d1979a3dae27ca4fcc2e333f82e63b ;;
    x86_64-apk) hash=f0c963663ac82fc9de33c774df26b9b7994253afc63669a002354437b2ee6725 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.2-beta/Atlas-0.37.2-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
