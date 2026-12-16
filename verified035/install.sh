#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=777d714a898ce34f841ecefdc73002f5de64f2c57321effc317186c79769cdc6 ;;
    aarch64-apk) hash=c48ccdc71631c697b1fc1989184d5672a68c77ce7626dbef5e90a8b5a8123e38 ;;
    x86_64-opkg) hash=bfd7fc29a267181b8d187bb2810866a0215f29f8dc36d3bad49223a9bbf84e20 ;;
    x86_64-apk) hash=cc9524f6694545a905e4a683d881af155b8a811209d972bd9a4b8dd79f14049b ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.35.0-beta/Atlas-0.35.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
