#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=dc229863dfade059a4b61e87da380e6711fb51f44249a7eb425b075260238b73 ;;
    aarch64-apk) hash=3eb129d060444773d40c27396a5e56cd065b91d5859ebbc98b31bf312d9e8edb ;;
    x86_64-opkg) hash=97042880d61c14a5611608f521dc8a9a7f9594ace70bb342d5653c7d5055dd62 ;;
    x86_64-apk) hash=0806d9eae347a947d27004859d0745a170d640f289ed81127424d719fdda4f3d ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.1-beta/Atlas-0.37.1-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
