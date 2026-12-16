#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=389a774b5efd4c155c8afef5a91860963f031212703973d6870dfbad45014d64 ;;
    aarch64-apk) hash=f88888b945d3d5a5f420407fe1fa6eb93649d73b772f21f87acb9b1e3738f31a ;;
    x86_64-opkg) hash=66346b06f15d8806e175f0cfe5ec7b95d389f804747d6dc458415bbec787e2d8 ;;
    x86_64-apk) hash=5fb2db456ee513361e38f46b93c9889a3fe583fd7cb535061f802235987ccc23 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.34.0-beta/Atlas-0.34.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
