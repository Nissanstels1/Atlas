#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=cc1ee20fdd910f60fca3f90c46f98eddb253d0dbb5fc8e25dbaaee27b6b479ac ;;
    aarch64-apk) hash=4a7238d1e118aa7b2bfe48b6cd73b44ee2e0207010c43d57159c0fdf6abb207a ;;
    x86_64-opkg) hash=06ef1641e0ee15af1832e946512dac60d1a7089426141c66a7c4fd579b03559c ;;
    x86_64-apk) hash=9290b89128f231e964267982d5e6a727ec799deaf5b61b6479cd5d954ee3aa24 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.4-beta/Atlas-0.37.4-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
