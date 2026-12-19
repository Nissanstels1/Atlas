#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=3ef59d446a4da97a059232eb90675cec31bb74b111b4e1e4cfd39bdf76d5bf71 ;;
    aarch64-apk) hash=6befb1959702d2c3a04fe1f2d945d9373a3a216ac33ad5866bff3f3de357016c ;;
    x86_64-opkg) hash=750f6fdc0a97600df7e379d62ddebde5df466c79a7e40cf052858063546fa6cb ;;
    x86_64-apk) hash=5f538439cfa799721204d6ade404b7c145d11d1d0a476ce836cd6ba4216eb05b ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.5-beta/Atlas-0.37.5-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
