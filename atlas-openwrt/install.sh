#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=48c63233481dd0fcb7f4a7022d6beddc399b53f1f9b754c8a283fb24241da7a2 ;;
    aarch64-apk) hash=60a78e6029aaafd99e4a26796f439c96e546a45062b645247a197575a57cb6f4 ;;
    x86_64-opkg) hash=8668d568e9624ebd191ebdb6ab4ebf3ccce85d681579fa51a02dd0311fc8fccb ;;
    x86_64-apk) hash=a64c6b87534d0e073e80727a4b86e9621e3b710083b7f561a1950b49ff125125 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.7-beta/Atlas-0.37.7-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
