#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=28365e5868a894ce450e29bf5f50f7a41973292edec3e6130c65e9401d2ddcbc ;;
    aarch64-apk) hash=4ae1369c7c86c511314374e246e69f662c62f9ae1e2214472710a8acd34aa0f5 ;;
    x86_64-opkg) hash=45e5f310ee9877691fafd81cafb063f2d51f4f5bf4e591197a5bb7842efe1b9c ;;
    x86_64-apk) hash=e79de3a49ea1e33667b7666c70106ef8b29ed1b73937e8e63c06d6f4801780ca ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.31.0-beta/Atlas-0.31.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
