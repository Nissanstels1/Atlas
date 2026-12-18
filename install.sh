#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=f035b2e0c0844d3a31b7bc87d4304d4404b66ec4cbaab6a592f50c1077242150 ;;
    aarch64-apk) hash=e5a37093219ae6ba4c56ea704880ad96d39e69c4c11594fceac700800cb02cef ;;
    x86_64-opkg) hash=50939db3714d05f35ef1b21f4970eb7413da2d27b42b55c80afbd9aeb9c9152c ;;
    x86_64-apk) hash=d304ff57fab9361fc4b1877189c59d87e064dfd007e4e8e414d364c02494ddf5 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.36.0-beta/Atlas-0.36.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
