#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=5332375dfe87bc7971b4f25b8c003610392e303f4d0451f3386661559d1245db ;;
    aarch64-apk) hash=08fac371bc0c8157a07ce5bfae593eba70e1ec6707927e04aa427a633dc7e31e ;;
    x86_64-opkg) hash=f9cc05882591109d216859c73869654366748618043c633f89992753672776a1 ;;
    x86_64-apk) hash=53963362dd550b3f1c310eecdf1f1012ed19ab9581d636d5c179c95fb541631f ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.6-beta/Atlas-0.37.6-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
