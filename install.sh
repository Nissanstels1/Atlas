#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=01887f1a79c609f60a0f71c6c3627fb3cdba61e54a58acba44afb5bd0e0e451d ;;
    aarch64-apk) hash=e6505ce377411cb708d1ca920371d0b6807a0eb8d1d523ff0ae1bb2a408dd712 ;;
    x86_64-opkg) hash=ae8a334ae3dac466ed6e59fd5f1fd32a61b43a2d27f1f1cb0bcbaf5c871bf03d ;;
    x86_64-apk) hash=317a2353388cf4e2eb4490661e5d04106130981086709fb52e6cee54077f8371 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.3-beta/Atlas-0.37.3-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
