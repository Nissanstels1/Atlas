#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
    aarch64-opkg) hash=6324fee66802fbdde50583cbadf5fba655311cac690f0ef53925090a0c74153f ;;
    aarch64-apk) hash=911353e66c72e00eb5cb9fcbd0109a4c8b29ac1a2001401744d94921ab870228 ;;
    x86_64-opkg) hash=04ce1164bf8f17ee28d506c4611f2b7006f5a6eeb532452ac1eae8fa6849c7f2 ;;
    x86_64-apk) hash=993fec040b5d954a9c337f062aca173ac0030221640e51276834a36409581ae6 ;;
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.0-beta/Atlas-0.37.0-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
