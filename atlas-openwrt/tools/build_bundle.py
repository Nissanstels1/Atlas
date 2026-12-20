from pathlib import Path
import hashlib,io,tarfile
root=Path(__file__).resolve().parents[1]
dist=root/'dist'
sha=lambda data:hashlib.sha256(data).hexdigest()
# Remove only byte-identical Atlas assets from known past releases.
def obsolete_assets():
    views=root/'root/www/luci-static/resources/view/atlas'
    import json
    return json.loads(Path(__file__).with_name("obsolete-assets.json").read_text()) | {p.name:sha(p.read_bytes()) for p in sorted(views.glob('overview_????????.js'))
            if p.read_bytes()!=(views/'overview.js').read_bytes()}

def bundle(arch,kind):
    cpu='aarch64_generic' if arch=='aarch64' else arch
    manager='opkg' if kind=='ipk' else 'apk'
    app='luci-app-atlas_0.37.7-1_all.ipk' if kind=='ipk' else 'luci-app-atlas-0.37.7-r1.apk'
    engine='atlas-engine_1.13.21-12_'+cpu+'.ipk' if kind=='ipk' else 'atlas-engine-1.13.21-r12'+('_'+cpu if arch=='aarch64' else '')+'.apk'
    data=io.BytesIO()
    with tarfile.open(fileobj=data,mode='w') as archive:
        for name in (app,engine):
            raw=(dist/name).read_bytes()
            info=tarfile.TarInfo(name)
            info.size=len(raw)
            archive.addfile(info,io.BytesIO(raw))
    raw=data.getvalue()
    head="""#!/bin/sh
set -eu
umask 077
[ "$(id -u)" = 0 ] && [ -f /etc/openwrt_release ] || exit 1
[ "$(uname -m)" = '@ARCH@' ] && command -v @MANAGER@ >/dev/null || { echo 'Wrong architecture or package manager'; exit 1; }
. /etc/openwrt_release
echo "$DISTRIB_RELEASE" | awk -F. 'NF==3 && $1~/^[0-9]+$/ && $2~/^[0-9]+$/ && $3~/^[0-9]+$/ && ($1>24 || ($1==24 && ($2>10 || ($2==10 && $3>=1)))) {ok=1} END{exit !ok}' || exit 1
dir=$(mktemp -d /tmp/atlas30.XXXXXX)
trap 'rm -rf "$dir"' EXIT HUP INT TERM
[ "$(tail -n +@LINE@ "$0" | sha256sum | awk '{print $1}')" = '@SHA@' ] || { echo 'Corrupt payload'; exit 1; }
tail -n +@LINE@ "$0" | tar -xf - -C "$dir"
mkdir -p /etc/atlas
if [ "${1:-}" != --rollback ] && [ -f /etc/atlas/state.json ]; then
    cp /etc/atlas/state.json /etc/atlas/upgrade-backup.json.tmp
    chmod 600 /etc/atlas/upgrade-backup.json.tmp
    mv /etc/atlas/upgrade-backup.json.tmp /etc/atlas/upgrade-backup.json
fi
@INSTALL@
rm -f /usr/lib/atlas/__pycache__/*.pyc
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.????????.json
/usr/bin/python3 - <<'PYASSET'
import json,hashlib,pathlib,re
views=pathlib.Path('/www/luci-static/resources/view/atlas')
menu=pathlib.Path('/usr/share/luci/menu.d/luci-app-atlas.json')
if menu.is_file() and views.is_dir() and not views.is_symlink():
    active=json.loads(menu.read_bytes())['admin/services/atlas']['action']['path'].split('/')[-1]+'.js'
    if (views/active).is_file():
        for name,digest in @CLEAN@.items():
            f=views/name
            if name==active or not re.fullmatch('overview_[0-9a-f]{8}[.]js',name):continue
            try:
                if not f.is_symlink() and f.is_file() and f.stat().st_size<=1048576 and hashlib.sha256(f.read_bytes()).hexdigest()==digest:f.unlink()
            except OSError:pass
PYASSET
/etc/init.d/rpcd restart
/usr/libexec/rpcd/atlas list > "$dir/methods.json"
/usr/bin/python3 -c 'import json,sys; sys.exit(0 if "status" in json.load(open(sys.argv[1])) else 1)' "$dir/methods.json"
i=0
while [ "$i" -lt 30 ]; do
    if [ "$(ubus list atlas 2>/dev/null || true)" = atlas ]; then
        echo 'Atlas 0.37.7 installed. Open LuCI and apply settings.'
        exit 0
    fi
    i=$((i+1))
    sleep 1
done
echo 'Atlas RPC unavailable'
exit 1
"""
    install='case "${1:-}" in --rollback) set -- --force-downgrade ;; --managed) set -- ;; *) opkg update; set -- luci ;; esac\nopkg install "$@" "$dir"/@ENGINE@ "$dir"/@APP@' if kind=='ipk' else 'case "${1:-}" in --rollback|--managed) set -- --no-network ;; *) apk update; apk add luci; set -- ;; esac\napk add "$@" --allow-untrusted "$dir"/@ENGINE@ "$dir"/@APP@'
    head=head.replace('@CLEAN@',repr(obsolete_assets())).replace('@INSTALL@',install).replace('@ENGINE@',engine).replace('@APP@',app).replace('@SHA@',sha(raw)).replace('@MANAGER@',manager).replace('@ARCH@',arch)
    head=head.replace('@LINE@',str(head.count('\n')+1))
    path=dist/('Atlas-0.37.7-'+arch+'-'+manager+'.run')
    path.write_bytes(head.encode()+raw)
    return path

if __name__=='__main__':
    cases=[]
    for arch in ['aarch64','x86_64']:
        for kind in ['ipk','apk']:
            p=bundle(arch,kind)
            cases.append('    '+arch+'-'+('opkg' if kind=='ipk' else 'apk')+') hash='+sha(p.read_bytes())+' ;;')
    script="""#!/bin/sh
set -eu
umask 077
if command -v opkg >/dev/null; then manager=opkg
elif command -v apk >/dev/null; then manager=apk
else exit 1; fi
platform="$(uname -m)-$manager"
case "$platform" in
"""+'\n'.join(cases)+"""
    *) echo 'Unsupported architecture'; exit 1 ;;
esac
pkg=$(mktemp /tmp/atlas-installer.XXXXXX)
trap 'rm -f "$pkg"' EXIT HUP INT TERM
wget -O "$pkg" "https://github.com/Nissanstels1/Atlas/releases/download/v0.37.7-beta/Atlas-0.37.7-$platform.run"
[ "$(sha256sum "$pkg" | awk '{print $1}')" = "$hash" ] || { echo 'Installer checksum mismatch'; exit 1; }
sh "$pkg"
"""
    (root/'install.sh').write_bytes(script.encode())
    (root.parent/'install.sh').write_bytes(script.encode())
    (dist/'SHA256SUMS').write_text(''.join(sha(p.read_bytes())+'  '+p.name+'\n' for p in sorted(dist.iterdir()) if p.suffix in ('.run','.ipk','.apk')),encoding='ascii',newline='\n')
