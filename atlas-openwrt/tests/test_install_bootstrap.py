"""Verify the single-file distribution without modifying a running router."""
import io,hashlib,tarfile,os,sys,subprocess,tempfile,shutil,unittest,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SHELL=shutil.which('sh') or ('C:/Program Files/Git/bin/sh.exe' if os.name=='nt' else None)

def shell_path(p):
    p=p.resolve().as_posix()
    return '/'+p[0].lower()+p[2:] if os.name=='nt' else p

class BundleTests(unittest.TestCase):
    def test_pins(self):
        script=(ROOT/'install.sh').read_text()
        if (ROOT.parent/'install.sh').exists():self.assertEqual(script,(ROOT.parent/'install.sh').read_text())
        self.assertNotIn('repair',script)
        self.assertNotIn('ui-refresh',script)
        self.assertEqual(len(re.findall('hash=[0-9a-f]{64}',script)),4)

    @unittest.skipUnless((ROOT/'dist').is_dir() and SHELL,'build packages first')
    def test_packages(self):
        for arch in ['aarch64','x86_64']:
            for manager in ['opkg','apk']:
                with self.subTest(arch=arch,manager=manager):
                    raw=(ROOT/'dist'/('Atlas-'+re.search(r'PKG_VERSION:=(\S+)',(ROOT/'Makefile').read_text())[1]+'-'+arch+'-'+manager+'.run')).read_bytes()
                    self.assertIn(hashlib.sha256(raw).hexdigest(),(ROOT/'install.sh').read_text())
                    header,payload=raw.split(b'\nexit 1\n',1)
                    header=header.decode()+'\nexit 1\n'
                    self.assertIn(hashlib.sha256(payload).hexdigest(),header)
                    self.assertIn('tail -n +'+str(header.count('\n')+1)+' ',header)
                    with tarfile.open(fileobj=io.BytesIO(payload)) as t:
                        self.assertEqual(len(t.getnames()),2)
                        for name in t.getnames():
                            self.assertEqual(t.extractfile(name).read(),(ROOT/'dist'/name).read_bytes())
                    for corrupt in [False,True]:
                        with tempfile.TemporaryDirectory() as tmp:
                            root=Path(tmp);base=shell_path(root)
                            (root/'openwrt_release').write_text("DISTRIB_RELEASE='24.10.1'\n")
                            (root/'atlas').mkdir()
                            (root/'pycache').mkdir()
                            (root/'views').mkdir()
                            (root/'menu.json').write_text('{"admin/services/atlas":{"action":{"path":"atlas/overview_00000000"}}}')
                            (root/'views/overview_00000000.js').write_text('active')
                            (root/'views/overview_00000001.js').write_text('custom')
                            previous=ROOT/'root/www/luci-static/resources/view/atlas/overview_5fe737a9.js'
                            old=root/'views'/previous.name
                            if previous.exists():old.write_bytes(previous.read_bytes())
                            index=root/'cache.d92e9938.json' 
                            index.write_text('old')
                            stale=root/'pycache/version.pyc'
                            stale.write_bytes(b'old')
                            (root/'atlas/state.json').write_text('unchanged')
                            for name,cmd in {'id':'echo 0','uname':'echo '+arch,manager:'echo "$*" >> "' +base+'/calls"','rpcd':'exit 0','ubus':'echo atlas','backend':"echo '{\"status\":{}}'",'python3':'exec "'+shell_path(Path(sys.executable))+'" "$@"'}.items():
                                p=root/name;p.write_bytes(('#!/bin/sh\n'+cmd+'\n').encode());p.chmod(0o755)
                            script=header.replace('/www/luci-static/resources/view/atlas',base+'/views').replace('/usr/share/luci/menu.d/luci-app-atlas.json',base+'/menu.json').replace('/usr/lib/atlas/__pycache__',base+'/pycache').replace('/etc/openwrt_release',base+'/openwrt_release').replace('/etc/atlas',base+'/atlas').replace('/tmp/atlas30.',base+'/tmp.').replace('/tmp/luci-indexcache',base+'/cache').replace('/etc/init.d/rpcd',base+'/rpcd').replace('/usr/libexec/rpcd/atlas',base+'/backend').replace('/usr/bin/python3',base+'/python3')
                            script=script.replace("pathlib.Path('"+base+"/", "pathlib.Path('"+root.as_posix()+"/")
                            script='PATH="'+base+':/usr/bin:/bin"; export PATH\n'+script
                            script=re.sub(r'tail -n \+\d+', 'tail -n +'+str(script.count('\n')+1),script)
                            (root/'test.run').write_bytes(script.encode()+(payload[:-1] if corrupt else payload))
                            r=subprocess.run([SHELL,base+'/test.run'],capture_output=True,timeout=35)
                            self.assertEqual(r.returncode==0,not corrupt,r.stderr[:300])
                            self.assertEqual((root/'calls').exists(),not corrupt)
                            self.assertEqual((root/'views/overview_00000001.js').read_text(),'custom')
                            self.assertEqual((root/'views/overview_00000000.js').read_text(),'active')
                            if previous.exists():self.assertEqual(old.exists(),corrupt)
                            self.assertEqual(stale.exists(),corrupt)
                            self.assertEqual(index.exists(),corrupt)
                            if not corrupt:
                                self.assertEqual((root/'atlas/upgrade-backup.json').read_text(),'unchanged')
                                self.assertEqual((root/'calls').read_text().count('luci-app-atlas'),1)
if __name__=='__main__':unittest.main()
