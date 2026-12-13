"""Run the public bootstrap against isolated package-manager/RPC fixtures."""
import hashlib
import ast
import json
import re
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SHELL = shutil.which('sh') or ('C:/Program Files/Git/bin/sh.exe' if os.name == 'nt' else None)


def shell_path(path):
    value = Path(path).resolve().as_posix()
    return '/' + value[0].lower() + value[2:] if os.name == 'nt' else value


@unittest.skipUnless(SHELL, 'POSIX shell is required')
class BootstrapTests(unittest.TestCase):
    def test_entrypoints_match_when_root_is_present(self):
        entry = ROOT.parent / 'install.sh'
        if entry.is_file():
            self.assertEqual((ROOT / 'install.sh').read_bytes(), entry.read_bytes())

    def test_bundled_bootstrap_matches_current_overlay(self):
        digest = hashlib.sha256((ROOT / 'tools/repair-nanopi-audit.sh').read_bytes()).hexdigest()
        self.assertIn(digest, (ROOT / 'install.sh').read_text())
        ui_digest = hashlib.sha256((ROOT / 'tools/install-ui-refresh.py').read_bytes()).hexdigest()
        self.assertIn(ui_digest, (ROOT / 'install.sh').read_text())

    def test_repair_manifest_and_selected_view_match_sources(self):
        script = (ROOT / 'tools/repair-nanopi-audit.sh').read_text()
        match = re.search(r'^files=(\{.*\})$', script, re.M)
        self.assertIsNotNone(match)
        files = ast.literal_eval(match.group(1))
        for relative, expected in files.items():
            # These files are updated by the subsequent verified overlay step.
            if relative in ('root/usr/lib/atlas/core.py', 'root/usr/lib/atlas/atlas.py',
                            'root/usr/lib/atlas/adaptive_routing.py',
                            'root/www/luci-static/resources/view/atlas/overview.js',
                            'root/usr/share/luci/menu.d/luci-app-atlas.json'):
                continue
            with self.subTest(path=relative):
                content = (ROOT / relative).read_bytes()
                self.assertEqual(hashlib.sha256(content).hexdigest(), expected)
        menu = json.loads((ROOT / 'root/usr/share/luci/menu.d/luci-app-atlas.json').read_text())
        name = menu['admin/services/atlas']['action']['path'].split('/')[-1] + '.js'
        source = (ROOT / 'root/www/luci-static/resources/view/atlas/overview.js').read_bytes()
        versioned = 'root/www/luci-static/resources/view/atlas/' + name
        ui_script = (ROOT / 'tools/install-ui-refresh.py').read_text()
        ui_files = ast.literal_eval(re.search(r'^FILES = (\(.*?\n\))', ui_script, re.M | re.S).group(1))
        ui_manifest = dict(ui_files)
        self.assertIn(versioned, ui_manifest)
        self.assertEqual(set(ui_manifest), {
            'root/usr/lib/atlas/core.py', 'root/usr/lib/atlas/atlas.py',
            'root/usr/lib/atlas/adaptive_routing.py',
            'root/www/luci-static/resources/view/atlas/overview.js',
            versioned,
            'root/usr/share/luci/menu.d/luci-app-atlas.json',
        })
        for relative, expected in ui_manifest.items():
            self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), expected)
        self.assertEqual((ROOT / versioned).read_bytes(), source)
        self.assertIn(hashlib.sha256(source).hexdigest()[:8], name)

    def run_fixture(self, manager, failure=''):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            binaries = base / 'bin'
            binaries.mkdir()
            log = base / 'operations'
            release = base / 'openwrt_release'
            release.write_text("DISTRIB_RELEASE='24.10.1'\n")
            installer = base / 'installer.sh'
            installer.write_text('#!/bin/sh\necho release >> "' + shell_path(log) + '"\n')
            repair=base / 'repair.sh'
            repair.write_text('#!/bin/sh\necho repair >> "'+shell_path(log)+'"\n')
            ui_helper=base / 'ui-refresh.py'
            ui_helper.write_text('from pathlib import Path\nPath('+repr(str(log))+').open("a").write("ui\\n")\n' +
                                 ('raise SystemExit(1)\n' if failure == 'ui' else ''))
            rpcd=base / 'rpcd'
            rpcd.write_text('#!/bin/sh\necho rpcd >> "'+shell_path(log)+'"\n')
            rpcd.chmod(0o755)
            backend = base / 'atlas'
            backend.write_text('#!/bin/sh\n' + ('exit 1' if failure == 'backend' else "echo '[]'" if failure == 'methods' else "echo '{\"status\":{}}'") + '\n')
            backend.chmod(0o755)
            python = base / 'python3'
            if failure != 'python':
                python.write_text('#!/bin/sh\nexec "' + shell_path(sys.executable) + '" "$@"\n')
                python.chmod(0o755)
            bodies = {
                'id': 'echo 0', 'uname': 'echo aarch64',
                'wget': 'case "$4" in *repair-nanopi-audit.sh) cp "'+shell_path(repair)+'" "$3";; *install-ui-refresh.py) cp "'+shell_path(ui_helper)+'" "$3";; *) cp "'+shell_path(installer)+'" "$3";; esac',
                manager: 'echo "$*" >> "' + shell_path(log) + '"\n' + ('exit 1' if failure == 'manager' else 'exit 0'),
                'ubus': 'exit 1' if failure == 'rpc' else 'echo atlas',
                'sleep': 'exit 0',
            }
            for name, body in bodies.items():
                target = binaries / name
                target.write_text('#!/bin/sh\n' + body + '\n')
                target.chmod(0o755)
            source = (ROOT / 'install.sh').read_text()
            # OpenWrt itself has opkg/apk in /bin. Select only our fixture manager,
            # so an APK case on an opkg router cannot invoke its real manager.
            for command in ('opkg', 'apk'):
                source = source.replace('command -v '+command+' >/dev/null 2>&1',
                                        '[ -x "'+shell_path(binaries / command)+'" ]')
            source = source.replace('63bc588105e12aff89e9dff8713cc112a7130a7bb02517b593e90cde58e63497', hashlib.sha256(installer.read_bytes()).hexdigest())
            source=re.sub(r"'[0-9a-f]{64}'(?= \] \|\| \{ echo 'Post-release repair)","'"+hashlib.sha256(repair.read_bytes()).hexdigest()+"'",source)
            if failure != 'ui_checksum':
                source = source.replace('474ab0449d7db7ffa8cc8a2a78a12cd7a238c2b28405ba81eaa8dac18990f541',
                                        hashlib.sha256(ui_helper.read_bytes()).hexdigest())
            for original, target in [('/etc/openwrt_release', release), ('/usr/bin/python3', python), ('/usr/libexec/rpcd/atlas', backend),('/etc/init.d/rpcd',rpcd)]:
                source = source.replace(original, shell_path(target))
            source = source.replace('/tmp/atlas-bootstrap.', shell_path(base) + '/atlas-bootstrap.')
            script = base / 'bootstrap.sh'
            script.write_text(source)
            env = dict(os.environ, ATLAS_FIXTURE_BIN=shell_path(binaries))
            args = [SHELL, '-c', 'PATH="$ATLAS_FIXTURE_BIN:/usr/bin:/bin"; export PATH; exec sh "$1"', 'fixture', shell_path(script)]
            result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=30)
            return result, log.read_text() if log.exists() else ''

    def test_complete_install_opkg_and_apk(self):
        for manager in ('opkg', 'apk'):
            with self.subTest(manager=manager):
                result, operations = self.run_fixture(manager)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('python3-light', operations)
                self.assertIn('python3-cryptography', operations)
                self.assertIn('release', operations)
                self.assertIn('repair', operations)
                self.assertIn('ui', operations)
                self.assertIn('rpcd', operations)
                self.assertIn('backend verified', result.stdout)

    def test_incomplete_install_is_never_successful(self):
        for manager in ('opkg', 'apk'):
            for failure in ('python', 'manager', 'ui', 'ui_checksum', 'backend', 'methods', 'rpc'):
                with self.subTest(manager=manager, failure=failure):
                    result, operations = self.run_fixture(manager, failure)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn('backend verified', result.stdout)
                    if failure in ('python', 'manager'):
                        self.assertNotIn('release', operations)
                    if failure in ('ui', 'ui_checksum'):
                        self.assertNotIn('rpcd', operations)


if __name__ == '__main__':
    unittest.main()
