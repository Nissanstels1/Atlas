#!/usr/bin/env python3
"""Install the verified Atlas interface and routing update without changing network settings."""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import urllib.request

FILES = (
    ('root/usr/lib/atlas/core.py',
     '4597f1e7aeb29fc90eb5e325259d3b8ca39465ab77d4a6214312bf57cabdcb7c'),
    ('root/usr/lib/atlas/atlas.py',
     '18c0431528b9baf75f5f9b27f1e414da0a333725a8928145c3b991f492799a8e'),
    ('root/usr/lib/atlas/adaptive_routing.py',
     'd67b28cd6d4aaa7dd998f53669909be90cdfe579c325bc21b8def14a37389a48'),
    ('root/www/luci-static/resources/view/atlas/overview.js',
     '9d268d2591acd92ec55331ab987b6ba97b0e9384e38613cefdf1cead6a2a387f'),
    ('root/www/luci-static/resources/view/atlas/overview_9d268d25.js',
     '9d268d2591acd92ec55331ab987b6ba97b0e9384e38613cefdf1cead6a2a387f'),
    ('root/usr/share/luci/menu.d/luci-app-atlas.json',
     'e873dd1d090cc18a97912785977c94ea290742f0333d424d7db3897d7a2374ac'),
)


def download(url):
    request = urllib.request.Request(url)
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read(1048577)


def atomic_write(path, content, mode):
    fd, temporary = tempfile.mkstemp(prefix='.atlas-ui-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(content)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def install(ref, root=Path('/'), fetch=download):
    if not re.fullmatch(r'[0-9a-f]{40}', ref):
        raise ValueError('A full source commit is required')
    base = 'https://raw.githubusercontent.com/Nissanstels1/Atlas/' + ref + '/atlas-openwrt/'
    staged = []
    for relative, expected in FILES:
        content = fetch(base + relative)
        if len(content) > 1048576 or hashlib.sha256(content).hexdigest() != expected:
            raise ValueError('Atlas update checksum mismatch; no files changed')
        target = Path(root) / relative[len('root/'):]
        staged.append((target, content))
    originals = {}
    for target, _ in staged:
        if target.exists() and not target.is_file():
            raise ValueError('Interface target is not a file')
        originals[target] = ((target.read_bytes(), stat.S_IMODE(target.stat().st_mode))
                             if target.exists() else None)
    changed = []
    try:
        # The menu is switched last, after the new view has been installed.
        for target, content in staged:
            old = originals[target]
            atomic_write(target, content, old[1] if old else 0o644)
            changed.append(target)
    except BaseException:
        for target in reversed(changed):
            old = originals[target]
            if old is None:
                target.unlink(missing_ok=True)
            else:
                atomic_write(target, old[0], old[1])
        raise
    print('Verified Atlas update installed. Apply once in Atlas for the new background worker.')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: install-ui-refresh.py COMMIT')
    install(sys.argv[1])
