"""On-demand release checks. No shell command, URL or package supplied by LuCI."""
import http.client
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.request import build_opener, HTTPRedirectHandler, Request
from urllib.parse import urlsplit
from version import VERSION

KEY=bytes.fromhex('18885eafce9915ac6aa3542341b043f02183150db415848111e3164c482ae367')
REPO='Nissanstels1/Atlas'
BASE='https://github.com/'+REPO+'/releases/download/'
API='https://api.github.com/repos/'+REPO+'/releases?per_page=30'
INSTALLER='https://raw.githubusercontent.com/'+REPO+'/main/install.sh'
LIMIT=24*1024*1024
STATE=Path('/etc/atlas/state.json')
CONFIG=Path('/var/run/atlas/config.json')
INIT='/etc/init.d/atlas'

class UpdateError(Exception):pass

class SecureRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        url=urlsplit(newurl)
        if url.scheme!='https' or url.hostname not in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com','api.github.com'):
            raise UpdateError('РќРµРґРѕРїСѓСЃС‚РёРјС‹Р№ Р°РґСЂРµСЃ Р·Р°РіСЂСѓР·РєРё')
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def fetch(url,limit,target=None):
    deadline=time.monotonic()+80
    req=Request(url,headers={'User-Agent':'Atlas-OpenWrt/'+VERSION})
    result=bytearray()
    with build_opener(SecureRedirect).open(req,timeout=12) as res:
        if res.status!=200:raise UpdateError('Р¤Р°Р№Р» РЅРµРґРѕСЃС‚СѓРїРµРЅ')
        while True:
            chunk=res.read(65536)
            if not chunk:break
            limit-=len(chunk)
            if limit<0 or time.monotonic()>deadline:raise UpdateError('РџСЂРµРІС‹С€РµРЅ Р»РёРјРёС‚ Р·Р°РіСЂСѓР·РєРё')
            if target is None:result.extend(chunk)
            else:target.write(chunk)
    return bytes(result)

def platform():
    arch=os.uname().machine
    manager='opkg' if shutil.which('opkg') else 'apk' if shutil.which('apk') else ''
    if arch not in ('aarch64','x86_64') or not manager:raise UpdateError('РќРµС‚ СЃР±РѕСЂРєРё РґР»СЏ СЌС‚РѕР№ РїР»Р°С‚С„РѕСЂРјС‹')
    return arch+'-'+manager

def version(s):
    if not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}',s):raise UpdateError('РќРµРёР·РІРµСЃС‚РЅР°СЏ РІРµСЂСЃРёСЏ')
    return tuple(map(int,s.split('.')))

def manifest(v,platform_id):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    version(v)
    prefix=BASE+'v'+v+'-beta/'
    name='Atlas-'+v+'-'+platform_id+'.run'
    data=fetch(prefix+'SHA256SUMS',16384)
    sig=fetch(prefix+'SHA256SUMS.sig',64)
    try:Ed25519PublicKey.from_public_bytes(KEY).verify(sig,data)
    except Exception:raise UpdateError('РџРѕРґРїРёСЃСЊ РІС‹РїСѓСЃРєР° РЅРµ РїРѕРґС‚РІРµСЂР¶РґРµРЅР°')
    hashes=[s[:64] for s in data.decode('ascii').splitlines() if re.fullmatch('[a-f0-9]{64}  '+re.escape(name),s)]
    if len(hashes)!=1:raise UpdateError('Р’ РїРѕРґРїРёСЃР°РЅРЅРѕРј СЃРїРёСЃРєРµ РЅРµС‚ РїРѕРґС…РѕРґСЏС‰РµР№ СЃР±РѕСЂРєРё')
    return prefix+name,hashes[0]

def latest():
    versions=[VERSION]
    try:
        releases=json.loads(fetch(API,1048576))
        if not isinstance(releases,list) or not all(isinstance(r,dict) for r in releases):
            raise ValueError('release list')
    except (OSError,http.client.HTTPException,ValueError):
        # Read only a version hint. Never execute the script or trust its hashes.
        try:
            text=fetch(INSTALLER,16384).decode('utf-8')
        except (OSError,http.client.HTTPException,ValueError) as exc:
            raise UpdateError('GitHub не ответил на запрос версии. Повторите проверку позже.') from exc
        hints=re.findall(re.escape(BASE)+r'v([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})-beta/Atlas-\1-\$platform\.run"',text)
        if len(hints)!=1:raise UpdateError('Не удалось определить версию из установщика Atlas')
        return max([VERSION,hints[0]],key=version)
    for release in releases:
        tag=release.get('tag_name','')
        if not release.get('draft') and re.fullmatch(r'v\d{1,4}\.\d{1,4}\.\d{1,4}-beta',tag):
            versions.append(tag[1:-5])
    return max(versions,key=version)

def package(v,target):
    url,digest=manifest(v,platform())
    with target.open('xb') as f:fetch(url,LIMIT,f)
    h=hashlib.sha256()
    with target.open('rb') as f:
        for buf in iter(lambda:f.read(65536),b''):h.update(buf)
    if h.hexdigest()!=digest:raise UpdateError('РљРѕРЅС‚СЂРѕР»СЊРЅР°СЏ СЃСѓРјРјР° СѓСЃС‚Р°РЅРѕРІС‰РёРєР° РЅРµ СЃРѕРІРїР°Р»Р°')

def invoke(args,timeout):
    subprocess.run(args,timeout=timeout,check=True,stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def verify(expected,running):
    code="""import atlas,version,sys,json
assert version.VERSION==sys.argv[1]
state=atlas.state()
if sys.argv[2]=='1':
 assert atlas.service_running()
 assert isinstance(atlas.clash_request().get('proxies'),dict)
 assert json.load(open('/var/run/atlas/startup.json'))['local_ready']
"""
    for _ in range(10):
        try:
            if b'atlas' not in subprocess.check_output(['ubus','list','atlas'],timeout=4).splitlines():
                raise OSError('Atlas RPC unavailable')
            invoke(['/usr/bin/python3','-c',"import sys;sys.path.insert(0,'/usr/lib/atlas');"+code,expected,str(int(running))],6)
            return
        except (OSError,subprocess.SubprocessError):time.sleep(2)
    raise UpdateError('РќРµ СѓРґР°Р»РѕСЃСЊ РїСЂРѕРІРµСЂРёС‚СЊ Р·Р°РїСѓСЃРє Atlas')

def install(v,running):
    if version(v)<=version(VERSION):raise UpdateError('РЈСЃС‚Р°РЅРѕРІР»РµРЅР° Р°РєС‚СѓР°Р»СЊРЅР°СЏ РІРµСЂСЃРёСЏ')
    if shutil.disk_usage('/tmp').free<2*LIMIT+48*1024*1024 or shutil.disk_usage('/etc').free<36*1024*1024:
        raise UpdateError('РќРµРґРѕСЃС‚Р°С‚РѕС‡РЅРѕ РјРµСЃС‚Р° РґР»СЏ РѕР±РЅРѕРІР»РµРЅРёСЏ СЃ РѕС‚РєР°С‚РѕРј')
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='atlas-upgrade-') as tmp:
        d=Path(tmp)
        old,new=d/'previous.run',d/'next.run'
        package(VERSION,old)
        package(v,new)
        files=[STATE]+([CONFIG] if running else [])
        for p in files:shutil.copyfile(p,d/p.name)
        try:
            invoke(['sh',str(new),'--managed'],180)
            if running:invoke([INIT,'restart'],60)
            verify(v,running)
        except Exception:
            try:
                invoke(['sh',str(old),'--rollback'],180)
                for p in files:
                    temp=p.with_suffix('.restoring')
                    shutil.copyfile(d/p.name,temp)
                    temp.chmod(0o600)
                    temp.replace(p)
                if running:invoke([INIT,'restart'],60)
                verify(VERSION,running)
            except Exception:
                raise UpdateError('РћС€РёР±РєР° РѕС‚РєР°С‚Р°. РџСЂРѕРІРµСЂСЊС‚Рµ Atlas Рё СЂРµР·РµСЂРІРЅСѓСЋ РєРѕРїРёСЋ РЅР°СЃС‚СЂРѕРµРє')
            raise UpdateError('РћР±РЅРѕРІР»РµРЅРёРµ РѕС‚РјРµРЅРµРЅРѕ. РџСЂРµР¶РЅСЏСЏ РІРµСЂСЃРёСЏ РІРѕСЃСЃС‚Р°РЅРѕРІР»РµРЅР°')
