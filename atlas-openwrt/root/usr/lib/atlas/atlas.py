#!/usr/bin/python3
"""Root-only backend. rpcd provides authentication; ACL grants individual methods."""
import contextlib
import calendar
import datetime
import base64
import copy
import fcntl
import http.client
import ipaddress
import json
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from probes import probe_batch, probe_workers
from maintenance import prune_artifacts
from launch_cache import base_tag, normalized_config, normalized_proxies, wire_request, prepare as prepare_launch_cache
from sections import section_dashboard, choose_section, test_section
from planner import safe_config, explain_route, conflicts
from firewall_diag import inspect as inspect_firewall
from version import VERSION
import network_policy
from resources import snapshot
from backups import MAX_BACKUP_BYTES, make_backup, restore_state
from urllib.parse import urlsplit, quote, urlencode
from download_policy import DownloadPolicy
from site_policy import SitePolicy
from security import compare_client, fingerprint
from core import AtlasError, MAX_BYTES, MAX_RULE_LIST_ENTRIES, MAX_SUBSCRIPTIONS, MAX_TOTAL_NODES, all_nodes, custom_auto_policy, real_ip_resolution_active, country_for_node, country_source_for_node, defaults, filter_nodes, host, make_config, parse_subscription, privacy_checks, rank_auto_candidates, rule_set_format, rule_list_url, section_node_prefix, selection_nodes, source_filters, subscription_headers, subscription_url, text, validate_settings

DATA = Path('/etc/atlas')
RUN = Path('/var/run/atlas')
STATE = DATA / 'state.json'
CONFIG = RUN / 'config.json'
SCRIPT = '/usr/lib/atlas/atlas.py'
BINARY = __import__('engine_features').binary_path()
MAX_INLINE_PROFILE_BYTES = 256 * 1024
ADBLOCK_PRESETS = {
    'peter': 'https://pgl.yoyo.org/as/serverlist.php?hostformat=nohtml&showintro=0',
    'hagezi': 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt',
}
METHODS = {'status': {'revision':'','view':''}, 'save_subscription': {'id': '', 'name': '', 'url': '', 'enabled': True, 'headers': '', 'clear_headers': False},
           'save_subscription_filters': {'id':'', 'countries':[], 'exclude_names':[]},
           'import_subscriptions': {'items': []},
           'import_profiles': {'name': '', 'content': '', 'id': ''},
           'get_profiles': {'id': ''}, 'section_details': {'id': ''},
           'config_preview': {'validate':False}, 'route_explain': {'query':{}}, 'section_clone': {'id':'','name':''}, 'set_autostart': {'enabled':False},
           'service_logs': {}, 'nft_diagnostics': {}, 'security_compare': {'observations':{}},
           'export_backup': {}, 'restore_backup': {'content': ''}, 'diagnostic_report': {}, 'insights': {'kind':'','key':''},
           'delete_subscription': {'id': ''}, 'save_settings': {'settings': {}},
           'import_rules': {'content': '', 'target': ''},
           'action': {'operation': '', 'id': ''}, 'monitor': {}, 'dashboard_access': {}, 'section_dashboard': {}, 'section_select': {'id':'','group':'','member':''},
           'connection_rule': {'operation':'', 'section':'', 'id':'', 'target':{}},
           'adaptive_rule': {'operation':'', 'host':''}, 'adaptive_settings': {'enabled':False, 'section':'', 'limit':1000}, 'adaptive_list': {}}


def stored_config_dir(settings):
    if settings.get('config_storage') == 'external':
        path = Path(settings['config_custom_dir'])
        if path.is_symlink() or any(x.is_symlink() for x in path.parents):
            raise AtlasError('Каталог конфигурации не должен быть символьной ссылкой')
        created = not path.exists()
        path.mkdir(mode=0o700,parents=True,exist_ok=True)
        if created:path.chmod(0o700)
        return path
    return RUN if settings.get('config_storage') == 'ram' else DATA


def prepare_runtime_paths(config, settings):
    cache = config.get('experimental', {}).get('cache_file', {}).get('path', '')
    if not isinstance(cache, str) or not cache.startswith('/'):
        raise AtlasError('Недопустимый путь файла кеша')
    path = Path(cache)
    if path.is_symlink() or any(part.is_symlink() for part in path.parents if str(part) != '/'):
        raise AtlasError('Путь кеша не должен проходить через символическую ссылку')
    created = not path.parent.exists()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if created:path.parent.chmod(0o700)
    if any(x.get('tag') == 'atlas-adaptive' for x in config.get('route',{}).get('rule_set',[]) if isinstance(x,dict)):
        RUN.mkdir(mode=0o700,parents=True,exist_ok=True)
        dynamic=RUN/'adaptive-rules.json'
        if dynamic.is_symlink():
            raise AtlasError('Файл автоматических правил не должен быть ссылкой')
        if not dynamic.exists():
            atomic(dynamic,{'version':3,'rules':[]})



def setup():
    os.umask(0o077)
    for p in (DATA, RUN):
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
        p.chmod(0o700)


def read_json(path, fallback):
    try:
        value = json.loads(path.read_text())
        return normalized_config(value) if path == CONFIG else value
    except FileNotFoundError:
        return copy.deepcopy(fallback)


def atomic(path, data):
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, ensure_ascii=False, separators=(',', ':'))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def adaptive_suppressed():
    value=read_json(DATA/'adaptive-suppressed.json',{})
    if not isinstance(value,dict):raise ValueError('invalid adaptive suppression')
    now=time.time()
    return {host for host,until in value.items() if isinstance(host,str) and type(until) in (int,float) and until>now}


def adaptive_status(running, settings=None):
    config=read_json(CONFIG,{}) if running else {}
    active=running and any(isinstance(x,dict) and x.get('tag')=='adaptive-probe' for x in config.get('inbounds',[]))
    data=read_json(RUN/'adaptive-rules.json',{}) if active else {}
    rows=data.get('rules',[]) if isinstance(data,dict) else []
    domains=rows[0].get('domain',[]) if rows and isinstance(rows[0],dict) else []
    if not isinstance(domains,list):domains=[]
    heartbeat=read_json(RUN/'adaptive-status.json',{}) if active else {}
    stamp=heartbeat.get('at',0) if isinstance(heartbeat,dict) else 0
    healthy=type(stamp) in (int,float) and 0 <= time.time()-stamp < 20
    suspended=heartbeat.get('suspended','') if healthy else ''
    if active:
        from adaptive_routing import suspension_reason
        desired=settings if settings is not None else state()['settings']
        reason=suspension_reason(desired) if desired['adaptive_proxy_enabled'] else 'mode'
        if reason:
            healthy=True
            suspended=reason
    return {'active':bool(active),'healthy':bool(healthy),'suspended':suspended if suspended in ('mode','devices','lists','sections') else '',
            'domains':[x for x in domains[:1000] if isinstance(x,str)]}


def adaptive_remove(hostname):
    from connection_rules import domain
    hostname=domain(hostname)
    if hostname not in adaptive_status(service_running())['domains']:
        raise AtlasError('Автоматическое правило уже удалено')
    with named_lock('adaptive-suppressed.lock',True):
        active=adaptive_suppressed()
        if len(active)>=1000 and hostname not in active:
            raise AtlasError('Слишком много временных исключений')
        now=int(time.time())
        records=read_json(DATA/'adaptive-suppressed.json',{})
        records={k:v for k,v in records.items() if k in active}
        records[hostname]=now+24*3600
        atomic(DATA/'adaptive-suppressed.json',records)
    return {'ok':True}


def adaptive_config_matches(current, applied):
    """Never probe if saved, unapplied routing differs from the active engine."""
    try:
        candidate=make_config(copy.deepcopy(current))
        active=normalized_config(applied)
        return candidate.get('route')==active.get('route') and candidate.get('dns')==active.get('dns')
    except (AtlasError,OSError,ValueError,KeyError,TypeError):
        return False


def atomic_bytes(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@contextlib.contextmanager
def named_lock(name, block=False):
    with open(RUN / name, 'a') as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (0 if block else fcntl.LOCK_NB))
        except BlockingIOError as exc:
            raise AtlasError('Другая операция ещё выполняется') from exc
        yield


def locked(block=False):
    return named_lock('lock', block)


def export_catalogue_files(current):
    entries={};texts={};total=0
    for item in current['settings']['remote_lists']:
        path=DATA/'catalogue-files'/(item['id']+'.txt')
        if item['url']!=path.as_uri():continue
        body=local_rule_bytes(item['url'],max_bytes=1024*1024)
        digest=hashlib.sha256(body).hexdigest();entries[item['id']]=digest
        if digest not in texts:
            total+=len(body)
            if total>MAX_BYTES:raise AtlasError('Тексты копий своих списков в резервной копии ограничены 4 МиБ')
            texts[digest]=body.decode('utf-8')
    return {'entries':entries,'texts':texts}


def catalogue_restore_files(content,restored):
    payload=json.loads(content).get('catalogue_files',{'entries':{},'texts':{}})
    if not isinstance(payload,dict) or set(payload)!={'entries','texts'} or not isinstance(payload['entries'],dict) or not isinstance(payload['texts'],dict):raise AtlasError('Некорректные файлы своих списков в копии')
    sources={item['id']:item for item in restored['settings']['remote_lists']};blobs={};total=0;files={}
    for digest,text_value in payload['texts'].items():
        if not isinstance(digest,str) or not isinstance(text_value,str):raise AtlasError('Некорректный текст своего списка в копии')
        body=text_value.encode('utf-8');total+=len(body)
        if len(body)>1024*1024 or total>MAX_BYTES or hashlib.sha256(body).hexdigest()!=digest:raise AtlasError('Повреждён или слишком велик свой список в копии')
        blobs[digest]=body
    for key,digest in payload['entries'].items():
        source=sources.get(key)
        if not source or not isinstance(digest,str) or digest not in blobs:raise AtlasError('Не найден источник своего списка в копии')
        old=urlsplit(source['url']);old_path=Path(old.path)
        if old.scheme!='file' or old_path.parent.name!='catalogue-files' or old_path.name!=key+'.txt' or not source.get('catalogue_origin'):raise AtlasError('Недопустимый файл своего списка в копии')
        parse_rule_list(blobs[digest],source['format'])
        target=DATA/'catalogue-files'/(key+'.txt');source['url']=target.as_uri();files[target]=blobs[digest]
    return files


def clean_catalogue_files(current):
    directory=DATA/'catalogue-files'
    if not directory.is_dir() or directory.is_symlink():return
    referenced={item.get('url') for item in current['settings'].get('remote_lists',[])}
    for path in directory.iterdir():
        if re.fullmatch(r'[a-f0-9]{16}\.txt',path.name) and not path.is_symlink() and path.as_uri() not in referenced:
            path.unlink(missing_ok=True)


def maintain_artifacts(current):
    """Best-effort cleanup under the operation lock, after a successful commit."""
    try:
        clean_catalogue_files(current)
        result = prune_artifacts(current, DATA, RUN, CONFIG)
        checks = result.pop('checks', None)
        if checks is not None:
            atomic(RUN / 'checks.json', checks)
        return result
    except OSError:
        return {'skipped': 'filesystem-error'}


def state():
    value = read_json(STATE, defaults())
    value['settings'] = validate_settings(value['settings'])
    return value


def runtime_config(current, persist=True):
    credentials = read_json(DATA / 'controller.json', {})
    if not credentials.get('secret'):
        credentials = {'secret': secrets.token_hex(32)}
        if persist:atomic(DATA / 'controller.json', credentials)
    prepared = copy.deepcopy(current)
    config = make_config(prepared, api_secret=credentials['secret'])
    if persist:prepare_runtime_paths(config, current['settings'])
    return config


def decode_runtime(proxies, nodes):
    """Read actual selector chain. Never guess the selected server from RTT."""
    if not isinstance(proxies, dict):
        raise AtlasError('Некорректный ответ локального API')
    current, seen = 'proxy', set()
    while current in ('proxy', 'auto'):
        if current in seen:
            raise AtlasError('Цикл в ответе локального API')
        seen.add(current)
        group = proxies.get(current, {})
        current = group.get('now')
        if not isinstance(current, str) or not current:
            return {'available': True, 'selected': None, 'message': 'Движок ещё не выбрал узел'}
    if current == 'local-only-block':
        return {'available': True, 'selected': None, 'automatic': False, 'blocked': True, 'reason': 'no-main-pool',
                'message': 'Основной пул не подключён; используются независимые секции'}
    if current == 'policy-block':
        return {'available': True, 'selected': None, 'automatic': True, 'blocked': True,
                'message': 'Группа заблокирована: нет свежего узла, соответствующего критериям'}
    import re
    if not re.fullmatch('[a-f0-9]{32}', current):
        raise AtlasError('Неизвестный маршрут в ответе локального API')
    n = next((n for n in nodes if n['key'] == current), None)
    group = proxies.get('auto', {})
    candidates = group.get('all', [])
    result = {'available': True, 'selected': current, 'automatic': 'auto' in seen,
              'name': n['name'] if n else 'Узел из ранее применённой конфигурации',
              'country': country_for_node(n) if n else '',
              'candidate_count': len(candidates) if isinstance(candidates, list) else 0}
    history = proxies.get(current, {}).get('history', [])
    if isinstance(history, list) and history and isinstance(history[-1], dict):
        last = history[-1]
        if type(last.get('delay')) is int and 0 < last['delay'] <= 60000:
            result['last_delay_ms'] = last['delay']
            result['last_check'] = str(last.get('time', ''))[:64]
    return result


def runtime_status(nodes, running, settings=None):
    if not running:
        return {'available': False, 'message': 'Движок остановлен'}
    # Read the active config, not a potentially unapplied new credential.
    config = read_json(CONFIG, {})
    api = config.get('experimental', {}).get('clash_api', {})
    controller = api.get('external_controller', '')
    address, _, port = controller.rpartition(':')
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        return {'available':False,'message':'Примените настройки для включения API'}
    if port != '19090' or not api.get('secret'):
        return {'available': False, 'message': 'Примените настройки для включения статуса выбора'}
    connection = http.client.HTTPConnection('127.0.0.1' if address == '0.0.0.0' else address, 19090, timeout=1)
    try:
        connection.request('GET', '/proxies', headers={'Authorization': 'Bearer ' + api['secret']})
        response = connection.getresponse()
        if response.status != 200:
            raise AtlasError('Локальный API недоступен')
        raw = response.read(4 * MAX_BYTES + 1)
        if len(raw) > 4 * MAX_BYTES:
            raise AtlasError('Ответ локального API слишком большой')
        proxies = normalized_proxies(json.loads(raw).get('proxies'))
        result = decode_runtime(proxies, nodes)
        members = {n['key']: n for n in nodes}
        groups = []
        for tag in sorted(proxies):
            if re.fullmatch(r'pool_[a-f0-9]{16}', tag):
                current = proxies[tag].get('now')
                if current == 'auto_' + tag[5:]:
                    current = proxies.get(current, {}).get('now')
                member = members.get(current)
                groups.append({'group': tag, 'blocked': current == 'policy-block',
                               'selected': member['key'] if member else None,
                               'name': member['name'] if member else 'Заблокирован' if current == 'policy-block' else 'Выбор пока неизвестен'})
        result['groups'] = groups
        result['measurements'] = runtime_measurements(proxies, nodes)
        add_ratings(result['measurements'])
        result['wan_down']=wan_down()
        if settings and settings.get('favorite_profile'):
            result['favorite_wait']=favorite_wait(settings,proxies)
        return result
    except (AtlasError, OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
        return {'available': False, 'message': 'Нет ответа от движка; выбранный узел неизвестен'}
    finally:
        connection.close()


def add_ratings(measurements):
    # Read the selector's bounded RAM history, without recording UI polls.
    history={}
    try:
        path=RUN/'auto-history.json'
        if path.is_file() and path.stat().st_size<=2097152:
            saved=read_json(path,{})
            if isinstance(saved,dict) and saved.get('generation')==hashlib.sha256(CONFIG.read_bytes()).hexdigest():
                history=saved
    except (OSError,ValueError):pass
    from quality import score
    quality=traffic_quality()
    for key,v in measurements.items():
        if not v['ok']:continue
        samples=history.get('samples',{}).get(key,[])
        series=[x['delay'] for x in samples[-4:] if isinstance(x,dict) and x.get('time')!=v['checked_at'] and type(x.get('delay'))==int and 0<x['delay']<=60000]
        series.append(v['latency_ms'])
        misses=abs(history.get('misses',{}).get(key,0))
        q=quality.get(key,{})
        v['rating']=max(0,min(100,round(100-score(series,q,misses)/5)))
        v['detail']=dict(delays=series,misses=misses,mbps=q.get('mbps'),stall=q.get('hold',0)>time.monotonic(),youtube=q.get('yt_mbps'))
        v['samples']=len(series)

def wan_down():
    # A missing route alone is insufficient on policy-routed or multi-WAN systems.
    try:
        if not Path('/sbin/ubus').exists() and not Path('/bin/ubus').exists():return False
        for line in Path('/proc/net/route').read_text().splitlines()[1:]:
            r=line.split()
            if len(r)>7 and r[0] not in ('lo','atlas0') and r[1]==r[7]=='00000000' and int(r[3],16)&1:return False
        reply=run(['ubus','call','network.interface','dump'],2)
        if reply.returncode:return False
        return network_policy.lost_uplink(json.loads(reply.stdout).get('interface',[]))
    except (OSError,ValueError,TypeError,AttributeError,subprocess.TimeoutExpired):return False

def runtime_measurements(proxies, nodes):
    """Expose only bounded measurements for known profiles, without API secrets."""
    measured = {}
    for node in nodes:
        history = proxies.get(node['key'], {}).get('history', [])
        if not isinstance(history, list) or not history or not isinstance(history[-1], dict):
            continue
        last = history[-1]
        delay = last.get('delay')
        stamp = last.get('time')
        if type(delay) is int and 0 <= delay <= 60000 and isinstance(stamp, str):
            measured[node['key']] = {'latency_ms': delay, 'checked_at': stamp[:64], 'ok': delay > 0}
    return measured


def slow_sites():
    try:
        items=clash_request('GET','/atlas-slow',timeout=.5).get('items',[])
        return sorted([dict(host=x['host'],stage=x['stage'],ms=x['ms'],at=x['at']) for x in items[:32]
            if isinstance(x,dict) and isinstance(x.get('host'),str) and re.fullmatch(r'[a-zA-Z0-9._-]{1,253}',x['host'])
            and x.get('stage') in ('dns','tcp','first','proxy') and type(x.get('ms'))==int and x['ms']>=650
            and type(x.get('at'))==int and 0<=time.time()-x['at']<=180],key=lambda x:-x['at'])
    except (AtlasError,OSError,ValueError,TypeError,KeyError,AttributeError,http.client.HTTPException):return []

def runtime_monitor():
    """Return a bounded, sanitized Clash API snapshot to LuCI administrators only."""
    from resources import snapshot
    resources = snapshot(read_json(CONFIG, {}))
    if not service_running():
        return {'ok': True, 'available': False, 'message': 'Движок остановлен', 'connections': [], 'rules': [], 'resources': resources}
    try:
        payload = clash_request('GET', '/connections')
        raw_connections = payload.get('connections', []) if isinstance(payload, dict) else []
        if not isinstance(raw_connections, list):
            raw_connections = []
        connections = []
        for item in raw_connections[:50]:
            if not isinstance(item, dict):
                continue
            metadata = item.get('metadata', {}) if isinstance(item.get('metadata'), dict) else {}
            identity = item.get('id', '')
            if not isinstance(identity, str) or not re.fullmatch('[A-Za-z0-9._:-]{1,128}', identity):
                continue
            def short(value, limit=160):
                try:
                    return text(value, limit)
                except (AtlasError, TypeError):
                    return ''
            chains = item.get('chains', [])
            if not isinstance(chains, list):
                chains = []
            connections.append({
                'id': identity,
                'network': short(metadata.get('network', ''), 12),
                'host': short(metadata.get('host', ''), 253),
                'destination': short(metadata.get('destinationIP', '') or item.get('destination', ''), 253),
                'source': short(metadata.get('sourceIP', '') or item.get('source', ''), 128),
                'chains': [short(base_tag(value), 64) for value in chains[:4] if isinstance(value, str)],
                'rule': short(item.get('rule', ''), 100),
                'rule_payload': short(item.get('rulePayload', ''), 180),
                'upload': item.get('upload', 0) if type(item.get('upload', 0)) is int else 0,
                'download': item.get('download', 0) if type(item.get('download', 0)) is int else 0,
                'start': short(item.get('start', ''), 40)
            })
        rules_payload = clash_request('GET', '/rules')
        raw_rules = rules_payload.get('rules', []) if isinstance(rules_payload, dict) else []
        rules = []
        if isinstance(raw_rules, list):
            for item in raw_rules[:60]:
                if not isinstance(item, dict):
                    continue
                rules.append({'type': text(item.get('type', ''), 64),
                              'payload': text(item.get('payload', ''), 128),
                              'outbound': text(base_tag(item.get('proxy', '')), 96)})
        return {'ok': True, 'available': True, 'connections': connections, 'rules': rules, 'slow':slow_sites(),
                'memory': process_memory(), 'resources': resources,
                'upload_total': payload.get('uploadTotal', 0) if type(payload.get('uploadTotal', 0)) is int else 0,
                'download_total': payload.get('downloadTotal', 0) if type(payload.get('downloadTotal', 0)) is int else 0,
                'truncated': len(raw_connections) > 50 or len(raw_rules) > 60}
    except (AtlasError, OSError, ValueError, TypeError, http.client.HTTPException):
        return {'ok': True, 'available': False, 'message': 'Локальный Clash API не отвечает',
                'connections': [], 'rules': [], 'resources': resources}


def process_memory(proc=Path('/proc')):
    """Read sing-box RSS from procfs; the compatible Clash /memory endpoint can hang."""
    try:
        result = run(['/bin/ubus', 'call', 'service', 'list', json.dumps({'name': 'atlas'})], 3)
        services = json.loads(result.stdout) if result.returncode == 0 else {}
        instances = services.get('atlas', {}).get('instances', {})
        total, found, seen = 0, False, set()
        expected = os.path.realpath(BINARY)
        def identity(path):
            fields = (path / 'stat').read_text().rsplit(')', 1)[1].split()
            return fields[19] if fields[0] not in ('Z', 'X') else ''
        for instance in instances.values():
            pid = instance.get('pid') if isinstance(instance, dict) else None
            if type(pid) is not int or pid <= 0:
                continue
            candidates = [pid]
            try:
                children = (proc / str(pid) / 'task' / str(pid) / 'children').read_text()[:4096]
                candidates += [int(x) for x in children.split()[:8] if x.isdecimal()]
            except OSError:
                # Many OpenWrt kernels omit /proc/.../children. pidof narrows
                # candidates; executable, PPid and start ticks still prove ownership.
                try:
                    found_pids = run(['/bin/pidof', Path(BINARY).name], 3)
                    if found_pids.returncode == 0:
                        candidates += [int(x) for x in found_pids.stdout.split()[:8] if x.isdigit()]
                except (AtlasError, OSError, ValueError, subprocess.TimeoutExpired):
                    pass
            for child in candidates:
                if child in seen: continue
                path = proc / str(child)
                try:
                    before = identity(path)
                    if not before: continue
                    executable = os.readlink(path / 'exe').removesuffix(' (deleted)')
                    if executable != expected: continue
                    status = (path / 'status').read_text()
                    parent = re.search(r'^PPid:\s+(\d+)\s*$', status, re.M)
                    if child != pid and (not parent or int(parent[1]) != pid): continue
                    match = re.search(r'^VmRSS:\s+(\d+)\s+kB$', status, re.M)
                    if match and before == identity(path):
                        seen.add(child)
                        total += int(match[1]) * 1024
                        found = True
                except (OSError, ValueError, IndexError):
                    continue
        if found: return {'inuse': total}
    except (AtlasError, OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        pass
    return {}


_api_config_cache = None


def active_api_config():
    """Reuse one parse per content digest; coarse filesystem timestamps are unsafe."""
    global _api_config_cache
    try:
        body = CONFIG.read_bytes()
        identity = (str(CONFIG), hashlib.sha256(body).hexdigest())
        if _api_config_cache is not None and _api_config_cache[0] == identity:
            return _api_config_cache[1]
        _api_config_cache = None
        active = json.loads(body)
        _api_config_cache = (identity, active)
        return active
    except FileNotFoundError:
        _api_config_cache = None
        return {}
    except Exception:
        _api_config_cache = None
        raise


class EngineLogLimiter:
    """Coalesce bursts without filtering the adaptive observer's input."""
    def __init__(self):
        self.buckets={}
        self.until=0

    def filter(self,line,now):
        summary=b''
        if now>=self.until:
            count=sum(max(0,n-2) for n in self.buckets.values())
            if count:summary=b'Atlas: %d repeated DNS or dial errors in previous interval\n'%count
            self.buckets.clear()
            self.until=now+60
        if b'ERROR' not in line[:128] or b'panic:' in line:return summary+line
        if b'NXDOMAIN' in line:
            match=re.search(rb'(?:lookup |lookup failed for |exchange failed for )([a-zA-Z0-9.-]{1,253})(?:[ :]|$)',line)
            if not match:return summary+line
            key=(b'dns',match.group(1).lower())
        elif b'connection: open connection to ' in line and b'i/o timeout' in line:
            match=re.search(rb'open connection to ([^ ]{1,270}) using (outbound/[^ ]{1,128})',line)
            if not match:return summary+line
            key=match.groups()
        else:return summary+line
        if key not in self.buckets and len(self.buckets)>=256:return summary+line
        n=self.buckets[key]=self.buckets.get(key,0)+1
        return summary+line if n<=2 else summary


def clash_request(method='GET', path='/proxies', body=None, timeout=2):
    """Talk only to Atlas' loopback Clash API; never expose the token over RPC."""
    active = active_api_config()
    path, body = wire_request(active, path, body)
    api = active.get('experimental', {}).get('clash_api', {})
    controller = api.get('external_controller', '')
    address, _, port = controller.rpartition(':')
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        raise AtlasError('Некорректный адрес API Atlas')
    if port != '19090' or not api.get('secret'):
        raise AtlasError('Локальный API Atlas не настроен')
    connection = http.client.HTTPConnection('127.0.0.1' if address == '0.0.0.0' else address, 19090, timeout=timeout)
    try:
        payload = json.dumps(body).encode() if body is not None else None
        headers = {'Authorization': 'Bearer ' + api['secret'], 'Connection': 'close'}
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        data = response.read(4 * MAX_BYTES + 1)
        if len(data) > 4 * MAX_BYTES:
            raise AtlasError('Слишком большой ответ локального API')
        if response.status not in (200, 204):
            raise AtlasError('Локальный API вернул HTTP %d' % response.status)
        value = json.loads(data) if data else {}
        if isinstance(value, dict) and 'proxies' in value:
            value['proxies'] = normalized_proxies(value['proxies'])
        return value
    finally:
        connection.close()


def fresh_auto_sample(sample, settings, now=None):
    now=int(time.time() if now is None else now)
    if not isinstance(sample,dict) or type(sample.get('delay')) is not int or not 0 < sample['delay'] <= 60000:return False
    stamp=sample.get('time')
    if not isinstance(stamp,str) or len(stamp)>64:return False
    try:
        parsed=datetime.datetime.fromisoformat(stamp.replace('Z','+00:00'))
        if parsed.tzinfo is None:return False
        age=now-int(parsed.timestamp())
        return -60<=age<=max(180,settings['auto_interval_seconds']*3)
    except (TypeError,ValueError,OverflowError,OSError):return False


def active_sample_needs_check(sample, settings, now=None, pool_size=0):
    if not fresh_auto_sample(sample,settings,now):return True
    interval=settings['auto_interval_seconds']
    if interval<300:return False
    try:
        stamp=datetime.datetime.fromisoformat(sample['time'].replace('Z','+00:00')).timestamp()
        age=(time.time() if now is None else now)-stamp
        # Start active members ahead of the rest, allowing for a large pool and
        # the once-per-minute scheduler. Bound early checks for short intervals.
        margin=min(interval//2,900,max(180,((max(0,pool_size)+9)//10)*10+60))
        return age>=interval-margin
    except (ValueError,TypeError,OverflowError,OSError):return True


def traffic_quality():
    try:
        data=read_json(RUN/'traffic-quality.json',{})
        now=time.monotonic()
        rates={k:v for k,v in data.items() if isinstance(v,dict) and 0<=now-v['at']<=180}
        for key,v in read_json(RUN/'speed-samples.json',{}).items():
            if isinstance(v,dict) and 0<=now-v['at']<=600 and not rates.get(key,{}).get('mbps'):
                rates[key]=dict(rates.get(key,{}),mbps=v['mbps'],manual=True)
        if (RUN/'yt-batch.json').exists():
            import video_batch
            batch=video_batch.current(sys.modules[__name__])
            if batch.get('reason')=='done':
                for key,row in batch['rows'].items():
                    if row.get('tests',0)>=2:
                        rates[key]=dict(rates.get(key,{}),yt_score=row['score'])
        return rates
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return {}


def video_busy(quality):
    return any(0<=time.monotonic()-q.get('video',-100)<=25 for q in quality.values())


def remember_auto_history(proxies):
    """Keep recent distinct successful measurements in RAM for stable scoring.

    The engine exposes only its latest successful sample. An empty live history
    remains empty: a cached success must not turn a failed node into a candidate.
    """
    if not isinstance(proxies,dict):return proxies
    path=RUN/'auto-history.json'
    try:
        generation=hashlib.sha256(CONFIG.read_bytes()).hexdigest()
        saved=read_json(path,{}) if path.is_file() and path.stat().st_size<=2097152 else {}
        old=saved.get('samples',{}) if isinstance(saved,dict) and saved.get('generation')==generation else {}
        if not isinstance(old,dict):old={}
        output=dict(proxies);current={};changed=False
        misses=saved.get('misses',{}) if old else {}
        quality=traffic_quality()
        new_misses={}
        now=time.monotonic()
        old_holds=saved.get('holds',{}) if old else {}
        holds={k:t for k,t in old_holds.items() if k in proxies and type(t) in (float,int) and now<t<=now+180}
        for tag,entry in proxies.items():
            if not isinstance(tag,str) or not re.fullmatch(r'(?:[a-f0-9]{32}|section_[a-f0-9]{16}_[a-f0-9]{32})',tag):continue
            prior=old.get(tag,[])
            if not isinstance(prior,list):prior=[]
            prior=[x for x in prior[-5:] if isinstance(x,dict) and isinstance(x.get('time'),str) and type(x.get('delay')) is int and 0<x['delay']<=60000]
            live=entry.get('history',[]) if isinstance(entry,dict) else []
            if isinstance(live,list) and live and isinstance(live[-1],dict):
                sample=live[-1]
                if isinstance(sample.get('time'),str) and len(sample['time'])<=64 and type(sample.get('delay')) is int and 0<sample['delay']<=60000:
                    if not prior or prior[-1].get('time')!=sample['time']:
                        prior=(prior+[{'time':sample['time'],'delay':sample['delay']}])[-5:];changed=True
                    count=misses.get(tag,0)
                    if count<0:count=-count
                    elif prior!=old.get(tag):count=max(0,count-1)
                    if count:new_misses[tag]=count
                    output[tag]=dict(entry,history=prior,quality=quality.get(tag,quality.get(tag[-32:],{})),misses=count)
            elif prior:
                count=misses.get(tag,0)
                new_misses[tag]=count if count<0 else -min(3,count+1)
                if count>=1:holds[tag]=now+180
            if prior:current[tag]=prior
        if set(current)!=set(old):changed=True
        for key in holds:
            if key in output and output[key].get('history'):output[key]=dict(output[key],hold=holds[key])
        if changed or misses!=new_misses or holds!=old_holds:
            atomic(path,{'generation':generation,'samples':current,'misses':new_misses,'holds':holds})
        return output
    except (OSError,ValueError,TypeError,OverflowError):return proxies


def auto_choice(nodes, settings, proxies, now=None, previous=None):
    """Return best measured filtered node, or None when evidence is stale/absent."""
    now = int(now or time.time())
    preferred = settings['preferred_countries']
    reserve_order = {key:index+1 for index,key in enumerate(settings.get('urltest_fallbacks', []))}
    candidates = []
    for node in nodes:
        proxy = proxies.get(node['key'], {}) if isinstance(proxies, dict) else {}
        history = proxy.get('history', []) if isinstance(proxy, dict) else []
        if not isinstance(history, list) or not history or not isinstance(history[-1], dict) or type(history[-1].get('delay')) is not int or not 0 < history[-1]['delay'] <= 60000:
            continue
        if not fresh_auto_sample(history[-1],settings,now):continue
        delays = []
        for sample in history[-5:] if isinstance(history, list) else []:
            if not isinstance(sample, dict) or type(sample.get('delay')) is not int:
                continue
            if not 0 < sample['delay'] <= 60000:
                continue
            if not fresh_auto_sample(sample,settings,now):continue
            delays.append(sample['delay'])
        if not delays:
            continue
        recent = delays[-1]
        if settings['min_ping_ms'] and recent < settings['min_ping_ms']:
            continue
        if settings['max_ping_ms'] and recent > settings['max_ping_ms']:
            continue
        country = country_for_node(node, settings.get('require_verified_countries', False))
        country_rank = preferred.index(country) if country in preferred else len(preferred)
        mean = sum(delays) / len(delays)
        jitter = max(delays) - min(delays) if len(delays) > 1 else 0
        if settings['auto_strategy'] == 'slowest':
            score = -recent
        elif settings['auto_strategy'] == 'smart':
            from quality import score as smart_score
            quality=proxy.get('quality',{})
            score=smart_score(delays,quality,proxy.get('misses',0))
            if settings.get('youtube_quality') and 0<=time.monotonic()-quality.get('yt_at',-1000)<=180:
                score-=min(240,quality.get('yt_mbps',0)*5)
        elif settings['auto_strategy'] == 'stable':
            score = jitter * 2 + mean
        else:
            score = recent
        # All URLTest members are measured, including reserves. A reserve is
        # eligible only after every primary failed these same fresh criteria.
        reserve_rank = reserve_order.get(node['key'], 0)
        candidates.append((reserve_rank, country_rank, score, recent, node['key']))
    if settings['auto_strategy']=='smart':
        clock=time.monotonic()
        healthy=[x for x in candidates if max(proxies[x[4]].get('hold',0),proxies[x[4]].get('quality',{}).get('hold',0))<=clock]
        if healthy:candidates=healthy
    favorite=settings.get('favorite_profile','')
    for preferred_key in [favorite]+settings.get('favorite_order',[]):
        if preferred_key and any(item[4]==preferred_key for item in candidates):return preferred_key
    if settings['auto_strategy']=='smart' and previous and any(x[4]==previous for x in candidates):
        if video_busy({previous:proxies[previous].get('quality',{})}):return previous
    if settings.get('youtube_quality'):
        rank=min((x[0],x[1]) for x in candidates) if candidates else None
        tested=[(proxies[x[4]].get('quality',{}).get('yt_score'),x[4]) for x in candidates if x[:2]==rank]
        tested=[(s,k) for s,k in tested if s is not None]
        if tested:
            top=max(tested)[0]
            if any(k==previous and s>=top-3 for s,k in tested):return previous
            return next(k for s,k in tested if s==top)
    return rank_auto_candidates(candidates, settings, previous)


def favorite_failure_observed(current, proxies):
    """Notice a missing live result only for a favorite actually in automatic use."""
    settings=current['settings'];favorite=settings.get('favorite_profile','')
    if not favorite or not isinstance(proxies,dict):return False
    groups=[]
    if settings.get('selected')=='auto':groups.append(('proxy',favorite))
    choices=settings.get('section_choices',{})
    for section in settings.get('sections',[]):
        tag='section_'+section['id']+'_control'
        if section.get('enabled') and not section.get('outbound_config') and tag not in choices:
            groups.append((tag,section_node_prefix(section,settings)+favorite))
    for sub in current.get('subscriptions',[]):
        tag='pool_'+sub['id']
        if sub.get('enabled',True) and tag not in choices:groups.append((tag,favorite))
    for tag,key in groups:
        entry=proxies.get(key)
        if proxies.get(tag,{}).get('now')==key and isinstance(entry,dict) and not entry.get('history'):
            return True
    return False


def automatic_select_from_worker(stop):
    """Run selection in a main process, where timed site probes are supported."""
    process=subprocess.Popen([sys.executable,str(Path(__file__)),'quick-auto-select'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    deadline=time.monotonic()+60
    try:
        while process.poll() is None:
            if stop.wait(.2) or time.monotonic()>=deadline:
                process.terminate()
                try:process.wait(timeout=2)
                except subprocess.TimeoutExpired:process.kill();process.wait()
                return {}
        output=process.stdout.read(65536)
        return json.loads(output) if process.returncode==0 else {}
    finally:
        if process.stdout:process.stdout.close()


class ReserveSignal:
    """One bounded notification per failed outbound. No site names retained."""
    def __init__(self):
        self.events=set()
        self.lock=threading.Lock()
        self.wake=threading.Event()

    def offer(self,line):
        if line.startswith(b'atlas-pending '):
            line=b'connection: open connection to pending using outbound/proxy['+line[14:].strip()+b']:'
        if b'connection: open connection to ' not in line:return
        m=re.search(rb'using outbound/[a-zA-Z0-9_-]+\[([a-z0-9_]{32,120})\]:',line)
        if not m:return
        key=base_tag(m[1].decode())
        if not re.fullmatch(r'(?:section_[a-f0-9]{16}_)?[a-f0-9]{32}',key):return
        with self.lock:
            if len(self.events)<32:self.events.add(key)
            self.wake.set()

    def defer(self,events,plans,groups,retry):
        with self.lock:
            for tag,(key,_) in plans.items():
                if key in events and (key,groups[tag][2]['urltest_url']) not in retry and len(self.events)<32:
                    self.events.add(key)
            if self.events:self.wake.set()

    def take(self):
        with self.lock:
            result=self.events
            self.events=set()
            self.wake.clear()
            return result


def reserve_choices(members,policy,live,active):
    """Keep only two eligible alternatives, never pass through advanced checks."""
    if policy.get('site_checks') or policy.get('urltest_download_check')=='custom':return []
    candidates=[n for n in members if n['key']!=active]
    result=[]
    for _ in range(2):
        key=auto_choice(candidates,policy,live)
        if not key:break
        result.append(key)
        candidates=[n for n in candidates if n['key']!=key]
    return result


def reserve_check(key,url):
    try:
        query=urlencode({'url':url,'timeout':1800})
        reply=clash_request('GET','/proxies/'+quote(key,safe='')+'/delay?'+query,timeout=2.3)
        delay=reply.get('delay') if isinstance(reply,dict) else None
        return delay if type(delay) is int and 0<delay<=60000 else None
    except AtlasError as exc:
        return False if re.search(r'HTTP (?:503|504)\b',str(exc)) else None
    except (OSError,ValueError,TypeError,http.client.HTTPException):
        return None


def recovery_record(tag,policy):
    record=read_json(RUN/'favorite-recovery.json',{}).get(tag,{})
    if record.get('key')!=policy.get('favorite_profile') or record.get('url')!=policy['urltest_url']:return {}
    return record


def save_recovery(tag,record):
    # All writers hold the normal selection lock. Keep only the latest
    # incident per group, in tmpfs, including a short repeat-failure window.
    path=RUN/'favorite-recovery.json'
    now=time.monotonic()
    data={t:r for t,r in read_json(path,{}).items() if r.get('until',0)>now or r.get('due',0)>now-3600}
    data[tag]=record
    atomic(path,dict(list(data.items())[-256:]))


def favorite_wait(settings,live):
    records=read_json(RUN/'favorite-recovery.json',{})
    favorite=settings.get('favorite_profile')
    if not favorite or not records:return []
    names={'proxy':'Общий профиль'} if settings['selected']=='auto' else {}
    names.update({'section_'+x['id']+'_control':x['name'] for x in settings['sections'] if x['enabled']})
    rows=[]
    for tag,name in names.items():
        rec=records.get(tag,{})
        key=rec.get('key','')
        if not rec.get('due') or not key.endswith(favorite) or tag in settings.get('section_choices',{}):continue
        if tag not in live or live[tag].get('now')==key or key not in live[tag].get('all',[]):continue
        rows.append(dict(name=name,count=rec.get('count',0),seconds=max(0,int(rec['due']-time.monotonic()+.99))))
    return rows

def favorite_failed(tag,policy,active):
    if not active or active!=policy.get('favorite_profile'):return
    old=recovery_record(tag,policy)
    now=time.monotonic()
    pause=30 if old.get('until',0)>now else 15
    save_recovery(tag,dict(key=active,url=policy['urltest_url'],due=now+pause,until=now+900,count=0))


def recovering_members(tag,members,policy,live,active,checks):
    favorite=policy.get('favorite_profile')
    if not favorite or favorite==active or not any(n['key']==favorite for n in members):return members
    record=recovery_record(tag,policy)
    if not record.get('due'):return members
    now=time.monotonic()
    others=[n for n in members if n['key']!=favorite]
    if now>=record['due']:
        # Count independent network tests, never a repeated history sample.
        token=(favorite,policy['urltest_url'])
        if token not in checks:
            if len(checks)>=4:return others
            checks[token]=reserve_check(*token)
        delay=checks[token]
        ok=bool(delay and delay>=policy['min_ping_ms'] and
                (not policy['max_ping_ms'] or delay<=policy['max_ping_ms']))
        record['count']=record['count']+1 if ok else 0
        record['due']=time.monotonic()+(15 if ok else 30)
        if ok:
            sample={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'delay':delay}
            live[favorite]=dict(live.get(favorite,{}),history=[sample])
            if record['count']>=2:
                record.update(due=0,until=now+900)
        save_recovery(tag,record)
        if not record['due']:return members
    return others


def try_reserve(current,groups,plans,active,url,stop,observed=None):
    # Confirm the failure first. Missing history and controller errors are
    # inconclusive, and must never alone trigger a switch.
    if wan_down() or stop.is_set():return True
    from concurrent.futures import ThreadPoolExecutor
    pool=ThreadPoolExecutor(max_workers=2)
    try:
        # Revalidate both in parallel: even a recent success may now be offline.
        checked={}
        for tag,(previous,choices) in plans.items():
            policy=groups[tag][2]
            if previous!=active or policy['urltest_url']!=url or not choices or not policy.get('warm_reserve'):continue
            for key in choices[:2]:
                if key!=active and key not in checked:
                    checked[key]=pool.submit(reserve_check,key,url)
            break
        if reserve_check(active,url) is not False or stop.is_set() or wan_down():return True
        return race_reserves(pool,current,groups,plans,active,url,stop,observed,checked)
    finally:
        pool.shutdown(wait=False,cancel_futures=True)


def race_reserves(pool,current,groups,plans,active,url,stop,observed,checked):
    from concurrent.futures import as_completed
    winners={}
    observed=observed or {}
    missing=active in observed and not observed[active].get('history')
    for tag,(members,native,policy) in groups.items():
        previous,choices=plans.get(tag,(None,[]))
        if previous!=active or policy['urltest_url']!=url:continue
        pair=(tuple(choices[:2]),policy["min_ping_ms"],policy["max_ping_ms"])
        def results():
            if pair in winners:
                yield winners[pair]
            jobs={}
            for key in choices[:2]:
                if pair in winners and key==winners[pair][0]:continue
                if stop.is_set():return
                if key not in checked:
                    if len(checked)>=4:continue
                    history=observed.get(key,{}).get('history') or []
                    sample=history[-1] if history else {}
                    if (missing or policy.get("warm_reserve")) and ready_sample(sample,policy):
                        stamp=datetime.datetime.fromisoformat(sample['time'].replace('Z','+00:00')).timestamp()
                        if 0<=time.time()-stamp<=60:
                            checked[key]=sample['delay']
                    if key not in checked:checked[key]=pool.submit(reserve_check,key,url)
                value=checked[key]
                if hasattr(value,'result') and value.done():yield key,value.result()
                elif hasattr(value,'result'):jobs[value]=key
                else:yield key,value
            for future in as_completed(jobs):
                yield jobs[future],future.result()
        for key,delay in results():
            if stop.is_set():return False
            if not delay:continue
            if (policy['max_ping_ms'] and delay>policy['max_ping_ms']) or (policy['min_ping_ms'] and delay<policy['min_ping_ms']):continue
            with locked():
                if stop.is_set() or state()!=current:return False
                live=clash_request().get('proxies',{})
                selector=live.get(tag,{})
                if selector.get('now')!=active:break
                if missing and live.get(active,{}).get('history'):break
                if missing and not live.get(key,{}).get('history'):continue
                if key not in selector.get('all',[]) or key not in live:continue
                if not any(n['key']==key for n in members):continue
                favorite_failed(tag,policy,active)
                change={'name':key}
                if selector.get('atlas_standby') and policy.get('warm_reserve'):
                    change['failed']=active
                clash_request('PUT','/proxies/'+tag,change)
                if clash_request().get('proxies',{}).get(tag,{}).get('now')!=key:return False
            winners[pair]=(key,delay)
            break
        else:return False
    return True


def ready_sample(sample,policy,age=60):
    if not fresh_auto_sample(sample,policy):return False
    stamp=datetime.datetime.fromisoformat(sample['time'].replace('Z','+00:00')).timestamp()
    return 0<=time.time()-stamp<=age

def standby_candidates(plans,groups,live):
    active={v[0] for v in plans.values()}
    pending=[]
    for tag,(_,choices) in plans.items():
        policy=groups[tag][2]
        if not choices or not policy.get('warm_reserve'):continue
        for key in choices[:2]:
            if key in active or key not in live or key not in (live.get(tag,{}).get('all') or []):continue
            history=live[key].get('history') or []
            if history and ready_sample(history[-1],policy,40):continue
            token=(key,policy['urltest_url'])
            if token not in pending:pending.append(token)
    return pending

def sync_standby(plans,groups,live,sent,now):
    # Plans expire in the engine even if this worker exits unexpectedly.
    wanted={}
    for tag,(active,choices) in plans.items():
        selector=live.get(tag,{})
        policy=groups[tag][2]
        if not selector.get('atlas_standby') or not policy.get('warm_reserve') or selector.get('now')!=active:continue
        ready=[]
        for key in choices[:2]:
            history=live.get(key,{}).get('history') or []
            if key!=active and key in selector.get('all',[]) and history and ready_sample(history[-1],policy):
                ready.append(key)
        if ready:wanted[tag]=(active,tuple(ready))
    for tag in list(sent):
        if tag not in wanted:wanted[tag]=('',())
    for tag,(active,keys) in wanted.items():
        if sent.get(tag,())[:2]==(active,keys) and now<sent[tag][2]:continue
        try:
            clash_request('PUT','/proxies/'+tag+'/standby',{'name':active,'standby':list(keys)},timeout=.4)
        except (AtlasError,OSError,http.client.HTTPException):
            if not keys:sent.pop(tag,None)
            continue
        if keys:sent[tag]=(active,keys,now+15)
        else:sent.pop(tag,None)


def watch_favorite_failure(stop,signal=None):
    """Pre-rank local measurements. Only probe on evidence of a failure."""
    from quality import Traffic
    meter=Traffic()
    recovery_at=0
    standby_at=0
    last_probe={}
    sent={}
    sample_at=0
    cached=None;stamp=None;plans={};refresh=0;retry={};next_attempt=0
    while True:
        try:
            if signal is not None:
                if signal.wake.wait(2) and stop.wait(.25):break
                if stop.is_set():break
            elif stop.wait(5):break
            info=STATE.stat() if STATE.exists() else None
            latest=(info.st_ino,info.st_mtime_ns) if info else None
            if cached is None or latest!=stamp:
                cached=state();stamp=latest;plans={};refresh=0;retry={}
            settings=cached['settings']
            if wan_down():
                if signal:signal.take()
                continue
            now=time.monotonic()
            if now<next_attempt:continue
            events=signal.take() if signal else set()
            if not events and now>=sample_at:
                sample_at=now+(10 if custom_auto_policy(settings) else 25)
                try:
                    rates=meter.observe(clash_request('GET','/connections',timeout=.5),now)
                    if rates or (RUN/'traffic-quality.json').exists():
                        if rates:atomic(RUN/'traffic-quality.json',rates)
                        else:(RUN/'traffic-quality.json').unlink(missing_ok=True)
                except (AtlasError,OSError,ValueError,TypeError,AttributeError,http.client.HTTPException):pass
            if not custom_auto_policy(settings):
                if sent:sync_standby({},{},{},sent,now)
                continue
            next_attempt=now+.8
            proxies=clash_request(timeout=2).get('proxies',{})
            if now>=recovery_at and settings.get('favorite_profile') and not events:
                recovery_at=now+3
                if any(not row['seconds'] for row in favorite_wait(settings,proxies)):
                    recovery_at=now+15
                    automatic_select_from_worker(stop)
                    refresh=0
                    continue
            if not plans or now>=refresh or any(proxies.get(tag,{}).get('now')!=v[0] for tag,v in plans.items()):
                groups=automatic_groups(cached,filter_nodes(all_nodes(cached),settings),proxies)
                plans={}
                for tag,(members,native,policy) in groups.items():
                    active=proxies.get(tag,{}).get('now')
                    if not active or not any(n['key']==active for n in members):continue
                    if policy.get('favorite_profile') and recovery_record(tag,policy).get('due'):
                        members=[n for n in members if n['key']!=policy['favorite_profile']]
                    plans[tag]=(active,reserve_choices(members,policy,proxies,active))
                refresh=now+20
            retry={k:v for k,v in retry.items() if v>now}
            for tag,(active,choices) in plans.items():
                policy=groups[tag][2]
                key=(active,policy['urltest_url'])
                if key in retry or active not in proxies:continue
                if active not in events and proxies[active].get('history'):continue
                retry[key]=now+10
                if signal and events:signal.defer(events,plans,groups,retry)
                if not choices:
                    if wan_down() or reserve_check(*key) is not False:continue
                    automatic_select_from_worker(stop)
                elif not proxies.get(tag,{}).get("all") or not try_reserve(cached,groups,plans,*key,stop,proxies):
                    automatic_select_from_worker(stop)
                refresh=0
                break
            else:
                if not events and not stop.is_set():sync_standby(plans,groups,proxies,sent,now)
                if settings.get('warm_reserve') and not events and now>=standby_at:
                    standby_at=now+20
                    pending=standby_candidates(plans,groups,proxies)
                    # Bound background work across all groups, even with many sections.
                    last_probe={token:last_probe[token] for token in pending if token in last_probe}
                    for token in sorted(pending,key=lambda t:last_probe.get(t,-1))[:2]:
                        if stop.is_set():break
                        last_probe[token]=now
                        threading.Thread(target=reserve_check,args=token,daemon=True).start()
        except (AtlasError,OSError,ValueError,TypeError,KeyError,http.client.HTTPException,subprocess.SubprocessError):
            next_attempt=time.monotonic()+2
            continue


def bootstrap_auto_selection(stop):
    """Start managed automatic groups as soon as measured candidates appear."""
    for _ in range(18):
        if stop.wait(5):return
        try:
            current=state()
            if not custom_auto_policy(current['settings']):return
            result=automatic_select_from_worker(stop)
            groups=result.get('groups',[])
            if groups and all(item.get('ok') and not item.get('blocked') for item in groups):return
        except (AtlasError,OSError,ValueError,TypeError,KeyError,http.client.HTTPException,subprocess.SubprocessError):
            continue


def automatic_groups(current, nodes, proxies):
    settings = current['settings']
    groups = {}
    if settings['selected'] == 'auto':
        groups['proxy'] = (nodes, 'auto', settings)
    for sub in current.get('subscriptions', []):
        tag = 'pool_' + sub['id']
        if sub.get('enabled', True) and tag in proxies and tag not in settings.get('section_choices', {}):
            groups[tag] = ([n for n in nodes if n['key'].startswith(sub['id'])], 'auto_' + sub['id'], settings)
    for section in settings['sections']:
        tag='section_'+section['id']+'_control'
        if section['enabled'] and not section['outbound_config'] and tag in proxies and tag not in settings.get('section_choices',{}):
            members=[n for n in nodes if (not section.get('pools') or n['key'][:16] in section['pools']) and (not section['pool'] or n['key'].startswith(section['pool']))]
            prefix=section_node_prefix(section,settings)
            if prefix:
                members=[dict(n,key=prefix+n['key']) for n in members]
            policy=dict(settings)
            if section.get('youtube_quality'):
                policy.update(auto_strategy='smart',youtube_quality=True)
            policy['favorite_order']=[prefix+k for k in settings.get('favorite_order',[])] if prefix else settings.get('favorite_order',[])
            for field in ('urltest_fallbacks','urltest_download_check','urltest_download_url','site_checks'):
                policy[field]=section.get(field, [] if field=='urltest_fallbacks' else 'default' if field=='urltest_download_check' else '')
            if prefix:
                policy['urltest_fallbacks']=[prefix+key for key in policy['urltest_fallbacks']]
                if policy.get('favorite_profile'):policy['favorite_profile']=prefix+policy['favorite_profile']
            if section['auto_interval_seconds'] is not None:
                policy['auto_interval_seconds']=section['auto_interval_seconds']
            if section['auto_tolerance_ms'] is not None:
                policy['auto_tolerance_ms']=section['auto_tolerance_ms']
            if section.get('urltest_url'):
                policy['urltest_url']=section['urltest_url']
            groups[tag]=(members, 'section_'+section['id']+'_auto', policy)
    return groups


def comparable_routes(config):
    """Compare loaded routes and members, ignoring live selection and favorite order."""
    outputs={}
    for entry in config['outbounds']:
        tag=entry['tag']
        if tag.startswith('atlas_guard_') and entry['type']=='block':continue
        item=dict(entry)
        if item['type']=='selector':item.pop('default',None)
        if item['type'] in ('selector','urltest'):
            item['outbounds']=sorted(item['outbounds'])
        outputs[tag]=item
    return config['route'],config['dns'],outputs


def commit_selection(current, wire, live, targets, defaults, previous_settings):
    """Run under locked(). Compensate even a PUT whose reply was lost."""
    previous={}
    for tag,key in targets.items():
        entry=live.get(tag,{})
        old=entry.get('now')
        members=entry.get('all',[])
        if not old or old not in members or key not in members:
            raise AtlasError('Состав группы изменился. Обновите список профилей.')
        if old!=key:previous[tag]=old
    changes={}
    if defaults:
        updated=copy.deepcopy(wire)
        for out in updated['outbounds']:
            tag=out['tag']
            if tag in defaults:
                _,body=wire_request(wire,'/proxies/'+tag,{'name':defaults[tag]})
                out['default']=body['name']
        if updated!=wire:
            changes[CONFIG]=updated
            directory=stored_config_dir(current['settings'])
            for name in ('active.json','last-good.json'):
                path=directory/name
                if not path.is_file():continue
                saved=read_json(path,{})
                for out in saved.get('outbounds',[]):
                    tag=out['tag']
                    if tag not in defaults:continue
                    desired=defaults[tag]
                    if desired not in out.get('outbounds',[]):raise AtlasError('Обновите состав профилей.')
                    out['default']=desired
                changes[path]=saved
    marker=applied_selection(current['settings'],[k for k in LIVE_FIELDS if current['settings'].get(k)!=previous_settings.get(k)])
    if marker:changes[RUN/'applied.json']=marker
    changes[STATE]=current
    originals={p:p.read_bytes() if p.exists() else None for p in changes}
    attempted=[];written=[]
    try:
        for tag in previous:
            attempted.append(tag)
            clash_request('PUT','/proxies/'+tag,{'name':targets[tag]})
        if attempted:
            actual=clash_request().get('proxies',{})
            if any(actual.get(tag,{}).get('now')!=targets[tag] for tag in attempted):
                raise AtlasError('Движок не подтвердил выбор сервера')
        for path,value in changes.items():
            atomic(path,value)
            written.append(path)
    except Exception as exc:
        failed=False
        for path in reversed(written):
            try:
                if originals[path] is None:path.unlink(missing_ok=True)
                else:atomic_bytes(path,originals[path])
            except OSError:failed=True
        for tag in reversed(attempted):
            try:clash_request('PUT','/proxies/'+tag,{'name':previous[tag]})
            except Exception:failed=True
        if failed:raise AtlasError('Не удалось подтвердить откат. Проверьте активные профили.') from exc
        raise AtlasError('Переключение не подтверждено. Восстановлен прежний выбор.') from exc
    return {'ok':True,'switched':True,'changed_groups':len(previous),'selections':targets}


def quick_profiles(current, previous, *, manual=False):
    """Only live selector changes. Never apply unrelated pending edits."""
    settings=current['settings']
    old=previous['settings']
    nodes=selection_nodes(current,validated=True)
    favorite=settings['favorite_profile']
    if favorite and favorite!=old['favorite_profile'] and not any(n['key']==favorite for n in nodes):
        raise AtlasError('Профиль отсутствует или исключён фильтром')
    if not service_running():
        atomic(STATE,current)
        return {'ok':True,'switched':False}
    wire=active_api_config()
    active=normalized_config(wire)
    desired=make_config(copy.deepcopy(current))
    if not wire or comparable_routes(active)!=comparable_routes(desired):
        raise AtlasError('Состав профилей или маршруты изменились. Сначала примените настройки в обзоре.')
    live=clash_request().get('proxies',{})
    groups=automatic_groups(current,nodes,live)
    outputs={out['tag']:out for out in active['outbounds']}
    targets={};defaults={}
    choices=settings['section_choices']
    changed={t for t in set(choices)|set(old['section_choices']) if choices.get(t)!=old['section_choices'].get(t)}
    valid={'section_'+sec['id']+'_control' for sec in settings['sections']
           if sec['enabled'] and sec['policy']=='proxy' and not sec['outbound_config']}
    if not changed<=valid:raise AtlasError('Выберите профиль в работающей секции')
    for tag in changed:
        if tag in choices:
            key=choices[tag]
            if not re.fullmatch(r'(?:section_[a-f0-9]{16}_)?[a-f0-9]{32}',key) or key not in outputs.get(tag,{}).get('outbounds',[]):
                raise AtlasError('Профиль не входит в секцию')
            targets[tag]=defaults[tag]=key
        elif tag not in groups:raise AtlasError('Секция недоступна')
    favorite_change=settings.get('favorite_order')!=old.get('favorite_order') or favorite!=old['favorite_profile'] or settings['selected']!=old['selected']
    if favorite_change and settings['selected']=='auto' and 'proxy' not in live:
        raise AtlasError('Основная группа недоступна')
    if settings['auto_strategy'] in ('stable','smart') or any(s.get('youtube_quality') for s in settings.get('sections',[])):live=remember_auto_history(live)
    tested=set()
    deadline=time.monotonic()+2.5
    for tag,(members,native,policy) in groups.items():
        if tag not in changed and not favorite_change and not manual:continue
        candidate=policy['favorite_profile']
        if candidate and tag not in changed and not any(n['key']==candidate for n in members):continue
        if policy.get('site_checks') or policy.get('urltest_download_check')=='custom':
            return None  # Advanced proof policies still require the normal apply flow.
        entry=live.get(tag,{})
        guarded=native not in entry.get('all',[])
        prior=entry.get('now')
        if not custom_auto_policy(settings) and not guarded:
            key=native
        else:
            if candidate and tag not in changed:
                history=live.get(candidate,{}).get('history') or []
                token=(candidate,policy['urltest_url'])
                if (manual and token not in tested) or not history or not fresh_auto_sample(history[-1],policy):
                    remaining=deadline-time.monotonic()
                    if remaining<.5:raise AtlasError('Не все секции успели проверить профиль. Текущий выбор сохранён.')
                    query=urlencode({'url':policy.get('urltest_url') or settings['urltest_url'],'timeout':min(2000,int(1000*remaining)-250)})
                    try:
                        delay=clash_request('GET','/proxies/'+candidate+'/delay?'+query,timeout=remaining).get('delay')
                    except (AtlasError,OSError,ValueError,http.client.HTTPException):
                        delay=None
                    if type(delay) is not int or not 0<delay<=60000:
                        raise AtlasError('Профиль не ответил на проверку. Текущий выбор сохранён.')
                    tested.add(token)
                    live[candidate]={'history':[{'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'delay':delay}]}
            key=auto_choice(members,policy,live,previous=prior)
            if not key or (candidate and tag not in changed and key!=candidate):
                raise AtlasError('Нет подходящего замера с учётом фильтров. Текущий выбор сохранён.')
        targets[tag]=key
        if tag in changed or (tag=='proxy' and old['selected']!='auto'):
            defaults[tag]='policy-block' if guarded else native
    reply=commit_selection(current,wire,live,targets,defaults,old)
    if manual and favorite:
        path=RUN/'favorite-recovery.json'
        records=read_json(path,{})
        cleared=[tag for tag,key in targets.items() if tag in records and key.endswith(favorite)]
        if cleared:
            for tag in cleared:records.pop(tag)
            atomic(path,records)
    return reply


def automatic_select(current):
    """Select each active pool independently; fail closed without qualifying evidence."""
    settings = current['settings']
    if not service_running():
        return {'changed': False, 'reason': 'service-stopped'}
    if wan_down():return {'changed':False,'reason':'wan-down'}
    nodes = filter_nodes(all_nodes(current), settings)
    custom = custom_auto_policy(settings)
    try:
        proxies = clash_request().get('proxies', {})
        if settings['auto_strategy'] in ('stable','smart') or any(s.get('youtube_quality') for s in settings.get('sections',[])):proxies=remember_auto_history(proxies)
        groups = automatic_groups(current, nodes, proxies)
        # A running guarded engine has no native Auto member. After removing
        # the last favorite continue ranking until the next regular restart.
        if not custom and any(native not in proxies[tag].get('all', [native])
                              for tag, (_,native,_) in groups.items() if tag in proxies):
            custom=True
        sites=None
        if any(policy.get('site_checks') for _,_,policy in groups.values()):
            site_path=RUN/'site-proofs.json'
            try:saved_sites=read_json(site_path,{}) if site_path.stat().st_size<=1048576 else {}
            except (OSError,ValueError):saved_sites={}
            generation=hashlib.sha256(CONFIG.read_bytes()).hexdigest()
            def site_transfer(key,payload,deadline):
                if payload['download']:
                    result=clash_request('GET','/proxies/'+quote(key,safe='')+'/download?'+urlencode({'url':payload['download'],'timeout':5000}),timeout=5.5)
                    if result.get('ok') is not True or result.get('received')!=65536:return {'ok':False,'tested':0}
                node=next((n for members,_,_ in groups.values() for n in members if n['key']==key),None)
                if node is None:return {'ok':False,'tested':0}
                tested=0
                for website in payload['sites']:
                    if time.monotonic()>=deadline or not site_probe(node,settings,website,deadline).get('ok'):return {'ok':False,'tested':tested}
                    tested+=1
                return {'ok':True,'tested':tested}
            sites=SitePolicy(saved_sites,generation,site_transfer)
        transfers=None
        ordered=list(groups.items())
        if custom and any(policy.get('urltest_download_check')=='custom' for _,(_,_,policy) in ordered):
            proof_path=RUN/'download-proofs.json'
            try:saved=read_json(proof_path,{}) if proof_path.stat().st_size<=1048576 else {}
            except (OSError,ValueError):saved={}
            generation=hashlib.sha256(CONFIG.read_bytes()).hexdigest()
            def transfer(key,url):
                path='/proxies/'+quote(key,safe='')+'/download?'+urlencode({'url':url,'timeout':5000})
                return clash_request('GET',path,timeout=5.5)
            transfers=DownloadPolicy(saved,generation,transfer)
        rotation=sites or transfers
        if rotation is not None:
            offset=rotation.cursor%max(1,len(ordered))
            ordered=ordered[offset:]+ordered[:offset]
        if sites is not None and transfers is not None:
            transfers.deadline=sites.deadline
        # Check the selected members before considering alternatives. A missing
        # history entry can mean either a failed test or a round still in the
        # queue; it must not by itself prove that the current member is down.
        active_checks={}
        for tag,(members,native,policy) in ordered:
            previous=proxies.get(tag,{}).get('now')
            if not custom and previous==native:
                previous=proxies.get(native,{}).get('now')
            if not previous or not any(n['key']==previous for n in members):continue
            history=proxies.get(previous,{}).get('history',[])
            if isinstance(history,list) and history and not active_sample_needs_check(history[-1],policy,pool_size=len(members)):continue
            url=policy.get('urltest_url') or settings['urltest_url']
            check_key=(previous,url)
            if check_key in active_checks:continue
            if len(active_checks)>=8:
                active_checks[check_key]=None
                continue
            try:
                query=urlencode({'url':url,'timeout':5000})
                response=clash_request('GET','/proxies/'+quote(previous,safe='')+'/delay?'+query,timeout=7)
                delay=response.get('delay') if isinstance(response,dict) else None
                if type(delay) is not int or not 0<delay<=60000:
                    active_checks[check_key]=None
                else:
                    sample={'delay':delay,'time':datetime.datetime.now(datetime.timezone.utc).isoformat()}
                    proxies.setdefault(previous,{})['history']=[sample]
                    active_checks[check_key]=True
            except AtlasError as exc:
                active_checks[check_key]=False if re.search(r'HTTP (?:503|504)\b',str(exc)) else None
                if active_checks[check_key] is False:proxies[previous]=dict(proxies.get(previous,{}),history=[])
            except (OSError,ValueError,TypeError,http.client.HTTPException):
                active_checks[check_key]=None
        results = []
        recovery_checks={}
        if wan_down():return {'changed':False,'reason':'wan-down'}
        for tag, (members, native, policy) in ordered:
            previous = proxies.get(tag, {}).get('now')
            check_key=(previous,policy.get('urltest_url') or settings['urltest_url'])
            if check_key in active_checks and active_checks[check_key] is None:
                results.append({'group':tag,'selected':previous,'blocked':False,'changed':False,'ok':True,'reason':'active-check-unavailable'})
                continue
            members=recovering_members(tag,members,policy,proxies,previous,recovery_checks)
            rank=lambda members,policy,live: auto_choice(members,policy,live,None,previous)
            download=None
            if sites is not None and policy.get('site_checks'):
                key,download=sites.choose(members,policy,proxies,previous,rank)
            elif transfers is not None and policy.get('urltest_download_check')=='custom':
                key,download=transfers.choose(members,policy,proxies,previous,rank)
            else:key = (rank(members, policy, proxies) or 'policy-block') if custom else native
            try:
                if previous != key:
                    if active_checks.get(check_key) is False:
                        favorite_failed(tag,policy,previous)
                    clash_request('PUT', '/proxies/' + tag, {'name': key})
            except (AtlasError, OSError, ValueError, TypeError, http.client.HTTPException):
                results.append({'group':tag,'selected':previous,'requested':key,'blocked':previous=='policy-block','changed':False,'ok':False,'reason':'switch-failed'})
                continue
            results.append({'group': tag, 'selected': key, 'blocked': key == 'policy-block', 'changed': previous != key, 'ok':True})
            if download:results[-1]['site_check' if policy.get('site_checks') else 'download']=download
        if transfers is not None:atomic(RUN/'download-proofs.json',transfers.export(len(ordered)))
        if sites is not None:atomic(RUN/'site-proofs.json',sites.export(len(ordered)))
        result = {'changed': any(x['changed'] for x in results), 'groups': results,
                  'selected': next((x['selected'] for x in results if x['group'] == 'proxy'), None),
                  'at': int(time.time()), 'reason': 'partial-failure' if any(not x['ok'] for x in results) else 'criteria-applied' if custom else 'native-fastest'}
        atomic(RUN / 'auto-selection.json', result)
        return result
    except (AtlasError, OSError, ValueError, TypeError, http.client.HTTPException):
        return {'changed': False, 'reason': 'controller-unavailable'}


def wait_engine_ready(attempts=180):
    """procd can report the launcher before sing-box is accepting requests."""
    for _ in range(attempts):
        if service_running():
            try:
                launch=read_json(RUN/'startup.json',{})
                if launch and launch.get('stage')!='ready':
                    time.sleep(.4)
                    continue
                if launch.get('requires_dns') and not dhcp_dns_active():
                    time.sleep(.4)
                    continue
                if isinstance(clash_request('GET','/proxies',timeout=1).get('proxies'),dict) and service_running():
                    return True
            except (AtlasError,OSError,http.client.HTTPException,ValueError):
                pass
        time.sleep(.4)
    return False


def claim_recovery_attempt():
    """Share the restart limit across watchdog and interface events, using uptime."""
    stamp = int(time.time())
    clock = time.monotonic()
    recovery = read_json(RUN / 'recovery.json', {})
    attempts = [x for x in recovery.get('attempts', []) if type(x) is int and 0 <= stamp-x < 600]
    monotonic_attempts = ([x for x in recovery.get('monotonic_attempts', [])
                           if type(x) in (int, float) and 0 <= clock-x < 600]
                          if 'monotonic_attempts' in recovery else [clock-(stamp-x) for x in attempts])
    if len(monotonic_attempts) >= 3:
        return False
    atomic(RUN / 'recovery.json', {'attempts': (attempts + [stamp])[-3:],
                                 'monotonic_attempts': monotonic_attempts + [clock]})
    return True


def recover_dns_listener(settings):
    # Only repair a managed listener that has actually answered before.
    if not settings.get('dhcp_dns_enabled') or not list(Path('/etc/rc.d').glob('S*dnsmasq')):
        return
    marker=RUN/'dns-listener.json'
    prev=read_json(marker,{})
    now=time.monotonic()
    if network_policy.local_dns_alive():
        if not prev.get('ready'):atomic(marker,{'ready':True})
        return
    if not prev:return
    updated,restart=network_policy.recovery_step(prev,now,False)
    if updated!=prev:atomic(marker,updated)
    if not restart:return
    if not claim_recovery_attempt():return {'ok':False,'reason':'dns-restart-limit'}
    atomic(marker,{'at':now,'count':0})
    try:
        proc=run(['/etc/init.d/dnsmasq','reload'],15)
        time.sleep(1)
        if network_policy.local_dns_alive():
            atomic(marker,{'ready':True})
            return {'ok':True,'reason':'dns-reloaded'}
        proc=run(['/etc/init.d/dnsmasq','restart'],20)
        time.sleep(1)
        ok=proc.returncode==0 and network_policy.local_dns_alive()
    except (OSError,subprocess.TimeoutExpired):ok=False
    if ok:atomic(marker,{'ready':True})
    return {'ok':ok,'reason':'dns-restored' if ok else 'dns-unavailable'}


def healthcheck():
    """Bounded watchdog: validate and restart only an enabled Atlas service."""
    enabled = Path('/etc/rc.d/S99atlas').exists()
    if not enabled:
        return {'ok': True, 'reason': 'disabled'}
    if any(service_running(name) for name in ('podkop', 'sing-box', 'passwall', 'passwall2', 'openclash')):
        return {'ok': False, 'reason': 'conflicting-service'}
    launch=read_json(RUN/'startup.json',{})
    if launch.get('local_ready') and not service_running():
        restored=restore_start_network()
        startup_report('supervisor-lost',failed=True,local_ready=False,network_restored=restored)
    current = state()
    config_store = stored_config_dir(current['settings'])
    current_config = read_json(CONFIG, None)
    good_config = read_json(config_store / 'last-good.json', None) or read_json(config_store / 'active.json', None)
    if current_config:
        try:
            check(current_config)
        except (AtlasError, OSError, subprocess.TimeoutExpired):
            if not good_config:
                return {'ok': False, 'reason': 'invalid-config-no-backup'}
            try:
                check(good_config)
            except (AtlasError, OSError, subprocess.TimeoutExpired):
                return {'ok': False, 'reason': 'invalid-backup'}
            atomic(CONFIG, good_config)
            current_config = good_config
    elif good_config:
        try:
            check(good_config)
        except (AtlasError, OSError, subprocess.TimeoutExpired):
            return {'ok': False, 'reason': 'invalid-backup'}
        atomic(CONFIG, good_config)
    else:
        return {'ok': False, 'reason': 'no-config'}
    country_policy = enforce_verified_country_policy(current, current_config or good_config)
    if country_policy is not None:
        return country_policy
    if service_running():
        launch=read_json(RUN/'startup.json',{})
        if launch.get('stage') in ('restoring-dns','starting','waiting-clock','connecting-dns') and 0 <= time.monotonic()-launch.get('monotonic',0) < 90:
            return {'ok':True,'reason':'starting'}
        if wait_engine_ready(attempts=2):
            return recover_dns_listener(current['settings']) or {'ok': True, 'reason': 'healthy'}
    if not claim_recovery_attempt():
        return {'ok': False, 'reason': 'restart-limit'}
    try:
        proc = run(['/etc/init.d/atlas', 'restart'], 90)
        ok = proc.returncode == 0 and wait_engine_ready()
        return {'ok': ok, 'reason': 'restarted' if ok else 'restart-failed'}
    except (OSError, subprocess.TimeoutExpired):
        return {'ok': False, 'reason': 'restart-failed'}


def record_interface_event(action=None, interface=None):
    """Persist only netifd events explicitly selected by the router admin."""
    action = action if action is not None else os.environ.get('ACTION', '')
    interface = interface if interface is not None else os.environ.get('INTERFACE', '')
    try:
        current = state()
    except (OSError, ValueError, AtlasError):
        return {'ok': False, 'reason':'invalid-state'}
    settings = current['settings']
    if action not in ('ifup','ifdown') or not settings['interface_monitoring'] or interface not in settings['monitored_interfaces']:
        return {'ok': True, 'reason':'ignored'}
    event = {'id':secrets.token_hex(8), 'action':action, 'interface':interface, 'at':int(time.time()), 'monotonic':time.monotonic()}
    with named_lock('interface-event.lock', True):
        atomic(RUN / 'interface-event.json', event)
        if action=='ifup':
            with open(RUN/'interface-worker.lock','a') as gate:
                try:
                    fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:
                    return {'ok':True,'reason':'coalesced'}
                subprocess.Popen([sys.executable,SCRIPT,'iface-recover',event['id'],str(gate.fileno())],pass_fds=(gate.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
    return {'ok':True,'reason':'recorded'}


def interface_event_worker(event_id, worker_fd=None):
    """One inherited lock owns the queue; new events extend its debounce."""
    if worker_fd is None:
        gate=open(RUN/'interface-worker.lock','a')
        try:
            fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            gate.close()
            return {'ok':True,'reason':'worker-active'}
    else:
        gate=os.fdopen(worker_fd,'a')
    try:
        while True:
            event=read_json(RUN/'interface-event.json',{})
            current=state()
            delay=current['settings']['interface_reload_delay_ms']/1000
            deadline=event.get('monotonic',time.monotonic())+delay
            remaining=deadline-time.monotonic()
            if remaining>0:
                time.sleep(remaining)
            with locked(block=True):
                latest=read_json(RUN/'interface-event.json',{})
                if latest.get('id')!=event.get('id'):
                    continue
                if active_job().get('status') in ('queued','running'):
                    result={'ok':True,'reason':'superseded-or-busy'}
                else:
                    result=interface_recover(state(),lock_held=True)
                    atomic(RUN/'watchdog.json',dict(result,at=int(time.time())))
            # Release the worker gate while writers are excluded, so a final
            # arriving event either stays in this loop or starts a new worker.
            with named_lock('interface-event.lock', True):
                if read_json(RUN/'interface-event.json',{}).get('id')!=event.get('id'):
                    continue
                gate.close()
                return result
    finally:
        gate.close()


def interface_recover(current, lock_held=False):
    with contextlib.nullcontext() if lock_held else locked(block=True):
        return _interface_recover(current)


def _interface_recover(current):
    """Restart Atlas after an enabled monitored network interface returns."""
    settings = current['settings']
    if not settings['interface_monitoring'] or not service_running():
        return {'ok':True,'reason':'inactive'}
    event = read_json(RUN / 'interface-event.json', {})
    if event.get('action') != 'ifup' or event.get('interface') not in settings['monitored_interfaces']:
        return {'ok':True,'reason':'no-interface-up-event'}
    last = read_json(RUN / 'interface-handled.json', {})
    if not event.get('id') or event.get('id') == last.get('id'):
        return {'ok':True,'reason':'already-handled'}
    if not claim_recovery_attempt():
        return {'ok':False,'reason':'restart-limit'}
    try:
        result=run(['/etc/init.d/atlas','restart'],90)
        ok=result.returncode==0 and wait_engine_ready()
    except (OSError,subprocess.TimeoutExpired):
        ok=False
    if ok:
        atomic(RUN/'interface-handled.json',{'id':event['id'],'at':event['at'],'interface':event['interface']})
    return {'ok':ok,'reason':'interface-restarted' if ok else 'restart-failed'}


def run(args, timeout=15):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def service_running(name='atlas'):
    try:
        r = run(['/bin/ubus', 'call', 'service', 'list', json.dumps({'name': name})], 3)
        obj = json.loads(r.stdout)
        return any(x.get('running') for x in obj.get(name, {}).get('instances', {}).values())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def engine_version():
    return __import__('engine_features').version_info(BINARY)['version']


def system_interfaces():
    try:
        return {p.name for p in Path('/sys/class/net').iterdir() if re.fullmatch('[A-Za-z0-9_.:-]{1,15}', p.name)}
    except OSError:
        return set()


def source_interface_networks(interface):
    """Resolve an incoming LAN interface to its current client subnets."""
    if not re.fullmatch('[A-Za-z0-9_.:-]{1,15}', interface) or interface in ('lo', 'atlas0'):
        raise AtlasError('Недопустимое имя входного интерфейса')
    try:
        result = run(['/sbin/ip', '-j', 'address', 'show', 'dev', interface], 4)
        if result.returncode:
            return []
        objects = json.loads(result.stdout)
        networks = []
        for obj in objects:
            for address in obj.get('addr_info', []):
                if address.get('family') not in ('inet', 'inet6'):
                    continue
                local, prefix = address.get('local'), address.get('prefixlen')
                try:
                    parsed = ipaddress.ip_interface('%s/%d' % (local, int(prefix)))
                    if parsed.ip.is_link_local or parsed.ip.is_multicast or parsed.ip.is_unspecified:
                        continue
                    network = str(parsed.network)
                except (ValueError, TypeError):
                    continue
                if network not in networks:
                    networks.append(network)
        return networks
    except (AtlasError, OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return []


def manage_kill_switch(enabled):
    """Maintain one named fw4 rule that blocks LAN-to-WAN fallback traffic."""
    uci = '/sbin/uci'
    section = 'firewall.atlas_kill_switch'
    if enabled:
        result = run([uci, 'set', section + '=rule'], 5)
        if result.returncode:
            run([uci, 'revert', 'firewall'], 5)
            raise AtlasError('Не удалось создать fail-closed правило firewall4')
        for option, value in (('name', 'Atlas fail-closed'), ('src', 'lan'),
                              ('dest', 'wan'), ('proto', 'all'), ('target', 'DROP'), ('enabled', '1')):
            result = run([uci, 'set', '%s.%s=%s' % (section, option, value)], 5)
            if result.returncode:
                run([uci, 'revert', 'firewall'], 5)
                raise AtlasError('Не удалось настроить fail-closed правило firewall4')
        result = run([uci, 'commit', 'firewall'], 5)
        if result.returncode:
            run([uci, 'revert', 'firewall'], 5)
            raise AtlasError('Не удалось сохранить fail-closed правило firewall4')
        reload_result = run(['/etc/init.d/firewall', 'reload'], 20)
        if reload_result.returncode:
            raise AtlasError('Правило сохранено, но firewall4 не подтвердил перезагрузку; проверьте firewall')
        return
    result = run([uci, '-q', 'delete', section], 5)
    if result.returncode:
        return
    if run([uci, 'commit', 'firewall'], 5).returncode:
        raise AtlasError('Не удалось удалить fail-closed правило firewall4')
    if run(['/etc/init.d/firewall', 'reload'], 20).returncode:
        raise AtlasError('Правило удалено из UCI, но firewall4 не подтвердил перезагрузку')


def kill_switch_active():
    try:
        values = {}
        for key in ('target', 'src', 'dest', 'enabled'):
            result = run(['/sbin/uci', '-q', 'get', 'firewall.atlas_kill_switch.' + key], 3)
            values[key] = result.stdout.decode().strip() if result.returncode == 0 else ''
        return values == {'target': 'DROP', 'src': 'lan', 'dest': 'wan', 'enabled': '1'}
    except (AtlasError, OSError, subprocess.TimeoutExpired):
        return False


def manage_ingress_firewall(enabled):
    """Allow forwarding only into the named Atlas scoped TUN devices."""
    existing = run(['/sbin/uci','-q','get','firewall.atlas_ingress'],5).returncode == 0
    if not enabled and not existing:return
    for section in ('atlas_ingress','atlas_ingress_capture'):
        run(['/sbin/uci','-q','delete','firewall.'+section],5)
    if enabled:
        values = [('atlas_ingress','=zone'),('atlas_ingress.name','=atlas_ingress'),
                  ('atlas_ingress.input','=ACCEPT'),('atlas_ingress.output','=ACCEPT'),
                  ('atlas_ingress.forward','=ACCEPT'),('atlas_ingress_capture','=rule'),
                  ('atlas_ingress_capture.name','=Atlas scoped TUN capture'),
                  ('atlas_ingress_capture.src','=*'),('atlas_ingress_capture.dest','=atlas_ingress'),
                  ('atlas_ingress_capture.proto','=all'),('atlas_ingress_capture.target','=ACCEPT')]
        for name,value in values:
            if run(['/sbin/uci','set','firewall.'+name+value],5).returncode:
                raise AtlasError('Не удалось настроить firewall входных интерфейсов')
        if run(['/sbin/uci','add_list','firewall.atlas_ingress.device=atli+'],5).returncode:
            raise AtlasError('Не удалось зарегистрировать scoped TUN в firewall')
    if run(['/sbin/uci','commit','firewall'],5).returncode or run(['/etc/init.d/firewall','reload'],20).returncode:
        raise AtlasError('Не удалось применить firewall входных интерфейсов')


DHCP_BACKUP = DATA / 'dhcp-dns-backup.json'
DHCP_MANAGED = {'server': ['127.0.0.42'], 'noresolv': ['1'], 'cachesize': ['0']}


def dnsmasq_config():
    result = run(['/sbin/uci', '-q', 'show', 'dhcp'], 5)
    if result.returncode:
        raise AtlasError('Не удалось прочитать конфигурацию DHCP/dnsmasq')
    raw = result.stdout.decode('utf-8', 'strict')
    selectors = []
    for line in raw.splitlines():
        match = re.match(r'^dhcp\.(@dnsmasq\[\d+\]|[A-Za-z0-9_-]+)=dnsmasq$', line)
        if match:
            selectors.append(match.group(1))
    config = {selector: {'server': [], 'noresolv': [], 'cachesize': []} for selector in selectors}
    for line in raw.splitlines():
        key = line.partition('=')[0]
        match = re.match(r'^dhcp\.(@dnsmasq\[\d+\]|[A-Za-z0-9_-]+)\.(server|noresolv|cachesize)$', key)
        # UCI permits multiline values in unrelated DHCP options. Atlas only
        # owns these three dnsmasq options; do not parse other records as shell.
        if not match or match.group(1) not in config:
            continue
        try:
            fields = shlex.split(line, posix=True, comments=False)
        except (ValueError,RecursionError) as exc:
            raise AtlasError('Конфигурация dnsmasq содержит некорректное значение') from exc
        if not fields:
            continue
        key, sep, value = fields[0].partition('=')
        if not sep:
            continue
        if match and match.group(1) in config:
            # uci show renders a list on one line as key='first' 'second'.
            config[match.group(1)][match.group(2)].extend([value] + fields[1:])
    return config


def set_dnsmasq_option(selector, name, values):
    key = 'dhcp.%s.%s' % (selector, name)
    result = run(['/sbin/uci', '-q', 'delete', key], 5)
    # A missing option is the expected state before the first assignment.
    if values:
        command = 'add_list' if name == 'server' else 'set'
        for value in values if name == 'server' else values[-1:]:
            result = run(['/sbin/uci', command, '%s=%s' % (key, value)], 5)
            if result.returncode:
                raise AtlasError('Не удалось обновить параметр dnsmasq %s' % name)


def commit_dnsmasq(restart=True):
    result = run(['/sbin/uci', 'commit', 'dhcp'], 5)
    if result.returncode:
        raise AtlasError('Не удалось сохранить конфигурацию dnsmasq')
    if restart:
        result = run(['/etc/init.d/dnsmasq', 'restart'], 20)
        if result.returncode:
            raise AtlasError('dnsmasq не перезапустился; проверьте настройки DNS')


def manage_dhcp_dns(enabled, restart=True):
    """Optionally point dnsmasq to sing-box, preserving/restoring its exact prior options."""
    if type(enabled) is not bool:
        raise AtlasError('Некорректный режим DNS для dnsmasq')
    backup = read_json(DHCP_BACKUP, None)
    if not enabled and not backup:
        return {'enabled': False, 'restored': False, 'changed_by_admin': []}
    config = dnsmasq_config()
    if not config:
        if enabled:
            raise AtlasError('В UCI не найден раздел dnsmasq для подключения DNS sing-box')
        return {'enabled': False, 'restored': False, 'changed_by_admin': []}
    if enabled:
        if backup:
            if not isinstance(backup, dict) or not isinstance(backup.get('sections'), list) or len(backup['sections']) != len(config):
                raise AtlasError('Состав dnsmasq изменился; отключите управление DNS и восстановите параметры вручную')
            for entry in backup['sections']:
                if config.get(entry.get('section')) != DHCP_MANAGED:
                    raise AtlasError('Параметры dnsmasq изменены вручную; выключите и снова включите управление DNS')
            return {'enabled': True, 'restored': False, 'changed_by_admin': []}
        sections = []
        for selector, values in config.items():
            sections.append({'section': selector, 'options': {
                name: {'present': bool(values[name]), 'values': values[name]}
                for name in ('server', 'noresolv', 'cachesize')}})
        atomic(DHCP_BACKUP, {'sections': sections})
        try:
            for selector in config:
                for name, values in DHCP_MANAGED.items():
                    set_dnsmasq_option(selector, name, values)
            commit_dnsmasq()
        except (AtlasError, OSError, subprocess.TimeoutExpired):
            for entry in sections:
                for name, original in entry['options'].items():
                    set_dnsmasq_option(entry['section'], name, original['values'] if original['present'] else [])
            run(['/sbin/uci', 'commit', 'dhcp'], 5)
            run(['/etc/init.d/dnsmasq', 'restart'], 20)
            DHCP_BACKUP.unlink(missing_ok=True)
            raise
        return {'enabled': True, 'restored': False, 'changed_by_admin': []}
    if not backup:
        return {'enabled': False, 'restored': False, 'changed_by_admin': []}
    saved = backup.get('sections', []) if isinstance(backup, dict) else []
    if len(saved) != len(config):
        raise AtlasError('Состав dnsmasq изменился; резервная копия сохранена для ручного восстановления')
    changed_by_admin, changed = [], False
    for entry in saved:
        selector = entry.get('section')
        if selector not in config:
            raise AtlasError('Раздел dnsmasq изменился; резервная копия сохранена')
        for name, managed_values in DHCP_MANAGED.items():
            if config[selector].get(name) != managed_values:
                changed_by_admin.append('%s.%s' % (selector, name))
                continue
            original = entry['options'][name]
            set_dnsmasq_option(selector, name, original.get('values', []) if original.get('present') else [])
            changed = True
    if changed:
        if restart:
            commit_dnsmasq()
        else:
            commit_dnsmasq(restart=False)
    DHCP_BACKUP.unlink(missing_ok=True)
    return {'enabled': False, 'restored': changed, 'changed_by_admin': changed_by_admin}


def dhcp_dns_active():
    try:
        config = dnsmasq_config()
        return bool(config) and all(values == DHCP_MANAGED for values in config.values())
    except (AtlasError, OSError, subprocess.TimeoutExpired):
        return False


def check(config):
    fd, path = tempfile.mkstemp(prefix='check-', suffix='.json', dir=RUN)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(config, f)
        try:
            r = run([BINARY, 'check', '-c', path], 15)
        except FileNotFoundError as exc:
            raise AtlasError('sing-box не установлен') from exc
        if r.returncode:
            # Engine diagnostics can contain passwords/UUIDs. Never expose raw output via RPC.
            raise AtlasError('sing-box отклонил конфигурацию. Проверьте версию (нужна 1.12+) и формат узлов.')
    finally:
        os.unlink(path)


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        subscription_url(newurl)
        old = urlsplit(req.full_url)
        new = urlsplit(newurl)
        old_origin = (old.hostname.lower(), old.port or 443)
        new_origin = (new.hostname.lower(), new.port or 443)
        if old_origin != new_origin:
            raise AtlasError('Подписка перенаправлена на другой сервер. Проверьте URL у провайдера.')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def require_public_https(url, allow_private=False):
    """Reject private/reserved destinations for admin-configured remote lists."""
    parsed = urlsplit(rule_list_url(url, allow_private=allow_private))
    is_literal=True
    try:
        literal = ipaddress.ip_address(parsed.hostname)
        addresses = [literal]
    except ValueError:
        is_literal=False
        try:
            addresses = [ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme=='https' else 80), type=socket.SOCK_STREAM)]
        except (OSError, ValueError) as exc:
            raise AtlasError('Не удалось разрешить публичный адрес списка') from exc
    if addresses and not is_literal and not allow_private and any(not address.is_global for address in addresses):
        ranges=[]
        active=read_json(CONFIG,{})
        for server in active.get('dns',{}).get('servers',[]):
            if server.get('type')=='fakeip':
                for field in ('inet4_range','inet6_range'):
                    if server.get(field):ranges.append(ipaddress.ip_network(server[field]))
        # Only configured FakeIP ranges trigger a fresh encrypted public lookup.
        # Private LAN, loopback, link-local and reserved literals remain denied.
        if any(address.version==network.version and address in network for address in addresses for network in ranges) and all(address.is_global or any(address.version==network.version and address in network for network in ranges) for address in addresses):
            try:
                from public_dns import public_addresses
                proxy=fetch_rule_proxy_url() if any(x.get('tag')=='list-fetch' for x in active.get('inbounds',[])) else None
                addresses=public_addresses(parsed.hostname,proxy)
            except (ValueError,OSError,http.client.HTTPException) as exc:
                raise AtlasError('Не удалось проверить публичный адрес за FakeIP') from exc
    if not addresses or (not allow_private and any(not address.is_global for address in addresses)):
        raise AtlasError('Список правил должен находиться на публичном HTTPS сервере')
    return url


class PublicHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    def __init__(self, allow_private=False):
        super().__init__()
        self.allow_private = allow_private
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(req.full_url).scheme=='https' and urlsplit(newurl).scheme!='https':
            raise AtlasError('HTTPS список не должен перенаправляться на HTTP')
        require_public_https(newurl, allow_private=self.allow_private)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def parse_rule_list(body, fmt='auto', max_bytes=MAX_BYTES):
    """Parse plain domains, hosts, CIDRs, AdGuard lines, and sing-box JSON rules."""
    try:
        source = body.decode('utf-8-sig') if isinstance(body, bytes) else str(body)
    except UnicodeError as exc:
        raise AtlasError('Список правил должен быть в UTF-8') from exc
    if max_bytes and len(source.encode('utf-8')) > max_bytes:
        raise AtlasError('Файл списка правил слишком большой')
    domains, cidrs, seen = [], [], set()
    def add_domain(value):
        value = value.strip().lower().rstrip('.')
        if value.startswith('*.'):
            value = value[2:]
        if not value or value == 'localhost' or '/' in value:
            return
        try:
            ipaddress.ip_address(value)
            return
        except ValueError:
            pass
        try:
            import core
            value = core.host(value)
        except AtlasError:
            return
        if '.' not in value:
            return
        key = ('d', value)
        if key not in seen:
            seen.add(key); domains.append(value)
    if fmt == 'json' or (fmt == 'auto' and source.lstrip().startswith('{')):
        try:
            obj = json.loads(source)
        except (ValueError,RecursionError) as exc:
            raise AtlasError('Некорректный JSON список правил') from exc
        if not isinstance(obj, dict) or not isinstance(obj.get('rules'), list) or len(obj['rules']) > MAX_RULE_LIST_ENTRIES:
            raise AtlasError('JSON список должен содержать массив rules')
        return obj  # Preserve every engine-supported field and logical structure.
    for raw in source.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#','!',';','[')):
            continue
        if fmt in ('auto','adguard') and line.startswith('||'):
            candidate = line[2:].split('^', 1)[0].split('|', 1)[0]
            if candidate and not any(ch in candidate for ch in '*$^/'):
                add_domain(candidate)
            continue
        if fmt in ('auto','cidrs'):
            try:
                network = str(ipaddress.ip_network(line, strict=False))
                key = ('c', network)
                if key not in seen:
                    seen.add(key); cidrs.append(network)
                continue
            except ValueError:
                if fmt == 'cidrs':
                    continue
        fields = line.split()
        if fmt in ('hosts','auto') and len(fields) >= 2:
            try:
                ipaddress.ip_address(fields[0])
                for item in fields[1:]:
                    if not item.startswith('#'):
                        add_domain(item)
                continue
            except ValueError:
                if fmt == 'hosts':
                    continue
        if fmt in ('domains','auto','adguard'):
            if len(fields) == 1:
                add_domain(fields[0])
    if len(domains) + len(cidrs) > MAX_RULE_LIST_ENTRIES:
        raise AtlasError('Список правил превышает 10000 записей')
    if not domains and not cidrs:
        raise AtlasError('В списке правил не найдено поддерживаемых записей')
    return domains, cidrs


def fetch_rule_proxy_url():
    """Return the authenticated loopback-only proxy from the active config, or fail closed."""
    if not service_running():
        raise AtlasError('Сначала запустите Atlas: загрузка списков через прокси не переключается на прямое соединение')
    config = read_json(CONFIG, {})
    inbound = next((x for x in config.get('inbounds', []) if isinstance(x, dict) and x.get('tag') == 'list-fetch'), None)
    if not inbound or inbound.get('type') != 'mixed' or inbound.get('listen') != '127.0.0.1':
        raise AtlasError('Примените Atlas с включённой загрузкой списков через прокси')
    port = inbound.get('listen_port')
    users = inbound.get('users')
    if type(port) is not int or not 1024 <= port <= 65535 or not isinstance(users, list) or len(users) != 1:
        raise AtlasError('Loopback proxy для списков некорректен; примените настройки повторно')
    username, password = users[0].get('username'), users[0].get('password')
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        raise AtlasError('Не заданы учётные данные loopback proxy')
    from urllib.parse import quote
    return 'http://%s:%s@127.0.0.1:%d' % (quote(username, safe=''), quote(password, safe=''), port)


def local_rule_bytes(url, allow_symlinks=False, max_bytes=MAX_BYTES):
    rule_list_url(url)
    path = Path(urlsplit(url).path)
    if not allow_symlinks and (path.is_symlink() or any(x.is_symlink() for x in path.parents)):
        raise AtlasError('Символьные ссылки для локального списка запрещены')
    if allow_symlinks:
        try:
            path = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise AtlasError('Не удалось разрешить символьную ссылку списка') from exc
    if not path.is_file():
        raise AtlasError('Локальный список не найден')
    try:
        with path.open('rb') as stream:
            body = stream.read(max_bytes + 1 if max_bytes else -1)
    except OSError as exc:
        raise AtlasError('Не удалось прочитать локальный список') from exc
    if max_bytes and len(body) > max_bytes:
        raise AtlasError('Локальный список больше 4 МиБ')
    return body


def local_rule_version(url):
    if not url.startswith('file:///'):
        return ''
    try:
        stat = Path(urlsplit(url).path).stat()
        return '%d:%d' % (stat.st_mtime_ns, stat.st_size)
    except OSError:
        return 'missing'


def fetch_rule_bytes(url, proxy_url=None, allow_private=False, allow_symlinks=False, max_bytes=MAX_BYTES):
    if url.startswith('file:///'):
        return local_rule_bytes(url, allow_symlinks=allow_symlinks, max_bytes=max_bytes)
    deadline = time.monotonic() + 90
    for attempt in range(3):
        try:
            require_public_https(url, allow_private=allow_private)
            handler = urllib.request.ProxyHandler({'http':proxy_url,'https':proxy_url}) if proxy_url else urllib.request.ProxyHandler({})
            opener = urllib.request.build_opener(handler, PublicHTTPSRedirect(allow_private=allow_private))
            request = urllib.request.Request(url,headers={'User-Agent':'Atlas/OpenWrt rule-list','Accept':'*/*','Accept-Encoding':'identity'})
            with opener.open(request,timeout=max(1,min(20,deadline-time.monotonic()))) as response:
                if urlsplit(url).scheme=='https' and urlsplit(response.geturl()).scheme!='https':
                    raise AtlasError('HTTPS список перенаправлен на HTTP')
                chunks,total=[],0
                while True:
                    if time.monotonic()>deadline:raise AtlasError('Превышено время загрузки списка')
                    part=response.read(16384)
                    if not part:break
                    total+=len(part)
                    if max_bytes and total>max_bytes:raise AtlasError('Список превышает настроенный размер файла')
                    chunks.append(part)
                return b''.join(chunks)
        except urllib.error.HTTPError as exc:
            if exc.code not in (408,429) and exc.code<500:
                raise AtlasError('Сервер списка вернул HTTP %d'%exc.code) from exc
            failure=exc
        except (urllib.error.URLError,OSError) as exc:
            failure=exc
        except AtlasError as exc:
            if not isinstance(exc.__cause__,OSError):raise
            failure=exc
        if attempt==2 or time.monotonic()+2>=deadline:
            raise AtlasError('Не удалось загрузить список после повторных попыток') from failure
        time.sleep(2)


def fetch_rule_list(url, fmt, proxy_url=None, allow_private=False, allow_symlinks=False, max_bytes=MAX_BYTES):
    return parse_rule_list(fetch_rule_bytes(url,proxy_url,allow_private,allow_symlinks,max_bytes),fmt,max_bytes=max_bytes)


def fetch_rule_set(url, proxy_url=None, allow_private=False, allow_symlinks=False, max_bytes=MAX_BYTES):
    body=fetch_rule_bytes(url,proxy_url,allow_private,allow_symlinks,max_bytes)
    if len(body)<16:raise AtlasError('Файл слишком мал для SRS')
    return body


def validate_source_rules(body):
    fd,name=tempfile.mkstemp(prefix='rules-check-',suffix='.json',dir=RUN)
    path=Path(name);compiled=path.with_suffix('.srs')
    try:
        with os.fdopen(fd,'wb') as stream:stream.write(body)
        result=run([BINARY,'rule-set','compile',str(path),'-o',str(compiled)],45)
        if result.returncode:raise AtlasError('sing-box отклонил JSON ruleset')
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise AtlasError('Не удалось проверить JSON ruleset движком') from exc
    finally:
        path.unlink(missing_ok=True);compiled.unlink(missing_ok=True)


def store_rule_set(current, item, body, source=False):
    target=DATA/'rules'/(item['id']+('.json' if source else '.srs'))
    previous=target.read_bytes() if target.exists() else None
    previous_item=copy.deepcopy(item)
    if previous == body and item.get('source_cached', False) == source and item.get('srs_cached', False) == (not source):
        return False
    if source:validate_source_rules(body)
    atomic_bytes(target,body)
    item.update(source_cached=source,srs_cached=not source,domains=[],cidrs=[])
    if source:item['source_rules']=json.loads(body)
    else:item.pop('source_rules',None)
    try:
        # A source awaiting its first download must not prevent another source
        # from being validated. The complete routing config is checked on apply.
        check({'outbounds': [{'type': 'direct', 'tag': 'direct'}],
               'route': {'rule_set': [{'type': 'local', 'tag': 'verify-list',
                                      'format': 'source' if source else 'binary', 'path': str(target)}],
                         'rules': [{'rule_set': ['verify-list'], 'action': 'reject'}]}})
    except (AtlasError,OSError,subprocess.TimeoutExpired) as exc:
        if previous is None:target.unlink(missing_ok=True)
        else:atomic_bytes(target,previous)
        item.clear();item.update(previous_item)
        if isinstance(exc,AtlasError):raise
        raise AtlasError('Не удалось проверить набор правил движком') from exc
    return True


def _validator(value):
    if not value:
        return ''
    try:
        return text(value, 512)
    except AtlasError:
        return ''


def fetch(url, headers=None, etag='', last_modified=''):
    url = subscription_url(url)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), HTTPSRedirect())
    request_headers = {'User-Agent': 'sing-box/Atlas-0.12', 'Accept': 'text/plain, application/json, application/yaml, text/yaml, */*', 'Accept-Encoding': 'identity'}
    request_headers.update(headers or {})
    if etag:
        request_headers['If-None-Match'] = etag
    if last_modified:
        request_headers['If-Modified-Since'] = last_modified
    try:
        req = urllib.request.Request(url, headers=request_headers)
        with opener.open(req, timeout=20) as response:
            deadline = time.monotonic() + 45
            chunks, total = [], 0
            while True:
                if time.monotonic() > deadline:
                    raise AtlasError('Превышено время загрузки подписки')
                part = response.read(16384)
                if not part:
                    break
                total += len(part)
                if total > MAX_BYTES:
                    raise AtlasError('Подписка больше 4 МиБ')
                chunks.append(part)
            metadata = {}
            for part in response.headers.get('subscription-userinfo', '').split(';'):
                key, sep, value = part.strip().partition('=')
                if key in ('upload', 'download', 'total', 'expire') and sep and value.isdigit():
                    metadata[key] = int(value)
            from happ import decrypt_body, HappError
            try:
                body = decrypt_body(response.geturl(), b''.join(chunks), response.headers.get('encrypt-tag'))
            except HappError as exc:
                raise AtlasError(str(exc)) from exc
            return body, metadata, _validator(response.headers.get('ETag')), _validator(response.headers.get('Last-Modified')), False
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            validators = (_validator(exc.headers.get('ETag') if exc.headers else '') or etag,
                          _validator(exc.headers.get('Last-Modified') if exc.headers else '') or last_modified)
            exc.close()
            return None, {}, validators[0], validators[1], True
        exc.close()
        raise AtlasError('Сервер подписки вернул HTTP %d' % exc.code) from exc
    except AtlasError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as exc:
        if isinstance(exc, AtlasError):
            raise
        reason = getattr(exc, 'reason', exc)
        if isinstance(reason, socket.gaierror):
            message = 'Не удалось разрешить DNS-имя сервера подписки'
        elif isinstance(reason, (TimeoutError, socket.timeout)):
            message = 'Истекло время ожидания ответа сервера подписки'
        elif reason.__class__.__name__ in ('SSLCertVerificationError', 'CertificateError'):
            message = 'Ошибка TLS-сертификата сервера подписки; проверьте время роутера и сертификат'
        else:
            message = 'Не удалось подключиться к серверу подписки: проверьте сеть, TLS и время роутера'
        raise AtlasError(message) from exc


def apply(current, enable=False):
    for name in ('podkop', 'sing-box', 'passwall', 'passwall2', 'openclash'):
        if service_running(name):
            raise AtlasError('Работает %s. Сначала отключите конфликтующий сервис.' % name)
    candidate = runtime_config(current)
    required_interfaces = {section['interface'] for section in current['settings'].get('sections', []) if section.get('policy') == 'interface' and section.get('enabled', True)}
    required_interfaces.update(current['settings'].get('capture_interfaces', []))
    required_interfaces.update(interface for section in current['settings'].get('sections', [])
                               for interface in section.get('source_interfaces', []) if section.get('enabled', True))
    if current['settings'].get('default_interface'):
        required_interfaces.add(current['settings']['default_interface'])
    missing = sorted(required_interfaces - system_interfaces())
    if missing:
        raise AtlasError('VPN-интерфейс не найден: %s' % ', '.join(missing))
    check(candidate)
    old = CONFIG.read_bytes() if CONFIG.exists() else None
    was_running = service_running()
    atomic(CONFIG, candidate)
    try:
        r = run(['/etc/init.d/atlas', 'restart'], 90)
        if r.returncode:
            raise AtlasError('Не удалось запустить сервис')
        for _ in range(180):
            time.sleep(.4)
            if service_running():
                # procd can report the Python launcher before exec and engine startup.
                try:
                    ready = isinstance(clash_request('GET', '/proxies', timeout=1).get('proxies'), dict)
                except (OSError, AtlasError, http.client.HTTPException):
                    ready = False
                startup=read_json(RUN/'startup.json',{})
                if ready and service_running() and (not startup or startup.get('stage')=='ready'):
                    if enable:
                        run(['/etc/init.d/atlas', 'enable'])
                    config_store = stored_config_dir(current['settings'])
                    atomic(config_store / 'active.json', candidate)
                    atomic(config_store / 'last-good.json', candidate)
                    atomic(RUN / 'applied.json', {'at': int(time.time()),'signature':apply_signature(current)})
                    maintain_artifacts(current)
                    pending = [s for s in current['subscriptions'] if s.get('enabled', True)
                               and s.get('change', {}).get('review_required')]
                    if pending:
                        for sub in pending:
                            sub['change'].pop('review_required', None)
                        try:
                            atomic(STATE, current)
                        except Exception:
                            for sub in pending:
                                sub['change']['review_required'] = True
                            raise
                    return
        raise AtlasError('sing-box не запустился; восстановлена предыдущая конфигурация')
    except Exception as exc:
        if old is not None:
            atomic(CONFIG, json.loads(old))
        else:
            CONFIG.unlink(missing_ok=True)
        run(['/etc/init.d/atlas', 'stop'], 60)
        if was_running and old is not None:
            run(['/etc/init.d/atlas', 'start'], 90)
        if isinstance(exc,subprocess.TimeoutExpired):
            raise AtlasError('Истекло время запуска службы; восстановлена предыдущая конфигурация') from exc
        raise


def refresh_source_key(kind, source):
    return kind + ':' + source.get('id', '') + ':' + hashlib.sha256(source.get('url', '').encode()).hexdigest()[:16]


def source_due(source, interval, retry=None, now=None, monotonic=None):
    now = time.time() if now is None else now
    monotonic = time.monotonic() if monotonic is None else monotonic
    # A newly edited local file is immediately due. The same failed version
    # (including a missing file) still respects its retry pause.
    changed = False
    if source.get('url', '').startswith('file:///'):
        version = local_rule_version(source['url'])
        changed = version != source.get('file_version', '')
        if changed and (not retry or version != retry.get('file_version')):
            return True
    if retry and 0 <= monotonic - retry.get('attempted', 0) < retry.get('delay', 0):
        return False
    updated = source.get('updated', 0)
    return changed or updated <= 0 or now < updated or now - updated >= interval


def refresh_due(current):
    interval = current['settings']['interval_hours'] * 3600
    retries = read_json(RUN / 'refresh-retries.json', {})
    return any(source_due(x, interval, retries.get(refresh_source_key(kind, x)))
               for kind, sources in (('subscription', current['subscriptions']), ('list', current['settings']['remote_lists']))
               for x in sources if x.get('enabled', True) and x.get('source') != 'local')


def refresh_signature(current):
    # Only fields changed by refresh which can affect routing or engine choice.
    return [(sub['id'], sub.get('enabled', True), [
        {key: value for key, value in node.items() if key != 'country_verified_at'}
        for node in sub.get('nodes', [])]) for sub in current['subscriptions']], [
        {key: value for key, value in item.items() if key not in
         ('updated', 'error', 'count', 'file_version')}
        for item in current['settings']['remote_lists']]


def check_source_profiles(source):
    """Validate large archives in bounded batches to avoid a huge test config."""
    nodes = source.get('nodes', [])
    for start in range(0, len(nodes), 128):
        validation = defaults()
        validation['subscriptions'] = [dict(source, enabled=True, nodes=nodes[start:start + 128], source_countries=[], source_exclude_names=[])]
        check(make_config(validation, tun=False))


def refresh(current, sub_id='', lists_only=False, due_only=False):
    before = copy.deepcopy(refresh_signature(current))
    rules_changed = False
    interval = current['settings']['interval_hours'] * 3600
    retries = read_json(RUN / 'refresh-retries.json', {})
    valid = {refresh_source_key(kind, x) for kind, sources in (('subscription', current['subscriptions']), ('list', current['settings']['remote_lists'])) for x in sources if x.get('enabled', True)}
    retries = {key: value for key, value in retries.items() if key in valid}
    def attempted(kind, item, ok):
        key = refresh_source_key(kind, item)
        if ok:
            retries.pop(key, None)
        else:
            failures = min(5, retries.get(key, {}).get('failures', 0) + 1)
            retries[key] = {'attempted': time.monotonic(), 'failures': failures, 'delay': min(900, 60 * 2 ** (failures - 1))}
            if item.get('url', '').startswith('file:///'):
                retries[key]['file_version'] = local_rule_version(item['url'])
        atomic(RUN / 'refresh-retries.json', retries)
    found = False
    successes, failures, list_successes = 0, [], 0
    for sub in current['subscriptions']:
        if lists_only:
            continue
        if sub_id and sub['id'] != sub_id:
            continue
        if not sub.get('enabled', True):
            continue
        if sub.get('source') == 'local':
            continue
        if due_only and not source_due(sub, interval, retries.get(refresh_source_key('subscription', sub))):
            continue
        found = True
        try:
            fetched = fetch(sub['url'], sub.get('headers', {}), sub.get('etag', ''), sub.get('last_modified', ''))
            if len(fetched) == 2:  # Keep existing integrations and test doubles compatible.
                body, meta = fetched
                etag, last_modified, not_modified = sub.get('etag', ''), sub.get('last_modified', ''), False
            else:
                body, meta, etag, last_modified, not_modified = fetched
            if not_modified:
                pending = sub.get('change', {}).get('review_required', False)
                sub.update({'updated': int(time.time()), 'etag': etag, 'last_modified': last_modified, 'error': ''})
                sub['change'] = {'added': 0, 'removed': 0, 'total': len(sub.get('nodes', [])), 'unchanged': True}
                if pending:
                    sub['change']['review_required'] = True
                successes += 1
                attempted('subscription', sub, True)
                continue
            parsed = parse_subscription(body)
            old_nodes = {x.get('id'): x for x in sub.get('nodes', [])}
            for node in parsed['nodes']:
                previous = old_nodes.get(node['id'], {})
                for key in ('verified_country', 'country_verified_at'):
                    if key in previous:
                        node[key] = previous[key]
            old_ids = {x.get('id') for x in sub.get('nodes', [])}
            new_ids = {x.get('id') for x in parsed['nodes']}
            # Validate this source without copying every other profile/list.
            dest = copy.deepcopy(sub)
            dest.update(parsed)
            total = len(dest['nodes']) + sum(len(x.get('nodes', [])) for x in current['subscriptions'] if x['id'] != sub['id'])
            if total > MAX_TOTAL_NODES:
                raise AtlasError('Общий архив превышает 4096 профилей. Удалите старые или лишние подписки.')
            # Validate each subscription independently, even if selection points to an old node.
            check_source_profiles(dest)
            pending = sub.get('change', {}).get('review_required', False) or (not old_nodes and len(new_ids) > 512)
            sub.update(parsed)
            sub.update({'updated': int(time.time()), 'metadata': meta, 'error': '', 'etag': etag,
                        'last_modified': last_modified,
                        'change': {'added': len(new_ids - old_ids), 'removed': len(old_ids - new_ids),
                                   'total': len(new_ids), 'unchanged': not (new_ids - old_ids or old_ids - new_ids)}})
            if pending:
                sub['change']['review_required'] = True
            successes += 1
            attempted('subscription', sub, True)
        except AtlasError as exc:
            attempted('subscription', sub, False)
            sub['error'] = str(exc)
            failures.append(sub['name'])
    if not sub_id:
        for rule_list in current['settings']['remote_lists']:
            if not rule_list['enabled']:
                continue
            if due_only and not source_due(rule_list, interval, retries.get(refresh_source_key('list', rule_list))):
                continue
            found = True
            try:
                file_version = local_rule_version(rule_list['url'])
                list_proxy = fetch_rule_proxy_url() if current['settings'].get('fetch_lists_via_proxy') else None
                permissions = {flag:rule_list.get(flag,False) for flag in ('allow_private','allow_symlinks')}
                if current['settings'].get('list_max_bytes',MAX_BYTES)!=MAX_BYTES:
                    permissions['max_bytes']=current['settings']['list_max_bytes']
                if rule_list['format']=='srs':
                    rules_changed = store_rule_set(current,rule_list,fetch_rule_set(rule_list['url'],proxy_url=list_proxy,**permissions)) or rules_changed
                    rule_list.update(count=0)
                else:
                    parsed=fetch_rule_list(rule_list['url'],rule_list['format'],proxy_url=list_proxy,**permissions)
                    if isinstance(parsed,dict):
                        rules_changed = store_rule_set(current,rule_list,json.dumps(parsed).encode(),source=True) or rules_changed
                        rule_list.update(count=len(parsed['rules']))
                    else:
                        domains,cidrs=parsed
                        rule_list.update(source_cached=False,domains=domains,cidrs=cidrs)
                        rule_list.pop('source_rules',None)
                rule_list.update(file_version=file_version,updated=int(time.time()),error='')
                list_successes += 1
                attempted('list', rule_list, True)
            except AtlasError as exc:
                attempted('list', rule_list, False)
                # Keep last known good rules when a list server is temporarily unavailable.
                rule_list['error'] = text(str(exc), 160)
                failures.append(rule_list['name'])
    if not found:
        if due_only:
            return 'Все источники обновлены; новые попытки пока не нужны'
        if any(x.get('source') == 'local' and x.get('enabled', True) and
               (not sub_id or x['id'] == sub_id) for x in current['subscriptions']):
            return 'Локальные профили не требуют сетевого обновления'
        raise AtlasError('Нет включённых подписок или списков правил для обновления')
    atomic(STATE, current)
    changed = rules_changed or before != refresh_signature(current)
    pending = any(s.get('enabled', True) and s.get('change', {}).get('review_required') for s in current['subscriptions'])
    if changed and (successes or list_successes) and not lists_only and not pending and service_running():
        apply(current)
    maintain_artifacts(current)
    if failures:
        raise AtlasError('Не обновлено источников: %d. Предыдущие узлы и правила сохранены; подробности в карточках.' % len(failures))
    if pending:
        return 'Большая подписка загружена. Настройте фильтры и нажмите «Применить изменения».'
    return ('Обновлено подписок: %d, списков правил: %d' % (successes, list_successes)) + (' · маршруты не изменились, перезапуск не нужен' if not changed else '')


def site_probe(node,settings,website,deadline):
    """An absolute Linux deadline also interrupts slow HTTP headers/body trickles."""
    import signal,threading
    if not hasattr(signal,'setitimer') or threading.current_thread() is not threading.main_thread():
        return {'ok':False,'error':'Проверка сайта требует основной процесс Linux'}
    remaining=deadline-time.monotonic()
    if remaining<=0:return {'ok':False}
    previous=signal.getsignal(signal.SIGALRM);timer=signal.getitimer(signal.ITIMER_REAL);start=time.monotonic()
    def expired(*args):raise AtlasError('Абсолютное время проверки сайта истекло')
    signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,remaining)
    try:
        require_public_https(website['url'])
        return probe(node,settings=settings,website=website,deadline=deadline)
    except (AtlasError,OSError):return {'ok':False}
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)
        if timer[0]>0:signal.setitimer(signal.ITIMER_REAL,max(.000001,timer[0]-(time.monotonic()-start)),timer[1])


def probe(node, binary=BINARY, directory=RUN, settings=None, website=None, deadline=None):
    """Real HTTPS request through a dedicated loopback mixed inbound, no TUN."""
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        listen_port = s.getsockname()[1]
    active_settings = validate_settings(settings or defaults()['settings'])
    # A single-node probe has no subscription pools or scoped TUN listeners.
    # Keep transport/DNS options but remove unrelated routing references.
    active_settings.update(sections=[], remote_lists=[], section_choices={},
                           fetch_lists_via_proxy=False, fetch_lists_section='',
                           fetch_lists_subscription='', mixed_proxy_enabled=False,
                           adaptive_proxy_enabled=False, adaptive_proxy_section='')
    config = make_config({'settings': active_settings, 'subscriptions': []}, tun=False,
                         mixed_port=listen_port, probe_node=node)
    test_url = urlsplit(website['url'] if website else active_settings['urltest_url'])
    test_host = test_url.hostname
    test_port = test_url.port or 443
    test_path = test_url.path or '/'
    if test_url.query:
        test_path += '?' + test_url.query
    with tempfile.TemporaryDirectory(prefix='probe-', dir=directory) as tmp:
        path = Path(tmp) / 'config.json'
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        logfile = open(Path(tmp) / 'engine.log', 'w+b')
        try:
            process = subprocess.Popen([binary, 'run', '-c', str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=logfile)
        except Exception:
            logfile.close()
            raise
        stage = 'engine'
        try:
            for _ in range(30):
                if deadline is not None and time.monotonic()>=deadline:raise AtlasError('Время проверки сайта истекло')
                if process.poll() is not None:
                    logfile.seek(0)
                    diagnostic = logfile.read(16384).lower()
                    if b'operation not permitted' in diagnostic or b'permission denied' in diagnostic:
                        raise AtlasError('Система запретила сетевой запуск sing-box; соединение с сервером ещё не проверялось')
                    raise AtlasError('Тестовый sing-box не запустился')
                try:
                    with socket.create_connection(('127.0.0.1', listen_port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise AtlasError('Тестовый sing-box не открыл локальный порт')
            # Explicit CONNECT avoids urllib bypass rules and never changes proxy environment.
            import ssl
            start = time.monotonic()
            stage = 'https'
            timeout=min(5,max(.2,deadline-time.monotonic())) if deadline is not None else 12
            connection = http.client.HTTPSConnection('127.0.0.1', listen_port, timeout=timeout, context=ssl.create_default_context())
            connection.set_tunnel(test_host, test_port)
            try:
                connection.request('GET', test_path, headers={'Host': test_host, 'Connection': 'close', 'Accept-Encoding': 'identity', 'User-Agent': 'Atlas-site-check/1'})
                response = connection.getresponse()
                if (response.status not in website['statuses']) if website else (not 200 <= response.status < 300):
                    raise AtlasError('Проверочный URL вернул HTTP %d' % response.status)
                if website and website.get('contains'):
                    body=response.read(65537)
                    if website['contains'].encode('utf-8') not in body[:65536]:raise AtlasError('В ответе сайта не найден ожидаемый текст в первых 64 КиБ')
                if deadline is not None and time.monotonic()>=deadline:raise AtlasError('Время проверки сайта истекло')
                return {'ok': True, 'stage': 'https', 'latency_ms': round((time.monotonic() - start) * 1000), 'checked': int(time.time()), 'http': response.status}
            finally:
                connection.close()
        except AtlasError as exc:
            return {'ok': False, 'stage': stage, 'checked': int(time.time()), 'error': str(exc)}
        except (OSError, http.client.HTTPException):
            return {'ok': False, 'stage': stage, 'checked': int(time.time()), 'error': 'HTTPS через узел не прошёл (сеть, TLS или параметры узла)'}
        finally:
            if website:
                # The network deadline must not interrupt child termination.
                import signal
                if hasattr(signal,'setitimer'):
                    signal.setitimer(signal.ITIMER_REAL,0)
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            logfile.close()


def direct_public_ip():
    # Bind an isolated direct outbound to OpenWrt's WAN, so the baseline cannot
    # accidentally use the active Atlas TUN or an environment proxy.
    reply = run(['ubus', 'call', 'network.interface.wan', 'status'], 8)
    if reply.returncode:
        raise AtlasError('Не удалось определить WAN для сравнения выходного IP')
    try:
        status = json.loads(reply.stdout)
        interface = status.get('l3_device', '')
    except (ValueError, AttributeError):
        raise AtlasError('Некорректный ответ состояния WAN')
    if not status.get('up') or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,32}', interface) or interface == 'atlas0':
        raise AtlasError('Для сравнения IP нужен активный WAN интерфейс')
    baseline = {'id': 'f' * 16, 'key': 'f' * 32,
                'outbound': {'type': 'direct', 'bind_interface': interface}}
    body = proxied_https_get(baseline, 'api.ipify.org', '/', 128)
    return str(ipaddress.ip_address(body.decode('ascii').strip()))


def proxied_https_get(node, hostname, request_path, body_limit=256, binary=BINARY, directory=RUN):
    """A bounded TLS request through one isolated outbound; no direct fallback."""
    if (not isinstance(hostname, str) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', hostname) or
            hostname.startswith('.') or hostname.endswith('.') or '..' in hostname):
        raise AtlasError('Некорректный адрес сервиса проверки')
    if (not isinstance(request_path, str) or not request_path.startswith('/') or request_path.startswith('//') or
            len(request_path) > 2048 or any(c in request_path for c in ('\\', '\x00', '\r', '\n', '?', '#'))):
        raise AtlasError('Некорректный путь сервиса проверки')
    if type(body_limit) is not int or not 1 <= body_limit <= 4096:
        raise AtlasError('Некорректный предел ответа')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        listen_port = sock.getsockname()[1]
    config = make_config(defaults(), tun=False, mixed_port=listen_port, probe_node=node)
    with tempfile.TemporaryDirectory(prefix='privacy-', dir=directory) as tmp:
        config_path = Path(tmp) / 'config.json'
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        with open(Path(tmp) / 'engine.log', 'w+b') as logfile:
            process = subprocess.Popen([binary, 'run', '-c', str(config_path)], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=logfile)
            try:
                for _ in range(30):
                    if process.poll() is not None:
                        raise AtlasError('Временный тестовый прокси не запустился')
                    try:
                        with socket.create_connection(('127.0.0.1', listen_port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise AtlasError('Тестовый прокси не открыл локальный порт')
                import ssl
                connection = http.client.HTTPSConnection('127.0.0.1', listen_port, timeout=15,
                                                          context=ssl.create_default_context())
                connection.set_tunnel(hostname, 443)
                try:
                    connection.request('GET', request_path, headers={'Host': hostname, 'Connection': 'close',
                                                                   'User-Agent': 'Atlas-check/0.12'})
                    response = connection.getresponse()
                    if response.status != 200:
                        raise AtlasError('Проверочный сервис вернул HTTP %d через прокси' % response.status)
                    body = response.read(body_limit + 1)
                    if len(body) > body_limit:
                        raise AtlasError('Ответ сервиса проверки слишком большой')
                    return body
                finally:
                    connection.close()
            finally:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def proxied_public_ip(node, binary=BINARY, directory=RUN):
    body = proxied_https_get(node, 'api.ipify.org', '/', 128, binary, directory)
    return str(ipaddress.ip_address(body.decode('ascii').strip()))


def proxied_exit_country(node):
    country = proxied_https_get(node, 'ipapi.co', '/country/', 16).decode('ascii').strip().upper()
    if not re.fullmatch('[A-Z]{2}', country):
        raise AtlasError('Сервис геолокации не вернул код страны')
    return country


def stop_for_country_policy(current):
    """Keep LAN fail-closed and prevent recovery of a disallowed old configuration."""
    manage_kill_switch(True)
    current['settings']['kill_switch'] = True
    atomic(STATE, current)
    run(['/etc/init.d/atlas', 'disable'])
    run(['/etc/init.d/atlas', 'stop'], 20)
    for _ in range(20):
        if not service_running():
            return
        time.sleep(.25)
    raise AtlasError('Fail-closed включён, но остановка старого туннеля не подтверждена')


def enforce_verified_country_policy(current, config):
    settings = current['settings']
    if not settings.get('require_verified_countries') or not any(settings[k] for k in ('countries', 'excluded_countries', 'preferred_countries')):
        return None
    eligible = filter_nodes(all_nodes(current), settings)
    keys = {n['key'] for n in eligible}
    loaded = {out.get('tag') for out in (config or {}).get('outbounds', []) if re.fullmatch('[a-f0-9]{32}', out.get('tag', ''))}
    if loaded <= keys:
        return None
    try:
        selection_nodes(current)
        apply(current)
        return {'ok': True, 'reason': 'country-pool-updated'}
    except (AtlasError, OSError, subprocess.TimeoutExpired):
        stop_for_country_policy(current)
        return {'ok': False, 'reason': 'country-pool-blocked'}


def save_exit_country(current, key, country):
    """Store only ISO code/time and enforce changed country restrictions immediately."""
    if not isinstance(country, str) or not re.fullmatch('[A-Z]{2}', country):
        raise AtlasError('Некорректный результат проверки страны')
    profile = next((n for s in current['subscriptions'] for n in s.get('nodes', []) if s['id'] + n['id'] == key), None)
    if profile is None:
        raise AtlasError('Сервер больше не существует')
    profile.update(verified_country=country, country_verified_at=int(time.time()))
    settings = current['settings']
    has_filter = any(settings[k] for k in ('countries', 'excluded_countries', 'preferred_countries'))
    atomic(STATE, current)
    message = 'Страна выхода: %s; сохранены только код и время проверки' % country
    if has_filter and service_running():
        eligible = filter_nodes(all_nodes(current), settings)
        if settings['selected'] != 'auto' and not any(x['key'] == settings['selected'] for x in eligible):
            settings['selected'] = 'auto'
        try:
            selection_nodes(current)
        except AtlasError:
            # Never keep a now-forbidden exit active or let watchdog restore it.
            stop_for_country_policy(current)
            return message + '. Пул пуст: туннель остановлен, fail-closed включён. Выберите допустимый сервер и запустите Atlas.'
        atomic(STATE, current)
        try:
            apply(current)
        except (AtlasError, OSError, subprocess.TimeoutExpired):
            stop_for_country_policy(current)
            raise AtlasError('Страна проверена, но применить новый пул не удалось. Туннель остановлен с fail-closed.')
        message += '; фильтры применены'
    return message


def _dns_skip_name(packet, offset):
    for _ in range(128):
        if offset >= len(packet):
            break
        size = packet[offset]
        if size == 0:
            return offset + 1
        if size & 0xc0 == 0xc0:
            if offset + 1 < len(packet) and ((size & 0x3f) << 8 | packet[offset + 1]) < len(packet):
                return offset + 2
            break
        if size & 0xc0 or size > 63 or offset + size + 1 > len(packet):
            break
        offset += size + 1
    raise AtlasError('Некорректное DNS имя в ответе')


def query_local_dns_a(name, port=53):
    """Query the actual dnsmasq listener, bypassing libc and negative caches."""
    name = host(name).rstrip('.')
    labels = name.split('.')
    if any(not part or len(part) > 63 for part in labels) or len(name) > 253:
        raise AtlasError('Некорректное тестовое DNS имя')
    txid = secrets.randbits(16)
    qname = b''.join(bytes((len(part),)) + part.encode('ascii') for part in labels) + b'\0'
    query = struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect(('127.0.0.1', port))
            sock.send(query)
            packet = sock.recv(4096)
    except OSError:
        raise AtlasError('Локальный dnsmasq не ответил на DNS запрос')
    if len(packet) < 12:
        raise AtlasError('Короткий DNS ответ')
    reply_id, flags, questions, answers, _, _ = struct.unpack('!HHHHHH', packet[:12])
    if (reply_id != txid or not flags & 0x8000 or flags & 0x020f or questions != 1 or answers > 128):
        raise AtlasError('DNS ответ не соответствует запросу или содержит ошибку')
    question_end = _dns_skip_name(packet, 12) + 4
    if question_end > len(packet) or packet[12:question_end] != query[12:]:
        raise AtlasError('DNS ответ содержит другой вопрос')
    offset, result = question_end, []
    for _ in range(answers):
        offset = _dns_skip_name(packet, offset)
        if offset + 10 > len(packet):
            raise AtlasError('Короткая DNS запись')
        record_type, record_class, _, length = struct.unpack('!HHIH', packet[offset:offset + 10])
        offset += 10
        if offset + length > len(packet):
            raise AtlasError('Короткое DNS значение')
        if record_type == 1 and record_class == 1 and length == 4:
            result.append(str(ipaddress.IPv4Address(packet[offset:offset + length])))
        offset += length
    return result


def privacy_egress_test(node, direct_check=direct_public_ip, proxy_check=proxied_public_ip):
    """Compare direct and selected-node public exits; never retain the IP values."""
    checked = int(time.time())
    try:
        direct = direct_check()
        proxied = proxy_check(node)
        return {'status': 'done', 'ok': direct != proxied, 'same_exit': direct == proxied,
                'checked': checked, 'error': '', 'direct_ipv4_sha256':fingerprint(direct), 'proxy_ipv4_sha256':fingerprint(proxied)}
    except (AtlasError, OSError, ValueError, UnicodeError, urllib.error.URLError,
            http.client.HTTPException, subprocess.TimeoutExpired):
        return {'status': 'error', 'ok': False, 'same_exit': None, 'checked': checked,
                'error': 'Не удалось выполнить внешний тест IP. Адреса ответов не сохраняются.'}


def process_identity(pid):
    """Linux start ticks distinguish a worker from a later reuse of its PID."""
    if type(pid) is not int or pid <= 1:
        return ''
    try:
        fields = Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()
        return fields[19] if fields[0] not in ('Z', 'X') else ''
    except (OSError, IndexError):
        return ''


def active_job():
    job = read_json(RUN / 'job.json', {})
    if job.get('status') in ('queued', 'running'):
        pid = job.get('pid')
        alive = type(pid) is int and pid > 1
        if alive:
            try:
                os.kill(pid, 0)
                identity = process_identity(pid)
                # Older jobs have no identity. Validate their exact worker command.
                if job.get('process_identity'):
                    alive = identity == job['process_identity']
                else:
                    command = Path('/proc/%d/cmdline' % pid).read_bytes().split(b'\0')
                    alive = bool(identity) and [SCRIPT.encode(), b'worker', str(job.get('id', '')).encode()] == command[1:4]
            except (OSError, TypeError):
                alive = False
        if not alive:
            job.update(status='error', message='Операция прервана. Можно повторить.')
    return job


def srs_list_fingerprint(item):
    if item.get('format')!='srs' or not item.get('srs_cached') or item.get('policy') not in ('block','dnsblock'):
        return None
    ident=item.get('id','')
    if not isinstance(ident,str) or not re.fullmatch(r'[a-f0-9]{16}',ident):return None
    path=DATA/'rules'/(ident+'.srs')
    try:
        import stat
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=4194304:return None
        return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]
    except OSError:return None


def count_srs_list(ident):
    """Count patterns once per cached version, without recording queries."""
    try:
        with named_lock('srs-stat-'+ident+'.lock'):
            item=next((x for x in state()['settings']['remote_lists'] if x.get('id')==ident),None)
            fingerprint=srs_list_fingerprint(item or {})
            if not fingerprint:return
            result={'fingerprint':fingerprint,'at':int(time.time()),'available':False}
            try:
                with tempfile.TemporaryDirectory(prefix='srs-count-',dir=RUN) as tmp:
                    output=Path(tmp)/'rules.json'
                    command=['/bin/sh','-c','ulimit -f 8192; exec "$@"','atlas-limit',BINARY,'rule-set','decompile','--output',str(output),str(DATA/'rules'/(ident+'.srs'))]
                    completed=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
                    if completed.returncode or not output.is_file() or output.stat().st_size>4194304:raise ValueError('invalid output')
                    content=json.loads(output.read_bytes());counts={'domain':0,'domain_suffix':0,'domain_keyword':0,'domain_regex':0}
                    def walk(value):
                        if isinstance(value,dict):
                            for key,child in value.items():
                                if key in counts:
                                    entries=child if isinstance(child,list) else [child]
                                    if not all(isinstance(x,str) for x in entries):raise ValueError('invalid matcher')
                                    counts[key]+=len(entries)
                                elif isinstance(child,(dict,list)):walk(child)
                        elif isinstance(value,list):
                            for child in value:walk(child)
                    if not isinstance(content,dict) or not isinstance(content.get('rules'),list):raise ValueError('invalid rules')
                    walk(content['rules'])
                    if srs_list_fingerprint(item)!=fingerprint:raise ValueError('changed during count')
                    result.update(available=True,domains=counts['domain']+counts['domain_suffix'],patterns=counts['domain_keyword']+counts['domain_regex'])
            except (OSError,ValueError,TypeError,RecursionError,subprocess.SubprocessError):pass
            atomic(RUN/('srs-stat-'+ident+'.json'),result)
    except (AtlasError,OSError,ValueError,TypeError):pass


def public_srs_stats(items):
    stats={};scheduled=False
    for item in items:
        fingerprint=srs_list_fingerprint(item)
        if not fingerprint:continue
        ident=item['id']
        try:cached=read_json(RUN/('srs-stat-'+ident+'.json'),{})
        except (OSError,ValueError,UnicodeError):cached={}
        if not isinstance(cached,dict):cached={}
        if cached.get('fingerprint')==fingerprint:
            if cached.get('available') is True:
                stats[ident]={'domains':cached.get('domains',0),'patterns':cached.get('patterns',0)}
                continue
            at=cached.get('at',0)
            if type(at) in (int,float) and 0<=time.time()-at<3600:continue
        if scheduled:continue
        try:
            subprocess.Popen([sys.executable,SCRIPT,'srs-stat',ident],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            scheduled=True
        except OSError:pass
    return stats


LIVE_FIELDS=('selected','section_choices','favorite_profile','favorite_order')


def apply_signature(current):
    # Only private digests in tmpfs. Omit measurements, download times and errors.
    def digest(value):
        return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    settings={k:v for k,v in current['settings'].items() if k not in LIVE_FIELDS and k not in ('interval_hours','list_catalogue')}
    pools,lists=refresh_signature(current)
    settings['remote_lists']=[item for item in lists if item.get('enabled',True)]
    pools=[(sub_id,nodes,sub.get('source_countries',[]),sub.get('source_exclude_names',[]))
           for sub,(sub_id,enabled,nodes) in zip(current['subscriptions'],pools) if enabled]
    return dict(config=digest((settings,pools)),**{k:digest(current['settings'].get(k)) for k in LIVE_FIELDS})


def needs_apply(current):
    applied=read_json(RUN/'applied.json',{}).get('signature')
    if applied:return applied!=apply_signature(current)
    # First status after upgrading a running service from an older release.
    try:
        active=normalized_config(active_api_config())
        desired=runtime_config(current,persist=False)
        return comparable_routes(active)!=comparable_routes(desired)
    except (AtlasError,OSError,ValueError,TypeError,KeyError):
        return True


def applied_selection(settings,fields):
    marker=read_json(RUN/'applied.json',{})
    if not marker.get('signature'):return None
    for k in fields:
        marker['signature'][k]=hashlib.sha256(json.dumps(settings.get(k),sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return marker


def status_revision():
    parts=[]
    for path in (STATE,CONFIG,RUN/'upgrade-info.json',RUN/'applied.json',RUN/'checks.json',RUN/'selftest.json',RUN/'adaptive-rules.json',RUN/'startup.json'):
        try:
            st=path.stat()
            parts.append((st.st_ino,st.st_mtime_ns,st.st_size))
        except OSError:parts.append(None)
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:24]


def status_update(revision,view):
    if not revision or revision!=status_revision():return public_status()
    job=active_job()
    running=service_running()
    reply={'ok':True,'partial':True,'revision':revision,'running':running,'job':job}
    if view=='overview':reply['resources']=snapshot({})
    if running and view in ('overview','nodes'):
        # The controller owns live measurements. Only caller-visible fields
        # are returned, never full outbounds, endpoint credentials or headers.
        current=state()
        nodes=all_nodes(current,copy_nodes=False)
        reply['runtime']=runtime_status(nodes,True,current['settings'])
        reply['auto_selection']=read_json(RUN/'auto-selection.json',{})
    return reply


def public_status():
    revision=status_revision()
    current = state()
    running = service_running()
    # Status projects scalar metadata and measurements; no outbound is edited
    # or returned. Avoid copying every nested credential/transport graph.
    raw_nodes = all_nodes(current, copy_nodes=False)
    eligible = {n['key'] for n in filter_nodes(raw_nodes, current['settings'], validated=True)}
    subscriptions = []
    for sub in current['subscriptions']:
        metadata = sub.get('metadata', {})
        subscriptions.append({k: sub[k] for k in ('id','name','enabled','updated','error','warnings','format') if k in sub})
        local = sub.get('source') == 'local'
        subscriptions[-1].update({'host': 'Локальный импорт' if local else urlsplit(sub.get('url', '')).hostname,
                                  'source': 'local' if local else 'remote', 'count': len(sub.get('nodes', [])),
                                  'source_countries': sub.get('source_countries', []), 'source_exclude_names': sub.get('source_exclude_names', []),
                                  'metadata': metadata, 'headers_set': bool(sub.get('headers')),
                                  'change': {k: sub.get('change', {}).get(k) for k in ('added','removed','total','unchanged','review_required')
                                             if k in sub.get('change', {})}})
    nodes = [{'key': n['key'], 'name': n['name'], 'type': n['outbound']['type'],
              'country': country_for_node(n), 'country_source': country_source_for_node(n),
              'country_verified_at': n.get('country_verified_at', 0), 'eligible': n['key'] in eligible,
              'subscription': n['subscription'], 'server': n['outbound'].get('server',''), 'port': n['outbound'].get('server_port',0)}
             for n in raw_nodes]
    active_config = read_json(stored_config_dir(current['settings']) / 'active.json', {})
    if not active_config:
        fallback = {'id': 'privacy-check', 'key': '0' * 32,
                    'outbound': {'type': 'direct', 'tag': 'privacy-check'}}
        try:
            active_config = make_config(current) if raw_nodes or any(x.get('outbound_config') and x.get('enabled', True) for x in current['settings']['sections']) else make_config(current, tun=False, probe_node=fallback)
        except AtlasError:
            active_config = make_config(current, tun=False, probe_node=fallback)
    privacy = privacy_checks(current['settings'], active_config, running, validated=True)
    dhcp_enabled = current['settings'].get('dhcp_dns_enabled', False)
    dhcp_active = dhcp_dns_active() if dhcp_enabled else False
    privacy['checks'].append({'id': 'dhcp_dnsmasq', 'ok': not dhcp_enabled or dhcp_active,
                              'label': 'dnsmasq направляет DNS в Atlas' if dhcp_enabled and dhcp_active else
                                       'DNS dnsmasq не перенаправлен в Atlas' if dhcp_enabled else
                                       'Интеграция DNS с dnsmasq выключена'})
    # Cached rule bodies can contain hundreds of thousands of entries. They
    # are never public: project them out before copying the status response.
    public_settings = copy.deepcopy({k: v for k, v in current['settings'].items() if k != 'remote_lists'})
    public_settings['remote_lists'] = []
    for source in current['settings'].get('remote_lists', []):
        item = copy.deepcopy({k: v for k, v in source.items() if k not in ('domains', 'cidrs', 'source_rules')})
        item['count'] = source.get('count', 0) if rule_set_format(source) else len(source.get('domains', [])) + len(source.get('cidrs', []))
        public_settings['remote_lists'].append(item)
    public_settings.pop('mixed_proxy_password', None)
    for section in public_settings.get('sections', []):
        from connection_rules import revision as connection_rule_revision
        section['connection_rules_revision'] = connection_rule_revision(section.get('connection_rules', []))
        section['mixed_proxy'].pop('password', None)
        section['outbound_config_set'] = bool(section.pop('outbound_config', []))
    for source in public_settings.get('list_catalogue', []):
        body=source.pop('content','');source['content_set']=bool(body);source['content_lines']=len(body.splitlines()) if body else 0
        if body:continue
        parsed=urlsplit(source['url'])
        source['url']=source['url'] if parsed.scheme=='file' else '%s://%s/[saved]'%(parsed.scheme,parsed.hostname)
    for source in public_settings.get('remote_lists', []):
        source.pop('adblock_preset', None)
        if source.get('policy') == 'dnsblock' and not source.get('section') and not source.get('interface'):
            preset = next((key for key, url in ADBLOCK_PRESETS.items() if source.get('url') == url), None)
            if preset:
                source['adblock_preset'] = preset
        parsed = urlsplit(source['url'])
        source['url'] = source['url'] if parsed.scheme == 'file' else '%s://%s/[saved]' % (parsed.scheme, parsed.hostname)
    adaptive=adaptive_status(running,current['settings'])
    return {'ok': True, 'revision':revision, 'running': running, 'engine': engine_version(), 'engine_features': __import__('engine_features').capabilities(BINARY),
            'subscriptions': subscriptions, 'nodes': nodes, 'interfaces': sorted(system_interfaces()), 'settings': public_settings,
            'srs_stats': public_srs_stats(current['settings'].get('remote_lists',[])),
            'resources':snapshot(active_config),'runtime': runtime_status(raw_nodes, running,current['settings']), 'eligible_count': len(eligible),
            'checks': read_json(RUN / 'checks.json', {}), 'job': active_job(),
            'applied': {'at':read_json(RUN/'applied.json',{}).get('at')}, 'privacy':privacy,
            'needs_apply':running and needs_apply(current),
            'privacy_egress': read_json(RUN / 'privacy-egress.json', {}),
            'selftest': read_json(RUN / 'selftest.json', {}),
            'auto_selection': read_json(RUN / 'auto-selection.json', {}),
            'startup': read_json(RUN/'startup.json',{}), 'last_start_failure': read_json(DATA/'last-start-failure.json',{}),
            'adaptive_proxy': {'active':adaptive['active'], 'healthy':adaptive['healthy'], 'suspended':adaptive['suspended'], 'count':len(adaptive['domains'])},
            'route_conflicts':network_policy.conflicts(current['settings']),
            'recommended_mtu':network_policy.tun_mtu(dict(current['settings'],tun_mtu=0)),
            'upgrade_info':read_json(RUN/'upgrade-info.json',{}), 'watchdog': read_json(RUN / 'watchdog.json', {}), 'version': VERSION, 'autostart': os.name=='posix' and os.access('/etc/rc.d/S99atlas',os.X_OK)}


def selftest(current):
    """Separate local functional/privacy checks from the optional public-IP test."""
    cfg = read_json(CONFIG, {})
    running = service_running()
    checks = []
    try:
        check(cfg)
        checks.append({'id':'config','ok':True,'label':'Активная конфигурация проходит sing-box check'})
    except (AtlasError, OSError, subprocess.TimeoutExpired):
        checks.append({'id':'config','ok':False,'label':'sing-box отклоняет активную конфигурацию'})
    checks.append({'id':'service','ok':running,'label':'Процесс Atlas работает' if running else 'Процесс Atlas остановлен'})
    guard_enabled = bool(current['settings'].get('kill_switch'))
    guard_ok = kill_switch_active() if guard_enabled else True
    checks.append({'id':'kill_switch','ok':guard_ok,
                   'label':'Firewall4 блокирует обход LAN → WAN при сбое Atlas' if guard_enabled and guard_ok else
                           'Fail-closed выключен' if not guard_enabled else 'Fail-closed включён в настройках, но firewall4 не подтвердил правило'})
    api_ok = False
    if running:
        try:
            api_ok = isinstance(clash_request().get('proxies'), dict)
        except (AtlasError, OSError, ValueError, http.client.HTTPException):
            pass
    checks.append({'id':'controller','ok':api_ok,'label':'API Atlas отвечает с обязательным ключом' if api_ok else 'Локальный API не отвечает'})
    has_tun = any(x.get('type') == 'tun' for x in cfg.get('inbounds', []))
    tun_ok = not has_tun or 'atlas0' in system_interfaces()
    checks.append({'id':'tun','ok':running and tun_ok,'label':'TUN интерфейс создан' if running and tun_ok else 'TUN интерфейс отсутствует'})
    route_rules = cfg.get('route', {}).get('rules', [])
    checks.append({'id':'dns_hijack','ok':any(x.get('action') == 'hijack-dns' for x in route_rules),
                   'label':'DNS перехват настроен в активной конфигурации'})
    dns_ok = False
    dns_message = 'Запрос через системный DNS роутера не прошёл'
    try:
        # Ask a fresh name to exercise the router resolver instead of a browser cache.
        socket.getaddrinfo('atlas-check-%s.example.com' % secrets.token_hex(6), 443, type=socket.SOCK_STREAM)
        dns_ok, dns_message = True, 'Новый DNS-запрос через роутер получил ответ'
    except socket.gaierror as exc:
        # A negative answer still proves the DNS path is live; only resolver failures fail this check.
        if getattr(exc, 'errno', None) in (getattr(socket, 'EAI_NONAME', -2), getattr(socket, 'EAI_NODATA', -5)):
            dns_ok, dns_message = True, 'DNS-резолвер ответил (тестовое имя отсутствует, как и ожидается)'
    except OSError:
        pass
    checks.append({'id':'router_dns','ok':dns_ok,'label':dns_message})
    dns = cfg.get('dns', {})
    secure = next((x for x in dns.get('servers', []) if x.get('tag') == 'secure'), {})
    checks.append({'id':'dns_tls','ok':secure.get('type') in ('https','tls') and bool(secure.get('tls',{}).get('enabled')),
                   'label':'DNS настроен с TLS'})
    resolve_requested=current['settings'].get('resolve_real_ip') or any(x.get('enabled',True) and x.get('resolve_real_ip') is True for x in current['settings']['sections'])
    checks.append({'id':'real_ip_resolution','ok':not resolve_requested or real_ip_resolution_active(cfg),
                   'label':'Повторное разрешение маршрутизируемых доменов использует выбранный DNS' if resolve_requested else 'Повторное разрешение реальных IP выключено'})
    dhcp_enabled = current['settings'].get('dhcp_dns_enabled', False)
    dhcp_active = dhcp_dns_active() if dhcp_enabled else False
    checks.append({'id':'dhcp_dnsmasq','ok':not dhcp_enabled or dhcp_active,
                   'label':'dnsmasq направляет DNS в Atlas' if dhcp_enabled and dhcp_active else
                           'DNS dnsmasq не перенаправлен в Atlas' if dhcp_enabled else
                           'Интеграция DNS с dnsmasq выключена'})
    fakeip_enabled = current['settings'].get('fakeip', False)
    fakeip_ok = not fakeip_enabled
    fakeip_message = 'FakeIP выключен; DNS проверка FakeIP пропущена'
    if fakeip_enabled:
        suffix = 'example.com' if current['settings'].get('mode') == 'global' else next((d for r in cfg.get('dns', {}).get('rules', []) if r.get('server') == 'fakeip' and not r.get('source_ip_cidr') for d in r.get('domain_suffix', [])), '')
        if not suffix:
            fakeip_message = 'Для проверки FakeIP добавьте домен в общий список прокси или включите глобальный режим'
        else:
            try:
                addresses = query_local_dns_a('atlas-check-%s.%s' % (secrets.token_hex(6), suffix))
                fakeip_ok = bool(addresses) and all(ipaddress.ip_address(x) in ipaddress.ip_network('198.18.0.0/15') for x in addresses)
                fakeip_message = ('dnsmasq вернул FakeIP из 198.18.0.0/15' if fakeip_ok else
                                  'dnsmasq не вернул ожидаемый FakeIP; проверьте DNS интеграцию')
            except (AtlasError, OSError, ValueError):
                fakeip_message = 'Проверка FakeIP через локальный dnsmasq не прошла'
    checks.append({'id':'fakeip_dns','ok':fakeip_ok,'label':fakeip_message})
    nodes = filter_nodes(all_nodes(current), current['settings'], validated=True)
    test = {'ok':False,'error':'Нет прошедшего фильтры узла'}
    if nodes and running:
        active = runtime_status(all_nodes(current), running).get('selected')
        selected = next((x for x in nodes if x['key'] == active), nodes[0])
        test = probe(selected, settings=current['settings'])
    checks.append({'id':'outbound_https','ok':bool(test.get('ok')),
                   'label':('HTTPS через %s: %s мс' % (selected['name'], test.get('latency_ms')) if nodes and test.get('ok') else 'HTTPS через выбранный узел не прошёл')})
    return {'checked':int(time.time()), 'checks':checks, 'ok':all(x['ok'] for x in checks),
            'notice':'Проверка выполняется на самом роутере. Она не измеряет браузерный DNS, DoH внутри устройств или обходы со стороны клиентских VPN-приложений.'}


def dispatch(method, args):
    if method == 'status':
        return status_update(args.get('revision'),args.get('view'))
    if method == 'monitor':
        return runtime_monitor()
    if method=='insights':
        kind=args.get('kind')
        if kind=='yt-single':
            value=args.get('key')
            if not isinstance(value,str) or not re.fullmatch(r'[a-f0-9]{32}[|][A-Za-z0-9_-]{11}',value):
                raise AtlasError('Проверьте профиль и ссылку YouTube')
            key,vid=value.split('|')
            with named_lock('yt-worker.lock'):
                if not any(n['key']==key for n in selection_nodes(state(),validated=True)):
                    raise AtlasError('Профиль исключён фильтром')
                if key not in clash_request().get('proxies',{}):
                    raise AtlasError('Профиль отсутствует в работающем движке')
                sample=clash_request('GET','/proxies/'+key+'/youtube?id='+vid+'&kib=1024',timeout=13)
                if sample.get('error') or sample.get('received')!=1048576 or not all(type(sample.get(k))==int and sample[k]>0 for k in ('transfer','first','itag')):
                    return dict(ok=True,issue=sample.get('error') or 'partial')
                return dict(ok=True,rate=round(1048576*8/sample['transfer']/1000,2),first=sample['first'])
        if kind in ('yt-batch','yt-status','yt-cancel'):
            import video_batch
            return video_batch.rpc(sys.modules[__name__],kind,args.get('key'))
        if kind=='lists':
            from list_review import comparison
            with named_lock('list-review.lock'):
                return comparison(state()['settings'],DATA,RUN,BINARY)
        if kind=='devices':
            rows=clash_request('GET','/connections',timeout=2).get('connections') or []
            sources=set()
            for row in rows[:1024]:
                try:ip=ipaddress.ip_address(row['metadata']['sourceIP'])
                except (KeyError,ValueError,TypeError):continue
                if ip.is_private and not (ip.is_loopback or ip.is_unspecified or ip.is_link_local):sources.add(str(ip))
            return dict(ok=True,devices=sorted(sources)[:64])
        if kind in ('yt-start','yt-read','yt-stop'):
            token=args.get('key')
            if not isinstance(token,str) or len(token)>100:raise AtlasError('Некорректный тест')
            if kind=='yt-start':
                key,_,source=token.partition('|')
                try:ip=ipaddress.ip_address(source)
                except ValueError:raise AtlasError('Укажите локальный IP устройства')
                if not ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local:raise AtlasError('Нужен адрес устройства в домашней сети')
                if not re.fullmatch('[a-f0-9]{32}',key) or not any(n['key']==key for n in selection_nodes(state(),validated=True)):raise AtlasError('Профиль исключён фильтром')
                if key not in clash_request().get('proxies',{}):raise AtlasError('Профиль отсутствует в работающем движке')
                token=secrets.token_hex(16)
                body=dict(action='start',id=token,name=key,source=str(ip))
            else:
                if not re.fullmatch('[a-f0-9]{32}',token):raise AtlasError('Некорректный тест')
                body=dict(action=kind[3:],id=token)
            data=clash_request('POST','/atlas-trial',body)
            if not data.get('ok'):raise AtlasError('Дождитесь завершения предыдущего замера или начните заново')
            return dict(data,token=token)
        if kind=='video':
            values=clash_request('GET','/atlas-video',timeout=1).get('bytes',{})
            totals={}
            for name,count in values.items():
                tag=base_tag(name)
                if tag!='direct' and not re.fullmatch(r'(?:section_[a-f0-9]{16}_)?[a-f0-9]{32}',tag):continue
                key=tag[-32:]
                if type(count)==int and count>=0:totals[key]=totals.get(key,0)+count
            return dict(ok=True,totals=totals,clock=time.monotonic())
        if kind=='speed':
            key=args.get('key')
            if not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key):raise AtlasError('Выберите профиль')
            with named_lock('manual-speed.lock'):
                current=state()
                if not any(n['key']==key for n in selection_nodes(current,validated=True)):raise AtlasError('Профиль исключён фильтром')
                reply=clash_request('GET','/proxies/'+key+'/download?'+urlencode(dict(url='https://speed.cloudflare.com/__down?bytes=4194304',timeout=4500,speed=1)),timeout=5.5)
                size=reply.get('received',0)
                duration=reply.get('elapsed_ms',0)
                if type(size)!=int or not 131072<=size<=4194304 or type(duration)!=int or duration<=0:raise AtlasError('Не удалось получить достаточно данных через профиль')
                rate=round(size*8/duration/1000,2)
                samples=read_json(RUN/'speed-samples.json',{})
                samples.pop(key,None)
                samples[key]=dict(mbps=rate,at=time.monotonic())
                atomic(RUN/'speed-samples.json',dict(list(samples.items())[-128:]))
                return dict(ok=True,mbps=rate,size=size,ms=duration)
        raise AtlasError('Неизвестный вид проверки')
    if method == 'adaptive_list':
        return dict(ok=True, **adaptive_status(service_running()))
    with locked():
        if active_job().get('status') in ('queued', 'running'):
            raise AtlasError('Дождитесь завершения операции')
        current = state()
        if method == 'adaptive_settings':
            current['settings']['adaptive_proxy_enabled']=args.get('enabled')
            current['settings']['adaptive_proxy_section']=args.get('section')
            if 'limit' in args:current['settings']['adaptive_domain_limit']=args['limit']
            current['settings']=validate_settings(current['settings'])
            atomic(STATE,current)
            return {'ok':True}
        if method == 'adaptive_rule':
            if args.get('operation') != 'remove':raise AtlasError('Неизвестная операция')
            return adaptive_remove(args.get('host'))
        if method == 'connection_rule':
            from connection_rules import preview as connection_preview, change as change_connection_rule
            if args.get('operation') == 'preview':
                return dict(ok=True, **connection_preview(args.get('target')))
            result = change_connection_rule(current['settings'], args.get('operation'), args.get('section'), args.get('id'), args.get('target'))
            current['settings'] = validate_settings(current['settings'])
            atomic(STATE, current)
            return dict(ok=True, **result)
        elif method == 'service_logs':
            output=run(['/sbin/logread','-e','atlas'],5)
            if output.returncode:raise AtlasError('Журнал OpenWrt недоступен')
            lines=output.stdout.decode('utf-8',errors='replace').splitlines()
            return {'ok':True,'content':'\n'.join(lines[-200:])[-32768:],'truncated':len(lines)>200 or len(output.stdout)>32768}
        elif method == 'set_autostart':
            if type(args.get('enabled')) is not bool:raise AtlasError('Некорректный флаг автозапуска')
            action='enable' if args['enabled'] else 'disable'
            if run(['/etc/init.d/atlas',action],10).returncode:raise AtlasError('Не удалось изменить автозапуск')
            return {'ok':True,'enabled':args['enabled']}
        elif method == 'security_compare':
            try:
                baseline=read_json(RUN/'privacy-egress.json',{})
                generation=hashlib.sha256(CONFIG.read_bytes()).hexdigest() if CONFIG.exists() else ''
                from security import uniform_proxy_expected
                uniform=uniform_proxy_expected(current['settings'],read_json(CONFIG,{}))
                result=compare_client(args.get('observations'),baseline,'global' if uniform else 'rules',generation)
                if current['settings']['mode']=='global' and not uniform:
                    result['notice']='В глобальной конфигурации есть прямые маршруты или исключения. Прямой выход отмечен без автоматического обвинения в утечке: проверьте маршрут тестового сайта и устройства.'
                return result
            except ValueError as exc:raise AtlasError(str(exc)) from exc
        elif method == 'nft_diagnostics':
            return inspect_firewall(run,read_json(CONFIG,{}))
        elif method == 'config_preview':
            if type(args.get('validate',False)) is not bool:raise AtlasError('Некорректный флаг проверки')
            cfg=runtime_config(current,persist=False)
            if args.get('validate'):check(cfg)
            return {'ok':True,'config':safe_config(cfg),'validated':bool(args.get('validate')),'conflicts':conflicts(current['settings'])}
        elif method == 'route_explain':
            return dict(explain_route(runtime_config(current,persist=False),args.get('query')),ok=True)
        elif method == 'section_clone':
            original=next((x for x in current['settings']['sections'] if x['id']==args.get('id')),None)
            if original is None:raise AtlasError('Секция не найдена')
            clone=copy.deepcopy(original);clone.update(id=secrets.token_hex(8),name=args.get('name',''),enabled=False)
            clone['mixed_proxy']=dict(enabled=False,listen='',port=2081,username='',password='')
            for record in clone.get('connection_rules', []):
                record['id'] = secrets.token_hex(8)
            current['settings']['sections'].append(clone)
            current['settings']=validate_settings(current['settings'])
            import_result={'ok':True,'id':clone['id']}
        elif method == 'dashboard_access':
            active = read_json(CONFIG,{}).get('experimental',{}).get('clash_api',{})
            if not current['settings']['yacd_enabled'] or not service_running():
                raise AtlasError('Включите внешнюю панель и примените настройки')
            return {'ok':True, 'controller':active.get('external_controller'), 'secret':active.get('secret')}
        elif method == 'section_dashboard':
            if not service_running():
                return {'ok':True, 'sections':[], 'message':'Запустите Atlas для управления секциями'}
            return {'ok':True, 'sections':section_dashboard(current, read_json(CONFIG,{}), clash_request)}
        elif method == 'section_select':
            if not service_running():
                raise AtlasError('Запустите Atlas')
            active = read_json(CONFIG,{})
            def switch(method,path,body):
                # choose_section validates ownership and membership before this
                # callback. Auto on a guarded selector would otherwise select
                # policy-block until the next minute's scheduled job.
                tag=args.get('group')
                if body['name']=='section_'+str(args.get('id'))+'_auto' and tag=='section_'+str(args.get('id'))+'_control':
                    section=next((x for x in current['settings']['sections'] if x['id']==args.get('id')),None)
                    if section and not section['outbound_config']:
                        preview=copy.deepcopy(current)
                        preview['settings']['section_choices'].pop(tag,None)
                        live=clash_request().get('proxies',{})
                        if tag in live and (custom_auto_policy(preview['settings']) or body['name'] not in live[tag].get('all',[])):
                            nodes=filter_nodes(all_nodes(preview),preview['settings'])
                            members,_,policy=automatic_groups(preview,nodes,live)[tag]
                            key=None
                            if not policy.get('site_checks') and policy.get('urltest_download_check')!='custom':
                                key=auto_choice(members,policy,live,previous=live[tag].get('now'))
                            body={'name':key if key and key in live[tag].get('all',[]) else 'policy-block'}
                return clash_request(method,path,body)
            choose_section(current,active,args.get('id'),args.get('group'),args.get('member'),switch)
            for out in active.get('outbounds',[]):
                if out.get('tag') == args.get('group'):
                    out['default'] = args.get('member')
            wire = json.loads(CONFIG.read_text())
            _, selection = wire_request(wire, '/proxies/'+args.get('group'), {'name':args.get('member')})
            for out in wire.get('outbounds',[]):
                if out.get('tag') == args.get('group'): out['default'] = selection['name']
            atomic(CONFIG,wire)
            marker=applied_selection(current['settings'],['selected' if args.get('group')=='proxy' else 'section_choices'])
            if marker:atomic(RUN/'applied.json',marker)
            for filename in ('active.json','last-good.json'):
                atomic(stored_config_dir(current['settings']) / filename,active)
        elif method == 'export_backup':
            backup=make_backup(current);backup['catalogue_files']=export_catalogue_files(current)
            return {'ok': True, 'backup': backup}
        elif method == 'diagnostic_report':
            from resources import snapshot
            checks = read_json(RUN / 'checks.json', {})
            report = {'format': 'atlas-diagnostics', 'schema': 1, 'version': VERSION,
                'at': int(time.time()), 'engine': engine_version(), 'running': service_running(),
                'source_count': len(current['subscriptions']), 'node_count': len(all_nodes(current)),
                'section_count': len(current['settings']['sections']),
                'list_count': len(current['settings']['remote_lists']), 'memory': process_memory(), 'resources': snapshot(read_json(CONFIG, {})),
                'mode': current['settings']['mode'], 'fakeip': current['settings']['fakeip'],
                'kill_switch_configured': current['settings']['kill_switch'], 'kill_switch_active': kill_switch_active(),
                'dnsmasq_configured': current['settings']['dhcp_dns_enabled'], 'dnsmasq_active': dhcp_dns_active(),
                'probes': {'total': len(checks), 'passed': sum(bool(x.get('ok')) for x in checks.values() if isinstance(x, dict))}}
            # No URLs, profile names, addresses, connections, credentials, graph or logs.
            return {'ok': True, 'report': report}
        elif method == 'restore_backup':
            if service_running():
                raise AtlasError('Остановите Atlas перед восстановлением резервной копии')
            restored = restore_state(args.get('content', ''))
            catalogue_files=catalogue_restore_files(args.get('content',''),restored)
            for item in restored['settings']['remote_lists']:
                if item.get('source_rules') is not None:
                    validate_source_rules(json.dumps(item['source_rules']).encode())
            # Check every archived profile, including disabled sources, without
            # claiming that restored country evidence is fresh or widening saved filters.
            for source in restored['subscriptions']:
                if source['nodes']:
                    check_source_profiles(source)
            if all_nodes(restored) or any(x['outbound_config'] and x['enabled'] for x in restored['settings']['sections']):
                validation = copy.deepcopy(restored)
                validation['settings'].update(selected='auto', require_verified_countries=False, max_active_nodes=1024)
                for key in ('countries','excluded_countries','preferred_countries','protocols','include_names','exclude_names'):
                    validation['settings'][key] = []
                for source in validation['subscriptions']:
                    source['nodes'] = source['nodes'][:16]
                check(make_config(validation, tun=False))
            atomic(DATA / 'backup-before-restore.json', current)
            old_guard = current['settings']['kill_switch']
            previous_rule_files={}
            try:
                manage_kill_switch(restored['settings']['kill_switch'])
                for item in restored['settings']['remote_lists']:
                    if item.get('source_rules') is not None:
                        path=DATA/'rules'/(item['id']+'.json')
                        previous_rule_files[path]=path.read_bytes() if path.exists() else None
                        atomic_bytes(path,json.dumps(item['source_rules']).encode())
                for path,body in catalogue_files.items():
                    if path.parent.is_symlink() or path.is_symlink():raise AtlasError('Недопустимая ссылка в хранилище своих списков')
                    previous_rule_files[path]=path.read_bytes() if path.exists() else None
                    atomic_bytes(path,body)
                atomic(STATE, restored)
            except (AtlasError, OSError, subprocess.TimeoutExpired):
                for path,body in previous_rule_files.items():
                    if body is None:path.unlink(missing_ok=True)
                    else:atomic_bytes(path,body)
                manage_kill_switch(old_guard)
                raise
            maintain_artifacts(restored)
            return {'ok': True, 'sources': len(restored['subscriptions']), 'message': 'Настройки восстановлены. Запустите Atlas после проверки правил.'}
        elif method == 'section_details':
            section = next((x for x in current['settings']['sections'] if x['id'] == args.get('id')), None)
            if section is None:
                raise AtlasError('Секция не найдена')
            return {'ok': True, 'outbound_config': section['outbound_config']}
        elif method == 'get_profiles':
            source = next((x for x in current['subscriptions'] if x['id'] == args.get('id') and x.get('source') == 'local'), None)
            if source is None:
                raise AtlasError('Локальный источник не найден')
            return {'ok': True, 'content': json.dumps({'outbounds': [dict(x['outbound'], tag=x['name']) for x in source['nodes']]}, ensure_ascii=False, indent=2)}
        elif method == 'import_rules':
            encoded = args.get('content', '')
            target = args.get('target', '')
            if not isinstance(encoded, str) or len(encoded) > 4*((4*1024*1024+2)//3):
                raise AtlasError('Файл списка должен быть меньше 4 МиБ')
            if target not in ('proxy', 'direct', 'block'):
                raise AtlasError('Выберите действие для импортируемого списка')
            try:
                raw = base64.b64decode(encoded, validate=True)
                if len(raw) > 4*1024*1024:
                    raise ValueError('oversized')
                raw.decode('utf-8-sig')
            except (ValueError, UnicodeError):
                raise AtlasError('Нужен текстовый файл UTF-8 размером до 4 МиБ')
            parsed = parse_rule_list(raw)
            if isinstance(parsed,dict):
                list_id=secrets.token_hex(8)
                item=dict(id=list_id,name='Импортированный JSON',url=(DATA/'rules'/(list_id+'.json')).resolve().as_uri(),policy=target,format='json',enabled=True)
                candidate=copy.deepcopy(current)
                candidate['settings']['remote_lists'].append(item)
                candidate['settings']=validate_settings(candidate['settings'])
                item=candidate['settings']['remote_lists'][-1]
                store_rule_set(candidate,item,json.dumps(parsed).encode(),source=True)
                item.update(count=len(parsed['rules']),updated=int(time.time()))
                atomic(STATE,candidate)
                return {'ok':True,'domains':0,'cidrs':0,'rules':len(parsed['rules'])}
            domains,cidrs = parsed
            settings = current['settings']
            if target == 'block':
                names = {x['name'].casefold() for x in settings['sections']}
                base_name, name, suffix = 'Импортированный список', 'Импортированный список', 2
                while name.casefold() in names:
                    name, suffix = '%s %d' % (base_name, suffix), suffix + 1
                settings['sections'].append({'name': name, 'policy': 'block', 'domains': domains,
                                             'cidrs': cidrs, 'source_ips': [], 'source_interfaces': [],
                                             'pool': '', 'interface': '', 'resolver': ''})
                added_domains, added_cidrs = len(domains), len(cidrs)
            else:
                dkey, ckey = (('domains', 'cidrs') if target == 'proxy' else ('bypass_domains', 'bypass_cidrs'))
                before_d, before_c = len(settings[dkey]), len(settings[ckey])
                settings[dkey] = list(dict.fromkeys(settings[dkey] + domains))
                settings[ckey] = list(dict.fromkeys(settings[ckey] + cidrs))
                added_domains, added_cidrs = len(settings[dkey]) - before_d, len(settings[ckey]) - before_c
            current['settings'] = validate_settings(settings)
            import_result = {'ok': True, 'domains': added_domains, 'cidrs': added_cidrs}
        elif method == 'import_profiles':
            raw_name = args.get('name', '')
            content = args.get('content', '')
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise AtlasError('Введите название локального источника')
            name = text(raw_name.strip(), 80)
            if not isinstance(content, str):
                raise AtlasError('Профили должны быть текстом')
            try:
                raw = content.encode('utf-8')
            except UnicodeError:
                raise AtlasError('Нужен корректный текст UTF-8')
            if len(raw) > MAX_INLINE_PROFILE_BYTES:
                raise AtlasError('Локальный импорт ограничен 256 КиБ')
            source_id = args.get('id', '')
            prior = next((x for x in current['subscriptions'] if x['id'] == source_id and x.get('source') == 'local'), None) if source_id else None
            if source_id and prior is None:
                raise AtlasError('Локальный источник не найден')
            if not prior and len(current['subscriptions']) >= MAX_SUBSCRIPTIONS:
                raise AtlasError('Максимум %d источников' % MAX_SUBSCRIPTIONS)
            parsed = parse_subscription(raw, trusted_json=True)
            if prior and parsed['warnings']:
                raise AtlasError('Не все профили корректны. Изменение отменено; прежний источник сохранён.')
            if len(parsed['nodes']) + sum(len(x.get('nodes', [])) for x in current['subscriptions'] if x is not prior) > MAX_TOTAL_NODES:
                raise AtlasError('Общий архив превышает 4096 профилей')
            source = dict(parsed, id=prior['id'] if prior else secrets.token_hex(8), name=name, source='local', url='', enabled=True,
                          updated=int(time.time()), metadata={}, error='', headers={},
                          change={'added': len(parsed['nodes']), 'removed': 0, 'total': len(parsed['nodes']), 'unchanged': False})
            check_source_profiles(source)
            if prior:
                current['subscriptions'][current['subscriptions'].index(prior)] = source
            else:
                current['subscriptions'].append(source)
            import_result = {'ok': True, 'id': source['id'], 'count': len(parsed['nodes']),
                             'format': parsed['format'], 'warnings': parsed['warnings']}
        elif method == 'save_subscription_filters':
            sub = next((x for x in current['subscriptions'] if x['id'] == args.get('id')), None)
            if sub is None:
                raise AtlasError('Подписка не найдена')
            countries, names = source_filters(args.get('countries', []), args.get('exclude_names', []))
            sub.update(source_countries=countries, source_exclude_names=names)
        elif method == 'save_subscription':
            sub_id = args.get('id', '')
            name = text(args.get('name', '').strip(), 80)
            happ_link = isinstance(args.get('url'), str) and args['url'].startswith('happ://crypt5/')
            if not name:
                raise AtlasError('Введите название')
            if type(args.get('enabled', True)) is not bool:
                raise AtlasError('Некорректный флаг')
            if type(args.get('clear_headers', False)) is not bool:
                raise AtlasError('Некорректный флаг очистки заголовков')
            if sub_id:
                sub = next((x for x in current['subscriptions'] if x['id'] == sub_id), None)
                if not sub:
                    raise AtlasError('Подписка не найдена')
                if sub.get('source') == 'local':
                    if args.get('url') or args.get('headers'):
                        raise AtlasError('Локальный источник не использует URL или HTTP заголовки')
                    sub.update(name=name, enabled=args.get('enabled', True))
                    atomic(STATE, current)
                    return {'ok': True}
            else:
                if len(current['subscriptions']) >= MAX_SUBSCRIPTIONS:
                    raise AtlasError('Максимум %d подписок' % MAX_SUBSCRIPTIONS)
                sub = {'id': secrets.token_hex(8), 'nodes': []}
                current['subscriptions'].append(sub)
            old_headers = dict(sub.get('headers', {}))
            if args.get('url'):
                new_url = subscription_url(args['url'])
                if sub.get('url') != new_url:
                    old = urlsplit(sub.get('url', 'https://invalid.example'))
                    new = urlsplit(new_url)
                    if (old.hostname, old.port or 443) != (new.hostname, new.port or 443):
                        sub['headers'] = {}
                    sub.update(nodes=[], updated=0, metadata={}, error='', warnings=[], etag='', last_modified='', change={})
                sub['url'] = new_url
            if not sub.get('url'):
                raise AtlasError('Введите URL подписки')
            header_text = args.get('headers', '')
            if not isinstance(header_text, str):
                raise AtlasError('Заголовки подписки должны быть текстом')
            if header_text.strip():
                sub['headers'] = subscription_headers(header_text)
            elif args.get('clear_headers'):
                sub['headers'] = {}
            else:
                sub.setdefault('headers', {})
            if happ_link and not any(key.lower() == 'user-agent' for key in sub['headers']):
                # Happ-aware providers may return a richer Xray configuration
                # instead of the plain links served to generic clients.
                sub['headers']['User-Agent'] = 'Happ/4.6.0'
            if sub['headers'] != old_headers:
                # HTTP validators belong to the representation requested with
                # the previous headers, not the new client identity.
                sub['etag'] = ''
                sub['last_modified'] = ''
            sub.update(name=name, enabled=args.get('enabled', True))
        elif method == 'import_subscriptions':
            items = args.get('items')
            if not isinstance(items, list) or len(items) > MAX_SUBSCRIPTIONS:
                raise AtlasError('Пакетный импорт принимает до 64 строк')
            known = {x.get('url') for x in current['subscriptions']}
            results = []
            for index, item in enumerate(items):
                label = 'Строка %d' % (index + 1)
                try:
                    if not isinstance(item, dict) or set(item) - {'name','url'} or not isinstance(item.get('url'), str):
                        raise AtlasError('Ожидались поля name и url')
                    url = subscription_url(item['url'])
                    raw_name = item.get('name', '')
                    if not isinstance(raw_name, str):
                        raise AtlasError('Название должно быть текстом')
                    name = text(raw_name.strip(), 80) or (urlsplit(url).hostname or 'Подписка')
                    if not name:
                        raise AtlasError('Введите название')
                    if url in known:
                        results.append({'line': index + 1, 'name': name, 'status': 'duplicate', 'message': 'Этот URL уже добавлен'})
                        continue
                    if len(current['subscriptions']) >= MAX_SUBSCRIPTIONS:
                        results.append({'line': index + 1, 'name': name, 'status': 'error', 'message': 'Достигнут предел 64 подписки'})
                        continue
                    headers = {'User-Agent': 'Happ/4.6.0'} if item['url'].startswith('happ://crypt5/') else {}
                    sub = {'id': secrets.token_hex(8), 'name': name, 'url': url, 'enabled': True, 'nodes': [],
                           'updated': 0, 'metadata': {}, 'error': '', 'warnings': [], 'headers': headers}
                    current['subscriptions'].append(sub)
                    known.add(url)
                    results.append({'line': index + 1, 'name': name, 'status': 'added', 'id': sub['id']})
                except (AtlasError, TypeError, ValueError, AttributeError) as exc:
                    results.append({'line': index + 1, 'name': label, 'status': 'error', 'message': text(str(exc), 180)})
            import_result = {'ok': True, 'items': results,
                             'added': sum(1 for x in results if x['status'] == 'added'),
                             'duplicates': sum(1 for x in results if x['status'] == 'duplicate'),
                             'errors': sum(1 for x in results if x['status'] == 'error')}
        elif method == 'delete_subscription':
            if not any(x['id'] == args.get('id') for x in current['subscriptions']):
                raise AtlasError('Подписка не найдена')
            current['subscriptions'] = [x for x in current['subscriptions'] if x['id'] != args['id']]
        elif method == 'save_settings':
            previous = copy.deepcopy(current)
            submitted = copy.deepcopy(args.get('settings', {}))
            if set(submitted)=={'favorite_order'}:
                current['settings']=validate_settings(dict(current['settings'],favorite_order=submitted['favorite_order']))
                result=quick_profiles(current,previous)
                if result is not None:return result
                atomic(STATE,current)
                return {'ok':True,'needs_apply':True}
            if set(submitted)=={'quick_favorite'}:
                key=submitted['quick_favorite']
                current['settings']=validate_settings(dict(current['settings'],favorite_profile=key,
                    selected='auto' if key else current['settings']['selected']))
                result=quick_profiles(current,previous,manual=True)
                if result is not None:return result
                atomic(STATE,current)
                return {'ok':True,'needs_apply':True}
            quick_section=submitted.pop('apply_selection',False) is True
            # Library content is read on demand by an administrator. Routine
            # status polling returns metadata only, never megabytes of text.
            if set(submitted)=={'catalogue_read'}:
                key=submitted['catalogue_read']
                if not isinstance(key,str):raise AtlasError('Некорректный ID своего списка')
                item=next((x for x in current['settings'].get('list_catalogue',[]) if x['id']==key),None)
                if not item:raise AtlasError('Мой список не найден')
                item=copy.deepcopy(item)
                if item['url'] and not item['url'].startswith('file:///'):
                    parsed=urlsplit(item['url']);item['url']='%s://%s/[saved]'%(parsed.scheme,parsed.hostname)
                return {'ok':True,'source':item}
            catalogue_only=set(submitted)=={'list_catalogue'}
            if catalogue_only:
                submitted=dict(copy.deepcopy(current['settings']),list_catalogue=submitted['list_catalogue'])
            else:
                # Library edits are metadata-only requests; an older routing
                # form must not erase sources added while that form was open.
                submitted['list_catalogue']=copy.deepcopy(current['settings'].get('list_catalogue',[]))
            old_catalogue={item['id']:item for item in current['settings'].get('list_catalogue',[])}
            if isinstance(submitted.get('list_catalogue'),list):
                for item in submitted['list_catalogue']:
                    if not isinstance(item,dict):continue
                    preserve_content=item.pop('content_set',False);item.pop('content_lines',None)
                    if preserve_content and not item.get('content'):
                        original=old_catalogue.get(item.get('id'))
                        if not original:raise AtlasError('Текст своего списка не найден')
                        item['content']=original.get('content','')
                    if isinstance(item.get('url'),str) and item['url'].endswith('/[saved]'):
                        original=old_catalogue.get(item.get('id'))
                        if not original:raise AtlasError('Сохранённый источник списка не найден')
                        item['url']=original['url']
            if catalogue_only:
                current['settings']=validate_settings(submitted)
                for item in current['settings']['list_catalogue']:
                    if item.get('content'):parse_rule_list(item['content'].encode('utf-8'),item['format'])
                atomic(STATE,current)
                return {'ok':True}
            if not submitted.get('mixed_proxy_password'):
                submitted['mixed_proxy_password'] = current['settings'].get('mixed_proxy_password', '')
            old_sections = {item['id']: item for item in current['settings']['sections']}
            for section in submitted.get('sections', []):
                if not isinstance(section, dict):
                    continue
                section.pop('outbound_config_set', None)
                old_section = old_sections.get(section.get('id')) or next(
                    (x for x in old_sections.values() if x['name'] == section.get('name')), None)
                if old_section:
                    from connection_rules import revision as connection_rule_revision
                    submitted_revision = section.pop('connection_rules_revision', None)
                    if submitted_revision is not None and submitted_revision != connection_rule_revision(old_section.get('connection_rules', [])):
                        raise AtlasError('Правила из соединений изменились. Обновите форму перед сохранением.')
                    section.setdefault('connection_rules', old_section.get('connection_rules', []))
                    section.setdefault('id', old_section['id'])
                    section.setdefault('outbound_config', old_section['outbound_config'])
                    for field in ('resolve_real_ip','auto_interval_seconds','auto_tolerance_ms','urltest_url','udp_over_tcp','udp_over_tcp_version','urltest_fallbacks','urltest_download_check','urltest_download_url','site_checks'):
                        section.setdefault(field,old_section[field])
                    section.setdefault('mixed_proxy', old_section['mixed_proxy'])
                    listener = section.get('mixed_proxy', {})
                    if isinstance(listener, dict) and not listener.get('password'):
                        listener['password'] = old_section['mixed_proxy'].get('password', '')
                        section['mixed_proxy'] = listener
            catalogue_files=[]
            old_lists = {item['id']: item for item in current['settings'].get('remote_lists', [])}
            for item in submitted.get('remote_lists', []):
                if isinstance(item, dict):
                    item.pop('adblock_preset', None)  # Derived public metadata, never a stored permission.
                    catalogue_id=item.pop('source_catalogue_id',None)
                    if catalogue_id is not None:
                        if not isinstance(catalogue_id,str):raise AtlasError('Некорректный ID своего списка')
                        template=old_catalogue.get(catalogue_id)
                        if not template:raise AtlasError('Мой список не найден; выберите его заново')
                        item['catalogue_origin']=catalogue_id
                        if template.get('content'):
                            key=item.get('id') or secrets.token_hex(8)
                            if not isinstance(key,str) or not re.fullmatch('[a-f0-9]{16}',key):raise AtlasError('Некорректный ID копии своего списка')
                            item['id']=key
                            body=template['content'].encode('utf-8');parse_rule_list(body,template['format'])
                            target=DATA/'catalogue-files'/(key+'.txt');item['url']=target.as_uri()
                            catalogue_files.append((target,body))
                        else:item['url']=template['url']
                        item.setdefault('format',template['format'])
                        for flag in ('allow_private','allow_symlinks'):item.setdefault(flag,template.get(flag,False))
                    prior = old_lists.get(item.get('id'))
                    if prior:
                        item.setdefault('catalogue_origin',prior.get('catalogue_origin',''))
                        for flag in ('allow_private','allow_symlinks'):
                            item.setdefault(flag,prior.get(flag,False))
                    if prior and isinstance(item.get('url'), str) and item['url'].endswith('/[saved]'):
                        item['url'] = prior['url']
                    if prior and item.get('url') == prior.get('url'):
                        for cache_key in ('domains','cidrs','updated','error','count','srs_cached','source_cached','source_rules'):
                            if cache_key=='source_rules' and cache_key not in prior:continue
                            # Cache metadata is owned by the server, not by the form.
                            item[cache_key]=prior.get(cache_key, [] if cache_key in ('domains','cidrs') else 0 if cache_key in ('updated','count') else False if cache_key in ('srs_cached','source_cached') else '')
            current['settings'] = validate_settings(submitted)
            if all_nodes(current):
                selection_nodes(current)
            if quick_section and previous['settings']['section_choices']!=current['settings']['section_choices'] and not catalogue_files:
                without_choices=dict(current['settings'],section_choices=previous['settings']['section_choices'])
                if without_choices==previous['settings'] and service_running():
                    result=quick_profiles(current,previous)
                    if result is not None:return result
            if any(x['outbound_config'] or x['mixed_proxy']['enabled'] for x in current['settings']['sections']):
                # Validate expert graphs with the real engine before changing saved state.
                check(make_config(current, tun=False))
            for target,body in catalogue_files:
                target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                if target.parent.is_symlink() or target.is_symlink():raise AtlasError('Недопустимая ссылка в хранилище своих списков')
                pending=target.with_name('.'+target.name+'.'+secrets.token_hex(8))
                try:
                    pending.write_bytes(body);pending.chmod(0o600);os.replace(pending,target)
                finally:pending.unlink(missing_ok=True)
            atomic(STATE, current)
            new_guard = current['settings']['kill_switch']
            old_guard = previous['settings'].get('kill_switch', False)
            if new_guard or new_guard != old_guard:
                try:
                    manage_kill_switch(new_guard)
                except (AtlasError, OSError, subprocess.TimeoutExpired):
                    atomic(STATE, previous)
                    try:
                        manage_kill_switch(old_guard)
                    except (AtlasError, OSError, subprocess.TimeoutExpired):
                        pass
                    raise
            maintain_artifacts(current)
            return {'ok': True}
        elif method == 'action':
            operation = args.get('operation')
            if operation not in ('refresh', 'refresh_lists', 'apply', 'start', 'stop', 'probe', 'privacy', 'selftest', 'geo_check', 'section_test', 'check_update', 'install_update'):
                raise AtlasError('Неизвестная операция')
            sub_id = args.get('id', '')
            if operation == 'refresh_lists' and sub_id:
                raise AtlasError('Обновление списков не принимает идентификатор подписки')
            if operation in ('check_update','install_update'):
                if sub_id:raise AtlasError('Адрес обновления задаётся только в Atlas')
            elif operation == 'section_test':
                if not service_running() or not any(x['id'] == sub_id and x['enabled'] for x in current['settings']['sections']):
                    raise AtlasError('Для проверки выберите включённую секцию работающего Atlas')
            elif operation == 'geo_check':
                if not isinstance(sub_id, str) or not re.fullmatch('[a-f0-9]{32}', sub_id) or not any(x['key'] == sub_id for x in all_nodes(current)):
                    raise AtlasError('Сервер для проверки страны не найден')
            elif sub_id and not any(x['id'] == sub_id for x in current['subscriptions']):
                raise AtlasError('Подписка не найдена')
            job = {'id': secrets.token_hex(8), 'operation': operation, 'subscription': sub_id,
                   'status': 'queued', 'message': 'В очереди', 'at': int(time.time())}
            # Worker blocks on the same lock until PID and job are persisted.
            child = subprocess.Popen([sys.executable, SCRIPT, 'worker', job['id']],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True, close_fds=True)
            job['pid'] = child.pid
            job['process_identity'] = process_identity(child.pid)
            job['scheduled'] = args.get('scheduled') is True
            atomic(RUN / 'job.json', job)
            return {'ok': True, 'job': job['id']}
        else:
            raise AtlasError('Неизвестный метод')
        atomic(STATE, current)
        maintain_artifacts(current)
        return locals().get('import_result', {'ok': True})


def worker(job_id):
    with locked(block=True):
        job = read_json(RUN / 'job.json', {})
        if job.get('id') != job_id:
            return
        job.update(status='running', message='Выполняется')
        atomic(RUN / 'job.json', job)
        try:
            op, current = job['operation'], state()
            message = 'Готово'
            if op in ('check_update','install_update'):
                import updater
                try:
                    if op=='check_update':
                        latest=updater.latest()
                        if latest!=VERSION:updater.manifest(latest,updater.platform())
                        atomic(RUN/'upgrade-info.json',dict(version=latest,at=int(time.time())))
                        message='Установлена актуальная версия' if latest==VERSION else 'Доступна подписанная версия '+latest
                    else:
                        info=read_json(RUN/'upgrade-info.json',{})
                        if not 0<=time.time()-info.get('at',0)<3600:raise AtlasError('Сначала проверьте обновления')
                        updater.install(info['version'],service_running())
                        message='Обновление установлено. Обновите страницу.'
                except updater.UpdateError as e:raise AtlasError(str(e))
                except (OSError,ValueError,ImportError,http.client.HTTPException):
                    raise AtlasError('Не удалось получить подписанный выпуск GitHub. Проверьте подключение и доступность файлов.')
            elif op == 'section_test':
                results = test_section(current, read_json(CONFIG,{}), job['subscription'], clash_request)
                atomic(RUN / ('section-check-' + job['subscription'] + '.json'), results)
                message = 'Замеры секции: доступны %d из %d' % (sum(isinstance(x,dict) and x.get('delay',0)>0 for x in results.values()),len(results))
            elif op == 'refresh':
                message = refresh(current, job['subscription'], due_only=True) if job.get('scheduled') else refresh(current, job['subscription'])
            elif op == 'refresh_lists':
                message = refresh(current, lists_only=True)
            elif op in ('apply', 'start'):
                apply(current, enable=op == 'start')
                message = 'Конфигурация проверена, сервис запущен'
            elif op == 'stop':
                run(['/etc/init.d/atlas', 'disable'])
                run(['/etc/init.d/atlas', 'stop'], 60)
                # procd stop is asynchronous; wait before reporting failure.
                for _ in range(20):
                    if not service_running():
                        break
                    time.sleep(.25)
                else:
                    raise AtlasError('Не удалось остановить сервис')
                message = 'Сервис остановлен, автозапуск отключён'
            elif op == 'probe':
                nodes = filter_nodes(all_nodes(current), current['settings'], validated=True)
                if not nodes:
                    raise AtlasError('Нет узлов для проверки')
                valid={n['key'] for n in all_nodes(current,copy_nodes=False)}
                checks={k:v for k,v in read_json(RUN/'checks.json',{}).items() if k in valid}
                active=set()
                if service_running():
                    try:
                        live=clash_request().get('proxies',{})
                        active={live.get(tag,{}).get('now') for tag in automatic_groups(current,nodes,live)}
                    except (AtlasError,OSError,ValueError,http.client.HTTPException):pass
                favorite=current['settings'].get('favorite_profile')
                nodes.sort(key=lambda n:(n['key'] not in active,n['key']!=favorite))
                flush_at=0
                concurrency = probe_workers()
                failures = 0
                for index, (n, result) in enumerate(probe_batch(
                        nodes, lambda node: probe(node, settings=current['settings']), concurrency)):
                    checks[n['key']] = result
                    failures += not result.get('ok', False)
                    if index+1<len(nodes) and time.monotonic()<flush_at:continue
                    flush_at=time.monotonic()+1
                    atomic(RUN / 'checks.json', checks)
                    job['completed'] = index + 1
                    job['total'] = len(nodes)
                    job['parallelism'] = concurrency
                    job['message'] = 'Проверено %d из %d' % (index + 1, len(nodes))
                    atomic(RUN / 'job.json', job)
                message = 'HTTPS проверка завершена: %d узлов, ошибок: %d' % (len(nodes), failures)
            elif op == 'geo_check':
                node = next((x for x in all_nodes(current) if x['key'] == job['subscription']), None)
                if not node:
                    raise AtlasError('Сервер для проверки страны больше не существует')
                country = proxied_exit_country(node)
                message = save_exit_country(current, node['key'], country)
            elif op == 'privacy':
                nodes = filter_nodes(all_nodes(current), current['settings'], validated=True)
                if not nodes:
                    raise AtlasError('Нет серверов для проверки')
                runtime = runtime_status(all_nodes(current), service_running())
                active = next((n for n in nodes if n['key'] == runtime.get('selected')), None)
                if not active and current['settings']['selected'] != 'auto':
                    active = next((n for n in nodes if n['key'] == current['settings']['selected']), None)
                selected = active or nodes[0]
                result = privacy_egress_test(selected)
                result['generation']=hashlib.sha256(CONFIG.read_bytes()).hexdigest() if CONFIG.exists() else ''
                atomic(RUN / 'privacy-egress.json', result)
                if result['status'] != 'done':
                    raise AtlasError(result['error'])
                message = 'Внешние IP различаются' if result['ok'] else 'Напрямую и через прокси виден одинаковый IP'
            elif op == 'selftest':
                result = selftest(current)
                atomic(RUN / 'selftest.json', result)
                failed = sum(1 for item in result['checks'] if not item['ok'])
                message = 'Самопроверка завершена: %d проверок, ошибок: %d' % (len(result['checks']), failed)
            job.update(status='done', message=message)
        except AtlasError as exc:
            job.update(status='error', message=str(exc))
        except Exception:
            job.update(status='error', message='Ошибка операции. Проверьте зависимости и свободное место.')
        job['finished'] = int(time.time())
        atomic(RUN / 'job.json', job)


def prepare_engine_start(config):
    """Preserve FakeIP without accumulating per-launch cache namespaces."""
    if not isinstance(config, dict):
        raise AtlasError('Конфигурация службы отсутствует')
    return prepare_launch_cache(config, secrets.token_hex(16))


def startup_report(stage, **fields):
    payload=dict(fields,stage=stage,at=int(time.time()),monotonic=time.monotonic())
    atomic(RUN/'startup.json',payload)
    if stage=='ready':
        atomic(DATA/'startup-last-ready.json',{'at':payload['at']})
    if fields.get('failed'):
        atomic(DATA/'last-start-failure.json',payload)
        run(['logger','-t','atlas','Startup protection: '+stage],3)


def restore_start_network():
    restored=True
    with named_lock('dns-integration.lock',True):
        try:
            manage_dhcp_dns(False)
        except (AtlasError,OSError,subprocess.TimeoutExpired):
            restored=False
    try:
        manage_ingress_firewall(False)
    except (AtlasError,OSError,subprocess.TimeoutExpired):
        restored=False
    # The configured fail-closed policy is intentionally never removed here.
    return restored


def supervise_engine():
    from start_guard import supervise,clock_ready
    stopped=[False]
    old_handlers={}
    adaptive_worker=None
    log_thread=None
    favorite_stop=threading.Event()
    reserve_signal=ReserveSignal()
    favorite_thread=None
    bootstrap_thread=None
    child=None
    for signum in (signal.SIGTERM,signal.SIGINT):
        old_handlers[signum]=signal.signal(signum,lambda *args:stopped.__setitem__(0,True))
    try:
        startup_report('restoring-dns',local_ready=False)
        if not restore_start_network():
            startup_report('restore-failed',failed=True,local_ready=False,network_restored=False)
            return 1
        config=prepare_engine_start(read_json(CONFIG,None))
        current=state()
        # Adopt an existing matching configuration once on upgrade.
        if not read_json(RUN/'applied.json',{}).get('signature') and not needs_apply(current):
            marker=read_json(RUN/'applied.json',{})
            marker['signature']=apply_signature(current)
            atomic(RUN/'applied.json',marker)
        # A restored config may exist before volatile cache directories are
        # recreated after reboot. Prepare them for every engine start.
        prepare_runtime_paths(config,current['settings'])
        if isinstance(config,dict) and any(isinstance(x,dict) and x.get('tag')=='atlas-adaptive' for x in config.get('route',{}).get('rule_set',[])):
            atomic(RUN/'adaptive-rules.json',{'version':3,'rules':[]})
        check(config)
        atomic(CONFIG,config)
        listener=next((x for x in config.get('inbounds',[]) if x.get('tag')=='adaptive-probe'),None)
        log_level=current['settings']['log_level']
        if listener:
            from adaptive_routing import AdaptiveWorker, atlas_verifier, suspension_reason
            if not listener or listener.get('listen')!='127.0.0.1' or not listener.get('users'):
                raise AtlasError('Не найден защищённый локальный прокси для проверки')
            tags={x.get('tag') for x in config.get('outbounds',[]) if isinstance(x,dict)}
            log_level=next((v for v in ('debug','info','warn','error') if 'atlas_adaptive_log_'+v in tags),'warn')
            initial=current['settings'];wanted='atlas_adaptive_selected_'+(initial['adaptive_proxy_section'] or 'main')
            atomic(RUN/'adaptive-rules.json',{'version':3,'rules':[]})
            (RUN/'adaptive-status.json').unlink(missing_ok=True)
            if (initial['adaptive_proxy_enabled'] and wanted in tags and not suspension_reason(initial)
                    and config.get('log',{}).get('level')=='debug' and adaptive_config_matches(current,config)):
                user=listener['users'][0]
                cached=[STATE.stat().st_mtime_ns,initial]
                def adaptive_settings():
                    stamp=STATE.stat().st_mtime_ns
                    if stamp!=cached[0]:
                        changed=state()
                        latest=changed['settings'] if adaptive_config_matches(changed,config) else {'mode':'inactive','adaptive_proxy_enabled':False,'adaptive_proxy_section':''}
                        cached[:]=[stamp,latest]
                    latest=cached[1]
                    if (not latest['adaptive_proxy_enabled'] or latest['adaptive_proxy_section']!=initial['adaptive_proxy_section']):
                        return {'mode':'inactive'}
                    return latest
                verifier=atlas_verifier(adaptive_settings,listener['listen_port'],user['username'],user['password'])
                stalled_verifier=atlas_verifier(adaptive_settings,listener['listen_port'],user['username'],user['password'],require_direct_failure=True,report_direct=True)
                adaptive_worker=AdaptiveWorker(RUN/'adaptive-rules.json',adaptive_settings,verifier,suppressed=adaptive_suppressed,
                    connection_snapshot=lambda:clash_request('GET','/connections',timeout=2),stall_verifier=stalled_verifier,
                    recheck=atlas_verifier(adaptive_settings,listener['listen_port'],user['username'],user['password'],require_direct_failure=True,report_direct=True),
                    retry_connection=lambda ident:clash_request('DELETE','/connections/'+ident,timeout=1))
        dns_inbound=next((x for x in config.get('inbounds',[]) if x.get('tag')=='dhcp-dns'),None)
        if current['settings']['dhcp_dns_enabled'] and not dns_inbound:
            raise AtlasError('В конфигурации отсутствует DNS для dnsmasq')
        last_ready=read_json(DATA/'startup-last-ready.json',{}).get('at',0)
        clock_waiting=[False]
        def ready():
            if not clock_ready(time.time(),last_ready):
                if not clock_waiting[0]:
                    startup_report('waiting-clock',local_ready=False)
                    clock_waiting[0]=True
                return False
            if not isinstance(clash_request('GET','/proxies',timeout=1).get('proxies'),dict):
                return False
            if current['settings']['dhcp_dns_enabled']:
                with socket.create_connection((dns_inbound['listen'],dns_inbound['listen_port']),timeout=1):
                    pass
                launch=read_json(RUN/'startup.json',{})
                if launch.get('stage')=='ready' and not dhcp_dns_active():
                    return False
            return True
        def attach():
            enabled=any(x.get('include_interface') and re.fullmatch(r'atli[0-9]+',x.get('interface_name','')) for x in config.get('inbounds',[]))
            manage_ingress_firewall(enabled)
            with named_lock('dns-integration.lock',True):
                manage_dhcp_dns(current['settings']['dhcp_dns_enabled'])
        parent_pid=os.getpid()
        def child_setup():
            # If the supervisor is killed/crashes, its engine must not remain
            # alive and block the replacement's API/TUN ports.
            import ctypes
            libc=ctypes.CDLL(None,use_errno=True)
            if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:
                os._exit(126)
            if os.getppid()!=parent_pid:
                os._exit(126)
        child=subprocess.Popen([BINARY,'run','-c',str(CONFIG)],stdin=subprocess.DEVNULL,preexec_fn=child_setup,env=dict(os.environ,ATLAS_DOH_ALT=current['settings'].get('doh_alt',''),ATLAS_AUTO_QUIC='1' if current['settings'].get('auto_quic') else '0'),
                               stderr=subprocess.PIPE)
        if child.stderr:
            if adaptive_worker:adaptive_worker.start()
            def forward_engine_logs():
                levels={'debug':10,'info':20,'warn':30,'error':40,'fatal':50,'panic':50}
                severity_pattern=re.compile(rb'(?<![A-Z])(DEBUG|INFO|WARN|ERROR|FATAL|PANIC)(?=\x1b|\[|\s)')
                minimum=levels[log_level]
                limiter=EngineLogLimiter()
                forward=True
                while True:
                    line=child.stderr.readline(8192)
                    if not line:break
                    if line.startswith(b'atlas-pending '):
                        reserve_signal.offer(line)
                        continue
                    severity=severity_pattern.search(line[:128])
                    if severity:forward=levels[severity.group(1).decode('ascii').lower()]>=minimum
                    elif line.startswith((b'panic:',b'fatal error:')):forward=True
                    try:
                        if forward:
                            output=limiter.filter(line,time.monotonic())
                            if output:sys.stderr.buffer.write(output);sys.stderr.buffer.flush()
                    except (OSError,ValueError):pass
                    reserve_signal.offer(line)
                    if adaptive_worker and (b'router: sniffed protocol: tls, domain:' in line or
                        (b'connection: open connection to ' in line and b'using outbound/direct[direct]:' in line)):
                        try:adaptive_worker.offer(line.decode('utf-8',errors='replace'))
                        except (OSError,ValueError):pass
            log_thread=threading.Thread(target=forward_engine_logs,daemon=True)
            log_thread.start()
        def report(stage,**fields):
            startup_report(stage,requires_dns=current['settings']['dhcp_dns_enabled'],**fields)
        # A favorite can be enabled live after startup.
        favorite_thread=threading.Thread(target=watch_favorite_failure,args=(favorite_stop,reserve_signal),daemon=True)
        favorite_thread.start()
        if custom_auto_policy(current['settings']):
            bootstrap_thread=threading.Thread(target=bootstrap_auto_selection,args=(favorite_stop,),daemon=True)
            bootstrap_thread.start()
        return supervise(child,ready,attach,restore_start_network,report,stopped=lambda:stopped[0])
    except (AtlasError,OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError):
        if child is not None and child.poll() is None:
            try:
                child.terminate();child.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):
                try:child.kill();child.wait(timeout=5)
                except (OSError,subprocess.TimeoutExpired):pass
        restored=restore_start_network()
        startup_report('prepare-failed',failed=True,local_ready=False,network_restored=restored)
        return 1
    finally:
        favorite_stop.set()
        if favorite_thread:favorite_thread.join(timeout=2)
        if bootstrap_thread:bootstrap_thread.join(timeout=2)
        if adaptive_worker:adaptive_worker.close()
        if log_thread:log_thread.join(timeout=2)
        for signum,handler in old_handlers.items():
            signal.signal(signum,handler)


def rpc_request_limit(method):
    if method=='import_rules':
        return 6*1024*1024
    if method == 'import_profiles':
        return MAX_INLINE_PROFILE_BYTES * 6 + 4096
    if method == 'save_settings':
        return 16 * 1024 * 1024
    if method == 'restore_backup':
        return 2 * MAX_BACKUP_BYTES + 4096
    return 131072


def boot_grace_active(path=Path('/proc/uptime')):
    try:
        elapsed=float(path.read_text().split()[0])
        return 0 <= elapsed < 120
    except (OSError, ValueError, IndexError):
        return False


def main():
    if len(sys.argv) > 1 and sys.argv[1] == 'list':
        print(json.dumps(METHODS))
        return
    setup()
    if len(sys.argv)==3 and sys.argv[1]=='yt-batch' and re.fullmatch('[a-f0-9]{24}',sys.argv[2]):
        import video_batch
        video_batch.run(sys.modules[__name__],sys.argv[2])
        return
    if len(sys.argv)>1 and sys.argv[1]=='startup-pending':
        startup_report('starting',local_ready=False)
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'engine-run':
        with named_lock('engine-supervisor.lock',True):
            sys.exit(supervise_engine())
    if len(sys.argv)==3 and sys.argv[1]=='srs-stat' and re.fullmatch(r'[a-f0-9]{16}',sys.argv[2]):
        count_srs_list(sys.argv[2]);return
    if len(sys.argv)>1 and sys.argv[1]=='quick-auto-select':
        try:
            with locked():result=automatic_select(state())
            print(json.dumps(result))
        except (AtlasError,OSError,ValueError,TypeError,KeyError,http.client.HTTPException):
            print('{}')
        return
    if len(sys.argv) > 2 and sys.argv[1] == 'worker':
        worker(sys.argv[2])
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'boot-config':
        current = state()
        config = runtime_config(current)  # Rebuild after upgrades; stored JSON can lack current background policy.
        check(config)
        atomic(CONFIG, config)
        atomic(RUN/'applied.json',{'at':int(time.time()),'signature':apply_signature(current)})
        return
    if len(sys.argv) > 1 and sys.argv[1] in ('dhcp-sync', 'dhcp-restore', 'dhcp-boot-restore'):
        try:
            with named_lock('dns-integration.lock',True):
                if sys.argv[1]=='dhcp-boot-restore':
                    manage_dhcp_dns(False,restart=False)
                else:
                    manage_dhcp_dns(state()['settings']['dhcp_dns_enabled'] if sys.argv[1] == 'dhcp-sync' else False)
        except (AtlasError, OSError, subprocess.TimeoutExpired) as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
        return
    if len(sys.argv) > 1 and sys.argv[1] in ('ingress-sync','ingress-restore'):
        config=read_json(CONFIG,{})
        enabled=sys.argv[1]=='ingress-sync' and any(x.get('include_interface') and re.fullmatch(r'atli[0-9]+',x.get('interface_name','')) for x in config.get('inbounds',[]))
        manage_ingress_firewall(enabled)
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'iface-event':
        record_interface_event()
        return
    if len(sys.argv)>2 and sys.argv[1]=='iface-recover':
        interface_event_worker(sys.argv[2],int(sys.argv[3]) if len(sys.argv)>3 else None)
        return
    if len(sys.argv) > 1 and sys.argv[1] == 'scheduled':
        if boot_grace_active():
            return  # Let init.d and network startup complete before recovery/refresh.
        current = state()
        try:
            with locked():
                current=state()
                if active_job().get('status') not in ('queued', 'running'):
                    maintain_artifacts(current)
                    check_result = healthcheck()
                    if check_result.get('reason') not in ('healthy','disabled'):
                        atomic(RUN / 'watchdog.json', dict(check_result, at=int(time.time())))
                    if check_result.get('reason') != 'restarted':
                        interface_result = interface_recover(current,lock_held=True)
                        if interface_result.get('reason') == 'interface-restarted' or not interface_result.get('ok'):
                            atomic(RUN / 'watchdog.json', dict(interface_result, at=int(time.time())))
                    automatic_select(current)
        except AtlasError:
            pass
        if refresh_due(current):
            if current['settings'].get('auto_strategy')=='smart' and video_busy(traffic_quality()):
                pending=RUN/'video-refresh.json'
                now=time.monotonic()
                since=read_json(pending,{}).get('since',now)
                if not pending.exists() or since>now:atomic(pending,{'since':now})
                if now-since<600:return
            (RUN/'video-refresh.json').unlink(missing_ok=True)
            try:
                dispatch('action', {'operation': 'refresh', 'scheduled': True})
            except AtlasError:
                pass
        return
    try:
        if len(sys.argv) != 3 or sys.argv[1] != 'call':
            raise AtlasError('Нужен rpcd вызов')
        limit = rpc_request_limit(sys.argv[2])
        raw = sys.stdin.buffer.read(limit + 1)
        if len(raw) > limit:
            raise AtlasError('Запрос слишком большой')
        args = json.loads(raw or b'{}')
        if not isinstance(args, dict) or sys.argv[2] not in METHODS:
            raise AtlasError('Некорректный запрос')
        result = dispatch(sys.argv[2], args)
    except AtlasError as exc:
        result = {'ok': False, 'error': str(exc)}
    except Exception:
        result = {'ok': False, 'error': 'Ошибка backend. Проверьте зависимости и свободное место.'}
    print(json.dumps(result, ensure_ascii=False))

if __name__ == '__main__':
    main()
