"""Bounded local network policy helpers, no external probes."""
import ipaddress
import re
import socket
import secrets
from pathlib import Path

def tun_mtu(settings,route=Path('/proc/net/route'),interfaces=Path('/sys/class/net')):
    manual=settings.get('tun_mtu',0)
    if manual:return manual
    try:
        dev=settings.get('default_interface')
        if not dev:
            entries=[r.split() for r in route.read_text().splitlines()[1:]]
            defaults=[(int(r[6]),r[0]) for r in entries if len(r)>7 and r[1]==r[7]=='00000000'
                      and int(r[3],16)&1 and r[0] not in ('atlas0','lo')]
            dev=min(defaults)[1]
        if not re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}',dev):return 1400
        mtu=int((interfaces/dev/'mtu').read_text())
        return min(1400,max(1280,mtu-100)) if 1280<=mtu<=65535 else 1400
    except (OSError,ValueError,TypeError):return 1400

def conflicts(settings):
    # Compare only explicit rule scopes, never expand external binary lists.
    issues=[];exact={}
    sources=[('Блокировка',settings.get('blocked_domains',[]),[]),
             ('Напрямую',settings.get('bypass_domains',[]),settings.get('bypass_cidrs',[])),
             ('Общий прокси',settings.get('domains',[]),settings.get('cidrs',[]))]
    for s in settings.get('sections',[]):
        if not s.get('enabled',True):continue
        name='Секция '+s.get('name',s.get('id',''))
        for host in s.get('exact',[]):exact.setdefault(host.lower().strip('.'),set()).add(name)
        sources.append((name,s.get('domains',[]),s.get('cidrs',[])))
        for r in s.get('connection_rules',[]):
            if r.get('enabled',True):sources.append((name,r.get('domains',[]),r.get('cidrs',[])))
        if s.get('exclude_domains'):sources.append(('Исключения '+name,s['exclude_domains'],[]))
    domains={};nets=[]
    for label,hosts,cidrs in sources:
        for host in hosts:domains.setdefault(host.lower().strip('.'),set()).add(label)
        for text in cidrs:
            try:nets.append((ipaddress.ip_network(text,strict=False),label))
            except ValueError:pass
    for host in dict.fromkeys([*domains,*exact]):
        labels=set(domains.get(host,()))|set(exact.get(host,()))
        tail=host
        while '.' in tail:
            tail=tail.split('.',1)[1]
            labels.update(domains.get(tail,()))
        if len(labels)>1:issues.append(host+' · '+' / '.join(sorted(labels)[:4]))
        if len(issues)>=30:return issues
    stack=[]
    for net,label in sorted(nets,key=lambda p:(p[0].version,int(p[0].network_address),p[0].prefixlen)):
        while stack and (stack[-1][0].version!=net.version or not stack[-1][0].overlaps(net)):stack.pop()
        other=next((x for x in reversed(stack) if x[1]!=label),None)
        if other:issues.append(str(net)+' · '+other[1]+' / '+label)
        if not stack or stack[-1]!=(net,label):stack.append((net,label))
        if len(issues)>=30:break
    return issues

def local_dns_alive():
    # localhost is local to dnsmasq. A refusal or SERVFAIL is still a reply.
    ident=secrets.token_bytes(2)
    query=ident+bytes.fromhex('01000001000000000000096c6f63616c686f73740000010001')
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.settimeout(.75)
            sock.connect(('127.0.0.1',53))
            sock.send(query)
            msg=sock.recv(512)
            return len(msg)>=12 and msg[:2]==ident and bool(msg[2]&128)
    except OSError:return False

def recovery_step(prev,now,alive):
    if alive:return {},False
    if not prev or not 0<=now-prev.get('at',-1000)<=180:return {'at':now,'count':1},False
    if now-prev['at']<40:return prev,False
    count=prev.get('count',0)+1
    return {'at':now,'count':count},count>=3

def lost_uplink(interfaces):
    if not isinstance(interfaces,list):return False
    down=False
    for entry in interfaces:
        if not isinstance(entry,dict):return False
        if entry.get('interface')=='wan' and entry.get('up') is False:down=True
        if entry.get('up') and any(isinstance(r,dict) and str(r.get('mask'))=='0' for r in entry.get('route',[])):return False
    return down
