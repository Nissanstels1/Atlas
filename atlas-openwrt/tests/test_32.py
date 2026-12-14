import unittest,sys,tempfile,time,datetime,json,subprocess,os
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import atlas,core,network_policy as np,quality,adaptive_routing as ar
from test_privacy import state
from test_adaptive_stall import connection

class Reliability(unittest.TestCase):
 def test_tcp_mtu(self):
  s=state()
  s['settings'].update(tcp_domains=['example.org'],tun_mtu=1380)
  cfg=core.make_config(s)
  self.assertEqual(cfg['inbounds'][0]['mtu'],1380)
  found=[r for r in cfg['route']['rules'] if r.get('port')==443 and r.get('network')=='udp' and r.get('action')=='reject']
  self.assertEqual([x.get('domain_suffix') for x in found],[['example.org']])
  if os.environ.get('ATLAS_EXTENSION_ENGINE'):
   with tempfile.TemporaryDirectory() as d:
    p=Path(d)/'test.json';p.write_text(json.dumps(cfg))
    subprocess.run([os.environ['ATLAS_EXTENSION_ENGINE'],'check','-c',str(p)],check=True)
  for n in (1279,1501,True,'auto'):
   s['settings']['tun_mtu']=n
   with self.assertRaises(core.AtlasError):core.validate_settings(s['settings'])
 def test_mtu(self):
  with tempfile.TemporaryDirectory() as d:
   base=Path(d);dev=base/'wan';dev.mkdir()
   (dev/'mtu').write_text('1492')
   (base/'route').write_text('header\nwan 00000000 0 0003 0 0 1 00000000\n')
   self.assertEqual(np.tun_mtu({},base/'route',base),1392)
   self.assertEqual(np.tun_mtu({},base/'missing',base),1400)
 def test_overlaps(self):
  cfg=dict(domains=['example.org','other.com'],bypass_domains=['www.example.org'],blocked_domains=['other.com'],cidrs=['1.1.1.0/24'],bypass_cidrs=['1.1.1.1/32'])
  self.assertEqual(len(np.conflicts(cfg)),3)
 def test_guard(self):
  r={}
  for n in range(3):
   r,ok=np.recovery_step(r,n*60,False)
   self.assertEqual(ok,n==2)
  self.assertEqual(np.recovery_step(r,190,True),({},False))
 def test_partial(self):
  timer=[1]
  watch=ar.StalledConnectionObserver(now=lambda:timer[0])
  rows={'connections':[connection(download=3500,id='one'),connection(download=4000,id='two')]}
  self.assertEqual(watch.observe(rows),[])
  timer[0]+=7
  self.assertEqual(len(watch.observe(rows)),1)
  self.assertFalse(ar.may_probe('c80.img.avito.st',{'mode':'rules'}))
 def test_demote(self):
  a,b='a'*32,'b'*32
  meter=quality.Traffic()
  rows=[dict(id=str(n),chains=[a],metadata=dict(network='tcp',host='s%d.example'%n),upload=800,download=0) for n in range(3)]
  now=time.monotonic()
  for i in [20,10,0]:rates=meter.observe({'connections':rows},now-i)
  self.assertGreater(rates[a]['hold'],now)
  s=state()['settings'];s.update(auto_strategy='smart',favorite_profile=a)
  def entry(delay):return dict(history=[dict(delay=delay,time=datetime.datetime.now(datetime.timezone.utc).isoformat())])
  live={a:entry(20),b:entry(30)};live[a]['quality']=rates[a]
  nodes=[dict(key=a),dict(key=b)]
  self.assertEqual(atlas.auto_choice(nodes,s,live),b)
  live[b]['history']=[]
  self.assertEqual(atlas.auto_choice(nodes,s,live),a)
  rows[0]['download']=1000000
  self.assertNotIn('hold',meter.observe({'connections':rows},now+10)[a])
