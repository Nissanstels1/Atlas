import sys,time,tempfile,datetime,unittest,hashlib
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import quality,atlas,updater,adaptive_routing as ar

class Features(unittest.TestCase):
 def test_meter(self):
  key='a'*32
  row={'id':'one','download':0,'chains':['atlas_run_'+'b'*32+'_'+key],'metadata':{'host':'a.googlevideo.com'}}
  m=quality.Traffic()
  m.observe({'connections':[row]},1)
  row['download']=10000000
  q=m.observe({'connections':[row]},11)
  self.assertEqual(q[key]['mbps'],8)
  self.assertEqual(q[key]['video'],11)
  self.assertNotIn('googlevideo',str(q))
  self.assertFalse(m.observe({},192))
 def test_choice(self):
  a,b='a'*32,'b'*32
  nodes=[dict(key=x) for x in (a,b)]
  settings=dict(preferred_countries=[],auto_strategy='smart',auto_interval_seconds=60,auto_tolerance_ms=0,min_ping_ms=0,max_ping_ms=0)
  t=datetime.datetime.now(datetime.timezone.utc).isoformat()
  def hist(d):return dict(history=[dict(delay=x,time=t) for x in d])
  live={a:hist([15,150,30]),b:hist([50,51,50])}
  choose=lambda:atlas.auto_choice(nodes,settings,live,previous=a)
  self.assertEqual(choose(),b)
  live[a]['quality']={'video':time.monotonic()}
  self.assertEqual(choose(),a)
  settings['favorite_profile']=b
  self.assertEqual(choose(),b)
  live[b]['history']=[]
  self.assertEqual(choose(),a)
  live[a]['history']=[]
  self.assertIsNone(choose())
 def test_burst_recovery(self):
  w=ar.AdaptiveWorker(Path('/tmp/test31-dummy'),lambda:{},lambda h:False)
  for s in ('a.com','b.com','c.com','d.com'):w._burst(s,1)
  def sample(n):return {'connections':[dict(id=k,metadata=dict(host=k),chains=['direct'],download=n) for k in ('a.com','b.com')]}
  w._observe_recovery(sample(5000),2)
  self.assertEqual(w.pause_until,46)
  w._observe_recovery(sample(0),3)
  w._observe_recovery(sample(5000),4)
  self.assertEqual(w.pause_until,0)
 @patch.object(updater,'VERSION','0.36.0')
 def test_rollback(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'state.json';p.write_bytes(b'old')
   calls=[]
   def run(args,timeout):
    calls.append(args[-1])
    if args[-1]=='--managed':p.write_bytes(b'changed')
   from types import SimpleNamespace
   with patch.object(updater,'STATE',p),patch.object(updater.shutil,'disk_usage',return_value=SimpleNamespace(free=2**30)),patch.object(updater,'package'),patch.object(updater,'invoke',side_effect=run),patch.object(updater,'verify',side_effect=[Exception(),None]):
    with self.assertRaisesRegex(updater.UpdateError,'восстановлена'):updater.install('0.37.0',False)
   self.assertEqual(calls,['--managed','--rollback'])
   self.assertEqual(p.read_bytes(),b'old')
 def test_signed(self):
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
  from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
  k=Ed25519PrivateKey.generate()
  data=(hashlib.sha256(b'good').hexdigest()+'  Atlas-0.36.0-aarch64-opkg.run\n').encode()
  with patch.object(updater,'KEY',k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)),patch.object(updater,'fetch',side_effect=[data,k.sign(data),data+k.sign(data),k.sign(data)]):
   updater.manifest('0.36.0','aarch64-opkg')
   with self.assertRaises(updater.UpdateError):updater.manifest('0.36.0','aarch64-opkg')
 def test_wrong_bytes(self):
  with tempfile.TemporaryDirectory() as d,patch.object(updater,'platform',return_value='aarch64-opkg'),patch.object(updater,'manifest',return_value=('url','0'*64)),patch.object(updater,'fetch'):
   with self.assertRaises(updater.UpdateError):updater.package('0.36.0',Path(d)/'test.run')
 @patch.object(updater,'VERSION','0.36.0')
 def test_version(self):
  with patch.object(updater,'fetch',return_value=b'[{"tag_name":"v0.36.0-beta"},{"tag_name":"v0.37.0-beta","draft":true}]'):
   self.assertEqual(updater.latest(),'0.36.0')
 def test_stream_cannot_override_filters(self):
  a,b='a'*32,'b'*32
  settings=dict(preferred_countries=[],auto_strategy='smart',auto_interval_seconds=60,auto_tolerance_ms=0,min_ping_ms=0,max_ping_ms=120)
  t=datetime.datetime.now(datetime.timezone.utc).isoformat()
  nodes=[dict(key=x) for x in (a,b)]
  live={a:dict(history=[dict(delay=140,time=t)],quality=dict(video=time.monotonic())),b:dict(history=[dict(delay=119,time=t)])}
  self.assertEqual(atlas.auto_choice(nodes,settings,live,previous=a),b)
 def test_traffic_score(self):
  self.assertLess(quality.score([50]*4,dict(mbps=50),0),quality.score([40]*4,{},0))
  self.assertGreater(quality.score([50]*4,dict(mbps=50),2),quality.score([40]*4,{},0))
 def test_adaptive_limits(self):
  settings={'mode':'rules','dns_filter':'cloudflare','sections':[],'remote_lists':[],'bypass_cidrs':[]}
  with patch.object(ar,'tunnel_dns_a',return_value=['1.1.1.1']),patch.object(ar,'direct_tls_probe',return_value=True) as direct,patch.object(ar,'tunnel_tls_probe') as proxy:
   check=ar.atlas_verifier(lambda:settings,1234,'u','p',require_direct_failure=True)
   for i in range(5):check('cdn.example.com')
   self.assertEqual(direct.call_args.kwargs['timeout'],.95)
   proxy.assert_not_called()
 def test_bad_release(self):
  for v in ('1.2','1.2.3/../abc','https://bad','0.31.0-beta'):
   with self.assertRaises(updater.UpdateError):updater.version(v)
  with self.assertRaises(updater.UpdateError):updater.install('0.30.0',False)
