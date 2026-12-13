import sys,threading,time,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import atlas,adaptive_routing as routing
from test_core import state_with_node

class NewBehavior(unittest.TestCase):
 def test_burst(self):
  with tempfile.TemporaryDirectory() as d:
   w=routing.AdaptiveWorker(Path(d)/'rules',lambda:{'mode':'rules'},lambda h:True)
   for name in ['site.com','sub.site.com','a.net','b.org']:
    self.assertFalse(w._burst(name,10))
   self.assertTrue(w._burst('four.example',11))
   self.assertTrue(w._burst('new.test',55))
   self.assertFalse(w._burst('new.test',56))

 def test_parallel(self):
  s=state_with_node()
  policy=s['settings'];url=policy['urltest_url']
  slow=threading.Event();release=threading.Event();calls=[]
  live={'proxy':{'now':'main','all':['main','slow','fast']},'slow':{},'fast':{}}
  def check(k,u):
   calls.append(k)
   if k=='main':return False
   if k=='slow':
    slow.set();release.wait(3);return 80
   self.assertTrue(slow.wait(2));return 55
  def controller(method='GET',path='',body=None,**kw):
   if method=='PUT':live['proxy']['now']=body['name']
   return {'proxies':live}
  groups={'proxy':([{'key':k} for k in live['proxy']['all']],'auto',policy)}
  try:
   with patch.object(atlas,'reserve_check',side_effect=check),patch.object(atlas,'state',return_value=s),patch.object(atlas,'clash_request',side_effect=controller),patch.object(atlas,'locked',return_value=__import__('contextlib').nullcontext()),patch.object(atlas,'favorite_failed'):
    start=time.monotonic()
    self.assertTrue(atlas.try_reserve(s,groups,{'proxy':('main',['slow','fast'])},'main',url,threading.Event()))
    self.assertLess(time.monotonic()-start,2.5)
    self.assertEqual(live['proxy']['now'],'fast')
    self.assertEqual(sorted(calls),['fast','main','slow'])
  finally:release.set()

 def test_small_response(self):
  with patch.object(atlas,'active_job',return_value={}),patch.object(atlas,'service_running',return_value=True),patch.object(atlas,'public_status',return_value={'full':True}),patch.object(atlas,'state',side_effect=AssertionError):
   self.assertTrue(atlas.status_update('stale','monitor')['full'])
   data=atlas.status_update(atlas.status_revision(),'monitor')
   self.assertTrue(data['partial'])
   self.assertNotIn('nodes',data)
   self.assertNotIn('settings',data)
