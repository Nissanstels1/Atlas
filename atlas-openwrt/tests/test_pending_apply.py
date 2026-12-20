import tempfile,unittest
from unittest.mock import patch
from pathlib import Path
from test_core import atlas,state_with_node

class ApplyState(unittest.TestCase):
 def setUp(self):
  tmp=tempfile.TemporaryDirectory()
  self.addCleanup(tmp.cleanup)
  self.root=Path(tmp.name)
  context=patch.object(atlas,'RUN',self.root)
  context.start()
  self.addCleanup(context.stop)
  self.s=state_with_node()
  self.settings=self.s['settings']
  self.mark()
 def mark(self):
  atlas.atomic(self.root/'applied.json',dict(at=123,signature=atlas.apply_signature(self.s)))
 def test_revert_and_apply(self):
  self.assertFalse(atlas.needs_apply(self.s))
  self.settings['domains'].append('example.org')
  self.assertTrue(atlas.needs_apply(self.s))
  self.settings['domains'].clear()
  self.assertFalse(atlas.needs_apply(self.s))
  self.settings['auto_quic']=True
  self.assertTrue(atlas.needs_apply(self.s))
  self.mark()
  self.assertFalse(atlas.needs_apply(self.s))
 def test_profile(self):
  sub=self.s['subscriptions'][0]
  sub['updated']=123
  sub['nodes'][0]['country_verified_at']=321
  self.assertFalse(atlas.needs_apply(self.s))
  sub['nodes'][0]['outbound']['server_port']=12345
  self.assertTrue(atlas.needs_apply(self.s))
 def test_fast_change_keeps_pending(self):
  self.settings['domains'].append('example.org')
  self.settings['favorite_profile']='b'*32
  marker=atlas.applied_selection(self.settings,['favorite_profile'])
  atlas.atomic(self.root/'applied.json',marker)
  self.assertTrue(atlas.needs_apply(self.s))
  self.settings['domains'].clear()
  self.assertFalse(atlas.needs_apply(self.s))

 def test_confirmed_route_keys(self):
  from launch_cache import wire_request
  a,b='a'*32,'b'*32
  prefix='atlas_run_'+'f'*32+'_'
  config={'outbounds':[{'tag':prefix+k} for k in (a,b)]}
  _,body=wire_request(config,'/proxies/proxy',{'failed':a,'name':b})
  self.assertEqual(body,{'failed':prefix+a,'name':prefix+b})
