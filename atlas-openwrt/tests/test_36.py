from test_35 import atlas,core,state,patch,unittest
class Trial(unittest.TestCase):
 def test_profile(self):
  s=state()
  key=core.all_nodes(s)[0]['key']
  with patch.object(atlas,'state',return_value=s),patch.object(atlas,'clash_request',side_effect=[dict(proxies={key:{}}),dict(ok=True)]) as api:
   v=atlas.dispatch('insights',dict(kind='yt-start',key=key+'|192.168.1.12'))
   self.assertEqual(len(v['token']),32)
   self.assertEqual(api.call_args.args[2]['name'],key)
   self.assertEqual(api.call_args.args[2]['source'],'192.168.1.12')
   for ip in ['127.0.0.1','1.1.1.1','bad']:
    with self.assertRaises(core.AtlasError):atlas.dispatch('insights',dict(kind='yt-start',key=key+'|'+ip))
 def test_pending(self):
  signal=atlas.ReserveSignal()
  key='a'*32
  signal.offer(('atlas-pending atlas_run_'+'c'*32+'_'+key+'\n').encode())
  self.assertEqual(signal.take(),{key})
  signal.offer(b'atlas-pending direct')
  self.assertFalse(signal.take())
