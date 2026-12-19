from test_35 import atlas,core,state,patch,unittest
from contextlib import nullcontext

class SingleVideo(unittest.TestCase):
 def test_download(self):
  s=state()
  key=core.all_nodes(s)[0]['key']
  request=dict(kind='yt-single',key=key+'|u2ziPcnkROk')
  with patch.object(atlas,'state',return_value=s),patch.object(atlas,'named_lock',return_value=nullcontext()),patch.object(atlas,'clash_request') as api:
   for response,expected in [(dict(received=1048576,transfer=1000,first=152,itag=18),dict(ok=True,rate=8.39,first=152)),(dict(received=12),dict(ok=True,issue='partial')),(dict(error='denied'),dict(ok=True,issue='denied'))]:
    api.side_effect=[dict(proxies={key:{}}),response]
    self.assertEqual(atlas.dispatch('insights',request),expected)
    api.assert_called_with('GET','/proxies/'+key+'/youtube?id=u2ziPcnkROk&kib=1024',timeout=13)
   with self.assertRaises(core.AtlasError):atlas.dispatch('insights',dict(kind='yt-single',key=key+'|bad&kib=4096'))
