from test_32 import atlas,core,np,unittest
from unittest.mock import patch
import time
class Test34(unittest.TestCase):
 def test_doh(self):
  self.assertEqual(core.validate_settings(dict(doh_alt='1.0.0.1'))['doh_alt'],'1.0.0.1')
  for bad in ['127.0.0.1','1.1.1.1','224.1.1.1','10.0.0.1','xx']:
   with self.assertRaises(core.AtlasError):core.validate_settings(dict(doh_alt=bad))
 def test_wan(self):
  down=dict(interface='wan',up=False)
  self.assertTrue(np.lost_uplink([down]))
  self.assertFalse(np.lost_uplink([down,dict(interface='other',up=True,route=[dict(mask=0)])]))
  with patch.object(atlas,'wan_down',return_value=True),patch.object(atlas,'reserve_check') as check:
   self.assertTrue(atlas.try_reserve({}, {}, {}, 'x','url',None))
   check.assert_not_called()
 def test_rating(self):
  m={str(a):dict(ok=True,latency_ms=a,checked_at='now') for a in (50,200,600)}
  atlas.add_ratings(m)
  self.assertGreater(m['50']['rating'],m['200']['rating'])
  self.assertEqual(m['600']['rating'],0)
 def test_monitor(self):
  x=dict(host='cdn.example.com',stage='first',ms=1500,at=int(time.time()))
  with patch.object(atlas,'clash_request',return_value={'items':[x,dict(x,host='domain/path'),dict(x,at=0)]}):
   self.assertEqual(atlas.slow_sites(),[x])
 def test_dns_reload(self):
  from pathlib import Path
  import tempfile
  with tempfile.TemporaryDirectory() as d,patch.object(atlas,'RUN',Path(d)),patch.object(Path,'glob',return_value=['dnsmasq']),patch.object(atlas,'read_json',return_value={'ready':True}),patch.object(np,'recovery_step',return_value=({},True)),patch.object(np,'local_dns_alive',side_effect=[False,True]),patch.object(atlas,'claim_recovery_attempt',return_value=True),patch.object(atlas,'run') as run,patch.object(atlas.time,'sleep'):
   self.assertTrue(atlas.recover_dns_listener({'dhcp_dns_enabled':True})['ok'])
   run.assert_called_once_with(['/etc/init.d/dnsmasq','reload'],15)
