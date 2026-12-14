from test_32 import atlas,core,quality,ar,unittest,datetime
from unittest.mock import patch
import threading
class Speed(unittest.TestCase):
 def test_reserve(self):
  p=core.defaults()["settings"]
  self.assertFalse(p["auto_quic"] or p["warm_reserve"])
  p.update(warm_reserve=True,auto_quic=True)
  self.assertTrue(core.validate_settings(p)["auto_quic"])
  def pending(history):
   return atlas.standby_candidates({"pool":("live",["second"])},{"pool":([],None,p)},{"pool":{"all":["live","second"]},"second":{"history":history}})
  self.assertEqual(len(pending([])),1)
  self.assertFalse(pending([dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),delay=50)]))
  p.update(warm_reserve=False)
  self.assertFalse(pending([]))
 def test_rating(self):
  self.assertGreater(quality.score([50,150,50],{},1),quality.score([80]*3,{},0))
  self.assertGreater(quality.score([50,100,150],{},0),quality.score([150,100,50],{},0))
 def test_overlap(self):
  settings=dict(mode="rules",dns_filter="cloudflare",sections=[],remote_lists=[],bypass_cidrs=[])
  for success in [True,False]:
   started=threading.Event()
   def direct(*a,**kw):
    self.assertTrue(started.wait(2))
    return success
   def proxy(*a):
    started.set()
    return True
   with patch.object(ar,"tunnel_dns_a",return_value=["1.1.1.1"]),patch.object(ar,"direct_tls_probe",direct),patch.object(ar,"tunnel_tls_probe",proxy):
    check=ar.atlas_verifier(lambda:settings,1234,"u","p",require_direct_failure=True)
    self.assertEqual(check("media.example.com"),not success)
