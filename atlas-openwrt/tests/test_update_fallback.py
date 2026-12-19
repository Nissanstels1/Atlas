import sys,unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import updater as u

class CheckVersion(unittest.TestCase):
 def test_limit(self):
  for ver,expected in [('1.2.3','1.2.3'),('0.1.1','0.37.3')]:
   text=(u.BASE+f'v{ver}-beta/Atlas-{ver}-$platform.run"').encode()
   with patch.object(u,'VERSION','0.37.3'),patch.object(u,'fetch',side_effect=[HTTPError(u.API,403,'rate limit',{},None),text]) as f:
    self.assertEqual(u.latest(),expected)
    f.assert_called_with(u.INSTALLER,16384)
 def test_invalid(self):
  for bad in [b'404',b'v1.2.3',TimeoutError()]:
   with patch.object(u,'fetch',side_effect=[TimeoutError(),bad]),self.assertRaises(u.UpdateError):u.latest()
 def test_normal(self):
  with patch.object(u,'fetch',return_value=b'[{"tag_name":"v9.2.1-beta"}]') as f:
   self.assertEqual(u.latest(),'9.2.1')
   f.assert_called_once_with(u.API,1048576)
