import json,tempfile,unittest,io
from pathlib import Path
import library,identity
from ziokt.tri import project_bundle
from ziokt.security import verify
class Ziokt(unittest.TestCase):
    def test_native(self):
        with tempfile.TemporaryDirectory() as td:
            lib=library.Library(Path(td))
            try:
                a=identity.bind(lib,False);b=identity.bind(lib,True)
                self.assertEqual(a['public_key'],b['public_key'])
                self.assertEqual(a['payload']['publisher_identity'],b['payload']['publisher_identity'])
                for kind,content in [('tc16',b'MOVI R1, 7\nHALT'),('tri',project_bundle('demo',{}))]:
                    rec=lib.ingest(dict(title=kind,source='test',authorized=True,license='test'),io.BytesIO(content),len(content))
                    self.assertFalse(lib.admin('inspect',dict(id=rec['id'],format=kind))['executed'])
                    p=lib.admin('proof',dict(id=rec['id']))
                    verify(p,a['public_key'],'Ziokt/Zhicang/chunk/v1')
                for kind in ('atom','rss','json'):
                    self.assertTrue(lib.admin('feed',dict(format=kind))['content'])
                for _ in range(2):self.assertEqual(lib.admin('stage',{})['status'],'staged')
            finally:
                lib.files.close();lib.db.close();lib.fabric.close()
