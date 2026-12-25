import unittest,os,tempfile,json
from pathlib import Path
from unittest.mock import patch
import identity, contribution as c

class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.raw=dict(updated=1000,budget=100,jobs=[dict(size=90,done=40,peers=3,uploaded=10,metadata=True,seeding=False,status='downloading',path='secret')])
    def test_stall(self):
        prev={}
        for t in range(1000,1601,60):
            self.raw['updated']=t
            prev=c.observe(self.raw,prev,t)
        self.assertEqual(prev['stalled'],1)
        self.assertFalse(c.observe(self.raw,prev,1800)['stalled'])
        self.raw['jobs'][0]['done']+=1
        self.assertFalse(c.observe(self.raw,prev,1601)['stalled'])
    def test_sign(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)
            (d/'instance.key').write_bytes(os.urandom(32))
            (d/'report').write_text(json.dumps(self.raw))
            with patch.dict(os.environ,ZC_REPORT=str(d/'report')):
                obj=c.stats(d)['receipt']
            self.assertNotIn('secret',json.dumps(obj))
            verify=lambda:identity.security.verify(obj,obj['public_key'],c.DOMAIN)
            self.assertEqual(verify()['uploaded'],10)
            obj['payload']['uploaded']=999
            with self.assertRaises(identity.security.ProtocolError):verify()
