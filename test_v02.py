import unittest, tempfile, base64, os, io, contextlib
from pathlib import Path
from unittest.mock import patch
import library, volunteer, assistant


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.l = library.Library(self.root)
        self.h = self.l.state()["books"][0]["id"]
        self.b = os.urandom(1048577)
        self.d = dict(
            data=base64.b64encode(self.b).decode(),
            authorized=True,
            title="数据保存",
            license="test",
            source="本地测试",
        )

    def tearDown(self):
        self.l.db.close()
        self.l.files.close()
        self.l.fabric.close()
        self.tmp.cleanup()

    def test_archive(self):
        l = self.l
        with self.assertRaises(ValueError):
            l.add(dict(self.d, authorized=False))
        h = l.add(self.d)["id"]
        self.assertIn(h, l.admin("findbook", {"q": "数据"}))
        with self.assertRaises(ValueError):
            l.add(self.d)
        self.assertEqual(l.read(h), self.b)
        l.put(h, b"corrupt")
        self.assertEqual(l.check(h)["status"], "ufs")
        with self.assertRaises(ValueError):
            l.read(h)
        self.assertTrue(l.check(h, True)["repaired"])
        self.assertEqual(l.read(h), self.b)

    def test_agent(self):
        l = self.l
        h = l.add(self.d)["id"]
        node = l.register(dict(name="test", capacity=1))
        key = node["key"]
        nid = node["id"]
        job = dict(node=nid, book=h, authorized=True)
        with self.assertRaises(ValueError):
            l.admin("assign", job)
        l.admin("resize", dict(node=nid, capacity=2))
        with self.assertRaises(ValueError):
            l.admin("assign", dict(job, authorized=False))
        l.admin("assign", job)
        with self.assertRaises(ValueError):
            l.node(key, dict(fetch=self.h))
        with self.assertRaises(ValueError):
            l.admin("resize", dict(node=nid, capacity=1))
        with patch.object(
            volunteer, "call", lambda token, **d: l.node(token, d)
        ), patch.object(
            volunteer,
            "receive",
            lambda token, h, offset, out: out.write(l.read(h)[offset:]),
        ):
            dest = self.root / "vol"
            dest.mkdir()
            volunteer.sync(dest, key, 1)
            self.assertFalse((dest / h).exists())
            volunteer.sync(dest, key, 2)
            self.assertEqual((dest / h).read_bytes(), self.b)
            self.assertTrue(l.state()["jobs"][0]["confirmed"])
            (dest / h).write_bytes(b"broken")
            volunteer.sync(dest, key, 2)
            self.assertEqual((dest / h).read_bytes(), self.b)
            l.admin("pause", job)
            self.assertEqual(volunteer.sync(dest, key, 2), "paused")
            l.admin("revoke", job)
            with self.assertRaises(PermissionError):
                volunteer.sync(dest, key, 2)
            self.assertFalse(l.state()["jobs"])

    def test_assistant(self):
        d = {
            "stats": {"scrape_time": "2026-01-01T00:00:00Z"},
            "history": [],
            "rows": [["x", "a", 1, 0, 0, 0, 1], ["y", "b", 2, 1, 1, 1, 1]],
        }
        self.assertIn("2 个", assistant.ask("有多少元数据", d, None)["answer"])
        self.assertIn("1 个", assistant.ask("濒危元数据", d, None)["answer"])
