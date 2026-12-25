import tempfile, unittest, threading, urllib.request, urllib.parse, os, hashlib, io, json
from pathlib import Path
from unittest.mock import patch
import library, app, volunteer


class V03(unittest.TestCase):
    def test_transfer(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp:
            root = Path(temp)
            ready = threading.Event()

            class Handler(app.Server):
                def log_message(self, *args):
                    pass

            server = app.LocalServer(("127.0.0.1", 0), Handler)

            def serve():
                l = library.Library(root)
                with patch.object(app, "lib", l, create=True), patch.object(
                    app, "library", library, create=True
                ):
                    ready.set()
                    server.serve_forever()
                l.db.close()
                l.files.close()
                l.fabric.close()

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            self.assertTrue(ready.wait(10))
            self.addCleanup(t.join, 3)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            key = (root / "private/admin.key").read_text()

            def req(action, data, mime="application/json", token=key, **headers):
                r = urllib.request.Request(
                    "http://127.0.0.1:%d/api/%s" % (server.server_port, action),
                    data,
                    dict(
                        {
                            "Host": "127.0.0.1:8791",
                            "Content-Type": mime,
                            "Authorization": "Bearer " + token,
                        },
                        **headers
                    ),
                )
                return urllib.request.urlopen(r, timeout=300)

            def post(action, **params):
                with req(action, json.dumps(params).encode()) as r:
                    return json.load(r)

            src = root / "input"
            with src.open("wb") as f:
                for i in range(33):
                    f.write(os.urandom(1048576))
            h = volunteer.filehash(src)
            meta = urllib.parse.quote(
                json.dumps(
                    dict(
                        title="跨配额测试",
                        license="test",
                        source="generated",
                        authorized=True,
                    )
                )
            )
            with src.open("rb") as f, req(
                "upload",
                f,
                "application/octet-stream",
                **{"Content-Length": str(src.stat().st_size), "X-ZC-Meta": meta}
            ) as r:
                self.assertEqual(json.load(r)["id"], h)
            with req(
                "download",
                urllib.parse.urlencode(dict(id=h, key=key)).encode(),
                "application/x-www-form-urlencoded",
            ) as r:
                self.assertEqual(hashlib.file_digest(r, "sha256").hexdigest(), h)
            node = post("register", name="no-cap")
            post("assign", node=node["id"], book=h, authorized=True)
            with req(
                "replica",
                json.dumps(dict(book=h, offset=12345)).encode(),
                token=node["key"],
            ) as r, src.open("rb") as f:
                f.seek(12345)
                self.assertEqual(
                    hashlib.file_digest(r, "sha256").digest(),
                    hashlib.file_digest(f, "sha256").digest(),
                )
            (root / "private/ufs" / h).write_bytes(b"bad")
            self.assertTrue(post("check", id=h, repair=True)["repaired"])
            self.assertEqual(volunteer.filehash(root / "private/ufs" / h), h)
            for i in range(129):
                post("register", name=str(i))
            self.assertEqual(len(post("state")["nodes"]), 130)

    def test_resume_without_quota(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"begin-and-continue"
            h = hashlib.sha256(data).hexdigest()
            (root / ("." + h + ".partial")).write_bytes(data[:6])
            plan = dict(capacity=0, jobs=[dict(book=h, size=len(data))])

            def rest(token, digest, offset, out):
                self.assertEqual(offset, 6)
                out.write(data[offset:])

            with patch.object(volunteer, "call", return_value=plan), patch.object(
                volunteer, "receive", rest
            ):
                volunteer.sync(root, "test")
                self.assertEqual((root / h).read_bytes(), data)

    def test_history_and_export(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            app, "db", Path(tmp) / "snap.json"
        ):
            start = app.dt.datetime(2025, 1, 1, tzinfo=app.dt.timezone.utc)
            history = [
                dict(scrape_time=(start + app.dt.timedelta(hours=i)).isoformat())
                for i in range(720)
            ]
            app.db.write_bytes(app.encode(dict(history=history)))
            stats = dict(total=1, total_tb=1, scrape_time="2025-02-01T00:00:00Z")
            for k in app.keys:
                stats[k] = stats[k + "_tb"] = int(k == "dead")
            app.update(
                app.encode(
                    dict(
                        stats=stats,
                        rows=[
                            dict(
                                name="test",
                                source="test",
                                btih="test",
                                danger="dead",
                                live_seeders=0,
                                data_size_gb=1,
                                is_metadata=False,
                            )
                        ],
                    )
                )
            )
            self.assertEqual(len(app.load()["history"]), 721)
            path = Path(tmp) / "public.html"
            app.export_public(path)
            for item in ["/manage", "/api/", "admin.key", "Bearer "]:
                self.assertNotIn(item, path.read_text(encoding="utf-8"))

    def test_catalog(self):
        with tempfile.TemporaryDirectory() as temp:
            l = library.Library(Path(temp))
            try:
                for i in range(257):
                    b = str(i).encode()
                    l.ingest(
                        dict(
                            title="catalog " + str(i),
                            license="test",
                            source="test",
                            authorized=True,
                        ),
                        io.BytesIO(b),
                        len(b),
                    )
                self.assertEqual(len(l.admin("findbook", dict(q="catalog"))), 257)
                with self.assertRaises(ValueError):
                    l.ingest(
                        dict(
                            title="invalid",
                            license="test",
                            source="test",
                            authorized=True,
                        ),
                        io.BytesIO(b"x"),
                        123,
                    )
                self.assertFalse(list((l.dir / "ufs").glob(".ingest-*")))
            finally:
                l.db.close()
                l.files.close()
                l.fabric.close()
