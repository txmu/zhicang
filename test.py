import app, tempfile, json, unittest


class Snapshot(unittest.TestCase):
    def test_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            app.db = app.Path(tmp) / "test.json"
            d = dict(
                stats=dict(
                    total=1,
                    total_tb=1,
                    dead=1,
                    dead_tb=1,
                    critical=0,
                    critical_tb=0,
                    endangered=0,
                    endangered_tb=0,
                    healthy=0,
                    healthy_tb=0,
                    scrape_time="2025-01-01T00:00:00Z",
                ),
                rows=[
                    dict(
                        name="</script>",
                        source="test",
                        btih="test",
                        danger="dead",
                        live_seeders=0,
                        data_size_gb=1000,
                        is_metadata=False,
                    )
                ],
            )

            def save():
                app.update(json.dumps(d))

            save()
            save()
            self.assertEqual(len(app.load()["history"]), 1)
            self.assertNotIn(b"</script>", app.db.read_bytes())
            d["stats"]["scrape_time"] = "2025-01-01T01:00:00Z"
            save()
            self.assertEqual(len(app.load()["history"]), 2)
            old = app.db.read_bytes()
            d["stats"]["total"] = 2
            with self.assertRaises(ValueError):
                save()
            self.assertEqual(old, app.db.read_bytes())


if __name__ == "__main__":
    unittest.main()
