"""Refresh only the public snapshot; no access to the private state directory."""
import os,urllib.request,tempfile,json
from pathlib import Path
import app
dest=Path('/var/www/zhicang')
with tempfile.TemporaryDirectory(dir=dest) as t:
    app.db=Path(t)/'snapshot.json'
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:8791/api/catalog',timeout=30) as r:
        d=json.load(r)
    if set(d)!=set(('stats','rows','history')) or len(d['rows'])!=d['stats']['total']:raise ValueError("unexpected public data")
    app.db.write_bytes(app.encode(d))
    page=Path(t)/'index.html'
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:8791/api/contribution',timeout=10) as r:
        report=json.load(r)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:8791/api/mesh',timeout=10) as r:
        mesh=json.load(r)
    app.export_public(page,report if 'budget' in report else None,mesh or None)
    if any(x in page.read_bytes() for x in (b'/manage',b'/api/',b'Bearer ',b'admin.key')):raise ValueError("unexpected private route")
    page.chmod(0o644)
    page.replace(dest/'index.html')
