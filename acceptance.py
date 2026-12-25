"""Smoke test for an installed instance. Ephemeral node gets only the bundled guide."""

from pathlib import Path
import json, urllib.request, urllib.error, tempfile, secrets, volunteer, mcp, os, hashlib

root = Path(os.getenv("ZC_DATA", "/var/lib/zhicang"))
key = (root / "private/admin.key").read_text(encoding="utf-8").strip()


def request(action, params=None, token=key):
    req = urllib.request.Request(
        "http://127.0.0.1:8791/api/" + action,
        json.dumps(params or {}).encode(),
        {"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def denied(fn):
    try:
        fn()
    except urllib.error.HTTPError as e:
        assert e.code == 403
    else:
        raise AssertionError("access not denied")


denied(lambda: request("state", token="none"))
state = request("state")
h = hashlib.sha256(Path(__file__).with_name("guide.txt").read_bytes()).hexdigest()
assert h in request("findbook", dict(q="知藏"))
assert request("check", dict(id=h))["status"] == "ok"
node = request("register", dict(name="test-" + secrets.token_hex(4), capacity=1))
job = dict(node=node["id"], book=h, authorized=True)
try:
    request("assign", job)
    with tempfile.TemporaryDirectory() as t:
        dest = Path(t)
        volunteer.sync(dest, node["key"], 1)
        assert (dest / h).read_bytes() == Path(__file__).with_name(
            "guide.txt"
        ).read_bytes()
        assert any(
            j["node"] == node["id"] and j["confirmed"] for j in request("state")["jobs"]
        )
        request("pause", job)
        assert volunteer.sync(dest, node["key"], 1) == "paused"
        request("remove", job)
finally:
    request("revoke", job)
denied(lambda: volunteer.call(node["key"]))
assert request("state")["nodes"] == state["nodes"]
for x in mcp.respond(dict(method="tools/list"))["tools"]:
    args = dict(q="元数据" if x["name"] == "ask" else "duxiu") if x["name"] in ("ask", "search", "swarmholler") else {}
    resp = mcp.respond(
        dict(
            method="tools/call",
            params=dict(
                name=x["name"],
                arguments=args,
            ),
        )
    )
    body = resp["content"][0]["text"]
    if x["name"] == "metrics":
        assert "zhicang_info" in body
        continue
    obj = json.loads(body)
    assert obj
    if x["name"] == "network":
        assert obj["tns"] and obj["main"] and obj["discovery"]["fresh"]
print(
    f"PASS access, Fabric lookup, integrity, node transfer, heartbeat, pause, removal, revocation, {len(mcp.respond(dict(method='tools/list'))['tools'])} MCP tools, Gateways, TNS"
)
