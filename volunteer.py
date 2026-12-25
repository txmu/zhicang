"""Run on a volunteer device with loopback or a local SSH tunnel."""

import argparse, base64, hashlib, json, os, shutil, time, urllib.request
from pathlib import Path


def call(token, **data):
    req = urllib.request.Request(
        "http://127.0.0.1:8791/api/agent",
        json.dumps(data).encode(),
        {"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
        req, timeout=30
    ) as r:
        return json.load(r)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def receive(token, h, offset, out):
    req = urllib.request.Request(
        "http://127.0.0.1:8791/api/replica",
        json.dumps(dict(book=h, offset=offset)).encode(),
        {"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
        req, timeout=None
    ) as src:
        shutil.copyfileobj(src, out, 1048576)


def filehash(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def sync(root, token, limit=None):
    import re

    def verified():
        return [
            p.name
            for p in root.iterdir()
            if re.fullmatch("[a-f0-9]{64}", p.name)
            and not p.is_symlink()
            and p.is_file()
            and filehash(p) == p.name
        ]

    have = set(verified())
    plan = call(token, verified=sorted(have))
    if plan.get("paused"):
        return "paused"
    cap = min(
        (x for x in (plan["capacity"], (limit or 0) * 1048576) if x), default=None
    )
    for job in plan["jobs"]:
        h = job["book"]
        size = job["size"]
        if not re.fullmatch("[a-f0-9]{64}", h) or h in have:
            continue
        p = root / h
        tmp = root / ("." + h + ".partial")
        if tmp.is_symlink():
            raise ValueError("unsafe partial")
        if tmp.exists() and tmp.stat().st_size > size:
            tmp.unlink()
        used = (
            0
            if cap is None
            else sum(
                f.stat().st_size
                for f in root.iterdir()
                if f.is_file() and not f.is_symlink() and f not in (p, tmp)
            )
        )
        if cap is not None and used + size > cap:
            continue
        with tmp.open("ab") as out:
            if out.tell() < size:
                receive(token, h, out.tell(), out)
            out.flush()
            os.fsync(out.fileno())
        if tmp.stat().st_size != size:
            raise ValueError("incomplete")
        if filehash(tmp) != h:
            tmp.unlink()
            raise ValueError("integrity")
        tmp.replace(p)
    have = set(verified())
    call(token, verified=sorted(have))
    return f"{len(have)} verified"


if __name__ == "__main__":
    if hasattr(os, "umask") and os.name != "nt":
        os.umask(0o077)
    a = argparse.ArgumentParser()
    a.add_argument("directory", type=Path)
    a.add_argument("--limit-mib", type=int, default=None)
    a.add_argument("--once", action="store_true")
    opt = a.parse_args()
    if opt.limit_mib is not None and opt.limit_mib <= 0:
        a.error("limit must be positive")
    opt.directory.mkdir(parents=True, exist_ok=True)
    token = os.environ["ZC_NODE_KEY"]
    while True:
        try:
            print(sync(opt.directory, token, opt.limit_mib), flush=True)
        except Exception as e:
            if opt.once:
                raise
            print(type(e).__name__, flush=True)
        if opt.once:
            break
        time.sleep(60)
