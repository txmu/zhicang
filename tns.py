"""Pinned two-peer native ETP service discovery on loopback."""

import os, json, time, subprocess, secrets, queue, threading, contextlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import platform_compat

home = Path(os.getenv("ZIOKT_HOSTED_DATA_DIR") or platform_compat.default_data_dir())
binary = platform_compat.find_etp_binary(Path(__file__).parent)


def _readline_timeout(stream, timeout=12):
    q = queue.Queue(maxsize=1)
    def _reader():
        try:
            q.put(stream.readline(131072))
        except Exception as exc:
            q.put(exc)
    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    try:
        item = q.get(timeout=timeout)
    except queue.Empty:
        return None
    if isinstance(item, Exception):
        raise item
    return item


def rpc(proc, method, **params):
    i = secrets.randbits(30)
    proc.stdin.write(
        json.dumps(dict(id=i, method="etp.tns." + method, params=params)).encode()
        + b"\n"
    )
    proc.stdin.flush()
    line = _readline_timeout(proc.stdout, 12)
    if not line:
        raise TimeoutError(method)
    d = json.loads(line)
    if d["id"] != i or not d["ok"]:
        raise RuntimeError(str(d.get("error", "native error"))[:120])
    return d["result"]


def discover():
    platform_compat.set_private_umask()
    global binary
    if binary is None:
        raise RuntimeError(f"native ETP binary unavailable for {platform_compat.SYSTEM}/{platform_compat.platform.machine()}")
    if not platform_compat.IS_WINDOWS and not os.access(binary,os.X_OK):
        from identity import verify_release,sha
        import shutil
        verify_release()
        copy=home/"etp-gateway"
        shutil.copyfile(binary,copy)
        if sha(copy)!=sha(binary):raise ValueError("gateway copy digest")
        copy.chmod(0o700);binary=copy
    directory = home / "etp"
    directory.mkdir(exist_ok=True)
    paths = [directory / f"{i}.json" for i in range(2)]
    addrs = ["127.0.0.1:28791", "127.0.0.1:28792"]
    if not any(p.exists() for p in paths):
        keys = [X25519PrivateKey.generate() for i in paths]
        for i, p in enumerate(paths):
            other = addrs[1 - i]
            p.write_text(
                json.dumps(
                    dict(
                        bind=addrs[i],
                        private_key=keys[i].private_bytes_raw().hex(),
                        transport="udp",
                        peers={
                            other: keys[1 - i].public_key().public_bytes_raw().hex()
                        },
                        flavor="auto",
                        tns=dict(
                            storage_root=str(directory / str(i)),
                            author_key=secrets.token_hex(32),
                            peers=[other],
                        ),
                    )
                ),
                encoding="utf-8",
            )
    target = next(iter(json.loads(paths[1].read_text(encoding="utf-8"))["peers"].values()))
    name = "zhicang.etp"
    descriptor = dict(
        service="zhicang",
        version="1.3.0",
        endpoint="http://127.0.0.1:"+os.getenv("ZIOKT_HOSTED_PORT",os.getenv("ZC_PORT","8791")),
        issued=int(time.time()),
    )
    with contextlib.ExitStack() as stack:
        a, b = [
            stack.enter_context(
                subprocess.Popen(
                    [binary, p], stdin=subprocess.PIPE, stdout=subprocess.PIPE
                )
            )
            for p in paths
        ]
        try:
            time.sleep(0.6)
            rpc(
                a,
                "register",
                name=name,
                target=target,
                metadata_hex=json.dumps(descriptor).encode().hex(),
            )
            for _ in range(6):
                time.sleep(0.5)
                record = rpc(b, "resolve", name=name)
                if (
                    bytes(record["target_id"]).hex() == target
                    and json.loads(bytes(record["metadata"])) == descriptor
                ):
                    break
            else:
                raise RuntimeError("peer mismatch")
            out = home / "discovery.tmp"
            out.write_text(
                json.dumps(
                    dict(
                        **descriptor,
                        name=name,
                        target=target,
                        scope="loopback",
                        verified=True,
                    )
                ),
                encoding="utf-8",
            )
            out.replace(home / "discovery.json")
            print("ETP peer resolved", name)
        finally:
            for proc in (a, b):
                proc.stdin.close()


if __name__ == "__main__":
    discover()
