import tempfile, contextlib
import hashlib, io, json, os, secrets, shutil, sqlite3, sys, time, base64, re, urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "native"))
from ziokt.content_fabric import Fabric, CHUNK_BYTES
from ziokt.library_formats import IMAGE_EXTENSIONS, TEXT_EXTENSIONS, IGNORED_METADATA
import platform_compat
import zipfile

MB = 1048576
OWNER = "zhicang"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def now():
    return int(time.time())


def valid(condition, message="参数无效"):
    if not condition:
        raise ValueError(message)


def text(v, n=128):
    valid(isinstance(v, str) and 0 < len(v.strip()) <= n)
    return v.strip()


import threading, functools


def serialized(fn):
    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self.lock:
            return fn(self, *args, **kwargs)

    return wrapper


def detect_book_mime(path: Path, title: str = "") -> str:
    ext = Path(title or path.name).suffix.lower()
    try:
        with path.open("rb") as f:
            head = f.read(65536)
    except OSError:
        head = b""
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                nset = set(names)
                if "META-INF/container.xml" in nset:
                    return "application/epub+zip"
                if "mimetype" in nset:
                    try:
                        if zf.read("mimetype")[:64].strip() == b"application/epub+zip":
                            return "application/epub+zip"
                    except Exception:
                        pass
                if ext in {".cbz", ".cbr"}:
                    return "application/vnd.comicbook+zip"
                if ext == ".epub":
                    return "application/epub+zip"
                imgs, txts = 0, 0
                for n in names:
                    if n.endswith("/"):
                        continue
                    base = n.rsplit("/", 1)[-1].lower()
                    if base in IGNORED_METADATA or base.startswith(".") or "__MACOSX" in n:
                        continue
                    sfx = Path(base).suffix
                    if sfx in IMAGE_EXTENSIONS:
                        imgs += 1
                    elif sfx in TEXT_EXTENSIONS:
                        txts += 1
                if imgs and imgs >= txts:
                    return "application/vnd.comicbook+zip"
                if txts:
                    return "application/zip+text"
        except Exception:
            pass
    if ext == ".pdf":
        return "application/pdf"
    if ext == ".epub":
        return "application/epub+zip"
    if ext in {".cbz", ".cbr"}:
        return "application/vnd.comicbook+zip"
    if ext in {".md", ".markdown"}:
        return "text/markdown"
    if ext in {".html", ".htm", ".xhtml"}:
        return "text/html"
    if ext in {".txt", ".text"}:
        return "text/plain"
    if head and b"\x00" not in head:
        low = head.lstrip()[:64].lower()
        if low.startswith((b"<!doctype html", b"<html")):
            return "text/html"
        try:
            sample = head[:16384].decode("utf-8")
            if sample.lstrip().startswith("# "):
                return "text/markdown"
            return "text/plain"
        except UnicodeDecodeError:
            pass
    return "application/octet-stream"


class Library:
    def __init__(self, root):
        self.root = root
        self.lock = threading.RLock()
        self.dir = root / "private"
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = self.dir / "admin.key"
        if not key.exists():
            key.write_text(secrets.token_hex(32), encoding="utf-8")
        self.key = key.read_text(encoding="utf-8").strip()
        self.fabric = Fabric(self.dir / "fabric", quota=None, max_object=sys.maxsize, upload_rate=None, book_rate=None)
        self.files = platform_compat.open_confined_files(self.dir / "ufs")
        self.db = sqlite3.connect(self.dir / "registry.db", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS books(id TEXT PRIMARY KEY,title TEXT,license TEXT,source TEXT,size INTEGER,oid TEXT,checked INTEGER,status TEXT);
        CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,name TEXT UNIQUE,token TEXT,capacity INTEGER,seen INTEGER,paused INTEGER);
        CREATE TABLE IF NOT EXISTS jobs(node TEXT,book TEXT,confirmed INTEGER,PRIMARY KEY(node,book));
        """)
        for partial in (self.dir / "ufs").glob(".ingest-*"):
            if partial.is_file():
                partial.unlink()
        if not self.all("select id from books limit 1"):
            self.add(
                dict(
                    title="知藏 · 保存手册",
                    license="CC0-1.0",
                    source="知藏项目原创",
                    authorized=True,
                    data=base64.b64encode(
                        Path(__file__).with_name("guide.txt").read_bytes()
                    ).decode(),
                )
            )

    @serialized
    def all(self, q, *params):
        return [dict(x) for x in self.db.execute(q, params)]

    def one(self, q, *params):
        rows = self.all(q, *params)
        valid(rows, "未找到记录")
        return rows[0]

    def put(self, h, b):
        self.files.put([h], io.BytesIO(b), len(b))

    @contextlib.contextmanager
    def checked(self, h):
        valid(re.fullmatch("[0-9a-f]{64}", h))
        with self.files.open([h]) as f:
            valid(
                hashlib.file_digest(f, "sha256").hexdigest() == h,
                "UFS 校验失败，请执行修复",
            )
            f.seek(0)
            yield f

    def read(self, h):
        with self.checked(h) as f:
            return f.read()

    def add(self, d):
        b = base64.b64decode(d["data"], validate=True)
        return self.ingest(d, io.BytesIO(b), len(b))

    def ingest(self, d, stream, size):
        valid(d.get("authorized") is True, "请确认保存授权")
        valid(size > 0, "文件为空")
        fields = text(d["title"]), text(d["license"]), text(d["source"], 400)
        with tempfile.NamedTemporaryFile(
            dir=self.dir / "ufs", prefix=".ingest-", delete=False
        ) as tmp:
            path = Path(tmp.name)
        try:
            digest = hashlib.sha256()
            with path.open("wb") as out:
                left = size
                while left:
                    part = stream.read(min(left, MB))
                    valid(part, "文件传输中断")
                    digest.update(part)
                    out.write(part)
                    left -= len(part)
                out.flush()
                os.fsync(out.fileno())
            h = digest.hexdigest()
            valid(not self.all("select id from books where id=?", h), "内容已存在")
            return self.commit_file(path, h, size, *fields)
        finally:
            path.unlink(missing_ok=True)

    @serialized
    def commit_file(self, path, h, size, title, lic, src):
        valid(not self.all("select id from books where id=?", h), "内容已存在")
        f = self.fabric
        u = secrets.token_hex(16)
        mime = detect_book_mime(path, title)
        f.begin(OWNER, u, size, "sha256:" + h, mime=mime, name=title)
        try:
            with path.open("rb") as source, f.store(OWNER) as store:
                for i, b in enumerate(iter(lambda: source.read(CHUNK_BYTES), b"")):
                    store.put(u, i, "sha256:" + sha(b), b)
            oid = f.finish(OWNER, u)["id"]
        except Exception:
            with contextlib.suppress(Exception):
                with f.store(OWNER) as store:
                    store.abort(u)
                    store.gc()
                with f.transaction():
                    f.db.execute(
                        "delete from uploads where id=? and owner=?", (u, OWNER)
                    )
            raise
        f.verify_object(OWNER, oid)
        path.replace(self.dir / "ufs" / h)
        platform_compat.sync_dir_fd(self.files)
        with self.checked(h):
            pass
        f.create_book(
            OWNER,
            dict(
                id=h,
                title=title,
                work_id=h,
                edition_id=h,
                file_id=oid,
                format=mime,
                license=lic,
                provenance=src,
                visibility="private",
            ),
        )
        with self.db:
            self.db.execute(
                "insert into books values(?,?,?,?,?,?,?,?)",
                (h, title, lic, src, size, oid, now(), "ok"),
            )
        erasure_encoded = False
        erasure_reason = "skipped"
        try:
            import elephant
            ecfg = elephant.load_config(self.root)
            if ecfg.get("enabled") and ecfg.get("auto_erasure_on_ingest", True) and size <= int(ecfg.get("auto_erasure_max_bytes", 32 * 1024 * 1024)):
                est_bytes = int(size * ((ecfg["rs_data_shards"] + ecfg["rs_parity_shards"]) / ecfg["rs_data_shards"])) + 65536
                allowed, reason, _ = elephant.check_allocation(self.root, est_bytes)
                if allowed:
                    raw_obj = (self.dir / "ufs" / h).read_bytes()
                    elephant.store_erasure_object(self.root, raw_obj, label=title, distribute=bool(elephant.list_fault_domains(self.root)))
                    erasure_encoded = True
                    erasure_reason = "ok"
                else:
                    erasure_reason = reason
        except Exception as exc:
            erasure_reason = str(exc)[:80]
        return dict(id=h, oid=oid, format=mime, erasure_encoded=erasure_encoded, erasure_status=erasure_reason)

    def close(self):
        with contextlib.suppress(Exception):
            self.db.close()
        with contextlib.suppress(Exception):
            self.fabric.db.close()

    @serialized
    def check(self, h, repair=False):
        r = self.one("select * from books where id=?", h)
        try:
            with self.checked(h):
                pass
            ufs = True
        except (OSError, ValueError):
            ufs = False
        fixed = False
        try:
            obj = self.fabric.object_info(OWNER, r["oid"])
            with self.fabric.store(OWNER) as store, contextlib.ExitStack() as stack:
                buf = (
                    stack.enter_context(tempfile.TemporaryFile(dir=self.dir))
                    if repair and not ufs
                    else None
                )
                digest = hashlib.sha256()
                for chunk in store.stream(obj["reference"]):
                    digest.update(chunk)
                    if buf:
                        buf.write(chunk)
                valid(digest.hexdigest() == h)
                cf = True
                if buf:
                    buf.seek(0)
                    self.files.put([h], buf, r["size"])
                    with self.checked(h):
                        pass
                    ufs = fixed = True
        except OSError as exc:
            if exc.errno == 28:
                raise
            cf = False
        except Exception:
            cf = False
        status = "ok" if cf and ufs else "ufs" if cf else "fabric" if ufs else "both"
        with self.db:
            self.db.execute(
                "update books set checked=?,status=? where id=?", (now(), status, h)
            )
        return dict(id=h, status=status, repaired=fixed)

    @serialized
    def state(self):
        nodes = self.all(
            """select n.id,name,capacity,seen,paused,coalesce(sum(size),0) reserved
            from nodes n left join jobs j on n.id=j.node left join books b on b.id=j.book group by n.id"""
        )
        for n in nodes:
            n["online"] = not n["paused"] and n["seen"] > now() - 180
        return dict(
            books=self.all("select * from books order by rowid desc"),
            nodes=nodes,
            jobs=self.all("select * from jobs"),
            free=shutil.disk_usage(self.dir).free,
        )

    @serialized
    def register(self, d):
        name = text(d["name"], 50)
        cap = d.get("capacity") or 0
        valid(type(cap) == int and cap >= 0, "容量必须为正整数或留空")
        key = secrets.token_hex(32)
        nid = secrets.token_hex(8)
        with self.db:
            self.db.execute(
                "insert into nodes values(?,?,?,?,0,0)",
                (nid, name, sha(key.encode()), cap * MB),
            )
        return dict(id=nid, key=key)

    @serialized
    def node(self, token, d):
        ns = self.all("select * from nodes where token=?", sha(token.encode()))
        if not ns:
            raise PermissionError
        n = ns[0]
        nid = n["id"]
        if n["paused"]:
            return dict(paused=True)
        jobs = self.all(
            "select book,size from jobs join books on book=id where node=?", nid
        )
        if "fetch" in d:
            valid(any(r["book"] == d["fetch"] for r in jobs))
            return dict(data=base64.b64encode(self.read(d["fetch"])).decode())
        report = d.get("verified", [])
        valid(isinstance(report, list))
        report = set(report)
        with self.db:
            self.db.execute("update nodes set seen=? where id=?", (now(), nid))
            for r in jobs:
                self.db.execute(
                    "update jobs set confirmed=? where node=? and book=?",
                    (now() if r["book"] in report else 0, nid, r["book"]),
                )
        return dict(jobs=jobs, capacity=n["capacity"])

    @serialized
    def admin(self, action, d):
        if action in ('stage','proof','inspect'):
            import integrations
            return integrations.action(self,action,d)
        if action=="feed":
            from ziokt.content_feeds import render
            fmt=d.get("format","atom")
            offset=d.get("offset",0)
            data,mime,etag=render(self.fabric,OWNER,"http://127.0.0.1:"+os.getenv("ZIOKT_HOSTED_PORT",os.getenv("ZC_PORT","8791")),source="library",fmt=fmt,offset=offset)
            return dict(content=data.decode(),type=mime,etag=etag)
        if action == "state":
            return self.state()
        if action == "add":
            return self.add(d)
        if action == "findbook":
            q = d.get("q", "")
            valid(isinstance(q, str) and len(q.encode()) <= 256)
            ids = []
            while True:
                batch = self.fabric.search(OWNER, q, limit=100, offset=len(ids))
                ids.extend(r["id"] for r in batch["items"])
                if not batch["items"] or len(batch["items"]) < batch["limit"]:
                    break
            return list(dict.fromkeys(ids))
        if action == "read":
            return dict(data=base64.b64encode(self.read(d["id"])).decode())
        if action == "check":
            return self.check(d["id"], d.get("repair") is True)
        if action == "register":
            return self.register(d)
        n = self.one("select * from nodes where id=?", d["node"])
        nid = n["id"]
        used = self.one(
            "select coalesce(sum(size),0) used from jobs join books on book=id where node=?",
            nid,
        )["used"]
        with self.db:
            if action == "resize":
                cap = d.get("capacity") or 0
                valid(
                    type(cap) == int and (cap == 0 or cap * MB >= used),
                    "容量不得小于已分配量",
                )
                self.db.execute(
                    "update nodes set capacity=? where id=?", (cap * MB, nid)
                )
            elif action == "pause":
                self.db.execute("update nodes set paused=1-paused where id=?", (nid,))
            elif action == "revoke":
                self.db.execute("delete from jobs where node=?", (nid,))
                self.db.execute("delete from nodes where id=?", (nid,))
            elif action == "assign":
                valid(d.get("authorized") is True, "请确认允许向该节点复制")
                book = self.one("select * from books where id=?", d["book"])
                from integrations import decide
                valid(decide(d.get('authorized'),book,n,used),"ANO 未通过授权、校验、在线开关或容量检查")
                self.db.execute("insert into jobs values(?,?,0)", (nid, d["book"]))
            elif action == "remove":
                self.db.execute(
                    "delete from jobs where node=? and book=?", (nid, d["book"])
                )
            else:
                raise ValueError("未知操作")
        return dict(ok=True)


def network(root):
    result = {}
    for port, label in [(8080, "tns"), (8185, "main")]:
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/gateway/status", timeout=1.5
            ) as r:
                d = json.loads(r.read(1024 * 1024))
            result[label] = dict(
                network=d["network"],
                height=d["chain_provenance"]["tip"]["height"],
                pending=d["pending_announcements"],
            )
        except Exception:
            result[label] = None
    try:
        rec = json.loads((root / "discovery.json").read_text(encoding="utf-8"))
        rec["fresh"] = 0 <= now() - rec["issued"] < 7200
        result["discovery"] = rec
    except Exception:
        result["discovery"] = None
    return result
