import contribution, bt_policy, attest, swarmholler, elephant, explorer, preservation, platform_compat
import privacy, governance, chain_node, ziokt_instance, migrator, i18n, reader_hub
import datetime as dt, json, sys, os, shutil, time, urllib.request, math
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

HOSTED=bool(os.getenv("ZIOKT_HOSTED_PORT"))
PORT=int(os.getenv("ZIOKT_HOSTED_PORT",os.getenv("ZC_PORT","8791")))
BASE=os.getenv("CP_BASE_PATH","") if HOSTED else ""
root=(Path(os.environ['ZIOKT_HOSTED_DATA_DIR']) if HOSTED else platform_compat.default_data_dir()).resolve()
db = root / "snapshot.json"
url = "https://saveanna.org/data/swarm_triage.json"
keys = ["dead", "critical", "endangered", "healthy"]


def encode(data):
    return (
        json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        .replace("<", r"\u003c")
        .encode()
    )


def load():
    return json.loads(peer_catalog())


def update(raw):
    d = json.loads(raw)
    s = d["stats"]
    t = dt.datetime.fromisoformat(s["scrape_time"])
    if not t.tzinfo or t > dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=10):
        raise ValueError("clock")
    rows = []
    counts = [0] * 4
    seen = set()
    for x in d["rows"]:
        n = x["live_seeders"]
        prev = x.get("prev_seeders")
        size = x["data_size_gb"]
        if (
            type(n) != int
            or n < 0
            or (prev != None and type(prev) != int)
            or not math.isfinite(size)
            or size < 0
        ):
            raise ValueError("row")
        i = 0 if not n else 1 if n <= 2 else 2 if n <= 5 else 3
        if x["danger"] != keys[i] or x["btih"] in seen:
            raise ValueError("classification or duplicate")
        seen.add(x["btih"])
        counts[i] += 1
        rows.append(
            [str(x["name"]), str(x["source"]), size, n, prev, i, int(x["is_metadata"])]
        )
    if not rows or len(rows) != s["total"] or counts != [s[k] for k in keys]:
        raise ValueError("incomplete")
    stats = {
        k: s[k]
        for k in keys + [k + "_tb" for k in keys] + ["scrape_time", "total", "total_tb"]
    }
    hist = load()["history"] if db.exists() else []
    if hist:
        last = dt.datetime.fromisoformat(hist[-1]["scrape_time"])
        if t < last:
            raise ValueError("older snapshot")
        if t == last:
            return
    hist.append(stats)
    buf = encode(dict(stats=stats, history=hist, rows=rows))
    tmp = db.with_suffix(".new")
    try:
        with tmp.open("wb") as f:
            f.write(buf)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(db)
    finally:
        tmp.unlink(missing_ok=True)


def mesh_status():
    name=os.getenv('ZC_CHAIN','SaveAnna')
    try:
        state=json.loads(Path(os.getenv('ZC_MESH_REPORT',root/'swarm'/name/'status.json')).read_bytes())
        result={k:state[k] for k in ('height','block','tx','chain','sha256','records','btih','size','time','updated','dht','seeding','verified','received','uploaded')}
        for opt_k in ('reannounced','policy','history_seeding','history_tracked'):
            if opt_k in state:result[opt_k]=state[opt_k]
        return result
    except (ValueError,OSError,KeyError,TypeError):return None

def current_bt_policy():
    try:
        return bt_policy.public_summary(bt_policy.load(data_dir=root))
    except (ValueError,OSError,TypeError):
        return bt_policy.public_summary(bt_policy.env_defaults())

def current_attestations():
    try:
        base = lib.dir if 'lib' in globals() else root / 'private'
        return attest.summarize(base)
    except (ValueError,OSError,TypeError):
        return {'schema':attest.DOMAIN,'status':'unverified','witness_count':0,'active_observations':0,'verified_count':0,'failed_count':0,'self_report_count':0,'ttl_seconds':attest.DEFAULT_TTL,'targets':[]}

def peer_catalog():
    """Only use a newer snapshot whose exact bytes match the chain commitment."""
    local=db.read_bytes()
    if os.getenv('ZC_NODE')!='1':return local
    try:
        import hashlib
        mesh=mesh_status()
        if not mesh or not mesh['verified']:return local
        base=json.loads(local)
        if mesh['time']<=base['stats']['scrape_time']:return local
        data=(root/'swarm'/mesh['chain']/(mesh['sha256']+'.json')).read_bytes()
        if hashlib.sha256(data).hexdigest()!=mesh['sha256']:return local
        candidate=json.loads(data)
        if candidate['stats']['scrape_time']!=mesh['time'] or len(candidate['rows'])!=mesh['records']:return local
        return encode(dict(stats=candidate['stats'],rows=candidate['rows'],history=base['history']))
    except (KeyError,OSError,ValueError,TypeError):return local

def page():
    return (
        Path(__file__)
        .with_name("index.html")
        .read_bytes()
        .replace(b"__MESH__",encode(mesh_status()))
        .replace(b"__ATTEST__",encode(current_attestations()))
        .replace(b"__POLICY__",encode(current_bt_policy()))
        .replace(b"__CONTRIBUTION__",encode(contribution.stats(lib.dir)))
        .replace(b"__SNAPSHOT__", peer_catalog())
    )


def export_public(path,report=None,mesh=None):
    template = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
    a = template.index('<section class="panel" id="live"')
    b = template.index("</script>", a) + len("</script>")
    html = (template[:a] + template[b:]).replace("location.protocol==='file:'", "true")
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_bytes(html.encode().replace(b"__MESH__",encode(mesh)).replace(b"__ATTEST__",encode(current_attestations())).replace(b"__POLICY__",encode(current_bt_policy())).replace(b"__CONTRIBUTION__",encode(report)).replace(b"__SNAPSHOT__", db.read_bytes()))
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


class Server(BaseHTTPRequestHandler):
    def allowed(self):
        hosts = [f"127.0.0.1:{PORT}", f"localhost:{PORT}"]
        if HOSTED and os.getenv("ZIOKT_HOSTED_PUBLIC_HOST"):hosts.append(os.environ["ZIOKT_HOSTED_PUBLIC_HOST"])
        return self.headers.get("Host") in hosts and self.headers.get("Origin") in [
            None
        ] + ["http://" + h for h in hosts]

    def reply(self, obj, code=200):
        data = encode(obj)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def download(self, h, offset=0):
        from urllib.parse import quote

        row = lib.one("select title,size from books where id=?", h)
        library.valid(type(offset) == int and 0 <= offset <= row["size"])
        with lib.checked(h) as source:
            source.seek(offset)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header(
                "Content-Disposition",
                "attachment; filename*=UTF-8''" + quote(row["title"], safe=""),
            )
            self.send_header("Content-Length", str(row["size"] - offset))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            shutil.copyfileobj(source, self.wfile, 1048576)

    def routed(self):
        return HOSTED and (bool(self.headers.get("X-Ziokt-Hosted-Domain")) or bool(self.headers.get("X-Forwarded-Host")) or (BASE and self.path.startswith(BASE+"/")) or self.headers.get("Host")==os.getenv("ZIOKT_HOSTED_PUBLIC_HOST","!"))

    def do_POST(self):
        if self.routed():return self.send_error(403)
        import secrets, sqlite3, urllib.parse

        try:
            if not self.allowed():
                raise PermissionError
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or self.headers.get("Transfer-Encoding"):
                raise ValueError("需要有效请求长度")
            action = self.path.removeprefix("/api/")
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            mime = self.headers.get_content_type()
            if action == "download" and mime == "application/x-www-form-urlencoded":
                fields = urllib.parse.parse_qs(self.rfile.read(n).decode())
                if not secrets.compare_digest(fields["key"][0], lib.key):
                    raise PermissionError
                return self.download(fields["id"][0])
            if action == "migrate-bundle" and mime == "application/x-www-form-urlencoded":
                fields = urllib.parse.parse_qs(self.rfile.read(n).decode())
                if not secrets.compare_digest(fields["key"][0], lib.key):
                    raise PermissionError
                raw_zip = migrator.export_instance_bundle(root, lib)
                fname = f"zhicang-migration-{int(time.time())}.zcmigrate.zip"
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(raw_zip)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(raw_zip)
                return
            if action == "bagit" and mime == "application/x-www-form-urlencoded":
                fields = urllib.parse.parse_qs(self.rfile.read(n).decode())
                if not secrets.compare_digest(fields["key"][0], lib.key):
                    raise PermissionError
                raw_zip, filename = preservation.export_bagit_zip(lib, fields["id"][0], version=identity.VERSION)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Content-Length", str(len(raw_zip)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(raw_zip)
                return
            if action in ("agent", "replica"):
                if not lib.all(
                    "select id from nodes where token=?", library.sha(token.encode())
                ):
                    raise PermissionError
            elif action not in ("ask", "search", "swarmholler") and not secrets.compare_digest(
                token, lib.key
            ):
                raise PermissionError
            if action == "upload" and mime == "application/octet-stream":
                meta = json.loads(urllib.parse.unquote(self.headers["X-ZC-Meta"]))
                if not isinstance(meta, dict):
                    raise ValueError
                return self.reply(lib.ingest(meta, self.rfile, n))
            if action == "bagit-verify" and mime == "application/octet-stream":
                if n > 64 * 1024 * 1024:
                    raise ValueError("BagIt 校验包超过 64 MiB 限制")
                return self.reply(preservation.verify_bagit_zip(self.rfile.read(n)))
            if action == "elephant-put" and mime == "application/octet-stream":
                return self.reply(elephant.put_shard(root, self.rfile.read(n)))
            if action == "reader-raw" and mime == "application/json":
                d_raw = json.loads(self.rfile.read(n))
                row = lib.one("select title, size from books where id=?", d_raw["id"])
                with lib.checked(d_raw["id"]) as source:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Length", str(row["size"]))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "SAMEORIGIN")
                    self.send_header("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data: blob:; style-src 'unsafe-inline'")
                    self.end_headers()
                    shutil.copyfileobj(source, self.wfile, 1048576)
                return
            if mime != "application/json":
                raise PermissionError
            d = json.loads(self.rfile.read(n))
            if action == "replica":
                h = d["book"]
                if not lib.all(
                    "select 1 from jobs join nodes on node=id where token=? and paused=0 and book=?",
                    library.sha(token.encode()),
                    h,
                ):
                    raise PermissionError
                return self.download(h, d.get("offset", 0))
            if not isinstance(d, dict):
                raise ValueError
            if action == "swarmholler":
                return self.reply(
                    swarmholler.search(
                        root,
                        load(),
                        query=d.get("q", ""),
                        source=d.get("source", ""),
                        level=d.get("level"),
                        is_metadata=d.get("is_metadata"),
                        min_gb=d.get("min_gb"),
                        max_gb=d.get("max_gb"),
                        sort=d.get("sort", "relevance"),
                        limit=d.get("limit", 50),
                        offset=d.get("offset", 0),
                    )
                )
            if action == "scrub":
                return self.reply(preservation.scrub(lib, repair=d.get("repair") is True))
            if action == "elephant-shards":
                op = d.get("op", "list")
                if op == "list":
                    return self.reply({"shards": elephant.list_shards(root, limit=d.get("limit", 200))})
                if op == "verify":
                    return self.reply(elephant.verify_shard(root, d["sha256"], offset=d.get("offset", 0), length=d.get("length")))
                if op == "delete":
                    return self.reply(elephant.delete_shard(root, d["sha256"]))
                raise ValueError("unsupported shard op")
            if action == "challenge":
                op = d.get("op", "create")
                key_bytes = (lib.dir / "instance.key").read_bytes()
                if op == "create":
                    return self.reply(attest.create_challenge(
                        key_bytes,
                        d.get("chain", os.getenv("ZC_CHAIN", "SaveAnna")),
                        d["sha256"],
                        int(d.get("byte_offset", 0)),
                        int(d.get("byte_length", 1024)),
                        ttl=int(d.get("ttl", 300)),
                    ))
                if op == "answer":
                    ch = d["challenge"]
                    sha = ch["payload"]["sha256"]
                    raw = None
                    try:
                        raw = lib.read(sha)
                    except Exception:
                        try:
                            raw = elephant.get_shard(root, sha)
                        except Exception:
                            cand = root / "swarm" / ch["payload"]["chain"] / (sha + ".json")
                            if cand.is_file() and not cand.is_symlink():
                                raw = cand.read_bytes()
                    if raw is None:
                        raise ValueError("本机未找到对应摘要的数据")
                    return self.reply(attest.answer_challenge(key_bytes, ch, raw))
                if op == "verify":
                    ch = d["challenge"]
                    resp = d["response"]
                    sha = ch["payload"]["sha256"]
                    raw = None
                    try:
                        raw = lib.read(sha)
                    except Exception:
                        try:
                            raw = elephant.get_shard(root, sha)
                        except Exception:
                            cand = root / "swarm" / ch["payload"]["chain"] / (sha + ".json")
                            if cand.is_file() and not cand.is_symlink():
                                raw = cand.read_bytes()
                    if raw is None:
                        raise ValueError("本机缺少基准数据以核对挑战响应")
                    return self.reply(attest.verify_challenge_response(ch, resp, raw))
                raise ValueError("unsupported challenge op")
            if action == "privacy":
                if not d:
                    return self.reply(privacy.status(root))
                op = d.get("op", "")
                if op == "bridge_start":
                    return self.reply(privacy.start_multihop_bridge(data_dir=root, host="127.0.0.1", port=int(d.get("port", 0))))
                if op == "bridge_stop":
                    return self.reply(privacy.stop_multihop_bridge())
                if op == "relay_start":
                    return self.reply(privacy.start_multihop_relay(data_dir=root, force=bool(d.get("force", False))))
                if op == "relay_stop":
                    return self.reply(privacy.stop_multihop_relay(data_dir=root))
                if op == "relay_sync":
                    return self.reply(privacy.sync_multihop_directory(data_dir=root))
                if op == "peer_card":
                    return self.reply(privacy.export_multihop_peer_card(data_dir=root, label=d.get("label", "")))
                if op == "join_peer":
                    return self.reply(privacy.join_multihop_peer(root, d["peer_card"], auto_restart=bool(d.get("auto_restart", True))))
                if op == "join_mesh":
                    return self.reply(privacy.join_community_mesh(
                        root,
                        d["policy"],
                        d["owner"],
                        ca_pems=d.get("ca_pems", ()),
                        bootstrap_peers=d.get("bootstrap_peers", ()),
                        allowed_networks=d.get("allowed_networks"),
                        extra_targets=d.get("extra_targets"),
                        trusted_clients=d.get("trusted_clients", ()),
                        auto_restart=bool(d.get("auto_restart", True)),
                    ))
                st = privacy.save(d, data_dir=root)
                if not HOSTED:
                    cfg_now = st["config"]
                    if cfg_now["mode"] == "ziokt_multihop" and cfg_now.get("multihop_participate_as_relay", True):
                        try:
                            privacy.start_multihop_relay(data_dir=root, cfg=cfg_now)
                        except Exception:
                            pass
                    else:
                        try:
                            privacy.stop_multihop_relay(data_dir=root)
                        except Exception:
                            pass
                    st = privacy.status(root)
                return self.reply(st)
            if action == "i18n":
                op = d.get("op", "")
                if op == "install_pack":
                    return self.reply(i18n.install_pack(root, d["pack"]))
                if op == "remove_pack":
                    return self.reply(i18n.remove_pack(root, d["locale"]))
                if op == "list" or (not op and "locale" not in d):
                    return self.reply(i18n.bundle(root))
                return self.reply(i18n.save_locale(root, d["locale"]))
            if action == "reader":
                op = d.get("op", "books")
                if op == "books":
                    return self.reply(reader_hub.list_books(lib, query=d.get("q", ""), locale=d.get("locale", "")))
                if op == "manifest":
                    return self.reply(reader_hub.read_manifest(lib, d["id"], offset=int(d.get("offset", 0)), limit=int(d.get("limit", 128))))
                if op == "chapter":
                    return self.reply(reader_hub.read_chapter(lib, d["id"], chapter=int(d.get("chapter", 0)), offset=int(d.get("offset", 0)), limit=int(d.get("limit", 12000)), fragment=d.get("fragment", "")))
                if op == "cover":
                    return self.reply(reader_hub.read_cover(lib, d["id"]))
                if op == "progress":
                    return self.reply(reader_hub.save_progress(lib, d["id"], chapter=int(d.get("chapter", 0)), offset=int(d.get("offset", 0)), total_chapters=int(d.get("total_chapters", 1))))
                if op == "annotations":
                    return self.reply(reader_hub.list_annotations(lib, d["id"]))
                if op == "bookmark_save":
                    return self.reply(reader_hub.save_bookmark(lib, d["id"], chapter=int(d.get("chapter", 0)), offset=int(d.get("offset", 0)), label=d.get("label", ""), quote=d.get("quote", ""), item_id=d.get("item_id", ""), revision=int(d.get("revision", 0))))
                if op == "note_save":
                    return self.reply(reader_hub.save_note(lib, d["id"], d["text"], chapter=int(d.get("chapter", 0)), offset=int(d.get("offset", 0)), quote=d.get("quote", ""), item_id=d.get("item_id", ""), revision=int(d.get("revision", 0))))
                if op == "annotation_delete":
                    return self.reply(reader_hub.delete_annotation(lib, d["kind"], d["item_id"], revision=d.get("revision")))
                if op == "collections":
                    return self.reply(reader_hub.list_collections(lib))
                if op == "collection_manage":
                    return self.reply(reader_hub.manage_collection(lib, d["action"], collection_id=d.get("collection_id", ""), name=d.get("name", ""), book_id=d.get("book_id", ""), revision=d.get("revision")))
                if op == "localize_book":
                    return self.reply(reader_hub.set_book_localized_metadata(lib, d["id"], d["localized_metadata"], primary_language=d.get("language", "")))
                if op == "set_visibility":
                    return self.reply(reader_hub.set_book_visibility(lib, d["id"], d["visibility"]))
                raise ValueError("unsupported reader op")
            if action == "news":
                op = d.get("op", "groups")
                if op == "groups":
                    return self.reply(reader_hub.list_groups(lib))
                if op == "create_group":
                    return self.reply(reader_hub.create_group(lib, d["name"], description=d.get("description", ""), posting=d.get("posting", "members")))
                if op == "articles":
                    return self.reply(reader_hub.list_articles(lib, d["group"], low=int(d.get("low", 1)), limit=int(d.get("limit", 100))))
                if op == "article":
                    return self.reply(reader_hub.get_article(lib, d["id"], mark_read=bool(d.get("mark_read", True))))
                if op == "post":
                    return self.reply(reader_hub.post_article(lib, d["groups"], d["subject"], d["body"], sender=d.get("sender", ""), references=d.get("references"), attach_book_ids=d.get("attach_book_ids")))
                if op == "mark_read":
                    return self.reply(reader_hub.mark_article_read(lib, d["id"], is_read=bool(d.get("is_read", True))))
                if op == "search":
                    return self.reply(reader_hub.search_articles(lib, d.get("q", ""), limit=int(d.get("limit", 50))))
                if op == "peers":
                    return self.reply(reader_hub.list_news_peers(lib, root))
                if op == "peer_add":
                    return self.reply(reader_hub.register_news_peer(lib, root, d["public_key"], groups=d.get("groups"), url=d.get("url", ""), label=d.get("label", "")))
                if op == "peer_remove":
                    return self.reply(reader_hub.remove_news_peer(lib, root, d["public_key"]))
                if op == "sync_import":
                    return self.reply(reader_hub.import_news_events(lib, root, d["events"], peer_pubkey=d.get("peer_pubkey", ""), new_cursor=d.get("cursor")))
                if op == "sync_pull":
                    return self.reply(reader_hub.sync_news_from_peer(lib, root, d["target"], max_rounds=int(d.get("max_rounds", 10))))
                if op == "nntp_start":
                    return self.reply(reader_hub.start_nntp_server(lib, host="127.0.0.1", port=int(d.get("port", 8119))))
                if op == "nntp_stop":
                    reader_hub.stop_nntp_server()
                    return self.reply(reader_hub.nntp_status())
                raise ValueError("unsupported news op")
            if action == "feeds":
                op = d.get("op", "directory")
                if op == "directory":
                    return self.reply(reader_hub.feed_directory(lib, f"http://127.0.0.1:{PORT}", root))
                if op == "subscribe":
                    return self.reply(reader_hub.subscribe_feed(root, d["url"], title=d.get("title", "")))
                if op == "unsubscribe":
                    return self.reply(reader_hub.unsubscribe_feed(root, d["id"]))
                if op == "pull":
                    return self.reply(reader_hub.pull_subscription(root, d["target"]))
                raise ValueError("unsupported feeds op")
            if action == "governance":
                op = d.get("op", "status")
                if op == "status":
                    return self.reply(governance.status(root))
                if op == "propose":
                    prop = governance.create_proposal(
                        root,
                        d["action"],
                        target_key=d.get("target_key", ""),
                        label=d.get("label", ""),
                        stake=int(d.get("stake", 100)),
                        new_quorum=int(d["new_quorum"]) if d.get("new_quorum") is not None else None,
                    )
                    if prop.get("status") == "enacted":
                        try:
                            chain_node.anchor_governance(root, prop["payload"])
                        except Exception:
                            pass
                    return self.reply(prop)
                if op == "submit":
                    return self.reply(governance.submit_proposal(root, d["envelope"]))
                if op == "vote":
                    prop = governance.vote_proposal(
                        root,
                        d["proposal_id"],
                        approve=bool(d.get("approve", True)),
                        vote_envelope=d.get("vote_envelope"),
                    )
                    if prop.get("status") == "enacted":
                        try:
                            chain_node.anchor_governance(root, prop["payload"])
                        except Exception:
                            pass
                    return self.reply(prop)
                if op == "apply_genesis":
                    return self.reply(governance.apply_federation_genesis(root, d["genesis"]))
                raise ValueError("unsupported governance op")
            if action == "chain-anchor":
                return self.reply(chain_node.anchor_catalog(root, load()))
            if action == "chain-attest":
                return self.reply(chain_node.attest_block(root, d["block_hash"], chain=d.get("chain")))
            if action == "chain-sync":
                if "peer_url" in d:
                    return self.reply(chain_node.sync_from_peer(root, d["peer_url"], chain=d.get("chain")))
                return self.reply(chain_node.import_blocks(root, d["bundle"], chain=d.get("chain")))
            if action == "cbb":
                op = d.get("op", "post")
                if op == "post":
                    return self.reply(ziokt_instance.cbb_post(root, d["topic"], d["message"]))
                if op == "import":
                    return self.reply(ziokt_instance.cbb_import(root, d["envelope"]))
                if op == "register_peer":
                    return self.reply(ziokt_instance.register_tns_peer(root, d["name"], d["endpoint"], transport=d.get("transport", "tor_onion")))
                raise ValueError("unsupported cbb op")
            if action == "elephant-erasure":
                op = d.get("op", "list")
                if op == "list":
                    return self.reply({"stripes": elephant.list_stripes(root)})
                if op == "encode_book":
                    bid = d["book_id"]
                    row = lib.one("select title from books where id=?", bid)
                    raw = lib.read(bid)
                    return self.reply(elephant.store_erasure_object(root, raw, label=row["title"], k=d.get("k"), m=d.get("m"), distribute=bool(d.get("distribute", False))))
                if op == "distribute":
                    return self.reply(elephant.distribute_erasure_object(root, d["object_sha256"], prune_non_assigned_local=bool(d.get("prune_non_assigned_local", False))))
                if op == "domains":
                    return self.reply({"domains": elephant.list_fault_domains(root)})
                if op == "domain_add":
                    return self.reply(elephant.register_fault_domain(root, d["id"], d["fault_domain"], d["endpoint"], kind=d.get("kind", "http_peer"), token=d.get("token", ""), capacity_bytes=int(d.get("capacity_bytes", 0))))
                if op == "domain_remove":
                    return self.reply(elephant.remove_fault_domain(root, d["id"]))
                if op == "recover_book":
                    _, info = elephant.recover_erasure_object(root, d["object_sha256"], repair=bool(d.get("repair", True)), fetch_remote=bool(d.get("fetch_remote", True)))
                    return self.reply(info)
                if op == "repair_all":
                    return self.reply(elephant.audit_and_repair_stripes(root, repair=bool(d.get("repair", True))))
                raise ValueError("unsupported erasure op")
            if action == "migrate":
                op = d.get("op", "")
                encode_rs = bool(d.get("encode_rs", False))
                if op == "folder":
                    return self.reply(migrator.import_folder(lib, root, d["path"], license_str=d.get("license", "User-Authorized Archive"), recursive=bool(d.get("recursive", True)), max_files=int(d.get("max_files", 200)), encode_rs=encode_rs))
                if op == "calibre":
                    return self.reply(migrator.import_calibre(lib, root, d["path"], max_books=int(d.get("max_books", 200)), encode_rs=encode_rs))
                if op == "zotero":
                    return self.reply(migrator.import_zotero(lib, root, d["path"], max_items=int(d.get("max_items", 200)), encode_rs=encode_rs))
                if op == "qbittorrent":
                    return self.reply(migrator.scan_qbittorrent_torrents(d["path"], limit=int(d.get("limit", 200))))
                if op == "bagit_import":
                    return self.reply(migrator.import_bagit(lib, root, d["path"], encode_rs=encode_rs))
                if op == "opds_fetch":
                    return self.reply(migrator.fetch_opds_feed(root, d["url"]))
                if op == "export_calibre":
                    return self.reply(migrator.export_calibre_dir(lib, d["dest_dir"], book_ids=d.get("book_ids")))
                if op == "export_bibtex":
                    return self.reply({"bibtex": migrator.export_bibtex(lib, book_ids=d.get("book_ids"))})
                if op == "export_bundle":
                    return self.reply(migrator.export_instance_bundle(root, lib, dest_zip=d["dest_zip"]))
                if op == "import_bundle":
                    return self.reply(migrator.import_instance_bundle(root, lib, d["path"], restore_configs=bool(d.get("restore_configs", True)), encode_rs=encode_rs))
                raise ValueError("unsupported migrate op")
            if action == "elephant":
                if "check_bytes" in d:
                    allowed, reason, st = elephant.check_allocation(root, int(d["check_bytes"]))
                    return self.reply({"allowed": allowed, "reason": reason, "status": st})
                return self.reply(elephant.save_config(root, d))
            if action == "bt-policy":
                if not d:
                    return self.reply(current_bt_policy())
                saved = bt_policy.save(d, data_dir=root)
                return self.reply(bt_policy.public_summary(saved))
            if action == "attest":
                envelope = d.get("envelope", d)
                return self.reply(attest.record(lib.dir, envelope))
            if action == "attest-local":
                mesh = mesh_status()
                if not mesh or not mesh.get("verified"):
                    raise ValueError("当前无已校验的链上目录快照")
                env = attest.create_observation(
                    (lib.dir / "instance.key").read_bytes(),
                    mesh["chain"],
                    mesh["sha256"],
                    mesh["btih"],
                    mesh["size"],
                    mesh["size"],
                    verified=True,
                    subject_key=d.get("subject_key", ""),
                )
                return self.reply(dict(envelope=env, summary=attest.record(lib.dir, env)))
            if action in ("bulletin","messages"):
                if os.getenv('ZC_NODE')!='1':raise ValueError('本机未绑定社区节点')
                import subprocess,contextlib
                if action=='bulletin':
                    message=library.text(d['message'],4096)
                    result=subprocess.run(['bash',str(Path(__file__).with_name('corium.sh')),'post',message],timeout=90)
                    return self.reply({'result':'已提交本地公告，送达以对端为准' if not result.returncode else '传播未确认，请刷新本地消息'})
                path=root/'corium/var/lib/corix/networks'/os.getenv('ZC_CHAIN','SaveAnna')/'forum/forum.db'
                with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as c:
                    return self.reply([dict(author=a,time=t,text=m) for a,t,m in c.execute("select author_id,timestamp,message from cbb_messages where message like 'Zhicang/1 %' and expires_at>unixepoch() order by timestamp desc")])
            if action in ("ask", "search"):
                q = library.text(d["q"], 220)
                if action == "ask":
                    return self.reply(ask(q, load(), lambda: library.network(root)))
                return self.reply(
                    [
                        dict(name=r[0], source=r[1], gb=r[2], seeders=r[3])
                        for r in load()["rows"]
                        if q.lower() in (r[0] + " " + r[1]).lower()
                    ]
                )
            return self.reply(
                lib.node(token, d) if action == "agent" else lib.admin(action, d)
            )
        except (BrokenPipeError, ConnectionResetError):
            return
        except privacy.PrivacyBlockedError as e:
            self.reply({"error": str(e), "code": "PRIVACY_BLOCKED"}, 403)
        except PermissionError as e:
            if getattr(e, "errno", None) is not None:
                self.reply({"error": "文件系统权限不足，请检查服务目录权限"}, 500)
            else:
                self.reply({"error": "密钥无效或无权限"}, 403)
        except (OSError, sqlite3.OperationalError) as e:
            if (
                getattr(e, "errno", None) == 28
                or getattr(e, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL
            ):
                self.reply({"error": "存储设备空间不足，未确认入库，请检查后重试"}, 507)
            else:
                self.reply({"error": "存储操作失败"}, 500)
        except sqlite3.IntegrityError:
            self.reply({"error": "节点或任务重复"}, 409)
        except (ValueError, KeyError, TypeError, OverflowError) as e:
            self.reply({"error": str(e)[:120] or "参数错误"}, 400)
        except Exception:
            import traceback

            traceback.print_exc()
            self.reply({"error": "操作失败，请查看服务日志"}, 500)

    def do_GET(self):
        if not self.allowed():
            return self.send_error(403)
        remote=self.routed()
        if BASE and self.path.startswith(BASE+"/"):self.path=self.path[len(BASE):]
        if self.path in ("/api/health","/health"):self.path="/health"
        clean_p = self.path.split("?")[0]
        if remote and clean_p not in ("/","/health","/opds","/api/identity","/api/stats","/api/history","/api/catalog","/api/mesh","/api/contribution","/api/attestations","/api/bt-policy","/api/swarmholler","/api/platform","/api/privacy","/api/governance","/api/i18n","/api/i18n/template"):
            return self.send_error(404)
        if clean_p == "/api/i18n":
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            return self.reply(i18n.bundle(None if remote else root, locale=qs.get("lang", [""])[0], accept_language=self.headers.get("Accept-Language", "")))
        if clean_p == "/api/i18n/template":
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            tpl = i18n.export_template(base_locale=qs.get("base", ["en"])[0], data_dir=None if remote else root)
            raw_tpl = (json.dumps(tpl, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="zhicang-locale-template.json"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw_tpl)))
            self.end_headers()
            self.wfile.write(raw_tpl)
            return
        if self.path=="/api/platform":return self.reply(platform_compat.capabilities(Path(__file__).resolve().parent))
        if self.path=="/api/privacy":
            st = privacy.status(root)
            return self.reply(privacy.public_summary(st) if remote else st)
        if self.path=="/api/governance":return self.reply(governance.status(root))
        if self.path=="/api/ziokt-instance":return self.reply(ziokt_instance.status(root, lib=lib))
        if self.path=="/api/ecosystem":return self.reply(migrator.ecosystem_tools())
        if self.path=="/api/cbb":return self.reply({"messages": ziokt_instance.cbb_list(root)})
        if self.path=="/api/elephant/stripes":return self.reply({"stripes": elephant.list_stripes(root)})
        if clean_p.startswith("/api/elephant-shard/"):
            import secrets as _sec
            auth = self.headers.get("Authorization", "")
            tok = auth[7:] if auth.startswith("Bearer ") else ""
            if not (tok and _sec.compare_digest(tok, lib.key)):
                return self.send_error(403)
            sh_id = clean_p.rsplit("/", 1)[1]
            try:
                raw_sh = elephant.get_shard(root, sh_id)
            except (FileNotFoundError, ValueError):
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw_sh)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw_sh)
            return
        if self.path=="/api/chain/status":return self.reply(chain_node.status(root))
        if self.path=="/api/chain/forks":return self.reply(chain_node.list_forks_and_equivocations(root))
        if clean_p=="/api/chain/export":
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            return self.reply(chain_node.export_blocks(root, from_height=int(qs.get("from_height", ["0"])[0]), limit=int(qs.get("limit", ["50"])[0]), chain=qs.get("chain", [None])[0], include_forks=qs.get("include_forks", ["0"])[0] == "1"))
        if self.path=="/api/mesh":return self.reply(mesh_status() or {})
        if self.path=="/api/bt-policy":return self.reply(current_bt_policy())
        if self.path=="/api/attestations":return self.reply(current_attestations())
        if self.path=="/api/preservation":return self.reply(preservation.public_scrub_summary(lib.dir))
        if self.path=="/api/swarmholler":return self.reply(swarmholler.status(root,load()))
        if self.path=="/api/elephant":return self.reply(elephant.status(root))
        if self.path=="/metrics":
            body = preservation.render_metrics(
                snapshot=load(),
                mesh=mesh_status(),
                contrib=contribution.stats(lib.dir),
                attest_summary=current_attestations(),
                elephant_status=elephant.status(root),
                scrub_report=preservation.last_scrub(lib.dir),
                free_bytes=shutil.disk_usage(root).free,
                version=identity.VERSION,
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if clean_p == "/opds":
            from urllib.parse import urlsplit, parse_qs
            try:
                qs = parse_qs(urlsplit(self.path).query)
                base_url = f"http://{self.headers.get('Host', f'127.0.0.1:{PORT}')}"
                body = preservation.render_opds(
                    load(),
                    base_url,
                    query=qs.get("q", [""])[0],
                    level=qs.get("level", [None])[0],
                    is_metadata=qs.get("is_metadata", [None])[0],
                    page=int(qs.get("page", ["0"])[0]),
                    page_size=int(qs.get("limit", ["50"])[0]),
                )
            except (ValueError, KeyError, TypeError):
                return self.reply({"error": "OPDS 查询参数无效"}, 400)
            self.send_response(200)
            self.send_header("Content-Type", "application/atom+xml;profile=opds-catalog;kind=acquisition; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/api/explorer/"):
            try:
                return self.reply(explorer.query(root, self.path))
            except explorer.ProtocolError as exc:
                code = 404 if exc.code == 'NOT_FOUND' else 400 if exc.code == 'INVALID_REQUEST' else 503
                return self.reply({"error": str(exc), "code": exc.code}, code)
            except OSError:
                return self.reply({"error": "链数据库不可用或无读取权限", "code": "CHAIN_UNAVAILABLE"}, 503)
        if self.path == "/explorer" or self.path == "/explorer/":
            data = Path(__file__).with_name("explorer.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/desktop" or self.path == "/desktop/":
            data = Path(__file__).with_name("desktop.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if clean_p in ("/library", "/library/"):
            data = Path(__file__).with_name("library.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if clean_p == "/api/feeds":
            base_url = f"http://{self.headers.get('Host', f'127.0.0.1:{PORT}')}"
            return self.reply(reader_hub.feed_directory(lib, base_url, root))
        if clean_p == "/api/news/groups":
            return self.reply(reader_hub.list_groups(lib))
        if clean_p == "/api/news/articles":
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            grp = qs.get("group", ["saveanna.general"])[0]
            try:
                return self.reply(reader_hub.list_articles(lib, grp, low=int(qs.get("low", ["1"])[0]), limit=int(qs.get("limit", ["100"])[0])))
            except (ValueError, PermissionError) as exc:
                return self.reply({"error": str(exc)}, 400)
        if clean_p == "/api/news/article":
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            try:
                return self.reply(reader_hub.get_article(lib, qs.get("id", [""])[0], mark_read=False))
            except (ValueError, PermissionError) as exc:
                return self.reply({"error": str(exc)}, 404)
        if clean_p == "/api/news/sync/export":
            from urllib.parse import urlsplit, parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            try:
                return self.reply(reader_hub.export_news_events(lib, after=int(qs.get("after", ["0"])[0]), limit=int(qs.get("limit", ["64"])[0])))
            except (ValueError, PermissionError) as exc:
                return self.reply({"error": str(exc)}, 400)
        if clean_p == "/feeds/subscriptions.opml":
            import secrets as _sec
            auth = self.headers.get("Authorization", "")
            tok = auth[7:] if auth.startswith("Bearer ") else ""
            include_priv = bool(tok and _sec.compare_digest(tok, lib.key))
            base_url = f"http://{self.headers.get('Host', f'127.0.0.1:{PORT}')}"
            body = reader_hub.render_opml(lib, base_url, include_private=include_priv)
            self.send_response(200)
            self.send_header("Content-Type", "text/x-opml; charset=utf-8")
            self.send_header("Vary", "Authorization")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if clean_p.startswith("/feeds/") and "." in clean_p[7:]:
            import secrets as _sec
            from urllib.parse import urlsplit, parse_qs
            name_part = clean_p[7:]
            src_name, fmt_name = name_part.rsplit(".", 1)
            if src_name in ("all", "library", "netnews") and fmt_name in ("atom", "rss", "json"):
                try:
                    auth = self.headers.get("Authorization", "")
                    tok = auth[7:] if auth.startswith("Bearer ") else ""
                    include_priv = bool(tok and _sec.compare_digest(tok, lib.key))
                    qs = parse_qs(urlsplit(self.path).query)
                    base_url = f"http://{self.headers.get('Host', f'127.0.0.1:{PORT}')}/library"
                    body, ctype, etag = reader_hub.render_feed(
                        lib,
                        base_url,
                        source=src_name,
                        fmt=fmt_name,
                        group=qs.get("group", [""])[0],
                        limit=int(qs.get("limit", ["30"])[0]),
                        offset=int(qs.get("offset", ["0"])[0]),
                        include_private=include_priv,
                    )
                    if self.headers.get("If-None-Match") == etag:
                        self.send_response(304)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("ETag", etag)
                    self.send_header("Vary", "Authorization")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                except (ValueError, PermissionError) as exc:
                    return self.reply({"error": str(exc)}, 400)
        if self.path=="/api/contribution":return self.reply(contribution.stats(lib.dir) or {"online":False})
        if self.path=="/api/identity":return self.reply(instance)
        if self.path=="/api/components":return self.reply(identity.components(lib,root))
        if self.path == "/api/network":
            return self.reply(library.network(root))
        if self.path == "/manage":
            data = Path(__file__).with_name("manage.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        p = self.path.split("?")[0]
        if p == "/":
            data = (root/"public.html").read_bytes() if remote else page()
        elif p == "/api/discovery":
            rec = library.network(root)["discovery"]
            return self.reply(rec, 200 if rec and rec["fresh"] else 503)
        elif p == "/api/catalog":
            data = peer_catalog()
        elif p in ("/api/stats", "/api/history"):
            data = encode(load()[p[5:]])
        elif p == "/health":
            age = (
                dt.datetime.now(dt.timezone.utc)
                - dt.datetime.fromisoformat(load()["stats"]["scrape_time"])
            ).total_seconds()
            data = encode(dict(ok=True, stale=age > 10800, age_seconds=int(age)))
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header(
            "Content-Type",
            ("text/html" if p == "/" else "application/json") + "; charset=utf-8",
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def setup(self):
        self.request.settimeout(60)
        super().setup()


class LocalServer(ThreadingHTTPServer):
    def server_bind(self):
        super(HTTPServer, self).server_bind()
        self.server_name = self.server_address[0]
        self.server_port = self.server_address[1]

    def service_actions(self):
        import time

        if time.monotonic() < getattr(self, "next_check", 0):
            return
        self.next_check = time.monotonic() + 30
        import threading

        if getattr(self, "audit", None) and self.audit.is_alive():
            return
        self.audit = threading.Thread(target=self.audit_one, daemon=True)
        self.audit.start()

    def audit_one(self):
        import time

        row = lib.all(
            "select id from books where checked<? order by checked limit 1",
            int(time.time()) - 86400,
        )
        if row:
            try:
                lib.check(row[0]["id"])
            except Exception:
                import traceback

                traceback.print_exc()


def refresh():
    import threading,subprocess,time
    while True:
        time.sleep(3600)
        try:subprocess.run([sys.executable,str(Path(__file__).with_name("app.py")),"sync"],check=True,timeout=120)
        except Exception as e:print("sync failed",type(e).__name__,flush=True)

def start():
    global identity,instance,lib,library,ask
    import identity,library,threading
    from assistant import ask
    platform_compat.set_private_umask()
    lib=library.Library(root)
    instance=identity.bind(lib,HOSTED)
    try:
        reader_hub.sync_books(lib)
        reader_hub.ensure_default_groups(lib)
        if os.getenv("ZC_NNTP_PORT"):
            reader_hub.start_nntp_server(lib, "127.0.0.1", int(os.environ["ZC_NNTP_PORT"]))
    except Exception:
        pass
    try:
        pfile = bt_policy.policy_path(root)
        if not pfile.exists():
            bt_policy.save({}, path=pfile)
    except OSError:
        pass
    try:
        ziokt_instance.bootstrap(root)
    except Exception:
        pass
    if not HOSTED:
        try:
            pcfg = privacy.load(root)
            if pcfg.get("mode") == "ziokt_multihop" and pcfg.get("multihop_participate_as_relay", True):
                privacy.start_multihop_relay(root, cfg=pcfg)
        except Exception:
            pass
    export_public(root/"public.html")
    if HOSTED or os.getenv("ZC_AUTO_SYNC")=="1":threading.Thread(target=refresh,daemon=True).start()
    LocalServer(("127.0.0.1", PORT), Server).serve_forever()

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "sync":
        raw = privacy.fetch_url(
            url,
            data_dir=root,
            headers={
                "User-Agent": "Ziokt-Library/1.4.1",
                "Accept": "application/json",
            },
            timeout=30,
        )
        update(raw)
        export_public(root / "public.html")
    elif mode == "serve":start()
    elif mode == "export":
        export_public(Path(sys.argv[2]))
