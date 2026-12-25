"""The Ziokt Lithium operator command."""

from pathlib import Path
import sqlite3

from .lithium import MAX_EVENT, MAX_PAGE, PAGE_SIZE, ZERO, Manifest, Store, operation, private_key, transaction
from .protocol import ProtocolError, encoded, secure_read, strict_json


def register(subparsers):
    lithium = subparsers.add_parser("lithium", help="operate a Liquid signed ledger and document replica")
    actions = lithium.add_subparsers(dest="liquid_action", required=True)
    keys = actions.add_parser("keygen", help="write a fresh raw Ed25519 key and return its public key")
    keys.add_argument("--output", type=Path, required=True)
    actions.add_parser("token", help="write a private replication token").add_argument("--output", type=Path, required=True)
    actions.add_parser("manifest-id", help="derive the ledger ID to pin in node configurations").add_argument("--manifest", type=Path, required=True)
    for name in ("status", "put", "delete", "get", "list", "history", "event",
                 "serve", "sync", "export", "import", "verify", "rebuild", "publish-hub", "kv-read", "kv-scan", "kv-commit"):
        command = actions.add_parser(name)
        command.add_argument("--config", type=Path, help="owner-only Liquid node configuration")
        command.add_argument("--manifest", type=Path)
        command.add_argument("--db", type=Path)
        command.add_argument("--chain-db", type=Path, help="verify the manifest against a local Corium genesis")
        if name in ("put", "delete", "get", "list", "history", "publish-hub", "kv-read", "kv-scan", "kv-commit"):
            command.add_argument("namespace")
        if name in ("put", "delete", "get", "history", "publish-hub"):
            command.add_argument("key")
        if name in ("put", "delete"):
            command.add_argument("--signing-key", type=Path, required=True)
            command.add_argument("--parent", action="append", default=[])
            command.add_argument("--require-current", action="store_true")
        if name == "publish-hub":
            command.add_argument("--container", help="publish the reference to an existing Liquid Cont")
            command.add_argument("--gateway-config", required=True, type=Path)
            command.add_argument("--snapshot", required=True, type=Path)
            command.add_argument("--exporter", required=True, help="pinned Ed25519 public key of the Hub exporter")
            command.add_argument("--signing-key", required=True, type=Path)
            command.add_argument("--publish-public", required=True, action="store_true",
                                 help="affirm this short-lived snapshot is intended for public historical publication")
        if name == "put":
            command.add_argument("--value", type=Path, required=True, help="strict JSON value file")
        if name in ("get", "list", "export"):
            command.add_argument("--limit", type=int, default=PAGE_SIZE)
            command.add_argument("--after", type=int if name == "export" else str, default=0 if name == "export" else "")
        if name in ("kv-read", "kv-scan"):
            command.add_argument("--snapshot", type=Path, help="JSON sequence and feed prefix from a previous page")
            command.add_argument("--after", default="")
        if name == "kv-read":
            command.add_argument("keys", nargs="+")
        if name == "kv-scan":
            for bound in ("prefix", "start", "end"):
                command.add_argument("--" + bound, default="")
            command.add_argument("--limit", type=int, default=PAGE_SIZE)
        if name == "kv-commit":
            command.add_argument("--signing-key", type=Path, required=True)
            command.add_argument("--writes", type=Path, required=True, help="JSON array of conditional writes")
        if name == "history":
            command.add_argument("--limit", type=int, default=PAGE_SIZE)
            command.add_argument("--before", type=int)
        if name == "event":
            command.add_argument("event_id")
        if name == "serve":
            command.add_argument("--port", type=int)
            command.add_argument("--peer", action="append", default=[], help="repeat for each peer origin")
            command.add_argument("--interval", type=int, help="seconds between polling cycles per peer")
        if name == "sync":
            command.add_argument("peer")
            command.add_argument("--pages", type=int, default=8)
        if name == "export":
            command.add_argument("--prefix", default=ZERO)
            command.add_argument("--output", type=Path, required=True)
        if name == "rebuild":
            command.add_argument("--output", required=True, type=Path)
        if name == "import":
            command.add_argument("page", type=Path)


def read_json(path, limit):
    return strict_json(secure_read(path, limit, private=None), limit)


def execute(args):
    from .cli import write_binary_exclusive

    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise ProtocolError("LIQUID_DEPENDENCY_MISSING", "install Ziokt's cryptography dependency for Liquid") from exc

    try:
        action = args.liquid_action
        if action == "manifest-id":
            manifest = Manifest.load(args.manifest)
            return {"ledger_id": manifest.ledger_id}
        if action == "token":
            import secrets
            write_binary_exclusive(args.output, secrets.token_hex(32).encode("ascii") + b"\n")
            return {"created": True}
        if action == "keygen":
            key = Ed25519PrivateKey.generate()
            write_binary_exclusive(args.output, key.private_bytes_raw())
            return {"public_key": key.public_key().public_bytes_raw().hex()}

        runtime = None
        if args.config:
            if args.manifest or args.db or args.chain_db or (action == "serve" and
                    (args.port is not None or args.peer or args.interval is not None)):
                raise ValueError("use --config or explicit Liquid paths and server settings")
            from .lithium_runtime import Runtime
            runtime, port = Runtime.load(args.config.absolute())
            store = runtime.store
            manifest = store.manifest
        else:
            if not args.manifest or not args.db:
                raise ValueError("Liquid commands require --config or both --manifest and --db")
            manifest = Manifest.load(args.manifest)
            if args.chain_db:
                manifest.check_chain(args.chain_db)
            store = Store(args.db, manifest)
        if action == "publish-hub":
            from .lithium_integration import publish_hub
            return publish_hub(store, args)
        if action == "kv-commit":
            event = transaction(manifest, private_key(args.signing_key), args.namespace, read_json(args.writes, MAX_EVENT))
            return store.append(event, require_current=True)
        if action in ("kv-read", "kv-scan"):
            snapshot = read_json(args.snapshot, 512) if args.snapshot else None
            if action == "kv-read":
                return store.kv_read(args.namespace, args.keys, after=args.after, snapshot=snapshot)
            return store.kv_scan(args.namespace, prefix=args.prefix, start=args.start, end=args.end,
                                 after=args.after, limit=args.limit, snapshot=snapshot)
        if action == "status":
            return store.status(fingerprint=True)
        if action in ("put", "delete"):
            value = read_json(args.value, MAX_EVENT) if action == "put" else None
            event = operation(manifest, private_key(args.signing_key), args.namespace, args.key,
                              parents=args.parent, value=value, delete=action == "delete")
            return store.append(event, require_current=args.require_current)
        if action == "get":
            return store.read(args.namespace, args.key, after=args.after, limit=args.limit)
        if action == "list":
            return store.documents(args.namespace, after=args.after, limit=args.limit)
        if action == "history":
            return store.history(args.namespace, args.key, before=args.before, limit=args.limit)
        if action == "verify":
            return store.verify()
        if action == "rebuild":
            return store.rebuild(args.output)
        if action == "event":
            return store.event(args.event_id)
        if action == "import":
            return store.import_page(read_json(args.page, MAX_PAGE))
        if action == "export":
            page = store.changes(after=args.after, prefix=args.prefix, limit=args.limit)
            write_binary_exclusive(args.output, encoded(page) + b"\n")
            return {"next": page["next"], "next_prefix": page["next_prefix"], "more": page["more"]}
        if action == "serve":
            from .lithium_http import peer_url, serve
            if runtime is None:
                from .lithium_runtime import Runtime
                port = args.port if args.port is not None else 8195
                interval = args.interval if args.interval is not None else 5
                if not 1 <= port <= 65535 or len(args.peer) > 16:
                    raise ValueError("Liquid requires a valid port and at most 16 peers")
                peers = list(dict.fromkeys(peer_url(peer) for peer in args.peer))
                runtime = Runtime(store, peers, interval)
            try:
                serve(store, port, runtime=runtime)
            except KeyboardInterrupt:
                pass
            return None
        if action == "sync":
            from .lithium_http import Client, pull, push
            client = Client(args.peer, manifest)
            result = pull(store, client, pages=args.pages)
            if runtime:
                for configured, name, bearer in runtime.peers:
                    if configured.origin == client.origin and name is not None:
                        result["push"] = push(store, configured, name, bearer, pages=args.pages)
                        break
            return result
        raise ValueError("unknown Liquid command")
    except sqlite3.Error as exc:
        raise ProtocolError("LIQUID_STORE_UNAVAILABLE", "could not open or update the Liquid database") from exc
