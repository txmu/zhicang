"""Liquid signed ledger, document projection and snapshot K-V index."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile

from .protocol import ProtocolError, encoded, identifier, make_private, secure_read, strict_json
from .security import sign, verify

MANIFEST = "ziokt.liquid.manifest.v1"
OPERATION = "ziokt.liquid.operation.v1"
PAGE = "ziokt.liquid.changes.v1"
STATUS = "ziokt.liquid.status.v1"
DOMAIN = "Ziokt/Liquid/operation/v1"
TRANSACTION = "ziokt.liquid.kv-transaction.v1"
TX_DOMAIN = "Ziokt/Liquid/kv-transaction/v1"
MAX_TRANSACTION_KEYS = 16
KV_HEADS = 2
MAX_EVENT = 24 * 1024
MAX_PAGE = 1024 * 1024
PAGE_SIZE = 32
MAX_SEQUENCE = 2**53 - 1
ZERO = "0" * 64
HEX = re.compile(r"[0-9a-f]{64}\Z")
SIGNATURE = re.compile(r"[0-9a-f]{128}\Z")
KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")


def exact(value, fields):
    return isinstance(value, dict) and value.keys() == fields


def is_hash(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def sequence(value):
    if type(value) is not int or not 0 <= value <= MAX_SEQUENCE:
        raise ValueError("invalid sequence")
    return value


def page_size(value):
    if type(value) is not int or not 1 <= value <= PAGE_SIZE:
        raise ValueError("invalid page size")
    return value


def token(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("invalid " + label)
    return value


def digest(label, data):
    return hashlib.sha256(label + b"\0" + data).hexdigest()


def advance(prefix, event_id):
    return digest(b"Ziokt/Liquid/feed/v1", bytes.fromhex(prefix + event_id))


def canonical(value, maximum):
    try:
        raw = encoded(value)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Liquid requires bounded JSON") from exc
    strict_json(raw, maximum)
    return raw


@dataclass(frozen=True)
class Manifest:
    raw: bytes
    ledger_id: str

    @classmethod
    def parse(cls, value):
        if not exact(value, {"schema", "network", "genesis_hash", "namespaces"}) or value["schema"] != MANIFEST:
            raise ValueError("invalid Liquid manifest")
        identifier(value["network"], "Liquid network")
        token(value["genesis_hash"], HEX, "genesis hash")
        spaces = value["namespaces"]
        if not isinstance(spaces, dict) or not 1 <= len(spaces) <= 128:
            raise ValueError("Liquid manifest requires 1 to 128 namespaces")
        for name, entry in spaces.items():
            identifier(name, "Liquid namespace")
            if not exact(entry, {"writers"}):
                raise ValueError("Liquid namespace requires a writer set")
            writers = entry["writers"]
            if (not isinstance(writers, list) or not 1 <= len(writers) <= 64
                    or not all(is_hash(writer) for writer in writers)
                    or writers != sorted(set(writers))):
                raise ValueError("Liquid writers must be sorted unique Ed25519 public keys")
        raw = canonical(value, MAX_PAGE)
        return cls(raw, digest(b"Ziokt/Liquid/manifest/v1", raw))

    @classmethod
    def load(cls, path):
        return cls.parse(strict_json(secure_read(path, MAX_PAGE, private=None), MAX_PAGE))

    def document(self):
        return strict_json(self.raw, MAX_PAGE)

    def check_chain(self, path):
        """Check height zero of the local Corium chain, without creating or editing it."""
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        with _closing_db(sqlite3.connect(uri, uri=True, timeout=5)) as db:
            row = db.execute("SELECT hash FROM blocks WHERE height=0").fetchone()
        if row != (self.document()["genesis_hash"],):
            raise ProtocolError("GENESIS_MISMATCH", "Liquid manifest does not match the local chain genesis")


@contextmanager
def _closing_db(db):
    try:
        yield db
    finally:
        db.close()


def private_key(path):
    raw = secure_read(path, 64)
    if len(raw) != 32:
        raise ValueError("Liquid signing key must contain 32 raw bytes")
    return raw


def operation(manifest, secret, namespace, key, *, parents=(), value=None, delete=False):
    """Create a signed document operation. Passing no parents creates a concurrent head."""
    event = sign({"schema": OPERATION, "ledger_id": manifest.ledger_id, "namespace": namespace,
                  "key": key, "action": "delete" if delete else "put",
                  "parents": sorted(parents), "value": value},
                 secret, DOMAIN)
    validate_event(event, manifest.ledger_id, manifest.document()["namespaces"])
    return event


def transaction(manifest, secret, namespace, writes):
    """Sign a single causal event carrying several distinct K-V writes."""
    if not isinstance(writes, list) or not 1 <= len(writes) <= MAX_TRANSACTION_KEYS:
        raise ValueError("Liquid transaction requires 1 to 16 writes")
    normalized = []
    for write in writes:
        if not exact(write, {"key", "action", "parents", "value"}):
            raise ValueError("invalid Liquid transaction write")
        _write_fields(write)
        normalized.append(write)
    event = sign({"schema": TRANSACTION, "ledger_id": manifest.ledger_id, "namespace": namespace,
                  "writes": sorted(normalized, key=lambda write: write["key"])}, secret, TX_DOMAIN)
    validate_event(event, manifest.ledger_id, manifest.document()["namespaces"])
    return event


def changes_for(payload):
    return payload["writes"] if payload["schema"] == TRANSACTION else (payload,)


def key_change(event, key):
    return next((change for change in changes_for(event["payload"]) if change["key"] == key), None)


def _write_fields(write):
    token(write["key"], KEY, "document key")
    parents = write["parents"]
    if (not isinstance(parents, list) or len(parents) > PAGE_SIZE
            or not all(is_hash(parent) for parent in parents) or parents != sorted(set(parents))):
        raise ValueError("invalid Liquid parents")
    action = write["action"]
    if action not in ("put", "delete") or (action == "delete" and write["value"] is not None):
        raise ValueError("invalid Liquid document action")


def validate_event(event, ledger_id, namespaces):
    if not exact(event, {"schema", "domain", "public_key", "payload", "signature"}):
        raise ValueError("invalid signed Liquid operation")
    payload = event["payload"]
    if not isinstance(payload, dict) or payload.get("ledger_id") != ledger_id:
        raise ProtocolError("LEDGER_MISMATCH", "operation must identify this Liquid ledger and schema")
    common = {"schema", "ledger_id", "namespace"}
    if payload.get("schema") == OPERATION and exact(payload, common | {"key", "action", "parents", "value"}):
        domain = DOMAIN
        _write_fields(payload)
    elif payload.get("schema") == TRANSACTION and exact(payload, common | {"writes"}):
        domain = TX_DOMAIN
        writes = payload["writes"]
        if not isinstance(writes, list) or not 1 <= len(writes) <= MAX_TRANSACTION_KEYS:
            raise ValueError("Liquid transaction requires 1 to 16 writes")
        for write in writes:
            if not exact(write, {"key", "action", "parents", "value"}):
                raise ValueError("invalid Liquid transaction write")
            _write_fields(write)
        keys = [write["key"] for write in writes]
        if keys != sorted(set(keys)):
            raise ValueError("Liquid transaction keys must be sorted and unique")
    else:
        raise ProtocolError("LEDGER_MISMATCH", "operation must identify this Liquid ledger and schema")
    namespace = payload["namespace"]
    identifier(namespace, "Liquid namespace")
    public = token(event["public_key"], HEX, "writer key")
    if namespace not in namespaces or public not in namespaces[namespace]["writers"]:
        raise ProtocolError("WRITER_DENIED", "writer is not authorized for the Liquid namespace")
    token(event["signature"], SIGNATURE, "signature encoding")
    raw = canonical(event, MAX_EVENT)
    # Document pages, K-V event dictionaries and feeds share the same envelope depth.
    canonical({"items": [{"event": event}]}, MAX_EVENT + 64)
    verify(event, public, domain, maximum=MAX_EVENT)
    return digest(b"Ziokt/Liquid/event/v1", raw), raw


SCHEMA = (
    "CREATE TABLE IF NOT EXISTS liquid_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), ledger TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS events (
        seq INTEGER PRIMARY KEY, id TEXT UNIQUE NOT NULL, namespace TEXT NOT NULL,
        key TEXT NOT NULL, envelope BLOB NOT NULL, prefix TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS liquid_document_history ON events(namespace, key, seq)",
    """CREATE TABLE IF NOT EXISTS event_keys (
        namespace TEXT NOT NULL, key TEXT NOT NULL, seq INTEGER NOT NULL REFERENCES events(seq),
        action TEXT NOT NULL, retired_seq INTEGER REFERENCES events(seq),
        PRIMARY KEY(namespace, key, seq)) WITHOUT ROWID""",
    "CREATE INDEX IF NOT EXISTS liquid_keys_by_sequence ON event_keys(seq)",
    """CREATE TABLE IF NOT EXISTS heads (
        namespace TEXT NOT NULL, key TEXT NOT NULL, id TEXT NOT NULL REFERENCES events(id),
        PRIMARY KEY(namespace, key, id)) WITHOUT ROWID""",
    """CREATE TABLE IF NOT EXISTS peer_cursors (
        peer TEXT PRIMARY KEY, seq INTEGER NOT NULL, prefix TEXT NOT NULL) WITHOUT ROWID""",
)


def kv_state(count, action):
    if count == 0:
        return "missing"
    if count > 1:
        return "conflict"
    return "deleted" if action == "delete" else "value"


class Store:
    def __init__(self, path, manifest):
        self.path = Path(path)
        self.manifest = manifest
        policy = manifest.document()
        self.namespaces = policy["namespaces"]
        self.network = policy["network"]
        self.genesis_hash = policy["genesis_hash"]
        # This path is owner-provisioned. Never initialize an unrelated SQLite database.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.path.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            info = self.path.lstat()
            if (not stat.S_ISREG(info.st_mode) or
                    (os.name == "posix" and (info.st_mode & 0o022 or info.st_uid != os.geteuid() or info.st_nlink != 1))):
                raise ValueError("Liquid database must be an owner-controlled regular file")
        else:
            make_private(self.path)
        with self._db(write=True) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if tables:
                if "liquid_meta" not in tables:
                    raise ValueError("database belongs to another application")
                stored = db.execute("SELECT ledger FROM liquid_meta WHERE singleton=1").fetchone()
                if stored is None or "events" not in tables:
                    raise ProtocolError("DATABASE_CORRUPT", "Liquid ledger identity or signed history is missing")
                if stored[0] != manifest.ledger_id:
                    raise ProtocolError("LEDGER_MISMATCH", "database belongs to another Liquid ledger")
            for statement in SCHEMA:
                db.execute(statement)
            if not tables:
                db.execute("INSERT INTO liquid_meta VALUES (1, ?)", (manifest.ledger_id,))
            indexed = db.execute("SELECT MAX(seq) FROM event_keys").fetchone()[0] or 0
            for seq, raw in db.execute("SELECT seq, envelope FROM events WHERE seq>? ORDER BY seq", (indexed,)):
                self._index_keys(db, seq, strict_json(raw, MAX_EVENT)["payload"])
        with _closing_db(sqlite3.connect(self.path, timeout=5)) as db:
            if db.execute("PRAGMA journal_mode").fetchone() != ("wal",):
                if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                    raise ProtocolError("WAL_UNAVAILABLE", "Liquid SQLite requires WAL mode on a local disk")

    @contextmanager
    def _db(self, *, write=False):
        with _closing_db(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db

    @staticmethod
    def _tip(db):
        return db.execute("SELECT seq, prefix FROM events ORDER BY seq DESC LIMIT 1").fetchone() or (0, ZERO)

    def _prepare(self, event):
        event_id, raw = validate_event(event, self.manifest.ledger_id, self.namespaces)
        return event_id, raw, strict_json(raw, MAX_EVENT)["payload"]

    @staticmethod
    def _index_keys(db, seq, payload):
        namespace = payload["namespace"]
        for change in changes_for(payload):
            scope = namespace, change["key"]
            db.execute("INSERT INTO event_keys VALUES (?, ?, ?, ?, NULL)", (*scope, seq, change["action"]))
            db.executemany("""UPDATE event_keys SET retired_seq=? WHERE namespace=? AND key=?
                             AND retired_seq IS NULL AND seq=(SELECT seq FROM events WHERE id=?)""",
                           ((seq, *scope, parent) for parent in change["parents"]))

    @staticmethod
    def _admit(db, prepared, *, require_current=False):
        event_id, raw, payload = prepared
        if db.execute("SELECT 1 FROM events WHERE id=?", (event_id,)).fetchone():
            return False
        namespace = payload["namespace"]
        writes = changes_for(payload)
        for change in writes:
            scope = namespace, change["key"]
            if require_current:
                current = [row[0] for row in db.execute(
                    "SELECT id FROM heads WHERE namespace=? AND key=? ORDER BY id LIMIT ?", (*scope, PAGE_SIZE + 1))]
                if current != change["parents"]:
                    raise ProtocolError("HEADS_CHANGED", "document heads changed on this replica")
            for parent in change["parents"]:
                if not db.execute("""SELECT 1 FROM events e JOIN event_keys k ON e.seq=k.seq
                                     WHERE e.id=? AND k.namespace=? AND k.key=?""", (parent, *scope)).fetchone():
                    raise ProtocolError("PARENT_UNAVAILABLE", "parent must be present in the same document history")
        seq, prefix = Store._tip(db)
        if seq >= MAX_SEQUENCE:
            raise ProtocolError("LEDGER_FULL", "Liquid sequence space is exhausted")
        db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)",
                   (seq + 1, event_id, namespace, payload.get("key", ""), raw, advance(prefix, event_id)))
        Store._index_keys(db, seq + 1, payload)
        for change in writes:
            scope = namespace, change["key"]
            db.executemany("DELETE FROM heads WHERE namespace=? AND key=? AND id=?",
                           ((*scope, parent) for parent in change["parents"]))
            db.execute("INSERT INTO heads VALUES (?, ?, ?)", (*scope, event_id))
        return True

    def append(self, event, *, require_current=False):
        prepared = self._prepare(event)
        with self._db(write=True) as db:
            inserted = self._admit(db, prepared, require_current=require_current)
        return {"ledger_id": self.manifest.ledger_id, "id": prepared[0], "inserted": inserted}

    def _space(self, namespace):
        identifier(namespace, "Liquid namespace")
        if namespace not in self.namespaces:
            raise ProtocolError("NOT_FOUND", "Liquid namespace is unknown")

    def read(self, namespace, key, *, after="", limit=PAGE_SIZE):
        self._space(namespace)
        token(key, KEY, "document key")
        if after != "":
            token(after, HEX, "head cursor")
        page_size(limit)
        with self._db() as db:
            count = db.execute("SELECT COUNT(*) FROM heads WHERE namespace=? AND key=?", (namespace, key)).fetchone()[0]
            rows = db.execute("""SELECT h.id, e.envelope FROM heads h JOIN events e ON e.id=h.id
                                 WHERE h.namespace=? AND h.key=? AND h.id>? ORDER BY h.id LIMIT ?""",
                              (namespace, key, after, limit + 1)).fetchall()
            sole = None
            if count == 1:
                sole = rows[0][1] if rows else db.execute(
                    "SELECT e.envelope FROM heads h JOIN events e ON e.id=h.id WHERE h.namespace=? AND h.key=?",
                    (namespace, key)).fetchone()[0]
        state = "missing" if count == 0 else "conflict"
        if sole is not None:
            state = "deleted" if key_change(strict_json(sole, MAX_EVENT), key)["action"] == "delete" else "value"
        return {"ledger_id": self.manifest.ledger_id, "namespace": namespace, "key": key,
                "state": state, "head_count": count,
                "heads": [{"id": event_id, "event": strict_json(raw, MAX_EVENT)} for event_id, raw in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}

    def documents(self, namespace, *, after="", limit=PAGE_SIZE):
        self._space(namespace)
        if after != "":
            token(after, KEY, "document cursor")
        page_size(limit)
        with self._db() as db:
            rows = db.execute("""SELECT key, COUNT(*) FROM heads WHERE namespace=? AND key>?
                                 GROUP BY key ORDER BY key LIMIT ?""", (namespace, after, limit + 1)).fetchall()
        return {"ledger_id": self.manifest.ledger_id, "namespace": namespace,
                "documents": [{"key": key, "head_count": count} for key, count in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}

    def history(self, namespace, key, *, before=None, limit=PAGE_SIZE):
        self._space(namespace)
        token(key, KEY, "document key")
        page_size(limit)
        if before is not None:
            sequence(before)
        with self._db() as db:
            rows = db.execute("""SELECT k.seq,e.id,e.envelope FROM event_keys k JOIN events e ON e.seq=k.seq
                                 WHERE k.namespace=? AND k.key=? AND k.seq<? ORDER BY k.seq DESC LIMIT ?""",
                              (namespace, key, before if before is not None else MAX_SEQUENCE + 1, limit + 1)).fetchall()
        return {"ledger_id": self.manifest.ledger_id, "namespace": namespace, "key": key,
                "items": [{"sequence": seq, "id": event_id, "event": strict_json(raw, MAX_EVENT)}
                          for seq, event_id, raw in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}

    def _snapshot(self, db, snapshot):
        if snapshot is None:
            seq, prefix = self._tip(db)
            return {"sequence": seq, "prefix": prefix}
        if not exact(snapshot, {"sequence", "prefix"}):
            raise ValueError("Liquid snapshot requires sequence and prefix")
        seq = sequence(snapshot["sequence"])
        prefix = token(snapshot["prefix"], HEX, "snapshot prefix")
        actual = db.execute("SELECT prefix FROM events WHERE seq=?", (seq,)).fetchone() if seq else (ZERO,)
        if actual != (prefix,):
            raise ProtocolError("CURSOR_DIVERGED", "snapshot belongs to another replica feed")
        return snapshot

    def kv_read(self, namespace, keys, *, snapshot=None, after=""):
        self._space(namespace)
        if (not isinstance(keys, list) or not 1 <= len(keys) <= MAX_TRANSACTION_KEYS
                or not all(isinstance(key, str) and KEY.fullmatch(key) for key in keys)
                or len(keys) != len(set(keys))):
            raise ValueError("Liquid K-V requires 1 to 16 distinct keys")
        if after != "":
            token(after, HEX, "head cursor")
            if len(keys) != 1:
                raise ValueError("head cursor requires a single key")
        with self._db() as db:
            visible = self._snapshot(db, snapshot)
            seq = visible["sequence"]
            values = []
            envelopes = {}
            for key in keys:
                scope = namespace, key, seq, seq
                count, action = db.execute("""SELECT COUNT(*), MAX(action) FROM event_keys
                    WHERE namespace=? AND key=? AND seq<=? AND (retired_seq IS NULL OR retired_seq>?)""", scope).fetchone()
                rows = db.execute("""SELECT e.id,e.envelope FROM event_keys k JOIN events e ON e.seq=k.seq
                    WHERE k.namespace=? AND k.key=? AND k.seq<=? AND (k.retired_seq IS NULL OR k.retired_seq>?)
                      AND e.id>? ORDER BY e.id LIMIT ?""", (*scope, after, KV_HEADS + 1)).fetchall()
                heads = []
                for event_id, raw in rows[:KV_HEADS]:
                    if event_id not in envelopes:
                        envelopes[event_id] = strict_json(raw, MAX_EVENT)
                    heads.append(event_id)
                values.append({"key": key, "state": kv_state(count, action), "head_count": count,
                               "heads": heads, "next": rows[KV_HEADS - 1][0] if len(rows) > KV_HEADS else None})
        return {"ledger_id": self.manifest.ledger_id, "namespace": namespace, "snapshot": visible,
                "items": values, "events": [{"id": event_id, "event": event} for event_id, event in envelopes.items()]}

    def kv_scan(self, namespace, *, prefix="", start="", end="", after="", limit=PAGE_SIZE, snapshot=None):
        self._space(namespace)
        for value in (prefix, start, end, after):
            if value != "":
                token(value, KEY, "scan key bound")
        if start and end and start >= end:
            raise ValueError("Liquid scan start must precede end")
        page_size(limit)
        lower = max(prefix, start)
        upper = min(prefix + "\x7f", end) if end else prefix + "\x7f"
        with self._db() as db:
            visible = self._snapshot(db, snapshot)
            seq = visible["sequence"]
            # ASCII keys use BINARY ordering. DEL is strictly greater than every legal key character.
            rows = db.execute("""SELECT key, COUNT(*), MAX(action) FROM event_keys
                WHERE namespace=? AND key>=? AND key<? AND key>? AND seq<=?
                  AND (retired_seq IS NULL OR retired_seq>?)
                GROUP BY key ORDER BY key LIMIT ?""", (namespace, lower, upper, after, seq, seq, limit + 1)).fetchall()
        return {"ledger_id": self.manifest.ledger_id, "namespace": namespace, "snapshot": visible,
                "items": [{"key": key, "state": kv_state(count, action), "head_count": count}
                          for key, count, action in rows[:limit]],
                "next": rows[limit - 1][0] if len(rows) > limit else None}

    def event(self, event_id):
        token(event_id, HEX, "event id")
        with self._db() as db:
            row = db.execute("SELECT envelope FROM events WHERE id=?", (event_id,)).fetchone()
        if row is None:
            raise ProtocolError("NOT_FOUND", "Liquid event is unknown")
        return {"ledger_id": self.manifest.ledger_id, "id": event_id, "event": strict_json(row[0], MAX_EVENT)}

    def status(self, *, fingerprint=False):
        with self._db() as db:
            seq, prefix = self._tip(db)
            result = {"schema": STATUS, "ledger_id": self.manifest.ledger_id,
                      "network": self.network, "genesis_hash": self.genesis_hash, "sequence": seq, "prefix": prefix}
            if fingerprint:
                checksum = hashlib.sha256(b"Ziokt/Liquid/event-set/v1\0" + bytes.fromhex(self.manifest.ledger_id))
                for (event_id,) in db.execute("SELECT id FROM events ORDER BY id"):
                    checksum.update(bytes.fromhex(event_id))
                result["event_set_sha256"] = checksum.hexdigest()
        return result

    def changes(self, after=0, prefix=ZERO, limit=PAGE_SIZE):
        sequence(after)
        token(prefix, HEX, "feed prefix")
        page_size(limit)
        with self._db() as db:
            actual = db.execute("SELECT prefix FROM events WHERE seq=?", (after,)).fetchone() if after else (ZERO,)
            if actual != (prefix,):
                raise ProtocolError("CURSOR_DIVERGED", "feed prefix differs at the requested cursor")
            rows = db.execute("SELECT seq,id,envelope,prefix FROM events WHERE seq>? ORDER BY seq LIMIT ?",
                              (after, limit + 1)).fetchall()
        entries = rows[:limit]
        end = entries[-1] if entries else (after, None, None, prefix)
        return {"schema": PAGE, "ledger_id": self.manifest.ledger_id,
                "after": after, "prefix": prefix, "next": end[0], "next_prefix": end[3],
                "more": len(rows) > limit, "items": [
                    {"id": event_id, "event": strict_json(raw, MAX_EVENT)} for _, event_id, raw, _ in entries]}

    def _prepare_page(self, page):
        if (not exact(page, {"schema", "ledger_id", "after", "prefix", "next", "next_prefix", "more", "items"})
                or page["schema"] != PAGE or page["ledger_id"] != self.manifest.ledger_id):
            raise ProtocolError("LEDGER_MISMATCH", "page must identify this Liquid ledger and schema")
        start = sequence(page["after"]), token(page["prefix"], HEX, "feed prefix")
        end = sequence(page["next"]), token(page["next_prefix"], HEX, "next feed prefix")
        items = page["items"]
        if (not isinstance(items, list) or len(items) > PAGE_SIZE or type(page["more"]) is not bool
                or start[0] + len(items) != end[0] or (not items and page["more"]) or (not start[0] and start[1] != ZERO)):
            raise ValueError("invalid Liquid page")
        prefix = start[1]
        prepared = {}
        for item in items:
            if not exact(item, {"id", "event"}):
                raise ValueError("invalid Liquid feed item")
            event = self._prepare(item["event"])
            event_id = event[0]
            if event_id != item["id"] or event_id in prepared:
                raise ValueError("wrong or repeated Liquid feed event ID")
            prepared[event_id] = event
            prefix = advance(prefix, event_id)
        if prefix != end[1]:
            raise ValueError("invalid next Liquid feed prefix")
        return start, end, prepared.values()

    @staticmethod
    def _cursor(db, peer):
        return db.execute("SELECT seq, prefix FROM peer_cursors WHERE peer=?", (peer,)).fetchone() or (0, ZERO)

    def cursor(self, peer):
        with self._db() as db:
            return self._cursor(db, peer)

    def import_page(self, page, *, peer=None, expected=None, replay=False, incoming=False):
        start, end, prepared = self._prepare_page(page)
        if peer is not None and not incoming and start != ((0, ZERO) if replay else expected):
            raise ValueError("Liquid page did not answer the requested cursor")
        if incoming and (peer is None or (replay and start != (0, ZERO))):
            raise ValueError("invalid incoming Liquid cursor")
        with self._db(write=True) as db:
            if peer is not None:
                current = self._cursor(db, peer)
                required = start if incoming and not replay else expected
                if current != required:
                    raise ProtocolError("CURSOR_CHANGED", "another worker advanced the peer cursor")
            inserted = sum(self._admit(db, item) for item in prepared)
            if peer is not None and end != current:
                db.execute("INSERT INTO peer_cursors VALUES (?, ?, ?) ON CONFLICT(peer) "
                           "DO UPDATE SET seq=excluded.seq, prefix=excluded.prefix", (peer, *end))
        return {"inserted": inserted, "received": end[0] - start[0], "next": end[0],
                "next_prefix": end[1], "more": page["more"]}


    def _replay(self, target, *, compare_projection):
        """Check a consistent source snapshot while rebuilding trusted derived state."""
        with self._db() as source, target._db(write=True) as dest:
            if source.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ProtocolError("DATABASE_CORRUPT", "Liquid SQLite integrity check failed")
            expected_seq, previous = 1, ZERO
            for row in source.execute("SELECT seq,id,namespace,key,envelope,prefix FROM events ORDER BY seq"):
                seq, event_id, namespace, key, raw, prefix = row
                prepared = target._prepare(strict_json(raw, MAX_EVENT))
                verified_id, canonical_raw, payload = prepared
                if (seq != expected_seq or event_id != verified_id or raw != canonical_raw
                        or (namespace, key) != (payload["namespace"], payload.get("key", ""))
                        or prefix != advance(previous, verified_id)):
                    raise ProtocolError("FEED_CORRUPT", "Liquid event sequence, contents or prefix failed replay")
                target._admit(dest, prepared)
                expected_seq, previous = seq + 1, prefix
            if compare_projection:
                from itertools import zip_longest
                projections = (("document heads", "SELECT namespace,key,id FROM heads ORDER BY namespace,key,id"),
                               ("K-V index", "SELECT namespace,key,seq,action,retired_seq FROM event_keys ORDER BY namespace,key,seq"))
                for label, query in projections:
                    if any(a != b for a, b in zip_longest(source.execute(query), dest.execute(query))):
                        raise ProtocolError("PROJECTION_CORRUPT", f"Liquid {label} differ from signed history")
        return target.status(fingerprint=True)

    def verify(self):
        with tempfile.TemporaryDirectory(prefix="verify-", dir=self.path.parent) as staging:
            return self._replay(Store(Path(staging) / "verify.sqlite", self.manifest), compare_projection=True)

    def rebuild(self, destination):
        """Publish a verified recovery database at a new path, leaving the source intact."""
        output = Path(destination)
        if output.exists() or output.is_symlink():
            raise FileExistsError("Liquid rebuild output already exists")
        with tempfile.TemporaryDirectory(prefix=".liquid-rebuild-", dir=output.parent) as staging:
            image = Path(staging) / "rebuild.sqlite"
            result = self._replay(Store(image, self.manifest), compare_projection=False)
            os.link(image, output)
        if os.name == "posix":
            directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return result
