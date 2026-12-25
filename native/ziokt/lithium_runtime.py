"""Owner configuration and peer supervision shared by Gateway and standalone Liquid."""

import re
import sqlite3
import threading
import time

from .config import absolute
from .lithium import HEX, Manifest, Store, token
from .lithium_http import Client, NETWORK_ERRORS, peer_url, pull, push
from .protocol import ProtocolError, identifier, secure_read, strict_json
from .runtime_policy import require_network

CONFIG = "ziokt.liquid.node.v1"


def _credential(path):
    data = secure_read(absolute(path), 65)
    value = data.removesuffix(b"\n")
    if re.fullmatch(rb"[0-9a-f]{64}", value) is None:
        raise ValueError("Liquid replication token must contain 32 random bytes in lowercase hexadecimal")
    return value.decode("ascii")


def _bounded(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid Liquid " + label)
    return value


def _peer(raw):
    if isinstance(raw, str):
        return peer_url(raw), None, None
    if not isinstance(raw, dict) or set(raw) != {"origin", "push_as", "token_file"}:
        raise ValueError("invalid Liquid peer configuration")
    name = raw["push_as"]
    identifier(name, "Liquid source")
    return peer_url(raw["origin"]), name, _credential(raw["token_file"])


class Runtime:
    def __init__(self, store, peers=(), interval=5, *, ingress=None, allow_app_writes=True, configured_peers=False):
        self.store = store
        self.interval = _bounded(interval, 1, 3600, "polling interval")
        self.ingress = ingress or {}
        self.allow_app_writes = allow_app_writes
        self.cent = {}
        if len(peers) > 16:
            raise ValueError("Liquid allows at most 16 peers")
        self.peers = []
        used = set()
        for raw in peers:
            origin, name, bearer = _peer(raw) if configured_peers else (peer_url(raw), None, None)
            if origin in used:
                raise ValueError("Liquid peer origins must be unique")
            used.add(origin)
            self.peers.append((Client(origin, store.manifest), name, bearer))
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.threads = []
        self.health = {client.origin: {"state": "waiting", "push_enabled": name is not None}
                       for client, name, _ in self.peers}

    @classmethod
    def load(cls, path, *, network=None):
        options = strict_json(secure_read(absolute(str(path)), 32768), 32768)
        allowed = {"schema", "manifest", "ledger_id", "db", "chain_db", "port", "interval",
                   "peers", "ingress", "allow_app_writes", "cent"}
        if (not isinstance(options, dict) or set(options) - allowed or
                not {"schema", "manifest", "ledger_id", "db"} <= set(options) or options["schema"] != CONFIG):
            raise ValueError("invalid Liquid node configuration")
        manifest = Manifest.load(absolute(options["manifest"]))
        if token(options["ledger_id"], HEX, "pinned ledger ID") != manifest.ledger_id:
            raise ProtocolError("LEDGER_MISMATCH", "Liquid node configuration pins a different manifest")
        if network is not None and manifest.document()["network"] != network:
            raise ProtocolError("NETWORK_MISMATCH", "Liquid manifest does not match the Gateway network")
        if "chain_db" in options:
            try:
                manifest.check_chain(absolute(options["chain_db"]))
            except sqlite3.Error as exc:
                raise ProtocolError("GENESIS_UNAVAILABLE", "could not read the local Corium genesis") from exc
        peers, ingress_files = options.get("peers", []), options.get("ingress", {})
        writes = options.get("allow_app_writes", True)
        port = _bounded(options.get("port", 8195), 1, 65535, "port")
        if not isinstance(peers, list) or not isinstance(ingress_files, dict) or len(ingress_files) > 16 or type(writes) is not bool:
            raise ValueError("invalid Liquid access configuration")
        ingress = {}
        for name, file in ingress_files.items():
            identifier(name, "Liquid source")
            ingress[name] = _credential(file)
        if len(set(ingress.values())) != len(ingress):
            raise ValueError("Liquid replication credentials cannot be reused across source IDs")
        sites = options.get("cent", {})
        if not isinstance(sites, dict) or len(sites) > 16:
            raise ValueError("invalid Liquid Cent bindings")
        cent = {}
        if sites:
            from .lithium_zsa import Binding, SITE
            for domain, binding in sites.items():
                token(domain, SITE, "Cent site")
                cent[domain] = Binding.configure(manifest, binding, writes=True)
        try:
            store = Store(absolute(options["db"]), manifest)
        except sqlite3.Error as exc:
            raise ProtocolError("LIQUID_STORE_UNAVAILABLE", "could not open the configured Liquid database") from exc
        runtime = cls(store, peers, options.get("interval", 5), ingress=ingress,
                      allow_app_writes=writes, configured_peers=True)
        runtime.cent = cent
        return runtime, port

    def start(self):
        if not self.peers or self.threads or self.stop.is_set():
            return
        require_network()
        for client, source, bearer in self.peers:
            thread = threading.Thread(target=self._replicate, args=(client, source, bearer),
                                      name="ziokt-liquid-peer", daemon=True)
            self.threads.append(thread)
            thread.start()

    def close(self):
        self.stop.set()
        deadline = time.monotonic() + 2
        for thread in self.threads:
            thread.join(max(0, deadline - time.monotonic()))

    def summary(self):
        with self.lock:
            states = [row["state"] for row in self.health.values()]
        return {"configured": len(states), "current": states.count("current"),
                "catching_up": states.count("catching_up"), "unavailable": states.count("unavailable"),
                "waiting": states.count("waiting"), "push_ingress": len(self.ingress),
                "accepts_app_writes": self.allow_app_writes}

    def detail(self):
        with self.lock:
            peers = {key: dict(value) for key, value in self.health.items()}
        for key, value in peers.items():
            seq, prefix = self.store.cursor(key)
            value.update(pull_sequence=seq, pull_prefix=prefix)
        incoming = {}
        for source in self.ingress:
            seq, prefix = self.store.cursor("push:" + source)
            incoming[source] = {"sequence": seq, "prefix": prefix}
        return {"sync": self.summary(), "peers": peers, "incoming": incoming}

    def _replicate(self, client, source, bearer):
        failures = 0
        last_success = None
        while not self.stop.is_set():
            record = {"attempted_at": int(time.time()), "push_enabled": source is not None}
            try:
                inbound = pull(self.store, client, stop=self.stop)
                record.update(pull="ok", inserted=inbound["inserted"], received=inbound["received"],
                              replayed=inbound["replayed"])
                outbound = push(self.store, client, source, bearer, stop=self.stop) if source is not None else None
                more = inbound["more"] or (outbound is not None and outbound["more"])
                record.update(state="catching_up" if more else "current", pushed=outbound["sent"] if outbound else 0)
                last_success = int(time.time())
                failures = 0
                delay = 1 if more else self.interval
            except NETWORK_ERRORS as exc:
                if self.stop.is_set():
                    return
                failures = min(failures + 1, 6)
                record.update(state="unavailable", error=getattr(exc, "code", type(exc).__name__))
                delay = min(max(60, self.interval), self.interval * (2 ** (failures - 1)))
            if last_success is not None:
                record["last_success_at"] = last_success
            with self.lock:
                self.health[client.origin] = record
            self.stop.wait(delay)
