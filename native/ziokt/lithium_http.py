"""Local HTTP service, client SDK, and bounded Liquid peer replication."""

import hmac
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import re
import sqlite3
import threading
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .lithium import (HEX, KEY, KV_HEADS, MAX_EVENT, MAX_PAGE, MAX_TRANSACTION_KEYS, PAGE_SIZE, TRANSACTION, ZERO,
                      exact, key_change, kv_state, operation, page_size, sequence, token, transaction, validate_event)
from .protocol import ProtocolError, encoded, identifier, strict_json
from .runtime_policy import require_network

API = "/v1/liquid"
NETWORK_ERRORS = (OSError, ValueError, HTTPException, sqlite3.Error)


def peer_url(value):
    if not isinstance(value, str) or not value or len(value) > 512 or not value.isascii():
        raise ValueError("invalid Liquid endpoint")
    if any(ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in value):
        raise ValueError("invalid Liquid endpoint")
    parts = urlsplit(value)
    if (not parts.hostname or parts.username is not None or parts.password is not None or
            parts.path not in ("", "/") or "?" in value or "#" in value):
        raise ValueError("Liquid endpoint must be an origin")
    host = parts.hostname.lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None and not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", host):
        raise ValueError("invalid Liquid endpoint host")
    if ip is not None and "%" in host:
        raise ValueError("Liquid endpoints do not support scoped addresses")
    if parts.scheme != "https" and not (parts.scheme == "http" and ip is not None and ip.is_loopback):
        raise ValueError("Liquid uses HTTPS or HTTP to a literal loopback address")
    port = parts.port
    if port == 0:
        raise ValueError("invalid Liquid endpoint port")
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if parts.scheme == "https" else 80):
        authority += f":{port}"
    return urlunsplit((parts.scheme, authority, "", "", ""))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _response(response):
    content_length = response.headers.get_all("Content-Length", [])
    if (response.headers.get_content_type() != "application/json" or len(content_length) != 1
            or not re.fullmatch(r"[0-9]{1,8}", content_length[0])
            or not 0 < int(content_length[0]) <= MAX_PAGE
            or response.headers.get("Transfer-Encoding") or response.headers.get("Content-Encoding")):
        raise ValueError("invalid Liquid response envelope")
    size = int(content_length[0])
    raw = response.read(size)
    if len(raw) != size:
        raise ValueError("incomplete Liquid response")
    return strict_json(raw, MAX_PAGE)


class Client:
    """App-facing client bound to a pinned public manifest and HTTPS or a local sidecar."""

    def __init__(self, origin, manifest):
        self.origin = peer_url(origin)
        self.manifest = manifest
        self.namespaces = manifest.document()["namespaces"]
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def _request(self, route, *, query=None, event=None, bearer=None):
        require_network()
        url = self.origin + API + route
        if query:
            url += "?" + urlencode(query)
        headers = {"Content-Type": "application/json"} if event is not None else {}
        if bearer is not None:
            headers["Authorization"] = "Bearer " + bearer
        request = Request(url, data=encoded(event) if event is not None else None, headers=headers)
        try:
            with self.opener.open(request, timeout=5) as response:
                result = _response(response)
        except HTTPError as exc:
            with exc:
                if exc.code in (400, 403, 404, 409):
                    try:
                        body = _response(exc)
                    except HTTPException:
                        raise ValueError("incomplete Liquid response") from None
                    if isinstance(body, dict) and body.get("ledger_id") == self.manifest.ledger_id:
                        code = body.get("error")
                        if code in ("CURSOR_DIVERGED", "PARENT_UNAVAILABLE", "WRITER_DENIED",
                                    "NOT_FOUND", "LEDGER_MISMATCH", "SIGNATURE_REJECTED", "HEADS_CHANGED",
                                    "CURSOR_CHANGED", "REPLICATION_DENIED", "WRITE_DISABLED"):
                            raise ProtocolError(code, f"Liquid endpoint rejected the request ({code})") from None
                raise ProtocolError("HTTP_REJECTED", f"Liquid endpoint returned HTTP {exc.code}") from None
        except HTTPException:
            raise ValueError("incomplete Liquid response") from None
        if not isinstance(result, dict) or result.get("ledger_id") != self.manifest.ledger_id:
            raise ProtocolError("LEDGER_MISMATCH", "endpoint is not serving the pinned Liquid ledger")
        return result

    def status(self):
        return self._request("/status")

    def changes(self, after=0, prefix=ZERO, limit=PAGE_SIZE):
        return self._request("/changes", query={"after": after, "prefix": prefix, "limit": limit})

    def read(self, namespace, key, *, after="", limit=PAGE_SIZE):
        identifier(namespace, "Liquid namespace")
        token(key, KEY, "document key")
        result = self._request(f"/documents/{namespace}/{key}", query={"after": after, "limit": limit})
        if (result.get("namespace"), result.get("key")) != (namespace, key):
            raise ValueError("Liquid response is for a different document")
        heads = result.get("heads")
        if not isinstance(heads, list) or len(heads) > PAGE_SIZE:
            raise ValueError("invalid Liquid document heads")
        for head in heads:
            self._verify_item(head, namespace, key)
        return result

    def history(self, namespace, key, *, before=None, limit=PAGE_SIZE):
        identifier(namespace, "Liquid namespace")
        token(key, KEY, "document key")
        query = {"limit": limit}
        if before is not None:
            query["before"] = sequence(before)
        result = self._request(f"/history/{namespace}/{key}", query=query)
        items = result.get("items")
        if ((result.get("namespace"), result.get("key")) != (namespace, key)
                or not isinstance(items, list) or len(items) > PAGE_SIZE):
            raise ValueError("invalid Liquid document history")
        for item in items:
            self._verify_item(item, namespace, key)
        return result

    def documents(self, namespace, *, after="", limit=PAGE_SIZE):
        identifier(namespace, "Liquid namespace")
        return self._request(f"/documents/{namespace}", query={"after": after, "limit": limit})

    def event(self, event_id):
        token(event_id, HEX, "event id")
        result = self._request(f"/events/{event_id}")
        if result.get("id") != event_id:
            raise ValueError("Liquid returned a different event")
        self._verify_item(result)
        return result

    def _verify_item(self, item, namespace=None, key=None):
        if not isinstance(item, dict) or "event" not in item:
            raise ValueError("invalid Liquid event result")
        event = item["event"]
        event_id, _ = validate_event(event, self.manifest.ledger_id, self.namespaces)
        payload = event["payload"]
        if (item.get("id") != event_id or (namespace is not None and
                (payload["namespace"] != namespace or (key is not None and key_change(event, key) is None)))):
            raise ValueError("Liquid event result failed scope or ID verification")

    def append(self, event, *, require_current=False):
        event_id, _ = validate_event(event, self.manifest.ledger_id, self.namespaces)
        result = self._request("/events", event=event, query={"require_current": 1} if require_current else None)
        if result.get("id") != event_id or type(result.get("inserted")) is not bool:
            raise ValueError("unexpected Liquid write receipt")
        return result

    def put(self, secret, namespace, key, value, *, parents=(), require_current=False):
        event = operation(self.manifest, secret, namespace, key, parents=parents, value=value)
        return self.append(event, require_current=require_current)

    def delete(self, secret, namespace, key, *, parents=(), require_current=False):
        event = operation(self.manifest, secret, namespace, key, parents=parents, delete=True)
        return self.append(event, require_current=require_current)

    @staticmethod
    def _kv_snapshot(result, namespace, snapshot):
        current = result.get("snapshot")
        if result.get("namespace") != namespace or not exact(current, {"sequence", "prefix"}):
            raise ValueError("unexpected Liquid K-V result")
        sequence(current["sequence"])
        token(current["prefix"], HEX, "snapshot prefix")
        if snapshot is not None and current != snapshot:
            raise ValueError("Liquid returned a different snapshot")

    def kv_read(self, namespace, keys, *, snapshot=None, after=""):
        identifier(namespace, "Liquid namespace")
        body = {"keys": keys}
        if snapshot is not None:
            body["snapshot"] = snapshot
        if after:
            body["after"] = after
        result = self._request(f"/kv/{namespace}/read", event=body)
        self._kv_snapshot(result, namespace, snapshot)
        items, events = result.get("items"), result.get("events")
        if (not isinstance(items, list) or len(items) > MAX_TRANSACTION_KEYS
                or not isinstance(events, list) or len(events) > MAX_TRANSACTION_KEYS * KV_HEADS):
            raise ValueError("invalid Liquid K-V read page")
        by_id = {}
        for item in events:
            self._verify_item(item, namespace)
            if item["id"] in by_id:
                raise ValueError("duplicate Liquid K-V event")
            by_id[item["id"]] = item
        seen = set()
        for item in items:
            if (not exact(item, {"key", "state", "head_count", "heads", "next"})
                    or type(item["head_count"]) is not int or item["head_count"] < 0
                    or not isinstance(item["heads"], list) or len(item["heads"]) > KV_HEADS
                    or not all(isinstance(ref, str) and ref in by_id for ref in item["heads"])):
                raise ValueError("invalid Liquid K-V key projection")
            token(item["key"], KEY, "document key")
            if (item["heads"] != sorted(set(item["heads"])) or len(item["heads"]) > item["head_count"]
                    or (not after and len(item["heads"]) != min(item["head_count"], KV_HEADS))):
                raise ValueError("invalid Liquid K-V heads")
            if item["next"] is not None:
                if not item["heads"] or item["next"] != item["heads"][-1]:
                    raise ValueError("invalid Liquid K-V head cursor")
            refs = item["heads"]
            heads = [by_id[ref] for ref in refs]
            changes = [key_change(head["event"], item["key"]) for head in heads]
            if any(change is None for change in changes):
                raise ValueError("Liquid K-V event does not cover the returned key")
            state = item["state"]
            if changes or item["head_count"] != 1:
                if state != kv_state(item["head_count"], changes[0]["action"] if changes else None):
                    raise ValueError("invalid Liquid K-V key state")
            elif state not in ("deleted", "value"):
                raise ValueError("invalid Liquid K-V key state")
            seen.update(refs)
            item["heads"] = heads
        if set(by_id) != seen or [item["key"] for item in items] != keys:
            raise ValueError("unexpected Liquid K-V keys or event references")
        result.pop("events")
        return result

    def kv_scan(self, namespace, *, prefix="", start="", end="", after="", limit=PAGE_SIZE, snapshot=None):
        identifier(namespace, "Liquid namespace")
        query = {key: value for key, value in (("prefix", prefix), ("start", start), ("end", end), ("after", after))
                 if value != ""}
        query["limit"] = limit
        if snapshot is not None:
            query.update(sequence=snapshot["sequence"], checkpoint=snapshot["prefix"])
        result = self._request(f"/kv/{namespace}/scan", query=query)
        self._kv_snapshot(result, namespace, snapshot)
        items = result.get("items")
        if not isinstance(items, list) or len(items) > page_size(limit):
            raise ValueError("invalid Liquid K-V scan page")
        previous = after
        for item in items:
            if not exact(item, {"key", "state", "head_count"}):
                raise ValueError("invalid Liquid K-V scan item")
            key = token(item["key"], KEY, "document key")
            count, state = item["head_count"], item["state"]
            if (key <= previous or not key.startswith(prefix) or key < start or (end and key >= end)
                    or type(count) is not int or count < 1
                    or (count == 1 and state not in ("value", "deleted"))
                    or (count > 1 and state != "conflict")):
                raise ValueError("unexpected Liquid K-V scan item")
            previous = key
        if result.get("next") is not None and (not items or result["next"] != previous):
            raise ValueError("invalid Liquid K-V scan cursor")
        return result

    def kv_commit(self, secret, namespace, writes):
        event = transaction(self.manifest, secret, namespace, writes)
        event_id, _ = validate_event(event, self.manifest.ledger_id, self.namespaces)
        result = self._request(f"/kv/{namespace}/commit", event=event)
        if result.get("id") != event_id or type(result.get("inserted")) is not bool:
            raise ValueError("unexpected Liquid transaction receipt")
        return result

    def inbound_cursor(self, source, bearer):
        identifier(source, "Liquid source")
        result = self._request(f"/replication/{source}", bearer=bearer)
        return sequence(result.get("sequence")), token(result.get("prefix"), HEX, "remote feed prefix")

    def send_page(self, source, bearer, page, *, reset=None):
        identifier(source, "Liquid source")
        query = {"reset_after": reset[0], "reset_prefix": reset[1]} if reset is not None else None
        result = self._request(f"/replication/{source}", bearer=bearer, event=page, query=query)
        if ((result.get("next"), result.get("next_prefix")) != (page["next"], page["next_prefix"])
                or type(result.get("inserted")) is not int or not 0 <= result["inserted"] <= len(page["items"])):
            raise ValueError("unexpected Liquid page receipt")
        return result["inserted"]


def _check_running(stop):
    if stop is not None and stop.is_set():
        raise ProtocolError("SYNC_STOPPED", "Liquid synchronization is stopping")


def pull(store, client, *, pages=8, stop=None):
    if type(pages) is not int or not 1 <= pages <= 128:
        raise ValueError("Liquid pull requires 1 to 128 pages")
    inserted = received = 0
    replayed = False
    for _ in range(pages):
        _check_running(stop)
        position = store.cursor(client.origin)
        try:
            page = client.changes(*position)
        except ProtocolError as exc:
            if exc.code != "CURSOR_DIVERGED" or position == (0, ZERO):
                raise
            _check_running(stop)
            page = client.changes()
            replay = replayed = True
        else:
            replay = False
        _check_running(stop)
        result = store.import_page(page, peer=client.origin, expected=position, replay=replay)
        inserted += result["inserted"]
        received += result["received"]
        if not result["more"]:
            break
    return {**result, "inserted": inserted, "received": received, "replayed": replayed}


def push(store, client, source, bearer, *, pages=8, stop=None):
    if type(pages) is not int or not 1 <= pages <= 128:
        raise ValueError("Liquid push requires 1 to 128 pages")
    _check_running(stop)
    position = client.inbound_cursor(source, bearer)
    inserted = sent = 0
    for _ in range(pages):
        _check_running(stop)
        try:
            page = store.changes(*position)
        except ProtocolError as exc:
            if exc.code != "CURSOR_DIVERGED":
                raise
            page = store.changes()
            reset = position
        else:
            reset = None
        if page["items"] or reset is not None:
            _check_running(stop)
            inserted += client.send_page(source, bearer, page, reset=reset)
            sent += len(page["items"])
        position = page["next"], page["next_prefix"]
        if not page["more"]:
            break
    return {"inserted": inserted, "sent": sent, "more": page["more"], "next": position[0]}


def _integer(value):
    if not re.fullmatch(r"[0-9]{1,16}", value):
        raise ValueError("invalid integer query parameter")
    return int(value)


def _query(parts, allowed=(), integers=()):
    query = parse_qs(parts.query, keep_blank_values=True, strict_parsing=True, max_num_fields=max(3, len(allowed)))
    if set(query) - set(allowed) or any(len(values) != 1 for values in query.values()):
        raise ValueError("invalid Liquid query")
    return {key: _integer(values[0]) if key in integers else values[0] for key, values in query.items()}


def read_json_body(request, maximum):
    lengths = request.headers.get_all("Content-Length", [])
    if (len(lengths) != 1 or request.headers.get("Transfer-Encoding") or request.headers.get("Content-Encoding")
            or request.headers.get_content_type() != "application/json"
            or not 0 < _integer(lengths[0]) <= maximum):
        raise ValueError("invalid Liquid request envelope")
    size = int(lengths[0])
    raw = request.rfile.read(size)
    if len(raw) != size:
        raise ValueError("incomplete Liquid request")
    return strict_json(raw, maximum)


def _replication(store, request, parts, source, ingress):
    identifier(source, "Liquid source")
    value = request.headers.get_all("Authorization", [])
    secret = ingress.get(source)
    if (secret is None or len(value) != 1 or not value[0].isascii()
            or not hmac.compare_digest(value[0], "Bearer " + secret)):
        raise ProtocolError("REPLICATION_DENIED", "Liquid replication credential rejected")
    peer = "push:" + source
    if request.command in ("GET", "HEAD"):
        _query(parts)
        seq, prefix = store.cursor(peer)
        return 200, {"ledger_id": store.manifest.ledger_id, "sequence": seq, "prefix": prefix}
    options = _query(parts, ("reset_after", "reset_prefix"), ("reset_after",))
    if options and set(options) != {"reset_after", "reset_prefix"}:
        raise ValueError("invalid Liquid reset cursor")
    cursor = ((sequence(options["reset_after"]), token(options["reset_prefix"], HEX, "reset prefix"))
              if options else None)
    result = store.import_page(read_json_body(request, MAX_PAGE), peer=peer, incoming=True,
                               replay=cursor is not None, expected=cursor)
    return 200, {"ledger_id": store.manifest.ledger_id, **result}


def _kv_route(store, request, parts, namespace, action, runtime):
    if request.command in ("GET", "HEAD") and action == "scan":
        options = _query(parts, ("prefix", "start", "end", "after", "limit", "sequence", "checkpoint"),
                         ("limit", "sequence"))
        if ("sequence" in options) != ("checkpoint" in options):
            raise ValueError("snapshot requires sequence and prefix")
        if "sequence" in options:
            options["snapshot"] = {"sequence": options.pop("sequence"), "prefix": options.pop("checkpoint")}
        return 200, store.kv_scan(namespace, **options)
    if request.command == "POST" and action == "read":
        _query(parts)
        body = read_json_body(request, 4096)
        if not isinstance(body, dict) or "keys" not in body or set(body) - {"keys", "snapshot", "after"}:
            raise ValueError("invalid Liquid K-V read")
        return 200, store.kv_read(namespace, **body)
    if request.command == "POST" and action == "commit":
        _query(parts)
        if runtime is not None and not runtime.allow_app_writes:
            raise ProtocolError("WRITE_DISABLED", "Liquid application write route is disabled")
        event = read_json_body(request, MAX_EVENT)
        payload = event.get("payload") if isinstance(event, dict) else None
        if not isinstance(payload, dict) or payload.get("schema") != TRANSACTION or payload.get("namespace") != namespace:
            raise ValueError("signed Liquid transaction in this namespace required")
        result = store.append(event, require_current=True)
        return (201 if result["inserted"] else 200), result
    raise ProtocolError("NOT_FOUND", "Liquid K-V route is unknown")


def _route(store, request, parts, runtime):
    path = parts.path
    if not path.startswith(API + "/"):
        raise ProtocolError("NOT_FOUND", "Liquid route is unknown")
    relative = path[len(API) + 1:].split("/")
    if relative[0] == "kv" and len(relative) == 3:
        return _kv_route(store, request, parts, relative[1], relative[2], runtime)
    if relative[0] == "replication" and len(relative) == 2:
        return _replication(store, request, parts, relative[1], runtime.ingress if runtime else {})
    if request.command == "POST":
        if relative != ["events"]:
            raise ProtocolError("NOT_FOUND", "Liquid route is unknown")
        if runtime is not None and not runtime.allow_app_writes:
            raise ProtocolError("WRITE_DISABLED", "Liquid application write route is disabled")
        options = _query(parts, ("require_current",), ("require_current",))
        if options and options["require_current"] != 1:
            raise ValueError("invalid Liquid write precondition")
        event = read_json_body(request, MAX_EVENT)
        payload = event.get("payload") if isinstance(event, dict) else None
        if isinstance(payload, dict) and payload.get("schema") == TRANSACTION:
            raise ValueError("use the conditional K-V commit route for a signed transaction")
        receipt = store.append(event, require_current=bool(options))
        return (201 if receipt["inserted"] else 200), receipt
    if relative == ["changes"]:
        return 200, store.changes(**_query(parts, ("after", "prefix", "limit"), ("after", "limit")))
    if relative[0] == "documents" and len(relative) in (2, 3):
        options = _query(parts, ("after", "limit"), ("limit",))
        if len(relative) == 2:
            return 200, store.documents(relative[1], **options)
        return 200, store.read(*relative[1:], **options)
    if relative[0] == "history" and len(relative) == 3:
        return 200, store.history(*relative[1:], **_query(parts, ("before", "limit"), ("before", "limit")))
    _query(parts)
    if relative == ["status"]:
        from .lithium_integration import REVISION
        result = {**store.status(), "revision": REVISION, "kv_protocol": "ziokt.liquid.kv.v1", "container_protocol": "ziokt.liquid.cont.v1"}
        if runtime is not None:
            result["sync"] = runtime.summary()
        return 200, result
    if relative == ["manifest"]:
        return 200, {"ledger_id": store.manifest.ledger_id, "manifest": store.manifest.document()}
    if relative[0] == "events" and len(relative) == 2:
        return 200, store.event(relative[1])
    raise ProtocolError("NOT_FOUND", "Liquid route is unknown")


def dispatch(store, request, runtime=None):
    request.close_connection = True
    try:
        if len(request.path) > 2048 or not request.path.startswith("/") or request.path.startswith("//"):
            raise ValueError("invalid Liquid request target")
        parts = urlsplit(request.path)
        if parts.fragment or parts.netloc or parts.scheme:
            raise ValueError("invalid Liquid request target")
        if request.command not in ("GET", "HEAD", "POST"):
            return 405, {"error": "METHOD_NOT_ALLOWED"}
        return _route(store, request, parts, runtime)
    except ProtocolError as exc:
        status = {"NOT_FOUND": 404, "CURSOR_DIVERGED": 409, "HEADS_CHANGED": 409,
                  "CURSOR_CHANGED": 409, "PARENT_UNAVAILABLE": 409, "WRITER_DENIED": 403,
                  "REPLICATION_DENIED": 403, "WRITE_DISABLED": 403}.get(exc.code, 400)
        return status, {"error": exc.code, "ledger_id": store.manifest.ledger_id}
    except ValueError:
        return 400, {"error": "INVALID_LIQUID_REQUEST"}
    except sqlite3.Error:
        return 503, {"error": "LIQUID_STORE_UNAVAILABLE"}


def handler(store, runtime=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def handle_request(self):
            try:
                status, value = dispatch(store, self, runtime)
                raw = encoded(value)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)
            except OSError:
                self.close_connection = True

        do_GET = do_HEAD = do_POST = handle_request

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, port, store, runtime=None):
        require_network()
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(("127.0.0.1", port), handler(store, runtime))

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            request.settimeout(5)
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def serve(store, port, peers=(), interval=5, *, runtime=None):
    if runtime is None:
        from .lithium_runtime import Runtime
        runtime = Runtime(store, peers, interval)
    with Server(port, store, runtime) as server:
        runtime.start()
        try:
            server.serve_forever()
        finally:
            runtime.close()
