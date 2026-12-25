"""Read-only validator outboxes. Shield supplies the network peer authentication."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import json
import re
import threading

from .be_replication import run
from .protocol import secure_read, ProtocolError

LIMIT = 4 * 1024 * 1024
BORON_LIMIT = 32 * 1024 * 1024
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
SCOPE = re.compile(r"[0-9a-f]{64}-[1-9][0-9]{0,19}")


def names(identity):
    return re.compile(r"(?:[0-9]{1,7}-(?:proposal|prepare|commit|timeout)|finalized|body-[a-f0-9]{64})-"
                      + re.escape(identity) + r"\.json")


class Server(ThreadingHTTPServer):
    # Bound simultaneous readers including connections that never finish a request.
    daemon_threads = True

    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(24)
        super().__init__(*args)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def serve(argv, genesis, state, outbox, identity, port):
    outbox = outbox.resolve(strict=True)
    status = json.loads(run(argv, "status", genesis, state))
    domain = run(argv, "genesis-id", genesis)
    limit = BORON_LIMIT if isinstance(status.get("boron"), dict) else LIMIT
    if not ID.fullmatch(identity) or identity not in status["validators"]:
        raise ValueError("validator must belong to the current configured state")
    name_pattern = names(identity)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            parts = self.path.split("/")
            if (len(parts) != 4 or parts[:2] != ["", "v1"] or not SCOPE.fullmatch(parts[2])
                    or not parts[2].startswith(domain + "-") or not name_pattern.fullmatch(parts[3])):
                self.send_error(404)
                return
            folder = outbox / parts[2]
            if folder.is_symlink() or not folder.is_dir():
                self.send_error(404)
                return
            try:
                raw = secure_read(folder / parts[3], limit, private=None)
            except (OSError, ProtocolError):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with Server(("127.0.0.1", port), Handler) as server:
        print(f"be outbox listening on {server.server_address[1]}", flush=True)
        server.serve_forever()


def pull_one(scope, identity, port, name, limit):
    if not SCOPE.fullmatch(scope) or not names(identity).fullmatch(name):
        raise ValueError("invalid scoped vote path")
    connection = HTTPConnection("127.0.0.1", port, timeout=10 if limit > LIMIT else 0.65)
    try:
        connection.request("GET", f"/v1/{scope}/{name}")
        reply = connection.getresponse()
        length = reply.getheader("Content-Length")
        if (reply.status != 200 or reply.getheader("Content-Type") != "application/json"
                or reply.getheader("Transfer-Encoding") or not length
                or not re.fullmatch("[0-9]{1,8}", length) or not 0 < int(length) <= limit):
            return None
        raw = reply.read(int(length))
        return raw if len(raw) == int(length) else None
    except (OSError, HTTPException, ValueError):
        return None
    finally:
        connection.close()


class Inbox:
    def __init__(self, scope, directory, peers):
        self.scope, self.directory, self.peers = scope, directory, peers
        self.executor = ThreadPoolExecutor(max_workers=16)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.executor.shutdown(wait=True, cancel_futures=True)

    def fetch(self, requests):
        # Poll distinct configured peers concurrently. Persist no untrusted cache
        # outside the private working directory of the current round driver.
        pending = []
        for identity, name, limit in requests:
            dest = self.directory / name
            if identity in self.peers and not dest.exists():
                pending.append((dest, self.executor.submit(
                    pull_one, self.scope, identity, self.peers[identity], name, limit)))
        for dest, future in pending:
            raw = future.result()
            if raw is not None:
                dest.write_bytes(raw)


def cli(argv, options):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genesis", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("outbox", type=Path)
    parser.add_argument("validator")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args(options)
    if not 1 <= args.port <= 65535:
        parser.error("invalid loopback port")
    serve(argv, args.genesis, args.state, args.outbox, args.validator, args.port)
