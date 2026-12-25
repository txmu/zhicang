"""Relay finalized Beryllium receipts via a local Quantum Shield route."""
from argparse import ArgumentParser
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import subprocess
import tempfile

from .protocol import ProtocolError, secure_read

MAX_BLOCK = 4 * 1024 * 1024
MAX_BORON_BLOCK = 32 * 1024 * 1024
MAX_BATCH = 128
MEDIA_TYPE = "application/vnd.ziokt.bev1+json"
PATTERN = re.compile(r"/v1/([0-9a-f]{64})/blocks/([0-9]{20})", re.ASCII)


def run(argv, *args):
    return subprocess.run([*argv, *map(str, args)], check=True, timeout=90,
                          capture_output=True, text=True).stdout.strip()


def serve(argv, genesis, state, port):
    network = run(argv, "genesis-id", genesis)
    status = json.loads(run(argv, "status", genesis, state))
    limit = MAX_BORON_BLOCK if isinstance(status.get("boron"), dict) else MAX_BLOCK
    state = state.resolve(strict=True)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(10)
            super().setup()

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            match = PATTERN.fullmatch(self.path)
            if not match or match[1] != network or int(match[2]) == 0:
                self.send_error(404)
                return
            path = state / (match[2] + ".block")
            try:
                payload = secure_read(path, limit, private=True)
            except (OSError, ProtocolError):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", MEDIA_TYPE)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with HTTPServer(("127.0.0.1", port), Handler) as http:
        print(f"be receipts listening on {http.server_address[1]}", flush=True)
        http.serve_forever()


def fetch_one(port, network, height, limit=MAX_BLOCK):
    connection = HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request("GET", f"/v1/{network}/blocks/{height:020d}")
        response = connection.getresponse()
        if response.status == 404:
            return None
        length = response.getheader("Content-Length")
        if (response.status != 200 or response.getheader("Content-Type") != MEDIA_TYPE
                or response.getheader("Transfer-Encoding") is not None
                or not length or not re.fullmatch("[0-9]{1,8}", length)
                or not 0 < int(length) <= limit):
            raise ValueError("invalid receipt HTTP response")
        payload = response.read(int(length))
        if len(payload) != int(length):
            raise ValueError("truncated receipt")
        return payload
    finally:
        connection.close()


def pull(argv, genesis, state, port, count):
    network = run(argv, "genesis-id", genesis)
    local = json.loads(run(argv, "status", genesis, state))
    limit = MAX_BORON_BLOCK if isinstance(local.get("boron"), dict) else MAX_BLOCK
    applied = 0
    with tempfile.TemporaryDirectory(prefix="be-receipt-") as directory:
        path = Path(directory) / "receipt.json"
        for height in range(local["height"] + 1, local["height"] + count + 1):
            payload = fetch_one(port, network, height, limit)
            if payload is None:
                break
            path.write_bytes(payload)
            run(argv, "commit", genesis, state, path)
            applied += 1
    return applied


def cli(argv, options):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("serve", "pull"))
    parser.add_argument("genesis", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--count", type=int, default=MAX_BATCH)
    args = parser.parse_args(options)
    if not 1 <= args.port <= 65535 or not 1 <= args.count <= MAX_BATCH:
        parser.error("port or count outside bounds")
    if args.mode == "serve":
        return serve(argv, args.genesis, args.state, args.port)
    print(json.dumps({"applied": pull(argv, args.genesis, args.state, args.port, args.count)}))
