#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Corium P2P Cold-Start Simulator (v2.0.0)

Spawns a bounded local cluster (2..8 nodes) of unmodified Corium native TLS P2P
gateways on 127.0.0.1 with ephemeral ports, pinned self-signed ECDSA P-256
certificates, deterministic DHT bootstrap wiring, and optional founder-failover
smoke verification. Designed strictly for local cold-start / development / CI.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

CORIUM_DIR = Path(__file__).resolve().parent
SOURCE_SH = CORIUM_DIR / "corix_v108.sh"
NETWORK_PEER_PY = CORIUM_DIR / "ci" / "network_peer.py"


def _stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


def _run_core(peer: Dict[str, Any], command: str, *, timeout: int = 45) -> subprocess.CompletedProcess:
    env = dict(
        os.environ,
        CORIUM_ROOT=peer["root"],
        CORIUM_NETWORK_ID_OVERRIDE="default",
        CORIUM_TEST_NO_DAEMONS="1",
    )
    prefix = (
        f"source {shlex.quote(str(SOURCE_SH))}\n"
        f"CORIUM_LOG_LEVEL=4\n"
        f"P2P_PORT={int(peer['port'])}\n"
    )
    return subprocess.run(
        ["bash", "-c", prefix + command],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class ColdStartCluster:
    """Manages a local multi-node Corium P2P cold-start cluster."""

    def __init__(
        self,
        node_count: int = 3,
        *,
        topology: str = "full_mesh",
        work_dir: Optional[Path] = None,
        enable_hole_punching: bool = False,
    ) -> None:
        if not (1 <= int(node_count) <= 8):
            raise ValueError("node_count must be between 1 and 8")
        if topology not in ("star", "full_mesh"):
            raise ValueError("topology must be 'star' or 'full_mesh'")
        self.node_count = int(node_count)
        self.topology = topology
        self.enable_hole_punching = bool(enable_hole_punching)
        self._owns_dir = work_dir is None
        self.work_dir = Path(work_dir) if work_dir is not None else Path(tempfile.mkdtemp(prefix="corium-cold-sim-"))
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.peers: List[Dict[str, Any]] = []
        self.processes: List[subprocess.Popen] = []
        self._log_handles: List[Any] = []

    def start(self, *, startup_timeout: float = 20.0) -> Dict[str, Any]:
        if not NETWORK_PEER_PY.is_file():
            raise FileNotFoundError(f"Missing native peer runner: {NETWORK_PEER_PY}")
        try:
            for idx in range(self.node_count):
                ready_path = self.work_dir / f"peer_{idx}.ready.json"
                log_path = self.work_dir / f"peer_{idx}.log"
                log_fh = log_path.open("w", encoding="utf-8")
                self._log_handles.append(log_fh)
                cmd = [
                    sys.executable,
                    str(NETWORK_PEER_PY),
                    "--ready",
                    str(ready_path),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                ]
                if self.enable_hole_punching:
                    cmd.append("--enable-hole-punching")
                proc = subprocess.Popen(
                    cmd,
                    stdout=log_fh,
                    stderr=log_fh,
                    start_new_session=True,
                )
                self.processes.append(proc)
                deadline = time.monotonic() + startup_timeout
                while not ready_path.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if not ready_path.exists():
                    raise RuntimeError(f"Simulated peer #{idx} failed to start within {startup_timeout}s")
                peer_info = json.loads(ready_path.read_text(encoding="utf-8"))
                peer_info["index"] = idx
                peer_info["pid"] = proc.pid
                # Ensure local TLS cert exists in network directory for claim checks
                tls_dir = Path(peer_info["root"]) / "etc/corix/networks/default"
                tls_dir.mkdir(parents=True, exist_ok=True)
                tls_cert = tls_dir / "tls.crt"
                if not tls_cert.exists():
                    tls_cert.write_bytes(Path(peer_info["cert"]).read_bytes())
                self.peers.append(peer_info)

            self._wire_topology()
            manifest = self.manifest()
            (self.work_dir / "cluster.json").write_text(
                json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            return manifest
        except Exception:
            self.stop()
            raise

    def _pin_and_add(self, source: Dict[str, Any], target: Dict[str, Any]) -> None:
        cache_dir = Path(source["root"]) / "var/lib/corix/p2p/peer_certs"
        cache_dir.mkdir(parents=True, exist_ok=True)
        cert_bytes = Path(target["cert"]).read_bytes()
        (cache_dir / f"127.0.0.1_{int(target['port'])}.pem").write_bytes(cert_bytes)
        res = _run_core(source, f"dht_add_node {shlex.quote(target['id'])} ipv4 127.0.0.1 {int(target['port'])}")
        if res.returncode != 0:
            raise RuntimeError(f"dht_add_node failed ({source['index']}->{target['index']}): {res.stderr}")

    def _wire_topology(self) -> None:
        if len(self.peers) < 2:
            return
        if self.topology == "full_mesh":
            for src in self.peers:
                for dst in self.peers:
                    if src is not dst:
                        self._pin_and_add(src, dst)
        else:
            founder = self.peers[0]
            for peer in self.peers[1:]:
                self._pin_and_add(founder, peer)
                self._pin_and_add(peer, founder)

    def run_self_check(self, *, test_failover: bool = True) -> Dict[str, Any]:
        """Verify live cold-start TLS PING/PONG, chunk replication, and optional founder failover."""
        import sqlite3
        if len(self.peers) < 2:
            return {"ok": True, "checked_peers": len(self.peers), "failover_tested": False}
        founder = self.peers[0]
        p_ping = _run_core(founder, f"dht_send_message {shlex.quote(self.peers[1]['id'])} PING cold-start-sim")
        if p_ping.returncode != 0 or "PONG" not in p_ping.stdout:
            raise RuntimeError(f"Cold-start TLS PING/PONG failed: {p_ping.stdout} {p_ping.stderr}")

        chunk_hex = "c01d" * 16  # 64-hex test chunk id
        r1 = _run_core(founder, f"dht_announce_chunk {chunk_hex}")
        if r1.returncode != 0:
            raise RuntimeError(f"Initial cold-start announce failed: {r1.stderr}")
        for peer in self.peers[1:]:
            with sqlite3.connect(peer["dht"]) as db:
                row = db.execute("SELECT nodes FROM chunks WHERE hash=?", (chunk_hex,)).fetchone()
                if not row or founder["id"] not in row[0]:
                    raise RuntimeError(f"Peer #{peer['index']} missing replicated chunk {chunk_hex[:12]}")

        failover_ok = False
        if test_failover and len(self.peers) >= 3:
            _stop_process(self.processes[0])
            for peer in self.peers[1:]:
                with sqlite3.connect(peer["dht"]) as db:
                    db.execute("DELETE FROM nodes WHERE id=?", (founder["id"],))
                    db.commit()
            p_surv = _run_core(self.peers[1], f"dht_send_message {shlex.quote(self.peers[2]['id'])} PING founder-stopped")
            if p_surv.returncode != 0 or "PONG" not in p_surv.stdout:
                raise RuntimeError(f"Survivor TLS PING/PONG failed: {p_surv.stdout} {p_surv.stderr}")
            chunk2 = "f00d" * 16
            r2 = _run_core(self.peers[1], f"dht_announce_chunk {chunk2}")
            if r2.returncode != 0:
                raise RuntimeError(f"Survivor announce after founder failover failed: {r2.stderr}")
            with sqlite3.connect(self.peers[2]["dht"]) as db:
                row2 = db.execute("SELECT nodes FROM chunks WHERE hash=?", (chunk2,)).fetchone()
                if not row2 or self.peers[1]["id"] not in row2[0]:
                    raise RuntimeError("Survivor peer missing post-failover chunk")
            failover_ok = True

        return {
            "ok": True,
            "checked_peers": len(self.peers),
            "topology": self.topology,
            "ping_pong": True,
            "initial_announce": True,
            "failover_tested": failover_ok,
        }

    def bootstrap_nodes_string(self) -> str:
        return ",".join(f"ipv4:127.0.0.1:{int(p['port'])}" for p in self.peers)

    def manifest(self) -> Dict[str, Any]:
        return {
            "schema": "corium.p2p-cold-start-sim.v1",
            "topology": self.topology,
            "node_count": len(self.peers),
            "bootstrap_nodes_string": self.bootstrap_nodes_string(),
            "work_dir": str(self.work_dir),
            "peers": [
                {
                    "index": p["index"],
                    "id": p["id"],
                    "host": "127.0.0.1",
                    "port": int(p["port"]),
                    "pid": int(p["pid"]),
                    "cert": p["cert"],
                    "root": p["root"],
                }
                for p in self.peers
            ],
        }

    def stop(self) -> None:
        for proc in self.processes:
            _stop_process(proc)
        self.processes.clear()
        for fh in self._log_handles:
            try:
                fh.close()
            except Exception:
                pass
        self._log_handles.clear()
        if self._owns_dir and self.work_dir.exists():
            shutil.rmtree(self.work_dir, ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Corium P2P Cold-Start Simulator")
    parser.add_argument("--nodes", type=int, default=3, help="Number of simulated local TLS peers (1..8)")
    parser.add_argument("--topology", choices=("full_mesh", "star"), default="full_mesh")
    parser.add_argument("--work-dir", type=Path, default=None, help="Directory for cluster state & cluster.json")
    parser.add_argument("--self-check", action="store_true", help="Run live announce + founder failover check and exit")
    parser.add_argument("--print-bootstrap", action="store_true", help="Print comma-separated bootstrap string")
    args = parser.parse_args(argv)

    cluster = ColdStartCluster(args.nodes, topology=args.topology, work_dir=args.work_dir)
    stop_flag = {"stop": False}

    def _handle_sig(_signum, _frame):
        stop_flag["stop"] = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    try:
        manifest = cluster.start()
        if args.self_check:
            report = cluster.run_self_check(test_failover=(args.nodes >= 3))
            print(json.dumps({"manifest": manifest, "self_check": report}, ensure_ascii=False, indent=2))
            return 0
        if args.print_bootstrap:
            print(manifest["bootstrap_nodes_string"], flush=True)
        else:
            print(json.dumps(manifest, ensure_ascii=False, indent=2), flush=True)
        while not stop_flag["stop"]:
            time.sleep(0.5)
        return 0
    finally:
        cluster.stop()


if __name__ == "__main__":
    raise SystemExit(main())
