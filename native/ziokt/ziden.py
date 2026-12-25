#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ZIden Core — Decentralized, Zero-Friction, Anonymous Identity Verification & On-Chain Anchoring
Built on Ziokt's domain-separated cryptographic discipline (v1.7.2 compatible).

Design goals:
1. Generic & Reusable: Drop into any Python web backend (stdlib http.server, Flask, FastAPI, Django).
2. Zero External Dependencies: Works out of the box on Python 3.8+ with a built-in pure-Python
   NIST P-256 (secp256r1) ECDSA verifier; automatically uses `cryptography` if installed.
3. Privacy-Preserving Anonymity:
   - Primary identity is a per-origin WebCrypto ECDSA P-256 keypair stored locally in IndexedDB.
   - Browser fingerprint never leaves the client in plaintext; only a domain-salted commitment
     `fp_commit = SHA256("ZIden/fp/v1|" + rp_id + "|" + normalized_signals)` is transmitted.
   - Cross-site unlinkability: different `rp_id`s yield completely unlinkable `ziden_id` and `fp_commit`.
4. Non-Blocking On-Chain Anchoring:
   - Verified identities are queued in SQLite and periodically aggregated into a domain-separated
     SHA-256 Merkle Tree (`ziden.anchor-batch.v1`).
   - Pluggable anchor backends:
       * `local_chain` (default): hash-chained SQLite anchor log with full Merkle inclusion proofs.
       * `ziokt_publisher`: anchors directly via Ziokt's `ziokt.protocol_publisher.Publisher` (`content.publish`).
       * `ziokt_http`: posts signed/structured anchor batches to a remote Ziokt/Corium anchor HTTP endpoint.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature as _encode_dss

    _HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - pure-Python fallback handles this cleanly
    _HAS_CRYPTOGRAPHY = False

PROOF_SCHEMA = "ziden.proof.v1"
PROOF_DOMAIN = "ZIden/request-proof/v1"
ANCHOR_BATCH_SCHEMA = "ziden.anchor-batch.v1"
MAX_CLOCK_SKEW_SECONDS = 300
MAX_PROOF_HEADER_BYTES = 4096
MAX_NONCE_WINDOW_ROWS = 50000

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_NONCE = re.compile(r"^[0-9a-f]{16,64}$")

# ==================== NIST P-256 (secp256r1) Constants ====================
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_G = (_P256_GX, _P256_GY)


def canonical_json(obj: Any) -> bytes:
    """Deterministic compact JSON encoding matching Ziokt's `protocol.encoded`."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


# ==================== Pure-Python NIST P-256 ECDSA Verifier ====================

def _point_is_on_curve(pt: Optional[Tuple[int, int]]) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _point_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _scalar_mult(k: int, pt: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    k %= _P256_N
    if k == 0:
        return None
    res: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def parse_p256_pubkey(pub_hex: str) -> Tuple[Tuple[int, int], str]:
    """Parse uncompressed (65B: 04||x||y) or compressed (33B: 02/03||x) P-256 public key.
    Returns ((x, y), compressed_hex).
    """
    if not isinstance(pub_hex, str) or len(pub_hex) not in (66, 130):
        raise ValueError("P-256 public key must be 33-byte compressed or 65-byte uncompressed hex")
    raw = bytes.fromhex(pub_hex)
    prefix = raw[0]
    if len(raw) == 65 and prefix == 0x04:
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
    elif len(raw) == 33 and prefix in (0x02, 0x03):
        x = int.from_bytes(raw[1:33], "big")
        rhs = (pow(x, 3, _P256_P) + _P256_A * x + _P256_B) % _P256_P
        # P256_P % 4 == 3, so sqrt(rhs) = rhs^((p+1)//4) mod p
        y = pow(rhs, (_P256_P + 1) // 4, _P256_P)
        if (y * y) % _P256_P != rhs:
            raise ValueError("invalid compressed P-256 point")
        if (y & 1) != (prefix & 1):
            y = _P256_P - y
    else:
        raise ValueError("unsupported P-256 public key encoding")

    if not _point_is_on_curve((x, y)):
        raise ValueError("P-256 public key is not on curve")
    comp_prefix = "03" if (y & 1) else "02"
    compressed_hex = f"{comp_prefix}{x:064x}"
    return (x, y), compressed_hex


def _parse_p256_signature(sig_bytes: bytes) -> Tuple[int, int]:
    """Accept either WebCrypto IEEE P1363 raw 64-byte (r||s) or ASN.1 DER signature."""
    if len(sig_bytes) == 64:
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        return r, s
    # Minimal strict ASN.1 DER parser: 0x30 <len> 0x02 <rlen> <r> 0x02 <slen> <s>
    if len(sig_bytes) >= 8 and sig_bytes[0] == 0x30:
        total_len = sig_bytes[1]
        if total_len + 2 != len(sig_bytes) or sig_bytes[2] != 0x02:
            raise ValueError("malformed DER signature")
        rlen = sig_bytes[3]
        idx = 4 + rlen
        if idx + 2 > len(sig_bytes) or sig_bytes[idx] != 0x02:
            raise ValueError("malformed DER signature")
        slen = sig_bytes[idx + 1]
        if idx + 2 + slen != len(sig_bytes):
            raise ValueError("malformed DER signature")
        r = int.from_bytes(sig_bytes[4:idx], "big")
        s = int.from_bytes(sig_bytes[idx + 2:], "big")
        return r, s
    raise ValueError("unsupported P-256 signature format")


def verify_p256_ecdsa(pub_hex: str, message: bytes, sig_hex: str, *, force_pure_python: bool = False) -> str:
    """Verify a P-256 ECDSA-SHA256 signature and return the canonical compressed public key hex."""
    (qx, qy), compressed_hex = parse_p256_pubkey(pub_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    r, s = _parse_p256_signature(sig_bytes)
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        raise ValueError("ECDSA signature scalars out of range")

    if _HAS_CRYPTOGRAPHY and not force_pure_python:
        try:
            pub = _crypto_ec.EllipticCurvePublicKey.from_encoded_point(
                _crypto_ec.SECP256R1(), bytes.fromhex(compressed_hex)
            )
            der_sig = _encode_dss(r, s)
            pub.verify(der_sig, message, _crypto_ec.ECDSA(_crypto_hashes.SHA256()))
            return compressed_hex
        except InvalidSignature as exc:
            raise ValueError("invalid P-256 signature") from exc

    # Pure-Python ECDSA verification
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    pt = _point_add(_scalar_mult(u1, _P256_G), _scalar_mult(u2, (qx, qy)))
    if pt is None or (pt[0] % _P256_N) != r:
        raise ValueError("invalid P-256 signature")
    return compressed_hex


# ==================== Domain-Separated Merkle Tree ====================

def merkle_leaf_hash(network: str, rp_id: str, ziden_id: str, fp_commit: str, first_seen: int) -> str:
    body = f"ZIden/leaf/v1|{network}|{rp_id}|{ziden_id}|{fp_commit}|{int(first_seen)}".encode("utf-8")
    return sha256_hex(b"\x00" + body)


def _merkle_node_hash(left_hex: str, right_hex: str) -> str:
    return sha256_hex(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def build_merkle_tree(leaves: List[str]) -> Tuple[str, List[List[Dict[str, str]]]]:
    """Build a domain-separated binary SHA-256 Merkle tree.
    Returns (root_hex, proofs) where proofs[i] is the inclusion path for leaves[i].
    """
    if not leaves:
        raise ValueError("cannot build Merkle tree from empty leaf list")
    levels: List[List[str]] = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt: List[str] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else cur[i]
            nxt.append(_merkle_node_hash(left, right))
        levels.append(nxt)

    root = levels[-1][0]
    proofs: List[List[Dict[str, str]]] = []
    for idx in range(len(leaves)):
        path: List[Dict[str, str]] = []
        pos = idx
        for lvl in levels[:-1]:
            if pos % 2 == 0:
                sib_pos = pos + 1 if pos + 1 < len(lvl) else pos
                path.append({"side": "right", "hash": lvl[sib_pos]})
            else:
                path.append({"side": "left", "hash": lvl[pos - 1]})
            pos //= 2
        proofs.append(path)
    return root, proofs


def verify_merkle_proof(leaf_hex: str, proof: List[Dict[str, str]], expected_root: str) -> bool:
    """Independently verify that `leaf_hex` belongs to `expected_root`."""
    cur = leaf_hex
    for step in proof:
        side = step.get("side")
        sib = step.get("hash", "")
        if not _HEX64.fullmatch(sib):
            return False
        if side == "right":
            cur = _merkle_node_hash(cur, sib)
        elif side == "left":
            cur = _merkle_node_hash(sib, cur)
        else:
            return False
    return cur == expected_root


# ==================== Identity Context & Anchor Backends ====================

@dataclass
class ZIdenContext:
    verified: bool
    auth_level: str          # "p256" | "soft" | "anonymous"
    ziden_id: str            # 64-hex (p256) or "soft:<32-hex>" or ""
    pubkey: str              # compressed P-256 hex or ""
    fp_commit: str           # 64-hex domain-salted fingerprint commitment or ""
    rp_id: str
    network: str
    error: str = ""

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "verified": self.verified,
            "auth_level": self.auth_level,
            "ziden_id": self.ziden_id,
            "fp_commit": self.fp_commit[:16] + "..." if self.fp_commit else "",
            "rp_id": self.rp_id,
            "network": self.network,
        }


def compute_ziden_id(network: str, rp_id: str, compressed_pubkey: str) -> str:
    return sha256_hex(f"ZIden/id/v1|{network}|{rp_id}|{compressed_pubkey}".encode("utf-8"))


class LocalChainAnchorBackend:
    """Zero-config hash-chained local anchor log (always available, zero network dependency)."""

    name = "local_chain"

    def publish(self, batch_doc: Dict[str, Any]) -> Dict[str, Any]:
        batch_hash = sha256_hex(canonical_json(batch_doc))
        return {
            "backend": self.name,
            "chain_tx_ref": f"local-chain:{batch_doc['batch_id']}:{batch_hash[:24]}",
            "batch_hash": batch_hash,
            "status": "anchored_local",
        }


class ZioktHttpAnchorBackend:
    """Posts `ziden.anchor-batch.v1` to a remote Ziokt Gateway / Corium Anchor HTTP endpoint."""

    name = "ziokt_http"

    def __init__(self, endpoint_url: str, bearer_token: str = "", timeout: float = 10.0):
        self.endpoint_url = endpoint_url
        self.bearer_token = bearer_token
        self.timeout = timeout

    def publish(self, batch_doc: Dict[str, Any]) -> Dict[str, Any]:
        data = canonical_json(batch_doc)
        headers = {"Content-Type": "application/json"}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        req = urllib.request.Request(self.endpoint_url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
        batch_hash = sha256_hex(data)
        return {
            "backend": self.name,
            "chain_tx_ref": str(parsed.get("tx_ref") or parsed.get("digest") or f"ziokt-http:{batch_hash[:24]}"),
            "batch_hash": batch_hash,
            "status": "anchored_ziokt_http",
            "response": parsed,
        }


class ZioktPublisherAnchorBackend:
    """Anchors directly via Ziokt `ziokt.protocol_publisher.Publisher` (`content.publish`)
    and preserves the real native `transaction_hash` + `inclusion()` block confirmation lookup.

    Supports both:
    1. Standard Publisher config JSON: `{"gateway": "<path>", "federation": "<path>"}`
    2. Ziokt oneclick `node-config.json` (inline dict): automatically resolves
       `cfg["publisher_config"]`, sibling `publisher-config.json`, or `gateway.json` +
       `federation.json` under `ziokt_root` / config directory; otherwise raises a clear ValueError.
    """

    name = "ziokt_publisher"

    def __init__(self, ziokt_root: str, config_path: str):
        self.ziokt_root = ziokt_root
        self.config_path = config_path

    def _resolve_publisher_config(self) -> Dict[str, Any]:
        with open(self.config_path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        if not isinstance(cfg, dict):
            raise ValueError(f"Invalid Ziokt publisher config (expected JSON object): {self.config_path}")

        # Case 1: Standard Publisher config with file paths
        if isinstance(cfg.get("gateway"), str) and isinstance(cfg.get("federation"), str):
            return cfg

        # Case 2: Explicit pointer inside node-config.json
        pub_ptr = cfg.get("publisher_config")
        if isinstance(pub_ptr, str) and pub_ptr.strip():
            ptr_path = pub_ptr if os.path.isabs(pub_ptr) else os.path.join(self.ziokt_root, pub_ptr)
            if os.path.exists(ptr_path):
                with open(ptr_path, "r", encoding="utf-8") as fh:
                    sub = json.load(fh)
                if isinstance(sub, dict) and isinstance(sub.get("gateway"), str) and isinstance(sub.get("federation"), str):
                    return sub

        # Case 3: Discover sibling publisher-config.json or gateway.json + federation.json
        search_dirs = [os.path.dirname(os.path.abspath(self.config_path)), os.path.abspath(self.ziokt_root)]
        for base in search_dirs:
            cand = os.path.join(base, "publisher-config.json")
            if os.path.exists(cand) and os.path.abspath(cand) != os.path.abspath(self.config_path):
                with open(cand, "r", encoding="utf-8") as fh:
                    sub = json.load(fh)
                if isinstance(sub, dict) and isinstance(sub.get("gateway"), str) and isinstance(sub.get("federation"), str):
                    return sub
            gw = os.path.join(base, "gateway.json")
            fed = os.path.join(base, "federation.json")
            if os.path.exists(gw) and os.path.exists(fed):
                return {"gateway": gw, "federation": fed}

        raise ValueError(
            f"Ziokt publisher config '{self.config_path}' is an inline node-config.json without "
            f"'gateway'/'federation' file paths. Provide a publisher-config.json containing "
            '{"gateway": "<path>", "federation": "<path>"} or place gateway.json & federation.json in ' + repr(self.ziokt_root) + "."
        )

    def _publisher(self):
        from ziokt.protocol_publisher import Publisher  # type: ignore

        cfg = self._resolve_publisher_config()
        return Publisher(self.ziokt_root, cfg)

    def publish(self, batch_doc: Dict[str, Any]) -> Dict[str, Any]:
        pub = self._publisher()
        batch_hash = sha256_hex(canonical_json(batch_doc))
        tx_hash = pub.operation(batch_hash, "ziden", {**batch_doc, "commitment_hash": batch_hash})
        inc = pub.inclusion(tx_hash)
        reg = inc.get("chain_registration", "submitted")
        return {
            "backend": self.name,
            "chain_tx_ref": tx_hash,
            "batch_hash": batch_hash,
            "status": f"ziokt_{reg}",
            "inclusion": inc.get("inclusion"),
        }

    def lookup_inclusion(self, chain_tx_ref: str) -> Optional[Dict[str, Any]]:
        if not chain_tx_ref or not _HEX64.fullmatch(chain_tx_ref):
            return None
        pub = self._publisher()
        return pub.inclusion(chain_tx_ref)


# ==================== ZIden Engine ====================

class ZIdenEngine:
    """Reusable ZIden verification, SQLite storage, and async Merkle anchoring engine."""

    def __init__(
        self,
        db_path: str,
        rp_id: str,
        network: str = "Ziokt-TNS",
        *,
        soft_mode: bool = True,
        anchor_interval_sec: int = 300,
        anchor_batch_size: int = 50,
        anchor_backend: Optional[Any] = None,
        clock: Callable[[], float] = time.time,
        pq_policy=None,
    ):
        self.db_path = db_path
        self.rp_id = rp_id
        self.network = network
        self.soft_mode = soft_mode
        self.pq_policy = pq_policy
        self.anchor_interval_sec = max(5, int(anchor_interval_sec))
        self.anchor_batch_size = max(1, int(anchor_batch_size))
        self.anchor_backend = anchor_backend or self._build_backend_from_env()
        self.clock = clock
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self.init_schema()

    @staticmethod
    def _build_backend_from_env() -> Any:
        mode = os.environ.get("ZIDEN_ANCHOR_BACKEND", "local_chain").strip().lower()
        if mode == "ziokt_http" and os.environ.get("ZIDEN_ANCHOR_URL"):
            return ZioktHttpAnchorBackend(
                os.environ["ZIDEN_ANCHOR_URL"].strip(),
                os.environ.get("ZIDEN_ANCHOR_TOKEN", "").strip(),
            )
        if mode == "ziokt_publisher" and os.environ.get("ZIDEN_ZIOKT_ROOT") and os.environ.get("ZIDEN_ZIOKT_CONFIG"):
            return ZioktPublisherAnchorBackend(
                os.environ["ZIDEN_ZIOKT_ROOT"].strip(),
                os.environ["ZIDEN_ZIOKT_CONFIG"].strip(),
            )
        return LocalChainAnchorBackend()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS ziden_identities (
                        ziden_id TEXT PRIMARY KEY,
                        rp_id TEXT NOT NULL,
                        network TEXT NOT NULL,
                        auth_level TEXT NOT NULL,
                        pubkey TEXT NOT NULL DEFAULT '',
                        fp_commit TEXT NOT NULL DEFAULT '',
                        first_fp_commit TEXT NOT NULL DEFAULT '',
                        first_seen INTEGER NOT NULL,
                        last_seen INTEGER NOT NULL,
                        seen_count INTEGER NOT NULL DEFAULT 1,
                        leaf_hash TEXT NOT NULL,
                        anchor_batch_id TEXT,
                        merkle_proof_json TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_ziden_unanchored
                        ON ziden_identities(anchor_batch_id, first_seen);
                    CREATE INDEX IF NOT EXISTS idx_ziden_fp
                        ON ziden_identities(fp_commit);

                    CREATE TABLE IF NOT EXISTS ziden_nonces (
                        ziden_id TEXT NOT NULL,
                        nonce TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY (ziden_id, nonce)
                    );
                    CREATE INDEX IF NOT EXISTS idx_ziden_nonces_exp
                        ON ziden_nonces(expires_at);

                    CREATE TABLE IF NOT EXISTS ziden_anchor_batches (
                        batch_id TEXT PRIMARY KEY,
                        network TEXT NOT NULL,
                        rp_id TEXT NOT NULL,
                        prev_batch_hash TEXT NOT NULL,
                        merkle_root TEXT NOT NULL,
                        leaf_count INTEGER NOT NULL,
                        first_seen_min INTEGER NOT NULL,
                        first_seen_max INTEGER NOT NULL,
                        created_at INTEGER NOT NULL,
                        batch_hash TEXT NOT NULL,
                        backend TEXT NOT NULL,
                        chain_tx_ref TEXT NOT NULL,
                        status TEXT NOT NULL,
                        batch_json TEXT NOT NULL
                    );
                    """
                )
                cols = {r[1] for r in conn.execute("PRAGMA table_info(ziden_identities)").fetchall()}
                if "first_fp_commit" not in cols:
                    conn.execute("ALTER TABLE ziden_identities ADD COLUMN first_fp_commit TEXT NOT NULL DEFAULT ''")
                    conn.execute("UPDATE ziden_identities SET first_fp_commit = fp_commit WHERE first_fp_commit = ''")
                conn.commit()
            finally:
                conn.close()

    def _consume_nonce(self, conn: sqlite3.Connection, ziden_id: str, nonce: str, now: int) -> bool:
        conn.execute("DELETE FROM ziden_nonces WHERE expires_at < ?", (now,))
        cnt = conn.execute("SELECT COUNT(*) FROM ziden_nonces").fetchone()[0]
        if cnt >= MAX_NONCE_WINDOW_ROWS:
            conn.execute(
                "DELETE FROM ziden_nonces WHERE rowid IN (SELECT rowid FROM ziden_nonces ORDER BY expires_at ASC LIMIT ?)",
                (MAX_NONCE_WINDOW_ROWS // 10,),
            )
        try:
            conn.execute(
                "INSERT INTO ziden_nonces (ziden_id, nonce, expires_at) VALUES (?, ?, ?)",
                (ziden_id, nonce, now + MAX_CLOCK_SKEW_SECONDS + 30),
            )
            return True
        except sqlite3.IntegrityError:
            return False

    def _record_identity(
        self, conn: sqlite3.Connection, ziden_id: str, auth_level: str, pubkey: str, fp_commit: str, now: int
    ) -> None:
        row = conn.execute(
            "SELECT ziden_id, auth_level, pubkey, fp_commit FROM ziden_identities WHERE ziden_id = ?",
            (ziden_id,),
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE ziden_identities SET last_seen = ?, seen_count = seen_count + 1, "
                "fp_commit = CASE WHEN ? != '' THEN ? ELSE fp_commit END WHERE ziden_id = ?",
                (now, fp_commit, fp_commit, ziden_id),
            )
        else:
            leaf = merkle_leaf_hash(self.network, self.rp_id, ziden_id, fp_commit, now)
            conn.execute(
                """
                INSERT INTO ziden_identities
                    (ziden_id, rp_id, network, auth_level, pubkey, fp_commit, first_fp_commit, first_seen, last_seen, seen_count, leaf_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (ziden_id, self.rp_id, self.network, auth_level, pubkey, fp_commit, fp_commit, now, now, leaf),
            )

    def verify_request(
        self,
        header_value: Optional[str],
        *,
        method: str,
        path: str,
        body_bytes: bytes = b"",
        require_crypto: bool = False,
    ) -> ZIdenContext:
        """Verify `X-ZIden-Proof` header.
        - Valid P-256 proof -> verified=True, auth_level="p256", recorded & queued for Merkle anchoring.
        - Soft fingerprint-only header (when WebCrypto unavailable & soft_mode=True) -> auth_level="soft".
        - Missing header -> allowed as auth_level="anonymous" if not require_crypto and soft_mode=True.
        - Tampered / replayed / expired cryptographic proof -> always verified=False with explicit error.
        """
        if self.pq_policy is not None:
            return self._verify_native(header_value,method.upper(),path,body_bytes)
        if not header_value:
            return ZIdenContext(
                verified=not require_crypto and self.soft_mode,
                auth_level="anonymous",
                ziden_id="",
                pubkey="",
                fp_commit="",
                rp_id=self.rp_id,
                network=self.network,
                error="" if (not require_crypto and self.soft_mode) else "missing X-ZIden-Proof header",
            )

        if len(header_value) > MAX_PROOF_HEADER_BYTES:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "proof header too large")

        try:
            envelope = json.loads(_b64url_decode(header_value.strip()).decode("utf-8"))
        except Exception:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "malformed proof encoding")

        if not isinstance(envelope, dict) or envelope.get("schema") != PROOF_SCHEMA:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "unsupported proof schema")

        mode = envelope.get("mode", "p256")
        fp_commit = str(envelope.get("fp_commit", "")).lower()
        if fp_commit and not _HEX64.fullmatch(fp_commit):
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "invalid fp_commit format")

        now = int(self.clock())

        # Graceful fallback for legacy browsers without WebCrypto
        if mode == "soft_fp":
            if require_crypto or not self.soft_mode or not fp_commit:
                return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "cryptographic proof required")
            if envelope.get("rp_id") != self.rp_id or envelope.get("network") != self.network:
                return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "scope mismatch")
            ziden_id = f"soft:{fp_commit[:32]}"
            with self._lock:
                conn = self._connect()
                try:
                    self._record_identity(conn, ziden_id, "soft", "", fp_commit, now)
                    conn.commit()
                finally:
                    conn.close()
            return ZIdenContext(True, "soft", ziden_id, "", fp_commit, self.rp_id, self.network)

        if mode != "p256":
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "unsupported auth mode")

        payload = envelope.get("payload")
        sig_hex = envelope.get("signature")
        if not isinstance(payload, dict) or not isinstance(sig_hex, str):
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "missing payload or signature")

        expected_keys = {"schema", "network", "rp_id", "pubkey", "fp_commit", "ts", "nonce", "method", "path", "body_sha256"}
        if set(payload.keys()) != expected_keys:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "unexpected payload fields")

        if payload["schema"] != PROOF_SCHEMA or payload["network"] != self.network or payload["rp_id"] != self.rp_id:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "network or rp_id mismatch")

        ts = payload["ts"]
        if type(ts) is not int or abs(now - ts) > MAX_CLOCK_SKEW_SECONDS:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "proof timestamp expired")

        nonce = payload["nonce"]
        if not isinstance(nonce, str) or not _HEX_NONCE.fullmatch(nonce):
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "invalid nonce")

        p_fp = payload["fp_commit"]
        if p_fp and (not isinstance(p_fp, str) or not _HEX64.fullmatch(p_fp)):
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "invalid payload fp_commit")

        if payload["method"].upper() != method.upper() or payload["path"] != path:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "request method/path mismatch")

        actual_body_hash = sha256_hex(body_bytes)
        if payload["body_sha256"] != actual_body_hash:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "request body digest mismatch")

        message = (PROOF_DOMAIN + "\n").encode("utf-8") + canonical_json(payload)
        try:
            compressed_pub = verify_p256_ecdsa(payload["pubkey"], message, sig_hex)
        except Exception as exc:
            return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, f"signature rejected: {exc}")

        ziden_id = compute_ziden_id(self.network, self.rp_id, compressed_pub)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if not self._consume_nonce(conn, ziden_id, nonce, now):
                    conn.rollback()
                    return ZIdenContext(False, "anonymous", "", "", "", self.rp_id, self.network, "proof nonce replayed")
                self._record_identity(conn, ziden_id, "p256", compressed_pub, p_fp, now)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        # Trigger eager anchor check in background if unanchored queue reached batch threshold
        if self._worker is not None and self._pending_count() >= self.anchor_batch_size:
            threading.Thread(target=self.flush_anchor_batch, daemon=True).start()

        return ZIdenContext(True, "p256", ziden_id, compressed_pub, p_fp, self.rp_id, self.network)

    def _verify_native(self, header, method, path, body):
        from .pq_ziden import verify
        now = int(self.clock())
        try:
            identity, credential, nonce, expiry = verify(
                self.pq_policy,header,self.network,self.rp_id,method,path,body,now)
            with self._lock:
                from contextlib import closing
                with closing(self._connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("DELETE FROM ziden_nonces WHERE expires_at < ?",(now,))
                    if db.execute("SELECT count(*) FROM ziden_nonces").fetchone()[0] >= MAX_NONCE_WINDOW_ROWS:
                        raise ValueError("native nonce window at capacity")
                    if db.execute("INSERT OR IGNORE INTO ziden_nonces VALUES(?,?,?)",
                                  (identity,nonce,expiry)).rowcount != 1:
                        raise ValueError("native proof replay")
                    self._record_identity(db,identity,"pq",credential,"",now)
        except (ValueError, TypeError, KeyError):
            self.pq_policy.report("rejected")
            return ZIdenContext(False,"anonymous","","","",self.rp_id,self.network,
                                "native ZIden proof rejected")
        self.pq_policy.report("authenticated")
        if self._worker is not None and self._pending_count() >= self.anchor_batch_size:
            threading.Thread(target=self.flush_anchor_batch,daemon=True).start()
        return ZIdenContext(True,"pq",identity,credential,"",self.rp_id,self.network)

    def _pending_count(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM ziden_identities WHERE anchor_batch_id IS NULL AND network = ? AND rp_id = ?", (self.network, self.rp_id)).fetchone()[0])
        finally:
            conn.close()

    def flush_anchor_batch(self, max_items: int = 512) -> Optional[Dict[str, Any]]:
        """Aggregate unanchored identities into a Merkle tree and publish to the configured chain backend."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT ziden_id, leaf_hash, first_seen FROM ziden_identities "
                    "WHERE anchor_batch_id IS NULL AND network = ? AND rp_id = ? "
                    "ORDER BY first_seen ASC, ziden_id ASC LIMIT ?",
                    (self.network, self.rp_id, max_items),
                ).fetchall()
                if not rows:
                    return None

                leaves = [r["leaf_hash"] for r in rows]
                merkle_root, proofs = build_merkle_tree(leaves)
                prev_row = conn.execute(
                    "SELECT batch_hash FROM ziden_anchor_batches WHERE network = ? AND rp_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                    (self.network, self.rp_id),
                ).fetchone()
                prev_batch_hash = prev_row["batch_hash"] if prev_row else ("0" * 64)

                now = int(self.clock())
                batch_id = f"zb-{now}-{secrets.token_hex(4)}"
                batch_doc = {
                    "schema": ANCHOR_BATCH_SCHEMA,
                    "network": self.network,
                    "rp_id": self.rp_id,
                    "batch_id": batch_id,
                    "prev_batch_hash": prev_batch_hash,
                    "merkle_root": merkle_root,
                    "leaf_count": len(rows),
                    "first_seen_min": int(rows[0]["first_seen"]),
                    "first_seen_max": int(rows[-1]["first_seen"]),
                    "created_at": now,
                }
                pub_res = self.anchor_backend.publish(batch_doc)
                batch_hash = pub_res.get("batch_hash") or sha256_hex(canonical_json(batch_doc))
                chain_tx_ref = pub_res.get("chain_tx_ref", "")
                status = pub_res.get("status", "anchored")
                backend_name = pub_res.get("backend", getattr(self.anchor_backend, "name", "custom"))

                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO ziden_anchor_batches
                        (batch_id, network, rp_id, prev_batch_hash, merkle_root, leaf_count,
                         first_seen_min, first_seen_max, created_at, batch_hash, backend, chain_tx_ref, status, batch_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        batch_id,
                        self.network,
                        self.rp_id,
                        prev_batch_hash,
                        merkle_root,
                        len(rows),
                        batch_doc["first_seen_min"],
                        batch_doc["first_seen_max"],
                        now,
                        batch_hash,
                        backend_name,
                        chain_tx_ref,
                        status,
                        canonical_json(batch_doc).decode("utf-8"),
                    ),
                )
                for r, proof in zip(rows, proofs):
                    conn.execute(
                        "UPDATE ziden_identities SET anchor_batch_id = ?, merkle_proof_json = ? WHERE ziden_id = ?",
                        (batch_id, json.dumps(proof, separators=(",", ":")), r["ziden_id"]),
                    )
                conn.commit()
                return {
                    **batch_doc,
                    "batch_hash": batch_hash,
                    "backend": backend_name,
                    "chain_tx_ref": chain_tx_ref,
                    "status": status,
                }
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def get_receipt(self, ziden_id: str) -> Optional[Dict[str, Any]]:
        """Return verifiable identity receipt + Merkle inclusion proof for a given ziden_id."""
        if not ziden_id:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM ziden_identities WHERE ziden_id = ?",
                (ziden_id,),
            ).fetchone()
            if not row:
                return None
            first_fp = row["first_fp_commit"] if "first_fp_commit" in row.keys() and row["first_fp_commit"] else row["fp_commit"]
            expected_leaf = merkle_leaf_hash(row["network"], row["rp_id"], row["ziden_id"], first_fp, row["first_seen"])
            receipt: Dict[str, Any] = {
                "schema": "ziden.receipt.v2",
                "ziden_id": row["ziden_id"],
                "rp_id": row["rp_id"],
                "network": row["network"],
                "auth_level": row["auth_level"],
                "first_fp_commit": first_fp,
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "seen_count": row["seen_count"],
                "leaf_hash": row["leaf_hash"],
                "leaf_recompute_valid": expected_leaf == row["leaf_hash"],
                "anchored": bool(row["anchor_batch_id"]),
                "anchor": None,
            }
            if row["anchor_batch_id"]:
                brow = conn.execute(
                    "SELECT * FROM ziden_anchor_batches WHERE batch_id = ?",
                    (row["anchor_batch_id"],),
                ).fetchone()
                if brow:
                    proof = json.loads(row["merkle_proof_json"] or "[]")
                    status_val = brow["status"]
                    inclusion_info = None
                    lookup_fn = getattr(self.anchor_backend, "lookup_inclusion", None)
                    if callable(lookup_fn) and _HEX64.fullmatch(brow["chain_tx_ref"]):
                        try:
                            inc = lookup_fn(brow["chain_tx_ref"])
                            if isinstance(inc, dict):
                                inclusion_info = inc.get("inclusion")
                                reg = inc.get("chain_registration")
                                if reg:
                                    status_val = f"ziokt_{reg}"
                                    if status_val != brow["status"]:
                                        conn.execute(
                                            "UPDATE ziden_anchor_batches SET status = ? WHERE batch_id = ?",
                                            (status_val, brow["batch_id"]),
                                        )
                                        conn.commit()
                        except Exception:
                            pass
                    receipt["anchor"] = {
                        "batch_id": brow["batch_id"],
                        "merkle_root": brow["merkle_root"],
                        "prev_batch_hash": brow["prev_batch_hash"],
                        "batch_hash": brow["batch_hash"],
                        "leaf_count": brow["leaf_count"],
                        "backend": brow["backend"],
                        "chain_tx_ref": brow["chain_tx_ref"],
                        "status": status_val,
                        "inclusion": inclusion_info,
                        "created_at": brow["created_at"],
                        "merkle_proof": proof,
                        "proof_valid": verify_merkle_proof(row["leaf_hash"], proof, brow["merkle_root"]),
                    }
            return receipt
        finally:
            conn.close()

    def issue_app_assertion(
        self,
        ziden_id: str,
        scope: str,
        claims: Dict[str, Any],
        secret_key: bytes,
        *,
        ttl_sec: int = 3600,
    ) -> str:
        """Issue an extensible, RP/network-scoped signed ZIden application assertion (`ziden.assertion.v1`)."""
        now = int(self.clock())
        payload = {
            "schema": "ziden.assertion.v1",
            "ziden_id": ziden_id,
            "rp_id": self.rp_id,
            "network": self.network,
            "scope": scope,
            "claims": claims,
            "iat": now,
            "exp": now + max(1, int(ttl_sec)),
        }
        raw = canonical_json(payload)
        sig = hmac.new(secret_key, b"ZIden/assertion/v1|" + raw, hashlib.sha256).hexdigest()
        return f"{base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')}.{sig}"

    def verify_app_assertion(
        self,
        token: str,
        secret_key: bytes,
        *,
        legacy_secret_keys: Sequence[bytes] = (),
        expected_scope: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Verify a `ziden.assertion.v1` token against current or legacy secret keys."""
        if not token or "." not in token:
            return None
        try:
            body_b64, sig = token.rsplit(".", 1)
            raw = base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4))
            keys = [secret_key, *list(legacy_secret_keys)]
            matched = False
            for k in keys:
                if not k:
                    continue
                expected = hmac.new(k, b"ZIden/assertion/v1|" + raw, hashlib.sha256).hexdigest()
                if hmac.compare_digest(sig, expected):
                    matched = True
                    break
            if not matched:
                return None
            data = json.loads(raw.decode("utf-8"))
            if data.get("schema") != "ziden.assertion.v1":
                return None
            if data.get("rp_id") != self.rp_id or data.get("network") != self.network:
                return None
            if expected_scope and data.get("scope") != expected_scope:
                return None
            if int(data.get("exp", 0)) < int(self.clock()):
                return None
            return data
        except Exception:
            return None

    def stats(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            total = conn.execute(
                "SELECT COUNT(*) FROM ziden_identities WHERE network = ? AND rp_id = ?",
                (self.network, self.rp_id),
            ).fetchone()[0]
            anchored = conn.execute(
                "SELECT COUNT(*) FROM ziden_identities WHERE anchor_batch_id IS NOT NULL AND network = ? AND rp_id = ?",
                (self.network, self.rp_id),
            ).fetchone()[0]
            batches = conn.execute(
                "SELECT COUNT(*) FROM ziden_anchor_batches WHERE network = ? AND rp_id = ?",
                (self.network, self.rp_id),
            ).fetchone()[0]
            latest = conn.execute(
                "SELECT batch_id, merkle_root, chain_tx_ref, status, created_at FROM ziden_anchor_batches "
                "WHERE network = ? AND rp_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (self.network, self.rp_id),
            ).fetchone()
            return {
                "rp_id": self.rp_id,
                "network": self.network,
                "backend": getattr(self.anchor_backend, "name", "custom"),
                "identities_total": total,
                "identities_anchored": anchored,
                "identities_pending": total - anchored,
                "batches_total": batches,
                "latest_batch": dict(latest) if latest else None,
            }
        finally:
            conn.close()

    def start_background_anchoring(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return
        self._stop_event.clear()

        def _loop():
            while not self._stop_event.wait(self.anchor_interval_sec):
                try:
                    self.flush_anchor_batch()
                except Exception as exc:
                    print(f"[ZIden] background anchor error: {exc}")

        self._worker = threading.Thread(target=_loop, name="ziden-anchor-worker", daemon=True)
        self._worker.start()

    def stop_background_anchoring(self) -> None:
        self._stop_event.set()
        if self._worker is not None:
            self._worker.join(timeout=2)
            self._worker = None
