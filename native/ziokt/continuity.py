"""Offline Phoenix and Liquid recovery bundles for a pinned Corium/Lithium scope."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
from contextlib import closing
import hashlib
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import tempfile

from .config import source_bytes
from .lithium import Manifest, Store, private_key
from .protocol import ProtocolError, encoded, identifier, secure_read, strict_json
from .recovery import export_bundle, import_bundle
from .tc16_routes import checked_digest

MAX_PHOENIX = capacity("CONTINUITY_MAX_PHOENIX", 64 * 1024 * 1024)
MAX_LIQUID = capacity("CONTINUITY_MAX_LIQUID", 48 * 1024 * 1024)
MAX_BUNDLE = capacity("CONTINUITY_MAX_BUNDLE", 65 * 1024 * 1024)
LIMITS = {"phoenix.json": MAX_PHOENIX, "liquid.json": 1024 * 1024,
          "liquid.db": MAX_LIQUID, "exodus.json": 1024 * 1024}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Artifacts(dict):
    def put(self, raw, expected=None):
        key = "sha256:" + sha(raw)
        if expected is not None and key != expected:
            raise ProtocolError("ARTIFACT_DIGEST_MISMATCH", "checkpoint object digest differs")
        self[key] = raw
        return key


def open_db(path):
    return closing(sqlite3.connect(Path(path).absolute().as_uri() + "?mode=ro", uri=True, timeout=5))


def backup_liquid(source, destination):
    """Copy a consistent snapshot from a live reader, including committed WAL frames."""
    def limit(_, remaining, total):
        if total * page_size > MAX_LIQUID:
            raise ProtocolError("RECOVERY_LIMIT", "Liquid SQLite image exceeds the checkpoint budget")
    with open_db(source) as reader, closing(sqlite3.connect(destination)) as writer:
        page_size = reader.execute("PRAGMA page_size").fetchone()[0]
        if reader.execute("PRAGMA page_count").fetchone()[0] * page_size > MAX_LIQUID:
            raise ProtocolError("RECOVERY_LIMIT", "Liquid SQLite image exceeds the checkpoint budget")
        reader.backup(writer, pages=128, progress=limit)
    destination.chmod(0o600)


class NativeRehearsal:
    def __init__(self, script, digest):
        self.code = source_bytes(script)
        if sha(self.code) != checked_digest(digest):
            raise ProtocolError("STALE_PROVIDER", "Corium source differs from the pinned digest")

    def run(self, staging, network, *args):
        script = staging / "corix_v108.sh"
        script.write_bytes(self.code)
        env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "LANG", "LC_ALL"}}
        env.update(CORIUM_ROOT=str(staging / "corium"), CORIUM_TEST_NO_DAEMONS="1")
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as diagnostics:
            process = subprocess.Popen(["bash", str(script), "--network", network, *map(str, args)],
                                       stdin=subprocess.DEVNULL, stdout=output, stderr=diagnostics,
                                       env=env, start_new_session=True, umask=0o077)
            try:
                process.wait(timeout=90)
            except subprocess.TimeoutExpired as exc:
                raise ProtocolError("RECOVERY_TIMEOUT", "native rehearsal timed out") from exc
            finally:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
            if process.returncode:
                diagnostics.seek(0)
                message = diagnostics.read(2048).decode("utf-8", errors="replace").splitlines()
                raise ProtocolError("RECOVERY_REHEARSAL", message[-1] if message else "native rehearsal rejected the input")
            output.seek(0)
            return strict_json(output.read(8193), 8192)

    def verify(self, staging, network, phoenix, certificate=None):
        digest = sha(secure_read(phoenix, MAX_PHOENIX))
        result = self.run(staging, network, "phoenix", "rehearse", phoenix, digest)
        if result.get("schema") != "corium.phoenix-rehearsal.v1" or result.get("snapshot_sha256") != digest:
            raise ProtocolError("RECOVERY_REHEARSAL", "unexpected native rehearsal result")
        if certificate:
            exodus = self.run(staging, network, "exodus", "verify-certificate", certificate, phoenix, digest)
            if not exodus.get("quorum") or exodus.get("snapshot_sha256") != digest:
                raise ProtocolError("RECOVERY_QUORUM", "Exodus quorum did not verify")
            result["exodus"] = exodus
        return result


def pack(args, native):
    from .cli import write_binary_exclusive
    if not 0 <= args.epoch <= 2**53 - 1:
        raise ValueError("bounded nonnegative recovery epoch required")
    manifest = Manifest.load(args.manifest)
    policy = manifest.document()
    objects = Artifacts()
    with tempfile.TemporaryDirectory(prefix="lithium-checkpoint-") as directory:
        root = Path(directory)
        payloads = {"phoenix.json": secure_read(args.phoenix, MAX_PHOENIX, private=None), "liquid.json": manifest.raw}
        if args.exodus:
            payloads["exodus.json"] = secure_read(args.exodus, LIMITS["exodus.json"], private=None)
        for name, raw in payloads.items():
            (root / name).write_bytes(raw)
            (root / name).chmod(0o600)
        phoenix = native.verify(root, policy["network"], root / "phoenix.json",
                                root / "exodus.json" if args.exodus else None)
        with open_db(args.chain_db) as chain:
            chain.execute("BEGIN")
            genesis = chain.execute("SELECT hash FROM blocks WHERE height=0").fetchone()
            anchor = chain.execute("SELECT hash FROM blocks WHERE height=?", (phoenix["anchor_height"],)).fetchone()
        if genesis != (policy["genesis_hash"],) or anchor != (phoenix["anchor_hash"],):
            raise ProtocolError("RECOVERY_SCOPE", "Phoenix anchor and Liquid manifest must match the supplied Corium history")
        backup_liquid(args.liquid_db, root / "copied.db")
        source = Store(root / "copied.db", manifest)
        # Check the captured history and projections before publishing a fresh image without peer cursors.
        liquid = source.verify()
        if source.rebuild(root / "liquid.db") != liquid:
            raise ProtocolError("RECOVERY_RACE", "Liquid capture changed during local rehearsal")
        payloads["liquid.db"] = secure_read(root / "liquid.db", MAX_LIQUID)
        entries = {name: objects.put(raw) for name, raw in payloads.items()}
        checkpoints = {"schema": "ziokt.lithium-continuity.v1", "network": policy["network"],
                       "source_genesis": policy["genesis_hash"], "phoenix": phoenix, "liquid": liquid,
                       "files": entries}
        identifier(args.federation, "federation")
        envelope = {"schema": "ziokt.recovery.v1", "federation_id": args.federation,
                    "epoch": args.epoch, "checkpoints": checkpoints}
        result = export_bundle(envelope, list(dict.fromkeys(entries.values())), objects,
                               private_key(args.signing_key), private_key(args.encryption_key))
        write_binary_exclusive(args.output, result)
        return {"sha256": sha(result), **envelope}


def recover(args, native):
    from .cli import write_binary_exclusive
    if not 0 <= args.minimum_epoch <= 2**53 - 1:
        raise ValueError("bounded nonnegative minimum epoch required")
    objects = Artifacts()
    raw = secure_read(args.bundle, MAX_BUNDLE, private=None)
    # Verify the exact bytes that native recovery will consume, before parsing.
    pq_fields = [getattr(args, field, None) for field in ('pq_public_key', 'pq_fingerprint', 'pq_signature')]
    pq_evidence = None
    if any(value is not None for value in pq_fields) or getattr(args, 'require_pq', False):
        if not all(pq_fields):
            raise ProtocolError("PQ_ATTESTATION", "all three PQ verification parameters required")
        from .pq_attestation import verify
        pq_evidence = verify(raw, 'continuity', *pq_fields)
    identifier(args.federation, "federation")
    imported = import_bundle(raw, objects, checked_digest(args.publisher), private_key(args.encryption_key),
                             federation=args.federation, minimum_epoch=args.minimum_epoch)
    envelope = imported["manifest"]
    scope = envelope["checkpoints"]
    if (not isinstance(scope, dict) or scope.keys() != {"schema", "network", "source_genesis", "phoenix", "liquid", "files"}
            or scope["schema"] != "ziokt.lithium-continuity.v1"):
        raise ProtocolError("RECOVERY_SCOPE", "Lithium continuity bundle required")
    network = scope["network"]
    identifier(network, "network")
    if (network != args.network or scope["source_genesis"] != checked_digest(args.genesis)):
        raise ProtocolError("RECOVERY_SCOPE", "bundle belongs to a different source network or genesis")
    files = scope["files"]
    if (not isinstance(files, dict) or not {"phoenix.json", "liquid.json", "liquid.db"} <= files.keys()
            or files.keys() - LIMITS.keys() or set(files.values()) != objects.keys()):
        raise ProtocolError("INVALID_RECOVERY", "unexpected continuity file inventory")
    with tempfile.TemporaryDirectory(prefix="lithium-rehearsal-") as directory:
        root = Path(directory)
        for name, digest in files.items():
            raw_file = objects[digest]
            if not 0 < len(raw_file) <= LIMITS[name]:
                raise ProtocolError("RECOVERY_LIMIT", "checkpoint entry exceeds its budget")
            write_binary_exclusive(root / name, raw_file)
        manifest = Manifest.load(root / "liquid.json")
        policy = manifest.document()
        if (policy["network"], policy["genesis_hash"]) != (network, scope["source_genesis"]):
            raise ProtocolError("RECOVERY_SCOPE", "Liquid manifest disagrees with the source chain identity")
        liquid = Store(root / "liquid.db", manifest).verify()
        phoenix = native.verify(root, network, root / "phoenix.json",
                                root / "exodus.json" if "exodus.json" in files else None)
        if liquid != scope["liquid"] or phoenix != scope["phoenix"]:
            raise ProtocolError("RECOVERY_EVIDENCE", "rehearsed Phoenix or Liquid result differs from signed metadata")
        if args.continuity_action == "stage":
            args.output.mkdir(mode=0o700)
            published = []
            try:
                for name in sorted(files):
                    write_binary_exclusive(args.output / name, objects[files[name]])
                    published.append(args.output / name)
                write_binary_exclusive(args.output / "continuity.json", encoded(envelope))
            except BaseException:
                for path in published:
                    path.unlink(missing_ok=True)
                args.output.rmdir()
                raise
    result = {"sha256": sha(raw), **envelope, "mode": args.continuity_action}
    if pq_evidence is not None:
        result["pq_attestation"] = pq_evidence
    return result


def register(subparsers):
    parser = subparsers.add_parser("continuity", help="capture and rehearse Phoenix, Exodus and Liquid recovery")
    commands = parser.add_subparsers(dest="continuity_action", required=True)
    for name in ("pack", "rehearse", "stage"):
        command = commands.add_parser(name)
        command.add_argument("--corix", type=Path, required=True)
        command.add_argument("--corix-sha256", required=True)
        command.add_argument("--federation", required=True)
        command.add_argument("--encryption-key", type=Path, required=True)
        if name == "pack":
            for field in ("phoenix", "manifest", "chain-db", "liquid-db", "signing-key"):
                command.add_argument("--" + field, type=Path, required=True)
            command.add_argument("--exodus", type=Path)
            command.add_argument("--epoch", type=int, required=True)
        else:
            command.add_argument("bundle", type=Path)
            command.add_argument("--publisher", required=True)
            command.add_argument("--minimum-epoch", type=int, required=True)
            command.add_argument("--network", required=True)
            command.add_argument("--genesis", required=True)
            command.add_argument("--require-pq", action="store_true", help="reject recovery without ML-DSA attestation")
            command.add_argument("--pq-public-key", type=Path)
            command.add_argument("--pq-fingerprint")
            command.add_argument("--pq-signature", type=Path)
        if name in ("pack", "stage"):
            command.add_argument("--output", type=Path, required=True)


def execute(args):
    try:
        native = NativeRehearsal(args.corix, args.corix_sha256)
        return pack(args, native) if args.continuity_action == "pack" else recover(args, native)
    except sqlite3.Error as exc:
        raise ProtocolError("RECOVERY_SQLITE", "checkpoint could not be read or replayed") from exc
