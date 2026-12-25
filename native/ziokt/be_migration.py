"""Stage an approved Beryllium genesis after native Lithium continuity rehearsal."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace

from . import continuity
from .be_legacy_projection import MAX_SNAPSHOT, project
from .be_replication import run
from .cli import write_binary_exclusive
from .protocol import encoded, secure_read, strict_json


def stage(argv, args):
    mapping_path = getattr(args, "mapping", None)
    draft = getattr(args, "draft", False)
    if not draft and not re.fullmatch("[a-f0-9]{64}", args.target_genesis_id or ""):
        raise ValueError("independently approved Be genesis ID required")
    if draft and not mapping_path:
        raise ValueError("migration draft requires an explicit owner mapping")
    native = continuity.NativeRehearsal(args.corix, args.corix_sha256)
    options = vars(args) | {"require_pq": True, "continuity_action": "stage" if mapping_path else "rehearse"}
    with tempfile.TemporaryDirectory(prefix="be-migration-") as scratch:
        options["output"] = Path(scratch) / "verified"
        evidence = continuity.recover(SimpleNamespace(**options), native)
        snapshot = secure_read(options["output"] / "phoenix.json", MAX_SNAPSHOT, private=True) if mapping_path else None
    checkpoints = evidence["checkpoints"]
    phoenix = checkpoints["phoenix"]
    if not phoenix.get("exodus", {}).get("quorum"):
        raise ValueError("verified Exodus quorum required for Be migration")

    raw = secure_read(args.target_genesis, 2 * 1024 * 1024, private=False)
    genesis = strict_json(raw, 2 * 1024 * 1024)
    anchor = {
        "network": checkpoints["network"],
        "genesis": checkpoints["source_genesis"],
        "height": phoenix["anchor_height"],
        "checkpoint_sha256": phoenix["snapshot_sha256"],
    }
    if genesis.get("legacy_anchor") != anchor:
        raise ValueError("Be genesis legacy anchor does not match the verified checkpoint")
    if genesis.get("network") == anchor["network"]:
        raise ValueError("stage Be under a new network identifier")
    projection = None
    if mapping_path:
        mapping = strict_json(secure_read(mapping_path, 2 * 1024 * 1024, private=False), 2 * 1024 * 1024)
        titles, deferred, archive = project(snapshot, anchor, mapping, genesis["accounts"])
        digest = hashlib.sha256(archive).hexdigest()
        if not draft and (genesis.get("titles", {}) != titles or genesis.get("legacy_contracts_sha256") != digest):
            raise ValueError("approved Be genesis differs from deterministic legacy projection")
        genesis.update(titles=titles, legacy_contracts_sha256=digest)
        raw = encoded(genesis)
        projection = (archive, {"title_count": len(titles), "deferred_titles": deferred, "contract_archive_sha256": digest})
    target = args.output
    target.mkdir(mode=0o700)
    try:
        destination = target / "genesis.json"
        write_binary_exclusive(destination, raw)
        actual_genesis = run(argv, "genesis-id", destination)
        if not draft and actual_genesis != args.target_genesis_id:
            raise ValueError("Be genesis differs from the separately approved ID")
        receipt = {
            "schema": "ziokt.be.migration.v1",
            "approved": not draft,
            "converted_genesis_id": actual_genesis,
            "genesis_file_sha256": hashlib.sha256(raw).hexdigest(),
            "legacy_anchor": anchor,
            "liquid_proof": checkpoints["liquid"],
            "continuity_sha256": evidence["sha256"],
            "continuity_epoch": evidence["epoch"],
            "pq_attestation": evidence["pq_attestation"],
        }
        if projection is not None:
            archive, summary = projection
            write_binary_exclusive(target / "legacy-contracts.json", archive)
            receipt["projection"] = summary
        write_binary_exclusive(target / "migration.json", json.dumps(receipt, sort_keys=True).encode() + b"\n")
        fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        (target / "migration.json").unlink(missing_ok=True)
        (target / "genesis.json").unlink(missing_ok=True)
        (target / "legacy-contracts.json").unlink(missing_ok=True)
        target.rmdir()
        raise
    return receipt


def cli(argv, options):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    for name in ("corix", "encryption-key", "target-genesis", "output", "pq-public-key", "pq-signature"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("corix-sha256", "federation", "publisher", "network", "genesis",
                 "pq-fingerprint"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--target-genesis-id")
    parser.add_argument("--mapping", type=Path)
    parser.add_argument("--draft", action="store_true")
    parser.add_argument("--minimum-epoch", type=int, required=True)
    args = parser.parse_args(options)
    print(json.dumps(stage(argv, args), sort_keys=True))
