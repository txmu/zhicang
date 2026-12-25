"""Deterministic projection from a verified Phoenix snapshot into Be migration artifacts."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import hashlib
import json
import re

from .protocol import encoded, strict_json
from .tc16_contract import STATE_WORDS, portable_program

MAX_SNAPSHOT = capacity("BE_LEGACY_PROJECTION_MAX_SNAPSHOT", 64 * 1024 * 1024)
HEX = re.compile("[a-f0-9]{64}", re.ASCII)


def checked_digest(value):
    if not isinstance(value, str) or HEX.fullmatch(value) is None:
        raise ValueError("expected a canonical legacy digest")
    return value


def legacy_hash(domain, value):
    body = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(("Corium/Bridge/" + domain + "/v1\0" + body).encode()).hexdigest()


def project(snapshot_bytes, anchor, mapping, accounts):
    snapshot = strict_json(snapshot_bytes, MAX_SNAPSHOT, string_limit=120_000)
    state = snapshot["state"]
    chain = state["chain_tables"]
    application = state["application_tables"]
    origin_keys = {"network": anchor["network"], "genesis": anchor["genesis"]}
    origin = legacy_hash("chain", origin_keys)
    titles, unmapped, seen = {}, {}, set()
    if type(mapping) is not dict or any(
        not HEX.fullmatch(old) or type(new) is not str or new not in accounts
        for old, new in mapping.items()
    ):
        raise ValueError("mapping must pair legacy owner commitments with existing Be accounts")
    rows = chain.get("bridge_title_heads", []) + application.get("bridge_title_heads", [])
    for row in rows:
        title = strict_json(row["state"].encode(), 64 * 1024)
        identity = checked_digest(row["asset_id"])
        descriptor = title["descriptor"]
        if (identity in seen or identity != title["asset_id"]
                or row["state_id"] != legacy_hash("title/state", title)
                or identity != legacy_hash("asset", {k: descriptor[k] for k in ("origin", "kind", "native_id")})):
            raise ValueError("legacy title inventory is inconsistent")
        seen.add(identity)
        if (title["schema"] != "corium.settlement-title.v1"
                or title["settlement"] != origin
                or title["location"] != {"kind": "chain", "id": origin}
                or descriptor["origin"] != origin
                or descriptor["origin_network"] != anchor["network"]
                or descriptor["origin_genesis"] != anchor["genesis"]):
            unmapped[identity] = "unsupported-title-or-location"
            continue
        owner = checked_digest(title["owner"])
        if owner not in mapping:
            unmapped[identity] = "owner-mapping-required"
            continue
        if descriptor["kind"] not in ("zkn", "zkc"):
            raise ValueError("unexpected plain title kind")
        titles[identity] = {
            "kind": descriptor["kind"], "owner": mapping[owner],
            "descriptor": hashlib.sha256(encoded(descriptor)).hexdigest(),
        }

    contracts = {}
    for row in chain.get("tc16_contracts", []):
        identity = checked_digest(row["id"])
        words = strict_json(row["state"].encode(), 8192)
        if (identity in contracts or portable_program(row["package"])[0] != row["program_hash"]
                or type(words) is not list or len(words) != STATE_WORDS
                or any(type(word) is not int or not 0 <= word <= 65535 for word in words)
                or type(row["revision"]) is not int or row["revision"] < 0):
            raise ValueError("invalid frozen TC-16 state")
        contracts[identity] = row
    archive = encoded({
        "schema": "ziokt.be.legacy-contract-archive.v1", "anchor": anchor,
        "contracts": contracts, "receipts": chain.get("tc16_receipts", []),
    })
    return titles, unmapped, archive
