"""Local Carbon Liquidity reads through a pinned ZCR binary."""
from pathlib import Path
from .boron_zcr_http import Backend


def register(sub):
    group = sub.add_parser("liquidity", help="read the native ZCR Liquidity ledger")
    actions = group.add_subparsers(dest="liquidity_action", required=True)
    for name in ("status", "operations"):
        action = actions.add_parser(name)
        action.add_argument("--profile", required=True, type=Path)
        action.add_argument("--binary", required=True, type=Path)
        action.add_argument("--sha256", required=True)
        action.add_argument("--network", required=True)
        if name == "status":
            selector = action.add_mutually_exclusive_group()
            for field in ("owner", "token_id", "event_id", "transaction_id", "export_id", "authorization_id", "note_after", "note_migration_event", "anonymous_after", "anonymous_nullifier"):
                selector.add_argument("--" + field.replace("_", "-"))


def execute(args):
    from .boron_zcr_http import ACTIONS, ROUTES, SHARES
    config = {"boron_zcr_profile": str(args.profile), "boron_zcr_binary": str(args.binary),
              "boron_zcr_sha256": args.sha256, "network": args.network}
    backend = Backend(config, serving=False)
    try:
        if args.liquidity_action == "operations":
            return {"authority": "zcr-v5-experimental", "actions": ACTIONS, "optional_action_fields": {"corium-migration": ["collateral_approval","anonymous_proof"]},
                    "share_commands": SHARES, "routes": sorted(ROUTES)}
        query = {name: value for name in ("owner", "token_id", "event_id", "transaction_id", "export_id", "authorization_id", "note_after", "note_migration_event", "anonymous_after", "anonymous_nullifier")
                 if (value := getattr(args, name)) is not None}
        return backend.query(query)
    finally:
        backend.close()
