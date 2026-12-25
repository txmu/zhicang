"""Local Circuit operator and named Cont commands."""
from pathlib import Path

from .protocol import secure_read, strict_json


def register(subparsers):
    circuit = subparsers.add_parser("circuit", help="run an owner-pinned component data route")
    actions = circuit.add_subparsers(dest="circuit_action", required=True)
    for name in ("plan", "run"):
        command = actions.add_parser(name)
        command.add_argument("--config", type=Path, required=True)
        if name == "run":
            command.add_argument("--input", type=Path, required=True)
    cont = subparsers.add_parser("cont", aliases=["container"], help="manage a named Liquid K-V container")
    actions = cont.add_subparsers(dest="cont_action", required=True)
    for name in ("status", "create", "read", "resolve", "scan", "commit", "put", "delete"):
        command = actions.add_parser(name)
        command.add_argument("--config", type=Path, required=True)
        if name in ("read", "resolve", "scan", "status"):
            command.add_argument("--snapshot", type=Path)
        if name == "read":
            command.add_argument("keys", nargs="+")
            command.add_argument("--after", default="")
        if name == "resolve":
            command.add_argument("key")
        if name == "create":
            command.add_argument("title")
        if name == "scan":
            command.add_argument("--prefix", default="")
            command.add_argument("--after", default="")
            command.add_argument("--limit", type=int, default=32)
        if name == "commit":
            command.add_argument("--writes", type=Path, required=True)
        if name in ("put", "delete"):
            command.add_argument("key")
            command.add_argument("--parent", action="append", default=[])
        if name == "put":
            command.add_argument("--value", type=Path, required=True)


def _read(path):
    return strict_json(secure_read(path, 65536), 65536)


def execute(args):
    if args.action == "circuit":
        from .circuit import Circuit
        with Circuit(args.config) as circuit:
            return circuit.run(_read(args.input)) if args.circuit_action == "run" else circuit.describe()
    from .liquid_routes import liquid_call
    method = args.cont_action
    params = {}
    if method in ("status", "read", "resolve", "scan"):
        params["snapshot"] = _read(args.snapshot) if args.snapshot else None
    if method == "create":
        params["title"] = args.title
    if method == "read":
        params.update(keys=args.keys, after=args.after)
    if method == "resolve":
        params["key"] = args.key
    if method == "scan":
        params.update(prefix=args.prefix, after=args.after, limit=args.limit)
    if method == "commit":
        params["writes"] = _read(args.writes)
    if method in ("put", "delete"):
        params.update(key=args.key, parents=sorted(args.parent))
    if method == "put":
        params["value"] = _read(args.value)
    return liquid_call("cont", args.config, method, params)
