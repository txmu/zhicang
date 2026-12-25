"""Beryllium's native object admission entrypoint for an isolated Flasher root."""
import argparse
import os
from pathlib import Path
import sys

from .protocol import secure_read, strict_json


def main():
    if sys.argv[1:2] == ["ledger"]:
        return ledger_main()
    if sys.argv[1:2] == ["extension-run"]:
        return extension_main()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flasher", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("purpose", choices=("federation-object", "extension-manifest"))
    parser.add_argument("sequence", type=int)
    parser.add_argument("record", type=Path)
    parser.add_argument("--component-artifact", type=Path)
    args = parser.parse_args()
    if (args.purpose == "extension-manifest") != (args.component_artifact is not None):
        parser.error("--component-artifact is required for extension-manifest only")
    policy = strict_json(secure_read(args.policy, 32_768, private=True), 32_768)
    required = {"network", "genesis", "ed_public", "ed_pin", "pq_public", "pq_pin", "state"}
    if type(policy) is not dict or set(policy) != required or any(
        type(value) is not str or not value for value in policy.values()
    ):
        parser.error("invalid federation policy")
    for field in ("ed_public", "pq_public", "state"):
        if not Path(policy[field]).is_absolute():
            parser.error(f"{field} must be an absolute path")
    if not args.flasher.is_absolute() or not args.flasher.is_file():
        parser.error("flasher must be an installed absolute path")
    command = [
        sys.executable, str(args.flasher), "pq", "zcr-run", "--root", str(args.root.resolve()),
        "--", "admit", policy["network"], policy["genesis"], args.purpose, str(args.sequence),
        policy["ed_public"], policy["ed_pin"], policy["pq_public"], policy["pq_pin"],
        str(args.record.resolve()), policy["state"],
    ]
    if args.component_artifact:
        command.append(str(args.component_artifact.resolve()))
    os.execv(sys.executable, command)


def ledger_main():
    parser = argparse.ArgumentParser(description="Run the native Beryllium ledger")
    parser.add_argument("--flasher", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args(sys.argv[2:])
    if not args.flasher.is_absolute() or not args.flasher.is_file():
        parser.error("flasher must be an installed absolute path")
    command = [
        sys.executable, str(args.flasher), "pq", "zcr-run", "--root", str(args.root.resolve()),
        "--", "ledger", *args.arguments,
    ]
    if args.arguments and args.arguments[0] in ("serve", "pull", "stage-migration", "drive-view", "serve-views"):
        if args.arguments[0] == "serve-views":
            from .be_view_transport import cli
            return cli(command[:-len(args.arguments)], args.arguments[1:])
        if args.arguments[0] == "drive-view":
            from .be_round import cli
            return cli(command[:-len(args.arguments)], args.arguments[1:])
        if args.arguments[0] == "stage-migration":
            from .be_migration import cli
            return cli(command[:-len(args.arguments)], args.arguments[1:])
        from .be_replication import cli
        return cli(command[:-len(args.arguments)], args.arguments)
    os.execv(sys.executable, command)


def extension_main():
    parser = argparse.ArgumentParser(description="Run a previously admitted zcr-1 WASM extension")
    parser.add_argument("--flasher", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("sequence", type=int)
    for label in ("artifact", "input", "output"):
        parser.add_argument(label, type=Path)
    args = parser.parse_args(sys.argv[2:])
    policy = strict_json(secure_read(args.policy, 32_768, private=True), 32_768)
    fields = ("network", "genesis", "ed_public", "ed_pin", "pq_public", "pq_pin", "state")
    if type(policy) is not dict or set(policy) != set(fields) or any(
        type(value) is not str or not value for value in policy.values()
    ):
        parser.error("invalid extension policy")
    if not args.flasher.is_absolute() or any(
        not Path(policy[field]).is_absolute() for field in ("ed_public", "pq_public", "state")
    ):
        parser.error("flasher and policy paths must be absolute")
    command = [
        sys.executable, str(args.flasher), "pq", "zcr-run", "--root", str(args.root.resolve()),
        "--", "extension-run", policy["network"], policy["genesis"], str(args.sequence),
        *(policy[field] for field in fields[2:]),
        str(args.artifact.resolve()), str(args.input.resolve()), str(args.output.absolute()),
    ]
    os.execv(sys.executable, command)


if __name__ == "__main__":
    main()
