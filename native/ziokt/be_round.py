"""Run one height with one local validator and a signed-message exchange directory."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time

MAX_FILE = 4 * 1024 * 1024
MAX_ROUNDS = 12
BORON_MAX_FILE = 32 * 1024 * 1024


def drive(argv, genesis, state, journal, exchange, candidate, validator, ed, pq, seconds, peers=None):
    if peers:
        from .be_view_transport import Inbox
    def invoke(*args):
        return subprocess.run([*argv, *map(str, args)], capture_output=True, text=True, timeout=90)

    def required(*args):
        result = invoke(*args)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "consensus operation failed")
        return result.stdout

    def load(path, limit=None):
        if limit is None: limit = file_limit
        try:
            with path.open("rb") as stream:
                data = stream.read(limit + 1)
            return json.loads(data) if len(data) <= limit else None
        except (OSError, ValueError, RecursionError):
            return None

    def cached(identity, name):
        if peers and identity != validator:
            return remote / name
        return directory / name

    def scan(directory, prefix):
        if inbox:
            inbox.fetch([(identity, f"{prefix}-{identity}.json", file_limit // 16) for identity in validators])
        return [record for identity in validators
                if (record := load(cached(identity, f"{prefix}-{identity}.json"), file_limit // 16)) is not None]

    initial = json.loads(required("status", genesis, state))
    file_limit = BORON_MAX_FILE if isinstance(initial.get("boron"), dict) else MAX_FILE
    height = initial["height"] + 1
    validators = sorted(initial["validators"])
    if validator not in validators or len(validators) > 16:
        raise ValueError("active validator required")
    scope = required("genesis-id", genesis).strip()
    if peers and (validator in peers or not set(peers) <= set(validators)):
        raise ValueError("peer routes must name distinct authorized remote validators")
    scope_height = f"{scope}-{height}"
    directory = exchange / scope_height
    directory.mkdir(parents=True, exist_ok=True)
    base = ("view", genesis, state)

    def member(stage, *args):
        return invoke(*base, stage, journal, validator, ed, pq, *args)

    local_receipt = directory / f"finalized-{validator}.json"
    view_result = member("journal")
    if view_result.returncode:
        raise ValueError(view_result.stderr.strip())
    start = int(view_result.stdout)
    if start:
        recovery = directory / f"{start}-timeout-{validator}.json"
        if not recovery.exists(): member("timeout", start, recovery)
    from contextlib import ExitStack
    with tempfile.TemporaryDirectory(prefix="be-round-") as temp, ExitStack() as resources:
        tmp = Path(temp)
        remote = tmp / "remote"
        remote.mkdir()
        inbox = resources.enter_context(Inbox(scope_height, remote, peers)) if peers else None
        receipt_paths = [cached(identity, f"finalized-{identity}.json") for identity in validators]
        collected = tmp / "collected"
        timeouts = tmp / "timeouts"
        prepares = tmp / "prepares"
        commits = tmp / "commits"
        for view in range(start, min(1000001, start + max(MAX_ROUNDS, len(validators) + 1))):
            primary = validators[(height - 1 + view) % len(validators)]
            deadline = time.monotonic() + min(seconds * (2 ** min(view, 4)), 120)
            proposal_name = f"{view}-proposal-{primary}.json"
            proposal = cached(primary, proposal_name)
            ready = directory / f"{view}-prepare-{validator}.json"
            sealed = directory / f"{view}-commit-{validator}.json"
            selection = None
            while time.monotonic() < deadline:
                if inbox:
                    inbox.fetch([(primary, proposal_name, file_limit)] +
                                [(identity, f"finalized-{identity}.json", file_limit) for identity in validators])
                if any(receipt.is_file() and invoke("commit", genesis, state, receipt).returncode == 0
                       for receipt in receipt_paths) or (state / f"{height:020d}.block").exists() and json.loads(
                           required("status", genesis, state)
                       )["height"] >= height:
                    proof = load(state / f"{height:020d}.block")["view_proof"]
                    return height, proof["prepared"]["proposal"]["body"]["view"]
                if selection is None:
                    collected.write_text(json.dumps(scan(directory, f"{view}-timeout")))
                    pick = invoke(*base, "select", view, collected)
                    if pick.returncode == 0:
                        selection = json.loads(pick.stdout)
                        timeouts.write_text(json.dumps(selection["timeouts"]))
                        if view:
                            entered = member("advance", view, timeouts, tmp / f"advance-{view}")
                            if entered.returncode:
                                raise ValueError(entered.stderr.strip())
                if primary == validator and selection is not None and not proposal.exists():
                    chosen = candidate
                    if selection["block"] is not None:
                        chosen = None
                        digest = selection["block"]
                        backups = [(identity, f"body-{digest}-{identity}.json", file_limit) for identity in validators]
                        if inbox:
                            inbox.fetch(backups)
                        previous_paths = [cached(identity, name) for identity, name, _ in backups]
                        for older in range(view - 1, max(-1, view - 128), -1):
                            previous_primary = validators[(height - 1 + older) % len(validators)]
                            previous_paths.append(cached(previous_primary, f"{older}-proposal-{previous_primary}.json"))
                        for previous in previous_paths:
                            record = load(previous)
                            try:
                                matches = record["leader"]["body"]["block"] == selection["block"]
                                body = record["body"]
                            except (KeyError, TypeError, IndexError):
                                continue
                            if matches:
                                chosen = tmp / "previous-body"
                                chosen.write_text(json.dumps(body))
                                if member("propose", view, chosen, timeouts, proposal).returncode == 0:
                                    break
                        chosen = None
                    if chosen is not None:
                        member("propose", view, chosen, timeouts, proposal)
                if proposal.is_file():
                    if not ready.exists():
                        member("prepare", proposal, ready)
                    if ready.is_file():
                        # Persist the complete proposed body at replicas even after a primary goes away.
                        block = load(ready)["body"]["block"]
                        backup = directory / f"body-{block}-{validator}.json"
                        if not backup.exists():
                            pending = directory / f".body-{block}-{validator}.tmp"
                            pending.write_bytes(proposal.read_bytes())
                            pending.replace(backup)
                    if not sealed.exists():
                        collected.write_text(json.dumps(scan(directory, f"{view}-prepare")))
                        result = invoke(*base, "collect", "prepare", proposal, collected)
                        if result.returncode == 0:
                            prepares.write_text(result.stdout)
                            member("commit-vote", proposal, prepares, sealed)
                    if sealed.is_file():
                        collected.write_text(json.dumps(scan(directory, f"{view}-commit")))
                        result = invoke(*base, "collect", "commit", proposal, collected)
                        if result.returncode == 0:
                            commits.write_text(result.stdout)
                            collected.write_text(json.dumps(scan(directory, f"{view}-prepare")))
                            prepared = invoke(*base, "collect", "prepare", proposal, collected)
                            if prepared.returncode == 0:
                                prepares.write_text(prepared.stdout)
                                invoke(*base, "certificate", proposal, prepares, commits, local_receipt)
                time.sleep(0.075)
            timeout = directory / f"{view + 1}-timeout-{validator}.json"
            if not timeout.exists():
                result = member("timeout", view + 1, timeout)
                if result.returncode:
                    raise ValueError(result.stderr.strip())
    raise TimeoutError("round limit reached without a finality certificate")


def cli(argv, options):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("genesis", "state", "journal", "exchange", "candidate"):
        parser.add_argument(name, type=Path)
    parser.add_argument("validator")
    parser.add_argument("ed", type=Path)
    parser.add_argument("pq", type=Path)
    parser.add_argument("--peer", action="append", metavar="VALIDATOR=LOOPBACK_PORT", default=[])
    parser.add_argument("--seconds", type=float, default=8)
    args = parser.parse_args(options)
    if not 0.5 <= args.seconds <= 120:
        parser.error("view timeout must be between 0.5 and 120 seconds")
    peers = {}
    for item in args.peer:
        identity, separator, port = item.partition("=")
        if not separator or identity in peers or not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
            parser.error("invalid or duplicate peer route")
        peers[identity] = int(port)
    height, view = drive(argv, args.genesis, args.state, args.journal, args.exchange,
                         args.candidate, args.validator, args.ed, args.pq, args.seconds, peers)
    print(json.dumps({"height": height, "view": view}))
