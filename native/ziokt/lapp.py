"""LiquiDApp manifests, execution receipts and application cycle accounting."""
import hashlib
from pathlib import Path
import re

from .config import absolute
from .liquid_cont import Container
from .lithium import key_change
from .protocol import ProtocolError, encoded, secure_read, strict_json
from .tc16_contract import MAX_CYCLES, STATE_WORDS, abi_words, portable_program, run_contract
from .tc16_routes import chain_call, checked_digest, cont_resolve

APP = "ziokt.lapp.v1"
BINDING = "ziokt.lapp-binding.v1"
ENERGY = "ziokt.lithium-energy.v1"
RECEIPT = "ziokt.lapp-receipt.v1"
MAX_SUPPLY = 2**53 - 1
SLUG = re.compile(r"[a-z][a-z0-9-]{0,30}\Z")


def error(code, message):
    raise ProtocolError(code, message)


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def slug(value):
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        error("LAPP_NAME", "lowercase application or action identifier required")
    return value


def integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        error("LAPP_LIMIT", "integer outside permitted range")
    return value


def fields(value, expected):
    if not isinstance(value, dict) or value.keys() != expected:
        error("LAPP_FIELDS", "exact LiquiDApp fields required")


def validate_manifest(value):
    fields(value, {"schema", "slug", "title", "legacy_page", "program_hash", "execution"})
    if value["schema"] != APP or not isinstance(value["title"], str) or not 1 <= len(value["title"]) <= 100:
        error("LAPP_MANIFEST", "versioned manifest and title required")
    slug(value["slug"])
    if value["legacy_page"] is not None:
        slug(value["legacy_page"])
    checked_digest(value["program_hash"])
    execution = value["execution"]
    if not isinstance(execution, dict):
        error("LAPP_MANIFEST", "execution binding required")
    if execution.get("mode") == "liquid":
        fields(execution, {"mode", "actions"})
        actions = execution["actions"]
        if not isinstance(actions, dict) or not 1 <= len(actions) <= 16:
            error("LAPP_ACTIONS", "one to sixteen actions required")
        selectors = set()
        for name, action in actions.items():
            slug(name)
            fields(action, {"selector", "arity", "cycles"})
            selector = integer(action["selector"], 0, 65535)
            if selector in selectors:
                error("LAPP_ACTIONS", "action selectors must be unique")
            selectors.add(selector)
            integer(action["arity"], 0, 7)
            integer(action["cycles"], 1, MAX_CYCLES)
    elif execution.get("mode") == "corium":
        fields(execution, {"mode", "contract_id", "confirmations"})
        checked_digest(execution["contract_id"])
        integer(execution["confirmations"], 1, 120)
    else:
        error("LAPP_MODE", "Liquid or Corium execution required")
    return value


def write(key, value, parent):
    return {"key": key, "action": "put", "value": value, "parents": [parent] if parent else []}


class LApp:
    """An owner-pinned manifest and a single-writer Liquid application journal."""

    def __init__(self, path):
        config = strict_json(secure_read(path))
        if (not isinstance(config, dict) or not {"schema", "cont", "manifest_sha256"} <= config.keys()
                or config.keys() - {"schema", "cont", "manifest_sha256", "chain"}
                or config["schema"] != BINDING):
            error("LAPP_BINDING", "versioned local LiquiDApp binding required")
        self.manifest_hash = checked_digest(config["manifest_sha256"])
        self.container = Container.load(absolute(config["cont"]))
        client = self.container.client
        policy = client.client.manifest.document()
        writers = policy["namespaces"][client.binding.namespace]["writers"]
        if len(writers) != 1:
            error("LAPP_WRITER", "LiquiDApp namespace must pin exactly one writer")
        self.network = policy["network"]
        self.genesis = policy["genesis_hash"]
        self.chain = absolute(config["chain"]) if "chain" in config else None

    def read(self, *keys):
        result = self.container.read(list(keys))
        values = {}
        for row in result["items"]:
            if row["state"] == "missing":
                values[row["key"]] = None, None
            elif row["state"] == "value" and row["head_count"] == 1 and len(row["heads"]) == 1:
                head = row["heads"][0]
                values[row["key"]] = key_change(head["event"], row["event_key"])["value"], head["id"]
            else:
                error("LAPP_CONFLICT", "LiquiDApp key has concurrent heads or was deleted")
        return values, result["snapshot"]

    def check_manifest(self, value):
        validate_manifest(value)
        if digest(value) != self.manifest_hash:
            error("LAPP_DIGEST", "manifest differs from the local application binding")

    def install(self, manifest):
        self.check_manifest(manifest)
        existing, snapshot = self.read("manifest", "engine")
        if existing["manifest"][1] is not None or existing["engine"][1] is not None:
            if existing["manifest"][0] != manifest or existing["engine"][1] is None:
                error("LAPP_CONFLICT", "container is already bound to a different application")
            return self.status()
        execution = manifest["execution"]
        if execution["mode"] == "liquid":
            cont_resolve(self.container, manifest["program_hash"], snapshot=snapshot)
        else:
            self.contract(execution["contract_id"], manifest["program_hash"])
        engine = {"schema": ENERGY, "funded": 0, "spent": 0, "calls": 0,
                  "state": [0] * STATE_WORDS, "chain_revision": 0}
        self.container.commit([write("manifest", manifest, None), write("engine", engine, None)])
        return self.status()

    def contract(self, contract_id, program_hash):
        if self.chain is None:
            error("LAPP_CHAIN", "local Corium binding required")
        status = chain_call(self.chain, "contract.status", {})
        if (status["network"], status["genesis"]) != (self.network, self.genesis):
            error("LAPP_CHAIN", "Corium network and genesis must match Liquid")
        contract = chain_call(self.chain, "contract.show", {"contract_id": contract_id})
        if contract["program_hash"] != program_hash:
            error("LAPP_CHAIN", "confirmed contract must match the pinned program hash")
        return status

    def context(self, *keys):
        values, snapshot = self.read("manifest", "engine", *keys)
        manifest, revision = values["manifest"]
        engine, head = values["engine"]
        if not revision or not head:
            error("LAPP_UNINSTALLED", "publish the application before use")
        self.check_manifest(manifest)
        fields(engine, {"schema", "funded", "spent", "calls", "state", "chain_revision"})
        if engine["schema"] != ENERGY or len(abi_words(engine["state"], STATE_WORDS)) != STATE_WORDS:
            error("LAPP_ENERGY", "invalid application energy state")
        funded = integer(engine["funded"], 0, MAX_SUPPLY)
        integer(engine["spent"], 0, funded)
        integer(engine["calls"], 0, MAX_SUPPLY)
        integer(engine["chain_revision"], 0, MAX_SUPPLY)
        return manifest, engine, head, values, snapshot

    def status(self):
        manifest, engine, head, _, _ = self.context()
        return {"schema": APP, "manifest": manifest, "manifest_sha256": self.manifest_hash,
                "revision": head, "energy": {key: engine[key] for key in ("schema", "funded", "spent", "calls")}
                | {"available": engine["funded"] - engine["spent"]},
                "state": engine["state"], "chain_revision": engine["chain_revision"]}

    def receipt(self, request_id):
        _, _, _, values, _ = self.context("receipt." + checked_digest(request_id))
        value, head = values["receipt." + request_id]
        if not head:
            error("LAPP_RECEIPT", "application receipt is unavailable")
        return value

    def audit(self, request_id):
        """Compare a past application settlement with today's canonical Corium receipt."""
        manifest, _, _, _, _ = self.context()
        recorded = self.receipt(request_id)
        execution = manifest["execution"]
        if execution["mode"] != "corium" or recorded.get("kind") != "settle":
            error("LAPP_AUDIT", "settled Corium call required")
        try:
            status = self.contract(execution["contract_id"], manifest["program_hash"])
        except ProtocolError as exc:
            if exc.code != "TC16_UNKNOWN":
                raise
            status = None
        try:
            current = chain_call(self.chain, "contract.receipt", {"transaction_hash": request_id})
        except ProtocolError as exc:
            if exc.code != "TC16_RECEIPT_UNAVAILABLE":
                raise
            current = None
        match = current == recorded["result"]
        confirmations = max(0, status["height"] - current["height"] + 1) if current and status else 0
        state = ("contract-unavailable" if status is None else "receipt-unavailable" if current is None else "receipt-changed" if not match
                 else "confirmations-reduced" if confirmations < execution["confirmations"] else "matches")
        return {"schema": "ziokt.lapp-settlement-audit.v1", "transaction_hash": request_id,
                "manifest_sha256": self.manifest_hash, "state": state, "confirmations": confirmations,
                "required_confirmations": execution["confirmations"], "liquid_charge": recorded["charge"],
                "healthy": state == "matches"}

    def mutate(self, action, request_id, params):
        request_id = checked_digest(request_id)
        key = "receipt." + request_id
        request_hash = digest([action, params])
        manifest, engine, head, values, snapshot = self.context(key)
        prior, prior_head = values[key]
        if prior_head:
            if not isinstance(prior, dict) or prior.get("request_sha256") != request_hash:
                error("LAPP_REPLAY", "request ID already binds different arguments")
            return prior
        balance = engine["funded"] - engine["spent"]
        execution = manifest["execution"]
        result = {}
        charge = 0
        if action == "grant":
            amount = integer(params["units"], 1, MAX_SUPPLY - engine["funded"])
            engine["funded"] += amount
            result = {"units": amount}
        elif action == "run" and execution["mode"] == "liquid":
            name = slug(params["action"])
            spec = execution["actions"].get(name)
            if spec is None or len(abi_words(params["words"], 7)) != spec["arity"]:
                error("LAPP_ACTION", "declared action and exact argument count required")
            if balance < spec["cycles"]:
                error("LAPP_ENERGY", "insufficient energy for the action budget")
            package = cont_resolve(self.container, manifest["program_hash"], snapshot=snapshot)["package"]
            result = run_contract(portable_program(package), [spec["selector"], *params["words"]],
                                  spec["cycles"], engine["state"])
            charge = max(1, result["cycles_used"])
        elif action == "settle" and execution["mode"] == "corium":
            contract_id = execution["contract_id"]
            chain_status = self.contract(contract_id, manifest["program_hash"])
            result = chain_call(self.chain, "contract.receipt", {"transaction_hash": request_id})
            if (result["transaction_hash"] != request_id or result["contract_id"] != contract_id
                    or result["program_hash"] != manifest["program_hash"]
                    or result["action"] != "tc16_contract_call_v1"
                    or chain_status["height"] - result["height"] + 1 < execution["confirmations"]
                    or result["revision"] != engine["chain_revision"] + 1):
                error("LAPP_CHAIN_RECEIPT", "confirmed call for the next contract revision required")
            charge = max(1, integer(result["cycles_used"], 0, MAX_CYCLES))
            if len(abi_words(result["state"], STATE_WORDS)) != STATE_WORDS:
                error("LAPP_CHAIN_RECEIPT", "invalid contract state image")
            if charge > balance:
                error("LAPP_ENERGY", "insufficient energy to settle the Corium receipt")
            engine["chain_revision"] = result["revision"]
        else:
            error("LAPP_MODE", "operation unavailable for this execution mode")
        if action != "grant":
            engine["state"] = result["state"]
            engine["spent"] += charge
            engine["calls"] += 1
        receipt = {"schema": RECEIPT, "request_id": request_id, "request_sha256": request_hash,
                   "manifest_sha256": self.manifest_hash, "kind": action, "charge": charge,
                   "available": engine["funded"] - engine["spent"], "result": result}
        self.container.commit([write("engine", engine, head), write(key, receipt, None)])
        return receipt


METHODS = {"lapp.status": set(), "lapp.receipt": {"request_id"}, "lapp.audit": {"request_id"},
           "lapp.run": {"request_id", "action", "words"}, "lapp.settle": {"request_id"}}


def route(path, method, params):
    if method not in METHODS:
        error("LAPP_METHOD", "typed LiquiDApp method required")
    fields(params, METHODS[method])
    app = LApp(path)
    if method == "lapp.status":
        return app.status()
    if method == "lapp.receipt":
        return app.receipt(params["request_id"])
    if method == "lapp.audit":
        return app.audit(params["request_id"])
    return app.mutate(method.split(".")[1], params["request_id"],
                      {key: value for key, value in params.items() if key != "request_id"})


def register(subparsers):
    parser = subparsers.add_parser("lapp", help="operate LiquiDApps and their Lithium energy budgets")
    commands = parser.add_subparsers(dest="lapp_action", required=True)
    for name in ("digest", "install", "status", "grant", "run", "settle", "receipt", "audit"):
        command = commands.add_parser(name)
        if name != "digest":
            command.add_argument("--config", type=Path, required=True)
        if name in ("digest", "install"):
            command.add_argument("manifest", type=Path)
        if name in ("grant", "run", "settle", "receipt", "audit"):
            command.add_argument("request_id")
        if name == "grant":
            command.add_argument("units", type=int)
        if name == "run":
            command.add_argument("operation")
            command.add_argument("--word", type=int, action="append", default=[])


def execute(args):
    action = args.lapp_action
    if action in ("digest", "install"):
        manifest = validate_manifest(strict_json(secure_read(args.manifest, 16384, private=None), 16384))
        if action == "digest":
            return {"manifest_sha256": digest(manifest)}
        return LApp(args.config).install(manifest)
    if action == "grant":
        return LApp(args.config).mutate("grant", args.request_id, {"units": args.units})
    params = {} if action == "status" else {"request_id": args.request_id}
    if action == "run":
        params.update(action=args.operation, words=args.word)
    return route(args.config, "lapp." + action, params)
