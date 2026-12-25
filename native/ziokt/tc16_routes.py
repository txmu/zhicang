"""Owner-routed Unified TC-16 execution, native transactions and Cont distribution."""
import base64
import hashlib
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import tempfile

from .config import absolute, source_bytes
from .protocol import ProtocolError, encoded, identifier, secure_read, strict_json
from .tc16_contract import ABI, MAX_CYCLES, abi_words, derive_contract_id, portable_program, run_contract

BINDING = "ziokt.tc16-chain-binding.v1"
MANIFEST = "ziokt.tc16-cont-program.v1"
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
CHAIN_METHODS = {
    "contract.status": set(),
    "contract.show": {"contract_id"},
    "contract.receipt": {"transaction_hash"},
    "contract.deploy": {"package", "salt", "access"},
    "contract.call": {"contract_id", "revision", "args", "cycles"},
}


def checked_digest(value):
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise ProtocolError("TC16_DIGEST", "expected a lowercase SHA-256 digest")
    return value


def local_compile(params):
    from .tc16_spec import compile_package
    if (params.keys() != {"source", "syntax"} or not isinstance(params["source"], str)
            or not isinstance(params["syntax"], str)):
        raise ProtocolError("INVALID_PARAMS", "TC-16 source and syntax required")
    package = base64.b64encode(compile_package(params["source"], syntax=params["syntax"])).decode()
    return {"package": package, "program_hash": portable_program(package)[0]}


def etp_compile(path, params):
    from .tc16_legacy import compile_native
    if params.keys() != {"source"}:
        raise ProtocolError("INVALID_PARAMS", "one ETP TCC source required")
    settings = strict_json(secure_read(path))
    if not isinstance(settings, dict) or settings.keys() != {"binary", "sha256"}:
        raise ProtocolError("TC16_CONFIG", "exact native ETP compiler binding required")
    absolute(settings["binary"])
    result = compile_native(params["source"], settings)
    package = result["package"]
    return {"package": package, "program_hash": portable_program(package)[0],
            "reference_result": result["legacy_result"]}


def local_execute(params):
    if params.keys() != {"package", "args", "cycles"}:
        raise ProtocolError("INVALID_PARAMS", "package, args and cycles required")
    return run_contract(portable_program(params["package"]), params["args"], params["cycles"])


def cont_publish(container, package):
    digest = portable_program(package)[0]
    key = "tc16." + digest
    value = {"schema": MANIFEST, "package": package, "program_hash": digest}
    view = container.read([key])
    item = view["items"][0]
    if item["state"] == "value":
        prior = cont_resolve(container, digest, snapshot=view["snapshot"])
        return {"id": prior["revision"], "inserted": False, "key": key, "program_hash": digest}
    if item["state"] != "missing":
        raise ProtocolError("TC16_CONT_CONFLICT", "program key has concurrent heads or was deleted")
    return {**container.put(key, value, []), "key": key, "program_hash": digest}


def cont_resolve(container, program_hash, *, snapshot=None):
    digest = checked_digest(program_hash.removeprefix("sha256:") if isinstance(program_hash, str) else program_hash)
    result = container.resolve("tc16." + digest, snapshot=snapshot)
    value = result["value"]
    if (not isinstance(value, dict) or value.keys() != {"schema", "package", "program_hash"}
            or value["schema"] != MANIFEST or value["program_hash"] != digest
            or portable_program(value["package"])[0] != digest):
        raise ProtocolError("TC16_CONT_MISMATCH", "signed Cont value does not match the requested program digest")
    return {key: result[key] for key in ("container", "snapshot", "revision")} | value


def load_chain(path):
    config = strict_json(secure_read(path))
    if (not isinstance(config, dict)
            or config.keys() != {"schema", "corix", "corix_digest", "root", "network", "genesis", "submit"}
            or config["schema"] != BINDING or type(config["submit"]) is not bool):
        raise ProtocolError("TC16_CONFIG", "exact owner-controlled TC-16 chain binding required")
    identifier(config["network"], "network")
    checked_digest(config["genesis"])
    absolute(config["root"])
    return config


def invoke_native(source, config, argv):
    from .runtime_policy import require_network
    require_network()
    env = {key: value for key, value in os.environ.items() if key in {"PATH", "HOME", "LANG", "LC_ALL"}}
    env.update(CORIUM_ROOT=config["root"], PYTHONDONTWRITEBYTECODE="1")
    command = ["bash", str(source), "--network", config["network"], "tc16", *argv]
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                                   stderr=stderr, start_new_session=True, umask=0o077)
        try:
            process.wait(timeout=25)
        except subprocess.TimeoutExpired as error:
            raise ProtocolError("TC16_TIMEOUT", "native operation exceeded its deadline") from error
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        stdout.seek(0)
        raw = stdout.read(16385)
        if process.returncode:
            stderr.seek(0)
            error = next((line for line in stderr.read(4096).decode(errors="replace").splitlines()
                          if re.fullmatch(r"TC16_[A-Z_]+", line)), "TC16_NATIVE_REJECTED")
            raise ProtocolError(error, "native chain rejected the TC-16 operation")
        if len(raw) > 16384 or not raw.strip():
            raise ProtocolError("TC16_NATIVE_RESPONSE", "bounded native result required")
        return raw


def chain_call(path, method, params):
    if params.keys() != CHAIN_METHODS[method]:
        raise ProtocolError("INVALID_PARAMS", "exact typed native contract arguments required")
    config = load_chain(path)
    code = source_bytes(absolute(config["corix"]))
    if "sha256:" + hashlib.sha256(code).hexdigest() != config["corix_digest"]:
        raise ProtocolError("STALE_PROVIDER", "native Corium source does not match the reviewed digest")
    with tempfile.TemporaryDirectory(prefix="ziokt-tc16-native-") as work:
        native = Path(work) / "corix_v108.sh"
        native.write_bytes(code)
        status = strict_json(invoke_native(native, config, ["status"]), 16384)
        if status.get("genesis") != config["genesis"] or status.get("network") != config["network"] or status.get("schema") != ABI:
            raise ProtocolError("TC16_CHAIN", "Corium genesis and network must match the owner binding")
        if method == "contract.status":
            return status
        if method in {"contract.show", "contract.receipt"}:
            return strict_json(invoke_native(native, config, [method.split(".")[1],
                                                              checked_digest(next(iter(params.values())))]), 16384)
        if not config["submit"] or not status["active_next_block"]:
            raise ProtocolError("TC16_INACTIVE", "submission and chain activation must both be enabled")
        identity_key = Path(config["root"]) / "etc/corix/networks" / config["network"] / "identity.key.pub"
        actor = hashlib.sha256(secure_read(identity_key, 1024, private=None).rstrip(b"\n")).hexdigest()
        tx = {**params, "network_id": config["network"], "genesis": config["genesis"], "actor": actor}
        if method == "contract.deploy":
            program = portable_program(params["package"])
            salt = checked_digest(params["salt"])
            if params["access"] not in ("owner", "public"):
                raise ProtocolError("TC16_DEPLOY", "call access must be owner or public")
            tx["contract_id"] = derive_contract_id(config["network"], config["genesis"], actor, program[0],
                                                   salt, params["access"])
            kind = "tc16_contract_deploy_v1"
        else:
            checked_digest(params["contract_id"])
            if (type(params["revision"]) is not int or not 0 <= params["revision"] < 2**53 - 1
                    or type(params["cycles"]) is not int or not 1 <= params["cycles"] <= MAX_CYCLES):
                raise ProtocolError("TC16_CALL", "bounded revision and execution budget required")
            abi_words(params["args"], 8)
            kind = "tc16_contract_call_v1"
        response = invoke_native(native, config, ["submit", kind, encoded(tx).decode()])
        txid = checked_digest(response.decode().strip().splitlines()[-1])
        return {"schema": ABI, "status": "pending", "contract_id": tx["contract_id"], "transaction_hash": txid}


def from_file(path):
    from .programs import read_program
    raw = secure_read(path, 2 * 1024 * 1024, private=None)
    if not raw.startswith(b"TC16PKG1"):
        _, raw = read_program(raw)
    value = base64.b64encode(raw).decode("ascii")
    portable_program(value)
    return value


def register(subparsers):
    parser = subparsers.add_parser("tc16", help="execute Unified packages and operate Corium contracts")
    commands = parser.add_subparsers(dest="tc16_action", required=True)
    for name in ("status", "show", "receipt", "deploy", "call", "run", "publish", "resolve"):
        command = commands.add_parser(name)
        if name != "run":
            command.add_argument("--config", type=Path, required=True)
        if name in ("show", "call"):
            command.add_argument("contract_id")
        elif name == "receipt":
            command.add_argument("transaction_hash")
        elif name == "resolve":
            command.add_argument("program_hash")
        elif name in ("deploy", "run", "publish"):
            command.add_argument("program", type=Path)
        if name in ("call", "run"):
            command.add_argument("--word", type=int, action="append", default=[])
            command.add_argument("--cycles", type=int, default=MAX_CYCLES)
        if name == "call":
            command.add_argument("--revision", type=int, required=True)
        if name == "deploy":
            command.add_argument("--access", choices=["owner", "public"], default="owner")
            command.add_argument("--salt", help="64 lowercase hexadecimal characters, generated if omitted")


def execute(args):
    action = args.tc16_action
    if action == "run":
        return local_execute({"package": from_file(args.program), "args": args.word, "cycles": args.cycles})
    if action in ("publish", "resolve"):
        from .liquid_cont import Container
        container = Container.load(args.config)
        return cont_publish(container, from_file(args.program)) if action == "publish" else cont_resolve(container, args.program_hash)
    params = {}
    if action in ("show", "call"):
        params["contract_id"] = args.contract_id
    elif action == "receipt":
        params["transaction_hash"] = args.transaction_hash
    elif action == "deploy":
        params.update(package=from_file(args.program), access=args.access, salt=args.salt or secrets.token_hex(32))
    if action == "call":
        params.update(revision=args.revision, args=args.word, cycles=args.cycles)
    return chain_call(args.config, "contract." + action, params)
