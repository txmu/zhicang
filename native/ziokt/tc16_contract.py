"""Deterministic TC-16 contract ABI, shared by Lithium and Corium."""
import base64
import hashlib

from .protocol import ProtocolError, encoded
from .tc16 import TC16_CPU
from .tc16_spec import package, unpack

ABI = "ziokt.tc16-contract.v1"
MAX_PACKAGE = 4096
MAX_CYCLES = 4096
STATE_WORDS = 64
STATE_BASE = 0xC000
CALLER_BASE = 0xC080


def package_bytes(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 4 * ((MAX_PACKAGE + 2) // 3):
        raise ProtocolError("TC16_PACKAGE", "bounded TC16PKG1 base64 required")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise ProtocolError("TC16_PACKAGE", "invalid TC16PKG1 base64") from error
    if len(raw) > MAX_PACKAGE or base64.b64encode(raw).decode("ascii") != value:
        raise ProtocolError("TC16_PACKAGE", "canonical bounded TC16PKG1 base64 required")
    return raw


def portable_program(value):
    blob = package_bytes(value)
    try:
        metadata, code = unpack(blob, {"tc16-unified-v1"})
    except (TypeError, KeyError) as error:
        raise ProtocolError("TC16_PACKAGE", "invalid TC16PKG1 metadata") from error
    if metadata["capability_profile"] != "pure-v1":
        raise ProtocolError("TC16_CAPABILITY", "the contract ABI requires a pure Unified package")
    if package(code, entrypoint=metadata["entrypoint"]) != blob:
        raise ProtocolError("TC16_PACKAGE", "canonical TC16PKG1 metadata required")
    return hashlib.sha256(blob).hexdigest(), metadata["entrypoint"], code


def derive_contract_id(network, genesis, actor, program_hash, salt, access):
    return hashlib.sha256(b"Corium/TC16/contract/v1\0" + encoded(
        [network, genesis, actor, program_hash, salt, access])).hexdigest()


def abi_words(value, limit):
    if not isinstance(value, list) or len(value) > limit or any(
        type(word) is not int or not 0 <= word <= 65535 for word in value
    ):
        raise ProtocolError("TC16_ABI", "bounded array of unsigned 16-bit words required")
    return value


def run_contract(program, args, cycles, state=None, caller=None):
    digest, entrypoint, code = program
    args = abi_words(args, 8)
    if type(cycles) is not int or not 1 <= cycles <= MAX_CYCLES:
        raise ProtocolError("TC16_LIMIT", f"cycles must be in 1..{MAX_CYCLES}")
    if state is None:
        state = [0] * STATE_WORDS
    if len(abi_words(state, STATE_WORDS)) != STATE_WORDS:
        raise ProtocolError("TC16_ABI", "exact contract state size required")

    cpu = TC16_CPU()
    cpu.load_program(code)
    cpu.registers[:len(args)] = args
    cpu.registers[8] = len(args)
    for offset, word in enumerate(state):
        cpu.write_word(STATE_BASE + 2 * offset, word)
    if caller is not None:
        cpu.memory[CALLER_BASE:CALLER_BASE + 32] = bytes.fromhex(caller)

    failure = None
    try:
        if cpu.run(entrypoint, cycles)["budget_exhausted"]:
            failure = "TC16_CYCLE_BUDGET"
    except ProtocolError as error:
        failure = error.code

    result = {"schema": ABI, "program_hash": digest, "success": failure is None,
              "cycles_used": cpu.cycles, "error": failure, "return_value": None, "state": state}
    if failure is None:
        result["return_value"] = cpu.registers[0]
        result["state"] = [cpu.read_word(STATE_BASE + 2 * offset) for offset in range(STATE_WORDS)]
    return result
