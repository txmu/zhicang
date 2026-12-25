"""Typed ETP PoolMemory requests and reply validation for the local JSONL worker."""
import base64
import re

from .protocol import ProtocolError

ACTOR = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
HANDLE = re.compile(r"[0-9a-f]{32}\Z")
FIELDS = {
    "stats": ("actor",),
    "alloc": ("actor", "size", "priority", "ttl"),
    "put": ("actor", "data", "compress", "encrypt", "priority", "ttl"),
    "describe": ("actor", "handle"),
    "read": ("actor", "handle", "offset", "size"),
    "write": ("actor", "handle", "offset", "data"),
    "get": ("actor", "handle"),
    "share": ("actor", "handle", "target", "write"),
    "unshare": ("actor", "handle", "target"),
    "free": ("actor", "handle"),
}
METHODS = frozenset("etp.pool." + action for action in FIELDS)
READ_ONLY = frozenset("etp.pool." + action for action in ("stats", "describe", "read", "get"))


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _decoded(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 5464:
        raise ValueError("bounded base64 pool data required")
    raw = base64.b64decode(value, validate=True)
    if not 1 <= len(raw) <= 4096 or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("canonical base64 pool data required")
    return raw


def params(method, value):
    action = method.removeprefix("etp.pool.")
    try:
        if set(value) != set(FIELDS[action]):
            raise ValueError()
        if any(not _matches(value[k], ACTOR) for k in ("actor", "target") if k in value):
            raise ValueError()
        if "handle" in value and not _matches(value["handle"], HANDLE):
            raise ValueError()
        ranges = {"size": (1, 4096 if action == "read" else 65536), "offset": (0, 65536),
                  "priority": (0, 255), "ttl": (1, 3600)}
        if any(not _integer(value[k], *ranges[k]) for k in ranges if k in value):
            raise ValueError()
        if any(type(value[k]) is not bool for k in ("compress", "encrypt", "write") if k in value):
            raise ValueError()
        if "data" in value:
            _decoded(value["data"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError("INVALID_ETP", "bounded typed PoolMemory request required") from exc


def result(method, request, value):
    action = method.removeprefix("etp.pool.")
    try:
        if not isinstance(value, dict):
            raise ValueError()
        if action == "stats":
            numeric = {"gateway_bytes", "gateway_capacity", "engine_bytes", "engine_capacity", "owned"}
            if (set(value) != numeric | {"local_only"} or value["local_only"] is not True
                    or not all(_integer(value[k], 0, 2**53 - 1) for k in numeric)
                    or value["gateway_bytes"] > value["gateway_capacity"]
                    or value["engine_bytes"] > value["engine_capacity"]):
                raise ValueError()
        elif action in ("alloc", "put", "describe"):
            expected = {"handle", "size", "codec"}
            if action == "describe":
                expected |= {"priority", "owner", "readable", "writable"}
            if (set(value) != expected or not _matches(value["handle"], HANDLE)
                    or not _integer(value["size"], 1, 65536)
                    or not isinstance(value["codec"], dict)
                    or set(value["codec"]) != {"compressed", "encrypted"}
                    or any(type(flag) is not bool for flag in value["codec"].values())):
                raise ValueError()
            if action == "alloc" and (value["size"] != request["size"] or any(value["codec"].values())):
                raise ValueError()
            if action == "put" and value["codec"] != {"compressed": request["compress"], "encrypted": request["encrypt"]}:
                raise ValueError()
            if action == "describe" and (value["handle"] != request["handle"]
                    or not _integer(value["priority"], 0, 255)
                    or any(type(value[k]) is not bool for k in ("owner", "readable", "writable"))):
                raise ValueError()
        elif action in ("read", "get"):
            if set(value) != {"data"}:
                raise ValueError()
            raw = _decoded(value["data"])
            if action == "read" and len(raw) != request["size"]:
                raise ValueError()
        elif action == "write":
            if set(value) != {"written"} or not _integer(value["written"], 1, 4096) or value["written"] != len(_decoded(request["data"])):
                raise ValueError()
        elif action in ("share", "unshare"):
            if set(value) != {"shared"} or value["shared"] is not (action == "share"):
                raise ValueError()
        elif set(value) != {"released"} or value["released"] is not True:
            raise ValueError()
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError("INVALID_RESPONSE", "native PoolMemory result was rejected") from exc
    return value


def mcp_fields(action):
    fields = {"handle": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
              "target": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$"},
              "offset": {"type": "integer", "minimum": 0, "maximum": 65536},
              "size": {"type": "integer", "minimum": 1, "maximum": 4096 if action == "read" else 65536},
              "data": {"type": "string", "minLength": 1, "maxLength": 5464},
              "priority": {"type": "integer", "minimum": 0, "maximum": 255},
              "ttl": {"type": "integer", "minimum": 1, "maximum": 3600},
              **{flag: {"type": "boolean"} for flag in ("compress", "encrypt", "write")}}
    return {key: fields[key] for key in FIELDS[action] if key != "actor"}


def board_snapshot(request, value):
    try:
        if (not isinstance(value, dict) or set(value) != {"message_id", "size", "data_chunks"}
                or not _matches(value["message_id"], HANDLE) or value["message_id"] != request["message_id"]
                or not _integer(value["size"], 1, 16384)):
            raise ValueError()
        chunks = value["data_chunks"]
        if not isinstance(chunks, list) or not 1 <= len(chunks) <= 6:
            raise ValueError()
        decoded = [_decoded(chunk) for chunk in chunks]
        if any(len(part) != 3072 for part in decoded[:-1]) or len(decoded[-1]) > 3072:
            raise ValueError()
        data = b"".join(decoded)
        if len(data) != value["size"]:
            raise ValueError()
        data.decode("utf-8")
    except (KeyError, TypeError, ValueError) as exc:
        raise ProtocolError("INVALID_RESPONSE", "public HuoBan PoolMemory snapshot rejected") from exc
    return value
