"""Typed component dispatch for app router, Circuit and local Cont CLI."""

from .liquid_cont import Container
from .lithium_zsa import NamespaceClient
from .protocol import ProtocolError

LIQUID = {
    "status": ((), ()),
    "kv.read": (("keys",), ("snapshot", "after")),
    "kv.scan": ((), ("prefix", "start", "end", "after", "limit", "snapshot")),
    "kv.commit": (("writes",), ()),
    "history": (("key",), ("before", "limit")),
    "put": (("key", "value", "parents"), ()),
    "delete": (("key", "parents"), ()),
}
CONT = {
    "status": ((), ("snapshot",)),
    "create": (("title",), ()),
    "read": (("keys",), ("snapshot", "after")),
    "resolve": (("key",), ("snapshot",)),
    "scan": ((), ("prefix", "after", "limit", "snapshot")),
    "commit": (("writes",), ()),
    "tc16.publish": (("package",), ()),
    "tc16.resolve": (("program_hash",), ("snapshot",)),
    "put": (("key", "value", "parents"), ()),
    "delete": (("key", "parents"), ()),
}


def liquid_call(target, path, method, params):
    registry = LIQUID if target == "liquid" else CONT
    if method not in registry:
        raise ProtocolError("METHOD_UNSUPPORTED", "typed Liquid or Cont method required")
    required, optional = registry[method]
    if not isinstance(params, dict) or not set(required) <= params.keys() or set(params) - {*required, *optional}:
        raise ProtocolError("INVALID_REQUEST", "exact Liquid or Cont arguments required")
    backend = NamespaceClient.load(path) if target == "liquid" else Container.load(path)
    if target == "cont":
        from .tc16_routes import cont_publish, cont_resolve
        if method == "tc16.publish":
            return cont_publish(backend, **params)
        if method == "tc16.resolve":
            return cont_resolve(backend, **params)
    if target == "liquid" and method == "status":
        return backend.client.status()
    return getattr(backend, method.replace(".", "_"))(**params)
