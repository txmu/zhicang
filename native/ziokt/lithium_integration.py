"""Liquid bindings for the Hub readers, Content Fabric and scoped application access."""
import hashlib

from .config import absolute
from .lithium import Manifest, is_hash, key_change, operation, private_key
from .lithium_http import Client
from .protocol import ProtocolError, encoded, secure_read, strict_json

REFERENCE = "ziokt.liquid.hub-snapshot.v1"
REVISION = "1.5"


def reader(binding, *, fields):
    if not isinstance(binding, dict) or set(binding) != {"origin", "manifest", "ledger_id", "namespace", *fields}:
        raise ValueError("exact Liquid reader binding required")
    manifest = Manifest.load(absolute(binding["manifest"]))
    if binding["ledger_id"] != manifest.ledger_id:
        raise ProtocolError("LEDGER_MISMATCH", "Liquid reader binding pins a different ledger")
    if not isinstance(binding["namespace"], str) or binding["namespace"] not in manifest.document()["namespaces"]:
        raise ValueError("unknown Liquid reader namespace")
    return Client(binding["origin"], manifest)


def read_hub(binding, maximum):
    from .application_data import chunk

    if isinstance(binding, dict) and "container" in binding:
        from .liquid_cont import Container
        from .lithium_zsa import NamespaceClient

        fields = {"origin", "manifest", "ledger_id", "namespace"}
        if binding.keys() != fields | {"container", "key"}:
            raise ValueError("exact read-only Hub Cont binding required")
        namespace = NamespaceClient({key: binding[key] for key in fields})
        client = namespace.client
        ref = Container(namespace, binding["container"]).resolve(binding["key"])["value"]
    else:
        client = reader(binding, fields={"key"})
        view = client.read(binding["namespace"], binding["key"], limit=2)
        if view.get("state") != "value" or view.get("head_count") != 1 or len(view["heads"]) != 1:
            raise ProtocolError("HUB_VERSION_UNAVAILABLE", "Liquid Hub export needs one live version")
        ref = key_change(view["heads"][0]["event"], binding["key"])["value"]
    if (not isinstance(ref, dict) or set(ref) != {"schema", "sha256", "bytes"}
            or ref["schema"] != REFERENCE or not is_hash(ref["sha256"])
            or type(ref["bytes"]) is not int or not 0 < ref["bytes"] <= maximum):
        raise ValueError("invalid Liquid Hub object reference")
    return strict_json(chunk(client.origin, ref["sha256"], ref["bytes"], maximum), maximum)


def publish_hub(store, args):
    from .gateway_store import Store as ContentStore
    from .hub_snapshot import MAX_BYTES, validate_envelope

    envelope = strict_json(secure_read(args.snapshot, MAX_BYTES, private=None), MAX_BYTES)
    payload = envelope.get("payload") if isinstance(envelope, dict) else None
    if not isinstance(payload, dict) or payload.get("hub") not in ("social", "site", "bin", "package"):
        raise ValueError("a signed Hub snapshot is required")
    validate_envelope(envelope, args.exporter, hub=payload.get("hub"), owner=payload.get("owner"),
                      alias=payload.get("alias"), system=payload.get("system"))
    gateway = strict_json(secure_read(args.gateway_config, 262144), 262144)
    if (not isinstance(gateway, dict) or gateway.get("network") != store.network or
            not gateway.get("liquid_config")):
        raise ValueError("Gateway must mount this Liquid ledger")
    from .lithium_runtime import Runtime
    runtime, _ = Runtime.load(gateway["liquid_config"], network=store.network)
    if runtime.store.manifest.ledger_id != store.manifest.ledger_id or runtime.store.path.resolve() != store.path.resolve():
        raise ProtocolError("LEDGER_MISMATCH", "Gateway mounts another Liquid database")
    raw = encoded(envelope)
    sha256 = hashlib.sha256(raw).hexdigest()
    value = {"schema": REFERENCE, "sha256": sha256, "bytes": len(raw)}
    record_key = args.key
    if args.container is not None:
        from .liquid_cont import Container
        container = Container(None, args.container)
        record_key = container.record_key(args.key)
        page = store.kv_read(args.namespace, [container.meta_key, record_key])
        events = {event["id"]: event for event in page["events"]}
        descriptor, view = page["items"]
        container.descriptor({**descriptor, "heads": [events[ref] for ref in descriptor["heads"]]})
        view["heads"] = [events[ref] for ref in view["heads"]]
    else:
        view = store.read(args.namespace, record_key, limit=2)
    if view["head_count"] > 1:
        raise ProtocolError("HEADS_CHANGED", "resolve concurrent Hub references before publishing")
    event = operation(store.manifest, private_key(args.signing_key), args.namespace, record_key,
                      parents=[head["id"] for head in view["heads"]], value=value)
    content = ContentStore(absolute(gateway["objects"]), gateway.get("dht_db"))
    content.put(raw)
    if view["state"] == "value" and key_change(view["heads"][0]["event"], record_key)["value"] == value:
        receipt = {"id": view["heads"][0]["id"], "ledger_id": store.manifest.ledger_id, "inserted": False}
    else:
        receipt = store.append(event, require_current=True)
    if args.container is not None:
        receipt["container"] = args.container
    return {**receipt, "content_sha256": sha256}


def mcp_read(config, owner, action, args):
    clients = config.get("clients", {})
    bindings = clients.get(owner, {}) if isinstance(clients, dict) else {}
    if not isinstance(bindings, dict) or len(bindings) > 32:
        raise ValueError("invalid Liquid MCP binding map")
    from .protocol import identifier
    if action == "catalog":
        for name in bindings:
            identifier(name, "Liquid MCP source alias")
        return {"sources": sorted(bindings)}
    binding = bindings.get(args["source"])
    if binding is None:
        raise PermissionError("explicit Liquid MCP assignment required")
    client = reader(binding, fields=set())
    namespace = binding["namespace"]
    if action == "history":
        return client.history(namespace, args["key"], before=args.get("before"), limit=2)
    return client.read(namespace, args["key"], after=args.get("after", ""), limit=2)
