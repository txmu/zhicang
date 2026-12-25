"""Named, snapshot-aware application collections over Liquid's signed K-V layer."""
import re

from .lithium import KEY, MAX_TRANSACTION_KEYS, key_change, token
from .lithium_zsa import NamespaceClient
from .protocol import ProtocolError, secure_read, strict_json

SCHEMA = "ziokt.liquid.cont.v1"
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}\Z")
BINDING = "ziokt.liquid.cont-binding.v1"


class Container:
    """One configured container inside an existing Liquid writer namespace."""

    def __init__(self, client, name):
        self.client = client
        self.name = token(name, NAME, "container name")
        prefix = f"cont.{name}."
        self.meta_key = prefix + "meta"
        self.data = prefix + "data."

    @classmethod
    def load(cls, path):
        config = strict_json(secure_read(path))
        if (not isinstance(config, dict) or set(config) != {"schema", "liquid", "container"}
                or config["schema"] != BINDING):
            raise ValueError("exact Liquid cont binding required")
        return cls(NamespaceClient(config["liquid"]), config["container"])

    def record_key(self, name):
        token(name, KEY, "container record key")
        return token(self.data + name, KEY, "qualified record key")

    def descriptor(self, item, *, required=True):
        if item["state"] == "missing" and not required:
            return None
        if item["state"] != "value":
            raise ProtocolError("CONT_UNAVAILABLE", "one live container descriptor is required")
        head = item["heads"][0]
        value = key_change(head["event"], self.meta_key)["value"]
        if (not isinstance(value, dict) or set(value) != {"schema", "name", "title"}
                or value["schema"] != SCHEMA or value["name"] != self.name
                or not isinstance(value["title"], str)):
            raise ProtocolError("CONT_UNAVAILABLE", "container descriptor identity mismatch")
        return value, head["id"]

    def status(self, *, snapshot=None):
        view = self.client.kv_read([self.meta_key], snapshot=snapshot)
        entry = self.descriptor(view["items"][0], required=False)
        return {"name": self.name, "exists": entry is not None, "snapshot": view["snapshot"],
                "descriptor": entry[0] if entry else None, "revision": entry[1] if entry else None}

    def create(self, title):
        if not isinstance(title, str) or not title or len(title.encode("utf-8")) > 160:
            raise ValueError("container title requires 1 to 160 UTF-8 bytes")
        value = {"schema": SCHEMA, "name": self.name, "title": title}
        state = self.status()
        if state["exists"]:
            if state["descriptor"] != value:
                raise ProtocolError("CONT_EXISTS", "container descriptor is already present")
            return {"id": state["revision"], "inserted": False, "name": self.name}
        result = self.client.kv_commit([{"key": self.meta_key, "action": "put", "parents": [], "value": value}])
        return {**result, "name": self.name}

    def read(self, keys, *, snapshot=None, after=""):
        if not isinstance(keys, list) or not 1 <= len(keys) <= MAX_TRANSACTION_KEYS - 1:
            raise ValueError("cont read requires 1 to 15 record keys")
        if after:
            if len(keys) != 1 or snapshot is None:
                raise ValueError("cont head pagination needs one key and its snapshot")
            if not self.status(snapshot=snapshot)["exists"]:
                raise ProtocolError("CONT_UNAVAILABLE", "container does not exist at this snapshot")
            view = self.client.kv_read([self.record_key(keys[0])], snapshot=snapshot, after=after)
            items = view["items"]
        else:
            view = self.client.kv_read([self.meta_key, *map(self.record_key, keys)], snapshot=snapshot)
            self.descriptor(view["items"][0])
            items = view["items"][1:]
        rows = [{**item, "event_key": item["key"], "key": item["key"].removeprefix(self.data)} for item in items]
        return {"container": self.name, "snapshot": view["snapshot"], "items": rows}

    def resolve(self, key, *, snapshot=None):
        view = self.read([key], snapshot=snapshot)
        row = view["items"][0]
        if row["state"] != "value" or row["head_count"] != 1 or len(row["heads"]) != 1:
            raise ProtocolError("CONT_VALUE_UNAVAILABLE", "one live signed record is required")
        head = row["heads"][0]
        return {"container": self.name, "key": key, "snapshot": view["snapshot"],
                "revision": head["id"], "value": key_change(head["event"], row["event_key"])["value"]}

    def scan(self, *, prefix="", after="", limit=32, snapshot=None):
        state = self.status(snapshot=snapshot)
        if not state["exists"]:
            raise ProtocolError("CONT_UNAVAILABLE", "container does not exist at this snapshot")
        page = self.client.kv_scan(prefix=self.record_key(prefix) if prefix else self.data,
                                   after=self.record_key(after) if after else "",
                                   limit=limit, snapshot=state["snapshot"])
        return {"container": self.name, "snapshot": page["snapshot"],
                "items": [{**item, "key": item["key"].removeprefix(self.data)} for item in page["items"]],
                "next": page["next"].removeprefix(self.data) if page["next"] else None}

    def commit(self, writes):
        if not isinstance(writes, list) or not 1 <= len(writes) <= MAX_TRANSACTION_KEYS:
            raise ValueError("cont commit requires 1 to 16 writes")
        parsed = []
        for item in writes:
            if not isinstance(item, dict) or set(item) != {"key", "action", "parents", "value"}:
                raise ValueError("exact cont write required")
            parsed.append({**item, "key": self.record_key(item["key"])})
        if not self.status()["exists"]:
            raise ProtocolError("CONT_UNAVAILABLE", "create the container first")
        return {**self.client.kv_commit(parsed), "container": self.name}

    def put(self, key, value, parents):
        return self.commit([{"key": key, "value": value, "parents": parents, "action": "put"}])

    def delete(self, key, parents):
        return self.commit([{"key": key, "value": None, "parents": parents, "action": "delete"}])
