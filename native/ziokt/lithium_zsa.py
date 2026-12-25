"""Scoped Liquid application bindings and a public Cent publication bridge."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import unicodedata

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import absolute
from .lithium import HEX, Manifest, key_change, operation, private_key, sequence, token
from .lithium_http import Client
from .protocol import ProtocolError, identifier, secure_read, strict_json

SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?\Z")
SITE = re.compile(r"(?=.{1,253}\Z)[a-z0-9]+(?:[a-z0-9.-]*[a-z0-9])?\Z")
CENT_RECORD = "ziokt.liquid.cent-post.v1"


@dataclass(frozen=True)
class Binding:
    namespace: str
    key_file: Path | None
    public_key: str | None

    @classmethod
    def configure(cls, manifest, options, *, writes=False):
        if not isinstance(options, dict) or set(options) - {"namespace", "signing_key"} or "namespace" not in options:
            raise ValueError("invalid Liquid namespace binding")
        namespace = options["namespace"]
        identifier(namespace, "Liquid namespace")
        entry = manifest.document()["namespaces"].get(namespace)
        if entry is None:
            raise ProtocolError("NAMESPACE_UNAVAILABLE", "namespace is missing from the pinned Liquid manifest")
        path = absolute(options["signing_key"]) if "signing_key" in options else None
        public = None
        if path is not None:
            public = Ed25519PrivateKey.from_private_bytes(private_key(path)).public_key().public_bytes_raw().hex()
            if public not in entry["writers"]:
                raise ProtocolError("WRITER_DENIED", "ZSA key is not authorized for its Liquid namespace")
        elif writes:
            raise ValueError("Liquid publication binding requires a signing key")
        return cls(namespace, path, public)

    def secret(self):
        if self.key_file is None:
            raise ProtocolError("WRITE_DISABLED", "application's Liquid binding is read-only")
        secret = private_key(self.key_file)
        public = Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes_raw().hex()
        if public != self.public_key:
            raise ProtocolError("WRITER_CHANGED", "reload the Liquid binding after changing its signing key")
        return secret


class NamespaceClient:
    """ZSA adapter that reads a pinned ledger and writes only to its assigned namespace."""

    def __init__(self, config):
        fields = {"origin", "manifest", "ledger_id", "namespace"}
        if not isinstance(config, dict) or not fields <= set(config) or set(config) - (fields | {"signing_key"}):
            raise ValueError("invalid Liquid ZSA configuration")
        manifest = Manifest.load(absolute(config["manifest"]))
        if token(config["ledger_id"], HEX, "pinned ledger ID") != manifest.ledger_id:
            raise ProtocolError("LEDGER_MISMATCH", "ZSA configuration pins a different manifest")
        self.client = Client(config["origin"], manifest)
        self.binding = Binding.configure(manifest, {k: config[k] for k in ("namespace", "signing_key") if k in config})

    @classmethod
    def load(cls, app_config):
        settings = strict_json(secure_read(app_config, 65536), 65536)
        if not isinstance(settings, dict) or "liquid" not in settings:
            raise ValueError("application configuration requires a Liquid binding")
        return cls(settings["liquid"])

    def read(self, key, **page):
        return self.client.read(self.binding.namespace, key, **page)

    def history(self, key, **page):
        return self.client.history(self.binding.namespace, key, **page)

    def documents(self, **page):
        return self.client.documents(self.binding.namespace, **page)

    def kv_read(self, keys, *, snapshot=None, after=""):
        return self.client.kv_read(self.binding.namespace, keys, snapshot=snapshot, after=after)

    def kv_scan(self, **page):
        return self.client.kv_scan(self.binding.namespace, **page)

    def kv_commit(self, writes):
        return self.client.kv_commit(self.binding.secret(), self.binding.namespace, writes)

    def put(self, key, value, *, parents=(), require_current=True):
        return self.client.put(self.binding.secret(), self.binding.namespace, key, value,
                               parents=parents, require_current=require_current)

    def delete(self, key, *, parents, require_current=True):
        return self.client.delete(self.binding.secret(), self.binding.namespace, key,
                                  parents=parents, require_current=require_current)


def _public_text(value, length):
    if not isinstance(value, str):
        raise ValueError("unexpected Cent metadata")
    return unicodedata.normalize("NFC", value.replace("\0", ""))[:length]


def _public_post(hosting, domain, slug):
    route = hosting.get_route(domain)
    if route is None or route["app_id"] != "cent":
        raise ProtocolError("NOT_FOUND", "Liquid bridge requires a configured, hosted Cent instance")
    host = route["public_host"]
    status, _, raw = hosting.proxy_request(domain, "GET", "/api/posts/" + slug, "", {},
                                          b"", "127.0.0.1", host, dedicated=bool(host))
    if status == 404:
        raise ProtocolError("NOT_FOUND", "Cent post is not published")
    if status != 200 or len(raw) > 2 * 1024 * 1024:
        raise ProtocolError("CENT_UNAVAILABLE", "Cent public post could not be read")
    return public_article(json.loads(raw.decode("utf-8")), domain, slug, host)


def public_article(response, domain, slug, host):
    post = response.get("post") if isinstance(response, dict) and response.get("ok") is True else None
    if (not isinstance(post, dict) or post.get("slug") != slug or post.get("status") != "published"
            or not isinstance(post.get("body_md"), str)):
        raise ProtocolError("CENT_UNAVAILABLE", "Cent did not return the expected public post")
    return {"schema": CENT_RECORD, "site": domain, "slug": slug,
            "title": _public_text(post.get("title"), 512), "summary": _public_text(post.get("summary", ""), 1024),
            "published_at": sequence(post.get("published_at")),
            "body_sha256": hashlib.sha256(post["body_md"].encode("utf-8")).hexdigest(),
            "path": ("" if host else "/app/" + domain) + "/post/" + slug, "public_host": host}


def publish_cent(runtime, hosting, request):
    if not isinstance(request, dict) or set(request) != {"site", "slug", "action"}:
        raise ValueError("expected Cent site, slug and action")
    domain = token(request["site"], SITE, "Cent site")
    slug = token(request["slug"], SLUG, "Cent slug")
    action = request["action"]
    if action not in ("publish", "withdraw"):
        raise ValueError("invalid Cent publication action")
    binding = runtime.cent.get(domain)
    if binding is None:
        raise ProtocolError("NOT_FOUND", "hosted Cent site has no Liquid publication binding")
    store = runtime.store
    key = "cent-" + hashlib.sha256((domain + "/" + slug).encode("ascii")).hexdigest()
    view = store.read(binding.namespace, key, limit=2)
    if view["head_count"] > 1 or any(head["event"]["public_key"] != binding.public_key for head in view["heads"]):
        raise ProtocolError("HEADS_CHANGED", "Liquid Cent record requires explicit conflict resolution")
    heads = [head["id"] for head in view["heads"]]
    if action == "withdraw":
        if view["state"] == "missing":
            raise ProtocolError("NOT_FOUND", "Cent post has no Liquid publication")
        value = None
        same = view["state"] == "deleted"
    else:
        value = _public_post(hosting, domain, slug)
        same = view["state"] == "value" and key_change(view["heads"][0]["event"], key)["value"] == value
    if same:
        return {"ledger_id": store.manifest.ledger_id, "id": heads[0], "inserted": False,
                "namespace": binding.namespace, "key": key}
    event = operation(store.manifest, binding.secret(), binding.namespace, key, parents=heads,
                      value=value, delete=action == "withdraw")
    return {**store.append(event, require_current=True), "namespace": binding.namespace, "key": key}
