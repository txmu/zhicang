"""Public Cent article metadata and verified Content Fabric chunks for application routes."""

import base64
import hashlib
from http.client import HTTPException
import sqlite3
from urllib.parse import urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

from .config import absolute
from .lithium import HEX, token
from .lithium_http import _NoRedirect, peer_url
from .protocol import ProtocolError, secure_read, strict_json
from .runtime_policy import require_network

METHODS = {"cent": {"article.get"}, "fabric": {"chunk.get"}, "openci": {"artifacts.list"}}


def fetch(origin, route, *, kind, maximum, size=None):
    require_network()
    request = Request(peer_url(origin) + route, headers={"Accept-Encoding": "identity"})
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=5) as response:
            lengths = response.headers.get_all("Content-Length", [])
            if (response.status != 200 or response.headers.get_content_type() != kind
                    or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()
                    or len(lengths[0]) > 8 or response.headers.get("Content-Encoding")
                    or response.headers.get("Transfer-Encoding")):
                raise ProtocolError("PUBLIC_DATA_REJECTED", "invalid public response envelope")
            declared = int(lengths[0])
            if declared > maximum or (size is not None and declared != size):
                raise ProtocolError("PUBLIC_DATA_REJECTED", "public response exceeds its declared budget")
            raw = response.read(declared)
            if len(raw) != declared:
                raise ProtocolError("PUBLIC_DATA_REJECTED", "public data transfer was incomplete")
            return raw
    except HTTPError as error:
        status = error.code
        error.close()
        code = "NOT_FOUND" if status == 404 else "PUBLIC_DATA_REJECTED"
        raise ProtocolError(code, "public data route rejected the request") from error
    except (URLError, OSError, HTTPException) as error:
        raise ProtocolError("PUBLIC_DATA_REJECTED", "public data transfer failed") from error


def chunk(origin, digest, size, maximum):
    token(digest, HEX, "Content Fabric SHA-256")
    if type(size) is not int or not 0 <= size <= maximum:
        raise ValueError("bounded Content Fabric chunk size required")
    raw = fetch(origin, "/chunk/" + digest, kind="application/octet-stream", maximum=maximum, size=size)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ProtocolError("PUBLIC_DATA_REJECTED", "Content Fabric chunk failed SHA-256 verification")
    return raw


def read(component, config, method, params):
    if method not in METHODS[component]:
        raise ProtocolError("METHOD_UNSUPPORTED", "typed public data method required")
    settings = strict_json(secure_read(config, 8192), 8192)
    if component == "openci":
        if (not isinstance(settings, dict) or settings.keys() != {"db"}
                or params.keys() != {"offset", "limit"} or type(params["offset"]) is not int
                or type(params["limit"]) is not int or not 0 <= params["offset"] <= 100000
                or not 1 <= params["limit"] <= 8):
            raise ValueError("OpenCI route requires a pinned state DB and bounded public release pagination")
        from .hub_native import openci_releases
        try:
            return openci_releases({"db": str(absolute(settings["db"])), "include_public": True}, **params)
        except sqlite3.Error as error:
            raise ProtocolError("OPENCI_UNAVAILABLE", "OpenCI public release index is unavailable") from error
    if component == "fabric":
        if not isinstance(settings, dict) or settings.keys() != {"origin"} or params.keys() != {"sha256", "bytes"}:
            raise ValueError("Content Fabric route needs a pinned origin and an exact chunk reference")
        raw = chunk(settings["origin"], params["sha256"], params["bytes"], 8192)
        return {**params, "data": base64.b64encode(raw).decode("ascii")}
    if (not isinstance(settings, dict) or settings.keys() != {"origin", "site", "dedicated"}
            or type(settings["dedicated"]) is not bool or params.keys() != {"slug"}):
        raise ValueError("Cent route needs one pinned site and a public slug")
    from .lithium_zsa import SITE, SLUG, public_article

    site = token(settings["site"], SITE, "Cent site")
    slug = token(params["slug"], SLUG, "Cent slug")
    origin = peer_url(settings["origin"])
    if settings["dedicated"]:
        if urlsplit(origin).hostname != site:
            raise ValueError("Cent dedicated origin requires its pinned site host")
    prefix = "" if settings["dedicated"] else "/app/" + site
    maximum = 2 * 1024 * 1024
    raw = fetch(origin, prefix + "/api/posts/" + slug, kind="application/json", maximum=maximum)
    post = strict_json(raw, maximum, string_limit=maximum)
    return public_article(post, site, slug, site if settings["dedicated"] else None)
