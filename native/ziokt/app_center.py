"""Decentralized Ziokt App Center & Core Body Completeness Checker (v1.8.0).

Design principles:
1. Full-Body Core Completeness: All 12 native Adapters and Companions from `ecosystem.json`
   are required parts of a complete Ziokt node. Missing parts are explicitly reported as
   `missing_component` (never silently ignored).
2. Zero Defaults: Every optional application manifest (`ziokt.app-manifest.v1`) and every
   installation call requires explicit parameters; zero implicit ports, domains, keys, or policies.
3. Free Apps Only: Only `pricing_model == "free"` is supported; paid/billing fields are rejected.
4. Social Identity & Content Fabric: Publishers sign manifests using `ziokt.social_identity` keys
   (optionally linked via `IdentityLinks`), and artifacts are stored/verified via Content Fabric
   (`Store`) content-addressed digests.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sqlite3
import threading
import time
import shutil
import urllib.request
from urllib.parse import urlsplit
import zipfile

import io
from .capacity import capacity
from .gateway_store import Store, MAX_CHUNK
MAX_ARTIFACT = capacity("APP_CENTER_MAX_ARTIFACT", 256 << 20)
MAX_ARTIFACT_JSON = 4 * ((MAX_ARTIFACT + 2) // 3) + (1 << 20)
from .protocol import encoded, strict_json
from .social_identity import APPS as SOCIAL_APPS, digest, identity, verify_proof

MANIFEST_SCHEMA = "ziokt.zsa-manifest.v1"
MANIFEST_SCHEMAS = frozenset({"ziokt.zsa-manifest.v1", "ziokt.app-manifest.v1"})
APP_DOMAIN = "Ziokt/app-center/v1"

CORE_COMPONENTS = (
    {"id": "shadow6", "kind": "adapter", "rel_path": "Shadow6/Control-Center/web_gateway.py"},
    {"id": "corium", "kind": "adapter", "rel_path": "Corium/corix_v108.sh"},
    {"id": "watchat", "kind": "companion", "rel_path": "Ziokt/companions/watchat/SOURCE.json"},
    {"id": "safefs", "kind": "companion", "rel_path": "Ziokt/companions/safefs/safefsv9.py"},
    {"id": "zda", "kind": "companion", "rel_path": "Ziokt/companions/zda/zda.py"},
    {"id": "ufs", "kind": "companion", "rel_path": "Ziokt/companions/ufsdcpm/dcpm_ufs_integration.py"},
    {"id": "dcpm", "kind": "companion", "rel_path": "Ziokt/ziokt/dcpm_strata.py"},
    {"id": "tc16", "kind": "companion", "rel_path": "Ziokt/ziokt/tc16.py"},
    {"id": "etp", "kind": "adapter", "rel_path": "Ziokt/ziokt/etp.py"},
    {"id": "sim-manager", "kind": "companion", "rel_path": "Ziokt/companions/sim-manager/SOURCE.json"},
    {"id": "retroshare", "kind": "adapter", "rel_path": "Ziokt/ziokt/retroshare.py"},
    {"id": "tri", "kind": "companion", "rel_path": "Ziokt/ziokt/tri.py"},
)
CORE_COMPONENT_IDS = {c["id"] for c in CORE_COMPONENTS}

MANIFEST_FIELDS = {
    "schema",
    "app_id",
    "version",
    "name",
    "summary",
    "network",
    "pricing_model",
    "publisher_identity",
    "social_link_id",
    "entrypoint",
    "artifact_digest",
    "artifact_size_bytes",
    "required_core_components",
    "issued_at",
    "expires_at",
}

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_APP_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$")


def inspect_core_components(repo_root: Path | str, configured_ids: set[str] | list[str] | None = None) -> dict:
    """Inspect whether all 12 native Adapters and Companions are present.
    Any absent component is explicitly marked `missing_component`.
    This is a source/configuration inventory, not a native runtime health probe.
    """
    root = Path(repo_root).resolve()
    configured = set(configured_ids) if configured_ids is not None else None
    items = []
    missing = []
    for comp in CORE_COMPONENTS:
        cid = comp["id"]
        src_path = root / comp["rel_path"]
        source_present = src_path.is_file() or src_path.with_name(src_path.name + ".txt").is_file()
        enabled_ok = True if configured is None else (cid in configured)
        status = "installed" if (source_present and enabled_ok) else "missing_component"
        if status == "missing_component":
            missing.append(cid)
        items.append({
            "id": cid,
            "kind": comp["kind"],
            "source_present": source_present,
            "configured": enabled_ok,
            "status": status,
        })
    return {
        "schema": "ziokt.core-body-status.v1",
        "complete_body": len(missing) == 0,
        "installed_count": len(items) - len(missing),
        "total_required": len(items),
        "missing_components": missing,
        "components": items,
    }


def validate_app_manifest(manifest: dict, expected_network: str, now: int | None = None) -> dict:
    """Strictly validate an app manifest with ZERO default values."""
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_FIELDS:
        raise ValueError("exact explicit app manifest fields required (no defaults or extra fields allowed)")
    native = manifest["schema"] == "ziokt.zsa-manifest.pq.v1"
    if not native and manifest["schema"] not in MANIFEST_SCHEMAS:
        raise ValueError(f"unsupported app manifest schema: {manifest['schema']}")
    if manifest["network"] != expected_network:
        raise ValueError("app manifest network mismatch")
    if manifest["pricing_model"] != "free":
        raise ValueError("paid apps are not supported; pricing_model must be 'free'")
    if not isinstance(manifest["app_id"], str) or not _APP_ID.fullmatch(manifest["app_id"]):
        raise ValueError("invalid app_id (lowercase alphanumeric/hyphen, 3-64 chars)")
    if not isinstance(manifest["version"], str) or not _VERSION.fullmatch(manifest["version"]):
        raise ValueError("semantic version required")
    for key, limit in (("name", 80), ("summary", 512), ("entrypoint", 256)):
        val = manifest[key]
        if not isinstance(val, str) or not 1 <= len(val.strip()) <= limit:
            raise ValueError(f"explicit non-empty {key} required")
    if native:
        if (type(manifest["publisher_identity"]) is not str
                or not re.fullmatch("[0-9a-f]{96}", manifest["publisher_identity"])
                or manifest["social_link_id"] != ""):
            raise ValueError("invalid independent ZSA publisher credential")
    else:
        identity(manifest["publisher_identity"])
        if not isinstance(manifest["social_link_id"], str) or not _HEX64.fullmatch(manifest["social_link_id"]):
            raise ValueError("64-hex social_link_id binding required")
    if not isinstance(manifest["artifact_digest"], str) or not _HEX64.fullmatch(manifest["artifact_digest"]):
        raise ValueError("64-hex Content Fabric artifact_digest required")
    if type(manifest["artifact_size_bytes"]) is not int or not 1 <= manifest["artifact_size_bytes"] <= MAX_ARTIFACT:
        raise ValueError("bounded positive artifact_size_bytes required")
    reqs = manifest["required_core_components"]
    if not isinstance(reqs, list) or not all(isinstance(r, str) and r in CORE_COMPONENT_IDS for r in reqs):
        raise ValueError("required_core_components must list valid Ziokt core component IDs")
    now_ts = int(time.time()) if now is None else int(now)
    issued = manifest["issued_at"]
    expires = manifest["expires_at"]
    if type(issued) is not int or not 0 <= issued <= now_ts + 60:
        raise ValueError("valid issued_at timestamp required")
    if type(expires) is not int or not issued < expires <= issued + 366 * 86400:
        raise ValueError("bounded expires_at timestamp required (<= 366 days)")
    return manifest


class AppCenter:
    """Decentralized, Content-Fabric-backed App Center with Social Identity verification."""

    def __init__(self, db_path: Path | str, content_objects_dir: Path | str, network: str, repo_root: Path | str, *, social_identity_db: Path | str | None = None, publisher_policy=None, compatibility=False):
        if not isinstance(network, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", network):
            raise ValueError("explicit network identifier required")
        self.network = network
        self.publisher_policy = publisher_policy
        self.compatibility = compatibility
        self.repo_root = Path(repo_root).resolve()
        self.social_identity_db = Path(social_identity_db).resolve() if social_identity_db else None
        self.store = Store(content_objects_dir)
        path = Path(db_path)
        if path.is_symlink():
            raise ValueError("app center database path must not be a symlink")
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=15, check_same_thread=False)
        path.chmod(0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.lock = threading.RLock()
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS app_center_roots (digest TEXT PRIMARY KEY, root TEXT NOT NULL, size INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS app_center_catalog (
                app_id TEXT NOT NULL,
                version TEXT NOT NULL,
                network TEXT NOT NULL,
                publisher_id TEXT NOT NULL,
                social_link_id TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                published_at INTEGER NOT NULL,
                PRIMARY KEY (app_id, version, network)
            );
            CREATE TABLE IF NOT EXISTS app_center_installed (
                app_id TEXT PRIMARY KEY,
                version TEXT NOT NULL,
                network TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                install_dir TEXT NOT NULL,
                explicit_config_json TEXT NOT NULL,
                installed_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS app_center_install_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id TEXT NOT NULL,
                version TEXT NOT NULL,
                network TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                install_dir TEXT NOT NULL,
                explicit_config_json TEXT NOT NULL,
                archived_at INTEGER NOT NULL
            );
            """
        )
        self.db.commit()

    @staticmethod
    def _read_package(path):
        with path.open("rb") as source:
            return source.read(MAX_ARTIFACT + 1)

    def _put_artifact(self, data):
        if not 1 <= len(data) <= MAX_ARTIFACT:
            raise ValueError("invalid artifact size")
        if len(data) <= MAX_CHUNK:
            return self.store.put(data)
        digest = hashlib.sha256(data).hexdigest()
        root = self.store.publish(io.BytesIO(data), name="artifact.zsa")
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO app_center_roots VALUES (?,?,?)",
                            (digest, root, len(data)))
        return digest

    def get_artifact(self, digest):
        """Resolve a whole-package SHA-256, including pre-F907 single objects."""
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise ValueError("invalid artifact digest")
        with self.lock:
            row = self.db.execute("SELECT root, size FROM app_center_roots WHERE digest=?",
                                  (digest,)).fetchone()
        if row is None:
            data = self.store.get(digest)
        else:
            root, size = row
            if type(size) is not int or not MAX_CHUNK < size <= MAX_ARTIFACT:
                raise ValueError("invalid artifact index")
            manifest = self.store.manifest(root)
            if manifest["size"] != size:
                raise ValueError("artifact manifest size mismatch")
            data = b"".join(self.store.stream(manifest, 0, size - 1))
            if len(data) != size:
                raise ValueError("incomplete artifact")
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("artifact integrity check failed")
        return data

    def close(self) -> None:
        self.db.close()

    def core_status(self, configured_ids: set[str] | list[str] | None = None) -> dict:
        return inspect_core_components(self.repo_root, configured_ids)

    def verify_social_link(self, social_link_id: str, publisher_id: str, *, now: int | None = None, social_identity_db: Path | str | None = None) -> bool:
        """Actively verify that `social_link_id` is an active, unexpired `linked` record in IdentityLinks for `publisher_id`."""
        db_target = Path(social_identity_db).resolve() if social_identity_db else self.social_identity_db
        if db_target is None:
            return False
        if not db_target.exists():
            raise ValueError(f"social identity database not found: {db_target}")
        now_ts = int(time.time()) if now is None else int(now)
        conn = sqlite3.connect(db_target, timeout=15)
        try:
            rows = conn.execute(
                "SELECT state, expires, statement FROM social_links WHERE id = ?",
                (social_link_id,),
            ).fetchall()
        finally:
            conn.close()
        if not rows:
            raise ValueError(f"social_link_id not found in IdentityLinks: {social_link_id}")
        for state, expires, stmt_blob in rows:
            if state != "linked" or int(expires) <= now_ts:
                continue
            stmt = json.loads(stmt_blob)
            if stmt.get("network") != self.network:
                continue
            left_id = identity(stmt["left"])
            right_id = identity(stmt["right"])
            if publisher_id in (left_id, right_id):
                return True
        raise ValueError(f"social_link_id is revoked, expired, or not bound to publisher {publisher_id}: {social_link_id}")

    def _authorize_publication(self, envelope, now=None, social_identity_db=None):
        if not isinstance(envelope, dict) or set(envelope) != {"manifest", "proof"}:
            raise ValueError("app envelope requires exact keys: manifest, proof")
        manifest = validate_app_manifest(envelope["manifest"], self.network, now=now)
        now_ts = int(time.time()) if now is None else int(now)
        if manifest["expires_at"] <= now_ts:
            raise ValueError("ZSA publication expired")
        if manifest["schema"] == "ziokt.zsa-manifest.pq.v1":
            if self.publisher_policy is None:
                raise ValueError("native ZSA publication requires a local publisher policy")
            signer = self.publisher_policy.verify(envelope, now)
            return manifest, signer, False
        if not self.compatibility:
            raise ValueError("legacy ZSA publication requires explicit compatibility mode")
        signer_id = verify_proof(manifest, envelope["proof"])
        expected_pub = identity(manifest["publisher_identity"])
        if signer_id != expected_pub:
            raise ValueError("manifest proof signer does not match publisher_identity")
        social_verified = self.verify_social_link(
            manifest["social_link_id"],
            signer_id,
            now=now,
            social_identity_db=social_identity_db,
        )
        return manifest, signer_id, social_verified

    def publish(self, envelope: dict, artifact_bytes: bytes, *, now: int | None = None, social_identity_db: Path | str | None = None) -> dict:
        """Verify publisher Social Identity proof, store artifact + manifest in Content Fabric, and index in catalog."""
        manifest, signer_id, social_verified = self._authorize_publication(envelope, now, social_identity_db)

        actual_digest = hashlib.sha256(artifact_bytes).hexdigest()
        if actual_digest != manifest["artifact_digest"] or len(artifact_bytes) != manifest["artifact_size_bytes"]:
            raise ValueError("artifact bytes do not match manifest digest or size")

        stored_art = self._put_artifact(artifact_bytes)
        if stored_art != actual_digest:
            raise ValueError("content fabric storage digest mismatch")
        env_bytes = encoded(envelope)
        manifest_digest = self.store.put(env_bytes)

        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute(
                    """
                    INSERT OR REPLACE INTO app_center_catalog
                        (app_id, version, network, publisher_id, social_link_id, manifest_digest, artifact_digest, envelope_json, published_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        manifest["app_id"],
                        manifest["version"],
                        self.network,
                        signer_id,
                        manifest["social_link_id"],
                        manifest_digest,
                        actual_digest,
                        env_bytes.decode("utf-8"),
                        int(time.time()) if now is None else int(now),
                    ),
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

        return {
            "published": True,
            "app_id": manifest["app_id"],
            "version": manifest["version"],
            "network": self.network,
            "pricing_model": "free",
            "publisher_id": signer_id,
            "social_link_id": manifest["social_link_id"],
            "social_link_verified": social_verified,
            "manifest_digest": manifest_digest,
            "artifact_digest": actual_digest,
        }

    def authorize_launch(self, app_id, version, artifact_digest):
        if self.compatibility:
            return
        from .builtin_zsa import APP_ID, VERSION, artifact
        if (app_id,version,artifact_digest) == (APP_ID,'1.2.2','5bc4eb95dcd4a38815ee93f7b7fed0c1989efb5213906deb0f05fe4b9c1e3ce6'):
            return
        if (app_id, version) == (APP_ID, VERSION):
            if hashlib.sha256(artifact(app_id, version)).hexdigest() == artifact_digest:
                return
        with self.lock:
            row = self.db.execute(
                "SELECT envelope_json FROM app_center_catalog "
                "WHERE app_id=? AND version=? AND network=? AND artifact_digest=?",
                (app_id, version, self.network, artifact_digest),
            ).fetchone()
        if row is None:
            raise ValueError("hosted ZSA lacks a currently authorized catalog release")
        manifest, _, _ = self._authorize_publication(json.loads(row[0]))
        if manifest["artifact_digest"] != artifact_digest:
            raise ValueError("hosted ZSA digest differs from signed manifest")

    def list_apps(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute(
                "SELECT app_id, version, network, publisher_id, social_link_id, manifest_digest, artifact_digest, envelope_json, published_at "
                "FROM app_center_catalog WHERE network = ? ORDER BY published_at DESC, app_id ASC",
                (self.network,),
            ).fetchall()
            installed = {
                r[0]: {"version": r[1], "install_dir": r[2]}
                for r in self.db.execute("SELECT app_id, version, install_dir FROM app_center_installed").fetchall()
            }
        out = []
        for app_id, ver, net, pub_id, link_id, m_dig, a_dig, env_s, pub_at in rows:
            env = json.loads(env_s)
            m = env["manifest"]
            out.append({
                "app_id": app_id,
                "version": ver,
                "name": m["name"],
                "summary": m["summary"],
                "network": net,
                "pricing_model": m["pricing_model"],
                "publisher_id": pub_id,
                "social_link_id": link_id,
                "manifest_digest": m_dig,
                "artifact_digest": a_dig,
                "required_core_components": m["required_core_components"],
                "entrypoint": m["entrypoint"],
                "published_at": pub_at,
                "installed": installed.get(app_id),
            })
        return out

    def list_installed(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute(
                "SELECT app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, installed_at "
                "FROM app_center_installed WHERE network = ? ORDER BY installed_at DESC, app_id ASC",
                (self.network,),
            ).fetchall()
        items = []
        for app_id, version, net, m_dig, a_dig, inst_dir, cfg_s, inst_at in rows:
            try:
                cfg_obj = json.loads(cfg_s)
            except Exception:
                cfg_obj = {}
            items.append({
                "app_id": app_id,
                "version": version,
                "network": net,
                "source": "local_import" if str(m_dig).startswith("local-import-") else "catalog",
                "manifest_digest": m_dig,
                "artifact_digest": a_dig,
                "install_dir": inst_dir,
                "explicit_config": cfg_obj,
                "installed_at": inst_at,
            })
        return items

    @staticmethod
    def _write_app_config(target: Path, cfg_obj: dict) -> Path:
        raw = encoded(cfg_obj) + b"\n"
        (target / "ziokt-app-config.json").write_bytes(raw)
        subdirs = [p for p in target.iterdir() if p.is_dir() and not p.name.startswith(".")]
        if len(subdirs) == 1:
            sub_cfg = subdirs[0] / "ziokt-app-config.json"
            if not sub_cfg.exists():
                sub_cfg.write_bytes(raw)
            return subdirs[0]
        return target

    def export_catalog(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute(
                "SELECT envelope_json, artifact_digest FROM app_center_catalog WHERE network = ?",
                (self.network,),
            ).fetchall()
        return [{"envelope": json.loads(r[0]), "artifact_digest": r[1]} for r in rows]

    def sync_from_peer(self, entries: list[dict], artifact_fetcher) -> dict:
        """Decentralized peer sync: verify Social Identity proof & Content Fabric digest for every remote app."""
        imported = 0
        for item in entries:
            env = item["envelope"]
            art_bytes = artifact_fetcher(item["artifact_digest"])
            self.publish(env, art_bytes)
            imported += 1
        return {"imported": imported, "network": self.network}

    def install(
        self,
        app_id: str,
        version: str,
        *,
        target_dir: Path | str,
        explicit_config: dict,
        configured_core_ids: set[str] | list[str] | None = None,
        record_install: bool = True,
    ) -> dict:
        """Install an optional app with ZERO implicit defaults and strict core component verification."""
        if not target_dir or not isinstance(explicit_config, dict) or not explicit_config:
            raise ValueError("explicit target_dir and non-empty explicit_config are required (no defaults)")
        target = Path(target_dir).resolve()
        if target.is_symlink():
            raise ValueError("target_dir cannot be a symlink")

        with self.lock:
            row = self.db.execute(
                "SELECT manifest_digest, artifact_digest, envelope_json FROM app_center_catalog "
                "WHERE app_id = ? AND version = ? AND network = ?",
                (app_id, version, self.network),
            ).fetchone()
        if not row:
            raise ValueError(f"app {app_id}@{version} not found in catalog for {self.network}")

        manifest_digest, artifact_digest, env_s = row
        manifest, _, _ = self._authorize_publication(json.loads(env_s))
        if manifest["artifact_digest"] != artifact_digest:
            raise ValueError("catalog artifact differs from signed manifest")

        # Check required core components
        core = self.core_status(configured_core_ids)
        missing_deps = [c for c in manifest["required_core_components"] if c in core["missing_components"]]
        if missing_deps:
            raise ValueError(f"missing_component: required core components not installed: {missing_deps}")

        # Fetch and verify artifact bytes from Content Fabric
        art_bytes = self.get_artifact(artifact_digest)
        if hashlib.sha256(art_bytes).hexdigest() != artifact_digest:
            raise ValueError("content fabric artifact integrity check failed")

        target.mkdir(parents=True, mode=0o750, exist_ok=True)
        # If zip archive, safely extract without path traversal
        if art_bytes[:2] == b"PK":
            import io
            with zipfile.ZipFile(io.BytesIO(art_bytes)) as zf:
                for info in zf.infolist():
                    p = Path(info.filename)
                    if p.is_absolute() or ".." in p.parts:
                        raise ValueError(f"unsafe archive path: {info.filename}")
                zf.extractall(target)
        else:
            (target / "app.bin").write_bytes(art_bytes)

        # Write explicit config without inventing defaults (both root and single top-level app subdir)
        app_root = self._write_app_config(target, explicit_config)

        if record_install:
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    self.db.execute(
                        """
                        INSERT OR REPLACE INTO app_center_installed
                            (app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, installed_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            app_id,
                            version,
                            self.network,
                            manifest_digest,
                            artifact_digest,
                            str(target),
                            encoded(explicit_config).decode("utf-8"),
                            int(time.time()),
                        ),
                    )
                    self.db.commit()
                except BaseException:
                    self.db.rollback()
                    raise

        return {
            "installed": True,
            "app_id": app_id,
            "version": version,
            "network": self.network,
            "install_dir": str(target),
            "app_root": str(app_root),
            "manifest_digest": manifest_digest,
            "artifact_digest": artifact_digest,
            "auto_started": False,
        }

    def import_local_package(
        self,
        artifact_path: Path | str,
        *,
        app_id: str,
        version: str,
        target_dir: Path | str,
        explicit_config: dict,
        manifest_path: Path | str | None = None,
        configured_core_ids: set[str] | list[str] | None = None,
        record_install: bool = True,
    ) -> dict:
        """Import and install a local ZSA (Ziokt Standard Application) package directly without an external repository."""
        if not isinstance(app_id, str) or not _APP_ID.fullmatch(app_id):
            raise ValueError("invalid app_id (lowercase alphanumeric/hyphen, 3-64 chars)")
        if not isinstance(version, str) or not _VERSION.fullmatch(version):
            raise ValueError("semantic version required")
        if not target_dir or not isinstance(explicit_config, dict) or not explicit_config:
            raise ValueError("explicit target_dir and non-empty explicit_config are required (no defaults)")

        art_p = Path(artifact_path).resolve()
        if not art_p.is_file():
            raise ValueError(f"local artifact package not found: {art_p}")
        art_bytes = self._read_package(art_p)
        if not 1 <= len(art_bytes) <= MAX_ARTIFACT:
            raise ValueError(f"artifact size out of allowed bounds (1..{MAX_ARTIFACT // (1 << 20)} MiB)")
        artifact_digest = hashlib.sha256(art_bytes).hexdigest()

        manifest_digest = "local-import-" + artifact_digest[:16]
        required_core = ["corium"]
        if manifest_path:
            mp = Path(manifest_path).resolve()
            mdata = json.loads(mp.read_text(encoding="utf-8"))
            if isinstance(mdata, dict) and "manifest" in mdata and "proof" in mdata:
                pub_res = self.publish(mdata, art_bytes)
                return self.install(
                    pub_res["app_id"],
                    pub_res["version"],
                    target_dir=target_dir,
                    explicit_config=explicit_config,
                    configured_core_ids=configured_core_ids,
                    record_install=record_install,
                )
            if isinstance(mdata, dict) and isinstance(mdata.get("required_core_components"), list):
                required_core = [str(x) for x in mdata["required_core_components"] if str(x) in CORE_COMPONENT_IDS]

        if not self.compatibility:
            from .builtin_zsa import artifact
            try:
                bundled = artifact(app_id, version)
            except ValueError:
                raise ValueError("external ZSA requires an authorized native catalog release") from None
            if bundled != art_bytes:
                raise ValueError("bundled ZSA artifact differs from release")
        core = self.core_status(configured_core_ids)
        missing_deps = [c for c in required_core if c in core["missing_components"]]
        if missing_deps:
            raise ValueError(f"missing_component: required core components not installed: {missing_deps}")

        stored = self._put_artifact(art_bytes)
        if stored != artifact_digest:
            raise ValueError("content fabric storage digest mismatch")

        target = Path(target_dir).resolve()
        if target.is_symlink():
            raise ValueError("target_dir cannot be a symlink")
        target.mkdir(parents=True, mode=0o750, exist_ok=True)

        extracted_files = 0
        if art_bytes[:2] == b"PK":
            import io
            with zipfile.ZipFile(io.BytesIO(art_bytes)) as zf:
                for info in zf.infolist():
                    p = Path(info.filename)
                    if p.is_absolute() or ".." in p.parts:
                        raise ValueError(f"unsafe archive path: {info.filename}")
                zf.extractall(target)
                extracted_files = len([i for i in zf.infolist() if not i.is_dir()])
        else:
            (target / "app.bin").write_bytes(art_bytes)
            extracted_files = 1

        cfg_out = dict(explicit_config)
        cfg_out.setdefault("network", self.network)
        app_root = self._write_app_config(target, cfg_out)

        if record_install:
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    self.db.execute(
                        """
                        INSERT OR REPLACE INTO app_center_installed
                            (app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, installed_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            app_id,
                            version,
                            self.network,
                            manifest_digest,
                            artifact_digest,
                            str(target),
                            encoded(cfg_out).decode("utf-8"),
                            int(time.time()),
                        ),
                    )
                    self.db.commit()
                except BaseException:
                    self.db.rollback()
                    raise

        return {
            "installed": True,
            "source": "local_import",
            "app_id": app_id,
            "version": version,
            "network": self.network,
            "install_dir": str(target),
            "app_root": str(app_root),
            "artifact_digest": artifact_digest,
            "extracted_files": extracted_files,
            "auto_started": False,
        }

    def has_catalog_artifact(self, artifact_digest: str) -> bool:
        if not isinstance(artifact_digest, str) or not _HEX64.fullmatch(artifact_digest):
            return False
        with self.lock:
            row = self.db.execute(
                "SELECT 1 FROM app_center_catalog WHERE artifact_digest = ? AND network = ? LIMIT 1",
                (artifact_digest, self.network),
            ).fetchone()
        return row is not None

    def list_history(self, app_id: str | None = None) -> list[dict]:
        with self.lock:
            if app_id:
                rows = self.db.execute(
                    "SELECT id, app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, archived_at "
                    "FROM app_center_install_history WHERE network = ? AND app_id = ? ORDER BY id DESC",
                    (self.network, app_id),
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT id, app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, archived_at "
                    "FROM app_center_install_history WHERE network = ? ORDER BY id DESC LIMIT 200",
                    (self.network,),
                ).fetchall()
        out = []
        for rid, aid, ver, net, m_dig, a_dig, inst_dir, cfg_s, arch_at in rows:
            try:
                cfg_obj = json.loads(cfg_s)
            except Exception:
                cfg_obj = {}
            out.append({
                "history_id": rid,
                "app_id": aid,
                "version": ver,
                "network": net,
                "manifest_digest": m_dig,
                "artifact_digest": a_dig,
                "install_dir": inst_dir,
                "explicit_config": cfg_obj,
                "archived_at": arch_at,
            })
        return out

    @staticmethod
    def _extract_artifact(art_bytes: bytes, target: Path) -> int:
        target.mkdir(parents=True, mode=0o750, exist_ok=True)
        for pycache in list(target.rglob("__pycache__")):
            if pycache.is_dir() and not pycache.is_symlink():
                shutil.rmtree(pycache, ignore_errors=True)
        if art_bytes[:2] == b"PK":
            import io, os as _os
            now_ns = time.time_ns()
            with zipfile.ZipFile(io.BytesIO(art_bytes)) as zf:
                for info in zf.infolist():
                    p = Path(info.filename)
                    if p.is_absolute() or ".." in p.parts:
                        raise ValueError(f"unsafe archive path: {info.filename}")
                zf.extractall(target)
                count = 0
                for info in zf.infolist():
                    if not info.is_dir():
                        count += 1
                        extracted_p = target / info.filename
                        if extracted_p.is_file():
                            try:
                                _os.utime(extracted_p, ns=(now_ns, now_ns))
                            except OSError:
                                pass
                return count
        (target / "app.bin").write_bytes(art_bytes)
        return 1

    def upgrade(
        self,
        app_id: str,
        new_version: str,
        *,
        artifact_path: Path | str | None = None,
        explicit_config: dict | None = None,
        preserve_existing_config: bool = True,
        configured_core_ids: set[str] | list[str] | None = None,
    ) -> dict:
        """Upgrade an installed ZSA from catalog or local package while archiving the previous version for rollback."""
        if not isinstance(new_version, str) or not _VERSION.fullmatch(new_version):
            raise ValueError("semantic new_version required")
        with self.lock:
            cur = self.db.execute(
                "SELECT version, manifest_digest, artifact_digest, install_dir, explicit_config_json "
                "FROM app_center_installed WHERE app_id = ? AND network = ?",
                (app_id, self.network),
            ).fetchone()
        if not cur:
            raise ValueError(f"app {app_id} is not installed on {self.network}")

        prev_ver, prev_m, prev_a, inst_dir_s, prev_cfg_s = cur
        prev_cfg = json.loads(prev_cfg_s) if prev_cfg_s else {}
        merged_cfg = dict(prev_cfg) if preserve_existing_config else {}
        if isinstance(explicit_config, dict):
            merged_cfg.update(explicit_config)
        if not merged_cfg:
            raise ValueError("non-empty explicit_config required for upgrade")

        if artifact_path is not None:
            if not self.compatibility:
                raise ValueError("native upgrades must come from the authorized catalog")
            art_p = Path(artifact_path).resolve()
            if not art_p.is_file():
                raise ValueError(f"upgrade artifact not found: {art_p}")
            art_bytes = self._read_package(art_p)
            if not 1 <= len(art_bytes) <= MAX_ARTIFACT:
                raise ValueError("artifact size out of allowed bounds")
            new_a = self._put_artifact(art_bytes)
            new_m = "local-import-" + new_a[:16]
            req_core = ["corium"]
            source = "local_import"
        else:
            with self.lock:
                row = self.db.execute(
                    "SELECT manifest_digest, artifact_digest, envelope_json FROM app_center_catalog "
                    "WHERE app_id = ? AND version = ? AND network = ?",
                    (app_id, new_version, self.network),
                ).fetchone()
            if not row:
                raise ValueError(f"app {app_id}@{new_version} not found in catalog for {self.network}")
            new_m, new_a, env_s = row
            manifest, _, _ = self._authorize_publication(json.loads(env_s))
            if manifest["artifact_digest"] != new_a:
                raise ValueError("catalog artifact differs from signed manifest")
            req_core = manifest["required_core_components"]
            art_bytes = self.get_artifact(new_a)
            if hashlib.sha256(art_bytes).hexdigest() != new_a:
                raise ValueError("content fabric artifact integrity check failed")
            source = "catalog"

        core = self.core_status(configured_core_ids)
        missing_deps = [c for c in req_core if c in core["missing_components"]]
        if missing_deps:
            raise ValueError(f"missing_component: required core components not installed: {missing_deps}")

        target = Path(inst_dir_s).resolve()
        if target.is_symlink():
            raise ValueError("install_dir cannot be a symlink")
        extracted = self._extract_artifact(art_bytes, target)
        app_root = self._write_app_config(target, merged_cfg)
        now_ts = int(time.time())

        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute(
                    """
                    INSERT INTO app_center_install_history
                        (app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, archived_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (app_id, prev_ver, self.network, prev_m, prev_a, str(target), prev_cfg_s, now_ts),
                )
                self.db.execute(
                    """
                    INSERT OR REPLACE INTO app_center_installed
                        (app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, installed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (app_id, new_version, self.network, new_m, new_a, str(target), encoded(merged_cfg).decode("utf-8"), now_ts),
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

        return {
            "upgraded": True,
            "source": source,
            "app_id": app_id,
            "previous_version": prev_ver,
            "version": new_version,
            "network": self.network,
            "install_dir": str(target),
            "app_root": str(app_root),
            "artifact_digest": new_a,
            "extracted_files": extracted,
            "auto_started": False,
        }

    def rollback(self, app_id: str, *, target_version: str | None = None) -> dict:
        """Roll back an installed ZSA to its previous (or specified) version verified from Content Fabric."""
        with self.lock:
            cur = self.db.execute(
                "SELECT version, manifest_digest, artifact_digest, install_dir, explicit_config_json "
                "FROM app_center_installed WHERE app_id = ? AND network = ?",
                (app_id, self.network),
            ).fetchone()
            if not cur:
                raise ValueError(f"app {app_id} is not installed on {self.network}")
            if target_version:
                hist = self.db.execute(
                    "SELECT id, version, manifest_digest, artifact_digest, install_dir, explicit_config_json "
                    "FROM app_center_install_history WHERE app_id = ? AND network = ? AND version = ? ORDER BY id DESC LIMIT 1",
                    (app_id, self.network, target_version),
                ).fetchone()
            else:
                hist = self.db.execute(
                    "SELECT id, version, manifest_digest, artifact_digest, install_dir, explicit_config_json "
                    "FROM app_center_install_history WHERE app_id = ? AND network = ? ORDER BY id DESC LIMIT 1",
                    (app_id, self.network),
                ).fetchone()
        if not hist:
            raise ValueError(f"no rollback history available for {app_id}")

        cur_ver, cur_m, cur_a, cur_dir, cur_cfg_s = cur
        _, h_ver, h_m, h_a, h_dir, h_cfg_s = hist
        if not self.compatibility:
            with self.lock:
                candidate = self.db.execute(
                    "SELECT envelope_json FROM app_center_catalog WHERE app_id=? AND version=? "
                    "AND network=? AND manifest_digest=? AND artifact_digest=?",
                    (app_id, h_ver, self.network, h_m, h_a),
                ).fetchone()
            if candidate is None:
                raise ValueError("native rollback requires a currently authorized catalog release")
            manifest, _, _ = self._authorize_publication(json.loads(candidate[0]))
            if manifest["artifact_digest"] != h_a:
                raise ValueError("rollback artifact differs from signed manifest")
        art_bytes = self.get_artifact(h_a)
        if hashlib.sha256(art_bytes).hexdigest() != h_a:
            raise ValueError("content fabric rollback artifact integrity check failed")

        target = Path(h_dir).resolve()
        if target.is_symlink():
            raise ValueError("install_dir cannot be a symlink")
        restored_cfg = json.loads(h_cfg_s) if h_cfg_s else {}
        extracted = self._extract_artifact(art_bytes, target)
        app_root = self._write_app_config(target, restored_cfg)
        now_ts = int(time.time())

        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute(
                    """
                    INSERT INTO app_center_install_history
                        (app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, archived_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (app_id, cur_ver, self.network, cur_m, cur_a, str(target), cur_cfg_s, now_ts),
                )
                self.db.execute(
                    """
                    INSERT OR REPLACE INTO app_center_installed
                        (app_id, version, network, manifest_digest, artifact_digest, install_dir, explicit_config_json, installed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (app_id, h_ver, self.network, h_m, h_a, str(target), h_cfg_s, now_ts),
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

        return {
            "rolled_back": True,
            "app_id": app_id,
            "from_version": cur_ver,
            "to_version": h_ver,
            "network": self.network,
            "install_dir": str(target),
            "app_root": str(app_root),
            "artifact_digest": h_a,
            "extracted_files": extracted,
            "auto_started": False,
        }

    def uninstall(self, app_id: str, *, remove_files: bool = False) -> dict:
        """Uninstall an app from app_center_installed. Preserves on-disk files/DBs unless remove_files=True."""
        with self.lock:
            cur = self.db.execute(
                "SELECT version, install_dir FROM app_center_installed WHERE app_id = ? AND network = ?",
                (app_id, self.network),
            ).fetchone()
            if not cur:
                raise ValueError(f"app {app_id} is not installed on {self.network}")
            ver, inst_dir_s = cur
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute(
                    "DELETE FROM app_center_installed WHERE app_id = ? AND network = ?",
                    (app_id, self.network),
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

        removed = False
        if remove_files:
            target = Path(inst_dir_s)
            if target.exists() and not target.is_symlink() and target.is_dir():
                shutil.rmtree(target)
                removed = True

        return {
            "uninstalled": True,
            "app_id": app_id,
            "version": ver,
            "network": self.network,
            "install_dir": inst_dir_s,
            "files_removed": removed,
        }

    def sync_from_peer_http(self, peer_url: str, *, bearer_token: str = "", timeout: float = 10.0) -> dict:
        """Synchronize signed ZSA catalog entries and verified artifacts from an explicit peer Gateway HTTP URL."""
        parsed = urlsplit(peer_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("explicit http:// or https:// peer_url required")
        base = peer_url.strip().rstrip("/")
        headers = {"Accept": "application/json"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(f"{base}/api/app-center/catalog", headers=headers)
        with opener.open(req, timeout=timeout) as resp:
            cat = json.loads(resp.read().decode("utf-8"))
        entries = cat.get("entries", []) if isinstance(cat, dict) else []
        if not isinstance(entries, list):
            raise ValueError("invalid peer catalog response")

        def _fetch_artifact(digest_hex: str) -> bytes:
            if not _HEX64.fullmatch(digest_hex):
                raise ValueError("invalid artifact digest")
            areq = urllib.request.Request(f"{base}/api/app-center/artifact/{digest_hex}", headers=headers)
            with opener.open(areq, timeout=timeout) as aresp:
                data = aresp.read(MAX_ARTIFACT + 1)
                if len(data) > MAX_ARTIFACT: raise ValueError("peer artifact too large")
                return data

        res = self.sync_from_peer(entries, _fetch_artifact)
        return {"peer_url": base, **res}
