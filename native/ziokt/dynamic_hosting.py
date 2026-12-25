"""Managed Dynamic ZSA Hosting & Gateway Routing (v1.9.1).

Connects Ziokt domain binding, ZSA package installation/upgrade, automatic isolated
SQLite database + loopback port allocation, managed child process lifecycle, and
bounded loopback-only HTTP routing through any Ziokt Gateway (`/app/<domain>/...`).
"""
from __future__ import annotations
from .capacity import capacity, RPC_BYTES, pages as capacity_pages

import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote

from .app_center import AppCenter
from .naming import SUFFIXES, split_name

HOSTING_SCHEMA = "ziokt.dynamic-hosting.v1"
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$")
PORT_MIN = 19100
PORT_MAX = 19999
MAX_PROXY_BODY_BYTES = capacity("DYNAMIC_HOSTING_MAX_PROXY_BODY_BYTES", 16 * 1024 * 1024)
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
})
STRIP_REQUEST_HEADERS = HOP_BY_HOP | frozenset({"authorization", "x-ziokt-auth"})


_HOSTED_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')

def validate_hosted_domain(domain: str) -> str:
    """Validate and canonicalize any multi-label ZDNS or custom domain (not limited to .corix)."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("explicit hosted domain required")
    d = domain.strip().lower().rstrip(".")
    if not d.isascii() or unquote(d) != d or "/" in d or ".." in d or len(d) > 190:
        raise ValueError("invalid hosted domain format")
    parts = d.split(".")
    if not (2 <= len(parts) <= 10) or any(not _HOSTED_LABEL.fullmatch(x) for x in parts):
        raise ValueError("canonical multi-label domain required")
    return ".".join(parts)


def parse_app_route(path: str) -> tuple[str, str] | None:
    """Parse `/app/<domain>[/<subpath>]` or `/gateway/app/<domain>[/<subpath>]`.
    Returns `(canonical_domain, subpath_starting_with_slash)` or None.
    """
    p = path
    if p.startswith("/gateway/app/"):
        p = p[len("/gateway"):]
    if not p.startswith("/app/"):
        return None
    rest = p[len("/app/"):]
    if not rest:
        return None
    if "/" in rest:
        dom_raw, sub = rest.split("/", 1)
        subpath = "/" + sub
    else:
        dom_raw, subpath = rest, "/"
    if unquote(dom_raw) != dom_raw or "/" in dom_raw:
        raise ValueError("canonical hosted domain required")
    canonical = validate_hosted_domain(dom_raw)
    return canonical, subpath


def validate_public_host(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("public_host must be a DNS hostname")
    host = value.lower()
    if len(host) > 253 or not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host
    ):
        raise ValueError("public_host must be a DNS hostname without a scheme, port or wildcard")
    return host


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _wait_http(proc, port, path, public_host, strict, timeout):
    deadline = time.monotonic() + timeout
    while proc.poll() is None and time.monotonic() < deadline:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
        try:
            headers = {"Host": public_host} if public_host else {}
            connection.request("GET", path, headers=headers)
            with connection.getresponse() as response:
                status = response.status
                if 200 <= status < (300 if strict else 500):
                    return proc.poll() is None
        except (OSError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        time.sleep(0.1)
    return False


def _detect_entrypoint(app_root: Path, explicit: str | None = None) -> Path:
    if explicit:
        cand = (app_root / explicit).resolve()
        if not str(cand).startswith(str(app_root.resolve()) + os.sep) or not cand.is_file():
            raise ValueError(f"entrypoint not found inside app_root: {explicit}")
        return cand
    for name in ("server.py", "entrypoint.py", "app.py"):
        cand = (app_root / name).resolve()
        if cand.is_file():
            return cand
    raise ValueError("no runnable Python entrypoint found (expected server.py, entrypoint.py, or app.py)")


class ManagedDynamicHost:
    """Lifecycle, isolated DB/port provisioning, and loopback routing for hosted ZSA apps."""

    def __init__(
        self,
        home_dir: Path | str,
        objects_dir: Path | str,
        network: str,
        repo_root: Path | str,
        *,
        app_center_db: Path | str | None = None,
        hosting_db: Path | str | None = None,
        publisher_policy=None,
        compatibility=False,
    ):
        try:
            import fcntl
        except ImportError as exc:
            raise RuntimeError("managed dynamic hosting requires a POSIX host") from exc
        self.home = Path(home_dir).resolve()
        self.objects_dir = Path(objects_dir).resolve()
        self.network = network
        self.publisher_policy = publisher_policy
        self.compatibility = compatibility
        self.repo_root = Path(repo_root).resolve()
        self.app_center_db = Path(app_center_db).resolve() if app_center_db else (self.home / "app-center.sqlite")
        self.db_path = Path(hosting_db).resolve() if hosting_db else (self.home / "dynamic-hosting.sqlite")
        self.hosted_root = self.home / "hosted-apps"
        if self.db_path.is_symlink() or self.hosted_root.is_symlink():
            raise ValueError("dynamic hosting paths must not be symlinks")
        self.db_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.hosted_root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.lock = threading.RLock()
        self._procs: dict[str, subprocess.Popen] = {}
        self._closing = threading.Event()
        self._retries = {}
        self._started = {}
        self._lockfile = self.db_path.with_suffix(".lock").open("a")
        try:
            fcntl.flock(self._lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._lockfile.close()
            raise RuntimeError("another Gateway already manages this hosting database") from exc
        try:
            self._open_database()
        except BaseException:
            if hasattr(self, "db"):
                self.db.close()
            self._lockfile.close()
            raise
        self._worker = threading.Thread(target=self._supervise, name="ziokt-hosting", daemon=True)
        self._worker.start()

    def _open_database(self):
        self.db = sqlite3.connect(self.db_path, timeout=15, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db_path.chmod(0o600)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS hosted_apps (
                domain TEXT PRIMARY KEY,
                app_id TEXT NOT NULL,
                version TEXT NOT NULL,
                network TEXT NOT NULL,
                artifact_digest TEXT NOT NULL,
                install_dir TEXT NOT NULL,
                app_root TEXT NOT NULL,
                data_dir TEXT NOT NULL,
                db_path TEXT NOT NULL,
                analytics_db_path TEXT NOT NULL,
                config_path TEXT NOT NULL,
                entrypoint TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '127.0.0.1',
                port INTEGER NOT NULL,
                pid INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'stopped',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """
        )
        columns = {row["name"] for row in self.db.execute("PRAGMA table_info(hosted_apps)")}
        with self.db:
            if "desired_running" not in columns:
                self.db.execute("ALTER TABLE hosted_apps ADD COLUMN desired_running INTEGER NOT NULL DEFAULT 0")
                self.db.execute("UPDATE hosted_apps SET desired_running=1 WHERE status='running'")
            for name in ("public_host", "health_path", "last_error"):
                if name not in columns:
                    self.db.execute(f"ALTER TABLE hosted_apps ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS hosting_public_host ON hosted_apps(public_host) WHERE public_host <> ''")
            self.db.execute("""CREATE TABLE IF NOT EXISTS hosting_rollbacks (
                domain TEXT PRIMARY KEY, network TEXT NOT NULL, data_dir TEXT NOT NULL, backup TEXT NOT NULL
            )""")
            self.db.execute("UPDATE hosted_apps SET pid=0, status='stopped' WHERE network=?", (self.network,))
        for row in self.db.execute(
            "SELECT * FROM hosting_rollbacks WHERE network = ?", (self.network,)
        ).fetchall():
            self._recover_data(row["domain"], Path(row["data_dir"]), Path(row["backup"]))

    def close(self) -> None:
        if self._closing.is_set():
            return
        self._closing.set()
        self._worker.join()
        with self.lock:
            for domain in list(self._procs):
                self._terminate(domain)
            self.db.close()
            self._lockfile.close()

    def _allocate_port(self) -> int:
        used = {int(row[0]) for row in self.db.execute("SELECT port FROM hosted_apps")}
        for port in range(PORT_MIN, PORT_MAX + 1):
            if port not in used and _port_free(port):
                return port
        raise RuntimeError("no free loopback port available in hosted app range")

    def _load_or_create_secrets(self, data_dir: Path) -> tuple[str, str]:
        sec_path = data_dir / ".hosted_secrets.json"
        if sec_path.is_file():
            obj = json.loads(sec_path.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("secret_key") and obj.get("admin_key"):
                return str(obj["secret_key"]), str(obj["admin_key"])
        secret_key = secrets.token_hex(32)
        admin_key = secrets.token_urlsafe(18)
        fd = os.open(sec_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"secret_key": secret_key, "admin_key": admin_key}, indent=2) + "\n")
        return secret_key, admin_key

    def _recover_data(self, domain: str, data_dir: Path, backup: Path) -> None:
        discarded = backup.with_name(backup.name + "-failed")
        if backup.exists():
            if data_dir.exists():
                data_dir.rename(discarded)
            backup.rename(data_dir)
        self.db.execute("DELETE FROM hosting_rollbacks WHERE domain = ?", (domain,))
        self.db.commit()
        shutil.rmtree(discarded, ignore_errors=True)

    def _supervise(self) -> None:
        while not self._closing.wait(0.25):
            with self.lock:
                for row in self.db.execute(
                    "SELECT * FROM hosted_apps WHERE network = ? AND desired_running = 1", (self.network,)
                ).fetchall():
                    if self._closing.is_set():
                        return
                    domain = row["domain"]
                    proc = self._procs.get(domain)
                    now = time.monotonic()
                    if proc is not None and proc.poll() is None:
                        if now - self._started[domain] >= 60:
                            self._retries.pop(domain, None)
                        continue
                    if proc is not None:
                        self._terminate(domain)
                        self._record_exit(domain, proc.returncode)
                    attempts, retry_at = self._retries.get(domain, (0, 0))
                    if now < retry_at:
                        continue
                    try:
                        proc = self._launch(row, startup_timeout=5)
                        self._set_process(domain, proc, desired=True)
                    except (OSError, RuntimeError, ValueError) as exc:
                        self._schedule_retry(domain, attempts + 1, str(exc))

    def _schedule_retry(self, domain: str, attempts: int, detail: str) -> None:
        delay = min(60, 2 ** min(attempts - 1, 6))
        self._retries[domain] = (attempts, time.monotonic() + delay)
        self.db.execute(
            "UPDATE hosted_apps SET pid=0, status='restarting', last_error=?, updated_at=? WHERE domain=?",
            (detail[:600], int(time.time()), domain),
        )
        self.db.commit()

    def _record_exit(self, domain: str, returncode: int) -> None:
        attempts, _ = self._retries.get(domain, (0, 0))
        self._schedule_retry(domain, attempts + 1, f"process exited ({returncode})")

    def deploy(
        self,
        domain: str,
        app_id: str,
        version: str,
        *,
        artifact_bytes: bytes | None = None,
        artifact_path: Path | str | None = None,
        entrypoint: str | None = None,
        extra_config: dict | None = None,
        public_host: str | None = None,
        health_path: str | None = None,
        auto_start: bool = True,
        startup_timeout: float = 10.0,
    ) -> dict:
        canonical = validate_hosted_domain(domain)
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            raise ValueError("semantic application version required")
        if extra_config is not None and not isinstance(extra_config, dict):
            raise ValueError("extra_config must be an object")
        with self.lock:
            previous = self._row(canonical)
            if public_host is None:
                public_host = previous["public_host"] if previous else ""
            public_host = validate_public_host(public_host) if public_host != "" else ""
            claimed = self.domain_for_host(public_host)
            if claimed and claimed != canonical:
                raise ValueError("public host already bound to another app")
            if health_path is None:
                health_path = previous["health_path"] if previous else ""
            if not isinstance(health_path, str) or (
                health_path and not re.fullmatch(r"/(?!/)[A-Za-z0-9._~/-]{0,254}", health_path)
            ):
                raise ValueError("health_path must be a path relative to the app root")
            base_dir = self.hosted_root / canonical
            data_dir = Path(previous["data_dir"]) if previous else base_dir / "data"
            has_existing_data = data_dir.is_dir()
            data_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            secrets_pair = self._load_or_create_secrets(data_dir)
            port = int(previous["port"]) if previous else self._allocate_port()
            config = {}
            if previous:
                config = json.loads(Path(previous["config_path"]).read_text(encoding="utf-8"))
            config.update(extra_config or {})
            config.update(
                host="127.0.0.1", port=port, base_path="" if public_host else f"/app/{canonical}",
                domain=canonical, rp_id=canonical, network=self.network,
                db_path=str(data_dir / "app.db"), analytics_db_path=str(data_dir / "analytics.db"),
                secret_key=secrets_pair[0], admin_key=secrets_pair[1],
            )
            install_dir = Path(tempfile.mkdtemp(prefix=f"release-{version}-", dir=base_dir))
            backup = None
            previous_stopped = False
            try:
                res = self._install(app_id, version, install_dir, config, artifact_bytes, artifact_path)
                app_root = Path(res["app_root"])
                ep = _detect_entrypoint(app_root, entrypoint)
                cfg_path = install_dir / "ziokt-app-config.json"
                cfg_path.chmod(0o600)
                candidate = dict(
                    domain=canonical, app_id=app_id, version=version, network=self.network,
                    artifact_digest=res["artifact_digest"], install_dir=str(install_dir),
                    app_root=str(app_root), data_dir=str(data_dir), db_path=config["db_path"],
                    analytics_db_path=config["analytics_db_path"], config_path=str(cfg_path),
                    entrypoint=str(ep), public_host=public_host, health_path=health_path,
                    host="127.0.0.1", port=port,
                    created_at=previous["created_at"] if previous else int(time.time()),
                )
                if previous:
                    self._terminate(canonical)
                    previous_stopped = True
                if has_existing_data:
                    backup = Path(tempfile.mkdtemp(prefix=".rollback-", dir=base_dir))
                    try:
                        shutil.copytree(data_dir, backup, symlinks=True, dirs_exist_ok=True)
                        self.db.execute(
                            "INSERT INTO hosting_rollbacks VALUES (?, ?, ?, ?)",
                            (canonical, self.network, str(data_dir), str(backup)),
                        )
                        self.db.commit()
                    except BaseException:
                        self.db.rollback()
                        shutil.rmtree(backup, ignore_errors=True)
                        backup = None
                        raise
                proc = self._launch(candidate, startup_timeout) if auto_start or previous else None
                if not auto_start:
                    self._terminate(canonical)
                    proc = None
                candidate.update(
                    pid=proc.pid if proc else 0, status="running" if proc else "stopped",
                    desired_running=int(auto_start), last_error="", updated_at=int(time.time()),
                )
                columns = ", ".join(candidate)
                parameters = ", ".join(":" + key for key in candidate)
                with self.db:
                    self.db.execute(f"INSERT OR REPLACE INTO hosted_apps ({columns}) VALUES ({parameters})", candidate)
                    self.db.execute("DELETE FROM hosting_rollbacks WHERE domain = ?", (canonical,))
            except BaseException as exc:
                self.db.rollback()
                if previous_stopped or not previous:
                    self._terminate(canonical)
                shutil.rmtree(install_dir, ignore_errors=True)
                if backup:
                    self._recover_data(canonical, data_dir, backup)
                if previous_stopped and previous["desired_running"]:
                    try:
                        self._set_process(canonical, self._launch(previous, startup_timeout), desired=True)
                    except (OSError, RuntimeError, ValueError) as recovery:
                        self._schedule_retry(canonical, 1, str(recovery))
                        raise RuntimeError(
                            f"upgrade failed; previous release restored and queued for restart: {exc}"
                        ) from exc
                    raise RuntimeError(f"upgrade failed; previous release is running: {exc}") from exc
                raise
            if backup:
                shutil.rmtree(backup, ignore_errors=True)
            self._retries.pop(canonical, None)
            return self.get_app(canonical)

    def _install(self, app_id, version, install_dir, config, artifact_bytes, artifact_path):
        ac = AppCenter(self.app_center_db, self.objects_dir, self.network, self.repo_root,
                       publisher_policy=self.publisher_policy, compatibility=self.compatibility)
        try:
            options = dict(target_dir=install_dir, explicit_config=config, record_install=False)
            if artifact_bytes is not None:
                with tempfile.NamedTemporaryFile(prefix="ziokt-host-", suffix=".zip") as package:
                    package.write(artifact_bytes)
                    package.flush()
                    return ac.import_local_package(package.name, app_id=app_id, version=version, **options)
            if artifact_path is not None:
                return ac.import_local_package(artifact_path, app_id=app_id, version=version, **options)
            return ac.install(app_id, version, **options)
        finally:
            ac.close()

    def _row(self, domain):
        return self.db.execute(
            "SELECT * FROM hosted_apps WHERE domain = ? AND network = ?", (domain, self.network)
        ).fetchone()

    def _launch(self, row, startup_timeout):
        with contextlib.closing(AppCenter(
            self.app_center_db, self.objects_dir, self.network, self.repo_root,
            publisher_policy=self.publisher_policy, compatibility=self.compatibility,
        )) as catalog:
            catalog.authorize_launch(row["app_id"], row["version"], row["artifact_digest"])
        domain = row["domain"]
        port = int(row["port"])
        if not _port_free(port):
            raise RuntimeError(f"hosted port {port} is already in use")
        base_path = "" if row["public_host"] else f"/app/{domain}"
        log_path = Path(row["data_dir"]).parent / "logs" / "app.log"
        log_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        env = os.environ.copy()
        sdk_root = Path(__file__).resolve().parents[1]
        env.update({
            "PYTHONPATH": str(sdk_root) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""),
            "ZIOKT_APP_CONFIG": row["config_path"],
            "ZIOKT_HOSTED_DOMAIN": domain,
            "ZIOKT_HOSTED_PUBLIC_HOST": row["public_host"],
            "ZIOKT_HOSTED_PORT": str(port),
            "ZIOKT_HOSTED_DATA_DIR": row["data_dir"],
            "ZIOKT_HOSTED_DB_PATH": row["db_path"],
            "CP_HOST": "127.0.0.1",
            "CP_PORT": str(port),
            "CP_BASE_PATH": base_path,
            "CP_DB_PATH": row["db_path"],
            "CP_ANALYTICS_DB_PATH": row["analytics_db_path"],
            "ZIDEN_RP_ID": domain,
            "ZIDEN_NETWORK": self.network,
        })
        with log_path.open("ab") as logfile:
            proc = subprocess.Popen(
                [sys.executable, "-B", row["entrypoint"]], cwd=row["app_root"],
                env=env, stdout=logfile, stderr=subprocess.STDOUT, start_new_session=True,
            )
        self._procs[domain] = proc
        self._started[domain] = time.monotonic()
        try:
            probe_path = base_path + (row["health_path"] or "/")
            if not _wait_http(proc, port, probe_path, row["public_host"], bool(row["health_path"]), startup_timeout):
                raise RuntimeError(f"hosted app {row['app_id']}@{row['version']} failed HTTP readiness on port {port}; see {log_path}")
            return proc
        except BaseException:
            self._terminate(domain)
            raise

    def _terminate(self, domain):
        proc = self._procs.pop(domain, None)
        self._started.pop(domain, None)
        if proc is None:
            return
        # Signal only a process group created by this supervisor.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=2)

    def _set_process(self, domain, proc, *, desired):
        with self.db:
            self.db.execute(
                "UPDATE hosted_apps SET pid=?, status=?, desired_running=?, last_error='', updated_at=? WHERE domain=?",
                (proc.pid if proc else 0, "running" if proc else "stopped", int(desired), int(time.time()), domain),
            )

    def start(self, domain: str, *, startup_timeout: float = 10.0) -> dict:
        canonical = validate_hosted_domain(domain)
        with self.lock:
            row = self._row(canonical)
            if row is None:
                raise ValueError(f"hosted domain not found: {canonical}")
            proc = self._procs.get(canonical)
            if proc and proc.poll() is None:
                return self.get_app(canonical)
            self._terminate(canonical)
            self._set_process(canonical, None, desired=True)
            self._retries.pop(canonical, None)
            try:
                self._set_process(canonical, self._launch(row, startup_timeout), desired=True)
            except (OSError, ValueError, RuntimeError) as exc:
                self._schedule_retry(canonical, 1, str(exc))
                raise RuntimeError(f"start failed; restart scheduled: {exc}") from exc
            return self.get_app(canonical)

    def stop(self, domain: str) -> dict:
        canonical = validate_hosted_domain(domain)
        with self.lock:
            if self._row(canonical) is None:
                raise ValueError(f"hosted domain not found: {canonical}")
            self._set_process(canonical, None, desired=False)
            self._terminate(canonical)
            self._retries.pop(canonical, None)
            return self.get_app(canonical)

    def undeploy(self, domain: str, *, remove_data: bool = False) -> dict:
        canonical = validate_hosted_domain(domain)
        with self.lock:
            row = self.db.execute(
                "SELECT app_id, version, data_dir FROM hosted_apps WHERE domain = ? AND network = ?",
                (canonical, self.network),
            ).fetchone()
            if not row:
                raise ValueError(f"hosted domain not found: {canonical}")
            app_id, ver, data_dir_s = row
            self.stop(canonical)
            self.db.execute("DELETE FROM hosted_apps WHERE domain = ? AND network = ?", (canonical, self.network))
            self.db.commit()
        removed = False
        if remove_data:
            base = Path(data_dir_s).parent
            if base.exists() and not base.is_symlink() and str(base.resolve()).startswith(str(self.hosted_root)):
                import shutil as _shutil
                _shutil.rmtree(base)
                removed = True
        return {
            "undeployed": True,
            "domain": canonical,
            "app_id": app_id,
            "version": ver,
            "network": self.network,
            "data_removed": removed,
        }

    def get_app(self, domain: str) -> dict:
        canonical = validate_hosted_domain(domain)
        with self.lock:
            row = self._row(canonical)
            if row is None:
                raise ValueError(f"hosted domain not found: {canonical}")
            info = dict(row)
            proc = self._procs.get(canonical)
            alive = proc is not None and proc.poll() is None
            info.update(
                schema=HOSTING_SCHEMA,
                route_prefix="/" if row["public_host"] else f"/app/{canonical}",
                upstream=f"127.0.0.1:{row['port']}",
                pid=proc.pid if alive else 0,
                status="running" if alive else ("restarting" if row["desired_running"] else "stopped"),
                desired_running=bool(row["desired_running"]),
            )
            return info

    def domain_for_host(self, host: str) -> str | None:
        if not host:
            return None
        with self.lock:
            row = self.db.execute(
                "SELECT domain FROM hosted_apps WHERE public_host=? AND network=?", (host, self.network)
            ).fetchone()
        return row[0] if row else None

    def list_apps(self) -> list[dict]:
        with self.lock:
            doms = [
                r[0]
                for r in self.db.execute(
                    "SELECT domain FROM hosted_apps WHERE network = ? ORDER BY domain ASC",
                    (self.network,),
                ).fetchall()
            ]
        return [self.get_app(d) for d in doms]

    def site_inventory(self, limit):
        with self.lock:
            rows = self.db.execute(
                "SELECT domain, app_id, version, public_host, desired_running FROM hosted_apps "
                "WHERE network=? ORDER BY domain LIMIT ?", (self.network, limit),
            ).fetchall()
            result = []
            for row in rows:
                proc = self._procs.get(row['domain'])
                status = ('running' if proc is not None and proc.poll() is None else
                          'restarting' if row['desired_running'] else 'stopped')
                result.append({**dict(row), 'status': status})
            return result

    def get_route(self, domain: str) -> dict | None:
        try:
            return self.get_app(domain)
        except ValueError:
            return None

    def proxy_request(
        self,
        domain: str,
        method: str,
        subpath: str,
        query: str,
        req_headers: dict[str, str],
        body: bytes,
        client_ip: str,
        orig_host: str,
        *,
        dedicated: bool = False,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """Forward an HTTP request strictly to the registered loopback ZSA upstream."""
        info = self.get_route(domain)
        if info is None:
            raise FileNotFoundError(f"no hosted dynamic app bound to {domain}")
        if info["status"] != "running":
            raise ConnectionError(f"hosted app {domain} is not running")
        if len(body) > MAX_PROXY_BODY_BYTES:
            raise ValueError("request body exceeds hosted app limit")

        public_host = info["public_host"]
        request_host = orig_host.lower().partition(":")[0] if dedicated else ""
        if public_host != request_host:
            raise FileNotFoundError("app is available only on its configured public host")
        target_path = subpath if dedicated else f"/app/{domain}{subpath}"
        if query:
            target_path = f"{target_path}?{query}"

        fwd_headers = {}
        for k, v in req_headers.items():
            if k.lower() in STRIP_REQUEST_HEADERS or k.lower().startswith(("x-ziokt-", "x-forwarded-")):
                continue
            fwd_headers[k] = v
        fwd_headers["Host"] = info["public_host"] if dedicated else f"127.0.0.1:{info['port']}"
        fwd_headers["X-Forwarded-For"] = client_ip
        fwd_headers["X-Forwarded-Host"] = orig_host
        fwd_headers["X-Ziokt-Hosted-Domain"] = domain
        fwd_headers["X-Ziokt-Network"] = self.network
        if body:
            fwd_headers["Content-Length"] = str(len(body))

        conn = http.client.HTTPConnection("127.0.0.1", info["port"], timeout=20)
        try:
            conn.request(method.upper(), target_path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_PROXY_BODY_BYTES + 1)
            if len(raw) > MAX_PROXY_BODY_BYTES:
                raise ValueError("upstream response exceeds limit")
            out_headers = [
                (k, v) for k, v in resp.getheaders()
                if k.lower() not in HOP_BY_HOP
            ]
            out_headers.append(("X-Ziokt-Hosted-Domain", domain))
            out_headers.append(("X-Ziokt-Hosted-App", f"{info['app_id']}@{info['version']}"))
            out_headers.append(("X-Content-Type-Options", "nosniff"))
            return resp.status, out_headers, raw
        finally:
            conn.close()
