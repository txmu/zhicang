"""Signed, bounded Carbon Net service paths over pinned post-quantum mTLS."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
import ipaddress
import os
from pathlib import Path
import re
import select
import selectors
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from time import monotonic

if sys.platform == "linux":
    import fcntl
else:
    fcntl = None

from . import pq_attestation
from .protocol import encoded, secure_read, strict_json

LEGACY_SCHEMA = "ziokt.carbon-net.v1"
SCHEMA = "ziokt.carbon-net.v2"
BOND_COUNT = 4
PURPOSE = "carbon-net-profile"
MAX_PROFILE = 65536
READY = b"\xa5"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
LOOPBACK = {"127.0.0.1", "::1"}
# Linux uapi/linux/fcntl.h. Some Linux Python builds omit the seal constants.
ADD_SEALS = getattr(fcntl, "F_ADD_SEALS", 1033)
SEAL_ALL_WRITES = 0x0001 | 0x0002 | 0x0004 | 0x0008


def exact(value, *fields):
    if type(value) is not dict or set(value) != set(fields):
        raise ValueError("invalid Carbon Net fields")
    return value


def integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Carbon Net value outside configured bounds")
    return value


def label(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}", value):
        raise ValueError("invalid Carbon Net identifier")
    return value


def digest(value):
    if type(value) is not str or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("invalid Carbon Net SHA-256")
    return value


def rows(value, minimum, maximum):
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise ValueError("invalid Carbon Net list size")
    return value


def absolute(value):
    if type(value) is not str or not 1 <= len(value) <= 4096 or "\0" in value or not Path(value).is_absolute():
        raise ValueError("absolute local path required")
    return Path(value)


def endpoint(value, *, local=False):
    if type(value) is not list or len(value) != 2 or type(value[0]) is not str or "%" in value[0]:
        raise ValueError("numeric endpoint required")
    host = ipaddress.ip_address(value[0])
    if host.is_unspecified or host.is_multicast or (local and str(host) not in LOOPBACK):
        raise ValueError("invalid Carbon Net endpoint scope")
    return str(host), integer(value[1], 1, 65535)


def transport(value):
    if value not in ("tcp", "udp-framed"):
        raise ValueError("invalid Carbon Net transport")
    return value


def trust(value):
    auth = exact(value, "certificate", "key", "ca", "peer_sha256")
    return tuple(absolute(auth[k]) for k in ("certificate", "key", "ca")), digest(auth["peer_sha256"])


@dataclass(frozen=True)
class Atom:
    name: str
    domain: str
    certificate: str
    spki: str


@dataclass(frozen=True)
class Topology:
    identifier: str
    local: Atom
    peers: dict


def parse_topology(value, network, local_name):
    exact(value, "network", "atoms", "bonds")
    if value["network"] != network:
        raise ValueError("Carbon topology network mismatch")
    atoms = {}
    for item in rows(value["atoms"], 5, 64):
        exact(item, "id", "domain", "certificate_sha256", "spki_sha256")
        ident = label(item["id"])
        if ident in atoms:
            raise ValueError("duplicate Carbon atom")
        atoms[ident] = Atom(ident, label(item["domain"]), digest(item["certificate_sha256"]),
                            digest(item["spki_sha256"]))
    distinct([a.certificate for a in atoms.values()])
    distinct([a.spki for a in atoms.values()])
    if local_name not in atoms:
        raise ValueError("local Carbon atom is absent from topology")
    neighbors = {name: set() for name in atoms}
    bonds = []
    for item in rows(value["bonds"], BOND_COUNT*len(atoms)//2, BOND_COUNT*len(atoms)//2):
        a, b = map(label, rows(item, 2, 2))
        if a == b or a not in atoms or b not in atoms or b in neighbors[a]:
            raise ValueError("invalid or duplicate Carbon bond")
        neighbors[a].add(b)
        neighbors[b].add(a)
        bonds.append(sorted((a, b)))
    for ident, peers in neighbors.items():
        if len(peers) != BOND_COUNT or len({atoms[peer].domain for peer in peers}) != BOND_COUNT:
            raise ValueError(f"Carbon atom {ident} needs four neighbors in distinct failure domains")
    visited, pending = set(), [local_name]
    while pending:
        ident = pending.pop()
        if ident not in visited:
            visited.add(ident)
            pending.extend(neighbors[ident] - visited)
    if visited != set(atoms):
        raise ValueError("Carbon topology must be connected")
    ordered = [{"id": a.name, "domain": a.domain, "certificate_sha256": a.certificate,
                "spki_sha256": a.spki} for a in (atoms[name] for name in sorted(atoms))]
    identity = sha256(encoded({"network": network, "atoms": ordered, "bonds": sorted(bonds)})).hexdigest()
    peers = {atoms[name].certificate: atoms[name] for name in neighbors[local_name]}
    return Topology(identity, atoms[local_name], peers)


@dataclass(frozen=True)
class PathPolicy:
    name: str
    domain: str
    target: tuple
    auth: tuple
    weight: int
    limit: int


@dataclass(frozen=True)
class PoolPolicy:
    component: str
    transport: str
    listen: tuple
    limit: int
    paths: tuple


@dataclass(frozen=True)
class Ingress:
    name: str
    component: str
    transport: str
    listen: tuple
    target: tuple
    auth: tuple
    workers: int


@dataclass(frozen=True)
class UDP:
    name: str
    role: str
    stream: tuple
    bind: tuple
    peer: tuple


def distinct(values):
    if len(values) != len(set(values)):
        raise ValueError("duplicate Carbon Net binding or identifier")


@dataclass(frozen=True)
class Profile:
    network: str
    revision: int
    binary: Path
    binary_digest: str
    connections: int
    handshakes: int
    idle_seconds: int
    session_seconds: int
    attempt_seconds: int
    cooldown_seconds: int
    pools: tuple
    ingress: tuple
    datagrams: tuple
    topology: Topology | None = None

    def scope(self, component, mode, certificate=None):
        base = f"ziokt-carbon/{self.network}/{component}/{mode}"
        if self.topology is None:
            return base
        peer = self.topology.peers[certificate].name
        pair = sorted((self.topology.local.name, peer))
        bond = sha256(encoded([self.topology.identifier, *pair])).hexdigest()
        return f"{base}/{bond}"

    def expected_peer_key(self, certificate):
        if self.topology is None:
            return []
        return [self.topology.peers[certificate].spki]

    def expected_local_identity(self):
        if self.topology is None:
            return []
        return [self.topology.local.certificate, self.topology.local.spki]


def parse(raw):
    value = strict_json(raw, MAX_PROFILE)
    schema = value.get("schema") if type(value) is dict else None
    if schema not in (LEGACY_SCHEMA, SCHEMA):
        raise ValueError("unsupported Carbon Net profile")
    layout = ("atom", "topology") if schema == SCHEMA else ()
    exact(value, "schema", "network", "revision", "shield", "limits", "pools", "ingress", "datagrams", *layout)
    network = label(value["network"])
    topology = parse_topology(value["topology"], network, label(value["atom"])) if layout else None
    binary = exact(value["shield"], "path", "sha256")
    limits = exact(value["limits"], "connections", "handshakes", "idle_seconds", "session_seconds",
                   "attempt_seconds", "cooldown_seconds")
    connections = integer(limits["connections"], 1, 128)
    handshakes = integer(limits["handshakes"], 1, connections)
    idle = integer(limits["idle_seconds"], 5, 3600)
    session = integer(limits["session_seconds"], idle, 86400)
    pools = []
    for pool in rows(value["pools"], 0, 24):
        exact(pool, "component", "transport", "listen", "limit", "paths")
        paths = []
        for row in rows(pool["paths"], 1, 8):
            exact(row, "name", "domain", "target", "trust", "weight", "limit")
            paths.append(PathPolicy(label(row["name"]), label(row["domain"]), endpoint(row["target"]),
                                    trust(row["trust"]), integer(row["weight"], 1, 64),
                                    integer(row["limit"], 1, connections)))
        distinct([p.name for p in paths])
        distinct([p.target for p in paths])
        distinct([p.auth[1] for p in paths])
        pools.append(PoolPolicy(label(pool["component"]), transport(pool["transport"]),
                                endpoint(pool["listen"], local=True),
                                integer(pool["limit"], 1, connections), tuple(paths)))
    ingress = []
    for row in rows(value["ingress"], 0, 24):
        exact(row, "name", "component", "transport", "listen", "target", "trust", "workers")
        ingress.append(Ingress(label(row["name"]), label(row["component"]), transport(row["transport"]),
                               endpoint(row["listen"]), endpoint(row["target"], local=True),
                               trust(row["trust"]), integer(row["workers"], 1, 32)))
    if not pools and not ingress:
        raise ValueError("declare a Carbon Net pool or ingress")
    if topology is not None:
        registered = {route.auth[1] for pool in pools for route in pool.paths} | {i.auth[1] for i in ingress}
        if registered != set(topology.peers):
            raise ValueError("Carbon atom must configure routes for exactly its four registered bonds")
        for pool in pools:
            if any(route.domain != topology.peers[route.auth[1]].domain for route in pool.paths):
                raise ValueError("Carbon route failure domain differs from its signed neighbor")
    pools_by_listen = {p.listen: p for p in pools}
    datagrams = []
    for row in rows(value["datagrams"], 0, 24):
        exact(row, "name", "role", "stream", "bind", "peer")
        role = row["role"]
        stream = endpoint(row["stream"], local=True)
        bind, peer = (endpoint(row[field], local=True) for field in ("bind", "peer"))
        if bind == peer or (":" in bind[0]) != (":" in peer[0]):
            raise ValueError("invalid fixed UDP pair")
        if role == "client":
            if stream not in pools_by_listen or pools_by_listen[stream].transport != "udp-framed":
                raise ValueError("UDP client needs its managed Carbon Net stream")
        elif role == "server":
            if not any(i.target == stream and i.transport == "udp-framed" for i in ingress):
                raise ValueError("UDP server needs its declared Carbon Net ingress")
        else:
            raise ValueError("unknown UDP role")
        datagrams.append(UDP(label(row["name"]), role, stream, bind, peer))
    if sum(i.workers + 1 for i in ingress) + connections + len(datagrams) > 256:
        raise ValueError("Carbon Net total worker budget exceeded")
    distinct([p.listen for p in pools] + [i.listen for i in ingress]
             + [d.stream for d in datagrams if d.role == "server"])
    distinct([d.bind for d in datagrams])
    distinct([(d.role, d.stream) for d in datagrams])
    distinct([i.name for i in ingress] + [d.name for d in datagrams])
    outgoing = [p.target for pool in pools for p in pool.paths]
    if set(outgoing) & set(pools_by_listen) or any(i.target in pools_by_listen for i in ingress):
        raise ValueError("local Carbon Net route cycle")
    return Profile(network, integer(value["revision"], 1, 2**53-1), absolute(binary["path"]),
                   digest(binary["sha256"]), connections, handshakes, idle, session,
                   integer(limits["attempt_seconds"], 1, 15), integer(limits["cooldown_seconds"], 1, 120),
                   tuple(pools), tuple(ingress), tuple(datagrams), topology)


@contextmanager
def sealed_file(data, *, executable=False):
    fd = os.memfd_create("carbon-net", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd), "wb") as out:
            out.write(data)
        os.fchmod(fd, 0o500 if executable else 0o400)
        fcntl.fcntl(fd, ADD_SEALS, SEAL_ALL_WRITES)
        yield fd
    finally:
        os.close(fd)


def fdpath(fd):
    return f"/proc/self/fd/{fd}"


def stop(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


@contextmanager
def child_ready(command, inherited, deadline):
    parent, child = socket.socketpair()
    with parent, child:
        descriptor = child.fileno()
        proc = subprocess.Popen(command(descriptor), pass_fds=(*inherited, descriptor), env=CHILD_ENV,
                                stdin=subprocess.DEVNULL, close_fds=True)
        child.close()
        try:
            waiting = max(0, deadline-monotonic())
            if not select.select([parent], [], [], waiting)[0] or parent.recv(1) != READY:
                raise OSError("Carbon Net admission unavailable")
            yield proc, parent
        finally:
            stop(proc)


@dataclass
class Counters:
    active: int = 0
    received: int = 0
    admitted: int = 0
    denied: int = 0
    errors: int = 0


@dataclass
class PathState:
    policy: PathPolicy
    active: int = 0
    admissions: int = 0
    errors: int = 0
    streak: int = 0
    retry_at: float = 0
    trial: bool = False
    virtual_finish: float = 0


@dataclass
class Pool:
    policy: PoolPolicy
    paths: tuple = field(init=False)
    counts: Counters = field(default_factory=Counters)

    def __post_init__(self):
        self.paths = tuple(map(PathState, self.policy.paths))

    def select(self, seen, now):
        eligible = [p for p in self.paths if p.policy.name not in seen and p.retry_at <= now
                    and not p.trial and p.active < p.policy.limit]
        if not eligible:
            return None
        domain_load = {}
        for route in self.paths:
            domain = route.policy.domain
            domain_load[domain] = domain_load.get(domain, 0) + route.active
        selected = min(eligible, key=lambda p: (domain_load[p.policy.domain],
                                                p.virtual_finish, p.active, p.policy.name))
        selected.active += 1
        selected.trial = selected.streak >= 2
        return selected

    def finish_attempt(self, route, success, cooldown):
        route.trial = False
        if success:
            route.admissions += 1
            route.streak = 0
            route.virtual_finish = max(route.virtual_finish, min(p.virtual_finish for p in self.paths))
            route.virtual_finish += 1 / route.policy.weight
        else:
            route.streak += 1
            route.errors += 1
            if route.streak >= 2:
                route.retry_at = monotonic() + cooldown


class Mesh:
    def __init__(self, profile):
        self.profile = profile
        self.pools = tuple(map(Pool, profile.pools))
        self.lock = threading.Lock()
        self.shutdown = threading.Event()
        self.borrowed = threading.BoundedSemaphore(profile.connections)
        self.handshakes = threading.BoundedSemaphore(profile.handshakes)
        self.credentials = {}

    def authenticate(self, stack, auth):
        paths, pin = auth
        if paths not in self.credentials:
            self.credentials[paths] = tuple(
                stack.enter_context(sealed_file(secure_read(path, 131072, private=True if i == 1 else None)))
                for i, path in enumerate(paths)
            )
        fds = self.credentials[paths]
        return fds, [*map(fdpath, fds), pin]

    def stats(self):
        now = monotonic()
        topology = self.profile.topology
        with self.lock:
            result = {"schema": "ziokt.carbon-net.status.v1", "network": self.profile.network,
                    "revision": self.profile.revision,
                    "crypto_observation": {
                        "scope": "admissions through the configured pinned Shield binary",
                        "required_group": "X25519MLKEM768",
                        "required_tls": "TLSv1.3",
                        "outbound_authentication_admissions": sum(
                            route.admissions for pool in self.pools for route in pool.paths),
                        "external_component_paths": "unmeasured",
                    },
                    "ingress": [{"id": i.name, "component": i.component, "transport": i.transport}
                                for i in self.profile.ingress],
                    "datagram_adapters": [u.name for u in self.profile.datagrams],
                    "pools": [{"component": p.policy.component, "transport": p.policy.transport,
                               **vars(p.counts),
                               "paths": [{"id": r.policy.name, "domain": r.policy.domain, "active": r.active,
                                          "admitted": r.admissions, "errors": r.errors,
                                          "cooldown": r.retry_at > now} for r in p.paths]} for p in self.pools]}
            if topology is not None:
                bonds = []
                for certificate, peer in sorted(topology.peers.items(), key=lambda item: item[1].name):
                    paths = [r for p in self.pools for r in p.paths if r.policy.auth[1] == certificate]
                    bonds.append({"peer": peer.name, "domain": peer.domain,
                                  "outbound_admitted": sum(r.admissions for r in paths),
                                  "outbound_errors": sum(r.errors for r in paths),
                                  "outbound_active": sum(r.active for r in paths),
                                  "ingress_routes": sum(i.auth[1] == certificate for i in self.profile.ingress)})
                result.update(atom=topology.local.name, topology=topology.identifier, bonds=bonds)
            return result

    def proxy(self, local, pool):
        policy, profile = pool.policy, self.profile
        try:
            seen = set()
            attempts = min(BOND_COUNT if profile.topology is not None else 2, len(pool.paths))
            deadline = monotonic() + profile.attempt_seconds * attempts
            for _ in range(attempts):
                if self.shutdown.is_set() or not self.handshakes.acquire(blocking=False):
                    break
                with self.lock:
                    route = pool.select(seen, monotonic())
                if route is None:
                    self.handshakes.release()
                    break
                admitted = False
                try:
                    fds, auth = self.material[route.policy.auth]
                    local_fd = local.fileno()
                    def command(ready):
                        return [fdpath(self.binary_fd), "carbon-client-fd", str(local_fd), str(ready),
                                route.policy.target[0], str(route.policy.target[1]), *auth,
                                str(profile.idle_seconds),
                                profile.scope(policy.component, policy.transport, route.policy.auth[1]),
                                *profile.expected_peer_key(route.policy.auth[1])]
                    until = min(deadline, monotonic() + profile.attempt_seconds)
                    with child_ready(command, (self.binary_fd, local_fd, *fds), until) as (proc, control):
                        admitted = True
                        self.handshakes.release()
                        with self.lock:
                            pool.finish_attempt(route, True, profile.cooldown_seconds)
                            pool.counts.admitted += 1
                        control.settimeout(0.5)
                        control.sendall(READY)
                        local.close()
                        expires = monotonic() + profile.session_seconds
                        while proc.poll() is None and monotonic() < expires and not self.shutdown.wait(0.15):
                            pass
                    return
                except OSError:
                    if admitted:
                        return
                    with self.lock:
                        pool.finish_attempt(route, False, profile.cooldown_seconds)
                    seen.add(route.policy.name)
                finally:
                    if not admitted:
                        self.handshakes.release()
                    with self.lock:
                        route.active -= 1
            with self.lock:
                pool.counts.errors += 1
        finally:
            local.close()
            self.borrowed.release()
            with self.lock:
                pool.counts.active -= 1

    def serve(self, state, commit_revision):
        profile = self.profile
        binary = secure_read(profile.binary, 16*1024*1024, private=None)
        if sha256(binary).hexdigest() != profile.binary_digest:
            raise ValueError("Carbon Net Shield digest mismatch")
        with ExitStack() as stack:
            self.binary_fd = stack.enter_context(sealed_file(binary, executable=True))
            self.material = {auth: self.authenticate(stack, auth) for auth in
                             [i.auth for i in profile.ingress] +
                             [r.policy.auth for p in self.pools for r in p.paths]}
            for fds in self.credentials.values():
                try:
                    check = subprocess.run([fdpath(self.binary_fd), "carbon-validate", *map(fdpath, fds),
                                            *profile.expected_local_identity()],
                                           pass_fds=(self.binary_fd, *fds), env=CHILD_ENV,
                                           stdin=subprocess.DEVNULL, timeout=5)
                except subprocess.TimeoutExpired as error:
                    raise OSError("Carbon Net certificate validation timed out") from error
                if check.returncode:
                    raise ValueError("Carbon Net requires a usable ML-DSA certificate and CA")
            selection = stack.enter_context(selectors.DefaultSelector())
            for pool in self.pools:
                family = socket.AF_INET6 if ":" in pool.policy.listen[0] else socket.AF_INET
                listener = stack.enter_context(socket.socket(family))
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(pool.policy.listen)
                listener.listen(32)
                listener.setblocking(False)
                selection.register(listener, selectors.EVENT_READ, pool)
            processes = []
            for adapter in sorted(profile.datagrams, key=lambda d: d.role != "server"):
                def udp_command(ready):
                    def fmt(point):
                        return f"[{point[0]}]:{point[1]}" if ":" in point[0] else f"{point[0]}:{point[1]}"
                    return [sys.executable, "-P", "-m", "ziokt.carbon_udp_bridge", adapter.role,
                            "--stream", fmt(adapter.stream), "--udp-bind", fmt(adapter.bind),
                            "--udp-peer", fmt(adapter.peer), "--idle", str(profile.idle_seconds),
                            "--ready-fd", str(ready)]
                proc, _ = stack.enter_context(child_ready(udp_command, (), monotonic()+5))
                processes.append(proc)
            for ingress in profile.ingress:
                fds, auth = self.material[ingress.auth]
                def server_command(ready):
                    return [fdpath(self.binary_fd), "carbon-server", ingress.listen[0], str(ingress.listen[1]),
                            ingress.target[0], str(ingress.target[1]), *auth, str(ingress.workers),
                            str(profile.idle_seconds),
                            profile.scope(ingress.component, ingress.transport, ingress.auth[1]),
                            str(ready), str(profile.session_seconds), *profile.expected_peer_key(ingress.auth[1])]
                proc, _ = stack.enter_context(child_ready(server_command, (self.binary_fd, *fds), monotonic()+5))
                processes.append(proc)
            commit_revision()
            workers = stack.enter_context(ThreadPoolExecutor(max_workers=profile.connections))
            stack.callback(self.shutdown.set)
            next_status = 0
            while not self.shutdown.is_set():
                if any(p.poll() is not None for p in processes):
                    raise OSError("a declared Carbon Net ingress or UDP adapter stopped")
                if monotonic() >= next_status:
                    atomic(state/"status.json", {**self.stats(), "running": True})
                    next_status = monotonic() + 1
                for key, _ in selection.select(0.2):
                    try:
                        local, _ = key.fileobj.accept()
                    except BlockingIOError:
                        continue
                    pool = key.data
                    with self.lock:
                        pool.counts.received += 1
                        if pool.counts.active >= pool.policy.limit or not self.borrowed.acquire(blocking=False):
                            pool.counts.denied += 1
                            local.close()
                            continue
                        pool.counts.active += 1
                    workers.submit(self.proxy, local, pool)


def atomic(path, document):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".carbon-net-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(encoded(document)+b"\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def private_state(path, *, create=False):
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = path.lstat()
    if not stat.S_ISDIR(mode.st_mode) or stat.S_IMODE(mode.st_mode) != 0o700 or mode.st_uid != os.getuid():
        raise ValueError("Carbon Net requires an owner-controlled 0700 state directory")
    return path


def serve(profile, raw, state):
    if os.geteuid() == 0:
        raise ValueError("run Carbon Net under a dedicated unprivileged account")
    state = private_state(state, create=True)
    fd = os.open(state/"carbon-net.lock", os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb+") as lock:
        opened = os.fstat(lock.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
                or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_nlink != 1):
            raise ValueError("invalid Carbon Net lease")
        fcntl.flock(lock, fcntl.LOCK_EX|fcntl.LOCK_NB)
        revision = state/"revision.json"
        atom = profile.topology.local.name if profile.topology is not None else None
        record = {"network": profile.network, "revision": profile.revision, "sha256": sha256(raw).hexdigest()}
        if atom is not None:
            record["atom"] = atom
        if os.path.lexists(revision):
            previous = strict_json(secure_read(revision, 4096), 4096)
            if type(previous) is not dict or set(previous) not in (
                {"network", "revision", "sha256"}, {"network", "revision", "sha256", "atom"}
            ):
                raise ValueError("invalid Carbon Net revision state")
            integer(previous["revision"], 1, 2**53-1)
            digest(previous["sha256"])
            if (previous["network"] != record["network"] or previous["revision"] > record["revision"]
                    or (previous["revision"] == record["revision"] and previous != record)
                    or ("atom" in previous and previous["atom"] != atom)):
                raise ValueError("Carbon Net profile rollback, atom change or conflicting revision")
        mesh = Mesh(profile)
        signals = [signal.SIGINT, signal.SIGTERM]
        handlers = [signal.signal(sig, lambda *_: mesh.shutdown.set()) for sig in signals]
        try:
            mesh.serve(state, lambda: atomic(revision, record))
        finally:
            try:
                atomic(state/"status.json", {**mesh.stats(), "running": False})
            finally:
                for sig, handler in zip(signals, handlers):
                    signal.signal(sig, handler)


def capabilities():
    return {"schema": "ziokt.carbon-net.capabilities.v1", "profile": SCHEMA,
            "bonds_per_atom": BOND_COUNT, "transports": ["tcp", "udp-framed"],
            "shadow6_carriers": ["carbon-kcp-v1", "carbon-quic-v1", "carbon-tcp"],
            "component_interfaces": ["gate-tcp", "c11relay-udp", "s6na"],
            "scope": "release-capabilities"}


def register(sub):
    command = sub.add_parser("carbon-net", help="signed Carbon Net deployment and health")
    actions = command.add_subparsers(dest="carbon_net_action", required=True)
    for name in ("check", "serve", "migrate", "endpoint"):
        op = actions.add_parser(name)
        op.add_argument("profile", type=Path)
        op.add_argument("--public-key", type=Path, required=True)
        op.add_argument("--fingerprint", required=True)
        op.add_argument("--signature", type=Path, required=True)
        if name == "serve":
            op.add_argument("--state-dir", type=Path, required=True)
            op.add_argument("--allow-legacy-v1", action="store_true")
        elif name == "migrate":
            op.add_argument("--topology", type=Path, required=True)
            op.add_argument("--atom", required=True)
            op.add_argument("--shield", type=Path, required=True)
            op.add_argument("--shield-sha256", required=True)
            op.add_argument("--routes", type=Path, help="replacement pools, ingress and datagrams")
            op.add_argument("--output", type=Path, required=True)
        elif name == "endpoint":
            op.add_argument("--component", required=True)
            op.add_argument("--transport", choices=("tcp", "udp-framed"), required=True)
    status = actions.add_parser("status")
    status.add_argument("--state-dir", type=Path, required=True)


def execute(args):
    if args.carbon_net_action in ("serve", "status") and fcntl is None:
        raise ValueError("Carbon Net runtime requires Linux")
    if args.carbon_net_action == "status":
        state = private_state(args.state_dir)
        record = strict_json(secure_read(state/"status.json", MAX_PROFILE), MAX_PROFILE)
        descriptor = os.open(state/"carbon-net.lock", os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as lease:
            try:
                fcntl.flock(lease, fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                record["running"] = False
        return record
    raw = secure_read(args.profile, MAX_PROFILE, private=None)
    pq_attestation.verify(raw, PURPOSE, args.public_key, args.fingerprint, args.signature)
    profile = parse(raw)
    if args.carbon_net_action == "serve":
        if profile.topology is None and not args.allow_legacy_v1:
            raise ValueError("Carbon Net requires four signed bonds; migrate the v1 profile first")
        serve(profile, raw, args.state_dir)
        return None
    if args.carbon_net_action == "migrate":
        return migrate_profile(args, raw, profile)
    binary = secure_read(profile.binary, 16*1024*1024, private=None)
    if sha256(binary).hexdigest() != profile.binary_digest:
        raise ValueError("Carbon Net Shield digest mismatch")
    if args.carbon_net_action == "endpoint":
        if profile.topology is None:
            raise ValueError("Carbon endpoint discovery requires a signed v2 profile")
        component = label(args.component)
        mode = args.transport
        pools = [pool for pool in profile.pools if pool.component == component and pool.transport == mode]
        addresses = [pool.listen for pool in pools] if mode == "tcp" else [
            adapter.bind for adapter in profile.datagrams if adapter.role == "client"
            and any(pool.listen == adapter.stream for pool in pools)]
        if len(addresses) != 1:
            raise ValueError("exactly one local Carbon endpoint must match the component and transport")
        host, port = addresses[0]
        return {"schema": "ziokt.carbon-net.endpoint.v1", "atom": profile.topology.local.name,
                "network": profile.network, "revision": profile.revision,
                "component": component, "transport": mode, "host": host, "port": port}
    result = {"schema": SCHEMA if profile.topology is not None else LEGACY_SCHEMA,
              "verified": True, "network": profile.network, "revision": profile.revision,
            "pools": len(profile.pools), "paths": sum(len(p.paths) for p in profile.pools),
            "ingress": len(profile.ingress), "datagram_adapters": len(profile.datagrams),
            "components": sorted({p.component for p in (*profile.pools, *profile.ingress)})}
    if profile.topology is not None:
        top = profile.topology
        result.update(atom=top.local.name, topology=top.identifier,
                      bonds=sorted(peer.name for peer in top.peers.values()))
    return result



def migrate_profile(args, raw, profile):
    """Verify the old signature before constructing a reviewed, unsigned v2 profile."""
    from .cli import write_binary_exclusive

    if profile.topology is not None:
        raise ValueError("migration requires a signed Carbon Net v1 profile")
    document = strict_json(raw, MAX_PROFILE)
    if args.routes is not None:
        route_data = strict_json(secure_read(args.routes, MAX_PROFILE, private=None), MAX_PROFILE)
        exact(route_data, "pools", "ingress", "datagrams")
        document.update(route_data)
    new_binary = args.shield.absolute()
    new_digest = digest(args.shield_sha256)
    if sha256(secure_read(new_binary, 16*1024*1024, private=None)).hexdigest() != new_digest:
        raise ValueError("Carbon Net Shield digest mismatch")
    document.update(schema=SCHEMA, revision=profile.revision+1, atom=label(args.atom),
                    shield={"path": str(new_binary), "sha256": new_digest},
                    topology=strict_json(secure_read(args.topology, MAX_PROFILE, private=None), MAX_PROFILE))
    output = encoded(document)+b"\n"
    migrated = parse(output)
    write_binary_exclusive(args.output, output)
    return {"schema": SCHEMA, "atom": migrated.topology.local.name,
            "topology": migrated.topology.identifier, "revision": migrated.revision, "signed": False}
