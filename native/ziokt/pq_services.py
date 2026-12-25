"""Shared local trust and bounded security telemetry for native service entry points."""
import base64
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
import sqlite3
import stat
import os
import time

from .pq_cli import read_json
from .pq_policy import Credential, Policy, PolicyStore, require, verify

MODES = frozenset({'authenticated', 'encrypted', 'rejected', 'compatibility'})
SERVICES = frozenset({'mail', 'ziden', 'etp', 'zsa', 'social-identity', 'migration', 'netnews', 'zdns'})


def private_database(path):
    path=Path(path)
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid()
                and info.st_nlink==1 and not info.st_mode & 0o077, 'owner-private service database required')
        return sqlite3.connect(path,timeout=5)
    finally:
        os.close(fd)


class Telemetry:
    def __init__(self, path):
        self.path = Path(path)
        require(self.path.is_absolute(), 'absolute telemetry database path required')

    def _open(self):
        db = private_database(self.path)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS pq_observations ("
                       "service TEXT, outcome TEXT, count INTEGER, last_seen INTEGER,"
                       "PRIMARY KEY(service,outcome))")
            return db
        except BaseException:
            db.close()
            raise

    def record(self, service, outcome, *, count=1):
        require(service in SERVICES and outcome in MODES and type(count) is int and 1 <= count <= 64,
                'unknown telemetry label or invalid observation count')
        with closing(self._open()) as db, db:
            db.execute("INSERT INTO pq_observations VALUES(?,?,?,?) "
                       "ON CONFLICT(service,outcome) DO UPDATE SET "
                       "count=pq_observations.count+excluded.count,last_seen=excluded.last_seen",
                       (service, outcome, count, int(time.time())))

    def snapshot(self):
        with closing(self._open()) as db:
            data = {name: {} for name in sorted(SERVICES)}
            for service, outcome, count, last in db.execute(
                    "SELECT service,outcome,count,last_seen FROM pq_observations"):
                if service in data and outcome in MODES:
                    data[service][outcome] = {'count':count, 'last_seen':last}
        return data


def verify_compact_proof(authority, attestation, subject, operation, payload):
    # Decode the bounded binary signature representation used in signed application objects.
    require(type(attestation) is dict and set(attestation) == {'credential', 'proof'},
            'application publisher proof required')
    credential = authority.lookup(attestation['credential'])
    require(credential.subject == subject, 'credential subject mismatch')
    wire = attestation['proof']
    require(type(wire) is dict and set(wire) in ({'pq'}, {'pq', 'classical'})
            and type(wire['pq']) is str and len(wire['pq']) <= 6172,
            'bounded publisher signature required')
    signature = base64.b64decode(wire['pq'], validate=True)
    require(base64.b64encode(signature).decode('ascii') == wire['pq'],
            'noncanonical publisher signature')
    return authority.authorize(credential.id, operation, payload, {**wire, 'pq': signature.hex()})


class ServicePolicy:
    """Operator-provisioned credential grants in a network and service scope."""
    def __init__(self, config, network, scope):
        require(type(config) is dict and set(config) in (
            {'state','root','root_policy','credentials'},
            {'state','root','root_policy','credentials','telemetry'},
        ), 'invalid service policy configuration')
        paths = [Path(config[field]) for field in ('state','root')]
        require(all(p.is_absolute() for p in paths), 'absolute policy database and root paths required')
        root = Credential(**read_json(paths[1]))
        policy = Policy(**config['root_policy'])
        require(policy.network == network, 'policy belongs to a different network')
        self.store = PolicyStore(paths[0], policy, root)
        self.scope = scope
        names = config['credentials']
        require(type(names) is list and len(names) <= 4096
                and all(type(path) is str and Path(path).is_absolute() for path in names),
                'bounded local credential paths required')
        self.grants = {}
        for path in names:
            credential = Credential(**read_json(Path(path)))
            require(credential.scope == scope and credential.network == network
                    and credential.id not in self.grants, 'invalid or duplicate credential grant')
            self.grants[credential.id] = credential
        self.telemetry = Telemetry(config['telemetry']) if 'telemetry' in config else None

    def lookup(self, identity):
        require(type(identity) is str and identity in self.grants, 'missing local credential grant')
        return self.grants[identity]

    def authorize(self, identity, operation, raw, proof, now=None, *, snapshot=None):
        policy, revoked = snapshot if snapshot is not None else self.store.current()
        credential = self.lookup(identity)
        require(credential.id not in revoked, 'credential revoked')
        return verify(policy,credential,operation,raw,proof,expected_scope=self.scope,now=now)

    def report(self, outcome, *, count=1):
        if self.telemetry:
            try:
                self.telemetry.record(self.scope, outcome, count=count)
            except (OSError, sqlite3.Error, ValueError):
                # Local observer health is exposed separately. It never controls authorization.
                pass

    def status(self):
        current, revoked = self.store.current()
        return {'policy': asdict(current), 'grants':len(self.grants), 'revoked':len(revoked)}
