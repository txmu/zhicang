"""PQ-protected Content Fabric records over the existing native ETP carrier."""
from contextlib import closing
from pathlib import Path
import re
import secrets
import sqlite3
import time

from .pq_cli import load_private, read_json
from .pq_policy import identifier, keys, open_object, require, seal, sign
from .pq_services import ServicePolicy, private_database
from .protocol import encoded, secure_read, strict_json

MAX_RECORD = 20000
SEGMENT = 18000
WINDOW = 180
MAX_REPLAY = 50000


class PQRecords:
    segment = SEGMENT
    def __init__(self, transport, network, scope, config):
        require(type(config) is dict and set(config) == {
            'policy','local','private','peer','peer_kem','peer_pin','kem_private','replay',
        }, 'native ETP record configuration required')
        self.transport = transport
        self.scope = identifier(scope)
        self.policy = ServicePolicy(config['policy'],network,'etp')
        self.local = self.policy.lookup(config['local'])
        self.peer = self.policy.lookup(config['peer'])
        require(self.local.id != self.peer.id, 'ETP endpoint credentials must be distinct')
        paths = {key:Path(config[key]) for key in ('private','peer_kem','kem_private','replay')}
        require(all(path.is_absolute() for path in paths.values()), 'absolute ETP key and replay paths required')
        self.replay = paths['replay']
        signing = read_json(paths['private'],private=True)
        self.pq = load_private(signing['pq'].encode())
        self.ed = load_private(signing['classical'].encode()) if signing['classical'] else None
        self.kem_private = load_private(secure_read(paths['kem_private'],16384))
        self.kem_peer = secure_read(paths['peer_kem'],2048,private=None)
        self.pin = config['peer_pin']
        self.network = network

    def send(self, data):
        require(type(data) is bytes and 0 < len(data) <= MAX_RECORD, 'native ETP record exceeds budget')
        active, revoked = self.policy.store.current()
        now = int(time.time())
        require(self.local.id not in revoked and self.peer.id not in revoked
                and all(c.valid_from <= now < c.expires for c in (self.local,self.peer)), 'ETP grant inactive')
        _, _, kem = keys()
        recipient = getattr(kem,f'MLKEM{active.suite()[1]}PublicKey').from_public_bytes(self.kem_peer)
        token = secrets.token_hex(32)
        record = {'scope':self.scope,'from':self.local.id,'to':self.peer.id,'nonce':token,'ts':now,
                  'sealed':seal(active,'etp',token,recipient,self.pin,data)}
        proof = sign(active,self.local,'record',encoded(record),self.pq,self.ed)
        self.transport.send(encoded({'record':record,'proof':proof}))
        self.policy.report('encrypted')
        return len(data)

    def recv(self, maximum):
        raw = self.transport.recv(60000)
        try:
            env = strict_json(raw,60000,string_limit=MAX_RECORD*2+32)
            require(type(env) is dict and set(env) == {'record','proof'}, 'invalid ETP envelope')
            record = env['record']
            now = int(time.time())
            require(type(record) is dict and set(record) == {'scope','from','to','nonce','ts','sealed'}
                    and (record['scope'],record['from'],record['to']) == (self.scope,self.peer.id,self.local.id)
                    and type(record['ts']) is int and abs(record['ts']-now) <= WINDOW
                    and type(record['nonce']) is str and re.fullmatch('[a-f0-9]{64}',record['nonce']),
                    'native ETP record binding rejected')
            active, revoked = self.policy.store.current()
            require(self.local.id not in revoked and self.local.valid_from <= now < self.local.expires,
                    'local ETP grant inactive')
            self.policy.authorize(self.peer.id,'record',encoded(record),env['proof'],now,snapshot=(active,revoked))
            plaintext = open_object(active,'etp',record['nonce'],self.kem_private,record['sealed'])
            require(0 < len(plaintext) <= min(maximum,MAX_RECORD),'ETP plaintext budget')
            self._consume(record['nonce'],record['ts']+WINDOW,now)
        except (ValueError,TypeError,KeyError,sqlite3.Error):
            self.policy.report('rejected')
            raise
        self.policy.report('authenticated')
        return plaintext

    def _consume(self, nonce, expires, now):
        with closing(private_database(self.replay)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS pq_etp_replay (channel TEXT, peer TEXT, nonce TEXT, expiry INTEGER,'
                       'PRIMARY KEY(channel,peer,nonce))')
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM pq_etp_replay WHERE expiry < ?',(now,))
            require(db.execute('SELECT count(*) FROM pq_etp_replay').fetchone()[0] < MAX_REPLAY,
                    'native ETP replay window capacity')
            require(db.execute('INSERT OR IGNORE INTO pq_etp_replay VALUES(?,?,?,?)',
                               (self.network + '/' + self.scope,self.peer.id,nonce,expires)).rowcount == 1,
                    'native ETP record replay rejected')

    def close(self):
        self.transport.close()
