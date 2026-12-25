"""Native gateway HTTP surface: public reads, explicit admin or client signatures."""
import hashlib
import hmac
import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import socket
import stat
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .gateway_store import database, Store, encoded, digest_ok, byte_range
from collections import deque
from ._verified_guards import auth_attempts_permitted, bounded_json_object, request_envelope_bounded, trusted_proxy_ip
from .protocol import ProtocolError, strict_json

ASSETS = Path(__file__).resolve().parent / '_assets' / 'gateway'
if not ASSETS.is_dir():ASSETS = Path(__file__).resolve().parents[1] / 'gateway'
# zipapp deliveries contain the same versioned assets. Extract only that fixed
# subtree to a private lifetime-bound directory; never extract user archives.
_ASSET_TEMP = None
if not ASSETS.is_dir():
    import atexit, sys, tempfile, zipfile
    archive=Path(sys.argv[0])
    if archive.is_file() and zipfile.is_zipfile(archive):
        _ASSET_TEMP=tempfile.TemporaryDirectory(prefix='ziokt-gateway-assets-')
        atexit.register(_ASSET_TEMP.cleanup)
        ASSETS=Path(_ASSET_TEMP.name)/'gateway'
        with zipfile.ZipFile(archive) as bundle:
            for member in bundle.infolist():
                path=Path(member.filename)
                if path.parts and path.parts[0] in ('gateway','builtin_zsa') and '..' not in path.parts and not path.is_absolute() and not member.is_dir():
                    dest=Path(_ASSET_TEMP.name)/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(bundle.read(member))
        (ASSETS/'native.sh').chmod(0o700)


def _load_bundled_dapp():
    spec = importlib.util.spec_from_file_location('ziokt_bundled_dapp', ASSETS / 'default_dapp' / 'bundled.py')
    if spec is None or spec.loader is None or not Path(spec.origin).is_file():
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_BUNDLED_DAPP = _load_bundled_dapp()


_TOKEN_CACHE = {}

def read_token(path):
    key = str(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 256:
            raise ValueError('invalid admin token file')
        stamp = (info.st_mtime_ns, info.st_ino, info.st_size)
        cached = _TOKEN_CACHE.get(key)
        if cached is not None and cached[0] == stamp:
            return cached[1]
        token = source.read().strip().decode('ascii')
        _TOKEN_CACHE[key] = (stamp, token)
        return token


def verify_client(payload, network, now=None):
    required = {'schema','network','title','content','reply_to','timestamp','nonce','public_key','signature'}
    ext={'attachment_hash','attachment_name','associated_group_id'}
    if isinstance(payload,dict) and ext & payload.keys():
        required |= ext
        h,n,g=(payload.get(k) for k in ('attachment_hash','attachment_name','associated_group_id'))
        if not isinstance(h,str) or not isinstance(n,str) or bool(h)!=bool(n) or (h and not digest_ok(h)): raise ValueError('invalid attachment')
        if n and (not n.strip() or n in ('.','..') or '/' in n or '\\' in n or any(ord(c)<32 or ord(c)==127 for c in n)): raise ValueError('invalid filename')
        if g is not None and (not isinstance(g,str) or not digest_ok(g)): raise ValueError('invalid group')
        if not h and not g: raise ValueError('empty extension')
    if not isinstance(payload, dict) or set(payload) != required: raise ValueError('invalid signed fields')
    if payload['schema'] != 'ziokt.forum.v3' or payload['network'] != network: raise ValueError('wrong signing scope')
    now = int(time.time()) if now is None else now
    if type(payload['timestamp']) is not int or abs(now-payload['timestamp']) > 300: raise ValueError('expired signature')
    for field, maximum in [('title',256),('content',65536),('reply_to',64),('nonce',64),('public_key',64),('signature',128)]:
        if not isinstance(payload[field], str) or len(payload[field].encode()) > maximum or '\0' in payload[field]: raise ValueError('invalid '+field)
    if not payload['content'].strip() or (not payload['title'].strip() and not digest_ok(payload['reply_to'])): raise ValueError('missing topic or reply')
    if payload['reply_to'] and not digest_ok(payload['reply_to']): raise ValueError('invalid reply')
    if not digest_ok(payload['nonce']) or not digest_ok(payload['public_key']): raise ValueError('invalid nonce/key')
    unsigned = {k:v for k,v in payload.items() if k != 'signature'}
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(payload['public_key'])).verify(bytes.fromhex(payload['signature']), encoded(unsigned))
    return hashlib.sha256(bytes.fromhex(payload['public_key'])).hexdigest()


def public_endpoints(value):
    allowed={'gateway','mcp','content','corium','shadow6','openci','effort','downloads','nntp','liquidity'}
    if type(value) is not dict or set(value)-allowed:raise ValueError('unknown public service endpoint')
    for name,url in value.items():
        if type(url) is not str or not 1<=len(url)<=2048:raise ValueError('bounded public endpoint URL required')
        parsed=urlsplit(url)
        if parsed.scheme not in {'http','https','nntps'} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:raise ValueError('public endpoint must not contain credentials or query secrets')
        parsed.port
    return dict(value)


class Gateway:
    def __init__(self, config, transports=False):
        self.config = config
        self.pq_mail = None
        if config.get('pq_mail') is not None:
            from .pq_mail import NativeMail
            if config['pq_mail'].get('network') != config['network']:
                raise ValueError('native mail network mismatch')
            self.pq_mail = NativeMail(config['pq_mail'])
        self.pq_observer = None
        if config.get('pq_telemetry') is not None:
            from .pq_services import Telemetry
            self.pq_observer = Telemetry(config['pq_telemetry'])
        from .build_info import snapshot
        self.build_info = snapshot()
        from .lapp_web import bindings
        self.lapp_public = bindings(config)
        self.liquid = None
        if config.get('liquid_config') is not None:
            from .lithium_runtime import Runtime
            self.liquid, _ = Runtime.load(config['liquid_config'], network=config['network'])
        self.dapp = _BUNDLED_DAPP
        enabled = config.get('default_dapp_enabled', True)
        if type(enabled) is not bool:
            raise ValueError('default_dapp_enabled must be a boolean')
        self.dapp_enabled = enabled and self.dapp is not None
        self._site_inventory_lock = threading.Lock()
        self._site_inventory_cache = None
        self.service_endpoints=public_endpoints(config.get('public_endpoints',{}))
        from .public_address import PublicAddress
        self.public_address=PublicAddress(sources=config.get('public_address_sources'))
        self.transports=[]
        self.transport_stop=threading.Event()
        self.transport_threads=[]
        self.store = Store(config['objects'], config.get('dht_db'), config.get('peers', []), persist_remote=config.get('persist_remote', True), max_replica_bytes=int(os.environ.get('ZIOKT_MAX_REPLICA_BYTES', config.get('max_replica_bytes', 4 * 1024 * 1024 * 1024))), max_cache_bytes=int(os.environ.get('ZIOKT_MAX_CACHE_BYTES', config.get('max_cache_bytes', 128 * 1024 * 1024))), max_peers=int(os.environ.get('ZIOKT_MAX_PEERS', config.get('max_peers', 64))), max_manifest_bytes=int(os.environ.get('ZIOKT_MAX_MANIFEST_BYTES', config.get('max_manifest_bytes', 512 * 1024))))
        from .site_gateway import Sites
        self.sites=Sites(self)
        self._hosting=None
        self._hosting_lock=threading.Lock()
        if transports and config.get('etp_bulk'):
            from .etp import EtpGateway,EtpRecordSocket
            from .etp_bulk import BulkPeer,serve_objects
            bulk=config['etp_bulk']
            if not 2<=len(bulk['nodes'])<=16:raise ValueError('bounded ETP node configuration required')
            for path in bulk['nodes']:
                worker=EtpGateway(bulk['binary'],bulk['digest'],path)
                worker.call('etp.stats',{})
                self.transports.append(worker)
            def record_route(route, *, server=False):
                records = EtpRecordSocket(self.transports[route['node']],route['hops'],
                    bytes.fromhex(route['key']),route['scope'],server=server,max_record=60000)
                if route.get('pq') is not None:
                    from .pq_etp import PQRecords
                    return PQRecords(records,config['network'],route['scope'],route['pq'])
                if bulk.get('compatibility') is not True:
                    raise ValueError('ETP bulk route requires PQ protection or explicit compatibility')
                return records
            fetchers=[]
            for route in bulk.get('clients',[]):
                records=record_route(route)
                fetchers.append(BulkPeer(records).fetch)
            self.store.fetchers=tuple(fetchers)
            for route in bulk.get('sources',[]):
                records=record_route(route,server=True)
                source=Store(config['objects'],config.get('dht_db'))
                thread=threading.Thread(target=serve_objects,args=(records,source,self.transport_stop),daemon=True)
                self.transport_threads.append(thread);thread.start()
        self.lock = threading.Lock()
        self.boron_slots = threading.BoundedSemaphore(4)
        self.boron_zcr = None
        zcr_fields={'boron_zcr_profile','boron_zcr_binary','boron_zcr_sha256'}
        if zcr_fields.intersection(config):
            if not zcr_fields.issubset(config): raise ValueError('incomplete Boron ZCR configuration')
            from .boron_zcr_http import Backend
            self.boron_zcr=Backend(config)
        self.rate_key = os.urandom(32)
        self.rate_key_rotated_at = time.monotonic()
        self.rate_key_ttl_sec = max(60, int(config.get('rate_key_ttl_sec', 3600)))
        self._auth_failures = {}
        self.auth_max_failures = max(3, int(config.get('auth_max_failures', 10)))
        self.default_pin_objects = min(Store.HARD_MAX_PIN_OBJECTS, max(1, int(os.environ.get('ZIOKT_MAX_PIN_OBJECTS', config.get('max_pin_objects', 16384)))))
        self.privacy_padding_bucket = max(0, int(config.get('privacy_padding_bucket', 0)))
        self.privacy_jitter_ms = min(250, max(0, int(config.get('privacy_jitter_ms', 0))))
        with database(config['forum_db']) as db:
            db.execute('CREATE TABLE IF NOT EXISTS gateway_nonces (nonce TEXT PRIMARY KEY, author TEXT, ip TEXT, timestamp INTEGER)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_gateway_nonces_ts ON gateway_nonces(timestamp)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_gateway_nonces_author_ts ON gateway_nonces(author, timestamp)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_gateway_nonces_ip_ts ON gateway_nonces(ip, timestamp)')
            db.execute('CREATE TABLE IF NOT EXISTS gateway_outbox (id TEXT PRIMARY KEY, kind TEXT, topic TEXT, sent INTEGER DEFAULT 0)')
            db.execute('CREATE INDEX IF NOT EXISTS idx_gateway_outbox_sent ON gateway_outbox(sent)')
            columns={r[1] for r in db.execute('PRAGMA table_info(gateway_outbox)')}
            for name,definition in {'attempts':'INTEGER NOT NULL DEFAULT 0','retry_at':'INTEGER NOT NULL DEFAULT 0','last_error':'TEXT'}.items():
                if name not in columns:db.execute('ALTER TABLE gateway_outbox ADD COLUMN '+name+' '+definition)
        self.started_at = time.monotonic()
        self._asset_cache = {}
        self.metrics = {'requests_total': 0, 'requests_rejected': 0, 'asset_cache_hits': 0, 'asset_cache_misses': 0}
        hosting_home, _ = self._hosting_paths()
        if (hosting_home / 'dynamic-hosting.sqlite').is_file():
            self.hosting()


    def site_inventory(self, **query):
        from .site_hub import collect, summarize, validate_query
        validate_query(**query)
        with self._site_inventory_lock:
            now = time.monotonic()
            if self._site_inventory_cache is None or now >= self._site_inventory_cache[0]:
                rows, sources = collect(self)
                self._site_inventory_cache = (time.monotonic() + 2, rows, sources)
            _, rows, sources = self._site_inventory_cache
        return summarize(rows, sources, **query)

    def bundled_dapp(self, target, query, language):
        state = self.config.get('state_root')
        chain = (Path(state) / 'var/lib/corix/networks' / self.config.get('network', 'default')
                 / 'blockchain/chain.db') if state else None
        context = self.dapp.PublicContext(chain, self.config.get('forum_db'), self.config.get('dht_db'))
        return self.dapp.render(target, query, language, context)

    def chain_provenance(self):
        if self.boron_zcr is not None:
            return {'schema':'ziokt.chain-provenance.v1','authority':'zcr-v5-experimental','available':False,'status_endpoint':'/api/gateway/liquidity/status','source_protocol_activation_proved':False}
        from .chain_provenance import snapshot
        try:return snapshot(self.config)
        except (OSError, ValueError, KeyError, __import__('sqlite3').Error):
            return {'schema':'ziokt.chain-provenance.v1','available':False,'source_protocol_activation_proved':False}

    def _hosting_paths(self):
        ac_db = Path(self.config.get('app_center_db') or Path(self.config.get('state_root', Path(self.config['forum_db']).parent)) / 'app-center.sqlite')
        return Path(self.config.get('hosting_home', ac_db.parent)), ac_db

    def zsa_publisher_policy(self):
        config = self.config.get('zsa_security')
        if config is None:
            return None
        if self.config.get('zsa_compatibility') is True:
            raise ValueError('native ZSA and compatibility mode require separate Gateway roots')
        from .pq_zsa import PublisherPolicy
        return PublisherPolicy(self.config['network'], config)

    def app_center(self):
        from .app_center import AppCenter
        return AppCenter(self._hosting_paths()[1], self.config['objects'], self.config['network'],
                         Path(__file__).resolve().parents[2], publisher_policy=self.zsa_publisher_policy(),
                         compatibility=self.config.get('zsa_compatibility') is True)

    def hosting(self):
        with self._hosting_lock:
            if self._hosting is None:
                from .dynamic_hosting import ManagedDynamicHost
                home_dir, ac_db = self._hosting_paths()
                self._hosting = ManagedDynamicHost(home_dir, self.config['objects'], self.config['network'], Path(__file__).resolve().parents[2], app_center_db=ac_db, publisher_policy=self.zsa_publisher_policy(),
                                                  compatibility=self.config.get('zsa_compatibility') is True)
            self._hosting.publisher_policy = self.zsa_publisher_policy()
            return self._hosting

    def close(self):
        if getattr(self,"boron_zcr",None) is not None: self.boron_zcr.close()
        if self.liquid is not None:
            self.liquid.close()
        if self._hosting is not None:
            self._hosting.close(); self._hosting = None
        self.transport_stop.set()
        for thread in self.transport_threads:thread.join(timeout=12)
        for transport in self.transports:transport.close()

    def verify_native_source(self):
        from .config import fingerprint
        if not self.config.get('corix_digest') or fingerprint(Path(self.config['corix']))!=self.config['corix_digest']:
            raise ValueError('native source digest changed; redeploy reviewed gateway')

    def public_chain(self,network):
        if self.boron_zcr is not None and network==self.config['network']:raise ValueError('ZCR is selected, legacy public chain disabled')
        if network==self.config['network']:return self.config['state_root']
        chains=self.config.get('public_chains',{})
        if not isinstance(network,str) or network not in chains or not isinstance(chains[network],str) or not Path(chains[network]).is_absolute():raise ValueError('public chain unavailable')
        return chains[network]

    def public_transaction(self,payload):
        if self.boron_zcr is not None: raise ValueError('use ZCR Liquidity API for native transactions')
        from .public_transactions import validate
        network=payload.get('network');root=self.public_chain(network)
        validate(payload,network);self.verify_native_source()
        result=subprocess.run(['bash', str(ASSETS/'native.sh'),self.config['corix'],root,network,'public-transaction',encoded(payload).decode()],check=True,timeout=60,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        if len(result.stdout)>65536:raise ValueError('public transaction result budget')
        return json.loads(result.stdout)

    def native_text(self,*args):
        self.verify_native_source()
        result=subprocess.run(['bash', str(ASSETS/'native.sh'),self.config['corix'],self.config['state_root'],self.config['network'],*args],check=True,timeout=60,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        if len(result.stdout)>262144:raise ValueError('native result budget')
        return result.stdout.decode('utf-8')

    def native(self, *args):
        self.verify_native_source()
        subprocess.run(['bash', str(ASSETS/'native.sh'), self.config['corix'], self.config['state_root'], self.config['network'], *args],
                       check=True, timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def rate_identity(self, ip):
        # Short-lived rotating pseudonym for abuse control, never store the raw IP.
        now = time.monotonic()
        if now - self.rate_key_rotated_at >= self.rate_key_ttl_sec:
            self.rate_key = os.urandom(32)
            self.rate_key_rotated_at = now
        return hmac.new(self.rate_key,str(ip).encode(),hashlib.sha256).hexdigest()

    def check_auth_lockout(self, ip):
        ident = self.rate_identity(ip)
        now = time.monotonic()
        with self.lock:
            q = self._auth_failures.get(ident)
            if q is None:
                return True
            while q and now - q[0] >= 60:
                q.popleft()
            if not q:
                self._auth_failures.pop(ident, None)
                return True
            return auth_attempts_permitted(len(q), self.auth_max_failures)

    def record_auth_failure(self, ip):
        ident = self.rate_identity(ip)
        now = time.monotonic()
        with self.lock:
            if len(self._auth_failures) > 4096:
                self._auth_failures.clear()
            q = self._auth_failures.setdefault(ident, deque())
            while q and now - q[0] >= 60:
                q.popleft()
            q.append(now)

    def flush(self):
        now=int(time.time())
        with database(self.config['forum_db']) as db:
            db.execute('DELETE FROM gateway_nonces WHERE timestamp<?',(now-600,))
            rows = db.execute('SELECT id,kind,topic,attempts FROM gateway_outbox WHERE sent=0 AND retry_at<=? ORDER BY retry_at,id LIMIT 16',(now,)).fetchall()
        for digest, kind, topic, attempts in rows:
            try:
                self.native('announce', kind, digest, topic)
            except (OSError,ValueError,subprocess.SubprocessError) as exc:
                # Isolate a failed object; it must not starve healthy records.
                delay=min(300,2**min(attempts+1,8))
                with database(self.config['forum_db']) as db:
                    db.execute('UPDATE gateway_outbox SET attempts=MIN(attempts+1,32),retry_at=?,last_error=? WHERE id=?',(now+delay,type(exc).__name__,digest))
                continue
            with database(self.config['forum_db']) as db:
                db.execute('UPDATE gateway_outbox SET sent=1,last_error=NULL WHERE id=?', (digest,))
        with database(self.config['forum_db']) as db:
            db.execute('DELETE FROM gateway_outbox WHERE sent=1 AND id NOT IN (SELECT id FROM gateway_outbox WHERE sent=1 ORDER BY rowid DESC LIMIT 10000)')

    def submit(self, payload, ip):
        import base64
        if not isinstance(payload,dict): raise ValueError('invalid request')
        payload=payload.copy()
        binary='attachment_base64' in payload
        data=payload.pop('attachment_base64',None)
        h,n,g=payload.get('attachment_hash',''),payload.get('attachment_name',''),payload.get('associated_group_id')
        if binary != bool(h): raise ValueError('attachment required or unexpected')
        if binary:
            if not isinstance(data,str): raise ValueError('invalid base64')
            blob=base64.b64decode(data,validate=True)
            if hashlib.sha256(blob).hexdigest()!=h: raise ValueError('attachment digest mismatch')
        author = verify_client(payload, self.config['network'])
        ip = self.rate_identity(ip)
        now = int(time.time())
        content = payload['content'].encode()
        content_hash = hashlib.sha256(content).hexdigest()
        manifest = {**payload, 'version':'3.0', 'author':author, 'content_hash':content_hash,
                    'attachment_hash':h, 'attachment_name':n, 'associated_group_id':g}
        if payload['reply_to']: manifest['topic_id'] = payload['reply_to']
        raw = encoded(manifest)
        digest = hashlib.sha256(raw).hexdigest()
        with self.lock, sqlite3.connect(self.config['forum_db'], timeout=10) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM gateway_nonces WHERE timestamp<?', (now-600,))
            if db.execute('SELECT 1 FROM gateway_nonces WHERE nonce=?', (payload['nonce'],)).fetchone(): raise ValueError('replayed request')
            if db.execute('SELECT 1 FROM gateway_nonces WHERE (author=? OR ip=?) AND timestamp>?', (author,ip,now-300)).fetchone(): raise ValueError('rate limit: one post per five minutes')
            if db.execute('SELECT count(*) FROM gateway_nonces').fetchone()[0] >= 10000: raise ValueError('gateway busy')
            topic = payload['reply_to']
            if topic and not db.execute('SELECT 1 FROM topics WHERE id=?', (topic,)).fetchone(): raise ValueError('unknown topic')
            if topic:
                parent=db.execute('SELECT associated_group_id FROM topics WHERE id=?',(topic,)).fetchone()[0]
                if (parent or None)!=g: raise ValueError('topic group mismatch')
            if g:
                row=db.execute('SELECT permissions FROM acl_state WHERE acl_id=? AND grantee_id=?',(g,author)).fetchone()
                rights=json.loads(row[0]) if row else []
                if not isinstance(rights,list) or not all(isinstance(v,str) for v in rights) or not {'owner','member'}.intersection(rights): raise ValueError('membership required')
            if h: self.store.put(blob)
            self.store.put(content)
            self.store.put(raw)
            # Native forum readers and recovery use the same object and manifest roots.
            objects = Path(self.config['forum_db']).parent/'objects'; objects.mkdir(exist_ok=True)
            manifests = Path(self.config['forum_db']).parent/'manifests'; manifests.mkdir(exist_ok=True)
            if h: (objects/h).write_bytes(blob)
            (objects/content_hash).write_bytes(content)
            (manifests/(digest+'.json')).write_bytes(raw)
            if topic:
                db.execute('INSERT INTO posts(id,topic_id,author,timestamp,signature,content_hash,attachment_hash,attachment_name) VALUES (?,?,?,?,?,?,?,?)',
                           (digest,topic,author,now,payload['signature'],content_hash,h,n))
            else:
                db.execute('INSERT INTO topics(id,title,author,timestamp,signature,content_hash,attachment_hash,attachment_name,associated_group_id) VALUES (?,?,?,?,?,?,?,?,?)',
                           (digest,payload['title'],author,now,payload['signature'],content_hash,h,n,g))
            db.execute('INSERT INTO gateway_nonces VALUES (?,?,?,?)', (payload['nonce'],author,ip,now))
            db.execute('INSERT INTO gateway_outbox(id,kind,topic) VALUES (?,?,?)', (digest,'forum_post' if topic else 'forum_topic',topic))
        return digest


def handler(gateway):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        server_version = 'ziokt'
        sys_version = ''
        def version_string(self): return 'ziokt'
        def setup(self):
            super().setup(); self.connection.settimeout(15)
        def log_message(self, *args): pass  # Authorization and request bodies never enter logs.
        def check_envelope_limits(self):
            uri_len = len(self.path or '')
            hdr_cnt = len(self.headers)
            if not request_envelope_bounded(uri_len, 2048, hdr_cnt, 48):
                self.close_connection = True
                self.send(414 if uri_len > 2048 else 431, {'error': 'request envelope limit exceeded'})
                return False
            return True
        def verify_admin(self, auth):
            ip = self.client_ip()
            if not gateway.check_auth_lockout(ip):
                self.send_response(429)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Retry-After', '60')
                body = encoded({'error': 'too many authentication failures'})
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                if self.command != 'HEAD': self.wfile.write(body)
                return False
            if not auth.isascii() or not hmac.compare_digest(auth, 'Bearer ' + read_token(gateway.config['admin_token'])):
                gateway.record_auth_failure(ip)
                self.send(403, {'error': 'authentication failed'})
                return False
            return True
        def cached_asset(self, target):
            info = target.stat()
            stamp = (info.st_mtime_ns, info.st_ino, info.st_size)
            key = str(target)
            cached = gateway._asset_cache.get(key)
            if cached is not None and cached[0] == stamp:
                gateway.metrics['asset_cache_hits'] += 1
                return cached[1]
            raw = target.read_bytes()
            if len(gateway._asset_cache) >= 256:
                gateway._asset_cache.pop(next(iter(gateway._asset_cache)))
            gateway._asset_cache[key] = (stamp, raw)
            gateway.metrics['asset_cache_misses'] += 1
            return raw
        def send(self, status, data, mime='application/json', *, pad=True):
            gateway.metrics['requests_total'] += 1
            if status >= 400:
                gateway.metrics['requests_rejected'] += 1
            if gateway.privacy_jitter_ms > 0:
                time.sleep(secrets.randbelow(gateway.privacy_jitter_ms + 1) / 1000.0)
            raw = encoded(data) if not isinstance(data, bytes) else data
            if pad and gateway.privacy_padding_bucket > 0 and mime == 'application/json' and isinstance(raw, bytes):
                b = gateway.privacy_padding_bucket
                rem = len(raw) % b
                if rem:
                    raw = raw + b' ' * (b - rem)
            self.send_response(status); self.send_header('Content-Type',mime)
            self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Frame-Options','DENY')
            if mime == 'application/json':
                self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            origin=self.headers.get('Origin')
            if origin in gateway.config.get('gui_origins',[]):
                self.send_header('Access-Control-Allow-Origin',origin);self.send_header('Vary','Origin')
                self.send_header('Access-Control-Allow-Methods','GET, POST, OPTIONS')
                self.send_header('Access-Control-Allow-Headers','Authorization, Content-Type, X-Ziokt-Auth')
            self.end_headers()
            if self.command != 'HEAD':
                try: self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError): self.close_connection = True
        def client_ip(self):
            peer = self.client_address[0]
            trusted = set(gateway.config.get('trusted_proxies', [])) | {'127.0.0.1', '::1'}
            forwarded = self.headers.get('X-Ziokt-Client-IP')
            valid_fwd = bool(forwarded) and len(forwarded) <= 64 and forwarded.isascii() and all(ord(c) >= 33 for c in forwarded)
            return forwarded if trusted_proxy_ip(peer in trusted, valid_fwd) else peer
        def check_gui_origin(self):
            origin=self.headers.get('Origin')
            host=self.headers.get('Host','')
            if origin and origin not in gateway.config.get('gui_origins',[]) and origin!='https://'+host and not (host.startswith(('127.0.0.1:', 'localhost:')) and origin=='http://'+host):
                from .gui_api import GuiError
                raise GuiError(403,'GUI origin rejected')
        def _try_proxy_hosted(self):
            from .dynamic_hosting import parse_app_route, MAX_PROXY_BODY_BYTES
            parts = urlsplit(self.path)
            host_fields = self.headers.get_all('Host', [])
            if len(host_fields) > 1:
                self.send(400, {'error': 'one Host header required'}); return True
            orig_host = host_fields[0] if host_fields else ''
            hostname, _, _ = orig_host.lower().partition(':')
            manager = gateway._hosting
            dedicated_domain = manager.domain_for_host(hostname) if manager else None
            if self.headers.get('X-Ziokt-Vhost-Only') == '1' and not dedicated_domain:
                self.send(404, {'error': 'no hosted app for this public hostname'}); return True

            if not dedicated_domain:
                app_path = parts.path.removeprefix('/gateway')
                app_label = app_path.removeprefix('/app/').split('/', 1)[0]
                if app_path.startswith('/app/') and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', app_label):
                    return False
            try:
                parsed = (dedicated_domain, parts.path or '/') if dedicated_domain else parse_app_route(parts.path)
            except ValueError as exc:
                self.send(400, {'error': str(exc)}); return True
            if parsed is None:
                return False
            domain, subpath = parsed
            body = b''
            lengths = self.headers.get_all('Content-Length', [])
            if self.headers.get_all('Transfer-Encoding', []) or len(lengths)>1 or (lengths and (not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0])>10 or int(lengths[0])>MAX_PROXY_BODY_BYTES)):
                self.close_connection=True; self.send(413, {'error':'invalid request framing'}); return True
            if self.command in ('POST', 'PUT', 'PATCH', 'DELETE'):
                lengths = self.headers.get_all('Content-Length', [])
                if lengths:
                    if len(lengths) != 1 or not lengths[0].isdigit() or int(lengths[0]) > MAX_PROXY_BODY_BYTES:
                        self.close_connection = True; self.send(413, {'error': 'invalid request size'}); return True
                    n = int(lengths[0])
                    if n > 0:
                        body = self.rfile.read(n)
            try:
                status, hdrs, raw = gateway.hosting().proxy_request(
                    domain, self.command, subpath, parts.query,
                    dict(self.headers.items()), body, self.client_ip(), orig_host, dedicated=bool(dedicated_domain),
                )
            except FileNotFoundError as exc:
                self.send(404, {'error': str(exc)}); return True
            except ConnectionError as exc:
                self.send(503, {'error': str(exc)}); return True
            except (ValueError, OSError, http.client.HTTPException) as exc:
                self.send(502, {'error': str(exc)}); return True
            self.send_response(status)
            for k, v in hdrs:
                self.send_header(k, v)
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            if self.command != 'HEAD':
                try: self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError): self.close_connection = True
            return True
        def _try_liquid(self, path):
            from .lithium_http import API, dispatch
            if path != API and not path.startswith(API + "/"):
                return False
            try:
                if gateway.liquid is None:
                    self.close_connection = True
                    self.send(404, {"error": "not found"}, pad=False)
                else:
                    self.connection.settimeout(5)
                    status, result = dispatch(gateway.liquid.store, self, gateway.liquid)
                    self.send(status, result, pad=False)
            except OSError:
                self.close_connection = True
            return True

        def do_PUT(self):
            if not self.check_envelope_limits(): return
            if not self._try_proxy_hosted(): self.send(404, {'error': 'not found'})
        def do_PATCH(self):
            if not self.check_envelope_limits(): return
            if not self._try_proxy_hosted(): self.send(404, {'error': 'not found'})
        def do_DELETE(self):
            if not self.check_envelope_limits(): return
            if not self._try_proxy_hosted(): self.send(404, {'error': 'not found'})
        def do_OPTIONS(self):
            if not self.check_envelope_limits(): return
            from .gui_api import GuiError
            try:
                if self._try_proxy_hosted(): return
                self.check_gui_origin()
                from .boron_http import STATUS, CATALOG, SUBMIT
                from .boron_zcr_http import ROUTES
                if urlsplit(self.path).path not in {'/api/gateway/tools','/api/gateway/tools/call', STATUS, CATALOG, SUBMIT} | (ROUTES if gateway.boron_zcr else set()):return self.send(404,{'error':'not found'})
                self.send(204,b'')
            except GuiError as exc:self.send(exc.status,{'error':str(exc)})
        def _try_lapp(self, path, query, *, writing=False):
            from .lapp_web import API, PAGE, open_app, render
            page = PAGE.fullmatch(path)
            endpoint = API.fullmatch(path)
            if not (page or endpoint):
                return False
            name = (page or endpoint)[1]
            command = endpoint[2] if endpoint else None
            if (name not in gateway.lapp_public or query and not page
                    or writing != (command in ("run", "settle"))
                    or writing and gateway.config.get("lapp_admin_writes", False) is not True):
                if writing:
                    self.close_connection = True
                self.send(404, {"error": "not found"}, pad=False)
                return True
            if writing and not self.verify_admin(self.headers.get("Authorization", "")):
                self.close_connection = True
                return True
            from .lapp import METHODS, fields
            from .lithium_http import read_json_body
            try:
                self.connection.settimeout(5)
                payload = read_json_body(self, 4096) if writing else None
                app, status = open_app(gateway.lapp_public, name)
                if page:
                    params = parse_qs(query, max_num_fields=1, strict_parsing=True, keep_blank_values=True)
                    if params and params.keys() != {"receipt"}:
                        raise ValueError("invalid receipt lookup")
                    request_id = params["receipt"][0] if params else ""
                    receipt = None
                    lookup = ""
                    if params:
                        if not re.fullmatch(r"[a-f0-9]{64}", request_id):
                            lookup = "请输入 64 位小写十六进制请求 ID。"
                        else:
                            try:
                                receipt = app.receipt(request_id)
                            except ProtocolError as exc:
                                if exc.code != "LAPP_RECEIPT":
                                    raise
                                lookup = "此应用暂未收录该回执。"
                    self.send(200, render(status, request_id=request_id, receipt=receipt, lookup=lookup),
                              "text/html; charset=utf-8", pad=False)
                elif writing:
                    fields(payload, METHODS["lapp." + command])
                    request_id = payload.pop("request_id")
                    self.send(200, app.mutate(command, request_id, payload), pad=False)
                elif command:
                    self.send(200, app.receipt(command.split("/")[1]), pad=False)
                else:
                    self.send(200, status, pad=False)
            except (FileNotFoundError, ProtocolError) as exc:
                code = getattr(exc, "code", "NOT_FOUND")
                status = (404 if code in {"NOT_FOUND", "LAPP_UNINSTALLED", "LAPP_RECEIPT"}
                          else 409 if code in {"HEADS_CHANGED", "LAPP_CONFLICT", "LAPP_REPLAY"}
                          else 422)
                self.send(status, {"error": code}, pad=False)
            except ValueError:
                self.close_connection = True
                self.send(400, {"error": "INVALID_LAPP_REQUEST"}, pad=False)
            except (OSError, http.client.HTTPException, sqlite3.Error):
                self.close_connection = True
                self.send(503, {"error": "LAPP_UNAVAILABLE"}, pad=False)
            return True

        def do_HEAD(self): self.do_GET()
        def local_build_fields(self):
            # Preserve local deploy verification without a public fingerprint.
            request_host = self.headers.get('Host', '')
            if (self.client_address[0] not in {'127.0.0.1', '::1'}
                    or not re.fullmatch(r'(?:127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?', request_host)
                    or any(name.lower().startswith(('forwarded', 'x-forwarded-')) for name in self.headers)
                    or not gateway.config.get('admin_token')):
                return {}
            auth = self.headers.get('Authorization', '')
            if not auth.isascii() or not auth.startswith('Bearer '):
                return {}
            try:
                token = read_token(gateway.config['admin_token'])
            except (OSError, ValueError, UnicodeError):
                return {}
            if not token or not hmac.compare_digest(auth, 'Bearer ' + token):
                return {}
            return {'build': gateway.build_info, 'native_entrypoint_digest': gateway.config.get('corix_digest')}

        def do_GET(self):
            if not self.check_envelope_limits(): return
            request = urlsplit(self.path)
            path = request.path
            try:
                if self._try_proxy_hosted() or self._try_liquid(path): return
                from .boron_http import dispatch as boron_dispatch
                if boron_dispatch(self, gateway, request): return
                if path in ("/boron", "/boron/", "/app/liquidity", "/app/liquidity/", "/gateway/app/liquidity"):
                    self.send_response(302)
                    self.send_header("Location", "/gateway-assets/gui/boron-zcr.html")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self._try_lapp(path, request.query): return
                if path in ("/lithium", "/lithium/"):
                    self.send_response(302)
                    self.send_header("Location", "/gateway-assets/gui/lithium.html")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == "/api/gateway/lithium/overview":
                    from .assurance import public_hold
                    hold = public_hold(gateway.config)
                    ledger = gateway.liquid
                    projection = None
                    if ledger is not None:
                        info = ledger.store.status()
                        projection = {"sequence": info["sequence"], "genesis_hash": info["genesis_hash"],
                                      "ledger_id": info["ledger_id"], "sync": ledger.summary()}
                    return self.send(200, {"schema": "ziokt.lithium-overview.v1",
                        "network": gateway.config["network"], "ledger": projection, "apps": sorted(gateway.lapp_public),
                        "consensus_hold": hold["active"] if hold is not None else None}, pad=False)
                if gateway.dapp_enabled:
                    target = gateway.dapp.route(path[len('/gateway'):] if path.startswith('/gateway/app/') else path)
                    if target:
                        status, body = gateway.bundled_dapp(target, request.query, self.headers.get('Accept-Language', ''))
                        return self.send(status, body, 'text/html; charset=utf-8' if status == 200 else 'text/plain; charset=utf-8')
                if path in ('/site-hub', '/site-hub/'):
                    self.send_response(302)
                    self.send_header('Location', '/gateway-assets/gui/site.html')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if path == '/api/gateway/site-hub':
                    try:
                        if len(request.query) > 1024:
                            raise ValueError('site inventory query budget')
                        args = parse_qs(request.query, max_num_fields=5, keep_blank_values=True)
                        if set(args) - {'query', 'state', 'kind', 'limit', 'offset'} or any(len(v) != 1 for v in args.values()):
                            raise ValueError('invalid site inventory query')
                        values = {key: (int(value[0]) if key in ('limit', 'offset') else value[0])
                                  for key, value in args.items()}
                        result = gateway.site_inventory(**values)
                    except ValueError:
                        return self.send(400, {'error': 'invalid site inventory query'})
                    return self.send(200, result)
                if path == '/api/gateway/pq-status':
                    if not self.verify_admin(self.headers.get('Authorization', '')):
                        return
                    try:
                        local = gateway.zsa_publisher_policy()
                        zsa = {'mode': 'compatibility' if gateway.config.get('zsa_compatibility') is True
                               else 'bundled-only'}
                        if local:
                            policy, revoked = local.store.current()
                            zsa = {'mode': 'native', 'profile': policy.profile, 'epoch': policy.epoch,
                                   'revoked_count': len(revoked), 'publisher_grants': sum(map(len, local.grants.values()))}
                        return self.send(200, {'schema': 'ziokt.runtime-pq-status.v1', 'zsa': zsa,
                            'authority': 'zcr-adapter-selected' if gateway.boron_zcr else 'not-confirmed',
                            'mail': gateway.pq_mail.policy.status() if gateway.pq_mail else {'mode':'unconfigured'},
                            'observations': gateway.pq_observer.snapshot() if gateway.pq_observer else None,
                            'authority_migrations': gateway.boron_zcr.query({})['migration_count']
                                if gateway.boron_zcr else None,
                            'external_tls_ssh': 'unmeasured'})
                    except (ValueError, OSError, sqlite3.Error) as exc:
                        return self.send(503, {'error': str(exc)})
                if path == '/api/app-center/bundled':
                    from .builtin_zsa import catalog
                    return self.send(200, {'schema': 'ziokt.bundled-zsa.v1', 'apps': catalog()})
                if path.startswith('/site/'):
                    if gateway.config.get('site_publications_public', False) is not True:
                        return self.send(404, {'error': 'not found'})
                    from .site_hub import public_static
                    try:
                        status, headers, body = public_static(gateway, path)
                    except FileNotFoundError:
                        return self.send(404, {'error': 'publication not found'})
                    self.send_response(status)
                    for key, value in headers.items():
                        self.send_header(key, value)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    if self.command != 'HEAD':
                        self.wfile.write(body)
                    return
                if path == '/api/hosting/apps':
                    if not self.verify_admin(self.headers.get('Authorization','')): return
                    return self.send(200, {'schema':'ziokt.dynamic-hosting-list.v1','network':gateway.config['network'],'apps':gateway.hosting().list_apps()})
                if path == '/api/app-center/status':
                    if not self.verify_admin(self.headers.get('Authorization','')): return
                    from .app_center import AppCenter
                    ac = gateway.app_center()
                    try:
                        return self.send(200, {'schema':'ziokt.app-center-status.v1','network':ac.network,'core_body':ac.core_status(),'apps':ac.list_apps(),'installed':ac.list_installed(),'history':ac.list_history()})
                    finally: ac.close()
                if path == '/api/app-center/catalog':
                    from .app_center import AppCenter
                    ac = gateway.app_center()
                    from .builtin_zsa import catalog
                    try:
                        return self.send(200, {'schema':'ziokt.app-center-catalog.v1','network':ac.network,
                                               'entries':ac.export_catalog(),'bundled':catalog()})
                    finally: ac.close()
                if path.startswith('/api/app-center/artifact/'):
                    art_dig = path.removeprefix('/api/app-center/artifact/')
                    if not digest_ok(art_dig): return self.send(400, {'error': 'invalid digest'})
                    from .app_center import AppCenter
                    ac = gateway.app_center()
                    try:
                        if not ac.has_catalog_artifact(art_dig):
                            return self.send(404, {'error': 'app artifact not found in catalog'})
                        raw = ac.get_artifact(art_dig)
                    finally: ac.close()
                    self.send_response(200); self.send_header('Content-Type', 'application/octet-stream'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Content-Length', str(len(raw))); self.end_headers()
                    if self.command != 'HEAD': self.wfile.write(raw)
                    return
                if path == '/api/gateway/sites':return self.send(200,gateway.sites.catalog())
                if gateway.sites.parse(path) is not None:
                    if len(path.removeprefix('/gateway').split('/'))==3:
                        self.send_response(308);self.send_header('Location',path+'/');self.send_header('Content-Length','0');self.end_headers();return
                    try:result=gateway.sites.resolve(path)
                    except ProtocolError as exc:
                        return self.send(403 if exc.code=='SITE_PRIVATE' else 404 if exc.code in {'NAME_NOT_FOUND','SITE_RESOLVER_UNAVAILABLE'} else 422,{'error':exc.code})
                    except FileNotFoundError:return self.send(404,{'error':'site file unavailable'})
                    status,headers,body=result
                    self.send_response(status)
                    for key,value in headers.items():self.send_header(key,value)
                    self.send_header('Content-Length',str(len(body)));self.end_headers()
                    if self.command!='HEAD':self.wfile.write(body)
                    return
                if path == '/api/gateway/tools':
                    self.check_gui_origin()
                    from .gui_api import dispatch
                    return self.send(200, dispatch(gateway, self.headers.get('Authorization')))
                if path == '/api/gateway/public-address':
                    observation = gateway.public_address.observe()
                    return self.send(200 if observation['ok'] else 503, observation)
                if path == '/api/gateway/health':
                    with database(gateway.config['forum_db']) as db:
                        db.execute('SELECT 1').fetchone()
                    result = {'ok': True, 'schema': 'ziokt.gateway-health.v1', 'network': gateway.config['network'],
                              'uptime_sec': round(time.monotonic() - gateway.started_at, 3)}
                    if gateway.liquid is not None:
                        result['liquid'] = {'ledger_id': gateway.liquid.store.manifest.ledger_id,
                                            'path': '/v1/liquid/status', 'sync': gateway.liquid.summary()}
                    return self.send(200, result)
                if path == '/api/gateway/liquid/peers' and gateway.liquid is not None:
                    if not self.verify_admin(self.headers.get('Authorization', '')): return
                    return self.send(200, gateway.liquid.detail())
                if path == '/api/gateway/metrics':
                    auth = self.headers.get('Authorization','')
                    if not self.verify_admin(auth): return
                    with database(gateway.config['forum_db']) as db:
                        pending = db.execute('SELECT count(*) FROM gateway_outbox WHERE sent=0').fetchone()[0]
                    return self.send(200, {'schema':'ziokt.gateway-metrics.v1','network':gateway.config['network'],'uptime_sec':round(time.monotonic()-gateway.started_at,3),'pending_announcements':pending,'persist_remote':gateway.store.persist_remote,'replica_persisted_count':gateway.store.replica_persisted_count,'replica_persisted_bytes':gateway.store.replica_persisted_bytes,**gateway.metrics})
                if path == '/api/gateway/status':
                    from .assurance import snapshot as assurance_snapshot, public_hold
                    with database(gateway.config['forum_db']) as db:
                        pending = db.execute('SELECT count(*) FROM gateway_outbox WHERE sent=0').fetchone()[0]
                    return self.send(200, {'schema':'ziokt.gateway.v1','network':gateway.config['network'],'write':'client-ed25519-or-admin','pending_announcements':pending,**self.local_build_fields(),'service_endpoints':gateway.service_endpoints,'assurance':assurance_snapshot(public_hold(gateway.config)), 'chain_provenance':gateway.chain_provenance()})
                if path == '/api/gateway/registrations':
                    from .registry import Registry
                    return self.send(200,Registry(gateway.config['registry_db'],gateway.config['network']).list())
                if path.startswith('/chunk/'):
                    digest = path.removeprefix('/chunk/')
                    if not digest_ok(digest): return self.send(400, {'error': 'invalid digest'})
                    etag = '"' + digest + '"'
                    if self.headers.get('If-None-Match') == etag and gateway.store.has_verified(digest):
                        self.send_response(304); self.send_header('ETag', etag); self.send_header('Cache-Control', 'public, max-age=31536000, immutable'); self.send_header('Content-Length', '0'); self.end_headers(); return
                    raw = gateway.store.get(digest)
                    self.send_response(200); self.send_header('Content-Type', 'application/octet-stream'); self.send_header('ETag', etag); self.send_header('Cache-Control', 'public, max-age=31536000, immutable'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw); return
                if path.startswith('/stream/'):

                    digest = path.removeprefix('/stream/')
                    manifest = gateway.store.manifest(digest)
                    size = manifest['size']
                    etag = '"'+digest+'"'
                    if self.headers.get('If-None-Match') == etag:
                        self.send_response(304); self.send_header('Content-Length','0'); self.end_headers(); return
                    requested = self.headers.get('Range')
                    if self.headers.get('If-Range',etag) != etag: requested = None
                    try: start, end = byte_range(requested,size)
                    except ValueError:
                        self.send_response(416); self.send_header('Content-Range',f'bytes */{size}'); self.send_header('Content-Length','0'); self.end_headers(); return
                    iterator = gateway.store.stream(manifest,start,end)
                    # Fail missing/corrupt first object before sending successful headers.
                    first = next(iterator, b'') if self.command != 'HEAD' else b''
                    self.send_response(206 if requested else 200)
                    self.send_header('Content-Type','application/octet-stream')
                    self.send_header('Content-Length',str(max(0,end-start+1)))
                    self.send_header('Accept-Ranges','bytes'); self.send_header('ETag',etag)
                    if requested: self.send_header('Content-Range',f'bytes {start}-{end}/{size}')
                    self.end_headers()
                    try:
                        if self.command != 'HEAD':
                            self.wfile.write(first)
                            for data in iterator: self.wfile.write(data)
                    except (OSError, ValueError): self.close_connection = True
                    finally: iterator.close()
                    return
                if path.startswith('/gateway-assets/'):
                    name = path.removeprefix('/gateway-assets/')
                    if name == 'default-portal.html':
                        return self.send(200, self.cached_asset(ASSETS / 'default_portal/index.html'), 'text/html; charset=utf-8')
                    if name.startswith('gui/'):
                        gui_sub = name.removeprefix('gui/')
                        if '..' in gui_sub or Path(gui_sub).is_absolute(): return self.send(404,{'error':'not found'})
                        target_file = (ASSETS / 'gui' / gui_sub).resolve()
                        gui_root = (ASSETS / 'gui').resolve()
                        if not target_file.is_relative_to(gui_root) or not target_file.is_file():
                            return self.send(404,{'error':'not found'})
                        if name.endswith('.tar.gz') or name.endswith('.gz'): ctype = 'application/gzip'
                        elif name.endswith('.zip'): ctype = 'application/zip'
                        elif name.endswith('.apk') or name.endswith('.msi') or name.endswith('.dmg'): ctype = 'application/octet-stream'
                        elif name.endswith('.html'): ctype = 'text/html; charset=utf-8'
                        elif name.endswith('.json'): ctype = 'application/json'
                        elif name.endswith('.css'): ctype = 'text/css; charset=utf-8'
                        elif name.endswith('.svg'): ctype = 'image/svg+xml'
                        elif name.endswith('.png'): ctype = 'image/png'
                        else: ctype = 'text/javascript; charset=utf-8'
                        return self.send(200, self.cached_asset(target_file), ctype)
                    if name not in ('gateway.js','i18n.json','media.js','mcp-console.js','oauth-callback.html','oauth-callback.js','registry.html','registry.js'): return self.send(404,{'error':'not found'})
                    return self.send(200,self.cached_asset(ASSETS/name),'application/json' if name.endswith('.json') else 'text/html; charset=utf-8' if name.endswith('.html') else 'text/javascript; charset=utf-8')
                return self.send(404,{'error':'not found'})
            except ProtocolError as exc:self.send(422,{'error':exc.code})
            except sqlite3.Error:self.send(503,{'error':'node registry unavailable'})
            except (ValueError, FileNotFoundError) as exc:
                from .gui_api import GuiError
                self.send(exc.status if isinstance(exc,GuiError) else 404,{'error':str(exc) if isinstance(exc,GuiError) else 'object unavailable'})
        def _publish_liquid_cent(self):
            if gateway.liquid is None or not gateway.liquid.cent:
                self.close_connection = True
                self.send(404, {"error": "not found"})
                return
            if not self.verify_admin(self.headers.get("Authorization", "")):
                self.close_connection = True
                return
            from .lithium_zsa import publish_cent
            from .lithium_http import read_json_body
            try:
                self.connection.settimeout(5)
                payload = read_json_body(self, 4096)
                result = publish_cent(gateway.liquid, gateway.hosting(), payload)
            except ProtocolError as exc:
                status = {"NOT_FOUND": 404, "HEADS_CHANGED": 409, "CENT_UNAVAILABLE": 502}.get(exc.code, 422)
                self.send(status, {"error": exc.code}, pad=False)
            except ValueError:
                self.close_connection = True
                self.send(400, {"error": "INVALID_CENT_PUBLICATION"}, pad=False)
            except (OSError, http.client.HTTPException, sqlite3.Error):
                self.close_connection = True
                self.send(503, {"error": "CENT_PUBLICATION_UNAVAILABLE"}, pad=False)
            else:
                self.send(201 if result["inserted"] else 200, result, pad=False)

        def do_POST(self):
            if not self.check_envelope_limits(): return
            if self._try_proxy_hosted(): return
            from .boron_http import dispatch as boron_dispatch
            if boron_dispatch(self, gateway, urlsplit(self.path)): return
            request = urlsplit(self.path)
            path = request.path
            if self._try_liquid(path) or self._try_lapp(path, request.query, writing=True): return
            if path == '/api/gateway/liquid/cent':
                return self._publish_liquid_cent()
            hosting_posts = ('/api/hosting/deploy','/api/hosting/start','/api/hosting/stop','/api/hosting/undeploy')
            if path == '/api/mail/pq/v1/deliver':
                if gateway.pq_mail is None:
                    return self.send(404,{'error':'not found'})
                if not self.verify_admin(self.headers.get('Authorization', '')):
                    self.close_connection = True
                    return
                from .pq_mail import MAX_MAIL
                try:
                    size = self.headers.get_all('Content-Length',[])
                    limit = MAX_MAIL*2+32768
                    if (len(size) != 1 or not size[0].isascii() or not size[0].isdigit()
                            or len(size[0]) > 8 or not 0 < int(size[0]) <= limit
                            or self.headers.get('Transfer-Encoding')
                            or self.headers.get_content_type() != 'application/json'):
                        self.close_connection = True
                        return self.send(413,{'error':'invalid mail envelope length'})
                    self.connection.settimeout(10)
                    envelope = strict_json(self.rfile.read(int(size[0])),limit,string_limit=MAX_MAIL*2+32)
                    return self.send(202,gateway.pq_mail.accept(envelope),pad=False)
                except (ValueError, TypeError, KeyError, OSError, sqlite3.Error):
                    self.close_connection = True
                    return self.send(400,{'error':'native mail envelope rejected'},pad=False)
            app_center_posts = ('/api/app-center/publish','/api/app-center/import-local','/api/app-center/install','/api/app-center/upgrade','/api/app-center/rollback','/api/app-center/uninstall','/api/app-center/sync-peer')
            if path not in ('/api/gateway/forum','/api/gateway/registrations','/api/gateway/registrations/decide','/api/gateway/tools/call','/api/gateway/transactions','/api/gateway/pin',*app_center_posts,*hosting_posts):return self.send(404,{'error':'not found'})
            auth = self.headers.get('Authorization', '')
            if path in (*hosting_posts, *app_center_posts) and not self.verify_admin(auth):
                self.close_connection = True
                return
            try:
                lengths = self.headers.get_all('Content-Length',[])
                max_post_bytes = int(gateway.config.get('forum_request_bytes',33554432)) if path=='/api/gateway/forum' else 32*1024*1024 if path == '/api/hosting/deploy' else 100000
                if path in ('/api/app-center/publish','/api/app-center/import-local','/api/app-center/upgrade'):
                    from .app_center import MAX_ARTIFACT_JSON
                    max_post_bytes = MAX_ARTIFACT_JSON
                if len(lengths)!=1 or not lengths[0].isdigit() or not 0<int(lengths[0])<=max_post_bytes or self.headers.get('Transfer-Encoding'):
                    self.close_connection=True; return self.send(413,{'error':'invalid request size'})
                if self.headers.get_content_type() != 'application/json': raise ValueError('JSON required')
                body_size = int(lengths[0])
                payload = json.loads(self.rfile.read(body_size), object_pairs_hook=unique)
                if not bounded_json_object(isinstance(payload,dict), body_size, max_post_bytes):
                    self.close_connection=True;return self.send(400,{'error':'JSON object required'})
                if path in hosting_posts:
                    import base64 as _b64
                    try:
                        host_mgr = gateway.hosting()
                        if path == '/api/hosting/deploy':
                            app_id = payload.get('app_id')
                            version = payload.get('version')
                            entrypoint = payload.get('entrypoint')
                            health_path = payload.get('health_path')
                            artifact_path = payload.get('artifact_path')
                            if payload.get('bundled') is True:
                                from .builtin_zsa import APP_ID, VERSION, artifact, catalog
                                if {'artifact_b64', 'artifact_path'} & payload.keys():
                                    raise ValueError('bundled and external artifacts are mutually exclusive')
                                app_id, version = app_id or APP_ID, version or VERSION
                                art_bytes = artifact(app_id, version)
                                entry = catalog()[0]
                                entrypoint, health_path = entry['entrypoint'], entry['health_path']
                            else:
                                art_b64 = payload.get('artifact_b64')
                                art_bytes = _b64.b64decode(art_b64, validate=True) if art_b64 else None
                            result = host_mgr.deploy(
                                payload['domain'], app_id, version,
                                artifact_bytes=art_bytes, artifact_path=artifact_path, entrypoint=entrypoint,
                                extra_config=payload.get('extra_config'), public_host=payload.get('public_host'),
                                health_path=health_path, auto_start=bool(payload.get('auto_start', True)),
                            )
                        elif path == '/api/hosting/start':
                            result = host_mgr.start(payload['domain'])
                        elif path == '/api/hosting/stop':
                            result = host_mgr.stop(payload['domain'])
                        else:
                            result = host_mgr.undeploy(payload['domain'], remove_data=bool(payload.get('remove_data', False)))
                        with gateway._site_inventory_lock:
                            gateway._site_inventory_cache = None
                        return self.send(200, result)
                    except (ValueError, KeyError, RuntimeError) as exc:
                        return self.send(400, {'error': str(exc)})
                if path in app_center_posts:
                    import base64, tempfile
                    from .app_center import AppCenter
                    ac = gateway.app_center()
                    try:
                        if path == '/api/app-center/publish':
                            raw = base64.b64decode(payload['artifact_b64'], validate=True)
                            return self.send(200, ac.publish(payload['envelope'], raw))
                        if path == '/api/app-center/import-local':
                            art_path = payload.get('artifact_path')
                            art_b64 = payload.get('artifact_b64')
                            if art_b64:
                                raw_art = base64.b64decode(art_b64, validate=True)
                                with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tf:
                                    tf.write(raw_art); tmp_art = tf.name
                                try:
                                    res = ac.import_local_package(tmp_art, app_id=payload['app_id'], version=payload['version'], target_dir=payload['target_dir'], explicit_config=payload['explicit_config'])
                                finally:
                                    try: os.unlink(tmp_art)
                                    except OSError: pass
                                return self.send(200, res)
                            return self.send(200, ac.import_local_package(art_path, app_id=payload['app_id'], version=payload['version'], target_dir=payload['target_dir'], explicit_config=payload['explicit_config']))
                        if path == '/api/app-center/install':
                            return self.send(200, ac.install(payload['app_id'], payload['version'], target_dir=payload['target_dir'], explicit_config=payload['explicit_config']))
                        if path == '/api/app-center/upgrade':
                            art_b64 = payload.get('artifact_b64')
                            if art_b64:
                                raw_art = base64.b64decode(art_b64, validate=True)
                                with tempfile.NamedTemporaryFile(suffix='.zip', delete=False) as tf:
                                    tf.write(raw_art); tmp_art = tf.name
                                try:
                                    res = ac.upgrade(payload['app_id'], payload['version'], artifact_path=tmp_art, explicit_config=payload.get('explicit_config'))
                                finally:
                                    try: os.unlink(tmp_art)
                                    except OSError: pass
                                return self.send(200, res)
                            return self.send(200, ac.upgrade(payload['app_id'], payload['version'], artifact_path=payload.get('artifact_path'), explicit_config=payload.get('explicit_config')))
                        if path == '/api/app-center/rollback':
                            return self.send(200, ac.rollback(payload['app_id'], target_version=payload.get('version')))
                        if path == '/api/app-center/uninstall':
                            return self.send(200, ac.uninstall(payload['app_id'], remove_files=bool(payload.get('remove_files', False))))
                        if path == '/api/app-center/sync-peer':
                            return self.send(200, ac.sync_from_peer_http(payload['peer_url'], bearer_token=str(payload.get('token', ''))))
                    except (ValueError, KeyError, OSError, RuntimeError) as exc:
                        return self.send(400, {'error': str(exc)})
                    finally:
                        ac.close()
                if path == '/api/gateway/transactions':
                    if gateway.boron_zcr is not None: return self.send(409,{'error':'ZCR_AUTHORITY_SELECTED','endpoint':'/api/gateway/liquidity/transactions'})
                    self.check_gui_origin()
                    from .public_transactions import validate
                    network=payload.get('network');gateway.public_chain(network)
                    tx,digest=validate(payload,network)
                    with gateway.lock,database(gateway.config['forum_db']) as db:
                        now=int(time.time());author='public:'+hashlib.sha256(tx['public_key'].encode()).hexdigest()
                        ip=gateway.rate_identity(self.client_ip())
                        db.execute('DELETE FROM gateway_nonces WHERE timestamp<?',(now-600,))
                        if not db.execute('SELECT 1 FROM gateway_nonces WHERE nonce=?',(digest,)).fetchone():
                            if db.execute('SELECT count(*) FROM gateway_nonces WHERE (author=? OR ip=?) AND timestamp>?',(author,ip,now-60)).fetchone()[0]>=60:raise ValueError('request rate')
                            db.execute('INSERT INTO gateway_nonces VALUES(?,?,?,?)',(digest,author,ip,now))
                    return self.send(200,gateway.public_transaction(payload))
                if path == '/api/gateway/pin':
                    if not self.verify_admin(auth): return
                    if not set(payload).issubset({'digest', 'max_objects'}) or not digest_ok(payload.get('digest')):
                        return self.send(400, {'error':'valid 64-hex manifest digest required'})
                    raw_max = payload.get('max_objects', gateway.default_pin_objects)
                    if type(raw_max) is not int or raw_max < 1:
                        return self.send(400, {'error':'positive integer max_objects required'})
                    return self.send(200, gateway.store.pin_manifest(payload['digest'], max_objects=raw_max))
                if path == '/api/gateway/tools/call':
                    self.check_gui_origin()
                    from .gui_api import dispatch
                    return self.send(200,dispatch(gateway,auth,payload))
                if path.startswith('/api/gateway/registrations'):
                    from .registry import Registry
                    registry=Registry(gateway.config['registry_db'],gateway.config['network'])
                    if auth:
                        if not hmac.compare_digest(auth,'Bearer '+read_token(gateway.config['admin_token'])):return self.send(403,{'error':'authentication failed'})
                        if path.endswith('/decide'):
                            if gateway.boron_zcr is not None: return self.send(409,{'error':'LEGACY_NATIVE_GOVERNANCE_DISABLED'})
                            if not isinstance(payload,dict) or set(payload)!={'registration_id','digest','decision','confirm'} or payload['confirm'] is not True:raise ValueError('exact confirmed decision required')
                            return self.send(200,registry.decide('node-owner',payload['registration_id'],payload['digest'],payload['decision'],gateway.native_text))
                        return self.send(201,registry.submit('node-owner',payload))
                    if path.endswith('/decide'):return self.send(403,{'error':'owner approval required'})
                    fields={'schema','network','entry','public_key','timestamp','nonce','signature'}
                    if not isinstance(payload,dict) or set(payload)!=fields or payload['schema']!='ziokt.registry.v1' or payload['network']!=gateway.config['network']:raise ValueError('invalid signed request')
                    if type(payload['timestamp']) is not int or abs(int(time.time())-payload['timestamp'])>300:raise ValueError('expired request')
                    if not digest_ok(payload['nonce']) or not digest_ok(payload['public_key']) or not isinstance(payload['signature'],str) or len(payload['signature'])!=128:raise ValueError('invalid signer')
                    unsigned={k:v for k,v in payload.items() if k!='signature'}
                    Ed25519PublicKey.from_public_bytes(bytes.fromhex(payload['public_key'])).verify(bytes.fromhex(payload['signature']),encoded(unsigned))
                    registry.validate(payload['entry'])
                    author=hashlib.sha256(bytes.fromhex(payload['public_key'])).hexdigest()
                    nonce_val = payload.get('nonce')
                    if not isinstance(nonce_val, str) or not re.fullmatch('[a-f0-9]{16,128}', nonce_val):
                        raise ValueError('valid hex nonce required')
                    with database(gateway.config['forum_db']) as db:
                        now=int(time.time());db.execute('DELETE FROM gateway_nonces WHERE timestamp<?',(now-600,))
                        ip=gateway.rate_identity(self.client_ip())
                        if db.execute('SELECT count(*) FROM gateway_nonces WHERE (author=? OR ip=?) AND timestamp>?',(author,ip,now-300)).fetchone()[0]>=10:raise ValueError('rate limit')
                        db.execute('INSERT INTO gateway_nonces VALUES (?,?,?,?)',(nonce_val,author,ip,now))
                    return self.send(201,registry.submit(author,payload['entry']))
                # Every browser poster proves its own identity. Administrator
                # authentication never borrows the node's signing identity.
                digest = gateway.submit(payload,self.client_ip())
                return self.send(201,{'id':digest,'identity':'client','announcement':'queued'})
            except Exception as exc:
                from .gui_api import GuiError
                from .mcp import McpError
                if isinstance(exc,GuiError):return self.send(exc.status,{'error':str(exc)})
                if isinstance(exc,McpError):return self.send(exc.status,{'error':exc.message})
                if path=='/api/gateway/tools/call' and isinstance(exc,ValueError):return self.send(400,{'error':'Tool arguments or idempotency key rejected'})
                from cryptography.exceptions import InvalidSignature
                if isinstance(exc,(ValueError,InvalidSignature,sqlite3.IntegrityError)):
                    return self.send(403,{'error':'write rejected: signature, replay, rate or content invalid'})
                return self.send(503,{'error':'native publication unavailable'})
    return Handler


def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('duplicate field')
        result[key]=value
    return result


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32
    def __init__(self,*args,**kwargs):
        if args and ':' in args[0][0]:self.address_family=socket.AF_INET6
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(*args,**kwargs)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False): self.shutdown_request(request); return
        try: super().process_request(request,address)
        except BaseException: self.slots.release(); raise
    def process_request_thread(self,*args):
        try: super().process_request_thread(*args)
        finally: self.slots.release()


def serve(config):
    gateway=Gateway(config,transports=True)
    stop=threading.Event();dns_servers=[];dns_threads=[];server=None
    def relay():
        while not stop.is_set():
            try:gateway.flush()
            except (OSError,subprocess.SubprocessError,sqlite3.Error):pass
            stop.wait(10)
    worker=threading.Thread(target=relay,daemon=True);worker.start()
    try:
        if config.get('dns_config'):
            from .dns_server import load as load_dns,servers as open_dns
            dns_config,networks=load_dns(config['dns_config'])
            dns_servers=open_dns(networks,host=dns_config['listen'],port=dns_config.get('port',5353),doh_port=dns_config.get('doh_port',8188),dot_port=dns_config.get('dot_port'),doq_port=dns_config.get('doq_port'),doh3_port=dns_config.get('doh3_port'),tls_cert=dns_config.get('tls_cert'),tls_key=dns_config.get('tls_key'))
            for listener in dns_servers:
                thread=threading.Thread(target=listener.serve_forever,daemon=True);thread.start();dns_threads.append(thread)
        from .endpoint_config import local_listener
        server=Server((local_listener(config.get('listen','127.0.0.1')),config.get('port',8185)),handler(gateway))
        if gateway.liquid is not None:
            gateway.liquid.start()
        server.serve_forever()
    finally:
        stop.set()
        if server is not None:server.server_close()
        for listener in dns_servers:
            if hasattr(listener,'shutdown'):
                try:listener.shutdown()
                except Exception:pass
            listener.server_close()
        for thread in dns_threads:thread.join(2)
        worker.join(2);gateway.close()


class GatewayServer(http.server.ThreadingHTTPServer):
    """Bounded-concurrency HTTP server resistant to connection/FD exhaustion."""
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, *, max_connections=64):
        self._conn_slots = threading.BoundedSemaphore(max(1, int(max_connections)))
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request, client_address):
        if not self._conn_slots.acquire(blocking=False):
            try:
                request.sendall(b'HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_slots.release()
