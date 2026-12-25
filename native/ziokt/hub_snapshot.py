"""Short-lived, account-bound inventories exported by trusted native adapters."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import re
import time
from pathlib import Path

from .protocol import secure_read, strict_json
from .security import verify

DOMAIN = 'Ziokt/hub-native-snapshot/v1'
ALIAS = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
KEY = re.compile(r'[a-f0-9]{64}\Z')
MAX_BYTES = capacity("HUB_SNAPSHOT_MAX_BYTES", 384 * 1024)
MAX_ROWS = capacity("HUB_SNAPSHOT_MAX_ROWS", 1000)


def read(grant, *, hub, owner, alias, system, now=None):
    if not isinstance(grant, dict) or set(grant) not in ({'path', 'public_key'}, {'liquid', 'public_key'}):
        raise PermissionError('explicit snapshot delegation required')
    key = grant['public_key']
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise ValueError('explicit Hub exporter key required')
    if 'liquid' in grant:
        from .lithium_integration import read_hub
        envelope = read_hub(grant['liquid'], MAX_BYTES)
    else:
        path = Path(grant['path'])
        if not path.is_absolute():
            raise ValueError('fixed private snapshot path required')
        envelope = strict_json(secure_read(path, MAX_BYTES), MAX_BYTES, string_limit=8192)
    return validate_envelope(envelope, key, hub=hub, owner=owner, alias=alias, system=system, now=now)


def validate_envelope(envelope, key, *, hub, owner, alias, system, now=None):
    value = verify(envelope, key, DOMAIN, maximum=MAX_BYTES)
    now = int(time.time()) if now is None else now
    if (not isinstance(value, dict)
            or set(value) != {'hub', 'owner', 'alias', 'system', 'issued', 'expires', 'complete', 'items'}
            or (value['hub'], value['owner'], value['alias'], value['system']) != (hub, owner, alias, system)
            or not all(isinstance(value[k], str) and value[k] for k in ('hub', 'owner', 'alias', 'system'))
            or type(value['issued']) is not int or type(value['expires']) is not int
            or not now - 300 <= value['issued'] <= now + 5
            or not now < value['expires'] <= value['issued'] + 300
            or type(value['complete']) is not bool
            or not isinstance(value['items'], list) or len(value['items']) > MAX_ROWS):
        raise ValueError('snapshot binding, freshness or size rejected')
    return {'items': value['items'], 'complete': value['complete']}


def social_rows(result):
    """Exporters attest the snapshot only. Authors still need native proofs."""
    rows = []
    for row in result['items']:
        if (not isinstance(row, dict) or not {'id'} <= set(row)
                or set(row) - {'id', 'title', 'text', 'author', 'timestamp', 'deleted'}
                or any(not isinstance(row[k], str) or len(row[k]) > limit
                       for k, limit in {'id':512,'title':512,'text':8192,'author':512}.items() if k in row)
                or ('timestamp' in row and type(row['timestamp']) is not int)
                or ('deleted' in row and type(row['deleted']) is not bool)):
            raise ValueError('invalid social snapshot summary')
        rows.append(row)
    return {**result, 'items': rows}


def main(argv=None):
    """Sign an already ACL-filtered native export for one account and alias."""
    import argparse
    import sys
    from .package_storage import atomic_write
    from .protocol import encoded
    from .security import sign

    parser = argparse.ArgumentParser(prog='python -m ziokt.hub_snapshot')
    parser.add_argument('hub', choices=('social','bin','site','package'))
    parser.add_argument('owner')
    parser.add_argument('alias')
    parser.add_argument('system')
    parser.add_argument('--key', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--ttl', type=int, default=180)
    parser.add_argument('--complete', action='store_true')
    args = parser.parse_args(argv)
    if not ALIAS.fullmatch(args.alias) or not 1<=args.ttl<=300:
        parser.error('bounded snapshot alias/TTL required')
    if args.hub=='social':
        from .social_catalog import SYSTEMS
    elif args.hub=='bin':
        from .bin_hub import SYSTEMS, normalize
    elif args.hub=='package':
        from .package_hub import SYSTEMS, normalize
    else:
        from .site_hub import SITE_TYPES as SYSTEMS, snapshot_rows
    if args.system not in SYSTEMS:
        parser.error('unknown Hub system')
    rows = strict_json(sys.stdin.buffer.read(MAX_BYTES+1),MAX_BYTES)
    if not isinstance(rows,list) or len(rows)>MAX_ROWS:
        parser.error('bounded JSON array required')
    if args.hub=='social':
        social_rows({'items':rows})
    elif args.hub in {'bin','package'}:
        for row in rows:
            normalize(row)
    else:
        snapshot_rows({'items': rows}, args.alias, args.system)
    now = int(time.time())
    payload = {'hub':args.hub,'owner':args.owner,'alias':args.alias,'system':args.system,
               'issued':now,'expires':now+args.ttl,'complete':args.complete,'items':rows}
    envelope = sign(payload,secure_read(args.key,32),DOMAIN)
    raw = encoded(envelope)
    if len(raw)>MAX_BYTES:
        parser.error('signed snapshot exceeds byte budget')
    atomic_write(args.output,raw)
    print(envelope['public_key'])


if __name__=='__main__':
    main()
