"""Local inter-regional snapshot, replica and exit-settlement commands."""
from contextlib import closing
from pathlib import Path
import sqlite3

from .federated_declaration import DeclarationRegistry
from .federation_bundle import MAX_BUNDLE_BYTES, parse_bundle
from .inter_community_federation import InterCommunityFederationEngine
from .protocol import ProtocolError, encoded, secure_read, strict_json


def register(sub):
    command = sub.add_parser('federation', help='work with local inter-regional governance')
    command.add_argument('--db', type=Path, required=True)
    command.add_argument('--registry', type=Path, required=True)
    command.add_argument('--network', default='ziokt-main')
    actions = command.add_subparsers(dest='federation_action', required=True)

    save = actions.add_parser('bundle-export', help='write a portable union snapshot')
    save.add_argument('union_id')
    save.add_argument('output', type=Path)
    restore = actions.add_parser('bundle-import', help='restore a digest-pinned union snapshot')
    restore.add_argument('bundle', type=Path)
    restore.add_argument('--expected-digest', required=True)
    sync = actions.add_parser('checkpoint-apply', help='apply a quorum-certified checkpoint')
    sync.add_argument('bundle', type=Path)
    sync.add_argument('--certificate', type=Path, required=True)
    sync.add_argument('--trust', type=Path, required=True)

    for name in ('exit-status', 'exit-receipt'):
        action = actions.add_parser(name)
        action.add_argument('union_id')
        action.add_argument('community_id')
        if name == 'exit-receipt':
            action.add_argument('receipt', type=Path)


def execute(args):
    from .cli import write_exclusive

    action = args.federation_action
    from .governance_guard import enabled
    if enabled():
        from .native_governance_routes import federation
        return federation(args)
    if args.db.resolve() == args.registry.resolve():
        raise ValueError('the federation and registry require distinct database files')
    try:
        with closing(DeclarationRegistry(args.registry, network=args.network)) as registry:
            with closing(InterCommunityFederationEngine(args.db, registry)) as engine:
                if action == 'bundle-export':
                    bundle = engine.export_union_bundle(args.union_id)
                    if len(encoded(bundle)) >= MAX_BUNDLE_BYTES:
                        raise ValueError('export exceeds the 16 MiB portable JSON budget')
                    write_exclusive(args.output, bundle)
                    return {'union_id': args.union_id, 'bundle_digest': bundle['bundle_digest']}
                if action == 'exit-status':
                    return engine.get_exit_settlement(args.union_id, args.community_id)
                if action == 'exit-receipt':
                    receipt = strict_json(secure_read(args.receipt))
                    if type(receipt) is not dict or set(receipt) != {
                        'category', 'disposition', 'evidence_sha256', 'member_proof', 'steward_proof', 'steward_cid',
                    }:
                        raise ValueError('invalid exit receipt fields')
                    return engine.record_exit_receipt(args.union_id, args.community_id, **receipt)

                bundle = parse_bundle(secure_read(args.bundle, MAX_BUNDLE_BYTES, private=False))
                if action == 'bundle-import':
                    return engine.import_union_bundle(bundle, expected_digest=args.expected_digest)
                return engine.apply_union_checkpoint(
                    bundle, strict_json(secure_read(args.certificate, private=False), limit=262144),
                    trust=strict_json(secure_read(args.trust, private=False), limit=262144),
                )
    except sqlite3.Error as exc:
        raise ProtocolError('FEDERATION_STORAGE_ERROR', 'federation database transaction failed') from exc
