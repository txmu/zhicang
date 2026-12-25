"""Local or file-exchange CLI for constitutional anonymous ballots."""

from contextlib import closing
from pathlib import Path

from .protocol import secure_read, strict_json


def register(subparsers):
    parser = subparsers.add_parser('anonymous-ballot', help='issue, cast, reveal and audit anonymous ballots')
    actions = parser.add_subparsers(dest='anonymous_action', required=True)

    def command(name, help_text, *, files=(), options=(), database=False, ballot=False):
        sub = actions.add_parser(name, help=help_text)
        if database:
            sub.add_argument('--db', type=Path, required=True)
        if ballot:
            sub.add_argument('--ballot', required=True)
        for name in files:
            sub.add_argument('--' + name, type=Path, required=True)
        for name in options:
            sub.add_argument('--' + name, required=True)
        return sub

    command('keygen', 'create a dedicated issuer key', files=('issuer-key',))
    opened = command('open', 'open an anonymous ballot using the local charter and roster',
                     database=True, files=('issuer-public',), options=('community', 'category', 'title'))
    opened.add_argument('--mandate', type=Path)
    opened.add_argument('--seed', default='')
    opened.add_argument('--issuer-only', action='store_true')
    command('adopt', 'initialize a tally-only store from a trusted manifest', database=True, files=('manifest',))
    command('manifest', 'export the ballot parameters to pin before enrolling', database=True, ballot=True)
    prep = command('prepare', 'create private voter state and a signed enrollment request',
                   files=('manifest', 'state', 'member', 'member-key'), options=('choice',))
    prep.add_argument('--weight', type=int, default=1)
    command('enroll', 'issue a blinded credential to an authenticated roster member',
            database=True, ballot=True, files=('issuer-key', 'request'))
    command('finish', 'create a public commitment and save the private reveal',
            files=('manifest', 'state', 'credential', 'reveal-out'))
    command('commit', 'accept an anonymous commitment during its phase', database=True, ballot=True, files=('request',))
    command('reveal', 'accept the opening during its phase', database=True, ballot=True, files=('request',))
    command('tally', 'finalize the ballot at the reveal deadline', database=True, ballot=True)
    command('cancel', 'withdraw a ballot before finalization', database=True, ballot=True)
    command('audit', 'export public evidence of a finalized tally', database=True, ballot=True)
    command('verify', 'independently recompute an audit using the original manifest', files=('manifest', 'audit'))


def _read(path, *, private=False, limit=32768):
    return strict_json(secure_read(path, limit, private=private), limit)


def _private_key(path, *, allow_raw_ed25519=False):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    raw = secure_read(path, 16384)
    if allow_raw_ed25519 and len(raw) == 32:
        return ed25519.Ed25519PrivateKey.from_private_bytes(raw)
    return serialization.load_pem_private_key(raw, password=None)


def execute(args):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from .anonymous_credentials import issuer_public_key, require_issuer_backend
    from .anonymous_voting import (
        anonymous_enrollment_statement, finish_anonymous_vote, prepare_anonymous_vote, verify_anonymous_audit,
    )
    from .cli import write_binary_exclusive, write_exclusive
    from .constitutional_democracy import ConstitutionalDemocracyEngine
    from .federated_declaration import federated_identity, sign_declaration

    action = args.anonymous_action
    if action == 'keygen':
        require_issuer_backend()
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        write_binary_exclusive(args.issuer_key, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ))
        return {'issuer_key': issuer_public_key(key)}
    if action == 'prepare':
        manifest, identity = _read(args.manifest), _read(args.member)
        state, blinded = prepare_anonymous_vote(manifest, args.choice, args.weight)
        req = anonymous_enrollment_statement(manifest, federated_identity(identity), blinded)
        key = _private_key(args.member_key, allow_raw_ed25519=identity['algorithm'] == 'ed25519')
        proof = sign_declaration(req, identity, key)
        write_exclusive(args.state, state)
        return {'statement': req, 'proof': proof}
    if action == 'finish':
        manifest, response = _read(args.manifest), _read(args.credential)
        if (not isinstance(response, dict) or set(response) != {'ballot_id', 'blind_signature'}
                or response['ballot_id'] != manifest['ballot_id']):
            raise ValueError('invalid anonymous enrollment response')
        commit, reveal = finish_anonymous_vote(manifest, _read(args.state, private=True), response['blind_signature'])
        write_exclusive(args.reveal_out, reveal)
        return commit
    if action == 'verify':
        return verify_anonymous_audit(_read(args.manifest), _read(args.audit, limit=256 * 1024**2))
    from .governance_guard import enabled
    if enabled():
        from .native_governance_routes import rsa
        return rsa(args,_read,_private_key)
    if action == 'adopt':
        with closing(ConstitutionalDemocracyEngine(args.db)) as engine:
            return engine.adopt_anonymous_ballot(_read(args.manifest))
    if not args.db.is_file() or args.db.is_symlink():
        raise ValueError('existing owner-controlled democracy database required')
    with closing(ConstitutionalDemocracyEngine(args.db)) as engine:
        if action == 'open':
            public = _read(args.issuer_public)
            if not isinstance(public, dict) or set(public) != {'issuer_key'}:
                raise ValueError('issuer public-key file from keygen required')
            mandate = _read(args.mandate) if args.mandate else None
            ballot = engine.open_ballot(args.community, args.category, args.title, mandate,
                                       seed=args.seed, anonymous_issuer_key=public['issuer_key'], issuer_only=args.issuer_only)
            return ballot['anonymous_manifest']
        if action == 'enroll':
            request = _read(args.request)
            if not isinstance(request, dict) or set(request) != {'statement', 'proof'}:
                raise ValueError('signed enrollment request required')
            statement = request['statement']
            if not isinstance(statement, dict):
                raise ValueError('invalid enrollment statement')
            manifest = engine.anonymous_ballot_manifest(args.ballot)
            member_id, blinded = statement.get('member_id'), statement.get('blinded_request')
            if statement != anonymous_enrollment_statement(manifest, member_id, blinded):
                raise ValueError('enrollment request does not match the target ballot')
            return engine.issue_anonymous_credential(
                args.ballot, member_id, blinded, request['proof'], _private_key(args.issuer_key),
            )
        if action == 'commit':
            return engine.commit_anonymous_vote(args.ballot, _read(args.request))
        if action == 'reveal':
            return engine.reveal_anonymous_vote(args.ballot, _read(args.request))
        handlers = {
            'manifest': engine.anonymous_ballot_manifest,
            'tally': engine.tally_ballot,
            'cancel': engine.cancel_anonymous_ballot,
            'audit': engine.export_anonymous_audit,
        }
        # The anonymous command must never finalize a legacy public ballot.
        engine.anonymous_ballot_manifest(args.ballot)
        return handlers[action](args.ballot)
