"""A separate publisher trust policy for Nitrogen/Oxygen App Center catalogs."""
from pathlib import Path

from .pq_policy import Credential, Policy, PolicyStore, require
from .protocol import encoded
from .pq_cli import read_json


class PublisherPolicy:
    def __init__(self, network, config):
        required = {'state','root','root_policy','publishers'}
        require(type(config) is dict and set(config) in (required,required | {'telemetry'}),
                'explicit local ZSA policy configuration required')
        require(all(Path(config[field]).is_absolute() for field in ('state', 'root')),
                'ZSA policy requires absolute local state and root paths')
        root = Credential(**read_json(Path(config['root'])))
        policy = Policy(**config['root_policy'])
        require(policy.network == network, 'ZSA root policy belongs to a different network')
        self.store = PolicyStore(config['state'], policy, root)
        from .pq_services import Telemetry
        self.telemetry = Telemetry(config['telemetry']) if 'telemetry' in config else None
        require(type(config['publishers']) is dict, 'local publisher grants must be an object')
        self.grants = {}
        for app_id, paths in config['publishers'].items():
            require(type(paths) is list and len(paths) <= 32
                    and all(type(value) is str and Path(value).is_absolute() for value in paths),
                    'ZSA publisher grant must use explicit local credential paths')
            grants = [Credential(**read_json(Path(path))) for path in paths]
            require(all(c.scope == 'zsa' and c.network == network for c in grants),
                    'publisher credential has an incorrect scope')
            self.grants[app_id] = {c.id: c for c in grants}

    def verify(self, envelope, now=None):
        manifest = envelope['manifest']
        credential = self.grants.get(manifest['app_id'], {}).get(manifest['publisher_identity'])
        require(credential is not None, 'publisher lacks a local grant for this app')
        result = self.store.authorize(credential, 'publish', encoded(manifest), envelope['proof'],
                                      expected_scope='zsa', now=now)
        if self.telemetry:
            import sqlite3
            try:
                self.telemetry.record('zsa','authenticated')
            except (OSError,sqlite3.Error,ValueError):
                pass
        return result
