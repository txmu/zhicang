"""Verify the source naming authorization carried by the finalized transaction."""
from .corium_naming_pq import authorize, policy, DIGEST


def verify(config, source, height, timestamp, body, proof):
    if type(config) is not dict or set(config) != {'genesis','height','members'}:
        raise ValueError('exact source genesis and naming grants required')
    if type(config['genesis']) is not str or not DIGEST.fullmatch(config['genesis']):
        raise ValueError('source naming genesis hash required')
    scope = policy({key:config[key] for key in ('height','members')})
    if height < scope['height'] or type(proof) is not dict or type(proof.get('sender')) is not str:
        raise ValueError('post-activation source PQ authorization required')
    sender=proof['sender']
    authorize(scope['members'].get(sender),source,config['genesis'],sender,'ibc_dispatch',timestamp,body,proof)
