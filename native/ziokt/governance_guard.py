"""Separate provisional native stores from certified service processes.
This is an application-level enforcement boundary, not an OS sandbox. Native
engines can write only scratch databases during independent semantic replay in
certified processes. Legacy mode remains explicit via a deployment without the
certified configuration. Raw SQLite and administrators are not trusted readers.
"""
import os
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar
_scratch=ContextVar('ziokt_certified_replay_roots',default=())

def enabled():return 'ZIOKT_CERTIFIED_GOVERNANCE_CONFIG' in os.environ or os.environ.get('ZIOKT_GOVERNANCE_MODE')=='certified'

@contextmanager
def replay_root(path):
    p=Path(path).resolve(strict=True)
    if not p.is_dir() or p.stat().st_uid!=os.geteuid() or p.stat().st_mode&0o077:raise ValueError('private replay directory required')
    token=_scratch.set((*_scratch.get(),p))
    try:yield
    finally:_scratch.reset(token)

def guard_database(path):
    p=Path(path).absolute()
    # A marker cannot be overridden by choosing the legacy process environment.
    # The state owner controls this marker; host administrators are outside this
    # application-level guarantee and must not have access to witness keys.
    protected=any((d/'.ziokt-certified-only').exists() or (d/'.ziokt-certified-only').is_symlink() for d in p.parents)
    if not (enabled() or protected):return
    if any(x.is_symlink() for x in (p,*p.parents)):raise ValueError('unsafe replay database path')
    if any(p.parent==r for r in _scratch.get()):return
    raise ValueError('certified governance: native local writes forbidden; submit a certified event instead')

def guard_tally():
    if enabled():raise ValueError('certified governance: use certified_tally with independent ledger and anchor; local Community votes are provisional')
