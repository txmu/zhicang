"""Offline evidence-preserving legacy migration. Never rewrites the input DB.
An imported legacy state is an explicitly unverified baseline, not a retroactively
signed event log. It can be checkpointed by the independent snapshot protocol;
public-genesis replay deliberately rejects the legacy-import marker.
"""
import argparse, hashlib, json, os, sqlite3, stat, tempfile
from pathlib import Path
from .governance_finality import snapshot,digest,record,verify_history

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def backup(source,dest):
    source=Path(source).absolute();dest=Path(dest)
    if source.is_symlink() or not stat.S_ISREG(source.stat().st_mode):raise ValueError('regular source DB required')
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
    try:
        with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True) as old,sqlite3.connect(dest) as new:
            old.backup(new)
            if new.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:raise ValueError('invalid source database')
            new.execute('PRAGMA journal_mode=DELETE')
    except BaseException:
        dest.unlink(missing_ok=True);raise
    return sha(dest)
def migrate(source,dest,generation,kind):
    dest=Path(dest).absolute()
    if dest.exists() or dest.is_symlink():raise ValueError('migration destination exists')
    if generation not in ('H','He','Li','Be','B','C','N','O','F'):raise ValueError('unknown generation')
    if kind=='constitutional' and generation=='H':raise ValueError('Hydrogen has no constitutional engine')
    if kind not in ('backup-only','constitutional'):raise ValueError('unknown migration profile')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent,prefix='.migration-') as tmp:
        root=Path(tmp)/'migration';root.mkdir(mode=0o700);baseline=root/'legacy.sqlite';backup(source,baseline)
        with sqlite3.connect(baseline) as db:
            old=snapshot(db);verify_history(old)
        h=sha(baseline);evidence={'schema':'ziokt.legacy-governance-migration.v1','generation':generation,'profile':kind,'legacy_sha256':h,'legacy_state_root':digest(old),'evidence_grade':'legacy-unverified','original_signatures_not_reconstructed':True}
        if kind=='constitutional':
            if not {'democracy_charters','democracy_ballots','community_members'}<=set(old):raise ValueError('not a constitutional database')
            from .constitutional_democracy import ConstitutionalDemocracyEngine
            active=root/'state.sqlite';backup(baseline,active);e=ConstitutionalDemocracyEngine(active)
            try:
                with e.db:
                    e.db.execute('BEGIN IMMEDIATE');record(e.db,'legacy-import',evidence)
                e.db.execute('PRAGMA wal_checkpoint(TRUNCATE)');e.db.execute('PRAGMA journal_mode=DELETE')
            finally:e.close()
            evidence['migrated_sha256']=sha(active)
        (root/'migration.json').write_text(json.dumps(evidence,sort_keys=True,indent=2)+'\n');(root/'migration.json').chmod(0o600)
        if dest.exists():raise ValueError('destination appeared during migration')
        root.rename(dest)
    return evidence

def verify(directory):
    root=Path(directory);e=json.loads((root/'migration.json').read_text());p=root/'legacy.sqlite'
    if sha(p)!=e['legacy_sha256']:raise ValueError('legacy evidence digest mismatch')
    with sqlite3.connect(p.resolve().as_uri()+'?mode=ro',uri=True) as db:
        if digest(snapshot(db))!=e['legacy_state_root']:raise ValueError('legacy state root mismatch')
    if 'migrated_sha256' in e and sha(root/'state.sqlite')!=e['migrated_sha256']:raise ValueError('initial migrated file has changed; preserve original evidence and verify subsequent checkpoints separately')
    return e

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='op',required=True)
    a=s.add_parser('migrate');a.add_argument('--source',required=True);a.add_argument('--dest',required=True);a.add_argument('--generation',required=True);a.add_argument('--kind',choices=['backup-only','constitutional'],default='backup-only')
    a=s.add_parser('verify');a.add_argument('--directory',required=True);v=p.parse_args();result=migrate(v.source,v.dest,v.generation,v.kind) if v.op=='migrate' else verify(v.directory);print(json.dumps(result,indent=2))
if __name__=='__main__':main()
