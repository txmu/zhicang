#!/usr/bin/env python3
"""Read-only local Agent activation inventory; not a proof or a vote.
Run on a stopped node's consistent backup. No network requests, writes or keys.
"""
import argparse, hashlib, json, sqlite3
from pathlib import Path
from contextlib import closing

PKG='consensus/agent-endowment:1'
PROGRAM='854c1285e26e089f28f2a3a8ed5e75bddf3e43cc0f1f749917437f0df55705a8'
VERIFIER='2ac22dad14606edc5fce6890dae0ddb4a5d2c1fdf687ced86d2f9a382df4ef2e'
PROPOSAL=dict(pkg_id=PKG,description='Agent endowment V2',reward_weight=1,compute_program_hash=PROGRAM,verifier_script_hash=VERIFIER)

def inspect(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.row_factory=sqlite3.Row
        db.execute('BEGIN')
        if db.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise ValueError('database quick_check failed')
        genesis=db.execute('SELECT hash FROM blocks WHERE height=0').fetchone()
        tip=db.execute('SELECT height,hash FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
        if not genesis or not tip: raise ValueError('missing genesis or tip')
        rows=db.execute("SELECT t.hash,t.block_height,e.is_active,e.compute_program_hash,e.verifier_script_hash,b.transactions,t.data FROM transactions t LEFT JOIN compute_engines e ON e.engine_id=t.hash LEFT JOIN blocks b ON b.height=t.block_height WHERE t.type='propose_new_compute_engine' AND json_extract(t.data,'$.pkg_id')=?",(PKG,)).fetchall()
        markers=[]
        for r in rows:
            payload=json.loads(r['data']); included=r['hash'] in json.loads(r['transactions'] or '[]')
            exact=payload.get('compute_program_hash')==PROGRAM and payload.get('verifier_script_hash')==VERIFIER and payload.get('reward_weight')==1
            eligible=bool(included and exact and r['is_active']==1 and r['compute_program_hash']==PROGRAM and r['verifier_script_hash']==VERIFIER)
            markers.append(dict(tx_hash=r['hash'],proposal_height=r['block_height'],included=included,exact=exact,eligible=eligible,activation_height=r['block_height']+120 if eligible else None))
        historical=db.execute("SELECT COUNT(*) FROM transactions WHERE type='endow_agent' AND block_height IS NOT NULL").fetchone()[0]
        pending=db.execute("SELECT COUNT(*) FROM transactions WHERE type='endow_agent' AND block_height IS NULL").fetchone()[0]
        creates=db.execute("SELECT COUNT(*) FROM transactions WHERE type='agent_create' AND block_height IS NOT NULL").fetchone()[0]
        pending_creates=db.execute("SELECT COUNT(*) FROM transactions WHERE type='agent_create' AND block_height IS NULL").fetchone()[0]
        registered=db.execute('SELECT COUNT(*) FROM onchain_identities').fetchone()[0]
        nns_history=dict(db.execute("SELECT type,COUNT(*) FROM transactions WHERE block_height IS NOT NULL AND type IN ('nns_register','nns_transfer','nns_start_auction') GROUP BY type"))
        activations=[m['activation_height'] for m in markers if m['eligible']]
        return dict(status='INVENTORY_ONLY',genesis=genesis['hash'],tip=dict(tip),native_source_sha256=hashlib.sha256(Path(__file__).with_name('corix_v108.sh').read_bytes()).hexdigest(),historical_endowments=historical,pending_endowments=pending,pending_agent_creates=pending_creates,historical_agent_creates=creates,registered_agents=registered,nns_history=nns_history,agent_default_activation_height=1,agent_history_empty=(historical==0 and creates==0 and registered==0),legacy_rc2_markers=markers,production_ready=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('db');a=p.parse_args();print(json.dumps(inspect(a.db),indent=2,sort_keys=True))
