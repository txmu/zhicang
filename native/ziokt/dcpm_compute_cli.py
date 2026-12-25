"""Operator-local CLI. MCP uses separately authenticated service accounts."""
import argparse,getpass,json,sys
from pathlib import Path
from . import dcpm_convergence as native,scpu,dcpm_wallet
def main():
    p=argparse.ArgumentParser();p.add_argument("--db");p.add_argument("--workspace",default="local");p.add_argument("--actor",default="operator");p.add_argument("--role",choices=["reader","member","arbitrator","operator"],default="member");p.add_argument("--credits",action="store_true")
    p.add_argument("action");p.add_argument("params",nargs="?",default="{}");a=p.parse_args();params=json.loads(a.params)
    if a.action=="scpu.run":r=scpu.run(Path(params["file"]).read_text(),params.get("budget",10000))
    elif a.action=="wallet.create":r={"public_key":dcpm_wallet.create(params["file"],getpass.getpass().encode())}
    elif a.action=="wallet.sign":r=dcpm_wallet.sign(params["file"],getpass.getpass().encode(),params["body"])
    elif a.action=="wallet.verify":r=dcpm_wallet.verify(params["envelope"],params["pinned_public_key"])
    else:
        if not a.db:p.error("--db required")
        rt=native.Runtime(a.db,a.workspace,a.actor,a.role,a.credits)
        if a.action=="credit.seed":r=rt.seed(params)
        elif a.action=="credit.transfer":r=rt.transfer(params)
        elif a.action=="credit.redeem":r=rt.redeem({"envelope":params["envelope"]},params["pinned_public_key"])
        elif a.action.startswith("task."):r=rt.task(a.action[5:],params)
        elif a.action=="deploy":r=rt.deploy(params)
        elif a.action=="invoke":r=rt.invoke(params)
        elif a.action=="grant":r=rt.grant(params)
        elif a.action=="state.recover-legacy-rocks":
            from .dcpm_legacy_trie import migrate_rocks
            native.exact(params,("rocksdb","manifest","sha256"))
            r=migrate_rocks(rt,params["rocksdb"],json.loads(Path(params["manifest"]).read_text()),params["sha256"])
        elif a.action=="state.migrate":
            from .dcpm_state_migration import migrate,read_rocks_export
            snapshot=read_rocks_export(params['rocksdb']) if 'rocksdb' in params else json.loads(Path(params['snapshot']).read_text())
            r=migrate(rt,snapshot,params['sha256'])
        else:r=rt.read(a.action,params)
    print(json.dumps(r,ensure_ascii=False,indent=2))
if __name__=="__main__":main()
