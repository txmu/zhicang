"""Common entry point of independent and Ziokt-managed installations."""
import os,sys,shutil,json,threading,subprocess
from pathlib import Path
import app,identity,platform_compat
def main():
    platform_compat.set_private_umask()
    home=app.root
    home.mkdir(parents=True,exist_ok=True)
    if os.getenv("ZC_NODE")=="1":
        os.environ["ZC_DATA"]=str(home.resolve())
        import node
        node.start()
    if app.HOSTED:
        cfg=json.loads(Path(os.environ['ZIOKT_APP_CONFIG']).read_text(encoding='utf-8'))
        if cfg['network']!=identity.NETWORK or cfg['domain']!=os.environ['ZIOKT_HOSTED_DOMAIN']:
            raise ValueError('Ziokt host context mismatch')
    if not app.db.exists():shutil.copyfile(identity.HERE/'assets/seed.json',app.db)
    app.start()
if __name__=='__main__':main()
