"""Gateway rendering and typed dispatch for owner-published LiquiDApps."""
from html import escape
import re

from .config import absolute
from .lapp import LApp, slug

PAGE = re.compile(r"/lapp/([a-z][a-z0-9-]{0,30})/?\Z")
API = re.compile(r"/api/gateway/lapp/([a-z][a-z0-9-]{0,30})(?:/(run|settle|receipt/[a-f0-9]{64}))?\Z")


def bindings(config):
    value = config.get("lapp_public", {})
    if not isinstance(value, dict) or len(value) > 16 or type(config.get("lapp_admin_writes", False)) is not bool:
        raise ValueError("bounded public LApp bindings and explicit admin write setting required")
    return {slug(name): absolute(path) for name, path in value.items()}


def render(status, *, request_id="", receipt=None, lookup=""):
    manifest = status["manifest"]
    title = escape(manifest["title"])
    name = manifest["slug"]
    energy = status["energy"]
    execution = manifest["execution"]
    actions = "".join(
        f"<tr><td>{action}</td><td>{spec['arity']}</td><td>{spec['cycles']:,}</td></tr>"
        for action, spec in sorted(execution.get("actions", {}).items()))
    legacy = f'<a href="/app/{manifest["legacy_page"]}">Corium DApp</a>' if manifest["legacy_page"] else ""
    table = ("<h2>操作</h2><table><thead><tr><th>名称</th><th>参数</th><th>周期上限</th></tr></thead>"
             f"<tbody>{actions}</tbody></table>") if actions else (
             f"<h2>Corium 合约</h2><code>{execution['contract_id']}</code>"
             f"<p>已结算修订 {status['chain_revision']}</p>")
    active_words = ", ".join(f"{index}: {word}" for index, word in enumerate(status["state"]) if word)
    feedback = escape(lookup or "")
    if receipt:
        outcome = receipt["result"]
        detail = outcome.get("error") or outcome.get("return_value")
        feedback = " · ".join(escape(str(v)) for v in
                              (receipt["kind"], f"扣费 {receipt['charge']}", f"剩余 {receipt['available']}"))
        if detail is not None:
            feedback += " · " + escape(str(detail))
    return f'''<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>
body{{background:#f4f5ef;color:#18251c;margin:0;font:1rem/1.55 system-ui}}
main{{max-width:50rem;margin:auto;padding:clamp(1.2rem,5vw,4rem)}} h1{{font-size:clamp(2rem,7vw,4rem);line-height:1.1}}
nav,dl{{display:flex;gap:1.3rem;flex-wrap:wrap}} a{{color:#12573e}} dl{{padding:1.25rem;background:#d9efdc}}
dd{{margin:0;font-size:1.3rem;font-variant-numeric:tabular-nums}} table{{width:100%;border-collapse:collapse}}
td,th{{padding:.5rem;text-align:left;border-bottom:1px solid #a6bcaa}} code{{overflow-wrap:anywhere}}
form{{margin:1rem 0}} input{{width:min(30rem,100%);box-sizing:border-box;padding:.5rem}} button{{padding:.5rem .8rem}}
</style></head><body><main>
<nav><a href="/lithium">Lithium 工作台</a><a href="/site-hub">Site Hub</a>{legacy}<a href="/api/gateway/lapp/{name}">JSON 状态</a></nav>
<h1>{title}</h1><p>LiquiDApp · {execution['mode'].title()}</p>
<dl><div><dt>可用周期额度</dt><dd>{energy['available']:,}</dd></div>
<div><dt>已消耗</dt><dd>{energy['spent']:,}</dd></div>
<div><dt>已记录调用</dt><dd>{energy['calls']:,}</dd></div></dl>
{table}
<h2>应用状态</h2><p>非零状态字 <code>{active_words or "无"}</code></p>
<p>Liquid 修订 <code>{status['revision']}</code></p>
<h2>查询回执</h2>
<form method="get"><label>请求 ID <input name="receipt" value="{escape(request_id)}" required
  minlength="64" maxlength="64" pattern="[a-f0-9]{{64}}" autocomplete="off"></label>
<button type="submit">查询</button></form>
<p role="status">{feedback}</p>
<h2>程序 SHA-256</h2><code>{manifest['program_hash']}</code>
</main></body></html>'''.encode()


def open_app(bindings, name):
    path = bindings.get(name)
    if path is None:
        raise FileNotFoundError(name)
    app = LApp(path)
    status = app.status()
    if status["manifest"]["slug"] != name:
        raise FileNotFoundError(name)
    return app, status
