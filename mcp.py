"""Read-only JSON-RPC MCP stdio adapter for a local agent."""

import sys, json, urllib.request


def respond(req):
    method = req["method"]
    p = req.get("params", {})
    if method == "initialize":
        v = p.get("protocolVersion")
        return dict(
            protocolVersion=(
                v
                if v in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
                else "2025-06-18"
            ),
            capabilities={"tools": {}},
            serverInfo=dict(name="zhicang", version="1.4.1"),
        )
    if method == "ping":
        return {}
    tools = {
        "ask": "知藏馆员，查询中文健康统计、容量、来源与趋势",
        "stats": "最新 Save Anna 观测",
        "history": "历史分类统计",
        "identity":"ZSA 签名身份",
        "components":"Ziokt 组件与网关状态",
        "platform":"当前运行平台（Linux / Windows / macOS / BSD）及全端对称能力矩阵",
        "privacy":"默认反溯源与互惠社区多跳路由状态（使用 Ziokt 社区多跳时本机自动作为 mTLS 1.3 社区中继节点加入网络，支持 Peer Card/PeerDirectory 发现与 Tor/I2P 回退）",
        "governance":"SaveAnna 多验证者/多发布者联邦去中心化治理与 M-of-N 提案状态",
        "ziokt-instance":"完整 Ziokt 独立实例运行状态（PQ身份/Fabric/SafeFS/UFS/ANO/DCPM/链/CBB/TNS/隐私/Elephant）",
        "ecosystem":"已集成的成熟开源工具与开放标准矩阵（Calibre/Zotero/BagIt/OPDS/Tor/I2P/RS纠删码/阅读器/Netnews等）",
        "newsgroups":"Ziokt Netnews 新闻组讨论空间列表、未读计数及回环 RFC 3977 NNTP 状态",
        "feeds":"原生 RSS 2.0 / Atom 1.0 / JSON Feed 1.1 / OPML 2.0 订阅源目录与外部匿名订阅列表",
        "i18n":"多语言国际化资源目录与可扩展外部语言包列表（内置 zh-CN/zh-TW/en/ja + 用户自定义 JSON 语言包）",
        "contribution":"本机 Save Anna 空间、任务和实际做种状态",
        "bt-policy":"当前 BT 限速、队列与可选 NAT 穿透策略",
        "attestations":"跨节点互证观测汇总（按对象独立计票，排除自证）",
        "swarmholler":"Swarmholler 本地离线 FTS5 搜索引擎（无参数查状态，带 q/source/level/min_gb/max_gb/sort 执行检索）",
        "elephant":"Elephant 闲置硬盘分布式存储配额、分片数与余量状态",
        "preservation":"档案长期保存与位腐烂巡检（bit-rot scrub）聚合健康状态",
        "explorer":"SaveAnna 内置区块浏览器链概览与目录存证时间线",
        "metrics":"Prometheus / OpenMetrics 只读公共运行指标",
        "network": "Ziokt 网关与 ETP 服务发现状态",
        "search": "按资源包名称或来源搜索",
    }
    if method == "tools/list":
        def schema_for(name):
            if name in ("ask", "search"):
                return dict(type="object", properties={"q": dict(type="string")}, required=["q"], additionalProperties=False)
            if name == "swarmholler":
                return dict(
                    type="object",
                    properties={
                        "q": dict(type="string"),
                        "source": dict(type="string"),
                        "level": dict(type="integer", minimum=0, maximum=3),
                        "is_metadata": dict(type="boolean"),
                        "min_gb": dict(type="number", minimum=0),
                        "max_gb": dict(type="number", minimum=0),
                        "sort": dict(type="string", enum=["relevance", "seeders_asc", "seeders_desc", "size_asc", "size_desc"]),
                        "limit": dict(type="integer", minimum=1, maximum=200),
                        "offset": dict(type="integer", minimum=0),
                    },
                    required=[],
                    additionalProperties=False,
                )
            if name == "explorer":
                return dict(
                    type="object",
                    properties={
                        "view": dict(type="string", enum=["summary", "chains", "catalogs", "blocks", "activity"]),
                        "chain": dict(type="string"),
                    },
                    required=[],
                    additionalProperties=False,
                )
            if name == "i18n":
                return dict(
                    type="object",
                    properties={"lang": dict(type="string", maxLength=32)},
                    required=[],
                    additionalProperties=False,
                )
            return dict(type="object", properties={}, required=[], additionalProperties=False)
        return {
            "tools": [
                dict(
                    name=k,
                    description=v,
                    inputSchema=schema_for(k),
                )
                for k, v in tools.items()
            ]
        }
    if method != "tools/call":
        raise NotImplementedError
    name = p["name"]
    if name not in tools:
        raise ValueError
    args = p.get("arguments") or {}
    base = "http://127.0.0.1:" + __import__("os").getenv("ZC_PORT", "8791")
    if name in ("ask", "search"):
        url = base + "/api/" + name
        data = json.dumps({"q": args["q"]}).encode()
    elif name == "swarmholler" and args:
        url = base + "/api/swarmholler"
        data = json.dumps(args).encode()
    elif name == "explorer":
        view = args.get("view", "summary")
        if view not in ("summary", "chains", "catalogs", "blocks", "activity"):
            raise ValueError("invalid explorer view")
        chain = args.get("chain", "")
        url = base + "/api/explorer/" + view + (("?chain=" + chain) if chain else "")
        data = None
    elif name == "metrics":
        url = base + "/metrics"
        data = None
    elif name == "newsgroups":
        url = base + "/api/news/groups"
        data = None
    elif name == "i18n":
        lang = args.get("lang", "")
        url = base + "/api/i18n" + (("?lang=" + lang) if lang else "")
        data = None
    else:
        url = base + "/api/" + name
        data = None
    r = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=12) as f:
        return dict(content=[dict(type="text", text=f.read().decode())])


if __name__ == "__main__":
    for line in sys.stdin:
        msg = {"jsonrpc": "2.0", "id": None}
        try:
            req = json.loads(line)
            if "id" not in req:
                continue
            msg["id"] = req["id"]
            msg["result"] = respond(req)
        except NotImplementedError:
            msg["error"] = dict(code=-32601, message="Unknown method")
        except Exception:
            msg["error"] = dict(
                code=-32603, message="Invalid request or library unavailable"
            )
        print(json.dumps(msg, ensure_ascii=False), flush=True)
