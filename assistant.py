"""Offline character n-gram nearest-neighbour retrieval. Values come only from current observations."""

import collections, math, re

examples = {
    "health": [
        "馆藏健康报告",
        "有多少资源包",
        "总容量多少",
        "今天的统计概况",
        "现状如何",
        "生成日报",
    ],
    "risk": [
        "有多少濒危元数据",
        "零做种有多少",
        "濒危资源容量",
        "最危险的来源",
        "哪些来源风险高",
        "死种",
        "勉强",
        "健康资源有多少",
    ],
    "trend": [
        "过去七天濒危变化",
        "趋势如何",
        "历史对比",
        "今天变化",
        "最近30天有何变化",
        "近一周趋势",
    ],
    "small": ["10GB以内的濒危资源", "小容量能保存多少", "我的空间放得下多少"],
    "net": [
        "网关在线吗",
        "TNS 服务发现",
        "链高度",
        "节点状态",
        "主链情况",
        "Ziokt 网关",
    ],
    "help": ["怎么加入", "怎么贡献空间", "使用帮助", "如何添加馆藏", "怎么校验完整性"],
}


def features(s):
    s = re.sub(r"\s+", "", s.lower())
    return collections.Counter(
        s[i : i + n] for n in (1, 2) for i in range(len(s) - n + 1)
    )


def score(a, b):
    return sum(v * b[x] for x, v in a.items()) / (
        math.sqrt(sum(v * v for v in a.values()) * sum(v * v for v in b.values())) or 1
    )


def ask(q, d, network):
    q = q.strip()
    v = features(q)
    sim, intent = max(
        (score(v, features(s)), i) for i, ls in examples.items() for s in ls
    )
    limit = re.search(r"(\d+(?:\.\d+)?)\s*(tb|gb|g|t)", q, re.I)
    if re.search("多少种子|多少资源|总容量|多少个包", q) and not re.search(
        "濒危|死种|元数据|做种|健康|勉强|GB|TB", q, re.I
    ):
        intent = "health"
    elif limit:
        intent = "small"
    elif re.search("趋势|变化|近[一七]|过去|对比", q):
        intent = "trend"
    elif re.search("濒危|零做种|死种|元数据|风险|勉强", q):
        intent = "risk"
    elif sim < 0.28:
        intent = "unknown"
    s = d["stats"]
    h = d["history"]
    level = (
        0
        if re.search("零做种|死种", q)
        else 2 if "勉强" in q else 3 if "健康" in q and "濒危" not in q else 1
    )
    key = ["dead", "critical", "endangered", "healthy"][level]
    label = ["零做种", "濒危", "勉强", "健康"][level]
    if intent == "health":
        a = f"共 {s['total']:,} 个资源包，{s['total_tb']} TB。零做种 {s['dead']:,} 个，濒危 {s['critical']:,} 个，勉强 {s['endangered']:,} 个，健康 {s['healthy']:,} 个。"
    elif intent in ("risk", "small"):
        maxgb = (
            float(limit[1]) * (1024 if limit[2].lower().startswith("t") else 1)
            if limit
            else 10 if intent == "small" else math.inf
        )
        src = next(
            (
                x
                for x in sorted({r[1] for r in d["rows"]}, key=len, reverse=True)
                if re.search(
                    r"(?<![a-z0-9_])" + re.escape(x) + r"(?![a-z0-9_])", q, re.I
                )
            ),
            None,
        )
        all_levels = "元数据" in q and not re.search(
            "死种|零做种|濒危|风险|勉强|健康", q
        )
        if all_levels:
            label = "全部状态"
        rows = [
            r
            for r in d["rows"]
            if (all_levels or r[5] == level)
            and r[2] <= maxgb
            and ("元数据" not in q or r[6])
            and (not src or r[1] == src)
        ]
        desc = (
            (src or "")
            + label
            + ("元数据" if "元数据" in q else "")
            + (f"（单包 ≤ {maxgb:g} GB）" if math.isfinite(maxgb) else "")
        )
        a = f"{desc}共 {len(rows):,} 个，合计 {sum(r[2] for r in rows):,.2f} GB。"
        if rows:
            a += (
                "按数量排名靠前的来源为 "
                + "、".join(
                    f"{x}（{n}）"
                    for x, n in collections.Counter(r[1] for r in rows).most_common(3)
                )
                + "。"
            )
    elif intent == "trend":
        from datetime import datetime

        days = 30 if "30" in q or "月" in q else 1 if "24" in q or "今天" in q else 7
        h = [
            x
            for x in h
            if (
                datetime.fromisoformat(s["scrape_time"])
                - datetime.fromisoformat(x["scrape_time"])
            ).total_seconds()
            <= 86400 * days
        ]
        a = (
            "只有一次有效采样，还不能判断趋势。"
            if len(h) < 2
            else f"近 {days} 天窗口中，实际从 {h[0]['scrape_time']} 起采样 {len(h)} 次，{label}从 {h[0][key]} 变为 {s[key]} 个，净变化 {s[key]-h[0][key]:+d}。"
        )
    elif intent == "net":
        net = network()
        a = (
            "。".join(
                f"{x['network']} 本地高度 {x['height']}" if x else k + " 无响应"
                for k, x in net.items()
                if k != "discovery"
            )
            + "。TNS 本机双节点解析"
            + ("已通过。" if (net["discovery"] or {}).get("fresh") else "未确认。")
        )
    elif intent == "help":
        a = "进入本机管理台，输入管理员密钥，导入已获授权的文件，点击校验。为志愿者注册节点后，单独确认复制授权并分配馆藏。"
    else:
        a = "暂时无法判断。可以问“馆藏健康报告”“濒危元数据有多少”“10GB 以内的濒危资源”或“TNS 服务发现”。"
    return dict(answer=a, intent=intent, observation=s["scrape_time"])
