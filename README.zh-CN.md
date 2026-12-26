<div align="center">

# ◩ 知藏 · Zhicang

**本地优先、默认隐私保护的分布式数字图书馆、公共档案观察站与知识协作网络**

[![版本](https://img.shields.io/badge/版本-1.4.1-156653.svg)](./CHANGELOG.md)
[![支持平台](https://img.shields.io/badge/平台-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20BSD-2b6cb0.svg)](#快速安装)
[![密码学信任](https://img.shields.io/badge/发行签名-ML--DSA--65%20%2B%20Ed25519-6b46c1.svg)](#安全与完整性验证)
[![默认代理](https://img.shields.io/badge/默认代理-Ziokt%20互惠社区多跳%20%7C%20断网防泄露-d97706.svg)](#默认隐私保护与反溯源)
[![开放协议](https://img.shields.io/badge/开放标准-BagIt%20%7C%20OPDS%20%7C%20NNTP%20%7C%20Atom%2FRSS%20%7C%20MCP-0f766e.svg)](#开放协议与标准兼容)

**[English](./README.md)** · **简体中文** · [核心能力](#核心能力) · [界面截图](#四端实测界面截图) · [系统架构](#系统架构) · [快速安装](#快速安装) · [性能压测](#大规模馆藏性能与内存基准) · [更新日志](./CHANGELOG.md)

</div>

---

**知藏（Zhicang）** 是基于 **Ziokt** 原生技术栈构建的本地优先、全端对称分布式数字图书馆与知识保存基础设施。它诞生于安娜档案馆（Anna's Archive）数字知识保存危机，但早已超越单一的做种监控或电子书管理工具——每一次独立安装即是一台完整的 **Ziokt 实例**，集成了多格式原生阅读、本地认证加密阅读笔记、Usenet 风格新闻组与跨节点同步、开放 RSS/Atom/OPML 订阅、Elephant 跨故障域纠删冷备、独立的 **SaveAnna** 多验证者存证链，以及默认断网防泄露（Fail-Closed）的 **Ziokt 社区多跳代理**。

> **独立网络声明**：知藏运行的 **SaveAnna** 链是 Ziokt 生态内独立运行的社区知识保存账本，与安娜档案馆或 Save Anna 网站不存在官方隶属关系。发行包自带的公共目录快照（`assets/seed.json`）仅反映社区观测状态，不代表本机实际托管了全部资源文件。

---

## 核心能力

| 领域 | 核心特性 |
| :--- | :--- |
| **Ziokt 图书馆与多格式阅读器** | 四端对称支持 **EPUB 3**（目录与封面提取）、**PDF**（`pypdfium2` / `pypdf` / `pdftotext` / 零依赖纯 Python `/FlateDecode` 解析与本地沙箱视图）、**CBZ 漫画**（`ComicInfo.xml` 解析、防压缩包炸弹与像素边界校验）、**Markdown**、**HTML**（惰性去脚本）、**TXT** 与 **ZIP+Text**。彻底打破旧 8 MiB 限制，单件上限提升至 **256 MiB**（阅读源 **128 MiB**、SafeFS **64 MiB**）。 |
| **加密个人阅读资产** | 阅读进度、书签、读书笔记与藏书夹复用 `ziokt.library_personal` 采用 **HKDF-SHA256 + AES-GCM** 本地认证加密保存；支持基于 `ziokt.library_metadata` 的 BCP-47 多语言书目编目。 |
| **Ziokt Netnews 与 NNTP** | 预置 `saveanna.general`、`saveanna.endangered`、`zhicang.library`、`zhicang.governance` 四大公共讨论组，支持 `References` 线索树回复、馆藏对象引用、本机回环 **RFC 3977 NNTP** 服务（兼容 Thunderbird / Pan / Slrn），以及基于签名事件流与持久化游标的**跨节点增量同步**。 |
| **开放订阅与私有书目隔离** | 原生提供 **Atom 1.0**、**RSS 2.0**、**JSON Feed 1.1**、**OPML 2.0** 与 **OPDS 1.2**，内置匿名外部 RSS/Atom 阅读器（严禁 XML `DOCTYPE`/`ENTITY` 注入）。未携带管理密钥访问 `/feeds/*` 时默认以 `@anonymous` 视图输出，私有馆藏绝不泄露；支持逐书独立切换 `private` / `public`。 |
| **互惠式 Ziokt 社区多跳代理** | 默认启用 **`ziokt_multihop`** 模式——**只要使用社区多跳，本机即自动作为受资源限额保护的 mTLS 1.3 社区中继节点加入社区多跳网络**（`ziokt.peer_proxy` + `ziokt.peer_directory`，零内容密钥暴露），自动签发 `ziokt.peer-advert.v1` 广告记录，支持去中心化签名 **Peer Card** 交换与共享策略 `PeerDirectory` Gossip、2–4 跳嵌套 TLS 1.3 路由（自动排除自身）以及内置回环 SOCKS5 桥接。无多跳对端时自动回退至 **Tor / I2P**，均不可用时默认**断网拦截（Fail-Closed）**。 |
| **移动端与桌面端响应式网页界面** | 全面适配手机与平板触控浏览（`/library`、`/`、`/desktop`、`/explorer`、`/manage`）：固定底部应用导航栏、单栏分段视图切换（书架/阅读/笔记、新闻组/主题/正文）、侧滑筛选抽屉、移动端卡片式目录与区块列表、安全区适配与 44px 触控热区，全页面 `390×844` CI 实测零横向溢出。 |
| **SaveAnna 多验证者共识链** | 纯 Python 跨平台共识引擎（`chain_node.py`，100% 兼容 Ziokt 区块浏览器 `ChainExplorer`）：支持 Ed25519 提议者区块签名、Merkle `tx_root`、M-of-N 见证提交、权限与撤销校验、同高双签（Equivocation）密码学取证、基于 PoS 权益重链的原子分叉重组（Reorg）与 `≥ 2/3` 权益终局检查点（`finalized_height`），配套联邦 M-of-N 治理（`governance.py`）。 |
| **Elephant 跨故障域纠删冷备** | 默认启用闲置硬盘池并严守 **1.5 GiB** 磁盘安全底线；入库 `≤ 32 MiB` 馆藏自动生成 **GF(2⁸) Cauchy RS(4,2)** 纠删冷备；支持注册独立对等节点与冷备盘构成多故障域，自动反亲和分布分片、远端拉片与自愈；配套 **RFC 8493 BagIt** 标准归档与签名位腐烂巡检（Bit-Rot Scrubbing）。 |
| **Swarmholler 与通用搬运迁移** | 本地离线 SQLite **FTS5 + BM25** 检索引擎（25,386+ 目录秒级建库、毫秒级检索、中文子串回退）；一键导入/导出 **Calibre**、**Zotero**、**qBittorrent**、**BagIt**、**OPDS**、**BibTeX** 与跨平台 `.zcmigrate.zip` 整机迁移包。 |
| **可扩展多语言（i18n）与 AI MCP** | 内置 `zh-CN`、`zh-TW`、`en`、`ja` 四语种热切换，开放 JSON 社区语言包动态安装与模板导出（支持 `ltr`/`rtl` 与缺键回退）；提供 **23 项只读 MCP stdio 工具**供 AI 智能体调用。 |

---

## 四端实测界面截图

以下截图均由 GitHub Actions 在 **Linux**、**Windows**、**macOS (Apple Silicon)**、**FreeBSD 14.2** 及 **移动端网页 (`390×844` 触控视口)** 真实图形环境中自动运行端到端校验产出（完整截图集与 JSON 报告见发行包 `zhicang-1.4.1-gui-screenshots.zip`）：

| Windows · 独立图书馆与 EPUB 3 阅读器 (`/library`) | Linux · 暗色主题新闻组与多语言桌面工作台 (Qt6) |
| :---: | :---: |
| ![Windows Web Library Reader](docs/screenshots/web-windows-library-epub.png) | ![Linux Qt6 Dark Newsgroups](docs/screenshots/qt-linux-dark-newsgroups-en.png) |
| **macOS Apple Silicon · 漫画 CBZ 羊皮纸阅读模式 (`/library`)** | **FreeBSD 14.2 · 原生 PyQt6 桌面客户端与真实守护进程** |
| ![macOS Library Comic Reader](docs/screenshots/web-darwin-library-comic.png) | ![FreeBSD 14.2 Native PyQt6](docs/screenshots/qt-freebsd-light-reader-comic.png) |

### 移动端网页界面实测截图（`390×844` 触控视口 · 全页零横向溢出）

| 观察站卡片目录 (`/`) | 图书馆全屏阅读 (`/library`) | 新闻组正文视图 (`/library`) | 工作台与侧滑筛选 (`/desktop`) |
| :---: | :---: | :---: | :---: |
| ![移动端观察站首页](docs/screenshots/web-linux-mobile-home.png) | ![移动端图书馆阅读器](docs/screenshots/web-linux-mobile-library-reader.png) | ![移动端新闻组](docs/screenshots/web-linux-mobile-library-news.png) | ![移动端桌面工作台](docs/screenshots/web-linux-mobile-desktop.png) |

---

## 系统架构

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  全端入口： Web /library · Web /desktop · 原生 Qt6 · 原生 Tk · CLI · 23 MCP │
├─────────────────────────────────┬──────────────────────────────────────────┤
│  知识阅读与社区交流层            │  长期保存与去中心化共识层                │
│  • Ziokt 图书馆（7 种格式阅读）  │  • 双副本馆藏（Content Fabric + UFS）    │
│  • AES-GCM 本地加密书签/笔记     │  • Elephant RS(4,2) 跨故障域反亲和冷备   │
│  • Netnews 新闻组 + 回环 NNTP    │  • SaveAnna 多验证者共识链与分叉重组     │
│  • Atom/RSS/JSON/OPML/OPDS 1.2  │  • Swarmholler FTS5 + BagIt + 位腐烂巡检 │
│  • 可扩展 BCP-47 社区语言包      │  • M-of-N 联邦治理与签名 CBB 公告板      │
├─────────────────────────────────┴──────────────────────────────────────────┤
│  默认防泄露传输层： Ziokt 社区多跳代理（2–4 跳嵌套 TLS 1.3 MemoryBIO）       │
│  自动匿名回退： Tor SOCKS5（远端 DNS）· I2P SAM 3.1 / HTTP · 自定义 SOCKS5  │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 快速安装

### Linux / macOS / FreeBSD / OpenBSD / NetBSD

```bash
curl -fsSL https://cp.2u.quest/zhicang/install.sh | bash
```

- 自动核对安装包 SHA-256 及 `ML-DSA-65 + Ed25519` ZSA 发行双签名后再启动。
- 支持通过 `ZC_HOME` 指定独立安装目录、`ZC_PORT` 指定端口（默认 `8791`）、`ZC_INSTALL_GUI=1` 自动安装 Qt6 桌面端与系统快捷方式。

### Windows 10 / 11（PowerShell）

```powershell
irm https://cp.2u.quest/zhicang/install.ps1 | iex
# 或使用本地发行包一键安装 Qt6 桌面端与开始菜单快捷方式
.\install.ps1 -BundlePath .\zhicang-1.4.1.zsa -InstallQt -InstallShortcut
```

### 从源码或 `.zsa` 归档直接运行（任意系统，Python 3.11+）

所有发行归档均采用通用标准 `ZIP_DEFLATED`，系统自带 `unzip` 或 Python `zipfile` 均可 100% 完整解压：

```bash
unzip zhicang-1.4.1.zsa -d ./zhicang-release
cd ./zhicang-release/zhicang
python3 -m pip install -r requirements.txt      # 安装 Qt6 桌面端请改用 requirements-gui.txt
python3 run.py                                  # 仅监听回环地址 127.0.0.1:8791
```

---

## 使用入口

服务默认仅绑定本机回环地址 `127.0.0.1:8791`：

- **独立图书馆、多格式阅读器与新闻组**：`http://127.0.0.1:8791/library`
- **qBittorrent 风格桌面工作台**：`http://127.0.0.1:8791/desktop`
- **公共档案观察站首页**：`http://127.0.0.1:8791/`
- **SaveAnna 内置区块浏览器**：`http://127.0.0.1:8791/explorer`
- **跨平台原生桌面 GUI（自动按 `Qt6 → Tk → Web` 降级）**：
  ```bash
  python3 gui.py --start-server        # 启动本机服务并打开桌面客户端
  python3 gui.py --install-shortcut    # 生成系统快捷方式 (.desktop / .app / .cmd)
  ```
- **全功能命令行客户端（`cli.py`）**：
  ```bash
  python3 cli.py status --lang zh-CN
  python3 cli.py privacy status
  python3 cli.py privacy peer-card > my-relay-card.json
  python3 cli.py privacy join-peer peer-relay-card.json
  python3 cli.py library import ./book.epub
  python3 cli.py library visibility <book_id> public   # 显式公开单本馆藏至本地订阅源
  python3 cli.py news groups
  python3 cli.py news sync <peer_pubkey_or_url>        # 与钉扎节点双向同步新闻组讨论
  python3 cli.py i18n template --base en > fr.json && python3 cli.py i18n install fr.json
  ```
- **MCP 智能体接口**：配置参考 [`mcp-config.example.json`](./mcp-config.example.json)（`python3 mcp.py`，提供 23 项只读工具）。

---

## 默认隐私保护与反溯源

知藏默认运行于 **Fail-Closed（断网防泄露）** 策略（`mode: "ziokt_multihop"`，`allow_clearnet_fallback: false`）：

1. **互惠式 Ziokt 社区多跳网络（默认首选）**：**每个使用社区多跳的知藏用户，自身都是社区多跳网络的一部分。** 独立节点启动时即自动生成持久化 Ed25519 + mTLS 1.3 凭证（`private/multihop/`），自动启动受资源限额（最大连接数/流量/时长）约束的 `ziokt.peer_proxy.proxy_server` + `ziokt.peer_directory` 社区中继（零内容密钥暴露），并签发 `ziokt.peer-advert.v1` 节点广告；对外流量经共享策略 `PeerDirectory` Gossip 或签名 **Peer Card** 选出的 2–4 跳嵌套 TLS 1.3 `MemoryBIO` 节点转发（自动排除本机），强制证书指纹钉扎与远端 DNS，BitTorrent 经内置回环 SOCKS5 桥接走多跳通道。关闭互惠中继参与将自动禁用社区多跳出站。
2. **自动匿名回退**：若尚未配置社区多跳中继或目录，自动探测并切换至本机已运行的 **Tor**（`9050`/`9150`）或 **I2P**（`7656`/`4444`）。
3. **严守断网底线**：若多跳代理与 Tor/I2P 均不可达，默认直接拦截明网外连（`PRIVACY_BLOCKED`），仅在运维人员显式开启 `ZC_ALLOW_CLEARNET=1` 或 `clearnet_opt_in` 时才允许明网通信。

---

## 安全与完整性验证

- **后量子双签名发行验真**：每版均以 `Ziokt-TNS`（`PQ Standard`：**ML-DSA-65 + Ed25519**）签署全部文件清单。可执行 `python3 -c "import identity; print(identity.verify_release())"` 或通过环境变量 `ZC_PUBLISHER=<publisher.id>` 钉扎发布者身份。
- **订阅源私有可见性隔离**：所有导入馆藏默认为 `visibility: "private"`，不出现在未鉴权 `/feeds/*` 输出中；携带 `Authorization: Bearer <admin.key>` 可订阅私有馆藏，或单独将公开文献切换为 `public`。
- **联邦创世安全门禁**：[`SaveAnna-federation.json`](./SaveAnna-federation.json) 标注为 `template_only: true`，启动正式多验证者链请使用 `governance.init_federation_genesis(...)` 填入真实独立公钥，系统会自动拒绝任何占位符字符串。

---

## 开放协议与标准兼容

| 开放标准 / 协议 | 接口路径 / 模块 |
| :--- | :--- |
| **RFC 8493 BagIt 1.0** | `POST /api/bagit`、`POST /api/bagit-verify`（`preservation.py`） |
| **RFC 3977 NNTP** | 可选本机回环 `127.0.0.1:8119`（`reader_hub.py`） |
| **Atom 1.0 / RSS 2.0 / JSON Feed 1.1 / OPML 2.0** | `/feeds/{all,library,netnews}.{atom,rss,json}`、`/feeds/subscriptions.opml` |
| **OPDS 1.2** | `GET /opds` |
| **Prometheus OpenMetrics 0.0.4** | `GET /metrics` |
| **Model Context Protocol (MCP)** | `python3 mcp.py`（23 项只读 JSON-RPC stdio 工具） |

---

## 大规模馆藏性能与内存基准

在单台 2 vCPU Linux 节点上运行 `python3 benchmark_scale.py --books 1000 --articles 300 --blocks 100 --rs-mib 4` 实测（`tracemalloc` 峰值 Python 堆内存）：

| 测试场景 | 规模 | 耗时 / 吞吐 | 峰值堆内存 |
| :--- | :--- | :--- | :--- |
| 私有馆藏流式入库（Fabric + UFS） | 1,000 本书 | 25.4 ms/本 | 0.48 MiB |
| 书架全量列表（缓存命中） | 1,001 本书 | 87.7 ms | 4.57 MiB |
| Atom 1.0 订阅源渲染 | 1,001 本书 | 29.1 ms | 0.59 MiB |
| Swarmholler FTS5 建库 / 排序检索 | 25,386 条目录 | 194.5 ms / 23.8 ms | 3.50 / 0.13 MiB |
| Netnews 树状线索列出 / SQL 未读聚合 | 300 篇文章 | 12.4 ms / 1.7 ms | 0.90 MiB |
| Netnews 跨节点签名事件增量同步 | 301 条事件 | 344.3 ms | 0.56 MiB |
| 多验证者共识验签导入与终局推进 | 100 区块（2-of-3） | 258.4 ms | 0.14 MiB |
| 纯 Python GF(2⁸) RS(4,2) 编码 / 2 损恢复 | 4 MiB（丢 2/6 片） | 4.14 s / 5.09 s | 7.0 / 8.0 MiB |

---

## 测试与更新日志

```bash
python3 -m unittest test test_v02 test_v03 test_v04 test_v06 test_v07 test_v08 \
  test_v09 test_v10 test_v12 test_v13 test_v14 test_platform test_gui -v
python3 benchmark_scale.py --books 1000 --articles 300 --blocks 100 --rs-mib 4
```

完整版本演进与修订记录请参阅 **[`CHANGELOG.md`](./CHANGELOG.md)**。
