# 知藏 1.4.0 · Ziokt Library, Netnews & Community Multi-Hop

### 1.4.0 新增与审计修复：默认 Ziokt 社区多跳代理、生产级多验证者共识与分叉重组、Elephant 跨故障域调度、Netnews 跨节点同步与 ZSA 通用打包修复

- **修复 1.3.0 ZSA 打包缺陷（`build_release.py`）**：彻底移除旧 8 MiB 时代遗留的 `native/etp` ZIP-LZMA (`compress_type=14`) 特例，全包统一采用标准 `ZIP_DEFLATED`（PKZIP 2.0），确保 Linux / macOS / Windows / FreeBSD 原生 `unzip` 与 Python `zipfile` 100% 完整解压且 `identity.verify_release()` 零缺失通过；并在打包末尾内置自动化解压复验门禁。
- **默认代理模式切换为 Ziokt 社区多跳代理（`privacy.py`）**：直接集成 Ziokt 原生 `ziokt.peer_proxy`（2–4 跳嵌套 TLS 1.3 `MemoryBIO` + 证书指纹钉扎）与 `ziokt.peer_directory`（签名社区对等发现 + ANO 路由准入），并内置回环 RFC 1928 SOCKS5 桥接（`MultiHopSocksBridge`）供 BitTorrent / `libtorrent` 无缝复用；默认模式为 `ziokt_multihop`（无可用多跳节点时自动回退至 Tor / I2P，严守 Fail-Closed 绝不静默泄露明网 IP）。
- **生产级纯 Python 多验证者共识、权限校验与分叉处理（`chain_node.py` + `governance.py`）**：
  - 区块头包含规范化 SHA-256 Merkle `tx_root`、`validator_set_hash`、Ed25519 提议者签名（`Ziokt/Zhicang/chain-block/v1`）与多验证者提交见证（`Ziokt/Zhicang/chain-commit/v1`）。
  - 导入校验严格核对区块哈希、交易哈希与签名、提议者/见证者/发布者权限及撤销列表、M-of-N 法定门限与权益累计权重（防伪造权重），并对同高双签（Equivocation）实时落盘密码学证据（`equivocations` 表）。
  - 维护完整候选分叉库（`block_store` + `tx_store`），基于确定性 PoS 重链 + 高度 + 字典序分叉选择规则执行原子链重组（Reorg），并受 `≥2/3` 权益终局检查点（`finalized_height`）保护；`SaveAnna-federation.json` 明确标注模板状态，新增 `governance.validate_federation_genesis` / `init_federation_genesis` 严禁占位公钥启动。
- **Elephant 跨故障域调度与入库自动 RS(4,2) 编码（`elephant.py` + `library.py`）**：新增 `auto_erasure_on_ingest`（默认对 `≤32 MiB` 馆藏在满足 1.5 GiB 安全底线时自动生成 RS(4,2) 冷备）、故障域注册表（远端 HTTP/匿名对等节点与独立冷备目录）、反亲和分片分布规划（`plan_stripe_placement` / `distribute_erasure_object`）与跨节点拉片自愈。
- **Ziokt Netnews 跨节点同步与本机订阅私有书目隔离（`reader_hub.py` + `app.py`）**：
  - 复用 `ziokt.content_fabric` 原生签名事件流（`export` / `ingest` + 持久化增量游标 `cursors` + 钉扎节点公钥），实现多节点双向 Netnews 讨论同步（`/api/news/sync/export`、`cli.py news peers/peer-add/sync`）。
  - 修复未鉴权 `/feeds/*` 私有书目可见性控制：未携带 `Authorization: Bearer <admin.key>` 时默认仅以 `@anonymous` 视图输出显式标记为 `public` 的馆藏与公共新闻组，私有馆藏绝不泄露；支持 CLI/Web 逐书切换 `private` / `public`。
- **大规模馆藏性能与内存优化及压测（`benchmark_scale.py`）**：重构 `reader_hub.sync_books`（批量查库 + 内存缓存跳过重复磁盘嗅探）与 `list_groups`（单 SQL 统计未读），提供可复现压测工具验证千书、25,386 目录、百帖与多验证者区块导入的内存与延迟表现。

### 1.3.0 新增：Ziokt Library 多格式阅读器、Netnews 新闻组、RSS/Atom/OPML 与多语言国际化（i18n）

- **Ziokt Library 全格式阅读体验（`reader_hub.py` + `library.html` [`GET /library`]）**：
  - 复用 `ziokt.library_formats`、`ziokt.library_personal` 与跨平台阅读引擎，在 Linux / Windows / macOS / BSD 四端对称支持 **EPUB 3（含目录 TOC 与封面提取）**、**PDF（`pypdfium2` / `pypdf` / `pdftotext` / 内置零依赖纯 Python `/FlateDecode` 流解析器 + 本地沙箱矢量视图）**、**CBZ 漫画（含 `ComicInfo.xml` 解析、防压缩包炸弹与纯 Python PNG/JPEG/GIF/WEBP 尺寸校验）**、**Markdown**、**HTML（惰性去脚本）**、**TXT** 与 **ZIP+Text** 在线阅读。
  - **AEAD 认证加密个人阅读资产（`PersonalLibrary`）**：阅读进度、书签（Bookmarks）、读书笔记（Notes）与藏书夹（Collections）均采用 HKDF 独立派生密钥进行本地 AES-GCM 加密保存；支持基于 `ziokt.library_metadata` 的 BCP-47 多语言书目（`localized_metadata`）。
- **Ziokt Netnews 分布式讨论新闻组与 RFC 3977 NNTP（`reader_hub.py`）**：
  - 预置 `saveanna.general`、`saveanna.endangered`、`zhicang.library`、`zhicang.governance` 四大公共讨论组，支持按 `References` 线索树状回复、已读/未读同步、全文检索与馆藏对象附件引用；可选开启本机回环 `127.0.0.1` RFC 3977 NNTP 服务供 Thunderbird / Pan / Slrn 连接。
- **RSS 2.0 / Atom 1.0 / JSON Feed 1.1 / OPML 2.0 与匿名外部订阅阅读器**：
  - 复用 `ziokt.content_feeds` 原生输出 `/feeds/{all,library,netnews}.{atom,rss,json}`（支持 `?group=` 按新闻组订阅）及 `/feeds/subscriptions.opml`；内置外部 RSS/Atom/JSON 订阅阅读器，默认强制经 `privacy.fetch_url`（Tor / I2P / SOCKS5 防泄露路由）拉取并严格拦截 XML `DOCTYPE`/`ENTITY` 外部实体。
- **全客户端覆盖（CLI + Web `/library` & `/desktop` + 原生 Qt6 + 原生 Tk）与四语种 i18n（`i18n.py`）**：
  - 新增全功能命令行客户端 `cli.py`（涵盖 `status`、`search`、`library`、`news`、`feeds`、`i18n`）。
  - 全端（CLI `--lang`、Web `/` & `/library` & `/desktop`、Qt6 `gui_qt.py`、Tk `gui_tk.py`）支持 **简体中文（`zh-CN`）、繁體中文（`zh-TW`）、English（`en`）、日本語（`ja`）** 实时切换，并开放**外部可扩展 JSON 语言包体系**（支持 `{data_dir}/locales/*.json`、`ZC_LOCALES_DIR`、`/api/i18n/template` 模板导出、Web `+i18n` 与 `cli.py i18n install/remove` 动态扩展任意 BCP-47 语种及 `ltr`/`rtl` 排版方向）；MCP 只读工具扩充至 **23 项**（新增 `newsgroups`、`feeds`、`i18n`）。
- **彻底打破陈旧 8 MiB / 16 MiB 单件体积限制**：依托 Ziokt 原生 CDC/Merkle 分块存储与 `capacity(...)` 策略，将 `app_center.MAX_ARTIFACT` 与 `artifacts.MAX_ARTIFACT` 默认提升至 **256 MiB**、`library_formats.MAX_SOURCE` 提升至 **128 MiB**、`safefs.MAX_FILE` 提升至 **64 MiB**、`reader_hub.MAX_BOOK_READ_BYTES` 提升至 **256 MiB**（均可通过 `ZIOKT_*` 环境变量按需调整）。

### 1.2.0 新增：默认反溯源保护、多验证者联邦治理、四端完整 Ziokt 实例、Elephant RS(4,2) 与大众搬运工具

- **默认反溯源路由（`privacy.py`）**：默认 `auto_onion` + 禁明网回退（Fail-Closed），支持 Tor SOCKS5、I2P SAM 3.1 / HTTP 代理与纯 Python RFC 1928 远端 DNS SOCKS5，BT 会话自动启用 `anonymous_mode` 并禁 UDP DHT/UPnP/LSD。
- **多发布者/多验证者联邦治理与跨平台原生链（`governance.py` + `chain_node.py` + `ziokt_instance.py`）**：Ed25519 M-of-N 门限提案投票，纯 Python 跨平台 SaveAnna SQLite 链引擎与 12 子系统完整 Ziokt 独立实例。
- **Elephant 默认开启与 GF(2^8) Cauchy `RS(4, 2)` 细粒度纠删码冷备（`erasure.py` + `elephant.py`）**：严格守护 `1.5 GiB` 磁盘安全红线并支持分片损坏自愈；集成通用搬运与迁移工具 `migrator.py`（本地文件夹 / Calibre / Zotero / qBittorrent / BagIt / OPDS / `.zcmigrate.zip`）。

### 1.1.0 新增：各端原生桌面 GUI（qBittorrent 风格三栏工作台）

参照 Save Anna 成员最熟悉的 **qBittorrent / BitComet** 桌面客户端界面（顶部工具栏 + 左侧状态/类型/来源筛选树 + 中央 Swarmholler FTS5 资源列表 + 底部 6 标签详情面板 + 底部状态栏），提供三种全平台无缝衔接的图形界面：

- **Qt6 原生桌面客户端（`gui_qt.py`，自动兼容 `PySide6` / `PyQt6`）**：与 qBittorrent 同源 Qt6 图形库，支持 Windows 10/11、macOS、Linux、FreeBSD/OpenBSD/NetBSD，内置浅色/深色 Fusion 主题。安装可选依赖：`pip install -r requirements-gui.txt`。
- **零外部依赖 Tk 原生桌面客户端（`gui_tk.py`，标准库 `tkinter.ttk`）**：Windows 与 macOS 官方 Python 开箱即用，与 Qt6 保持完全一致的三栏布局与 6 标签功能面板。
- **桌面工作台 Web UI（`desktop.html`，入口 `GET /desktop`）**：无头服务器或经 SSH 隧道访问时打开 `http://127.0.0.1:8791/desktop` 即可获得同等 qBittorrent 三栏体验（深色/浅色切换、限速热更新、BagIt 导出、位腐烂巡检、Elephant 配额、区块时间线），托管转发模式严格隔离（返回 `404`）。
- **统一桌面入口与系统快捷方式（`gui.py` + `gui_core.py`）**：
  - `python3 gui.py --start-server`：自动按 `Qt6 → Tk → Web (/desktop)` 顺序启动；支持 `--backend auto|qt|tk|web` 与 `--check` 诊断。
  - `python3 gui.py --install-shortcut`：自动创建各平台原生启动图标（Linux/BSD XDG `.desktop`、macOS `~/Applications/Zhicang.app`、Windows 开始菜单 `Zhicang GUI.cmd`）。

### 1.0.1 新增：跨平台支持（Linux / Windows / macOS / BSD）

- **跨平台兼容层（`platform_compat.py` + `run.py`）**：
  - 支持 **Linux（x86_64 / arm64）**、**Windows 10/11**、**macOS（Intel / Apple Silicon）**、**FreeBSD / OpenBSD / NetBSD**。
  - **Windows 安全隔离文件存储（`PortableConfinedFiles`）**：在无 `dir_fd`/`O_NOFOLLOW` 的 Windows 上自动启用组件名校验、保留设备名（`CON`/`NUL`/`COM1` 等）拦截、符号链接/重解析点（Reparse Point）全路径拒绝与原子写入替换；Linux/macOS/BSD 继续使用原生 `dir_fd + O_NOFOLLOW`。
  - **跨平台系统调用抽象**：统一处理默认数据目录（Windows `%LOCALAPPDATA%\Zhicang\data`、macOS `~/Library/Application Support/Zhicang/data`、BSD/Linux `~/.local/share/zhicang/data`）、磁盘预分配（无 `posix_fallocate` 自动回退 `truncate`）、`st_blocks` 兼容、子进程组隔离与终止（`CREATE_NEW_PROCESS_GROUP` vs `start_new_session`）、以及 `tns.py` 跨平台管道超时读取（不依赖 Windows 不支持的 `select` 管道）。
  - **平台能力自检接口**：新增 `GET /api/platform` 与 MCP 工具 `platform`（共 **16 项**只读工具），明确返回当前平台支持的能力矩阵（核心馆藏、BagIt、位腐烂巡检、OPDS 1.2、OpenMetrics、Swarmholler、Elephant、挑战-响应互证、MCP、志愿客户端均全平台原生可用；Corium Shell 节点需 POSIX/bash，原生 ETP 二进制随包提供 Linux x86_64 版本，其他平台自动检测不误报）。
- **跨平台安装与启动**：
  - **Linux / macOS / FreeBSD / OpenBSD / NetBSD**：`curl -fsSL https://cp.2u.quest/zhicang/install.sh | bash`（自动兼容 `sha256sum` / `shasum -a 256` / `sha256 -q`，无 `flock` 时自动切换原子目录锁；Linux x86_64 默认启用完整 Corium+SaveAnna 节点，macOS/BSD 自动安装独立验证模式并由 `run.py` 启动）。
  - **Windows 10/11（PowerShell）**：`irm https://cp.2u.quest/zhicang/install.ps1 | iex` 或本地执行 `.\install.ps1 -BundlePath .\zhicang-1.0.1.zsa`（核验 SHA-256、创建独立 `.venv`、安装 `cryptography==50.0.1`、验签 `identity.verify_release()` 并启动 `run.py`）。
  - **通用手工启动**：任意平台解压 `.zsa` 后安装 `requirements.txt` 并执行 `python3 run.py`（Windows：`py -3 run.py`）。

### 1.0.0 正式版新增（融合主流开源档案与保存标准）

- **RFC 8493 BagIt 标准归档导出与离线验真（`preservation.py`）**：参考美国国会图书馆 `bagit-python` 标准，管理台一键导出标准 BagIt v1.0 ZIP（含 `bagit.txt`、`bag-info.txt`、`manifest-sha256.txt`、`tagmanifest-sha256.txt`、`data/<sha256>`），支持离线校验 `POST /api/bagit-verify`，脱离知藏软件数十年后仍可用标准 `sha256sum` 完整恢复。
- **OCFL / ZFS 风格位腐烂巡检（Bit-Rot Scrubbing）**：管理台与 `POST /api/scrub` 支持全量双副本巡检与可选自动修复，生成带实例签名的 `scrub-report.json`（`Ziokt/Zhicang/scrub/v1`），对外只读接口 `GET /api/preservation`。
- **OPDS 1.2 开放目录协议（`GET /opds`）**：参考 Calibre / KOReader / Kiwix，提供标准 Atom+OPDS 1.2 分页目录（含 Dublin Core 字段、筛选与检索），可直接被各类开源电子书阅读器订阅浏览。
- **Prometheus / OpenMetrics 可观测性（`GET /metrics`）**：输出 `0.0.4` 文本格式公共运行指标（馆藏健康计数、SaveAnna 链高度、DHT 节点数、历史做种数、贡献进度、互证见证数、Elephant 配额与磁盘余量，不含私密字段）。
- **Elephant 内容寻址分片存储（`elephant.py`）**：在配额控制之上补齐真实分片存取（`put_shard` / `get_shard` / `verify_shard` / `delete_shard` / `list_shards`），按 SHA-256 去重寻址并强制校验 `1.5 GiB` 安全余量与 16 MiB 单分片上限；接口 `POST /api/elephant-put`、`POST /api/elephant-shards`。
- **防重放随机字节挑战-响应存储证明（`attest.py`）**：新增 `create_challenge` / `answer_challenge` / `verify_challenge_response`（签名域 `Ziokt/Zhicang/challenge/v1` 与 `challenge-response/v1`），拒绝自挑战并独立核验对端对随机字节区间的真实持有；接口 `POST /api/challenge`。
- **Swarmholler 多条件排序与容量范围检索（`swarmholler.py`）**：新增 `min_gb`、`max_gb` 与 `sort`（`relevance` / `seeders_asc` / `seeders_desc` / `size_asc` / `size_desc`）。
- **SaveAnna 区块浏览器目录存证时间线（`explorer.py` + `explorer.html`）**：新增 `/api/explorer/catalogs` 与一键“目录存证时间线”视图，按区块高度纵览历史目录快照演进。
- **跨 systemd 单元统一 BT 策略共享**：`zhicang`、`zhicang-share`、`zhicang-saveanna` 通过只读隔离目录共享同一 `bt-policy.json`（不暴露 `private/admin.key`），管理台修改约 5 秒内对两条 BT 链路同时热生效。
- **MCP 1.0.0（15 项只读工具）**：新增 `explorer`、`preservation`、`metrics` 工具。
- **底层升级至 Ziokt Fluorine 9.0.8**：修复 `content_fabric.py` 无限配额（`quota=None`）与可配置上传/入库速率限制（`upload_rate` / `book_rate`），及 `chunkstore.py` 无限配额（`disk_bytes=None`）在 `begin`/`put`/`repair` 中的边界问题。

### 0.9.0 新增与完善

- **MCP `swarmholler` 完整检索接口（`mcp.py`）**：无参数调用返回索引状态，传入 `q`（及可选 `source`、`level`、`is_metadata`、`limit`、`offset`）执行本地 FTS5 BM25 全文检索。
- **历史目录持久化与重启回溯恢复（`mesh.py`）**：新增 `recent(limit)`、`history.json` 原子持久化；节点启动时自动从 `chain.db` 回溯最近 `ZC_HISTORY_SEEDS` 个历史目录并恢复同时做种。
- **发布者撤销支持（`mesh.py`）**：新增 `ZC_REVOKED_PUBLISHERS`（支持完整公钥或 SHA-256 指纹），`active_publishers()` 自动排除已撤销发布者。
- **Elephant 写入配额校验（`elephant.py` + `app.py`）**：新增 `check_allocation(data_dir, size_bytes)` 及 `POST /api/elephant` 的 `check_bytes` 模式，校验启用状态、有效配额与 `1.5 GiB` 安全余量底线。
- **版本统一**：`identity.py`、`install_zsa.py`、`tns.py`、`mcp.py`、`index.html`、`explorer.html`、`app.py` 全部统一为 `0.9.0`。

### 0.8.0 新增与修复

- **内置 SaveAnna 区块链浏览器（`explorer.py` + `explorer.html`）**：直接复用 `ziokt.explorer.ChainExplorer` 只读视图，默认浏览 `SaveAnna` 链。页面入口 `/explorer`，API 入口 `/api/explorer/chains`、`summary`、`activity`、`blocks`、`transactions`、`block/<h>`、`transaction/<tx>`（自动解码知藏 `ziokt_content` 目录承诺）。
- **Swarmholler 本地离线搜索引擎（`swarmholler.py`）**：基于目录快照构建 SQLite FTS5 索引（增量指纹刷新、BM25 排序、中文子串回退），提供 `GET/POST /api/swarmholler` 与 MCP 工具 `swarmholler`。
- **Elephant 闲置硬盘分布式存储（`elephant.py`）**：默认关闭的配额与磁盘安全余量控制器（默认保留 `1.5 GiB` 安全底线），提供 `GET/POST /api/elephant` 与 MCP 工具 `elephant`。
- **修复 0.7.0 复核发现的问题**：
  - `attest.py` 互证计票改为严格按 **`(chain, sha256, subject_key)`** 分组计算，防止不同对象各 1 个见证误判为 `cross_verified`。
  - `mesh.py` 支持保留历史目录持续做种（`ZC_HISTORY_SEEDS`，默认 `5`，`0` 为全部保留）及多发布者列表（`ZC_PUBLISHERS` / 全部 `genesis_validators`）。
  - `saveanna.py` 根据队列参数（`active_downloads`/`active_seeds`）动态启用/禁用 `auto_managed`，使并发队列配置真正生效。
  - `install_zsa.py`、`tns.py`、`mcp.py`、`identity.py` 版本号统一为 `0.8.0`。

### 0.7.0 新增（高优 + 中优）

- **统一 BT 策略与热加载（`bt_policy.py`）**：`mesh.py` 与 `saveanna.py` 共享同一套策略模型，支持配置上传/下载限速（`upload_limit_kib` / `download_limit_kib`）、最大连接数（`connections_limit`）、并发下载/做种队列（`active_downloads` / `active_seeds`）、停滞自动重公告（`stall_retry_seconds`，触发 `force_reannounce()` 与 `force_dht_announce()`）及**默认关闭、显式可选**的 NAT 穿透（`enable_upnp` / `enable_natpmp` / `enable_lsd`）。修改后约 5 秒内自动热加载，无需重启做种进程。
- **对应环境变量**：`ZC_BT_UPLOAD_KIB`、`ZC_BT_DOWNLOAD_KIB`、`ZC_BT_MAX_CONNS`、`ZC_BT_ACTIVE_DOWNLOADS`、`ZC_BT_ACTIVE_SEEDS`、`ZC_BT_UPNP`、`ZC_BT_NATPMP`、`ZC_BT_LSD`、`ZC_BT_STALL_RETRY_SECONDS`、`ZC_BT_POLICY_FILE`。管理员可在 `/manage` 或 `POST /api/bt-policy` 持久化至 `data/private/bt-policy.json`；公开只读接口 `GET /api/bt-policy`。
- **跨节点互证回执（`attest.py`）**：独立签名域 `Ziokt/Zhicang/attestation/v1`，与单机自报贡献快照（`contribution.py`）严格分离。内置防自证（`observer != subject`）、按 `(observer, sha256, subject)` 去重、24 小时新鲜度窗口（TTL）与签名校验；支持 `unverified` / `single_witness` / `cross_verified`（≥2 独立非自证节点）聚合。接口：`GET /api/attestations`、`POST /api/attest`、`POST /api/attest-local`（管理鉴权），CLI：`python3 attest.py verify <receipt.json> --key <pubkey>`。
- **MCP 更新**：`serverInfo.version` 升至 `0.7.0`，新增只读工具 `bt-policy` 与 `attestations`。

### 默认加入 SaveAnna

一键包使用随附的 Corium、App Center、ETP、Content Fabric 与 libtorrent。普通节点独立生成密钥，固定 SaveAnna 创世配置、种子 TLS 证书和第 1 块检查点。自动启动原生共识监听、DHT、区块同步、BT 和 CBB 公告同步。当前初始 PoS 验证者为创始节点，加入不授予验证者资格。此链由知藏独立运行，与 Save Anna 网站无隶属关系。安装即向对端公开 IP，可能消耗带宽、存储与计算资源。仅自动分享公开目录，私有书目、正文、密钥及用户任务不自动上链。

创始节点每小时 23 分将最新目录的记录数、濒危数、时间、SHA-256、字节数及 BTIH 打包为 ziokt_content。节点检查链中区块及交易，从 BT 获取目录并校验后做种。磁盘位置 data/swarm/SaveAnna/，历史目录保留。浏览器 /manage 中可签名广播及读取 CBB 公告。转发保留作者签名，节点需能验证作者公钥。公告按 CBB 政策过期。默认节点间使用 TCP 19734、20734，BT 为 TCP/UDP 48856，本机 Corium 网关 21734。DHT 路由数不是验证者数量。

切换到已有兼容链时，使用新目录及该链运营者提供的创世文件、节点 ID、证书和地址。新链由其创世第一验证者发布兼容目录。可按如下方式执行。

    curl -fsSL https://cp.2u.quest/zhicang/install.sh | env ZC_HOME="$HOME/.local/share/other" ZC_CHAIN=Other ZC_GENESIS=/path/genesis.json ZC_SEED_ID=替换为64位节点ID ZC_SEED_CERT=/path/seed.pem ZC_PEER=seed.example.org ZC_SEED_PORT=18734 ZC_SEED_BT=48856 ZC_PORT=8792 ZC_DHT_PORT=18735 ZC_GATEWAY_PORT=21735 ZC_BT_PORT=48857 bash

再次启动自选链时保留同样参数。DHT 的 TLS 端口为基准端口加 1000 和 2000。管理端口冲突时请改用空闲端口。停止可在安装目录执行 kill -TERM "$(cat server.pid)"。脚本不设置系统开机服务。已有宿主的 ZSA 使用宿主节点，需另开节点时设置 ZC_NODE=1 和 ZC_DATA 并准备原生依赖。ZSA 签名网络仍是 Ziokt-TNS，数据链独立选择。

## 快速安装

    curl -fsSL https://cp.2u.quest/zhicang/install.sh | bash

Corium 系统依赖为 GNU coreutils、findutils、curl、git、tar、patch、make、gcc、openssl、awk、sqlite3、bc、jq、xxd、rsync、iproute2、procps、lsof、unzip。缺少 Python 辅助模块时脚本使用 pip 安装到应用目录。
适用普通用户、Linux x86-64、glibc 2.34+、标准 CPython 3.11–3.13（含 SQLite FTS5、lzma）、OpenSSL 3、zstd、curl、bash、flock、sha256sum。脚本信任该 HTTPS 站点，核对整包 SHA-256 和发布者，再由随附的 Ziokt Fluorine App Center 安装签名 ZSA。包含应用所需运行时与 Python 依赖，默认启用 SaveAnna 共识与 P2P，不修改已有 Ziokt 服务。默认目录 ~/.local/share/zhicang，可通过 ZC_HOME 指定空目录，ZC_PORT 指定端口。启动后访问 http://127.0.0.1:8791/ 。重启机器后再次运行安装命令即可，保留 data 目录。后台日志 server.log，进程号 server.pid。不要把安装目录指向系统版服务目录。

## 签名贡献快照

看板可下载当前实例签发的 JSON。通过独立可信渠道取得该实例 /api/identity 的 public_key。在安装目录运行

    PYTHONPATH="$PWD/deps" python3 installed/zhicang/contribution.py 快照.json --key 实例公钥

签名覆盖采样时间、版本及匿名任务计数。签名只能证明该实例的声明，无法独立证明第三方收到数据。上传仅统计当前会话。按任务顺序和大小连续观察，采样中断超过三分钟重新计时，十分钟无下载变化提示检查分片。报告不含磁力链接、文件路径或对端地址。

本机入口 http://127.0.0.1:8791/ ，管理台 http://127.0.0.1:8791/manage 。服务只绑定回环地址。异机访问可在自己的电脑运行 `ssh -N -L 8791:127.0.0.1:8791 用户名@服务器` 后打开上述地址。仅向受信任的管理员开放登录。不要将本服务直接暴露到公网。

## 0.6.0 双模式发行

同一个 ZIP 格式的 .zsa 制品可由 Python zipfile 独立解压，或提交给 Ziokt App Center。独立与托管模式都有应用 ID zhicang、版本 0.6.0、Ziokt-TNS 网络、同一发布者和双签名文件清单。每个数据目录使用独立实例密钥，GET /api/identity 返回签名声明。不要把发布者凭据理解为平台官方背书。本机生产网关的信任清单未修改。升级前请核对单独取得的发布者指纹和制品哈希。设置 ZC_PUBLISHER 可固定发布者。身份绑定校验失败时服务拒绝启动。

独立安装在 Linux x86-64 中使用 python3 -m zipfile -e zhicang-0.6.0.zsa ./release，进入 release/zhicang，按下文安装依赖并运行。默认每小时同步。可设置 ZC_PORT 和 ZC_DATA。脚本方式运行 TNS 需导出同一 ZC_DATA。两个本机 UDP 端口仅允许同时运行一轮 TNS 验证。MCP 和志愿者客户端默认使用 8791，MCP 可设置 ZC_PORT。持久化数据目录单独备份。

ZSA 安装请解压发行套件，在已安装 Ziokt Fluorine 9.0.6 和上述依赖的环境中执行下列命令。REPO 指包含 Ziokt 子目录的发行根目录。发行套件含两个公钥凭据、签名策略、签名清单与程序，不含签名私钥。先从独立可信渠道核对 publisher.id，再将 PUBLISHER 设为核对后的值。

    python3 install_zsa.py test --publisher "$PUBLISHER" --repo "$REPO" --home "$HOME/zc-test"
    python3 install_zsa.py install --publisher "$PUBLISHER" --repo "$REPO" --home "$HOME/zc-host"
    python3 install_zsa.py run --publisher "$PUBLISHER" --repo "$REPO" --home "$HOME/zc-host"

test 先拒绝被改动的制品，再执行正式签名校验、安装、托管和路由检查，最后停止临时实例。install 将发布制品安装到专用本地 App Center。run 启动独立 ManagedDynamicHost 管理进程。共享网关须由其管理员事先授予 zhicang 发布者权限，使用原生 AppCenter.publish(envelope, artifact_bytes) 和 ManagedDynamicHost.deploy("zhicang.corix","zhicang","0.6.0",health_path="/api/health")。清单有效期见 manifest.json。原生网关对象存储单件上限 8 MiB，制品采用 ZIP LZMA 压缩 ETP 可执行文件。此约束不限制馆藏大小。

托管的 /app/zhicang.corix/ 仅展示公开快照。转发请求不开放管理和写入。管理台在宿主机直接访问分配的回环端口。主站与本机独立服务通过 8791 分离。GET /api/components 提供构建时组件清单、实时网关和本地集成能力。构建时找到源代码不代表对应服务在线。管理台支持 Atom、签名分块证明、TRI/TC16 格式检查及 DCPM 志愿者程序暂存。POST /api/feed 支持 atom、rss、json 和 offset，需管理员身份。/api/proof 可指定 index。格式检查和包暂存均不执行馆藏程序。副本分配通过 ANO 核对复制授权、完整性、节点状态和容量。

本机公网测试链接 https://cp.2u.quest/zhicang/ 。Nginx 仅提供独立静态文件；zhicang-public.timer 每分钟更新副本。该站点配置仅适用于本机。不要将服务器证书或密钥复制到新安装。

## Save Anna 元数据计划

0.6.0 支持独立可选的 libtorrent 元数据任务，公网展示匿名任务计数与签名。安装包不会自动认领官网资源。已部署机器在官网将贡献容量填为 10 GB，选择仅元数据、濒危优先、跳过死种并下载清单。官网生成的是本地任务清单，空间由本机预留。清单保存在 /etc/zhicang-saveanna.plan。程序仅接收匹配的元数据包，并以实际文件大小校验总额。没有导入书籍或音频。项目额度是这次指定的 10,000,000,000 字节，不限制其他馆藏。BT 会向对端公开本机网络地址。上传统计按本次会话累计。状态查询 GET /api/contribution，MCP 工具 contribution。

可选客户端依赖 libtorrent 2.1.3.0，本机安装目录 /opt/zhicang-bt，运行单元 zhicang-saveanna.service。重启会重新核验文件。停用可执行 systemctl disable --now zhicang-saveanna.service，已分配文件及预留文件保留。独立安装若自行启用，先设置计划路径和预算，确认实际磁盘空间与分发授权，配置 ZC_REPORT 指向可读的 report.json。未配置计划时不会占用空间。

## 0.3 版本说明

- 公共门户在每次同步成功后生成于数据目录 public.html。该单文件只含公开统计与目录，可独立打开。发布时只提供这个文件，切勿公开整个数据目录或管理后台。
- 新节点默认不设上限。馆藏大小、件数、节点数、分块数、查询总数、快照大小与历史条数没有知藏预设配额。三个 systemd 单元均未设置 MemoryMax。调整只涉及知藏私有副本，生产 Ziokt 配置不变。
- 仍受硬件、文件系统、内存、SQLite 整数范围、上游服务和原生协议约束。仍验证名称、权限、非空文件和哈希。网络空闲超时、分块大小、界面分页与审计周期不代表总量限制。
- 大文件使用 POST /api/upload，Bearer 管理员鉴权，application/octet-stream 正文，X-ZC-Meta 为 URI 编码后的 JSON（title、license、source、authorized）。管理台直接发送文件。旧 JSON/Base64 入口兼容小文件，会占用额外内存。导入不支持跨请求续传。
- 志愿节点使用 /api/replica 和字节偏移续传。客户端保留未完成的 .摘要.partial 文件，重启后接续下载，整件校验通过再原子替换。请同步升级 volunteer.py。取消分配后本地残片由设备主人清理。
- 大文件正文分块处理。原生清单、公共快照及搜索结果仍可能随数据量增长占用更多内存。每份馆藏需 UFS、Fabric 加密分块和数据库空间，恢复时还需要临时文件。没有固定磁盘保留量。写满可能影响同机服务，建议把大型馆藏放到独立卷。异常中断可能留下原生对象，需先备份再核查。

## 已部署服务器

在服务器终端运行 `sudo cat /var/lib/zhicang/private/admin.key`，复制到管理台密码框，不要向志愿者提供此密钥。源代码在 /opt/zhicang，数据在 /var/lib/zhicang。v0.3 程序备份位于 /opt/zhicang-v03-backup。程序与生产 Ziokt 的密钥、库和存储目录独立。

- `systemctl status zhicang` 查看运行状况。每日自动复查两份本机文件，每 30 秒最多处理一件到期记录。
- `systemctl start zhicang-sync` 立即采样。定时器每小时第 20 分钟运行，日志用 `journalctl -u zhicang-sync` 查看。
- `systemctl start zhicang-tns` 立即执行服务发现。定时器每小时第 10 分钟运行。
- `systemctl disable --now zhicang-sync.timer zhicang-tns.timer zhicang.service` 停用。备份应停服并等两个一次性任务结束后复制整个数据目录，包含 Fabric 密钥。密钥丢失会影响恢复。UFS 文件和注册表是明文，备份需限制访问。
- 统计由 https://saveanna.org/data/swarm_triage.json 提供。保留最新公共目录与全部已采集的分类汇总。超过 3 小时标记过期，刷新页面查看新数据。重复快照忽略，抓取或验证失败保留前次快照。单位沿用上游。零做种只代表本次未观测到完整做种者。

## 在另一台机器运行

Linux x86-64，Python 3.11+（本机 3.13），SQLite FTS5，cryptography 50.0.1。压缩包含本机 Fluorine 9.0.6 的 Python 模块、UFS 文件模块和原生 ETP 程序，供原部署方迁移和复核。ETP 需要兼容的 glibc、libcrypto.so.3 和 libzstd。请在非特权账户下运行。不要与已有实例争用端口。

    python3 -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt
    chmod +x run.sh native/etp
    ./run.sh

在新终端进入同一目录，激活上述环境后运行以下命令。手工启动不会安装定时器。

    export ZC_DATA="$PWD/data"
    cat "$ZC_DATA/private/admin.key"
    python3 app.py sync
    python3 tns.py
    python3 app.py export offline.html

首次运行从 assets/seed.json 读取公共快照。离线 HTML 只提供快照检索与 CSV 导出。未安装本机 Ziokt Gateway 时，网关栏显示未连接，其他服务仍可用。

## 保存与恢复

1. 进入管理台，填写题名、授权依据、来源并选择文件，确认授权。导入非空文件，管理台显示实际可用磁盘。当前版本不提供删除馆藏的界面。
2. 私有记录由原生 Content Fabric 建立并索引。文件分别由其分块存储及原生 UFS ConfinedFiles 保存，后者是专用本地目录，未接入生产 UFS 账号。按内容 SHA-256 去重，UFS 路径使用摘要。两份同机数据不能防范整盘损坏。
3. 选择“校验”或“全部校验”。如果 UFS 文件失效而 Fabric 完整，可选择“从 Fabric 修复 UFS”。Fabric 故障时先下载可读的 UFS 文件，保留原目录以便人工恢复。双份损坏需要独立备份。导入失败后原生库可能留有未索引对象，勿直接清理底层数据库。

## 志愿设备

先注册节点并保存一次性密钥。仅向允许持有该文件的设备分配任务。每个任务都需另行确认复制授权。使用独立设备时先建立上述 SSH 隧道，使用管理员配置的仅允许转发的受限 SSH 账户。设备只需要 volunteer.py 和 Python 3.11+。

    read -rsp "节点密钥 " ZC_NODE_KEY
    export ZC_NODE_KEY
    python3 volunteer.py "$HOME/zhicang-copies"

目标必须是用户自己的专用目录。加 --once 可执行一次。节点每 60 秒复核已存副本，3 分钟无心跳则标记离线。默认不限容量。可选 --limit-mib 100 或在管理台设置容量，若两者都有则采用较小值。原有节点容量设置保留，管理台调整容量时留空可取消。校验时间是客户端自报，不是独立存储证明。暂停、取消分配、撤销都不会远程删除设备已有文件。设备退出后自行清理副本。临时测试节点不会留在管理台。

## 档案馆员与 MCP

网页使用离线中文字符 n-gram 相似度和限定统计查询。支持概览、来源、元数据、容量、历史变化和网关状态，答复显示所用范围。无法概括正文。MCP 客户端可合并 mcp-config.example.json 中的配置，通过 stdio 启动 mcp.py，工具 ask、stats、history、search、network、identity、components 仅可访问公开统计和服务状态。未连接外部大模型，私有馆藏、密钥和管理操作不提供给 MCP。

## 接口和网络范围

- GET /health、/api/stats、/api/history、/api/catalog。目录行按名称、来源、容量 GB、做种数、上次做种数、等级编号、是否元数据排列。等级 0 至 3 分别为零做种、濒危、勉强、健康。
- GET /api/network 读取 8080 和 8185 的 /api/gateway/status。链高是本地观测。GET /api/discovery 返回最近一次原生解析记录，超过 2 小时返回 503。
- TNS 使用两个独立密钥、固定对端的本机 ETP 进程，UDP 28791 和 28792。每轮注册 zhicang.etp，并在第二个节点解析并检查目标和服务描述，再关闭进程。未对外公布或接入公共节点。
- POST /api/ask、/api/search 接收 JSON 对象 {"q":"问题或关键词"}。后者只检索公开目录。POST /api/findbook 查询私有馆藏，需要管理员 Bearer 密钥。/api/agent 仅接受节点密钥。
- 复验用 python3 -m unittest test test_v02 test_v03 test_v04 。已部署实例可在项目目录用 sudo python3 acceptance.py 校验 HTTP、MCP、网关和 TNS，脚本会临时注册节点，复制内置 CC0 手册并撤销该节点。

## v1.2.0 重大架构升级（四端完全对称 · 默认反溯源 · 真正去中心化 · RS 纠删冷备 · 通用搬运迁移）

1. **默认反溯源与匿名路由（`privacy.py` + `bt_policy.py` + `mesh.py` + `saveanna.py` + `corium.sh`）**
   - 默认模式 `auto_onion` 且 `allow_clearnet_fallback=False`（fail-closed 防泄露）：自动探测本机 Tor SOCKS5（`9050/9150` / Arti）、I2P SAM 3.1（`7656`）与 I2P HTTP（`4444`），复用 Ziokt 原生 `ziokt.tor_control` 与 `ziokt.i2p`。
   - 匿名状态下强制 libtorrent 开启 `anonymous_mode=True`、远端 DNS（RFC 1928 SOCKS5 `ATYP=0x03`）、禁用 UDP DHT / UPnP / NAT-PMP / LSD 并仅绑定 `127.0.0.1`；无匿名代理时默认拒绝裸连明网（公网专职中继可通过 `ZC_ALLOW_CLEARNET=1` 显式放行）。
2. **多验证者 / 多发布者去中心化联邦治理（`governance.py` + `SaveAnna-federation.json`）**
   - 打破单创始验证者半中心化模式：支持社区节点以 Ed25519 密钥签发/联合投票 `add_publisher`、`add_validator`、`revoke_publisher`、`rotate_key`、`set_quorum` 提案，社区发布者达 2 名以上后自动提升 M-of-N 法定人数至 `>= 2`，生效记录可锚定上链。
3. **四端能力 100% 对称 & 独立安装即完整 Ziokt 实例（`chain_node.py` + `ziokt_instance.py`）**
   - 新增纯 Python 跨平台 SaveAnna 链与区块同步引擎 `chain_node.py`（兼容 Corium 与 `ziokt.explorer.ChainExplorer` 同构 SQLite 表结构），Windows / macOS / BSD / Linux 均原生内置创世引导、目录/治理上链、区块浏览器与经由匿名代理的区块同步。
   - `ziokt_instance.py` 在每次独立启动时自动拉起 12 项 Ziokt 完整子系统（PQ 身份、Content Fabric + SafeFS、UFS + ANO、DCPM、SaveAnna 链 + 区块浏览器、联邦治理、跨平台 CBB 签名公告板、跨平台 TNS 节点发现、隐私匿名层、Elephant 纠删池、App Center ZSA）。
4. **Elephant 默认开启 + 细粒度 GF(2⁸) Reed-Solomon 纠删冷备（`erasure.py` + `elephant.py`）**
   - 默认启用并智能计算自动配额（严守 1.5 GiB 系统磁盘安全余量底线），采用纯 Python Cauchy `RS(4, 2)`（1 MiB 条带 → 256 KiB 细粒度分片，任意丢失或损坏 2/6 分片仍可逐字节无损重建并一键自愈）。
5. **面向大众的通用搬运与迁移工具 + 成熟开源生态融合（`migrator.py`）**
   - 一键导入：本地文件夹（自动解析 EPUB Dublin Core OPF / HTML 标题）、Calibre（`metadata.db`）、Zotero（`zotero.sqlite` + `storage/`）、qBittorrent / BitComet（纯 Python bencode `.torrent` 解析）、RFC 8493 BagIt ZIP 校验回导、匿名 OPDS 1.2 拉取。
   - 一键导出与跨系统迁移：Calibre 标准目录 + `metadata.opf`、BibTeX `.bib`、以及不含私钥的跨平台全量迁移包 `.zcmigrate.zip`（Windows ↔ macOS ↔ Linux ↔ BSD 无缝搬家）。
   - 三端 GUI（Qt6 / Tk / `/desktop`）同步升级至 8 标签工作台，状态栏实时显示隐私护盾、SaveAnna 链高与 RS(4+2) 分片池状态；只读 MCP 工具扩展至 20 项。
