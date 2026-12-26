"""Cross-client internationalization (i18n) for Zhicang CLI, Web, Qt6, Tk & API.

Presentation-only localization; cryptographic identifiers, chain commitments, and
signed payloads are never rewritten. Integrates with native ziokt.i18n and
ziokt.library_metadata (BCP-47 canonical language tags).
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / 'native'))
from ziokt import i18n as ziokt_i18n
from ziokt.library_metadata import language as canonical_language

SUPPORTED_LOCALES = ('zh-CN', 'zh-TW', 'en', 'ja')
BUILTIN_LOCALES = SUPPORTED_LOCALES
DEFAULT_LOCALE = 'zh-CN'
MAX_PACK_BYTES = 512 * 1024
MAX_EXTERNAL_PACKS = 64

LOCALE_NAMES = {
    'zh-CN': '简体中文',
    'zh-TW': '繁體中文',
    'en': 'English',
    'ja': '日本語',
}

LOCALE_DIRECTIONS = {
    'zh-CN': 'ltr',
    'zh-TW': 'ltr',
    'en': 'ltr',
    'ja': 'ltr',
}

MESSAGES = {
    'zh-CN': {
        'app.title': '知藏 · Zhicang',
        'app.subtitle': '分布式数字知识保存与馆藏阅读基础设施',
        'app.desktop_title': '知藏 · 桌面工作台',
        'app.library_title': '知藏 · Ziokt 图书馆与新闻组',
        'app.explorer_title': '知藏 · SaveAnna 区块浏览器',
        'nav.desktop': '桌面工作台',
        'nav.library': '图书馆 & 新闻组',
        'nav.explorer': '区块浏览器',
        'nav.opds': 'OPDS 1.2 目录',
        'nav.feeds': 'RSS / Atom',
        'nav.manage': '管理台',
        'nav.home': '观察站首页',
        'btn.refresh': '刷新',
        'btn.import': '导入馆藏',
        'btn.scrub': '位腐烂巡检',
        'btn.export_csv': '导出 CSV',
        'btn.set_key': '设置密钥',
        'btn.theme': '深色 / 浅色',
        'btn.search': '检索',
        'btn.save': '保存',
        'btn.open_reader': '打开阅读器',
        'btn.prev': '上一章/页',
        'btn.next': '下一章/页',
        'btn.add_bookmark': '添加书签',
        'btn.add_note': '保存笔记',
        'btn.new_collection': '新建藏书夹',
        'btn.add_to_collection': '加入藏书夹',
        'btn.post_article': '发布文章',
        'btn.reply': '回复',
        'btn.new_group': '新建新闻组',
        'btn.subscribe': '添加订阅',
        'btn.pull_feed': '拉取更新',
        'sidebar.status': '状态 (Status)',
        'sidebar.type': '类型 (Type)',
        'sidebar.sources': '来源 (Sources)',
        'sidebar.all_packages': '全部资源包',
        'sidebar.all_types': '全部类型',
        'sidebar.all_sources': '全部来源',
        'sidebar.metadata': '元数据',
        'sidebar.content': '内容包',
        'danger.0': '零做种',
        'danger.1': '濒危',
        'danger.2': '勉强',
        'danger.3': '健康',
        'col.name': '资源包名称',
        'col.source': '来源',
        'col.status': '状态',
        'col.seeders': '做种数',
        'col.delta': '较上次',
        'col.size_gb': '容量 GB',
        'col.kind': '类型',
        'col.title': '题名',
        'col.format': '格式',
        'col.size': '大小',
        'col.progress': '阅读进度',
        'tab.general': '常规 & Ziokt',
        'tab.reader': '馆藏阅读器',
        'tab.news': '新闻组 & RSS',
        'tab.tasks': 'Save Anna 任务',
        'tab.privacy': '匿名反溯源 (Ziokt多跳/Tor/I2P)',
        'tab.policy': '限速与 NAT',
        'tab.elephant': 'Elephant 纠删冷备',
        'tab.migrate': '搬运 & 迁移',
        'tab.archive': '私有馆藏 & BagIt',
        'tab.chain': '治理 & 链时间线',
        'fmt.epub': 'EPUB',
        'fmt.pdf': 'PDF',
        'fmt.cbz': '漫画 CBZ',
        'fmt.md': 'Markdown',
        'fmt.html': 'HTML',
        'fmt.txt': 'TXT',
        'fmt.ziptext': '文本包 ZIP',
        'fmt.file': '文件',
        'reader.bookshelf': '馆藏书架',
        'reader.bookmarks': '加密书签',
        'reader.notes': '加密读书笔记',
        'reader.collections': '藏书夹',
        'reader.chapter': '章节 / 页码',
        'reader.empty': '从书架选择 EPUB / PDF / 漫画 CBZ / Markdown / TXT 开始阅读',
        'news.groups': '讨论新闻组',
        'news.threads': '主题线索',
        'news.compose': '撰写 / 回复讨论',
        'news.subject': '主题',
        'news.sender': '署名',
        'news.body': '正文',
        'feeds.native': '本机原生 Atom / RSS / JSON / OPML 订阅源',
        'feeds.external': '外部 RSS / Atom 匿名订阅阅读器',
        'sb.unlimited': '不限',
        'sb.rate': '限速',
        'sb.stall_retry': '停滞重试',
        'sb.free': '余量',
        'sb.unsynced': 'SaveAnna 未同步',
        'sb.history_seeds': '历史做种',
        'sb.shield_blocked': '⛔ 反溯源拦截(无代理)',
        'sb.shield_multihop': '🛡 Ziokt 社区多跳',
        'sb.shield_tor': '🛡 Tor 匿名',
        'sb.shield_i2p': '🛡 I2P 匿名',
        'sb.shield_socks5': '🛡 SOCKS5 匿名',
        'sb.shield_clear': '⚠ 明网(显式开启)',
        'sb.relay_on': '互惠中继在线',
        'privacy.reciprocal_label': '本机作为 Ziokt 社区多跳中继节点参与（互惠原则，零内容密钥）',
        'privacy.relay_online': '社区中继在线',
        'privacy.relay_offline': '社区中继未启动',
        'mobile.shelf': '书架',
        'mobile.reader': '阅读',
        'mobile.notes': '书签/笔记',
        'mobile.groups': '新闻组',
        'mobile.threads': '主题',
        'mobile.article': '正文/回复',
        'mobile.feeds': '订阅源',
        'mobile.preview': '预览',
        'mobile.filters': '筛选',
        'mobile.more': '更多',
        'att.cross_verified': '多节点互证',
        'att.single_witness': '单点见证',
        'att.unverified': '未互证',
        'search.placeholder': 'Swarmholler 本地 FTS5 实时检索（名称 / 来源）...',
        'cli.status_header': '知藏节点运行状态',
        'cli.books_header': '知藏数字馆藏书架',
        'cli.news_header': 'Ziokt 新闻组讨论空间',
        'cli.feeds_header': 'RSS / Atom / JSON Feed / OPML 订阅中心',
    },
    'zh-TW': {
        'app.title': '知藏 · Zhicang',
        'app.subtitle': '分散式數位知識保存與館藏閱讀基礎設施',
        'app.desktop_title': '知藏 · 桌面工作台',
        'app.library_title': '知藏 · Ziokt 圖書館與新聞群組',
        'app.explorer_title': '知藏 · SaveAnna 區塊瀏覽器',
        'nav.desktop': '桌面工作台',
        'nav.library': '圖書館 & 新聞群組',
        'nav.explorer': '區塊瀏覽器',
        'nav.opds': 'OPDS 1.2 目錄',
        'nav.feeds': 'RSS / Atom',
        'nav.manage': '管理台',
        'nav.home': '觀察站首頁',
        'btn.refresh': '重新整理',
        'btn.import': '匯入館藏',
        'btn.scrub': '位元腐爛巡檢',
        'btn.export_csv': '匯出 CSV',
        'btn.set_key': '設定金鑰',
        'btn.theme': '深色 / 淺色',
        'btn.search': '檢索',
        'btn.save': '儲存',
        'btn.open_reader': '開啟閱讀器',
        'btn.prev': '上一章/頁',
        'btn.next': '下一章/頁',
        'btn.add_bookmark': '新增書籤',
        'btn.add_note': '儲存筆記',
        'btn.new_collection': '建立藏書夾',
        'btn.add_to_collection': '加入藏書夾',
        'btn.post_article': '發佈文章',
        'btn.reply': '回覆',
        'btn.new_group': '建立新聞群組',
        'btn.subscribe': '新增訂閱',
        'btn.pull_feed': '擷取更新',
        'sidebar.status': '狀態 (Status)',
        'sidebar.type': '類型 (Type)',
        'sidebar.sources': '來源 (Sources)',
        'sidebar.all_packages': '全部資源包',
        'sidebar.all_types': '全部類型',
        'sidebar.all_sources': '全部來源',
        'sidebar.metadata': '元資料',
        'sidebar.content': '內容包',
        'danger.0': '零做種',
        'danger.1': '瀕危',
        'danger.2': '勉強',
        'danger.3': '健康',
        'col.name': '資源包名稱',
        'col.source': '來源',
        'col.status': '狀態',
        'col.seeders': '做種數',
        'col.delta': '較上次',
        'col.size_gb': '容量 GB',
        'col.kind': '類型',
        'col.title': '題名',
        'col.format': '格式',
        'col.size': '大小',
        'col.progress': '閱讀進度',
        'tab.general': '常規 & Ziokt',
        'tab.reader': '館藏閱讀器',
        'tab.news': '新聞群組 & RSS',
        'tab.tasks': 'Save Anna 任務',
        'tab.privacy': '匿名反溯源 (Ziokt多跳/Tor/I2P)',
        'tab.policy': '限速與 NAT',
        'tab.elephant': 'Elephant 糾刪冷備',
        'tab.migrate': '搬運 & 遷移',
        'tab.archive': '私有館藏 & BagIt',
        'tab.chain': '治理 & 鏈時間線',
        'fmt.epub': 'EPUB',
        'fmt.pdf': 'PDF',
        'fmt.cbz': '漫畫 CBZ',
        'fmt.md': 'Markdown',
        'fmt.html': 'HTML',
        'fmt.txt': 'TXT',
        'fmt.ziptext': '文字包 ZIP',
        'fmt.file': '檔案',
        'reader.bookshelf': '館藏書架',
        'reader.bookmarks': '加密書籤',
        'reader.notes': '加密讀書筆記',
        'reader.collections': '藏書夾',
        'reader.chapter': '章節 / 頁碼',
        'reader.empty': '從書架選擇 EPUB / PDF / 漫畫 CBZ / Markdown / TXT 開始閱讀',
        'news.groups': '討論新聞群組',
        'news.threads': '主題討論串',
        'news.compose': '撰寫 / 回覆討論',
        'news.subject': '主題',
        'news.sender': '署名',
        'news.body': '內文',
        'feeds.native': '本機原生 Atom / RSS / JSON / OPML 訂閱源',
        'feeds.external': '外部 RSS / Atom 匿名訂閱閱讀器',
        'sb.unlimited': '不限',
        'sb.rate': '限速',
        'sb.stall_retry': '停滯重試',
        'sb.free': '餘量',
        'sb.unsynced': 'SaveAnna 未同步',
        'sb.history_seeds': '歷史做種',
        'sb.shield_blocked': '⛔ 反溯源攔截(無代理)',
        'sb.shield_multihop': '🛡 Ziokt 社群多跳',
        'sb.shield_tor': '🛡 Tor 匿名',
        'sb.shield_i2p': '🛡 I2P 匿名',
        'sb.shield_socks5': '🛡 SOCKS5 匿名',
        'sb.shield_clear': '⚠ 明網(顯式開啟)',
        'sb.relay_on': '互惠中繼在線',
        'privacy.reciprocal_label': '本機作為 Ziokt 社群多跳中繼節點參與（互惠原則，零內容金鑰）',
        'privacy.relay_online': '社群中繼在線',
        'privacy.relay_offline': '社群中繼未啟動',
        'mobile.shelf': '書架',
        'mobile.reader': '閱讀',
        'mobile.notes': '書籤/筆記',
        'mobile.groups': '新聞群組',
        'mobile.threads': '主題',
        'mobile.article': '內文/回覆',
        'mobile.feeds': '訂閱源',
        'mobile.preview': '預覽',
        'mobile.filters': '篩選',
        'mobile.more': '更多',
        'att.cross_verified': '多節點互證',
        'att.single_witness': '單點見證',
        'att.unverified': '未互證',
        'search.placeholder': 'Swarmholler 本地 FTS5 即時檢索（名稱 / 來源）...',
        'cli.status_header': '知藏節點執行狀態',
        'cli.books_header': '知藏數位館藏書架',
        'cli.news_header': 'Ziokt 新聞群組討論空間',
        'cli.feeds_header': 'RSS / Atom / JSON Feed / OPML 訂閱中心',
    },
    'en': {
        'app.title': 'Zhicang · Ziokt Library',
        'app.subtitle': 'Decentralized Digital Knowledge Preservation & Reading Infrastructure',
        'app.desktop_title': 'Zhicang · Desktop Workbench',
        'app.library_title': 'Zhicang · Ziokt Library & Newsgroups',
        'app.explorer_title': 'Zhicang · SaveAnna Block Explorer',
        'nav.desktop': 'Desktop Workbench',
        'nav.library': 'Library & Newsgroups',
        'nav.explorer': 'Block Explorer',
        'nav.opds': 'OPDS 1.2 Catalog',
        'nav.feeds': 'RSS / Atom',
        'nav.manage': 'Admin Console',
        'nav.home': 'Observatory Home',
        'btn.refresh': 'Refresh',
        'btn.import': 'Import Book',
        'btn.scrub': 'Bit-Rot Scrub',
        'btn.export_csv': 'Export CSV',
        'btn.set_key': 'Set Key',
        'btn.theme': 'Dark / Light',
        'btn.search': 'Search',
        'btn.save': 'Save',
        'btn.open_reader': 'Open Reader',
        'btn.prev': 'Prev Chapter/Page',
        'btn.next': 'Next Chapter/Page',
        'btn.add_bookmark': 'Add Bookmark',
        'btn.add_note': 'Save Note',
        'btn.new_collection': 'New Collection',
        'btn.add_to_collection': 'Add to Collection',
        'btn.post_article': 'Post Article',
        'btn.reply': 'Reply',
        'btn.new_group': 'New Group',
        'btn.subscribe': 'Subscribe',
        'btn.pull_feed': 'Fetch Feed',
        'sidebar.status': 'Status',
        'sidebar.type': 'Type',
        'sidebar.sources': 'Sources',
        'sidebar.all_packages': 'All Packages',
        'sidebar.all_types': 'All Types',
        'sidebar.all_sources': 'All Sources',
        'sidebar.metadata': 'Metadata',
        'sidebar.content': 'Content',
        'danger.0': 'Dead (0)',
        'danger.1': 'Critical',
        'danger.2': 'Endangered',
        'danger.3': 'Healthy',
        'col.name': 'Package Name',
        'col.source': 'Source',
        'col.status': 'Health',
        'col.seeders': 'Seeders',
        'col.delta': 'Delta',
        'col.size_gb': 'Size GB',
        'col.kind': 'Type',
        'col.title': 'Title',
        'col.format': 'Format',
        'col.size': 'Size',
        'col.progress': 'Progress',
        'tab.general': 'General & Ziokt',
        'tab.reader': 'Library Reader',
        'tab.news': 'Newsgroups & RSS',
        'tab.tasks': 'Save Anna Tasks',
        'tab.privacy': 'Privacy (Ziokt Multi-Hop/Tor/I2P)',
        'tab.policy': 'Speed & NAT',
        'tab.elephant': 'Elephant RS(4+2)',
        'tab.migrate': 'Mover & Migrator',
        'tab.archive': 'Archive & BagIt',
        'tab.chain': 'Governance & Chain',
        'fmt.epub': 'EPUB',
        'fmt.pdf': 'PDF',
        'fmt.cbz': 'Comic CBZ',
        'fmt.md': 'Markdown',
        'fmt.html': 'HTML',
        'fmt.txt': 'TXT',
        'fmt.ziptext': 'Text ZIP',
        'fmt.file': 'File',
        'reader.bookshelf': 'Library Bookshelf',
        'reader.bookmarks': 'Encrypted Bookmarks',
        'reader.notes': 'Encrypted Reading Notes',
        'reader.collections': 'Collections',
        'reader.chapter': 'Chapter / Page',
        'reader.empty': 'Select an EPUB, PDF, CBZ Comic, Markdown, or TXT book to read',
        'news.groups': 'Newsgroups',
        'news.threads': 'Discussion Threads',
        'news.compose': 'Compose / Reply',
        'news.subject': 'Subject',
        'news.sender': 'From',
        'news.body': 'Body',
        'feeds.native': 'Native Atom / RSS / JSON / OPML Feeds',
        'feeds.external': 'Anonymous External RSS / Atom Reader',
        'sb.unlimited': 'Unlimited',
        'sb.rate': 'Limits',
        'sb.stall_retry': 'Stall retry',
        'sb.free': 'Free',
        'sb.unsynced': 'SaveAnna unsynced',
        'sb.history_seeds': 'History seeds',
        'sb.shield_blocked': '⛔ Fail-Closed (No Proxy)',
        'sb.shield_multihop': '🛡 Ziokt Multi-Hop',
        'sb.shield_tor': '🛡 Tor Onion',
        'sb.shield_i2p': '🛡 I2P Anonymous',
        'sb.shield_socks5': '🛡 SOCKS5 Proxy',
        'sb.shield_clear': '⚠ Clearnet (Opt-in)',
        'sb.relay_on': 'Relay Online',
        'privacy.reciprocal_label': 'Participate as Ziokt Community Multi-Hop Relay (reciprocal, zero content keys)',
        'privacy.relay_online': 'Community Relay Online',
        'privacy.relay_offline': 'Community Relay Stopped',
        'mobile.shelf': 'Shelf',
        'mobile.reader': 'Reader',
        'mobile.notes': 'Notes',
        'mobile.groups': 'Groups',
        'mobile.threads': 'Threads',
        'mobile.article': 'Article',
        'mobile.feeds': 'Feeds',
        'mobile.preview': 'Preview',
        'mobile.filters': 'Filters',
        'mobile.more': 'More',
        'att.cross_verified': 'Cross-Verified',
        'att.single_witness': 'Single Witness',
        'att.unverified': 'Unverified',
        'search.placeholder': 'Swarmholler offline FTS5 search (package name / source)...',
        'cli.status_header': 'Zhicang Node Status',
        'cli.books_header': 'Ziokt Library Bookshelf',
        'cli.news_header': 'Ziokt Netnews Discussion Spaces',
        'cli.feeds_header': 'RSS / Atom / JSON Feed / OPML Hub',
    },
    'ja': {
        'app.title': '知蔵 · Zhicang',
        'app.subtitle': '分散型デジタル知識保存・図書館リーダー基盤',
        'app.desktop_title': '知蔵 · デスクトップワークベンチ',
        'app.library_title': '知蔵 · Ziokt 図書館 & ニュースグループ',
        'app.explorer_title': '知蔵 · SaveAnna ブロックエクスプローラー',
        'nav.desktop': 'ワークベンチ',
        'nav.library': '図書館 & ニュース',
        'nav.explorer': 'エクスプローラー',
        'nav.opds': 'OPDS 1.2 目録',
        'nav.feeds': 'RSS / Atom',
        'nav.manage': '管理コンソール',
        'nav.home': '観測所ホーム',
        'btn.refresh': '更新',
        'btn.import': '蔵書追加',
        'btn.scrub': 'ビット腐敗検査',
        'btn.export_csv': 'CSV 出力',
        'btn.set_key': 'キー設定',
        'btn.theme': 'ダーク / ライト',
        'btn.search': '検索',
        'btn.save': '保存',
        'btn.open_reader': 'リーダーを開く',
        'btn.prev': '前の章/頁',
        'btn.next': '次の章/頁',
        'btn.add_bookmark': 'しおり追加',
        'btn.add_note': 'ノート保存',
        'btn.new_collection': '新規コレクション',
        'btn.add_to_collection': 'コレクション追加',
        'btn.post_article': '記事を投稿',
        'btn.reply': '返信',
        'btn.new_group': '新規グループ',
        'btn.subscribe': '購読追加',
        'btn.pull_feed': 'フィード取得',
        'sidebar.status': '状態 (Status)',
        'sidebar.type': '種別 (Type)',
        'sidebar.sources': '出典 (Sources)',
        'sidebar.all_packages': 'すべてのパッケージ',
        'sidebar.all_types': 'すべての種別',
        'sidebar.all_sources': 'すべての出典',
        'sidebar.metadata': 'メタデータ',
        'sidebar.content': 'コンテンツ',
        'danger.0': 'シードなし',
        'danger.1': '危機的',
        'danger.2': '希少',
        'danger.3': '健全',
        'col.name': 'パッケージ名',
        'col.source': '出典',
        'col.status': '状態',
        'col.seeders': 'シード数',
        'col.delta': '前回比',
        'col.size_gb': '容量 GB',
        'col.kind': '種別',
        'col.title': '書名',
        'col.format': '形式',
        'col.size': 'サイズ',
        'col.progress': '進捗',
        'tab.general': '概要 & Ziokt',
        'tab.reader': '蔵書リーダー',
        'tab.news': 'ニュース & RSS',
        'tab.tasks': 'Save Anna タスク',
        'tab.privacy': '匿名保護 (Zioktマルチホップ/Tor/I2P)',
        'tab.policy': '帯域制限 & NAT',
        'tab.elephant': 'Elephant 消失訂正',
        'tab.migrate': '移行 & インポート',
        'tab.archive': '蔵書 & BagIt',
        'tab.chain': 'ガバナンス & チェーン',
        'fmt.epub': 'EPUB',
        'fmt.pdf': 'PDF',
        'fmt.cbz': 'コミック CBZ',
        'fmt.md': 'Markdown',
        'fmt.html': 'HTML',
        'fmt.txt': 'TXT',
        'fmt.ziptext': 'テキスト ZIP',
        'fmt.file': 'ファイル',
        'reader.bookshelf': '蔵書の本棚',
        'reader.bookmarks': '暗号化しおり',
        'reader.notes': '暗号化読書ノート',
        'reader.collections': 'コレクション',
        'reader.chapter': '章 / ページ',
        'reader.empty': '本棚から EPUB / PDF / コミック CBZ / Markdown / TXT を選択',
        'news.groups': 'ニュースグループ',
        'news.threads': 'スレッド一覧',
        'news.compose': '投稿 / 返信',
        'news.subject': '件名',
        'news.sender': '投稿者',
        'news.body': '本文',
        'feeds.native': 'ネイティブ Atom / RSS / JSON / OPML フィード',
        'feeds.external': '外部 RSS / Atom 匿名リーダー',
        'sb.unlimited': '無制限',
        'sb.rate': '制限',
        'sb.stall_retry': '停滞再試行',
        'sb.free': '空き',
        'sb.unsynced': 'SaveAnna 未同期',
        'sb.history_seeds': '履歴シード',
        'sb.shield_blocked': '⛔ 匿名保護遮断(プロキシ未検出)',
        'sb.shield_multihop': '🛡 Ziokt マルチホップ',
        'sb.shield_tor': '🛡 Tor 匿名',
        'sb.shield_i2p': '🛡 I2P 匿名',
        'sb.shield_socks5': '🛡 SOCKS5 匿名',
        'sb.shield_clear': '⚠ クリアネット(明示許可)',
        'sb.relay_on': '互恵リレー稼働中',
        'privacy.reciprocal_label': 'Ziokt コミュニティ・マルチホップ中継ノードとして参加（互恵原則・コンテンツ鍵非保持）',
        'privacy.relay_online': '中継ノード稼働中',
        'privacy.relay_offline': '中継ノード停止中',
        'mobile.shelf': '本棚',
        'mobile.reader': 'リーダー',
        'mobile.notes': 'しおり/ノート',
        'mobile.groups': 'グループ',
        'mobile.threads': 'スレッド',
        'mobile.article': '本文/返信',
        'mobile.feeds': 'フィード',
        'mobile.preview': 'プレビュー',
        'mobile.filters': '絞り込み',
        'mobile.more': 'その他',
        'att.cross_verified': '複数ノード相互検証',
        'att.single_witness': '単独証言',
        'att.unverified': '未検証',
        'search.placeholder': 'Swarmholler ローカル FTS5 検索（名称 / 出典）...',
        'cli.status_header': '知蔵ノード稼働状況',
        'cli.books_header': 'Ziokt 図書館本棚',
        'cli.news_header': 'Ziokt Netnews 議論スペース',
        'cli.feeds_header': 'RSS / Atom / JSON Feed / OPML 購読ハブ',
    },
}

MIME_TO_FMT_KEY = {
    'application/epub+zip': 'fmt.epub',
    'application/pdf': 'fmt.pdf',
    'application/vnd.comicbook+zip': 'fmt.cbz',
    'application/x-cbz': 'fmt.cbz',
    'text/markdown': 'fmt.md',
    'text/html': 'fmt.html',
    'text/plain': 'fmt.txt',
    'application/zip+text': 'fmt.ziptext',
}


def _pack_dirs(data_dir=None) -> list[Path]:
    dirs = [Path(__file__).resolve().parent / 'locales']
    if data_dir is not None:
        dirs.append(Path(data_dir) / 'locales')
    env_dir = os.getenv('ZC_LOCALES_DIR', '').strip()
    if env_dir:
        dirs.append(Path(env_dir).expanduser())
    return dirs


def validate_pack(raw_pack: dict) -> dict:
    """Validate an external community JSON language pack (BCP-47 tag, LTR/RTL dir, bounded messages)."""
    if not isinstance(raw_pack, dict):
        raise ValueError('language pack must be a JSON object')
    loc_raw = raw_pack.get('locale')
    if not isinstance(loc_raw, str) or not loc_raw.strip():
        raise ValueError('language pack requires a BCP-47 "locale" tag')
    locale = canonical_language(loc_raw.strip().replace('_', '-'))
    name = raw_pack.get('name') or locale
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64 or '\x00' in name:
        raise ValueError('invalid language pack name')
    direction = str(raw_pack.get('dir') or 'ltr').strip().lower()
    if direction not in ('ltr', 'rtl'):
        raise ValueError('language pack "dir" must be "ltr" or "rtl"')
    fallback_raw = str(raw_pack.get('fallback') or 'en').strip()
    fallback = canonical_language(fallback_raw.replace('_', '-')) if fallback_raw else 'en'
    author = str(raw_pack.get('author') or '').strip()[:120]
    msgs = raw_pack.get('messages')
    if not isinstance(msgs, dict) or not msgs or len(msgs) > 2000:
        raise ValueError('language pack requires non-empty "messages" dict (<= 2000 keys)')
    clean_msgs = {}
    for k, v in msgs.items():
        if not isinstance(k, str) or not 1 <= len(k) <= 128 or '\x00' in k:
            raise ValueError(f'invalid message key: {k!r}')
        if not isinstance(v, str) or len(v) > 2048 or '\x00' in v:
            raise ValueError(f'invalid message value for key: {k}')
        clean_msgs[k] = v
    encoded_size = len(json.dumps(clean_msgs, ensure_ascii=False).encode('utf-8'))
    if encoded_size > MAX_PACK_BYTES:
        raise ValueError('language pack exceeds 512 KiB budget')
    return {
        'schema': 'zhicang.locale-pack.v1',
        'locale': locale,
        'name': name.strip(),
        'dir': direction,
        'fallback': fallback,
        'author': author,
        'messages': clean_msgs,
    }


def load_external_packs(data_dir=None) -> dict[str, dict]:
    """Discover and validate external JSON language packs from built-in/data/env locales directories."""
    packs: dict[str, dict] = {}
    for d in _pack_dirs(data_dir):
        if not d.is_dir() or d.is_symlink():
            continue
        for p in sorted(d.glob('*.json')):
            if len(packs) >= MAX_EXTERNAL_PACKS:
                break
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if p.stat().st_size > MAX_PACK_BYTES:
                    continue
                doc = json.loads(p.read_text(encoding='utf-8'))
                if 'locale' not in doc:
                    doc['locale'] = p.stem
                pack = validate_pack(doc)
                pack['source_file'] = str(p)
                packs[pack['locale']] = pack
            except Exception:
                continue
    return packs


def _merged_catalog(data_dir=None):
    names = dict(LOCALE_NAMES)
    directions = dict(LOCALE_DIRECTIONS)
    catalog = {k: dict(v) for k, v in MESSAGES.items()}
    fallbacks = {k: 'en' for k in MESSAGES}
    ext = load_external_packs(data_dir)
    for loc, pack in ext.items():
        names[loc] = pack['name']
        directions[loc] = pack['dir']
        fallbacks[loc] = pack['fallback']
        base_fb = catalog.get(pack['fallback'], catalog.get('en', catalog[DEFAULT_LOCALE]))
        merged = dict(catalog.get(loc, base_fb))
        merged.update(pack['messages'])
        catalog[loc] = merged
    ordered = list(BUILTIN_LOCALES) + sorted(loc for loc in catalog if loc not in BUILTIN_LOCALES)
    return tuple(ordered), names, directions, catalog, ext


def available_locales(data_dir=None) -> tuple[tuple[str, ...], dict[str, str], dict[str, str], list[str]]:
    ordered, names, directions, _cat, ext = _merged_catalog(data_dir)
    return ordered, names, directions, sorted(ext.keys())


def install_pack(data_dir, raw_pack: dict) -> dict:
    """Validate and persist an external JSON language pack under {data_dir}/locales/{locale}.json."""
    pack = validate_pack(raw_pack)
    dest_dir = Path(data_dir) / 'locales'
    dest_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    target = dest_dir / f"{pack['locale']}.json"
    tmp = target.with_suffix('.tmp')
    tmp.write_text(json.dumps(pack, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    tmp.replace(target)
    return {
        'installed': True,
        'locale': pack['locale'],
        'name': pack['name'],
        'dir': pack['dir'],
        'key_count': len(pack['messages']),
        'path': str(target),
    }


def remove_pack(data_dir, locale_tag: str) -> dict:
    """Remove an externally installed language pack from {data_dir}/locales/."""
    canon = canonical_language(str(locale_tag).strip().replace('_', '-'))
    target = Path(data_dir) / 'locales' / f'{canon}.json'
    if not target.is_file():
        raise FileNotFoundError(f'external language pack not found: {canon}')
    target.unlink()
    return {'removed': canon, 'builtin_retained': canon in BUILTIN_LOCALES}


def export_template(base_locale: str = 'en', data_dir=None) -> dict:
    """Export a complete JSON translation pack template for community contributors."""
    ordered, _names, _dirs, catalog, _ext = _merged_catalog(data_dir)
    base = normalize_locale(base_locale, data_dir=data_dir)
    base_msgs = catalog.get(base, catalog['en'])
    return {
        'schema': 'zhicang.locale-pack.v1',
        'locale': 'xx-YY',
        'name': 'Your Language Name',
        'dir': 'ltr',
        'fallback': base,
        'author': 'Community Translator',
        'notes': 'Replace "locale" with a valid BCP-47 tag (e.g. fr, de, es, ko, ru, ar), translate "messages", and place in <data_dir>/locales/<tag>.json or import via /library or zhicang-cli i18n install.',
        'messages': dict(sorted(base_msgs.items())),
    }


def normalize_locale(raw: str | None, data_dir=None) -> str:
    if not raw or not isinstance(raw, str):
        return DEFAULT_LOCALE
    token = raw.strip().split(',')[0].split(';')[0].split('.')[0].replace('_', '-')
    if not token:
        return DEFAULT_LOCALE
    try:
        canon = canonical_language(token)
    except ValueError:
        canon = token
    ordered, _names, _dirs, _cat, _ext = _merged_catalog(data_dir)
    if canon in ordered:
        return canon
    low = canon.lower()
    for candidate in ordered:
        if candidate.lower() == low:
            return candidate
    if low in ('zh-tw', 'zh-hk', 'zh-mo', 'zh-hant'):
        return 'zh-TW'
    if low.startswith('zh'):
        return 'zh-CN'
    if low.startswith('ja'):
        return 'ja'
    if low.startswith('en'):
        return 'en'
    primary = low.split('-')[0]
    for candidate in ordered:
        if candidate.lower().split('-')[0] == primary:
            return candidate
    return DEFAULT_LOCALE


def locale_path(data_dir) -> Path:
    return Path(data_dir) / 'private' / 'locale.json'


def load_locale(data_dir=None, accept_language: str = '') -> str:
    env_lang = os.getenv('ZC_LANG', '').strip()
    if env_lang:
        return normalize_locale(env_lang, data_dir=data_dir)
    if data_dir is not None:
        p = locale_path(data_dir)
        if p.is_file():
            try:
                doc = json.loads(p.read_text(encoding='utf-8'))
                if doc.get('locale'):
                    return normalize_locale(doc['locale'], data_dir=data_dir)
            except (OSError, ValueError):
                pass
    if accept_language:
        return normalize_locale(accept_language, data_dir=data_dir)
    return DEFAULT_LOCALE


def save_locale(data_dir, locale: str) -> dict:
    norm = normalize_locale(locale, data_dir=data_dir)
    _ordered, names, dirs, _cat, _ext = _merged_catalog(data_dir)
    p = locale_path(data_dir)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps({'locale': norm}, separators=(',', ':')), encoding='utf-8')
    tmp.replace(p)
    return {'locale': norm, 'name': names.get(norm, norm), 'dir': dirs.get(norm, 'ltr')}


def t(key: str, locale: str = DEFAULT_LOCALE, data_dir=None, **kwargs) -> str:
    loc = normalize_locale(locale, data_dir=data_dir)
    _ordered, _names, _dirs, catalog, _ext = _merged_catalog(data_dir)
    table = catalog.get(loc, catalog[DEFAULT_LOCALE])
    val = table.get(key)
    if val is None:
        if loc in ziokt_i18n.LOCALES and key in ziokt_i18n.MESSAGES.get(loc, {}):
            val = ziokt_i18n.translate(key, loc)
        else:
            val = catalog['en'].get(key, catalog[DEFAULT_LOCALE].get(key, key))
    if kwargs:
        try:
            return val.format(**kwargs)
        except (KeyError, ValueError):
            return val
    return val


def format_label(mime: str, locale: str = DEFAULT_LOCALE, data_dir=None) -> str:
    return t(MIME_TO_FMT_KEY.get(mime, 'fmt.file'), locale, data_dir=data_dir)


def danger_labels(locale: str = DEFAULT_LOCALE, data_dir=None) -> tuple[str, str, str, str]:
    loc = normalize_locale(locale, data_dir=data_dir)
    return (t('danger.0', loc, data_dir), t('danger.1', loc, data_dir), t('danger.2', loc, data_dir), t('danger.3', loc, data_dir))


def bundle(data_dir=None, locale: str = '', accept_language: str = '') -> dict:
    ordered, names, directions, catalog, ext = _merged_catalog(data_dir)
    cur = normalize_locale(locale, data_dir=data_dir) if locale else load_locale(data_dir, accept_language=accept_language)
    return {
        'schema': 'zhicang.i18n.v1',
        'current': cur,
        'dir': directions.get(cur, 'ltr'),
        'supported': list(ordered),
        'builtin': list(BUILTIN_LOCALES),
        'external': sorted(ext.keys()),
        'names': names,
        'directions': directions,
        'locales_dir': str(Path(data_dir) / 'locales') if data_dir is not None else '',
        'messages': catalog[cur],
        'all_messages': catalog,
    }
