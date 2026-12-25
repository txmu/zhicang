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
DEFAULT_LOCALE = 'zh-CN'

LOCALE_NAMES = {
    'zh-CN': '简体中文',
    'zh-TW': '繁體中文',
    'en': 'English',
    'ja': '日本語',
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
        'tab.privacy': '匿名反溯源 (Tor/I2P)',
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
        'sb.shield_tor': '🛡 Tor 匿名',
        'sb.shield_i2p': '🛡 I2P 匿名',
        'sb.shield_socks5': '🛡 SOCKS5 匿名',
        'sb.shield_clear': '⚠ 明网(显式开启)',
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
        'tab.privacy': '匿名反溯源 (Tor/I2P)',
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
        'sb.shield_tor': '🛡 Tor 匿名',
        'sb.shield_i2p': '🛡 I2P 匿名',
        'sb.shield_socks5': '🛡 SOCKS5 匿名',
        'sb.shield_clear': '⚠ 明網(顯式開啟)',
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
        'tab.privacy': 'Privacy (Tor/I2P)',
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
        'sb.shield_tor': '🛡 Tor Onion',
        'sb.shield_i2p': '🛡 I2P Anonymous',
        'sb.shield_socks5': '🛡 SOCKS5 Proxy',
        'sb.shield_clear': '⚠ Clearnet (Opt-in)',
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
        'tab.privacy': '匿名保護 (Tor/I2P)',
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
        'sb.shield_tor': '🛡 Tor 匿名',
        'sb.shield_i2p': '🛡 I2P 匿名',
        'sb.shield_socks5': '🛡 SOCKS5 匿名',
        'sb.shield_clear': '⚠ クリアネット(明示許可)',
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


def normalize_locale(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        return DEFAULT_LOCALE
    token = raw.strip().split(',')[0].split(';')[0].split('.')[0].replace('_', '-')
    if not token:
        return DEFAULT_LOCALE
    try:
        canon = canonical_language(token)
    except ValueError:
        canon = token
    low = canon.lower()
    if low in ('zh-tw', 'zh-hk', 'zh-mo', 'zh-hant'):
        return 'zh-TW'
    if low.startswith('zh'):
        return 'zh-CN'
    if low.startswith('ja'):
        return 'ja'
    if low.startswith('en'):
        return 'en'
    return canon if canon in SUPPORTED_LOCALES else DEFAULT_LOCALE


def locale_path(data_dir) -> Path:
    return Path(data_dir) / 'private' / 'locale.json'


def load_locale(data_dir=None, accept_language: str = '') -> str:
    env_lang = os.getenv('ZC_LANG', '').strip()
    if env_lang:
        return normalize_locale(env_lang)
    if data_dir is not None:
        p = locale_path(data_dir)
        if p.is_file():
            try:
                doc = json.loads(p.read_text(encoding='utf-8'))
                if doc.get('locale'):
                    return normalize_locale(doc['locale'])
            except (OSError, ValueError):
                pass
    if accept_language:
        return normalize_locale(accept_language)
    return DEFAULT_LOCALE


def save_locale(data_dir, locale: str) -> dict:
    norm = normalize_locale(locale)
    p = locale_path(data_dir)
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = p.with_suffix('.tmp')
    tmp.write_text(json.dumps({'locale': norm}, separators=(',', ':')), encoding='utf-8')
    tmp.replace(p)
    return {'locale': norm, 'name': LOCALE_NAMES[norm]}


def t(key: str, locale: str = DEFAULT_LOCALE, **kwargs) -> str:
    loc = normalize_locale(locale)
    table = MESSAGES.get(loc, MESSAGES[DEFAULT_LOCALE])
    val = table.get(key)
    if val is None:
        if loc in ziokt_i18n.LOCALES and key in ziokt_i18n.MESSAGES.get(loc, {}):
            val = ziokt_i18n.translate(key, loc)
        else:
            val = MESSAGES['en'].get(key, MESSAGES[DEFAULT_LOCALE].get(key, key))
    if kwargs:
        try:
            return val.format(**kwargs)
        except (KeyError, ValueError):
            return val
    return val


def format_label(mime: str, locale: str = DEFAULT_LOCALE) -> str:
    return t(MIME_TO_FMT_KEY.get(mime, 'fmt.file'), locale)


def danger_labels(locale: str = DEFAULT_LOCALE) -> tuple[str, str, str, str]:
    loc = normalize_locale(locale)
    return (t('danger.0', loc), t('danger.1', loc), t('danger.2', loc), t('danger.3', loc))


def bundle(data_dir=None, locale: str = '', accept_language: str = '') -> dict:
    cur = normalize_locale(locale) if locale else load_locale(data_dir, accept_language=accept_language)
    return {
        'schema': 'zhicang.i18n.v1',
        'current': cur,
        'supported': list(SUPPORTED_LOCALES),
        'names': LOCALE_NAMES,
        'messages': MESSAGES[cur],
        'all_messages': MESSAGES,
    }
