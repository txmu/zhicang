"""Native Qt6 (PySide6 / PyQt6) desktop client modeled on qBittorrent's 3-pane layout."""
import json
import threading
import webbrowser
from pathlib import Path

try:
    from PySide6 import QtCore, QtGui, QtWidgets
    QT_BINDING = 'PySide6'
except ImportError:
    from PyQt6 import QtCore, QtGui, QtWidgets
    QT_BINDING = 'PyQt6'

import gui_core as gc

LIGHT_QSS = """
QMainWindow, QWidget { background: #f6f5ef; color: #183531; font-size: 13px; }
QTreeWidget, QTableWidget, QTextEdit, QPlainTextEdit, QLineEdit, QSpinBox, QComboBox {
    background: #ffffff; border: 1px solid #d4ddd7; border-radius: 5px; padding: 4px;
}
QHeaderView::section { background: #edf3ee; color: #2b4e47; padding: 5px; border: 0; border-bottom: 1px solid #d4ddd7; font-weight: 600; }
QPushButton { background: #ffffff; border: 1px solid #c5d4cd; border-radius: 5px; padding: 5px 12px; }
QPushButton:hover { background: #e8f4ee; border-color: #156653; }
QPushButton[primary="true"] { background: #156653; color: #ffffff; border-color: #156653; }
QToolBar { background: #ffffff; border-bottom: 1px solid #dedfd6; spacing: 6px; padding: 4px; }
QStatusBar { background: #eef2ee; border-top: 1px solid #d4ddd7; }
QTabWidget::pane { border: 1px solid #d4ddd7; background: #ffffff; }
"""

DARK_QSS = """
QMainWindow, QWidget { background: #161d1b; color: #e4ede9; font-size: 13px; }
QTreeWidget, QTableWidget, QTextEdit, QPlainTextEdit, QLineEdit, QSpinBox, QComboBox {
    background: #1f2926; color: #e4ede9; border: 1px solid #30423d; border-radius: 5px; padding: 4px;
}
QHeaderView::section { background: #24312d; color: #b7cfc7; padding: 5px; border: 0; border-bottom: 1px solid #30423d; font-weight: 600; }
QPushButton { background: #24312d; color: #e4ede9; border: 1px solid #39504a; border-radius: 5px; padding: 5px 12px; }
QPushButton:hover { background: #2c413b; border-color: #52b797; }
QPushButton[primary="true"] { background: #187763; color: #ffffff; border-color: #187763; }
QToolBar { background: #1b2421; border-bottom: 1px solid #2e3e39; spacing: 6px; padding: 4px; }
QStatusBar { background: #1b2421; border-top: 1px solid #2e3e39; }
QTabWidget::pane { border: 1px solid #30423d; background: #1f2926; }
"""


class ZhicangQtWindow(QtWidgets.QMainWindow):
    data_ready = QtCore.Signal(dict) if hasattr(QtCore, 'Signal') else QtCore.pyqtSignal(dict)
    search_ready = QtCore.Signal(dict) if hasattr(QtCore, 'Signal') else QtCore.pyqtSignal(dict)

    def __init__(self, client: gc.ZhicangClient):
        super().__init__()
        self.client = client
        self.dark = False
        self.filter_level = 'all'
        self.filter_kind = 'all'
        self.filter_source = ''
        self.filter_max_gb = ''
        self.current_rows = []
        self.last_snap = {}

        self.setWindowTitle(f'知藏 · Zhicang Desktop ({QT_BINDING})')
        self.resize(1240, 820)
        self.setStyleSheet(LIGHT_QSS)

        self._build_toolbar()
        self._build_body()
        self._build_statusbar()

        self.data_ready.connect(self._apply_snapshot)
        self.search_ready.connect(self._apply_search)

        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.refresh_all)
        self.timer.start(8000)
        self.refresh_all()
        self.run_search()

    def _build_toolbar(self):
        tb = self.addToolBar('Main')
        tb.setMovable(False)
        for label, slot in [
            ('刷新', self.refresh_all),
            ('导入馆藏', self.action_upload),
            ('位腐烂巡检', self.action_scrub),
            ('导出 CSV', self.action_export_csv),
            ('区块浏览器', lambda: webbrowser.open(self.client.base_url + '/explorer')),
            ('OPDS 目录', lambda: webbrowser.open(self.client.base_url + '/opds')),
            ('设置密钥', self.action_set_key),
            ('深色/浅色', self.toggle_theme),
        ]:
            act = QtGui.QAction(label, self)
            act.triggered.connect(slot)
            tb.addAction(act)

    def _build_body(self):
        hsplit = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        self.setCentralWidget(hsplit)

        # Left qBittorrent-style filter tree
        self.sidebar = QtWidgets.QTreeWidget()
        self.sidebar.setHeaderHidden(True)
        self.sidebar.setMinimumWidth(220)
        self.sidebar.setMaximumWidth(310)
        self.sidebar.itemClicked.connect(self._on_sidebar_click)
        hsplit.addWidget(self.sidebar)

        # Right vertical splitter: top transfer/resource table + bottom detail tabs
        vsplit = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)
        hsplit.addWidget(vsplit)
        hsplit.setSizes([250, 990])

        # Top search + table pane
        top = QtWidgets.QWidget()
        tlay = QtWidgets.QVBoxLayout(top)
        tlay.setContentsMargins(6, 6, 6, 6)
        bar = QtWidgets.QHBoxLayout()
        self.q_edit = QtWidgets.QLineEdit()
        self.q_edit.setPlaceholderText('Swarmholler 本地 FTS5 实时检索（名称 / 来源）...')
        self.q_edit.returnPressed.connect(self.run_search)
        self.sort_box = QtWidgets.QComboBox()
        for label, code in [
            ('做种最少优先', 'seeders_asc'),
            ('相关性 (BM25)', 'relevance'),
            ('容量最小', 'size_asc'),
            ('容量最大', 'size_desc'),
            ('做种最多', 'seeders_desc'),
        ]:
            self.sort_box.addItem(label, code)
        self.sort_box.currentIndexChanged.connect(self.run_search)
        self.cap_box = QtWidgets.QComboBox()
        for label, val in [('全部容量', ''), ('≤ 10 GB', '10'), ('≤ 50 GB', '50'), ('≤ 200 GB', '200')]:
            self.cap_box.addItem(label, val)
        self.cap_box.currentIndexChanged.connect(self.run_search)
        btn_search = QtWidgets.QPushButton('检索')
        btn_search.setProperty('primary', True)
        btn_search.clicked.connect(self.run_search)
        bar.addWidget(self.q_edit, 1)
        bar.addWidget(self.cap_box)
        bar.addWidget(self.sort_box)
        bar.addWidget(btn_search)
        tlay.addLayout(bar)

        self.table = QtWidgets.QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(['资源包名称', '来源', '状态', '做种数', '较上次', '容量 GB', '类型'])
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        tlay.addWidget(self.table)
        vsplit.addWidget(top)

        # Bottom qBittorrent-style tabbed inspector (8 tabs in v1.2.0)
        self.tabs = QtWidgets.QTabWidget()
        self.txt_general = QtWidgets.QPlainTextEdit(readOnly=True)
        self.tabs.addTab(self.txt_general, '常规 && Ziokt 实例')

        self.txt_tasks = QtWidgets.QPlainTextEdit(readOnly=True)
        self.tabs.addTab(self.txt_tasks, 'Save Anna 任务')

        # Privacy & Anti-Tracing tab (Tor / I2P / SOCKS5)
        priv_scroll = QtWidgets.QScrollArea()
        priv_scroll.setWidgetResizable(True)
        priv_scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        priv_w = QtWidgets.QWidget()
        prl = QtWidgets.QGridLayout(priv_w)
        self.lbl_priv = QtWidgets.QLabel('探测匿名路由中...')
        self.cb_priv_mode = QtWidgets.QComboBox()
        for code, lbl in [
            ('auto_onion', '自动匿名优先 (Tor→I2P→SOCKS5, 默认断网防泄露)'),
            ('tor_strict', '严格 Tor 模式 (无 Tor 拒绝外连)'),
            ('i2p_strict', '严格 I2P 模式 (无 I2P 拒绝外连)'),
            ('socks5', '自定义 SOCKS5 代理模式'),
            ('clearnet_opt_in', '显式明网模式 (仅限公网中继/受控环境)'),
        ]:
            self.cb_priv_mode.addItem(lbl, code)
        self.sp_tor_port = QtWidgets.QSpinBox(); self.sp_tor_port.setRange(1, 65535); self.sp_tor_port.setValue(9050)
        self.sp_i2p_port = QtWidgets.QSpinBox(); self.sp_i2p_port.setRange(1, 65535); self.sp_i2p_port.setValue(7656)
        self.sp_socks_port = QtWidgets.QSpinBox(); self.sp_socks_port.setRange(0, 65535); self.sp_socks_port.setValue(0)
        self.chk_clear_fb = QtWidgets.QCheckBox('无匿名代理时允许回退明网（默认关闭以防溯源）')
        self.chk_anon_bt = QtWidgets.QCheckBox('强制 BT 匿名模式 + 禁用 UDP DHT/UPnP/LSD')
        self.chk_anon_bt.setChecked(True)
        btn_priv = QtWidgets.QPushButton('保存匿名路由策略')
        btn_priv.setProperty('primary', True)
        btn_priv.clicked.connect(self.action_save_privacy)
        prl.addWidget(QtWidgets.QLabel('当前路由:'), 0, 0)
        prl.addWidget(self.lbl_priv, 0, 1, 1, 3)
        prl.addWidget(QtWidgets.QLabel('匿名模式:'), 1, 0)
        prl.addWidget(self.cb_priv_mode, 1, 1, 1, 3)
        prl.addWidget(QtWidgets.QLabel('Tor SOCKS5 端口:'), 2, 0); prl.addWidget(self.sp_tor_port, 2, 1)
        prl.addWidget(QtWidgets.QLabel('I2P SAM 端口:'), 2, 2); prl.addWidget(self.sp_i2p_port, 2, 3)
        prl.addWidget(QtWidgets.QLabel('自定义 SOCKS5 端口:'), 3, 0); prl.addWidget(self.sp_socks_port, 3, 1)
        prl.addWidget(self.chk_anon_bt, 3, 2, 1, 2)
        prl.addWidget(self.chk_clear_fb, 4, 0, 1, 2)
        prl.addWidget(btn_priv, 4, 2, 1, 2)
        prl.setRowStretch(5, 1)
        priv_scroll.setWidget(priv_w)
        self.tabs.addTab(priv_scroll, '匿名反溯源 (Tor/I2P)')

        # Speed & NAT policy tab (2-column compact grid inside scroll area so nothing clips at any DPI)
        pol_scroll = QtWidgets.QScrollArea()
        pol_scroll.setWidgetResizable(True)
        pol_scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        pol_w = QtWidgets.QWidget()
        pl = QtWidgets.QGridLayout(pol_w)
        self.sp_up = QtWidgets.QSpinBox(); self.sp_up.setRange(0, 10_000_000)
        self.sp_down = QtWidgets.QSpinBox(); self.sp_down.setRange(0, 10_000_000)
        self.sp_conns = QtWidgets.QSpinBox(); self.sp_conns.setRange(0, 10_000)
        self.sp_ad = QtWidgets.QSpinBox(); self.sp_ad.setRange(0, 1_000)
        self.sp_as = QtWidgets.QSpinBox(); self.sp_as.setRange(0, 10_000)
        self.sp_stall = QtWidgets.QSpinBox(); self.sp_stall.setRange(0, 86_400)
        self.chk_upnp = QtWidgets.QCheckBox('启用 UPnP 端口映射（默认关闭）')
        self.chk_natpmp = QtWidgets.QCheckBox('启用 NAT-PMP 端口映射（默认关闭）')
        self.chk_lsd = QtWidgets.QCheckBox('启用 LSD 局域网发现（默认关闭）')
        btn_pol = QtWidgets.QPushButton('保存并 5 秒内热生效')
        btn_pol.setProperty('primary', True)
        btn_pol.clicked.connect(self.action_save_policy)
        fields = [
            ('上传限速 (KiB/s, 0不限):', self.sp_up),
            ('下载限速 (KiB/s, 0不限):', self.sp_down),
            ('最大连接数 (0默认):', self.sp_conns),
            ('并发下载数 (0默认):', self.sp_ad),
            ('并发做种数 (0默认):', self.sp_as),
            ('停滞自动重公告 (秒, 0关闭):', self.sp_stall),
        ]
        for idx, (lbl, widget) in enumerate(fields):
            r, c = idx // 2, (idx % 2) * 2
            pl.addWidget(QtWidgets.QLabel(lbl), r, c)
            pl.addWidget(widget, r, c + 1)
        pl.addWidget(self.chk_upnp, 3, 0, 1, 2)
        pl.addWidget(self.chk_natpmp, 3, 2, 1, 2)
        pl.addWidget(self.chk_lsd, 4, 0, 1, 2)
        pl.addWidget(btn_pol, 4, 2, 1, 2)
        pl.setRowStretch(5, 1)
        pol_scroll.setWidget(pol_w)
        self.tabs.addTab(pol_scroll, '限速与 NAT')

        # Elephant RS(4+2) storage tab
        el_w = QtWidgets.QWidget()
        el_lay = QtWidgets.QGridLayout(el_w)
        self.lbl_el = QtWidgets.QLabel('读取中...')
        self.chk_el = QtWidgets.QCheckBox('启用 Elephant 闲置空间与 RS(4+2) 纠删冷备（默认开启）')
        self.sp_el_gb = QtWidgets.QSpinBox(); self.sp_el_gb.setRange(0, 100_000)
        self.sp_el_min = QtWidgets.QSpinBox(); self.sp_el_min.setRange(0, 1_000_000); self.sp_el_min.setValue(1500)
        btn_el = QtWidgets.QPushButton('保存 Elephant 配额')
        btn_el.clicked.connect(self.action_save_elephant)
        btn_el_rep = QtWidgets.QPushButton('全量 RS 纠删校验与自愈')
        btn_el_rep.setProperty('primary', True)
        btn_el_rep.clicked.connect(self.action_repair_erasure)
        el_lay.addWidget(QtWidgets.QLabel('当前状态:'), 0, 0); el_lay.addWidget(self.lbl_el, 0, 1, 1, 3)
        el_lay.addWidget(self.chk_el, 1, 0, 1, 4)
        el_lay.addWidget(QtWidgets.QLabel('手动预算 GiB (0=自动):'), 2, 0); el_lay.addWidget(self.sp_el_gb, 2, 1)
        el_lay.addWidget(QtWidgets.QLabel('磁盘安全余量 (MiB):'), 2, 2); el_lay.addWidget(self.sp_el_min, 2, 3)
        el_lay.addWidget(btn_el, 3, 0, 1, 2); el_lay.addWidget(btn_el_rep, 3, 2, 1, 2)
        el_lay.setRowStretch(4, 1)
        self.tabs.addTab(el_w, 'Elephant 纠删冷备')

        # Universal Mover & Migrator tab
        mig_w = QtWidgets.QWidget()
        ml = QtWidgets.QVBoxLayout(mig_w)
        mbar1 = QtWidgets.QHBoxLayout()
        for lbl, fn in [
            ('导入本地文件夹', lambda: self.action_migrate_dir('folder', '选择电子书/档案文件夹')),
            ('导入 Calibre 书库', lambda: self.action_migrate_dir('calibre', '选择含 metadata.db 的 Calibre 目录')),
            ('导入 Zotero 文献库', lambda: self.action_migrate_dir('zotero', '选择含 zotero.sqlite 的 Zotero 目录')),
            ('导入 BagIt ZIP', self.action_import_bagit),
            ('导出跨平台迁移包', self.action_export_bundle),
            ('导出 Calibre 目录', self.action_export_calibre),
        ]:
            b = QtWidgets.QPushButton(lbl); b.clicked.connect(fn); mbar1.addWidget(b)
        mbar1.addStretch(1)
        ml.addLayout(mbar1)
        self.txt_migrate = QtWidgets.QPlainTextEdit(readOnly=True)
        self.txt_migrate.setPlaceholderText('支持一键从文件夹 / Calibre / Zotero / BagIt / qBittorrent / OPDS 搬运入库，或导出标准 Calibre / BibTeX / 跨平台全量迁移包...')
        ml.addWidget(self.txt_migrate)
        self.tabs.addTab(mig_w, '搬运 && 迁移工具')

        # Private archive & BagIt tab
        arch_w = QtWidgets.QWidget()
        al = QtWidgets.QVBoxLayout(arch_w)
        abar = QtWidgets.QHBoxLayout()
        for lbl, fn in [('加载私有馆藏', self.action_load_books), ('RS(4+2) 纠删冷备选中项', self.action_encode_book_rs), ('导出选中 BagIt (RFC 8493)', self.action_export_bagit), ('全量位腐烂巡检', self.action_scrub)]:
            b = QtWidgets.QPushButton(lbl); b.clicked.connect(fn); abar.addWidget(b)
        abar.addStretch(1)
        al.addLayout(abar)
        self.books_table = QtWidgets.QTableWidget(0, 4)
        self.books_table.setHorizontalHeaderLabels(['题名', '大小', '校验状态', 'SHA-256'])
        self.books_table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        al.addWidget(self.books_table)
        self.tabs.addTab(arch_w, '私有馆藏 && BagIt')

        # Decentralized Governance & Chain Timeline tab
        gov_w = QtWidgets.QWidget()
        gl = QtWidgets.QVBoxLayout(gov_w)
        gbar = QtWidgets.QHBoxLayout()
        for lbl, fn in [('本地链锚定目录', self.action_anchor_catalog), ('提交社区发布者提案', self.action_propose_publisher)]:
            b = QtWidgets.QPushButton(lbl); b.clicked.connect(fn); gbar.addWidget(b)
        gbar.addStretch(1)
        gl.addLayout(gbar)
        self.txt_chain = QtWidgets.QPlainTextEdit(readOnly=True)
        gl.addWidget(self.txt_chain)
        self.tabs.addTab(gov_w, '去中心化治理 && 链时间线')

        vsplit.addWidget(self.tabs)
        vsplit.setSizes([470, 270])

    def _build_statusbar(self):
        sb = self.statusBar()
        self.sb_left = QtWidgets.QLabel('正在连接...')
        self.sb_mid = QtWidgets.QLabel('')
        self.sb_right = QtWidgets.QLabel('')
        sb.addWidget(self.sb_left, 1)
        sb.addWidget(self.sb_mid, 1)
        sb.addPermanentWidget(self.sb_right)

    def toggle_theme(self):
        self.dark = not self.dark
        self.setStyleSheet(DARK_QSS if self.dark else LIGHT_QSS)

    def refresh_all(self):
        def _worker():
            snap = self.client.snapshot()
            snap['_sidebar'] = self.client.catalog_sources()
            self.data_ready.emit(snap)
        threading.Thread(target=_worker, daemon=True).start()

    def _apply_snapshot(self, snap):
        self.last_snap = snap
        c1, c2, c3 = gc.status_bar_summary(snap)
        self.sb_left.setText(c1)
        self.sb_mid.setText(c2)
        self.sb_right.setText(c3)

        # Populate sidebar tree
        sb_data = snap.get('_sidebar') or {}
        if sb_data and self.sidebar.topLevelItemCount() == 0:
            g_st = QtWidgets.QTreeWidgetItem(['状态 (Status)'])
            for code, lbl, cnt in sb_data.get('status', []):
                it = QtWidgets.QTreeWidgetItem([f'{lbl} ({cnt})'])
                it.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('level', code))
                g_st.addChild(it)
            g_kd = QtWidgets.QTreeWidgetItem(['类型 (Type)'])
            for code, lbl, cnt in sb_data.get('kind', []):
                it = QtWidgets.QTreeWidgetItem([f'{lbl} ({cnt})'])
                it.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('kind', code))
                g_kd.addChild(it)
            g_src = QtWidgets.QTreeWidgetItem(['来源 (Sources)'])
            it_all = QtWidgets.QTreeWidgetItem(['全部来源'])
            it_all.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('source', ''))
            g_src.addChild(it_all)
            for name, cnt in sb_data.get('sources', []):
                it = QtWidgets.QTreeWidgetItem([f'{name} ({cnt})'])
                it.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('source', name))
                g_src.addChild(it)
            self.sidebar.addTopLevelItems([g_st, g_kd, g_src])
            self.sidebar.expandAll()

        # General & Ziokt Instance tab
        mesh = snap.get('mesh') or {}
        ident = (snap.get('identity') or {}).get('payload', {})
        plat = snap.get('platform') or {}
        self.txt_general.setPlainText(json.dumps({
            'version': ident.get('version'),
            'publisher': ident.get('publisher_identity'),
            'ziokt_instance': (snap.get('ziokt_instance') or {}).get('subsystems'),
            'platform': plat,
            'mesh': mesh,
            'preservation': snap.get('preservation'),
        }, indent=2, ensure_ascii=False))

        # Privacy tab
        priv = snap.get('privacy') or {}
        if priv:
            rt = priv.get('route') or {}
            pr = priv.get('probe') or {}
            self.lbl_priv.setText(
                f"传输: {rt.get('transport')} ({rt.get('reason')}) · Tor:{pr.get('tor_socks_ready')} · I2P:{pr.get('i2p_sam_ready') or pr.get('i2p_http_ready')} · 拦截明网:{rt.get('blocked')}"
            )
            cfg = priv.get('config') or {}
            if cfg and not getattr(self, '_priv_loaded', False):
                self._priv_loaded = True
                idx = self.cb_priv_mode.findData(cfg.get('mode', 'auto_onion'))
                if idx >= 0:
                    self.cb_priv_mode.setCurrentIndex(idx)
                self.sp_tor_port.setValue(int(cfg.get('tor_socks_port', 9050)))
                self.sp_i2p_port.setValue(int(cfg.get('i2p_sam_port', 7656)))
                self.sp_socks_port.setValue(int(cfg.get('socks5_port', 0)))
                self.chk_clear_fb.setChecked(bool(cfg.get('allow_clearnet_fallback')))
                self.chk_anon_bt.setChecked(bool(cfg.get('force_anonymous_bt', True)))

        # Tasks tab
        self.txt_tasks.setPlainText(json.dumps(snap.get('contribution') or {'online': False}, indent=2, ensure_ascii=False))

        # Policy form (only fill on first load to avoid overwriting user typing)
        pol = snap.get('bt_policy') or {}
        if pol and not getattr(self, '_pol_loaded', False):
            self._pol_loaded = True
            self.sp_up.setValue(int(pol.get('upload_limit_kib', 0)))
            self.sp_down.setValue(int(pol.get('download_limit_kib', 0)))
            self.sp_conns.setValue(int(pol.get('connections_limit', 0)))
            self.sp_ad.setValue(int(pol.get('active_downloads', 0)))
            self.sp_as.setValue(int(pol.get('active_seeds', 0)))
            self.sp_stall.setValue(int(pol.get('stall_retry_seconds', 600)))
            self.chk_upnp.setChecked(bool(pol.get('enable_upnp')))
            self.chk_natpmp.setChecked(bool(pol.get('enable_natpmp')))
            self.chk_lsd.setChecked(bool(pol.get('enable_lsd')))

        # Elephant tab
        el = snap.get('elephant') or {}
        if el:
            self.lbl_el.setText(
                f"启用: {el.get('enabled')} · RS({el.get('rs_data_shards', 4)}+{el.get('rs_parity_shards', 2)}) 纠删对象 {el.get('stripe_count', 0)} · 分片 {el.get('shard_count', 0)} · 已用 {gc.format_bytes(el.get('used_bytes'))} / 有效配额 {gc.format_bytes(el.get('effective_budget_bytes'))} · 余量 {gc.format_bytes(el.get('free_bytes'))}"
            )
            if not getattr(self, '_el_loaded', False):
                self._el_loaded = True
                self.chk_el.setChecked(bool(el.get('enabled')))
                self.sp_el_gb.setValue(int(round(int(el.get('budget_bytes', 0)) / 1073741824)))
                self.sp_el_min.setValue(int(round(int(el.get('min_free_bytes', 1572864000)) / 1048576)))

        # Governance & Chain Timeline tab
        self.txt_chain.setPlainText(json.dumps({
            'governance': snap.get('governance'),
            'chain_status': snap.get('chain_status'),
            'explorer_summary': snap.get('explorer_summary'),
            'recent_catalogs': (snap.get('explorer_catalogs') or {}).get('catalogs', [])[:10],
            'attestations': snap.get('attestations'),
        }, indent=2, ensure_ascii=False))

    def _on_sidebar_click(self, item):
        meta = item.data(0, QtCore.Qt.ItemDataRole.UserRole)
        if not meta:
            return
        kind, val = meta
        if kind == 'level':
            self.filter_level = val
        elif kind == 'kind':
            self.filter_kind = val
        elif kind == 'source':
            self.filter_source = val
        self.run_search()

    def run_search(self):
        q = self.q_edit.text().strip()
        sort = self.sort_box.currentData() or 'seeders_asc'
        max_gb = self.cap_box.currentData() or ''
        lv, kd, src = self.filter_level, self.filter_kind, self.filter_source
        def _worker():
            try:
                res = self.client.search(query=q, source=src, level=lv, is_metadata=kd, max_gb=max_gb, sort=sort, limit=150)
            except Exception as exc:
                res = {'error': str(exc), 'results': []}
            self.search_ready.emit(res)
        threading.Thread(target=_worker, daemon=True).start()

    def _apply_search(self, res):
        rows = res.get('results', [])
        self.current_rows = rows
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            lv = int(r.get('level', 0))
            prev = r.get('prev_seeders')
            delta = '—' if prev is None else f'{int(r.get("seeders", 0)) - int(prev):+d}'
            vals = [
                r.get('name', ''),
                r.get('source', ''),
                gc.DANGER_LABELS[lv] if 0 <= lv <= 3 else '',
                str(r.get('seeders', 0)),
                delta,
                f"{float(r.get('size_gb', 0)):.2f}",
                '元数据' if r.get('is_metadata') else '内容',
            ]
            for c, txt in enumerate(vals):
                item = QtWidgets.QTableWidgetItem(txt)
                if c == 2 and 0 <= lv <= 3:
                    item.setForeground(QtGui.QColor(gc.DANGER_COLORS[lv]))
                self.table.setItem(i, c, item)

    def _ensure_key(self):
        if not self.client.admin_key:
            self.action_set_key()
        return bool(self.client.admin_key)

    def action_set_key(self):
        val, ok = QtWidgets.QInputDialog.getText(self, '管理员密钥', '输入本机 admin.key（仅留内存）:', QtWidgets.QLineEdit.EchoMode.Password)
        if ok and val.strip():
            self.client.admin_key = val.strip()

    def action_save_policy(self):
        if not self._ensure_key():
            return
        try:
            self.client.save_bt_policy({
                'upload_limit_kib': self.sp_up.value(),
                'download_limit_kib': self.sp_down.value(),
                'connections_limit': self.sp_conns.value(),
                'active_downloads': self.sp_ad.value(),
                'active_seeds': self.sp_as.value(),
                'stall_retry_seconds': self.sp_stall.value(),
                'enable_upnp': self.chk_upnp.isChecked(),
                'enable_natpmp': self.chk_natpmp.isChecked(),
                'enable_lsd': self.chk_lsd.isChecked(),
            })
            QtWidgets.QMessageBox.information(self, '已保存', 'BT 限速与 NAT 策略已保存，约 5 秒内热生效。')
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_save_privacy(self):
        if not self._ensure_key():
            return
        try:
            self.client.save_privacy({
                'mode': self.cb_priv_mode.currentData() or 'auto_onion',
                'tor_socks_port': self.sp_tor_port.value(),
                'i2p_sam_port': self.sp_i2p_port.value(),
                'socks5_port': self.sp_socks_port.value(),
                'allow_clearnet_fallback': self.chk_clear_fb.isChecked(),
                'force_anonymous_bt': self.chk_anon_bt.isChecked(),
            })
            QtWidgets.QMessageBox.information(self, '已保存', '匿名路由与反溯源策略已更新。')
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_repair_erasure(self):
        if not self._ensure_key():
            return
        try:
            r = self.client.elephant_erasure({'op': 'repair_all', 'repair': True})
            QtWidgets.QMessageBox.information(self, 'RS 纠删巡检完成', json.dumps(r, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_encode_book_rs(self):
        if not self._ensure_key():
            return
        row = self.books_table.currentRow()
        if row < 0:
            QtWidgets.QMessageBox.information(self, '提示', '请先在私有馆藏表中选中一件馆藏。')
            return
        bid = self.books_table.item(row, 3).text()
        try:
            r = self.client.elephant_erasure({'op': 'encode_book', 'book_id': bid})
            QtWidgets.QMessageBox.information(self, '纠删冷备成功', f"RS({r['k']}+{r['m']}) 已生成 {r['stripe_count']} 个分片条带。")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_migrate_dir(self, op, title):
        if not self._ensure_key():
            return
        folder = QtWidgets.QFileDialog.getExistingDirectory(self, title)
        if not folder:
            return
        try:
            res = self.client.migrate(op, path=folder, encode_rs=True)
            self.txt_migrate.setPlainText(json.dumps(res, indent=2, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '迁移失败', str(e))

    def action_import_bagit(self):
        if not self._ensure_key():
            return
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, '选择 RFC 8493 BagIt ZIP', '', 'ZIP (*.zip)')
        if not path:
            return
        try:
            res = self.client.migrate('bagit_import', path=path, encode_rs=True)
            self.txt_migrate.setPlainText(json.dumps(res, indent=2, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '导入失败', str(e))

    def action_export_bundle(self):
        if not self._ensure_key():
            return
        dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, '保存跨平台全量迁移包', 'zhicang-migration.zcmigrate.zip', 'ZIP (*.zip)')
        if not dest:
            return
        try:
            n = self.client.export_instance_bundle(dest)
            self.txt_migrate.setPlainText(f'已导出跨平台全量迁移包：{dest}（{gc.format_bytes(n)}）')
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '导出失败', str(e))

    def action_export_calibre(self):
        if not self._ensure_key():
            return
        dest = QtWidgets.QFileDialog.getExistingDirectory(self, '选择导出 Calibre 目录')
        if not dest:
            return
        try:
            res = self.client.migrate('export_calibre', dest_dir=dest)
            self.txt_migrate.setPlainText(json.dumps(res, indent=2, ensure_ascii=False))
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '导出失败', str(e))

    def action_anchor_catalog(self):
        if not self._ensure_key():
            return
        try:
            res = self.client.anchor_catalog()
            QtWidgets.QMessageBox.information(self, '目录已上链', f"SaveAnna 块高 #{res['height']} · TX {res['tx_hash'][:16]}…")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '上链失败', str(e))

    def action_propose_publisher(self):
        if not self._ensure_key():
            return
        pk, ok = QtWidgets.QInputDialog.getText(self, '社区发布者公钥', '输入候选发布者 Ed25519 公钥（留空则推荐本实例）:')
        if not ok:
            return
        target = pk.strip() or (self.last_snap.get('governance') or {}).get('local_instance_pubkey', '')
        if not target:
            QtWidgets.QMessageBox.warning(self, '失败', '未获取到有效公钥')
            return
        try:
            res = self.client.governance_action({'op': 'propose', 'action': 'add_publisher', 'target_key': target, 'label': 'community-gui'})
            QtWidgets.QMessageBox.information(self, '治理提案已提交', f"提案 {res['proposal_id']} 状态：{res['status']}")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_save_elephant(self):
        if not self._ensure_key():
            return
        try:
            self.client.save_elephant({
                'enabled': self.chk_el.isChecked(),
                'budget_bytes': self.sp_el_gb.value() * 1073741824,
                'min_free_bytes': self.sp_el_min.value() * 1048576,
            })
            QtWidgets.QMessageBox.information(self, '已保存', 'Elephant 闲置存储配额已更新。')
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_load_books(self):
        if not self._ensure_key():
            return
        try:
            st = self.client.admin_state()
            books = st.get('books', [])
            self.books_table.setRowCount(len(books))
            for i, b in enumerate(books):
                for c, v in enumerate([b['title'], gc.format_bytes(b['size']), b['status'], b['id']]):
                    self.books_table.setItem(i, c, QtWidgets.QTableWidgetItem(v))
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_upload(self):
        if not self._ensure_key():
            return
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, '选择已授权归档文件')
        if not path:
            return
        title, ok = QtWidgets.QInputDialog.getText(self, '题名', '文件题名:', text=Path(path).name)
        if not ok or not title.strip():
            return
        lic, ok = QtWidgets.QInputDialog.getText(self, '授权许可', '许可/授权说明:', text='CC0-1.0')
        if not ok:
            return
        try:
            self.client.upload_book(path, title.strip(), lic.strip() or 'Authorized', 'Local GUI Import')
            QtWidgets.QMessageBox.information(self, '入库成功', '已完成 Content Fabric + UFS 双副本入库与校验。')
            self.action_load_books()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_scrub(self):
        if not self._ensure_key():
            return
        try:
            r = self.client.run_scrub(repair=True)
            QtWidgets.QMessageBox.information(self, '位腐烂巡检完成', f"健康: {r['ok']} · 修复: {r['repaired']} · 异常: {r['damaged']} · 耗时 {r['elapsed_ms']} ms（已签名）")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_export_bagit(self):
        if not self._ensure_key():
            return
        row = self.books_table.currentRow()
        if row < 0:
            QtWidgets.QMessageBox.information(self, '提示', '请先在私有馆藏表中选中一件馆藏。')
            return
        book_id = self.books_table.item(row, 3).text()
        dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, '保存 RFC 8493 BagIt ZIP', f'zhicang-bag-{book_id[:16]}.zip', 'ZIP (*.zip)')
        if not dest:
            return
        try:
            n = self.client.export_bagit(book_id, dest)
            QtWidgets.QMessageBox.information(self, '导出成功', f'已导出标准 RFC 8493 BagIt 包（{gc.format_bytes(n)}）。')
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, '失败', str(e))

    def action_export_csv(self):
        if not self.current_rows:
            return
        dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, '导出筛选结果 CSV', 'zhicang-export.csv', 'CSV (*.csv)')
        if dest:
            n = gc.export_csv(self.current_rows, dest)
            QtWidgets.QMessageBox.information(self, '导出成功', f'已导出 {n} 条记录。')


def run(client: gc.ZhicangClient):
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    app.setStyle('Fusion')
    win = ZhicangQtWindow(client)
    win.show()
    return app.exec()
