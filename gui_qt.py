"""Native Qt6 (PySide6 / PyQt6) desktop client modeled on qBittorrent's 3-pane layout (v1.4.1)."""
import base64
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
import i18n

LIGHT_QSS = """
QMainWindow, QWidget { background: #f6f5ef; color: #183531; font-size: 13px; }
QTreeWidget, QTableWidget, QListWidget, QTextEdit, QPlainTextEdit, QLineEdit, QSpinBox, QComboBox {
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
QTreeWidget, QTableWidget, QListWidget, QTextEdit, QPlainTextEdit, QLineEdit, QSpinBox, QComboBox {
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
        self.locale = i18n.load_locale()
        self.remote_i18n = {}
        self.dark = False
        self.filter_level = 'all'
        self.filter_kind = 'all'
        self.filter_source = ''
        self.current_rows = []
        self.last_snap = {}
        self.reader_books = []
        self.cur_manifest = None
        self.cur_chapter = 0
        self.reader_font_pt = 12
        self.cur_news_group = 'saveanna.general'
        self.cur_news_articles = []
        self.cur_news_article = None

        self.resize(1280, 860)
        self.setStyleSheet(LIGHT_QSS)

        self._build_toolbar()
        self._build_body()
        self._build_statusbar()
        self.apply_locale()

        self.data_ready.connect(self._apply_snapshot)
        self.search_ready.connect(self._apply_search)

        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.refresh_all)
        self.timer.start(8000)
        self.refresh_all()
        self.run_search()

    def _tr(self, key: str) -> str:
        return self.remote_i18n.get(key) or i18n.t(key, self.locale)

    def _build_toolbar(self):
        tb = self.addToolBar('Main')
        tb.setMovable(False)
        self.tb_actions = {}
        for key, slot in [
            ('btn.refresh', self.refresh_all),
            ('btn.import', self.action_upload),
            ('btn.scrub', self.action_scrub),
            ('btn.export_csv', self.action_export_csv),
            ('nav.library', lambda: webbrowser.open(self.client.base_url + '/library')),
            ('nav.explorer', lambda: webbrowser.open(self.client.base_url + '/explorer')),
            ('nav.opds', lambda: webbrowser.open(self.client.base_url + '/opds')),
            ('btn.set_key', self.action_set_key),
            ('btn.theme', self.toggle_theme),
        ]:
            act = QtGui.QAction(self._tr(key), self)
            act.triggered.connect(slot)
            tb.addAction(act)
            self.tb_actions[key] = act

        tb.addSeparator()
        self.lang_box = QtWidgets.QComboBox()
        for code in i18n.SUPPORTED_LOCALES:
            self.lang_box.addItem(i18n.LOCALE_NAMES[code], code)
        idx = self.lang_box.findData(self.locale)
        if idx >= 0:
            self.lang_box.setCurrentIndex(idx)
        self.lang_box.currentIndexChanged.connect(self._on_lang_changed)
        tb.addWidget(self.lang_box)

    def _build_body(self):
        hsplit = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        self.setCentralWidget(hsplit)

        self.sidebar = QtWidgets.QTreeWidget()
        self.sidebar.setHeaderHidden(True)
        self.sidebar.setMinimumWidth(215)
        self.sidebar.setMaximumWidth(300)
        self.sidebar.itemClicked.connect(self._on_sidebar_click)
        hsplit.addWidget(self.sidebar)

        vsplit = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)
        hsplit.addWidget(vsplit)
        hsplit.setSizes([240, 1040])

        # Top Swarmholler FTS5 search + resource table
        top = QtWidgets.QWidget()
        tlay = QtWidgets.QVBoxLayout(top)
        tlay.setContentsMargins(6, 6, 6, 6)
        bar = QtWidgets.QHBoxLayout()
        self.q_edit = QtWidgets.QLineEdit()
        self.q_edit.returnPressed.connect(self.run_search)
        self.sort_box = QtWidgets.QComboBox()
        for label, code in [
            ('做种最少 / Seeders ↑', 'seeders_asc'),
            ('相关性 / BM25', 'relevance'),
            ('容量最小 / Size ↑', 'size_asc'),
            ('容量最大 / Size ↓', 'size_desc'),
            ('做种最多 / Seeders ↓', 'seeders_desc'),
        ]:
            self.sort_box.addItem(label, code)
        self.sort_box.currentIndexChanged.connect(self.run_search)
        self.cap_box = QtWidgets.QComboBox()
        for label, val in [('ALL GB', ''), ('≤ 10 GB', '10'), ('≤ 50 GB', '50'), ('≤ 200 GB', '200')]:
            self.cap_box.addItem(label, val)
        self.cap_box.currentIndexChanged.connect(self.run_search)
        self.btn_search = QtWidgets.QPushButton(self._tr('btn.search'))
        self.btn_search.setProperty('primary', True)
        self.btn_search.clicked.connect(self.run_search)
        bar.addWidget(self.q_edit, 1)
        bar.addWidget(self.cap_box)
        bar.addWidget(self.sort_box)
        bar.addWidget(self.btn_search)
        tlay.addLayout(bar)

        self.table = QtWidgets.QTableWidget(0, 7)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        tlay.addWidget(self.table)
        vsplit.addWidget(top)

        # Bottom 10-tab inspector (including Ziokt Multi-Format Reader & Netnews/RSS)
        self.tabs = QtWidgets.QTabWidget()
        self.tab_keys = []

        # Tab 0: General & Ziokt Instance
        self.txt_general = QtWidgets.QPlainTextEdit(readOnly=True)
        self._add_tab(self.txt_general, 'tab.general')

        # Tab 1: Ziokt Library Multi-Format Reader (EPUB / PDF / CBZ Comic / MD / HTML / TXT)
        self.tab_idx_reader = self._build_reader_tab()

        # Tab 2: Ziokt Netnews Discussion Spaces & RSS/Atom Reader
        self.tab_idx_news = self._build_news_tab()

        # Tab 3: Save Anna Tasks
        self.txt_tasks = QtWidgets.QPlainTextEdit(readOnly=True)
        self._add_tab(self.txt_tasks, 'tab.tasks')

        # Tab 4: Privacy & Anti-Tracing (Tor / I2P / SOCKS5)
        priv_scroll = QtWidgets.QScrollArea()
        priv_scroll.setWidgetResizable(True)
        priv_scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        priv_w = QtWidgets.QWidget()
        prl = QtWidgets.QGridLayout(priv_w)
        self.lbl_priv = QtWidgets.QLabel('...')
        self.cb_priv_mode = QtWidgets.QComboBox()
        for code, lbl in [
            ('ziokt_multihop', 'ziokt_multihop (Default: Ziokt Community Multi-Hop → Onion, Fail-Closed)'),
            ('auto_onion', 'auto_onion (Ziokt Multi-Hop → Tor → I2P → SOCKS5, Fail-Closed)'),
            ('tor_strict', 'tor_strict'),
            ('i2p_strict', 'i2p_strict'),
            ('socks5', 'socks5'),
            ('clearnet_opt_in', 'clearnet_opt_in'),
        ]:
            self.cb_priv_mode.addItem(lbl, code)
        self.sp_tor_port = QtWidgets.QSpinBox(); self.sp_tor_port.setRange(1, 65535); self.sp_tor_port.setValue(9050)
        self.sp_i2p_port = QtWidgets.QSpinBox(); self.sp_i2p_port.setRange(1, 65535); self.sp_i2p_port.setValue(7656)
        self.sp_socks_port = QtWidgets.QSpinBox(); self.sp_socks_port.setRange(0, 65535); self.sp_socks_port.setValue(0)
        self.chk_clear_fb = QtWidgets.QCheckBox('Allow clearnet fallback when no proxy available (default OFF)')
        self.chk_anon_bt = QtWidgets.QCheckBox('Force BT anonymous_mode + disable UDP DHT/UPnP/LSD')
        self.chk_anon_bt.setChecked(True)
        self.chk_multihop_relay = QtWidgets.QCheckBox('Participate as Ziokt Community Multi-Hop Relay (reciprocal, zero content keys)')
        self.chk_multihop_relay.setChecked(True)
        self.lbl_relay = QtWidgets.QLabel('Relay: ...')
        btn_priv = QtWidgets.QPushButton('Save Privacy Policy')
        btn_priv.setProperty('primary', True)
        btn_priv.clicked.connect(self.action_save_privacy)
        prl.addWidget(QtWidgets.QLabel('Route:'), 0, 0); prl.addWidget(self.lbl_priv, 0, 1, 1, 3)
        prl.addWidget(QtWidgets.QLabel('Community Relay:'), 1, 0); prl.addWidget(self.lbl_relay, 1, 1, 1, 3)
        prl.addWidget(QtWidgets.QLabel('Mode:'), 2, 0); prl.addWidget(self.cb_priv_mode, 2, 1, 1, 3)
        prl.addWidget(QtWidgets.QLabel('Tor SOCKS5:'), 3, 0); prl.addWidget(self.sp_tor_port, 3, 1)
        prl.addWidget(QtWidgets.QLabel('I2P SAM:'), 3, 2); prl.addWidget(self.sp_i2p_port, 3, 3)
        prl.addWidget(QtWidgets.QLabel('SOCKS5:'), 4, 0); prl.addWidget(self.sp_socks_port, 4, 1)
        prl.addWidget(self.chk_anon_bt, 4, 2, 1, 2)
        prl.addWidget(self.chk_multihop_relay, 5, 0, 1, 4)
        prl.addWidget(self.chk_clear_fb, 6, 0, 1, 2); prl.addWidget(btn_priv, 6, 2, 1, 2)
        prl.setRowStretch(7, 1)
        priv_scroll.setWidget(priv_w)
        self.tab_idx_privacy = self._add_tab(priv_scroll, 'tab.privacy')

        # Tab 5: Speed & NAT Policy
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
        self.chk_upnp = QtWidgets.QCheckBox('UPnP (default OFF)')
        self.chk_natpmp = QtWidgets.QCheckBox('NAT-PMP (default OFF)')
        self.chk_lsd = QtWidgets.QCheckBox('LSD (default OFF)')
        btn_pol = QtWidgets.QPushButton('Save BT Policy (5s hot-reload)')
        btn_pol.setProperty('primary', True)
        btn_pol.clicked.connect(self.action_save_policy)
        for idx, (lbl, widget) in enumerate([
            ('Upload KiB/s (0=unlim):', self.sp_up),
            ('Download KiB/s (0=unlim):', self.sp_down),
            ('Max connections:', self.sp_conns),
            ('Active downloads:', self.sp_ad),
            ('Active seeds:', self.sp_as),
            ('Stall retry (s):', self.sp_stall),
        ]):
            r, c = idx // 2, (idx % 2) * 2
            pl.addWidget(QtWidgets.QLabel(lbl), r, c)
            pl.addWidget(widget, r, c + 1)
        pl.addWidget(self.chk_upnp, 3, 0, 1, 2)
        pl.addWidget(self.chk_natpmp, 3, 2, 1, 2)
        pl.addWidget(self.chk_lsd, 4, 0, 1, 2)
        pl.addWidget(btn_pol, 4, 2, 1, 2)
        pl.setRowStretch(5, 1)
        pol_scroll.setWidget(pol_w)
        self._add_tab(pol_scroll, 'tab.policy')

        # Tab 6: Elephant RS(4+2) Storage
        el_w = QtWidgets.QWidget()
        el_lay = QtWidgets.QGridLayout(el_w)
        self.lbl_el = QtWidgets.QLabel('...')
        self.chk_el = QtWidgets.QCheckBox('Enable Elephant idle storage + RS(4+2) erasure pool')
        self.sp_el_gb = QtWidgets.QSpinBox(); self.sp_el_gb.setRange(0, 100_000)
        self.sp_el_min = QtWidgets.QSpinBox(); self.sp_el_min.setRange(0, 1_000_000); self.sp_el_min.setValue(1500)
        btn_el = QtWidgets.QPushButton('Save Elephant Quota'); btn_el.clicked.connect(self.action_save_elephant)
        btn_el_rep = QtWidgets.QPushButton('RS(4+2) Audit && Self-Heal'); btn_el_rep.setProperty('primary', True); btn_el_rep.clicked.connect(self.action_repair_erasure)
        el_lay.addWidget(QtWidgets.QLabel('Status:'), 0, 0); el_lay.addWidget(self.lbl_el, 0, 1, 1, 3)
        el_lay.addWidget(self.chk_el, 1, 0, 1, 4)
        el_lay.addWidget(QtWidgets.QLabel('Budget GiB (0=auto):'), 2, 0); el_lay.addWidget(self.sp_el_gb, 2, 1)
        el_lay.addWidget(QtWidgets.QLabel('Safety floor MiB:'), 2, 2); el_lay.addWidget(self.sp_el_min, 2, 3)
        el_lay.addWidget(btn_el, 3, 0, 1, 2); el_lay.addWidget(btn_el_rep, 3, 2, 1, 2)
        el_lay.setRowStretch(4, 1)
        self._add_tab(el_w, 'tab.elephant')

        # Tab 7: Mover & Migrator
        mig_w = QtWidgets.QWidget()
        ml = QtWidgets.QVBoxLayout(mig_w)
        mbar1 = QtWidgets.QHBoxLayout()
        for lbl, fn in [
            ('Folder', lambda: self.action_migrate_dir('folder', 'Select Folder')),
            ('Calibre', lambda: self.action_migrate_dir('calibre', 'Select Calibre Folder')),
            ('Zotero', lambda: self.action_migrate_dir('zotero', 'Select Zotero Folder')),
            ('BagIt ZIP', self.action_import_bagit),
            ('Export .zcmigrate.zip', self.action_export_bundle),
            ('Export Calibre', self.action_export_calibre),
        ]:
            b = QtWidgets.QPushButton(lbl); b.clicked.connect(fn); mbar1.addWidget(b)
        mbar1.addStretch(1)
        ml.addLayout(mbar1)
        self.txt_migrate = QtWidgets.QPlainTextEdit(readOnly=True)
        ml.addWidget(self.txt_migrate)
        self._add_tab(mig_w, 'tab.migrate')

        # Tab 8: Private Archive & BagIt
        arch_w = QtWidgets.QWidget()
        al = QtWidgets.QVBoxLayout(arch_w)
        abar = QtWidgets.QHBoxLayout()
        for lbl, fn in [
            ('Load Books', self.action_load_books),
            ('Open in Reader', self.action_open_selected_in_reader),
            ('RS(4+2) Encode', self.action_encode_book_rs),
            ('Export BagIt (RFC 8493)', self.action_export_bagit),
            ('Bit-Rot Scrub', self.action_scrub),
        ]:
            b = QtWidgets.QPushButton(lbl); b.clicked.connect(fn); abar.addWidget(b)
        abar.addStretch(1)
        al.addLayout(abar)
        self.books_table = QtWidgets.QTableWidget(0, 4)
        self.books_table.setHorizontalHeaderLabels(['Title', 'Size', 'Status', 'SHA-256'])
        self.books_table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        al.addWidget(self.books_table)
        self.tab_idx_archive = self._add_tab(arch_w, 'tab.archive')

        # Tab 9: Decentralized Governance & Chain Timeline
        gov_w = QtWidgets.QWidget()
        gl = QtWidgets.QVBoxLayout(gov_w)
        gbar = QtWidgets.QHBoxLayout()
        for lbl, fn in [('Anchor Catalog on Chain', self.action_anchor_catalog), ('Propose Publisher', self.action_propose_publisher)]:
            b = QtWidgets.QPushButton(lbl); b.clicked.connect(fn); gbar.addWidget(b)
        gbar.addStretch(1)
        gl.addLayout(gbar)
        self.txt_chain = QtWidgets.QPlainTextEdit(readOnly=True)
        gl.addWidget(self.txt_chain)
        self._add_tab(gov_w, 'tab.chain')

        vsplit.addWidget(self.tabs)
        vsplit.setSizes([380, 400])

    def _add_tab(self, widget, key: str) -> int:
        idx = self.tabs.addTab(widget, self._tr(key).replace('&', '&&'))
        self.tab_keys.append((idx, key))
        return idx

    def _build_reader_tab(self) -> int:
        rw = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)

        # Left bookshelf pane
        left = QtWidgets.QWidget()
        ll = QtWidgets.QVBoxLayout(left)
        ll.setContentsMargins(4, 4, 4, 4)
        lbar = QtWidgets.QHBoxLayout()
        btn_rb = QtWidgets.QPushButton('↻ 书架 / Shelf')
        btn_rb.clicked.connect(self.action_refresh_reader_books)
        btn_col = QtWidgets.QPushButton('+ 藏书夹')
        btn_col.clicked.connect(self.action_create_collection)
        lbar.addWidget(btn_rb)
        lbar.addWidget(btn_col)
        ll.addLayout(lbar)
        self.reader_books_table = QtWidgets.QTableWidget(0, 3)
        self.reader_books_table.setHorizontalHeaderLabels(['Title', 'Format', 'Progress'])
        self.reader_books_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.reader_books_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.reader_books_table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.reader_books_table.setColumnWidth(1, 74)
        self.reader_books_table.setColumnWidth(2, 54)
        self.reader_books_table.cellClicked.connect(self._on_reader_book_clicked)
        ll.addWidget(self.reader_books_table)
        rw.addWidget(left)

        # Center multi-format reading stage (EPUB / PDF / CBZ Comic Image / MD / TXT)
        center = QtWidgets.QWidget()
        cl = QtWidgets.QVBoxLayout(center)
        cl.setContentsMargins(4, 4, 4, 4)
        cbar = QtWidgets.QHBoxLayout()
        self.lbl_reader_title = QtWidgets.QLabel(self._tr('reader.empty'))
        self.btn_ch_prev = QtWidgets.QPushButton('←'); self.btn_ch_prev.setEnabled(False); self.btn_ch_prev.clicked.connect(lambda: self.load_reader_chapter(self.cur_chapter - 1))
        self.cb_chapter = QtWidgets.QComboBox(); self.cb_chapter.setMinimumWidth(160); self.cb_chapter.activated.connect(self.load_reader_chapter)
        self.btn_ch_next = QtWidgets.QPushButton('→'); self.btn_ch_next.setEnabled(False); self.btn_ch_next.clicked.connect(lambda: self.load_reader_chapter(self.cur_chapter + 1))
        btn_fm = QtWidgets.QPushButton('A-'); btn_fm.clicked.connect(lambda: self._zoom_reader(-1))
        btn_fp = QtWidgets.QPushButton('A+'); btn_fp.clicked.connect(lambda: self._zoom_reader(1))
        btn_bm = QtWidgets.QPushButton('★ Bookmark'); btn_bm.clicked.connect(self.action_add_bookmark)
        btn_nt = QtWidgets.QPushButton('✎ Note'); btn_nt.clicked.connect(self.action_add_note)
        cbar.addWidget(self.lbl_reader_title, 1)
        for w in (self.btn_ch_prev, self.cb_chapter, self.btn_ch_next, btn_fm, btn_fp, btn_bm, btn_nt):
            cbar.addWidget(w)
        cl.addLayout(cbar)

        stage_split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        self.reader_image_scroll = QtWidgets.QScrollArea()
        self.reader_image_scroll.setWidgetResizable(True)
        self.reader_image_lbl = QtWidgets.QLabel()
        self.reader_image_lbl.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.reader_image_scroll.setWidget(self.reader_image_lbl)
        self.reader_image_scroll.hide()

        self.reader_text = QtWidgets.QPlainTextEdit(readOnly=True)
        self.reader_annotations = QtWidgets.QPlainTextEdit(readOnly=True)
        self.reader_annotations.setPlaceholderText('AES-GCM Encrypted Bookmarks & Reading Notes...')

        stage_split.addWidget(self.reader_image_scroll)
        stage_split.addWidget(self.reader_text)
        stage_split.addWidget(self.reader_annotations)
        stage_split.setSizes([360, 460, 220])
        cl.addWidget(stage_split)
        rw.addWidget(center)
        rw.setSizes([340, 700])
        return self._add_tab(rw, 'tab.reader')

    def _build_news_tab(self) -> int:
        nw = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)

        # Pane 1: Newsgroups + Native/External RSS Feeds
        p1 = QtWidgets.QWidget()
        l1 = QtWidgets.QVBoxLayout(p1); l1.setContentsMargins(4, 4, 4, 4)
        b1 = QtWidgets.QHBoxLayout()
        btn_rg = QtWidgets.QPushButton('↻ Groups'); btn_rg.clicked.connect(self.action_refresh_news)
        btn_ng = QtWidgets.QPushButton('+ Group'); btn_ng.clicked.connect(self.action_new_group)
        btn_rss = QtWidgets.QPushButton('Atom/RSS'); btn_rss.clicked.connect(self.action_preview_feeds)
        for b in (btn_rg, btn_ng, btn_rss):
            b1.addWidget(b)
        l1.addLayout(b1)
        self.news_groups_list = QtWidgets.QListWidget()
        self.news_groups_list.itemClicked.connect(self._on_news_group_clicked)
        l1.addWidget(self.news_groups_list)
        nw.addWidget(p1)

        # Pane 2: Threaded Articles / Feed Items
        p2 = QtWidgets.QWidget()
        l2 = QtWidgets.QVBoxLayout(p2); l2.setContentsMargins(4, 4, 4, 4)
        b2 = QtWidgets.QHBoxLayout()
        self.lbl_news_group = QtWidgets.QLabel('saveanna.general')
        btn_sub = QtWidgets.QPushButton('+ RSS URL'); btn_sub.clicked.connect(self.action_subscribe_rss)
        b2.addWidget(self.lbl_news_group, 1); b2.addWidget(btn_sub)
        l2.addLayout(b2)
        self.news_articles_list = QtWidgets.QListWidget()
        self.news_articles_list.itemClicked.connect(self._on_news_article_clicked)
        l2.addWidget(self.news_articles_list)
        nw.addWidget(p2)

        # Pane 3: Article Reader + Quick Post/Reply Composer
        p3 = QtWidgets.QWidget()
        l3 = QtWidgets.QVBoxLayout(p3); l3.setContentsMargins(4, 4, 4, 4)
        self.news_article_view = QtWidgets.QPlainTextEdit(readOnly=True)
        l3.addWidget(self.news_article_view, 2)
        comp = QtWidgets.QHBoxLayout()
        self.news_subj_edit = QtWidgets.QLineEdit(); self.news_subj_edit.setPlaceholderText('Subject...')
        self.news_body_edit = QtWidgets.QLineEdit(); self.news_body_edit.setPlaceholderText('Post or reply message...')
        btn_post = QtWidgets.QPushButton('Post'); btn_post.setProperty('primary', True); btn_post.clicked.connect(lambda: self.action_post_news(reply=False))
        btn_reply = QtWidgets.QPushButton('Reply'); btn_reply.clicked.connect(lambda: self.action_post_news(reply=True))
        comp.addWidget(self.news_subj_edit, 1)
        comp.addWidget(self.news_body_edit, 2)
        comp.addWidget(btn_post)
        comp.addWidget(btn_reply)
        l3.addLayout(comp)
        nw.addWidget(p3)
        nw.setSizes([240, 320, 480])
        return self._add_tab(nw, 'tab.news')

    def _build_statusbar(self):
        sb = self.statusBar()
        self.sb_left = QtWidgets.QLabel('...')
        self.sb_mid = QtWidgets.QLabel('')
        self.sb_right = QtWidgets.QLabel('')
        sb.addWidget(self.sb_left, 1)
        sb.addWidget(self.sb_mid, 1)
        sb.addPermanentWidget(self.sb_right)

    def _on_lang_changed(self):
        self.locale = self.lang_box.currentData() or i18n.DEFAULT_LOCALE
        try:
            self.remote_i18n = (self.client.i18n_bundle(self.locale) or {}).get('messages', {})
        except Exception:
            self.remote_i18n = {}
        if self.client.admin_key:
            threading.Thread(target=lambda: self._safe_bg(lambda: self.client.save_locale(self.locale)), daemon=True).start()
        self.apply_locale()
        self.sidebar.clear()
        self.refresh_all()
        self.run_search()

    def _safe_bg(self, fn):
        try:
            fn()
        except Exception:
            pass

    def apply_locale(self):
        self.setWindowTitle(f"{self._tr('app.desktop_title')} ({QT_BINDING} · {self.locale})")
        for key, act in self.tb_actions.items():
            act.setText(self._tr(key))
        self.q_edit.setPlaceholderText(self._tr('search.placeholder'))
        self.btn_search.setText(self._tr('btn.search'))
        self.table.setHorizontalHeaderLabels([
            self._tr('col.name'), self._tr('col.source'), self._tr('col.status'),
            self._tr('col.seeders'), self._tr('col.delta'), self._tr('col.size_gb'), self._tr('col.kind'),
        ])
        self.reader_books_table.setHorizontalHeaderLabels([
            self._tr('col.title'), self._tr('col.format'), self._tr('col.progress'),
        ])
        for idx, key in self.tab_keys:
            self.tabs.setTabText(idx, self._tr(key).replace('&', '&&'))
        if not self.cur_manifest:
            self.lbl_reader_title.setText(self._tr('reader.empty'))

    def toggle_theme(self):
        self.dark = not self.dark
        self.setStyleSheet(DARK_QSS if self.dark else LIGHT_QSS)

    def refresh_all(self):
        loc = self.locale
        def _worker():
            snap = self.client.snapshot()
            snap['_sidebar'] = self.client.catalog_sources(locale=loc)
            self.data_ready.emit(snap)
        threading.Thread(target=_worker, daemon=True).start()

    def _apply_snapshot(self, snap):
        self.last_snap = snap
        ib = snap.get('i18n') or {}
        if ib.get('supported'):
            existing = {self.lang_box.itemData(i) for i in range(self.lang_box.count())}
            for code in ib['supported']:
                if code not in existing:
                    self.lang_box.addItem((ib.get('names') or {}).get(code, code), code)
        c1, c2, c3 = gc.status_bar_summary(snap, locale=self.locale)
        self.sb_left.setText(c1)
        self.sb_mid.setText(c2)
        self.sb_right.setText(c3)

        sb_data = snap.get('_sidebar') or {}
        if sb_data and self.sidebar.topLevelItemCount() == 0:
            g_st = QtWidgets.QTreeWidgetItem([self._tr('sidebar.status')])
            for code, lbl, cnt in sb_data.get('status', []):
                it = QtWidgets.QTreeWidgetItem([f'{lbl} ({cnt})'])
                it.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('level', code))
                g_st.addChild(it)
            g_kd = QtWidgets.QTreeWidgetItem([self._tr('sidebar.type')])
            for code, lbl, cnt in sb_data.get('kind', []):
                it = QtWidgets.QTreeWidgetItem([f'{lbl} ({cnt})'])
                it.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('kind', code))
                g_kd.addChild(it)
            g_src = QtWidgets.QTreeWidgetItem([self._tr('sidebar.sources')])
            it_all = QtWidgets.QTreeWidgetItem([self._tr('sidebar.all_sources')])
            it_all.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('source', ''))
            g_src.addChild(it_all)
            for name, cnt in sb_data.get('sources', []):
                it = QtWidgets.QTreeWidgetItem([f'{name} ({cnt})'])
                it.setData(0, QtCore.Qt.ItemDataRole.UserRole, ('source', name))
                g_src.addChild(it)
            self.sidebar.addTopLevelItems([g_st, g_kd, g_src])
            self.sidebar.expandAll()

        mesh = snap.get('mesh') or {}
        ident = (snap.get('identity') or {}).get('payload', {})
        self.txt_general.setPlainText(json.dumps({
            'version': ident.get('version'),
            'locale': self.locale,
            'publisher': ident.get('publisher_identity'),
            'ziokt_instance': (snap.get('ziokt_instance') or {}).get('subsystems'),
            'platform': snap.get('platform'),
            'mesh': mesh,
            'newsgroups': [g['name'] for g in ((snap.get('news_groups') or {}).get('groups') or [])],
            'preservation': snap.get('preservation'),
        }, indent=2, ensure_ascii=False))

        # Populate Newsgroups list on initial snapshot
        ng_data = snap.get('news_groups') or {}
        if ng_data.get('groups') and self.news_groups_list.count() == 0:
            self._populate_news_groups(ng_data['groups'])

        priv = snap.get('privacy') or {}
        if priv:
            rt = priv.get('route') or {}
            pr = priv.get('probe') or {}
            rl = priv.get('multihop_relay') or {}
            self.lbl_priv.setText(
                f"{rt.get('transport')} ({rt.get('reason')}) · Tor:{pr.get('tor_socks_ready')} · I2P:{pr.get('i2p_sam_ready') or pr.get('i2p_http_ready')} · Blocked:{rt.get('blocked')}"
            )
            self.lbl_relay.setText(
                f"{'ONLINE' if rl.get('running') else 'OFFLINE'} · {rl.get('announce_host', '')}:{rl.get('port', 0)} · Peers:{rl.get('discovered_relays', 0)} dir / {rl.get('joined_peer_cards', 0)} cards · Key:{(rl.get('public_key') or '')[:16]}…"
            )
            cfg = priv.get('config') or {}
            if cfg and not getattr(self, '_priv_loaded', False):
                self._priv_loaded = True
                idx = self.cb_priv_mode.findData(cfg.get('mode', 'ziokt_multihop'))
                if idx >= 0:
                    self.cb_priv_mode.setCurrentIndex(idx)
                self.sp_tor_port.setValue(int(cfg.get('tor_socks_port', 9050)))
                self.sp_i2p_port.setValue(int(cfg.get('i2p_sam_port', 7656)))
                self.sp_socks_port.setValue(int(cfg.get('socks5_port', 0)))
                self.chk_clear_fb.setChecked(bool(cfg.get('allow_clearnet_fallback')))
                self.chk_anon_bt.setChecked(bool(cfg.get('force_anonymous_bt', True)))
                self.chk_multihop_relay.setChecked(bool(cfg.get('multihop_participate_as_relay', True)))

        self.txt_tasks.setPlainText(json.dumps(snap.get('contribution') or {'online': False}, indent=2, ensure_ascii=False))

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

        el = snap.get('elephant') or {}
        if el:
            self.lbl_el.setText(
                f"Enabled: {el.get('enabled')} · RS({el.get('rs_data_shards', 4)}+{el.get('rs_parity_shards', 2)}) stripes={el.get('stripe_count', 0)} shards={el.get('shard_count', 0)} · {gc.format_bytes(el.get('used_bytes'))}/{gc.format_bytes(el.get('effective_budget_bytes'))}"
            )
            if not getattr(self, '_el_loaded', False):
                self._el_loaded = True
                self.chk_el.setChecked(bool(el.get('enabled')))
                self.sp_el_gb.setValue(int(round(int(el.get('budget_bytes', 0)) / 1073741824)))
                self.sp_el_min.setValue(int(round(int(el.get('min_free_bytes', 1572864000)) / 1048576)))

        self.txt_chain.setPlainText(json.dumps({
            'governance': snap.get('governance'),
            'chain_status': snap.get('chain_status'),
            'explorer_summary': snap.get('explorer_summary'),
            'recent_catalogs': (snap.get('explorer_catalogs') or {}).get('catalogs', [])[:10],
            'attestations': snap.get('attestations'),
        }, indent=2, ensure_ascii=False))

    # ---- Multi-Format Reader Actions ----

    def action_refresh_reader_books(self):
        if not self._ensure_key():
            return
        res = self.client.library_books(locale=self.locale)
        self.reader_books = res.get('books', [])
        self.reader_books_table.setRowCount(len(self.reader_books))
        for i, b in enumerate(self.reader_books):
            pct = f"{b.get('progress', {}).get('percent', 0)}%"
            for c, val in enumerate([b.get('display_title') or b['title'], b.get('format_label', ''), pct]):
                self.reader_books_table.setItem(i, c, QtWidgets.QTableWidgetItem(str(val)))

    def _on_reader_book_clicked(self, row, _col):
        if 0 <= row < len(self.reader_books):
            self.open_reader_book(self.reader_books[row]['id'])

    def open_reader_book(self, book_id: str, chapter=None):
        if not self._ensure_key():
            return
        m = self.client.reader_manifest(book_id)
        self.cur_manifest = m
        self.lbl_reader_title.setText(f"[{m.get('format_label')}] {m.get('title')}")
        self.cb_chapter.clear()
        for ch in m.get('chapters', []):
            self.cb_chapter.addItem(ch.get('title') or f"#{ch['index'] + 1}", ch['index'])
        target = int(chapter) if chapter is not None else int((m.get('progress') or {}).get('chapter', 0))
        self.load_reader_chapter(min(max(0, target), max(0, m.get('chapter_count', 1) - 1)))

    def load_reader_chapter(self, chapter_idx: int):
        if not self.cur_manifest:
            return
        total = max(1, int(self.cur_manifest.get('chapter_count', 1)))
        chapter_idx = max(0, min(int(chapter_idx), total - 1))
        ch = self.client.reader_chapter(self.cur_manifest['book_id'], chapter=chapter_idx)
        self.cur_chapter = ch['chapter']
        self.cb_chapter.setCurrentIndex(self.cur_chapter)
        self.btn_ch_prev.setEnabled(self.cur_chapter > 0)
        self.btn_ch_next.setEnabled(self.cur_chapter < total - 1)

        if ch.get('image_base64'):
            pix = QtGui.QPixmap()
            pix.loadFromData(base64.b64decode(ch['image_base64']))
            if not pix.isNull():
                scaled = pix.scaledToWidth(min(620, max(280, pix.width())), QtCore.Qt.TransformationMode.SmoothTransformation)
                self.reader_image_lbl.setPixmap(scaled)
                self.reader_image_scroll.show()
            else:
                self.reader_image_scroll.hide()
        else:
            self.reader_image_lbl.clear()
            self.reader_image_scroll.hide()

        self.reader_text.setPlainText(ch.get('text', ''))
        self.client.reader_save_progress(self.cur_manifest['book_id'], chapter=self.cur_chapter, total_chapters=total)
        ann = self.client.reader_annotations(self.cur_manifest['book_id'])
        lines = [f"★ Bookmarks ({len(ann.get('bookmarks', []))}):"]
        for bm in ann.get('bookmarks', []):
            lines.append(f"  - [#{bm.get('anchor', {}).get('chapter', 0) + 1}] {bm.get('label')}")
        lines.append(f"\n✎ Notes ({len(ann.get('notes', []))}):")
        for nt in ann.get('notes', []):
            lines.append(f"  - [#{nt.get('anchor', {}).get('chapter', 0) + 1}] {nt.get('text')}")
        self.reader_annotations.setPlainText('\n'.join(lines))

    def _zoom_reader(self, delta: int):
        self.reader_font_pt = max(9, min(26, self.reader_font_pt + delta))
        f = self.reader_text.font()
        f.setPointSize(self.reader_font_pt)
        self.reader_text.setFont(f)

    def action_add_bookmark(self):
        if not self.cur_manifest or not self._ensure_key():
            return
        lbl, ok = QtWidgets.QInputDialog.getText(self, self._tr('btn.add_bookmark'), 'Label:', text=f'Chapter {self.cur_chapter + 1}')
        if ok:
            self.client.reader_save_bookmark(self.cur_manifest['book_id'], chapter=self.cur_chapter, label=lbl.strip())
            self.load_reader_chapter(self.cur_chapter)

    def action_add_note(self):
        if not self.cur_manifest or not self._ensure_key():
            return
        txt, ok = QtWidgets.QInputDialog.getMultiLineText(self, self._tr('btn.add_note'), 'Encrypted Note:')
        if ok and txt.strip():
            self.client.reader_save_note(self.cur_manifest['book_id'], txt.strip(), chapter=self.cur_chapter)
            self.load_reader_chapter(self.cur_chapter)

    def action_create_collection(self):
        if not self._ensure_key():
            return
        name, ok = QtWidgets.QInputDialog.getText(self, self._tr('btn.new_collection'), 'Collection Name:')
        if ok and name.strip():
            col = self.client.reader_collection_manage('create', name=name.strip())
            if self.cur_manifest:
                self.client.reader_collection_manage('add', collection_id=col['id'], book_id=self.cur_manifest['book_id'])
            self.action_refresh_reader_books()

    def action_open_selected_in_reader(self):
        row = self.books_table.currentRow()
        if row < 0:
            return
        bid = self.books_table.item(row, 3).text()
        self.tabs.setCurrentIndex(self.tab_idx_reader)
        self.action_refresh_reader_books()
        self.open_reader_book(bid)

    # ---- Ziokt Netnews & RSS/Atom Actions ----

    def _populate_news_groups(self, groups):
        self.news_groups_list.clear()
        for g in groups:
            it = QtWidgets.QListWidgetItem(f"{g['name']} ({g.get('unread', 0)}/{g.get('count', 0)})")
            it.setData(QtCore.Qt.ItemDataRole.UserRole, g['name'])
            self.news_groups_list.addItem(it)

    def action_refresh_news(self):
        d = self.client.news_groups()
        self._populate_news_groups(d.get('groups', []))
        self.load_news_group(self.cur_news_group)

    def _on_news_group_clicked(self, item):
        gname = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if gname:
            self.load_news_group(gname)

    def load_news_group(self, group_name: str):
        self.cur_news_group = group_name
        self.lbl_news_group.setText(group_name)
        d = self.client.news_articles(group_name)
        self.cur_news_articles = d.get('articles', [])
        self.news_articles_list.clear()
        for a in self.cur_news_articles:
            prefix = ('  ' * int(a.get('depth', 0))) + ('● ' if not a.get('is_read') else '') + ('↳ ' if a.get('depth') else '')
            it = QtWidgets.QListWidgetItem(f"{prefix}{a['subject']} — {a['from']}")
            it.setData(QtCore.Qt.ItemDataRole.UserRole, a['id'])
            self.news_articles_list.addItem(it)
        if self.cur_news_articles:
            self.open_news_article(self.cur_news_articles[0]['id'])

    def _on_news_article_clicked(self, item):
        mid = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if mid and mid.startswith('<'):
            self.open_news_article(mid)

    def open_news_article(self, message_id: str):
        art = self.client.news_article(message_id, mark_read=True)
        self.cur_news_article = art
        header = f"Subject: {art['subject']}\nFrom: {art['from']}\nDate: {art['date']}\nNewsgroups: {', '.join(art.get('newsgroups', []))}\nMessage-ID: {art['message_id']}\n" + ('-' * 60) + '\n'
        self.news_article_view.setPlainText(header + art.get('body', ''))

    def action_post_news(self, reply: bool = False):
        if not self._ensure_key():
            return
        body = self.news_body_edit.text().strip()
        if not body:
            return
        refs = []
        subj = self.news_subj_edit.text().strip()
        if reply and self.cur_news_article:
            refs = list(self.cur_news_article.get('references') or []) + [self.cur_news_article['message_id']]
            if not subj:
                orig = self.cur_news_article['subject']
                subj = orig if orig.lower().startswith('re:') else 'Re: ' + orig
        if not subj:
            subj = f'Discussion in {self.cur_news_group}'
        art = self.client.news_post([self.cur_news_group], subj, body, references=refs)
        self.news_subj_edit.clear()
        self.news_body_edit.clear()
        self.action_refresh_news()
        self.open_news_article(art['id'])

    def action_new_group(self):
        if not self._ensure_key():
            return
        name, ok = QtWidgets.QInputDialog.getText(self, self._tr('btn.new_group'), 'Hierarchical name (e.g. saveanna.comics):')
        if ok and name.strip():
            self.client.news_create_group(name.strip())
            self.cur_news_group = name.strip().lower()
            self.action_refresh_news()

    def action_preview_feeds(self):
        feed = self.client.feeds_local_json('all')
        self.lbl_news_group.setText(feed.get('title', 'Atom/JSON Feed'))
        self.news_articles_list.clear()
        lines = []
        for it in feed.get('items', []):
            self.news_articles_list.addItem(it.get('title', ''))
            lines.append(f"• {it.get('title')} ({it.get('date_published', '')})\n  {it.get('content_text', '')[:300]}\n")
        self.news_article_view.setPlainText('\n'.join(lines) or 'No feed items.')

    def action_subscribe_rss(self):
        if not self._ensure_key():
            return
        url, ok = QtWidgets.QInputDialog.getText(self, self._tr('btn.subscribe'), 'RSS / Atom URL:', text=self.client.base_url + '/feeds/all.atom')
        if ok and url.strip():
            sub = self.client.feeds_subscribe(url.strip())
            pulled = self.client.feeds_pull(sub['id'])
            self.lbl_news_group.setText(f"{pulled.get('title')} ({pulled.get('format')})")
            self.news_article_view.setPlainText(json.dumps(pulled.get('items', [])[:10], indent=2, ensure_ascii=False))

    # ---- Existing Core Actions ----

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
        dlabels = i18n.danger_labels(self.locale)
        meta_lbl = self._tr('sidebar.metadata')
        cont_lbl = self._tr('sidebar.content')
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            lv = int(r.get('level', 0))
            prev = r.get('prev_seeders')
            delta = '—' if prev is None else f'{int(r.get("seeders", 0)) - int(prev):+d}'
            vals = [
                r.get('name', ''),
                r.get('source', ''),
                dlabels[lv] if 0 <= lv <= 3 else '',
                str(r.get('seeders', 0)),
                delta,
                f"{float(r.get('size_gb', 0)):.2f}",
                meta_lbl if r.get('is_metadata') else cont_lbl,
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
        val, ok = QtWidgets.QInputDialog.getText(self, self._tr('btn.set_key'), 'admin.key:', QtWidgets.QLineEdit.EchoMode.Password)
        if ok and val.strip():
            self.client.admin_key = val.strip()

    def action_save_policy(self):
        if not self._ensure_key(): return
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
            QtWidgets.QMessageBox.information(self, 'OK', 'BT policy saved.')
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_save_privacy(self):
        if not self._ensure_key(): return
        try:
            self.client.save_privacy({
                'mode': self.cb_priv_mode.currentData() or 'ziokt_multihop',
                'tor_socks_port': self.sp_tor_port.value(),
                'i2p_sam_port': self.sp_i2p_port.value(),
                'socks5_port': self.sp_socks_port.value(),
                'allow_clearnet_fallback': self.chk_clear_fb.isChecked(),
                'force_anonymous_bt': self.chk_anon_bt.isChecked(),
                'multihop_participate_as_relay': self.chk_multihop_relay.isChecked(),
            })
            QtWidgets.QMessageBox.information(self, 'OK', 'Privacy policy updated.')
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_repair_erasure(self):
        if not self._ensure_key(): return
        try:
            r = self.client.elephant_erasure({'op': 'repair_all', 'repair': True})
            QtWidgets.QMessageBox.information(self, 'RS(4+2)', json.dumps(r, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_encode_book_rs(self):
        if not self._ensure_key(): return
        row = self.books_table.currentRow()
        if row < 0: return
        bid = self.books_table.item(row, 3).text()
        try:
            r = self.client.elephant_erasure({'op': 'encode_book', 'book_id': bid})
            QtWidgets.QMessageBox.information(self, 'RS(4+2)', f"RS({r['k']}+{r['m']}) stripes={r['stripe_count']}")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_migrate_dir(self, op, title):
        if not self._ensure_key(): return
        folder = QtWidgets.QFileDialog.getExistingDirectory(self, title)
        if not folder: return
        try:
            res = self.client.migrate(op, path=folder, encode_rs=True)
            self.txt_migrate.setPlainText(json.dumps(res, indent=2, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_import_bagit(self):
        if not self._ensure_key(): return
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, 'RFC 8493 BagIt ZIP', '', 'ZIP (*.zip)')
        if not path: return
        try:
            res = self.client.migrate('bagit_import', path=path, encode_rs=True)
            self.txt_migrate.setPlainText(json.dumps(res, indent=2, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_export_bundle(self):
        if not self._ensure_key(): return
        dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, 'Export Bundle', 'zhicang-migration.zcmigrate.zip', 'ZIP (*.zip)')
        if not dest: return
        try:
            n = self.client.export_instance_bundle(dest)
            self.txt_migrate.setPlainText(f'Exported: {dest} ({gc.format_bytes(n)})')
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_export_calibre(self):
        if not self._ensure_key(): return
        dest = QtWidgets.QFileDialog.getExistingDirectory(self, 'Export Calibre')
        if not dest: return
        try:
            res = self.client.migrate('export_calibre', dest_dir=dest)
            self.txt_migrate.setPlainText(json.dumps(res, indent=2, ensure_ascii=False))
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_anchor_catalog(self):
        if not self._ensure_key(): return
        try:
            res = self.client.anchor_catalog()
            QtWidgets.QMessageBox.information(self, 'SaveAnna', f"Anchored height #{res['height']} · TX {res['tx_hash'][:16]}…")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_propose_publisher(self):
        if not self._ensure_key(): return
        pk, ok = QtWidgets.QInputDialog.getText(self, 'Propose Publisher', 'Ed25519 pubkey (blank = local instance):')
        if not ok: return
        target = pk.strip() or (self.last_snap.get('governance') or {}).get('local_instance_pubkey', '')
        if not target: return
        try:
            res = self.client.governance_action({'op': 'propose', 'action': 'add_publisher', 'target_key': target, 'label': 'community-gui'})
            QtWidgets.QMessageBox.information(self, 'Governance', f"Proposal {res['proposal_id']}: {res['status']}")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_save_elephant(self):
        if not self._ensure_key(): return
        try:
            self.client.save_elephant({
                'enabled': self.chk_el.isChecked(),
                'budget_bytes': self.sp_el_gb.value() * 1073741824,
                'min_free_bytes': self.sp_el_min.value() * 1048576,
            })
            QtWidgets.QMessageBox.information(self, 'OK', 'Elephant quota updated.')
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_load_books(self):
        if not self._ensure_key(): return
        try:
            st = self.client.admin_state()
            books = st.get('books', [])
            self.books_table.setRowCount(len(books))
            for i, b in enumerate(books):
                for c, v in enumerate([b['title'], gc.format_bytes(b['size']), b['status'], b['id']]):
                    self.books_table.setItem(i, c, QtWidgets.QTableWidgetItem(v))
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_upload(self):
        if not self._ensure_key(): return
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, self._tr('btn.import'))
        if not path: return
        title, ok = QtWidgets.QInputDialog.getText(self, 'Title', 'Title:', text=Path(path).name)
        if not ok or not title.strip(): return
        lic, ok = QtWidgets.QInputDialog.getText(self, 'License', 'License:', text='CC0-1.0')
        if not ok: return
        try:
            up = self.client.upload_book(path, title.strip(), lic.strip() or 'Authorized', 'Local Qt6 GUI')
            self.action_load_books()
            self.action_refresh_reader_books()
            self.open_reader_book(up['id'])
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_scrub(self):
        if not self._ensure_key(): return
        try:
            r = self.client.run_scrub(repair=True)
            QtWidgets.QMessageBox.information(self, 'Scrub', f"OK: {r['ok']} · Repaired: {r['repaired']} · Damaged: {r['damaged']}")
            self.refresh_all()
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_export_bagit(self):
        if not self._ensure_key(): return
        row = self.books_table.currentRow()
        if row < 0: return
        book_id = self.books_table.item(row, 3).text()
        dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, 'RFC 8493 BagIt ZIP', f'zhicang-bag-{book_id[:16]}.zip', 'ZIP (*.zip)')
        if not dest: return
        try:
            n = self.client.export_bagit(book_id, dest)
            QtWidgets.QMessageBox.information(self, 'BagIt', f'Exported ({gc.format_bytes(n)}).')
        except Exception as e:
            QtWidgets.QMessageBox.warning(self, 'Error', str(e))

    def action_export_csv(self):
        if not self.current_rows: return
        dest, _ = QtWidgets.QFileDialog.getSaveFileName(self, 'Export CSV', 'zhicang-export.csv', 'CSV (*.csv)')
        if dest:
            n = gc.export_csv(self.current_rows, dest)
            QtWidgets.QMessageBox.information(self, 'CSV', f'Exported {n} rows.')


def run(client: gc.ZhicangClient):
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    app.setStyle('Fusion')
    win = ZhicangQtWindow(client)
    win.show()
    return app.exec()
