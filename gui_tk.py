"""Zero-dependency native tkinter/ttk desktop client (Win/macOS/BSD/Linux, v1.4.1)."""
import json
import queue
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import gui_core as gc
import i18n


class ZhicangTkApp(tk.Tk):
    def __init__(self, client: gc.ZhicangClient):
        super().__init__()
        self.client = client
        self.locale = i18n.load_locale()
        self.remote_i18n = {}
        self.filter_level = 'all'
        self.filter_kind = 'all'
        self.filter_source = ''
        self.current_rows = []
        self._pol_loaded = False
        self._el_loaded = False
        self._ui_queue = queue.Queue()
        self.reader_books = []
        self.cur_manifest = None
        self.cur_chapter = 0
        self._tk_photo = None
        self.cur_news_group = 'saveanna.general'
        self.cur_news_articles = []
        self.cur_news_article = None

        self.geometry('1260x820')
        style = ttk.Style(self)
        for theme in ('vista', 'aqua', 'clam', 'default'):
            if theme in style.theme_names():
                style.theme_use(theme)
                break

        self._build_toolbar()
        self._build_body()
        self._build_statusbar()
        self.apply_locale()
        self.refresh_all()
        self.run_search()
        self.after(50, self._drain_queue)
        self.after(8000, self._tick)

    def _tr(self, key: str) -> str:
        return self.remote_i18n.get(key) or i18n.t(key, self.locale)

    def _build_toolbar(self):
        tb = ttk.Frame(self, padding=4)
        tb.pack(fill='x')
        self.tb_btns = {}
        for key, cmd in [
            ('btn.refresh', self.refresh_all),
            ('btn.import', self.action_upload),
            ('btn.scrub', self.action_scrub),
            ('btn.export_csv', self.action_export_csv),
            ('nav.library', lambda: webbrowser.open(self.client.base_url + '/library')),
            ('nav.explorer', lambda: webbrowser.open(self.client.base_url + '/explorer')),
            ('nav.opds', lambda: webbrowser.open(self.client.base_url + '/opds')),
            ('btn.set_key', self.action_set_key),
        ]:
            btn = ttk.Button(tb, text=self._tr(key), command=cmd)
            btn.pack(side='left', padx=3)
            self.tb_btns[key] = btn

        self.lang_var = tk.StringVar(value=self.locale)
        self.lang_cb = ttk.Combobox(tb, textvariable=self.lang_var, values=list(i18n.SUPPORTED_LOCALES), width=8, state='readonly')
        self.lang_cb.pack(side='right', padx=4)
        self.lang_cb.bind('<<ComboboxSelected>>', self._on_lang_changed)

    def _build_body(self):
        hpane = ttk.Panedwindow(self, orient='horizontal')
        hpane.pack(fill='both', expand=True)

        side_f = ttk.Frame(hpane, width=235)
        self.sidebar = ttk.Treeview(side_f, show='tree')
        self.sidebar.pack(fill='both', expand=True)
        self.sidebar.bind('<<TreeviewSelect>>', self._on_sidebar_select)
        hpane.add(side_f, weight=1)

        vpane = ttk.Panedwindow(hpane, orient='vertical')
        hpane.add(vpane, weight=4)

        top = ttk.Frame(vpane, padding=4)
        bar = ttk.Frame(top)
        bar.pack(fill='x', pady=(0, 4))
        self.q_var = tk.StringVar()
        ent = ttk.Entry(bar, textvariable=self.q_var)
        ent.pack(side='left', fill='x', expand=True, padx=(0, 6))
        ent.bind('<Return>', lambda _e: self.run_search())

        self.cap_var = tk.StringVar(value='')
        cap_cb = ttk.Combobox(bar, textvariable=self.cap_var, values=['', '10', '50', '200'], width=8, state='readonly')
        cap_cb.pack(side='left', padx=3)
        cap_cb.bind('<<ComboboxSelected>>', lambda _e: self.run_search())

        self.sort_var = tk.StringVar(value='seeders_asc')
        sort_cb = ttk.Combobox(bar, textvariable=self.sort_var, values=['seeders_asc', 'relevance', 'size_asc', 'size_desc', 'seeders_desc'], width=14, state='readonly')
        sort_cb.pack(side='left', padx=3)
        sort_cb.bind('<<ComboboxSelected>>', lambda _e: self.run_search())
        self.btn_search = ttk.Button(bar, text=self._tr('btn.search'), command=self.run_search)
        self.btn_search.pack(side='left', padx=3)

        cols = ('name', 'source', 'status', 'seeders', 'delta', 'size', 'kind')
        self.table = ttk.Treeview(top, columns=cols, show='headings')
        for c, w in [('name', 420), ('source', 120), ('status', 75), ('seeders', 70), ('delta', 70), ('size', 85), ('kind', 75)]:
            self.table.column(c, width=w, anchor='w' if c in ('name', 'source') else 'center')
        self.table.pack(fill='both', expand=True)
        vpane.add(top, weight=2)

        # Bottom 10-tab Notebook (symmetric with Qt6 & Web /desktop)
        nb = ttk.Notebook(vpane)
        self.nb = nb
        self.tab_keys = []

        self.txt_general = tk.Text(nb, height=10)
        self._add_tab(self.txt_general, 'tab.general')

        # Tab 1: Ziokt Library Multi-Format Reader
        self.tab_idx_reader = self._build_reader_tab()

        # Tab 2: Ziokt Netnews & RSS/Atom
        self.tab_idx_news = self._build_news_tab()

        self.txt_tasks = tk.Text(nb, height=10)
        self._add_tab(self.txt_tasks, 'tab.tasks')

        prf = ttk.Frame(nb, padding=8)
        self.priv_lbl = ttk.Label(prf, text='...')
        self.priv_lbl.grid(row=0, column=0, columnspan=4, sticky='w', pady=2)
        self.relay_lbl = ttk.Label(prf, text='Community Relay: ...')
        self.relay_lbl.grid(row=1, column=0, columnspan=4, sticky='w', pady=2)
        self.priv_mode = tk.StringVar(value='ziokt_multihop')
        self.priv_clear_fb = tk.BooleanVar(value=False)
        self.priv_relay = tk.BooleanVar(value=True)
        ttk.Label(prf, text='Mode').grid(row=2, column=0, sticky='w', padx=4)
        ttk.Combobox(prf, textvariable=self.priv_mode, values=['ziokt_multihop', 'auto_onion', 'tor_strict', 'i2p_strict', 'socks5', 'clearnet_opt_in'], width=18, state='readonly').grid(row=2, column=1, sticky='w', padx=4)
        ttk.Checkbutton(prf, text='Participate as Multi-Hop Relay', variable=self.priv_relay).grid(row=2, column=2, sticky='w', padx=4)
        ttk.Checkbutton(prf, text='Allow clearnet fallback', variable=self.priv_clear_fb).grid(row=3, column=0, columnspan=2, sticky='w', padx=4)
        ttk.Button(prf, text='Save Privacy', command=self.action_save_privacy).grid(row=3, column=2, padx=6)
        self.tab_idx_privacy = self._add_tab(prf, 'tab.privacy')

        pf = ttk.Frame(nb, padding=8)
        self.pol_vars = {k: tk.StringVar(value='0') for k in ('upload_limit_kib', 'download_limit_kib', 'connections_limit', 'active_downloads', 'active_seeds', 'stall_retry_seconds')}
        self.pol_bools = {k: tk.BooleanVar(value=False) for k in ('enable_upnp', 'enable_natpmp', 'enable_lsd')}
        for idx, (k, lbl) in enumerate([
            ('upload_limit_kib', 'Upload KiB/s'), ('download_limit_kib', 'Download KiB/s'),
            ('connections_limit', 'Max Conns'), ('active_downloads', 'Active Down'),
            ('active_seeds', 'Active Seeds'), ('stall_retry_seconds', 'Stall Retry(s)'),
        ]):
            ttk.Label(pf, text=lbl).grid(row=idx // 2, column=(idx % 2) * 2, sticky='w', padx=4, pady=2)
            ttk.Entry(pf, textvariable=self.pol_vars[k], width=12).grid(row=idx // 2, column=(idx % 2) * 2 + 1, sticky='w', padx=4, pady=2)
        ttk.Checkbutton(pf, text='UPnP', variable=self.pol_bools['enable_upnp']).grid(row=3, column=0, sticky='w', padx=4)
        ttk.Checkbutton(pf, text='NAT-PMP', variable=self.pol_bools['enable_natpmp']).grid(row=3, column=1, sticky='w', padx=4)
        ttk.Checkbutton(pf, text='LSD', variable=self.pol_bools['enable_lsd']).grid(row=3, column=2, sticky='w', padx=4)
        ttk.Button(pf, text='Save Policy', command=self.action_save_policy).grid(row=3, column=3, padx=6)
        self._add_tab(pf, 'tab.policy')

        ef = ttk.Frame(nb, padding=8)
        self.el_lbl = ttk.Label(ef, text='...')
        self.el_lbl.grid(row=0, column=0, columnspan=4, sticky='w', pady=4)
        self.el_en = tk.BooleanVar(value=True)
        self.el_gb = tk.StringVar(value='0')
        self.el_min = tk.StringVar(value='1500')
        ttk.Checkbutton(ef, text='Enable Elephant', variable=self.el_en).grid(row=1, column=0, sticky='w')
        ttk.Label(ef, text='Budget GiB').grid(row=1, column=1)
        ttk.Entry(ef, textvariable=self.el_gb, width=8).grid(row=1, column=2)
        ttk.Button(ef, text='Save Quota', command=self.action_save_elephant).grid(row=1, column=3, padx=6)
        ttk.Button(ef, text='RS(4+2) Self-Heal', command=self.action_repair_erasure).grid(row=1, column=4, padx=6)
        self._add_tab(ef, 'tab.elephant')

        mf = ttk.Frame(nb, padding=6)
        mb = ttk.Frame(mf); mb.pack(fill='x')
        ttk.Button(mb, text='Folder', command=lambda: self.action_migrate_dir('folder')).pack(side='left', padx=3)
        ttk.Button(mb, text='Calibre', command=lambda: self.action_migrate_dir('calibre')).pack(side='left', padx=3)
        ttk.Button(mb, text='Zotero', command=lambda: self.action_migrate_dir('zotero')).pack(side='left', padx=3)
        ttk.Button(mb, text='Export .zcmigrate.zip', command=self.action_export_bundle).pack(side='left', padx=3)
        self.txt_migrate = tk.Text(mf, height=7)
        self.txt_migrate.pack(fill='both', expand=True)
        self._add_tab(mf, 'tab.migrate')

        af = ttk.Frame(nb, padding=6)
        ab = ttk.Frame(af); ab.pack(fill='x')
        ttk.Button(ab, text='Load Books', command=self.action_load_books).pack(side='left', padx=3)
        ttk.Button(ab, text='Export BagIt (RFC 8493)', command=self.action_export_bagit).pack(side='left', padx=3)
        self.books_tv = ttk.Treeview(af, columns=('title', 'size', 'status', 'id'), show='headings', height=6)
        for c, h in [('title', 'Title'), ('size', 'Size'), ('status', 'Status'), ('id', 'SHA-256')]:
            self.books_tv.heading(c, text=h)
        self.books_tv.pack(fill='both', expand=True)
        self.tab_idx_archive = self._add_tab(af, 'tab.archive')

        self.txt_chain = tk.Text(nb, height=10)
        self._add_tab(self.txt_chain, 'tab.chain')

        vpane.add(nb, weight=2)

    def _add_tab(self, widget, key: str) -> int:
        idx = len(self.tab_keys)
        self.nb.add(widget, text=self._tr(key))
        self.tab_keys.append((idx, key))
        return idx

    def _build_reader_tab(self) -> int:
        rf = ttk.Panedwindow(self.nb, orient='horizontal')
        left = ttk.Frame(rf, padding=4)
        lb = ttk.Frame(left); lb.pack(fill='x', pady=(0, 3))
        ttk.Button(lb, text='↻ Shelf', command=self.action_refresh_reader_books).pack(side='left', padx=2)
        self.reader_books_tv = ttk.Treeview(left, columns=('title', 'fmt', 'prog'), show='headings', height=7)
        self.reader_books_tv.heading('title', text='Title'); self.reader_books_tv.column('title', width=160)
        self.reader_books_tv.heading('fmt', text='Format'); self.reader_books_tv.column('fmt', width=70)
        self.reader_books_tv.heading('prog', text='%'); self.reader_books_tv.column('prog', width=50)
        self.reader_books_tv.pack(fill='both', expand=True)
        self.reader_books_tv.bind('<<TreeviewSelect>>', self._on_reader_book_select)
        rf.add(left, weight=1)

        right = ttk.Frame(rf, padding=4)
        rb = ttk.Frame(right); rb.pack(fill='x', pady=(0, 3))
        self.reader_title_lbl = ttk.Label(rb, text=self._tr('reader.empty'))
        self.reader_title_lbl.pack(side='left', padx=4)
        ttk.Button(rb, text='←', width=3, command=lambda: self.load_reader_chapter(self.cur_chapter - 1)).pack(side='left', padx=2)
        self.reader_ch_var = tk.StringVar()
        self.reader_ch_cb = ttk.Combobox(rb, textvariable=self.reader_ch_var, width=22, state='readonly')
        self.reader_ch_cb.pack(side='left', padx=2)
        self.reader_ch_cb.bind('<<ComboboxSelected>>', lambda _e: self.load_reader_chapter(self.reader_ch_cb.current()))
        ttk.Button(rb, text='→', width=3, command=lambda: self.load_reader_chapter(self.cur_chapter + 1)).pack(side='left', padx=2)
        ttk.Button(rb, text='★ Bookmark', command=self.action_add_bookmark).pack(side='left', padx=2)
        ttk.Button(rb, text='✎ Note', command=self.action_add_note).pack(side='left', padx=2)

        body = ttk.Frame(right); body.pack(fill='both', expand=True)
        self.reader_img_lbl = ttk.Label(body)
        self.reader_txt = tk.Text(body, height=8, wrap='word')
        self.reader_txt.pack(side='left', fill='both', expand=True)
        rf.add(right, weight=3)
        return self._add_tab(rf, 'tab.reader')

    def _build_news_tab(self) -> int:
        nf = ttk.Panedwindow(self.nb, orient='horizontal')
        p1 = ttk.Frame(nf, padding=4)
        b1 = ttk.Frame(p1); b1.pack(fill='x')
        ttk.Button(b1, text='↻ Groups', command=self.action_refresh_news).pack(side='left', padx=2)
        ttk.Button(b1, text='Atom/RSS', command=self.action_preview_feeds).pack(side='left', padx=2)
        self.news_groups_lb = tk.Listbox(p1, height=7, exportselection=False)
        self.news_groups_lb.pack(fill='both', expand=True, pady=2)
        self.news_groups_lb.bind('<<ListboxSelect>>', self._on_news_group_select)
        nf.add(p1, weight=1)

        p2 = ttk.Frame(nf, padding=4)
        b2 = ttk.Frame(p2); b2.pack(fill='x')
        ttk.Button(b2, text='+ Post', command=lambda: self.action_post_news(False)).pack(side='left', padx=2)
        ttk.Button(b2, text='↳ Reply', command=lambda: self.action_post_news(True)).pack(side='left', padx=2)
        self.news_arts_lb = tk.Listbox(p2, height=7, exportselection=False)
        self.news_arts_lb.pack(fill='both', expand=True, pady=2)
        self.news_arts_lb.bind('<<ListboxSelect>>', self._on_news_art_select)
        nf.add(p2, weight=2)

        p3 = ttk.Frame(nf, padding=4)
        self.news_body_txt = tk.Text(p3, height=8, wrap='word')
        self.news_body_txt.pack(fill='both', expand=True)
        nf.add(p3, weight=3)
        return self._add_tab(nf, 'tab.news')

    def _build_statusbar(self):
        sb = ttk.Frame(self, padding=(6, 3))
        sb.pack(fill='x', side='bottom')
        self.sb1 = ttk.Label(sb, text='...')
        self.sb2 = ttk.Label(sb, text='')
        self.sb3 = ttk.Label(sb, text='')
        self.sb1.pack(side='left', padx=6)
        self.sb2.pack(side='left', padx=12)
        self.sb3.pack(side='right', padx=6)

    def _on_lang_changed(self, _e=None):
        self.locale = self.lang_var.get() or i18n.DEFAULT_LOCALE
        try:
            self.remote_i18n = (self.client.i18n_bundle(self.locale) or {}).get('messages', {})
        except Exception:
            self.remote_i18n = {}
        self.apply_locale()
        self.sidebar.delete(*self.sidebar.get_children())
        self.refresh_all()
        self.run_search()

    def apply_locale(self):
        self.title(f"{self._tr('app.desktop_title')} (Tk · {self.locale})")
        for key, btn in self.tb_btns.items():
            btn.config(text=self._tr(key))
        self.btn_search.config(text=self._tr('btn.search'))
        for c, k in [
            ('name', 'col.name'), ('source', 'col.source'), ('status', 'col.status'),
            ('seeders', 'col.seeders'), ('delta', 'col.delta'), ('size', 'col.size_gb'), ('kind', 'col.kind'),
        ]:
            self.table.heading(c, text=self._tr(k))
        for idx, key in self.tab_keys:
            self.nb.tab(idx, text=self._tr(key))

    def _drain_queue(self):
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except tk.TclError:
                return
        try:
            self.after(50, self._drain_queue)
        except tk.TclError:
            pass

    def _tick(self):
        self.refresh_all()
        self.after(8000, self._tick)

    def refresh_all(self):
        loc = self.locale
        def _w():
            snap = self.client.snapshot()
            snap['_sidebar'] = self.client.catalog_sources(locale=loc)
            self._ui_queue.put(lambda s=snap: self._apply_snapshot(s))
        threading.Thread(target=_w, daemon=True).start()

    def _apply_snapshot(self, snap):
        ib = snap.get('i18n') or {}
        if ib.get('supported'):
            self.lang_cb.config(values=list(ib['supported']))
        c1, c2, c3 = gc.status_bar_summary(snap, locale=self.locale)
        self.sb1.config(text=c1); self.sb2.config(text=c2); self.sb3.config(text=c3)
        if not self.sidebar.get_children() and snap.get('_sidebar'):
            sbd = snap['_sidebar']
            self._node_map = {}
            p1 = self.sidebar.insert('', 'end', text=self._tr('sidebar.status'), open=True)
            for code, lbl, cnt in sbd.get('status', []):
                nid = self.sidebar.insert(p1, 'end', text=f'{lbl} ({cnt})')
                self._node_map[nid] = ('level', code)
            p2 = self.sidebar.insert('', 'end', text=self._tr('sidebar.type'), open=True)
            for code, lbl, cnt in sbd.get('kind', []):
                nid = self.sidebar.insert(p2, 'end', text=f'{lbl} ({cnt})')
                self._node_map[nid] = ('kind', code)
            p3 = self.sidebar.insert('', 'end', text=self._tr('sidebar.sources'), open=True)
            nid_all = self.sidebar.insert(p3, 'end', text=self._tr('sidebar.all_sources'))
            self._node_map[nid_all] = ('source', '')
            for name, cnt in sbd.get('sources', []):
                nid = self.sidebar.insert(p3, 'end', text=f'{name} ({cnt})')
                self._node_map[nid] = ('source', name)

        for widget, obj in [
            (self.txt_general, {'locale': self.locale, 'ziokt_instance': (snap.get('ziokt_instance') or {}).get('subsystems'), 'platform': snap.get('platform'), 'mesh': snap.get('mesh'), 'preservation': snap.get('preservation')}),
            (self.txt_tasks, snap.get('contribution') or {'online': False}),
            (self.txt_chain, {'governance': snap.get('governance'), 'chain_status': snap.get('chain_status'), 'explorer_summary': snap.get('explorer_summary'), 'catalogs': (snap.get('explorer_catalogs') or {}).get('catalogs', [])[:10], 'attestations': snap.get('attestations')}),
        ]:
            widget.delete('1.0', 'end')
            widget.insert('1.0', json.dumps(obj, indent=2, ensure_ascii=False))

        ng = (snap.get('news_groups') or {}).get('groups') or []
        if ng and self.news_groups_lb.size() == 0:
            self._news_group_names = [g['name'] for g in ng]
            for g in ng:
                self.news_groups_lb.insert('end', f"{g['name']} ({g.get('unread', 0)}/{g.get('count', 0)})")

        priv = snap.get('privacy') or {}
        if priv:
            rt = priv.get('route') or {}
            pr = priv.get('probe') or {}
            rl = priv.get('multihop_relay') or {}
            self.priv_lbl.config(text=f"{rt.get('transport')} ({rt.get('reason')}) · Tor:{pr.get('tor_socks_ready')} · I2P:{pr.get('i2p_sam_ready') or pr.get('i2p_http_ready')} · Blocked:{rt.get('blocked')}")
            self.relay_lbl.config(text=f"Community Relay: {'ONLINE' if rl.get('running') else 'OFFLINE'} :{rl.get('port', 0)} · Peers {rl.get('discovered_relays', 0)}/{rl.get('joined_peer_cards', 0)} · {(rl.get('public_key') or '')[:16]}…")
            if not getattr(self, '_priv_loaded', False) and priv.get('config'):
                self._priv_loaded = True
                self.priv_mode.set(priv['config'].get('mode', 'ziokt_multihop'))
                self.priv_clear_fb.set(bool(priv['config'].get('allow_clearnet_fallback')))
                self.priv_relay.set(bool(priv['config'].get('multihop_participate_as_relay', True)))

        pol = snap.get('bt_policy') or {}
        if pol and not self._pol_loaded:
            self._pol_loaded = True
            for k in self.pol_vars:
                self.pol_vars[k].set(str(pol.get(k, 0)))
            for k in self.pol_bools:
                self.pol_bools[k].set(bool(pol.get(k, False)))
        el = snap.get('elephant') or {}
        if el:
            self.el_lbl.config(text=f"Enabled: {el.get('enabled')} · {gc.format_bytes(el.get('used_bytes'))} / {gc.format_bytes(el.get('effective_budget_bytes'))} · Free {gc.format_bytes(el.get('free_bytes'))}")
            if not self._el_loaded:
                self._el_loaded = True
                self.el_en.set(bool(el.get('enabled')))
                self.el_gb.set(str(int(round(int(el.get('budget_bytes', 0)) / 1073741824))))
                self.el_min.set(str(int(round(int(el.get('min_free_bytes', 1572864000)) / 1048576))))

    # ---- Multi-Format Reader (Tk) ----

    def action_refresh_reader_books(self):
        if not self._ensure_key(): return
        res = self.client.library_books(locale=self.locale)
        self.reader_books = res.get('books', [])
        self.reader_books_tv.delete(*self.reader_books_tv.get_children())
        for b in self.reader_books:
            pct = f"{b.get('progress', {}).get('percent', 0)}%"
            self.reader_books_tv.insert('', 'end', iid=b['id'], values=(b.get('display_title') or b['title'], b.get('format_label', ''), pct))

    def _on_reader_book_select(self, _e=None):
        sel = self.reader_books_tv.selection()
        if sel:
            self.open_reader_book(sel[0])

    def open_reader_book(self, book_id: str, chapter=None):
        if not self._ensure_key(): return
        m = self.client.reader_manifest(book_id)
        self.cur_manifest = m
        self.reader_title_lbl.config(text=f"[{m.get('format_label')}] {m.get('title')[:36]}")
        titles = [ch.get('title') or f"#{ch['index'] + 1}" for ch in m.get('chapters', [])]
        self.reader_ch_cb.config(values=titles)
        target = int(chapter) if chapter is not None else int((m.get('progress') or {}).get('chapter', 0))
        self.load_reader_chapter(min(max(0, target), max(0, m.get('chapter_count', 1) - 1)))

    def load_reader_chapter(self, chapter_idx: int):
        if not self.cur_manifest: return
        total = max(1, int(self.cur_manifest.get('chapter_count', 1)))
        chapter_idx = max(0, min(int(chapter_idx), total - 1))
        ch = self.client.reader_chapter(self.cur_manifest['book_id'], chapter=chapter_idx)
        self.cur_chapter = ch['chapter']
        if self.reader_ch_cb['values']:
            self.reader_ch_cb.current(self.cur_chapter)
        self._tk_photo = None
        if ch.get('image_base64') and ch.get('mime') in ('image/png', 'image/gif'):
            try:
                self._tk_photo = tk.PhotoImage(data=ch['image_base64']).subsample(2, 2)
                self.reader_img_lbl.config(image=self._tk_photo)
                self.reader_img_lbl.pack(side='left', before=self.reader_txt, padx=4)
            except tk.TclError:
                self.reader_img_lbl.pack_forget()
        else:
            self.reader_img_lbl.pack_forget()
        ann = self.client.reader_annotations(self.cur_manifest['book_id'])
        summary = f"=== {ch.get('title', '')} ===\n{ch.get('text', '')}\n\n--- ★ Bookmarks ({len(ann.get('bookmarks', []))}) / ✎ Notes ({len(ann.get('notes', []))}) ---\n"
        for nt in ann.get('notes', []):
            summary += f"• {nt.get('text')}\n"
        self.reader_txt.delete('1.0', 'end')
        self.reader_txt.insert('1.0', summary)
        self.client.reader_save_progress(self.cur_manifest['book_id'], chapter=self.cur_chapter, total_chapters=total)

    def action_add_bookmark(self):
        if not self.cur_manifest or not self._ensure_key(): return
        lbl = simpledialog.askstring('Bookmark', 'Bookmark label:', initialvalue=f'Ch {self.cur_chapter + 1}', parent=self)
        if lbl is not None:
            self.client.reader_save_bookmark(self.cur_manifest['book_id'], chapter=self.cur_chapter, label=lbl)
            self.load_reader_chapter(self.cur_chapter)

    def action_add_note(self):
        if not self.cur_manifest or not self._ensure_key(): return
        txt = simpledialog.askstring('Encrypted Note', 'Reading note:', parent=self)
        if txt and txt.strip():
            self.client.reader_save_note(self.cur_manifest['book_id'], txt.strip(), chapter=self.cur_chapter)
            self.load_reader_chapter(self.cur_chapter)

    # ---- Ziokt Netnews & RSS/Atom (Tk) ----

    def action_refresh_news(self):
        d = self.client.news_groups()
        groups = d.get('groups', [])
        self._news_group_names = [g['name'] for g in groups]
        self.news_groups_lb.delete(0, 'end')
        for g in groups:
            self.news_groups_lb.insert('end', f"{g['name']} ({g.get('unread', 0)}/{g.get('count', 0)})")
        self.load_news_group(self.cur_news_group)

    def _on_news_group_select(self, _e=None):
        sel = self.news_groups_lb.curselection()
        names = getattr(self, '_news_group_names', [])
        if sel and sel[0] < len(names):
            self.load_news_group(names[sel[0]])

    def load_news_group(self, group_name: str):
        self.cur_news_group = group_name
        d = self.client.news_articles(group_name)
        self.cur_news_articles = d.get('articles', [])
        self.news_arts_lb.delete(0, 'end')
        for a in self.cur_news_articles:
            prefix = ('  ' * int(a.get('depth', 0))) + ('● ' if not a.get('is_read') else '')
            self.news_arts_lb.insert('end', f"{prefix}{a['subject']} ({a['from']})")
        if self.cur_news_articles:
            self.open_news_article(self.cur_news_articles[0]['id'])

    def _on_news_art_select(self, _e=None):
        sel = self.news_arts_lb.curselection()
        if sel and sel[0] < len(self.cur_news_articles):
            self.open_news_article(self.cur_news_articles[sel[0]]['id'])

    def open_news_article(self, message_id: str):
        art = self.client.news_article(message_id, mark_read=True)
        self.cur_news_article = art
        self.news_body_txt.delete('1.0', 'end')
        self.news_body_txt.insert('1.0', f"Subject: {art['subject']}\nFrom: {art['from']}\nDate: {art['date']}\nMessage-ID: {art['message_id']}\n\n{art.get('body', '')}")

    def action_post_news(self, reply: bool = False):
        if not self._ensure_key(): return
        default_subj = ''
        refs = []
        if reply and self.cur_news_article:
            orig = self.cur_news_article['subject']
            default_subj = orig if orig.lower().startswith('re:') else 'Re: ' + orig
            refs = list(self.cur_news_article.get('references') or []) + [self.cur_news_article['message_id']]
        subj = simpledialog.askstring('Subject', 'Subject:', initialvalue=default_subj, parent=self)
        if not subj: return
        body = simpledialog.askstring('Body', 'Message body:', parent=self)
        if not body: return
        art = self.client.news_post([self.cur_news_group], subj, body, references=refs)
        self.action_refresh_news()
        self.open_news_article(art['id'])

    def action_preview_feeds(self):
        feed = self.client.feeds_local_json('all')
        self.news_arts_lb.delete(0, 'end')
        lines = [f"=== {feed.get('title')} ==="]
        for it in feed.get('items', []):
            self.news_arts_lb.insert('end', it.get('title', ''))
            lines.append(f"• {it.get('title')} ({it.get('date_published', '')})\n  {it.get('content_text', '')[:240]}\n")
        self.news_body_txt.delete('1.0', 'end')
        self.news_body_txt.insert('1.0', '\n'.join(lines))

    # ---- Existing Core Actions ----

    def _on_sidebar_select(self, _e):
        sel = self.sidebar.selection()
        if not sel: return
        meta = getattr(self, '_node_map', {}).get(sel[0])
        if not meta: return
        k, v = meta
        if k == 'level': self.filter_level = v
        elif k == 'kind': self.filter_kind = v
        elif k == 'source': self.filter_source = v
        self.run_search()

    def run_search(self):
        q, sort, max_gb = self.q_var.get().strip(), self.sort_var.get(), self.cap_var.get()
        lv, kd, src = self.filter_level, self.filter_kind, self.filter_source
        def _w():
            try:
                res = self.client.search(query=q, source=src, level=lv, is_metadata=kd, max_gb=max_gb, sort=sort, limit=150)
            except Exception:
                res = {'results': []}
            rows = res.get('results', [])
            self._ui_queue.put(lambda r=rows: self._apply_rows(r))
        threading.Thread(target=_w, daemon=True).start()

    def _apply_rows(self, rows):
        self.current_rows = rows
        dlabels = i18n.danger_labels(self.locale)
        meta_lbl = self._tr('sidebar.metadata')
        cont_lbl = self._tr('sidebar.content')
        self.table.delete(*self.table.get_children())
        for r in rows:
            lv = int(r.get('level', 0))
            prev = r.get('prev_seeders')
            delta = '—' if prev is None else f'{int(r.get("seeders", 0)) - int(prev):+d}'
            self.table.insert('', 'end', values=(
                r.get('name', ''), r.get('source', ''),
                dlabels[lv] if 0 <= lv <= 3 else '',
                r.get('seeders', 0), delta, f"{float(r.get('size_gb', 0)):.2f}",
                meta_lbl if r.get('is_metadata') else cont_lbl,
            ))

    def _ensure_key(self):
        if not self.client.admin_key:
            self.action_set_key()
        return bool(self.client.admin_key)

    def action_set_key(self):
        val = simpledialog.askstring('admin.key', 'admin.key:', show='*', parent=self)
        if val and val.strip():
            self.client.admin_key = val.strip()

    def action_save_policy(self):
        if not self._ensure_key(): return
        try:
            body = {k: int(v.get() or 0) for k, v in self.pol_vars.items()}
            body.update({k: v.get() for k, v in self.pol_bools.items()})
            self.client.save_bt_policy(body)
            messagebox.showinfo('OK', 'BT policy updated')
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_save_privacy(self):
        if not self._ensure_key(): return
        try:
            self.client.save_privacy({'mode': self.priv_mode.get(), 'allow_clearnet_fallback': self.priv_clear_fb.get(), 'multihop_participate_as_relay': self.priv_relay.get()})
            messagebox.showinfo('OK', 'Privacy policy updated')
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_repair_erasure(self):
        if not self._ensure_key(): return
        try:
            r = self.client.elephant_erasure({'op': 'repair_all', 'repair': True})
            messagebox.showinfo('RS(4+2)', json.dumps(r, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_migrate_dir(self, op):
        if not self._ensure_key(): return
        folder = filedialog.askdirectory(title=f'Select {op} directory')
        if not folder: return
        try:
            res = self.client.migrate(op, path=folder, encode_rs=True)
            self.txt_migrate.delete('1.0', 'end')
            self.txt_migrate.insert('1.0', json.dumps(res, indent=2, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_export_bundle(self):
        if not self._ensure_key(): return
        dest = filedialog.asksaveasfilename(defaultextension='.zip', initialfile='zhicang-migration.zcmigrate.zip')
        if dest:
            try:
                n = self.client.export_instance_bundle(dest)
                messagebox.showinfo('OK', f'Saved ({gc.format_bytes(n)})')
            except Exception as e:
                messagebox.showerror('Error', str(e))

    def action_save_elephant(self):
        if not self._ensure_key(): return
        try:
            self.client.save_elephant({'enabled': self.el_en.get(), 'budget_bytes': int(self.el_gb.get() or 0) * 1073741824, 'min_free_bytes': int(self.el_min.get() or 1500) * 1048576})
            messagebox.showinfo('OK', 'Elephant quota updated')
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_load_books(self):
        if not self._ensure_key(): return
        try:
            self.books_tv.delete(*self.books_tv.get_children())
            for b in self.client.admin_state().get('books', []):
                self.books_tv.insert('', 'end', values=(b['title'], gc.format_bytes(b['size']), b['status'], b['id']))
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_upload(self):
        if not self._ensure_key(): return
        p = filedialog.askopenfilename(title=self._tr('btn.import'))
        if not p: return
        title = simpledialog.askstring('Title', 'Title:', initialvalue=Path(p).name, parent=self)
        if not title: return
        try:
            up = self.client.upload_book(p, title.strip(), 'CC0-1.0', 'Local Tk GUI')
            self.action_load_books()
            self.action_refresh_reader_books()
            self.open_reader_book(up['id'])
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_scrub(self):
        if not self._ensure_key(): return
        try:
            r = self.client.run_scrub(repair=True)
            messagebox.showinfo('Scrub', f"OK {r['ok']} · Repaired {r['repaired']} · Damaged {r['damaged']}")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('Error', str(e))

    def action_export_bagit(self):
        if not self._ensure_key(): return
        sel = self.books_tv.selection()
        if not sel: return
        book_id = self.books_tv.item(sel[0], 'values')[3]
        dest = filedialog.asksaveasfilename(defaultextension='.zip', initialfile=f'zhicang-bag-{book_id[:16]}.zip')
        if dest:
            n = self.client.export_bagit(book_id, dest)
            messagebox.showinfo('BagIt', f'Exported ({gc.format_bytes(n)})')

    def action_export_csv(self):
        if not self.current_rows: return
        dest = filedialog.asksaveasfilename(defaultextension='.csv', initialfile='zhicang-export.csv')
        if dest:
            n = gc.export_csv(self.current_rows, dest)
            messagebox.showinfo('CSV', f'Exported {n} rows')


def run(client: gc.ZhicangClient):
    app = ZhicangTkApp(client)
    app.mainloop()
    return 0
