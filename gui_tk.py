"""Zero-dependency native tkinter/ttk desktop client (qBittorrent 3-pane layout for Win/macOS/BSD/Linux)."""
import json
import queue
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import gui_core as gc


class ZhicangTkApp(tk.Tk):
    def __init__(self, client: gc.ZhicangClient):
        super().__init__()
        self.client = client
        self.filter_level = 'all'
        self.filter_kind = 'all'
        self.filter_source = ''
        self.current_rows = []
        self._pol_loaded = False
        self._el_loaded = False
        self._ui_queue = queue.Queue()

        self.title('知藏 · Zhicang Desktop (Tk)')
        self.geometry('1220x800')
        style = ttk.Style(self)
        for theme in ('vista', 'aqua', 'clam', 'default'):
            if theme in style.theme_names():
                style.theme_use(theme)
                break

        self._build_toolbar()
        self._build_body()
        self._build_statusbar()
        self.refresh_all()
        self.run_search()
        self.after(50, self._drain_queue)
        self.after(8000, self._tick)

    def _build_toolbar(self):
        tb = ttk.Frame(self, padding=4)
        tb.pack(fill='x')
        for lbl, cmd in [
            ('刷新', self.refresh_all),
            ('导入馆藏', self.action_upload),
            ('位腐烂巡检', self.action_scrub),
            ('导出 CSV', self.action_export_csv),
            ('区块浏览器', lambda: webbrowser.open(self.client.base_url + '/explorer')),
            ('OPDS 1.2', lambda: webbrowser.open(self.client.base_url + '/opds')),
            ('设置密钥', self.action_set_key),
        ]:
            ttk.Button(tb, text=lbl, command=cmd).pack(side='left', padx=3)

    def _build_body(self):
        hpane = ttk.Panedwindow(self, orient='horizontal')
        hpane.pack(fill='both', expand=True)

        # Left filter sidebar
        side_f = ttk.Frame(hpane, width=240)
        self.sidebar = ttk.Treeview(side_f, show='tree')
        self.sidebar.pack(fill='both', expand=True)
        self.sidebar.bind('<<TreeviewSelect>>', self._on_sidebar_select)
        hpane.add(side_f, weight=1)

        # Right vertical split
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
        ttk.Button(bar, text='FTS5 检索', command=self.run_search).pack(side='left', padx=3)

        cols = ('name', 'source', 'status', 'seeders', 'delta', 'size', 'kind')
        self.table = ttk.Treeview(top, columns=cols, show='headings')
        for c, h, w in [
            ('name', '资源包名称', 420), ('source', '来源', 120), ('status', '状态', 75),
            ('seeders', '做种数', 70), ('delta', '较上次', 70), ('size', '容量 GB', 85), ('kind', '类型', 70),
        ]:
            self.table.heading(c, text=h)
            self.table.column(c, width=w, anchor='w' if c in ('name', 'source') else 'center')
        self.table.pack(fill='both', expand=True)
        vpane.add(top, weight=3)

        # Bottom 8-tab inspector (v1.2.0 symmetric with Qt6)
        nb = ttk.Notebook(vpane)
        self.nb = nb
        self.txt_general = tk.Text(nb, height=10)
        nb.add(self.txt_general, text='常规 & Ziokt')
        self.txt_tasks = tk.Text(nb, height=10)
        nb.add(self.txt_tasks, text='Save Anna 任务')

        # Privacy & Anti-Tracing tab
        prf = ttk.Frame(nb, padding=8)
        self.priv_lbl = ttk.Label(prf, text='探测匿名路由中...')
        self.priv_lbl.grid(row=0, column=0, columnspan=4, sticky='w', pady=3)
        self.priv_mode = tk.StringVar(value='auto_onion')
        self.priv_clear_fb = tk.BooleanVar(value=False)
        ttk.Label(prf, text='匿名模式').grid(row=1, column=0, sticky='w', padx=4)
        ttk.Combobox(prf, textvariable=self.priv_mode, values=['auto_onion', 'tor_strict', 'i2p_strict', 'socks5', 'clearnet_opt_in'], width=18, state='readonly').grid(row=1, column=1, sticky='w', padx=4)
        ttk.Checkbutton(prf, text='无代理时允许回退明网（默认关）', variable=self.priv_clear_fb).grid(row=1, column=2, sticky='w', padx=4)
        ttk.Button(prf, text='保存匿名策略', command=self.action_save_privacy).grid(row=1, column=3, padx=6)
        nb.add(prf, text='匿名反溯源')

        # Speed & NAT tab
        pf = ttk.Frame(nb, padding=8)
        self.pol_vars = {k: tk.StringVar(value='0') for k in ('upload_limit_kib', 'download_limit_kib', 'connections_limit', 'active_downloads', 'active_seeds', 'stall_retry_seconds')}
        self.pol_bools = {k: tk.BooleanVar(value=False) for k in ('enable_upnp', 'enable_natpmp', 'enable_lsd')}
        for idx, (k, lbl) in enumerate([
            ('upload_limit_kib', '上传限速 KiB/s'), ('download_limit_kib', '下载限速 KiB/s'),
            ('connections_limit', '最大连接数'), ('active_downloads', '并发下载'),
            ('active_seeds', '并发做种'), ('stall_retry_seconds', '停滞重公告(秒)'),
        ]):
            ttk.Label(pf, text=lbl).grid(row=idx // 2, column=(idx % 2) * 2, sticky='w', padx=4, pady=2)
            ttk.Entry(pf, textvariable=self.pol_vars[k], width=12).grid(row=idx // 2, column=(idx % 2) * 2 + 1, sticky='w', padx=4, pady=2)
        ttk.Checkbutton(pf, text='启用 UPnP', variable=self.pol_bools['enable_upnp']).grid(row=3, column=0, sticky='w', padx=4)
        ttk.Checkbutton(pf, text='启用 NAT-PMP', variable=self.pol_bools['enable_natpmp']).grid(row=3, column=1, sticky='w', padx=4)
        ttk.Checkbutton(pf, text='启用 LSD', variable=self.pol_bools['enable_lsd']).grid(row=3, column=2, sticky='w', padx=4)
        ttk.Button(pf, text='保存并热生效', command=self.action_save_policy).grid(row=3, column=3, padx=6)
        nb.add(pf, text='限速与 NAT')

        # Elephant tab
        ef = ttk.Frame(nb, padding=8)
        self.el_lbl = ttk.Label(ef, text='读取中...')
        self.el_lbl.grid(row=0, column=0, columnspan=4, sticky='w', pady=4)
        self.el_en = tk.BooleanVar(value=False)
        self.el_gb = tk.StringVar(value='0')
        self.el_min = tk.StringVar(value='1500')
        ttk.Checkbutton(ef, text='启用 Elephant', variable=self.el_en).grid(row=1, column=0, sticky='w')
        ttk.Label(ef, text='预算 GiB').grid(row=1, column=1)
        ttk.Entry(ef, textvariable=self.el_gb, width=8).grid(row=1, column=2)
        ttk.Button(ef, text='保存配额', command=self.action_save_elephant).grid(row=1, column=3, padx=6)
        ttk.Button(ef, text='RS 纠删巡检自愈', command=self.action_repair_erasure).grid(row=1, column=4, padx=6)
        nb.add(ef, text='Elephant 纠删冷备')

        # Universal Mover & Migrator tab
        mf = ttk.Frame(nb, padding=6)
        mb = ttk.Frame(mf); mb.pack(fill='x')
        ttk.Button(mb, text='导入文件夹', command=lambda: self.action_migrate_dir('folder')).pack(side='left', padx=3)
        ttk.Button(mb, text='导入 Calibre', command=lambda: self.action_migrate_dir('calibre')).pack(side='left', padx=3)
        ttk.Button(mb, text='导入 Zotero', command=lambda: self.action_migrate_dir('zotero')).pack(side='left', padx=3)
        ttk.Button(mb, text='导出全量迁移包', command=self.action_export_bundle).pack(side='left', padx=3)
        self.txt_migrate = tk.Text(mf, height=7)
        self.txt_migrate.pack(fill='both', expand=True)
        nb.add(mf, text='搬运与迁移')

        # Private archive & BagIt tab
        af = ttk.Frame(nb, padding=6)
        ab = ttk.Frame(af); ab.pack(fill='x')
        ttk.Button(ab, text='加载私有馆藏', command=self.action_load_books).pack(side='left', padx=3)
        ttk.Button(ab, text='导出 BagIt (RFC 8493)', command=self.action_export_bagit).pack(side='left', padx=3)
        self.books_tv = ttk.Treeview(af, columns=('title', 'size', 'status', 'id'), show='headings', height=6)
        for c, h in [('title', '题名'), ('size', '大小'), ('status', '状态'), ('id', 'SHA-256')]:
            self.books_tv.heading(c, text=h)
        self.books_tv.pack(fill='both', expand=True)
        nb.add(af, text='私有馆藏 & BagIt')

        self.txt_chain = tk.Text(nb, height=10)
        nb.add(self.txt_chain, text='治理 & 链时间线')

        vpane.add(nb, weight=2)

    def _build_statusbar(self):
        sb = ttk.Frame(self, padding=(6, 3))
        sb.pack(fill='x', side='bottom')
        self.sb1 = ttk.Label(sb, text='正在连接...')
        self.sb2 = ttk.Label(sb, text='')
        self.sb3 = ttk.Label(sb, text='')
        self.sb1.pack(side='left', padx=6)
        self.sb2.pack(side='left', padx=12)
        self.sb3.pack(side='right', padx=6)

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
        def _w():
            snap = self.client.snapshot()
            snap['_sidebar'] = self.client.catalog_sources()
            self._ui_queue.put(lambda s=snap: self._apply_snapshot(s))
        threading.Thread(target=_w, daemon=True).start()

    def _apply_snapshot(self, snap):
        c1, c2, c3 = gc.status_bar_summary(snap)
        self.sb1.config(text=c1); self.sb2.config(text=c2); self.sb3.config(text=c3)
        if not self.sidebar.get_children() and snap.get('_sidebar'):
            sbd = snap['_sidebar']
            self._node_map = {}
            p1 = self.sidebar.insert('', 'end', text='状态 (Status)', open=True)
            for code, lbl, cnt in sbd.get('status', []):
                nid = self.sidebar.insert(p1, 'end', text=f'{lbl} ({cnt})')
                self._node_map[nid] = ('level', code)
            p2 = self.sidebar.insert('', 'end', text='类型 (Type)', open=True)
            for code, lbl, cnt in sbd.get('kind', []):
                nid = self.sidebar.insert(p2, 'end', text=f'{lbl} ({cnt})')
                self._node_map[nid] = ('kind', code)
            p3 = self.sidebar.insert('', 'end', text='来源 (Sources)', open=True)
            nid_all = self.sidebar.insert(p3, 'end', text='全部来源')
            self._node_map[nid_all] = ('source', '')
            for name, cnt in sbd.get('sources', []):
                nid = self.sidebar.insert(p3, 'end', text=f'{name} ({cnt})')
                self._node_map[nid] = ('source', name)

        for widget, obj in [
            (self.txt_general, {'ziokt_instance': (snap.get('ziokt_instance') or {}).get('subsystems'), 'platform': snap.get('platform'), 'mesh': snap.get('mesh'), 'preservation': snap.get('preservation')}),
            (self.txt_tasks, snap.get('contribution') or {'online': False}),
            (self.txt_chain, {'governance': snap.get('governance'), 'chain_status': snap.get('chain_status'), 'explorer_summary': snap.get('explorer_summary'), 'catalogs': (snap.get('explorer_catalogs') or {}).get('catalogs', [])[:10], 'attestations': snap.get('attestations')}),
        ]:
            widget.delete('1.0', 'end')
            widget.insert('1.0', json.dumps(obj, indent=2, ensure_ascii=False))

        priv = snap.get('privacy') or {}
        if priv:
            rt = priv.get('route') or {}
            pr = priv.get('probe') or {}
            self.priv_lbl.config(text=f"传输: {rt.get('transport')} ({rt.get('reason')}) · Tor:{pr.get('tor_socks_ready')} · I2P:{pr.get('i2p_sam_ready') or pr.get('i2p_http_ready')} · 拦截明网:{rt.get('blocked')}")
            if not getattr(self, '_priv_loaded', False) and priv.get('config'):
                self._priv_loaded = True
                self.priv_mode.set(priv['config'].get('mode', 'auto_onion'))
                self.priv_clear_fb.set(bool(priv['config'].get('allow_clearnet_fallback')))

        pol = snap.get('bt_policy') or {}
        if pol and not self._pol_loaded:
            self._pol_loaded = True
            for k in self.pol_vars:
                self.pol_vars[k].set(str(pol.get(k, 0)))
            for k in self.pol_bools:
                self.pol_bools[k].set(bool(pol.get(k, False)))
        el = snap.get('elephant') or {}
        if el:
            self.el_lbl.config(text=f"启用: {el.get('enabled')} · 已用 {gc.format_bytes(el.get('used_bytes'))} / 有效配额 {gc.format_bytes(el.get('effective_budget_bytes'))} · 磁盘余量 {gc.format_bytes(el.get('free_bytes'))}")
            if not self._el_loaded:
                self._el_loaded = True
                self.el_en.set(bool(el.get('enabled')))
                self.el_gb.set(str(int(round(int(el.get('budget_bytes', 0)) / 1073741824))))
                self.el_min.set(str(int(round(int(el.get('min_free_bytes', 1572864000)) / 1048576))))

    def _on_sidebar_select(self, _e):
        sel = self.sidebar.selection()
        if not sel:
            return
        meta = getattr(self, '_node_map', {}).get(sel[0])
        if not meta:
            return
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
        self.table.delete(*self.table.get_children())
        for r in rows:
            lv = int(r.get('level', 0))
            prev = r.get('prev_seeders')
            delta = '—' if prev is None else f'{int(r.get("seeders", 0)) - int(prev):+d}'
            self.table.insert('', 'end', values=(
                r.get('name', ''), r.get('source', ''),
                gc.DANGER_LABELS[lv] if 0 <= lv <= 3 else '',
                r.get('seeders', 0), delta, f"{float(r.get('size_gb', 0)):.2f}",
                '元数据' if r.get('is_metadata') else '内容',
            ))

    def _ensure_key(self):
        if not self.client.admin_key:
            self.action_set_key()
        return bool(self.client.admin_key)

    def action_set_key(self):
        val = simpledialog.askstring('管理员密钥', '输入本机 admin.key:', show='*', parent=self)
        if val and val.strip():
            self.client.admin_key = val.strip()

    def action_save_policy(self):
        if not self._ensure_key(): return
        try:
            body = {k: int(v.get() or 0) for k, v in self.pol_vars.items()}
            body.update({k: v.get() for k, v in self.pol_bools.items()})
            self.client.save_bt_policy(body)
            messagebox.showinfo('已保存', 'BT 策略已热更新')
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_save_privacy(self):
        if not self._ensure_key(): return
        try:
            self.client.save_privacy({'mode': self.priv_mode.get(), 'allow_clearnet_fallback': self.priv_clear_fb.get()})
            messagebox.showinfo('已保存', '匿名路由与反溯源策略已更新')
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_repair_erasure(self):
        if not self._ensure_key(): return
        try:
            r = self.client.elephant_erasure({'op': 'repair_all', 'repair': True})
            messagebox.showinfo('RS 纠删巡检完成', json.dumps(r, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_migrate_dir(self, op):
        if not self._ensure_key(): return
        folder = filedialog.askdirectory(title=f'选择 {op} 源目录')
        if not folder: return
        try:
            res = self.client.migrate(op, path=folder, encode_rs=True)
            self.txt_migrate.delete('1.0', 'end')
            self.txt_migrate.insert('1.0', json.dumps(res, indent=2, ensure_ascii=False))
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_export_bundle(self):
        if not self._ensure_key(): return
        dest = filedialog.asksaveasfilename(defaultextension='.zip', initialfile='zhicang-migration.zcmigrate.zip')
        if dest:
            try:
                n = self.client.export_instance_bundle(dest)
                messagebox.showinfo('导出成功', f'跨平台迁移包已保存 ({gc.format_bytes(n)})')
            except Exception as e:
                messagebox.showerror('失败', str(e))

    def action_save_elephant(self):
        if not self._ensure_key(): return
        try:
            self.client.save_elephant({'enabled': self.el_en.get(), 'budget_bytes': int(self.el_gb.get() or 0) * 1073741824, 'min_free_bytes': int(self.el_min.get() or 1500) * 1048576})
            messagebox.showinfo('已保存', 'Elephant 配额已更新')
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_load_books(self):
        if not self._ensure_key(): return
        try:
            self.books_tv.delete(*self.books_tv.get_children())
            for b in self.client.admin_state().get('books', []):
                self.books_tv.insert('', 'end', values=(b['title'], gc.format_bytes(b['size']), b['status'], b['id']))
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_upload(self):
        if not self._ensure_key(): return
        p = filedialog.askopenfilename(title='选择已授权归档文件')
        if not p: return
        title = simpledialog.askstring('题名', '文件题名:', initialvalue=Path(p).name, parent=self)
        if not title: return
        try:
            self.client.upload_book(p, title.strip(), 'CC0-1.0', 'Local Tk GUI')
            messagebox.showinfo('入库成功', '双副本入库校验通过')
            self.action_load_books()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_scrub(self):
        if not self._ensure_key(): return
        try:
            r = self.client.run_scrub(repair=True)
            messagebox.showinfo('巡检完成', f"健康 {r['ok']} · 修复 {r['repaired']} · 异常 {r['damaged']}（已签名）")
            self.refresh_all()
        except Exception as e:
            messagebox.showerror('失败', str(e))

    def action_export_bagit(self):
        if not self._ensure_key(): return
        sel = self.books_tv.selection()
        if not sel: return
        book_id = self.books_tv.item(sel[0], 'values')[3]
        dest = filedialog.asksaveasfilename(defaultextension='.zip', initialfile=f'zhicang-bag-{book_id[:16]}.zip')
        if dest:
            n = self.client.export_bagit(book_id, dest)
            messagebox.showinfo('导出成功', f'已导出 RFC 8493 BagIt ({gc.format_bytes(n)})')

    def action_export_csv(self):
        if not self.current_rows: return
        dest = filedialog.asksaveasfilename(defaultextension='.csv', initialfile='zhicang-export.csv')
        if dest:
            n = gc.export_csv(self.current_rows, dest)
            messagebox.showinfo('导出成功', f'已导出 {n} 条记录')


def run(client: gc.ZhicangClient):
    app = ZhicangTkApp(client)
    app.mainloop()
    return 0
