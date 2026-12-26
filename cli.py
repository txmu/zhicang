#!/usr/bin/env python3
"""Zhicang v1.4.1 full-featured command-line client (Library, Reader, Netnews, Feeds, Reciprocal Multi-Hop, i18n)."""
import argparse
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import gui_core as gc
import i18n
import platform_compat


def _make_client(args) -> gc.ZhicangClient:
    data_dir = Path(args.data_dir).expanduser().resolve() if args.data_dir else platform_compat.default_data_dir()
    key = args.key or os.getenv('ZC_ADMIN_KEY', '') or gc.detect_admin_key(data_dir)
    url = args.url or f"http://127.0.0.1:{os.getenv('ZC_PORT', '8791')}"
    return gc.ZhicangClient(url, admin_key=key)


def _out(obj, as_json: bool, formatter=None):
    if as_json or formatter is None:
        print(json.dumps(obj, indent=2, ensure_ascii=False))
    else:
        formatter(obj)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog='zhicang-cli', description='Zhicang / Ziokt Library & Netnews CLI (v1.4.1)')
    ap.add_argument('--url', default='', help='Zhicang daemon URL (default http://127.0.0.1:8791)')
    ap.add_argument('--key', default='', help='Admin key (auto-detected from local data_dir if omitted)')
    ap.add_argument('--data-dir', default=os.getenv('ZC_DATA', ''), help='Local Zhicang data directory')
    ap.add_argument('--lang', default='', help='Display locale (built-in zh-CN/zh-TW/en/ja or any external BCP-47 pack)')
    ap.add_argument('--json', action='store_true', help='Output raw JSON')

    sub = ap.add_subparsers(dest='cmd', required=True)

    sub.add_parser('status', help='Node, chain, privacy, Elephant RS(4+2) & Ziokt instance status')

    p_search = sub.add_parser('search', help='Swarmholler offline FTS5 catalog search')
    p_search.add_argument('query', nargs='?', default='')
    p_search.add_argument('--level', choices=['0', '1', '2', '3', 'all'], default='all')
    p_search.add_argument('--source', default='')
    p_search.add_argument('--limit', type=int, default=20)

    # Library & Multi-Format Reader commands
    p_lib = sub.add_parser('library', help='Ziokt Library bookshelf, multi-format reader, bookmarks, notes & collections')
    lsub = p_lib.add_subparsers(dest='lib_cmd', required=True)

    pl_list = lsub.add_parser('list', help='List books with format badges, reading progress & annotations')
    pl_list.add_argument('--query', '-q', default='')

    pl_imp = lsub.add_parser('import', help='Import an EPUB, PDF, CBZ comic, Markdown, HTML, or TXT book')
    pl_imp.add_argument('file', type=Path)
    pl_imp.add_argument('--title', default='')
    pl_imp.add_argument('--license', default='CC0-1.0')
    pl_imp.add_argument('--source', default='Zhicang CLI')

    pl_man = lsub.add_parser('manifest', help='Inspect chapters/pages/TOC of a book')
    pl_man.add_argument('book_id')

    pl_read = lsub.add_parser('read', help='Read a chapter or page (EPUB/PDF/CBZ/MD/HTML/TXT)')
    pl_read.add_argument('book_id')
    pl_read.add_argument('--chapter', '-c', type=int, default=0)
    pl_read.add_argument('--offset', type=int, default=0)
    pl_read.add_argument('--limit', type=int, default=4000)
    pl_read.add_argument('--save-image', default='', help='Save CBZ comic / PDF raster page image to path')

    pl_ann = lsub.add_parser('annotations', help='List encrypted bookmarks, notes & progress for a book')
    pl_ann.add_argument('book_id')

    pl_bm = lsub.add_parser('bookmark-add', help='Save an AEAD-encrypted bookmark')
    pl_bm.add_argument('book_id')
    pl_bm.add_argument('--chapter', '-c', type=int, default=0)
    pl_bm.add_argument('--offset', type=int, default=0)
    pl_bm.add_argument('--label', default='')
    pl_bm.add_argument('--quote', default='')

    pl_nt = lsub.add_parser('note-add', help='Save an AEAD-encrypted reading note')
    pl_nt.add_argument('book_id')
    pl_nt.add_argument('text')
    pl_nt.add_argument('--chapter', '-c', type=int, default=0)
    pl_nt.add_argument('--offset', type=int, default=0)
    pl_nt.add_argument('--quote', default='')

    lsub.add_parser('collections', help='List personal collections (藏书夹)')

    pl_cc = lsub.add_parser('collection-create', help='Create a personal collection')
    pl_cc.add_argument('name')

    pl_ca = lsub.add_parser('collection-add', help='Add a book to a collection')
    pl_ca.add_argument('collection_id')
    pl_ca.add_argument('book_id')

    pl_loc = lsub.add_parser('localize', help='Set multilingual title/author metadata (BCP-47)')
    pl_loc.add_argument('book_id')
    pl_loc.add_argument('--locale-tag', required=True, help='e.g. en, zh-CN, zh-TW, ja')
    pl_loc.add_argument('--title', required=True)
    pl_loc.add_argument('--subtitle', default='')

    pl_vis = lsub.add_parser('visibility', help='Set local feed visibility for a book (private or public)')
    pl_vis.add_argument('book_id')
    pl_vis.add_argument('visibility', choices=['private', 'public'])

    # Newsgroups (Ziokt Netnews + Loopback NNTP)
    p_news = sub.add_parser('news', help='Ziokt Netnews discussion spaces & loopback RFC 3977 NNTP')
    nsub = p_news.add_subparsers(dest='news_cmd', required=True)

    nsub.add_parser('groups', help='List discussion newsgroups and unread counts')

    pn_gc = nsub.add_parser('group-create', help='Create a hierarchical discussion newsgroup')
    pn_gc.add_argument('name', help='e.g. saveanna.translations')
    pn_gc.add_argument('--description', default='')

    pn_arts = nsub.add_parser('articles', help='List threaded articles in a newsgroup')
    pn_arts.add_argument('group', nargs='?', default='saveanna.general')
    pn_arts.add_argument('--limit', type=int, default=50)

    pn_read = nsub.add_parser('read', help='Read a newsgroup article and mark it read')
    pn_read.add_argument('message_id')

    pn_post = nsub.add_parser('post', help='Post a new discussion thread to newsgroup(s)')
    pn_post.add_argument('group', help='Comma-separated newsgroup names')
    pn_post.add_argument('subject')
    pn_post.add_argument('body')
    pn_post.add_argument('--sender', default='volunteer@saveanna.ziokt')
    pn_post.add_argument('--attach-book', action='append', default=[], help='Attach Zhicang book SHA-256 ID')

    pn_rep = nsub.add_parser('reply', help='Reply to an existing newsgroup article (preserves References thread)')
    pn_rep.add_argument('message_id')
    pn_rep.add_argument('body')
    pn_rep.add_argument('--group', default='')
    pn_rep.add_argument('--subject', default='')
    pn_rep.add_argument('--sender', default='volunteer@saveanna.ziokt')

    pn_search = nsub.add_parser('search', help='Full-text search across newsgroup articles')
    pn_search.add_argument('query')

    pn_nntp = nsub.add_parser('nntp', help='Start or stop local loopback RFC 3977 NNTP server')
    pn_nntp.add_argument('action', choices=['start', 'stop', 'status'])
    pn_nntp.add_argument('--port', type=int, default=8119)

    nsub.add_parser('peers', help='List pinned Netnews federation peers and incremental sync cursors')

    pn_pa = nsub.add_parser('peer-add', help='Pin an authorized Netnews federation peer')
    pn_pa.add_argument('public_key', help='64-hex Ed25519 Fabric node public key')
    pn_pa.add_argument('--url', default='')
    pn_pa.add_argument('--groups', default='saveanna.general,saveanna.endangered,zhicang.library,zhicang.governance')
    pn_pa.add_argument('--label', default='')

    pn_sync = nsub.add_parser('sync', help='Incrementally sync signed Netnews articles from a pinned peer')
    pn_sync.add_argument('target', help='Pinned peer public key or URL')

    # Privacy & Ziokt Reciprocal Community Multi-Hop Proxy
    p_priv = sub.add_parser('privacy', help='Inspect/configure reciprocal Ziokt Community Multi-Hop relay & Tor/I2P privacy routing')
    psub = p_priv.add_subparsers(dest='priv_cmd', required=False)
    psub.add_parser('status', help='Show active privacy route, reciprocal community relay, and Multi-Hop status')
    pp_mode = psub.add_parser('mode', help='Switch privacy routing mode')
    pp_mode.add_argument('mode', choices=['ziokt_multihop', 'auto_onion', 'tor_strict', 'i2p_strict', 'socks5', 'clearnet_opt_in'])
    pp_br = psub.add_parser('bridge', help='Start or stop loopback SOCKS5 bridge to Ziokt Community Multi-Hop')
    pp_br.add_argument('action', choices=['start', 'stop'])
    pp_br.add_argument('--port', type=int, default=0)
    pp_rl = psub.add_parser('relay', help='Start, stop, sync, or inspect this node\'s reciprocal Community Multi-Hop relay')
    pp_rl.add_argument('action', choices=['status', 'start', 'stop', 'sync'])
    pp_pc = psub.add_parser('peer-card', help='Export this node\'s signed Community Multi-Hop Peer Card JSON')
    pp_pc.add_argument('--label', default='')
    pp_jp = psub.add_parser('join-peer', help='Verify and reciprocally join a peer\'s signed Multi-Hop Peer Card JSON file')
    pp_jp.add_argument('card_file', type=Path)

    # RSS / Atom / JSON Feed / OPML
    p_feeds = sub.add_parser('feeds', help='Native Atom/RSS/JSON/OPML feeds & anonymous external RSS/Atom reader')
    fsub = p_feeds.add_subparsers(dest='feeds_cmd', required=True)

    fsub.add_parser('urls', help='List native Atom/RSS/JSON/OPML feed URLs and external subscriptions')

    pf_exp = fsub.add_parser('export', help='Export native feed XML/JSON or OPML')
    pf_exp.add_argument('--source', choices=['all', 'library', 'netnews', 'opml'], default='all')
    pf_exp.add_argument('--format', choices=['atom', 'rss', 'json'], default='atom')
    pf_exp.add_argument('--group', default='')
    pf_exp.add_argument('--include-private', action='store_true', help='Authenticate with admin.key to include private books')

    pf_sub = fsub.add_parser('subscribe', help='Subscribe to an external RSS/Atom/JSON feed URL')
    pf_sub.add_argument('url')
    pf_sub.add_argument('--title', default='')

    pf_pull = fsub.add_parser('pull', help='Fetch & parse an external feed via fail-closed anonymous routing')
    pf_pull.add_argument('target', help='Subscription ID or feed URL')

    pf_unsub = fsub.add_parser('unsubscribe', help='Remove an external feed subscription')
    pf_unsub.add_argument('id')

    # i18n command (extensible community language packs)
    p_i18n = sub.add_parser('i18n', help='Inspect, switch, export template, or install/remove external i18n language packs')
    isub = p_i18n.add_subparsers(dest='i18n_cmd', required=False)
    isub.add_parser('list', help='List all built-in and external language packs')
    pi_set = isub.add_parser('set', help='Switch active locale (built-in or external pack)')
    pi_set.add_argument('locale')
    pi_tpl = isub.add_parser('template', help='Export JSON translation template for creating a new language pack')
    pi_tpl.add_argument('--base', default='en')
    pi_inst = isub.add_parser('install', help='Install an external community JSON language pack')
    pi_inst.add_argument('pack_file', type=Path)
    pi_rm = isub.add_parser('remove', help='Remove an externally installed language pack')
    pi_rm.add_argument('locale')

    args = ap.parse_args(argv)
    client = _make_client(args)
    data_dir = Path(args.data_dir).expanduser().resolve() if args.data_dir else platform_compat.default_data_dir()
    loc = i18n.normalize_locale(args.lang, data_dir=data_dir) if args.lang else i18n.load_locale(data_dir)

    if args.cmd == 'status':
        snap = client.snapshot()
        c1, c2, c3 = gc.status_bar_summary(snap, locale=loc, data_dir=data_dir)
        _out(snap, args.json, lambda _s: print(f"=== {i18n.t('cli.status_header', loc, data_dir=data_dir)} ({loc}) ===\n{c1}\n{c2}\n{c3}"))
        return 0

    if args.cmd == 'search':
        res = client.search(query=args.query, source=args.source, level=args.level, limit=args.limit)
        dlabels = i18n.danger_labels(loc, data_dir=data_dir)

        def fmt_search(d):
            for r in d.get('results', []):
                lv = int(r.get('level', 0))
                st = dlabels[lv] if 0 <= lv <= 3 else ''
                print(f"[{st}] {r['name']} | {r['source']} | seeders={r['seeders']} | {r['size_gb']} GB")

        _out(res, args.json, fmt_search)
        return 0

    if args.cmd == 'library':
        lc = args.lib_cmd
        if lc == 'list':
            res = client._post('/api/reader', {'op': 'books', 'q': args.query, 'locale': loc}, auth=True)

            def fmt_books(d):
                print(f"=== {i18n.t('cli.books_header', loc, data_dir=data_dir)} ({d['count']}) ===")
                for b in d.get('books', []):
                    pct = b.get('progress', {}).get('percent', 0)
                    print(f"- [{b['format_label']}] {b.get('display_title') or b['title']} ({gc.format_bytes(b['size'])}) id={b['id'][:16]}… prog={pct}% bm={b['bookmark_count']} notes={b['note_count']}")

            _out(res, args.json, fmt_books)
        elif lc == 'import':
            title = args.title or args.file.name
            res = client.upload_book(args.file, title, args.license, args.source)
            _out(res, args.json)
        elif lc == 'manifest':
            res = client._post('/api/reader', {'op': 'manifest', 'id': args.book_id}, auth=True)
            _out(res, args.json)
        elif lc == 'read':
            res = client._post('/api/reader', {'op': 'chapter', 'id': args.book_id, 'chapter': args.chapter, 'offset': args.offset, 'limit': args.limit}, auth=True)
            if args.save_image and res.get('image_base64'):
                import base64
                Path(args.save_image).write_bytes(base64.b64decode(res['image_base64']))

            def fmt_ch(d):
                print(f"=== {d.get('book_title', '')} · {d.get('title', '')} [{d.get('format', '')}] ===")
                print(d.get('text', ''))

            _out(res, args.json, fmt_ch)
        elif lc == 'annotations':
            _out(client._post('/api/reader', {'op': 'annotations', 'id': args.book_id}, auth=True), args.json)
        elif lc == 'bookmark-add':
            _out(client._post('/api/reader', {'op': 'bookmark_save', 'id': args.book_id, 'chapter': args.chapter, 'offset': args.offset, 'label': args.label, 'quote': args.quote}, auth=True), args.json)
        elif lc == 'note-add':
            _out(client._post('/api/reader', {'op': 'note_save', 'id': args.book_id, 'text': args.text, 'chapter': args.chapter, 'offset': args.offset, 'quote': args.quote}, auth=True), args.json)
        elif lc == 'collections':
            _out(client._post('/api/reader', {'op': 'collections'}, auth=True), args.json)
        elif lc == 'collection-create':
            _out(client._post('/api/reader', {'op': 'collection_manage', 'action': 'create', 'name': args.name}, auth=True), args.json)
        elif lc == 'collection-add':
            _out(client._post('/api/reader', {'op': 'collection_manage', 'action': 'add', 'collection_id': args.collection_id, 'book_id': args.book_id}, auth=True), args.json)
        elif lc == 'localize':
            entry = {'title': args.title}
            if args.subtitle:
                entry['subtitle'] = args.subtitle
            _out(client._post('/api/reader', {'op': 'localize_book', 'id': args.book_id, 'localized_metadata': {args.locale_tag: entry}}, auth=True), args.json)
        elif lc == 'visibility':
            _out(client._post('/api/reader', {'op': 'set_visibility', 'id': args.book_id, 'visibility': args.visibility}, auth=True), args.json)
        return 0

    if args.cmd == 'news':
        nc = args.news_cmd
        if nc == 'groups':
            res = client._get('/api/news/groups')

            def fmt_groups(d):
                print(f"=== {i18n.t('cli.news_header', loc, data_dir=data_dir)} ===")
                for g in d.get('groups', []):
                    print(f"- {g['name']} (articles={g['count']}, unread={g['unread']}): {g['description']}")

            _out(res, args.json, fmt_groups)
        elif nc == 'group-create':
            _out(client._post('/api/news', {'op': 'create_group', 'name': args.name, 'description': args.description}, auth=True), args.json)
        elif nc == 'articles':
            res = client._post('/api/news', {'op': 'articles', 'group': args.group, 'limit': args.limit}, auth=True)

            def fmt_arts(d):
                print(f"=== {d['group']} ({d['count']}) ===")
                for a in d.get('articles', []):
                    indent = '  ' * int(a.get('depth', 0))
                    mark = ' ' if a.get('is_read') else '●'
                    print(f"{mark} #{a['number']} {indent}{a['subject']} — {a['from']} {a['id']}")

            _out(res, args.json, fmt_arts)
        elif nc == 'read':
            res = client._post('/api/news', {'op': 'article', 'id': args.message_id, 'mark_read': True}, auth=True)

            def fmt_art(a):
                print(f"Subject: {a['subject']}\nFrom: {a['from']}\nDate: {a['date']}\nNewsgroups: {','.join(a['newsgroups'])}\nMessage-ID: {a['message_id']}\n")
                print(a['body'])

            _out(res, args.json, fmt_art)
        elif nc == 'post':
            _out(client._post('/api/news', {'op': 'post', 'groups': args.group, 'subject': args.subject, 'body': args.body, 'sender': args.sender, 'attach_book_ids': args.attach_book}, auth=True), args.json)
        elif nc == 'reply':
            orig = client._post('/api/news', {'op': 'article', 'id': args.message_id, 'mark_read': True}, auth=True)
            subj = args.subject or (orig['subject'] if orig['subject'].lower().startswith('re:') else 'Re: ' + orig['subject'])
            grp = args.group or orig['newsgroups'][0]
            refs = list(orig.get('references') or []) + [orig['message_id']]
            _out(client._post('/api/news', {'op': 'post', 'groups': [grp], 'subject': subj, 'body': args.body, 'sender': args.sender, 'references': refs}, auth=True), args.json)
        elif nc == 'search':
            _out(client._post('/api/news', {'op': 'search', 'q': args.query}, auth=True), args.json)
        elif nc == 'nntp':
            if args.action == 'status':
                _out(client._get('/api/news/groups').get('nntp', {}), args.json)
            elif args.action == 'start':
                _out(client._post('/api/news', {'op': 'nntp_start', 'port': args.port}, auth=True), args.json)
            else:
                _out(client._post('/api/news', {'op': 'nntp_stop'}, auth=True), args.json)
        elif nc == 'peers':
            _out(client._post('/api/news', {'op': 'peers'}, auth=True), args.json)
        elif nc == 'peer-add':
            _out(client._post('/api/news', {'op': 'peer_add', 'public_key': args.public_key, 'url': args.url, 'groups': args.groups, 'label': args.label}, auth=True), args.json)
        elif nc == 'sync':
            _out(client._post('/api/news', {'op': 'sync_pull', 'target': args.target}, auth=True), args.json)
        return 0

    if args.cmd == 'privacy':
        pc = args.priv_cmd or 'status'
        if pc == 'status':
            _out(client._get('/api/privacy'), args.json)
        elif pc == 'mode':
            _out(client._post('/api/privacy', {'mode': args.mode}, auth=True), args.json)
        elif pc == 'bridge':
            op = 'bridge_start' if args.action == 'start' else 'bridge_stop'
            _out(client._post('/api/privacy', {'op': op, 'port': args.port}, auth=True), args.json)
        elif pc == 'relay':
            if args.action == 'status':
                _out(client._get('/api/privacy').get('multihop_relay', {}), args.json)
            else:
                _out(client._post('/api/privacy', {'op': f'relay_{args.action}'}, auth=True), args.json)
        elif pc == 'peer-card':
            _out(client._post('/api/privacy', {'op': 'peer_card', 'label': args.label}, auth=True), True)
        elif pc == 'join-peer':
            card = json.loads(args.card_file.read_text(encoding='utf-8'))
            _out(client._post('/api/privacy', {'op': 'join_peer', 'peer_card': card}, auth=True), args.json)
        return 0

    if args.cmd == 'feeds':
        fc = args.feeds_cmd
        if fc == 'urls':
            _out(client._get('/api/feeds'), args.json)
        elif fc == 'export':
            import urllib.parse
            import urllib.request
            if args.source == 'opml':
                path = '/feeds/subscriptions.opml'
            else:
                q = ('?group=' + urllib.parse.quote(args.group)) if args.group else ''
                path = f'/feeds/{args.source}.{args.format}{q}'
            headers = {}
            if getattr(args, 'include_private', False) and client.admin_key:
                headers['Authorization'] = 'Bearer ' + client.admin_key
            req = urllib.request.Request(client.base_url + path, headers=headers)
            with client._opener.open(req, timeout=15) as r:
                sys.stdout.write(r.read().decode('utf-8'))
        elif fc == 'subscribe':
            _out(client._post('/api/feeds', {'op': 'subscribe', 'url': args.url, 'title': args.title}, auth=True), args.json)
        elif fc == 'pull':
            _out(client._post('/api/feeds', {'op': 'pull', 'target': args.target}, auth=True), args.json)
        elif fc == 'unsubscribe':
            _out(client._post('/api/feeds', {'op': 'unsubscribe', 'id': args.id}, auth=True), args.json)
        return 0

    if args.cmd == 'i18n':
        ic = args.i18n_cmd or 'list'
        if ic == 'list':
            _out(client._get(f'/api/i18n?lang={loc}'), args.json)
        elif ic == 'set':
            _out(client._post('/api/i18n', {'locale': args.locale}, auth=True), args.json)
        elif ic == 'template':
            _out(client._get(f'/api/i18n/template?base={args.base}'), True)
        elif ic == 'install':
            pack = json.loads(args.pack_file.read_text(encoding='utf-8'))
            _out(client._post('/api/i18n', {'op': 'install_pack', 'pack': pack}, auth=True), args.json)
        elif ic == 'remove':
            _out(client._post('/api/i18n', {'op': 'remove_pack', 'locale': args.locale}, auth=True), args.json)
        return 0

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
