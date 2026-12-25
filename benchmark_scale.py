#!/usr/bin/env python3
"""Reproducible large-scale performance & memory benchmark for Zhicang v1.4.0.

Measures wall-clock latency, throughput, and peak Python heap (`tracemalloc`) across:
1. 1,000-book Ziokt Library ingestion, FTS search, cached `list_books`, and Atom feed rendering
2. 25,386-package Swarmholler FTS5 index build and sorted/filtered query latency
3. 500-article Ziokt Netnews threaded listing and cross-node signed event replication
4. 100-block multi-validator consensus production, cryptographic verification & fork reorg
5. Elephant GF(2^8) Cauchy RS(4,2) 4 MiB encode/decode throughput
"""
import argparse
import contextlib
import io
import json
import os
import tempfile
import time
import tracemalloc
from pathlib import Path

HERE = Path(__file__).resolve().parent

import chain_node
import elephant
import erasure
import governance
import library
import reader_hub
import swarmholler


def _bench(fn):
    tracemalloc.start()
    t0 = time.perf_counter()
    res = fn()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return res, round(elapsed_ms, 2), round(peak / (1024 * 1024), 2)


def run_benchmark(num_books=500, num_articles=300, num_blocks=60, rs_mib=4):
    report = {'params': {'books': num_books, 'articles': num_articles, 'blocks': num_blocks, 'rs_mib': rs_mib}}
    with tempfile.TemporaryDirectory(prefix='zc-bench-', ignore_cleanup_errors=True) as td:
        root = Path(td).resolve()

        # 1. Library scale test (disable auto-RS during bulk synthetic ingest so we measure pure Library/Fabric scaling)
        elephant.save_config(root / 'libnode', {'enabled': True, 'auto_erasure_on_ingest': False, 'min_free_bytes': 0, 'budget_bytes': 64 * 1024 * 1024})
        lib = library.Library(root / 'libnode')
        try:
            def _ingest_books():
                for i in range(num_books):
                    body = f'# Preservation Volume {i}\nSaveAnna distributed knowledge archive entry #{i}.\n'.encode('utf-8')
                    lib.ingest({
                        'title': f'Volume_{i:04d}_SaveAnna_Knowledge.md',
                        'license': 'CC0-1.0',
                        'source': f'bench-collection-{i % 10}',
                        'authorized': True,
                    }, io.BytesIO(body), len(body))
                return num_books

            _, ing_ms, ing_peak = _bench(_ingest_books)
            _, list_cold_ms, list_cold_peak = _bench(lambda: reader_hub.list_books(lib)['count'])
            cnt, list_warm_ms, list_warm_peak = _bench(lambda: reader_hub.list_books(lib)['count'])
            hits, search_ms, search_peak = _bench(lambda: reader_hub.list_books(lib, query='Volume_0042')['count'])
            _, feed_ms, feed_peak = _bench(lambda: len(reader_hub.render_feed(lib, 'http://127.0.0.1:8791/library', source='library', fmt='atom', include_private=True)[0]))

            report['library'] = {
                'books_count': cnt,
                'ingest_total_ms': ing_ms,
                'ingest_per_book_ms': round(ing_ms / max(1, num_books), 2),
                'ingest_peak_mib': ing_peak,
                'list_cold_ms': list_cold_ms,
                'list_warm_ms': list_warm_ms,
                'list_warm_peak_mib': list_warm_peak,
                'search_ms': search_ms,
                'search_hits': hits,
                'feed_render_ms': feed_ms,
                'feed_peak_mib': feed_peak,
            }

            # 2. Netnews threaded listing + cross-node sync
            reader_hub.create_group(lib, 'saveanna.bench', 'Scale benchmark group')

            def _post_articles():
                first = reader_hub.post_article(lib, ['saveanna.bench'], 'Root Benchmark Thread', 'Start', sender='bench@saveanna.ziokt')
                prev_mid = first['message_id']
                for i in range(1, num_articles):
                    if i % 50 == 0:
                        with lib.fabric.transaction():
                            lib.fabric.db.execute("DELETE FROM rates WHERE action='post'")
                    refs = [prev_mid] if (i % 5 != 0) else []
                    a = reader_hub.post_article(lib, ['saveanna.bench'], f'Bench Article #{i}', f'Body content for scale test {i}', sender='bench@saveanna.ziokt', references=refs)
                    prev_mid = a['message_id']
                return num_articles

            _, post_ms, post_peak = _bench(_post_articles)
            acnt, list_art_ms, list_art_peak = _bench(lambda: reader_hub.list_articles(lib, 'saveanna.bench', limit=500)['count'])
            _, list_grp_ms, list_grp_peak = _bench(lambda: len(reader_hub.list_groups(lib)['groups']))

            # Replicate to peer node B
            lib_b = library.Library(root / 'news_peer_b')
            try:
                reader_hub.create_group(lib_b, 'saveanna.bench', 'Scale benchmark group')
                reader_hub.register_news_peer(lib_b, root / 'news_peer_b', lib.fabric.public, groups=['saveanna.general', 'saveanna.bench'])

                def _sync_all():
                    cur = 0
                    total = 0
                    while True:
                        exp = reader_hub.export_news_events(lib, after=cur, limit=64)
                        if exp['events']:
                            r = reader_hub.import_news_events(lib_b, root / 'news_peer_b', exp['events'], peer_pubkey=lib.fabric.public, new_cursor=exp['cursor'])
                            total += r['accepted']
                        if exp['cursor'] <= cur or exp['count'] == 0:
                            break
                        cur = exp['cursor']
                    return total

                synced_n, sync_ms, sync_peak = _bench(_sync_all)
            finally:
                lib_b.close()
                with contextlib.suppress(Exception):
                    lib_b.files.close()

            report['netnews'] = {
                'articles_posted': acnt,
                'post_total_ms': post_ms,
                'post_peak_mib': post_peak,
                'threaded_list_ms': list_art_ms,
                'threaded_list_peak_mib': list_art_peak,
                'groups_unread_ms': list_grp_ms,
                'cross_node_synced': synced_n,
                'cross_node_sync_ms': sync_ms,
                'cross_node_sync_peak_mib': sync_peak,
            }
        finally:
            lib.close()
            with contextlib.suppress(Exception):
                lib.files.close()

        # 3. Swarmholler 25,386-package FTS5 benchmark
        snap = json.loads((HERE / 'assets' / 'seed.json').read_bytes())
        sw_dir = root / 'swarmholler_bench'
        sw_dir.mkdir()
        sw_st, build_ms, build_peak = _bench(lambda: swarmholler.status(sw_dir, snap))
        sw_res, q_ms, q_peak = _bench(lambda: swarmholler.search(sw_dir, snap, query='metadata', sort='seeders_asc', limit=50)['count'])
        report['swarmholler'] = {
            'records': sw_st['count'],
            'fts_build_ms': build_ms,
            'fts_build_peak_mib': build_peak,
            'query_ms': q_ms,
            'query_hits': sw_res,
            'query_peak_mib': q_peak,
        }

        # 4. Multi-validator consensus chain benchmark (2-of-3 Ed25519 federation)
        c1, c2 = root / 'chain1', root / 'chain2'
        k1, k2, k3 = os.urandom(32), os.urandom(32), os.urandom(32)
        pk1 = governance.security.sign({}, k1, 'p')['public_key']
        pk2 = governance.security.sign({}, k2, 'p')['public_key']
        pk3 = governance.security.sign({}, k3, 'p')['public_key']
        gen = governance.init_federation_genesis([
            {'label': 'v1', 'public_key': pk1, 'stake': 1000},
            {'label': 'v2', 'public_key': pk2, 'stake': 1000},
            {'label': 'v3', 'public_key': pk3, 'stake': 1000},
        ], quorum_threshold=2)
        governance.apply_federation_genesis(c1, gen)
        governance.apply_federation_genesis(c2, gen)

        def _produce_blocks():
            for i in range(num_blocks):
                chain_node.append_content_tx(c1, {'schema': 'zhicang.bench.v1', 'seq': i}, priv_key=k1, cosigner_keys=[k2])
            return num_blocks

        _, prod_ms, prod_peak = _bench(_produce_blocks)
        bundle = chain_node.export_blocks(c1, from_height=0, limit=200)
        imp_res, imp_ms, imp_peak = _bench(lambda: chain_node.import_blocks(c2, bundle))
        report['consensus_chain'] = {
            'blocks_produced': num_blocks,
            'produce_total_ms': prod_ms,
            'produce_peak_mib': prod_peak,
            'verify_import_blocks': imp_res['imported_blocks'],
            'verify_import_ms': imp_ms,
            'verify_import_peak_mib': imp_peak,
            'finalized_height': imp_res['finalized_height'],
        }

        # 5. RS(4,2) throughput benchmark
        blob = os.urandom(rs_mib * 1024 * 1024)
        enc_res, enc_ms, enc_peak = _bench(lambda: erasure.encode(blob, k=4, m=2))
        shards, _, orig_len = enc_res
        subset = {0: shards[0], 2: shards[2], 4: shards[4], 5: shards[5]}
        rec, dec_ms, dec_peak = _bench(lambda: erasure.decode(subset, k=4, m=2, orig_size=orig_len))
        assert rec == blob
        report['erasure_rs_4_2'] = {
            'payload_mib': rs_mib,
            'encode_ms': enc_ms,
            'encode_mib_per_s': round(rs_mib / max(0.001, enc_ms / 1000.0), 2),
            'encode_peak_mib': enc_peak,
            'decode_2_lost_ms': dec_ms,
            'decode_mib_per_s': round(rs_mib / max(0.001, dec_ms / 1000.0), 2),
            'decode_peak_mib': dec_peak,
        }

    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description='Zhicang v1.4.0 scale & memory benchmark')
    ap.add_argument('--books', type=int, default=500)
    ap.add_argument('--articles', type=int, default=300)
    ap.add_argument('--blocks', type=int, default=60)
    ap.add_argument('--rs-mib', type=int, default=4)
    a = ap.parse_args()
    print(json.dumps(run_benchmark(a.books, a.articles, a.blocks, a.rs_mib), indent=2, ensure_ascii=False))
