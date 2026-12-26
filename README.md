<div align="center">

# ◩ 知藏 · Zhicang

**Local-First, Privacy-Preserving Distributed Digital Library, Archive Observatory & Knowledge Network**

[![Version](https://img.shields.io/badge/version-1.4.1-156653.svg)](./CHANGELOG.md)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20BSD-2b6cb0.svg)](#installation)
[![Crypto](https://img.shields.io/badge/release%20trust-ML--DSA--65%20%2B%20Ed25519-6b46c1.svg)](#security--verification)
[![Default Proxy](https://img.shields.io/badge/default%20proxy-Ziokt%20Reciprocal%20Multi--Hop%20%7C%20Fail--Closed-d97706.svg)](#privacy--anti-tracing)
[![Standards](https://img.shields.io/badge/standards-BagIt%20%7C%20OPDS%20%7C%20NNTP%20%7C%20Atom%2FRSS%20%7C%20MCP-0f766e.svg)](#open-standards)

**English** · **[简体中文](./README.zh-CN.md)** · [Quick Start](#installation) · [Screenshots](#screenshots) · [Architecture](#architecture) · [Privacy](#privacy--anti-tracing) · [CLI & GUI](#interfaces) · [Benchmarks](#benchmarks) · [Changelog](./CHANGELOG.md)

</div>

---

**Zhicang (知藏)** is a self-contained, local-first distributed digital library and preservation node built on the **Ziokt** native stack. Born out of the Save Anna digital preservation crisis, Zhicang goes beyond a torrent monitor or e-book manager: every standalone installation operates as a full **Ziokt instance** combining multi-format reading, encrypted personal annotations, threaded Netnews discussion spaces, open syndication feeds, fine-grained Reed–Solomon cold redundancy, verifiable catalog commitments on the independent **SaveAnna** chain, and default fail-closed multi-hop privacy routing.

> **Independent Network Notice**: Zhicang's **SaveAnna** chain is an independent community preservation ledger within the Ziokt ecosystem and has no official affiliation with Anna's Archive or the Save Anna website. Built-in public catalog statistics (`assets/seed.json`) represent a community-observed snapshot, not files hosted on your machine.

---

## 核心能力 / Features

| Domain | Capabilities |
| :--- | :--- |
| **Ziokt Library Reader** | Native cross-platform reading for **EPUB 3** (TOC + cover), **PDF** (`pypdfium2` / `pypdf` / `pdftotext` / stdlib `/FlateDecode` fallback), **CBZ Comics** (`ComicInfo.xml` + zip-bomb & pixel-bound guards), **Markdown**, **HTML** (script-stripped), **TXT**, and **ZIP+Text**. Single-artifact ceiling raised to **256 MiB** (`128 MiB` reader source, `64 MiB` SafeFS). |
| **Encrypted Personal Assets** | Bookmarks, reading notes, reading progress, and collections (*藏书夹*) are locally encrypted via **HKDF-SHA256 + AES-GCM** (`ziokt.library_personal`), paired with BCP-47 multilingual bibliography (`ziokt.library_metadata`). |
| **Ziokt Netnews & NNTP** | Threaded Usenet-style discussion groups (`saveanna.general`, `saveanna.endangered`, `zhicang.library`, `zhicang.governance`) with `References` trees, book attachments, optional loopback **RFC 3977 NNTP** server (Thunderbird/Pan/Slrn), and **cross-node signed Fabric event replication**. |
| **Open Syndication & Visibility Control** | Native **Atom 1.0**, **RSS 2.0**, **JSON Feed 1.1**, **OPML 2.0**, and **OPDS 1.2**, plus an anonymous external RSS/Atom reader (XXE/`DOCTYPE` blocked). Unauthenticated `/feeds/*` endpoints strictly serve `@anonymous` public items so private books never leak. |
| **Reciprocal Community Multi-Hop Privacy** | Defaults to **`ziokt_multihop`** — **every user who uses community multi-hop automatically becomes a bounded mTLS 1.3 relay node inside the Ziokt Community Multi-Hop mesh** (`ziokt.peer_proxy` + `ziokt.peer_directory`, zero content keys exposed), advertising signed `ziokt.peer-advert.v1` records, supporting decentralized signed **Peer Cards** & shared-policy `PeerDirectory` gossip, 2–4 hop nested TLS 1.3 routing, and an embedded loopback SOCKS5 bridge for BitTorrent. Falls back to **Tor / I2P** and stays **Fail-Closed**. |
| **Responsive Mobile & Desktop Web UI** | Full mobile-first UX across `/library`, `/`, `/desktop`, `/explorer`, and `/manage`: fixed bottom app bar, single-pane segmented switchers (`Shelf / Reader / Notes`, `Groups / Threads / Article`), slide-over filter drawer, card-stacked catalog & block tables, safe-area insets, 44px touch targets, and zero horizontal overflow (`390×844` CI verified). |
| **SaveAnna Chain & Federation** | Cross-platform pure-Python multi-validator consensus engine (`chain_node.py`) compatible with Ziokt `ChainExplorer`: Ed25519 proposer signatures, Merkle `tx_root`, M-of-N commit quorum, cryptographic equivocation (double-sign) detection, stake-weighted atomic fork reorgs, `>= 2/3` stake finality checkpoints, and M-of-N federated governance (`governance.py`). |
| **Elephant RS(4,2) & Long-Term Preservation** | Default-enabled idle-disk pool enforcing a **1.5 GiB** disk safety floor, automatic **GF(2⁸) Cauchy RS(4,2)** cold redundancy on book ingest (`<= 32 MiB`), anti-affinity **cross-fault-domain** shard placement (`http_peer` + cold `dir_replica`), remote fetch & self-healing, **RFC 8493 BagIt** export/verify, and signed **bit-rot scrubbing**. |
| **Swarmholler & Universal Migrator** | Offline SQLite **FTS5 + BM25** search over 25,386+ catalog records with CJK substring fallback; one-click migration for **Calibre**, **Zotero**, **qBittorrent**, **BagIt**, **OPDS**, **BibTeX**, and cross-platform `.zcmigrate.zip` instance bundles. |
| **Extensible i18n & AI MCP** | Built-in `zh-CN`, `zh-TW`, `en`, `ja` with live hot-switching plus externally installable community JSON BCP-47 language packs (`ltr`/`rtl` + key fallback). **23 read-only MCP stdio tools** for AI agents. |

---

## Screenshots

Captured automatically in real graphical environments across **Linux**, **Windows**, **macOS (Apple Silicon)**, **FreeBSD 14.2**, and **Mobile Web (`390×844` touch)** via GitHub Actions CI (full screenshot bundle + 4 JSON verification reports in `zhicang-1.4.1-gui-screenshots.zip`):

| Windows · Standalone Library & EPUB 3 Reader (`/library`) | Linux · Qt6 Dark Theme Newsgroups & i18n Workbench |
| :---: | :---: |
| ![Windows Web Library Reader](docs/screenshots/web-windows-library-epub.png) | ![Linux Qt6 Dark Newsgroups](docs/screenshots/qt-linux-dark-newsgroups-en.png) |
| **macOS Apple Silicon · CBZ Comic Sepia Reader (`/library`)** | **FreeBSD 14.2 · Native PyQt6 Desktop Client (Real Daemon)** |
| ![macOS Library Comic Reader](docs/screenshots/web-darwin-library-comic.png) | ![FreeBSD 14.2 Native PyQt6](docs/screenshots/qt-freebsd-light-reader-comic.png) |

### Mobile Web UI (`390×844` Touch Viewport)

| Observatory Card-List (`/`) | Full-Screen Reader (`/library`) | Threaded Netnews (`/library`) | Workbench & Filter Drawer (`/desktop`) |
| :---: | :---: | :---: | :---: |
| ![Mobile Home](docs/screenshots/web-linux-mobile-home.png) | ![Mobile Library Reader](docs/screenshots/web-linux-mobile-library-reader.png) | ![Mobile Netnews](docs/screenshots/web-linux-mobile-library-news.png) | ![Mobile Desktop Workbench](docs/screenshots/web-linux-mobile-desktop.png) |

---

## Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  Interfaces:  Web /library · Web /desktop · Qt6 · Tk · CLI · 23 MCP Tools  │
├─────────────────────────────────┬──────────────────────────────────────────┤
│  Knowledge & Community Layer    │  Preservation & Consensus Layer          │
│  • Ziokt Library (7 formats)    │  • Dual-Copy Archive (Content Fabric+UFS)│
│  • AES-GCM Personal Annotations │  • Elephant RS(4,2) Cross-Fault-Domain   │
│  • Netnews + RFC 3977 NNTP      │  • SaveAnna Multi-Validator Chain + Reorg│
│  • Atom/RSS/JSON/OPML/OPDS 1.2  │  • Swarmholler FTS5 + BagIt + Scrubbing  │
│  • Extensible BCP-47 i18n       │  • Federated M-of-N Governance & CBB     │
├─────────────────────────────────┴──────────────────────────────────────────┤
│  Default Fail-Closed Transport: Ziokt Community Multi-Hop (2–4x TLS 1.3)   │
│  Fallback: Tor SOCKS5 (Remote DNS) · I2P SAM 3.1 / HTTP · Custom SOCKS5    │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Installation

### Linux / macOS / FreeBSD / OpenBSD / NetBSD

```bash
curl -fsSL https://cp.2u.quest/zhicang/install.sh | bash
```

- Verifies SHA-256 and `ML-DSA-65 + Ed25519` ZSA publisher signature before launch.
- Set `ZC_HOME` for a custom directory, `ZC_PORT` (default `8791`), or `ZC_INSTALL_GUI=1` to install Qt6 + desktop shortcut.

### Windows 10 / 11 (PowerShell)

```powershell
irm https://cp.2u.quest/zhicang/install.ps1 | iex
# Optional: local bundle with native Qt6 GUI and Start Menu shortcut
.\install.ps1 -BundlePath .\zhicang-1.4.1.zsa -InstallQt -InstallShortcut
```

### Run from Source or `.zsa` Archive (Any OS, Python 3.11+)

All release archives use universal `ZIP_DEFLATED` and extract cleanly with standard `unzip` or Python `zipfile`:

```bash
unzip zhicang-1.4.1.zsa -d ./zhicang-release
cd ./zhicang-release/zhicang
python3 -m pip install -r requirements.txt      # or requirements-gui.txt for Qt6
python3 run.py                                  # starts local daemon on 127.0.0.1:8791
```

---

## Interfaces

Once running on `127.0.0.1:8791` (loopback-only by default):

- **Library, Multi-Format Reader, Netnews & Feeds**: `http://127.0.0.1:8791/library`
- **qBittorrent-Style Desktop Workbench**: `http://127.0.0.1:8791/desktop`
- **Public Archive Observatory**: `http://127.0.0.1:8791/`
- **SaveAnna Blockchain Explorer**: `http://127.0.0.1:8791/explorer`
- **Native Desktop GUI (`Qt6 → Tk → Web`)**:
  ```bash
  python3 gui.py --start-server        # auto-selects best native backend
  python3 gui.py --install-shortcut    # creates OS launcher (.desktop / .app / .cmd)
  ```
- **Full-Featured CLI (`cli.py`)**:
  ```bash
  python3 cli.py status --lang en
  python3 cli.py privacy status
  python3 cli.py privacy peer-card > my-relay-card.json
  python3 cli.py privacy join-peer peer-relay-card.json
  python3 cli.py library import ./book.epub
  python3 cli.py library visibility <book_id> public   # opt-in to public local feeds
  python3 cli.py news groups
  python3 cli.py news sync <peer_pubkey_or_url>
  python3 cli.py i18n template --base en > fr.json && python3 cli.py i18n install fr.json
  ```
- **MCP Agent Interface**: See [`mcp-config.example.json`](./mcp-config.example.json) (`python3 mcp.py`, 23 read-only tools).

---

## Privacy & Anti-Tracing

Zhicang operates **Fail-Closed** by default (`mode: "ziokt_multihop"`, `allow_clearnet_fallback: false`):

1. **Reciprocal Ziokt Community Multi-Hop Network (Default)**: **Every Zhicang user who uses `ziokt_multihop` is automatically part of the community multi-hop network.** On daemon startup, each standalone instance auto-provisions persistent Ed25519 + mTLS 1.3 credentials (`private/multihop/`) and launches a bounded `ziokt.peer_proxy.proxy_server` + `ziokt.peer_directory` relay (holding zero community content keys, bounded by `max_connections`/`max_bytes`/`max_seconds`). Outbound traffic routes through 2–4 nested TLS 1.3 `MemoryBIO` peer relays (automatically excluding self) via shared-policy `PeerDirectory` gossip or signed decentralized **Peer Cards**, with pinned SHA-256 fingerprints, remote DNS (`remote_dns_only: true`), and an embedded loopback RFC 1928 SOCKS5 bridge for BitTorrent. Disabling reciprocal relay participation disables community multi-hop routing.
2. **Automatic Onion Fallback**: If no community multi-hop relays are configured yet, automatically uses a local **Tor** (`9050`/`9150`) or **I2P** (`7656`/`4444`) proxy when running.
3. **Fail-Closed Protection**: When neither Ziokt Multi-Hop nor Tor/I2P is reachable, outbound clearnet connections are blocked (`PRIVACY_BLOCKED`) unless the operator explicitly opts in (`ZC_ALLOW_CLEARNET=1` or `clearnet_opt_in`).

---

## Security & Verification

- **Dual-Mode PQ Release Integrity**: Every release is signed under `Ziokt-TNS` (`PQ Standard`: **ML-DSA-65 + Ed25519**). Run `python3 -c "import identity; print(identity.verify_release())"` or pin `ZC_PUBLISHER=<publisher.id>` before startup.
- **Feed Visibility Control**: All imported books default to `visibility: "private"` and are excluded from unauthenticated `/feeds/*` endpoints. Pass `Authorization: Bearer <admin.key>` to read private feeds or toggle individual books to `public`.
- **Federation Launch Guard**: [`SaveAnna-federation.json`](./SaveAnna-federation.json) is a schema template (`template_only: true`). Use `governance.init_federation_genesis(...)` with real distinct steward keys; placeholder strings are strictly rejected.

---

## Open Standards

| Standard | Endpoint / Module |
| :--- | :--- |
| **RFC 8493 BagIt** | `POST /api/bagit`, `POST /api/bagit-verify` (`preservation.py`) |
| **RFC 3977 NNTP** | Loopback `127.0.0.1:8119` opt-in (`reader_hub.py`) |
| **Atom 1.0 / RSS 2.0 / JSON Feed 1.1 / OPML 2.0** | `/feeds/{all,library,netnews}.{atom,rss,json}`, `/feeds/subscriptions.opml` |
| **OPDS 1.2** | `GET /opds` |
| **Prometheus OpenMetrics 0.0.4** | `GET /metrics` |
| **Model Context Protocol (MCP)** | `python3 mcp.py` (23 read-only JSON-RPC stdio tools) |

---

## Benchmarks

Measured with `python3 benchmark_scale.py --books 1000 --articles 300 --blocks 100 --rs-mib 4` on a single 2-vCPU Linux node (`tracemalloc` peak Python heap):

| Workload | Scale | Latency | Peak Heap |
| :--- | :--- | :--- | :--- |
| Library Ingest (Fabric + UFS) | 1,000 books | 25.4 ms/book | 0.48 MiB |
| Library `list_books` (cached) | 1,001 books | 87.7 ms | 4.57 MiB |
| Atom 1.0 Feed Rendering | 1,001 books | 29.1 ms | 0.59 MiB |
| Swarmholler FTS5 Index / Query | 25,386 packages | 194.5 ms / 23.8 ms | 3.50 / 0.13 MiB |
| Netnews Threaded List / Unread Count | 300 articles | 12.4 ms / 1.7 ms | 0.90 MiB |
| Netnews Cross-Node Signed Sync | 301 events | 344.3 ms | 0.56 MiB |
| Multi-Validator Consensus Verify + Finality | 100 blocks (2-of-3) | 258.4 ms | 0.14 MiB |
| Pure-Python GF(2⁸) RS(4,2) Encode / Decode | 4 MiB (2/6 lost) | 4.14 s / 5.09 s | 7.0 / 8.0 MiB |

---

## Testing & Verification

```bash
python3 -m unittest test test_v02 test_v03 test_v04 test_v06 test_v07 test_v08 \
  test_v09 test_v10 test_v12 test_v13 test_v14 test_platform test_gui -v
python3 benchmark_scale.py --books 1000 --articles 300 --blocks 100 --rs-mib 4
```

For full version history, see **[`CHANGELOG.md`](./CHANGELOG.md)**.
