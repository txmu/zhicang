# Changelog

All notable changes to **Zhicang (知藏 · Ziokt Library & Netnews)** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

---

## [1.4.1] - 2026-12-26

### Added
- **Reciprocal Ziokt Community Multi-Hop Network Participation (`privacy.py`, `app.py`, `cli.py`, `gui_core.py`, `gui_qt.py`, `gui_tk.py`, `desktop.html`, `manage.html`, `i18n.py`)**:
  - Every standalone Zhicang user using `ziokt_multihop` now **automatically participates as a live, bounded mTLS 1.3 relay hop** inside the Ziokt Community Multi-Hop network (holding zero community content keys, bounded by `max_connections`/`max_bytes`/`max_seconds`, strictly protected by `ziokt.protocol.make_private` on POSIX & Windows DACLs).
  - Auto-provisions persistent Ed25519 signing identity + ECDSA P-256 CA & TLS 1.3 leaf cert under `private/multihop/`, auto-starts `ziokt.peer_proxy.proxy_server` + `ziokt.peer_directory.PeerDirectory` + `DiscoveryWorker` on daemon startup (strictly disabled in `HOSTED` mode), and isolates `PeerDirectory` SQLite roots per `(owner, community_id)` to prevent rollback collisions while preserving per-community rollback protection.
  - Enforces **reciprocal participation**: disabling `multihop_participate_as_relay` blocks `ziokt_multihop` outbound routing (`multihop_requires_reciprocal_relay`).
  - Added signed decentralized **Peer Cards** (`Ziokt/Zhicang/multihop-peer-card/v1`) and shared-policy community mesh enrollment (`create_community_mesh_policy` / `join_community_mesh`), exposed via `/api/privacy` (`relay_start`, `relay_stop`, `relay_sync`, `peer_card`, `join_peer`, `join_mesh`), `cli.py privacy relay|peer-card|join-peer`, Qt6/Tk/Web Privacy tabs, and status bars.
  - Added real 3-node reciprocal mesh + 3-node Peer Card end-to-end TLS 1.3 forwarding verification in `test_v14.py` (all 3 nodes simultaneously act as both multi-hop clients and relays for each other, automatically excluding self).
- **Mobile Web UI Overhaul (`library.html`, `index.html`, `desktop.html`, `explorer.html`, `manage.html`, `ci_verify_gui.py`)**:
  - **`/library`**: Added compact collapsible mobile header + menu drawer, native-app style fixed bottom navigation bar with safe-area insets (`env(safe-area-inset-bottom)`), per-view segmented sub-pane switchers (`Shelf / Reader / Notes`, `Groups / Threads / Article`, `Feeds / Preview`) with automatic pane switching on tap, 44px touch targets, and 16px mobile inputs preventing iOS zoom.
  - **`/` & `/explorer`**: Replaced rigid fixed-height nav headers with horizontally scrollable pill bars and transformed wide data tables into responsive `data-label` card lists below `680px` / `640px` for zero horizontal scrolling on phones.
  - **`/desktop`**: Unlocked mobile vertical scrolling, added a slide-over mobile filter drawer (`#btnMobFilters` + backdrop) restoring full sidebar filtering on smartphones, plus live reciprocal multi-hop relay & Peer Card controls in Tab 4.
  - **`/manage`**: Mobile pill navigation, full-width 16px touch controls, and a dedicated Reciprocal Multi-Hop Relay management section.
  - Extended `ci_verify_gui.py` with automated `390×844` touch-viewport Playwright checks across `/`, `/library`, `/desktop`, and `/explorer` asserting zero horizontal overflow and capturing mobile screenshots across OSes.

---

## [1.4.0] - 2026-12-26

### Fixed
- **ZSA Universal ZIP Compatibility (`build_release.py`)**: Removed legacy ZIP-LZMA (`compress_type=14`) compression on `native/etp` left over from the obsolete 8 MiB era. All files in `zhicang-1.4.0.zsa` now use universal `ZIP_DEFLATED` (PKZIP 2.0), ensuring `unzip` on Linux, macOS, Windows Explorer, FreeBSD, and Python `zipfile` all extract 100% of signed files with zero missing entries. Added automated post-pack extraction + SHA-256 verification.
- **Local Feed Private-Bibliography Visibility Isolation (`reader_hub.py`, `app.py`)**: Unauthenticated `GET /feeds/{all,library,netnews}.{atom,rss,json}` and `/feeds/subscriptions.opml` now render strictly under `@anonymous` visibility so private books never leak. Books remain `private` by default and can be explicitly published/withdrawn via separate immutable public catalog records (`pub-...`), while owner-authenticated requests (`Authorization: Bearer <admin.key>`) include private entries (`Vary: Authorization`).
- **Windows DACL Lockdown & Single-Thread TLS Stream Bridge (`privacy.py`, `test_v14.py`)**: Replaced multi-threaded socket pumping in `MultiHopSocksBridge` with a single-threaded `select` event loop respecting `ziokt.peer_proxy.TLSStream`'s `MemoryBIO` contract and TLS 1.3 `NewSessionTicket` frames; enforced `ziokt.protocol.make_private` DACLs on Windows TLS fixtures.
- **Large-Scale Library Performance (`reader_hub.py`)**: Cached synced book MIME formats across `list_books`/`render_feed`, hoisted per-MIME i18n label lookups outside the per-book loop (cutting 1,001-book `list_books` latency from ~606 ms to ~88 ms), and replaced per-group article body loads with a single SQL aggregate for Netnews unread counts.

### Added
- **Default Ziokt Community Multi-Hop Proxy (`privacy.py`)**: Switched the default proxy mode from `auto_onion` to `ziokt_multihop`, integrating Ziokt's native `ziokt.peer_proxy` (2–4 nested TLS 1.3 `MemoryBIO` hops with pinned SHA-256 certificate fingerprints) and `ziokt.peer_directory` (signed peer discovery + ANO route admission), plus an embedded loopback RFC 1928 SOCKS5 bridge (`MultiHopSocksBridge`) for BitTorrent / `libtorrent`. Automatically falls back to Tor / I2P when multi-hop peers are not yet configured, while preserving strict Fail-Closed protection against clearnet IP leaks.
- **Production Multi-Validator Consensus & Fork-Choice Engine (`chain_node.py`, `governance.py`)**:
  - Canonical block headers with SHA-256 Merkle `tx_root`, `validator_set_hash`, integer PoS stake weights, Ed25519 proposer signatures (`Ziokt/Zhicang/chain-block/v1`), and M-of-N commit attestations (`Ziokt/Zhicang/chain-commit/v1`).
  - Strict block import verification rejecting forged hashes/weights, unauthorized or revoked proposers/committers/publishers, and insufficient validator quorum.
  - Permanent cryptographic equivocation (double-signing) detection and evidence logging (`equivocations` table).
  - Full candidate side-branch storage (`block_store` / `tx_store`), deterministic heavy-chain + height + lexicographic hash tie-breaker fork choice, atomic canonical reorganization (reorg), and `>= 2/3` stake finality checkpoint protection (`finalized_height`).
  - Marked `SaveAnna-federation.json` explicitly as `template_only: true` and added `governance.validate_federation_genesis` / `init_federation_genesis` / `apply_federation_genesis` to reject placeholder steward keys.
- **Elephant Cross-Fault-Domain Scheduling & Auto-RS on Ingest (`elephant.py`, `library.py`)**:
  - Added `auto_erasure_on_ingest` (default enabled for books `<= 32 MiB` above the 1.5 GiB disk safety floor).
  - Added fault-domain registry (`http_peer` + `dir_replica`), anti-affinity stripe placement planner (`plan_stripe_placement`), exact domain-failure survivability scoring (`compute_resilience`), remote shard push (`distribute_erasure_object`), and remote shard fetch + RS(4,2) self-healing recovery (`GET /api/elephant-shard/<sha256>`).
- **Cross-Node Ziokt Netnews Replication (`reader_hub.py`, `app.py`, `cli.py`)**: Wired Ziokt Content Fabric's signed `export`/`ingest` event stream with persistent pinned peers (`netnews-peers.json`), incremental cursors, `/api/news/sync/export`, and `zhicang-cli news peers / peer-add / sync`.
- **Reproducible Scale & Memory Benchmark (`benchmark_scale.py`)** and **FreeBSD 14.2 Real Daemon + Pure-Python XWD-to-PNG CI Screenshots (`ci_verify_gui.py`)**.

---

## [1.3.0] - 2026-12-26

### Added
- **Ziokt Library Multi-Format Reader (`reader_hub.py`, `library.html` [`GET /library`])**: Symmetric support across Linux, Windows, macOS, and BSD for EPUB 3 (TOC + cover), PDF (`pypdfium2` / `pypdf` / `pdftotext` / pure-Python `/FlateDecode` fallback + sandboxed viewer), CBZ comics (`ComicInfo.xml`, zip-bomb & pixel-bound guard), Markdown, HTML (script-stripped), TXT, and ZIP+Text.
- **AEAD-Encrypted Personal Reading Assets**: Reused `ziokt.library_personal.PersonalLibrary` (HKDF-SHA256 + AES-GCM) for bookmarks, notes, reading progress, and collections, plus `ziokt.library_metadata` for BCP-47 multilingual bibliography.
- **Ziokt Netnews & Loopback RFC 3977 NNTP**: Pre-seeded `saveanna.general`, `saveanna.endangered`, `zhicang.library`, and `zhicang.governance` with `References` threading, read/unread sync, full-text search, book object attachments, and optional loopback NNTP server.
- **RSS 2.0 / Atom 1.0 / JSON Feed 1.1 / OPML 2.0**: Native feeds via `ziokt.content_feeds` plus anonymous external feed reader with XXE/`DOCTYPE` rejection.
- **Full CLI (`cli.py`) & Extensible i18n (`i18n.py`)**: Built-in `zh-CN`, `zh-TW`, `en`, `ja` plus dynamically installable external BCP-47 JSON community language packs (`ltr`/`rtl` + key fallback). Expanded read-only MCP tools to **23**.
- **Smashed Legacy 8/16/64 MiB Caps**: Raised `app_center.MAX_ARTIFACT` & `artifacts.MAX_ARTIFACT` & `reader_hub.MAX_BOOK_READ_BYTES` to **256 MiB**, `library_formats.MAX_SOURCE` to **128 MiB**, and `safefs.MAX_FILE` to **64 MiB** (matching Ziokt F909).

---

## [1.2.0] - 2026-12-26

### Added
- **Fail-Closed Anonymity Routing (`privacy.py`)**: Default Tor / I2P SAM 3.1 / RFC 1928 remote-DNS SOCKS5 routing with clearnet fallback disabled by default and BitTorrent `anonymous_mode` hardening.
- **Federated M-of-N Governance (`governance.py`)**: Ed25519 signed `add_publisher`, `add_validator`, `revoke_publisher`, `rotate_key`, and `set_quorum` proposals.
- **Cross-Platform SaveAnna Chain & Full Ziokt Instance (`chain_node.py`, `ziokt_instance.py`)**: Pure-Python SQLite SaveAnna chain compatible with `ChainExplorer` plus 12-subsystem Ziokt instance bootstrap (including CBB bulletins and portable TNS discovery).
- **Default-ON Elephant + GF(2⁸) Cauchy RS(4,2) Cold Redundancy (`erasure.py`, `elephant.py`)**: Fine-grained 1 MiB stripes -> 256 KiB shards surviving any 2/6 shard losses while enforcing the 1.5 GiB disk safety floor.
- **Universal Mass-Market Migrator (`migrator.py`)**: Folder/EPUB, Calibre `metadata.db`, Zotero `zotero.sqlite`, qBittorrent `.torrent`, BagIt ZIP, OPDS 1.2, BibTeX, and `.zcmigrate.zip` full instance migration bundles.

---

## [1.1.0] - 2026-12-25

### Added
- **Cross-Platform Desktop GUI Suite (`gui.py`, `gui_qt.py`, `gui_tk.py`, `desktop.html`)**: qBittorrent/BitComet-style 3-pane workbench in native Qt6 (PySide6/PyQt6 Light/Dark Fusion), zero-dependency native `tkinter.ttk`, and offline Web `/desktop`, with OS desktop shortcut installers (`.desktop`, `Zhicang.app`, `Zhicang GUI.cmd`) and 4-OS GitHub Actions GUI CI verification.

---

## [1.0.1] - 2026-12-25

### Added
- **4-OS Compatibility Layer (`platform_compat.py`, `run.py`, `install.ps1`)**: Native support for Linux, Windows 10/11 (`PortableConfinedFiles` anti-traversal/reparse guard), macOS, and FreeBSD/OpenBSD/NetBSD, plus `GET /api/platform` and MCP `platform` tool.

---

## [1.0.0] - 2026-12-25

### Added
- **Long-Term Archival Standards (`preservation.py`)**: RFC 8493 BagIt ZIP export/verification, signed bit-rot scrubbing (`Ziokt/Zhicang/scrub/v1`), OPDS 1.2 catalog (`GET /opds`), and Prometheus OpenMetrics (`GET /metrics`).
- **Elephant Content-Addressed Shards & Challenge-Response Storage Proofs (`attest.py`)**: Anti-replay random byte-slice storage challenges (`Ziokt/Zhicang/challenge/v1`).
- **Swarmholler Range/Sort Filters & SaveAnna Explorer Catalog Timeline (`explorer.py`)**: Upgraded bundled Ziokt runtime to Fluorine 9.0.8.

---

## [0.9.0] - 2026-12-25

### Added
- Full `swarmholler` query support in MCP, persistent `history.json` catalog seed recovery across restarts, `ZC_REVOKED_PUBLISHERS` revocation support, and Elephant allocation guard (`check_allocation`).

---

## [0.8.0] - 2026-12-25

### Added
- Built-in SaveAnna blockchain explorer (`explorer.py`, `explorer.html`), Swarmholler SQLite FTS5 offline search (`swarmholler.py`), Elephant idle-disk quota controller (`elephant.py`), multi-version catalog history seeding (`ZC_HISTORY_SEEDS`), multi-publisher support (`ZC_PUBLISHERS`), and fixed per-target attestation grouping `(chain, sha256, subject_key)`.

---

## [0.7.0] - 2026-12-24

### Added
- Unified hot-reloading BitTorrent resource policy (`bt_policy.py`) with rate limits, connection caps, queues, stall reannounce, and opt-in UPnP/NAT-PMP/LSD.
- Cross-node signed attestation receipts (`attest.py`, `Ziokt/Zhicang/attestation/v1`) with self-attestation prevention and 24-hour TTL.

---

## [0.6.0] - 2026-12-24

### Added
- Independent SaveAnna chain integration, P2P catalog distribution via BitTorrent + chain commitments, CBB signed community bulletins, dual-mode standalone/hosted PQ-signed ZSA packaging (`ML-DSA-65 + Ed25519`), and local MCP stdio librarian.
