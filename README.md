# UK and European rail ticketing demo · ISO C11

[![License: BUSL-1.1](https://img.shields.io/badge/License-BUSL--1.1-blue.svg)](LICENSE)
[![Commercial License: Negotiated Perpetual](https://img.shields.io/badge/Commercial-Perpetual%20Licence%20Available-00703c)](LICENSE)
[![CI: x86_64 + ARM64 + Windows + 8-DC Chaos](https://github.com/agentdavo/train/actions/workflows/ci.yml/badge.svg)](https://github.com/agentdavo/train/actions/workflows/ci.yml)
[![Live Benchmarks](https://img.shields.io/badge/GitHub%20Pages-Live%20Benchmarks-0ea5e9)](https://agentdavo.github.io/train/)

> **Independent Project, Licensing (BUSL-1.1 + Negotiated Perpetual Commercial Licence) & Non-Affiliation Disclaimer:** This source-available repository is released under the [Business Source License 1.1 (BUSL-1.1)](LICENSE) (`Additional Use Grant: None`, `Change Date: 2030-12-31`, `Change License: GPL-3.0-or-later`). Anyone — including Parliament, Select Committees, DfT/GBR evaluators, security assessors, and engineers — may freely inspect, compile, audit, benchmark, and test the software for **non-production use**. **All production, commercial, operator, consortium, or public-sector deployments require a negotiated commercial licence or outright perpetual commercial licence / IP buyout directly from David Smith** (external PRs are not merged without a signed CLA so single-author clean IP title is preserved). Its architecture and engineering discipline are inspired solely by the publicly documented software engineering philosophies of **John Carmack**, **Linus Torvalds**, **Tim Sweeney**, and **Sean Barrett (STB)**. **None of those individuals had any involvement in, authorship of, review of, or endorsement of this project.** All code, benchmarks, and architectural decisions are strictly our own.

---

## Watch the demo

Follow a split booking through a train change and a Delay Repay claim. Each tour was recorded separately on phone and desktop layouts. Select a GIF to open the player.

**Passenger booking** · 1:00<br>
[Phone video](https://agentdavo.github.io/train/images/passenger-ui-guide-portrait.mp4) · [Desktop video](https://agentdavo.github.io/train/images/passenger-ui-guide.mp4) · [Preview](#passenger-booking)

**Operator controls** · 0:42<br>
[Phone video](https://agentdavo.github.io/train/images/operator-portal-guide-portrait.mp4) · [Desktop video](https://agentdavo.github.io/train/images/operator-portal-guide.mp4) · [Preview](#operator-controls)

**Select Committee oversight** · 0:36<br>
[Phone video](https://agentdavo.github.io/train/images/gov-select-committee-guide-portrait.mp4) · [Desktop video](https://agentdavo.github.io/train/images/gov-select-committee-guide.mp4) · [Preview](#select-committee-oversight)

**Demo only.** Train services, payments and claims are simulated. Tickets and Wallet files are **NOT VALID FOR TRAVEL**.

## Try the local demo

Start with the [Podman quickstart](#local-demo-with-podman) or [build the executable](#build--run-quickstart). The application simulates train times, sales and service changes. No payment is taken. Tickets, barcodes and Wallet downloads are test artefacts and **NOT VALID FOR TRAVEL**.

1. Register a demo passenger at `/` so you can retrieve tickets after signing in again. Guest tickets last only while the page is open.
2. Search London King’s Cross (KGX) to Edinburgh (EDB) at 11:00 with Off-Peak selected. Compare the through price with four split tickets, pick a seat, reserve a cycle space and book. Copy the service ID from the result.
3. In a separate browser profile at `/operator/login`, choose London North Eastern Railway. In **Live operations**, paste the service ID. Preview a shorter train, apply a formation change and send a delay.
4. Return to the passenger account and refresh **Travel updates**. Check the new seat, recover each ticket and download its test passes. A qualifying delay lets you submit a test claim. Paid claims stay recorded and duplicate payouts are blocked.
5. Use `/gov/login` for read-only aggregate reports and `/docs` for the API explorer. The [historical comparison](#historical-price-comparisons-without-an-api-key) is optional.

### Local verification

| Area | Result |
|---|---|
| Operator access | 24 passenger operators signed in, saw their own summaries and signed out. Cross-operator requests were denied. |
| Routes and rolling stock | 30 corridors tested for route updates, stale revisions, formation swaps and service delays. |
| Test bookings | 30 through and 29 split orders. The two-stop Eurostar example has no intermediate split point. |
| Tickets and passes | 97 tickets scanned, 97 Apple files and 97 Google files checked, plus 28 browser downloads at issue, sign-in and recovery. |
| Service changes | All 24 operators tested with passenger sign-out and sign-in, replacement seats, delay notices, claim handling and updated passes. |
| C11 | All nine suites passed with 564 core assertions and 569 including the viewer. Linux ASan/UBSan and TSan runs also passed. |

## Rail platform architecture

Britain is about to consolidate **14 separate train-operator websites and apps** into a unified **Great British Railways** online retail platform — a 10-year procurement (`FTS 2026/S 000-120045` / `DFTO 069/25`) carrying a maximum ceiling of **£670 million ex VAT (£804 million inc VAT)**. Every major public IT failure of the past three decades — from NHS NPfIT to Post Office Horizon — shares the exact same root cause: sprawling multi-tier contractor estates running hundreds of cloud microservices where nobody understands the whole machine, accounting bugs hide between middleware hops, and taxpayers remain locked into a decade of vendor change-request bills.

The application uses 15 focused single-header libraries and one C11 entry point. An optional 3D viewer can be excluded. Its embedded directory covers 2,595 Great Britain stations. The 30 simulated corridors support operator changes and test bookings. Other GB stations use local connections. The historical fare snapshot is loaded separately at startup.

Four architectural properties explain why it is built this way — and why Parliament, HM Treasury, DfT, ORR, NAO, and CMA should treat them as non-negotiable baseline standards for UK Open Ticketing:

1. **Mathematically Immune to Horizon-Style Accounting Drift:** Every fare, railcard discount, refund, Delay Repay award, and acquiring fee is computed in checked 64-bit integer pence — **zero floating-point arithmetic anywhere in money or GIS**. Always-on release assertions enforce **`SUM(debits) == SUM(credits)`** on every double-entry journal and Hamilton Largest-Remainder **`SUM(attributions) == gross_fare_p`** across all 24 train operators and 4 railway infrastructure owners (`Network Rail`, `HS1`, `Heathrow Express`, `Eurotunnel`).
2. **Designed for Open Ticketing & Fair Market Competition:** Passengers receive **£0 booking fees**, 1-pass **Best-Fare Guidance** (Single-Leg Fares Reform, automatic NRCoT §14.2 Split-Ticketing, PAYG caps, and Flexi-8-in-28 carnets in `2.6 µs`), atomic seat + cycle booking, Apple/Google Wallet passes, unified aftercare triage, paid-but-missing-ticket recovery, and stale-feed passenger warnings. Simultaneously, `X-Rail-Retailer-ID` enforces verifiable **Open Retail Market Parity (`GBR_DIRECT == Third-Party Retailers`)** so independent retailers compete on identical regulated fares.
3. **Intrusion Defense Enforced by the Compiler & File Graph:** Security is not bolted on after launch; it is structural across our **16-file trust-boundary split**. A PCI-DSS v4.0.1 QSA audits the **entire CDE Token Vault in `824` lines** ([rail_pci_vault.h](rail_pci_vault.h), zero SQLite). An NCSC assessor audits the **entire RFC 9112 smuggling-proof HTTP engine in `1,901` lines** ([rail_http.h](rail_http.h)) completely separated from HTML templates ([rail_ui_ssr.h](rail_ui_ssr.h)) and `<zlib.h>` wallet packing ([rail_wallet.h](rail_wallet.h), `518` lines). Production containers build with `-DRAIL_NO_TESTS`, stripping every test fixture from deployed binaries, while citizen PII stays structurally unreachable from both `/operator` and 3FA Parliamentary `/gov` (`403 PRIVACY_FIREWALL` & `403 READ_ONLY_OVERSIGHT`).
4. **Live Taxpayer Unit Economics & Continuous Multi-Arch Verification:** Once cloud bloat drops to rounding error, **card acquiring basis points** dominate retail opex. Active-active 4-PSP routing (`Worldpay 38 bps`, `Adyen 40 bps`, `Checkout.com 42 bps`, `Stripe 50 bps`) surfaces exact pence-per-transaction, blended acquiring bps, 4.5% benchmark savings, **`£3.6M/yr` acquiring-spread leverage at £3bn volume**, and a live **14-DFTO legacy estate retirement counter (`X / 14`)** directly to MPs via 3FA `/gov` — continuously hardened on every commit by GitHub Actions across x86_64, **native ARM64 silicon**, Windows, and a live 8-container dual-blackout chaos drill.

![8-UK-DC Architecture and v2.1 Strict Acyclic 16-File STB DAG](images/architecture-8dc.svg)

---

## Top 50 Engineering Capabilities

### I. Performance, Silicon Efficiency & Zero-Allocation Physics (1–10)
1. **Executable size budget.** CI checks a maximum of 2 MB (2,000,000 bytes) for each stripped core and production executable. The optional fare snapshot, dynamic libraries and container layers are measured separately.
2. **Entire 8-UK-Datacenter Fleet Runs in `57.94 MB` of RAM:** Verified across 8 independent `--cpus=1 --memory=4g` Debian Slim containers (`LON-E`, `LON-W`, `MAN`, `BHX`, `BRS`, `EDB`, `LDS`, `NCL`) — each server consumes **`6.49–8.42 MB`** (`0.17%` of the `34.36 GB` fleet cap, or `1.41%` of one 4 GB server).
3. **Zero Hot-Path Heap Allocations (`hot_path_mallocs == 0`):** Every HTTP request, station gate tap, seat/cycle hold, ORCATS split, and mTLS RPC runs inside pre-allocated per-worker `rail_arena_t` slabs rewound in `O(1)` (`rail_arena_reset()`), verified across all 20 benchmarks and 391 core assertions.
4. **`537 ns` Full Signed Contactless Station Gate Tap (`93,100×` Faster Than UK 50 ms SLA):** Sustains `1.75M taps/s/core` (`3,584×` national 250k tx/s burst across 8 × 64-core servers) with deterministic p99 latency and zero GC stalls.
5. **Portable SIMD Auto-Vectorization Without Intrinsics:** Branchless `RAIL_RESTRICT` loops over `_Alignas(64)` integer arrays compile cleanly to **x86_64 AVX2 (`720` GCC loops)**, **ARM64 NEON (`479` GCC loops)**, and **RISC-V RVV** with zero architecture-locked `#ifdef` intrinsics.
6. **Empirical GCC vs. Clang/LLVM Multi-Compiler Feedback:** Compiled side by side on identical hardware every commit — GCC 12 wins stripped binary compactness (`900 KiB` ARM64 / `976 KiB` x86_64), while Clang/LLVM 14 `-O3` accelerates pure-integer hot loops (`OSGB36 46 ns`, `Dijkstra 537 ns`, `Split-DP 860 ns`, `Seat 66 ns`).
7. **Bare-Metal Cycle & Nanosecond HDR Telemetry (`rdtscp` / `cntvct_el0`):** `_Alignas(64)` per-thread metric shards eliminate `LOCK XADD` cache-line ping-pong and hot-path clock syscalls while keeping raw crypto cycle timings out of public HTTP headers (anti-timing-oracle).
8. **`66 ns` `uint64_t` 64-Stop Seat & 16-Bay Cycle Occupancy Bitmasks:** Overlapping multi-stop segment conflict checks execute in a single bitwise `AND` (`13.94M ops/s/core` = `28,544×` UK burst) with compact `SEA2` BLOB persistence.
9. **`46 ns` Pure-Integer British National Grid (`EPSG:27700`) -> WGS84 GPS (Zero `-lm`):** Degree-6 Chebyshev Q25 Airy 1830 + 7-parameter Helmert transform converts unmodified **UK DfT NaPTAN `RailReferences.csv`** Eastings/Northings at `< 0.5 m` accuracy into a `48 B/record` `O(log N)` station index (`15.8M/s/core`).
10. **`33 ns` Wait-Free 128B Atomic Binary Flight-Recorder (`21.9M/s/core`):** Fixed 2-cache-line seqlock frames with bounded 64-spin non-blocking wraparound drop stamp every ingress event with `epoch_sha256` (`0` tears across 100k multi-thread wraps) for deterministic post-incident replay.

### II. Security, Intrusion Hardening & Structural Privacy Firewalls (11–20)
11. **`824`-Line Auditable PCI-DSS v4.0.1 CDE Token Vault ([rail_pci_vault.h](rail_pci_vault.h)):** Hard compile-time isolation with **zero `<sqlite3.h>` dependency** — Visa VTS / Mastercard MDES network tokens, AES-256-GCM wrapping, keyed PAR HMAC (`RAIL_PAR_V1`), per-subject velocity limits, and immediate `rail_secure_zero()` PAN/CVV wiping (CVV never persisted).
12. **`1,901`-Line RFC 9112 Smuggling-Proof HTTP Security Core ([rail_http.h](rail_http.h)):** Isolated from HTML templates, SQLite, OpenSSL, and zlib — blocks `CL`+`TE` smuggling, CRLF header injection, duplicate `Host`, path traversal, oversized bodies, and brute-force floods via 64B-padded lock-free token buckets.
13. **`532`-Line Isolated `<zlib.h>` Wallet Module ([rail_wallet.h](rail_wallet.h)):** The **only** file in the entire repository permitted to `#include <zlib.h>` (mechanically enforced in CI), keeping ZIP/CRC32 parsing completely isolated from HTTP, storage, and CDE tiers while resolving GPS lock-screen geofences across all 2,595 official GB stations.
14. **Zero Inline `style=` & Strict Nonce-CSP (`STYLE_ATTR_COUNT = 0`):** Every SSR page (`/`, `/docs`, `/operator`, `/gov` in [rail_ui_ssr.h](rail_ui_ssr.h)) emits per-request CSPRNG CSP nonces, `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and WCAG 2.2 AA markup with zero external CDNs or third-party JS.
15. **Fail-Closed Production Root Secret & 5 Domain-Separated HKDF Subkeys:** Without `--dev`, startup refuses to boot (`EXIT=1`) unless `RAIL_MASTER_SECRET >= 32` chars is supplied, deriving isolated HKDF subkeys (`op_session`, `gov_3fa`, `mobile_jwt`, `wallet_sig`, `enterprise_ce`) and wiping all intermediates with `rail_secure_zero()`.
16. **Compile-Time Zero-PII Operator Portal (`/operator`):** `rail_operator_txn_view_t` structurally omits `subject_id`, name, email, card token, and PAR; tenant scope comes exclusively from HMAC-verified `rail_opsid`; small cells suppress below `k>=10` (both count and gross fare to prevent algebraic back-solving) and `k>=25` for Art. 9 Disabled Railcards.
17. **Three-Factor Authentication (3FA) UK Parliamentary Oversight (`/gov`):** PBKDF2-HMAC-SHA256 (`0.23%` timing parity) + RFC 6238 TOTP (step anti-replay) + single-use 60s 128-bit CSPRNG Hardware Security Key challenge (`rail_govsid` HKDF-isolated from 2FA `rail_opsid`, fail-closed replay ring, `POST /api/v1/gov/logout`), enforcing `403 READ_ONLY_OVERSIGHT` on writes and `403 PRIVACY_FIREWALL` on citizen PII.
18. **GDPR Art. 17 Crypto-Shredding vs. Statutory Tax Retention:** Per-subject AES-256-GCM DEKs (`subject_keys`, `PRAGMA secure_delete=ON`) shred PII atomically alongside PITR tombstones, mobile credential wipe, and refresh-token family revocation while preserving balanced financial ledgers.
19. **Zero-Retention GDPR Art. 9 Passenger Assist & Zero-PII ML Features:** PRM Assist coordinates station ramps via canonical 124B Big-Endian capability tokens + opaque `assist_ref` status tracking with **zero stored medical/disability PII**; 64B ML feature vectors carry zero PII and zero Art. 9 fields.
20. **Production Test-Surface Elimination (`-DRAIL_NO_TESTS`) & Hardened Auth Controls:** Strips all 5,493 lines of [rail_test_bench.h](rail_test_bench.h) out of production binaries; enforces rotating mobile refresh-token family revocation on replay, `<= 8` concurrent PBKDF2 shedder, and `SSL_CTX_set_max_early_data(0)` blocking TLS 1.3 0-RTT replay on all writes.

### III. UK Open Ticketing & Full GBR Tender (`FTS 120045-2026`) Compliance (21–30)
21. **1-Pass Best-Fare Guidance & Single-Leg Fares Reform (`2.58 µs`):** `rail_uk_best_fare_guide()` evaluates Anytime/Off-Peak/Advance, Single-Leg Reform, NRCoT §14.2 Split-Ticket DP, PAYG daily/weekly caps, and Flexi-8-in-28 carnets with **`£0` booking fee**.
22. **Verifiable Open Retail Market Parity (`GBR_DIRECT == ONLINE_TPR`):** `rail_uk_verify_market_parity()` + `X-Rail-Retailer-ID` guarantees identical regulated fares across GBR direct channels and licensed third-party retailers, audited live by ORR/CMA.
23. **Automatic UK NRCoT §14.2 Split-Ticketing Pure-Functional DP (`860 ns`):** Finds legal multi-ticket splits strictly at real calling stations (`KGX -> EDB` Anytime saves **£54.05**, `PAD -> PNZ` saves **£59.00**) while locking **one continuous physical seat** (`same_seat_leg_mask`).
24. **Concessions & Social Value Discounts (`JCP`, Child, Under-5, Companion):** Native support for Jobcentre Plus (`RAIL_RC_JCP`, 50% off, zero Art. 9 storage), Child 5–15 (50%), Under-5 (`£0`), Disabled Companion (34%), and all 10 UK National Railcards.
25. **Atomic `(Seat + Cycle)` Reservation & PRM-First Consist-Swap:** Allocates seats and dedicated 16-bay cycle spaces atomically (`rail_store_bike_hold_commit()` + `rail_store_seat_uncommit()` rollback), rejects stale seat maps via `consist_epoch` (`409 CONSIST_CHANGED`), and deterministically re-seats (**PRM Wheelchair -> First -> Standard -> standing voucher**) during short-formation swaps.
26. **Self-Service Refunds & Atomic Ticket Exchanges With Live Gateline Kill:** `POST /api/v1/mobile/bookings/{refund,exchange}` enforces NRCoT admin fee / disruption waiver, releases seat+cycle bays, persists `parent_booking_id` + balanced delta ledger, and immediately blocks refunded/exchanged UTNs at barriers (`403 TICKET_INACTIVE`).
27. **Async Passenger Assist Confirmation & No-Reply Fallback (Zero Medical PII):** Tracks opaque `assist_ref` (`PENDING_CONFIRMATION` -> `CONFIRMED` with atomic `"ASSIST_CONFIRMED"` passenger alert, OR automatic `NO_REPLY_FALLBACK` with actionable helpline next step `CALL_ASSIST_HELPLINE_0800` if station staff do not reply before deadline).
28. **Unified Aftercare Triage (`GET /api/v1/mobile/aftercare`):** Presents one clear decision surface distinguishing **Change** (price-difference check), **Refund** (ticket rules, disruption waiver & money due), and **Delay Repay** (liable `operating_toc`, 28-day NRCoT window, compensation & claim tracking).
29. **Smartphone GPS Digital PAYG for Ungated Regional Stations:** `POST /api/v1/mobile/digital-payg/{checkin,checkout}` verifies a `500 m` pure-integer station geofence (`404 OUTSIDE_GEOFENCE` outside range), derives zero-PAN HKDF `par_hash`, and feeds the unified contactless capping engine.
30. **Wallet test files.** Each ticket has a separate Apple `.pkpass` archive and Google `.jwt` file. The files support local inspection of the journey, seat, cycle bay and barcode. They lack the production issuer credentials required for installation.

### IV. Financial Integrity, Multi-DC Resilience & Day-2 Operations (31–40)
31. **Always-On Double-Entry Ledger & Hamilton ORCATS Conservation:** Checked `int64_t` arithmetic enforces `SUM(debits) == SUM(credits)` and penny-exact `SUM(attributions) == gross_fare_p` across 24 TOCs + 4 Infrastructure Owners (`NR CP7 VUC/ICC`, `HS1`, `HXI`, `ET`), SFOs, TfL Maltese Cross, retail commission, and PSP fees.
32. **4-PSP Active-Active Acquiring-BPS Optimization & 400 ms Auto-Void Fence:** Lock-free EWMA circuit breakers (`80 ns`) route across **Worldpay/FIS (38 bps), Adyen (40 bps), Checkout.com (42 bps), and Stripe (50 bps)**, auto-voiding ambiguous timeouts to prevent double charges and unlocking **`£3.6M/yr` at £3bn volume** from the 12 bps debit spread.
33. **"I've Paid — Where's My Ticket?" Idempotent Post-Payment Recovery:** `POST /api/v1/mobile/bookings/recover` inspects issuer records by `payment_intent_id` or `booking_id` — retrieving an existing ticket (`FOUND_RETRIEVED`) with zero second charge, or exposing safe idempotent `RETRY_ISSUE` / balanced `AGREE_REFUND` when issuance is unclear.
34. **Stale Live-Travel-Data Watchdog & Verify-Before-Restore Gate:** Detects HTTP-200-but-stale rail feeds via an `_Alignas(64)` atomic FSM, surfaces passenger warning banners on `/api/v1/trains/live` & `/` SSR, and **refuses restoration (`409 FRESH_DATA_NOT_VERIFIED`)** until verified post-fault fresh data arrives.
35. **14-DFTO-TOC 5-Stage Migration WITH `REVERT` Rollback & Legacy Ticket Protection:** Packs all 14 DFTO operator states (`LEGACY -> REVIEWED -> TRIAL -> SWITCHED <-> REVERT -> RETIRED`) into one `uint64_t` (`gbr_authority`), refuses `RETIRE` before `SWITCHED`, supports instant `REVERT` rollback, preserves existing booked tickets across switches, and supports atomic `DFTO -> GBR` authority novation.
36. **RSSB Life-Safety Contactless Gateline & Multi-Media UK Support:** 64B Blocked Bloom + ARMv8-fenced RCU Robin Hood Hotlist (`66 ns`) denies hotlisted `ENTRY`, **ALWAYS allows `EXIT` (zero platform crush risk)**, enforces **16** UK OSIs, Pink Validators, TfL Zones 1–9 + Project Oval daily/weekly caps, ITSO `TS 1000`, `RSPS3001` Aztec, and ToD/CTR.
37. **Offline Rural-Barrier Disruption Policy & `322 ns` 64B Offline Missed-MCT Verify:** Wait-free RCU disruption policies + canonical 64B Big-Endian signed MCT endorsements let zero-signal rural Wales/Highlands barriers validate cross-TOC acceptance completely offline (`44.5M` 7-thread reads, `0` tears).
38. **100% Read-Only Counterfactual Disruption War-Room Simulator (`320 B` Worker Stack):** Controllers simulate exact Delay Repay £ liability, k-anonymous passenger displacement, and PRM consist-swap outcomes against arena scratch before cancelling a train or imposing a Network Rail blockade.
39. **Pooled OpenSSL 3 mTLS 1.3 Binary RPC Mesh (`356 µs` EWMA) & Zero-Drop Dual-DC Failover:** Separate `--role=edge|shard|payment` processes communicate over SPIFFE X.509 mTLS 1.3 with 500 ms SWIM heartbeats (preserving `RAIL_NODE_DRAINING` during deploys), consistent-hash rings, hedged reads, and CoDel load shedding.
40. **26-Table SQLite3 WAL OLTP + Zero-`libpq` PostgreSQL 17 v3.0 Wire Client:** Embedded 26-table WAL engine with 64-slot prepared-statement cache paired with a standalone `1,517`-line pure-C11 PostgreSQL v3.0 wire protocol + RFC 7677 `SCRAM-SHA-256` client ([rail_storage_pgwire.h](rail_storage_pgwire.h), zero `libpq`, zero SQLite).

### V. Parliamentary Oversight, Real ORR Telemetry & Multi-Arch Verification (41–50)
41. **Real-Time Taxpayer Unit Economics & 50/30/20 Scorecard (`GET /api/v1/gov/procurement-kpis`):** Exposes live `blended_acquiring_bps`, `all_in_retail_bps`, `cost_per_tx_p`, `net_saving_vs_450bps`, lowest debit acquirer, `£3.6M/yr` spread savings, and `legacy_toc_estates_retired` (`X / 14`) directly to Parliament, NAO, and ORR.
42. **Real Official ORR FY 2025–26 & Computed C11 Oversight Dashboard:** [gov-select-committee-dashboard.svg](images/gov-select-committee-dashboard.svg) renders real published ORR figures (`£12.4B` fare revenue, `1.83B` journeys, `18.3p/km`, `84.3% Time-to-3`, `66.5% On-Time`, `3.5%` cancellations, `39.0%` electrified route-miles) alongside exact C11-computed corridor fares, Split-DP savings, DEFRA CO2, and Hamilton ORCATS splits.
43. **Enterprise CloudEvents v1.0 HMAC Outbox & RDG LENNON `SDCI+` Export:** Pull/ack outbox signed with `X-Rail-Signature-256` (read-only blocked for `GOV_OVERSIGHT`) plus content-addressed RDG LENNON `SDCI+` settlement exports stamped with `X-Manifest-SHA256`.
44. **Content-Addressed Rule Epochs (`epoch_sha256`) & Formula-Safe Hansard CSV:** Stamps bookings, health, and parliamentary reports with the `SHA-256` of active tariff/ORCATS rules for historic dispute reproducibility, and neutralizes CSV injection (`= + - @ \t \r \n`) on all exports.
45. **Single-Source OpenAPI 3.1.0 (`115` Core Paths / `121` Core Ops) & Zero-Drift `/docs`:** One immutable `RAIL_WEB__ROUTES[]` table drives HTTP routing, CoDel priority, `Cache-Control`, `/api/v1/openapi.json`, RFC 8414 OIDC Discovery, and interactive `/docs`.
46. **Live CycloneDX 1.5 v2.0.0 SBOM (`GET /api/v1/compliance/sbom`) & NIS2 Incident Clocks:** Machine-readable SBOM enumerating all 16 core C files + 3 system libraries (`OpenSSL 3`, `SQLite 3`, `zlib`) alongside automated 24h/72h/30d NIS2/UK-CSR incident tracking.
47. **All `2,595` Official GB National Rail Stations Compiled in `.rodata` + `98` Express Hubs (`9,506/9,506` OD Pairs):** Derived directly from **ORR Table 1410 (FY 2025–26)** + **DfT NaPTAN ATCO 910** (**OGL v3.0**, `71.7 KiB`, `16 B/station`, `0` PIE relocations, `O(log N)` binary CRS search, automatic GPS CICO & hands-free Rural Be-Out across England, Scotland & Wales), served via `GET /api/v1/stations` (`?q=`, `?crs=`, `?scope=gb`) & `GET /api/v1/stations/nearest` and rendered in [uk-rail-network.svg](images/uk-rail-network.svg).
48. **GCC `-fstack-usage` Top-12 Stack-Frame & `-fanalyzer` Defect Gates:** Mechanically proves zero hot-path HTTP/gate worker handlers exceed `12 KiB` of stack and enforces zero null-deref, use-after-free, double-free, or malloc leaks across both full and `-DRAIL_NO_TESTS` builds.
49. **Multi-platform validation.** CI builds Linux x86_64, ARM64 and Windows binaries. Separate Clang builds check address, undefined behaviour and thread safety.
50. **Automated 7-Job GitHub Actions Pipeline + `10M`-Pax Stampede + 9-Container Chaos + GitHub Pages:** Every commit builds GCC vs. Clang on Linux x86_64, native ARM64, and Windows UCRT64, executes `--stampede=10000000` on both x86_64 & ARM64, spawns **8 UK DC containers + 9th `rail-dc9-loadgen` container (`440/440` mixed mTLS txns, `0` drops)** through a dual-DC blackout, and publishes live benchmarks to `https://agentdavo.github.io/train/`.

---

## Passenger and operator portals

The passenger, operator and oversight portals share server-rendered HTML, a white GOV.UK-inspired layout and keyboard navigation. Scripts and styles use per-request nonces. No external CSS, JavaScript framework or font download is required.

### Passenger booking

At `/`, the passenger compares historical prices from Paddington to Bristol Temple Meads. On 15 February 2022, a through ticket cost £115.00 and two singles via Swindon cost £96.90. These [reference fares](#demo-data-and-attribution) are for comparison only.

For the separate King’s Cross to Edinburgh demo, the passenger books four tickets for £90.55. When LNER shortens the train, the passenger moves from coach J, seat 1A to coach B, seat 4A. Both recordings show a £45.28 test claim and the Apple and Google Wallet test downloads.

<a href="https://agentdavo.github.io/train/#passenger">
  <picture>
    <source media="(max-width: 640px)" srcset="images/passenger-ui-guide-portrait.gif">
    <img src="images/passenger-ui-guide.gif" alt="Passenger compares fares, selects a seat and claims Delay Repay">
  </picture>
</a>

**Phone** · [GIF](images/passenger-ui-guide-portrait.gif) · [Still image](images/preview-passenger-ui-portrait.png) · [Download MP4](https://raw.githubusercontent.com/agentdavo/train/main/images/passenger-ui-guide-portrait.mp4)<br>
**Desktop** · [GIF](images/passenger-ui-guide.gif) · [Still image](images/preview-passenger-ui.png) · [Download MP4](https://raw.githubusercontent.com/agentdavo/train/main/images/passenger-ui-guide.mp4)

### Demo data and attribution

The passenger portal runs locally. Its train times, service updates, bookings and payments are simulations. The station directory covers 2,595 GB stations.

Open **Compare reference fares** in a search result to look up an adult single. For journeys with intermediate stops, choose a calling point to compare two singles. These reference prices never change the test checkout total.

**This is a demo.** No money is taken. Historical examples are separate from the simulated booking, payment, seat and ticket services. Check current fares, restrictions and availability with the retailer. The app links to [BR Fares](https://www.brfares.com/) for manual checks. Select Expert Mode there to inspect ticket types and restrictions.

#### Historical price comparisons without an API key

The local demonstration uses adult Anytime Single and Anytime Day Single fares from the Rail Delivery Group's **15 February 2022** snapshot in [Federico Botta's railfares research archive](https://github.com/FedericoBotta/railfares/releases/tag/v1). Powered by National Rail Enquiries. The import selects route 00000 (Any Permitted) with a blank restriction code. The resulting 3,914,151 directional station pairs cover 2,568 GB stations. These are historical prices, including when shown beside a later train. The named fare setter can differ from the train operator.

Set `RAIL_GB_FARES_TSV` to the path of a locally prepared snapshot before starting with `--dev`. Data files stay outside the repository. Use only data you have permission to use. For updated data, check the [RDG weekly fares feed](https://raildata.org.uk/dataProduct/P-03ed70e9-cc9d-45f3-949b-45adffc70791/overview) and its access terms. Convert the full feed before loading. The application reads sorted, tab-separated records once at startup.

```text
GBFARES2	2022-02-15
PAD	BRI	SDS	11500	GW
PAD	SWI	SDS	7280	GW
SWI	BRI	SDS	2410	GW
```

Columns are origin CRS, destination CRS, SOS or SDS, integer pence and fare setter (`--` when unknown). The earlier GBFARES1 format omits the setter. Choose an intermediate stop under **Compare reference fares** to compare through and split prices. This comparison cannot establish route validity or Advance inventory. The app leaves unavailable comparisons unpriced.

#### Load the research snapshot locally

The research ZIP and the standalone Python converter are separate from the application. If you have the prepared TSV, skip conversion. Otherwise, obtain `Data_to_download.zip` from the linked research release if permitted, and place it alongside the supplied `prepare-fares.txt` converter in a folder outside this project. Run Python 3.10 or later from the project root so the converter can match CRS codes against `rail_uk_data.h`. Choose a new output filename for each conversion.

```powershell
$data = 'C:\data'
python "$data\prepare-fares.txt" "$data\Data_to_download.zip" "$data\gbfares2.tsv"
if ($LASTEXITCODE -ne 0) { throw 'Fare conversion failed' }
$fares = (Resolve-Path "$data\gbfares2.tsv").Path
Get-FileHash -LiteralPath $fares -Algorithm SHA256
```

The February 2022 conversion yielded 80,708,262 bytes with SHA-256 `9c57cd1d08aafb6f797568ba47e7b44ad987eec89abe1d42886e934c17311172`. This checksum applies only to that conversion. Use the read-only Podman mount under **Build & Run Quickstart** or set `$env:RAIL_GB_FARES_TSV = $fares` before launching the native server with `--dev`. The startup log reports the date and count. Use `podman logs rail-local-test 2>&1 | Select-String 'Demo fare snapshot'` to check. Restart the demo to reload the same mounted path. A different source path requires a new container. Both operations reset in-memory bookings.

#### Optional fare providers

- A configured `RAIL_TRANSCAPI_KEY` selects the [TransCAPI fare guide](https://www.transcapi.com/docs/rail) in preference to the historical snapshot. Transport data from TransCAPI. Powered by National Rail Enquiries. Contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
- After [TfL registration](https://api-portal.tfl.gov.uk/) and review of the [data terms](https://tfl.gov.uk/corporate/terms-and-conditions/transport-data-service), set `RAIL_TFL_FARES=1` with the other two sources unset for eligible London-area paper singles. The station mapping uses DfT NaPTAN rail stop areas under OGL v3.0. Powered by TfL Open Data. Contains OS data © Crown copyright and database rights 2016. Geomni UK Map data © and database rights [2019].

**Test Wallet downloads** provide a locally signed Apple pass archive and a Google JWT for inspecting demo ticket data. Both carry **NOT VALID FOR TRAVEL**. They cannot be installed as authorised Wallet passes. Production issuance requires [Apple pass signing](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/PassKit_PG/Creating.html) and [Google Wallet issuer credentials](https://developers.google.com/wallet/tickets/events/use-cases/jwt).

#### Passenger views

  1. **Plan & book** searches by station name or code, with simulated fares, split tickets, seat and cycle selection, ticket recovery, test Wallet passes and settlement details.
  2. **Departure board** shows local service changes from operators and the test feed via `POST /api/v1/integration/darwin/push` and `GET /api/v1/trains/live`.
  3. **`My Tickets, Delay Repay & Rural GPS Be-Out`:** Unified Aftercare triage (**Change** vs. **Refund** vs. **28-Day Delay Repay**), instant NRCoT/EU Delay Repay calculator, idempotent `"Paid? Recover Missing Ticket"` lookup, and **barrier-free Remote Rural GPS Check-In / Offline Auto Get-Off (`CIBO`)** with real browser `navigator.geolocation` permission (`Permissions-Policy: geolocation=(self)`) across all 2,595 GB stations (including unstaffed halts like Corrour `CRR`, Berney Arms `BYA`, Sugar Loaf `SUG`, and Mallaig `MLG`).

### Operator controls

**Try all 24 passenger operators locally.** Run `rail --role=cluster --dev` with the default loopback address and in-memory database. Open [operator sign-in](http://127.0.0.1:8080/operator/login), choose a train operator and select **Open demo dashboard**. Sign out to switch operators. This creates a disposable test identity and simulates both factors on the server. Anyone with access to the local demo can do this. Restarting clears demo changes and sessions.

To test ordinary 2FA, expand **Sign in with a password and security code**. The shortcut is unavailable on persistent databases, other bind addresses, the JSON login API and production servers. Railway owners, clearing administrators and Parliament use their existing sign-in flows.

The LNER operator reviews revenue, checks the route and previews the impact of a shorter train. Watch the operator switch to a five-car Class 800 and send a 38-minute delay to the passenger.

<a href="https://agentdavo.github.io/train/#operator">
  <picture>
    <source media="(max-width: 640px)" srcset="images/operator-portal-guide-portrait.gif">
    <img src="images/operator-portal-guide.gif" alt="LNER operator previews a shorter train and sends a delay update">
  </picture>
</a>

**Phone** · [GIF](images/operator-portal-guide-portrait.gif) · [Still image](images/preview-operator-portal-portrait.png) · [Download MP4](https://raw.githubusercontent.com/agentdavo/train/main/images/operator-portal-guide-portrait.mp4)<br>
**Desktop** · [GIF](images/operator-portal-guide.gif) · [Still image](images/preview-operator-portal.png) · [Download MP4](https://raw.githubusercontent.com/agentdavo/train/main/images/operator-portal-guide.mp4)

- **Tenant-Isolated 2FA Operations (`PBKDF2 + RFC 6238 TOTP`, `rail_opsid` + `X-CSRF-Token`, Structurally Zero Citizen PII):**
  - **Live Operator Route Editor:** Toggle intermediate calling stops (e.g., skipping Berwick-upon-Tweed while keeping fixed 64-stop seat bitmask indices so existing reservations never shift segments) and update default rolling stock fleet per route with optimistic concurrency checks.
  - **Transactional PRM-First Consist Swap & Counterfactual War-Room:** Preview exact Delay Repay £ liability and k-anonymous passenger displacement read-only before executing a short-formation swap (e.g., 9-car -> 5-car) that atomically remaps seats (**PRM Wheelchair -> First -> Standard**) and emits superseded-safe passenger alerts.
  - **Zero-PII Financial Clearing, Delays & 14-DFTO-TOC GBR Cutover:** GOV.UK revenue bar charts, `< 10` small-cell corridor suppression, SSRF-hardened CloudEvents webhook dispatch + DLQ replay, and 5-stage `LEGACY -> REVIEWED -> TRIAL -> SWITCHED <-> REVERT -> RETIRED` estate cutover controls.

---

## 10,000,000-Passenger `08:00` Morning Commute Stampede (`--stampede=10000000`) & Tier 3 Scalability Hardening

To eliminate concurrency bottlenecks **before** production rather than during a national morning rush, we built a deterministic **10,000,000-passenger `08:00` morning rush harness (`--stampede[=N]`)** inside [rail_test_bench.h](rail_test_bench.h) (compiled out cleanly in production via `-DRAIL_NO_TESTS`) and resolved every scale bottleneck identified under stress:

- **Tier 3 Concurrency Upgrades (Strictly Inside Existing 16 Core Files):**
  - **64-Striped Demand-Paged Train Inventory (`512–2,048` Concurrent Trains, `0` Hot-Path Mallocs):** Replaced single mutex + 32-train cap with 64 cache-line-aligned mutex stripes (`rail_web_inv_stripe_t`), `--inv-ways=1..32`, and consistent-hash routing strictly by `rtd` on `/api/v1/trains/seats` & `/api/v1/bookings`.
  - **Wait-Free `< 200 ns` Sold-Out Fast-Fail (`409 SOLD_OUT`):** Atomic `free_seat_hint` rejects buyers on full rush-hour trains with **zero mutex acquisition** (`682,000+` lock-free rejects during the 10M rush!).
  - **Split-Brain Shard-Lease Fencing (`409 STALE_SHARD_LEASE`):** Every inventory carries a monotonic `owner_epoch` rejecting stale shard writes cleanly (`RAIL_ERR_FENCED`).
  - **High-Burst Capacity:** `RAIL_WEB_MAX_WORKERS` `16 -> 64`, `RAIL_WEB_MAX_INFLIGHT_DEFAULT` `256 -> 4,096` (Little's Law for 12 ms UK fiber RTT), 4-way `16,384`-slot rate limiter (`1 MiB`), `16` mTLS connections/peer (`256` server conns), `2,048`-slot PCI token vault, and dynamic `8..64` PBKDF2 login concurrency backed by stateless `< 350 ns` HS256 JWTs.

### Verified `10,000,000`-Passenger Morning Commute Stampede Results (2,048 Trains · 64 Stripes · 8 UK DCs · Mid-Rush Chaos)

During the `10,000,000`-commuter run, the harness injects **three live mid-rush faults**: `@30%` simultaneous **Dual-DC Blackout (`MAN + LDS`)**, `@50%` **9-car -> 5-car short-formation Consist Swap** on the hottest train, and `@70%` **Adyen 5xx PSP outage + DC heal**, then audits every seat bit, every penny, and every heap allocation:

| Stampede Metric (`--stampede=10000000`) | Linux x86_64 GCC 12 (`epoll`) | Windows x86_64 GCC 16.2 (`AVX2`) | Invariant Status |
|---|---:|---:|---|
| **Wall Time & Throughput (8 UK DC Threads)** | **`0.252 s` (`39,606,833 pax/s`)** | **`0.190–0.283 s` (`35.3M–52.6M pax/s`)** | **PASS** |
| **Sampled Open-Loop Latency (`p50 / p99 / p99.9`)** | **`268 ns / 1,505 ns / 4,302 ns`** | **`268 ns / 1,075 ns / 2,150 ns`** | **PASS** |
| **2,595-Station Searches (`ORCATS` Verified)** | **`7,000,842 ok` (`218,404` splits)** | **`7,000,842 ok` (`218,404` splits)** | **PASS** |
| **P0 Contactless Station Gate Taps (RSSB Protected)** | **`1,999,137 taps` · `0 drops`** | **`1,999,137 taps` · `0 drops`** | **PASS (`0` drops)** |
| **Confirmed Morning Seats (`2,048` Trains · `64` Stripes)** | **`314,215` booked (`144` trains sold out)** | **`314,210` booked (`144` trains sold out)** | **PASS (`0` double-bookings)** |
| **Wait-Free `< 200 ns` Sold-Out Fast-Fails** | **`682,047` lock-free** vs. `145` locked | **`682,091` lock-free** vs. `147` locked | **PASS** |
| **Split-Brain Stale Shard Leases Fenced** | **`3,614` fenced (`409`)** | **`3,573` fenced (`409`)** | **PASS** |
| **Mid-Rush Chaos (Dual-DC + 9->5 Swap + Adyen 5xx)** | **Dual-DC PASS · Swap `1` · Adyen PASS** | **Dual-DC PASS · Swap `1` · Adyen PASS** | **PASS** |
| **Double-Entry Financial Conservation** | **`£21,891,070.50` Dr == Cr (`0p` drift)** | **`£21,890,627.00` Dr == Cr (`0p` drift)** | **PASS (`0p` drift)** |
| **Seat Bitmask Audit & Hot-Path Mallocs** | **`314,215 == 314,215` · `0` mallocs** | **`314,210 == 314,210` · `0` mallocs** | **PASS (`0` leaks/races)** |

> Run it yourself on Linux x86_64, ARM64, or Windows: `./rail --stampede=10000000` (runs automatically on every commit in GitHub Actions across both `ubuntu-latest` x86_64 and native `ubuntu-24.04-arm`!).

---

## UK Government, DfT, ORR & Parliamentary Select Committee Oversight (`/gov`)

Large national rail contracts historically suffer from an observability gap: MPs, the **Transport Select Committee**, the **National Audit Office (NAO)**, the **Office of Rail and Road (ORR)**, and the **Competition and Markets Authority (CMA)** receive lagging quarterly spreadsheets rather than live, tamper-evident operational and unit-economics truth.

This platform builds **3FA Parliamentary & Regulatory Oversight** directly into the core C11 engine — exposing every national performance, infrastructure, Net Zero, and procurement unit-economics metric while **structurally forbidding citizen surveillance or operational interference**:

![UK Parliamentary Select Committee 3FA Oversight Dashboard](images/gov-select-committee-dashboard.svg)

### Select Committee oversight

After three-factor sign-in at `/gov/login`, the committee can review national fares, carbon savings, payment processing costs and procurement readiness. The read-only dashboard suppresses small route counts to protect passenger privacy.

<a href="https://agentdavo.github.io/train/#committee">
  <picture>
    <source media="(max-width: 640px)" srcset="images/gov-select-committee-guide-portrait.gif">
    <img src="images/gov-select-committee-guide.gif" alt="Committee reviews national fares, card costs and suppressed route counts">
  </picture>
</a>

**Phone** · [GIF](images/gov-select-committee-guide-portrait.gif) · [Still image](images/preview-gov-oversight-portrait.png) · [Download MP4](https://raw.githubusercontent.com/agentdavo/train/main/images/gov-select-committee-guide-portrait.mp4)<br>
**Desktop** · [GIF](images/gov-select-committee-guide.gif) · [Still image](images/preview-gov-oversight.png) · [Download MP4](https://raw.githubusercontent.com/agentdavo/train/main/images/gov-select-committee-guide.mp4)

### Real-Time Parliamentary & Regulatory Audit Surface (Zero PII)

| Oversight Domain | Live Endpoint / Feed | Exact Metrics Exposed (100% Checked Integer Math) |
|---|---|---|
| **National Fare & Infrastructure Economics** | `GET /gov` · `GET /api/v1/gov/oversight` | `avg_pence_per_mile_x10`, `avg_pence_per_km_x10`, Gross GBP/EUR, Carrier ORCATS share vs. **Network Rail VUC+ICC**, **HS1**, **Heathrow Express**, **Eurotunnel**, **SFO** station fees, and `SUM(attributions) == gross_fare_p` proof |
| **GBR Procurement Unit Economics & 4-PSP Acquiring BPS** | `GET /api/v1/gov/procurement-kpis` | `gross_fare_volume_p`, `total_tx_count`, `total_psp_acquiring_fees_p`, **`blended_acquiring_bps_x10`**, **`all_in_retail_bps_x10`**, **`cost_per_tx_p_x100`**, **`net_saving_vs_450bps_p`** (vs. 4.5% headline third-party commission), lowest debit acquirer (`Worldpay 38 bps` vs. `Stripe 50 bps`), and **`projected_3bn_annual_bps_saving_gbp`** (`£3,600,000 / yr`) |
| **50 / 30 / 20 Tender Scorecard & 14-TOC Estate Retirement** | `GET /api/v1/gov/procurement-kpis` · `GET /api/v1/gbr/cutover-status` | Live 50% Quality (`hot_path_mallocs`, `ledger_balanced`, `rssb_exit_denials`, `ppm_bps`, `casl_bps`, `WCAG 2.2 AA`), 30% Price (`booking_fee_p: 0`, `gbr_direct_comm_bps: 0`, `core_c_files: 16`), 20% Social Value (`co2_saved_vs_car_kg`, `jcp_concession_bps: 5000`, `under_5_fare_p: 0`), plus **`retired_count` / `legacy_toc_estates_remaining`** (`0..14`) and `DFTO -> GBR` novation state |
| **Open Retail Market Parity (CMA / ORR)** | `GET /api/v1/fares/best-guidance` · `GET /api/v1/gov/procurement-kpis` | Continuous `market_parity_verified: true` proving `GBR_DIRECT` and licensed third-party retailers (`ONLINE_TPR` via `X-Rail-Retailer-ID`) quote identical regulated fares with `£0` GBR booking fee |
| **Punctuality, Feed Health & Counterfactual Impact** | `GET /api/v1/gov/oversight` · `GET /api/v1/trains/feed-health` · `POST /api/v1/operator/war-room/simulate` | Live ORR `PPM %`, `CaSL %`, short-formation consist swaps, Delay Repay paid & bps of revenue, live rail-feed freshness status, and **100% read-only counterfactual Disruption War-Room** simulations |
| **Accessibility & Net Zero** | `GET /api/v1/gov/oversight` | Electrified passenger-km bps, DEFRA CO2 displaced vs. petrol car & short-haul flight, and strict GDPR Art. 9 `k>=25` Disabled Railcard small-cell suppression (`-1` when `< 25`) |
| **Tamper-Evident Audit, SBOM & Hansard CSV** | `GET /api/v1/gov/oversight?format=csv` · `GET /api/v1/enterprise/lennon-sdci` · `GET /api/v1/compliance/sbom` | Formula-injection-safe CSV export (`= + - @ \t \r \n` neutralized), CycloneDX 1.5 v2.0.0 SBOM, content-addressed `epoch_sha256`, RDG LENNON `SDCI+` `X-Manifest-SHA256`, and SHA-256 hash-chained `audit_log` |

### What Even Parliament Cannot Do (Hard Compile-Time & Runtime Firewalls)
- **Three-Factor Mandatory Login (`POST /api/v1/gov/challenge` -> `/api/v1/gov/login`):** PBKDF2-HMAC-SHA256 password + RFC 6238 TOTP + single-use 60s 128-bit CSPRNG Hardware Security Key proof (`rail_govsid` HKDF-domain-separated from 2FA operator `rail_opsid`; `15m` idle / `2h` absolute TTL; fail-closed replay ring; explicit `POST /api/v1/gov/logout`).
- **Hard Read-Only Boundary (`403 READ_ONLY_OVERSIGHT`):** Every mutating operational endpoint (`consist-swap`, `delays`, `feed-health`, `passenger-assist/confirm`, `outbox/ack`, `gbr-cutover`, `novation`) immediately rejects `GOV_OVERSIGHT` sessions.
- **Hard Citizen Privacy Boundary (`403 PRIVACY_FIREWALL`):** Citizen GDPR exports, names, emails, card tokens, and individual travel histories are structurally blocked; small corridors (`< 10` bookings) suppress both counts and gross fare totals.

---

## Great British Railways Online Retail Tender (`FTS 2026/S 000-120045` / `DFTO 069/25`) Full Traceability

Every functional, transition, recovery, and operational requirement from the official GBR Online Retail Procurement (`£670M` ex VAT / `£804M` inc VAT 10-year ceiling, `< 5%` build / `> 95%` managed operations, weighted 50% Quality / 30% Price / 20% Social Value, replacing 14 DFTO operator sites and apps) maps directly to verified pure-C11 code across our 16 core files:

| Tender / Operational Requirement | Pure C11 Module & Implementation | Verified API / Invariant |
|---|---|---|
| **Best Fare Guarantee & Single-Leg Fares Reform (£0 Booking Fee)** | [rail_uk_data.h](rail_uk_data.h) `rail_uk_best_fare_guide()` (`2.58 µs`) compares Anytime/Off-Peak/Advance, Single-Leg Reform, NRCoT §14.2 Split-Ticket DP, PAYG Cap & Flexi-8-in-28 | `GET /api/v1/fares/best-guidance` (`booking_fee_p: 0`) |
| **Open Retail Market Parity (`GBR.uk == Third-Party Retailers`)** | [rail_uk_data.h](rail_uk_data.h) `rail_uk_verify_market_parity()` + `X-Rail-Retailer-ID` channel classification (`GBR_DIRECT` vs. `ONLINE_TPR`) | `market_parity_verified: true` on `/fares/best-guidance` & `/gov/procurement-kpis` |
| **Concessions & Social Value (`JCP`, Child, Under-5, Companion)** | [rail_uk_data.h](rail_uk_data.h) `RAIL_RC_JCP` (50%), `rail_uk_apply_concession_fare()` (Under-5 £0, Child 5–15 50%, Disabled Companion 34%) | `POST /api/v1/bookings` (`concession`, `railcard: "JCP"`) |
| **Atomic `(Seat + Cycle)` + Decoupled Bike-Only Reservation** | [rail_rolling_stock.h](rail_rolling_stock.h) `rail_store_bike_hold_commit()` + `rail_store_seat_uncommit()`; standalone free bike-only booking fixes legacy RARS *"no seats -> no bike"* bug (folding bikes need no bay; tandems rejected; HMAC `release_token` prevents ghost holds) | `POST /api/v1/bookings` (`reserve_cycle: true`), `POST /api/v1/trains/cycle-reserve`, `POST .../release` |
| **Post-Payment Missing-Ticket Idempotent Recovery** | [rail_storage_sqlite.h](rail_storage_sqlite.h) + [rail_api.h](rail_api.h): checks issuer records by `payment_intent_id` / `booking_id` -> `FOUND_RETRIEVED` (zero double charge) or `STILL_UNCLEAR` (`RETRY_ISSUE` / `AGREE_REFUND`) | `POST /api/v1/mobile/bookings/recover` (`duplicate_charge_prevented: true`) |
| **Async Passenger Assist Confirmation & No-Reply Fallback** | `assist_requests` (table #26, **zero medical PII**) tracks `PENDING_CONFIRMATION -> CONFIRMED` (atomic `"ASSIST_CONFIRMED"` mobile alert) or `NO_REPLY_FALLBACK` (`CALL_ASSIST_HELPLINE_0800`) | `POST /api/v1/mobile/passenger-assist`, `GET .../status`, `POST /api/v1/operator/passenger-assist/confirm` |
| **Unified Aftercare Triage, Refunds, Exchanges & 28-Day Delay Repay** | Separates Change price delta, Refund rules/money-due, and Delay Repay liable TOC & 28-day window; refund/exchange kills old UTN immediately (`403 TICKET_INACTIVE`) | `GET /api/v1/mobile/aftercare`, `POST /api/v1/mobile/bookings/{refund,exchange}`, `POST /api/v1/mobile/delay-repay` |
| **Stale Live-Travel-Data Watchdog & Verify-Before-Restore** | `_Alignas(64)` atomic `rail_feed_health_t` detects HTTP-200-but-stale feeds, shows passenger warnings on `/trains/live` & `/` SSR, and blocks restore (`409`) until post-fault fresh data is verified | `GET /api/v1/trains/feed-health`, `POST /api/v1/operator/feed-health` |
| **14-DFTO-TOC 5-Stage Staged Migration + `REVERT` + Novation** | `gbr_authority` (table #25) packs 14 × 3-bit stages (`LEGACY -> REVIEWED -> TRIAL -> SWITCHED <-> REVERT -> RETIRED`), protects existing tickets, and supports `DFTO -> GBR` novation | `GET /api/v1/gbr/cutover-status`, `POST /api/v1/operator/gbr-cutover`, `POST /api/v1/admin/novation` |
| **Smartphone GPS Digital PAYG + Hands-Free Rural Be-Out (`CIBO`), CloudEvents, Zero-PII ML & LENNON** | `500 m` pure-integer GPS geofence across **all 2,595 GB stations** (`rail_uk_detect_rural_be_out()` distinguishes intermediate stops from walk-away alighting, filters `>150 m` jitter, rejects `>360 km/h` spoofing, supports zero-signal offline deferred uploads & browser `geolocation=(self)` permission), CloudEvents v1.0 HMAC (`X-Rail-Signature-256`), 64B zero-PII/Art.9-free ML features (`k>=10`), RDG LENNON `SDCI+` (`X-Manifest-SHA256`), 4-PSP unit economics | `/api/v1/stations/nearest`, `/api/v1/mobile/digital-payg/{checkin,checkout,be-out}`, `/api/v1/enterprise/{outbox/pull,outbox/ack,ml-features,lennon-sdci}` |
| **Component 2 Enterprise Integration Control Plane (OIDC/Webhooks/DLQ)** | RFC 8414 OIDC Discovery, public JWKS (`kid` metadata, zero secret exposure), table #27 `enterprise_webhooks` (SSRF-hardened against RFC1918/loopback/IMDS `169.254.169.254`), exponential backoff -> DLQ -> `DLQ_REPLAY` | `GET /.well-known/{openid-configuration,jwks.json}`, `GET/POST /api/v1/enterprise/webhooks`, `POST /api/v1/enterprise/outbox/dispatch` |
| **Component 3 Network Rail Darwin Single-Ingest Shield & 6 RDG Gateways** | Lock-free `rail_darwin_rcu_t` ingests 1 upstream Darwin/OpenLDBWS/Rail Data Marketplace push per DC into RCU (zero NR hammering; monotonic `source_seq`; feeds stale-feed watchdog) + 6 typed RDG/NR/ITSO/3DS2 wire contracts | `POST /api/v1/integration/darwin/push`, `GET /api/v1/integration/rdg-gateways` (honestly marked `CONTRACT_READY_PENDING_ACCREDITATION`) |
| **Component 1 Native iOS/Android Offline Bundle & 3FA UK4 Readiness** | HMAC-signed (`X-Rail-Bundle-Sig`) offline ticket + 2,595-station GPS geofence bundle for thin Swift/Kotlin shells in zero-signal tunnels + 3FA UK4 readiness & honest prerequisite audit | `GET /api/v1/mobile/tickets/offline-bundle`, `GET /api/v1/gov/uk4-readiness` |

### Brutally Honest UK4 (`FTS 120045-2026` / Delta `3QKJ5A2PQ3`) Traps, Gaps & External Prerequisites

Reading the official UK4 Notice (`2026/S 000-120045`, `DFTO 069/25`, extended RTP deadline **1 Feb 2027 12:00pm**, Network Rail `PNZN-9524-VCQJ` as Contributor & Evaluator, single lot `£670M` ex / `£804M` inc VAT, `Suitable for SMEs: Yes`, `GPA/CPTPP: No`, ITP knock-out `>= 6/10` on every `B1–B5` question + `>= 72%` top 4) requires complete honesty about what this pure-C11 core solves vs. what requires a **consortium & external accreditation** (also exposed live at `GET /api/v1/gov/uk4-readiness`):

| UK4 Requirement / Trap | Pure-C11 Core Provision Built Here | Honest External / Consortium Prerequisite Required to Bid |
|---|---|---|
| **Delta `3QKJ5A2PQ3` NDA & `B1–B5 >= 6/10` Knock-Out** | Live 3FA readiness endpoint (`GET /api/v1/gov/uk4-readiness`) tracking all technical proofs | Execute the Delta eSourcing DocuSign Confidentiality Agreement immediately to unlock real PSQ Part 3B `B1–B5` scoring criteria before 1 Feb 2027 |
| **Single-Lot `£804M` (`>95%` Opex) + `Suitable for SMEs: Yes`** | `≤ 2 MB` prod binary + `58 MB` 8-DC RAM slashing hosting opex + `£3.6M/yr` acquiring spread | Form a Prime + SME Consortium / SPV for 10-year (`5+3+1+1`) financial standing, indemnity, and 24×7 UK ITIL SRE operations (`GPA/CPTPP: No` favors UK sovereign delivery) |
| **Component 1: Native iOS & Android Apps + GDS Audit** | Complete mobile REST APIs, stateless HS256 JWTs, `.pkpass`/Google Wallet JWTs, & signed `/tickets/offline-bundle` | Pair thin native Swift (iOS) & Kotlin (Android) shells (APNs/FCM, VoiceOver/TalkBack) + independent GDS Service Standard & DAC WCAG 2.2 AA audit |
| **Component 3: Formal RDG TIS & Live Rail Feeds** | Typed wire contracts for `RARS2`, `DTD`, `NR Darwin` (single-ingest RCU protecting OpenLDBWS/Rail Data Marketplace/NR capacity limits), `LENNON SDCI+`, `ITSO HOPS`, & `3DS2` | Complete formal **RDG TIS accreditation** & activate live upstream connectors (National Rail Darwin OpenLDBWS `ver=2021-11-01` / Rail Data Marketplace / Network Rail Movement, RTPPM, Schedule & VSTP feeds, live acquirer MIDs) |
| **Third-Party Security & Regulatory Sign-Off** | Hard `824`-line zero-SQLite PCI CDE (`rail_pci_vault.h`), `-fanalyzer`, `ASan+UBSan+TSan`, CycloneDX SBOM | Independent **PCI-DSS v4.0.1 QSA RoC**, **NCSC CHECK** penetration test, **ISO 27001 / 22301**, and **Cyber Essentials Plus** certification |

---

## Calibrated Benchmarks — Clang/LLVM 14 vs. GCC 12 (`-O3`, Zero Intrinsics)

Pure C11 integer loops written with `RAIL_RESTRICT` and `_Alignas(64)` auto-vectorize cleanly across x86_64 AVX2, ARM64 NEON, and RISC-V RVV without a single architecture-locked intrinsic. Measuring the **exact same v2.1 16-file codebase** on identical Linux x86_64 hardware (`TSC 2.379–2.380 GHz`, `-DRAIL_DEF=static -DRAIL_NO_3D`) highlights both sides of the compiler trade-off: **GCC 12 produces the smallest stripped binaries (`900.0 KiB` ARM64 / `976.1 KiB` x86_64 prod ELF even with all `2,595` GB stations compiled in, `720` vectorized loops)**, while **Clang/LLVM 14 `-O3` delivers maximum hot-loop throughput (`537 ns` full signed gate tap = `3,584×` UK burst, `645 ns` 64-way mTLS = `3,263×` UK burst)**:

![Calibrated Hardware Cycle and Nanosecond Benchmarks](images/latency-benchmarks.svg)

| Operation (Linux x86_64 `epoll`, v2.1 16-File Clang 14 `-O3`, Zero Intrinsics) | p50 ns | p99 ns | Avg Cycles | Throughput / Core | 8-UK-DC (512c) Burst Headroom |
|---|---:|---:|---:|---:|---:|
| **Flight-Recorder Record (128B atomic ring)** | **`33 ns`** | `33 ns` | `68` | **`21,946,298 / s`** | — |
| **OSGB36 (`EPSG:27700`) -> WGS84 (Pure Int)** | **`46 ns`** | `53 ns` | `109` | **`15,799,914 / s`** | — |
| **64-Stop Bitmask `seat_hold + release`** | **`66 ns`** | `66 ns` | `130` | **`13,937,927 / s`** | **`28,544×` UK burst** |
| **NRCoT / EU Delay Repay Calculation** | **`66 ns`** | `66 ns` | `136` | **`13,399,455 / s`** | — |
| **Contactless 64B Blocked Bloom + RCU Hotlist** | **`66 ns`** | `66 ns` | `145` | **`12,764,820 / s`** | — |
| **4-PSP Lock-Free Circuit Route** | **`80 ns`** | `80 ns` | `168` | **`11,283,655 / s`** | **`23,108×` UK burst** |
| **AES-256-GCM 128B (GDPR Subject PII)** | **`268 ns`** | `268 ns` | `583` | **`3,818,153 / s`** | — |
| **Hamilton ORCATS + Infra Owner Split** | **`268 ns`** | `322 ns` | `660` | **`3,377,116 / s`** | **`6,916×` UK burst** |
| **HTTP RFC 9112 Smuggling-Proof Parse + Arena** | **`322 ns`** | `322 ns` | `671` | **`3,334,899 / s`** | — |
| **HMAC-SHA256 256B (PAR / Hash-Chained Audit)** | **`322 ns`** | `376 ns` | `704` | **`3,200,387 / s`** | — |
| **64B Offline Missed-MCT Verify (64 KiB array)** | **`322 ns`** | `376 ns` | `711` | **`3,164,445 / s`** | — |
| **UK Dijkstra Search (`KGX -> EDB`)** | **`537 ns`** | `644 ns` | `1,276` | **`1,805,118 / s`** | **`3,696×` UK burst** |
| **Full Signed Station Gate Tap (E2E)** | **`537 ns`** | `1,075 ns` | `1,317` | **`1,750,091 / s`** | **`3,584×` UK burst** |
| **Pure TLS 1.3 256B Record BIO Crypto** | **`644 ns`** | `860 ns` | `1,572` | **`1,514,011 / s`** | — |
| **NRCoT §14.2 Split-Ticket DP (`KGX -> EDB`)** | **`860 ns`** | `1,075 ns` | `2,173` | **`1,074,927 / s`** | — |
| **SQLite3 WAL OLTP Booking Read** | **`1,075 ns`** | `1,290 ns` | `2,440` | **`958,037 / s`** | — |
| **64-Way Pipelined mTLS 1.3 (amortized)** | **`1,075 ns`** | `8,604 ns` | `3,121` | **`762,361 / s`** | **`1,561×` UK burst** |
| **Best Fare Guidance (Single+Split+PAYG+Flexi)** | **`2,581 ns`** | `3,011 ns` | `6,026` | **`392,281 / s`** | — |
| **Live Inter-Container mTLS 1.3 RPC** | **`356 µs`** | `396 µs` | — | Real Linux TCP+TLS | `0` drops across 8 DCs |

> **Target Scale:** `1,000,000,000 tx/day` = `11,574 tx/s` average · `120,000 tx/s` peak commute · `250,000 tx/s` disruption burst.  
> **Hot-Path Allocation Invariant:** `hot_path_mallocs = 0` (**PASS** on GCC, Clang, Windows, and ARM64).

---

## v2.2 16-File Trust-Boundary STB Architecture & Exact Binary Footprints

![Hard Security, Money Conservation and GDPR/PCI Privacy Firewalls](images/privacy-money-firewalls.svg)

Every subsystem lives inside its own clean, single-purpose STB single-header library (`#ifdef RAIL_<MOD>_IMPLEMENTATION` outside the include guard, all internal helpers `static`, zero platform/OpenSSL/SQLite/zlib includes in public sections) compiled via one unity entrypoint ([rail_main.c](rail_main.c)):

### Exact 16-File Core Source Breakdown (`71,815 LOC` Total — incl. `2,595` Compiled GB Stations)

| # | File | Layer | LOC | Source Size | Security / Trust Boundary & Responsibility |
|---:|---|---:|---:|---:|---|
| 1 | [rail_core.h](rail_core.h) | L0 | `3,924` | `145.8 KiB` | Arenas, checked `int64_t` math, OpenSSL 3/4 crypto (`AES-256-GCM`, `HMAC`, `PBKDF2`, `HKDF`, `TOTP`), `rail_ct_equal`/`rail_secure_zero`, `RAIL_ERR_FENCED`, BE wire codec, `rdtscp`/`cntvct_el0`, 128B atomic Flight-Recorder, `epoch_sha256` |
| 2 | [rail_uk_data.h](rail_uk_data.h) | L1 | `7,881` | `522.6 KiB` | **All `2,595` official GB National Rail stations** (ORR FY25/26 + DfT NaPTAN OGL v3.0, `71.7 KiB` zero-reloc `.rodata`, `O(log N)` CRS), 24 TOCs + 4 Infra Owners, 98 routed hubs, 30 corridors w/ live stop-skip bitmasks, pure-integer **Rural GPS Be-Out (`CIBO`)** alight detector, 11 interchanges, 10 Railcards (`JCP`), Dijkstra, ORCATS, Split-DP, Best-Fare Parity, DEFRA CO2, OSGB36->WGS84, 14-TOC DFTO mask |
| 3 | [rail_compliance.h](rail_compliance.h) | L2 | `4,849` | `199.3 KiB` | EU/UK GDPR + DUAA 2025, 3-tier DEK crypto-shredding, Art. 9 zero-retention Disabled Railcard & 124B BE PRM Assist codec, NRCoT/EU Delay Repay, hash-chained audit log, CycloneDX 1.5 v2.0.0 SBOM, Operator 2FA & **Parliamentary 3FA** |
| 4 | [rail_mesh.h](rail_mesh.h) | L2 | `5,209` | `222.0 KiB` | Separate-process (`edge`/`shard`/`payment`) OpenSSL 3/4 mTLS 1.3 binary RPC mesh (`16` conns/peer, `256` server conns), SPIFFE X.509 PKI, `0-RTT` write block, 64-stripe Dekker RCU ring, SWIM gossip, hedged reads, CoDel/AIMD |
| 5 | [rail_storage_pgwire.h](rail_storage_pgwire.h) | L3a | `1,517` | `54.7 KiB` | **Zero-SQLite / Zero-`libpq`** pure-C11 PostgreSQL 17 v3.0 wire client (`SSLRequest` TLS 1.3 + RFC 7677 `SCRAM-SHA-256`) |
| 6 | [rail_storage_sqlite.h](rail_storage_sqlite.h) | L3b | `9,058` | `389.9 KiB` | Embedded SQLite3 WAL OLTP core (`gbr_authority` 5-stage + `REVERT`, operator route overrides, superseded-safe passenger notifications, zero-medical-PII `assist_requests`, `enterprise_webhooks` + outbox backoff/DLQ/replay, 64-slot stmt cache), GDPR, Bookings/Recovery, Ledger, Mobile/Carnets, 64B zero-PII ML features, LENNON `SDCI+`, zero-PII Operator & Gov SQL |
| 7 | [rail_rolling_stock.h](rail_rolling_stock.h) | L3c | `3,291` | `141.6 KiB` | UK Rolling Stock fleet catalog, `uint64_t` 64-stop seat & 16-bay cycle bitmasks (`bike_count`/`free_bikes`), `SEA2` BLOB persistence, shard-lease fencing (`owner_epoch`), transactional PRM-first Consist-Swap + passenger alerts, coach crowding (`popcount`), and Read-Only Counterfactual War-Room Simulator |
| 8 | [rail_pci_vault.h](rail_pci_vault.h) | L4a | **`824`** | **`32.4 KiB`** | **Hard PCI-DSS v4.0.1 CDE Isolation (Zero SQLite!):** Visa VTS / Mastercard MDES Network Token Vault (`2,048` slots, `512` velocity slots), Luhn/PAN/CVV/PAR validation, AES-256-GCM wrapping, keyed PAR HMAC — auditable in 20 minutes |
| 9 | [rail_payments.h](rail_payments.h) | L4b | `3,712` | `160.6 KiB` | 4-PSP active-active orchestrator (`Worldpay/FIS`, `Adyen`, `Checkout.com`, `Stripe`), EWMA circuit breakers, 400ms auto-void fence (`1,024`-slot queue), PSD2 3DS2, double-entry `int64_t` ledger, RSP clearing & payout manifests, Aztec UTN, `rail_pay_calc_unit_economics()` |
| 10 | [rail_contactless.h](rail_contactless.h) | L4b | `6,263` | `275.5 KiB` | Sub-50ms station gate engine across **all 2,595 GB stations** (including unstaffed rural halts): 64B Blocked Bloom + RCU Hotlist, RSSB exit safety, passback/impossible travel, **16** UK OSIs, Pink Validators, TfL/Oval caps, ITSO/ToD/CTR, ARMv8-fenced RCU Disruption Policy & 64B BE Offline MCT |
| 11 | [rail_http.h](rail_http.h) | L5a | **`1,902`** | **`70.3 KiB`** | **Pure RFC 9112 Security Core & Socket PAL (Zero SQLite/OpenSSL/zlib/HTML!):** Smuggling-proof parser, CSP/HSTS/CSRF/`Permissions-Policy: geolocation=(self)` security headers, `16,384`-slot 4-way lock-free rate limiter, `64`-worker / `4,096`-inflight caps, `epoll`/`WSAPoll` socket PAL |
| 12 | [rail_wallet.h](rail_wallet.h) | L5b | **`533`** | **`23.7 KiB`** | **ONLY `<zlib.h>` file in repo:** Zero-malloc Apple Wallet `.pkpass` STORE ZIP (`NOT VALID FOR TRAVEL` notice, `RSPS3001` Aztec, cycle bay & GPS geofence across all 2,595 GB stations) & signed Google Wallet HS256 `transitObject` JWT |
| 13 | [rail_ui_ssr.h](rail_ui_ssr.h) | L5c | **`2,253`** | **`164.7 KiB`** | **Plain-White GOV.UK Design System WCAG 2.2 AA SSR Portals (Zero OS/OpenSSL/SQLite/zlib, `0` inline `style=`, `0` `innerHTML`):** Passenger (`/` w/ light UK+London maps, Coach seats, Free Bike-Only reservation, Rural GPS Check-In / Be-Out), OpenAPI `/docs`, 2FA Operator (`/operator` w/ Route Editor & bar charts), and 3FA Parliament (`/gov`) |
| 14 | [rail_api.h](rail_api.h) | L5d | `12,233` | `594.4 KiB` | Single-source `RAIL_WEB__ROUTES[]` -> OpenAPI 3.1.0 (**`115` core paths / `121` core ops**), 64-striped `512–2,048` train pool, wait-free `<200ns` sold-out, shard fencing, `BKG1` Edge->Shard envelope, decoupled Bike-Only reservation, **Rural GPS Be-Out & Nearest-Station**, Operator Route Editor, OIDC/JWKS, Enterprise webhooks+DLQ, Darwin single-ingest RCU, 6 RDG gateways, Offline mobile bundle, 3FA UK4 readiness, Edge mTLS forwarder |
| 15 | [rail_test_bench.h](rail_test_bench.h) | Dev | `7,028` | `407.0 KiB` | All 9 End-to-End Verification Suites (**`564` core assertions**), 20-row Calibrated `--bench` Profiler & `10,000,000`-Pax `--stampede[=N]` Harness — **completely excluded in production via `-DRAIL_NO_TESTS`!** |
| 16 | [rail_main.c](rail_main.c) | App | **`1,349`** | **`54.1 KiB`** | Razor-thin Unity Entrypoint: CLI (`--stampede`, `--inv-ways`), fail-closed `!dev_mode` `RAIL_MASTER_SECRET >= 32`, `--role=edge\|shard\|payment\|cluster`, deduplicated `--peers=`, live 500ms SWIM heartbeat daemon, signal-safe graceful drain |
| — | **v2.2 Core Total** | **16 C Files** | **`71,815`** | **`3,469 KiB`** | **16 Clean, Security-Isolated STB Files · 2,595 GB Stations · Rural GPS Be-Out · 10M-Pax Stampede · 1-Command Unity Build** |

### Local build measurements

| Build | Stripped production executable or final image | Verification |
|---|---:|---|
| Linux ARM64 GCC | 1,116,584 bytes | Cross-compiled with NEON. Native execution was not tested locally. |
| Linux x86_64 GCC 15 | 1,157,672 bytes | CI-style `-O3` build |
| Windows x86_64 GCC 16.2 | 1,145,856 bytes | UCRT64 `-O3 -march=native -mavx2` |
| Linux x86_64 Clang 21 | 1,221,032 bytes | CI-style `-O3` build |
| Podman amd64 | 11.1 MB | Non-root scratch runtime with shared libraries and CA certificates. Historical data mounted separately. |

Binary sizes vary by compiler and target. The CI limit is 2,000,000 bytes per stripped executable. The runtime image has its own footprint.

---

## All `2,595` Official GB National Rail Stations (OGL v3.0) & Live GIS Map

Generated **directly by our compiled C11 `rail_uk_project_svg()` integer projector** from [rail_uk_data.h](rail_uk_data.h) — plotting **all `2,595` official active Great Britain National Rail stations** (from **ORR Table 1410 FY 2025–26** + **DfT NaPTAN ATCO 910**, Open Government Licence v3.0), overlaid with all **98 routed mainline hubs** (`0` orphans, `9,506 / 9,506` connected OD pairs), all **30 trunk/regional corridors** in official TOC livery colors, and all **8 UK Datacenter nodes**:

![UK National Rail Network and 8-UK-DC Deployment Topology](images/uk-rail-network.svg)

- **Compiled Zero-Relocation GB Station Directory (`71.7 KiB` `.rodata`, Zero Runtime Dependencies):** All **2,595** official active GB stations from `ABW` (Abbey Wood) and `BGV` (Barking Riverside) to `MLG` (Mallaig), `PNZ` (Penzance), `SHN` (Shanklin), `YSR` (Ystrad Rhondda), `THS` (Thurso), and `WCK` (Wick) are packed into 16-byte cache-aligned structs (`4` per 64B cache line, `0` PIE relocations, `O(log N)` binary CRS search). They power Smartphone GPS Digital PAYG geofencing (`rail_uk_find_nearest_station()`), Apple Wallet lock-screen geofences ([rail_wallet.h](rail_wallet.h)), and `GET /api/v1/stations` (`?q=mallaig`, `?crs=BGV`, `?scope=gb&offset=0&limit=50`) out of the box.
- **Drop-In Runtime Override (`--stations-csv=RailReferences.csv`):** Optional zero-malloc loader ingests unmodified **UK DfT NaPTAN** British National Grid (`EPSG:27700`) Eastings/Northings or WGS84 CSV updates, converting to WGS84 in **`46 ns` (`< 0.5 m` accuracy, zero `-lm`)** for up to 3,072 runtime slots without recompiling.

---

## Automated Multi-Arch CI, Bottleneck Profiling & Live 8-Container UK DC Chaos on GitHub Actions

Every push to `main` runs a **7-job automated compiler-feedback, intrusion-hardening, and live 8-datacenter chaos pipeline** in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) on real GitHub-hosted hardware — booting **8 independent `--cpus=1 --memory=4g` Debian Slim containers** running the stripped `-DRAIL_NO_TESTS` production binary over an isolated Docker bridge (`rail-uk-mesh-ci`), driving **200 concurrent mTLS 1.3 transactions**, and injecting a **simultaneous dual-datacenter blackout** (`docker pause rail-dc3-man rail-dc7-lds`):

![Live 8 Single-Core 4GB UK DC Fleet RAM Footprint and Dual-DC Chaos Proof on GitHub Actions](images/github-8dc-chaos.svg)

### 7-Job GitHub Actions Hardware Matrix (`.github/workflows/ci.yml`)

| GitHub Runner Job | Real Hardware Runner | What It Proves & Feeds Back Into Optimization Automatically |
|---|---|---|
| **`hygiene`** | `ubuntu-latest` | Enforces exact **16 core C files**, verifies ZERO public OS/OpenSSL/SQLite/zlib leaks across all 15 headers, proves `<sqlite3.h>` never leaks into `rail_pci_vault.h`/`rail_storage_pgwire.h`/`rail_http.h`/`rail_wallet.h`/`rail_ui_ssr.h`, proves `<zlib.h>` is isolated strictly to `rail_wallet.h`, blocks banned libc calls, and XML-parses all 6 SVGs |
| **`linux-x86_64`** | `ubuntu-latest` (x86_64) | Builds **GCC vs. Clang/LLVM `-O3`** (both full and **`-DRAIL_NO_TESTS` `≤ 2 MB` prod**), logs auto-vectorized loop counts (`720` GCC / `36` Clang), audits the **Top-12 largest C stack frames via `-fstack-usage`**, runs GCC `-fanalyzer` on both full & prod builds, and publishes side-by-side `--bench` comparisons |
| **`linux-arm64`** | **`ubuntu-24.04-arm`** (Native ARM64 silicon!) | Compiles **GCC vs. Clang/LLVM `-O3 -march=armv8-a+crypto+simd`** on real ARM64 servers (`≤ 2 MB` prod gate), benchmarks NEON vectorization via `cntvct_el0`, and runs **native ARM64 Clang `ASan + UBSan` + `TSan`** to catch weak-memory-ordering bugs that x86 TSO hides |
| **`sanitizers-x86_64`** | `ubuntu-latest` (x86_64) | Runs Clang **`ASan + UBSan`** (`-fno-sanitize-recover=all`) and **`TSan`** (`halt_on_error=1:second_deadlock_stack=1`) across all 9 suites |
| **`windows-ucrt64`** | `windows-latest` (MSYS2 UCRT64) | Builds native Windows PE binary + `≤ 2 MB` `-DRAIL_NO_TESTS` prod PE, runs `--test`, and publishes Windows `--bench` |
| **`chaos-8dc`** | `ubuntu-latest` (9-Container Docker Mesh) | Builds the stripped `-DRAIL_NO_TESTS` Debian image, boots **8 isolated `--cpus=1 --memory=4g` UK DC containers** speaking real OpenSSL mTLS 1.3 + a **9th isolated `rail-dc9-loadgen` container**, fires **440 concurrent mixed mTLS transactions** (160 steady + 160 loadgen across both Edges + 120 during simultaneous `MAN` Shard + `LDS` CDE blackout), asserts **`0` dropped transactions** & automatic SWIM recovery, and logs `p50/p95/p99` ms + RAM |
| **`pages`** | `ubuntu-latest` -> GitHub Pages | Publishes every commit's live **x86_64 + ARM64 + Windows GCC vs. Clang/LLVM** benchmarks, Top-12 stack frames, 8-DC chaos stats, and architecture SVGs to **`https://agentdavo.github.io/train/`** |

### Measured Live 8-DC Fleet Resource Usage (`docker stats --no-stream`)

| Container | UK DC | Role | Node / AZ | CPU % | Live RAM Usage | Cap | % of 4 GB Cap |
|---|---|---|---|---:|---:|---:|---:|
| `rail-dc1-lone` | **LON-E** | Edge HTTP/TLS Gateway | `node-1` / `az=0` | `2.13%` | **`8.42 MB`** | `4.295 GB` | `0.20%` |
| `rail-dc2-lonw` | **LON-W** | Edge HTTP/TLS Gateway | `node-2` / `az=1` | `3.35%` | **`8.19 MB`** | `4.295 GB` | `0.19%` |
| `rail-dc3-man` | **MAN** | OLTP Shard + Gate + WAL | `node-101` / `az=2` | `0.74%` | **`7.08 MB`** | `4.295 GB` | `0.16%` |
| `rail-dc4-bhx` | **BHX** | OLTP Shard + Gate + WAL | `node-102` / `az=3` | `0.76%` | **`6.49 MB`** | `4.295 GB` | `0.15%` |
| `rail-dc5-brs` | **BRS** | OLTP Shard + Gate + WAL | `node-103` / `az=4` | `0.91%` | **`6.67 MB`** | `4.295 GB` | `0.16%` |
| `rail-dc6-edb` | **EDB** | OLTP Shard + Gate + WAL | `node-104` / `az=5` | `0.88%` | **`6.96 MB`** | `4.295 GB` | `0.16%` |
| `rail-dc7-lds` | **LDS** | Isolated PCI-DSS CDE Vault | `node-201` / `az=6` | `0.80%` | **`7.10 MB`** | `4.295 GB` | `0.17%` |
| `rail-dc8-ncl` | **NCL** | Isolated PCI-DSS CDE Vault | `node-202` / `az=7` | `1.41%` | **`7.03 MB`** | `4.295 GB` | `0.16%` |
| **8-DC Fleet Total** | **8 UK DCs** | **2 Edge + 4 Shard + 2 CDE** | **8 vCPU** | — | **`57.94 MB`** | **`34.36 GB`** | **`0.17%`** |

### Reproducing the GitHub Actions 8-DC Chaos Container Locally (`Dockerfile`)

```dockerfile
FROM debian:bookworm-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libssl-dev libsqlite3-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rail_*.h rail_main.c ./
RUN gcc -std=c11 -O3 -ftree-vectorize -DRAIL_DEF=static -DRAIL_NO_3D -DRAIL_NO_TESTS \
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual -Wvla \
    -fno-common -fstack-protector-strong rail_main.c -o /rail -lssl -lcrypto -lsqlite3 -lz -lpthread \
    && strip --strip-all /rail

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 libsqlite3-0 zlib1g ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /rail /usr/local/bin/rail
ENTRYPOINT ["/usr/local/bin/rail"]
```

```bash
# Triggered automatically on every push via .github/workflows/ci.yml (chaos-8dc),
# or run locally with Docker against the exact same 8-DC topology:
docker build -t uk-rail-c11:prod -f Dockerfile .
docker network create rail-uk-mesh
# Boot 4 OLTP Shards (MAN/BHX/BRS/EDB), 2 PCI CDEs (LDS/NCL) & 2 Edge Gateways (LON-E/LON-W),
# then inject simultaneous dual-DC blackout:
docker pause rail-dc3-man rail-dc7-lds
curl -i "http://127.0.0.1:18081/api/v1/search?from=KGX&to=EDB"      # -> X-Rail-Mesh-Peer: node-102/103/104
curl -i "http://127.0.0.1:18081/api/v1/settlement/tocs"             # -> X-Rail-Mesh-Peer: node-202 (NCL)
docker unpause rail-dc3-man rail-dc7-lds                            # -> Auto-recovers to 6/6 ALIVE
```

> **Honest Distributed-Systems Note on GitHub Runners:** The `chaos-8dc` job runs **real OS processes, real TCP sockets, real OpenSSL 3 mTLS 1.3 handshakes, real SQLite WAL files, and real `docker pause` blackouts** across 8 cgroup-isolated containers on every commit. Because all 8 containers share one runner kernel bridge (`< 0.5 ms` RTT), staging soak tests across UK regions should additionally layer realistic inter-city fiber RTT (`4–12 ms`) and packet loss via Linux `tc netem`.

---

## NGINX Singleflight Edge Cache (250k Concurrent Web Visitors)

Front `--role=edge` C11 nodes with active-active NGINX `proxy_cache_lock on` to collapse viral timetable/disruption spikes to **1 backend miss per key** while keeping HTML pages carrying per-request CSP nonces (`/`, `/docs`, `/operator`, `/gov`) and all authenticated/mutating endpoints strictly uncached:

```nginx
proxy_cache_path /dev/shm/rail_cache levels=1:2 keys_zone=rail_public:256m max_size=2g inactive=60s use_temp_path=off;

upstream uk_rail_edges {
    zone uk_rail_edges 128k;
    server 10.89.10.11:8080 max_fails=2 fail_timeout=3s; # LON-E
    server 10.89.10.12:8080 max_fails=2 fail_timeout=3s; # LON-W
    keepalive 256;
}

server {
    listen 443 ssl http2 reuseport;
    # Cache ONLY pure read-only public JSON (never HTML pages with per-request CSP nonces!)
    location ~ ^/api/v1/(stations|search|fares/best-guidance|trains/live|trains/feed-health|gbr/cutover-status|openapi\.json)$ {
        proxy_cache rail_public;
        proxy_cache_lock on;
        proxy_cache_lock_timeout 2s;
        proxy_cache_use_stale error timeout updating http_500 http_502 http_503;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_pass http://uk_rail_edges;
    }
    location / {
        proxy_no_cache 1;
        proxy_cache_bypass 1;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_pass http://uk_rail_edges;
    }
}
```

---

## API Authentication Matrix & Production Operations Runbook

| Route Surface | Auth Mechanism | Domain-Separated HKDF Key | Write / PII Boundary |
|---|---|---|---|
| Public Search, Best-Fare, Live Trains, Feed Health, OpenAPI | Unauthenticated (CoDel P2 + Rate Limit) | — | Zero PII; `GBR_DIRECT == ONLINE_TPR` parity |
| Station Gateline (`/api/v1/gate/*`, `/tickets/verify`) | `X-Rail-Gate-Sig` HMAC-SHA256 (prod mandatory) | `gate_hmac_key` | P0 Priority; RSSB `EXIT` ALWAYS allowed |
| Mobile App, Wallets, Recovery & Aftercare (`/api/v1/mobile/*`) | Bearer HS256 JWT + Rotating Refresh Token Family | `mobile_jwt_key` / `wallet_sig_key` | Replay revokes entire token family; caller `subject_id` blocked on register |
| Operator & Railway Owner Portal (`/operator`, `/api/v1/operator/*`) | 2FA (`PBKDF2 + TOTP`) `rail_opsid` + `X-CSRF-Token` | `op_session_key` | **Zero Passenger PII**; tenant-scoped; `k>=10` / `k>=25` Art. 9 suppression |
| Enterprise Eventing & LENNON (`/api/v1/enterprise/*`) | Operator/Admin 2FA or Gov 3FA (read-only) + HMAC | `enterprise_hmac_key` | CloudEvents `X-Rail-Signature-256`; 64B zero-PII ML features; `X-Manifest-SHA256` |
| UK Parliament Select Committee (`/gov`, `/api/v1/gov/*`) | **3FA (`PBKDF2 + TOTP + 60s HW Key`) `rail_govsid`** | `gov_3fa_key` (isolated from 2FA!) | **`403 READ_ONLY_OVERSIGHT`** on writes; **`403 PRIVACY_FIREWALL`** on PII |

- **Fail-Closed Production Boot:** Never pass `--dev` in production. Export `RAIL_MASTER_SECRET` (`>= 32` high-entropy chars from KMS/HSM) + optional `RAIL_CLUSTER_SECRET` (`>= 32` chars) + `--pki-dir=/etc/rail/pki`. Startup refuses to run (`EXIT=1`) if `RAIL_MASTER_SECRET` is missing or short.
- **Graceful Zero-Drop Deploys:** On `SIGTERM`, nodes transition to `RAIL_NODE_DRAINING` (preserved by SWIM heartbeats), drain inflight HTTP/mTLS work, checkpoint SQLite WAL, and wipe every key buffer with `rail_secure_zero()`.

---

## Build & Run Quickstart

### Local demo with Podman

The single container serves both the HTML and the APIs. It runs as an unprivileged user with a read-only filesystem and an in-memory database. The image contains the stripped server, its runtime libraries and trusted CA certificates. It excludes the compiler, 3D viewer, test harness and fare data.

Run these commands once from the repository root with Podman running. They use the host network so the app can listen on loopback and keep the passwordless operator demo local. On Windows this uses the Podman WSL machine's localhost forwarding. Keep the default loopback binding. Anyone with local access can use the demo accounts.

```powershell
podman build -t localhost/rail-local:demo .
podman run -d --name rail-local-test --network=host --read-only --cap-drop=all --security-opt=no-new-privileges localhost/rail-local:demo
```

For historical fares, use this run command **instead of** the one above. Set `$fares` to the absolute path of your own prepared GBFARES2 file.

```powershell
$fares = (Resolve-Path 'C:\data\gbfares2.tsv').Path
podman run -d --name rail-local-test --network=host --read-only --cap-drop=all --security-opt=no-new-privileges --mount "type=bind,source=$fares,target=/data/fares.tsv,ro" -e RAIL_GB_FARES_TSV=/data/fares.tsv localhost/rail-local:demo
```

Open [passenger search](http://127.0.0.1:8081/), [operator sign-in](http://127.0.0.1:8081/operator/login), [committee sign-in](http://127.0.0.1:8081/gov/login) or [API docs](http://127.0.0.1:8081/docs). Use `podman stop rail-local-test` and `podman start rail-local-test` for subsequent runs. Restarting clears demo changes and sessions and reloads the mounted fares. The native executable on port 8080 and this container on 8081 have separate databases. Use separate browser profiles if testing both at once because cookies can be shared across ports.

### Linux (x86_64 or ARM64 — Debian / Ubuntu / Production)
```bash
# 1. Stripped production binary with all 2,595 stations and no test harness
gcc -std=c11 -O3 -march=native -ftree-vectorize -DRAIL_DEF=static -DRAIL_NO_3D -DRAIL_NO_TESTS \
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual -Wvla \
    -fno-common -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    rail_main.c -o rail-prod -lssl -lcrypto -lsqlite3 -lz -lpthread && strip --strip-all rail-prod

# 2. Full verification + benchmark binary (all 16 core files)
gcc -std=c11 -O3 -march=native -ftree-vectorize -DRAIL_DEF=static -DRAIL_NO_3D \
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual -Wvla \
    -fno-common -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    rail_main.c -o rail -lssl -lcrypto -lsqlite3 -lz -lpthread

./rail --test                # Nine suites, 564 assertions without the viewer
./rail --bench               # 20-row calibrated cycle + ns profiler & 1B tx/day projection
./rail --stampede=10000000   # 10,000,000 simulated passengers
```

### Windows (MSYS2 UCRT64 GCC 16.2.0 + OpenSSL 3.6.4 + SQLite 3)
```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
gcc -std=c11 -O3 -march=native -mavx2 -DRAIL_DEF=static -DRAIL_NO_3D `
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual -Wvla `
    -fno-common -fstack-protector-strong `
    rail_main.c -o rail.exe -lssl -lcrypto -lsqlite3 -lws2_32 -lbcrypt -lz

# All-in-one dev node (prints live 30s TOTP codes for 7 TOC/Infra accounts + 3FA select_committee)
.\rail.exe --role=cluster --port=8080 --rpc-port=9400 --uk-8dc --dev
```

Live Endpoints once running:
- **Passenger Booking, Best-Fare Guidance & UK SVG Map:** `http://127.0.0.1:8080/`
- **Interactive OpenAPI 3.1 Docs (`115` paths / `121` ops):** `http://127.0.0.1:8080/docs` & `/api/v1/openapi.json`
- **Zero-PII Operator & Railway Owner Portal (2FA):** `http://127.0.0.1:8080/operator`
- **UK Parliament Transport Select Committee Portal (3FA):** `http://127.0.0.1:8080/gov`
- **Zero-PII Prometheus Telemetry:** `http://127.0.0.1:8080/metrics` & `/api/v1/metrics`

---

*Software copyright (c) 2026 David Smith, published source-available under the [Business Source License 1.1 (BUSL-1.1)](LICENSE) (`Additional Use Grant: None`; free for non-production audit, compilation, and benchmarking; **negotiated commercial or outright perpetual commercial/public-sector licences & IP buyouts available directly from the author**; clean single-author IP chain-of-title — external PRs require a signed CLA). Embedded Great Britain station directory (2,595 stations, ORR Table 1410 FY 2025–26 & DfT NaPTAN) contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/). Full chronological commit log, per-wave verification outputs, and benchmark deltas are maintained in [LEDGER.md](LEDGER.md). Engineering rules and the v2.2 16-file trust-boundary contract are codified in [AGENTS.md](AGENTS.md).*
