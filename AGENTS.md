# AGENTS.md — Pure C11 UK/EU Rail Platform v2 Engineering Contract (`16` Core Files)

> **Engineering Inspiration & Non-Affiliation Disclaimer:** This BUSL-1.1 source-available repository (`LICENSE`; negotiated perpetual commercial/public-sector licences available) is inspired solely by the publicly documented engineering philosophies of **John Carmack**, **Linus Torvalds**, **Tim Sweeney**, and **Sean Barrett (STB)**. **None of them had any involvement in, review of, or endorsement of this project.**  
> **v2 Hard Ceiling:** Core rail platform strictly **16 C source files** (`15` focused, security-isolated STB `.h` headers + `1` razor-thin unity `rail_main.c`), plus `1` optional standalone 3D viewer STB header (`rail_3d_journey.h`, cleanly disableable via `-DRAIL_NO_3D`). Production binaries compile with **`-DRAIL_NO_TESTS`** and exclude `rail_test_bench.h`. The size limit for each stripped core and production executable is **2 MB (2,000,000 bytes)** on Linux and Windows.

---

## 1. Non-Negotiable v2 16-File Trust-Boundary Budget

Do **NOT** create additional `.c` or `.h` files. Every feature, protocol, route, or test belongs inside the designated trust-boundary STB single-header library below, respecting the **strict acyclic include DAG** (a lower layer NEVER includes a higher layer):

| # | File | Layer | Area of Concern & Isolation Invariant | Allowed Internal `#include`s |
|---:|---|---:|---|---|
| 1 | `rail_core.h` | L0 | Arenas, checked integer math, zero-copy slices, intrusive lists, OpenSSL 3 crypto (`AES-256-GCM`, `HMAC-SHA256`, `PBKDF2`, `HKDF`, RFC 6238 `TOTP`), `rail_ct_equal`/`rail_secure_zero`, BE wire codec, 64B `rail_rpc_hdr_t`, bounded JSON/HTML/CSV escapers, OS threading PAL, `rdtscp`/`cntvct_el0` HDR telemetry, 128B atomic Flight-Recorder, `epoch_sha256` | Standard C11 headers (+ OpenSSL inside `#ifdef RAIL_CORE_IMPLEMENTATION` only) |
| 2 | `rail_uk_data.h` | L1 | Verified 2025–2026 UK National Rail `.rodata` tables (**all 2,595 official GB stations** from ORR FY25/26 + DfT NaPTAN OGL v3.0 in `71.7 KiB` zero-reloc `.rodata`, 24 TOCs + 4 Infra Owners `NR`/`H1`/`HXI`/`ET`, 98 routed hubs, 30 corridors, 11 interchanges, 10 National Railcards incl. `JCP`, Concessions), pure Dijkstra, NRCoT §14.2 Split-Ticket DP, Best-Fare Guidance & Open Retail Market Parity (`GBR_DIRECT == ONLINE_TPR`), DEFRA CO2, pure-int OSGB36->WGS84 & NaPTAN CSV loader, 14-TOC DFTO mask, SVG projector, Hamilton ORCATS splitter | `rail_core.h` |
| 3 | `rail_compliance.h` | L2 | EU/UK GDPR + DUAA 2025, per-subject AES-256-GCM DEK crypto-shredding + PITR tombstones, Art. 9 zero-retention Disabled Railcard & 124B BE PRM Assist codec, NRCoT/EU Delay Repay, hash-chained audit log, NIS2/UK-CSR/CRA & CycloneDX 1.5 v2.0.0 SBOM, HKDF-isolated Operator 2FA & **Parliamentary 3FA** (`+ 60s HW Key` w/ fail-closed replay ring), k-anonymity small-cell suppression | `rail_core.h`, `rail_uk_data.h` |
| 4 | `rail_mesh.h` | L2 | Multi-tier separate-process (`--role=edge\|shard\|payment\|cluster`) OpenSSL mTLS 1.3 binary RPC mesh: SPIFFE X.509 PKI, pre-warmed multiplexed pools, strict 0-RTT write gate, 64-stripe Dekker RCU ring, SWIM gossip, consistent-hash ring, hedged reads, CoDel/AIMD, graceful drain | `rail_core.h` |
| 5 | `rail_storage_pgwire.h` | L3a | **Zero-SQLite / Zero-`libpq`** pure-C11 PostgreSQL 17 v3.0 wire client (`SSLRequest` TLS 1.3 + RFC 7677 `SCRAM-SHA-256`) | `rail_core.h` |
| 6 | `rail_storage_sqlite.h` | L3b | **27-table** embedded SQLite3 WAL OLTP core (`gbr_authority` 5-stage+`REVERT`, zero-medical-PII `assist_requests`, `enterprise_webhooks` + outbox backoff/DLQ/replay, 64-slot stmt cache), GDPR/crypto-shredding, Bookings/Recovery, Ledger, Outbox, Mobile/Carnets, 64B zero-PII ML features, LENNON `SDCI+`, zero-PII Operator & Parliamentary Oversight SQL | `rail_core.h`, `rail_uk_data.h`, `rail_compliance.h` |
| 7 | `rail_rolling_stock.h` | L3c | UK Rolling Stock fleet catalog, `uint64_t` 64-stop seat & 16-bay cycle bay bitmasks, `SEA2` BLOB persistence, shard-lease fencing (`owner_epoch`), PRM-first Consist-Swap engine, coach crowding (`popcount`), and arena Read-Only Counterfactual Disruption War-Room simulator | `rail_core.h`, `rail_uk_data.h`, `rail_compliance.h`, `rail_storage_sqlite.h` |
| 8 | `rail_pci_vault.h` | L4a | **Hard PCI-DSS v4.0.1 CDE Isolation (`824 LOC`, ZERO `<sqlite3.h>`!):** Visa VTS / Mastercard MDES Network Token Vault (2,048-slot vault, 512-slot velocity), Luhn/PAN/CVV/PAR validation, AES-256-GCM wrapping, keyed PAR HMAC | `rail_core.h`, `rail_compliance.h` |
| 9 | `rail_payments.h` | L4b | 4-PSP active-active orchestrator (`Worldpay/FIS`, `Adyen`, `Checkout.com`, `Stripe`), EWMA + circuit-breaker FSM, 400ms auto-void fence, PSD2 3DS2, double-entry `int64_t` ledger, RSP clearing & payout manifests, signed RSP Aztec eTicket/UTN verifier, and `rail_pay_calc_unit_economics()` acquiring-bps auditor | `rail_core.h`, `rail_uk_data.h`, `rail_compliance.h`, `rail_storage_sqlite.h`, `rail_pci_vault.h` |
| 10 | `rail_contactless.h` | L4b | Sub-50ms station cEMV/PAYG gate API: 64B Blocked Bloom + RCU Robin Hood Hotlist (ARMv8 fences), RSSB safety invariant (deny hotlisted `ENTRY`, ALWAYS allow `EXIT`), passback/impossible-travel, **16** UK OSIs, Pink Validators, TfL/Oval caps, ITSO/ToD/CTR, RCU Disruption Policy & 64B BE Offline MCT Endorsement, 04:30 EOD aggregation | `rail_core.h`, `rail_uk_data.h`, `rail_compliance.h`, `rail_storage_sqlite.h` |
| 11 | `rail_http.h` | L5a | **Pure RFC 9112 Security Core & Socket PAL (`1,904 LOC`, ZERO SQLite/OpenSSL/zlib/HTML!):** Smuggling-proof parser, security headers/CSP/HSTS/CSRF, 64B-padded 16,384-slot 4-way lock-free rate limiter, 64-worker / 4,096-inflight limits, cross-platform `epoll`/`WSAPoll` socket PAL | `rail_core.h` |
| 12 | `rail_wallet.h` | L5b | **ONLY `<zlib.h>` file in repo (`533 LOC`):** Zero-malloc Apple Wallet `.pkpass` STORE ZIP (`NOT VALID FOR TRAVEL` test notice, RSPS3001 Aztec, cycle bay & GPS geofence across all 2,595 GB stations) & signed Google Wallet HS256 `transitObject` JWT | `rail_core.h`, `rail_uk_data.h`, `rail_storage_sqlite.h`, `rail_payments.h` |
| 13 | `rail_ui_ssr.h` | L5c | **Plain-White GOV.UK Design System WCAG 2.2 AA SSR Templates (`2,008 LOC`, ZERO OS/OpenSSL/SQLite/zlib, `0` inline `style=`, `0` `innerHTML`):** Passenger (`/` w/ 2,595-stn combobox, Split Tickets, Coach Seat + Free Bike-Only reservation, `"NOT VALID FOR TRAVEL"` eTicket + Wallet + ORCATS, light UK+London maps, Live Board, Delay Repay & Remote Rural GPS Be-Out), OpenAPI `/docs`, Operator 2FA `/operator` (w/ Route Editor & bar charts), Parliamentary 3FA `/gov` | `rail_core.h`, `rail_uk_data.h`, `rail_compliance.h`, `rail_storage_sqlite.h`, `rail_rolling_stock.h`, `rail_payments.h`, `rail_contactless.h`, `rail_http.h` |
| 14 | `rail_api.h` | L5d | Single-source `RAIL_WEB__ROUTES[]` -> OpenAPI 3.1 (`113` core paths / `119` core ops; `115`/`121` w/ 3D), 64-striped 512–2,048 train pool + wait-free `<200ns` sold-out + shard-lease fencing, decoupled Bike-Only reservation (`cycle-reserve` + HMAC `release`), **Rural GPS Be-Out (`be-out`) & Nearest-Station**, Operator Route Editor, OIDC/JWKS, SSRF-hardened Enterprise webhooks+DLQ, Darwin single-ingest RCU shield, 6 RDG/NR gateway contracts, Offline mobile bundle, 3FA UK4 readiness, Edge mTLS forwarder & HTTP worker engine | All L0–L5c headers (+ optional `rail_3d_journey.h`) |
| 15 | `rail_test_bench.h` | Dev | All 9 End-to-End Verification Suites (`513` core assertions), 20/21-row Calibrated `--bench` Profiler & Deterministic `10,000,000`-Passenger `--stampede[=N]` Harness — **compiled out cleanly in production via `-DRAIL_NO_TESTS`!** | All 14 lower headers (+ optional `rail_3d_journey.h`) |
| 16 | `rail_main.c` | App | Razor-thin Unity Entrypoint (`1,345 LOC`): defines `#define RAIL_*_IMPLEMENTATION` for all 14 core STB headers (+ `rail_test_bench.h` under `#ifndef RAIL_NO_TESTS`, + `rail_3d_journey.h` under `#ifndef RAIL_NO_3D`), CLI (`--stampede`, `--inv-ways`), fail-closed `!dev_mode` `RAIL_MASTER_SECRET >= 32`, deduplicated `--peers=`, live 500ms SWIM heartbeat daemon, graceful `SIGINT`/`SIGTERM` drain | All 14 core headers (+ `rail_test_bench.h` / `rail_3d_journey.h`) |
| 17* | `rail_3d_journey.h` | Opt | Optional standalone pure-C11 procedural UK DEM + OS Terrain 50 `.asc` loader + WebGPU (WGSL) / WebGL2 3D Route Fly-Through & Interactive 3D Coach Seat Selector (disable via `-DRAIL_NO_3D`) | `rail_core.h`, `rail_uk_data.h` |

Documentation, licensing, CI & visual assets (non-C): `README.md`, `AGENTS.md`, `LEDGER.md`, `LICENSE`, `.gitignore`, `.github/workflows/ci.yml`, `images/*.svg`, `images/*.png`, `images/*.gif`, `images/*.mp4`.

---

## 2. STB Single-Header & Trust-Boundary Rules

1. Place `#ifdef RAIL_<MOD>_IMPLEMENTATION` **outside** the `#ifndef RAIL_<MOD>_H` include guard, protected by `#ifndef RAIL_<MOD>_IMPL_DONE`.
2. Mark every internal helper function `static` with a unique per-module prefix (`rail_pg__*`, `rail_rs__*`, `rail_store__*`, `rail_vault__*`, `rail_pay__*`, `rail_http__*`, `rail_wallet__*`, `rail_ui__*`, `rail_web__*`, `rail_tb__*`) so `-DRAIL_DEF=static` unity builds have zero symbol collisions.
3. `#undef` all implementation-private helper macros before EOF.
4. **Never include `<windows.h>`, `<winsock2.h>`, `<openssl/*>`, `<sqlite3.h>`, `<zlib.h>`, or `<sys/epoll.h>` in any public header section** (before `#ifdef RAIL_*_IMPLEMENTATION`).
5. **Enforced Trust-Boundary Isolation (verified automatically in CI):**
   - `<sqlite3.h>` MUST NEVER appear in `rail_pci_vault.h`, `rail_storage_pgwire.h`, `rail_http.h`, `rail_wallet.h`, or `rail_ui_ssr.h`.
   - `<zlib.h>` MUST appear ONLY inside `rail_wallet.h` implementation.
   - Production server images MUST compile with **`-DRAIL_NO_3D -DRAIL_NO_TESTS`**, eliminating test harnesses and fixtures from deployed binaries (`≤ 2 MB` stripped ELF/PE).

---

## 3. Top 10 Guiding-Star Coding Rules

1. **Zero `malloc`/`free` on Hot Paths:** Allocate per-worker `rail_arena_t` slabs at boot; rewind in `O(1)` via `rail_arena_reset()`. Keep `hot_path_mallocs == 0`.
2. **Pure Functional Domain Core:** Fare math, Railcards, Concessions, Best-Fare Guidance, ORCATS multi-TOC/infrastructure splits, unit economics, fare capping, Delay Repay, and HTTP/RPC parsers take `const` inputs + explicit output/arena pointers with zero hidden globals.
3. **Zero Floats & 100% Checked Integer Math:** Store all GBP pence / EUR cents / basis points in `int64_t` (`rail_money_t`). Use `rail_add_i64`, `rail_sub_i64`, `rail_mul_i64`, `rail_muldiv_i64`, `rail_add_size`, `rail_mul_size` — signed integer overflow UB is forbidden.
4. **Bounded Slices & Buffers Only:** Pass explicit `(ptr, len)` via `rail_str_t`/`rail_bytes_t`/`rail_buf_t`. Never use `strcpy`, `strcat`, `sprintf`, `gets`, `atoi`, `strtok`, or VLAs (`-Wvla`).
5. **Clean Data Structures:** Dissolve special-case branches with circular sentinel `rail_list_t`, `RAIL_CONTAINER_OF`, uniform `1..N` legs/attributions, `uint64_t` bitmasks, and dense `.rodata` tables. Never hide pointers behind `typedef`.
6. **Flat Control Flow & Forward-Only `goto` Cleanup:** Max 3 indentation levels; short cohesive functions; unwind locks, DB transactions, marks, and secret key buffers in strict reverse order via `goto err_*`.
7. **Always-On Invariants & Hardened Crypto:** Mark fallible functions `RAIL_NODISCARD`; keep `RAIL_CHECK` active in release for bounds, double-entry `SUM(debits) == SUM(credits)`, and attribution conservation `SUM(attributions) == gross_fare_p`. Compare secrets ONLY with `rail_ct_equal()`; wipe keys/DEKs/PANs/passwords ONLY with `rail_secure_zero()`.
8. **Lock-Free Reads, ARM64 Fences & Zero-False-Sharing Telemetry:** `static const` `.rodata` for UK rail data; `_Atomic`/RCU swaps with explicit release/acquire fences; `_Alignas(64)` per-thread `rail_tls_metrics_t` shards using calibrated `rdtscp`/`cntvct_el0`. Never use contended global `LOCK XADD` counters or clock syscalls on hot paths.
9. **Hard Privacy & Security Firewalls (GDPR / DUAA 2025 / PCI-DSS v4.0.1 / PSD2 / NIS2):**
   - **Zero-PII Operator Portal:** `rail_operator_txn_view_t` MUST NOT contain `subject_id`, name, email, address, card token, or PAR; tenant scope comes exclusively from HMAC-verified `rail_opsid`; enforce `k>=10` (`k>=25` Art. 9) small-cell suppression.
   - **3FA Parliamentary Read-Only & Privacy Firewall:** `rail_govsid` is HKDF-domain-separated from 2FA `rail_opsid`, requires PBKDF2 + TOTP + single-use 60s HW Key challenge, returns `403 READ_ONLY_OVERSIGHT` on mutations, and returns `403 PRIVACY_FIREWALL` on citizen GDPR endpoints.
   - **Zero-Retention Art. 9 PRM Assist & Zero-PII ML:** Ephemeral signed 124B BE capability tokens with zero stored disability data; 64B ML features carry zero PII and zero Art. 9 fields.
   - **Anti-Timing-Oracle, Zero-PAN Outside CDE & Zero 0-RTT on Writes:** Never echo raw per-request `rdtscp` crypto cycles in public HTTP headers; raw PAN/CVV never leave `rail_pci_vault.h` / `--role=payment`; CVV is never persisted; `SSL_CTX_set_max_early_data(0)` + `RAIL_RPC_FLAG_NO_0RTT` on all writes.
10. **Strict Compiler + Static Analysis + Multi-Arch CI + `LEDGER.md` Discipline:** Every change must compile cleanly with zero warnings (x86_64 GCC/Clang, ARM64 NEON, Windows UCRT64, both full and `-DRAIL_NO_TESTS`), pass `--test`, pass GCC `-fanalyzer`, pass `ASan+UBSan+TSan`, and append an entry to `LEDGER.md` for every Git commit.

---

## 4. Build, Static Analysis & Test Commands

### Linux Production Binary (`-DRAIL_NO_3D -DRAIL_NO_TESTS`, `≤ 2 MB` Stripped ELF)
```bash
gcc -std=c11 -O3 -march=native -ftree-vectorize -DRAIL_DEF=static -DRAIL_NO_3D -DRAIL_NO_TESTS \
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual -Wvla \
    -fno-common -fstack-protector-strong \
    rail_main.c -o rail-prod -lssl -lcrypto -lsqlite3 -lz -lpthread && strip --strip-all rail-prod
```

### Windows (MSYS2 UCRT64 GCC 16.2.0 + OpenSSL 3.6.4 + SQLite 3)
```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
gcc -std=c11 -O3 -march=native -mavx2 -DRAIL_DEF=static -DRAIL_NO_3D `
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual -Wvla `
    -fno-common -fstack-protector-strong `
    rail_main.c -o rail.exe -lssl -lcrypto -lsqlite3 -lws2_32 -lbcrypt -lz
.\rail.exe --test
.\rail.exe --bench
```

### Static Analysis Gate
```powershell
gcc -std=c11 -O2 -fanalyzer `
    -Werror=analyzer-null-dereference -Werror=analyzer-use-after-free `
    -Werror=analyzer-double-free -Werror=analyzer-malloc-leak `
    -fsyntax-only rail_main.c
```

---

## 5. Git & `LEDGER.md` Changelog Mandate

- Keep commits atomic and scoped by architectural wave/feature.
- **Every commit MUST append a dated entry to `LEDGER.md`** documenting: commit scope, files modified, invariants/tests passed, and key cycle/nanosecond benchmark deltas.
- Never commit build binaries (`rail.exe`, `rail`), SQLite `.db`/`.db-wal` files, or `.pem`/`.key` secrets.
