/*
 * rail_api.h - Level 5d Pure ISO C11 STB Single-Header REST API Router,
 * Single-Source RAIL_WEB__ROUTES[] & OpenAPI 3.1.0 Spec, Edge mTLS 1.3
 * Forwarder, Built-In Backend RPC Dispatcher & Zero-Malloc Server Engine.
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Contactless cEMV Transit Platform (1B transactions/day architecture).
 *
 * Engineering Discipline: Carmack + Torvalds + Sweeney
 *   - Pure ISO C11 (-std=c11 -Wall -Wextra -Werror -Wpedantic -Wvla)
 *   - ZERO hot-path malloc/free (single startup slab for per-worker arenas
 *     rewound in O(1) via rail_arena_reset() after every HTTP response!)
 *   - Delegates RFC 9112 parsing/security framing & OS sockets to rail_http.h,
 *     Apple .pkpass ZIP / Google Wallet JWT to rail_wallet.h (ZERO zlib
 *     dependency here!), and WCAG 2.2 AA SSR HTML/SVG rendering to rail_ui_ssr.h
 *   - Preserves 100% of public rail_web_* symbols & signatures
 *   - Anti-timing-oracle compliant: NEVER echoes raw rdtscp crypto cycles
 *
 * Acyclic DAG: L5d leaf header including L0..L5c lower headers ONLY.
 * Zero OS socket, epoll, zlib, or OpenSSL includes in public declarations
 * (OpenSSL SSL/ERR headers confined strictly to implementation).
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_api.h"
 *   In EXACTLY ONE .c file:   #define RAIL_API_IMPLEMENTATION
 *                             #include "rail_api.h"
 */

#ifndef RAIL_API_H
#define RAIL_API_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"
#include "rail_mesh.h"
#include "rail_storage_sqlite.h"
#include "rail_rolling_stock.h"
#include "rail_pci_vault.h"
#include "rail_payments.h"
#include "rail_contactless.h"
#include "rail_http.h"
#include "rail_wallet.h"
#include "rail_ui_ssr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. SERVER CONFIGURATION & ENGINE INSTANCE (ZERO HIDDEN GLOBALS)           */
/* ========================================================================= */

/* Published adult singles for historical comparisons. No link to checkout. */
typedef struct rail_web_fare_row {
    uint32_t pair;
    /* Two 7-bit setter characters, 17 bits for pence, 1 for a day single. */
    uint32_t price;
} rail_web_fare_row_t;

typedef struct rail_web_fare_book {
    const rail_web_fare_row_t *rows;
    size_t count;
    char date[11];
} rail_web_fare_book_t;

typedef struct rail_web_config {
    const char               *bind_host;          /* Default "127.0.0.1" */
    uint16_t                  http_port;          /* 0 -> OS ephemeral port */
    uint32_t                  num_workers;        /* 1..RAIL_WEB_MAX_WORKERS */
    size_t                    arena_bytes;        /* Per-worker arena (min 256 KiB) */
    uint32_t                  io_timeout_ms;      /* Slowloris / idle deadline */
    uint32_t                  max_inflight;       /* CoDel soft-shed ceiling */
    uint32_t                  inv_ways;           /* Slots per stripe (0=>8 => 512 trains; max 32 => 2,048) */
    uint32_t                  rate_limit_rps;     /* Public IP token rate (0=disable) */
    uint32_t                  rate_limit_burst;   /* Public IP burst cap */
    rail_mesh_role_t          node_role;          /* EDGE / SHARD / PAYMENT / CLUSTER */
    bool                      dev_mode;           /* True -> show demo TOTP helper on /operator/login */
    bool                      enable_tls;         /* Optional OpenSSL TLS 1.3 HTTPS */
    const char               *tls_cert_pem;
    const char               *tls_key_pem;
    const char               *transcapi_key;      /* Optional server-side fare guide key, owned by caller */
    rail_web_fare_book_t      fare_book;          /* Optional read-only local demonstration data */
    bool                      tfl_fares;          /* Site operator enabled TfL fare lookup */

    /* Domain engines owned by caller (must outlive rail_web_server_t!) */
    rail_store_t             *store;
    rail_comp_kek_ring_t     *kek_ring;
    rail_pay_vault_t         *vault;
    rail_pay_engine_t        *payments;
    rail_cl_engine_t         *contactless;
    rail_mesh_cluster_t      *cluster;            /* Optional 8-UK-DC SWIM topology */
    rail_mesh_pool_t         *mesh_pool;          /* Optional remote mTLS shard pool */
    const rail_uk_ext_dir_t  *ext_stations;       /* Optional DfT NaPTAN 2,600+ GPS directory */
} rail_web_config_t;

typedef enum rail_feed_health_state {
    RAIL_FEED_LIVE                  = 0,
    RAIL_FEED_STALE_WARNING         = 1,
    RAIL_FEED_FAULT_REPORTED        = 2,
    RAIL_FEED_REPAIR_PENDING_VERIFY = 3
} rail_feed_health_state_t;

typedef struct rail_feed_health {
    _Atomic(uint32_t) state;
    _Atomic(uint64_t) last_fresh_utc_ms;
    _Atomic(uint64_t) fault_reported_utc_ms;
    _Atomic(uint64_t) stale_threshold_ms;
    _Atomic(uint64_t) fresh_updates;
    _Atomic(uint64_t) fault_at_updates;
} rail_feed_health_t;

/* Lock-free Network Rail Darwin Single-Ingest RCU Shield (1 upstream push -> N passenger reads) */
typedef struct rail_darwin_rcu {
    rail_mutex_t writer; /* Orders feed commits. Readers use only the atomics below. */
    _Atomic(uint64_t) upstream_pushes;
    _Atomic(uint64_t) fanout_reads_served;
    _Atomic(uint64_t) last_darwin_seq;
    _Atomic(uint64_t) last_push_utc_ms;
    _Atomic(uint32_t) active_disruptions;
} rail_darwin_rcu_t;

typedef struct rail_web_inv_slot {
    _Atomic(uint64_t)     rtd_hash;        /* 0 == empty, non-zero == fnv1a64(rtd), mapping zero to one */
    _Atomic(uint16_t)     free_seat_hint;  /* Wait-free fast-fail: 0 => 409 SOLD_OUT (<200 ns) */
    uint16_t              pad0_;
    uint32_t              last_use;
    uint64_t              gen;
    rail_seat_inventory_t inv;
} rail_web_inv_slot_t;

typedef struct rail_web_inv_stripe {
    RAIL_CACHELINE_ALIGN rail_mutex_t mu;
    uint32_t                          count;
    uint32_t                          lru_tick;
    uint64_t                          next_gen;
} rail_web_inv_stripe_t;

/* Local snapshots are short-lived. Only the worker filling a reserved entry
 * can touch its bytes until it publishes under the cache lock. */
typedef struct rail_web_feed_entry {
    char path[112];
    uint64_t expires_ms;
    size_t len;
    bool loading;
    char data[65536];
} rail_web_feed_entry_t;

typedef struct rail_web_feed_cache {
    rail_mutex_t mu;
    uint64_t requests[220]; /* One-minute budget for the optional TfL feed. */
    uint64_t retry_ms[2];
    size_t next;
    unsigned active;
    uint64_t fares[190]; /* rolling day also covers the UK daylight saving change */
    size_t fare_next;
    rail_web_feed_entry_t entry[32];
} rail_web_feed_cache_t;

typedef struct rail_web_worker rail_web_worker_t;

typedef struct rail_web_server {
    rail_web_config_t         cfg;
    bool                      initialized;
    bool                      net_inited;
    _Atomic(uint32_t)         running;
    _Atomic(uint32_t)         draining;
    _Atomic(uint32_t)         inflight_reqs;
    uint16_t                  bound_port;
    uint16_t                  pad0_;
    uint64_t                  started_utc_ms;
    intptr_t                  listen_fd;          /* Shared listener (Windows/fallback) */
    void                     *tls_ctx;            /* Optional SSL_CTX* (OpenSSL 3.x) */

    /* Derived domain-separated HKDF server keys & operator session revocation */
    uint8_t                    mobile_jwt_key[32];      /* HKDF Mobile Bearer JWT key */
    uint8_t                    google_wallet_key[32];   /* HKDF Google Wallet Save JWT key */
    uint8_t                    apple_wallet_key[32];    /* HKDF Apple Wallet PassKit sig/auth key */
    uint8_t                    email_hmac_key[32];      /* HKDF zero-plaintext email lookup key */
    uint8_t                    enterprise_hmac_key[32]; /* HKDF CloudEvents outbox webhook HMAC */
    uint8_t                    cycle_hmac_key[32];      /* HKDF stateless standalone cycle-bay token key */
    _Atomic(uint32_t)          pbkdf2_inflight;         /* Concurrency cap protecting P1 bookings */
    rail_op_revocation_set_t   op_revocations;
    rail_gov_3fa_replay_ring_t gov_3fa_replay;          /* Single-use 3FA Parliamentary challenge ring */
    rail_rule_epoch_t          rule_epoch;              /* Content-addressed immutable SHA-256 epoch */
    rail_web_rl_table_t        rl;
    rail_flight_ring_t         flight_ring;             /* Zero-PII 64B deterministic flight recorder */

    /* 64-striped hash-indexed train seat inventory pool (demand-paged at boot, zero hot-path malloc) */
    rail_web_inv_stripe_t     seat_stripes[RAIL_WEB_INV_STRIPES];
    rail_web_inv_slot_t      *seat_slots;
    uint32_t                  seat_inv_ways;
    uint32_t                  seat_inv_total;
    _Atomic(uint64_t)         sold_out_fast_rejects;
    _Atomic(uint64_t)         shard_lease_fences;

    /* Monotonic ID generators */
    _Atomic(uint64_t)         next_booking_id;
    _Atomic(uint64_t)         next_tap_id;
    _Atomic(uint64_t)         next_action_id;
    _Atomic(uint64_t)         next_disrupt_ver;

    /* Seeded demo operator accounts (for dev_mode /operator/login helper ONLY) */
    size_t                    demo_seed_count;
    rail_store_op_seed_info_t demo_seeds[8];

    /* Worker threads & single startup-allocated contiguous arena/IO slab */
    uint32_t                  worker_count;
    rail_thread_t             accept_thread;
    bool                      accept_started;
    uint8_t                  *slab_mem;
    size_t                    slab_bytes;
    rail_web_worker_t        *workers;            /* 64B-aligned inside slab_mem */

    /* O(1) lock-free ledger health cache (avoids O(N) DB scan on P0 /api/v1/health) */
    _Atomic(uint32_t)         ledger_balanced_cache;
    _Atomic(uint64_t)         ledger_journals_cache;

    /* Wait-free live-travel-data staleness watchdog & verify-before-restore gate (FTS 120045-2026) */
    _Alignas(64) rail_feed_health_t feed_health;

    /* Wait-free Network Rail Darwin single-ingest fan-out shield */
    _Alignas(64) rail_darwin_rcu_t  darwin_rcu;
    rail_web_feed_cache_t    *feed_cache;

    /* Pre-rendered immutable UI fragments (UK SVG map + station/railcard <option>s) */
    rail_ui_static_cache_t    ui_cache;
} rail_web_server_t;

/* ========================================================================= */
/* 2. PUBLIC API DECLARATIONS (WITH KERNEL-DOC CONTRACTS)                    */
/* ========================================================================= */

/**
 * rail_web_config_default - Populate @cfg with safe production-hardened defaults.
 *
 * Preconditions: @cfg must be non-NULL (caller-owned).
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_web_config_default(rail_web_config_t *cfg);

/**
 * rail_web_server_init - Bind domain engines, derive HKDF subkeys, and initialize server state.
 *
 * Preconditions: @srv and @cfg non-NULL; domain engines initialized and outlive @srv.
 * Invariants: Zero hidden globals; caller MUST pair with rail_web_server_destroy().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_CRYPTO, or RAIL_ERR_IO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_web_server_init(rail_web_server_t *srv,
                                                        const rail_web_config_t *cfg);

/**
 * rail_web_server_start - Bind HTTP(S) listener, allocate worker slabs, and launch workers.
 *
 * Preconditions: @srv initialized via rail_web_server_init().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_IO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_web_server_start(rail_web_server_t *srv);

/**
 * rail_web_server_stop - Gracefully drain inflight HTTP requests, join threads, and free slab.
 */
RAIL_DEF void rail_web_server_stop(rail_web_server_t *srv);

/**
 * rail_web_server_destroy - Stop server, wipe derived keys, and release internal sync objects.
 */
RAIL_DEF void rail_web_server_destroy(rail_web_server_t *srv);

/**
 * rail_web_handle_http_bytes - Deterministic zero-socket HTTP/1.1 dispatch into caller buffer.
 *
 * Preconditions: @srv initialized; @req_arena, @resp_out, @out_resp_len non-NULL.
 * Invariants: Rewinds @req_arena via rail_arena_reset() before return; hot_path_mallocs == 0.
 * Returns: RAIL_OK or RAIL_ERR_NOMEM/INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_web_handle_http_bytes(
    rail_web_server_t *srv,
    const uint8_t *req_bytes,
    size_t req_len,
    const char *client_ip_or_null,
    bool is_tls,
    rail_arena_t *req_arena,
    uint8_t *resp_out,
    size_t resp_cap,
    size_t *out_resp_len);

/**
 * rail_web_mesh_rpc_handler - Built-in mTLS 1.3 RPC dispatcher for --role=shard|payment|cluster.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_web_mesh_rpc_handler(
    void *user_ctx,
    const rail_rpc_hdr_t *req_hdr,
    const char *caller_spiffe_uri,
    const uint8_t *req_payload,
    uint32_t req_len,
    rail_arena_t *req_arena,
    uint8_t *resp_buf,
    uint32_t resp_cap,
    uint32_t *out_resp_len);

/**
 * rail_web_attach_mesh_handlers - Bind rail_web_mesh_rpc_handler() onto a rail_mesh_server_t.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_web_attach_mesh_handlers(
    rail_web_server_t *srv,
    rail_mesh_server_t *mesh_srv,
    rail_mesh_pki_t *pki,
    rail_mesh_cluster_t *cluster,
    const char *bind_ip,
    uint16_t rpc_port,
    uint32_t max_conns);

/**
 * rail_web_route_count - Return the exact number of routes in the single-source route table.
 */
RAIL_DEF size_t rail_web_route_count(void);

/**
 * rail_web_route_path - Return the canonical path string for route index @idx.
 */
RAIL_DEF const char *rail_web_route_path(size_t idx);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_API_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_API_IMPLEMENTATION
#ifndef RAIL_API_IMPL_DONE
#define RAIL_API_IMPL_DONE

#include <openssl/ssl.h>
#include <openssl/err.h>

#define RAIL_API__QUEUE_CAP       1024u
#define RAIL_API__QUEUE_MASK      (RAIL_API__QUEUE_CAP - 1u)

/* Per-worker shared-nothing state (lives inside single startup slab_mem) */
struct rail_web_worker {
    RAIL_CACHELINE_ALIGN rail_web_server_t *srv;
    uint32_t            worker_idx;
    uint32_t            pad0_;
    rail_thread_t       thread;
    bool                started;
    void               *wake_handle;  /* Opaque wake handle from rail_http_wake_create() */
    intptr_t            listen_fd;    /* Own SO_REUSEPORT fd on Linux; -1 on Windows */
    uint8_t            *arena_mem;    /* Dedicated per-worker linear arena slab */
    size_t              arena_cap;
    uint8_t            *rx_buf;       /* Dedicated per-worker HTTP RX slab */
    size_t              rx_cap;
    uint8_t            *tx_buf;       /* Dedicated per-worker HTTP TX slab */
    size_t              tx_cap;
    /* Lock-free SPSC socket handoff queue (acceptor -> worker) */
    RAIL_CACHELINE_ALIGN _Atomic(uint32_t) q_head;
    RAIL_CACHELINE_ALIGN _Atomic(uint32_t) q_tail;
    intptr_t            q_socks[RAIL_API__QUEUE_CAP];
    char                q_ips[RAIL_API__QUEUE_CAP][48];
};

/* ---- Domain-Specific Internal Helpers (HTTP & Socket Primitives Live in rail_http.h) ---- */

static void rail_web__copy_cstr(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool rail_web__valid_entity_code(const char *s)
{
    size_t n;
    if (!s) return false;
    n = strlen(s);
    if (n < 2u || n > 3u) return false;
    for (size_t i = 0u; i < n; ++i) {
        uint8_t c = (uint8_t)s[i];
        bool ok = (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ||
                  (c >= (uint8_t)'0' && c <= (uint8_t)'9');
        if (!ok) return false;
    }
    return true;
}

static inline uint64_t rail_web__sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static inline uint64_t rail_web__sat_sub_u64(uint64_t a, uint64_t b)
{
    return (a > b) ? (a - b) : 0u;
}

static uint32_t rail_web__next_yyyymmdd(uint32_t ymd)
{
    static const uint32_t mdays[12] = {
        31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u
    };
    uint32_t y = ymd / 10000u;
    uint32_t m = (ymd / 100u) % 100u;
    uint32_t d = ymd % 100u;
    uint32_t max_d;

    if (m < 1u || m > 12u || d < 1u || d > 31u) return ymd;
    max_d = mdays[m - 1u];
    if (m == 2u && ((y % 4u == 0u && y % 100u != 0u) || (y % 400u == 0u))) {
        max_d = 29u;
    }
    if (d < max_d) {
        d++;
    } else {
        d = 1u;
        if (m < 12u) {
            m++;
        } else {
            m = 1u;
            y++;
        }
    }
    return y * 10000u + m * 100u + d;
}

static uint64_t rail_web__mono_ms(void)
{
    return rail_ns_now() / UINT64_C(1000000);
}

static bool rail_web__date_since(const char *s, uint32_t first_year)
{
    static const uint32_t mdays[12] = {
        31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u
    };
    uint32_t y, m, d, max_d;
    if (!s || strlen(s) != 10u) return false;
    if (s[4] != '-' || s[7] != '-') return false;
    for (size_t i = 0u; i < 10u; ++i) {
        if (i == 4u || i == 7u) continue;
        if (s[i] < '0' || s[i] > '9') return false;
    }
    y = (uint32_t)(s[0] - '0') * 1000u + (uint32_t)(s[1] - '0') * 100u +
        (uint32_t)(s[2] - '0') * 10u   + (uint32_t)(s[3] - '0');
    m = (uint32_t)(s[5] - '0') * 10u   + (uint32_t)(s[6] - '0');
    d = (uint32_t)(s[8] - '0') * 10u   + (uint32_t)(s[9] - '0');
    if (y < first_year || y > 2035u || m < 1u || m > 12u || d < 1u) return false;
    max_d = mdays[m - 1u];
    if (m == 2u && ((y % 4u == 0u && y % 100u != 0u) || (y % 400u == 0u))) max_d = 29u;
    return d <= max_d;
}

static bool rail_web__valid_iso_date(const char *s)
{
    return rail_web__date_since(s, 2025u);
}

static bool rail_web__parse_stock(const char *s, rail_rolling_stock_id_t *out)
{
    if (!s || !out || s[0] == '\0') return false;
    for (uint32_t i = 0u; i < (uint32_t)RAIL_STOCK_COUNT_; ++i) {
        const rail_rolling_stock_spec_t *sp = rail_stock_get_spec((rail_rolling_stock_id_t)i);
        if (sp && rail_http_str_ieq(rail_str_from_cstr(s), sp->code)) {
            *out = (rail_rolling_stock_id_t)i;
            return true;
        }
    }
    if (strcmp(s, "0") == 0 || rail_http_str_ieq(rail_str_from_cstr(s), "801") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "CLASS_801") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "801_9CAR")) {
        *out = RAIL_STOCK_CLASS_801_9CAR; return true;
    }
    if (strcmp(s, "1") == 0 || rail_http_str_ieq(rail_str_from_cstr(s), "800") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "CLASS_800") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "800_5CAR")) {
        *out = RAIL_STOCK_CLASS_800_5CAR; return true;
    }
    if (strcmp(s, "2") == 0 || rail_http_str_ieq(rail_str_from_cstr(s), "390") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "CLASS_390") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "390_11CAR")) {
        *out = RAIL_STOCK_CLASS_390_11CAR; return true;
    }
    if (strcmp(s, "3") == 0 || rail_http_str_ieq(rail_str_from_cstr(s), "221") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "CLASS_221") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "221_5CAR")) {
        *out = RAIL_STOCK_CLASS_221_5CAR; return true;
    }
    if (strcmp(s, "4") == 0 || rail_http_str_ieq(rail_str_from_cstr(s), "374") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "CLASS_374") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "374_E320")) {
        *out = RAIL_STOCK_CLASS_374_E320; return true;
    }
    return false;
}

static uint16_t rail_web__parse_seat_prefs(const char *s)
{
    uint16_t mask = 0u;
    size_t   i = 0u, n;
    if (!s || s[0] == '\0') return 0u;
    n = strlen(s);
    while (i < n) {
        size_t st = i, en;
        while (i < n && s[i] != ',' && s[i] != '|' && s[i] != ' ') i++;
        en = i;
        while (st < en && (s[st] == ' ' || s[st] == '\t')) st++;
        while (en > st && (s[en - 1u] == ' ' || s[en - 1u] == '\t')) en--;
        if (en > st) {
            rail_str_t tok = { s + st, en - st };
            if (rail_http_str_ieq(tok, "FIRST") || rail_http_str_ieq(tok, "FIRST_CLASS"))
                mask |= RAIL_SEAT_ATTR_FIRST_CLASS;
            else if (rail_http_str_ieq(tok, "STANDARD") || rail_http_str_ieq(tok, "STD"))
                mask |= RAIL_SEAT_ATTR_STANDARD;
            else if (rail_http_str_ieq(tok, "WINDOW"))
                mask |= RAIL_SEAT_ATTR_WINDOW;
            else if (rail_http_str_ieq(tok, "AISLE"))
                mask |= RAIL_SEAT_ATTR_AISLE;
            else if (rail_http_str_ieq(tok, "TABLE"))
                mask |= RAIL_SEAT_ATTR_TABLE;
            else if (rail_http_str_ieq(tok, "FORWARD") || rail_http_str_ieq(tok, "FWD"))
                mask |= RAIL_SEAT_ATTR_FORWARD;
            else if (rail_http_str_ieq(tok, "BACKWARD") || rail_http_str_ieq(tok, "BWD"))
                mask |= RAIL_SEAT_ATTR_BACKWARD;
            else if (rail_http_str_ieq(tok, "QUIET") || rail_http_str_ieq(tok, "QUIET_COACH"))
                mask |= RAIL_SEAT_ATTR_QUIET_COACH;
            else if (rail_http_str_ieq(tok, "POWER") || rail_http_str_ieq(tok, "POWER_SOCKET"))
                mask |= RAIL_SEAT_ATTR_POWER_SOCKET;
            else if (rail_http_str_ieq(tok, "PRM") || rail_http_str_ieq(tok, "WHEELCHAIR") ||
                     rail_http_str_ieq(tok, "PRM_WHEELCHAIR"))
                mask |= RAIL_SEAT_ATTR_PRM_WHEELCHAIR;
            else if (rail_http_str_ieq(tok, "BIKE"))
                mask |= RAIL_SEAT_ATTR_BIKE;
        }
        if (i < n) i++;
    }
    return mask;
}

/* ---- Single-Source-of-Truth Route Table, OpenAPI 3.1.0 & Route Introspection ---- */

typedef rail_ui_route_entry_t rail_web_route_spec_t;

static const rail_web_route_spec_t RAIL_WEB__ROUTES[] = {
    /* UI, Docs & Optional 3D Route/Seat Viewer */
    { RAIL_HTTP_GET,   "/",                              RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "UI",                 "Passenger SSR Portal & UK National Rail SVG Map" },
    { RAIL_HTTP_GET,   "/docs",                          RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Docs",               "Interactive API Explorer & OpenAPI 3.1.0 Docs" },
    { RAIL_HTTP_GET,   "/api/v1/openapi.json",           RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "Docs",               "OpenAPI 3.1.0 Machine-Readable Specification" },
#ifdef RAIL_3D_JOURNEY_H
    { RAIL_HTTP_GET,   "/journey-3d",                    RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "3D & Seats",         "3D PBR UK Route Fly-Through & Coach Seat Selector" },
    { RAIL_HTTP_GET,   "/api/v1/journey-3d",             RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=60",  "3D & Seats",         "3D Route Spline, Elevation & Coach Geometry JSON" },
#endif
    { RAIL_HTTP_GET,   "/operator",                      RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Operator Portal",    "Zero-PII Operator & Railway Owner Dashboard" },
    { RAIL_HTTP_GET,   "/operator/login",                RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Operator Portal",    "Operator MFA Sign-In Page" },
    { RAIL_HTTP_POST,  "/operator/login",                RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Operator Portal",    "Operator Form Login (PBKDF2 + TOTP MFA)" },
    { RAIL_HTTP_POST,  "/operator/logout",               RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Operator Portal",    "Operator Form Logout & JTI Revocation" },

    /* P0 Station Gate, Contactless & TVM */
    { RAIL_HTTP_GET,   "/api/v1/health",                 RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Health",             "Node Health, Role & Zero-Malloc Telemetry" },
    { RAIL_HTTP_POST,  "/api/v1/contactless/tap",        RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_GATE_HMAC, "no-store, max-age=0", "Contactless & Gates","Sub-50ms cEMV / Apple Pay ECP / Google Pay Tap" },
    { RAIL_HTTP_POST,  "/api/v1/gate/tap",               RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_GATE_HMAC, "no-store, max-age=0", "Contactless & Gates","Multi-Media Station Gate Validator" },
    { RAIL_HTTP_POST,  "/api/v1/gate/itso/tap",          RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_GATE_HMAC, "no-store, max-age=0", "Contactless & Gates","ITSO RFID Smartcard Gate Tap & Action Fulfill" },
    { RAIL_HTTP_POST,  "/api/v1/gate/barcode/scan",      RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_GATE_HMAC, "no-store, max-age=0", "Contactless & Gates","RSPS3001 Aztec 2D Barcode Gate Scan" },
    { RAIL_HTTP_GET,   "/api/v1/contactless/hotlist",    RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Contactless & Gates","Signed RCU Hotlist Delta Feed" },
    { RAIL_HTTP_POST,  "/api/v1/contactless/batch",      RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_GATE_HMAC, "no-store, max-age=0", "Contactless & Gates","Offline Store-and-Forward Gate Tap Batch Sync" },
    { RAIL_HTTP_POST,  "/api/v1/contactless/eod-settle", RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Contactless & Gates","04:30 UK Transit Day Fare Capping & Capture" },
    { RAIL_HTTP_POST,  "/api/v1/contactless/dispute",    RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Contactless & Gates","Incomplete Contactless Journey Dispute Refund" },
    { RAIL_HTTP_POST,  "/api/v1/contactless/debt-clear", RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Contactless & Gates","Hotlisted Debt Clearance & Re-Capture" },
    { RAIL_HTTP_GET,   "/api/v1/gate/keys",              RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=60",  "Contactless & Gates","Gate Hotlist Key ID & UK Reject Codes" },
    { RAIL_HTTP_POST,  "/api/v1/tvm/sale",               RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "TVM & Retail",       "Station TVM Ticket Sale & UTN Issuance" },
    { RAIL_HTTP_POST,  "/api/v1/tvm/tod-collect",        RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "TVM & Retail",       "Station TVM Ticket-on-Departure Collection" },
    { RAIL_HTTP_POST,  "/api/v1/tvm/tod/collect",        RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "TVM & Retail",       "Station TVM ToD Collection Alias" },
    { RAIL_HTTP_POST,  "/api/v1/tvm/itso-action-list",   RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "TVM & Retail",       "Queue ITSO Smartcard Fulfillment Action" },

    /* Rail Network, Search, Rolling Stock Seats & Live Timings */
    { RAIL_HTTP_GET,   "/api/v1/routes",                 RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-cache", "Rail Network",       "24 UK TOCs, 4 Infra Owners & 30 Corridors" },
    { RAIL_HTTP_GET,   "/api/v1/stations",               RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "Rail Network",       "2,595 Official GB National Rail Stations (OGL v3.0) & 98 Routed Hubs" },

    { RAIL_HTTP_GET,   "/api/v1/rail/fares",            RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store", "Rail Network",       "Adult single fare guide by station pair, including dated demo snapshots" },
    { RAIL_HTTP_GET,   "/api/v1/rail/prices",           RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store", "Rail Network",       "Open BR Fares for a selected station pair" },
    { RAIL_HTTP_GET,   "/api/v1/railcards",              RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "Rail Network",       "UK National Railcards and concessions" },
    { RAIL_HTTP_POST,  "/api/v1/railcards/verify",       RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Rail Network",       "Zero-Retention Art. 9 Railcard Verification" },
    { RAIL_HTTP_GET,   "/api/v1/search",                 RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-cache", "Booking & Seats",    "Simulated timetable and fares for 2,595 GB stations (date YYYY-MM-DD, time HHMM)" },
    { RAIL_HTTP_POST,  "/api/v1/search",                 RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Booking & Seats",    "Journey Search (JSON Payload)" },
    { RAIL_HTTP_GET,   "/api/v1/trains/seats",           RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Booking & Seats",    "Live 64-Stop Coach Seat Map & Consist Epoch" },
    { RAIL_HTTP_GET,   "/api/v1/trains/live",            RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=5, stale-while-revalidate=15", "Live Timings", "Live Train Delays, Platforms & Ticket Acceptance" },
    { RAIL_HTTP_POST,  "/api/v1/bookings",               RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Booking & Seats",    "Book a through or split journey (split, expected_fare_p, date and time) in one payment" },
    { RAIL_HTTP_POST,  "/api/v1/tickets/verify",         RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Booking & Seats",    "Verify & Scan Signed 11-Char UK UTN eTicket" },

    /* Payments, RSP Settlement, Cluster & Observability */
    { RAIL_HTTP_GET,   "/api/v1/payments/status",        RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Payments & Cluster", "4-PSP Active-Active EWMA & Circuit Breakers" },
    { RAIL_HTTP_POST,  "/api/v1/payments/failover",      RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_DEV_ONLY,  "no-store, max-age=0", "Payments & Cluster", "Simulate PSP Outage / Ambiguous Timeout" },
    { RAIL_HTTP_GET,   "/api/v1/settlement/tocs",        RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Payments & Cluster", "SHA-256 Content-Addressed RSP T+1 Payouts" },
    { RAIL_HTTP_GET,   "/api/v1/cluster/status",         RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Payments & Cluster", "8-UK-DC SWIM Mesh & Consistent-Hash Ring" },
    { RAIL_HTTP_POST,  "/api/v1/cluster/node-state",     RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_DEV_ONLY,  "no-store, max-age=0", "Payments & Cluster", "Toggle UK DC SWIM State for Failover Test" },
    { RAIL_HTTP_GET,   "/api/v1/metrics",                RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Observability",      "Calibrated Cycle/ns HDR Histograms (JSON)" },
    { RAIL_HTTP_GET,   "/metrics",                       RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Observability",      "Zero-PII Static-Enum Prometheus Scrape" },

    /* GDPR, Delay Repay & Compliance */
    { RAIL_HTTP_POST,  "/api/v1/gdpr/subjects",          RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "GDPR & Compliance",  "Create Passenger Subject (Per-Subject DEK)" },
    { RAIL_HTTP_GET,   "/api/v1/gdpr/export",            RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "GDPR & Compliance",  "GDPR Art. 15/20 Portability Export" },
    { RAIL_HTTP_POST,  "/api/v1/gdpr/erase",             RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "GDPR & Compliance",  "GDPR Art. 17 Crypto-Shredding & Tombstone" },
    { RAIL_HTTP_POST,  "/api/v1/delay-repay",            RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "GDPR & Compliance",  "NRCoT DR15/30/60 & EU 2021/782 Delay Repay" },
    { RAIL_HTTP_GET,   "/api/v1/compliance/audit",       RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "GDPR & Compliance",  "Verify SHA-256 Audit Chain & Ledger Balance" },
    { RAIL_HTTP_GET,   "/api/v1/compliance/sbom",        RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "GDPR & Compliance",  "CycloneDX-Lite SBOM Manifest" },
    { RAIL_HTTP_GET,   "/api/v1/compliance/crypto-inventory", RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC, "public, max-age=300", "GDPR & Compliance", "Cryptographic Primitive & Key Inventory" },
    { RAIL_HTTP_POST,  "/api/v1/compliance/csp-report",  RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "GDPR & Compliance",  "Browser CSP Violation Audit Collector" },
    { RAIL_HTTP_GET,   "/.well-known/security.txt",      RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "GDPR & Compliance",  "RFC 9116 Security Disclosure Metadata" },

    /* Authenticated Zero-PII Operator & Railway Owner Portal API */
    { RAIL_HTTP_POST,  "/api/v1/operator/login",         RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Operator Portal",    "Operator MFA Login (Cookie + CSRF Token)" },
    { RAIL_HTTP_POST,  "/api/v1/operator/logout",        RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Operator Portal",    "Operator Logout & JTI Revocation" },
    { RAIL_HTTP_GET,   "/api/v1/operator/summary",       RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Operator Portal",    "Zero-PII Financial & k-Anon Metrics Summary" },
    { RAIL_HTTP_GET,   "/api/v1/operator/transactions",  RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Operator Portal",    "Zero-PII Tenant Attribution Ledger Rows" },
    { RAIL_HTTP_GET,   "/api/v1/operator/metrics",       RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Operator Portal",    "Small-Cell-Suppressed Corridor Metrics" },
    { RAIL_HTTP_GET,   "/api/v1/operator/export",        RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Operator Portal",    "SHA-256 Signed Zero-PII CSV Export" },
    { RAIL_HTTP_GET,   "/api/v1/operator/route",         RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Operator Portal",    "Route stops and default rolling stock" },
    { RAIL_HTTP_POST,  "/api/v1/operator/route",         RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Operator Portal",    "Edit route calls and assign default rolling stock" },
    { RAIL_HTTP_POST,  "/api/v1/operator/consist-swap",  RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Operator Portal",    "Rolling-Stock Consist Swap & PRM Reseating" },
    { RAIL_HTTP_POST,  "/api/v1/operator/delays",        RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Operator Portal",    "Push Service Delay & Fan-Out Passenger Alerts" },

    /* Mobile App Account, Live Notifications & Apple/Google Wallet eTickets */
    { RAIL_HTTP_POST,  "/api/v1/mobile/register",        RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Mobile & Wallets",   "Register Mobile Account (Email HMAC Index)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/login",           RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Mobile & Wallets",   "Mobile Login (Constant-Work PBKDF2 + Tokens)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/refresh",         RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Mobile & Wallets",   "Rotate Refresh Token (Replay Auto-Revokes)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/logout",          RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "Revoke All Mobile Tokens for Account" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/me",              RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "Get Mobile Profile (410 Gone if Shredded)" },
    { RAIL_HTTP_PATCH, "/api/v1/mobile/me",              RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "Update Push Token & Notification Preferences" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/bookings",        RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "List Passenger Bookings with Live Timings" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/notifications",   RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "List Live Passenger Delay & Consist Alerts" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/notifications/ack", RAIL_WEB_PRIO_P1_BOOK, RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "Acknowledge Subject-Scoped Notification" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/delay-repay",     RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",   "Authenticated One-Tap Mobile Delay Repay" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/tickets/apple-wallet",  RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE, "no-store, max-age=0", "Mobile & Wallets", "Apple Wallet PassKit JSON or .pkpass ZIP" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/tickets/google-wallet", RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE, "no-store, max-age=0", "Mobile & Wallets", "Google Wallet TransitObject & HS256 Save JWT" },

    /* Wave G2a: UK Parliamentary Select Committee 3FA Oversight & Guiding-Star Endpoints */
    { RAIL_HTTP_GET,   "/gov",                            RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_GOV_3FA,   "no-store, max-age=0", "Gov Oversight",       "UK Parliament Select Committee Zero-PII Oversight Dashboard" },
    { RAIL_HTTP_GET,   "/gov/login",                      RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Gov Oversight",       "UK Parliament Select Committee 3FA Sign-In Page" },
    { RAIL_HTTP_POST,  "/api/v1/gov/challenge",           RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Gov Oversight",       "Mint Single-Use 60s 3FA Hardware Key Challenge" },
    { RAIL_HTTP_POST,  "/api/v1/gov/login",               RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Gov Oversight",       "Three-Factor Auth (Password + TOTP + HW Proof)" },
    { RAIL_HTTP_POST,  "/api/v1/gov/logout",              RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_GOV_3FA,   "no-store, max-age=0", "Gov Oversight",       "Revoke 3FA Parliamentary Session JTI & Clear Cookie" },
    { RAIL_HTTP_GET,   "/api/v1/gov/oversight",           RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_GOV_3FA,   "no-store, max-age=0", "Gov Oversight",       "National Zero-PII UK Rail KPI Report (JSON or CSV)" },
    { RAIL_HTTP_GET,   "/api/v1/search/split-tickets",    RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-cache", "Booking & Seats",     "Bookable split tickets at scheduled stops, DEFRA CO2 and coach crowding" },
    { RAIL_HTTP_POST,  "/api/v1/operator/war-room/simulate", RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_CSRF,"no-store, max-age=0", "Operator Portal",     "Read-Only Counterfactual Disruption War-Room Simulator" },
    { RAIL_HTTP_POST,  "/api/v1/operator/disruption-policy", RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,"no-store, max-age=0", "Operator Portal",     "Sign & Publish Wait-Free RCU Cross-TOC Disruption Policy" },
    { RAIL_HTTP_POST,  "/api/v1/operator/mct-endorse",    RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Operator Portal",     "Issue 64B Offline Signed Missed-MCT Barrier Endorsement" },
    { RAIL_HTTP_GET,   "/api/v1/gate/mct-verify",         RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Contactless & Gates", "Verify 64B Offline Signed Missed-MCT Endorsement (Query)" },
    { RAIL_HTTP_POST,  "/api/v1/gate/mct-verify",         RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Contactless & Gates", "Verify 64B Offline Signed Missed-MCT Endorsement (JSON)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/flexi-carnet",     RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",    "Issue UK 8-in-28 Flexi-Season Digital Carnet" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/flexi-carnet/activate", RAIL_WEB_PRIO_P1_BOOK, RAIL_AUTH_MOBILE, "no-store, max-age=0", "Mobile & Wallets",    "Activate Travel Day on 8-in-28 Flexi-Season Carnet" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/passenger-assist", RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",    "Issue Zero-Retention Art. 9 PRM Passenger Assist Token" },
    { RAIL_HTTP_POST,  "/api/v1/gate/passenger-assist/verify", RAIL_WEB_PRIO_P0_GATE, RAIL_AUTH_PUBLIC, "no-store, max-age=0", "Contactless & Gates", "Verify Zero-Retention PRM Passenger Assist Token" },
    { RAIL_HTTP_GET,   "/api/v1/system/flight-recorder",  RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Observability",       "64B Binary Flight-Recorder Snapshot & Rule Epoch" },

    /* Wave H3: GBR FTS 120045-2026 (DFTO 069/25) Retail, Self-Service, Digital PAYG, Enterprise & Governance */
    { RAIL_HTTP_GET,   "/api/v1/fares/best-guidance",         RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-cache", "GBR Retail & Fares",     "1-Pass Best Fare Guarantee, Fares Reform & Open Retail Parity" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/bookings/refund",      RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",       "Self-Service Mobile Refund (NRCoT Fee / Disruption Waiver + Seat Release)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/bookings/exchange",    RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",       "Atomic Post-Sale Ticket Exchange (Kill Old UTN + Delta Journal)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/digital-payg/checkin", RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",       "Smartphone GPS Digital PAYG Check-In (500m Geofence, Zero-PAN)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/digital-payg/checkout",RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",       "Smartphone GPS Digital PAYG Check-Out & Cap Assessment" },
    { RAIL_HTTP_GET,   "/api/v1/enterprise/outbox/pull",      RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Enterprise Integration", "CloudEvents v1.0 Transactional Outbox Pull (Signed X-Rail-Signature-256)" },
    { RAIL_HTTP_POST,  "/api/v1/enterprise/outbox/ack",       RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Enterprise Integration", "Acknowledge Published Enterprise Outbox Event" },
    { RAIL_HTTP_GET,   "/api/v1/enterprise/ml-features",      RAIL_WEB_PRIO_P3_TELEM,  RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Enterprise Integration", "Zero-PII Zero-Art.9 k>=10 64B Corridor ML Feature Feed" },
    { RAIL_HTTP_GET,   "/api/v1/enterprise/lennon-sdci",      RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Enterprise Integration", "Zero-PII RDG LENNON SDCI+ Clearing Stream & Manifest SHA-256" },
    { RAIL_HTTP_GET,   "/api/v1/gbr/cutover-status",          RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=15",  "GBR Governance",         "Phase-2 14-DFTO-TOC Consolidation & Contracting Authority Status" },
    { RAIL_HTTP_POST,  "/api/v1/operator/gbr-cutover",        RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "GBR Governance",         "5-Stage DFTO TOC Migration & Rollback (REVIEW/TRIAL/SWITCH/REVERT/RETIRE)" },
    { RAIL_HTTP_POST,  "/api/v1/admin/novation",              RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "GBR Governance",         "Novate Contracting Authority (DFTO -> GBR) w/ Audit & Outbox" },
    { RAIL_HTTP_GET,   "/api/v1/gov/procurement-kpis",        RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_GOV_3FA,   "no-store, max-age=0", "Gov Oversight",          "FTS 120045-2026 50% Quality / 30% Price / 20% Social Value KPIs" },

    /* Wave V2-C: Operational Compliance Closures (FTS 120045-2026) */
    { RAIL_HTTP_GET,   "/api/v1/mobile/passenger-assist/status",  RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE,  "no-store, max-age=0", "Mobile & Wallets",       "Poll Async Zero-Medical-PII Passenger Assist Status & No-Reply Fallback" },
    { RAIL_HTTP_POST,  "/api/v1/operator/passenger-assist/confirm", RAIL_WEB_PRIO_P1_BOOK, RAIL_AUTH_OP_CSRF, "no-store, max-age=0", "Operator Portal",        "Confirm Station Passenger Assist Request & Notify Passenger (Zero Medical PII)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/bookings/recover",         RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_MOBILE,  "no-store, max-age=0", "Mobile & Wallets",       "Idempotent Post-Payment Ticket Recovery (Zero Duplicate Charge)" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/aftercare",                RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE,  "no-store, max-age=0", "Mobile & Wallets",       "Unified Aftercare Triage: Change vs Refund vs Delay Repay" },
    { RAIL_HTTP_GET,   "/api/v1/trains/feed-health",              RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,  "no-store, max-age=0", "Live Timings",           "Wait-Free Live Travel Feed Freshness & Passenger Warning Status" },
    { RAIL_HTTP_POST,  "/api/v1/operator/feed-health",            RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF, "no-store, max-age=0", "Operator Portal",        "Live Travel Feed Fault Reporting, Repair & Verify-Before-Restore Gate" },

    /* Wave V2.2: UK4 (FTS 120045-2026 / Delta 3QKJ5A2PQ3) Component 1-3 & Readiness Provisions */
    { RAIL_HTTP_GET,   "/.well-known/openid-configuration",       RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "Enterprise Integration", "RFC 8414 OIDC Discovery Metadata for GBR API Gateway Federation" },
    { RAIL_HTTP_GET,   "/.well-known/jwks.json",                  RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=300", "Enterprise Integration", "Public JWKS Key Metadata & Rotation Epoch (Zero Secret Exposure)" },
    { RAIL_HTTP_GET,   "/api/v1/enterprise/webhooks",             RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_OP_COOKIE, "no-store, max-age=0", "Enterprise Integration", "List Enterprise CRM / Delay-Repay Webhook Subscribers & DLQ Stats" },
    { RAIL_HTTP_POST,  "/api/v1/enterprise/webhooks",             RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Enterprise Integration", "Register SSRF-Hardened Enterprise CRM / Delay-Repay Webhook" },
    { RAIL_HTTP_POST,  "/api/v1/enterprise/outbox/dispatch",      RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Enterprise Integration", "Signed CloudEvents Delivery, Exponential Backoff, DLQ & Replay" },
    { RAIL_HTTP_POST,  "/api/v1/integration/darwin/push",         RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_OP_CSRF,   "no-store, max-age=0", "Rail Industry Gateways", "Network Rail Single-Ingest Darwin Push Port RCU Feed Receiver" },
    { RAIL_HTTP_GET,   "/api/v1/integration/rdg-gateways",        RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "public, max-age=15",  "Rail Industry Gateways", "6 Typed UK Rail Industry Adapter Contracts (RARS2/DTD/Darwin/LENNON/ITSO/3DS2)" },
    { RAIL_HTTP_GET,   "/api/v1/mobile/tickets/offline-bundle",   RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",       "HMAC-Signed Offline Native iOS/Android Ticket & 2,595-Stn GPS Bundle" },
    { RAIL_HTTP_GET,   "/api/v1/gov/uk4-readiness",               RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_GOV_3FA,   "no-store, max-age=0", "Gov Oversight",          "UK4 FTS 120045-2026 / Delta 3QKJ5A2PQ3 Readiness & Consortium Gap Matrix" },
    { RAIL_HTTP_POST,  "/api/v1/trains/cycle-reserve",            RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Booking & Seats",        "Standalone Free Cycle-Only Reservation (Decoupled from Seat Quota)" },
    { RAIL_HTTP_POST,  "/api/v1/trains/cycle-reserve/release",    RAIL_WEB_PRIO_P1_BOOK,   RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Booking & Seats",        "Release Standalone Cycle Reservation via HMAC Token (Zero Ghost Holds)" },
    { RAIL_HTTP_GET,   "/api/v1/stations/nearest",                RAIL_WEB_PRIO_P2_SEARCH, RAIL_AUTH_PUBLIC,    "no-store, max-age=0", "Rail Network",           "Nearest Official GB Station by GPS Geofence (All 2,595 Stations)" },
    { RAIL_HTTP_POST,  "/api/v1/mobile/digital-payg/be-out",      RAIL_WEB_PRIO_P0_GATE,   RAIL_AUTH_MOBILE,    "no-store, max-age=0", "Mobile & Wallets",       "Hands-Free Rural GPS Check-In/Be-Out Auto-Alight & Offline Deferred Checkout" }
};

static const rail_web_route_spec_t *rail_web__lookup_route(rail_http_method_t m, rail_str_t path)
{
    size_t n = sizeof(RAIL_WEB__ROUTES) / sizeof(RAIL_WEB__ROUTES[0]);
    rail_http_method_t eff = (m == RAIL_HTTP_HEAD) ? RAIL_HTTP_GET : m;
    const rail_web_route_spec_t *path_fallback = NULL;

    for (size_t i = 0u; i < n; ++i) {
        if (rail_str_eq_cstr(path, RAIL_WEB__ROUTES[i].path)) {
            if (RAIL_WEB__ROUTES[i].method == eff) return &RAIL_WEB__ROUTES[i];
            if (!path_fallback) path_fallback = &RAIL_WEB__ROUTES[i];
        }
    }
    return path_fallback;
}

RAIL_DEF size_t rail_web_route_count(void)
{
    return sizeof(RAIL_WEB__ROUTES) / sizeof(RAIL_WEB__ROUTES[0]);
}

RAIL_DEF const char *rail_web_route_path(size_t idx)
{
    size_t n = sizeof(RAIL_WEB__ROUTES) / sizeof(RAIL_WEB__ROUTES[0]);
    return (idx < n) ? RAIL_WEB__ROUTES[idx].path : NULL;
}

static uint16_t rail_web__api_openapi_json(rail_buf_t *body)
{
    size_t n = sizeof(RAIL_WEB__ROUTES) / sizeof(RAIL_WEB__ROUTES[0]);
    bool   first_path = true;

    (void)rail_buf_put_cstr(
        body,
        "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"UK/EU Pure C11 National Rail Platform API\","
        "\"version\":\"2.0.0\",\"description\":\"Zero-malloc ISO C11 UK/EU rail ticketing, "
        "rolling-stock seat map, sub-50ms station gateline, 4-PSP settlement, GDPR crypto-shredding, "
        "Zero-PII Operator Portal & Apple/Google Wallet eTicket API.\"},"
        "\"components\":{\"securitySchemes\":{"
        "\"MobileBearer\":{\"type\":\"http\",\"scheme\":\"bearer\",\"bearerFormat\":\"HMAC-JWT\"},"
        "\"OperatorCookie\":{\"type\":\"apiKey\",\"in\":\"cookie\",\"name\":\"__Host-rail_opsid\"},"
        "\"GovCookie\":{\"type\":\"apiKey\",\"in\":\"cookie\",\"name\":\"__Host-rail_govsid\"},"
        "\"GateHmac\":{\"type\":\"apiKey\",\"in\":\"header\",\"name\":\"X-Rail-Gate-Sig\"}}},"
        "\"paths\":{");

    for (size_t i = 0u; i < n; ++i) {
        bool dup = false;
        bool first_m = true;
        for (size_t j = 0u; j < i; ++j) {
            if (strcmp(RAIL_WEB__ROUTES[j].path, RAIL_WEB__ROUTES[i].path) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) continue;

        if (!first_path) (void)rail_buf_put_char(body, ',');
        first_path = false;
        (void)rail_http_json_str(body, RAIL_WEB__ROUTES[i].path);
        (void)rail_buf_put_cstr(body, ":{");

        for (size_t k = i; k < n; ++k) {
            const rail_web_route_spec_t *r = &RAIL_WEB__ROUTES[k];
            if (strcmp(r->path, RAIL_WEB__ROUTES[i].path) != 0) continue;
            if (!first_m) (void)rail_buf_put_char(body, ',');
            first_m = false;
            (void)rail_buf_printf(body, "\"%s\":{\"tags\":[", rail_http_method_lower(r->method));
            (void)rail_http_json_str(body, r->tag);
            (void)rail_buf_put_cstr(body, "],\"summary\":");
            (void)rail_http_json_str(body, r->summary);
            (void)rail_buf_printf(body, ",\"x-rail-priority\":\"%s\",\"x-rail-auth\":\"%s\","
                                  "\"x-rail-cache-control\":\"%s\"",
                                  rail_http_prio_str(r->prio),
                                  rail_http_auth_str(r->auth),
                                  r->cache_control);
            if (r->auth == RAIL_AUTH_MOBILE) {
                (void)rail_buf_put_cstr(body, ",\"security\":[{\"MobileBearer\":[]}]");
            } else if (r->auth == RAIL_AUTH_OP_COOKIE || r->auth == RAIL_AUTH_OP_CSRF) {
                (void)rail_buf_put_cstr(body, ",\"security\":[{\"OperatorCookie\":[]}]");
            } else if (r->auth == RAIL_AUTH_GATE_HMAC) {
                (void)rail_buf_put_cstr(body, ",\"security\":[{\"GateHmac\":[]}]");
            } else if (r->auth == RAIL_AUTH_GOV_3FA) {
                (void)rail_buf_put_cstr(body, ",\"security\":[{\"GovCookie\":[]}]");
            }
            (void)rail_buf_put_cstr(
                body,
                ",\"responses\":{\"200\":{\"description\":\"OK\"},"
                "\"400\":{\"description\":\"Bad Request\"},"
                "\"401\":{\"description\":\"Unauthorized\"},"
                "\"403\":{\"description\":\"Forbidden\"}}}");
        }
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "}}");
    return 200u;
}

static const char *rail_web__active_kek(const rail_comp_kek_ring_t *ring)
{
    if (!ring) return NULL;
    for (uint32_t i = 0u; i < ring->count && i < RAIL_COMP_KEK_RING_MAX; ++i) {
        if (ring->entries[i].active && ring->entries[i].kek_version == ring->active_version) {
            return (const char *)ring->entries[i].kek;
        }
    }
    return NULL;
}

static bool rail_web__seat_inv_has_holds(const rail_seat_inventory_t *inv)
{
    uint64_t any = 0u;
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        any |= inv->hold_occupied_mask[w];
    }
    return (any != 0u) || (inv->hold_count > 0u);
}

static rail_rolling_stock_id_t rail_web__default_stock_for_corridor(uint16_t corridor_id)
{
    const rail_uk_corridor_t *cor = rail_uk_corridor_get(corridor_id);
    if (!cor) return RAIL_STOCK_CLASS_801_9CAR;
    if (cor->toc_id == RAIL_TOC_EUROSTAR) return RAIL_STOCK_CLASS_374_E320;
    if (cor->toc_id == RAIL_TOC_AVANTI)   return RAIL_STOCK_CLASS_390_11CAR;
    if (cor->toc_id == RAIL_TOC_XC)       return RAIL_STOCK_CLASS_221_5CAR;
    if (cor->toc_id == RAIL_TOC_GWR)      return RAIL_STOCK_CLASS_800_5CAR;
    return RAIL_STOCK_CLASS_801_9CAR;
}

static rail_rolling_stock_id_t rail_web__route_stock(uint16_t cid, uint64_t plan)
{
    uint16_t fleet = (uint16_t)(plan >> 16u);
    return fleet && fleet <= RAIL_STOCK_COUNT_ ? (rail_rolling_stock_id_t)(fleet - 1u)
                                               : rail_web__default_stock_for_corridor(cid);
}

/* Snapshot the small fixed route catalogue without SQL on search paths. */
static void rail_web__route_calls(const rail_store_t *store, uint16_t *skip)
{
    for (uint16_t i = 0u; i < RAIL_UK_CORRIDOR_COUNT; ++i)
        skip[i] = (uint16_t)rail_store_route(store, i);
}

static inline uint64_t rail_web__rtd_hash(const char *rtd)
{
    /* The low bits select a stripe. Forcing bit 0 would idle half the pool. */
    uint64_t h = rail_fnv1a64(rtd, strlen(rtd));
    return h ? h : UINT64_C(1);
}

static inline uint32_t rail_web__rtd_stripe(uint64_t h)
{
    return (uint32_t)(h & (RAIL_WEB_INV_STRIPES - 1u));
}

static inline void rail_web__inv_publish_slot(rail_web_inv_slot_t *sl)
{
    uint16_t free_n = rail_seat_inv_count_any_free(&sl->inv);
    uint64_t h      = rail_web__rtd_hash(sl->inv.route_train_date);
    /* Only permanent occupancy may bypass the lock. Expiring holds need a sweep. */
    if (!free_n && sl->inv.hold_count) free_n = 1u;
    atomic_store_explicit(&sl->free_seat_hint, free_n, memory_order_release);
    atomic_store_explicit(&sl->rtd_hash, h, memory_order_release);
}

/* Wait-free <200 ns sold-out fast-fail (zero mutexes, zero DB, zero PSP!) */
static bool rail_web__inv_is_sold_out_fast(const rail_web_server_t *srv, const char *rtd)
{
    uint64_t h;
    uint32_t stripe, base;
    if (!srv || !srv->seat_slots || !rtd || rtd[0] == '\0') return false;
    h      = rail_web__rtd_hash(rtd);
    stripe = rail_web__rtd_stripe(h);
    base   = stripe * srv->seat_inv_ways;
    for (uint32_t w = 0u; w < srv->seat_inv_ways; ++w) {
        const rail_web_inv_slot_t *sl = &srv->seat_slots[base + w];
        uint64_t sh = atomic_load_explicit(&sl->rtd_hash, memory_order_acquire);
        if (sh == h) {
            return atomic_load_explicit(&sl->free_seat_hint, memory_order_acquire) == 0u &&
                   atomic_load_explicit(&sl->rtd_hash, memory_order_acquire) == h;
        }
    }
    return false;
}

static rail_web_inv_slot_t *rail_web__find_inv_locked(rail_web_server_t *srv,
                                                      uint32_t stripe,
                                                      const char *rtd)
{
    rail_web_inv_stripe_t *st;
    uint32_t               base;
    if (!srv || !srv->seat_slots || stripe >= RAIL_WEB_INV_STRIPES || !rtd) return NULL;
    st   = &srv->seat_stripes[stripe];
    base = stripe * srv->seat_inv_ways;
    for (uint32_t w = 0u; w < st->count; ++w) {
        if (strcmp(srv->seat_slots[base + w].inv.route_train_date, rtd) == 0) {
            return &srv->seat_slots[base + w];
        }
    }
    return NULL;
}

/* Caller owns the stripe. Avoid clock and storage traffic for unheld trains. */
static bool rail_web__sweep_slot(rail_web_server_t *srv, rail_web_inv_slot_t *sl)
{
    return !sl->inv.hold_count ||
           rail_store_seat_sweep_expired(srv->cfg.store, &sl->inv, rail_unix_ms_now(), NULL) == RAIL_OK;
}

static rail_seat_inventory_t *rail_web__get_or_init_inv_locked(rail_web_server_t *srv,
                                                               uint32_t stripe,
                                                               const char *rtd,
                                                               uint16_t corridor_id,
                                                               uint32_t *out_slot_idx,
                                                               uint64_t *out_gen)
{
    const rail_uk_corridor_t *cor    = rail_uk_corridor_get(corridor_id);
    if (!srv || !srv->seat_slots || stripe >= RAIL_WEB_INV_STRIPES || !rtd) return NULL;
    uint8_t                   stops  = cor ? cor->stop_count : 8u;
    rail_web_inv_stripe_t    *st     = &srv->seat_stripes[stripe];
    uint32_t                  base   = stripe * srv->seat_inv_ways;
    uint32_t                  ways   = srv->seat_inv_ways;
    uint32_t                  chosen = ways;

    for (uint32_t w = 0u; w < st->count; ++w) {
        rail_web_inv_slot_t *sl = &srv->seat_slots[base + w];
        if (strcmp(sl->inv.route_train_date, rtd) == 0) {
            if (!rail_web__sweep_slot(srv, sl)) return NULL;
            /* A seat-map preview alone must not freeze the fleet for this departure. */
            if (!sl->inv.inv_persisted && !rail_web__seat_inv_has_holds(&sl->inv)) {
                uint64_t plan = rail_store_route(srv->cfg.store, corridor_id);
                rail_rolling_stock_id_t stock = rail_web__route_stock(corridor_id, plan);
                if (stock != sl->inv.stock_id && sl->inv.corridor_id == corridor_id) {
                    uint64_t owner = sl->inv.owner_epoch;
                    if (rail_seat_inv_init_stock(&sl->inv, rtd, corridor_id, stops, stock, false) != RAIL_OK)
                        return NULL;
                    sl->inv.owner_epoch = owner;
                    sl->inv.consist_epoch = (uint32_t)(plan >> 32u) + 1u;
                    rail_web__inv_publish_slot(sl);
                }
            }
            sl->last_use = ++st->lru_tick;
            if (out_slot_idx) *out_slot_idx = base + w;
            if (out_gen)      *out_gen      = sl->gen;
            return &sl->inv;
        }
    }

    if (st->count < ways) {
        chosen = st->count;
    } else {
        /* Evict strictly LRU zero-hold slot within stripe; NEVER evict an active hold! */
        uint32_t best_tick = UINT32_MAX;
        for (uint32_t w = 0u; w < ways; ++w) {
            rail_web_inv_slot_t *sl = &srv->seat_slots[base + w];
            if (sl->last_use <= best_tick && rail_web__sweep_slot(srv, sl) &&
                !rail_web__seat_inv_has_holds(&sl->inv)) {
                best_tick = sl->last_use;
                chosen    = w;
            }
        }
        if (chosen >= ways) {
            return NULL; /* All slots in stripe hold active transactions -> fail closed */
        }
    }

    {
        rail_web_inv_slot_t    *sl        = &srv->seat_slots[base + chosen];
        uint64_t plan = rail_store_route(srv->cfg.store, corridor_id);
        rail_rolling_stock_id_t def_stock = rail_web__route_stock(corridor_id, plan);
        bool                    loaded    = false;
        atomic_store_explicit(&sl->rtd_hash, 0u, memory_order_release);
        if (srv->cfg.store) {
            rail_err_t load_err = rail_store_seat_inv_load(srv->cfg.store, rtd, &sl->inv);
            if (load_err != RAIL_OK && load_err != RAIL_ERR_NOT_FOUND) {
                /* A failed decode may have already populated the key. Never let
                 * the next locked lookup treat that partial inventory as live. */
                memset(&sl->inv, 0, sizeof(sl->inv));
                return NULL;
            }
            loaded = load_err == RAIL_OK;
            if (loaded && !rail_web__sweep_slot(srv, sl)) return NULL;
        }
        if (!loaded &&
            rail_seat_inv_init_stock(&sl->inv, rtd, corridor_id, stops, def_stock, false) != RAIL_OK) {
            return NULL;
        }
        if (!loaded && rtd[0] == 'C' && strlen(rtd) >= 4u && rtd[3] == '-')
            sl->inv.consist_epoch = (uint32_t)(plan >> 32u) + 1u;
        if (srv->cfg.cluster) {
            uint64_t re = (uint64_t)atomic_load_explicit(&srv->cfg.cluster->ring_epoch_atomic,
                                                         memory_order_acquire);
            if (re > sl->inv.owner_epoch) sl->inv.owner_epoch = re;
        }
        if (chosen == st->count) st->count++;
        sl->gen      = ++st->next_gen;
        sl->last_use = ++st->lru_tick;
        rail_web__inv_publish_slot(sl);
        if (out_slot_idx) *out_slot_idx = base + chosen;
        if (out_gen)      *out_gen      = sl->gen;
        return &sl->inv;
    }
}

/* ---- Operator Session & Mobile Bearer Auth Guards (Shared Across All APIs) ---- */

static inline const char *rail_web__op_cookie_name(bool is_tls)
{
    return is_tls ? "__Host-rail_opsid" : "rail_opsid";
}

static inline const char *rail_web__gov_cookie_name(bool is_tls)
{
    return is_tls ? "__Host-rail_govsid" : "rail_govsid";
}

static bool rail_web__valid_rtd(const char *s)
{
    size_t n;
    if (!s) return false;
    n = strlen(s);
    if (n < 4u || n > 32u) return false;
    for (size_t i = 0u; i < n; ++i) {
        uint8_t c = (uint8_t)s[i];
        bool ok = (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ||
                  (c >= (uint8_t)'0' && c <= (uint8_t)'9') ||
                  c == (uint8_t)'-';
        if (!ok) return false;
    }
    return true;
}

static bool rail_web__pbkdf2_acquire(rail_web_server_t *srv)
{
    /* Scale PBKDF2 login concurrency with worker count (8..64) while returning traffic uses <350ns JWTs */
    uint32_t max_pb = (srv->worker_count > 0u) ? (srv->worker_count * 2u) : 8u;
    uint32_t cur;
    if (max_pb < 8u) max_pb = 8u;
    if (max_pb > 64u) max_pb = 64u;
    cur = atomic_load_explicit(&srv->pbkdf2_inflight, memory_order_relaxed);
    for (;;) {
        if (cur >= max_pb) return false;
        if (atomic_compare_exchange_weak_explicit(&srv->pbkdf2_inflight, &cur, cur + 1u,
                                                  memory_order_acq_rel, memory_order_relaxed)) {
            return true;
        }
    }
}

static void rail_web__pbkdf2_release(rail_web_server_t *srv)
{
    atomic_fetch_sub_explicit(&srv->pbkdf2_inflight, 1u, memory_order_release);
}

static bool rail_web__op_verify_cookie(rail_web_server_t *srv,
                                       const rail_http_req_t *req,
                                       bool is_tls,
                                       rail_op_principal_t *out_p)
{
    char tok[256];
    bool ok = false;
    if (!rail_http_cookie_get(req->hdr_cookie, rail_web__op_cookie_name(is_tls), tok, sizeof(tok))) {
        rail_secure_zero(tok, sizeof(tok));
        return false;
    }
    /* Strict HKDF domain isolation: 3FA rail_govsid can NEVER authenticate as rail_opsid! */
    ok = (rail_op_session_verify_strict(srv->cfg.kek_ring,
                                        &srv->op_revocations,
                                        tok, strlen(tok),
                                        rail_unix_ms_now(),
                                        false,
                                        out_p) == RAIL_OK);
    rail_secure_zero(tok, sizeof(tok));
    return ok;
}

static bool rail_web__gov_verify_cookie(rail_web_server_t *srv,
                                        const rail_http_req_t *req,
                                        bool is_tls,
                                        rail_op_principal_t *out_p)
{
    char tok[256];
    bool ok = false;
    if (!rail_http_cookie_get(req->hdr_cookie, rail_web__gov_cookie_name(is_tls), tok, sizeof(tok))) {
        rail_secure_zero(tok, sizeof(tok));
        return false;
    }
    /* Strict HKDF domain isolation: 2FA rail_opsid can NEVER authenticate as rail_govsid! */
    ok = (rail_op_session_verify_strict(srv->cfg.kek_ring,
                                        &srv->op_revocations,
                                        tok, strlen(tok),
                                        rail_unix_ms_now(),
                                        true,
                                        out_p) == RAIL_OK) &&
         (rail_op_authorize_gov_readonly(out_p) == RAIL_OK);
    rail_secure_zero(tok, sizeof(tok));
    return ok;
}

static bool rail_web__op_or_gov_verify_cookie(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              bool is_tls,
                                              rail_op_principal_t *out_p)
{
    return rail_web__op_verify_cookie(srv, req, is_tls, out_p) ||
           rail_web__gov_verify_cookie(srv, req, is_tls, out_p);
}

static bool rail_web__deny_if_gov_readonly(rail_web_server_t *srv,
                                           const rail_http_req_t *req,
                                           bool is_tls,
                                           rail_buf_t *body)
{
    rail_op_principal_t gp;
    if (rail_web__gov_verify_cookie(srv, req, is_tls, &gp) && !rail_op_can_mutate(&gp)) {
        (void)rail_http_json_error(body, "READ_ONLY_OVERSIGHT",
                                   "UK Parliamentary / Gov Oversight sessions are strictly read-only");
        return true;
    }
    return false;
}

static uint16_t rail_web__require_op_csrf(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          bool is_tls,
                                          bool allow_infra_owner,
                                          rail_op_principal_t *out_p,
                                          rail_buf_t *body)
{
    char csrf_cand[80];
    bool csrf_ok;

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin operator mutation blocked");
        return 403u;
    }
    if (!rail_web__op_or_gov_verify_cookie(srv, req, is_tls, out_p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator MFA session required");
        return 401u;
    }
    /* Structural Read-Only Firewall: GOV_OVERSIGHT sessions can NEVER mutate anything! */
    if (!rail_op_can_mutate(out_p)) {
        (void)rail_http_json_error(body, "READ_ONLY_OVERSIGHT",
                                   "UK Parliamentary / Gov Oversight sessions are strictly read-only");
        return 403u;
    }
    if (out_p->role != RAIL_OP_ROLE_TOC &&
        out_p->role != RAIL_OP_ROLE_CLEARING_ADMIN &&
        !(allow_infra_owner && out_p->role == RAIL_OP_ROLE_RAILWAY_OWNER)) {
        (void)rail_http_json_error(body, "ROLE_FORBIDDEN", "Operator role not permitted for this action");
        return 403u;
    }
    csrf_cand[0] = '\0';
    if (req->hdr_csrf.len > 0u && req->hdr_csrf.len < sizeof(csrf_cand)) {
        memcpy(csrf_cand, req->hdr_csrf.ptr, req->hdr_csrf.len);
        csrf_cand[req->hdr_csrf.len] = '\0';
    } else if (req->body && req->body_len > 0u && req->body[0] == '{') {
        (void)rail_json_find_str((const char *)req->body, req->body_len,
                                 "csrf_token", csrf_cand, sizeof(csrf_cand), NULL);
    }
    csrf_ok = (csrf_cand[0] != '\0') &&
              rail_op_csrf_verify(srv->cfg.kek_ring->op_session_key,
                                  out_p->jti, csrf_cand, strlen(csrf_cand));
    rail_secure_zero(csrf_cand, sizeof(csrf_cand));
    if (!csrf_ok) {
        (void)rail_http_json_error(body, "CSRF_INVALID", "Valid X-CSRF-Token required");
        return 403u;
    }
    return 200u;
}

static uint16_t rail_web__require_op_or_gov_csrf_readonly(rail_web_server_t *srv,
                                                          const rail_http_req_t *req,
                                                          bool is_tls,
                                                          rail_op_principal_t *out_p,
                                                          rail_buf_t *body)
{
    char csrf_cand[80];
    bool csrf_ok;

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin simulation request blocked");
        return 403u;
    }
    if (!rail_web__op_or_gov_verify_cookie(srv, req, is_tls, out_p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator or Gov Oversight session required");
        return 401u;
    }
    csrf_cand[0] = '\0';
    if (req->hdr_csrf.len > 0u && req->hdr_csrf.len < sizeof(csrf_cand)) {
        memcpy(csrf_cand, req->hdr_csrf.ptr, req->hdr_csrf.len);
        csrf_cand[req->hdr_csrf.len] = '\0';
    } else if (req->body && req->body_len > 0u && req->body[0] == '{') {
        (void)rail_json_find_str((const char *)req->body, req->body_len,
                                 "csrf_token", csrf_cand, sizeof(csrf_cand), NULL);
    }
    csrf_ok = (csrf_cand[0] != '\0') &&
              rail_op_csrf_verify(srv->cfg.kek_ring->op_session_key,
                                  out_p->jti, csrf_cand, strlen(csrf_cand));
    rail_secure_zero(csrf_cand, sizeof(csrf_cand));
    if (!csrf_ok) {
        (void)rail_http_json_error(body, "CSRF_INVALID", "Valid X-CSRF-Token required");
        return 403u;
    }
    return 200u;
}

static rail_err_t rail_web__email_hmac(const rail_web_server_t *srv,
                                       const char *email,
                                       uint8_t out_hmac[32])
{
    char   norm[128];
    size_t len;
    if (!srv || !email || email[0] == '\0' || !out_hmac) return RAIL_ERR_INVALID;
    len = strlen(email);
    if (len >= sizeof(norm)) return RAIL_ERR_INVALID;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t c = (uint8_t)email[i];
        norm[i] = (char)((c >= (uint8_t)'A' && c <= (uint8_t)'Z') ? (uint8_t)(c + 32u) : c);
    }
    norm[len] = '\0';
    {
        rail_err_t err = rail_hmac_sha256(srv->email_hmac_key, 32u, norm, len, out_hmac);
        rail_secure_zero(norm, sizeof(norm));
        return err;
    }
}

static rail_err_t rail_web__mobile_mint_access(const rail_web_server_t *srv,
                                               uint64_t account_id,
                                               const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                               uint64_t iat_ms,
                                               uint64_t ttl_ms,
                                               char *out_jwt,
                                               size_t out_cap)
{
    static const char hdr_json[] = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    char              sub_hex[33];
    char              pay_json[200];
    char              hdr_b64[64], pay_b64[300], sig_b64[64];
    char              sign_in[400];
    uint8_t           mac[32];
    size_t            hlen = 0u, plen = 0u, slen = 0u;
    int               pn, sn, tn;
    uint64_t          exp_ms = rail_web__sat_add_u64(iat_ms, ttl_ms);
    rail_err_t        err;

    if (!srv || !subject_id || !out_jwt || out_cap < 64u) return RAIL_ERR_INVALID;
    (void)rail_hex_encode(subject_id, RAIL_COMP_UUID_LEN, sub_hex, sizeof(sub_hex));
    pn = snprintf(pay_json, sizeof(pay_json),
                  "{\"sub\":\"%s\",\"aid\":%llu,\"iat_ms\":%llu,\"exp\":%llu}",
                  sub_hex, (unsigned long long)account_id,
                  (unsigned long long)iat_ms, (unsigned long long)(exp_ms / 1000u));
    if (pn <= 0 || (size_t)pn >= sizeof(pay_json)) return RAIL_ERR_OVERFLOW;

    err = rail_b64url_encode((const uint8_t *)hdr_json, sizeof(hdr_json) - 1u,
                             hdr_b64, sizeof(hdr_b64), &hlen);
    if (err != RAIL_OK) return err;
    err = rail_b64url_encode((const uint8_t *)pay_json, (size_t)pn,
                             pay_b64, sizeof(pay_b64), &plen);
    rail_secure_zero(pay_json, sizeof(pay_json));
    if (err != RAIL_OK) return err;

    sn = snprintf(sign_in, sizeof(sign_in), "%s.%s", hdr_b64, pay_b64);
    if (sn <= 0 || (size_t)sn >= sizeof(sign_in)) return RAIL_ERR_OVERFLOW;
    err = rail_hmac_sha256(srv->mobile_jwt_key, 32u, sign_in, (size_t)sn, mac);
    if (err != RAIL_OK) {
        rail_secure_zero(mac, sizeof(mac));
        return err;
    }
    err = rail_b64url_encode(mac, sizeof(mac), sig_b64, sizeof(sig_b64), &slen);
    rail_secure_zero(mac, sizeof(mac));
    if (err != RAIL_OK) return err;

    tn = snprintf(out_jwt, out_cap, "%s.%s", sign_in, sig_b64);
    rail_secure_zero(sign_in, sizeof(sign_in));
    rail_secure_zero(sig_b64, sizeof(sig_b64));
    if (tn <= 0 || (size_t)tn >= out_cap) {
        rail_secure_zero(out_jwt, out_cap);
        return RAIL_ERR_OVERFLOW;
    }
    return RAIL_OK;
}

static bool rail_web__mobile_verify_bearer(rail_web_server_t *srv,
                                           const rail_http_req_t *req,
                                           uint64_t now_ms,
                                           uint64_t *out_account_id,
                                           uint8_t out_subject_id[RAIL_COMP_UUID_LEN])
{
    const char                 *p;
    size_t                      len;
    size_t                      d1 = 0u, d2 = 0u;
    uint8_t                     got_sig[32], exp_sig[32];
    uint8_t                     pay_raw[256];
    size_t                      sig_len = 0u, pay_len = 0u, sub_dl = 0u;
    char                        sub_hex[40];
    int64_t                     aid_i = 0, iat_ms_i = 0, exp_s_i = 0;
    rail_store_mobile_account_t acct;
    bool                        ok = false;

    if (!srv || !req || req->hdr_auth.len < 16u || !req->hdr_auth.ptr) return false;
    if (req->hdr_auth.len > 512u) return false;
    if (req->hdr_auth.len <= 7u ||
        !rail_http_str_ieq((rail_str_t){ req->hdr_auth.ptr, 7u }, "bearer ")) {
        return false;
    }
    p   = req->hdr_auth.ptr + 7u;
    len = req->hdr_auth.len - 7u;
    while (len > 0u && *p == ' ') { p++; len--; }
    for (size_t i = 0u; i < len; ++i) {
        if (p[i] == '.') {
            if (d1 == 0u) d1 = i;
            else if (d2 == 0u) d2 = i;
            else return false;
        }
    }
    if (d1 == 0u || d2 <= d1 + 1u || d2 + 1u >= len) return false;

    memset(got_sig, 0, sizeof(got_sig));
    memset(exp_sig, 0, sizeof(exp_sig));
    memset(pay_raw, 0, sizeof(pay_raw));
    memset(&acct, 0, sizeof(acct));

    if (rail_b64url_decode(p + d2 + 1u, len - d2 - 1u, got_sig, sizeof(got_sig), &sig_len) != RAIL_OK ||
        sig_len != 32u) {
        goto done;
    }
    if (rail_hmac_sha256(srv->mobile_jwt_key, 32u, p, d2, exp_sig) != RAIL_OK) {
        goto done;
    }
    if (!rail_ct_equal(got_sig, exp_sig, 32u)) {
        goto done;
    }
    if (rail_b64url_decode(p + d1 + 1u, d2 - d1 - 1u, pay_raw, sizeof(pay_raw) - 1u, &pay_len) != RAIL_OK ||
        pay_len == 0u) {
        goto done;
    }
    pay_raw[pay_len] = '\0';

    sub_hex[0] = '\0';
    if (!rail_json_find_str((const char *)pay_raw, pay_len, "sub", sub_hex, sizeof(sub_hex), NULL) ||
        !rail_json_find_i64((const char *)pay_raw, pay_len, "aid", &aid_i) ||
        !rail_json_find_i64((const char *)pay_raw, pay_len, "iat_ms", &iat_ms_i) ||
        !rail_json_find_i64((const char *)pay_raw, pay_len, "exp", &exp_s_i) ||
        aid_i <= 0 || iat_ms_i <= 0 || exp_s_i <= 0) {
        goto done;
    }
    if ((uint64_t)exp_s_i <= now_ms / UINT64_C(1000)) {
        goto done;
    }
    if (rail_hex_decode(sub_hex, strlen(sub_hex), out_subject_id, RAIL_COMP_UUID_LEN, &sub_dl) != RAIL_OK ||
        sub_dl != RAIL_COMP_UUID_LEN) {
        goto done;
    }
    if (rail_store_mobile_account_get_by_id(srv->cfg.store, (uint64_t)aid_i, &acct) != RAIL_OK) {
        goto done;
    }
    if (!rail_ct_equal(acct.subject_id, out_subject_id, RAIL_COMP_UUID_LEN)) {
        goto done;
    }
    if (acct.revoked_before_ts != 0u && (uint64_t)iat_ms_i <= acct.revoked_before_ts) {
        goto done;
    }
    if (out_account_id) *out_account_id = (uint64_t)aid_i;
    ok = true;

done:
    rail_secure_zero(got_sig, sizeof(got_sig));
    rail_secure_zero(exp_sig, sizeof(exp_sig));
    rail_secure_zero(pay_raw, sizeof(pay_raw));
    rail_secure_zero(&acct, sizeof(acct));
    return ok;
}

/* Wire contactless 04:30 EOD & debt capture directly into rail_payments.h 4-PSP engine */
static rail_err_t rail_web__cl_eod_capture_cb(void *ctx,
                                              const rail_cl_eod_capture_req_t *req,
                                              rail_cl_eod_capture_res_t *out_res)
{
    rail_web_server_t   *srv = (rail_web_server_t *)ctx;
    rail_pay_charge_res_t cres;
    rail_err_t           err;
    uint64_t             now_ms = rail_unix_ms_now();

    if (!srv || !srv->cfg.payments || !req || !out_res) return RAIL_ERR_INVALID;
    memset(&cres, 0, sizeof(cres));
    memset(out_res, 0, sizeof(*out_res));

    err = rail_pay_contactless_eod_capture(srv->cfg.payments,
                                           req->par_hash,
                                           req->transit_day,
                                           req->amount_pence,
                                           req->currency,
                                           req->retry_attempt, /* 14-day window */
                                           req->retry_attempt, /* same counter for the 30-day window */
                                           now_ms,
                                           &cres);
    out_res->psp_fee_pence = cres.psp_fee_minor;
    rail_web__copy_cstr(out_res->psp_name, sizeof(out_res->psp_name), rail_psp_name(cres.psp_used));
    (void)snprintf(out_res->decline_code, sizeof(out_res->decline_code),
                   "%02u", (unsigned)(cres.iso8583_code % 100u));
    return err;
}

static bool rail_web__parse_tier(const char *s, rail_uk_fare_tier_t *out_tier)
{
    if (!s || !out_tier) return false;
    if (strcmp(s, "advance") == 0 || strcmp(s, "ADVANCE") == 0) { *out_tier = RAIL_FARE_ADVANCE; return true; }
    if (strcmp(s, "offpeak") == 0 || strcmp(s, "OFFPEAK") == 0 || strcmp(s, "off_peak") == 0) {
        *out_tier = RAIL_FARE_OFFPEAK; return true;
    }
    if (strcmp(s, "anytime") == 0 || strcmp(s, "ANYTIME") == 0) { *out_tier = RAIL_FARE_ANYTIME; return true; }
    if (strcmp(s, "season") == 0 || strcmp(s, "SEASON") == 0) { *out_tier = RAIL_FARE_SEASON; return true; }
    if (strcmp(s, "payg") == 0 || strcmp(s, "PAYG") == 0) { *out_tier = RAIL_FARE_PAYG; return true; }
    return false;
}

static bool rail_web__is_tpr_retailer(rail_str_t hdr)
{
    return (hdr.ptr != NULL && hdr.len >= 4u &&
            rail_http_str_ieq((rail_str_t){ hdr.ptr, 4u }, "tpr_"));
}

static bool rail_web__parse_concession(const char *s, rail_uk_pax_concession_t *out_conc)
{
    if (!s || !out_conc) return false;
    if (s[0] == '\0' || rail_http_str_ieq(rail_str_from_cstr(s), "ADULT")) {
        *out_conc = RAIL_CONC_ADULT; return true;
    }
    if (rail_http_str_ieq(rail_str_from_cstr(s), "CHILD_5_15") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "CHILD")) {
        *out_conc = RAIL_CONC_CHILD_5_15; return true;
    }
    if (rail_http_str_ieq(rail_str_from_cstr(s), "UNDER_5") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "INFANT")) {
        *out_conc = RAIL_CONC_UNDER_5; return true;
    }
    if (rail_http_str_ieq(rail_str_from_cstr(s), "DISABLED_COMPANION") ||
        rail_http_str_ieq(rail_str_from_cstr(s), "COMPANION")) {
        *out_conc = RAIL_CONC_DISABLED_COMPANION; return true;
    }
    return false;
}

static rail_psp_id_t rail_web__parse_psp_name(const char *s)
{
    if (!s || s[0] == '\0') return RAIL_PSP_STRIPE;
    if (strstr(s, "Adyen") || strstr(s, "adyen"))       return RAIL_PSP_ADYEN;
    if (strstr(s, "Worldpay") || strstr(s, "worldpay")) return RAIL_PSP_WORLDPAY;
    if (strstr(s, "Checkout") || strstr(s, "checkout")) return RAIL_PSP_CHECKOUT;
    return RAIL_PSP_STRIPE;
}

static uint64_t rail_web__booking_leg_mask(rail_store_t *store, const rail_store_booking_t *bk)
{
    const rail_uk_corridor_t *cor;
    const rail_uk_station_t  *so, *sd;
    uint8_t                   io = 255u, id = 255u;
    uint64_t                  mask = 0u;
    /* Through tickets can end off the first train. Never guess the bit to
     * release, even when a route has been edited since the seat was sold. */
    rail_err_t err = rail_store_booking_mask(store, bk, &mask);
    if (err == RAIL_OK) return mask;
    if (err != RAIL_ERR_NOT_FOUND) return 0u;
    /* Legacy direct bookings without a retained hold. */
    cor = rail_uk_corridor_get(bk->corridor_id);
    so  = rail_uk_find_station_by_crs(bk->origin_crs);
    sd  = rail_uk_find_station_by_crs(bk->dest_crs);
    if (!cor || !so || !sd) return 0u;
    for (uint8_t i = 0u; i < cor->stop_count && i < 64u; ++i) {
        if (cor->stops[i].station_id == so->id) io = i;
        if (cor->stops[i].station_id == sd->id) id = i;
    }
    if (io == 255u || id == 255u || io == id) return 0u;
    if (io > id) { uint8_t tmp = io; io = id; id = tmp; }
    for (uint8_t k = io; k < id && k < 64u; ++k) mask |= (UINT64_C(1) << k);
    return mask;
}

static rail_err_t rail_web__emit_split_json(rail_buf_t *b, const rail_uk_settle_result_t *sp)
{
    rail_err_t err = rail_buf_printf(
        b,
        "{\"gross_fare_p\":%lld,\"reconciled_sum_p\":%lld,\"exact_conservation\":%s,"
        "\"currency\":\"%s\",\"lines\":[",
        (long long)sp->gross_fare_p,
        (long long)sp->reconciled_sum_p,
        (sp->reconciled_sum_p == sp->gross_fare_p) ? "true" : "false",
        (sp->currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
    if (err != RAIL_OK) return err;
    for (uint8_t i = 0u; i < sp->count; ++i) {
        const rail_uk_attribution_t *ln = &sp->lines[i];
        if (i > 0u && rail_buf_put_char(b, ',') != RAIL_OK) return RAIL_ERR_NOMEM;
        err = rail_buf_printf(
            b,
            "{\"entity_code\":\"%s\",\"entity_role\":\"%s\",\"kind\":\"%s\","
            "\"corridor_id\":%u,\"share_bps\":%u,\"amount_p\":%lld}",
            ln->entity_code,
            rail_uk_entity_role_str(ln->entity_role),
            rail_uk_alloc_kind_str(ln->kind),
            (unsigned)ln->corridor_id,
            (unsigned)ln->share_bps,
            (long long)ln->amount_p);
        if (err != RAIL_OK) return err;
    }
    return rail_buf_put_cstr(b, "]}");
}

/* ========================================================================= */
/* 5. REST API HANDLERS (ALL 20 FAMILIES — ZERO HOT-PATH MALLOC!)            */
/* ========================================================================= */

static uint16_t rail_web__api_health(rail_web_server_t *srv, rail_buf_t *body)
{
    uint64_t              now_ms  = rail_unix_ms_now();
    uint64_t              up_sec  = (now_ms >= srv->started_utc_ms) ? ((now_ms - srv->started_utc_ms) / 1000u) : 0u;
    bool                  lbal    = (atomic_load_explicit(&srv->ledger_balanced_cache, memory_order_acquire) != 0u);
    uint64_t              jcnt    = atomic_load_explicit(&srv->ledger_journals_cache, memory_order_acquire);
    uint64_t              hl_ver  = srv->cfg.contactless
                                        ? rail_cl_hotlist_version(&srv->cfg.contactless->hotlist)
                                        : 0u;
    rail_telemetry_snap_t tsnap;

    rail_telemetry_snapshot(&tsnap);

    (void)rail_buf_printf(
        body,
        "{\"status\":\"ok\",\"platform\":\"UK/EU Pure C11 Rail Core\","
        "\"role\":\"%s\",\"uptime_sec\":%llu,\"tls_enabled\":%s,\"dev_mode\":%s,"
        "\"workers\":%u,\"bound_port\":%u,\"tsc_ghz_x1000\":%u,"
        "\"hot_path_mallocs\":%llu,\"ledger_balanced\":%s,\"ledger_journals\":%llu,"
        "\"vault_active_tokens\":%u,\"hotlist_version\":%llu,"
        "\"cluster_peers\":%u,\"epoch_sha256\":\"%s\"}",
        rail_mesh_role_str(srv->cfg.node_role),
        (unsigned long long)up_sec,
        srv->cfg.enable_tls ? "true" : "false",
        srv->cfg.dev_mode ? "true" : "false",
        (unsigned)srv->worker_count,
        (unsigned)srv->bound_port,
        (unsigned)tsnap.tsc_ghz_x1000,
        (unsigned long long)tsnap.counters[RAIL_CTR_HOT_PATH_MALLOCS],
        lbal ? "true" : "false",
        (unsigned long long)jcnt,
        srv->cfg.vault ? (unsigned)atomic_load_explicit(&srv->cfg.vault->record_count, memory_order_acquire) : 0u,
        (unsigned long long)hl_ver,
        srv->cfg.cluster ? (unsigned)atomic_load_explicit(&srv->cfg.cluster->peer_count, memory_order_acquire) : 0u,
        srv->rule_epoch.hex);
    return 200u;
}

static uint16_t rail_web__api_routes(rail_web_server_t *srv, rail_buf_t *body)
{
    size_t                   tc = 0u, cc = 0u;
    const rail_uk_toc_t     *tocs = rail_uk_tocs(&tc);
    const rail_uk_corridor_t *cors = rail_uk_corridors(&cc);

    (void)rail_buf_printf(body, "{\"entity_count\":%llu,\"corridor_count\":%llu,\"entities\":[",
                          (unsigned long long)tc, (unsigned long long)cc);
    for (size_t i = 0u; i < tc; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(body, "{\"id\":%u,\"code\":\"%s\",\"name\":",
                              (unsigned)tocs[i].id, tocs[i].entity_code);
        (void)rail_http_json_str(body, tocs[i].name);
        (void)rail_buf_printf(body, ",\"role\":\"%s\",\"ownership\":\"%s\",\"color\":\"%s\","
                              "\"vuc_bps\":%u,\"icc_bps\":%u,\"delay_repay_min\":%u}",
                              rail_uk_entity_role_str(tocs[i].portal_role),
                              rail_uk_ownership_str(tocs[i].ownership),
                              tocs[i].color_hex,
                              (unsigned)tocs[i].vuc_bps_of_fare,
                              (unsigned)tocs[i].icc_bps_of_fare,
                              (unsigned)tocs[i].delay_repay_min);
    }
    (void)rail_buf_put_cstr(body, "],\"corridors\":[");
    for (size_t i = 0u; i < cc; ++i) {
        const rail_uk_toc_t *toc = rail_uk_toc_get(cors[i].toc_id);
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(body, "{\"id\":%u,\"code\":\"%s\",\"name\":",
                              (unsigned)cors[i].id, cors[i].code);
        (void)rail_http_json_str(body, cors[i].name);
        uint64_t plan = rail_store_route(srv->cfg.store, cors[i].id);
        (void)rail_buf_printf(body, ",\"default_stock\":\"%s\"",
            rail_stock_get_spec(rail_web__route_stock(cors[i].id, plan))->code);
        (void)rail_buf_printf(body, ",\"toc\":\"%s\",\"currency\":\"%s\",\"stops\":[",
                              toc ? toc->entity_code : "??",
                              (cors[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
        for (uint8_t s = 0u; s < cors[i].stop_count; ++s) {
            if (plan & (UINT64_C(1) << s)) continue;
            const rail_uk_station_t *st = rail_uk_station_get(cors[i].stops[s].station_id);
            if (s > 0u) (void)rail_buf_put_char(body, ',');
            (void)rail_buf_printf(body, "\"%s\"", st ? st->crs : "???");
        }
        (void)rail_buf_printf(body, "],\"headway_min\":%u,\"trains_per_day\":%u,"
                              "\"advance_p\":%lld,\"offpeak_p\":%lld,\"anytime_p\":%lld}",
                              (unsigned)cors[i].headway_min,
                              (unsigned)cors[i].trains_per_day,
                              (long long)cors[i].advance_p,
                              (long long)cors[i].offpeak_p,
                              (long long)cors[i].anytime_p);
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

/* Compare station names without spaces, hyphens or apostrophes. Fold only
 * ASCII so matching remains deterministic across server locales. */
static unsigned char rail_web__station_char(unsigned char c)
{
    if (c == ' ' || c == '-' || c == '\'' || c == '.') return 0u;
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32u) : c;
}

static bool rail_web__station_match(const char *name, const char *query)
{
    for (; *name; ++name) {
        const char *p = name, *q = query;
        if (rail_web__station_char((unsigned char)*p) != (unsigned char)*q) continue;
        while (*p && *q) {
            unsigned char ch = rail_web__station_char((unsigned char)*p++);
            if (ch && ch != (unsigned char)*q) break;
            if (ch) ++q;
        }
        if (!*q) return true;
    }
    return false;
}

static void rail_web__emit_hub_station_json(rail_buf_t *body, const rail_uk_station_t *st, size_t *emitted)
{
    const rail_uk_toc_t *sfo = rail_uk_toc_get(st->sfo_toc);
    if (*emitted > 0u) (void)rail_buf_put_char(body, ',');
    (void)rail_buf_printf(body, "{\"id\":%u,\"crs\":\"%s\",\"name\":",
                          (unsigned)st->id, st->crs);
    (void)rail_http_json_str(body, st->name);
    (void)rail_buf_printf(body, ",\"lat_e5\":%d,\"lon_e5\":%d,\"zone\":%u,"
                          "\"sfo\":\"%s\",\"sfo_fee_p\":%u,\"flags\":%u,\"source\":\"hub\",\"routed\":true}",
                          (int)st->lat_e5, (int)st->lon_e5,
                          (unsigned)st->contactless_zone,
                          sfo ? sfo->entity_code : "NR",
                          (unsigned)st->sfo_call_fee_p,
                          (unsigned)st->flags);
    (*emitted)++;
}

static void rail_web__emit_gb_station_json(rail_buf_t *body, size_t idx,
                                           const rail_uk_gb_station_t *gb, size_t *emitted, bool suggest)
{
    if (*emitted > 0u) (void)rail_buf_put_char(body, ',');
    (void)rail_buf_printf(body, "{\"id\":%u,\"crs\":\"%s\",\"name\":",
                          (unsigned)(1000u + idx), gb->crs);
    (void)rail_http_json_str(body, rail_uk_gb_station_name(gb));
    (void)rail_buf_printf(body, ",\"lat_e5\":%d,\"lon_e5\":%d,\"zone\":0,"
                          "\"sfo\":\"NR\",\"sfo_fee_p\":0,\"flags\":0,\"source\":\"orr_naptan_ogl3\",\"routed\":true,\"regional\":true",
                          (int)gb->lat_e5, (int)gb->lon_e5);
    if (suggest) {
        const rail_uk_station_t *nearby = rail_uk_nearest_hub(gb->lat_e5, gb->lon_e5);
        if (nearby) {
            (void)rail_buf_printf(body, ",\"nearest_crs\":\"%s\",\"nearest_name\":", nearby->crs);
            (void)rail_http_json_str(body, nearby->name);
        }
    }
    (void)rail_buf_put_char(body, '}');
    (*emitted)++;
}

/* The only outbound fields are directory CRS codes, civil date and time.
 * Never forward request headers, credentials, cookies or raw query text. */
static bool rail_web__rail_crs(rail_str_t query, const char *name, char crs[4])
{
    if (!rail_http_query_get(query, name, crs, 4u) || strlen(crs) != 3u) return false;
    for (size_t i = 0u; i < 3u; ++i) {
        if (crs[i] >= 'a' && crs[i] <= 'z') crs[i] = (char)(crs[i] - 'a' + 'A');
        if (crs[i] < 'A' || crs[i] > 'Z') return false;
    }
    return rail_uk_gb_station_find(crs) != NULL;
}

/* Six base-26 letters fit in 29 bits. Lexical order is preserved. */
static uint32_t rail_web__fare_pair(const char *from, const char *to)
{
    uint32_t pair = 1u;
    for (unsigned i = 0u; i < 6u; ++i) {
        char c = i < 3u ? from[i] : to[i - 3u];
        if (c < 'A' || c > 'Z') return 0u;
        pair = pair * 26u + (unsigned)(c - 'A');
    }
    return pair;
}

static bool rail_web__fare_line(const char *s, size_t n, uint32_t prev, rail_web_fare_row_t *row)
{
    uint32_t pair, p = 0u, setter = 0u;
    if (n >= 16u && s[n - 3u] == '\t') {
        if (memcmp(s + n - 2u, "--", 2u)) {
            for (size_t i = n - 2u; i < n; ++i) {
                char c = s[i];
                if (!(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9')) return false;
                setter = (setter << 7u) | (uint32_t)(unsigned char)c;
            }
        }
        n -= 3u;
    }
    if (n < 13u || n > 19u || s[3] != '\t' || s[7] != '\t' || s[11] != '\t' ||
        (memcmp(s + 8, "SOS", 3u) && memcmp(s + 8, "SDS", 3u)) || !memcmp(s, s + 4, 3u)) return false;
    pair = rail_web__fare_pair(s, s + 4);
    if (pair <= prev) return false;
    for (size_t i = 12u; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        p = p * 10u + (unsigned)(s[i] - '0');
    }
    if (!p || p > 131071u) return false;
    row->pair = pair;
    row->price = (setter << 18u) | (2u * p) | (s[9] == 'D' ? 1u : 0u);
    return true;
}

static bool rail_web__snapshot_fare(const rail_web_fare_book_t *book, const char *from,
                                    const char *to, rail_buf_t *body)
{
    const uint32_t pair = rail_web__fare_pair(from, to);
    size_t lo = 0u, hi = book->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (book->rows[mid].pair < pair) lo = mid + 1u;
        else hi = mid;
    }
    if (lo == book->count || book->rows[lo].pair != pair) return false;
    uint32_t price = book->rows[lo].price;
    char setter[3] = { (char)(price >> 25u), (char)((price >> 18u) & 127u), 0 };
    (void)rail_buf_printf(body, "{\"configured\":true,\"source\":\"rdg_snapshot\",\"as_of\":\"%s\","
        "\"fare_setter\":\"%s\",\"fares\":[{\"name\":\"Anytime%s Single\",\"category\":\"anytime\",\"type\":\"single\","
        "\"class\":\"standard\",\"route\":{\"description\":\"Any permitted\"},"
        "\"price_pence\":%u,\"reservation_required\":false,\"restriction\":null}]}",
        book->date, setter, price & 1u ? " Day" : "", (unsigned)((price >> 1u) & 131071u));
    return true;
}

/* Active DfT NaPTAN area 910 rail stops within 28 km of central London.
 * Sorted CRS followed by the suffix of the 910G stop area. The TfL reply
 * determines whether a paper single is actually published for this pair. */
static const char *rail_web__london_stop(const char *code)
{
    static const char ids[][11] = {
        "AAPALEXNDP", "ABWABWD", "ABXABWDXR", "ACCACTNCTL", "AFSASFDMSX", "AHDASHD", "AMLACTONML",
        "ANZANERLEY", "AYPALBNYPK", "BADBANSTED", "BAKBATRSPK", "BALBALHAM", "BAYBAYFORD", "BCVBRUCGRV",
        "BCYBROCKLY", "BCZBRENTX", "BDSBONDST", "BECBCKNHMH", "BETBTHNLGR", "BFDBNTFORD", "BFRBLFR",
        "BGMBELNGHM", "BGVBARKRIV", "BHKBHILLPK", "BHOBLCHSRD", "BIKBIRKBCK", "BKGBARKING", "BKHBLKHTH",
        "BKJBCKNMJC", "BKLBICKLEY", "BLMBELM", "BMDBRIMSDN", "BMNBROMLYN", "BMSBROMLYS", "BNHBRNHRST",
        "BNIBNSBDGE", "BNSBARNES", "BOPBOWESPK", "BPKBRKMNPK", "BRSBRLANDS", "BRXBRIXTON", "BSHBUSHYDC",
        "BSPBRBYPK", "BSYBRBY", "BVDBELVEDR", "BWOBCWD", "BXBBROXBRN", "BXHBXLYHTH", "BXYBEXLEY",
        "CATCATERHM", "CBHCAMHTH", "CBPCBARPAR", "CDNCOLSTWN", "CDSCOLSDNS", "CFBCATFBDG", "CFTCFPK",
        "CHECHEAM", "CHICHINGFD", "CHKCHISWCK", "CHNCHESHNT", "CHPCHSD", "CHXCHRX", "CIRCLDNNRB",
        "CITCHSLHRS", "CLDCHLSFLD", "CLGCLYGATE", "CLJCLPHMJW", "CLKCLOCKHS", "CLPCLPHHS", "CMDCMDNRD",
        "CNNCNNB", "CPKCRPNDPK", "CPTCLAPTON", "CRHCROUCHH", "CRICRKLWD", "CRYCRFD", "CSBCRSHLTB",
        "CSDCBHMSDA", "CSHCRSHLTN", "CSNCHSSN", "CSSCHSSS", "CSTCANONST", "CTFCATFORD", "CTHCHDWLHT",
        "CTKCTMSLNK", "CTNCRLN", "CUFCUFFLEY", "CUSCUSTMHS", "CWHCRHL", "CWXCANWHRF", "CYPCRYSTLP",
        "DDKDGNHMDC", "DEPDEPTFD", "DFDDARTFD", "DLJDALS", "DLKDALSKLD", "DMKDENMRKH", "DNMDENHAM",
        "DRGDRAYGRN", "DYPDRYP", "EADERLFLD", "EALEALINGB", "ECRECROYDN", "EDNEDPK", "EDREDMNGRN",
        "EDWEDULWCH", "ELEELMERSE", "ELSELTR", "ELWELTHAM", "EMPEMRSPKH", "ENCENFC", "ENFENFLDTN",
        "ENLENFLDLK", "EPDEPSDNS", "EPHELPHNAC", "EPSEPSM", "ERHERITH", "ESDELMW", "ESHESHER",
        "EUSEUSTON", "EWEEWELLE", "EWWEWELW", "EXRESSEXRD", "FCNFALCNWD", "FDXFRNDXR", "FELFELTHAM",
        "FLWFULWELL", "FNRFRNNGRD", "FNYFNCHLYR", "FOGFRSTGT", "FOHFORESTH", "FPKFNPK", "FSTFENCHRS",
        "GDHGORDONH", "GDPGIDEAPK", "GFDGFORD", "GIPGIPSYH", "GMYGODMAYS", "GNWGNWH", "GPKGRPK",
        "GPOGOSPLOK", "GRPGRVPK", "GSNGRSTH", "GUNGNRSBRY", "HACHAKNYNM", "HAFHTRWTM4", "HANHANWELL",
        "HAYHAYESAH", "HCBHKBG", "HDHHMPSTDH", "HDLHEDSTNL", "HDNHARLSDN", "HDWHADLYWD", "HENHDON",
        "HERHERSHAM", "HGGHAGGERS", "HGRHTHRGRN", "HGYHRGY", "HHYHGHI", "HIIHIGHBYA", "HIPHGHMSPK",
        "HKCHACKNYC", "HKWHACKNYW", "HMCHCRT", "HMNHOMRTON", "HMPHAMPTON", "HMWHAMWICK", "HNHHERNEH",
        "HOHHAROOTH", "HOUHOUNSLW", "HOXHOXTON", "HPAHONROPK", "HRNHRNSY", "HROHRLDWOD", "HRWHROWDC",
        "HRYHRGYGL", "HTEHTCHEND", "HWVHTRWTM5", "HWWHOWWOOD", "HXXHTRWAPT", "HYRHYDNSRD", "HYSHAYS",
        "HYWHNCHLYW", "IFDILFORD", "IMWCSEAH", "ISLISLEWTH", "IVRIVER", "KBNKLBRNHR", "KCKKNCKHLT",
        "KDBKIDBROK", "KGXKNGX", "KLYKNLY", "KMPKMPTNPK", "KNDKGWD", "KNGKGSTON", "KNLKENSLG",
        "KNRKENR", "KNTKTON", "KPAKENOLYM", "KTHKENTHOS", "KTNKNTSHTN", "KTWKNTSHTW", "KWBKEWBDGE",
        "KWGKEWGRDN", "LADLDYW", "LBGLNDNBDE", "LEBLEABDGE", "LEELEEE", "LEMLEYTNMR", "LERLYTNSHR",
        "LEWLEWISHM", "LGJLBGHJN", "LHDLETHRHD", "LHSLIMHSE", "LOFLONFLDS", "LSTLIVST", "LSXLIVSTLL",
        "LSYLSYDNHM", "MALMALDENM", "MDSMORDENS", "MHMMERSTHM", "MIJMITCHMJ", "MILMLHB", "MNPMANRPK",
        "MOGMRGT", "MOTMOTSPRP", "MRWMWRWSTN", "MTCESTFLDS", "MTGMOTNGHM", "MTLMRTLKE", "MYBMARYLBN",
        "MYLMRYLAND", "MZHMAZEH", "NBANBARNET", "NBCNBCKNHM", "NBTNRBITON", "NDLNDULWCH", "NEHNWELTHM",
        "NEMNEWMLDN", "NHDNUNHEAD", "NLTNTHOLTP", "NRBNORBURY", "NSGNEWSGAT", "NSHNSHEEN", "NUMNMBRLPK",
        "NWBNWEMBLY", "NWDNORWDJ", "NWXNWCROSS", "NXGNEWXGTE", "OKLOKLGHPK", "OLDOLDST", "ORPORPNGTN",
        "OXSOXSHOTT", "PADPADTON", "PALPALMRSG", "PBRPOTRSBR", "PDXPADTLL", "PETPETSWD", "PFLPURFLET",
        "PLUPLMS", "PMRPKHMRYC", "PNEPNGEE", "PNWPENEW", "PONPNDRSEN", "PUOPURLEYO", "PURPURLEY",
        "PUTPUTNEY", "QPWQPRK", "QRBQTRDBAT", "QRPPCKHMQD", "RAYRAYNSPK", "RDDRDLSDWN", "RDTRADLETT",
        "RECRCTRYRD", "RHMREEDHMS", "RMDRICHNLL", "RMFROMFORD", "RNMRNHAME", "ROERTHERHI", "RVBRBRN",
        "SAJSTJOHNS", "SATSACTON", "SAYSWLY", "SBMSBRMNDS", "SBPSTNBGPK", "SBUSBURY", "SCGSTCR",
        "SCYSCROYDN", "SDCSHRDHST", "SDESHADWEL", "SDHSDBRYHH", "SFASTFODOM", "SGNSGFORD", "SGRSLADEGN",
        "SHPSHEPRTN", "SIDSIDCUP", "SIHSHLIER", "SJSSTJMSST", "SKWSTKNWNG", "SLVSIVRST", "SMGSTMGTS",
        "SMHSTMFDHL", "SMOSMERTON", "SMYSTMRYC", "SNLSTLEIGH", "SNRSDSD", "SNSSTAINES", "SOHSHMPSTD",
        "SOKSKENTON", "SPBSHPDSB", "SPLSTPXBOX", "SQESURREYQ", "SRASTFD", "SRCSTRHCOM", "SRHSTRHILL",
        "SRSSELHRST", "SRTSHRTLND", "SRUSRUISLP", "STESTRETHM", "STLSTHALL", "STOSTOTNHM", "STPSTPX",
        "STWSTRWBYH", "SUCSUTTONC", "SUDSDBRYHR", "SUOSUTTON", "SUPSNDP", "SURSURBITN", "SUUSUNBURY",
        "SVKSVNKNGS", "SVSSEVNSIS", "SYDSYDENHM", "SYHSYDNHMH", "SYLSYONLA", "TADTADWTH", "TATTATNHMC",
        "TCRTOTCTRD", "TEDTEDNGTN", "TEOTHBLDSG", "THDTDITTON", "TOLTOLWTH", "TOMTTNHMHL", "TOOTOOTING",
        "TTHTHTH", "TUHTULSEH", "TURTURKYST", "TWITWCKNHM", "UHLUPRHLWY", "UPHUHALIFD", "UPMUPMNSTR",
        "UWLUWRLNGH", "VICVICTRIE", "VXHVAUXHLW", "WAEWLOE", "WALWONT", "WATWATRLMN", "WBOWIMLCHS",
        "WBPWBRMPTN", "WCBWCOMBEP", "WCPWRCSTRP", "WCXWEMBLSM", "WCYWCROYDN", "WDOWADDON", "WDTWDRYTON",
        "WDUWDULWCH", "WEAWEALING", "WEHWHAMHL", "WFHWATFDHS", "WFJWATFJDC", "WFNWATFDN", "WGRWDGRNPK",
        "WHCWLTWCEN", "WHDWHMDSTD", "WHLWHHRTLA", "WHPWHMPSTM", "WHSWHYTLFS", "WHXWCHAPXR", "WHYWHYTELF",
        "WIHWNMHILL", "WIJWLSDNJL", "WIMWIMBLDN", "WLCWALHAMX", "WLIWELLING", "WLTWALNGTN", "WMBWMBYDC",
        "WMEWDMNSTR", "WMGWELHAMG", "WMWWLTHQRD", "WNPWNSTDPK", "WNTWDWTOWN", "WNWWNORWOD", "WOHWLDNGHM",
        "WPEWAPPING", "WRUWRUISLP", "WSTWDST", "WSUWSUTTON", "WSWWANDCMN", "WTNWHTTON", "WWAWOLWCHA",
        "WWCWOLWXR", "WWDWOLWCDY", "WWIWWICKHM", "WWRWNDSWRD", "ZCWCNDAW", "ZFDFRNDNLT", "ZLWWCHAPEL",
    };
    size_t lo = 0u, hi = sizeof(ids) / sizeof(ids[0]);
    while (lo < hi) {
        size_t i = lo + (hi - lo) / 2u;
        int cmp = memcmp(code, ids[i], 3u);
        if (cmp == 0) return ids[i] + 3;
        if (cmp < 0) hi = i;
        else lo = i + 1u;
    }
    return NULL;
}

static bool rail_web__rail_path(const rail_http_req_t *req, char path[112])
{
    char from[4], to[4];
    rail_str_t q = req->query;

    if (!rail_web__rail_crs(q, "from", from) || !rail_web__rail_crs(q, "to", to) ||
        strcmp(from, to) == 0) return false;
    if (rail_str_eq(req->path, RAIL_STR("/api/v1/rail/prices"))) {
        (void)snprintf(path, 112u, "https://www.brfares.com/!fares?orig=%s&dest=%s", from, to);
        return true;
    }
    if (rail_str_eq(req->path, RAIL_STR("/api/v1/rail/fares"))) {
        (void)snprintf(path, 112u, "/v1/rail/fares.json?from=%s&to=%s&class=standard", from, to);
        return true;
    }
    return false;
}

/* Count only misses. Limit concurrent network waits, honour back-off, and
 * keep a conservative daily ceiling for the optional metered fares feed. */
static bool rail_web__feed_allow(rail_web_feed_cache_t *c, bool fares, uint64_t now)
{
    if (c->active >= 3u || now < c->retry_ms[fares]) return false;
    if (fares) {
        const size_t n = sizeof(c->fares) / sizeof(c->fares[0]);
        const size_t recent = (c->fare_next + n - 30u) % n;
        if ((c->fares[c->fare_next] && now < c->fares[c->fare_next] + 90000000u) ||
            (c->fares[recent] && now < c->fares[recent] + 60000u)) return false;
        c->fares[c->fare_next] = now;
        c->fare_next = (c->fare_next + 1u) % n;
    } else {
        if (c->requests[c->next] && now < c->requests[c->next] + 60000u) return false;
        c->requests[c->next] = now;
        c->next = (c->next + 1u) % (sizeof(c->requests) / sizeof(c->requests[0]));
    }
    return true;
}

static bool rail_web__feed_shape(rail_buf_t *b, const char *field, bool fares)
{
    size_t p;
    static const char prefix[] = "\"configured\":true,";
    const size_t n = sizeof(prefix) - 1u;
    if (b->truncated || b->len < 2u || b->data[0] != '{' ||
        !rail_json_find_val(b->data, b->len, field, &p) || b->data[p] != '[') return false;
    if (fares) {
        if (b->len >= b->cap - n) return false;
        memmove(b->data + 1u + n, b->data + 1u, b->len);
        memcpy(b->data + 1u, prefix, n);
        b->len += n;
    }
    return true;
}

static uint16_t rail_web__api_rail(rail_web_server_t *srv, const rail_http_req_t *req,
                                    rail_buf_t *body, rail_web_resp_opts_t *opt, char path[112])
{
    rail_web_feed_cache_t *c = srv->feed_cache;
    rail_web_feed_entry_t *slot = NULL;
    const char *key = srv->cfg.transcapi_key;

    bool tfl = false;

    uint64_t now = rail_unix_ms_now();
    unsigned status = 0u;
    rail_err_t err;
    rail_buf_t out;
    if (!rail_web__rail_path(req, path)) {
        (void)rail_http_json_error(body, "INVALID_JOURNEY", "Check the departure and arrival station codes");
        return 400u;
    }
    if (rail_str_eq(req->path, RAIL_STR("/api/v1/rail/prices"))) {
        opt->location = path;
        return 303u;
    }
    if (!key || !*key) {
        char from[4], to[4];
        /* Both codes were validated by rail_web__rail_path. A snapshot
         * supplies its own book, with no mixing of dates or providers. */
        if (!rail_web__rail_crs(req->query, "from", from) ||
            !rail_web__rail_crs(req->query, "to", to)) return 400u;
        if (srv->cfg.dev_mode && rail_web__snapshot_fare(&srv->cfg.fare_book, from, to, body)) return 200u;
        const char *o = srv->cfg.tfl_fares ? rail_web__london_stop(from) : NULL;
        const char *d = o ? rail_web__london_stop(to) : NULL;
        if (!d || srv->cfg.fare_book.count) {
            (void)rail_buf_put_cstr(body, "{\"configured\":false}");
            return 200u;
        }
        tfl = true;
        (void)snprintf(path, 112u, "/StopPoint/910G%s/FareTo/910G%s", o, d);
    }


    rail_mutex_lock(&c->mu);
    for (size_t i = 0u; i < (sizeof(c->entry) / sizeof(c->entry[0])); ++i) {
        rail_web_feed_entry_t *e = &c->entry[i];
        if (strcmp(e->path, path) == 0) {
            if (e->loading) goto busy;
            if (now < e->expires_ms) {
                (void)rail_buf_put_bytes(body, e->data, e->len);
                rail_mutex_unlock(&c->mu);
                return 200u;
            }
            slot = e;
            break;
        }
        if (!e->loading && (!slot || e->expires_ms < slot->expires_ms)) slot = e;
    }
    if (!slot || !rail_web__feed_allow(c, !tfl, now)) goto busy;
    rail_web__copy_cstr(slot->path, sizeof(slot->path), path);
    slot->loading = true;
    c->active++;
    rail_mutex_unlock(&c->mu);

    rail_buf_init(&out, slot->data, sizeof(slot->data));
    if (tfl) err = rail_mesh_tfl_get(path, &out, &status);
    else err = rail_mesh_transcapi_get(path, key, &out, &status);
    bool ok = err == RAIL_OK && status == 200u &&
              (tfl ? out.len >= 2u && out.data[0] == '[' && !out.truncated
                   : rail_web__feed_shape(&out, "fares", true));
    now = rail_unix_ms_now();
    rail_mutex_lock(&c->mu);
    c->active--;
    slot->loading = false;
    slot->len = ok ? out.len : 0u;
    slot->expires_ms = ok ? now + 900000u : 0u;
    if (ok) (void)rail_buf_put_bytes(body, slot->data, slot->len);
    if (status == 429u) c->retry_ms[!tfl] = now + 60000u;
    rail_mutex_unlock(&c->mu);
    if (ok) return 200u;
    (void)rail_http_json_error(body, "RAIL_FEED_UNAVAILABLE", "Rail data is unavailable. Try again later.");
    return 503u;

busy:
    rail_mutex_unlock(&c->mu);
    (void)rail_http_json_error(body, "RAIL_FEED_BUSY", "Please wait and try again.");
    return 503u;
}

static uint16_t rail_web__api_stations(const rail_web_server_t *srv,
                                       const rail_http_req_t *req,
                                       rail_buf_t *body)
{
    size_t                   sc = 0u;
    const rail_uk_station_t *stns = rail_uk_stations(&sc);
    size_t                   gb_total = rail_uk_gb_station_count();
    char                     qbuf[128], crsbuf[8], scopebuf[16], offbuf[16], limbuf[16];
    bool                     has_q     = rail_http_query_get(req->query, "q", qbuf, sizeof(qbuf)) && qbuf[0] != '\0';
    bool                     has_crs   = rail_http_query_get(req->query, "crs", crsbuf, sizeof(crsbuf)) && crsbuf[0] != '\0';
    bool                     has_scope = rail_http_query_get(req->query, "scope", scopebuf, sizeof(scopebuf));
    bool                     scope_gb  = has_scope && rail_http_str_ieq(rail_str_from_cstr(scopebuf), "gb");
    uint64_t                 off_u64   = 0u, lim_u64 = 50u;
    size_t                   offset = 0u, limit = 50u, emitted = 0u;

    if (rail_http_query_get(req->query, "offset", offbuf, sizeof(offbuf))) {
        (void)rail_http_parse_u64_strict(rail_str_from_cstr(offbuf), &off_u64);
    }
    if (rail_http_query_get(req->query, "limit", limbuf, sizeof(limbuf))) {
        (void)rail_http_parse_u64_strict(rail_str_from_cstr(limbuf), &lim_u64);
    }
    if (lim_u64 < 1u) lim_u64 = 1u;
    if (lim_u64 > 100u) lim_u64 = 100u;
    offset = (off_u64 < (uint64_t)gb_total) ? (size_t)off_u64 : gb_total;
    limit  = (size_t)lim_u64;

    (void)rail_buf_put_cstr(body, "{\"stations\":[");
    if (has_crs) {
        const rail_uk_station_t *hub = rail_uk_find_station_by_crs(crsbuf);
        if (hub) {
            rail_web__emit_hub_station_json(body, hub, &emitted);
        } else {
            const rail_uk_gb_station_t *gb = rail_uk_gb_station_find(crsbuf);
            if (gb) {
                size_t idx = (size_t)(gb - rail_uk_gb_station_get(0u));
                rail_web__emit_gb_station_json(body, idx, gb, &emitted, true);
            } else if (srv && srv->cfg.ext_stations) {
                const rail_uk_ext_station_t *ext = rail_uk_ext_station_find(srv->cfg.ext_stations, crsbuf);
                if (ext) {
                    (void)rail_buf_printf(body, "{\"id\":65535,\"crs\":\"%s\",\"tiploc\":\"%s\",\"name\":",
                                          ext->crs, ext->tiploc);
                    (void)rail_http_json_str(body, ext->name);
                    (void)rail_buf_printf(body, ",\"lat_e5\":%d,\"lon_e5\":%d,\"zone\":0,"
                                          "\"sfo\":\"NR\",\"sfo_fee_p\":0,\"flags\":0,\"source\":\"naptan_csv\"}",
                                          (int)ext->lat_e5, (int)ext->lon_e5);
                    emitted++;
                }
            }
        }
    } else if (scope_gb && !has_q) {
        for (size_t i = offset; i < gb_total && emitted < limit; ++i) {
            const rail_uk_gb_station_t *gb = rail_uk_gb_station_get(i);
            if (gb) rail_web__emit_gb_station_json(body, i, gb, &emitted, false);
        }
    } else if (has_q) {
        size_t ql = 0u;
        for (size_t i = 0u; qbuf[i]; ++i) {
            unsigned char c = rail_web__station_char((unsigned char)qbuf[i]);
            if (c) qbuf[ql++] = (char)c;
        }
        qbuf[ql] = '\0';
        /* An exact CRS comes first even when the result limit is one. */
        const rail_uk_station_t *hub = ql == 3u ? rail_uk_find_station_by_crs(qbuf) : NULL;
        const rail_uk_gb_station_t *exact = !hub && ql == 3u ? rail_uk_gb_station_find(qbuf) : NULL;
        if (hub) rail_web__emit_hub_station_json(body, hub, &emitted);
        if (exact) rail_web__emit_gb_station_json(body, (size_t)(exact - rail_uk_gb_station_get(0u)),
                                                  exact, &emitted, true);
        for (size_t i = 0u; ql && i < sc && emitted < limit; ++i) {
            if (&stns[i] != hub && rail_web__station_match(stns[i].name, qbuf))
                rail_web__emit_hub_station_json(body, &stns[i], &emitted);
        }
        for (size_t i = 0u; ql && i < gb_total && emitted < limit; ++i) {
            const rail_uk_gb_station_t *gb = rail_uk_gb_station_get(i);
            if (gb && gb != exact && rail_web__station_match(rail_uk_gb_station_name(gb), qbuf) &&
                !rail_uk_find_station_by_crs(gb->crs))
                rail_web__emit_gb_station_json(body, i, gb, &emitted, true);
        }
        /* Pass 3: optional runtime NaPTAN CSV directory fallback */
        if (emitted == 0u && ql == 3u && srv && srv->cfg.ext_stations) {
            const rail_uk_ext_station_t *ext = rail_uk_ext_station_find(srv->cfg.ext_stations, qbuf);
            if (ext) {
                (void)rail_buf_printf(body, "{\"id\":65535,\"crs\":\"%s\",\"tiploc\":\"%s\",\"name\":",
                                      ext->crs, ext->tiploc);
                (void)rail_http_json_str(body, ext->name);
                (void)rail_buf_printf(body, ",\"lat_e5\":%d,\"lon_e5\":%d,\"zone\":0,"
                                      "\"sfo\":\"NR\",\"sfo_fee_p\":0,\"flags\":0,\"source\":\"naptan_csv\"}",
                                      (int)ext->lat_e5, (int)ext->lon_e5);
                emitted++;
            }
        }
    } else {
        for (size_t i = 0u; i < sc; ++i) {
            rail_web__emit_hub_station_json(body, &stns[i], &emitted);
        }
    }
    if (scope_gb && !has_q && !has_crs) {
        (void)rail_buf_printf(body, "],\"count\":%llu,\"offset\":%llu,\"limit\":%llu,\"total\":%llu,"
                              "\"routed_hub_count\":%llu,\"gb_national_rail_count\":%llu,"
                              "\"data_licence\":\"OGL-v3.0\"}",
                              (unsigned long long)emitted, (unsigned long long)offset,
                              (unsigned long long)limit, (unsigned long long)gb_total,
                              (unsigned long long)sc, (unsigned long long)gb_total);
    } else {
        (void)rail_buf_printf(body, "],\"count\":%llu,\"routed_hub_count\":%llu,"
                              "\"gb_national_rail_count\":%llu,\"data_licence\":\"OGL-v3.0\"}",
                              (unsigned long long)emitted, (unsigned long long)sc,
                              (unsigned long long)gb_total);
    }
    return 200u;
}

/* The simulation runs a half-hourly clock, in local civil time. Derive
 * Railcard eligibility from the same schedule in every quoting/sales path. */
static bool rail_web__calendar(const char *date, rail_uk_search_req_t *sreq)
{
    static const unsigned offset[] = {0,3,2,5,0,3,5,1,4,6,2,4};
    unsigned year, month, day, dow;
    if (!rail_web__valid_iso_date(date)) return false;
    year = 2000u + (unsigned)((date[2]-'0') * 10 + (date[3]-'0'));
    month = (unsigned)((date[5]-'0') * 10 + (date[6]-'0'));
    day = (unsigned)((date[8]-'0') * 10 + (date[9]-'0'));
    if (month < 3u) --year;
    dow = (year + year/4u - year/100u + year/400u + offset[month-1u] + day) % 7u;
    sreq->is_weekday = dow != 0u && dow != 6u;
    sreq->month_1_12 = (uint8_t)month;
    return true;
}

static bool rail_web__schedule(const rail_http_req_t *req, char date[16],
                               bool *peak, rail_uk_search_req_t *sreq, bool *explicit_time)
{
    const char *js = (const char *)req->body;
    char t[8];
    size_t pos;
    bool has_time = false;
    if (js && req->body_len) {
        if (rail_json_find_val(js, req->body_len, "date", &pos) &&
            !rail_json_find_str(js, req->body_len, "date", date, 16u, NULL)) return false;
        has_time = rail_json_find_val(js, req->body_len, "time", &pos);
        if (has_time && !rail_json_find_str(js, req->body_len, "time", t, sizeof(t), NULL)) return false;
    } else {
        if (rail_http_query_has_key(req->query, "date") &&
            !rail_http_query_get(req->query, "date", date, 16u)) return false;
        has_time = rail_http_query_has_key(req->query, "time");
        if (has_time && !rail_http_query_get(req->query, "time", t, sizeof(t))) return false;
    }
    if (explicit_time) *explicit_time = has_time;
    if (!rail_web__calendar(date, sreq)) return false;
    sreq->depart_min = *peak ? 480u : 660u;
    if (has_time) {
        if (strlen(t) != 4u || t[0] < '0' || t[0] > '2' || t[1] < '0' || t[1] > '9' ||
            (t[2] != '0' && t[2] != '3') || t[3] != '0') return false;
        sreq->depart_min = (uint16_t)(((t[0]-'0') * 10 + (t[1]-'0')) * 60 + (t[2]-'0') * 10);
        if (sreq->depart_min < 300u || sreq->depart_min > 1380u) return false;
    }
    *peak = sreq->is_weekday && sreq->depart_min < 600u;
    return true;
}

static uint16_t rail_web__bad_time(rail_buf_t *body)
{
    (void)rail_http_json_error(body, "INVALID_SCHEDULE",
        "Use a valid date in 2025-2035 and a half-hour departure time (HHMM) from 0500 to 2300");
    return 400u;
}

/* Regional trains borrow a corridor's fleet and operator, never its inventory. */
static void rail_web__service_id(char *dst, size_t cap, const rail_uk_journey_t *j,
                                 const char *date, unsigned minutes)
{
    (void)snprintf(dst, cap, "C%02u-%s-%02u%02u%s%s%s", (unsigned)j->legs[0].corridor_id,
                   date, minutes / 60u, minutes % 60u,
                   j->regional ? "-" : (j->legs[0].from_stop_idx > j->legs[0].to_stop_idx ? "-R" : ""),
                   j->regional ? rail_uk_station_crs(j->origin_station_id) : "",
                   j->regional ? rail_uk_station_crs(j->dest_station_id) : "");
}

static void rail_web__times(rail_buf_t *body, unsigned dep, unsigned duration)
{
    unsigned arr = dep + duration;
    (void)rail_buf_printf(body, "\"time\":\"%02u%02u\",\"dep_hhmm\":\"%02u:%02u\","
                          "\"arr_hhmm\":\"%02u:%02u\",\"arrival_day_offset\":%u",
                          dep/60u, dep%60u, dep/60u, dep%60u, arr/60u%24u, arr%60u, arr/1440u);
}

static void rail_web__timetable(rail_buf_t *body, const rail_uk_journey_t *j,
                                const rail_uk_search_req_t *req, rail_uk_fare_tier_t tier)
{
    rail_uk_search_req_t when = *req;
    rail_uk_journey_t priced = *j;
    (void)rail_buf_put_cstr(body, ",\"departures\":[");
    for (unsigned t = 300u; t <= 1380u; t += 30u) {
        rail_money_t fare;
        when.depart_min = (uint16_t)t;
        if (when.railcard_id != RAIL_RC_NONE) rail_uk_reprice_journey(&when, &priced);
        rail_uk_journey_price(&priced, tier, NULL, &fare);
        (void)rail_buf_put_cstr(body, t == 300u ? "{" : ",{");
        rail_web__times(body, t, j->total_time_min);
        (void)rail_buf_printf(body, ",\"selected_fare_p\":%lld}", (long long)fare);
    }
    (void)rail_buf_put_char(body, ']');
}

static uint16_t rail_web__api_search(rail_web_server_t *srv,
                                     const rail_http_req_t *req,
                                     rail_buf_t *body)
{
    char                     from_s[8], to_s[8], tier_s[16], rc_s[8], peak_s[8];
    char                     date_s[16] = "2026-06-15";
    const rail_uk_station_t *orig, *dest;
    const rail_uk_railcard_t *rc_ptr = NULL;
    rail_uk_fare_tier_t      tier = RAIL_FARE_OFFPEAK;
    rail_uk_search_req_t     sreq;
    rail_uk_journey_t        jrns[6];
    size_t                   jcnt = 0u;
    bool                     is_peak = false;
    rail_err_t               err;

    (void)srv;
    from_s[0] = to_s[0] = tier_s[0] = rc_s[0] = peak_s[0] = '\0';
    (void)rail_http_query_get(req->query, "from", from_s, sizeof(from_s));
    (void)rail_http_query_get(req->query, "to", to_s, sizeof(to_s));
    (void)rail_http_query_get(req->query, "tier", tier_s, sizeof(tier_s));
    (void)rail_http_query_get(req->query, "railcard", rc_s, sizeof(rc_s));
    (void)rail_http_query_get(req->query, "peak", peak_s, sizeof(peak_s));

    if (from_s[0] == '\0' && req->body_len > 0u) {
        (void)rail_json_find_str((const char *)req->body, req->body_len, "from", from_s, sizeof(from_s), NULL);
        (void)rail_json_find_str((const char *)req->body, req->body_len, "to", to_s, sizeof(to_s), NULL);
        (void)rail_json_find_str((const char *)req->body, req->body_len, "tier", tier_s, sizeof(tier_s), NULL);
        (void)rail_json_find_str((const char *)req->body, req->body_len, "railcard", rc_s, sizeof(rc_s), NULL);
        (void)rail_json_find_bool((const char *)req->body, req->body_len, "peak", &is_peak);
    }
    if (from_s[0] == '\0') rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
    if (to_s[0] == '\0')   rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
    if (tier_s[0] != '\0') (void)rail_web__parse_tier(tier_s, &tier);
    if (peak_s[0] == '1' || strcmp(peak_s, "true") == 0) is_peak = true;
    if (rc_s[0] != '\0' && strcmp(rc_s, "NONE") != 0 && strcmp(rc_s, "none") != 0) {
        rc_ptr = rail_uk_find_railcard_by_code(rc_s);
    }

    rail_uk_station_t from_tmp, to_tmp;
    orig = rail_uk_resolve_station(from_s, &from_tmp);
    dest = rail_uk_resolve_station(to_s, &to_tmp);
    if (!orig || !dest || orig->id == dest->id) {
        (void)rail_http_json_error(body, "INVALID_OD", "Specify distinct valid 3-letter UK CRS codes");
        return 400u;
    }

    memset(&sreq, 0, sizeof(sreq));
    rail_web__route_calls(srv->cfg.store, sreq.skip);
    sreq.origin_station_id = orig->id;
    sreq.dest_station_id   = dest->id;
    sreq.railcard_id       = rc_ptr ? rc_ptr->id : RAIL_RC_NONE;
    if (!rail_web__schedule(req, date_s, &is_peak, &sreq, NULL)) return rail_web__bad_time(body);
    sreq.adults            = (sreq.railcard_id == RAIL_RC_TWO_TOG) ? 2u : 1u;
    sreq.children          = (sreq.railcard_id == RAIL_RC_FAMILY) ? 1u : 0u;

    err = rail_uk_search_journeys(&sreq, jrns, 6u, &jcnt);
    if (err != RAIL_OK || jcnt == 0u) {
        (void)rail_http_json_error(body, "NO_ROUTES", "No journeys found for OD pair");
        return 404u;
    }

    (void)rail_buf_printf(body, "{\"origin\":{\"crs\":\"%s\",\"name\":", orig->crs);
    (void)rail_http_json_str(body, orig->name);
    (void)rail_buf_printf(body, "},\"destination\":{\"crs\":\"%s\",\"name\":", dest->crs);
    (void)rail_http_json_str(body, dest->name);
    (void)rail_buf_printf(body, "},\"railcard\":\"%s\",\"peak\":%s,\"itineraries\":[",
                          rc_ptr ? rc_ptr->rdg_code : "NONE", is_peak ? "true" : "false");

    for (size_t i = 0u; i < jcnt; ++i) {
        const rail_uk_journey_t *j = &jrns[i];
        rail_uk_settle_req_t     streq;
        rail_uk_settle_result_t  stres;
        rail_money_t             sel_fare;
        rail_uk_journey_price(j, tier, NULL, &sel_fare);

        memset(&streq, 0, sizeof(streq));
        streq.gross_fare_p      = sel_fare;
        streq.psp_fee_p         = rail_pay_calc_psp_fee(RAIL_PSP_STRIPE, RAIL_FUNDING_DEBIT_UK_EEA, sel_fare);
        streq.currency          = j->currency;
        streq.channel           = RAIL_CH_ONLINE_TPR;
        streq.is_interavailable = (tier != RAIL_FARE_ADVANCE) && j->is_interavailable;
        streq.has_maltese_cross = j->has_maltese_cross;
        streq.has_railcard      = (rc_ptr != NULL);
        streq.leg_count         = j->leg_count;
        for (uint8_t l = 0u; l < j->leg_count; ++l) {
            streq.legs[l].corridor_id       = j->legs[l].corridor_id;
            streq.legs[l].from_station_id   = j->legs[l].from_station_id;
            streq.legs[l].to_station_id     = j->legs[l].to_station_id;
            streq.legs[l].booked_toc_id     = j->legs[l].toc_id;
            streq.legs[l].dist_km           = j->legs[l].dist_km;
            streq.legs[l].time_min          = j->legs[l].time_min;
            streq.legs[l].standalone_fare_p = j->legs[l].offpeak_p;
        }
        memset(&stres, 0, sizeof(stres));
        if (rail_uk_split_attributions(&streq, &stres) != RAIL_OK) {
            memset(&stres, 0, sizeof(stres));
        }

        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"index\":%u,\"currency\":\"%s\",\"total_dist_km\":%u,\"total_time_min\":%u,"
            "\"interchanges\":%u,\"has_maltese_cross\":%s,\"is_interavailable\":%s,"
            "\"advance_p\":%lld,\"offpeak_p\":%lld,\"anytime_p\":%lld,"
            "\"discounted_advance_p\":%lld,\"discounted_offpeak_p\":%lld,\"discounted_anytime_p\":%lld,"
            "\"selected_fare_p\":%lld,\"railcard_note\":",
            (unsigned)i,
            (j->currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (unsigned)j->total_dist_km, (unsigned)j->total_time_min,
            (unsigned)j->interchange_count,
            j->has_maltese_cross ? "true" : "false",
            j->is_interavailable ? "true" : "false",
            (long long)j->advance_p, (long long)j->offpeak_p, (long long)j->anytime_p,
            (long long)j->discounted_advance_p, (long long)j->discounted_offpeak_p,
            (long long)j->discounted_anytime_p, (long long)sel_fare);
        (void)rail_http_json_str(body, j->railcard_note ? j->railcard_note : "");
        char service[48];
        rail_web__service_id(service, sizeof(service), j, date_s, sreq.depart_min);
        (void)rail_buf_printf(body, ",\"route_train_date\":\"%s\",\"date\":\"%s\","
                              "\"simulation\":true,\"regional\":%s,", service, date_s,
                              j->regional ? "true" : "false");
        rail_web__times(body, sreq.depart_min, j->total_time_min);
        if (j->regional && j->regional_via_id != RAIL_STN_INVALID) {
            (void)rail_buf_put_cstr(body, ",\"via\":");
            (void)rail_http_json_str(body, rail_uk_station_crs(j->regional_via_id));
        }
        if (i == 0u) {
            rail_store_service_timing_t live;
            if (rail_store_service_timing_get(srv->cfg.store, service, &live) == RAIL_OK)
                (void)rail_buf_printf(body, ",\"cancelled\":%s,\"delay_min\":%u",
                                      live.cancelled ? "true" : "false", (unsigned)live.delay_min);
            rail_web__timetable(body, j, &sreq, tier);
        }
        (void)rail_buf_put_cstr(body, ",\"legs\":[");
        for (uint8_t l = 0u; l < j->leg_count; ++l) {
            const char *ls1 = rail_uk_station_crs(j->legs[l].from_station_id);
            const char *ls2 = rail_uk_station_crs(j->legs[l].to_station_id);
            const rail_uk_toc_t     *lt  = rail_uk_toc_get(j->legs[l].toc_id);
            if (l > 0u) (void)rail_buf_put_char(body, ',');
            (void)rail_buf_printf(
                body,
                "{\"corridor_id\":%u,\"toc\":\"%s\",\"toc_name\":",
                (unsigned)j->legs[l].corridor_id, lt ? lt->entity_code : "??");
            (void)rail_http_json_str(body, lt ? lt->name : "Unknown");
            (void)rail_buf_printf(
                body,
                ",\"from\":\"%s\",\"to\":\"%s\",\"dist_km\":%u,\"time_min\":%u,\"segment_mask\":%llu}",
                ls1 ? ls1 : "???", ls2 ? ls2 : "???",
                (unsigned)j->legs[l].dist_km, (unsigned)j->legs[l].time_min,
                (unsigned long long)j->legs[l].segment_mask);
        }
        (void)rail_buf_put_cstr(body, "],\"attributions\":");
        (void)rail_web__emit_split_json(body, &stres);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static const char *rail_web__station_name(const char *crs)
{
    const rail_uk_station_t *hub = rail_uk_find_station_by_crs(crs);
    if (hub) return hub->name;
    const rail_uk_gb_station_t *gb = rail_uk_gb_station_find(crs);
    return gb ? rail_uk_gb_station_name(gb) : crs;
}

static void rail_web__ticket_names(rail_buf_t *body, const char *from, const char *to)
{
    (void)rail_buf_put_cstr(body, ",\"from_name\":");
    (void)rail_http_json_str(body, rail_web__station_name(from));
    (void)rail_buf_put_cstr(body, ",\"to_name\":");
    (void)rail_http_json_str(body, rail_web__station_name(to));
}

/* Each coupon can be scanned and downloaded separately. The enclosing
 * booking remains the sole seat, charge and aftercare reference. */
static void rail_web__emit_components(rail_buf_t *body, const rail_eticket_t *parts,
                                      uint8_t count, bool with_sig)
{
    (void)rail_buf_put_cstr(body, ",\"split_tickets\":[");
    for (uint8_t i = 0; i < count; ++i) {
        const rail_eticket_t *t = &parts[i];
        (void)rail_buf_printf(body, "%s{\"utn\":\"%s\",\"from\":\"%s\",\"to\":\"%s\","
                              "\"toc\":\"%s\",\"fare_p\":%lld,\"aztec_payload\":",
                              i ? "," : "", t->utn, t->origin_crs, t->dest_crs, t->toc_code,
                              (long long)t->fare_minor);
        (void)rail_http_json_str(body, t->compact_aztec_payload);
        rail_web__ticket_names(body, t->origin_crs, t->dest_crs);
        if (with_sig) {
            char sig[65];
            (void)rail_hex_encode(t->hmac_sig, sizeof(t->hmac_sig), sig, sizeof(sig));
            (void)rail_buf_printf(body, ",\"hmac_sig\":\"%s\"", sig);
        }
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_char(body, ']');
}

static bool rail_web__load_components(rail_web_server_t *srv, const rail_store_booking_t *bk,
                                      rail_eticket_t *parts, rail_buf_t *body)
{
    uint8_t count = 0u;
    if (rail_pay_split_list(srv->cfg.payments, bk, parts, &count) == RAIL_OK &&
        count == bk->split_count && count <= RAIL_UK_MAX_SPLIT_LEGS) return true;
    /* Never deliver a partial journey as a valid ticket. */
    body->len = 0u;
    (void)rail_http_json_error(body, "TICKET_ERROR", "Cannot retrieve all split tickets");
    return false;
}

static bool rail_web__saved_components(rail_web_server_t *srv, const rail_store_booking_t *bk,
                                       rail_buf_t *body)
{
    rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS];
    if (!bk->split_count || bk->status != RAIL_BOOK_CONFIRMED) return true;
    if (!rail_web__load_components(srv, bk, parts, body)) return false;
    rail_web__emit_components(body, parts, bk->split_count, false);
    return true;
}

/* Shared booking pipeline used by POST /api/v1/bookings and POST /api/v1/tvm/sale */
static uint16_t rail_web__execute_booking(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          rail_uk_sales_channel_t sales_ch,
                                          rail_buf_t *body)
{
    const char              *js = (const char *)req->body;
    size_t                   jl = req->body_len;
    char                     from_s[8], to_s[8], tier_s[16], rc_s[8], sub_hex[40];
    char                     name_s[96], email_s[96], pan_s[24], cvv_s[6], date_s[16];
    char                     disrupt_toc_s[8], rtd_in[48], prefs_s[96], conc_s[24];
    bool                     is_peak = false, is_return = false, req_3ds = false;
    bool                     disrupt_override = false, has_email = false, has_pan = false;
    bool                     reserve_cycle = false, cycle_full = false;
    bool                     split = false, timed = false;
    int64_t                  expected_fare = -1;
    rail_uk_split_result_t    plan = {0};
    rail_eticket_t           parts[RAIL_UK_MAX_SPLIT_LEGS];
    rail_uk_pax_concession_t conc = RAIL_CONC_ADULT;
    rail_uk_sales_channel_t  eff_sales_ch = sales_ch;
    int64_t                  spec_seat_i = -1, exp_epoch_i = 0, prefs_i = 0;
    uint16_t                 req_attrs = 0u;
    int32_t                  specific_seat = -1;
    uint32_t                 expected_epoch = 0u;
    const rail_uk_station_t *orig, *dest;
    const rail_uk_railcard_t *rc_ptr = NULL;
    rail_uk_fare_tier_t      tier = RAIL_FARE_OFFPEAK;
    rail_uk_search_req_t     sreq;
    rail_uk_journey_t        jrns[4];
    size_t                   jcnt = 0u;
    uint8_t                  subj_id[RAIL_COMP_UUID_LEN];
    uint64_t                 now_ms = rail_unix_ms_now();
    uint64_t                 booking_id = 0u;
    uint64_t                 hold_id = 0u;
    uint64_t                 leg_mask_used = 1u;
    uint16_t                 seat_idx = 0u;
    uint16_t                 bike_slot = 0u;
    uint32_t                 inv_stripe = 0u;
    uint32_t                 inv_idx = UINT32_MAX;
    uint64_t                 inv_gen = 0u;
    uint64_t                 req_owner_epoch = 0u;
    uint32_t                 cur_epoch = 1u;
    rail_rolling_stock_id_t  cur_stock = RAIL_STOCK_CLASS_801_9CAR;
    bool                     cur_reversed = false;
    rail_seat_hold_t         seat_hold;
    bool                     seat_held = false;
    bool                     seat_committed = false;
    bool                     charge_captured = false;
    bool                     compensation_queued = false;
    rail_sad_ephemeral_t     sad;
    rail_pay_token_ref_t     tok_ref;
    rail_pay_charge_req_t    creq;
    rail_pay_charge_res_t    cres;
    rail_pay_settlement_req_t setreq;
    rail_pay_settlement_res_t setres;
    rail_store_booking_t     bk;
    rail_eticket_t           etk;
    char                     rtd[48];
    char                     ctr[9];
    char                     subj_hex_out[33];
    rail_money_t             gross_p = 0, net_p = 0;
    rail_err_t               err = RAIL_OK;
    uint16_t                 http_st = 201u;

    memset(&seat_hold, 0, sizeof(seat_hold));
    memset(&sad, 0, sizeof(sad));
    memset(&tok_ref, 0, sizeof(tok_ref));
    memset(&creq, 0, sizeof(creq));
    memset(&cres, 0, sizeof(cres));
    memset(&setreq, 0, sizeof(setreq));
    memset(&setres, 0, sizeof(setres));
    memset(&bk, 0, sizeof(bk));
    memset(&etk, 0, sizeof(etk));

    rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
    rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
    rail_web__copy_cstr(tier_s, sizeof(tier_s), "offpeak");
    rail_web__copy_cstr(date_s, sizeof(date_s), "2026-06-15");
    rail_web__copy_cstr(name_s, sizeof(name_s), "Alex Commuter");
    rail_web__copy_cstr(email_s, sizeof(email_s), "alex.commuter@example.co.uk");
    pan_s[0] = cvv_s[0] = '\0';
    if (srv->cfg.dev_mode) {
        rail_web__copy_cstr(pan_s, sizeof(pan_s), "4111111111111111");
        rail_web__copy_cstr(cvv_s, sizeof(cvv_s), "742");
    }
    rc_s[0] = sub_hex[0] = disrupt_toc_s[0] = rtd_in[0] = prefs_s[0] = conc_s[0] = '\0';
    if (sales_ch == RAIL_CH_ONLINE_TPR) {
        eff_sales_ch = rail_web__is_tpr_retailer(req->hdr_retailer_id)
                           ? RAIL_CH_ONLINE_TPR : RAIL_CH_TOC_DIRECT;
    }

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "from", from_s, sizeof(from_s), NULL);
        (void)rail_json_find_str(js, jl, "to", to_s, sizeof(to_s), NULL);
        (void)rail_json_find_str(js, jl, "tier", tier_s, sizeof(tier_s), NULL);
        (void)rail_json_find_str(js, jl, "railcard", rc_s, sizeof(rc_s), NULL);
        (void)rail_json_find_str(js, jl, "concession", conc_s, sizeof(conc_s), NULL);
        (void)rail_json_find_str(js, jl, "date", date_s, sizeof(date_s), NULL);
        (void)rail_json_find_str(js, jl, "rtd", rtd_in, sizeof(rtd_in), NULL);
        (void)rail_json_find_str(js, jl, "subject_id", sub_hex, sizeof(sub_hex), NULL);
        (void)rail_json_find_str(js, jl, "name", name_s, sizeof(name_s), NULL);
        has_email = rail_json_find_str(js, jl, "email", email_s, sizeof(email_s), NULL);
        has_pan   = rail_json_find_str(js, jl, "pan", pan_s, sizeof(pan_s), NULL);
        (void)rail_json_find_str(js, jl, "cvv", cvv_s, sizeof(cvv_s), NULL);
        (void)rail_json_find_str(js, jl, "disruption_toc", disrupt_toc_s, sizeof(disrupt_toc_s), NULL);
        (void)rail_json_find_bool(js, jl, "peak", &is_peak);
        size_t pos;
        if ((rail_json_find_val(js, jl, "split", &pos) && !rail_json_find_bool(js, jl, "split", &split)) ||
            (rail_json_find_val(js, jl, "expected_fare_p", &pos) &&
             (!rail_json_find_i64(js, jl, "expected_fare_p", &expected_fare) || expected_fare < 0))) {
            (void)rail_http_json_error(body, "INVALID_QUOTE", "Use a boolean split and a non-negative expected fare");
            http_st = 400u;
            goto cleanup;
        }
        (void)rail_json_find_bool(js, jl, "is_return", &is_return);
        (void)rail_json_find_bool(js, jl, "require_3ds", &req_3ds);
        /* Public sales cannot redirect real settlement to a caller-supplied operator. */
        if (srv->cfg.dev_mode)
            (void)rail_json_find_bool(js, jl, "disruption_override", &disrupt_override);
        (void)rail_json_find_bool(js, jl, "reserve_cycle", &reserve_cycle);
        if (rail_json_find_str(js, jl, "seat_prefs", prefs_s, sizeof(prefs_s), NULL)) {
            req_attrs = rail_web__parse_seat_prefs(prefs_s);
        } else if (rail_json_find_i64(js, jl, "seat_prefs", &prefs_i) &&
                   prefs_i >= 0 && prefs_i <= 0xFFFF) {
            req_attrs = (uint16_t)prefs_i;
        }
        if (rail_json_find_i64(js, jl, "specific_seat", &spec_seat_i)) {
            if (spec_seat_i < -1 || spec_seat_i >= (int64_t)RAIL_MAX_TRAIN_SEATS) {
                (void)rail_http_json_error(body, "INVALID_SEAT", "specific_seat out of range");
                http_st = 400u;
                goto cleanup;
            }
            specific_seat = (int32_t)spec_seat_i;
        }
        if (rail_json_find_i64(js, jl, "expected_consist_epoch", &exp_epoch_i)) {
            if (exp_epoch_i < 0 || exp_epoch_i > (int64_t)UINT32_MAX) {
                (void)rail_http_json_error(body, "INVALID_EPOCH", "expected_consist_epoch invalid");
                http_st = 400u;
                goto cleanup;
            }
            expected_epoch = (uint32_t)exp_epoch_i;
        }
        {
            int64_t lease_ep_i = 0;
            if ((rail_json_find_i64(js, jl, "owner_epoch", &lease_ep_i) ||
                 rail_json_find_i64(js, jl, "ring_epoch", &lease_ep_i)) && lease_ep_i > 0) {
                req_owner_epoch = (uint64_t)lease_ep_i;
            }
        }
    }

    if (!rail_web__valid_iso_date(date_s)) {
        (void)rail_http_json_error(body, "INVALID_DATE",
                                   "date must be valid YYYY-MM-DD in [2025-01-01..2035-12-31]");
        http_st = 400u;
        goto cleanup;
    }
    if (rtd_in[0] != '\0' && !rail_web__valid_rtd(rtd_in)) {
        (void)rail_http_json_error(body, "INVALID_RTD",
                                   "rtd must match ^[A-Z0-9-]{4,32}$");
        http_st = 400u;
        goto cleanup;
    }
    if (!srv->cfg.dev_mode &&
        (!has_pan || pan_s[0] == '\0' || strcmp(pan_s, "4111111111111111") == 0)) {
        (void)rail_http_json_error(body, "PAYMENT_METHOD_REQUIRED",
                                   "Production bookings require a real payment instrument (test PAN rejected)");
        http_st = 400u;
        goto cleanup;
    }

    (void)rail_web__parse_tier(tier_s, &tier);
    if (conc_s[0] != '\0' && !rail_web__parse_concession(conc_s, &conc)) {
        (void)rail_http_json_error(body, "INVALID_CONCESSION",
                                   "concession must be ADULT, CHILD_5_15, UNDER_5, or DISABLED_COMPANION");
        http_st = 400u;
        goto cleanup;
    }
    if (rc_s[0] != '\0' && strcmp(rc_s, "NONE") != 0 && strcmp(rc_s, "none") != 0) {
        rc_ptr = rail_uk_find_railcard_by_code(rc_s);
    }

    rail_uk_station_t from_tmp, to_tmp;
    orig = rail_uk_resolve_station(from_s, &from_tmp);
    dest = rail_uk_resolve_station(to_s, &to_tmp);
    if (!orig || !dest || orig->id == dest->id) {
        (void)rail_http_json_error(body, "INVALID_OD", "Invalid origin or destination CRS");
        http_st = 400u;
        goto cleanup;
    }

    memset(&sreq, 0, sizeof(sreq));
    rail_web__route_calls(srv->cfg.store, sreq.skip);
    sreq.origin_station_id = orig->id;
    sreq.dest_station_id   = dest->id;
    sreq.railcard_id       = rc_ptr ? rc_ptr->id : RAIL_RC_NONE;
    if (!rail_web__schedule(req, date_s, &is_peak, &sreq, &timed)) {
        http_st = rail_web__bad_time(body);
        goto cleanup;
    }
    sreq.adults            = (sreq.railcard_id == RAIL_RC_TWO_TOG) ? 2u : 1u;
    sreq.children          = (sreq.railcard_id == RAIL_RC_FAMILY) ? 1u : 0u;

    err = rail_uk_search_journeys(&sreq, jrns, 4u, &jcnt);
    if (err != RAIL_OK || jcnt == 0u) {
        (void)rail_http_json_error(body, "NO_ROUTE", "No route found");
        http_st = 404u;
        goto cleanup;
    }

    /* Validate explicit subject_id hex upfront (create new subject ONLY after seat hold succeeds!) */
    if (sub_hex[0] != '\0') {
        size_t dl = 0u;
        if (rail_hex_decode(sub_hex, strlen(sub_hex), subj_id, sizeof(subj_id), &dl) != RAIL_OK ||
            dl != RAIL_COMP_UUID_LEN) {
            (void)rail_http_json_error(body, "INVALID_SUBJECT", "subject_id must be 32 hex chars");
            http_st = 400u;
            goto cleanup;
        }
    }

    /* A caller-supplied account reference is not proof of ownership. Legacy
     * development fixtures can still associate their synthetic subjects. */
    if (sub_hex[0] && (!srv->cfg.dev_mode || req->hdr_auth.len)) {
        uint8_t owner[RAIL_COMP_UUID_LEN];
        bool owns = rail_web__mobile_verify_bearer(srv, req, now_ms, NULL, owner) &&
                    rail_ct_equal(owner, subj_id, sizeof(owner));
        rail_secure_zero(owner, sizeof(owner));
        if (!owns) {
            (void)rail_http_json_error(body, "UNAUTHORIZED", "Sign in to book for this account");
            http_st = 401u;
            goto cleanup;
        }
    }
    /* A cycle bay cannot serve as a passenger seat. */
    if (req_attrs & RAIL_SEAT_ATTR_BIKE) {
        req_attrs &= (uint16_t)~RAIL_SEAT_ATTR_BIKE;
        reserve_cycle = true;
    }

    /* Compute the fare in minor units before placing the hold. */
    rail_uk_journey_price(&jrns[0], tier, &gross_p, &net_p);
    if (conc != RAIL_CONC_ADULT) {
        bool is_lse = ((orig->flags & RAIL_STN_FLAG_LSE_NETWORK_AREA) != 0u) &&
                      ((dest->flags & RAIL_STN_FLAG_LSE_NETWORK_AREA) != 0u);
        if (rail_uk_apply_concession_fare(gross_p, conc, sreq.railcard_id,
                                          is_peak, is_lse, &net_p) != RAIL_OK) {
            (void)rail_http_json_error(body, "INVALID_CONCESSION", "Concession fare calculation failed");
            http_st = 400u;
            goto cleanup;
        }
    }
    if (is_return && (!rail_mul_i64(net_p, 2, &net_p) || !rail_mul_i64(gross_p, 2, &gross_p))) {
        (void)rail_http_json_error(body, "OVERFLOW", "Fare overflow");
        http_st = 400u;
        goto cleanup;
    }

    /* Never charge a fallback through fare when a split quote has expired.
     * The caller chooses a product, never the price, stops or ticket count. */
    if (split) {
        if (is_return || conc != RAIL_CONC_ADULT || tier > RAIL_FARE_ANYTIME ||
            sales_ch != RAIL_CH_ONLINE_TPR) {
            (void)rail_http_json_error(body, "INVALID_SPLIT", "Select an adult single fare for split tickets");
            http_st = 400u;
            goto cleanup;
        }
        err = rail_uk_find_split_ticket_timed(sreq.skip, orig->crs, dest->crs, tier,
                                              sreq.railcard_id, &sreq, &plan);
        if (err != RAIL_OK || !plan.is_split || !plan.nrcot_14_2_valid ||
            plan.split_count < 2u || plan.split_count > RAIL_UK_MAX_SPLIT_LEGS ||
            plan.through_fare_p != net_p || plan.split_total_p <= 0 || plan.split_total_p >= net_p) {
            (void)rail_http_json_error(body, "SPLIT_UNAVAILABLE", "No valid split at this fare. Search again.");
            http_st = 409u;
            goto cleanup;
        }
        net_p = plan.split_total_p;
    }
    if (expected_fare >= 0 && expected_fare != net_p) {
        (void)rail_http_json_error(body, "FARE_CHANGED", "The fare changed. Check the latest prices.");
        http_st = 409u;
        goto cleanup;
    }
    rail_web__service_id(rtd, sizeof(rtd), &jrns[0], date_s, sreq.depart_min);
    if (rtd_in[0]) {
        if ((timed || jrns[0].regional) && strcmp(rtd_in, rtd) != 0) {
            (void)rail_http_json_error(body, "ROUTE_CHANGED", "Service changed. Search again before booking.");
            http_st = 409u;
            goto cleanup;
        }
        rail_web__copy_cstr(rtd, sizeof(rtd), rtd_in);
    }
    /* A changed calling pattern can move the best journey to another train. */
    if (rtd[0] == 'C' && rtd[1] >= '0' && rtd[1] <= '9' && rtd[2] >= '0' &&
        rtd[2] <= '9' && rtd[3] == '-' &&
        (unsigned)((rtd[1] - '0') * 10 + rtd[2] - '0') != jrns[0].legs[0].corridor_id) {
        (void)rail_http_json_error(body, "ROUTE_CHANGED", "Route changed. Search again before booking.");
        http_st = 409u;
        goto cleanup;
    }
    /* Only check the selected departure. A timetable never needs 37 database reads. */
    if (timed || jrns[0].regional || split) {
        rail_store_service_timing_t live;
        err = rail_store_service_timing_get(srv->cfg.store, rtd, &live);
        if (err == RAIL_OK && live.cancelled) {
            (void)rail_http_json_error(body, "TRAIN_CANCELLED", "Service cancelled. Choose a different departure.");
            http_st = 409u;
            goto cleanup;
        }
        if (err != RAIL_OK && err != RAIL_ERR_NOT_FOUND) {
            (void)rail_http_json_error(body, "TIMING_UNAVAILABLE", "Unable to check train status. Try again.");
            http_st = 503u;
            goto cleanup;
        }
    }
    leg_mask_used = jrns[0].legs[0].segment_mask;
    if (leg_mask_used == 0u) leg_mask_used = 1u;

    /* Wait-free <200 ns sold-out fast-fail BEFORE stripe lock, GDPR, SQLite, or PSP! */
    if (expected_epoch == 0u && rail_web__inv_is_sold_out_fast(srv, rtd)) {
        atomic_fetch_add_explicit(&srv->sold_out_fast_rejects, 1u, memory_order_relaxed);
        (void)rail_http_json_error(body, "SOLD_OUT", "Train sold out (lock-free fast-fail)");
        http_st = 409u;
        goto cleanup;
    }

    inv_stripe = rail_web__rtd_stripe(rail_web__rtd_hash(rtd));
    rail_mutex_lock(&srv->seat_stripes[inv_stripe].mu);
    {
        rail_seat_inventory_t *inv_tmp = rail_web__get_or_init_inv_locked(
            srv, inv_stripe, rtd, jrns[0].legs[0].corridor_id, &inv_idx, &inv_gen);
        if (inv_tmp) {
            bool bike_ok = !reserve_cycle;
            if (inv_tmp->corridor_id != jrns[0].legs[0].corridor_id) {
                err = RAIL_ERR_CONFLICT;
            } else if (req_owner_epoch > 0u && rail_seat_inv_check_lease(inv_tmp, req_owner_epoch) != RAIL_OK) {
                err = RAIL_ERR_FENCED;
            } else {
                if (reserve_cycle) {
                    for (uint8_t b = 0u; b < inv_tmp->bike_count && b < RAIL_MAX_BIKE_SPACES; ++b) {
                        if ((inv_tmp->bike_spaces[b] & leg_mask_used) == 0u) { bike_ok = true; break; }
                    }
                }
                cur_epoch    = inv_tmp->consist_epoch;
                cur_stock    = inv_tmp->stock_id;
                cur_reversed = inv_tmp->formation_reversed;
                if (!bike_ok) {
                    cycle_full = true;
                    err = RAIL_ERR_CONFLICT;
                } else {
                    err = rail_store_seat_hold_prefs(srv->cfg.store, inv_tmp, leg_mask_used, req_attrs,
                                                     specific_seat, expected_epoch,
                                                     now_ms, 300000u, &seat_hold);
                    if (err == RAIL_OK) {
                        hold_id      = seat_hold.hold_id;
                        seat_idx     = seat_hold.seat_index;
                        cur_epoch    = seat_hold.consist_epoch;
                        cur_stock    = seat_hold.stock_id;
                        cur_reversed = seat_hold.formation_reversed;
                        seat_held    = true;
                        rail_web__inv_publish_slot(&srv->seat_slots[inv_idx]);
                    }
                }
            }
        } else {
            err = RAIL_ERR_NOMEM;
        }
    }
    rail_mutex_unlock(&srv->seat_stripes[inv_stripe].mu);
    if (err != RAIL_OK) {
        if (err == RAIL_ERR_FENCED) {
            atomic_fetch_add_explicit(&srv->shard_lease_fences, 1u, memory_order_relaxed);
            (void)rail_http_json_error(body, "STALE_SHARD_LEASE",
                                       "Rejected stale ring/owner_epoch write (split-brain fenced)");
            http_st = 409u;
            goto cleanup;
        }
        if (err == RAIL_ERR_CONFLICT && expected_epoch != 0u && cur_epoch != expected_epoch) {
            const rail_rolling_stock_spec_t *sp = rail_stock_get_spec(cur_stock);
            (void)rail_buf_printf(
                body,
                "{\"error\":\"CONSIST_CHANGED\",\"current_consist_epoch\":%u,"
                "\"stock_code\":\"%s\",\"formation_reversed\":%s}",
                (unsigned)cur_epoch, sp ? sp->code : "CLASS_801_9CAR",
                cur_reversed ? "true" : "false");
            http_st = 409u;
            goto cleanup;
        }
        (void)rail_http_json_error(body, rail_err_str(err), cycle_full ?
                                   "No cycle spaces available. Choose another train or travel without a cycle." :
                                   "No seats available on segment");
        http_st = (err == RAIL_ERR_NOMEM) ? 503u : 409u;
        goto cleanup;
    }

    /* Step 1b: Create GDPR subject with per-subject AES-256-GCM DEK (zero orphan on 409!) */
    if (sub_hex[0] == '\0') {
        rail_store_subject_pii_t pii;
        memset(&pii, 0, sizeof(pii));
        rail_web__copy_cstr(pii.full_name, sizeof(pii.full_name), name_s);
        if (!has_email) {
            uint64_t gseq = atomic_load_explicit(&srv->next_booking_id, memory_order_relaxed);
            (void)snprintf(email_s, sizeof(email_s), "alex.%llu.%llu@example.co.uk",
                           (unsigned long long)gseq, (unsigned long long)(hold_id & 0xFFFFu));
        }
        rail_web__copy_cstr(pii.email, sizeof(pii.email), email_s);
        rail_web__copy_cstr(pii.phone, sizeof(pii.phone), "+447700900123");
        if (rail_csprng(subj_id, sizeof(subj_id)) != RAIL_OK) {
            rail_secure_zero(&pii, sizeof(pii));
            err = RAIL_ERR_CRYPTO;
            goto err_release_seat;
        }
        err = rail_store_subject_create(srv->cfg.store, srv->cfg.kek_ring, subj_id,
                                        RAIL_JURIS_UK,
                                        RAIL_BASIS_CONTRACT | RAIL_BASIS_LEGAL_OBLIG,
                                        &pii, now_ms);
        rail_secure_zero(&pii, sizeof(pii));
        if (err != RAIL_OK) {
            goto err_release_seat;
        }
    }

    /* Step 2 & 3: PCI-DSS v4.0.1 Token Vault + 4-PSP Charge (skipped cleanly for £0 Under-5 fares) */
    booking_id = atomic_fetch_add_explicit(&srv->next_booking_id, 1u, memory_order_relaxed);
    if (net_p > 0) {
        rail_web__copy_cstr(sad.pan, sizeof(sad.pan), pan_s);
        sad.pan_len = strlen(sad.pan);
        rail_web__copy_cstr(sad.cvv, sizeof(sad.cvv), cvv_s);
        sad.cvv_len = strlen(sad.cvv);
        rail_secure_zero(pan_s, sizeof(pan_s));
        rail_secure_zero(cvv_s, sizeof(cvv_s));

        err = rail_pay_vault_tokenize(srv->cfg.vault, subj_id, &sad, 2029u, 12u,
                                      RAIL_FUNDING_DEBIT_UK_EEA, NULL, now_ms, &tok_ref);
        rail_secure_zero(&sad, sizeof(sad));
        if (err != RAIL_OK) {
            goto err_release_seat;
        }

        creq.booking_id            = booking_id;
        creq.attempt_group         = 1u;
        creq.amount_minor          = net_p;
        creq.currency              = jrns[0].currency;
        creq.channel               = (jrns[0].currency == RAIL_CCY_EUR)
                                         ? RAIL_PAY_CH_ECOM_3DS2_EUR
                                         : RAIL_PAY_CH_ECOM_3DS2_GBP;
        rail_web__copy_cstr(creq.vault_token_id, sizeof(creq.vault_token_id), tok_ref.vault_token_id);
        creq.funding               = tok_ref.funding;
        creq.require_3ds_challenge = req_3ds;
        creq.three_ds_verified     = !req_3ds;

        err = rail_pay_booking_charge(srv->cfg.payments, &creq, now_ms, &cres);
        if (err != RAIL_OK) {
            goto err_release_seat;
        }
        charge_captured = true;
    } else {
        rail_secure_zero(pan_s, sizeof(pan_s));
        rail_secure_zero(cvv_s, sizeof(cvv_s));
        cres.state    = RAIL_PAY_ST_CAPTURED;
        cres.psp_used = RAIL_PSP_STRIPE;
        (void)snprintf(cres.intent_idem_key, sizeof(cres.intent_idem_key),
                       "FREE-%llu", (unsigned long long)booking_id);
        rail_web__copy_cstr(tok_ref.vault_token_id, sizeof(tok_ref.vault_token_id), "ZERO_FARE");
        rail_web__copy_cstr(tok_ref.last4, sizeof(tok_ref.last4), "0000");
    }

    /* Recheck expiry after payment. The original request time predates the hold. */
    now_ms = rail_unix_ms_now();
    rail_mutex_lock(&srv->seat_stripes[inv_stripe].mu);
    if (inv_idx < srv->seat_inv_total && srv->seat_slots[inv_idx].gen == inv_gen &&
        strcmp(srv->seat_slots[inv_idx].inv.route_train_date, rtd) == 0 &&
        srv->seat_slots[inv_idx].inv.consist_epoch == cur_epoch) {
        err = rail_store_seat_commit(srv->cfg.store, &srv->seat_slots[inv_idx].inv, hold_id, booking_id, now_ms);
        if (err == RAIL_OK) {
            seat_committed = true;
            seat_held = false;
            if (reserve_cycle) {
                err = rail_store_bike_hold_commit(srv->cfg.store, &srv->seat_slots[inv_idx].inv,
                                                  leg_mask_used, booking_id, now_ms, &bike_slot);
            }
            rail_web__inv_publish_slot(&srv->seat_slots[inv_idx]);
        }
    } else {
        err = RAIL_ERR_CONFLICT;
    }
    if (err != RAIL_OK) goto err_post_charge;
    /* Step 5: Persist booking + signed 11-char UK UTN RSP Aztec eTicket */
    bk.booking_id       = booking_id;
    (void)snprintf(bk.booking_ref, sizeof(bk.booking_ref), "UK%08llu",
                   (unsigned long long)(booking_id % 100000000ULL));
    (void)snprintf(bk.utn, sizeof(bk.utn), "GR%09llu",
                   (unsigned long long)(booking_id % 1000000000ULL));
    memcpy(bk.subject_id, subj_id, RAIL_COMP_UUID_LEN);
    rail_web__copy_cstr(bk.route_train_date, sizeof(bk.route_train_date), rtd);
    bk.corridor_id      = jrns[0].legs[0].corridor_id;
    rail_web__copy_cstr(bk.origin_crs, sizeof(bk.origin_crs), orig->crs);
    rail_web__copy_cstr(bk.dest_crs, sizeof(bk.dest_crs), dest->crs);
    {
        const rail_uk_toc_t *pt = rail_uk_toc_get(jrns[0].legs[0].toc_id);
        rail_web__copy_cstr(bk.toc_primary, sizeof(bk.toc_primary), pt ? pt->entity_code : "GR");
    }
    bk.fare_tier        = (uint8_t)tier;
    bk.railcard_id      = (uint8_t)sreq.railcard_id;
    bk.status           = (uint8_t)((cres.state == RAIL_PAY_ST_PENDING_3DS)
                                        ? RAIL_BOOK_PENDING_3DS : RAIL_BOOK_CONFIRMED);
    bk.is_return        = is_return ? 1u : 0u;
    bk.currency         = jrns[0].currency;
    bk.gross_fare_minor = gross_p;
    bk.discount_minor   = (gross_p > net_p) ? (gross_p - net_p) : 0;
    bk.net_fare_minor   = net_p;
    bk.seat_index        = seat_idx;
    bk.bike_slot_1based  = bike_slot;
    bk.parent_booking_id = 0u;
    bk.scan_count        = 0u;
    bk.max_scans        = is_return ? 4u : 2u;
    rail_web__copy_cstr(bk.psp_used, sizeof(bk.psp_used), rail_psp_name(cres.psp_used));
    rail_web__copy_cstr(bk.idempotency_key, sizeof(bk.idempotency_key), cres.intent_idem_key);
    bk.travel_utc_ms    = now_ms;
    bk.created_utc_ms   = now_ms;
    bk.updated_utc_ms   = now_ms;

    if (split) {
        err = rail_pay_issue_split(srv->cfg.payments, &bk, &plan, parts);
        if (err != RAIL_OK) goto err_post_charge;
        etk = parts[0];
        setreq.split_tickets = parts;
        setreq.split_count = plan.split_count;
    } else {
        err = rail_pay_eticket_issue(srv->cfg.payments, &bk,
                                     rail_web__sat_sub_u64(now_ms, 60000u),
                                     rail_web__sat_add_u64(now_ms, UINT64_C(86400000)), &etk);
        if (err != RAIL_OK) goto err_post_charge;
        rail_web__copy_cstr(bk.utn, sizeof(bk.utn), etk.utn);
        memcpy(bk.eticket_sig, etk.hmac_sig, 32u);
    }

    /* Make the ticket visible only with its ledger, attributions and clearing event. */
    if (net_p > 0) {
        setreq.booking_id          = booking_id;
        setreq.settlement_batch_id = 1u;
        setreq.gross_fare_minor    = net_p;
        setreq.currency            = jrns[0].currency;
        setreq.psp_used            = cres.psp_used;
        setreq.card_funding        = tok_ref.funding;
        setreq.sales_channel       = eff_sales_ch;
        setreq.corridor_id         = jrns[0].legs[0].corridor_id;
        rail_web__copy_cstr(setreq.origin_crs, sizeof(setreq.origin_crs), orig->crs);
        rail_web__copy_cstr(setreq.dest_crs, sizeof(setreq.dest_crs), dest->crs);
        setreq.channel_code        = 1u;
        setreq.fare_band           = (uint8_t)(tier + 1u);
        setreq.railcard_id         = (uint8_t)sreq.railcard_id;
        setreq.is_peak             = is_peak;
        setreq.is_interavailable   = (tier != RAIL_FARE_ADVANCE) && jrns[0].is_interavailable;
        setreq.is_season           = (tier == RAIL_FARE_SEASON);
        setreq.has_maltese_cross   = jrns[0].has_maltese_cross;
        setreq.disruption_override = disrupt_override;
        if (disrupt_override && disrupt_toc_s[0] != '\0') {
            const rail_uk_toc_t *dt = rail_uk_find_toc_by_code(disrupt_toc_s);
            if (dt) {
                setreq.disruption_carrying_toc = dt->id;
                setreq.disruption_divert_bps   = 10000u;
            }
        }
        setreq.leg_count = jrns[0].leg_count;
        for (uint8_t l = 0u; l < jrns[0].leg_count; ++l) {
            setreq.legs[l].corridor_id       = jrns[0].legs[l].corridor_id;
            setreq.legs[l].from_station_id   = jrns[0].legs[l].from_station_id;
            setreq.legs[l].to_station_id     = jrns[0].legs[l].to_station_id;
            setreq.legs[l].booked_toc_id     = jrns[0].legs[l].toc_id;
            setreq.legs[l].dist_km           = jrns[0].legs[l].dist_km;
            setreq.legs[l].time_min          = jrns[0].legs[l].time_min;
            setreq.legs[l].standalone_fare_p = jrns[0].legs[l].offpeak_p;
        }
        (void)snprintf(setreq.idempotency_key, sizeof(setreq.idempotency_key),
                       "SET-%llu-%u", (unsigned long long)booking_id, (unsigned)eff_sales_ch);

        err = rail_pay_commit_ticket_sale(srv->cfg.payments, &bk, &setreq, now_ms, &setres);
        if (err != RAIL_OK) goto err_post_charge;
        atomic_fetch_add_explicit(&srv->ledger_journals_cache, 1u, memory_order_relaxed);
    } else {
        err = rail_store_booking_save(srv->cfg.store, &bk);
        if (err != RAIL_OK) goto err_post_charge;
    }
    rail_mutex_unlock(&srv->seat_stripes[inv_stripe].mu);


    /* Step 7: Auto-register 8-char UK TVM Ticket-on-Departure CTR */
    (void)snprintf(ctr, sizeof(ctr), "R%07llu", (unsigned long long)(booking_id % 10000000ULL));
    if (split) ctr[0] = '\0'; /* A single collection code cannot represent several tickets. */
    if (srv->cfg.contactless && net_p > 0 && !split) {
        rail_err_t tod_err = rail_cl_tvm_register_tod(
            srv->cfg.contactless, ctr, tok_ref.par_hash,
            booking_id, etk.utn, orig->crs, dest->crs, net_p);
        (void)tod_err;
    }

    (void)rail_hex_encode(subj_id, RAIL_COMP_UUID_LEN, subj_hex_out, sizeof(subj_hex_out));
    {
        char                             sig_hex[65];
        char                             seat_lbl[16];
        char                             bike_lbl[20];
        char                             coach_ch = (seat_hold.coach_letter != '\0') ? seat_hold.coach_letter : 'C';
        char                             slet_ch  = (seat_hold.seat_letter != '\0') ? seat_hold.seat_letter : 'A';
        uint8_t                          srow     = (seat_hold.row_num != 0u) ? seat_hold.row_num : 1u;
        const rail_rolling_stock_spec_t *sp       = rail_stock_get_spec(cur_stock);
        const char                      *rch_str  = (eff_sales_ch == RAIL_CH_ONLINE_TPR)
                                                        ? "ONLINE_TPR"
                                                        : ((eff_sales_ch == RAIL_CH_STATION_TVM)
                                                               ? "STATION_TVM" : "GBR_DIRECT");

        (void)rail_hex_encode(etk.hmac_sig, 32u, sig_hex, sizeof(sig_hex));
        (void)snprintf(seat_lbl, sizeof(seat_lbl), "%c-%u%c", coach_ch, (unsigned)srow, slet_ch);
        if (bike_slot > 0u) (void)snprintf(bike_lbl, sizeof(bike_lbl), "Cycle Bay %u", (unsigned)bike_slot);
        else                rail_web__copy_cstr(bike_lbl, sizeof(bike_lbl), "NONE");
        (void)rail_buf_printf(
            body,
            "{\"booking_id\":%llu,\"booking_ref\":\"%s\",\"utn\":\"%s\",\"subject_id\":\"%s\","
            "\"route_train_date\":\"%s\",\"from\":\"%s\",\"to\":\"%s\",\"toc\":\"%s\","
            "\"seat_index\":%u,\"bike_slot\":%u,\"cycle_bay_label\":\"%s\","
            "\"retailer_channel\":\"%s\",\"consist_epoch\":%u,\"stock_code\":\"%s\","
            "\"formation_reversed\":%s,\"coach_letter\":\"%c\",\"seat_label\":\"%s\","
            "\"epoch_sha256\":\"%s\","
            "\"currency\":\"%s\",\"net_fare_p\":%lld,\"psp_used\":\"%s\","
            "\"payment_intent_id\":\"%s\","
            "\"failovers\":%u,\"psp_fee_p\":%lld,\"ledger_journal_id\":%llu,"
            "\"vault_token_id\":\"%s\",\"card_last4\":\"%s\",\"tod_ctr\":\"%s\","
            "\"eticket\":{\"utn\":\"%s\",\"max_scans\":%u,\"valid_from_ms\":%llu,"
            "\"valid_until_ms\":%llu,\"hmac_sig\":\"%s\",\"aztec_payload\":",
            (unsigned long long)booking_id, bk.booking_ref, etk.utn, subj_hex_out,
            rtd, orig->crs, dest->crs, bk.toc_primary, (unsigned)seat_idx,
            (unsigned)bike_slot, bike_lbl, rch_str,
            (unsigned)cur_epoch, sp ? sp->code : "CLASS_801_9CAR",
            cur_reversed ? "true" : "false", coach_ch, seat_lbl,
            srv->rule_epoch.hex,
            (bk.currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (long long)net_p, rail_psp_name(cres.psp_used),
            cres.intent_idem_key,
            (unsigned)cres.failovers_occurred, (long long)cres.psp_fee_minor,
            (unsigned long long)setres.journal_id,
            tok_ref.vault_token_id, tok_ref.last4, ctr,
            etk.utn, (unsigned)etk.max_scans,
            (unsigned long long)etk.valid_from_utc_ms,
            (unsigned long long)etk.valid_until_utc_ms,
            sig_hex);
        (void)rail_http_json_str(body, etk.compact_aztec_payload);
        (void)rail_buf_put_cstr(body, "},\"attributions\":");
        (void)rail_web__emit_split_json(body, &setres.split);
        if (split) rail_web__emit_components(body, parts, plan.split_count, true);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_BOOKING, now_ms,
                             booking_id, net_p, (int64_t)seat_idx, 201, orig->crs);
    http_st = 201u;
    goto cleanup;

err_post_charge:
    /* Still holding the stripe. Undo the exact seat before any swap or eviction. */
    if (seat_committed) {
        rail_web_inv_slot_t *slot = &srv->seat_slots[inv_idx];
        rail_err_t undo = rail_store_seat_uncommit(srv->cfg.store, &slot->inv,
                                                    leg_mask_used, seat_idx, bike_slot, now_ms);
        if (undo != RAIL_OK) err = undo;
        rail_web__inv_publish_slot(slot);
    }
    rail_mutex_unlock(&srv->seat_stripes[inv_stripe].mu);
    if (charge_captured && srv->cfg.store) {
        char       agg_id[32];
        char       pay_js[256];
        rail_err_t oerr;
        (void)snprintf(agg_id, sizeof(agg_id), "%llu", (unsigned long long)booking_id);
        (void)snprintf(pay_js, sizeof(pay_js),
                       "{\"booking_id\":%llu,\"amount_minor\":%lld,\"psp\":\"%s\",\"err\":\"%s\"}",
                       (unsigned long long)booking_id, (long long)net_p,
                       rail_psp_name(cres.psp_used), rail_err_str(err));
        oerr = rail_store_outbox_enqueue(srv->cfg.store, "booking", agg_id,
                                         "payment.compensate_refund",
                                         cres.intent_idem_key, pay_js, now_ms, NULL);
        compensation_queued = oerr == RAIL_OK;
    }
err_release_seat:
    if (seat_held && inv_idx < srv->seat_inv_total) {
        rail_err_t rerr = RAIL_OK;
        rail_mutex_lock(&srv->seat_stripes[inv_stripe].mu);
        if (srv->seat_slots[inv_idx].gen == inv_gen &&
            strcmp(srv->seat_slots[inv_idx].inv.route_train_date, rtd) == 0) {
            rerr = rail_store_seat_release(srv->cfg.store, &srv->seat_slots[inv_idx].inv, hold_id);
            rail_web__inv_publish_slot(&srv->seat_slots[inv_idx]);
        }
        rail_mutex_unlock(&srv->seat_stripes[inv_stripe].mu);
        (void)rerr;
    }
    (void)rail_http_json_error(body, rail_err_str(err),
        !charge_captured ? "Booking payment or vault step failed" :
        compensation_queued ? "Booking failed after payment. A refund has been queued." :
                              "Booking failed after payment. Contact support before retrying.");
    if (charge_captured) http_st = 500u;
    else http_st = (err == RAIL_ERR_HARD_DECLINE || err == RAIL_ERR_SOFT_DECLINE) ? 402u : 503u;

cleanup:
    rail_secure_zero(name_s, sizeof(name_s));
    rail_secure_zero(email_s, sizeof(email_s));
    rail_secure_zero(pan_s, sizeof(pan_s));
    rail_secure_zero(cvv_s, sizeof(cvv_s));
    return http_st;
}

static uint16_t rail_web__api_tickets_verify(rail_web_server_t *srv,
                                             const rail_http_req_t *req,
                                             rail_buf_t *body)
{
    const char           *js = (const char *)req->body;
    size_t                jl = req->body_len;
    char                  utn[16], sig_hex[80];
    rail_store_booking_t  bk;
    rail_eticket_t        etk;
    uint16_t              scans = 0u;
    uint64_t              now_ms = rail_unix_ms_now();
    rail_err_t            err;

    utn[0] = sig_hex[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "utn", utn, sizeof(utn), NULL);
        (void)rail_json_find_str(js, jl, "hmac_sig", sig_hex, sizeof(sig_hex), NULL);
    }
    if (utn[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID", "utn required");
        return 400u;
    }
    if (!srv->cfg.dev_mode && sig_hex[0] == '\0') {
        (void)rail_http_json_error(body, "SIGNATURE_REQUIRED", "hmac_sig required in production mode");
        return 403u;
    }
    err = rail_store_ticket_get_by_utn(srv->cfg.store, utn, &bk);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Unknown UTN");
        return 404u;
    }
    if (bk.status != (uint8_t)RAIL_BOOK_CONFIRMED) {
        (void)rail_http_json_error(body, "TICKET_INACTIVE",
                                   "Ticket was refunded, exchanged, or cancelled");
        return 403u;
    }
    memset(&etk, 0, sizeof(etk));
    err = rail_pay_eticket_issue(srv->cfg.payments, &bk,
                                 rail_web__sat_sub_u64(bk.created_utc_ms, 60000u),
                                 rail_web__sat_add_u64(bk.created_utc_ms, UINT64_C(86400000)), &etk);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "TICKET_ERROR", "Could not load ticket");
        return 500u;
    }
    if (sig_hex[0] != '\0') {
        size_t dl = 0u;
        if (rail_hex_decode(sig_hex, strlen(sig_hex), etk.hmac_sig, 32u, &dl) != RAIL_OK || dl != 32u) {
            (void)rail_http_json_error(body, "TAMPERED", "Malformed hmac_sig");
            return 403u;
        }
    }
    err = rail_pay_eticket_verify_and_scan(srv->cfg.payments, &etk, now_ms, &scans);
    (void)rail_buf_printf(body, "{\"valid\":%s,\"utn\":", (err == RAIL_OK) ? "true" : "false");
    (void)rail_http_json_str(body, bk.utn);
    (void)rail_buf_printf(
        body,
        ",\"status\":\"%s\",\"scan_count\":%u,\"max_scans\":%u,\"from\":",
        rail_err_str(err), (unsigned)scans, (unsigned)bk.max_scans);
    (void)rail_http_json_str(body, bk.origin_crs);
    (void)rail_buf_put_cstr(body, ",\"to\":");
    (void)rail_http_json_str(body, bk.dest_crs);
    (void)rail_buf_put_cstr(body, ",\"toc\":");
    (void)rail_http_json_str(body, bk.toc_primary);
    (void)rail_buf_put_char(body, '}');
    return (err == RAIL_OK) ? 200u : 403u;
}

static uint16_t rail_web__api_railcards_list(rail_buf_t *body)
{
    size_t                    rc = 0u;
    const rail_uk_railcard_t *cards = rail_uk_railcards(&rc);

    (void)rail_buf_put_cstr(body, "{\"railcards\":[");
    for (size_t i = 0u; i < rc; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(body, "{\"code\":\"%s\",\"name\":", cards[i].rdg_code);
        (void)rail_http_json_str(body, cards[i].name);
        (void)rail_buf_printf(
            body,
            ",\"fee_1yr_p\":%lld,\"fee_3yr_p\":%lld,\"adult_disc_bps\":%u,"
            "\"child_disc_bps\":%u,\"weekday_min_fare_p\":%lld,\"requires_art9_proof\":%s}",
            (long long)cards[i].fee_1yr_p, (long long)cards[i].fee_3yr_p,
            (unsigned)cards[i].adult_disc_bps, (unsigned)cards[i].child_disc_bps,
            (long long)cards[i].weekday_min_fare_p,
            cards[i].requires_art9_proof ? "true" : "false");
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static uint16_t rail_web__api_railcards_verify(rail_web_server_t *srv,
                                               const rail_http_req_t *req,
                                               rail_buf_t *body)
{
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    char                        code[8], sub_hex[40], ev_buf[128];
    bool                        art9_consent = false;
    uint8_t                     sub_id[RAIL_COMP_UUID_LEN];
    rail_comp_railcard_proof_t  proof;
    uint64_t                    now_ms = rail_unix_ms_now();
    uint32_t                    bmask = RAIL_BASIS_CONTRACT;
    char                        hmac_hex[65];
    rail_err_t                  err;

    rail_web__copy_cstr(code, sizeof(code), "DIS");
    sub_hex[0] = '\0';
    rail_web__copy_cstr(ev_buf, sizeof(ev_buf), "DWP-PIP-AWARD-2026-REF-991");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "code", code, sizeof(code), NULL);
        (void)rail_json_find_str(js, jl, "subject_id", sub_hex, sizeof(sub_hex), NULL);
        (void)rail_json_find_str(js, jl, "evidence", ev_buf, sizeof(ev_buf), NULL);
        (void)rail_json_find_bool(js, jl, "art9_explicit_consent", &art9_consent);
    }
    if (sub_hex[0] != '\0') {
        size_t dl = 0u;
        if (rail_hex_decode(sub_hex, strlen(sub_hex), sub_id, sizeof(sub_id), &dl) != RAIL_OK || dl != 16u) {
            rail_secure_zero(ev_buf, sizeof(ev_buf));
            (void)rail_http_json_error(body, "INVALID", "Invalid subject_id");
            return 400u;
        }
    } else {
        if (rail_csprng(sub_id, sizeof(sub_id)) != RAIL_OK) {
            rail_secure_zero(ev_buf, sizeof(ev_buf));
            (void)rail_http_json_error(body, "CRYPTO", "CSPRNG error");
            return 500u;
        }
    }
    if (art9_consent) bmask |= RAIL_BASIS_ART9_EXPLICIT;

    err = rail_comp_verify_railcard_proof(
        srv->cfg.kek_ring->par_hmac_key, sub_id, code, bmask,
        art9_consent ? 1001u : 0u, (uint8_t *)ev_buf, strlen(ev_buf),
        now_ms, rail_web__sat_add_u64(now_ms, UINT64_C(31536000000)), &proof);
    rail_secure_zero(ev_buf, sizeof(ev_buf));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err),
                                   "Verification rejected (Art. 9 explicit consent required for DIS)");
        return (err == RAIL_ERR_DENIED) ? 403u : 400u;
    }
    err = rail_store_railcard_save_proof(srv->cfg.store, &proof);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Railcard proof persist failed");
        return 500u;
    }
    (void)rail_hex_encode(proof.salted_proof_hmac, 32u, hmac_hex, sizeof(hmac_hex));
    (void)rail_buf_printf(
        body,
        "{\"verified\":true,\"railcard_code\":\"%s\",\"raw_evidence_retained\":false,"
        "\"raw_evidence_wiped\":true,\"apd_policy_ref\":\"%s\","
        "\"salted_proof_hmac\":\"%s\",\"expiry_utc_ms\":%llu}",
        proof.railcard_code, proof.apd_policy_ref, hmac_hex,
        (unsigned long long)proof.expiry_utc_ms);
    return 200u;
}

/* Parse hex par_hash OR 29-char EMV PAR string into 32B keyed par_hash */
static rail_err_t rail_web__resolve_par_hash(const rail_web_server_t *srv,
                                             const char *js,
                                             size_t jl,
                                             uint8_t out_hash[32])
{
    char par_s[40], hex_s[72];
    par_s[0] = hex_s[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "par_hash", hex_s, sizeof(hex_s), NULL);
        (void)rail_json_find_str(js, jl, "par", par_s, sizeof(par_s), NULL);
    }
    if (hex_s[0] != '\0') {
        size_t dl = 0u;
        if (rail_hex_decode(hex_s, strlen(hex_s), out_hash, 32u, &dl) == RAIL_OK && dl == 32u) {
            return RAIL_OK;
        }
        return RAIL_ERR_INVALID;
    }
    if (par_s[0] == '\0') {
        if (!srv->cfg.dev_mode) return RAIL_ERR_INVALID;
        rail_web__copy_cstr(par_s, sizeof(par_s), "V0010014618200000000000000001");
    }
    rail_err_t err = rail_cl_hash_par(srv->cfg.kek_ring->par_hmac_key, par_s, strlen(par_s), out_hash);
    rail_secure_zero(par_s, sizeof(par_s));
    return err;
}

static bool rail_web__valid_gate_utc_ms(uint64_t ts_ms)
{
    return (ts_ms >= UINT64_C(1577836800000)) && (ts_ms <= UINT64_C(4102444800000));
}

static uint16_t rail_web__api_gate_tap(rail_web_server_t *srv,
                                       const rail_http_req_t *req,
                                       const char *forced_media,
                                       bool trusted_mtls_edge,
                                       rail_buf_t *body)
{
    const char *js = (const char *)req->body;
    size_t      jl = req->body_len;
    char        media_s[24], stn_s[8], gate_s[24], dir_s[16], oda_s[16];
    bool        is_prm = false, evac_set = false, evac_val = false;
    uint64_t    now_ms = rail_unix_ms_now();
    uint8_t     caller_sig[32];
    bool        has_caller_sig = false;
    uint16_t    http_st = 200u;

    memset(caller_sig, 0, sizeof(caller_sig));
    rail_web__copy_cstr(media_s, sizeof(media_s), forced_media ? forced_media : "cemv");
    rail_web__copy_cstr(stn_s, sizeof(stn_s), "PAD");
    rail_web__copy_cstr(gate_s, sizeof(gate_s), "PAD-ATG-01");
    rail_web__copy_cstr(dir_s, sizeof(dir_s), "ENTRY");
    rail_web__copy_cstr(oda_s, sizeof(oda_s), "FDDA");

    if (js && jl > 0u) {
        if (!forced_media) (void)rail_json_find_str(js, jl, "media", media_s, sizeof(media_s), NULL);
        (void)rail_json_find_str(js, jl, "station_crs", stn_s, sizeof(stn_s), NULL);
        (void)rail_json_find_str(js, jl, "gate_id", gate_s, sizeof(gate_s), NULL);
        (void)rail_json_find_str(js, jl, "direction", dir_s, sizeof(dir_s), NULL);
        (void)rail_json_find_str(js, jl, "oda", oda_s, sizeof(oda_s), NULL);
        (void)rail_json_find_bool(js, jl, "is_prm_wide_aisle", &is_prm);
        evac_set = rail_json_find_bool(js, jl, "emergency_evac", &evac_val);
    }
    if (evac_set) {
        if (!srv->cfg.dev_mode) {
            (void)rail_http_json_error(body, "FORBIDDEN",
                                       "emergency_evac requires dev_mode or authenticated controller");
            http_st = 403u;
            goto cleanup;
        }
        rail_cl_set_emergency_evac(srv->cfg.contactless, evac_val);
    }

    /* Decode optional caller-provided X-Rail-Gate-Sig (mandatory when !dev_mode && !trusted_mtls_edge!) */
    if (req->hdr_gate_sig.len > 0u) {
        size_t dl = 0u;
        if (req->hdr_gate_sig.len != 64u ||
            rail_hex_decode(req->hdr_gate_sig.ptr, req->hdr_gate_sig.len,
                            caller_sig, sizeof(caller_sig), &dl) != RAIL_OK || dl != 32u) {
            (void)rail_http_json_error(body, "INVALID_SIG", "Malformed X-Rail-Gate-Sig (need 64 hex chars)");
            http_st = 403u;
            goto cleanup;
        }
        has_caller_sig = true;
    } else if (!srv->cfg.dev_mode && !trusted_mtls_edge) {
        (void)rail_http_json_error(body, "SIGNATURE_REQUIRED",
                                   "X-Rail-Gate-Sig required in production mode");
        http_st = 403u;
        goto cleanup;
    }

    /* Branch A: ITSO RFID Smartcard Gate Tap */
    if (strcmp(media_s, "itso") == 0 || strcmp(media_s, "ITSO_RFID") == 0) {
        rail_cl_itso_tap_req_t ireq;
        rail_cl_itso_tap_res_t ires;
        int64_t                v_i = 0;
        rail_err_t             err = RAIL_OK;

        memset(&ireq, 0, sizeof(ireq));
        memset(&ires, 0, sizeof(ires));
        rail_web__copy_cstr(ireq.isrn, sizeof(ireq.isrn), "633597012345678900");
        rail_web__copy_cstr(ireq.station_crs, sizeof(ireq.station_crs), stn_s);
        rail_web__copy_cstr(ireq.gate_id, sizeof(ireq.gate_id), gate_s);
        ireq.ipe_type          = RAIL_ITSO_IPE_TYP23;
        ireq.direction         = (strcmp(dir_s, "EXIT") == 0) ? RAIL_CL_DIR_EXIT : RAIL_CL_DIR_ENTRY;
        ireq.is_prm_wide_aisle = is_prm;
        ireq.reader_utc_ms     = now_ms;

        if (js && jl > 0u) {
            (void)rail_json_find_str(js, jl, "isrn", ireq.isrn, sizeof(ireq.isrn), NULL);
            if (rail_json_find_i64(js, jl, "tap_id", &v_i) && v_i > 0) ireq.tap_id = (uint64_t)v_i;
            if (rail_json_find_i64(js, jl, "ipe_type", &v_i) && v_i >= 0 && v_i <= 255) {
                ireq.ipe_type = (rail_cl_itso_ipe_t)v_i;
            }
            if (rail_json_find_i64(js, jl, "reader_utc_ms", &v_i)) {
                if (v_i <= 0 || !rail_web__valid_gate_utc_ms((uint64_t)v_i)) {
                    (void)rail_http_json_error(body, "INVALID_TIMESTAMP",
                                               "reader_utc_ms must be in [2020..2100] UTC");
                    http_st = 400u;
                    goto cleanup;
                }
                ireq.reader_utc_ms = (uint64_t)v_i;
            }
        }
        if (ireq.tap_id == 0u && !has_caller_sig) {
            ireq.tap_id = atomic_fetch_add_explicit(&srv->next_tap_id, 1u, memory_order_relaxed);
        }
        if (has_caller_sig) {
            memcpy(ireq.isam_mac, caller_sig, 32u);
        } else {
            err = rail_cl_itso_sign_tap(srv->cfg.contactless->gate_hmac_key, &ireq, ireq.isam_mac);
        }
        if (err == RAIL_OK) {
            err = rail_cl_itso_fulfill_on_tap(srv->cfg.contactless, &ireq, &ires);
        }
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "ITSO RFID gate tap error");
            http_st = (err == RAIL_ERR_TAMPERED || err == RAIL_ERR_AUTH) ? 403u : 400u;
            goto cleanup;
        }
        (void)rail_buf_printf(
            body,
            "{\"media\":\"ITSO_RFID\",\"accepted\":%s,\"barrier_open\":%s,"
            "\"action_fulfilled\":%s,\"uk_reject_code\":%u,\"dwell_ms\":%u,"
            "\"itso_msg_type\":\"0x%04X\",\"display_msg\":",
            ires.accepted ? "true" : "false", ires.accepted ? "true" : "false",
            ires.action_fulfilled ? "true" : "false", (unsigned)ires.uk_reject_code,
            (unsigned)ires.dwell_ms, (unsigned)ires.itso_msg_type);
        (void)rail_http_json_str(body, ires.display_msg);
        (void)rail_buf_put_char(body, '}');
        http_st = 200u;
        goto cleanup;
    }

    /* Branch B: RSPS3001 Aztec 2D Barcode or Legacy CCST Magstripe Gate Scan */
    if (strcmp(media_s, "aztec") == 0 || strcmp(media_s, "RSP_AZTEC") == 0 ||
        strcmp(media_s, "ccst") == 0 || strcmp(media_s, "CCST_MAGSTRIPE") == 0) {
        rail_cl_barcode_scan_req_t breq;
        rail_cl_barcode_scan_res_t bres;
        char                       stage_s[20];
        int64_t                    v_i = 0;
        bool                       has_vf = false, has_vu = false, has_sc = false;
        rail_err_t                 err = RAIL_OK;

        memset(&breq, 0, sizeof(breq));
        memset(&bres, 0, sizeof(bres));
        breq.media = (media_s[0] == 'c' || media_s[0] == 'C')
                         ? RAIL_MEDIA_CCST_MAGSTRIPE : RAIL_MEDIA_RSP_AZTEC;
        rail_web__copy_cstr(breq.utn, sizeof(breq.utn), "GR000000001");
        rail_web__copy_cstr(breq.origin_crs, sizeof(breq.origin_crs), "KGX");
        rail_web__copy_cstr(breq.dest_crs, sizeof(breq.dest_crs), "EDB");
        rail_web__copy_cstr(breq.toc_code, sizeof(breq.toc_code), "GR");
        rail_web__copy_cstr(stage_s, sizeof(stage_s), dir_s);

        if (js && jl > 0u) {
            (void)rail_json_find_str(js, jl, "utn", breq.utn, sizeof(breq.utn), NULL);
            (void)rail_json_find_str(js, jl, "origin_crs", breq.origin_crs, sizeof(breq.origin_crs), NULL);
            (void)rail_json_find_str(js, jl, "dest_crs", breq.dest_crs, sizeof(breq.dest_crs), NULL);
            (void)rail_json_find_str(js, jl, "toc_code", breq.toc_code, sizeof(breq.toc_code), NULL);
            (void)rail_json_find_str(js, jl, "stage", stage_s, sizeof(stage_s), NULL);
            (void)rail_json_find_bool(js, jl, "is_return", &breq.is_return);
            if (rail_json_find_i64(js, jl, "valid_from_utc_ms", &v_i)) {
                if (v_i <= 0 || !rail_web__valid_gate_utc_ms((uint64_t)v_i)) {
                    (void)rail_http_json_error(body, "INVALID_TIMESTAMP", "valid_from_utc_ms out of range");
                    http_st = 400u; goto cleanup;
                }
                breq.valid_from_utc_ms = (uint64_t)v_i; has_vf = true;
            }
            if (rail_json_find_i64(js, jl, "valid_until_utc_ms", &v_i)) {
                if (v_i <= 0 || !rail_web__valid_gate_utc_ms((uint64_t)v_i)) {
                    (void)rail_http_json_error(body, "INVALID_TIMESTAMP", "valid_until_utc_ms out of range");
                    http_st = 400u; goto cleanup;
                }
                breq.valid_until_utc_ms = (uint64_t)v_i; has_vu = true;
            }
            if (rail_json_find_i64(js, jl, "scan_utc_ms", &v_i)) {
                if (v_i <= 0 || !rail_web__valid_gate_utc_ms((uint64_t)v_i)) {
                    (void)rail_http_json_error(body, "INVALID_TIMESTAMP", "scan_utc_ms out of range");
                    http_st = 400u; goto cleanup;
                }
                breq.scan_utc_ms = (uint64_t)v_i; has_sc = true;
            }
        }
        /* NEVER overwrite caller-signed fields when X-Rail-Gate-Sig was supplied! */
        if (!has_caller_sig) {
            rail_store_booking_t bk;
            if (rail_store_ticket_get_by_utn(srv->cfg.store, breq.utn, &bk) == RAIL_OK) {
                rail_web__copy_cstr(breq.origin_crs, sizeof(breq.origin_crs), bk.origin_crs);
                rail_web__copy_cstr(breq.dest_crs, sizeof(breq.dest_crs), bk.dest_crs);
                rail_web__copy_cstr(breq.toc_code, sizeof(breq.toc_code), bk.toc_primary);
                breq.is_return = (bk.is_return != 0u);
            }
            if (!has_vf) breq.valid_from_utc_ms  = rail_web__sat_sub_u64(now_ms, UINT64_C(3600000));
            if (!has_vu) breq.valid_until_utc_ms = rail_web__sat_add_u64(now_ms, UINT64_C(86400000));
            if (!has_sc) breq.scan_utc_ms        = now_ms;
        } else if (!has_sc) {
            breq.scan_utc_ms = now_ms;
        }
        rail_web__copy_cstr(breq.station_crs, sizeof(breq.station_crs), stn_s);
        rail_web__copy_cstr(breq.gate_id, sizeof(breq.gate_id), gate_s);
        breq.is_disabled_railcard = is_prm;
        if (strcmp(stage_s, "EXIT") == 0) breq.stage = RAIL_SCAN_EXIT;
        else if (strcmp(stage_s, "RPI") == 0 || strcmp(stage_s, "ON_TRAIN_RPI") == 0) {
            breq.stage = RAIL_SCAN_ON_TRAIN_RPI;
        } else {
            breq.stage = RAIL_SCAN_ENTRY;
        }
        if (has_caller_sig) {
            memcpy(breq.payload_sig, caller_sig, 32u);
        } else {
            err = rail_cl_barcode_sign(srv->cfg.contactless->gate_hmac_key, &breq, breq.payload_sig);
        }
        if (err == RAIL_OK) {
            err = rail_cl_barcode_gate_scan(srv->cfg.contactless, &breq, &bres);
        }
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Barcode scan error");
            http_st = (err == RAIL_ERR_TAMPERED || err == RAIL_ERR_AUTH) ? 403u : 400u;
            goto cleanup;
        }
        (void)rail_buf_printf(body, "{\"media\":\"%s\",\"utn\":", rail_gate_media_str(breq.media));
        (void)rail_http_json_str(body, breq.utn);
        (void)rail_buf_printf(
            body,
            ",\"accepted\":%s,\"barrier_open\":%s,"
            "\"refund_blocked\":%s,\"uk_reject_code\":%u,\"dwell_ms\":%u,"
            "\"scan_count\":%u,\"leg_phase\":%u,\"display_msg\":",
            bres.accepted ? "true" : "false", bres.accepted ? "true" : "false",
            bres.refund_blocked ? "true" : "false", (unsigned)bres.uk_reject_code,
            (unsigned)bres.dwell_ms, (unsigned)bres.scan_count, (unsigned)bres.leg_phase);
        (void)rail_http_json_str(body, bres.display_msg);
        (void)rail_buf_put_char(body, '}');
        http_st = 200u;
        goto cleanup;
    }

    /* Branch C: cEMV / Apple Pay ECP / Google Pay Contactless Barrier Tap */
    {
        rail_cl_tap_req_t treq;
        rail_cl_tap_res_t tres;
        char              dpan_s[72];
        bool              hotlist_add = false;
        bool              has_tap_id = false, has_seq = false, has_atc = false;
        bool              has_cid = false, has_kepoch = false;
        int64_t           v_i = 0;
        rail_err_t        err = RAIL_OK;

        memset(&treq, 0, sizeof(treq));
        memset(&tres, 0, sizeof(tres));
        dpan_s[0] = '\0';

        rail_web__copy_cstr(treq.station_crs, sizeof(treq.station_crs), stn_s);
        rail_web__copy_cstr(treq.gate_id, sizeof(treq.gate_id), gate_s);
        treq.reader_utc_ms = now_ms;

        if (js && jl > 0u) {
            if (rail_json_find_i64(js, jl, "reader_utc_ms", &v_i)) {
                if (v_i <= 0 || !rail_web__valid_gate_utc_ms((uint64_t)v_i)) {
                    (void)rail_http_json_error(body, "INVALID_TIMESTAMP",
                                               "reader_utc_ms must be in [2020..2100] UTC");
                    http_st = 400u;
                    goto cleanup;
                }
                treq.reader_utc_ms = (uint64_t)v_i;
            }
            if (rail_json_find_i64(js, jl, "tap_id", &v_i) && v_i > 0) {
                treq.tap_id = (uint64_t)v_i; has_tap_id = true;
            }
            if (rail_json_find_i64(js, jl, "offline_seq", &v_i) && v_i >= 0) {
                treq.offline_seq = (uint64_t)v_i; has_seq = true;
            }
            if (rail_json_find_i64(js, jl, "emv_atc", &v_i) && v_i >= 0 && v_i <= 65535) {
                treq.emv_atc = (uint16_t)v_i; has_atc = true;
            }
            if (rail_json_find_i64(js, jl, "emv_cid", &v_i) && v_i >= 0 && v_i <= 255) {
                treq.emv_cid = (uint8_t)v_i; has_cid = true;
            }
            if (rail_json_find_i64(js, jl, "key_epoch", &v_i) && v_i >= 0 && v_i <= 65535) {
                treq.key_epoch = (uint16_t)v_i; has_kepoch = true;
            }
        }
        /* Only auto-fill signed fields when no caller signature was supplied! */
        if (!has_caller_sig) {
            if (!has_tap_id) treq.tap_id = atomic_fetch_add_explicit(&srv->next_tap_id, 1u, memory_order_relaxed);
            if (!has_seq)    treq.offline_seq = treq.tap_id;
            if (!has_cid)    treq.emv_cid     = 0x80u;
            if (!has_atc)    treq.emv_atc     = (uint16_t)(treq.tap_id & 0xFFFFu);
            if (!has_kepoch) treq.key_epoch   = 1u;
        } else {
            if (!has_cid)    treq.emv_cid   = 0x80u;
            if (!has_kepoch) treq.key_epoch = 1u;
        }

        err = rail_web__resolve_par_hash(srv, js, jl, treq.par_hash);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, "INVALID_PAR", "Invalid EMV PAR or par_hash");
            http_st = 400u;
            goto cleanup;
        }
        if (js && jl > 0u && rail_json_find_str(js, jl, "dpan_tag", dpan_s, sizeof(dpan_s), NULL) && dpan_s[0] != '\0') {
            if (rail_hmac_sha256(srv->cfg.kek_ring->par_hmac_key, 32u, dpan_s, strlen(dpan_s), treq.dpan_hash) == RAIL_OK) {
                treq.has_dpan_hash = true;
            }
        }
        rail_secure_zero(dpan_s, sizeof(dpan_s));
        if (js && jl > 0u) (void)rail_json_find_bool(js, jl, "simulate_hotlist", &hotlist_add);
        if (hotlist_add) {
            if (!srv->cfg.dev_mode) {
                (void)rail_http_json_error(body, "FORBIDDEN", "simulate_hotlist requires dev_mode");
                http_st = 403u;
                goto cleanup;
            }
            rail_err_t herr = rail_cl_hotlist_upsert(
                &srv->cfg.contactless->hotlist, treq.par_hash,
                RAIL_CL_HL_UNPAID_DEBT, 890, RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS,
                1u, now_ms, NULL);
            if (herr != RAIL_OK) {
                (void)rail_http_json_error(body, rail_err_str(herr), "Hotlist upsert failed");
                http_st = 500u;
                goto cleanup;
            }
        }

        if (strcmp(media_s, "apple_pay") == 0 || strcmp(media_s, "APPLE_PAY_ECP") == 0) {
            treq.media = RAIL_MEDIA_APPLE_PAY_ECP;
        } else if (strcmp(media_s, "google_pay") == 0 || strcmp(media_s, "GOOGLE_PAY") == 0) {
            treq.media = RAIL_MEDIA_GOOGLE_PAY;
        } else {
            treq.media = RAIL_MEDIA_CEMV_PHYSICAL;
        }
        treq.is_prm_wide_aisle = is_prm;
        treq.scheme            = RAIL_CL_SCHEME_VISA;
        if (strcmp(dir_s, "EXIT") == 0 || strcmp(dir_s, "OUT") == 0) treq.direction = RAIL_CL_DIR_EXIT;
        else if (strcmp(dir_s, "PINK") == 0 || strcmp(dir_s, "PINK_VALIDATOR") == 0) {
            treq.direction = RAIL_CL_DIR_PINK_VALIDATOR;
        } else {
            treq.direction = RAIL_CL_DIR_ENTRY;
        }
        if (strcmp(oda_s, "FAILED") == 0) treq.oda_status = RAIL_CL_ODA_FAILED;
        else if (strcmp(oda_s, "CDA") == 0) treq.oda_status = RAIL_CL_ODA_CDA_OK;
        else treq.oda_status = RAIL_CL_ODA_FDDA_OK;

        if (has_caller_sig) {
            memcpy(treq.device_sig, caller_sig, 32u);
        } else {
            err = rail_cl_sign_tap(srv->cfg.contactless->gate_hmac_key, &treq, treq.device_sig);
        }
        if (err == RAIL_OK) {
            err = rail_cl_process_tap(srv->cfg.contactless, &treq, &tres);
        }
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Contactless tap processing failed");
            http_st = (err == RAIL_ERR_TAMPERED || err == RAIL_ERR_AUTH) ? 403u : 400u;
            goto cleanup;
        }
        {
            char par_hex[65];
            par_hex[0] = '\0';
            if (srv->cfg.dev_mode) {
                (void)rail_hex_encode(treq.par_hash, 32u, par_hex, sizeof(par_hex));
            }
            (void)rail_buf_printf(
                body,
                "{\"media\":\"%s\",\"decision\":\"%s\",\"barrier_code\":\"%s\","
                "\"uk_reject_code\":%u,\"barrier_open\":%s,\"dwell_ms\":%u,"
                "\"osi_stitched\":%s,\"pink_route_applied\":%s,"
                "\"cross_device_mismatch\":%s,\"emergency_open_override\":%s,"
                "\"transit_day\":%u,\"hotlist_version\":%llu,\"par_hash\":\"%s\","
                "\"tentative_leg_fare_p\":%lld,\"daily_spend_p\":%lld,\"daily_cap_p\":%lld,"
                "\"weekly_spend_p\":%lld,\"weekly_cap_p\":%lld,\"outstanding_debt_p\":%lld,"
                "\"display_msg\":",
                rail_gate_media_str(treq.media),
                rail_cl_decision_str(tres.decision),
                rail_cl_barrier_str(tres.barrier_code),
                (unsigned)tres.uk_reject_code,
                tres.barrier_open ? "true" : "false",
                (unsigned)tres.dwell_ms,
                tres.osi_stitched ? "true" : "false",
                tres.pink_route_applied ? "true" : "false",
                tres.cross_device_mismatch ? "true" : "false",
                tres.emergency_open_override ? "true" : "false",
                (unsigned)tres.transit_day,
                (unsigned long long)tres.hotlist_version,
                par_hex,
                (long long)tres.tentative_leg_fare_p,
                (long long)tres.daily_spend_p,
                (long long)tres.daily_cap_p,
                (long long)tres.weekly_spend_p,
                (long long)tres.weekly_cap_p,
                (long long)tres.outstanding_debt_p);
            (void)rail_http_json_str(body, tres.display_msg);
            (void)rail_buf_put_char(body, '}');
        }
        (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_TAP, now_ms,
                                 treq.tap_id, (int64_t)tres.uk_reject_code,
                                 tres.barrier_open ? 1 : 0, 200, treq.station_crs);
        http_st = 200u;
    }

cleanup:
    rail_secure_zero(caller_sig, sizeof(caller_sig));
    return http_st;
}

static uint16_t rail_web__api_cl_hotlist(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         rail_buf_t *body)
{
    char       sv_s[24];
    uint64_t   since_v = 0u;
    int64_t    sv_i = 0;
    rail_err_t err;

    sv_s[0] = '\0';
    if (rail_http_query_get(req->query, "since_version", sv_s, sizeof(sv_s))) {
        (void)rail_http_parse_u64_strict(rail_str_from_cstr(sv_s), &since_v);
    } else if (req->body && req->body_len > 0u &&
               rail_json_find_i64((const char *)req->body, req->body_len, "since_version", &sv_i) &&
               sv_i >= 0) {
        since_v = (uint64_t)sv_i;
    }
    err = rail_cl_hotlist_delta_json(&srv->cfg.contactless->hotlist, since_v,
                                     srv->cfg.contactless->hotlist_sig_key,
                                     srv->cfg.contactless->hotlist_key_id,
                                     rail_unix_ms_now(), body);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Hotlist delta export failed");
        return 500u;
    }
    return 200u;
}

static uint16_t rail_web__api_cl_batch(rail_web_server_t *srv,
                                       const rail_http_req_t *req,
                                       bool trusted_mtls_edge,
                                       rail_arena_t *arena,
                                       rail_buf_t *body)
{
    const char         *js = (const char *)req->body;
    size_t              jl = req->body_len;
    uint64_t            now_ms = rail_unix_ms_now();
    rail_cl_tap_req_t  *taps;
    rail_cl_batch_res_t bres;
    uint8_t             par_hash[32];
    char                stn_in[8], stn_out[8];
    rail_err_t          err;

    /* Production & explicit-sig gate: verify real 64-hex HMAC-SHA256 over raw batch body! */
    if ((!srv->cfg.dev_mode && !trusted_mtls_edge) || req->hdr_gate_sig.len > 0u) {
        uint8_t caller_sig[32], exp_sig[32];
        size_t  dl = 0u;
        bool    sig_ok = false;

        memset(caller_sig, 0, sizeof(caller_sig));
        memset(exp_sig, 0, sizeof(exp_sig));
        if (req->hdr_gate_sig.len == 64u &&
            rail_hex_decode(req->hdr_gate_sig.ptr, 64u, caller_sig, 32u, &dl) == RAIL_OK &&
            dl == 32u &&
            rail_hmac_sha256(srv->cfg.contactless->gate_hmac_key, 32u,
                             req->body ? req->body : (const uint8_t *)"",
                             req->body_len, exp_sig) == RAIL_OK) {
            sig_ok = rail_ct_equal(caller_sig, exp_sig, 32u);
        }
        rail_secure_zero(caller_sig, sizeof(caller_sig));
        rail_secure_zero(exp_sig, sizeof(exp_sig));
        if (!sig_ok) {
            (void)rail_http_json_error(body, "INVALID_SIG",
                                       "Valid 64-hex HMAC-SHA256 X-Rail-Gate-Sig over raw body required");
            return 403u;
        }
    }
    taps = RAIL_ARENA_PUSH_ARRAY(arena, rail_cl_tap_req_t, 2u);
    if (!taps) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    rail_web__copy_cstr(stn_in, sizeof(stn_in), "PAD");
    rail_web__copy_cstr(stn_out, sizeof(stn_out), "RDG");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "entry_crs", stn_in, sizeof(stn_in), NULL);
        (void)rail_json_find_str(js, jl, "exit_crs", stn_out, sizeof(stn_out), NULL);
    }
    if (rail_web__resolve_par_hash(srv, js, jl, par_hash) != RAIL_OK) {
        (void)rail_http_json_error(body, "INVALID_PAR", "Invalid PAR");
        return 400u;
    }
    /* Synthesize chronological offline store-and-forward pair (queued during WAN drop) */
    for (size_t i = 0u; i < 2u; ++i) {
        taps[i].tap_id           = atomic_fetch_add_explicit(&srv->next_tap_id, 1u, memory_order_relaxed);
        rail_web__copy_cstr(taps[i].station_crs, sizeof(taps[i].station_crs), (i == 0u) ? stn_in : stn_out);
        rail_web__copy_cstr(taps[i].gate_id, sizeof(taps[i].gate_id), "SCU-OFFLINE-01");
        taps[i].reader_utc_ms    = rail_web__sat_sub_u64(
            now_ms, (i == 0u) ? UINT64_C(1800000) : UINT64_C(600000));
        taps[i].offline_seq      = taps[i].tap_id;
        memcpy(taps[i].par_hash, par_hash, 32u);
        taps[i].direction        = (i == 0u) ? RAIL_CL_DIR_ENTRY : RAIL_CL_DIR_EXIT;
        taps[i].scheme           = RAIL_CL_SCHEME_VISA;
        taps[i].oda_status       = RAIL_CL_ODA_FDDA_OK;
        taps[i].emv_cid          = 0x80u;
        taps[i].offline_degraded = true;
        err = rail_cl_sign_tap(srv->cfg.contactless->gate_hmac_key, &taps[i], taps[i].device_sig);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Batch tap signing failed");
            return 500u;
        }
    }
    memset(&bres, 0, sizeof(bres));
    err = rail_cl_ingest_batch(srv->cfg.contactless, taps, 2u, arena, &bres);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Batch ingest failed");
        return 400u;
    }
    (void)rail_buf_printf(
        body,
        "{\"accepted\":%u,\"duplicates\":%u,\"rejected\":%u,"
        "\"retro_recalc\":%u,\"hotlist_version\":%llu,\"hotlist_sync_required\":%s}",
        (unsigned)bres.accepted_count, (unsigned)bres.duplicate_count,
        (unsigned)bres.rejected_count, (unsigned)bres.retro_recalc_count,
        (unsigned long long)bres.latest_hotlist_version,
        bres.hotlist_sync_required ? "true" : "false");
    return 200u;
}

static uint16_t rail_web__api_cl_eod_settle(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            bool is_tls,
                                            bool trusted_mtls_edge,
                                            rail_buf_t *body)
{
    const char          *js = (const char *)req->body;
    size_t               jl = req->body_len;
    uint64_t             now_ms = rail_unix_ms_now();
    int64_t              day_in = 0;
    uint32_t             tday = rail_cl_uk_transit_day(now_ms, NULL);
    rail_cl_eod_report_t rep;
    rail_err_t           err;

    if (rail_web__deny_if_gov_readonly(srv, req, is_tls, body)) return 403u;
    if (!srv->cfg.dev_mode && !trusted_mtls_edge) {
        rail_op_principal_t op_p;
        uint16_t            ast = rail_web__require_op_csrf(srv, req, is_tls, false, &op_p, body);
        if (ast != 200u) return ast;
    }
    if (js && jl > 0u && rail_json_find_i64(js, jl, "transit_day", &day_in)) {
        if (day_in < 20200101 || day_in > 20991231) {
            (void)rail_http_json_error(body, "INVALID_DATE", "transit_day must be in [20200101..20991231]");
            return 400u;
        }
        tday = (uint32_t)day_in;
    }
    memset(&rep, 0, sizeof(rep));
    err = rail_cl_run_eod_settle(srv->cfg.contactless, tday, NULL,
                                 rail_web__cl_eod_capture_cb, srv, now_ms, &rep);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "EOD settlement error");
        return 500u;
    }
    (void)rail_buf_printf(
        body,
        "{\"transit_day\":%u,\"cards_settled\":%u,\"journeys_stitched\":%u,"
        "\"osi_stitches\":%u,\"incomplete_journeys\":%u,\"captures_succeeded\":%u,"
        "\"captures_soft_declined\":%u,\"captures_hard_declined\":%u,"
        "\"attributions_persisted\":%u,\"total_raw_fare_p\":%lld,"
        "\"daily_cap_savings_p\":%lld,\"weekly_cap_savings_p\":%lld,"
        "\"total_captured_p\":%lld,\"total_hotlisted_debt_p\":%lld}",
        (unsigned)rep.transit_day, (unsigned)rep.cards_settled,
        (unsigned)rep.journeys_stitched, (unsigned)rep.osi_stitches,
        (unsigned)rep.incomplete_journeys, (unsigned)rep.captures_succeeded,
        (unsigned)rep.captures_soft_declined, (unsigned)rep.captures_hard_declined,
        (unsigned)rep.attributions_persisted, (long long)rep.total_raw_fare_p,
        (long long)rep.total_daily_cap_savings_p, (long long)rep.total_weekly_cap_savings_p,
        (long long)rep.total_captured_p, (long long)rep.total_hotlisted_debt_p);
    return 200u;
}

static uint16_t rail_web__api_cl_dispute(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         bool is_tls,
                                         rail_buf_t *body)
{
    const char  *js = (const char *)req->body;
    size_t       jl = req->body_len;
    uint8_t      par_hash[32];
    int64_t      day_i = 0, jid_i = 1;
    char         crs[8];
    bool         miss_exit = true;
    rail_money_t refund_p = 0;
    uint64_t     now_ms = rail_unix_ms_now();
    uint32_t     tday = rail_cl_uk_transit_day(now_ms, NULL);
    rail_err_t   err;

    if (rail_web__deny_if_gov_readonly(srv, req, is_tls, body)) return 403u;
    if (!srv->cfg.dev_mode) {
        rail_op_principal_t op_p;
        uint16_t            ast = rail_web__require_op_csrf(srv, req, is_tls, false, &op_p, body);
        if (ast != 200u) return ast;
    }
    rail_web__copy_cstr(crs, sizeof(crs), "RDG");
    if (rail_web__resolve_par_hash(srv, js, jl, par_hash) != RAIL_OK) {
        (void)rail_http_json_error(body, "INVALID_PAR", "Invalid PAR");
        return 400u;
    }
    if (js && jl > 0u) {
        if (rail_json_find_i64(js, jl, "transit_day", &day_i)) {
            if (day_i < 20200101 || day_i > 20991231) {
                (void)rail_http_json_error(body, "INVALID_DATE", "transit_day out of range");
                return 400u;
            }
            tday = (uint32_t)day_i;
        }
        if (rail_json_find_i64(js, jl, "journey_id", &jid_i) && jid_i <= 0) {
            (void)rail_http_json_error(body, "INVALID_JOURNEY_ID", "journey_id must be positive");
            return 400u;
        }
        (void)rail_json_find_str(js, jl, "supplied_crs", crs, sizeof(crs), NULL);
        (void)rail_json_find_bool(js, jl, "is_missing_exit", &miss_exit);
    }
    err = rail_cl_submit_dispute(srv->cfg.contactless, par_hash, tday,
                                 (uint64_t)jid_i, crs, miss_exit, now_ms, &refund_p);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Dispute resolution rejected");
        return 400u;
    }
    (void)rail_buf_printf(body, "{\"resolved\":true,\"refund_p\":%lld,\"supplied_crs\":",
                          (long long)refund_p);
    (void)rail_http_json_str(body, crs);
    (void)rail_buf_put_char(body, '}');
    return 200u;
}

static uint16_t rail_web__api_cl_debt_clear(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            bool is_tls,
                                            rail_buf_t *body)
{
    const char  *js = (const char *)req->body;
    size_t       jl = req->body_len;
    uint8_t      par_hash[32];
    rail_money_t cleared_p = 0;
    rail_err_t   err;

    if (rail_web__deny_if_gov_readonly(srv, req, is_tls, body)) return 403u;
    if (!srv->cfg.dev_mode) {
        rail_op_principal_t op_p;
        uint16_t            ast = rail_web__require_op_csrf(srv, req, is_tls, false, &op_p, body);
        if (ast != 200u) return ast;
    }
    if (rail_web__resolve_par_hash(srv, js, jl, par_hash) != RAIL_OK) {
        (void)rail_http_json_error(body, "INVALID_PAR", "Invalid PAR");
        return 400u;
    }
    err = rail_cl_clear_debt(srv->cfg.contactless, par_hash,
                             rail_web__cl_eod_capture_cb, srv, rail_unix_ms_now(), &cleared_p);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Debt clearance failed or no debt found");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 400u;
    }
    (void)rail_buf_printf(body, "{\"cleared\":true,\"cleared_p\":%lld}", (long long)cleared_p);
    return 200u;
}

static uint16_t rail_web__api_tvm_tod_collect(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              rail_buf_t *body)
{
    const char           *js = (const char *)req->body;
    size_t                jl = req->body_len;
    rail_cl_tvm_tod_req_t treq;
    rail_cl_tvm_tod_res_t tres;
    bool                  has_card_param = false;
    rail_err_t            err;

    memset(&treq, 0, sizeof(treq));
    memset(&tres, 0, sizeof(tres));
    rail_web__copy_cstr(treq.station_crs, sizeof(treq.station_crs), "KGX");
    rail_web__copy_cstr(treq.tvm_machine_id, sizeof(treq.tvm_machine_id), "CUBIC-KGX-TVM01");
    treq.tis_window_no  = 401u;
    treq.collect_utc_ms = rail_unix_ms_now();

    if (js && jl > 0u) {
        char tmp_p[72];
        (void)rail_json_find_str(js, jl, "ctr", treq.ctr, sizeof(treq.ctr), NULL);
        (void)rail_json_find_str(js, jl, "station_crs", treq.station_crs, sizeof(treq.station_crs), NULL);
        (void)rail_json_find_str(js, jl, "tvm_machine_id", treq.tvm_machine_id, sizeof(treq.tvm_machine_id), NULL);
        if (rail_json_find_str(js, jl, "par_hash", tmp_p, sizeof(tmp_p), NULL) ||
            rail_json_find_str(js, jl, "par", tmp_p, sizeof(tmp_p), NULL)) {
            has_card_param = true;
        }
        rail_secure_zero(tmp_p, sizeof(tmp_p));
    }

    if (has_card_param) {
        if (rail_web__resolve_par_hash(srv, js, jl, treq.card_verify_hash) != RAIL_OK) {
            (void)rail_http_json_error(body, "INVALID_PAR", "Invalid card verification hash");
            return 400u;
        }
    } else if (srv->cfg.dev_mode) {
        /* Demo UI convenience ONLY in dev_mode=true; strictly disabled in production! */
        rail_mutex_lock(&srv->cfg.contactless->state_mu);
        for (size_t i = 0u; i < RAIL_CL_MAX_TOD_RECORDS; ++i) {
            if (srv->cfg.contactless->tod_records[i].occupied &&
                strcmp(srv->cfg.contactless->tod_records[i].ctr, treq.ctr) == 0) {
                memcpy(treq.card_verify_hash, srv->cfg.contactless->tod_records[i].card_verify_hash, 32u);
                break;
            }
        }
        rail_mutex_unlock(&srv->cfg.contactless->state_mu);
    } else {
        (void)rail_http_json_error(body, "CARD_VERIFY_REQUIRED",
                                   "Payment card par or par_hash required for TVM ToD collection");
        return 400u;
    }

    err = rail_cl_tvm_tod_collect(srv->cfg.contactless, &treq, &tres);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "TVM ToD collection error");
        return 400u;
    }
    (void)rail_buf_printf(
        body,
        "{\"collected\":%s,\"uk_reject_code\":%u,\"booking_id\":%llu,\"utn\":",
        tres.collected ? "true" : "false", (unsigned)tres.uk_reject_code,
        (unsigned long long)tres.booking_id);
    (void)rail_http_json_str(body, tres.utn);
    (void)rail_buf_printf(body, ",\"fare_pence\":%lld,\"lennon_record\":",
                          (long long)tres.fare_pence);
    (void)rail_http_json_str(body, tres.lennon_record);
    (void)rail_buf_put_cstr(body, ",\"display_msg\":");
    (void)rail_http_json_str(body, tres.display_msg);
    (void)rail_buf_put_char(body, '}');
    return 200u;
}

static uint16_t rail_web__api_tvm_itso_action(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              bool is_tls,
                                              rail_buf_t *body)
{
    const char            *js = (const char *)req->body;
    size_t                 jl = req->body_len;
    rail_cl_itso_action_t  act;
    int64_t                fare_i = 4500;
    uint64_t               now_ms = rail_unix_ms_now();
    rail_err_t             err;

    if (rail_web__deny_if_gov_readonly(srv, req, is_tls, body)) return 403u;
    if (!srv->cfg.dev_mode) {
        rail_op_principal_t op_p;
        uint16_t            ast = rail_web__require_op_csrf(srv, req, is_tls, false, &op_p, body);
        if (ast != 200u) return ast;
    }
    memset(&act, 0, sizeof(act));
    act.action_id          = atomic_fetch_add_explicit(&srv->next_action_id, 1u, memory_order_relaxed);
    rail_web__copy_cstr(act.isrn, sizeof(act.isrn), "633597012345678900");
    rail_web__copy_cstr(act.origin_crs, sizeof(act.origin_crs), "PAD");
    rail_web__copy_cstr(act.dest_crs, sizeof(act.dest_crs), "RDG");
    rail_web__copy_cstr(act.toc_code, sizeof(act.toc_code), "GW");
    act.ipe_type           = RAIL_ITSO_IPE_TYP23;
    act.valid_from_utc_ms  = rail_web__sat_sub_u64(now_ms, UINT64_C(60000));
    act.valid_until_utc_ms = rail_web__sat_add_u64(now_ms, UINT64_C(86400000));

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "isrn", act.isrn, sizeof(act.isrn), NULL);
        (void)rail_json_find_str(js, jl, "origin_crs", act.origin_crs, sizeof(act.origin_crs), NULL);
        (void)rail_json_find_str(js, jl, "dest_crs", act.dest_crs, sizeof(act.dest_crs), NULL);
        (void)rail_json_find_str(js, jl, "toc_code", act.toc_code, sizeof(act.toc_code), NULL);
        if (rail_json_find_i64(js, jl, "fare_pence", &fare_i) && fare_i <= 0) {
            (void)rail_http_json_error(body, "INVALID_FARE", "fare_pence must be positive");
            return 400u;
        }
    }
    act.fare_pence = (rail_money_t)fare_i;

    err = rail_cl_itso_queue_action(srv->cfg.contactless, &act);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "ITSO Action List queue failed");
        return (err == RAIL_ERR_CONFLICT) ? 409u : 400u;
    }
    (void)rail_buf_printf(body, "{\"queued\":true,\"action_id\":%llu,\"isrn\":",
                          (unsigned long long)act.action_id);
    (void)rail_http_json_str(body, act.isrn);
    (void)rail_buf_printf(body, ",\"ipe_type\":%u,\"origin_crs\":", (unsigned)act.ipe_type);
    (void)rail_http_json_str(body, act.origin_crs);
    (void)rail_buf_put_cstr(body, ",\"dest_crs\":");
    (void)rail_http_json_str(body, act.dest_crs);
    (void)rail_buf_printf(body, ",\"fare_pence\":%lld}", (long long)act.fare_pence);
    return 201u;
}

static uint16_t rail_web__api_gate_keys(rail_web_server_t *srv, rail_buf_t *body)
{
    uint64_t hl_ver = srv->cfg.contactless
                          ? rail_cl_hotlist_version(&srv->cfg.contactless->hotlist)
                          : 0u;
    (void)rail_buf_printf(
        body,
        "{\"hotlist_key_id\":%u,\"hotlist_version\":%llu,\"signature_alg\":\"HMAC-SHA256\","
        "\"spiffe_gate_prefix\":\"spiffe://rail.uk/cell/uk-lon-1/role/gate/\","
        "\"zero_rtt_writes\":\"DISABLED\","
        "\"uk_reject_codes\":{\"0\":\"Accept\",\"9\":\"Already Used\",\"11\":\"Expired\","
        "\"14\":\"Wrong Station\",\"21\":\"Passback\",\"35\":\"Hotlisted\","
        "\"42\":\"Crypto/ODA Fail\",\"68\":\"Cross-Device Warn\",\"71\":\"Card Clash\","
        "\"80\":\"Bank Refusal\",\"95\":\"Incomplete/Debt\",\"135\":\"Barcode Deny-List\"}}",
        (unsigned)srv->cfg.contactless->hotlist_key_id,
        (unsigned long long)hl_ver);
    return 200u;
}

static uint16_t rail_web__api_payments_status(rail_web_server_t *srv, rail_buf_t *body)
{
    rail_err_t err = rail_pay_status_json(srv->cfg.payments, RAIL_PAY_CH_ECOM_3DS2_GBP,
                                          rail_unix_ms_now(), body);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Payment status format error");
        return 500u;
    }
    return 200u;
}

static uint16_t rail_web__api_payments_failover(rail_web_server_t *srv,
                                                const rail_http_req_t *req,
                                                rail_buf_t *body)
{
    const char            *js = (const char *)req->body;
    size_t                 jl = req->body_len;
    char                   psp_s[24], fault_s[32];
    rail_psp_id_t          psp = RAIL_PSP_ADYEN;
    rail_psp_fault_mode_t  mode = RAIL_PSP_FAULT_NONE;
    bool                   force_open = false, has_force = false;

    if (!srv->cfg.dev_mode) {
        (void)rail_http_json_error(body, "FORBIDDEN", "PSP fault injection requires dev_mode");
        return 403u;
    }

    rail_web__copy_cstr(psp_s, sizeof(psp_s), "adyen");
    rail_web__copy_cstr(fault_s, sizeof(fault_s), "http_5xx");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "psp", psp_s, sizeof(psp_s), NULL);
        (void)rail_json_find_str(js, jl, "fault", fault_s, sizeof(fault_s), NULL);
        has_force = rail_json_find_bool(js, jl, "force_open", &force_open);
    }
    if (rail_http_str_ieq(rail_str_from_cstr(psp_s), "adyen"))         psp = RAIL_PSP_ADYEN;
    else if (rail_http_str_ieq(rail_str_from_cstr(psp_s), "worldpay")) psp = RAIL_PSP_WORLDPAY;
    else if (rail_http_str_ieq(rail_str_from_cstr(psp_s), "stripe"))   psp = RAIL_PSP_STRIPE;
    else if (rail_http_str_ieq(rail_str_from_cstr(psp_s), "checkout")) psp = RAIL_PSP_CHECKOUT;
    else {
        (void)rail_http_json_error(body, "INVALID_PSP", "Use adyen, worldpay, stripe, or checkout");
        return 400u;
    }

    if (rail_http_str_ieq(rail_str_from_cstr(fault_s), "none") ||
        rail_http_str_ieq(rail_str_from_cstr(fault_s), "restore")) {
        mode = RAIL_PSP_FAULT_NONE;
        if (!has_force) { force_open = false; has_force = true; }
    } else if (rail_http_str_ieq(rail_str_from_cstr(fault_s), "http_5xx") ||
               rail_http_str_ieq(rail_str_from_cstr(fault_s), "trip_open")) {
        mode = RAIL_PSP_FAULT_HTTP_5XX;
        if (!has_force && rail_http_str_ieq(rail_str_from_cstr(fault_s), "trip_open")) {
            force_open = true; has_force = true;
        }
    } else if (rail_http_str_ieq(rail_str_from_cstr(fault_s), "timeout") ||
               rail_http_str_ieq(rail_str_from_cstr(fault_s), "ambiguous_timeout")) {
        mode = RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT;
    } else if (rail_http_str_ieq(rail_str_from_cstr(fault_s), "soft_decline")) {
        mode = RAIL_PSP_FAULT_SOFT_DECLINE;
    } else if (rail_http_str_ieq(rail_str_from_cstr(fault_s), "hard_decline")) {
        mode = RAIL_PSP_FAULT_HARD_DECLINE;
    }

    if (rail_pay_set_psp_fault(srv->cfg.payments, psp, mode) != RAIL_OK) {
        (void)rail_http_json_error(body, "INVALID_PSP", "Failed to apply PSP fault mode");
        return 400u;
    }
    if (has_force && rail_pay_set_psp_force_open(srv->cfg.payments, psp, force_open) != RAIL_OK) {
        (void)rail_http_json_error(body, "INVALID_PSP", "Failed to toggle PSP force_open");
        return 400u;
    }
    return rail_web__api_payments_status(srv, body);
}

static uint16_t rail_web__api_settlement_tocs(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              bool is_tls,
                                              bool trusted_mtls_edge,
                                              rail_buf_t *body,
                                              char out_sha_hex[65])
{
    char            ccy_s[8];
    rail_currency_t ccy = RAIL_CCY_GBP;
    uint8_t         sha[32];
    uint32_t        tday = rail_cl_uk_transit_day(rail_unix_ms_now(), NULL);
    uint32_t        pday = rail_web__next_yyyymmdd(tday);
    rail_err_t      err;

    if (!srv->cfg.dev_mode && !trusted_mtls_edge) {
        rail_op_principal_t op_p;
        if (!rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &op_p)) {
            (void)rail_http_json_error(body, "UNAUTHORIZED",
                                       "Operator or Gov Oversight session required for RSP settlement");
            return 401u;
        }
    }

    ccy_s[0] = '\0';
    if (!rail_http_query_get(req->query, "currency", ccy_s, sizeof(ccy_s)) &&
        req->body && req->body_len > 0u) {
        (void)rail_json_find_str((const char *)req->body, req->body_len,
                                 "currency", ccy_s, sizeof(ccy_s), NULL);
    }
    if (ccy_s[0] != '\0' && rail_http_str_ieq(rail_str_from_cstr(ccy_s), "EUR")) {
        ccy = RAIL_CCY_EUR;
    }
    err = rail_pay_rsp_payout_manifest_json(srv->cfg.payments, tday, pday, ccy, body, sha);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "RSP manifest generation failed");
        return 500u;
    }
    if (out_sha_hex) (void)rail_hex_encode(sha, 32u, out_sha_hex, 65u);
    return 200u;
}

static uint16_t rail_web__api_cluster_status(rail_web_server_t *srv, rail_buf_t *body)
{
    if (!srv->cfg.cluster) {
        (void)rail_buf_put_cstr(body, "{\"mode\":\"standalone\",\"peers\":[]}");
        return 200u;
    }
    if (rail_mesh_status_json(srv->cfg.cluster, body) != RAIL_OK) {
        (void)rail_http_json_error(body, "NOMEM", "Cluster status buffer overflow");
        return 500u;
    }
    return 200u;
}

static uint16_t rail_web__api_cluster_node_state(rail_web_server_t *srv,
                                                 const rail_http_req_t *req,
                                                 rail_buf_t *body)
{
    const char       *js = (const char *)req->body;
    size_t            jl = req->body_len;
    int64_t           node_id_i = 0;
    bool              has_node_id = false;
    char              dc_s[16], st_s[16];
    rail_node_state_t st = RAIL_NODE_ALIVE;
    uint32_t          target_id = 0u;

    if (!srv->cfg.dev_mode) {
        (void)rail_http_json_error(body, "FORBIDDEN", "Cluster node-state mutation requires dev_mode");
        return 403u;
    }
    if (!srv->cfg.cluster) {
        (void)rail_http_json_error(body, "NO_CLUSTER", "No cluster mesh attached");
        return 400u;
    }
    dc_s[0] = st_s[0] = '\0';
    if (js && jl > 0u) {
        has_node_id = rail_json_find_i64(js, jl, "node_id", &node_id_i);
        (void)rail_json_find_str(js, jl, "dc", dc_s, sizeof(dc_s), NULL);
        (void)rail_json_find_str(js, jl, "state", st_s, sizeof(st_s), NULL);
    }
    if (has_node_id) {
        if (node_id_i < 1 || node_id_i > 1000000) {
            (void)rail_http_json_error(body, "INVALID_NODE", "node_id must be in [1..1000000]");
            return 400u;
        }
        target_id = (uint32_t)node_id_i;
    } else if (dc_s[0] != '\0') {
        for (uint8_t az = 0u; az < 8u; ++az) {
            if (rail_http_str_ieq(rail_str_from_cstr(dc_s), rail_mesh_uk_dc_code(az))) {
                target_id = 101u + (uint32_t)az;
                break;
            }
        }
    }
    if (rail_http_str_ieq(rail_str_from_cstr(st_s), "DEAD"))          st = RAIL_NODE_DEAD;
    else if (rail_http_str_ieq(rail_str_from_cstr(st_s), "DRAINING")) st = RAIL_NODE_DRAINING;
    else if (rail_http_str_ieq(rail_str_from_cstr(st_s), "SUSPECT"))  st = RAIL_NODE_SUSPECT;
    else                                                              st = RAIL_NODE_ALIVE;

    if (target_id == 0u ||
        rail_mesh_cluster_set_peer_state(srv->cfg.cluster, target_id, st, 0u) != RAIL_OK) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Unknown UK DC or node_id (101..108 / LON-E..NCL)");
        return 404u;
    }
    return rail_web__api_cluster_status(srv, body);
}

static bool rail_web__req_carries_op_cookie(const rail_http_req_t *req)
{
    if (!req || req->hdr_cookie.len == 0u) return false;
    return rail_http_cookie_has_nonempty(req->hdr_cookie, "__Host-rail_opsid") ||
           rail_http_cookie_has_nonempty(req->hdr_cookie, "rail_opsid") ||
           rail_http_cookie_has_nonempty(req->hdr_cookie, "__Host-rail_govsid") ||
           rail_http_cookie_has_nonempty(req->hdr_cookie, "rail_govsid");
}

static uint16_t rail_web__api_gdpr_create(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          rail_buf_t *body)
{
    const char               *js = (const char *)req->body;
    size_t                    jl = req->body_len;
    rail_store_subject_pii_t  pii;
    uint8_t                   sub_id[RAIL_COMP_UUID_LEN];
    char                      sub_hex[33];
    uint64_t                  now_ms = rail_unix_ms_now();
    bool                      mkt = false;
    uint32_t                  basis = RAIL_BASIS_CONTRACT | RAIL_BASIS_LEGAL_OBLIG;
    rail_err_t                err;

    memset(&pii, 0, sizeof(pii));
    rail_web__copy_cstr(pii.full_name, sizeof(pii.full_name), "Eleanor Passenger");
    rail_web__copy_cstr(pii.email, sizeof(pii.email), "eleanor@rail-demo.uk");
    rail_web__copy_cstr(pii.phone, sizeof(pii.phone), "+447700900456");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "name", pii.full_name, sizeof(pii.full_name), NULL);
        (void)rail_json_find_str(js, jl, "email", pii.email, sizeof(pii.email), NULL);
        (void)rail_json_find_str(js, jl, "phone", pii.phone, sizeof(pii.phone), NULL);
        (void)rail_json_find_bool(js, jl, "marketing_consent", &mkt);
    }
    if (mkt) basis |= RAIL_BASIS_CONSENT;
    if (rail_csprng(sub_id, sizeof(sub_id)) != RAIL_OK) {
        rail_secure_zero(&pii, sizeof(pii));
        (void)rail_http_json_error(body, "CRYPTO", "CSPRNG error");
        return 500u;
    }
    err = rail_store_subject_create(srv->cfg.store, srv->cfg.kek_ring, sub_id,
                                    RAIL_JURIS_UK, basis, &pii, now_ms);
    rail_secure_zero(&pii, sizeof(pii));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Subject create failed (PAN in PII rejected)");
        return 400u;
    }
    {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_SUBJECT_CREATED,
            RAIL_OK, "passenger_portal", 16u, sub_id, NULL, 0u, now_ms, NULL);
        (void)aerr;
    }
    (void)rail_hex_encode(sub_id, RAIL_COMP_UUID_LEN, sub_hex, sizeof(sub_hex));
    (void)rail_buf_printf(
        body,
        "{\"subject_id\":\"%s\",\"status\":\"ACTIVE\",\"dek_wrapped\":\"AES-256-GCM\","
        "\"jurisdiction\":\"UK\",\"tax_retention_years\":6}",
        sub_hex);
    return 201u;
}

static uint16_t rail_web__api_gdpr_export(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          bool trusted_mtls_edge,
                                          rail_buf_t *body)
{
    char       sub_hex[40];
    uint8_t    sub_id[RAIL_COMP_UUID_LEN];
    size_t     dl = 0u;
    uint64_t   now_ms = rail_unix_ms_now();
    rail_err_t err;

    if (rail_web__req_carries_op_cookie(req)) {
        (void)rail_http_json_error(body, "PRIVACY_FIREWALL",
                                   "Operator portal sessions are strictly barred from passenger PII");
        return 403u;
    }
    sub_hex[0] = '\0';
    (void)rail_http_query_get(req->query, "subject_id", sub_hex, sizeof(sub_hex));
    if (sub_hex[0] == '\0' && req->body && req->body_len > 0u) {
        (void)rail_json_find_str((const char *)req->body, req->body_len,
                                 "subject_id", sub_hex, sizeof(sub_hex), NULL);
    }
    if (sub_hex[0] == '\0' ||
        rail_hex_decode(sub_hex, strlen(sub_hex), sub_id, sizeof(sub_id), &dl) != RAIL_OK ||
        dl != RAIL_COMP_UUID_LEN) {
        (void)rail_http_json_error(body, "INVALID", "Provide ?subject_id=<32-hex-chars>");
        return 400u;
    }
    if (!srv->cfg.dev_mode && !trusted_mtls_edge) {
        uint8_t  auth_sub[RAIL_COMP_UUID_LEN];
        uint64_t aid = 0u;
        if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, auth_sub)) {
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            (void)rail_http_json_error(body, "UNAUTHORIZED",
                                       "Valid Mobile Bearer token required for GDPR export");
            return 401u;
        }
        if (!rail_ct_equal(auth_sub, sub_id, RAIL_COMP_UUID_LEN)) {
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            (void)rail_http_json_error(body, "SUBJECT_MISMATCH",
                                       "Bearer token does not match requested subject_id");
            return 403u;
        }
        rail_secure_zero(auth_sub, sizeof(auth_sub));
    }
    err = rail_store_subject_export_json(srv->cfg.store, srv->cfg.kek_ring, sub_id, body);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Subject export failed");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 500u;
    }
    {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_GDPR_EXPORT,
            RAIL_OK, "passenger_portal", 16u, sub_id, NULL, 0u,
            now_ms, NULL);
        (void)aerr;
    }
    return 200u;
}

static uint16_t rail_web__api_gdpr_erase(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         bool trusted_mtls_edge,
                                         rail_buf_t *body)
{
    const char                  *js = (const char *)req->body;
    size_t                       jl = req->body_len;
    char                         sub_hex[40], tomb_hex[65];
    uint8_t                      sub_id[RAIL_COMP_UUID_LEN];
    size_t                       dl = 0u;
    uint64_t                     now_ms = rail_unix_ms_now();
    rail_comp_audit_entry_t      aent;
    rail_comp_shred_tombstone_t  tomb;
    rail_store_subject_pii_t     probe_pii;
    rail_money_t                 deb = 0, cred = 0;
    uint64_t                     jcnt = 0u;
    bool                         lbal;
    rail_err_t                   err, dec_err, probe_err;

    if (rail_web__req_carries_op_cookie(req)) {
        (void)rail_http_json_error(body, "PRIVACY_FIREWALL",
                                   "Operator portal sessions are strictly barred from passenger PII");
        return 403u;
    }
    sub_hex[0] = '\0';
    if (js && jl > 0u) (void)rail_json_find_str(js, jl, "subject_id", sub_hex, sizeof(sub_hex), NULL);
    if (sub_hex[0] == '\0') (void)rail_http_query_get(req->query, "subject_id", sub_hex, sizeof(sub_hex));
    if (sub_hex[0] == '\0' ||
        rail_hex_decode(sub_hex, strlen(sub_hex), sub_id, sizeof(sub_id), &dl) != RAIL_OK ||
        dl != RAIL_COMP_UUID_LEN) {
        (void)rail_http_json_error(body, "INVALID", "Provide subject_id (32 hex chars)");
        return 400u;
    }
    if (!srv->cfg.dev_mode && !trusted_mtls_edge) {
        uint8_t  auth_sub[RAIL_COMP_UUID_LEN];
        uint64_t aid = 0u;
        if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, auth_sub)) {
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            (void)rail_http_json_error(body, "UNAUTHORIZED",
                                       "Valid Mobile Bearer token required for GDPR erasure");
            return 401u;
        }
        if (!rail_ct_equal(auth_sub, sub_id, RAIL_COMP_UUID_LEN)) {
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            (void)rail_http_json_error(body, "SUBJECT_MISMATCH",
                                       "Bearer token does not match requested subject_id");
            return 403u;
        }
        rail_secure_zero(auth_sub, sizeof(auth_sub));
    }

    /* Record the audit sequence used by the tombstone before erasing. */
    memset(&probe_pii, 0, sizeof(probe_pii));
    probe_err = rail_store_subject_load_decrypted(srv->cfg.store, srv->cfg.kek_ring, sub_id, NULL, &probe_pii);
    rail_secure_zero(&probe_pii, sizeof(probe_pii));
    if (probe_err == RAIL_ERR_NOT_FOUND) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Unknown subject_id");
        return 404u;
    }

    memset(&aent, 0, sizeof(aent));
    err = rail_store_audit_append(srv->cfg.store, srv->cfg.kek_ring,
                                  RAIL_AUDIT_GDPR_ERASE_SHRED, RAIL_OK,
                                  "passenger_portal", 16u, sub_id,
                                  NULL, 0u, now_ms, &aent);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Audit append failed before shred");
        return 500u;
    }

    memset(&tomb, 0, sizeof(tomb));
    err = rail_store_subject_crypto_shred(srv->cfg.store, srv->cfg.kek_ring, sub_id,
                                          now_ms, aent.seq, &tomb);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Crypto-shredding failed");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 500u;
    }
    /* Live cryptographic proof: decrypt now returns RAIL_ERR_SHREDDED while ledger balances */
    dec_err = rail_store_subject_load_decrypted(srv->cfg.store, srv->cfg.kek_ring, sub_id, NULL, &probe_pii);
    rail_secure_zero(&probe_pii, sizeof(probe_pii));
    lbal = (rail_store_ledger_verify_invariant(srv->cfg.store, &deb, &cred, &jcnt) == RAIL_OK);
    atomic_store_explicit(&srv->ledger_balanced_cache, lbal ? 1u : 0u, memory_order_release);
    atomic_store_explicit(&srv->ledger_journals_cache, jcnt, memory_order_release);
    (void)rail_hex_encode(tomb.tombstone_hmac, 32u, tomb_hex, sizeof(tomb_hex));

    (void)rail_buf_printf(
        body,
        "{\"subject_id\":\"%s\",\"erased\":true,\"pii_status\":\"%s\","
        "\"dek_destroyed\":true,\"audit_seq\":%llu,\"pitr_tombstone_hmac\":\"%s\","
        "\"ledger_retained_intact\":true,\"ledger_balanced\":%s,"
        "\"ledger_debits_p\":%lld,\"ledger_credits_p\":%lld}",
        sub_hex, rail_err_str(dec_err), (unsigned long long)aent.seq, tomb_hex,
        lbal ? "true" : "false", (long long)deb, (long long)cred);
    return 200u;
}

/* The website and mobile API must agree on which bookings can be claimed. */
static uint16_t rail_web__check_claim(const rail_store_booking_t *bk, uint64_t now_ms,
                                       rail_buf_t *body)
{
    if (bk->status != RAIL_BOOK_CONFIRMED || bk->net_fare_minor <= 0) {
        (void)rail_http_json_error(body, "TICKET_INACTIVE", "A confirmed paid ticket is required");
        return 400u;
    }
    if (bk->travel_utc_ms && now_ms > rail_web__sat_add_u64(bk->travel_utc_ms,
                                                            UINT64_C(28) * UINT64_C(86400000))) {
        (void)rail_http_json_error(body, "CLAIM_WINDOW_EXPIRED", "The 28-day claim window has closed");
        return 400u;
    }
    return 200u;
}

static rail_rights_regime_t rail_web__claim_scheme(const rail_store_booking_t *bk)
{
    const rail_uk_toc_t *toc = rail_uk_find_toc_by_code(bk->toc_primary);
    if (bk->currency == RAIL_CCY_EUR || (toc && toc->id == RAIL_TOC_EUROSTAR))
        return RAIL_REGIME_EU_2021_782;
    if (!toc) return RAIL_REGIME_UK_DR30;
    if (toc->delay_repay_min <= 15u) return RAIL_REGIME_UK_DR15;
    return toc->delay_repay_min <= 30u ? RAIL_REGIME_UK_DR30 : RAIL_REGIME_UK_DR60;
}

static uint16_t rail_web__api_delay_repay(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          bool is_tls,
                                          bool trusted_mtls_edge,
                                          rail_buf_t *body)
{
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    rail_pay_delay_repay_req_t  dreq;
    rail_pay_delay_repay_res_t  dres;
    rail_store_booking_t        bk;
    rail_store_service_timing_t tm;
    bool                        have_bk = false;
    int64_t                     bk_i = 0, price_i = 8300, delay_i = 62;
    char                        regime_s[24], kind_s[24], toc_s[8];
    const char                 *canon_regime = "UK_DR15";
    bool                        abandoned = false, preview = false;
    uint64_t                    now_ms = rail_unix_ms_now();
    rail_err_t                  err;

    if (rail_web__deny_if_gov_readonly(srv, req, is_tls, body)) return 403u;

    memset(&dreq, 0, sizeof(dreq));
    memset(&dres, 0, sizeof(dres));
    memset(&bk, 0, sizeof(bk));
    memset(&tm, 0, sizeof(tm));
    rail_web__copy_cstr(regime_s, sizeof(regime_s), "UK_DR15");
    rail_web__copy_cstr(kind_s, sizeof(kind_s), "SINGLE");
    rail_web__copy_cstr(toc_s, sizeof(toc_s), "GR");

    if (js && jl > 0u) {
        (void)rail_json_find_bool(js, jl, "preview", &preview);
        if (!preview && rail_json_find_i64(js, jl, "booking_id", &bk_i) && bk_i <= 0) {
            (void)rail_http_json_error(body, "INVALID_BOOKING_ID", "booking_id must be positive");
            return 400u;
        }
        (void)rail_json_find_i64(js, jl, "ticket_price_p", &price_i);
        (void)rail_json_find_i64(js, jl, "delay_minutes", &delay_i);
        (void)rail_json_find_str(js, jl, "regime", regime_s, sizeof(regime_s), NULL);
        (void)rail_json_find_str(js, jl, "ticket_kind", kind_s, sizeof(kind_s), NULL);
        (void)rail_json_find_str(js, jl, "toc", toc_s, sizeof(toc_s), NULL);
        (void)rail_json_find_bool(js, jl, "abandoned", &abandoned);
    }
    if (delay_i < 0 || delay_i > 10080) {
        (void)rail_http_json_error(body, "INVALID_DELAY", "delay_minutes must be in [0..10080]");
        return 400u;
    }
    if (price_i < 0) {
        (void)rail_http_json_error(body, "INVALID_PRICE", "ticket_price_p must be non-negative");
        return 400u;
    }

    /* A calculator request must never read or post to a default booking. */
    preview = preview || bk_i == 0;
    dreq.booking_id          = (uint64_t)bk_i;
    dreq.settlement_batch_id = 1u;
    rail_web__copy_cstr(dreq.responsible_toc_code, sizeof(dreq.responsible_toc_code), toc_s);
    rail_web__copy_cstr(dreq.origin_crs, sizeof(dreq.origin_crs), "KGX");
    rail_web__copy_cstr(dreq.dest_crs, sizeof(dreq.dest_crs), "EDB");
    dreq.fare_band = 2u;

    have_bk = !preview && rail_store_booking_get(srv->cfg.store, dreq.booking_id, &bk) == RAIL_OK;
    if (!preview && !trusted_mtls_edge) {
        uint8_t             auth_sub[RAIL_COMP_UUID_LEN];
        uint64_t            aid = 0u;
        rail_op_principal_t op_p;
        bool                is_mob = rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, auth_sub);
        if (!is_mob) {
            uint16_t status = rail_web__require_op_csrf(srv, req, is_tls, true, &op_p, body);
            if (status != 200u) {
                rail_secure_zero(auth_sub, sizeof(auth_sub));
                return status;
            }
        }
        if (!have_bk) {
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            (void)rail_http_json_error(body, "BOOKING_NOT_FOUND", "Unknown booking_id");
            return 404u;
        }
        if (is_mob) {
            bool owner_ok = rail_ct_equal(auth_sub, bk.subject_id, RAIL_COMP_UUID_LEN);
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            if (!owner_ok) {
                (void)rail_http_json_error(body, "BOOKING_OWNERSHIP_DENIED",
                                           "Booking does not belong to authenticated passenger");
                return 403u;
            }
        } else {
            rail_secure_zero(auth_sub, sizeof(auth_sub));

            if (rail_op_authorize_tenant(&op_p, bk.toc_primary) != RAIL_OK) {
                (void)rail_http_json_error(body, "TENANT_DENIED",
                                           "Operator cannot issue Delay Repay for another TOC");
                return 403u;
            }
        }
    }

    if (have_bk) {
        if (rail_web__check_claim(&bk, now_ms, body) != 200u) return 400u;
        memcpy(dreq.subject_id, bk.subject_id, RAIL_COMP_UUID_LEN);
        rail_web__copy_cstr(dreq.responsible_toc_code, sizeof(dreq.responsible_toc_code), bk.toc_primary);
        rail_web__copy_cstr(dreq.origin_crs, sizeof(dreq.origin_crs), bk.origin_crs);
        rail_web__copy_cstr(dreq.dest_crs, sizeof(dreq.dest_crs), bk.dest_crs);
        dreq.corridor_id = bk.corridor_id;
        price_i          = bk.net_fare_minor;

        if (rail_store_service_timing_get(srv->cfg.store, bk.route_train_date, &tm) == RAIL_OK) {
            int64_t auth_delay = (int64_t)tm.delay_min;
            if (tm.cancelled && auth_delay < 60) auth_delay = 60;
            if (!srv->cfg.dev_mode || delay_i > auth_delay) {
                delay_i = auth_delay;
            }
        } else if (!srv->cfg.dev_mode) {
            (void)rail_http_json_error(body, "NO_QUALIFYING_DELAY",
                                       "Authoritative service_timings record required in production");
            return 400u;
        }
        if (!srv->cfg.dev_mode && delay_i < 15) {
            (void)rail_http_json_error(body, "NO_QUALIFYING_DELAY",
                                       "Service delay below 15-minute NRCoT threshold");
            return 400u;
        }
    }

    if (strcmp(regime_s, "EU_2021_782") == 0)      { dreq.dr_req.regime = RAIL_REGIME_EU_2021_782; canon_regime = "EU_2021_782"; }
    else if (strcmp(regime_s, "UK_DR30") == 0)     { dreq.dr_req.regime = RAIL_REGIME_UK_DR30;     canon_regime = "UK_DR30"; }
    else if (strcmp(regime_s, "UK_DR60") == 0)     { dreq.dr_req.regime = RAIL_REGIME_UK_DR60;     canon_regime = "UK_DR60"; }
    else                                           { dreq.dr_req.regime = RAIL_REGIME_UK_DR15;     canon_regime = "UK_DR15"; }

    if (strcmp(kind_s, "RETURN") == 0)             dreq.dr_req.ticket_kind = RAIL_TICKET_RETURN;
    else if (strcmp(kind_s, "SEASON_WEEKLY") == 0) dreq.dr_req.ticket_kind = RAIL_TICKET_SEASON_WEEKLY;
    else                                           dreq.dr_req.ticket_kind = RAIL_TICKET_SINGLE;

    dreq.dr_req.cause               = RAIL_CAUSE_OPERATOR_FAULT;
    dreq.dr_req.currency            = (dreq.dr_req.regime == RAIL_REGIME_EU_2021_782) ? RAIL_CCY_EUR : RAIL_CCY_GBP;
    if (have_bk && !srv->cfg.dev_mode) {
        dreq.dr_req.regime = rail_web__claim_scheme(&bk);
        dreq.dr_req.ticket_kind = bk.is_return ? RAIL_TICKET_RETURN : RAIL_TICKET_SINGLE;
        dreq.dr_req.currency = bk.currency;
        switch (dreq.dr_req.regime) {
        case RAIL_REGIME_UK_DR15: canon_regime = "UK_DR15"; break;
        case RAIL_REGIME_UK_DR30: canon_regime = "UK_DR30"; break;
        case RAIL_REGIME_UK_DR60: canon_regime = "UK_DR60"; break;
        default: canon_regime = "EU_2021_782"; break;
        }
    }
    dreq.dr_req.ticket_price_minor  = price_i;
    dreq.dr_req.delay_minutes       = (uint32_t)delay_i;
    dreq.dr_req.travel_utc_ms       = rail_web__sat_sub_u64(now_ms, UINT64_C(3600000));
    dreq.dr_req.claim_utc_ms        = now_ms;
    dreq.dr_req.journey_abandoned   = abandoned;
    dreq.dr_req.travelled_on_ticket = !abandoned;

    if (preview && price_i == 0) {
        rail_web__copy_cstr(dres.dr_res.reason_code, sizeof(dres.dr_res.reason_code), "ZERO_FARE");
        dres.dr_res.zero_admin_fee = true;
        err = RAIL_OK;
    } else if (preview) {
        err = rail_comp_calc_delay_repay(&dreq.dr_req, &dres.dr_res);
    } else {
        /* One claim per booking, independent of the submitted delay and amount. */
        (void)snprintf(dreq.idempotency_key, sizeof(dreq.idempotency_key),
                       "DR-%llu", (unsigned long long)dreq.booking_id);
        err = rail_pay_process_delay_repay(srv->cfg.payments, &dreq, now_ms, &dres);
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Delay Repay evaluation failed");
        return (err == RAIL_ERR_CONFLICT) ? 409u : 400u;
    }
    if (dres.journal_id != 0u) {
        atomic_fetch_add_explicit(&srv->ledger_journals_cache, 1u, memory_order_relaxed);
    }
    (void)rail_buf_printf(body, "{\"approved\":%s,\"booking_id\":%llu,\"toc\":",
                          dres.dr_res.approved ? "true" : "false",
                          (unsigned long long)dreq.booking_id);
    (void)rail_http_json_str(body, dreq.responsible_toc_code);
    (void)rail_buf_printf(
        body,
        ",\"regime\":\"%s\",\"delay_minutes\":%u,\"refund_bps\":%u,\"payout_minor\":%lld,"
        "\"currency\":\"%s\",\"zero_admin_fee\":%s,\"reason_code\":",
        canon_regime,
        (unsigned)dreq.dr_req.delay_minutes, (unsigned)dres.dr_res.refund_bps,
        (long long)dres.dr_res.payout_minor,
        (dreq.dr_req.currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
        dres.dr_res.zero_admin_fee ? "true" : "false");
    (void)rail_http_json_str(body, dres.dr_res.reason_code);
    (void)rail_buf_printf(body, ",\"preview\":%s,\"ledger_journal_id\":%llu}", preview ? "true" : "false",
                          (unsigned long long)dres.journal_id);
    return 200u;
}

static uint16_t rail_web__api_compliance_audit(rail_web_server_t *srv,
                                               const rail_http_req_t *req,
                                               bool is_tls,
                                               rail_buf_t *body)
{
    uint64_t     vcount = 0u, fail_seq = 0u;
    rail_money_t deb = 0, cred = 0;
    uint64_t     jcnt = 0u;
    rail_err_t   aerr, lerr;

    if (!srv->cfg.dev_mode) {
        rail_op_principal_t op_p;
        if (!rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &op_p)) {
            (void)rail_http_json_error(body, "UNAUTHORIZED",
                                       "Operator or Gov Oversight session required for audit verification");
            return 401u;
        }
    }
    aerr = rail_store_audit_verify_all(srv->cfg.store, srv->cfg.kek_ring, &vcount, &fail_seq);
    lerr = rail_store_ledger_verify_invariant(srv->cfg.store, &deb, &cred, &jcnt);

    atomic_store_explicit(&srv->ledger_balanced_cache, (lerr == RAIL_OK) ? 1u : 0u, memory_order_release);
    atomic_store_explicit(&srv->ledger_journals_cache, jcnt, memory_order_release);

    (void)rail_buf_printf(
        body,
        "{\"audit_chain_intact\":%s,\"audit_records_verified\":%llu,\"failed_seq\":%llu,"
        "\"ledger_balanced\":%s,\"ledger_journals\":%llu,\"ledger_debits_p\":%lld,"
        "\"ledger_credits_p\":%lld,\"compliance_metrics\":",
        (aerr == RAIL_OK) ? "true" : "false",
        (unsigned long long)vcount, (unsigned long long)fail_seq,
        (lerr == RAIL_OK) ? "true" : "false",
        (unsigned long long)jcnt, (long long)deb, (long long)cred);
    (void)rail_comp_metrics_json(body);
    (void)rail_buf_put_char(body, '}');
    return 200u;
}

/* ---- Dedicated Authenticated Zero-PII Operator & Railway Owner Portal APIs ---- */

/* Only expose the picker on the standalone, throwaway loopback demo.
 * Check the browser's Host as well as the socket binding (DNS rebinding). */
static bool rail_web__local_op_demo(const rail_web_server_t *srv, const rail_http_req_t *req)
{
    rail_str_t host = req->hdr_host;
    if (!srv->cfg.dev_mode || !srv->cfg.store->in_memory ||
        srv->cfg.node_role != RAIL_ROLE_CLUSTER || strcmp(srv->cfg.bind_host, "127.0.0.1") != 0)
        return false;
    for (size_t i = 0u; i < host.len; ++i) {
        if (host.ptr[i] == ':') { host.len = i; break; }
    }
    return rail_str_eq(host, RAIL_STR("127.0.0.1")) || rail_str_eq(host, RAIL_STR("localhost"));
}

/* Exercise the regular account verifier with a disposable fixture. No shared
 * password, persistent account or reused TOTP step when switching operators. */
static rail_err_t rail_web__demo_op_account(const rail_uk_toc_t *toc, const uint8_t *kek,
                                            uint64_t now_ms, rail_op_account_t *acct,
                                            char user[48], char pw[96], uint32_t *otp)
{
    uint8_t random[36];
    char copy[33];
    rail_err_t err = rail_csprng(random, sizeof(random));
    if (err == RAIL_OK) {
        (void)snprintf(user, 48u, "demo_%s", toc->entity_code);
        (void)rail_hex_encode(random, 16u, pw, 96u);
        memcpy(copy, pw, sizeof(copy));
        *otp = rail_totp_compute(random + 16u, 20u, now_ms / 30000u);
        err = rail_op_account_provision(acct, kek, 1000u + (uint64_t)toc->id,
                                        user, toc->entity_code, RAIL_OP_ROLE_TOC,
                                        copy, 32u, 10000u, random + 16u, 20u);
    }
    rail_secure_zero(copy, sizeof(copy));
    rail_secure_zero(random, sizeof(random));
    return err;
}

static RAIL_COLD uint16_t rail_web__api_op_login(rail_web_server_t *srv,
                                       const rail_http_req_t *req,
                                       bool is_tls,
                                       rail_buf_t *body,
                                       char set_cookie_buf[320])
{
    const char         *js = (const char *)req->body;
    size_t              jl = req->body_len;
    char                user[48], pw[96], totp_s[16];
    int64_t             totp_i = -1;
    bool                has_totp = false;
    const rail_uk_toc_t *demo = NULL;
    uint32_t            totp_u = 1000000u; /* Impossible 7-digit value when missing/out-of-range */
    rail_op_account_t   acct;
    rail_op_account_t  *acct_ptr = NULL;
    rail_op_principal_t principal;
    uint64_t            now_ms = rail_unix_ms_now();
    const uint8_t      *kek = (const uint8_t *)rail_web__active_kek(srv->cfg.kek_ring);
    char                sess_tok[220];
    char                csrf_hex[65];
    rail_err_t          err;

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin login blocked");
        return 403u;
    }

    memset(&acct, 0, sizeof(acct));
    user[0] = pw[0] = totp_s[0] = '\0';
    if (js && jl > 0u) {
        /* Support BOTH JSON API and application/x-www-form-urlencoded SSR form */
        if (js[0] == '{') {
            (void)rail_json_find_str(js, jl, "username", user, sizeof(user), NULL);
            (void)rail_json_find_str(js, jl, "password", pw, sizeof(pw), NULL);
            if (rail_json_find_i64(js, jl, "totp", &totp_i)) {
                has_totp = true;
            } else if (rail_json_find_str(js, jl, "totp", totp_s, sizeof(totp_s), NULL)) {
                uint64_t u = 0u;
                if (rail_http_parse_u64_strict(rail_str_from_cstr(totp_s), &u) && u <= 999999u) {
                    totp_i   = (int64_t)u;
                    has_totp = true;
                }
            }
        } else {
            rail_str_t form = { js, jl };
            /* Accept only the exact form generated by the local SSR picker. */
            if (jl >= 14u && memcmp(js, "demo_operator=", 14u) == 0) {
                if (!rail_str_eq(req->path, RAIL_STR("/operator/login")) ||
                    !rail_web__local_op_demo(srv, req) || !req->hdr_origin.len ||
                    /* With no-referrer, browsers send Origin: null. The origin
                     * guard above then requires Sec-Fetch-Site: same-origin. */
                    (req->hdr_sec_fetch_site.len && !rail_http_str_ieq(req->hdr_sec_fetch_site, "same-origin"))) {
                    (void)rail_http_json_error(body, "DEMO_DISABLED", "Local demo only");
                    return 403u;
                }
                for (size_t i = 0u; i < RAIL_UK_TOC_COUNT; ++i) {
                    const rail_uk_toc_t *toc = &RAIL_TOCS[i];
                    if (toc->portal_role == RAIL_UK_ROLE_TOC && jl - 14u == strlen(toc->entity_code) &&
                        memcmp(js + 14u, toc->entity_code, jl - 14u) == 0) {
                        demo = toc;
                        break;
                    }
                }
                if (!demo) {
                    (void)rail_http_json_error(body, "DEMO_OPERATOR", "Choose a passenger operator");
                    return 400u;
                }
            }
            (void)rail_http_query_get(form, "username", user, sizeof(user));
            (void)rail_http_query_get(form, "password", pw, sizeof(pw));
            if (rail_http_query_get(form, "totp", totp_s, sizeof(totp_s))) {
                uint64_t u = 0u;
                if (rail_http_parse_u64_strict(rail_str_from_cstr(totp_s), &u) && u <= 999999u) {
                    totp_i   = (int64_t)u;
                    has_totp = true;
                }
            }
        }
    }
    if (has_totp && totp_i >= 0 && totp_i <= 999999) {
        totp_u = (uint32_t)totp_i;
    }

    if (!rail_web__pbkdf2_acquire(srv)) {
        rail_secure_zero(pw, sizeof(pw));
        rail_secure_zero(totp_s, sizeof(totp_s));
        (void)rail_http_json_error(body, "SERVER_BUSY", "Auth verification pool saturated; retry shortly");
        return 503u;
    }

    if (demo) {
        if (rail_web__demo_op_account(demo, kek, now_ms, &acct, user, pw, &totp_u) == RAIL_OK)
            acct_ptr = &acct;
    } else if (user[0] != '\0' && rail_store_op_find_account(srv->cfg.store, user, &acct) == RAIL_OK) {
        acct_ptr = &acct;
    }

    memset(&principal, 0, sizeof(principal));
    /* Constant-work dummy PBKDF2 executes automatically when acct_ptr == NULL; pw wiped! */
    err = rail_op_authenticate(acct_ptr, kek, pw, strlen(pw), totp_u, now_ms, &principal);
    rail_web__pbkdf2_release(srv);
    rail_secure_zero(pw, sizeof(pw));
    rail_secure_zero(totp_s, sizeof(totp_s));

    if (demo) {
        rail_secure_zero(&acct, sizeof(acct));
    } else if (acct_ptr) {
        rail_err_t uerr = rail_store_op_update_auth_state(
            srv->cfg.store, acct.operator_id,
            acct.failed_attempts, acct.locked_until_utc_ms,
            acct.last_totp_step);
        rail_secure_zero(&acct, sizeof(acct));
        if (uerr == RAIL_ERR_CONFLICT) {
            err = RAIL_ERR_DENIED; /* A concurrent sign-in consumed this step first. */
        } else if (uerr != RAIL_OK) {
            (void)rail_http_json_error(body, "STORAGE_ERR",
                                       "Failed to persist operator lockout/MFA watermark");
            return 500u;
        }
    }

    if (err != RAIL_OK) {
        rail_comp_audit_event_t ev = (err == RAIL_ERR_LOCKED)
                                         ? RAIL_AUDIT_OP_LOCKOUT : RAIL_AUDIT_OP_LOGIN_FAIL;
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, ev, err,
            user[0] ? user : "unknown", strlen(user[0] ? user : "unknown"),
            NULL, NULL, 0u, now_ms, NULL);
        (void)aerr;
        (void)rail_http_json_error(body, rail_err_str(err), "Invalid operator credentials or TOTP code");
        return (err == RAIL_ERR_LOCKED) ? 423u : 401u;
    }

    err = rail_op_session_sign(srv->cfg.kek_ring->op_session_key, &principal,
                               sess_tok, sizeof(sess_tok), NULL);
    if (err != RAIL_OK) {
        rail_secure_zero(sess_tok, sizeof(sess_tok));
        (void)rail_http_json_error(body, "CRYPTO", "Session signing failed");
        return 500u;
    }
    if (rail_op_csrf_token(srv->cfg.kek_ring->op_session_key, principal.jti, csrf_hex) != RAIL_OK) {
        rail_secure_zero(sess_tok, sizeof(sess_tok));
        rail_secure_zero(csrf_hex, sizeof(csrf_hex));
        (void)rail_http_json_error(body, "CRYPTO", "CSRF derivation failed");
        return 500u;
    }
    {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_OP_LOGIN_OK,
            RAIL_OK, user, strlen(user), NULL,
            principal.entity_code, strlen(principal.entity_code), now_ms, NULL);
        (void)aerr;
    }

    (void)snprintf(set_cookie_buf, 320u,
                   "%s=%s; Path=/; HttpOnly; SameSite=Strict%s",
                   rail_web__op_cookie_name(is_tls), sess_tok, is_tls ? "; Secure" : "");
    rail_secure_zero(sess_tok, sizeof(sess_tok));

    (void)rail_buf_printf(
        body,
        "{\"authenticated\":true,\"operator_id\":%llu,\"entity_code\":\"%s\","
        "\"role\":%u,\"mfa_verified\":true,\"csrf_token\":\"%s\"}",
        (unsigned long long)principal.operator_id, principal.entity_code,
        (unsigned)principal.role, csrf_hex);
    rail_secure_zero(csrf_hex, sizeof(csrf_hex));
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_op_logout(rail_web_server_t *srv,
                                        const rail_http_req_t *req,
                                        bool is_tls,
                                        bool require_csrf_strict,
                                        rail_buf_t *body,
                                        char set_cookie_buf[320])
{
    rail_op_principal_t p;
    uint64_t            now_ms = rail_unix_ms_now();

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin logout blocked");
        return 403u;
    }

    if (rail_web__op_verify_cookie(srv, req, is_tls, &p)) {
        char csrf_cand[80];
        csrf_cand[0] = '\0';
        if (req->hdr_csrf.len > 0u && req->hdr_csrf.len < sizeof(csrf_cand)) {
            memcpy(csrf_cand, req->hdr_csrf.ptr, req->hdr_csrf.len);
            csrf_cand[req->hdr_csrf.len] = '\0';
        } else if (req->body && req->body_len > 0u) {
            const char *js = (const char *)req->body;
            if (js[0] == '{') {
                (void)rail_json_find_str(js, req->body_len, "csrf_token",
                                         csrf_cand, sizeof(csrf_cand), NULL);
            } else {
                rail_str_t form = { js, req->body_len };
                (void)rail_http_query_get(form, "csrf_token", csrf_cand, sizeof(csrf_cand));
            }
        }
        /* Always verify CSRF when strict (SSR forms & production API) or when caller supplied one */
        if (require_csrf_strict || csrf_cand[0] != '\0') {
            bool ok = rail_op_csrf_verify(srv->cfg.kek_ring->op_session_key,
                                          p.jti, csrf_cand, strlen(csrf_cand));
            rail_secure_zero(csrf_cand, sizeof(csrf_cand));
            if (!ok) {
                (void)rail_http_json_error(body, "CSRF_INVALID",
                                           "Valid session-bound CSRF token required for logout");
                return 403u;
            }
        }
        rail_secure_zero(csrf_cand, sizeof(csrf_cand));
        {
            rail_err_t rerr = rail_op_revoke_jti_at(&srv->op_revocations, p.jti, p.abs_exp_utc_ms, now_ms);
            rail_err_t aerr = rail_store_audit_append(
                srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_OP_LOGOUT,
                rerr, p.entity_code, strlen(p.entity_code),
                NULL, NULL, 0u, now_ms, NULL);
            if (rerr != RAIL_OK) {
                (void)rail_http_json_error(body, "SESSION_BUSY", "Sign out failed. Try again.");
                return 503u;
            }
            (void)aerr;
        }
    }
    (void)snprintf(set_cookie_buf, 320u,
                   "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict%s",
                   rail_web__op_cookie_name(is_tls), is_tls ? "; Secure" : "");
    (void)rail_buf_put_cstr(body, "{\"logged_out\":true}");
    return 200u;
}

static uint16_t rail_web__api_op_check_tenant(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              bool is_tls,
                                              rail_op_principal_t *out_p,
                                              char out_req_entity[8],
                                              rail_buf_t *body)
{
    out_req_entity[0] = '\0';
    if (!rail_web__op_verify_cookie(srv, req, is_tls, out_p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator MFA session required");
        return 401u;
    }
    if (rail_http_query_has_key(req->query, "entity")) {
        if (!rail_http_query_get(req->query, "entity", out_req_entity, 8u) ||
            !rail_web__valid_entity_code(out_req_entity)) {
            out_req_entity[0] = '\0';
            (void)rail_http_json_error(body, "INVALID_ENTITY",
                                       "entity parameter must match ^[A-Z0-9]{2,3}$");
            return 400u;
        }
        if (rail_op_authorize_tenant(out_p, out_req_entity) != RAIL_OK) {
            rail_err_t aerr = rail_store_audit_append(
                srv->cfg.store, srv->cfg.kek_ring,
                RAIL_AUDIT_OP_TENANT_DENIED, RAIL_ERR_DENIED,
                out_p->entity_code, strlen(out_p->entity_code),
                NULL, out_req_entity, strlen(out_req_entity),
                rail_unix_ms_now(), NULL);
            (void)aerr;
            (void)rail_http_json_error(body, "TENANT_DENIED",
                                       "Cross-tenant query blocked and audit-logged");
            return 403u;
        }
    }
    return 200u;
}

static uint16_t rail_web__api_op_summary(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         bool is_tls,
                                         rail_buf_t *body)
{
    rail_op_principal_t     p;
    char                    req_ent[8];
    rail_store_op_summary_t sum;
    uint16_t                st;
    rail_err_t              err;

    st = rail_web__api_op_check_tenant(srv, req, is_tls, &p, req_ent, body);
    if (st != 200u) return st;

    memset(&sum, 0, sizeof(sum));
    err = rail_store_op_query_summary(srv->cfg.store, &p, req_ent[0] ? req_ent : NULL, &sum);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Operator summary query failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }
    (void)rail_buf_printf(
        body,
        "{\"entity_code\":\"%s\",\"role\":%u,\"zero_pii_firewall\":true,"
        "\"gbp\":{\"gross_attributed_p\":%lld,\"carrier_net_p\":%lld,"
        "\"infra_vuc_p\":%lld,\"infra_icc_p\":%lld,\"infra_other_p\":%lld,"
        "\"sfo_fees_p\":%lld,\"delay_repay_adj_p\":%lld},"
        "\"eur\":{\"has_eur\":%s,\"gross_attributed_c\":%lld,\"carrier_net_c\":%lld,"
        "\"infra_other_c\":%lld,\"sfo_fees_c\":%lld},"
        "\"passenger_metrics\":{\"k_anon_general\":%d,\"k_anon_art9_dis\":%d,"
        "\"passenger_count\":%lld,\"booked_count\":%lld,\"contactless_count\":%lld,"
        "\"peak_count\":%lld,\"offpeak_count\":%lld,\"disabled_railcard_count\":%lld}}",
        sum.entity_code, (unsigned)sum.role,
        (long long)sum.gross_attributed_minor, (long long)sum.carrier_net_minor,
        (long long)sum.infra_vuc_minor, (long long)sum.infra_icc_minor,
        (long long)sum.infra_other_minor, (long long)sum.sfo_fees_minor,
        (long long)sum.delay_repay_adj_minor,
        sum.has_eur_totals ? "true" : "false",
        (long long)sum.eur_gross_attributed_minor, (long long)sum.eur_carrier_net_minor,
        (long long)sum.eur_infra_other_minor, (long long)sum.eur_sfo_fees_minor,
        RAIL_OP_K_ANON_GENERAL, RAIL_OP_K_ANON_ART9_DISABLED,
        (long long)sum.passenger_count, (long long)sum.booked_count,
        (long long)sum.contactless_count, (long long)sum.peak_count,
        (long long)sum.offpeak_count, (long long)sum.railcard_counts[RAIL_RC_DISABLED]);
    return 200u;
}

static uint16_t rail_web__api_op_txns(rail_web_server_t *srv,
                                      const rail_http_req_t *req,
                                      bool is_tls,
                                      rail_arena_t *arena,
                                      rail_buf_t *body)
{
    rail_op_principal_t       p;
    char                      req_ent[8];
    rail_operator_txn_view_t *rows;
    size_t                    cnt = 0u;
    uint16_t                  st;
    rail_err_t                err;

    st = rail_web__api_op_check_tenant(srv, req, is_tls, &p, req_ent, body);
    if (st != 200u) return st;

    rows = RAIL_ARENA_PUSH_ARRAY(arena, rail_operator_txn_view_t, 64u);
    if (!rows) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_op_query_txns(srv->cfg.store, &p, req_ent[0] ? req_ent : NULL, rows, 64u, &cnt);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Operator txn query failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }
    (void)rail_buf_put_cstr(body, "{\"entity_code\":");
    (void)rail_http_json_str(body, req_ent[0] ? req_ent : p.entity_code);
    (void)rail_buf_put_cstr(body, ",\"zero_pii_firewall\":true,\"transactions\":[");
    for (size_t i = 0u; i < cnt; ++i) {
        char lref[33];
        (void)rail_hex_encode(rows[i].settlement_line_hmac, 16u, lref, sizeof(lref));
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"line_ref\":\"%s\",\"settled_utc_ms\":%llu,\"batch_id\":%u,"
            "\"corridor_id\":%u,\"entity_code\":\"%s\",\"origin_crs\":\"%s\","
            "\"dest_crs\":\"%s\",\"attr_kind\":%u,\"channel\":%u,\"fare_band\":%u,"
            "\"currency\":\"%s\",\"gross_fare_minor\":%lld,\"attributed_minor\":%lld}",
            lref, (unsigned long long)rows[i].settled_utc_ms,
            (unsigned)rows[i].settlement_batch_id, (unsigned)rows[i].corridor_id,
            rows[i].entity_code, rows[i].origin_crs, rows[i].dest_crs,
            (unsigned)rows[i].attribution_kind, (unsigned)rows[i].channel,
            (unsigned)rows[i].fare_band,
            (rows[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (long long)rows[i].gross_fare_minor, (long long)rows[i].attributed_minor);
    }
    (void)rail_buf_printf(body, "],\"count\":%llu}", (unsigned long long)cnt);
    return 200u;
}

static uint16_t rail_web__api_op_metrics(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         bool is_tls,
                                         rail_arena_t *arena,
                                         rail_buf_t *body)
{
    rail_op_principal_t             p;
    char                            req_ent[8];
    rail_store_op_corridor_metric_t *cm;
    size_t                          cnt = 0u;
    uint16_t                        st;
    rail_err_t                      err;

    st = rail_web__api_op_check_tenant(srv, req, is_tls, &p, req_ent, body);
    if (st != 200u) return st;

    cm = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_op_corridor_metric_t, 64u);
    if (!cm) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_op_query_corridor_metrics(srv->cfg.store, &p, req_ent[0] ? req_ent : NULL, cm, 64u, &cnt);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Operator metrics query failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }
    (void)rail_buf_put_cstr(body, "{\"entity_code\":");
    (void)rail_http_json_str(body, req_ent[0] ? req_ent : p.entity_code);
    (void)rail_buf_printf(body, ",\"k_anon_threshold\":%d,\"corridors\":[", RAIL_OP_K_ANON_GENERAL);
    for (size_t i = 0u; i < cnt; ++i) {
        const rail_uk_corridor_t *cor = rail_uk_corridor_get(cm[i].corridor_id);
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"corridor_id\":%u,\"corridor_code\":\"%s\",\"currency\":\"%s\","
            "\"attributed_minor\":%lld,\"gross_minor\":%lld,"
            "\"passenger_count\":%lld,\"peak_count\":%lld,\"contactless_count\":%lld}",
            (unsigned)cm[i].corridor_id, cor ? cor->code : "UNK",
            (cm[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (long long)cm[i].attributed_minor, (long long)cm[i].gross_minor,
            (long long)cm[i].passenger_count, (long long)cm[i].peak_count,
            (long long)cm[i].contactless_count);
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static uint16_t rail_web__api_op_export_csv(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            bool is_tls,
                                            rail_arena_t *arena,
                                            rail_buf_t *body,
                                            char out_sha_hex[65],
                                            char out_disp[96])
{
    rail_op_principal_t       p;
    char                      req_ent[8];
    const char               *eff_ent;
    rail_operator_txn_view_t *rows;
    size_t                    cnt = 0u;
    uint8_t                   sha[32];
    uint16_t                  st;
    rail_err_t                err;

    st = rail_web__api_op_check_tenant(srv, req, is_tls, &p, req_ent, body);
    if (st != 200u) return st;

    eff_ent = req_ent[0] ? req_ent : p.entity_code;
    if (!rail_web__valid_entity_code(eff_ent)) {
        (void)rail_http_json_error(body, "INVALID_ENTITY", "Invalid tenant entity code");
        return 400u;
    }

    rows = RAIL_ARENA_PUSH_ARRAY(arena, rail_operator_txn_view_t, 128u);
    if (!rows) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_op_query_txns(srv->cfg.store, &p, req_ent[0] ? req_ent : NULL, rows, 128u, &cnt);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Export failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }

    (void)rail_buf_put_cstr(
        body,
        "line_ref,settled_utc_ms,batch_id,entity_code,corridor_id,origin_crs,dest_crs,"
        "attr_kind,channel,currency,gross_fare_minor,attributed_minor\r\n");
    for (size_t i = 0u; i < cnt; ++i) {
        char lref[33];
        (void)rail_hex_encode(rows[i].settlement_line_hmac, 16u, lref, sizeof(lref));
        (void)rail_csv_escape(body, lref, strlen(lref));
        (void)rail_buf_printf(body, ",%llu,%u,",
                              (unsigned long long)rows[i].settled_utc_ms,
                              (unsigned)rows[i].settlement_batch_id);
        (void)rail_csv_escape(body, rows[i].entity_code, strlen(rows[i].entity_code));
        (void)rail_buf_printf(body, ",%u,", (unsigned)rows[i].corridor_id);
        (void)rail_csv_escape(body, rows[i].origin_crs, strlen(rows[i].origin_crs));
        (void)rail_buf_put_char(body, ',');
        (void)rail_csv_escape(body, rows[i].dest_crs, strlen(rows[i].dest_crs));
        (void)rail_buf_printf(body, ",%u,%u,%s,%lld,%lld\r\n",
                              (unsigned)rows[i].attribution_kind, (unsigned)rows[i].channel,
                              (rows[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
                              (long long)rows[i].gross_fare_minor,
                              (long long)rows[i].attributed_minor);
    }

    /* Check truncation BEFORE hashing and BEFORE emitting RAIL_AUDIT_OP_EXPORT! */
    if (body->truncated) {
        return 500u;
    }
    if (rail_sha256(body->data, body->len, sha) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "CSV checksum failed");
        return 500u;
    }
    (void)rail_hex_encode(sha, 32u, out_sha_hex, 65u);
    (void)snprintf(out_disp, 96u, "attachment; filename=\"rail-settlement-%s.csv\"", eff_ent);
    {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_OP_EXPORT,
            RAIL_OK, p.entity_code, strlen(p.entity_code),
            NULL, sha, 32u, rail_unix_ms_now(), NULL);
        (void)aerr;
    }
    return 200u;
}

/* ---- Rolling Stock Seat Map, Consist-Swap, Live Timings & Operator Delay Push ---- */

static bool rail_web__derive_corridor_from_rtd(const char *rtd, uint16_t *out_cid);

static uint16_t rail_web__api_trains_seats(rail_web_server_t *srv,
                                           const rail_http_req_t *req,
                                           rail_arena_t *arena,
                                           rail_buf_t *body)
{
    char                   rtd[48], mask_s[32], coach_s[16];
    uint64_t               leg_mask = 1u;
    int32_t                coach_idx = -1;
    uint16_t               corridor_id = 0u;
    int64_t                v_i = 0;
    rail_seat_inventory_t *snap = NULL;
    rail_err_t             err = RAIL_OK;

    mask_s[0] = coach_s[0] = '\0';
    if (!rail_http_query_get(req->query, "rtd", rtd, sizeof(rtd)) &&
        !rail_http_query_has_key(req->query, "rtd"))
        rail_web__copy_cstr(rtd, sizeof(rtd), "KGX-EDB-2026-07-15");
    if (rail_http_query_get(req->query, "leg_mask", mask_s, sizeof(mask_s)) && mask_s[0] != '\0') {
        if (!rail_http_parse_u64_hex_or_dec(mask_s, &leg_mask) || leg_mask == 0u) {
            (void)rail_http_json_error(body, "INVALID_MASK", "leg_mask must be non-zero uint64 or 0x hex");
            return 400u;
        }
    }
    if (rail_http_query_get(req->query, "coach", coach_s, sizeof(coach_s)) && coach_s[0] != '\0') {
        uint64_t u = 0u;
        if (strcmp(coach_s, "-1") == 0) {
            coach_idx = -1;
        } else if (rail_http_parse_u64_strict(rail_str_from_cstr(coach_s), &u) && u < 16u) {
            coach_idx = (int32_t)u;
        } else {
            (void)rail_http_json_error(body, "INVALID_COACH", "coach must be -1 or 0..15");
            return 400u;
        }
    }
    if (req->body && req->body_len > 0u && req->body[0] == '{') {
        const char *js = (const char *)req->body;
        size_t      jl = req->body_len;
        (void)rail_json_find_str(js, jl, "rtd", rtd, sizeof(rtd), NULL);
        if (rail_json_find_str(js, jl, "leg_mask", mask_s, sizeof(mask_s), NULL) && mask_s[0] != '\0') {
            if (!rail_http_parse_u64_hex_or_dec(mask_s, &leg_mask) || leg_mask == 0u) {
                (void)rail_http_json_error(body, "INVALID_MASK", "Invalid leg_mask");
                return 400u;
            }
        } else if (rail_json_find_i64(js, jl, "leg_mask", &v_i) && v_i > 0) {
            leg_mask = (uint64_t)v_i;
        }
        if (rail_json_find_i64(js, jl, "coach", &v_i) && v_i >= -1 && v_i < 16) {
            coach_idx = (int32_t)v_i;
        }
        if (rail_json_find_i64(js, jl, "corridor_id", &v_i) && v_i >= 0 && v_i < (int64_t)RAIL_UK_CORRIDOR_COUNT) {
            corridor_id = (uint16_t)v_i;
        }
    }

    if (!rail_web__valid_rtd(rtd)) {
        (void)rail_http_json_error(body, "INVALID_RTD", "rtd must match ^[A-Z0-9-]{4,32}$");
        return 400u;
    }

    snap = RAIL_ARENA_PUSH(arena, rail_seat_inventory_t);
    if (!snap) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted for seat map snapshot");
        return 500u;
    }

    (void)rail_web__derive_corridor_from_rtd(rtd, &corridor_id);
    /* Copy inventory under striped mutex and release lock BEFORE 600-seat JSON serialization! */
    {
        uint32_t st = rail_web__rtd_stripe(rail_web__rtd_hash(rtd));
        rail_mutex_lock(&srv->seat_stripes[st].mu);
        {
            rail_seat_inventory_t *inv = rail_web__get_or_init_inv_locked(srv, st, rtd, corridor_id, NULL, NULL);
            if (!inv) {
                err = RAIL_ERR_NOMEM;
            } else {
                memcpy(snap, inv, sizeof(*snap));
            }
        }
        rail_mutex_unlock(&srv->seat_stripes[st].mu);
    }

    if (err == RAIL_OK) {
        err = rail_store_seat_map_json(snap, leg_mask, coach_idx, body);
    }

    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Seat map generation failed");
        return (err == RAIL_ERR_NOMEM) ? 503u : 400u;
    }
    return 200u;
}

static bool rail_web__valid_ticket_ref(const char *s)
{
    size_t n;
    if (!s) return false;
    n = strlen(s);
    if (n < 3u || n > 32u) return false;
    for (size_t i = 0u; i < n; ++i) {
        char c = s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

static rail_err_t rail_web__cycle_hmac(const uint8_t key[32],
                                       const char *rtd,
                                       uint64_t leg_mask,
                                       uint16_t bike_slot,
                                       const char *ticket_ref,
                                       uint32_t consist_epoch,
                                       char out_hex[65])
{
    char    msg[192];
    uint8_t mac[32];
    int     n;
    rail_err_t err;

    if (!key || !rtd || !ticket_ref || !out_hex) return RAIL_ERR_INVALID;
    n = snprintf(msg, sizeof(msg), "RAIL_CYCLE_V1|%s|%llu|%u|%s|%u",
                 rtd, (unsigned long long)leg_mask, (unsigned)bike_slot,
                 ticket_ref, (unsigned)consist_epoch);
    if (n <= 0 || (size_t)n >= sizeof(msg)) return RAIL_ERR_INVALID;
    err = rail_hmac_sha256(key, 32u, (const uint8_t *)msg, (size_t)n, mac);
    if (err == RAIL_OK) {
        (void)rail_hex_encode(mac, sizeof(mac), out_hex, 65u);
    }
    rail_secure_zero(mac, sizeof(mac));
    rail_secure_zero(msg, sizeof(msg));
    return err;
}



/*
 * Standalone Free UK Cycle-Only Reservation (POST /api/v1/trains/cycle-reserve)
 * Fixes UK rail's legacy RARS "no seats left -> cannot book empty bike bay" bug:
 * operates directly on decoupled bike_spaces[] bitmasks even when free_seats == 0.
 */
static RAIL_COLD uint16_t rail_web__api_trains_cycle_reserve(rail_web_server_t *srv,
                                                   const rail_http_req_t *req,
                                                   rail_buf_t *body)
{
    const char *js = (const char *)req->body;
    size_t      jl = req->body_len;
    char        rtd[48], from_s[8], to_s[8], ticket_ref[40], ctype[20], mask_s[32];
    char        release_tok[65], cyc_ref[48];
    uint64_t    leg_mask = 0u, req_owner_epoch = 0u, now_ms;
    uint32_t    expected_epoch = 0u, cur_epoch = 0u, inv_stripe = 0u, inv_idx = 0u;
    uint16_t    corridor_id = 0u, bike_slot = 0u, free_seats_rem = 0u;
    uint8_t     bike_count = 0u, free_bikes_rem = 0u;
    rail_rolling_stock_id_t cur_stock = RAIL_STOCK_CLASS_801_9CAR;
    int64_t     v_i = 0;
    rail_err_t  err = RAIL_OK;

    rail_web__copy_cstr(rtd, sizeof(rtd), "KGX-EDB-2026-07-15");
    rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
    rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
    rail_web__copy_cstr(ticket_ref, sizeof(ticket_ref), "OPEN_SEASON");
    rail_web__copy_cstr(ctype, sizeof(ctype), "STANDARD");
    mask_s[0] = release_tok[0] = cyc_ref[0] = '\0';

    if (js && jl > 0u && js[0] == '{') {
        if (!rail_json_find_str(js, jl, "rtd", rtd, sizeof(rtd), NULL)) {
            (void)rail_json_find_str(js, jl, "route_train_date", rtd, sizeof(rtd), NULL);
        }
        if (!rail_json_find_str(js, jl, "from", from_s, sizeof(from_s), NULL)) {
            (void)rail_json_find_str(js, jl, "origin_crs", from_s, sizeof(from_s), NULL);
        }
        if (!rail_json_find_str(js, jl, "to", to_s, sizeof(to_s), NULL)) {
            (void)rail_json_find_str(js, jl, "dest_crs", to_s, sizeof(to_s), NULL);
        }
        (void)rail_json_find_str(js, jl, "ticket_ref", ticket_ref, sizeof(ticket_ref), NULL);
        (void)rail_json_find_str(js, jl, "cycle_type", ctype, sizeof(ctype), NULL);
        if (rail_json_find_str(js, jl, "leg_mask", mask_s, sizeof(mask_s), NULL) && mask_s[0] != '\0') {
            if (!rail_http_parse_u64_hex_or_dec(mask_s, &leg_mask) || leg_mask == 0u) {
                (void)rail_http_json_error(body, "INVALID_MASK", "leg_mask must be non-zero uint64 or 0x hex");
                return 400u;
            }
        } else if (rail_json_find_i64(js, jl, "leg_mask", &v_i) && v_i > 0) {
            leg_mask = (uint64_t)v_i;
        }
        if (rail_json_find_i64(js, jl, "expected_consist_epoch", &v_i)) {
            if (v_i < 0 || v_i > UINT32_MAX) {
                (void)rail_http_json_error(body, "INVALID_EPOCH", "Invalid formation revision");
                return 400u;
            }
            expected_epoch = (uint32_t)v_i;
        }
        if (rail_json_find_i64(js, jl, "owner_epoch", &v_i) && v_i > 0) {
            req_owner_epoch = (uint64_t)v_i;
        }
    }

    if (!rail_web__valid_rtd(rtd)) {
        (void)rail_http_json_error(body, "INVALID_RTD", "rtd must match ^[A-Z0-9-]{4,32}$");
        return 400u;
    }
    if (!rail_web__valid_ticket_ref(ticket_ref)) {
        (void)rail_http_json_error(body, "INVALID_TICKET_REF", "ticket_ref must be 3..32 ASCII [A-Za-z0-9_-]");
        return 400u;
    }
    if (!rail_web__valid_entity_code(from_s) || strlen(from_s) != 3u ||
        !rail_web__valid_entity_code(to_s) || strlen(to_s) != 3u) {
        (void)rail_http_json_error(body, "INVALID_OD", "Use three-character station codes");
        return 400u;
    }
    if (strcmp(ctype, "TANDEM") == 0) {
        (void)rail_http_json_error(body, "CYCLE_NOT_PERMITTED",
                                   "Tandems and tricycles cannot be booked on standard UK intercity cycle racks");
        return 400u;
    }
    if (strcmp(ctype, "FOLDING") == 0) {
        (void)rail_buf_printf(
            body,
            "{\"rtd\":\"%s\",\"from\":\"%s\",\"to\":\"%s\",\"ticket_ref\":\"%s\","
            "\"cycle_type\":\"FOLDING\",\"reservation_required\":false,"
            "\"decoupled_from_seats\":true,\"fee_p\":0,\"bike_slot\":0,"
            "\"notice\":\"NOT VALID FOR TRAVEL - Folding cycles folded as luggage travel free without a bay reservation\"}",
            rtd, from_s, to_s, ticket_ref);
        return 200u;
    }
    if (strcmp(ctype, "STANDARD") != 0 && strcmp(ctype, "EBIKE") != 0) {
        (void)rail_http_json_error(body, "INVALID_CYCLE_TYPE",
                                   "cycle_type must be STANDARD, EBIKE, FOLDING, or TANDEM");
        return 400u;
    }

    if (!rail_web__derive_corridor_from_rtd(rtd, &corridor_id) || leg_mask == 0u) {
        rail_uk_station_t from_tmp, to_tmp;
        const rail_uk_station_t *so = rail_uk_resolve_station(from_s, &from_tmp);
        const rail_uk_station_t *sd = rail_uk_resolve_station(to_s, &to_tmp);
        if (so && sd && so->id != sd->id) {
            rail_uk_search_req_t sreq;
            rail_uk_journey_t    jrns[1];
            size_t               cnt = 0u;
            memset(&sreq, 0, sizeof(sreq));
            rail_web__route_calls(srv->cfg.store, sreq.skip);
            sreq.origin_station_id = so->id;
            sreq.dest_station_id   = sd->id;
            sreq.railcard_id       = RAIL_RC_NONE;
            sreq.is_weekday        = true;
            sreq.month_1_12        = 6u;
            sreq.depart_min        = 660u;
            sreq.adults            = 1u;
            if (rail_uk_search_journeys(&sreq, jrns, 1u, &cnt) == RAIL_OK && cnt > 0u) {
                if (!rail_web__derive_corridor_from_rtd(rtd, &corridor_id)) {
                    corridor_id = jrns[0].legs[0].corridor_id;
                }
                if (leg_mask == 0u) {
                    leg_mask = jrns[0].legs[0].segment_mask;
                }
            }
        }
    }
    if (leg_mask == 0u) leg_mask = 1u;

    now_ms     = rail_unix_ms_now();
    inv_stripe = rail_web__rtd_stripe(rail_web__rtd_hash(rtd));

    /* Bypass seat sold-out fast-fail: cycle bays are strictly decoupled from human seat inventory! */
    rail_mutex_lock(&srv->seat_stripes[inv_stripe].mu);
    {
        rail_seat_inventory_t *inv = rail_web__get_or_init_inv_locked(
            srv, inv_stripe, rtd, corridor_id, &inv_idx, NULL);
        if (!inv) {
            err = RAIL_ERR_NOMEM;
        } else {
            cur_epoch  = inv->consist_epoch;
            cur_stock  = inv->stock_id;
            bike_count = inv->bike_count;
            if (req_owner_epoch > 0u && rail_seat_inv_check_lease(inv, req_owner_epoch) != RAIL_OK) {
                err = RAIL_ERR_FENCED;
            } else if (expected_epoch != 0u && inv->consist_epoch != expected_epoch) {
                err = RAIL_ERR_CONFLICT;
            } else {
                err = rail_store_bike_hold_commit(srv->cfg.store, inv, leg_mask, 0u, now_ms, &bike_slot);
                if (err == RAIL_OK) {
                    for (uint8_t b = 0u; b < inv->bike_count && b < RAIL_MAX_BIKE_SPACES; ++b) {
                        if ((inv->bike_spaces[b] & leg_mask) == 0u) free_bikes_rem++;
                    }
                    for (uint16_t s = 0u; s < inv->total_seats && s < RAIL_MAX_TRAIN_SEATS; ++s) {
                        if ((inv->seats[s] & leg_mask) == 0u) free_seats_rem++;
                    }
                    rail_web__inv_publish_slot(&srv->seat_slots[inv_idx]);
                }
            }
        }
    }
    rail_mutex_unlock(&srv->seat_stripes[inv_stripe].mu);

    if (err == RAIL_ERR_FENCED) {
        atomic_fetch_add_explicit(&srv->shard_lease_fences, 1u, memory_order_relaxed);
        (void)rail_http_json_error(body, "STALE_SHARD_LEASE",
                                   "Rejected stale ring/owner_epoch cycle reservation");
        return 409u;
    }
    if (err == RAIL_ERR_CONFLICT && expected_epoch != 0u && cur_epoch != expected_epoch) {
        const rail_rolling_stock_spec_t *sp = rail_stock_get_spec(cur_stock);
        (void)rail_buf_printf(
            body,
            "{\"error\":\"CONSIST_CHANGED\",\"current_consist_epoch\":%u,"
            "\"stock_code\":\"%s\",\"stock_name\":\"%s\","
            "\"message\":\"Rolling stock changed; refresh train details before reserving a cycle bay\"}",
            (unsigned)cur_epoch, sp->code, sp->name);
        return 409u;
    }
    if (err == RAIL_ERR_CONFLICT) {
        (void)rail_buf_printf(
            body,
            "{\"error\":\"CYCLE_BAYS_FULL\",\"rtd\":\"%s\",\"bike_count\":%u,"
            "\"free_bikes_remaining\":0,\"message\":\"All cycle bays are reserved for this segment\"}",
            rtd, (unsigned)bike_count);
        return 409u;
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Cycle reservation failed");
        return (err == RAIL_ERR_NOMEM) ? 503u : 400u;
    }

    if (rail_web__cycle_hmac(srv->cycle_hmac_key, rtd, leg_mask, bike_slot,
                             ticket_ref, cur_epoch, release_tok) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Cycle reservation token signing failed");
        return 500u;
    }
    {
        uint64_t aid = atomic_fetch_add_explicit(&srv->next_action_id, 1u, memory_order_relaxed);
        const rail_rolling_stock_spec_t *sp = rail_stock_get_spec(cur_stock);
        (void)snprintf(cyc_ref, sizeof(cyc_ref), "CYC-B%02u-%llu",
                       (unsigned)bike_slot, (unsigned long long)(aid % 1000000ULL));
        (void)rail_buf_printf(
            body,
            "{\"cycle_ref\":\"%s\",\"rtd\":\"%s\",\"from\":\"%s\",\"to\":\"%s\","
            "\"ticket_ref\":\"%s\",\"cycle_type\":\"%s\",\"reservation_required\":true,"
            "\"decoupled_from_seats\":true,\"fee_p\":0,\"bike_slot\":%u,\"bike_count\":%u,"
            "\"free_bikes_remaining\":%u,\"free_seats_remaining\":%u,"
            "\"consist_epoch\":%u,\"leg_mask\":%llu,"
            "\"stock_code\":\"%s\",\"stock_name\":\"%s\","
            "\"release_token\":\"%s\","
            "\"notice\":\"NOT VALID FOR TRAVEL - Free UK cycle space reservation\"}",
            cyc_ref, rtd, from_s, to_s, ticket_ref, ctype,
            (unsigned)bike_slot, (unsigned)bike_count,
            (unsigned)free_bikes_rem, (unsigned)free_seats_rem,
            (unsigned)cur_epoch, (unsigned long long)leg_mask,
            sp->code, sp->name, release_tok);
    }
    rail_secure_zero(release_tok, sizeof(release_tok));
    return 200u;
}

/*
 * Release Standalone UK Cycle-Only Reservation (POST /api/v1/trains/cycle-reserve/release)
 * Constant-time HMAC proof prevents unauthorised release of another cyclist's bay while
 * letting passengers immediately free unused cycle racks (eliminating ghost holds).
 */
static RAIL_COLD uint16_t rail_web__api_trains_cycle_release(rail_web_server_t *srv,
                                                   const rail_http_req_t *req,
                                                   rail_buf_t *body)
{
    const char *js = (const char *)req->body;
    size_t      jl = req->body_len;
    char        rtd[48], ticket_ref[40], tok_in[80], exp_tok[65], mask_s[32];
    uint64_t    leg_mask = 0u, req_owner_epoch = 0u;
    uint32_t    consist_epoch = 0u, inv_stripe = 0u, inv_idx = 0u;
    uint16_t    bike_slot = 0u, corridor_id = 0u;
    uint8_t     bike_count = 0u, free_bikes_rem = 0u;
    int64_t     v_i = 0;
    bool        tok_ok = false;
    rail_err_t  err = RAIL_OK;

    rtd[0] = ticket_ref[0] = tok_in[0] = exp_tok[0] = mask_s[0] = '\0';
    if (!js || jl == 0u || js[0] != '{') {
        (void)rail_http_json_error(body, "BAD_JSON", "JSON payload required");
        return 400u;
    }
    if (!rail_json_find_str(js, jl, "rtd", rtd, sizeof(rtd), NULL)) {
        (void)rail_json_find_str(js, jl, "route_train_date", rtd, sizeof(rtd), NULL);
    }
    (void)rail_json_find_str(js, jl, "ticket_ref", ticket_ref, sizeof(ticket_ref), NULL);
    (void)rail_json_find_str(js, jl, "release_token", tok_in, sizeof(tok_in), NULL);
    if (rail_json_find_str(js, jl, "leg_mask", mask_s, sizeof(mask_s), NULL) && mask_s[0] != '\0') {
        (void)rail_http_parse_u64_hex_or_dec(mask_s, &leg_mask);
    } else if (rail_json_find_i64(js, jl, "leg_mask", &v_i) && v_i > 0) {
        leg_mask = (uint64_t)v_i;
    }
    if (rail_json_find_i64(js, jl, "bike_slot", &v_i) && v_i >= 1 && v_i <= (int64_t)RAIL_MAX_BIKE_SPACES) {
        bike_slot = (uint16_t)v_i;
    }
    if (rail_json_find_i64(js, jl, "consist_epoch", &v_i) && v_i >= 1 && v_i <= UINT32_MAX) {
        consist_epoch = (uint32_t)v_i;
    }
    if (rail_json_find_i64(js, jl, "owner_epoch", &v_i) && v_i > 0) {
        req_owner_epoch = (uint64_t)v_i;
    }

    if (!rail_web__valid_rtd(rtd) || !rail_web__valid_ticket_ref(ticket_ref) ||
        bike_slot == 0u || leg_mask == 0u || consist_epoch == 0u || strlen(tok_in) != 64u) {
        rail_secure_zero(tok_in, sizeof(tok_in));
        (void)rail_http_json_error(body, "INVALID_REQUEST",
                                   "rtd, ticket_ref, bike_slot, leg_mask, consist_epoch, and 64-hex release_token required");
        return 400u;
    }

    if (rail_web__cycle_hmac(srv->cycle_hmac_key, rtd, leg_mask, bike_slot,
                             ticket_ref, consist_epoch, exp_tok) == RAIL_OK) {
        tok_ok = rail_ct_equal((const uint8_t *)tok_in, (const uint8_t *)exp_tok, 64u);
    }
    rail_secure_zero(tok_in, sizeof(tok_in));
    rail_secure_zero(exp_tok, sizeof(exp_tok));
    if (!tok_ok) {
        (void)rail_http_json_error(body, "INVALID_RELEASE_TOKEN",
                                   "Invalid or tampered cycle reservation release_token");
        return 403u;
    }

    (void)rail_web__derive_corridor_from_rtd(rtd, &corridor_id);
    inv_stripe = rail_web__rtd_stripe(rail_web__rtd_hash(rtd));
    rail_mutex_lock(&srv->seat_stripes[inv_stripe].mu);
    {
        rail_seat_inventory_t *inv = rail_web__get_or_init_inv_locked(
            srv, inv_stripe, rtd, corridor_id, &inv_idx, NULL);
        if (!inv) {
            err = RAIL_ERR_NOMEM;
        } else if (req_owner_epoch > 0u && rail_seat_inv_check_lease(inv, req_owner_epoch) != RAIL_OK) {
            err = RAIL_ERR_FENCED;
        } else if (inv->consist_epoch != consist_epoch || bike_slot > inv->bike_count ||
                   (inv->bike_spaces[bike_slot - 1u] & leg_mask) != leg_mask) {
            err = RAIL_ERR_CONFLICT;
        } else {
            err = rail_store_seat_uncommit(srv->cfg.store, inv, leg_mask, 0xFFFFu,
                                           bike_slot, rail_unix_ms_now());
            if (err == RAIL_OK) {
                bike_count = inv->bike_count;
                for (uint8_t b = 0u; b < inv->bike_count && b < RAIL_MAX_BIKE_SPACES; ++b) {
                    if ((inv->bike_spaces[b] & leg_mask) == 0u) free_bikes_rem++;
                }
                rail_web__inv_publish_slot(&srv->seat_slots[inv_idx]);
            }
        }
    }
    rail_mutex_unlock(&srv->seat_stripes[inv_stripe].mu);

    if (err == RAIL_ERR_FENCED) {
        atomic_fetch_add_explicit(&srv->shard_lease_fences, 1u, memory_order_relaxed);
        (void)rail_http_json_error(body, "STALE_SHARD_LEASE",
                                   "Rejected stale ring/owner_epoch cycle release");
        return 409u;
    }
    if (err == RAIL_ERR_CONFLICT) {
        (void)rail_http_json_error(body, "ALREADY_RELEASED",
                                   "Cycle bay is already free for this segment");
        return 409u;
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Cycle release failed");
        return (err == RAIL_ERR_NOMEM) ? 503u : 400u;
    }

    (void)rail_buf_printf(
        body,
        "{\"released\":true,\"rtd\":\"%s\",\"bike_slot\":%u,"
        "\"bike_count\":%u,\"free_bikes_remaining\":%u}",
        rtd, (unsigned)bike_slot, (unsigned)bike_count, (unsigned)free_bikes_rem);
    return 200u;
}

/* Derive authoritative corridor_id from rtd ("C00-..." or "KGX-EDB-...") to defeat corridor_id spoofing */
static bool rail_web__derive_corridor_from_rtd(const char *rtd, uint16_t *out_cid)
{
    size_t n;
    if (!rtd || !out_cid) return false;
    n = strlen(rtd);
    if (n >= 4u && rtd[0] == 'C' &&
        rtd[1] >= '0' && rtd[1] <= '9' &&
        rtd[2] >= '0' && rtd[2] <= '9' && rtd[3] == '-') {
        uint16_t cid = (uint16_t)((rtd[1] - '0') * 10 + (rtd[2] - '0'));
        if (cid < RAIL_UK_CORRIDOR_COUNT) { *out_cid = cid; return true; }
    }
    if (n >= 7u && rtd[3] == '-' && (n == 7u || rtd[7] == '-')) {
        char o[4], d[4];
        const rail_uk_station_t *so, *sd;
        size_t cc = 0u;
        const rail_uk_corridor_t *cors = rail_uk_corridors(&cc);
        memcpy(o, rtd, 3u); o[3] = '\0';
        memcpy(d, rtd + 4u, 3u); d[3] = '\0';
        so = rail_uk_find_station_by_crs(o);
        sd = rail_uk_find_station_by_crs(d);
        if (so && sd) {
            for (size_t i = 0u; i < cc; ++i) {
                bool has_o = false, has_d = false;
                for (uint8_t s = 0u; s < cors[i].stop_count; ++s) {
                    if (cors[i].stops[s].station_id == so->id) has_o = true;
                    if (cors[i].stops[s].station_id == sd->id) has_d = true;
                }
                if (has_o && has_d) { *out_cid = (uint16_t)i; return true; }
            }
        }
    }
    return false;
}

static uint16_t rail_web__api_op_route(rail_web_server_t *srv, const rail_http_req_t *req,
                                        bool is_tls, rail_buf_t *body)
{
    rail_op_principal_t p;
    const char *js = (const char *)req->body;
    const size_t len = req->body_len;
    bool edit = req->method == RAIL_HTTP_POST;
    char id[16] = {0}, stock[32] = {0};
    uint64_t cid = 0u;
    int64_t skip = 0, rev = 0;
    rail_rolling_stock_id_t fleet;
    if (edit) {
        uint16_t auth = rail_web__require_op_csrf(srv, req, is_tls, false, &p, body);
        if (auth != 200u) return auth;
    } else if (!rail_web__op_verify_cookie(srv, req, is_tls, &p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator sign-in required");
        return 401u;
    }
    if (!rail_http_query_get(req->query, "id", id, sizeof(id)) ||
        !rail_http_parse_u64_hex_or_dec(id, &cid) || cid >= RAIL_UK_CORRIDOR_COUNT) goto invalid;
    const rail_uk_corridor_t *cor = rail_uk_corridor_get((uint16_t)cid);
    const rail_uk_toc_t *toc = cor ? rail_uk_toc_get(cor->toc_id) : NULL;
    if (!toc || (p.role != RAIL_OP_ROLE_TOC && p.role != RAIL_OP_ROLE_CLEARING_ADMIN) ||
        rail_op_authorize_tenant(&p, toc->entity_code) != RAIL_OK) {
        (void)rail_http_json_error(body, "FORBIDDEN", "This route belongs to another operator");
        return 403u;
    }
    if (edit) {
        if (!js || !rail_json_find_str(js, len, "stock", stock, sizeof(stock), NULL) ||
            !rail_web__parse_stock(stock, &fleet) ||
            !rail_json_find_i64(js, len, "revision", &rev) || rev < 0 || rev >= INT32_MAX ||
            !rail_json_find_i64(js, len, "skip", &skip) || skip < 0 || skip > UINT16_MAX ||
            (skip & 1) || (skip >> (cor->stop_count - 1u))) goto invalid;
        rail_err_t err = rail_store_edit_route(srv->cfg.store, &p, cor->id, (uint16_t)skip,
            (uint16_t)((unsigned)fleet + 1u), (uint32_t)rev, rail_unix_ms_now());
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), err == RAIL_ERR_CONFLICT
                ? "Route changed. Reload the route and review the new settings." : "Route could not be saved");
            return err == RAIL_ERR_CONFLICT ? 409u : 500u;
        }
    }
    uint64_t plan = rail_store_route(srv->cfg.store, cor->id);
    fleet = rail_web__route_stock(cor->id, plan);
    (void)rail_buf_printf(body, "{\"revision\":%u,\"stock\":\"%s\",\"stops\":[",
        (unsigned)(plan >> 32u), rail_stock_get_spec(fleet)->code);
    for (unsigned i = 0; i < cor->stop_count; ++i) {
        const rail_uk_station_t *station = rail_uk_station_get(cor->stops[i].station_id);
        (void)rail_buf_printf(body, "%s{\"crs\":\"%s\",\"call\":%s,\"name\":",
            i ? "," : "", station->crs, (plan & (UINT64_C(1) << i)) ? "false" : "true");
        (void)rail_http_json_str(body, station->name);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
invalid:
    (void)rail_http_json_error(body, "INVALID_ROUTE", "Check the route, terminals, stock and revision");
    return 400u;
}

static RAIL_COLD uint16_t rail_web__api_op_consist_swap(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              bool is_tls,
                                              rail_buf_t *body)
{
    rail_op_principal_t     p;
    uint16_t                ast;
    const char             *js = (const char *)req->body;
    size_t                  jl = req->body_len;
    char                    rtd[48], stock_s[32];
    bool                    new_rev = false;
    int64_t                 cor_i = 0;
    uint16_t                derived_cid = 0u;
    rail_rolling_stock_id_t new_stock = RAIL_STOCK_CLASS_800_5CAR;
    rail_consist_swap_res_t sres;
    rail_err_t              err = RAIL_OK;

    ast = rail_web__require_op_csrf(srv, req, is_tls, false, &p, body);
    if (ast != 200u) return ast;

    rail_web__copy_cstr(rtd, sizeof(rtd), "KGX-EDB-2026-07-15");
    stock_s[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "rtd", rtd, sizeof(rtd), NULL);
        (void)rail_json_find_str(js, jl, "new_stock", stock_s, sizeof(stock_s), NULL);
        (void)rail_json_find_bool(js, jl, "reversed", &new_rev);
        (void)rail_json_find_i64(js, jl, "corridor_id", &cor_i);
    }
    if (!rail_web__valid_rtd(rtd) || !rail_web__parse_stock(stock_s, &new_stock)) {
        (void)rail_http_json_error(body, "INVALID_STOCK",
                                   "Provide valid rtd and new_stock (e.g. CLASS_800_5CAR, CLASS_801_9CAR)");
        return 400u;
    }
    if (rail_web__derive_corridor_from_rtd(rtd, &derived_cid)) {
        cor_i = (int64_t)derived_cid;
    } else if (cor_i < 0 || cor_i >= (int64_t)RAIL_UK_CORRIDOR_COUNT) {
        cor_i = 0;
    }

    memset(&sres, 0, sizeof(sres));
    {
        uint32_t st = rail_web__rtd_stripe(rail_web__rtd_hash(rtd));
        uint32_t sidx = UINT32_MAX;
        rail_mutex_lock(&srv->seat_stripes[st].mu);
        {
            rail_seat_inventory_t *inv = rail_web__get_or_init_inv_locked(
                srv, st, rtd, (uint16_t)cor_i, &sidx, NULL);
            if (!inv) {
                err = RAIL_ERR_NOMEM;
            } else {
                const rail_uk_corridor_t *cor = rail_uk_corridor_get(inv->corridor_id);
                const rail_uk_toc_t      *toc = cor ? rail_uk_toc_get(cor->toc_id) : NULL;
                if (!toc || rail_op_authorize_tenant(&p, toc->entity_code) != RAIL_OK) {
                    err = RAIL_ERR_DENIED;
                } else {
                    err = rail_store_consist_swap(srv->cfg.store, inv, new_stock, new_rev,
                                                  rail_unix_ms_now(), &sres);
                    if (err == RAIL_OK && sidx < srv->seat_inv_total) {
                        rail_web__inv_publish_slot(&srv->seat_slots[sidx]);
                    }
                }
            }
        }
        rail_mutex_unlock(&srv->seat_stripes[st].mu);
    }

    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err),
                                   (err == RAIL_ERR_DENIED) ? "TOC cannot swap another operator's consist"
                                                            : "Consist swap failed");
        return (err == RAIL_ERR_DENIED) ? 403u : ((err == RAIL_ERR_NOMEM) ? 503u : 400u);
    }

    {
        const rail_rolling_stock_spec_t *old_sp = rail_stock_get_spec(sres.old_stock);
        const rail_rolling_stock_spec_t *new_sp = rail_stock_get_spec(sres.new_stock);
        (void)rail_buf_put_cstr(body, "{\"swapped\":true,\"rtd\":");
        (void)rail_http_json_str(body, rtd);
        (void)rail_buf_printf(
            body,
            ",\"operator_entity\":\"%s\",\"old_epoch\":%u,\"new_epoch\":%u,"
            "\"old_stock\":\"%s\",\"new_stock\":\"%s\",\"old_reversed\":%s,\"new_reversed\":%s,",
            p.entity_code, (unsigned)sres.old_epoch, (unsigned)sres.new_epoch,
            old_sp ? old_sp->code : "UNK", new_sp ? new_sp->code : "UNK",
            sres.old_reversed ? "true" : "false", sres.new_reversed ? "true" : "false");
        /* Suppress the breakdown together so totals cannot reveal small cells
         * by subtraction. The passenger still receives their own seat update. */
        if (sres.displaced_count < 10u || sres.reseated_count < 10u || sres.standing_voucher_count < 10u)
            (void)rail_buf_put_cstr(body, "\"suppressed_small_cell\":true,\"displaced_count\":null,"
                                    "\"reseated_count\":null,\"standing_voucher_count\":null,");
        else (void)rail_buf_printf(body, "\"suppressed_small_cell\":false,\"displaced_count\":%u,"
            "\"reseated_count\":%u,\"standing_voucher_count\":%u,",
            (unsigned)sres.displaced_count, (unsigned)sres.reseated_count, (unsigned)sres.standing_voucher_count);
        if (sres.prm_reseated_count < 25u || sres.fc_reseated_count < 10u || sres.std_reseated_count < 10u)
            (void)rail_buf_put_cstr(body, "\"prm_reseated_count\":null,\"fc_reseated_count\":null,\"std_reseated_count\":null}");
        else (void)rail_buf_printf(body, "\"prm_reseated_count\":%u,\"fc_reseated_count\":%u,\"std_reseated_count\":%u}",
            (unsigned)sres.prm_reseated_count, (unsigned)sres.fc_reseated_count, (unsigned)sres.std_reseated_count);
    }
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_CONSIST_SWAP, rail_unix_ms_now(),
                             p.operator_id, (int64_t)sres.new_epoch,
                             (int64_t)sres.displaced_count, 200, p.entity_code);
    return 200u;
}

static void rail_web__emit_timing_json(rail_buf_t *b, const rail_store_service_timing_t *tm)
{
    (void)rail_buf_put_cstr(b, "{\"route_train_date\":");
    (void)rail_http_json_str(b, tm->route_train_date);
    (void)rail_buf_put_cstr(b, ",\"toc_code\":");
    (void)rail_http_json_str(b, tm->toc_code);
    (void)rail_buf_put_cstr(b, ",\"origin_crs\":");
    (void)rail_http_json_str(b, tm->origin_crs);
    (void)rail_buf_put_cstr(b, ",\"dest_crs\":");
    (void)rail_http_json_str(b, tm->dest_crs);
    (void)rail_buf_put_cstr(b, ",\"sched_dep_hhmm\":");
    (void)rail_http_json_str(b, tm->sched_dep_hhmm);
    (void)rail_buf_put_cstr(b, ",\"sched_arr_hhmm\":");
    (void)rail_http_json_str(b, tm->sched_arr_hhmm);
    (void)rail_buf_printf(b, ",\"delay_min\":%u,\"cancelled\":%s,\"platform\":",
                          (unsigned)tm->delay_min, tm->cancelled ? "true" : "false");
    (void)rail_http_json_str(b, tm->platform);
    (void)rail_buf_put_cstr(b, ",\"reason_code\":");
    (void)rail_http_json_str(b, tm->reason_code);
    (void)rail_buf_put_cstr(b, ",\"reason_text\":");
    (void)rail_http_json_str(b, tm->reason_text);
    (void)rail_buf_put_cstr(b, ",\"ticket_acceptance_tocs\":");
    (void)rail_http_json_str(b, tm->ticket_acceptance_tocs);
    (void)rail_buf_printf(b, ",\"updated_utc_ms\":%llu}", (unsigned long long)tm->updated_utc_ms);
}

static rail_feed_health_state_t rail_web__eval_feed_health(const rail_web_server_t *srv,
                                                           uint64_t now_ms,
                                                           uint64_t *out_stale_sec)
{
    uint32_t st     = atomic_load_explicit(&srv->feed_health.state, memory_order_acquire);
    uint64_t last   = atomic_load_explicit(&srv->feed_health.last_fresh_utc_ms, memory_order_acquire);
    uint64_t thresh = atomic_load_explicit(&srv->feed_health.stale_threshold_ms, memory_order_acquire);
    uint64_t age_ms = (now_ms > last) ? (now_ms - last) : 0u;

    if (out_stale_sec) *out_stale_sec = age_ms / 1000u;
    if (st == (uint32_t)RAIL_FEED_LIVE && thresh > 0u && age_ms > thresh) {
        return RAIL_FEED_STALE_WARNING;
    }
    if (st > (uint32_t)RAIL_FEED_REPAIR_PENDING_VERIFY) {
        return RAIL_FEED_FAULT_REPORTED;
    }
    return (rail_feed_health_state_t)st;
}

static const char *rail_web__feed_state_str(rail_feed_health_state_t st)
{
    switch (st) {
        case RAIL_FEED_LIVE:                  return "LIVE";
        case RAIL_FEED_STALE_WARNING:         return "STALE_WARNING";
        case RAIL_FEED_FAULT_REPORTED:        return "FAULT_REPORTED";
        case RAIL_FEED_REPAIR_PENDING_VERIFY: return "REPAIR_PENDING_VERIFY";
        default:                              return "FAULT_REPORTED";
    }
}

static void rail_web__emit_feed_health_fields(rail_buf_t *b,
                                              rail_feed_health_state_t eff_st,
                                              uint64_t stale_sec)
{
    bool stale = (eff_st != RAIL_FEED_LIVE);
    (void)rail_buf_printf(
        b,
        "\"feed_status\":\"%s\",\"stale_data_detected\":%s,\"stale_seconds\":%llu",
        rail_web__feed_state_str(eff_st),
        stale ? "true" : "false",
        (unsigned long long)stale_sec);
    if (stale) {
        (void)rail_buf_put_cstr(
            b,
            ",\"passenger_warning\":\"Live rail feed updates are currently delayed — check station displays\"");
    }
}

static uint16_t rail_web__api_trains_live(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          rail_arena_t *arena,
                                          rail_buf_t *body)
{
    char                     rtd[48], toc[8];
    uint64_t                 now_ms = rail_unix_ms_now();
    uint64_t                 stale_sec = 0u;
    rail_feed_health_state_t eff_st = rail_web__eval_feed_health(srv, now_ms, &stale_sec);

    /* Count single-ingest Darwin RCU fan-out shield reads (zero upstream NR hammering) */
    atomic_fetch_add_explicit(&srv->darwin_rcu.fanout_reads_served, 1u, memory_order_relaxed);

    rtd[0] = toc[0] = '\0';
    (void)rail_http_query_get(req->query, "rtd", rtd, sizeof(rtd));
    (void)rail_http_query_get(req->query, "toc", toc, sizeof(toc));

    if (rtd[0] != '\0') {
        rail_store_service_timing_t tm;
        rail_err_t err = rail_store_service_timing_get(srv->cfg.store, rtd, &tm);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, "NOT_FOUND", "No live timing record for route_train_date");
            return 404u;
        }
        (void)rail_buf_put_char(body, '{');
        rail_web__emit_feed_health_fields(body, eff_st, stale_sec);
        (void)rail_buf_put_cstr(body, ",\"count\":1,\"services\":[");
        rail_web__emit_timing_json(body, &tm);
        (void)rail_buf_put_cstr(body, "]}");
        return 200u;
    }

    {
        rail_store_service_timing_t *recs = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_service_timing_t, 64u);
        size_t                       cnt = 0u;
        rail_err_t                   err;
        if (!recs) {
            (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
            return 500u;
        }
        if (toc[0] != '\0' && !rail_web__valid_entity_code(toc)) {
            (void)rail_http_json_error(body, "INVALID_TOC", "Invalid TOC code");
            return 400u;
        }
        err = rail_store_service_timings_list(srv->cfg.store, toc[0] ? toc : NULL, recs, 64u, &cnt);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Live service query failed");
            return 500u;
        }
        (void)rail_buf_put_char(body, '{');
        rail_web__emit_feed_health_fields(body, eff_st, stale_sec);
        (void)rail_buf_printf(body, ",\"count\":%llu,\"services\":[", (unsigned long long)cnt);
        for (size_t i = 0u; i < cnt; ++i) {
            if (i > 0u) (void)rail_buf_put_char(body, ',');
            rail_web__emit_timing_json(body, &recs[i]);
        }
        (void)rail_buf_put_cstr(body, "]}");
        return 200u;
    }
}

/* An operator may only publish a timing for its own services. Legacy
 * identifiers are also checked against the durable owner in SQLite. */
static bool rail_web__may_publish(const rail_op_principal_t *p, const rail_store_service_timing_t *tm)
{
    uint16_t cid;
    if (tm->route_train_date[0] == 'C' && tm->route_train_date[3] == '-' &&
        rail_web__derive_corridor_from_rtd(tm->route_train_date, &cid)) {
        const rail_uk_corridor_t *cor = rail_uk_corridor_get(cid);
        const rail_uk_toc_t *toc = cor ? rail_uk_toc_get(cor->toc_id) : NULL;
        if (!toc || strcmp(tm->toc_code, toc->entity_code) != 0) return false;
    }
    return p->role == RAIL_OP_ROLE_CLEARING_ADMIN ||
           (p->role == RAIL_OP_ROLE_RAILWAY_OWNER && strcmp(p->entity_code, "NR") == 0) ||
           rail_op_authorize_tenant(p, tm->toc_code) == RAIL_OK;
}

/* Seed the simulated board from Cnn-YYYY-MM-DD-HHMM before applying feed
 * overrides. Legacy service identifiers keep their existing defaults. */
static void rail_web__service_defaults(rail_store_service_timing_t *tm)
{
    const char *r = tm->route_train_date;
    const rail_uk_corridor_t *cor;
    const rail_uk_station_t *from, *to;
    const rail_uk_toc_t *toc;
    uint16_t cid;
    unsigned h, m, arr, i;
    size_t len = strlen(r);
    bool reverse = len == 21u && strcmp(r + 19, "-R") == 0;
    if ((!reverse && len != 19u && len != 26u) || r[0] != 'C' || r[3] != '-' || r[14] != '-' ||
        !rail_web__derive_corridor_from_rtd(r, &cid)) return;
    for (i = 15u; i < 19u; ++i) if (r[i] < '0' || r[i] > '9') return;
    h = (unsigned)((r[15] - '0') * 10 + r[16] - '0');
    m = (unsigned)((r[17] - '0') * 10 + r[18] - '0');
    cor = rail_uk_corridor_get(cid);
    if (h >= 24u || m >= 60u || !cor || cor->stop_count < 2u) return;
    from = rail_uk_station_get(cor->stops[reverse ? cor->stop_count - 1u : 0u].station_id);
    to = rail_uk_station_get(cor->stops[reverse ? 0u : cor->stop_count - 1u].station_id);
    toc = rail_uk_toc_get(cor->toc_id);
    if (!from || !to || !toc) return;
    rail_web__copy_cstr(tm->toc_code, sizeof(tm->toc_code), toc->entity_code);
    rail_web__copy_cstr(tm->origin_crs, sizeof(tm->origin_crs), from->crs);
    rail_web__copy_cstr(tm->dest_crs, sizeof(tm->dest_crs), to->crs);
    arr = h * 60u + m + cor->stops[cor->stop_count - 1u].time_min;
    if (len == 26u && r[19] == '-') {
        rail_uk_station_t a, b;
        rail_uk_search_req_t req = {0};
        rail_uk_journey_t j;
        size_t count = 0u;
        char code[4] = { r[20], r[21], r[22], 0 };
        const rail_uk_station_t *o = rail_uk_resolve_station(code, &a);
        const rail_uk_station_t *d = rail_uk_resolve_station(r + 23, &b);
        if (!o || !d || d->id == o->id) return;
        req.origin_station_id = o->id;
        req.dest_station_id = d->id;
        req.adults = 1u;
        req.depart_min = (uint16_t)(h * 60u + m);
        req.month_1_12 = 6u;
        if (rail_uk_search_journeys(&req, &j, 1u, &count) != RAIL_OK || !count) return;
        rail_web__copy_cstr(tm->origin_crs, sizeof(tm->origin_crs), o->crs);
        rail_web__copy_cstr(tm->dest_crs, sizeof(tm->dest_crs), d->crs);
        arr = h * 60u + m + j.total_time_min;
    }
    (void)snprintf(tm->sched_dep_hhmm, sizeof(tm->sched_dep_hhmm), "%02u:%02u", h, m);
    (void)snprintf(tm->sched_arr_hhmm, sizeof(tm->sched_arr_hhmm), "%02u:%02u", arr / 60u % 24u, arr % 60u);
}

static RAIL_COLD uint16_t rail_web__api_op_delays(rail_web_server_t *srv,
                                        const rail_http_req_t *req,
                                        bool is_tls,
                                        rail_buf_t *body)
{
    rail_op_principal_t         p;
    uint16_t                    ast;
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    rail_store_service_timing_t tm;
    rail_store_delay_push_res_t dres;
    int64_t                     dmin_i = 0;
    uint64_t                    now_ms = rail_unix_ms_now();
    rail_err_t                  err;

    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    memset(&tm, 0, sizeof(tm));
    memset(&dres, 0, sizeof(dres));
    rail_web__copy_cstr(tm.toc_code, sizeof(tm.toc_code),
                        (p.role == RAIL_OP_ROLE_TOC) ? p.entity_code : "GR");
    rail_web__copy_cstr(tm.origin_crs, sizeof(tm.origin_crs), "KGX");
    rail_web__copy_cstr(tm.dest_crs, sizeof(tm.dest_crs), "EDB");
    rail_web__copy_cstr(tm.sched_dep_hhmm, sizeof(tm.sched_dep_hhmm), "11:00");
    rail_web__copy_cstr(tm.sched_arr_hhmm, sizeof(tm.sched_arr_hhmm), "15:25");
    rail_web__copy_cstr(tm.platform, sizeof(tm.platform), "Plat 4");
    rail_web__copy_cstr(tm.reason_code, sizeof(tm.reason_code), "SIG-FAULT");
    rail_web__copy_cstr(tm.reason_text, sizeof(tm.reason_text), "Signalling system fault");

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "route_train_date", tm.route_train_date, sizeof(tm.route_train_date), NULL);
        if (tm.route_train_date[0] == '\0') {
            (void)rail_json_find_str(js, jl, "rtd", tm.route_train_date, sizeof(tm.route_train_date), NULL);
        }
        rail_web__service_defaults(&tm);
        (void)rail_json_find_str(js, jl, "toc_code", tm.toc_code, sizeof(tm.toc_code), NULL);
        (void)rail_json_find_str(js, jl, "origin_crs", tm.origin_crs, sizeof(tm.origin_crs), NULL);
        (void)rail_json_find_str(js, jl, "dest_crs", tm.dest_crs, sizeof(tm.dest_crs), NULL);
        (void)rail_json_find_str(js, jl, "sched_dep_hhmm", tm.sched_dep_hhmm, sizeof(tm.sched_dep_hhmm), NULL);
        (void)rail_json_find_str(js, jl, "sched_arr_hhmm", tm.sched_arr_hhmm, sizeof(tm.sched_arr_hhmm), NULL);
        (void)rail_json_find_str(js, jl, "platform", tm.platform, sizeof(tm.platform), NULL);
        (void)rail_json_find_str(js, jl, "reason_code", tm.reason_code, sizeof(tm.reason_code), NULL);
        (void)rail_json_find_str(js, jl, "reason_text", tm.reason_text, sizeof(tm.reason_text), NULL);
        (void)rail_json_find_str(js, jl, "ticket_acceptance_tocs", tm.ticket_acceptance_tocs,
                                 sizeof(tm.ticket_acceptance_tocs), NULL);
        (void)rail_json_find_bool(js, jl, "cancelled", &tm.cancelled);
        if (rail_json_find_i64(js, jl, "delay_min", &dmin_i)) {
            if (dmin_i < 0 || dmin_i > 10080) {
                (void)rail_http_json_error(body, "INVALID_DELAY", "delay_min must be in [0..10080]");
                return 400u;
            }
            tm.delay_min = (uint32_t)dmin_i;
        }
    }
    if (!rail_web__valid_rtd(tm.route_train_date) || !rail_web__valid_entity_code(tm.toc_code)) {
        (void)rail_http_json_error(body, "INVALID", "Provide valid route_train_date and toc_code");
        return 400u;
    }
    if (!rail_web__may_publish(&p, &tm)) {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_OP_TENANT_DENIED, RAIL_ERR_DENIED,
            p.entity_code, strlen(p.entity_code), NULL, tm.toc_code, strlen(tm.toc_code), now_ms, NULL);
        (void)aerr;
        (void)rail_http_json_error(body, "TENANT_DENIED",
                                   "Operator cannot push delays for another TOC");
        return 403u;
    }

    err = rail_store_service_delay_push(srv->cfg.store, &tm, now_ms, &dres);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err),
                                   (err == RAIL_ERR_DENIED)
                                       ? "Service timing owned by another TOC"
                                       : "Service delay push failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }
    /* Record live travel feed freshness (NEVER auto-clears FAULT_REPORTED / REPAIR_PENDING_VERIFY) */
    atomic_store_explicit(&srv->feed_health.last_fresh_utc_ms, now_ms, memory_order_release);
    atomic_fetch_add_explicit(&srv->feed_health.fresh_updates, 1u, memory_order_release);
    {
        char aff_disp[32];
        if (dres.suppressed_small_cell) {
            rail_web__copy_cstr(aff_disp, sizeof(aff_disp), "<10 (suppressed)");
        } else {
            (void)snprintf(aff_disp, sizeof(aff_disp), "%u", (unsigned)dres.affected_bookings);
        }
        (void)rail_buf_put_cstr(body, "{\"pushed\":true,\"zero_pii_firewall\":true,\"route_train_date\":");
        (void)rail_http_json_str(body, tm.route_train_date);
        (void)rail_buf_printf(
            body,
            ",\"toc_code\":\"%s\",\"delay_min\":%u,\"cancelled\":%s,"
            "\"affected_bookings_display\":\"%s\",\"suppressed_small_cell\":%s,"
            "\"total_repay_liability_minor\":%lld,\"currency\":\"%s\",\"outbox_queued\":true}",
            tm.toc_code, (unsigned)tm.delay_min, tm.cancelled ? "true" : "false",
            aff_disp, dres.suppressed_small_cell ? "true" : "false",
            (long long)(dres.suppressed_small_cell ? 0 : dres.total_repay_liability_minor),
            (dres.currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
    }
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_DELAY_PUSH, now_ms,
                             p.operator_id, (int64_t)tm.delay_min,
                             dres.suppressed_small_cell ? 0 : dres.total_repay_liability_minor, 200, tm.toc_code);
    return 200u;
}

/* ---- Mobile App Passenger Account, Live Notifications & Apple/Google Wallet APIs ---- */

static bool rail_web__alnum_safe(const char *s)
{
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        uint8_t c = (uint8_t)s[i];
        bool ok = (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ||
                  (c >= (uint8_t)'a' && c <= (uint8_t)'z') ||
                  (c >= (uint8_t)'0' && c <= (uint8_t)'9') ||
                  c == (uint8_t)'-' || c == (uint8_t)'_';
        if (!ok) return false;
    }
    return true;
}

static const char *rail_web__notif_kind_str(rail_pax_notif_kind_t k)
{
    switch (k) {
        case RAIL_NOTIF_DELAY:             return "DELAY";
        case RAIL_NOTIF_CANCELLED:         return "CANCELLED";
        case RAIL_NOTIF_PLATFORM_CHANGE:   return "PLATFORM_CHANGE";
        case RAIL_NOTIF_CONSIST_SWAP:      return "CONSIST_SWAP";
        case RAIL_NOTIF_DELAY_REPAY_READY: return "DELAY_REPAY_READY";
        case RAIL_NOTIF_ASSIST_CONFIRMED:  return "ASSIST_CONFIRMED";
        default:                           return "INFO";
    }
}

static uint16_t rail_web__api_mobile_register(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              rail_buf_t *body)
{
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    char                        name[96], email[96], phone[32], pw[128], sub_hex[40];
    rail_store_mobile_account_t acct;
    uint8_t                     ref_raw[32], ref_hash[32];
    char                        ref_tok[64], access_jwt[512], sub_out[33];
    size_t                      ref_b64_len = 0u;
    uint64_t                    now_ms = rail_unix_ms_now();
    uint64_t                    aid = 0u;
    uint32_t                    iters = srv->cfg.dev_mode ? 10000u : 100000u;
    uint16_t                    http_st = 201u;
    rail_err_t                  err;

    memset(&acct, 0, sizeof(acct));
    memset(ref_raw, 0, sizeof(ref_raw));
    memset(ref_hash, 0, sizeof(ref_hash));
    name[0] = email[0] = phone[0] = pw[0] = sub_hex[0] = '\0';
    ref_tok[0] = access_jwt[0] = sub_out[0] = '\0';
    rail_web__copy_cstr(name, sizeof(name), "Rail Passenger");
    rail_web__copy_cstr(phone, sizeof(phone), "+447700900000");

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "name", name, sizeof(name), NULL);
        (void)rail_json_find_str(js, jl, "email", email, sizeof(email), NULL);
        (void)rail_json_find_str(js, jl, "phone", phone, sizeof(phone), NULL);
        (void)rail_json_find_str(js, jl, "password", pw, sizeof(pw), NULL);
        (void)rail_json_find_str(js, jl, "subject_id", sub_hex, sizeof(sub_hex), NULL);
    }
    if (email[0] == '\0' || strchr(email, '@') == NULL || strlen(pw) < 8u) {
        (void)rail_http_json_error(body, "INVALID", "Valid email and password (>=8 chars) required");
        http_st = 400u;
        goto cleanup;
    }

    if (sub_hex[0] != '\0') {
        (void)rail_http_json_error(body, "SUBJECT_ID_FORBIDDEN",
                                   "Unauthenticated registration cannot bind to an existing subject_id");
        http_st = 400u;
        goto cleanup;
    }

    if (!rail_web__pbkdf2_acquire(srv)) {
        (void)rail_http_json_error(body, "SERVER_BUSY",
                                   "Auth verification pool saturated; retry shortly");
        http_st = 503u;
        goto cleanup;
    }

    {
        rail_store_subject_pii_t pii;
        memset(&pii, 0, sizeof(pii));
        rail_web__copy_cstr(pii.full_name, sizeof(pii.full_name), name);
        rail_web__copy_cstr(pii.email, sizeof(pii.email), email);
        rail_web__copy_cstr(pii.phone, sizeof(pii.phone), phone);
        if (rail_csprng(acct.subject_id, RAIL_COMP_UUID_LEN) != RAIL_OK) {
            rail_secure_zero(&pii, sizeof(pii));
            rail_web__pbkdf2_release(srv);
            (void)rail_http_json_error(body, "CRYPTO", "CSPRNG error");
            http_st = 500u;
            goto cleanup;
        }
        err = rail_store_subject_create(srv->cfg.store, srv->cfg.kek_ring, acct.subject_id,
                                        RAIL_JURIS_UK,
                                        RAIL_BASIS_CONTRACT | RAIL_BASIS_LEGAL_OBLIG,
                                        &pii, now_ms);
        rail_secure_zero(&pii, sizeof(pii));
        if (err != RAIL_OK) {
            rail_web__pbkdf2_release(srv);
            (void)rail_http_json_error(body, rail_err_str(err),
                                       (err == RAIL_ERR_CONFLICT) ? "Email already registered"
                                                                  : "Subject creation failed");
            http_st = (err == RAIL_ERR_CONFLICT) ? 409u : 400u;
            goto cleanup;
        }
    }

    err = rail_web__email_hmac(srv, email, acct.email_hmac);
    if (err != RAIL_OK ||
        rail_csprng(acct.pw_salt, sizeof(acct.pw_salt)) != RAIL_OK ||
        rail_csprng(acct.wallet_auth_token, sizeof(acct.wallet_auth_token)) != RAIL_OK ||
        rail_pbkdf2_hmac_sha256(pw, strlen(pw), acct.pw_salt, sizeof(acct.pw_salt),
                                iters, acct.pw_hash, sizeof(acct.pw_hash)) != RAIL_OK) {
        rail_comp_shred_tombstone_t tomb;
        rail_err_t serr = rail_store_subject_crypto_shred(srv->cfg.store, srv->cfg.kek_ring,
                                                          acct.subject_id, now_ms, 0u, &tomb);
        (void)serr;
        rail_web__pbkdf2_release(srv);
        (void)rail_http_json_error(body, "CRYPTO", "Account key derivation failed");
        http_st = 500u;
        goto cleanup;
    }
    rail_web__pbkdf2_release(srv);
    rail_secure_zero(pw, sizeof(pw));

    acct.pbkdf2_iters   = iters;
    acct.notify_mask    = RAIL_MOB_NOTIFY_ALL;
    acct.created_utc_ms = now_ms;
    err = rail_store_mobile_account_register(srv->cfg.store, &acct, &aid);
    if (err != RAIL_OK) {
        /* Clean up newly created subject on conflict/error -> zero orphaned GDPR rows! */
        rail_comp_shred_tombstone_t tomb;
        rail_err_t serr = rail_store_subject_crypto_shred(srv->cfg.store, srv->cfg.kek_ring,
                                                          acct.subject_id, now_ms, 0u, &tomb);
        (void)serr;
        (void)rail_http_json_error(body, rail_err_str(err),
                                   (err == RAIL_ERR_CONFLICT) ? "Email already registered"
                                                              : "Mobile account registration failed");
        http_st = (err == RAIL_ERR_CONFLICT) ? 409u : 400u;
        goto cleanup;
    }

    if (rail_csprng(ref_raw, sizeof(ref_raw)) != RAIL_OK ||
        rail_b64url_encode(ref_raw, sizeof(ref_raw), ref_tok, sizeof(ref_tok), &ref_b64_len) != RAIL_OK ||
        rail_sha256(ref_tok, ref_b64_len, ref_hash) != RAIL_OK ||
        rail_store_mobile_refresh_issue(srv->cfg.store, aid, ref_hash,
                                        rail_web__sat_add_u64(now_ms, UINT64_C(2592000000)),
                                        now_ms) != RAIL_OK ||
        rail_web__mobile_mint_access(srv, aid, acct.subject_id, now_ms, UINT64_C(900000),
                                     access_jwt, sizeof(access_jwt)) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Token issuance failed");
        http_st = 500u;
        goto cleanup;
    }

    (void)rail_hex_encode(acct.subject_id, RAIL_COMP_UUID_LEN, sub_out, sizeof(sub_out));
    (void)rail_buf_printf(
        body,
        "{\"registered\":true,\"account_id\":%llu,\"subject_id\":\"%s\","
        "\"token_type\":\"Bearer\",\"expires_in\":900,"
        "\"access_token\":\"%s\",\"refresh_token\":\"%s\",\"notify_mask\":%u}",
        (unsigned long long)aid, sub_out, access_jwt, ref_tok, (unsigned)acct.notify_mask);
    http_st = 201u;

cleanup:
    rail_secure_zero(name, sizeof(name));
    rail_secure_zero(email, sizeof(email));
    rail_secure_zero(phone, sizeof(phone));
    rail_secure_zero(pw, sizeof(pw));
    rail_secure_zero(&acct, sizeof(acct));
    rail_secure_zero(ref_raw, sizeof(ref_raw));
    rail_secure_zero(ref_hash, sizeof(ref_hash));
    rail_secure_zero(ref_tok, sizeof(ref_tok));
    rail_secure_zero(access_jwt, sizeof(access_jwt));
    return http_st;
}

static uint16_t rail_web__api_mobile_login(rail_web_server_t *srv,
                                           const rail_http_req_t *req,
                                           rail_buf_t *body)
{
    static const uint8_t        dummy_salt[16] = {
        0x52u, 0x41u, 0x49u, 0x4Cu, 0x4Du, 0x4Fu, 0x42u, 0x5Fu,
        0x44u, 0x55u, 0x4Du, 0x4Du, 0x59u, 0x53u, 0x4Cu, 0x54u
    };
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    char                        email[96], pw[128];
    uint8_t                     em_hmac[32], derived[32], ref_raw[32], ref_hash[32];
    char                        ref_tok[64], access_jwt[512], sub_out[33];
    size_t                      ref_b64_len = 0u;
    rail_store_mobile_account_t acct;
    bool                        found = false, pw_ok = false;
    uint32_t                    def_iters = srv->cfg.dev_mode ? 10000u : 100000u;
    uint64_t                    now_ms = rail_unix_ms_now();
    uint64_t                    iat_ms;
    uint16_t                    http_st = 200u;

    memset(&acct, 0, sizeof(acct));
    memset(em_hmac, 0, sizeof(em_hmac));
    memset(derived, 0, sizeof(derived));
    memset(ref_raw, 0, sizeof(ref_raw));
    memset(ref_hash, 0, sizeof(ref_hash));
    email[0] = pw[0] = ref_tok[0] = access_jwt[0] = sub_out[0] = '\0';

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "email", email, sizeof(email), NULL);
        (void)rail_json_find_str(js, jl, "password", pw, sizeof(pw), NULL);
    }
    if (email[0] == '\0' || pw[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID", "email and password required");
        http_st = 400u;
        goto cleanup;
    }

    if (!rail_web__pbkdf2_acquire(srv)) {
        (void)rail_http_json_error(body, "SERVER_BUSY",
                                   "Auth verification pool saturated; retry shortly");
        http_st = 503u;
        goto cleanup;
    }

    if (rail_web__email_hmac(srv, email, em_hmac) == RAIL_OK &&
        rail_store_mobile_account_lookup_email_hmac(srv->cfg.store, em_hmac, &acct) == RAIL_OK) {
        found = true;
    }

    /* Constant-work PBKDF2 anti-enumeration: ALWAYS run PBKDF2 even for unknown emails! */
    {
        const uint8_t *salt_p = found ? acct.pw_salt : dummy_salt;
        uint32_t       iters  = (found && acct.pbkdf2_iters >= 10000u) ? acct.pbkdf2_iters : def_iters;
        if (rail_pbkdf2_hmac_sha256(pw, strlen(pw), salt_p, 16u, iters, derived, sizeof(derived)) == RAIL_OK &&
            found) {
            pw_ok = rail_ct_equal(derived, acct.pw_hash, sizeof(derived));
        }
    }
    rail_web__pbkdf2_release(srv);
    rail_secure_zero(pw, sizeof(pw));
    rail_secure_zero(derived, sizeof(derived));

    if (!found || !pw_ok) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Invalid email or password");
        http_st = 401u;
        goto cleanup;
    }

    iat_ms = (now_ms > acct.revoked_before_ts) ? now_ms : (acct.revoked_before_ts + 1u);
    if (rail_csprng(ref_raw, sizeof(ref_raw)) != RAIL_OK ||
        rail_b64url_encode(ref_raw, sizeof(ref_raw), ref_tok, sizeof(ref_tok), &ref_b64_len) != RAIL_OK ||
        rail_sha256(ref_tok, ref_b64_len, ref_hash) != RAIL_OK ||
        rail_store_mobile_refresh_issue(srv->cfg.store, acct.account_id, ref_hash,
                                        rail_web__sat_add_u64(now_ms, UINT64_C(2592000000)),
                                        iat_ms) != RAIL_OK ||
        rail_web__mobile_mint_access(srv, acct.account_id, acct.subject_id, iat_ms, UINT64_C(900000),
                                     access_jwt, sizeof(access_jwt)) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Token issuance failed");
        http_st = 500u;
        goto cleanup;
    }

    (void)rail_hex_encode(acct.subject_id, RAIL_COMP_UUID_LEN, sub_out, sizeof(sub_out));
    (void)rail_buf_printf(
        body,
        "{\"authenticated\":true,\"account_id\":%llu,\"subject_id\":\"%s\","
        "\"token_type\":\"Bearer\",\"expires_in\":900,"
        "\"access_token\":\"%s\",\"refresh_token\":\"%s\"}",
        (unsigned long long)acct.account_id, sub_out, access_jwt, ref_tok);
    http_st = 200u;

cleanup:
    rail_secure_zero(email, sizeof(email));
    rail_secure_zero(pw, sizeof(pw));
    rail_secure_zero(em_hmac, sizeof(em_hmac));
    rail_secure_zero(derived, sizeof(derived));
    rail_secure_zero(&acct, sizeof(acct));
    rail_secure_zero(ref_raw, sizeof(ref_raw));
    rail_secure_zero(ref_hash, sizeof(ref_hash));
    rail_secure_zero(ref_tok, sizeof(ref_tok));
    rail_secure_zero(access_jwt, sizeof(access_jwt));
    return http_st;
}

static uint16_t rail_web__api_mobile_refresh(rail_web_server_t *srv,
                                             const rail_http_req_t *req,
                                             rail_buf_t *body)
{
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    char                        old_tok[128], new_tok[64], access_jwt[512];
    uint8_t                     old_hash[32], new_raw[32], new_hash[32];
    size_t                      new_b64_len = 0u;
    uint64_t                    aid = 0u, now_ms = rail_unix_ms_now(), iat_ms = 0u;
    rail_store_mobile_account_t acct;
    rail_err_t                  err;
    uint16_t                    http_st = 200u;

    memset(&acct, 0, sizeof(acct));
    memset(old_hash, 0, sizeof(old_hash));
    memset(new_raw, 0, sizeof(new_raw));
    memset(new_hash, 0, sizeof(new_hash));
    old_tok[0] = new_tok[0] = access_jwt[0] = '\0';

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "refresh_token", old_tok, sizeof(old_tok), NULL);
    }
    if (old_tok[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID", "refresh_token required");
        http_st = 400u;
        goto cleanup;
    }

    if (rail_sha256(old_tok, strlen(old_tok), old_hash) != RAIL_OK ||
        rail_csprng(new_raw, sizeof(new_raw)) != RAIL_OK ||
        rail_b64url_encode(new_raw, sizeof(new_raw), new_tok, sizeof(new_tok), &new_b64_len) != RAIL_OK ||
        rail_sha256(new_tok, new_b64_len, new_hash) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Refresh token crypto failed");
        http_st = 500u;
        goto cleanup;
    }

    err = rail_store_mobile_refresh_rotate_at(srv->cfg.store, old_hash, new_hash,
                                              rail_web__sat_add_u64(now_ms, UINT64_C(2592000000)),
                                              now_ms, &aid, &iat_ms);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "TOKEN_REVOKED",
                                   "Refresh token expired, unknown, or replayed (family revoked)");
        http_st = 401u;
        goto cleanup;
    }

    if (rail_store_mobile_account_get_by_id(srv->cfg.store, aid, &acct) != RAIL_OK) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Account not found");
        http_st = 401u;
        goto cleanup;
    }
    /* A concurrent logout after rotation must also revoke this access token. */
    if (iat_ms <= acct.revoked_before_ts) {
        (void)rail_http_json_error(body, "TOKEN_REVOKED", "Session has ended");
        http_st = 401u;
        goto cleanup;
    }
    if (rail_web__mobile_mint_access(srv, aid, acct.subject_id, iat_ms, UINT64_C(900000),
                                     access_jwt, sizeof(access_jwt)) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Access token mint failed");
        http_st = 500u;
        goto cleanup;
    }

    (void)rail_buf_printf(
        body,
        "{\"rotated\":true,\"account_id\":%llu,\"token_type\":\"Bearer\",\"expires_in\":900,"
        "\"access_token\":\"%s\",\"refresh_token\":\"%s\"}",
        (unsigned long long)aid, access_jwt, new_tok);
    http_st = 200u;

cleanup:
    rail_secure_zero(old_tok, sizeof(old_tok));
    rail_secure_zero(new_tok, sizeof(new_tok));
    rail_secure_zero(access_jwt, sizeof(access_jwt));
    rail_secure_zero(old_hash, sizeof(old_hash));
    rail_secure_zero(new_raw, sizeof(new_raw));
    rail_secure_zero(new_hash, sizeof(new_hash));
    rail_secure_zero(&acct, sizeof(acct));
    return http_st;
}

static uint16_t rail_web__api_mobile_logout(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            rail_buf_t *body)
{
    uint64_t aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t  sub_id[RAIL_COMP_UUID_LEN];

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (rail_store_mobile_revoke_all(srv->cfg.store, aid, now_ms) != RAIL_OK) {
        (void)rail_http_json_error(body, "STORAGE_ERR", "Revocation failed");
        return 500u;
    }
    (void)rail_buf_put_cstr(body, "{\"logged_out\":true,\"all_tokens_revoked\":true}");
    return 200u;
}

static uint16_t rail_web__api_mobile_me_get(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            rail_buf_t *body)
{
    uint64_t                    aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                     sub_id[RAIL_COMP_UUID_LEN];
    rail_store_subject_meta_t   meta;
    rail_store_subject_pii_t    pii;
    rail_store_mobile_account_t acct;
    char                        sub_hex[33];
    rail_err_t                  err;
    uint16_t                    http_st = 200u;

    memset(&meta, 0, sizeof(meta));
    memset(&pii, 0, sizeof(pii));
    memset(&acct, 0, sizeof(acct));

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        http_st = 401u;
        goto cleanup;
    }
    err = rail_store_subject_load_decrypted(srv->cfg.store, srv->cfg.kek_ring, sub_id, &meta, &pii);
    if (err == RAIL_ERR_SHREDDED) {
        (void)rail_http_json_error(body, "SUBJECT_ERASED",
                                   "Passenger PII was crypto-shredded under GDPR Art. 17");
        http_st = 410u;
        goto cleanup;
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Unable to load subject profile");
        http_st = (err == RAIL_ERR_NOT_FOUND) ? 404u : 500u;
        goto cleanup;
    }
    if (rail_store_mobile_account_get_by_id(srv->cfg.store, aid, &acct) != RAIL_OK) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Account not found");
        http_st = 404u;
        goto cleanup;
    }
    (void)rail_hex_encode(sub_id, RAIL_COMP_UUID_LEN, sub_hex, sizeof(sub_hex));

    (void)rail_buf_printf(body, "{\"account_id\":%llu,\"subject_id\":\"%s\",\"full_name\":",
                          (unsigned long long)aid, sub_hex);
    (void)rail_http_json_str(body, pii.full_name);
    (void)rail_buf_put_cstr(body, ",\"email\":");
    (void)rail_http_json_str(body, pii.email);
    (void)rail_buf_put_cstr(body, ",\"phone\":");
    (void)rail_http_json_str(body, pii.phone);
    (void)rail_buf_put_cstr(body, ",\"push_token\":");
    (void)rail_http_json_str(body, acct.push_token);
    (void)rail_buf_printf(body, ",\"notify_mask\":%u,\"gdpr_erased\":false}",
                          (unsigned)acct.notify_mask);
    http_st = 200u;

cleanup:
    rail_secure_zero(sub_id, sizeof(sub_id));
    rail_secure_zero(&pii, sizeof(pii));
    rail_secure_zero(&acct, sizeof(acct));
    return http_st;
}

static uint16_t rail_web__api_mobile_me_patch(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              rail_buf_t *body)
{
    uint64_t                    aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                     sub_id[RAIL_COMP_UUID_LEN];
    rail_store_subject_pii_t    pii;
    rail_store_mobile_account_t acct;
    char                        push_tok[128];
    bool                        has_pt = false;
    int64_t                     nmask_i = 0;
    uint32_t                    nmask;
    rail_err_t                  err;
    uint16_t                    http_st = 200u;

    memset(&pii, 0, sizeof(pii));
    memset(&acct, 0, sizeof(acct));
    push_tok[0] = '\0';

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        http_st = 401u;
        goto cleanup;
    }
    err = rail_store_subject_load_decrypted(srv->cfg.store, srv->cfg.kek_ring, sub_id, NULL, &pii);
    rail_secure_zero(&pii, sizeof(pii));
    if (err == RAIL_ERR_SHREDDED) {
        (void)rail_http_json_error(body, "SUBJECT_ERASED",
                                   "Cannot update preferences for crypto-shredded subject");
        http_st = 410u;
        goto cleanup;
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "STORAGE_ERR", "Unable to verify account status");
        http_st = 500u;
        goto cleanup;
    }
    if (rail_store_mobile_account_get_by_id(srv->cfg.store, aid, &acct) != RAIL_OK) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Account not found");
        http_st = 404u;
        goto cleanup;
    }
    nmask = acct.notify_mask;
    if (req->body && req->body_len > 0u) {
        const char *js = (const char *)req->body;
        size_t      jl = req->body_len;
        has_pt = rail_json_find_str(js, jl, "push_token", push_tok, sizeof(push_tok), NULL);
        if (rail_json_find_i64(js, jl, "notify_mask", &nmask_i)) {
            if (nmask_i < 0 || nmask_i > 0xFFFF) {
                (void)rail_http_json_error(body, "INVALID_MASK", "notify_mask out of range");
                http_st = 400u;
                goto cleanup;
            }
            nmask = (uint32_t)nmask_i;
        }
    }
    err = rail_store_mobile_account_update_prefs(srv->cfg.store, aid,
                                                 has_pt ? push_tok : NULL, nmask);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Failed to update mobile prefs");
        http_st = 500u;
        goto cleanup;
    }
    (void)rail_buf_printf(body, "{\"updated\":true,\"account_id\":%llu,\"notify_mask\":%u}",
                          (unsigned long long)aid, (unsigned)nmask);
    http_st = 200u;

cleanup:
    rail_secure_zero(sub_id, sizeof(sub_id));
    rail_secure_zero(&acct, sizeof(acct));
    rail_secure_zero(push_tok, sizeof(push_tok));
    return http_st;
}

static void rail_web__current_seat(const rail_store_booking_t *bk, rail_seat_meta_t *meta)
{
    rail_rolling_stock_id_t stock = bk->fleet_code && bk->fleet_code <= RAIL_STOCK_COUNT_
        ? (rail_rolling_stock_id_t)(bk->fleet_code - 1u)
        : rail_web__default_stock_for_corridor(bk->corridor_id);
    rail_seat_get_meta(stock, false, bk->seat_index, meta);
}

/* Recovery, ticket history and wallet downloads must use the same current
 * formation, including after a swap that keeps the numeric seat index. */
static void rail_web__emit_reservation(rail_buf_t *body, const rail_store_booking_t *bk)
{
    rail_seat_meta_t meta;
    rail_web__current_seat(bk, &meta);
    (void)rail_buf_put_cstr(body, ",\"route_train_date\":");
    (void)rail_http_json_str(body, bk->route_train_date);
    (void)rail_buf_printf(body, ",\"bike_slot\":%u", (unsigned)bk->bike_slot_1based);
    if (meta.active)
        (void)rail_buf_printf(body, ",\"seat_label\":\"Coach %c, seat %u%c\"",
                              meta.coach_letter, (unsigned)meta.row_num, meta.seat_letter);
    else (void)rail_buf_put_cstr(body, ",\"seat_label\":\"Unassigned\"");
}

static uint16_t rail_web__api_mobile_bookings(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              rail_arena_t *arena,
                                              rail_buf_t *body)
{
    uint64_t                     aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                      sub_id[RAIL_COMP_UUID_LEN];
    rail_store_booking_t        *bks;
    rail_store_service_timing_t *tms;
    bool                        *has_tm;
    size_t                       cnt = 0u;
    rail_err_t                   err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    bks    = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_booking_t, 32u);
    tms    = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_service_timing_t, 32u);
    has_tm = RAIL_ARENA_PUSH_ARRAY(arena, bool, 32u);
    if (!bks || !tms || !has_tm) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    /* The common case needs just one query. Split orders also load their signed legs. */
    err = rail_store_booking_list_with_timings_by_subject(srv->cfg.store, sub_id,
                                                          bks, tms, has_tm, 32u, &cnt);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Failed to list bookings");
        return 500u;
    }

    (void)rail_buf_printf(body, "{\"account_id\":%llu,\"count\":%llu,\"bookings\":[",
                          (unsigned long long)aid, (unsigned long long)cnt);
    for (size_t i = 0u; i < cnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(body, "{\"booking_id\":%llu,\"booking_ref\":",
                              (unsigned long long)bks[i].booking_id);
        (void)rail_http_json_str(body, bks[i].booking_ref);
        (void)rail_buf_put_cstr(body, ",\"utn\":");
        (void)rail_http_json_str(body, bks[i].utn);
        rail_web__emit_reservation(body, &bks[i]);
        (void)rail_buf_printf(
            body,
            ",\"from\":\"%s\",\"to\":\"%s\",\"toc\":\"%s\",\"seat_index\":%u,"
            "\"net_fare_minor\":%lld,\"currency\":\"%s\",\"status\":%u,"
            "\"apple_wallet_url\":\"/api/v1/mobile/tickets/apple-wallet?utn=%s&format=pkpass\","
            "\"google_wallet_url\":\"/api/v1/mobile/tickets/google-wallet?utn=%s\","
            "\"live_timing\":",
            bks[i].origin_crs, bks[i].dest_crs, bks[i].toc_primary,
            (unsigned)bks[i].seat_index, (long long)bks[i].net_fare_minor,
            (bks[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (unsigned)bks[i].status, bks[i].utn, bks[i].utn);
        if (has_tm[i]) rail_web__emit_timing_json(body, &tms[i]);
        else           (void)rail_buf_put_cstr(body, "null");
        if (!rail_web__saved_components(srv, &bks[i], body)) return 500u;
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static uint16_t rail_web__api_mobile_notifs(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            rail_arena_t *arena,
                                            rail_buf_t *body)
{
    uint64_t                      aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                       sub_id[RAIL_COMP_UUID_LEN];
    rail_store_passenger_notif_t *notifs;
    size_t                        cnt = 0u;
    char                          un_s[8];
    bool                          unacked_only = false;
    rail_err_t                    err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    un_s[0] = '\0';
    if (rail_http_query_get(req->query, "unacked", un_s, sizeof(un_s)) &&
        (strcmp(un_s, "1") == 0 || strcmp(un_s, "true") == 0)) {
        unacked_only = true;
    }
    notifs = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_passenger_notif_t, 64u);
    if (!notifs) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_notif_list_by_subject(srv->cfg.store, sub_id, unacked_only, notifs, 64u, &cnt);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Failed to list notifications");
        return 500u;
    }

    (void)rail_buf_printf(body, "{\"count\":%llu,\"notifications\":[", (unsigned long long)cnt);
    for (size_t i = 0u; i < cnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"notif_id\":%llu,\"booking_id\":%llu,\"kind\":\"%s\",\"route_train_date\":",
            (unsigned long long)notifs[i].notif_id,
            (unsigned long long)notifs[i].booking_id,
            rail_web__notif_kind_str(notifs[i].kind));
        (void)rail_http_json_str(body, notifs[i].route_train_date);
        (void)rail_buf_printf(
            body,
            ",\"delay_min\":%u,\"repay_minor\":%lld,\"currency\":\"%s\",\"platform\":",
            (unsigned)notifs[i].delay_min, (long long)notifs[i].repay_minor,
            (notifs[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
        (void)rail_http_json_str(body, notifs[i].platform);
        (void)rail_buf_put_cstr(body, ",\"reason_code\":");
        (void)rail_http_json_str(body, notifs[i].reason_code);
        (void)rail_buf_put_cstr(body, ",\"reason_text\":");
        (void)rail_http_json_str(body, notifs[i].reason_text);
        (void)rail_buf_put_cstr(body, ",\"ticket_acceptance_tocs\":");
        (void)rail_http_json_str(body, notifs[i].ticket_acceptance_tocs);
        (void)rail_buf_printf(body, ",\"created_utc_ms\":%llu,\"acked_utc_ms\":%llu}",
                              (unsigned long long)notifs[i].created_utc_ms,
                              (unsigned long long)notifs[i].acked_utc_ms);
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static uint16_t rail_web__api_mobile_notif_ack(rail_web_server_t *srv,
                                               const rail_http_req_t *req,
                                               rail_buf_t *body)
{
    uint64_t   aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t    sub_id[RAIL_COMP_UUID_LEN];
    int64_t    nid_i = 0;
    rail_err_t err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    if (!req->body || req->body_len == 0u ||
        !rail_json_find_i64((const char *)req->body, req->body_len, "notif_id", &nid_i) ||
        nid_i <= 0) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Positive notif_id required");
        return 400u;
    }
    err = rail_store_notif_ack(srv->cfg.store, sub_id, (uint64_t)nid_i, now_ms);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Notification not found for subject");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 400u;
    }
    (void)rail_buf_printf(body, "{\"acked\":true,\"notif_id\":%llu}", (unsigned long long)nid_i);
    return 200u;
}

static uint16_t rail_web__api_mobile_delay_repay(rail_web_server_t *srv,
                                                 const rail_http_req_t *req,
                                                 rail_buf_t *body)
{
    uint64_t                   aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                    sub_id[RAIL_COMP_UUID_LEN];
    int64_t                    bk_i = 0, delay_i = -1;
    bool                       abandoned = false;
    rail_store_booking_t       bk;
    rail_store_service_timing_t tm;
    rail_pay_delay_repay_req_t dreq;
    rail_pay_delay_repay_res_t dres;
    rail_err_t                 err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    if (!req->body || req->body_len == 0u ||
        !rail_json_find_i64((const char *)req->body, req->body_len, "booking_id", &bk_i) ||
        bk_i <= 0) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Positive booking_id required");
        return 400u;
    }
    (void)rail_json_find_i64((const char *)req->body, req->body_len, "delay_minutes", &delay_i);
    (void)rail_json_find_bool((const char *)req->body, req->body_len, "abandoned", &abandoned);

    memset(&bk, 0, sizeof(bk));
    if (rail_store_booking_get(srv->cfg.store, (uint64_t)bk_i, &bk) != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOT_FOUND", "Booking not found");
        return 404u;
    }
    /* Strict booking ownership check */
    if (!rail_ct_equal(bk.subject_id, sub_id, RAIL_COMP_UUID_LEN)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "BOOKING_OWNERSHIP_DENIED",
                                   "Booking does not belong to authenticated passenger");
        return 403u;
    }
    rail_secure_zero(sub_id, sizeof(sub_id));

    if (rail_web__check_claim(&bk, now_ms, body) != 200u) return 400u;

    /* Derive/cap delay strictly from authoritative service_timings whenever present (mandatory in prod!) */
    if (rail_store_service_timing_get(srv->cfg.store, bk.route_train_date, &tm) == RAIL_OK) {
        int64_t auth_delay = (int64_t)tm.delay_min;
        if (tm.cancelled && auth_delay < 60) auth_delay = 60;
        delay_i = auth_delay;
    } else if (!srv->cfg.dev_mode) {
        (void)rail_http_json_error(body, "NO_QUALIFYING_DELAY",
                                   "Authoritative service_timings record required in production");
        return 400u;
    } else if (delay_i < 0) {
        delay_i = 0;
    }
    if (!srv->cfg.dev_mode && delay_i < 15) {
        (void)rail_http_json_error(body, "NO_QUALIFYING_DELAY",
                                   "Service delay below 15-minute NRCoT threshold");
        return 400u;
    }
    if (delay_i < 0 || delay_i > 10080) {
        (void)rail_http_json_error(body, "INVALID_DELAY", "delay_minutes out of range");
        return 400u;
    }

    memset(&dreq, 0, sizeof(dreq));
    memset(&dres, 0, sizeof(dres));
    dreq.booking_id          = bk.booking_id;
    dreq.settlement_batch_id = 1u;
    dreq.corridor_id         = bk.corridor_id;
    dreq.fare_band           = (uint8_t)(bk.fare_tier + 1u);
    memcpy(dreq.subject_id, bk.subject_id, RAIL_COMP_UUID_LEN);
    rail_web__copy_cstr(dreq.responsible_toc_code, sizeof(dreq.responsible_toc_code), bk.toc_primary);
    rail_web__copy_cstr(dreq.origin_crs, sizeof(dreq.origin_crs), bk.origin_crs);
    rail_web__copy_cstr(dreq.dest_crs, sizeof(dreq.dest_crs), bk.dest_crs);

    dreq.dr_req.regime              = rail_web__claim_scheme(&bk);
    dreq.dr_req.ticket_kind         = bk.is_return ? RAIL_TICKET_RETURN : RAIL_TICKET_SINGLE;
    dreq.dr_req.cause               = RAIL_CAUSE_OPERATOR_FAULT;
    dreq.dr_req.currency            = bk.currency;
    dreq.dr_req.ticket_price_minor  = bk.net_fare_minor;
    dreq.dr_req.delay_minutes       = (uint32_t)delay_i;
    dreq.dr_req.travel_utc_ms       = rail_web__sat_sub_u64(now_ms, UINT64_C(3600000));
    dreq.dr_req.claim_utc_ms        = now_ms;
    dreq.dr_req.journey_abandoned   = abandoned;
    dreq.dr_req.travelled_on_ticket = !abandoned;
    /* Share one idempotency key across the passenger and mobile endpoints. */
    (void)snprintf(dreq.idempotency_key, sizeof(dreq.idempotency_key),
                   "DR-%llu", (unsigned long long)bk.booking_id);

    err = rail_pay_process_delay_repay(srv->cfg.payments, &dreq, now_ms, &dres);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), err == RAIL_ERR_CONFLICT
            ? "A claim has already been submitted for this booking. No second payment was made."
            : "Could not submit this claim. Check the booking and recorded delay.");
        return (err == RAIL_ERR_CONFLICT) ? 409u : 400u;
    }
    if (dres.journal_id != 0u) {
        atomic_fetch_add_explicit(&srv->ledger_journals_cache, 1u, memory_order_relaxed);
    }
    (void)rail_buf_printf(
        body,
        "{\"approved\":%s,\"booking_id\":%llu,\"toc\":\"%s\",\"delay_minutes\":%u,"
        "\"refund_bps\":%u,\"payout_minor\":%lld,\"currency\":\"%s\",\"ledger_journal_id\":%llu,\"reason_code\":",
        dres.dr_res.approved ? "true" : "false", (unsigned long long)bk.booking_id,
        bk.toc_primary, (unsigned)dreq.dr_req.delay_minutes,
        (unsigned)dres.dr_res.refund_bps, (long long)dres.dr_res.payout_minor,
        (bk.currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
        (unsigned long long)dres.journal_id);
    (void)rail_http_json_str(body, dres.dr_res.reason_code);
    (void)rail_buf_put_char(body, '}');
    return 200u;
}

static uint16_t rail_web__wallet_auth_and_load(rail_web_server_t *srv,
                                               const rail_http_req_t *req,
                                               rail_store_booking_t *out_bk,
                                               rail_eticket_t *out_etk,
                                               rail_buf_t *body)
{
    char     utn[20];
    uint64_t aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t  auth_sub[RAIL_COMP_UUID_LEN];
    bool     has_auth = (req->hdr_auth.len > 0u);

    utn[0] = '\0';
    (void)rail_http_query_get(req->query, "utn", utn, sizeof(utn));
    if (utn[0] == '\0' || !rail_web__alnum_safe(utn)) {
        (void)rail_http_json_error(body, "INVALID_UTN", "Valid alphanumeric ?utn= required");
        return 400u;
    }
    if (has_auth || !srv->cfg.dev_mode) {
        if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, auth_sub)) {
            rail_secure_zero(auth_sub, sizeof(auth_sub));
            (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
            return 401u;
        }
    }
    memset(out_bk, 0, sizeof(*out_bk));
    if (rail_store_ticket_get_by_utn(srv->cfg.store, utn, out_bk) != RAIL_OK) {
        rail_secure_zero(auth_sub, sizeof(auth_sub));
        (void)rail_http_json_error(body, "NOT_FOUND", "Unknown ticket UTN");
        return 404u;
    }
    if (has_auth || !srv->cfg.dev_mode) {
        bool owner_ok = rail_ct_equal(out_bk->subject_id, auth_sub, RAIL_COMP_UUID_LEN);
        rail_secure_zero(auth_sub, sizeof(auth_sub));
        if (!owner_ok) {
            (void)rail_http_json_error(body, "OWNERSHIP_DENIED",
                                       "Ticket does not belong to authenticated passenger");
            return 403u;
        }
    }
    if (out_bk->status != RAIL_BOOK_CONFIRMED) {
        (void)rail_http_json_error(body, "TICKET_INACTIVE", "Only confirmed tickets can be downloaded");
        return 403u;
    }
    memset(out_etk, 0, sizeof(*out_etk));
    if (rail_pay_eticket_issue(srv->cfg.payments, out_bk,
                               rail_web__sat_sub_u64(out_bk->created_utc_ms, 60000u),
                               rail_web__sat_add_u64(out_bk->created_utc_ms, UINT64_C(86400000)),
                               out_etk) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Failed to reconstruct signed eTicket");
        return 500u;
    }
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_apple_wallet(rail_web_server_t *srv,
                                           const rail_http_req_t *req,
                                           rail_arena_t *arena,
                                           rail_buf_t *body,
                                           bool *out_is_pkpass,
                                           char out_disp[96])
{
    rail_store_booking_t        bk;
    rail_eticket_t              etk;
    rail_store_service_timing_t tm;
    rail_seat_meta_t            smeta;
    char                        fmt[16], seat_lbl[16];
    bool                        has_tm, want_pkpass;
    uint16_t                    st;
    rail_err_t                  err;

    *out_is_pkpass = false;
    out_disp[0]    = '\0';
    st = rail_web__wallet_auth_and_load(srv, req, &bk, &etk, body);
    if (st != 200u) return st;

    fmt[0] = '\0';
    (void)rail_http_query_get(req->query, "format", fmt, sizeof(fmt));
    want_pkpass = rail_http_str_ieq(rail_str_from_cstr(fmt), "pkpass");

    has_tm = (rail_store_service_timing_get(srv->cfg.store, bk.route_train_date, &tm) == RAIL_OK);
    rail_web__current_seat(&bk, &smeta);
    if (smeta.active) {
        (void)snprintf(seat_lbl, sizeof(seat_lbl), "%c-%u%c",
                       smeta.coach_letter, (unsigned)smeta.row_num, smeta.seat_letter);
    } else {
        rail_web__copy_cstr(seat_lbl, sizeof(seat_lbl), "Unassigned");
    }

    err = rail_wallet_build_apple_pkpass(
        &bk, &etk, has_tm ? &tm : NULL, srv->cfg.ext_stations,
        srv->apple_wallet_key, NULL, seat_lbl, want_pkpass, arena, body, out_disp);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, want_pkpass ? "ZIP_ERR" : rail_err_str(err),
                                   "Apple Wallet pass generation failed");
        return 500u;
    }
    if (want_pkpass) *out_is_pkpass = true;
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_google_wallet(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            rail_arena_t *arena,
                                            rail_buf_t *body)
{
    rail_store_booking_t bk;
    rail_eticket_t       etk;
    rail_seat_meta_t     smeta;
    char                 seat_lbl[16];
    uint16_t             st;
    rail_err_t           err;

    st = rail_web__wallet_auth_and_load(srv, req, &bk, &etk, body);
    if (st != 200u) return st;

    rail_web__current_seat(&bk, &smeta);
    if (smeta.active) {
        (void)snprintf(seat_lbl, sizeof(seat_lbl), "%c-%u%c",
                       smeta.coach_letter, (unsigned)smeta.row_num, smeta.seat_letter);
    } else {
        rail_web__copy_cstr(seat_lbl, sizeof(seat_lbl), "Unassigned");
    }

    err = rail_wallet_build_google_jwt(
        &bk, &etk, srv->google_wallet_key, seat_lbl,
        smeta.active ? smeta.coach_letter : '-',
        rail_unix_ms_now(), arena, body);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Google Wallet JWT generation failed");
        return 500u;
    }
    return 200u;
}

/* ---- Wave G2a: 3FA UK Parliamentary Select Committee Oversight & Guiding-Star APIs ---- */

static RAIL_COLD uint16_t rail_web__api_gov_challenge(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            rail_buf_t *body)
{
    const char               *js = (const char *)req->body;
    size_t                    jl = req->body_len;
    char                      user[48], mac_hex[65];
    rail_gov_3fa_challenge_t  ch;
    uint64_t                  now_ms = rail_unix_ms_now();
    rail_err_t                err;

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin challenge blocked");
        return 403u;
    }
    rail_web__copy_cstr(user, sizeof(user), "select_committee");
    if (js && jl > 0u) {
        if (js[0] == '{') {
            (void)rail_json_find_str(js, jl, "username", user, sizeof(user), NULL);
        } else {
            rail_str_t form = { js, jl };
            (void)rail_http_query_get(form, "username", user, sizeof(user));
        }
    }
    if (user[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID", "username required");
        return 400u;
    }
    memset(&ch, 0, sizeof(ch));
    err = rail_gov_3fa_issue_challenge(srv->cfg.kek_ring, user, now_ms, &ch);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "3FA challenge generation failed");
        return (err == RAIL_ERR_INVALID) ? 400u : 500u;
    }
    (void)rail_hex_encode(ch.mac, sizeof(ch.mac), mac_hex, sizeof(mac_hex));
    (void)rail_buf_put_cstr(body, "{\"challenge_hex\":");
    (void)rail_http_json_str(body, ch.challenge_hex);
    (void)rail_buf_put_cstr(body, ",\"username\":");
    (void)rail_http_json_str(body, ch.username);
    (void)rail_buf_printf(
        body,
        ",\"issued_utc_ms\":%llu,\"expires_utc_ms\":%llu,\"mac_hex\":\"%s\"}",
        (unsigned long long)ch.issued_utc_ms,
        (unsigned long long)ch.expires_utc_ms,
        mac_hex);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_gov_login(rail_web_server_t *srv,
                                        const rail_http_req_t *req,
                                        bool is_tls,
                                        rail_buf_t *body,
                                        char set_cookie_buf[320])
{
    const char               *js = (const char *)req->body;
    size_t                    jl = req->body_len;
    char                      user[48], pw[96], totp_s[16];
    char                      ch_hex[40], mac_hex[72], proof_hex[72];
    int64_t                   totp_i = -1, iss_i = 0, exp_i = 0;
    bool                      has_totp = false;
    uint32_t                  totp_u = 1000000u;
    rail_gov_3fa_challenge_t  ch;
    uint8_t                   hw_proof[32];
    rail_op_account_t         acct;
    rail_op_account_t        *acct_ptr = NULL;
    rail_op_principal_t       principal;
    uint64_t                  matched_step = 0u;
    uint64_t                  now_ms = rail_unix_ms_now();
    char                      sess_tok[220], csrf_hex[65];
    size_t                    dl = 0u;
    rail_err_t                err;
    uint16_t                  http_st = 200u;

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin 3FA login blocked");
        return 403u;
    }

    memset(&ch, 0, sizeof(ch));
    memset(hw_proof, 0, sizeof(hw_proof));
    memset(&acct, 0, sizeof(acct));
    memset(&principal, 0, sizeof(principal));
    user[0] = pw[0] = totp_s[0] = ch_hex[0] = mac_hex[0] = proof_hex[0] = '\0';
    sess_tok[0] = csrf_hex[0] = '\0';

    if (js && jl > 0u) {
        if (js[0] == '{') {
            (void)rail_json_find_str(js, jl, "username", user, sizeof(user), NULL);
            (void)rail_json_find_str(js, jl, "password", pw, sizeof(pw), NULL);
            (void)rail_json_find_str(js, jl, "challenge_hex", ch_hex, sizeof(ch_hex), NULL);
            (void)rail_json_find_str(js, jl, "mac_hex", mac_hex, sizeof(mac_hex), NULL);
            (void)rail_json_find_str(js, jl, "hw_proof_hex", proof_hex, sizeof(proof_hex), NULL);
            (void)rail_json_find_i64(js, jl, "issued_utc_ms", &iss_i);
            (void)rail_json_find_i64(js, jl, "expires_utc_ms", &exp_i);
            if (rail_json_find_i64(js, jl, "totp_code", &totp_i) ||
                rail_json_find_i64(js, jl, "totp", &totp_i)) {
                has_totp = true;
            } else if (rail_json_find_str(js, jl, "totp_code", totp_s, sizeof(totp_s), NULL) ||
                       rail_json_find_str(js, jl, "totp", totp_s, sizeof(totp_s), NULL)) {
                uint64_t u = 0u;
                if (rail_http_parse_u64_strict(rail_str_from_cstr(totp_s), &u) && u <= 999999u) {
                    totp_i = (int64_t)u; has_totp = true;
                }
            }
        } else {
            rail_str_t form = { js, jl };
            char       iss_s[24], exp_s[24];
            uint64_t   u = 0u;
            iss_s[0] = exp_s[0] = '\0';
            (void)rail_http_query_get(form, "username", user, sizeof(user));
            (void)rail_http_query_get(form, "password", pw, sizeof(pw));
            (void)rail_http_query_get(form, "challenge_hex", ch_hex, sizeof(ch_hex));
            (void)rail_http_query_get(form, "mac_hex", mac_hex, sizeof(mac_hex));
            (void)rail_http_query_get(form, "hw_proof_hex", proof_hex, sizeof(proof_hex));
            if (rail_http_query_get(form, "issued_utc_ms", iss_s, sizeof(iss_s)) &&
                rail_http_parse_u64_strict(rail_str_from_cstr(iss_s), &u)) {
                iss_i = (int64_t)u;
            }
            if (rail_http_query_get(form, "expires_utc_ms", exp_s, sizeof(exp_s)) &&
                rail_http_parse_u64_strict(rail_str_from_cstr(exp_s), &u)) {
                exp_i = (int64_t)u;
            }
            if ((rail_http_query_get(form, "totp_code", totp_s, sizeof(totp_s)) ||
                 rail_http_query_get(form, "totp", totp_s, sizeof(totp_s))) &&
                rail_http_parse_u64_strict(rail_str_from_cstr(totp_s), &u) && u <= 999999u) {
                totp_i = (int64_t)u; has_totp = true;
            }
        }
    }
    if (has_totp && totp_i >= 0 && totp_i <= 999999) totp_u = (uint32_t)totp_i;

    rail_web__copy_cstr(ch.username, sizeof(ch.username), user);
    ch.issued_utc_ms  = (iss_i > 0) ? (uint64_t)iss_i : 0u;
    ch.expires_utc_ms = (exp_i > 0) ? (uint64_t)exp_i : 0u;
    if (strlen(ch_hex) == 32u &&
        rail_hex_decode(ch_hex, 32u, ch.challenge, sizeof(ch.challenge), &dl) == RAIL_OK && dl == 16u) {
        (void)rail_hex_encode(ch.challenge, 16u, ch.challenge_hex, sizeof(ch.challenge_hex));
    }
    dl = 0u;
    if (strlen(mac_hex) == 64u &&
        rail_hex_decode(mac_hex, 64u, ch.mac, sizeof(ch.mac), &dl) != RAIL_OK) {
        memset(ch.mac, 0, sizeof(ch.mac));
    }
    dl = 0u;
    if (strlen(proof_hex) == 64u &&
        rail_hex_decode(proof_hex, 64u, hw_proof, sizeof(hw_proof), &dl) != RAIL_OK) {
        memset(hw_proof, 0, sizeof(hw_proof));
    }

    if (!rail_web__pbkdf2_acquire(srv)) {
        (void)rail_http_json_error(body, "SERVER_BUSY",
                                   "Auth verification pool saturated; retry shortly");
        http_st = 503u;
        goto cleanup;
    }

    if (user[0] != '\0' && rail_store_op_find_account(srv->cfg.store, user, &acct) == RAIL_OK) {
        acct_ptr = &acct;
    }

    err = rail_gov_3fa_verify_full(srv->cfg.kek_ring, &srv->gov_3fa_replay,
                                   acct_ptr, &ch, pw, strlen(pw), totp_u,
                                   hw_proof, now_ms, &matched_step);
    rail_web__pbkdf2_release(srv);
    rail_secure_zero(pw, sizeof(pw));
    rail_secure_zero(totp_s, sizeof(totp_s));
    rail_secure_zero(proof_hex, sizeof(proof_hex));
    rail_secure_zero(hw_proof, sizeof(hw_proof));

    if (err != RAIL_OK) {
        /* Only mutate lockout state for real GOV_OVERSIGHT accounts not already locked (zero oracle/DoS!) */
        if (acct_ptr && acct.role == RAIL_OP_ROLE_GOV_OVERSIGHT && err != RAIL_ERR_LOCKED) {
            uint32_t   fails = acct.failed_attempts + 1u;
            uint64_t   luntil = acct.locked_until_utc_ms;
            rail_err_t uerr;
            if (fails >= 5u) luntil = rail_web__sat_add_u64(now_ms, UINT64_C(1800000));
            uerr = rail_store_op_update_auth_state(srv->cfg.store, acct.operator_id,
                                                   fails, luntil, acct.last_totp_step);
            (void)uerr;
        }
        {
            rail_comp_audit_event_t ev = (err == RAIL_ERR_LOCKED)
                                             ? RAIL_AUDIT_OP_LOCKOUT : RAIL_AUDIT_OP_LOGIN_FAIL;
            rail_err_t aerr = rail_store_audit_append(
                srv->cfg.store, srv->cfg.kek_ring, ev, err,
                user[0] ? user : "unknown", strlen(user[0] ? user : "unknown"),
                NULL, "GOV_3FA", 7u, now_ms, NULL);
            (void)aerr;
        }
        /* Uniform 401 UNAUTHORIZED (never leak 423 vs 401 existence/lockout oracle!) */
        (void)rail_http_json_error(body, "UNAUTHORIZED",
                                   "3FA verification failed");
        http_st = 401u;
        goto cleanup;
    }

    /* Persist single-use TOTP watermark & reset brute-force counter */
    err = rail_store_op_update_auth_state(srv->cfg.store, acct.operator_id, 0u, 0u, matched_step);
    if (err == RAIL_ERR_CONFLICT) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Invalid credentials");
        http_st = 401u;
        goto cleanup;
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "STORAGE_ERR", "Failed to update 3FA auth watermark");
        http_st = 500u;
        goto cleanup;
    }

    principal.operator_id      = acct.operator_id;
    rail_web__copy_cstr(principal.entity_code, sizeof(principal.entity_code), acct.entity_code);
    principal.role             = RAIL_OP_ROLE_GOV_OVERSIGHT;
    principal.mfa_verified     = true;
    principal.issued_utc_ms    = now_ms;
    principal.last_seen_utc_ms = now_ms;
    principal.abs_exp_utc_ms   = rail_web__sat_add_u64(now_ms, RAIL_GOV_SESSION_ABS_MS);
    if (rail_csprng(principal.jti, sizeof(principal.jti)) != RAIL_OK ||
        rail_op_session_sign(srv->cfg.kek_ring->op_session_key, &principal,
                             sess_tok, sizeof(sess_tok), NULL) != RAIL_OK ||
        rail_op_csrf_token(srv->cfg.kek_ring->op_session_key, principal.jti, csrf_hex) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "3FA session mint failed");
        http_st = 500u;
        goto cleanup;
    }
    {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_OP_LOGIN_OK, RAIL_OK,
            user, strlen(user), NULL, "GOV_3FA", 7u, now_ms, NULL);
        (void)aerr;
    }

    (void)snprintf(set_cookie_buf, 320u,
                   "%s=%s; Path=/; Max-Age=7200; HttpOnly; SameSite=Strict%s",
                   rail_web__gov_cookie_name(is_tls), sess_tok, is_tls ? "; Secure" : "");
    (void)rail_buf_printf(
        body,
        "{\"authenticated\":true,\"operator_id\":%llu,\"role\":\"GOV_OVERSIGHT\","
        "\"entity\":\"%s\",\"read_only\":true,\"mfa_3fa_verified\":true,\"csrf_token\":\"%s\"}",
        (unsigned long long)principal.operator_id, principal.entity_code, csrf_hex);
    http_st = 200u;

cleanup:
    rail_secure_zero(pw, sizeof(pw));
    rail_secure_zero(totp_s, sizeof(totp_s));
    rail_secure_zero(proof_hex, sizeof(proof_hex));
    rail_secure_zero(hw_proof, sizeof(hw_proof));
    rail_secure_zero(&acct, sizeof(acct));
    rail_secure_zero(sess_tok, sizeof(sess_tok));
    rail_secure_zero(csrf_hex, sizeof(csrf_hex));
    return http_st;
}

static RAIL_COLD uint16_t rail_web__api_gov_logout(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         bool is_tls,
                                         bool require_csrf_strict,
                                         rail_buf_t *body,
                                         char set_cookie_buf[320])
{
    rail_op_principal_t p;
    uint64_t            now_ms = rail_unix_ms_now();

    if (!rail_http_origin_matches_host(req)) {
        (void)rail_http_json_error(body, "CSRF_ORIGIN", "Cross-origin 3FA logout blocked");
        return 403u;
    }

    if (rail_web__gov_verify_cookie(srv, req, is_tls, &p)) {
        char csrf_cand[80];
        csrf_cand[0] = '\0';
        if (req->hdr_csrf.len > 0u && req->hdr_csrf.len < sizeof(csrf_cand)) {
            memcpy(csrf_cand, req->hdr_csrf.ptr, req->hdr_csrf.len);
            csrf_cand[req->hdr_csrf.len] = '\0';
        } else if (req->body && req->body_len > 0u) {
            const char *js = (const char *)req->body;
            if (js[0] == '{') {
                (void)rail_json_find_str(js, req->body_len, "csrf_token",
                                         csrf_cand, sizeof(csrf_cand), NULL);
            } else {
                rail_str_t form = { js, req->body_len };
                (void)rail_http_query_get(form, "csrf_token", csrf_cand, sizeof(csrf_cand));
            }
        }
        if (require_csrf_strict || csrf_cand[0] != '\0') {
            bool ok = (csrf_cand[0] != '\0') &&
                      rail_op_csrf_verify(srv->cfg.kek_ring->op_session_key,
                                          p.jti, csrf_cand, strlen(csrf_cand));
            rail_secure_zero(csrf_cand, sizeof(csrf_cand));
            if (!ok) {
                (void)rail_http_json_error(body, "CSRF_INVALID",
                                           "Valid session-bound CSRF token required for 3FA logout");
                return 403u;
            }
        }
        rail_secure_zero(csrf_cand, sizeof(csrf_cand));
        {
            rail_err_t rerr = rail_op_revoke_jti_at(&srv->op_revocations, p.jti, p.abs_exp_utc_ms, now_ms);
            rail_err_t aerr = rail_store_audit_append(
                srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_OP_LOGOUT,
                rerr, p.entity_code, strlen(p.entity_code),
                NULL, "GOV_3FA", 7u, now_ms, NULL);
            if (rerr != RAIL_OK) {
                (void)rail_http_json_error(body, "SESSION_BUSY", "Sign out failed. Try again.");
                return 503u;
            }
            (void)aerr;
        }
    }
    (void)snprintf(set_cookie_buf, 320u,
                   "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict%s",
                   rail_web__gov_cookie_name(is_tls), is_tls ? "; Secure" : "");
    (void)rail_buf_put_cstr(body, "{\"logged_out\":true,\"role\":\"GOV_OVERSIGHT\"}");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_gov_oversight(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            bool is_tls,
                                            rail_arena_t *arena,
                                            rail_buf_t *body,
                                            bool *out_is_csv,
                                            char out_disp[96])
{
    rail_op_principal_t         p;
    rail_store_gov_oversight_t *rep;
    char                        fmt_s[16];
    uint64_t                    now_ms = rail_unix_ms_now();
    bool                        lbal;
    rail_err_t                  err;

    *out_is_csv = false;
    out_disp[0] = '\0';

    if (!rail_web__gov_verify_cookie(srv, req, is_tls, &p)) {
        rail_op_principal_t op_p;
        if (rail_web__op_verify_cookie(srv, req, is_tls, &op_p)) {
            (void)rail_http_json_error(body, "GOV_OVERSIGHT_REQUIRED",
                                       "3FA UK Parliamentary Select Committee session required");
            return 403u;
        }
        (void)rail_http_json_error(body, "UNAUTHORIZED", "3FA Parliamentary session required");
        return 401u;
    }

    rep = RAIL_ARENA_PUSH(arena, rail_store_gov_oversight_t);
    if (!rep) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }

    err = rail_store_gov_oversight_query(srv->cfg.store, &p, now_ms, rep);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Gov oversight query failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }

    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_GOV_QUERY, now_ms,
                             p.operator_id, rep->total_bookings, rep->total_gross_gbp_p, 200, "GOV");
    lbal = (atomic_load_explicit(&srv->ledger_balanced_cache, memory_order_acquire) != 0u);

    fmt_s[0] = '\0';
    (void)rail_http_query_get(req->query, "format", fmt_s, sizeof(fmt_s));
    if (rail_http_str_ieq(rail_str_from_cstr(fmt_s), "csv")) {
        (void)rail_buf_put_cstr(
            body,
            "section,corridor_id,origin_crs,dest_crs,toc_code,dist_miles,bookings_count,"
            "gross_fare_p,pence_per_mile_x10,pence_per_km_x10,delay_repay_p,avg_delay_min,"
            "cancelled_count,electrified_25kv\r\n");
        (void)rail_buf_printf(
            body,
            "NATIONAL_SUMMARY,ALL,UK,UK,GOV,%lld,%lld,%lld,%lld,%lld,%lld,0,%u,%u\r\n",
            (long long)rep->total_passenger_miles, (long long)rep->total_bookings,
            (long long)rep->total_gross_gbp_p, (long long)rep->avg_pence_per_mile_x10,
            (long long)rep->avg_pence_per_km_x10, (long long)rep->delay_repay_paid_p,
            (unsigned)rep->cancelled_count, (unsigned)rep->electrified_bps);
        for (size_t i = 0u; i < rep->corridor_count; ++i) {
            const rail_store_gov_corridor_kpi_t *c = &rep->corridors[i];
            (void)rail_buf_printf(body, "CORRIDOR,%u,", (unsigned)c->corridor_id);
            (void)rail_csv_escape(body, c->origin_crs, strlen(c->origin_crs));
            (void)rail_buf_put_char(body, ',');
            (void)rail_csv_escape(body, c->dest_crs, strlen(c->dest_crs));
            (void)rail_buf_put_char(body, ',');
            (void)rail_csv_escape(body, c->toc_code, strlen(c->toc_code));
            (void)rail_buf_printf(
                body,
                ",%u,%lld,%lld,%lld,%lld,%lld,%u,%u,%s\r\n",
                (unsigned)c->dist_miles, (long long)c->bookings_count,
                (long long)c->gross_fare_p, (long long)c->pence_per_mile_x10,
                (long long)c->pence_per_km_x10, (long long)c->delay_repay_p,
                (unsigned)c->avg_delay_min, (unsigned)c->cancelled_count,
                c->electrified_25kv ? "true" : "false");
        }
        if (body->truncated) return 500u;
        *out_is_csv = true;
        rail_web__copy_cstr(out_disp, 96u,
                            "attachment; filename=\"uk_rail_select_committee_oversight.csv\"");
        return 200u;
    }

    (void)rail_buf_printf(
        body,
        "{\"role\":\"GOV_OVERSIGHT\",\"read_only\":true,\"zero_pii_firewall\":true,"
        "\"epoch_sha256\":\"%s\",\"rssb_exit_denials\":0,\"ledger_balanced\":%s,"
        "\"total_bookings\":%lld,\"total_gross_gbp_p\":%lld,\"total_gross_eur_c\":%lld,"
        "\"total_passenger_km\":%lld,\"total_passenger_miles\":%lld,"
        "\"avg_pence_per_mile_x10\":%lld,\"avg_pence_per_km_x10\":%lld,"
        "\"carrier_orcats_p\":%lld,\"infra_nr_vuc_p\":%lld,\"infra_nr_icc_p\":%lld,"
        "\"infra_hs1_p\":%lld,\"infra_hxi_et_p\":%lld,\"sfo_station_p\":%lld,"
        "\"retail_comm_p\":%lld,\"delay_repay_paid_p\":%lld,\"delay_repay_bps_of_rev\":%u,"
        "\"attribution_conserved\":%s,\"services_tracked\":%u,\"on_time_count\":%u,"
        "\"ppm_count\":%u,\"delayed_15_plus\":%u,\"cancelled_count\":%u,"
        "\"ppm_bps\":%u,\"casl_bps\":%u,\"consist_swaps_count\":%u,"
        "\"disabled_railcard_count\":%lld,\"electrified_pax_km\":%lld,\"electrified_bps\":%u,"
        "\"co2_saved_vs_car_kg\":%lld,\"co2_saved_vs_flight_kg\":%lld,\"corridors\":[",
        srv->rule_epoch.hex, lbal ? "true" : "false",
        (long long)rep->total_bookings, (long long)rep->total_gross_gbp_p,
        (long long)rep->total_gross_eur_c, (long long)rep->total_passenger_km,
        (long long)rep->total_passenger_miles, (long long)rep->avg_pence_per_mile_x10,
        (long long)rep->avg_pence_per_km_x10, (long long)rep->carrier_orcats_p,
        (long long)rep->infra_nr_vuc_p, (long long)rep->infra_nr_icc_p,
        (long long)rep->infra_hs1_p, (long long)rep->infra_hxi_et_p,
        (long long)rep->sfo_station_p, (long long)rep->retail_comm_p,
        (long long)rep->delay_repay_paid_p, (unsigned)rep->delay_repay_bps_of_rev,
        rep->attribution_conserved ? "true" : "false",
        (unsigned)rep->services_tracked, (unsigned)rep->on_time_count,
        (unsigned)rep->ppm_count, (unsigned)rep->delayed_15_plus,
        (unsigned)rep->cancelled_count, (unsigned)rep->ppm_bps,
        (unsigned)rep->casl_bps, (unsigned)rep->consist_swaps_count,
        (long long)rep->disabled_railcard_count, (long long)rep->electrified_pax_km,
        (unsigned)rep->electrified_bps, (long long)rep->co2_saved_vs_car_kg,
        (long long)rep->co2_saved_vs_flight_kg);
    for (size_t i = 0u; i < rep->corridor_count; ++i) {
        const rail_store_gov_corridor_kpi_t *c = &rep->corridors[i];
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"corridor_id\":%u,\"origin_crs\":\"%s\",\"dest_crs\":\"%s\","
            "\"toc_code\":\"%s\",\"dist_km\":%u,\"dist_miles\":%u,"
            "\"bookings_count\":%lld,\"suppressed_small_cell\":%s,"
            "\"gross_fare_p\":%lld,\"pence_per_mile_x10\":%lld,\"pence_per_km_x10\":%lld,"
            "\"delay_repay_p\":%lld,\"avg_delay_min\":%u,\"cancelled_count\":%u,"
            "\"electrified_25kv\":%s}",
            (unsigned)c->corridor_id, c->origin_crs, c->dest_crs, c->toc_code,
            (unsigned)c->dist_km, (unsigned)c->dist_miles,
            (long long)c->bookings_count, c->suppressed_small_cell ? "true" : "false",
            (long long)c->gross_fare_p, (long long)c->pence_per_mile_x10,
            (long long)c->pence_per_km_x10, (long long)c->delay_repay_p,
            (unsigned)c->avg_delay_min, (unsigned)c->cancelled_count,
            c->electrified_25kv ? "true" : "false");
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static bool rail_web__toc_electrified(rail_uk_toc_id_t tid)
{
    return (tid != RAIL_TOC_XC && tid != RAIL_TOC_EMR &&
            tid != RAIL_TOC_TFW && tid != RAIL_TOC_CHILTERN);
}

static const char *rail_web__crowd_level_str(uint8_t lvl)
{
    if (lvl == (uint8_t)RAIL_CROWD_BUSY)     return "BUSY";
    if (lvl == (uint8_t)RAIL_CROWD_MODERATE) return "MODERATE";
    return "QUIET";
}

/* Read-only projections must see a saved formation after eviction or restart.
 * Never allocate a live cache slot for a hypothetical train. */
static rail_err_t rail_web__snapshot_train(rail_web_server_t *srv, const char *rtd,
                                             rail_arena_t *arena, rail_seat_inventory_t **out)
{
    uint32_t st = rail_web__rtd_stripe(rail_web__rtd_hash(rtd));
    rail_seat_inventory_t *snap = RAIL_ARENA_PUSH(arena, rail_seat_inventory_t);
    rail_err_t err = RAIL_OK;
    if (!snap) return RAIL_ERR_NOMEM;
    rail_mutex_lock(&srv->seat_stripes[st].mu);
    rail_web_inv_slot_t *sl = rail_web__find_inv_locked(srv, st, rtd);
    if (sl && (sl->inv.inv_persisted || sl->inv.hold_count)) memcpy(snap, &sl->inv, sizeof(*snap));
    else if (sl) err = RAIL_ERR_NOT_FOUND; /* Preview only. Use the latest route plan. */
    else err = rail_store_seat_inv_load(srv->cfg.store, rtd, snap);
    rail_mutex_unlock(&srv->seat_stripes[st].mu);
    *out = err == RAIL_OK ? snap : NULL;
    return err == RAIL_ERR_NOT_FOUND ? RAIL_OK : err;
}

static uint16_t rail_web__api_split_tickets(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            rail_arena_t *arena,
                                            rail_buf_t *body)
{
    char                      from_s[8], to_s[8], tier_s[16], rc_s[8], rtd_s[48], pax_s[8];
    rail_uk_fare_tier_t       tier = RAIL_FARE_ANYTIME;
    const rail_uk_railcard_t *rc_ptr = NULL;
    rail_uk_split_result_t    sp;
    rail_uk_co2_estimate_t    co2;
    rail_store_coach_crowd_t  crowds[16];
    size_t                    ccnt = 0u;
    uint32_t                  tot_dist = 0u, pax = 1u;
    bool                      elec = true;
    rail_err_t                err;

    rc_s[0] = rtd_s[0] = pax_s[0] = '\0';

    (void)rail_http_query_get(req->query, "from", from_s, sizeof(from_s));
    (void)rail_http_query_get(req->query, "to", to_s, sizeof(to_s));
    if (!from_s[0]) rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
    if (!to_s[0]) rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
    (void)rail_http_query_get(req->query, "tier", tier_s, sizeof(tier_s));
    (void)rail_http_query_get(req->query, "railcard", rc_s, sizeof(rc_s));
    (void)rail_http_query_get(req->query, "rtd", rtd_s, sizeof(rtd_s));
    if (rail_http_query_get(req->query, "passengers", pax_s, sizeof(pax_s))) {
        uint64_t u = 0u;
        if (rail_http_parse_u64_strict(rail_str_from_cstr(pax_s), &u) && u >= 1u && u <= 99u) {
            pax = (uint32_t)u;
        }
    }
    (void)rail_web__parse_tier(tier_s, &tier);
    if (rc_s[0] != '\0' && strcmp(rc_s, "NONE") != 0 && strcmp(rc_s, "none") != 0) {
        rc_ptr = rail_uk_find_railcard_by_code(rc_s);
    }

    memset(&sp, 0, sizeof(sp));
    uint16_t skip[RAIL_UK_CORRIDOR_COUNT];
    rail_web__route_calls(srv->cfg.store, skip);
    char peak[8];
    bool is_peak = tier == RAIL_FARE_ANYTIME;
    if (rail_http_query_get(req->query, "peak", peak, sizeof(peak)))
        is_peak = peak[0] == '1' || rail_http_str_ieq(rail_str_from_cstr(peak), "true");
    char date[16] = "2026-06-15";
    rail_uk_search_req_t timing = {0};
    if (!rail_web__schedule(req, date, &is_peak, &timing, NULL)) return rail_web__bad_time(body);
    err = rail_uk_find_split_ticket_timed(skip, from_s, to_s, tier,
                                          rc_ptr ? rc_ptr->id : RAIL_RC_NONE, &timing, &sp);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Split-ticket optimization failed");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 400u;
    }

    for (uint8_t i = 0u; i < sp.split_count; ++i) tot_dist += sp.legs[i].dist_km;
    if (sp.split_count > 0u) elec = rail_web__toc_electrified(sp.legs[0].toc_id);
    memset(&co2, 0, sizeof(co2));
    if (rail_uk_calc_co2_grams(tot_dist, elec, pax, &co2) != RAIL_OK) {
        memset(&co2, 0, sizeof(co2));
    }

    /* A generic quote uses the assigned fleet without touching the database. */
    {
        uint64_t cmask = sp.same_seat_leg_mask ? sp.same_seat_leg_mask : 1u;
        rail_seat_inventory_t *snap = NULL;
        if (rtd_s[0]) {
            err = rail_web__snapshot_train(srv, rtd_s, arena, &snap);
            if (err != RAIL_OK) {
                (void)rail_http_json_error(body, rail_err_str(err), "Cannot read coach occupancy");
                return 503u;
            }
        } else {
            (void)snprintf(rtd_s, sizeof(rtd_s), "%s-%s", sp.origin_crs, sp.dest_crs);
        }
        if (snap) {
            if (rail_store_coach_crowding(snap, cmask, crowds, 16u, &ccnt) != RAIL_OK) {
                (void)rail_http_json_error(body, "INVALID_MASK", "Journey does not match train");
                return 400u;
            }
        } else {
            uint16_t cid = 0u;
            (void)rail_web__derive_corridor_from_rtd(rtd_s, &cid);
            const rail_rolling_stock_spec_t *rk = rail_stock_get_spec(
                rail_web__route_stock(cid, rail_store_route(srv->cfg.store, cid)));
            if (rk && rk->coach_letters) {
                uint8_t nc = (rk->coach_count > 11u) ? 11u : rk->coach_count;
                for (uint8_t c = 0u; c < nc; ++c) {
                    uint16_t s0  = rk->coach_starts[c];
                    uint16_t s1  = rk->coach_starts[c + 1u];
                    uint16_t cap = (s1 > s0) ? (uint16_t)(s1 - s0) : 0u;
                    memset(&crowds[c], 0, sizeof(crowds[c]));
                    crowds[c].coach_letter   = rk->coach_letters[c];
                    crowds[c].is_first_class = (c < rk->first_class_coaches);
                    crowds[c].active_seats   = cap;
                    crowds[c].occupied_seats = 0u;
                    crowds[c].free_seats     = cap;
                    crowds[c].load_pct       = 0u;
                    crowds[c].crowd_level    = (uint8_t)RAIL_CROWD_QUIET;
                }
                ccnt = (size_t)nc;
            }
        }
    }

    (void)rail_buf_printf(
        body,
        "{\"origin\":\"%s\",\"destination\":\"%s\",\"railcard\":\"%s\","
        "\"through_fare_p\":%lld,\"split_total_p\":%lld,\"savings_p\":%lld,"
        "\"savings_bps\":%u,\"same_seat_leg_mask\":%llu,\"is_split\":%s,"
        "\"nrcot_14_2_valid\":%s,\"split_count\":%u,\"legs\":[",
        sp.origin_crs, sp.dest_crs, rc_ptr ? rc_ptr->rdg_code : "NONE",
        (long long)sp.through_fare_p, (long long)sp.split_total_p,
        (long long)sp.savings_p, (unsigned)sp.savings_bps,
        (unsigned long long)sp.same_seat_leg_mask,
        sp.is_split ? "true" : "false",
        sp.nrcot_14_2_valid ? "true" : "false",
        (unsigned)sp.split_count);
    for (uint8_t i = 0u; i < sp.split_count; ++i) {
        const rail_uk_toc_t *lt = rail_uk_toc_get(sp.legs[i].toc_id);
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"from\":\"%s\",\"to\":\"%s\",\"from_stop_idx\":%u,\"to_stop_idx\":%u,"
            "\"dist_km\":%u,\"fare_p\":%lld,\"toc\":\"%s\"",
            sp.legs[i].from_crs, sp.legs[i].to_crs,
            (unsigned)sp.legs[i].from_stop_idx, (unsigned)sp.legs[i].to_stop_idx,
            (unsigned)sp.legs[i].dist_km, (long long)sp.legs[i].fare_p,
            lt ? lt->entity_code : "GR");
        rail_web__ticket_names(body, sp.legs[i].from_crs, sp.legs[i].to_crs);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_printf(
        body,
        "],\"co2_estimate\":{\"dist_km\":%u,\"electrified_25kv\":%s,\"passengers\":%u,"
        "\"rail_g\":%lld,\"car_g\":%lld,\"flight_g\":%lld,"
        "\"saved_vs_car_g\":%lld,\"saved_vs_flight_g\":%lld},\"coach_crowding\":[",
        (unsigned)tot_dist, elec ? "true" : "false", (unsigned)pax,
        (long long)co2.rail_g, (long long)co2.car_g, (long long)co2.flight_g,
        (long long)co2.saved_vs_car_g, (long long)co2.saved_vs_flight_g);
    for (size_t i = 0u; i < ccnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"coach_letter\":\"%c\",\"is_first_class\":%s,\"active_seats\":%u,"
            "\"occupied_seats\":%u,\"free_seats\":%u,\"load_pct\":%u,\"crowd_level\":\"%s\"}",
            crowds[i].coach_letter, crowds[i].is_first_class ? "true" : "false",
            (unsigned)crowds[i].active_seats, (unsigned)crowds[i].occupied_seats,
            (unsigned)crowds[i].free_seats, (unsigned)crowds[i].load_pct,
            rail_web__crowd_level_str(crowds[i].crowd_level));
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_warroom_simulate(rail_web_server_t *srv,
                                               const rail_http_req_t *req,
                                               bool is_tls,
                                               rail_arena_t *arena,
                                               rail_buf_t *body)
{
    rail_op_principal_t      p;
    uint16_t                 ast;
    const char              *js = (const char *)req->body;
    size_t                   jl = req->body_len;
    char                     rtd[48], toc_s[8], stock_s[32];
    int64_t                  dmin_i = 35;
    bool                     cancel = false, rev = false;
    int32_t                  new_stock_i = -1;
    rail_seat_inventory_t   *inv_snap = NULL;
    rail_store_warroom_sim_t sim;
    uint64_t                 now_ms = rail_unix_ms_now();
    rail_err_t               err;

    /* 100% READ-ONLY simulator: allowed for BOTH Operator and 3FA Gov Oversight + CSRF */
    ast = rail_web__require_op_or_gov_csrf_readonly(srv, req, is_tls, &p, body);
    if (ast != 200u) return ast;

    rail_web__copy_cstr(rtd, sizeof(rtd), "C00-2026-06-15-1100");
    rail_web__copy_cstr(toc_s, sizeof(toc_s),
                        (p.role == RAIL_OP_ROLE_TOC) ? p.entity_code : "GR");
    stock_s[0] = '\0';

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "rtd", rtd, sizeof(rtd), NULL);
        if (rtd[0] == '\0') {
            (void)rail_json_find_str(js, jl, "route_train_date", rtd, sizeof(rtd), NULL);
        }
        (void)rail_json_find_str(js, jl, "toc", toc_s, sizeof(toc_s), NULL);
        (void)rail_json_find_str(js, jl, "new_stock", stock_s, sizeof(stock_s), NULL);
        (void)rail_json_find_bool(js, jl, "cancel", &cancel);
        (void)rail_json_find_bool(js, jl, "reversed", &rev);
        if (rail_json_find_i64(js, jl, "delay_min", &dmin_i) && (dmin_i < 0 || dmin_i > 10080)) {
            (void)rail_http_json_error(body, "INVALID_DELAY", "delay_min out of range");
            return 400u;
        }
    }
    if (stock_s[0] != '\0') {
        rail_rolling_stock_id_t parsed = RAIL_STOCK_CLASS_800_5CAR;
        if (!rail_web__parse_stock(stock_s, &parsed)) {
            (void)rail_http_json_error(body, "INVALID_STOCK", "Unrecognized new_stock code");
            return 400u;
        }
        new_stock_i = (int32_t)parsed;
    }

    rail_seat_inventory_t *scratch_inv = NULL;
    if (new_stock_i >= 0) {
        err = rail_web__snapshot_train(srv, rtd, arena, &inv_snap);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Cannot read train formation");
            return 503u;
        }
        if (inv_snap) {
            const rail_uk_corridor_t *cor = rail_uk_corridor_get(inv_snap->corridor_id);
            const rail_uk_toc_t *toc = cor ? rail_uk_toc_get(cor->toc_id) : NULL;
            if (!toc || rail_op_authorize_tenant(&p, toc->entity_code) != RAIL_OK) {
                (void)rail_http_json_error(body, "TENANT_DENIED", "Train belongs to another operator");
                return 403u;
            }
            scratch_inv = RAIL_ARENA_PUSH(arena, rail_seat_inventory_t);
        }
    }
    memset(&sim, 0, sizeof(sim));
    if (scratch_inv)
        err = rail_store_simulate_disruption_ex(srv->cfg.store, inv_snap, scratch_inv, &p, rtd,
                                                toc_s, (uint32_t)dmin_i, cancel, new_stock_i, rev, now_ms, &sim);
    else
        err = rail_store_simulate_disruption(srv->cfg.store, inv_snap, &p, rtd, toc_s,
                                             (uint32_t)dmin_i, cancel, new_stock_i, rev, now_ms, &sim);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "War-room simulation failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 400u;
    }

    {
        char aff_disp[32];
        if (sim.suppressed_small_cell) {
            rail_web__copy_cstr(aff_disp, sizeof(aff_disp), "<10 (suppressed)");
        } else {
            (void)snprintf(aff_disp, sizeof(aff_disp), "%u", (unsigned)sim.affected_bookings);
        }
        (void)rail_buf_put_cstr(body, "{\"read_only\":true,\"route_train_date\":");
        (void)rail_http_json_str(body, sim.route_train_date);
        (void)rail_buf_printf(
            body,
            ",\"affected_bookings_display\":\"%s\",\"suppressed_small_cell\":%s,"
            "\"projected_repay_minor\":%lld,\"currency\":\"%s\","
            "\"projected_reassigned\":%u,\"projected_prm_preserved\":%u,"
            "\"projected_standing_vouchers\":%u,\"would_trigger_ticket_acceptance\":%s,"
            "\"sim_ns\":%llu}",
            aff_disp, sim.suppressed_small_cell ? "true" : "false",
            (long long)sim.projected_repay_minor,
            (sim.currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (unsigned)sim.projected_reassigned, (unsigned)sim.projected_prm_preserved,
            (unsigned)sim.projected_standing_vouchers,
            sim.would_trigger_ticket_acceptance ? "true" : "false",
            (unsigned long long)sim.sim_ns);
    }
    return 200u;
}

static uint16_t rail_web__api_disruption_policy(rail_web_server_t *srv,
                                                const rail_http_req_t *req,
                                                bool is_tls,
                                                rail_buf_t *body)
{
    rail_op_principal_t         p;
    uint16_t                    ast;
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    rail_cl_disruption_policy_t pol;
    char                        mask_s[32], sig_hex[65];
    int64_t                     v_i = 0, ttl_min = 120;
    uint64_t                    now_ms = rail_unix_ms_now();
    rail_err_t                  err;

    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    memset(&pol, 0, sizeof(pol));
    pol.corridor_mask = 1u;
    rail_web__copy_cstr(pol.disrupted_toc, sizeof(pol.disrupted_toc),
                        (p.role == RAIL_OP_ROLE_TOC) ? p.entity_code : "GR");
    rail_web__copy_cstr(pol.carrying_tocs, sizeof(pol.carrying_tocs), "VT,XC,SR");
    mask_s[0] = '\0';

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "disrupted_toc", pol.disrupted_toc, sizeof(pol.disrupted_toc), NULL);
        (void)rail_json_find_str(js, jl, "carrying_tocs", pol.carrying_tocs, sizeof(pol.carrying_tocs), NULL);
        if (rail_json_find_str(js, jl, "corridor_mask", mask_s, sizeof(mask_s), NULL) && mask_s[0] != '\0') {
            if (!rail_http_parse_u64_hex_or_dec(mask_s, &pol.corridor_mask) || pol.corridor_mask == 0u) {
                (void)rail_http_json_error(body, "INVALID_MASK", "corridor_mask must be non-zero");
                return 400u;
            }
        } else if (rail_json_find_i64(js, jl, "corridor_mask", &v_i) && v_i > 0) {
            pol.corridor_mask = (uint64_t)v_i;
        }
        if (rail_json_find_i64(js, jl, "ttl_min", &ttl_min) && (ttl_min < 1 || ttl_min > 1440)) {
            (void)rail_http_json_error(body, "INVALID_TTL", "ttl_min must be in [1..1440]");
            return 400u;
        }
        if (rail_json_find_i64(js, jl, "version", &v_i) && v_i > 0) {
            pol.version = (uint64_t)v_i;
        }
    }
    {
        bool nr_infra = (p.role == RAIL_OP_ROLE_RAILWAY_OWNER && strcmp(p.entity_code, "NR") == 0);
        if (p.role != RAIL_OP_ROLE_CLEARING_ADMIN && !nr_infra &&
            rail_op_authorize_tenant(&p, pol.disrupted_toc) != RAIL_OK) {
            (void)rail_http_json_error(body, "TENANT_DENIED",
                                       "Operator cannot publish disruption policy for another TOC");
            return 403u;
        }
    }
    if (pol.version == 0u) {
        pol.version = atomic_fetch_add_explicit(&srv->next_disrupt_ver, 1u, memory_order_relaxed);
    }
    pol.valid_until_utc_ms = rail_web__sat_add_u64(now_ms, (uint64_t)ttl_min * UINT64_C(60000));

    err = rail_cl_disruption_policy_sign(srv->cfg.contactless->gate_hmac_key, &pol);
    if (err == RAIL_OK) {
        err = rail_cl_disruption_policy_publish(srv->cfg.contactless,
                                                srv->cfg.contactless->gate_hmac_key,
                                                &pol, now_ms);
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Disruption policy publication failed");
        return (err == RAIL_ERR_CONFLICT) ? 409u : 400u;
    }

    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_MCT_ENDORSE, now_ms,
                             pol.version, (int64_t)pol.corridor_mask, ttl_min, 200, pol.disrupted_toc);
    (void)rail_hex_encode(pol.sig, sizeof(pol.sig), sig_hex, sizeof(sig_hex));
    (void)rail_buf_printf(
        body,
        "{\"published\":true,\"version\":%llu,\"corridor_mask\":%llu,"
        "\"disrupted_toc\":\"%s\",\"carrying_tocs\":",
        (unsigned long long)pol.version, (unsigned long long)pol.corridor_mask,
        pol.disrupted_toc);
    (void)rail_http_json_str(body, pol.carrying_tocs);
    (void)rail_buf_printf(body, ",\"valid_until_utc_ms\":%llu,\"sig_hex\":\"%s\"}",
                          (unsigned long long)pol.valid_until_utc_ms, sig_hex);
    return 200u;
}

static uint16_t rail_web__api_mct_endorse(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          bool is_tls,
                                          rail_buf_t *body)
{
    rail_op_principal_t   p;
    uint16_t              ast;
    const char           *js = (const char *)req->body;
    size_t                jl = req->body_len;
    char                  utn[16], allow_toc[8], from_crs[8], to_crs[8];
    char                  sig_hex[49], b64_tok[128];
    int64_t               delay_i = 35, ttl_min = 180;
    rail_store_booking_t  bk;
    rail_cl_mct_endorse_t end;
    uint8_t               wire[RAIL_CL_MCT_WIRE_BYTES];
    uint64_t              now_ms = rail_unix_ms_now();
    size_t                blen = 0u;
    rail_err_t            err;

    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    utn[0] = '\0';
    rail_web__copy_cstr(allow_toc, sizeof(allow_toc), "VT");
    rail_web__copy_cstr(from_crs, sizeof(from_crs), "YRK");
    rail_web__copy_cstr(to_crs, sizeof(to_crs), "EDB");

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "utn", utn, sizeof(utn), NULL);
        (void)rail_json_find_str(js, jl, "allowed_toc", allow_toc, sizeof(allow_toc), NULL);
        (void)rail_json_find_str(js, jl, "from_crs", from_crs, sizeof(from_crs), NULL);
        (void)rail_json_find_str(js, jl, "to_crs", to_crs, sizeof(to_crs), NULL);
        if (rail_json_find_i64(js, jl, "delay_min", &delay_i) && (delay_i < 0 || delay_i > 10080)) {
            (void)rail_http_json_error(body, "INVALID_DELAY", "delay_min out of range");
            return 400u;
        }
        if (rail_json_find_i64(js, jl, "ttl_min", &ttl_min) && (ttl_min < 1 || ttl_min > 1440)) {
            (void)rail_http_json_error(body, "INVALID_TTL", "ttl_min out of range");
            return 400u;
        }
    }
    if (utn[0] == '\0' || !rail_web__alnum_safe(utn)) {
        (void)rail_http_json_error(body, "INVALID_UTN", "Valid alphanumeric utn required");
        return 400u;
    }
    /* Restrict wildcard "*" MCT endorsements strictly to RSP Clearing Admin! */
    if (strcmp(allow_toc, "*") == 0 && p.role != RAIL_OP_ROLE_CLEARING_ADMIN) {
        (void)rail_http_json_error(body, "WILDCARD_ADMIN_ONLY",
                                   "Wildcard '*' MCT endorsement requires RSP Clearing Admin role");
        return 403u;
    }
    /* Enforce real booking existence + tenant authorization (prevent cross-TOC MCT forgery!) */
    memset(&bk, 0, sizeof(bk));
    if (rail_store_ticket_get_by_utn(srv->cfg.store, utn, &bk) == RAIL_OK) {
        bool nr_infra = (p.role == RAIL_OP_ROLE_RAILWAY_OWNER && strcmp(p.entity_code, "NR") == 0);
        if (p.role != RAIL_OP_ROLE_CLEARING_ADMIN && !nr_infra &&
            rail_op_authorize_tenant(&p, bk.toc_primary) != RAIL_OK) {
            (void)rail_http_json_error(body, "TENANT_DENIED",
                                       "Operator cannot endorse a ticket belonging to another TOC");
            return 403u;
        }
    } else {
        bool dev_admin_or_nr = srv->cfg.dev_mode &&
                               (p.role == RAIL_OP_ROLE_CLEARING_ADMIN ||
                                (p.role == RAIL_OP_ROLE_RAILWAY_OWNER && strcmp(p.entity_code, "NR") == 0));
        if (!dev_admin_or_nr) {
            (void)rail_http_json_error(body, "BOOKING_NOT_FOUND",
                                       "MCT endorsement requires an existing booking UTN");
            return 404u;
        }
    }

    memset(&end, 0, sizeof(end));
    err = rail_cl_mct_endorse_issue(srv->cfg.contactless->gate_hmac_key,
                                    utn, allow_toc, from_crs, to_crs, (uint32_t)delay_i,
                                    rail_web__sat_add_u64(now_ms, (uint64_t)ttl_min * UINT64_C(60000)),
                                    &end);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "MCT endorsement issuance failed");
        return 400u;
    }
    if (rail_cl_mct_endorse_encode(&end, wire) != RAIL_OK ||
        rail_b64url_encode(wire, RAIL_CL_MCT_WIRE_BYTES, b64_tok, sizeof(b64_tok), &blen) != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Canonical 64B BE endorsement encode failed");
        return 500u;
    }
    (void)rail_hex_encode(end.sig, sizeof(end.sig), sig_hex, sizeof(sig_hex));
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_MCT_ENDORSE, now_ms,
                             p.operator_id, delay_i, ttl_min, 201, allow_toc);

    (void)rail_buf_put_cstr(body, "{\"issued\":true,\"size_bytes\":64,\"utn\":");
    (void)rail_http_json_str(body, end.utn);
    (void)rail_buf_put_cstr(body, ",\"allowed_toc\":");
    (void)rail_http_json_str(body, end.allowed_toc);
    (void)rail_buf_put_cstr(body, ",\"from_crs\":");
    (void)rail_http_json_str(body, end.from_crs);
    (void)rail_buf_put_cstr(body, ",\"to_crs\":");
    (void)rail_http_json_str(body, end.to_crs);
    (void)rail_buf_printf(
        body,
        ",\"delay_min\":%u,\"valid_until_utc_ms\":%llu,\"sig_hex\":\"%s\","
        "\"endorsement_b64\":\"%s\"}",
        (unsigned)end.delay_min, (unsigned long long)end.valid_until_utc_ms, sig_hex, b64_tok);
    return 201u;
}

static uint16_t rail_web__api_mct_verify(rail_web_server_t *srv,
                                         const rail_http_req_t *req,
                                         rail_buf_t *body)
{
    const char           *js = (const char *)req->body;
    size_t                jl = req->body_len;
    char                  b64_tok[140], exp_utn[20], gate_toc[8], sig_hex[56];
    rail_cl_mct_endorse_t end;
    uint8_t               wire[RAIL_CL_MCT_WIRE_BYTES];
    bool                  have_end = false;
    uint64_t              now_ms = rail_unix_ms_now();
    rail_err_t            err;

    memset(&end, 0, sizeof(end));
    memset(wire, 0, sizeof(wire));
    b64_tok[0] = exp_utn[0] = gate_toc[0] = sig_hex[0] = '\0';
    rail_web__copy_cstr(gate_toc, sizeof(gate_toc), "VT");

    (void)rail_http_query_get(req->query, "endorsement_b64", b64_tok, sizeof(b64_tok));
    (void)rail_http_query_get(req->query, "expected_utn", exp_utn, sizeof(exp_utn));
    (void)rail_http_query_get(req->query, "gate_toc", gate_toc, sizeof(gate_toc));
    if (js && jl > 0u && js[0] == '{') {
        (void)rail_json_find_str(js, jl, "endorsement_b64", b64_tok, sizeof(b64_tok), NULL);
        (void)rail_json_find_str(js, jl, "expected_utn", exp_utn, sizeof(exp_utn), NULL);
        (void)rail_json_find_str(js, jl, "gate_toc", gate_toc, sizeof(gate_toc), NULL);
    }

    /* Security invariant: NEVER default expected_utn to untrusted end.utn! */
    if (exp_utn[0] == '\0') {
        (void)rail_http_json_error(body, "MISSING_EXPECTED_UTN",
                                   "Explicit expected_utn parameter required for MCT verification");
        return 400u;
    }

    if (b64_tok[0] != '\0') {
        size_t dl = 0u;
        if (rail_b64url_decode(b64_tok, strlen(b64_tok),
                               wire, RAIL_CL_MCT_WIRE_BYTES, &dl) == RAIL_OK &&
            dl == RAIL_CL_MCT_WIRE_BYTES &&
            rail_cl_mct_endorse_decode(wire, &end) == RAIL_OK) {
            have_end = true;
        }
    } else if (js && jl > 0u && js[0] == '{') {
        int64_t d_i = 0, vu_i = 0;
        size_t  dl = 0u;
        (void)rail_json_find_str(js, jl, "utn", end.utn, sizeof(end.utn), NULL);
        (void)rail_json_find_str(js, jl, "allowed_toc", end.allowed_toc, sizeof(end.allowed_toc), NULL);
        (void)rail_json_find_str(js, jl, "from_crs", end.from_crs, sizeof(end.from_crs), NULL);
        (void)rail_json_find_str(js, jl, "to_crs", end.to_crs, sizeof(end.to_crs), NULL);
        (void)rail_json_find_str(js, jl, "sig_hex", sig_hex, sizeof(sig_hex), NULL);
        if (rail_json_find_i64(js, jl, "delay_min", &d_i) && d_i >= 0) end.delay_min = (uint32_t)d_i;
        if (rail_json_find_i64(js, jl, "valid_until_utc_ms", &vu_i) && vu_i > 0) {
            end.valid_until_utc_ms = (uint64_t)vu_i;
        }
        if (strlen(sig_hex) == 48u &&
            rail_hex_decode(sig_hex, 48u, end.sig, sizeof(end.sig), &dl) == RAIL_OK && dl == 24u) {
            have_end = true;
        }
    }

    if (!have_end) {
        (void)rail_buf_put_cstr(body, "{\"valid\":false,\"status\":\"TAMPERED\"}");
        return 403u;
    }

    err = rail_cl_mct_endorse_verify(srv->cfg.contactless->gate_hmac_key,
                                     &end, exp_utn, gate_toc, now_ms);
    if (err != RAIL_OK) {
        /* Fail closed: never reflect unverified endorsement payload fields on error */
        (void)rail_buf_printf(body, "{\"valid\":false,\"status\":\"%s\"}", rail_err_str(err));
        return 403u;
    }
    (void)rail_buf_put_cstr(body, "{\"valid\":true,\"status\":\"OK\",\"utn\":");
    (void)rail_http_json_str(body, end.utn);
    (void)rail_buf_put_cstr(body, ",\"gate_toc\":");
    (void)rail_http_json_str(body, gate_toc);
    (void)rail_buf_printf(body, ",\"delay_min\":%u,\"valid_until_utc_ms\":%llu}",
                          (unsigned)end.delay_min, (unsigned long long)end.valid_until_utc_ms);
    return 200u;
}

static uint16_t rail_web__api_mobile_flexi_issue(rail_web_server_t *srv,
                                                 const rail_http_req_t *req,
                                                 rail_buf_t *body)
{
    uint64_t                  aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                   sub_id[RAIL_COMP_UUID_LEN];
    const char               *js = (const char *)req->body;
    size_t                    jl = req->body_len;
    char                      orig[8], dest[8], toc[8], vtok[64];
    int64_t                   vday_i = 0;
    uint32_t                  vday = (uint32_t)(now_ms / UINT64_C(86400000));
    const rail_uk_station_t  *so, *sd;
    rail_uk_search_req_t      sreq;
    rail_uk_journey_t         jrns[4];
    size_t                    jcnt = 0u;
    rail_money_t              auth_price_p = 0;
    rail_store_flexi_carnet_t carnet;
    rail_err_t                err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }

    rail_web__copy_cstr(orig, sizeof(orig), "RDG");
    rail_web__copy_cstr(dest, sizeof(dest), "PAD");
    vtok[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "origin_crs", orig, sizeof(orig), NULL);
        (void)rail_json_find_str(js, jl, "dest_crs", dest, sizeof(dest), NULL);
        (void)rail_json_find_str(js, jl, "vault_token_id", vtok, sizeof(vtok), NULL);
        if (rail_json_find_i64(js, jl, "valid_from_day", &vday_i)) {
            if (vday_i <= 0 || vday_i > UINT32_MAX - 27u) {
                rail_secure_zero(sub_id, sizeof(sub_id));
                (void)rail_http_json_error(body, "INVALID_DAY", "Day outside carnet range");
                return 400u;
            }
            vday = (uint32_t)vday_i;
        }
    }

    /* Authoritative UK station validation + server-side 8-in-28 tariff calculation (ignore caller price/max_days!) */
    rail_uk_station_t from_tmp, to_tmp;
    so = rail_uk_resolve_station(orig, &from_tmp);
    sd = rail_uk_resolve_station(dest, &to_tmp);
    if (!so || !sd || so->id == sd->id) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID_OD", "Valid distinct UK CRS origin_crs and dest_crs required");
        return 400u;
    }
    memset(&sreq, 0, sizeof(sreq));
    rail_web__route_calls(srv->cfg.store, sreq.skip);
    sreq.origin_station_id = so->id;
    sreq.dest_station_id   = sd->id;
    sreq.railcard_id       = RAIL_RC_NONE;
    sreq.is_weekday        = true;
    sreq.month_1_12        = 6u;
    sreq.depart_min        = 660u;
    sreq.adults            = 1u;
    err = rail_uk_search_journeys(&sreq, jrns, 4u, &jcnt);
    if (err != RAIL_OK || jcnt == 0u || jrns[0].offpeak_p <= 0 ||
        !rail_muldiv_i64(jrns[0].offpeak_p, 640, 100, &auth_price_p) || auth_price_p <= 0) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NO_ROUTE", "Unable to price UK Flexi-Season corridor");
        return 400u;
    }
    {
        const rail_uk_toc_t *lt = (jrns[0].leg_count > 0u) ? rail_uk_toc_get(jrns[0].legs[0].toc_id) : NULL;
        rail_web__copy_cstr(toc, sizeof(toc), lt ? lt->entity_code : "NR");
    }

    /* Production mode requires settled payment via vaulted token BEFORE minting an 8-in-28 carnet! */
    if (!srv->cfg.dev_mode) {
        rail_pay_charge_req_t creq;
        rail_pay_charge_res_t cres;
        if (vtok[0] == '\0') {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "PAYMENT_REQUIRED",
                                       "Production Flexi-Season issuance requires settled vault_token_id");
            return 400u;
        }
        memset(&creq, 0, sizeof(creq));
        memset(&cres, 0, sizeof(cres));
        creq.booking_id        = atomic_fetch_add_explicit(&srv->next_booking_id, 1u, memory_order_relaxed);
        creq.attempt_group     = 1u;
        creq.amount_minor      = auth_price_p;
        creq.currency          = jrns[0].currency;
        creq.channel           = RAIL_PAY_CH_ECOM_3DS2_GBP;
        creq.funding           = RAIL_FUNDING_DEBIT_UK_EEA;
        creq.three_ds_verified = true;
        rail_web__copy_cstr(creq.vault_token_id, sizeof(creq.vault_token_id), vtok);
        err = rail_pay_booking_charge(srv->cfg.payments, &creq, now_ms, &cres);
        if (err != RAIL_OK) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, rail_err_str(err), "Flexi-Season payment capture failed");
            return 400u;
        }
    }

    memset(&carnet, 0, sizeof(carnet));
    err = rail_store_flexi_carnet_issue(srv->cfg.store, sub_id, so->crs, sd->crs, toc,
                                        vday, 8u, auth_price_p, now_ms, &carnet);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Flexi-Season carnet issuance failed");
        return 400u;
    }

    (void)rail_buf_printf(
        body,
        "{\"issued\":true,\"carnet_id\":%llu,\"origin_crs\":\"%s\",\"dest_crs\":\"%s\","
        "\"toc_code\":\"%s\",\"valid_from_day\":%u,\"max_days\":%u,\"days_used\":%u,"
        "\"days_remaining\":%u,\"active_days_mask\":%llu,\"price_minor\":%lld}",
        (unsigned long long)carnet.carnet_id, carnet.origin_crs, carnet.dest_crs,
        carnet.toc_code, (unsigned)carnet.valid_from_day, (unsigned)carnet.max_days,
        (unsigned)carnet.days_used, (unsigned)carnet.days_remaining,
        (unsigned long long)carnet.active_days_mask, (long long)carnet.price_minor);
    return 201u;
}

static uint16_t rail_web__api_mobile_flexi_activate(rail_web_server_t *srv,
                                                    const rail_http_req_t *req,
                                                    rail_buf_t *body)
{
    uint64_t                  aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                   sub_id[RAIL_COMP_UUID_LEN];
    const char               *js = (const char *)req->body;
    size_t                    jl = req->body_len;
    int64_t                   cid_i = 0, day_i = 0;
    uint32_t                  utc_day = (uint32_t)(now_ms / UINT64_C(86400000));
    rail_store_flexi_carnet_t carnet;
    bool                      already = false;
    rail_err_t                err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    if (!js || jl == 0u || !rail_json_find_i64(js, jl, "carnet_id", &cid_i) || cid_i <= 0) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Positive carnet_id required");
        return 400u;
    }
    if (rail_json_find_i64(js, jl, "utc_day", &day_i)) {
        if (day_i <= 0 || day_i > UINT32_MAX) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "INVALID_DAY", "Day outside carnet range");
            return 400u;
        }
        utc_day = (uint32_t)day_i;
    }

    memset(&carnet, 0, sizeof(carnet));
    err = rail_store_flexi_carnet_activate_day(srv->cfg.store, sub_id, (uint64_t)cid_i,
                                               utc_day, &carnet, &already);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Flexi-Season day activation failed");
        if (err == RAIL_ERR_NOT_FOUND) return 404u;
        if (err == RAIL_ERR_CONFLICT)  return 409u;
        return 400u;
    }

    (void)rail_buf_printf(
        body,
        "{\"activated\":true,\"carnet_id\":%llu,\"utc_day\":%u,\"active_days_mask\":%llu,"
        "\"days_used\":%u,\"days_remaining\":%u,\"already_active\":%s}",
        (unsigned long long)carnet.carnet_id, (unsigned)utc_day,
        (unsigned long long)carnet.active_days_mask,
        (unsigned)carnet.days_used, (unsigned)carnet.days_remaining,
        already ? "true" : "false");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_mobile_prm_assist(rail_web_server_t *srv,
                                                const rail_http_req_t *req,
                                                rail_arena_t *arena,
                                                rail_buf_t *body)
{
    uint64_t                     aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t                      sub_id[RAIL_COMP_UUID_LEN];
    const char                  *js = (const char *)req->body;
    size_t                       jl = req->body_len;
    char                         rtd[48], orig[8], dest[8], coach_s[8], utn_in[20], toc_used[4];
    char                         tid_hex[33], sig_hex[65], b64_tok[256];
    int64_t                      seat_i = 0, arr_i = 0, bk_id_i = 0, reply_tmo_i = 1800000;
    uint64_t                     bk_id_used = 0u;
    uint64_t                     reply_tmo_ms = 1800000u;
    bool                         ramp_o = true, ramp_d = true, owned_ok = false;
    uint64_t                     max_arr_ms = rail_web__sat_add_u64(now_ms, UINT64_C(2592000000));
    uint64_t                     arr_ms = rail_web__sat_add_u64(now_ms, UINT64_C(14400000));
    const rail_uk_station_t     *so, *sd;
    rail_comp_prm_assist_token_t tok;
    rail_store_assist_t          arec;
    uint8_t                      wire[RAIL_COMP_PRM_ASSIST_WIRE_BYTES];
    size_t                       blen = 0u;
    rail_err_t                   err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }

    rail_web__copy_cstr(rtd, sizeof(rtd), "C00-2026-06-15-1100");
    rail_web__copy_cstr(orig, sizeof(orig), "KGX");
    rail_web__copy_cstr(dest, sizeof(dest), "EDB");
    rail_web__copy_cstr(coach_s, sizeof(coach_s), "C");
    rail_web__copy_cstr(toc_used, sizeof(toc_used), "GR");
    utn_in[0] = '\0';

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "rtd", rtd, sizeof(rtd), NULL);
        (void)rail_json_find_str(js, jl, "origin_crs", orig, sizeof(orig), NULL);
        (void)rail_json_find_str(js, jl, "dest_crs", dest, sizeof(dest), NULL);
        (void)rail_json_find_str(js, jl, "coach_letter", coach_s, sizeof(coach_s), NULL);
        (void)rail_json_find_str(js, jl, "utn", utn_in, sizeof(utn_in), NULL);
        (void)rail_json_find_i64(js, jl, "booking_id", &bk_id_i);
        (void)rail_json_find_bool(js, jl, "ramp_origin", &ramp_o);
        (void)rail_json_find_bool(js, jl, "ramp_dest", &ramp_d);
        if (rail_json_find_i64(js, jl, "reply_timeout_ms", &reply_tmo_i)) {
            if (reply_tmo_i < 1) reply_tmo_i = 1;
            if (reply_tmo_i > 86400000) reply_tmo_i = 86400000;
            reply_tmo_ms = (uint64_t)reply_tmo_i;
        }
        if (rail_json_find_i64(js, jl, "seat_index", &seat_i) && (seat_i < 0 || seat_i > 65535)) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "INVALID_SEAT", "seat_index out of range");
            return 400u;
        }
        if (rail_json_find_i64(js, jl, "arrival_utc_ms", &arr_i)) {
            if (arr_i <= 0 || (uint64_t)arr_i < now_ms || (uint64_t)arr_i > max_arr_ms) {
                rail_secure_zero(sub_id, sizeof(sub_id));
                (void)rail_http_json_error(body, "INVALID_EXPIRY",
                                           "arrival_utc_ms must be within [now..now+30d]");
                return 400u;
            }
            arr_ms = (uint64_t)arr_i;
        }
    }

    rail_uk_station_t from_tmp, to_tmp;
    so = rail_uk_resolve_station(orig, &from_tmp);
    sd = rail_uk_resolve_station(dest, &to_tmp);
    if (!so || !sd || so->id == sd->id || !rail_web__valid_rtd(rtd)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID_OD",
                                   "Valid distinct UK CRS origin_crs/dest_crs and rtd required");
        return 400u;
    }

    /* Enforce strict booking ownership before minting a PRM Assist capability token */
    if (utn_in[0] != '\0' || bk_id_i > 0) {
        rail_store_booking_t bk;
        memset(&bk, 0, sizeof(bk));
        err = (utn_in[0] != '\0')
                  ? rail_store_ticket_get_by_utn(srv->cfg.store, utn_in, &bk)
                  : rail_store_booking_get(srv->cfg.store, (uint64_t)bk_id_i, &bk);
        if (err != RAIL_OK) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "BOOKING_NOT_FOUND", "Unknown booking for PRM assist");
            return 404u;
        }
        if (!rail_ct_equal(bk.subject_id, sub_id, RAIL_COMP_UUID_LEN)) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "BOOKING_OWNERSHIP_DENIED",
                                       "Booking does not belong to authenticated passenger");
            return 403u;
        }
        if (bk.status != (uint8_t)RAIL_BOOK_CONFIRMED) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "BOOKING_REQUIRED", "A confirmed booking is required");
            return 409u;
        }
        rail_web__copy_cstr(rtd, sizeof(rtd), bk.route_train_date);
        if (bk.toc_primary[0] != '\0') rail_web__copy_cstr(toc_used, sizeof(toc_used), bk.toc_primary);
        bk_id_used = bk.booking_id;
        owned_ok = true;
    } else {
        rail_store_booking_t *bks = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_booking_t, 32u);
        size_t                bcnt = 0u;
        if (bks && rail_store_booking_list_by_subject(srv->cfg.store, sub_id, bks, 32u, &bcnt) == RAIL_OK) {
            for (size_t i = 0u; i < bcnt; ++i) {
                if (bks[i].status == (uint8_t)RAIL_BOOK_CONFIRMED && strcmp(bks[i].route_train_date, rtd) == 0) {
                    if (bks[i].toc_primary[0] != '\0') {
                        rail_web__copy_cstr(toc_used, sizeof(toc_used), bks[i].toc_primary);
                    }
                    bk_id_used = bks[i].booking_id;
                    owned_ok = true;
                    break;
                }
            }
        }
    }
    if (!owned_ok) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "BOOKING_REQUIRED",
                                   "Passenger must hold an owned booking for this service");
        return 403u;
    }

    memset(&tok, 0, sizeof(tok));
    err = rail_comp_prm_assist_issue(srv->cfg.kek_ring, rtd, so->crs, sd->crs,
                                     coach_s[0] ? coach_s[0] : 'C', (uint16_t)seat_i,
                                     ramp_o, ramp_d, now_ms, arr_ms, &tok);
    if (err != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, rail_err_str(err), "PRM Assist capability issuance failed");
        return 400u;
    }
    if (rail_comp_prm_assist_encode(&tok, wire) != RAIL_OK ||
        rail_b64url_encode(wire, RAIL_COMP_PRM_ASSIST_WIRE_BYTES, b64_tok, sizeof(b64_tok), &blen) != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "CRYPTO", "Canonical 124B BE PRM token encoding failed");
        return 500u;
    }

    /* Record zero-medical-PII async confirmation request with bounded reply deadline (FTS 120045-2026) */
    memset(&arec, 0, sizeof(arec));
    err = rail_store_assist_create(srv->cfg.store, sub_id, bk_id_used, so->crs, sd->crs,
                                   toc_used, now_ms, reply_tmo_ms, &arec);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Failed to record async assist confirmation");
        return 500u;
    }

    (void)rail_hex_encode(tok.token_id, sizeof(tok.token_id), tid_hex, sizeof(tid_hex));
    (void)rail_hex_encode(tok.sig, sizeof(tok.sig), sig_hex, sizeof(sig_hex));

    (void)rail_buf_printf(
        body,
        "{\"issued\":true,\"zero_medical_pii\":true,\"wire_bytes\":124,\"token_id\":\"%s\","
        "\"assist_ref\":\"%s\",\"assist_status\":\"PENDING_CONFIRMATION\","
        "\"reply_deadline_utc_ms\":%llu,\"next_step\":\"WAIT_CONFIRM\",\"route_train_date\":",
        tid_hex, arec.assist_ref, (unsigned long long)arec.reply_deadline_utc_ms);
    (void)rail_http_json_str(body, tok.route_train_date);
    (void)rail_buf_put_cstr(body, ",\"origin_crs\":");
    (void)rail_http_json_str(body, tok.origin_crs);
    (void)rail_buf_put_cstr(body, ",\"dest_crs\":");
    (void)rail_http_json_str(body, tok.dest_crs);
    (void)rail_buf_printf(
        body,
        ",\"coach_letter\":\"%c\",\"seat_index\":%u,\"ramp_origin\":%s,\"ramp_dest\":%s,"
        "\"issued_utc_ms\":%llu,\"expires_utc_ms\":%llu,\"sig_hex\":\"%s\",\"token_b64\":\"%s\"}",
        tok.coach_letter, (unsigned)tok.seat_index,
        tok.ramp_origin ? "true" : "false", tok.ramp_dest ? "true" : "false",
        (unsigned long long)tok.issued_utc_ms, (unsigned long long)tok.expires_utc_ms,
        sig_hex, b64_tok);
    return 201u;
}

static uint16_t rail_web__api_gate_prm_assist_verify(rail_web_server_t *srv,
                                                     const rail_http_req_t *req,
                                                     rail_buf_t *body)
{
    const char                  *js = (const char *)req->body;
    size_t                       jl = req->body_len;
    char                         b64_tok[300];
    uint8_t                      wire[RAIL_COMP_PRM_ASSIST_WIRE_BYTES];
    rail_comp_prm_assist_token_t tok;
    size_t                       dl = 0u;
    rail_err_t                   err;

    b64_tok[0] = '\0';
    memset(wire, 0, sizeof(wire));
    memset(&tok, 0, sizeof(tok));
    if (js && jl > 0u) (void)rail_json_find_str(js, jl, "token_b64", b64_tok, sizeof(b64_tok), NULL);
    if (b64_tok[0] == '\0' ||
        rail_b64url_decode(b64_tok, strlen(b64_tok),
                           wire, RAIL_COMP_PRM_ASSIST_WIRE_BYTES, &dl) != RAIL_OK ||
        dl != RAIL_COMP_PRM_ASSIST_WIRE_BYTES ||
        rail_comp_prm_assist_decode(wire, &tok) != RAIL_OK) {
        (void)rail_buf_put_cstr(body, "{\"valid\":false,\"status\":\"INVALID\"}");
        return 400u;
    }

    err = rail_comp_prm_assist_verify(srv->cfg.kek_ring, &tok, rail_unix_ms_now());
    if (err != RAIL_OK) {
        /* Fail closed: ZERO reflection of untrusted/unverified payload fields! */
        (void)rail_buf_printf(body, "{\"valid\":false,\"status\":\"%s\"}", rail_err_str(err));
        return 403u;
    }

    (void)rail_buf_put_cstr(body, "{\"valid\":true,\"status\":\"OK\",\"zero_medical_pii\":true,\"origin_crs\":");
    (void)rail_http_json_str(body, tok.origin_crs);
    (void)rail_buf_put_cstr(body, ",\"dest_crs\":");
    (void)rail_http_json_str(body, tok.dest_crs);
    (void)rail_buf_printf(
        body,
        ",\"coach_letter\":\"%c\",\"seat_index\":%u,\"ramp_origin\":%s,\"ramp_dest\":%s,\"expires_utc_ms\":%llu}",
        tok.coach_letter ? tok.coach_letter : 'C',
        (unsigned)tok.seat_index,
        tok.ramp_origin ? "true" : "false", tok.ramp_dest ? "true" : "false",
        (unsigned long long)tok.expires_utc_ms);
    return 200u;
}

static uint16_t rail_web__api_flight_recorder(rail_web_server_t *srv,
                                              const rail_http_req_t *req,
                                              bool is_tls,
                                              rail_arena_t *arena,
                                              rail_buf_t *body)
{
    rail_op_principal_t  p;
    rail_flight_event_t *evs;
    uint64_t             total = 0u;
    size_t               cnt;

    if (!srv->cfg.dev_mode && !rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED",
                                   "Operator or Gov Oversight session required for flight recorder");
        return 401u;
    }
    evs = RAIL_ARENA_PUSH_ARRAY(arena, rail_flight_event_t, 64u);
    if (!evs) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    cnt = rail_flight_snapshot(&srv->flight_ring, evs, 64u, &total);

    (void)rail_buf_printf(
        body,
        "{\"epoch_sha256\":\"%s\",\"epoch_prefix\":\"%016llx\","
        "\"total_recorded\":%llu,\"returned_count\":%llu,\"events\":[",
        srv->rule_epoch.hex, (unsigned long long)srv->rule_epoch.prefix64,
        (unsigned long long)total, (unsigned long long)cnt);
    for (size_t i = 0u; i < cnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"seq\":%llu,\"ts_utc_ms\":%llu,\"epoch_prefix\":\"%016llx\","
            "\"entity_id\":%llu,\"arg0\":%lld,\"arg1\":%lld,\"kind\":\"%s\",\"status\":%d,\"tag\":",
            (unsigned long long)evs[i].seq,
            (unsigned long long)evs[i].ts_utc_ms,
            (unsigned long long)evs[i].epoch_prefix,
            (unsigned long long)evs[i].entity_id,
            (long long)evs[i].arg0, (long long)evs[i].arg1,
            rail_flight_kind_str((rail_flight_kind_t)evs[i].kind),
            (int)evs[i].status);
        (void)rail_http_json_str(body, evs[i].tag);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

/* ---- Wave H3: GBR FTS 120045-2026 Retail, Self-Service, Digital PAYG, Enterprise & Governance ---- */

static uint16_t rail_web__api_best_fare_guidance(rail_web_server_t *srv,
                                                 const rail_http_req_t *req,
                                                 rail_buf_t *body)
{
    char                      from_s[8], to_s[8], conc_s[24], rc_s[8], peak_s[8];
    rail_uk_pax_concession_t  conc = RAIL_CONC_ADULT;
    const rail_uk_railcard_t *rc_ptr = NULL;
    rail_uk_railcard_id_t     rc_id = RAIL_RC_NONE;
    bool                      is_peak = false;
    rail_uk_best_fare_t       bf;
    bool                      parity_ok;
    const char               *rch_str = rail_web__is_tpr_retailer(req->hdr_retailer_id)
                                            ? "ONLINE_TPR" : "GBR_DIRECT";
    rail_err_t                err;

    conc_s[0] = rc_s[0] = peak_s[0] = '\0';

    (void)rail_http_query_get(req->query, "from", from_s, sizeof(from_s));
    (void)rail_http_query_get(req->query, "to", to_s, sizeof(to_s));
    if (!from_s[0]) rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
    if (!to_s[0]) rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
    (void)rail_http_query_get(req->query, "concession", conc_s, sizeof(conc_s));
    (void)rail_http_query_get(req->query, "railcard", rc_s, sizeof(rc_s));
    (void)rail_http_query_get(req->query, "peak", peak_s, sizeof(peak_s));

    if (conc_s[0] != '\0' && !rail_web__parse_concession(conc_s, &conc)) {
        (void)rail_http_json_error(body, "INVALID_CONCESSION",
                                   "concession must be ADULT, CHILD_5_15, UNDER_5, or DISABLED_COMPANION");
        return 400u;
    }
    if (rc_s[0] != '\0' && strcmp(rc_s, "NONE") != 0 && strcmp(rc_s, "none") != 0) {
        rc_ptr = rail_uk_find_railcard_by_code(rc_s);
        if (!rc_ptr) {
            (void)rail_http_json_error(body, "INVALID_RAILCARD", "Unknown UK Railcard / concession code");
            return 400u;
        }
        rc_id = rc_ptr->id;
    }
    if (peak_s[0] == '1' || rail_http_str_ieq(rail_str_from_cstr(peak_s), "true")) {
        is_peak = true;
    }

    memset(&bf, 0, sizeof(bf));
    uint16_t skip[RAIL_UK_CORRIDOR_COUNT];
    rail_web__route_calls(srv->cfg.store, skip);
    char date[16] = "2026-06-15";
    rail_uk_search_req_t timing = {0};
    if (!rail_web__schedule(req, date, &is_peak, &timing, NULL)) return rail_web__bad_time(body);
    err = rail_uk_best_fare_guide_timed(skip, from_s, to_s, conc, rc_id, &timing, &bf);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Best Fare Guidance evaluation failed");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 400u;
    }
    parity_ok = bf.market_parity_verified &&
                rail_uk_verify_market_parity_plan(skip, from_s, to_s, RAIL_FARE_OFFPEAK, rc_id, NULL, NULL);

    (void)rail_buf_printf(
        body,
        "{\"origin_crs\":\"%s\",\"dest_crs\":\"%s\",\"currency\":\"%s\","
        "\"single_leg_advance_p\":%lld,\"single_leg_offpeak_p\":%lld,"
        "\"single_leg_anytime_p\":%lld,\"split_ticket_p\":%lld,\"payg_cap_p\":%lld,"
        "\"flexi_8in28_per_trip_p\":%lld,\"through_fare_p\":%lld,"
        "\"guaranteed_lowest_p\":%lld,\"saving_vs_through_p\":%lld,"
        "\"booking_fee_p\":%lld,\"best_option\":",
        bf.origin_crs, bf.dest_crs, (bf.currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
        (long long)bf.single_leg_advance_p, (long long)bf.single_leg_offpeak_p,
        (long long)bf.single_leg_anytime_p, (long long)bf.split_ticket_p,
        (long long)bf.payg_cap_p, (long long)bf.flexi_8in28_per_trip_p,
        (long long)bf.through_fare_p, (long long)bf.guaranteed_lowest_p,
        (long long)bf.saving_vs_through_p, (long long)bf.booking_fee_p);
    (void)rail_http_json_str(body, bf.best_option);
    (void)rail_buf_printf(
        body,
        ",\"same_seat_leg_mask\":%llu,\"market_parity_verified\":%s,"
        "\"retailer_channel\":\"%s\",\"epoch_sha256\":\"%s\"}",
        (unsigned long long)bf.same_seat_leg_mask,
        parity_ok ? "true" : "false", rch_str, srv->rule_epoch.hex);
    return 200u;
}

/* The caller holds the train stripe through the status change. Re-read the
 * assignment because a consist swap may have moved it since authentication. */
static bool rail_web__release_booking_locked(rail_web_server_t *srv, uint32_t st,
                                              rail_store_booking_t *bk, uint64_t now_ms)
{
    uint32_t slot = UINT32_MAX;
    uint64_t mask;
    if (rail_store_booking_get(srv->cfg.store, bk->booking_id, bk) != RAIL_OK) return false;
    if (bk->seat_index == UINT16_MAX && !bk->bike_slot_1based) return true;
    mask = rail_web__booking_leg_mask(srv->cfg.store, bk);
    if (!mask) return false;
    rail_seat_inventory_t *inv = rail_web__get_or_init_inv_locked(
        srv, st, bk->route_train_date, bk->corridor_id, &slot, NULL);
    if (!inv || rail_store_seat_uncommit(srv->cfg.store, inv, mask, bk->seat_index,
                                         bk->bike_slot_1based, now_ms) != RAIL_OK) return false;
    rail_web__inv_publish_slot(&srv->seat_slots[slot]);
    return true;
}

static rail_err_t rail_web__surrender_ticket(rail_web_server_t *srv, rail_store_booking_t *bk,
    rail_money_t amount, bool recovery, uint64_t now_ms, uint64_t *journal_id, bool *released)
{
    uint32_t st = rail_web__rtd_stripe(rail_web__rtd_hash(bk->route_train_date));
    rail_err_t err;
    rail_mutex_lock(&srv->seat_stripes[st].mu);
    if (amount > 0) {
        rail_pay_refund_req_t req;
        memset(&req, 0, sizeof(req));
        req.booking_id = bk->booking_id;
        req.original_psp = rail_web__parse_psp_name(bk->psp_used);
        rail_web__copy_cstr(req.primary_toc_code, sizeof(req.primary_toc_code), bk->toc_primary);
        req.refund_minor = amount;
        req.original_gross_minor = bk->net_fare_minor;
        req.currency = bk->currency;
        req.full_refund = true;
        req.issuance_recovery = recovery;
        (void)snprintf(req.idempotency_key, sizeof(req.idempotency_key),
                       "%s%llu", recovery ? "MOB-REC-REF-" : "MOB-REF-", (unsigned long long)bk->booking_id);
        err = rail_pay_process_refund(srv->cfg.payments, &req, now_ms, journal_id);
        if (err == RAIL_OK)
            atomic_fetch_add_explicit(&srv->ledger_journals_cache, 1u, memory_order_relaxed);
    } else {
        err = rail_store_booking_refund(srv->cfg.store, bk->booking_id, now_ms,
                                        false, recovery, NULL, NULL, NULL);
    }
    *released = err == RAIL_OK && rail_web__release_booking_locked(srv, st, bk, now_ms);
    rail_mutex_unlock(&srv->seat_stripes[st].mu);
    return err;
}

static RAIL_COLD uint16_t rail_web__api_mobile_booking_refund(rail_web_server_t *srv,
                                                    const rail_http_req_t *req,
                                                    rail_buf_t *body)
{
    uint64_t                    aid = 0u, now_ms = rail_unix_ms_now(), jrnl_id = 0u;
    uint8_t                     sub_id[RAIL_COMP_UUID_LEN];
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    int64_t                     bk_i = 0;
    char                        utn[20], reason[64];
    rail_store_booking_t        bk;
    rail_store_service_timing_t tm;
    bool                        has_tm, disrupted;
    rail_money_t                admin_fee_p = 0, refund_net_p = 0;
    bool                        released;
    rail_err_t                  err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }

    utn[0] = reason[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_i64(js, jl, "booking_id", &bk_i);
        (void)rail_json_find_str(js, jl, "utn", utn, sizeof(utn), NULL);
        (void)rail_json_find_str(js, jl, "reason", reason, sizeof(reason), NULL);
    }
    if (bk_i <= 0 && utn[0] == '\0') {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Provide positive booking_id or utn");
        return 400u;
    }

    memset(&bk, 0, sizeof(bk));
    err = (bk_i > 0) ? rail_store_booking_get(srv->cfg.store, (uint64_t)bk_i, &bk)
                     : rail_store_booking_get_by_utn(srv->cfg.store, utn, &bk);
    if (err != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOT_FOUND", "Booking not found");
        return 404u;
    }
    if (!rail_ct_equal(bk.subject_id, sub_id, RAIL_COMP_UUID_LEN)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "BOOKING_OWNERSHIP_DENIED",
                                   "Booking does not belong to authenticated passenger");
        return 403u;
    }
    rail_secure_zero(sub_id, sizeof(sub_id));

    if (bk.status != (uint8_t)RAIL_BOOK_CONFIRMED || bk.scan_count > 0u ||
        (srv->cfg.contactless && rail_cl_barcode_is_refund_blocked(srv->cfg.contactless, bk.utn))) {
        (void)rail_http_json_error(body, "REFUND_DENIED",
                                   "Only unscanned confirmed bookings can be self-service refunded");
        return 409u;
    }

    memset(&tm, 0, sizeof(tm));
    has_tm    = (rail_store_service_timing_get(srv->cfg.store, bk.route_train_date, &tm) == RAIL_OK);
    disrupted = has_tm && (tm.delay_min >= 15u || tm.cancelled);
    admin_fee_p  = disrupted ? 0 : ((bk.net_fare_minor < 1000) ? bk.net_fare_minor : 1000);
    refund_net_p = bk.net_fare_minor - admin_fee_p;

    err = rail_web__surrender_ticket(srv, &bk, refund_net_p, false, now_ms, &jrnl_id, &released);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Refund ledger execution failed");
        return err == RAIL_ERR_CONFLICT ? 409u : (err == RAIL_ERR_DENIED ? 403u : 500u);
    }

    (void)rail_buf_printf(
        body,
        "{\"refunded\":true,\"booking_id\":%llu,\"gross_fare_p\":%lld,\"admin_fee_p\":%lld,"
        "\"refund_net_p\":%lld,\"disruption_fee_waived\":%s,\"seats_released\":%s,"
        "\"bike_slot_released\":%u,\"ledger_journal_id\":%llu,\"currency\":\"%s\"}",
        (unsigned long long)bk.booking_id, (long long)bk.net_fare_minor,
        (long long)admin_fee_p, (long long)refund_net_p,
        disrupted ? "true" : "false", released ? "true" : "false",
        released ? (unsigned)bk.bike_slot_1based : 0u,
        (unsigned long long)jrnl_id, (bk.currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_mobile_booking_exchange(rail_web_server_t *srv,
                                                      const rail_http_req_t *req,
                                                      rail_buf_t *body)
{
    uint64_t                    aid = 0u, now_ms = rail_unix_ms_now(), new_bk_id = 0u, jrnl_id = 0u;
    uint8_t                     sub_id[RAIL_COMP_UUID_LEN];
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    int64_t                     bk_i = 0;
    char                        utn[20], new_date[16], new_from[8], new_to[8], new_tier_s[16];
    char                        new_rtd[48], new_seat_lbl[16];
    bool                        reserve_cycle = false, has_tm = false, disrupted = false;
    rail_uk_fare_tier_t         new_tier = RAIL_FARE_OFFPEAK;
    rail_store_booking_t        old_bk, new_bk;
    rail_store_service_timing_t tm;
    const rail_uk_station_t    *so, *sd;
    rail_uk_search_req_t        sreq;
    rail_uk_journey_t           jrns[4];
    size_t                      jcnt = 0u;
    rail_money_t                new_gross_p = 0, new_fare_p = 0, admin_fee_p = 0, delta_p = 0;
    uint64_t                    new_lmask;
    uint32_t                    old_st;
    rail_store_ledger_journal_t jrnl;
    rail_seat_hold_t            shold;
    uint32_t                    new_inv_stripe = 0u;
    uint32_t                    new_inv_idx = UINT32_MAX;
    uint16_t                    new_bike_slot = 0u;
    rail_eticket_t              etk;
    rail_err_t                  err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }

    utn[0] = new_date[0] = new_from[0] = new_to[0] = new_tier_s[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_i64(js, jl, "booking_id", &bk_i);
        (void)rail_json_find_str(js, jl, "utn", utn, sizeof(utn), NULL);
        (void)rail_json_find_str(js, jl, "new_date", new_date, sizeof(new_date), NULL);
        (void)rail_json_find_str(js, jl, "new_from", new_from, sizeof(new_from), NULL);
        (void)rail_json_find_str(js, jl, "new_to", new_to, sizeof(new_to), NULL);
        (void)rail_json_find_str(js, jl, "new_tier", new_tier_s, sizeof(new_tier_s), NULL);
        (void)rail_json_find_bool(js, jl, "reserve_cycle", &reserve_cycle);
    }
    if ((bk_i <= 0 && utn[0] == '\0') || !rail_web__valid_iso_date(new_date)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID",
                                   "Provide booking_id/utn and valid new_date (YYYY-MM-DD)");
        return 400u;
    }

    memset(&old_bk, 0, sizeof(old_bk));
    err = (bk_i > 0) ? rail_store_booking_get(srv->cfg.store, (uint64_t)bk_i, &old_bk)
                     : rail_store_booking_get_by_utn(srv->cfg.store, utn, &old_bk);
    if (err != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOT_FOUND", "Booking not found");
        return 404u;
    }
    if (!rail_ct_equal(old_bk.subject_id, sub_id, RAIL_COMP_UUID_LEN)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "BOOKING_OWNERSHIP_DENIED",
                                   "Booking does not belong to authenticated passenger");
        return 403u;
    }
    rail_secure_zero(sub_id, sizeof(sub_id));

    if (old_bk.status != (uint8_t)RAIL_BOOK_CONFIRMED || old_bk.scan_count > 0u ||
        (srv->cfg.contactless && rail_cl_barcode_is_refund_blocked(srv->cfg.contactless, old_bk.utn))) {
        (void)rail_http_json_error(body, "EXCHANGE_DENIED",
                                   "Only unscanned confirmed bookings can be exchanged");
        return 409u;
    }

    if (new_from[0] == '\0') rail_web__copy_cstr(new_from, sizeof(new_from), old_bk.origin_crs);
    if (new_to[0] == '\0')   rail_web__copy_cstr(new_to, sizeof(new_to), old_bk.dest_crs);
    new_tier = (rail_uk_fare_tier_t)old_bk.fare_tier;
    if (new_tier_s[0] != '\0') (void)rail_web__parse_tier(new_tier_s, &new_tier);

    rail_uk_station_t from_tmp, to_tmp;
    so = rail_uk_resolve_station(new_from, &from_tmp);
    sd = rail_uk_resolve_station(new_to, &to_tmp);
    if (!so || !sd || so->id == sd->id) {
        (void)rail_http_json_error(body, "INVALID_OD", "Valid distinct UK CRS new_from/new_to required");
        return 400u;
    }

    memset(&sreq, 0, sizeof(sreq));
    rail_web__route_calls(srv->cfg.store, sreq.skip);
    sreq.origin_station_id = so->id;
    sreq.dest_station_id   = sd->id;
    sreq.railcard_id       = (old_bk.railcard_id < (uint8_t)RAIL_RC_ENUM_COUNT)
                                 ? (rail_uk_railcard_id_t)old_bk.railcard_id : RAIL_RC_NONE;
    if (!rail_web__calendar(new_date, &sreq)) return rail_web__bad_time(body);
    sreq.depart_min        = 660u;
    sreq.adults            = 1u;
    err = rail_uk_search_journeys(&sreq, jrns, 4u, &jcnt);
    if (err != RAIL_OK || jcnt == 0u) {
        (void)rail_http_json_error(body, "NO_ROUTE", "No route found for exchange OD");
        return 404u;
    }
    if (jrns[0].currency != old_bk.currency) {
        (void)rail_http_json_error(body, "CURRENCY_MISMATCH", "Exchange requires the same currency");
        return 400u;
    }
    rail_uk_journey_price(&jrns[0], new_tier, &new_gross_p, &new_fare_p);
    if (old_bk.is_return && (!rail_mul_i64(new_fare_p, 2, &new_fare_p) || !rail_mul_i64(new_gross_p, 2, &new_gross_p))) {
        (void)rail_http_json_error(body, "OVERFLOW", "Exchange fare overflow");
        return 400u;
    }

    memset(&tm, 0, sizeof(tm));
    has_tm      = (rail_store_service_timing_get(srv->cfg.store, old_bk.route_train_date, &tm) == RAIL_OK);
    disrupted   = has_tm && (tm.delay_min >= 15u || tm.cancelled);
    admin_fee_p = disrupted ? 0 : 1000;
    {
        rail_money_t fare_diff = 0;
        if (!rail_sub_i64(new_fare_p, old_bk.net_fare_minor, &fare_diff) ||
            !rail_add_i64(fare_diff, admin_fee_p, &delta_p)) {
            (void)rail_http_json_error(body, "OVERFLOW", "Exchange delta overflow");
            return 400u;
        }
    }

    rail_web__service_id(new_rtd, sizeof(new_rtd), &jrns[0], new_date, sreq.depart_min);
    new_lmask = jrns[0].legs[0].segment_mask;
    if (new_lmask == 0u) new_lmask = 1u;
    old_st = rail_web__rtd_stripe(rail_web__rtd_hash(old_bk.route_train_date));
    new_bk_id = atomic_fetch_add_explicit(&srv->next_booking_id, 1u, memory_order_relaxed);

    /* Atomically allocate + commit new seat (+ optional cycle bay) under striped mutex */
    memset(&shold, 0, sizeof(shold));
    new_inv_stripe = rail_web__rtd_stripe(rail_web__rtd_hash(new_rtd));
    /* Always acquire both trains in stripe order, including reverse exchanges. */
    if (old_st < new_inv_stripe) rail_mutex_lock(&srv->seat_stripes[old_st].mu);
    rail_mutex_lock(&srv->seat_stripes[new_inv_stripe].mu);
    if (old_st > new_inv_stripe) rail_mutex_lock(&srv->seat_stripes[old_st].mu);
    {
        rail_seat_inventory_t *ninv = rail_web__get_or_init_inv_locked(
            srv, new_inv_stripe, new_rtd, jrns[0].legs[0].corridor_id, &new_inv_idx, NULL);
        if (!ninv) {
            err = RAIL_ERR_NOMEM;
        } else {
            err = rail_store_seat_hold_prefs(srv->cfg.store, ninv, new_lmask, 0u, -1, 0u,
                                             now_ms, 300000u, &shold);
            if (err == RAIL_OK) {
                err = rail_store_seat_commit(srv->cfg.store, ninv, shold.hold_id, new_bk_id, now_ms);
                if (err == RAIL_OK) {
                        if (reserve_cycle) {
                        err = rail_store_bike_hold_commit(srv->cfg.store, ninv, new_lmask,
                                                          new_bk_id, now_ms, &new_bike_slot);
                        if (err != RAIL_OK) {
                            rail_err_t uerr = rail_store_seat_uncommit(srv->cfg.store, ninv, new_lmask,
                                                                       shold.seat_index, 0u, now_ms);
                            (void)uerr;
                            }
                    }
                } else {
                    rail_err_t rerr = rail_store_seat_release(srv->cfg.store, ninv, shold.hold_id);
                    (void)rerr;
                }
                if (new_inv_idx < srv->seat_inv_total) rail_web__inv_publish_slot(&srv->seat_slots[new_inv_idx]);
            }
        }
    }
    if (err != RAIL_OK) {
        if (old_st > new_inv_stripe) rail_mutex_unlock(&srv->seat_stripes[old_st].mu);
        rail_mutex_unlock(&srv->seat_stripes[new_inv_stripe].mu);
        if (old_st < new_inv_stripe) rail_mutex_unlock(&srv->seat_stripes[old_st].mu);
        (void)rail_http_json_error(body, rail_err_str(err), "No seat/cycle capacity on replacement train");
        return (err == RAIL_ERR_NOMEM) ? 503u : 409u;
    }

    /* Build new booking linked via parent_booking_id & issue fresh signed UTN */
    memset(&new_bk, 0, sizeof(new_bk));
    new_bk.booking_id        = new_bk_id;
    new_bk.parent_booking_id = old_bk.booking_id;
    (void)snprintf(new_bk.booking_ref, sizeof(new_bk.booking_ref), "UK%08llu",
                   (unsigned long long)(new_bk_id % 100000000ULL));
    memcpy(new_bk.subject_id, old_bk.subject_id, RAIL_COMP_UUID_LEN);
    rail_web__copy_cstr(new_bk.route_train_date, sizeof(new_bk.route_train_date), new_rtd);
    new_bk.corridor_id       = jrns[0].legs[0].corridor_id;
    rail_web__copy_cstr(new_bk.origin_crs, sizeof(new_bk.origin_crs), so->crs);
    rail_web__copy_cstr(new_bk.dest_crs, sizeof(new_bk.dest_crs), sd->crs);
    {
        const rail_uk_toc_t *pt = rail_uk_toc_get(jrns[0].legs[0].toc_id);
        rail_web__copy_cstr(new_bk.toc_primary, sizeof(new_bk.toc_primary), pt ? pt->entity_code : old_bk.toc_primary);
    }
    new_bk.fare_tier         = (uint8_t)new_tier;
    new_bk.railcard_id       = old_bk.railcard_id;
    new_bk.status            = (uint8_t)RAIL_BOOK_CONFIRMED;
    new_bk.is_return         = old_bk.is_return;
    new_bk.currency          = jrns[0].currency;
    new_bk.gross_fare_minor  = new_gross_p;
    new_bk.discount_minor    = (new_gross_p > new_fare_p) ? (new_gross_p - new_fare_p) : 0;
    new_bk.net_fare_minor    = new_fare_p;
    new_bk.seat_index        = shold.seat_index;
    new_bk.bike_slot_1based  = new_bike_slot;
    new_bk.scan_count        = 0u;
    new_bk.max_scans         = old_bk.max_scans;
    rail_web__copy_cstr(new_bk.psp_used, sizeof(new_bk.psp_used), old_bk.psp_used);
    (void)snprintf(new_bk.idempotency_key, sizeof(new_bk.idempotency_key),
                   "EXCH-%llu-%llu", (unsigned long long)old_bk.booking_id, (unsigned long long)new_bk_id);
    new_bk.travel_utc_ms     = now_ms;
    new_bk.created_utc_ms    = now_ms;
    new_bk.updated_utc_ms    = now_ms;

    memset(&etk, 0, sizeof(etk));
    err = rail_pay_eticket_issue(srv->cfg.payments, &new_bk,
                                 rail_web__sat_sub_u64(now_ms, 60000u),
                                 rail_web__sat_add_u64(now_ms, UINT64_C(86400000)), &etk);
    if (err == RAIL_OK) {
        rail_web__copy_cstr(new_bk.utn, sizeof(new_bk.utn), etk.utn);
        memcpy(new_bk.eticket_sig, etk.hmac_sig, 32u);
    }

    /* Persist the replacement, old ticket cancellation and any delta together. */
    if (err == RAIL_OK && delta_p != 0) {
        rail_money_t                abs_d = (delta_p > 0) ? delta_p : -delta_p;
        memset(&jrnl, 0, sizeof(jrnl));
        (void)snprintf(jrnl.idempotency_key, sizeof(jrnl.idempotency_key),
                       "MOB-EXCH-%llu-%llu", (unsigned long long)old_bk.booking_id,
                       (unsigned long long)new_bk_id);
        rail_web__copy_cstr(jrnl.event_type, sizeof(jrnl.event_type), "TICKET_EXCHANGE");
        jrnl.ref_id        = new_bk_id;
        jrnl.currency      = new_bk.currency;
        jrnl.posted_utc_ms = now_ms;
        jrnl.entry_count   = 2u;
        if (delta_p > 0) {
            rail_web__copy_cstr(jrnl.entries[0].account_code, sizeof(jrnl.entries[0].account_code), "PSP_RECEIVABLE");
            rail_web__copy_cstr(jrnl.entries[0].entity_code, sizeof(jrnl.entries[0].entity_code), "PSP");
            jrnl.entries[0].debit_minor  = abs_d;
            rail_web__copy_cstr(jrnl.entries[1].account_code, sizeof(jrnl.entries[1].account_code), "TOC_PAYABLE");
            rail_web__copy_cstr(jrnl.entries[1].entity_code, sizeof(jrnl.entries[1].entity_code), new_bk.toc_primary);
            jrnl.entries[1].credit_minor = abs_d;
        } else {
            rail_web__copy_cstr(jrnl.entries[0].account_code, sizeof(jrnl.entries[0].account_code), "TOC_PAYABLE");
            rail_web__copy_cstr(jrnl.entries[0].entity_code, sizeof(jrnl.entries[0].entity_code), old_bk.toc_primary);
            jrnl.entries[0].debit_minor  = abs_d;
            rail_web__copy_cstr(jrnl.entries[1].account_code, sizeof(jrnl.entries[1].account_code), "CUSTOMER_REFUND_PAYABLE");
            rail_web__copy_cstr(jrnl.entries[1].entity_code, sizeof(jrnl.entries[1].entity_code), "CST");
            jrnl.entries[1].credit_minor = abs_d;
        }
    }
    if (err == RAIL_OK)
        err = rail_store_booking_exchange(srv->cfg.store, &new_bk, delta_p ? &jrnl : NULL, &jrnl_id);
    bool released = false;
    if (err == RAIL_OK) {
        if (delta_p) atomic_fetch_add_explicit(&srv->ledger_journals_cache, 1u, memory_order_relaxed);
        released = rail_web__release_booking_locked(srv, old_st, &old_bk, now_ms);
    } else {
        rail_web_inv_slot_t *slot = &srv->seat_slots[new_inv_idx];
        rail_err_t undo = rail_store_seat_uncommit(srv->cfg.store, &slot->inv, new_lmask,
                                                     shold.seat_index, new_bike_slot, now_ms);
        if (undo != RAIL_OK) err = undo;
        rail_web__inv_publish_slot(slot);
    }
    if (old_st > new_inv_stripe) rail_mutex_unlock(&srv->seat_stripes[old_st].mu);
    rail_mutex_unlock(&srv->seat_stripes[new_inv_stripe].mu);
    if (old_st < new_inv_stripe) rail_mutex_unlock(&srv->seat_stripes[old_st].mu);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Exchange persistence failed");
        return err == RAIL_ERR_CONFLICT ? 409u : 500u;
    }

    (void)snprintf(new_seat_lbl, sizeof(new_seat_lbl), "%c-%u%c",
                   shold.coach_letter ? shold.coach_letter : 'C',
                   (unsigned)(shold.row_num ? shold.row_num : 1u),
                   shold.seat_letter ? shold.seat_letter : 'A');
    (void)rail_buf_printf(
        body,
        "{\"exchanged\":true,\"old_booking_id\":%llu,\"new_booking_id\":%llu,"
        "\"parent_booking_id\":%llu,\"new_utn\":\"%s\",\"new_route_train_date\":\"%s\","
        "\"new_seat_label\":\"%s\",\"bike_slot\":%u,\"old_fare_p\":%lld,\"new_fare_p\":%lld,"
        "\"admin_fee_p\":%lld,\"delta_p\":%lld,\"disruption_fee_waived\":%s,"
        "\"old_utn_invalidated\":true,\"seats_released\":%s,\"ledger_journal_id\":%llu}",
        (unsigned long long)old_bk.booking_id, (unsigned long long)new_bk_id,
        (unsigned long long)old_bk.booking_id, new_bk.utn, new_rtd,
        new_seat_lbl, (unsigned)new_bike_slot,
        (long long)old_bk.net_fare_minor, (long long)new_fare_p,
        (long long)admin_fee_p, (long long)delta_p,
        disrupted ? "true" : "false", released ? "true" : "false", (unsigned long long)jrnl_id);
    return 200u;
}

static uint16_t rail_web__api_mobile_digital_payg(rail_web_server_t *srv,
                                                  const rail_http_req_t *req,
                                                  bool is_checkout,
                                                  rail_buf_t *body)
{
    uint64_t          aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t           sub_id[RAIL_COMP_UUID_LEN];
    const char       *js = (const char *)req->body;
    size_t            jl = req->body_len;
    int64_t           lat_i = 0, lon_i = 0, cli_ms = 0;
    uint64_t          tap_utc_ms = now_ms;
    char              stn_crs[4], stn_name[64];
    uint32_t          dist_m = 0u;
    rail_cl_tap_req_t treq;
    rail_cl_tap_res_t tres;
    rail_err_t        err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    if (!js || jl == 0u ||
        !rail_json_find_i64(js, jl, "lat_e5", &lat_i) ||
        !rail_json_find_i64(js, jl, "lon_e5", &lon_i) ||
        lat_i < -9000000 || lat_i > 9000000 || lon_i < -18000000 || lon_i > 18000000) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID_GPS", "Valid integer lat_e5 and lon_e5 required");
        return 400u;
    }
    if (rail_json_find_i64(js, jl, "client_utc_ms", &cli_ms) && cli_ms > 0) {
        uint64_t cm = (uint64_t)cli_ms;
        if (cm <= now_ms + UINT64_C(300000) &&
            (now_ms <= UINT64_C(86400000) || cm + UINT64_C(86400000) >= now_ms)) {
            tap_utc_ms = cm;
        }
    }

    stn_crs[0] = stn_name[0] = '\0';
    err = rail_uk_find_nearest_station((int32_t)lat_i, (int32_t)lon_i,
                                       srv->cfg.ext_stations, 500u,
                                       stn_crs, stn_name, &dist_m);
    if (err != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "OUTSIDE_GEOFENCE",
                                   "No UK railway station within 500m GPS geofence");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 400u;
    }

    memset(&treq, 0, sizeof(treq));
    memset(&tres, 0, sizeof(tres));
    err = rail_hkdf_sha256(srv->cfg.kek_ring->par_hmac_key, 32u,
                           sub_id, RAIL_COMP_UUID_LEN,
                           (const uint8_t *)"rail-dpayg-par-v1", 17u,
                           treq.par_hash, 32u);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Digital PAYG PAR derivation failed");
        return 500u;
    }

    treq.tap_id        = atomic_fetch_add_explicit(&srv->next_tap_id, 1u, memory_order_relaxed);
    treq.offline_seq   = treq.tap_id;
    treq.emv_atc       = (uint16_t)(treq.tap_id & 0xFFFFu);
    treq.emv_cid       = 0x80u;
    treq.key_epoch     = 1u;
    treq.reader_utc_ms = tap_utc_ms;
    rail_web__copy_cstr(treq.station_crs, sizeof(treq.station_crs), stn_crs);
    rail_web__copy_cstr(treq.gate_id, sizeof(treq.gate_id), "DPAYG-GPS");
    treq.media         = RAIL_MEDIA_APPLE_PAY_ECP;
    treq.scheme        = RAIL_CL_SCHEME_VISA;
    treq.direction     = is_checkout ? RAIL_CL_DIR_EXIT : RAIL_CL_DIR_ENTRY;
    treq.oda_status    = RAIL_CL_ODA_FDDA_OK;

    err = rail_cl_sign_tap(srv->cfg.contactless->gate_hmac_key, &treq, treq.device_sig);
    if (err == RAIL_OK) {
        err = rail_cl_process_tap(srv->cfg.contactless, &treq, &tres);
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Digital PAYG tap processing failed");
        return 400u;
    }

    {
        bool cap_applied = (tres.daily_cap_p > 0 && tres.daily_spend_p >= tres.daily_cap_p) ||
                           (tres.weekly_cap_p > 0 && tres.weekly_spend_p >= tres.weekly_cap_p);
        (void)rail_buf_printf(
            body,
            "{\"direction\":\"%s\",\"station_crs\":\"%s\",\"station_name\":",
            is_checkout ? "CHECKOUT" : "CHECKIN", stn_crs);
        (void)rail_http_json_str(body, stn_name);
        (void)rail_buf_printf(
            body,
            ",\"dist_m\":%u,\"decision\":\"%s\",\"barrier_open\":%s,"
            "\"cap_applied\":%s,\"fare_charged_p\":%lld,\"daily_spend_p\":%lld,"
            "\"daily_cap_p\":%lld,\"weekly_spend_p\":%lld,\"weekly_cap_p\":%lld,"
            "\"zero_pan\":true}",
            (unsigned)dist_m, rail_cl_decision_str(tres.decision),
            tres.barrier_open ? "true" : "false", cap_applied ? "true" : "false",
            (long long)tres.tentative_leg_fare_p, (long long)tres.daily_spend_p,
            (long long)tres.daily_cap_p, (long long)tres.weekly_spend_p,
            (long long)tres.weekly_cap_p);
    }
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_TAP, now_ms,
                             treq.tap_id, (int64_t)dist_m,
                             is_checkout ? 2 : 1, 200, stn_crs);
    return 200u;
}

static RAIL_COLD bool rail_web__parse_signed_i64(const char **pp, const char *end, int64_t *out)
{
    const char *p = *pp;
    bool        neg = false;
    uint64_t    acc = 0u;
    size_t      dig = 0u;

    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (p < end && *p == '-') { neg = true; p++; }
    while (p < end && *p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (acc > (UINT64_C(9223372036854775807) - d) / 10u) return false;
        acc = acc * 10u + d;
        dig++;
        p++;
    }
    if (dig == 0u) return false;
    *out = neg ? -(int64_t)acc : (int64_t)acc;
    *pp  = p;
    return true;
}

/* Parse compact "fixes":[[lat_e5,lon_e5,utc_ms,speed_cms,accuracy_m], ...] (zero malloc) */
static RAIL_COLD bool rail_web__parse_gps_fixes(const char *js,
                                                size_t jl,
                                                rail_uk_gps_fix_t *out,
                                                size_t max_n,
                                                size_t *out_n)
{
    const char *p, *end;
    size_t      n = 0u;

    if (!js || !out || !out_n || max_n == 0u) return false;
    *out_n = 0u;
    size_t pos;
    if (!rail_json_find_val(js, jl, "fixes", &pos) || pos >= jl || js[pos] != '[') return false;
    end = js + jl;
    p = js + pos + 1u;

    while (p < end) {
        int64_t vals[5];
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
        if (p == end) return false;
        if (*p == ']') break;
        if (n) {
            if (*p++ != ',') return false;
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
            if (p == end) return false;
        }
        if (*p != '[') return false;
        p++;
        for (int k = 0; k < 5; ++k) {
            if (!rail_web__parse_signed_i64(&p, end, &vals[k])) return false;
            while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
            if (k < 4) {
                if (p >= end || *p != ',') return false;
                p++;
            }
        }
        if (p >= end || *p != ']') return false;
        p++;
        if (vals[0] < -9000000 || vals[0] > 9000000 || vals[1] < -18000000 || vals[1] > 18000000 ||
            n >= max_n || vals[2] <= 0 || vals[3] < 0 || vals[3] > 200000 ||
            vals[4] < 0 || vals[4] > 65535) {
            return false;
        }
        out[n].lat_e5     = (int32_t)vals[0];
        out[n].lon_e5     = (int32_t)vals[1];
        out[n].utc_ms     = (uint64_t)vals[2];
        out[n].speed_cms  = (uint32_t)vals[3];
        out[n].accuracy_m = (uint16_t)vals[4];
        out[n].pad_       = 0u;
        n++;
    }
    if (p == end || !n) return false;
    *out_n = n;
    return true;
}

static RAIL_COLD uint16_t rail_web__api_stations_nearest(rail_web_server_t *srv,
                                                         const rail_http_req_t *req,
                                                         rail_buf_t *body)
{
    char     lat_s[24], lon_s[24], rad_s[16], crs[4], nm[64];
    int64_t  lat_i = 0, lon_i = 0;
    uint64_t rad_u = 5000u;
    uint32_t dist_m = 0u;
    const char *p;
    rail_err_t err;

    lat_s[0] = lon_s[0] = rad_s[0] = crs[0] = nm[0] = '\0';
    (void)rail_http_query_get(req->query, "lat_e5", lat_s, sizeof(lat_s));
    (void)rail_http_query_get(req->query, "lon_e5", lon_s, sizeof(lon_s));
    (void)rail_http_query_get(req->query, "radius_m", rad_s, sizeof(rad_s));
    p = lat_s;
    if (!rail_web__parse_signed_i64(&p, lat_s + strlen(lat_s), &lat_i) || *p != '\0') {
        (void)rail_http_json_error(body, "INVALID_GPS", "Valid integer query param lat_e5 required");
        return 400u;
    }
    p = lon_s;
    if (!rail_web__parse_signed_i64(&p, lon_s + strlen(lon_s), &lon_i) || *p != '\0') {
        (void)rail_http_json_error(body, "INVALID_GPS", "Valid integer query param lon_e5 required");
        return 400u;
    }
    if (rad_s[0] != '\0') {
        if (!rail_http_parse_u64_strict(rail_str_from_cstr(rad_s), &rad_u) || rad_u == 0u || rad_u > 100000u) {
            (void)rail_http_json_error(body, "INVALID_RADIUS", "radius_m must be 1..100000");
            return 400u;
        }
    }
    if (lat_i < -9000000 || lat_i > 9000000 || lon_i < -18000000 || lon_i > 18000000) {
        (void)rail_http_json_error(body, "INVALID_GPS", "GPS coordinates out of WGS84 range");
        return 400u;
    }
    err = rail_uk_find_nearest_station((int32_t)lat_i, (int32_t)lon_i, srv->cfg.ext_stations,
                                       (uint32_t)rad_u, crs, nm, &dist_m);
    if (err == RAIL_ERR_NOT_FOUND) {
        (void)rail_http_json_error(body, "OUTSIDE_GEOFENCE", "No GB station found within requested radius");
        return 404u;
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "INVALID_GPS", "GPS coordinates out of WGS84 range");
        return 400u;
    }
    (void)rail_buf_printf(body, "{\"station_crs\":\"%s\",\"station_name\":", crs);
    (void)rail_http_json_str(body, nm);
    (void)rail_buf_printf(
        body,
        ",\"dist_m\":%u,\"within_500m_checkin\":%s,\"gb_stations_scanned\":%u,"
        "\"data_licence\":\"OGL-v3.0\"}",
        (unsigned)dist_m, (dist_m <= 500u) ? "true" : "false",
        (unsigned)RAIL_UK_GB_STATION_COUNT);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_mobile_digital_payg_be_out(rail_web_server_t *srv,
                                                                   const rail_http_req_t *req,
                                                                   rail_buf_t *body)
{
    uint64_t              aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t               sub_id[RAIL_COMP_UUID_LEN];
    const char           *js = (const char *)req->body;
    size_t                jl = req->body_len, nfix = 0u;
    rail_uk_gps_fix_t     fixes[RAIL_UK_CIBO_MAX_POINTS];
    rail_uk_cibo_result_t cres;
    rail_cl_tap_req_t     treq;
    rail_cl_tap_res_t     tres;
    rail_err_t            err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    if (!js || jl == 0u ||
        !rail_web__parse_gps_fixes(js, jl, fixes, RAIL_UK_CIBO_MAX_POINTS, &nfix)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(
            body, "INVALID_FIXES",
            "fixes must be 1..32 arrays of [lat_e5,lon_e5,utc_ms,speed_cms,accuracy_m]");
        return 400u;
    }

    err = rail_uk_detect_rural_be_out(fixes, nfix, now_ms, srv->cfg.ext_stations, &cres);
    if (err != RAIL_OK) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID_TRAJECTORY",
                                   "GPS trajectory timestamps or coordinates invalid");
        return 400u;
    }
    if (cres.state == RAIL_CIBO_IMPOSSIBLE_TRAVEL) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "IMPOSSIBLE_TRAVEL",
                                   "Rejected GPS trajectory exceeding 360 km/h (anti-spoof)");
        return 400u;
    }
    if (cres.state == RAIL_CIBO_LOW_ACCURACY) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_buf_printf(
            body,
            "{\"error\":\"LOW_GPS_ACCURACY\",\"be_out_triggered\":false,"
            "\"state\":\"LOW_ACCURACY\",\"filtered_noisy_cnt\":%u,"
            "\"message\":\"All fixes exceeded 150m accuracy threshold; awaiting clearer fix\"}",
            (unsigned)cres.filtered_noisy_cnt);
        return 422u;
    }
    if (cres.state != RAIL_CIBO_ALIGHT_CONFIRMED) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_buf_printf(
            body,
            "{\"be_out_triggered\":false,\"state\":\"IN_TRANSIT\","
            "\"valid_fix_cnt\":%u,\"filtered_noisy_cnt\":%u,"
            "\"message\":\"Passenger still in transit; journey kept open\"}",
            (unsigned)cres.valid_fix_cnt, (unsigned)cres.filtered_noisy_cnt);
        return 200u;
    }

    memset(&treq, 0, sizeof(treq));
    memset(&tres, 0, sizeof(tres));
    err = rail_hkdf_sha256(srv->cfg.kek_ring->par_hmac_key, 32u,
                           sub_id, RAIL_COMP_UUID_LEN,
                           (const uint8_t *)"rail-dpayg-par-v1", 17u,
                           treq.par_hash, 32u);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "CRYPTO", "Digital PAYG PAR derivation failed");
        return 500u;
    }

    treq.tap_id        = atomic_fetch_add_explicit(&srv->next_tap_id, 1u, memory_order_relaxed);
    treq.offline_seq   = treq.tap_id;
    treq.emv_atc       = (uint16_t)(treq.tap_id & 0xFFFFu);
    treq.emv_cid       = 0x80u;
    treq.key_epoch     = 1u;
    treq.reader_utc_ms = cres.alight_utc_ms; /* Exact rural alighting timestamp, not upload time! */
    rail_web__copy_cstr(treq.station_crs, sizeof(treq.station_crs), cres.station_crs);
    rail_web__copy_cstr(treq.gate_id, sizeof(treq.gate_id),
                        cres.offline_deferred ? "DPAYG-OFFL" : "DPAYG-CIBO");
    treq.media         = RAIL_MEDIA_APPLE_PAY_ECP;
    treq.scheme        = RAIL_CL_SCHEME_VISA;
    treq.direction     = RAIL_CL_DIR_EXIT;
    treq.oda_status    = RAIL_CL_ODA_FDDA_OK;

    err = rail_cl_sign_tap(srv->cfg.contactless->gate_hmac_key, &treq, treq.device_sig);
    if (err == RAIL_OK) {
        err = rail_cl_process_tap(srv->cfg.contactless, &treq, &tres);
    }
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Be-Out tap settlement failed");
        return 400u;
    }

    {
        bool cap_applied = (tres.daily_cap_p > 0 && tres.daily_spend_p >= tres.daily_cap_p) ||
                           (tres.weekly_cap_p > 0 && tres.weekly_spend_p >= tres.weekly_cap_p);
        (void)rail_buf_printf(
            body,
            "{\"be_out_triggered\":true,\"state\":\"ALIGHT_CONFIRMED\","
            "\"direction\":\"CHECKOUT\",\"gate_id\":\"%s\",\"station_crs\":\"%s\",\"station_name\":",
            treq.gate_id, cres.station_crs);
        (void)rail_http_json_str(body, cres.station_name);
        (void)rail_buf_printf(
            body,
            ",\"station_dist_m\":%u,\"alight_utc_ms\":%llu,\"walk_away_ms\":%llu,"
            "\"walk_away_dist_m\":%u,\"offline_deferred\":%s,"
            "\"valid_fix_cnt\":%u,\"filtered_noisy_cnt\":%u,"
            "\"decision\":\"%s\",\"cap_applied\":%s,\"fare_charged_p\":%lld,"
            "\"daily_spend_p\":%lld,\"daily_cap_p\":%lld,\"zero_pan\":true}",
            (unsigned)cres.station_dist_m, (unsigned long long)cres.alight_utc_ms,
            (unsigned long long)cres.walk_away_ms, (unsigned)cres.walk_away_dist_m,
            cres.offline_deferred ? "true" : "false",
            (unsigned)cres.valid_fix_cnt, (unsigned)cres.filtered_noisy_cnt,
            rail_cl_decision_str(tres.decision), cap_applied ? "true" : "false",
            (long long)tres.tentative_leg_fare_p, (long long)tres.daily_spend_p,
            (long long)tres.daily_cap_p);
    }
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_TAP, now_ms,
                             treq.tap_id, (int64_t)cres.walk_away_dist_m, 2, 200, cres.station_crs);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_outbox_pull(rail_web_server_t *srv,
                                                     const rail_http_req_t *req,
                                                     bool is_tls,
                                                     rail_arena_t *arena,
                                                     rail_buf_t *body,
                                                     char out_sig_hdr[80])
{
    rail_op_principal_t        p;
    char                       topic[48], lim_s[12];
    size_t                     limit = 16u, cnt = 0u;
    rail_store_outbox_event_t *evs;
    uint8_t                    mac[32];
    char                       mac_hex[65];
    rail_err_t                 err;

    out_sig_hdr[0] = '\0';
    if (!srv->cfg.dev_mode && !rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator or Admin session required");
        return 401u;
    }

    topic[0] = lim_s[0] = '\0';
    (void)rail_http_query_get(req->query, "topic", topic, sizeof(topic));
    if (rail_http_query_get(req->query, "limit", lim_s, sizeof(lim_s))) {
        uint64_t u = 0u;
        if (rail_http_parse_u64_strict(rail_str_from_cstr(lim_s), &u) && u >= 1u) {
            limit = (u > 32u) ? 32u : (size_t)u;
        }
    }

    evs = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_outbox_event_t, limit);
    if (!evs) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = (topic[0] != '\0')
              ? rail_store_outbox_claim_by_topic(srv->cfg.store, topic, evs, limit, &cnt)
              : rail_store_outbox_claim_pending(srv->cfg.store, evs, limit, &cnt);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Outbox pull failed");
        return 500u;
    }

    (void)rail_buf_printf(
        body,
        "{\"specversion\":\"1.0\",\"source\":\"urn:uk:rail:gbr\",\"epoch_sha256\":\"%s\","
        "\"count\":%llu,\"events\":[",
        srv->rule_epoch.hex, (unsigned long long)cnt);
    for (size_t i = 0u; i < cnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"specversion\":\"1.0\",\"id\":\"%llu\",\"event_id\":%llu,"
            "\"source\":\"urn:uk:rail:gbr\",\"type\":",
            (unsigned long long)evs[i].event_id, (unsigned long long)evs[i].event_id);
        (void)rail_http_json_str(body, evs[i].topic);
        (void)rail_buf_put_cstr(body, ",\"subject\":\"");
        (void)rail_json_escape(body, evs[i].aggregate_type, strlen(evs[i].aggregate_type));
        (void)rail_buf_put_char(body, '/');
        (void)rail_json_escape(body, evs[i].aggregate_id, strlen(evs[i].aggregate_id));
        (void)rail_buf_printf(
            body,
            "\",\"time_utc_ms\":%llu,\"epoch_sha256\":\"%s\",\"datacontenttype\":\"application/json\",\"data\":",
            (unsigned long long)evs[i].created_utc_ms, srv->rule_epoch.hex);
        (void)rail_http_json_str(body, evs[i].payload_json);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "]}");

    if (!body->truncated &&
        rail_hmac_sha256(srv->enterprise_hmac_key, 32u, body->data, body->len, mac) == RAIL_OK) {
        (void)rail_hex_encode(mac, 32u, mac_hex, sizeof(mac_hex));
        (void)snprintf(out_sig_hdr, 80u, "sha256=%s", mac_hex);
        rail_secure_zero(mac, sizeof(mac));
    }
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_outbox_ack(rail_web_server_t *srv,
                                                    const rail_http_req_t *req,
                                                    bool is_tls,
                                                    rail_buf_t *body)
{
    rail_op_principal_t p;
    uint16_t            ast;
    int64_t             ev_i = 0;
    uint64_t            now_ms = rail_unix_ms_now();
    rail_err_t          err;

    /* Enforces rail_op_can_mutate() -> 403 READ_ONLY_OVERSIGHT for GOV_OVERSIGHT! */
    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    if (!req->body || req->body_len == 0u ||
        !rail_json_find_i64((const char *)req->body, req->body_len, "event_id", &ev_i) || ev_i <= 0) {
        (void)rail_http_json_error(body, "INVALID", "Positive event_id required");
        return 400u;
    }
    err = rail_store_outbox_mark_published(srv->cfg.store, (uint64_t)ev_i, now_ms);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Outbox ack failed");
        return 500u;
    }
    (void)rail_buf_printf(body, "{\"acked\":true,\"event_id\":%llu,\"published_utc_ms\":%llu}",
                          (unsigned long long)ev_i, (unsigned long long)now_ms);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_ml_features(rail_web_server_t *srv,
                                                     const rail_http_req_t *req,
                                                     bool is_tls,
                                                     rail_arena_t *arena,
                                                     rail_buf_t *body)
{
    rail_op_principal_t    p;
    rail_ml_feature_vec_t *vecs;
    size_t                 cnt = 0u;
    rail_err_t             err;

    if (!srv->cfg.dev_mode && !rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator or Gov Oversight session required");
        return 401u;
    }
    vecs = RAIL_ARENA_PUSH_ARRAY(arena, rail_ml_feature_vec_t, 32u);
    if (!vecs) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_ml_extract_features(srv->cfg.store, srv->rule_epoch.prefix64, vecs, 32u, &cnt);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "ML feature extraction failed");
        return 500u;
    }

    (void)rail_buf_printf(
        body,
        "{\"zero_pii_firewall\":true,\"zero_art9_fields\":true,\"k_anon_threshold\":10,"
        "\"feature_bytes\":64,\"epoch_sha256\":\"%s\",\"count\":%llu,\"features\":[",
        srv->rule_epoch.hex, (unsigned long long)cnt);
    for (size_t i = 0u; i < cnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(
            body,
            "{\"corridor_id\":%u,\"toc_id\":%u,\"epoch_prefix\":\"%016llx\","
            "\"bookings_cnt\":%lld,\"suppressed_small_cell\":%s,\"mean_fare_p\":%lld,"
            "\"co2_saved_car_kg\":%lld,\"avg_delay_x10\":%u,\"dr_rate_bps\":%u,"
            "\"load_factor_bps\":%u,\"pax_km_total\":%u,\"electrified_25kv\":%s}",
            (unsigned)vecs[i].corridor_id, (unsigned)vecs[i].toc_id,
            (unsigned long long)vecs[i].epoch_prefix,
            (long long)vecs[i].bookings_cnt,
            vecs[i].suppressed_small_cell ? "true" : "false",
            (long long)vecs[i].mean_fare_p, (long long)vecs[i].co2_saved_car_kg,
            (unsigned)vecs[i].avg_delay_x10, (unsigned)vecs[i].dr_rate_bps,
            (unsigned)vecs[i].load_factor_bps, (unsigned)vecs[i].pax_km_total,
            vecs[i].electrified_25kv ? "true" : "false");
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_lennon_sdci(rail_web_server_t *srv,
                                                     const rail_http_req_t *req,
                                                     bool is_tls,
                                                     rail_arena_t *arena,
                                                     rail_buf_t *body,
                                                     char out_sha_hex[65])
{
    rail_op_principal_t      p;
    bool                     authed = rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &p);
    rail_store_lennon_rec_t *recs;
    size_t                   cnt = 0u;
    uint8_t                  sha[32];
    rail_err_t               err;

    out_sha_hex[0] = '\0';
    if (authed) {
        if (p.role != RAIL_OP_ROLE_CLEARING_ADMIN && p.role != RAIL_OP_ROLE_GOV_OVERSIGHT) {
            (void)rail_http_json_error(body, "ADMIN_OR_GOV_REQUIRED",
                                       "RDG LENNON SDCI+ clearing feed requires Clearing Admin or Gov Oversight");
            return 403u;
        }
    } else if (!srv->cfg.dev_mode) {
        (void)rail_http_json_error(body, "UNAUTHORIZED",
                                   "Clearing Admin or Gov Oversight session required");
        return 401u;
    }

    recs = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_lennon_rec_t, 64u);
    if (!recs) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    memset(sha, 0, sizeof(sha));
    err = rail_store_lennon_sdci_export(srv->cfg.store, recs, 64u, &cnt, sha);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "LENNON SDCI+ export failed");
        return 500u;
    }
    (void)rail_hex_encode(sha, 32u, out_sha_hex, 65u);

    (void)rail_buf_printf(
        body,
        "{\"format\":\"RDG_LENNON_SDCI+\",\"zero_pii_firewall\":true,"
        "\"manifest_sha256\":\"%s\",\"epoch_sha256\":\"%s\",\"count\":%llu,\"records\":[",
        out_sha_hex, srv->rule_epoch.hex, (unsigned long long)cnt);
    for (size_t i = 0u; i < cnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(body, "{\"booking_id\":%llu,\"utn\":", (unsigned long long)recs[i].booking_id);
        (void)rail_http_json_str(body, recs[i].utn);
        (void)rail_buf_printf(
            body,
            ",\"origin_crs\":\"%s\",\"dest_crs\":\"%s\",\"toc_primary\":\"%s\","
            "\"tis_machine_id\":\"%s\",\"status\":%u,\"bike_slot\":%u,"
            "\"currency\":\"%s\",\"net_fare_minor\":%lld,\"parent_booking_id\":%llu,"
            "\"created_utc_ms\":%llu}",
            recs[i].origin_crs, recs[i].dest_crs, recs[i].toc_primary,
            recs[i].tis_machine_id, (unsigned)recs[i].status, (unsigned)recs[i].bike_slot_1based,
            (recs[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
            (long long)recs[i].net_fare_minor, (unsigned long long)recs[i].parent_booking_id,
            (unsigned long long)recs[i].created_utc_ms);
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static const char *rail_web__gbr_stage_str(rail_gbr_toc_stage_t st)
{
    switch (st) {
        case RAIL_GBR_STAGE_LEGACY:   return "LEGACY";
        case RAIL_GBR_STAGE_REVIEWED: return "REVIEWED";
        case RAIL_GBR_STAGE_TRIAL:    return "TRIAL";
        case RAIL_GBR_STAGE_SWITCHED: return "SWITCHED";
        case RAIL_GBR_STAGE_RETIRED:  return "RETIRED";
        default:                      return "LEGACY";
    }
}

static void rail_web__emit_gbr_state_json(rail_buf_t *b, const rail_store_gbr_state_t *gs)
{
    size_t emitted = 0u;
    (void)rail_buf_put_cstr(b, "{\"authority_code\":");
    (void)rail_http_json_str(b, gs->authority_code);
    (void)rail_buf_printf(
        b,
        ",\"migrated_count\":%u,\"retired_count\":%u,\"target_count\":%u,"
        "\"cutover_toc_mask\":%u,\"dfto_target_mask\":%u,\"updated_utc_ms\":%llu,\"tocs\":[",
        (unsigned)gs->migrated_count, (unsigned)gs->retired_count, (unsigned)gs->target_count,
        (unsigned)gs->cutover_toc_mask, (unsigned)gs->dfto_target_mask,
        (unsigned long long)gs->updated_utc_ms);
    for (uint8_t tid = 0u; tid < 32u; ++tid) {
        if ((gs->dfto_target_mask & (UINT32_C(1) << tid)) == 0u) continue;
        const rail_uk_toc_t  *t = rail_uk_toc_get((rail_uk_toc_id_t)tid);
        bool                  mig = ((gs->cutover_toc_mask & (UINT32_C(1) << tid)) != 0u);
        rail_gbr_toc_stage_t  stg = rail_store_gbr_toc_stage_get(gs, (uint32_t)tid);
        if (!t) continue;
        if (emitted > 0u) (void)rail_buf_put_char(b, ',');
        (void)rail_buf_printf(b, "{\"toc_id\":%u,\"entity_code\":\"%s\",\"name\":",
                              (unsigned)tid, t->entity_code);
        (void)rail_http_json_str(b, t->name);
        (void)rail_buf_printf(b, ",\"migrated\":%s,\"stage\":\"%s\",\"channel\":\"%s\"}",
                              mig ? "true" : "false",
                              rail_web__gbr_stage_str(stg),
                              mig ? "GBR_DIRECT" : "TOC_LEGACY");
        emitted++;
    }
    (void)rail_buf_put_cstr(b, "]}");
}

static uint16_t rail_web__api_gbr_cutover_status(rail_web_server_t *srv, rail_buf_t *body)
{
    rail_store_gbr_state_t gs;
    rail_err_t             err;

    memset(&gs, 0, sizeof(gs));
    err = rail_store_gbr_state_get(srv->cfg.store, &gs);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Failed to read GBR cutover state");
        return 500u;
    }
    rail_web__emit_gbr_state_json(body, &gs);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_op_gbr_cutover(rail_web_server_t *srv,
                                             const rail_http_req_t *req,
                                             bool is_tls,
                                             rail_buf_t *body)
{
    rail_op_principal_t    p;
    uint16_t               ast;
    const char            *js = (const char *)req->body;
    size_t                 jl = req->body_len;
    char                   toc_s[8], act_s[16];
    bool                   migrated = true;
    bool                   has_action = false;
    bool                   is_revert = false;
    rail_gbr_toc_action_t  act = RAIL_GBR_ACT_SWITCH;
    const rail_uk_toc_t   *t;
    rail_store_gbr_state_t gs;
    rail_gbr_toc_stage_t   new_stg;
    uint64_t               now_ms = rail_unix_ms_now();
    rail_err_t             err;

    ast = rail_web__require_op_csrf(srv, req, is_tls, false, &p, body);
    if (ast != 200u) return ast;
    if (p.role != RAIL_OP_ROLE_CLEARING_ADMIN) {
        (void)rail_http_json_error(body, "CLEARING_ADMIN_REQUIRED",
                                   "14-DFTO-TOC GBR cutover requires RSP Clearing Admin role");
        return 403u;
    }

    toc_s[0] = act_s[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "toc_code", toc_s, sizeof(toc_s), NULL);
        (void)rail_json_find_bool(js, jl, "migrated", &migrated);
        if (rail_json_find_str(js, jl, "action", act_s, sizeof(act_s), NULL) && act_s[0] != '\0') {
            has_action = true;
            if (rail_http_str_ieq(rail_str_from_cstr(act_s), "REVIEW"))      act = RAIL_GBR_ACT_REVIEW;
            else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "TRIAL"))  act = RAIL_GBR_ACT_TRIAL;
            else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "SWITCH")) act = RAIL_GBR_ACT_SWITCH;
            else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "REVERT")) { act = RAIL_GBR_ACT_REVERT; is_revert = true; }
            else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "RETIRE")) act = RAIL_GBR_ACT_RETIRE;
            else {
                (void)rail_http_json_error(body, "INVALID_ACTION",
                                           "action must be REVIEW, TRIAL, SWITCH, REVERT, or RETIRE");
                return 400u;
            }
        }
    }
    t = (toc_s[0] != '\0') ? rail_uk_find_toc_by_code(toc_s) : NULL;
    if (!t) {
        (void)rail_http_json_error(body, "INVALID_TOC", "Valid UK DFTO toc_code required");
        return 400u;
    }

    memset(&gs, 0, sizeof(gs));
    if (has_action) {
        err = rail_store_gbr_toc_transition(srv->cfg.store, &p, t->entity_code, act, now_ms, &gs);
    } else if (migrated) {
        err = rail_store_gbr_toc_transition(srv->cfg.store, &p, t->entity_code, RAIL_GBR_ACT_SWITCH, now_ms, &gs);
    } else {
        err = rail_store_gbr_toc_cutover(srv->cfg.store, (uint8_t)t->id, false, now_ms, &gs);
    }
    if (err != RAIL_OK) {
        if (err == RAIL_ERR_CONFLICT) {
            (void)rail_http_json_error(body, "INVALID_TRANSITION",
                                       "Requested 5-stage GBR TOC transition is invalid from current stage");
            return 409u;
        }
        if (err == RAIL_ERR_DENIED) {
            (void)rail_http_json_error(body, "DENIED", "Unauthorized GBR migration transition");
            return 403u;
        }
        (void)rail_http_json_error(body, rail_err_str(err),
                                   "TOC is not part of the 14-DFTO Phase-2 consolidation set");
        return 400u;
    }
    new_stg = rail_store_gbr_toc_stage_get(&gs, (uint32_t)t->id);
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_MCT_ENDORSE, now_ms,
                             p.operator_id, (int64_t)t->id, (int64_t)new_stg, 200, t->entity_code);
    (void)rail_buf_printf(
        body,
        "{\"toc_code\":\"%s\",\"stage\":\"%s\",\"reverted\":%s,"
        "\"retired_count\":%u,\"migrated_count\":%u,\"target_count\":%u,"
        "\"legacy_tickets_protected\":true,\"gbr_state\":",
        t->entity_code, rail_web__gbr_stage_str(new_stg),
        is_revert ? "true" : "false",
        (unsigned)gs.retired_count, (unsigned)gs.migrated_count, (unsigned)gs.target_count);
    rail_web__emit_gbr_state_json(body, &gs);
    (void)rail_buf_put_char(body, '}');
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_admin_novation(rail_web_server_t *srv,
                                             const rail_http_req_t *req,
                                             bool is_tls,
                                             rail_buf_t *body)
{
    rail_op_principal_t    p;
    uint16_t               ast;
    const char            *js = (const char *)req->body;
    size_t                 jl = req->body_len;
    char                   auth_code[24];
    rail_store_gbr_state_t gs;
    uint64_t               now_ms = rail_unix_ms_now();
    rail_err_t             err;

    ast = rail_web__require_op_csrf(srv, req, is_tls, false, &p, body);
    if (ast != 200u) return ast;
    if (p.role != RAIL_OP_ROLE_CLEARING_ADMIN) {
        (void)rail_http_json_error(body, "CLEARING_ADMIN_REQUIRED",
                                   "Contracting authority novation requires RSP Clearing Admin role");
        return 403u;
    }

    auth_code[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "authority_code", auth_code, sizeof(auth_code), NULL);
    }
    if (auth_code[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID_AUTHORITY", "authority_code (e.g. GBR or DFTO) required");
        return 400u;
    }

    memset(&gs, 0, sizeof(gs));
    err = rail_store_gbr_novate_authority(srv->cfg.store, auth_code, now_ms, &gs);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Authority novation failed");
        return 400u;
    }
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_GOV_QUERY, now_ms,
                             p.operator_id, (int64_t)gs.migrated_count, 0, 200, gs.authority_code);
    rail_web__emit_gbr_state_json(body, &gs);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_gov_procurement_kpis(rail_web_server_t *srv,
                                                   const rail_http_req_t *req,
                                                   bool is_tls,
                                                   rail_arena_t *arena,
                                                   rail_buf_t *body)
{
    rail_op_principal_t         p;
    rail_store_gov_oversight_t *rep;
    rail_store_gbr_state_t      gs;
    rail_pay_unit_economics_t   ue;
    rail_telemetry_snap_t       tsnap;
    uint64_t                    now_ms = rail_unix_ms_now();
    uint32_t                    estates_rem;
    bool                        lbal, parity_ok;
    rail_err_t                  err;

    if (!rail_web__gov_verify_cookie(srv, req, is_tls, &p)) {
        rail_op_principal_t op_p;
        if (rail_web__op_verify_cookie(srv, req, is_tls, &op_p)) {
            (void)rail_http_json_error(body, "GOV_OVERSIGHT_REQUIRED",
                                       "3FA UK Parliamentary Select Committee session required");
            return 403u;
        }
        (void)rail_http_json_error(body, "UNAUTHORIZED", "3FA Parliamentary session required");
        return 401u;
    }

    rep = RAIL_ARENA_PUSH(arena, rail_store_gov_oversight_t);
    if (!rep) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_gov_oversight_query(srv->cfg.store, &p, now_ms, rep);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Gov oversight KPI query failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }
    memset(&gs, 0, sizeof(gs));
    err = rail_store_gbr_state_get(srv->cfg.store, &gs);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "GBR state query failed");
        return 500u;
    }
    memset(&ue, 0, sizeof(ue));
    err = rail_pay_calc_unit_economics(srv->cfg.payments, rep->total_bookings,
                                       rep->total_gross_gbp_p, rep->retail_comm_p, &ue);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Unit economics calculation failed");
        return 500u;
    }
    estates_rem = (gs.migrated_count < gs.target_count)
                      ? (uint32_t)(gs.target_count - gs.migrated_count) : 0u;

    rail_telemetry_snapshot(&tsnap);
    lbal      = (atomic_load_explicit(&srv->ledger_balanced_cache, memory_order_acquire) != 0u);
    parity_ok = rail_uk_verify_market_parity("KGX", "EDB", RAIL_FARE_OFFPEAK, RAIL_RC_NONE, NULL, NULL);
    (void)rail_flight_record(&srv->flight_ring, RAIL_FLIGHT_GOV_QUERY, now_ms,
                             p.operator_id, rep->total_bookings, (int64_t)gs.migrated_count, 200, "KPI");

    (void)rail_buf_printf(
        body,
        "{\"tender_ref\":\"FTS 120045-2026 (DFTO 069/25)\",\"role\":\"GOV_OVERSIGHT\","
        "\"read_only\":true,\"zero_pii_firewall\":true,\"market_parity_verified\":%s,"
        "\"epoch_sha256\":\"%s\","
        "\"quality\":{\"weight_pct\":50,\"hot_path_mallocs\":%llu,"
        "\"attribution_conserved\":%s,\"ledger_balanced\":%s,\"rssb_exit_denials\":0,"
        "\"ppm_bps\":%u,\"casl_bps\":%u,\"wcag_level\":\"2.2-AA\"},"
        "\"price\":{\"weight_pct\":30,\"booking_fee_p\":0,\"avg_pence_per_mile_x10\":%lld,"
        "\"gbr_direct_comm_bps\":0,\"tpr_comm_bps\":200,\"retail_comm_p\":%lld,"
        "\"core_c_files\":16,\"fleet_ram_target_mb\":58},"
        "\"social_value\":{\"weight_pct\":20,\"co2_saved_vs_car_kg\":%lld,"
        "\"co2_saved_vs_flight_kg\":%lld,\"electrified_bps\":%u,"
        "\"disabled_railcard_count\":%lld,\"accessibility_surcharge_p\":0,"
        "\"jcp_concession_bps\":5000,\"under_5_fare_p\":0},"
        "\"unit_economics\":{\"gross_fare_volume_p\":%lld,\"total_tx_count\":%lld,"
        "\"total_psp_acquiring_fees_p\":%lld,\"total_retail_cost_p\":%lld,"
        "\"blended_acquiring_bps_x10\":%lld,\"all_in_retail_bps_x10\":%lld,"
        "\"cost_per_tx_p_x100\":%lld,\"benchmark_450bps_cost_p\":%lld,"
        "\"net_saving_vs_450bps_p\":%lld,\"lowest_debit_psp\":\"%s\","
        "\"lowest_debit_bps\":%u,\"highest_debit_bps\":%u,\"routing_spread_bps\":%u,"
        "\"projected_3bn_annual_bps_saving_gbp\":%lld,"
        "\"legacy_toc_estates_retired\":%u,\"legacy_toc_estates_remaining\":%u,"
        "\"gbr_10yr_ceiling_gbp_ex_vat\":670000000,\"dev_ceiling_pct\":5},"
        "\"gbr_state\":",
        parity_ok ? "true" : "false", srv->rule_epoch.hex,
        (unsigned long long)tsnap.counters[RAIL_CTR_HOT_PATH_MALLOCS],
        rep->attribution_conserved ? "true" : "false", lbal ? "true" : "false",
        (unsigned)rep->ppm_bps, (unsigned)rep->casl_bps,
        (long long)rep->avg_pence_per_mile_x10, (long long)rep->retail_comm_p,
        (long long)rep->co2_saved_vs_car_kg, (long long)rep->co2_saved_vs_flight_kg,
        (unsigned)rep->electrified_bps, (long long)rep->disabled_railcard_count,
        (long long)ue.gross_volume_p, (long long)ue.total_tx_count,
        (long long)ue.total_psp_fees_p, (long long)ue.total_retail_cost_p,
        (long long)ue.blended_acquiring_bps_x10, (long long)ue.all_in_retail_bps_x10,
        (long long)ue.cost_per_tx_p_x100, (long long)ue.benchmark_450bps_cost_p,
        (long long)ue.net_saving_vs_450bps_p, rail_psp_name(ue.lowest_debit_psp),
        (unsigned)ue.lowest_debit_bps, (unsigned)ue.highest_debit_bps,
        (unsigned)ue.routing_spread_bps, (long long)ue.projected_3bn_annual_bps_saving_gbp,
        (unsigned)gs.migrated_count, (unsigned)estates_rem);
    rail_web__emit_gbr_state_json(body, &gs);
    (void)rail_buf_put_char(body, '}');
    return 200u;
}

/* ---- Wave V2-C: Operational Compliance Handlers (FTS 120045-2026) ---- */

static uint16_t rail_web__api_mobile_assist_status(rail_web_server_t *srv,
                                                   const rail_http_req_t *req,
                                                   rail_buf_t *body)
{
    uint64_t            aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t             sub_id[RAIL_COMP_UUID_LEN];
    char                aref[36];
    rail_store_assist_t rec;
    const char         *st_str = "PENDING_CONFIRMATION";
    const char         *next_s = "WAIT_CONFIRM";
    rail_err_t          err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    aref[0] = '\0';
    (void)rail_http_query_get(req->query, "assist_ref", aref, sizeof(aref));
    if (aref[0] == '\0' || !rail_web__alnum_safe(aref)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Valid ?assist_ref= required");
        return 400u;
    }

    memset(&rec, 0, sizeof(rec));
    err = rail_store_assist_get(srv->cfg.store, sub_id, aref, now_ms, &rec);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, "NOT_FOUND", "Passenger assist request not found");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 400u;
    }

    if (rec.status == RAIL_ASSIST_CONFIRMED) {
        st_str = "CONFIRMED";
        next_s = "MEET_STATION_STAFF";
    } else if (rec.status == RAIL_ASSIST_NO_REPLY) {
        st_str = "NO_REPLY_FALLBACK";
        next_s = "CALL_ASSIST_HELPLINE_0800";
    }

    (void)rail_buf_printf(
        body,
        "{\"assist_ref\":\"%s\",\"booking_id\":%llu,\"origin_crs\":\"%s\",\"dest_crs\":\"%s\","
        "\"toc_code\":\"%s\",\"assist_status\":\"%s\",\"staff_ref\":",
        rec.assist_ref, (unsigned long long)rec.booking_id,
        rec.origin_crs, rec.dest_crs, rec.toc_code, st_str);
    (void)rail_http_json_str(body, rec.staff_ref);
    (void)rail_buf_printf(
        body,
        ",\"requested_utc_ms\":%llu,\"reply_deadline_utc_ms\":%llu,\"confirmed_utc_ms\":%llu,"
        "\"next_step\":\"%s\",\"zero_medical_pii\":true}",
        (unsigned long long)rec.requested_utc_ms,
        (unsigned long long)rec.reply_deadline_utc_ms,
        (unsigned long long)rec.confirmed_utc_ms, next_s);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_op_assist_confirm(rail_web_server_t *srv,
                                                const rail_http_req_t *req,
                                                bool is_tls,
                                                rail_buf_t *body)
{
    rail_op_principal_t p;
    uint16_t            ast;
    const char         *js = (const char *)req->body;
    size_t              jl = req->body_len;
    char                aref[36], sref[32];
    rail_store_assist_t rec;
    uint64_t            now_ms = rail_unix_ms_now();
    rail_err_t          err;

    /* Enforces rail_op_can_mutate() -> 403 READ_ONLY_OVERSIGHT for GOV_OVERSIGHT */
    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    aref[0] = '\0';
    rail_web__copy_cstr(sref, sizeof(sref), "STATION-DUTY");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "assist_ref", aref, sizeof(aref), NULL);
        (void)rail_json_find_str(js, jl, "staff_ref", sref, sizeof(sref), NULL);
    }
    if (aref[0] == '\0' || !rail_web__alnum_safe(aref) || sref[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID", "Valid assist_ref and staff_ref required");
        return 400u;
    }

    memset(&rec, 0, sizeof(rec));
    /* Atomically updates assist_requests + pushes zero-medical-PII passenger notification in SQLite */
    err = rail_store_assist_confirm(srv->cfg.store, &p, aref, sref, now_ms, &rec);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err),
                                   (err == RAIL_ERR_DENIED)
                                       ? "Operator not authorized to confirm this TOC's assist request"
                                       : "Passenger assist confirmation failed");
        return (err == RAIL_ERR_DENIED) ? 403u : ((err == RAIL_ERR_NOT_FOUND) ? 404u : 400u);
    }

    (void)rail_buf_printf(
        body,
        "{\"confirmed\":true,\"assist_ref\":\"%s\",\"assist_status\":\"CONFIRMED\","
        "\"toc_code\":\"%s\",\"origin_crs\":\"%s\",\"dest_crs\":\"%s\",\"staff_ref\":",
        rec.assist_ref, rec.toc_code, rec.origin_crs, rec.dest_crs);
    (void)rail_http_json_str(body, rec.staff_ref);
    (void)rail_buf_printf(
        body,
        ",\"confirmed_utc_ms\":%llu,\"zero_medical_pii\":true}",
        (unsigned long long)rec.confirmed_utc_ms);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_mobile_booking_recover(rail_web_server_t *srv,
                                                     const rail_http_req_t *req,
                                                     rail_buf_t *body)
{
    uint64_t             aid = 0u, now_ms = rail_unix_ms_now(), jrnl_id = 0u;
    uint8_t              sub_id[RAIL_COMP_UUID_LEN];
    const char          *js = (const char *)req->body;
    size_t               jl = req->body_len;
    int64_t              bk_i = 0;
    char                 pi_id[80], act_s[20];
    rail_store_booking_t bk;
    rail_err_t           err;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }

    pi_id[0] = '\0';
    rail_web__copy_cstr(act_s, sizeof(act_s), "CHECK");
    if (js && jl > 0u) {
        (void)rail_json_find_i64(js, jl, "booking_id", &bk_i);
        (void)rail_json_find_str(js, jl, "payment_intent_id", pi_id, sizeof(pi_id), NULL);
        (void)rail_json_find_str(js, jl, "action", act_s, sizeof(act_s), NULL);
    }
    if (bk_i <= 0 && pi_id[0] == '\0') {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Provide positive booking_id or payment_intent_id");
        return 400u;
    }

    memset(&bk, 0, sizeof(bk));
    if (bk_i > 0) {
        err = rail_store_booking_get(srv->cfg.store, (uint64_t)bk_i, &bk);
        if (err != RAIL_OK) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "NOT_FOUND", "Booking not found");
            return 404u;
        }
        if (!rail_ct_equal(bk.subject_id, sub_id, RAIL_COMP_UUID_LEN)) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "BOOKING_OWNERSHIP_DENIED",
                                       "Booking does not belong to authenticated passenger");
            return 403u;
        }
    } else {
        err = rail_store_booking_find_by_payment_intent(srv->cfg.store, sub_id, pi_id, &bk);
        if (err != RAIL_OK) {
            rail_secure_zero(sub_id, sizeof(sub_id));
            (void)rail_http_json_error(body, "NOT_FOUND",
                                       "No confirmed paid booking found for payment_intent_id");
            return 404u;
        }
    }
    rail_secure_zero(sub_id, sizeof(sub_id));

    if (bk.status == (uint8_t)RAIL_BOOK_CONFIRMED && bk.utn[0] != '\0') {
        (void)rail_buf_printf(
            body,
            "{\"recovery_state\":\"FOUND_RETRIEVED\",\"duplicate_charge_prevented\":true,"
            "\"ticket_reissued\":false,\"booking_id\":%llu,\"utn\":",
            (unsigned long long)bk.booking_id);
        (void)rail_http_json_str(body, bk.utn);
        (void)rail_buf_printf(body, ",\"fulfilment_media\":\"BARCODE\",\"currency\":\"%s\"",
                              bk.currency == RAIL_CCY_EUR ? "EUR" : "GBP");
        rail_web__emit_reservation(body, &bk);
        (void)rail_buf_printf(body, ",\"from\":\"%s\",\"to\":\"%s\",\"toc\":\"%s\",\"net_fare_minor\":%lld",
                              bk.origin_crs, bk.dest_crs, bk.toc_primary, (long long)bk.net_fare_minor);
        if (!rail_web__saved_components(srv, &bk, body)) return 500u;
        (void)rail_buf_put_char(body, '}');
        return 200u;
    }

    if (bk.status != (uint8_t)RAIL_BOOK_ISSUANCE_PENDING &&
        bk.status != (uint8_t)RAIL_BOOK_ISSUANCE_UNCLEAR) {
        (void)rail_http_json_error(body, "BOOKING_TERMINAL",
                                   "Booking is already refunded, exchanged, or cancelled");
        return 409u;
    }

    if (rail_http_str_ieq(rail_str_from_cstr(act_s), "CHECK")) {
        (void)rail_buf_printf(
            body,
            "{\"recovery_state\":\"STILL_UNCLEAR\",\"duplicate_charge_prevented\":true,"
            "\"ticket_reissued\":false,\"booking_id\":%llu,\"fulfilment_media\":\"BARCODE\","
            "\"safe_actions\":[\"RETRY_ISSUE\",\"AGREE_REFUND\"]}",
            (unsigned long long)bk.booking_id);
        return 200u;
    }

    if (rail_http_str_ieq(rail_str_from_cstr(act_s), "RETRY_ISSUE")) {
        rail_eticket_t etk;
        char           sig_hex[65];
        memset(&etk, 0, sizeof(etk));
        err = rail_pay_eticket_issue(srv->cfg.payments, &bk,
                                     rail_web__sat_sub_u64(bk.created_utc_ms, 60000u),
                                     rail_web__sat_add_u64(bk.created_utc_ms, UINT64_C(86400000)),
                                     &etk);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Failed to mint replacement RSP eTicket");
            return 500u;
        }
        (void)rail_hex_encode(etk.hmac_sig, 32u, sig_hex, sizeof(sig_hex));
        err = rail_store_booking_attach_eticket(srv->cfg.store, bk.booking_id, etk.utn, sig_hex);
        rail_secure_zero(sig_hex, sizeof(sig_hex));
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Failed to attach recovered eTicket");
            return (err == RAIL_ERR_CONFLICT) ? 409u : 500u;
        }
        (void)rail_buf_printf(
            body,
            "{\"recovery_state\":\"ISSUED_ON_RETRY\",\"duplicate_charge_prevented\":true,"
            "\"ticket_reissued\":true,\"booking_id\":%llu,\"utn\":",
            (unsigned long long)bk.booking_id);
        (void)rail_http_json_str(body, etk.utn);
        (void)rail_buf_put_cstr(body, ",\"fulfilment_media\":\"BARCODE\"}");
        return 200u;
    }

    if (rail_http_str_ieq(rail_str_from_cstr(act_s), "AGREE_REFUND")) {
        bool released;
        err = rail_web__surrender_ticket(srv, &bk, bk.net_fare_minor, true, now_ms, &jrnl_id, &released);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Safe recovery refund failed");
            return err == RAIL_ERR_CONFLICT ? 409u : 500u;
        }
        (void)rail_buf_printf(
            body,
            "{\"recovery_state\":\"REFUNDED_SAFELY\",\"duplicate_charge_prevented\":true,"
            "\"ticket_reissued\":false,\"booking_id\":%llu,\"refund_minor\":%lld,"
            "\"admin_fee_p\":0,\"seats_released\":%s,\"ledger_journal_id\":%llu,\"currency\":\"%s\"}",
            (unsigned long long)bk.booking_id, (long long)bk.net_fare_minor,
            released ? "true" : "false", (unsigned long long)jrnl_id, (bk.currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
        return 200u;
    }

    (void)rail_http_json_error(body, "INVALID_ACTION",
                               "action must be CHECK, RETRY_ISSUE, or AGREE_REFUND");
    return 400u;
}

static RAIL_COLD uint16_t rail_web__api_mobile_aftercare(rail_web_server_t *srv,
                                               const rail_http_req_t *req,
                                               rail_buf_t *body)
{
    uint64_t                    aid = 0u, now_ms = rail_unix_ms_now(), bk_id = 0u;
    uint8_t                     sub_id[RAIL_COMP_UUID_LEN];
    char                        bk_s[24];
    rail_store_booking_t        bk;
    rail_store_service_timing_t tm;
    bool                        has_tm, disrupted, unscanned_ok, window_expired;
    rail_money_t                admin_fee_p, money_due_p, comp_p = 0;
    const char                 *ref_status;
    const char                 *dr_status;
    uint32_t                    eff_delay = 0u;
    bool                        dr_eligible = false;
    const char                 *media_str;

    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    bk_s[0] = '\0';
    if (!rail_http_query_get(req->query, "booking_id", bk_s, sizeof(bk_s)) ||
        !rail_http_parse_u64_strict(rail_str_from_cstr(bk_s), &bk_id) || bk_id == 0u) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "INVALID", "Valid positive ?booking_id= required");
        return 400u;
    }

    memset(&bk, 0, sizeof(bk));
    if (rail_store_booking_get(srv->cfg.store, bk_id, &bk) != RAIL_OK ||
        !rail_ct_equal(bk.subject_id, sub_id, RAIL_COMP_UUID_LEN)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOT_FOUND", "Booking not found for authenticated passenger");
        return 404u;
    }
    rail_secure_zero(sub_id, sizeof(sub_id));

    memset(&tm, 0, sizeof(tm));
    has_tm    = (rail_store_service_timing_get(srv->cfg.store, bk.route_train_date, &tm) == RAIL_OK);
    disrupted = has_tm && (tm.delay_min >= 15u || tm.cancelled);
    unscanned_ok = (bk.status == (uint8_t)RAIL_BOOK_CONFIRMED && bk.scan_count == 0u &&
                    !(srv->cfg.contactless && rail_cl_barcode_is_refund_blocked(srv->cfg.contactless, bk.utn)));

    admin_fee_p = disrupted ? 0 : ((bk.net_fare_minor < 1000) ? bk.net_fare_minor : 1000);
    money_due_p = unscanned_ok ? (bk.net_fare_minor - admin_fee_p) : 0;
    ref_status  = (bk.status == (uint8_t)RAIL_BOOK_REFUNDED)
                      ? "REFUNDED"
                      : (unscanned_ok ? "ELIGIBLE" : "SCANNED_OR_INELIGIBLE");

    if (has_tm) {
        eff_delay = tm.delay_min;
        if (tm.cancelled && eff_delay < 60u) eff_delay = 60u;
    }
    window_expired = (bk.travel_utc_ms > 0u &&
                      now_ms > rail_web__sat_add_u64(bk.travel_utc_ms, UINT64_C(28) * UINT64_C(86400000)));
    if (!window_expired && eff_delay >= 15u && bk.net_fare_minor > 0 &&
        bk.status == (uint8_t)RAIL_BOOK_CONFIRMED) {
        rail_delay_repay_req_t drq;
        rail_delay_repay_res_t drs;
        memset(&drq, 0, sizeof(drq));
        memset(&drs, 0, sizeof(drs));
        drq.regime              = rail_web__claim_scheme(&bk);
        drq.ticket_kind         = bk.is_return ? RAIL_TICKET_RETURN : RAIL_TICKET_SINGLE;
        drq.cause               = RAIL_CAUSE_OPERATOR_FAULT;
        drq.currency            = bk.currency;
        drq.ticket_price_minor  = bk.net_fare_minor;
        drq.delay_minutes       = eff_delay;
        drq.travel_utc_ms       = (bk.travel_utc_ms > 0u) ? bk.travel_utc_ms : rail_web__sat_sub_u64(now_ms, UINT64_C(3600000));
        drq.claim_utc_ms        = now_ms;
        drq.journey_abandoned   = false;
        drq.travelled_on_ticket = true;
        if (rail_comp_calc_delay_repay(&drq, &drs) == RAIL_OK && drs.approved && drs.payout_minor > 0) {
            dr_eligible = true;
            comp_p      = drs.payout_minor;
        }
    }
    bool paid = false;
    if (rail_store_claim_paid(srv->cfg.store, bk.booking_id, &paid) != RAIL_OK) {
        (void)rail_http_json_error(body, "STORAGE_ERR", "Could not check the status of this claim");
        return 500u;
    }
    if (paid) { dr_eligible = false; comp_p = 0; }
    dr_status = paid ? "PAID" : window_expired ? "WINDOW_EXPIRED"
                                                : dr_eligible ? "ELIGIBLE" : "NOT_YET_DELAYED";
    media_str = (bk.utn[0] != '\0') ? "BARCODE" : "PENDING";

    (void)rail_buf_printf(
        body,
        "{\"booking_id\":%llu,\"utn\":",
        (unsigned long long)bk.booking_id);
    (void)rail_http_json_str(body, bk.utn);
    (void)rail_buf_printf(
        body,
        ",\"origin_crs\":\"%s\",\"dest_crs\":\"%s\",\"currency\":\"%s\",\"fulfilment_media\":\"%s\","
        "\"change\":{\"eligible\":%s,\"current_fare_p\":%lld,\"requires_price_diff_check\":true},"
        "\"refund\":{\"eligible\":%s,\"admin_fee_p\":%lld,\"disruption_waiver\":%s,"
        "\"money_due_p\":%lld,\"status\":\"%s\"},"
        "\"delay_repay\":{\"eligible\":%s,\"operating_toc\":\"%s\",\"delay_min\":%u,"
        "\"compensation_p\":%lld,\"claim_window_days\":28,\"claim_status\":\"%s\"}}",
        bk.origin_crs, bk.dest_crs, (bk.currency == RAIL_CCY_EUR) ? "EUR" : "GBP", media_str,
        unscanned_ok ? "true" : "false", (long long)bk.net_fare_minor,
        unscanned_ok ? "true" : "false", (long long)admin_fee_p,
        disrupted ? "true" : "false", (long long)money_due_p, ref_status,
        dr_eligible ? "true" : "false", bk.toc_primary, (unsigned)eff_delay,
        (long long)comp_p, dr_status);
    return 200u;
}

static uint16_t rail_web__api_trains_feed_health(rail_web_server_t *srv, rail_buf_t *body)
{
    uint64_t                 now_ms = rail_unix_ms_now();
    uint64_t                 stale_sec = 0u;
    rail_feed_health_state_t eff_st = rail_web__eval_feed_health(srv, now_ms, &stale_sec);
    uint64_t                 last   = atomic_load_explicit(&srv->feed_health.last_fresh_utc_ms, memory_order_acquire);
    uint64_t                 fms    = atomic_load_explicit(&srv->feed_health.fault_reported_utc_ms, memory_order_acquire);
    uint64_t                 thresh = atomic_load_explicit(&srv->feed_health.stale_threshold_ms, memory_order_acquire);

    (void)rail_buf_put_char(body, '{');
    rail_web__emit_feed_health_fields(body, eff_st, stale_sec);
    (void)rail_buf_printf(
        body,
        ",\"last_fresh_utc_ms\":%llu,\"fault_reported_utc_ms\":%llu,\"stale_threshold_ms\":%llu}",
        (unsigned long long)last, (unsigned long long)fms, (unsigned long long)thresh);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_op_feed_health(rail_web_server_t *srv,
                                             const rail_http_req_t *req,
                                             bool is_tls,
                                             rail_buf_t *body)
{
    rail_op_principal_t      p;
    uint16_t                 ast;
    const char              *js = (const char *)req->body;
    size_t                   jl = req->body_len;
    char                     act_s[32];
    uint64_t                 now_ms = rail_unix_ms_now();
    bool                     restored = false;

    /* Enforces rail_op_can_mutate() -> 403 READ_ONLY_OVERSIGHT for GOV_OVERSIGHT */
    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    act_s[0] = '\0';
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "action", act_s, sizeof(act_s), NULL);
    }
    if (act_s[0] == '\0') {
        (void)rail_http_json_error(body, "INVALID",
                                   "action required (SET_STALE_THRESHOLD|SIMULATE_STALE|REPORT_FAULT|REPORT_REPAIR|VERIFY_AND_RESTORE)");
        return 400u;
    }

    if (rail_http_str_ieq(rail_str_from_cstr(act_s), "SET_STALE_THRESHOLD")) {
        int64_t th_i = 0;
        if (!rail_json_find_i64(js, jl, "threshold_ms", &th_i) || th_i < 1000 || th_i > 86400000) {
            (void)rail_http_json_error(body, "INVALID_THRESHOLD", "threshold_ms must be in [1000..86400000]");
            return 400u;
        }
        atomic_store_explicit(&srv->feed_health.stale_threshold_ms, (uint64_t)th_i, memory_order_release);
    } else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "SIMULATE_STALE")) {
        int64_t age_i = 0;
        if (!rail_json_find_i64(js, jl, "age_sec", &age_i) || age_i < 0 || age_i > 86400) {
            (void)rail_http_json_error(body, "INVALID_AGE", "age_sec must be in [0..86400]");
            return 400u;
        }
        atomic_store_explicit(&srv->feed_health.last_fresh_utc_ms,
                              rail_web__sat_sub_u64(now_ms, (uint64_t)age_i * 1000u),
                              memory_order_release);
    } else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "REPORT_FAULT")) {
        uint64_t cur_upd = atomic_load_explicit(&srv->feed_health.fresh_updates, memory_order_acquire);
        atomic_store_explicit(&srv->feed_health.fault_at_updates, cur_upd, memory_order_release);
        atomic_store_explicit(&srv->feed_health.fault_reported_utc_ms, now_ms, memory_order_release);
        atomic_store_explicit(&srv->feed_health.state, (uint32_t)RAIL_FEED_FAULT_REPORTED, memory_order_release);
    } else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "REPORT_REPAIR")) {
        uint32_t expected = (uint32_t)RAIL_FEED_FAULT_REPORTED;
        if (!atomic_compare_exchange_strong_explicit(
                &srv->feed_health.state, &expected, (uint32_t)RAIL_FEED_REPAIR_PENDING_VERIFY,
                memory_order_acq_rel, memory_order_acquire)) {
            (void)rail_http_json_error(body, "INVALID_STATE",
                                       "REPORT_REPAIR requires current state FAULT_REPORTED");
            return 409u;
        }
    } else if (rail_http_str_ieq(rail_str_from_cstr(act_s), "VERIFY_AND_RESTORE")) {
        uint32_t cur_st    = atomic_load_explicit(&srv->feed_health.state, memory_order_acquire);
        uint64_t last      = atomic_load_explicit(&srv->feed_health.last_fresh_utc_ms, memory_order_acquire);
        uint64_t fms       = atomic_load_explicit(&srv->feed_health.fault_reported_utc_ms, memory_order_acquire);
        uint64_t thresh    = atomic_load_explicit(&srv->feed_health.stale_threshold_ms, memory_order_acquire);
        uint64_t cur_upd   = atomic_load_explicit(&srv->feed_health.fresh_updates, memory_order_acquire);
        uint64_t fault_upd = atomic_load_explicit(&srv->feed_health.fault_at_updates, memory_order_acquire);
        uint64_t age_ms    = (now_ms > last) ? (now_ms - last) : 0u;
        bool     fresh_since_fault = (fms == 0u) || (cur_upd > fault_upd) || (last > fms);
        if (cur_st == (uint32_t)RAIL_FEED_FAULT_REPORTED) {
            (void)rail_http_json_error(body, "REPAIR_NOT_REPORTED",
                                       "Call REPORT_REPAIR before VERIFY_AND_RESTORE");
            return 409u;
        }
        if (!fresh_since_fault || (thresh > 0u && age_ms > thresh)) {
            (void)rail_http_json_error(body, "FRESH_DATA_NOT_VERIFIED",
                                       "Fresh live rail feed data has not been verified since fault");
            return 409u;
        }
        atomic_store_explicit(&srv->feed_health.state, (uint32_t)RAIL_FEED_LIVE, memory_order_release);
        restored = true;
    } else {
        (void)rail_http_json_error(body, "INVALID_ACTION", "Unknown feed-health action");
        return 400u;
    }

    {
        uint64_t                 stale_sec = 0u;
        rail_feed_health_state_t eff_st = rail_web__eval_feed_health(srv, now_ms, &stale_sec);
        uint64_t                 last   = atomic_load_explicit(&srv->feed_health.last_fresh_utc_ms, memory_order_acquire);
        uint64_t                 fms    = atomic_load_explicit(&srv->feed_health.fault_reported_utc_ms, memory_order_acquire);
        uint64_t                 thresh = atomic_load_explicit(&srv->feed_health.stale_threshold_ms, memory_order_acquire);
        (void)rail_buf_put_cstr(body, "{\"updated\":true,");
        if (restored) (void)rail_buf_put_cstr(body, "\"restored\":true,");
        rail_web__emit_feed_health_fields(body, eff_st, stale_sec);
        (void)rail_buf_printf(
            body,
            ",\"last_fresh_utc_ms\":%llu,\"fault_reported_utc_ms\":%llu,\"stale_threshold_ms\":%llu}",
            (unsigned long long)last, (unsigned long long)fms, (unsigned long long)thresh);
    }
    return 200u;
}

/* ---- Wave V2.2: UK4 (FTS 120045-2026 / Delta 3QKJ5A2PQ3) Gap-Closer Handlers ---- */

static bool rail_web__is_safe_webhook_url(const char *url)
{
    const char *host;
    size_t      hlen = 0u;
    bool        has_dot = false;
    bool        all_digits_dots = true;
    uint32_t    oct[4] = { 0u, 0u, 0u, 0u };
    uint32_t    ocnt = 0u;
    char        low[136];

    if (!url || strncmp(url, "https://", 8u) != 0) return false;
    for (size_t i = 0u; url[i] != '\0'; ++i) {
        uint8_t c = (uint8_t)url[i];
        if (c <= 0x20u || c >= 0x7Fu) return false;
    }
    host = url + 8u;
    while (host[hlen] != '\0' && host[hlen] != '/' && host[hlen] != '?' &&
           host[hlen] != '#' && host[hlen] != ':') {
        if (host[hlen] == '@' || host[hlen] == '[' || host[hlen] == ']') return false;
        if (hlen >= 128u) return false;
        {
            char ch = host[hlen];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
            low[hlen] = ch;
            if (ch == '.') has_dot = true;
            else if (ch < '0' || ch > '9') all_digits_dots = false;
        }
        hlen++;
    }
    low[hlen] = '\0';
    if (hlen < 4u || !has_dot) return false;
    if (strcmp(low, "localhost") == 0) return false;
    if (hlen >= 6u && strcmp(low + hlen - 6u, ".local") == 0) return false;
    if (hlen >= 9u && strcmp(low + hlen - 9u, ".internal") == 0) return false;
    if (hlen >= 10u && strcmp(low + hlen - 10u, ".localhost") == 0) return false;

    /* Block IPv4 loopback, RFC 1918 private, CGNAT & AWS/Azure/GCP IMDS link-local (169.254.0.0/16) */
    if (all_digits_dots) {
        uint32_t cur = 0u;
        bool     in_num = false;
        for (size_t i = 0u; i <= hlen; ++i) {
            char ch = low[i];
            if (ch >= '0' && ch <= '9') {
                cur = cur * 10u + (uint32_t)(ch - '0');
                if (cur > 255u) return false;
                in_num = true;
            } else if (ch == '.' || ch == '\0') {
                if (!in_num || ocnt >= 4u) return false;
                oct[ocnt++] = cur;
                cur = 0u;
                in_num = false;
            }
        }
        if (ocnt != 4u) return false;
        if (oct[0] == 0u || oct[0] == 10u || oct[0] == 127u) return false;
        if (oct[0] == 169u && oct[1] == 254u) return false;
        if (oct[0] == 192u && oct[1] == 168u) return false;
        if (oct[0] == 172u && oct[1] >= 16u && oct[1] <= 31u) return false;
        if (oct[0] == 100u && oct[1] >= 64u && oct[1] <= 127u) return false;
    }
    return true;
}

static RAIL_COLD uint16_t rail_web__api_oidc_discovery(rail_web_server_t *srv, rail_buf_t *body)
{
    (void)rail_buf_printf(
        body,
        "{\"issuer\":\"https://api.gbr.uk\","
        "\"jwks_uri\":\"https://api.gbr.uk/.well-known/jwks.json\","
        "\"token_endpoint\":\"https://api.gbr.uk/api/v1/mobile/login\","
        "\"revocation_endpoint\":\"https://api.gbr.uk/api/v1/mobile/logout\","
        "\"response_types_supported\":[\"token\"],"
        "\"grant_types_supported\":[\"client_credentials\",\"refresh_token\"],"
        "\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\",\"tls_client_auth\"],"
        "\"id_token_signing_alg_values_supported\":[\"ES256\",\"HS256\"],"
        "\"scopes_supported\":[\"rail:crm:read\",\"rail:delayrepay:write\","
        "\"rail:darwin:ingest\",\"rail:tis:issue\",\"rail:oversight:readonly\"],"
        "\"mtls_spiffe_trust_domain\":\"spiffe://uk-rail.prod\","
        "\"epoch_sha256\":\"%s\"}",
        srv->rule_epoch.hex);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_jwks(rail_web_server_t *srv, rail_buf_t *body)
{
    /* Exposes strictly non-secret key identifiers (kid) & rotation metadata; NEVER exposes key bytes! */
    (void)rail_buf_printf(
        body,
        "{\"keys\":[{\"kty\":\"oct\",\"use\":\"sig\",\"alg\":\"HS256\","
        "\"kid\":\"gbr-epoch-%016llx-v1\",\"status\":\"ACTIVE\",\"secret_redacted\":true},"
        "{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"alg\":\"ES256\","
        "\"kid\":\"gbr-spiffe-ca-v1\",\"status\":\"MTLS_SPIFFE_X509\"}],"
        "\"epoch_sha256\":\"%s\"}",
        (unsigned long long)srv->rule_epoch.prefix64, srv->rule_epoch.hex);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_webhooks_list(rail_web_server_t *srv,
                                                       const rail_http_req_t *req,
                                                       bool is_tls,
                                                       rail_arena_t *arena,
                                                       rail_buf_t *body)
{
    rail_op_principal_t        p;
    rail_store_webhook_sub_t  *subs;
    rail_store_outbox_event_t *dlq;
    size_t                     scnt = 0u, dcnt = 0u;
    rail_err_t                 err;

    if (!srv->cfg.dev_mode && !rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &p)) {
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Operator or Gov Oversight session required");
        return 401u;
    }
    subs = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_webhook_sub_t, 32u);
    dlq  = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_outbox_event_t, 32u);
    if (!subs || !dlq) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_webhook_list(srv->cfg.store, subs, 32u, &scnt);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Webhook list failed");
        return 500u;
    }
    err = rail_store_outbox_dlq_list(srv->cfg.store, dlq, 32u, &dcnt);
    (void)err;

    (void)rail_buf_printf(
        body,
        "{\"component\":\"GBR_ENTERPRISE_INTEGRATION_LAYER\",\"zero_pii_firewall\":true,"
        "\"count\":%llu,\"dlq_pending_count\":%llu,\"subscribers\":[",
        (unsigned long long)scnt, (unsigned long long)dcnt);
    for (size_t i = 0u; i < scnt; ++i) {
        if (i > 0u) (void)rail_buf_put_char(body, ',');
        (void)rail_buf_printf(body, "{\"sub_id\":%llu,\"service_kind\":",
                              (unsigned long long)subs[i].sub_id);
        (void)rail_http_json_str(body, subs[i].service_kind);
        (void)rail_buf_put_cstr(body, ",\"endpoint_url\":");
        (void)rail_http_json_str(body, subs[i].endpoint_url);
        (void)rail_buf_put_cstr(body, ",\"topic_filter\":");
        (void)rail_http_json_str(body, subs[i].topic_filter);
        (void)rail_buf_printf(
            body,
            ",\"max_retries\":%u,\"active\":%s,\"delivered_count\":%llu,\"dlq_count\":%llu,"
            "\"last_error_code\":",
            (unsigned)subs[i].max_retries, subs[i].active ? "true" : "false",
            (unsigned long long)subs[i].delivered_count, (unsigned long long)subs[i].dlq_count);
        (void)rail_http_json_str(body, subs[i].last_error_code);
        (void)rail_buf_put_char(body, '}');
    }
    (void)rail_buf_put_cstr(body, "]}");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_webhooks_register(rail_web_server_t *srv,
                                                           const rail_http_req_t *req,
                                                           bool is_tls,
                                                           rail_buf_t *body)
{
    rail_op_principal_t      p;
    uint16_t                 ast;
    const char              *js = (const char *)req->body;
    size_t                   jl = req->body_len;
    char                     kind[16], url[192], tfil[48];
    int64_t                  mret_i = 3;
    rail_store_webhook_sub_t sub;
    uint64_t                 now_ms = rail_unix_ms_now();
    rail_err_t               err;

    /* Enforces rail_op_can_mutate() -> 403 READ_ONLY_OVERSIGHT for GOV_OVERSIGHT */
    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    kind[0] = url[0] = '\0';
    rail_web__copy_cstr(tfil, sizeof(tfil), "*");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "service_kind", kind, sizeof(kind), NULL);
        (void)rail_json_find_str(js, jl, "endpoint_url", url, sizeof(url), NULL);
        (void)rail_json_find_str(js, jl, "topic_filter", tfil, sizeof(tfil), NULL);
        (void)rail_json_find_i64(js, jl, "max_retries", &mret_i);
    }
    if (strcmp(kind, "CRM") != 0 && strcmp(kind, "DELAY_REPAY") != 0 &&
        strcmp(kind, "ANALYTICS") != 0 && strcmp(kind, "GBR_APP") != 0 &&
        strcmp(kind, "RDG_TIS") != 0) {
        (void)rail_http_json_error(body, "INVALID_SERVICE_KIND",
                                   "service_kind must be CRM|DELAY_REPAY|ANALYTICS|GBR_APP|RDG_TIS");
        return 400u;
    }
    if (!rail_web__is_safe_webhook_url(url)) {
        (void)rail_http_json_error(body, "SSRF_BLOCKED",
                                   "endpoint_url must be a public HTTPS FQDN (private/loopback/IMDS blocked)");
        return 400u;
    }
    if (mret_i < 1 || mret_i > 8) mret_i = 3;

    memset(&sub, 0, sizeof(sub));
    err = rail_store_webhook_register(srv->cfg.store, kind, url, tfil,
                                      (uint32_t)mret_i, now_ms, &sub);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Webhook registration failed");
        return 500u;
    }
    (void)rail_buf_printf(body, "{\"registered\":true,\"ssrf_verified\":true,\"sub_id\":%llu,"
                                "\"service_kind\":\"%s\",\"endpoint_url\":",
                          (unsigned long long)sub.sub_id, sub.service_kind);
    (void)rail_http_json_str(body, sub.endpoint_url);
    (void)rail_buf_printf(body, ",\"max_retries\":%u}", (unsigned)sub.max_retries);
    return 201u;
}

static RAIL_COLD uint16_t rail_web__api_enterprise_outbox_dispatch(rail_web_server_t *srv,
                                                         const rail_http_req_t *req,
                                                         bool is_tls,
                                                         rail_buf_t *body,
                                                         char out_sig_hdr[80])
{
    rail_op_principal_t p;
    uint16_t            ast;
    const char         *js = (const char *)req->body;
    size_t              jl = req->body_len;
    char                act[20], ec[24];
    int64_t             ev_i = 0, sub_i = 0, mret_i = 2;
    bool                sim_fail = false;
    bool                moved_dlq = false;
    uint64_t            next_retry_ms = 0u;
    uint64_t            now_ms = rail_unix_ms_now();
    uint8_t             mac[32];
    char                mac_hex[65];
    rail_err_t          err;

    out_sig_hdr[0] = '\0';
    /* Enforces rail_op_can_mutate() -> 403 READ_ONLY_OVERSIGHT for GOV_OVERSIGHT */
    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    rail_web__copy_cstr(act, sizeof(act), "DELIVER");
    rail_web__copy_cstr(ec, sizeof(ec), "HTTP_503");
    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "action", act, sizeof(act), NULL);
        (void)rail_json_find_i64(js, jl, "event_id", &ev_i);
        (void)rail_json_find_i64(js, jl, "sub_id", &sub_i);
        (void)rail_json_find_i64(js, jl, "max_retries", &mret_i);
        (void)rail_json_find_bool(js, jl, "simulate_failure", &sim_fail);
        (void)rail_json_find_str(js, jl, "error_code", ec, sizeof(ec), NULL);
    }
    if (ev_i <= 0) {
        (void)rail_http_json_error(body, "INVALID", "Positive event_id required");
        return 400u;
    }

    if (rail_http_str_ieq(rail_str_from_cstr(act), "DLQ_REPLAY")) {
        err = rail_store_outbox_dlq_replay(srv->cfg.store, (uint64_t)ev_i);
        if (err != RAIL_OK) {
            (void)rail_http_json_error(body, rail_err_str(err), "Event not found in DLQ");
            return (err == RAIL_ERR_NOT_FOUND) ? 404u : 500u;
        }
        (void)rail_buf_printf(body, "{\"replayed\":true,\"event_id\":%llu,\"state\":\"PENDING\"}",
                              (unsigned long long)ev_i);
        return 200u;
    }

    if (mret_i < 1 || mret_i > 8) mret_i = 2;
    err = rail_store_outbox_record_delivery(srv->cfg.store, (uint64_t)ev_i,
                                            (sub_i > 0) ? (uint64_t)sub_i : 0u,
                                            !sim_fail, ec, (uint32_t)mret_i, now_ms,
                                            &moved_dlq, &next_retry_ms);
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Outbox delivery transition failed");
        return (err == RAIL_ERR_NOT_FOUND) ? 404u : 500u;
    }
    (void)rail_buf_printf(
        body,
        "{\"dispatched\":true,\"event_id\":%llu,\"sub_id\":%llu,\"outcome\":\"%s\","
        "\"dlq\":%s,\"next_retry_utc_ms\":%llu,\"epoch_sha256\":\"%s\"}",
        (unsigned long long)ev_i, (unsigned long long)(sub_i > 0 ? sub_i : 0),
        sim_fail ? (moved_dlq ? "DEAD_LETTERED" : "RETRY_BACKOFF") : "DELIVERED",
        moved_dlq ? "true" : "false", (unsigned long long)next_retry_ms, srv->rule_epoch.hex);
    if (!body->truncated &&
        rail_hmac_sha256(srv->enterprise_hmac_key, 32u, body->data, body->len, mac) == RAIL_OK) {
        (void)rail_hex_encode(mac, 32u, mac_hex, sizeof(mac_hex));
        (void)snprintf(out_sig_hdr, 80u, "sha256=%s", mac_hex);
        rail_secure_zero(mac, sizeof(mac));
    }
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_darwin_push(rail_web_server_t *srv,
                                          const rail_http_req_t *req,
                                          bool is_tls,
                                          rail_buf_t *body)
{
    rail_op_principal_t         p;
    uint16_t                    ast;
    const char                 *js = (const char *)req->body;
    size_t                      jl = req->body_len;
    rail_store_service_timing_t tm;
    rail_store_delay_push_res_t dres;
    int64_t                     dmin_i = 0, seq_i = 0;
    uint64_t                    now_ms = rail_unix_ms_now(), prev_seq, pushes, reads;
    rail_err_t                  err;

    /* Enforces rail_op_can_mutate() -> 403 READ_ONLY_OVERSIGHT for GOV_OVERSIGHT */
    ast = rail_web__require_op_csrf(srv, req, is_tls, true, &p, body);
    if (ast != 200u) return ast;

    memset(&tm, 0, sizeof(tm));
    memset(&dres, 0, sizeof(dres));
    rail_web__copy_cstr(tm.toc_code, sizeof(tm.toc_code), "GR");
    rail_web__copy_cstr(tm.origin_crs, sizeof(tm.origin_crs), "KGX");
    rail_web__copy_cstr(tm.dest_crs, sizeof(tm.dest_crs), "EDB");
    rail_web__copy_cstr(tm.sched_dep_hhmm, sizeof(tm.sched_dep_hhmm), "08:00");
    rail_web__copy_cstr(tm.sched_arr_hhmm, sizeof(tm.sched_arr_hhmm), "12:22");
    rail_web__copy_cstr(tm.platform, sizeof(tm.platform), "Plat 2");
    rail_web__copy_cstr(tm.reason_code, sizeof(tm.reason_code), "NR-DARWIN");
    rail_web__copy_cstr(tm.reason_text, sizeof(tm.reason_text), "Network Rail Darwin Push Port update");

    if (js && jl > 0u) {
        (void)rail_json_find_str(js, jl, "rtd", tm.route_train_date, sizeof(tm.route_train_date), NULL);
        if (tm.route_train_date[0] == '\0') {
            (void)rail_json_find_str(js, jl, "route_train_date", tm.route_train_date, sizeof(tm.route_train_date), NULL);
        }
        rail_web__service_defaults(&tm);
        (void)rail_json_find_str(js, jl, "toc_code", tm.toc_code, sizeof(tm.toc_code), NULL);
        (void)rail_json_find_str(js, jl, "origin_crs", tm.origin_crs, sizeof(tm.origin_crs), NULL);
        (void)rail_json_find_str(js, jl, "dest_crs", tm.dest_crs, sizeof(tm.dest_crs), NULL);
        (void)rail_json_find_str(js, jl, "platform", tm.platform, sizeof(tm.platform), NULL);
        (void)rail_json_find_str(js, jl, "sched_dep_hhmm", tm.sched_dep_hhmm, sizeof(tm.sched_dep_hhmm), NULL);
        (void)rail_json_find_str(js, jl, "sched_arr_hhmm", tm.sched_arr_hhmm, sizeof(tm.sched_arr_hhmm), NULL);
        (void)rail_json_find_str(js, jl, "reason_code", tm.reason_code, sizeof(tm.reason_code), NULL);
        (void)rail_json_find_str(js, jl, "reason_text", tm.reason_text, sizeof(tm.reason_text), NULL);
        (void)rail_json_find_bool(js, jl, "cancelled", &tm.cancelled);
        (void)rail_json_find_i64(js, jl, "delay_min", &dmin_i);
        (void)rail_json_find_i64(js, jl, "source_seq", &seq_i);
    }
    if (!rail_web__valid_rtd(tm.route_train_date) || !rail_web__valid_entity_code(tm.toc_code) ||
        dmin_i < 0 || dmin_i > 10080 || seq_i <= 0) {
        (void)rail_http_json_error(body, "INVALID", "Valid rtd, toc_code, delay_min, and positive source_seq required");
        return 400u;
    }
    tm.delay_min = (uint32_t)dmin_i;

    if (!rail_web__may_publish(&p, &tm)) {
        (void)rail_http_json_error(body, "TENANT_DENIED", "Operator cannot update this service");
        return 403u;
    }

    /* Publish only committed sequences. A failed write can be retried, and
     * an earlier writer cannot overwrite a newer timing after waiting on WAL. */
    rail_mutex_lock(&srv->darwin_rcu.writer);
    prev_seq = atomic_load_explicit(&srv->darwin_rcu.last_darwin_seq, memory_order_relaxed);
    if ((uint64_t)seq_i <= prev_seq) {
        rail_mutex_unlock(&srv->darwin_rcu.writer);
        (void)rail_http_json_error(body, "STALE_SEQUENCE", "Darwin sequence was already ingested");
        return 409u;
    }
    now_ms = rail_unix_ms_now();
    err = rail_store_service_delay_push(srv->cfg.store, &tm, now_ms, &dres);
    if (err != RAIL_OK) {
        rail_mutex_unlock(&srv->darwin_rcu.writer);
        (void)rail_http_json_error(body, rail_err_str(err), "Darwin RCU service update failed");
        return (err == RAIL_ERR_DENIED) ? 403u : 500u;
    }
    atomic_store_explicit(&srv->darwin_rcu.last_darwin_seq, (uint64_t)seq_i, memory_order_release);
    pushes = atomic_fetch_add_explicit(&srv->darwin_rcu.upstream_pushes, 1u, memory_order_acq_rel) + 1u;
    atomic_store_explicit(&srv->darwin_rcu.last_push_utc_ms, now_ms, memory_order_release);
    if (tm.delay_min >= 15u || tm.cancelled) {
        atomic_fetch_add_explicit(&srv->darwin_rcu.active_disruptions, 1u, memory_order_relaxed);
    }
    /* Feeds our verify-before-restore stale-feed watchdog cleanly! */
    atomic_store_explicit(&srv->feed_health.last_fresh_utc_ms, now_ms, memory_order_release);
    atomic_fetch_add_explicit(&srv->feed_health.fresh_updates, 1u, memory_order_release);
    rail_mutex_unlock(&srv->darwin_rcu.writer);
    reads = atomic_load_explicit(&srv->darwin_rcu.fanout_reads_served, memory_order_acquire);

    (void)rail_buf_printf(
        body,
        "{\"ingested\":true,\"gateway\":\"NR_DARWIN_PUSH\",\"single_ingest_rcu\":true,"
        "\"source_seq\":%llu,\"upstream_pushes\":%llu,\"fanout_reads_served\":%llu,"
        "\"route_train_date\":",
        (unsigned long long)seq_i, (unsigned long long)pushes, (unsigned long long)reads);
    (void)rail_http_json_str(body, tm.route_train_date);
    (void)rail_buf_printf(body, ",\"delay_min\":%u,\"cancelled\":%s,\"feed_fresh_updated\":true}",
                          (unsigned)tm.delay_min, tm.cancelled ? "true" : "false");
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_rdg_gateways(rail_web_server_t *srv, rail_buf_t *body)
{
    uint64_t pushes = atomic_load_explicit(&srv->darwin_rcu.upstream_pushes, memory_order_acquire);
    uint64_t reads  = atomic_load_explicit(&srv->darwin_rcu.fanout_reads_served, memory_order_acquire);
    uint64_t dseq   = atomic_load_explicit(&srv->darwin_rcu.last_darwin_seq, memory_order_acquire);
    uint64_t ratio  = (pushes > 0u) ? (reads / pushes) : reads;

    (void)rail_buf_printf(
        body,
        "{\"honest_certification_disclosure\":true,\"epoch_sha256\":\"%s\","
        "\"darwin_single_ingest\":{\"upstream_pushes\":%llu,\"fanout_reads_served\":%llu,"
        "\"fanout_shield_ratio\":%llu,\"last_darwin_seq\":%llu},"
        "\"gateways\":["
        "{\"id\":\"RDG_RARS2\",\"scope\":\"Seat & Cycle Reservation Allocation\","
        "\"module\":\"rail_rolling_stock.h\",\"wire_contract\":\"64-striped 64-stop bitmask + 16-bay cycle + consist_epoch\","
        "\"certification_state\":\"CONTRACT_READY_PENDING_ACCREDITATION\"},"
        "{\"id\":\"RDG_DTD_FARES\",\"scope\":\"RDG Data Feeds / Fares & Timetables\","
        "\"module\":\"rail_uk_data.h\",\"wire_contract\":\"Content-addressed tariff_epoch + 2595-station .rodata/CSV\","
        "\"certification_state\":\"CONTRACT_READY_PENDING_ACCREDITATION\"},"
        "{\"id\":\"NR_DARWIN_PUSH\",\"scope\":\"Network Rail Darwin Push Port (STOMP/Kafka)\","
        "\"module\":\"rail_api.h\",\"wire_contract\":\"Single-ingest RCU fan-out shield + verify-before-restore watchdog\","
        "\"certification_state\":\"CONTRACT_READY_PENDING_ACCREDITATION\"},"
        "{\"id\":\"RSP_LENNON_SDCI\",\"scope\":\"LENNON SDCI+ & ORCATS Settlement Clearing\","
        "\"module\":\"rail_storage_sqlite.h\",\"wire_contract\":\"Hamilton penny-conserved SDCI+ + X-Manifest-SHA256\","
        "\"certification_state\":\"CONTRACT_READY_PENDING_ACCREDITATION\"},"
        "{\"id\":\"ITSO_HOPS_ISAM\",\"scope\":\"ITSO TS 1000 Smartcard HOPS/ISAM\","
        "\"module\":\"rail_contactless.h\",\"wire_contract\":\"ITSO IPE/STR codec + RSSB always-allow-EXIT gateline\","
        "\"certification_state\":\"CONTRACT_READY_PENDING_ACCREDITATION\"},"
        "{\"id\":\"ACQUIRER_3DS2_MID\",\"scope\":\"4-PSP Active-Active EMV 3DS2 Acquirers\","
        "\"module\":\"rail_pci_vault.h\",\"wire_contract\":\"824-LOC zero-SQLite CDE + 400ms auto-void fence\","
        "\"certification_state\":\"CONTRACT_READY_PENDING_PCI_QSA_ROC\"}"
        "]}",
        srv->rule_epoch.hex, (unsigned long long)pushes, (unsigned long long)reads,
        (unsigned long long)ratio, (unsigned long long)dseq);
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_mobile_offline_bundle(rail_web_server_t *srv,
                                                    const rail_http_req_t *req,
                                                    rail_arena_t *arena,
                                                    rail_buf_t *body,
                                                    char out_sig_hdr[80])
{
    uint64_t              aid = 0u, now_ms = rail_unix_ms_now();
    uint8_t               sub_id[RAIL_COMP_UUID_LEN];
    rail_store_booking_t *bks;
    size_t                cnt = 0u, emitted = 0u;
    uint8_t               mac[32];
    char                  mac_hex[65];
    rail_err_t            err;

    out_sig_hdr[0] = '\0';
    if (!rail_web__mobile_verify_bearer(srv, req, now_ms, &aid, sub_id)) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "UNAUTHORIZED", "Valid Mobile Bearer token required");
        return 401u;
    }
    bks = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_booking_t, 16u);
    if (!bks) {
        rail_secure_zero(sub_id, sizeof(sub_id));
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted");
        return 500u;
    }
    err = rail_store_booking_list_by_subject(srv->cfg.store, sub_id, bks, 16u, &cnt);
    rail_secure_zero(sub_id, sizeof(sub_id));
    if (err != RAIL_OK) {
        (void)rail_http_json_error(body, rail_err_str(err), "Failed to assemble offline ticket bundle");
        return 500u;
    }

    (void)rail_buf_printf(
        body,
        "{\"native_shell_ready\":true,\"offline_valid_until_ms\":%llu,"
        "\"bundle_epoch_sha256\":\"%s\",\"gb_stations_geofence_backed\":2595,\"tickets\":[",
        (unsigned long long)rail_web__sat_add_u64(now_ms, UINT64_C(86400000)),
        srv->rule_epoch.hex);
    for (size_t i = 0u; i < cnt; ++i) {
        rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS];
        if (bks[i].status != (uint8_t)RAIL_BOOK_CONFIRMED || bks[i].utn[0] == '\0') continue;
        const uint8_t n = bks[i].split_count;
        if (n && !rail_web__load_components(srv, &bks[i], parts, body)) return 500u;
        for (unsigned k = 0u; k < (n ? n : 1u); ++k) {
            const char *origin = n ? parts[k].origin_crs : bks[i].origin_crs;
            const char *dest = n ? parts[k].dest_crs : bks[i].dest_crs;
            const rail_uk_gb_station_t *orig_gb = rail_uk_gb_station_find(origin);
            const rail_uk_gb_station_t *dest_gb = rail_uk_gb_station_find(dest);
            if (emitted > 0u) (void)rail_buf_put_char(body, ',');
            (void)rail_buf_printf(body, "{\"booking_id\":%llu,\"utn\":", (unsigned long long)bks[i].booking_id);
            (void)rail_http_json_str(body, n ? parts[k].utn : bks[i].utn);
            (void)rail_buf_printf(
                body,
                ",\"origin_crs\":\"%s\",\"dest_crs\":\"%s\",\"toc_primary\":\"%s\","
                "\"route_train_date\":",
                origin, dest, n ? parts[k].toc_code : bks[i].toc_primary);
            (void)rail_http_json_str(body, bks[i].route_train_date);
            (void)rail_buf_printf(
                body,
                ",\"seat_index\":%u,\"bike_slot\":%u,\"origin_lat_e5\":%d,\"origin_lon_e5\":%d,"
                "\"dest_lat_e5\":%d,\"dest_lon_e5\":%d,\"fulfilment_media\":\"BARCODE\"}",
                (unsigned)bks[i].seat_index, (unsigned)bks[i].bike_slot_1based,
                orig_gb ? (int)orig_gb->lat_e5 : 0, orig_gb ? (int)orig_gb->lon_e5 : 0,
                dest_gb ? (int)dest_gb->lat_e5 : 0, dest_gb ? (int)dest_gb->lon_e5 : 0);
            emitted++;
        }
    }
    (void)rail_buf_printf(body, "],\"active_count\":%llu}", (unsigned long long)emitted);

    if (!body->truncated &&
        rail_hmac_sha256(srv->apple_wallet_key, 32u, body->data, body->len, mac) == RAIL_OK) {
        (void)rail_hex_encode(mac, 32u, mac_hex, sizeof(mac_hex));
        (void)snprintf(out_sig_hdr, 80u, "sha256=%s", mac_hex);
        rail_secure_zero(mac, sizeof(mac));
    }
    return 200u;
}

static RAIL_COLD uint16_t rail_web__api_gov_uk4_readiness(rail_web_server_t *srv,
                                                const rail_http_req_t *req,
                                                bool is_tls,
                                                rail_arena_t *arena,
                                                rail_buf_t *body)
{
    rail_op_principal_t        p;
    rail_store_webhook_sub_t  *subs;
    rail_store_outbox_event_t *dlq;
    rail_telemetry_snap_t      tsnap;
    size_t                     scnt = 0u, dcnt = 0u;
    uint64_t                   pushes, reads, ffast, ffence;
    bool                       lbal;

    if (!rail_web__gov_verify_cookie(srv, req, is_tls, &p)) {
        rail_op_principal_t op_p;
        if (rail_web__op_verify_cookie(srv, req, is_tls, &op_p)) {
            (void)rail_http_json_error(body, "GOV_OVERSIGHT_REQUIRED",
                                       "3FA UK Parliamentary Select Committee session required");
            return 403u;
        }
        (void)rail_http_json_error(body, "UNAUTHORIZED", "3FA Parliamentary session required");
        return 401u;
    }

    subs = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_webhook_sub_t, 32u);
    dlq  = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_outbox_event_t, 32u);
    if (subs && dlq) {
        rail_err_t e1 = rail_store_webhook_list(srv->cfg.store, subs, 32u, &scnt);
        rail_err_t e2 = rail_store_outbox_dlq_list(srv->cfg.store, dlq, 32u, &dcnt);
        (void)e1; (void)e2;
    }
    rail_telemetry_snapshot(&tsnap);
    pushes = atomic_load_explicit(&srv->darwin_rcu.upstream_pushes, memory_order_acquire);
    reads  = atomic_load_explicit(&srv->darwin_rcu.fanout_reads_served, memory_order_acquire);
    ffast  = atomic_load_explicit(&srv->sold_out_fast_rejects, memory_order_acquire);
    ffence = atomic_load_explicit(&srv->shard_lease_fences, memory_order_acquire);
    lbal   = (atomic_load_explicit(&srv->ledger_balanced_cache, memory_order_acquire) != 0u);

    (void)rail_buf_printf(
        body,
        "{\"notice_id\":\"2026/S 000-120045\",\"ref\":\"DFTO 069/25\","
        "\"ocid\":\"ocds-h6vhtk-07cb40\",\"delta_access_code\":\"3QKJ5A2PQ3\","
        "\"rtp_deadline_utc\":\"2027-02-01T12:00:00Z\",\"max_value_gbp_ex_vat\":670000000,"
        "\"max_value_gbp_inc_vat\":804000000,\"lots\":1,\"suitable_for_sme\":true,"
        "\"gpa_covered\":false,\"cptpp_covered\":false,"
        "\"evaluator_network_rail\":\"PNZN-9524-VCQJ\",\"read_only\":true,\"zero_pii_firewall\":true,"
        "\"itp_knockout_rules\":{\"min_per_question_score_10\":6,\"min_aggregate_pct\":72,"
        "\"max_shortlist_candidates\":4,\"bafo_weights\":{\"quality\":50,\"price\":30,\"social_value\":20}},"
        "\"core_executable_proofs\":{\"core_c_files\":16,\"pci_vault_loc\":824,"
        "\"gb_stations_embedded\":2595,\"hot_path_mallocs\":%llu,\"ledger_balanced\":%s,"
        "\"darwin_upstream_pushes\":%llu,\"darwin_fanout_reads\":%llu,"
        "\"webhooks_registered\":%llu,\"dlq_pending_count\":%llu,"
        "\"sold_out_fast_rejects\":%llu,\"shard_lease_fences\":%llu,\"epoch_sha256\":\"%s\"},"
        "\"external_prerequisites\":["
        "{\"id\":\"DELTA_DOCUSIGN_NDA\",\"status\":\"REQUIRED_BEFORE_ITP\","
        "\"detail\":\"Execute Delta 3QKJ5A2PQ3 Confidentiality Agreement to unlock PSQ Part 3B B1-B5\"},"
        "{\"id\":\"CONSORTIUM_SPV_PRIME\",\"status\":\"REQUIRED_CONSORTIUM\","
        "\"detail\":\"Prime+SME SPV indemnity & 24x7 UK ITIL SRE for single-lot 10-yr managed opex\"},"
        "{\"id\":\"NATIVE_IOS_ANDROID_SHELLS\",\"status\":\"REQUIRED_CONSORTIUM\","
        "\"detail\":\"Thin Swift/Kotlin apps consuming /api/v1/mobile/* & /tickets/offline-bundle + DAC WCAG 2.2 AA audit\"},"
        "{\"id\":\"RDG_TIS_ACCREDITATION\",\"status\":\"REQUIRED_ACCREDITATION\","
        "\"detail\":\"Formal RDG TIS certification & live wire cutover for 6 RARS2/DTD/Darwin/LENNON/ITSO/3DS2 adapters\"},"
        "{\"id\":\"THIRD_PARTY_ASSURANCE\",\"status\":\"REQUIRED_CERTIFICATION\","
        "\"detail\":\"PCI-DSS v4.0.1 QSA RoC (824-LOC CDE), NCSC CHECK, ISO 27001/22301 & Cyber Essentials Plus\"}"
        "]}",
        (unsigned long long)tsnap.counters[RAIL_CTR_HOT_PATH_MALLOCS],
        lbal ? "true" : "false",
        (unsigned long long)pushes, (unsigned long long)reads,
        (unsigned long long)scnt, (unsigned long long)dcnt,
        (unsigned long long)ffast, (unsigned long long)ffence,
        srv->rule_epoch.hex);
    return 200u;
}

/* ========================================================================= */
/* 7. REQUEST ROUTER, LIVE EDGE mTLS FORWARDER & ZERO-SOCKET DISPATCH        */
/* ========================================================================= */

static uint8_t rail_web__cluster_peer_az(const rail_mesh_cluster_t *c, uint32_t node_id)
{
    uint32_t n;
    if (!c) return 0u;
    n = atomic_load_explicit(&c->peer_count, memory_order_acquire);
    if (n > RAIL_MESH_MAX_PEERS) n = RAIL_MESH_MAX_PEERS;
    for (uint32_t i = 0u; i < n; ++i) {
        if (c->peers[i].node_id == node_id) {
            return atomic_load_explicit(&c->peers[i].az_id, memory_order_relaxed);
        }
    }
    return 0u;
}

static bool rail_web__edge_try_forward(rail_web_server_t *srv,
                                       const rail_http_req_t *req,
                                       bool is_tls,
                                       rail_arena_t *arena,
                                       rail_buf_t *body,
                                       uint16_t *out_status,
                                       char out_peer_hdr[32],
                                       char out_dc_hdr[16])
{
    rail_shard_domain_t domain;
    rail_rpc_op_t       op;
    uint16_t            flags = RAIL_RPC_FLAG_NO_0RTT;
    rail_mesh_role_t    want_role = RAIL_ROLE_SHARD;
    const uint8_t      *pay = NULL;
    uint32_t            pay_len = 0u;
    bool                fwd_gate_sig = false;
    uint64_t            skey = 1u;
    uint32_t            cands[8];
    size_t              cand_cnt = 0u;
    uint32_t            pri = 0u, bak = 0u;
    uint8_t            *rpc_buf;
    size_t              rpc_cap;
    uint32_t            rlen = 0u;
    rail_rpc_hdr_t      rhdr;

    if (srv->cfg.node_role != RAIL_ROLE_EDGE || !srv->cfg.mesh_pool || !srv->cfg.cluster) {
        return false;
    }

    if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_POST) &&
        rail_str_eq(req->path, RAIL_STR("/api/v1/search"))) {
        domain = RAIL_DOMAIN_INVENTORY;
        op     = RAIL_RPC_OP_SEARCH_JOURNEYS;
        flags  = RAIL_RPC_FLAG_IDEMPOTENT | RAIL_RPC_FLAG_READ_REPLICA_OK;
    } else if (req->method == RAIL_HTTP_GET &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/trains/seats"))) {
        domain = RAIL_DOMAIN_INVENTORY;
        op     = RAIL_RPC_OP_SEAT_AVAIL;
        flags  = RAIL_RPC_FLAG_IDEMPOTENT | RAIL_RPC_FLAG_READ_REPLICA_OK;
    } else if (req->method == RAIL_HTTP_POST &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/bookings"))) {
        domain = RAIL_DOMAIN_INVENTORY;
        op     = RAIL_RPC_OP_BOOK_CREATE;
        flags  = RAIL_RPC_FLAG_NO_0RTT;
    } else if (req->method == RAIL_HTTP_POST &&
               (rail_str_eq(req->path, RAIL_STR("/api/v1/gate/tap")) ||
                rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/tap")))) {
        if (!srv->cfg.dev_mode || req->hdr_gate_sig.len > 0u) {
            uint8_t tmp_sig[32];
            size_t  dl = 0u;
            if (req->hdr_gate_sig.len == 0u) {
                (void)rail_http_json_error(body, "SIGNATURE_REQUIRED",
                                           "X-Rail-Gate-Sig required in production mode");
                *out_status = 403u;
                return true;
            }
            if (req->hdr_gate_sig.len != 64u ||
                rail_hex_decode(req->hdr_gate_sig.ptr, 64u, tmp_sig, sizeof(tmp_sig), &dl) != RAIL_OK ||
                dl != 32u) {
                rail_secure_zero(tmp_sig, sizeof(tmp_sig));
                (void)rail_http_json_error(body, "INVALID_SIG",
                                           "Malformed X-Rail-Gate-Sig (need 64 hex chars)");
                *out_status = 403u;
                return true;
            }
            rail_secure_zero(tmp_sig, sizeof(tmp_sig));
            fwd_gate_sig = true;
        }
        domain = RAIL_DOMAIN_CONTACTLESS;
        op     = RAIL_RPC_OP_TAP_EVENT;
        flags  = RAIL_RPC_FLAG_NO_0RTT;
    } else if (req->method == RAIL_HTTP_POST &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/payments/failover"))) {
        if (!srv->cfg.dev_mode) {
            (void)rail_http_json_error(body, "FORBIDDEN", "PSP fault injection requires dev_mode");
            *out_status = 403u;
            return true;
        }
        domain    = RAIL_DOMAIN_PAYMENT_CDE;
        op        = RAIL_RPC_OP_PSP_FAILOVER;
        flags     = RAIL_RPC_FLAG_NO_0RTT;
        want_role = RAIL_ROLE_PAYMENT;
    } else if (req->method == RAIL_HTTP_GET &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/settlement/tocs"))) {
        if (!srv->cfg.dev_mode) {
            rail_op_principal_t op_p;
            if (!rail_web__op_or_gov_verify_cookie(srv, req, is_tls, &op_p)) {
                (void)rail_http_json_error(body, "UNAUTHORIZED",
                                           "Operator or Gov Oversight session required for RSP settlement");
                *out_status = 401u;
                return true;
            }
        }
        domain    = RAIL_DOMAIN_PAYMENT_CDE;
        op        = RAIL_RPC_OP_TOC_SETTLEMENT;
        flags     = RAIL_RPC_FLAG_NO_0RTT;
        want_role = RAIL_ROLE_PAYMENT;
    } else {
        return false;
    }

    if (fwd_gate_sig) {
        size_t   blen = req->body ? req->body_len : 0u;
        size_t   env_len = 9u + 64u + 1u + blen;
        uint8_t *env = (uint8_t *)rail_arena_alloc(arena, env_len, 1u);
        if (!env) {
            (void)rail_http_json_error(body, "NOMEM", "Arena exhausted for signed gate RPC envelope");
            *out_status = 500u;
            return true;
        }
        memcpy(env, "RAIL_SIG:", 9u);
        memcpy(env + 9u, req->hdr_gate_sig.ptr, 64u);
        env[73] = '\n';
        if (blen > 0u) memcpy(env + 74u, req->body, blen);
        pay     = env;
        pay_len = (uint32_t)env_len;
        skey    = (blen > 0u) ? rail_fnv1a64(req->body, blen) : 1u;
    } else if (req->body && req->body_len > 0u) {
        pay     = req->body;
        pay_len = (uint32_t)req->body_len;
        /* Consistent-hash bookings strictly by train-date (rtd) so all buyers hit ONE shard! */
        if (op == RAIL_RPC_OP_BOOK_CREATE) {
            char rtd_key[48];
            rtd_key[0] = '\0';
            if (rail_json_find_str((const char *)req->body, req->body_len, "rtd",
                                   rtd_key, sizeof(rtd_key), NULL) && rtd_key[0] != '\0') {
                skey = rail_fnv1a64(rtd_key, strlen(rtd_key));
            } else {
                skey = rail_fnv1a64(pay, req->body_len);
            }
        } else {
            skey = rail_fnv1a64(pay, req->body_len);
        }
    } else if (req->query.ptr && req->query.len > 0u) {
        pay     = (const uint8_t *)req->query.ptr;
        pay_len = (uint32_t)req->query.len;
        if (op == RAIL_RPC_OP_SEAT_AVAIL) {
            char rtd_key[48];
            rtd_key[0] = '\0';
            if (rail_http_query_get(req->query, "rtd", rtd_key, sizeof(rtd_key)) && rtd_key[0] != '\0') {
                skey = rail_fnv1a64(rtd_key, strlen(rtd_key));
            } else {
                skey = rail_fnv1a64(pay, req->query.len);
            }
        } else {
            skey = rail_fnv1a64(pay, req->query.len);
        }
    } else {
        skey = rail_fnv1a64(req->path.ptr, req->path.len);
    }
    /* Preserve account ownership checks and retailer attribution on the shard.
     * The binary header is used only when the ordinary JSON loses metadata. */
    if (op == RAIL_RPC_OP_BOOK_CREATE &&
        (req->hdr_auth.len || rail_web__is_tpr_retailer(req->hdr_retailer_id))) {
        size_t n = req->hdr_auth.len;
        if (n > 512u || !req->body_len || req->body_len > RAIL_WEB_MAX_BODY_DEFAULT) {
            (void)rail_http_json_error(body, "INVALID", "Invalid booking request");
            *out_status = 400u;
            return true;
        }
        uint8_t *env = (uint8_t *)rail_arena_alloc(arena, 7u + n + req->body_len, 1u);
        if (!env) {
            (void)rail_http_json_error(body, "NOMEM", "Booking request exceeds worker capacity");
            *out_status = 503u;
            return true;
        }
        memcpy(env, "BKG1", 4u);
        env[4] = rail_web__is_tpr_retailer(req->hdr_retailer_id) ? 1u : 0u;
        rail_put_be16(env + 5u, (uint16_t)n);
        if (n) memcpy(env + 7u, req->hdr_auth.ptr, n);
        memcpy(env + 7u + n, req->body, req->body_len);
        pay = env;
        pay_len = (uint32_t)(7u + n + req->body_len);
    }
    if (skey == 0u) skey = 1u;

    if (rail_mesh_route_shard(srv->cfg.cluster, domain, skey, &pri, &bak) == RAIL_OK) {
        if (pri != 0u) cands[cand_cnt++] = pri;
        if (bak != 0u && bak != pri && cand_cnt < 8u) cands[cand_cnt++] = bak;
    }
    /* Append any other ALIVE peers of matching tier for automatic multi-AZ failover */
    {
        uint32_t pcnt = atomic_load_explicit(&srv->cfg.cluster->peer_count, memory_order_acquire);
        if (pcnt > RAIL_MESH_MAX_PEERS) pcnt = RAIL_MESH_MAX_PEERS;
        for (uint32_t i = 0u; i < pcnt && cand_cnt < 8u; ++i) {
            const rail_mesh_peer_t *pr = &srv->cfg.cluster->peers[i];
            uint8_t st = atomic_load_explicit(&pr->state, memory_order_acquire);
            uint8_t rl = atomic_load_explicit(&pr->role, memory_order_acquire);
            bool    dup = false;
            if (st != (uint8_t)RAIL_NODE_ALIVE) continue;
            if (rl != (uint8_t)want_role && rl != (uint8_t)RAIL_ROLE_CLUSTER) continue;
            for (size_t j = 0u; j < cand_cnt; ++j) {
                if (cands[j] == pr->node_id) { dup = true; break; }
            }
            if (!dup) cands[cand_cnt++] = pr->node_id;
        }
    }

    rpc_cap = (body->cap > 4096u) ? (body->cap - 64u) : body->cap;
    if (rpc_cap > 65536u) rpc_cap = 65536u;
    rpc_buf = (uint8_t *)rail_arena_alloc(arena, rpc_cap, 8u);
    if (!rpc_buf) {
        (void)rail_http_json_error(body, "NOMEM", "Arena exhausted for edge mTLS buffer");
        *out_status = 500u;
        return true;
    }

    for (size_t i = 0u; i < cand_cnt; ++i) {
        uint32_t   cid = cands[i];
        rail_err_t merr;
        rlen = 0u;
        memset(&rhdr, 0, sizeof(rhdr));
        merr = rail_mesh_call_peer(srv->cfg.mesh_pool, cid, domain, skey, op, flags,
                                   3000u, pay, pay_len, rpc_buf, (uint32_t)rpc_cap, &rlen, &rhdr);
        if (merr == RAIL_OK && rlen > 0u) {
            uint8_t az = rail_web__cluster_peer_az(srv->cfg.cluster, cid);
            (void)snprintf(out_peer_hdr, 32u, "node-%u", (unsigned)cid);
            rail_web__copy_cstr(out_dc_hdr, 16u, rail_mesh_uk_dc_code(az));

            if (rlen >= 2u) {
                uint16_t st_be = rail_get_be16(rpc_buf);
                if (st_be >= 100u && st_be <= 599u) {
                    *out_status = st_be;
                    if (rlen > 2u) (void)rail_buf_put_bytes(body, rpc_buf + 2u, rlen - 2u);
                    return true;
                }
            }
            *out_status = 200u;
            (void)rail_buf_put_bytes(body, rpc_buf, rlen);
            return true;
        }
        /* Transport/timeout error -> mark failed peer SUSPECT and fail over to next AZ peer */
        if (merr == RAIL_ERR_IO || merr == RAIL_ERR_TIMEOUT) {
            (void)rail_mesh_cluster_set_peer_state(srv->cfg.cluster, cid, RAIL_NODE_SUSPECT, 0u);
        }
    }

    (void)rail_http_json_error(body, "MESH_UNAVAILABLE",
                               "All healthy mTLS backend peers unreachable for shard tier");
    *out_status = 503u;
    return true;
}

static rail_err_t rail_web__dispatch_parsed(rail_web_server_t *srv,
                                            const rail_http_req_t *req,
                                            const char *client_ip,
                                            bool is_tls,
                                            rail_arena_t *arena,
                                            uint8_t *resp_out,
                                            size_t resp_cap,
                                            size_t *out_resp_len)
{
    rail_web_resp_opts_t         opt;
    rail_buf_t                   body;
    size_t                       scratch_reserve = 98304u; /* 96 KiB arena headroom for RPC/wallet/arrays */
    size_t                       body_cap = (arena->cap > arena->used + scratch_reserve)
                                                ? (arena->cap - arena->used - scratch_reserve) : 0u;
    uint8_t                     *body_mem;
    char                         nonce[RAIL_WEB_NONCE_LEN + 1u];
    char                         cookie_buf[320];
    char                         sha_hex[65];
    char                         ce_sig_hdr[80];
    char                         rail_path[112];
    char                         disp_buf[96];
    char                         mesh_peer_hdr[32];
    char                         mesh_dc_hdr[16];
    const rail_web_route_spec_t *rspec = rail_web__lookup_route(req->method, req->path);
    rail_web_prio_t              prio  = rspec ? rspec->prio : RAIL_WEB_PRIO_P2_SEARCH;
    uint64_t                     now_ms = rail_unix_ms_now();
    uint32_t                     inflight;
    bool                         inflight_inc  = false;
    bool                         mesh_admitted = false;
    bool                         sensitive_req = false;
    uint64_t                     t_admit_ns    = 0u;
    rail_err_t                   ferr;

    memset(&opt, 0, sizeof(opt));
    nonce[0] = cookie_buf[0] = sha_hex[0] = ce_sig_hdr[0] = disp_buf[0] = '\0';
    mesh_peer_hdr[0] = mesh_dc_hdr[0] = '\0';

    opt.content_type  = "application/json; charset=utf-8";
    opt.cache_control = rspec ? rspec->cache_control : "no-store, max-age=0";
    opt.is_tls        = is_tls;
    opt.keep_alive    = req->keep_alive;
    opt.head_only     = (req->method == RAIL_HTTP_HEAD);

    if (body_cap < 4096u) return RAIL_ERR_NOMEM;
    body_mem = (uint8_t *)rail_arena_alloc(arena, body_cap, 8u);
    if (!body_mem) return RAIL_ERR_NOMEM;
    rail_buf_init(&body, body_mem, body_cap);

    sensitive_req = (prio == RAIL_WEB_PRIO_P1_BOOK) ||
                    rail_str_eq(req->path, RAIL_STR("/api/v1/operator/login")) ||
                    (rspec && rspec->auth == RAIL_AUTH_MOBILE) ||
                    rail_str_eq(req->path, RAIL_STR("/operator/login")) ||
                    rail_str_eq(req->path, RAIL_STR("/api/v1/gov/login")) ||
                    rail_str_eq(req->path, RAIL_STR("/api/v1/gdpr/subjects")) ||
                    rail_str_eq(req->path, RAIL_STR("/api/v1/gdpr/export")) ||
                    rail_str_eq(req->path, RAIL_STR("/api/v1/tvm/sale"));

    /* Rate Limiting (lock-free CAS token bucket; P0 gates use overflow-safe 10x ceiling) */
    if (srv->cfg.rate_limit_rps > 0u) {
        uint64_t ip_h = rail_fnv1a64(client_ip ? client_ip : "127.0.0.1",
                                     strlen(client_ip ? client_ip : "127.0.0.1"));
        uint32_t rps  = srv->cfg.rate_limit_rps;
        uint32_t bst  = srv->cfg.rate_limit_burst;
        uint64_t k    = ip_h ^ ((uint64_t)prio << 56u);
        if (prio == RAIL_WEB_PRIO_P0_GATE) {
            rps = (rps > UINT32_MAX / 10u) ? UINT32_MAX : (rps * 10u);
            bst = (bst > UINT32_MAX / 10u) ? UINT32_MAX : (bst * 10u);
        }
        if (!rail_web_rl_allow(&srv->rl, k, now_ms, rps, bst)) {
            rail_ctr_add(RAIL_CTR_HTTP_RATE_LIMITED, 1u);
            opt.status         = 429u;
            opt.cache_control  = "no-store, max-age=0";
            opt.extra_hdr_name = "Retry-After";
            opt.extra_hdr_val  = "1";
            (void)rail_http_json_error(&body, "RATE_LIMITED", "Too many requests");
            goto emit;
        }
    }

    /* Priority-Aware CoDel / Inflight Load Shedding (P0 Contactless Gates NEVER soft-shed!) */
    inflight = atomic_fetch_add_explicit(&srv->inflight_reqs, 1u, memory_order_acq_rel) + 1u;
    inflight_inc = true;
    {
        uint32_t max_in = (srv->cfg.max_inflight > 0u) ? srv->cfg.max_inflight : RAIL_WEB_MAX_INFLIGHT_DEFAULT;
        bool     shed   = false;
        if (prio == RAIL_WEB_PRIO_P3_TELEM && inflight > (max_in * 80u) / 100u) shed = true;
        else if (prio == RAIL_WEB_PRIO_P2_SEARCH && inflight > (max_in * 90u) / 100u) shed = true;
        else if (prio == RAIL_WEB_PRIO_P1_BOOK && inflight > (max_in * 95u) / 100u) shed = true;
        if (!shed && srv->cfg.cluster && prio != RAIL_WEB_PRIO_P0_GATE) {
            if (!rail_mesh_admit(srv->cfg.cluster, (uint8_t)prio, 0u)) {
                shed = true;
            } else {
                mesh_admitted = true;
                t_admit_ns    = rail_ns_now();
            }
        }
        if (shed) {
            rail_ctr_add(RAIL_CTR_HTTP_SHED, 1u);
            opt.status         = 503u;
            opt.cache_control  = "no-store, max-age=0";
            opt.extra_hdr_name = "Retry-After";
            opt.extra_hdr_val  = "2";
            (void)rail_http_json_error(&body, "LOAD_SHED",
                                       "Server shedding non-critical traffic to protect UK station gates");
            goto emit;
        }
    }

    /* Live --role=edge Pooled OpenSSL mTLS 1.3 Forwarding to SHARD & PAYMENT CDE Tiers! */
    if (rail_web__edge_try_forward(srv, req, is_tls, arena, &body, &opt.status,
                                   mesh_peer_hdr, mesh_dc_hdr)) {
        if (mesh_peer_hdr[0] != '\0') {
            opt.extra_hdr_name  = "X-Rail-Mesh-Peer";
            opt.extra_hdr_val   = mesh_peer_hdr;
            opt.extra_hdr2_name = "X-Rail-Mesh-DC";
            opt.extra_hdr2_val  = mesh_dc_hdr;
        }
        goto emit;
    }

    /* ---- Route Dispatch (P0 UK Station Gate & Health Routes Hoisted FIRST!) ---- */
    if (req->method == RAIL_HTTP_POST &&
        (rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/tap")) ||
         rail_str_eq(req->path, RAIL_STR("/api/v1/gate/tap")))) {
        opt.status = rail_web__api_gate_tap(srv, req, NULL, false, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gate/itso/tap"))) {
        opt.status = rail_web__api_gate_tap(srv, req, "itso", false, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gate/barcode/scan"))) {
        opt.status = rail_web__api_gate_tap(srv, req, "aztec", false, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/hotlist"))) {
        opt.status = rail_web__api_cl_hotlist(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/batch"))) {
        opt.status = rail_web__api_cl_batch(srv, req, false, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/health"))) {
        opt.status = rail_web__api_health(srv, &body);
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/"))) {
        if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            bool feed_stale = (rail_web__eval_feed_health(srv, now_ms, NULL) != RAIL_FEED_LIVE);
            opt.allow_geolocation = true;
            opt.is_html      = true;
            opt.csp_nonce    = nonce;
            opt.content_type = "text/html; charset=utf-8";
#ifdef RAIL_3D_JOURNEY_H
            opt.status       = rail_ui_render_passenger_ssr(&srv->ui_cache, true, feed_stale, nonce, &body);
#else
            opt.status       = rail_ui_render_passenger_ssr(&srv->ui_cache, false, feed_stale, nonce, &body);
#endif
        }
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/docs"))) {
        if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            opt.is_html      = true;
            opt.csp_nonce    = nonce;
            opt.content_type = "text/html; charset=utf-8";
            #ifdef RAIL_3D_JOURNEY_H
            opt.status       = rail_ui_render_docs_ssr(RAIL_WEB__ROUTES, rail_web_route_count(), true, nonce, &body);
#else
            opt.status       = rail_ui_render_docs_ssr(RAIL_WEB__ROUTES, rail_web_route_count(), false, nonce, &body);
#endif
        }
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/openapi.json"))) {
        opt.status = rail_web__api_openapi_json(&body);
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/journey-3d"))) {
#ifdef RAIL_3D_JOURNEY_H
        char from_s[8], to_s[8];
        (void)rail_http_query_get(req->query, "from", from_s, sizeof(from_s));
        (void)rail_http_query_get(req->query, "to", to_s, sizeof(to_s));
        if (!from_s[0]) rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
        if (!to_s[0]) rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
        if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            rail_err_t jerr = rail_3d_render_page_html(&body, from_s, to_s, nonce);
            if (jerr != RAIL_OK) {
                opt.status = (jerr == RAIL_ERR_NOMEM) ? 500u : 400u;
                rail_buf_init(&body, body_mem, body_cap);
                (void)rail_http_json_error(&body, rail_err_str(jerr), "3D journey page render failed");
            } else {
                opt.is_html      = true;
                opt.csp_nonce    = nonce;
                opt.content_type = "text/html; charset=utf-8";
                opt.status       = 200u;
            }
        }
#else
        opt.status = 501u;
        (void)rail_http_json_error(&body, "MODULE_DISABLED", "rail_3d_journey.h not included in build");
#endif
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/journey-3d"))) {
#ifdef RAIL_3D_JOURNEY_H
        char from_s[8], to_s[8];
        (void)rail_http_query_get(req->query, "from", from_s, sizeof(from_s));
        (void)rail_http_query_get(req->query, "to", to_s, sizeof(to_s));
        if (!from_s[0]) rail_web__copy_cstr(from_s, sizeof(from_s), "KGX");
        if (!to_s[0]) rail_web__copy_cstr(to_s, sizeof(to_s), "EDB");
        {
            rail_err_t jerr = rail_3d_journey_json(&body, from_s, to_s);
            if (jerr != RAIL_OK) {
                rail_buf_init(&body, body_mem, body_cap);
                (void)rail_http_json_error(&body, rail_err_str(jerr), "3D journey JSON generation failed");
                opt.status = (jerr == RAIL_ERR_NOT_FOUND) ? 404u : ((jerr == RAIL_ERR_NOMEM) ? 500u : 400u);
            } else {
                opt.status = 200u;
            }
        }
#else
        opt.status = 501u;
        (void)rail_http_json_error(&body, "MODULE_DISABLED", "rail_3d_journey.h not included in build");
#endif
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/operator/login"))) {
        if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            opt.is_html      = true;
            opt.csp_nonce    = nonce;
            opt.content_type = "text/html; charset=utf-8";
            opt.status = rail_web__local_op_demo(srv, req)
                ? rail_ui_render_op_demo_login_ssr(srv->demo_seeds, srv->demo_seed_count, nonce, &body)
                : rail_ui_render_op_login_ssr(srv->cfg.dev_mode, srv->demo_seeds, srv->demo_seed_count, nonce, &body);
        }
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/operator/login"))) {
        opt.status = rail_web__api_op_login(srv, req, is_tls, &body, cookie_buf);
        if (opt.status == 200u) {
            opt.status     = 303u;
            opt.location   = "/operator";
            opt.set_cookie = cookie_buf;
            body.len       = 0u;
        }
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/operator/logout"))) {
        opt.status = rail_web__api_op_logout(srv, req, is_tls, true, &body, cookie_buf);
        if (opt.status == 200u) {
            opt.status     = 303u;
            opt.location   = "/operator/login";
            opt.set_cookie = cookie_buf;
            body.len       = 0u;
        }
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/operator"))) {
        rail_op_principal_t p;
        if (!rail_web__op_verify_cookie(srv, req, is_tls, &p)) {
            opt.status   = 302u;
            opt.location = "/operator/login";
        } else if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            opt.is_html      = true;
            opt.csp_nonce    = nonce;
            opt.content_type = "text/html; charset=utf-8";
            opt.status       = rail_ui_render_op_dashboard_ssr(srv->cfg.store, srv->cfg.kek_ring, &p, nonce, arena, &body);
        }
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/routes"))) {
        opt.status = rail_web__api_routes(srv, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/stations"))) {
        opt.status = rail_web__api_stations(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET &&
               (rail_str_eq(req->path, RAIL_STR("/api/v1/rail/fares")) ||
                rail_str_eq(req->path, RAIL_STR("/api/v1/rail/prices")))) {
        opt.status = rail_web__api_rail(srv, req, &body, &opt, rail_path);
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_POST) &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/search"))) {
        opt.status = rail_web__api_search(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/search/split-tickets"))) {
        opt.status = rail_web__api_split_tickets(srv, req, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/trains/seats"))) {
        opt.status = rail_web__api_trains_seats(srv, req, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/trains/live"))) {
        opt.status = rail_web__api_trains_live(srv, req, arena, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/bookings"))) {
        opt.status = rail_web__execute_booking(srv, req, RAIL_CH_ONLINE_TPR, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/tvm/sale"))) {
        opt.status = rail_web__execute_booking(srv, req, RAIL_CH_STATION_TVM, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/tickets/verify"))) {
        opt.status = rail_web__api_tickets_verify(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/railcards"))) {
        opt.status = rail_web__api_railcards_list(&body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/railcards/verify"))) {
        opt.status = rail_web__api_railcards_verify(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/eod-settle"))) {
        opt.status = rail_web__api_cl_eod_settle(srv, req, is_tls, false, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/dispute"))) {
        opt.status = rail_web__api_cl_dispute(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/contactless/debt-clear"))) {
        opt.status = rail_web__api_cl_debt_clear(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST &&
               (rail_str_eq(req->path, RAIL_STR("/api/v1/tvm/tod-collect")) ||
                rail_str_eq(req->path, RAIL_STR("/api/v1/tvm/tod/collect")))) {
        opt.status = rail_web__api_tvm_tod_collect(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/tvm/itso-action-list"))) {
        opt.status = rail_web__api_tvm_itso_action(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/gate/keys"))) {
        opt.status = rail_web__api_gate_keys(srv, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/payments/status"))) {
        opt.status = rail_web__api_payments_status(srv, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/payments/failover"))) {
        opt.status = rail_web__api_payments_failover(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/settlement/tocs"))) {
        opt.status = rail_web__api_settlement_tocs(srv, req, is_tls, false, &body, sha_hex);
        if (opt.status == 200u) {
            opt.extra_hdr_name = "X-Manifest-SHA256";
            opt.extra_hdr_val  = sha_hex;
        }
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/cluster/status"))) {
        opt.status = rail_web__api_cluster_status(srv, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/cluster/node-state"))) {
        opt.status = rail_web__api_cluster_node_state(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gdpr/subjects"))) {
        opt.status = rail_web__api_gdpr_create(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/gdpr/export"))) {
        opt.status = rail_web__api_gdpr_export(srv, req, false, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gdpr/erase"))) {
        opt.status = rail_web__api_gdpr_erase(srv, req, false, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/delay-repay"))) {
        opt.status = rail_web__api_delay_repay(srv, req, is_tls, false, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/compliance/audit"))) {
        opt.status = rail_web__api_compliance_audit(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/compliance/sbom"))) {
        (void)rail_comp_sbom_json(&body);
        opt.status = 200u;
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/compliance/crypto-inventory"))) {
        (void)rail_comp_crypto_inventory_json(&body, srv->cfg.kek_ring);
        opt.status = 200u;
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/compliance/csp-report"))) {
        rail_err_t aerr = rail_store_audit_append(
            srv->cfg.store, srv->cfg.kek_ring, RAIL_AUDIT_CSP_TAMPER,
            RAIL_ERR_TAMPERED, "browser_csp", 11u, NULL,
            req->body, (req->body_len < 256u) ? req->body_len : 256u,
            now_ms, NULL);
        (void)aerr;
        opt.status = 204u;
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/.well-known/security.txt"))) {
        opt.content_type = "text/plain; charset=utf-8";
        (void)rail_comp_security_txt(&body);
        opt.status = 200u;
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/metrics"))) {
        (void)rail_telemetry_json_fmt(&body);
        opt.status = 200u;
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/metrics"))) {
        opt.content_type = "text/plain; version=0.0.4; charset=utf-8";
        (void)rail_telemetry_prom_fmt(&body);
        opt.status = 200u;
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/login"))) {
        opt.status = rail_web__api_op_login(srv, req, is_tls, &body, cookie_buf);
        if (cookie_buf[0] != '\0') opt.set_cookie = cookie_buf;
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/logout"))) {
        opt.status = rail_web__api_op_logout(srv, req, is_tls, !srv->cfg.dev_mode, &body, cookie_buf);
        if (opt.status == 200u && cookie_buf[0] != '\0') opt.set_cookie = cookie_buf;
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/summary"))) {
        opt.status = rail_web__api_op_summary(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/transactions"))) {
        opt.status = rail_web__api_op_txns(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/metrics"))) {
        opt.status = rail_web__api_op_metrics(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/export"))) {
        opt.status = rail_web__api_op_export_csv(srv, req, is_tls, arena, &body, sha_hex, disp_buf);
        if (opt.status == 200u && !body.truncated) {
            opt.content_type   = "text/csv; charset=utf-8";
            opt.content_disp   = disp_buf;
            opt.extra_hdr_name = "X-Manifest-SHA256";
            opt.extra_hdr_val  = sha_hex;
        }
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_POST) &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/operator/route"))) {
        opt.status = rail_web__api_op_route(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/consist-swap"))) {
        opt.status = rail_web__api_op_consist_swap(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/delays"))) {
        opt.status = rail_web__api_op_delays(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/register"))) {
        opt.status = rail_web__api_mobile_register(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/login"))) {
        opt.status = rail_web__api_mobile_login(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/refresh"))) {
        opt.status = rail_web__api_mobile_refresh(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/logout"))) {
        opt.status = rail_web__api_mobile_logout(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/me"))) {
        opt.status = rail_web__api_mobile_me_get(srv, req, &body);
    } else if (req->method == RAIL_HTTP_PATCH && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/me"))) {
        opt.status = rail_web__api_mobile_me_patch(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/bookings"))) {
        opt.status = rail_web__api_mobile_bookings(srv, req, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/notifications"))) {
        opt.status = rail_web__api_mobile_notifs(srv, req, arena, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/notifications/ack"))) {
        opt.status = rail_web__api_mobile_notif_ack(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/delay-repay"))) {
        opt.status = rail_web__api_mobile_delay_repay(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/tickets/apple-wallet"))) {
        bool is_pkpass = false;
        opt.status = rail_web__api_apple_wallet(srv, req, arena, &body, &is_pkpass, disp_buf);
        if (opt.status == 200u && is_pkpass) {
            opt.content_type = "application/vnd.apple.pkpass";
            opt.content_disp = disp_buf;
        }
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/tickets/google-wallet"))) {
        opt.status = rail_web__api_google_wallet(srv, req, arena, &body);
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/gov/login"))) {
        if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            opt.is_html      = true;
            opt.csp_nonce    = nonce;
            opt.content_type = "text/html; charset=utf-8";
            opt.status       = rail_ui_render_gov_login_ssr(srv->cfg.dev_mode, srv->demo_seeds, srv->demo_seed_count, nonce, &body);
        }
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_HEAD) &&
               rail_str_eq(req->path, RAIL_STR("/gov"))) {
        rail_op_principal_t p;
        if (!rail_web__gov_verify_cookie(srv, req, is_tls, &p)) {
            opt.status   = 302u;
            opt.location = "/gov/login";
        } else if (rail_http_gen_nonce(nonce) != RAIL_OK) {
            opt.status = 500u;
            (void)rail_http_json_error(&body, "CRYPTO_ERR", "CSPRNG nonce generation failed");
        } else {
            opt.is_html      = true;
            opt.csp_nonce    = nonce;
            opt.content_type = "text/html; charset=utf-8";
            opt.status       = rail_ui_render_gov_dashboard_ssr(srv->cfg.store, srv->cfg.kek_ring, srv->cfg.payments, &srv->flight_ring, srv->rule_epoch.hex, atomic_load_explicit(&srv->ledger_balanced_cache, memory_order_acquire) != 0u, &p, nonce, arena, &body);
        }
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gov/challenge"))) {
        opt.status = rail_web__api_gov_challenge(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gov/login"))) {
        opt.status = rail_web__api_gov_login(srv, req, is_tls, &body, cookie_buf);
        if (cookie_buf[0] != '\0') opt.set_cookie = cookie_buf;
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gov/logout"))) {
        opt.status = rail_web__api_gov_logout(srv, req, is_tls, !srv->cfg.dev_mode, &body, cookie_buf);
        if (opt.status == 200u && cookie_buf[0] != '\0') opt.set_cookie = cookie_buf;
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/gov/oversight"))) {
        bool is_csv = false;
        opt.status = rail_web__api_gov_oversight(srv, req, is_tls, arena, &body, &is_csv, disp_buf);
        if (opt.status == 200u && is_csv && !body.truncated) {
            opt.content_type = "text/csv; charset=utf-8";
            opt.content_disp = disp_buf;
        }
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/war-room/simulate"))) {
        opt.status = rail_web__api_warroom_simulate(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/disruption-policy"))) {
        opt.status = rail_web__api_disruption_policy(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/mct-endorse"))) {
        opt.status = rail_web__api_mct_endorse(srv, req, is_tls, &body);
    } else if ((req->method == RAIL_HTTP_GET || req->method == RAIL_HTTP_POST) &&
               rail_str_eq(req->path, RAIL_STR("/api/v1/gate/mct-verify"))) {
        opt.status = rail_web__api_mct_verify(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/flexi-carnet"))) {
        opt.status = rail_web__api_mobile_flexi_issue(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/flexi-carnet/activate"))) {
        opt.status = rail_web__api_mobile_flexi_activate(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/passenger-assist"))) {
        opt.status = rail_web__api_mobile_prm_assist(srv, req, arena, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/gate/passenger-assist/verify"))) {
        opt.status = rail_web__api_gate_prm_assist_verify(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/system/flight-recorder"))) {
        opt.status = rail_web__api_flight_recorder(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/fares/best-guidance"))) {
        opt.status = rail_web__api_best_fare_guidance(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/bookings/refund"))) {
        opt.status = rail_web__api_mobile_booking_refund(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/bookings/exchange"))) {
        opt.status = rail_web__api_mobile_booking_exchange(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/digital-payg/checkin"))) {
        opt.status = rail_web__api_mobile_digital_payg(srv, req, false, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/digital-payg/checkout"))) {
        opt.status = rail_web__api_mobile_digital_payg(srv, req, true, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/outbox/pull"))) {
        opt.status = rail_web__api_enterprise_outbox_pull(srv, req, is_tls, arena, &body, ce_sig_hdr);
        if (opt.status == 200u && ce_sig_hdr[0] != '\0') {
            opt.extra_hdr_name = "X-Rail-Signature-256";
            opt.extra_hdr_val  = ce_sig_hdr;
        }
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/outbox/ack"))) {
        opt.status = rail_web__api_enterprise_outbox_ack(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/ml-features"))) {
        opt.status = rail_web__api_enterprise_ml_features(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/lennon-sdci"))) {
        opt.status = rail_web__api_enterprise_lennon_sdci(srv, req, is_tls, arena, &body, sha_hex);
        if (opt.status == 200u && sha_hex[0] != '\0') {
            opt.extra_hdr_name = "X-Manifest-SHA256";
            opt.extra_hdr_val  = sha_hex;
        }
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/gbr/cutover-status"))) {
        opt.status = rail_web__api_gbr_cutover_status(srv, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/gbr-cutover"))) {
        opt.status = rail_web__api_op_gbr_cutover(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/admin/novation"))) {
        opt.status = rail_web__api_admin_novation(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/gov/procurement-kpis"))) {
        opt.status = rail_web__api_gov_procurement_kpis(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/passenger-assist/status"))) {
        opt.status = rail_web__api_mobile_assist_status(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/passenger-assist/confirm"))) {
        opt.status = rail_web__api_op_assist_confirm(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/bookings/recover"))) {
        opt.status = rail_web__api_mobile_booking_recover(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/aftercare"))) {
        opt.status = rail_web__api_mobile_aftercare(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/trains/feed-health"))) {
        opt.status = rail_web__api_trains_feed_health(srv, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/operator/feed-health"))) {
        opt.status = rail_web__api_op_feed_health(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/.well-known/openid-configuration"))) {
        opt.status = rail_web__api_oidc_discovery(srv, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/.well-known/jwks.json"))) {
        opt.status = rail_web__api_jwks(srv, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/webhooks"))) {
        opt.status = rail_web__api_enterprise_webhooks_list(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/webhooks"))) {
        opt.status = rail_web__api_enterprise_webhooks_register(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/enterprise/outbox/dispatch"))) {
        opt.status = rail_web__api_enterprise_outbox_dispatch(srv, req, is_tls, &body, ce_sig_hdr);
        if (opt.status == 200u && ce_sig_hdr[0] != '\0') {
            opt.extra_hdr_name = "X-Rail-Signature-256";
            opt.extra_hdr_val  = ce_sig_hdr;
        }
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/integration/darwin/push"))) {
        opt.status = rail_web__api_darwin_push(srv, req, is_tls, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/integration/rdg-gateways"))) {
        opt.status = rail_web__api_rdg_gateways(srv, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/tickets/offline-bundle"))) {
        opt.status = rail_web__api_mobile_offline_bundle(srv, req, arena, &body, ce_sig_hdr);
        if (opt.status == 200u && ce_sig_hdr[0] != '\0') {
            opt.extra_hdr_name = "X-Rail-Bundle-Sig";
            opt.extra_hdr_val  = ce_sig_hdr;
        }
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/gov/uk4-readiness"))) {
        opt.status = rail_web__api_gov_uk4_readiness(srv, req, is_tls, arena, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/trains/cycle-reserve"))) {
        opt.status = rail_web__api_trains_cycle_reserve(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/trains/cycle-reserve/release"))) {
        opt.status = rail_web__api_trains_cycle_release(srv, req, &body);
    } else if (req->method == RAIL_HTTP_GET && rail_str_eq(req->path, RAIL_STR("/api/v1/stations/nearest"))) {
        opt.status = rail_web__api_stations_nearest(srv, req, &body);
    } else if (req->method == RAIL_HTTP_POST && rail_str_eq(req->path, RAIL_STR("/api/v1/mobile/digital-payg/be-out"))) {
        opt.status = rail_web__api_mobile_digital_payg_be_out(srv, req, &body);
    } else {
        opt.status = 404u;
        (void)rail_http_json_error(&body, "NOT_FOUND", "Unknown route");
    }

emit:
    if (mesh_admitted) {
        uint64_t now_ns = rail_ns_now();
        uint64_t el_us  = (now_ns > t_admit_ns) ? ((now_ns - t_admit_ns) / 1000u) : 1u;
        if (el_us == 0u) el_us = 1u;
        if (el_us > (uint64_t)UINT32_MAX) el_us = (uint64_t)UINT32_MAX;
        rail_mesh_admit_release(srv->cfg.cluster, (uint32_t)el_us, opt.status < 500u);
    }
    if (inflight_inc) {
        atomic_fetch_sub_explicit(&srv->inflight_reqs, 1u, memory_order_acq_rel);
    }
    if (opt.status >= 400u) {
        opt.cache_control = "no-store, max-age=0";
    }
    if (body.truncated) {
        if (sensitive_req) rail_secure_zero(body_mem, body_cap);
        rail_buf_init(&body, body_mem, body_cap);
        opt.status          = 500u;
        opt.is_html         = false;
        opt.csp_nonce       = NULL;
        opt.content_disp    = NULL;
        opt.extra_hdr_name  = NULL;
        opt.extra_hdr_val   = NULL;
        opt.extra_hdr2_name = NULL;
        opt.extra_hdr2_val  = NULL;
        opt.set_cookie      = NULL;
        opt.location        = NULL;
        opt.cache_control   = "no-store, max-age=0";
        opt.content_type    = "application/json; charset=utf-8";
        (void)rail_http_json_error(&body, "BUFFER_OVERFLOW", "Response exceeded bounded worker arena");
    }
    ferr = rail_http_format_response(&opt, (const uint8_t *)body.data, body.len,
                                    resp_out, resp_cap, out_resp_len);
    rail_secure_zero(cookie_buf, sizeof(cookie_buf));
    if (sensitive_req) {
        /* A short error can replace a longer response. Scrub scratch space
         * separately so ordinary requests avoid clearing the unused arena. */
        rail_secure_zero(body_mem, body.len);
        uint8_t *scratch = body_mem + body_cap;
        size_t offset = (size_t)(scratch - (uint8_t *)arena->base);
        if (arena->used > offset) rail_secure_zero(scratch, arena->used - offset);
    }
    return ferr;
}

RAIL_DEF rail_err_t rail_web_handle_http_bytes(rail_web_server_t *srv,
                                               const uint8_t *req_bytes,
                                               size_t req_len,
                                               const char *client_ip_or_null,
                                               bool is_tls,
                                               rail_arena_t *req_arena,
                                               uint8_t *resp_out,
                                               size_t resp_cap,
                                               size_t *out_resp_len)
{
    rail_http_req_t req;
    rail_err_t      perr, rerr;
    uint64_t        t_reset;

    if (!srv || !srv->initialized || !req_bytes || !req_arena || !resp_out || !out_resp_len) {
        return RAIL_ERR_INVALID;
    }
    *out_resp_len = 0u;
    rail_ctr_add(RAIL_CTR_HTTP_REQUESTS, 1u);

    perr = rail_http_parse(req_bytes, req_len, req_arena, &req);
    if (perr != RAIL_OK) {
        rail_web_resp_opts_t opt;
        char                 ebuf[160];
        rail_buf_t           eb;
        memset(&opt, 0, sizeof(opt));
        opt.status       = (req.err_status != 0u) ? req.err_status : 400u;
        opt.content_type = "application/json; charset=utf-8";
        opt.is_tls       = is_tls;
        opt.keep_alive   = false;
        rail_buf_init(&eb, ebuf, sizeof(ebuf));
        (void)rail_http_json_error(&eb, "HTTP_PARSE_REJECT", "Strict RFC 9112 parser rejected request");
        rerr = rail_http_format_response(&opt, (const uint8_t *)eb.data, eb.len,
                                        resp_out, resp_cap, out_resp_len);
    } else {
        rerr = rail_web__dispatch_parsed(srv, &req, client_ip_or_null, is_tls,
                                         req_arena, resp_out, resp_cap, out_resp_len);
    }

    t_reset = rail_cycles_start();
    rail_arena_reset(req_arena);
    rail_metric_record(RAIL_METRIC_ARENA_RESET, t_reset);
    return rerr;
}

/* ========================================================================= */
/* 8. BUILT-IN mTLS 1.3 BACKEND RPC HANDLER (--role=shard|payment|cluster)   */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_web_mesh_rpc_handler(void *user_ctx,
                                              const rail_rpc_hdr_t *req_hdr,
                                              const char *caller_spiffe_uri,
                                              const uint8_t *req_payload,
                                              uint32_t req_len,
                                              rail_arena_t *req_arena,
                                              uint8_t *resp_buf,
                                              uint32_t resp_cap,
                                              uint32_t *out_resp_len)
{
    rail_web_server_t *srv = (rail_web_server_t *)user_ctx;
    rail_buf_t         out;
    rail_http_req_t    synth;
    rail_mesh_role_t   caller_role = RAIL_ROLE_EDGE;
    rail_mesh_role_t   eff_target;
    bool               trusted_mtls_edge;
    uint16_t           st = 200u;

    if (!srv || !srv->initialized || !req_hdr || !resp_buf || !out_resp_len || (req_len && !req_payload)) {
        return RAIL_ERR_INVALID;
    }
    *out_resp_len = 0u;
    if (resp_cap < 4u) return RAIL_ERR_NOMEM;

    /* Defense-in-depth SPIFFE mTLS identity + role RBAC verification (fail closed!) */
    if (!caller_spiffe_uri ||
        !rail_mesh_spiffe_parse(caller_spiffe_uri, NULL, 0u, &caller_role, NULL, 0u)) {
        rail_buf_init(&out, resp_buf, resp_cap);
        (void)rail_http_json_error(&out, "SPIFFE_DENIED", "Valid peer SPIFFE URI required");
        *out_resp_len = (uint32_t)out.len;
        return RAIL_ERR_DENIED;
    }
    eff_target = srv->cfg.node_role;
    if ((req_hdr->opcode & 0xFF00u) == 0x0300u &&
        (srv->cfg.node_role == RAIL_ROLE_CLUSTER || req_hdr->shard_domain == RAIL_DOMAIN_PAYMENT_CDE)) {
        eff_target = RAIL_ROLE_PAYMENT;
    }
    if (!rail_mesh_authorize_op(caller_role, eff_target, req_hdr->opcode)) {
        rail_buf_init(&out, resp_buf, resp_cap);
        (void)rail_http_json_error(&out, "RBAC_DENIED", "Peer SPIFFE role unauthorized for opcode");
        *out_resp_len = (uint32_t)out.len;
        return RAIL_ERR_DENIED;
    }

    trusted_mtls_edge = (caller_role == RAIL_ROLE_EDGE || caller_role == RAIL_ROLE_CLUSTER);
    rail_buf_init(&out, resp_buf + 2u, resp_cap - 2u);

    memset(&synth, 0, sizeof(synth));
    if (req_payload && req_len > 0u) {
        if ((req_hdr->opcode == RAIL_RPC_OP_TAP_EVENT || req_hdr->opcode == RAIL_RPC_OP_TAP_BATCH) &&
            req_len >= 74u && memcmp(req_payload, "RAIL_SIG:", 9u) == 0 && req_payload[73] == '\n') {
            synth.hdr_gate_sig.ptr = (const char *)(req_payload + 9u);
            synth.hdr_gate_sig.len = 64u;
            synth.body             = req_payload + 74u;
            synth.body_len         = req_len - 74u;
        } else if (req_hdr->opcode == RAIL_RPC_OP_BOOK_CREATE &&
                   req_len >= 7u && memcmp(req_payload, "BKG1", 4u) == 0) {
            uint16_t n = rail_get_be16(req_payload + 5u);
            if (!trusted_mtls_edge || req_payload[4] > 1u || n > 512u || 7u + n >= req_len)
                return RAIL_ERR_INVALID;
            if (req_payload[4]) synth.hdr_retailer_id = RAIL_STR("tpr_");
            synth.hdr_auth = (rail_str_t){ (const char *)req_payload + 7u, n };
            synth.body = req_payload + 7u + n;
            synth.body_len = req_len - 7u - n;
        } else if (req_payload[0] == '{') {
            synth.body     = req_payload;
            synth.body_len = req_len;
        } else {
            synth.query.ptr = (const char *)req_payload;
            synth.query.len = req_len;
        }
    }

    switch (req_hdr->opcode) {
        case RAIL_RPC_OP_SEARCH_JOURNEYS:
            st = rail_web__api_search(srv, &synth, &out);
            break;
        case RAIL_RPC_OP_SEAT_AVAIL:
            st = rail_web__api_trains_seats(srv, &synth, req_arena, &out);
            break;
        case RAIL_RPC_OP_BOOK_CREATE:
            st = rail_web__execute_booking(srv, &synth, RAIL_CH_ONLINE_TPR, &out);
            break;
        case RAIL_RPC_OP_TAP_EVENT:
            /* NEVER bypass real gate HMAC verification in production (!dev_mode)! */
            st = rail_web__api_gate_tap(srv, &synth, NULL, false, &out);
            break;
        case RAIL_RPC_OP_HOTLIST_DELTA:
            st = rail_web__api_cl_hotlist(srv, &synth, &out);
            break;
        case RAIL_RPC_OP_TAP_BATCH:
            st = rail_web__api_cl_batch(srv, &synth, false, req_arena, &out);
            break;
        case RAIL_RPC_OP_EOD_SETTLE:
            st = rail_web__api_cl_eod_settle(srv, &synth, true, trusted_mtls_edge, &out);
            break;
        case RAIL_RPC_OP_PSP_STATUS:
            st = rail_web__api_payments_status(srv, &out);
            break;
        case RAIL_RPC_OP_PSP_FAILOVER:
            st = rail_web__api_payments_failover(srv, &synth, &out);
            break;
        case RAIL_RPC_OP_TOC_SETTLEMENT:
            st = rail_web__api_settlement_tocs(srv, &synth, true, trusted_mtls_edge, &out, NULL);
            break;
        case RAIL_RPC_OP_GDPR_CREATE:
            st = rail_web__api_gdpr_create(srv, &synth, &out);
            break;
        case RAIL_RPC_OP_GDPR_EXPORT:
            st = rail_web__api_gdpr_export(srv, &synth, trusted_mtls_edge, &out);
            break;
        case RAIL_RPC_OP_GDPR_ERASE:
        case RAIL_RPC_OP_SHRED_NOTIFY:
            st = rail_web__api_gdpr_erase(srv, &synth, trusted_mtls_edge, &out);
            break;
        case RAIL_RPC_OP_DELAY_REPAY:
            st = rail_web__api_delay_repay(srv, &synth, true, trusted_mtls_edge, &out);
            break;
        case RAIL_RPC_OP_CLUSTER_METRICS:
            (void)rail_telemetry_json_fmt(&out);
            st = 200u;
            break;
        default:
            (void)rail_http_json_error(&out, "UNSUPPORTED_OP", "RPC opcode not mapped");
            *out_resp_len = (uint32_t)out.len;
            return RAIL_ERR_INVALID;
    }

    if (out.truncated) return RAIL_ERR_NOMEM;
    /* Frame [uint16_t BE status][json_body] with RAIL_OK so app errors (400/404/409) survive wire! */
    rail_put_be16(resp_buf, st);
    *out_resp_len = 2u + (uint32_t)out.len;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_web_attach_mesh_handlers(rail_web_server_t *srv,
                                                  rail_mesh_server_t *mesh_srv,
                                                  rail_mesh_pki_t *pki,
                                                  rail_mesh_cluster_t *cluster,
                                                  const char *bind_ip,
                                                  uint16_t rpc_port,
                                                  uint32_t max_conns)
{
    if (!srv || !srv->initialized || !mesh_srv || !pki || !cluster) {
        return RAIL_ERR_INVALID;
    }
    return rail_mesh_server_start(mesh_srv, pki, cluster, bind_ip, rpc_port,
                                  max_conns, rail_web_mesh_rpc_handler, srv);
}

/* ========================================================================= */
/* 9. CROSS-PLATFORM ZERO-MALLOC SERVER ENGINE (via rail_http.h PAL)         */
/* ========================================================================= */

/* Monotonic deadline-bounded, shutdown-aware socket/TLS writer (immune to NTP jumps!) */
static bool rail_web__send_all(rail_web_server_t *srv,
                               intptr_t sock_h,
                               SSL *ssl,
                               const uint8_t *buf,
                               size_t len,
                               uint32_t timeout_ms)
{
    size_t   sent     = 0u;
    uint32_t tmo      = (timeout_ms > 0u) ? timeout_ms : RAIL_WEB_DEFAULT_TIMEOUT_MS;
    uint64_t deadline = rail_web__sat_add_u64(rail_web__mono_ms(), (uint64_t)tmo);

    while (sent < len) {
        int      chunk = (len - sent > 65536u) ? 65536 : (int)(len - sent);
        int      n;
        uint64_t now_ms;

        if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0u) return false;
        now_ms = rail_web__mono_ms();
        if (now_ms >= deadline) return false;

        if (ssl) {
            n = SSL_write(ssl, buf + sent, chunk);
            if (n <= 0) {
                int      se  = SSL_get_error(ssl, n);
                uint64_t rem = (deadline > now_ms) ? (deadline - now_ms) : 0u;
                uint32_t wms = (rem > 100u) ? 100u : (uint32_t)rem;
                if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
                    (void)rail_http_sock_poll_io(sock_h, se == SSL_ERROR_WANT_WRITE, wms > 0u ? wms : 1u);
                    continue;
                }
                return false;
            }
        } else {
            bool wb = false;
            n = rail_http_sock_send(sock_h, buf + sent, (size_t)chunk, &wb);
            if (n < 0) {
                if (wb) {
                    uint64_t rem = (deadline > now_ms) ? (deadline - now_ms) : 0u;
                    uint32_t wms = (rem > 100u) ? 100u : (uint32_t)rem;
                    (void)rail_http_sock_poll_io(sock_h, true, wms > 0u ? wms : 1u);
                    continue;
                }
                return false;
            }
        }
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static void rail_web__send_parse_err(rail_web_server_t *srv,
                                     intptr_t sock_h,
                                     SSL *ssl,
                                     uint16_t status,
                                     const char *code,
                                     const char *msg,
                                     uint8_t *tx_buf,
                                     size_t tx_cap,
                                     uint32_t tmo)
{
    rail_http_resp_opt_t opt;
    char                 ebuf[192];
    rail_buf_t           eb;
    size_t               tx_len = 0u;

    memset(&opt, 0, sizeof(opt));
    opt.status       = status;
    opt.content_type = "application/json; charset=utf-8";
    opt.is_tls       = (ssl != NULL);
    opt.keep_alive   = false;
    rail_buf_init(&eb, ebuf, sizeof(ebuf));
    (void)rail_http_json_error(&eb, code, msg);
    if (rail_http_format_response(&opt, (const uint8_t *)eb.data, eb.len,
                                  tx_buf, tx_cap, &tx_len) == RAIL_OK && tx_len > 0u) {
        (void)rail_web__send_all(srv, sock_h, ssl, tx_buf, tx_len, tmo);
    }
}

/* Serve one client connection (keep-alive loop) strictly inside worker's pre-allocated slabs */
static void rail_web__serve_client(rail_web_worker_t *w,
                                   intptr_t sock_h,
                                   const char *peer_ip)
{
    rail_web_server_t *srv = w->srv;
    rail_arena_t       arena;
    SSL               *ssl = NULL;
    size_t             rx_len = 0u;
    size_t             max_rx_used = 0u;
    uint32_t           reqs = 0u;
    uint32_t           tmo  = (srv->cfg.io_timeout_ms > 0u) ? srv->cfg.io_timeout_ms : RAIL_WEB_DEFAULT_TIMEOUT_MS;

    rail_http_sock_tune_client(sock_h, tmo);
    rail_http_sock_set_nonblock(sock_h, true);
    rail_arena_init(&arena, w->arena_mem, w->arena_cap);

    if (srv->cfg.enable_tls && srv->tls_ctx) {
        uint64_t hs_deadline = rail_web__sat_add_u64(rail_web__mono_ms(), (uint64_t)tmo);
        if (sock_h < 0 || (uint64_t)sock_h > (uint64_t)INT_MAX) goto close_conn;
        ssl = SSL_new((SSL_CTX *)srv->tls_ctx);
        if (!ssl) goto close_conn;
        if (SSL_set_fd(ssl, (int)sock_h) != 1) goto close_conn;
        for (;;) {
            int      rc;
            uint64_t now_m;
            if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0u) goto close_conn;
            now_m = rail_web__mono_ms();
            if (now_m >= hs_deadline) goto close_conn;
            rc = SSL_accept(ssl);
            if (rc == 1) break;
            {
                int      se  = SSL_get_error(ssl, rc);
                uint64_t rem = (hs_deadline > now_m) ? (hs_deadline - now_m) : 0u;
                uint32_t wms = (rem > 100u) ? 100u : (uint32_t)rem;
                if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
                    (void)rail_http_sock_poll_io(sock_h, se == SSL_ERROR_WANT_WRITE, wms > 0u ? wms : 1u);
                    continue;
                }
                goto close_conn;
            }
        }
    }

    while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u && reqs < 128u) {
        rail_http_req_t req;
        rail_err_t      perr;
        uint32_t        idle_tmo = (reqs > 0u && tmo > 250u) ? 250u : tmo;
        uint64_t        req_deadline = rail_web__sat_add_u64(rail_web__mono_ms(), (uint64_t)idle_tmo);
        bool            complete = false;
        bool            hdrs_ready = false;
        size_t          hdr_scan_pos = 0u;

        while (!complete) {
            if (!hdrs_ready && rx_len >= 4u) {
                size_t scan_i = (hdr_scan_pos > 3u) ? (hdr_scan_pos - 3u) : 0u;
                for (; scan_i + 3u < rx_len; ++scan_i) {
                    if (w->rx_buf[scan_i] == '\r' && w->rx_buf[scan_i + 1u] == '\n' &&
                        w->rx_buf[scan_i + 2u] == '\r' && w->rx_buf[scan_i + 3u] == '\n') {
                        hdrs_ready = true;
                        break;
                    }
                }
                hdr_scan_pos = rx_len;
            }
            if (rx_len > 0u && (hdrs_ready || rx_len > RAIL_WEB_MAX_HEADER_BYTES + RAIL_WEB_MAX_URI + 64u)) {
                perr = rail_http_parse(w->rx_buf, rx_len, &arena, &req);
                if (perr == RAIL_OK) {
                    complete = true;
                    break;
                }
                if (perr != RAIL_ERR_TIMEOUT) {
                    uint16_t est = (req.err_status != 0u) ? req.err_status : 400u;
                    rail_ctr_add(RAIL_CTR_HTTP_REQUESTS, 1u);
                    rail_web__send_parse_err(srv, sock_h, ssl, est, "HTTP_PARSE_REJECT",
                                             "Strict RFC 9112 parser rejected request",
                                             w->tx_buf, w->tx_cap, tmo);
                    goto close_conn;
                }
                rail_arena_reset(&arena);
            }

            if (rx_len >= w->rx_cap) {
                rail_web__send_parse_err(srv, sock_h, ssl, 413u, "PAYLOAD_TOO_LARGE",
                                         "Request exceeded worker RX buffer limit",
                                         w->tx_buf, w->tx_cap, tmo);
                goto close_conn;
            }
            if (rail_web__mono_ms() >= req_deadline) goto close_conn;

            if (!(ssl && SSL_pending(ssl) > 0)) {
                uint64_t now_ms = rail_web__mono_ms();
                uint64_t rem    = (req_deadline > now_ms) ? (req_deadline - now_ms) : 0u;
                uint32_t wait_m = (rem > 100u) ? 100u : (uint32_t)rem;
                if (wait_m == 0u) goto close_conn;
                if (!rail_http_sock_poll_io(sock_h, false, wait_m)) {
                    if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0u) goto close_conn;
                    continue;
                }
            }
            {
                int space = (w->rx_cap - rx_len > 65536u) ? 65536 : (int)(w->rx_cap - rx_len);
                int n;
                if (ssl) {
                    n = SSL_read(ssl, w->rx_buf + rx_len, space);
                    if (n <= 0) {
                        int se = SSL_get_error(ssl, n);
                        if (se == SSL_ERROR_WANT_READ || se == SSL_ERROR_WANT_WRITE) {
                            (void)rail_http_sock_poll_io(sock_h, se == SSL_ERROR_WANT_WRITE, 50u);
                            continue;
                        }
                        goto close_conn;
                    }
                } else {
                    bool wb = false;
                    n = rail_http_sock_recv(sock_h, w->rx_buf + rx_len, (size_t)space, &wb);
                    if (n < 0) {
                        if (wb) continue;
                        goto close_conn;
                    }
                    if (n == 0) goto close_conn;
                }
                rx_len += (size_t)n;
                if (rx_len > max_rx_used) max_rx_used = rx_len;
            }
        }

        {
            size_t   tx_len = 0u;
            uint64_t t_reset;
            rail_ctr_add(RAIL_CTR_HTTP_REQUESTS, 1u);
            if (rail_web__dispatch_parsed(srv, &req, peer_ip, ssl != NULL, &arena,
                                          w->tx_buf, w->tx_cap, &tx_len) != RAIL_OK) {
                goto close_conn;
            }
            if (!rail_web__send_all(srv, sock_h, ssl, w->tx_buf, tx_len, tmo)) goto close_conn;

            t_reset = rail_cycles_start();
            rail_arena_reset(&arena);
            rail_metric_record(RAIL_METRIC_ARENA_RESET, t_reset);
            reqs++;

            if (!req.keep_alive || atomic_load_explicit(&srv->draining, memory_order_acquire) != 0u) {
                break;
            }
            if (req.total_consumed < rx_len) {
                size_t rem_bytes = rx_len - req.total_consumed;
                memmove(w->rx_buf, w->rx_buf + req.total_consumed, rem_bytes);
                rail_secure_zero(w->rx_buf + rem_bytes, rx_len - rem_bytes);
                rx_len = rem_bytes;
            } else {
                rail_secure_zero(w->rx_buf, rx_len);
                rx_len = 0u;
            }
        }
    }

close_conn:
    if (max_rx_used > 0u) {
        rail_secure_zero(w->rx_buf, max_rx_used);
    }
    if (ssl) {
        SSL_set_quiet_shutdown(ssl, 1);
        (void)SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    rail_http_sock_close(sock_h);
}

static bool rail_web__queue_push(rail_web_worker_t *w, intptr_t sock_h, const char *ip)
{
    uint32_t head = atomic_load_explicit(&w->q_head, memory_order_relaxed);
    uint32_t next = (head + 1u) & RAIL_API__QUEUE_MASK;
    uint32_t tail = atomic_load_explicit(&w->q_tail, memory_order_acquire);
    if (next == tail) return false;
    w->q_socks[head] = sock_h;
    rail_web__copy_cstr(w->q_ips[head], sizeof(w->q_ips[head]), ip);
    atomic_store_explicit(&w->q_head, next, memory_order_release);
    rail_http_wake_signal(w->wake_handle);
    return true;
}

static bool rail_web__queue_pop(rail_web_worker_t *w, intptr_t *out_sock, char out_ip[48])
{
    uint32_t tail = atomic_load_explicit(&w->q_tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&w->q_head, memory_order_acquire);
    if (tail == head) return false;
    *out_sock = w->q_socks[tail];
    rail_web__copy_cstr(out_ip, 48u, w->q_ips[tail]);
    atomic_store_explicit(&w->q_tail, (tail + 1u) & RAIL_API__QUEUE_MASK, memory_order_release);
    return true;
}

static void *rail_web__worker_main(void *arg)
{
    rail_web_worker_t *w = (rail_web_worker_t *)arg;
    rail_web_server_t *srv = w->srv;

    if (w->listen_fd >= 0) {
        intptr_t ep = rail_http_epoll_open(w->listen_fd);
        /* A reuseport worker owns its listener. There is no queue producer to
         * fall back to if epoll setup fails, so poll that same listener. */
        while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) {
            bool ready = ep >= 0 ? rail_http_epoll_wait_ready(ep, 50u)
                                 : rail_http_sock_poll_io(w->listen_fd, false, 50u);
            if (!ready) continue;
            while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) {
                char ipbuf[48];
                bool retry = false;
                intptr_t cs = rail_http_sock_accept_one(w->listen_fd, ipbuf, &retry);
                if (cs < 0) {
                    if (retry) continue;
                    break;
                }
                rail_web__serve_client(w, cs, ipbuf);
            }
        }
        if (ep >= 0) rail_http_epoll_close(ep);
        return NULL;
    }

    while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) {
        intptr_t sh = -1;
        char     ip[48];
        if (rail_web__queue_pop(w, &sh, ip)) {
            rail_web__serve_client(w, sh, ip);
        } else {
            rail_http_wake_wait(w->wake_handle, 50u);
        }
    }
    return NULL;
}

static void *rail_web__accept_main(void *arg)
{
    rail_web_server_t *srv = (rail_web_server_t *)arg;
    uint32_t           rr  = 0u;

    while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) {
        if (!rail_http_sock_poll_io(srv->listen_fd, false, 50u)) continue;
        while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) {
            char     ipbuf[48];
            bool     retry = false;
            intptr_t cs = rail_http_sock_accept_one(srv->listen_fd, ipbuf, &retry);
            uint32_t widx;
            if (cs < 0) {
                if (retry) continue;
                break;
            }
            widx = (rr++) % srv->worker_count;
            if (!rail_web__queue_push(&srv->workers[widx], cs, ipbuf)) {
                rail_http_sock_close(cs);
            }
        }
    }
    return NULL;
}

/* ---- Server Lifecycle Public API ---- */

RAIL_DEF rail_err_t rail_web_config_default(rail_web_config_t *cfg)
{
    if (!cfg) return RAIL_ERR_INVALID;
    memset(cfg, 0, sizeof(*cfg));
    cfg->bind_host        = "127.0.0.1";
    cfg->http_port        = 8080u;
    cfg->num_workers      = RAIL_WEB_DEFAULT_WORKERS;
    cfg->arena_bytes      = RAIL_WEB_DEFAULT_ARENA_BYTES;
    cfg->io_timeout_ms    = RAIL_WEB_DEFAULT_TIMEOUT_MS;
    cfg->max_inflight     = RAIL_WEB_MAX_INFLIGHT_DEFAULT;
    cfg->inv_ways         = RAIL_WEB_INV_WAYS_DEFAULT;
    cfg->rate_limit_rps   = 500u;
    cfg->rate_limit_burst = 1000u;
    cfg->node_role        = RAIL_ROLE_CLUSTER;
    cfg->dev_mode         = false;
    cfg->enable_tls       = false;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_web_server_init(rail_web_server_t *srv,
                                         const rail_web_config_t *cfg)
{
    rail_err_t err = RAIL_OK;

    if (!srv || !cfg || !cfg->store || !cfg->kek_ring || !cfg->vault ||
        !cfg->payments || !cfg->contactless ||
        (cfg->enable_tls && (!cfg->tls_cert_pem || !cfg->tls_key_pem))) {
        return RAIL_ERR_INVALID;
    }
    memset(srv, 0, sizeof(*srv));
    srv->cfg            = *cfg;
    srv->listen_fd      = (intptr_t)(-1);
    srv->started_utc_ms = rail_unix_ms_now();
    if (!srv->cfg.bind_host || srv->cfg.bind_host[0] == '\0') srv->cfg.bind_host = "127.0.0.1";
    if (srv->cfg.num_workers == 0u) srv->cfg.num_workers = RAIL_WEB_DEFAULT_WORKERS;
    if (srv->cfg.num_workers > RAIL_WEB_MAX_WORKERS) srv->cfg.num_workers = RAIL_WEB_MAX_WORKERS;
    if (srv->cfg.arena_bytes < (256u * 1024u)) srv->cfg.arena_bytes = RAIL_WEB_DEFAULT_ARENA_BYTES;
    {
        uint32_t ways = (srv->cfg.inv_ways == 0u) ? RAIL_WEB_INV_WAYS_DEFAULT : srv->cfg.inv_ways;
        if (ways > RAIL_WEB_INV_WAYS_MAX) ways = RAIL_WEB_INV_WAYS_MAX;
        srv->seat_inv_ways  = ways;
        srv->seat_inv_total = RAIL_WEB_INV_STRIPES * ways;
    }

    {
        uint32_t inited_stripes = 0u;
        for (uint32_t s = 0u; s < RAIL_WEB_INV_STRIPES; ++s) {
            err = rail_mutex_init(&srv->seat_stripes[s].mu);
            if (err != RAIL_OK) {
                for (uint32_t j = 0u; j < inited_stripes; ++j) {
                    rail_mutex_destroy(&srv->seat_stripes[j].mu);
                }
                return err;
            }
            inited_stripes++;
        }
    }
    /* Single demand-paged allocation backing 512..2,048 concurrent train inventories (0 hot mallocs!) */
    {
        size_t inv_bytes = 0u;
        if (!rail_mul_size((size_t)srv->seat_inv_total, sizeof(rail_web_inv_slot_t), &inv_bytes)) {
            err = RAIL_ERR_OVERFLOW;
            goto err_stripes;
        }
        srv->seat_slots = (rail_web_inv_slot_t *)rail_aligned_calloc(64u, inv_bytes);
        if (!srv->seat_slots) {
            err = RAIL_ERR_NOMEM;
            goto err_stripes;
        }
    }
    err = rail_mutex_init(&srv->darwin_rcu.writer);
    if (err != RAIL_OK) {
        rail_aligned_free(srv->seat_slots);
        srv->seat_slots = NULL;
        goto err_stripes;
    }
    rail_op_revocation_init(&srv->op_revocations);
    rail_gov_3fa_replay_init(&srv->gov_3fa_replay);

    if (rail_hkdf_sha256(NULL, 0u, srv->cfg.kek_ring->op_session_key, 32u,
                         (const uint8_t *)"RAIL-MOBILE-JWT-v1", 18u,
                         srv->mobile_jwt_key, sizeof(srv->mobile_jwt_key)) != RAIL_OK ||
        rail_hkdf_sha256(NULL, 0u, srv->cfg.kek_ring->op_session_key, 32u,
                         (const uint8_t *)"RAIL-GOOGLE-WALLET-v1", 21u,
                         srv->google_wallet_key, sizeof(srv->google_wallet_key)) != RAIL_OK ||
        rail_hkdf_sha256(NULL, 0u, srv->cfg.kek_ring->op_session_key, 32u,
                         (const uint8_t *)"RAIL-APPLE-WALLET-v1", 20u,
                         srv->apple_wallet_key, sizeof(srv->apple_wallet_key)) != RAIL_OK ||
        rail_hkdf_sha256(NULL, 0u, srv->cfg.kek_ring->par_hmac_key, 32u,
                         (const uint8_t *)"RAIL-EMAIL-HMAC-v1", 18u,
                         srv->email_hmac_key, sizeof(srv->email_hmac_key)) != RAIL_OK ||
        rail_hkdf_sha256(NULL, 0u, srv->cfg.kek_ring->op_session_key, 32u,
                         (const uint8_t *)"RAIL-ENTERPRISE-CE-v1", 21u,
                         srv->enterprise_hmac_key, sizeof(srv->enterprise_hmac_key)) != RAIL_OK ||
        rail_hkdf_sha256(NULL, 0u, srv->cfg.kek_ring->op_session_key, 32u,
                         (const uint8_t *)"RAIL-CYCLE-RES-v1", 17u,
                         srv->cycle_hmac_key, sizeof(srv->cycle_hmac_key)) != RAIL_OK ||
        rail_csprng(&srv->rl.seed, sizeof(srv->rl.seed)) != RAIL_OK) {
        err = RAIL_ERR_CRYPTO;
        goto err_rev;
    }

    {
        static const char rules_canon[] = "UK-RAIL-TARIFF-2026-07:NRCOT-14.2:ORCATS-V1:CP7-NR";
        if (rail_rule_epoch_compute(202607u, 202607u, 1u,
                                    rules_canon, sizeof(rules_canon) - 1u,
                                    srv->started_utc_ms, &srv->rule_epoch) != RAIL_OK) {
            err = RAIL_ERR_CRYPTO;
            goto err_rev;
        }
        rail_flight_init(&srv->flight_ring, srv->rule_epoch.prefix64);
    }

    rail_store_bind_audit_key(srv->cfg.store, srv->cfg.kek_ring);

    atomic_store_explicit(&srv->next_booking_id, srv->cfg.store->booking_floor, memory_order_relaxed);
    atomic_store_explicit(&srv->next_tap_id, 5001u, memory_order_relaxed);
    atomic_store_explicit(&srv->next_action_id, 7001u, memory_order_relaxed);
    atomic_store_explicit(&srv->next_disrupt_ver, 1u, memory_order_relaxed);

    atomic_store_explicit(&srv->feed_health.state, (uint32_t)RAIL_FEED_LIVE, memory_order_release);
    atomic_store_explicit(&srv->feed_health.last_fresh_utc_ms, srv->started_utc_ms, memory_order_release);
    atomic_store_explicit(&srv->feed_health.fault_reported_utc_ms, 0u, memory_order_release);
    atomic_store_explicit(&srv->feed_health.stale_threshold_ms, UINT64_C(120000), memory_order_release);

    if (srv->cfg.enable_tls) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) {
            err = RAIL_ERR_CRYPTO;
            goto err_rev;
        }
        if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_early_data(ctx, 0u) != 1) {
            SSL_CTX_free(ctx);
            err = RAIL_ERR_CRYPTO;
            goto err_rev;
        }
        (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
        (void)SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
        if (SSL_CTX_use_certificate_file(ctx, srv->cfg.tls_cert_pem, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, srv->cfg.tls_key_pem, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            SSL_CTX_free(ctx);
            err = RAIL_ERR_CRYPTO;
            goto err_rev;
        }
        srv->tls_ctx = ctx;
    }

    srv->feed_cache = (rail_web_feed_cache_t *)rail_aligned_calloc(64u, sizeof(*srv->feed_cache));
    if (!srv->feed_cache) {
        err = RAIL_ERR_NOMEM;
        goto err_tls;
    }
    err = rail_mutex_init(&srv->feed_cache->mu);
    if (err != RAIL_OK) {
        rail_aligned_free(srv->feed_cache);
        srv->feed_cache = NULL;
        goto err_tls;
    }
    err = rail_ui_static_cache_init(&srv->ui_cache);
    if (err != RAIL_OK) {
        rail_mutex_destroy(&srv->feed_cache->mu);
        rail_aligned_free(srv->feed_cache);
        srv->feed_cache = NULL;
        goto err_tls;
    }

    {
        rail_money_t deb = 0, cred = 0;
        uint64_t     jcnt = 0u;
        bool         lbal = (rail_store_ledger_verify_invariant(srv->cfg.store, &deb, &cred, &jcnt) == RAIL_OK);
        atomic_store_explicit(&srv->ledger_balanced_cache, lbal ? 1u : 0u, memory_order_release);
        atomic_store_explicit(&srv->ledger_journals_cache, jcnt, memory_order_release);
    }

    if (srv->cfg.dev_mode) {
        rail_store_op_seed_info_t seeds[8];
        size_t                    scnt = 0u;
        if (rail_store_op_seed_defaults(srv->cfg.store, srv->cfg.kek_ring, 10000u,
                                        seeds, 8u, &scnt) == RAIL_OK) {
            srv->demo_seed_count = scnt;
            memcpy(srv->demo_seeds, seeds, scnt * sizeof(seeds[0]));
        }
        rail_secure_zero(seeds, sizeof(seeds));
    }

    srv->initialized = true;
    return RAIL_OK;

err_tls:
    if (srv->tls_ctx) {
        SSL_CTX_free((SSL_CTX *)srv->tls_ctx);
        srv->tls_ctx = NULL;
    }
err_rev:
    rail_secure_zero(srv->cycle_hmac_key, sizeof(srv->cycle_hmac_key));
    rail_secure_zero(srv->mobile_jwt_key, sizeof(srv->mobile_jwt_key));
    rail_secure_zero(srv->google_wallet_key, sizeof(srv->google_wallet_key));
    rail_secure_zero(srv->apple_wallet_key, sizeof(srv->apple_wallet_key));
    rail_secure_zero(srv->email_hmac_key, sizeof(srv->email_hmac_key));
    rail_secure_zero(srv->enterprise_hmac_key, sizeof(srv->enterprise_hmac_key));
    rail_gov_3fa_replay_destroy(&srv->gov_3fa_replay);
    rail_op_revocation_destroy(&srv->op_revocations);
    rail_mutex_destroy(&srv->darwin_rcu.writer);
    if (srv->seat_slots) {
        rail_aligned_free(srv->seat_slots);
        srv->seat_slots = NULL;
    }
err_stripes:
    for (uint32_t s = 0u; s < RAIL_WEB_INV_STRIPES; ++s) {
        rail_mutex_destroy(&srv->seat_stripes[s].mu);
    }
    return err;
}

RAIL_DEF rail_err_t rail_web_server_start(rail_web_server_t *srv)
{
    uint32_t   nw;
    size_t     w_arr_sz, arena_sz, rx_sz, tx_sz, per_w, total_sz, alloc_sz;
    uint8_t   *slab = NULL;
    uint8_t   *aligned_base;
    uint8_t   *p;
    rail_err_t err;
    bool       use_reuseport = false;

    if (!srv || !srv->initialized) return RAIL_ERR_INVALID;
    if (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) return RAIL_OK;

    rail_http_ignore_sigpipe_once();
    err = rail_mesh_net_init();
    if (err != RAIL_OK) return err;
    srv->net_inited = true;

    nw       = srv->cfg.num_workers;
    arena_sz = srv->cfg.arena_bytes;
    rx_sz    = RAIL_WEB_MAX_BODY_BATCH + 16384u;
    tx_sz    = (srv->cfg.arena_bytes >= RAIL_WEB_MIN_TX_BYTES)
                   ? srv->cfg.arena_bytes : RAIL_WEB_MIN_TX_BYTES;

    if (!rail_align_up_size(arena_sz, 64u, &arena_sz) ||
        !rail_align_up_size(rx_sz, 64u, &rx_sz) ||
        !rail_align_up_size(tx_sz, 64u, &tx_sz) ||
        !rail_mul_size((size_t)nw, sizeof(rail_web_worker_t), &w_arr_sz) ||
        !rail_align_up_size(w_arr_sz, 64u, &w_arr_sz) ||
        !rail_add_size(arena_sz, rx_sz, &per_w) ||
        !rail_add_size(per_w, tx_sz, &per_w) ||
        !rail_mul_size((size_t)nw, per_w, &total_sz) ||
        !rail_add_size(w_arr_sz, total_sz, &total_sz) ||
        !rail_add_size(total_sz, 63u, &alloc_sz)) {
        err = RAIL_ERR_OVERFLOW;
        goto err_net;
    }

    slab = (uint8_t *)calloc(1u, alloc_sz);
    if (!slab) { err = RAIL_ERR_NOMEM; goto err_net; }

    aligned_base      = (uint8_t *)(((uintptr_t)slab + (uintptr_t)63u) & ~(uintptr_t)63u);
    srv->slab_mem     = slab;
    srv->slab_bytes   = alloc_sz;
    srv->workers      = (rail_web_worker_t *)(void *)aligned_base;
    srv->worker_count = nw;

    p = aligned_base + w_arr_sz;
    for (uint32_t i = 0u; i < nw; ++i) {
        rail_web_worker_t *w = &srv->workers[i];
        w->srv        = srv;
        w->worker_idx = i;
        w->listen_fd  = (intptr_t)(-1);
        atomic_init(&w->q_head, 0u);
        atomic_init(&w->q_tail, 0u);
        w->arena_mem  = p; p += arena_sz; w->arena_cap = arena_sz;
        w->rx_buf     = p; p += rx_sz;    w->rx_cap    = rx_sz;
        w->tx_buf     = p; p += tx_sz;    w->tx_cap    = tx_sz;
    }
    /* Initialise every listener to -1 before any fallible handle creation.
     * Descriptor zero belongs to the caller until a bind actually returns it. */
    for (uint32_t i = 0u; i < nw; ++i) {
        rail_web_worker_t *w = &srv->workers[i];
        w->wake_handle = rail_http_wake_create();
        if (!w->wake_handle) { err = RAIL_ERR_IO; goto err_close; }
    }

    if (rail_http_can_reuseport() && srv->cfg.http_port != 0u) {
        use_reuseport = true;
    }

    if (use_reuseport) {
        for (uint32_t i = 0u; i < nw; ++i) {
            uint16_t bp = 0u;
            intptr_t ls = rail_http_sock_bind_listener(srv->cfg.bind_host, srv->cfg.http_port, true, &bp);
            if (ls < 0) { err = RAIL_ERR_IO; goto err_close; }
            srv->workers[i].listen_fd = ls;
            if (i == 0u) srv->bound_port = bp;
        }
    } else {
        uint16_t bp = 0u;
        intptr_t ls = rail_http_sock_bind_listener(srv->cfg.bind_host, srv->cfg.http_port, false, &bp);
        if (ls < 0) { err = RAIL_ERR_IO; goto err_close; }
        srv->listen_fd  = ls;
        srv->bound_port = bp;
    }

    atomic_store_explicit(&srv->draining, 0u, memory_order_release);
    atomic_store_explicit(&srv->running, 1u, memory_order_release);

    for (uint32_t i = 0u; i < nw; ++i) {
        err = rail_thread_create(&srv->workers[i].thread, rail_web__worker_main, &srv->workers[i]);
        if (err != RAIL_OK) { goto err_stop; }
        srv->workers[i].started = true;
    }
    if (!use_reuseport) {
        err = rail_thread_create(&srv->accept_thread, rail_web__accept_main, srv);
        if (err != RAIL_OK) { goto err_stop; }
        srv->accept_started = true;
    }
    return RAIL_OK;

err_stop:
    rail_web_server_stop(srv);
    return err;

err_close:
    for (uint32_t i = 0u; i < nw; ++i) {
        if (srv->workers[i].listen_fd >= 0) {
            rail_http_sock_close(srv->workers[i].listen_fd);
            srv->workers[i].listen_fd = (intptr_t)(-1);
        }
        if (srv->workers[i].wake_handle) {
            rail_http_wake_destroy(srv->workers[i].wake_handle);
            srv->workers[i].wake_handle = NULL;
        }
    }
    if (srv->listen_fd >= 0) {
        rail_http_sock_close(srv->listen_fd);
        srv->listen_fd = (intptr_t)(-1);
    }
    free(srv->slab_mem);
    srv->slab_mem = NULL;
    srv->slab_bytes = 0u;
    srv->workers  = NULL;
err_net:
    if (srv->net_inited) { rail_mesh_net_cleanup(); srv->net_inited = false; }
    return err;
}

RAIL_DEF void rail_web_server_stop(rail_web_server_t *srv)
{
    if (!srv) return;
    atomic_store_explicit(&srv->draining, 1u, memory_order_release);
    for (uint32_t i = 0u; i < 50u; ++i) {
        if (atomic_load_explicit(&srv->inflight_reqs, memory_order_acquire) == 0u) break;
        rail_sleep_ms(10u);
    }
    atomic_store_explicit(&srv->running, 0u, memory_order_release);
    if (srv->workers) {
        for (uint32_t i = 0u; i < srv->worker_count; ++i) {
            rail_http_wake_signal(srv->workers[i].wake_handle);
        }
    }

    if (srv->accept_started) {
        (void)rail_thread_join(&srv->accept_thread);
        srv->accept_started = false;
    }
    if (srv->workers) {
        for (uint32_t i = 0u; i < srv->worker_count; ++i) {
            if (srv->workers[i].started) {
                (void)rail_thread_join(&srv->workers[i].thread);
                srv->workers[i].started = false;
            }
            /* Only drain after both producer and consumer have joined. An
             * accept already in progress can publish after the worker exits. */
            intptr_t pending;
            char ip[48];
            while (rail_web__queue_pop(&srv->workers[i], &pending, ip))
                rail_http_sock_close(pending);
            if (srv->workers[i].listen_fd >= 0) {
                rail_http_sock_close(srv->workers[i].listen_fd);
                srv->workers[i].listen_fd = (intptr_t)(-1);
            }
            if (srv->workers[i].wake_handle) {
                rail_http_wake_destroy(srv->workers[i].wake_handle);
                srv->workers[i].wake_handle = NULL;
            }
        }
    }
    if (srv->listen_fd >= 0) {
        rail_http_sock_close(srv->listen_fd);
        srv->listen_fd = (intptr_t)(-1);
    }
    if (srv->slab_mem) {
        free(srv->slab_mem);
        srv->slab_mem   = NULL;
        srv->slab_bytes = 0u;
        srv->workers    = NULL;
    }
    if (srv->net_inited) {
        rail_mesh_net_cleanup();
        srv->net_inited = false;
    }
}

RAIL_DEF void rail_web_server_destroy(rail_web_server_t *srv)
{
    if (!srv) return;
    rail_web_server_stop(srv);
    rail_ui_static_cache_destroy(&srv->ui_cache);
    if (srv->tls_ctx) {
        SSL_CTX_free((SSL_CTX *)srv->tls_ctx);
        srv->tls_ctx = NULL;
    }
    if (srv->initialized) {
        rail_gov_3fa_replay_destroy(&srv->gov_3fa_replay);
        rail_op_revocation_destroy(&srv->op_revocations);
        rail_mutex_destroy(&srv->darwin_rcu.writer);
        rail_mutex_destroy(&srv->feed_cache->mu);
        rail_aligned_free(srv->feed_cache);
        srv->feed_cache = NULL;
        if (srv->seat_slots) {
            rail_aligned_free(srv->seat_slots);
            srv->seat_slots = NULL;
        }
        for (uint32_t s = 0u; s < RAIL_WEB_INV_STRIPES; ++s) {
            rail_mutex_destroy(&srv->seat_stripes[s].mu);
        }
    }
    rail_secure_zero(srv->mobile_jwt_key, sizeof(srv->mobile_jwt_key));
    rail_secure_zero(srv->google_wallet_key, sizeof(srv->google_wallet_key));
    rail_secure_zero(srv->apple_wallet_key, sizeof(srv->apple_wallet_key));
    rail_secure_zero(srv->email_hmac_key, sizeof(srv->email_hmac_key));
    rail_secure_zero(srv->enterprise_hmac_key, sizeof(srv->enterprise_hmac_key));
    rail_secure_zero(srv->cycle_hmac_key, sizeof(srv->cycle_hmac_key));
    rail_secure_zero(srv->demo_seeds, sizeof(srv->demo_seeds));
    srv->initialized = false;
}

#undef RAIL_API__QUEUE_CAP
#undef RAIL_API__QUEUE_MASK

#endif /* RAIL_API_IMPL_DONE */
#endif /* RAIL_API_IMPLEMENTATION */
