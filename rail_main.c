/*
 * rail_main.c - Pure ISO C11 Unity Build Entrypoint & Multi-Role Server Runner
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Sub-50ms Contactless Transit Platform (1 Billion Transactions/Day Architecture).
 *
 * v2 Modular Repository Layout (16 Core C Files + Optional 17th rail_3d_journey.h):
 *   - Core production build (15 C files, -DRAIL_NO_3D -DRAIL_NO_TESTS):
 *       14 core STB headers (L0..L5d) + rail_main.c
 *   - Full core + verification build (16 C files, -DRAIL_NO_3D):
 *       + rail_test_bench.h (--test, --bench, --stampede)
 *   - Full build with 3D WebGPU/WebGL2 viewer (17 C files, default):
 *       + rail_3d_journey.h + rail_test_bench.h (includes viewer checks)
 *
 * Acyclic DAG order:
 *   L0  rail_core.h
 *   L1  rail_uk_data.h
 *   L2  rail_compliance.h, rail_mesh.h
 *   L3  rail_storage_pgwire.h -> rail_storage_sqlite.h -> rail_rolling_stock.h
 *   L4  rail_pci_vault.h -> rail_payments.h, rail_contactless.h
 *   L5  rail_http.h, rail_wallet.h, rail_ui_ssr.h -> [opt rail_3d_journey.h] -> rail_api.h
 *   Dev [opt rail_test_bench.h]
 *
 * Guiding Stars: Carmack (unity build, zero hot-path malloc, cycle+ns profiling) ·
 *                Torvalds (clean goto teardown, flat control flow, zero globals) ·
 *                Sweeney (always-on invariants, checked int64 money, zero UB) ·
 *                Barrett (STB single-header unity discipline).
 */

/*
 * When -DRAIL_NO_TESTS and -DRAIL_DEF=static are combined for production stripped builds,
 * annotate library RAIL_DEF functions with __attribute__((unused)) so GCC/Clang dead-code
 * eliminates uncalled test-only library APIs at -O3 with zero -Wunused-function warnings,
 * while keeping strict -Werror=unused-function active on all of rail_main.c itself.
 */
#if defined(RAIL_NO_TESTS) && defined(RAIL_DEF) && (defined(__GNUC__) || defined(__clang__))
  #define RAIL_MAIN__IS_STATIC_static 1
  #define RAIL_MAIN__CAT2(a, b) a##b
  #define RAIL_MAIN__CAT(a, b)  RAIL_MAIN__CAT2(a, b)
  #if RAIL_MAIN__CAT(RAIL_MAIN__IS_STATIC_, RAIL_DEF) == 1
    #undef RAIL_DEF
    #define RAIL_DEF static __attribute__((unused))
  #endif
  #undef RAIL_MAIN__IS_STATIC_static
  #undef RAIL_MAIN__CAT2
  #undef RAIL_MAIN__CAT
#endif

#define RAIL_CORE_IMPLEMENTATION
#define RAIL_UK_DATA_IMPLEMENTATION
#define RAIL_COMPLIANCE_IMPLEMENTATION
#define RAIL_MESH_IMPLEMENTATION
#define RAIL_STORAGE_PGWIRE_IMPLEMENTATION
#define RAIL_STORAGE_SQLITE_IMPLEMENTATION
#define RAIL_ROLLING_STOCK_IMPLEMENTATION
#define RAIL_PCI_VAULT_IMPLEMENTATION
#define RAIL_PAYMENTS_IMPLEMENTATION
#define RAIL_CONTACTLESS_IMPLEMENTATION
#define RAIL_HTTP_IMPLEMENTATION
#define RAIL_WALLET_IMPLEMENTATION
#define RAIL_UI_SSR_IMPLEMENTATION

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"
#include "rail_mesh.h"
#include "rail_storage_pgwire.h"
#include "rail_storage_sqlite.h"
#include "rail_rolling_stock.h"
#include "rail_pci_vault.h"
#include "rail_payments.h"
#include "rail_contactless.h"
#include "rail_http.h"
#include "rail_wallet.h"
#include "rail_ui_ssr.h"

#ifndef RAIL_NO_3D
  #define RAIL_3D_JOURNEY_IMPLEMENTATION
  #include "rail_3d_journey.h"
#endif

#define RAIL_API_IMPLEMENTATION
#include "rail_api.h"

#ifndef RAIL_NO_TESTS
  #define RAIL_TEST_BENCH_IMPLEMENTATION
  #include "rail_test_bench.h"
#endif
/* ========================================================================= */
/* 1. PLATFORM SIGNAL HANDLING (STRICTLY AFTER STB HEADERS)                  */
/* ========================================================================= */

static _Atomic(int) g_rail_stop_requested = 0;
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,
               "g_rail_stop_requested must be lock-free for async-signal safety");

#if defined(_WIN32)
static BOOL WINAPI rail_main__ctrl_handler(DWORD ctrl_type)
{
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        atomic_store_explicit(&g_rail_stop_requested, 1, memory_order_release);
        return TRUE;
    }
    return FALSE;
}

static void rail_main__install_signal_handlers(void)
{
    atomic_store_explicit(&g_rail_stop_requested, 0, memory_order_release);
    (void)SetConsoleCtrlHandler(rail_main__ctrl_handler, TRUE);
}

static void rail_main__uninstall_signal_handlers(void)
{
    (void)SetConsoleCtrlHandler(rail_main__ctrl_handler, FALSE);
}
#else
static void rail_main__posix_sig_handler(int sig)
{
    (void)sig;
    atomic_store_explicit(&g_rail_stop_requested, 1, memory_order_release);
}

static void rail_main__install_signal_handlers(void)
{
    struct sigaction sa;
    atomic_store_explicit(&g_rail_stop_requested, 0, memory_order_release);
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = rail_main__posix_sig_handler;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);
}

static void rail_main__uninstall_signal_handlers(void)
{
    (void)signal(SIGINT, SIG_DFL);
    (void)signal(SIGTERM, SIG_DFL);
}
#endif

/* ========================================================================= */
/* 2. CLI CONFIGURATION, BOUNDED PARSERS & UNIFIED ENGINE CONTEXT            */
/* ========================================================================= */

typedef enum rail_cli_mode {
    RAIL_CLI_SERVE = 0,
    RAIL_CLI_HELP,
    RAIL_CLI_TEST,
    RAIL_CLI_BENCH,
    RAIL_CLI_STAMPEDE
} rail_cli_mode_t;

typedef struct rail_peer_spec {
    rail_mesh_role_t role;
    uint32_t         node_id;
    uint8_t          az_id;
    bool             typed;
    char             host[RAIL_MESH_HOST_MAX];
    uint16_t         port;
} rail_peer_spec_t;

typedef struct rail_cli_cfg {
    rail_cli_mode_t  mode;
    rail_mesh_role_t role;
    char             bind_ip[64];
    uint16_t         http_port;
    uint16_t         rpc_port;
    uint32_t         node_id;
    bool             node_id_explicit;
    uint8_t          az_id;
    uint32_t         workers;
    uint32_t         inv_ways;
    uint32_t         duration_ms;
    uint64_t         stampede_pax;
    bool             uk_8dc;
    bool             dev_mode;
    bool             db_explicit;
    bool             pki_dir_explicit;
    bool             stations_csv_explicit;
    char             db_path[256];
    char             pki_dir[256];
    char             stations_csv[256];
    char             cluster_secret[65];
    uint32_t         peer_count;
    rail_peer_spec_t peers[16];
} rail_cli_cfg_t;

/*
 * Single 64B-aligned cold-allocated runtime container holding all layer engines
 * so stack frames stay tiny (<16 KiB) on both Windows (1 MiB stack) and Linux.
 */
typedef struct rail_app_ctx {
    rail_comp_kek_ring_t kek_ring;
    rail_store_t         store;
    rail_pay_vault_t     vault;
    rail_pay_engine_t    payments;
    rail_cl_engine_t     contactless;
    rail_mesh_pki_t      pki;
    rail_mesh_cluster_t  cluster;
    rail_mesh_pool_t     mesh_pool;
    rail_mesh_server_t   mesh_srv;
    rail_web_server_t    web_srv;
    rail_uk_ext_dir_t   *ext_stations;
    rail_web_fare_row_t *fare_rows;
    rail_web_fare_book_t fare_book;
    bool                 kek_inited;
    bool                 store_inited;
    bool                 vault_inited;
    bool                 pay_inited;
    bool                 cl_inited;
    bool                 pki_inited;
    bool                 cluster_inited;
    bool                 pool_inited;
    bool                 mesh_srv_started;
    bool                 web_inited;
    bool                 web_started;
} rail_app_ctx_t;

/**
 * rail_main__copy_cstr - Safe bounded NUL-terminated string copy (zero strcpy/strcat).
 * Preconditions: @dst non-NULL when @cap > 0.
 */
static void rail_main__copy_cstr(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

/**
 * rail_main__copy_cstr_checked - Bounded copy rejecting silent truncation for CLI flags.
 * Returns: true iff @src fits strictly within @cap including trailing NUL.
 */
static bool rail_main__copy_cstr_checked(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || !src || cap == 0u) return false;
    n = strlen(src);
    if (n >= cap) return false;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
    return true;
}

/**
 * rail_main__parse_u32 - Strict overflow-checked unsigned decimal parser (zero atoi).
 * Preconditions: @s and @out non-NULL; rejects empty strings, signs, or trailing junk.
 * Returns: true iff the entire string parses cleanly into uint32_t.
 */
static bool rail_main__parse_u32(const char *s, uint32_t *out)
{
    uint64_t acc = 0u;
    if (!s || !out || s[0] == '\0') return false;
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        acc = acc * 10u + (uint64_t)(s[i] - '0');
        if (acc > UINT32_MAX) return false;
    }
    *out = (uint32_t)acc;
    return true;
}

/**
 * rail_main__parse_u16 - Strict range-checked uint16_t parser.
 */
static bool rail_main__parse_u16(const char *s, uint16_t *out)
{
    uint32_t v = 0u;
    if (!out || !rail_main__parse_u32(s, &v) || v > 65535u) return false;
    *out = (uint16_t)v;
    return true;
}

/**
 * rail_main__parse_role - Parse cluster|edge|shard|payment role token strictly.
 */
static bool rail_main__parse_role(const char *s, size_t len, rail_mesh_role_t *out)
{
    if (!s || !out || len == 0u) return false;
    if (len == 7u && memcmp(s, "cluster", 7u) == 0)      { *out = RAIL_ROLE_CLUSTER; return true; }
    if (len == 4u && memcmp(s, "edge", 4u) == 0)         { *out = RAIL_ROLE_EDGE;    return true; }
    if (len == 5u && memcmp(s, "shard", 5u) == 0)        { *out = RAIL_ROLE_SHARD;   return true; }
    if (len == 7u && memcmp(s, "payment", 7u) == 0)      { *out = RAIL_ROLE_PAYMENT; return true; }
    return false;
}

/**
 * rail_main__parse_peers - Parse comma-separated typed OR legacy peer specifications.
 * Purpose/WHY: Supports both production 8-container typed specs
 *   `role:node_id:az:host:port` (e.g. `shard:101:0:rail-dc3-man:9401`) AND
 *   legacy `host:port` specs without silent truncation or syntax ambiguity.
 * Preconditions: @cfg and @spec non-NULL.
 * Returns: true if at least one valid peer was parsed without syntax error.
 */
static bool rail_main__parse_peers(rail_cli_cfg_t *cfg, const char *spec)
{
    const char *p = spec;
    if (!cfg || !spec || spec[0] == '\0') return false;
    while (*p != '\0') {
        const char      *comma = strchr(p, ',');
        size_t           item_len = comma ? (size_t)(comma - p) : strlen(p);
        size_t           col_pos[5];
        size_t           col_cnt = 0u;
        rail_peer_spec_t ps;
        char             port_buf[12];
        uint16_t         port_val = 0u;

        if (item_len == 0u || cfg->peer_count >= RAIL_COUNT_OF(cfg->peers)) return false;
        memset(&ps, 0, sizeof(ps));
        for (size_t i = 0u; i < item_len; ++i) {
            if (p[i] == ':') {
                if (col_cnt >= 5u) return false;
                col_pos[col_cnt++] = i;
            }
        }

        if (col_cnt == 1u) {
            /* Legacy host:port */
            size_t host_len = col_pos[0];
            size_t port_len = item_len - col_pos[0] - 1u;
            if (host_len == 0u || host_len >= RAIL_MESH_HOST_MAX ||
                port_len == 0u || port_len >= sizeof(port_buf)) {
                return false;
            }
            memcpy(port_buf, p + col_pos[0] + 1u, port_len);
            port_buf[port_len] = '\0';
            if (!rail_main__parse_u16(port_buf, &port_val) || port_val == 0u) return false;
            memcpy(ps.host, p, host_len);
            ps.host[host_len] = '\0';
            ps.port  = port_val;
            ps.typed = false;
        } else if (col_cnt == 4u) {
            /* Typed role:node_id:az:host:port */
            size_t   role_len = col_pos[0];
            size_t   nid_len  = col_pos[1] - col_pos[0] - 1u;
            size_t   az_len   = col_pos[2] - col_pos[1] - 1u;
            size_t   host_len = col_pos[3] - col_pos[2] - 1u;
            size_t   port_len = item_len - col_pos[3] - 1u;
            char     nid_buf[16], az_buf[8];
            uint32_t nid_val = 0u, az_val = 0u;

            if (role_len == 0u || nid_len == 0u || nid_len >= sizeof(nid_buf) ||
                az_len == 0u || az_len >= sizeof(az_buf) ||
                host_len == 0u || host_len >= RAIL_MESH_HOST_MAX ||
                port_len == 0u || port_len >= sizeof(port_buf)) {
                return false;
            }
            if (!rail_main__parse_role(p, role_len, &ps.role)) return false;
            memcpy(nid_buf, p + col_pos[0] + 1u, nid_len);
            nid_buf[nid_len] = '\0';
            memcpy(az_buf, p + col_pos[1] + 1u, az_len);
            az_buf[az_len] = '\0';
            memcpy(port_buf, p + col_pos[3] + 1u, port_len);
            port_buf[port_len] = '\0';

            if (!rail_main__parse_u32(nid_buf, &nid_val) || nid_val == 0u ||
                !rail_main__parse_u32(az_buf, &az_val) || az_val > 7u ||
                !rail_main__parse_u16(port_buf, &port_val) || port_val == 0u) {
                return false;
            }
            ps.node_id = nid_val;
            ps.az_id   = (uint8_t)az_val;
            ps.port    = port_val;
            ps.typed   = true;
            memcpy(ps.host, p + col_pos[2] + 1u, host_len);
            ps.host[host_len] = '\0';
        } else {
            return false;
        }

        cfg->peers[cfg->peer_count++] = ps;
        if (!comma) break;
        if (comma[1] == '\0') return false; /* Reject an empty final peer too. */
        p = comma + 1;
    }
    return cfg->peer_count > 0u;
}

/**
 * rail_main__print_usage - Print concise CLI help banner covering all roles and flags.
 */
static void rail_main__print_usage(const char *prog)
{
    printf(
        "UK/European Rail Booking, Settlement & Contactless Transit Platform (Pure C11)\n"
        "Usage: %s [OPTIONS]\n\n"
        "Modes:\n"
        "  --help                 Show this help banner and exit\n"
        "  --test                 Run full 9-suite end-to-end platform verification suite\n"
        "  --bench                Run calibrated rdtscp cycle+ns profiler & 1B tx/day projection\n"
        "  --stampede[=N]         Run 8-UK-DC deterministic morning-rush stampede (default 10,000,000 pax)\n"
        "  --role=ROLE            Server role: cluster (default) | edge | shard | payment\n\n"
        "Server Options:\n"
        "  --bind=IP              Bind address for HTTP & mTLS RPC (default: 127.0.0.1)\n"
        "  --port=PORT            HTTP/1.1 listener port for cluster|edge (default: 8080)\n"
        "  --rpc-port=PORT        mTLS 1.3 RPC port for cluster|shard|payment (default: 9400)\n"
        "  --node-id=U32          Cluster node ID (default: 1 edge, 101 shard, 201 payment)\n"
        "  --az=0..7              UK Datacenter AZ index 0=LON-E..7=NCL (default: 0)\n"
        "  --db=PATH              SQLite3 WAL path (default: :memory: in --dev, else rail.db)\n"
        "  --pki-dir=DIR          Shared mTLS 1.3 CA/leaf PEM directory (RAIL_PKI_AUTO_DIR)\n"
        "  --stations-csv=PATH    Optional DfT NaPTAN RailReferences.csv / WGS84 stations CSV\n"
        "  --uk-8dc               Seed 8 UK DCs (skipped when explicit --peers= is supplied)\n"
        "  --peers=SPEC[,...]     Typed role:node_id:az:host:port OR legacy host:port peers\n"
        "  --workers=1..64        HTTP worker thread count (default: 4)\n"
        "  --inv-ways=1..32       Train inventory ways per stripe (default: 8 => 512 trains; 32 => 2,048)\n"
        "  --dev                  Dev mode: deterministic dev PKI, seeded demo accounts & TOTP\n"
        "  --duration-ms=MS       Optional monotonic runtime limit in ms before graceful drain\n\n"
        "Examples:\n"
        "  %s --test\n"
        "  %s --bench\n"
        "  %s --role=cluster --port=8080 --rpc-port=9400 --uk-8dc --dev\n"
        "  %s --role=shard --bind=0.0.0.0 --rpc-port=9401 --node-id=101 --az=2 --db=shard.db --dev\n"
        "  %s --role=payment --bind=0.0.0.0 --rpc-port=9450 --node-id=201 --az=6 --dev\n"
        "  %s --role=edge --bind=0.0.0.0 --port=8080 --peers=shard:101:2:rail-dc3-man:9401,payment:201:6:rail-dc7-lds:9450 --dev\n",
        prog, prog, prog, prog, prog, prog, prog);
}

/**
 * rail_main__parse_cli - Parse command-line arguments strictly into @cfg.
 * Preconditions: @cfg non-NULL.
 * Only --dev enables the demo seed. Production secrets are read and
 * validated later in rail_main__run_server, after argument parsing.
 * Returns: RAIL_OK on valid arguments, RAIL_ERR_INVALID on unknown/malformed flag.
 */
static RAIL_NODISCARD rail_err_t rail_main__parse_cli(int argc, char **argv, rail_cli_cfg_t *cfg)
{
    if (!cfg) return RAIL_ERR_INVALID;
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode      = RAIL_CLI_SERVE;
    cfg->role      = RAIL_ROLE_CLUSTER;
    cfg->http_port = 8080u;
    cfg->rpc_port  = 9400u;
    cfg->node_id   = 101u;
    cfg->az_id     = 0u;
    cfg->workers      = RAIL_WEB_DEFAULT_WORKERS;
    cfg->inv_ways     = RAIL_WEB_INV_WAYS_DEFAULT;
    cfg->stampede_pax = UINT64_C(10000000);
    rail_main__copy_cstr(cfg->bind_ip, sizeof(cfg->bind_ip), "127.0.0.1");
    rail_main__copy_cstr(cfg->db_path, sizeof(cfg->db_path), "rail.db");

    for (int i = 1; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            cfg->mode = RAIL_CLI_HELP;
        } else if (strcmp(a, "--test") == 0) {
            cfg->mode = RAIL_CLI_TEST;
        } else if (strcmp(a, "--bench") == 0) {
            cfg->mode = RAIL_CLI_BENCH;
        } else if (strcmp(a, "--stampede") == 0) {
            cfg->mode         = RAIL_CLI_STAMPEDE;
            cfg->stampede_pax = UINT64_C(10000000);
        } else if (strncmp(a, "--stampede=", 11u) == 0) {
            uint32_t n = 0u;
            if (!rail_main__parse_u32(a + 11, &n) || n < 1000u) return RAIL_ERR_INVALID;
            cfg->mode         = RAIL_CLI_STAMPEDE;
            cfg->stampede_pax = (uint64_t)n;
        } else if (strcmp(a, "--uk-8dc") == 0) {
            cfg->uk_8dc = true;
        } else if (strcmp(a, "--dev") == 0) {
            cfg->dev_mode = true;
        } else if (strncmp(a, "--role=", 7u) == 0) {
            const char *r = a + 7;
            if (!rail_main__parse_role(r, strlen(r), &cfg->role)) {
                fprintf(stderr, "Invalid --role: %s\n", r);
                return RAIL_ERR_INVALID;
            }
        } else if (strncmp(a, "--bind=", 7u) == 0) {
            if (a[7] == '\0' || !rail_main__copy_cstr_checked(cfg->bind_ip, sizeof(cfg->bind_ip), a + 7)) {
                return RAIL_ERR_INVALID;
            }
        } else if (strncmp(a, "--port=", 7u) == 0) {
            if (!rail_main__parse_u16(a + 7, &cfg->http_port)) return RAIL_ERR_INVALID;
        } else if (strncmp(a, "--rpc-port=", 11u) == 0) {
            if (!rail_main__parse_u16(a + 11, &cfg->rpc_port)) return RAIL_ERR_INVALID;
        } else if (strncmp(a, "--node-id=", 10u) == 0) {
            if (!rail_main__parse_u32(a + 10, &cfg->node_id) || cfg->node_id == 0u) {
                return RAIL_ERR_INVALID;
            }
            cfg->node_id_explicit = true;
        } else if (strncmp(a, "--az=", 5u) == 0) {
            uint32_t az = 0u;
            if (!rail_main__parse_u32(a + 5, &az) || az > 7u) return RAIL_ERR_INVALID;
            cfg->az_id = (uint8_t)az;
        } else if (strncmp(a, "--workers=", 10u) == 0) {
            uint32_t w = 0u;
            if (!rail_main__parse_u32(a + 10, &w) || w == 0u || w > RAIL_WEB_MAX_WORKERS) {
                return RAIL_ERR_INVALID;
            }
            cfg->workers = w;
        } else if (strncmp(a, "--inv-ways=", 11u) == 0) {
            uint32_t iw = 0u;
            if (!rail_main__parse_u32(a + 11, &iw) || iw == 0u || iw > RAIL_WEB_INV_WAYS_MAX) {
                return RAIL_ERR_INVALID;
            }
            cfg->inv_ways = iw;
        } else if (strncmp(a, "--duration-ms=", 14u) == 0) {
            if (!rail_main__parse_u32(a + 14, &cfg->duration_ms)) return RAIL_ERR_INVALID;
        } else if (strncmp(a, "--db=", 5u) == 0) {
            if (a[5] == '\0' || !rail_main__copy_cstr_checked(cfg->db_path, sizeof(cfg->db_path), a + 5)) {
                return RAIL_ERR_INVALID;
            }
            cfg->db_explicit = true;
        } else if (strncmp(a, "--pki-dir=", 10u) == 0) {
            if (a[10] == '\0' || !rail_main__copy_cstr_checked(cfg->pki_dir, sizeof(cfg->pki_dir), a + 10)) {
                return RAIL_ERR_INVALID;
            }
            cfg->pki_dir_explicit = true;
        } else if (strncmp(a, "--stations-csv=", 15u) == 0) {
            if (a[15] == '\0' || !rail_main__copy_cstr_checked(cfg->stations_csv, sizeof(cfg->stations_csv), a + 15)) {
                return RAIL_ERR_INVALID;
            }
            cfg->stations_csv_explicit = true;
        } else if (strncmp(a, "--peers=", 8u) == 0) {
            if (!rail_main__parse_peers(cfg, a + 8)) return RAIL_ERR_INVALID;
        } else {
            fprintf(stderr, "Unknown option: %s (try --help)\n", a);
            return RAIL_ERR_INVALID;
        }
    }

    if (!cfg->node_id_explicit) {
        if (cfg->role == RAIL_ROLE_EDGE || (cfg->role == RAIL_ROLE_CLUSTER && cfg->uk_8dc)) {
            cfg->node_id = 1u;
        } else if (cfg->role == RAIL_ROLE_PAYMENT) {
            cfg->node_id = 201u;
        } else {
            cfg->node_id = 101u;
        }
    }

    if (cfg->dev_mode && !cfg->db_explicit) {
        rail_main__copy_cstr(cfg->db_path, sizeof(cfg->db_path), ":memory:");
    }

    if (cfg->dev_mode) {
        rail_main__copy_cstr(cfg->cluster_secret, sizeof(cfg->cluster_secret),
                             "UK-RAIL-DEV-MTLS-2026-CLUSTER-SEED");
    } else {
        /* Production mode (!dev_mode) derives cluster_secret fail-closed in rail_main__run_server()
         * from RAIL_CLUSTER_SECRET or the validated RAIL_MASTER_SECRET root seed (NEVER silent CSPRNG). */
        cfg->cluster_secret[0] = '\0';
    }
    return RAIL_OK;
}

/**
 * rail_main__derive_runtime_seed_ex - Pure TSan-safe root 32B runtime seed derivation.
 * Purpose/WHY: Eliminates silent ephemeral CSPRNG master keys in production (!dev_mode)
 *   which would permanently brick encrypted SQLite databases on restart and split cluster keys.
 * Preconditions: @out_seed non-NULL; when @!dev_mode, @master_secret must be >= 32 bytes.
 * Invariants/Security: Deterministic dev seed is allowed ONLY when @dev_mode == true;
 *   production fails closed with RAIL_ERR_AUTH if @master_secret is NULL or < 32 chars;
 *   zeroes @out_seed on any error path. Pure & thread-safe (zero getenv/setenv mutation).
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_AUTH, or RAIL_ERR_CRYPTO.
 */
static RAIL_NODISCARD rail_err_t rail_main__derive_runtime_seed_ex(
    bool dev_mode, const char *master_secret, uint8_t out_seed[32])
{
    static const uint8_t dev_seed[32] = {
        0x4B, 0x7A, 0x91, 0xC3, 0x18, 0x5E, 0xA2, 0xD7,
        0x34, 0x69, 0x8F, 0xE1, 0x20, 0x55, 0xBC, 0x09,
        0x71, 0xA8, 0xD4, 0x42, 0x6F, 0x9B, 0x13, 0xC7,
        0x88, 0x3D, 0xE5, 0x2A, 0x61, 0xF0, 0x1E, 0x94
    };
    if (!out_seed) return RAIL_ERR_INVALID;
    memset(out_seed, 0, 32u);
    if (dev_mode) {
        memcpy(out_seed, dev_seed, sizeof(dev_seed));
        return RAIL_OK;
    }
    if (!master_secret || strlen(master_secret) < 32u) {
        rail_secure_zero(out_seed, 32u);
        return RAIL_ERR_AUTH;
    }
    return rail_sha256(master_secret, strlen(master_secret), out_seed);
}

/**
 * rail_main__derive_subkey - Domain-separate a 32B subkey from @root_seed via HKDF-SHA256.
 * Purpose/WHY: Ensures KEK, gate SAM key, hotlist key, cluster PSK & mTLS secret are independent.
 * Preconditions: @root_seed, @label, and @out non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
static RAIL_NODISCARD rail_err_t rail_main__derive_subkey(const uint8_t root_seed[32],
                                                          const char *label,
                                                          uint8_t out[32])
{
    if (!root_seed || !label || !out) return RAIL_ERR_INVALID;
    return rail_hkdf_sha256(NULL, 0u, root_seed, 32u,
                            (const uint8_t *)label, strlen(label), out, 32u);
}

/* Boot-only import. Reject partial records and duplicate or unsorted pairs.
 * Only the eight-byte index entries survive startup. */
static rail_err_t rail_main__fare_book(const char *path, rail_app_ctx_t *ctx)
{
    FILE *f = fopen(path, "rb");
    char line[48];
    long bytes;
    size_t count = 0u, capacity;
    uint32_t prev = 0u;
    rail_err_t err = RAIL_ERR_INVALID;
    if (!f) return RAIL_ERR_IO;
    if (fseek(f, 0L, SEEK_END) || (bytes = ftell(f)) < 34L || bytes > 150000000L ||
        fseek(f, 0L, SEEK_SET) || !fgets(line, sizeof(line), f)) goto done;
    bool setters = !strncmp(line, "GBFARES2\t", 9u);
    if ((!setters && strncmp(line, "GBFARES1\t", 9u)) || strcspn(line, "\r\n") != 19u) goto done;
    line[19] = 0;
    if (!rail_web__date_since(line + 9, 2000u)) goto done;
    capacity = (size_t)bytes / (setters ? 17u : 14u);
    ctx->fare_rows = (rail_web_fare_row_t *)rail_aligned_calloc(64u, capacity * sizeof(*ctx->fare_rows));
    if (!ctx->fare_rows) { err = RAIL_ERR_NOMEM; goto done; }
    memcpy(ctx->fare_book.date, line + 9, 11u);
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        if (n == 0u || line[n - 1u] != '\n' || count >= capacity) goto done;
        --n;
        if (n && line[n - 1u] == '\r') --n;
        if ((n >= 16u && line[n - 3u] == '\t') != setters ||
            !rail_web__fare_line(line, n, prev, ctx->fare_rows + count)) goto done;
        prev = ctx->fare_rows[count++].pair;
    }
    if (count && !ferror(f) && feof(f)) {
        ctx->fare_book.rows = ctx->fare_rows;
        ctx->fare_book.count = count;
        fprintf(stderr, "[rail] Demo fare snapshot %s, %zu station pairs\n", ctx->fare_book.date, count);
        err = RAIL_OK;
    }
done:
    fclose(f);
    return err;
}

/**
 * rail_main__load_stations_csv - Load optional DfT NaPTAN / WGS84 CSV into 64B-aligned directory.
 * Purpose/WHY: Loads external 2,600+ UK station GPS tables while rejecting partial/truncated reads.
 * Preconditions: @path and @out_dir non-NULL; file bounded to <= 16 MiB.
 * Invariants/Ownership: Caller frees *@out_dir via rail_aligned_free() (in rail_main__ctx_destroy).
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_IO.
 */
static RAIL_NODISCARD rail_err_t rail_main__load_stations_csv(const char *path,
                                                              rail_uk_ext_dir_t **out_dir)
{
    FILE              *fp = NULL;
    long               fsize = 0;
    size_t             nread = 0u;
    char              *raw = NULL;
    rail_uk_ext_dir_t *dir = NULL;
    rail_err_t         err = RAIL_OK;

    if (!path || !out_dir) return RAIL_ERR_INVALID;
    *out_dir = NULL;

    fp = fopen(path, "rb");
    if (!fp) return RAIL_ERR_IO;
    if (fseek(fp, 0L, SEEK_END) != 0) { err = RAIL_ERR_IO; goto cleanup; }
    fsize = ftell(fp);
    if (fsize <= 0L || fsize > (16L * 1024L * 1024L)) { err = RAIL_ERR_INVALID; goto cleanup; }
    if (fseek(fp, 0L, SEEK_SET) != 0) { err = RAIL_ERR_IO; goto cleanup; }

    raw = (char *)rail_aligned_calloc(64u, (size_t)fsize + 1u);
    dir = (rail_uk_ext_dir_t *)rail_aligned_calloc(64u, sizeof(*dir));
    if (!raw || !dir) { err = RAIL_ERR_NOMEM; goto cleanup; }

    nread = fread(raw, 1u, (size_t)fsize, fp);
    if (nread != (size_t)fsize || ferror(fp)) { err = RAIL_ERR_IO; goto cleanup; }
    raw[nread] = '\0';

    err = rail_uk_load_naptan_csv(dir, raw, nread);
    if (err != RAIL_OK) goto cleanup;

    *out_dir = dir;
    dir = NULL;

cleanup:
    if (fp) (void)fclose(fp);
    rail_aligned_free(raw);
    rail_aligned_free(dir);
    return err;
}

/**
 * rail_main__ctx_destroy - Tear down all initialized engines in strict reverse dependency order.
 * Invariants: Safe on partially initialized @ctx; zeroes keys and cleans thread-local OpenSSL state.
 */
static void rail_main__ctx_destroy(rail_app_ctx_t *ctx)
{
    if (!ctx) return;
    if (ctx->cluster_inited) {
        rail_mesh_cluster_mark_self_draining(&ctx->cluster);
    }
    if (ctx->web_started) {
        rail_web_server_stop(&ctx->web_srv);
        ctx->web_started = false;
    }
    if (ctx->mesh_srv_started) {
        rail_mesh_server_drain(&ctx->mesh_srv, 2000u);
        rail_mesh_server_stop(&ctx->mesh_srv);
        ctx->mesh_srv_started = false;
    }
    if (ctx->pool_inited) {
        rail_mesh_pool_destroy(&ctx->mesh_pool);
        ctx->pool_inited = false;
    }
    if (ctx->web_inited) {
        rail_web_server_destroy(&ctx->web_srv);
        ctx->web_inited = false;
    }
    if (ctx->cluster_inited) {
        rail_mesh_cluster_destroy(&ctx->cluster);
        ctx->cluster_inited = false;
    }
    if (ctx->pki_inited) {
        rail_mesh_pki_destroy(&ctx->pki);
        ctx->pki_inited = false;
    }
    if (ctx->cl_inited) {
        rail_cl_engine_destroy(&ctx->contactless);
        ctx->cl_inited = false;
    }
    if (ctx->pay_inited) {
        rail_pay_engine_destroy(&ctx->payments);
        ctx->pay_inited = false;
    }
    if (ctx->vault_inited) {
        rail_pay_vault_destroy(&ctx->vault);
        ctx->vault_inited = false;
    }
    if (ctx->store_inited) {
        rail_store_close(&ctx->store);
        ctx->store_inited = false;
    }
    if (ctx->kek_inited) {
        rail_comp_kek_ring_destroy(&ctx->kek_ring);
        ctx->kek_inited = false;
    }
    if (ctx->fare_rows) rail_aligned_free(ctx->fare_rows);
    if (ctx->ext_stations) {
        rail_aligned_free(ctx->ext_stations);
        ctx->ext_stations = NULL;
    }
}

/**
 * rail_main__ctx_init_core_ex - Bootstrap core domain engines with explicit master secret.
 * Purpose/WHY: Derives KEK ring, gate SAM key & hotlist key deterministically from one validated
 *   root secret (TSan-safe, zero process-env mutation inside tests) and opens SQLite WAL + CDE.
 * Preconditions: @ctx zero-initialized; @db_path non-NULL; when @!dev_mode, @master_secret >= 32B.
 * Invariants/Security: Unconditionally wipes all transient root/subkey buffers via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_AUTH, RAIL_ERR_INVALID, RAIL_ERR_CRYPTO, or subsystem init error.
 */
static RAIL_NODISCARD rail_err_t rail_main__ctx_init_core_ex(
    rail_app_ctx_t *ctx, const char *db_path, uint32_t node_id,
    uint64_t now_ms, bool dev_mode, const char *master_secret)
{
    uint8_t    root_seed[32], master_kek[32], gate_key[32], hl_key[32];
    rail_err_t err = RAIL_OK;

    if (!ctx || !db_path) return RAIL_ERR_INVALID;
    memset(root_seed, 0, sizeof(root_seed));
    memset(master_kek, 0, sizeof(master_kek));
    memset(gate_key, 0, sizeof(gate_key));
    memset(hl_key, 0, sizeof(hl_key));

    err = rail_main__derive_runtime_seed_ex(dev_mode, master_secret, root_seed);
    if (err != RAIL_OK) goto done;
    RAIL_CHECK_GOTO(rail_main__derive_subkey(root_seed, "RAIL_MASTER_KEK_V1", master_kek) == RAIL_OK,
                    err, RAIL_ERR_CRYPTO, done);
    RAIL_CHECK_GOTO(rail_main__derive_subkey(root_seed, "RAIL_GATE_SAM_KEY_V1", gate_key) == RAIL_OK,
                    err, RAIL_ERR_CRYPTO, done);
    RAIL_CHECK_GOTO(rail_main__derive_subkey(root_seed, "RAIL_HOTLIST_SIG_V1", hl_key) == RAIL_OK,
                    err, RAIL_ERR_CRYPTO, done);

    err = rail_comp_kek_ring_init(&ctx->kek_ring, master_kek, 1u, now_ms);
    if (err != RAIL_OK) goto done;
    ctx->kek_inited = true;

    err = rail_store_open(&ctx->store, db_path, node_id);
    if (err != RAIL_OK) goto done;
    ctx->store_inited = true;

    err = rail_pay_vault_init(&ctx->vault, &ctx->kek_ring);
    if (err != RAIL_OK) goto done;
    ctx->vault_inited = true;

    err = rail_pay_engine_init(&ctx->payments, node_id, &ctx->store, &ctx->kek_ring, &ctx->vault);
    if (err != RAIL_OK) goto done;
    ctx->pay_inited = true;

    err = rail_cl_engine_init(&ctx->contactless, &ctx->store, &ctx->kek_ring,
                              gate_key, hl_key, now_ms);
    if (err != RAIL_OK) goto done;
    ctx->cl_inited = true;

done:
    rail_secure_zero(root_seed, sizeof(root_seed));
    rail_secure_zero(master_kek, sizeof(master_kek));
    rail_secure_zero(gate_key, sizeof(gate_key));
    rail_secure_zero(hl_key, sizeof(hl_key));
    return err;
}

/**
 * rail_main__seed_dev_demo_data - Pre-seed realistic UK bookings & zero-PII attributions in --dev mode.
 * Purpose/WHY: Populates Operator Portal dashboards (GR, GW, VT, NR, H1) and ledger immediately at boot.
 */
static void rail_main__seed_dev_demo_data(rail_app_ctx_t *ctx)
{
    static const char *const demo_reqs[3] = {
        "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\",\"railcard\":\"NONE\","
        "\"name\":\"Clara Passenger\",\"email\":\"clara@rail-demo.uk\"}",
        "{\"from\":\"PAD\",\"to\":\"BRI\",\"tier\":\"anytime\",\"railcard\":\"YNG\","
        "\"name\":\"David Traveller\",\"email\":\"david@rail-demo.uk\"}",
        "{\"from\":\"STP\",\"to\":\"PBN\",\"tier\":\"offpeak\",\"railcard\":\"NONE\","
        "\"name\":\"Sophie Eurostar\",\"email\":\"sophie@rail-demo.eu\"}"
    };
    uint8_t *arena_mem = (uint8_t *)rail_aligned_calloc(64u, 256u * 1024u);
    uint8_t *resp_mem  = (uint8_t *)rail_aligned_calloc(64u, 64u * 1024u);
    if (!arena_mem || !resp_mem) {
        rail_aligned_free(arena_mem);
        rail_aligned_free(resp_mem);
        return;
    }

    for (size_t i = 0u; i < RAIL_COUNT_OF(demo_reqs); ++i) {
        char         raw_req[1024];
        size_t       body_len = strlen(demo_reqs[i]);
        int          n;
        rail_arena_t arena;
        size_t       rlen = 0u;

        n = snprintf(raw_req, sizeof(raw_req),
                     "POST /api/v1/bookings HTTP/1.1\r\n"
                     "Host: 127.0.0.1\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     body_len, demo_reqs[i]);
        if (n <= 0 || (size_t)n >= sizeof(raw_req)) continue;
        rail_arena_init(&arena, arena_mem, 256u * 1024u);
        {
            rail_err_t herr = rail_web_handle_http_bytes(
                &ctx->web_srv, (const uint8_t *)raw_req, (size_t)n,
                "127.0.0.1", false, &arena, resp_mem, 64u * 1024u, &rlen);
            (void)herr;
        }
    }

    rail_aligned_free(resp_mem);
    rail_aligned_free(arena_mem);
}

/* ========================================================================= */
/* 3. LIVE 500ms SWIM HEARTBEAT DAEMON & MULTI-ROLE SERVER RUNNER            */
/* ========================================================================= */

typedef struct rail_swim_hb_ctx {
    rail_mesh_pool_t    *pool;
    rail_mesh_cluster_t *cluster;
    uint32_t             peer_ids[16];
    uint32_t             consec_fails[16];
    rail_node_state_t    last_state[16];
    uint32_t             peer_count;
    _Atomic(int)         stop_flag;
} rail_swim_hb_ctx_t;

/**
 * rail_main__peer_current_state - Lock-protected read of @pid's current SWIM node state.
 * Purpose/WHY: Lets SWIM heartbeat preserve graceful RAIL_NODE_DRAINING and skip redundant
 *   mutex writes when a healthy peer is already RAIL_NODE_ALIVE.
 * Preconditions: @c initialized; @out_st non-NULL.
 * Returns: true if @pid was found in @c->peers[], false otherwise.
 */
static bool rail_main__peer_current_state(rail_mesh_cluster_t *c, uint32_t pid,
                                          rail_node_state_t *out_st)
{
    bool     found = false;
    uint32_t cnt;
    if (!c || !out_st) return false;
    rail_mutex_lock(&c->lock);
    cnt = atomic_load_explicit(&c->peer_count, memory_order_relaxed);
    for (uint32_t i = 0u; i < cnt; ++i) {
        if (c->peers[i].node_id == pid) {
            *out_st = (rail_node_state_t)atomic_load_explicit(&c->peers[i].state, memory_order_acquire);
            found = true;
            break;
        }
    }
    rail_mutex_unlock(&c->lock);
    return found;
}

/**
 * rail_main__swim_hb_worker - 500ms background mTLS 1.3 SWIM liveness prober.
 * Purpose/WHY: Continuously probes every registered remote peer via RAIL_RPC_OP_PING
 *   (350ms timeout), driving ALIVE -> SUSPECT (1 fail) -> DEAD (>=2 fails, ~1.0s) and
 *   DEAD -> ALIVE recovery automatically on live container pause/unpause.
 * Invariants: Never overwrites RAIL_NODE_DRAINING back to ALIVE on PING success; avoids
 *   redundant lock writes when already ALIVE; sleeps in 50ms slices for instant shutdown.
 */
static void *rail_main__swim_hb_worker(void *arg)
{
    rail_swim_hb_ctx_t *hb = (rail_swim_hb_ctx_t *)arg;
    /* PING always returns a SWIM digest, even when the probe carries no
     * payload. Leave room for all advertised members to avoid false misses. */
    uint8_t pong_buf[4u + RAIL_MESH_SWIM_MAX_DIGEST * RAIL_MESH_SWIM_MEMBER_WIRE_SZ];

    if (!hb || !hb->pool || !hb->cluster) {
        rail_core_thread_cleanup();
        return NULL;
    }

    while (atomic_load_explicit(&hb->stop_flag, memory_order_acquire) == 0 &&
           atomic_load_explicit(&g_rail_stop_requested, memory_order_acquire) == 0) {
        for (uint32_t s = 0u; s < 10u; ++s) {
            if (atomic_load_explicit(&hb->stop_flag, memory_order_acquire) != 0 ||
                atomic_load_explicit(&g_rail_stop_requested, memory_order_acquire) != 0) {
                goto done;
            }
            rail_sleep_ms(50u);
        }

        for (uint32_t i = 0u; i < hb->peer_count; ++i) {
            uint32_t          pid = hb->peer_ids[i];
            uint32_t          rlen = 0u;
            rail_rpc_hdr_t    rhdr;
            rail_err_t        perr;
            rail_node_state_t cur_st = RAIL_NODE_ALIVE;
            rail_node_state_t next_st;

            if (atomic_load_explicit(&hb->stop_flag, memory_order_acquire) != 0 ||
                atomic_load_explicit(&g_rail_stop_requested, memory_order_acquire) != 0) {
                goto done;
            }

            perr = rail_mesh_call_peer(hb->pool, pid, RAIL_DOMAIN_CONTROL, (uint64_t)pid,
                                       RAIL_RPC_OP_PING, RAIL_RPC_FLAG_IDEMPOTENT,
                                       350u, NULL, 0u, pong_buf, (uint32_t)sizeof(pong_buf),
                                       &rlen, &rhdr);
            if (perr == RAIL_OK) {
                hb->consec_fails[i] = 0u;
                if (rail_main__peer_current_state(hb->cluster, pid, &cur_st)) {
                    /* Preserve graceful DRAINING state (draining nodes still reply OK to PING!) */
                    if (cur_st == RAIL_NODE_DRAINING) {
                        hb->last_state[i] = RAIL_NODE_DRAINING;
                        continue;
                    }
                    if (cur_st == RAIL_NODE_ALIVE) {
                        hb->last_state[i] = RAIL_NODE_ALIVE;
                        continue;
                    }
                }
                next_st = RAIL_NODE_ALIVE;
            } else {
                if (hb->consec_fails[i] < 100u) hb->consec_fails[i]++;
                next_st = (hb->consec_fails[i] == 1u) ? RAIL_NODE_SUSPECT : RAIL_NODE_DEAD;
                rail_mesh_pool_close_peer(hb->pool, pid);
            }

            if (next_st != hb->last_state[i] ||
                (next_st == RAIL_NODE_ALIVE && cur_st != RAIL_NODE_ALIVE)) {
                rail_err_t serr = rail_mesh_cluster_set_peer_state(hb->cluster, pid, next_st, 0u);
                (void)serr;
                hb->last_state[i] = next_st;
            }
        }
    }

done:
    rail_core_thread_cleanup();
    return NULL;
}

/**
 * rail_main__run_server - Launch --role=cluster|edge|shard|payment with graceful drain.
 * Purpose/WHY: Wires all STB layers cleanly into one OS process according to @cfg->role,
 *   enforces fail-closed RAIL_MASTER_SECRET (>= 32 chars) in production (!dev_mode),
 *   supports multi-container deployments (--bind, --pki-dir, --stations-csv, typed
 *   --peers=, live 500ms SWIM heartbeat thread), and drains cleanly on SIGINT/SIGTERM.
 * Returns: 0 on graceful shutdown, 1 on startup failure.
 */
static int rail_main__run_server(const rail_cli_cfg_t *cfg)
{
    rail_app_ctx_t     *ctx = (rail_app_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    rail_mesh_pki_cfg_t pcfg;
    rail_web_config_t   wcfg;
    rail_swim_hb_ctx_t  hb;
    rail_thread_t       hb_thread;
    bool                hb_started = false;
    uint8_t             root_seed[32], psk[32], csec_raw[32];
    char                cluster_sec_buf[65];
    const char         *env_master = NULL;
    uint64_t            now_ms, start_mono_ms;
    char                node_name[32];
    rail_err_t          err = RAIL_OK;
    int                 rc  = 1;

    if (!ctx) return 1;
    memset(&hb, 0, sizeof(hb));
    memset(&hb_thread, 0, sizeof(hb_thread));
    memset(root_seed, 0, sizeof(root_seed));
    memset(psk, 0, sizeof(psk));
    memset(csec_raw, 0, sizeof(csec_raw));
    memset(cluster_sec_buf, 0, sizeof(cluster_sec_buf));

    rail_clock_calibrate();
    rail_main__install_signal_handlers();
    now_ms        = rail_unix_ms_now();
    start_mono_ms = rail_ns_now() / UINT64_C(1000000);
    env_master    = cfg->dev_mode ? NULL : getenv("RAIL_MASTER_SECRET");

    err = rail_main__derive_runtime_seed_ex(cfg->dev_mode, env_master, root_seed);
    if (err != RAIL_OK) {
        fprintf(stderr,
                "[rail] FATAL: production mode (!dev_mode) requires RAIL_MASTER_SECRET (>= 32 chars); "
                "refusing ephemeral CSPRNG master key (%s)\n",
                rail_err_str(err));
        goto cleanup;
    }
    err = rail_main__derive_subkey(root_seed, "RAIL_MESH_CLUSTER_PSK_V1", psk);
    if (err != RAIL_OK) goto cleanup;

    if (cfg->dev_mode) {
        rail_main__copy_cstr(cluster_sec_buf, sizeof(cluster_sec_buf), cfg->cluster_secret);
    } else {
        const char *env_c = getenv("RAIL_CLUSTER_SECRET");
        if (env_c && strlen(env_c) >= 32u) {
            err = rail_sha256(env_c, strlen(env_c), csec_raw);
        } else {
            err = rail_main__derive_subkey(root_seed, "RAIL_MESH_CLUSTER_SECRET_V1", csec_raw);
        }
        if (err != RAIL_OK) goto cleanup;
        (void)rail_hex_encode(csec_raw, sizeof(csec_raw), cluster_sec_buf, sizeof(cluster_sec_buf));
        rail_secure_zero(csec_raw, sizeof(csec_raw));
    }
    rail_secure_zero(root_seed, sizeof(root_seed));

    err = rail_main__ctx_init_core_ex(ctx, cfg->db_path, cfg->node_id, now_ms,
                                      cfg->dev_mode, env_master);
    if (err != RAIL_OK) {
        fprintf(stderr, "[rail] Core init failed: %s\n", rail_err_str(err));
        goto cleanup;
    }

    const char *fare_path = cfg->dev_mode ? getenv("RAIL_GB_FARES_TSV") : NULL;
    if (fare_path && *fare_path) {
        err = rail_main__fare_book(fare_path, ctx);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] Cannot load RAIL_GB_FARES_TSV (%s)\n", rail_err_str(err));
            goto cleanup;
        }
    }
    if (cfg->stations_csv_explicit) {
        err = rail_main__load_stations_csv(cfg->stations_csv, &ctx->ext_stations);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] Failed to load --stations-csv=%s (%s)\n",
                    cfg->stations_csv, rail_err_str(err));
            goto cleanup;
        }
    }

    /* 1. Initialize mTLS 1.3 PKI & SWIM Cluster Topology */
    (void)snprintf(node_name, sizeof(node_name), "%s-%u",
                   rail_mesh_role_str(cfg->role), (unsigned)cfg->node_id);
    memset(&pcfg, 0, sizeof(pcfg));
    if (cfg->pki_dir_explicit) {
        pcfg.mode     = RAIL_PKI_AUTO_DIR;
        pcfg.auto_dir = cfg->pki_dir;
    } else if (cfg->dev_mode) {
        pcfg.mode     = RAIL_PKI_DEV_SEED;
        pcfg.auto_dir = NULL;
    } else {
        pcfg.mode     = RAIL_PKI_AUTO_DIR;
        pcfg.auto_dir = "./rail_pki_auto";
    }
    pcfg.is_prod        = !cfg->dev_mode;
    pcfg.allow_0rtt     = (cfg->role != RAIL_ROLE_PAYMENT);
    pcfg.role           = cfg->role;
    pcfg.cell_id        = (uint8_t)(cfg->az_id + 1u);
    pcfg.node_id        = cfg->node_id;
    pcfg.cell_name      = "uk-lon-1";
    pcfg.node_name      = node_name;
    pcfg.bind_ip        = cfg->bind_ip;
    pcfg.cluster_secret = cluster_sec_buf;

    err = rail_mesh_pki_init(&ctx->pki, &pcfg);
    if (err != RAIL_OK) {
        fprintf(stderr, "[rail] mTLS 1.3 PKI init failed: %s\n", rail_err_str(err));
        goto cleanup;
    }
    ctx->pki_inited = true;

    err = rail_mesh_cluster_init(&ctx->cluster, cfg->node_id, cfg->az_id, cfg->role, psk);
    if (err != RAIL_OK) {
        fprintf(stderr, "[rail] Cluster init failed: %s\n", rail_err_str(err));
        goto cleanup;
    }
    ctx->cluster_inited = true;

    /* Explicit --peers= takes strict precedence over synthetic --uk-8dc localhost peers! */
    if (cfg->peer_count > 0u) {
        for (uint32_t i = 0u; i < cfg->peer_count; ++i) {
            const rail_peer_spec_t *ps = &cfg->peers[i];
            rail_mesh_peer_t        p;
            rail_mesh_role_t        prole;
            uint32_t                pnid;
            uint8_t                 paz;

            memset(&p, 0, sizeof(p));
            if (ps->typed) {
                prole = ps->role;
                pnid  = ps->node_id;
                paz   = ps->az_id;
            } else {
                prole = (i == cfg->peer_count - 1u && cfg->peer_count > 1u)
                            ? RAIL_ROLE_PAYMENT : RAIL_ROLE_SHARD;
                pnid  = 200u + i;
                paz   = (uint8_t)(i & 7u);
            }
            for (uint32_t dup = 0u; dup < hb.peer_count; ++dup) {
                if (hb.peer_ids[dup] == pnid) {
                    fprintf(stderr, "[rail] Duplicate peer node_id=%u in --peers=\n", (unsigned)pnid);
                    err = RAIL_ERR_CONFLICT;
                    goto cleanup;
                }
            }
            p.node_id = pnid;
            atomic_init(&p.port, ps->port);
            atomic_init(&p.az_id, paz);
            atomic_init(&p.role, (uint8_t)prole);
            atomic_init(&p.state, RAIL_NODE_ALIVE);
            atomic_init(&p.weight, 100u);
            rail_main__copy_cstr(p.host, sizeof(p.host), ps->host);
            err = rail_mesh_cluster_upsert_peer(&ctx->cluster, &p);
            if (err != RAIL_OK) {
                fprintf(stderr, "[rail] Peer upsert failed for %s:%u (%s)\n",
                        ps->host, (unsigned)ps->port, rail_err_str(err));
                goto cleanup;
            }
            hb.peer_ids[hb.peer_count]     = pnid;
            hb.consec_fails[hb.peer_count] = 0u;
            hb.last_state[hb.peer_count]   = RAIL_NODE_ALIVE;
            hb.peer_count++;
        }
    } else if (cfg->uk_8dc) {
        uint16_t seed_base = (cfg->rpc_port >= 1024u && cfg->rpc_port <= 65528u)
                                 ? cfg->rpc_port : 9400u;
        err = rail_mesh_cluster_seed_uk_8dc(&ctx->cluster, seed_base);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] 8-UK-DC seed failed: %s\n", rail_err_str(err));
            goto cleanup;
        }
    }

    if ((cfg->role == RAIL_ROLE_EDGE || cfg->role == RAIL_ROLE_CLUSTER) && cfg->peer_count > 0u) {
        err = rail_mesh_pool_init(&ctx->mesh_pool, &ctx->pki, &ctx->cluster, 2u, 1500u);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] mTLS pool init failed: %s\n", rail_err_str(err));
            goto cleanup;
        }
        ctx->pool_inited = true;
        {
            rail_err_t pw_err = rail_mesh_pool_prewarm(&ctx->mesh_pool);
            (void)pw_err;
        }
    }

    /* 2. Initialize Web/RPC Handler Engine */
    err = rail_web_config_default(&wcfg);
    if (err != RAIL_OK) goto cleanup;
    /* A throwaway operator session must expire on restart and must never
     * transfer to a file-backed demo sharing the deterministic dev seed. */
    if (cfg->dev_mode && cfg->role == RAIL_ROLE_CLUSTER && ctx->store.in_memory &&
        strcmp(cfg->bind_ip, "127.0.0.1") == 0) {
        err = rail_csprng(ctx->kek_ring.op_session_key, sizeof(ctx->kek_ring.op_session_key));
        if (err != RAIL_OK) goto cleanup;
    }
    wcfg.bind_host    = cfg->bind_ip;
    wcfg.http_port    = cfg->http_port;
    wcfg.num_workers  = cfg->workers;
    wcfg.inv_ways     = cfg->inv_ways;
    wcfg.node_role    = cfg->role;
    wcfg.dev_mode     = cfg->dev_mode;
    wcfg.transcapi_key = getenv("RAIL_TRANSCAPI_KEY");
    wcfg.fare_book = ctx->fare_book;
    const char *tfl = getenv("RAIL_TFL_FARES");
    wcfg.tfl_fares = tfl && !strcmp(tfl, "1");
    wcfg.store        = &ctx->store;
    wcfg.kek_ring     = &ctx->kek_ring;
    wcfg.vault        = &ctx->vault;
    wcfg.payments     = &ctx->payments;
    wcfg.contactless  = &ctx->contactless;
    wcfg.cluster      = &ctx->cluster;
    wcfg.mesh_pool    = ctx->pool_inited ? &ctx->mesh_pool : NULL;
    wcfg.ext_stations = ctx->ext_stations;

    err = rail_web_server_init(&ctx->web_srv, &wcfg);
    if (err != RAIL_OK) {
        fprintf(stderr, "[rail] Web server init failed: %s\n", rail_err_str(err));
        goto cleanup;
    }
    ctx->web_inited = true;

    /* A file-backed demo already has seats and ledger entries after its first boot.
     * Replaying the sample sales on restart would change both without user input. */
    if (cfg->dev_mode && ctx->store.booking_floor == 1001u &&
        (cfg->role == RAIL_ROLE_CLUSTER || cfg->role == RAIL_ROLE_SHARD)) {
        rail_main__seed_dev_demo_data(ctx);
    }

    /* 3. Start Role-Appropriate Listeners & 500ms SWIM Heartbeat Thread */
    if (cfg->role == RAIL_ROLE_CLUSTER || cfg->role == RAIL_ROLE_SHARD ||
        cfg->role == RAIL_ROLE_PAYMENT) {
        err = rail_web_attach_mesh_handlers(&ctx->web_srv, &ctx->mesh_srv,
                                            &ctx->pki, &ctx->cluster,
                                            cfg->bind_ip, cfg->rpc_port, 32u);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] mTLS 1.3 RPC server bind failed on %s:%u (%s)\n",
                    cfg->bind_ip, (unsigned)cfg->rpc_port, rail_err_str(err));
            goto cleanup;
        }
        ctx->mesh_srv_started = true;
    }

    if (cfg->role == RAIL_ROLE_CLUSTER || cfg->role == RAIL_ROLE_EDGE) {
        err = rail_web_server_start(&ctx->web_srv);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] HTTP/1.1 server bind failed on %s:%u (%s)\n",
                    cfg->bind_ip, (unsigned)cfg->http_port, rail_err_str(err));
            goto cleanup;
        }
        ctx->web_started = true;
    }

    if (ctx->pool_inited && hb.peer_count > 0u) {
        hb.pool    = &ctx->mesh_pool;
        hb.cluster = &ctx->cluster;
        atomic_init(&hb.stop_flag, 0);
        err = rail_thread_create(&hb_thread, rail_main__swim_hb_worker, &hb);
        if (err != RAIL_OK) {
            fprintf(stderr, "[rail] SWIM heartbeat thread creation failed (%s)\n", rail_err_str(err));
            goto cleanup;
        }
        hb_started = true;
    }

    /* 4. Print Startup Banner & Dev Operator + 3FA Parliamentary Credentials */
    printf("========================================================================\n");
    printf(" UK/EU Rail Platform (Pure C11) — Role: %s | Node: %u | DC: %s\n",
           rail_mesh_role_str(cfg->role), (unsigned)cfg->node_id,
           rail_mesh_uk_dc_code(cfg->az_id));
    printf(" SPIFFE : %s\n", ctx->pki.spiffe_uri);
    printf(" Storage: %s | TSC: %u.%03u GHz | Peers: %u | NaPTAN CSV: %u\n",
           cfg->db_path,
           (unsigned)(rail_tsc_ghz_x1000() / 1000u),
           (unsigned)(rail_tsc_ghz_x1000() % 1000u),
           (unsigned)atomic_load_explicit(&ctx->cluster.peer_count, memory_order_acquire),
           (unsigned)(ctx->ext_stations ? ctx->ext_stations->count : 0u));
    if (ctx->web_started) {
        printf(" HTTP   : http://%s:%u/          (Passenger SSR + OpenAPI /docs)\n",
               cfg->bind_ip, (unsigned)ctx->web_srv.bound_port);
#ifndef RAIL_NO_3D
        printf(" 3D Map : http://%s:%u/journey-3d (WebGPU/WebGL2 Route & Coach Seats)\n",
               cfg->bind_ip, (unsigned)ctx->web_srv.bound_port);
#endif
        printf(" Portal : http://%s:%u/operator   (Zero-PII Operator & Railway Owner)\n",
               cfg->bind_ip, (unsigned)ctx->web_srv.bound_port);
        printf(" Gov3FA : http://%s:%u/gov        (UK Parliament Select Committee 3FA)\n",
               cfg->bind_ip, (unsigned)ctx->web_srv.bound_port);
        printf(" Metrics: http://%s:%u/metrics    (Prometheus) | /api/v1/metrics (JSON)\n",
               cfg->bind_ip, (unsigned)ctx->web_srv.bound_port);
    }
    if (ctx->mesh_srv_started) {
        printf(" mTLS   : tls13://%s:%u  (Mutual TLS 1.3 binary RPC, 0-RTT=%s)\n",
               cfg->bind_ip, (unsigned)ctx->mesh_srv.bound_port,
               ctx->pki.allow_0rtt ? "READ-ONLY" : "DISABLED");
    }
    if (cfg->dev_mode && ctx->web_srv.demo_seed_count > 0u) {
        static const char *const demo_pws[8] = {
            "RailOps!2026#LNER", "RailOps!2026#GWR!", "RailOps!2026#AVNT",
            "RailOps!2026#XC!!", "RailOps!2026#NR!!", "RailOps!2026#HS1!",
            "RailOps!2026#RSP!", "GovSelect#2026!"
        };
        uint64_t step = (rail_unix_ms_now() / 1000u) / 30u;
        printf("------------------------------------------------------------------------\n");
        printf(" DEV Operator & 3FA Parliamentary Accounts (live 30s TOTP):\n");
        for (size_t i = 0u; i < ctx->web_srv.demo_seed_count && i < 8u; ++i) {
            uint32_t code = rail_totp_compute(ctx->web_srv.demo_seeds[i].totp_secret, 20u, step);
            printf("   %-16s (%-3s) | pw: %-18s | TOTP: %06u%s\n",
                   ctx->web_srv.demo_seeds[i].username,
                   ctx->web_srv.demo_seeds[i].entity_code,
                   demo_pws[i], (unsigned)code,
                   ctx->web_srv.demo_seeds[i].has_hw_key ? " | 3FA HW-Key" : "");
        }
    }
    printf("========================================================================\n");
    printf(" Press Ctrl+C (SIGINT/SIGTERM) for graceful drain & shutdown...\n");
    fflush(stdout);

    /* 5. Main Wait Loop until SIGINT/SIGTERM (or monotonic --duration-ms) */
    while (atomic_load_explicit(&g_rail_stop_requested, memory_order_acquire) == 0) {
        if (cfg->duration_ms > 0u) {
            uint64_t now_mono_ms = rail_ns_now() / UINT64_C(1000000);
            if ((now_mono_ms - start_mono_ms) >= (uint64_t)cfg->duration_ms) {
                break;
            }
        }
        rail_sleep_ms(50u);
    }

    printf("\n[rail] Graceful shutdown signal received: draining cluster, HTTP & mTLS...\n");
    rc = 0;

cleanup:
    if (hb_started) {
        atomic_store_explicit(&hb.stop_flag, 1, memory_order_release);
        (void)rail_thread_join(&hb_thread);
    }
    rail_main__ctx_destroy(ctx);
    rail_main__uninstall_signal_handlers();
    rail_secure_zero(root_seed, sizeof(root_seed));
    rail_secure_zero(psk, sizeof(psk));
    rail_secure_zero(csec_raw, sizeof(csec_raw));
    rail_secure_zero(cluster_sec_buf, sizeof(cluster_sec_buf));
    rail_aligned_free(ctx);
    return rc;
}

/* ========================================================================= */
/* 4. UNITY BUILD MAIN ENTRYPOINT                                            */
/* ========================================================================= */

/**
 * main - Pure ISO C11 UK/EU Rail Platform entrypoint.
 * Dispatches --help, --test, --bench, or multi-role server mode cleanly.
 */
RAIL_COLD int main(int argc, char **argv)
{
    rail_cli_cfg_t cfg;
    int            rc;

    if (rail_main__parse_cli(argc, argv, &cfg) != RAIL_OK) {
        rail_secure_zero(cfg.cluster_secret, sizeof(cfg.cluster_secret));
        rail_main__print_usage((argc > 0 && argv[0]) ? argv[0] : "rail");
        return 1;
    }

    switch (cfg.mode) {
        case RAIL_CLI_HELP:
            rail_main__print_usage((argc > 0 && argv[0]) ? argv[0] : "rail");
            rc = 0;
            break;
        case RAIL_CLI_TEST:
#ifndef RAIL_NO_TESTS
            {
                rail_tb_hooks_t hooks;
                hooks.derive_runtime_seed_ex = rail_main__derive_runtime_seed_ex;
                hooks.load_stations_csv      = rail_main__load_stations_csv;
                rc = rail_tb_run_tests(&hooks);
            }
#else
            fprintf(stderr,
                    "Built with -DRAIL_NO_TESTS (production stripped binary): "
                    "test/bench suites excluded.\n");
            rc = 2;
#endif
            break;
        case RAIL_CLI_BENCH:
#ifndef RAIL_NO_TESTS
            {
                rail_tb_hooks_t hooks;
                hooks.derive_runtime_seed_ex = rail_main__derive_runtime_seed_ex;
                hooks.load_stations_csv      = rail_main__load_stations_csv;
                rc = rail_tb_run_bench(&hooks);
            }
#else
            fprintf(stderr,
                    "Built with -DRAIL_NO_TESTS (production stripped binary): "
                    "test/bench suites excluded.\n");
            rc = 2;
#endif
            break;
        case RAIL_CLI_STAMPEDE:
#ifndef RAIL_NO_TESTS
            {
                rail_tb_hooks_t hooks;
                hooks.derive_runtime_seed_ex = rail_main__derive_runtime_seed_ex;
                hooks.load_stations_csv      = rail_main__load_stations_csv;
                rc = rail_tb_run_stampede(&hooks, cfg.stampede_pax);
            }
#else
            fprintf(stderr,
                    "Built with -DRAIL_NO_TESTS (production stripped binary): "
                    "stampede harness excluded.\n");
            rc = 2;
#endif
            break;
        case RAIL_CLI_SERVE:
        default:
            rc = rail_main__run_server(&cfg);
            break;
    }

    rail_secure_zero(cfg.cluster_secret, sizeof(cfg.cluster_secret));
    rail_core_thread_cleanup();
    return rc;
}
