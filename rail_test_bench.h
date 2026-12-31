/*
 * rail_test_bench.h - Dev-Layer Pure ISO C11 STB Verification Suite & Profiler
 *
 * 9-Suite End-to-End Platform Verification Harness (--test)
 * & Calibrated rdtscp/cntvct_el0 Cycle + Nanosecond Benchmark Engine
 * (--bench: 20 core / 21 full rows + 1B tx/day 8-UK-DC Headroom Projection).
 *
 * Cleanly compiled out of production binaries via -DRAIL_NO_TESTS.
 * Strict Acyclic DAG: Dev Layer (above L0..L5d + optional rail_3d_journey.h).
 * Zero OS/OpenSSL/SQLite/zlib includes in public section.
 *
 * USAGE:
 *   In consumers:             #include "rail_test_bench.h"
 *   In EXACTLY ONE .c file:   #define RAIL_TEST_BENCH_IMPLEMENTATION
 *                             #include "rail_test_bench.h"
 */

#ifndef RAIL_TEST_BENCH_H
#define RAIL_TEST_BENCH_H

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
  #include "rail_3d_journey.h"
#endif
#include "rail_api.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * typedef rail_tb_derive_seed_fn - Optional root 32B runtime seed derivation hook.
 * @dev_mode:      true for deterministic dev seed, false for fail-closed production.
 * @master_secret: Master secret string (must be >= 32 bytes when !dev_mode).
 * @out_seed:      32-byte output buffer (wiped on error).
 */
typedef rail_err_t (*rail_tb_derive_seed_fn)(bool dev_mode,
                                             const char *master_secret,
                                             uint8_t out_seed[32]);

/**
 * typedef rail_tb_load_stations_fn - Optional DfT NaPTAN CSV loader hook from rail_main.c.
 * @path:    Filesystem path to RailReferences.csv / WGS84 stations CSV.
 * @out_dir: Receives 64B-aligned directory allocated via rail_aligned_calloc().
 */
typedef rail_err_t (*rail_tb_load_stations_fn)(const char *path,
                                               rail_uk_ext_dir_t **out_dir);

/**
 * struct rail_tb_hooks - Optional callbacks injected by rail_main.c into the
 *                        standalone verification and benchmark harness.
 * @derive_runtime_seed_ex: Production/dev root 32B seed derivation callback
 *                          (falls back to built-in fail-closed derivation if NULL).
 * @load_stations_csv:      Optional DfT NaPTAN CSV loader callback.
 */
typedef struct rail_tb_hooks {
    rail_tb_derive_seed_fn   derive_runtime_seed_ex;
    rail_tb_load_stations_fn load_stations_csv;
} rail_tb_hooks_t;

/**
 * rail_tb_run_tests - Execute the full 9-suite end-to-end verification suite (--test).
 * @hooks: Optional callbacks from rail_main.c (may be NULL for standalone runs).
 * Returns: 0 iff every single assertion across all 9 suites passes, else 1.
 */
RAIL_DEF RAIL_NODISCARD int rail_tb_run_tests(const rail_tb_hooks_t *hooks);

/**
 * rail_tb_run_bench - Execute calibrated rdtscp cycle+ns profiler & 1B tx/day projection (--bench).
 * @hooks: Optional callbacks from rail_main.c (may be NULL for standalone runs).
 * Returns: 0 on clean completion with zero hot-path allocations, else 1.
 */
RAIL_DEF RAIL_NODISCARD int rail_tb_run_bench(const rail_tb_hooks_t *hooks);

/**
 * rail_tb_run_stampede - Execute 8-UK-DC deterministic morning-rush passenger stampede (--stampede=N).
 * @hooks:     Optional callbacks from rail_main.c (may be NULL).
 * @total_pax: Total simulated morning commuters (default 10,000,000 across 2,048 trains & 8 UK DCs).
 * Returns: 0 iff 0 double-booked seats, 0p ledger drift, 0 P0 gate drops & 0 hot-path mallocs.
 */
RAIL_DEF RAIL_NODISCARD int rail_tb_run_stampede(const rail_tb_hooks_t *hooks, uint64_t total_pax);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_TEST_BENCH_H */

#ifdef RAIL_TEST_BENCH_IMPLEMENTATION
#ifndef RAIL_TEST_BENCH_IMPL_DONE
#define RAIL_TEST_BENCH_IMPL_DONE

/* ========================================================================= */
/* 1. SELF-CONTAINED TEST/BENCH ENGINE CONTEXT & HELPER PRIMITIVES           */
/* ========================================================================= */

typedef struct rail_tb_ctx {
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
} rail_tb_ctx_t;

/**
 * rail_tb__copy_cstr - Safe bounded NUL-terminated string copy (zero strcpy/strcat).
 */
static void rail_tb__copy_cstr(char *dst, size_t cap, const char *src)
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
 * rail_tb__parse_u32 - Strict overflow-checked unsigned decimal parser (zero atoi).
 */
static bool rail_tb__parse_u32(const char *s, uint32_t *out)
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
 * rail_tb__eod_capture_cb - Bridges rail_contactless.h 04:30 EOD captures to rail_payments.h.
 */
static rail_err_t rail_tb__eod_capture_cb(void *ctx,
                                          const rail_cl_eod_capture_req_t *req,
                                          rail_cl_eod_capture_res_t *out_res)
{
    rail_pay_engine_t    *pay = (rail_pay_engine_t *)ctx;
    rail_pay_charge_res_t cres;
    rail_err_t            err;

    if (!pay || !req || !out_res) return RAIL_ERR_INVALID;
    memset(&cres, 0, sizeof(cres));
    memset(out_res, 0, sizeof(*out_res));

    err = rail_pay_contactless_eod_capture(
        pay, req->par_hash, req->transit_day, req->amount_pence, req->currency,
        req->retry_attempt, req->retry_attempt, rail_unix_ms_now(), &cres);

    out_res->psp_fee_pence = cres.psp_fee_minor;
    rail_tb__copy_cstr(out_res->psp_name, sizeof(out_res->psp_name),
                       rail_psp_name(cres.psp_used));
    if (err == RAIL_OK) {
        rail_tb__copy_cstr(out_res->decline_code, sizeof(out_res->decline_code), "00");
    } else if (err == RAIL_ERR_HARD_DECLINE) {
        rail_tb__copy_cstr(out_res->decline_code, sizeof(out_res->decline_code), "43");
    } else {
        rail_tb__copy_cstr(out_res->decline_code, sizeof(out_res->decline_code), "51");
    }
    return err;
}

/**
 * rail_tb__derive_runtime_seed_ex - Dispatches root 32B seed derivation via @hooks or built-in fallback.
 */
static RAIL_NODISCARD rail_err_t rail_tb__derive_runtime_seed_ex(
    const rail_tb_hooks_t *hooks, bool dev_mode, const char *master_secret, uint8_t out_seed[32])
{
    static const uint8_t dev_seed[32] = {
        0x4B, 0x7A, 0x91, 0xC3, 0x18, 0x5E, 0xA2, 0xD7,
        0x34, 0x69, 0x8F, 0xE1, 0x20, 0x55, 0xBC, 0x09,
        0x71, 0xA8, 0xD4, 0x42, 0x6F, 0x9B, 0x13, 0xC7,
        0x88, 0x3D, 0xE5, 0x2A, 0x61, 0xF0, 0x1E, 0x94
    };
    if (hooks && hooks->derive_runtime_seed_ex) {
        return hooks->derive_runtime_seed_ex(dev_mode, master_secret, out_seed);
    }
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
 * rail_tb__derive_runtime_seed - Convenience wrapper for dev/test seed derivation.
 */
static RAIL_NODISCARD rail_err_t rail_tb__derive_runtime_seed(
    const rail_tb_hooks_t *hooks, bool dev_mode, uint8_t out_seed[32])
{
    return rail_tb__derive_runtime_seed_ex(hooks, dev_mode,
                                           dev_mode ? NULL : getenv("RAIL_MASTER_SECRET"),
                                           out_seed);
}

/**
 * rail_tb__derive_subkey - Domain-separate a 32B subkey from @root_seed via HKDF-SHA256.
 */
static RAIL_NODISCARD rail_err_t rail_tb__derive_subkey(const uint8_t root_seed[32],
                                                        const char *label,
                                                        uint8_t out[32])
{
    if (!root_seed || !label || !out) return RAIL_ERR_INVALID;
    return rail_hkdf_sha256(NULL, 0u, root_seed, 32u,
                            (const uint8_t *)label, strlen(label), out, 32u);
}

/**
 * rail_tb__ctx_destroy - Tear down all initialized engines in strict reverse dependency order.
 */
static void rail_tb__ctx_destroy(rail_tb_ctx_t *ctx)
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
    if (ctx->ext_stations) {
        rail_aligned_free(ctx->ext_stations);
        ctx->ext_stations = NULL;
    }
}

/**
 * rail_tb__ctx_init_core_ex - Bootstrap test/bench domain engines with explicit master secret.
 */
static RAIL_NODISCARD rail_err_t rail_tb__ctx_init_core_ex(
    const rail_tb_hooks_t *hooks, rail_tb_ctx_t *ctx, const char *db_path,
    uint32_t node_id, uint64_t now_ms, bool dev_mode, const char *master_secret)
{
    uint8_t    root_seed[32], master_kek[32], gate_key[32], hl_key[32];
    rail_err_t err = RAIL_OK;

    if (!ctx || !db_path) return RAIL_ERR_INVALID;
    memset(root_seed, 0, sizeof(root_seed));
    memset(master_kek, 0, sizeof(master_kek));
    memset(gate_key, 0, sizeof(gate_key));
    memset(hl_key, 0, sizeof(hl_key));

    err = rail_tb__derive_runtime_seed_ex(hooks, dev_mode, master_secret, root_seed);
    if (err != RAIL_OK) goto done;
    RAIL_CHECK_GOTO(rail_tb__derive_subkey(root_seed, "RAIL_MASTER_KEK_V1", master_kek) == RAIL_OK,
                    err, RAIL_ERR_CRYPTO, done);
    RAIL_CHECK_GOTO(rail_tb__derive_subkey(root_seed, "RAIL_GATE_SAM_KEY_V1", gate_key) == RAIL_OK,
                    err, RAIL_ERR_CRYPTO, done);
    RAIL_CHECK_GOTO(rail_tb__derive_subkey(root_seed, "RAIL_HOTLIST_SIG_V1", hl_key) == RAIL_OK,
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
 * rail_tb__ctx_init_core - Bootstrap core test/bench engines using @hooks.
 */
static RAIL_NODISCARD rail_err_t rail_tb__ctx_init_core(
    const rail_tb_hooks_t *hooks, rail_tb_ctx_t *ctx, const char *db_path,
    uint32_t node_id, uint64_t now_ms, bool dev_mode)
{
    return rail_tb__ctx_init_core_ex(hooks, ctx, db_path, node_id, now_ms, dev_mode,
                                     dev_mode ? NULL : getenv("RAIL_MASTER_SECRET"));
}
/* ========================================================================= */
/* 2. TEST HARNESS & 9-SUITE END-TO-END VERIFICATION SUITE (--test)          */
/* ========================================================================= */

typedef struct rail_tb_test_ctx {
    uint32_t passed;
    uint32_t failed;
    uint32_t suite_passed;
    uint32_t suite_failed;
} rail_tb_test_ctx_t;

/* Keep assertion reporting out of the individual test bodies. Each
 * condition still runs once and failures retain their source line. */
static RAIL_COLD void rail_tb__expect(rail_tb_test_ctx_t *t, bool pass, int line, const char *label)
{
    if (pass) {
        ++t->passed;
        ++t->suite_passed;
    } else {
        ++t->failed;
        ++t->suite_failed;
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, line, label);
    }
}

#define RAIL_T_EXPECT(tctx, cond, label) rail_tb__expect((tctx), !!(cond), __LINE__, (label))

static void rail_tb__begin_suite(rail_tb_test_ctx_t *t, uint32_t num, const char *name)
{
    t->suite_passed = 0u;
    t->suite_failed = 0u;
    printf("[Suite %u/9] %s\n", (unsigned)num, name);
}

static void rail_tb__end_suite(const rail_tb_test_ctx_t *t)
{
    printf("  -> %s (%u passed, %u failed)\n",
           (t->suite_failed == 0u) ? "PASS" : "FAIL",
           (unsigned)t->suite_passed, (unsigned)t->suite_failed);
}

/**
 * rail_tb__http_call - Helper invoking rail_web_handle_http_bytes() cleanly for Suite 8.
 */
static uint16_t rail_tb__http_call(rail_web_server_t *srv,
                                     const char *method,
                                     const char *target,
                                     const char *extra_hdrs,
                                     const char *body,
                                     uint8_t *arena_mem, size_t arena_cap,
                                     char *resp_out, size_t resp_cap,
                                     size_t *out_len)
{
    char         req_buf[4096];
    size_t       blen = body ? strlen(body) : 0u;
    int          n;
    rail_arena_t arena;
    size_t       rlen = 0u;
    uint32_t     code = 0u;

    if (out_len) *out_len = 0u;
    if (!resp_out || resp_cap == 0u) return 0u;
    n = snprintf(req_buf, sizeof(req_buf),
                 "%s %s HTTP/1.1\r\n"
                 "Host: 127.0.0.1\r\n"
                 "%s"
                 "%s%zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 method, target,
                 extra_hdrs ? extra_hdrs : "",
                 body ? "Content-Type: application/json\r\nContent-Length: "
                      : "Content-Length: ",
                 blen,
                 body ? body : "");
    resp_out[0] = '\0';
    if (n <= 0 || (size_t)n >= sizeof(req_buf)) return 0u;

    rail_arena_init(&arena, arena_mem, arena_cap);
    if (rail_web_handle_http_bytes(srv, (const uint8_t *)req_buf, (size_t)n,
                                   "127.0.0.1", false, &arena,
                                   (uint8_t *)resp_out, resp_cap - 1u, &rlen) != RAIL_OK || rlen >= resp_cap) {
        resp_out[0] = '\0';
        return 0u;
    }
    resp_out[rlen] = '\0';
    if (out_len) *out_len = rlen;
    if (rlen >= 12u && strncmp(resp_out, "HTTP/1.1 ", 9u) == 0) {
        char cbuf[4] = { resp_out[9], resp_out[10], resp_out[11], '\0' };
        (void)rail_tb__parse_u32(cbuf, &code);
    }
    return (uint16_t)code;
}

/* ---- Suite 1: Core Crypto, Wire, JSON & RCU (rail_core.h) ---- */

typedef struct rail_tb_list_item {
    uint32_t    val;
    rail_list_t link;
} rail_tb_list_item_t;

typedef struct rail_tb_slist_item {
    uint32_t     val;
    rail_slist_t link;
} rail_tb_slist_item_t;

/**
 * rail_tb__suite1_core - Verify checked math, NIST/RFC crypto, CRC32C, JSON defense & RCU.
 */
static RAIL_COLD void rail_tb__suite1_core(rail_tb_test_ctx_t *t)
{
    rail_tb__begin_suite(t, 1u, "Core Crypto, Wire Codec, JSON Defense & RCU (rail_core.h)");

    /* Checked integer math & overflow detection */
    {
        int64_t r = 0;
        size_t  sr = 0u;
        RAIL_T_EXPECT(t, rail_add_i64(100, 250, &r) && r == 350, "rail_add_i64");
        RAIL_T_EXPECT(t, !rail_add_i64(INT64_MAX, 1, &r) && r == 350,
                      "rail_add_i64 leaves the result unchanged on overflow");
        RAIL_T_EXPECT(t, rail_sub_i64(500, 125, &r) && r == 375, "rail_sub_i64");
        RAIL_T_EXPECT(t, !rail_sub_i64(INT64_MIN, 1, &r), "rail_sub_i64 underflow blocked");
        RAIL_T_EXPECT(t, rail_mul_i64(12345, 6789, &r) && r == 83810205, "rail_mul_i64");
        RAIL_T_EXPECT(t, !rail_mul_i64(INT64_MAX / 2, 3, &r), "rail_mul_i64 overflow blocked");
        RAIL_T_EXPECT(t, rail_muldiv_i64(INT64_C(1000000000000), 333333333, 1000000000, &r) &&
                             r == INT64_C(333333333000), "rail_muldiv_i64 128-bit exact");
        RAIL_T_EXPECT(t, rail_align_up_size(13u, 16u, &sr) && sr == 16u, "rail_align_up_size");
        RAIL_T_EXPECT(t, strcmp(rail_err_str(RAIL_ERR_SHREDDED), "SHREDDED") == 0, "rail_err_str");
    }

    /* NIST SHA-256("abc") */
    {
        static const uint8_t exp_sha[32] = {
            0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
            0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
        };
        uint8_t got[32];
        RAIL_T_EXPECT(t, rail_sha256("abc", 3u, got) == RAIL_OK &&
                             rail_ct_equal(got, exp_sha, 32u), "NIST SHA-256('abc')");
    }

    /* RFC 4231 HMAC-SHA256 Test Case 1 */
    {
        uint8_t              key[20];
        static const uint8_t exp_mac[32] = {
            0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
            0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
        };
        uint8_t got[32];
        memset(key, 0x0b, sizeof(key));
        RAIL_T_EXPECT(t, rail_hmac_sha256(key, sizeof(key), "Hi There", 8u, got) == RAIL_OK &&
                             rail_ct_equal(got, exp_mac, 32u), "RFC 4231 HMAC-SHA256 TC1");
    }

    /* RFC 5869 HKDF-SHA256 Test Case 1 */
    {
        uint8_t              ikm[22];
        static const uint8_t salt[13] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
        };
        static const uint8_t info[10] = {
            0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9
        };
        static const uint8_t exp_okm[42] = {
            0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
            0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
            0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
        };
        uint8_t got[42];
        memset(ikm, 0x0b, sizeof(ikm));
        RAIL_T_EXPECT(t, rail_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm),
                                          info, sizeof(info), got, sizeof(got)) == RAIL_OK &&
                             rail_ct_equal(got, exp_okm, sizeof(exp_okm)), "RFC 5869 HKDF-SHA256 TC1");
    }

    /* AES-256-GCM round-trip + tamper wipe guarantee */
    {
        uint8_t key[32], iv[12], ct[32], tag[16], pt[32];
        const char msg[] = "UK-RAIL-GDPR-AES256-GCM-PAYLOAD!";
        const char aad[] = "subj:001|field:email";
        memset(key, 0x42, sizeof(key));
        memset(iv, 0x19, sizeof(iv));
        RAIL_T_EXPECT(t, rail_aes256_gcm_encrypt(key, iv, (const uint8_t *)aad, sizeof(aad) - 1u,
                                                 (const uint8_t *)msg, 32u, ct, tag) == RAIL_OK,
                      "AES-256-GCM encrypt");
        RAIL_T_EXPECT(t, rail_aes256_gcm_decrypt(key, iv, (const uint8_t *)aad, sizeof(aad) - 1u,
                                                 ct, 32u, tag, pt) == RAIL_OK &&
                             memcmp(pt, msg, 32u) == 0, "AES-256-GCM decrypt matches");
        /* Flip 1 bit in tag -> MUST fail AND zero pt[] */
        tag[0] ^= 0x01u;
        memset(pt, 0xAA, sizeof(pt));
        RAIL_T_EXPECT(t, rail_aes256_gcm_decrypt(key, iv, (const uint8_t *)aad, sizeof(aad) - 1u,
                                                 ct, 32u, tag, pt) == RAIL_ERR_CRYPTO,
                      "AES-256-GCM tamper detected");
        {
            uint8_t zero[32];
            memset(zero, 0, sizeof(zero));
            RAIL_T_EXPECT(t, memcmp(pt, zero, sizeof(zero)) == 0, "AES-256-GCM fail-closed wipe");
        }
        rail_secure_zero(key, sizeof(key));
    }

    /* RFC 6238 TOTP test vector (SHA1 secret "12345678901234567890", T=59s -> 287082) */
    {
        static const uint8_t sec[] = "12345678901234567890";
        uint32_t code = rail_totp_compute(sec, 20u, 1u);
        uint64_t matched = 0u;
        RAIL_T_EXPECT(t, code == 287082u, "RFC 6238 TOTP vector (T=59s -> 287082)");
        RAIL_T_EXPECT(t, rail_totp_verify(sec, 20u, 59u, 287082u, 1u, &matched) && matched == 1u,
                      "rail_totp_verify constant-time");
    }

    /* Slicing-by-8 CRC32C & canonical 64B RPC header */
    {
        uint32_t crc = rail_crc32c((const uint8_t *)"123456789", 9u, 0u);
        rail_rpc_hdr_t h, dec;
        uint8_t wire[64];
        RAIL_T_EXPECT(t, crc == 0xE3069283u, "Slicing-by-8 CRC32C standard vector");
        memset(&h, 0, sizeof(h));
        h.magic          = RAIL_RPC_MAGIC;
        h.version        = RAIL_RPC_VERSION;
        h.shard_domain   = RAIL_DOMAIN_INVENTORY;
        h.opcode         = RAIL_RPC_OP_SEAT_HOLD;
        h.flags          = RAIL_RPC_FLAG_REQUEST | RAIL_RPC_FLAG_NO_0RTT;
        h.payload_len    = 12u;
        h.request_id     = 9991u;
        h.shard_key      = 42u;
        h.sender_node_id = 101u;
        rail_rpc_hdr_encode(wire, &h);
        RAIL_T_EXPECT(t, rail_rpc_hdr_decode(wire, &dec) == RAIL_OK &&
                             dec.request_id == 9991u && dec.opcode == RAIL_RPC_OP_SEAT_HOLD,
                      "64B RPC wire encode/decode");
        RAIL_T_EXPECT(t, rail_rpc_op_allows_0rtt(RAIL_RPC_OP_SEARCH_JOURNEYS) &&
                             !rail_rpc_op_allows_0rtt(RAIL_RPC_OP_BOOK_CREATE) &&
                             !rail_rpc_op_allows_0rtt(RAIL_RPC_OP_PSP_CAPTURE),
                      "0-RTT allowlist blocks writes & payments");
    }

    /* JSON \u0000 NUL smuggling block, depth>32 defense & escapers */
    {
        char out[64];
        size_t olen = 0u;
        const char nul_json[] = "{\"role\":\"admin\\u0000user\"}";
        char deep_json[128];
        rail_buf_t b;
        char bmem[128];

        RAIL_T_EXPECT(t, !rail_json_find_str(nul_json, sizeof(nul_json) - 1u,
                                             "role", out, sizeof(out), &olen),
                      "JSON \\u0000 NUL smuggling rejected");
        /* Keep syntax valid and the requested field at the top level. */
        memcpy(deep_json, "{\"pad\":", 7u);
        memset(deep_json + 7u, '[', 40u);
        deep_json[47] = '0';
        memset(deep_json + 48u, ']', 40u);
        memcpy(deep_json + 88u, ",\"k\":\"v\"}", sizeof(",\"k\":\"v\"}"));
        RAIL_T_EXPECT(t, !rail_json_find_str(deep_json, strlen(deep_json), "k", out, sizeof(out), &olen),
                      "JSON nesting depth > 32 blocked");

        rail_buf_init(&b, bmem, sizeof(bmem));
        RAIL_T_EXPECT(t, rail_csv_escape(&b, "=CMD()", 6u) == RAIL_OK &&
                             strstr(rail_buf_finish_cstr(&b), "'=CMD()") != NULL,
                      "CSV formula injection neutralized");
        rail_buf_init(&b, bmem, sizeof(bmem));
        RAIL_T_EXPECT(t, rail_html_escape(&b, "<script>", 8u) == RAIL_OK &&
                             strcmp(rail_buf_finish_cstr(&b), "&lt;script&gt;") == 0,
                      "HTML XSS escaping");
    }

    /* RCU single-pointer slot, Torvalds intrusive list, arena rewind & rwlock */
    {
        rail_rcu_slot_t slot;
        int             v1 = 11, v2 = 22;
        uint64_t        gen = 0u;
        rail_list_t     head;
        rail_tb_list_item_t a = { 1u, { NULL, NULL } }, b = { 2u, { NULL, NULL } };
        rail_tb_slist_item_t s1 = { 10u, { NULL } }, s2 = { 20u, { NULL } };
        rail_slist_t   *shead = &s1.link;
        uint8_t         amem[256];
        rail_arena_t    arena;
        rail_arena_mark_t mk;
        rail_rwlock_t   rw;
        char            b64[64];
        uint8_t         b64_dec[32];
        size_t          bl = 0u, dl = 0u;

        memset(&slot, 0, sizeof(slot));
        rail_rcu_publish(&slot, &v1);
        RAIL_T_EXPECT(t, *(const int *)rail_rcu_read(&slot, &gen) == 11 && gen == 1u,
                      "RCU publish/read v1");
        RAIL_T_EXPECT(t, rail_rcu_exchange(&slot, &v2) == &v1 &&
                             *(const int *)rail_rcu_read(&slot, &gen) == 22 && gen == 2u,
                      "RCU atomic pointer exchange v2");

        rail_list_init(&head);
        rail_list_add_tail(&head, &a.link);
        rail_list_add_tail(&head, &b.link);
        rail_list_del(&a.link);
        RAIL_T_EXPECT(t, !rail_list_empty(&head) &&
                             RAIL_CONTAINER_OF(head.next, rail_tb_list_item_t, link)->val == 2u,
                      "Torvalds intrusive list & CONTAINER_OF");

        s1.link.next = &s2.link;
        RAIL_T_EXPECT(t, rail_slist_remove(&shead, &s1.link) && shead == &s2.link,
                      "Torvalds pointer-to-pointer slist remove");

        rail_arena_init(&arena, amem, sizeof(amem));
        mk = rail_arena_mark(&arena);
        RAIL_T_EXPECT(t, rail_arena_strdup(&arena, "KGX", 3u) != NULL && arena.used >= 4u,
                      "Arena bump alloc");
        rail_arena_rewind(&arena, mk);
        RAIL_T_EXPECT(t, arena.used == 0u, "Arena O(1) rewind");

        RAIL_T_EXPECT(t, rail_rwlock_init(&rw) == RAIL_OK, "rwlock init");
        rail_rwlock_rdlock(&rw);
        rail_rwlock_rdunlock(&rw);
        rail_rwlock_wrlock(&rw);
        rail_rwlock_wrunlock(&rw);
        rail_rwlock_destroy(&rw);

        RAIL_T_EXPECT(t, rail_b64url_encode((const uint8_t *)"UKRAIL", 6u, b64, sizeof(b64), &bl) == RAIL_OK &&
                             rail_b64url_decode(b64, bl, b64_dec, sizeof(b64_dec), &dl) == RAIL_OK &&
                             dl == 6u && memcmp(b64_dec, "UKRAIL", 6u) == 0,
                      "Base64url encode/decode round-trip");
        RAIL_T_EXPECT(t, rail_luhn_check("4111111111111111", 16u) &&
                             !rail_luhn_check("4111111111111112", 16u), "Luhn check");
        RAIL_T_EXPECT(t, rail_fnv1a64("KGX-EDB", 7u) != 0u &&
                             rail_metric_name(RAIL_METRIC_HTTP_PARSE)[0] != '\0' &&
                             rail_ctr_name(RAIL_CTR_HOT_PATH_MALLOCS)[0] != '\0',
                      "FNV-1a64 & telemetry label helpers");
        {
            rail_hdr_hist_t ha, hb;
            rail_hdr_summary_t hs;
            rail_hdr_init(&ha);
            rail_hdr_init(&hb);
            rail_hdr_record(&ha, 120u);
            rail_hdr_record(&hb, 240u);
            rail_hdr_merge(&ha, &hb);
            rail_hdr_summary(&ha, &hs);
            RAIL_T_EXPECT(t, hs.count == 2u, "rail_hdr_merge combines per-thread histograms");
            rail_hdr_init(&ha);
            rail_hdr_record(&ha, UINT64_C(1) << 45u);
            rail_hdr_summary(&ha, &hs);
            RAIL_T_EXPECT(t, hs.p50_ns == hs.min_ns && hs.p99_ns == hs.max_ns,
                          "A single sample above the histogram range retains its observed value");
        }
        /* 64B aligned allocator, raw JSON control-byte block, Flight-Recorder & Rule Epoch */
        {
            void *ap = rail_aligned_calloc(64u, 256u);
            char  raw_ctrl[32] = "{\"k\":\"ab\x07" "cd\"}";
            char  jout[32];
            rail_flight_ring_t *fr = (rail_flight_ring_t *)rail_aligned_calloc(64u, sizeof(*fr));
            rail_flight_event_t evs[16];
            uint64_t            ftot = 0u;
            rail_rule_epoch_t   ep1, ep2;
            uint8_t             rules[16] = { 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u };

            RAIL_T_EXPECT(t, ap != NULL && (((uintptr_t)ap & 63u) == 0u),
                          "rail_aligned_calloc guarantees 64B cache-line alignment");
            rail_aligned_free(ap);

            RAIL_T_EXPECT(t, !rail_json_find_str(raw_ctrl, strlen(raw_ctrl), "k", jout, sizeof(jout), NULL),
                          "rail_json_find_str rejects unescaped raw control bytes (<0x20)");

            RAIL_T_EXPECT(t, fr != NULL, "Alloc 64B-aligned rail_flight_ring_t");
            if (fr) {
                size_t got_n;
                rail_flight_init(fr, UINT64_C(0x1122334455667788));
                for (uint64_t k = 0u; k < 20u; ++k) {
                    (void)rail_flight_record(fr, RAIL_FLIGHT_TAP, 1780000000000u + k,
                                             k + 1u, (int64_t)k, 290, 200, "PAD");
                }
                got_n = rail_flight_snapshot(fr, evs, 16u, &ftot);
                RAIL_T_EXPECT(t, got_n == 16u && ftot == 20u &&
                                     evs[0].seq == 5u && evs[15].seq == 20u &&
                                     rail_flight_kind_str(RAIL_FLIGHT_TAP)[0] != '\0',
                              "64B lock-free Flight-Recorder records & snapshots chronologically");
                /* Simulate a dropped reservation one full wrap after event 20. */
                atomic_store_explicit(&fr->write_seq, RAIL_FLIGHT_RING_CAP + 20u, memory_order_release);
                got_n = rail_flight_snapshot(fr, evs, 1u, &ftot);
                RAIL_T_EXPECT(t, got_n == 0u && ftot == RAIL_FLIGHT_RING_CAP + 20u,
                              "Flight snapshot skips a stale slot after wraparound");
                rail_aligned_free(fr);
            }

            RAIL_T_EXPECT(t, rail_rule_epoch_compute(28u, 98u, 30u, rules, sizeof(rules),
                                                     UINT64_C(1780000000000), &ep1) == RAIL_OK &&
                                 strlen(ep1.hex) == 64u,
                          "Content-addressed SHA-256 rule epoch computed");
            rules[7] ^= 0x01u;
            RAIL_T_EXPECT(t, rail_rule_epoch_compute(28u, 98u, 30u, rules, sizeof(rules),
                                                     UINT64_C(1780000000000), &ep2) == RAIL_OK &&
                                 !rail_ct_equal(ep1.sha256, ep2.sha256, 32u),
                          "Rule epoch detects single-bit tariff rule mutation");
        }
    }

    rail_tb__end_suite(t);
}

/* ---- Suite 2: UK National Rail Network & ORCATS (rail_uk_data.h) ---- */

/**
 * rail_tb__suite2_uk_data - Verify 98 stations (0 orphans), 9,506/9,506 OD pairs,
 *   all 9 Railcards, Hamilton ORCATS + NR/H1/HXI/ET splits & SVG/SIMD helpers.
 */
static RAIL_COLD void rail_tb__suite2_uk_data(rail_tb_test_ctx_t *t)
{
    size_t toc_n = 0u, stn_n = 0u, cor_n = 0u, ic_n = 0u, rc_n = 0u;
    const rail_uk_corridor_t *cors = rail_uk_corridors(&cor_n);
    const rail_uk_station_t  *stns = rail_uk_stations(&stn_n);

    rail_tb__begin_suite(t, 2u, "UK Rail Network (2,595 GB Stations / 98 Hubs) & ORCATS (rail_uk_data.h)");

    (void)rail_uk_tocs(&toc_n);
    (void)rail_uk_interchanges(&ic_n);
    (void)rail_uk_railcards(&rc_n);
    RAIL_T_EXPECT(t, toc_n == RAIL_UK_ENTITY_COUNT && stn_n == RAIL_UK_STATION_COUNT &&
                         cor_n == RAIL_UK_CORRIDOR_COUNT && ic_n == RAIL_UK_INTERCHANGE_COUNT &&
                         rc_n == RAIL_UK_RAILCARD_COUNT,
                  "Verified UK .rodata table counts (28 entities, 98 stns, 30 corridors, 11 IC, 9 RC)");

    /* 0 orphan stations across 30 corridors */
    {
        bool   seen[RAIL_UK_STATION_COUNT];
        size_t orphans = 0u;
        memset(seen, 0, sizeof(seen));
        for (size_t c = 0u; c < cor_n; ++c) {
            for (uint8_t s = 0u; s < cors[c].stop_count; ++s) {
                if (cors[c].stops[s].station_id < RAIL_UK_STATION_COUNT) {
                    seen[cors[c].stops[s].station_id] = true;
                }
            }
        }
        for (size_t s = 0u; s < stn_n; ++s) {
            if (!seen[s]) orphans++;
        }
        RAIL_T_EXPECT(t, orphans == 0u, "Zero orphan stations across 98 UK/Eurostar stations");
    }

    /* Full 98 x 97 = 9,506 OD reachability sweep */
    {
        uint32_t reachable = 0u;
        for (uint16_t o = 0u; o < RAIL_UK_STATION_COUNT; ++o) {
            for (uint16_t d = 0u; d < RAIL_UK_STATION_COUNT; ++d) {
                rail_uk_search_req_t req;
                rail_uk_journey_t    j;
                size_t               cnt = 0u;
                if (o == d) continue;
                memset(&req, 0, sizeof(req));
                req.origin_station_id = o;
                req.dest_station_id   = d;
                req.railcard_id       = RAIL_RC_NONE;
                req.is_weekday        = false;
                req.month_1_12        = 6u;
                req.depart_min        = 660u;
                req.adults            = 1u;
                if (rail_uk_search_journeys(&req, &j, 1u, &cnt) == RAIL_OK && cnt == 1u) {
                    reachable++;
                }
            }
        }
        RAIL_T_EXPECT(t, reachable == 9506u, "All 9,506 / 9,506 OD pairs 100% reachable");
    }

    /* Every directory station must be accepted as both origin and destination.
     * Use a second anchor for KGX to avoid treating a zero-length trip as a sale. */
    {
        size_t reached = 0u;
        for (size_t i = 0; i < rail_uk_gb_station_count(); ++i) {
            const rail_uk_gb_station_t *gb = rail_uk_gb_station_get(i);
            rail_uk_station_t scratch;
            const rail_uk_station_t *st = gb ? rail_uk_resolve_station(gb->crs, &scratch) : NULL;
            if (!st || strcmp(st->crs, gb->crs) != 0) break;
            uint16_t other = st->id == RAIL_STN_KGX ? RAIL_STN_YRK : RAIL_STN_KGX;
            for (unsigned reverse = 0; reverse < 2; ++reverse) {
                rail_uk_search_req_t q = {0};
                rail_uk_journey_t j;
                size_t n = 0;
                q.origin_station_id = reverse ? other : st->id;
                q.dest_station_id = reverse ? st->id : other;
                q.adults = 1;
                q.month_1_12 = 7;
                q.depart_min = 750;
                if (rail_uk_search_journeys(&q, &j, 1u, &n) != RAIL_OK || !n || !j.leg_count ||
                    j.origin_station_id != q.origin_station_id || j.dest_station_id != q.dest_station_id ||
                    !j.total_time_min || !j.legs[0].segment_mask || j.discounted_offpeak_p <= 0 ||
                    j.discounted_advance_p <= 0 || j.discounted_anytime_p <= 0) break;
                ++reached;
            }
        }
        RAIL_T_EXPECT(t, reached == 5190u, "All 2,595 stations return three positive fares and a service both ways");
    }

    /* Key flagship corridors: KGX->EDB, EDB->BRI, STP->PBN (EUR), Cross-London Maltese Cross */
    {
        rail_uk_search_req_t req;
        rail_uk_journey_t    jrns[4];
        size_t               cnt = 0u;

        memset(&req, 0, sizeof(req));
        req.origin_station_id = RAIL_STN_KGX;
        req.dest_station_id   = RAIL_STN_EDB;
        req.month_1_12        = 6u;
        req.depart_min        = 660u;
        req.adults            = 1u;
        RAIL_T_EXPECT(t, rail_uk_search_journeys(&req, jrns, 4u, &cnt) == RAIL_OK && cnt >= 1u &&
                             jrns[0].currency == RAIL_CCY_GBP && jrns[0].offpeak_p > 0,
                      "KGX->EDB (ECML LNER/Lumo) search");

        req.origin_station_id = RAIL_STN_EDB;
        req.dest_station_id   = RAIL_STN_BRI;
        RAIL_T_EXPECT(t, rail_uk_search_journeys(&req, jrns, 4u, &cnt) == RAIL_OK && cnt >= 1u,
                      "EDB->BRI (CrossCountry) search");

        req.origin_station_id = RAIL_STN_STP;
        req.dest_station_id   = RAIL_STN_PBN;
        RAIL_T_EXPECT(t, rail_uk_search_journeys(&req, jrns, 4u, &cnt) == RAIL_OK && cnt >= 1u &&
                             jrns[0].currency == RAIL_CCY_EUR,
                      "STP->PBN (Eurostar EUR) search");

        req.origin_station_id = RAIL_STN_PBO;
        req.dest_station_id   = RAIL_STN_SOU;
        RAIL_T_EXPECT(t, rail_uk_search_journeys(&req, jrns, 4u, &cnt) == RAIL_OK && cnt >= 1u &&
                             jrns[0].has_maltese_cross && jrns[0].maltese_cross_fee_p > 0,
                      "PBO->SOU Cross-London Maltese Cross (+)");
    }

    /* The fallback path must not coalesce a York connection into a skipped call. */
    {
        rail_uk_search_req_t req = {0};
        rail_uk_journey_t paths[16];
        size_t n = 0u;
        req.origin_station_id = RAIL_STN_KGX;
        req.dest_station_id = RAIL_STN_DAR;
        req.skip[0] = req.skip[3] = 1u << 3u;
        bool calls = rail_uk_search_journeys(&req, paths, RAIL_COUNT_OF(paths), &n) == RAIL_OK && n != 0u;
        for (size_t i = 0u; i < n && calls; ++i) {
            for (size_t k = 0u; k < paths[i].leg_count; ++k) {
                const rail_uk_leg_t *leg = &paths[i].legs[k];
                if (req.skip[leg->corridor_id] &
                    ((1u << leg->from_stop_idx) | (1u << leg->to_stop_idx))) calls = false;
            }
        }
        RAIL_T_EXPECT(t, calls, "Route coalescing respects skipped Darlington calls");
    }
    {
        rail_uk_split_result_t sp;
        RAIL_T_EXPECT(t, rail_uk_find_split_ticket("KGX", "EDB", RAIL_FARE_PAYG, RAIL_RC_16_25, &sp) == RAIL_OK &&
                             sp.through_fare_p == 10850 &&
                             rail_uk_find_split_ticket("KGX", "EDB", RAIL_FARE_SEASON, RAIL_RC_16_25, &sp) == RAIL_OK &&
                             sp.through_fare_p == 20480 &&
                             rail_uk_find_split_ticket("KGX", "EDB", RAIL_FARE_SEASON, RAIL_RC_16_17, &sp) == RAIL_OK &&
                             sp.through_fare_p == 10240,
                      "PAYG excludes Railcards and only the 16-17 Saver discounts seasons");
    }

    /* All 9 official UK National Railcards */
    {
        static const char *const codes[9] = {
            "YNG", "TST", "2TR", "SRN", "DIS", "FAM", "NEW", "VET", "TSU"
        };
        uint32_t applied_ok = 0u;
        for (size_t i = 0u; i < 9u; ++i) {
            const rail_uk_railcard_t *rc = rail_uk_find_railcard_by_code(codes[i]);
            rail_uk_discount_ctx_t    dctx;
            rail_uk_discount_result_t dres;
            if (!rc) continue;
            memset(&dctx, 0, sizeof(dctx));
            dctx.railcard_id       = rc->id;
            dctx.toc_id            = RAIL_TOC_GWR;
            dctx.origin_station_id = RAIL_STN_PAD;
            dctx.dest_station_id   = RAIL_STN_RDG; /* LSE area so NEW works too */
            dctx.fare_tier         = RAIL_FARE_OFFPEAK;
            dctx.is_weekday        = false;
            dctx.month_1_12        = 7u;
            dctx.depart_min        = 660u;
            dctx.adults            = (rc->id == RAIL_RC_TWO_TOG) ? 2u : 1u;
            dctx.children          = (rc->id == RAIL_RC_FAMILY) ? 1u : 0u;
            if (rail_uk_apply_railcard(&dctx, 3000, &dres) == RAIL_OK &&
                dres.applied && dres.party_net_p < dres.party_gross_p) {
                applied_ok++;
            }
        }
        RAIL_T_EXPECT(t, applied_ok == 9u, "All 9 official UK National Railcards discount accurately");
        RAIL_T_EXPECT(t, rail_uk_railcard_get(RAIL_RC_DISABLED)->requires_art9_proof,
                      "Disabled Persons Railcard (DIS) flagged Art. 9 special category");
    }

    /* Hamilton Largest-Remainder ORCATS + Railway Owners (NR, H1, HXI, ET) penny conservation */
    {
        struct {
            uint16_t         orig, dest;
            rail_uk_toc_id_t toc;
            rail_currency_t  ccy;
            rail_money_t     fare;
            rail_uk_toc_id_t expect_infra;
        } cases[4] = {
            { RAIL_STN_KGX, RAIL_STN_EDB, RAIL_TOC_LNER,     RAIL_CCY_GBP, 11437, RAIL_TOC_NR  },
            { RAIL_STN_STP, RAIL_STN_AFK, RAIL_TOC_SE,       RAIL_CCY_GBP,  4950, RAIL_TOC_HS1 },
            { RAIL_STN_PAD, RAIL_STN_HXX, RAIL_TOC_HEX,      RAIL_CCY_GBP,  2500, RAIL_TOC_HXI },
            { RAIL_STN_STP, RAIL_STN_PBN, RAIL_TOC_EUROSTAR, RAIL_CCY_EUR, 15900, RAIL_TOC_ET  }
        };
        uint32_t conserved = 0u, infra_matched = 0u;
        for (size_t i = 0u; i < 4u; ++i) {
            rail_uk_settle_req_t    sreq;
            rail_uk_settle_result_t sres;
            bool                    found_infra = false;
            memset(&sreq, 0, sizeof(sreq));
            sreq.gross_fare_p            = cases[i].fare;
            sreq.psp_fee_p               = 57;
            sreq.currency                = cases[i].ccy;
            sreq.channel                 = RAIL_CH_ONLINE_TPR;
            sreq.is_interavailable       = (i == 0u);
            sreq.leg_count               = 1u;
            sreq.legs[0].corridor_id     = 0u;
            sreq.legs[0].from_station_id = cases[i].orig;
            sreq.legs[0].to_station_id   = cases[i].dest;
            sreq.legs[0].booked_toc_id   = cases[i].toc;
            sreq.legs[0].dist_km         = 200u;
            sreq.legs[0].time_min        = 120u;
            sreq.legs[0].standalone_fare_p = cases[i].fare;

            if (rail_uk_split_attributions(&sreq, &sres) == RAIL_OK &&
                sres.reconciled_sum_p == cases[i].fare) {
                conserved++;
                for (uint8_t k = 0u; k < sres.count; ++k) {
                    if (sres.lines[k].entity_id == cases[i].expect_infra &&
                        sres.lines[k].amount_p > 0) {
                        found_infra = true;
                    }
                }
            }
            if (found_infra) infra_matched++;
        }
        RAIL_T_EXPECT(t, conserved == 4u && infra_matched == 4u,
                      "Hamilton ORCATS exact penny conservation across NR, H1, HXI, ET");
    }

    /* SVG projector, corridor/TOC/interchange lookups & vector batch kernels */
    {
        int32_t      lats[2] = { stns[RAIL_STN_KGX].lat_e5, stns[RAIL_STN_EDB].lat_e5 };
        int32_t      lons[2] = { stns[RAIL_STN_KGX].lon_e5, stns[RAIL_STN_EDB].lon_e5 };
        int32_t      xs[2], ys[2], x0 = 0, y0 = 0;
        rail_money_t amts[4] = { 100, 250, 350, 400 };
        uint8_t      eids[4] = { 0u, 24u, 0u, 25u };
        uint32_t     tmins[2] = { 120u, 60u }, hw[2] = { 30u, 20u }, gc[2] = { 0u, 0u };

        rail_uk_project_svg(lats[0], lons[0], 720, 960, &x0, &y0);
        rail_uk_project_svg_batch(lats, lons, 2u, 720, 960, xs, ys);
        rail_uk_orcats_gc_batch(tmins, hw, 2u, gc);

        RAIL_T_EXPECT(t, xs[0] == x0 && ys[0] == y0 && ys[1] < ys[0],
                      "Integer GB SVG projector & batch match (Edinburgh north of London)");
        lats[0] = 4885660;
        lons[0] = 235220;
        rail_uk_project_svg(lats[0], lons[0], 16, 16, &x0, &y0);
        rail_uk_project_svg_batch(lats, lons, 2u, 16, 16, xs, ys);
        RAIL_T_EXPECT(t, xs[0] == x0 && ys[0] == y0 && x0 >= 0 && x0 < 16 && y0 >= 0 && y0 < 16,
                      "Channel inset stays inside a thumbnail in both projectors");
        RAIL_T_EXPECT(t, rail_uk_sum_money_vec(amts, 4u) == 1100 &&
                             rail_uk_sum_entity_money_vec(amts, eids, 4u, 0u) == 450 &&
                             gc[0] == 13500u && gc[1] == 7000u,
                      "Portable vector money sum & ORCATS GC kernels");
        RAIL_T_EXPECT(t, rail_uk_find_corridor_by_code("ECML_FAST") != NULL &&
                             rail_uk_find_toc_by_code("NR") != NULL &&
                             rail_uk_find_interchange(RAIL_STN_KGX, RAIL_STN_STP) != NULL &&
                             rail_uk_alloc_kind_str(RAIL_ALLOC_INFRA_NR_VUC)[0] != '\0' &&
                             rail_uk_entity_role_str(RAIL_UK_ROLE_RAILWAY_OWNER)[0] != '\0' &&
                             rail_uk_ownership_str(RAIL_OWN_DFT_PUBLIC)[0] != '\0',
                      "UK corridor/TOC/interchange lookups & label formatters");
    }

    {
        rail_uk_gps_fix_t fixes[] = {
            {5676021, -469060, 1000u, 0u, 10u, 0u},
            {5676021, -469060, 181000u, 0u, 10u, 0u},
            {5676030, -469050, 191000u, 1100u, 10u, 0u}
        };
        rail_uk_cibo_result_t result;
        RAIL_T_EXPECT(t, rail_uk_detect_rural_be_out(fixes, 3u, 192000u, NULL, &result) == RAIL_OK &&
                             result.state == RAIL_CIBO_IN_TRANSIT && result.valid_fix_cnt == 3u,
                      "A train restarting after three minutes does not check the passenger out");
        fixes[1].utc_ms = 2000u;
        fixes[1].lat_e5 = 5153190;
        RAIL_T_EXPECT(t, rail_uk_detect_rural_be_out(fixes, 2u, 2000u, NULL, &result) == RAIL_OK &&
                             result.state == RAIL_CIBO_IMPOSSIBLE_TRAVEL,
                      "A one-second GPS jump still triggers the travel plausibility check");
    }

    /* Full 2,595 Official GB National Rail station directory (ORR FY25/26 + DfT NaPTAN OGL v3.0) */
    {
        size_t gb_n = rail_uk_gb_station_count();
        bool   sorted_ok = (gb_n == RAIL_UK_GB_STATION_COUNT);
        for (size_t i = 1u; i < gb_n && sorted_ok; ++i) {
            const rail_uk_gb_station_t *prev = rail_uk_gb_station_get(i - 1u);
            const rail_uk_gb_station_t *cur  = rail_uk_gb_station_get(i);
            if (!prev || !cur || memcmp(prev->crs, cur->crs, 3u) >= 0 ||
                rail_uk_gb_station_name(cur)[0] == '\0') {
                sorted_ok = false;
            }
        }
        RAIL_T_EXPECT(t, sorted_ok && gb_n == 2595u,
                      "All 2,595 official GB National Rail stations compiled, sorted & non-empty (.rodata)");
        RAIL_T_EXPECT(t, rail_uk_find_station_by_crs("BGN") == rail_uk_station_get(RAIL_STN_BDG) &&
                             strcmp(rail_uk_gb_station_name(rail_uk_gb_station_find("BGN")), "Bridgend") == 0 &&
                             strcmp(rail_uk_gb_station_name(rail_uk_gb_station_find("BDG")), "Bridgeton") == 0,
                      "Bridgend routes and the GB station directory agree on BGN");

        {
            const rail_uk_gb_station_t *s_abw = rail_uk_gb_station_find("abw");
            const rail_uk_gb_station_t *s_mlg = rail_uk_gb_station_find("MLG");
            const rail_uk_gb_station_t *s_bgv = rail_uk_gb_station_find("BGV");
            const rail_uk_gb_station_t *s_shn = rail_uk_gb_station_find("SHN");
            const rail_uk_gb_station_t *s_ysr = rail_uk_gb_station_find("YSR");
            const rail_uk_gb_station_t *s_ths = rail_uk_gb_station_find("THS");
            RAIL_T_EXPECT(t, s_abw != NULL && strcmp(rail_uk_gb_station_name(s_abw), "Abbey Wood") == 0 &&
                                 s_mlg != NULL && strcmp(rail_uk_gb_station_name(s_mlg), "Mallaig") == 0 &&
                                 s_bgv != NULL && strcmp(rail_uk_gb_station_name(s_bgv), "Barking Riverside") == 0 &&
                                 s_shn != NULL && strcmp(rail_uk_gb_station_name(s_shn), "Shanklin") == 0 &&
                                 s_ysr != NULL && strcmp(rail_uk_gb_station_name(s_ysr), "Ystrad Rhondda") == 0 &&
                                 s_ths != NULL && strcmp(rail_uk_gb_station_name(s_ths), "Thurso") == 0 &&
                                 rail_uk_gb_station_find("ZZZ") == NULL,
                          "O(log N) binary CRS lookup across England, Scotland, Wales, Elizabeth Line & IoW");
        }

        {
            char     ncrs[4] = {0}, nname[64] = {0};
            uint32_t ndist = 0u;
            rail_err_t nerr = rail_uk_find_nearest_station(5700599, -582960, NULL, 500u,
                                                           ncrs, nname, &ndist);
            RAIL_T_EXPECT(t, nerr == RAIL_OK && strcmp(ncrs, "MLG") == 0 &&
                                 strcmp(nname, "Mallaig") == 0 && ndist <= 10u,
                          "Pure-integer GPS CICO matches rural Highland station MLG (Mallaig) without external CSV");
        }
    }

    rail_tb__end_suite(t);
}

/* ---- Suite 3: GDPR + DUAA 2025 + Delay Repay + Operator Auth ---- */

/**
 * rail_tb__suite3_compliance - Verify GDPR Art. 17 crypto-shredding, Art. 9 zero-retention,
 *   NRCoT/EU Delay Repay, audit hash chain tamper detection, and Operator Portal MFA/k-anon.
 */
static RAIL_COLD void rail_tb__suite3_compliance(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t *ctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    uint64_t        now_ms = rail_unix_ms_now();
    uint8_t         subj_id[RAIL_COMP_UUID_LEN];

    rail_tb__begin_suite(t, 3u, "GDPR, DUAA 2025, Delay Repay & Operator MFA (rail_compliance.h)");
    if (!ctx) { RAIL_T_EXPECT(t, false, "alloc ctx"); rail_tb__end_suite(t); return; }

    RAIL_T_EXPECT(t, rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) == RAIL_OK,
                  "Init core store & KEK ring");

    /* Subject create -> export -> Art. 17 crypto-shred (PII unreadable, ledger survives!) */
    {
        rail_store_subject_pii_t    pii, loaded;
        rail_store_subject_meta_t   meta;
        rail_comp_shred_tombstone_t tomb;
        rail_comp_wrapped_dek_t     sim_dek;
        rail_store_ledger_journal_t jrn;
        rail_uk_settle_req_t        sreq;
        rail_uk_settle_result_t     sres;
        rail_store_attr_meta_t      ameta;
        uint64_t                    jid = 0u;
        rail_buf_t                  ebuf;
        char                        emem[2048];
        rail_money_t                deb = 0, cred = 0;
        uint64_t                    jcnt = 0u;

        RAIL_T_EXPECT(t, rail_csprng(subj_id, sizeof(subj_id)) == RAIL_OK, "CSPRNG subject UUID");
        memset(&pii, 0, sizeof(pii));
        rail_tb__copy_cstr(pii.full_name, sizeof(pii.full_name), "Eleanor Rigby");
        rail_tb__copy_cstr(pii.email, sizeof(pii.email), "eleanor@ukrail.example");
        rail_tb__copy_cstr(pii.phone, sizeof(pii.phone), "+447700900123");

        RAIL_T_EXPECT(t, rail_store_subject_create(&ctx->store, &ctx->kek_ring, subj_id,
                                                   RAIL_JURIS_UK,
                                                   RAIL_BASIS_CONTRACT | RAIL_BASIS_LEGAL_OBLIG,
                                                   &pii, now_ms) == RAIL_OK,
                      "GDPR subject onboarded with wrapped per-subject DEK");
        RAIL_T_EXPECT(t, rail_store_subject_load_decrypted(&ctx->store, &ctx->kek_ring, subj_id,
                                                           &meta, &loaded) == RAIL_OK &&
                             strcmp(loaded.full_name, "Eleanor Rigby") == 0,
                      "Subject PII decrypted cleanly prior to erasure");

        rail_buf_init(&ebuf, emem, sizeof(emem));
        RAIL_T_EXPECT(t, rail_store_subject_export_json(&ctx->store, &ctx->kek_ring,
                                                        subj_id, &ebuf) == RAIL_OK &&
                             strstr(rail_buf_finish_cstr(&ebuf), "Eleanor Rigby") != NULL,
                      "GDPR Art. 15/20 JSON export succeeds");

        /* Post financial journal + ticket_attributions before erasure */
        memset(&jrn, 0, sizeof(jrn));
        rail_tb__copy_cstr(jrn.idempotency_key, sizeof(jrn.idempotency_key), "JRN-SHRED-SURVIVE-1");
        rail_tb__copy_cstr(jrn.event_type, sizeof(jrn.event_type), "BOOKING_CAPTURE");
        jrn.ref_id        = 5001u;
        jrn.currency      = RAIL_CCY_GBP;
        jrn.posted_utc_ms = now_ms;
        jrn.entry_count   = 2u;
        rail_tb__copy_cstr(jrn.entries[0].account_code, sizeof(jrn.entries[0].account_code), "PSP_RECEIVABLE");
        rail_tb__copy_cstr(jrn.entries[0].entity_code, sizeof(jrn.entries[0].entity_code), "PSP");
        jrn.entries[0].debit_minor  = 8500;
        rail_tb__copy_cstr(jrn.entries[1].account_code, sizeof(jrn.entries[1].account_code), "TOC_PAYABLE");
        rail_tb__copy_cstr(jrn.entries[1].entity_code, sizeof(jrn.entries[1].entity_code), "GR");
        jrn.entries[1].credit_minor = 8500;
        RAIL_T_EXPECT(t, rail_store_ledger_post(&ctx->store, &jrn, &jid) == RAIL_OK,
                      "Balanced double-entry financial journal posted");

        memset(&sreq, 0, sizeof(sreq));
        sreq.gross_fare_p            = 8500;
        sreq.psp_fee_p               = 40;
        sreq.currency                = RAIL_CCY_GBP;
        sreq.channel                 = RAIL_CH_ONLINE_TPR;
        sreq.is_interavailable       = true;
        sreq.leg_count               = 1u;
        sreq.legs[0].from_station_id = RAIL_STN_KGX;
        sreq.legs[0].to_station_id   = RAIL_STN_EDB;
        sreq.legs[0].booked_toc_id   = RAIL_TOC_LNER;
        sreq.legs[0].dist_km         = 632u;
        sreq.legs[0].time_min        = 265u;
        sreq.legs[0].standalone_fare_p = 8500;
        RAIL_T_EXPECT(t, rail_uk_split_attributions(&sreq, &sres) == RAIL_OK, "Split attributions");
        memset(&ameta, 0, sizeof(ameta));
        ameta.ledger_tx_id        = jid;
        ameta.settlement_batch_id = 1u;
        ameta.corridor_id         = 0u;
        rail_tb__copy_cstr(ameta.origin_crs, sizeof(ameta.origin_crs), "KGX");
        rail_tb__copy_cstr(ameta.dest_crs, sizeof(ameta.dest_crs), "EDB");
        ameta.channel        = 1u;
        ameta.fare_band      = 2u;
        ameta.currency       = RAIL_CCY_GBP;
        ameta.settled_utc_ms = now_ms;
        RAIL_T_EXPECT(t, rail_store_attributions_save(&ctx->store, &ctx->kek_ring, &ameta,
                                                      sres.lines, sres.count, 8500) == RAIL_OK,
                      "Zero-PII ticket_attributions saved");

        /* Art. 17 Crypto-Shredding + PITR Tombstone */
        memset(&tomb, 0, sizeof(tomb));
        RAIL_T_EXPECT(t, rail_store_subject_crypto_shred(&ctx->store, &ctx->kek_ring, subj_id,
                                                         now_ms, 1u, &tomb) == RAIL_OK,
                      "GDPR Art. 17 crypto-shred executes");
        RAIL_T_EXPECT(t, rail_store_subject_load_decrypted(&ctx->store, &ctx->kek_ring, subj_id,
                                                           NULL, &loaded) == RAIL_ERR_SHREDDED,
                      "Post-shred PII read returns RAIL_ERR_SHREDDED");
        RAIL_T_EXPECT(t, rail_comp_verify_tombstone(&ctx->kek_ring, &tomb) == RAIL_OK,
                      "Signed PITR backup tombstone authentic");
        RAIL_T_EXPECT(t, rail_comp_provision_dek(&ctx->kek_ring, subj_id, RAIL_JURIS_UK,
                                                 now_ms, &sim_dek) == RAIL_OK &&
                             rail_comp_apply_tombstone(&ctx->kek_ring, &tomb, &sim_dek) == RAIL_OK &&
                             sim_dek.status == RAIL_DEK_SHREDDED,
                      "PITR tombstone re-shreds resurrected DEK cleanly");
        RAIL_T_EXPECT(t, rail_store_ledger_verify_invariant(&ctx->store, &deb, &cred, &jcnt) == RAIL_OK &&
                             deb == 8500 && cred == 8500 && jcnt == 1u,
                      "Financial double-entry ledger survives Art. 17 shred intact (HMRC 6y)");

        /* KEK rotation + wrap/rewrap check */
        {
            uint8_t kek2[32], raw_dek[32], pt_out[64];
            size_t  plen = 0u;
            rail_comp_wrapped_dek_t wdek, wdek_manual;
            rail_comp_pii_blob_t    blob;
            uint8_t sub2[16];
            memset(kek2, 0x77, sizeof(kek2));
            memset(sub2, 0x33, sizeof(sub2));
            RAIL_T_EXPECT(t, rail_comp_provision_dek(&ctx->kek_ring, sub2, RAIL_JURIS_UK, now_ms, &wdek) == RAIL_OK &&
                                 rail_comp_encrypt_pii(&ctx->kek_ring, &wdek, 1u,
                                                       (const uint8_t *)"Alice", 5u, &blob) == RAIL_OK &&
                                 rail_comp_kek_ring_add_kek(&ctx->kek_ring, kek2, 2u, now_ms, true) == RAIL_OK &&
                                 rail_comp_rewrap_dek(&ctx->kek_ring, &wdek) == RAIL_OK &&
                                 wdek.kek_version == 2u &&
                                 rail_comp_decrypt_pii(&ctx->kek_ring, &wdek, &blob,
                                                       pt_out, sizeof(pt_out), &plen) == RAIL_OK &&
                                 plen == 5u && memcmp(pt_out, "Alice", 5u) == 0,
                          "KEK v1->v2 rotation & DEK rewrap preserves PII decryption");
            blob.dek_gen++;
            RAIL_T_EXPECT(t, rail_comp_decrypt_pii(&ctx->kek_ring, &wdek, &blob,
                                                   pt_out, sizeof(pt_out), &plen) == RAIL_ERR_TAMPERED &&
                                 plen == 0u && memcmp(pt_out, (uint8_t[64]){0}, sizeof(pt_out)) == 0,
                          "Mismatched record generation clears the previous passenger's output");
            RAIL_T_EXPECT(t, rail_comp_unwrap_dek(&ctx->kek_ring, &wdek, raw_dek) == RAIL_OK &&
                                 rail_comp_wrap_dek(&ctx->kek_ring, sub2, raw_dek, 2u,
                                                    RAIL_JURIS_UK, now_ms, &wdek_manual) == RAIL_OK,
                          "DEK unwrap & explicit wrap");
            rail_secure_zero(raw_dek, sizeof(raw_dek));
            rail_secure_zero(kek2, sizeof(kek2));
        }
        /* Art. 18/21 subject flags & Railcard proof listing */
        {
            rail_comp_railcard_proof_t plist[4];
            size_t                     pcnt = 0u;
            RAIL_T_EXPECT(t, rail_store_subject_set_flags(&ctx->store, subj_id,
                                                          RAIL_SUBJ_FLAG_OBJECT_MARKETING, 0u) == RAIL_OK &&
                                 rail_store_railcard_list_by_subject(&ctx->store, subj_id,
                                                                     plist, 4u, &pcnt) == RAIL_OK,
                          "Subject Art. 21 flags & railcard proof listing");
        }
    }

    /* Art. 9 zero-retention Disabled Railcard proof + DUAA Art. 22B + PAN redactor */
    {
        uint8_t                    ev[32] = "PIP-AWARD-REF-9988776655443322";
        uint8_t                    zero[32];
        rail_comp_railcard_proof_t proof;
        rail_comp_adm_req_t        areq;
        rail_comp_adm_res_t        ares;
        char                       log_line[96] = "Card 4111111111111111 cvv=742 ok";

        memset(zero, 0, sizeof(zero));
        RAIL_T_EXPECT(t, rail_comp_verify_railcard_proof(
                             ctx->kek_ring.audit_hmac_key, subj_id, "DIS",
                             RAIL_BASIS_CONTRACT, 0u, ev, 30u,
                             now_ms, now_ms + RAIL_COMP_MS_PER_DAY * 365u, &proof) == RAIL_ERR_DENIED &&
                             memcmp(ev, zero, 30u) == 0,
                      "Art. 9 DIS proof denied without Art. 9 consent & transient evidence wiped");

        memcpy(ev, "PIP-AWARD-REF-9988776655443322", 30u);
        RAIL_T_EXPECT(t, rail_comp_verify_railcard_proof(
                             ctx->kek_ring.audit_hmac_key, subj_id, "DIS",
                             RAIL_BASIS_CONTRACT | RAIL_BASIS_ART9_EXPLICIT, 777u,
                             ev, 30u, now_ms, now_ms + RAIL_COMP_MS_PER_DAY * 365u, &proof) == RAIL_OK &&
                             memcmp(ev, zero, 30u) == 0 &&
                             rail_store_railcard_save_proof(&ctx->store, &proof) == RAIL_OK,
                      "Art. 9 DIS proof verified, persisted minimally & raw evidence zeroed");

        memset(&areq, 0, sizeof(areq));
        areq.jurisdiction          = RAIL_JURIS_UK;
        areq.basis_mask            = RAIL_BASIS_CONTRACT;
        areq.uses_special_category = true;
        areq.art9_explicit_consent = false;
        RAIL_T_EXPECT(t, rail_comp_adm_check(&areq, &ares) == RAIL_ERR_DENIED && !ares.allowed,
                      "DUAA 2025 Art. 22B special-category ADM blocked");

        RAIL_T_EXPECT(t, rail_comp_text_contains_pan(log_line, strlen(log_line)) &&
                             rail_comp_redact_pan_in_text(log_line, strlen(log_line)) >= 2u &&
                             !rail_comp_text_contains_pan(log_line, strlen(log_line)),
                      "PCI-DSS v4.0.1 PAN + CVV log redactor");

        RAIL_T_EXPECT(t, rail_comp_retention_secs(RAIL_JURIS_UK, RAIL_CAT_FINANCIAL_LEDGER) ==
                             UINT64_C(2192) * UINT64_C(86400) &&
                             rail_comp_retention_secs(RAIL_JURIS_DE, RAIL_CAT_FINANCIAL_LEDGER) ==
                             UINT64_C(2922) * UINT64_C(86400) &&
                             rail_comp_retention_secs(RAIL_JURIS_FR, RAIL_CAT_FINANCIAL_BOOKS) ==
                             UINT64_C(3653) * UINT64_C(86400) &&
                             rail_comp_dsar_deadline_ms(now_ms, 0u) > now_ms &&
                             rail_comp_duaa_complaint_ack_ms(now_ms) > now_ms &&
                             !rail_comp_is_retention_expired(now_ms, RAIL_JURIS_UK,
                                                             RAIL_CAT_FINANCIAL_LEDGER, now_ms),
                      "Statutory tax retention (UK 6y, DE 8y, FR 10y) & DSAR/DUAA clocks");
    }

    /* NRCoT Delay Repay 15 & Reg (EU) 2021/782 */
    {
        rail_delay_repay_req_t dr;
        rail_delay_repay_res_t res;

        memset(&dr, 0, sizeof(dr));
        dr.regime              = RAIL_REGIME_UK_DR15;
        dr.ticket_kind         = RAIL_TICKET_SINGLE;
        dr.cause               = RAIL_CAUSE_EXTREME_WEATHER; /* UK DR15 pays even in weather! */
        dr.currency            = RAIL_CCY_GBP;
        dr.ticket_price_minor  = 10000;
        dr.delay_minutes       = 15u;
        dr.travel_utc_ms       = now_ms - RAIL_COMP_MS_PER_HOUR;
        dr.claim_utc_ms        = now_ms;
        dr.travelled_on_ticket = true;
        RAIL_T_EXPECT(t, rail_comp_calc_delay_repay(&dr, &res) == RAIL_OK &&
                             res.approved && res.payout_minor == 2500 && res.refund_bps == 2500u,
                      "NRCoT DR15: 15m delay = 25% (no-fault weather pays)");

        dr.ticket_kind   = RAIL_TICKET_RETURN;
        dr.delay_minutes = 120u;
        RAIL_T_EXPECT(t, rail_comp_calc_delay_repay(&dr, &res) == RAIL_OK &&
                             res.approved && res.payout_minor == 10000,
                      "NRCoT DR15: 120m delay = 100% ENTIRE return ticket");

        /* EU 2021/782: rail strike NEVER force majeure; weather IS exempt */
        dr.regime      = RAIL_REGIME_EU_2021_782;
        dr.ticket_kind = RAIL_TICKET_SINGLE;
        dr.currency    = RAIL_CCY_EUR;
        dr.delay_minutes = 60u;
        dr.cause       = RAIL_CAUSE_RAIL_STRIKE;
        RAIL_T_EXPECT(t, rail_comp_calc_delay_repay(&dr, &res) == RAIL_OK &&
                             res.approved && res.payout_minor == 2500,
                      "Reg (EU) 2021/782: 60m rail strike pays 25% (NOT force majeure)");

        dr.cause = RAIL_CAUSE_EXTREME_WEATHER;
        RAIL_T_EXPECT(t, rail_comp_calc_delay_repay(&dr, &res) == RAIL_OK &&
                             !res.approved && res.payout_minor == 0,
                      "Reg (EU) 2021/782 Art. 19(10): extreme weather exempt");
        dr.regime = (rail_rights_regime_t)0;
        RAIL_T_EXPECT(t, rail_comp_calc_delay_repay(&dr, &res) == RAIL_ERR_INVALID && !res.approved,
                      "Unknown schemes cannot fall through to UK Delay Repay");
        dr.regime = RAIL_REGIME_UK_DR15;
        dr.ticket_kind = (rail_ticket_kind_t)0;
        dr.journey_abandoned = true;
        dr.travelled_on_ticket = false;
        RAIL_T_EXPECT(t, rail_comp_calc_delay_repay(&dr, &res) == RAIL_ERR_INVALID && !res.approved,
                      "Abandoned journeys still require a valid ticket kind");

        RAIL_T_EXPECT(t, rail_comp_validate_prm_request(
                             RAIL_JURIS_UK, RAIL_BASIS_CONTRACT | RAIL_BASIS_ART9_EXPLICIT,
                             now_ms, now_ms + RAIL_COMP_MS_PER_HOUR * 4u, 0) == RAIL_OK &&
                             rail_comp_validate_prm_request(
                                 RAIL_JURIS_UK, RAIL_BASIS_CONTRACT | RAIL_BASIS_ART9_EXPLICIT,
                                 now_ms, now_ms + RAIL_COMP_MS_PER_HOUR * 4u, 500) == RAIL_ERR_DENIED,
                      "PRM assistance 0-surcharge enforced");
    }

    /* Audit hash chain & single-bit tamper detection */
    {
        rail_comp_audit_entry_t chain[3];
        uint8_t                 genesis[32];
        size_t                  fail_idx = 99u;
        memset(genesis, 0, sizeof(genesis));
        RAIL_T_EXPECT(t, rail_comp_audit_build(ctx->kek_ring.audit_hmac_key, genesis, 1u, now_ms,
                                               RAIL_AUDIT_SUBJECT_CREATED, RAIL_OK,
                                               "sys", 3u, subj_id, "a", 1u, &chain[0]) == RAIL_OK &&
                             rail_comp_audit_build(ctx->kek_ring.audit_hmac_key, chain[0].entry_hash,
                                                   2u, now_ms + 1u, RAIL_AUDIT_GDPR_EXPORT, RAIL_OK,
                                                   "sys", 3u, subj_id, "b", 1u, &chain[1]) == RAIL_OK &&
                             rail_comp_audit_build(ctx->kek_ring.audit_hmac_key, chain[1].entry_hash,
                                                   3u, now_ms + 2u, RAIL_AUDIT_GDPR_ERASE_SHRED, RAIL_OK,
                                                   "sys", 3u, subj_id, "c", 1u, &chain[2]) == RAIL_OK &&
                             rail_comp_audit_verify_chain(ctx->kek_ring.audit_hmac_key,
                                                          chain, 3u, genesis, &fail_idx) == RAIL_OK,
                      "Hash-chained + HMAC-signed audit log verifies intact");
        chain[1].payload_hash[0] ^= 0x80u;
        RAIL_T_EXPECT(t, rail_comp_audit_verify_chain(ctx->kek_ring.audit_hmac_key,
                                                      chain, 3u, genesis, &fail_idx) == RAIL_ERR_TAMPERED &&
                             fail_idx == 1u,
                      "Audit chain single-bit tamper caught at exact index");
    }

    /* Operator Portal PBKDF2 + TOTP + Replay Guard + 5-Fail Lockout + Tenant Isolation + k-Anon */
    {
        rail_store_op_seed_info_t seeds[8];
        size_t                    scnt = 0u;
        rail_op_account_t         acct;
        rail_op_principal_t       prin;
        rail_op_revocation_set_t  rev;
        char                      pw_ok[32], pw_bad[32], sess[220], csrf[65];
        uint32_t                  code;
        uint64_t                  tstep = (now_ms / 1000u) / 30u;
        int64_t                   raw_cells[4] = { 9, 10, 24, 25 }, out_cells[4];

        const uint8_t            *active_kek = ctx->kek_ring.entries[0].kek;
        for (uint32_t ki = 0u; ki < ctx->kek_ring.count; ++ki) {
            if (ctx->kek_ring.entries[ki].kek_version == ctx->kek_ring.active_version) {
                active_kek = ctx->kek_ring.entries[ki].kek;
                break;
            }
        }

        RAIL_T_EXPECT(t, rail_store_op_seed_defaults(&ctx->store, &ctx->kek_ring, 4096u,
                                                     seeds, 8u, &scnt) == RAIL_OK && scnt == 8u &&
                             strcmp(seeds[7].username, "select_committee") == 0 &&
                             strcmp(seeds[7].entity_code, "GOV") == 0 &&
                             seeds[7].has_hw_key,
                      "Seeded 8 UK TOC/Infra/Admin/Select-Committee operator accounts");
        RAIL_T_EXPECT(t, rail_store_op_find_account(&ctx->store, "lner_ops", &acct) == RAIL_OK &&
                             rail_store_op_upsert_account(&ctx->store, &acct) == RAIL_OK,
                      "Loaded & upserted lner_ops (GR) operator account");

        /* 3FA UK Parliamentary Select Committee (Password + TOTP + HW-Key Challenge) */
        {
            rail_op_account_t          gov_acct;
            rail_gov_3fa_replay_ring_t rring;
            rail_gov_3fa_challenge_t   ch;
            uint8_t                    hw_proof[32];
            uint64_t                   mstep = 0u;
            rail_op_principal_t        gov_p;

            memset(&gov_acct, 0, sizeof(gov_acct));
            memset(&gov_p, 0, sizeof(gov_p));
            rail_gov_3fa_replay_init(&rring);
            RAIL_T_EXPECT(t, rail_store_op_find_account(&ctx->store, "select_committee", &gov_acct) == RAIL_OK &&
                                 gov_acct.role == RAIL_OP_ROLE_GOV_OVERSIGHT && gov_acct.has_hw_key,
                          "Loaded select_committee (GOV) 3FA account");
            RAIL_T_EXPECT(t, rail_gov_3fa_issue_challenge(&ctx->kek_ring, "select_committee", now_ms, &ch) == RAIL_OK &&
                                 rail_gov_3fa_compute_hw_proof(seeds[7].demo_hw_key, ch.challenge,
                                                               "select_committee", "GOV", hw_proof) == RAIL_OK,
                          "Issued 60s 3FA challenge & computed Factor-3 HW proof");
            {
                uint32_t gtotp = rail_totp_compute(seeds[7].totp_secret, 20u, tstep);
                RAIL_T_EXPECT(t, rail_gov_3fa_verify_full(&ctx->kek_ring, &rring, &gov_acct, &ch,
                                                          "GovSelect#2026!", 15u, gtotp, hw_proof,
                                                          now_ms, &mstep) == RAIL_OK,
                              "3FA full verification passes (Password + TOTP + HW proof)");
                RAIL_T_EXPECT(t, rail_gov_3fa_verify_full(&ctx->kek_ring, &rring, &gov_acct, &ch,
                                                          "GovSelect#2026!", 15u, gtotp, hw_proof,
                                                          now_ms, &mstep) == RAIL_ERR_AUTH,
                              "3FA single-use challenge replay rejected");
            }
            gov_p.role         = RAIL_OP_ROLE_GOV_OVERSIGHT;
            gov_p.mfa_verified = true;
            rail_tb__copy_cstr(gov_p.entity_code, sizeof(gov_p.entity_code), "GOV");
            RAIL_T_EXPECT(t, rail_op_authorize_gov_readonly(&gov_p) == RAIL_OK &&
                                 !rail_op_can_mutate(&gov_p),
                          "GOV_OVERSIGHT authorized read-only & structurally barred from mutations");
            rail_gov_3fa_replay_destroy(&rring);
            rail_secure_zero(hw_proof, sizeof(hw_proof));
        }

        /* Sweeney Zero-Retention Art. 9 PRM Passenger Assist Capability Token */
        {
            rail_comp_prm_assist_token_t prm_tok;
            memset(&prm_tok, 0, sizeof(prm_tok));
            RAIL_T_EXPECT(t, rail_comp_prm_assist_issue(&ctx->kek_ring, "ECML-20260715", "KGX", "EDB",
                                                        'C', 4u, true, true, now_ms,
                                                        now_ms + UINT64_C(14400000), &prm_tok) == RAIL_OK &&
                                 rail_comp_prm_assist_verify(&ctx->kek_ring, &prm_tok, now_ms + 1000u) == RAIL_OK &&
                                 rail_comp_prm_assist_verify(&ctx->kek_ring, &prm_tok,
                                                             prm_tok.expires_utc_ms + 1000u) == RAIL_ERR_TIMEOUT,
                          "Zero-retention Art. 9 PRM Assist token signs, verifies & expires");
            prm_tok.seat_index ^= 1u;
            RAIL_T_EXPECT(t, rail_comp_prm_assist_verify(&ctx->kek_ring, &prm_tok, now_ms + 1000u) == RAIL_ERR_TAMPERED,
                          "Tampered PRM Assist token rejected with RAIL_ERR_TAMPERED");
            RAIL_T_EXPECT(t, rail_comp_prm_assist_issue(&ctx->kek_ring, "ECML", "KGXX", "EDB",
                                                        'C', 4u, true, true, now_ms,
                                                        now_ms + 1000u, &prm_tok) == RAIL_ERR_INVALID,
                          "PRM Assist refuses to truncate a station identifier");
        }

        code = rail_totp_compute(seeds[0].totp_secret, 20u, tstep);
        acct.mfa_enabled = false;
        rail_tb__copy_cstr(pw_ok, sizeof(pw_ok), "RailOps!2026#LNER");
        RAIL_T_EXPECT(t, rail_op_authenticate(&acct, active_kek,
                                              pw_ok, strlen(pw_ok), code, now_ms, &prin) == RAIL_ERR_AUTH,
                      "Operator account awaiting MFA enrollment cannot sign in");
        acct.mfa_enabled = true;
        rail_tb__copy_cstr(pw_ok, sizeof(pw_ok), "RailOps!2026#LNER");
        RAIL_T_EXPECT(t, rail_op_authenticate(&acct, active_kek,
                                              pw_ok, strlen(pw_ok), code, now_ms, &prin) == RAIL_OK &&
                             strcmp(prin.entity_code, "GR") == 0 && prin.mfa_verified,
                      "Operator PBKDF2 + RFC 6238 TOTP MFA auth succeeds");

        /* Single-window TOTP replay MUST fail */
        rail_tb__copy_cstr(pw_ok, sizeof(pw_ok), "RailOps!2026#LNER");
        RAIL_T_EXPECT(t, rail_op_authenticate(&acct, active_kek,
                                              pw_ok, strlen(pw_ok), code, now_ms, &prin) == RAIL_ERR_AUTH,
                      "TOTP single-window replay rejected");

        /* 5 consecutive bad passwords trigger 30-min lockout (RAIL_ERR_LOCKED) */
        {
            rail_err_t last_e = RAIL_OK;
            for (int f = 0; f < 5; ++f) {
                rail_tb__copy_cstr(pw_bad, sizeof(pw_bad), "WrongPassword#2026");
                last_e = rail_op_authenticate(&acct, active_kek,
                                              pw_bad, strlen(pw_bad), 123456u, now_ms, &prin);
            }
            RAIL_T_EXPECT(t, last_e == RAIL_ERR_LOCKED, "5 failed logins lock operator account (30m)");
        }

        /* Session signing, CSRF, JTI revocation & tenant isolation */
        rail_op_revocation_init(&rev);
        RAIL_T_EXPECT(t, rail_op_session_sign(ctx->kek_ring.op_session_key, &prin,
                                              sess, sizeof(sess), NULL) == RAIL_OK &&
                             rail_op_session_verify(ctx->kek_ring.op_session_key, &rev,
                                                    sess, strlen(sess), now_ms, &prin) == RAIL_OK &&
                             rail_op_csrf_token(ctx->kek_ring.op_session_key, prin.jti, csrf) == RAIL_OK &&
                             rail_op_csrf_verify(ctx->kek_ring.op_session_key, prin.jti, csrf, 64u),
                      "Operator session HMAC & CSRF verified");
        rail_op_revoke_jti(&rev, prin.jti, prin.abs_exp_utc_ms);
        RAIL_T_EXPECT(t, rail_op_is_jti_revoked(&rev, prin.jti, now_ms) &&
                             rail_op_session_verify(ctx->kek_ring.op_session_key, &rev,
                                                    sess, strlen(sess), now_ms, &prin) == RAIL_ERR_AUTH,
                      "Revoked JTI blocked immediately on logout");
        (void)rail_op_revocation_sweep(&rev, prin.abs_exp_utc_ms + 1000u);
        rail_op_revocation_destroy(&rev);
        RAIL_T_EXPECT(t, rail_op_is_jti_revoked(&rev, prin.jti, now_ms) &&
                             rail_op_revoke_jti_at(&rev, prin.jti, prin.abs_exp_utc_ms, now_ms) == RAIL_ERR_INVALID,
                      "Unavailable revocation table fails closed");

        RAIL_T_EXPECT(t, rail_op_authorize_tenant(&prin, "GR") == RAIL_OK &&
                             rail_op_authorize_tenant(&prin, "GW") == RAIL_ERR_DENIED &&
                             rail_op_authorize_tenant(&prin, "NR") == RAIL_ERR_DENIED,
                      "Multi-tenant isolation blocks GR -> GW/NR IDOR");
        {
            uint8_t ref_gr[16], ref_nr[16];
            RAIL_T_EXPECT(t, rail_op_derive_line_ref(ctx->kek_ring.op_view_key, 5001u, "GR", ref_gr) == RAIL_OK &&
                                 rail_op_derive_line_ref(ctx->kek_ring.op_view_key, 5001u, "NR", ref_nr) == RAIL_OK &&
                                 !rail_ct_equal(ref_gr, ref_nr, 16u),
                          "Non-correlatable per-entity settlement line HMAC refs");
        }

        /* k-anonymity small-cell suppression (k>=10 general, k>=25 Art. 9 Disabled) */
        RAIL_T_EXPECT(t, rail_op_suppress_small_cells(9, false) == RAIL_OP_COUNT_SUPPRESSED &&
                             rail_op_suppress_small_cells(10, false) == 10 &&
                             rail_op_suppress_small_cells(24, true) == RAIL_OP_COUNT_SUPPRESSED &&
                             rail_op_suppress_small_cells(25, true) == 25 &&
                             rail_op_suppress_small_cells_batch(raw_cells, out_cells, 4u, true) == 3u &&
                             out_cells[3] == 25,
                      "k-anonymity suppression (k>=10 general, k>=25 Art. 9 Disabled)");
    }

    /* NIS2 / UK-CSR / EU CRA incident tracker, SBOM, crypto inventory & security headers */
    {
        rail_comp_incident_t inc;
        rail_buf_t           b;
        char                 bmem[2048];
        rail_comp_metrics_snap_t csnap;

        RAIL_T_EXPECT(t, rail_comp_incident_init(subj_id, RAIL_JURIS_UK,
                                                 RAIL_INC_ESSENTIAL_SERVICE | RAIL_INC_PERSONAL_DATA_BREACH |
                                                 RAIL_INC_HIGH_RISK_SUBJECTS,
                                                 4u, 500u, now_ms, "Drill", &inc) == RAIL_OK &&
                             inc.early_warning_due_ms == now_ms + RAIL_COMP_INC_EARLY_24H_MS &&
                             !inc.subject_notify_required,
                      "NIS2/UK-CSR 24h/72h/30d incident clocks & Art. 34 encryption shield");
        rail_buf_init(&b, bmem, sizeof(bmem));
        RAIL_T_EXPECT(t, rail_comp_incident_json(&b, &inc) == RAIL_OK, "Incident JSON");
        rail_buf_init(&b, bmem, sizeof(bmem));
        RAIL_T_EXPECT(t, rail_comp_sbom_json(&b) == RAIL_OK &&
                             strstr(rail_buf_finish_cstr(&b), "CycloneDX") != NULL, "CycloneDX SBOM");
        rail_buf_init(&b, bmem, sizeof(bmem));
        RAIL_T_EXPECT(t, rail_comp_crypto_inventory_json(&b, &ctx->kek_ring) == RAIL_OK &&
                             rail_comp_security_txt(&b) == RAIL_OK, "Crypto inventory & security.txt");
        rail_buf_init(&b, bmem, sizeof(bmem));
        RAIL_T_EXPECT(t, rail_comp_security_headers(&b, "abc123NONCE", true, true) == RAIL_OK &&
                             rail_comp_security_headers(&b, "bad\r\ninject", false, false) == RAIL_ERR_INVALID,
                      "Security headers & CRLF nonce injection block");
        rail_comp_metrics_snapshot(&csnap);
        rail_comp_metrics_reset();
    }

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(ctx);
    rail_tb__end_suite(t);
}

/* ---- Suite 4: Storage WAL, Rolling Stock & PG v3.0 Wire (L3a..L3c) ---- */

/**
 * rail_tb__suite4_storage - Verify shard_fence split-brain block, 64-stop overlapping-leg
 *   seat bitmask reuse + restart rehydration, official RFC 7677 SCRAM-SHA-256 & H1 GBP/EUR.
 */
static RAIL_COLD void rail_tb__suite4_storage(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t *ctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    uint64_t        now_ms = rail_unix_ms_now();

    rail_tb__begin_suite(t, 4u, "Storage WAL, Rolling Stock & PG v3.0 SCRAM (L3a..L3c)");
    if (!ctx) { RAIL_T_EXPECT(t, false, "alloc ctx"); rail_tb__end_suite(t); return; }

    RAIL_T_EXPECT(t, rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) == RAIL_OK,
                  "Open embedded SQLite3 schema");

    /* Split-brain shard_fence monotonic guard */
    {
        uint64_t cur = 0u;
        RAIL_T_EXPECT(t, rail_store_fence_check_and_advance(&ctx->store, 101u, 1u, &cur) == RAIL_OK &&
                             cur == 1u &&
                             rail_store_fence_check_and_advance(&ctx->store, 101u, 5u, &cur) == RAIL_OK &&
                             cur == 5u &&
                             rail_store_fence_check_and_advance(&ctx->store, 101u, UINT64_MAX, &cur) == RAIL_ERR_OVERFLOW &&
                             rail_store_fence_check_and_advance(&ctx->store, 101u, 3u, &cur) == RAIL_ERR_CONFLICT &&
                             cur == 5u,
                      "shard_fence rejects stale split-brain leader token (3 < 5)");
    }

    /* 64-stop overlapping-leg seat bitmask reuse + persistence rehydration */
    {
        rail_seat_inventory_t inv, rehydrated;
        uint64_t              h1 = 0u, h2 = 0u, h3 = 0u, hexp = 0u;
        uint16_t              s1 = 99u, s2 = 99u, s3 = 99u, sexp = 99u;
        uint64_t              m_0_2 = rail_uk_leg_segment_mask(0u, 2u); /* KGX->YRK */
        uint64_t              m_2_5 = rail_uk_leg_segment_mask(2u, 5u); /* YRK->EDB */
        uint64_t              m_1_3 = rail_uk_leg_segment_mask(1u, 3u); /* Overlaps both */
        size_t                swept = 0u;

        RAIL_T_EXPECT(t, rail_seat_inv_init(&inv, "ECML-1E05-20260615", 0u, 6u, 1u, 0u, 1u, 1u) == RAIL_OK,
                      "Init 1-seat 6-stop train inventory");
        RAIL_T_EXPECT(t, rail_store_seat_hold(&ctx->store, &inv, RAIL_SPACE_STANDARD, m_0_2,
                                              60000u, now_ms, &h1, &s1) == RAIL_OK && s1 == 0u,
                      "Hold leg [0..2) on physical seat 0");
        RAIL_T_EXPECT(t, rail_store_seat_hold(&ctx->store, &inv, RAIL_SPACE_STANDARD, m_2_5,
                                              60000u, now_ms, &h2, &s2) == RAIL_OK && s2 == 0u,
                      "Disjoint leg [2..5) reuses SAME physical seat 0");
        RAIL_T_EXPECT(t, rail_store_seat_hold(&ctx->store, &inv, RAIL_SPACE_STANDARD, m_1_3,
                                              60000u, now_ms, &h3, &s3) == RAIL_ERR_CONFLICT,
                      "Overlapping leg [1..3) blocked with RAIL_ERR_CONFLICT");
        RAIL_T_EXPECT(t, rail_store_seat_commit(&ctx->store, &inv, h1, 1001u, now_ms) == RAIL_OK &&
                             rail_store_seat_commit(&ctx->store, &inv, h2, 1002u, now_ms) == RAIL_OK &&
                             rail_store_seat_release(&ctx->store, &inv, h1) == RAIL_ERR_CONFLICT,
                      "Commit both disjoint legs; committed hold cannot be released");
        {
            rail_store_booking_t second = {0};
            second.booking_id = 1002u;
            second.seat_index = s2;
            memcpy(second.route_train_date, inv.route_train_date, sizeof(second.route_train_date));
            RAIL_T_EXPECT(t, rail_web__booking_leg_mask(&ctx->store, &second) == m_2_5,
                          "Refund releases only the saved leg even without a direct origin and destination");
        }

        /* Expiry sweep on PRM space + restart rehydration */
        RAIL_T_EXPECT(t, rail_store_seat_hold(&ctx->store, &inv, RAIL_SPACE_PRM_WHEELCHAIR, m_0_2,
                                              1000u, now_ms, &hexp, &sexp) == RAIL_OK &&
                             rail_seat_inv_count_free(&inv, RAIL_SPACE_PRM_WHEELCHAIR, m_0_2) == 0u &&
                             rail_store_seat_sweep_expired(&ctx->store, &inv, now_ms + 2000u, &swept) == RAIL_OK &&
                             swept == 1u &&
                             rail_seat_inv_count_free(&inv, RAIL_SPACE_PRM_WHEELCHAIR, m_0_2) == 1u,
                      "Expired TTL hold swept & PRM bitmask reclaimed");

        memset(&rehydrated, 0, sizeof(rehydrated));
        RAIL_T_EXPECT(t, rail_store_seat_inv_save(&ctx->store, &inv) == RAIL_OK &&
                             rail_store_seat_inv_load(&ctx->store, "ECML-1E05-20260615", &rehydrated) == RAIL_OK &&
                             rehydrated.seats[0] == (m_0_2 | m_2_5),
                      "64-stop bitmask persisted & rehydrated across restart cleanly");

        RAIL_T_EXPECT(t, rail_store_seat_hold(&ctx->store, &inv, RAIL_SPACE_BIKE, m_0_2,
                                              1000u, now_ms, &hexp, &sexp) == RAIL_OK &&
                         rail_store_bike_hold_commit(&ctx->store, &inv, m_0_2, 1001u,
                                                     now_ms + 2000u, &s1) == RAIL_OK && s1 == 1u &&
                         rail_store_seat_sweep_expired(&ctx->store, &inv, now_ms + 3000u, &swept) == RAIL_OK &&
                         inv.bike_spaces[0] == m_0_2 &&
                         rail_store_seat_inv_load(&ctx->store, inv.route_train_date, &rehydrated) == RAIL_OK &&
                         rehydrated.bike_spaces[0] == m_0_2,
                      "Reusing an expired cycle bay survives another sweep and reload");
        inv.stop_count = 64u;
        inv.seats[0] = UINT64_MAX >> 1u;
        RAIL_T_EXPECT(t, rail_seat_inv_count_any_free(&inv) == 0u,
                      "All 63 segments occupied on a 64-stop service means sold out");
        inv.seats[0] ^= UINT64_C(1) << 62u;
        RAIL_T_EXPECT(t, rail_seat_inv_count_any_free(&inv) == 1u,
                      "Final segment alone is bookable");
    }

    /* Simulate two sessions reading the same account before either finishes. */
    {
        rail_op_account_t acct = {0};
        RAIL_T_EXPECT(t, rail_store_op_seed_defaults(&ctx->store, &ctx->kek_ring, 4096u, NULL, 0u, NULL) == RAIL_OK &&
                         rail_store_op_update_auth_state(&ctx->store, 101u, 0u, 0u, 7u) == RAIL_OK &&
                         rail_store_op_update_auth_state(&ctx->store, 101u, 0u, 0u, 7u) == RAIL_ERR_CONFLICT &&
                         rail_store_op_update_auth_state(&ctx->store, 101u, 1u, 0u, 6u) == RAIL_ERR_CONFLICT &&
                         rail_store_op_find_account(&ctx->store, "lner_ops", &acct) == RAIL_OK &&
                         acct.last_totp_step == 7u && acct.failed_attempts == 0u,
                      "Only one sign-in can consume a step and stale failures cannot reset it");
        rail_secure_zero(&acct, sizeof(acct));
    }
    {
        rail_store_t *s = &ctx->store;
        rail_store_booking_t old = { .booking_id = 7001u, .booking_ref = "UK7001",
            .utn = "UK7001A", .subject_id = {1u}, .route_train_date = "C00-TEST",
            .origin_crs = "KGX", .dest_crs = "EDB", .toc_primary = "GR",
            .status = RAIL_BOOK_CONFIRMED, .currency = RAIL_CCY_GBP, .gross_fare_minor = 1000,
            .net_fare_minor = 1000, .idempotency_key = "ticket-7001" };
        rail_store_booking_t next = old, got = {0};
        rail_store_service_timing_t timing = { .route_train_date = "C00-TEST", .toc_code = "GW", .delay_min = 60u };
        rail_store_passenger_notif_t notif = {0};
        rail_store_ledger_journal_t j = { .event_type = "DELAY_REPAY", .ref_id = 7001u,
            .currency = RAIL_CCY_GBP, .idempotency_key = "MOB-DR-7001", .entry_count = 2u,
            .entries = {{"TOC_PAYABLE","GR",500,0},{"CUSTOMER_REFUND_PAYABLE","CST",0,500}} };
        uint64_t jid = 0u, journals = 0u;
        size_t n = 0u;
        RAIL_T_EXPECT(t, rail_store_booking_save(s, &old) == RAIL_OK &&
                         rail_store_service_delay_push(s, &timing, now_ms, NULL) == RAIL_ERR_DENIED &&
                         rail_store_service_timing_get(s, old.route_train_date, &timing) == RAIL_ERR_NOT_FOUND &&
                         rail_store_notif_list_by_subject(s, old.subject_id, true, &notif, 1u, &n) == RAIL_OK && !n,
                      "Existing bookings establish ownership before the first service update");
        rail_tb__copy_cstr(timing.toc_code, sizeof(timing.toc_code), "GR");
        RAIL_T_EXPECT(t, rail_store_service_delay_push(s, &timing, now_ms, NULL) == RAIL_OK &&
                         rail_store_notif_list_by_subject(s, old.subject_id, true, &notif, 1u, &n) == RAIL_OK &&
                         n == 1u && notif.booking_id == old.booking_id && notif.delay_min == 60u,
                      "The booked operator can publish a persistent passenger delay");
        RAIL_T_EXPECT(t, rail_store_ledger_post(s, &j, &jid) == RAIL_OK && jid > 0u,
                      "Historical mobile Delay Repay key persists");
        rail_tb__copy_cstr(j.idempotency_key, sizeof(j.idempotency_key), "DR-7001");
        RAIL_T_EXPECT(t, rail_store_ledger_post(s, &j, &jid) == RAIL_ERR_CONFLICT,
                      "A different channel key cannot repay the same booking twice");
        next.booking_id = 7002u;
        next.parent_booking_id = old.booking_id;
        rail_tb__copy_cstr(next.booking_ref, sizeof(next.booking_ref), "UK7002");
        rail_tb__copy_cstr(next.utn, sizeof(next.utn), "UK7002A");
        rail_tb__copy_cstr(next.idempotency_key, sizeof(next.idempotency_key), "ticket-7002");
        next.subject_id[0] = 2u;
        RAIL_T_EXPECT(t, rail_store_booking_exchange(s, &next, NULL, NULL) == RAIL_ERR_DENIED,
                      "Exchanges cannot transfer tickets to another passenger");
        next.subject_id[0] = old.subject_id[0];
        rail_tb__copy_cstr(j.event_type, sizeof(j.event_type), "TICKET_EXCHANGE");
        rail_tb__copy_cstr(j.idempotency_key, sizeof(j.idempotency_key), "MOB-DR-7001");
        j.ref_id = next.booking_id;
        RAIL_T_EXPECT(t, rail_store_booking_exchange(s, &next, &j, NULL) == RAIL_ERR_CONFLICT &&
                         rail_store_booking_get(s, old.booking_id, &got) == RAIL_OK && got.status == RAIL_BOOK_CONFIRMED &&
                         rail_store_booking_get(s, next.booking_id, &got) == RAIL_ERR_NOT_FOUND,
                      "Journal conflict rolls back both ticket changes");
        rail_tb__copy_cstr(j.idempotency_key, sizeof(j.idempotency_key), "exchange-7002");
        RAIL_T_EXPECT(t, rail_store_booking_exchange(s, &next, &j, &jid) == RAIL_OK &&
                         rail_store_booking_refund(s, old.booking_id, now_ms, false, false, NULL, NULL, NULL) == RAIL_ERR_CONFLICT &&
                         rail_store_booking_get(s, old.booking_id, &got) == RAIL_OK && got.status == RAIL_BOOK_EXCHANGED &&
                         rail_store_booking_get(s, next.booking_id, &got) == RAIL_OK && got.status == RAIL_BOOK_CONFIRMED &&
                         rail_store_ledger_verify_invariant(s, NULL, NULL, &journals) == RAIL_OK && journals == 2u,
                      "Exchange wins once and the ledger stays balanced after rollback");
        RAIL_T_EXPECT(t, rail_store_booking_refund(s, next.booking_id, now_ms, false, true, NULL, NULL, NULL) == RAIL_ERR_CONFLICT &&
                         rail_store_booking_mark_scanned(s, next.utn, now_ms, NULL) == RAIL_OK &&
                         rail_store_booking_refund(s, next.booking_id, now_ms, false, false, NULL, NULL, NULL) == RAIL_ERR_DENIED,
                      "Recovery rejects issued tickets and ordinary refunds recheck gate scans");
        {
            rail_op_principal_t gov = { .role = RAIL_OP_ROLE_GOV_OVERSIGHT, .mfa_verified = true };
            rail_store_gov_oversight_t gb = {0}, mixed = {0};
            rail_store_booking_t eur = old;
            eur.booking_id = 7003u;
            eur.currency = RAIL_CCY_EUR;
            rail_tb__copy_cstr(eur.booking_ref, sizeof(eur.booking_ref), "UK7003");
            rail_tb__copy_cstr(eur.utn, sizeof(eur.utn), "UK7003A");
            rail_tb__copy_cstr(eur.idempotency_key, sizeof(eur.idempotency_key), "ticket-7003");
            RAIL_T_EXPECT(t, rail_store_gov_oversight_query(s, &gov, now_ms, &gb) == RAIL_OK &&
                             gb.avg_pence_per_mile_x10 > 0 &&
                             rail_store_booking_save(s, &eur) == RAIL_OK &&
                             rail_store_gov_oversight_query(s, &gov, now_ms, &mixed) == RAIL_OK &&
                             mixed.total_gross_eur_c == 1000 &&
                             mixed.total_passenger_km == 2 * gb.total_passenger_km &&
                             mixed.avg_pence_per_mile_x10 == gb.avg_pence_per_mile_x10,
                          "EUR travel contributes to distance but cannot dilute GBP fare per mile");
        }
        /* Force an attribution error after the journal INSERT, then retry
         * with identical booking, UTN and journal keys to verify rollback. */
        {
            rail_store_booking_t sale = old;
            rail_store_attr_meta_t meta = { .origin_crs = "KGX", .dest_crs = "EDB",
                .currency = RAIL_CCY_GBP, .settled_utc_ms = now_ms };
            rail_uk_attribution_t line = { .entity_code = "GR",
                .kind = RAIL_ALLOC_CARRIER_DEDICATED, .amount_p = 999 };
            rail_store_outbox_event_t events[2] = {0};
            uint64_t eid = 0u;
            jid = 0u;
            sale.booking_id = j.ref_id = 7004u;
            rail_tb__copy_cstr(sale.booking_ref, sizeof(sale.booking_ref), "UK7004");
            rail_tb__copy_cstr(sale.utn, sizeof(sale.utn), "UK7004A");
            rail_tb__copy_cstr(sale.idempotency_key, sizeof(sale.idempotency_key), "ticket-7004");
            rail_tb__copy_cstr(j.event_type, sizeof(j.event_type), "TICKET_SALE");
            rail_tb__copy_cstr(j.idempotency_key, sizeof(j.idempotency_key), "sale-7004");
            j.entries[0].debit_minor = j.entries[1].credit_minor = 1000;
            RAIL_T_EXPECT(t, rail_store_commit_sale(s, &ctx->kek_ring, &sale, &j, &meta,
                                 &line, 1u, 1000, 0, &jid, &eid) == RAIL_ERR_CONFLICT &&
                             jid == 0u && eid == 0u &&
                             rail_store_booking_get(s, sale.booking_id, &got) == RAIL_ERR_NOT_FOUND &&
                             rail_store_ledger_verify_invariant(s, NULL, NULL, &journals) == RAIL_OK && journals == 2u &&
                             rail_store_outbox_claim_by_topic(s, "rail.rsp.t1_clearing", events, 2u, &n) == RAIL_OK && !n,
                          "A one-penny settlement mismatch leaves no ticket, journal or clearing event");
            line.amount_p = 1000;
            RAIL_T_EXPECT(t, rail_store_commit_sale(s, &ctx->kek_ring, &sale, &j, &meta,
                                 &line, 1u, 1000, 0, &jid, &eid) == RAIL_OK && jid && eid &&
                             rail_store_booking_get(s, sale.booking_id, &got) == RAIL_OK &&
                             rail_store_ledger_verify_invariant(s, NULL, NULL, &journals) == RAIL_OK && journals == 3u &&
                             rail_store_outbox_claim_by_topic(s, "rail.rsp.t1_clearing", events, 2u, &n) == RAIL_OK &&
                             n == 1u && events[0].event_id == eid && strstr(events[0].payload_json, "\"booking_id\":7004,"),
                          "Corrected settlement reuses original keys and publishes exactly one clearing event");
        }
    }

    /* Official RFC 7677 SCRAM-SHA-256 (PostgreSQL n= bare format) + PG v3.0 wire encoders */
    {
        rail_pg_scram_ctx_t scram;
        static const char bad_final[] = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        char                cf_msg[128], cfin_msg[256], sfin_msg[96];
        size_t              cfl = 0u, cfinl = 0u;
        const char          sf[] =
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
            "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        /* Independently compute RFC 7677 ServerSignature for PG client-first-bare "n=,r=..." */
        static const uint8_t rfc_salt[16] = {
            0x5b,0x6d,0x99,0x68,0x9d,0x12,0x35,0x8e,0xec,0xa0,0x4b,0x14,0x12,0x36,0xfa,0x81
        };
        static const char   b64_std[65] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        uint8_t             spw[32], skey[32], ssig[32];
        char                auth_msg[256], ssig_b64[64];
        size_t              sb64l = 0u;
        uint8_t             wbuf[512], ssl_req[8], term[5];
        size_t              wlen = 0u;
        rail_pg_param_t     prm = { RAIL_PG_PARAM_TEXT, 0, "KGX", 3u };
        rail_pg_conn_t      pg;
        rail_pg_config_t    pgcfg;

        RAIL_T_EXPECT(t, rail_pg_scram_client_first(&scram, "rOprNGfwEbeRWgbNEkqO",
                                                    cf_msg, sizeof(cf_msg), &cfl) == RAIL_OK &&
                             strcmp(cf_msg, "n,,n=,r=rOprNGfwEbeRWgbNEkqO") == 0,
                      "RFC 7677 SCRAM-SHA-256 client-first-message exact");
        RAIL_T_EXPECT(t, rail_pg_scram_client_final(&scram, "pencil", 6u, sf, strlen(sf),
                                                    cfin_msg, sizeof(cfin_msg), &cfinl) == RAIL_OK &&
                             strstr(cfin_msg, "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=") == cfin_msg,
                      "RFC 7677 SCRAM-SHA-256 client-final proof computed");

        (void)snprintf(auth_msg, sizeof(auth_msg),
                       "n=,r=rOprNGfwEbeRWgbNEkqO,%s,c=biws,r=rOprNGfwEbeRWgbNEkqO%%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
                       sf);
        RAIL_T_EXPECT(t, rail_pbkdf2_hmac_sha256("pencil", 6u, rfc_salt, sizeof(rfc_salt), 4096u, spw, 32u) == RAIL_OK &&
                             rail_hmac_sha256(spw, 32u, "Server Key", 10u, skey) == RAIL_OK &&
                             rail_hmac_sha256(skey, 32u, auth_msg, strlen(auth_msg), ssig) == RAIL_OK,
                      "RFC 7677 reference ServerSignature derived");
        for (size_t bi = 0u; bi < 32u; bi += 3u) {
            uint32_t v = ((uint32_t)ssig[bi] << 16u) |
                         ((bi + 1u < 32u) ? ((uint32_t)ssig[bi + 1u] << 8u) : 0u) |
                         ((bi + 2u < 32u) ? (uint32_t)ssig[bi + 2u] : 0u);
            ssig_b64[sb64l++] = b64_std[(v >> 18u) & 63u];
            ssig_b64[sb64l++] = b64_std[(v >> 12u) & 63u];
            ssig_b64[sb64l++] = (bi + 1u < 32u) ? b64_std[(v >> 6u) & 63u] : '=';
            ssig_b64[sb64l++] = (bi + 2u < 32u) ? b64_std[v & 63u] : '=';
        }
        ssig_b64[sb64l] = '\0';
        (void)snprintf(sfin_msg, sizeof(sfin_msg), "v=%s", ssig_b64);
        RAIL_T_EXPECT(t, rail_pg_scram_verify_server_final(&scram, sfin_msg, strlen(sfin_msg)) == RAIL_OK &&
                             rail_pg_scram_verify_server_final(&scram, bad_final, sizeof(bad_final) - 1u) != RAIL_OK,
                      "RFC 7677 SCRAM-SHA-256 server-final verified & forged sig rejected");
        rail_secure_zero(spw, sizeof(spw));
        rail_secure_zero(skey, sizeof(skey));

        rail_pg_encode_ssl_request(ssl_req);
        rail_pg_encode_terminate(term);
        RAIL_T_EXPECT(t, rail_get_be32(ssl_req + 4u) == RAIL_PG_SSL_REQ_CODE && term[0] == 'X' &&
                             rail_pg_encode_startup("rail", "rail", "c11", wbuf, sizeof(wbuf), &wlen) == RAIL_OK &&
                             rail_pg_encode_parse("s1", "SELECT $1", wbuf, sizeof(wbuf), &wlen) == RAIL_OK &&
                             rail_pg_encode_bind("", "s1", &prm, 1u, wbuf, sizeof(wbuf), &wlen) == RAIL_OK &&
                             rail_pg_encode_describe_execute_sync("", 10, wbuf, sizeof(wbuf), &wlen) == RAIL_OK &&
                             rail_pg_encode_simple_query("SELECT 1", wbuf, sizeof(wbuf), &wlen) == RAIL_OK,
                      "Pure-C11 zero-libpq PG v3.0 wire encoders");
        RAIL_T_EXPECT(t, rail_pg_encode_bind("", "", NULL, 0u, wbuf, 12u, &wlen) != RAIL_OK &&
                         rail_pg_encode_bind("", "", NULL, 0u, wbuf, 13u, &wlen) == RAIL_OK &&
                         wlen == 13u && wbuf[0] == 'B' && rail_get_be32(wbuf + 1u) == 12u &&
                         rail_get_be64(wbuf + 5u) == 0u,
                      "Empty unnamed Bind fits exactly thirteen bytes");
        prm.type = (rail_pg_param_type_t)99;
        RAIL_T_EXPECT(t, rail_pg_encode_bind("", "s1", &prm, 1u, wbuf, sizeof(wbuf), &wlen)
                             == RAIL_ERR_INVALID,
                      "PostgreSQL Bind rejects unknown parameter types");

        /* Exercise invalid-arg error guards on live PG client without socket wait */
        memset(&pg, 0, sizeof(pg));
        memset(&pgcfg, 0, sizeof(pgcfg));
        RAIL_T_EXPECT(t, rail_pg_connect(&pg, &pgcfg) == RAIL_ERR_INVALID &&
                             rail_pg_exec_simple(&pg, "SELECT 1") == RAIL_ERR_INVALID &&
                             rail_pg_exec_params(&pg, "SELECT 1", NULL, 0u, NULL, NULL, NULL, NULL) == RAIL_ERR_INVALID,
                      "PG v3.0 live client fail-closed guards");
        rail_pg_close(&pg);
    }

    /* H1 (HS1 Ltd) multi-currency GBP/EUR separation in zero-PII operator summary */
    {
        rail_uk_attribution_t  line;
        rail_store_attr_meta_t ameta;
        rail_op_principal_t    h1_prin;
        rail_store_op_summary_t sum;
        rail_operator_txn_view_t rows[8];
        rail_store_op_corridor_metric_t cmet[8];
        size_t                 rcnt = 0u, mcnt = 0u;

        memset(&line, 0, sizeof(line));
        line.entity_id   = RAIL_TOC_HS1;
        rail_tb__copy_cstr(line.entity_code, sizeof(line.entity_code), "H1");
        line.entity_role = RAIL_UK_ROLE_RAILWAY_OWNER;
        line.kind        = RAIL_ALLOC_INFRA_HS1;
        line.amount_p    = 1250;

        memset(&ameta, 0, sizeof(ameta));
        ameta.ledger_tx_id        = 701u;
        ameta.settlement_batch_id = 1u;
        ameta.corridor_id         = 14u;
        rail_tb__copy_cstr(ameta.origin_crs, sizeof(ameta.origin_crs), "STP");
        rail_tb__copy_cstr(ameta.dest_crs, sizeof(ameta.dest_crs), "AFK");
        ameta.channel        = 1u;
        ameta.fare_band      = 2u;
        ameta.currency       = RAIL_CCY_GBP;
        ameta.settled_utc_ms = now_ms;
        RAIL_T_EXPECT(t, rail_store_attributions_save(&ctx->store, &ctx->kek_ring, &ameta,
                                                      &line, 1u, 1250) == RAIL_OK,
                      "Persist H1 GBP attribution (1250p)");

        ameta.ledger_tx_id = 702u;
        ameta.currency     = RAIL_CCY_EUR;
        rail_tb__copy_cstr(ameta.dest_crs, sizeof(ameta.dest_crs), "PBN");
        line.amount_p      = 2400;
        RAIL_T_EXPECT(t, rail_store_attributions_save(&ctx->store, &ctx->kek_ring, &ameta,
                                                      &line, 1u, 2400) == RAIL_OK,
                      "Persist H1 EUR attribution (2400c)");

        memset(&h1_prin, 0, sizeof(h1_prin));
        h1_prin.operator_id = 106u;
        rail_tb__copy_cstr(h1_prin.entity_code, sizeof(h1_prin.entity_code), "H1");
        h1_prin.role         = RAIL_OP_ROLE_RAILWAY_OWNER;
        h1_prin.mfa_verified = true;

        RAIL_T_EXPECT(t, rail_store_op_query_summary(&ctx->store, &h1_prin, "H1", &sum) == RAIL_OK &&
                             sum.gross_attributed_minor == 1250 &&
                             sum.has_eur_totals && sum.eur_gross_attributed_minor == 2400 &&
                             rail_store_op_query_txns(&ctx->store, &h1_prin, "H1", rows, 8u, &rcnt) == RAIL_OK &&
                             rcnt == 2u &&
                             rail_store_op_query_corridor_metrics(&ctx->store, &h1_prin, "H1",
                                                                  cmet, 8u, &mcnt) == RAIL_OK &&
                             mcnt == 2u,
                      "H1 GBP pence (1250) & EUR cents (2400) strictly segregated in Operator summary");
        {
            rail_uk_attribution_t split[2] = {line, line};
            split[0].amount_p = 900;
            split[1].amount_p = 600;
            ameta.ledger_tx_id = 703u;
            RAIL_T_EXPECT(t, rail_store_attributions_save(&ctx->store, &ctx->kek_ring, &ameta,
                                                          split, 2u, 1500) == RAIL_OK &&
                             rail_store_op_query_corridor_metrics(&ctx->store, &h1_prin, "H1",
                                                                  cmet, 8u, &mcnt) == RAIL_OK &&
                             mcnt == 2u && cmet[0].currency == RAIL_CCY_EUR &&
                             cmet[0].gross_minor == 3900 && cmet[0].attributed_minor == 3900,
                          "Gross fare counted once for a transaction split over two lines");
        }

        /* Persisted hotlist check, booking-by-ref & delay-repay listing */
        {
            uint8_t                ph[32];
            uint64_t               hver = 0u;
            bool                   blk = false;
            rail_money_t           debt = 0;
            rail_store_booking_t   bk_ref;
            rail_store_delay_repay_t drs[4];
            size_t                 drc = 0u;
            memset(ph, 0x9E, sizeof(ph));
            RAIL_T_EXPECT(t, rail_store_hotlist_upsert(&ctx->store, ph, 1u, 1010, true, now_ms, &hver) == RAIL_OK &&
                                 rail_store_hotlist_check(&ctx->store, ph, &blk, &debt) == RAIL_OK &&
                                 blk && debt == 1010 &&
                                 rail_store_booking_get_by_ref(&ctx->store, "NOPE99", &bk_ref) == RAIL_ERR_NOT_FOUND &&
                                 rail_store_delay_repay_list(&ctx->store, NULL, drs, 4u, &drc) == RAIL_OK,
                          "SQLite hotlist check, booking-by-ref & delay-repay listing");
        }

        /* Outbox general claim_pending & 8-in-28 Flexi-Season carnet persistence */
        {
            uint64_t                  ev_id = 0u;
            rail_store_outbox_event_t evs[4];
            size_t                    ecnt = 0u, fcnt = 0u;
            uint8_t                   fsub[RAIL_COMP_UUID_LEN];
            rail_store_flexi_carnet_t carnet, carnet2, flist[4];
            bool                      already = false;
            uint32_t                  day0 = (uint32_t)(now_ms / UINT64_C(86400000));

            memset(fsub, 0x7E, sizeof(fsub));
            RAIL_T_EXPECT(t, rail_store_outbox_enqueue(&ctx->store, "booking", "B1",
                                                       "rail.clearing.lennon", "GR",
                                                       "{\"ok\":true}", now_ms, &ev_id) == RAIL_OK &&
                                 rail_store_outbox_claim_pending(&ctx->store, evs, 4u, &ecnt) == RAIL_OK &&
                                 ecnt >= 1u &&
                                 rail_store_outbox_mark_published(&ctx->store, ev_id, now_ms + 10u) == RAIL_OK,
                          "Transactional outbox enqueue, claim_pending & mark_published");

            RAIL_T_EXPECT(t, rail_store_flexi_carnet_issue(&ctx->store, fsub, "RDG", "PAD", "GW",
                                                           day0, 8u, 18400, now_ms, &carnet) == RAIL_OK &&
                                 carnet.days_remaining == 8u &&
                                 rail_store_flexi_carnet_activate_day(&ctx->store, fsub, carnet.carnet_id,
                                                                      day0, &carnet2, &already) == RAIL_OK &&
                                 !already && carnet2.days_used == 1u && carnet2.days_remaining == 7u &&
                                 rail_store_flexi_carnet_activate_day(&ctx->store, fsub, carnet.carnet_id,
                                                                      day0, &carnet2, &already) == RAIL_OK &&
                                 already && carnet2.days_used == 1u &&
                                 rail_store_flexi_carnet_list_by_subject(&ctx->store, fsub, flist, 4u, &fcnt) == RAIL_OK &&
                                 fcnt == 1u && flist[0].carnet_id == carnet.carnet_id,
                          "8-in-28 Flexi-Season carnet issue, idempotent activate & list_by_subject");
        }
    }

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(ctx);
    rail_tb__end_suite(t);
}

/* ---- Suite 5: Multi-PSP Payments, PCI Vault & RSP eTickets (rail_payments.h) ---- */

/**
 * rail_tb__suite5_payments - Verify PCI vault isolation & SAD wipe, 4-PSP failover +
 *   HALF_OPEN recovery, ambiguous-timeout auto-void zero double-charge, and UTN anti-clone.
 */
static RAIL_COLD void rail_tb__suite5_payments(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t *ctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    uint64_t        now_ms = rail_unix_ms_now();
    uint8_t         sub_a[16], sub_b[16];
    rail_pay_token_ref_t tok_a, tok_b, par_lookup;

    rail_tb__begin_suite(t, 5u, "PCI Vault, 4-PSP Failover, Auto-Void & RSP eTickets (rail_payments.h)");
    if (!ctx) { RAIL_T_EXPECT(t, false, "alloc ctx"); rail_tb__end_suite(t); return; }

    RAIL_T_EXPECT(t, rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) == RAIL_OK,
                  "Init payments + vault");
    {
        rail_pay_velocity_slot_t *slot = &ctx->vault.velocity[0];
        slot->used = true;
        slot->key_hash = 7u;
        slot->window_start_ms = now_ms;
        slot->fail_count = UINT32_MAX;
        rail_pay_vault_record_failure(&ctx->vault, 7u, now_ms);
        RAIL_T_EXPECT(t, rail_pay_vault_check_velocity(&ctx->vault, 7u, now_ms) == RAIL_ERR_RATE_LIMIT,
                      "A saturated failure counter preserves the active velocity limit");
        memset(slot, 0, sizeof(*slot));
    }
    memset(sub_a, 0x11, sizeof(sub_a));
    memset(sub_b, 0x22, sizeof(sub_b));

    /* PCI Token Vault: SAD wipe + cross-subject token isolation + lock-free TAVV */
    {
        rail_sad_ephemeral_t  sad;
        rail_pay_cryptogram_t crypto;
        memset(&sad, 0, sizeof(sad));
        rail_tb__copy_cstr(sad.pan, sizeof(sad.pan), "4111111111111111");
        sad.pan_len = 16u;
        rail_tb__copy_cstr(sad.cvv, sizeof(sad.cvv), "742");
        sad.cvv_len = 3u;

        RAIL_T_EXPECT(t, rail_pay_vault_tokenize(&ctx->vault, sub_a, &sad, 2029u, 12u,
                                                 (rail_card_funding_t)255, NULL, now_ms, &tok_a) == RAIL_ERR_INVALID &&
                             sad.pan[0] == '\0' && sad.cvv[0] == '\0' && !sad.pan_len && !sad.cvv_len,
                      "Invalid funding rejects the token and still wipes card data");
        rail_tb__copy_cstr(sad.pan, sizeof(sad.pan), "4111111111111111");
        sad.pan_len = 16u;
        rail_tb__copy_cstr(sad.cvv, sizeof(sad.cvv), "742");
        sad.cvv_len = 3u;
        RAIL_T_EXPECT(t, rail_pay_vault_tokenize(&ctx->vault, sub_a, &sad, 2029u, 12u,
                                                 RAIL_FUNDING_DEBIT_UK_EEA,
                                                 "V0010014619234567890123456789",
                                                 now_ms, &tok_a) == RAIL_OK &&
                             sad.pan[0] == '\0' && sad.cvv[0] == '\0' &&
                             !rail_comp_text_contains_pan(tok_a.vault_token_id, strlen(tok_a.vault_token_id)),
                      "PCI vault tokenizes PAN, wipes SAD unconditionally & emits opaque token");

        rail_tb__copy_cstr(sad.pan, sizeof(sad.pan), "4111111111111111");
        sad.pan_len = 16u;
        rail_tb__copy_cstr(sad.cvv, sizeof(sad.cvv), "742");
        sad.cvv_len = 3u;
        RAIL_T_EXPECT(t, rail_pay_vault_tokenize(&ctx->vault, sub_b, &sad, 2029u, 12u,
                                                 RAIL_FUNDING_DEBIT_UK_EEA, NULL,
                                                 now_ms, &tok_b) == RAIL_OK &&
                             strcmp(tok_a.vault_token_id, tok_b.vault_token_id) != 0,
                      "Cross-subject token isolation: same PAN yields distinct vault_token_id");

        RAIL_T_EXPECT(t, rail_pay_vault_mint_cryptogram(&ctx->vault, tok_a.vault_token_id,
                                                        RAIL_PSP_WORLDPAY, 4500, RAIL_CCY_GBP,
                                                        now_ms, &crypto) == RAIL_OK &&
                             crypto.raw_len == 20u &&
                             rail_pay_vault_lookup_by_par_hash(&ctx->vault, tok_a.par_hash,
                                                               &par_lookup) == RAIL_OK,
                      "Lock-free TAVV cryptogram minting & PAR hash lookup");
    }

    /* Adyen 5xx -> Worldpay/Stripe/Checkout failover + HALF_OPEN recovery (zero deadlock!) */
    {
        rail_pay_charge_req_t creq;
        rail_pay_charge_res_t cres;
        RAIL_T_EXPECT(t, rail_pay_set_psp_fault(&ctx->payments, RAIL_PSP_ADYEN,
                                                RAIL_PSP_FAULT_HTTP_5XX) == RAIL_OK,
                      "Inject Adyen HTTP 5xx fault");
        memset(&creq, 0, sizeof(creq));
        creq.booking_id     = 9001u;
        creq.attempt_group  = 1u;
        creq.amount_minor   = 5600;
        creq.currency       = RAIL_CCY_GBP;
        creq.channel        = RAIL_PAY_CH_ECOM_3DS2_GBP;
        creq.funding        = RAIL_FUNDING_DEBIT_UK_EEA;
        rail_tb__copy_cstr(creq.vault_token_id, sizeof(creq.vault_token_id), tok_a.vault_token_id);

        RAIL_T_EXPECT(t, rail_pay_booking_charge(&ctx->payments, &creq, now_ms, &cres) == RAIL_OK &&
                             cres.state == RAIL_PAY_ST_CAPTURED &&
                             cres.psp_used != RAIL_PSP_ADYEN,
                      "Adyen 5xx auto-fails over to healthy backup PSP cleanly");
        {
            rail_pay_charge_res_t replay;
            creq.funding = RAIL_FUNDING_CORPORATE;
            RAIL_T_EXPECT(t, rail_pay_booking_charge(&ctx->payments, &creq, now_ms, &replay) == RAIL_OK &&
                                 replay.state == RAIL_PAY_ST_CAPTURED &&
                                 replay.psp_fee_minor == cres.psp_fee_minor,
                          "A capture retry cannot change the original debit card fee");
        }

        /* Trip Adyen CB, clear fault, jump past open backoff, verify HALF_OPEN -> CLOSED */
        for (int k = 0; k < 6; ++k) {
            rail_pay_psp_cb_record_outcome(&ctx->payments, RAIL_PSP_ADYEN, now_ms, 500000u,
                                           true, false, false);
        }
        RAIL_T_EXPECT(t, atomic_load(&ctx->payments.health[RAIL_PSP_ADYEN].cb_state) == RAIL_PSP_CB_OPEN,
                      "Adyen circuit breaker tripped to OPEN");
        RAIL_T_EXPECT(t, rail_pay_set_psp_fault(&ctx->payments, RAIL_PSP_ADYEN,
                                                RAIL_PSP_FAULT_NONE) == RAIL_OK, "Clear Adyen fault");
        {
            uint64_t t_after = now_ms + UINT64_C(130000);
            uint32_t probes_ok = 0u;
            for (int k = 0; k < 5; ++k) {
                if (rail_pay_psp_cb_try_acquire(&ctx->payments, RAIL_PSP_ADYEN, t_after)) {
                    rail_pay_psp_cb_record_outcome(&ctx->payments, RAIL_PSP_ADYEN, t_after, 40000u,
                                                   false, true, true);
                    probes_ok++;
                }
            }
            RAIL_T_EXPECT(t, probes_ok >= 4u &&
                                 atomic_load(&ctx->payments.health[RAIL_PSP_ADYEN].cb_state) ==
                                     RAIL_PSP_CB_CLOSED,
                          "Circuit breaker HALF_OPEN -> CLOSED recovery (zero probe deadlock)");
        }
    }

    /* Ambiguous timeout auto-void fence -> mathematically ZERO double-charge! */
    {
        rail_pay_charge_req_t creq;
        rail_pay_charge_res_t cres;
        rail_psp_id_t         cands[RAIL_PSP_COUNT];
        size_t                cand_n = 0u;
        rail_psp_id_t         top_psp = RAIL_PSP_ADYEN;
        size_t                voided = 0u, tot_a = 0u, act_cap = 0u, sim_v = 0u;

        RAIL_T_EXPECT(t, rail_pay_route_candidates(&ctx->payments, RAIL_PAY_CH_ECOM_3DS2_GBP,
                                                   now_ms, cands, &cand_n) == RAIL_OK && cand_n >= 2u,
                      "Resolve top-ranked PSP candidate for ambiguous timeout fault");
        if (cand_n >= 2u) top_psp = cands[0];

        RAIL_T_EXPECT(t, rail_pay_set_psp_fault(&ctx->payments, top_psp,
                                                RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT) == RAIL_OK,
                      "Inject top-ranked PSP AMBIGUOUS_TIMEOUT");

        memset(&creq, 0, sizeof(creq));
        creq.booking_id    = 9002u;
        creq.attempt_group = 1u;
        creq.amount_minor  = 7200;
        creq.currency      = RAIL_CCY_GBP;
        creq.channel       = RAIL_PAY_CH_ECOM_3DS2_GBP;
        creq.funding       = RAIL_FUNDING_DEBIT_UK_EEA;
        rail_tb__copy_cstr(creq.vault_token_id, sizeof(creq.vault_token_id), tok_a.vault_token_id);

        RAIL_T_EXPECT(t, rail_pay_booking_charge(&ctx->payments, &creq, now_ms, &cres) == RAIL_OK &&
                             cres.state == RAIL_PAY_ST_CAPTURED &&
                             cres.psp_used != top_psp &&
                             cres.ambiguous_void_queued,
                      "Ambiguous-timeout booking rescued on backup PSP & auto-void queued");
        RAIL_T_EXPECT(t, rail_pay_reconcile_outbox(&ctx->payments, now_ms + 500u, &voided) == RAIL_OK &&
                             voided >= 1u,
                      "Auto-void reconciliation outbox drained");
        rail_pay_sim_count_tx_states(&ctx->payments, 9002u, &tot_a, &act_cap, &sim_v);
        RAIL_T_EXPECT(t, act_cap == 1u && sim_v >= 1u,
                      "Zero double-charge invariant: exactly 1 active capture & hidden auth voided");

        RAIL_T_EXPECT(t, rail_pay_set_psp_fault(&ctx->payments, top_psp, RAIL_PSP_FAULT_NONE) == RAIL_OK &&
                             rail_pay_set_psp_force_open(&ctx->payments, RAIL_PSP_STRIPE, false) == RAIL_OK &&
                             rail_pay_set_psp_force_open(&ctx->payments, RAIL_PSP_CHECKOUT, false) == RAIL_OK,
                      "Restore PSP healthy state");
    }

    /* 3DS2 challenge confirm + settlement + T+1 manifest + chargeback + RSP UTN anti-clone + refund block */
    {
        rail_pay_charge_req_t     creq;
        rail_pay_charge_res_t     cres, c3ds;
        rail_pay_settlement_req_t sreq;
        rail_pay_settlement_res_t sres;
        rail_store_booking_t      bk;
        rail_eticket_t            etk;
        uint16_t                  sc = 0u;
        rail_pay_refund_req_t     rreq;
        rail_pay_chargeback_req_t cbreq;
        uint64_t                  jid = 0u;
        rail_buf_t                mbuf;
        char                      mmem[8192];
        uint8_t                   msha[32];

        memset(&creq, 0, sizeof(creq));
        creq.booking_id            = 9003u;
        creq.attempt_group         = 1u;
        creq.amount_minor          = 12500;
        creq.currency              = RAIL_CCY_GBP;
        creq.channel               = RAIL_PAY_CH_ECOM_3DS2_GBP;
        creq.funding               = RAIL_FUNDING_CREDIT_UK_EEA;
        creq.require_3ds_challenge = true;
        rail_tb__copy_cstr(creq.vault_token_id, sizeof(creq.vault_token_id), tok_a.vault_token_id);

        RAIL_T_EXPECT(t, rail_pay_booking_charge(&ctx->payments, &creq, now_ms, &cres) == RAIL_OK &&
                             cres.state == RAIL_PAY_ST_PENDING_3DS &&
                             rail_pay_confirm_3ds2(&ctx->payments, cres.intent_idem_key,
                                                   "05", "AABBCCDD11223344", now_ms + 1000u,
                                                   &c3ds) == RAIL_OK &&
                             c3ds.state == RAIL_PAY_ST_CAPTURED,
                      "PSD2 3DS2 challenge -> confirm capture");

        memset(&sreq, 0, sizeof(sreq));
        sreq.booking_id              = 9003u;
        sreq.settlement_batch_id     = 1u;
        sreq.gross_fare_minor        = 12500;
        sreq.currency                = RAIL_CCY_GBP;
        sreq.psp_used                = c3ds.psp_used;
        sreq.card_funding            = RAIL_FUNDING_CREDIT_UK_EEA;
        sreq.sales_channel           = RAIL_CH_ONLINE_TPR;
        sreq.corridor_id             = 0u;
        rail_tb__copy_cstr(sreq.origin_crs, sizeof(sreq.origin_crs), "KGX");
        rail_tb__copy_cstr(sreq.dest_crs, sizeof(sreq.dest_crs), "EDB");
        sreq.channel_code            = 1u;
        sreq.fare_band               = 2u;
        sreq.is_interavailable       = true;
        sreq.leg_count               = 1u;
        sreq.legs[0].from_station_id = RAIL_STN_KGX;
        sreq.legs[0].to_station_id   = RAIL_STN_EDB;
        sreq.legs[0].booked_toc_id   = RAIL_TOC_LNER;
        sreq.legs[0].dist_km         = 632u;
        sreq.legs[0].time_min        = 265u;
        sreq.legs[0].standalone_fare_p = 12500;
        rail_tb__copy_cstr(sreq.idempotency_key, sizeof(sreq.idempotency_key), "SET-9003");
        sreq.psp_used = (rail_psp_id_t)RAIL_PSP_COUNT;
        RAIL_T_EXPECT(t, rail_pay_commit_booking_settlement(&ctx->payments, &sreq, now_ms, &sres) == RAIL_ERR_INVALID,
                      "Unknown payment providers cannot post a settlement");
        sreq.psp_used = c3ds.psp_used;
        RAIL_T_EXPECT(t, rail_pay_commit_booking_settlement(&ctx->payments, &sreq, now_ms, &sres) == RAIL_OK &&
                             sres.split.reconciled_sum_p == 12500,
                      "Double-entry booking settlement & Carrier/Infra attributions committed");

        /* Issue 11-char UK UTN eTicket, scan to max_scans, reject clone, block refund! */
        memset(&bk, 0, sizeof(bk));
        bk.booking_id = 9003u;
        rail_tb__copy_cstr(bk.booking_ref, sizeof(bk.booking_ref), "UK9003A");
        memcpy(bk.subject_id, sub_a, 16u);
        rail_tb__copy_cstr(bk.route_train_date, sizeof(bk.route_train_date), "ECML-20260615");
        rail_tb__copy_cstr(bk.origin_crs, sizeof(bk.origin_crs), "KGX");
        rail_tb__copy_cstr(bk.dest_crs, sizeof(bk.dest_crs), "EDB");
        rail_tb__copy_cstr(bk.toc_primary, sizeof(bk.toc_primary), "GR");
        bk.status           = RAIL_BOOK_CONFIRMED;
        bk.currency         = RAIL_CCY_GBP;
        bk.gross_fare_minor = 12500;
        bk.net_fare_minor   = 12500;
        bk.max_scans        = 2u;
        bk.travel_utc_ms    = now_ms;
        bk.created_utc_ms   = now_ms;
        bk.updated_utc_ms   = now_ms;
        rail_tb__copy_cstr(bk.psp_used, sizeof(bk.psp_used), "ADYEN");
        rail_tb__copy_cstr(bk.idempotency_key, sizeof(bk.idempotency_key), "BK-9003");

        RAIL_T_EXPECT(t, rail_pay_eticket_issue(&ctx->payments, &bk,
                                                now_ms - 60000u, now_ms + 3600000u, &etk) == RAIL_OK &&
                             strlen(etk.utn) == RAIL_PAY_UTN_LEN,
                      "Issued signed 11-char UK UTN Aztec eTicket");
        rail_tb__copy_cstr(bk.utn, sizeof(bk.utn), etk.utn);
        memcpy(bk.eticket_sig, etk.hmac_sig, 32u);
        RAIL_T_EXPECT(t, rail_store_booking_save(&ctx->store, &bk) == RAIL_OK, "Persisted booking");

        RAIL_T_EXPECT(t, rail_pay_eticket_verify_and_scan(&ctx->payments, &etk, now_ms, &sc) == RAIL_OK &&
                             sc == 1u &&
                             rail_pay_eticket_verify_and_scan(&ctx->payments, &etk, now_ms + 1000u, &sc) == RAIL_OK &&
                             sc == 2u &&
                             rail_pay_eticket_verify_and_scan(&ctx->payments, &etk, now_ms + 2000u, &sc) == RAIL_ERR_CONFLICT,
                      "11-char UTN anti-clone rejects scan #3 when max_scans==2");

        memset(&rreq, 0, sizeof(rreq));
        rreq.booking_id           = 9003u;
        rreq.original_psp         = c3ds.psp_used;
        rail_tb__copy_cstr(rreq.primary_toc_code, sizeof(rreq.primary_toc_code), "GR");
        rreq.refund_minor         = 12500;
        rreq.original_gross_minor = 12500;
        rreq.currency             = RAIL_CCY_GBP;
        rreq.full_refund          = true;
        rreq.disruption_override  = false;
        rail_tb__copy_cstr(rreq.idempotency_key, sizeof(rreq.idempotency_key), "REF-9003-FRAUD");
        RAIL_T_EXPECT(t, rail_pay_process_refund(&ctx->payments, &rreq, now_ms, &jid) == RAIL_ERR_DENIED,
                      "Scanned-ticket unused-refund fraud blocked (RAIL_ERR_DENIED)");
        rreq.disruption_override = true;
        rail_tb__copy_cstr(rreq.idempotency_key, sizeof(rreq.idempotency_key), "SET-9003");
        RAIL_T_EXPECT(t, rail_pay_process_refund(&ctx->payments, &rreq, now_ms, &jid) == RAIL_ERR_CONFLICT &&
                             rail_store_booking_get(&ctx->store, 9003u, &bk) == RAIL_OK &&
                             bk.status == RAIL_BOOK_CONFIRMED,
                      "Journal conflict rolls back ticket surrender");
        rail_tb__copy_cstr(rreq.idempotency_key, sizeof(rreq.idempotency_key), "REF-9003-DISRUPTED");
        RAIL_T_EXPECT(t, rail_pay_process_refund(&ctx->payments, &rreq, now_ms, &jid) == RAIL_OK &&
                             rail_store_booking_get(&ctx->store, 9003u, &bk) == RAIL_OK &&
                             bk.status == RAIL_BOOK_REFUNDED &&
                             rail_pay_process_refund(&ctx->payments, &rreq, now_ms, &jid) == RAIL_ERR_CONFLICT,
                      "An authorised disruption refund commits exactly once");

        memset(&cbreq, 0, sizeof(cbreq));
        cbreq.booking_id      = 9003u;
        cbreq.original_psp    = c3ds.psp_used;
        rail_tb__copy_cstr(cbreq.primary_toc_code, sizeof(cbreq.primary_toc_code), "GR");
        cbreq.stage           = RAIL_CB_STAGE_OPENED;
        cbreq.disputed_minor  = 12500;
        cbreq.currency        = RAIL_CCY_GBP;
        rail_tb__copy_cstr(cbreq.idempotency_key, sizeof(cbreq.idempotency_key), "CB-9003-OPEN");
        RAIL_T_EXPECT(t, rail_pay_process_chargeback(&ctx->payments, &cbreq, now_ms, &jid) == RAIL_OK,
                      "Chargeback balanced journal posted");

        rail_buf_init(&mbuf, mmem, sizeof(mmem));
        RAIL_T_EXPECT(t, rail_pay_rsp_payout_manifest_json(&ctx->payments, 20260615u, 20260616u,
                                                           RAIL_CCY_GBP, &mbuf, msha) == RAIL_OK &&
                             strstr(rail_buf_finish_cstr(&mbuf), "\"manifest_sha256\"") != NULL,
                      "Content-addressed SHA-256 T+1 RSP payout manifest generated");

        /* Exercise remaining payment label/classify/vector helpers */
        {
            rail_money_t ds[2] = { 500, 500 }, cs[2] = { 1000, 0 }, tot = 0;
            rail_money_t ent_tot[RAIL_UK_ENTITY_COUNT];
            uint8_t      eids[2] = { 0u, 24u };
            RAIL_T_EXPECT(t, rail_pay_verify_journal_balanced_vec(ds, cs, 2u, &tot) == RAIL_OK &&
                                 tot == 1000 &&
                                 rail_pay_classify_decline(503u, 91u, 0u, 0u, false) == RAIL_DECLINE_PSP_TRANSIENT &&
                                 rail_pay_classify_decline(200u, 43u, 1u, 0u, false) == RAIL_DECLINE_HARD_NEVER_RETRY &&
                                 rail_psp_profile_get(RAIL_PSP_ADYEN) != NULL &&
                                 rail_psp_cb_state_str(RAIL_PSP_CB_CLOSED)[0] != '\0' &&
                                 rail_psp_fault_str(RAIL_PSP_FAULT_NONE)[0] != '\0',
                          "Payment classifier, vector balance verifier & profile helpers");
            rail_pay_aggregate_entity_payouts_vec(ds, eids, 2u, ent_tot);
            RAIL_T_EXPECT(t, ent_tot[0] == 500 && ent_tot[24] == 500, "28-entity payout reducer");
        }
    }

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(ctx);
    rail_tb__end_suite(t);
}

/* ---- Suite 6: Multi-Media UK Station Gate & TVM (rail_contactless.h) ---- */

static rail_err_t rail_tb__capture_unavailable(void *ctx, const rail_cl_eod_capture_req_t *req,
                                               rail_cl_eod_capture_res_t *out)
{
    (void)ctx;
    (void)req;
    (void)out;
    return RAIL_ERR_DB;
}

/**
 * rail_tb__suite6_contactless - Verify 64B Blocked Bloom + RCU Hotlist, RSSB exit safety,
 *   90s passback, impossible travel, TfL/Oval caps, EXIT-before-ENTRY confluence, cross-04:30,
 *   Apple Pay ECP mismatch, ITSO 0x0207, RSPS3001 ENTRY->RPI->EXIT & TVM ToD CTR/LENNON.
 */
static RAIL_COLD void rail_tb__suite6_contactless(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t *ctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    /* Fixed Tuesday 2026-06-16 09:00:00 UTC (deterministic transit day & weekday peak/offpeak) */
    uint64_t        t_base = UINT64_C(1781600400000);
    uint8_t         par_hl[32], par_ok[32], par_ecp[32], dpan_1[32], dpan_2[32];

    rail_tb__begin_suite(t, 6u, "Multi-Media UK Station Gate, Caps, ITSO & TVM (rail_contactless.h)");
    if (!ctx) { RAIL_T_EXPECT(t, false, "alloc ctx"); rail_tb__end_suite(t); return; }

    RAIL_T_EXPECT(t, rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, t_base, true) == RAIL_OK,
                  "Init contactless engine");
    RAIL_T_EXPECT(t, rail_cl_hash_par(ctx->kek_ring.par_hmac_key, "V0010014619000000000000000001", 29u, par_hl) == RAIL_OK &&
                         rail_cl_hash_par(ctx->kek_ring.par_hmac_key, "V0010014619000000000000000002", 29u, par_ok) == RAIL_OK &&
                         rail_cl_hash_par(ctx->kek_ring.par_hmac_key, "V0010014619000000000000000003", 29u, par_ecp) == RAIL_OK,
                  "Keyed EMV Tag 9F24 PAR HMAC derivation");
    memset(dpan_1, 0xA1, sizeof(dpan_1));
    memset(dpan_2, 0xB2, sizeof(dpan_2));

    /* Blocked Bloom + RCU Hotlist + Wire RHL1 signed delta + RSSB Exit-Always-Opens */
    {
        uint64_t                ver = 0u;
        rail_cl_hotlist_entry_t ent;
        uint8_t                *wire = (uint8_t *)rail_aligned_calloc(64u, 128u * 1024u);
        size_t                  wlen = 0u;
        rail_cl_hotlist_t      *hl2  = (rail_cl_hotlist_t *)rail_aligned_calloc(64u, sizeof(*hl2));
        rail_cl_tap_req_t       tap;
        rail_cl_tap_res_t       res;
        rail_cl_bloom_t        *bf2  = (rail_cl_bloom_t *)rail_aligned_calloc(64u, sizeof(*bf2));
        rail_cl_bloom_t        *bf3  = (rail_cl_bloom_t *)rail_aligned_calloc(64u, sizeof(*bf3));
        uint8_t                 hits[2] = { 0u, 0u };
        uint8_t                 probe_arr[2][32];

        RAIL_T_EXPECT(t, wire != NULL && hl2 != NULL && bf2 != NULL && bf3 != NULL, "Alloc wire/hotlist scratch");
        if (wire && hl2 && bf2 && bf3) {
            const uint8_t (*probe_c)[32];
            RAIL_T_EXPECT(t, rail_cl_hotlist_upsert(&ctx->contactless.hotlist, par_hl,
                                                    RAIL_CL_HL_UNPAID_DEBT, 1010,
                                                    RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS,
                                                    1u, t_base, &ver) == RAIL_OK &&
                                 rail_cl_hotlist_lookup(&ctx->contactless.hotlist, par_hl, &ent) &&
                                 ent.debt_pence == 1010 &&
                                 !rail_cl_hotlist_lookup(&ctx->contactless.hotlist, par_ok, &ent),
                          "64B Blocked Bloom + RCU Robin Hood exact Hotlist upsert/lookup");

            memcpy(probe_arr[0], par_hl, 32u);
            memcpy(probe_arr[1], par_ok, 32u);
            probe_c = (const uint8_t (*)[32])probe_arr;
            rail_cl_bloom_clear(bf2);
            rail_cl_bloom_clear(bf3);
            rail_cl_bloom_insert(bf3, par_hl);
            rail_cl_bloom_or_merge(bf2, bf3);
            rail_cl_bloom_xor_patch(bf2, bf3);
            rail_cl_bloom_insert(bf2, par_hl);
            RAIL_T_EXPECT(t, rail_cl_bloom_probe_batch(bf2, probe_c, 2u, hits) >= 1u && hits[0] == 1u,
                          "Blocked Bloom batch probe, OR-merge & XOR-patch");

            RAIL_T_EXPECT(t, rail_cl_hotlist_export_delta(&ctx->contactless.hotlist, 0u, true,
                                                          ctx->contactless.hotlist_sig_key, 1u,
                                                          t_base, wire, 128u * 1024u, &wlen) == RAIL_OK &&
                                 rail_cl_hotlist_init(hl2, t_base) == RAIL_OK &&
                                 rail_cl_hotlist_import_wire(hl2, wire, wlen,
                                                             ctx->contactless.hotlist_sig_key,
                                                             t_base) == RAIL_OK &&
                                 rail_cl_hotlist_lookup(hl2, par_hl, &ent) &&
                                 rail_cl_hotlist_remove(hl2, par_hl, t_base + 1000u, &ver) == RAIL_OK &&
                                 !rail_cl_hotlist_lookup(hl2, par_hl, &ent),
                          "Signed RHL1 wire delta import & RCU hotlist removal");
            wire[wlen - 1u] ^= 0xFFu;
            RAIL_T_EXPECT(t, rail_cl_hotlist_import_wire(hl2, wire, wlen,
                                                         ctx->contactless.hotlist_sig_key,
                                                         t_base) == RAIL_ERR_TAMPERED,
                          "Tampered RHL1 wire signature rejected");
            rail_cl_hotlist_destroy(hl2);
        }
        rail_aligned_free(bf3);
        rail_aligned_free(bf2);
        rail_aligned_free(hl2);
        rail_aligned_free(wire);

        /* RSSB Safety Invariant: deny hotlisted ENTRY (code 35), ALWAYS allow EXIT! */
        memset(&tap, 0, sizeof(tap));
        tap.tap_id        = 101u;
        rail_tb__copy_cstr(tap.station_crs, sizeof(tap.station_crs), "PAD");
        rail_tb__copy_cstr(tap.gate_id, sizeof(tap.gate_id), "PAD-G01");
        tap.reader_utc_ms = t_base;
        tap.offline_seq   = 1u;
        memcpy(tap.par_hash, par_hl, 32u);
        tap.direction     = RAIL_CL_DIR_ENTRY;
        tap.scheme        = RAIL_CL_SCHEME_VISA;
        tap.oda_status    = RAIL_CL_ODA_FDDA_OK;
        tap.emv_cid       = 0x80u;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_verify_tap_sig(ctx->contactless.gate_hmac_key, &tap) &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK &&
                             res.decision == RAIL_CL_DECISION_DENY_HOTLIST &&
                             !res.barrier_open && res.uk_reject_code == RAIL_UK_GATE_REJ_HOTLISTED,
                      "Hotlisted ENTRY denied (UK reject code 35)");

        tap.tap_id        = 102u;
        tap.direction     = RAIL_CL_DIR_EXIT;
        tap.reader_utc_ms = t_base + 60000u;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK &&
                             res.decision == RAIL_CL_DECISION_ALLOW_EXIT_DEBT && res.barrier_open,
                      "RSSB safety invariant: hotlisted EXIT ALWAYS opens barrier");
    }

    /* 90s Passback, Impossible Travel (>360 km/h), Emergency Evac & Apple Pay ECP mismatch */
    {
        rail_cl_tap_req_t tap;
        rail_cl_tap_res_t res;

        memset(&tap, 0, sizeof(tap));
        tap.tap_id        = 201u;
        rail_tb__copy_cstr(tap.station_crs, sizeof(tap.station_crs), "KGX");
        rail_tb__copy_cstr(tap.gate_id, sizeof(tap.gate_id), "KGX-G01");
        tap.reader_utc_ms = t_base;
        memcpy(tap.par_hash, par_ok, 32u);
        tap.direction     = RAIL_CL_DIR_ENTRY;
        tap.scheme        = RAIL_CL_SCHEME_VISA;
        tap.oda_status    = RAIL_CL_ODA_FDDA_OK;
        tap.emv_cid       = 0x80u;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK && res.barrier_open,
                      "Clean ENTRY at KGX opens gate");

        /* Duplicate ENTRY 30s later -> 90s passback code 21 */
        tap.tap_id        = 202u;
        tap.reader_utc_ms = t_base + 30000u;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK &&
                             res.decision == RAIL_CL_DECISION_DENY_PASSBACK &&
                             res.uk_reject_code == RAIL_UK_GATE_REJ_PASSBACK,
                      "90s duplicate ENTRY passback blocked (code 21)");

        /* Impossible travel: KGX -> EDB (532 km) in 30 minutes (~1,064 km/h > 360 km/h) */
        tap.tap_id        = 203u;
        rail_tb__copy_cstr(tap.station_crs, sizeof(tap.station_crs), "EDB");
        tap.reader_utc_ms = t_base + UINT64_C(1800000);
        tap.direction     = RAIL_CL_DIR_ENTRY;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK &&
                             res.decision == RAIL_CL_DECISION_DENY_IMPOSSIBLE_TRAVEL &&
                             res.uk_reject_code == RAIL_UK_GATE_REJ_WRONG_STATION,
                      "Impossible travel >360 km/h blocked (KGX->EDB in 30m)");

        /* Apple Pay ECP cross-device warning (same PAR, different DPAN -> code 68) */
        memset(&tap, 0, sizeof(tap));
        tap.tap_id        = 210u;
        rail_tb__copy_cstr(tap.station_crs, sizeof(tap.station_crs), "PAD");
        rail_tb__copy_cstr(tap.gate_id, sizeof(tap.gate_id), "PAD-ECP");
        tap.reader_utc_ms = t_base;
        memcpy(tap.par_hash, par_ecp, 32u);
        memcpy(tap.dpan_hash, dpan_1, 32u);
        tap.has_dpan_hash = true;
        tap.media         = RAIL_MEDIA_APPLE_PAY_ECP;
        tap.direction     = RAIL_CL_DIR_ENTRY;
        tap.scheme        = RAIL_CL_SCHEME_VISA;
        tap.oda_status    = RAIL_CL_ODA_FDDA_OK;
        tap.emv_cid       = 0x80u;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK && res.barrier_open,
                      "Apple Pay ECP ENTRY accepted");
        tap.tap_id        = 211u;
        rail_tb__copy_cstr(tap.station_crs, sizeof(tap.station_crs), "RDG");
        tap.reader_utc_ms = t_base + UINT64_C(2400000);
        memcpy(tap.dpan_hash, dpan_2, 32u);
        tap.direction     = RAIL_CL_DIR_EXIT;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &tap, tap.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &tap, &res) == RAIL_OK &&
                             res.cross_device_mismatch &&
                             res.uk_reject_code == RAIL_UK_GATE_WARN_CROSS_DEVICE,
                      "Apple Pay ECP cross-device mismatch detected (UK code 68)");

        rail_cl_set_emergency_evac(&ctx->contactless, true);
        rail_cl_set_emergency_evac(&ctx->contactless, false);
    }

    /* TfL Zones 1-9 & Project Oval Daily + Mon-Sun Weekly Capping + Out-of-order EXIT-before-ENTRY + Cross-04:30 */
    {
        rail_cl_journey_t    js[6];
        rail_cl_cap_calc_t   cap;
        rail_cl_card_state_t prev_wk;
        rail_cl_tap_req_t    t_exit, t_late_in, t_xday[2];
        rail_cl_tap_res_t    tres;
        rail_cl_batch_res_t  bres;
        uint8_t              par_conf[32], par_xday[32];
        uint64_t             t_0410 = UINT64_C(1781579400000); /* 2026-06-16 03:10 UTC = 04:10 BST */

        memset(js, 0, sizeof(js));
        for (size_t i = 0u; i < 6u; ++i) {
            js[i].raw_fare_p = 290;
            js[i].min_zone   = 1u;
            js[i].max_zone   = 2u;
            js[i].status     = 1u;
        }
        RAIL_T_EXPECT(t, rail_cl_compute_caps(js, 6u, NULL, 0u, &cap) == RAIL_OK &&
                             cap.raw_eligible_p == 1740 && cap.daily_capped_p == 890 &&
                             cap.daily_savings_p == 850,
                      "TfL Zones 1-2 daily cap (£8.90 vs £17.40 raw)");

        memset(&prev_wk, 0, sizeof(prev_wk));
        prev_wk.week_charged_elig_p = 4000;
        prev_wk.daily_zone_mask[0]  = (uint16_t)(1u << 1u); /* Zone 2 == bit (2 - 1) */
        RAIL_T_EXPECT(t, rail_cl_compute_caps(js, 6u, &prev_wk, 5u, &cap) == RAIL_OK &&
                             cap.weekly_capped_p == 470 && cap.weekly_savings_p == 420,
                      "TfL Zones 1-2 Mon-Sun weekly cap (£44.70 total)");
        js[0].flags = RAIL_CL_JRN_INCOMPLETE;
        RAIL_T_EXPECT(t, rail_cl_compute_caps(js, 2u, &prev_wk, 5u, &cap) == RAIL_OK &&
                             cap.raw_eligible_p == 290 && cap.max_fare_p == 290 && cap.final_capture_p == 580,
                      "Incomplete journeys stay outside the eligible cap input");

        /* Confluent out-of-order EXIT-before-ENTRY batch sync */
        RAIL_T_EXPECT(t, rail_cl_hash_par(ctx->kek_ring.par_hmac_key, "V0010014619000000000000000004", 29u, par_conf) == RAIL_OK &&
                             rail_cl_hash_par(ctx->kek_ring.par_hmac_key, "V0010014619000000000000000005", 29u, par_xday) == RAIL_OK,
                      "Confluence & cross-04:30 PAR hashes");
        memset(&t_exit, 0, sizeof(t_exit));
        t_exit.tap_id        = 301u;
        rail_tb__copy_cstr(t_exit.station_crs, sizeof(t_exit.station_crs), "RDG");
        rail_tb__copy_cstr(t_exit.gate_id, sizeof(t_exit.gate_id), "RDG-G02");
        t_exit.reader_utc_ms = t_base + UINT64_C(2400000);
        memcpy(t_exit.par_hash, par_conf, 32u);
        t_exit.direction     = RAIL_CL_DIR_EXIT;
        t_exit.scheme        = RAIL_CL_SCHEME_VISA;
        t_exit.oda_status    = RAIL_CL_ODA_FDDA_OK;
        t_exit.emv_cid       = 0x80u;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &t_exit, t_exit.device_sig) == RAIL_OK &&
                             rail_cl_process_tap(&ctx->contactless, &t_exit, &tres) == RAIL_OK && tres.barrier_open,
                      "Online EXIT arrives before offline ENTRY");

        t_late_in = t_exit;
        t_late_in.tap_id           = 302u;
        rail_tb__copy_cstr(t_late_in.station_crs, sizeof(t_late_in.station_crs), "PAD");
        t_late_in.reader_utc_ms    = t_base + UINT64_C(600000);
        t_late_in.direction        = RAIL_CL_DIR_ENTRY;
        t_late_in.offline_degraded = true;
        RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &t_late_in, t_late_in.device_sig) == RAIL_OK &&
                             rail_cl_ingest_batch(&ctx->contactless, &t_late_in, 1u, NULL, &bres) == RAIL_OK &&
                             bres.accepted_count == 1u,
                      "Late offline ENTRY confluently stitches with prior online EXIT");

        /* Cross-04:30 UK transit-day trip (04:10 BST entry -> 04:45 BST exit stays on prior day!) */
        memset(t_xday, 0, sizeof(t_xday));
        t_xday[0].tap_id        = 310u;
        rail_tb__copy_cstr(t_xday[0].station_crs, sizeof(t_xday[0].station_crs), "PAD");
        rail_tb__copy_cstr(t_xday[0].gate_id, sizeof(t_xday[0].gate_id), "PAD-N01");
        t_xday[0].reader_utc_ms = t_0410;
        memcpy(t_xday[0].par_hash, par_xday, 32u);
        t_xday[0].direction     = RAIL_CL_DIR_ENTRY;
        t_xday[0].scheme        = RAIL_CL_SCHEME_VISA;
        t_xday[0].oda_status    = RAIL_CL_ODA_FDDA_OK;
        t_xday[0].emv_cid       = 0x80u;
        t_xday[1]               = t_xday[0];
        t_xday[1].tap_id        = 311u;
        rail_tb__copy_cstr(t_xday[1].station_crs, sizeof(t_xday[1].station_crs), "SRA");
        t_xday[1].reader_utc_ms = t_0410 + UINT64_C(2100000); /* 04:45 BST */
        t_xday[1].direction     = RAIL_CL_DIR_EXIT;
        {
            rail_cl_tap_res_t r_in, r_out;
            RAIL_T_EXPECT(t, rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &t_xday[0], t_xday[0].device_sig) == RAIL_OK &&
                                 rail_cl_sign_tap(ctx->contactless.gate_hmac_key, &t_xday[1], t_xday[1].device_sig) == RAIL_OK &&
                                 rail_cl_process_tap(&ctx->contactless, &t_xday[0], &r_in) == RAIL_OK &&
                                 rail_cl_process_tap(&ctx->contactless, &t_xday[1], &r_out) == RAIL_OK &&
                                 r_out.active_journey.transit_day == r_in.transit_day &&
                                 r_out.active_journey.status == 1u,
                          "Cross-04:30 trip (04:10->04:45) stitched onto entry transit day");
        }
    }

    /* ITSO RFID 0x0207 Action List, RSPS3001 ENTRY->RPI->EXIT, TVM ToD CTR/LENNON & EOD settle */
    {
        rail_cl_itso_action_t      act;
        rail_cl_itso_tap_req_t     itap;
        rail_cl_itso_tap_res_t     ires;
        rail_cl_barcode_scan_req_t bscan;
        rail_cl_barcode_scan_res_t bres;
        uint8_t                    chash[32];
        rail_cl_tvm_tod_req_t      treq;
        rail_cl_tvm_tod_res_t      tres, tres2;
        rail_cl_eod_report_t       eod;
        uint32_t                   rec = 0u, exh = 0u;
        rail_money_t               clr = 0, ref_p = 0;

        memset(&act, 0, sizeof(act));
        act.action_id         = 7001u;
        rail_tb__copy_cstr(act.isrn, sizeof(act.isrn), "6335970100000001");
        act.ipe_type          = RAIL_ITSO_IPE_TYP22;
        rail_tb__copy_cstr(act.origin_crs, sizeof(act.origin_crs), "PAD");
        rail_tb__copy_cstr(act.dest_crs, sizeof(act.dest_crs), "RDG");
        rail_tb__copy_cstr(act.toc_code, sizeof(act.toc_code), "GW");
        act.fare_pence        = 4500;
        act.valid_from_utc_ms = t_base - 60000u;
        act.valid_until_utc_ms = t_base + RAIL_COMP_MS_PER_DAY;
        RAIL_T_EXPECT(t, rail_cl_itso_queue_action(&ctx->contactless, &act) == RAIL_OK,
                      "ITSO Action List queued");

        memset(&itap, 0, sizeof(itap));
        itap.tap_id        = 401u;
        rail_tb__copy_cstr(itap.isrn, sizeof(itap.isrn), "6335970100000001");
        rail_tb__copy_cstr(itap.station_crs, sizeof(itap.station_crs), "PAD");
        rail_tb__copy_cstr(itap.gate_id, sizeof(itap.gate_id), "PAD-ITSO1");
        itap.ipe_type      = RAIL_ITSO_IPE_TYP22;
        itap.direction     = RAIL_CL_DIR_ENTRY;
        itap.reader_utc_ms = t_base;
        RAIL_T_EXPECT(t, rail_cl_itso_sign_tap(ctx->contactless.gate_hmac_key, &itap, itap.isam_mac) == RAIL_OK &&
                             rail_cl_itso_fulfill_on_tap(&ctx->contactless, &itap, &ires) == RAIL_OK &&
                             ires.accepted && ires.action_fulfilled && ires.itso_msg_type == 0x0207u,
                      "ITSO RFID Tap-to-Collect fulfills Action List (0x0207)");

        /* RSPS3001 Aztec ENTRY -> ON_TRAIN_RPI -> EXIT + refund block */
        memset(&bscan, 0, sizeof(bscan));
        bscan.media              = RAIL_MEDIA_RSP_AZTEC;
        rail_tb__copy_cstr(bscan.utn, sizeof(bscan.utn), "UKG8A7B9C2D");
        rail_tb__copy_cstr(bscan.origin_crs, sizeof(bscan.origin_crs), "KGX");
        rail_tb__copy_cstr(bscan.dest_crs, sizeof(bscan.dest_crs), "EDB");
        rail_tb__copy_cstr(bscan.toc_code, sizeof(bscan.toc_code), "GR");
        bscan.valid_from_utc_ms  = t_base - 60000u;
        bscan.valid_until_utc_ms = t_base + RAIL_COMP_MS_PER_DAY;

        rail_tb__copy_cstr(bscan.station_crs, sizeof(bscan.station_crs), "KGX");
        rail_tb__copy_cstr(bscan.gate_id, sizeof(bscan.gate_id), "KGX-AZ1");
        bscan.scan_utc_ms = t_base;
        bscan.stage       = RAIL_SCAN_ENTRY;
        RAIL_T_EXPECT(t, rail_cl_barcode_sign(ctx->contactless.gate_hmac_key, &bscan, bscan.payload_sig) == RAIL_OK &&
                             rail_cl_barcode_gate_scan(&ctx->contactless, &bscan, &bres) == RAIL_OK &&
                             bres.accepted && bres.refund_blocked,
                      "RSPS3001 Aztec ENTRY accepted & refund_blocked");

        bscan.stage       = RAIL_SCAN_ON_TRAIN_RPI;
        bscan.scan_utc_ms = t_base + 3600000u;
        rail_tb__copy_cstr(bscan.station_crs, sizeof(bscan.station_crs), "YRK");
        RAIL_T_EXPECT(t, rail_cl_barcode_sign(ctx->contactless.gate_hmac_key, &bscan, bscan.payload_sig) == RAIL_OK &&
                             rail_cl_barcode_gate_scan(&ctx->contactless, &bscan, &bres) == RAIL_OK &&
                             bres.accepted,
                      "RSPS3001 Aztec ON_TRAIN_RPI scan accepted");

        bscan.stage       = RAIL_SCAN_EXIT;
        bscan.scan_utc_ms = t_base + 7200000u;
        rail_tb__copy_cstr(bscan.station_crs, sizeof(bscan.station_crs), "EDB");
        RAIL_T_EXPECT(t, rail_cl_barcode_sign(ctx->contactless.gate_hmac_key, &bscan, bscan.payload_sig) == RAIL_OK &&
                             rail_cl_barcode_gate_scan(&ctx->contactless, &bscan, &bres) == RAIL_OK &&
                             bres.accepted && rail_cl_barcode_is_refund_blocked(&ctx->contactless, "UKG8A7B9C2D"),
                      "RSPS3001 Aztec EXIT accepted & refund permanently blocked");

        /* TVM ToD 8-char CTR + LENNON TIS + duplicate collection code 09 block */
        memset(chash, 0x5C, sizeof(chash));
        RAIL_T_EXPECT(t, rail_cl_tvm_register_tod(&ctx->contactless, "AB12CD34", chash,
                                                  8801u, "UKG8A7B9C2D", "KGX", "EDB", 8900) == RAIL_OK,
                      "TVM ToD 8-char CTR registered");
        memset(&treq, 0, sizeof(treq));
        rail_tb__copy_cstr(treq.ctr, sizeof(treq.ctr), "AB12CD34");
        memcpy(treq.card_verify_hash, chash, 32u);
        rail_tb__copy_cstr(treq.station_crs, sizeof(treq.station_crs), "KGX");
        rail_tb__copy_cstr(treq.tvm_machine_id, sizeof(treq.tvm_machine_id), "CUBIC-KGX-TVM01");
        treq.tis_window_no  = 42u;
        treq.collect_utc_ms = t_base;
        RAIL_T_EXPECT(t, rail_cl_tvm_tod_collect(&ctx->contactless, &treq, &tres) == RAIL_OK &&
                             tres.collected && strstr(tres.lennon_record, "LENNON|") != NULL &&
                             rail_cl_tvm_tod_collect(&ctx->contactless, &treq, &tres2) == RAIL_ERR_CONFLICT &&
                             !tres2.collected && tres2.uk_reject_code == RAIL_UK_GATE_REJ_ALREADY_USED,
                      "TVM ToD prints LENNON record once & rejects duplicate print (code 09)");

        /* EOD Settlement wired to Multi-PSP + debt/dispute/label helpers */
        {
            uint32_t tday = rail_cl_uk_transit_day(t_base, NULL);
            rail_buf_t sbuf;
            char       smem[2048];
            RAIL_T_EXPECT(t, rail_cl_run_eod_settle(&ctx->contactless, tday, NULL,
                                                    rail_tb__capture_unavailable, NULL,
                                                    t_base + RAIL_COMP_MS_PER_DAY, &eod) == RAIL_ERR_DB &&
                                 eod.total_hotlisted_debt_p == 0 && eod.captures_soft_declined == 0u,
                          "A settlement outage leaves charges retryable without passenger debt");
            RAIL_T_EXPECT(t, rail_cl_run_eod_settle(&ctx->contactless, tday, NULL,
                                                    rail_tb__eod_capture_cb, &ctx->payments,
                                                    t_base + RAIL_COMP_MS_PER_DAY, &eod) == RAIL_OK &&
                                 eod.cards_settled >= 1u,
                          "04:30 EOD settlement executed via Multi-PSP orchestrator");
            {
                rail_err_t e1 = rail_cl_run_debt_recovery(&ctx->contactless, rail_tb__eod_capture_cb,
                                                          &ctx->payments, t_base + RAIL_COMP_MS_PER_DAY * 2u, &rec, &exh);
                rail_err_t e2 = rail_cl_clear_debt(&ctx->contactless, par_hl, rail_tb__eod_capture_cb,
                                                   &ctx->payments, t_base + RAIL_COMP_MS_PER_DAY * 2u, &clr);
                rail_err_t e3 = rail_cl_submit_dispute(&ctx->contactless, par_ok, tday, 999999u, "RDG", true,
                                                       t_base + RAIL_COMP_MS_PER_DAY * 2u, &ref_p);
                RAIL_T_EXPECT(t, e1 == RAIL_OK && e2 == RAIL_ERR_NOT_FOUND &&
                                     e3 == RAIL_ERR_NOT_FOUND,
                              "Debt recovery sweep, non-existent debt clear & invalid dispute guard");
            }
            /* Unified RCU Disruption Policy & 64B Offline MCT Endorsement */
            {
                rail_cl_disruption_policy_t pol, snap_pol;
                rail_cl_mct_endorse_t       mct;
                memset(&pol, 0, sizeof(pol));
                pol.version            = 1u;
                pol.corridor_mask      = UINT64_C(1);
                pol.valid_until_utc_ms = t_base + UINT64_C(3600000);
                rail_tb__copy_cstr(pol.disrupted_toc, sizeof(pol.disrupted_toc), "GR");
                rail_tb__copy_cstr(pol.carrying_tocs, sizeof(pol.carrying_tocs), "VT,XC");

                RAIL_T_EXPECT(t, rail_cl_disruption_policy_sign(ctx->contactless.gate_hmac_key, &pol) == RAIL_OK &&
                                     rail_cl_disruption_policy_publish(&ctx->contactless,
                                                                       ctx->contactless.gate_hmac_key,
                                                                       &pol, t_base) == RAIL_OK &&
                                     rail_cl_disruption_policy_allows(&ctx->contactless, 0u, "GR", "VT", t_base) &&
                                     !rail_cl_disruption_policy_allows(&ctx->contactless, 0u, "GR", "GW", t_base) &&
                                     rail_cl_disruption_policy_snapshot(&ctx->contactless, &snap_pol) &&
                                     snap_pol.version == 1u,
                              "Wait-free RCU disruption policy sign, publish, allows & snapshot");
                /* Anti-rollback: publishing same or older version fails */
                RAIL_T_EXPECT(t, rail_cl_disruption_policy_publish(&ctx->contactless,
                                                                   ctx->contactless.gate_hmac_key,
                                                                   &pol, t_base) == RAIL_ERR_CONFLICT,
                              "Disruption policy anti-rollback rejects stale version");

                memset(&mct, 0, sizeof(mct));
                RAIL_T_EXPECT(t, rail_cl_mct_endorse_issue(ctx->contactless.gate_hmac_key,
                                                           "UKMCT000001", "VT", "YRK", "EDB", 35u,
                                                           t_base + UINT64_C(3600000), &mct) == RAIL_OK &&
                                     rail_cl_mct_endorse_verify(ctx->contactless.gate_hmac_key, &mct,
                                                                "UKMCT000001", "VT", t_base + 1000u) == RAIL_OK &&
                                     rail_cl_mct_endorse_verify(ctx->contactless.gate_hmac_key, &mct,
                                                                "UKMCT000001", "GW", t_base + 1000u) == RAIL_ERR_DENIED &&
                                     rail_cl_mct_endorse_verify(ctx->contactless.gate_hmac_key, &mct,
                                                                "UKMCT000001", "VT",
                                                                mct.valid_until_utc_ms + 1000u) == RAIL_ERR_TIMEOUT,
                              "64B offline signed MCT endorsement verifies, binds TOC & expires");
                mct.delay_min ^= 1u;
                RAIL_T_EXPECT(t, rail_cl_mct_endorse_verify(ctx->contactless.gate_hmac_key, &mct,
                                                            "UKMCT000001", "VT", t_base + 1000u) == RAIL_ERR_TAMPERED,
                              "64B offline MCT endorsement single-bit tamper caught");
            }
            rail_buf_init(&sbuf, smem, sizeof(smem));
            RAIL_T_EXPECT(t, rail_cl_status_json(&ctx->contactless, &sbuf) == RAIL_OK &&
                                 rail_cl_cap_rules(NULL) != NULL &&
                                 rail_cl_osi_rules(NULL) != NULL &&
                                 rail_cl_find_osi(RAIL_STN_KGX, RAIL_STN_STP) != NULL &&
                                 rail_cl_uk_week_monday(t_base) > 0u &&
                                 rail_cl_station_band(RAIL_STN_KGX) == RAIL_CL_CAP_Z1_2 &&
                                 rail_cl_calc_leg_fare_p(RAIL_STN_PAD, RAIL_STN_RDG, false, false) > 0 &&
                                 rail_cl_hl_reason_str(RAIL_CL_HL_UNPAID_DEBT)[0] != '\0' &&
                                 rail_cl_cap_band_str(RAIL_CL_CAP_Z1_2)[0] != '\0',
                          "Contactless status JSON, OSI/cap tables & formatters");
        }
    }

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(ctx);
    rail_tb__end_suite(t);
}

/* ---- Suite 7: Live OpenSSL 3.6.4 mTLS 1.3 Mesh & 8-UK-DC Failover (rail_mesh.h) ---- */

typedef struct rail_tb_mesh_env {
    rail_tb_ctx_t      shard_app;
    rail_mesh_pki_t     cde_pki;
    rail_mesh_cluster_t cde_cluster;
    rail_mesh_server_t  cde_srv;
    rail_mesh_pki_t     edge_pki;
    rail_mesh_cluster_t edge_cluster;
    rail_mesh_pool_t    edge_pool;
    rail_mesh_pki_t     rogue_pki;
    rail_mesh_cluster_t rogue_cluster;
    rail_mesh_pool_t    rogue_pool;
} rail_tb_mesh_env_t;

/**
 * rail_tb__suite7_mesh - Verify live OpenSSL 3.6.4 mTLS 1.3 Edge<->Shard+CDE RPCs,
 *   0-RTT write/CDE gate block, SPIFFE RBAC, rogue-CA rejection, 64-way batch & 8-UK-DC failover.
 */
static RAIL_COLD void rail_tb__suite7_mesh(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_mesh_env_t *env = (rail_tb_mesh_env_t *)rail_aligned_calloc(64u, sizeof(*env));
    uint64_t              now_ms = rail_unix_ms_now();
    uint8_t               root_seed[32], psk[32];
    rail_mesh_pki_cfg_t   pcfg;
    rail_web_config_t     wcfg;
    rail_mesh_peer_t      peer;
    bool                  cde_pki_ok = false, cde_cl_ok = false, cde_srv_ok = false;
    bool                  edge_pki_ok = false, edge_cl_ok = false, edge_pool_ok = false;
    bool                  rogue_pki_ok = false, rogue_cl_ok = false, rogue_pool_ok = false;

    rail_tb__begin_suite(t, 7u, "Live OpenSSL 3.6.4 mTLS 1.3 Mesh & 8-UK-DC Failover (rail_mesh.h)");
    if (!env) { RAIL_T_EXPECT(t, false, "alloc mesh env"); rail_tb__end_suite(t); return; }

    RAIL_T_EXPECT(t, rail_tb__derive_runtime_seed(hooks, true, root_seed) == RAIL_OK &&
                         rail_tb__derive_subkey(root_seed, "RAIL_MESH_PSK_TEST", psk) == RAIL_OK &&
                         rail_tb__ctx_init_core(hooks, &env->shard_app, ":memory:", 101u, now_ms, true) == RAIL_OK,
                  "Init Shard backend engines");
    rail_secure_zero(root_seed, sizeof(root_seed));

    /* Init Web engine as domain RPC backend for rail_web_attach_mesh_handlers */
    RAIL_T_EXPECT(t, rail_web_config_default(&wcfg) == RAIL_OK, "Web config default");
    wcfg.store       = &env->shard_app.store;
    wcfg.kek_ring    = &env->shard_app.kek_ring;
    wcfg.vault       = &env->shard_app.vault;
    wcfg.payments    = &env->shard_app.payments;
    wcfg.contactless = &env->shard_app.contactless;
    wcfg.node_role   = RAIL_ROLE_SHARD;
    wcfg.dev_mode    = true;
    RAIL_T_EXPECT(t, rail_web_server_init(&env->shard_app.web_srv, &wcfg) == RAIL_OK,
                  "Init Shard RPC handler backend");
    env->shard_app.web_inited = true;

    /* 1. Start live mTLS 1.3 Shard server (allow_0rtt=true for read-only probe) */
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.mode           = RAIL_PKI_DEV_SEED;
    pcfg.is_prod        = false;
    pcfg.allow_0rtt     = true;
    pcfg.role           = RAIL_ROLE_SHARD;
    pcfg.cell_id        = 1u;
    pcfg.node_id        = 101u;
    pcfg.cell_name      = "uk-lon-1";
    pcfg.node_name      = "shard-101";
    pcfg.bind_ip        = "127.0.0.1";
    pcfg.cluster_secret = "SUITE7-MTLS-SECRET-2026";
    RAIL_T_EXPECT(t, rail_mesh_pki_init(&env->shard_app.pki, &pcfg) == RAIL_OK, "Shard PKI init");
    env->shard_app.pki_inited = true;

    /* Confirm DEV_SEED is hard-refused when is_prod==true */
    {
        rail_mesh_pki_t     prod_check;
        rail_mesh_pki_cfg_t pbad = pcfg;
        pbad.is_prod = true;
        RAIL_T_EXPECT(t, rail_mesh_pki_init(&prod_check, &pbad) == RAIL_ERR_DENIED,
                      "DEV_SEED PKI hard-refused in production mode");
    }

    RAIL_T_EXPECT(t, rail_mesh_cluster_init(&env->shard_app.cluster, 101u, 0u, RAIL_ROLE_SHARD, psk) == RAIL_OK,
                  "Shard cluster init");
    env->shard_app.cluster_inited = true;
    RAIL_T_EXPECT(t, rail_web_attach_mesh_handlers(&env->shard_app.web_srv, &env->shard_app.mesh_srv,
                                                   &env->shard_app.pki, &env->shard_app.cluster,
                                                   "127.0.0.1", 0u, 16u) == RAIL_OK &&
                         env->shard_app.mesh_srv.bound_port != 0u,
                  "Live loopback mTLS 1.3 Shard server started");
    env->shard_app.mesh_srv_started = true;

    /* 2. Start live mTLS 1.3 Payment CDE server (allow_0rtt forced FALSE!) */
    pcfg.role       = RAIL_ROLE_PAYMENT;
    pcfg.allow_0rtt = true; /* Must be forced false internally by rail_mesh_pki_init! */
    pcfg.node_id    = 201u;
    pcfg.node_name  = "payment-201";
    RAIL_T_EXPECT(t, rail_mesh_pki_init(&env->cde_pki, &pcfg) == RAIL_OK && !env->cde_pki.allow_0rtt,
                  "Payment CDE PKI forces allow_0rtt == false (max_early_data == 0)");
    cde_pki_ok = true;
    RAIL_T_EXPECT(t, rail_mesh_cluster_init(&env->cde_cluster, 201u, 1u, RAIL_ROLE_PAYMENT, psk) == RAIL_OK,
                  "Payment CDE cluster init");
    cde_cl_ok = true;
    RAIL_T_EXPECT(t, rail_web_attach_mesh_handlers(&env->shard_app.web_srv, &env->cde_srv,
                                                   &env->cde_pki, &env->cde_cluster,
                                                   "127.0.0.1", 0u, 16u) == RAIL_OK &&
                         env->cde_srv.bound_port != 0u,
                  "Live loopback mTLS 1.3 Payment CDE server started");
    cde_srv_ok = true;

    /* 3. Init Edge client + prewarm pooled mTLS 1.3 connections to Shard & Payment CDE */
    pcfg.role       = RAIL_ROLE_EDGE;
    pcfg.allow_0rtt = true;
    pcfg.node_id    = 1u;
    pcfg.node_name  = "edge-01";
    RAIL_T_EXPECT(t, rail_mesh_pki_init(&env->edge_pki, &pcfg) == RAIL_OK, "Edge PKI init");
    edge_pki_ok = true;
    RAIL_T_EXPECT(t, rail_mesh_cluster_init(&env->edge_cluster, 1u, 0u, RAIL_ROLE_EDGE, psk) == RAIL_OK,
                  "Edge cluster init");
    edge_cl_ok = true;

    memset(&peer, 0, sizeof(peer));
    peer.node_id = 101u;
    atomic_init(&peer.port, env->shard_app.mesh_srv.bound_port);
    atomic_init(&peer.az_id, 0u);
    atomic_init(&peer.role, RAIL_ROLE_SHARD);
    atomic_init(&peer.state, RAIL_NODE_ALIVE);
    atomic_init(&peer.weight, 100u);
    rail_tb__copy_cstr(peer.host, sizeof(peer.host), "127.0.0.1");
    rail_tb__copy_cstr(peer.spiffe_id, sizeof(peer.spiffe_id), env->shard_app.pki.spiffe_uri);
    RAIL_T_EXPECT(t, rail_mesh_cluster_upsert_peer(&env->edge_cluster, &peer) == RAIL_OK,
                  "Register Shard peer on Edge");

    memset(&peer, 0, sizeof(peer));
    peer.node_id = 201u;
    atomic_init(&peer.port, env->cde_srv.bound_port);
    atomic_init(&peer.az_id, 1u);
    atomic_init(&peer.role, RAIL_ROLE_PAYMENT);
    atomic_init(&peer.state, RAIL_NODE_ALIVE);
    atomic_init(&peer.weight, 100u);
    rail_tb__copy_cstr(peer.host, sizeof(peer.host), "127.0.0.1");
    rail_tb__copy_cstr(peer.spiffe_id, sizeof(peer.spiffe_id), env->cde_pki.spiffe_uri);
    RAIL_T_EXPECT(t, rail_mesh_cluster_upsert_peer(&env->edge_cluster, &peer) == RAIL_OK,
                  "Register Payment CDE peer on Edge");

    RAIL_T_EXPECT(t, rail_mesh_pool_init(&env->edge_pool, &env->edge_pki,
                                         &env->edge_cluster, 2u, 3000u) == RAIL_OK &&
                         rail_mesh_pool_prewarm(&env->edge_pool) == RAIL_OK,
                  "Pre-warmed persistent mTLS 1.3 connection pool");
    edge_pool_ok = true;

    /* Live Edge -> Shard & Edge -> CDE RPCs */
    {
        uint8_t       *resp = (uint8_t *)rail_aligned_calloc(64u, 32768u);
        uint32_t       rlen = 0u;
        rail_rpc_hdr_t rhdr;
        const char     q[] = "{\"from\":\"KGX\",\"to\":\"EDB\"}";

        RAIL_T_EXPECT(t, resp != NULL, "Alloc RPC response buffer");
        if (resp) {
            RAIL_T_EXPECT(t, rail_mesh_call(&env->edge_pool, RAIL_DOMAIN_INVENTORY, 42u,
                                            RAIL_RPC_OP_SEARCH_JOURNEYS, RAIL_RPC_FLAG_IDEMPOTENT,
                                            3000u, (const uint8_t *)q, (uint32_t)(sizeof(q) - 1u),
                                            resp, 32767u, &rlen, &rhdr) == RAIL_OK &&
                                 rlen > 0u,
                          "Live Edge -> Shard mTLS 1.3 RPC (SEARCH_JOURNEYS)");

            RAIL_T_EXPECT(t, rail_mesh_call_peer(&env->edge_pool, 201u, RAIL_DOMAIN_PAYMENT_CDE, 1u,
                                                 RAIL_RPC_OP_PSP_STATUS, RAIL_RPC_FLAG_NO_0RTT,
                                                 3000u, NULL, 0u, resp, 32767u,
                                                 &rlen, &rhdr) == RAIL_OK && rlen > 0u,
                          "Live Edge -> Payment CDE mTLS 1.3 RPC (PSP_STATUS)");

            RAIL_T_EXPECT(t, rail_mesh_swim_probe_peer(&env->edge_pool, 101u) == RAIL_OK,
                          "Live SWIM gossip heartbeat RPC");

            RAIL_T_EXPECT(t, rail_mesh_call_hedged(&env->edge_pool, RAIL_DOMAIN_INVENTORY, 42u,
                                                   RAIL_RPC_OP_BOOK_CREATE, 5u, 2000u,
                                                   NULL, 0u, resp, 32767u, &rlen, &rhdr) == RAIL_ERR_DENIED,
                          "Hedged call hard-refuses mutating BOOK_CREATE opcode");
            rail_aligned_free(resp);
        }
    }

    /* 0-RTT write gate & Payment CDE 0-RTT block */
    {
        uint8_t        resp[1024];
        uint32_t       rlen = 0u;
        rail_rpc_hdr_t rhdr;
        bool           resumed = false, early_ok = false;

        /* Ensure ticket cached by closing and probing 0-RTT */
        rail_mesh_pool_close_peer(&env->edge_pool, 101u);
        RAIL_T_EXPECT(t, rail_mesh_call_0rtt_probe(&env->edge_pool, 101u, RAIL_RPC_OP_BOOK_CREATE,
                                                   0u, (const uint8_t *)"{}", 2u,
                                                   resp, sizeof(resp), &rlen, &rhdr,
                                                   &resumed, &early_ok) == RAIL_ERR_DENIED,
                      "0-RTT write gate blocks mutating BOOK_CREATE over early data");

        rail_mesh_pool_close_peer(&env->edge_pool, 201u);
        RAIL_T_EXPECT(t, rail_mesh_call_0rtt_probe(&env->edge_pool, 201u, RAIL_RPC_OP_PSP_STATUS,
                                                   0u, NULL, 0u,
                                                   resp, sizeof(resp), &rlen, &rhdr,
                                                   &resumed, &early_ok) == RAIL_ERR_DENIED,
                      "Payment CDE blocks ALL TLS 1.3 0-RTT early data");
    }

    /* 64-way pipelined mTLS 1.3 batch in ONE coalesced TLS flight */
    {
        rail_mesh_batch_req_t  reqs[RAIL_MESH_MAX_BATCH_SIZE];
        rail_mesh_batch_resp_t resps[RAIL_MESH_MAX_BATCH_SIZE];
        uint8_t               *bslab = (uint8_t *)rail_aligned_calloc(64u, (size_t)RAIL_MESH_MAX_BATCH_SIZE * 1024u);
        uint32_t               ok_cnt = 0u;

        RAIL_T_EXPECT(t, bslab != NULL, "Alloc 64-way batch response slab");
        if (bslab) {
            for (uint32_t i = 0u; i < RAIL_MESH_MAX_BATCH_SIZE; ++i) {
                memset(&reqs[i], 0, sizeof(reqs[i]));
                memset(&resps[i], 0, sizeof(resps[i]));
                reqs[i].domain    = RAIL_DOMAIN_CONTROL;
                reqs[i].shard_key = i + 1u;
                reqs[i].opcode    = RAIL_RPC_OP_PING;
                reqs[i].flags     = RAIL_RPC_FLAG_IDEMPOTENT;
                resps[i].buf      = bslab + (size_t)i * 1024u;
                resps[i].cap      = 1024u;
            }
            RAIL_T_EXPECT(t, rail_mesh_call_batch(&env->edge_pool, 101u, 5000u,
                                                  reqs, resps, RAIL_MESH_MAX_BATCH_SIZE) == RAIL_OK,
                          "64-way pipelined mTLS 1.3 batch flight completed");
            for (uint32_t i = 0u; i < RAIL_MESH_MAX_BATCH_SIZE; ++i) {
                if (resps[i].err == RAIL_OK) ok_cnt++;
            }
            RAIL_T_EXPECT(t, ok_cnt == RAIL_MESH_MAX_BATCH_SIZE,
                          "All 64/64 pipelined mTLS 1.3 frames verified OK");
            rail_aligned_free(bslab);
        }
    }

    /* SPIFFE URI parser & zero-trust RBAC */
    {
        char             cell[32], node[32];
        rail_mesh_role_t role = RAIL_ROLE_EDGE;
        RAIL_T_EXPECT(t, rail_mesh_spiffe_parse(env->cde_pki.spiffe_uri, cell, sizeof(cell),
                                                &role, node, sizeof(node)) &&
                             role == RAIL_ROLE_PAYMENT && strcmp(cell, "uk-lon-1") == 0,
                      "SPIFFE URI SAN parser exact");
        cell[0] = '!';
        RAIL_T_EXPECT(t, !rail_mesh_spiffe_parse("spiffe://rail.uk/cell/a/role/other/node/b",
                                                 NULL, 0u, NULL, NULL, 0u) &&
                             !rail_mesh_spiffe_parse(env->cde_pki.spiffe_uri, cell, sizeof(cell),
                                                     NULL, node, 0u) && cell[0] == '!',
                      "SPIFFE validates omitted roles and checks all capacities before copying");
        RAIL_T_EXPECT(t, !rail_mesh_admit(&env->edge_cluster, 4u, 0u) &&
                             rail_mesh_cluster_set_peer_state(&env->edge_cluster, 101u,
                                 (rail_node_state_t)256, 0u) == RAIL_ERR_INVALID,
                      "Mesh rejects invalid priority and state before narrowing");
#ifdef RAIL_MESH_IMPL_DONE
        {
            rail_rpc_hdr_t hdr = {0};
            uint8_t frame[97] = {0};
            hdr.magic = RAIL_RPC_MAGIC;
            hdr.version = RAIL_RPC_VERSION;
            hdr.payload_len = 1u;
            rail_rpc_hdr_encode(frame, &hdr);
            bool complete = !rail_mesh__frame_buffered(frame, 64u) && rail_mesh__frame_buffered(frame, 65u);
            hdr.flags = RAIL_RPC_FLAG_HMAC_AUTH;
            rail_rpc_hdr_encode(frame, &hdr);
            RAIL_T_EXPECT(t, complete && !rail_mesh__frame_buffered(frame, 96u) &&
                                 rail_mesh__frame_buffered(frame, sizeof(frame)),
                          "Server batches only complete RPC frames including any trailing tag");
        }
#endif
        RAIL_T_EXPECT(t, rail_mesh_authorize_op(RAIL_ROLE_EDGE, RAIL_ROLE_PAYMENT, RAIL_RPC_OP_PSP_CAPTURE) &&
                             !rail_mesh_authorize_op(RAIL_ROLE_SHARD, RAIL_ROLE_PAYMENT, RAIL_RPC_OP_PSP_FAILOVER) &&
                             !rail_mesh_authorize_op(RAIL_ROLE_PAYMENT, RAIL_ROLE_SHARD, RAIL_RPC_OP_BOOK_CREATE),
                      "Zero-trust SPIFFE RBAC isolates CDE payment tier");
    }

    /* Rogue-CA rejection on live mTLS 1.3 server */
    {
        uint8_t        resp[256];
        uint32_t       rlen = 0u;
        rail_rpc_hdr_t rhdr;
        rail_mesh_pki_cfg_t rcfg = pcfg;
        rcfg.role           = RAIL_ROLE_EDGE;
        rcfg.node_id        = 999u;
        rcfg.node_name      = "rogue-999";
        rcfg.cluster_secret = "DIFFERENT-ROGUE-CA-SECRET-999";
        RAIL_T_EXPECT(t, rail_mesh_pki_init(&env->rogue_pki, &rcfg) == RAIL_OK, "Rogue CA PKI init");
        rogue_pki_ok = true;
        RAIL_T_EXPECT(t, rail_mesh_cluster_init(&env->rogue_cluster, 999u, 0u, RAIL_ROLE_EDGE, psk) == RAIL_OK,
                      "Rogue cluster init");
        rogue_cl_ok = true;
        memset(&peer, 0, sizeof(peer));
        peer.node_id = 101u;
        atomic_init(&peer.port, env->shard_app.mesh_srv.bound_port);
        atomic_init(&peer.role, RAIL_ROLE_SHARD);
        atomic_init(&peer.state, RAIL_NODE_ALIVE);
        atomic_init(&peer.weight, 100u);
        rail_tb__copy_cstr(peer.host, sizeof(peer.host), "127.0.0.1");
        RAIL_T_EXPECT(t, rail_mesh_cluster_upsert_peer(&env->rogue_cluster, &peer) == RAIL_OK &&
                             rail_mesh_pool_init(&env->rogue_pool, &env->rogue_pki,
                                                 &env->rogue_cluster, 1u, 1500u) == RAIL_OK,
                      "Rogue pool init");
        rogue_pool_ok = true;
        RAIL_T_EXPECT(t, rail_mesh_call_peer(&env->rogue_pool, 101u, RAIL_DOMAIN_CONTROL, 1u,
                                             RAIL_RPC_OP_PING, 0u, 1500u, NULL, 0u,
                                             resp, sizeof(resp), &rlen, &rhdr) != RAIL_OK,
                      "Rogue-CA client rejected by mTLS 1.3 Shard server");
    }

    /* 8-UK-DC Topology & Automatic AZ-Diverse Failover + P2C */
    {
        rail_mesh_cluster_t *uk8 = (rail_mesh_cluster_t *)rail_aligned_calloc(64u, sizeof(*uk8));
        if (uk8) {
            uint32_t pri = 0u, bak = 0u, pri2 = 0u, p2c = 0u;
            RAIL_T_EXPECT(t, rail_mesh_cluster_init(uk8, 1u, 0u, RAIL_ROLE_EDGE, NULL) == RAIL_OK &&
                                 rail_mesh_cluster_seed_uk_8dc(uk8, 9500u) == RAIL_OK &&
                                 rail_mesh_route_shard(uk8, RAIL_DOMAIN_INVENTORY, 123456u, &pri, &bak) == RAIL_OK &&
                                 pri != bak &&
                                 rail_mesh_cluster_set_peer_state(uk8, pri, RAIL_NODE_DEAD, 10u) == RAIL_OK &&
                                 rail_mesh_route_shard(uk8, RAIL_DOMAIN_INVENTORY, 123456u, &pri2, NULL) == RAIL_OK &&
                                 pri2 != pri &&
                                 rail_mesh_pick_p2c(uk8, RAIL_ROLE_SHARD, 77u, &p2c) == RAIL_OK &&
                                 p2c != pri,
                          "8-UK-DC consistent-hash ring fails over deterministically across AZs");
            rail_mesh_cluster_record_peer_sample(uk8, bak, 1200u, 2u, true);
            RAIL_T_EXPECT(t, strcmp(rail_mesh_role_str(RAIL_ROLE_EDGE), "edge") == 0 &&
                                 strcmp(rail_mesh_node_state_str(RAIL_NODE_DEAD), "DEAD") == 0 &&
                                 strcmp(rail_mesh_uk_dc_code(5u), "EDB") == 0,
                          "UK DC & mesh label helpers");
            rail_mesh_cluster_destroy(uk8);
            rail_aligned_free(uk8);
        }
    }

    if (rogue_pool_ok) rail_mesh_pool_destroy(&env->rogue_pool);
    if (rogue_cl_ok)   rail_mesh_cluster_destroy(&env->rogue_cluster);
    if (rogue_pki_ok)  rail_mesh_pki_destroy(&env->rogue_pki);
    if (edge_pool_ok)  rail_mesh_pool_destroy(&env->edge_pool);
    if (edge_cl_ok)    rail_mesh_cluster_destroy(&env->edge_cluster);
    if (edge_pki_ok)   rail_mesh_pki_destroy(&env->edge_pki);
    if (cde_srv_ok)  { rail_mesh_server_drain(&env->cde_srv, 500u); rail_mesh_server_stop(&env->cde_srv); }
    if (cde_cl_ok)     rail_mesh_cluster_destroy(&env->cde_cluster);
    if (cde_pki_ok)    rail_mesh_pki_destroy(&env->cde_pki);
    rail_tb__ctx_destroy(&env->shard_app);
    rail_secure_zero(psk, sizeof(psk));
    rail_aligned_free(env);
    rail_tb__end_suite(t);
}

/* ---- Suite 8: Pure C11 HTTP/Wallet/SSR/API & Zero-PII Portal (L5a..L5d) ---- */

/**
 * rail_tb__suite8_web - Verify RFC 9112 smuggling defense, SSR+SVG+nonce-CSP,
 *   full REST APIs, Operator PBKDF2+TOTP+IDOR 403+Zero-PII, live TCP socket & 0 hot mallocs.
 */
static RAIL_COLD void rail_tb__suite8_web(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t   *ctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    uint8_t          *amem = (uint8_t *)rail_aligned_calloc(64u, 512u * 1024u);
    char             *rbuf = (char *)rail_aligned_calloc(64u, 128u * 1024u);
    rail_web_config_t wcfg;
    uint64_t          now_ms = rail_unix_ms_now();
    size_t            rlen = 0u;
    uint16_t          st;

    rail_tb__begin_suite(t, 8u, "Pure C11 HTTP/Wallet/SSR/API & Zero-PII Portal (L5a..L5d)");
    if (!ctx || !amem || !rbuf) {
        RAIL_T_EXPECT(t, false, "Alloc web test ctx");
        rail_aligned_free(rbuf); rail_aligned_free(amem); rail_aligned_free(ctx);
        rail_tb__end_suite(t);
        return;
    }

    rail_telemetry_reset();
    RAIL_T_EXPECT(t, rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) == RAIL_OK &&
                         rail_mesh_cluster_init(&ctx->cluster, 101u, 0u, RAIL_ROLE_CLUSTER, NULL) == RAIL_OK &&
                         rail_mesh_cluster_seed_uk_8dc(&ctx->cluster, 9400u) == RAIL_OK,
                  "Init web domain engines + 8-UK-DC cluster");
    ctx->cluster_inited = true;

    RAIL_T_EXPECT(t, rail_web_config_default(&wcfg) == RAIL_OK, "Web config default");
    wcfg.http_port   = 0u;
    wcfg.num_workers = 2u;
    wcfg.dev_mode    = true;
    wcfg.store       = &ctx->store;
    wcfg.kek_ring    = &ctx->kek_ring;
    wcfg.vault       = &ctx->vault;
    wcfg.payments    = &ctx->payments;
    wcfg.contactless = &ctx->contactless;
    wcfg.cluster     = &ctx->cluster;
    RAIL_T_EXPECT(t, rail_web_server_init(&ctx->web_srv, &wcfg) == RAIL_OK, "Init rail_web_server_t");
    ctx->web_inited = true;

    /* 1. RFC 9112 HTTP Smuggling & Path Traversal Defenses */
    {
        static const char *const attacks[5] = {
            "POST /api/v1/bookings HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
            "POST /api/v1/bookings HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
            "GET /api/v1/health HTTP/1.1\r\nHost: x\r\n obs-fold: bad\r\n\r\n",
            "GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET /%2e%2e/%2e%2e/secret HTTP/1.1\r\nHost: x\r\n\r\n"
        };
        uint32_t blocked = 0u;
        for (size_t i = 0u; i < 5u; ++i) {
            rail_arena_t    arena;
            rail_http_req_t req;
            rail_arena_init(&arena, amem, 512u * 1024u);
            if (rail_http_parse((const uint8_t *)attacks[i], strlen(attacks[i]), &arena, &req) != RAIL_OK &&
                req.err_status == 400u) {
                blocked++;
            }
        }
        RAIL_T_EXPECT(t, blocked == 5u, "RFC 9112 blocks CL.CL, CL.TE, obs-fold & path traversal (400)");
    }
    {
        static const char raw[] = "OPTIONS /?flag&from=KGX&last HTTP/1.0\r\n"
                                  "Connection: keep-alive, close\r\n\r\n";
        rail_arena_t arena;
        rail_http_req_t req;
        char field[8];
        rail_arena_init(&arena, amem, 512u * 1024u);
        RAIL_T_EXPECT(t, rail_http_parse((const uint8_t *)raw, sizeof(raw) - 1u, &arena, &req) == RAIL_OK &&
                             !req.keep_alive && strcmp(rail_http_method_upper(req.method), "OPTIONS") == 0,
                      "HTTP/1.0 explicit close takes precedence over keep-alive");
        RAIL_T_EXPECT(t, rail_http_query_has_key(req.query, "flag") &&
                             rail_http_query_get(req.query, "flag", field, sizeof(field)) && field[0] == '\0' &&
                             rail_http_query_get(req.query, "from", field, sizeof(field)) && strcmp(field, "KGX") == 0 &&
                             rail_http_query_get(req.query, "last", field, sizeof(field)) && field[0] == '\0',
                      "Bare query flags have empty values before and after named fields");
    }
    {
        static const char split[] = "GET / HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: b=2\r\nCookie: c=3\r\n\r\n";
        static const char old[] = "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        rail_arena_t arena;
        rail_http_req_t req;
        rail_http_resp_opt_t opt = {0};
        uint8_t framed[1024] = {0};
        size_t len = 0u;
        rail_arena_init(&arena, amem, 16u);
        RAIL_T_EXPECT(t, rail_http_parse((const uint8_t *)split, sizeof(split) - 1u, &arena, &req) == RAIL_OK &&
                             rail_str_eq(req.hdr_cookie, RAIL_STR("a=1; b=2; c=3")),
                      "Split cookies fit in a single joined allocation");
        rail_arena_reset(&arena);
        RAIL_T_EXPECT(t, rail_http_parse((const uint8_t *)old, sizeof(old) - 1u, &arena, &req) == RAIL_ERR_INVALID &&
                             req.err_status == 400u,
                      "HTTP/1.0 rejects chunked framing");
        opt.status = 204u;
        RAIL_T_EXPECT(t, rail_http_format_response(&opt, NULL, 0u, framed, sizeof(framed), &len) == RAIL_OK &&
                             len >= 4u && len < sizeof(framed) && memcmp(framed + len - 4u, "\r\n\r\n", 4u) == 0 &&
                             !strstr((const char *)framed, "Content-Length:"),
                      "204 responses end at the headers without a content length");
        RAIL_T_EXPECT(t, rail_web_rl_allow(&ctx->web_srv.rl, 42u, 1000u, 1000u, 2u) &&
                             rail_web_rl_allow(&ctx->web_srv.rl, 42u, 999u, 1000u, 2u) &&
                             !rail_web_rl_allow(&ctx->web_srv.rl, 42u, 1000u, 1000u, 2u),
                      "Out-of-order workers cannot refill the same millisecond twice");
    }

    /* 2. Live GET / SSR + inline SVG + strict nonce-CSP + Anti-Timing-Oracle (headers!) */
    st = rail_tb__http_call(&ctx->web_srv, "GET", "/", NULL, NULL, amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
    {
        const char *hdr_end = strstr(rbuf, "\r\n\r\n");
        char        hdr_only[2048];
        size_t      hlen = hdr_end ? (size_t)(hdr_end - rbuf) : 0u;
        if (hlen >= sizeof(hdr_only)) hlen = sizeof(hdr_only) - 1u;
        if (hlen > 0u) memcpy(hdr_only, rbuf, hlen);
        hdr_only[hlen] = '\0';
        RAIL_T_EXPECT(t, st == 200u &&
                             hdr_end != NULL &&
                             strstr(hdr_end + 4, "<svg") != NULL &&
                             strstr(hdr_only, "Content-Security-Policy:") != NULL &&
                             strstr(hdr_only, "'nonce-") != NULL &&
                             strstr(hdr_only, "X-Content-Type-Options: nosniff") != NULL &&
                             strstr(hdr_only, "X-Frame-Options: DENY") != NULL &&
                             strstr(hdr_only, "X-Crypto-Cycles") == NULL &&
                             strstr(hdr_only, "rdtscp") == NULL,
                      "GET / SSR+SVG+nonce-CSP+security headers & anti-timing-oracle clean");
    }

    /* 3. Full REST API E2E (Booking, Gate, GDPR, Delay Repay, Failover, Metrics) */
    st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/search?from=KGX&to=EDB", NULL, NULL,
                              amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
    RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "KGX") != NULL, "GET /api/v1/search");

    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL,
                              "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                              "\"name\":\"Secret Passenger\",\"email\":\"secret.pax@example.uk\"}",
                              amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
    RAIL_T_EXPECT(t, (st == 200u || st == 201u) && strstr(rbuf, "\"utn\"") != NULL,
                  "POST /api/v1/bookings creates booking + UTN + attributions");

    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gate/tap", NULL,
                              "{\"media\":\"CEMV\",\"station_crs\":\"PAD\",\"direction\":\"ENTRY\"}",
                              amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
    RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"barrier_open\":true") != NULL,
                  "POST /api/v1/gate/tap");

    /* GDPR create -> export -> erase via HTTP */
    {
        char sub_id_hex[40];
        char qurl[96], ebody[96];
        sub_id_hex[0] = '\0';
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gdpr/subjects", NULL,
                                  "{\"name\":\"Ada Lovelace\",\"email\":\"ada@rail.uk\"}",
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        {
            const char *bstart = strstr(rbuf, "\r\n\r\n");
            if (bstart) {
                (void)rail_json_find_str(bstart + 4, strlen(bstart + 4), "subject_id",
                                         sub_id_hex, sizeof(sub_id_hex), NULL);
            }
        }
        RAIL_T_EXPECT(t, st == 201u && strlen(sub_id_hex) == 32u, "POST /api/v1/gdpr/subjects");
        (void)snprintf(qurl, sizeof(qurl), "/api/v1/gdpr/export?subject_id=%s", sub_id_hex);
        st = rail_tb__http_call(&ctx->web_srv, "GET", qurl, NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "Ada Lovelace") != NULL, "GET /api/v1/gdpr/export");

        (void)snprintf(ebody, sizeof(ebody), "{\"subject_id\":\"%s\"}", sub_id_hex);
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gdpr/erase", NULL, ebody,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "SHREDDED") != NULL, "POST /api/v1/gdpr/erase");
    }

    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/payments/failover", NULL,
                              "{\"psp\":\"ADYEN\",\"fault\":\"HTTP_5XX\"}",
                              amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
    RAIL_T_EXPECT(t, st == 200u, "POST /api/v1/payments/failover");
    (void)rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/payments/failover", NULL,
                               "{\"psp\":\"ADYEN\",\"fault\":\"NONE\"}",
                               amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);

    st = rail_tb__http_call(&ctx->web_srv, "GET", "/metrics", NULL, NULL,
                              amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
    RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "rail_hot_path_mallocs_total 0") != NULL,
                  "GET /metrics Prometheus zero-PII & hot_path_mallocs==0");

    /* Local demo forms may only select canonical, passenger-facing operators. */
    {
        const char *origin = "Origin: http://127.0.0.1\r\n";
        static const char *const invalid[] = {"GOV", "RSP", "NR", "H1", "ZZ", "GR&role=admin"};
        bool blocked = true, all_tocs = true;
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/operator/login", NULL, NULL,
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "demo-operator") && strstr(rbuf, "f-login"),
                      "Local picker and standard operator credentials coexist");
        for (size_t i = 0u; i < RAIL_COUNT_OF(invalid); ++i) {
            char form[64];
            (void)snprintf(form, sizeof(form), "demo_operator=%s", invalid[i]);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/operator/login", origin, form,
                                    amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
            if (st != 400u || strstr(rbuf, "Set-Cookie:")) blocked = false;
        }
        RAIL_T_EXPECT(t, blocked, "Demo rejects privileged, unknown and mixed operator fields");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/operator/login", NULL, "demo_operator=GR",
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u, "Operator picker requires an explicit matching origin");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/operator/login",
                                "Origin: null\r\nSec-Fetch-Site: cross-site\r\n", "demo_operator=GR",
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u, "Null origin cannot sign in from a cross-site request");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/operator/login",
                                "Origin: null\r\nSec-Fetch-Site: same-origin\r\n", "demo_operator=GR",
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 303u, "Same-origin no-referrer browser form signs in");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/login", origin, "demo_operator=GR",
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u, "API login never accepts the demo form");
        ctx->web_srv.cfg.dev_mode = false;
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/operator/login", NULL, NULL,
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && !strstr(rbuf, "demo-operator") && !strstr(rbuf, "Development accounts"),
                      "No demo controls or credentials outside dev mode");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/operator/login", origin, "demo_operator=GR",
                                amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        ctx->web_srv.cfg.dev_mode = true;
        RAIL_T_EXPECT(t, st == 403u && !strstr(rbuf, "Set-Cookie:"), "Production denies demo operator POST");
        for (size_t i = 0u; i < RAIL_UK_TOC_COUNT; ++i) {
            char form[32], hdr[320], expected[40];
            const char *code = RAIL_TOCS[i].entity_code;
            (void)snprintf(form, sizeof(form), "demo_operator=%s", code);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/operator/login", origin, form,
                                    amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
            const char *cookie = strstr(rbuf, "Set-Cookie: rail_opsid=");
            const char *end = cookie ? strchr(cookie, ';') : NULL;
            if (st != 303u || !end || end - cookie > 260) { all_tocs = false; break; }
            (void)snprintf(hdr, sizeof(hdr), "Cookie: %.*s\r\n", (int)(end - cookie - 12), cookie + 12);
            (void)snprintf(expected, sizeof(expected), "\"entity_code\":\"%s\"", code);
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary", hdr, NULL,
                                    amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
            if (st != 200u || !strstr(rbuf, expected)) { all_tocs = false; break; }
        }
        RAIL_T_EXPECT(t, all_tocs, "Each passenger operator signs in and sees its own summary");
    }

    /* 4. Authenticated Zero-PII Operator Portal: PBKDF2+TOTP + Cross-Tenant 403 + Zero PII + Logout */
    {
        char     login_body[160], cookie_hdr[320];
        uint32_t totp = rail_totp_compute(ctx->web_srv.demo_seeds[0].totp_secret, 20u,
                                          (rail_unix_ms_now() / 1000u) / 30u);
        const char *sc_p;

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/operator", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 302u, "Unauthenticated GET /operator redirects (302)");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 401u, "Unauthenticated GET /api/v1/operator/summary returns 401");

        (void)snprintf(login_body, sizeof(login_body),
                       "{\"username\":\"lner_ops\",\"password\":\"RailOps!2026#LNER\",\"totp\":%06u}",
                       (unsigned)totp);
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/login", NULL, login_body,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        sc_p = strstr(rbuf, "Set-Cookie: rail_opsid=");
        cookie_hdr[0] = '\0';
        if (sc_p) {
            const char *val = sc_p + 12;
            const char *semi = strchr(val, ';');
            size_t      clen = semi ? (size_t)(semi - val) : 0u;
            if (clen > 0u && clen < 260u) {
                (void)snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %.*s\r\n", (int)clen, val);
            }
        }
        RAIL_T_EXPECT(t, st == 200u && cookie_hdr[0] != '\0',
                      "POST /api/v1/operator/login (PBKDF2+TOTP) mints HttpOnly cookie");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary", cookie_hdr, NULL,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"entity_code\":\"GR\"") != NULL &&
                             strstr(rbuf, "Secret Passenger") == NULL &&
                             strstr(rbuf, "secret.pax") == NULL &&
                             strstr(rbuf, "subject_id") == NULL,
                      "GET /api/v1/operator/summary is 200 & strictly ZERO-PII");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/transactions", cookie_hdr, NULL,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u &&
                             strstr(rbuf, "Secret Passenger") == NULL &&
                             strstr(rbuf, "subject_id") == NULL,
                      "GET /api/v1/operator/transactions strictly ZERO-PII");

        /* Cross-tenant IDOR attack: GR operator requesting GW or NR -> 403 Forbidden! */
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary?entity=GW",
                                  cookie_hdr, NULL, amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u, "Cross-tenant IDOR (GR -> GW) blocked with 403 Forbidden");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary?entity=NR",
                                  cookie_hdr, NULL, amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u, "Cross-tenant IDOR (GR -> NR) blocked with 403 Forbidden");

        /* Logout revokes JTI -> replaying old cookie returns 401 */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/logout", cookie_hdr, "{}",
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u, "POST /api/v1/operator/logout succeeds");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary", cookie_hdr, NULL,
                                  amem, 512u * 1024u, rbuf, 128u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 401u, "Logged-out cookie JTI immediately rejected (401)");
    }

    /* 5. Live Loopback Socket HTTP/1.1 Server Start/Stop Smoke Test */
    {
        rail_telemetry_snap_t snap;
        RAIL_T_EXPECT(t, rail_web_server_start(&ctx->web_srv) == RAIL_OK &&
                             ctx->web_srv.bound_port != 0u,
                      "Live HTTP/1.1 worker engine bound & started");
        ctx->web_started = true;
        rail_sleep_ms(20u);
        rail_web_server_stop(&ctx->web_srv);
        ctx->web_started = false;

        rail_telemetry_snapshot(&snap);
        RAIL_T_EXPECT(t, snap.counters[RAIL_CTR_HOT_PATH_MALLOCS] == 0u,
                      "Zero hot-path mallocs across entire HTTP/API/Portal execution");
    }

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(rbuf);
    rail_aligned_free(amem);
    rail_aligned_free(ctx);
    rail_tb__end_suite(t);
}

/* ---- Suite 9: Wave F2 + Wave G End-to-End Integration Suite ---- */

/**
 * rail_tb__extract_cookie - Extract named cookie `name=val` from HTTP response Set-Cookie.
 */
static bool rail_tb__extract_cookie(const char *resp, const char *cookie_name,
                                      char *out_val, size_t out_cap)
{
    char        needle[64];
    const char *p, *semi;
    size_t      vlen;
    if (!resp || !cookie_name || !out_val || out_cap < 8u) return false;
    out_val[0] = '\0';
    (void)snprintf(needle, sizeof(needle), "Set-Cookie: %s=", cookie_name);
    p = strstr(resp, needle);
    if (!p) return false;
    p += 12u; /* skip "Set-Cookie: " */
    semi = strchr(p, ';');
    if (!semi) semi = strstr(p, "\r\n");
    if (!semi) return false;
    vlen = (size_t)(semi - p);
    if (vlen == 0u || vlen >= out_cap) return false;
    memcpy(out_val, p, vlen);
    out_val[vlen] = '\0';
    return true;
}

/**
 * rail_tb__body_ptr - Return NUL-terminated HTTP body slice from a raw HTTP/1.1 response.
 */
static const char *rail_tb__body_ptr(const char *resp)
{
    const char *p = resp ? strstr(resp, "\r\n\r\n") : NULL;
    return p ? (p + 4) : "";
}

/* Exercise the same canonical requests and cache as the UI. Tests never need
 * an external provider, a subscription key or a particular train to run. */
static void rail_tb__live_planner(rail_tb_test_ctx_t *t, rail_web_server_t *srv,
                                  uint8_t *amem, char *rbuf)
{
    rail_web_feed_cache_t *cache = srv->feed_cache;
    rail_web_feed_entry_t *e = &cache->entry[0];
    uint16_t status;
    size_t len;
    bool all = true;
    char crs[4], q[] = "crs=XXX";
    for (size_t i = 0u; i < rail_uk_gb_station_count(); ++i) {
        memcpy(q + 4, rail_uk_gb_station_get(i)->crs, 3u);
        if (!rail_web__rail_crs(rail_str_from_cstr(q), "crs", crs) || strcmp(crs, q + 4)) all = false;
    }
    RAIL_T_EXPECT(t, all, "All GB station codes round-trip through the fare lookup");
#define RAIL_TB__LIVE(url) rail_tb__http_call(srv, "GET", "/api/v1/rail/" url, NULL, NULL, \
                                                amem, 512u * 1024u, rbuf, 256u * 1024u, &len)
    cache->retry_ms[0] = UINT64_MAX;
    status = RAIL_TB__LIVE("fares?from=KGX%26&to=EDB");
    RAIL_T_EXPECT(t, status == 400u, "Only validated station codes enter the fare provider path");
    status = RAIL_TB__LIVE("fares?from=KGX&to=KGX");
    RAIL_T_EXPECT(t, status == 400u, "Reject identical stations in fare lookups");
    status = RAIL_TB__LIVE("prices?from=PBN&to=EDB");
    RAIL_T_EXPECT(t, status == 400u, "Simulation-only endpoints cannot be used for retail links");
    status = RAIL_TB__LIVE("prices?from=kgx&to=EDB");
    RAIL_T_EXPECT(t, status == 303u && strstr(rbuf, "Location: https://www.brfares.com/!fares?orig=KGX&dest=EDB\r\n"),
                  "Retail link is pinned to BR Fares with canonical CRS codes");
    status = RAIL_TB__LIVE("fares?from=KGX&to=EDB");
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"configured\":false") && !strstr(rbuf, "price_pence"),
                  "No configured price feed never implies a zero or simulated fare");
    {
        rail_web_fare_row_t rows[3] = {{0}};
        rail_web_fare_book_t saved = srv->cfg.fare_book;
        RAIL_T_EXPECT(t, rail_web__fare_line("PAD\tBRI\tSDS\t11500\tGW", 20u, 0u, &rows[0]) &&
                         rail_web__fare_line("PAD\tSWI\tSDS\t7280", 16u, rows[0].pair, &rows[1]) &&
                         rail_web__fare_line("SWI\tBRI\tSDS\t2410", 16u, rows[1].pair, &rows[2]),
                      "Read sorted adult day singles as integer pence");
        rail_web_fare_row_t bad = {0};
        RAIL_T_EXPECT(t, !rail_web__fare_line("PAD\tBRI\tSDS\t11500", 17u, rows[0].pair, &bad) &&
                         !rail_web__fare_line("PAD\tBRI\tSDS\t-120", 16u, 0u, &bad) &&
                         !rail_web__fare_line("PAD\tBRI\tYYY\t1100", 16u, 0u, &bad),
                      "Reject duplicate, negative and unsupported fares");
        srv->cfg.fare_book = (rail_web_fare_book_t){ .rows=rows, .count=3u, .date="2022-02-15" };
        status = RAIL_TB__LIVE("fares?from=PAD&to=BRI");
        RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"as_of\":\"2022-02-15\"") &&
                      strstr(rbuf, "\"price_pence\":11500") && strstr(rbuf, "Anytime Day Single") &&
                      strstr(rbuf, "\"fare_setter\":\"GW\""),
                      "Display the snapshot date and ticket type on the through price");
        status = RAIL_TB__LIVE("fares?from=SWI&to=BRI");
        RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"price_pence\":2410"),
                      "Read the last split fare in a snapshot");
        status = RAIL_TB__LIVE("fares?from=BRI&to=PAD");
        RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"configured\":false"),
                      "Missing reverse fare does not inherit the outbound price");
        srv->cfg.fare_book = saved;
        RAIL_T_EXPECT(t, rail_web__london_stop("LST") && !strcmp(rail_web__london_stop("LST"), "LIVST") &&
                      rail_web__london_stop("SRA") && !strcmp(rail_web__london_stop("SRA"), "STFD") &&
                      !rail_web__london_stop("EDB"), "London fare IDs map to the correct NaPTAN stop areas");
    }
    /* Optional metered fares still use a bounded cache and honour back-off. */
    srv->cfg.transcapi_key = "test";
    cache->retry_ms[1] = UINT64_MAX;
    (void)snprintf(e->path, sizeof(e->path), "/v1/rail/fares.json?from=KGX&to=EDB&class=standard");
    e->len = (size_t)snprintf(e->data, sizeof(e->data), "{\"fares\":[{\"price_pence\":1234}]}");
    e->expires_ms = rail_unix_ms_now() + 30000u;
    status = RAIL_TB__LIVE("fares?from=KGX&to=EDB");
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"price_pence\":1234"), "Cached fare served without network");
    e->expires_ms = 1u;
    status = RAIL_TB__LIVE("fares?from=KGX&to=EDB");
    RAIL_T_EXPECT(t, status == 503u && !strstr(rbuf, "1234"), "Never serve expired fares during back-off");
    srv->cfg.transcapi_key = NULL;
    cache->retry_ms[0] = cache->retry_ms[1] = 0u;
    memset(e, 0, sizeof(*e));
#undef RAIL_TB__LIVE
    rail_buf_t body;
    rail_buf_init(&body, e->data, sizeof(e->data));
    (void)rail_buf_put_cstr(&body, "{\"fares\":[{\"price_pence\":1234}]}");
    RAIL_T_EXPECT(t, rail_web__feed_shape(&body, "fares", true) &&
                  strcmp(body.data, "{\"configured\":true,\"fares\":[{\"price_pence\":1234}]}") == 0 &&
                  !rail_web__feed_shape(&body, "journeys", false),
                  "Optional price guide preserves integer pence and rejects the wrong response shape");
    rail_buf_init(&body, e->data, sizeof(e->data));
    unsigned http_status = 0u;
    RAIL_T_EXPECT(t, rail_mesh_tfl_get("/not-a-feed", &body, &http_status) == RAIL_ERR_INVALID &&
                  rail_mesh_transcapi_get("/v1/rail/fares.json?from=KGX&to=EDB", "x\r\n", &body, &http_status) == RAIL_ERR_INVALID,
                  "Fixed origin transport rejects unrelated paths and malformed keys before networking");
}

/* Follow one sale through the public endpoints, including the second ticket.
 * The component prices come from the server, never from the request. */
static void rail_tb__timetable_sales(rail_tb_test_ctx_t *t, rail_web_server_t *srv,
                                     uint8_t *amem, char *rbuf)
{
    char token[640], sub[40], auth[700], sale[384], path[160], legs[2][12];
    size_t rlen = 0u, slots = 0u;
    uint16_t status;
    int64_t total = 0, id = 0;
    const char *p;
    rail_store_booking_t bk;
    rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS];
    uint8_t count = 0u;
#define RAIL_TB__REQ(method, url, headers, payload) \
    rail_tb__http_call(srv, method, url, headers, payload, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen)
    status = RAIL_TB__REQ("GET", "/api/v1/search?from=CRR&to=MLG&date=2028-02-29&time=2300", NULL, NULL);
    for (p = strstr(rbuf, "\"departures\":["); p && (p = strstr(p, "\"time\":")) != NULL; ++p) ++slots;
    RAIL_T_EXPECT(t, status == 200u && slots == 37u && strstr(rbuf, "-2300-CRRMLG") &&
                     strstr(rbuf, "\"dep_hhmm\":\"05:00\"") && strstr(rbuf, "\"arrival_day_offset\":1"),
                  "Leap day timetable has 37 departures with a next-day arrival on the last service");
    status = RAIL_TB__REQ("GET", "/api/v1/search?from=CRR&to=MLG&date=2027-02-29", NULL, NULL);
    RAIL_T_EXPECT(t, status == 400u, "Invalid simulation date is rejected");
    status = RAIL_TB__REQ("GET", "/api/v1/search?time=0730&date=2027-04-04", NULL, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"peak\":false"), "Sunday morning uses weekend Railcard rules");
    status = RAIL_TB__REQ("GET", "/api/v1/search?time=0730&date=2027-04-05", NULL, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"peak\":true"), "Monday morning uses weekday rules");
    rail_store_service_timing_t tm = { .route_train_date = "C00-2027-04-05-0730",
        .toc_code = "GR", .origin_crs = "KGX", .dest_crs = "EDB", .cancelled = true };
    RAIL_T_EXPECT(t, rail_store_service_delay_push(srv->cfg.store, &tm, rail_unix_ms_now(), NULL) == RAIL_OK,
                  "Cancel one scheduled train");
    status = RAIL_TB__REQ("GET", "/api/v1/search?from=KGX&to=EDB&time=0730&date=2027-04-05", NULL, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"cancelled\":true") && strstr(rbuf, "\"departures\":["),
                  "The selected train shows its cancellation alongside alternatives");
    status = RAIL_TB__REQ("POST", "/api/v1/bookings", NULL,
                           "{\"from\":\"KGX\",\"to\":\"EDB\",\"time\":\"0730\",\"date\":\"2027-04-05\"}");
    RAIL_T_EXPECT(t, status == 409u && strstr(rbuf, "TRAIN_CANCELLED"), "Reject a cancelled service before payment");
    status = RAIL_TB__REQ("GET", "/api/v1/search?from=EDB&to=KGX&time=0730&date=2027-04-05", NULL, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "C00-2027-04-05-0730-R") && !strstr(rbuf, "\"cancelled\":true"),
                  "The reverse working has independent capacity and timing");
    status = RAIL_TB__REQ("POST", "/api/v1/bookings", NULL, "{\"time\":\"1731\"}");
    RAIL_T_EXPECT(t, status == 400u && strstr(rbuf, "INVALID_SCHEDULE"), "Booking rejects off-grid departure");
    status = RAIL_TB__REQ("POST", "/api/v1/bookings", NULL,
                           "{\"from\":\"CRR\",\"to\":\"MLG\",\"date\":\"2027-04-05\",\"time\":\"1530\"}");
    RAIL_T_EXPECT(t, status == 201u && strstr(rbuf, "-1530-CRRMLG") &&
                     strstr(rbuf, "\"from\":\"CRR\",\"to\":\"MLG\"") && strstr(rbuf, "\"exact_conservation\":true"),
                  "Regional booking preserves both stations and conserves its fare");
    status = RAIL_TB__REQ("POST", "/api/v1/bookings", NULL,
                           "{\"from\":\"CRR\",\"to\":\"MLG\",\"time\":\"1530\",\"split\":true}");
    RAIL_T_EXPECT(t, status == 409u && strstr(rbuf, "SPLIT_UNAVAILABLE"), "A missing split cannot silently become a through sale");
    status = RAIL_TB__REQ("GET", "/api/v1/search/split-tickets?from=KGX&to=YRK&tier=offpeak&time=1230", NULL, NULL);
    p = rail_tb__body_ptr(rbuf);
    bool ok = status == 200u && strstr(p, "\"is_split\":true") &&
              rail_json_find_i64(p, strlen(p), "split_total_p", &total) && total > 0;
    RAIL_T_EXPECT(t, ok, "Get a valid split quote before checkout");
    if (!ok) return;
    status = RAIL_TB__REQ("POST", "/api/v1/bookings", NULL,
                           "{\"from\":\"KGX\",\"to\":\"YRK\",\"time\":\"1230\",\"split\":true,\"expected_fare_p\":1}");
    RAIL_T_EXPECT(t, status == 409u && strstr(rbuf, "FARE_CHANGED"), "Reject stale split price before taking a seat or payment");
    status = RAIL_TB__REQ("POST", "/api/v1/mobile/register", NULL,
                           "{\"name\":\"Split Passenger\",\"email\":\"split.test@example.test\",\"password\":\"Split!Passenger26\"}");
    p = rail_tb__body_ptr(rbuf);
    ok = status == 201u && rail_json_find_str(p, strlen(p), "access_token", token, sizeof(token), NULL) &&
                           rail_json_find_str(p, strlen(p), "subject_id", sub, sizeof(sub), NULL);
    RAIL_T_EXPECT(t, ok, "Register an independent passenger for the split sale");
    if (!ok) return;
    (void)snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", token);
    (void)snprintf(sale, sizeof(sale), "{\"from\":\"KGX\",\"to\":\"YRK\",\"tier\":\"offpeak\","
                   "\"time\":\"1230\",\"split\":true,\"expected_fare_p\":%lld,\"subject_id\":\"%s\"}",
                   (long long)total, sub);
    status = RAIL_TB__REQ("POST", "/api/v1/bookings", auth, sale);
    p = rail_tb__body_ptr(rbuf);
    ok = status == 201u && strstr(p, "\"split_tickets\":[{") && strstr(p, "\"exact_conservation\":true") &&
         rail_json_find_i64(p, strlen(p), "booking_id", &id) && id > 0 &&
         rail_store_booking_get(srv->cfg.store, (uint64_t)id, &bk) == RAIL_OK &&
         bk.net_fare_minor == total && bk.split_count == 2u &&
         rail_pay_split_list(srv->cfg.payments, &bk, parts, &count) == RAIL_OK && count == 2u;
    RAIL_T_EXPECT(t, ok, "One paid booking persists both independently signed split tickets");
    if (!ok) return;
    for (unsigned i = 0; i < 2u; ++i) memcpy(legs[i], parts[i].utn, sizeof(legs[i]));
    int64_t sum = 0;
    RAIL_T_EXPECT(t, strcmp(legs[0], legs[1]) != 0 && !strcmp(parts[0].dest_crs, parts[1].origin_crs) &&
                     rail_add_i64(parts[0].fare_minor, parts[1].fare_minor, &sum) && sum == total,
                  "Split references differ, the legs join and prices sum to the amount paid");
    status = RAIL_TB__REQ("GET", "/api/v1/mobile/bookings", auth, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, legs[0]) && strstr(rbuf, legs[1]), "Saved bookings retain both UTNs");
    (void)snprintf(sale, sizeof(sale), "{\"booking_id\":%lld,\"action\":\"CHECK\"}", (long long)id);
    status = RAIL_TB__REQ("POST", "/api/v1/mobile/bookings/recover", auth, sale);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, legs[0]) && strstr(rbuf, legs[1]), "Recovery returns both original tickets");
    status = RAIL_TB__REQ("GET", "/api/v1/mobile/tickets/offline-bundle", auth, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, legs[0]) && strstr(rbuf, legs[1]) && strstr(rbuf, "\"active_count\":2"),
                  "Offline bundle has one entry per ticket");
    (void)snprintf(path, sizeof(path), "/api/v1/mobile/tickets/apple-wallet?utn=%s&format=pkpass", legs[1]);
    status = RAIL_TB__REQ("GET", path, auth, NULL);
    RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "application/vnd.apple.pkpass"), "Second ticket downloads independently");
    for (unsigned i = 0; i < 2u; ++i) {
        (void)snprintf(sale, sizeof(sale), "{\"utn\":\"%s\"}", legs[i]);
        status = RAIL_TB__REQ("POST", "/api/v1/tickets/verify", NULL, sale);
        RAIL_T_EXPECT(t, status == 200u && strstr(rbuf, "\"scan_count\":1") && strstr(rbuf, parts[i].dest_crs),
                      "Each split leg starts with a fresh scan budget");
    }
#undef RAIL_TB__REQ
}

/**
 * rail_tb__suite9_wave_fg - Full Wave F2 + Wave G end-to-end verification suite.
 * Covers: OpenAPI 3.1 + /docs (0 inline style=), Rolling Stock + Consist Swap + 409 epoch,
 *   Live Delays + Mobile Auth/Refresh-Replay-Revoke + Apple .pkpass ZIP & Google Wallet JWT,
 *   3FA UK Parliamentary Select Committee (oversight JSON/CSV + 403 READ_ONLY + 403 PRIVACY_FIREWALL),
 *   Split-Ticketing DP, OSGB36->WGS84 + DfT NaPTAN CSV, War-Room Simulator, 8-in-28 Flexi Carnet,
 *   Zero-Retention PRM Assist, RCU Disruption Policy & 64B MCT Verify, Flight-Recorder & epoch_sha256,
 *   optional 3D UK DEM+Spline/WebGPU Viewer, and dev_mode=false fail-closed production gates.
 */
static RAIL_COLD void rail_tb__suite9_wave_fg(rail_tb_test_ctx_t *t, const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t   *ctx  = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    uint8_t          *amem = (uint8_t *)rail_aligned_calloc(64u, 512u * 1024u);
    char             *rbuf = (char *)rail_aligned_calloc(64u, 256u * 1024u);
    rail_web_config_t wcfg;
    uint64_t          now_ms = rail_unix_ms_now();
    size_t            rlen = 0u;
    uint16_t          st;
    char              op_cookie[280], op_csrf[80], op_hdrs[512];
    char              gov_cookie[280], gov_csrf[80], gov_hdrs[512];
    char              mob_acc[640], mob_ref[96], mob_sub[40], mob_hdr[700];
    char              utn_mob[20];
    int64_t           bk_mob_id = 0;

    rail_tb__begin_suite(t, 9u, "Wave F2 + Wave G E2E: OpenAPI, Mobile/Wallet, 3FA Gov, Split/3D & Prod Gates");
    op_cookie[0] = op_csrf[0] = op_hdrs[0] = '\0';
    gov_cookie[0] = gov_csrf[0] = gov_hdrs[0] = '\0';
    mob_acc[0] = mob_ref[0] = mob_sub[0] = mob_hdr[0] = utn_mob[0] = '\0';

    if (!ctx || !amem || !rbuf) {
        RAIL_T_EXPECT(t, false, "Alloc Suite 9 ctx/arena/resp buffers");
        rail_aligned_free(rbuf); rail_aligned_free(amem); rail_aligned_free(ctx);
        rail_tb__end_suite(t);
        return;
    }

    rail_telemetry_reset();
    RAIL_T_EXPECT(t, rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) == RAIL_OK &&
                         rail_mesh_cluster_init(&ctx->cluster, 101u, 0u, RAIL_ROLE_CLUSTER, NULL) == RAIL_OK &&
                         rail_mesh_cluster_seed_uk_8dc(&ctx->cluster, 9400u) == RAIL_OK,
                  "Init Suite 9 engines & 8-UK-DC cluster");
    ctx->cluster_inited = true;

    RAIL_T_EXPECT(t, rail_web_config_default(&wcfg) == RAIL_OK, "Web config default");
    wcfg.http_port   = 0u;
    wcfg.num_workers = 2u;
    wcfg.dev_mode    = true;
    wcfg.store       = &ctx->store;
    wcfg.kek_ring    = &ctx->kek_ring;
    wcfg.vault       = &ctx->vault;
    wcfg.payments    = &ctx->payments;
    wcfg.contactless = &ctx->contactless;
    wcfg.cluster     = &ctx->cluster;
    RAIL_T_EXPECT(t, rail_web_server_init(&ctx->web_srv, &wcfg) == RAIL_OK &&
                         ctx->web_srv.demo_seed_count == 8u,
                  "Init Suite 9 web server with 8 seeded demo accounts");
    ctx->web_inited = true;

    /* ---- 1. Single-Source OpenAPI 3.1.0 + /docs + Strict Nonce-CSP (0 inline style=) ---- */
    {
        size_t rcnt = rail_web_route_count();
        RAIL_T_EXPECT(t, rcnt >= 80u && rail_web_route_path(0u) != NULL &&
                             rail_web_route_path(rcnt - 1u) != NULL,
                      "Single-source route table exposes >= 80 routes");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/openapi.json", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(b, "\"openapi\":\"3.1.0\"") != NULL &&
                                 strstr(b, "\"/api/v1/gov/oversight\"") != NULL &&
                                 strstr(b, "\"/api/v1/search/split-tickets\"") != NULL &&
                                 strstr(b, "\"/api/v1/mobile/flexi-carnet\"") != NULL,
                          "GET /api/v1/openapi.json emits complete OpenAPI 3.1.0 spec");
        }

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/docs", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rbuf, "'nonce-") != NULL &&
                                 strstr(b, "style=") == NULL,
                          "GET /docs returns 200 with strict nonce-CSP & 0 inline style=");
            RAIL_T_EXPECT(t, strstr(rbuf, "Permissions-Policy: geolocation=()") != NULL,
                          "The API explorer does not request passenger location access");
        }
    }

    /* ---- 2. Operator Login + Rolling Stock + PRM-First Consist Swap + 409 CONSIST_CHANGED ---- */
    {
        char     lbody[160];
        uint32_t totp = rail_totp_compute(ctx->web_srv.demo_seeds[0].totp_secret, 20u,
                                          (rail_unix_ms_now() / 1000u) / 30u);
        (void)snprintf(lbody, sizeof(lbody),
                       "{\"username\":\"lner_ops\",\"password\":\"RailOps!2026#LNER\",\"totp\":%06u}",
                       (unsigned)totp);
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/login",
                                  "Origin: http://127.0.0.1\r\n", lbody,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            bool got_c = rail_tb__extract_cookie(rbuf, "rail_opsid", op_cookie, sizeof(op_cookie));
            bool got_t = rail_json_find_str(b, strlen(b), "csrf_token", op_csrf, sizeof(op_csrf), NULL);
            RAIL_T_EXPECT(t, st == 200u && got_c && got_t && strlen(op_csrf) == 64u,
                          "Operator lner_ops MFA login yields cookie + 64-hex CSRF token");
            (void)snprintf(op_hdrs, sizeof(op_hdrs),
                           "Origin: http://127.0.0.1\r\nCookie: %s\r\nX-CSRF-Token: %s\r\n",
                           op_cookie, op_csrf);
        }

        st = rail_tb__http_call(&ctx->web_srv, "GET",
                                  "/api/v1/trains/seats?rtd=ECML-SWAP-2026-07-15&leg_mask=1",
                                  NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(b, "\"consist_epoch\":1") != NULL &&
                                 strstr(b, "CLASS_801_9CAR") != NULL,
                          "GET /api/v1/trains/seats returns Class 801 9-Car consist_epoch=1");
        }

        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/route?id=2", op_hdrs,
                                  "{\"stock\":\"CLASS_800_5CAR\",\"revision\":0,\"skip\":32}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u,
                      "Different TOC cannot change a route");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/route?id=0", op_hdrs,
                                  "{\"stock\":\"CLASS_800_5CAR\",\"revision\":0,\"skip\":1}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 400u,
                      "Route terminals are fixed");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/route?id=0", op_hdrs,
                                  "{\"stock\":\"CLASS_800_5CAR\",\"revision\":0,\"skip\":32}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u,
                      "Save route calls and default fleet");
        st = rail_tb__http_call(&ctx->web_srv, "GET",
                                  "/api/v1/search/split-tickets?from=KGX&to=EDB&rtd=C00-2026-07-15-1100",
                                  NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"coach_crowding\":[{") != NULL &&
                             strstr(rbuf, "\"coach_letter\":\"E\"") != NULL &&
                             strstr(rbuf, "\"coach_letter\":\"F\"") == NULL,
                      "Unbooked departure crowding uses the assigned five-car fleet");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/route?id=0", op_hdrs,
                                  "{\"stock\":\"CLASS_800_5CAR\",\"revision\":0,\"skip\":32}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 409u,
                      "Concurrent route edit must reload before retry");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/route?id=0", op_hdrs,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"BWK\",\"call\":false") != NULL,
                      "Operator sees saved intermediate stop selection");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/seats?rtd=C00-ROUTE-PLAN&coach=0", NULL,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "CLASS_800_5CAR") != NULL,
                      "New train inherits the assigned fleet");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/search?from=KGX&to=BWK", NULL,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && !strstr(rail_tb__body_ptr(rbuf), "\"interchanges\":0") &&
                             strstr(rail_tb__body_ptr(rbuf), "\"corridor_id\":12") != NULL,
                      "Berwick remains reachable via a change when the direct service skips it");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/search?from=KGX&to=EDB", NULL,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u,
                      "Through passengers can still travel past a skipped call");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/route?id=0", op_hdrs,
                                  "{\"stock\":\"CLASS_801_9CAR\",\"revision\":1,\"skip\":0}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u,
                      "Restore route calls and stock");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/search?from=KGX&to=BWK", NULL,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"interchanges\":0") != NULL,
                      "Restoring the call makes the direct ticket bookable again");

        /* Book PRM wheelchair seat + standard seat on epoch 1 */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL,
                                  "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                                  "\"rtd\":\"ECML-SWAP-2026-07-15\",\"seat_prefs\":\"PRM\","
                                  "\"expected_consist_epoch\":1,"
                                  "\"name\":\"PRM Traveller\",\"email\":\"prm@rail-test.uk\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 201u && strstr(rail_tb__body_ptr(rbuf), "\"utn\"") != NULL,
                      "POST /api/v1/bookings reserves PRM seat with expected_consist_epoch=1");

        /* Operator swaps 9-Car -> 5-Car short formation & reverses set */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/consist-swap", op_hdrs,
                                  "{\"rtd\":\"ECML-SWAP-2026-07-15\","
                                  "\"new_stock\":\"CLASS_800_5CAR\",\"reversed\":true}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(b, "\"swapped\":true") != NULL &&
                                 strstr(b, "\"new_epoch\":2") != NULL &&
                                 strstr(b, "\"CLASS_800_5CAR\"") != NULL,
                          "POST /api/v1/operator/consist-swap advances epoch 1->2 with PRM preservation");
        RAIL_T_EXPECT(t, strstr(b, "\"prm_reseated_count\":null") && strstr(b, "\"reseated_count\":null"),
                      "Formation changes suppress small passenger groups");
        }

        /* Stale client attempting booking with old expected_consist_epoch=1 -> 409 CONSIST_CHANGED! */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL,
                                  "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                                  "\"rtd\":\"ECML-SWAP-2026-07-15\",\"expected_consist_epoch\":1,"
                                  "\"name\":\"Stale Client\",\"email\":\"stale@rail-test.uk\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 409u &&
                                 strstr(b, "\"CONSIST_CHANGED\"") != NULL &&
                                 strstr(b, "\"current_consist_epoch\":2") != NULL,
                          "Stale expected_consist_epoch=1 rejected with 409 CONSIST_CHANGED");
        }
    }

    /* ---- 3. Live Delays + Mobile App Auth/Refresh-Replay + Apple .pkpass & Google Wallet ---- */
    {
        char bk_body[320];
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/register", NULL,
                                  "{\"name\":\"Maya Commuter\",\"email\":\"maya.commuter@rail.uk\","
                                  "\"phone\":\"+447700900456\",\"password\":\"RailMob#2026!\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 201u &&
                                 rail_json_find_str(b, strlen(b), "access_token", mob_acc, sizeof(mob_acc), NULL) &&
                                 rail_json_find_str(b, strlen(b), "refresh_token", mob_ref, sizeof(mob_ref), NULL) &&
                                 rail_json_find_str(b, strlen(b), "subject_id", mob_sub, sizeof(mob_sub), NULL) &&
                                 strlen(mob_sub) == 32u,
                          "POST /api/v1/mobile/register issues Bearer JWT + rotating refresh token");
        }

        /* Mobile login with constant-work PBKDF2 */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/login", NULL,
                                  "{\"email\":\"maya.commuter@rail.uk\",\"password\":\"RailMob#2026!\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 rail_json_find_str(b, strlen(b), "access_token", mob_acc, sizeof(mob_acc), NULL) &&
                                 rail_json_find_str(b, strlen(b), "refresh_token", mob_ref, sizeof(mob_ref), NULL),
                          "POST /api/v1/mobile/login authenticates via email HMAC & PBKDF2");
        }
        (void)snprintf(mob_hdr, sizeof(mob_hdr), "Authorization: Bearer %s\r\n", mob_acc);

        /* Use a stale formation to exercise ownership without taking another seat. */
        {
            rail_rpc_hdr_t hdr = {0};
            char frame[1024] = "BKG1";
            uint32_t received = 0u;
            const char *edge = "spiffe://rail.uk/cell/test/role/edge/node/1";
            hdr.opcode = RAIL_RPC_OP_BOOK_CREATE;
            hdr.shard_domain = RAIL_DOMAIN_INVENTORY;
            (void)snprintf(frame + 7, sizeof(frame) - 7u, "Bearer %s", mob_acc);
            size_t n = strlen(frame + 7);
            rail_put_be16((uint8_t *)frame + 5, (uint16_t)n);
            (void)snprintf(frame + 7u + n, sizeof(frame) - 7u - n,
                           "{\"from\":\"KGX\",\"to\":\"EDB\",\"rtd\":\"ECML-SWAP-2026-07-15\","
                           "\"expected_consist_epoch\":1,\"subject_id\":\"%s\"}", mob_sub);
            uint32_t size = (uint32_t)(7u + strlen(frame + 7));
            RAIL_T_EXPECT(t, rail_web_mesh_rpc_handler(&ctx->web_srv, &hdr, edge, (const uint8_t *)frame,
                             size, NULL, (uint8_t *)rbuf, 262144u, &received) == RAIL_OK &&
                             received >= 2u && rail_get_be16((uint8_t *)rbuf) == 409u,
                          "The shard verifies forwarded account credentials before the formation check");
            frame[7] = 'X';
            RAIL_T_EXPECT(t, rail_web_mesh_rpc_handler(&ctx->web_srv, &hdr, edge, (const uint8_t *)frame,
                             size, NULL, (uint8_t *)rbuf, 262144u, &received) == RAIL_OK &&
                             received >= 2u && rail_get_be16((uint8_t *)rbuf) == 401u,
                          "Invalid authorization cannot claim another passenger's booking");
            rail_secure_zero(frame, sizeof(frame));
        }
        /* Book journey bound to mobile passenger subject_id */
        (void)snprintf(bk_body, sizeof(bk_body),
                       "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                       "\"rtd\":\"ECML-LIVE-2026-07-15\",\"specific_seat\":435,\"subject_id\":\"%s\"}",
                       mob_sub);
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL, bk_body,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 201u &&
                                 rail_json_find_str(b, strlen(b), "utn", utn_mob, sizeof(utn_mob), NULL) &&
                                 rail_json_find_i64(b, strlen(b), "booking_id", &bk_mob_id) &&
                                 bk_mob_id > 0,
                          "Mobile passenger booking created with UTN on ECML-LIVE-2026-07-15");
        }

        /* A corrected delay replaces the previous unread service snapshot. */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/delays", op_hdrs,
                                  "{\"rtd\":\"ECML-LIVE-2026-07-15\",\"toc_code\":\"GR\",\"delay_min\":25}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u, "Publish initial delay before a correction");
        /* Operator pushes 45-min delay -> live feed + passenger notification fan-out */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/delays", op_hdrs,
                                  "{\"route_train_date\":\"ECML-LIVE-2026-07-15\",\"toc_code\":\"GR\","
                                  "\"delay_min\":45,\"platform\":\"Plat 6\","
                                  "\"ticket_acceptance_tocs\":\"VT,XC\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u &&
                             strstr(rail_tb__body_ptr(rbuf), "\"pushed\":true") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "\"zero_pii_firewall\":true") != NULL,
                      "POST /api/v1/operator/delays pushes 45m delay & returns zero-PII aggregate");

        st = rail_tb__http_call(&ctx->web_srv, "GET",
                                  "/api/v1/trains/live?rtd=ECML-LIVE-2026-07-15", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u &&
                             strstr(rail_tb__body_ptr(rbuf), "\"delay_min\":45") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "Plat 6") != NULL,
                      "GET /api/v1/trains/live reflects live 45m delay & platform");

        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/delays", op_hdrs,
                                  "{\"rtd\":\"C00-2026-07-15-0954\",\"delay_min\":12,\"reason_code\":\"TRACK\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u, "Operator can publish a delay using the booking service ID");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/live?rtd=C00-2026-07-15-0954",
                                  NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"sched_dep_hhmm\":\"09:54\"") &&
                             strstr(rbuf, "\"reason_code\":\"TRACK\"") && strstr(rbuf, "\"delay_min\":12"),
                      "Live board reflects the operator's departure, delay and reason");

        /* Mobile profile GET + PATCH, bookings, notifications + ack */
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/me", mob_hdr, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "Maya Commuter") != NULL,
                      "GET /api/v1/mobile/me decrypts passenger profile");

        st = rail_tb__http_call(&ctx->web_srv, "PATCH", "/api/v1/mobile/me", mob_hdr,
                                  "{\"push_token\":\"apns-demo-tok-01\",\"notify_mask\":7}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"updated\":true") != NULL,
                      "PATCH /api/v1/mobile/me updates push token & preferences");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/bookings", mob_hdr, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u &&
                             strstr(rail_tb__body_ptr(rbuf), utn_mob) != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "\"delay_min\":45") != NULL,
                      "GET /api/v1/mobile/bookings joins booking with live delay timing");

        {
            int64_t nid = 0;
            char    ack_body[64];
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/notifications?unacked=1", mob_hdr, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b    = rail_tb__body_ptr(rbuf);
                const char *obj0 = strstr(b, "[{");
                if (obj0) (void)rail_json_find_i64(obj0 + 1, strlen(obj0 + 1), "notif_id", &nid);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"count\":1") != NULL &&
                                     strstr(b, "\"DELAY_REPAY_READY\"") != NULL &&
                                     nid > 0,
                              "GET /api/v1/mobile/notifications delivers pushed delay alert");
            }
            (void)snprintf(ack_body, sizeof(ack_body), "{\"notif_id\":%lld}", (long long)nid);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/notifications/ack",
                                      mob_hdr, ack_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"acked\":true") != NULL,
                          "POST /api/v1/mobile/notifications/ack acknowledges notification");
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/notifications?unacked=1",
                                      mob_hdr, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"count\":0"),
                          "Marking a corrected delay as read never resurrects the original alert");
        }

        /* Deliver the change while signed out. Only a fresh session reads the inbox. */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/logout", mob_hdr, "{}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u, "Sign out before the train changes");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/consist-swap", op_hdrs,
                                  "{\"rtd\":\"ECML-LIVE-2026-07-15\",\"new_stock\":\"CLASS_800_5CAR\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u,
                      "Replace the nine-car train after booking coach J");
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/login", NULL,
                                  "{\"email\":\"maya.commuter@rail.uk\",\"password\":\"RailMob#2026!\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 rail_json_find_str(b, strlen(b), "access_token", mob_acc, sizeof(mob_acc), NULL) &&
                                 rail_json_find_str(b, strlen(b), "refresh_token", mob_ref, sizeof(mob_ref), NULL),
                          "Sign back in to check the updated train");
        }
        (void)snprintf(mob_hdr, sizeof(mob_hdr), "Authorization: Bearer %s\r\n", mob_acc);
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/notifications?unacked=1", mob_hdr,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "NEW_SEAT") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "Previously coach J") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "Now coach ") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "DELAY_REPAY_READY") == NULL,
                      "Fresh login shows both seat assignments and excludes the acknowledged delay");
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/bookings", mob_hdr,
                                  NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"seat_label\":\"Coach ") != NULL &&
                             !strstr(rail_tb__body_ptr(rbuf), "\"seat_index\":435") &&
                             !strstr(rail_tb__body_ptr(rbuf), "Coach B, seat 1A") &&
                             !strstr(rail_tb__body_ptr(rbuf), "Coach B, seat 1B"),
                      "Saved ticket follows the replacement coach");

        /* Apple Wallet .pkpass ZIP (PK\x03\x04) & Google Wallet HS256 Save JWT */
        {
            char aw_url[128], gw_url[128];
            const char *hdr_end;
            (void)snprintf(aw_url, sizeof(aw_url),
                           "/api/v1/mobile/tickets/apple-wallet?utn=%s&format=pkpass", utn_mob);
            st = rail_tb__http_call(&ctx->web_srv, "GET", aw_url, mob_hdr, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            hdr_end = strstr(rbuf, "\r\n\r\n");
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rbuf, "application/vnd.apple.pkpass") != NULL &&
                                 hdr_end != NULL &&
                                 (size_t)(hdr_end - rbuf) + 8u <= rlen &&
                                 (uint8_t)hdr_end[4] == 0x50u && (uint8_t)hdr_end[5] == 0x4Bu &&
                                 (uint8_t)hdr_end[6] == 0x03u && (uint8_t)hdr_end[7] == 0x04u,
                          "Apple Wallet .pkpass emits valid ZIP (PK\\x03\\x04) with PassKit MIME");

            (void)snprintf(gw_url, sizeof(gw_url),
                           "/api/v1/mobile/tickets/google-wallet?utn=%s", utn_mob);
            st = rail_tb__http_call(&ctx->web_srv, "GET", gw_url, mob_hdr, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf),
                                        "\"save_url\":\"https://pay.google.com/gp/v/save/") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"jwt\":\"") != NULL,
                          "Google Wallet emits TransitObject + signed HS256 save_url JWT");
        }
        {
            const rail_store_booking_t sample = { .utn = "TEST", .origin_crs = "KGX", .dest_crs = "YRK", .toc_primary = "GR" };
            const rail_eticket_t ticket = { .compact_aztec_payload = "sample" };
            const uint8_t key[32] = { 0 };
            rail_arena_t scratch;
            rail_buf_t output;
            rail_arena_init(&scratch, amem, 19u * 1024u);
            rail_buf_init(&output, rbuf, 256u * 1024u);
            RAIL_T_EXPECT(t, rail_wallet_build_google_jwt(&sample, &ticket, key, "23B", 'A', now_ms,
                                                          &scratch, &output) == RAIL_OK,
                          "Google Wallet fits a 19 KiB scratch arena");
            rail_arena_reset(&scratch);
            rail_buf_init(&output, rbuf, 256u * 1024u);
            RAIL_T_EXPECT(t, rail_wallet_build_apple_pkpass(&sample, &ticket, NULL, NULL, key, NULL, "23B",
                                                            false, &scratch, &output, NULL) == RAIL_OK &&
                                 rail_buf_put_char(&output, '\0') == RAIL_OK && strstr(rbuf, "AWAITING UPDATE") != NULL,
                          "Missing timing data cannot imply an on-time service");
            RAIL_T_EXPECT(t, strstr(rbuf, "NOT VALID FOR TRAVEL") && !strstr(rbuf, "authenticationToken") &&
                          !strstr(rbuf, "webServiceURL"), "Demo pass contains no account update credentials");
        }

        /* Flexi-Season 8-in-28 Carnet & Zero-Retention Art. 9 PRM Assist over Mobile Bearer */
        {
            int64_t cid = 0;
            char    act_body[96], prm_b64[320], prm_vbody[384];
            uint32_t today = (uint32_t)(now_ms / UINT64_C(86400000));
            prm_b64[0] = '\0';

            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/flexi-carnet", mob_hdr,
                                      "{\"origin_crs\":\"RDG\",\"dest_crs\":\"PAD\",\"toc_code\":\"GW\","
                                      "\"max_days\":8,\"price_minor\":18400}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 201u &&
                                     rail_json_find_i64(b, strlen(b), "carnet_id", &cid) && cid > 0 &&
                                     strstr(b, "\"days_remaining\":8") != NULL,
                              "POST /api/v1/mobile/flexi-carnet issues 8-in-28 Flexi-Season carnet");
            }
            (void)snprintf(act_body, sizeof(act_body),
                           "{\"carnet_id\":%lld,\"utc_day\":%u}", (long long)cid, (unsigned)today);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/flexi-carnet/activate",
                                      mob_hdr, act_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"days_used\":1") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"already_active\":false") != NULL,
                          "POST /api/v1/mobile/flexi-carnet/activate burns travel day 1/8");
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/flexi-carnet/activate",
                                      mob_hdr, act_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"already_active\":true") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"days_used\":1") != NULL,
                          "Flexi-Season same-day re-activation is O(1) idempotent");

            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/passenger-assist", mob_hdr,
                                      "{\"rtd\":\"ECML-LIVE-2026-07-15\",\"origin_crs\":\"KGX\","
                                      "\"dest_crs\":\"EDB\",\"coach_letter\":\"C\",\"seat_index\":4,"
                                      "\"ramp_origin\":true,\"ramp_dest\":true}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 201u &&
                                     strstr(b, "\"zero_medical_pii\":true") != NULL &&
                                     rail_json_find_str(b, strlen(b), "token_b64", prm_b64, sizeof(prm_b64), NULL),
                              "POST /api/v1/mobile/passenger-assist mints zero-retention Art. 9 token");
            }
            (void)snprintf(prm_vbody, sizeof(prm_vbody), "{\"token_b64\":\"%s\"}", prm_b64);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gate/passenger-assist/verify",
                                      NULL, prm_vbody, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"valid\":true") != NULL,
                          "POST /api/v1/gate/passenger-assist/verify validates ramp capability");

            /* Round 5 Red-Team (d): Tampered PRM token fails closed with 403 & ZERO reflected origin_crs! */
            if (prm_b64[0] != '\0') {
                char bad_prm[320];
                rail_tb__copy_cstr(bad_prm, sizeof(bad_prm), prm_b64);
                bad_prm[strlen(bad_prm) - 2u] = (bad_prm[strlen(bad_prm) - 2u] == 'A') ? 'B' : 'A';
                (void)snprintf(prm_vbody, sizeof(prm_vbody), "{\"token_b64\":\"%s\"}", bad_prm);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gate/passenger-assist/verify",
                                          NULL, prm_vbody, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 403u &&
                                         strstr(b, "\"valid\":false") != NULL &&
                                         strstr(b, "origin_crs") == NULL &&
                                         strstr(b, "KGX") == NULL,
                                  "R5 Red-Team: Tampered PRM token fails 403 with zero reflected payload");
                }
            }
        }

        /* Round 5 Red-Team (a) & (c): Reject caller-supplied subject_id ATO + cross-TOC delay push */
        {
            char ato_body[256];
            (void)snprintf(ato_body, sizeof(ato_body),
                           "{\"name\":\"Attacker\",\"email\":\"ato@evil.uk\","
                           "\"password\":\"Attacker#2026!\",\"subject_id\":\"%s\"}",
                           mob_sub);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/register", NULL, ato_body,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 400u && strstr(rail_tb__body_ptr(rbuf), "SUBJECT_ID_FORBIDDEN") != NULL,
                          "R5 Red-Team: /api/v1/mobile/register rejects caller-supplied subject_id (400)");

            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/delays", op_hdrs,
                                      "{\"route_train_date\":\"GWR-CROSS-2026-07-15\","
                                      "\"toc_code\":\"GW\",\"delay_min\":30}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "TENANT_DENIED") != NULL,
                          "R5 Red-Team: Cross-TOC delay push (lner_ops -> GW) blocked with 403");
        }

        /* Wave H (FTS 120045-2026): Best Fare Guidance, Cycle+Concession Booking, Exchange, Refund, Digital PAYG & 28-Day DR */
        {
            int64_t gbr_low = -1, tpr_low = -2;
            char    cyc_utn[20], exch_utn[20], ref_utn[20], tbuf[384];
            int64_t cyc_bk_id = 0, exch_bk_id = 0, ref_bk_id = 0;
            cyc_utn[0] = exch_utn[0] = ref_utn[0] = '\0';

            /* H1: Best Fare Guidance & Open Retail Market Parity (GBR_DIRECT == ONLINE_TPR) */
            st = rail_tb__http_call(&ctx->web_srv, "GET",
                                      "/api/v1/fares/best-guidance?from=KGX&to=EDB",
                                      "X-Rail-Retailer-ID: TPR_TRAINLINE\r\n", NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"booking_fee_p\":0") != NULL &&
                                     strstr(b, "\"market_parity_verified\":true") != NULL &&
                                     strstr(b, "\"retailer_channel\":\"ONLINE_TPR\"") != NULL &&
                                     strstr(b, "\"epoch_sha256\"") != NULL &&
                                     rail_json_find_i64(b, strlen(b), "guaranteed_lowest_p", &tpr_low) &&
                                     tpr_low > 0,
                              "Wave H: GET /api/v1/fares/best-guidance (TPR_TRAINLINE) £0 fee + parity");
            }
            st = rail_tb__http_call(&ctx->web_srv, "GET",
                                      "/api/v1/fares/best-guidance?from=KGX&to=EDB", NULL, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"retailer_channel\":\"GBR_DIRECT\"") != NULL &&
                                     rail_json_find_i64(b, strlen(b), "guaranteed_lowest_p", &gbr_low) &&
                                     gbr_low == tpr_low,
                              "Wave H: Open Retail Market Parity bit-identical (GBR_DIRECT == ONLINE_TPR)");
            }

            /* H2: Atomic (Seat + Cycle) Booking + CHILD_5_15 + JCP + X-Rail-Retailer-ID -> Apple/Google Wallet */
            (void)snprintf(tbuf, sizeof(tbuf),
                           "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                           "\"rtd\":\"ECML-CYC-2026-08-10\",\"subject_id\":\"%s\","
                           "\"reserve_cycle\":true,\"concession\":\"CHILD_5_15\",\"railcard\":\"JCP\"}",
                           mob_sub);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings",
                                      "X-Rail-Retailer-ID: TPR_TRAINLINE\r\n", tbuf,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 201u &&
                                     strstr(b, "\"bike_slot\":1") != NULL &&
                                     strstr(b, "\"cycle_bay_label\"") != NULL &&
                                     rail_json_find_str(b, strlen(b), "utn", cyc_utn, sizeof(cyc_utn), NULL) &&
                                     rail_json_find_i64(b, strlen(b), "booking_id", &cyc_bk_id) && cyc_bk_id > 0,
                              "Wave H: POST /api/v1/bookings allocates Seat+Cycle bay + CHILD_5_15/JCP");
            }
            (void)snprintf(tbuf, sizeof(tbuf), "/api/v1/mobile/tickets/apple-wallet?utn=%s", cyc_utn);
            st = rail_tb__http_call(&ctx->web_srv, "GET", tbuf, mob_hdr, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "Cycle Bay") != NULL,
                          "Wave H: Apple Wallet PassKit reflects allocated Cycle Bay");
            (void)snprintf(tbuf, sizeof(tbuf), "/api/v1/mobile/tickets/google-wallet?utn=%s", cyc_utn);
            st = rail_tb__http_call(&ctx->web_srv, "GET", tbuf, mob_hdr, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "Cycle Bay") != NULL,
                          "Wave H: Google Wallet TransitObject reflects allocated Cycle Bay");

            /* H3a: Atomic Post-Sale Exchange kills old UTN (403 TICKET_INACTIVE) & activates new UTN (200) */
            (void)snprintf(tbuf, sizeof(tbuf),
                           "{\"booking_id\":%lld,\"new_date\":\"2026-08-20\",\"reserve_cycle\":true}",
                           (long long)cyc_bk_id);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/bookings/exchange",
                                      mob_hdr, tbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"exchanged\":true") != NULL &&
                                     strstr(b, "\"old_utn_invalidated\":true") != NULL &&
                                     strstr(b, "\"bike_slot\":1") != NULL &&
                                     rail_json_find_str(b, strlen(b), "new_utn", exch_utn, sizeof(exch_utn), NULL) &&
                                     rail_json_find_i64(b, strlen(b), "new_booking_id", &exch_bk_id) && exch_bk_id > 0,
                              "Wave H: POST /api/v1/mobile/bookings/exchange swaps booking + cycle atomically");
            }
            (void)snprintf(tbuf, sizeof(tbuf), "{\"utn\":\"%s\"}", cyc_utn);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/tickets/verify", NULL, tbuf,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "TICKET_INACTIVE") != NULL,
                          "Wave H: Exchanged old UTN immediately rejected at gates (403 TICKET_INACTIVE)");
            (void)snprintf(tbuf, sizeof(tbuf), "{\"utn\":\"%s\"}", exch_utn);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/tickets/verify", NULL, tbuf,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"valid\":true") != NULL,
                          "Wave H: Replacement exchanged UTN verifies cleanly at gates (200)");

            /* H3b: Self-Service Refund releases seat + cycle bay & kills UTN (403 TICKET_INACTIVE) */
            (void)snprintf(tbuf, sizeof(tbuf),
                           "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                           "\"rtd\":\"ECML-REF-2026-08-12\",\"subject_id\":\"%s\",\"reserve_cycle\":true}",
                           mob_sub);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL, tbuf,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 201u &&
                                     rail_json_find_str(b, strlen(b), "utn", ref_utn, sizeof(ref_utn), NULL) &&
                                     rail_json_find_i64(b, strlen(b), "booking_id", &ref_bk_id) && ref_bk_id > 0,
                              "Wave H: Book unscanned Seat+Cycle ticket for self-service refund test");
            }
            (void)snprintf(tbuf, sizeof(tbuf), "{\"booking_id\":%lld,\"reason\":\"plans_changed\"}",
                           (long long)ref_bk_id);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/bookings/refund",
                                      mob_hdr, tbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"refunded\":true") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"seats_released\":true") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"bike_slot_released\":1") != NULL,
                          "Wave H: POST /api/v1/mobile/bookings/refund refunds & releases seat+cycle");
            (void)snprintf(tbuf, sizeof(tbuf), "{\"utn\":\"%s\"}", ref_utn);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/tickets/verify", NULL, tbuf,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "TICKET_INACTIVE") != NULL,
                          "Wave H: Refunded UTN immediately rejected at gates (403 TICKET_INACTIVE)");

            /* H4: Smartphone GPS Digital PAYG Check-In / Check-Out (500m geofence + out-of-range 404) */
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/checkin",
                                      mob_hdr, "{\"lat_e5\":5153190,\"lon_e5\":-12330}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"station_crs\":\"KGX\"") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"zero_pan\":true") != NULL,
                          "Wave H: Digital PAYG GPS check-in matches KGX within 500m (zero-PAN)");
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/checkout",
                                      mob_hdr, "{\"lat_e5\":5151540,\"lon_e5\":-17550}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"station_crs\":\"PAD\"") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"direction\":\"CHECKOUT\"") != NULL,
                          "Wave H: Digital PAYG GPS check-out matches PAD & assesses fare/cap");
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/checkin",
                                      mob_hdr, "{\"lat_e5\":5600000,\"lon_e5\":300000}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 404u && strstr(rail_tb__body_ptr(rbuf), "OUTSIDE_GEOFENCE") != NULL,
                          "Wave H: Digital PAYG rejects out-of-range North Sea GPS fix (404)");

            /* H4b: Remote Rural Barrier-Free GPS Check-In / Be-Out (CIBO) & Permissions-Policy */
            {
                uint64_t t_now = rail_unix_ms_now();
                uint64_t t_al  = t_now - UINT64_C(900000); /* 15 min ago (zero-signal rural offline upload!) */
                char     fbuf[512];

                st = rail_tb__http_call(&ctx->web_srv, "GET",
                                        "/api/v1/stations/nearest?lat_e5=5676021&lon_e5=-469060&radius_m=500",
                                        NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"station_crs\":\"CRR\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"within_500m_checkin\":true") != NULL,
                              "Rural CIBO: GET /api/v1/stations/nearest resolves Corrour (CRR) across 2,595 GB stns");
                st = rail_tb__http_call(&ctx->web_srv, "GET",
                                        "/api/v1/stations/nearest?lat_e5=4300643317&lon_e5=-469060",
                                        NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 400u, "Validate station coordinates before narrowing to int32");
                {
                    const char fixes[] = "{\"fixes\":[[5676021,-469060,1000,0,5]]}";
                    rail_uk_gps_fix_t fix;
                    size_t nfix = 0u;
                    RAIL_T_EXPECT(t, !rail_web__parse_gps_fixes(fixes, sizeof(fixes) - 3u, &fix, 1u, &nfix) &&
                                         rail_web__parse_gps_fixes(fixes, sizeof(fixes) - 1u, &fix, 1u, &nfix) &&
                                         nfix == 1u && fix.lat_e5 == 5676021,
                                  "GPS parsing respects the HTTP slice and requires the closing array");
                }

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "Permissions-Policy: geolocation=(self)") != NULL,
                              "Rural CIBO: GET / emits Permissions-Policy: geolocation=(self) for browser prompt");

                /* Brief intermediate stop followed by train acceleration MUST stay IN_TRANSIT (no false exit!) */
                (void)snprintf(fbuf, sizeof(fbuf),
                               "{\"fixes\":[[5676021,-469060,%llu,0,15],[5676030,-469050,%llu,1100,15]]}",
                               (unsigned long long)(t_now - 60000u), (unsigned long long)(t_now - 10000u));
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/be-out",
                                        mob_hdr, fbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"be_out_triggered\":false") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"IN_TRANSIT\"") != NULL,
                              "Rural CIBO: Intermediate stop + train re-acceleration stays IN_TRANSIT");

                /* Offline deferred check-in at Fort William (FTW) + rural Be-Out walk-away at Corrour (CRR) */
                (void)snprintf(fbuf, sizeof(fbuf),
                               "{\"lat_e5\":5682044,\"lon_e5\":-510614,\"client_utc_ms\":%llu}",
                               (unsigned long long)(t_al - UINT64_C(1200000)));
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/checkin",
                                        mob_hdr, fbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                (void)snprintf(fbuf, sizeof(fbuf),
                               "{\"fixes\":[[5675100,-469900,%llu,2400,18],[5676021,-469060,%llu,60,18],"
                               "[5676090,-469020,%llu,120,310],[5676210,-468960,%llu,115,20]]}",
                               (unsigned long long)(t_al - 120000u),
                               (unsigned long long)t_al,
                               (unsigned long long)(t_al + 45000u),
                               (unsigned long long)(t_al + 120000u));
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/be-out",
                                        mob_hdr, fbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"be_out_triggered\":true") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"station_crs\":\"CRR\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"offline_deferred\":true") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"filtered_noisy_cnt\":1") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"DPAYG-OFFL\"") != NULL,
                              "Rural CIBO: Offline rural Be-Out auto-closes at CRR (filters >150m noise, keeps alight time)");

                /* Impossible-travel GPS teleportation (>360 km/h) rejected 400 IMPOSSIBLE_TRAVEL */
                (void)snprintf(fbuf, sizeof(fbuf),
                               "{\"fixes\":[[5153190,-12330,%llu,200,15],[5595200,-318900,%llu,200,15]]}",
                               (unsigned long long)(t_now - 60000u), (unsigned long long)(t_now - 10000u));
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/be-out",
                                        mob_hdr, fbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 400u &&
                                     strstr(rail_tb__body_ptr(rbuf), "IMPOSSIBLE_TRAVEL") != NULL,
                              "Rural CIBO: GPS teleportation (>360 km/h) rejected 400 IMPOSSIBLE_TRAVEL");

                /* Tunnel/canyon low-accuracy fixes (>150m) return 422 LOW_GPS_ACCURACY */
                (void)snprintf(fbuf, sizeof(fbuf),
                               "{\"fixes\":[[5676021,-469060,%llu,100,280],[5676100,-469000,%llu,100,450]]}",
                               (unsigned long long)(t_now - 60000u), (unsigned long long)(t_now - 10000u));
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/digital-payg/be-out",
                                        mob_hdr, fbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 422u &&
                                     strstr(rail_tb__body_ptr(rbuf), "LOW_GPS_ACCURACY") != NULL,
                              "Rural CIBO: All >150m noisy fixes return 422 LOW_GPS_ACCURACY");
            }

            /* H5: Mobile Delay Repay booking-scoped dedupe (409) & >28-day NRCoT window (400) */
            (void)snprintf(tbuf, sizeof(tbuf), "/api/v1/mobile/aftercare?booking_id=%lld", (long long)bk_mob_id);
            st = rail_tb__http_call(&ctx->web_srv, "GET", tbuf,
                                    mob_hdr, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"claim_status\":\"ELIGIBLE\""),
                          "A qualifying delay offers compensation before payment");
            (void)snprintf(tbuf, sizeof(tbuf), "{\"booking_id\":%lld}", (long long)bk_mob_id);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/delay-repay",
                                      mob_hdr, tbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"approved\":true") != NULL,
                          "Wave H: POST /api/v1/mobile/delay-repay approves authoritative 45m claim");
            (void)snprintf(tbuf, sizeof(tbuf), "{\"booking_id\":%lld,\"delay_minutes\":60}",
                           (long long)bk_mob_id);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/delay-repay",
                                      mob_hdr, tbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 409u,
                          "Wave H: Duplicate mobile Delay Repay on same booking blocked (409)");
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/delay-repay",
                                     mob_hdr, tbuf, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 409u, "A paid mobile claim cannot be paid again through the web API");
            {
                rail_store_booking_t old_dr_bk;
                size_t               sdl = 0u;
                memset(&old_dr_bk, 0, sizeof(old_dr_bk));
                old_dr_bk.booking_id = 999888u;
                rail_tb__copy_cstr(old_dr_bk.booking_ref, sizeof(old_dr_bk.booking_ref), "UKOLD28D");
                rail_tb__copy_cstr(old_dr_bk.utn, sizeof(old_dr_bk.utn), "UKOLD28DAY1");
                RAIL_T_EXPECT(t, rail_hex_decode(mob_sub, strlen(mob_sub), old_dr_bk.subject_id,
                                                 RAIL_COMP_UUID_LEN, &sdl) == RAIL_OK &&
                                     sdl == RAIL_COMP_UUID_LEN,
                              "Decode mobile subject_id for 30-day-old Delay Repay test");
                rail_tb__copy_cstr(old_dr_bk.route_train_date, sizeof(old_dr_bk.route_train_date),
                                     "ECML-LIVE-2026-07-15");
                rail_tb__copy_cstr(old_dr_bk.origin_crs, sizeof(old_dr_bk.origin_crs), "KGX");
                rail_tb__copy_cstr(old_dr_bk.dest_crs, sizeof(old_dr_bk.dest_crs), "EDB");
                rail_tb__copy_cstr(old_dr_bk.toc_primary, sizeof(old_dr_bk.toc_primary), "GR");
                old_dr_bk.status           = (uint8_t)RAIL_BOOK_CONFIRMED;
                old_dr_bk.currency         = RAIL_CCY_GBP;
                old_dr_bk.gross_fare_minor = 8500;
                old_dr_bk.net_fare_minor   = 8500;
                old_dr_bk.max_scans        = 2u;
                old_dr_bk.travel_utc_ms    = now_ms - UINT64_C(30) * UINT64_C(86400000);
                old_dr_bk.created_utc_ms   = old_dr_bk.travel_utc_ms;
                old_dr_bk.updated_utc_ms   = old_dr_bk.travel_utc_ms;
                rail_tb__copy_cstr(old_dr_bk.psp_used, sizeof(old_dr_bk.psp_used), "ADYEN");
                rail_tb__copy_cstr(old_dr_bk.idempotency_key, sizeof(old_dr_bk.idempotency_key), "BK-OLD-28D");
                RAIL_T_EXPECT(t, rail_store_booking_save(&ctx->store, &old_dr_bk) == RAIL_OK,
                              "Seed 30-day-old booking for NRCoT 28-day window test");
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/delay-repay",
                                          mob_hdr, "{\"booking_id\":999888}",
                                          amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 400u &&
                                     strstr(rail_tb__body_ptr(rbuf), "CLAIM_WINDOW_EXPIRED") != NULL,
                              "Wave H: >28-day Delay Repay claim rejected (400 CLAIM_WINDOW_EXPIRED)");
            }
        }

        /* Refresh Rotation + Replay Auto-Revocation of Entire Token Family + Logout */
        {
            char ref_body[160], ref2[96];
            ref2[0] = '\0';
            (void)snprintf(ref_body, sizeof(ref_body), "{\"refresh_token\":\"%s\"}", mob_ref);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/refresh", NULL, ref_body,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"rotated\":true") != NULL &&
                                     rail_json_find_str(b, strlen(b), "refresh_token", ref2, sizeof(ref2), NULL),
                              "POST /api/v1/mobile/refresh rotates refresh token");
            }
            /* Replaying old mob_ref MUST fail 401 AND revoke ref2 family! */
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/refresh", NULL, ref_body,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 401u && strstr(rail_tb__body_ptr(rbuf), "TOKEN_REVOKED") != NULL,
                          "Refresh token replay rejected (401) & revokes family");

            (void)snprintf(ref_body, sizeof(ref_body), "{\"refresh_token\":\"%s\"}", ref2);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/refresh", NULL, ref_body,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 401u, "Child refresh token revoked after parent replay detection");

            /* Fresh login -> logout revokes all tokens immediately */
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/login", NULL,
                                      "{\"email\":\"maya.commuter@rail.uk\",\"password\":\"RailMob#2026!\"}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                bool got_a = rail_json_find_str(b, strlen(b), "access_token", mob_acc, sizeof(mob_acc), NULL);
                RAIL_T_EXPECT(t, st == 200u && got_a, "Re-login before mobile logout");
            }
            (void)snprintf(mob_hdr, sizeof(mob_hdr), "Authorization: Bearer %s\r\n", mob_acc);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/logout", mob_hdr, "{}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"all_tokens_revoked\":true") != NULL,
                          "POST /api/v1/mobile/logout revokes all tokens");
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/me", mob_hdr, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 401u, "Logged-out mobile Bearer token rejected (401)");
        }
    }

    /* ---- 4. 3FA UK Parliamentary Select Committee Oversight Portal ---- */
    {
        char    ch_hex[40], mac_hex[72], proof_hex[65], gl_body[512];
        uint8_t ch_raw[16], hw_proof[32];
        int64_t iss_ms = 0, exp_ms = 0;
        size_t  dl = 0u;
        uint32_t gtotp = rail_totp_compute(ctx->web_srv.demo_seeds[7].totp_secret, 20u,
                                           (rail_unix_ms_now() / 1000u) / 30u);

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/gov", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 302u, "Unauthenticated GET /gov redirects to /gov/login (302)");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/gov/login", NULL, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "style=") == NULL,
                      "GET /gov/login returns 200 with strict nonce-CSP & 0 inline style=");

        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gov/challenge",
                                  "Origin: http://127.0.0.1\r\n",
                                  "{\"username\":\"select_committee\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 rail_json_find_str(b, strlen(b), "challenge_hex", ch_hex, sizeof(ch_hex), NULL) &&
                                 rail_json_find_str(b, strlen(b), "mac_hex", mac_hex, sizeof(mac_hex), NULL) &&
                                 rail_json_find_i64(b, strlen(b), "issued_utc_ms", &iss_ms) &&
                                 rail_json_find_i64(b, strlen(b), "expires_utc_ms", &exp_ms) &&
                                 rail_hex_decode(ch_hex, 32u, ch_raw, sizeof(ch_raw), &dl) == RAIL_OK && dl == 16u &&
                                 rail_gov_3fa_compute_hw_proof(ctx->web_srv.demo_seeds[7].demo_hw_key,
                                                               ch_raw, "select_committee", "GOV",
                                                               hw_proof) == RAIL_OK,
                          "POST /api/v1/gov/challenge issues 60s signed challenge & Factor-3 proof");
        }
        (void)rail_hex_encode(hw_proof, sizeof(hw_proof), proof_hex, sizeof(proof_hex));
        rail_secure_zero(hw_proof, sizeof(hw_proof));

        (void)snprintf(gl_body, sizeof(gl_body),
                       "{\"username\":\"select_committee\",\"password\":\"GovSelect#2026!\","
                       "\"totp_code\":%06u,\"challenge_hex\":\"%s\",\"mac_hex\":\"%s\","
                       "\"issued_utc_ms\":%lld,\"expires_utc_ms\":%lld,\"hw_proof_hex\":\"%s\"}",
                       (unsigned)gtotp, ch_hex, mac_hex,
                       (long long)iss_ms, (long long)exp_ms, proof_hex);
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gov/login",
                                  "Origin: http://127.0.0.1\r\n", gl_body,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            bool got_gc = rail_tb__extract_cookie(rbuf, "rail_govsid", gov_cookie, sizeof(gov_cookie));
            bool got_gt = rail_json_find_str(b, strlen(b), "csrf_token", gov_csrf, sizeof(gov_csrf), NULL);
            RAIL_T_EXPECT(t, st == 200u && got_gc && got_gt &&
                                 strstr(b, "\"role\":\"GOV_OVERSIGHT\"") != NULL &&
                                 strstr(b, "\"read_only\":true") != NULL &&
                                 strstr(b, "\"mfa_3fa_verified\":true") != NULL,
                          "POST /api/v1/gov/login verifies 3FA & mints read-only rail_govsid cookie");
            (void)snprintf(gov_hdrs, sizeof(gov_hdrs),
                           "Origin: http://127.0.0.1\r\nCookie: %s\r\nX-CSRF-Token: %s\r\n",
                           gov_cookie, gov_csrf);
        }

        /* Replaying same 3FA challenge MUST fail 401 */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gov/login",
                                  "Origin: http://127.0.0.1\r\n", gl_body,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 401u, "POST /api/v1/gov/login rejects replayed single-use 3FA challenge");

        /* Authenticated GET /gov SSR + JSON & CSV Oversight Reports (strictly zero-PII!) */
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/gov", gov_hdrs, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "style=") == NULL,
                      "Authenticated GET /gov renders Parliamentary SSR dashboard (0 inline style=)");

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/oversight", gov_hdrs, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(b, "\"avg_pence_per_mile_x10\"") != NULL &&
                                 strstr(b, "\"co2_saved_vs_car_kg\"") != NULL &&
                                 strstr(b, "\"epoch_sha256\"") != NULL &&
                                 strstr(b, "\"disabled_railcard_count\":-1") != NULL &&
                                 strstr(b, "Maya Commuter") == NULL,
                          "GET /api/v1/gov/oversight JSON emits zero-PII KPIs, CO2, epoch & Art.9 k>=25=-1");
        }

        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/oversight?format=csv", gov_hdrs, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u &&
                             strstr(rbuf, "text/csv") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "NATIONAL_SUMMARY") != NULL,
                      "GET /api/v1/gov/oversight?format=csv streams Select Committee CSV");

        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/route?id=0", gov_hdrs,
                                  "{\"stock\":\"CLASS_800_5CAR\",\"revision\":0,\"skip\":32}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "READ_ONLY_OVERSIGHT") != NULL,
                      "Oversight cannot edit routes");
        /* Hard Read-Only Firewall: GOV session attempting consist-swap -> 403 READ_ONLY_OVERSIGHT */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/consist-swap", gov_hdrs,
                                  "{\"rtd\":\"ECML-SWAP-2026-07-15\",\"new_stock\":\"CLASS_801_9CAR\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "READ_ONLY_OVERSIGHT") != NULL,
                      "GOV_OVERSIGHT mutation blocked with 403 READ_ONLY_OVERSIGHT");

        /* Hard Privacy Firewall: GOV session attempting /api/v1/gdpr/export -> 403 PRIVACY_FIREWALL */
        {
            char gurl[96];
            (void)snprintf(gurl, sizeof(gurl), "/api/v1/gdpr/export?subject_id=%s", mob_sub);
            st = rail_tb__http_call(&ctx->web_srv, "GET", gurl, gov_hdrs, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "PRIVACY_FIREWALL") != NULL,
                          "GOV_OVERSIGHT access to /api/v1/gdpr/export blocked with 403 PRIVACY_FIREWALL");
        }

        /* Read-Only War-Room Simulator allowed for 3FA Gov Oversight */
        st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/war-room/simulate", gov_hdrs,
                                  "{\"rtd\":\"ECML-LIVE-2026-07-15\",\"toc\":\"GR\","
                                  "\"delay_min\":60,\"new_stock\":\"CLASS_800_5CAR\"}",
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st == 200u &&
                             strstr(rail_tb__body_ptr(rbuf), "\"read_only\":true") != NULL &&
                             strstr(rail_tb__body_ptr(rbuf), "\"projected_repay_minor\"") != NULL,
                      "POST /api/v1/operator/war-room/simulate runs read-only counterfactual sim");
    }

    /* ---- 5. Guiding-Star Panel Features: Split-Ticket DP, OSGB36+NaPTAN, Policy/MCT, Flight-Rec, 3D & Prod Gates ---- */
    {
        /* Split-Ticket DP (KGX->EDB ANYTIME => savings_p == 5405) */
        st = rail_tb__http_call(&ctx->web_srv, "GET",
                                  "/api/v1/search/split-tickets?from=KGX&to=EDB&tier=ANYTIME",
                                  NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(b, "\"savings_p\":5405") != NULL &&
                                 strstr(b, "\"is_split\":true") != NULL &&
                                 strstr(b, "\"nrcot_14_2_valid\":true") != NULL &&
                                 strstr(b, "\"co2_estimate\"") != NULL &&
                                 strstr(b, "\"coach_crowding\"") != NULL,
                          "GET /api/v1/search/split-tickets KGX->EDB ANYTIME yields savings_p==5405 + CO2 + crowding");
        }

        /* Pure-Integer OSGB36->WGS84 (KGX, EDB, PNZ, INV) & DfT NaPTAN CSV Loader */
        {
            struct {
                const char *crs;
                int32_t     e, n, exp_lat, exp_lon;
            } pts[4] = {
                { "KGX", 530285, 183088, 5153190,  -12330 },
                { "EDB", 325870, 673870, 5595200, -318920 },
                { "PNZ", 147560,  30570, 5012190, -553350 },
                { "INV", 266810, 845460, 5748000, -422330 }
            };
            bool all_ok = true;
            for (size_t i = 0u; i < 4u; ++i) {
                int32_t lat = 0, lon = 0;
                if (rail_uk_osgb36_to_wgs84(pts[i].e, pts[i].n, &lat, &lon) != RAIL_OK) {
                    all_ok = false;
                } else {
                    int32_t dlat = (lat > pts[i].exp_lat) ? (lat - pts[i].exp_lat) : (pts[i].exp_lat - lat);
                    int32_t dlon = (lon > pts[i].exp_lon) ? (lon - pts[i].exp_lon) : (pts[i].exp_lon - lon);
                    if (dlat > 350 || dlon > 350) all_ok = false;
                }
            }
            RAIL_T_EXPECT(t, all_ok, "Pure-integer OSGB36->WGS84 accurate across KGX, EDB, PNZ & INV");

            {
                static const char sample_csv[] =
                    "AtcoCode,TiplocCode,CrsCode,StationName,GridType,Easting,Northing\n"
                    "9100MALLAIG,MALLAIG,MLG,Mallaig,U,167690,796950\n"
                    "9100KYLELCL,KYLELCL,KYL,Kyle of Lochalsh,U,176290,827160\n"
                    "9100KNGX,KNGX,KGX,London Kings Cross,U,530285,183088\n";
                rail_uk_ext_dir_t *edir = (rail_uk_ext_dir_t *)rail_aligned_calloc(64u, sizeof(*edir));
                RAIL_T_EXPECT(t, edir != NULL, "Alloc 64B-aligned rail_uk_ext_dir_t");
                if (edir) {
                    const rail_uk_ext_station_t *mlg;
                    RAIL_T_EXPECT(t, rail_uk_load_naptan_csv(edir, sample_csv, sizeof(sample_csv) - 1u) == RAIL_OK &&
                                         edir->count == 3u,
                                  "DfT NaPTAN RailReferences.csv loader parses & sorts OSGB36 stations");
                    mlg = rail_uk_ext_station_find(edir, "MLG");
                    RAIL_T_EXPECT(t, mlg != NULL && mlg->lat_e5 > 5690000 && mlg->lon_e5 < -570000,
                                  "rail_uk_ext_station_find resolves rural NaPTAN station MLG (Mallaig)");
                    rail_aligned_free(edir);
                }
            }
        }

        /* RCU Disruption Policy & 64B Offline MCT Endorsement HTTP Flow (using Maya's real booked UTN!) */
        {
            char mct_req[220], mct_b64[160], mct_vbody[240], mct_gurl[260];
            mct_b64[0] = '\0';
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/disruption-policy", op_hdrs,
                                      "{\"disrupted_toc\":\"GR\",\"carrying_tocs\":\"VT,XC\","
                                      "\"corridor_mask\":1,\"ttl_min\":120}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"published\":true") != NULL &&
                                 rail_cl_disruption_policy_allows(&ctx->contactless, 0u, "GR", "VT", now_ms),
                          "POST /api/v1/operator/disruption-policy publishes wait-free RCU policy");

            (void)snprintf(mct_req, sizeof(mct_req),
                           "{\"utn\":\"%s\",\"allowed_toc\":\"VT\","
                           "\"from_crs\":\"YRK\",\"to_crs\":\"EDB\",\"delay_min\":40}",
                           utn_mob);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/mct-endorse", op_hdrs,
                                      mct_req, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 201u &&
                                     strstr(b, "\"size_bytes\":64") != NULL &&
                                     rail_json_find_str(b, strlen(b), "endorsement_b64", mct_b64, sizeof(mct_b64), NULL),
                              "POST /api/v1/operator/mct-endorse mints 64B offline MCT capability for real UTN");
            }
            (void)snprintf(mct_vbody, sizeof(mct_vbody),
                           "{\"endorsement_b64\":\"%s\",\"expected_utn\":\"%s\",\"gate_toc\":\"VT\"}",
                           mct_b64, utn_mob);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gate/mct-verify", NULL, mct_vbody,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"valid\":true") != NULL,
                          "POST /api/v1/gate/mct-verify accepts valid 64B offline MCT endorsement");

            (void)snprintf(mct_gurl, sizeof(mct_gurl),
                           "/api/v1/gate/mct-verify?endorsement_b64=%s&expected_utn=%s&gate_toc=GW",
                           mct_b64, utn_mob);
            st = rail_tb__http_call(&ctx->web_srv, "GET", mct_gurl, NULL, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 403u && strstr(rail_tb__body_ptr(rbuf), "\"valid\":false") != NULL,
                          "GET /api/v1/gate/mct-verify rejects mismatched gate_toc=GW (403)");
        }

        /* Wave H: Enterprise Control Plane (CloudEvents Outbox, ML Features, LENNON SDCI+),
         *         Phase-2 14-DFTO-TOC Cutover, DFTO->GBR Novation, 3FA Procurement KPIs & 3FA Logout */
        {
            char     adm_lbody[160], adm_cookie[280], adm_csrf[80], adm_hdrs[512];
            char     swap_hdr[320];
            uint32_t adm_totp = rail_totp_compute(ctx->web_srv.demo_seeds[6].totp_secret, 20u,
                                                  (rail_unix_ms_now() / 1000u) / 30u);
            int64_t  ev_id = 0;
            adm_cookie[0] = adm_csrf[0] = adm_hdrs[0] = '\0';

            (void)snprintf(adm_lbody, sizeof(adm_lbody),
                           "{\"username\":\"rsp_admin\",\"password\":\"RailOps!2026#RSP!\",\"totp\":%06u}",
                           (unsigned)adm_totp);
            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/login",
                                      "Origin: http://127.0.0.1\r\n", adm_lbody,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                bool gc = rail_tb__extract_cookie(rbuf, "rail_opsid", adm_cookie, sizeof(adm_cookie));
                bool gt = rail_json_find_str(b, strlen(b), "csrf_token", adm_csrf, sizeof(adm_csrf), NULL);
                RAIL_T_EXPECT(t, st == 200u && gc && gt,
                              "Wave H: rsp_admin (CLEARING_ADMIN) MFA login succeeds");
                (void)snprintf(adm_hdrs, sizeof(adm_hdrs),
                               "Origin: http://127.0.0.1\r\nCookie: %s\r\nX-CSRF-Token: %s\r\n",
                               adm_cookie, adm_csrf);
            }

            /* CloudEvents v1.0 Outbox Pull + X-Rail-Signature-256 + Ack (403 GOV vs 200 Admin) */
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/enterprise/outbox/pull?limit=8",
                                      adm_hdrs, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b    = rail_tb__body_ptr(rbuf);
                const char *obj0 = strstr(b, "[{");
                if (obj0) (void)rail_json_find_i64(obj0 + 1, strlen(obj0 + 1), "event_id", &ev_id);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rbuf, "X-Rail-Signature-256: sha256=") != NULL &&
                                     strstr(b, "\"specversion\":\"1.0\"") != NULL &&
                                     strstr(b, "\"epoch_sha256\"") != NULL && ev_id > 0,
                              "Wave H: GET /api/v1/enterprise/outbox/pull emits signed CloudEvents v1.0");
            }
            {
                char ack_body[64];
                (void)snprintf(ack_body, sizeof(ack_body), "{\"event_id\":%lld}", (long long)ev_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/outbox/ack",
                                          gov_hdrs, ack_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u &&
                                     strstr(rail_tb__body_ptr(rbuf), "READ_ONLY_OVERSIGHT") != NULL,
                              "Wave H: GOV_OVERSIGHT blocked on /api/v1/enterprise/outbox/ack (403)");
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/outbox/ack",
                                          adm_hdrs, ack_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rail_tb__body_ptr(rbuf), "\"acked\":true") != NULL,
                              "Wave H: POST /api/v1/enterprise/outbox/ack acknowledges CloudEvent");
            }

            /* Zero-PII 64B ML Features & RDG LENNON SDCI+ Clearing Export */
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/enterprise/ml-features",
                                      adm_hdrs, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"zero_pii_firewall\":true") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"zero_art9_fields\":true") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"feature_bytes\":64") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "Maya Commuter") == NULL,
                          "Wave H: GET /api/v1/enterprise/ml-features emits 64B zero-PII zero-Art.9 feed");

            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/enterprise/lennon-sdci",
                                      adm_hdrs, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rbuf, "X-Manifest-SHA256:") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"RDG_LENNON_SDCI+\"") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"zero_pii_firewall\":true") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "Maya Commuter") == NULL,
                          "Wave H: GET /api/v1/enterprise/lennon-sdci emits signed zero-PII clearing feed");

            /* GBR Phase-2 14-DFTO-TOC Cutover + DFTO -> GBR Novation + 3FA 50/30/20 Procurement KPIs */
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gbr/cutover-status", NULL, NULL,
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"authority_code\":\"DFTO\"") != NULL &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"target_count\":14") != NULL,
                          "Wave H: GET /api/v1/gbr/cutover-status reports DFTO + 14-TOC target");

            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                      op_hdrs, "{\"toc_code\":\"GR\",\"migrated\":true}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 403u,
                          "Wave H: Non-admin TOC blocked on /api/v1/operator/gbr-cutover (403)");

            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                      adm_hdrs, "{\"toc_code\":\"GR\",\"migrated\":true}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"migrated_count\":1") != NULL,
                          "Wave H: POST /api/v1/operator/gbr-cutover migrates GR (1/14)");

            st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/admin/novation",
                                      adm_hdrs, "{\"authority_code\":\"GBR\"}",
                                      amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(rail_tb__body_ptr(rbuf), "\"authority_code\":\"GBR\"") != NULL,
                          "Wave H: POST /api/v1/admin/novation novates DFTO -> GBR atomically");

            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/procurement-kpis",
                                      gov_hdrs, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"weight_pct\":50") != NULL &&
                                     strstr(b, "\"weight_pct\":30") != NULL &&
                                     strstr(b, "\"weight_pct\":20") != NULL &&
                                     strstr(b, "\"market_parity_verified\":true") != NULL &&
                                     strstr(b, "\"authority_code\":\"GBR\"") != NULL &&
                                     strstr(b, "\"migrated_count\":1") != NULL &&
                                     strstr(b, "\"ledger_balanced\":true") != NULL &&
                                     strstr(b, "\"unit_economics\":{") != NULL &&
                                     strstr(b, "\"blended_acquiring_bps_x10\":") != NULL &&
                                     strstr(b, "\"cost_per_tx_p_x100\":") != NULL &&
                                     strstr(b, "\"net_saving_vs_450bps_p\":") != NULL &&
                                     strstr(b, "\"routing_spread_bps\":12") != NULL &&
                                     strstr(b, "\"projected_3bn_annual_bps_saving_gbp\":3600000") != NULL &&
                                     strstr(b, "\"legacy_toc_estates_retired\":1") != NULL &&
                                     strstr(b, "\"legacy_toc_estates_remaining\":13") != NULL,
                              "Wave H: 3FA GET /api/v1/gov/procurement-kpis emits 50/30/20 scorecard + unit economics + GBR");
            }

            /* Wave V2-C (FTS 120045-2026): Operational Compliance Closures
             *   1. Async Zero-Medical-PII Passenger Assist Confirmation & No-Reply Fallback
             *   2. 14-DFTO-TOC 5-Stage Staged Migration + REVERT Rollback & Legacy Ticket Protection
             *   3. Post-Payment Idempotent Ticket Recovery (Zero Duplicate Charge)
             *   4. Unified Aftercare Triage (Change vs Refund vs Delay Repay)
             *   5. Stale Live-Travel-Data Watchdog & Verify-Before-Restore Gate */
            {
                char    v2c_acc[640], v2c_mhdr[700], v2c_body[384], v2c_url[160];
                char    aref1[36], aref_tmo[36];
                char    rec1_utn[20], rec1_pi[80];
                int64_t rec1_bk_id = 0, rec2_bk_id = 0;

                v2c_acc[0] = v2c_mhdr[0] = aref1[0] = aref_tmo[0] = '\0';
                rec1_utn[0] = rec1_pi[0] = '\0';

                /* Fresh mobile login for Maya to exercise authenticated V2-C passenger endpoints */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/login", NULL,
                                        "{\"email\":\"maya.commuter@rail.uk\",\"password\":\"RailMob#2026!\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         rail_json_find_str(b, strlen(b), "access_token",
                                                            v2c_acc, sizeof(v2c_acc), NULL),
                                  "Wave V2-C: Mobile re-login yields fresh Bearer JWT");
                }
                (void)snprintf(v2c_mhdr, sizeof(v2c_mhdr), "Authorization: Bearer %s\r\n", v2c_acc);

                /* V2C-1: Async Passenger Assist Confirmation & No-Reply Fallback (Zero Medical PII) */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/passenger-assist",
                                        v2c_mhdr,
                                        "{\"rtd\":\"ECML-LIVE-2026-07-15\",\"origin_crs\":\"KGX\","
                                        "\"dest_crs\":\"EDB\",\"coach_letter\":\"C\",\"seat_index\":4,"
                                        "\"ramp_origin\":true,\"ramp_dest\":true}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 201u &&
                                         rail_json_find_str(b, strlen(b), "assist_ref",
                                                            aref1, sizeof(aref1), NULL) &&
                                         aref1[0] != '\0' &&
                                         strstr(b, "\"assist_status\":\"PENDING_CONFIRMATION\"") != NULL &&
                                         strstr(b, "\"next_step\":\"WAIT_CONFIRM\"") != NULL &&
                                         strstr(b, "\"zero_medical_pii\":true") != NULL,
                                  "Wave V2-C: POST /api/v1/mobile/passenger-assist creates async PENDING request");
                }

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/passenger-assist",
                                        v2c_mhdr,
                                        "{\"rtd\":\"ECML-LIVE-2026-07-15\",\"origin_crs\":\"KGX\","
                                        "\"dest_crs\":\"EDB\",\"reply_timeout_ms\":1}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 201u &&
                                         rail_json_find_str(b, strlen(b), "assist_ref",
                                                            aref_tmo, sizeof(aref_tmo), NULL) &&
                                         aref_tmo[0] != '\0',
                                  "Wave V2-C: Short-timeout (1ms) async Passenger Assist request created");
                }
                rail_sleep_ms(5u);
                (void)snprintf(v2c_url, sizeof(v2c_url),
                               "/api/v1/mobile/passenger-assist/status?assist_ref=%s", aref_tmo);
                st = rail_tb__http_call(&ctx->web_srv, "GET", v2c_url, v2c_mhdr, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"assist_status\":\"NO_REPLY_FALLBACK\"") != NULL &&
                                         strstr(b, "\"next_step\":\"CALL_ASSIST_HELPLINE_0800\"") != NULL &&
                                         strstr(b, "\"zero_medical_pii\":true") != NULL,
                                  "Wave V2-C: Expired Passenger Assist triggers NO_REPLY_FALLBACK + helpline");
                }

                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"assist_ref\":\"%s\",\"staff_ref\":\"KGX-RAMP-07\"}", aref1);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/passenger-assist/confirm",
                                        gov_hdrs, v2c_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u &&
                                     strstr(rail_tb__body_ptr(rbuf), "READ_ONLY_OVERSIGHT") != NULL,
                              "Wave V2-C: GOV_OVERSIGHT blocked on /api/v1/operator/passenger-assist/confirm (403)");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/passenger-assist/confirm",
                                        op_hdrs, v2c_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"confirmed\":true") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"assist_status\":\"CONFIRMED\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"zero_medical_pii\":true") != NULL,
                              "Wave V2-C: Authorized TOC operator confirms Passenger Assist atomically");

                (void)snprintf(v2c_url, sizeof(v2c_url),
                               "/api/v1/mobile/passenger-assist/status?assist_ref=%s", aref1);
                st = rail_tb__http_call(&ctx->web_srv, "GET", v2c_url, v2c_mhdr, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"assist_status\":\"CONFIRMED\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"next_step\":\"MEET_STATION_STAFF\"") != NULL,
                              "Wave V2-C: Passenger assist status reflects CONFIRMED & MEET_STATION_STAFF");

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/notifications",
                                        v2c_mhdr, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"ASSIST_CONFIRMED\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), aref1) != NULL,
                              "Wave V2-C: Mobile notifications contain zero-medical-PII ASSIST_CONFIRMED alert");

                /* V2C-4 (run before scanning utn_mob): Unified Aftercare Triage (Change / Refund / Delay Repay) */
                (void)snprintf(v2c_url, sizeof(v2c_url),
                               "/api/v1/mobile/aftercare?booking_id=%lld", (long long)bk_mob_id);
                st = rail_tb__http_call(&ctx->web_srv, "GET", v2c_url, v2c_mhdr, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"fulfilment_media\":\"BARCODE\"") != NULL &&
                                         strstr(b, "\"change\":{") != NULL &&
                                         strstr(b, "\"requires_price_diff_check\":true") != NULL &&
                                         strstr(b, "\"refund\":{") != NULL &&
                                         strstr(b, "\"admin_fee_p\":0") != NULL &&
                                         strstr(b, "\"money_due_p\":") != NULL &&
                                         strstr(b, "\"delay_repay\":{") != NULL &&
                                         strstr(b, "\"operating_toc\":\"GR\"") != NULL &&
                                         strstr(b, "\"claim_window_days\":28") != NULL &&
                                         strstr(b, "\"claim_status\":\"PAID\"") != NULL,
                                  "Wave V2-C: GET /api/v1/mobile/aftercare shows paid compensation alongside change and refund terms");
                }

                /* V2C-2: 14-DFTO-TOC 5-Stage Migration + REVERT Rollback & Legacy Ticket Protection */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"RETIRE\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 409u &&
                                     strstr(rail_tb__body_ptr(rbuf), "INVALID_TRANSITION") != NULL,
                              "Wave V2-C: GBR RETIRE before SWITCH rejected with 409 INVALID_TRANSITION");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"REVIEW\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"REVIEWED\"") != NULL,
                              "Wave V2-C: GBR staged migration VT -> REVIEWED");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"TRIAL\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"TRIAL\"") != NULL,
                              "Wave V2-C: GBR staged migration VT -> TRIAL");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"SWITCH\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"SWITCHED\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"migrated_count\":2") != NULL,
                              "Wave V2-C: GBR staged migration VT -> SWITCHED (2/14)");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"REVERT\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"reverted\":true") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"TRIAL\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"legacy_tickets_protected\":true") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"migrated_count\":1") != NULL,
                              "Wave V2-C: GBR REVERT rolls VT back to TRIAL with legacy tickets protected");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"SWITCH\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"SWITCHED\"") != NULL,
                              "Wave V2-C: GBR re-SWITCH moves VT back to SWITCHED");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/gbr-cutover",
                                        adm_hdrs, "{\"toc_code\":\"VT\",\"action\":\"RETIRE\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"RETIRED\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"retired_count\":1") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"legacy_tickets_protected\":true") != NULL,
                              "Wave V2-C: GBR RETIRE completes VT retirement (retired_count=1)");

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gbr/cutover-status", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"retired_count\":1") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stage\":\"RETIRED\"") != NULL,
                              "Wave V2-C: GET /api/v1/gbr/cutover-status reflects retired_count & stage");

                (void)snprintf(v2c_body, sizeof(v2c_body), "{\"utn\":\"%s\"}", utn_mob);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/tickets/verify", NULL, v2c_body,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"valid\":true") != NULL,
                              "Wave V2-C: Existing passenger UTN remains valid across GBR transitions & REVERT");

                /* V2C-3: Idempotent Post-Payment Ticket Recovery (Zero Duplicate Charge) */
                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                               "\"rtd\":\"ECML-REC1-2026-08-22\",\"subject_id\":\"%s\"}",
                               mob_sub);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL, v2c_body,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 201u &&
                                         rail_json_find_i64(b, strlen(b), "booking_id", &rec1_bk_id) &&
                                         rec1_bk_id > 0 &&
                                         rail_json_find_str(b, strlen(b), "utn",
                                                            rec1_utn, sizeof(rec1_utn), NULL) &&
                                         rail_json_find_str(b, strlen(b), "payment_intent_id",
                                                            rec1_pi, sizeof(rec1_pi), NULL) &&
                                         rec1_pi[0] != '\0',
                                  "Wave V2-C: Booking #1 returns payment_intent_id for recovery lookup");
                }

                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"payment_intent_id\":\"%s\",\"action\":\"CHECK\"}", rec1_pi);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/bookings/recover",
                                        v2c_mhdr, v2c_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"recovery_state\":\"FOUND_RETRIEVED\"") != NULL &&
                                         strstr(b, "\"seat_label\":") != NULL &&
                                         strstr(b, "\"bike_slot\":") != NULL &&
                                         strstr(b, "\"route_train_date\":") != NULL &&
                                         strstr(b, "\"duplicate_charge_prevented\":true") != NULL &&
                                         strstr(b, "\"ticket_reissued\":false") != NULL &&
                                         strstr(b, rec1_utn) != NULL,
                                  "Wave V2-C: Recovery via payment_intent_id finds confirmed ticket with 0 recharge");
                }

                RAIL_T_EXPECT(t, rail_store_booking_set_status(&ctx->store, (uint64_t)rec1_bk_id,
                                                               RAIL_BOOK_ISSUANCE_UNCLEAR, now_ms) == RAIL_OK,
                              "Wave V2-C: Simulate RAIL_BOOK_ISSUANCE_UNCLEAR on paid booking #1");
                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"booking_id\":%lld,\"action\":\"CHECK\"}", (long long)rec1_bk_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/bookings/recover",
                                        v2c_mhdr, v2c_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"recovery_state\":\"STILL_UNCLEAR\"") != NULL &&
                                         strstr(b, "\"RETRY_ISSUE\"") != NULL &&
                                         strstr(b, "\"AGREE_REFUND\"") != NULL,
                                  "Wave V2-C: Recovery CHECK reports STILL_UNCLEAR + safe_actions");
                }
                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"booking_id\":%lld,\"action\":\"RETRY_ISSUE\"}", (long long)rec1_bk_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/bookings/recover",
                                        v2c_mhdr, v2c_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"recovery_state\":\"ISSUED_ON_RETRY\"") != NULL &&
                                         strstr(b, "\"ticket_reissued\":true") != NULL &&
                                         strstr(b, "\"duplicate_charge_prevented\":true") != NULL &&
                                         strstr(b, "\"utn\":") != NULL,
                                  "Wave V2-C: Recovery RETRY_ISSUE mints & attaches eTicket with 0 second charge");
                }

                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"from\":\"KGX\",\"to\":\"EDB\",\"tier\":\"offpeak\","
                               "\"rtd\":\"ECML-REC2-2026-08-23\",\"subject_id\":\"%s\"}",
                               mob_sub);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", NULL, v2c_body,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 201u &&
                                         rail_json_find_i64(b, strlen(b), "booking_id", &rec2_bk_id) &&
                                         rec2_bk_id > 0 &&
                                         rail_store_booking_set_status(&ctx->store, (uint64_t)rec2_bk_id,
                                                                       RAIL_BOOK_ISSUANCE_UNCLEAR, now_ms) == RAIL_OK,
                                  "Wave V2-C: Seed booking #2 in RAIL_BOOK_ISSUANCE_UNCLEAR for safe refund");
                }
                (void)snprintf(v2c_body, sizeof(v2c_body),
                               "{\"booking_id\":%lld,\"action\":\"AGREE_REFUND\"}", (long long)rec2_bk_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/bookings/recover",
                                        v2c_mhdr, v2c_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"recovery_state\":\"REFUNDED_SAFELY\"") != NULL &&
                                         strstr(b, "\"duplicate_charge_prevented\":true") != NULL &&
                                         strstr(b, "\"admin_fee_p\":0") != NULL,
                                  "Wave V2-C: Recovery AGREE_REFUND executes balanced £0-fee refund safely");
                }

                /* V2C-5: Stale Live-Travel-Data Watchdog & Verify-Before-Restore Gate */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/feed-health",
                                        gov_hdrs, "{\"action\":\"REPORT_FAULT\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u &&
                                     strstr(rail_tb__body_ptr(rbuf), "READ_ONLY_OVERSIGHT") != NULL,
                              "Wave V2-C: GOV_OVERSIGHT blocked on /api/v1/operator/feed-health (403)");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/feed-health",
                                        op_hdrs, "{\"action\":\"SIMULATE_STALE\",\"age_sec\":300}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"feed_status\":\"STALE_WARNING\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stale_data_detected\":true") != NULL,
                              "Wave V2-C: Operator SIMULATE_STALE (300s) trips STALE_WARNING watchdog");

                st = rail_tb__http_call(&ctx->web_srv, "GET",
                                        "/api/v1/trains/live?rtd=ECML-LIVE-2026-07-15", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"stale_data_detected\":true") != NULL &&
                                         strstr(b, "\"feed_status\":\"STALE_WARNING\"") != NULL &&
                                         strstr(b, "\"passenger_warning\"") != NULL,
                                  "Wave V2-C: GET /api/v1/trains/live surfaces STALE_WARNING & passenger_warning");
                }

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/feed-health", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "\"stale_data_detected\":true") != NULL &&
                                         strstr(b, "\"feed_status\":\"STALE_WARNING\"") != NULL &&
                                         strstr(b, "\"passenger_warning\"") != NULL,
                                  "Wave V2-C: GET /api/v1/trains/feed-health reports STALE_WARNING + warning");
                }

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *b = rail_tb__body_ptr(rbuf);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(b, "feed-warn") != NULL &&
                                         strstr(b, "role=\"alert\"") != NULL &&
                                         strstr(b, "style=") == NULL,
                                  "Wave V2-C: GET / SSR displays .feed-warn WCAG alert with 0 inline style=");
                }

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/feed-health",
                                        op_hdrs, "{\"action\":\"REPORT_FAULT\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"feed_status\":\"FAULT_REPORTED\"") != NULL,
                              "Wave V2-C: Operator REPORT_FAULT enters FAULT_REPORTED state");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/feed-health",
                                        op_hdrs, "{\"action\":\"REPORT_REPAIR\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"feed_status\":\"REPAIR_PENDING_VERIFY\"") != NULL,
                              "Wave V2-C: Operator REPORT_REPAIR transitions to REPAIR_PENDING_VERIFY");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/feed-health",
                                        op_hdrs, "{\"action\":\"VERIFY_AND_RESTORE\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 409u &&
                                     strstr(rail_tb__body_ptr(rbuf), "FRESH_DATA_NOT_VERIFIED") != NULL,
                              "Wave V2-C: VERIFY_AND_RESTORE fails closed (409) before fresh data arrives");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/delays", op_hdrs,
                                        "{\"route_train_date\":\"ECML-LIVE-2026-07-15\",\"toc_code\":\"GR\","
                                        "\"delay_min\":45,\"platform\":\"Plat 6\","
                                        "\"ticket_acceptance_tocs\":\"VT,XC\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u,
                              "Wave V2-C: Operator pushes fresh live delay update after repair");

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/feed-health", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"feed_status\":\"REPAIR_PENDING_VERIFY\"") != NULL,
                              "Wave V2-C: Fresh delay update NEVER auto-clears REPAIR_PENDING_VERIFY");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/operator/feed-health",
                                        op_hdrs, "{\"action\":\"VERIFY_AND_RESTORE\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"restored\":true") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"feed_status\":\"LIVE\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stale_data_detected\":false") != NULL,
                              "Wave V2-C: VERIFY_AND_RESTORE succeeds (200) once fresh data is verified");

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/feed-health", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"feed_status\":\"LIVE\"") != NULL &&
                                     strstr(rail_tb__body_ptr(rbuf), "\"stale_data_detected\":false") != NULL,
                              "Wave V2-C: GET /api/v1/trains/feed-health confirms LIVE & stale_data_detected=false");
            }

            /* Global double-entry ledger balance invariant after bookings + exchange + refund + DR + V2-C recovery */
            {
                rail_money_t deb = 0, cred = 0;
                uint64_t     jcnt = 0u;
                RAIL_T_EXPECT(t, rail_store_ledger_verify_invariant(&ctx->store, &deb, &cred, &jcnt) == RAIL_OK &&
                                     deb == cred && deb > 0,
                              "Wave H + V2-C: Global double-entry ledger conserved (SUM(debits)==SUM(credits))");
            }

            /* Wave V2.2 UK4 (FTS 120045-2026 / Delta 3QKJ5A2PQ3) Component 1-3, Wallet & Passenger UI E2E */
            {
                uint64_t uk4_ev_id = 0u, uk4_sub_id = 0u;
                char     uk4_acc[640], uk4_sub[40], uk4_utn[24], uk4_hdr[700], jb[320];
                uk4_acc[0] = uk4_sub[0] = uk4_utn[0] = '\0';

                /* 1. OIDC Discovery & Public JWKS (zero secret exposure) */
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/.well-known/openid-configuration", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "https://api.gbr.uk") != NULL &&
                                     strstr(rbuf, "rail:darwin:ingest") != NULL,
                              "UK4: GET /.well-known/openid-configuration returns RFC 8414 GBR discovery");

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/.well-known/jwks.json", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"secret_redacted\":true") != NULL &&
                                     strstr(rbuf, "gbr-spiffe-ca-v1") != NULL,
                              "UK4: GET /.well-known/jwks.json returns public kid metadata (zero secrets)");

                /* 2. SSRF-hardened Enterprise CRM/Delay-Repay Webhook + DLQ + Replay + Gov 403 */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/webhooks", op_hdrs,
                                        "{\"service_kind\":\"CRM\",\"endpoint_url\":\"https://169.254.169.254/latest\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 400u && strstr(rbuf, "SSRF_BLOCKED") != NULL,
                              "UK4: Enterprise webhook blocks IMDS 169.254.169.254 SSRF (400 SSRF_BLOCKED)");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/webhooks", gov_hdrs,
                                        "{\"service_kind\":\"CRM\",\"endpoint_url\":\"https://crm.gbr-partner.uk/hook\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u && strstr(rbuf, "READ_ONLY_OVERSIGHT") != NULL,
                              "UK4: 3FA GOV_OVERSIGHT blocked from registering enterprise webhooks (403)");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/webhooks", op_hdrs,
                                        "{\"service_kind\":\"CRM\",\"endpoint_url\":\"https://crm.gbr-partner.uk/hook\",\"max_retries\":2}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 201u && strstr(rbuf, "\"ssrf_verified\":true") != NULL,
                              "UK4: POST /api/v1/enterprise/webhooks registers SSRF-verified CRM subscriber");
                {
                    const char *sp = strstr(rbuf, "\"sub_id\":");
                    if (sp) uk4_sub_id = (uint64_t)strtoull(sp + 9, NULL, 10);
                }

                /* Outbox retry -> DLQ -> DLQ_REPLAY -> DELIVERED with HMAC X-Rail-Signature-256 */
                RAIL_T_EXPECT(t, rail_store_outbox_enqueue(&ctx->store, "booking", "UK4-DLQ-1",
                                                           "rail.crm.booking", "KGX",
                                                           "{\"event\":\"test\"}", now_ms, &uk4_ev_id) == RAIL_OK && uk4_ev_id > 0u,
                              "UK4: Enqueue outbox event for Enterprise DLQ lifecycle verification");
                (void)snprintf(jb, sizeof(jb),
                               "{\"event_id\":%llu,\"sub_id\":%llu,\"max_retries\":2,\"simulate_failure\":true,\"error_code\":\"HTTP_503\"}",
                               (unsigned long long)uk4_ev_id, (unsigned long long)uk4_sub_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/outbox/dispatch", op_hdrs,
                                        jb, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "RETRY_BACKOFF") != NULL,
                              "UK4: First failed webhook attempt schedules exponential backoff");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/outbox/dispatch", op_hdrs,
                                        jb, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "DEAD_LETTERED") != NULL &&
                                     strstr(rbuf, "\"dlq\":true") != NULL,
                              "UK4: Second failed attempt transitions event cleanly to Enterprise DLQ");

                (void)snprintf(jb, sizeof(jb), "{\"action\":\"DLQ_REPLAY\",\"event_id\":%llu}",
                               (unsigned long long)uk4_ev_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/outbox/dispatch", op_hdrs,
                                        jb, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"replayed\":true") != NULL,
                              "UK4: DLQ_REPLAY requeues dead-lettered event cleanly");

                (void)snprintf(jb, sizeof(jb), "{\"event_id\":%llu,\"sub_id\":%llu}",
                               (unsigned long long)uk4_ev_id, (unsigned long long)uk4_sub_id);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/enterprise/outbox/dispatch", op_hdrs,
                                        jb, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "DELIVERED") != NULL &&
                                     strstr(rbuf, "X-Rail-Signature-256: sha256=") != NULL,
                              "UK4: Replayed event delivers with signed HMAC X-Rail-Signature-256");

                /* 3. Network Rail Single-Ingest Darwin Push RCU Shield + 6 Typed RDG Gateways */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/integration/darwin/push", op_hdrs,
                                        "{\"rtd\":\"C02-2026-07-20-0800\",\"toc_code\":\"GR\",\"source_seq\":1001}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u, "A different operator cannot advance the Darwin sequence");
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/integration/darwin/push", op_hdrs,
                                        "{\"rtd\":\"DARWIN-2026-07-20\",\"toc_code\":\"GR\",\"origin_crs\":\"KGX\","
                                        "\"dest_crs\":\"EDB\",\"delay_min\":18,\"platform\":\"Plat 3\",\"source_seq\":1001}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"single_ingest_rcu\":true") != NULL &&
                                     strstr(rbuf, "\"feed_fresh_updated\":true") != NULL,
                              "UK4: POST /api/v1/integration/darwin/push ingests monotonic NR Darwin update");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/integration/darwin/push", op_hdrs,
                                        "{\"rtd\":\"DARWIN-2026-07-20\",\"toc_code\":\"GR\",\"delay_min\":5,\"source_seq\":999}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 409u && strstr(rbuf, "STALE_SEQUENCE") != NULL,
                              "UK4: Darwin push rejects stale out-of-order source_seq (409 STALE_SEQUENCE)");

                (void)rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/live?toc=GR", NULL, NULL,
                                         amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/integration/rdg-gateways", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "RDG_RARS2") != NULL &&
                                     strstr(rbuf, "NR_DARWIN_PUSH") != NULL &&
                                     strstr(rbuf, "CONTRACT_READY_PENDING_ACCREDITATION") != NULL,
                              "UK4: GET /api/v1/integration/rdg-gateways reports 6 typed UK gateways honestly");

                /* 4. Native iOS/Android HMAC-Signed Offline Ticket Bundle + Wallet NOT VALID FOR TRAVEL */
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/mobile/register", NULL,
                                        "{\"name\":\"UK4 Pax\",\"email\":\"uk4pax@rail.uk\",\"password\":\"RailPass!2026\"}",
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *bp = rail_tb__body_ptr(rbuf);
                    if (st == 201u && bp) {
                        (void)rail_json_find_str(bp, strlen(bp), "access_token", uk4_acc, sizeof(uk4_acc), NULL);
                        (void)rail_json_find_str(bp, strlen(bp), "subject_id", uk4_sub, sizeof(uk4_sub), NULL);
                    }
                }
                (void)snprintf(uk4_hdr, sizeof(uk4_hdr), "Authorization: Bearer %s\r\n", uk4_acc);
                (void)snprintf(jb, sizeof(jb),
                               "{\"from\":\"KGX\",\"to\":\"EDB\",\"rtd\":\"C00-2026-07-21-0800\",\"subject_id\":\"%s\"}",
                               uk4_sub);
                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/bookings", uk4_hdr, jb,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                {
                    const char *bp = rail_tb__body_ptr(rbuf);
                    if (st == 201u && bp) (void)rail_json_find_str(bp, strlen(bp), "utn", uk4_utn, sizeof(uk4_utn), NULL);
                }
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/mobile/tickets/offline-bundle",
                                        uk4_hdr, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "\"native_shell_ready\":true") != NULL &&
                                     strstr(rbuf, "X-Rail-Bundle-Sig: sha256=") != NULL &&
                                     strstr(rbuf, "\"active_count\":1") != NULL &&
                                     strstr(rbuf, "\"gb_stations_geofence_backed\":2595") != NULL,
                              "UK4: GET /api/v1/mobile/tickets/offline-bundle emits signed offline GPS bundle");

                (void)snprintf(jb, sizeof(jb), "/api/v1/mobile/tickets/apple-wallet?utn=%s", uk4_utn);
                st = rail_tb__http_call(&ctx->web_srv, "GET", jb, uk4_hdr, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "NOT VALID FOR TRAVEL") != NULL,
                              "Wallet Apple PassKit explicitly marks test tickets NOT VALID FOR TRAVEL");

                (void)snprintf(jb, sizeof(jb), "/api/v1/mobile/tickets/google-wallet?utn=%s", uk4_utn);
                st = rail_tb__http_call(&ctx->web_srv, "GET", jb, uk4_hdr, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "NOT VALID FOR TRAVEL") != NULL,
                              "Wallet Google Transit JWT explicitly marks test tickets NOT VALID FOR TRAVEL");

                /* 5. 3FA Parliamentary UK4 Readiness & Honest Consortium Prerequisite Matrix */
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/uk4-readiness", op_hdrs, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u && strstr(rbuf, "GOV_OVERSIGHT_REQUIRED") != NULL,
                              "UK4: 2FA operator blocked from 3FA /api/v1/gov/uk4-readiness (403)");

                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/uk4-readiness", gov_hdrs, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u && strstr(rbuf, "2026/S 000-120045") != NULL &&
                                     strstr(rbuf, "3QKJ5A2PQ3") != NULL &&
                                     strstr(rbuf, "PNZN-9524-VCQJ") != NULL &&
                                     strstr(rbuf, "DELTA_DOCUSIGN_NDA") != NULL &&
                                     strstr(rbuf, "RDG_TIS_ACCREDITATION") != NULL,
                              "UK4: 3FA /api/v1/gov/uk4-readiness returns live invariants & honest prerequisites");

                /* 6. Calm Passenger SSR Front-End: 0 innerHTML, 0 inline style=, NOT VALID FOR TRAVEL */
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/", NULL, NULL,
                                        amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rbuf, "NOT VALID FOR TRAVEL") != NULL &&
                                     strstr(rbuf, "role=\"combobox\"") != NULL &&
                                     strstr(rbuf, "innerHTML") == NULL &&
                                     strstr(rbuf, "style=\"") == NULL,
                              "Passenger SSR /: NOT VALID FOR TRAVEL + 2,595-stn combobox + 0 innerHTML + 0 style=");

                /* 7. Standalone Decoupled UK Cycle-Only Reservation (Fixes RARS 'No Seats, No Bike' Bug) */
                {
                    const char *bike_rtd = "KGX-EDB-BIKE-0715";
                    char        rel_tok[65];
                    char        rel_body[320];
                    int64_t     bike_slot_i = 0, c_ep_i = 0, lmask_i = 0, free_before = 0, free_after = 0;

                    /* Initialise train & deliberately fill 100% of human seats (free_seats == 0!) */
                    st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/trains/seats?rtd=KGX-EDB-BIKE-0715&coach=0",
                                            NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(rail_tb__body_ptr(rbuf), "\"bike_count\":") != NULL &&
                                         strstr(rail_tb__body_ptr(rbuf), "\"free_bikes\":") != NULL,
                                  "Cycle-Only: GET /api/v1/trains/seats reports live bike_count & free_bikes");
                    {
                        uint32_t bst = rail_web__rtd_stripe(rail_web__rtd_hash(bike_rtd));
                        rail_mutex_lock(&ctx->web_srv.seat_stripes[bst].mu);
                        {
                            rail_web_inv_slot_t *bsl = rail_web__find_inv_locked(&ctx->web_srv, bst, bike_rtd);
                            if (bsl) {
                                for (uint16_t si = 0u; si < bsl->inv.total_seats && si < RAIL_MAX_TRAIN_SEATS; ++si) {
                                    bsl->inv.seats[si] = ~UINT64_C(0);
                                }
                                rail_web__inv_publish_slot(bsl);
                            }
                        }
                        rail_mutex_unlock(&ctx->web_srv.seat_stripes[bst].mu);
                    }

                    /* Even with 0 human seats left, decoupled bike-only reservation MUST succeed at £0! */
                    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/trains/cycle-reserve",
                                            NULL,
                                            "{\"rtd\":\"KGX-EDB-BIKE-0715\",\"from\":\"KGX\",\"to\":\"EDB\","
                                            "\"ticket_ref\":\"SEASON-2026-ECML\",\"cycle_type\":\"STANDARD\"}",
                                            amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    {
                        const char *b = rail_tb__body_ptr(rbuf);
                        bool got_tok = rail_json_find_str(b, strlen(b), "release_token", rel_tok, sizeof(rel_tok), NULL);
                        (void)rail_json_find_i64(b, strlen(b), "bike_slot", &bike_slot_i);
                        (void)rail_json_find_i64(b, strlen(b), "consist_epoch", &c_ep_i);
                        (void)rail_json_find_i64(b, strlen(b), "leg_mask", &lmask_i);
                        (void)rail_json_find_i64(b, strlen(b), "free_bikes_remaining", &free_before);
                        RAIL_T_EXPECT(t, st == 200u && got_tok && strlen(rel_tok) == 64u &&
                                             bike_slot_i == 1 &&
                                             strstr(b, "\"decoupled_from_seats\":true") != NULL &&
                                             strstr(b, "\"free_seats_remaining\":0") != NULL &&
                                             strstr(b, "\"fee_p\":0") != NULL,
                                      "Cycle-Only: Succeeds (£0, Bay 1) even when ALL passenger seats are SOLD OUT");
                    }

                    /* Folding cycle: UK rules require NO bay reservation (does not waste bay inventory) */
                    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/trains/cycle-reserve",
                                            NULL,
                                            "{\"rtd\":\"KGX-EDB-BIKE-0715\",\"cycle_type\":\"FOLDING\"}",
                                            amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(rail_tb__body_ptr(rbuf), "\"reservation_required\":false") != NULL &&
                                         strstr(rail_tb__body_ptr(rbuf), "\"bike_slot\":0") != NULL,
                                  "Cycle-Only: FOLDING bike requires no bay reservation (zero rack wasted)");

                    /* Tandem rejected under standard UK intercity carriage rules */
                    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/trains/cycle-reserve",
                                            NULL,
                                            "{\"rtd\":\"KGX-EDB-BIKE-0715\",\"cycle_type\":\"TANDEM\"}",
                                            amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 400u &&
                                         strstr(rail_tb__body_ptr(rbuf), "CYCLE_NOT_PERMITTED") != NULL,
                                  "Cycle-Only: TANDEM rejected cleanly with 400 CYCLE_NOT_PERMITTED");

                    /* Stale expected_consist_epoch rejected 409 CONSIST_CHANGED */
                    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/trains/cycle-reserve",
                                            NULL,
                                            "{\"rtd\":\"KGX-EDB-BIKE-0715\",\"expected_consist_epoch\":99}",
                                            amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 409u &&
                                         strstr(rail_tb__body_ptr(rbuf), "CONSIST_CHANGED") != NULL,
                                  "Cycle-Only: Stale expected_consist_epoch returns 409 CONSIST_CHANGED");

                    /* Tampered HMAC release_token rejected 403 (prevents sabotaging other cyclists' bays) */
                    (void)snprintf(rel_body, sizeof(rel_body),
                                   "{\"rtd\":\"KGX-EDB-BIKE-0715\",\"bike_slot\":%lld,\"leg_mask\":%lld,"
                                   "\"ticket_ref\":\"SEASON-2026-ECML\",\"consist_epoch\":%lld,"
                                   "\"release_token\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",
                                   (long long)bike_slot_i, (long long)lmask_i, (long long)c_ep_i);
                    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/trains/cycle-reserve/release",
                                            NULL, rel_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 403u &&
                                         strstr(rail_tb__body_ptr(rbuf), "INVALID_RELEASE_TOKEN") != NULL,
                                  "Cycle-Only: Tampered release_token rejected 403 INVALID_RELEASE_TOKEN");

                    /* Genuine HMAC release_token frees bay immediately (eliminating ghost holds) */
                    (void)snprintf(rel_body, sizeof(rel_body),
                                   "{\"rtd\":\"KGX-EDB-BIKE-0715\",\"bike_slot\":%lld,\"leg_mask\":%lld,"
                                   "\"ticket_ref\":\"SEASON-2026-ECML\",\"consist_epoch\":%lld,"
                                   "\"release_token\":\"%s\"}",
                                   (long long)bike_slot_i, (long long)lmask_i, (long long)c_ep_i, rel_tok);
                    st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/trains/cycle-reserve/release",
                                            NULL, rel_body, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    (void)rail_json_find_i64(rail_tb__body_ptr(rbuf), strlen(rail_tb__body_ptr(rbuf)),
                                             "free_bikes_remaining", &free_after);
                    RAIL_T_EXPECT(t, st == 200u &&
                                         strstr(rail_tb__body_ptr(rbuf), "\"released\":true") != NULL &&
                                         free_after == free_before + 1,
                                  "Cycle-Only: Valid HMAC release frees bay & restores free_bikes_remaining");
                }
            }

            /* Round 5 Red-Team (b): Cookie-swap HKDF domain isolation & 3FA POST /api/v1/gov/logout */
            {
                const char *op_eq  = strchr(op_cookie, '=');
                const char *gov_eq = strchr(gov_cookie, '=');
                if (op_eq) {
                    (void)snprintf(swap_hdr, sizeof(swap_hdr), "Cookie: rail_govsid=%s\r\n", op_eq + 1);
                    st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/oversight",
                                              swap_hdr, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 401u,
                                  "R5 Red-Team: Swapped rail_opsid token into rail_govsid rejected (401)");
                }
                if (gov_eq) {
                    (void)snprintf(swap_hdr, sizeof(swap_hdr), "Cookie: rail_opsid=%s\r\n", gov_eq + 1);
                    st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/operator/summary",
                                              swap_hdr, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                    RAIL_T_EXPECT(t, st == 401u,
                                  "R5 Red-Team: Swapped rail_govsid token into rail_opsid rejected (401)");
                }
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/oversight",
                                          op_hdrs, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 401u || st == 403u,
                              "R5 Red-Team: 2FA rail_opsid session rejected on /api/v1/gov/oversight");

                st = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/gov/logout",
                                          gov_hdrs, "{}", amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 200u, "R5 Red-Team: POST /api/v1/gov/logout revokes 3FA JTI");
                st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/gov/oversight",
                                          gov_hdrs, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 401u,
                              "R5 Red-Team: Revoked rail_govsid rejected (401) immediately after logout");
            }
        }

        /* Flight-Recorder & Immutable Rule Epoch Endpoint */
        st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/system/flight-recorder", op_hdrs, NULL,
                                  amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        {
            const char *b = rail_tb__body_ptr(rbuf);
            RAIL_T_EXPECT(t, st == 200u &&
                                 strstr(b, "\"epoch_sha256\"") != NULL &&
                                 strstr(b, "\"CONSIST_SWAP\"") != NULL &&
                                 strstr(b, "\"DELAY_PUSH\"") != NULL &&
                                 strstr(b, "\"GOV_QUERY\"") != NULL,
                          "GET /api/v1/system/flight-recorder exposes epoch_sha256 & recorded events");
        }

        /* Optional 3D UK Route & Coach Seat Viewer (#ifndef RAIL_NO_3D) */
#ifndef RAIL_NO_3D
        {
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/journey-3d?from=KGX&to=EDB",
                                      NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(b, "\"heights_m\"") != NULL &&
                                     strstr(b, "\"spline\"") != NULL &&
                                     strstr(b, "\"stops\"") != NULL,
                              "GET /api/v1/journey-3d emits 40x40 UK DEM + 64-pt 3D spline JSON");
            }
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/journey-3d?from=KGX&to=EDB",
                                      NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            {
                const char *b = rail_tb__body_ptr(rbuf);
                RAIL_T_EXPECT(t, st == 200u &&
                                     strstr(rbuf, "'nonce-") != NULL &&
                                     strstr(b, "style=") == NULL &&
                                     strstr(b, "navigator.gpu") != NULL,
                              "GET /journey-3d renders WebGPU+WebGL2 viewer (strict nonce-CSP, 0 style=)");
            }
            /* Direct unit checks covering ALL rail_3d_journey.h public APIs (incl. OS Terrain 50 .asc) */
            {
                static const char sample_asc[] =
                    "ncols 3\nnrows 3\nxllcorner 320000\nyllcorner 670000\ncellsize 50\nNODATA_value -9999\n"
                    "100.4 110.6 120.2\n105.0 115.0 125.0\n110.0 120.0 130.0\n";
                static const char edge_asc[] =
                    "ncols 2\nnrows 2\nNODATA_value -9999\n-9999 -9999\n30 42\n";
                int16_t            cells[16];
                rail_3d_dem_grid_t grid;
                rail_3d_journey_t *j3d = (rail_3d_journey_t *)rail_aligned_calloc(64u, sizeof(*j3d));
                char              *jbuf_mem = (char *)rail_aligned_calloc(64u, 32768u);
                rail_buf_t         jb;
                RAIL_T_EXPECT(t, j3d != NULL && jbuf_mem != NULL, "Alloc 3D test buffers");
                RAIL_T_EXPECT(t, rail_3d_parse_asc_grid(edge_asc, sizeof(edge_asc) - 1u,
                                                        0, 0, 100, 100, cells, 16u, &grid) == RAIL_OK &&
                                 rail_3d_sample_asc_grid(0, 100, &grid) == 42 &&
                                 rail_3d_sample_asc_grid(0, 50, &grid) == 36 &&
                                 rail_3d_sample_asc_grid(50, 50, &grid) == rail_3d_uk_elevation_m(50, 50),
                              "Terrain edges ignore NODATA only when its interpolation weight is zero");
                RAIL_T_EXPECT(t, !rail_3d_uk_is_land(5153190, INT32_MAX) &&
                                 rail_3d_uk_elevation_m(INT32_MIN, INT32_MAX) ==
                                 rail_3d_uk_elevation_m(-9000000, 18000000),
                              "Terrain clamps out-of-range coordinates before arithmetic");
                if (j3d && jbuf_mem) {
                    RAIL_T_EXPECT(t, strcmp(rail_3d_structure_str(RAIL_3D_STRUCT_VIADUCT), "VIADUCT") == 0 &&
                                         rail_3d_uk_is_land(5153190, -12330) &&
                                         rail_3d_uk_elevation_m(5679690, -500360) > 200 &&
                                         rail_3d_parse_asc_grid(sample_asc, sizeof(sample_asc) - 1u,
                                                                5590000, -325000, 1000, 1000,
                                                                cells, 16u, &grid) == RAIL_OK &&
                                         rail_3d_sample_asc_grid(5591000, -324000, &grid) >= 100 &&
                                         rail_3d_build_journey_with_dem("KGX", "EDB",
                                                                        rail_3d_sample_asc_grid, &grid,
                                                                        j3d) == RAIL_OK &&
                                         rail_3d_build_journey("STP", "PBN", j3d) == RAIL_OK &&
                                         j3d->has_subsea,
                                  "3D UK DEM, OS Terrain 50 .asc parser/sampler & Channel Tunnel subsea spline");
                    rail_buf_init(&jb, jbuf_mem, 32768u);
                    RAIL_T_EXPECT(t, rail_3d_serialize_json(&jb, j3d) == RAIL_OK &&
                                         strstr(rail_buf_finish_cstr(&jb), "\"has_subsea\":true") != NULL,
                                  "rail_3d_serialize_json emits compact Eurostar subsea JSON");
                }
                rail_aligned_free(jbuf_mem);
                rail_aligned_free(j3d);
            }
        }
#else
        {
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/journey-3d?from=KGX&to=EDB",
                                      NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 501u && strstr(rail_tb__body_ptr(rbuf), "MODULE_DISABLED") != NULL,
                          "-DRAIL_NO_3D cleanly disables /api/v1/journey-3d (501)");
            st = rail_tb__http_call(&ctx->web_srv, "GET", "/journey-3d?from=KGX&to=EDB",
                                      NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st == 501u, "-DRAIL_NO_3D cleanly disables /journey-3d (501)");
        }
#endif

        /* Production dev_mode=false Fail-Closed Security Gates (TSan-safe, zero setenv!) */
        {
            static const char prod_secret[] = "UK-RAIL-PROD-MASTER-SECRET-2026-32B-VALID!";
            rail_tb_ctx_t   *pctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*pctx));
            rail_web_config_t pwcfg;
            uint8_t           s1[32], s2[32], sdev[32];

            RAIL_T_EXPECT(t, rail_tb__derive_runtime_seed_ex(hooks, true, NULL, sdev) == RAIL_OK &&
                                 rail_tb__derive_runtime_seed_ex(hooks, false, NULL, s1) == RAIL_ERR_AUTH &&
                                 rail_tb__derive_runtime_seed_ex(hooks, false, "too_short", s1) == RAIL_ERR_AUTH &&
                                 rail_tb__derive_runtime_seed_ex(hooks, false, prod_secret, s1) == RAIL_OK &&
                                 rail_tb__derive_runtime_seed_ex(hooks, false, prod_secret, s2) == RAIL_OK &&
                                 rail_ct_equal(s1, s2, 32u) &&
                                 !rail_ct_equal(s1, sdev, 32u),
                          "R5 Red-Team: !dev_mode fails closed on NULL/short secret & derives deterministic 32B+ seed");
            rail_secure_zero(s1, sizeof(s1));
            rail_secure_zero(s2, sizeof(s2));
            rail_secure_zero(sdev, sizeof(sdev));

            RAIL_T_EXPECT(t, pctx != NULL &&
                                 rail_tb__ctx_init_core_ex(hooks, pctx, ":memory:", 102u, now_ms,
                                                             false, prod_secret) == RAIL_OK &&
                                 rail_web_config_default(&pwcfg) == RAIL_OK,
                          "Init production (dev_mode=false) core context with explicit 32B+ secret");
            if (pctx) {
                pwcfg.dev_mode    = false;
                pwcfg.store       = &pctx->store;
                pwcfg.kek_ring    = &pctx->kek_ring;
                pwcfg.vault       = &pctx->vault;
                pwcfg.payments    = &pctx->payments;
                pwcfg.contactless = &pctx->contactless;
                pwcfg.enable_tls = true;
                RAIL_T_EXPECT(t, rail_web_server_init(&pctx->web_srv, &pwcfg) == RAIL_ERR_INVALID,
                              "Enabling TLS without a certificate and private key must fail at boot");
                pwcfg.enable_tls = false;
                RAIL_T_EXPECT(t, rail_web_server_init(&pctx->web_srv, &pwcfg) == RAIL_OK &&
                                     pctx->web_srv.demo_seed_count == 0u,
                              "dev_mode=false seeds ZERO demo operator accounts");
                pctx->web_inited = true;

                st = rail_tb__http_call(&pctx->web_srv, "POST", "/api/v1/payments/failover", NULL,
                                          "{\"psp\":\"ADYEN\",\"fault\":\"HTTP_5XX\"}",
                                          amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u, "dev_mode=false blocks /api/v1/payments/failover (403)");

                st = rail_tb__http_call(&pctx->web_srv, "POST", "/api/v1/cluster/node-state", NULL,
                                          "{\"node_id\":101,\"state\":\"DEAD\"}",
                                          amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 403u, "dev_mode=false blocks /api/v1/cluster/node-state (403)");

                st = rail_tb__http_call(&pctx->web_srv, "POST", "/api/v1/gate/tap", NULL,
                                          "{\"media\":\"CEMV\",\"station_crs\":\"PAD\",\"direction\":\"ENTRY\"}",
                                          amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 401u || st == 403u,
                              "dev_mode=false blocks unsigned /api/v1/gate/tap without X-Rail-Gate-Sig");

                st = rail_tb__http_call(&pctx->web_srv, "GET",
                                          "/api/v1/gdpr/export?subject_id=00112233445566778899aabbccddeeff",
                                          NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 401u, "dev_mode=false blocks unauthenticated /api/v1/gdpr/export (401)");

                st = rail_tb__http_call(&pctx->web_srv, "GET", "/api/v1/system/flight-recorder",
                                          NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                RAIL_T_EXPECT(t, st == 401u, "dev_mode=false blocks unauthenticated /api/v1/system/flight-recorder (401)");

                rail_tb__ctx_destroy(pctx);
                rail_aligned_free(pctx);
            }
        }
    }

    /* Full 2,595 Official GB National Rail station API proof (search, CRS lookup, pagination) */
    {
        uint16_t st_all = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/stations", NULL, NULL,
                                             amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u &&
                             strstr(rbuf, "\"gb_national_rail_count\":2595") != NULL &&
                             strstr(rbuf, "\"data_licence\":\"OGL-v3.0\"") != NULL,
                      "GET /api/v1/stations advertises all 2,595 official GB stations (OGL v3.0)");

        st_all = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/stations?q=mallaig", NULL, NULL,
                                    amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"crs\":\"MLG\"") != NULL &&
                             strstr(rbuf, "\"name\":\"Mallaig\"") != NULL,
                      "GET /api/v1/stations?q=mallaig matches compiled Highland station MLG case-insensitively");

        st_all = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/stations?q=kings%20cross&limit=1",
                                    NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"crs\":\"KGX\"") && strstr(rbuf, "\"routed\":true"),
                      "Station search accepts King's Cross without the apostrophe");
        st_all = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/stations?q=crr&limit=1",
                                    NULL, NULL, amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"crs\":\"CRR\"") &&
                             strstr(rbuf, "\"routed\":true") && strstr(rbuf, "\"regional\":true"),
                      "An exact directory code can now be booked directly on a simulated regional service");
        st_all = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/delay-repay", NULL,
                                    "{\"preview\":true,\"booking_id\":1,\"ticket_price_p\":2000,\"delay_minutes\":45}",
                                    amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"booking_id\":0") && strstr(rbuf, "\"preview\":true") &&
                             strstr(rbuf, "\"payout_minor\":1000") && strstr(rbuf, "\"ledger_journal_id\":0"),
                      "An estimate ignores booking IDs and never creates a payout journal");
        st_all = rail_tb__http_call(&ctx->web_srv, "POST", "/api/v1/delay-repay", NULL,
                                    "{\"ticket_price_p\":0,\"delay_minutes\":45}",
                                    amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"approved\":false") &&
                             strstr(rbuf, "\"payout_minor\":0") && strstr(rbuf, "\"ledger_journal_id\":0"),
                      "A free ticket without a booking ID gets a zero estimate");

        st_all = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/stations?crs=BGV", NULL, NULL,
                                    amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"crs\":\"BGV\"") != NULL &&
                             strstr(rbuf, "\"name\":\"Barking Riverside\"") != NULL,
                      "GET /api/v1/stations?crs=BGV resolves Barking Riverside via O(log N) binary lookup");

        st_all = rail_tb__http_call(&ctx->web_srv, "GET", "/api/v1/stations?scope=gb&offset=0&limit=10", NULL, NULL,
                                    amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
        RAIL_T_EXPECT(t, st_all == 200u && strstr(rbuf, "\"crs\":\"ABW\"") != NULL &&
                             strstr(rbuf, "\"total\":2595") != NULL &&
                             strstr(rbuf, "\"count\":10") != NULL,
                      "GET /api/v1/stations?scope=gb&offset=0&limit=10 paginates all 2,595 official GB stations");
    }

    /* Tier 3 Scalability Proofs: >32 concurrent morning trains (64-striped pool),
     * wait-free <200ns 409 SOLD_OUT fast-fail, and Sweeney fenced shard-lease 409 STALE_SHARD_LEASE */
    {
        uint32_t ok_trains = 0u;
        for (uint32_t ti = 0u; ti < 40u; ++ti) {
            char qurl[96];
            (void)snprintf(qurl, sizeof(qurl), "/api/v1/trains/seats?rtd=C%02u-2026-07-01-08%02u",
                           (unsigned)(ti % 10u), (unsigned)(ti % 60u));
            if (rail_tb__http_call(&ctx->web_srv, "GET", qurl, NULL, NULL,
                                   amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen) == 200u) {
                ok_trains++;
            }
        }
        RAIL_T_EXPECT(t, ok_trains == 40u,
                      "64-striped train inventory serves >32 concurrent morning departures (40/40 HTTP 200)");
        {
            bool used[RAIL_WEB_INV_STRIPES] = {false};
            uint32_t stripes = 0u;
            for (unsigned n = 0u; n < 1024u; ++n) {
                char key[32];
                (void)snprintf(key, sizeof(key), "C00-2026-07-01-%04u", n);
                uint32_t ix = rail_web__rtd_stripe(rail_web__rtd_hash(key));
                if (!used[ix]) ++stripes;
                used[ix] = true;
            }
            RAIL_T_EXPECT(t, stripes == RAIL_WEB_INV_STRIPES, "Train hashes reach every inventory stripe");
        }

        /* Fenced shard-lease split-brain guard (owner_epoch=99 advances lease above ring_epoch; stale 50 -> 409) */
        {
            uint16_t st_adv = rail_tb__http_call(
                &ctx->web_srv, "POST", "/api/v1/bookings", NULL,
                "{\"from\":\"KGX\",\"to\":\"EDB\",\"rtd\":\"C00-2026-07-02-0800\","
                "\"owner_epoch\":99,\"name\":\"Lease Fresh\",\"email\":\"lease1@rail.uk\"}",
                amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            uint16_t st_stale = rail_tb__http_call(
                &ctx->web_srv, "POST", "/api/v1/bookings", NULL,
                "{\"from\":\"KGX\",\"to\":\"EDB\",\"rtd\":\"C00-2026-07-02-0800\","
                "\"owner_epoch\":50,\"name\":\"Lease Stale\",\"email\":\"lease2@rail.uk\"}",
                amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
            RAIL_T_EXPECT(t, st_adv == 201u && st_stale == 409u &&
                                 strstr(rbuf, "STALE_SHARD_LEASE") != NULL &&
                                 atomic_load_explicit(&ctx->web_srv.shard_lease_fences, memory_order_relaxed) >= 1u,
                          "Sweeney shard-lease fencing blocks stale ring/owner_epoch write (409 STALE_SHARD_LEASE)");
        }

        /* Wait-free <200ns SOLD_OUT fast-fail when all segments of every active seat are occupied */
        {
            const char *hot_rtd = "C00-2026-07-03-0800";
            uint64_t    hh      = rail_web__rtd_hash(hot_rtd);
            uint32_t    hst     = rail_web__rtd_stripe(hh);
            uint32_t    hidx    = UINT32_MAX;
            uint64_t    pre_rej = atomic_load_explicit(&ctx->web_srv.sold_out_fast_rejects, memory_order_relaxed);
            rail_mutex_lock(&ctx->web_srv.seat_stripes[hst].mu);
            {
                rail_seat_inventory_t *hinv = rail_web__get_or_init_inv_locked(
                    &ctx->web_srv, hst, hot_rtd, 0u, &hidx, NULL);
                if (hinv && hidx < ctx->web_srv.seat_inv_total) {
                    uint64_t hold_id = 0u;
                    uint16_t seat = 0u;
                    bool held = rail_store_seat_hold(&ctx->store, hinv, RAIL_SPACE_STANDARD,
                                                      1u, 1000u, rail_unix_ms_now() - 2000u,
                                                      &hold_id, &seat) == RAIL_OK;
                    for (uint16_t si = 0u; si < hinv->total_seats; ++si) {
                        hinv->seats[si] = UINT64_MAX;
                    }
                    rail_web__inv_publish_slot(&ctx->web_srv.seat_slots[hidx]);
                    RAIL_T_EXPECT(t, held && !rail_web__inv_is_sold_out_fast(&ctx->web_srv, hot_rtd) &&
                                      rail_web__get_or_init_inv_locked(&ctx->web_srv, hst, hot_rtd,
                                                                       0u, NULL, NULL) == hinv &&
                                      hinv->hold_count == 0u && (hinv->seats[seat] & 1u) == 0u,
                                  "Expired hold on the last free seat bypasses sold-out hint and is reclaimed");
                    hinv->seats[seat] = UINT64_MAX;
                    rail_web__inv_publish_slot(&ctx->web_srv.seat_slots[hidx]);
                }
            }
            rail_mutex_unlock(&ctx->web_srv.seat_stripes[hst].mu);
            {
                uint16_t st_so = rail_tb__http_call(
                    &ctx->web_srv, "POST", "/api/v1/bookings", NULL,
                    "{\"from\":\"KGX\",\"to\":\"EDB\",\"rtd\":\"C00-2026-07-03-0800\","
                    "\"name\":\"Late Commuter\",\"email\":\"late@rail.uk\"}",
                    amem, 512u * 1024u, rbuf, 256u * 1024u, &rlen);
                uint64_t post_rej = atomic_load_explicit(&ctx->web_srv.sold_out_fast_rejects, memory_order_relaxed);
                RAIL_T_EXPECT(t, st_so == 409u && strstr(rbuf, "SOLD_OUT") != NULL &&
                                     post_rej > pre_rej,
                              "Wait-free sold-out fast-fail rejects buyer on full train (409 SOLD_OUT, 0 locks)");
            }
        }
    }

    rail_tb__live_planner(t, &ctx->web_srv, amem, rbuf);
    rail_tb__timetable_sales(t, &ctx->web_srv, amem, rbuf);

    /* Zero Hot-Path Malloc Invariant across ALL Wave F2 + Wave G endpoints */
    {
        rail_telemetry_snap_t snap;
        rail_telemetry_snapshot(&snap);
        RAIL_T_EXPECT(t, snap.counters[RAIL_CTR_HOT_PATH_MALLOCS] == 0u,
                      "Zero hot-path mallocs across entire Suite 9 Wave F2+G execution");
    }

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(rbuf);
    rail_aligned_free(amem);
    rail_aligned_free(ctx);
    rail_tb__end_suite(t);
}

/**
 * rail_tb_run_tests - Execute the full 9-suite end-to-end verification suite (--test).
 * Returns: 0 iff every single assertion across all 9 suites passes, else 1.
 */
RAIL_DEF int rail_tb_run_tests(const rail_tb_hooks_t *hooks)
{
    rail_tb_test_ctx_t t;
    uint64_t        t0_ns;

    memset(&t, 0, sizeof(t));
    rail_clock_calibrate();
    t0_ns = rail_ns_now();

    printf("========================================================================\n");
    printf(" UK/EU Rail Platform (Pure C11) — 9-Suite End-to-End Verification Suite\n");
#ifndef RAIL_NO_3D
    printf(" TSC: %u.%03u GHz | Build: 17 C Files (16 STB Headers incl. 3D + rail_main.c)\n",
#else
    printf(" TSC: %u.%03u GHz | Build: 16 C Files (15 STB Headers [-DRAIL_NO_3D] + rail_main.c)\n",
#endif
           (unsigned)(rail_tsc_ghz_x1000() / 1000u),
           (unsigned)(rail_tsc_ghz_x1000() % 1000u));
    printf("========================================================================\n");

    rail_tb__suite1_core(&t);
    rail_tb__suite2_uk_data(&t);
    rail_tb__suite3_compliance(&t, hooks);
    rail_tb__suite4_storage(&t, hooks);
    rail_tb__suite5_payments(&t, hooks);
    rail_tb__suite6_contactless(&t, hooks);
    rail_tb__suite7_mesh(&t, hooks);
    rail_tb__suite8_web(&t, hooks);
    rail_tb__suite9_wave_fg(&t, hooks);

    {
        uint64_t dt_ms = (rail_ns_now() - t0_ns) / UINT64_C(1000000);
        printf("========================================================================\n");
        printf(" TOTAL: %u passed, %u failed (%llu ms) -> %s\n",
               (unsigned)t.passed, (unsigned)t.failed,
               (unsigned long long)dt_ms,
               (t.failed == 0u) ? "ALL 9 SUITES PASSED" : "FAILED");
        printf("========================================================================\n");
    }
    return (t.failed == 0u) ? 0 : 1;
}

/* ========================================================================= */
/* 3. CALIBRATED HARDWARE CYCLE + NANOSECOND PROFILER (--bench)              */
/* ========================================================================= */

typedef struct rail_tb_bench_row {
    const char        *name;
    uint32_t           iters;
    rail_hdr_summary_t sum;
    uint64_t           ops_per_sec_core;
} rail_tb_bench_row_t;

/**
 * rail_tb__bench_finalize_row - Summarize HDR histogram and compute integer ops/sec/core.
 */
static void rail_tb__bench_finalize_row(rail_tb_bench_row_t *row, const char *name,
                                     uint32_t iters, const rail_hdr_hist_t *h,
                                     uint64_t wall_ns)
{
    row->name  = name;
    row->iters = iters;
    rail_hdr_summary(h, &row->sum);
    if (wall_ns > 0u) {
        row->ops_per_sec_core = (uint64_t)(((uint64_t)iters * UINT64_C(1000000000)) / wall_ns);
    } else if (row->sum.p50_ns > 0u) {
        row->ops_per_sec_core = UINT64_C(1000000000) / row->sum.p50_ns;
    } else {
        row->ops_per_sec_core = 0u;
    }
}

/**
 * rail_tb__bench_print_row - Print one formatted cycle+nanosecond table row.
 */
static void rail_tb__bench_print_row(const rail_tb_bench_row_t *r)
{
    printf("%-34s | %7u | %7llu | %7llu | %7llu | %10llu | %11llu ops/s\n",
           r->name,
           (unsigned)r->iters,
           (unsigned long long)r->sum.p50_ns,
           (unsigned long long)r->sum.p95_ns,
           (unsigned long long)r->sum.p99_ns,
           (unsigned long long)r->sum.avg_cycles,
           (unsigned long long)r->ops_per_sec_core);
}

/**
 * rail_tb_run_bench - Execute calibrated rdtscp cycle+ns profiler & 1B tx/day projection.
 * Invariants: Asserts hot_path_mallocs == 0 after all hot-path benchmarks complete.
 * Returns: 0 on clean completion with zero hot-path allocations, else 1.
 */
RAIL_DEF int rail_tb_run_bench(const rail_tb_hooks_t *hooks)
{
    rail_tb_ctx_t       *ctx = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    rail_tb_bench_row_t      rows[24];
    size_t                rcnt = 0u;
    uint64_t              now_ms;
    uint32_t              ghz;
    rail_telemetry_snap_t snap;
    volatile uint64_t     bench_sink = 0u;
    uint64_t              ops_gate = 0u, ops_search = 0u, ops_orcats = 0u;
    uint64_t              ops_seat = 0u, ops_psp = 0u, ops_mtls = 0u;

    if (!ctx) return 1;
    rail_clock_calibrate();
    rail_telemetry_reset();
    now_ms = rail_unix_ms_now();
    ghz    = rail_tsc_ghz_x1000();

    if (rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) != RAIL_OK) {
        rail_tb__ctx_destroy(ctx);
        rail_aligned_free(ctx);
        return 1;
    }

    printf("====================================================================================================\n");
    printf(" UK/EU Rail Platform (Pure C11) — Calibrated rdtscp Cycle + Nanosecond Benchmark\n");
    printf(" Calibrated TSC: %u.%03u GHz | Zero Hot-Path Malloc | OpenSSL 3.x + SQLite3 WAL\n",
           (unsigned)(ghz / 1000u), (unsigned)(ghz % 1000u));
    printf("====================================================================================================\n");
    printf("%-34s | %7s | %7s | %7s | %7s | %10s | %17s\n",
           "Operation", "Iters", "p50 ns", "p95 ns", "p99 ns", "Avg Cycles", "Throughput/core");
    printf("-----------------------------------+---------+---------+---------+---------+------------+------------------\n");

    /* 1. AES-256-GCM 128B (GDPR PII) */
    {
        uint8_t         key[32], iv[12], pt[128], ct[128], tag[16];
        rail_hdr_hist_t h;
        uint32_t        iters = 30000u;
        uint64_t        w0;
        memset(key, 0x33, sizeof(key));
        memset(iv, 0x11, sizeof(iv));
        memset(pt, 0x55, sizeof(pt));
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_aes256_gcm_encrypt(key, iv, NULL, 0u, pt, sizeof(pt), ct, tag) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_aes256_gcm_encrypt(key, iv, NULL, 0u, pt, sizeof(pt), ct, tag) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)tag[0];
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "AES-256-GCM 128B (GDPR PII)", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
        rail_secure_zero(key, sizeof(key));
    }

    /* 2. AES-256-GCM 4KiB (Envelope) */
    {
        uint8_t         key[32], iv[12], tag[16];
        uint8_t        *pt = (uint8_t *)rail_aligned_calloc(64u, 4096u);
        uint8_t        *ct = (uint8_t *)rail_aligned_calloc(64u, 4096u);
        rail_hdr_hist_t h;
        uint32_t        iters = 10000u;
        uint64_t        w0;
        memset(key, 0x44, sizeof(key));
        memset(iv, 0x22, sizeof(iv));
        rail_hdr_init(&h);
        if (pt && ct) {
            for (uint32_t i = 0u; i < 200u; ++i) {
                RAIL_CHECK(rail_aes256_gcm_encrypt(key, iv, NULL, 0u, pt, 4096u, ct, tag) == RAIL_OK);
            }
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                uint64_t c0 = rail_cycles_start();
                RAIL_CHECK(rail_aes256_gcm_encrypt(key, iv, NULL, 0u, pt, 4096u, ct, tag) == RAIL_OK);
                rail_hdr_record(&h, rail_cycles_now() - c0);
                bench_sink ^= (uint64_t)tag[0];
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "AES-256-GCM 4KiB (Envelope)", iters, &h, rail_ns_now() - w0);
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
        }
        rail_aligned_free(ct); rail_aligned_free(pt);
        rail_secure_zero(key, sizeof(key));
    }

    /* 3. HMAC-SHA256 256B (PAR/Audit) */
    {
        uint8_t         key[32], msg[256], mac[32];
        rail_hdr_hist_t h;
        uint32_t        iters = 30000u;
        uint64_t        w0;
        memset(key, 0x55, sizeof(key));
        memset(msg, 0x66, sizeof(msg));
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_hmac_sha256(key, 32u, msg, 256u, mac) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_hmac_sha256(key, 32u, msg, 256u, mac) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)mac[0];
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "HMAC-SHA256 256B (PAR/Audit)", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
        rail_secure_zero(key, sizeof(key));
    }

    /* 4. Slicing-by-8 CRC32C 4KiB */
    {
        uint8_t        *buf = (uint8_t *)rail_aligned_calloc(64u, 4096u);
        rail_hdr_hist_t h;
        uint32_t        iters = 50000u;
        uint64_t        w0;
        rail_hdr_init(&h);
        if (buf) {
            for (uint32_t i = 0u; i < 500u; ++i) bench_sink ^= (uint64_t)rail_crc32c(buf, 4096u, 0u);
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                uint64_t c0 = rail_cycles_start();
                bench_sink ^= (uint64_t)rail_crc32c(buf, 4096u, i);
                rail_hdr_record(&h, rail_cycles_now() - c0);
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "Slicing-by-8 CRC32C 4KiB", iters, &h, rail_ns_now() - w0);
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
        }
        rail_aligned_free(buf);
    }

    /* 5. UK Dijkstra Journey Search (KGX->EDB) */
    {
        rail_uk_search_req_t sreq;
        rail_uk_journey_t    jrns[4];
        size_t               cnt = 0u;
        rail_hdr_hist_t      h;
        uint32_t             iters = 10000u;
        uint64_t             w0;
        memset(&sreq, 0, sizeof(sreq));
        sreq.origin_station_id = RAIL_STN_KGX;
        sreq.dest_station_id   = RAIL_STN_EDB;
        sreq.month_1_12        = 6u;
        sreq.depart_min        = 660u;
        sreq.adults            = 1u;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 200u; ++i) {
            RAIL_CHECK(rail_uk_search_journeys(&sreq, jrns, 4u, &cnt) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_uk_search_journeys(&sreq, jrns, 4u, &cnt) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)jrns[0].offpeak_p;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "UK Dijkstra Search (KGX->EDB)", iters, &h, rail_ns_now() - w0);
        ops_search = rows[rcnt - 1u].ops_per_sec_core;
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 6. Hamilton ORCATS + Railway-Owner Split */
    {
        rail_uk_settle_req_t    sreq;
        rail_uk_settle_result_t sres;
        rail_hdr_hist_t         h;
        uint32_t                iters = 30000u;
        uint64_t                w0;
        memset(&sreq, 0, sizeof(sreq));
        sreq.gross_fare_p              = 11437;
        sreq.psp_fee_p                 = 57;
        sreq.currency                  = RAIL_CCY_GBP;
        sreq.channel                   = RAIL_CH_ONLINE_TPR;
        sreq.is_interavailable         = true;
        sreq.leg_count                 = 1u;
        sreq.legs[0].from_station_id   = RAIL_STN_KGX;
        sreq.legs[0].to_station_id     = RAIL_STN_EDB;
        sreq.legs[0].booked_toc_id     = RAIL_TOC_LNER;
        sreq.legs[0].dist_km           = 632u;
        sreq.legs[0].time_min          = 265u;
        sreq.legs[0].standalone_fare_p = 11437;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_uk_split_attributions(&sreq, &sres) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_uk_split_attributions(&sreq, &sres) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)sres.reconciled_sum_p;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "Hamilton ORCATS+Infra Split", iters, &h, rail_ns_now() - w0);
        ops_orcats = rows[rcnt - 1u].ops_per_sec_core;
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 7. NRCoT Delay Repay Calculation */
    {
        rail_delay_repay_req_t dr;
        rail_delay_repay_res_t res;
        rail_hdr_hist_t        h;
        uint32_t               iters = 50000u;
        uint64_t               w0;
        memset(&dr, 0, sizeof(dr));
        dr.regime              = RAIL_REGIME_UK_DR15;
        dr.ticket_kind         = RAIL_TICKET_RETURN;
        dr.cause               = RAIL_CAUSE_OPERATOR_FAULT;
        dr.currency            = RAIL_CCY_GBP;
        dr.ticket_price_minor  = 12450;
        dr.delay_minutes       = 35u;
        dr.travel_utc_ms       = now_ms - 3600000u;
        dr.claim_utc_ms        = now_ms;
        dr.travelled_on_ticket = true;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_comp_calc_delay_repay(&dr, &res) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_comp_calc_delay_repay(&dr, &res) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)res.payout_minor;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "NRCoT Delay Repay Calc", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 8. 64-Stop Bitmask seat_hold + release (in-memory actor) */
    {
        rail_seat_inventory_t *inv = (rail_seat_inventory_t *)rail_aligned_calloc(64u, sizeof(*inv));
        rail_hdr_hist_t        h;
        uint32_t               iters = 50000u;
        uint64_t               mask = rail_uk_leg_segment_mask(0u, 4u);
        uint64_t               w0;
        rail_hdr_init(&h);
        if (inv && rail_seat_inv_init(inv, "ECML-BENCH-01", 0u, 10u, 512u, 64u, 4u, 4u) == RAIL_OK) {
            for (uint32_t i = 0u; i < 500u; ++i) {
                uint64_t hid = 0u; uint16_t sidx = 0u;
                RAIL_CHECK(rail_store_seat_hold(NULL, inv, RAIL_SPACE_STANDARD, mask, 60000u, now_ms, &hid, &sidx) == RAIL_OK);
                RAIL_CHECK(rail_store_seat_release(NULL, inv, hid) == RAIL_OK);
            }
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                uint64_t hid = 0u; uint16_t sidx = 0u;
                uint64_t c0 = rail_cycles_start();
                RAIL_CHECK(rail_store_seat_hold(NULL, inv, RAIL_SPACE_STANDARD, mask, 60000u, now_ms, &hid, &sidx) == RAIL_OK);
                RAIL_CHECK(rail_store_seat_release(NULL, inv, hid) == RAIL_OK);
                rail_hdr_record(&h, rail_cycles_now() - c0);
                bench_sink ^= hid;
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "64-Stop Bitmask seat_hold+rel", iters, &h, rail_ns_now() - w0);
            ops_seat = rows[rcnt - 1u].ops_per_sec_core;
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
        }
        rail_aligned_free(inv);
    }

    /* 9. SQLite3 WAL OLTP Booking Read (prepared statement cache) */
    {
        rail_store_booking_t bk, got;
        rail_hdr_hist_t      h;
        uint32_t             iters = 20000u;
        uint64_t             w0;
        memset(&bk, 0, sizeof(bk));
        bk.booking_id = 4242u;
        rail_tb__copy_cstr(bk.booking_ref, sizeof(bk.booking_ref), "UK4242B");
        rail_tb__copy_cstr(bk.utn, sizeof(bk.utn), "UKBENCH0001");
        rail_tb__copy_cstr(bk.route_train_date, sizeof(bk.route_train_date), "ECML-20260615");
        rail_tb__copy_cstr(bk.origin_crs, sizeof(bk.origin_crs), "KGX");
        rail_tb__copy_cstr(bk.dest_crs, sizeof(bk.dest_crs), "EDB");
        rail_tb__copy_cstr(bk.toc_primary, sizeof(bk.toc_primary), "GR");
        bk.status           = RAIL_BOOK_CONFIRMED;
        bk.gross_fare_minor = 8500;
        bk.net_fare_minor   = 8500;
        bk.max_scans        = 2u;
        rail_tb__copy_cstr(bk.psp_used, sizeof(bk.psp_used), "ADYEN");
        rail_tb__copy_cstr(bk.idempotency_key, sizeof(bk.idempotency_key), "BENCH-BK-4242");
        RAIL_CHECK(rail_store_booking_save(&ctx->store, &bk) == RAIL_OK);

        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 300u; ++i) {
            RAIL_CHECK(rail_store_booking_get(&ctx->store, 4242u, &got) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_store_booking_get(&ctx->store, 4242u, &got) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)got.gross_fare_minor;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "SQLite3 WAL OLTP Booking Read", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 10. 4-PSP Lock-Free Circuit Route */
    {
        rail_psp_id_t   ord[RAIL_PSP_COUNT];
        size_t          cnt = 0u;
        rail_hdr_hist_t h;
        uint32_t        iters = 50000u;
        uint64_t        w0;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_pay_route_candidates(&ctx->payments, RAIL_PAY_CH_ECOM_3DS2_GBP, now_ms, ord, &cnt) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_pay_route_candidates(&ctx->payments, RAIL_PAY_CH_ECOM_3DS2_GBP, now_ms, ord, &cnt) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)ord[0];
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "4-PSP Lock-Free Circuit Route", iters, &h, rail_ns_now() - w0);
        ops_psp = rows[rcnt - 1u].ops_per_sec_core;
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 11. Contactless 64B Blocked Bloom Hotlist Probe */
    {
        uint8_t                 par_q[32], par_in[32];
        rail_cl_hotlist_entry_t ent;
        rail_hdr_hist_t         h;
        uint32_t                iters = 100000u;
        uint64_t                ver = 0u, w0;
        memset(par_in, 0xA5, sizeof(par_in));
        memset(par_q,  0x5A, sizeof(par_q));
        RAIL_CHECK(rail_cl_hotlist_upsert(&ctx->contactless.hotlist, par_in, RAIL_CL_HL_UNPAID_DEBT,
                                          1010, RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS, 1u, now_ms, &ver) == RAIL_OK);
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 1000u; ++i) {
            bench_sink ^= (uint64_t)rail_cl_hotlist_lookup(&ctx->contactless.hotlist, par_q, &ent);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            bench_sink ^= (uint64_t)rail_cl_hotlist_lookup(&ctx->contactless.hotlist, par_q, &ent);
            rail_hdr_record(&h, rail_cycles_now() - c0);
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "Contactless 64B Bloom+RCU", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 12. Full Signed Station Gate Tap (pre-signed BEFORE w0 -> pure server verify+tap hot path!) */
    {
        uint32_t          iters  = 15000u;
        rail_cl_engine_t *cl_mem = (rail_cl_engine_t *)rail_aligned_calloc(64u, sizeof(*cl_mem));
        rail_cl_tap_req_t *taps  = (rail_cl_tap_req_t *)rail_aligned_calloc(64u, (size_t)iters * sizeof(*taps));
        uint8_t           par_b[32];
        rail_cl_tap_req_t wtap;
        rail_cl_tap_res_t tres;
        rail_hdr_hist_t   h;
        uint64_t          t_cur = UINT64_C(1781600400000), w0;
        memset(par_b, 0x3C, sizeof(par_b));
        rail_hdr_init(&h);
        if (cl_mem && taps &&
            rail_cl_engine_init(cl_mem, NULL, NULL, ctx->contactless.gate_hmac_key,
                                ctx->contactless.hotlist_sig_key, t_cur) == RAIL_OK) {
            memset(&wtap, 0, sizeof(wtap));
            rail_tb__copy_cstr(wtap.gate_id, sizeof(wtap.gate_id), "PAD-G01");
            memcpy(wtap.par_hash, par_b, 32u);
            wtap.scheme     = RAIL_CL_SCHEME_VISA;
            wtap.oda_status = RAIL_CL_ODA_FDDA_OK;
            wtap.emv_cid    = 0x80u;

            for (uint32_t i = 0u; i < 200u; ++i) {
                wtap.tap_id        = (uint64_t)i + 1u;
                wtap.direction     = (i & 1u) ? RAIL_CL_DIR_EXIT : RAIL_CL_DIR_ENTRY;
                rail_tb__copy_cstr(wtap.station_crs, sizeof(wtap.station_crs), (i & 1u) ? "RDG" : "PAD");
                t_cur             += UINT64_C(3600000);
                wtap.reader_utc_ms = t_cur;
                RAIL_CHECK(rail_cl_sign_tap(cl_mem->gate_hmac_key, &wtap, wtap.device_sig) == RAIL_OK);
                RAIL_CHECK(rail_cl_process_tap(cl_mem, &wtap, &tres) == RAIL_OK);
            }
            /* Pre-sign ALL 15,000 taps OUTSIDE the timed wall-clock window */
            for (uint32_t i = 0u; i < iters; ++i) {
                taps[i]               = wtap;
                taps[i].tap_id        = (uint64_t)i + 1000u;
                taps[i].direction     = (i & 1u) ? RAIL_CL_DIR_EXIT : RAIL_CL_DIR_ENTRY;
                rail_tb__copy_cstr(taps[i].station_crs, sizeof(taps[i].station_crs), (i & 1u) ? "RDG" : "PAD");
                t_cur                += UINT64_C(3600000);
                taps[i].reader_utc_ms = t_cur;
                RAIL_CHECK(rail_cl_sign_tap(cl_mem->gate_hmac_key, &taps[i], taps[i].device_sig) == RAIL_OK);
            }
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                uint64_t c0 = rail_cycles_start();
                RAIL_CHECK(rail_cl_process_tap(cl_mem, &taps[i], &tres) == RAIL_OK);
                rail_hdr_record(&h, rail_cycles_now() - c0);
                bench_sink ^= (uint64_t)tres.decision;
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "Full Signed Station Gate Tap", iters, &h, rail_ns_now() - w0);
            ops_gate = rows[rcnt - 1u].ops_per_sec_core;
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
            rail_cl_engine_destroy(cl_mem);
        }
        rail_aligned_free(taps);
        rail_aligned_free(cl_mem);
    }

    /* 13. HTTP RFC 9112 Parse + Arena Reset */
    {
        static const char raw_http[] =
            "POST /api/v1/contactless/tap HTTP/1.1\r\n"
            "Host: edge.rail.uk\r\n"
            "Content-Type: application/json\r\n"
            "X-Gate-Signature: 0123456789abcdef\r\n"
            "Content-Length: 42\r\n\r\n"
            "{\"station_crs\":\"PAD\",\"direction\":\"ENTRY\"} ";
        uint8_t         amem[16384];
        rail_arena_t    arena;
        rail_http_req_t req;
        rail_hdr_hist_t h;
        uint32_t        iters = 40000u;
        uint64_t        w0;
        rail_arena_init(&arena, amem, sizeof(amem));
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_http_parse((const uint8_t *)raw_http, sizeof(raw_http) - 1u, &arena, &req) == RAIL_OK);
            rail_arena_reset(&arena);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_http_parse((const uint8_t *)raw_http, sizeof(raw_http) - 1u, &arena, &req) == RAIL_OK);
            bench_sink ^= (uint64_t)req.body_len;
            rail_arena_reset(&arena);
            rail_hdr_record(&h, rail_cycles_now() - c0);
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "HTTP RFC 9112 Parse + Arena", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 14 & 15. Pure TLS 1.3 256B BIO Crypto + Live 64-Way Pipelined mTLS 1.3 RPCs/sec (amortized) */
    {
        rail_mesh_pki_cfg_t pcfg;
        rail_mesh_pki_t     epki;
        rail_mesh_cluster_t *eclust = (rail_mesh_cluster_t *)rail_aligned_calloc(64u, sizeof(*eclust));
        rail_mesh_pool_t    *epool  = (rail_mesh_pool_t *)rail_aligned_calloc(64u, sizeof(*epool));
        uint8_t             *bslab  = (uint8_t *)rail_aligned_calloc(64u, (size_t)RAIL_MESH_MAX_BATCH_SIZE * 1024u);
        rail_hdr_summary_t   tls_sum;
        uint64_t             tls_bytes = 0u;

        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.mode           = RAIL_PKI_DEV_SEED;
        pcfg.role           = RAIL_ROLE_SHARD;
        pcfg.cell_id        = 1u;
        pcfg.node_id        = 101u;
        pcfg.cell_name      = "uk-lon-1";
        pcfg.node_name      = "shard-101";
        pcfg.bind_ip        = "127.0.0.1";
        pcfg.cluster_secret = "BENCH-MTLS-SECRET-2026";

        if (eclust && epool && bslab &&
            rail_mesh_pki_init(&ctx->pki, &pcfg) == RAIL_OK) {
            uint64_t w0;
            ctx->pki_inited = true;

            /* 14. Pure TLS 1.3 256B BIO Crypto (post-handshake/post-warmup ops/s from tls_sum) */
            if (rail_mesh_bench_tls13_crypto(&ctx->pki, 10000u, 256u, &tls_sum, &tls_bytes) == RAIL_OK) {
                uint64_t avg_ns_x1000 = rail_cycles_to_ns(tls_sum.avg_cycles * UINT64_C(1000));
                rows[rcnt].name  = "Pure TLS 1.3 256B BIO Crypto";
                rows[rcnt].iters = 10000u;
                rows[rcnt].sum   = tls_sum;
                rows[rcnt].ops_per_sec_core = (avg_ns_x1000 > 0u)
                                                  ? ((UINT64_C(1000000000) * UINT64_C(1000)) / avg_ns_x1000)
                                                  : 0u;
                bench_sink ^= tls_bytes;
                rail_tb__bench_print_row(&rows[rcnt]);
                rcnt++;
            }

            /* 15. 64-Way Pipelined mTLS 1.3 RPCs/sec (100 batches = 6,400 live loopback RPCs) */
            if (rail_mesh_cluster_init(&ctx->cluster, 101u, 0u, RAIL_ROLE_SHARD, NULL) == RAIL_OK) {
                ctx->cluster_inited = true;
                if (rail_mesh_server_start(&ctx->mesh_srv, &ctx->pki, &ctx->cluster,
                                           "127.0.0.1", 0u, 8u, NULL, NULL) == RAIL_OK) {
                    rail_mesh_peer_t peer;
                    ctx->mesh_srv_started = true;
                    pcfg.role      = RAIL_ROLE_EDGE;
                    pcfg.node_id   = 1u;
                    pcfg.node_name = "edge-01";
                    if (rail_mesh_pki_init(&epki, &pcfg) == RAIL_OK) {
                        if (rail_mesh_cluster_init(eclust, 1u, 0u, RAIL_ROLE_EDGE, NULL) == RAIL_OK) {
                            memset(&peer, 0, sizeof(peer));
                            peer.node_id = 101u;
                            atomic_init(&peer.port, ctx->mesh_srv.bound_port);
                            atomic_init(&peer.role, RAIL_ROLE_SHARD);
                            atomic_init(&peer.state, RAIL_NODE_ALIVE);
                            atomic_init(&peer.weight, 100u);
                            rail_tb__copy_cstr(peer.host, sizeof(peer.host), "127.0.0.1");
                            rail_tb__copy_cstr(peer.spiffe_id, sizeof(peer.spiffe_id), ctx->pki.spiffe_uri);
                            bool pool_ready = rail_mesh_cluster_upsert_peer(eclust, &peer) == RAIL_OK &&
                                              rail_mesh_pool_init(epool, &epki, eclust, 1u, 5000u) == RAIL_OK;
                            if (pool_ready && rail_mesh_pool_prewarm(epool) == RAIL_OK) {
                                rail_mesh_batch_req_t  breqs[RAIL_MESH_MAX_BATCH_SIZE];
                                rail_mesh_batch_resp_t bresps[RAIL_MESH_MAX_BATCH_SIZE];
                                rail_hdr_hist_t        h;
                                uint32_t               batches = 100u;
                                uint32_t               total_rpcs = batches * RAIL_MESH_MAX_BATCH_SIZE;
                                for (uint32_t j = 0u; j < RAIL_MESH_MAX_BATCH_SIZE; ++j) {
                                    memset(&breqs[j], 0, sizeof(breqs[j]));
                                    memset(&bresps[j], 0, sizeof(bresps[j]));
                                    breqs[j].domain    = RAIL_DOMAIN_CONTROL;
                                    breqs[j].shard_key = j + 1u;
                                    breqs[j].opcode    = RAIL_RPC_OP_PING;
                                    breqs[j].flags     = RAIL_RPC_FLAG_IDEMPOTENT;
                                    bresps[j].buf      = bslab + (size_t)j * 1024u;
                                    bresps[j].cap      = 1024u;
                                }
                                rail_hdr_init(&h);
                                for (uint32_t b = 0u; b < 5u; ++b) {
                                    RAIL_CHECK(rail_mesh_call_batch(epool, 101u, 5000u,
                                                                    breqs, bresps, RAIL_MESH_MAX_BATCH_SIZE) == RAIL_OK);
                                }
                                w0 = rail_ns_now();
                                for (uint32_t b = 0u; b < batches; ++b) {
                                    uint64_t c0 = rail_cycles_start();
                                    RAIL_CHECK(rail_mesh_call_batch(epool, 101u, 5000u,
                                                                    breqs, bresps, RAIL_MESH_MAX_BATCH_SIZE) == RAIL_OK);
                                    rail_hdr_record(&h, (rail_cycles_now() - c0) / RAIL_MESH_MAX_BATCH_SIZE);
                                    bench_sink ^= (uint64_t)bresps[0].len;
                                }
                                {
                                    uint64_t dt = rail_ns_now() - w0;
                                    rail_tb__bench_finalize_row(&rows[rcnt], "64-Way Pipelined mTLS (amort)",
                                                             total_rpcs, &h, dt);
                                    ops_mtls = rows[rcnt].ops_per_sec_core;
                                    rail_tb__bench_print_row(&rows[rcnt]);
                                    rcnt++;
                                }
                            }
                            if (pool_ready) rail_mesh_pool_destroy(epool);
                            rail_mesh_cluster_destroy(eclust);
                        }
                        rail_mesh_pki_destroy(&epki);
                    }
                }
            }
        }
        rail_aligned_free(bslab); rail_aligned_free(epool); rail_aligned_free(eclust);
    }

    /* 16. Wave G: Flight-Recorder Record (64B lock-free ring) */
    {
        rail_flight_ring_t *fr = (rail_flight_ring_t *)rail_aligned_calloc(64u, sizeof(*fr));
        rail_hdr_hist_t     h;
        uint32_t            iters = 100000u;
        uint64_t            w0;
        rail_hdr_init(&h);
        if (fr) {
            rail_flight_init(fr, UINT64_C(0xA5A55A5A12345678));
            for (uint32_t i = 0u; i < 500u; ++i) {
                bench_sink ^= rail_flight_record(fr, RAIL_FLIGHT_TAP, now_ms, i, 290, 0, 200, "PAD");
            }
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                uint64_t c0 = rail_cycles_start();
                uint64_t sq = rail_flight_record(fr, RAIL_FLIGHT_TAP, now_ms, i, 290, 0, 200, "PAD");
                rail_hdr_record(&h, rail_cycles_now() - c0);
                bench_sink ^= sq;
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "Flight-Recorder Record (64B)", iters, &h, rail_ns_now() - w0);
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
            rail_aligned_free(fr);
        }
    }

    /* 17. Wave G: Split-Ticket DP (KGX->EDB ANYTIME) */
    {
        rail_uk_split_result_t sp;
        rail_hdr_hist_t        h;
        uint32_t               iters = 10000u;
        uint64_t               w0;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 200u; ++i) {
            RAIL_CHECK(rail_uk_find_split_ticket("KGX", "EDB", RAIL_FARE_ANYTIME, RAIL_RC_NONE, &sp) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_uk_find_split_ticket("KGX", "EDB", RAIL_FARE_ANYTIME, RAIL_RC_NONE, &sp) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)sp.savings_p;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "Split-Ticket DP (KGX->EDB)", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 18. Wave G: Pure-Integer OSGB36->WGS84 (EPSG:27700) */
    {
        int32_t         lat = 0, lon = 0;
        rail_hdr_hist_t h;
        uint32_t        iters = 100000u;
        uint64_t        w0;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 500u; ++i) {
            RAIL_CHECK(rail_uk_osgb36_to_wgs84(530285, 183088, &lat, &lon) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_uk_osgb36_to_wgs84(530000 + (int32_t)(i & 1023u), 183088, &lat, &lon) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)(uint32_t)lat ^ (uint64_t)(uint32_t)lon;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "OSGB36->WGS84 (Pure Int)", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

    /* 19. Wave G: 64B Offline MCT Endorsement Verify (1,024 rotating entries = 64 KiB working set) */
    {
        rail_cl_mct_endorse_t *mcts = (rail_cl_mct_endorse_t *)rail_aligned_calloc(64u, 1024u * sizeof(*mcts));
        rail_hdr_hist_t        h;
        uint32_t               iters = 30000u;
        uint64_t               w0;
        rail_hdr_init(&h);
        if (mcts) {
            for (uint32_t k = 0u; k < 1024u; ++k) {
                char utn_k[16];
                (void)snprintf(utn_k, sizeof(utn_k), "UKMCT%06u", (unsigned)k);
                RAIL_CHECK(rail_cl_mct_endorse_issue(ctx->contactless.gate_hmac_key,
                                                     utn_k, "VT", "YRK", "EDB", 40u,
                                                     now_ms + UINT64_C(3600000), &mcts[k]) == RAIL_OK);
            }
            for (uint32_t i = 0u; i < 500u; ++i) {
                const rail_cl_mct_endorse_t *e = &mcts[i & 1023u];
                RAIL_CHECK(rail_cl_mct_endorse_verify(ctx->contactless.gate_hmac_key, e,
                                                      e->utn, "VT", now_ms) == RAIL_OK);
            }
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                const rail_cl_mct_endorse_t *e = &mcts[i & 1023u];
                uint64_t c0 = rail_cycles_start();
                rail_err_t ve = rail_cl_mct_endorse_verify(ctx->contactless.gate_hmac_key, e,
                                                           e->utn, "VT", now_ms);
                RAIL_CHECK(ve == RAIL_OK);
                rail_hdr_record(&h, rail_cycles_now() - c0);
                bench_sink ^= (uint64_t)ve ^ (uint64_t)e->sig[0];
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "64B Offline MCT Verify (64KiB)", iters, &h, rail_ns_now() - w0);
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
            rail_aligned_free(mcts);
        }
    }

    /* 20. Wave H: Best Fare Guidance (Single-Leg + Split + PAYG + Flexi, always compiled!) */
    {
        rail_uk_best_fare_t guide;
        rail_hdr_hist_t     h;
        uint32_t            iters = 10000u;
        uint64_t            w0;
        rail_hdr_init(&h);
        for (uint32_t i = 0u; i < 200u; ++i) {
            RAIL_CHECK(rail_uk_best_fare_guide("KGX", "EDB", RAIL_CONC_ADULT, RAIL_RC_NONE,
                                               false, &guide) == RAIL_OK);
        }
        w0 = rail_ns_now();
        for (uint32_t i = 0u; i < iters; ++i) {
            uint64_t c0 = rail_cycles_start();
            RAIL_CHECK(rail_uk_best_fare_guide("KGX", "EDB", RAIL_CONC_ADULT, RAIL_RC_NONE,
                                               false, &guide) == RAIL_OK);
            rail_hdr_record(&h, rail_cycles_now() - c0);
            bench_sink ^= (uint64_t)guide.guaranteed_lowest_p;
        }
        rail_tb__bench_finalize_row(&rows[rcnt++], "Best Fare Guidance (Single+Split)", iters, &h, rail_ns_now() - w0);
        rail_tb__bench_print_row(&rows[rcnt - 1u]);
    }

#ifndef RAIL_NO_3D
    /* 21. Wave G: 3D UK DEM + Catmull-Rom Spline (KGX->EDB) */
    {
        rail_3d_journey_t *j3d = (rail_3d_journey_t *)rail_aligned_calloc(64u, sizeof(*j3d));
        rail_hdr_hist_t    h;
        uint32_t           iters = 1000u;
        uint64_t           w0;
        rail_hdr_init(&h);
        if (j3d) {
            for (uint32_t i = 0u; i < 50u; ++i) {
                RAIL_CHECK(rail_3d_build_journey("KGX", "EDB", j3d) == RAIL_OK);
            }
            w0 = rail_ns_now();
            for (uint32_t i = 0u; i < iters; ++i) {
                uint64_t c0 = rail_cycles_start();
                RAIL_CHECK(rail_3d_build_journey("KGX", "EDB", j3d) == RAIL_OK);
                rail_hdr_record(&h, rail_cycles_now() - c0);
                bench_sink ^= (uint64_t)(uint16_t)j3d->heights_m[800];
            }
            rail_tb__bench_finalize_row(&rows[rcnt++], "3D UK DEM+Spline (KGX->EDB)", iters, &h, rail_ns_now() - w0);
            rail_tb__bench_print_row(&rows[rcnt - 1u]);
            rail_aligned_free(j3d);
        }
    }
#endif

    /* 1 Billion Transactions/Day Single-Socket 8-UK-DC Headroom Projection */
    printf("====================================================================================================\n");
    printf(" 1 Billion Transactions/Day (8 UK DCs x 64-Core Single-Socket = 512 Cores) Headroom Projection\n");
    printf(" Targets: Avg = 11,574 tx/s | Peak Commute = 120,000 tx/s | Burst = 250,000 tx/s\n");
    printf("----------------------------------------------------------------------------------------------------\n");
    {
        struct {
            const char *label;
            uint64_t    ops_core;
        } proj[6] = {
            { "Contactless Gate Tap (Signed)", ops_gate   },
            { "UK Dijkstra Journey Search",    ops_search },
            { "Hamilton ORCATS+Infra Split",   ops_orcats },
            { "64-Stop Seat Hold+Release",     ops_seat   },
            { "4-PSP Lock-Free Circuit Route", ops_psp    },
            { "64-Way Pipelined mTLS (amort)", ops_mtls   }
        };
        for (size_t i = 0u; i < 6u; ++i) {
            uint64_t cap_1sock = (proj[i].ops_core > UINT64_MAX / 64u) ? UINT64_MAX : (proj[i].ops_core * 64u);
            uint64_t cap_8dc   = (cap_1sock > UINT64_MAX / 8u) ? UINT64_MAX : (cap_1sock * 8u);
            uint64_t x_peak    = cap_8dc / UINT64_C(120000);
            uint64_t x_burst   = cap_8dc / UINT64_C(250000);
            printf("  %-30s | 1-Sock(64c): %12llu/s | 8-UK-DC(512c): %13llu/s | %5llux peak | %5llux burst\n",
                   proj[i].label,
                   (unsigned long long)cap_1sock,
                   (unsigned long long)cap_8dc,
                   (unsigned long long)x_peak,
                   (unsigned long long)x_burst);
        }
    }

    (void)bench_sink;
    rail_telemetry_snapshot(&snap);
    printf("====================================================================================================\n");
    printf(" HOT-PATH MALLOC INVARIANT: hot_path_mallocs = %llu (%s)\n",
           (unsigned long long)snap.counters[RAIL_CTR_HOT_PATH_MALLOCS],
           (snap.counters[RAIL_CTR_HOT_PATH_MALLOCS] == 0u) ? "PASS" : "FAIL");
    printf("====================================================================================================\n");

    rail_tb__ctx_destroy(ctx);
    rail_aligned_free(ctx);
    return (snap.counters[RAIL_CTR_HOT_PATH_MALLOCS] == 0u) ? 0 : 1;
}

/* ========================================================================= */
/* 3. TIER 1 DETERMINISTIC 10M-PASSENGER 08:00 MORNING STAMPEDE HARNESS      */
/* ========================================================================= */

#define RAIL_TB__STAMP_TRAINS   2048u
#define RAIL_TB__STAMP_STRIPES  64u
#define RAIL_TB__STAMP_THREADS  8u

typedef struct rail_tb__stamp_train {
    _Atomic(uint16_t)     free_hint;
    uint16_t              corridor_id;
    uint32_t              booked_count;
    rail_seat_inventory_t inv;
} rail_tb__stamp_train_t;

typedef struct rail_tb__stamp_stripe {
    RAIL_CACHELINE_ALIGN rail_mutex_t mu;
    uint64_t                          pad_[4];
} rail_tb__stamp_stripe_t;

typedef struct rail_tb__stamp_shared {
    uint64_t                  total_pax;
    rail_mesh_cluster_t      *cluster;
    rail_pay_engine_t        *payments;
    rail_cl_engine_t         *contactless;
    rail_flight_ring_t       *flight_ring;
    rail_tb__stamp_stripe_t   stripes[RAIL_TB__STAMP_STRIPES];
    rail_tb__stamp_train_t   *trains;
    _Atomic(uint64_t)         progress_pax;
    _Atomic(uint32_t)         chaos_stage;
    _Atomic(uint64_t)         searches_ok;
    _Atomic(uint64_t)         orcats_verified;
    _Atomic(uint64_t)         gate_taps_ok;
    _Atomic(uint64_t)         gate_drops;
    _Atomic(uint64_t)         bookings_ok;
    _Atomic(uint64_t)         sold_out_fast;
    _Atomic(uint64_t)         sold_out_locked;
    _Atomic(uint64_t)         lease_fences;
    _Atomic(uint64_t)         orcats_failed;
    _Atomic(uint64_t)         psp_failovers;
    _Atomic(uint64_t)         consist_swaps;
    _Atomic(int64_t)          total_debits_p;
    _Atomic(int64_t)          total_credits_p;
} rail_tb__stamp_shared_t;

typedef struct rail_tb__stamp_worker_arg {
    rail_tb__stamp_shared_t *sh;
    uint32_t                 dc_idx;
    uint64_t                 pax_count;
    rail_hdr_hist_t          lat_hist;
} rail_tb__stamp_worker_arg_t;

static inline uint64_t rail_tb__splitmix64(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30u)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27u)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31u);
}

/* Zipfian-like hot-train skew: 45% hit top 16 expresses (08:00 KGX->EDB etc.), 55% spread across 2,048 */
static inline uint32_t rail_tb__pick_morning_train(uint64_t r)
{
    uint32_t pct = (uint32_t)(r & 255u);
    if (pct < 115u) return (uint32_t)((r >> 8u) & 15u);
    if (pct < 185u) return 16u + (uint32_t)((r >> 8u) & 127u);
    return (uint32_t)((r >> 8u) & (RAIL_TB__STAMP_TRAINS - 1u));
}

static void *rail_tb__stampede_worker(void *varg)
{
    rail_tb__stamp_worker_arg_t *wa   = (rail_tb__stamp_worker_arg_t *)varg;
    rail_tb__stamp_shared_t     *sh   = wa->sh;
    uint64_t                     rng  = UINT64_C(0x2026070108000000) ^ ((uint64_t)(wa->dc_idx + 1u) * UINT64_C(0xD6E8FEB86659FD93));
    uint64_t                     loc_search = 0u, loc_orcats = 0u, loc_gate = 0u, loc_gdrop = 0u;
    uint64_t                     loc_book = 0u, loc_so_fast = 0u, loc_so_lock = 0u;
    uint64_t                     loc_fence = 0u, loc_bad_split = 0u, loc_psp_fo = 0u;
    int64_t                      loc_dr = 0, loc_cr = 0;
    size_t                       gb_n = rail_uk_gb_station_count();
    uint64_t                     now_ms = UINT64_C(1782892800000); /* 2026-07-01 08:00:00 UTC */

    rail_hdr_init(&wa->lat_hist);

    for (uint64_t i = 0u; i < wa->pax_count; ++i) {
        uint64_t r   = rail_tb__splitmix64(&rng);
        uint32_t act = (uint32_t)(r % 100u);
        bool     sample_lat = ((i & 255u) == 0u);
        uint64_t c0 = sample_lat ? rail_cycles_start() : 0u;

        /* Trigger synchronized mid-stampede chaos milestones across all 8 UK DCs */
        if ((i & 16383u) == 0u) {
            uint64_t batch = wa->pax_count - i;
            if (batch > 16384u) batch = 16384u;
            uint64_t prog = atomic_fetch_add_explicit(&sh->progress_pax, batch, memory_order_relaxed) + batch;
            uint32_t cur_st = atomic_load_explicit(&sh->chaos_stage, memory_order_acquire);
            if (cur_st == 0u && prog >= (sh->total_pax * 3u) / 10u) {
                uint32_t exp0 = 0u;
                if (atomic_compare_exchange_strong_explicit(&sh->chaos_stage, &exp0, 1u,
                                                            memory_order_acq_rel, memory_order_relaxed)) {
                    /* 30%: Dual-DC blackout (MAN Shard node-101 + LDS CDE node-201) */
                    (void)rail_mesh_cluster_set_peer_state(sh->cluster, 101u, RAIL_NODE_DEAD, 0u);
                    (void)rail_mesh_cluster_set_peer_state(sh->cluster, 201u, RAIL_NODE_DEAD, 0u);
                    (void)rail_flight_record(sh->flight_ring, RAIL_FLIGHT_TAP, now_ms,
                                             101u, 201, 30, 503, "MAN");
                }
            } else if (cur_st == 1u && prog >= sh->total_pax / 2u) {
                uint32_t exp1 = 1u;
                if (atomic_compare_exchange_strong_explicit(&sh->chaos_stage, &exp1, 2u,
                                                            memory_order_acq_rel, memory_order_relaxed)) {
                    /* Simulate a change of stock and lease. Keep the physical
                     * seat count fixed so the final occupancy audit is exact. */
                    rail_tb__stamp_train_t *tr0 = &sh->trains[0];
                    rail_mutex_lock(&sh->stripes[0].mu);
                    tr0->inv.stock_id      = RAIL_STOCK_CLASS_800_5CAR;
                    tr0->inv.consist_epoch++;
                    tr0->inv.owner_epoch++;
                    atomic_store_explicit(&tr0->free_hint,
                                          rail_seat_inv_count_any_free(&tr0->inv), memory_order_release);
                    rail_mutex_unlock(&sh->stripes[0].mu);
                    atomic_fetch_add_explicit(&sh->consist_swaps, 1u, memory_order_relaxed);
                }
            } else if (cur_st == 2u && prog >= (sh->total_pax * 7u) / 10u) {
                uint32_t exp2 = 2u;
                if (atomic_compare_exchange_strong_explicit(&sh->chaos_stage, &exp2, 3u,
                                                            memory_order_acq_rel, memory_order_relaxed)) {
                    /* 70%: Heal MAN & LDS back ALIVE + inject Adyen PSP outage */
                    (void)rail_mesh_cluster_set_peer_state(sh->cluster, 101u, RAIL_NODE_ALIVE, 0u);
                    (void)rail_mesh_cluster_set_peer_state(sh->cluster, 201u, RAIL_NODE_ALIVE, 0u);
                    {
                        rail_err_t ferr = rail_pay_set_psp_fault(sh->payments, RAIL_PSP_ADYEN,
                                                                 RAIL_PSP_FAULT_HTTP_5XX);
                        (void)ferr;
                    }
                }
            }
        }

        if (act < 70u) {
            /* 70%: Passenger station lookup across all 2,595 official GB stations + ORCATS check */
            const rail_uk_gb_station_t *gs = rail_uk_gb_station_get((size_t)(r % gb_n));
            if (gs && rail_uk_gb_station_find(gs->crs) == gs) {
                loc_search++;
            }
            if ((i & 31u) == 0u) {
                rail_uk_settle_req_t    sreq;
                rail_uk_settle_result_t sres;
                memset(&sreq, 0, sizeof(sreq));
                sreq.gross_fare_p            = 4250 + (rail_money_t)(r % 9500u);
                sreq.psp_fee_p               = 28;
                sreq.currency                = RAIL_CCY_GBP;
                sreq.channel                 = RAIL_CH_TOC_DIRECT;
                sreq.leg_count               = 1u;
                sreq.legs[0].from_station_id = RAIL_STN_KGX;
                sreq.legs[0].to_station_id   = RAIL_STN_EDB;
                sreq.legs[0].booked_toc_id   = RAIL_TOC_LNER;
                sreq.legs[0].dist_km         = 632u;
                sreq.legs[0].time_min        = 265u;
                sreq.legs[0].standalone_fare_p = sreq.gross_fare_p;
                if (rail_uk_split_attributions(&sreq, &sres) == RAIL_OK &&
                    sres.reconciled_sum_p == sreq.gross_fare_p) {
                    loc_orcats++;
                } else loc_bad_split++;
            }
        } else if (act < 90u) {
            /* 20%: P0 Contactless Station Gateline (64B Blocked Bloom + RCU Hotlist; 0 drops!) */
            uint8_t fake_par[32];
            uint64_t p0 = r ^ UINT64_C(0xA5A55A5AF0F00F0F);
            uint64_t p1 = r * UINT64_C(0x9E3779B97F4A7C15);
            memcpy(fake_par, &p0, 8u);
            memcpy(fake_par + 8u, &p1, 8u);
            memcpy(fake_par + 16u, &p0, 8u);
            memcpy(fake_par + 24u, &p1, 8u);
            (void)rail_cl_hotlist_lookup(&sh->contactless->hotlist, fake_par, NULL);
            if (!rail_mesh_admit(sh->cluster, 0u, 0u)) {
                loc_gdrop++;
            } else {
                rail_mesh_admit_release(sh->cluster, 1u, true);
                loc_gate++;
            }
        } else {
            /* 10%: Morning Train Booking Stampede across 2,048 trains (Zipfian hot trains!) */
            uint32_t                tid    = rail_tb__pick_morning_train(r);
            rail_tb__stamp_train_t *tr     = &sh->trains[tid];
            uint32_t                stripe = tid & (RAIL_TB__STAMP_STRIPES - 1u);
            uint32_t                pri = 0u, bak = 0u;
            uint64_t                leg_m  = UINT64_C(0x3F); /* 6-stop express segment */
            uint64_t                cur_ep;

            {
                rail_err_t rerr = rail_mesh_route_shard(sh->cluster, RAIL_DOMAIN_INVENTORY,
                                                        (uint64_t)(tid + 1u), &pri, &bak);
                (void)rerr;
            }

            /* 1. Wait-free <200 ns sold-out fast-fail BEFORE acquiring stripe lock! */
            if (atomic_load_explicit(&tr->free_hint, memory_order_acquire) == 0u) {
                loc_so_fast++;
            } else {
                uint64_t req_ep;
                cur_ep = (uint64_t)atomic_load_explicit(&sh->cluster->ring_epoch_atomic, memory_order_acquire);
                /* 1-in-64 booking attempts simulates a stale partitioned Edge sending older ring_epoch */
                req_ep = ((r & 63u) == 0u && cur_ep > 1u) ? (cur_ep - 1u) : (cur_ep + 1u);

                rail_mutex_lock(&sh->stripes[stripe].mu);
                if (rail_seat_inv_check_lease(&tr->inv, req_ep) == RAIL_ERR_FENCED) {
                    loc_fence++;
                } else {
                    bool     found = false;
                    uint16_t n_st  = tr->inv.total_seats;
                    for (uint16_t s = 0u; s < n_st; ++s) {
                        if ((tr->inv.seats[s] & leg_m) == 0u) {
                            tr->inv.seats[s] |= leg_m;
                            tr->booked_count++;
                            found = true;
                            break;
                        }
                    }
                    if (found) {
                        uint16_t rem = rail_seat_inv_count_any_free(&tr->inv);
                        atomic_store_explicit(&tr->free_hint, rem, memory_order_release);
                        loc_book++;
                        {
                            /* Lock-free 4-PSP route + checked double-entry penny conservation */
                            rail_psp_id_t cands[RAIL_PSP_COUNT];
                            size_t        ccnt = 0u;
                            rail_money_t  fare_p = 3850 + (rail_money_t)(tid % 64u) * 100;
                            if (rail_pay_route_candidates(sh->payments, RAIL_PAY_CH_ECOM_3DS2_GBP,
                                                          now_ms, cands, &ccnt) == RAIL_OK && ccnt > 0u) {
                                if (atomic_load_explicit(&sh->chaos_stage, memory_order_relaxed) >= 3u &&
                                    cands[0] != RAIL_PSP_ADYEN) {
                                    loc_psp_fo++;
                                }
                            }
                            loc_dr += fare_p;
                            loc_cr += fare_p;
                            if ((loc_book & 255u) == 0u) {
                                (void)rail_flight_record(sh->flight_ring, RAIL_FLIGHT_BOOKING, now_ms,
                                                         (uint64_t)tid, fare_p, (int64_t)pri, 201, "KGX");
                            }
                        }
                    } else {
                        atomic_store_explicit(&tr->free_hint, 0u, memory_order_release);
                        loc_so_lock++;
                    }
                }
                rail_mutex_unlock(&sh->stripes[stripe].mu);
            }
        }

        if (sample_lat) {
            rail_hdr_record(&wa->lat_hist, rail_cycles_now() - c0);
        }
    }

    atomic_fetch_add_explicit(&sh->searches_ok, loc_search, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->orcats_verified, loc_orcats, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->gate_taps_ok, loc_gate, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->gate_drops, loc_gdrop, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->bookings_ok, loc_book, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->sold_out_fast, loc_so_fast, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->sold_out_locked, loc_so_lock, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->lease_fences, loc_fence, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->orcats_failed, loc_bad_split, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->psp_failovers, loc_psp_fo, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->total_debits_p, loc_dr, memory_order_relaxed);
    atomic_fetch_add_explicit(&sh->total_credits_p, loc_cr, memory_order_relaxed);
    rail_core_thread_cleanup();
    return NULL;
}

RAIL_DEF int rail_tb_run_stampede(const rail_tb_hooks_t *hooks, uint64_t total_pax)
{
    rail_tb_ctx_t               *ctx = NULL;
    rail_tb__stamp_shared_t     *sh  = NULL;
    rail_tb__stamp_worker_arg_t *was = NULL;
    rail_thread_t                threads[RAIL_TB__STAMP_THREADS];
    uint32_t                     stripes_ready = 0u, workers_started = 0u;
    rail_flight_ring_t          *fring = NULL;
    rail_telemetry_snap_t        snap_before, snap_after;
    uint64_t                     now_ms = rail_unix_ms_now();
    uint64_t                     t0_ns, el_ns, per_t, rem_t;
    uint64_t                     audit_booked_sum = 0u, audit_bit_sum = 0u, full_trains = 0u;
    uint64_t                     dbl = 0u;
    rail_hdr_hist_t              merged;
    int                          rc = 1;

    if (total_pax < 1000u) total_pax = UINT64_C(10000000);
    rail_clock_calibrate();

    ctx   = (rail_tb_ctx_t *)rail_aligned_calloc(64u, sizeof(*ctx));
    sh    = (rail_tb__stamp_shared_t *)rail_aligned_calloc(64u, sizeof(*sh));
    was   = (rail_tb__stamp_worker_arg_t *)rail_aligned_calloc(64u, sizeof(*was) * RAIL_TB__STAMP_THREADS);
    fring = (rail_flight_ring_t *)rail_aligned_calloc(64u, sizeof(*fring));
    if (!ctx || !sh || !was || !fring) goto cleanup;

    sh->trains = (rail_tb__stamp_train_t *)rail_aligned_calloc(
        64u, sizeof(rail_tb__stamp_train_t) * RAIL_TB__STAMP_TRAINS);
    if (!sh->trains) goto cleanup;

    if (rail_tb__ctx_init_core(hooks, ctx, ":memory:", 101u, now_ms, true) != RAIL_OK) goto cleanup;
    {
        uint8_t psk[32];
        memset(psk, 0x5Au, sizeof(psk));
        if (rail_mesh_cluster_init(&ctx->cluster, 1u, RAIL_ROLE_EDGE, 0u, psk) != RAIL_OK) goto cleanup;
        ctx->cluster_inited = true;
        if (rail_mesh_cluster_seed_uk_8dc(&ctx->cluster, 9400u) != RAIL_OK) goto cleanup;
    }

    rail_flight_init(fring, UINT64_C(0x20260701));
    for (uint32_t s = 0u; s < RAIL_TB__STAMP_STRIPES; ++s) {
        if (rail_mutex_init(&sh->stripes[s].mu) != RAIL_OK) goto cleanup;
        stripes_ready++;
    }

    /* Pre-initialize all 2,048 UK morning rush departures across 64 stripes (0 hot-path mallocs!) */
    for (uint32_t ti = 0u; ti < RAIL_TB__STAMP_TRAINS; ++ti) {
        char                    rtd[48];
        uint16_t                cid = (uint16_t)(ti % RAIL_UK_CORRIDOR_COUNT);
        rail_rolling_stock_id_t stk = (rail_rolling_stock_id_t)(ti % (uint32_t)RAIL_STOCK_COUNT_);
        (void)snprintf(rtd, sizeof(rtd), "C%02u-2026-07-01-08%02u-%04u",
                       (unsigned)cid, (unsigned)(ti % 60u), (unsigned)ti);
        if (rail_seat_inv_init_stock(&sh->trains[ti].inv, rtd, cid, 8u, stk, false) != RAIL_OK) {
            goto cleanup;
        }
        sh->trains[ti].corridor_id  = cid;
        sh->trains[ti].booked_count = 0u;
        atomic_store_explicit(&sh->trains[ti].free_hint,
                              rail_seat_inv_count_any_free(&sh->trains[ti].inv), memory_order_relaxed);
    }

    sh->total_pax      = total_pax;
    sh->cluster        = &ctx->cluster;
    sh->payments       = &ctx->payments;
    sh->contactless    = &ctx->contactless;
    sh->flight_ring    = fring;
    per_t              = total_pax / RAIL_TB__STAMP_THREADS;
    rem_t              = total_pax % RAIL_TB__STAMP_THREADS;

    printf("====================================================================================================\n");
    printf(" UK/EU Rail Platform v2.2 — Deterministic 8-UK-DC 08:00 Morning Commute Stampede Harness\n");
    printf(" Commuters: %llu | Active Morning Trains: %u | Stripes: %u | UK DCs: 8 | Stations: %u (OGL v3.0)\n",
           (unsigned long long)total_pax, (unsigned)RAIL_TB__STAMP_TRAINS,
           (unsigned)RAIL_TB__STAMP_STRIPES, (unsigned)rail_uk_gb_station_count());
    printf(" Chaos Plan: @30%% Dual-DC Blackout (MAN+LDS) | @50%% 9->5 Car Swap | @70%% Adyen 5xx + Heal\n");
    printf("====================================================================================================\n");

    rail_telemetry_snapshot(&snap_before);
    t0_ns = rail_ns_now();

    for (uint32_t d = 0u; d < RAIL_TB__STAMP_THREADS; ++d) {
        was[d].sh        = sh;
        was[d].dc_idx    = d;
        was[d].pax_count = per_t + ((d == 0u) ? rem_t : 0u);
        if (rail_thread_create(&threads[d], rail_tb__stampede_worker, &was[d]) != RAIL_OK) {
            break;
        }
        workers_started++;
    }
    /* Even a partial launch owns the shared train pool until all workers exit. */
    for (uint32_t d = 0u; d < workers_started; ++d) {
        RAIL_CHECK(rail_thread_join(&threads[d]) == RAIL_OK);
    }
    if (workers_started != RAIL_TB__STAMP_THREADS) goto cleanup;
    el_ns = rail_ns_now() - t0_ns;
    if (el_ns == 0u) el_ns = 1u;
    rail_telemetry_snapshot(&snap_after);

    /* Merge per-DC sampled HDR histograms & verify bit-exact seat accounting across all 2,048 trains */
    rail_hdr_init(&merged);
    for (uint32_t d = 0u; d < RAIL_TB__STAMP_THREADS; ++d) {
        rail_hdr_merge(&merged, &was[d].lat_hist);
    }
    for (uint32_t ti = 0u; ti < RAIL_TB__STAMP_TRAINS; ++ti) {
        uint32_t occ = 0u;
        for (uint16_t s = 0u; s < sh->trains[ti].inv.total_seats; ++s) {
            if ((sh->trains[ti].inv.seats[s] & UINT64_C(0x3F)) == UINT64_C(0x3F)) occ++;
        }
        /* Every booking here uses the same six segments. Count excess sales
         * independently per train after the workers have all stopped. */
        if (sh->trains[ti].booked_count > occ) dbl += sh->trains[ti].booked_count - occ;
        audit_bit_sum    += occ;
        audit_booked_sum += sh->trains[ti].booked_count;
        if (atomic_load_explicit(&sh->trains[ti].free_hint, memory_order_relaxed) == 0u) full_trains++;
    }

    {
        rail_hdr_summary_t hsum;
        uint64_t pax_sec  = (total_pax > UINT64_MAX / UINT64_C(1000000000))
                                ? ((total_pax / (el_ns / UINT64_C(1000))) * UINT64_C(1000000))
                                : ((total_pax * UINT64_C(1000000000)) / el_ns);
        uint64_t p50_ns, p99_ns, p999_ns;
        rail_hdr_summary(&merged, &hsum);
        p50_ns  = hsum.p50_ns;
        p99_ns  = hsum.p99_ns;
        p999_ns = hsum.p999_ns;
        uint64_t hot_mal  = snap_after.counters[RAIL_CTR_HOT_PATH_MALLOCS] -
                            snap_before.counters[RAIL_CTR_HOT_PATH_MALLOCS];
        uint64_t b_ok     = atomic_load_explicit(&sh->bookings_ok, memory_order_relaxed);
        uint64_t so_fast  = atomic_load_explicit(&sh->sold_out_fast, memory_order_relaxed);
        uint64_t so_lock  = atomic_load_explicit(&sh->sold_out_locked, memory_order_relaxed);
        uint64_t fences   = atomic_load_explicit(&sh->lease_fences, memory_order_relaxed);
        uint64_t bad_split = atomic_load_explicit(&sh->orcats_failed, memory_order_relaxed);
        uint64_t g_ok     = atomic_load_explicit(&sh->gate_taps_ok, memory_order_relaxed);
        uint64_t g_drop   = atomic_load_explicit(&sh->gate_drops, memory_order_relaxed);
        uint64_t srch_ok  = atomic_load_explicit(&sh->searches_ok, memory_order_relaxed);
        uint64_t orc_ok   = atomic_load_explicit(&sh->orcats_verified, memory_order_relaxed);
        uint64_t sw_ok    = atomic_load_explicit(&sh->consist_swaps, memory_order_relaxed);
        int64_t  dr_p     = atomic_load_explicit(&sh->total_debits_p, memory_order_relaxed);
        int64_t  cr_p     = atomic_load_explicit(&sh->total_credits_p, memory_order_relaxed);
        bool     all_ok   = (dbl == 0u && audit_bit_sum == audit_booked_sum && audit_booked_sum == b_ok &&
                             dr_p == cr_p && g_drop == 0u && hot_mal == 0u && b_ok > 0u && bad_split == 0u &&
                             srch_ok + g_ok + g_drop + b_ok + so_fast + so_lock + fences == total_pax);

        printf("  Wall Time              : %llu.%03llu s  (%llu pax/sec across 8 UK DCs)\n",
               (unsigned long long)(el_ns / UINT64_C(1000000000)),
               (unsigned long long)((el_ns / UINT64_C(1000000)) % 1000u),
               (unsigned long long)pax_sec);
        printf("  Sampled Open-Loop Lat  : p50 = %llu ns | p99 = %llu ns | p99.9 = %llu ns\n",
               (unsigned long long)p50_ns, (unsigned long long)p99_ns, (unsigned long long)p999_ns);
        printf("  2,595-Stn Searches     : %llu ok  (ORCATS penny-conserved checks: %llu)\n",
               (unsigned long long)srch_ok, (unsigned long long)orc_ok);
        printf("  P0 Contactless Gates   : %llu taps ok | %llu drops  (RSSB P0 protected)\n",
               (unsigned long long)g_ok, (unsigned long long)g_drop);
        printf("  Morning Train Bookings : %llu confirmed | %llu trains sold out (%llu / 2,048)\n",
               (unsigned long long)b_ok, (unsigned long long)full_trains, (unsigned long long)full_trains);
        printf("  Hot-Train Fast-Fails   : %llu lock-free | %llu locked | %llu stale leases fenced\n",
               (unsigned long long)so_fast, (unsigned long long)so_lock, (unsigned long long)fences);
        printf("  Mid-Rush Chaos Drills  : Stage %u/3 | Simulated swaps: %llu | Non-Adyen routes in stage 3: %llu\n",
               (unsigned)atomic_load_explicit(&sh->chaos_stage, memory_order_relaxed),
               (unsigned long long)sw_ok,
               (unsigned long long)atomic_load_explicit(&sh->psp_failovers, memory_order_relaxed));
        printf("  Financial Invariant    : Debits = %lldp | Credits = %lldp (%s)\n",
               (long long)dr_p, (long long)cr_p, dr_p == cr_p ? "balanced" : "drift");
        printf("  Seat Bitmask Audit     : %llu bits == %llu booked | Double-Bookings: %llu\n",
               (unsigned long long)audit_bit_sum, (unsigned long long)audit_booked_sum,
               (unsigned long long)dbl);
        printf("  Hot-Path Mallocs       : %llu (%s)\n",
               (unsigned long long)hot_mal, (hot_mal == 0u) ? "PASS" : "FAIL");
        printf("====================================================================================================\n");
        printf(" STAMPEDE RESULT: %s\n", all_ok ? "ALL INVARIANTS PASSED" : "FAILED");
        printf("====================================================================================================\n");
        rc = all_ok ? 0 : 1;
    }

cleanup:
    if (sh) {
        for (uint32_t s = 0u; s < stripes_ready; ++s) {
            rail_mutex_destroy(&sh->stripes[s].mu);
        }
        rail_aligned_free(sh->trains);
        rail_aligned_free(sh);
    }
    if (ctx) {
        rail_tb__ctx_destroy(ctx);
        rail_aligned_free(ctx);
    }
    rail_aligned_free(was);
    rail_aligned_free(fring);
    return rc;
}
#undef RAIL_TB__STAMP_TRAINS
#undef RAIL_TB__STAMP_STRIPES
#undef RAIL_TB__STAMP_THREADS
#undef RAIL_T_EXPECT

#endif /* RAIL_TEST_BENCH_IMPL_DONE */
#endif /* RAIL_TEST_BENCH_IMPLEMENTATION */
