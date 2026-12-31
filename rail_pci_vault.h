/*
 * rail_pci_vault.h - Layer L4a Pure ISO C11 STB Single-Header PCI-DSS v4.0.1 CDE Token Vault.
 *
 * UK/European Train Ticket Booking & Contactless Transit Platform (1B tx/day).
 *
 * Hardened PCI-DSS v4.0.1 Cardholder Data Environment (CDE) Trust Boundary:
 *   - Auditable, standalone CDE-only vault with ZERO storage/SQLite/HTTP/mesh dependencies.
 *   - Simulated Visa VTS / Mastercard MDES tokenization + 29-char EMV PAR.
 *   - AES-256-GCM envelope encryption under active rail_comp_kek_ring_t (AAD-bound).
 *   - 100% LOCK-FREE hot reads: write-once records[] published via release/acquire
 *     record_count + two 8 KiB open-addressed hash indices (tok_index, par_index).
 *   - Cross-subject isolation: deduplication requires BOTH pan_hmac AND subject_id match,
 *     structurally preventing Subject B from harvesting Subject A's vault_token_id.
 *   - Strict Luhn PAN + numeric CVV + ^[0-9A-Z]{29}$ PAR validation; CVV is NEVER persisted;
 *     unconditional rail_secure_zero() on caller rail_sad_ephemeral_t & all stack secrets.
 *   - Single-use per-PSP dynamic TAVV/DSRP cryptogram minting (zero PSP vendor lock-in).
 *   - Isolated vel_mu mutex for rolling-window BIN-attack / card-testing rate limiting so
 *     velocity bursts NEVER block legitimate tokenization or lock-free cryptogram minting.
 *
 * Acyclic DAG: includes ONLY "rail_core.h" and "rail_compliance.h".
 *   No OS, OpenSSL, SQLite or storage headers in the public section.
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_pci_vault.h"
 *   In EXACTLY ONE .c file:   #define RAIL_PCI_VAULT_IMPLEMENTATION
 *                             #include "rail_pci_vault.h"
 */

#ifndef RAIL_PCI_VAULT_H
#define RAIL_PCI_VAULT_H

#include "rail_core.h"
#include "rail_compliance.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. PCI-DSS CDE CONSTANTS, CAPACITY BOUNDS & ENUMERATIONS                  */
/* ========================================================================= */

#define RAIL_PSP_COUNT                   4u
#define RAIL_PAY_VAULT_CAP               2048u
#define RAIL_PAY_VAULT_HASH_SLOTS        4096u /* Power-of-two, 8 KiB L1 index */
#define RAIL_PAY_VELOCITY_SLOTS          512u
#define RAIL_PAY_VELOCITY_WINDOW_MS      (UINT64_C(5) * UINT64_C(60) * UINT64_C(1000))
#define RAIL_PAY_VELOCITY_MAX_FAILS      5u
#define RAIL_PAY_PAR_LEN                 29u
#define RAIL_PAY_CRYPTOGRAM_TTL_MS       (UINT64_C(300) * UINT64_C(1000))

typedef enum rail_psp_id {
    RAIL_PSP_ADYEN    = 0,
    RAIL_PSP_WORLDPAY = 1,
    RAIL_PSP_STRIPE   = 2,
    RAIL_PSP_CHECKOUT = 3
} rail_psp_id_t;

typedef enum rail_card_brand {
    RAIL_BRAND_UNKNOWN    = 0,
    RAIL_BRAND_VISA       = 1,
    RAIL_BRAND_MASTERCARD = 2,
    RAIL_BRAND_AMEX       = 3
} rail_card_brand_t;

typedef enum rail_card_funding {
    RAIL_FUNDING_DEBIT_UK_EEA  = 0, /* 20 bps IFR cap */
    RAIL_FUNDING_CREDIT_UK_EEA = 1, /* 30 bps IFR cap */
    RAIL_FUNDING_CORPORATE     = 2  /* 150 bps commercial / inter-regional */
} rail_card_funding_t;

/* ========================================================================= */
/* 2. PCI-DSS v4.0.1 ISOLATED TOKEN VAULT STRUCTURES                         */
/* ========================================================================= */

/*
 * Transient Sensitive Authentication Data (PAN + CVV/CVC).
 * PCI-DSS v4.0.1 Reqs 3.3.1 & 3.3.2:
 *   - Stack-allocated ONLY by caller for tokenization/initial auth.
 *   - Structurally excluded from all persistent vault, DB, and log structs.
 *   - UNCONDITIONALLY wiped via rail_secure_zero() before rail_pay_vault_tokenize returns.
 */
typedef struct rail_sad_ephemeral {
    char   pan[24];
    size_t pan_len;
    char   cvv[6];
    size_t cvv_len;
} rail_sad_ephemeral_t;

/* Out-of-scope public token descriptor safe outside the CDE (ZERO raw PAN/CVV!) */
typedef struct rail_pay_token_ref {
    char                vault_token_id[36]; /* Opaque "vtk_<6h>z..." surrogate       */
    uint8_t             par_hash[32];       /* Keyed HMAC-SHA256("RAIL_PAR_V1\0"|PAR)*/
    char                bin6[7];
    char                last4[5];
    rail_card_brand_t   brand;
    rail_card_funding_t funding;
    uint16_t            exp_year;
    uint8_t             exp_month;
    bool                network_token_active;
} rail_pay_token_ref_t;

/* Single-use dynamic scheme network token cryptogram (Visa TAVV / MC DSRP) */
typedef struct rail_pay_cryptogram {
    uint8_t           raw[28];
    uint8_t           raw_len;
    char              eci[4];                /* "07" Visa VTS / "02" MC MDES */
    char              network_dpan_last4[5];
    rail_card_brand_t brand;
    rail_psp_id_t     bound_psp;
    uint64_t          minted_utc_ms;
    uint64_t          expires_utc_ms;
} rail_pay_cryptogram_t;

/* Write-once immutable CDE-only vault record (CVV is NEVER stored!) */
typedef struct rail_pay_vault_record {
    char                vault_token_id[36];
    uint8_t             par_hash[32];
    uint8_t             pan_hmac[32];        /* Keyed dedup index (Req 3.5.1.1)     */
    uint8_t             orig_ntid[32];       /* Scheme Network Transaction ID (MIT) */
    uint8_t             orig_ntid_len;
    uint32_t            kek_version;
    uint8_t             iv[RAIL_COMP_IV_LEN];
    uint8_t             tag[RAIL_COMP_TAG_LEN];
    uint8_t             ciphertext[96];      /* Encrypted FPAN|DPAN|PAR|TRID|EXP    */
    uint16_t            ct_len;
    uint8_t             subject_id[RAIL_COMP_UUID_LEN];
    rail_card_brand_t   brand;
    rail_card_funding_t funding;
    char                bin6[7];
    char                last4[5];
    uint16_t            exp_year;
    uint8_t             exp_month;
    uint64_t            created_utc_ms;
    bool                active;
} rail_pay_vault_record_t;

/* Rolling-window velocity / BIN-attack card-testing defense bucket */
typedef struct rail_pay_velocity_slot {
    uint64_t key_hash;
    uint64_t window_start_ms;
    uint32_t fail_count;
    bool     used;
} rail_pay_velocity_slot_t;

/*
 * Isolated PCI-DSS v4.0.1 CDE Network Token Vault (zero hot-path malloc!).
 * Concurrency: records[] are write-once immutable; record_count + L1 hash indices are
 * published with release/acquire so mint_cryptogram() & lookup_by_par_hash() execute
 * 100% LOCK-FREE, while velocity checks use dedicated vel_mu.
 */
typedef struct rail_pay_vault {
    const rail_comp_kek_ring_t *kek_ring;
    rail_mutex_t                mu;      /* Serializes tokenize writes only */
    rail_mutex_t                vel_mu;  /* Isolated lock for BIN velocity  */
    uint8_t                     cryptogram_key[32];
    _Atomic(uint32_t)           record_count;
    bool                        initialized;
    /* Zero means empty. Occupied slots store a one-based index into records. */
    RAIL_CACHELINE_ALIGN _Atomic(uint16_t) tok_index[RAIL_PAY_VAULT_HASH_SLOTS];
    RAIL_CACHELINE_ALIGN _Atomic(uint16_t) par_index[RAIL_PAY_VAULT_HASH_SLOTS];
    rail_pay_vault_record_t     records[RAIL_PAY_VAULT_CAP];
    rail_pay_velocity_slot_t    velocity[RAIL_PAY_VELOCITY_SLOTS];
} rail_pay_vault_t;

/* ========================================================================= */
/* 3. PUBLIC API DECLARATIONS (PCI-DSS v4.0.1 ISOLATED TOKEN VAULT)          */
/* ========================================================================= */

/**
 * rail_pay_vault_init - Initialize the isolated CDE Network Token Vault under KEK ring.
 *
 * Purpose/WHY: Derives an isolated HKDF cryptogram signing key from the active KEK in
 *   @kek_ring and zero-initializes the lock-free L1 index, vault slab, and isolated velocity lock.
 * Preconditions: @vault and @kek_ring non-NULL; active KEK present in @kek_ring.
 * Invariants: Caller owns @vault lifetime and MUST call rail_pay_vault_destroy() on teardown.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOT_FOUND, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_vault_init(
    rail_pay_vault_t *vault, const rail_comp_kek_ring_t *kek_ring);

/**
 * rail_pay_vault_destroy - Securely wipe CDE vault records, keys, and destroy mutexes.
 *
 * Preconditions: @vault may be NULL (idempotent no-op).
 * Security: Invokes rail_secure_zero() across all ciphertexts and cryptogram_key.
 */
RAIL_DEF void rail_pay_vault_destroy(rail_pay_vault_t *vault);

/**
 * rail_pay_vault_tokenize - Validate & tokenize raw PAN/CVV into Visa VTS / MC MDES + PAR.
 *
 * Purpose/WHY: Eliminates PSP lock-in by storing an AES-256-GCM wrapped FPAN + scheme
 *   network token (DPAN) + 29-char EMV PAR inside the CDE and returning ONLY an opaque
 *   vault_token_id + keyed par_hash ("RAIL_PAR_V1\0") + brand/last4 to non-CDE callers.
 * Preconditions: @vault initialized; @subject_id (16B), @sad_in_out, @out_ref non-NULL;
 *   @par_opt optional (if non-NULL, MUST match ^[0-9A-Z]{29}$).
 * Security/Invariants: Enforces cross-subject isolation (same PAN for different subject_id
 *   NEVER shares Subject A's vault_token_id!); validates Luhn & CVV; CVV is NEVER persisted;
 *   UNCONDITIONALLY wipes @sad_in_out and stack secrets via rail_secure_zero() on EVERY path.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_vault_tokenize(
    rail_pay_vault_t *vault,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_sad_ephemeral_t *sad_in_out,
    uint16_t exp_year,
    uint8_t exp_month,
    rail_card_funding_t funding,
    const char *par_opt,
    uint64_t now_utc_ms,
    rail_pay_token_ref_t *out_ref);

/**
 * rail_pay_vault_mint_cryptogram - Lock-free mint of single-use Visa TAVV / MC DSRP cryptogram.
 *
 * Purpose/WHY: Enables zero-lock-in cross-PSP failover with zero mutex contention on the hot
 *   path. Read the published record in place, verify its AAD and tag, mint a
 *   simulated cryptogram, then wipe the transient DPAN.
 * Preconditions: @vault initialized; @vault_token_id and @out_crypto non-NULL; valid currency.
 * Security: Constant-time rail_ct_equal() on vault_token_id; fails closed with RAIL_ERR_TAMPERED
 *   on AES-GCM authentication mismatch; wipes transient stack plaintext/nonce on EVERY path.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_TAMPERED, RAIL_ERR_INVALID, or CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_vault_mint_cryptogram(
    rail_pay_vault_t *vault,
    const char *vault_token_id,
    rail_psp_id_t target_psp,
    rail_money_t amount_minor,
    rail_currency_t currency,
    uint64_t now_utc_ms,
    rail_pay_cryptogram_t *out_crypto);

/**
 * rail_pay_vault_lookup_by_par_hash - Lock-free lookup resolving keyed par_hash to token ref.
 *
 * Purpose/WHY: Bridges rail_contactless.h's zero-PAN par_hash into CDE EOD MIT capture.
 * Preconditions: @vault initialized; @par_hash (32B) and @out_ref non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_vault_lookup_by_par_hash(
    rail_pay_vault_t *vault,
    const uint8_t par_hash[32],
    rail_pay_token_ref_t *out_ref);

/**
 * rail_pay_vault_check_velocity / rail_pay_vault_record_failure - Isolated BIN-attack guard.
 *
 * Purpose/WHY: Blocks card-testing bursts (>=5 fails in 5m window) under dedicated vel_mu
 *   so attacks NEVER stall legitimate vault tokenization or cryptogram minting.
 * Returns: RAIL_OK if under threshold, RAIL_ERR_RATE_LIMIT when blocked.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_vault_check_velocity(
    rail_pay_vault_t *vault, uint64_t key_hash, uint64_t now_utc_ms);

RAIL_DEF void rail_pay_vault_record_failure(
    rail_pay_vault_t *vault, uint64_t key_hash, uint64_t now_utc_ms);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_PCI_VAULT_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_PCI_VAULT_IMPLEMENTATION
#ifndef RAIL_PCI_VAULT_IMPL_DONE
#define RAIL_PCI_VAULT_IMPL_DONE

#define RAIL_VAULT__PT_LEN 84u /* fpan(20)+dpan(20)+par(29)+trid(12)+exp(3) */

_Static_assert(RAIL_PAY_VAULT_CAP <= UINT16_MAX && RAIL_PAY_VAULT_CAP < RAIL_PAY_VAULT_HASH_SLOTS,
               "Vault indices need a spare slot and a representable one-based record number");
_Static_assert((RAIL_PAY_VAULT_HASH_SLOTS & (RAIL_PAY_VAULT_HASH_SLOTS - 1u)) == 0u,
               "Vault probing requires a power-of-two table");

/* ========================================================================= */
/* A. PRIVATE CDE HELPERS (STATIC rail_vault__* NAMESPACE)                   */
/* ========================================================================= */

static uint64_t rail_vault__sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static bool rail_vault__valid_currency(rail_currency_t ccy)
{
    return ccy == RAIL_CCY_GBP || ccy == RAIL_CCY_EUR;
}

static bool rail_vault__valid_par(const char *par)
{
    if (!par) return false;
    for (size_t i = 0u; i < RAIL_PAY_PAR_LEN; ++i) {
        char c = par[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z');
        if (!ok) return false;
    }
    return par[RAIL_PAY_PAR_LEN] == '\0';
}

static void rail_vault__copy_str(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool rail_vault__all_digits(const char *s, size_t len)
{
    if (!s || len == 0u) return false;
    for (size_t i = 0u; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

static rail_card_brand_t rail_vault__detect_brand(const char *pan, size_t len)
{
    if (!pan || len < 13u) return RAIL_BRAND_UNKNOWN;
    if (pan[0] == '4') return RAIL_BRAND_VISA;
    if (pan[0] == '3' && (pan[1] == '4' || pan[1] == '7')) return RAIL_BRAND_AMEX;
    if (pan[0] == '5' && pan[1] >= '1' && pan[1] <= '5') return RAIL_BRAND_MASTERCARD;
    if (pan[0] == '2' && len >= 4u) {
        unsigned p4 = (unsigned)(pan[0] - '0') * 1000u + (unsigned)(pan[1] - '0') * 100u +
                      (unsigned)(pan[2] - '0') * 10u + (unsigned)(pan[3] - '0');
        if (p4 >= 2221u && p4 <= 2720u) return RAIL_BRAND_MASTERCARD;
    }
    return RAIL_BRAND_VISA;
}

static const uint8_t *rail_vault__find_kek(const rail_comp_kek_ring_t *ring, uint32_t ver)
{
    if (!ring) return NULL;
    for (uint32_t i = 0u; i < ring->count && i < RAIL_COMP_KEK_RING_MAX; ++i) {
        if (ring->entries[i].active && ring->entries[i].kek_version == ver) {
            return ring->entries[i].kek;
        }
    }
    return NULL;
}

static void rail_vault__fill_token_ref(
    const rail_pay_vault_record_t *r, rail_pay_token_ref_t *out_ref)
{
    memset(out_ref, 0, sizeof(*out_ref));
    rail_vault__copy_str(out_ref->vault_token_id, sizeof(out_ref->vault_token_id), r->vault_token_id);
    memcpy(out_ref->par_hash, r->par_hash, 32u);
    rail_vault__copy_str(out_ref->bin6, sizeof(out_ref->bin6), r->bin6);
    rail_vault__copy_str(out_ref->last4, sizeof(out_ref->last4), r->last4);
    out_ref->brand                = r->brand;
    out_ref->funding              = r->funding;
    out_ref->exp_year             = r->exp_year;
    out_ref->exp_month            = r->exp_month;
    out_ref->network_token_active = true;
}

static void rail_vault__build_aad(
    const char *vault_token_id, uint32_t kek_ver, uint8_t brand, uint8_t out_aad[41])
{
    size_t n = strlen(vault_token_id);
    memset(out_aad, 0, 41u);
    if (n > 36u) n = 36u;
    memcpy(out_aad, vault_token_id, n);
    rail_put_be32(out_aad + 36u, kek_ver);
    out_aad[40] = brand;
}

static void rail_vault__index_insert_locked(
    _Atomic(uint16_t) idx_tbl[RAIL_PAY_VAULT_HASH_SLOTS],
    uint64_t hash,
    uint32_t rec_idx)
{
    uint32_t mask = RAIL_PAY_VAULT_HASH_SLOTS - 1u;
    uint32_t slot = (uint32_t)hash & mask;
    for (uint32_t probe = 0u; probe < RAIL_PAY_VAULT_HASH_SLOTS; ++probe) {
        uint32_t pos = (slot + probe) & mask;
        if (atomic_load_explicit(&idx_tbl[pos], memory_order_relaxed) == 0u) {
            atomic_store_explicit(&idx_tbl[pos], (uint16_t)(rec_idx + 1u), memory_order_release);
            return;
        }
    }
}

static const rail_pay_vault_record_t *rail_vault__find_by_tok_lockfree(
    const rail_pay_vault_t *vault, const char *vault_token_id)
{
    size_t   tlen = strlen(vault_token_id);
    uint32_t cnt  = atomic_load_explicit(&vault->record_count, memory_order_acquire);
    uint32_t mask = RAIL_PAY_VAULT_HASH_SLOTS - 1u;
    uint32_t slot;

    if (tlen == 0u || tlen >= 36u || cnt == 0u) return NULL;
    slot = (uint32_t)rail_fnv1a64(vault_token_id, tlen) & mask;
    for (uint32_t probe = 0u; probe < RAIL_PAY_VAULT_HASH_SLOTS; ++probe) {
        uint16_t ent = atomic_load_explicit(&vault->tok_index[(slot + probe) & mask],
                                            memory_order_acquire);
        if (ent == 0u) break;
        {
            uint32_t idx = (uint32_t)(ent - 1u);
            if (idx < cnt) {
                const rail_pay_vault_record_t *r = &vault->records[idx];
                if (r->active && strlen(r->vault_token_id) == tlen &&
                    rail_ct_equal(r->vault_token_id, vault_token_id, tlen)) {
                    return r;
                }
            }
        }
    }
    return NULL;
}

static const rail_pay_vault_record_t *rail_vault__find_by_par_lockfree(
    const rail_pay_vault_t *vault, const uint8_t par_hash[32])
{
    uint32_t cnt  = atomic_load_explicit(&vault->record_count, memory_order_acquire);
    uint32_t mask = RAIL_PAY_VAULT_HASH_SLOTS - 1u;
    uint32_t slot;

    if (cnt == 0u) return NULL;
    slot = (uint32_t)rail_get_be64(par_hash) & mask;
    for (uint32_t probe = 0u; probe < RAIL_PAY_VAULT_HASH_SLOTS; ++probe) {
        uint16_t ent = atomic_load_explicit(&vault->par_index[(slot + probe) & mask],
                                            memory_order_acquire);
        if (ent == 0u) break;
        {
            uint32_t idx = (uint32_t)(ent - 1u);
            if (idx < cnt) {
                const rail_pay_vault_record_t *r = &vault->records[idx];
                if (r->active && rail_ct_equal(r->par_hash, par_hash, 32u)) {
                    return r;
                }
            }
        }
    }
    return NULL;
}

/* ========================================================================= */
/* B. ISOLATED PCI-DSS v4.0.1 TOKEN VAULT IMPLEMENTATION                     */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_pay_vault_init(
    rail_pay_vault_t *vault, const rail_comp_kek_ring_t *kek_ring)
{
    const uint8_t *active_kek;
    static const uint8_t salt[] = "RAIL_CDE_VAULT_SALT_V1";
    static const uint8_t info[] = "RAIL_CDE_TAVV_DSRP_CRYPTOGRAM_V1";
    rail_err_t err;

    if (!vault || !kek_ring || kek_ring->count == 0u) return RAIL_ERR_INVALID;
    active_kek = rail_vault__find_kek(kek_ring, kek_ring->active_version);
    if (!active_kek) return RAIL_ERR_NOT_FOUND;

    memset(vault, 0, sizeof(*vault));
    err = rail_mutex_init(&vault->mu);
    if (err != RAIL_OK) return err;
    err = rail_mutex_init(&vault->vel_mu);
    if (err != RAIL_OK) {
        rail_mutex_destroy(&vault->mu);
        return err;
    }

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, active_kek, RAIL_COMP_KEY_LEN,
                           info, sizeof(info) - 1u, vault->cryptogram_key, 32u);
    if (err != RAIL_OK) {
        rail_mutex_destroy(&vault->vel_mu);
        rail_mutex_destroy(&vault->mu);
        rail_secure_zero(vault, sizeof(*vault));
        return err;
    }

    atomic_init(&vault->record_count, 0u);
    for (size_t i = 0u; i < RAIL_PAY_VAULT_HASH_SLOTS; ++i) {
        atomic_init(&vault->tok_index[i], 0u);
        atomic_init(&vault->par_index[i], 0u);
    }
    vault->kek_ring    = kek_ring;
    vault->initialized = true;
    return RAIL_OK;
}

RAIL_DEF void rail_pay_vault_destroy(rail_pay_vault_t *vault)
{
    if (!vault) return;
    if (vault->initialized) {
        rail_mutex_destroy(&vault->vel_mu);
        rail_mutex_destroy(&vault->mu);
    }
    rail_secure_zero(vault, sizeof(*vault));
}

RAIL_DEF rail_err_t rail_pay_vault_tokenize(
    rail_pay_vault_t *vault,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_sad_ephemeral_t *sad_in_out,
    uint16_t exp_year,
    uint8_t exp_month,
    rail_card_funding_t funding,
    const char *par_opt,
    uint64_t now_utc_ms,
    rail_pay_token_ref_t *out_ref)
{
    rail_err_t        err = RAIL_OK;
    rail_card_brand_t brand;
    uint8_t           pan_hmac[32];
    uint8_t           par_hash[32];
    char              par_buf[RAIL_PAY_PAR_LEN + 1u];
    uint8_t           pt[RAIL_VAULT__PT_LEN];
    uint8_t           aad[41];
    uint8_t           tok_rnd[12];
    char              hex24[25];
    uint8_t           dpan_mac[32];
    const uint8_t    *active_kek;
    char              tok_id[36];
    char              bin6[7];
    char              last4[5];
    uint32_t          cnt;

    memset(pt, 0, sizeof(pt));
    memset(aad, 0, sizeof(aad));
    memset(tok_rnd, 0, sizeof(tok_rnd));
    memset(hex24, 0, sizeof(hex24));
    memset(dpan_mac, 0, sizeof(dpan_mac));
    memset(pan_hmac, 0, sizeof(pan_hmac));
    memset(par_buf, 0, sizeof(par_buf));

    if (!sad_in_out) return RAIL_ERR_INVALID;
    if (!vault || !vault->initialized || !subject_id || !out_ref) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }
    if ((unsigned)funding > RAIL_FUNDING_CORPORATE ||
        exp_month < 1u || exp_month > 12u || exp_year < 2025u || exp_year > 2099u) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }
    if (par_opt && !rail_vault__valid_par(par_opt)) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }
    if (sad_in_out->pan_len < 13u || sad_in_out->pan_len > 19u ||
        !rail_luhn_check(sad_in_out->pan, sad_in_out->pan_len)) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }
    if (sad_in_out->cvv_len < 3u || sad_in_out->cvv_len > 4u ||
        !rail_vault__all_digits(sad_in_out->cvv, sad_in_out->cvv_len)) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }

    brand = rail_vault__detect_brand(sad_in_out->pan, sad_in_out->pan_len);
    memcpy(bin6, sad_in_out->pan, 6u);
    bin6[6] = '\0';
    memcpy(last4, sad_in_out->pan + (sad_in_out->pan_len - 4u), 4u);
    last4[4] = '\0';

    err = rail_comp_pan_hmac(vault->kek_ring->par_hmac_key,
                             sad_in_out->pan, sad_in_out->pan_len, pan_hmac);
    if (err != RAIL_OK) goto cleanup;

    if (par_opt) {
        memcpy(par_buf, par_opt, RAIL_PAY_PAR_LEN);
        par_buf[RAIL_PAY_PAR_LEN] = '\0';
    } else {
        static const char alnum[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        par_buf[0] = (brand == RAIL_BRAND_VISA) ? 'V' :
                     (brand == RAIL_BRAND_MASTERCARD) ? '5' : 'A';
        for (size_t i = 1u; i < RAIL_PAY_PAR_LEN; ++i) {
            par_buf[i] = alnum[pan_hmac[i % 32u] % (sizeof(alnum) - 1u)];
        }
        par_buf[RAIL_PAY_PAR_LEN] = '\0';
    }

    err = rail_comp_par_hmac(vault->kek_ring->par_hmac_key, par_buf, RAIL_PAY_PAR_LEN, par_hash);
    if (err != RAIL_OK) goto cleanup;

    /* Prepare encrypted CDE payload before taking write lock */
    active_kek = rail_vault__find_kek(vault->kek_ring, vault->kek_ring->active_version);
    if (!active_kek) { err = RAIL_ERR_NOT_FOUND; goto cleanup; }

    err = rail_csprng(tok_rnd, sizeof(tok_rnd));
    if (err != RAIL_OK) goto cleanup;
    (void)rail_hex_encode(tok_rnd, sizeof(tok_rnd), hex24, sizeof(hex24));
    /* 'z' separators guarantee <=6 consecutive digits -> 0% Luhn PAN false-positive! */
    (void)snprintf(tok_id, sizeof(tok_id), "vtk_%.6sz%.6sz%.6sz%.6s",
                   hex24, hex24 + 6, hex24 + 12, hex24 + 18);

    memcpy(pt, sad_in_out->pan, sad_in_out->pan_len);
    err = rail_hmac_sha256(vault->cryptogram_key, 32u, pan_hmac, 32u, dpan_mac);
    if (err != RAIL_OK) goto cleanup;
    pt[20] = (uint8_t)((brand == RAIL_BRAND_VISA) ? '4' : '5');
    pt[21] = (uint8_t)((brand == RAIL_BRAND_VISA) ? '9' : '2');
    for (size_t i = 2u; i < 16u; ++i) {
        pt[20u + i] = (uint8_t)('0' + (dpan_mac[i] % 10u));
    }
    memcpy(pt + 40u, par_buf, RAIL_PAY_PAR_LEN);
    memcpy(pt + 69u, (brand == RAIL_BRAND_VISA) ? "400100750011" : "501234567890", 12u);
    rail_put_be16(pt + 81u, exp_year);
    pt[83] = exp_month;

    rail_mutex_lock(&vault->mu);
    cnt = atomic_load_explicit(&vault->record_count, memory_order_relaxed);

    /*
     * Cross-subject isolation: deduplicate ONLY when BOTH pan_hmac AND subject_id match!
     * Prevents Subject B from harvesting Subject A's vault_token_id.
     */
    for (uint32_t i = 0u; i < cnt; ++i) {
        const rail_pay_vault_record_t *r = &vault->records[i];
        if (r->active &&
            rail_ct_equal(r->pan_hmac, pan_hmac, 32u) &&
            rail_ct_equal(r->subject_id, subject_id, RAIL_COMP_UUID_LEN)) {
            rail_vault__fill_token_ref(r, out_ref);
            err = RAIL_OK;
            goto err_unlock;
        }
    }

    if (cnt >= RAIL_PAY_VAULT_CAP) {
        err = RAIL_ERR_NOMEM;
        goto err_unlock;
    }

    {
        rail_pay_vault_record_t *rec = &vault->records[cnt];
        memset(rec, 0, sizeof(*rec));
        rail_vault__copy_str(rec->vault_token_id, sizeof(rec->vault_token_id), tok_id);
        memcpy(rec->par_hash, par_hash, 32u);
        memcpy(rec->pan_hmac, pan_hmac, 32u);
        memcpy(rec->subject_id, subject_id, RAIL_COMP_UUID_LEN);
        rec->kek_version    = vault->kek_ring->active_version;
        rec->brand          = brand;
        rec->funding        = funding;
        rail_vault__copy_str(rec->bin6, sizeof(rec->bin6), bin6);
        rail_vault__copy_str(rec->last4, sizeof(rec->last4), last4);
        rec->exp_year       = exp_year;
        rec->exp_month      = exp_month;
        rec->created_utc_ms = now_utc_ms;
        rec->ct_len         = RAIL_VAULT__PT_LEN;

        err = rail_csprng(rec->iv, RAIL_COMP_IV_LEN);
        if (err != RAIL_OK) { rail_secure_zero(rec, sizeof(*rec)); goto err_unlock; }

        rail_vault__build_aad(rec->vault_token_id, rec->kek_version, (uint8_t)brand, aad);
        err = rail_aes256_gcm_encrypt(active_kek, rec->iv, aad, sizeof(aad),
                                      pt, RAIL_VAULT__PT_LEN, rec->ciphertext, rec->tag);
        if (err != RAIL_OK) { rail_secure_zero(rec, sizeof(*rec)); goto err_unlock; }

        rec->active = true;
        /* Publish L1 hash indices BEFORE releasing record_count for lock-free readers */
        rail_vault__index_insert_locked(vault->tok_index,
                                        rail_fnv1a64(rec->vault_token_id, strlen(rec->vault_token_id)),
                                        cnt);
        rail_vault__index_insert_locked(vault->par_index, rail_get_be64(rec->par_hash), cnt);
        atomic_store_explicit(&vault->record_count, cnt + 1u, memory_order_release);
        rail_vault__fill_token_ref(rec, out_ref);
    }

err_unlock:
    rail_mutex_unlock(&vault->mu);
cleanup:
    /* MANDATORY PCI-DSS v4.0.1 Req 3.3.1/3.3.2: wipe ALL sensitive stack material! */
    rail_secure_zero(sad_in_out, sizeof(*sad_in_out));
    rail_secure_zero(pt, sizeof(pt));
    rail_secure_zero(aad, sizeof(aad));
    rail_secure_zero(tok_rnd, sizeof(tok_rnd));
    rail_secure_zero(hex24, sizeof(hex24));
    rail_secure_zero(par_buf, sizeof(par_buf));
    rail_secure_zero(dpan_mac, sizeof(dpan_mac));
    rail_secure_zero(pan_hmac, sizeof(pan_hmac));
    rail_secure_zero(par_hash, sizeof(par_hash));
    rail_secure_zero(tok_id, sizeof(tok_id));
    rail_secure_zero(bin6, sizeof(bin6));
    rail_secure_zero(last4, sizeof(last4));
    return err;
}

RAIL_DEF rail_err_t rail_pay_vault_mint_cryptogram(
    rail_pay_vault_t *vault,
    const char *vault_token_id,
    rail_psp_id_t target_psp,
    rail_money_t amount_minor,
    rail_currency_t currency,
    uint64_t now_utc_ms,
    rail_pay_cryptogram_t *out_crypto)
{
    const rail_pay_vault_record_t *found;
    const uint8_t                 *kek;
    uint8_t                        pt[RAIL_VAULT__PT_LEN];
    uint8_t                        aad[41];
    uint8_t                        nonce[8];
    uint8_t                        msg[64];
    uint8_t                        mac[32];
    rail_err_t                     err;

    if (!vault || !vault->initialized || !vault_token_id || !out_crypto ||
        amount_minor < 0 || !rail_vault__valid_currency(currency) ||
        (unsigned)target_psp >= RAIL_PSP_COUNT) {
        return RAIL_ERR_INVALID;
    }

    memset(out_crypto, 0, sizeof(*out_crypto));
    memset(pt, 0, sizeof(pt));
    memset(nonce, 0, sizeof(nonce));

    /* 100% LOCK-FREE lookup & AES-256-GCM decrypt + TAVV/DSRP minting! */
    found = rail_vault__find_by_tok_lockfree(vault, vault_token_id);
    if (!found) return RAIL_ERR_NOT_FOUND;

    kek = rail_vault__find_kek(vault->kek_ring, found->kek_version);
    if (!kek) return RAIL_ERR_NOT_FOUND;

    rail_vault__build_aad(found->vault_token_id, found->kek_version, (uint8_t)found->brand, aad);
    err = rail_aes256_gcm_decrypt(kek, found->iv, aad, sizeof(aad),
                                  found->ciphertext, found->ct_len, found->tag, pt);
    if (err != RAIL_OK) {
        err = RAIL_ERR_TAMPERED;
        goto wipe;
    }

    err = rail_csprng(nonce, sizeof(nonce));
    if (err != RAIL_OK) goto wipe;

    memcpy(msg, pt + 20u, 20u); /* Scheme Network Token DPAN */
    rail_put_be64(msg + 20u, (uint64_t)amount_minor);
    rail_put_be32(msg + 28u, (uint32_t)currency);
    rail_put_be32(msg + 32u, (uint32_t)target_psp);
    rail_put_be64(msg + 36u, now_utc_ms);
    memcpy(msg + 44u, nonce, 8u);

    err = rail_hmac_sha256(vault->cryptogram_key, 32u, msg, 52u, mac);
    if (err == RAIL_OK) {
        memcpy(out_crypto->raw, mac, 20u);
        out_crypto->raw_len = 20u;
        rail_vault__copy_str(out_crypto->eci, sizeof(out_crypto->eci),
                             (found->brand == RAIL_BRAND_MASTERCARD) ? "02" : "07");
        memcpy(out_crypto->network_dpan_last4, pt + 32u, 4u);
        out_crypto->network_dpan_last4[4] = '\0';
        out_crypto->brand          = found->brand;
        out_crypto->bound_psp      = target_psp;
        out_crypto->minted_utc_ms  = now_utc_ms;
        out_crypto->expires_utc_ms = rail_vault__sat_add_u64(now_utc_ms, RAIL_PAY_CRYPTOGRAM_TTL_MS);
    }

wipe:
    rail_secure_zero(pt, sizeof(pt));
    rail_secure_zero(aad, sizeof(aad));
    rail_secure_zero(nonce, sizeof(nonce));
    rail_secure_zero(msg, sizeof(msg));
    rail_secure_zero(mac, sizeof(mac));
    return err;
}

RAIL_DEF rail_err_t rail_pay_vault_lookup_by_par_hash(
    rail_pay_vault_t *vault,
    const uint8_t par_hash[32],
    rail_pay_token_ref_t *out_ref)
{
    const rail_pay_vault_record_t *r;
    if (!vault || !vault->initialized || !par_hash || !out_ref) return RAIL_ERR_INVALID;
    r = rail_vault__find_by_par_lockfree(vault, par_hash);
    if (!r) return RAIL_ERR_NOT_FOUND;
    rail_vault__fill_token_ref(r, out_ref);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_vault_check_velocity(
    rail_pay_vault_t *vault, uint64_t key_hash, uint64_t now_utc_ms)
{
    rail_err_t err = RAIL_OK;
    if (!vault || !vault->initialized) return RAIL_ERR_INVALID;
    if (key_hash == 0u) return RAIL_OK;

    rail_mutex_lock(&vault->vel_mu);
    for (size_t i = 0u; i < RAIL_PAY_VELOCITY_SLOTS; ++i) {
        rail_pay_velocity_slot_t *s = &vault->velocity[i];
        if (s->used && s->key_hash == key_hash) {
            if (now_utc_ms >= s->window_start_ms &&
                (now_utc_ms - s->window_start_ms) <= RAIL_PAY_VELOCITY_WINDOW_MS) {
                if (s->fail_count >= RAIL_PAY_VELOCITY_MAX_FAILS) err = RAIL_ERR_RATE_LIMIT;
            } else {
                s->fail_count      = 0u;
                s->window_start_ms = now_utc_ms;
            }
            break;
        }
    }
    rail_mutex_unlock(&vault->vel_mu);
    return err;
}

RAIL_DEF void rail_pay_vault_record_failure(
    rail_pay_vault_t *vault, uint64_t key_hash, uint64_t now_utc_ms)
{
    size_t target = RAIL_PAY_VELOCITY_SLOTS;
    if (!vault || !vault->initialized || key_hash == 0u) return;

    rail_mutex_lock(&vault->vel_mu);
    for (size_t i = 0u; i < RAIL_PAY_VELOCITY_SLOTS; ++i) {
        rail_pay_velocity_slot_t *s = &vault->velocity[i];
        if (s->used && s->key_hash == key_hash) { target = i; break; }
        if (!s->used && target == RAIL_PAY_VELOCITY_SLOTS) target = i;
    }
    if (target == RAIL_PAY_VELOCITY_SLOTS) {
        target = (size_t)(key_hash % RAIL_PAY_VELOCITY_SLOTS);
        vault->velocity[target].used = false;
    }
    {
        rail_pay_velocity_slot_t *s = &vault->velocity[target];
        if (!s->used || now_utc_ms < s->window_start_ms ||
            (now_utc_ms - s->window_start_ms) > RAIL_PAY_VELOCITY_WINDOW_MS) {
            s->used            = true;
            s->key_hash        = key_hash;
            s->window_start_ms = now_utc_ms;
            s->fail_count      = 1u;
        } else if (s->fail_count < UINT32_MAX) {
            s->fail_count++;
        }
    }
    rail_mutex_unlock(&vault->vel_mu);
}

#undef RAIL_VAULT__PT_LEN

#endif /* RAIL_PCI_VAULT_IMPL_DONE */
#endif /* RAIL_PCI_VAULT_IMPLEMENTATION */
