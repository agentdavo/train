/*
 * rail_compliance.h - Level 2 Pure ISO C11 STB Single-Header Compliance Engine
 *
 * Covers:
 *   1. EU GDPR (2016/679), UK GDPR + DPA 2018 & UK Data (Use and Access) Act 2025
 *      - Lawful-basis & Art. 9 special-category write guards
 *      - DUAA 2025 Art. 22B/22C automated-decision safeguards & s.164A complaints
 *      - 3-tier Crypto-Shredding envelope (rotating KEK -> AES-256-GCM wrapped DEK
 *        -> AAD-bound PII blobs + HMAC-signed PITR backup-resurrection tombstones)
 *      - Fixed-day retention schedules (UK 6y, NL 7y, DE 8y/10y, FR 10y)
 *      - Art. 9 zero-retention Disabled Persons Railcard proof (mlock + secure_zero)
 *   2. Helpers for selected PCI-DSS v4.0.1 controls
 *      - Luhn-aware PAN & CVV/CVC log redactor
 *      - Req 3.5.1.1 keyed HMAC-SHA256 PAR/PAN hashing ("RAIL_PAR_V1\0")
 *      - Req 10.2/10.4.1.1 append-only SHA-256 hash-chained + HMAC-signed audit log
 *      - Req 6.4.3/11.6.1/12.3.3 security headers & live crypto cipher inventory
 *   3. Rail Passenger Rights (Zero-Float Integer Pence/Cents)
 *      - UK NRCoT Delay Repay 15 / 30 / 60, Season/Flexi pro-rata, 28d window,
 *        no-fault liability, and 0p-fee abandoned-journey full refund
 *      - Regulation (EU) 2021/782 (60m=25%, 120m=50%, <=EUR 4 cap, 1-month cash
 *        payout SLA, Art. 19(10) force majeure excluding rail strikes, Art. 18(3)
 *        100-min self-rerouting, Art. 24 24h PRM assistance)
 *   4. Hardened Zero-PII Operator & Railway Owner Portal Auth + k-Anonymity Firewall
 *      - PBKDF2-HMAC-SHA256 (>=12-char password, constant-work dummy KDF against
 *        user enumeration), RFC 6238 TOTP MFA + single-step replay guard, 5-fail
 *        30-min lockout, signed isolated session tokens (15m idle / 8h abs + JTI
 *        revocation), CSRF tokens, strict tenant isolation (TOC / RAILWAY_OWNER /
 *        CLEARING_ADMIN), compile-time zero-PII rail_operator_txn_view_t, and
 *        k-anonymity small-cell suppression (k>=10 general, k>=25 Art. 9 Disabled)
 *   5. NIS2 / UK Cyber Security & Resilience Bill / EU CRA (2024/2847)
 *      - Multi-clock incident tracker (24h early warning, 72h GDPR/NIS2, 30d final)
 *      - CycloneDX-lite SBOM JSON & RFC 9116 security.txt emitters
 *   6. Zero-Overhead Per-Thread Cycle+ns Telemetry & Anti-Timing-Oracle Guardrail
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_compliance.h"
 *   In EXACTLY ONE .c file:   #define RAIL_COMPLIANCE_IMPLEMENTATION
 *                             #include "rail_compliance.h"
 *
 * DAG: depends ONLY on "rail_core.h" (zero <windows.h>, zero external includes).
 */

#ifndef RAIL_COMPLIANCE_H
#define RAIL_COMPLIANCE_H

#include "rail_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, STATUTORY DEADLINES & STATIC INVARIANTS                     */
/* ========================================================================= */

#define RAIL_COMP_KEY_LEN              32u
#define RAIL_COMP_IV_LEN               12u
#define RAIL_COMP_TAG_LEN              16u
#define RAIL_COMP_UUID_LEN             16u
#define RAIL_COMP_KEK_RING_MAX         4u
#define RAIL_COMP_PII_MAX_LEN          512u
#define RAIL_COMP_REVOCATION_CAP       256u

#define RAIL_COMP_SEC_PER_DAY          UINT64_C(86400)
#define RAIL_COMP_MS_PER_SEC           UINT64_C(1000)
#define RAIL_COMP_MS_PER_HOUR          (UINT64_C(3600) * RAIL_COMP_MS_PER_SEC)
#define RAIL_COMP_MS_PER_DAY           (RAIL_COMP_SEC_PER_DAY * RAIL_COMP_MS_PER_SEC)

#define RAIL_COMP_EU_MIN_THRESH_CAP    400   /* Reg (EU) 2021/782 Art. 19(8): EUR 4.00 */
#define RAIL_COMP_UK_DR_WINDOW_MS      (UINT64_C(28) * RAIL_COMP_MS_PER_DAY)
#define RAIL_COMP_EU_PAYOUT_SLA_MS     (UINT64_C(30) * RAIL_COMP_MS_PER_DAY)
#define RAIL_COMP_UK_PAYOUT_SLA_MS     (UINT64_C(14) * RAIL_COMP_MS_PER_DAY)
#define RAIL_COMP_DSAR_BASE_MS         (UINT64_C(30) * RAIL_COMP_MS_PER_DAY)
#define RAIL_COMP_DUAA_COMPLAINT_MS    (UINT64_C(30) * RAIL_COMP_MS_PER_DAY)
#define RAIL_COMP_INC_EARLY_24H_MS     (UINT64_C(24) * RAIL_COMP_MS_PER_HOUR)
#define RAIL_COMP_INC_FULL_72H_MS      (UINT64_C(72) * RAIL_COMP_MS_PER_HOUR)
#define RAIL_COMP_INC_FINAL_30D_MS     (UINT64_C(30) * RAIL_COMP_MS_PER_DAY)
#define RAIL_COMP_EU_PRM_NOTICE_MS     (UINT64_C(24) * RAIL_COMP_MS_PER_HOUR)
#define RAIL_COMP_UK_PRM_NOTICE_MS     (UINT64_C(2)  * RAIL_COMP_MS_PER_HOUR)

#define RAIL_OP_MIN_PASSWORD_LEN       12u   /* PCI-DSS v4.0.1 Req 8.3.6 */
#define RAIL_OP_DEFAULT_PBKDF2_ITERS   100000u
#define RAIL_OP_MAX_FAILED_ATTEMPTS    5u    /* PCI-DSS v4.0.1 Req 8.3.4 (<=10) */
#define RAIL_OP_LOCKOUT_MS             (UINT64_C(30) * UINT64_C(60) * RAIL_COMP_MS_PER_SEC)
#define RAIL_OP_SESSION_IDLE_MS        (UINT64_C(15) * UINT64_C(60) * RAIL_COMP_MS_PER_SEC)
#define RAIL_OP_SESSION_ABS_MS         (UINT64_C(8)  * RAIL_COMP_MS_PER_HOUR)
#define RAIL_GOV_SESSION_IDLE_MS       (UINT64_C(15) * UINT64_C(60) * RAIL_COMP_MS_PER_SEC)
#define RAIL_GOV_SESSION_ABS_MS        (UINT64_C(2)  * RAIL_COMP_MS_PER_HOUR)
#define RAIL_GOV_3FA_CHALLENGE_TTL_MS   UINT64_C(60000)
#define RAIL_GOV_3FA_REPLAY_CAP         128u
#define RAIL_COMP_PRM_POST_ARRIVAL_MS   (UINT64_C(3600) * RAIL_COMP_MS_PER_SEC)
#define RAIL_COMP_PRM_ASSIST_WIRE_BYTES 124u
#define RAIL_OP_K_ANON_GENERAL         10
#define RAIL_OP_K_ANON_ART9_DISABLED   25
#define RAIL_OP_COUNT_SUPPRESSED       (-1LL)

/* ========================================================================= */
/* 2. GDPR / UK GDPR / DUAA 2025 TYPES, LAWFUL BASES & RETENTION             */
/* ========================================================================= */

typedef enum rail_jurisdiction {
    RAIL_JURIS_UK = 1, /* UK GDPR + DPA 2018 + DUAA 2025 + HMRC 6y + NRCoT */
    RAIL_JURIS_NL = 2, /* EU GDPR + 7y tax + Reg (EU) 2021/782             */
    RAIL_JURIS_DE = 3, /* EU GDPR + AO s147 (8y vouchers / 10y books BEG4) */
    RAIL_JURIS_FR = 4, /* EU GDPR + Code de commerce 10y + 2021/782        */
    RAIL_JURIS_EU = 5  /* EU default (7y financial) + Reg (EU) 2021/782    */
} rail_jurisdiction_t;

enum rail_lawful_basis {
    RAIL_BASIS_NONE             = 0u,
    RAIL_BASIS_CONTRACT         = (1u << 0), /* Art. 6(1)(b) Tickets / PAYG      */
    RAIL_BASIS_LEGAL_OBLIG      = (1u << 1), /* Art. 6(1)(c) 6-10y Tax / NIS2    */
    RAIL_BASIS_CONSENT          = (1u << 2), /* Art. 6(1)(a) Marketing           */
    RAIL_BASIS_LEGIT_INTEREST   = (1u << 3), /* Art. 6(1)(f) Fraud / Security    */
    RAIL_BASIS_DUAA_RECOG_LI    = (1u << 4), /* UK DUAA 2025 Recognised LI       */
    RAIL_BASIS_ART9_EXPLICIT    = (1u << 5), /* Art. 9(2)(a) Explicit Consent    */
    RAIL_BASIS_ART9_SUB_PUB_INT = (1u << 6)  /* Art. 9(2)(g) DPA Sch.1 + APD     */
};

typedef enum rail_data_category {
    RAIL_CAT_ACCOUNT_PII       = 1,
    RAIL_CAT_FINANCIAL_LEDGER  = 2, /* Invoices/vouchers: UK 6y, NL 7y, DE 8y, FR 10y */
    RAIL_CAT_FINANCIAL_BOOKS   = 3, /* General ledger:    UK 6y, NL 7y, DE 10y, FR 10y */
    RAIL_CAT_RAILCARD_STANDARD = 4, /* Proof only: expiry + 90d                       */
    RAIL_CAT_RAILCARD_DISABLED = 5, /* Art. 9 Special Category: proof only, 0 raw doc */
    RAIL_CAT_PRM_ASSISTANCE    = 6, /* Art. 9 Special Category: purge 30d post-travel */
    RAIL_CAT_CONTACTLESS_TAP   = 7, /* 13-month chargeback/PSD2 dispute window        */
    RAIL_CAT_MARKETING         = 8, /* Until withdrawn or 24m inactivity              */
    RAIL_CAT_SECURITY_AUDIT    = 9  /* PCI-DSS Req 10.5.1 (12m online)                */
} rail_data_category_t;

enum rail_subject_flags {
    RAIL_SUBJ_FLAG_NONE             = 0u,
    RAIL_SUBJ_FLAG_RESTRICTED_ART18 = (1u << 0), /* Art. 18 processing hold   */
    RAIL_SUBJ_FLAG_OBJECT_MARKETING = (1u << 1), /* Art. 21(2) hard opt-out   */
    RAIL_SUBJ_FLAG_OBJECT_PROFILING = (1u << 2), /* Art. 21(1) LI objection   */
    RAIL_SUBJ_FLAG_ADM_HUMAN_ONLY   = (1u << 3), /* DUAA Art. 22C / EU Art.22 */
    RAIL_SUBJ_FLAG_SHREDDED         = (1u << 4)  /* Art. 17 DEK destroyed     */
};

/* DUAA 2025 Art. 22A-22D / EU GDPR Art. 22 Automated Decision-Making Guard */
typedef struct rail_comp_adm_req {
    rail_jurisdiction_t jurisdiction;
    uint32_t            basis_mask;
    uint32_t            subject_flags;
    bool                uses_special_category;
    bool                art9_explicit_consent;
    bool                decision_is_adverse;
} rail_comp_adm_req_t;

typedef struct rail_comp_adm_res {
    bool        allowed;
    bool        human_review_required;
    const char *rule_ref;
} rail_comp_adm_res_t;

/**
 * rail_comp_validate_lawful_basis - Enforce GDPR Art. 6 & Art. 9 write guards.
 *
 * Purpose/WHY: Fail-closed gate ensuring no passenger record is written without
 *   an appropriate statutory basis or in violation of Art. 17/18/21 flags.
 * Preconditions: @cat is a valid rail_data_category_t; @basis_mask and
 *   @subject_flags are caller bitmasks (pure function, zero allocation).
 * Invariants: Shredded subjects reject PII writes while permitting statutory
 *   accounting ledgers; Disabled Railcard & PRM require Art. 9 basis; Art. 21
 *   marketing objection overrides consent.
 * Returns: RAIL_OK, RAIL_ERR_SHREDDED, RAIL_ERR_DENIED, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_validate_lawful_basis(
    rail_data_category_t cat, uint32_t basis_mask, uint32_t subject_flags);

/**
 * rail_comp_adm_check - Evaluate UK DUAA 2025 Art. 22A-22D / EU Art. 22 ADM gate.
 *
 * Purpose/WHY: Prevents unlawful solely automated decisions (e.g., Delay Repay
 *   rejections, hotlist blocks) and enforces Art. 22B special-category blocks.
 * Preconditions: @req and @out are non-NULL caller-owned pointers.
 * Invariants: Special-category data without explicit Art. 9 consent is ALWAYS
 *   blocked; adverse automated outcomes set human_review_required = true.
 * Returns: RAIL_OK when permitted, RAIL_ERR_DENIED when blocked, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_adm_check(
    const rail_comp_adm_req_t *req, rail_comp_adm_res_t *out);

/**
 * rail_comp_retention_secs - Statutory retention duration in seconds by country.
 *
 * Purpose/WHY: Encodes HMRC (6y), NL (7y), DE BEG IV (8y vouchers / 10y books),
 *   FR (10y), and operational purge schedules (30d PRM, 90d Railcard, 13m PAYG).
 * Preconditions: Pure function with zero state or heap allocation.
 * Returns: Configured duration in seconds. Calendar boundaries are not evaluated here.
 */
RAIL_DEF uint64_t rail_comp_retention_secs(rail_jurisdiction_t juris, rail_data_category_t cat);

/**
 * rail_comp_is_retention_expired - Test whether a record passed statutory expiry.
 *
 * Purpose/WHY: Drives deterministic GDPR Art. 5(1)(e) retention auto-purge sweeps.
 * Preconditions: @ref_utc_ms and @now_utc_ms are UTC epoch milliseconds.
 * Invariants: Clock skew (@now_utc_ms < @ref_utc_ms) fails safe (returns false).
 * Returns: true if elapsed age >= statutory retention window, else false.
 */
RAIL_DEF bool rail_comp_is_retention_expired(uint64_t ref_utc_ms,
                                             rail_jurisdiction_t juris,
                                             rail_data_category_t cat,
                                             uint64_t now_utc_ms);

/**
 * rail_comp_dsar_deadline_ms - Compute UK GDPR Art. 12A / EU Art. 12 DSAR deadline.
 *
 * Purpose/WHY: Applies 30-day statutory clock plus Art. 12A clarification pause.
 * Returns: Deadline timestamp in UTC milliseconds.
 */
RAIL_DEF uint64_t rail_comp_dsar_deadline_ms(uint64_t requested_utc_ms, uint64_t paused_ms);

/**
 * rail_comp_duaa_complaint_ack_ms - Compute DPA 2018 s.164A complaint ack deadline.
 *
 * Purpose/WHY: UK DUAA 2025 (eff. 19 Jun 2026) mandates 30-day acknowledgement.
 * Returns: Acknowledgement deadline in UTC milliseconds.
 */
RAIL_DEF uint64_t rail_comp_duaa_complaint_ack_ms(uint64_t created_utc_ms);

/* ========================================================================= */
/* 3. 3-TIER CRYPTO-SHREDDING ENVELOPE (KEK -> DEK -> PII + TOMBSTONES)      */
/* ========================================================================= */

typedef enum rail_comp_dek_status {
    RAIL_DEK_ACTIVE   = 1,
    RAIL_DEK_SHREDDED = 2
} rail_comp_dek_status_t;

typedef struct rail_comp_kek_entry {
    uint32_t kek_version;
    uint8_t  kek[RAIL_COMP_KEY_LEN];
    uint64_t created_utc_ms;
    uint64_t rotate_after_utc_ms;
    bool     active;
} rail_comp_kek_entry_t;

/* Key ring holding rotating KEKs + domain-separated operational HMAC keys */
typedef struct rail_comp_kek_ring {
    rail_comp_kek_entry_t entries[RAIL_COMP_KEK_RING_MAX];
    uint32_t              count;
    uint32_t              active_version;
    uint8_t               tombstone_key[RAIL_COMP_KEY_LEN];
    uint8_t               par_hmac_key[RAIL_COMP_KEY_LEN];
    uint8_t               audit_hmac_key[RAIL_COMP_KEY_LEN];
    uint8_t               op_session_key[RAIL_COMP_KEY_LEN];
    uint8_t               op_view_key[RAIL_COMP_KEY_LEN];
    bool                  locked_in_ram;
} rail_comp_kek_ring_t;

/* Isolated subject_keys vault row (zeroed in-place on Art. 17 erasure) */
typedef struct rail_comp_wrapped_dek {
    uint8_t  subject_id[RAIL_COMP_UUID_LEN];
    uint32_t kek_version;
    uint32_t dek_gen;
    uint8_t  wrap_iv[RAIL_COMP_IV_LEN];
    uint8_t  wrapped_dek[RAIL_COMP_KEY_LEN];
    uint8_t  wrap_tag[RAIL_COMP_TAG_LEN];
    uint8_t  status;       /* rail_comp_dek_status_t (offset 84, zero padding!) */
    uint8_t  jurisdiction; /* rail_jurisdiction_t                               */
    uint16_t reserved;
    uint64_t created_utc_ms;
    uint64_t shredded_utc_ms;
} rail_comp_wrapped_dek_t;

RAIL_STATIC_ASSERT(sizeof(rail_comp_wrapped_dek_t) == 104u,
                   "rail_comp_wrapped_dek_t must be 104 bytes");

/* AES-256-GCM encrypted PII field bound to (subject_id | field_id | dek_gen) */
typedef struct rail_comp_pii_blob {
    uint8_t  subject_id[RAIL_COMP_UUID_LEN];
    uint32_t dek_gen;
    uint16_t field_id;
    uint16_t ct_len;
    uint8_t  iv[RAIL_COMP_IV_LEN];
    uint8_t  tag[RAIL_COMP_TAG_LEN];
    uint8_t  ciphertext[RAIL_COMP_PII_MAX_LEN];
} rail_comp_pii_blob_t;

/* Signed PITR backup-resurrection tombstone (replicated outside DB snapshots) */
typedef struct rail_comp_shred_tombstone {
    uint8_t  subject_id[RAIL_COMP_UUID_LEN];
    uint64_t shredded_utc_ms;
    uint64_t audit_seq;
    uint8_t  tombstone_hmac[32];
} rail_comp_shred_tombstone_t;

RAIL_STATIC_ASSERT(sizeof(rail_comp_shred_tombstone_t) == 64u,
                   "rail_comp_shred_tombstone_t must be 64 bytes");

/**
 * rail_comp_kek_ring_init - Initialize locked KEK ring and HKDF domain subkeys.
 *
 * Purpose/WHY: Bootstraps 3-tier crypto-shredding KMS and isolates domain HMAC
 *   keys (tombstone, PAR, audit, operator session, operator line view).
 * Preconditions: Caller owns @ring; @master_kek is non-zero 32-byte secret;
 *   @kek_version > 0. Caller must invoke rail_comp_kek_ring_destroy() on exit.
 * Invariants: Rejects all-zero KEK; attempts OS mlock/VirtualLock; wipes @ring
 *   on any derivation error.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_kek_ring_init(
    rail_comp_kek_ring_t *ring,
    const uint8_t master_kek[RAIL_COMP_KEY_LEN],
    uint32_t kek_version,
    uint64_t now_utc_ms);

/**
 * rail_comp_kek_ring_add_kek - Install a rotated KEK version into the ring.
 *
 * Purpose/WHY: Supports zero-downtime PCI-DSS Req 3.6/3.7 KEK rotation while
 *   keeping prior versions available to unwrap and re-wrap active DEKs.
 * Preconditions: @ring initialized; @new_kek non-zero; @new_version unique (>0).
 * Invariants: Evicts oldest inactive version if full and securely zeroes it.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_CRYPTO, or RAIL_ERR_CONFLICT.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_kek_ring_add_kek(
    rail_comp_kek_ring_t *ring,
    const uint8_t new_kek[RAIL_COMP_KEY_LEN],
    uint32_t new_version,
    uint64_t now_utc_ms,
    bool make_active);

/**
 * rail_comp_kek_ring_destroy - Securely wipe all KEKs/subkeys and unlock RAM.
 *
 * Purpose/WHY: Eliminates residual key material from process memory on shutdown.
 * Preconditions: @ring may be NULL (no-op).
 * Invariants: Always invokes rail_secure_zero() before rail_munlock_mem().
 */
RAIL_DEF void rail_comp_kek_ring_destroy(rail_comp_kek_ring_t *ring);

/**
 * rail_comp_wrap_dek - Wrap a per-subject 256-bit DEK under the active KEK.
 *
 * Purpose/WHY: Cryptographically binds a subject DEK to (subject_id, kek_ver,
 *   dek_gen) via AES-256-GCM AAD so ciphertexts cannot be swapped across users.
 * Preconditions: @ring, @subject_id, @plain_dek, @out non-NULL; @dek_gen > 0.
 * Invariants: Rejects all-zero DEK; generates fresh 96-bit CSPRNG IV; wipes
 *   AAD stack buffer before return; records RAIL_METRIC_GDPR_AES_GCM.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOT_FOUND, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_wrap_dek(
    const rail_comp_kek_ring_t *ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const uint8_t plain_dek[RAIL_COMP_KEY_LEN],
    uint32_t dek_gen,
    rail_jurisdiction_t juris,
    uint64_t now_utc_ms,
    rail_comp_wrapped_dek_t *out);

/**
 * rail_comp_provision_dek - Generate and wrap a fresh random per-subject DEK.
 *
 * Purpose/WHY: One-call subject onboarding for GDPR Art. 17 crypto-shredding.
 * Preconditions: @ring, @subject_id, @out non-NULL (caller owns @out).
 * Invariants: Stack plaintext DEK is unconditionally wiped via rail_secure_zero().
 * Returns: RAIL_OK or error code from CSPRNG / rail_comp_wrap_dek().
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_provision_dek(
    const rail_comp_kek_ring_t *ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_jurisdiction_t juris,
    uint64_t now_utc_ms,
    rail_comp_wrapped_dek_t *out);

/**
 * rail_comp_unwrap_dek - Authenticate and unwrap a subject DEK into caller RAM.
 *
 * Purpose/WHY: Recovers subject DEK for PII encrypt/decrypt while failing closed
 *   on shredded records or AAD/tag tampering.
 * Preconditions: @ring, @wrapped, @out_dek non-NULL; caller MUST wipe @out_dek!
 * Invariants: Returns RAIL_ERR_SHREDDED if shredded or zeroed; wipes @out_dek
 *   on every failure path; records RAIL_METRIC_GDPR_AES_GCM.
 * Returns: RAIL_OK, RAIL_ERR_SHREDDED, RAIL_ERR_NOT_FOUND, RAIL_ERR_TAMPERED.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_unwrap_dek(
    const rail_comp_kek_ring_t *ring,
    const rail_comp_wrapped_dek_t *wrapped,
    uint8_t out_dek[RAIL_COMP_KEY_LEN]);

/**
 * rail_comp_rewrap_dek - Migrate an active wrapped DEK to the active KEK version.
 *
 * Purpose/WHY: Completes rolling KEK rotation without re-encrypting PII blobs.
 * Preconditions: @ring contains both old and active KEK versions; @wrapped non-NULL.
 * Invariants: No-op if already on active version; wipes transient stack DEK.
 * Returns: RAIL_OK, RAIL_ERR_SHREDDED, RAIL_ERR_NOT_FOUND, or RAIL_ERR_TAMPERED.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_rewrap_dek(
    const rail_comp_kek_ring_t *ring,
    rail_comp_wrapped_dek_t *wrapped);

/**
 * rail_comp_encrypt_pii - Encrypt a PII field under subject DEK with field AAD.
 *
 * Purpose/WHY: Protects passenger PII fields with unique 96-bit IVs and prevents
 *   cross-subject or cross-field ciphertext transplant attacks.
 * Preconditions: @pt_len <= RAIL_COMP_PII_MAX_LEN; caller owns @out_blob.
 * Invariants: Transient DEK & AAD wiped via rail_secure_zero() on all paths.
 * Returns: RAIL_OK, RAIL_ERR_SHREDDED, RAIL_ERR_OVERFLOW, RAIL_ERR_TAMPERED.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_encrypt_pii(
    const rail_comp_kek_ring_t *ring,
    const rail_comp_wrapped_dek_t *wrapped,
    uint16_t field_id,
    const uint8_t *plaintext,
    size_t pt_len,
    rail_comp_pii_blob_t *out_blob);

/**
 * rail_comp_decrypt_pii - Authenticate and decrypt a PII field blob.
 *
 * Purpose/WHY: Enforces subject_id/dek_gen/field_id AAD binding and guarantees
 *   unrecoverability once the subject DEK has been crypto-shredded.
 * Preconditions: @out_cap >= blob->ct_len; @out_len optional.
 * Invariants: Wipes @out_pt and transient stack DEK on ANY authentication failure.
 * Returns: RAIL_OK, RAIL_ERR_SHREDDED, RAIL_ERR_TAMPERED, RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_decrypt_pii(
    const rail_comp_kek_ring_t *ring,
    const rail_comp_wrapped_dek_t *wrapped,
    const rail_comp_pii_blob_t *blob,
    uint8_t *out_pt,
    size_t out_cap,
    size_t *out_len);

/**
 * rail_comp_shred_dek - Execute irreversible GDPR Art. 17 crypto-shredding.
 *
 * Purpose/WHY: Permanently destroys subject key material while leaving anonymized
 *   6-10y financial ledger rows intact; emits signed PITR backup tombstone.
 * Preconditions: @ring and @wrapped non-NULL; @out_tombstone optional.
 * Invariants: Zeroes wrapped_dek/wrap_iv/wrap_tag via rail_secure_zero(); marks
 *   RAIL_DEK_SHREDDED; increments RAIL_CTR_GDPR_SHREDS & records cycle metric.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_shred_dek(
    const rail_comp_kek_ring_t *ring,
    rail_comp_wrapped_dek_t *wrapped,
    uint64_t now_utc_ms,
    uint64_t audit_seq,
    rail_comp_shred_tombstone_t *out_tombstone);

/**
 * rail_comp_verify_tombstone - Verify HMAC authenticity of a shred tombstone.
 *
 * Purpose/WHY: Prevents forged erasure tombstones during backup replay or sync.
 * Preconditions: @ring and @tomb non-NULL.
 * Invariants: Uses constant-time rail_ct_equal() and wipes expected MAC buffer.
 * Returns: RAIL_OK, RAIL_ERR_TAMPERED, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_verify_tombstone(
    const rail_comp_kek_ring_t *ring,
    const rail_comp_shred_tombstone_t *tomb);

/**
 * rail_comp_apply_tombstone - Re-shred any resurrected DEK during PITR restore.
 *
 * Purpose/WHY: Defeats backup-resurrection attacks by replaying signed tombstones
 *   against restored subject_keys rows before accepting traffic.
 * Preconditions: @ring, @tomb, @wrapped non-NULL.
 * Invariants: Authenticates @tomb first; zeroes key bytes iff subject_id matches.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_TAMPERED, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_apply_tombstone(
    const rail_comp_kek_ring_t *ring,
    const rail_comp_shred_tombstone_t *tomb,
    rail_comp_wrapped_dek_t *wrapped);

/* ========================================================================= */
/* 4. ART. 9 ZERO-RETENTION DISABLED PERSONS RAILCARD PROOF                  */
/* ========================================================================= */

typedef struct rail_comp_railcard_proof {
    uint8_t  subject_id[RAIL_COMP_UUID_LEN];
    char     railcard_code[4];       /* e.g. "DIS", "YNG", "TST", "SRN" */
    uint32_t basis_mask;
    uint64_t art9_consent_id;
    uint64_t verified_utc_ms;
    uint64_t expiry_utc_ms;
    uint64_t purge_after_utc_ms;     /* expiry_utc_ms + 90 days         */
    uint8_t  proof_salt[16];
    uint8_t  salted_proof_hmac[32];  /* HMAC-SHA256(key, code|sub|salt|doc_sha) */
    char     apd_policy_ref[16];     /* "APD-DPRC-2026" for "DIS"       */
} rail_comp_railcard_proof_t;

/**
 * rail_comp_verify_railcard_proof - Minimize Railcard & Art. 9 DPRC eligibility.
 *
 * Purpose/WHY: Enforces GDPR Art. 5(1)(c) data minimization and Art. 9(2)
 *   special-category protection so raw medical/PIP/DLA/passport evidence is
 *   NEVER persisted—only a salted HMAC proof, tier, and expiry.
 * Preconditions: @transient_evidence is caller-owned writable buffer (>=8B);
 *   "DIS" requires Art. 9 basis in @basis_mask and non-zero @art9_consent_id.
 * Invariants: Attempts to lock @transient_evidence in RAM and unconditionally zeroes it
 *   via rail_secure_zero() on EVERY exit path (success or error).
 * Returns: RAIL_OK, RAIL_ERR_DENIED, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_verify_railcard_proof(
    const uint8_t proof_hmac_key[RAIL_COMP_KEY_LEN],
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *railcard_code,
    uint32_t basis_mask,
    uint64_t art9_consent_id,
    uint8_t *transient_evidence,
    size_t evidence_len,
    uint64_t now_utc_ms,
    uint64_t expiry_utc_ms,
    rail_comp_railcard_proof_t *out_proof);

/* ========================================================================= */
/* 5. PCI-DSS v4.0.1 REDACTOR, KEYED PAR/PAN HMAC & HASH-CHAINED AUDIT LOG   */
/* ========================================================================= */

typedef enum rail_comp_audit_event {
    RAIL_AUDIT_SUBJECT_CREATED  = 1,
    RAIL_AUDIT_GDPR_ACCESS      = 2,
    RAIL_AUDIT_GDPR_RECTIFY     = 3,
    RAIL_AUDIT_GDPR_ERASE_SHRED = 4,
    RAIL_AUDIT_GDPR_RESTRICT    = 5,
    RAIL_AUDIT_GDPR_EXPORT      = 6,
    RAIL_AUDIT_GDPR_OBJECT      = 7,
    RAIL_AUDIT_DUAA_COMPLAINT   = 8,
    RAIL_AUDIT_ART9_RAILCARD    = 9,
    RAIL_AUDIT_KEK_ROTATE       = 10,
    RAIL_AUDIT_PCI_PAN_REDACTED = 11,
    RAIL_AUDIT_CSP_TAMPER       = 12,
    RAIL_AUDIT_PSP_FAILOVER     = 13,
    RAIL_AUDIT_DELAY_REPAY      = 14,
    RAIL_AUDIT_INCIDENT_OPENED  = 15,
    RAIL_AUDIT_OP_LOGIN_OK      = 16,
    RAIL_AUDIT_OP_LOGIN_FAIL    = 17,
    RAIL_AUDIT_OP_LOCKOUT       = 18,
    RAIL_AUDIT_OP_LOGOUT        = 19,
    RAIL_AUDIT_OP_TENANT_DENIED   = 20,
    RAIL_AUDIT_OP_EXPORT          = 21,
    RAIL_AUDIT_GOV_OVERSIGHT_QUERY = 22,
    RAIL_AUDIT_ROUTE_EDIT          = 23
} rail_comp_audit_event_t;

/* Tamper-evident SHA-256 hash-chained + HMAC-signed audit log record */
typedef struct rail_comp_audit_entry {
    uint64_t seq;
    uint64_t timestamp_ms;
    uint32_t event_type;
    int32_t  outcome_err;
    uint8_t  actor_hmac[32];
    uint8_t  target_id[RAIL_COMP_UUID_LEN];
    uint8_t  payload_hash[32];
    uint8_t  prev_hash[32];
    uint8_t  entry_hash[32];
    uint8_t  hmac_sig[32];
} rail_comp_audit_entry_t;

RAIL_STATIC_ASSERT(sizeof(rail_comp_audit_entry_t) == 200u,
                   "rail_comp_audit_entry_t must be 200 bytes");

/**
 * rail_comp_redact_pan_in_text - Scrub Luhn-valid PANs and CVV/CVC in-place.
 *
 * Purpose/WHY: PCI-DSS v4.0.1 Req 3.3/3.4 defense-in-depth log sanitizer with
 *   auto-vectorized ASCII digit fast-path skip for clean log lines.
 * Preconditions: @text is caller-owned writable buffer of @len bytes.
 * Invariants: Masks all but last 4 PAN digits and all 3-4 CVV/CVC/CID digits;
 *   zero heap allocation; increments pan_redactions counter when >0.
 * Returns: Total number of PAN/CVV redactions performed.
 */
RAIL_DEF size_t rail_comp_redact_pan_in_text(char *text, size_t len);

/**
 * rail_comp_text_contains_pan - Const check for Luhn-valid PAN strings in text.
 *
 * Purpose/WHY: Fail-closed guard preventing PAN persistence outside the CDE.
 * Preconditions: @text is read-only buffer of @len bytes (zero mutation).
 * Returns: true if any 13-19 digit Luhn-valid PAN sequence is detected.
 */
RAIL_DEF bool rail_comp_text_contains_pan(const char *text, size_t len);

/**
 * rail_comp_par_hmac - Compute PCI-DSS Req 3.5.1.1 keyed HMAC-SHA256 of EMV PAR.
 *
 * Purpose/WHY: Produces privacy-preserving transit identity across physical and
 *   wallet DPANs using exact domain prefix "RAIL_PAR_V1\0" (never raw SHA-256).
 * Preconditions: @par_key (32B), @par (1..64B), and @out (32B) non-NULL.
 * Invariants: Wipes domain-prefixed stack buffer via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_par_hmac(
    const uint8_t par_key[RAIL_COMP_KEY_LEN],
    const char *par,
    size_t par_len,
    uint8_t out[32]);

/**
 * rail_comp_pan_hmac - Compute PCI-DSS Req 3.5.1.1 keyed HMAC-SHA256 of PAN.
 *
 * Purpose/WHY: CDE-only keyed PAN indexing ("RAIL_PCI_PAN_V1\0") resistant to
 *   IIN/Luhn rainbow-table reversal.
 * Preconditions: @pan_key (32B), @pan (1..64B), and @out (32B) non-NULL.
 * Invariants: Wipes domain-prefixed stack buffer via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_pan_hmac(
    const uint8_t pan_key[RAIL_COMP_KEY_LEN],
    const char *pan,
    size_t pan_len,
    uint8_t out[32]);

/**
 * rail_comp_audit_build - Construct a tamper-evident hash-chained audit record.
 *
 * Purpose/WHY: Satisfies PCI-DSS v4.0.1 Req 10.2/10.3/10.4.1.1 and NIS2 audit
 *   trails by chaining SHA-256(canonical fields || prev_hash) + HMAC-SHA256.
 * Preconditions: @audit_hmac_key, @prev_hash, @out_entry non-NULL; @target_id
 *   and @payload may be NULL if unused/zero-length.
 * Invariants: Pseudonymizes @actor_id via keyed HMAC; zero PII in entry_hash.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_audit_build(
    const uint8_t audit_hmac_key[RAIL_COMP_KEY_LEN],
    const uint8_t prev_hash[32],
    uint64_t seq,
    uint64_t timestamp_ms,
    rail_comp_audit_event_t event_type,
    rail_err_t outcome_err,
    const char *actor_id,
    size_t actor_len,
    const uint8_t target_id[RAIL_COMP_UUID_LEN],
    const void *payload,
    size_t payload_len,
    rail_comp_audit_entry_t *out_entry);

/**
 * rail_comp_audit_verify_chain - Verify full integrity of an audit log sequence.
 *
 * Purpose/WHY: Detects deletion, reordering, or single-bit tampering across
 *   chained audit records using constant-time digest and HMAC verification.
 * Preconditions: @entries holds @count contiguous records anchored at @genesis_hash.
 * Invariants: Sets *@failed_index_out and increments audit_chain_errors on tamper.
 * Returns: RAIL_OK if intact, RAIL_ERR_TAMPERED on break, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_audit_verify_chain(
    const uint8_t audit_hmac_key[RAIL_COMP_KEY_LEN],
    const rail_comp_audit_entry_t *entries,
    size_t count,
    const uint8_t genesis_hash[32],
    size_t *failed_index_out);

/* ========================================================================= */
/* 6. UK NRCoT DELAY REPAY (15/30/60) & REG (EU) 2021/782 CALCULATOR         */
/* ========================================================================= */

typedef enum rail_rights_regime {
    RAIL_REGIME_UK_DR15     = 1, /* 15m=25%, 30m=50%, 60m=100%s/50%r, 120m=100%r */
    RAIL_REGIME_UK_DR30     = 2, /* 30m=50%, 60m=100%s/50%r, 120m=100%r          */
    RAIL_REGIME_UK_DR60     = 3, /* 60m=100%s/50%r, 120m=100%r                   */
    RAIL_REGIME_EU_2021_782 = 4  /* 60m=25%, 120m=50%, <=EUR 4 cap, Art.19(10)   */
} rail_rights_regime_t;

typedef enum rail_ticket_kind {
    RAIL_TICKET_SINGLE         = 1,
    RAIL_TICKET_RETURN         = 2,
    RAIL_TICKET_SEASON_WEEKLY  = 3, /* Pro-rata divisor: 10  */
    RAIL_TICKET_SEASON_MONTHLY = 4, /* Pro-rata divisor: 40  */
    RAIL_TICKET_SEASON_ANNUAL  = 5, /* Pro-rata divisor: 464 */
    RAIL_TICKET_FLEXI_SEASON   = 6  /* Pro-rata divisor: 16  */
} rail_ticket_kind_t;

typedef enum rail_delay_cause {
    RAIL_CAUSE_OPERATOR_FAULT  = 1,
    RAIL_CAUSE_INFRASTRUCTURE  = 2,
    RAIL_CAUSE_RAIL_STRIKE     = 3, /* NEVER force majeure under EU 2021/782! */
    RAIL_CAUSE_EXTREME_WEATHER = 4, /* EU Art.19(10) exempt; UK DR still pays */
    RAIL_CAUSE_THIRD_PARTY     = 5, /* EU Art.19(10) exempt; UK DR still pays */
    RAIL_CAUSE_PASSENGER_FAULT = 6  /* Excluded in both UK and EU             */
} rail_delay_cause_t;

typedef struct rail_delay_repay_req {
    rail_rights_regime_t regime;
    rail_ticket_kind_t   ticket_kind;
    rail_delay_cause_t   cause;
    rail_currency_t      currency;
    rail_money_t         ticket_price_minor;
    rail_money_t         prior_paid_minor;
    rail_money_t         eu_min_threshold_minor; /* Clamped <= 400 (EUR 4.00) */
    uint32_t             delay_minutes;
    uint64_t             travel_utc_ms;
    uint64_t             claim_utc_ms;
    bool                 is_through_ticket;
    bool                 journey_abandoned;      /* 0p-fee 100% refund        */
    bool                 travelled_on_ticket;    /* Mutually exclusive w/abnd */
    bool                 reroute_unoffered_100m; /* EU Art. 18(3) >100m       */
    bool                 wants_voucher;          /* False -> cash/bank money  */
    bool                 uses_special_category;  /* DUAA Art. 22B hard block  */
} rail_delay_repay_req_t;

typedef struct rail_delay_repay_res {
    rail_money_t payout_minor;
    uint32_t     refund_bps;
    uint64_t     payout_due_utc_ms;
    bool         approved;
    bool         human_review_required;
    bool         self_reroute_eligible;
    bool         zero_admin_fee;
    bool         payout_in_money;
    char         reason_code[32];
} rail_delay_repay_res_t;

/**
 * rail_comp_calc_delay_repay - Pure integer-pence UK NRCoT & EU 2021/782 engine.
 *
 * Purpose/WHY: Deterministically calculates statutory rail delay compensation
 *   across UK DR15/30/60 (no-fault, 28d window, 120m=100% ENTIRE return, Season
 *   pro-rata, 0p-fee abandoned refund) and Reg (EU) 2021/782 (60m=25%, 120m=50%,
 *   <=EUR 4 cap, Art. 19(10) force majeure excluding strikes, Art. 18(3) 100m).
 * Preconditions: @req and @out non-NULL; ticket_price_minor > 0; prior_paid >= 0.
 * Invariants: Zero floating point; ceiling rounding favors passenger; total paid
 *   capped at ticket price; DUAA Art. 22B blocks special-category scoring.
 * Returns: RAIL_OK, RAIL_ERR_DENIED (Art. 22B), RAIL_ERR_CONFLICT, RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_calc_delay_repay(
    const rail_delay_repay_req_t *req,
    rail_delay_repay_res_t *out);

/**
 * rail_comp_validate_prm_request - Validate EU Art. 24 / UK PRM assistance booking.
 *
 * Purpose/WHY: Enforces non-discriminatory 0-surcharge PRM assistance, Art. 9
 *   lawful basis, and statutory pre-notification lead times (24h EU / 2h UK).
 * Preconditions: Pure check with zero heap allocation.
 * Invariants: Any non-zero @surcharge_minor fails closed with RAIL_ERR_DENIED.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_validate_prm_request(
    rail_jurisdiction_t juris,
    uint32_t basis_mask,
    uint64_t now_utc_ms,
    uint64_t departure_utc_ms,
    rail_money_t surcharge_minor);

/* ========================================================================= */
/* 7. HARDENED ZERO-PII OPERATOR & RAILWAY OWNER PORTAL AUTH + k-ANONYMITY   */
/* ========================================================================= */

typedef enum rail_op_role {
    RAIL_OP_ROLE_TOC            = 1, /* Train Operating Company (GR, GW, VT...) */
    RAIL_OP_ROLE_RAILWAY_OWNER  = 2, /* Infra Owner (NR, H1, HXI, ET)           */
    RAIL_OP_ROLE_CLEARING_ADMIN = 3, /* RSP / GBR Clearing House (zero PII!)    */
    RAIL_OP_ROLE_GOV_OVERSIGHT  = 4  /* UK Parliament Select Committee / DfT / ORR — 3FA Read-Only Zero-PII */
} rail_op_role_t;

typedef enum rail_op_attr_kind {
    RAIL_OP_ATTR_CARRIER_ORCATS    = 1,
    RAIL_OP_ATTR_CARRIER_DEDICATED = 2,
    RAIL_OP_ATTR_MALTESE_CROSS_TFL = 3,
    RAIL_OP_ATTR_INFRA_NR_VUC      = 4,
    RAIL_OP_ATTR_INFRA_NR_ICC      = 5,
    RAIL_OP_ATTR_INFRA_HS1         = 6,
    RAIL_OP_ATTR_INFRA_HEATHROW    = 7,
    RAIL_OP_ATTR_INFRA_EUROTUNNEL  = 8,
    RAIL_OP_ATTR_STATION_SFO       = 9,
    RAIL_OP_ATTR_PSP_FEE           = 10,
    RAIL_OP_ATTR_TSA_COMMISSION    = 11,
    RAIL_OP_ATTR_DELAY_REPAY       = 12
} rail_op_attr_kind_t;

typedef struct rail_op_account {
    uint64_t       operator_id;
    char           username[48];
    char           entity_code[4];
    rail_op_role_t role;
    bool           mfa_enabled;
    uint32_t       pbkdf2_iters;
    uint32_t       failed_attempts;
    uint64_t       locked_until_utc_ms;
    uint64_t       last_totp_step;      /* Prevents single-window TOTP replay */
    uint8_t        pw_salt[16];
    uint8_t        pw_hash[32];
    uint8_t        totp_iv[RAIL_COMP_IV_LEN];
    uint8_t        totp_secret_ct[32];
    uint8_t        totp_tag[RAIL_COMP_TAG_LEN];
    uint8_t        totp_secret_len;
    uint8_t        reserved[3];
    /* Optional Factor-3 Hardware Key (AES-256-GCM wrapped under KEK; 3FA Gov Oversight) */
    bool           has_hw_key;
    uint8_t        hw_key_ct[32];
    uint8_t        hw_key_nonce[12];
    uint8_t        hw_key_tag[16];
    uint32_t       hw_key_kek_version;
} rail_op_account_t;

typedef struct rail_op_principal {
    uint64_t       operator_id;
    uint8_t        jti[16];
    char           entity_code[4];
    rail_op_role_t role;
    bool           mfa_verified;
    uint64_t       issued_utc_ms;
    uint64_t       last_seen_utc_ms;
    uint64_t       abs_exp_utc_ms;
} rail_op_principal_t;

typedef struct rail_op_revoked_jti {
    uint8_t  jti[16];
    uint64_t exp_utc_ms;
} rail_op_revoked_jti_t;

typedef struct rail_op_revocation_set {
    rail_mutex_t          mu;
    rail_op_revoked_jti_t entries[RAIL_COMP_REVOCATION_CAP];
    uint32_t              count;
    uint32_t              lock_initialized;
    uint64_t              min_valid_issued_utc_ms; /* Monotonic fail-closed watermark */
    bool                  overflow_fail_closed;    /* Set if saturated with unexpired */
} rail_op_revocation_set_t;

/*
 * COMPILE-TIME ZERO-USER-DATA PRIVACY FIREWALL:
 * Structurally OMITS subject_id, passenger name, email, phone, address,
 * card token, PAN/last4, and PAR. Only tenant-scoped non-correlatable
 * settlement_line_hmac[16] and integer-pence accounting fields exist.
 */
typedef struct rail_operator_txn_view {
    uint8_t             settlement_line_hmac[16];
    uint64_t            settled_utc_ms;
    uint32_t            settlement_batch_id;
    uint16_t            corridor_id;
    char                entity_code[4];
    char                origin_crs[4];
    char                dest_crs[4];
    rail_op_attr_kind_t attribution_kind;
    uint8_t             channel;       /* 1=BOOKED_ONLINE, 2=CONTACTLESS_PAYG */
    uint8_t             fare_band;     /* 1=ADV, 2=OFFPEAK, 3=ANYTIME, 4=PAYG */
    rail_currency_t     currency;
    rail_money_t        gross_fare_minor;
    rail_money_t        attributed_minor;
} rail_operator_txn_view_t;

/**
 * rail_op_hash_password - Derive salted PBKDF2-HMAC-SHA256 operator digest.
 *
 * Purpose/WHY: Enforces PCI-DSS v4.0.1 Req 8.3.6 (>=12 chars) and salted KDF.
 * Preconditions: @password, @out_salt (16B), @out_hash (32B) non-NULL; @pw_len>=12.
 * Invariants: Generates CSPRNG 16B salt; defaults to 100k iterations when 0.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_hash_password(
    const char *password,
    size_t pw_len,
    uint32_t iterations,
    uint8_t out_salt[16],
    uint8_t out_hash[32]);

/**
 * rail_op_account_provision - Provision hardened Operator/Railway-Owner account.
 *
 * Purpose/WHY: Hashes operator password and wraps RFC 6238 TOTP seed under KMS
 *   KEK with AAD bound to (operator_id, entity_code).
 * Preconditions: @plaintext_pw is writable buffer (>=12B); @totp_secret optional
 *   (1..32B when MFA enabled).
 * Invariants: UNCONDITIONALLY wipes @plaintext_pw via rail_secure_zero() on exit.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_account_provision(
    rail_op_account_t *acct,
    const uint8_t kek[RAIL_COMP_KEY_LEN],
    uint64_t operator_id,
    const char *username,
    const char *entity_code,
    rail_op_role_t role,
    char *plaintext_pw,
    size_t pw_len,
    uint32_t pbkdf2_iters,
    const uint8_t *totp_secret,
    size_t totp_len);

/**
 * rail_op_authenticate - Verify operator password and RFC 6238 TOTP.
 *
 * Purpose/WHY: Implements PCI-DSS v4.0.1 Reqs 8.3.4/8.4.2 & NIS2 operator auth
 *   with brute-force lockout, single-use TOTP replay guard, and anti-enumeration.
 * Preconditions: @acct_or_null may be NULL (triggers constant-work dummy PBKDF2);
 *   @plaintext_pw is writable caller buffer; @out_principal non-NULL. The caller
 *   must serialize account updates, including persistence of the accepted step.
 * Invariants: Evaluates password and TOTP without short-circuiting; locks after
 *   5 failures for 30m (RAIL_ERR_LOCKED); wipes @plaintext_pw and stack secrets
 *   via rail_secure_zero() on EVERY path; records RAIL_METRIC_OP_AUTH_PBKDF2_TOTP.
 * Returns: RAIL_OK, RAIL_ERR_AUTH, RAIL_ERR_LOCKED, RAIL_ERR_INVALID, or CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_authenticate(
    rail_op_account_t *acct_or_null,
    const uint8_t kek[RAIL_COMP_KEY_LEN],
    char *plaintext_pw,
    size_t pw_len,
    uint32_t totp_code,
    uint64_t now_utc_ms,
    rail_op_principal_t *out_principal);

/**
 * rail_op_session_sign - Mint HKDF domain-separated HMAC-SHA256 session token.
 *
 * Purpose/WHY: Cryptographically binds operator_id, entity_code, role, JTI, and
 *   idle/absolute expiry using distinct HKDF subkeys ("rail-gov3fa-session-v1"
 *   for GOV_OVERSIGHT vs "rail-op-session-v1" for operational 2FA roles).
 * Preconditions: @out_cap >= 128 bytes recommended; @out_len optional.
 * Invariants: Encodes canonical big-endian payload + domain-separated HMAC-SHA256.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_session_sign(
    const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
    const rail_op_principal_t *principal,
    char *out_token,
    size_t out_cap,
    size_t *out_len);

/**
 * rail_op_session_verify - Authenticate operator session token & check revocation.
 *
 * Purpose/WHY: Enforces constant-time domain-separated MAC verification, 15m idle
 *   timeout (PCI Req 8.2.8), 8h/2h absolute TTL, and logout JTI revocation.
 * Preconditions: @rev_or_null optional (non-const: acquires rev->mu cleanly
 *   without const-cast UB); @out_principal caller-owned.
 * Invariants: Fails closed on tamper (RAIL_ERR_TAMPERED), expiry, or revocation.
 * Returns: RAIL_OK, RAIL_ERR_TAMPERED, RAIL_ERR_AUTH, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_session_verify(
    const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
    rail_op_revocation_set_t *rev_or_null,
    const char *token,
    size_t token_len,
    uint64_t now_utc_ms,
    rail_op_principal_t *out_principal);

/**
 * rail_op_session_verify_strict - Domain-isolated session verifier (3FA vs 2FA).
 *
 * Purpose/WHY: Guarantees a 3FA Parliamentary rail_govsid cookie can NEVER be
 *   accepted as a 2FA rail_opsid cookie (and vice versa) by verifying strictly
 *   under the expected HKDF subkey ("rail-gov3fa-session-v1" vs "rail-op-session-v1")
 *   and enforcing the exact role domain.
 * Preconditions: @kek_ring, @cookie, @out_p non-NULL; @rev optional (non-const).
 * Invariants: If @expect_gov_3fa is true, requires role == RAIL_OP_ROLE_GOV_OVERSIGHT
 *   and 15m idle / 2h abs TTL; if false, requires role != RAIL_OP_ROLE_GOV_OVERSIGHT.
 * Returns: RAIL_OK, RAIL_ERR_TAMPERED, RAIL_ERR_AUTH, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_op_session_verify_strict(
    const rail_comp_kek_ring_t *kek_ring,
    rail_op_revocation_set_t *rev,
    const char *cookie,
    size_t cookie_len,
    uint64_t now_utc_ms,
    bool expect_gov_3fa,
    rail_op_principal_t *out_p);

/**
 * rail_op_revocation_init - Initialize mutex-protected JTI revocation set.
 *
 * Preconditions: @rev may be NULL (no-op); zero heap allocation. Caller must
 *   pair with rail_op_revocation_destroy() on shutdown.
 */
RAIL_DEF void rail_op_revocation_init(rail_op_revocation_set_t *rev);

/**
 * rail_op_revocation_destroy - Destroy mutex and wipe revocation table.
 *
 * Preconditions: @rev may be NULL (no-op); no concurrent readers/writers.
 */
RAIL_DEF void rail_op_revocation_destroy(rail_op_revocation_set_t *rev);

/**
 * rail_op_revoke_jti_at - Revoke a session JTI, sweeping expired entries first.
 *
 * Purpose/WHY: Prevents session resurrection after RAIL_COMP_REVOCATION_CAP
 *   logouts by NEVER overwriting unexpired revoked JTIs.
 * Preconditions: @rev initialized via rail_op_revocation_init(); @jti non-NULL.
 * Invariants: Synchronized under rev->mu; sweeps expired slots (exp < now); if
 *   all 256 slots hold unexpired JTIs, advances fail-closed watermark and sets
 *   overflow_fail_closed = true rather than evicting any active revocation.
 * Returns: RAIL_OK, RAIL_ERR_NOMEM (saturated; fail-closed active), or INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_revoke_jti_at(
    rail_op_revocation_set_t *rev,
    const uint8_t jti[16],
    uint64_t exp_utc_ms,
    uint64_t now_utc_ms);

/**
 * rail_op_revocation_sweep - Reclaim expired JTIs and clear saturation state.
 *
 * Preconditions: @rev initialized; @now_utc_ms is current UTC milliseconds.
 * Invariants: Never lowers min_valid_issued_utc_ms (monotonic anti-resurrection).
 * Returns: Number of expired revocation entries purged.
 */
RAIL_DEF uint32_t rail_op_revocation_sweep(rail_op_revocation_set_t *rev,
                                           uint64_t now_utc_ms);

/**
 * rail_op_revoke_jti - Record a logged-out operator session JTI until expiry.
 *
 * Purpose/WHY: ABI-preserving wrapper over rail_op_revoke_jti_at(..., 0u);
 *   fails closed if saturated rather than overwriting unexpired revoked JTIs.
 * Preconditions: @rev initialized and @jti non-NULL; zero heap allocation.
 */
RAIL_DEF void rail_op_revoke_jti(rail_op_revocation_set_t *rev,
                                 const uint8_t jti[16],
                                 uint64_t exp_utc_ms);

/**
 * rail_op_is_jti_revoked - Thread-safe scan with constant-time JTI comparisons.
 *
 * Preconditions: @rev non-const (acquires rev->mu cleanly without const-cast UB).
 * Invariants: Synchronized under rev->mu; fails closed (returns true) if set
 *   is in overflow_fail_closed state.
 * Returns: true if @jti matches an unexpired revocation or set failed closed.
 */
RAIL_DEF bool rail_op_is_jti_revoked(rail_op_revocation_set_t *rev,
                                     const uint8_t jti[16],
                                     uint64_t now_utc_ms);

/**
 * rail_op_csrf_token - Derive session-bound 64-hex-char CSRF token from JTI.
 *
 * Preconditions: @op_session_key (32B), @jti (16B), @out_hex (65B) non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_csrf_token(
    const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
    const uint8_t jti[16],
    char out_hex[65]);

/**
 * rail_op_csrf_verify - Constant-time verification of operator CSRF token.
 *
 * Returns: true iff @provided_hex (64B) matches expected session CSRF token.
 */
RAIL_DEF bool rail_op_csrf_verify(
    const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
    const uint8_t jti[16],
    const char *provided_hex,
    size_t provided_len);

/**
 * rail_op_authorize_tenant - Enforce strict multi-tenant entity_code isolation.
 *
 * Purpose/WHY: Prevents cross-operator IDOR between TOCs and Railway Owners
 *   (e.g., GR querying GW or NR) using authenticated cookie principal only.
 * Preconditions: @principal verified via rail_op_session_verify().
 * Invariants: CLEARING_ADMIN and verified GOV_OVERSIGHT allowed read-only
 *   access across all entities; TOC/RAILWAY_OWNER compared via rail_ct_equal();
 *   mismatches increment tenant_violations counter.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_authorize_tenant(
    const rail_op_principal_t *principal,
    const char *req_entity_code);

/**
 * rail_op_authorize_gov_readonly - Verify UK Parliamentary / Gov Oversight role.
 *
 * Purpose/WHY: Gates national zero-PII Select Committee / DfT / ORR read-only
 *   dashboards and CSV exports behind verified 3FA GOV_OVERSIGHT principals.
 * Preconditions: @principal verified via rail_op_session_verify().
 * Invariants: Fails closed unless role == RAIL_OP_ROLE_GOV_OVERSIGHT && mfa_verified.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_authorize_gov_readonly(
    const rail_op_principal_t *principal);

/**
 * rail_op_can_mutate - Test whether an operator principal may perform mutations.
 *
 * Purpose/WHY: Structural read-only firewall guaranteeing Parliamentary / Gov
 *   Oversight accounts can NEVER mutate bookings, pricing, accounts, or ledgers.
 * Preconditions: @principal may be NULL (fails closed returning false).
 * Invariants: Returns false unconditionally for RAIL_OP_ROLE_GOV_OVERSIGHT or
 *   NULL/unverified principals; returns true for verified operational TOC,
 *   RAILWAY_OWNER, and CLEARING_ADMIN roles.
 * Returns: true if mutations are permitted, false otherwise.
 */
RAIL_DEF bool rail_op_can_mutate(const rail_op_principal_t *principal);

/* ---- 3FA UK Parliamentary Select Committee / Gov Oversight Auth ---- */

typedef struct rail_gov_3fa_challenge {
    uint8_t  challenge[16];
    char     challenge_hex[33];
    char     username[48];
    uint64_t issued_utc_ms;
    uint64_t expires_utc_ms;
    uint8_t  mac[32];
} rail_gov_3fa_challenge_t;

typedef struct rail_gov_3fa_replay_ring {
    rail_mutex_t mu;
    bool         mu_inited;
    uint32_t     cursor;
    uint8_t      seen[RAIL_GOV_3FA_REPLAY_CAP][16];
    uint64_t     seen_exp[RAIL_GOV_3FA_REPLAY_CAP];
} rail_gov_3fa_replay_ring_t;

/**
 * rail_op_account_set_hw_key - Encrypt and bind a Factor-3 256-bit hardware key.
 *
 * Purpose/WHY: Enrolls hardware-backed Factor 3 (YubiKey/HSM HMAC secret) for
 *   UK Parliamentary / Gov Oversight 3FA accounts via AES-256-GCM.
 * Preconditions: @kek_ring initialized; @acct non-NULL; @hw_key non-zero 32B.
 * Invariants: AAD binds ciphertext to (acct->username, acct->entity_code);
 *   wipes stack AAD before returning.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOT_FOUND, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_account_set_hw_key(
    const rail_comp_kek_ring_t *kek_ring,
    rail_op_account_t *acct,
    const uint8_t hw_key[RAIL_COMP_KEY_LEN]);

/**
 * rail_gov_3fa_replay_init - Initialize mutex-protected 3FA challenge replay ring.
 *
 * Purpose/WHY: Synchronizes atomic single-use challenge consumption across
 *   concurrent HTTP/RPC worker threads to prevent 3FA challenge replay attacks.
 * Preconditions: @ring may be NULL (no-op); caller owns @ring and must pair
 *   with rail_gov_3fa_replay_destroy() on shutdown.
 * Invariants: Zeroes all 128 seen slots and sets mu_inited = true iff mutex
 *   initialization succeeds; uninitialized rings always fail closed.
 * Returns: None (void).
 */
RAIL_DEF void rail_gov_3fa_replay_init(rail_gov_3fa_replay_ring_t *ring);

/**
 * rail_gov_3fa_replay_destroy - Destroy mutex and securely zero replay ring.
 *
 * Purpose/WHY: Releases OS mutex resources and wipes seen challenge nonces.
 * Preconditions: @ring may be NULL (no-op); no concurrent threads accessing @ring.
 * Invariants: Clears mu_inited via rail_secure_zero() so reuse fails closed.
 * Returns: None (void).
 */
RAIL_DEF void rail_gov_3fa_replay_destroy(rail_gov_3fa_replay_ring_t *ring);

/**
 * rail_gov_3fa_issue_challenge - Mint a single-use 60s HMAC-authenticated nonce.
 *
 * Purpose/WHY: Issues cryptographic Factor-3 challenge bound to @username and
 *   60s TTL (RAIL_GOV_3FA_CHALLENGE_TTL_MS) for hardware-key challenge-response.
 * Preconditions: @kek_ring, @username (1..47 chars), @out_ch non-NULL.
 * Invariants: 128-bit CSPRNG challenge + lowercase hex + HMAC-SHA256 tag.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_gov_3fa_issue_challenge(
    const rail_comp_kek_ring_t *kek_ring,
    const char *username,
    uint64_t now_utc_ms,
    rail_gov_3fa_challenge_t *out_ch);

/**
 * rail_gov_3fa_compute_hw_proof - Compute Factor-3 hardware HMAC-SHA256 proof.
 *
 * Purpose/WHY: Deterministic hardware-token response:
 *   HMAC-SHA256(hw_key, "UK-GOV-3FA-V1:" || challenge[16] || ":" || username || ":" || entity_code).
 * Preconditions: All pointers non-NULL; @username (1..47B), @entity_code (1..3B).
 * Invariants: Zero heap allocation; wipes transient message buffer via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_gov_3fa_compute_hw_proof(
    const uint8_t hw_key[RAIL_COMP_KEY_LEN],
    const uint8_t challenge[16],
    const char *username,
    const char *entity_code,
    uint8_t out_proof[32]);

/**
 * rail_gov_3fa_verify_full - Fail-closed Three-Factor Authentication verifier.
 *
 * Purpose/WHY: Enforces ALL 3 independent factors for UK Parliamentary / Gov
 *   Oversight access: (1) constant-work PBKDF2-HMAC-SHA256 password parity,
 *   (2) RFC 6238 TOTP + monotonic step anti-replay, and (3) single-use 60s
 *   HMAC-authenticated hardware-key challenge-response checked atomically
 *   against @replay_ring.
 * Preconditions: @kek_ring, @replay_ring (initialized), @ch, @plaintext_pw,
 *   @hw_proof non-NULL; @acct_or_null may be NULL or non-GOV role (both run
 *   constant-work dummy PBKDF2 and return RAIL_ERR_AUTH without revealing lock
 *   status); @out_totp_step optional.
 * Invariants: Always zeroes decrypted hw_key, totp_secret, derived hash, and
 *   expected proof via rail_secure_zero(); fails closed if !replay_ring->mu_inited
 *   or replay ring saturated; atomically consumes challenge on valid proof.
 * Returns: RAIL_OK, RAIL_ERR_AUTH, RAIL_ERR_LOCKED (GOV only), or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_gov_3fa_verify_full(
    const rail_comp_kek_ring_t *kek_ring,
    rail_gov_3fa_replay_ring_t *replay_ring,
    const rail_op_account_t *acct_or_null,
    const rail_gov_3fa_challenge_t *ch,
    const char *plaintext_pw,
    size_t pw_len,
    uint32_t totp_code,
    const uint8_t hw_proof[32],
    uint64_t now_utc_ms,
    uint64_t *out_totp_step);

/* ---- Sweeney Zero-Retention PRM Passenger Assist Capability Token (Art. 9) ---- */

/*
 * ZERO-RETENTION ART. 9 CAPABILITY TOKEN:
 * Structurally OMITS disability description, medical category, passenger name,
 * email, and subject_id. Grants platform staff ONLY ramp/coach/seat capability
 * and auto-expires 1 hour after scheduled arrival.
 */
typedef struct rail_comp_prm_assist_token {
    uint8_t  token_id[16];
    char     route_train_date[48];
    char     origin_crs[4];
    char     dest_crs[4];
    char     coach_letter;
    uint8_t  pad_;
    uint16_t seat_index;
    bool     ramp_origin;
    bool     ramp_dest;
    uint64_t issued_utc_ms;
    uint64_t expires_utc_ms;
    uint8_t  sig[32];
} rail_comp_prm_assist_token_t;

/**
 * rail_comp_prm_assist_issue - Mint signed zero-PII PRM ramp capability token.
 *
 * Purpose/WHY: Satisfies GDPR Art. 5(1)(c)/Art. 9 & Reg (EU) 2021/782 Art. 24
 *   by issuing a cryptographically signed ephemeral boarding-ramp capability
 *   carrying ZERO health/disability/identity data, auto-expiring arrival + 1h.
 * Preconditions: @kek_ring, @rtd, @origin_crs, @dest_crs, @out_tok non-NULL;
 *   @arrival_utc_ms >= @now_utc_ms; @coach_letter alphanumeric.
 * Invariants: Zero heap allocation; expires_utc_ms = arrival_utc_ms + 3600000ms.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_prm_assist_issue(
    const rail_comp_kek_ring_t *kek_ring,
    const char *rtd,
    const char *origin_crs,
    const char *dest_crs,
    char coach_letter,
    uint16_t seat_index,
    bool ramp_origin,
    bool ramp_dest,
    uint64_t now_utc_ms,
    uint64_t arrival_utc_ms,
    rail_comp_prm_assist_token_t *out_tok);

/**
 * rail_comp_prm_assist_verify - Verify PRM capability signature & expiry window.
 *
 * Purpose/WHY: Stateless platform-scanner verification without database or PII.
 * Preconditions: @kek_ring and @tok non-NULL; fixed string fields bounded-checked
 *   without calling unbounded strlen().
 * Invariants: Rejects non-NUL-terminated string fields (RAIL_ERR_INVALID); runs
 *   constant-time HMAC-SHA256 verification BEFORE expiry so tampered tokens
 *   always report RAIL_ERR_TAMPERED; expired tokens return RAIL_ERR_TIMEOUT;
 *   wipes expected MAC buffer via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_TAMPERED, RAIL_ERR_TIMEOUT, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_prm_assist_verify(
    const rail_comp_kek_ring_t *kek_ring,
    const rail_comp_prm_assist_token_t *tok,
    uint64_t now_utc_ms);

/**
 * rail_comp_prm_assist_encode - Encode PRM capability token to canonical 124B BE wire.
 *
 * Purpose/WHY: Produces deterministic, architecture-independent big-endian wire
 *   bytes (zero raw host-struct casts, zero padding leaks) for QR/NFC/RPC transit.
 * Preconditions: @tok and @out (124B caller buffer) non-NULL; string fields must
 *   be NUL-terminated printable ASCII without control characters.
 * Invariants: Zero heap allocation; packs ramp flags strictly into bits 0..1;
 *   zero-pads trailing string bytes after NUL.
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_comp_prm_assist_encode(
    const rail_comp_prm_assist_token_t *tok,
    uint8_t out[RAIL_COMP_PRM_ASSIST_WIRE_BYTES]);

/**
 * rail_comp_prm_assist_decode - Decode and validate 124B canonical BE PRM wire bytes.
 *
 * Purpose/WHY: Fail-closed parser preventing Clang -fsanitize=bool UB, control-char
 *   injection, and non-NUL-terminated string over-reads on untrusted scanner inputs.
 * Preconditions: @in (124B) and @out (caller-owned) non-NULL.
 * Invariants: Rejects any unknown flag bits ((flags & ~3u) != 0), coerces bools
 *   explicitly, rejects control chars and missing NULs, guarantees NUL termination.
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_comp_prm_assist_decode(
    const uint8_t in[RAIL_COMP_PRM_ASSIST_WIRE_BYTES],
    rail_comp_prm_assist_token_t *out);

/**
 * rail_op_derive_line_ref - Derive non-correlatable per-entity settlement line ID.
 *
 * Purpose/WHY: Ensures two TOCs/infra owners on a shared journey receive distinct
 *   128-bit HMAC references so they cannot cross-join passenger identities.
 * Preconditions: @op_view_key (32B), @entity_code, @out_hmac16 (16B) non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_derive_line_ref(
    const uint8_t op_view_key[RAIL_COMP_KEY_LEN],
    uint64_t ledger_tx_id,
    const char *entity_code,
    uint8_t out_hmac16[16]);

/**
 * rail_op_suppress_small_cells - Scalar k-anonymity small-cell suppression.
 *
 * Purpose/WHY: Protects passenger anonymity (GDPR Recital 26) and Art. 9
 *   Disabled Persons Railcard counts in low-volume corridor metrics.
 * Invariants: Returns RAIL_OP_COUNT_SUPPRESSED (-1) when count < 10 (general)
 *   or count < 25 (is_art9_disabled == true), otherwise returns count.
 */
RAIL_DEF int64_t rail_op_suppress_small_cells(int64_t count, bool is_art9_disabled);

/**
 * rail_op_suppress_small_cells_batch - Auto-vectorizable SoA k-anonymity filter.
 *
 * Purpose/WHY: Branchless portable ISO C11 SIMD loop suppressing small buckets
 *   across contiguous int64_t arrays (AVX2 / NEON / RVV without intrinsics).
 * Preconditions: @counts and @out are non-overlapping caller arrays of @n items.
 * Returns: Number of suppressed buckets written as RAIL_OP_COUNT_SUPPRESSED (-1).
 */
RAIL_DEF size_t rail_op_suppress_small_cells_batch(const int64_t * RAIL_RESTRICT counts,
                                                   int64_t * RAIL_RESTRICT out,
                                                   size_t n,
                                                   bool is_art9_disabled);

/**
 * rail_op_verify_attribution_sum - Verify exact penny conservation across splits.
 *
 * Purpose/WHY: Runtime invariant guaranteeing SUM(carrier + infra + SFO + fees)
 *   == gross_fare_minor via auto-vectorized fast path + checked overflow fallback.
 * Preconditions: @parts holds @count integer minor-unit amounts.
 * Returns: RAIL_OK on exact match, RAIL_ERR_CONFLICT on mismatch, RAIL_ERR_OVERFLOW.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_op_verify_attribution_sum(
    rail_money_t gross_fare_minor,
    const rail_money_t * RAIL_RESTRICT parts,
    size_t count);

/* ========================================================================= */
/* 8. NIS2 / UK-CSR / EU CRA INCIDENT TRACKER, SBOM, CRYPTO INVENTORY & HTTP */
/* ========================================================================= */

enum rail_incident_flags {
    RAIL_INC_PERSONAL_DATA_BREACH = (1u << 0), /* GDPR Art. 33 (72h)            */
    RAIL_INC_HIGH_RISK_SUBJECTS   = (1u << 1), /* GDPR Art. 34 candidate        */
    RAIL_INC_DEKS_COMPROMISED     = (1u << 2), /* Clears Art. 34(3)(a) shield   */
    RAIL_INC_ESSENTIAL_SERVICE    = (1u << 3), /* NIS2 / UK-CSR 24h + 72h + 30d */
    RAIL_INC_ACTIVE_EXPLOIT_VULN  = (1u << 4)  /* EU CRA Art. 14 24h + 72h      */
};

typedef struct rail_comp_incident {
    uint8_t             incident_id[RAIL_COMP_UUID_LEN];
    rail_jurisdiction_t jurisdiction;
    uint32_t            flags;
    uint32_t            estimated_subjects;
    uint16_t            severity;               /* 1=Low .. 4=Critical          */
    bool                subject_notify_required;/* HIGH_RISK && DEKS_COMPROMISED*/
    uint64_t            detected_utc_ms;
    uint64_t            early_warning_due_ms;   /* T+24h (NIS2/CSR/CRA) or 0    */
    uint64_t            full_report_due_ms;     /* T+72h (GDPR/NIS2/CSR/CRA)    */
    uint64_t            final_report_due_ms;    /* T+30d (NIS2 final) or 0      */
    char                summary[128];
} rail_comp_incident_t;

/**
 * rail_comp_incident_init - Initialize multi-clock NIS2/UK-CSR/CRA/GDPR incident.
 *
 * Purpose/WHY: Computes overlapping 24h early-warning, 72h full-report, and
 *   30d final-report deadlines plus GDPR Art. 34(3)(a) encryption shield flag.
 * Preconditions: @incident_id and @out non-NULL; @severity in [1..4].
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_comp_incident_init(
    const uint8_t incident_id[RAIL_COMP_UUID_LEN],
    rail_jurisdiction_t juris,
    uint32_t flags,
    uint16_t severity,
    uint32_t estimated_subjects,
    uint64_t detected_utc_ms,
    const char *summary,
    rail_comp_incident_t *out);

/**
 * rail_comp_incident_json - Format incident record and statutory clocks as JSON.
 *
 * Preconditions: Caller-owned bounded @b and @inc non-NULL; zero heap allocation.
 * Returns: RAIL_OK, RAIL_ERR_NOMEM, or RAIL_ERR_INVALID.
 */
RAIL_DEF rail_err_t rail_comp_incident_json(rail_buf_t *b, const rail_comp_incident_t *inc);

/**
 * rail_comp_sbom_json - Emit deterministic CycloneDX 1.5-lite SBOM (EU CRA).
 *
 * Preconditions: Caller-owned bounded @b non-NULL; zero heap allocation.
 * Returns: RAIL_OK, RAIL_ERR_NOMEM, or RAIL_ERR_INVALID.
 */
RAIL_DEF rail_err_t rail_comp_sbom_json(rail_buf_t *b);

/**
 * rail_comp_crypto_inventory_json - Emit PCI-DSS Req 12.3.3 cipher/key inventory.
 *
 * Preconditions: @b non-NULL; @ring optional (emits active KEK metadata if set).
 * Returns: RAIL_OK, RAIL_ERR_NOMEM, or RAIL_ERR_INVALID.
 */
RAIL_DEF rail_err_t rail_comp_crypto_inventory_json(rail_buf_t *b, const rail_comp_kek_ring_t *ring);

/**
 * rail_comp_security_txt - Emit RFC 9116 /.well-known/security.txt disclosure.
 *
 * Preconditions: Caller-owned bounded @b non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_NOMEM, or RAIL_ERR_INVALID.
 */
RAIL_DEF rail_err_t rail_comp_security_txt(rail_buf_t *b);

/**
 * rail_comp_security_headers - Emit PCI-DSS 6.4.3/11.6.1 & EAA HTTP headers.
 *
 * Purpose/WHY: Centralizes strict nonce CSP, nosniff, DENY framing, HSTS, and
 *   no-store caching while rejecting CRLF/unsafe characters in @csp_nonce.
 * Preconditions: @b non-NULL; @csp_nonce optional base64url/alphanumeric string.
 * Returns: RAIL_OK, RAIL_ERR_INVALID (unsafe nonce), or RAIL_ERR_NOMEM.
 */
RAIL_DEF rail_err_t rail_comp_security_headers(rail_buf_t *b,
                                               const char *csp_nonce,
                                               bool is_payment_page,
                                               bool is_tls);

/* ========================================================================= */
/* 9. COMPLIANCE SUB-METRICS TELEMETRY (ZERO-LOCK PER-THREAD HDR + COUNTERS) */
/* ========================================================================= */

typedef enum rail_comp_submetric {
    RAIL_COMP_SUB_AUDIT_CHAIN = 0,
    RAIL_COMP_SUB_DELAY_REPAY,
    RAIL_COMP_SUB_RAILCARD_ART9,
    RAIL_COMP_SUB_PAN_REDACT,
    RAIL_COMP_SUB_PAR_HMAC,
    RAIL_COMP_SUB_COUNT
} rail_comp_submetric_t;

typedef struct rail_comp_metrics_snap {
    rail_hdr_summary_t submetrics[RAIL_COMP_SUB_COUNT];
    uint64_t           pan_redactions;
    uint64_t           audit_chain_errors;
    uint64_t           small_cells_suppressed;
    uint64_t           tenant_violations;
    uint64_t           adm_art9_blocks;
    uint64_t           incidents_opened_24h;
    uint64_t           incidents_opened_72h;
} rail_comp_metrics_snap_t;

/**
 * rail_comp_metrics_reset - Reset per-thread compliance HDR histograms & counters.
 */
RAIL_DEF void rail_comp_metrics_reset(void);

/**
 * rail_comp_metrics_snapshot - Lock-free aggregation of compliance sub-metrics.
 *
 * Preconditions: @out non-NULL; merges all active _Alignas(64) shards into HDR
 *   summaries (zero raw per-request timings exposed: anti-timing-oracle safe).
 */
RAIL_DEF void rail_comp_metrics_snapshot(rail_comp_metrics_snap_t *out);

/**
 * rail_comp_metrics_json - Format aggregated compliance histograms & counters.
 *
 * Invariants: Emits static enum names only (zero PII / high-cardinality labels).
 * Returns: RAIL_OK, RAIL_ERR_NOMEM, or RAIL_ERR_INVALID.
 */
RAIL_DEF rail_err_t rail_comp_metrics_json(rail_buf_t *b);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_COMPLIANCE_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_COMPLIANCE_IMPLEMENTATION
#ifndef RAIL_COMPLIANCE_IMPL_DONE
#define RAIL_COMPLIANCE_IMPL_DONE

#define RAIL_COMP__MAX_SHARDS       64u
#define RAIL_COMP__SHARED_SLOT      (RAIL_COMP__MAX_SHARDS - 1u)
#define RAIL_COMP__OP_SESS_BIN_LEN  60u
#define RAIL_COMP__OP_SESS_VER      1u

/* ---- Lock-Free Per-Thread Compliance Sub-Metric Shards ---- */
/*
 * Slot 0..(MAX_SHARDS-2) are exclusively owned single-writer shards (in_use==1).
 * Slot (MAX_SHARDS-1) [63] is statically reserved as the multi-writer shared
 * overflow shard (in_use==2). The 64th and later thread registrations use
 * atomic read-modify-write operations instead of single-writer load/store pairs.
 */

typedef struct rail_comp__hdr_atomic {
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t) buckets[RAIL_HDR_BUCKETS];
    _Atomic(uint64_t)                      count;
    _Atomic(uint64_t)                      sum_cycles;
    _Atomic(uint64_t)                      min_cycles;
    _Atomic(uint64_t)                      max_cycles;
} rail_comp__hdr_atomic_t;

typedef struct rail_comp__shard {
    RAIL_CACHELINE_ALIGN rail_comp__hdr_atomic_t sub[RAIL_COMP_SUB_COUNT];
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t)       pan_redactions;
    _Atomic(uint64_t)                            audit_chain_errors;
    _Atomic(uint64_t)                            small_cells_suppressed;
    _Atomic(uint64_t)                            tenant_violations;
    _Atomic(uint64_t)                            adm_art9_blocks;
    _Atomic(uint64_t)                            incidents_24h;
    _Atomic(uint64_t)                            incidents_72h;
    _Atomic(uint32_t)                            in_use;
} rail_comp__shard_t;

static rail_comp__shard_t     rail_comp__shards[RAIL_COMP__MAX_SHARDS];
static _Atomic(uint32_t)      rail_comp__shard_cnt = 0u;
static _Thread_local int32_t  rail_comp__tls_slot  = -1;

static rail_comp__shard_t *rail_comp__get_shard(bool *excl_out)
{
    int32_t slot = rail_comp__tls_slot;
    if (RAIL_UNLIKELY(slot < 0)) {
        uint32_t id = atomic_fetch_add_explicit(&rail_comp__shard_cnt, 1u, memory_order_acq_rel);
        if (id < RAIL_COMP__SHARED_SLOT) {
            uint32_t m;
            slot = (int32_t)id;
            for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
                atomic_store_explicit(&rail_comp__shards[slot].sub[m].min_cycles,
                                      UINT64_MAX, memory_order_relaxed);
            }
            atomic_store_explicit(&rail_comp__shards[slot].in_use, 1u, memory_order_release);
        } else {
            uint32_t expected = 0u;
            slot = (int32_t)RAIL_COMP__SHARED_SLOT;
            if (atomic_compare_exchange_strong_explicit(
                    &rail_comp__shards[slot].in_use, &expected, 3u,
                    memory_order_acq_rel, memory_order_acquire)) {
                uint32_t m;
                for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
                    atomic_store_explicit(&rail_comp__shards[slot].sub[m].min_cycles,
                                          UINT64_MAX, memory_order_relaxed);
                }
                atomic_store_explicit(&rail_comp__shards[slot].in_use, 2u, memory_order_release);
            } else {
                while (atomic_load_explicit(&rail_comp__shards[slot].in_use,
                                            memory_order_acquire) == 3u) {
                    /* Wait for one-time shared-slot min_cycles init to publish */
                    RAIL_CPU_RELAX();
                }
            }
        }
        rail_comp__tls_slot = slot;
    }
    *excl_out = (slot < (int32_t)RAIL_COMP__SHARED_SLOT);
    return &rail_comp__shards[slot];
}

static void rail_comp__inc(_Atomic(uint64_t) *ctr, uint64_t delta, bool excl)
{
    if (RAIL_LIKELY(excl)) {
        uint64_t v = atomic_load_explicit(ctr, memory_order_relaxed);
        atomic_store_explicit(ctr, v + delta, memory_order_relaxed);
    } else {
        atomic_fetch_add_explicit(ctr, delta, memory_order_relaxed);
    }
}

static void rail_comp__rec_sub(rail_comp_submetric_t id, uint64_t start_cycles)
{
    uint64_t                 now = rail_cycles_now();
    uint64_t                 dt  = (now >= start_cycles) ? (now - start_cycles) : 0u;
    bool                     excl = true;
    rail_comp__shard_t      *sh   = rail_comp__get_shard(&excl);
    rail_comp__hdr_atomic_t *h    = &sh->sub[id];
    uint32_t                 b    = rail_hdr_bucket_for(dt);
    uint64_t                 mn, mx;

    rail_comp__inc(&h->buckets[b], 1u, excl);
    rail_comp__inc(&h->count, 1u, excl);
    rail_comp__inc(&h->sum_cycles, dt, excl);

    mn = atomic_load_explicit(&h->min_cycles, memory_order_relaxed);
    if (dt < mn) {
        if (excl) atomic_store_explicit(&h->min_cycles, dt, memory_order_relaxed);
        else while (dt < mn && !atomic_compare_exchange_weak_explicit(
                        &h->min_cycles, &mn, dt, memory_order_relaxed, memory_order_relaxed)) {}
    }
    mx = atomic_load_explicit(&h->max_cycles, memory_order_relaxed);
    if (dt > mx) {
        if (excl) atomic_store_explicit(&h->max_cycles, dt, memory_order_relaxed);
        else while (dt > mx && !atomic_compare_exchange_weak_explicit(
                        &h->max_cycles, &mx, dt, memory_order_relaxed, memory_order_relaxed)) {}
    }
}

/* ---- Internal Small Helpers (Auto-Vectorizable & Strict-Aliasing Safe) ---- */

static bool rail_comp__is_all_zero(const uint8_t * RAIL_RESTRICT buf, size_t len)
{
    uint8_t acc = 0u;
    size_t  i;
    for (i = 0u; i < len; i++) acc |= buf[i];
    return acc == 0u;
}

static void rail_comp__merge_u64_vec(uint64_t * RAIL_RESTRICT dst,
                                     const uint64_t * RAIL_RESTRICT src,
                                     size_t n)
{
    size_t i;
    for (i = 0u; i < n; i++) {
        dst[i] += src[i];
    }
}

static size_t rail_comp__count_ascii_digits(const char * RAIL_RESTRICT text, size_t len)
{
    size_t total = 0u;
    size_t i;
    for (i = 0u; i < len; i++) {
        unsigned c = (unsigned)(unsigned char)text[i];
        total += (size_t)((c - (unsigned)'0') <= 9u);
    }
    return total;
}

static bool rail_comp__nonce_is_safe(const char *nonce)
{
    size_t i;
    for (i = 0u; nonce[i] != '\0'; i++) {
        char c = nonce[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                  c == '+' || c == '/' || c == '=';
        if (!ok || i >= 128u) return false;
    }
    return true;
}

/* Bounded string length: NEVER scans past max_len bytes (portable C11) */
static size_t rail_comp__strnlen(const char *s, size_t max_len)
{
    size_t i = 0u;
    if (!s) return 0u;
    while (i < max_len && s[i] != '\0') i++;
    return i;
}

/* Bounded C-string copy: NEVER reads past cap - 1 even if src lacks NUL */
static void rail_comp__copy_cstr(char *dst, size_t cap, const char *src)
{
    size_t i = 0u;
    if (!dst || cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    while (i + 1u < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* Bounded fixed-array copy: never reads past src_cap; zero-pads remainder of dst */
static bool rail_comp__copy_fixed(char *dst, size_t dst_cap, const char *src, size_t src_cap)
{
    size_t i = 0u;
    bool   found_nul = false;
    if (!dst || dst_cap == 0u) return false;
    memset(dst, 0, dst_cap);
    if (!src || src_cap == 0u) return false;
    while (i < src_cap) {
        if (src[i] == '\0') {
            found_nul = true;
            break;
        }
        if (i + 1u < dst_cap) {
            dst[i] = src[i];
        }
        i++;
    }
    return found_nul;
}

/* Validate fixed wire/struct ASCII field: non-empty, NUL-terminated, printable 0x20..0x7E, zero-padded */
static bool rail_comp__validate_ascii_fixed(const char *buf, size_t cap, size_t *out_len)
{
    size_t i = 0u;
    bool   found_nul = false;
    if (!buf || cap < 2u) return false;
    while (i < cap) {
        unsigned char c = (unsigned char)buf[i];
        if (c == 0u) {
            found_nul = true;
            break;
        }
        if (c < 0x20u || c > 0x7Eu) return false;
        i++;
    }
    if (!found_nul || i == 0u) return false;
    if (out_len) *out_len = i;
    /* Reject non-zero smuggled trailing bytes after NUL */
    for (i++; i < cap; i++) {
        if (buf[i] != '\0') return false;
    }
    return true;
}

static void rail_comp__norm_code4(char out[4], const char *src)
{
    size_t i;
    memset(out, 0, 4u);
    if (!src) return;
    for (i = 0u; i < 3u && src[i] != '\0'; i++) {
        out[i] = src[i];
    }
}

static uint64_t rail_comp__sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

/* Exact portable ISO C11 128-bit (a * b) / d and (a * b) % d (zero overflow UB for ANY d) */
static bool rail_comp__muldivmod_u64(uint64_t a, uint64_t b, uint64_t d,
                                     uint64_t *q_out, uint64_t *r_out)
{
    uint64_t a_lo, a_hi, b_lo, b_hi;
    uint64_t p0, p1, p2, p3, mid, lo, hi;

    if (!q_out || !r_out || d == 0u) return false;
    if (a == 0u || b == 0u) {
        *q_out = 0u;
        *r_out = 0u;
        return true;
    }

    a_lo = a & 0xFFFFFFFFu;
    a_hi = a >> 32u;
    b_lo = b & 0xFFFFFFFFu;
    b_hi = b >> 32u;

    p0  = a_lo * b_lo;
    p1  = a_lo * b_hi;
    p2  = a_hi * b_lo;
    p3  = a_hi * b_hi;
    mid = (p0 >> 32u) + (p1 & 0xFFFFFFFFu) + (p2 & 0xFFFFFFFFu);
    lo  = (p0 & 0xFFFFFFFFu) | (mid << 32u);
    hi  = p3 + (p1 >> 32u) + (p2 >> 32u) + (mid >> 32u);

    if (hi == 0u) {
        *q_out = lo / d;
        *r_out = lo % d;
        return true;
    }
    if (hi >= d) return false; /* Quotient >= 2^64 overflows uint64_t */

    {
        uint64_t rem = hi;
        uint64_t q   = 0u;
        unsigned i;
        for (i = 0u; i < 64u; i++) {
            uint64_t carry = rem >> 63u;
            rem = (rem << 1u) | (lo >> 63u);
            lo <<= 1u;
            q  <<= 1u;
            if (carry != 0u || rem >= d) {
                rem -= d;
                q   |= 1u;
            }
        }
        *q_out = q;
        *r_out = rem;
    }
    return true;
}

static bool rail_comp__muldiv_ceil_i64(int64_t a, int64_t b, int64_t den, int64_t *out)
{
    uint64_t q = 0u, rem = 0u;
    if (!out || a < 0 || b < 0 || den <= 0) return false;
    if (!rail_comp__muldivmod_u64((uint64_t)a, (uint64_t)b, (uint64_t)den, &q, &rem)) {
        return false;
    }
    if (rem != 0u) {
        if (q >= (uint64_t)INT64_MAX) return false;
        q++;
    }
    if (q > (uint64_t)INT64_MAX) return false;
    *out = (int64_t)q;
    return true;
}

static const rail_comp_kek_entry_t *rail_comp__find_kek(const rail_comp_kek_ring_t *ring,
                                                        uint32_t version)
{
    uint32_t i;
    if (!ring) return NULL;
    for (i = 0u; i < ring->count && i < RAIL_COMP_KEK_RING_MAX; i++) {
        if (ring->entries[i].active && ring->entries[i].kek_version == version) {
            return &ring->entries[i];
        }
    }
    return NULL;
}

static void rail_comp__build_dek_aad(uint8_t aad[40],
                                     const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                     uint32_t kek_version,
                                     uint32_t dek_gen)
{
    static const uint8_t tag[16] = {
        'R','A','I','L','_','D','E','K','_','W','R','A','P','_','V','1'
    };
    memcpy(aad, tag, 16u);
    memcpy(aad + 16u, subject_id, 16u);
    rail_put_be32(aad + 32u, kek_version);
    rail_put_be32(aad + 36u, dek_gen);
}

static void rail_comp__build_pii_aad(uint8_t aad[38],
                                     const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                     uint16_t field_id,
                                     uint32_t dek_gen)
{
    static const uint8_t tag[16] = {
        'R','A','I','L','_','P','I','I','_','A','A','D','_','V','1', 0u
    };
    memcpy(aad, tag, 16u);
    memcpy(aad + 16u, subject_id, 16u);
    rail_put_be16(aad + 32u, field_id);
    rail_put_be32(aad + 34u, dek_gen);
}

static void rail_comp__build_op_totp_aad(uint8_t aad[28],
                                         uint64_t operator_id,
                                         const char entity_code[4])
{
    static const uint8_t tag[16] = {
        'R','A','I','L','_','O','P','_','T','O','T','P','_','V','1', 0u
    };
    memcpy(aad, tag, 16u);
    rail_put_be64(aad + 16u, operator_id);
    memcpy(aad + 24u, entity_code, 4u);
}

/* ========================================================================= */
/* 2. GDPR / UK GDPR / DUAA 2025 IMPLEMENTATION                              */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_comp_validate_lawful_basis(rail_data_category_t cat,
                                                    uint32_t basis_mask,
                                                    uint32_t subject_flags)
{
    uint32_t art6 = basis_mask & (RAIL_BASIS_CONTRACT | RAIL_BASIS_LEGAL_OBLIG |
                                  RAIL_BASIS_CONSENT | RAIL_BASIS_LEGIT_INTEREST |
                                  RAIL_BASIS_DUAA_RECOG_LI);
    uint32_t art9 = basis_mask & (RAIL_BASIS_ART9_EXPLICIT | RAIL_BASIS_ART9_SUB_PUB_INT);

    if (art6 == 0u) return RAIL_ERR_DENIED;

    /* Shredded subjects cannot accept new personal-data processing */
    if ((subject_flags & RAIL_SUBJ_FLAG_SHREDDED) != 0u &&
        cat != RAIL_CAT_FINANCIAL_LEDGER &&
        cat != RAIL_CAT_FINANCIAL_BOOKS &&
        cat != RAIL_CAT_SECURITY_AUDIT) {
        return RAIL_ERR_SHREDDED;
    }

    /* Art. 18 processing restriction blocks active processing except legal/audit */
    if ((subject_flags & RAIL_SUBJ_FLAG_RESTRICTED_ART18) != 0u &&
        cat != RAIL_CAT_FINANCIAL_LEDGER &&
        cat != RAIL_CAT_FINANCIAL_BOOKS &&
        cat != RAIL_CAT_SECURITY_AUDIT) {
        return RAIL_ERR_DENIED;
    }

    switch (cat) {
        case RAIL_CAT_MARKETING:
            if ((subject_flags & RAIL_SUBJ_FLAG_OBJECT_MARKETING) != 0u) return RAIL_ERR_DENIED;
            if ((basis_mask & RAIL_BASIS_CONSENT) == 0u) return RAIL_ERR_DENIED;
            return RAIL_OK;

        case RAIL_CAT_RAILCARD_DISABLED:
        case RAIL_CAT_PRM_ASSISTANCE:
            if (art9 == 0u) return RAIL_ERR_DENIED;
            return RAIL_OK;

        case RAIL_CAT_FINANCIAL_LEDGER:
        case RAIL_CAT_FINANCIAL_BOOKS:
            if ((basis_mask & RAIL_BASIS_LEGAL_OBLIG) == 0u) return RAIL_ERR_DENIED;
            return RAIL_OK;

        case RAIL_CAT_ACCOUNT_PII:
        case RAIL_CAT_RAILCARD_STANDARD:
        case RAIL_CAT_CONTACTLESS_TAP:
        case RAIL_CAT_SECURITY_AUDIT:
            return RAIL_OK;
    }
    return RAIL_ERR_INVALID;
}

RAIL_DEF rail_err_t rail_comp_adm_check(const rail_comp_adm_req_t *req, rail_comp_adm_res_t *out)
{
    bool excl = true;
    if (!req || !out) return RAIL_ERR_INVALID;

    out->allowed               = false;
    out->human_review_required = false;
    out->rule_ref              = "DENIED";

    /* DUAA 2025 Art. 22B & EU GDPR Art. 22(4): special-category data blocked without Art.9 */
    if (req->uses_special_category && !req->art9_explicit_consent) {
        rail_comp__shard_t *sh = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->adm_art9_blocks, 1u, excl);
        out->allowed               = false;
        out->human_review_required = true;
        out->rule_ref              = "DUAA_ART22B_SPECIAL_CAT_BLOCK";
        return RAIL_ERR_DENIED;
    }

    /* Subject exercised Art. 22C / Art. 22(3) human-intervention right */
    if ((req->subject_flags & RAIL_SUBJ_FLAG_ADM_HUMAN_ONLY) != 0u) {
        out->allowed               = false;
        out->human_review_required = true;
        out->rule_ref              = "ART22C_HUMAN_ONLY_PREF";
        return RAIL_ERR_DENIED;
    }

    if (req->jurisdiction == RAIL_JURIS_UK) {
        /* UK DUAA 2025 Art. 22A-22C: non-special-category ADM permitted with safeguards */
        if ((req->basis_mask & (RAIL_BASIS_CONTRACT | RAIL_BASIS_LEGAL_OBLIG |
                                RAIL_BASIS_CONSENT | RAIL_BASIS_LEGIT_INTEREST |
                                RAIL_BASIS_DUAA_RECOG_LI)) == 0u) {
            out->rule_ref = "DUAA_NO_LAWFUL_BASIS";
            return RAIL_ERR_DENIED;
        }
        out->allowed               = true;
        out->human_review_required = req->decision_is_adverse;
        out->rule_ref              = req->decision_is_adverse
                                         ? "DUAA_ART22C_ADVERSE_APPEAL_REQ"
                                         : "DUAA_ART22A_PERMITTED";
        return RAIL_OK;
    }

    /* EU GDPR Art. 22(2): strictly limited to contract or explicit consent */
    if ((req->basis_mask & (RAIL_BASIS_CONTRACT | RAIL_BASIS_CONSENT)) == 0u) {
        out->allowed               = false;
        out->human_review_required = true;
        out->rule_ref              = "EU_GDPR_ART22_RESTRICTED";
        return RAIL_ERR_DENIED;
    }
    out->allowed               = true;
    out->human_review_required = req->decision_is_adverse;
    out->rule_ref              = req->decision_is_adverse
                                     ? "EU_ART22_3_HUMAN_CONTEST_REQ"
                                     : "EU_ART22_2_PERMITTED";
    return RAIL_OK;
}

RAIL_DEF uint64_t rail_comp_retention_secs(rail_jurisdiction_t juris, rail_data_category_t cat)
{
    /* Fixed windows using 365.25 days per year, rounded up to whole days. */
    const uint64_t y6  = UINT64_C(2192) * RAIL_COMP_SEC_PER_DAY;
    const uint64_t y7  = UINT64_C(2557) * RAIL_COMP_SEC_PER_DAY;
    const uint64_t y8  = UINT64_C(2922) * RAIL_COMP_SEC_PER_DAY;
    const uint64_t y10 = UINT64_C(3653) * RAIL_COMP_SEC_PER_DAY;

    switch (cat) {
        case RAIL_CAT_FINANCIAL_LEDGER:
            switch (juris) {
                case RAIL_JURIS_UK: return y6;
                case RAIL_JURIS_NL: return y7;
                case RAIL_JURIS_DE: return y8;  /* BEG IV eff. Jan 1, 2025 */
                case RAIL_JURIS_FR: return y10;
                case RAIL_JURIS_EU: return y7;
            }
            return y7;

        case RAIL_CAT_FINANCIAL_BOOKS:
            switch (juris) {
                case RAIL_JURIS_UK: return y6;
                case RAIL_JURIS_NL: return y7;
                case RAIL_JURIS_DE: return y10; /* AO s.147 general ledger books */
                case RAIL_JURIS_FR: return y10;
                case RAIL_JURIS_EU: return y7;
            }
            return y7;

        case RAIL_CAT_ACCOUNT_PII:
        case RAIL_CAT_MARKETING:
            return UINT64_C(730) * RAIL_COMP_SEC_PER_DAY; /* 24 months */

        case RAIL_CAT_RAILCARD_STANDARD:
        case RAIL_CAT_RAILCARD_DISABLED:
            return UINT64_C(90) * RAIL_COMP_SEC_PER_DAY;  /* 90d post-expiry */

        case RAIL_CAT_PRM_ASSISTANCE:
            return UINT64_C(30) * RAIL_COMP_SEC_PER_DAY;  /* 30d post-travel */

        case RAIL_CAT_CONTACTLESS_TAP:
            return UINT64_C(395) * RAIL_COMP_SEC_PER_DAY; /* 13 months */

        case RAIL_CAT_SECURITY_AUDIT:
            return UINT64_C(365) * RAIL_COMP_SEC_PER_DAY; /* 12m PCI online */
    }
    return y7;
}

RAIL_DEF bool rail_comp_is_retention_expired(uint64_t ref_utc_ms,
                                             rail_jurisdiction_t juris,
                                             rail_data_category_t cat,
                                             uint64_t now_utc_ms)
{
    uint64_t ret_ms = rail_comp_retention_secs(juris, cat) * RAIL_COMP_MS_PER_SEC;
    if (now_utc_ms < ref_utc_ms) return false;
    return (now_utc_ms - ref_utc_ms) >= ret_ms;
}

RAIL_DEF uint64_t rail_comp_dsar_deadline_ms(uint64_t requested_utc_ms, uint64_t paused_ms)
{
    return rail_comp__sat_add_u64(rail_comp__sat_add_u64(requested_utc_ms, RAIL_COMP_DSAR_BASE_MS),
                                  paused_ms);
}

RAIL_DEF uint64_t rail_comp_duaa_complaint_ack_ms(uint64_t created_utc_ms)
{
    return rail_comp__sat_add_u64(created_utc_ms, RAIL_COMP_DUAA_COMPLAINT_MS);
}

/* ========================================================================= */
/* 3. 3-TIER CRYPTO-SHREDDING ENVELOPE IMPLEMENTATION                        */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_comp_kek_ring_init(rail_comp_kek_ring_t *ring,
                                            const uint8_t master_kek[RAIL_COMP_KEY_LEN],
                                            uint32_t kek_version,
                                            uint64_t now_utc_ms)
{
    static const uint8_t salt[] = "RAIL_COMP_SUBKEYS_V1";
    rail_err_t err;

    if (!ring || !master_kek || kek_version == 0u) return RAIL_ERR_INVALID;
    if (rail_comp__is_all_zero(master_kek, RAIL_COMP_KEY_LEN)) return RAIL_ERR_CRYPTO;

    memset(ring, 0, sizeof(*ring));
    ring->entries[0].kek_version         = kek_version;
    memcpy(ring->entries[0].kek, master_kek, RAIL_COMP_KEY_LEN);
    ring->entries[0].created_utc_ms      = now_utc_ms;
    ring->entries[0].rotate_after_utc_ms =
        rail_comp__sat_add_u64(now_utc_ms, UINT64_C(365) * RAIL_COMP_MS_PER_DAY);
    ring->entries[0].active              = true;
    ring->count                          = 1u;
    ring->active_version                 = kek_version;

    /* Derive cryptographically independent domain subkeys via HKDF-SHA256 */
    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, master_kek, RAIL_COMP_KEY_LEN,
                           (const uint8_t *)"tombstone", 9u,
                           ring->tombstone_key, RAIL_COMP_KEY_LEN);
    if (err != RAIL_OK) goto fail;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, master_kek, RAIL_COMP_KEY_LEN,
                           (const uint8_t *)"par_hmac", 8u,
                           ring->par_hmac_key, RAIL_COMP_KEY_LEN);
    if (err != RAIL_OK) goto fail;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, master_kek, RAIL_COMP_KEY_LEN,
                           (const uint8_t *)"audit_hmac", 10u,
                           ring->audit_hmac_key, RAIL_COMP_KEY_LEN);
    if (err != RAIL_OK) goto fail;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, master_kek, RAIL_COMP_KEY_LEN,
                           (const uint8_t *)"op_session", 10u,
                           ring->op_session_key, RAIL_COMP_KEY_LEN);
    if (err != RAIL_OK) goto fail;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, master_kek, RAIL_COMP_KEY_LEN,
                           (const uint8_t *)"op_view", 7u,
                           ring->op_view_key, RAIL_COMP_KEY_LEN);
    if (err != RAIL_OK) goto fail;

    ring->locked_in_ram = rail_mlock_mem(ring, sizeof(*ring));
    return RAIL_OK;

fail:
    rail_secure_zero(ring, sizeof(*ring));
    return err;
}

RAIL_DEF rail_err_t rail_comp_kek_ring_add_kek(rail_comp_kek_ring_t *ring,
                                               const uint8_t new_kek[RAIL_COMP_KEY_LEN],
                                               uint32_t new_version,
                                               uint64_t now_utc_ms,
                                               bool make_active)
{
    uint32_t idx;
    if (!ring || !new_kek || new_version == 0u) return RAIL_ERR_INVALID;
    if (rail_comp__is_all_zero(new_kek, RAIL_COMP_KEY_LEN)) return RAIL_ERR_CRYPTO;
    if (rail_comp__find_kek(ring, new_version) != NULL) return RAIL_ERR_CONFLICT;

    if (ring->count < RAIL_COMP_KEK_RING_MAX) {
        idx = ring->count++;
    } else {
        /* Evict oldest non-active entry (sentinel-free: active KEK can NEVER be evicted) */
        bool     found      = false;
        uint32_t oldest_idx = 0u;
        uint64_t oldest_ts  = 0u;
        uint32_t i;
        for (i = 0u; i < RAIL_COMP_KEK_RING_MAX; i++) {
            if (ring->entries[i].kek_version == ring->active_version) continue;
            if (!found || ring->entries[i].created_utc_ms < oldest_ts) {
                found      = true;
                oldest_ts  = ring->entries[i].created_utc_ms;
                oldest_idx = i;
            }
        }
        RAIL_CHECK(found);
        idx = oldest_idx;
        rail_secure_zero(&ring->entries[idx], sizeof(ring->entries[idx]));
    }

    ring->entries[idx].kek_version         = new_version;
    memcpy(ring->entries[idx].kek, new_kek, RAIL_COMP_KEY_LEN);
    ring->entries[idx].created_utc_ms      = now_utc_ms;
    ring->entries[idx].rotate_after_utc_ms =
        rail_comp__sat_add_u64(now_utc_ms, UINT64_C(365) * RAIL_COMP_MS_PER_DAY);
    ring->entries[idx].active              = true;
    if (make_active) ring->active_version = new_version;
    return RAIL_OK;
}

RAIL_DEF void rail_comp_kek_ring_destroy(rail_comp_kek_ring_t *ring)
{
    bool was_locked;
    if (!ring) return;
    was_locked = ring->locked_in_ram;
    rail_secure_zero(ring, sizeof(*ring));
    if (was_locked) (void)rail_munlock_mem(ring, sizeof(*ring));
}

/* Uninstrumented internal DEK wrap/unwrap so composite ops record AES-GCM ONCE */
static rail_err_t rail_comp__wrap_dek_raw(const rail_comp_kek_ring_t *ring,
                                          const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                          const uint8_t plain_dek[RAIL_COMP_KEY_LEN],
                                          uint32_t dek_gen,
                                          rail_jurisdiction_t juris,
                                          uint64_t now_utc_ms,
                                          rail_comp_wrapped_dek_t *out)
{
    const rail_comp_kek_entry_t *kek_ent;
    uint8_t                      aad[40];
    rail_comp_wrapped_dek_t      tmp;
    rail_err_t                   err;

    if (!ring || !subject_id || !plain_dek || !out || dek_gen == 0u) return RAIL_ERR_INVALID;
    if (rail_comp__is_all_zero(plain_dek, RAIL_COMP_KEY_LEN)) return RAIL_ERR_CRYPTO;

    kek_ent = rail_comp__find_kek(ring, ring->active_version);
    if (!kek_ent) return RAIL_ERR_NOT_FOUND;

    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.subject_id, subject_id, RAIL_COMP_UUID_LEN);
    tmp.kek_version     = kek_ent->kek_version;
    tmp.dek_gen         = dek_gen;
    tmp.created_utc_ms  = now_utc_ms;
    tmp.shredded_utc_ms = 0u;
    tmp.status          = (uint8_t)RAIL_DEK_ACTIVE;
    tmp.jurisdiction    = (uint8_t)juris;

    err = rail_csprng(tmp.wrap_iv, RAIL_COMP_IV_LEN);
    if (err != RAIL_OK) goto cleanup;

    rail_comp__build_dek_aad(aad, subject_id, tmp.kek_version, tmp.dek_gen);
    err = rail_aes256_gcm_encrypt(kek_ent->kek, tmp.wrap_iv,
                                  aad, sizeof(aad),
                                  plain_dek, RAIL_COMP_KEY_LEN,
                                  tmp.wrapped_dek, tmp.wrap_tag);
    if (err != RAIL_OK) goto cleanup;

    *out = tmp;
    err  = RAIL_OK;

cleanup:
    rail_secure_zero(aad, sizeof(aad));
    if (err != RAIL_OK) rail_secure_zero(&tmp, sizeof(tmp));
    return err;
}

static rail_err_t rail_comp__unwrap_dek_raw(const rail_comp_kek_ring_t *ring,
                                            const rail_comp_wrapped_dek_t *wrapped,
                                            uint8_t out_dek[RAIL_COMP_KEY_LEN])
{
    const rail_comp_kek_entry_t *kek_ent;
    uint8_t                      aad[40];
    rail_err_t                   err;

    if (!ring || !wrapped || !out_dek) return RAIL_ERR_INVALID;
    if (wrapped->status == (uint8_t)RAIL_DEK_SHREDDED ||
        rail_comp__is_all_zero(wrapped->wrapped_dek, RAIL_COMP_KEY_LEN)) {
        rail_secure_zero(out_dek, RAIL_COMP_KEY_LEN);
        return RAIL_ERR_SHREDDED;
    }

    kek_ent = rail_comp__find_kek(ring, wrapped->kek_version);
    if (!kek_ent) {
        rail_secure_zero(out_dek, RAIL_COMP_KEY_LEN);
        return RAIL_ERR_NOT_FOUND;
    }

    rail_comp__build_dek_aad(aad, wrapped->subject_id, wrapped->kek_version, wrapped->dek_gen);
    err = rail_aes256_gcm_decrypt(kek_ent->kek, wrapped->wrap_iv,
                                  aad, sizeof(aad),
                                  wrapped->wrapped_dek, RAIL_COMP_KEY_LEN,
                                  wrapped->wrap_tag, out_dek);
    rail_secure_zero(aad, sizeof(aad));
    if (err != RAIL_OK) {
        rail_secure_zero(out_dek, RAIL_COMP_KEY_LEN);
        err = RAIL_ERR_TAMPERED;
    }
    return err;
}

RAIL_DEF rail_err_t rail_comp_wrap_dek(const rail_comp_kek_ring_t *ring,
                                       const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                       const uint8_t plain_dek[RAIL_COMP_KEY_LEN],
                                       uint32_t dek_gen,
                                       rail_jurisdiction_t juris,
                                       uint64_t now_utc_ms,
                                       rail_comp_wrapped_dek_t *out)
{
    uint64_t   t0  = rail_cycles_start();
    rail_err_t err = rail_comp__wrap_dek_raw(ring, subject_id, plain_dek,
                                             dek_gen, juris, now_utc_ms, out);
    rail_metric_record(RAIL_METRIC_GDPR_AES_GCM, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_provision_dek(const rail_comp_kek_ring_t *ring,
                                            const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                            rail_jurisdiction_t juris,
                                            uint64_t now_utc_ms,
                                            rail_comp_wrapped_dek_t *out)
{
    uint64_t   t0 = rail_cycles_start();
    uint8_t    plain_dek[RAIL_COMP_KEY_LEN];
    rail_err_t err;

    if (!ring || !subject_id || !out) return RAIL_ERR_INVALID;
    err = rail_csprng(plain_dek, sizeof(plain_dek));
    if (err != RAIL_OK) goto cleanup;

    err = rail_comp__wrap_dek_raw(ring, subject_id, plain_dek, 1u, juris, now_utc_ms, out);

cleanup:
    rail_secure_zero(plain_dek, sizeof(plain_dek));
    rail_metric_record(RAIL_METRIC_GDPR_AES_GCM, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_unwrap_dek(const rail_comp_kek_ring_t *ring,
                                         const rail_comp_wrapped_dek_t *wrapped,
                                         uint8_t out_dek[RAIL_COMP_KEY_LEN])
{
    uint64_t   t0  = rail_cycles_start();
    rail_err_t err = rail_comp__unwrap_dek_raw(ring, wrapped, out_dek);
    rail_metric_record(RAIL_METRIC_GDPR_AES_GCM, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_rewrap_dek(const rail_comp_kek_ring_t *ring,
                                         rail_comp_wrapped_dek_t *wrapped)
{
    uint64_t                t0 = rail_cycles_start();
    uint8_t                 plain_dek[RAIL_COMP_KEY_LEN];
    rail_comp_wrapped_dek_t next;
    rail_err_t              err;

    if (!ring || !wrapped) return RAIL_ERR_INVALID;
    if (wrapped->status == (uint8_t)RAIL_DEK_SHREDDED) return RAIL_ERR_SHREDDED;
    if (wrapped->kek_version == ring->active_version) return RAIL_OK;

    err = rail_comp__unwrap_dek_raw(ring, wrapped, plain_dek);
    if (err != RAIL_OK) goto cleanup;

    err = rail_comp__wrap_dek_raw(ring, wrapped->subject_id, plain_dek, wrapped->dek_gen,
                                  (rail_jurisdiction_t)wrapped->jurisdiction,
                                  wrapped->created_utc_ms, &next);
    if (err != RAIL_OK) goto cleanup;

    *wrapped = next;

cleanup:
    rail_secure_zero(plain_dek, sizeof(plain_dek));
    rail_metric_record(RAIL_METRIC_GDPR_AES_GCM, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_encrypt_pii(const rail_comp_kek_ring_t *ring,
                                          const rail_comp_wrapped_dek_t *wrapped,
                                          uint16_t field_id,
                                          const uint8_t *plaintext,
                                          size_t pt_len,
                                          rail_comp_pii_blob_t *out_blob)
{
    uint64_t             t0 = rail_cycles_start();
    uint8_t              dek[RAIL_COMP_KEY_LEN];
    uint8_t              aad[38];
    rail_comp_pii_blob_t tmp;
    rail_err_t           err;

    if (!ring || !wrapped || !out_blob || (!plaintext && pt_len > 0u)) return RAIL_ERR_INVALID;
    if (pt_len > RAIL_COMP_PII_MAX_LEN) return RAIL_ERR_OVERFLOW;

    err = rail_comp__unwrap_dek_raw(ring, wrapped, dek);
    if (err != RAIL_OK) goto cleanup;

    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.subject_id, wrapped->subject_id, RAIL_COMP_UUID_LEN);
    tmp.dek_gen  = wrapped->dek_gen;
    tmp.field_id = field_id;
    tmp.ct_len   = (uint16_t)pt_len;

    err = rail_csprng(tmp.iv, RAIL_COMP_IV_LEN);
    if (err != RAIL_OK) goto cleanup;

    rail_comp__build_pii_aad(aad, wrapped->subject_id, field_id, wrapped->dek_gen);
    err = rail_aes256_gcm_encrypt(dek, tmp.iv, aad, sizeof(aad),
                                  plaintext, pt_len, tmp.ciphertext, tmp.tag);
    if (err != RAIL_OK) goto cleanup;

    *out_blob = tmp;
    err       = RAIL_OK;

cleanup:
    rail_secure_zero(dek, sizeof(dek));
    rail_secure_zero(aad, sizeof(aad));
    if (err != RAIL_OK) rail_secure_zero(&tmp, sizeof(tmp));
    rail_metric_record(RAIL_METRIC_GDPR_AES_GCM, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_decrypt_pii(const rail_comp_kek_ring_t *ring,
                                          const rail_comp_wrapped_dek_t *wrapped,
                                          const rail_comp_pii_blob_t *blob,
                                          uint8_t *out_pt,
                                          size_t out_cap,
                                          size_t *out_len)
{
    uint64_t   t0 = rail_cycles_start();
    uint8_t    dek[RAIL_COMP_KEY_LEN];
    uint8_t    aad[38];
    rail_err_t err;

    if (out_len) *out_len = 0u;
    if (!ring || !wrapped || !blob || (!out_pt && blob->ct_len > 0u)) return RAIL_ERR_INVALID;
    if (blob->ct_len > RAIL_COMP_PII_MAX_LEN) return RAIL_ERR_INVALID;
    if ((size_t)blob->ct_len > out_cap) return RAIL_ERR_NOMEM;

    if (wrapped->status == (uint8_t)RAIL_DEK_SHREDDED) {
        err = RAIL_ERR_SHREDDED;
        goto cleanup;
    }

    if (!rail_ct_equal(wrapped->subject_id, blob->subject_id, RAIL_COMP_UUID_LEN) ||
        wrapped->dek_gen != blob->dek_gen) {
        err = RAIL_ERR_TAMPERED;
        goto cleanup;
    }

    err = rail_comp__unwrap_dek_raw(ring, wrapped, dek);
    if (err != RAIL_OK) goto cleanup;

    rail_comp__build_pii_aad(aad, blob->subject_id, blob->field_id, blob->dek_gen);
    err = rail_aes256_gcm_decrypt(dek, blob->iv, aad, sizeof(aad),
                                  blob->ciphertext, (size_t)blob->ct_len,
                                  blob->tag, out_pt);
    if (err != RAIL_OK) {
        err = RAIL_ERR_TAMPERED;
        goto cleanup;
    }

    if (out_len) *out_len = (size_t)blob->ct_len;
    err = RAIL_OK;

cleanup:
    /* A reused caller buffer must not retain a previous passenger's data. */
    if (err != RAIL_OK && out_pt && out_cap) rail_secure_zero(out_pt, out_cap);
    rail_secure_zero(dek, sizeof(dek));
    rail_secure_zero(aad, sizeof(aad));
    rail_metric_record(RAIL_METRIC_GDPR_AES_GCM, t0);
    return err;
}

static rail_err_t rail_comp__compute_tombstone_hmac(const uint8_t key[RAIL_COMP_KEY_LEN],
                                                    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
                                                    uint64_t shredded_utc_ms,
                                                    uint64_t audit_seq,
                                                    uint8_t out_hmac[32])
{
    static const uint8_t dom[16] = {
        'R','A','I','L','_','S','H','R','E','D','_','T','M','B','1', 0u
    };
    uint8_t msg[48];
    memcpy(msg, dom, 16u);
    memcpy(msg + 16u, subject_id, 16u);
    rail_put_be64(msg + 32u, shredded_utc_ms);
    rail_put_be64(msg + 40u, audit_seq);
    return rail_hmac_sha256(key, RAIL_COMP_KEY_LEN, msg, sizeof(msg), out_hmac);
}

RAIL_DEF rail_err_t rail_comp_shred_dek(const rail_comp_kek_ring_t *ring,
                                        rail_comp_wrapped_dek_t *wrapped,
                                        uint64_t now_utc_ms,
                                        uint64_t audit_seq,
                                        rail_comp_shred_tombstone_t *out_tombstone)
{
    uint64_t   t0 = rail_cycles_start();
    rail_err_t err;

    if (!ring || !wrapped) return RAIL_ERR_INVALID;

    /* Permanently zero wrapped key material in-place */
    rail_secure_zero(wrapped->wrapped_dek, sizeof(wrapped->wrapped_dek));
    rail_secure_zero(wrapped->wrap_iv, sizeof(wrapped->wrap_iv));
    rail_secure_zero(wrapped->wrap_tag, sizeof(wrapped->wrap_tag));
    wrapped->status          = (uint8_t)RAIL_DEK_SHREDDED;
    wrapped->shredded_utc_ms = now_utc_ms;

    if (out_tombstone) {
        memset(out_tombstone, 0, sizeof(*out_tombstone));
        memcpy(out_tombstone->subject_id, wrapped->subject_id, RAIL_COMP_UUID_LEN);
        out_tombstone->shredded_utc_ms = now_utc_ms;
        out_tombstone->audit_seq       = audit_seq;
        err = rail_comp__compute_tombstone_hmac(ring->tombstone_key,
                                                out_tombstone->subject_id,
                                                now_utc_ms, audit_seq,
                                                out_tombstone->tombstone_hmac);
        if (err != RAIL_OK) return err;
    }

    rail_ctr_add(RAIL_CTR_GDPR_SHREDS, 1u);
    rail_metric_record(RAIL_METRIC_GDPR_CRYPTO_SHRED, t0);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_comp_verify_tombstone(const rail_comp_kek_ring_t *ring,
                                               const rail_comp_shred_tombstone_t *tomb)
{
    uint8_t    expect[32];
    rail_err_t err;
    if (!ring || !tomb) return RAIL_ERR_INVALID;
    err = rail_comp__compute_tombstone_hmac(ring->tombstone_key, tomb->subject_id,
                                            tomb->shredded_utc_ms, tomb->audit_seq, expect);
    if (err != RAIL_OK) return err;
    if (!rail_ct_equal(expect, tomb->tombstone_hmac, 32u)) {
        rail_secure_zero(expect, sizeof(expect));
        return RAIL_ERR_TAMPERED;
    }
    rail_secure_zero(expect, sizeof(expect));
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_comp_apply_tombstone(const rail_comp_kek_ring_t *ring,
                                              const rail_comp_shred_tombstone_t *tomb,
                                              rail_comp_wrapped_dek_t *wrapped)
{
    rail_err_t err;
    if (!ring || !tomb || !wrapped) return RAIL_ERR_INVALID;
    err = rail_comp_verify_tombstone(ring, tomb);
    if (err != RAIL_OK) return err;
    if (!rail_ct_equal(tomb->subject_id, wrapped->subject_id, RAIL_COMP_UUID_LEN)) {
        return RAIL_ERR_NOT_FOUND;
    }
    rail_secure_zero(wrapped->wrapped_dek, sizeof(wrapped->wrapped_dek));
    rail_secure_zero(wrapped->wrap_iv, sizeof(wrapped->wrap_iv));
    rail_secure_zero(wrapped->wrap_tag, sizeof(wrapped->wrap_tag));
    wrapped->status          = (uint8_t)RAIL_DEK_SHREDDED;
    wrapped->shredded_utc_ms = tomb->shredded_utc_ms;
    return RAIL_OK;
}

/* ========================================================================= */
/* 4. ART. 9 ZERO-RETENTION DISABLED PERSONS RAILCARD PROOF                  */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_comp_verify_railcard_proof(
    const uint8_t proof_hmac_key[RAIL_COMP_KEY_LEN],
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *railcard_code,
    uint32_t basis_mask,
    uint64_t art9_consent_id,
    uint8_t *transient_evidence,
    size_t evidence_len,
    uint64_t now_utc_ms,
    uint64_t expiry_utc_ms,
    rail_comp_railcard_proof_t *out_proof)
{
    uint64_t                   t0     = rail_cycles_start();
    bool                       locked = false;
    uint8_t                    doc_sha[32];
    uint8_t                    msg[80];
    rail_comp_railcard_proof_t tmp;
    char                       code4[4];
    bool                       is_disabled;
    rail_err_t                 err = RAIL_ERR_INVALID;

    if (transient_evidence && evidence_len > 0u) {
        locked = rail_mlock_mem(transient_evidence, evidence_len);
    }

    if (!proof_hmac_key || !subject_id || !railcard_code || !transient_evidence ||
        evidence_len < 8u || !out_proof || expiry_utc_ms <= now_utc_ms) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }

    rail_comp__norm_code4(code4, railcard_code);
    if (code4[0] == '\0') { err = RAIL_ERR_INVALID; goto cleanup; }

    is_disabled = (memcmp(code4, "DIS", 4u) == 0);
    err = rail_comp_validate_lawful_basis(
        is_disabled ? RAIL_CAT_RAILCARD_DISABLED : RAIL_CAT_RAILCARD_STANDARD,
        basis_mask, RAIL_SUBJ_FLAG_NONE);
    if (err != RAIL_OK) goto cleanup;

    if (is_disabled && art9_consent_id == 0u) {
        err = RAIL_ERR_DENIED;
        goto cleanup;
    }

    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.subject_id, subject_id, RAIL_COMP_UUID_LEN);
    memcpy(tmp.railcard_code, code4, 4u);
    tmp.basis_mask         = basis_mask;
    tmp.art9_consent_id    = is_disabled ? art9_consent_id : 0u;
    tmp.verified_utc_ms    = now_utc_ms;
    tmp.expiry_utc_ms      = expiry_utc_ms;
    tmp.purge_after_utc_ms =
        rail_comp__sat_add_u64(expiry_utc_ms, UINT64_C(90) * RAIL_COMP_MS_PER_DAY);
    if (is_disabled) {
        rail_comp__copy_cstr(tmp.apd_policy_ref, sizeof(tmp.apd_policy_ref), "APD-DPRC-2026");
    }

    err = rail_csprng(tmp.proof_salt, sizeof(tmp.proof_salt));
    if (err != RAIL_OK) goto cleanup;

    err = rail_sha256(transient_evidence, evidence_len, doc_sha);
    if (err != RAIL_OK) goto cleanup;

    /* msg = "RAIL_RC_V1\0"(11) + code4(4) + zero(1) + subject_id(16) + salt(16) + doc_sha(32) = 80B */
    memcpy(msg, "RAIL_RC_V1", 11u);
    memcpy(msg + 11u, code4, 4u);
    msg[15] = 0u;
    memcpy(msg + 16u, subject_id, 16u);
    memcpy(msg + 32u, tmp.proof_salt, 16u);
    memcpy(msg + 48u, doc_sha, 32u);

    err = rail_hmac_sha256(proof_hmac_key, RAIL_COMP_KEY_LEN, msg, sizeof(msg),
                           tmp.salted_proof_hmac);
    if (err != RAIL_OK) goto cleanup;

    *out_proof = tmp;
    err        = RAIL_OK;

cleanup:
    /* ZERO-RETENTION GUARANTEE: raw eligibility evidence wiped on EVERY path */
    if (transient_evidence && evidence_len > 0u) {
        rail_secure_zero(transient_evidence, evidence_len);
        if (locked) (void)rail_munlock_mem(transient_evidence, evidence_len);
    }
    rail_secure_zero(doc_sha, sizeof(doc_sha));
    rail_secure_zero(msg, sizeof(msg));
    rail_comp__rec_sub(RAIL_COMP_SUB_RAILCARD_ART9, t0);
    return err;
}

/* ========================================================================= */
/* 5. PCI-DSS v4.0.1 REDACTOR, PAR/PAN HMAC & HASH-CHAINED AUDIT LOG         */
/* ========================================================================= */

static bool rail_comp__is_digit(char c) { return c >= '0' && c <= '9'; }

static char rail_comp__ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static size_t rail_comp__scan_pan_impl(char *mut_text, const char *ro_text, size_t len)
{
    size_t redactions = 0u;
    size_t digit_cnt  = rail_comp__count_ascii_digits(ro_text, len);
    size_t i = 0u;

    /* Fast-path SIMD digit-count exit: <3 digits cannot hold PAN (13-19d) or CVV (3-4d) */
    if (digit_cnt < 3u) return 0u;

    /* Only run PAN Luhn scan when at least 13 ASCII digits exist in the buffer */
    if (digit_cnt >= 13u) {
        while (i < len) {
            if (!rail_comp__is_digit(ro_text[i])) { i++; continue; }
            /* Do not start inside an alphanumeric identifier */
            if (i > 0u && ((ro_text[i - 1u] >= '0' && ro_text[i - 1u] <= '9') ||
                           (ro_text[i - 1u] >= 'A' && ro_text[i - 1u] <= 'Z') ||
                           (ro_text[i - 1u] >= 'a' && ro_text[i - 1u] <= 'z'))) {
                i++;
                continue;
            }
            {
                char   digits[24];
                size_t pos[24];
                size_t dlen = 0u;
                size_t j    = i;
                bool   overflow_digits = false;

                while (j < len) {
                    char c = ro_text[j];
                    if (rail_comp__is_digit(c)) {
                        if (dlen < 20u) {
                            digits[dlen] = c;
                            pos[dlen]    = j;
                            dlen++;
                        } else {
                            overflow_digits = true;
                            break;
                        }
                        j++;
                    } else if ((c == '-' || c == ' ') && dlen > 0u &&
                               j + 1u < len && rail_comp__is_digit(ro_text[j + 1u])) {
                        j++;
                    } else {
                        break;
                    }
                }

                if (!overflow_digits && dlen >= 13u && dlen <= 19u && rail_luhn_check(digits, dlen)) {
                    redactions++;
                    if (mut_text) {
                        size_t k;
                        for (k = 0u; k + 4u < dlen; k++) {
                            mut_text[pos[k]] = '*';
                        }
                    }
                    i = j;
                    continue;
                }
                i = (j > i) ? j : (i + 1u);
            }
        }
    }

    /* Also scrub CVV/CVC/CID sensitive authentication values when mutating */
    if (mut_text) {
        for (i = 0u; i + 4u < len; i++) {
            char c0 = rail_comp__ascii_lower(mut_text[i]);
            char c1 = rail_comp__ascii_lower(mut_text[i + 1u]);
            char c2 = rail_comp__ascii_lower(mut_text[i + 2u]);
            if (c0 == 'c' && ((c1 == 'v' && (c2 == 'v' || c2 == 'c')) || (c1 == 'i' && c2 == 'd'))) {
                size_t k = i + 3u;
                size_t dstart, dcnt = 0u;
                if (k < len && (mut_text[k] == '2' || mut_text[k] == '"')) k++;
                while (k < len && (mut_text[k] == ':' || mut_text[k] == '=' ||
                                   mut_text[k] == ' ' || mut_text[k] == '"')) {
                    k++;
                }
                dstart = k;
                while (k < len && rail_comp__is_digit(mut_text[k]) && dcnt < 5u) {
                    dcnt++;
                    k++;
                }
                if (dcnt == 3u || dcnt == 4u) {
                    size_t m;
                    for (m = dstart; m < dstart + dcnt; m++) mut_text[m] = '*';
                    redactions++;
                    i = k;
                }
            }
        }
    }
    return redactions;
}

RAIL_DEF size_t rail_comp_redact_pan_in_text(char *text, size_t len)
{
    uint64_t t0 = rail_cycles_start();
    size_t   cnt;
    if (!text || len == 0u) return 0u;
    cnt = rail_comp__scan_pan_impl(text, text, len);
    if (cnt > 0u) {
        bool                excl = true;
        rail_comp__shard_t *sh   = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->pan_redactions, (uint64_t)cnt, excl);
    }
    rail_comp__rec_sub(RAIL_COMP_SUB_PAN_REDACT, t0);
    return cnt;
}

RAIL_DEF bool rail_comp_text_contains_pan(const char *text, size_t len)
{
    if (!text || len < 13u) return false;
    return rail_comp__scan_pan_impl(NULL, text, len) > 0u;
}

static rail_err_t rail_comp__keyed_domain_hmac(const uint8_t key[RAIL_COMP_KEY_LEN],
                                               const char *domain,
                                               size_t domain_len,
                                               const char *val,
                                               size_t val_len,
                                               uint8_t out[32])
{
    uint64_t   t0 = rail_cycles_start();
    uint8_t    buf[96];
    rail_err_t err;

    if (!key || !val || val_len == 0u || val_len > 64u || !out) return RAIL_ERR_INVALID;
    if (domain_len + val_len > sizeof(buf)) return RAIL_ERR_OVERFLOW;

    memcpy(buf, domain, domain_len);
    memcpy(buf + domain_len, val, val_len);
    err = rail_hmac_sha256(key, RAIL_COMP_KEY_LEN, buf, domain_len + val_len, out);
    rail_secure_zero(buf, sizeof(buf));
    rail_comp__rec_sub(RAIL_COMP_SUB_PAR_HMAC, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_par_hmac(const uint8_t par_key[RAIL_COMP_KEY_LEN],
                                       const char *par,
                                       size_t par_len,
                                       uint8_t out[32])
{
    /* Exact cross-module domain separator "RAIL_PAR_V1\0" (12 bytes incl. NUL) */
    static const char dom[12] = "RAIL_PAR_V1";
    return rail_comp__keyed_domain_hmac(par_key, dom, sizeof(dom), par, par_len, out);
}

RAIL_DEF rail_err_t rail_comp_pan_hmac(const uint8_t pan_key[RAIL_COMP_KEY_LEN],
                                       const char *pan,
                                       size_t pan_len,
                                       uint8_t out[32])
{
    static const char dom[16] = "RAIL_PCI_PAN_V1";
    return rail_comp__keyed_domain_hmac(pan_key, dom, sizeof(dom), pan, pan_len, out);
}

static rail_err_t rail_comp__audit_hash_canonical(const rail_comp_audit_entry_t *e,
                                                  uint8_t out_hash[32])
{
    uint8_t canon[136];
    rail_put_be64(canon +   0u, e->seq);
    rail_put_be64(canon +   8u, e->timestamp_ms);
    rail_put_be32(canon +  16u, e->event_type);
    rail_put_be32(canon +  20u, (uint32_t)e->outcome_err);
    memcpy(canon +  24u, e->actor_hmac,   32u);
    memcpy(canon +  56u, e->target_id,    16u);
    memcpy(canon +  72u, e->payload_hash, 32u);
    memcpy(canon + 104u, e->prev_hash,    32u);
    return rail_sha256(canon, sizeof(canon), out_hash);
}

RAIL_DEF rail_err_t rail_comp_audit_build(const uint8_t audit_hmac_key[RAIL_COMP_KEY_LEN],
                                          const uint8_t prev_hash[32],
                                          uint64_t seq,
                                          uint64_t timestamp_ms,
                                          rail_comp_audit_event_t event_type,
                                          rail_err_t outcome_err,
                                          const char *actor_id,
                                          size_t actor_len,
                                          const uint8_t target_id[RAIL_COMP_UUID_LEN],
                                          const void *payload,
                                          size_t payload_len,
                                          rail_comp_audit_entry_t *out_entry)
{
    uint64_t                t0 = rail_cycles_start();
    rail_comp_audit_entry_t e;
    uint8_t                 actor_buf[144];
    size_t                  eff_actor_len;
    rail_err_t              err;

    if (!audit_hmac_key || !prev_hash || !out_entry) return RAIL_ERR_INVALID;
    if ((!payload && payload_len > 0u) || (!actor_id && actor_len > 0u)) return RAIL_ERR_INVALID;

    memset(&e, 0, sizeof(e));
    e.seq          = seq;
    e.timestamp_ms = timestamp_ms;
    e.event_type   = (uint32_t)event_type;
    e.outcome_err  = (int32_t)outcome_err;
    memcpy(e.prev_hash, prev_hash, 32u);
    if (target_id) memcpy(e.target_id, target_id, RAIL_COMP_UUID_LEN);

    /* Pseudonymize actor identifier under domain-separated HMAC */
    eff_actor_len = (actor_len > 128u) ? 128u : actor_len;
    memcpy(actor_buf, "RAIL_ACTOR_V1", 14u);
    if (eff_actor_len > 0u) memcpy(actor_buf + 14u, actor_id, eff_actor_len);
    err = rail_hmac_sha256(audit_hmac_key, RAIL_COMP_KEY_LEN,
                           actor_buf, 14u + eff_actor_len, e.actor_hmac);
    rail_secure_zero(actor_buf, sizeof(actor_buf));
    if (err != RAIL_OK) return err;

    err = rail_sha256(payload ? payload : "", payload_len, e.payload_hash);
    if (err != RAIL_OK) return err;

    err = rail_comp__audit_hash_canonical(&e, e.entry_hash);
    if (err != RAIL_OK) return err;

    err = rail_hmac_sha256(audit_hmac_key, RAIL_COMP_KEY_LEN,
                           e.entry_hash, 32u, e.hmac_sig);
    if (err != RAIL_OK) return err;

    *out_entry = e;
    rail_comp__rec_sub(RAIL_COMP_SUB_AUDIT_CHAIN, t0);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_comp_audit_verify_chain(const uint8_t audit_hmac_key[RAIL_COMP_KEY_LEN],
                                                 const rail_comp_audit_entry_t *entries,
                                                 size_t count,
                                                 const uint8_t genesis_hash[32],
                                                 size_t *failed_index_out)
{
    uint64_t       t0 = rail_cycles_start();
    const uint8_t *expected_prev;
    size_t         i;

    if (!audit_hmac_key || !genesis_hash || (!entries && count > 0u)) return RAIL_ERR_INVALID;
    expected_prev = genesis_hash;

    for (i = 0u; i < count; i++) {
        uint8_t    calc_hash[32];
        uint8_t    calc_sig[32];
        rail_err_t err;

        if (i > 0u && entries[i].seq != entries[i - 1u].seq + 1u) {
            goto tamper;
        }
        if (!rail_ct_equal(entries[i].prev_hash, expected_prev, 32u)) {
            goto tamper;
        }
        err = rail_comp__audit_hash_canonical(&entries[i], calc_hash);
        if (err != RAIL_OK || !rail_ct_equal(calc_hash, entries[i].entry_hash, 32u)) {
            goto tamper;
        }
        err = rail_hmac_sha256(audit_hmac_key, RAIL_COMP_KEY_LEN,
                               entries[i].entry_hash, 32u, calc_sig);
        if (err != RAIL_OK || !rail_ct_equal(calc_sig, entries[i].hmac_sig, 32u)) {
            goto tamper;
        }
        expected_prev = entries[i].entry_hash;
    }

    rail_comp__rec_sub(RAIL_COMP_SUB_AUDIT_CHAIN, t0);
    return RAIL_OK;

tamper:
    {
        bool                excl = true;
        rail_comp__shard_t *sh   = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->audit_chain_errors, 1u, excl);
    }
    if (failed_index_out) *failed_index_out = i;
    rail_comp__rec_sub(RAIL_COMP_SUB_AUDIT_CHAIN, t0);
    return RAIL_ERR_TAMPERED;
}

/* ========================================================================= */
/* 6. UK NRCoT DELAY REPAY (15/30/60) & REG (EU) 2021/782 IMPLEMENTATION     */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_comp_calc_delay_repay(const rail_delay_repay_req_t *req,
                                               rail_delay_repay_res_t *out)
{
    uint64_t     t0 = rail_cycles_start();
    rail_money_t single_leg = 0;
    rail_money_t raw_payout = 0;
    rail_money_t cap_rem    = 0;
    rail_err_t   err        = RAIL_OK;

    if (!req || !out) return RAIL_ERR_INVALID;
    if (req->ticket_price_minor <= 0 || req->prior_paid_minor < 0) return RAIL_ERR_INVALID;

    memset(out, 0, sizeof(*out));
    out->payout_in_money = !req->wants_voucher;

    /* DUAA 2025 Art. 22B: special-category data must never enter automated claim scoring */
    if (req->uses_special_category) {
        bool                excl = true;
        rail_comp__shard_t *sh   = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->adm_art9_blocks, 1u, excl);
        out->approved              = false;
        out->human_review_required = true;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "DUAA_ART22B_ART9_BLOCK");
        err = RAIL_ERR_DENIED;
        goto done;
    }

    /* An unrecognised scheme cannot default to UK DR60 or a full refund. */
    if (req->regime < RAIL_REGIME_UK_DR15 || req->regime > RAIL_REGIME_EU_2021_782 ||
        req->ticket_kind < RAIL_TICKET_SINGLE || req->ticket_kind > RAIL_TICKET_FLEXI_SEASON) {
        err = RAIL_ERR_INVALID;
        goto done;
    }
    /* An abandoned journey refund and compensation for travel are mutually exclusive. */
    if (req->journey_abandoned && req->travelled_on_ticket) {
        err = RAIL_ERR_CONFLICT;
        goto done;
    }

    if (!rail_sub_i64(req->ticket_price_minor, req->prior_paid_minor, &cap_rem)) {
        err = RAIL_ERR_OVERFLOW;
        goto done;
    }
    if (cap_rem < 0) cap_rem = 0;

    /* Abandoned / cancelled journey -> full fee-free refund (NRCoT Cond.30 / EU Art.18) */
    if (req->journey_abandoned) {
        out->payout_minor      = cap_rem;
        out->refund_bps        = 10000u;
        out->approved          = (cap_rem > 0);
        out->zero_admin_fee    = true;
        out->payout_due_utc_ms = rail_comp__sat_add_u64(
            req->claim_utc_ms,
            (req->regime == RAIL_REGIME_EU_2021_782) ? RAIL_COMP_EU_PAYOUT_SLA_MS
                                                      : RAIL_COMP_UK_PAYOUT_SLA_MS);
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code),
                             "ABANDONED_FULL_REFUND_0FEE");
        goto done;
    }

    /* Compute single-leg base fare in exact minor units (ceiling favors passenger) */
    switch (req->ticket_kind) {
        case RAIL_TICKET_SINGLE:
            single_leg = req->ticket_price_minor;
            break;
        case RAIL_TICKET_RETURN:
            if (!rail_comp__muldiv_ceil_i64(req->ticket_price_minor, 1, 2, &single_leg)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            break;
        case RAIL_TICKET_SEASON_WEEKLY:
            if (!rail_comp__muldiv_ceil_i64(req->ticket_price_minor, 1, 10, &single_leg)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            break;
        case RAIL_TICKET_SEASON_MONTHLY:
            if (!rail_comp__muldiv_ceil_i64(req->ticket_price_minor, 1, 40, &single_leg)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            break;
        case RAIL_TICKET_SEASON_ANNUAL:
            if (!rail_comp__muldiv_ceil_i64(req->ticket_price_minor, 1, 464, &single_leg)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            break;
        case RAIL_TICKET_FLEXI_SEASON:
            if (!rail_comp__muldiv_ceil_i64(req->ticket_price_minor, 1, 16, &single_leg)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            break;
        default:
            err = RAIL_ERR_INVALID;
            goto done;
    }

    if (req->regime == RAIL_REGIME_EU_2021_782) {
        /* Regulation (EU) 2021/782 */
        rail_money_t eff_thresh = req->eu_min_threshold_minor;
        if (eff_thresh < 0) eff_thresh = 0;
        if (eff_thresh > RAIL_COMP_EU_MIN_THRESH_CAP) eff_thresh = RAIL_COMP_EU_MIN_THRESH_CAP;

        out->payout_due_utc_ms     = rail_comp__sat_add_u64(req->claim_utc_ms, RAIL_COMP_EU_PAYOUT_SLA_MS);
        out->self_reroute_eligible = (req->delay_minutes >= 60u && req->reroute_unoffered_100m);

        /* Art. 19(10): force majeure EXCLUDES railway staff strikes! */
        if (req->cause == RAIL_CAUSE_EXTREME_WEATHER ||
            req->cause == RAIL_CAUSE_THIRD_PARTY ||
            req->cause == RAIL_CAUSE_PASSENGER_FAULT) {
            out->approved              = false;
            out->human_review_required = true;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code),
                                 "EU_ART19_10_FORCE_MAJEURE");
            goto done;
        }

        if (req->delay_minutes >= 120u) {
            if (!rail_comp__muldiv_ceil_i64(single_leg, 50, 100, &raw_payout)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            out->refund_bps = (req->ticket_kind == RAIL_TICKET_RETURN) ? 2500u : 5000u;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "EU_ART19_50PCT");
        } else if (req->delay_minutes >= 60u) {
            if (!rail_comp__muldiv_ceil_i64(single_leg, 25, 100, &raw_payout)) {
                err = RAIL_ERR_OVERFLOW; goto done;
            }
            out->refund_bps = (req->ticket_kind == RAIL_TICKET_RETURN) ? 1250u : 2500u;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "EU_ART19_25PCT");
        } else {
            out->approved = false;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "EU_BELOW_60M");
            goto done;
        }

        if (raw_payout > cap_rem) raw_payout = cap_rem;
        if (raw_payout < eff_thresh) {
            out->payout_minor = 0;
            out->refund_bps   = 0u;
            out->approved     = false;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code),
                                 "EU_ART19_8_BELOW_MIN_THRESH");
            goto done;
        }
        out->payout_minor = raw_payout;
        out->approved     = (raw_payout > 0);
        goto done;
    }

    /* UK National Rail Conditions of Travel (NRCoT) Delay Repay 15 / 30 / 60 */
    out->payout_due_utc_ms = rail_comp__sat_add_u64(req->claim_utc_ms, RAIL_COMP_UK_PAYOUT_SLA_MS);

    if (req->claim_utc_ms < req->travel_utc_ms ||
        (req->claim_utc_ms - req->travel_utc_ms) > RAIL_COMP_UK_DR_WINDOW_MS) {
        out->approved              = false;
        out->human_review_required = true;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_DR_EXPIRED_28D");
        goto done;
    }

    /* UK Delay Repay is no-fault (weather/3rd-party/strikes all pay; only passenger fault excluded) */
    if (req->cause == RAIL_CAUSE_PASSENGER_FAULT) {
        out->approved              = false;
        out->human_review_required = true;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "PASSENGER_FAULT");
        goto done;
    }

    if (req->delay_minutes >= 120u) {
        if (req->ticket_kind == RAIL_TICKET_RETURN) {
            raw_payout      = req->ticket_price_minor; /* 100% of ENTIRE return ticket! */
            out->refund_bps = 10000u;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_DR_120M_100PCT_RET");
        } else {
            raw_payout      = single_leg;
            out->refund_bps = 10000u;
            rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_DR_120M_100PCT");
        }
    } else if (req->delay_minutes >= 60u) {
        raw_payout      = single_leg; /* 100% single / 50% return */
        out->refund_bps = (req->ticket_kind == RAIL_TICKET_RETURN) ? 5000u : 10000u;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_DR_60M");
    } else if (req->delay_minutes >= 30u &&
               (req->regime == RAIL_REGIME_UK_DR15 || req->regime == RAIL_REGIME_UK_DR30)) {
        if (!rail_comp__muldiv_ceil_i64(single_leg, 50, 100, &raw_payout)) {
            err = RAIL_ERR_OVERFLOW; goto done;
        }
        out->refund_bps = (req->ticket_kind == RAIL_TICKET_RETURN) ? 2500u : 5000u;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_DR_30M");
    } else if (req->delay_minutes >= 15u && req->regime == RAIL_REGIME_UK_DR15) {
        if (!rail_comp__muldiv_ceil_i64(single_leg, 25, 100, &raw_payout)) {
            err = RAIL_ERR_OVERFLOW; goto done;
        }
        out->refund_bps = (req->ticket_kind == RAIL_TICKET_RETURN) ? 1250u : 2500u;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_DR_15M");
    } else {
        out->approved = false;
        rail_comp__copy_cstr(out->reason_code, sizeof(out->reason_code), "UK_BELOW_THRESHOLD");
        goto done;
    }

    if (raw_payout > cap_rem) raw_payout = cap_rem;
    out->payout_minor = raw_payout;
    out->approved     = (raw_payout > 0);

done:
    rail_comp__rec_sub(RAIL_COMP_SUB_DELAY_REPAY, t0);
    return err;
}

RAIL_DEF rail_err_t rail_comp_validate_prm_request(rail_jurisdiction_t juris,
                                                   uint32_t basis_mask,
                                                   uint64_t now_utc_ms,
                                                   uint64_t departure_utc_ms,
                                                   rail_money_t surcharge_minor)
{
    uint64_t min_notice;
    rail_err_t err;

    /* Reg (EU) 2021/782 Art. 24 & UK Equality Act: PRM assistance MUST be 0 surcharge */
    if (surcharge_minor != 0) return RAIL_ERR_DENIED;
    err = rail_comp_validate_lawful_basis(RAIL_CAT_PRM_ASSISTANCE, basis_mask, RAIL_SUBJ_FLAG_NONE);
    if (err != RAIL_OK) return err;
    if (departure_utc_ms <= now_utc_ms) return RAIL_ERR_INVALID;

    min_notice = (juris == RAIL_JURIS_UK) ? RAIL_COMP_UK_PRM_NOTICE_MS : RAIL_COMP_EU_PRM_NOTICE_MS;
    if ((departure_utc_ms - now_utc_ms) < min_notice) return RAIL_ERR_INVALID;
    return RAIL_OK;
}

/* ========================================================================= */
/* 7. OPERATOR & RAILWAY OWNER PORTAL AUTH + ZERO-PII k-ANONYMITY FIREWALL   */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_op_hash_password(const char *password,
                                          size_t pw_len,
                                          uint32_t iterations,
                                          uint8_t out_salt[16],
                                          uint8_t out_hash[32])
{
    uint64_t   t0 = rail_cycles_start();
    uint32_t   iters = (iterations == 0u) ? RAIL_OP_DEFAULT_PBKDF2_ITERS : iterations;
    rail_err_t err;

    if (!password || !out_salt || !out_hash) return RAIL_ERR_INVALID;
    if (pw_len < RAIL_OP_MIN_PASSWORD_LEN) return RAIL_ERR_INVALID;

    err = rail_csprng(out_salt, 16u);
    if (err != RAIL_OK) return err;

    err = rail_pbkdf2_hmac_sha256(password, pw_len, out_salt, 16u, iters, out_hash, 32u);
    rail_metric_record(RAIL_METRIC_OP_AUTH_PBKDF2_TOTP, t0);
    return err;
}

RAIL_DEF rail_err_t rail_op_account_provision(rail_op_account_t *acct,
                                              const uint8_t kek[RAIL_COMP_KEY_LEN],
                                              uint64_t operator_id,
                                              const char *username,
                                              const char *entity_code,
                                              rail_op_role_t role,
                                              char *plaintext_pw,
                                              size_t pw_len,
                                              uint32_t pbkdf2_iters,
                                              const uint8_t *totp_secret,
                                              size_t totp_len)
{
    rail_op_account_t tmp;
    uint8_t           aad[28];
    uint32_t          iters = (pbkdf2_iters == 0u) ? RAIL_OP_DEFAULT_PBKDF2_ITERS : pbkdf2_iters;
    rail_err_t        err   = RAIL_ERR_INVALID;

    if (!acct || !kek || operator_id == 0u || !username || !entity_code || !plaintext_pw) {
        goto cleanup;
    }
    if (!username[0] || !entity_code[0] ||
        rail_comp__strnlen(username, sizeof(tmp.username)) >= sizeof(tmp.username) ||
        rail_comp__strnlen(entity_code, sizeof(tmp.entity_code)) >= sizeof(tmp.entity_code) ||
        role < RAIL_OP_ROLE_TOC || role > RAIL_OP_ROLE_GOV_OVERSIGHT) {
        goto cleanup;
    }
    if ((totp_secret == NULL) != (totp_len == 0u) || totp_len > sizeof(tmp.totp_secret_ct)) {
        goto cleanup;
    }

    memset(&tmp, 0, sizeof(tmp));
    tmp.operator_id  = operator_id;
    rail_comp__copy_cstr(tmp.username, sizeof(tmp.username), username);
    rail_comp__norm_code4(tmp.entity_code, entity_code);
    tmp.role         = role;
    tmp.pbkdf2_iters = iters;
    tmp.mfa_enabled  = (totp_secret != NULL);

    err = rail_op_hash_password(plaintext_pw, pw_len, iters, tmp.pw_salt, tmp.pw_hash);
    if (err != RAIL_OK) goto cleanup;

    if (totp_secret) {
        err = rail_csprng(tmp.totp_iv, RAIL_COMP_IV_LEN);
        if (err != RAIL_OK) goto cleanup;
        rail_comp__build_op_totp_aad(aad, tmp.operator_id, tmp.entity_code);
        err = rail_aes256_gcm_encrypt(kek, tmp.totp_iv, aad, sizeof(aad),
                                      totp_secret, totp_len,
                                      tmp.totp_secret_ct, tmp.totp_tag);
        if (err != RAIL_OK) goto cleanup;
        tmp.totp_secret_len = (uint8_t)totp_len;
    }

    *acct = tmp;
    err   = RAIL_OK;

cleanup:
    if (plaintext_pw && pw_len > 0u) rail_secure_zero(plaintext_pw, pw_len);
    rail_secure_zero(aad, sizeof(aad));
    if (err != RAIL_OK) rail_secure_zero(&tmp, sizeof(tmp));
    return err;
}

RAIL_DEF rail_err_t rail_op_authenticate(rail_op_account_t *acct_or_null,
                                         const uint8_t kek[RAIL_COMP_KEY_LEN],
                                         char *plaintext_pw,
                                         size_t pw_len,
                                         uint32_t totp_code,
                                         uint64_t now_utc_ms,
                                         rail_op_principal_t *out_principal)
{
    static const uint8_t dummy_salt[16] = {
        0x52,0x41,0x49,0x4C,0x5F,0x44,0x55,0x4D,
        0x4D,0x59,0x5F,0x53,0x41,0x4C,0x54,0x31
    };
    static const uint8_t dummy_hash[32] = { 0u };
    uint64_t       t0 = rail_cycles_start();
    uint8_t        derived[32] = { 0u };
    uint8_t        totp_secret[32];
    uint8_t        aad[28];
    const uint8_t *kdf_salt;
    const uint8_t *cmp_hash;
    const char    *kdf_pw;
    size_t         kdf_pw_len;
    uint32_t       kdf_iters;
    rail_err_t     kdf_rc;
    bool           ct_match;
    bool           pw_ok        = false;
    bool           totp_ok      = false;
    uint64_t       matched_step = 0u;
    rail_err_t     err          = RAIL_ERR_AUTH;

    if (!plaintext_pw || !out_principal) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }

    /*
     * Anti-enumeration constant-work PBKDF2: ALWAYS run full PBKDF2-HMAC-SHA256
     * BEFORE branching on account existence, pw_len < 12, or lockout state!
     * Eliminates the 100,000x short-password / locked-account timing oracle.
     */
    if (acct_or_null && acct_or_null->locked_until_utc_ms <= now_utc_ms) {
        kdf_salt  = acct_or_null->pw_salt;
        cmp_hash  = acct_or_null->pw_hash;
        kdf_iters = (acct_or_null->pbkdf2_iters == 0u)
                        ? RAIL_OP_DEFAULT_PBKDF2_ITERS
                        : acct_or_null->pbkdf2_iters;
    } else {
        kdf_salt  = dummy_salt;
        cmp_hash  = dummy_hash;
        kdf_iters = (acct_or_null && acct_or_null->pbkdf2_iters != 0u)
                        ? acct_or_null->pbkdf2_iters
                        : RAIL_OP_DEFAULT_PBKDF2_ITERS;
    }
    kdf_pw     = (pw_len > 0u) ? plaintext_pw : "x";
    kdf_pw_len = (pw_len > 0u) ? pw_len : 1u;

    kdf_rc   = rail_pbkdf2_hmac_sha256(kdf_pw, kdf_pw_len,
                                       kdf_salt, 16u, kdf_iters,
                                       derived, sizeof(derived));
    ct_match = rail_ct_equal(derived, cmp_hash, 32u);

    if (!acct_or_null) {
        rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
        err = RAIL_ERR_AUTH;
        goto cleanup;
    }

    /* Brute-force lockout gate (PCI-DSS Req 8.3.4) - evaluated AFTER constant-work KDF */
    if (acct_or_null->locked_until_utc_ms > now_utc_ms) {
        rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
        err = RAIL_ERR_LOCKED;
        goto cleanup;
    }

    /* Accounts awaiting enrollment cannot start a 2FA session. The oversight
     * role must use the separate hardware challenge flow. */
    if (!acct_or_null->mfa_enabled || acct_or_null->role < RAIL_OP_ROLE_TOC ||
        acct_or_null->role > RAIL_OP_ROLE_CLEARING_ADMIN) {
        rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
        err = RAIL_ERR_AUTH;
        goto cleanup;
    }

    pw_ok = (kdf_rc == RAIL_OK) && (pw_len >= RAIL_OP_MIN_PASSWORD_LEN) && ct_match;

    /* Always evaluate the second factor, even when the password was wrong. */
    if (kek && acct_or_null->totp_secret_len > 0u &&
        acct_or_null->totp_secret_len <= sizeof(totp_secret)) {
        rail_comp__build_op_totp_aad(aad, acct_or_null->operator_id,
                                     acct_or_null->entity_code);
        if (rail_aes256_gcm_decrypt(kek, acct_or_null->totp_iv, aad, sizeof(aad),
                                    acct_or_null->totp_secret_ct,
                                    (size_t)acct_or_null->totp_secret_len,
                                    acct_or_null->totp_tag, totp_secret) == RAIL_OK) {
            totp_ok = rail_totp_verify(totp_secret, (size_t)acct_or_null->totp_secret_len,
                                       now_utc_ms / RAIL_COMP_MS_PER_SEC,
                                       totp_code, 1u, &matched_step) &&
                      matched_step > acct_or_null->last_totp_step;
        }
    }

    if (!pw_ok || !totp_ok) {
        acct_or_null->failed_attempts++;
        rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
        if (acct_or_null->failed_attempts >= RAIL_OP_MAX_FAILED_ATTEMPTS) {
            acct_or_null->locked_until_utc_ms = rail_comp__sat_add_u64(now_utc_ms, RAIL_OP_LOCKOUT_MS);
            err = RAIL_ERR_LOCKED;
        } else {
            err = RAIL_ERR_AUTH;
        }
        goto cleanup;
    }

    /* Success: clear lockout, advance TOTP replay watermark, mint session principal */
    acct_or_null->failed_attempts     = 0u;
    acct_or_null->locked_until_utc_ms = 0u;
    acct_or_null->last_totp_step = matched_step;

    memset(out_principal, 0, sizeof(*out_principal));
    err = rail_csprng(out_principal->jti, sizeof(out_principal->jti));
    if (err != RAIL_OK) goto cleanup;

    out_principal->operator_id      = acct_or_null->operator_id;
    memcpy(out_principal->entity_code, acct_or_null->entity_code, 4u);
    out_principal->role             = acct_or_null->role;
    out_principal->mfa_verified     = acct_or_null->mfa_enabled;
    out_principal->issued_utc_ms    = now_utc_ms;
    out_principal->last_seen_utc_ms = now_utc_ms;
    out_principal->abs_exp_utc_ms   = rail_comp__sat_add_u64(now_utc_ms, RAIL_OP_SESSION_ABS_MS);

    rail_ctr_add(RAIL_CTR_OP_LOGINS_OK, 1u);
    err = RAIL_OK;

cleanup:
    if (plaintext_pw && pw_len > 0u) rail_secure_zero(plaintext_pw, pw_len);
    rail_secure_zero(derived, sizeof(derived));
    rail_secure_zero(totp_secret, sizeof(totp_secret));
    rail_secure_zero(aad, sizeof(aad));
    rail_metric_record(RAIL_METRIC_OP_AUTH_PBKDF2_TOTP, t0);
    return err;
}

/* Domain-separated session MAC via HKDF subkey: Gov 3FA vs Op 2FA cannot cross-verify */
static rail_err_t rail_comp__op_sess_mac(const uint8_t key[RAIL_COMP_KEY_LEN],
                                         bool is_gov_3fa,
                                         const uint8_t payload[RAIL_COMP__OP_SESS_BIN_LEN],
                                         uint8_t out_mac[32])
{
    static const uint8_t dom[16] = {
        'R','A','I','L','_','O','P','_','S','E','S','S','_','V','1', 0u
    };
    static const uint8_t info_gov[22] = {
        'r','a','i','l','-','g','o','v','3','f','a','-','s','e','s','s','i','o','n','-','v','1'
    };
    static const uint8_t info_op[18] = {
        'r','a','i','l','-','o','p','-','s','e','s','s','i','o','n','-','v','1'
    };
    uint8_t    subkey[RAIL_COMP_KEY_LEN];
    uint8_t    msg[16u + RAIL_COMP__OP_SESS_BIN_LEN];
    rail_err_t err;

    err = rail_hkdf_sha256(NULL, 0u, key, RAIL_COMP_KEY_LEN,
                           is_gov_3fa ? info_gov : info_op,
                           is_gov_3fa ? sizeof(info_gov) : sizeof(info_op),
                           subkey, sizeof(subkey));
    if (err != RAIL_OK) {
        rail_secure_zero(subkey, sizeof(subkey));
        return err;
    }

    memcpy(msg, dom, 16u);
    memcpy(msg + 16u, payload, RAIL_COMP__OP_SESS_BIN_LEN);
    err = rail_hmac_sha256(subkey, sizeof(subkey), msg, sizeof(msg), out_mac);
    rail_secure_zero(subkey, sizeof(subkey));
    rail_secure_zero(msg, sizeof(msg));
    return err;
}

RAIL_DEF rail_err_t rail_op_session_sign(const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
                                         const rail_op_principal_t *p,
                                         char *out_token,
                                         size_t out_cap,
                                         size_t *out_len)
{
    uint8_t    bin[RAIL_COMP__OP_SESS_BIN_LEN];
    uint8_t    mac[32];
    char       b64_p[96];
    char       b64_m[64];
    size_t     lp = 0u, lm = 0u, total;
    bool       is_gov;
    rail_err_t err;

    if (!op_session_key || !p || !out_token) return RAIL_ERR_INVALID;

    rail_put_be32(bin +  0u, RAIL_COMP__OP_SESS_VER);
    rail_put_be64(bin +  4u, p->operator_id);
    memcpy(bin + 12u, p->jti, 16u);
    memcpy(bin + 28u, p->entity_code, 4u);
    bin[32] = (uint8_t)p->role;
    bin[33] = p->mfa_verified ? 1u : 0u;
    bin[34] = 0u;
    bin[35] = 0u;
    rail_put_be64(bin + 36u, p->issued_utc_ms);
    rail_put_be64(bin + 44u, p->last_seen_utc_ms);
    rail_put_be64(bin + 52u, p->abs_exp_utc_ms);

    is_gov = (p->role == RAIL_OP_ROLE_GOV_OVERSIGHT);
    err = rail_comp__op_sess_mac(op_session_key, is_gov, bin, mac);
    if (err != RAIL_OK) return err;

    err = rail_b64url_encode(bin, sizeof(bin), b64_p, sizeof(b64_p), &lp);
    if (err != RAIL_OK) return err;
    err = rail_b64url_encode(mac, sizeof(mac), b64_m, sizeof(b64_m), &lm);
    if (err != RAIL_OK) return err;

    total = lp + 1u + lm;
    if (total + 1u > out_cap) return RAIL_ERR_NOMEM;

    memcpy(out_token, b64_p, lp);
    out_token[lp] = '.';
    memcpy(out_token + lp + 1u, b64_m, lm);
    out_token[total] = '\0';
    if (out_len) *out_len = total;
    return RAIL_OK;
}

static bool rail_comp__rev_check_principal(rail_op_revocation_set_t *rev,
                                           const uint8_t jti[16],
                                           uint64_t issued_utc_ms,
                                           uint64_t now_utc_ms)
{
    uint32_t i;
    bool     revoked = false;

    if (!rev || !rev->lock_initialized || !jti) return true;
    rail_mutex_lock(&rev->mu);

    if (rev->overflow_fail_closed) {
        revoked = true;
    } else if (rev->min_valid_issued_utc_ms > 0u &&
               issued_utc_ms <= rev->min_valid_issued_utc_ms) {
        revoked = true;
    } else {
        for (i = 0u; i < rev->count && i < RAIL_COMP_REVOCATION_CAP; i++) {
            if (rev->entries[i].exp_utc_ms >= now_utc_ms &&
                rail_ct_equal(rev->entries[i].jti, jti, 16u)) {
                revoked = true;
                break;
            }
        }
    }

    rail_mutex_unlock(&rev->mu);
    return revoked;
}

/* role_mode: 0 = infer from role (backward-compat), 1 = 2FA op only, 2 = 3FA gov only */
static rail_err_t rail_comp__session_verify_core(const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
                                                 rail_op_revocation_set_t *rev_or_null,
                                                 const char *token,
                                                 size_t token_len,
                                                 uint64_t now_utc_ms,
                                                 int role_mode,
                                                 rail_op_principal_t *out_p)
{
    uint64_t            t0 = rail_cycles_start();
    const char         *dot;
    size_t              lp, lm, bin_len = 0u, mac_len = 0u;
    uint8_t             bin[RAIL_COMP__OP_SESS_BIN_LEN];
    uint8_t             mac[32];
    uint8_t             expect_mac[32];
    rail_op_principal_t p;
    bool                verify_as_gov;
    rail_err_t          err = RAIL_ERR_AUTH;

    memset(expect_mac, 0, sizeof(expect_mac));
    if (!op_session_key || !token || token_len == 0u || !out_p) {
        return RAIL_ERR_INVALID;
    }

    dot = (const char *)memchr(token, '.', token_len);
    if (!dot) goto done;
    lp = (size_t)(dot - token);
    lm = token_len - lp - 1u;
    if (lp == 0u || lm == 0u) goto done;

    if (rail_b64url_decode(token, lp, bin, sizeof(bin), &bin_len) != RAIL_OK ||
        bin_len != RAIL_COMP__OP_SESS_BIN_LEN) {
        goto done;
    }
    if (rail_b64url_decode(dot + 1u, lm, mac, sizeof(mac), &mac_len) != RAIL_OK ||
        mac_len != 32u) {
        goto done;
    }

    if (role_mode == 2) {
        verify_as_gov = true;
    } else if (role_mode == 1) {
        verify_as_gov = false;
    } else {
        verify_as_gov = ((rail_op_role_t)bin[32] == RAIL_OP_ROLE_GOV_OVERSIGHT);
    }

    if (rail_comp__op_sess_mac(op_session_key, verify_as_gov, bin, expect_mac) != RAIL_OK) {
        goto done;
    }
    if (!rail_ct_equal(mac, expect_mac, 32u)) {
        err = RAIL_ERR_TAMPERED;
        goto done;
    }
    if (rail_get_be32(bin) != RAIL_COMP__OP_SESS_VER) goto done;

    memset(&p, 0, sizeof(p));
    p.operator_id      = rail_get_be64(bin +  4u);
    memcpy(p.jti, bin + 12u, 16u);
    memcpy(p.entity_code, bin + 28u, 4u);
    p.entity_code[3]   = '\0';
    p.role             = (rail_op_role_t)bin[32];
    p.mfa_verified     = (bin[33] != 0u);
    p.issued_utc_ms    = rail_get_be64(bin + 36u);
    p.last_seen_utc_ms = rail_get_be64(bin + 44u);
    p.abs_exp_utc_ms   = rail_get_be64(bin + 52u);

    if (p.role != RAIL_OP_ROLE_TOC &&
        p.role != RAIL_OP_ROLE_RAILWAY_OWNER &&
        p.role != RAIL_OP_ROLE_CLEARING_ADMIN &&
        p.role != RAIL_OP_ROLE_GOV_OVERSIGHT) {
        goto done;
    }
    if (role_mode == 2 && p.role != RAIL_OP_ROLE_GOV_OVERSIGHT) {
        err = RAIL_ERR_AUTH;
        goto done;
    }
    if (role_mode == 1 && p.role == RAIL_OP_ROLE_GOV_OVERSIGHT) {
        err = RAIL_ERR_AUTH;
        goto done;
    }
    if (!p.mfa_verified) {
        err = RAIL_ERR_AUTH;
        goto done;
    }
    if (now_utc_ms > p.abs_exp_utc_ms) { err = RAIL_ERR_AUTH; goto done; }
    if (p.role == RAIL_OP_ROLE_GOV_OVERSIGHT) {
        uint64_t gov_abs_cap = rail_comp__sat_add_u64(p.issued_utc_ms, RAIL_GOV_SESSION_ABS_MS);
        if (now_utc_ms > gov_abs_cap) {
            err = RAIL_ERR_AUTH;
            goto done;
        }
        if (now_utc_ms >= p.last_seen_utc_ms &&
            (now_utc_ms - p.last_seen_utc_ms) > RAIL_GOV_SESSION_IDLE_MS) {
            err = RAIL_ERR_AUTH;
            goto done;
        }
    } else if (now_utc_ms >= p.last_seen_utc_ms &&
               (now_utc_ms - p.last_seen_utc_ms) > RAIL_OP_SESSION_IDLE_MS) {
        err = RAIL_ERR_AUTH;
        goto done;
    }
    if (rev_or_null &&
        rail_comp__rev_check_principal(rev_or_null, p.jti, p.issued_utc_ms, now_utc_ms)) {
        err = RAIL_ERR_AUTH;
        goto done;
    }

    *out_p = p;
    err    = RAIL_OK;

done:
    rail_secure_zero(expect_mac, sizeof(expect_mac));
    rail_metric_record(RAIL_METRIC_OP_AUTH_PBKDF2_TOTP, t0);
    return err;
}

RAIL_DEF rail_err_t rail_op_session_verify(const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
                                           rail_op_revocation_set_t *rev_or_null,
                                           const char *token,
                                           size_t token_len,
                                           uint64_t now_utc_ms,
                                           rail_op_principal_t *out_p)
{
    return rail_comp__session_verify_core(op_session_key, rev_or_null,
                                          token, token_len, now_utc_ms, 0, out_p);
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_op_session_verify_strict(const rail_comp_kek_ring_t *kek_ring,
                                                              rail_op_revocation_set_t *rev,
                                                              const char *cookie,
                                                              size_t cookie_len,
                                                              uint64_t now_utc_ms,
                                                              bool expect_gov_3fa,
                                                              rail_op_principal_t *out_p)
{
    if (!kek_ring) return RAIL_ERR_INVALID;
    return rail_comp__session_verify_core(kek_ring->op_session_key, rev,
                                          cookie, cookie_len, now_utc_ms,
                                          expect_gov_3fa ? 2 : 1, out_p);
}

RAIL_DEF void rail_op_revocation_init(rail_op_revocation_set_t *rev)
{
    if (!rev) return;
    memset(rev, 0, sizeof(*rev));
    if (rail_mutex_init(&rev->mu) == RAIL_OK) {
        rev->lock_initialized = 1u;
    }
}

RAIL_DEF void rail_op_revocation_destroy(rail_op_revocation_set_t *rev)
{
    if (!rev) return;
    if (rev->lock_initialized) {
        rail_mutex_destroy(&rev->mu);
    }
    rail_secure_zero(rev, sizeof(*rev));
}

static uint32_t rail_comp__rev_sweep_locked(rail_op_revocation_set_t *rev, uint64_t now_utc_ms)
{
    uint32_t read_idx, write_idx = 0u, evicted = 0u;
    if (now_utc_ms == 0u) return 0u;
    for (read_idx = 0u; read_idx < rev->count && read_idx < RAIL_COMP_REVOCATION_CAP; read_idx++) {
        if (rev->entries[read_idx].exp_utc_ms < now_utc_ms) {
            evicted++;
        } else {
            if (write_idx != read_idx) {
                rev->entries[write_idx] = rev->entries[read_idx];
            }
            write_idx++;
        }
    }
    if (write_idx < rev->count) {
        rail_secure_zero(&rev->entries[write_idx],
                         (size_t)(rev->count - write_idx) * sizeof(rev->entries[0]));
    }
    rev->count = write_idx;
    /*
     * Never clear overflow_fail_closed until slots are available AND every
     * pre-watermark session has naturally passed its 8h absolute TTL!
     */
    if (rev->overflow_fail_closed &&
        rev->count < RAIL_COMP_REVOCATION_CAP &&
        rev->min_valid_issued_utc_ms > 0u &&
        now_utc_ms >= rail_comp__sat_add_u64(rev->min_valid_issued_utc_ms,
                                             RAIL_OP_SESSION_ABS_MS)) {
        rev->overflow_fail_closed = false;
    }
    return evicted;
}

RAIL_DEF uint32_t rail_op_revocation_sweep(rail_op_revocation_set_t *rev, uint64_t now_utc_ms)
{
    uint32_t evicted;
    if (!rev || !rev->lock_initialized || now_utc_ms == 0u) return 0u;
    rail_mutex_lock(&rev->mu);
    evicted = rail_comp__rev_sweep_locked(rev, now_utc_ms);
    rail_mutex_unlock(&rev->mu);
    return evicted;
}

RAIL_DEF rail_err_t rail_op_revoke_jti_at(rail_op_revocation_set_t *rev,
                                          const uint8_t jti[16],
                                          uint64_t exp_utc_ms,
                                          uint64_t now_utc_ms)
{
    uint32_t   i;
    rail_err_t err = RAIL_OK;

    if (!rev || !rev->lock_initialized || !jti) return RAIL_ERR_INVALID;
    rail_mutex_lock(&rev->mu);

    /* 1. Idempotent update if JTI already revoked */
    for (i = 0u; i < rev->count && i < RAIL_COMP_REVOCATION_CAP; i++) {
        if (rail_ct_equal(rev->entries[i].jti, jti, 16u)) {
            if (exp_utc_ms > rev->entries[i].exp_utc_ms) {
                rev->entries[i].exp_utc_ms = exp_utc_ms;
            }
            goto unlock;
        }
    }

    /* 2. Sweep expired JTIs first before allocating a slot */
    if (now_utc_ms > 0u) {
        (void)rail_comp__rev_sweep_locked(rev, now_utc_ms);
    }

    /* 3. Append if space exists; NEVER overwrite an unexpired revoked JTI! */
    if (rev->count < RAIL_COMP_REVOCATION_CAP) {
        memcpy(rev->entries[rev->count].jti, jti, 16u);
        rev->entries[rev->count].exp_utc_ms = exp_utc_ms;
        rev->count++;
    } else {
        /* Guarantee non-zero watermark even when legacy wrapper passes now_utc_ms == 0u */
        uint64_t wm = (now_utc_ms > 0u)
                          ? now_utc_ms
                          : ((exp_utc_ms > 0u) ? exp_utc_ms : 1u);
        if (wm > rev->min_valid_issued_utc_ms) {
            rev->min_valid_issued_utc_ms = wm;
        }
        rev->overflow_fail_closed = true;
        err = RAIL_ERR_NOMEM;
    }

unlock:
    rail_mutex_unlock(&rev->mu);
    return err;
}

RAIL_DEF void rail_op_revoke_jti(rail_op_revocation_set_t *rev,
                                 const uint8_t jti[16],
                                 uint64_t exp_utc_ms)
{
    rail_err_t rc = rail_op_revoke_jti_at(rev, jti, exp_utc_ms, 0u);
    (void)rc;
}

RAIL_DEF bool rail_op_is_jti_revoked(rail_op_revocation_set_t *rev,
                                     const uint8_t jti[16],
                                     uint64_t now_utc_ms)
{
    return rail_comp__rev_check_principal(rev, jti, UINT64_MAX, now_utc_ms);
}

RAIL_DEF rail_err_t rail_op_csrf_token(const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
                                       const uint8_t jti[16],
                                       char out_hex[65])
{
    static const uint8_t dom[16] = {
        'R','A','I','L','_','O','P','_','C','S','R','F','_','V','1', 0u
    };
    uint8_t    msg[32];
    uint8_t    mac[32];
    rail_err_t err;

    if (!op_session_key || !jti || !out_hex) return RAIL_ERR_INVALID;
    memcpy(msg, dom, 16u);
    memcpy(msg + 16u, jti, 16u);
    err = rail_hmac_sha256(op_session_key, RAIL_COMP_KEY_LEN, msg, sizeof(msg), mac);
    if (err != RAIL_OK) return err;
    (void)rail_hex_encode(mac, sizeof(mac), out_hex, 65u);
    rail_secure_zero(mac, sizeof(mac));
    return RAIL_OK;
}

RAIL_DEF bool rail_op_csrf_verify(const uint8_t op_session_key[RAIL_COMP_KEY_LEN],
                                  const uint8_t jti[16],
                                  const char *provided_hex,
                                  size_t provided_len)
{
    char expect[65];
    bool ok;
    if (!provided_hex || provided_len != 64u) return false;
    if (rail_op_csrf_token(op_session_key, jti, expect) != RAIL_OK) return false;
    ok = rail_ct_equal(expect, provided_hex, 64u);
    rail_secure_zero(expect, sizeof(expect));
    return ok;
}

RAIL_DEF rail_err_t rail_op_authorize_tenant(const rail_op_principal_t *principal,
                                             const char *req_entity_code)
{
    uint64_t t0 = rail_cycles_start();
    char     want[4];
    char     have[4];
    rail_err_t err;

    if (!principal || !req_entity_code || req_entity_code[0] == '\0' ||
        rail_comp__strnlen(req_entity_code, sizeof(want)) >= sizeof(want)) {
        return RAIL_ERR_INVALID;
    }
    if (!principal->mfa_verified || principal->role < RAIL_OP_ROLE_TOC ||
        principal->role > RAIL_OP_ROLE_GOV_OVERSIGHT) return RAIL_ERR_DENIED;

    if (principal->role == RAIL_OP_ROLE_CLEARING_ADMIN ||
        principal->role == RAIL_OP_ROLE_GOV_OVERSIGHT) {
        err = RAIL_OK;
        goto done;
    }

    rail_comp__norm_code4(want, req_entity_code);
    rail_comp__norm_code4(have, principal->entity_code);
    if (rail_ct_equal(want, have, 4u)) {
        err = RAIL_OK;
    } else {
        bool                excl = true;
        rail_comp__shard_t *sh   = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->tenant_violations, 1u, excl);
        err = RAIL_ERR_DENIED;
    }

done:
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return err;
}

RAIL_DEF rail_err_t rail_op_authorize_gov_readonly(const rail_op_principal_t *principal)
{
    if (!principal) return RAIL_ERR_INVALID;
    return (principal->role == RAIL_OP_ROLE_GOV_OVERSIGHT && principal->mfa_verified)
               ? RAIL_OK
               : RAIL_ERR_DENIED;
}

RAIL_DEF bool rail_op_can_mutate(const rail_op_principal_t *principal)
{
    if (!principal || !principal->mfa_verified) return false;
    switch (principal->role) {
        case RAIL_OP_ROLE_TOC:
        case RAIL_OP_ROLE_RAILWAY_OWNER:
        case RAIL_OP_ROLE_CLEARING_ADMIN:
            return true;
        case RAIL_OP_ROLE_GOV_OVERSIGHT:
            return false;
    }
    return false;
}

/* ---- 3FA UK Parliamentary Select Committee / Gov Oversight Implementation ---- */

static void rail_comp__build_hw_key_aad(uint8_t aad[68],
                                        const char username[48],
                                        const char entity_code[4])
{
    static const uint8_t tag[16] = {
        'R','A','I','L','_','O','P','_','H','W','K','E','Y','_','V','1'
    };
    char u_norm[48];
    char e_norm[4];
    memset(u_norm, 0, sizeof(u_norm));
    rail_comp__copy_cstr(u_norm, sizeof(u_norm), username);
    rail_comp__norm_code4(e_norm, entity_code);
    memcpy(aad, tag, 16u);
    memcpy(aad + 16u, u_norm, 48u);
    memcpy(aad + 64u, e_norm, 4u);
}

static rail_err_t rail_comp__decrypt_with_kek_ring(const rail_comp_kek_ring_t *ring,
                                                   uint32_t pref_version,
                                                   const uint8_t iv[RAIL_COMP_IV_LEN],
                                                   const uint8_t *aad,
                                                   size_t aad_len,
                                                   const uint8_t *ct,
                                                   size_t ct_len,
                                                   const uint8_t tag[RAIL_COMP_TAG_LEN],
                                                   uint8_t *out_pt)
{
    const rail_comp_kek_entry_t *ent;
    uint32_t                     i;
    uint32_t                     first_ver = (pref_version != 0u) ? pref_version
                                                                  : ring->active_version;

    ent = rail_comp__find_kek(ring, first_ver);
    if (ent && rail_aes256_gcm_decrypt(ent->kek, iv, aad, aad_len, ct, ct_len, tag, out_pt) == RAIL_OK) {
        return RAIL_OK;
    }
    for (i = 0u; i < ring->count && i < RAIL_COMP_KEK_RING_MAX; i++) {
        if (!ring->entries[i].active || ring->entries[i].kek_version == first_ver) continue;
        if (rail_aes256_gcm_decrypt(ring->entries[i].kek, iv, aad, aad_len,
                                    ct, ct_len, tag, out_pt) == RAIL_OK) {
            return RAIL_OK;
        }
    }
    rail_secure_zero(out_pt, ct_len);
    return RAIL_ERR_CRYPTO;
}

RAIL_DEF rail_err_t rail_op_account_set_hw_key(const rail_comp_kek_ring_t *kek_ring,
                                               rail_op_account_t *acct,
                                               const uint8_t hw_key[RAIL_COMP_KEY_LEN])
{
    const rail_comp_kek_entry_t *kek_ent;
    uint8_t                      aad[68];
    uint8_t                      nonce[RAIL_COMP_IV_LEN];
    uint8_t                      ct[RAIL_COMP_KEY_LEN];
    uint8_t                      tag[RAIL_COMP_TAG_LEN];
    rail_err_t                   err = RAIL_ERR_INVALID;

    if (!kek_ring || !acct || !hw_key) return RAIL_ERR_INVALID;
    if (rail_comp__is_all_zero(hw_key, RAIL_COMP_KEY_LEN)) return RAIL_ERR_CRYPTO;

    kek_ent = rail_comp__find_kek(kek_ring, kek_ring->active_version);
    if (!kek_ent) return RAIL_ERR_NOT_FOUND;

    err = rail_csprng(nonce, sizeof(nonce));
    if (err != RAIL_OK) goto cleanup;

    rail_comp__build_hw_key_aad(aad, acct->username, acct->entity_code);
    err = rail_aes256_gcm_encrypt(kek_ent->kek, nonce, aad, sizeof(aad),
                                  hw_key, RAIL_COMP_KEY_LEN, ct, tag);
    if (err != RAIL_OK) goto cleanup;

    memcpy(acct->hw_key_nonce, nonce, sizeof(nonce));
    memcpy(acct->hw_key_ct, ct, sizeof(ct));
    memcpy(acct->hw_key_tag, tag, sizeof(tag));
    acct->hw_key_kek_version = kek_ent->kek_version;
    acct->has_hw_key         = true;
    err = RAIL_OK;

cleanup:
    rail_secure_zero(aad, sizeof(aad));
    rail_secure_zero(nonce, sizeof(nonce));
    rail_secure_zero(ct, sizeof(ct));
    rail_secure_zero(tag, sizeof(tag));
    return err;
}

RAIL_DEF void rail_gov_3fa_replay_init(rail_gov_3fa_replay_ring_t *ring)
{
    if (!ring) return;
    memset(ring, 0, sizeof(*ring));
    if (rail_mutex_init(&ring->mu) == RAIL_OK) {
        ring->mu_inited = true;
    }
}

RAIL_DEF void rail_gov_3fa_replay_destroy(rail_gov_3fa_replay_ring_t *ring)
{
    if (!ring) return;
    if (ring->mu_inited) {
        rail_mutex_destroy(&ring->mu);
    }
    rail_secure_zero(ring, sizeof(*ring));
}

static rail_err_t rail_comp__gov_chal_mac(const rail_comp_kek_ring_t *kek_ring,
                                          const rail_gov_3fa_challenge_t *ch,
                                          uint8_t out_mac[32])
{
    static const uint8_t dom[16] = {
        'R','A','I','L','_','G','O','V','_','C','H','A','L','_','V','1'
    };
    uint8_t msg[96];
    char    u_norm[48];

    memset(u_norm, 0, sizeof(u_norm));
    rail_comp__copy_cstr(u_norm, sizeof(u_norm), ch->username);
    memcpy(msg, dom, 16u);
    memcpy(msg + 16u, ch->challenge, 16u);
    memcpy(msg + 32u, u_norm, 48u);
    rail_put_be64(msg + 80u, ch->issued_utc_ms);
    rail_put_be64(msg + 88u, ch->expires_utc_ms);
    return rail_hmac_sha256(kek_ring->op_session_key, RAIL_COMP_KEY_LEN,
                            msg, sizeof(msg), out_mac);
}

RAIL_DEF rail_err_t rail_gov_3fa_issue_challenge(const rail_comp_kek_ring_t *kek_ring,
                                                 const char *username,
                                                 uint64_t now_utc_ms,
                                                 rail_gov_3fa_challenge_t *out_ch)
{
    rail_gov_3fa_challenge_t tmp;
    size_t                   ulen;
    rail_err_t               err;

    if (!kek_ring || !username || !out_ch) return RAIL_ERR_INVALID;
    ulen = rail_comp__strnlen(username, sizeof(tmp.username));
    if (ulen == 0u || ulen >= sizeof(tmp.username)) return RAIL_ERR_INVALID;

    memset(&tmp, 0, sizeof(tmp));
    err = rail_csprng(tmp.challenge, sizeof(tmp.challenge));
    if (err != RAIL_OK) return err;

    (void)rail_hex_encode(tmp.challenge, sizeof(tmp.challenge),
                          tmp.challenge_hex, sizeof(tmp.challenge_hex));
    memcpy(tmp.username, username, ulen);
    tmp.username[ulen] = '\0';
    tmp.issued_utc_ms  = now_utc_ms;
    tmp.expires_utc_ms = rail_comp__sat_add_u64(now_utc_ms, RAIL_GOV_3FA_CHALLENGE_TTL_MS);

    err = rail_comp__gov_chal_mac(kek_ring, &tmp, tmp.mac);
    if (err != RAIL_OK) {
        rail_secure_zero(&tmp, sizeof(tmp));
        return err;
    }
    *out_ch = tmp;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_gov_3fa_compute_hw_proof(const uint8_t hw_key[RAIL_COMP_KEY_LEN],
                                                  const uint8_t challenge[16],
                                                  const char *username,
                                                  const char *entity_code,
                                                  uint8_t out_proof[32])
{
    static const char prefix[14] = {
        'U','K','-','G','O','V','-','3','F','A','-','V','1',':'
    };
    uint8_t    msg[96];
    size_t     ulen, elen, pos = 0u;
    rail_err_t err;

    if (!hw_key || !challenge || !username || !entity_code || !out_proof) {
        return RAIL_ERR_INVALID;
    }
    ulen = rail_comp__strnlen(username, 48u);
    elen = rail_comp__strnlen(entity_code, 4u);
    if (ulen == 0u || ulen >= 48u || elen == 0u || elen > 3u) return RAIL_ERR_INVALID;
    if (sizeof(prefix) + 16u + 1u + ulen + 1u + elen > sizeof(msg)) return RAIL_ERR_OVERFLOW;

    memcpy(msg + pos, prefix, sizeof(prefix)); pos += sizeof(prefix);
    memcpy(msg + pos, challenge, 16u);         pos += 16u;
    msg[pos++] = (uint8_t)':';
    memcpy(msg + pos, username, ulen);         pos += ulen;
    msg[pos++] = (uint8_t)':';
    memcpy(msg + pos, entity_code, elen);      pos += elen;

    err = rail_hmac_sha256(hw_key, RAIL_COMP_KEY_LEN, msg, pos, out_proof);
    rail_secure_zero(msg, sizeof(msg));
    return err;
}

/* Atomically check-and-insert challenge nonce; FAILS CLOSED if uninitialized or saturated */
static bool rail_comp__gov_replay_consume(rail_gov_3fa_replay_ring_t *ring,
                                          const uint8_t challenge[16],
                                          uint64_t expires_utc_ms,
                                          uint64_t now_utc_ms)
{
    uint32_t i;
    uint32_t free_slot = RAIL_GOV_3FA_REPLAY_CAP;
    bool     accepted  = false;

    /* Fail closed: NEVER run replay ring unlocked! */
    if (!ring || !ring->mu_inited || !challenge) return false;
    rail_mutex_lock(&ring->mu);

    for (i = 0u; i < RAIL_GOV_3FA_REPLAY_CAP; i++) {
        if (ring->seen_exp[i] >= now_utc_ms && ring->seen_exp[i] > 0u) {
            if (rail_ct_equal(ring->seen[i], challenge, 16u)) {
                goto unlock; /* Replay detected! */
            }
        } else if (free_slot == RAIL_GOV_3FA_REPLAY_CAP) {
            free_slot = i;
        }
    }

    if (free_slot < RAIL_GOV_3FA_REPLAY_CAP) {
        memcpy(ring->seen[free_slot], challenge, 16u);
        ring->seen_exp[free_slot] = expires_utc_ms;
        ring->cursor              = (free_slot + 1u) % RAIL_GOV_3FA_REPLAY_CAP;
        accepted                  = true;
    }

unlock:
    rail_mutex_unlock(&ring->mu);
    return accepted;
}

RAIL_DEF rail_err_t rail_gov_3fa_verify_full(const rail_comp_kek_ring_t *kek_ring,
                                             rail_gov_3fa_replay_ring_t *replay_ring,
                                             const rail_op_account_t *acct_or_null,
                                             const rail_gov_3fa_challenge_t *ch,
                                             const char *plaintext_pw,
                                             size_t pw_len,
                                             uint32_t totp_code,
                                             const uint8_t hw_proof[32],
                                             uint64_t now_utc_ms,
                                             uint64_t *out_totp_step)
{
    static const uint8_t dummy_salt[16] = {
        0x52,0x41,0x49,0x4C,0x5F,0x47,0x4F,0x56,
        0x5F,0x33,0x46,0x41,0x5F,0x53,0x4C,0x54
    };
    static const uint8_t dummy_hash[32] = { 0u };
    uint64_t       t0 = rail_cycles_start();
    uint8_t        derived[32];
    uint8_t        totp_secret[32];
    uint8_t        hw_key[RAIL_COMP_KEY_LEN];
    uint8_t        expect_proof[32];
    uint8_t        expect_mac[32];
    uint8_t        totp_aad[28];
    uint8_t        hw_aad[68];
    char           expect_hex[33];
    char           acct_u[48];
    char           chal_u[48];
    const uint8_t *kdf_salt;
    const uint8_t *cmp_hash;
    const char    *kdf_pw;
    size_t         kdf_pw_len;
    uint32_t       kdf_iters;
    rail_err_t     kdf_rc;
    bool           ct_pw_match;
    bool           pw_ok        = false;
    bool           totp_ok      = false;
    bool           chal_ok      = false;
    bool           hw_ok        = false;
    uint64_t       matched_step = 0u;
    rail_err_t     err          = RAIL_ERR_AUTH;

    memset(derived, 0, sizeof(derived));
    memset(totp_secret, 0, sizeof(totp_secret));
    memset(hw_key, 0, sizeof(hw_key));
    memset(expect_proof, 0, sizeof(expect_proof));
    memset(expect_mac, 0, sizeof(expect_mac));
    memset(totp_aad, 0, sizeof(totp_aad));
    memset(hw_aad, 0, sizeof(hw_aad));

    if (!kek_ring || !replay_ring || !ch || !plaintext_pw || !hw_proof) {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }

    /* Factor 1: Constant-work PBKDF2 parity BEFORE branching on user/role/lockout.
     * Non-GOV_OVERSIGHT accounts are treated identically to unknown users (dummy
     * PBKDF2 + RAIL_ERR_AUTH; NEVER leaks RAIL_ERR_LOCKED or TOC pbkdf2_iters). */
    {
        bool is_gov_acct = (acct_or_null != NULL &&
                            acct_or_null->role == RAIL_OP_ROLE_GOV_OVERSIGHT);
        if (is_gov_acct && acct_or_null->locked_until_utc_ms <= now_utc_ms) {
            kdf_salt  = acct_or_null->pw_salt;
            cmp_hash  = acct_or_null->pw_hash;
            kdf_iters = (acct_or_null->pbkdf2_iters == 0u)
                            ? RAIL_OP_DEFAULT_PBKDF2_ITERS
                            : acct_or_null->pbkdf2_iters;
        } else {
            kdf_salt  = dummy_salt;
            cmp_hash  = dummy_hash;
            kdf_iters = (is_gov_acct && acct_or_null->pbkdf2_iters != 0u)
                            ? acct_or_null->pbkdf2_iters
                            : RAIL_OP_DEFAULT_PBKDF2_ITERS;
        }
        kdf_pw     = (pw_len > 0u) ? plaintext_pw : "x";
        kdf_pw_len = (pw_len > 0u) ? pw_len : 1u;

        kdf_rc      = rail_pbkdf2_hmac_sha256(kdf_pw, kdf_pw_len,
                                              kdf_salt, 16u, kdf_iters,
                                              derived, sizeof(derived));
        ct_pw_match = rail_ct_equal(derived, cmp_hash, 32u);

        if (!is_gov_acct) {
            rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
            err = RAIL_ERR_AUTH;
            goto cleanup;
        }
        if (acct_or_null->locked_until_utc_ms > now_utc_ms) {
            rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
            err = RAIL_ERR_LOCKED;
            goto cleanup;
        }
    }

    pw_ok = (kdf_rc == RAIL_OK) &&
            (pw_len >= RAIL_OP_MIN_PASSWORD_LEN) &&
            ct_pw_match;

    /* Factor 2: RFC 6238 TOTP + monotonic anti-replay step */
    if (acct_or_null->mfa_enabled &&
        acct_or_null->totp_secret_len > 0u &&
        acct_or_null->totp_secret_len <= sizeof(totp_secret)) {
        rail_comp__build_op_totp_aad(totp_aad, acct_or_null->operator_id,
                                     acct_or_null->entity_code);
        if (rail_comp__decrypt_with_kek_ring(kek_ring, kek_ring->active_version,
                                             acct_or_null->totp_iv,
                                             totp_aad, sizeof(totp_aad),
                                             acct_or_null->totp_secret_ct,
                                             (size_t)acct_or_null->totp_secret_len,
                                             acct_or_null->totp_tag,
                                             totp_secret) == RAIL_OK) {
            if (rail_totp_verify(totp_secret, (size_t)acct_or_null->totp_secret_len,
                                 now_utc_ms / RAIL_COMP_MS_PER_SEC,
                                 totp_code, 1u, &matched_step)) {
                totp_ok = (matched_step > acct_or_null->last_totp_step);
            }
        }
    }

    /* Factor 3: HMAC-authenticated unexpired challenge + hardware key proof */
    memset(acct_u, 0, sizeof(acct_u));
    memset(chal_u, 0, sizeof(chal_u));
    rail_comp__copy_cstr(acct_u, sizeof(acct_u), acct_or_null->username);
    rail_comp__copy_cstr(chal_u, sizeof(chal_u), ch->username);
    (void)rail_hex_encode(ch->challenge, sizeof(ch->challenge), expect_hex, sizeof(expect_hex));

    if (rail_comp__gov_chal_mac(kek_ring, ch, expect_mac) == RAIL_OK) {
        bool mac_ok   = rail_ct_equal(expect_mac, ch->mac, 32u);
        bool hex_ok   = rail_ct_equal(expect_hex, ch->challenge_hex, 32u);
        bool user_ok  = rail_ct_equal(acct_u, chal_u, sizeof(acct_u));
        bool time_ok  = (now_utc_ms >= ch->issued_utc_ms) &&
                        (now_utc_ms <= ch->expires_utc_ms) &&
                        ((ch->expires_utc_ms - ch->issued_utc_ms) <= RAIL_GOV_3FA_CHALLENGE_TTL_MS);
        chal_ok = mac_ok && hex_ok && user_ok && time_ok;
    }

    if (acct_or_null->has_hw_key) {
        rail_comp__build_hw_key_aad(hw_aad, acct_or_null->username, acct_or_null->entity_code);
        if (rail_comp__decrypt_with_kek_ring(kek_ring, acct_or_null->hw_key_kek_version,
                                             acct_or_null->hw_key_nonce,
                                             hw_aad, sizeof(hw_aad),
                                             acct_or_null->hw_key_ct,
                                             RAIL_COMP_KEY_LEN,
                                             acct_or_null->hw_key_tag,
                                             hw_key) == RAIL_OK) {
            if (rail_gov_3fa_compute_hw_proof(hw_key, ch->challenge,
                                              acct_or_null->username,
                                              acct_or_null->entity_code,
                                              expect_proof) == RAIL_OK) {
                hw_ok = rail_ct_equal(expect_proof, hw_proof, 32u);
            }
        }
    }

    /* Fail closed unless ALL THREE factors pass AND challenge is atomically unconsumed */
    if (pw_ok && totp_ok && chal_ok && hw_ok &&
        rail_comp__gov_replay_consume(replay_ring, ch->challenge,
                                      ch->expires_utc_ms, now_utc_ms)) {
        if (out_totp_step) *out_totp_step = matched_step;
        rail_ctr_add(RAIL_CTR_OP_LOGINS_OK, 1u);
        err = RAIL_OK;
    } else {
        rail_ctr_add(RAIL_CTR_OP_LOGINS_FAIL, 1u);
        err = RAIL_ERR_AUTH;
    }

cleanup:
    rail_secure_zero(derived, sizeof(derived));
    rail_secure_zero(totp_secret, sizeof(totp_secret));
    rail_secure_zero(hw_key, sizeof(hw_key));
    rail_secure_zero(expect_proof, sizeof(expect_proof));
    rail_secure_zero(expect_mac, sizeof(expect_mac));
    rail_secure_zero(totp_aad, sizeof(totp_aad));
    rail_secure_zero(hw_aad, sizeof(hw_aad));
    rail_metric_record(RAIL_METRIC_OP_AUTH_PBKDF2_TOTP, t0);
    return err;
}

/* ---- Sweeney Zero-Retention PRM Passenger Assist Capability Token ---- */

static bool rail_comp__prm_coach_valid(char coach_letter)
{
    return (coach_letter >= 'A' && coach_letter <= 'Z') ||
           (coach_letter >= 'a' && coach_letter <= 'z') ||
           (coach_letter >= '0' && coach_letter <= '9');
}

static rail_err_t rail_comp__prm_assist_sig(const rail_comp_kek_ring_t *kek_ring,
                                            const rail_comp_prm_assist_token_t *tok,
                                            uint8_t out_sig[32])
{
    static const uint8_t dom[16] = {
        'R','A','I','L','_','P','R','M','_','C','A','P','_','V','1', 0u
    };
    uint8_t msg[109];
    char    rtd_norm[48];
    char    orig_norm[4];
    char    dest_norm[4];

    /* Bounded fixed-array copies: NEVER calls unbounded strlen() on untrusted fields */
    if (!rail_comp__copy_fixed(rtd_norm, sizeof(rtd_norm),
                               tok->route_train_date, sizeof(tok->route_train_date)) ||
        !rail_comp__copy_fixed(orig_norm, sizeof(orig_norm),
                               tok->origin_crs, sizeof(tok->origin_crs)) ||
        !rail_comp__copy_fixed(dest_norm, sizeof(dest_norm),
                               tok->dest_crs, sizeof(tok->dest_crs))) {
        return RAIL_ERR_INVALID;
    }

    memcpy(msg +  0u, dom, 16u);
    memcpy(msg + 16u, tok->token_id, 16u);
    memcpy(msg + 32u, rtd_norm, 48u);
    memcpy(msg + 80u, orig_norm, 4u);
    memcpy(msg + 84u, dest_norm, 4u);
    msg[88] = (uint8_t)tok->coach_letter;
    rail_put_be16(msg + 89u, tok->seat_index);
    msg[91] = tok->ramp_origin ? 1u : 0u;
    msg[92] = tok->ramp_dest ? 1u : 0u;
    rail_put_be64(msg + 93u, tok->issued_utc_ms);
    rail_put_be64(msg + 101u, tok->expires_utc_ms);

    return rail_hmac_sha256(kek_ring->op_session_key, RAIL_COMP_KEY_LEN,
                            msg, sizeof(msg), out_sig);
}

RAIL_DEF rail_err_t rail_comp_prm_assist_issue(const rail_comp_kek_ring_t *kek_ring,
                                               const char *rtd,
                                               const char *origin_crs,
                                               const char *dest_crs,
                                               char coach_letter,
                                               uint16_t seat_index,
                                               bool ramp_origin,
                                               bool ramp_dest,
                                               uint64_t now_utc_ms,
                                               uint64_t arrival_utc_ms,
                                               rail_comp_prm_assist_token_t *out_tok)
{
    rail_comp_prm_assist_token_t tmp;
    rail_err_t                   err;

    if (!kek_ring || !rtd || !origin_crs || !dest_crs || !out_tok) return RAIL_ERR_INVALID;
    if (rtd[0] == '\0' || origin_crs[0] == '\0' || dest_crs[0] == '\0') return RAIL_ERR_INVALID;
    /* Never issue a capability for a truncated train or station identifier. */
    if (rail_comp__strnlen(rtd, sizeof(tmp.route_train_date)) >= sizeof(tmp.route_train_date) ||
        rail_comp__strnlen(origin_crs, sizeof(tmp.origin_crs)) >= sizeof(tmp.origin_crs) ||
        rail_comp__strnlen(dest_crs, sizeof(tmp.dest_crs)) >= sizeof(tmp.dest_crs)) {
        return RAIL_ERR_INVALID;
    }
    if (arrival_utc_ms < now_utc_ms) return RAIL_ERR_INVALID;
    if (!rail_comp__prm_coach_valid(coach_letter)) return RAIL_ERR_INVALID;

    memset(&tmp, 0, sizeof(tmp));
    err = rail_csprng(tmp.token_id, sizeof(tmp.token_id));
    if (err != RAIL_OK) return err;

    rail_comp__copy_cstr(tmp.route_train_date, sizeof(tmp.route_train_date), rtd);
    rail_comp__norm_code4(tmp.origin_crs, origin_crs);
    rail_comp__norm_code4(tmp.dest_crs, dest_crs);
    if (!rail_comp__validate_ascii_fixed(tmp.route_train_date, sizeof(tmp.route_train_date), NULL) ||
        !rail_comp__validate_ascii_fixed(tmp.origin_crs, sizeof(tmp.origin_crs), NULL) ||
        !rail_comp__validate_ascii_fixed(tmp.dest_crs, sizeof(tmp.dest_crs), NULL)) {
        rail_secure_zero(&tmp, sizeof(tmp));
        return RAIL_ERR_INVALID;
    }

    tmp.coach_letter   = coach_letter;
    tmp.seat_index     = seat_index;
    tmp.ramp_origin    = ramp_origin;
    tmp.ramp_dest      = ramp_dest;
    tmp.issued_utc_ms  = now_utc_ms;
    tmp.expires_utc_ms = rail_comp__sat_add_u64(arrival_utc_ms, RAIL_COMP_PRM_POST_ARRIVAL_MS);

    err = rail_comp__prm_assist_sig(kek_ring, &tmp, tmp.sig);
    if (err != RAIL_OK) {
        rail_secure_zero(&tmp, sizeof(tmp));
        return err;
    }
    *out_tok = tmp;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_comp_prm_assist_verify(const rail_comp_kek_ring_t *kek_ring,
                                                const rail_comp_prm_assist_token_t *tok,
                                                uint64_t now_utc_ms)
{
    uint8_t    expect_sig[32];
    rail_err_t err;

    if (!kek_ring || !tok) return RAIL_ERR_INVALID;
    if (!rail_comp__validate_ascii_fixed(tok->route_train_date, sizeof(tok->route_train_date), NULL) ||
        !rail_comp__validate_ascii_fixed(tok->origin_crs, sizeof(tok->origin_crs), NULL) ||
        !rail_comp__validate_ascii_fixed(tok->dest_crs, sizeof(tok->dest_crs), NULL) ||
        !rail_comp__prm_coach_valid(tok->coach_letter)) {
        return RAIL_ERR_INVALID;
    }
    err = rail_comp__prm_assist_sig(kek_ring, tok, expect_sig);
    if (err != RAIL_OK) {
        rail_secure_zero(expect_sig, sizeof(expect_sig));
        return err;
    }
    if (!rail_ct_equal(expect_sig, tok->sig, 32u)) {
        rail_secure_zero(expect_sig, sizeof(expect_sig));
        return RAIL_ERR_TAMPERED;
    }
    rail_secure_zero(expect_sig, sizeof(expect_sig));

    if (now_utc_ms < tok->issued_utc_ms || now_utc_ms > tok->expires_utc_ms) {
        return RAIL_ERR_TIMEOUT;
    }
    return RAIL_OK;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_comp_prm_assist_encode(
    const rail_comp_prm_assist_token_t *tok,
    uint8_t out[RAIL_COMP_PRM_ASSIST_WIRE_BYTES])
{
    char    rtd_norm[48];
    char    orig_norm[4];
    char    dest_norm[4];
    uint8_t flags;

    RAIL_STATIC_ASSERT(RAIL_COMP_PRM_ASSIST_WIRE_BYTES == 124u,
                       "PRM assist canonical wire size must be 124 bytes");

    if (!tok || !out) return RAIL_ERR_INVALID;
    if (!rail_comp__copy_fixed(rtd_norm, sizeof(rtd_norm),
                               tok->route_train_date, sizeof(tok->route_train_date)) ||
        !rail_comp__copy_fixed(orig_norm, sizeof(orig_norm),
                               tok->origin_crs, sizeof(tok->origin_crs)) ||
        !rail_comp__copy_fixed(dest_norm, sizeof(dest_norm),
                               tok->dest_crs, sizeof(tok->dest_crs))) {
        return RAIL_ERR_INVALID;
    }
    if (!rail_comp__validate_ascii_fixed(rtd_norm, sizeof(rtd_norm), NULL) ||
        !rail_comp__validate_ascii_fixed(orig_norm, sizeof(orig_norm), NULL) ||
        !rail_comp__validate_ascii_fixed(dest_norm, sizeof(dest_norm), NULL) ||
        !rail_comp__prm_coach_valid(tok->coach_letter)) {
        return RAIL_ERR_INVALID;
    }

    flags = (uint8_t)((tok->ramp_origin ? 1u : 0u) | (tok->ramp_dest ? 2u : 0u));

    memcpy(out +  0u, tok->token_id, 16u);
    memcpy(out + 16u, rtd_norm, 48u);
    memcpy(out + 64u, orig_norm, 4u);
    memcpy(out + 68u, dest_norm, 4u);
    out[72] = (uint8_t)tok->coach_letter;
    out[73] = flags;
    rail_put_be16(out + 74u, tok->seat_index);
    rail_put_be64(out + 76u, tok->issued_utc_ms);
    rail_put_be64(out + 84u, tok->expires_utc_ms);
    memcpy(out + 92u, tok->sig, 32u);
    return RAIL_OK;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_comp_prm_assist_decode(
    const uint8_t in[RAIL_COMP_PRM_ASSIST_WIRE_BYTES],
    rail_comp_prm_assist_token_t *out)
{
    rail_comp_prm_assist_token_t tmp;
    uint8_t                      flags;
    char                         coach;

    if (!in || !out) return RAIL_ERR_INVALID;

    flags = in[73];
    if ((flags & (uint8_t)(~3u)) != 0u) return RAIL_ERR_INVALID;

    coach = (char)in[72];
    if (!rail_comp__prm_coach_valid(coach)) return RAIL_ERR_INVALID;

    if (!rail_comp__validate_ascii_fixed((const char *)(in + 16u), 48u, NULL) ||
        !rail_comp__validate_ascii_fixed((const char *)(in + 64u),  4u, NULL) ||
        !rail_comp__validate_ascii_fixed((const char *)(in + 68u),  4u, NULL)) {
        return RAIL_ERR_INVALID;
    }

    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.token_id, in + 0u, 16u);
    memcpy(tmp.route_train_date, in + 16u, 48u);
    tmp.route_train_date[47] = '\0';
    memcpy(tmp.origin_crs, in + 64u, 4u);
    tmp.origin_crs[3] = '\0';
    memcpy(tmp.dest_crs, in + 68u, 4u);
    tmp.dest_crs[3] = '\0';
    tmp.coach_letter   = coach;
    tmp.pad_           = 0u;
    tmp.seat_index     = rail_get_be16(in + 74u);
    tmp.ramp_origin    = ((flags & 1u) != 0u);
    tmp.ramp_dest      = ((flags & 2u) != 0u);
    tmp.issued_utc_ms  = rail_get_be64(in + 76u);
    tmp.expires_utc_ms = rail_get_be64(in + 84u);
    memcpy(tmp.sig, in + 92u, 32u);

    *out = tmp;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_op_derive_line_ref(const uint8_t op_view_key[RAIL_COMP_KEY_LEN],
                                            uint64_t ledger_tx_id,
                                            const char *entity_code,
                                            uint8_t out_hmac16[16])
{
    static const uint8_t dom[16] = {
        'R','A','I','L','_','O','P','_','L','I','N','E','_','V','1', 0u
    };
    uint8_t    msg[28];
    uint8_t    full[32];
    char       code4[4];
    rail_err_t err;

    if (!op_view_key || !entity_code || !out_hmac16) return RAIL_ERR_INVALID;
    rail_comp__norm_code4(code4, entity_code);
    memcpy(msg, dom, 16u);
    rail_put_be64(msg + 16u, ledger_tx_id);
    memcpy(msg + 24u, code4, 4u);

    err = rail_hmac_sha256(op_view_key, RAIL_COMP_KEY_LEN, msg, sizeof(msg), full);
    if (err != RAIL_OK) return err;
    memcpy(out_hmac16, full, 16u);
    rail_secure_zero(full, sizeof(full));
    return RAIL_OK;
}

RAIL_DEF int64_t rail_op_suppress_small_cells(int64_t count, bool is_art9_disabled)
{
    int64_t k = is_art9_disabled ? RAIL_OP_K_ANON_ART9_DISABLED : RAIL_OP_K_ANON_GENERAL;

    /* Avoid 100-cycle lfence;rdtsc observer tax on a 3-instruction scalar clamp */
    if (count < k) {
        bool                excl = true;
        rail_comp__shard_t *sh   = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->small_cells_suppressed, 1u, excl);
        return RAIL_OP_COUNT_SUPPRESSED;
    }
    return count;
}

RAIL_DEF size_t rail_op_suppress_small_cells_batch(const int64_t * RAIL_RESTRICT counts,
                                                   int64_t * RAIL_RESTRICT out,
                                                   size_t n,
                                                   bool is_art9_disabled)
{
    uint64_t t0         = rail_cycles_start();
    int64_t  k          = is_art9_disabled ? RAIL_OP_K_ANON_ART9_DISABLED : RAIL_OP_K_ANON_GENERAL;
    size_t   suppressed = 0u;
    size_t   i;

    if (!counts || !out) return 0u;
    /* Pure branchless countable loop: auto-vectorizes to AVX2 / NEON / RVV */
    for (i = 0u; i < n; i++) {
        int64_t c   = counts[i];
        int64_t low = (c < k) ? 1 : 0;
        out[i]      = low ? RAIL_OP_COUNT_SUPPRESSED : c;
        suppressed += (size_t)low;
    }
    if (suppressed > 0u) {
        bool                excl = true;
        rail_comp__shard_t *sh   = rail_comp__get_shard(&excl);
        rail_comp__inc(&sh->small_cells_suppressed, (uint64_t)suppressed, excl);
    }
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return suppressed;
}

RAIL_DEF rail_err_t rail_op_verify_attribution_sum(rail_money_t gross_fare_minor,
                                                   const rail_money_t * RAIL_RESTRICT parts,
                                                   size_t count)
{
    uint64_t usum   = 0u;
    uint64_t mag_or = 0u;
    size_t   i;

    if (!parts && count > 0u) return RAIL_ERR_INVALID;

    /* Branchless unsigned two's-complement reduction + magnitude bound (auto-vectorizable!) */
    for (i = 0u; i < count; i++) {
        int64_t  v   = parts[i];
        uint64_t uv  = (uint64_t)v;
        uint64_t mag = (v < 0) ? (0u - uv) : uv;
        usum   += uv;
        mag_or |= mag;
    }

    /* Fast path: when count <= 65536 and all |parts[i]| < 2^46, signed overflow is impossible */
    if (RAIL_LIKELY(count <= 65536u && (mag_or >> 46u) == 0u)) {
        return (usum == (uint64_t)gross_fare_minor) ? RAIL_OK : RAIL_ERR_CONFLICT;
    }

    /* Slow path for extreme astronomical inputs: exact checked signed summation */
    {
        rail_money_t sum = 0;
        for (i = 0u; i < count; i++) {
            if (!rail_add_i64(sum, parts[i], &sum)) return RAIL_ERR_OVERFLOW;
        }
        return (sum == gross_fare_minor) ? RAIL_OK : RAIL_ERR_CONFLICT;
    }
}

/* ========================================================================= */
/* 8. NIS2 / UK-CSR / EU CRA INCIDENTS, SBOM, CRYPTO INVENTORY & HEADERS     */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_comp_incident_init(const uint8_t incident_id[RAIL_COMP_UUID_LEN],
                                            rail_jurisdiction_t juris,
                                            uint32_t flags,
                                            uint16_t severity,
                                            uint32_t estimated_subjects,
                                            uint64_t detected_utc_ms,
                                            const char *summary,
                                            rail_comp_incident_t *out)
{
    bool                excl = true;
    rail_comp__shard_t *sh;
    bool                has_24h;
    bool                has_72h;
    bool                has_30d;

    if (!incident_id || !out || severity < 1u || severity > 4u) return RAIL_ERR_INVALID;

    memset(out, 0, sizeof(*out));
    memcpy(out->incident_id, incident_id, RAIL_COMP_UUID_LEN);
    out->jurisdiction       = juris;
    out->flags              = flags;
    out->severity           = severity;
    out->estimated_subjects = estimated_subjects;
    out->detected_utc_ms    = detected_utc_ms;
    rail_comp__copy_cstr(out->summary, sizeof(out->summary), summary ? summary : "");

    has_24h = ((flags & (RAIL_INC_ESSENTIAL_SERVICE | RAIL_INC_ACTIVE_EXPLOIT_VULN)) != 0u);
    has_72h = has_24h || ((flags & RAIL_INC_PERSONAL_DATA_BREACH) != 0u);
    has_30d = ((flags & RAIL_INC_ESSENTIAL_SERVICE) != 0u);

    out->early_warning_due_ms = has_24h ? rail_comp__sat_add_u64(detected_utc_ms, RAIL_COMP_INC_EARLY_24H_MS) : 0u;
    out->full_report_due_ms   = has_72h ? rail_comp__sat_add_u64(detected_utc_ms, RAIL_COMP_INC_FULL_72H_MS)  : 0u;
    out->final_report_due_ms  = has_30d ? rail_comp__sat_add_u64(detected_utc_ms, RAIL_COMP_INC_FINAL_30D_MS) : 0u;

    /* GDPR Art. 34(3)(a): encryption shields passenger notice if DEKs were NOT compromised */
    out->subject_notify_required =
        ((flags & RAIL_INC_HIGH_RISK_SUBJECTS) != 0u) &&
        ((flags & RAIL_INC_DEKS_COMPROMISED) != 0u);

    sh = rail_comp__get_shard(&excl);
    if (has_24h) rail_comp__inc(&sh->incidents_24h, 1u, excl);
    if (has_72h) rail_comp__inc(&sh->incidents_72h, 1u, excl);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_comp_incident_json(rail_buf_t *b, const rail_comp_incident_t *inc)
{
    char       id_hex[33];
    rail_err_t err;
    if (!b || !inc) return RAIL_ERR_INVALID;
    (void)rail_hex_encode(inc->incident_id, RAIL_COMP_UUID_LEN, id_hex, sizeof(id_hex));

    err = rail_buf_printf(
        b,
        "{\"incident_id\":\"%s\",\"jurisdiction\":%u,\"severity\":%u,"
        "\"flags\":%u,\"estimated_subjects\":%u,\"detected_utc_ms\":%llu,"
        "\"early_warning_24h_due_ms\":%llu,\"full_report_72h_due_ms\":%llu,"
        "\"final_report_30d_due_ms\":%llu,\"gdpr_art34_subject_notify\":%s,\"summary\":\"",
        id_hex, (unsigned)inc->jurisdiction, (unsigned)inc->severity,
        (unsigned)inc->flags, (unsigned)inc->estimated_subjects,
        (unsigned long long)inc->detected_utc_ms,
        (unsigned long long)inc->early_warning_due_ms,
        (unsigned long long)inc->full_report_due_ms,
        (unsigned long long)inc->final_report_due_ms,
        inc->subject_notify_required ? "true" : "false");
    if (err != RAIL_OK) return err;
    err = rail_json_escape(b, inc->summary,
                           rail_comp__strnlen(inc->summary, sizeof(inc->summary)));
    if (err != RAIL_OK) return err;
    return rail_buf_put_cstr(b, "\"}");
}

RAIL_DEF rail_err_t rail_comp_sbom_json(rail_buf_t *b)
{
    if (!b) return RAIL_ERR_INVALID;
    return rail_buf_put_cstr(
        b,
        "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":2,"
        "\"metadata\":{\"component\":{\"type\":\"application\",\"name\":\"uk-eu-rail-c11\","
        "\"version\":\"2.0.0\",\"description\":\"Pure C11 UK/EU Rail Platform (16 core STB files)\"}},"
        "\"components\":["
        "{\"type\":\"file\",\"name\":\"rail_core.h\",\"layer\":\"L0\"},"
        "{\"type\":\"file\",\"name\":\"rail_uk_data.h\",\"layer\":\"L1\"},"
        "{\"type\":\"file\",\"name\":\"rail_compliance.h\",\"layer\":\"L2\"},"
        "{\"type\":\"file\",\"name\":\"rail_mesh.h\",\"layer\":\"L2\"},"
        "{\"type\":\"file\",\"name\":\"rail_storage_pgwire.h\",\"layer\":\"L3a\"},"
        "{\"type\":\"file\",\"name\":\"rail_storage_sqlite.h\",\"layer\":\"L3b\"},"
        "{\"type\":\"file\",\"name\":\"rail_rolling_stock.h\",\"layer\":\"L3c\"},"
        "{\"type\":\"file\",\"name\":\"rail_pci_vault.h\",\"layer\":\"L4a\"},"
        "{\"type\":\"file\",\"name\":\"rail_payments.h\",\"layer\":\"L4b\"},"
        "{\"type\":\"file\",\"name\":\"rail_contactless.h\",\"layer\":\"L4b\"},"
        "{\"type\":\"file\",\"name\":\"rail_http.h\",\"layer\":\"L5a\"},"
        "{\"type\":\"file\",\"name\":\"rail_wallet.h\",\"layer\":\"L5b\"},"
        "{\"type\":\"file\",\"name\":\"rail_ui_ssr.h\",\"layer\":\"L5c\"},"
        "{\"type\":\"file\",\"name\":\"rail_api.h\",\"layer\":\"L5d\"},"
        "{\"type\":\"file\",\"name\":\"rail_test_bench.h\",\"layer\":\"Dev\"},"
        "{\"type\":\"file\",\"name\":\"rail_main.c\",\"layer\":\"App\"},"
        "{\"type\":\"library\",\"name\":\"OpenSSL\",\"version\":\"3.x\",\"license\":\"Apache-2.0\"},"
        "{\"type\":\"library\",\"name\":\"SQLite\",\"version\":\"3.x\",\"license\":\"Public-Domain\"},"
        "{\"type\":\"library\",\"name\":\"zlib\",\"version\":\"1.x\",\"license\":\"Zlib\"}"
        "],\"cra_posture\":{\"c_standard\":\"ISO C11\",\"third_party_js\":0,"
        "\"hardening\":[\"-Wall\",\"-Wextra\",\"-Werror\",\"-Wvla\",\"-fstack-protector-strong\"]}}");
}

RAIL_DEF rail_err_t rail_comp_crypto_inventory_json(rail_buf_t *b, const rail_comp_kek_ring_t *ring)
{
    uint32_t active_ver = 0u;
    uint32_t kek_count  = 0u;
    uint64_t created_ms = 0u;
    uint64_t rotate_ms  = 0u;

    if (!b) return RAIL_ERR_INVALID;
    if (ring) {
        const rail_comp_kek_entry_t *ent = rail_comp__find_kek(ring, ring->active_version);
        active_ver = ring->active_version;
        kek_count  = ring->count;
        if (ent) {
            created_ms = ent->created_utc_ms;
            rotate_ms  = ent->rotate_after_utc_ms;
        }
    }
    return rail_buf_printf(
        b,
        "{\"pci_dss_req\":\"12.3.3\",\"tls_min\":\"TLSv1.3\","
        "\"tls_ciphers\":[\"TLS_AES_256_GCM_SHA384\",\"TLS_CHACHA20_POLY1305_SHA256\","
        "\"TLS_AES_128_GCM_SHA256\"],\"zero_rtt_writes_blocked\":true,"
        "\"aead\":\"AES-256-GCM\",\"mac\":\"HMAC-SHA256\",\"kdf\":\"HKDF-SHA256\","
        "\"password_kdf\":\"PBKDF2-HMAC-SHA256\",\"mfa\":\"RFC6238-TOTP\","
        "\"par_pan_hash_pci_3_5_1_1\":\"HMAC-SHA256-KEYED\","
        "\"kek_active_version\":%u,\"kek_ring_count\":%u,"
        "\"kek_created_utc_ms\":%llu,\"kek_rotate_after_utc_ms\":%llu}",
        (unsigned)active_ver, (unsigned)kek_count,
        (unsigned long long)created_ms, (unsigned long long)rotate_ms);
}

RAIL_DEF rail_err_t rail_comp_security_txt(rail_buf_t *b)
{
    if (!b) return RAIL_ERR_INVALID;
    return rail_buf_put_cstr(
        b,
        "Contact: mailto:security@rail-platform.example.uk\n"
        "Expires: 2027-12-31T23:59:59.000Z\n"
        "Preferred-Languages: en, fr, de, nl\n"
        "Canonical: https://rail-platform.example.uk/.well-known/security.txt\n"
        "Policy: https://rail-platform.example.uk/api/v1/compliance/sbom\n");
}

RAIL_DEF rail_err_t rail_comp_security_headers(rail_buf_t *b,
                                               const char *csp_nonce,
                                               bool is_payment_page,
                                               bool is_tls)
{
    rail_err_t err;
    if (!b) return RAIL_ERR_INVALID;

    /* PCI-DSS v4.0.1 Req 6.4.3 & 11.6.1 strict nonce CSP (zero 'unsafe-inline') */
    if (csp_nonce && csp_nonce[0] != '\0') {
        if (!rail_comp__nonce_is_safe(csp_nonce)) return RAIL_ERR_INVALID;
        err = rail_buf_printf(
            b,
            "Content-Security-Policy: default-src 'none'; script-src 'nonce-%s'; "
            "style-src 'self' 'nonce-%s'; img-src 'self' data:; connect-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "report-uri /api/v1/compliance/csp-report\r\n",
            csp_nonce, csp_nonce);
    } else {
        err = rail_buf_put_cstr(
            b,
            "Content-Security-Policy: default-src 'none'; script-src 'none'; "
            "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "report-uri /api/v1/compliance/csp-report\r\n");
    }
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(
        b,
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(self)\r\n");
    if (err != RAIL_OK) return err;

    if (is_payment_page) {
        err = rail_buf_put_cstr(b, "Cache-Control: no-store, no-cache, must-revalidate\r\n"
                                   "Pragma: no-cache\r\n");
        if (err != RAIL_OK) return err;
    }
    if (is_tls) {
        err = rail_buf_put_cstr(
            b, "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n");
        if (err != RAIL_OK) return err;
    }
    return RAIL_OK;
}

/* ========================================================================= */
/* 9. COMPLIANCE SUB-METRICS SNAPSHOT & JSON EXPOSITION                      */
/* ========================================================================= */

RAIL_DEF void rail_comp_metrics_reset(void)
{
    uint32_t s, m, k;
    for (s = 0u; s < RAIL_COMP__MAX_SHARDS; s++) {
        uint32_t st = atomic_load_explicit(&rail_comp__shards[s].in_use, memory_order_acquire);
        if (st != 1u && st != 2u) continue;
        for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
            for (k = 0u; k < RAIL_HDR_BUCKETS; k++) {
                atomic_store_explicit(&rail_comp__shards[s].sub[m].buckets[k], 0u,
                                      memory_order_relaxed);
            }
            atomic_store_explicit(&rail_comp__shards[s].sub[m].count, 0u, memory_order_relaxed);
            atomic_store_explicit(&rail_comp__shards[s].sub[m].sum_cycles, 0u, memory_order_relaxed);
            atomic_store_explicit(&rail_comp__shards[s].sub[m].min_cycles, UINT64_MAX,
                                  memory_order_relaxed);
            atomic_store_explicit(&rail_comp__shards[s].sub[m].max_cycles, 0u, memory_order_relaxed);
        }
        atomic_store_explicit(&rail_comp__shards[s].pan_redactions, 0u, memory_order_relaxed);
        atomic_store_explicit(&rail_comp__shards[s].audit_chain_errors, 0u, memory_order_relaxed);
        atomic_store_explicit(&rail_comp__shards[s].small_cells_suppressed, 0u, memory_order_relaxed);
        atomic_store_explicit(&rail_comp__shards[s].tenant_violations, 0u, memory_order_relaxed);
        atomic_store_explicit(&rail_comp__shards[s].adm_art9_blocks, 0u, memory_order_relaxed);
        atomic_store_explicit(&rail_comp__shards[s].incidents_24h, 0u, memory_order_relaxed);
        atomic_store_explicit(&rail_comp__shards[s].incidents_72h, 0u, memory_order_relaxed);
    }
}

RAIL_DEF void rail_comp_metrics_snapshot(rail_comp_metrics_snap_t *out)
{
    uint32_t        s, m, k;
    rail_hdr_hist_t merged[RAIL_COMP_SUB_COUNT];

    if (!out) return;
    memset(out, 0, sizeof(*out));
    for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
        rail_hdr_init(&merged[m]);
    }

    for (s = 0u; s < RAIL_COMP__MAX_SHARDS; s++) {
        uint32_t st = atomic_load_explicit(&rail_comp__shards[s].in_use, memory_order_acquire);
        if (st != 1u && st != 2u) {
            continue;
        }
        for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
            rail_comp__hdr_atomic_t *src = &rail_comp__shards[s].sub[m];
            uint64_t                 cnt = atomic_load_explicit(&src->count, memory_order_relaxed);
            if (cnt > 0u) {
                RAIL_CACHELINE_ALIGN uint64_t tmp_b[RAIL_HDR_BUCKETS];
                uint64_t mn = atomic_load_explicit(&src->min_cycles, memory_order_relaxed);
                uint64_t mx = atomic_load_explicit(&src->max_cycles, memory_order_relaxed);
                merged[m].count      += cnt;
                merged[m].sum_cycles += atomic_load_explicit(&src->sum_cycles, memory_order_relaxed);
                if (mn < merged[m].min_cycles) merged[m].min_cycles = mn;
                if (mx > merged[m].max_cycles) merged[m].max_cycles = mx;
                for (k = 0u; k < RAIL_HDR_BUCKETS; k++) {
                    tmp_b[k] = atomic_load_explicit(&src->buckets[k], memory_order_relaxed);
                }
                rail_comp__merge_u64_vec(merged[m].buckets, tmp_b, RAIL_HDR_BUCKETS);
            }
        }
        out->pan_redactions         += atomic_load_explicit(&rail_comp__shards[s].pan_redactions,
                                                            memory_order_relaxed);
        out->audit_chain_errors     += atomic_load_explicit(&rail_comp__shards[s].audit_chain_errors,
                                                            memory_order_relaxed);
        out->small_cells_suppressed += atomic_load_explicit(&rail_comp__shards[s].small_cells_suppressed,
                                                            memory_order_relaxed);
        out->tenant_violations      += atomic_load_explicit(&rail_comp__shards[s].tenant_violations,
                                                            memory_order_relaxed);
        out->adm_art9_blocks        += atomic_load_explicit(&rail_comp__shards[s].adm_art9_blocks,
                                                            memory_order_relaxed);
        out->incidents_opened_24h   += atomic_load_explicit(&rail_comp__shards[s].incidents_24h,
                                                            memory_order_relaxed);
        out->incidents_opened_72h   += atomic_load_explicit(&rail_comp__shards[s].incidents_72h,
                                                            memory_order_relaxed);
    }

    for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
        rail_hdr_summary(&merged[m], &out->submetrics[m]);
    }
}

RAIL_DEF rail_err_t rail_comp_metrics_json(rail_buf_t *b)
{
    static const char *const names[RAIL_COMP_SUB_COUNT] = {
        "audit_chain", "delay_repay", "railcard_art9", "pan_redact", "par_hmac"
    };
    rail_comp_metrics_snap_t snap;
    uint32_t                 m;
    rail_err_t               err;

    if (!b) return RAIL_ERR_INVALID;
    rail_comp_metrics_snapshot(&snap);

    /* Aggregated HDR percentiles ONLY (anti-timing-oracle; zero PII labels!) */
    err = rail_buf_put_cstr(b, "{\"compliance_histograms\":{");
    if (err != RAIL_OK) return err;
    for (m = 0u; m < (uint32_t)RAIL_COMP_SUB_COUNT; m++) {
        const rail_hdr_summary_t *s = &snap.submetrics[m];
        err = rail_buf_printf(
            b,
            "%s\"%s\":{\"count\":%llu,\"p50_ns\":%llu,\"p95_ns\":%llu,"
            "\"p99_ns\":%llu,\"max_ns\":%llu,\"avg_cycles\":%llu}",
            (m > 0u) ? "," : "", names[m],
            (unsigned long long)s->count,
            (unsigned long long)s->p50_ns,
            (unsigned long long)s->p95_ns,
            (unsigned long long)s->p99_ns,
            (unsigned long long)s->max_ns,
            (unsigned long long)s->avg_cycles);
        if (err != RAIL_OK) return err;
    }
    return rail_buf_printf(
        b,
        "},\"compliance_counters\":{\"pan_redactions\":%llu,\"audit_chain_errors\":%llu,"
        "\"small_cells_suppressed\":%llu,\"tenant_violations\":%llu,"
        "\"adm_art9_blocks\":%llu,\"incidents_24h\":%llu,\"incidents_72h\":%llu}}",
        (unsigned long long)snap.pan_redactions,
        (unsigned long long)snap.audit_chain_errors,
        (unsigned long long)snap.small_cells_suppressed,
        (unsigned long long)snap.tenant_violations,
        (unsigned long long)snap.adm_art9_blocks,
        (unsigned long long)snap.incidents_opened_24h,
        (unsigned long long)snap.incidents_opened_72h);
}

#undef RAIL_COMP__MAX_SHARDS
#undef RAIL_COMP__SHARED_SLOT
#undef RAIL_COMP__OP_SESS_BIN_LEN
#undef RAIL_COMP__OP_SESS_VER

#endif /* RAIL_COMPLIANCE_IMPL_DONE */
#endif /* RAIL_COMPLIANCE_IMPLEMENTATION */
