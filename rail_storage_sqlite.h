/*
 * rail_storage_sqlite.h - Level 3b Pure ISO C11 STB Single-Header SQLite3 WAL Storage Core
 *
 * Embedded SQLite3 WAL Persistence & Zero-PII Projection Layer:
 *   - Embedded schema and route plans (PRAGMA journal_mode=WAL, secure_delete=ON)
 *   - Split-brain fencing guard (shard_fence monotonic fencing tokens)
 *   - 64-slot SQLITE_PREPARE_PERSISTENT statement cache (slots 0..47 SQLite core,
 *     slots 48..63 reserved for L3c rail_rolling_stock.h)
 *   - GDPR subjects + isolated subject_keys DEK vault + signed shred_tombstones
 *   - Art. 9 zero-retention railcard_proofs (salted HMAC proof only)
 *   - Bookings + RSP eTicket/UTN atomic anti-replay scan counters + payment_intents
 *     + atomic ticket-issuance recovery (rail_store_booking_attach_eticket / find_by_pi)
 *   - Hash-chained double-entry financial ledger (SUM(debits) == SUM(credits))
 *   - Penny-exact ZERO-PII ticket_attributions (Carrier TOCs + NR/H1/HXI/ET + SFO)
 *   - Contactless taps, journeys, versioned delta hotlist, Delay Repay & outbox
 *   - Hash-chained + HMAC-signed audit_log & authenticated operator_accounts (2FA/3FA)
 *   - Live service timings, zero-plaintext-email mobile accounts & notifications
 *   - Zero-medical-PII async Passenger Assist confirmation & no-reply fallback (#26)
 *   - UK Gov 3FA oversight, 8-in-28 Flexi-Season carnets, 64B zero-PII ML features,
 *     RDG LENNON SDCI+ clearing export & 5-stage 14-DFTO-TOC migration/revert/novation
 *
 * Acyclic DAG: includes ONLY "rail_core.h", "rail_uk_data.h", "rail_compliance.h".
 * Zero <windows.h>, <winsock2.h>, <sqlite3.h>, or <openssl/ssl.h> in public decls.
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_storage_sqlite.h"
 *   In EXACTLY ONE .c file:   #define RAIL_STORAGE_SQLITE_IMPLEMENTATION
 *                             #include "rail_storage_sqlite.h"
 */

#ifndef RAIL_STORAGE_SQLITE_H
#define RAIL_STORAGE_SQLITE_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, CAPACITY LIMITS & ENUMS                                     */
/* ========================================================================= */

#define RAIL_MAX_LEDGER_ENTRIES       32u
#define RAIL_STORE_STMT_CACHE_MAX     64u /* 0..47 SQLite core, 48..63 rail_rolling_stock.h */
#define RAIL_STORE_RS_STMT_BASE       48u

typedef enum rail_booking_status {
    RAIL_BOOK_PENDING_3DS      = 0,
    RAIL_BOOK_CONFIRMED        = 1,
    RAIL_BOOK_CANCELLED        = 2,
    RAIL_BOOK_REFUNDED         = 3,
    RAIL_BOOK_EXCHANGED        = 4,
    RAIL_BOOK_ISSUANCE_PENDING = 5,
    RAIL_BOOK_ISSUANCE_UNCLEAR = 6
} rail_booking_status_t;

typedef enum rail_payment_state {
    RAIL_PAY_ST_INIT          = 0,
    RAIL_PAY_ST_PENDING_3DS   = 1,
    RAIL_PAY_ST_AUTHORIZED    = 2,
    RAIL_PAY_ST_CAPTURED      = 3,
    RAIL_PAY_ST_VOID_PENDING  = 4,
    RAIL_PAY_ST_FAILED        = 5,
    RAIL_PAY_ST_DEBT_RECOVERY = 6,
    RAIL_PAY_ST_REFUNDED      = 7
} rail_payment_state_t;

/* ========================================================================= */
/* 2. CORE STORAGE HANDLE                                                    */
/* ========================================================================= */

/* Unified SQLite3 WAL storage handle (db_handle & stmt_cache hide sqlite3 types) */
typedef struct rail_store {
    void              *db_handle;
    rail_mutex_t       mu;
    uint32_t           shard_id;
    bool               is_open;
    bool               in_memory;
    uint8_t            last_ledger_hash[32];
    uint8_t            last_audit_hash[32];
    uint64_t           next_audit_seq;
    _Atomic(uint64_t)  next_hold_id;
    void              *stmt_cache[RAIL_STORE_STMT_CACHE_MAX];
    uint8_t            audit_hmac_key[RAIL_COMP_KEY_LEN];
    bool               has_audit_key;
    /* Revision (high 32), fleet code + 1 (16), skipped intermediate calls (16). */
    _Atomic(uint64_t)  routes[RAIL_UK_CORRIDOR_COUNT];
    uint64_t           booking_floor;
} rail_store_t;

static inline uint64_t rail_store_route(const rail_store_t *s, uint16_t cid)
{
    return s && cid < RAIL_UK_CORRIDOR_COUNT
        ? atomic_load_explicit(&s->routes[cid], memory_order_acquire) : 0u;
}

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_edit_route(rail_store_t *store,
    const rail_op_principal_t *actor, uint16_t cid, uint16_t skip, uint16_t fleet,
    uint32_t revision, uint64_t now_ms);

/* ========================================================================= */
/* 3. DOMAIN PERSISTENCE RECORDS (GDPR, BOOKINGS, LEDGER, PAYG, OPERATOR)    */
/* ========================================================================= */

typedef struct rail_store_subject_pii {
    char full_name[128];
    char email[128];
    char phone[32];
} rail_store_subject_pii_t;

typedef struct rail_store_subject_meta {
    uint8_t             subject_id[RAIL_COMP_UUID_LEN];
    rail_jurisdiction_t jurisdiction;
    uint32_t            lawful_basis_mask;
    uint32_t            subject_flags;
    uint64_t            created_utc_ms;
    uint64_t            erased_utc_ms;
} rail_store_subject_meta_t;

typedef struct rail_store_booking {
    uint64_t        booking_id;
    char            booking_ref[12];
    char            utn[16];
    uint8_t         subject_id[RAIL_COMP_UUID_LEN];
    char            route_train_date[48];
    uint16_t        corridor_id;
    char            origin_crs[4];
    char            dest_crs[4];
    char            toc_primary[4];
    uint8_t         fare_tier;
    uint8_t         railcard_id;
    uint8_t         status;
    uint8_t         is_return;
    rail_currency_t currency;
    rail_money_t    gross_fare_minor;
    rail_money_t    discount_minor;
    rail_money_t    net_fare_minor;
    uint16_t        seat_index;
    uint16_t        scan_count;
    uint16_t        max_scans;
    uint8_t         split_count; /* 0 = through fare, otherwise 2..4 independently scanned tickets */
    uint8_t         pad_;
    char            psp_used[16];
    char            idempotency_key[65];
    uint8_t         eticket_sig[32];
    uint64_t        travel_utc_ms;
    uint64_t        created_utc_ms;
    uint64_t        updated_utc_ms;
    uint16_t        bike_slot_1based;  /* 0 = none, 1..16 = Cycle Bay 1..16 */
    uint16_t        fleet_code; /* 1-based SEA2 stock, zero for legacy records */
    uint16_t        bike_pad_[2];
    uint64_t        parent_booking_id; /* 0 = original, >0 = exchanged from prior booking_id */
} rail_store_booking_t;

/* Public ticket data shared by the issuer and the storage layer. Only the
 * per-leg fields are persisted separately from the booking. */
typedef struct rail_eticket {
    char            utn[12];
    uint64_t        booking_id;
    char            origin_crs[4];
    char            dest_crs[4];
    char            toc_code[4];
    uint8_t         fare_tier;
    uint8_t         railcard_id;
    uint8_t         is_return;
    uint8_t         pad_;
    uint16_t        max_scans;
    uint64_t        valid_from_utc_ms;
    uint64_t        valid_until_utc_ms;
    rail_money_t    fare_minor;
    rail_currency_t currency;
    uint8_t         hmac_sig[32];
    char            compact_aztec_payload[160];
} rail_eticket_t;

/* ZERO raw PAN/CVV: references isolated --role=payment CDE token vault only */
typedef struct rail_store_payment_intent {
    uint64_t        payment_id;
    uint64_t        booking_id;
    char            intent_idem_key[65];
    char            psp_idem_key[65];
    char            psp_id[16];
    char            vault_token_id[64];
    uint8_t         par_hash[32];
    bool            has_par_hash;
    rail_money_t    amount_minor;
    rail_currency_t currency;
    char            sca_mode[24];
    uint8_t         state;
    uint32_t        attempt_count;
    char            psp_tx_ref[64];
    uint64_t        created_utc_ms;
    uint64_t        updated_utc_ms;
} rail_store_payment_intent_t;

typedef struct rail_store_ledger_entry {
    char         account_code[32];
    char         entity_code[4];
    rail_money_t debit_minor;
    rail_money_t credit_minor;
} rail_store_ledger_entry_t;

typedef struct rail_store_ledger_journal {
    uint64_t                  journal_id;
    char                      idempotency_key[65];
    char                      event_type[24];
    uint64_t                  ref_id;
    rail_currency_t           currency;
    uint64_t                  posted_utc_ms;
    uint8_t                   prev_hash[32];
    uint8_t                   entry_hash[32];
    uint32_t                  entry_count;
    rail_store_ledger_entry_t entries[RAIL_MAX_LEDGER_ENTRIES];
} rail_store_ledger_journal_t;

/* Zero-PII metadata accompanying a penny-exact attribution batch */
typedef struct rail_store_attr_meta {
    uint64_t        ledger_tx_id;
    uint32_t        settlement_batch_id;
    uint16_t        corridor_id;
    char            origin_crs[4];
    char            dest_crs[4];
    uint8_t         channel;     /* 1=BOOKED_ONLINE, 2=CONTACTLESS_PAYG */
    uint8_t         fare_band;   /* 1=ADV, 2=OFFPEAK, 3=ANYTIME, 4=PAYG */
    uint8_t         railcard_id; /* rail_uk_railcard_id_t (anonymized category) */
    uint8_t         is_peak;
    rail_currency_t currency;
    uint64_t        settled_utc_ms;
} rail_store_attr_meta_t;

typedef struct rail_store_tap {
    uint64_t tap_id;
    uint8_t  par_hash[32];
    char     station_crs[4];
    char     gate_id[16];
    uint8_t  direction;      /* 0=IN, 1=OUT, 2=VALIDATOR */
    uint8_t  oda_status;
    uint8_t  decision;
    uint32_t offline_seq;
    uint32_t transit_day;    /* YYYYMMDD (04:30 Europe/London cutoff) */
    uint64_t tap_utc_ms;
} rail_store_tap_t;

typedef struct rail_store_cl_journey {
    uint64_t     journey_id;
    uint8_t      par_hash[32];
    uint32_t     transit_day;
    char         entry_crs[4];
    char         exit_crs[4];
    uint64_t     entry_utc_ms;
    uint64_t     exit_utc_ms;
    rail_money_t raw_fare_minor;
    rail_money_t capped_fare_minor;
    uint8_t      status;     /* 0=OPEN, 1=COMPLETE, 2=INCOMPLETE, 3=SETTLED, 4=DEBT */
} rail_store_cl_journey_t;

typedef struct rail_store_hotlist_item {
    uint8_t      par_hash[32];
    uint64_t     version;
    uint8_t      reason;
    bool         active;
    rail_money_t debt_minor;
    uint64_t     updated_utc_ms;
} rail_store_hotlist_item_t;

typedef struct rail_store_delay_repay {
    uint64_t             claim_id;
    uint64_t             booking_id;
    uint8_t              subject_id[RAIL_COMP_UUID_LEN];
    char                 toc_code[4];
    rail_rights_regime_t regime;
    uint32_t             delay_minutes;
    rail_money_t         compensation_minor;
    rail_currency_t      currency;
    bool                 approved;
    char                 reason_code[32];
    uint64_t             created_utc_ms;
} rail_store_delay_repay_t;

typedef struct rail_store_outbox_event {
    uint64_t event_id;
    char     aggregate_type[24];
    char     aggregate_id[48];
    char     topic[48];
    char     partition_key[64];
    char     payload_json[512];
    uint64_t created_utc_ms;
    uint64_t published_utc_ms;
    uint32_t retry_count;
    uint64_t next_retry_utc_ms;
    uint64_t dlq_utc_ms;
    char     dlq_reason[32];
} rail_store_outbox_event_t;

/* Component 2 Enterprise Integration Layer webhook subscriber (zero citizen PII) */
typedef struct rail_store_webhook_sub {
    uint64_t sub_id;
    char     service_kind[16];  /* CRM | DELAY_REPAY | ANALYTICS | GBR_APP | RDG_TIS */
    char     endpoint_url[192]; /* SSRF-validated https:// target */
    char     topic_filter[48];  /* '*' or exact CloudEvents topic */
    uint32_t max_retries;
    bool     active;
    uint64_t delivered_count;
    uint64_t dlq_count;
    char     last_error_code[24];
    uint64_t created_utc_ms;
} rail_store_webhook_sub_t;

/* Zero-PII Operator & Railway Owner Portal Aggregate Summary (k-anonymity applied)
 * Currency-isolated: GBP pence in primary fields, EUR cents in eur_* fields (NEVER mixed!). */
typedef struct rail_store_op_summary {
    char           entity_code[4];
    rail_op_role_t role;
    rail_money_t   gross_attributed_minor;
    rail_money_t   carrier_net_minor;
    rail_money_t   infra_vuc_minor;
    rail_money_t   infra_icc_minor;
    rail_money_t   infra_other_minor;
    rail_money_t   sfo_fees_minor;
    rail_money_t   delay_repay_adj_minor;
    int64_t        passenger_count;
    int64_t        booked_count;
    int64_t        contactless_count;
    int64_t        peak_count;
    int64_t        offpeak_count;
    int64_t        railcard_counts[RAIL_RC_ENUM_COUNT];
    /* Separate EUR minor-unit (cent) totals for cross-border owners (H1/ET/ES/RSP) */
    rail_money_t   eur_gross_attributed_minor;
    rail_money_t   eur_carrier_net_minor;
    rail_money_t   eur_infra_vuc_minor;
    rail_money_t   eur_infra_icc_minor;
    rail_money_t   eur_infra_other_minor;
    rail_money_t   eur_sfo_fees_minor;
    rail_money_t   eur_delay_repay_adj_minor;
    bool           has_eur_totals;
} rail_store_op_summary_t;

/* Anonymized corridor metrics for TOCs & Railway Owners (k-anonymity + currency-grouped) */
typedef struct rail_store_op_corridor_metric {
    uint16_t        corridor_id;
    rail_money_t    attributed_minor;
    rail_money_t    gross_minor;
    int64_t         passenger_count;
    int64_t         peak_count;
    int64_t         contactless_count;
    rail_currency_t currency;
} rail_store_op_corridor_metric_t;

/* Default seeded operator accounts returned for local demo/test verification */
typedef struct rail_store_op_seed_info {
    char    username[32];
    char    entity_code[4];
    uint8_t totp_secret[20];
    bool    has_hw_key;
    uint8_t demo_hw_key[32];
} rail_store_op_seed_info_t;

/* ========================================================================= */
/* 4. PUBLIC API: SQLITE3 WAL LIFECYCLE, FENCING & AUDIT KEY BINDING         */
/* ========================================================================= */

/**
 * rail_store_open - Open SQLite3 WAL database and migrate its schema.
 *
 * Purpose/WHY: Bootstraps an ACID embedded storage shard (":memory:" for tests/bench
 *   or filesystem path for persistent --role=shard nodes) with WAL, foreign keys, and
 *   PRAGMA secure_delete=ON (required for GDPR Art. 17 crypto-shredding page erasure).
 * Preconditions: @store and @db_path non-NULL; caller owns @store lifetime and MUST
 *   call rail_store_close() on shutdown.
 * Invariants: Hydrates last_ledger_hash, last_audit_hash, and next_audit_seq from
 *   existing tables so cryptographic hash chains remain unbroken across restarts.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_DB, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_open(
    rail_store_t *store, const char *db_path, uint32_t shard_id);

/**
 * rail_store_close - Cleanly close SQLite3 handle, destroy mutex, and zero state.
 *
 * Preconditions: @store may be NULL or already closed (idempotent no-op).
 */
RAIL_DEF void rail_store_close(rail_store_t *store);

/**
 * rail_store_fence_check_and_advance - Enforce monotonic shard fencing token guard.
 *
 * Purpose/WHY: Prevents split-brain stale Raft leaders from mutating storage state.
 * Preconditions: @store open; @out_current optional.
 * Invariants: Rejects @token < current stored token with RAIL_ERR_CONFLICT; advances
 *   stored token atomically inside BEGIN IMMEDIATE when @token > current.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT (stale leader), RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_fence_check_and_advance(
    rail_store_t *store, uint32_t shard_id, uint64_t token, uint64_t *out_current);

/**
 * rail_store_alloc_to_op_kind - Bijective map from rail_uk_alloc_kind_t to rail_op_attr_kind_t.
 *
 * Purpose/WHY: Unifies rail_uk_data.h ORCATS/Infra splits with rail_compliance.h's
 *   zero-PII operator transaction view taxonomy.
 */
RAIL_DEF rail_op_attr_kind_t rail_store_alloc_to_op_kind(rail_uk_alloc_kind_t uk_kind);


/**
 * rail_store_bind_audit_key - Bind KEK ring's audit HMAC key to @store for internal audit logs.
 *
 * Purpose/WHY: Allows autonomous storage operations (e.g., consist_swap, delay_push,
 *   gov_oversight_query) to append cryptographically valid hash-chained audit_log rows.
 * Preconditions: @store open; @kek_ring initialized (NULL arguments are safe no-ops).
 * Invariants: Key material is unconditionally wiped via rail_secure_zero() on rail_store_close().
 * Returns: void.
 */
RAIL_DEF void rail_store_bind_audit_key(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring);


/* ========================================================================= */
/* 6. PUBLIC API: GDPR SUBJECTS, CRYPTO-SHREDDING & ART. 9 RAILCARD PROOFS   */
/* ========================================================================= */

/**
 * rail_store_subject_create - Onboard passenger with per-subject AES-256-GCM DEK.
 *
 * Purpose/WHY: Enforces GDPR Art. 6 lawful-basis checks, rejects accidental PANs,
 *   provisions a unique 256-bit DEK stored in isolated subject_keys, and persists
 *   only AAD-bound PII ciphertexts in subjects.
 * Preconditions: @store open; @kek_ring, @subject_id, @pii non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, RAIL_ERR_CONFLICT, RAIL_ERR_INVALID, CRYPTO, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_subject_create(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_jurisdiction_t jurisdiction,
    uint32_t lawful_basis_mask,
    const rail_store_subject_pii_t *pii,
    uint64_t now_utc_ms);

/**
 * rail_store_subject_load_decrypted - Load & decrypt passenger PII (fails if shredded).
 *
 * Preconditions: @store open; @kek_ring, @subject_id, @out_pii non-NULL; @out_meta optional.
 * Invariants: Checks shred_tombstones and subject_keys first; wipes @out_pii and returns
 *   RAIL_ERR_SHREDDED if the subject was erased under GDPR Art. 17.
 * Returns: RAIL_OK, RAIL_ERR_SHREDDED, RAIL_ERR_NOT_FOUND, RAIL_ERR_TAMPERED, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_subject_load_decrypted(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_subject_meta_t *out_meta,
    rail_store_subject_pii_t *out_pii);

/**
 * rail_store_subject_export_json - Emit GDPR Art. 15 / Art. 20 portability JSON package.
 *
 * Preconditions: @store open; @kek_ring, @subject_id, @out_buf non-NULL (caller-owned).
 * Invariants: Zero raw PAN/CVV or DEK material; safely reflects erased state if shredded.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_NOMEM, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_subject_export_json(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_buf_t *out_buf);

/**
 * rail_store_subject_crypto_shred - Irreversible GDPR Art. 17 erasure + PITR tombstone.
 *
 * Purpose/WHY: Deletes the isolated subject_keys DEK row (zero-overwritten via SQLite
 *   PRAGMA secure_delete=ON) and persists an HMAC-signed shred_tombstones row while
 *   preserving anonymized double-entry ledger & ticket_attributions for 6-10y tax law.
 * Preconditions: @store open; @kek_ring, @subject_id non-NULL; @out_tombstone optional.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_CRYPTO, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_subject_crypto_shred(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t now_utc_ms,
    uint64_t audit_seq,
    rail_comp_shred_tombstone_t *out_tombstone);

/**
 * rail_store_subject_set_flags - Update GDPR Art. 18 restriction / Art. 21 objection flags.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_subject_set_flags(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint32_t set_flags,
    uint32_t clear_flags);

/**
 * rail_store_railcard_save_proof / rail_store_railcard_list_by_subject - Art. 9 proof store.
 *
 * Invariants: Persists ONLY rail_comp_railcard_proof_t (salted HMAC proof, tier, expiry)
 *   — NEVER raw passport, PIP/DLA, or medical evidence.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_railcard_save_proof(
    rail_store_t *store, const rail_comp_railcard_proof_t *proof);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_railcard_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_comp_railcard_proof_t *out_proofs,
    size_t max_proofs,
    size_t *out_count);

/* ========================================================================= */
/* 7. PUBLIC API: BOOKINGS, PAYMENT INTENTS, LEDGER & ATTRIBUTIONS           */
/* ========================================================================= */

/**
 * rail_store_booking_save / get / get_by_ref / get_by_utn / mark_scanned / set_status
 *
 * Purpose/WHY: ACID persistence for bookings and signed RSP Aztec eTicket UTNs with
 *   atomic anti-replay scan enforcement (scan_count < max_scans).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_save(
    rail_store_t *store, const rail_store_booking_t *bk);

/* Retrieve the exact first-leg occupancy for refunds and exchanges. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_mask(
    rail_store_t *store, const rail_store_booking_t *bk, uint64_t *out_mask);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_get(
    rail_store_t *store, uint64_t booking_id, rail_store_booking_t *out_bk);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_get_by_ref(
    rail_store_t *store, const char *booking_ref, rail_store_booking_t *out_bk);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_get_by_utn(
    rail_store_t *store, const char *utn, rail_store_booking_t *out_bk);

/* Refunds and exchanges use the complete booking above. Validation and
 * Wallet need the exact endpoints, fare, signature and counters of one UTN. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_ticket_get_by_utn(
    rail_store_t *store, const char *utn, rail_store_booking_t *out_bk);
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_split_list(
    rail_store_t *store, const rail_store_booking_t *bk,
    rail_store_booking_t parts[RAIL_UK_MAX_SPLIT_LEGS]);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_mark_scanned(
    rail_store_t *store, const char *utn, uint64_t now_utc_ms, uint16_t *out_scan_count);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_booking_set_status(
    rail_store_t *store, uint64_t booking_id, rail_booking_status_t new_status, uint64_t now_utc_ms);

/**
 * rail_store_booking_attach_eticket - Atomically attach recovered UTN & signature to a booking.
 *
 * Purpose/WHY: Completes deferred or interrupted ticket issuance (FTS 120045-2026 ticket
 *   recovery flow) by validating a 64-hex-char 32-byte eTicket signature, binding the
 *   recovered @utn and signature, and advancing status to RAIL_BOOK_CONFIRMED atomically.
 * Preconditions: @store open; @booking_id > 0; non-empty @utn (< 16 chars); 64-char hex
 *   @ticket_sig_hex.
 * Invariants: Refuses to resurrect CANCELLED, REFUNDED, or EXCHANGED bookings
 *   (RAIL_ERR_CONFLICT); UNIQUE UTN collisions fail closed with RAIL_ERR_CONFLICT.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_CONFLICT, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_booking_attach_eticket(
    rail_store_t *store,
    uint64_t booking_id,
    const char *utn,
    const char *ticket_sig_hex);

/**
 * rail_store_booking_find_by_payment_intent - Locate paid booking for zero-re-charge recovery.
 *
 * Purpose/WHY: Resolves a passenger's booking linked to a confirmed (AUTHORIZED or CAPTURED)
 *   payment intent by intent_idem_key, psp_tx_ref, or numeric payment_id so an interrupted
 *   fulfilment can recover the ticket without ever initiating a second charge (FTS 120045-2026).
 * Preconditions: @store open; non-zero @subject_id; non-empty @payment_intent_id; @out_booking
 *   non-NULL.
 * Invariants: Enforces constant-time rail_ct_equal() ownership on @subject_id and requires
 *   payment_intents.state IN (RAIL_PAY_ST_AUTHORIZED, RAIL_PAY_ST_CAPTURED); cross-subject
 *   or unpaid lookups return RAIL_ERR_NOT_FOUND with *@out_booking zeroed.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_booking_find_by_payment_intent(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *payment_intent_id,
    rail_store_booking_t *out_booking);

/**
 * rail_store_payment_intent_upsert / get - Idempotent tokenized payment state store.
 *
 * Invariants: Rejects any PAN-like vault_token_id; unique on intent_idem_key.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_payment_intent_upsert(
    rail_store_t *store, const rail_store_payment_intent_t *pi);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_payment_intent_get(
    rail_store_t *store, const char *intent_idem_key, rail_store_payment_intent_t *out_pi);

/* Check the same booking-scoped journal used by both Delay Repay channels. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_claim_paid(
    rail_store_t *store, uint64_t booking_id, bool *paid);

/**
 * rail_store_ledger_post - Atomically post a balanced hash-chained double-entry journal.
 *
 * Purpose/WHY: Enforces SUM(debit_minor) == SUM(credit_minor) > 0, positive-only
 *   mutually exclusive debit/credit postings, idempotency, and SHA-256 journal chaining.
 * Preconditions: @store open; @journal non-NULL with entry_count in [2..32].
 * Invariants: Always-on RAIL_CHECK(sum_debits == sum_credits); records RAIL_METRIC_LEDGER_POST.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT (unbalanced, duplicate key or repeat Delay Repay
 *   for a booking), RAIL_ERR_OVERFLOW, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_ledger_post(
    rail_store_t *store,
    const rail_store_ledger_journal_t *journal,
    uint64_t *out_journal_id);

/* Persist ticket, balanced journal, attributions and T+1 outbox event together.
 * Settlements without a new ticket pass NULL. Storage assigns meta.ledger_tx_id. */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_commit_sale(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring,
    const rail_store_booking_t *booking_or_null, const rail_store_ledger_journal_t *journal,
    const rail_store_attr_meta_t *meta, const rail_uk_attribution_t *lines, size_t count,
    rail_money_t gross_fare_minor, rail_money_t psp_fee,
    uint64_t *out_journal_id, uint64_t *out_event_id);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_commit_sale_parts(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring,
    const rail_store_booking_t *booking_or_null, const rail_store_ledger_journal_t *journal,
    const rail_store_attr_meta_t *meta, const rail_uk_attribution_t *lines, size_t count,
    rail_money_t gross_fare_minor, rail_money_t psp_fee,
    uint64_t *out_journal_id, uint64_t *out_event_id, const rail_eticket_t *parts);

/**
 * rail_store_ledger_verify_invariant - Verify global SUM(debits)==SUM(credits) & hash chain.
 *
 * Returns: RAIL_OK if balanced and unbroken, RAIL_ERR_TAMPERED on chain break, RAIL_ERR_CONFLICT on imbalance.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_ledger_verify_invariant(
    rail_store_t *store,
    rail_money_t *out_total_debits,
    rail_money_t *out_total_credits,
    uint64_t *out_journal_count);

/**
 * rail_store_attributions_save - Persist penny-exact Carrier/Infra/SFO splits (ZERO PII!).
 *
 * Purpose/WHY: Writes every attributed penny from rail_uk_split_attributions() into
 *   ticket_attributions with non-correlatable HMAC line refs and zero user identifiers.
 * Preconditions: @store open; @kek_ring, @meta, @lines non-NULL; @count in [1..32].
 * Invariants: Enforces SUM(lines[i].amount_p) == @gross_fare_minor via both
 *   rail_op_verify_attribution_sum() and always-on RAIL_CHECK before commit.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT (penny mismatch), RAIL_ERR_INVALID, CRYPTO, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_attributions_save(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const rail_store_attr_meta_t *meta,
    const rail_uk_attribution_t *lines,
    size_t count,
    rail_money_t gross_fare_minor);

/**
 * rail_store_attribution_save_delay_repay - Persist a Delay Repay attribution adjustment.
 *
 * Purpose/WHY: Records negative/deducted compensation adjustment against the carrier TOC
 *   in ticket_attributions without storing any passenger identifier.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_attribution_save_delay_repay(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const rail_store_attr_meta_t *meta,
    const char *toc_code,
    rail_money_t compensation_minor,
    rail_money_t gross_fare_minor);

/* ========================================================================= */
/* 8. PUBLIC API: CONTACTLESS, DELAY REPAY, OUTBOX & AUDIT HASH CHAIN        */
/* ========================================================================= */

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_tap_save(
    rail_store_t *store, const rail_store_tap_t *tap);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_cl_journey_save(
    rail_store_t *store, const rail_store_cl_journey_t *j);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_hotlist_upsert(
    rail_store_t *store,
    const uint8_t par_hash[32],
    uint8_t reason,
    rail_money_t debt_minor,
    bool active,
    uint64_t now_utc_ms,
    uint64_t *out_version);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_hotlist_check(
    rail_store_t *store,
    const uint8_t par_hash[32],
    bool *out_blocked,
    rail_money_t *out_debt_minor);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_hotlist_delta(
    rail_store_t *store,
    uint64_t since_version,
    rail_store_hotlist_item_t *out_items,
    size_t max_items,
    size_t *out_count,
    uint64_t *out_latest_version);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_delay_repay_save(
    rail_store_t *store, const rail_store_delay_repay_t *claim);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_delay_repay_list(
    rail_store_t *store,
    const uint8_t *subject_id_or_null,
    rail_store_delay_repay_t *out_claims,
    size_t max_claims,
    size_t *out_count);

/**
 * rail_store_outbox_enqueue / claim_pending / mark_published - Transactional Outbox API.
 *
 * Purpose/WHY: Guarantees at-least-once event publication to Kafka/Redpanda atomically
 *   alongside OLTP commits.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_outbox_enqueue(
    rail_store_t *store,
    const char *aggregate_type,
    const char *aggregate_id,
    const char *topic,
    const char *partition_key,
    const char *payload_json,
    uint64_t now_utc_ms,
    uint64_t *out_event_id);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_outbox_claim_pending(
    rail_store_t *store,
    rail_store_outbox_event_t *out_events,
    size_t max_events,
    size_t *out_count);

/**
 * rail_store_outbox_claim_by_topic - Claim oldest unpublished outbox events for one @topic.
 *
 * Purpose/WHY: Prevents topic starvation (e.g., rail.payments.reconcile_void auto-void
 *   fences stuck behind >=32 clearing/LENNON rows) using idx_outbox_topic_pending.
 * Preconditions: @store open; @topic non-empty; @out_count non-NULL; @out_events non-NULL when @max_events > 0.
 * Invariants: Read-only claim in ascending event_id order; sets *@out_count = 0 on error.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_DB on SQLite/cursor error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_outbox_claim_by_topic(
    rail_store_t *store,
    const char *topic,
    rail_store_outbox_event_t *out_events,
    size_t max_events,
    size_t *out_count);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_outbox_mark_published(
    rail_store_t *store, uint64_t event_id, uint64_t now_utc_ms);

/**
 * rail_store_webhook_register / list & rail_store_outbox_record_delivery / dlq_list / dlq_replay -
 *   Component 2 Enterprise Integration Layer (FTS 120045-2026) webhook subscription & DLQ state machine.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_webhook_register(
    rail_store_t *store,
    const char *service_kind,
    const char *endpoint_url,
    const char *topic_filter,
    uint32_t max_retries,
    uint64_t now_utc_ms,
    rail_store_webhook_sub_t *out_sub);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_webhook_list(
    rail_store_t *store,
    rail_store_webhook_sub_t *out_subs,
    size_t max_subs,
    size_t *out_count);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_outbox_record_delivery(
    rail_store_t *store,
    uint64_t event_id,
    uint64_t sub_id,
    bool success,
    const char *err_code_or_null,
    uint32_t max_retries,
    uint64_t now_utc_ms,
    bool *out_moved_to_dlq,
    uint64_t *out_next_retry_ms);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_outbox_dlq_list(
    rail_store_t *store,
    rail_store_outbox_event_t *out_events,
    size_t max_events,
    size_t *out_count);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_outbox_dlq_replay(
    rail_store_t *store, uint64_t event_id);

/**
 * rail_store_audit_append / rail_store_audit_verify_all - Tamper-evident SHA-256 audit log.
 *
 * Purpose/WHY: Persists hash-chained + HMAC-signed rail_comp_audit_entry_t records and
 *   verifies full cryptographic chain integrity across all rows (PCI-DSS Req 10.4.1.1).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_audit_append(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    rail_comp_audit_event_t event_type,
    rail_err_t outcome_err,
    const char *actor_id,
    size_t actor_len,
    const uint8_t target_id[RAIL_COMP_UUID_LEN],
    const void *payload,
    size_t payload_len,
    uint64_t now_utc_ms,
    rail_comp_audit_entry_t *out_entry);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_audit_verify_all(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    uint64_t *out_verified_count,
    uint64_t *out_failed_seq);

/* ========================================================================= */
/* 9. PUBLIC API: ZERO-PII OPERATOR & RAILWAY OWNER PORTAL QUERIES           */
/* ========================================================================= */

/**
 * rail_store_op_seed_defaults - Provision default UK TOC, Railway Owner & Admin accounts.
 *
 * Purpose/WHY: Seeds PBKDF2-HMAC-SHA256 + encrypted-TOTP portal accounts for GR (LNER),
 *   GW (GWR), VT (Avanti), XC (CrossCountry), NR (Network Rail), H1 (HS1), and RSP (Admin).
 * Preconditions: @store open; @kek_ring initialized; @pbkdf2_iters (0 -> default 100k);
 *   @out_seeds/@max_seeds/@out_count optional to inspect demo TOTP seeds in tests/UI.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_seed_defaults(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    uint32_t pbkdf2_iters,
    rail_store_op_seed_info_t *out_seeds,
    size_t max_seeds,
    size_t *out_count);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_upsert_account(
    rail_store_t *store, const rail_op_account_t *acct);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_find_account(
    rail_store_t *store, const char *username, rail_op_account_t *out_acct);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_update_auth_state(
    rail_store_t *store,
    uint64_t operator_id,
    uint32_t failed_attempts,
    uint64_t locked_until_utc_ms,
    uint64_t last_totp_step);

/**
 * rail_store_op_query_summary - Tenant-isolated Zero-PII financial & passenger summary.
 *
 * Purpose/WHY: Computes carrier income, Railway Owner VUC/ICC, SFO fees, Delay Repay
 *   deductions, and k-anonymity-suppressed passenger & Railcard metrics (k>=10 general,
 *   k>=25 Art. 9 Disabled Railcard) strictly scoped by @principal.
 * Security: Calls rail_op_authorize_tenant() before querying; cross-tenant requests fail
 *   closed with RAIL_ERR_DENIED; zero passenger PII columns are ever touched.
 * Telemetry: Records RAIL_METRIC_OP_QUERY_FILTER.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_query_summary(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    rail_store_op_summary_t *out_sum);

/**
 * rail_store_op_query_txns - Tenant-isolated Zero-PII attribution projection.
 *
 * Purpose/WHY: Projects ticket_attributions strictly into compile-time PII-free
 *   rail_operator_txn_view_t rows scoped to @principal->entity_code (or requested entity
 *   for CLEARING_ADMIN).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_query_txns(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    rail_operator_txn_view_t *out_rows,
    size_t max_rows,
    size_t *out_count);

/**
 * rail_store_op_query_corridor_metrics - Anonymized corridor passenger & revenue rollup.
 *
 * Invariants: Strictly tenant-scoped via rail_op_authorize_tenant(); small buckets
 *   suppressed via rail_op_suppress_small_cells() (returns -1 when count < 10).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_op_query_corridor_metrics(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    rail_store_op_corridor_metric_t *out_metrics,
    size_t max_rows,
    size_t *out_count);


/* ========================================================================= */
/* 10. PUBLIC API: LIVE SERVICE TIMINGS, MOBILE ACCOUNTS & NOTIFICATIONS     */
/* ========================================================================= */

typedef enum rail_pax_notif_kind {
    RAIL_NOTIF_DELAY             = 1,
    RAIL_NOTIF_CANCELLED         = 2,
    RAIL_NOTIF_PLATFORM_CHANGE   = 3,
    RAIL_NOTIF_CONSIST_SWAP      = 4,
    RAIL_NOTIF_DELAY_REPAY_READY = 5,
    RAIL_NOTIF_ASSIST_CONFIRMED  = 6
} rail_pax_notif_kind_t;

#define RAIL_MOB_NOTIFY_DELAYS   (1u << 0u)
#define RAIL_MOB_NOTIFY_PLATFORM (1u << 1u)
#define RAIL_MOB_NOTIFY_REPAY    (1u << 2u)
#define RAIL_MOB_NOTIFY_ALL      (7u)

typedef struct rail_store_service_timing {
    char     route_train_date[48];
    char     toc_code[4];
    char     origin_crs[4];
    char     dest_crs[4];
    char     sched_dep_hhmm[8];
    char     sched_arr_hhmm[8];
    uint32_t delay_min;
    bool     cancelled;
    char     platform[16];
    char     reason_code[16];
    char     reason_text[128];
    char     ticket_acceptance_tocs[64];
    uint64_t updated_utc_ms;
} rail_store_service_timing_t;

/* Zero-PII aggregate return for operator delay push (enforces GDPR k>=10 small-cell flag) */
typedef struct rail_store_delay_push_res {
    uint32_t        affected_bookings;
    bool            suppressed_small_cell; /* true when 0 < affected_bookings < 10 */
    rail_money_t    total_repay_liability_minor;
    rail_currency_t currency;
} rail_store_delay_push_res_t;

typedef struct rail_store_mobile_account {
    uint64_t account_id;
    uint8_t  subject_id[RAIL_COMP_UUID_LEN];
    uint8_t  email_hmac[32];
    uint8_t  pw_hash[32];
    uint8_t  pw_salt[16];
    uint32_t pbkdf2_iters;
    uint8_t  wallet_auth_token[32];
    char     push_token[128];
    uint32_t notify_mask;
    uint64_t created_utc_ms;
    uint64_t revoked_before_ts;
} rail_store_mobile_account_t;

typedef struct rail_store_passenger_notif {
    uint64_t              notif_id;
    uint8_t               subject_id[RAIL_COMP_UUID_LEN];
    uint64_t              booking_id;
    char                  route_train_date[48];
    rail_pax_notif_kind_t kind;
    uint32_t              delay_min;
    rail_money_t          repay_minor;
    rail_currency_t       currency;
    char                  platform[16];
    char                  reason_code[16];
    char                  reason_text[128];
    char                  ticket_acceptance_tocs[64];
    uint64_t              created_utc_ms;
    uint64_t              acked_utc_ms;
} rail_store_passenger_notif_t;

/**
 * rail_store_service_delay_push - Upsert live train timing, fan-out notifications & Delay Repay.
 *
 * Purpose/WHY: Atomically updates service_timings inside ONE BEGIN IMMEDIATE transaction,
 *   locates all non-cancelled/non-refunded bookings on @timing->route_train_date scoped to
 *   @timing->toc_code (or network-wide for NR/RSP/GOV), computes statutory NRCoT/EU Delay
 *   Repay via rail_comp_calc_delay_repay(), inserts per-passenger passenger_notifications,
 *   and writes a zero-PII "rail.notify.service_delay" outbox + signed audit_log row.
 * Preconditions: @store open; @timing non-NULL with non-empty route_train_date & toc_code.
 * Invariants: Enforces cross-TOC tenant isolation (TOC A cannot overwrite TOC B timings or
 *   notify TOC B passengers); returns aggregate counts & k<10 suppression flag only.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_service_delay_push(
    rail_store_t *store,
    const rail_store_service_timing_t *timing,
    uint64_t now_utc_ms,
    rail_store_delay_push_res_t *out_res);

/**
 * rail_store_service_timing_get / rail_store_service_timings_list - Query live service timings.
 *
 * Purpose/WHY: Reads current live platform, delay, cancellation, and ticket-acceptance state
 *   for one train-date (using cached prepared stmt) or all recent timings filtered by TOC.
 * Preconditions: @store open; output pointers non-NULL; @toc_or_null optional TOC filter.
 * Invariants: Read-only; zero heap allocation; returns zero-PII operational timing fields only.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_service_timing_get(
    rail_store_t *store,
    const char *route_train_date,
    rail_store_service_timing_t *out_timing);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_service_timings_list(
    rail_store_t *store,
    const char *toc_or_null,
    rail_store_service_timing_t *out_recs,
    size_t max_recs,
    size_t *out_count);

/**
 * rail_store_mobile_account_register / lookup_email_hmac / get_by_id / get_by_subject /
 * update_prefs / erase_by_subject - Zero-plaintext-email mobile passenger persistence.
 *
 * Purpose/WHY: Indexes mobile passenger accounts strictly by 32B keyed email_hmac (never
 *   raw email), stores PBKDF2 hash + Apple PassKit wallet_auth_token + push preferences,
 *   and supports GDPR Art. 17 erasure wiping push_token/credentials/sessions atomically.
 * Preconditions: @store open; required account/subject pointers non-NULL; @pbkdf2_iters>=1000.
 * Invariants: Rejects Luhn PANs in push_token; uses persistent cached lookups on hot paths;
 *   erasure replaces email_hmac with CSPRNG tombstone and revokes all active tokens.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT, RAIL_ERR_NOT_FOUND, RAIL_ERR_DENIED, INVALID, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_account_register(
    rail_store_t *store,
    const rail_store_mobile_account_t *acct,
    uint64_t *out_account_id);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_account_lookup_email_hmac(
    rail_store_t *store,
    const uint8_t email_hmac[32],
    rail_store_mobile_account_t *out_acct);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_account_get_by_id(
    rail_store_t *store,
    uint64_t account_id,
    rail_store_mobile_account_t *out_acct);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_mobile_account_get_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_mobile_account_t *out_acct);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_account_update_prefs(
    rail_store_t *store,
    uint64_t account_id,
    const char *push_token_or_null,
    uint32_t notify_mask);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_mobile_erase_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t now_utc_ms);

/**
 * rail_store_mobile_refresh_issue / rotate / revoke_all - Rotating refresh token family.
 *
 * Purpose/WHY: Stores ONLY 32B SHA-256 token hashes. On rotation, if @old_hash was already
 *   used or revoked (replay attack!), atomically revokes ALL refresh tokens for that account
 *   and bumps revoked_before_ts = MAX(revoked_before_ts + 1, @now_ms) before returning AUTH.
 * Preconditions: @store open; non-zero 32B token hashes; @expires_utc_ms / @new_exp_ms > now.
 * Invariants: Rejects tokens with tok_created <= revoked_before_ts (closes same-ms logout
 *   and replay races); commits nuclear revocation before returning RAIL_ERR_AUTH.
 * Returns: RAIL_OK, RAIL_ERR_AUTH (expired/unknown/replay-revoked), CONFLICT, INVALID, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_refresh_issue(
    rail_store_t *store,
    uint64_t account_id,
    const uint8_t token_hash[32],
    uint64_t expires_utc_ms,
    uint64_t now_utc_ms);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_mobile_refresh_rotate(
    rail_store_t *store,
    const uint8_t old_hash[32],
    const uint8_t new_hash[32],
    uint64_t new_exp_ms,
    uint64_t now_ms,
    uint64_t *out_account_id);

/* The access token must share the timestamp chosen inside the rotation transaction. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_refresh_rotate_at(
    rail_store_t *store,
    const uint8_t old_hash[32],
    const uint8_t new_hash[32],
    uint64_t new_exp_ms,
    uint64_t now_ms,
    uint64_t *out_account_id,
    uint64_t *out_issued_ms);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_mobile_revoke_all(
    rail_store_t *store,
    uint64_t account_id,
    uint64_t now_ms);

/**
 * rail_store_booking_list_by_subject / rail_store_booking_list_with_timings_by_subject -
 * List passenger bookings newest first (optionally LEFT JOINed with live service_timings).
 *
 * Purpose/WHY: Provides subject-scoped booking retrieval using cached prepared statements;
 *   the joined variant eliminates the N+1 query storm for GET /api/v1/mobile/bookings.
 * Preconditions: @store open; @subject_id and @out_count non-NULL; @out_bks non-NULL when @max_bks > 0.
 * Invariants: Strictly scoped to WHERE subject_id=?1; newest first; zero heap allocation.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_booking_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_booking_t *out_bks,
    size_t max_bks,
    size_t *out_count);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_booking_list_with_timings_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_booking_t *out_bks,
    rail_store_service_timing_t *out_timings,
    bool *out_has_timing,
    size_t max_bks,
    size_t *out_count);

/**
 * rail_store_notif_list_by_subject / rail_store_notif_ack - Subject-scoped live notifications.
 *
 * Purpose/WHY: Lists passenger delay/platform/consist/Delay-Repay notifications newest first
 *   and enforces strict subject ownership (WHERE notif_id=? AND subject_id=?) on acknowledge.
 *   The unread view includes only the latest service and latest formation update per
 *   booking. Full history keeps superseded notifications and their original read state.
 * Preconditions: @store open; @subject_id non-NULL; @notif_id > 0 for ack; @out_count non-NULL.
 * Invariants: Uses cached prepared statements; cross-subject ack returns RAIL_ERR_NOT_FOUND.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND (wrong subject or id), RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_notif_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    bool unacked_only,
    rail_store_passenger_notif_t *out_notifs,
    size_t max_notifs,
    size_t *out_count);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_notif_ack(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t notif_id,
    uint64_t now_utc_ms);

/* ========================================================================= */
/* 11. PUBLIC API: UK GOV OVERSIGHT, WAR-ROOM SIM, FLEXI CARNETS & CROWDING  */
/* ========================================================================= */

#define RAIL_STORE_GOV_MAX_CORRIDORS 16u


/* Zero-PII corridor KPI row for UK Parliament Select Committee / DfT / ORR */
typedef struct rail_store_gov_corridor_kpi {
    uint16_t     corridor_id;
    char         origin_crs[4];
    char         dest_crs[4];
    char         toc_code[4];
    uint16_t     dist_km;
    uint16_t     dist_miles;
    int64_t      bookings_count;        /* -1 if 0 < raw < 10 (k-anonymity suppressed) */
    bool         suppressed_small_cell;
    rail_money_t gross_fare_p;
    int64_t      pence_per_mile_x10;    /* Integer tenths of a penny per mile */
    int64_t      pence_per_km_x10;      /* Integer tenths of a penny per km   */
    rail_money_t delay_repay_p;
    uint32_t     avg_delay_min;
    uint32_t     cancelled_count;
    bool         electrified_25kv;
} rail_store_gov_corridor_kpi_t;

/* Zero-PII National UK Rail Oversight Report (3FA Read-Only, k-anonymized) */
typedef struct rail_store_gov_oversight {
    /* Network fare economics */
    int64_t      total_bookings;
    rail_money_t total_gross_gbp_p;
    rail_money_t total_gross_eur_c;
    int64_t      total_passenger_km;
    int64_t      total_passenger_miles;
    int64_t      avg_pence_per_mile_x10;
    int64_t      avg_pence_per_km_x10;
    /* Carrier vs Railway Infrastructure split (GBP pence) */
    rail_money_t carrier_orcats_p;
    rail_money_t infra_nr_vuc_p;
    rail_money_t infra_nr_icc_p;
    rail_money_t infra_hs1_p;
    rail_money_t infra_hxi_et_p;
    rail_money_t sfo_station_p;
    rail_money_t retail_comm_p;         /* RDG TSA commission + PSP acquiring fees */
    rail_money_t delay_repay_paid_p;
    uint32_t     delay_repay_bps_of_rev;
    bool         attribution_conserved;
    /* ORR punctuality & short-formations */
    uint32_t     services_tracked;
    uint32_t     on_time_count;
    uint32_t     ppm_count;
    uint32_t     delayed_15_plus;
    uint32_t     cancelled_count;
    uint32_t     ppm_bps;
    uint32_t     casl_bps;
    uint32_t     consist_swaps_count;
    /* Accessibility (strict Art. 9 k>=25 suppression) & Net Zero CO2e */
    int64_t      disabled_railcard_count; /* -1 when raw < 25 via rail_op_suppress_small_cells() */
    int64_t      electrified_pax_km;
    uint32_t     electrified_bps;
    int64_t      co2_saved_vs_car_kg;
    int64_t      co2_saved_vs_flight_kg;
    /* Top corridors sorted by revenue/volume */
    size_t                        corridor_count;
    rail_store_gov_corridor_kpi_t corridors[RAIL_STORE_GOV_MAX_CORRIDORS];
} rail_store_gov_oversight_t;


/* UK National Rail Flexi-Season 8-in-28-Day Digital Carnet */
typedef struct rail_store_flexi_carnet {
    uint64_t     carnet_id;
    uint8_t      subject_id[RAIL_COMP_UUID_LEN];
    char         origin_crs[4];
    char         dest_crs[4];
    char         toc_code[4];
    uint32_t     valid_from_day;    /* UTC epoch day (unix_sec / 86400) */
    uint8_t      max_days;          /* Default 8 days within 28-day window */
    uint8_t      days_used;         /* popcount(active_days_mask) */
    uint8_t      days_remaining;    /* max_days - days_used */
    uint8_t      pad_;
    uint64_t     active_days_mask;  /* Bit d in [0..27] => day (valid_from_day + d) active */
    rail_money_t price_minor;
    uint64_t     created_utc_ms;
} rail_store_flexi_carnet_t;


/**
 * rail_store_gov_oversight_query - Zero-PII UK Parliamentary / DfT / ORR national report.
 *
 * Purpose/WHY: Aggregates network fare economics (pence/mile & pence/km x10), Carrier vs
 *   Railway-Owner ORCATS/VUC/ICC/HS1/HXI/ET/SFO splits, ORR punctuality (PPM/CaSL),
 *   short-formation counts, strict k>=25 Art. 9 Disabled Railcard suppression, and DEFRA
 *   CO2e modal savings (via rail_uk_calc_co2_grams()). Appends an immutable hash-chained
 *   RAIL_AUDIT_GOV_OVERSIGHT_QUERY entry to audit_log whenever store->has_audit_key.
 * Preconditions: @store open; @principal verified via 3FA as RAIL_OP_ROLE_GOV_OVERSIGHT;
 *   @out non-NULL. Zero passenger PII columns are ever selected.
 * Invariants: Small-cell corridors (0 < n < 10) suppress both bookings_count (-1) and
 *   monetary/rate fields (0) to prevent algebraic back-solving of passenger counts.
 * Returns: RAIL_OK, RAIL_ERR_DENIED (non-GOV role), RAIL_ERR_INVALID, OVERFLOW, or DB.
 */
RAIL_DEF RAIL_COLD RAIL_NODISCARD rail_err_t rail_store_gov_oversight_query(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    uint64_t now_utc_ms,
    rail_store_gov_oversight_t *out);



/**
 * rail_store_flexi_carnet_issue / activate_day / list_by_subject - 8-in-28 Flexi-Season API.
 *
 * Purpose/WHY: Persists UK Flexi-Season carnets with a 64-bit active_days_mask (bits 0..27).
 *   Activation enforces strict subject_id ownership, 28-day validity window, O(1) bitmask
 *   idempotency on same-day re-taps, and hard max_days (default 8) popcount cap.
 * Preconditions: @store open; non-zero @subject_id; valid 3-letter CRS codes & price >= 0.
 * Invariants: Atomic BEGIN IMMEDIATE bitmask update; idempotent repeat returns RAIL_OK with
 *   *@out_already_active = true; 9th distinct day fails closed with RAIL_ERR_CONFLICT.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND (wrong subject/id), RAIL_ERR_CONFLICT (days exhausted),
 *   RAIL_ERR_INVALID (outside 28-day window or bad args), or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_flexi_carnet_issue(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *origin_crs,
    const char *dest_crs,
    const char *toc_code,
    uint32_t valid_from_day,
    uint8_t max_days_or_0,
    rail_money_t price_minor,
    uint64_t now_utc_ms,
    rail_store_flexi_carnet_t *out_carnet);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_flexi_carnet_activate_day(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t carnet_id,
    uint32_t utc_day,
    rail_store_flexi_carnet_t *out_carnet,
    bool *out_already_active);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_flexi_carnet_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_flexi_carnet_t *out_carnets,
    size_t max_carnets,
    size_t *out_count);

/* ========================================================================= */
/* 11. PUBLIC API: GBR FTS 120045-2026 ML FEATURES, LENNON SDCI+ & NOVATION  */
/* ========================================================================= */

/*
 * ZERO-PII, ZERO-ART.9, ZERO-FLOAT 64-BYTE ML/AI CORRIDOR FEATURE VECTOR (FTS 120045-2026 p.5):
 * Structurally omits subject_id, email_hmac, par_hash, and ALL GDPR Art. 9 disability/PRM fields.
 */
typedef struct rail_ml_feature_vec {
    uint64_t epoch_prefix;
    int64_t  bookings_cnt;          /* -1 when 0 < raw < 10 (k-anonymity suppressed!) */
    int64_t  mean_fare_p;           /* 0 when suppressed */
    int64_t  co2_saved_car_kg;      /* DEFRA integer kg CO2e saved vs car (0 when suppressed) */
    uint32_t avg_delay_x10;         /* Tenths of a minute */
    uint32_t dr_rate_bps;           /* Delay Repay claims / bookings in bps (0 when suppressed) */
    uint32_t load_factor_bps;       /* 0..10000 (0 when suppressed) */
    uint32_t pax_km_total;          /* 0 when suppressed */
    uint16_t corridor_id;
    uint8_t  toc_id;
    uint8_t  suppressed_small_cell;
    uint8_t  electrified_25kv;
    uint8_t  pad_[11];
} rail_ml_feature_vec_t;

RAIL_STATIC_ASSERT(sizeof(rail_ml_feature_vec_t) == 64u,
                   "rail_ml_feature_vec_t must be exactly 64 bytes");

/* Zero-PII RDG LENNON SDCI+ settlement/clearing record (omits all passenger PII) */
typedef struct rail_store_lennon_rec {
    uint64_t        booking_id;
    char            utn[16];
    char            origin_crs[4];
    char            dest_crs[4];
    char            toc_primary[4];
    char            tis_machine_id[8]; /* Fixed RDG TIS identifier "GBR0001" */
    uint8_t         status;
    uint8_t         pad_;
    uint16_t        bike_slot_1based;
    rail_currency_t currency;
    rail_money_t    net_fare_minor;
    uint64_t        parent_booking_id;
    uint64_t        created_utc_ms;
} rail_store_lennon_rec_t;

/* 5-Stage 14-DFTO-TOC Staged Migration & Rollback State Machine (FTS 120045-2026) */
typedef enum rail_gbr_toc_stage {
    RAIL_GBR_STAGE_LEGACY   = 0,
    RAIL_GBR_STAGE_REVIEWED = 1,
    RAIL_GBR_STAGE_TRIAL    = 2,
    RAIL_GBR_STAGE_SWITCHED = 3,
    RAIL_GBR_STAGE_RETIRED  = 4
} rail_gbr_toc_stage_t;

typedef enum rail_gbr_toc_action {
    RAIL_GBR_ACT_REVIEW = 0,
    RAIL_GBR_ACT_TRIAL  = 1,
    RAIL_GBR_ACT_SWITCH = 2,
    RAIL_GBR_ACT_REVERT = 3,
    RAIL_GBR_ACT_RETIRE = 4
} rail_gbr_toc_action_t;

/* GBR Phase-2 14-DFTO-TOC Consolidation & DFTO -> GBR Authority Novation state */
typedef struct rail_store_gbr_state {
    char     authority_code[16]; /* Default "DFTO", novatable to "GBR" */
    uint32_t cutover_toc_mask;   /* Bit i => DFTO TOC id i is SWITCHED or RETIRED */
    uint32_t dfto_target_mask;   /* rail_uk_dfto_consolidation_mask() (0x0000FE7F, 14 TOCs) */
    uint8_t  migrated_count;     /* popcount(cutover_toc_mask & dfto_target_mask) */
    uint8_t  target_count;       /* popcount(dfto_target_mask) == 14 */
    uint8_t  retired_count;      /* Count of DFTO TOCs in RAIL_GBR_STAGE_RETIRED */
    uint8_t  pad_;
    uint64_t updated_utc_ms;
    uint64_t toc_stages_packed;  /* 14 DFTO TOCs x 3 bits (42 bits) of rail_gbr_toc_stage_t */
} rail_store_gbr_state_t;

/* Zero-Medical-PII Async Passenger Assist Confirmation Status (FTS 120045-2026) */
typedef enum rail_assist_status {
    RAIL_ASSIST_PENDING   = 0,
    RAIL_ASSIST_CONFIRMED = 1,
    RAIL_ASSIST_NO_REPLY  = 2
} rail_assist_status_t;

/*
 * ZERO-MEDICAL-PII PASSENGER ASSIST COORDINATION RECORD (FTS 120045-2026):
 * Structurally omits ALL GDPR Art. 9 medical/disability/condition fields.
 */
typedef struct rail_store_assist {
    char                 assist_ref[32];        /* Opaque CSPRNG hex "AST-<16hex>" */
    uint64_t             booking_id;
    uint8_t              subject_id[RAIL_COMP_UUID_LEN];
    char                 origin_crs[4];
    char                 dest_crs[4];
    char                 toc_code[4];
    rail_assist_status_t status;
    uint64_t             requested_utc_ms;
    uint64_t             reply_deadline_utc_ms;
    uint64_t             confirmed_utc_ms;
    char                 staff_ref[32];
} rail_store_assist_t;


/**
 * rail_store_ml_extract_features - Extract zero-PII, zero-Art.9 64B ML corridor features.
 *
 * Purpose/WHY: Aggregates active bookings, service_timings delays, approved Delay Repay
 *   rates, and DEFRA CO2e savings per corridor into 64-byte integer tensors stamped with
 *   @epoch_prefix for GDPR/DUAA 2025 compliant demand & punctuality analytics.
 * Preconditions: @store open; @out_count non-NULL; @out_vecs non-NULL when @max_vecs > 0.
 * Invariants: Structurally PII-free and Art. 9-free; small cells (0 < raw < 10) set
 *   bookings_cnt = -1 and zero mean_fare_p/co2_saved_car_kg/pax_km_total/dr_rate_bps/
 *   load_factor_bps to prevent algebraic back-solving. Zero floats, zero heap allocation.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_ml_extract_features(
    rail_store_t *store,
    uint64_t epoch_prefix,
    rail_ml_feature_vec_t *out_vecs,
    size_t max_vecs,
    size_t *out_count);

/**
 * rail_store_lennon_sdci_export - Export zero-PII RDG LENNON SDCI+ clearing records.
 *
 * Purpose/WHY: Streams deterministic ascending-booking_id settlement records stamped with
 *   TIS machine ID "GBR0001" and computes a canonical big-endian SHA-256 manifest digest
 *   over all exported records with zero passenger PII and zero heap allocation.
 * Preconditions: @store open; @out_count and @out_manifest_sha256 non-NULL;
 *   @out_recs non-NULL when @max_recs > 0.
 * Invariants: Read-only snapshot; manifest digest is bit-for-bit deterministic across hosts.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_lennon_sdci_export(
    rail_store_t *store,
    rail_store_lennon_rec_t *out_recs,
    size_t max_recs,
    size_t *out_count,
    uint8_t out_manifest_sha256[32]);

/**
 * rail_store_gbr_state_get / rail_store_gbr_toc_stage_get / rail_store_gbr_toc_transition /
 * rail_store_gbr_toc_cutover / rail_store_gbr_novate_authority -
 * GBR Phase-2 14-DFTO-TOC 5-stage consolidation, REVERT rollback & DFTO -> GBR novation API.
 *
 * Purpose/WHY: Persists the statutory contracting authority code ("DFTO" -> "GBR"),
 *   14-DFTO-TOC cutover bitmask, and 42-bit packed 5-stage lifecycle (LEGACY -> REVIEWED ->
 *   TRIAL -> SWITCHED <-> REVERT -> RETIRED) in gbr_authority (FTS 120045-2026), emitting
 *   zero-PII "rail.gbr.governance" outbox events + hash-chained audit_log rows on mutation.
 * Preconditions: @store open; @principal verified RAIL_OP_ROLE_CLEARING_ADMIN for transition;
 *   valid DFTO TOC code/id; uppercase [A-Z0-9_-]{2,15} @new_authority for novation.
 * Invariants: Blocks GOV_OVERSIGHT & non-admin roles with RAIL_ERR_DENIED; REVERT requires
 *   SWITCHED (rolls back to TRIAL without modifying bookings); RETIRE requires SWITCHED
 *   (returns RAIL_ERR_CONFLICT before SWITCHED); zero passenger PII.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, RAIL_ERR_CONFLICT, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED rail_gbr_toc_stage_t rail_store_gbr_toc_stage_get(
    const rail_store_gbr_state_t *st,
    uint32_t toc_id);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_gbr_state_get(
    rail_store_t *store,
    rail_store_gbr_state_t *out);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_gbr_toc_transition(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *toc_code,
    rail_gbr_toc_action_t action,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out_state);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_gbr_toc_cutover(
    rail_store_t *store,
    uint8_t toc_id,
    bool migrated,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_gbr_novate_authority(
    rail_store_t *store,
    const char *new_authority,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out);

/**
 * rail_store_assist_create / rail_store_assist_confirm / rail_store_assist_get -
 * Zero-medical-PII async Passenger Assist coordination & no-reply fallback (table #26).
 *
 * Purpose/WHY: Tracks station boarding assistance requests using opaque CSPRNG "AST-<hex>"
 *   references, operator confirmation with staff_ref, and deterministic NO_REPLY fallback
 *   once @now_ms exceeds reply_deadline_utc_ms (FTS 120045-2026) with ZERO medical PII.
 * Preconditions: @store open; non-zero @subject_id; valid 3-letter CRS codes & TOC;
 *   @principal authorized to mutate @toc_code for confirm (GOV_OVERSIGHT denied).
 * Invariants: Constant-time rail_ct_equal() subject ownership on _get; zero GDPR Art. 9
 *   disability/medical columns; emits zero-PII "rail.assist.confirmed" outbox + audit row.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, RAIL_ERR_NOT_FOUND, RAIL_ERR_INVALID, OVERFLOW, or DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_assist_create(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t booking_id,
    const char *origin_crs,
    const char *dest_crs,
    const char *toc_code,
    uint64_t now_ms,
    uint64_t reply_timeout_ms,
    rail_store_assist_t *out_rec);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_assist_confirm(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *assist_ref,
    const char *staff_ref,
    uint64_t now_ms,
    rail_store_assist_t *out_rec);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_assist_get(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *assist_ref,
    uint64_t now_ms,
    rail_store_assist_t *out_rec);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_STORAGE_SQLITE_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_STORAGE_SQLITE_IMPLEMENTATION
#ifndef RAIL_STORAGE_SQLITE_IMPL_DONE
#define RAIL_STORAGE_SQLITE_IMPL_DONE

#include <sqlite3.h>

typedef enum rail_store__stmt_id {
    RAIL_STMT_TX_BEGIN_IMM = 0,
    RAIL_STMT_TX_BEGIN_DEF,
    RAIL_STMT_TX_COMMIT,
    RAIL_STMT_TX_ROLLBACK,
    RAIL_STMT_FENCE_GET,
    RAIL_STMT_FENCE_UPSERT,
    RAIL_STMT_BOOKING_INS,
    RAIL_STMT_BOOKING_GET_ID,
    RAIL_STMT_BOOKING_GET_REF,
    RAIL_STMT_BOOKING_GET_UTN,
    RAIL_STMT_PAYMENT_UPSERT,
    RAIL_STMT_PAYMENT_GET,
    RAIL_STMT_LEDGER_JRN_INS,
    RAIL_STMT_LEDGER_ENT_INS,
    RAIL_STMT_LEDGER_ENT_BY_JRN,
    RAIL_STMT_ATTR_INS,
    RAIL_STMT_TAP_INS,
    RAIL_STMT_CL_JOURNEY_INS,
    RAIL_STMT_HOTLIST_MAX_VER,
    RAIL_STMT_HOTLIST_UPSERT,
    RAIL_STMT_HOTLIST_CHECK,
    RAIL_STMT_OUTBOX_INS,
    RAIL_STMT_OUTBOX_CLAIM_TOPIC,
    RAIL_STMT_OUTBOX_MARK_PUB,
    RAIL_STMT_AUDIT_INS,
    RAIL_STMT_DR_INS,
    RAIL_STMT_SRV_TIMING_GET,
    RAIL_STMT_MOB_ACCT_BY_ID,
    RAIL_STMT_MOB_ACCT_BY_EMAIL,
    RAIL_STMT_MOB_ACCT_BY_SUBJ,
    RAIL_STMT_BK_LIST_BY_SUBJ,
    RAIL_STMT_BK_LIST_JOIN_TIMING,
    RAIL_STMT_NOTIF_LIST_UNACK,
    RAIL_STMT_NOTIF_LIST_ALL,
    RAIL_STMT_NOTIF_ACK,
    RAIL_STMT_GBR_STATE_GET,
    RAIL_STMT_ASSIST_INS,
    RAIL_STMT_ASSIST_GET,
    RAIL_STMT_BK_ATTACH_ETICKET,
    RAIL_STMT_BK_FIND_BY_PI,
    RAIL_STMT_DR_POSTED,
    RAIL_STMT_BK_SURRENDER,
    RAIL_STMT_BK_SURRENDER_UPDATE,
    RAIL_STMT_SPLIT_INS,
    RAIL_STMT_SPLIT_LIST,
    RAIL_STMT_SCAN_GET,
    RAIL_STMT_SCAN_PART,
    RAIL_STMT_SCAN_BOOKING,
    RAIL_STMT_COUNT_
} rail_store__stmt_id_t;

RAIL_STATIC_ASSERT((size_t)RAIL_STMT_COUNT_ <= (size_t)RAIL_STORE_RS_STMT_BASE,
                   "rail_storage_sqlite.h statements must fit below RAIL_STORE_RS_STMT_BASE");

/* ========================================================================= */
/* INTERNAL HELPERS: STRING & SQLITE TRANSACTION HELPERS                     */
/* ========================================================================= */

static void rail_store__copy_str(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static void rail_store__copy_col_str(sqlite3_stmt *stmt, int col, char *dst, size_t dst_cap)
{
    const unsigned char *txt;
    int                  n;
    if (!dst || dst_cap == 0u) return;
    dst[0] = '\0';
    if (!stmt || sqlite3_column_type(stmt, col) == SQLITE_NULL) return;
    txt = sqlite3_column_text(stmt, col);
    n   = sqlite3_column_bytes(stmt, col);
    if (!txt || n <= 0) return;
    {
        size_t len = (size_t)n;
        if (len >= dst_cap) len = dst_cap - 1u;
        memcpy(dst, txt, len);
        dst[len] = '\0';
    }
}

static bool rail_store__copy_col_blob(sqlite3_stmt *stmt, int col, uint8_t *dst, size_t exact_len)
{
    const void *p;
    int         n;
    if (!stmt || !dst || sqlite3_column_type(stmt, col) == SQLITE_NULL) return false;
    p = sqlite3_column_blob(stmt, col);
    n = sqlite3_column_bytes(stmt, col);
    if (!p || n < 0 || (size_t)n != exact_len) return false;
    memcpy(dst, p, exact_len);
    return true;
}

static rail_err_t rail_store__exec_sql(sqlite3 *db, const char *sql)
{
    char *errmsg = NULL;
    int   rc;
    if (!db || !sql) return RAIL_ERR_INVALID;
    rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (errmsg) sqlite3_free(errmsg);
    return (rc == SQLITE_OK) ? RAIL_OK : RAIL_ERR_DB;
}

static rail_err_t rail_store__map_sqlite_err(int rc);

/* Lazy SQLITE_PREPARE_PERSISTENT statement cache (eliminates per-query SQL parse/plan) */
static sqlite3_stmt *rail_store__cached_stmt(
    rail_store_t *store, rail_store__stmt_id_t id, const char *sql)
{
    sqlite3_stmt *stmt;
    if (!store || !store->db_handle || (size_t)id >= RAIL_STORE_STMT_CACHE_MAX) return NULL;
    stmt = (sqlite3_stmt *)store->stmt_cache[id];
    if (RAIL_LIKELY(stmt != NULL)) {
        (void)sqlite3_reset(stmt);
        (void)sqlite3_clear_bindings(stmt);
        return stmt;
    }
    if (sqlite3_prepare_v3((sqlite3 *)store->db_handle, sql, -1,
                           SQLITE_PREPARE_PERSISTENT, &stmt, NULL) != SQLITE_OK) {
        return NULL;
    }
    store->stmt_cache[id] = stmt;
    return stmt;
}

static void rail_store__stmt_reset(sqlite3_stmt *stmt)
{
    if (stmt) {
        (void)sqlite3_reset(stmt);
        (void)sqlite3_clear_bindings(stmt);
    }
}

static rail_err_t rail_store__tx_step(
    rail_store_t *store, rail_store__stmt_id_t id, const char *sql)
{
    sqlite3_stmt *stmt = rail_store__cached_stmt(store, id, sql);
    int           rc;
    if (!stmt) return RAIL_ERR_DB;
    rc = sqlite3_step(stmt);
    rail_store__stmt_reset(stmt);
    return (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
}

static rail_err_t rail_store__tx_begin(rail_store_t *store)
{
    return rail_store__tx_step(store, RAIL_STMT_TX_BEGIN_IMM, "BEGIN IMMEDIATE;");
}

static rail_err_t rail_store__tx_begin_deferred(rail_store_t *store)
{
    return rail_store__tx_step(store, RAIL_STMT_TX_BEGIN_DEF, "BEGIN DEFERRED;");
}

static rail_err_t rail_store__tx_commit(rail_store_t *store)
{
    return rail_store__tx_step(store, RAIL_STMT_TX_COMMIT, "COMMIT;");
}

static void rail_store__tx_rollback(rail_store_t *store)
{
    if (!store || !store->db_handle) return;
    if (sqlite3_get_autocommit((sqlite3 *)store->db_handle) != 0) return;
    if (rail_store__tx_step(store, RAIL_STMT_TX_ROLLBACK, "ROLLBACK;") != RAIL_OK) {
        (void)rail_store__exec_sql((sqlite3 *)store->db_handle, "ROLLBACK;");
    }
}

static int rail_store__bind_text_safe(sqlite3_stmt *stmt, int idx, const char *s)
{
    size_t len;
    if (!s) return sqlite3_bind_null(stmt, idx);
    len = strlen(s);
    if (len > (size_t)INT_MAX) return SQLITE_TOOBIG;
    return sqlite3_bind_text(stmt, idx, s, (int)len, SQLITE_TRANSIENT);
}

static int rail_store__bind_blob_safe(sqlite3_stmt *stmt, int idx, const void *p, size_t len)
{
    if (!p) return sqlite3_bind_null(stmt, idx);
    if (len > (size_t)INT_MAX) return SQLITE_TOOBIG;
    return sqlite3_bind_blob(stmt, idx, p, (int)len, SQLITE_TRANSIENT);
}

static rail_err_t rail_store__map_sqlite_err(int rc)
{
    if (rc == SQLITE_OK || rc == SQLITE_ROW || rc == SQLITE_DONE) return RAIL_OK;
    if (rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_TRIGGER || rc == SQLITE_CONSTRAINT_UNIQUE ||
        rc == SQLITE_CONSTRAINT_PRIMARYKEY) {
        return RAIL_ERR_CONFLICT;
    }
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) return RAIL_ERR_TIMEOUT;
    if (rc == SQLITE_NOMEM) return RAIL_ERR_NOMEM;
    return RAIL_ERR_DB;
}


/* ========================================================================= */
/* SQLITE3 WAL SCHEMA DDL                                                    */
/* ========================================================================= */

static const char *const k_rail_store_ddl[] = {
    /* Chunk 1: Fencing, GDPR Subjects/DEKs/Tombstones & Railcard Proofs */
    "CREATE TABLE IF NOT EXISTS shard_fence ("
    "  shard_id INTEGER PRIMARY KEY,"
    "  fencing_token INTEGER NOT NULL DEFAULT 0,"
    "  updated_utc_ms INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS subjects ("
    "  subject_id BLOB PRIMARY KEY,"
    "  email_hmac BLOB NOT NULL UNIQUE,"
    "  jurisdiction INTEGER NOT NULL,"
    "  lawful_basis_mask INTEGER NOT NULL,"
    "  subject_flags INTEGER NOT NULL DEFAULT 0,"
    "  dek_gen INTEGER NOT NULL DEFAULT 1,"
    "  name_iv BLOB NOT NULL, name_tag BLOB NOT NULL, name_ct BLOB NOT NULL,"
    "  email_iv BLOB NOT NULL, email_tag BLOB NOT NULL, email_ct BLOB NOT NULL,"
    "  phone_iv BLOB NOT NULL, phone_tag BLOB NOT NULL, phone_ct BLOB NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  erased_utc_ms INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS subject_keys ("
    "  subject_id BLOB PRIMARY KEY,"
    "  kek_version INTEGER NOT NULL,"
    "  dek_gen INTEGER NOT NULL,"
    "  wrap_iv BLOB NOT NULL,"
    "  wrapped_dek BLOB NOT NULL,"
    "  wrap_tag BLOB NOT NULL,"
    "  status INTEGER NOT NULL,"
    "  jurisdiction INTEGER NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  shredded_utc_ms INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS shred_tombstones ("
    "  subject_id BLOB PRIMARY KEY,"
    "  shredded_utc_ms INTEGER NOT NULL,"
    "  audit_seq INTEGER NOT NULL,"
    "  tombstone_hmac BLOB NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS railcard_proofs ("
    "  proof_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  subject_id BLOB NOT NULL,"
    "  railcard_code TEXT NOT NULL,"
    "  basis_mask INTEGER NOT NULL,"
    "  art9_consent_id INTEGER NOT NULL,"
    "  verified_utc_ms INTEGER NOT NULL,"
    "  expiry_utc_ms INTEGER NOT NULL,"
    "  purge_after_utc_ms INTEGER NOT NULL,"
    "  proof_salt BLOB NOT NULL,"
    "  salted_proof_hmac BLOB NOT NULL,"
    "  apd_policy_ref TEXT NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_rc_proof_sub ON railcard_proofs(subject_id);",
    /* Chunk 2: Seat Inventory, Holds, Bookings & Payment Intents */
    "CREATE TABLE IF NOT EXISTS train_inventory ("
    "  route_train_date TEXT PRIMARY KEY,"
    "  corridor_id INTEGER NOT NULL,"
    "  stop_count INTEGER NOT NULL,"
    "  total_seats INTEGER NOT NULL,"
    "  first_class_seats INTEGER NOT NULL,"
    "  prm_count INTEGER NOT NULL,"
    "  bike_count INTEGER NOT NULL,"
    "  bitmasks_blob BLOB NOT NULL,"
    "  version INTEGER NOT NULL DEFAULT 1,"
    "  updated_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS seat_holds ("
    "  hold_id INTEGER PRIMARY KEY,"
    "  route_train_date TEXT NOT NULL,"
    "  space_kind INTEGER NOT NULL,"
    "  seat_index INTEGER NOT NULL,"
    "  leg_mask INTEGER NOT NULL,"
    "  booking_id INTEGER NOT NULL DEFAULT 0,"
    "  expires_utc_ms INTEGER NOT NULL,"
    "  state INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_seat_holds_train ON seat_holds(route_train_date, state);"
    "CREATE TABLE IF NOT EXISTS bookings ("
    "  booking_id INTEGER PRIMARY KEY,"
    "  booking_ref TEXT NOT NULL UNIQUE,"
    "  utn TEXT NOT NULL UNIQUE,"
    "  subject_id BLOB NOT NULL,"
    "  route_train_date TEXT NOT NULL,"
    "  corridor_id INTEGER NOT NULL,"
    "  origin_crs TEXT NOT NULL,"
    "  dest_crs TEXT NOT NULL,"
    "  toc_primary TEXT NOT NULL,"
    "  fare_tier INTEGER NOT NULL,"
    "  railcard_id INTEGER NOT NULL DEFAULT 0,"
    "  status INTEGER NOT NULL,"
    "  is_return INTEGER NOT NULL DEFAULT 0,"
    "  currency INTEGER NOT NULL,"
    "  gross_fare_minor INTEGER NOT NULL CHECK(gross_fare_minor >= 0),"
    "  discount_minor INTEGER NOT NULL CHECK(discount_minor >= 0),"
    "  net_fare_minor INTEGER NOT NULL CHECK(net_fare_minor >= 0),"
    "  seat_index INTEGER NOT NULL,"
    "  scan_count INTEGER NOT NULL DEFAULT 0,"
    "  max_scans INTEGER NOT NULL DEFAULT 1,"
    "  psp_used TEXT NOT NULL,"
    "  idempotency_key TEXT NOT NULL UNIQUE,"
    "  eticket_sig BLOB NOT NULL,"
    "  travel_utc_ms INTEGER NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  updated_utc_ms INTEGER NOT NULL,"
    "  bike_slot INTEGER NOT NULL DEFAULT 0,"
    "  parent_booking_id INTEGER NOT NULL DEFAULT 0,"
    "  split_count INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_bookings_sub ON bookings(subject_id, created_utc_ms DESC);"
    "CREATE TABLE IF NOT EXISTS payment_intents ("
    "  payment_id INTEGER PRIMARY KEY,"
    "  booking_id INTEGER NOT NULL,"
    "  intent_idem_key TEXT NOT NULL UNIQUE,"
    "  psp_idem_key TEXT NOT NULL,"
    "  psp_id TEXT NOT NULL,"
    "  vault_token_id TEXT NOT NULL,"
    "  par_hash BLOB,"
    "  amount_minor INTEGER NOT NULL CHECK(amount_minor >= 0),"
    "  currency INTEGER NOT NULL,"
    "  sca_mode TEXT NOT NULL,"
    "  state INTEGER NOT NULL,"
    "  attempt_count INTEGER NOT NULL DEFAULT 1,"
    "  psp_tx_ref TEXT NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  updated_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_pay_intent_txref ON payment_intents(psp_tx_ref);"
    "CREATE TABLE IF NOT EXISTS ledger_journals ("
    "  journal_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  idempotency_key TEXT NOT NULL UNIQUE,"
    "  event_type TEXT NOT NULL,"
    "  ref_id INTEGER NOT NULL,"
    "  currency INTEGER NOT NULL,"
    "  total_minor INTEGER NOT NULL CHECK(total_minor > 0),"
    "  posted_utc_ms INTEGER NOT NULL,"
    "  prev_hash BLOB NOT NULL,"
    "  entry_hash BLOB NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS ledger_entries ("
    "  entry_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  journal_id INTEGER NOT NULL REFERENCES ledger_journals(journal_id),"
    "  account_code TEXT NOT NULL,"
    "  entity_code TEXT NOT NULL,"
    "  debit_minor INTEGER NOT NULL CHECK(debit_minor >= 0),"
    "  credit_minor INTEGER NOT NULL CHECK(credit_minor >= 0),"
    "  CHECK((debit_minor > 0 AND credit_minor = 0) OR (credit_minor > 0 AND debit_minor = 0))"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_ledger_entries_j ON ledger_entries(journal_id);",
    /* Reserve one UTN namespace across existing through tickets and split legs.
     * Only the first leg may reuse its own parent booking's primary UTN. */
    "CREATE TABLE IF NOT EXISTS split_tickets("
    "booking_id INTEGER NOT NULL REFERENCES bookings(booking_id) ON DELETE CASCADE,"
    "leg INTEGER NOT NULL,utn TEXT NOT NULL UNIQUE,origin TEXT NOT NULL,dest TEXT NOT NULL,"
    "toc TEXT NOT NULL,fare INTEGER NOT NULL CHECK(fare>=0),sig BLOB NOT NULL CHECK(length(sig)=32),"
    "scans INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(booking_id,leg)) WITHOUT ROWID;"
    "CREATE TRIGGER IF NOT EXISTS split_utn_check BEFORE INSERT ON split_tickets "
    "WHEN EXISTS(SELECT 1 FROM bookings WHERE utn=NEW.utn AND (booking_id<>NEW.booking_id OR NEW.leg<>0)) "
    "BEGIN SELECT RAISE(ABORT,'duplicate UTN'); END;"
    "CREATE TRIGGER IF NOT EXISTS booking_utn_check BEFORE INSERT ON bookings "
    "WHEN EXISTS(SELECT 1 FROM split_tickets WHERE utn=NEW.utn) "
    "BEGIN SELECT RAISE(ABORT,'duplicate UTN'); END;"
    "CREATE TRIGGER IF NOT EXISTS recovery_utn_check BEFORE UPDATE OF utn ON bookings "
    "WHEN EXISTS(SELECT 1 FROM split_tickets WHERE utn=NEW.utn OR utn=OLD.utn) "
    "BEGIN SELECT RAISE(ABORT,'duplicate UTN'); END;",
    /* Chunk 3: Contactless Transit, Delay Repay & Transactional Outbox */
    /* Non-unique so historical databases can open without rewriting journals. */
    "CREATE INDEX IF NOT EXISTS idx_ledger_dr_ref ON ledger_journals(ref_id) "
    "WHERE event_type='DELAY_REPAY';"
    "CREATE TABLE IF NOT EXISTS contactless_taps ("
    "  tap_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  par_hash BLOB NOT NULL,"
    "  station_crs TEXT NOT NULL,"
    "  gate_id TEXT NOT NULL,"
    "  direction INTEGER NOT NULL,"
    "  oda_status INTEGER NOT NULL,"
    "  decision INTEGER NOT NULL,"
    "  offline_seq INTEGER NOT NULL DEFAULT 0,"
    "  transit_day INTEGER NOT NULL,"
    "  tap_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_cl_taps_par ON contactless_taps(par_hash, transit_day);"
    "CREATE TABLE IF NOT EXISTS contactless_journeys ("
    "  journey_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  par_hash BLOB NOT NULL,"
    "  transit_day INTEGER NOT NULL,"
    "  entry_crs TEXT NOT NULL,"
    "  exit_crs TEXT NOT NULL,"
    "  entry_utc_ms INTEGER NOT NULL,"
    "  exit_utc_ms INTEGER NOT NULL,"
    "  raw_fare_minor INTEGER NOT NULL,"
    "  capped_fare_minor INTEGER NOT NULL,"
    "  status INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_cl_j_par ON contactless_journeys(par_hash, transit_day);"
    "CREATE TABLE IF NOT EXISTS contactless_hotlist ("
    "  par_hash BLOB PRIMARY KEY,"
    "  version INTEGER NOT NULL UNIQUE,"
    "  reason INTEGER NOT NULL,"
    "  debt_minor INTEGER NOT NULL DEFAULT 0,"
    "  active INTEGER NOT NULL DEFAULT 1,"
    "  updated_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_hotlist_ver ON contactless_hotlist(version);"
    "CREATE TABLE IF NOT EXISTS delay_repay_claims ("
    "  claim_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  booking_id INTEGER NOT NULL,"
    "  subject_id BLOB NOT NULL,"
    "  toc_code TEXT NOT NULL,"
    "  regime INTEGER NOT NULL,"
    "  delay_minutes INTEGER NOT NULL,"
    "  compensation_minor INTEGER NOT NULL CHECK(compensation_minor >= 0),"
    "  currency INTEGER NOT NULL,"
    "  approved INTEGER NOT NULL,"
    "  reason_code TEXT NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_dr_sub ON delay_repay_claims(subject_id);"
    "CREATE TABLE IF NOT EXISTS outbox_events ("
    "  event_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  aggregate_type TEXT NOT NULL,"
    "  aggregate_id TEXT NOT NULL,"
    "  topic TEXT NOT NULL,"
    "  partition_key TEXT NOT NULL,"
    "  payload_json TEXT NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  published_utc_ms INTEGER NOT NULL DEFAULT 0,"
    "  retry_count INTEGER NOT NULL DEFAULT 0,"
    "  next_retry_utc_ms INTEGER NOT NULL DEFAULT 0,"
    "  dlq_utc_ms INTEGER NOT NULL DEFAULT 0,"
    "  dlq_reason TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox_events(published_utc_ms, dlq_utc_ms, event_id);"
    "CREATE INDEX IF NOT EXISTS idx_outbox_topic_pending ON outbox_events(topic, published_utc_ms, dlq_utc_ms, event_id);"
    "CREATE INDEX IF NOT EXISTS idx_outbox_topic ON outbox_events(topic);",
    /* Chunk 4: Zero-PII Attributions, Operator Portal Accounts & Audit Chain */
    "CREATE TABLE IF NOT EXISTS ticket_attributions ("
    "  attribution_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  settlement_line_hmac BLOB NOT NULL,"
    "  ledger_tx_id INTEGER NOT NULL,"
    "  settlement_batch_id INTEGER NOT NULL,"
    "  corridor_id INTEGER NOT NULL,"
    "  entity_code TEXT NOT NULL,"
    "  entity_role INTEGER NOT NULL,"
    "  attribution_kind INTEGER NOT NULL,"
    "  origin_crs TEXT NOT NULL,"
    "  dest_crs TEXT NOT NULL,"
    "  channel INTEGER NOT NULL,"
    "  fare_band INTEGER NOT NULL,"
    "  railcard_id INTEGER NOT NULL DEFAULT 0,"
    "  is_peak INTEGER NOT NULL DEFAULT 0,"
    "  currency INTEGER NOT NULL,"
    "  gross_fare_minor INTEGER NOT NULL CHECK(gross_fare_minor >= 0),"
    "  attributed_minor INTEGER NOT NULL,"
    "  settled_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_attr_entity ON ticket_attributions(entity_code, settled_utc_ms DESC);"
    "CREATE INDEX IF NOT EXISTS idx_attr_corr ON ticket_attributions(entity_code, corridor_id);"
    "CREATE TABLE IF NOT EXISTS operator_accounts ("
    "  operator_id INTEGER PRIMARY KEY,"
    "  username TEXT NOT NULL UNIQUE,"
    "  entity_code TEXT NOT NULL,"
    "  role INTEGER NOT NULL,"
    "  mfa_enabled INTEGER NOT NULL,"
    "  pbkdf2_iters INTEGER NOT NULL,"
    "  failed_attempts INTEGER NOT NULL DEFAULT 0,"
    "  locked_until_utc_ms INTEGER NOT NULL DEFAULT 0,"
    "  last_totp_step INTEGER NOT NULL DEFAULT 0,"
    "  pw_salt BLOB NOT NULL,"
    "  pw_hash BLOB NOT NULL,"
    "  totp_iv BLOB NOT NULL,"
    "  totp_secret_ct BLOB NOT NULL,"
    "  totp_tag BLOB NOT NULL,"
    "  totp_secret_len INTEGER NOT NULL,"
    "  has_hw_key INTEGER NOT NULL DEFAULT 0,"
    "  hw_key_ct BLOB,"
    "  hw_key_nonce BLOB,"
    "  hw_key_tag BLOB,"
    "  hw_key_kek_version INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS audit_log ("
    "  seq INTEGER PRIMARY KEY,"
    "  timestamp_ms INTEGER NOT NULL,"
    "  event_type INTEGER NOT NULL,"
    "  outcome_err INTEGER NOT NULL,"
    "  actor_hmac BLOB NOT NULL,"
    "  target_id BLOB NOT NULL,"
    "  payload_hash BLOB NOT NULL,"
    "  prev_hash BLOB NOT NULL,"
    "  entry_hash BLOB NOT NULL,"
    "  hmac_sig BLOB NOT NULL"
    ");",
    /* Chunk 5: Live Service Timings, Mobile Passenger Accounts & Live Notifications */
    "CREATE INDEX IF NOT EXISTS idx_bookings_rtd ON bookings(route_train_date, status);"
    "CREATE TABLE IF NOT EXISTS service_timings ("
    "  route_train_date TEXT PRIMARY KEY,"
    "  toc_code TEXT NOT NULL,"
    "  origin_crs TEXT NOT NULL,"
    "  dest_crs TEXT NOT NULL,"
    "  sched_dep_hhmm TEXT NOT NULL,"
    "  sched_arr_hhmm TEXT NOT NULL,"
    "  delay_min INTEGER NOT NULL DEFAULT 0,"
    "  cancelled INTEGER NOT NULL DEFAULT 0,"
    "  platform TEXT NOT NULL DEFAULT '',"
    "  reason_code TEXT NOT NULL DEFAULT '',"
    "  reason_text TEXT NOT NULL DEFAULT '',"
    "  ticket_acceptance_tocs TEXT NOT NULL DEFAULT '',"
    "  updated_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_srv_timings_toc ON service_timings(toc_code, updated_utc_ms DESC);"
    "CREATE TABLE IF NOT EXISTS mobile_accounts ("
    "  account_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  subject_id BLOB NOT NULL UNIQUE,"
    "  email_hmac BLOB NOT NULL UNIQUE,"
    "  pw_hash BLOB NOT NULL,"
    "  pw_salt BLOB NOT NULL,"
    "  pbkdf2_iters INTEGER NOT NULL,"
    "  wallet_auth_token BLOB NOT NULL,"
    "  push_token TEXT NOT NULL DEFAULT '',"
    "  notify_mask INTEGER NOT NULL DEFAULT 7,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  revoked_before_ts INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS mobile_refresh_tokens ("
    "  token_hash BLOB PRIMARY KEY,"
    "  account_id INTEGER NOT NULL,"
    "  expires_utc_ms INTEGER NOT NULL,"
    "  used INTEGER NOT NULL DEFAULT 0,"
    "  revoked INTEGER NOT NULL DEFAULT 0,"
    "  created_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_mob_rt_acct ON mobile_refresh_tokens(account_id, revoked, used);"
    "CREATE TABLE IF NOT EXISTS passenger_notifications ("
    "  notif_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  subject_id BLOB NOT NULL,"
    "  booking_id INTEGER NOT NULL,"
    "  route_train_date TEXT NOT NULL,"
    "  kind INTEGER NOT NULL,"
    "  delay_min INTEGER NOT NULL,"
    "  repay_minor INTEGER NOT NULL,"
    "  currency INTEGER NOT NULL,"
    "  platform TEXT NOT NULL,"
    "  reason_code TEXT NOT NULL,"
    "  reason_text TEXT NOT NULL,"
    "  ticket_acceptance_tocs TEXT NOT NULL,"
    "  created_utc_ms INTEGER NOT NULL,"
    "  acked_utc_ms INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_pax_notif_sub ON passenger_notifications(subject_id, acked_utc_ms, notif_id DESC);"
    "CREATE INDEX IF NOT EXISTS idx_pax_notif_booking ON passenger_notifications(subject_id,booking_id,notif_id DESC,kind);",
    /* Chunk 6: Carnets, authority settings, assistance and webhooks */
    "CREATE TABLE IF NOT EXISTS flexi_carnets ("
    "  carnet_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  subject_id BLOB NOT NULL,"
    "  origin_crs TEXT NOT NULL,"
    "  dest_crs TEXT NOT NULL,"
    "  toc_code TEXT NOT NULL,"
    "  valid_from_day INTEGER NOT NULL,"
    "  max_days INTEGER NOT NULL DEFAULT 8,"
    "  active_days_mask INTEGER NOT NULL DEFAULT 0,"
    "  price_minor INTEGER NOT NULL CHECK(price_minor >= 0),"
    "  created_utc_ms INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_flexi_sub ON flexi_carnets(subject_id, valid_from_day DESC);"
    "CREATE TABLE IF NOT EXISTS gbr_authority ("
    "  id INTEGER PRIMARY KEY CHECK (id = 1),"
    "  authority_code TEXT NOT NULL DEFAULT 'DFTO',"
    "  cutover_toc_mask INTEGER NOT NULL DEFAULT 0,"
    "  toc_stages_packed INTEGER NOT NULL DEFAULT 0,"
    "  updated_utc_ms INTEGER NOT NULL DEFAULT 0"
    ");"
    "INSERT OR IGNORE INTO gbr_authority(id, authority_code, cutover_toc_mask, updated_utc_ms) "
    "VALUES(1, 'DFTO', 0, 0);"
    "CREATE TABLE IF NOT EXISTS assist_requests ("
    "  assist_ref TEXT PRIMARY KEY,"
    "  booking_id INTEGER NOT NULL DEFAULT 0,"
    "  subject_id BLOB NOT NULL,"
    "  origin_crs TEXT NOT NULL,"
    "  dest_crs TEXT NOT NULL,"
    "  toc_code TEXT NOT NULL,"
    "  status INTEGER NOT NULL DEFAULT 0,"
    "  requested_utc_ms INTEGER NOT NULL,"
    "  reply_deadline_utc_ms INTEGER NOT NULL,"
    "  confirmed_utc_ms INTEGER NOT NULL DEFAULT 0,"
    "  staff_ref TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_assist_sub ON assist_requests(subject_id, requested_utc_ms DESC);"
    "CREATE INDEX IF NOT EXISTS idx_assist_toc ON assist_requests(toc_code, status, requested_utc_ms DESC);"
    "CREATE TABLE IF NOT EXISTS enterprise_webhooks ("
    "  sub_id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  service_kind TEXT NOT NULL,"
    "  endpoint_url TEXT NOT NULL UNIQUE,"
    "  topic_filter TEXT NOT NULL DEFAULT '*',"
    "  max_retries INTEGER NOT NULL DEFAULT 3,"
    "  active INTEGER NOT NULL DEFAULT 1,"
    "  delivered_count INTEGER NOT NULL DEFAULT 0,"
    "  dlq_count INTEGER NOT NULL DEFAULT 0,"
    "  last_error_code TEXT NOT NULL DEFAULT '',"
    "  created_utc_ms INTEGER NOT NULL"
    ");"
};

/* ========================================================================= */
/* 1. LIFECYCLE & SPLIT-BRAIN FENCING                                        */
/* ========================================================================= */

static rail_err_t rail_store__load_routes(rail_store_t *store, sqlite3 *db)
{
    sqlite3_stmt *q = NULL;
    int rc;
    for (size_t i = 0; i < RAIL_UK_CORRIDOR_COUNT; ++i) atomic_init(&store->routes[i], 0u);
    if (rail_store__exec_sql(db,
        "CREATE TABLE IF NOT EXISTS route_plans(corridor INTEGER PRIMARY KEY,plan INTEGER NOT NULL);"
        "CREATE INDEX IF NOT EXISTS idx_active_service_toc ON bookings(route_train_date,toc_primary) "
        "WHERE status NOT IN (2,3,4);"
        "CREATE INDEX IF NOT EXISTS idx_hold_booking ON seat_holds(booking_id,state);") != RAIL_OK)
        return RAIL_ERR_DB;
    if (sqlite3_prepare_v2(db, "SELECT corridor,plan FROM route_plans;", -1, &q, NULL) != SQLITE_OK)
        return RAIL_ERR_DB;
    while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
        sqlite3_int64 cid = sqlite3_column_int64(q, 0);
        if (cid < 0 || cid >= RAIL_UK_CORRIDOR_COUNT) break;
        atomic_store_explicit(&store->routes[cid], (uint64_t)sqlite3_column_int64(q, 1), memory_order_relaxed);
    }
    sqlite3_finalize(q);
    if (rc != SQLITE_DONE) return RAIL_ERR_DB;
    if (sqlite3_prepare_v2(db, "SELECT max(1000,coalesce(max(booking_id),0)) FROM bookings;",
                           -1, &q, NULL) != SQLITE_OK) return RAIL_ERR_DB;
    rc = sqlite3_step(q);
    if (rc == SQLITE_ROW) store->booking_floor = (uint64_t)sqlite3_column_int64(q, 0) + 1u;
    sqlite3_finalize(q);
    return rc == SQLITE_ROW ? RAIL_OK : RAIL_ERR_DB;
}

/* An empty chain starts with a zero hash. A failed read must never do so. */
static rail_err_t rail_store__hydrate_chain_heads(rail_store_t *store)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t err = RAIL_ERR_DB;
    int64_t seq, hold;
    if (sqlite3_prepare_v2((sqlite3 *)store->db_handle,
        "SELECT (SELECT entry_hash FROM ledger_journals ORDER BY journal_id DESC LIMIT 1),"
        "(SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1),"
        "COALESCE((SELECT MAX(seq) FROM audit_log),0),"
        "COALESCE((SELECT MAX(hold_id) FROM seat_holds),0);",
        -1, &stmt, NULL) != SQLITE_OK) return RAIL_ERR_DB;
    if (sqlite3_step(stmt) != SQLITE_ROW) goto done;
    seq = sqlite3_column_int64(stmt, 2);
    hold = sqlite3_column_int64(stmt, 3);
    if (seq < 0 || hold < 0 || seq == INT64_MAX || hold == INT64_MAX ||
        (sqlite3_column_type(stmt, 0) != SQLITE_NULL &&
         !rail_store__copy_col_blob(stmt, 0, store->last_ledger_hash, 32u)) ||
        (sqlite3_column_type(stmt, 1) != SQLITE_NULL &&
         (seq == 0 || !rail_store__copy_col_blob(stmt, 1, store->last_audit_hash, 32u)))) {
        err = RAIL_ERR_TAMPERED;
        goto done;
    }
    store->next_audit_seq = (uint64_t)seq + 1u;
    atomic_init(&store->next_hold_id, (uint64_t)hold + 1u);
    err = RAIL_OK;
done:
    sqlite3_finalize(stmt);
    return err;
}

/* Atomic idempotent online column upgrade for DBs predating Wave G1d hw_key columns */
static rail_err_t rail_store__ensure_op_hw_cols(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    bool          has_hw = false, has_ct = false, has_nonce = false;
    bool          has_tag = false, has_ver = false;
    bool          in_tx = false;
    rail_err_t    err = RAIL_OK;
    int           rc;

    rc = sqlite3_prepare_v2(db, "PRAGMA table_info(operator_accounts);", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return RAIL_ERR_DB;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *cname = sqlite3_column_text(stmt, 1);
        if (!cname) continue;
        if (strcmp((const char *)cname, "has_hw_key") == 0)         has_hw = true;
        else if (strcmp((const char *)cname, "hw_key_ct") == 0)     has_ct = true;
        else if (strcmp((const char *)cname, "hw_key_nonce") == 0)  has_nonce = true;
        else if (strcmp((const char *)cname, "hw_key_tag") == 0)    has_tag = true;
        else if (strcmp((const char *)cname, "hw_key_kek_version") == 0) has_ver = true;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return RAIL_ERR_DB;
    if (has_hw && has_ct && has_nonce && has_tag && has_ver) return RAIL_OK;

    if (rail_store__exec_sql(db, "BEGIN IMMEDIATE;") != RAIL_OK) return RAIL_ERR_DB;
    in_tx = true;
    if (!has_hw &&
        rail_store__exec_sql(db, "ALTER TABLE operator_accounts ADD COLUMN has_hw_key INTEGER NOT NULL DEFAULT 0;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (!has_ct &&
        rail_store__exec_sql(db, "ALTER TABLE operator_accounts ADD COLUMN hw_key_ct BLOB;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (!has_nonce &&
        rail_store__exec_sql(db, "ALTER TABLE operator_accounts ADD COLUMN hw_key_nonce BLOB;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (!has_tag &&
        rail_store__exec_sql(db, "ALTER TABLE operator_accounts ADD COLUMN hw_key_tag BLOB;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (!has_ver &&
        rail_store__exec_sql(db, "ALTER TABLE operator_accounts ADD COLUMN hw_key_kek_version INTEGER NOT NULL DEFAULT 0;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (rail_store__exec_sql(db, "COMMIT;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    return RAIL_OK;

err_rb:
    if (in_tx) (void)rail_store__exec_sql(db, "ROLLBACK;");
    return err;
}

/* Atomic idempotent online column upgrade for DBs predating Wave H2 bookings columns */
static rail_err_t rail_store__ensure_bookings_ext_cols(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    bool          has_bike = false, has_parent = false, has_split = false;
    bool          in_tx = false;
    rail_err_t    err = RAIL_OK;
    int           rc;

    rc = sqlite3_prepare_v2(db, "PRAGMA table_info(bookings);", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return RAIL_ERR_DB;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *cname = sqlite3_column_text(stmt, 1);
        if (!cname) continue;
        if (strcmp((const char *)cname, "bike_slot") == 0)              has_bike = true;
        else if (strcmp((const char *)cname, "parent_booking_id") == 0) has_parent = true;
        else if (strcmp((const char *)cname, "split_count") == 0) has_split = true;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return RAIL_ERR_DB;
    if (has_bike && has_parent && has_split) return RAIL_OK;

    if (rail_store__exec_sql(db, "BEGIN IMMEDIATE;") != RAIL_OK) return RAIL_ERR_DB;
    in_tx = true;
    if (!has_bike &&
        rail_store__exec_sql(db, "ALTER TABLE bookings ADD COLUMN bike_slot INTEGER NOT NULL DEFAULT 0;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (!has_parent &&
        rail_store__exec_sql(db, "ALTER TABLE bookings ADD COLUMN parent_booking_id INTEGER NOT NULL DEFAULT 0;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (!has_split &&
        rail_store__exec_sql(db, "ALTER TABLE bookings ADD COLUMN split_count INTEGER NOT NULL DEFAULT 0;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (rail_store__exec_sql(db, "COMMIT;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    return RAIL_OK;

err_rb:
    if (in_tx) (void)rail_store__exec_sql(db, "ROLLBACK;");
    return err;
}

/* Atomic idempotent online column upgrade for DBs predating staged GBR migration */
static rail_err_t rail_store__ensure_gbr_stage_col(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    bool          has_stages = false;
    bool          in_tx = false;
    rail_err_t    err = RAIL_OK;
    int           rc;

    rc = sqlite3_prepare_v2(db, "PRAGMA table_info(gbr_authority);", -1, &stmt, NULL);
    if (rc != SQLITE_OK) return RAIL_ERR_DB;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const unsigned char *cname = sqlite3_column_text(stmt, 1);
        if (cname && strcmp((const char *)cname, "toc_stages_packed") == 0) {
            has_stages = true;
        }
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return RAIL_ERR_DB;
    if (has_stages) return RAIL_OK;

    if (rail_store__exec_sql(db, "BEGIN IMMEDIATE;") != RAIL_OK) return RAIL_ERR_DB;
    in_tx = true;
    if (rail_store__exec_sql(db,
            "ALTER TABLE gbr_authority ADD COLUMN toc_stages_packed INTEGER NOT NULL DEFAULT 0;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    if (rail_store__exec_sql(db, "COMMIT;") != RAIL_OK) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    return RAIL_OK;

err_rb:
    if (in_tx) (void)rail_store__exec_sql(db, "ROLLBACK;");
    return err;
}

RAIL_DEF rail_err_t rail_store_open(rail_store_t *store, const char *db_path, uint32_t shard_id)
{
    sqlite3   *db = NULL;
    rail_err_t err = RAIL_OK;
    int        rc;

    if (!store || !db_path || db_path[0] == '\0') return RAIL_ERR_INVALID;
    memset(store, 0, sizeof(*store));
    store->shard_id  = shard_id;
    store->in_memory = (strcmp(db_path, ":memory:") == 0);

    err = rail_mutex_init(&store->mu);
    if (err != RAIL_OK) return err;

    /* SQLITE_OPEN_NOMUTEX: store->mu already serializes all db_handle access cleanly */
    rc = sqlite3_open_v2(db_path, &db,
                         SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                         NULL);
    if (rc != SQLITE_OK || !db) {
        err = RAIL_ERR_DB;
        goto err_close;
    }

    /* Core durability, WAL concurrency & GDPR secure page-overwrite pragmas */
    RAIL_CHECK_GOTO(rail_store__exec_sql(db, "PRAGMA journal_mode=WAL;") == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__exec_sql(db, "PRAGMA synchronous=NORMAL;") == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__exec_sql(db, "PRAGMA foreign_keys=ON;") == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__exec_sql(db, "PRAGMA secure_delete=ON;") == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__exec_sql(db, "PRAGMA busy_timeout=5000;") == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__exec_sql(db, "PRAGMA temp_store=MEMORY;") == RAIL_OK, err, RAIL_ERR_DB, err_close);

    for (size_t i = 0u; i < RAIL_COUNT_OF(k_rail_store_ddl); ++i) {
        RAIL_CHECK_GOTO(rail_store__exec_sql(db, k_rail_store_ddl[i]) == RAIL_OK,
                        err, RAIL_ERR_DB, err_close);
    }
    RAIL_CHECK_GOTO(rail_store__ensure_op_hw_cols(db) == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__ensure_bookings_ext_cols(db) == RAIL_OK, err, RAIL_ERR_DB, err_close);
    RAIL_CHECK_GOTO(rail_store__ensure_gbr_stage_col(db) == RAIL_OK, err, RAIL_ERR_DB, err_close);

    RAIL_CHECK_GOTO(rail_store__load_routes(store, db) == RAIL_OK, err, RAIL_ERR_DB, err_close);
    store->db_handle = db;
    err = rail_store__hydrate_chain_heads(store);
    if (err != RAIL_OK) goto err_close;
    store->is_open   = true;
    return RAIL_OK;

err_close:
    if (db) (void)sqlite3_close(db);
    rail_mutex_destroy(&store->mu);
    memset(store, 0, sizeof(*store));
    return err;
}

RAIL_DEF void rail_store_close(rail_store_t *store)
{
    if (!store || !store->is_open) return;
    rail_mutex_lock(&store->mu);
    for (size_t i = 0u; i < RAIL_STORE_STMT_CACHE_MAX; ++i) {
        if (store->stmt_cache[i]) {
            (void)sqlite3_finalize((sqlite3_stmt *)store->stmt_cache[i]);
            store->stmt_cache[i] = NULL;
        }
    }
    if (store->db_handle) {
        (void)sqlite3_close((sqlite3 *)store->db_handle);
        store->db_handle = NULL;
    }
    store->is_open = false;
    rail_mutex_unlock(&store->mu);
    rail_mutex_destroy(&store->mu);
    rail_secure_zero(store, sizeof(*store));
}

RAIL_DEF rail_err_t rail_store_fence_check_and_advance(
    rail_store_t *store, uint32_t shard_id, uint64_t token, uint64_t *out_current)
{
    uint64_t      t0;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    bool          in_tx = false;
    uint64_t      cur = 0u;
    int           rc;

    if (!store || !store->is_open) return RAIL_ERR_INVALID;
    /* SQLite INTEGER is signed. A wrapped negative token would reset the fence. */
    if (token > INT64_MAX) return RAIL_ERR_OVERFLOW;
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);

    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    stmt = rail_store__cached_stmt(store, RAIL_STMT_FENCE_GET,
        "SELECT fencing_token FROM shard_fence WHERE shard_id=?1;");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)shard_id);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        int64_t v = sqlite3_column_int64(stmt, 0);
        if (v < 0) { err = RAIL_ERR_TAMPERED; goto err_rb; }
        cur = (uint64_t)v;
    } else if (rc != SQLITE_DONE) {
        err = RAIL_ERR_DB;
        goto err_rb;
    }
    rail_store__stmt_reset(stmt);
    stmt = NULL;

    if (token < cur) {
        if (out_current) *out_current = cur;
        err = RAIL_ERR_CONFLICT;
        goto err_rb;
    }

    if (token > cur || cur == 0u) {
        stmt = rail_store__cached_stmt(store, RAIL_STMT_FENCE_UPSERT,
            "INSERT INTO shard_fence(shard_id, fencing_token, updated_utc_ms) VALUES(?1,?2,?3) "
            "ON CONFLICT(shard_id) DO UPDATE SET fencing_token=excluded.fencing_token, "
            "updated_utc_ms=excluded.updated_utc_ms;");
        if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)shard_id);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)token);
        sqlite3_bind_int64(stmt, 3, (sqlite3_int64)rail_unix_ms_now());
        rc = sqlite3_step(stmt);
        rail_store__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
        cur = token;
    }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    in_tx = false;
    if (out_current) *out_current = cur;
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return RAIL_OK;

err_rb:
    rail_store__stmt_reset(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF rail_op_attr_kind_t rail_store_alloc_to_op_kind(rail_uk_alloc_kind_t uk_kind)
{
    switch (uk_kind) {
        case RAIL_ALLOC_CARRIER_ORCATS:    return RAIL_OP_ATTR_CARRIER_ORCATS;
        case RAIL_ALLOC_CARRIER_DEDICATED: return RAIL_OP_ATTR_CARRIER_DEDICATED;
        case RAIL_ALLOC_DISRUPTION_ACCEPT: return RAIL_OP_ATTR_CARRIER_DEDICATED;
        case RAIL_ALLOC_TFL_MALTESE_CROSS: return RAIL_OP_ATTR_MALTESE_CROSS_TFL;
        case RAIL_ALLOC_INFRA_NR_VUC:      return RAIL_OP_ATTR_INFRA_NR_VUC;
        case RAIL_ALLOC_INFRA_NR_ICC:      return RAIL_OP_ATTR_INFRA_NR_ICC;
        case RAIL_ALLOC_INFRA_HS1:         return RAIL_OP_ATTR_INFRA_HS1;
        case RAIL_ALLOC_INFRA_HEATHROW:    return RAIL_OP_ATTR_INFRA_HEATHROW;
        case RAIL_ALLOC_INFRA_EUROTUNNEL:  return RAIL_OP_ATTR_INFRA_EUROTUNNEL;
        case RAIL_ALLOC_SFO_STATION:       return RAIL_OP_ATTR_STATION_SFO;
        case RAIL_ALLOC_PSP_FEE:           return RAIL_OP_ATTR_PSP_FEE;
        case RAIL_ALLOC_RETAIL_COMM:       return RAIL_OP_ATTR_TSA_COMMISSION;
        default:                           return RAIL_OP_ATTR_CARRIER_DEDICATED;
    }
}

RAIL_DEF void rail_store_bind_audit_key(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring)
{
    if (!store || !store->is_open || !kek_ring) return;
    rail_mutex_lock(&store->mu);
    memcpy(store->audit_hmac_key, kek_ring->audit_hmac_key, RAIL_COMP_KEY_LEN);
    store->has_audit_key = true;
    rail_mutex_unlock(&store->mu);
}


/* ========================================================================= */
/* 3. GDPR SUBJECTS, CRYPTO-SHREDDING & ART. 9 RAILCARD PROOFS               */
/* ========================================================================= */

static rail_err_t rail_store__email_hmac(
    const rail_comp_kek_ring_t *kek_ring, const char *email, uint8_t out[32])
{
    uint8_t buf[160];
    size_t  elen, pos = 0u;
    rail_err_t err;
    if (!kek_ring || !email || !out) return RAIL_ERR_INVALID;
    elen = strlen(email);
    if (elen == 0u || elen > 127u) return RAIL_ERR_INVALID;
    memcpy(buf, "RAIL_EMAIL_V1", 14u); /* includes NUL separator */
    pos = 14u;
    for (size_t i = 0u; i < elen; ++i) {
        unsigned char c = (unsigned char)email[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        buf[pos++] = c;
    }
    err = rail_hmac_sha256(kek_ring->par_hmac_key, RAIL_COMP_KEY_LEN, buf, pos, out);
    rail_secure_zero(buf, sizeof(buf));
    return err;
}

RAIL_DEF rail_err_t rail_store_subject_create(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_jurisdiction_t jurisdiction,
    uint32_t lawful_basis_mask,
    const rail_store_subject_pii_t *pii,
    uint64_t now_utc_ms)
{
    uint64_t                t0;
    rail_comp_wrapped_dek_t wrapped;
    rail_comp_pii_blob_t    b_name, b_email, b_phone;
    uint8_t                 email_hmac[32];
    sqlite3                *db;
    sqlite3_stmt           *stmt = NULL;
    bool                    in_tx = false;
    rail_err_t              err = RAIL_OK;
    int                     rc;

    if (!store || !store->is_open || !kek_ring || !subject_id || !pii) return RAIL_ERR_INVALID;
    if (pii->full_name[0] == '\0' || pii->email[0] == '\0') return RAIL_ERR_INVALID;

    err = rail_comp_validate_lawful_basis(RAIL_CAT_ACCOUNT_PII, lawful_basis_mask, 0u);
    if (err != RAIL_OK) return err;

    /* PCI-DSS fail-closed: reject any PAN embedded in passenger PII fields */
    if (rail_comp_text_contains_pan(pii->full_name, strlen(pii->full_name)) ||
        rail_comp_text_contains_pan(pii->email, strlen(pii->email)) ||
        rail_comp_text_contains_pan(pii->phone, strlen(pii->phone))) {
        return RAIL_ERR_DENIED;
    }

    t0 = rail_cycles_start();
    memset(&wrapped, 0, sizeof(wrapped));
    memset(&b_name, 0, sizeof(b_name));
    memset(&b_email, 0, sizeof(b_email));
    memset(&b_phone, 0, sizeof(b_phone));

    err = rail_comp_provision_dek(kek_ring, subject_id, jurisdiction, now_utc_ms, &wrapped);
    if (err != RAIL_OK) goto cleanup_crypto;

    err = rail_comp_encrypt_pii(kek_ring, &wrapped, 1u,
                                (const uint8_t *)pii->full_name, strlen(pii->full_name), &b_name);
    if (err != RAIL_OK) goto cleanup_crypto;
    err = rail_comp_encrypt_pii(kek_ring, &wrapped, 2u,
                                (const uint8_t *)pii->email, strlen(pii->email), &b_email);
    if (err != RAIL_OK) goto cleanup_crypto;
    err = rail_comp_encrypt_pii(kek_ring, &wrapped, 3u,
                                (const uint8_t *)pii->phone, strlen(pii->phone), &b_phone);
    if (err != RAIL_OK) goto cleanup_crypto;
    err = rail_store__email_hmac(kek_ring, pii->email, email_hmac);
    if (err != RAIL_OK) goto cleanup_crypto;

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO subjects(subject_id,email_hmac,jurisdiction,lawful_basis_mask,subject_flags,"
        "dek_gen,name_iv,name_tag,name_ct,email_iv,email_tag,email_ct,phone_iv,phone_tag,phone_ct,"
        "created_utc_ms,erased_utc_ms) "
        "VALUES(?1,?2,?3,?4,0,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,0);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }

    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_blob_safe(stmt, 2, email_hmac, 32u);
    sqlite3_bind_int(stmt, 3, (int)jurisdiction);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)lawful_basis_mask);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)wrapped.dek_gen);
    (void)rail_store__bind_blob_safe(stmt, 6, b_name.iv, RAIL_COMP_IV_LEN);
    (void)rail_store__bind_blob_safe(stmt, 7, b_name.tag, RAIL_COMP_TAG_LEN);
    (void)rail_store__bind_blob_safe(stmt, 8, b_name.ciphertext, b_name.ct_len);
    (void)rail_store__bind_blob_safe(stmt, 9, b_email.iv, RAIL_COMP_IV_LEN);
    (void)rail_store__bind_blob_safe(stmt, 10, b_email.tag, RAIL_COMP_TAG_LEN);
    (void)rail_store__bind_blob_safe(stmt, 11, b_email.ciphertext, b_email.ct_len);
    (void)rail_store__bind_blob_safe(stmt, 12, b_phone.iv, RAIL_COMP_IV_LEN);
    (void)rail_store__bind_blob_safe(stmt, 13, b_phone.tag, RAIL_COMP_TAG_LEN);
    (void)rail_store__bind_blob_safe(stmt, 14, b_phone.ciphertext, b_phone.ct_len);
    sqlite3_bind_int64(stmt, 15, (sqlite3_int64)now_utc_ms);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO subject_keys(subject_id,kek_version,dek_gen,wrap_iv,wrapped_dek,wrap_tag,"
        "status,jurisdiction,created_utc_ms,shredded_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }

    (void)rail_store__bind_blob_safe(stmt, 1, wrapped.subject_id, RAIL_COMP_UUID_LEN);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)wrapped.kek_version);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)wrapped.dek_gen);
    (void)rail_store__bind_blob_safe(stmt, 4, wrapped.wrap_iv, RAIL_COMP_IV_LEN);
    (void)rail_store__bind_blob_safe(stmt, 5, wrapped.wrapped_dek, RAIL_COMP_KEY_LEN);
    (void)rail_store__bind_blob_safe(stmt, 6, wrapped.wrap_tag, RAIL_COMP_TAG_LEN);
    sqlite3_bind_int(stmt, 7, (int)wrapped.status);
    sqlite3_bind_int(stmt, 8, (int)wrapped.jurisdiction);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)wrapped.created_utc_ms);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    rail_mutex_unlock(&store->mu);
    goto cleanup_crypto;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
cleanup_crypto:
    rail_secure_zero(&wrapped, sizeof(wrapped));
    rail_secure_zero(email_hmac, sizeof(email_hmac));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

static rail_err_t rail_store__load_wrapped_dek_locked(
    sqlite3 *db, const uint8_t subject_id[RAIL_COMP_UUID_LEN], rail_comp_wrapped_dek_t *out)
{
    sqlite3_stmt *stmt = NULL;
    int           rc;
    rail_err_t    err = RAIL_OK;

    /* Check PITR shred tombstone first */
    rc = sqlite3_prepare_v2(db, "SELECT 1 FROM shred_tombstones WHERE subject_id=?1;",
                            -1, &stmt, NULL);
    if (rc != SQLITE_OK) return RAIL_ERR_DB;
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc == SQLITE_ROW) return RAIL_ERR_SHREDDED;
    if (rc != SQLITE_DONE) return RAIL_ERR_DB;

    rc = sqlite3_prepare_v2(db,
        "SELECT kek_version,dek_gen,wrap_iv,wrapped_dek,wrap_tag,status,jurisdiction,"
        "created_utc_ms,shredded_utc_ms FROM subject_keys WHERE subject_id=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return RAIL_ERR_DB;
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return RAIL_ERR_SHREDDED;
    }
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return RAIL_ERR_DB;
    }

    memset(out, 0, sizeof(*out));
    memcpy(out->subject_id, subject_id, RAIL_COMP_UUID_LEN);
    out->kek_version     = (uint32_t)sqlite3_column_int64(stmt, 0);
    out->dek_gen         = (uint32_t)sqlite3_column_int64(stmt, 1);
    out->status          = (uint8_t)sqlite3_column_int(stmt, 5);
    out->jurisdiction    = (uint8_t)sqlite3_column_int(stmt, 6);
    out->created_utc_ms  = (uint64_t)sqlite3_column_int64(stmt, 7);
    out->shredded_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 8);
    if (!rail_store__copy_col_blob(stmt, 2, out->wrap_iv, RAIL_COMP_IV_LEN) ||
        !rail_store__copy_col_blob(stmt, 3, out->wrapped_dek, RAIL_COMP_KEY_LEN) ||
        !rail_store__copy_col_blob(stmt, 4, out->wrap_tag, RAIL_COMP_TAG_LEN)) {
        err = RAIL_ERR_TAMPERED;
    }
    sqlite3_finalize(stmt);
    if (err == RAIL_OK && out->status != RAIL_DEK_ACTIVE) err = RAIL_ERR_SHREDDED;
    return err;
}

static bool rail_store__read_pii_blob_cols(
    sqlite3_stmt *stmt, int iv_col, int tag_col, int ct_col,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN], uint32_t dek_gen, uint16_t field_id,
    rail_comp_pii_blob_t *out)
{
    const void *ct;
    int         ct_n;
    memset(out, 0, sizeof(*out));
    memcpy(out->subject_id, subject_id, RAIL_COMP_UUID_LEN);
    out->dek_gen  = dek_gen;
    out->field_id = field_id;
    if (!rail_store__copy_col_blob(stmt, iv_col, out->iv, RAIL_COMP_IV_LEN) ||
        !rail_store__copy_col_blob(stmt, tag_col, out->tag, RAIL_COMP_TAG_LEN)) {
        return false;
    }
    ct   = sqlite3_column_blob(stmt, ct_col);
    ct_n = sqlite3_column_bytes(stmt, ct_col);
    if (ct_n < 0 || (size_t)ct_n > RAIL_COMP_PII_MAX_LEN) return false;
    out->ct_len = (uint16_t)ct_n;
    if (ct_n > 0 && ct) memcpy(out->ciphertext, ct, (size_t)ct_n);
    return true;
}

RAIL_DEF rail_err_t rail_store_subject_load_decrypted(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_subject_meta_t *out_meta,
    rail_store_subject_pii_t *out_pii)
{
    uint64_t                  t0;
    sqlite3                  *db;
    sqlite3_stmt             *stmt = NULL;
    rail_store_subject_meta_t meta;
    rail_comp_wrapped_dek_t   wrapped;
    rail_comp_pii_blob_t      b_name, b_email, b_phone;
    uint32_t                  dek_gen = 0u;
    size_t                    nlen = 0u, elen = 0u, plen = 0u;
    rail_err_t                err = RAIL_OK;
    int                       rc;

    if (!store || !store->is_open || !kek_ring || !subject_id || !out_pii) return RAIL_ERR_INVALID;
    memset(out_pii, 0, sizeof(*out_pii));
    memset(&meta, 0, sizeof(meta));
    memset(&wrapped, 0, sizeof(wrapped));

    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;

    rc = sqlite3_prepare_v2(db,
        "SELECT jurisdiction,lawful_basis_mask,subject_flags,dek_gen,"
        "name_iv,name_tag,name_ct,email_iv,email_tag,email_ct,"
        "phone_iv,phone_tag,phone_ct,created_utc_ms,erased_utc_ms "
        "FROM subjects WHERE subject_id=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_unlock; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto err_unlock; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_unlock; }

    memcpy(meta.subject_id, subject_id, RAIL_COMP_UUID_LEN);
    meta.jurisdiction      = (rail_jurisdiction_t)sqlite3_column_int(stmt, 0);
    meta.lawful_basis_mask = (uint32_t)sqlite3_column_int64(stmt, 1);
    meta.subject_flags     = (uint32_t)sqlite3_column_int64(stmt, 2);
    dek_gen                = (uint32_t)sqlite3_column_int64(stmt, 3);
    meta.created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 13);
    meta.erased_utc_ms     = (uint64_t)sqlite3_column_int64(stmt, 14);
    if (out_meta) *out_meta = meta;

    if ((meta.subject_flags & RAIL_SUBJ_FLAG_SHREDDED) != 0u || meta.erased_utc_ms > 0u) {
        err = RAIL_ERR_SHREDDED;
        goto err_unlock;
    }

    if (!rail_store__read_pii_blob_cols(stmt, 4, 5, 6, subject_id, dek_gen, 1u, &b_name) ||
        !rail_store__read_pii_blob_cols(stmt, 7, 8, 9, subject_id, dek_gen, 2u, &b_email) ||
        !rail_store__read_pii_blob_cols(stmt, 10, 11, 12, subject_id, dek_gen, 3u, &b_phone)) {
        err = RAIL_ERR_TAMPERED;
        goto err_unlock;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    err = rail_store__load_wrapped_dek_locked(db, subject_id, &wrapped);
    rail_mutex_unlock(&store->mu);
    if (err != RAIL_OK) goto cleanup_fail;

    err = rail_comp_decrypt_pii(kek_ring, &wrapped, &b_name,
                                (uint8_t *)out_pii->full_name, sizeof(out_pii->full_name) - 1u, &nlen);
    if (err != RAIL_OK) goto cleanup_fail;
    out_pii->full_name[nlen] = '\0';

    err = rail_comp_decrypt_pii(kek_ring, &wrapped, &b_email,
                                (uint8_t *)out_pii->email, sizeof(out_pii->email) - 1u, &elen);
    if (err != RAIL_OK) goto cleanup_fail;
    out_pii->email[elen] = '\0';

    err = rail_comp_decrypt_pii(kek_ring, &wrapped, &b_phone,
                                (uint8_t *)out_pii->phone, sizeof(out_pii->phone) - 1u, &plen);
    if (err != RAIL_OK) goto cleanup_fail;
    out_pii->phone[plen] = '\0';

    rail_secure_zero(&wrapped, sizeof(wrapped));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return RAIL_OK;

err_unlock:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
cleanup_fail:
    rail_secure_zero(&wrapped, sizeof(wrapped));
    rail_secure_zero(out_pii, sizeof(*out_pii));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

/* GDPR Art. 17 helper: wipe mobile_accounts PII & revoke all refresh tokens inside caller's tx */
static rail_err_t rail_store__mobile_erase_by_subject_tx_locked(
    sqlite3 *db, const uint8_t subject_id[RAIL_COMP_UUID_LEN], uint64_t now_utc_ms)
{
    sqlite3_stmt *stmt = NULL;
    uint64_t      acct_id = 0u;
    uint8_t       tomb_email[32];
    uint8_t       zero32[32];
    uint8_t       zero16[16];
    rail_err_t    err = RAIL_OK;
    int           rc;

    memset(zero32, 0, sizeof(zero32));
    memset(zero16, 0, sizeof(zero16));

    rc = sqlite3_prepare_v2(db,
        "SELECT account_id FROM mobile_accounts WHERE subject_id=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) return RAIL_ERR_DB;
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        acct_id = (uint64_t)sqlite3_column_int64(stmt, 0);
    } else if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return RAIL_ERR_DB;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    if (acct_id == 0u) return RAIL_OK; /* Subject has no mobile account */

    err = rail_csprng(tomb_email, sizeof(tomb_email));
    if (err != RAIL_OK) return err;

    rc = sqlite3_prepare_v2(db,
        "UPDATE mobile_accounts SET email_hmac=?1, pw_hash=?2, pw_salt=?3, "
        "wallet_auth_token=?4, push_token='', notify_mask=0, "
        "revoked_before_ts=MAX(revoked_before_ts + 1, ?5) WHERE account_id=?6;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, tomb_email, 32u);
    (void)rail_store__bind_blob_safe(stmt, 2, zero32, 32u);
    (void)rail_store__bind_blob_safe(stmt, 3, zero16, 16u);
    (void)rail_store__bind_blob_safe(stmt, 4, zero32, 32u);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)now_utc_ms);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)acct_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto done; }

    rc = sqlite3_prepare_v2(db,
        "UPDATE mobile_refresh_tokens SET revoked=1 WHERE account_id=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)acct_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);

done:
    if (stmt) sqlite3_finalize(stmt);
    rail_secure_zero(tomb_email, sizeof(tomb_email));
    return err;
}

RAIL_DEF rail_err_t rail_store_subject_crypto_shred(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t now_utc_ms,
    uint64_t audit_seq,
    rail_comp_shred_tombstone_t *out_tombstone)
{
    uint64_t                    t0;
    sqlite3                    *db;
    sqlite3_stmt               *stmt = NULL;
    rail_comp_wrapped_dek_t     wrapped;
    rail_comp_shred_tombstone_t tomb;
    bool                        in_tx = false;
    rail_err_t                  err = RAIL_OK;
    int                         rc;

    if (!store || !store->is_open || !kek_ring || !subject_id) return RAIL_ERR_INVALID;
    t0 = rail_cycles_start();
    memset(&wrapped, 0, sizeof(wrapped));
    memset(&tomb, 0, sizeof(tomb));

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    /* Verify subject exists */
    rc = sqlite3_prepare_v2(db, "SELECT 1 FROM subjects WHERE subject_id=?1;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto err_rb; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_rb; }

    /* Load wrapped DEK (if not already shredded) and destroy via rail_comp_shred_dek() */
    err = rail_store__load_wrapped_dek_locked(db, subject_id, &wrapped);
    if (err == RAIL_ERR_SHREDDED) {
        memcpy(wrapped.subject_id, subject_id, RAIL_COMP_UUID_LEN);
        wrapped.status = RAIL_DEK_SHREDDED;
    } else if (err != RAIL_OK) {
        goto err_rb;
    }

    err = rail_comp_shred_dek(kek_ring, &wrapped, now_utc_ms, audit_seq, &tomb);
    if (err != RAIL_OK) goto err_rb;

    /* Delete isolated DEK row (zero-overwritten on disk by PRAGMA secure_delete=ON) */
    rc = sqlite3_prepare_v2(db, "DELETE FROM subject_keys WHERE subject_id=?1;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    /* Flag subject as erased (anonymized financial ledger & attributions remain intact!) */
    rc = sqlite3_prepare_v2(db,
        "UPDATE subjects SET subject_flags=(subject_flags | ?1), erased_utc_ms=?2 "
        "WHERE subject_id=?3;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)RAIL_SUBJ_FLAG_SHREDDED);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)now_utc_ms);
    (void)rail_store__bind_blob_safe(stmt, 3, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    /* Persist HMAC-signed PITR backup-resurrection tombstone */
    rc = sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO shred_tombstones(subject_id,shredded_utc_ms,audit_seq,tombstone_hmac) "
        "VALUES(?1,?2,?3,?4);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, tomb.subject_id, RAIL_COMP_UUID_LEN);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)tomb.shredded_utc_ms);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)tomb.audit_seq);
    (void)rail_store__bind_blob_safe(stmt, 4, tomb.tombstone_hmac, 32u);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    /* Atomically wipe any linked mobile_accounts PII & revoke active refresh tokens */
    err = rail_store__mobile_erase_by_subject_tx_locked(db, subject_id, now_utc_ms);
    if (err != RAIL_OK) goto err_rb;

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    rail_mutex_unlock(&store->mu);

    if (out_tombstone) *out_tombstone = tomb;
    rail_secure_zero(&wrapped, sizeof(wrapped));
    /* rail_comp_shred_dek() already records RAIL_METRIC_GDPR_CRYPTO_SHRED strictly 1:1;
     * record storage transaction overhead separately under RAIL_METRIC_SQLITE_QUERY. */
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_secure_zero(&wrapped, sizeof(wrapped));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_subject_export_json(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_buf_t *out_buf)
{
    rail_store_subject_meta_t meta;
    rail_store_subject_pii_t  pii;
    char                      sid_hex[33];
    rail_err_t                err;
    bool                      shredded = false;
    sqlite3                  *db;
    sqlite3_stmt             *stmt = NULL;
    size_t                    idx = 0u;
    int                       rc;

    if (!store || !store->is_open || !kek_ring || !subject_id || !out_buf) return RAIL_ERR_INVALID;
    memset(&meta, 0, sizeof(meta));
    memset(&pii, 0, sizeof(pii));
    (void)rail_hex_encode(subject_id, RAIL_COMP_UUID_LEN, sid_hex, sizeof(sid_hex));

    err = rail_store_subject_load_decrypted(store, kek_ring, subject_id, &meta, &pii);
    if (err == RAIL_ERR_SHREDDED) {
        shredded = true;
    } else if (err != RAIL_OK) {
        return err;
    }

    err = rail_buf_printf(out_buf,
        "{\"gdpr_export_version\":1,\"subject_id\":\"%s\",\"jurisdiction\":%d,"
        "\"lawful_basis_mask\":%u,\"erased\":%s,\"created_utc_ms\":%llu,\"erased_utc_ms\":%llu",
        sid_hex, (int)meta.jurisdiction, meta.lawful_basis_mask,
        shredded ? "true" : "false",
        (unsigned long long)meta.created_utc_ms, (unsigned long long)meta.erased_utc_ms);
    if (err != RAIL_OK) goto wipe_pii;

    if (!shredded) {
        if (rail_buf_put_cstr(out_buf, ",\"pii\":{\"full_name\":\"") != RAIL_OK ||
            rail_json_escape(out_buf, pii.full_name, strlen(pii.full_name)) != RAIL_OK ||
            rail_buf_put_cstr(out_buf, "\",\"email\":\"") != RAIL_OK ||
            rail_json_escape(out_buf, pii.email, strlen(pii.email)) != RAIL_OK ||
            rail_buf_put_cstr(out_buf, "\",\"phone\":\"") != RAIL_OK ||
            rail_json_escape(out_buf, pii.phone, strlen(pii.phone)) != RAIL_OK ||
            rail_buf_put_cstr(out_buf, "\"}") != RAIL_OK) {
            err = RAIL_ERR_NOMEM;
            goto wipe_pii;
        }
    } else {
        if (rail_buf_put_cstr(out_buf, ",\"pii\":null") != RAIL_OK) {
            err = RAIL_ERR_NOMEM;
            goto wipe_pii;
        }
    }

    /* Export bookings & railcard proofs (zero raw PAN/CVV or raw disability docs) */
    if (rail_buf_put_cstr(out_buf, ",\"bookings\":[") != RAIL_OK) { err = RAIL_ERR_NOMEM; goto wipe_pii; }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
            "SELECT booking_ref,origin_crs,dest_crs,toc_primary,net_fare_minor,status "
            "FROM bookings WHERE subject_id=?1 ORDER BY created_utc_ms DESC LIMIT 50;",
            -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto unlock_done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        char ref[16], orig[4], dst[4], toc[4];
        rail_store__copy_col_str(stmt, 0, ref, sizeof(ref));
        rail_store__copy_col_str(stmt, 1, orig, sizeof(orig));
        rail_store__copy_col_str(stmt, 2, dst, sizeof(dst));
        rail_store__copy_col_str(stmt, 3, toc, sizeof(toc));
        if (idx++ > 0u && rail_buf_put_char(out_buf, ',') != RAIL_OK) { err = RAIL_ERR_NOMEM; goto unlock_done; }
        err = rail_buf_printf(out_buf,
            "{\"ref\":\"%s\",\"origin\":\"%s\",\"dest\":\"%s\",\"toc\":\"%s\","
            "\"net_minor\":%lld,\"status\":%d}",
            ref, orig, dst, toc,
            (long long)sqlite3_column_int64(stmt, 4), sqlite3_column_int(stmt, 5));
        if (err != RAIL_OK) goto unlock_done;
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto unlock_done; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    err = rail_buf_put_cstr(out_buf, "],\"railcard_proofs\":[");
    if (err != RAIL_OK) goto unlock_done;
    idx = 0u;
    rc  = sqlite3_prepare_v2(db,
            "SELECT railcard_code,expiry_utc_ms,apd_policy_ref "
            "FROM railcard_proofs WHERE subject_id=?1;",
            -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto unlock_done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        char code[8], apd[20];
        rail_store__copy_col_str(stmt, 0, code, sizeof(code));
        rail_store__copy_col_str(stmt, 2, apd, sizeof(apd));
        if (idx++ > 0u && rail_buf_put_char(out_buf, ',') != RAIL_OK) { err = RAIL_ERR_NOMEM; goto unlock_done; }
        err = rail_buf_printf(out_buf,
            "{\"code\":\"%s\",\"expiry_utc_ms\":%llu,\"apd_policy\":\"%s\"}",
            code, (unsigned long long)sqlite3_column_int64(stmt, 1), apd);
        if (err != RAIL_OK) goto unlock_done;
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto unlock_done; }

unlock_done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    if (err == RAIL_OK) {
        err = rail_buf_put_cstr(out_buf, "]}");
        if (err == RAIL_OK && out_buf->truncated) err = RAIL_ERR_NOMEM;
    }

wipe_pii:
    rail_secure_zero(&pii, sizeof(pii));
    return err;
}

RAIL_DEF rail_err_t rail_store_subject_set_flags(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint32_t set_flags,
    uint32_t clear_flags)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id) return RAIL_ERR_INVALID;
    /* Never allow clearing RAIL_SUBJ_FLAG_SHREDDED once erased */
    clear_flags &= ~(uint32_t)RAIL_SUBJ_FLAG_SHREDDED;

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "UPDATE subjects SET subject_flags=((subject_flags | ?1) & ~?2) WHERE subject_id=?3;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)set_flags);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)clear_flags);
    (void)rail_store__bind_blob_safe(stmt, 3, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);
    else if (sqlite3_changes(db) == 0) err = RAIL_ERR_NOT_FOUND;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_railcard_save_proof(
    rail_store_t *store, const rail_comp_railcard_proof_t *proof)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !proof || proof->railcard_code[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO railcard_proofs(subject_id,railcard_code,basis_mask,art9_consent_id,"
        "verified_utc_ms,expiry_utc_ms,purge_after_utc_ms,proof_salt,salted_proof_hmac,apd_policy_ref) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, proof->subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_text_safe(stmt, 2, proof->railcard_code);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)proof->basis_mask);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)proof->art9_consent_id);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)proof->verified_utc_ms);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)proof->expiry_utc_ms);
    sqlite3_bind_int64(stmt, 7, (sqlite3_int64)proof->purge_after_utc_ms);
    (void)rail_store__bind_blob_safe(stmt, 8, proof->proof_salt, 16u);
    (void)rail_store__bind_blob_safe(stmt, 9, proof->salted_proof_hmac, 32u);
    (void)rail_store__bind_text_safe(stmt, 10, proof->apd_policy_ref);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_railcard_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_comp_railcard_proof_t *out_proofs,
    size_t max_proofs,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id || !out_count || (max_proofs > 0u && !out_proofs)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT railcard_code,basis_mask,art9_consent_id,verified_utc_ms,expiry_utc_ms,"
        "purge_after_utc_ms,proof_salt,salted_proof_hmac,apd_policy_ref "
        "FROM railcard_proofs WHERE subject_id=?1 ORDER BY verified_utc_ms DESC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = SQLITE_DONE;
    while (n < max_proofs && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_comp_railcard_proof_t *p = &out_proofs[n];
        memset(p, 0, sizeof(*p));
        memcpy(p->subject_id, subject_id, RAIL_COMP_UUID_LEN);
        rail_store__copy_col_str(stmt, 0, p->railcard_code, sizeof(p->railcard_code));
        p->basis_mask         = (uint32_t)sqlite3_column_int64(stmt, 1);
        p->art9_consent_id    = (uint64_t)sqlite3_column_int64(stmt, 2);
        p->verified_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 3);
        p->expiry_utc_ms      = (uint64_t)sqlite3_column_int64(stmt, 4);
        p->purge_after_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 5);
        (void)rail_store__copy_col_blob(stmt, 6, p->proof_salt, 16u);
        (void)rail_store__copy_col_blob(stmt, 7, p->salted_proof_hmac, 32u);
        rail_store__copy_col_str(stmt, 8, p->apd_policy_ref, sizeof(p->apd_policy_ref));
        n++;
    }
    if (n < max_proofs && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* ========================================================================= */
/* 4. BOOKINGS, PAYMENT INTENTS, DOUBLE-ENTRY LEDGER & ATTRIBUTIONS          */
/* ========================================================================= */

static void rail_store__read_booking_row(sqlite3_stmt *stmt, rail_store_booking_t *bk)
{
    memset(bk, 0, sizeof(*bk));
    bk->booking_id = (uint64_t)sqlite3_column_int64(stmt, 0);
    rail_store__copy_col_str(stmt, 1, bk->booking_ref, sizeof(bk->booking_ref));
    rail_store__copy_col_str(stmt, 2, bk->utn, sizeof(bk->utn));
    (void)rail_store__copy_col_blob(stmt, 3, bk->subject_id, RAIL_COMP_UUID_LEN);
    rail_store__copy_col_str(stmt, 4, bk->route_train_date, sizeof(bk->route_train_date));
    bk->corridor_id = (uint16_t)sqlite3_column_int(stmt, 5);
    rail_store__copy_col_str(stmt, 6, bk->origin_crs, sizeof(bk->origin_crs));
    rail_store__copy_col_str(stmt, 7, bk->dest_crs, sizeof(bk->dest_crs));
    rail_store__copy_col_str(stmt, 8, bk->toc_primary, sizeof(bk->toc_primary));
    bk->fare_tier        = (uint8_t)sqlite3_column_int(stmt, 9);
    bk->railcard_id      = (uint8_t)sqlite3_column_int(stmt, 10);
    bk->status           = (uint8_t)sqlite3_column_int(stmt, 11);
    bk->is_return        = (uint8_t)sqlite3_column_int(stmt, 12);
    bk->currency         = (rail_currency_t)sqlite3_column_int(stmt, 13);
    bk->gross_fare_minor = sqlite3_column_int64(stmt, 14);
    bk->discount_minor   = sqlite3_column_int64(stmt, 15);
    bk->net_fare_minor   = sqlite3_column_int64(stmt, 16);
    bk->seat_index       = (uint16_t)sqlite3_column_int(stmt, 17);
    bk->scan_count       = (uint16_t)sqlite3_column_int(stmt, 18);
    bk->max_scans        = (uint16_t)sqlite3_column_int(stmt, 19);
    rail_store__copy_col_str(stmt, 20, bk->psp_used, sizeof(bk->psp_used));
    rail_store__copy_col_str(stmt, 21, bk->idempotency_key, sizeof(bk->idempotency_key));
    (void)rail_store__copy_col_blob(stmt, 22, bk->eticket_sig, 32u);
    bk->travel_utc_ms     = (uint64_t)sqlite3_column_int64(stmt, 23);
    bk->created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 24);
    bk->updated_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 25);
    bk->bike_slot_1based  = (uint16_t)sqlite3_column_int(stmt, 26);
    bk->parent_booking_id = (uint64_t)sqlite3_column_int64(stmt, 27);
    bk->split_count = (uint8_t)sqlite3_column_int(stmt, 28);
    /* Read the inventory header in the same snapshot as the seat index. */
    int cols = sqlite3_column_count(stmt);
    if (cols == 30 || cols == 43) {
        const uint8_t *hdr = (const uint8_t *)sqlite3_column_blob(stmt, cols - 1);
        if (hdr && sqlite3_column_bytes(stmt, cols - 1) == 8 && memcmp(hdr, "SEA2", 4u) == 0)
            bk->fleet_code = (uint16_t)(rail_get_be32(hdr + 4u) + 1u);
    }
}

static rail_err_t rail_store__booking_save_locked(rail_store_t *store, const rail_store_booking_t *bk)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !bk || bk->booking_id == 0u ||
        bk->booking_ref[0] == '\0' || bk->utn[0] == '\0' || bk->idempotency_key[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    if (bk->gross_fare_minor < 0 || bk->discount_minor < 0 || bk->net_fare_minor < 0) {
        return RAIL_ERR_INVALID;
    }

    stmt = rail_store__cached_stmt(store, RAIL_STMT_BOOKING_INS,
        "INSERT INTO bookings(booking_id,booking_ref,utn,subject_id,route_train_date,"
        "corridor_id,origin_crs,dest_crs,toc_primary,fare_tier,railcard_id,status,is_return,"
        "currency,gross_fare_minor,discount_minor,net_fare_minor,seat_index,scan_count,"
        "max_scans,psp_used,idempotency_key,eticket_sig,travel_utc_ms,created_utc_ms,"
        "updated_utc_ms,bike_slot,parent_booking_id,split_count) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,"
        "?21,?22,?23,?24,?25,?26,?27,?28,?29);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)bk->booking_id);
    (void)rail_store__bind_text_safe(stmt, 2, bk->booking_ref);
    (void)rail_store__bind_text_safe(stmt, 3, bk->utn);
    (void)rail_store__bind_blob_safe(stmt, 4, bk->subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_text_safe(stmt, 5, bk->route_train_date);
    sqlite3_bind_int(stmt, 6, (int)bk->corridor_id);
    (void)rail_store__bind_text_safe(stmt, 7, bk->origin_crs);
    (void)rail_store__bind_text_safe(stmt, 8, bk->dest_crs);
    (void)rail_store__bind_text_safe(stmt, 9, bk->toc_primary);
    sqlite3_bind_int(stmt, 10, (int)bk->fare_tier);
    sqlite3_bind_int(stmt, 11, (int)bk->railcard_id);
    sqlite3_bind_int(stmt, 12, (int)bk->status);
    sqlite3_bind_int(stmt, 13, (int)bk->is_return);
    sqlite3_bind_int(stmt, 14, (int)bk->currency);
    sqlite3_bind_int64(stmt, 15, bk->gross_fare_minor);
    sqlite3_bind_int64(stmt, 16, bk->discount_minor);
    sqlite3_bind_int64(stmt, 17, bk->net_fare_minor);
    sqlite3_bind_int(stmt, 18, (int)bk->seat_index);
    sqlite3_bind_int(stmt, 19, (int)bk->scan_count);
    sqlite3_bind_int(stmt, 20, (int)(bk->max_scans > 0u ? bk->max_scans : 1u));
    (void)rail_store__bind_text_safe(stmt, 21, bk->psp_used);
    (void)rail_store__bind_text_safe(stmt, 22, bk->idempotency_key);
    (void)rail_store__bind_blob_safe(stmt, 23, bk->eticket_sig, 32u);
    sqlite3_bind_int64(stmt, 24, (sqlite3_int64)bk->travel_utc_ms);
    sqlite3_bind_int64(stmt, 25, (sqlite3_int64)bk->created_utc_ms);
    sqlite3_bind_int64(stmt, 26, (sqlite3_int64)bk->updated_utc_ms);
    sqlite3_bind_int(stmt, 27, (int)bk->bike_slot_1based);
    sqlite3_bind_int64(stmt, 28, (sqlite3_int64)bk->parent_booking_id);
    sqlite3_bind_int(stmt, 29, bk->split_count);

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    return err;
}

RAIL_DEF rail_err_t rail_store_booking_save(rail_store_t *store, const rail_store_booking_t *bk)
{
    rail_err_t err;
    uint64_t t0;
    if (!store || !store->is_open || !bk || bk->split_count) return RAIL_ERR_INVALID;
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    err = rail_store__booking_save_locked(store, bk);
    rail_mutex_unlock(&store->mu);
    if (err == RAIL_OK && bk->status == RAIL_BOOK_CONFIRMED)
        rail_ctr_add(RAIL_CTR_BOOKINGS_COMMITTED, 1u);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

static rail_err_t rail_store__booking_query_one(
    rail_store_t *store, rail_store__stmt_id_t stmt_id, const char *sql,
    bool by_i64, uint64_t id_val, const char *str_val, rail_store_booking_t *out_bk)
{
    uint64_t      t0;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_bk || (!by_i64 && !str_val)) return RAIL_ERR_INVALID;
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, stmt_id, sql);
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    if (by_i64) sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id_val);
    else (void)rail_store__bind_text_safe(stmt, 1, str_val);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) rail_store__read_booking_row(stmt, out_bk);
    else if (rc == SQLITE_DONE) err = RAIL_ERR_NOT_FOUND;
    else err = RAIL_ERR_DB;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

#define RAIL_STORE__BK_COLS \
    "SELECT booking_id,booking_ref,utn,subject_id,route_train_date,corridor_id," \
    "origin_crs,dest_crs,toc_primary,fare_tier,railcard_id,status,is_return,currency," \
    "gross_fare_minor,discount_minor,net_fare_minor,seat_index,scan_count,max_scans," \
    "psp_used,idempotency_key,eticket_sig,travel_utc_ms,created_utc_ms,updated_utc_ms," \
    "bike_slot,parent_booking_id,split_count,(SELECT substr(i.bitmasks_blob,1,8) FROM train_inventory i " \
    "WHERE i.route_train_date=bookings.route_train_date) FROM bookings "

RAIL_DEF rail_err_t rail_store_booking_mask(
    rail_store_t *store, const rail_store_booking_t *bk, uint64_t *out_mask)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t err = RAIL_ERR_DB;
    if (!store || !store->is_open || !bk || !out_mask) return RAIL_ERR_INVALID;
    *out_mask = 0u;
    rail_mutex_lock(&store->mu);
    if (sqlite3_prepare_v2((sqlite3 *)store->db_handle,
        "SELECT leg_mask,seat_index FROM seat_holds WHERE booking_id=?1 AND state=2 "
        "AND route_train_date=?2 LIMIT 1;", -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)bk->booking_id) == SQLITE_OK &&
        rail_store__bind_text_safe(stmt, 2, bk->route_train_date) == SQLITE_OK) {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_DONE) err = RAIL_ERR_NOT_FOUND;
        if (rc == SQLITE_ROW && sqlite3_column_int(stmt, 1) == bk->seat_index) {
            *out_mask = (uint64_t)sqlite3_column_int64(stmt, 0);
            err = RAIL_OK;
        }
    }
    sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_booking_get(
    rail_store_t *store, uint64_t booking_id, rail_store_booking_t *out_bk)
{
    return rail_store__booking_query_one(store, RAIL_STMT_BOOKING_GET_ID,
                                         RAIL_STORE__BK_COLS "WHERE booking_id=?1;",
                                         true, booking_id, NULL, out_bk);
}

RAIL_DEF rail_err_t rail_store_booking_get_by_ref(
    rail_store_t *store, const char *booking_ref, rail_store_booking_t *out_bk)
{
    return rail_store__booking_query_one(store, RAIL_STMT_BOOKING_GET_REF,
                                         RAIL_STORE__BK_COLS "WHERE booking_ref=?1;",
                                         false, 0u, booking_ref, out_bk);
}

#define RAIL_STORE__UTN_ID \
    "COALESCE((SELECT booking_id FROM bookings WHERE utn=?1)," \
    "(SELECT booking_id FROM split_tickets WHERE utn=?1))"

RAIL_DEF rail_err_t rail_store_booking_get_by_utn(
    rail_store_t *store, const char *utn, rail_store_booking_t *out_bk)
{
    return rail_store__booking_query_one(store, RAIL_STMT_BOOKING_GET_UTN,
                                         RAIL_STORE__BK_COLS "WHERE booking_id=" RAIL_STORE__UTN_ID ";",
                                         false, 0u, utn, out_bk);
}

RAIL_DEF rail_err_t rail_store_split_list(
    rail_store_t *store, const rail_store_booking_t *bk,
    rail_store_booking_t parts[RAIL_UK_MAX_SPLIT_LEGS])
{
    sqlite3_stmt *q;
    rail_err_t err = RAIL_ERR_DB;
    rail_money_t total = 0;
    unsigned n = 0u;
    int rc;
    if (!store || !store->is_open || !bk || !parts || bk->split_count < 2u ||
        bk->split_count > RAIL_UK_MAX_SPLIT_LEGS) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    q = rail_store__cached_stmt(store, RAIL_STMT_SPLIT_LIST,
        "SELECT s.leg,s.utn,s.origin,s.dest,s.toc,s.fare,s.sig,s.scans FROM split_tickets s "
        "JOIN bookings b ON b.booking_id=s.booking_id WHERE s.booking_id=?1 AND b.subject_id=?2 "
        "AND b.status=?3 ORDER BY s.leg;");
    if (!q || sqlite3_bind_int64(q, 1, (sqlite3_int64)bk->booking_id) != SQLITE_OK ||
        rail_store__bind_blob_safe(q, 2, bk->subject_id, RAIL_COMP_UUID_LEN) != SQLITE_OK ||
        sqlite3_bind_int(q, 3, bk->status) != SQLITE_OK) goto done;
    while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
        if (n >= bk->split_count || sqlite3_column_int(q, 0) != (int)n) {
            err = RAIL_ERR_TAMPERED; goto done;
        }
        rail_store_booking_t *p = &parts[n++];
        *p = *bk;
        rail_store__copy_col_str(q, 1, p->utn, sizeof(p->utn));
        rail_store__copy_col_str(q, 2, p->origin_crs, sizeof(p->origin_crs));
        rail_store__copy_col_str(q, 3, p->dest_crs, sizeof(p->dest_crs));
        rail_store__copy_col_str(q, 4, p->toc_primary, sizeof(p->toc_primary));
        p->net_fare_minor = p->gross_fare_minor = sqlite3_column_int64(q, 5);
        p->discount_minor = 0;
        p->scan_count = (uint16_t)sqlite3_column_int(q, 7);
        if (!rail_store__copy_col_blob(q, 6, p->eticket_sig, sizeof(p->eticket_sig)) ||
            strlen(p->utn) != 11u || !rail_add_i64(total, p->net_fare_minor, &total)) {
            err = RAIL_ERR_TAMPERED; goto done;
        }
    }
    if (rc == SQLITE_DONE)
        err = n == bk->split_count && total == bk->net_fare_minor &&
              !strcmp(parts[0].utn, bk->utn) && rail_ct_equal(parts[0].eticket_sig, bk->eticket_sig, 32u)
            ? RAIL_OK : RAIL_ERR_CONFLICT;
done:
    rail_store__stmt_reset(q);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_ticket_get_by_utn(
    rail_store_t *store, const char *utn, rail_store_booking_t *out_bk)
{
    rail_store_booking_t parts[RAIL_UK_MAX_SPLIT_LEGS];
    rail_err_t err = rail_store_booking_get_by_utn(store, utn, out_bk);
    if (err != RAIL_OK || !out_bk->split_count) return err;
    err = rail_store_split_list(store, out_bk, parts);
    if (err != RAIL_OK) return err;
    for (uint8_t i = 0u; i < out_bk->split_count; ++i) {
        if (strcmp(utn, parts[i].utn)) continue;
        *out_bk = parts[i];
        return RAIL_OK;
    }
    return RAIL_ERR_NOT_FOUND;
}

RAIL_DEF rail_err_t rail_store_booking_mark_scanned(
    rail_store_t *store, const char *utn, uint64_t now_utc_ms, uint16_t *out_scan_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    bool          in_tx = false;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !utn || utn[0] == '\0') return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    stmt = rail_store__cached_stmt(store, RAIL_STMT_SCAN_GET,
        "SELECT b.status,CASE WHEN b.split_count>0 THEN s.scans ELSE b.scan_count END,"
        "b.max_scans,b.booking_id,b.split_count FROM bookings b LEFT JOIN split_tickets s "
        "ON s.booking_id=b.booking_id AND s.utn=?1 WHERE b.booking_id=" RAIL_STORE__UTN_ID ";");
    if (!stmt || rail_store__bind_text_safe(stmt, 1, utn) != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto err_rb; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_rb; }
    {
        int status = sqlite3_column_int(stmt, 0);
        int scans  = sqlite3_column_int(stmt, 1);
        int max_s  = sqlite3_column_int(stmt, 2);
        sqlite3_int64 id = sqlite3_column_int64(stmt, 3);
        bool split = sqlite3_column_int(stmt, 4) > 0;
        if (sqlite3_column_type(stmt, 1) != SQLITE_INTEGER || scans < 0 || max_s > UINT16_MAX) {
            err = RAIL_ERR_TAMPERED; goto err_rb;
        }
        rail_store__stmt_reset(stmt);
        stmt = NULL;

        if (status != RAIL_BOOK_CONFIRMED) { err = RAIL_ERR_DENIED; goto err_rb; }
        if (scans >= max_s) { err = RAIL_ERR_CONFLICT; goto err_rb; }

        /* Each leg has its own scan budget. The parent keeps the largest
         * count so even a scan on the last leg prevents a later refund. */
        if (split) {
            stmt = rail_store__cached_stmt(store, RAIL_STMT_SCAN_PART,
                "UPDATE split_tickets SET scans=scans+1 WHERE utn=?1 AND scans<?2;");
            if (!stmt || rail_store__bind_text_safe(stmt, 1, utn) != SQLITE_OK ||
                sqlite3_bind_int(stmt, 2, max_s) != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
            rc = sqlite3_step(stmt);
            if (rc != SQLITE_DONE || sqlite3_changes(db) != 1) { err = RAIL_ERR_DB; goto err_rb; }
            rail_store__stmt_reset(stmt);
        }
        stmt = rail_store__cached_stmt(store, RAIL_STMT_SCAN_BOOKING,
            "UPDATE bookings SET scan_count=max(scan_count,?1),updated_utc_ms=?2 WHERE booking_id=?3;");
        if (!stmt || sqlite3_bind_int(stmt, 1, scans + 1) != SQLITE_OK ||
            sqlite3_bind_int64(stmt, 2, (sqlite3_int64)now_utc_ms) != SQLITE_OK ||
            sqlite3_bind_int64(stmt, 3, id) != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
        rc = sqlite3_step(stmt);
        rail_store__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE || sqlite3_changes(db) != 1) { err = RAIL_ERR_CONFLICT; goto err_rb; }

        err = rail_store__tx_commit(store);
        if (err != RAIL_OK) goto err_rb;
        if (out_scan_count) *out_scan_count = (uint16_t)(scans + 1);
    }
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_rb:
    rail_store__stmt_reset(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}
#undef RAIL_STORE__UTN_ID

RAIL_DEF rail_err_t rail_store_booking_set_status(
    rail_store_t *store, uint64_t booking_id, rail_booking_status_t new_status, uint64_t now_utc_ms)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || booking_id == 0u ||
        (uint32_t)new_status > (uint32_t)RAIL_BOOK_ISSUANCE_UNCLEAR) {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "UPDATE bookings SET status=?1, updated_utc_ms=?2 WHERE booking_id=?3;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int(stmt, 1, (int)new_status);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)now_utc_ms);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)booking_id);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);
    else if (sqlite3_changes(db) == 0) err = RAIL_ERR_NOT_FOUND;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_booking_attach_eticket(
    rail_store_t *store,
    uint64_t booking_id,
    const char *utn,
    const char *ticket_sig_hex)
{
    uint64_t      t0;
    uint8_t       sig_bin[32];
    size_t        utn_len, hex_len, sig_len = 0u;
    sqlite3      *db;
    sqlite3_stmt *qstmt = NULL;
    sqlite3_stmt *ustmt = NULL;
    bool          in_tx = false;
    int           cur_status = -1;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || booking_id == 0u || !utn || !ticket_sig_hex) {
        return RAIL_ERR_INVALID;
    }
    utn_len = strlen(utn);
    hex_len = strlen(ticket_sig_hex);
    if (utn_len == 0u || utn_len >= 16u || hex_len != 64u) return RAIL_ERR_INVALID;
    err = rail_hex_decode(ticket_sig_hex, hex_len, sig_bin, sizeof(sig_bin), &sig_len);
    if (err != RAIL_OK || sig_len != 32u) return RAIL_ERR_INVALID;

    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    rc = sqlite3_prepare_v2(db, "SELECT status FROM bookings WHERE booking_id=?1;",
                            -1, &qstmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(qstmt, 1, (sqlite3_int64)booking_id);
    rc = sqlite3_step(qstmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto err_rb; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_rb; }
    cur_status = sqlite3_column_int(qstmt, 0);
    sqlite3_finalize(qstmt);
    qstmt = NULL;

    /* Never resurrect a terminal cancelled, refunded, or exchanged booking */
    if (cur_status == (int)RAIL_BOOK_CANCELLED ||
        cur_status == (int)RAIL_BOOK_REFUNDED ||
        cur_status == (int)RAIL_BOOK_EXCHANGED) {
        err = RAIL_ERR_CONFLICT;
        goto err_rb;
    }

    ustmt = rail_store__cached_stmt(store, RAIL_STMT_BK_ATTACH_ETICKET,
        "UPDATE bookings SET utn=?1, eticket_sig=?2, status=?3, updated_utc_ms=?4 "
        "WHERE booking_id=?5;");
    if (!ustmt) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_text_safe(ustmt, 1, utn);
    (void)rail_store__bind_blob_safe(ustmt, 2, sig_bin, 32u);
    sqlite3_bind_int(ustmt, 3, (int)RAIL_BOOK_CONFIRMED);
    sqlite3_bind_int64(ustmt, 4, (sqlite3_int64)rail_unix_ms_now());
    sqlite3_bind_int64(ustmt, 5, (sqlite3_int64)booking_id);
    rc = sqlite3_step(ustmt);
    rail_store__stmt_reset(ustmt);
    ustmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    if (sqlite3_changes(db) != 1) { err = RAIL_ERR_NOT_FOUND; goto err_rb; }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    in_tx = false;
    if (cur_status != (int)RAIL_BOOK_CONFIRMED) {
        rail_ctr_add(RAIL_CTR_BOOKINGS_COMMITTED, 1u);
    }
    rail_mutex_unlock(&store->mu);
    rail_secure_zero(sig_bin, sizeof(sig_bin));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return RAIL_OK;

err_rb:
    if (qstmt) sqlite3_finalize(qstmt);
    rail_store__stmt_reset(ustmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_secure_zero(sig_bin, sizeof(sig_bin));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_booking_find_by_payment_intent(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *payment_intent_id,
    rail_store_booking_t *out_booking)
{
    uint64_t             t0;
    sqlite3_stmt        *stmt = NULL;
    rail_store_booking_t bk;
    uint8_t              nz = 0u;
    rail_err_t           err = RAIL_OK;
    int                  rc;

    if (!store || !store->is_open || !subject_id || !payment_intent_id ||
        payment_intent_id[0] == '\0' || !out_booking) {
        return RAIL_ERR_INVALID;
    }
    for (size_t i = 0u; i < RAIL_COMP_UUID_LEN; ++i) nz |= subject_id[i];
    if (nz == 0u) return RAIL_ERR_INVALID;

    memset(out_booking, 0, sizeof(*out_booking));
    memset(&bk, 0, sizeof(bk));
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);

    stmt = rail_store__cached_stmt(store, RAIL_STMT_BK_FIND_BY_PI,
        "SELECT b.booking_id,b.booking_ref,b.utn,b.subject_id,b.route_train_date,b.corridor_id,"
        "b.origin_crs,b.dest_crs,b.toc_primary,b.fare_tier,b.railcard_id,b.status,b.is_return,"
        "b.currency,b.gross_fare_minor,b.discount_minor,b.net_fare_minor,b.seat_index,"
        "b.scan_count,b.max_scans,b.psp_used,b.idempotency_key,b.eticket_sig,b.travel_utc_ms,"
        "b.created_utc_ms,b.updated_utc_ms,b.bike_slot,b.parent_booking_id,b.split_count "
        "FROM payment_intents p "
        "JOIN bookings b ON b.booking_id = p.booking_id "
        "WHERE (p.intent_idem_key = ?1 OR p.psp_tx_ref = ?1 OR CAST(p.payment_id AS TEXT) = ?1) "
        "AND p.state IN (2, 3) LIMIT 1;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, payment_intent_id);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        rail_store__read_booking_row(stmt, &bk);
        if (!rail_ct_equal(bk.subject_id, subject_id, RAIL_COMP_UUID_LEN)) {
            err = RAIL_ERR_NOT_FOUND;
        } else {
            *out_booking = bk;
            err          = RAIL_OK;
        }
    } else if (rc == SQLITE_DONE) {
        err = RAIL_ERR_NOT_FOUND;
    } else {
        err = RAIL_ERR_DB;
    }

done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    rail_secure_zero(&bk, sizeof(bk));
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

static rail_err_t rail_store__payment_upsert_locked(
    rail_store_t *store, const rail_store_payment_intent_t *pi)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !pi || pi->intent_idem_key[0] == '\0' || pi->amount_minor < 0) {
        return RAIL_ERR_INVALID;
    }
    if (rail_comp_text_contains_pan(pi->vault_token_id, strlen(pi->vault_token_id))) {
        return RAIL_ERR_DENIED;
    }

    stmt = rail_store__cached_stmt(store, RAIL_STMT_PAYMENT_UPSERT,
        "INSERT INTO payment_intents(payment_id,booking_id,intent_idem_key,psp_idem_key,psp_id,"
        "vault_token_id,par_hash,amount_minor,currency,sca_mode,state,attempt_count,psp_tx_ref,"
        "created_utc_ms,updated_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15) "
        "ON CONFLICT(intent_idem_key) DO UPDATE SET "
        "psp_idem_key=excluded.psp_idem_key, psp_id=excluded.psp_id, state=excluded.state, "
        "attempt_count=excluded.attempt_count, psp_tx_ref=excluded.psp_tx_ref, "
        "updated_utc_ms=excluded.updated_utc_ms;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)pi->payment_id);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)pi->booking_id);
    (void)rail_store__bind_text_safe(stmt, 3, pi->intent_idem_key);
    (void)rail_store__bind_text_safe(stmt, 4, pi->psp_idem_key);
    (void)rail_store__bind_text_safe(stmt, 5, pi->psp_id);
    (void)rail_store__bind_text_safe(stmt, 6, pi->vault_token_id);
    if (pi->has_par_hash) (void)rail_store__bind_blob_safe(stmt, 7, pi->par_hash, 32u);
    else sqlite3_bind_null(stmt, 7);
    sqlite3_bind_int64(stmt, 8, pi->amount_minor);
    sqlite3_bind_int(stmt, 9, (int)pi->currency);
    (void)rail_store__bind_text_safe(stmt, 10, pi->sca_mode);
    sqlite3_bind_int(stmt, 11, (int)pi->state);
    sqlite3_bind_int64(stmt, 12, (sqlite3_int64)pi->attempt_count);
    (void)rail_store__bind_text_safe(stmt, 13, pi->psp_tx_ref);
    sqlite3_bind_int64(stmt, 14, (sqlite3_int64)pi->created_utc_ms);
    sqlite3_bind_int64(stmt, 15, (sqlite3_int64)pi->updated_utc_ms);

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    return err;
}

RAIL_DEF rail_err_t rail_store_payment_intent_upsert(
    rail_store_t *store, const rail_store_payment_intent_t *pi)
{
    rail_err_t err;
    if (!store || !store->is_open) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    err = rail_store__payment_upsert_locked(store, pi);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_payment_intent_get(
    rail_store_t *store, const char *intent_idem_key, rail_store_payment_intent_t *out_pi)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !intent_idem_key || !out_pi) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_PAYMENT_GET,
        "SELECT payment_id,booking_id,intent_idem_key,psp_idem_key,psp_id,vault_token_id,"
        "par_hash,amount_minor,currency,sca_mode,state,attempt_count,psp_tx_ref,"
        "created_utc_ms,updated_utc_ms FROM payment_intents WHERE intent_idem_key=?1;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, intent_idem_key);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto done; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto done; }

    memset(out_pi, 0, sizeof(*out_pi));
    out_pi->payment_id = (uint64_t)sqlite3_column_int64(stmt, 0);
    out_pi->booking_id = (uint64_t)sqlite3_column_int64(stmt, 1);
    rail_store__copy_col_str(stmt, 2, out_pi->intent_idem_key, sizeof(out_pi->intent_idem_key));
    rail_store__copy_col_str(stmt, 3, out_pi->psp_idem_key, sizeof(out_pi->psp_idem_key));
    rail_store__copy_col_str(stmt, 4, out_pi->psp_id, sizeof(out_pi->psp_id));
    rail_store__copy_col_str(stmt, 5, out_pi->vault_token_id, sizeof(out_pi->vault_token_id));
    out_pi->has_par_hash   = rail_store__copy_col_blob(stmt, 6, out_pi->par_hash, 32u);
    out_pi->amount_minor   = sqlite3_column_int64(stmt, 7);
    out_pi->currency       = (rail_currency_t)sqlite3_column_int(stmt, 8);
    rail_store__copy_col_str(stmt, 9, out_pi->sca_mode, sizeof(out_pi->sca_mode));
    out_pi->state          = (uint8_t)sqlite3_column_int(stmt, 10);
    out_pi->attempt_count  = (uint32_t)sqlite3_column_int64(stmt, 11);
    rail_store__copy_col_str(stmt, 12, out_pi->psp_tx_ref, sizeof(out_pi->psp_tx_ref));
    out_pi->created_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 13);
    out_pi->updated_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 14);
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* Canonical length-prefixed SHA-256 over ALL ledger_entries lines (prevents entity/account swap) */
static rail_err_t rail_store__hash_ledger_entries(
    const rail_store_ledger_entry_t *entries,
    uint32_t entry_count,
    uint8_t out_hash[32])
{
    uint8_t buf[2560];
    size_t  pos = 0u;

    if (!entries || entry_count < 2u || entry_count > RAIL_MAX_LEDGER_ENTRIES || !out_hash) {
        return RAIL_ERR_INVALID;
    }
    memcpy(buf + pos, "RAIL_LEDGER_ENT_V1", 19u); /* includes NUL separator */
    pos += 19u;
    rail_put_be32(buf + pos, entry_count);
    pos += 4u;

    for (uint32_t i = 0u; i < entry_count; ++i) {
        const rail_store_ledger_entry_t *e = &entries[i];
        size_t alen = strlen(e->account_code);
        size_t elen = strlen(e->entity_code);
        if (alen > 31u) alen = 31u;
        if (elen > 3u)  elen = 3u;
        if (pos + 2u + alen + 2u + elen + 16u > sizeof(buf)) return RAIL_ERR_OVERFLOW;
        rail_put_be16(buf + pos, (uint16_t)alen); pos += 2u;
        if (alen > 0u) { memcpy(buf + pos, e->account_code, alen); pos += alen; }
        rail_put_be16(buf + pos, (uint16_t)elen); pos += 2u;
        if (elen > 0u) { memcpy(buf + pos, e->entity_code, elen); pos += elen; }
        rail_put_be64(buf + pos, (uint64_t)e->debit_minor);  pos += 8u;
        rail_put_be64(buf + pos, (uint64_t)e->credit_minor); pos += 8u;
    }
    return rail_sha256(buf, pos, out_hash);
}

static rail_err_t rail_store__hash_ledger_journal(
    const uint8_t prev_hash[32],
    const uint8_t entries_hash[32],
    const char *idempotency_key,
    const char *event_type,
    uint64_t ref_id,
    rail_currency_t currency,
    rail_money_t total_minor,
    uint64_t posted_utc_ms,
    uint8_t out_hash[32])
{
    uint8_t buf[320];
    size_t  pos = 0u, klen, elen;
    memcpy(buf + pos, prev_hash, 32u); pos += 32u;
    memcpy(buf + pos, entries_hash, 32u); pos += 32u;
    rail_put_be64(buf + pos, ref_id); pos += 8u;
    rail_put_be32(buf + pos, (uint32_t)currency); pos += 4u;
    rail_put_be64(buf + pos, (uint64_t)total_minor); pos += 8u;
    rail_put_be64(buf + pos, posted_utc_ms); pos += 8u;
    klen = strlen(idempotency_key); if (klen > 64u) klen = 64u;
    memcpy(buf + pos, idempotency_key, klen); pos += klen;
    buf[pos++] = '|';
    elen = strlen(event_type); if (elen > 24u) elen = 24u;
    memcpy(buf + pos, event_type, elen); pos += elen;
    return rail_sha256(buf, pos, out_hash);
}

/* Validate the entire journal and hash its entries before taking the writer lock. */
static rail_err_t rail_store__prepare_journal(
    const rail_store_ledger_journal_t *journal, rail_money_t *total, uint8_t entries_hash[32])
{
    rail_money_t  sum_debits = 0, sum_credits = 0;

    if (!journal || journal->idempotency_key[0] == '\0' ||
        !memchr(journal->idempotency_key, 0, sizeof(journal->idempotency_key)) ||
        !memchr(journal->event_type, 0, sizeof(journal->event_type)) ||
        journal->event_type[0] == '\0' || journal->entry_count < 2u ||
        journal->entry_count > RAIL_MAX_LEDGER_ENTRIES) {
        return RAIL_ERR_INVALID;
    }

    for (uint32_t i = 0u; i < journal->entry_count; ++i) {
        const rail_store_ledger_entry_t *e = &journal->entries[i];
        bool is_dr = (e->debit_minor > 0 && e->credit_minor == 0);
        bool is_cr = (e->credit_minor > 0 && e->debit_minor == 0);
        if (e->account_code[0] == '\0' || (!is_dr && !is_cr) ||
            !memchr(e->account_code, 0, sizeof(e->account_code)) ||
            !memchr(e->entity_code, 0, sizeof(e->entity_code))) {
            return RAIL_ERR_INVALID;
        }
        if (!rail_add_i64(sum_debits, e->debit_minor, &sum_debits) ||
            !rail_add_i64(sum_credits, e->credit_minor, &sum_credits)) {
            return RAIL_ERR_OVERFLOW;
        }
    }
    if (sum_debits <= 0 || sum_debits != sum_credits) {
        return RAIL_ERR_CONFLICT;
    }
    RAIL_CHECK(sum_debits == sum_credits);

    *total = sum_debits;
    return rail_store__hash_ledger_entries(journal->entries, journal->entry_count, entries_hash);
}

static rail_err_t rail_store__claim_paid_locked(rail_store_t *store, uint64_t booking_id, bool *paid)
{
    sqlite3_stmt *stmt = rail_store__cached_stmt(store, RAIL_STMT_DR_POSTED,
        "SELECT 1 FROM ledger_journals WHERE event_type='DELAY_REPAY' AND ref_id=?1 LIMIT 1;");
    if (!stmt) return RAIL_ERR_DB;
    int rc = sqlite3_bind_int64(stmt, 1, (sqlite3_int64)booking_id);
    if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
    rail_store__stmt_reset(stmt);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) return rail_store__map_sqlite_err(rc);
    *paid = rc == SQLITE_ROW;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_claim_paid(rail_store_t *store, uint64_t booking_id, bool *paid)
{
    if (!store || !store->is_open || !paid || !booking_id) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    rail_err_t err = rail_store__claim_paid_locked(store, booking_id, paid);
    rail_mutex_unlock(&store->mu);
    return err;
}

static rail_err_t rail_store__post_locked(
    rail_store_t *store, const rail_store_ledger_journal_t *journal, rail_money_t sum_debits,
    const uint8_t entries_hash[32], uint8_t entry_hash[32], uint64_t *out_jid)
{
    sqlite3      *db = (sqlite3 *)store->db_handle;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err;
    int64_t       jid;
    int           rc;

    /* Older mobile and web clients used different idempotency keys. Check the
     * booking under the same write lock as the insert, across both channels. */
    if (strcmp(journal->event_type, "DELAY_REPAY") == 0) {
        bool paid = false;
        err = rail_store__claim_paid_locked(store, journal->ref_id, &paid);
        if (err != RAIL_OK) goto err_rb;
        if (paid) { err = RAIL_ERR_CONFLICT; goto err_rb; }
    }

    err = rail_store__hash_ledger_journal(store->last_ledger_hash, entries_hash,
                                          journal->idempotency_key, journal->event_type,
                                          journal->ref_id, journal->currency,
                                          sum_debits, journal->posted_utc_ms, entry_hash);
    if (err != RAIL_OK) goto err_rb;

    stmt = rail_store__cached_stmt(store, RAIL_STMT_LEDGER_JRN_INS,
        "INSERT INTO ledger_journals(idempotency_key,event_type,ref_id,currency,total_minor,"
        "posted_utc_ms,prev_hash,entry_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8);");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_text_safe(stmt, 1, journal->idempotency_key);
    (void)rail_store__bind_text_safe(stmt, 2, journal->event_type);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)journal->ref_id);
    sqlite3_bind_int(stmt, 4, (int)journal->currency);
    sqlite3_bind_int64(stmt, 5, sum_debits);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)journal->posted_utc_ms);
    (void)rail_store__bind_blob_safe(stmt, 7, store->last_ledger_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 8, entry_hash, 32u);
    rc = sqlite3_step(stmt);
    rail_store__stmt_reset(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    jid  = sqlite3_last_insert_rowid(db);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_LEDGER_ENT_INS,
        "INSERT INTO ledger_entries(journal_id,account_code,entity_code,debit_minor,credit_minor) "
        "VALUES(?1,?2,?3,?4,?5);");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }

    for (uint32_t i = 0u; i < journal->entry_count; ++i) {
        const rail_store_ledger_entry_t *e = &journal->entries[i];
        rail_store__stmt_reset(stmt);
        sqlite3_bind_int64(stmt, 1, jid);
        (void)rail_store__bind_text_safe(stmt, 2, e->account_code);
        (void)rail_store__bind_text_safe(stmt, 3, e->entity_code);
        sqlite3_bind_int64(stmt, 4, e->debit_minor);
        sqlite3_bind_int64(stmt, 5, e->credit_minor);
        rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    }
    *out_jid = (uint64_t)jid;
    err = RAIL_OK;
err_rb:
    rail_store__stmt_reset(stmt);
    return err;
}

typedef struct rail_store__surrender {
    uint64_t                           booking_id;
    uint64_t                           now_ms;
    bool                               allow_scanned;
    bool                               recovery;
    const rail_store_booking_t        *replacement;
    const rail_store_payment_intent_t *adjustment;
} rail_store__surrender_t;

/* A gate scan, refund, retry of issuance or exchange may have won since the
 * HTTP handler read the booking. Recheck in the same transaction as the writes. */
static rail_err_t rail_store__surrender_locked(rail_store_t *store,
    const rail_store__surrender_t *change, const rail_store_ledger_journal_t *journal,
    rail_money_t total)
{
    const rail_store_booking_t *next = change->replacement;
    sqlite3_stmt *q = rail_store__cached_stmt(store, RAIL_STMT_BK_SURRENDER,
        "SELECT status,scan_count,subject_id,currency,net_fare_minor FROM bookings WHERE booking_id=?1;");
    rail_err_t err = RAIL_OK;
    int rc, status;
    if (!q) return RAIL_ERR_DB;
    sqlite3_bind_int64(q, 1, (sqlite3_int64)change->booking_id);
    rc = sqlite3_step(q);
    if (rc != SQLITE_ROW) {
        rail_store__stmt_reset(q);
        return rc == SQLITE_DONE ? RAIL_ERR_NOT_FOUND : RAIL_ERR_DB;
    }
    status = sqlite3_column_int(q, 0);
    if (change->recovery ? (status != RAIL_BOOK_ISSUANCE_PENDING && status != RAIL_BOOK_ISSUANCE_UNCLEAR)
                         : status != RAIL_BOOK_CONFIRMED)
        err = RAIL_ERR_CONFLICT;
    else if (sqlite3_column_int(q, 1) != 0 && !change->allow_scanned)
        err = RAIL_ERR_DENIED;
    else if ((journal && sqlite3_column_int(q, 3) != (int)journal->currency) ||
             (next && sqlite3_column_int(q, 3) != (int)next->currency) ||
             (!next && total > sqlite3_column_int64(q, 4)))
        err = RAIL_ERR_INVALID;
    else if (next) {
        uint8_t owner[RAIL_COMP_UUID_LEN];
        if (!rail_store__copy_col_blob(q, 2, owner, sizeof(owner)) ||
            !rail_ct_equal(owner, next->subject_id, sizeof(owner))) err = RAIL_ERR_DENIED;
    }
    rail_store__stmt_reset(q);
    if (err != RAIL_OK) return err;

    q = rail_store__cached_stmt(store, RAIL_STMT_BK_SURRENDER_UPDATE,
        "UPDATE bookings SET status=?1, updated_utc_ms=?2 WHERE booking_id=?3;");
    if (!q) return RAIL_ERR_DB;
    sqlite3_bind_int(q, 1, next ? RAIL_BOOK_EXCHANGED : RAIL_BOOK_REFUNDED);
    sqlite3_bind_int64(q, 2, (sqlite3_int64)change->now_ms);
    sqlite3_bind_int64(q, 3, (sqlite3_int64)change->booking_id);
    rc = sqlite3_step(q);
    rail_store__stmt_reset(q);
    if (rc != SQLITE_DONE) return rail_store__map_sqlite_err(rc);
    if (sqlite3_changes((sqlite3 *)store->db_handle) != 1) return RAIL_ERR_CONFLICT;
    if (next) return rail_store__booking_save_locked(store, next);
    if (change->adjustment) return rail_store__payment_upsert_locked(store, change->adjustment);
    return RAIL_OK;
}

static rail_err_t rail_store__commit_posting(rail_store_t *store,
    const rail_store_ledger_journal_t *journal, const rail_store__surrender_t *change,
    uint64_t *out_journal_id)
{
    uint8_t entries_hash[32], entry_hash[32];
    uint64_t t0 = rail_cycles_start(), jid = 0u;
    rail_money_t total = 0;
    rail_err_t err;
    if (!store || !store->is_open || (!journal && !change)) return RAIL_ERR_INVALID;
    if (journal) {
        err = rail_store__prepare_journal(journal, &total, entries_hash);
        if (err != RAIL_OK) goto done;
    }
    rail_mutex_lock(&store->mu);
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    if (change) err = rail_store__surrender_locked(store, change, journal, total);
    if (err == RAIL_OK && journal)
        err = rail_store__post_locked(store, journal, total, entries_hash, entry_hash, &jid);
    if (err == RAIL_OK) err = rail_store__tx_commit(store);
    if (err != RAIL_OK) {
        rail_store__tx_rollback(store);
        goto err_unlock;
    }
    /* Never publish an uncommitted chain head, id or booking counter. */
    if (journal) memcpy(store->last_ledger_hash, entry_hash, sizeof(entry_hash));
    if (out_journal_id) *out_journal_id = jid;
    if (change && change->replacement) rail_ctr_add(RAIL_CTR_BOOKINGS_COMMITTED, 1u);
err_unlock:
    rail_mutex_unlock(&store->mu);
done:
    rail_metric_record(journal ? RAIL_METRIC_LEDGER_POST : RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_ledger_post(rail_store_t *store,
    const rail_store_ledger_journal_t *journal, uint64_t *out_journal_id)
{
    return rail_store__commit_posting(store, journal, NULL, out_journal_id);
}

RAIL_DEF rail_err_t rail_store_booking_exchange(
    rail_store_t *store, const rail_store_booking_t *replacement,
    const rail_store_ledger_journal_t *journal_or_null, uint64_t *out_journal_id)
{
    rail_store__surrender_t change = {0};
    if (!replacement || !replacement->parent_booking_id || replacement->scan_count || replacement->split_count ||
        replacement->status != RAIL_BOOK_CONFIRMED ||
        (journal_or_null && (journal_or_null->ref_id != replacement->booking_id ||
         strncmp(journal_or_null->event_type, "TICKET_EXCHANGE", sizeof(journal_or_null->event_type)) != 0)))
        return RAIL_ERR_INVALID;
    change.booking_id = replacement->parent_booking_id;
    change.now_ms = replacement->updated_utc_ms;
    change.replacement = replacement;
    return rail_store__commit_posting(store, journal_or_null, &change, out_journal_id);
}

RAIL_DEF rail_err_t rail_store_booking_refund(
    rail_store_t *store, uint64_t booking_id, uint64_t now_ms,
    bool disruption_override, bool issuance_recovery,
    const rail_store_ledger_journal_t *journal_or_null,
    const rail_store_payment_intent_t *adjustment_or_null, uint64_t *out_journal_id)
{
    rail_store__surrender_t change = {0};
    if (!booking_id || (journal_or_null && (journal_or_null->ref_id != booking_id ||
        strncmp(journal_or_null->event_type, "TICKET_REFUND", sizeof(journal_or_null->event_type)) != 0)) ||
        (adjustment_or_null && (!journal_or_null || adjustment_or_null->currency != journal_or_null->currency)))
        return RAIL_ERR_INVALID;
    change.booking_id = booking_id;
    change.now_ms = now_ms;
    change.allow_scanned = disruption_override && !issuance_recovery;
    change.recovery = issuance_recovery;
    change.adjustment = adjustment_or_null;
    return rail_store__commit_posting(store, journal_or_null, &change, out_journal_id);
}

RAIL_DEF rail_err_t rail_store_ledger_verify_invariant(
    rail_store_t *store,
    rail_money_t *out_total_debits,
    rail_money_t *out_total_credits,
    uint64_t *out_journal_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    sqlite3_stmt *estmt = NULL;
    rail_money_t  dr = 0, cr = 0, verified_dr = 0, verified_cr = 0;
    uint64_t      jcount = 0u;
    uint8_t       expected_prev[32];
    bool          in_tx = false;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open) return RAIL_ERR_INVALID;
    memset(expected_prev, 0, sizeof(expected_prev));

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin_deferred(store);
    if (err != RAIL_OK) goto done;
    in_tx = true;

    /* 1. Exact integer double-entry balance assertion in C (zero SQLite SUM() float promotion!) */
    rc = sqlite3_prepare_v2(db, "SELECT debit_minor, credit_minor FROM ledger_entries;",
                            -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (sqlite3_column_type(stmt, 0) != SQLITE_INTEGER ||
            sqlite3_column_type(stmt, 1) != SQLITE_INTEGER) {
            err = RAIL_ERR_TAMPERED;
            goto done;
        }
        if (!rail_add_i64(dr, sqlite3_column_int64(stmt, 0), &dr) ||
            !rail_add_i64(cr, sqlite3_column_int64(stmt, 1), &cr)) {
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (out_total_debits)  *out_total_debits  = dr;
    if (out_total_credits) *out_total_credits = cr;
    if (dr != cr) { err = RAIL_ERR_CONFLICT; goto done; }

    /* 2. Full journal + per-entry SHA-256 hash chain verification across all journals */
    rc = sqlite3_prepare_v2(db,
        "SELECT journal_id,idempotency_key,event_type,ref_id,currency,total_minor,"
        "posted_utc_ms,prev_hash,entry_hash FROM ledger_journals ORDER BY journal_id ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    estmt = rail_store__cached_stmt(store, RAIL_STMT_LEDGER_ENT_BY_JRN,
        "SELECT account_code,entity_code,debit_minor,credit_minor "
        "FROM ledger_entries WHERE journal_id=?1 ORDER BY entry_id ASC;");
    if (!estmt) { err = RAIL_ERR_DB; goto done; }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        int64_t                   jid   = sqlite3_column_int64(stmt, 0);
        rail_money_t              total = sqlite3_column_int64(stmt, 5);
        rail_money_t              j_dr  = 0, j_cr = 0;
        char                      ikey[65], etype[24];
        uint8_t                   prev[32], got_hash[32], entries_hash[32], calc_hash[32];
        rail_store_ledger_entry_t ents[RAIL_MAX_LEDGER_ENTRIES];
        uint32_t                  ecnt = 0u;
        int                       erc;

        rail_store__copy_col_str(stmt, 1, ikey, sizeof(ikey));
        rail_store__copy_col_str(stmt, 2, etype, sizeof(etype));
        if (!rail_store__copy_col_blob(stmt, 7, prev, 32u) ||
            !rail_store__copy_col_blob(stmt, 8, got_hash, 32u) ||
            !rail_ct_equal(prev, expected_prev, 32u)) {
            err = RAIL_ERR_TAMPERED;
            goto done;
        }

        rail_store__stmt_reset(estmt);
        sqlite3_bind_int64(estmt, 1, jid);
        while ((erc = sqlite3_step(estmt)) == SQLITE_ROW) {
            if (ecnt >= RAIL_MAX_LEDGER_ENTRIES) { err = RAIL_ERR_TAMPERED; goto done; }
            {
                rail_store_ledger_entry_t *e = &ents[ecnt];
                memset(e, 0, sizeof(*e));
                rail_store__copy_col_str(estmt, 0, e->account_code, sizeof(e->account_code));
                rail_store__copy_col_str(estmt, 1, e->entity_code, sizeof(e->entity_code));
                e->debit_minor  = sqlite3_column_int64(estmt, 2);
                e->credit_minor = sqlite3_column_int64(estmt, 3);
                if (!((e->debit_minor > 0 && e->credit_minor == 0) ||
                      (e->credit_minor > 0 && e->debit_minor == 0))) {
                    err = RAIL_ERR_TAMPERED;
                    goto done;
                }
                if (!rail_add_i64(j_dr, e->debit_minor, &j_dr) ||
                    !rail_add_i64(j_cr, e->credit_minor, &j_cr)) {
                    err = RAIL_ERR_OVERFLOW;
                    goto done;
                }
                ecnt++;
            }
        }
        rail_store__stmt_reset(estmt);
        if (erc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
        if (ecnt < 2u || j_dr != j_cr || j_dr != total) {
            err = RAIL_ERR_TAMPERED;
            goto done;
        }
        if (!rail_add_i64(verified_dr, j_dr, &verified_dr) ||
            !rail_add_i64(verified_cr, j_cr, &verified_cr)) {
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }

        err = rail_store__hash_ledger_entries(ents, ecnt, entries_hash);
        if (err != RAIL_OK) goto done;
        err = rail_store__hash_ledger_journal(
            prev, entries_hash, ikey, etype, (uint64_t)sqlite3_column_int64(stmt, 3),
            (rail_currency_t)sqlite3_column_int(stmt, 4), total,
            (uint64_t)sqlite3_column_int64(stmt, 6), calc_hash);
        if (err != RAIL_OK || !rail_ct_equal(calc_hash, got_hash, 32u)) {
            err = RAIL_ERR_TAMPERED;
            goto done;
        }
        memcpy(expected_prev, got_hash, 32u);
        jcount++;
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    if (verified_dr != dr || verified_cr != cr) { err = RAIL_ERR_TAMPERED; goto done; }
    if (out_journal_count) *out_journal_count = jcount;

done:
    rail_store__stmt_reset(estmt);
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) {
        if (err == RAIL_OK) err = rail_store__tx_commit(store);
        if (err != RAIL_OK) rail_store__tx_rollback(store);
    }
    rail_mutex_unlock(&store->mu);
    return err;
}

/*
 * Domain-separated settlement_line_hmac:
 *   HMAC-SHA256(op_view_key, "RAIL_OP_LINE_V2\0" || be64(ledger_tx_id) ||
 *                            be32(line_idx) || entity_code)[0..15]
 * Separate fixed-width fields distinguish (tx=100, line=1) from (tx=101, line=0).
 */
static rail_err_t rail_store__derive_attr_line_hmac(
    const uint8_t op_view_key[RAIL_COMP_KEY_LEN],
    uint64_t ledger_tx_id,
    uint32_t line_idx,
    const char *entity_code,
    uint8_t out_hmac16[16])
{
    uint8_t    msg[64];
    uint8_t    full_mac[32];
    size_t     pos = 0u, elen;
    rail_err_t err;

    if (!op_view_key || !entity_code || entity_code[0] == '\0' || !out_hmac16) {
        return RAIL_ERR_INVALID;
    }
    memcpy(msg + pos, "RAIL_OP_LINE_V2", 16u); /* includes NUL separator */
    pos += 16u;
    rail_put_be64(msg + pos, ledger_tx_id); pos += 8u;
    rail_put_be32(msg + pos, line_idx);     pos += 4u;
    elen = strlen(entity_code);
    if (elen > 7u) elen = 7u;
    memcpy(msg + pos, entity_code, elen);
    pos += elen;

    err = rail_hmac_sha256(op_view_key, RAIL_COMP_KEY_LEN, msg, pos, full_mac);
    if (err == RAIL_OK) memcpy(out_hmac16, full_mac, 16u);
    rail_secure_zero(full_mac, sizeof(full_mac));
    return err;
}

static rail_err_t rail_store__attributions_locked(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const rail_store_attr_meta_t *meta,
    const rail_uk_attribution_t *lines,
    size_t count,
    rail_money_t gross_fare_minor)
{
    RAIL_CACHELINE_ALIGN rail_money_t parts[RAIL_UK_MAX_ATTRIBUTIONS];
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !kek_ring || !meta || !lines ||
        count == 0u || count > RAIL_UK_MAX_ATTRIBUTIONS || gross_fare_minor < 0) {
        return RAIL_ERR_INVALID;
    }

    for (size_t i = 0u; i < count; ++i) {
        if (lines[i].amount_p < 0 || lines[i].entity_code[0] == '\0' ||
            !memchr(lines[i].entity_code, 0, sizeof(lines[i].entity_code))) return RAIL_ERR_INVALID;
        parts[i] = lines[i].amount_p;
    }
    err = rail_op_verify_attribution_sum(gross_fare_minor, parts, count);
    if (err != RAIL_OK) return err;
    RAIL_CHECK(rail_vec_sum_i64(parts, count) == gross_fare_minor);

    stmt = rail_store__cached_stmt(store, RAIL_STMT_ATTR_INS,
        "INSERT INTO ticket_attributions(settlement_line_hmac,ledger_tx_id,settlement_batch_id,"
        "corridor_id,entity_code,entity_role,attribution_kind,origin_crs,dest_crs,channel,"
        "fare_band,railcard_id,is_peak,currency,gross_fare_minor,attributed_minor,settled_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17);");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }

    for (size_t i = 0u; i < count; ++i) {
        uint8_t             line_hmac[16];
        rail_op_attr_kind_t op_kind = rail_store_alloc_to_op_kind(lines[i].kind);
        uint16_t            corr_id = (lines[i].corridor_id != 0xFFFFu)
                                          ? lines[i].corridor_id
                                          : meta->corridor_id;

        err = rail_store__derive_attr_line_hmac(kek_ring->op_view_key, meta->ledger_tx_id,
                                                (uint32_t)i, lines[i].entity_code, line_hmac);
        if (err != RAIL_OK) goto err_rb;

        rail_store__stmt_reset(stmt);
        (void)rail_store__bind_blob_safe(stmt, 1, line_hmac, 16u);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)meta->ledger_tx_id);
        sqlite3_bind_int64(stmt, 3, (sqlite3_int64)meta->settlement_batch_id);
        sqlite3_bind_int(stmt, 4, (int)corr_id);
        (void)rail_store__bind_text_safe(stmt, 5, lines[i].entity_code);
        sqlite3_bind_int(stmt, 6, (int)lines[i].entity_role);
        sqlite3_bind_int(stmt, 7, (int)op_kind);
        (void)rail_store__bind_text_safe(stmt, 8, meta->origin_crs);
        (void)rail_store__bind_text_safe(stmt, 9, meta->dest_crs);
        sqlite3_bind_int(stmt, 10, (int)meta->channel);
        sqlite3_bind_int(stmt, 11, (int)meta->fare_band);
        sqlite3_bind_int(stmt, 12, (int)meta->railcard_id);
        sqlite3_bind_int(stmt, 13, (int)(meta->is_peak ? 1 : 0));
        sqlite3_bind_int(stmt, 14, (int)meta->currency);
        sqlite3_bind_int64(stmt, 15, gross_fare_minor);
        sqlite3_bind_int64(stmt, 16, lines[i].amount_p);
        sqlite3_bind_int64(stmt, 17, (sqlite3_int64)meta->settled_utc_ms);

        rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    }
err_rb:
    rail_store__stmt_reset(stmt);
    return err;
}

RAIL_DEF rail_err_t rail_store_attributions_save(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring,
    const rail_store_attr_meta_t *meta, const rail_uk_attribution_t *lines,
    size_t count, rail_money_t gross_fare_minor)
{
    uint64_t t0 = rail_cycles_start();
    rail_err_t err;
    if (!store || !store->is_open) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    err = rail_store__tx_begin(store);
    if (err == RAIL_OK) {
        err = rail_store__attributions_locked(store, kek_ring, meta, lines, count, gross_fare_minor);
        if (err == RAIL_OK) err = rail_store__tx_commit(store);
        if (err != RAIL_OK) rail_store__tx_rollback(store);
    }
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_attribution_save_delay_repay(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    const rail_store_attr_meta_t *meta,
    const char *toc_code,
    rail_money_t compensation_minor,
    rail_money_t gross_fare_minor)
{
    uint8_t       line_hmac[16];
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err;
    int           rc;

    if (!store || !store->is_open || !kek_ring || !meta || !toc_code ||
        toc_code[0] == '\0' || compensation_minor <= 0 || gross_fare_minor < 0) {
        return RAIL_ERR_INVALID;
    }
    /* line_idx = 0xFFFFFFFFu keeps Delay Repay adjustments distinct from split lines 0..63 */
    err = rail_store__derive_attr_line_hmac(kek_ring->op_view_key, meta->ledger_tx_id,
                                            0xFFFFFFFFu, toc_code, line_hmac);
    if (err != RAIL_OK) return err;

    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_ATTR_INS,
        "INSERT INTO ticket_attributions(settlement_line_hmac,ledger_tx_id,settlement_batch_id,"
        "corridor_id,entity_code,entity_role,attribution_kind,origin_crs,dest_crs,channel,"
        "fare_band,railcard_id,is_peak,currency,gross_fare_minor,attributed_minor,settled_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }

    (void)rail_store__bind_blob_safe(stmt, 1, line_hmac, 16u);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)meta->ledger_tx_id);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)meta->settlement_batch_id);
    sqlite3_bind_int(stmt, 4, (int)meta->corridor_id);
    (void)rail_store__bind_text_safe(stmt, 5, toc_code);
    sqlite3_bind_int(stmt, 6, 0); /* RAIL_ENTITY_ROLE_TOC */
    sqlite3_bind_int(stmt, 7, (int)RAIL_OP_ATTR_DELAY_REPAY);
    (void)rail_store__bind_text_safe(stmt, 8, meta->origin_crs);
    (void)rail_store__bind_text_safe(stmt, 9, meta->dest_crs);
    sqlite3_bind_int(stmt, 10, (int)meta->channel);
    sqlite3_bind_int(stmt, 11, (int)meta->fare_band);
    sqlite3_bind_int(stmt, 12, (int)meta->railcard_id);
    sqlite3_bind_int(stmt, 13, (int)(meta->is_peak ? 1 : 0));
    sqlite3_bind_int(stmt, 14, (int)meta->currency);
    sqlite3_bind_int64(stmt, 15, gross_fare_minor);
    sqlite3_bind_int64(stmt, 16, -compensation_minor);
    sqlite3_bind_int64(stmt, 17, (sqlite3_int64)meta->settled_utc_ms);

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* ========================================================================= */
/* 5. CONTACTLESS, DELAY REPAY, OUTBOX & HASH-CHAINED AUDIT LOG              */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_store_tap_save(rail_store_t *store, const rail_store_tap_t *tap)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !tap) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_TAP_INS,
        "INSERT INTO contactless_taps(par_hash,station_crs,gate_id,direction,oda_status,"
        "decision,offline_seq,transit_day,tap_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, tap->par_hash, 32u);
    (void)rail_store__bind_text_safe(stmt, 2, tap->station_crs);
    (void)rail_store__bind_text_safe(stmt, 3, tap->gate_id);
    sqlite3_bind_int(stmt, 4, (int)tap->direction);
    sqlite3_bind_int(stmt, 5, (int)tap->oda_status);
    sqlite3_bind_int(stmt, 6, (int)tap->decision);
    sqlite3_bind_int64(stmt, 7, (sqlite3_int64)tap->offline_seq);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)tap->transit_day);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)tap->tap_utc_ms);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_cl_journey_save(
    rail_store_t *store, const rail_store_cl_journey_t *j)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !j) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_CL_JOURNEY_INS,
        "INSERT INTO contactless_journeys(par_hash,transit_day,entry_crs,exit_crs,"
        "entry_utc_ms,exit_utc_ms,raw_fare_minor,capped_fare_minor,status) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, j->par_hash, 32u);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)j->transit_day);
    (void)rail_store__bind_text_safe(stmt, 3, j->entry_crs);
    (void)rail_store__bind_text_safe(stmt, 4, j->exit_crs);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)j->entry_utc_ms);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)j->exit_utc_ms);
    sqlite3_bind_int64(stmt, 7, j->raw_fare_minor);
    sqlite3_bind_int64(stmt, 8, j->capped_fare_minor);
    sqlite3_bind_int(stmt, 9, (int)j->status);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_hotlist_upsert(
    rail_store_t *store,
    const uint8_t par_hash[32],
    uint8_t reason,
    rail_money_t debt_minor,
    bool active,
    uint64_t now_utc_ms,
    uint64_t *out_version)
{
    sqlite3_stmt *stmt = NULL;
    bool          in_tx = false;
    uint64_t      next_ver = 1u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !par_hash || debt_minor < 0) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    stmt = rail_store__cached_stmt(store, RAIL_STMT_HOTLIST_MAX_VER,
        "SELECT COALESCE(MAX(version),0) FROM contactless_hotlist;");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
    if (sqlite3_step(stmt) != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_rb; }
    {
        int64_t mx = sqlite3_column_int64(stmt, 0);
        if (mx < 0 || mx == INT64_MAX) { err = RAIL_ERR_OVERFLOW; goto err_rb; }
        next_ver = (uint64_t)mx + 1u;
    }
    rail_store__stmt_reset(stmt);
    stmt = NULL;

    stmt = rail_store__cached_stmt(store, RAIL_STMT_HOTLIST_UPSERT,
        "INSERT INTO contactless_hotlist(par_hash,version,reason,debt_minor,active,updated_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6) "
        "ON CONFLICT(par_hash) DO UPDATE SET version=excluded.version, reason=excluded.reason,"
        "debt_minor=excluded.debt_minor, active=excluded.active, updated_utc_ms=excluded.updated_utc_ms;");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, par_hash, 32u);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)next_ver);
    sqlite3_bind_int(stmt, 3, (int)reason);
    sqlite3_bind_int64(stmt, 4, debt_minor);
    sqlite3_bind_int(stmt, 5, active ? 1 : 0);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)now_utc_ms);
    rc = sqlite3_step(stmt);
    rail_store__stmt_reset(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    if (out_version) *out_version = next_ver;
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_rb:
    rail_store__stmt_reset(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_hotlist_check(
    rail_store_t *store,
    const uint8_t par_hash[32],
    bool *out_blocked,
    rail_money_t *out_debt_minor)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !par_hash || !out_blocked) return RAIL_ERR_INVALID;
    *out_blocked = false;
    if (out_debt_minor) *out_debt_minor = 0;

    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_HOTLIST_CHECK,
        "SELECT active, debt_minor FROM contactless_hotlist WHERE par_hash=?1;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, par_hash, 32u);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        *out_blocked = (sqlite3_column_int(stmt, 0) != 0);
        if (out_debt_minor) *out_debt_minor = sqlite3_column_int64(stmt, 1);
    } else if (rc != SQLITE_DONE) {
        err = RAIL_ERR_DB;
    }
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_hotlist_delta(
    rail_store_t *store,
    uint64_t since_version,
    rail_store_hotlist_item_t *out_items,
    size_t max_items,
    size_t *out_count,
    uint64_t *out_latest_version)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    uint64_t      latest = since_version;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_count || (max_items > 0u && !out_items)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT par_hash,version,reason,debt_minor,active,updated_utc_ms "
        "FROM contactless_hotlist WHERE version > ?1 ORDER BY version ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)since_version);
    rc = SQLITE_DONE;
    while (n < max_items && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_hotlist_item_t *it = &out_items[n];
        memset(it, 0, sizeof(*it));
        (void)rail_store__copy_col_blob(stmt, 0, it->par_hash, 32u);
        it->version        = (uint64_t)sqlite3_column_int64(stmt, 1);
        it->reason         = (uint8_t)sqlite3_column_int(stmt, 2);
        it->debt_minor     = sqlite3_column_int64(stmt, 3);
        it->active         = (sqlite3_column_int(stmt, 4) != 0);
        it->updated_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 5);
        if (it->version > latest) latest = it->version;
        n++;
    }
    if (n < max_items && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
    if (out_latest_version) *out_latest_version = latest;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_delay_repay_save(
    rail_store_t *store, const rail_store_delay_repay_t *claim)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !claim || claim->compensation_minor < 0) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_DR_INS,
        "INSERT INTO delay_repay_claims(booking_id,subject_id,toc_code,regime,delay_minutes,"
        "compensation_minor,currency,approved,reason_code,created_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)claim->booking_id);
    (void)rail_store__bind_blob_safe(stmt, 2, claim->subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_text_safe(stmt, 3, claim->toc_code);
    sqlite3_bind_int(stmt, 4, (int)claim->regime);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)claim->delay_minutes);
    sqlite3_bind_int64(stmt, 6, claim->compensation_minor);
    sqlite3_bind_int(stmt, 7, (int)claim->currency);
    sqlite3_bind_int(stmt, 8, claim->approved ? 1 : 0);
    (void)rail_store__bind_text_safe(stmt, 9, claim->reason_code);
    sqlite3_bind_int64(stmt, 10, (sqlite3_int64)claim->created_utc_ms);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_delay_repay_list(
    rail_store_t *store,
    const uint8_t *subject_id_or_null,
    rail_store_delay_repay_t *out_claims,
    size_t max_claims,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    const char   *sql;
    int           rc;

    if (!store || !store->is_open || !out_count || (max_claims > 0u && !out_claims)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    sql = subject_id_or_null
              ? "SELECT claim_id,booking_id,subject_id,toc_code,regime,delay_minutes,"
                "compensation_minor,currency,approved,reason_code,created_utc_ms "
                "FROM delay_repay_claims WHERE subject_id=?1 ORDER BY created_utc_ms DESC;"
              : "SELECT claim_id,booking_id,subject_id,toc_code,regime,delay_minutes,"
                "compensation_minor,currency,approved,reason_code,created_utc_ms "
                "FROM delay_repay_claims ORDER BY created_utc_ms DESC;";

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    if (subject_id_or_null) {
        (void)rail_store__bind_blob_safe(stmt, 1, subject_id_or_null, RAIL_COMP_UUID_LEN);
    }
    rc = SQLITE_DONE;
    while (n < max_claims && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_delay_repay_t *c = &out_claims[n];
        memset(c, 0, sizeof(*c));
        c->claim_id   = (uint64_t)sqlite3_column_int64(stmt, 0);
        c->booking_id = (uint64_t)sqlite3_column_int64(stmt, 1);
        (void)rail_store__copy_col_blob(stmt, 2, c->subject_id, RAIL_COMP_UUID_LEN);
        rail_store__copy_col_str(stmt, 3, c->toc_code, sizeof(c->toc_code));
        c->regime             = (rail_rights_regime_t)sqlite3_column_int(stmt, 4);
        c->delay_minutes      = (uint32_t)sqlite3_column_int64(stmt, 5);
        c->compensation_minor = sqlite3_column_int64(stmt, 6);
        c->currency           = (rail_currency_t)sqlite3_column_int(stmt, 7);
        c->approved           = (sqlite3_column_int(stmt, 8) != 0);
        rail_store__copy_col_str(stmt, 9, c->reason_code, sizeof(c->reason_code));
        c->created_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 10);
        n++;
    }
    if (n < max_claims && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

static rail_err_t rail_store__enqueue_locked(
    rail_store_t *store,
    const char *aggregate_type,
    const char *aggregate_id,
    const char *topic,
    const char *partition_key,
    const char *payload_json,
    uint64_t now_utc_ms,
    uint64_t *out_event_id)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !aggregate_type || !aggregate_id || !topic ||
        !partition_key || !payload_json) {
        return RAIL_ERR_INVALID;
    }
    db   = (sqlite3 *)store->db_handle;
    stmt = rail_store__cached_stmt(store, RAIL_STMT_OUTBOX_INS,
        "INSERT INTO outbox_events(aggregate_type,aggregate_id,topic,partition_key,"
        "payload_json,created_utc_ms,published_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,0);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, aggregate_type);
    (void)rail_store__bind_text_safe(stmt, 2, aggregate_id);
    (void)rail_store__bind_text_safe(stmt, 3, topic);
    (void)rail_store__bind_text_safe(stmt, 4, partition_key);
    (void)rail_store__bind_text_safe(stmt, 5, payload_json);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)now_utc_ms);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
    if (err == RAIL_OK && out_event_id) {
        *out_event_id = (uint64_t)sqlite3_last_insert_rowid(db);
    }
done:
    rail_store__stmt_reset(stmt);
    return err;
}

RAIL_DEF rail_err_t rail_store_outbox_enqueue(
    rail_store_t *store, const char *aggregate_type, const char *aggregate_id,
    const char *topic, const char *partition_key, const char *payload_json,
    uint64_t now_utc_ms, uint64_t *out_event_id)
{
    rail_err_t err;
    if (!store || !store->is_open) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    err = rail_store__enqueue_locked(store, aggregate_type, aggregate_id, topic,
                                     partition_key, payload_json, now_utc_ms, out_event_id);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_commit_sale(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring,
    const rail_store_booking_t *booking_or_null, const rail_store_ledger_journal_t *journal,
    const rail_store_attr_meta_t *meta, const rail_uk_attribution_t *lines, size_t count,
    rail_money_t gross_fare_minor, rail_money_t psp_fee,
    uint64_t *out_journal_id, uint64_t *out_event_id)
{
    return rail_store_commit_sale_parts(store, kek_ring, booking_or_null, journal, meta, lines,
        count, gross_fare_minor, psp_fee, out_journal_id, out_event_id, NULL);
}

static rail_err_t rail_store__save_parts_locked(
    rail_store_t *store, const rail_store_booking_t *bk, const rail_eticket_t *parts)
{
    sqlite3_stmt *q = rail_store__cached_stmt(store, RAIL_STMT_SPLIT_INS,
        "INSERT INTO split_tickets(booking_id,leg,utn,origin,dest,toc,fare,sig) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8);");
    if (!q) return RAIL_ERR_DB;
    rail_money_t sum = 0;
    for (uint8_t i = 0u; i < bk->split_count; ++i) {
        const rail_eticket_t *t = &parts[i];
        const char *from = i ? parts[i - 1u].dest_crs : bk->origin_crs;
        if (t->booking_id != bk->booking_id || t->currency != bk->currency ||
            t->fare_tier != bk->fare_tier || t->railcard_id != bk->railcard_id || t->is_return != bk->is_return ||
            t->fare_minor < 0 || t->max_scans != bk->max_scans ||
            memchr(t->utn, 0, sizeof(t->utn)) != t->utn + 11 ||
            t->origin_crs[3] || t->dest_crs[3] || t->toc_code[3] ||
            strncmp(t->origin_crs, from, 4u) != 0 ||
            (!i && (strcmp(t->utn, bk->utn) || !rail_ct_equal(t->hmac_sig, bk->eticket_sig, 32u))) ||
            !rail_add_i64(sum, t->fare_minor, &sum)) return RAIL_ERR_CONFLICT;
        if (sqlite3_bind_int64(q, 1, (sqlite3_int64)bk->booking_id) != SQLITE_OK ||
            sqlite3_bind_int(q, 2, i) != SQLITE_OK ||
            rail_store__bind_text_safe(q, 3, t->utn) != SQLITE_OK ||
            rail_store__bind_text_safe(q, 4, t->origin_crs) != SQLITE_OK ||
            rail_store__bind_text_safe(q, 5, t->dest_crs) != SQLITE_OK ||
            rail_store__bind_text_safe(q, 6, t->toc_code) != SQLITE_OK ||
            sqlite3_bind_int64(q, 7, t->fare_minor) != SQLITE_OK ||
            rail_store__bind_blob_safe(q, 8, t->hmac_sig, 32u) != SQLITE_OK) {
            rail_store__stmt_reset(q);
            return RAIL_ERR_DB;
        }
        int rc = sqlite3_step(q);
        rail_store__stmt_reset(q);
        if (rc != SQLITE_DONE) return rail_store__map_sqlite_err(rc);
    }
    return sum == bk->net_fare_minor && !strncmp(parts[bk->split_count - 1u].dest_crs, bk->dest_crs, 4u)
        ? RAIL_OK : RAIL_ERR_CONFLICT;
}

RAIL_DEF rail_err_t rail_store_commit_sale_parts(
    rail_store_t *store, const rail_comp_kek_ring_t *kek_ring,
    const rail_store_booking_t *booking_or_null, const rail_store_ledger_journal_t *journal,
    const rail_store_attr_meta_t *meta, const rail_uk_attribution_t *lines, size_t count,
    rail_money_t gross_fare_minor, rail_money_t psp_fee,
    uint64_t *out_journal_id, uint64_t *out_event_id, const rail_eticket_t *parts)
{
    uint64_t t0 = rail_cycles_start(), jid = 0u, eid = 0u;
    uint8_t entries_hash[32], entry_hash[32];
    rail_store_attr_meta_t sale;
    rail_money_t total;
    char agg_id[48], payload[256];
    rail_err_t err;

    if (parts ? (!booking_or_null || booking_or_null->split_count < 2u ||
                 booking_or_null->split_count > RAIL_UK_MAX_SPLIT_LEGS)
              : (booking_or_null && booking_or_null->split_count)) return RAIL_ERR_INVALID;
    if (!store || !store->is_open || !kek_ring || !journal || !meta || !lines ||
        !count || count > RAIL_UK_MAX_ATTRIBUTIONS || psp_fee < 0 || psp_fee > gross_fare_minor ||
        meta->currency != journal->currency) return RAIL_ERR_INVALID;
    err = rail_store__prepare_journal(journal, &total, entries_hash);
    if (err != RAIL_OK) return err;
    if (total != gross_fare_minor) return RAIL_ERR_CONFLICT;
    /* The journal is for the amount collected, after any railcard discount. */
    if (booking_or_null && (booking_or_null->booking_id != journal->ref_id ||
        booking_or_null->currency != journal->currency ||
        booking_or_null->net_fare_minor != total)) return RAIL_ERR_CONFLICT;
    sale = *meta;
    rail_mutex_lock(&store->mu);
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto done;
    if (booking_or_null) {
        err = rail_store__booking_save_locked(store, booking_or_null);
        if (err == RAIL_OK && parts) err = rail_store__save_parts_locked(store, booking_or_null, parts);
        if (err != RAIL_OK) goto rollback;
    }
    err = rail_store__post_locked(store, journal, total, entries_hash, entry_hash, &jid);
    if (err != RAIL_OK) goto rollback;
    sale.ledger_tx_id = jid;
    err = rail_store__attributions_locked(store, kek_ring, &sale, lines, count, total);
    if (err != RAIL_OK) goto rollback;

    (void)snprintf(agg_id, sizeof(agg_id), "settle-%llu", (unsigned long long)jid);
    (void)snprintf(payload, sizeof(payload),
                   "{\"journal_id\":%llu,\"booking_id\":%llu,\"gross_minor\":%lld,"
                   "\"psp_fee_minor\":%lld,\"parts\":%u}",
                   (unsigned long long)jid, (unsigned long long)journal->ref_id,
                   (long long)total, (long long)psp_fee, (unsigned)count);
    err = rail_store__enqueue_locked(store, "rsp_settlement", agg_id,
        "rail.rsp.t1_clearing", sale.origin_crs, payload, sale.settled_utc_ms, &eid);
    if (err != RAIL_OK) goto rollback;
    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto rollback;
    memcpy(store->last_ledger_hash, entry_hash, sizeof(entry_hash));
    if (booking_or_null && booking_or_null->status == RAIL_BOOK_CONFIRMED)
        rail_ctr_add(RAIL_CTR_BOOKINGS_COMMITTED, 1u);
    if (out_journal_id) *out_journal_id = jid;
    if (out_event_id) *out_event_id = eid;
    goto done;
rollback:
    rail_store__tx_rollback(store);
done:
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_LEDGER_POST, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_outbox_claim_pending(
    rail_store_t *store,
    rail_store_outbox_event_t *out_events,
    size_t max_events,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_count || (max_events > 0u && !out_events)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT event_id,aggregate_type,aggregate_id,topic,partition_key,payload_json,"
        "created_utc_ms,published_utc_ms,retry_count,next_retry_utc_ms,dlq_utc_ms,dlq_reason "
        "FROM outbox_events WHERE published_utc_ms=0 AND dlq_utc_ms=0 "
        "ORDER BY event_id ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    rc = SQLITE_DONE;
    while (n < max_events && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_outbox_event_t *ev = &out_events[n];
        memset(ev, 0, sizeof(*ev));
        ev->event_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        rail_store__copy_col_str(stmt, 1, ev->aggregate_type, sizeof(ev->aggregate_type));
        rail_store__copy_col_str(stmt, 2, ev->aggregate_id, sizeof(ev->aggregate_id));
        rail_store__copy_col_str(stmt, 3, ev->topic, sizeof(ev->topic));
        rail_store__copy_col_str(stmt, 4, ev->partition_key, sizeof(ev->partition_key));
        rail_store__copy_col_str(stmt, 5, ev->payload_json, sizeof(ev->payload_json));
        ev->created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 6);
        ev->published_utc_ms  = (uint64_t)sqlite3_column_int64(stmt, 7);
        ev->retry_count       = (uint32_t)sqlite3_column_int64(stmt, 8);
        ev->next_retry_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 9);
        ev->dlq_utc_ms        = (uint64_t)sqlite3_column_int64(stmt, 10);
        rail_store__copy_col_str(stmt, 11, ev->dlq_reason, sizeof(ev->dlq_reason));
        n++;
    }
    if (n < max_events && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_outbox_claim_by_topic(
    rail_store_t *store,
    const char *topic,
    rail_store_outbox_event_t *out_events,
    size_t max_events,
    size_t *out_count)
{
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc = SQLITE_DONE;

    if (!store || !store->is_open || !topic || topic[0] == '\0' ||
        !out_count || (max_events > 0u && !out_events)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    if (max_events == 0u) return RAIL_OK;

    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_OUTBOX_CLAIM_TOPIC,
        "SELECT event_id,aggregate_type,aggregate_id,topic,partition_key,payload_json,"
        "created_utc_ms,published_utc_ms,retry_count,next_retry_utc_ms,dlq_utc_ms,dlq_reason "
        "FROM outbox_events WHERE published_utc_ms=0 AND dlq_utc_ms=0 AND topic=?1 "
        "ORDER BY event_id ASC LIMIT ?2;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, topic);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)max_events);

    while (n < max_events && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_outbox_event_t *ev = &out_events[n];
        memset(ev, 0, sizeof(*ev));
        ev->event_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        rail_store__copy_col_str(stmt, 1, ev->aggregate_type, sizeof(ev->aggregate_type));
        rail_store__copy_col_str(stmt, 2, ev->aggregate_id, sizeof(ev->aggregate_id));
        rail_store__copy_col_str(stmt, 3, ev->topic, sizeof(ev->topic));
        rail_store__copy_col_str(stmt, 4, ev->partition_key, sizeof(ev->partition_key));
        rail_store__copy_col_str(stmt, 5, ev->payload_json, sizeof(ev->payload_json));
        ev->created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 6);
        ev->published_utc_ms  = (uint64_t)sqlite3_column_int64(stmt, 7);
        ev->retry_count       = (uint32_t)sqlite3_column_int64(stmt, 8);
        ev->next_retry_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 9);
        ev->dlq_utc_ms        = (uint64_t)sqlite3_column_int64(stmt, 10);
        rail_store__copy_col_str(stmt, 11, ev->dlq_reason, sizeof(ev->dlq_reason));
        n++;
    }
    if (n < max_events && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_outbox_mark_published(
    rail_store_t *store, uint64_t event_id, uint64_t now_utc_ms)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || event_id == 0u) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_OUTBOX_MARK_PUB,
        "UPDATE outbox_events SET published_utc_ms=?1 WHERE event_id=?2;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)(now_utc_ms > 0u ? now_utc_ms : 1u));
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)event_id);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

static rail_err_t rail_store__insert_audit(rail_store_t *store, const rail_comp_audit_entry_t *entry)
{
    sqlite3_stmt *stmt;
    rail_err_t err = RAIL_OK;
    int rc;
    stmt = rail_store__cached_stmt(store, RAIL_STMT_AUDIT_INS,
        "INSERT INTO audit_log(seq,timestamp_ms,event_type,outcome_err,actor_hmac,"
        "target_id,payload_hash,prev_hash,entry_hash,hmac_sig) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)entry->seq);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)entry->timestamp_ms);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)entry->event_type);
    sqlite3_bind_int(stmt, 4, (int)entry->outcome_err);
    (void)rail_store__bind_blob_safe(stmt, 5, entry->actor_hmac, 32u);
    (void)rail_store__bind_blob_safe(stmt, 6, entry->target_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_blob_safe(stmt, 7, entry->payload_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 8, entry->prev_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 9, entry->entry_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 10, entry->hmac_sig, 32u);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        err = rail_store__map_sqlite_err(rc);
        goto done;
    }
done:
    rail_store__stmt_reset(stmt);
    return err;
}

RAIL_DEF rail_err_t rail_store_edit_route(rail_store_t *store, const rail_op_principal_t *actor,
    uint16_t cid, uint16_t skip, uint16_t fleet, uint32_t revision, uint64_t now_ms)
{
    const rail_uk_corridor_t *cor = rail_uk_corridor_get(cid);
    const rail_uk_toc_t *toc = cor ? rail_uk_toc_get(cor->toc_id) : NULL;
    rail_comp_audit_entry_t audit;
    sqlite3_stmt *q = NULL;
    rail_err_t err;
    char who[48], payload[96];
    uint64_t plan;
    if (!store || !store->is_open || !actor || !toc || !fleet || revision >= INT32_MAX ||
        (skip & 1u) || (skip >> (cor->stop_count - 1u))) return RAIL_ERR_INVALID;
    if (!rail_op_can_mutate(actor) || (actor->role != RAIL_OP_ROLE_TOC &&
        actor->role != RAIL_OP_ROLE_CLEARING_ADMIN) ||
        rail_op_authorize_tenant(actor, toc->entity_code) != RAIL_OK) return RAIL_ERR_DENIED;
    plan = ((uint64_t)(revision + 1u) << 32u) | ((uint64_t)fleet << 16u) | skip;
    (void)snprintf(who, sizeof(who), "operator:%llu", (unsigned long long)actor->operator_id);
    (void)snprintf(payload, sizeof(payload), "route:%u plan:%llu", (unsigned)cid, (unsigned long long)plan);
    rail_mutex_lock(&store->mu);
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto done;
    err = RAIL_ERR_DB;
    if (!store->has_audit_key || sqlite3_prepare_v2((sqlite3 *)store->db_handle,
        "INSERT INTO route_plans(corridor,plan) SELECT ?1,?2 WHERE ?3=0 OR EXISTS "
        "(SELECT 1 FROM route_plans WHERE corridor=?1) "
        "ON CONFLICT(corridor) DO UPDATE SET plan=excluded.plan WHERE (route_plans.plan >> 32)=?3;",
        -1, &q, NULL) != SQLITE_OK) goto rollback;
    sqlite3_bind_int(q, 1, (int)cid);
    sqlite3_bind_int64(q, 2, (sqlite3_int64)plan);
    sqlite3_bind_int64(q, 3, (sqlite3_int64)revision);
    if (sqlite3_step(q) != SQLITE_DONE) goto rollback;
    if (sqlite3_changes((sqlite3 *)store->db_handle) != 1) { err = RAIL_ERR_CONFLICT; goto rollback; }
    err = rail_comp_audit_build(store->audit_hmac_key, store->last_audit_hash,
        store->next_audit_seq, now_ms, RAIL_AUDIT_ROUTE_EDIT, RAIL_OK, who, strlen(who),
        NULL, payload, strlen(payload), &audit);
    if (err == RAIL_OK) err = rail_store__insert_audit(store, &audit);
    if (err == RAIL_OK) err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto rollback;
    memcpy(store->last_audit_hash, audit.entry_hash, 32u);
    store->next_audit_seq = audit.seq + 1u;
    atomic_store_explicit(&store->routes[cid], plan, memory_order_release);
    goto done;
rollback:
    rail_store__tx_rollback(store);
done:
    sqlite3_finalize(q);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_audit_append(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    rail_comp_audit_event_t event_type,
    rail_err_t outcome_err,
    const char *actor_id,
    size_t actor_len,
    const uint8_t target_id[RAIL_COMP_UUID_LEN],
    const void *payload,
    size_t payload_len,
    uint64_t now_utc_ms,
    rail_comp_audit_entry_t *out_entry)
{
    rail_comp_audit_entry_t entry;
    rail_err_t              err;

    if (!store || !store->is_open || !kek_ring) return RAIL_ERR_INVALID;

    rail_mutex_lock(&store->mu);
    memcpy(store->audit_hmac_key, kek_ring->audit_hmac_key, RAIL_COMP_KEY_LEN);
    store->has_audit_key = true;
    err = rail_comp_audit_build(kek_ring->audit_hmac_key, store->last_audit_hash,
                                store->next_audit_seq, now_utc_ms, event_type, outcome_err,
                                actor_id, actor_len, target_id, payload, payload_len, &entry);
    if (err != RAIL_OK) {
        rail_mutex_unlock(&store->mu);
        return err;
    }

    err = rail_store__insert_audit(store, &entry);
    if (err != RAIL_OK) {
        rail_mutex_unlock(&store->mu);
        return err;
    }
    memcpy(store->last_audit_hash, entry.entry_hash, 32u);
    store->next_audit_seq = entry.seq + 1u;
    if (out_entry) *out_entry = entry;
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_audit_verify_all(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    uint64_t *out_verified_count,
    uint64_t *out_failed_seq)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    uint8_t       expected_prev[32];
    uint64_t      verified = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !kek_ring) return RAIL_ERR_INVALID;
    memset(expected_prev, 0, sizeof(expected_prev));
    if (out_verified_count) *out_verified_count = 0u;
    if (out_failed_seq) *out_failed_seq = 0u;

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT seq,timestamp_ms,event_type,outcome_err,actor_hmac,target_id,"
        "payload_hash,prev_hash,entry_hash,hmac_sig FROM audit_log ORDER BY seq ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_comp_audit_entry_t e;
        size_t                  fail_idx = 0u;
        memset(&e, 0, sizeof(e));
        e.seq          = (uint64_t)sqlite3_column_int64(stmt, 0);
        e.timestamp_ms = (uint64_t)sqlite3_column_int64(stmt, 1);
        e.event_type   = (uint32_t)sqlite3_column_int64(stmt, 2);
        e.outcome_err  = (int32_t)sqlite3_column_int(stmt, 3);
        /* Enforce strict monotonic contiguity (seq == 1, 2, 3, ...; zero gaps/deletions) */
        if (e.seq != verified + 1u) {
            if (out_failed_seq) *out_failed_seq = e.seq;
            err = RAIL_ERR_TAMPERED;
            goto done;
        }
        if (!rail_store__copy_col_blob(stmt, 4, e.actor_hmac, 32u) ||
            !rail_store__copy_col_blob(stmt, 5, e.target_id, RAIL_COMP_UUID_LEN) ||
            !rail_store__copy_col_blob(stmt, 6, e.payload_hash, 32u) ||
            !rail_store__copy_col_blob(stmt, 7, e.prev_hash, 32u) ||
            !rail_store__copy_col_blob(stmt, 8, e.entry_hash, 32u) ||
            !rail_store__copy_col_blob(stmt, 9, e.hmac_sig, 32u)) {
            if (out_failed_seq) *out_failed_seq = e.seq;
            err = RAIL_ERR_TAMPERED;
            goto done;
        }
        err = rail_comp_audit_verify_chain(kek_ring->audit_hmac_key, &e, 1u,
                                           expected_prev, &fail_idx);
        if (err != RAIL_OK) {
            if (out_failed_seq) *out_failed_seq = e.seq;
            goto done;
        }
        memcpy(expected_prev, e.entry_hash, 32u);
        verified++;
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    if (out_verified_count) *out_verified_count = verified;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* ========================================================================= */
/* 6. ZERO-PII OPERATOR & RAILWAY OWNER PORTAL STORAGE & QUERIES             */
/* ========================================================================= */

static const uint8_t *rail_store__active_kek(const rail_comp_kek_ring_t *ring)
{
    if (!ring) return NULL;
    for (uint32_t i = 0u; i < ring->count && i < RAIL_COMP_KEK_RING_MAX; ++i) {
        if (ring->entries[i].active && ring->entries[i].kek_version == ring->active_version) {
            return ring->entries[i].kek;
        }
    }
    return NULL;
}

RAIL_DEF rail_err_t rail_store_op_upsert_account(
    rail_store_t *store, const rail_op_account_t *acct)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !acct || acct->username[0] == '\0' ||
        acct->entity_code[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO operator_accounts(operator_id,username,entity_code,role,mfa_enabled,"
        "pbkdf2_iters,failed_attempts,locked_until_utc_ms,last_totp_step,pw_salt,pw_hash,"
        "totp_iv,totp_secret_ct,totp_tag,totp_secret_len,"
        "has_hw_key,hw_key_ct,hw_key_nonce,hw_key_tag,hw_key_kek_version) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20) "
        "ON CONFLICT(operator_id) DO UPDATE SET "
        "entity_code=excluded.entity_code, role=excluded.role, mfa_enabled=excluded.mfa_enabled, "
        "pbkdf2_iters=excluded.pbkdf2_iters, pw_salt=excluded.pw_salt, pw_hash=excluded.pw_hash, "
        "totp_iv=excluded.totp_iv, totp_secret_ct=excluded.totp_secret_ct, "
        "totp_tag=excluded.totp_tag, totp_secret_len=excluded.totp_secret_len, "
        "has_hw_key=excluded.has_hw_key, hw_key_ct=excluded.hw_key_ct, "
        "hw_key_nonce=excluded.hw_key_nonce, hw_key_tag=excluded.hw_key_tag, "
        "hw_key_kek_version=excluded.hw_key_kek_version;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)acct->operator_id);
    (void)rail_store__bind_text_safe(stmt, 2, acct->username);
    (void)rail_store__bind_text_safe(stmt, 3, acct->entity_code);
    sqlite3_bind_int(stmt, 4, (int)acct->role);
    sqlite3_bind_int(stmt, 5, acct->mfa_enabled ? 1 : 0);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)acct->pbkdf2_iters);
    sqlite3_bind_int64(stmt, 7, (sqlite3_int64)acct->failed_attempts);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)acct->locked_until_utc_ms);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)acct->last_totp_step);
    (void)rail_store__bind_blob_safe(stmt, 10, acct->pw_salt, 16u);
    (void)rail_store__bind_blob_safe(stmt, 11, acct->pw_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 12, acct->totp_iv, RAIL_COMP_IV_LEN);
    (void)rail_store__bind_blob_safe(stmt, 13, acct->totp_secret_ct, 32u);
    (void)rail_store__bind_blob_safe(stmt, 14, acct->totp_tag, RAIL_COMP_TAG_LEN);
    sqlite3_bind_int(stmt, 15, (int)acct->totp_secret_len);
    sqlite3_bind_int(stmt, 16, acct->has_hw_key ? 1 : 0);
    if (acct->has_hw_key) {
        (void)rail_store__bind_blob_safe(stmt, 17, acct->hw_key_ct, 32u);
        (void)rail_store__bind_blob_safe(stmt, 18, acct->hw_key_nonce, 12u);
        (void)rail_store__bind_blob_safe(stmt, 19, acct->hw_key_tag, 16u);
        sqlite3_bind_int64(stmt, 20, (sqlite3_int64)acct->hw_key_kek_version);
    } else {
        sqlite3_bind_null(stmt, 17);
        sqlite3_bind_null(stmt, 18);
        sqlite3_bind_null(stmt, 19);
        sqlite3_bind_int64(stmt, 20, 0);
    }

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* Non-destructive operator seed helper: INSERT OR IGNORE never overwrites existing credentials */
static rail_err_t rail_store__op_insert_ignore_account(
    rail_store_t *store, const rail_op_account_t *acct)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !acct || acct->username[0] == '\0' ||
        acct->entity_code[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT OR IGNORE INTO operator_accounts(operator_id,username,entity_code,role,mfa_enabled,"
        "pbkdf2_iters,failed_attempts,locked_until_utc_ms,last_totp_step,pw_salt,pw_hash,"
        "totp_iv,totp_secret_ct,totp_tag,totp_secret_len,"
        "has_hw_key,hw_key_ct,hw_key_nonce,hw_key_tag,hw_key_kek_version) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)acct->operator_id);
    (void)rail_store__bind_text_safe(stmt, 2, acct->username);
    (void)rail_store__bind_text_safe(stmt, 3, acct->entity_code);
    sqlite3_bind_int(stmt, 4, (int)acct->role);
    sqlite3_bind_int(stmt, 5, acct->mfa_enabled ? 1 : 0);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)acct->pbkdf2_iters);
    sqlite3_bind_int64(stmt, 7, (sqlite3_int64)acct->failed_attempts);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)acct->locked_until_utc_ms);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)acct->last_totp_step);
    (void)rail_store__bind_blob_safe(stmt, 10, acct->pw_salt, 16u);
    (void)rail_store__bind_blob_safe(stmt, 11, acct->pw_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 12, acct->totp_iv, RAIL_COMP_IV_LEN);
    (void)rail_store__bind_blob_safe(stmt, 13, acct->totp_secret_ct, 32u);
    (void)rail_store__bind_blob_safe(stmt, 14, acct->totp_tag, RAIL_COMP_TAG_LEN);
    sqlite3_bind_int(stmt, 15, (int)acct->totp_secret_len);
    sqlite3_bind_int(stmt, 16, acct->has_hw_key ? 1 : 0);
    if (acct->has_hw_key) {
        (void)rail_store__bind_blob_safe(stmt, 17, acct->hw_key_ct, 32u);
        (void)rail_store__bind_blob_safe(stmt, 18, acct->hw_key_nonce, 12u);
        (void)rail_store__bind_blob_safe(stmt, 19, acct->hw_key_tag, 16u);
        sqlite3_bind_int64(stmt, 20, (sqlite3_int64)acct->hw_key_kek_version);
    } else {
        sqlite3_bind_null(stmt, 17);
        sqlite3_bind_null(stmt, 18);
        sqlite3_bind_null(stmt, 19);
        sqlite3_bind_int64(stmt, 20, 0);
    }

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_op_seed_defaults(
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    uint32_t pbkdf2_iters,
    rail_store_op_seed_info_t *out_seeds,
    size_t max_seeds,
    size_t *out_count)
{
    static const struct {
        uint64_t       id;
        const char    *user;
        const char    *entity;
        rail_op_role_t role;
        const char    *demo_pw;
    } k_defaults[8] = {
        { 101u, "lner_ops",         "GR",  RAIL_OP_ROLE_TOC,            "RailOps!2026#LNER" },
        { 102u, "gwr_ops",          "GW",  RAIL_OP_ROLE_TOC,            "RailOps!2026#GWR!" },
        { 103u, "avanti_ops",       "VT",  RAIL_OP_ROLE_TOC,            "RailOps!2026#AVNT" },
        { 104u, "xc_ops",           "XC",  RAIL_OP_ROLE_TOC,            "RailOps!2026#XC!!" },
        { 105u, "nr_infra",         "NR",  RAIL_OP_ROLE_RAILWAY_OWNER,  "RailOps!2026#NR!!" },
        { 106u, "hs1_infra",        "H1",  RAIL_OP_ROLE_RAILWAY_OWNER,  "RailOps!2026#HS1!" },
        { 107u, "rsp_admin",        "RSP", RAIL_OP_ROLE_CLEARING_ADMIN, "RailOps!2026#RSP!" },
        { 108u, "select_committee", "GOV", RAIL_OP_ROLE_GOV_OVERSIGHT,  "GovSelect#2026!"   }
    };
    const uint8_t *kek = rail_store__active_kek(kek_ring);
    size_t         seeded = 0u;
    rail_err_t     err = RAIL_OK;

    if (!store || !store->is_open || !kek) return RAIL_ERR_INVALID;
    if (out_count) *out_count = 0u;

    for (size_t i = 0u; i < 8u; ++i) {
        rail_op_account_t acct;
        char              pw_buf[32];
        uint8_t           totp_seed[20];
        uint8_t           hw_key[RAIL_COMP_KEY_LEN];
        uint8_t           hkdf_info[24];
        bool              has_hw = false;
        size_t            pw_len;

        memset(hw_key, 0, sizeof(hw_key));

        /* Derive deterministic per-entity demo TOTP seed from KEK so tests/UI match */
        memcpy(hkdf_info, "RAIL_DEMO_TOTP_", 15u);
        rail_store__copy_str((char *)(hkdf_info + 15u), sizeof(hkdf_info) - 15u, k_defaults[i].entity);
        err = rail_hkdf_sha256(NULL, 0u, kek, RAIL_COMP_KEY_LEN,
                               hkdf_info, 15u + strlen(k_defaults[i].entity),
                               totp_seed, sizeof(totp_seed));
        if (err != RAIL_OK) return err;

        rail_store__copy_str(pw_buf, sizeof(pw_buf), k_defaults[i].demo_pw);
        pw_len = strlen(pw_buf);
        err = rail_op_account_provision(&acct, kek, k_defaults[i].id,
                                        k_defaults[i].user, k_defaults[i].entity,
                                        k_defaults[i].role, pw_buf, pw_len,
                                        pbkdf2_iters, totp_seed, sizeof(totp_seed));
        rail_secure_zero(pw_buf, sizeof(pw_buf));
        if (err != RAIL_OK) {
            rail_secure_zero(totp_seed, sizeof(totp_seed));
            return err;
        }

        /* Factor-3 hardware key enrollment for 3FA Parliamentary/Gov Oversight */
        if (k_defaults[i].role == RAIL_OP_ROLE_GOV_OVERSIGHT) {
            err = rail_hkdf_sha256(NULL, 0u, kek, RAIL_COMP_KEY_LEN,
                                   (const uint8_t *)"RAIL_DEMO_HWKEY_GOV", 19u,
                                   hw_key, sizeof(hw_key));
            if (err == RAIL_OK) {
                err = rail_op_account_set_hw_key(kek_ring, &acct, hw_key);
            }
            if (err != RAIL_OK) {
                rail_secure_zero(totp_seed, sizeof(totp_seed));
                rail_secure_zero(hw_key, sizeof(hw_key));
                return err;
            }
            has_hw = true;
        }

        /* Non-destructive INSERT OR IGNORE: never overwrite existing operator creds on restart */
        err = rail_store__op_insert_ignore_account(store, &acct);
        if (err != RAIL_OK) {
            rail_secure_zero(totp_seed, sizeof(totp_seed));
            rail_secure_zero(hw_key, sizeof(hw_key));
            return err;
        }

        if (out_seeds && seeded < max_seeds) {
            memset(&out_seeds[seeded], 0, sizeof(out_seeds[seeded]));
            rail_store__copy_str(out_seeds[seeded].username, sizeof(out_seeds[seeded].username),
                                 k_defaults[i].user);
            rail_store__copy_str(out_seeds[seeded].entity_code, sizeof(out_seeds[seeded].entity_code),
                                 k_defaults[i].entity);
            memcpy(out_seeds[seeded].totp_secret, totp_seed, sizeof(totp_seed));
            out_seeds[seeded].has_hw_key = has_hw;
            if (has_hw) memcpy(out_seeds[seeded].demo_hw_key, hw_key, sizeof(hw_key));
        }
        rail_secure_zero(totp_seed, sizeof(totp_seed));
        rail_secure_zero(hw_key, sizeof(hw_key));
        seeded++;
    }

    if (out_count) *out_count = seeded;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_op_find_account(
    rail_store_t *store, const char *username, rail_op_account_t *out_acct)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !username || username[0] == '\0' || !out_acct) {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT operator_id,username,entity_code,role,mfa_enabled,pbkdf2_iters,failed_attempts,"
        "locked_until_utc_ms,last_totp_step,pw_salt,pw_hash,totp_iv,totp_secret_ct,totp_tag,"
        "totp_secret_len,has_hw_key,hw_key_ct,hw_key_nonce,hw_key_tag,hw_key_kek_version "
        "FROM operator_accounts WHERE username=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, username);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto done; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto done; }

    memset(out_acct, 0, sizeof(*out_acct));
    out_acct->operator_id = (uint64_t)sqlite3_column_int64(stmt, 0);
    rail_store__copy_col_str(stmt, 1, out_acct->username, sizeof(out_acct->username));
    rail_store__copy_col_str(stmt, 2, out_acct->entity_code, sizeof(out_acct->entity_code));
    out_acct->role                = (rail_op_role_t)sqlite3_column_int(stmt, 3);
    out_acct->mfa_enabled         = (sqlite3_column_int(stmt, 4) != 0);
    out_acct->pbkdf2_iters        = (uint32_t)sqlite3_column_int64(stmt, 5);
    out_acct->failed_attempts     = (uint32_t)sqlite3_column_int64(stmt, 6);
    out_acct->locked_until_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 7);
    out_acct->last_totp_step      = (uint64_t)sqlite3_column_int64(stmt, 8);
    (void)rail_store__copy_col_blob(stmt, 9, out_acct->pw_salt, 16u);
    (void)rail_store__copy_col_blob(stmt, 10, out_acct->pw_hash, 32u);
    (void)rail_store__copy_col_blob(stmt, 11, out_acct->totp_iv, RAIL_COMP_IV_LEN);
    (void)rail_store__copy_col_blob(stmt, 12, out_acct->totp_secret_ct, 32u);
    (void)rail_store__copy_col_blob(stmt, 13, out_acct->totp_tag, RAIL_COMP_TAG_LEN);
    out_acct->totp_secret_len     = (uint8_t)sqlite3_column_int(stmt, 14);
    out_acct->has_hw_key          = (sqlite3_column_int(stmt, 15) != 0);
    if (out_acct->has_hw_key) {
        (void)rail_store__copy_col_blob(stmt, 16, out_acct->hw_key_ct, 32u);
        (void)rail_store__copy_col_blob(stmt, 17, out_acct->hw_key_nonce, 12u);
        (void)rail_store__copy_col_blob(stmt, 18, out_acct->hw_key_tag, 16u);
        out_acct->hw_key_kek_version = (uint32_t)sqlite3_column_int64(stmt, 19);
    }
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_op_update_auth_state(
    rail_store_t *store,
    uint64_t operator_id,
    uint32_t failed_attempts,
    uint64_t locked_until_utc_ms,
    uint64_t last_totp_step)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || operator_id == 0u) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    /* Password verification runs outside the database lock. Only one request
     * may consume a step. A delayed failure cannot roll the watermark back. */
    rc = sqlite3_prepare_v2(db,
        "UPDATE operator_accounts SET failed_attempts=?1, locked_until_utc_ms=?2, "
        "last_totp_step=?3 WHERE operator_id=?4 AND "
        "((?1=0 AND last_totp_step<?3 AND locked_until_utc_ms<=?5) OR "
        "(?1>0 AND last_totp_step=?3 AND failed_attempts<=?1 AND locked_until_utc_ms<=?2));",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)failed_attempts);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)locked_until_utc_ms);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)last_totp_step);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)operator_id);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)rail_unix_ms_now());
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);
    else if (sqlite3_changes(db) == 0) err = RAIL_ERR_CONFLICT;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* Resolve strict tenant filter strictly from authenticated cookie principal */
static rail_err_t rail_store__op_resolve_scope(
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    char out_scope[4],
    bool *out_unscoped_admin)
{
    if (!principal || !principal->mfa_verified || principal->entity_code[0] == '\0') return RAIL_ERR_AUTH;
    *out_unscoped_admin = false;
    out_scope[0]        = '\0';

    if (principal->role == RAIL_OP_ROLE_CLEARING_ADMIN ||
        (principal->role == RAIL_OP_ROLE_GOV_OVERSIGHT && principal->mfa_verified)) {
        if (!req_entity_or_null || req_entity_or_null[0] == '\0' ||
            strcmp(req_entity_or_null, "ALL") == 0 ||
            strcmp(req_entity_or_null, "RSP") == 0 ||
            strcmp(req_entity_or_null, "GOV") == 0) {
            *out_unscoped_admin = true;
            rail_store__copy_str(out_scope, 4u, "ALL");
            return RAIL_OK;
        }
        rail_store__copy_str(out_scope, 4u, req_entity_or_null);
        return RAIL_OK;
    }

    /* Non-admin (TOC / RAILWAY_OWNER): enforce strict tenant match via rail_op_authorize_tenant */
    {
        const char *target = (req_entity_or_null && req_entity_or_null[0] != '\0')
                                 ? req_entity_or_null
                                 : principal->entity_code;
        rail_err_t  err = rail_op_authorize_tenant(principal, target);
        if (err != RAIL_OK) return err;
        rail_store__copy_str(out_scope, 4u, principal->entity_code);
        return RAIL_OK;
    }
}

RAIL_DEF rail_err_t rail_store_op_query_summary(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    rail_store_op_summary_t *out_sum)
{
    uint64_t      t0;
    char          scope[4];
    bool          unscoped = false;
    bool          in_tx = false;
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err;
    int64_t       raw_pax = 0, raw_bk = 0, raw_cl = 0, raw_pk = 0, raw_off = 0;
    int64_t       raw_rc[RAIL_RC_ENUM_COUNT];
    int           rc;

    if (!store || !store->is_open || !principal || !out_sum) return RAIL_ERR_INVALID;
    t0  = rail_cycles_start();
    err = rail_store__op_resolve_scope(principal, req_entity_or_null, scope, &unscoped);
    if (err != RAIL_OK) return err;

    memset(out_sum, 0, sizeof(*out_sum));
    memset(raw_rc, 0, sizeof(raw_rc));
    rail_store__copy_str(out_sum->entity_code, sizeof(out_sum->entity_code), scope);
    out_sum->role = principal->role;

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    /* Single consistent WAL read snapshot across all 3 summary SELECTs */
    err = rail_store__tx_begin_deferred(store);
    if (err != RAIL_OK) goto done;
    in_tx = true;

    /* 1. Multi-currency financial breakdown by (currency, attribution_kind) -- NEVER mix GBP + EUR */
    rc = sqlite3_prepare_v2(db,
        unscoped
            ? "SELECT currency, attribution_kind, COALESCE(SUM(attributed_minor),0) "
              "FROM ticket_attributions GROUP BY currency, attribution_kind;"
            : "SELECT currency, attribution_kind, COALESCE(SUM(attributed_minor),0) "
              "FROM ticket_attributions WHERE entity_code=?1 GROUP BY currency, attribution_kind;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    if (!unscoped) (void)rail_store__bind_text_safe(stmt, 1, scope);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_currency_t     ccy = (rail_currency_t)sqlite3_column_int(stmt, 0);
        rail_op_attr_kind_t k   = (rail_op_attr_kind_t)sqlite3_column_int(stmt, 1);
        rail_money_t        amt = sqlite3_column_int64(stmt, 2);
        rail_money_t       *gross_dst = NULL;
        rail_money_t       *bucket    = NULL;

        if (ccy == RAIL_CCY_GBP) {
            gross_dst = &out_sum->gross_attributed_minor;
            switch (k) {
                case RAIL_OP_ATTR_CARRIER_ORCATS:
                case RAIL_OP_ATTR_CARRIER_DEDICATED:
                case RAIL_OP_ATTR_MALTESE_CROSS_TFL:
                    bucket = &out_sum->carrier_net_minor; break;
                case RAIL_OP_ATTR_INFRA_NR_VUC:
                    bucket = &out_sum->infra_vuc_minor; break;
                case RAIL_OP_ATTR_INFRA_NR_ICC:
                    bucket = &out_sum->infra_icc_minor; break;
                case RAIL_OP_ATTR_INFRA_HS1:
                case RAIL_OP_ATTR_INFRA_HEATHROW:
                case RAIL_OP_ATTR_INFRA_EUROTUNNEL:
                    bucket = &out_sum->infra_other_minor; break;
                case RAIL_OP_ATTR_STATION_SFO:
                    bucket = &out_sum->sfo_fees_minor; break;
                case RAIL_OP_ATTR_DELAY_REPAY:
                    bucket = &out_sum->delay_repay_adj_minor; break;
                default:
                    break;
            }
        } else if (ccy == RAIL_CCY_EUR) {
            out_sum->has_eur_totals = true;
            gross_dst = &out_sum->eur_gross_attributed_minor;
            switch (k) {
                case RAIL_OP_ATTR_CARRIER_ORCATS:
                case RAIL_OP_ATTR_CARRIER_DEDICATED:
                case RAIL_OP_ATTR_MALTESE_CROSS_TFL:
                    bucket = &out_sum->eur_carrier_net_minor; break;
                case RAIL_OP_ATTR_INFRA_NR_VUC:
                    bucket = &out_sum->eur_infra_vuc_minor; break;
                case RAIL_OP_ATTR_INFRA_NR_ICC:
                    bucket = &out_sum->eur_infra_icc_minor; break;
                case RAIL_OP_ATTR_INFRA_HS1:
                case RAIL_OP_ATTR_INFRA_HEATHROW:
                case RAIL_OP_ATTR_INFRA_EUROTUNNEL:
                    bucket = &out_sum->eur_infra_other_minor; break;
                case RAIL_OP_ATTR_STATION_SFO:
                    bucket = &out_sum->eur_sfo_fees_minor; break;
                case RAIL_OP_ATTR_DELAY_REPAY:
                    bucket = &out_sum->eur_delay_repay_adj_minor; break;
                default:
                    break;
            }
        } else {
            err = RAIL_ERR_TAMPERED;
            goto done;
        }

        if (!rail_add_i64(*gross_dst, amt, gross_dst)) {
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }
        if (bucket && !rail_add_i64(*bucket, amt, bucket)) {
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 2. Anonymized passenger counts (COUNT DISTINCT ledger_tx_id) */
    rc = sqlite3_prepare_v2(db,
        unscoped
            ? "SELECT COUNT(DISTINCT ledger_tx_id),"
              "COUNT(DISTINCT CASE WHEN channel=1 THEN ledger_tx_id END),"
              "COUNT(DISTINCT CASE WHEN channel=2 THEN ledger_tx_id END),"
              "COUNT(DISTINCT CASE WHEN is_peak=1 THEN ledger_tx_id END),"
              "COUNT(DISTINCT CASE WHEN is_peak=0 THEN ledger_tx_id END) "
              "FROM ticket_attributions WHERE attribution_kind != 12;"
            : "SELECT COUNT(DISTINCT ledger_tx_id),"
              "COUNT(DISTINCT CASE WHEN channel=1 THEN ledger_tx_id END),"
              "COUNT(DISTINCT CASE WHEN channel=2 THEN ledger_tx_id END),"
              "COUNT(DISTINCT CASE WHEN is_peak=1 THEN ledger_tx_id END),"
              "COUNT(DISTINCT CASE WHEN is_peak=0 THEN ledger_tx_id END) "
              "FROM ticket_attributions WHERE entity_code=?1 AND attribution_kind != 12;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    if (!unscoped) (void)rail_store__bind_text_safe(stmt, 1, scope);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        raw_pax = sqlite3_column_int64(stmt, 0);
        raw_bk  = sqlite3_column_int64(stmt, 1);
        raw_cl  = sqlite3_column_int64(stmt, 2);
        raw_pk  = sqlite3_column_int64(stmt, 3);
        raw_off = sqlite3_column_int64(stmt, 4);
    } else if (rc != SQLITE_DONE) {
        err = RAIL_ERR_DB;
        goto done;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 3. Anonymized Railcard category distribution */
    rc = sqlite3_prepare_v2(db,
        unscoped
            ? "SELECT railcard_id, COUNT(DISTINCT ledger_tx_id) "
              "FROM ticket_attributions WHERE attribution_kind != 12 GROUP BY railcard_id;"
            : "SELECT railcard_id, COUNT(DISTINCT ledger_tx_id) "
              "FROM ticket_attributions WHERE entity_code=?1 AND attribution_kind != 12 "
              "GROUP BY railcard_id;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    if (!unscoped) (void)rail_store__bind_text_safe(stmt, 1, scope);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        int rcid = sqlite3_column_int(stmt, 0);
        if (rcid >= 0 && rcid < (int)RAIL_RC_ENUM_COUNT) {
            raw_rc[rcid] = sqlite3_column_int64(stmt, 1);
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* Apply GDPR k-anonymity small-cell suppression (k>=10 general, k>=25 Art. 9 Disabled!) */
    out_sum->passenger_count   = rail_op_suppress_small_cells(raw_pax, false);
    out_sum->booked_count      = rail_op_suppress_small_cells(raw_bk,  false);
    out_sum->contactless_count = rail_op_suppress_small_cells(raw_cl,  false);
    out_sum->peak_count        = rail_op_suppress_small_cells(raw_pk,  false);
    out_sum->offpeak_count     = rail_op_suppress_small_cells(raw_off, false);
    (void)rail_op_suppress_small_cells_batch(raw_rc, out_sum->railcard_counts,
                                             RAIL_RC_ENUM_COUNT, false);
    /* Stronger Art. 9 suppression (k>=25) specifically for Disabled Persons Railcard */
    out_sum->railcard_counts[RAIL_RC_DISABLED] =
        rail_op_suppress_small_cells(raw_rc[RAIL_RC_DISABLED], true);

done:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) {
        if (err == RAIL_OK) err = rail_store__tx_commit(store);
        if (err != RAIL_OK) rail_store__tx_rollback(store);
    }
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_op_query_txns(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    rail_operator_txn_view_t *out_rows,
    size_t max_rows,
    size_t *out_count)
{
    uint64_t      t0;
    char          scope[4];
    bool          unscoped = false;
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err;
    int           rc;

    if (!store || !store->is_open || !principal || !out_count || (max_rows > 0u && !out_rows)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    t0  = rail_cycles_start();
    err = rail_store__op_resolve_scope(principal, req_entity_or_null, scope, &unscoped);
    if (err != RAIL_OK) return err;

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    /* EXPLICIT ZERO-PII PROJECTION ONLY into rail_operator_txn_view_t */
    rc = sqlite3_prepare_v2(db,
        unscoped
            ? "SELECT settlement_line_hmac,settled_utc_ms,settlement_batch_id,corridor_id,"
              "entity_code,origin_crs,dest_crs,attribution_kind,channel,fare_band,currency,"
              "gross_fare_minor,attributed_minor FROM ticket_attributions "
              "ORDER BY settled_utc_ms DESC, attribution_id DESC LIMIT ?1;"
            : "SELECT settlement_line_hmac,settled_utc_ms,settlement_batch_id,corridor_id,"
              "entity_code,origin_crs,dest_crs,attribution_kind,channel,fare_band,currency,"
              "gross_fare_minor,attributed_minor FROM ticket_attributions "
              "WHERE entity_code=?1 ORDER BY settled_utc_ms DESC, attribution_id DESC LIMIT ?2;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    if (unscoped) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)max_rows);
    } else {
        (void)rail_store__bind_text_safe(stmt, 1, scope);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)max_rows);
    }

    rc = SQLITE_DONE;
    while (n < max_rows && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_operator_txn_view_t *v = &out_rows[n];
        memset(v, 0, sizeof(*v));
        (void)rail_store__copy_col_blob(stmt, 0, v->settlement_line_hmac, 16u);
        v->settled_utc_ms      = (uint64_t)sqlite3_column_int64(stmt, 1);
        v->settlement_batch_id = (uint32_t)sqlite3_column_int64(stmt, 2);
        v->corridor_id         = (uint16_t)sqlite3_column_int(stmt, 3);
        rail_store__copy_col_str(stmt, 4, v->entity_code, sizeof(v->entity_code));
        rail_store__copy_col_str(stmt, 5, v->origin_crs, sizeof(v->origin_crs));
        rail_store__copy_col_str(stmt, 6, v->dest_crs, sizeof(v->dest_crs));
        v->attribution_kind = (rail_op_attr_kind_t)sqlite3_column_int(stmt, 7);
        v->channel          = (uint8_t)sqlite3_column_int(stmt, 8);
        v->fare_band        = (uint8_t)sqlite3_column_int(stmt, 9);
        v->currency         = (rail_currency_t)sqlite3_column_int(stmt, 10);
        v->gross_fare_minor = sqlite3_column_int64(stmt, 11);
        v->attributed_minor = sqlite3_column_int64(stmt, 12);
        n++;
    }
    if (n < max_rows && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_op_query_corridor_metrics(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *req_entity_or_null,
    rail_store_op_corridor_metric_t *out_metrics,
    size_t max_rows,
    size_t *out_count)
{
    uint64_t      t0;
    char          scope[4];
    bool          unscoped = false;
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err;
    int           rc;

    if (!store || !store->is_open || !principal || !out_count || (max_rows > 0u && !out_metrics)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    t0  = rail_cycles_start();
    err = rail_store__op_resolve_scope(principal, req_entity_or_null, scope, &unscoped);
    if (err != RAIL_OK) return err;

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    /* The full fare repeats on every settlement line. Collapse each transaction
     * before summing gross fares, keeping the tenant filter inside that group. */
#define RAIL_STORE__CORR_SUMMARY(filter) \
    "SELECT corridor_id,currency,SUM(attributed),SUM(gross),COUNT(*),SUM(peak),SUM(tap) FROM (" \
    "SELECT corridor_id,currency,SUM(attributed_minor) attributed,MAX(gross_fare_minor) gross," \
    "MAX(is_peak=1) peak,MAX(channel=2) tap FROM ticket_attributions " \
    "WHERE attribution_kind!=12 " filter "GROUP BY corridor_id,currency,ledger_tx_id) " \
    "GROUP BY corridor_id,currency ORDER BY SUM(attributed) DESC LIMIT ?;"
    rc = sqlite3_prepare_v2(db, unscoped ? RAIL_STORE__CORR_SUMMARY("")
                                         : RAIL_STORE__CORR_SUMMARY("AND entity_code=?1 "),
                            -1, &stmt, NULL);
#undef RAIL_STORE__CORR_SUMMARY
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    if (unscoped) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)max_rows);
    } else {
        (void)rail_store__bind_text_safe(stmt, 1, scope);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)max_rows);
    }

    rc = SQLITE_DONE;
    while (n < max_rows && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_op_corridor_metric_t *m = &out_metrics[n];
        m->corridor_id       = (uint16_t)sqlite3_column_int(stmt, 0);
        m->currency          = (rail_currency_t)sqlite3_column_int(stmt, 1);
        m->attributed_minor  = sqlite3_column_int64(stmt, 2);
        m->gross_minor       = sqlite3_column_int64(stmt, 3);
        m->passenger_count   = rail_op_suppress_small_cells(sqlite3_column_int64(stmt, 4), false);
        m->peak_count        = rail_op_suppress_small_cells(sqlite3_column_int64(stmt, 5), false);
        m->contactless_count = rail_op_suppress_small_cells(sqlite3_column_int64(stmt, 6), false);
        n++;
    }
    if (n < max_rows && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return err;
}

/* ========================================================================= */
/* 6B. LIVE SERVICE TIMINGS, MOBILE ACCOUNTS & PASSENGER NOTIFICATIONS       */
/* ========================================================================= */

static bool rail_store__is_all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0u;
    if (!p || n == 0u) return true;
    for (size_t i = 0u; i < n; ++i) acc |= p[i];
    return (acc == 0u);
}

static rail_rights_regime_t rail_store__regime_for_toc(
    const char *toc_code, rail_currency_t currency)
{
    const rail_uk_toc_t *toc = rail_uk_find_toc_by_code(toc_code);
    if (currency == RAIL_CCY_EUR || (toc && toc->id == RAIL_TOC_EUROSTAR)) {
        return RAIL_REGIME_EU_2021_782;
    }
    if (toc) {
        if (toc->delay_repay_min <= 15u) return RAIL_REGIME_UK_DR15;
        if (toc->delay_repay_min <= 30u) return RAIL_REGIME_UK_DR30;
        return RAIL_REGIME_UK_DR60;
    }
    return RAIL_REGIME_UK_DR30;
}

static void rail_store__read_timing_row_at(
    sqlite3_stmt *stmt, int col0, rail_store_service_timing_t *t)
{
    memset(t, 0, sizeof(*t));
    rail_store__copy_col_str(stmt, col0 + 0, t->route_train_date, sizeof(t->route_train_date));
    rail_store__copy_col_str(stmt, col0 + 1, t->toc_code, sizeof(t->toc_code));
    rail_store__copy_col_str(stmt, col0 + 2, t->origin_crs, sizeof(t->origin_crs));
    rail_store__copy_col_str(stmt, col0 + 3, t->dest_crs, sizeof(t->dest_crs));
    rail_store__copy_col_str(stmt, col0 + 4, t->sched_dep_hhmm, sizeof(t->sched_dep_hhmm));
    rail_store__copy_col_str(stmt, col0 + 5, t->sched_arr_hhmm, sizeof(t->sched_arr_hhmm));
    t->delay_min = (uint32_t)sqlite3_column_int64(stmt, col0 + 6);
    t->cancelled = (sqlite3_column_int(stmt, col0 + 7) != 0);
    rail_store__copy_col_str(stmt, col0 + 8, t->platform, sizeof(t->platform));
    rail_store__copy_col_str(stmt, col0 + 9, t->reason_code, sizeof(t->reason_code));
    rail_store__copy_col_str(stmt, col0 + 10, t->reason_text, sizeof(t->reason_text));
    rail_store__copy_col_str(stmt, col0 + 11, t->ticket_acceptance_tocs, sizeof(t->ticket_acceptance_tocs));
    t->updated_utc_ms = (uint64_t)sqlite3_column_int64(stmt, col0 + 12);
}

static void rail_store__read_timing_row(sqlite3_stmt *stmt, rail_store_service_timing_t *t)
{
    rail_store__read_timing_row_at(stmt, 0, t);
}

static bool rail_store__is_network_wide_toc(const char *toc_code)
{
    if (!toc_code || toc_code[0] == '\0') return true;
    return (strcmp(toc_code, "NR") == 0 ||
            strcmp(toc_code, "RSP") == 0 ||
            strcmp(toc_code, "GOV") == 0);
}

RAIL_DEF rail_err_t rail_store_service_delay_push(
    rail_store_t *store,
    const rail_store_service_timing_t *timing,
    uint64_t now_utc_ms,
    rail_store_delay_push_res_t *out_res)
{
    uint64_t                    t0;
    sqlite3                    *db;
    sqlite3_stmt               *stmt = NULL;
    sqlite3_stmt               *nstmt = NULL;
    bool                        in_tx = false;
    bool                        audit_wrote = false;
    rail_comp_audit_entry_t     aentry;
    rail_store_delay_push_res_t res;
    char                        evt_json[512];
    rail_buf_t                  ebuf;
    rail_err_t                  err = RAIL_OK;
    int                         rc;

    if (!store || !store->is_open || !timing ||
        timing->route_train_date[0] == '\0' || timing->toc_code[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    memset(&res, 0, sizeof(res));
    res.currency = RAIL_CCY_GBP;

    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    /* Active tickets establish a service's owner even before the first timing
     * arrives. Check both sources in the same transaction as the fan-out. */
    if (!rail_store__is_network_wide_toc(timing->toc_code)) {
        rc = sqlite3_prepare_v2(db,
            "SELECT 1 FROM service_timings WHERE route_train_date=?1 "
            "AND toc_code NOT IN (?2,'NR','RSP','GOV') "
            "UNION ALL SELECT 1 FROM bookings WHERE route_train_date=?1 "
            "AND status NOT IN (2,3,4) AND toc_primary<>?2 LIMIT 1;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK ||
            rail_store__bind_text_safe(stmt, 1, timing->route_train_date) != SQLITE_OK ||
            rail_store__bind_text_safe(stmt, 2, timing->toc_code) != SQLITE_OK) {
            err = RAIL_ERR_DB; goto err_rb;
        }
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) { err = RAIL_ERR_DENIED; goto err_rb; }
        if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    /* 1. Upsert service_timings */
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO service_timings(route_train_date,toc_code,origin_crs,dest_crs,"
        "sched_dep_hhmm,sched_arr_hhmm,delay_min,cancelled,platform,reason_code,"
        "reason_text,ticket_acceptance_tocs,updated_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13) "
        "ON CONFLICT(route_train_date) DO UPDATE SET "
        "toc_code=excluded.toc_code, origin_crs=excluded.origin_crs, dest_crs=excluded.dest_crs,"
        "sched_dep_hhmm=excluded.sched_dep_hhmm, sched_arr_hhmm=excluded.sched_arr_hhmm,"
        "delay_min=excluded.delay_min, cancelled=excluded.cancelled, platform=excluded.platform,"
        "reason_code=excluded.reason_code, reason_text=excluded.reason_text,"
        "ticket_acceptance_tocs=excluded.ticket_acceptance_tocs, updated_utc_ms=excluded.updated_utc_ms;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_text_safe(stmt, 1, timing->route_train_date);
    (void)rail_store__bind_text_safe(stmt, 2, timing->toc_code);
    (void)rail_store__bind_text_safe(stmt, 3, timing->origin_crs);
    (void)rail_store__bind_text_safe(stmt, 4, timing->dest_crs);
    (void)rail_store__bind_text_safe(stmt, 5, timing->sched_dep_hhmm);
    (void)rail_store__bind_text_safe(stmt, 6, timing->sched_arr_hhmm);
    sqlite3_bind_int64(stmt, 7, (sqlite3_int64)timing->delay_min);
    sqlite3_bind_int(stmt, 8, timing->cancelled ? 1 : 0);
    (void)rail_store__bind_text_safe(stmt, 9, timing->platform);
    (void)rail_store__bind_text_safe(stmt, 10, timing->reason_code);
    (void)rail_store__bind_text_safe(stmt, 11, timing->reason_text);
    (void)rail_store__bind_text_safe(stmt, 12, timing->ticket_acceptance_tocs);
    sqlite3_bind_int64(stmt, 13, (sqlite3_int64)now_utc_ms);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    /* 2. Fan-out notifications + exact Delay Repay scoped strictly by TOC (or NR/RSP/GOV) */
    rc = sqlite3_prepare_v2(db,
        "SELECT booking_id,subject_id,is_return,currency,net_fare_minor,travel_utc_ms,toc_primary,"
        "EXISTS(SELECT 1 FROM ledger_journals WHERE event_type='DELAY_REPAY' AND ref_id=bookings.booking_id) "
        "FROM bookings WHERE route_train_date=?1 AND status NOT IN (2, 3, 4) "
        "AND (?2 = '' OR ?2 = 'NR' OR ?2 = 'RSP' OR ?2 = 'GOV' OR toc_primary = ?2);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_text_safe(stmt, 1, timing->route_train_date);
    (void)rail_store__bind_text_safe(stmt, 2, timing->toc_code);

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO passenger_notifications(subject_id,booking_id,route_train_date,kind,"
        "delay_min,repay_minor,currency,platform,reason_code,reason_text,"
        "ticket_acceptance_tocs,created_utc_ms,acked_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0);",
        -1, &nstmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        uint64_t              bk_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        uint8_t               sub_id[RAIL_COMP_UUID_LEN];
        bool                  is_ret = (sqlite3_column_int(stmt, 2) != 0);
        rail_currency_t       bk_ccy = (rail_currency_t)sqlite3_column_int(stmt, 3);
        rail_money_t          net_p  = sqlite3_column_int64(stmt, 4);
        uint64_t              trv_ms = (uint64_t)sqlite3_column_int64(stmt, 5);
        rail_money_t          repay_p = 0;
        rail_pax_notif_kind_t nkind;
        int                   nrc;

        if (!rail_store__copy_col_blob(stmt, 1, sub_id, RAIL_COMP_UUID_LEN)) {
            err = RAIL_ERR_TAMPERED; goto err_rb;
        }

        /* A later update still reaches the traveller, but an already posted
         * payment cannot generate a second offer or outstanding liability. */
        if (net_p > 0 && (timing->cancelled || timing->delay_min > 0u) && !sqlite3_column_int(stmt, 7)) {
            rail_delay_repay_req_t dreq;
            rail_delay_repay_res_t dres;
            char                   booked_toc[4];
            uint64_t               ref_trv = (trv_ms > 0u) ? trv_ms : now_utc_ms;
            memset(&dreq, 0, sizeof(dreq));
            memset(&dres, 0, sizeof(dres));
            /* A network-wide update must use the booked carrier's threshold. */
            rail_store__copy_col_str(stmt, 6, booked_toc, sizeof(booked_toc));
            dreq.regime               = rail_store__regime_for_toc(booked_toc, bk_ccy);
            dreq.ticket_kind          = is_ret ? RAIL_TICKET_RETURN : RAIL_TICKET_SINGLE;
            dreq.cause                = RAIL_CAUSE_OPERATOR_FAULT;
            dreq.currency             = bk_ccy;
            dreq.ticket_price_minor   = net_p;
            dreq.delay_minutes        = timing->delay_min;
            dreq.travel_utc_ms        = ref_trv;
            dreq.claim_utc_ms         = (now_utc_ms >= ref_trv) ? now_utc_ms : ref_trv;
            dreq.is_through_ticket    = true;
            dreq.journey_abandoned    = timing->cancelled;
            dreq.travelled_on_ticket  = !timing->cancelled;
            if (rail_comp_calc_delay_repay(&dreq, &dres) == RAIL_OK && dres.approved) {
                repay_p = dres.payout_minor;
            }
        }

        if (timing->cancelled)      nkind = RAIL_NOTIF_CANCELLED;
        else if (repay_p > 0)       nkind = RAIL_NOTIF_DELAY_REPAY_READY;
        else if (timing->delay_min > 0u) nkind = RAIL_NOTIF_DELAY;
        else                        nkind = RAIL_NOTIF_PLATFORM_CHANGE;

        if (!rail_add_i64(res.total_repay_liability_minor, repay_p,
                          &res.total_repay_liability_minor)) {
            err = RAIL_ERR_OVERFLOW;
            goto err_rb;
        }
        if (res.affected_bookings == 0u) res.currency = bk_ccy;
        res.affected_bookings++;

        rail_store__stmt_reset(nstmt);
        (void)rail_store__bind_blob_safe(nstmt, 1, sub_id, RAIL_COMP_UUID_LEN);
        sqlite3_bind_int64(nstmt, 2, (sqlite3_int64)bk_id);
        (void)rail_store__bind_text_safe(nstmt, 3, timing->route_train_date);
        sqlite3_bind_int(nstmt, 4, (int)nkind);
        sqlite3_bind_int64(nstmt, 5, (sqlite3_int64)timing->delay_min);
        sqlite3_bind_int64(nstmt, 6, repay_p);
        sqlite3_bind_int(nstmt, 7, (int)bk_ccy);
        (void)rail_store__bind_text_safe(nstmt, 8, timing->platform);
        (void)rail_store__bind_text_safe(nstmt, 9, timing->reason_code);
        (void)rail_store__bind_text_safe(nstmt, 10, timing->reason_text);
        (void)rail_store__bind_text_safe(nstmt, 11, timing->ticket_acceptance_tocs);
        sqlite3_bind_int64(nstmt, 12, (sqlite3_int64)now_utc_ms);
        nrc = sqlite3_step(nstmt);
        if (nrc != SQLITE_DONE) { err = rail_store__map_sqlite_err(nrc); goto err_rb; }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;
    sqlite3_finalize(nstmt);
    nstmt = NULL;

    /* GDPR k-anonymity small-cell suppression flag (0 < count < 10) for operator output */
    res.suppressed_small_cell = (res.affected_bookings > 0u && res.affected_bookings < 10u);

    /* 3. Zero-PII "rail.notify.service_delay" outbox event + signed audit_log row */
    rail_buf_init(&ebuf, evt_json, sizeof(evt_json));
    (void)rail_buf_put_cstr(&ebuf, "{\"rtd\":\"");
    (void)rail_json_escape(&ebuf, timing->route_train_date, strlen(timing->route_train_date));
    (void)rail_buf_put_cstr(&ebuf, "\",\"toc\":\"");
    (void)rail_json_escape(&ebuf, timing->toc_code, strlen(timing->toc_code));
    (void)rail_buf_printf(&ebuf,
        "\",\"delay_min\":%u,\"cancelled\":%s,\"affected_count\":%lld,"
        "\"suppressed_small_cell\":%s,\"repay_liability_minor\":%lld,\"reason_code\":\"",
        timing->delay_min, timing->cancelled ? "true" : "false",
        res.suppressed_small_cell ? -1LL : (long long)res.affected_bookings,
        res.suppressed_small_cell ? "true" : "false",
        res.suppressed_small_cell ? 0LL : (long long)res.total_repay_liability_minor);
    (void)rail_json_escape(&ebuf, timing->reason_code, strlen(timing->reason_code));
    (void)rail_buf_put_cstr(&ebuf, "\",\"ticket_acceptance_tocs\":\"");
    (void)rail_json_escape(&ebuf, timing->ticket_acceptance_tocs,
                           strlen(timing->ticket_acceptance_tocs));
    (void)rail_buf_put_cstr(&ebuf, "\"}");
    (void)rail_buf_finish_cstr(&ebuf);
    if (ebuf.truncated) { err = RAIL_ERR_OVERFLOW; goto err_rb; }

    {
        sqlite3_stmt *ostmt = rail_store__cached_stmt(store, RAIL_STMT_OUTBOX_INS,
            "INSERT INTO outbox_events(aggregate_type,aggregate_id,topic,partition_key,"
            "payload_json,created_utc_ms,published_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,0);");
        if (!ostmt) { err = RAIL_ERR_DB; goto err_rb; }
        (void)rail_store__bind_text_safe(ostmt, 1, "SERVICE_TIMING");
        (void)rail_store__bind_text_safe(ostmt, 2, timing->route_train_date);
        (void)rail_store__bind_text_safe(ostmt, 3, "rail.notify.service_delay");
        (void)rail_store__bind_text_safe(ostmt, 4, timing->toc_code);
        (void)rail_store__bind_text_safe(ostmt, 5, evt_json);
        sqlite3_bind_int64(ostmt, 6, (sqlite3_int64)now_utc_ms);
        rc = sqlite3_step(ostmt);
        rail_store__stmt_reset(ostmt);
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    }

    if (store->has_audit_key) {
        err = rail_comp_audit_build(store->audit_hmac_key, store->last_audit_hash,
                                    store->next_audit_seq, now_utc_ms,
                                    RAIL_AUDIT_DELAY_REPAY, RAIL_OK,
                                    "ops:delay_push", 14u, NULL,
                                    evt_json, strlen(evt_json), &aentry);
        if (err != RAIL_OK) goto err_rb;
        err = rail_store__insert_audit(store, &aentry);
        if (err != RAIL_OK) goto err_rb;
        audit_wrote = true;
    }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    if (audit_wrote) {
        memcpy(store->last_audit_hash, aentry.entry_hash, 32u);
        store->next_audit_seq = aentry.seq + 1u;
    }
    rail_mutex_unlock(&store->mu);
    if (out_res) *out_res = res;
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return RAIL_OK;

err_rb:
    if (nstmt) sqlite3_finalize(nstmt);
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF rail_err_t rail_store_service_timing_get(
    rail_store_t *store,
    const char *route_train_date,
    rail_store_service_timing_t *out_timing)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !route_train_date ||
        route_train_date[0] == '\0' || !out_timing) {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_SRV_TIMING_GET,
        "SELECT route_train_date,toc_code,origin_crs,dest_crs,sched_dep_hhmm,sched_arr_hhmm,"
        "delay_min,cancelled,platform,reason_code,reason_text,ticket_acceptance_tocs,updated_utc_ms "
        "FROM service_timings t WHERE t.route_train_date=?1 AND (t.toc_code IN ('NR','RSP','GOV') "
        "OR NOT EXISTS (SELECT 1 FROM bookings b WHERE b.route_train_date=?1 "
        "AND b.status NOT IN (2,3,4) AND b.toc_primary<>t.toc_code));");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, route_train_date);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) rail_store__read_timing_row(stmt, out_timing);
    else if (rc == SQLITE_DONE) err = RAIL_ERR_NOT_FOUND;
    else err = RAIL_ERR_DB;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_service_timings_list(
    rail_store_t *store,
    const char *toc_or_null,
    rail_store_service_timing_t *out_recs,
    size_t max_recs,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;
    bool          has_toc = (toc_or_null != NULL && toc_or_null[0] != '\0');

    if (!store || !store->is_open || !out_count || (max_recs > 0u && !out_recs)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        has_toc
            ? "SELECT route_train_date,toc_code,origin_crs,dest_crs,sched_dep_hhmm,sched_arr_hhmm,"
              "delay_min,cancelled,platform,reason_code,reason_text,ticket_acceptance_tocs,updated_utc_ms "
              "FROM service_timings WHERE toc_code=?1 ORDER BY updated_utc_ms DESC;"
            : "SELECT route_train_date,toc_code,origin_crs,dest_crs,sched_dep_hhmm,sched_arr_hhmm,"
              "delay_min,cancelled,platform,reason_code,reason_text,ticket_acceptance_tocs,updated_utc_ms "
              "FROM service_timings ORDER BY updated_utc_ms DESC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    if (has_toc) (void)rail_store__bind_text_safe(stmt, 1, toc_or_null);
    rc = SQLITE_DONE;
    while (n < max_recs && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store__read_timing_row(stmt, &out_recs[n]);
        n++;
    }
    if (n < max_recs && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

static void rail_store__read_mobile_acct_row(
    sqlite3_stmt *stmt, rail_store_mobile_account_t *a)
{
    memset(a, 0, sizeof(*a));
    a->account_id = (uint64_t)sqlite3_column_int64(stmt, 0);
    (void)rail_store__copy_col_blob(stmt, 1, a->subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__copy_col_blob(stmt, 2, a->email_hmac, 32u);
    (void)rail_store__copy_col_blob(stmt, 3, a->pw_hash, 32u);
    (void)rail_store__copy_col_blob(stmt, 4, a->pw_salt, 16u);
    a->pbkdf2_iters = (uint32_t)sqlite3_column_int64(stmt, 5);
    (void)rail_store__copy_col_blob(stmt, 6, a->wallet_auth_token, 32u);
    rail_store__copy_col_str(stmt, 7, a->push_token, sizeof(a->push_token));
    a->notify_mask       = (uint32_t)sqlite3_column_int64(stmt, 8);
    a->created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 9);
    a->revoked_before_ts = (uint64_t)sqlite3_column_int64(stmt, 10);
}

RAIL_DEF rail_err_t rail_store_mobile_account_register(
    rail_store_t *store,
    const rail_store_mobile_account_t *acct,
    uint64_t *out_account_id)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !acct || acct->pbkdf2_iters < 1000u ||
        rail_store__is_all_zero(acct->subject_id, RAIL_COMP_UUID_LEN) ||
        rail_store__is_all_zero(acct->email_hmac, 32u) ||
        rail_store__is_all_zero(acct->pw_hash, 32u) ||
        rail_store__is_all_zero(acct->wallet_auth_token, 32u)) {
        return RAIL_ERR_INVALID;
    }
    if (rail_comp_text_contains_pan(acct->push_token, strlen(acct->push_token))) {
        return RAIL_ERR_DENIED;
    }

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO mobile_accounts(subject_id,email_hmac,pw_hash,pw_salt,pbkdf2_iters,"
        "wallet_auth_token,push_token,notify_mask,created_utc_ms,revoked_before_ts) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    (void)rail_store__bind_blob_safe(stmt, 1, acct->subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_blob_safe(stmt, 2, acct->email_hmac, 32u);
    (void)rail_store__bind_blob_safe(stmt, 3, acct->pw_hash, 32u);
    (void)rail_store__bind_blob_safe(stmt, 4, acct->pw_salt, 16u);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)acct->pbkdf2_iters);
    (void)rail_store__bind_blob_safe(stmt, 6, acct->wallet_auth_token, 32u);
    (void)rail_store__bind_text_safe(stmt, 7, acct->push_token);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)(acct->notify_mask > 0u ? acct->notify_mask : RAIL_MOB_NOTIFY_ALL));
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)acct->created_utc_ms);
    sqlite3_bind_int64(stmt, 10, (sqlite3_int64)acct->revoked_before_ts);

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
    if (err == RAIL_OK && out_account_id) {
        *out_account_id = (uint64_t)sqlite3_last_insert_rowid(db);
    }
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

static rail_err_t rail_store__mobile_acct_query_one(
    rail_store_t *store, rail_store__stmt_id_t stmt_id, const char *sql,
    bool by_i64, uint64_t id_val,
    const uint8_t *blob_val, size_t blob_len, rail_store_mobile_account_t *out_acct)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_acct || (!by_i64 && !blob_val)) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, stmt_id, sql);
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    if (by_i64) sqlite3_bind_int64(stmt, 1, (sqlite3_int64)id_val);
    else (void)rail_store__bind_blob_safe(stmt, 1, blob_val, blob_len);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) rail_store__read_mobile_acct_row(stmt, out_acct);
    else if (rc == SQLITE_DONE) err = RAIL_ERR_NOT_FOUND;
    else err = RAIL_ERR_DB;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

#define RAIL_STORE__MOB_ACCT_COLS \
    "SELECT account_id,subject_id,email_hmac,pw_hash,pw_salt,pbkdf2_iters," \
    "wallet_auth_token,push_token,notify_mask,created_utc_ms,revoked_before_ts " \
    "FROM mobile_accounts "

RAIL_DEF rail_err_t rail_store_mobile_account_lookup_email_hmac(
    rail_store_t *store,
    const uint8_t email_hmac[32],
    rail_store_mobile_account_t *out_acct)
{
    return rail_store__mobile_acct_query_one(
        store, RAIL_STMT_MOB_ACCT_BY_EMAIL,
        RAIL_STORE__MOB_ACCT_COLS "WHERE email_hmac=?1;",
        false, 0u, email_hmac, 32u, out_acct);
}

RAIL_DEF rail_err_t rail_store_mobile_account_get_by_id(
    rail_store_t *store,
    uint64_t account_id,
    rail_store_mobile_account_t *out_acct)
{
    if (account_id == 0u) return RAIL_ERR_INVALID;
    return rail_store__mobile_acct_query_one(
        store, RAIL_STMT_MOB_ACCT_BY_ID,
        RAIL_STORE__MOB_ACCT_COLS "WHERE account_id=?1;",
        true, account_id, NULL, 0u, out_acct);
}

RAIL_DEF rail_err_t rail_store_mobile_account_get_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_mobile_account_t *out_acct)
{
    return rail_store__mobile_acct_query_one(
        store, RAIL_STMT_MOB_ACCT_BY_SUBJ,
        RAIL_STORE__MOB_ACCT_COLS "WHERE subject_id=?1;",
        false, 0u, subject_id, RAIL_COMP_UUID_LEN, out_acct);
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_mobile_erase_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t now_utc_ms)
{
    sqlite3   *db;
    bool       in_tx = false;
    rail_err_t err = RAIL_OK;

    if (!store || !store->is_open || !subject_id ||
        rail_store__is_all_zero(subject_id, RAIL_COMP_UUID_LEN)) {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    err = rail_store__mobile_erase_by_subject_tx_locked(db, subject_id, now_utc_ms);
    if (err != RAIL_OK) goto err_rb;

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_rb:
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_mobile_account_update_prefs(
    rail_store_t *store,
    uint64_t account_id,
    const char *push_token_or_null,
    uint32_t notify_mask)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || account_id == 0u) return RAIL_ERR_INVALID;
    if (push_token_or_null &&
        rail_comp_text_contains_pan(push_token_or_null, strlen(push_token_or_null))) {
        return RAIL_ERR_DENIED;
    }

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    if (push_token_or_null) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE mobile_accounts SET push_token=?1, notify_mask=?2 WHERE account_id=?3;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
        (void)rail_store__bind_text_safe(stmt, 1, push_token_or_null);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)notify_mask);
        sqlite3_bind_int64(stmt, 3, (sqlite3_int64)account_id);
    } else {
        rc = sqlite3_prepare_v2(db,
            "UPDATE mobile_accounts SET notify_mask=?1 WHERE account_id=?2;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)notify_mask);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)account_id);
    }
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);
    else if (sqlite3_changes(db) == 0) err = RAIL_ERR_NOT_FOUND;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_mobile_refresh_issue(
    rail_store_t *store,
    uint64_t account_id,
    const uint8_t token_hash[32],
    uint64_t expires_utc_ms,
    uint64_t now_utc_ms)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || account_id == 0u || !token_hash ||
        expires_utc_ms <= now_utc_ms || rail_store__is_all_zero(token_hash, 32u)) {
        return RAIL_ERR_INVALID;
    }

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO mobile_refresh_tokens(token_hash,account_id,expires_utc_ms,used,revoked,created_utc_ms) "
        "VALUES(?1,?2,?3,0,0,?4);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, token_hash, 32u);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)account_id);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)expires_utc_ms);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)now_utc_ms);
    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_mobile_refresh_rotate(
    rail_store_t *store,
    const uint8_t old_hash[32],
    const uint8_t new_hash[32],
    uint64_t new_exp_ms,
    uint64_t now_ms,
    uint64_t *out_account_id)
{
    return rail_store_mobile_refresh_rotate_at(store, old_hash, new_hash, new_exp_ms,
                                                now_ms, out_account_id, NULL);
}

RAIL_DEF rail_err_t rail_store_mobile_refresh_rotate_at(
    rail_store_t *store,
    const uint8_t old_hash[32],
    const uint8_t new_hash[32],
    uint64_t new_exp_ms,
    uint64_t now_ms,
    uint64_t *out_account_id,
    uint64_t *out_issued_ms)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    bool          in_tx = false;
    uint64_t      acct_id = 0u, exp_ms = 0u, tok_created = 0u, rev_before = 0u;
    int           used = 0, revoked = 0;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !old_hash || !new_hash ||
        new_exp_ms <= now_ms ||
        rail_store__is_all_zero(old_hash, 32u) ||
        rail_store__is_all_zero(new_hash, 32u) ||
        rail_ct_equal(old_hash, new_hash, 32u)) {
        return RAIL_ERR_INVALID;
    }

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    rc = sqlite3_prepare_v2(db,
        "SELECT account_id,expires_utc_ms,used,revoked,created_utc_ms "
        "FROM mobile_refresh_tokens WHERE token_hash=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, old_hash, 32u);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_AUTH; goto err_rb; }
    if (rc != SQLITE_ROW)  { err = RAIL_ERR_DB; goto err_rb; }
    acct_id     = (uint64_t)sqlite3_column_int64(stmt, 0);
    exp_ms      = (uint64_t)sqlite3_column_int64(stmt, 1);
    used        = sqlite3_column_int(stmt, 2);
    revoked     = sqlite3_column_int(stmt, 3);
    tok_created = (uint64_t)sqlite3_column_int64(stmt, 4);
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* REPLAY ATTACK DEFENSE: reused or already-revoked token revokes the ENTIRE session family! */
    if (used != 0 || revoked != 0) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE mobile_refresh_tokens SET revoked=1 WHERE account_id=?1;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)acct_id);
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

        rc = sqlite3_prepare_v2(db,
            "UPDATE mobile_accounts SET revoked_before_ts=MAX(revoked_before_ts + 1, ?1) "
            "WHERE account_id=?2;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)now_ms);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)acct_id);
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

        /* COMMIT the nuclear family revocation so neither attacker nor stolen family survives */
        err = rail_store__tx_commit(store);
        if (err != RAIL_OK) goto err_rb;
        rail_mutex_unlock(&store->mu);
        return RAIL_ERR_AUTH;
    }

    /* Verify account exists and token was issued strictly after revoked_before_ts */
    rc = sqlite3_prepare_v2(db,
        "SELECT revoked_before_ts FROM mobile_accounts WHERE account_id=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)acct_id);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) { err = RAIL_ERR_AUTH; goto err_rb; }
    rev_before = (uint64_t)sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    stmt = NULL;

    if (exp_ms <= now_ms || (rev_before > 0u && tok_created <= rev_before)) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE mobile_refresh_tokens SET revoked=1 WHERE token_hash=?1;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
        (void)rail_store__bind_blob_safe(stmt, 1, old_hash, 32u);
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
        err = rail_store__tx_commit(store);
        if (err != RAIL_OK) goto err_rb;
        rail_mutex_unlock(&store->mu);
        return RAIL_ERR_AUTH;
    }

    /* Atomically consume old_hash and issue new_hash */
    rc = sqlite3_prepare_v2(db,
        "UPDATE mobile_refresh_tokens SET used=1 WHERE token_hash=?1 AND used=0 AND revoked=0;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, old_hash, 32u);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE || sqlite3_changes(db) != 1) { err = RAIL_ERR_AUTH; goto err_rb; }

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO mobile_refresh_tokens(token_hash,account_id,expires_utc_ms,used,revoked,created_utc_ms) "
        "VALUES(?1,?2,?3,0,0,?4);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_blob_safe(stmt, 1, new_hash, 32u);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)acct_id);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)new_exp_ms);
    /* A logout and fresh login can share a clock tick. Never backdate a child. */
    if (now_ms < tok_created) now_ms = tok_created;
    if (now_ms >= new_exp_ms) { err = RAIL_ERR_AUTH; goto err_rb; }
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)now_ms);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    if (out_account_id) *out_account_id = acct_id;
    if (out_issued_ms) *out_issued_ms = now_ms;
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_mobile_revoke_all(
    rail_store_t *store,
    uint64_t account_id,
    uint64_t now_ms)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    bool          in_tx = false;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || account_id == 0u) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    rc = sqlite3_prepare_v2(db,
        "UPDATE mobile_refresh_tokens SET revoked=1 WHERE account_id=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)account_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    rc = sqlite3_prepare_v2(db,
        "UPDATE mobile_accounts SET revoked_before_ts=MAX(revoked_before_ts + 1, ?1) "
        "WHERE account_id=?2;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)now_ms);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)account_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_booking_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_booking_t *out_bks,
    size_t max_bks,
    size_t *out_count)
{
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id || !out_count || (max_bks > 0u && !out_bks)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_BK_LIST_BY_SUBJ,
        RAIL_STORE__BK_COLS "WHERE subject_id=?1 ORDER BY created_utc_ms DESC, booking_id DESC;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = SQLITE_DONE;
    while (n < max_bks && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store__read_booking_row(stmt, &out_bks[n]);
        n++;
    }
    if (n < max_bks && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_booking_list_with_timings_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_booking_t *out_bks,
    rail_store_service_timing_t *out_timings,
    bool *out_has_timing,
    size_t max_bks,
    size_t *out_count)
{
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id || !out_count || (max_bks > 0u && !out_bks)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_BK_LIST_JOIN_TIMING,
        "SELECT b.booking_id,b.booking_ref,b.utn,b.subject_id,b.route_train_date,b.corridor_id,"
        "b.origin_crs,b.dest_crs,b.toc_primary,b.fare_tier,b.railcard_id,b.status,b.is_return,"
        "b.currency,b.gross_fare_minor,b.discount_minor,b.net_fare_minor,b.seat_index,"
        "b.scan_count,b.max_scans,b.psp_used,b.idempotency_key,b.eticket_sig,b.travel_utc_ms,"
        "b.created_utc_ms,b.updated_utc_ms,b.bike_slot,b.parent_booking_id,b.split_count,"
        "t.route_train_date,t.toc_code,t.origin_crs,t.dest_crs,t.sched_dep_hhmm,t.sched_arr_hhmm,"
        "t.delay_min,t.cancelled,t.platform,t.reason_code,t.reason_text,t.ticket_acceptance_tocs,"
        "t.updated_utc_ms,substr(i.bitmasks_blob,1,8) "
        "FROM bookings b LEFT JOIN service_timings t ON t.route_train_date = b.route_train_date "
        "AND t.toc_code IN (b.toc_primary,'NR','RSP','GOV') "
        "LEFT JOIN train_inventory i ON i.route_train_date=b.route_train_date "
        "WHERE b.subject_id=?1 ORDER BY b.created_utc_ms DESC, b.booking_id DESC;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = SQLITE_DONE;
    while (n < max_bks && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        bool has_t = (sqlite3_column_type(stmt, 29) != SQLITE_NULL);
        rail_store__read_booking_row(stmt, &out_bks[n]);
        if (out_has_timing) out_has_timing[n] = has_t;
        if (out_timings) {
            if (has_t) rail_store__read_timing_row_at(stmt, 29, &out_timings[n]);
            else memset(&out_timings[n], 0, sizeof(out_timings[n]));
        }
        n++;
    }
    if (n < max_bks && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_notif_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    bool unacked_only,
    rail_store_passenger_notif_t *out_notifs,
    size_t max_notifs,
    size_t *out_count)
{
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id || !out_count ||
        (max_notifs > 0u && !out_notifs)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    /* A timing push writes one snapshot (delay, cancellation, platform or
     * compensation). A formation change has a separate lifetime. Compare
     * with newer snapshots even after they are read, so an old seat or
     * cancelled service cannot reappear as current on a subsequent login. */
    stmt = unacked_only
        ? rail_store__cached_stmt(store, RAIL_STMT_NOTIF_LIST_UNACK,
            "SELECT notif_id,subject_id,booking_id,route_train_date,kind,delay_min,"
            "repay_minor,currency,platform,reason_code,reason_text,ticket_acceptance_tocs,"
            "created_utc_ms,acked_utc_ms,CASE WHEN repay_minor>0 THEN EXISTS("
            "SELECT 1 FROM ledger_journals WHERE event_type='DELAY_REPAY' AND ref_id=n.booking_id) ELSE 0 END "
            "FROM passenger_notifications AS n "
            "WHERE n.subject_id=?1 AND n.acked_utc_ms=0 AND NOT EXISTS ("
            "SELECT 1 FROM passenger_notifications AS newer "
            "WHERE newer.subject_id=?1 AND newer.booking_id=n.booking_id AND newer.notif_id>n.notif_id "
            "AND ((n.kind=4 AND newer.kind=4) OR (n.kind IN(1,2,3,5) AND newer.kind IN(1,2,3,5)))) "
            "ORDER BY n.notif_id DESC;")
        : rail_store__cached_stmt(store, RAIL_STMT_NOTIF_LIST_ALL,
            "SELECT notif_id,subject_id,booking_id,route_train_date,kind,delay_min,"
            "repay_minor,currency,platform,reason_code,reason_text,ticket_acceptance_tocs,"
            "created_utc_ms,acked_utc_ms FROM passenger_notifications "
            "WHERE subject_id=?1 ORDER BY notif_id DESC;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = SQLITE_DONE;
    while (n < max_notifs && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_passenger_notif_t *nf = &out_notifs[n];
        memset(nf, 0, sizeof(*nf));
        nf->notif_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        (void)rail_store__copy_col_blob(stmt, 1, nf->subject_id, RAIL_COMP_UUID_LEN);
        nf->booking_id = (uint64_t)sqlite3_column_int64(stmt, 2);
        rail_store__copy_col_str(stmt, 3, nf->route_train_date, sizeof(nf->route_train_date));
        nf->kind        = (rail_pax_notif_kind_t)sqlite3_column_int(stmt, 4);
        nf->delay_min   = (uint32_t)sqlite3_column_int64(stmt, 5);
        nf->repay_minor = sqlite3_column_int64(stmt, 6);
        /* For the live inbox only, keep the disruption visible after a
         * successful claim. Full notification history remains immutable. */
        if (unacked_only && sqlite3_column_int(stmt, 14)) {
            if (nf->kind == RAIL_NOTIF_DELAY_REPAY_READY) nf->kind = RAIL_NOTIF_DELAY;
            nf->repay_minor = 0;
        }
        nf->currency    = (rail_currency_t)sqlite3_column_int(stmt, 7);
        rail_store__copy_col_str(stmt, 8, nf->platform, sizeof(nf->platform));
        rail_store__copy_col_str(stmt, 9, nf->reason_code, sizeof(nf->reason_code));
        rail_store__copy_col_str(stmt, 10, nf->reason_text, sizeof(nf->reason_text));
        rail_store__copy_col_str(stmt, 11, nf->ticket_acceptance_tocs, sizeof(nf->ticket_acceptance_tocs));
        nf->created_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 12);
        nf->acked_utc_ms   = (uint64_t)sqlite3_column_int64(stmt, 13);
        n++;
    }
    if (n < max_notifs && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_notif_ack(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t notif_id,
    uint64_t now_utc_ms)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id || notif_id == 0u) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    db   = (sqlite3 *)store->db_handle;
    stmt = rail_store__cached_stmt(store, RAIL_STMT_NOTIF_ACK,
        "UPDATE passenger_notifications SET acked_utc_ms=?1 "
        "WHERE notif_id=?2 AND subject_id=?3;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)(now_utc_ms > 0u ? now_utc_ms : 1u));
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)notif_id);
    (void)rail_store__bind_blob_safe(stmt, 3, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);
    else if (sqlite3_changes(db) == 0) err = RAIL_ERR_NOT_FOUND;
done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* ========================================================================= */
/* 6C. UK GOV OVERSIGHT, WAR-ROOM SIMULATOR, FLEXI CARNETS & CROWDING        */
/* ========================================================================= */

static uint32_t rail_store__popcnt64(uint64_t v)
{
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(v);
#else
    v = v - ((v >> 1u) & UINT64_C(0x5555555555555555));
    v = (v & UINT64_C(0x3333333333333333)) + ((v >> 2u) & UINT64_C(0x3333333333333333));
    return (uint32_t)((((v + (v >> 4u)) & UINT64_C(0x0F0F0F0F0F0F0F0F)) *
                       UINT64_C(0x0101010101010101)) >> 56u);
#endif
}

/* Electrified UK 25kV OHLE / 750V DC electric corridors (low-carbon 28 g CO2e/pax-km) */
static bool rail_store__corridor_is_25kv(uint16_t corridor_id)
{
    static const uint32_t k_elec_mask =
        (UINT32_C(1) << 0u)  | (UINT32_C(1) << 1u)  | (UINT32_C(1) << 2u)  |
        (UINT32_C(1) << 5u)  | (UINT32_C(1) << 6u)  | (UINT32_C(1) << 7u)  |
        (UINT32_C(1) << 8u)  | (UINT32_C(1) << 9u)  | (UINT32_C(1) << 11u) |
        (UINT32_C(1) << 18u) | (UINT32_C(1) << 19u) | (UINT32_C(1) << 20u) |
        (UINT32_C(1) << 21u) | (UINT32_C(1) << 24u) | (UINT32_C(1) << 25u) |
        (UINT32_C(1) << 26u) | (UINT32_C(1) << 28u) | (UINT32_C(1) << 29u);
    if (corridor_id >= (uint16_t)RAIL_UK_CORRIDOR_COUNT) return false;
    return ((k_elec_mask & (UINT32_C(1) << corridor_id)) != 0u);
}

static uint16_t rail_store__km_to_miles(uint32_t km)
{
    uint64_t mi = ((uint64_t)km * UINT64_C(621371) + UINT64_C(500000)) / UINT64_C(1000000);
    if (km > 0u && mi == 0u) mi = 1u;
    if (mi > UINT16_MAX) mi = UINT16_MAX;
    return (uint16_t)mi;
}

static uint16_t rail_store__od_dist_km(
    uint16_t corridor_id, const char *origin_crs, const char *dest_crs)
{
    const rail_uk_corridor_t *corr = rail_uk_corridor_get(corridor_id);
    if (!corr || corr->stop_count < 2u) return 100u;

    if (origin_crs && dest_crs && origin_crs[0] != '\0' && dest_crs[0] != '\0') {
        const rail_uk_station_t *sa = rail_uk_find_station_by_crs(origin_crs);
        const rail_uk_station_t *sb = rail_uk_find_station_by_crs(dest_crs);
        if (sa && sb) {
            int32_t da = -1, db = -1;
            for (uint8_t i = 0u; i < corr->stop_count; ++i) {
                if (corr->stops[i].station_id == sa->id) da = (int32_t)corr->stops[i].dist_km;
                if (corr->stops[i].station_id == sb->id) db = (int32_t)corr->stops[i].dist_km;
            }
            if (da >= 0 && db >= 0 && da != db) {
                uint32_t diff = (uint32_t)((db > da) ? (db - da) : (da - db));
                return (diff > UINT16_MAX) ? (uint16_t)UINT16_MAX : (uint16_t)diff;
            }
        }
    }
    {
        uint16_t full_km = corr->stops[corr->stop_count - 1u].dist_km;
        return (full_km > 0u) ? full_km : 100u;
    }
}

typedef struct rail_store__gov_corr_acc {
    bool         active;
    uint16_t     corridor_id;
    char         origin_crs[4];
    char         dest_crs[4];
    char         toc_code[4];
    int64_t      raw_bookings;
    rail_money_t gross_fare_p;
    int64_t      pax_km;
    int64_t      pax_miles;
    rail_money_t delay_repay_p;
    uint64_t     delay_sum_min;
    uint32_t     svc_count;
    uint32_t     cancelled_count;
} rail_store__gov_corr_acc_t;

static uint16_t rail_store__match_timing_corridor(
    const char *toc_code, const char *origin_crs, const char *dest_crs)
{
    const rail_uk_station_t *sa = (origin_crs && origin_crs[0] != '\0')
                                      ? rail_uk_find_station_by_crs(origin_crs)
                                      : NULL;
    const rail_uk_station_t *sb = (dest_crs && dest_crs[0] != '\0')
                                      ? rail_uk_find_station_by_crs(dest_crs)
                                      : NULL;
    const rail_uk_toc_t     *toc = (toc_code && toc_code[0] != '\0')
                                      ? rail_uk_find_toc_by_code(toc_code)
                                      : NULL;
    uint16_t toc_fallback = 0xFFFFu;

    for (uint16_t c = 0u; c < (uint16_t)RAIL_UK_CORRIDOR_COUNT; ++c) {
        const rail_uk_corridor_t *corr = rail_uk_corridor_get(c);
        bool                      toc_match;
        if (!corr) continue;
        toc_match = (toc != NULL && corr->toc_id == toc->id);
        if (toc_match && toc_fallback == 0xFFFFu) toc_fallback = c;
        if (sa && sb) {
            bool has_a = false, has_b = false;
            for (uint8_t s = 0u; s < corr->stop_count; ++s) {
                if (corr->stops[s].station_id == sa->id) has_a = true;
                if (corr->stops[s].station_id == sb->id) has_b = true;
            }
            if (has_a && has_b && toc_match) return c;
        }
    }
    if (sa && sb) {
        for (uint16_t c = 0u; c < (uint16_t)RAIL_UK_CORRIDOR_COUNT; ++c) {
            const rail_uk_corridor_t *corr = rail_uk_corridor_get(c);
            bool                      has_a = false, has_b = false;
            if (!corr) continue;
            for (uint8_t s = 0u; s < corr->stop_count; ++s) {
                if (corr->stops[s].station_id == sa->id) has_a = true;
                if (corr->stops[s].station_id == sb->id) has_b = true;
            }
            if (has_a && has_b) return c;
        }
    }
    return toc_fallback;
}

RAIL_DEF RAIL_COLD rail_err_t rail_store_gov_oversight_query(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    uint64_t now_utc_ms,
    rail_store_gov_oversight_t *out)
{
    uint64_t                   t0;
    rail_err_t                 err;
    sqlite3                   *db;
    sqlite3_stmt              *stmt = NULL;
    bool                       in_tx = false;
    rail_store__gov_corr_acc_t acc[RAIL_UK_CORRIDOR_COUNT];
    int64_t                    raw_dis_bk = 0, raw_dis_attr = 0;
    int64_t                    co2_car_g = 0, co2_flt_g = 0;
    int64_t                    gbp_km = 0, gbp_miles = 0;
    rail_money_t               attr_dr_gbp = 0, claims_dr_gbp = 0;
    uint32_t                   casl_cnt = 0u;
    int                        rc;

    if (!store || !store->is_open || !principal || !out) return RAIL_ERR_INVALID;
    /* Fail closed unless verified 3FA UK Parliament / Gov Oversight principal */
    err = rail_op_authorize_gov_readonly(principal);
    if (err != RAIL_OK) return err;

    t0 = rail_cycles_start();
    memset(out, 0, sizeof(*out));
    memset(acc, 0, sizeof(acc));
    out->attribution_conserved = true;

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin_deferred(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    /* 1. Zero-PII bookings economics grouped by (corridor_id, origin, dest, toc, currency) */
    rc = sqlite3_prepare_v2(db,
        "SELECT corridor_id, origin_crs, dest_crs, toc_primary, currency, "
        "COUNT(*), COALESCE(SUM(net_fare_minor),0), "
        "SUM(CASE WHEN railcard_id=5 THEN 1 ELSE 0 END) "
        "FROM bookings WHERE status NOT IN (2, 3, 4) "
        "GROUP BY corridor_id, origin_crs, dest_crs, toc_primary, currency;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        uint16_t               cid = (uint16_t)sqlite3_column_int(stmt, 0);
        char                   o_crs[4], d_crs[4], toc_c[4];
        rail_currency_t        ccy = (rail_currency_t)sqlite3_column_int(stmt, 4);
        int64_t                cnt = sqlite3_column_int64(stmt, 5);
        rail_money_t           sum_p = sqlite3_column_int64(stmt, 6);
        int64_t                dis_c = sqlite3_column_int64(stmt, 7);
        uint16_t               dkm, dmi;
        int64_t                pkm = 0, pmi = 0;
        bool                   is_elec = rail_store__corridor_is_25kv(cid);
        rail_uk_co2_estimate_t co2;

        rail_store__copy_col_str(stmt, 1, o_crs, sizeof(o_crs));
        rail_store__copy_col_str(stmt, 2, d_crs, sizeof(d_crs));
        rail_store__copy_col_str(stmt, 3, toc_c, sizeof(toc_c));

        dkm = rail_store__od_dist_km(cid, o_crs, d_crs);
        dmi = rail_store__km_to_miles(dkm);
        if (!rail_add_i64(out->total_bookings, cnt, &out->total_bookings) ||
            !rail_add_i64(raw_dis_bk, dis_c, &raw_dis_bk) ||
            !rail_mul_i64(cnt, (int64_t)dkm, &pkm) ||
            !rail_mul_i64(cnt, (int64_t)dmi, &pmi) ||
            !rail_add_i64(out->total_passenger_km, pkm, &out->total_passenger_km) ||
            !rail_add_i64(out->total_passenger_miles, pmi, &out->total_passenger_miles)) {
            err = RAIL_ERR_OVERFLOW; goto err_rb;
        }
        if (is_elec) {
            if (!rail_add_i64(out->electrified_pax_km, pkm, &out->electrified_pax_km)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        }
        if (ccy == RAIL_CCY_GBP) {
            if (!rail_add_i64(out->total_gross_gbp_p, sum_p, &out->total_gross_gbp_p) ||
                !rail_add_i64(gbp_km, pkm, &gbp_km) || !rail_add_i64(gbp_miles, pmi, &gbp_miles)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        } else if (ccy == RAIL_CCY_EUR) {
            if (!rail_add_i64(out->total_gross_eur_c, sum_p, &out->total_gross_eur_c)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        }
        if (cnt > 0 && cnt <= (int64_t)UINT32_MAX) {
            err = rail_uk_calc_co2_grams((uint32_t)dkm, is_elec, (uint32_t)cnt, &co2);
            if (err != RAIL_OK) goto err_rb;
            if (!rail_add_i64(co2_car_g, co2.saved_vs_car_g, &co2_car_g) ||
                !rail_add_i64(co2_flt_g, co2.saved_vs_flight_g, &co2_flt_g)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        }
        /* The corridor report is denominated in pence. Keep EUR traffic in
         * the national totals and carbon estimate, outside the GBP ranking. */
        if (ccy == RAIL_CCY_GBP && cid < (uint16_t)RAIL_UK_CORRIDOR_COUNT) {
            rail_store__gov_corr_acc_t *a = &acc[cid];
            if (!a->active) {
                a->active      = true;
                a->corridor_id = cid;
                rail_store__copy_str(a->origin_crs, sizeof(a->origin_crs), o_crs);
                rail_store__copy_str(a->dest_crs, sizeof(a->dest_crs), d_crs);
                rail_store__copy_str(a->toc_code, sizeof(a->toc_code), toc_c);
            }
            if (!rail_add_i64(a->raw_bookings, cnt, &a->raw_bookings) ||
                !rail_add_i64(a->gross_fare_p, sum_p, &a->gross_fare_p) ||
                !rail_add_i64(a->pax_km, pkm, &a->pax_km) ||
                !rail_add_i64(a->pax_miles, pmi, &a->pax_miles)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 2. Carrier vs Railway Infrastructure split (GBP pence) from zero-PII ticket_attributions */
    rc = sqlite3_prepare_v2(db,
        "SELECT currency, attribution_kind, COALESCE(SUM(attributed_minor),0) "
        "FROM ticket_attributions GROUP BY currency, attribution_kind;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_currency_t     ccy = (rail_currency_t)sqlite3_column_int(stmt, 0);
        rail_op_attr_kind_t k   = (rail_op_attr_kind_t)sqlite3_column_int(stmt, 1);
        rail_money_t        amt = sqlite3_column_int64(stmt, 2);
        rail_money_t       *dst = NULL;

        if (ccy != RAIL_CCY_GBP) continue;
        switch (k) {
            case RAIL_OP_ATTR_CARRIER_ORCATS:
            case RAIL_OP_ATTR_CARRIER_DEDICATED:
            case RAIL_OP_ATTR_MALTESE_CROSS_TFL:
                dst = &out->carrier_orcats_p; break;
            case RAIL_OP_ATTR_INFRA_NR_VUC:
                dst = &out->infra_nr_vuc_p; break;
            case RAIL_OP_ATTR_INFRA_NR_ICC:
                dst = &out->infra_nr_icc_p; break;
            case RAIL_OP_ATTR_INFRA_HS1:
                dst = &out->infra_hs1_p; break;
            case RAIL_OP_ATTR_INFRA_HEATHROW:
            case RAIL_OP_ATTR_INFRA_EUROTUNNEL:
                dst = &out->infra_hxi_et_p; break;
            case RAIL_OP_ATTR_STATION_SFO:
                dst = &out->sfo_station_p; break;
            case RAIL_OP_ATTR_TSA_COMMISSION:
            case RAIL_OP_ATTR_PSP_FEE:
                dst = &out->retail_comm_p; break;
            case RAIL_OP_ATTR_DELAY_REPAY:
                if (amt == INT64_MIN) { err = RAIL_ERR_OVERFLOW; goto err_rb; }
                if (amt < 0) amt = -amt;
                dst = &attr_dr_gbp; break;
            default: break;
        }
        if (dst && !rail_add_i64(*dst, amt, dst)) { err = RAIL_ERR_OVERFLOW; goto err_rb; }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 2b. Verify exact per-transaction penny conservation across ticket_attributions */
    rc = sqlite3_prepare_v2(db,
        "SELECT COUNT(*) FROM ("
        "  SELECT ledger_tx_id, MAX(gross_fare_minor) AS g, SUM(attributed_minor) AS s "
        "  FROM ticket_attributions WHERE attribution_kind != 12 "
        "  GROUP BY ledger_tx_id HAVING g != s"
        ");",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_rb; }
    out->attribution_conserved = (sqlite3_column_int64(stmt, 0) == 0);
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 2c. Art. 9 Disabled Persons Railcard raw count from attributions */
    rc = sqlite3_prepare_v2(db,
        "SELECT COUNT(DISTINCT ledger_tx_id) FROM ticket_attributions "
        "WHERE attribution_kind != 12 AND railcard_id = 5;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    if ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        raw_dis_attr = sqlite3_column_int64(stmt, 0);
    } else if (rc != SQLITE_DONE) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 2d. Fallback: if bookings table empty, derive corridor KPIs/CO2 from ticket_attributions */
    if (out->total_bookings == 0) {
        rc = sqlite3_prepare_v2(db,
            "SELECT corridor_id, origin_crs, dest_crs, currency, "
            "COUNT(DISTINCT ledger_tx_id), COALESCE(SUM(attributed_minor),0) "
            "FROM ticket_attributions WHERE attribution_kind != 12 "
            "GROUP BY corridor_id, origin_crs, dest_crs, currency;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            uint16_t                 cid = (uint16_t)sqlite3_column_int(stmt, 0);
            char                     o_crs[4], d_crs[4];
            rail_currency_t          ccy = (rail_currency_t)sqlite3_column_int(stmt, 3);
            int64_t                  cnt = sqlite3_column_int64(stmt, 4);
            rail_money_t             sum_p = sqlite3_column_int64(stmt, 5);
            const rail_uk_corridor_t *corr = rail_uk_corridor_get(cid);
            const rail_uk_toc_t      *toc  = corr ? rail_uk_toc_get(corr->toc_id) : NULL;
            uint16_t                 dkm, dmi;
            int64_t                  pkm = 0, pmi = 0;
            bool                     is_elec = rail_store__corridor_is_25kv(cid);
            rail_uk_co2_estimate_t   co2;

            rail_store__copy_col_str(stmt, 1, o_crs, sizeof(o_crs));
            rail_store__copy_col_str(stmt, 2, d_crs, sizeof(d_crs));
            dkm = rail_store__od_dist_km(cid, o_crs, d_crs);
            dmi = rail_store__km_to_miles(dkm);
            if (!rail_add_i64(out->total_bookings, cnt, &out->total_bookings) ||
                !rail_mul_i64(cnt, (int64_t)dkm, &pkm) ||
                !rail_mul_i64(cnt, (int64_t)dmi, &pmi) ||
                !rail_add_i64(out->total_passenger_km, pkm, &out->total_passenger_km) ||
                !rail_add_i64(out->total_passenger_miles, pmi, &out->total_passenger_miles)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
            if (is_elec && !rail_add_i64(out->electrified_pax_km, pkm, &out->electrified_pax_km)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
            if (ccy == RAIL_CCY_GBP && (!rail_add_i64(out->total_gross_gbp_p, sum_p, &out->total_gross_gbp_p) ||
                !rail_add_i64(gbp_km, pkm, &gbp_km) || !rail_add_i64(gbp_miles, pmi, &gbp_miles))) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            } else if (ccy == RAIL_CCY_EUR && !rail_add_i64(out->total_gross_eur_c, sum_p, &out->total_gross_eur_c)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
            if (cnt > 0 && cnt <= (int64_t)UINT32_MAX) {
                err = rail_uk_calc_co2_grams((uint32_t)dkm, is_elec, (uint32_t)cnt, &co2);
                if (err != RAIL_OK) goto err_rb;
                if (!rail_add_i64(co2_car_g, co2.saved_vs_car_g, &co2_car_g) ||
                    !rail_add_i64(co2_flt_g, co2.saved_vs_flight_g, &co2_flt_g)) {
                    err = RAIL_ERR_OVERFLOW; goto err_rb;
                }
            }
            if (ccy == RAIL_CCY_GBP && cid < (uint16_t)RAIL_UK_CORRIDOR_COUNT) {
                rail_store__gov_corr_acc_t *a = &acc[cid];
                if (!a->active) {
                    a->active      = true;
                    a->corridor_id = cid;
                    rail_store__copy_str(a->origin_crs, sizeof(a->origin_crs), o_crs);
                    rail_store__copy_str(a->dest_crs, sizeof(a->dest_crs), d_crs);
                    rail_store__copy_str(a->toc_code, sizeof(a->toc_code), toc ? toc->entity_code : "");
                }
                if (!rail_add_i64(a->raw_bookings, cnt, &a->raw_bookings) ||
                    !rail_add_i64(a->gross_fare_p, sum_p, &a->gross_fare_p) ||
                    !rail_add_i64(a->pax_km, pkm, &a->pax_km) ||
                    !rail_add_i64(a->pax_miles, pmi, &a->pax_miles)) {
                    err = RAIL_ERR_OVERFLOW; goto err_rb;
                }
            }
        }
        if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_finalize(stmt);
        stmt = NULL;
    }

    /* 3. Approved Delay Repay claims (network total + per-corridor breakdown) */
    rc = sqlite3_prepare_v2(db,
        "SELECT COALESCE(b.corridor_id, -1), COALESCE(SUM(d.compensation_minor),0) "
        "FROM delay_repay_claims d LEFT JOIN bookings b ON b.booking_id = d.booking_id "
        "WHERE d.approved = 1 AND d.currency = 0 GROUP BY COALESCE(b.corridor_id, -1);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        int          cid_i = sqlite3_column_int(stmt, 0);
        rail_money_t comp  = sqlite3_column_int64(stmt, 1);
        if (!rail_add_i64(claims_dr_gbp, comp, &claims_dr_gbp)) {
            err = RAIL_ERR_OVERFLOW; goto err_rb;
        }
        if (cid_i >= 0 && cid_i < (int)RAIL_UK_CORRIDOR_COUNT) {
            if (!rail_add_i64(acc[cid_i].delay_repay_p, comp, &acc[cid_i].delay_repay_p)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;
    out->delay_repay_paid_p = (claims_dr_gbp > attr_dr_gbp) ? claims_dr_gbp : attr_dr_gbp;

    /* 4. ORR Punctuality (On Time, PPM <5m, 15m+, CaSL >=30m or Cancelled) from service_timings */
    rc = sqlite3_prepare_v2(db,
        "SELECT toc_code, origin_crs, dest_crs, delay_min, cancelled FROM service_timings;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        char     toc_c[4], o_crs[4], d_crs[4];
        uint32_t dmin = (uint32_t)sqlite3_column_int64(stmt, 3);
        bool     canc = (sqlite3_column_int(stmt, 4) != 0);
        uint16_t mcid;

        rail_store__copy_col_str(stmt, 0, toc_c, sizeof(toc_c));
        rail_store__copy_col_str(stmt, 1, o_crs, sizeof(o_crs));
        rail_store__copy_col_str(stmt, 2, d_crs, sizeof(d_crs));

        out->services_tracked++;
        if (canc) {
            out->cancelled_count++;
            casl_cnt++;
        } else {
            if (dmin == 0u) out->on_time_count++;
            if (dmin < 5u)  out->ppm_count++;
            if (dmin >= 15u) out->delayed_15_plus++;
            if (dmin >= 30u) casl_cnt++;
        }

        mcid = rail_store__match_timing_corridor(toc_c, o_crs, d_crs);
        if (mcid < (uint16_t)RAIL_UK_CORRIDOR_COUNT) {
            acc[mcid].delay_sum_min += (uint64_t)dmin;
            acc[mcid].svc_count++;
            if (canc) acc[mcid].cancelled_count++;
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 5. Short-formation / rolling-stock consist swap counter from outbox_events */
    rc = sqlite3_prepare_v2(db,
        "SELECT COUNT(*) FROM outbox_events WHERE topic='rail.notify.consist_changed';",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    if ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        out->consist_swaps_count = (uint32_t)sqlite3_column_int64(stmt, 0);
    } else if (rc != SQLITE_DONE) {
        err = RAIL_ERR_DB; goto err_rb;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* Close read-only deferred snapshot cleanly before optional audit_log write */
    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    in_tx = false;

    /* 6. Finalize integer-exact derived ratios, k-anonymity & top-16 corridor ranking */
    if ((gbp_miles > 0 && !rail_muldiv_i64(out->total_gross_gbp_p, 10, gbp_miles,
                                           &out->avg_pence_per_mile_x10)) ||
        (gbp_km > 0 && !rail_muldiv_i64(out->total_gross_gbp_p, 10, gbp_km,
                                        &out->avg_pence_per_km_x10))) {
        err = RAIL_ERR_OVERFLOW; goto err_unlock;
    }
    if (out->total_passenger_km > 0) {
        int64_t ebps = 0;
        if (rail_muldiv_i64(out->electrified_pax_km, 10000, out->total_passenger_km, &ebps) &&
            ebps >= 0) {
            out->electrified_bps = (ebps > 10000) ? 10000u : (uint32_t)ebps;
        }
    }
    if (out->total_gross_gbp_p > 0 && out->delay_repay_paid_p > 0) {
        int64_t dr_bps = 0;
        if (rail_muldiv_i64(out->delay_repay_paid_p, 10000, out->total_gross_gbp_p, &dr_bps) &&
            dr_bps >= 0) {
            out->delay_repay_bps_of_rev = (dr_bps > (int64_t)UINT32_MAX)
                                              ? UINT32_MAX
                                              : (uint32_t)dr_bps;
        }
    }
    if (out->services_tracked > 0u) {
        out->ppm_bps  = (uint32_t)(((uint64_t)out->ppm_count * 10000ULL) / out->services_tracked);
        out->casl_bps = (uint32_t)(((uint64_t)casl_cnt * 10000ULL) / out->services_tracked);
    }

    /* Strict Art. 9 k>=25 small-cell suppression for Disabled Persons Railcard */
    {
        int64_t raw_dis = (raw_dis_bk > raw_dis_attr) ? raw_dis_bk : raw_dis_attr;
        out->disabled_railcard_count = rail_op_suppress_small_cells(raw_dis, true);
    }
    out->co2_saved_vs_car_kg    = co2_car_g / 1000;
    out->co2_saved_vs_flight_kg = co2_flt_g / 1000;

    /* Rank active corridors descending by (gross_fare_p, raw_bookings), emitting top 16 */
    {
        uint16_t order[RAIL_UK_CORRIDOR_COUNT];
        size_t   active_n = 0u;
        for (uint16_t c = 0u; c < (uint16_t)RAIL_UK_CORRIDOR_COUNT; ++c) {
            if (acc[c].active) order[active_n++] = c;
        }
        for (size_t i = 1u; i < active_n; ++i) {
            uint16_t key = order[i];
            size_t   j   = i;
            while (j > 0u &&
                   (acc[order[j - 1u]].gross_fare_p < acc[key].gross_fare_p ||
                    (acc[order[j - 1u]].gross_fare_p == acc[key].gross_fare_p &&
                     acc[order[j - 1u]].raw_bookings < acc[key].raw_bookings))) {
                order[j] = order[j - 1u];
                j--;
            }
            order[j] = key;
        }

        out->corridor_count = (active_n < RAIL_STORE_GOV_MAX_CORRIDORS)
                                  ? active_n
                                  : RAIL_STORE_GOV_MAX_CORRIDORS;
        for (size_t i = 0u; i < out->corridor_count; ++i) {
            const rail_store__gov_corr_acc_t *a   = &acc[order[i]];
            rail_store_gov_corridor_kpi_t    *kpi = &out->corridors[i];
            uint32_t avg_km = (a->raw_bookings > 0)
                                  ? (uint32_t)(a->pax_km / a->raw_bookings)
                                  : (uint32_t)rail_store__od_dist_km(a->corridor_id, a->origin_crs, a->dest_crs);
            kpi->corridor_id      = a->corridor_id;
            rail_store__copy_str(kpi->origin_crs, sizeof(kpi->origin_crs), a->origin_crs);
            rail_store__copy_str(kpi->dest_crs, sizeof(kpi->dest_crs), a->dest_crs);
            rail_store__copy_str(kpi->toc_code, sizeof(kpi->toc_code), a->toc_code);
            kpi->dist_km          = (avg_km > UINT16_MAX) ? (uint16_t)UINT16_MAX : (uint16_t)avg_km;
            kpi->dist_miles       = rail_store__km_to_miles(kpi->dist_km);
            kpi->gross_fare_p     = a->gross_fare_p;
            kpi->delay_repay_p    = a->delay_repay_p;
            kpi->cancelled_count  = a->cancelled_count;
            kpi->avg_delay_min    = (a->svc_count > 0u)
                                        ? (uint32_t)(a->delay_sum_min / a->svc_count)
                                        : 0u;
            kpi->electrified_25kv = rail_store__corridor_is_25kv(a->corridor_id);
            if (a->pax_miles > 0) {
                if (!rail_muldiv_i64(a->gross_fare_p, 10, a->pax_miles, &kpi->pence_per_mile_x10)) {
                    kpi->pence_per_mile_x10 = 0;
                }
            }
            if (a->pax_km > 0) {
                if (!rail_muldiv_i64(a->gross_fare_p, 10, a->pax_km, &kpi->pence_per_km_x10)) {
                    kpi->pence_per_km_x10 = 0;
                }
            }
            if (a->raw_bookings > 0 && a->raw_bookings < 10) {
                kpi->bookings_count        = rail_op_suppress_small_cells(a->raw_bookings, false);
                kpi->suppressed_small_cell = true;
                /* Suppress monetary/rate fields so raw_bookings cannot be algebraically back-solved */
                kpi->gross_fare_p          = 0;
                kpi->pence_per_mile_x10    = 0;
                kpi->pence_per_km_x10      = 0;
                kpi->delay_repay_p         = 0;
            } else {
                kpi->bookings_count        = a->raw_bookings;
                kpi->suppressed_small_cell = false;
            }
        }
    }

    /* 7. Immutable hash-chained audit_log record for parliamentary oversight accountability */
    if (store->has_audit_key) {
        rail_comp_audit_entry_t aentry;
        char                    actor[32];
        char                    payload[160];
        rail_buf_t              abuf, pbuf;

        rail_buf_init(&abuf, actor, sizeof(actor));
        (void)rail_buf_printf(&abuf, "gov:%llu", (unsigned long long)principal->operator_id);
        (void)rail_buf_finish_cstr(&abuf);

        rail_buf_init(&pbuf, payload, sizeof(payload));
        (void)rail_buf_printf(&pbuf,
            "{\"op\":\"gov_oversight_query\",\"corridors\":%u,\"services\":%u,\"bookings\":%lld}",
            (unsigned)out->corridor_count, out->services_tracked, (long long)out->total_bookings);
        (void)rail_buf_finish_cstr(&pbuf);

        err = rail_store__tx_begin(store);
        if (err != RAIL_OK) goto err_unlock;
        in_tx = true;

        err = rail_comp_audit_build(store->audit_hmac_key, store->last_audit_hash,
                                    store->next_audit_seq, now_utc_ms,
                                    RAIL_AUDIT_GOV_OVERSIGHT_QUERY, RAIL_OK,
                                    actor, strlen(actor), NULL,
                                    payload, strlen(payload), &aentry);
        if (err != RAIL_OK) goto err_rb;

        err = rail_store__insert_audit(store, &aentry);
        if (err != RAIL_OK) goto err_rb;

        err = rail_store__tx_commit(store);
        if (err != RAIL_OK) goto err_rb;
        in_tx = false;
        memcpy(store->last_audit_hash, aentry.entry_hash, 32u);
        store->next_audit_seq = aentry.seq + 1u;
    }

    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return err;
}


static void rail_store__read_flexi_row(sqlite3_stmt *stmt, rail_store_flexi_carnet_t *c)
{
    uint32_t used;
    memset(c, 0, sizeof(*c));
    c->carnet_id = (uint64_t)sqlite3_column_int64(stmt, 0);
    (void)rail_store__copy_col_blob(stmt, 1, c->subject_id, RAIL_COMP_UUID_LEN);
    rail_store__copy_col_str(stmt, 2, c->origin_crs, sizeof(c->origin_crs));
    rail_store__copy_col_str(stmt, 3, c->dest_crs, sizeof(c->dest_crs));
    rail_store__copy_col_str(stmt, 4, c->toc_code, sizeof(c->toc_code));
    c->valid_from_day   = (uint32_t)sqlite3_column_int64(stmt, 5);
    c->max_days         = (uint8_t)sqlite3_column_int(stmt, 6);
    c->active_days_mask = (uint64_t)sqlite3_column_int64(stmt, 7);
    c->price_minor      = sqlite3_column_int64(stmt, 8);
    c->created_utc_ms   = (uint64_t)sqlite3_column_int64(stmt, 9);
    used                = rail_store__popcnt64(c->active_days_mask);
    c->days_used        = (used > 255u) ? 255u : (uint8_t)used;
    c->days_remaining   = (c->max_days > c->days_used) ? (uint8_t)(c->max_days - c->days_used) : 0u;
}

RAIL_DEF rail_err_t rail_store_flexi_carnet_issue(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *origin_crs,
    const char *dest_crs,
    const char *toc_code,
    uint32_t valid_from_day,
    uint8_t max_days_or_0,
    rail_money_t price_minor,
    uint64_t now_utc_ms,
    rail_store_flexi_carnet_t *out_carnet)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    uint8_t       max_d = (max_days_or_0 == 0u) ? 8u : max_days_or_0;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id ||
        rail_store__is_all_zero(subject_id, RAIL_COMP_UUID_LEN) ||
        !origin_crs || strlen(origin_crs) != 3u ||
        !dest_crs || strlen(dest_crs) != 3u ||
        !toc_code || toc_code[0] == '\0' ||
        max_d > 28u || price_minor < 0) {
        return RAIL_ERR_INVALID;
    }

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO flexi_carnets(subject_id,origin_crs,dest_crs,toc_code,"
        "valid_from_day,max_days,active_days_mask,price_minor,created_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,0,?7,?8);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_text_safe(stmt, 2, origin_crs);
    (void)rail_store__bind_text_safe(stmt, 3, dest_crs);
    (void)rail_store__bind_text_safe(stmt, 4, toc_code);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)valid_from_day);
    sqlite3_bind_int(stmt, 6, (int)max_d);
    sqlite3_bind_int64(stmt, 7, price_minor);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)now_utc_ms);

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
    if (err == RAIL_OK && out_carnet) {
        memset(out_carnet, 0, sizeof(*out_carnet));
        out_carnet->carnet_id = (uint64_t)sqlite3_last_insert_rowid(db);
        memcpy(out_carnet->subject_id, subject_id, RAIL_COMP_UUID_LEN);
        rail_store__copy_str(out_carnet->origin_crs, sizeof(out_carnet->origin_crs), origin_crs);
        rail_store__copy_str(out_carnet->dest_crs, sizeof(out_carnet->dest_crs), dest_crs);
        rail_store__copy_str(out_carnet->toc_code, sizeof(out_carnet->toc_code), toc_code);
        out_carnet->valid_from_day   = valid_from_day;
        out_carnet->max_days         = max_d;
        out_carnet->days_used        = 0u;
        out_carnet->days_remaining   = max_d;
        out_carnet->active_days_mask = 0u;
        out_carnet->price_minor      = price_minor;
        out_carnet->created_utc_ms   = now_utc_ms;
    }
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_flexi_carnet_activate_day(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t carnet_id,
    uint32_t utc_day,
    rail_store_flexi_carnet_t *out_carnet,
    bool *out_already_active)
{
    sqlite3                  *db;
    sqlite3_stmt             *stmt = NULL;
    bool                      in_tx = false;
    rail_store_flexi_carnet_t rec;
    uint32_t                  day_off, used;
    uint64_t                  bit;
    rail_err_t                err = RAIL_OK;
    int                       rc;

    if (!store || !store->is_open || !subject_id || carnet_id == 0u ||
        rail_store__is_all_zero(subject_id, RAIL_COMP_UUID_LEN)) {
        return RAIL_ERR_INVALID;
    }
    if (out_already_active) *out_already_active = false;

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    rc = sqlite3_prepare_v2(db,
        "SELECT carnet_id,subject_id,origin_crs,dest_crs,toc_code,valid_from_day,"
        "max_days,active_days_mask,price_minor,created_utc_ms "
        "FROM flexi_carnets WHERE carnet_id=?1 AND subject_id=?2;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)carnet_id);
    (void)rail_store__bind_blob_safe(stmt, 2, subject_id, RAIL_COMP_UUID_LEN);

    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto err_rb; }
    if (rc != SQLITE_ROW)  { err = RAIL_ERR_DB; goto err_rb; }
    rail_store__read_flexi_row(stmt, &rec);
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* Enforce strict 28-day validity window: day_off in [0..27] */
    if (utc_day < rec.valid_from_day) { err = RAIL_ERR_INVALID; goto err_rb; }
    day_off = utc_day - rec.valid_from_day;
    if (day_off >= 28u) { err = RAIL_ERR_INVALID; goto err_rb; }

    bit = UINT64_C(1) << day_off;
    /* Idempotent same-day re-activation */
    if ((rec.active_days_mask & bit) != 0u) {
        err = rail_store__tx_commit(store);
        if (err != RAIL_OK) goto err_rb;
        in_tx = false;
        if (out_already_active) *out_already_active = true;
        if (out_carnet) *out_carnet = rec;
        rail_mutex_unlock(&store->mu);
        return RAIL_OK;
    }

    used = rail_store__popcnt64(rec.active_days_mask);
    if (used >= (uint32_t)rec.max_days) {
        err = RAIL_ERR_CONFLICT;
        goto err_rb;
    }

    rec.active_days_mask |= bit;
    rec.days_used         = (uint8_t)(used + 1u);
    rec.days_remaining    = (rec.max_days > rec.days_used)
                                ? (uint8_t)(rec.max_days - rec.days_used)
                                : 0u;

    rc = sqlite3_prepare_v2(db,
        "UPDATE flexi_carnets SET active_days_mask=?1 WHERE carnet_id=?2 AND subject_id=?3;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)rec.active_days_mask);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)carnet_id);
    (void)rail_store__bind_blob_safe(stmt, 3, subject_id, RAIL_COMP_UUID_LEN);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    if (out_carnet) *out_carnet = rec;
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_flexi_carnet_list_by_subject(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    rail_store_flexi_carnet_t *out_carnets,
    size_t max_carnets,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !subject_id || !out_count ||
        (max_carnets > 0u && !out_carnets)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT carnet_id,subject_id,origin_crs,dest_crs,toc_code,valid_from_day,"
        "max_days,active_days_mask,price_minor,created_utc_ms "
        "FROM flexi_carnets WHERE subject_id=?1 ORDER BY valid_from_day DESC, carnet_id DESC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_blob_safe(stmt, 1, subject_id, RAIL_COMP_UUID_LEN);
    rc = SQLITE_DONE;
    while (n < max_carnets && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store__read_flexi_row(stmt, &out_carnets[n]);
        n++;
    }
    if (n < max_carnets && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

/* ========================================================================= */
/* 6D. GBR FTS 120045-2026 ML FEATURES, LENNON SDCI+ & AUTHORITY NOVATION    */
/* ========================================================================= */

typedef struct rail_store__ml_corr_acc {
    bool     active;
    uint8_t  toc_id;
    int64_t  raw_cnt;
    int64_t  fare_sum_p;
    int64_t  gbp_count;
    int64_t  pax_km;
    int64_t  co2_car_g;
    int64_t  train_dates;
    uint64_t delay_sum_min;
    uint32_t svc_cnt;
    uint64_t dr_claims;
} rail_store__ml_corr_acc_t;

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_ml_extract_features(
    rail_store_t *store,
    uint64_t epoch_prefix,
    rail_ml_feature_vec_t *out_vecs,
    size_t max_vecs,
    size_t *out_count)
{
    uint64_t                  t0;
    sqlite3                  *db;
    sqlite3_stmt             *stmt = NULL;
    bool                      in_tx = false;
    rail_store__ml_corr_acc_t acc[RAIL_UK_CORRIDOR_COUNT];
    size_t                    n = 0u;
    rail_err_t                err = RAIL_OK;
    int                       rc;

    if (!store || !store->is_open || !out_count || (max_vecs > 0u && !out_vecs)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    memset(acc, 0, sizeof(acc));
    t0 = rail_cycles_start();

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin_deferred(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    /* 1. Active corridor bookings (ZERO PII, ZERO Art. 9 columns selected!) */
    rc = sqlite3_prepare_v2(db,
        "SELECT corridor_id, origin_crs, dest_crs, toc_primary, "
        "COUNT(*),SUM(CASE WHEN currency=0 THEN net_fare_minor ELSE 0 END),"
        "COUNT(DISTINCT route_train_date),SUM(currency=0) "
        "FROM bookings WHERE status NOT IN (2, 3, 4) "
        "GROUP BY corridor_id, origin_crs, dest_crs, toc_primary;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        uint16_t                  cid = (uint16_t)sqlite3_column_int(stmt, 0);
        char                      o_crs[4], d_crs[4], toc_c[4];
        int64_t                   cnt = sqlite3_column_int64(stmt, 4);
        rail_money_t              sum_p = sqlite3_column_int64(stmt, 5);
        int64_t                   tdates = sqlite3_column_int64(stmt, 6);
        uint16_t                  dkm;
        int64_t                   pkm = 0;
        bool                      is_elec;
        rail_uk_co2_estimate_t    co2;
        rail_store__ml_corr_acc_t *a;

        if (cid >= (uint16_t)RAIL_UK_CORRIDOR_COUNT) continue;
        rail_store__copy_col_str(stmt, 1, o_crs, sizeof(o_crs));
        rail_store__copy_col_str(stmt, 2, d_crs, sizeof(d_crs));
        rail_store__copy_col_str(stmt, 3, toc_c, sizeof(toc_c));

        dkm     = rail_store__od_dist_km(cid, o_crs, d_crs);
        is_elec = rail_store__corridor_is_25kv(cid);
        a       = &acc[cid];
        if (!a->active) {
            const rail_uk_corridor_t *corr = rail_uk_corridor_get(cid);
            const rail_uk_toc_t      *toc  = rail_uk_find_toc_by_code(toc_c);
            a->active = true;
            a->toc_id = toc ? (uint8_t)toc->id : (corr ? (uint8_t)corr->toc_id : 0u);
        }
        if (!rail_mul_i64(cnt, (int64_t)dkm, &pkm) ||
            !rail_add_i64(a->raw_cnt, cnt, &a->raw_cnt) ||
            !rail_add_i64(a->fare_sum_p, sum_p, &a->fare_sum_p) ||
            !rail_add_i64(a->gbp_count, sqlite3_column_int64(stmt, 7), &a->gbp_count) ||
            !rail_add_i64(a->pax_km, pkm, &a->pax_km) ||
            !rail_add_i64(a->train_dates, tdates, &a->train_dates)) {
            err = RAIL_ERR_OVERFLOW; goto err_rb;
        }
        if (cnt > 0 && cnt <= (int64_t)UINT32_MAX) {
            err = rail_uk_calc_co2_grams((uint32_t)dkm, is_elec, (uint32_t)cnt, &co2);
            if (err != RAIL_OK) goto err_rb;
            if (!rail_add_i64(a->co2_car_g, co2.saved_vs_car_g, &a->co2_car_g)) {
                err = RAIL_ERR_OVERFLOW; goto err_rb;
            }
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 2. Corridor live delay statistics from service_timings */
    rc = sqlite3_prepare_v2(db,
        "SELECT toc_code, origin_crs, dest_crs, delay_min FROM service_timings;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        char     toc_c[4], o_crs[4], d_crs[4];
        uint32_t dmin = (uint32_t)sqlite3_column_int64(stmt, 3);
        uint16_t mcid;
        rail_store__copy_col_str(stmt, 0, toc_c, sizeof(toc_c));
        rail_store__copy_col_str(stmt, 1, o_crs, sizeof(o_crs));
        rail_store__copy_col_str(stmt, 2, d_crs, sizeof(d_crs));
        mcid = rail_store__match_timing_corridor(toc_c, o_crs, d_crs);
        if (mcid < (uint16_t)RAIL_UK_CORRIDOR_COUNT) {
            acc[mcid].delay_sum_min += (uint64_t)dmin;
            acc[mcid].svc_cnt++;
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* 3. Approved Delay Repay claim counts per corridor */
    rc = sqlite3_prepare_v2(db,
        "SELECT COALESCE(b.corridor_id, -1), COUNT(*) "
        "FROM delay_repay_claims d LEFT JOIN bookings b ON b.booking_id = d.booking_id "
        "WHERE d.approved = 1 GROUP BY COALESCE(b.corridor_id, -1);",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        int      cid_i = sqlite3_column_int(stmt, 0);
        uint64_t dcnt  = (uint64_t)sqlite3_column_int64(stmt, 1);
        if (cid_i >= 0 && cid_i < (int)RAIL_UK_CORRIDOR_COUNT) {
            acc[cid_i].dr_claims += dcnt;
        }
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    in_tx = false;
    rail_mutex_unlock(&store->mu);

    /* 4. Emit exact 64B zero-float, k>=10-suppressed feature vectors */
    for (uint16_t cid = 0u; cid < (uint16_t)RAIL_UK_CORRIDOR_COUNT && n < max_vecs; ++cid) {
        const rail_store__ml_corr_acc_t *a = &acc[cid];
        rail_ml_feature_vec_t           *v;
        if (!a->active || a->raw_cnt <= 0) continue;

        v = &out_vecs[n++];
        memset(v, 0, sizeof(*v));
        v->epoch_prefix     = epoch_prefix;
        v->corridor_id      = cid;
        v->toc_id           = a->toc_id;
        v->electrified_25kv = rail_store__corridor_is_25kv(cid) ? 1u : 0u;
        v->avg_delay_x10    = (a->svc_cnt > 0u)
                                  ? (uint32_t)((a->delay_sum_min * 10ULL) / (uint64_t)a->svc_cnt)
                                  : 0u;

        if (a->raw_cnt < 10) {
            /* Strict k>=10 suppression: zero all volume-derived fields against back-solve */
            v->bookings_cnt          = rail_op_suppress_small_cells(a->raw_cnt, false);
            v->suppressed_small_cell = 1u;
            v->mean_fare_p           = 0;
            v->co2_saved_car_kg      = 0;
            v->dr_rate_bps           = 0u;
            v->load_factor_bps       = 0u;
            v->pax_km_total          = 0u;
        } else {
            uint64_t dr_bps  = (a->dr_claims * 10000ULL) / (uint64_t)a->raw_cnt;
            uint64_t cap_pax = ((a->train_dates > 0) ? (uint64_t)a->train_dates : 1ULL) * 480ULL;
            uint64_t lf_bps  = ((uint64_t)a->raw_cnt * 10000ULL) / cap_pax;
            v->bookings_cnt          = a->raw_cnt;
            v->suppressed_small_cell = 0u;
            v->mean_fare_p           = a->gbp_count >= 10 ? a->fare_sum_p / a->gbp_count : 0;
            v->co2_saved_car_kg      = a->co2_car_g / 1000;
            v->dr_rate_bps           = (dr_bps > 10000ULL) ? 10000u : (uint32_t)dr_bps;
            v->load_factor_bps       = (lf_bps > 10000ULL) ? 10000u : (uint32_t)lf_bps;
            v->pax_km_total          = (a->pax_km > (int64_t)UINT32_MAX)
                                           ? UINT32_MAX
                                           : (uint32_t)a->pax_km;
        }
    }

    *out_count = n;
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_OP_QUERY_FILTER, t0);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_lennon_sdci_export(
    rail_store_t *store,
    rail_store_lennon_rec_t *out_recs,
    size_t max_recs,
    size_t *out_count,
    uint8_t out_manifest_sha256[32])
{
    uint64_t      t0;
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    uint8_t       acc_hash[32];
    uint8_t       fin_in[40];
    size_t        n = 0u;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_count || !out_manifest_sha256 ||
        (max_recs > 0u && !out_recs)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    memset(out_manifest_sha256, 0, 32u);
    t0 = rail_cycles_start();

    err = rail_sha256("RAIL_LENNON_SDCI_V1", 19u, acc_hash);
    if (err != RAIL_OK) return err;

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT booking_id,utn,origin_crs,dest_crs,toc_primary,status,currency,"
        "bike_slot,net_fare_minor,parent_booking_id,created_utc_ms "
        "FROM bookings ORDER BY booking_id ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }

    rc = SQLITE_DONE;
    while (n < max_recs && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_lennon_rec_t *r = &out_recs[n];
        uint8_t                  frame[104];
        size_t                   pos = 0u;

        memset(r, 0, sizeof(*r));
        r->booking_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        rail_store__copy_col_str(stmt, 1, r->utn, sizeof(r->utn));
        rail_store__copy_col_str(stmt, 2, r->origin_crs, sizeof(r->origin_crs));
        rail_store__copy_col_str(stmt, 3, r->dest_crs, sizeof(r->dest_crs));
        rail_store__copy_col_str(stmt, 4, r->toc_primary, sizeof(r->toc_primary));
        rail_store__copy_str(r->tis_machine_id, sizeof(r->tis_machine_id), "GBR0001");
        r->status            = (uint8_t)sqlite3_column_int(stmt, 5);
        r->currency          = (rail_currency_t)sqlite3_column_int(stmt, 6);
        r->bike_slot_1based  = (uint16_t)sqlite3_column_int(stmt, 7);
        r->net_fare_minor    = sqlite3_column_int64(stmt, 8);
        r->parent_booking_id = (uint64_t)sqlite3_column_int64(stmt, 9);
        r->created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 10);

        /* Canonical endian-independent BE frame chained into manifest SHA-256 (zero malloc!) */
        memcpy(frame + pos, acc_hash, 32u);                  pos += 32u;
        rail_put_be64(frame + pos, r->booking_id);           pos += 8u;
        memcpy(frame + pos, r->utn, 16u);                    pos += 16u;
        memcpy(frame + pos, r->origin_crs, 4u);              pos += 4u;
        memcpy(frame + pos, r->dest_crs, 4u);                pos += 4u;
        memcpy(frame + pos, r->toc_primary, 4u);             pos += 4u;
        memcpy(frame + pos, r->tis_machine_id, 8u);          pos += 8u;
        frame[pos++] = r->status;
        frame[pos++] = (uint8_t)r->currency;
        rail_put_be16(frame + pos, r->bike_slot_1based);     pos += 2u;
        rail_put_be64(frame + pos, (uint64_t)r->net_fare_minor); pos += 8u;
        rail_put_be64(frame + pos, r->parent_booking_id);    pos += 8u;
        rail_put_be64(frame + pos, r->created_utc_ms);       pos += 8u;
        err = rail_sha256(frame, pos, acc_hash);
        if (err != RAIL_OK) goto done;
        n++;
    }
    if (n < max_recs && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }

    memcpy(fin_in, acc_hash, 32u);
    rail_put_be64(fin_in + 32u, (uint64_t)n);
    err = rail_sha256(fin_in, sizeof(fin_in), out_manifest_sha256);
    if (err == RAIL_OK) *out_count = n;

done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

/* Dense 0..13 index for the 14 DFTO TOCs in rail_uk_dfto_consolidation_mask() (42 bits) */
static int rail_store__gbr_dfto_slot(uint32_t toc_id)
{
    uint32_t dfto_mask = rail_uk_dfto_consolidation_mask();
    uint32_t below_mask;
    if (toc_id >= 32u || (dfto_mask & (UINT32_C(1) << toc_id)) == 0u) return -1;
    below_mask = dfto_mask & ((UINT32_C(1) << toc_id) - 1u);
    return (int)rail_store__popcnt64((uint64_t)below_mask);
}

RAIL_DEF RAIL_UNUSED rail_gbr_toc_stage_t rail_store_gbr_toc_stage_get(
    const rail_store_gbr_state_t *st,
    uint32_t toc_id)
{
    int      slot;
    uint64_t raw;
    if (!st) return RAIL_GBR_STAGE_LEGACY;
    slot = rail_store__gbr_dfto_slot(toc_id);
    if (slot < 0 || slot >= 14) return RAIL_GBR_STAGE_LEGACY;
    raw = (st->toc_stages_packed >> ((uint32_t)slot * 3u)) & UINT64_C(7);
    if (raw > (uint64_t)RAIL_GBR_STAGE_RETIRED) return RAIL_GBR_STAGE_LEGACY;
    return (rail_gbr_toc_stage_t)raw;
}

static void rail_store__gbr_stage_set(
    rail_store_gbr_state_t *st,
    uint32_t toc_id,
    rail_gbr_toc_stage_t stage)
{
    int      slot = rail_store__gbr_dfto_slot(toc_id);
    uint32_t shift;
    if (!st || slot < 0 || slot >= 14) return;
    shift = (uint32_t)slot * 3u;
    st->toc_stages_packed &= ~(UINT64_C(7) << shift);
    st->toc_stages_packed |= (((uint64_t)stage & UINT64_C(7)) << shift);
}

static const char *rail_store__gbr_stage_name(rail_gbr_toc_stage_t stage)
{
    switch (stage) {
        case RAIL_GBR_STAGE_LEGACY:   return "LEGACY";
        case RAIL_GBR_STAGE_REVIEWED: return "REVIEWED";
        case RAIL_GBR_STAGE_TRIAL:    return "TRIAL";
        case RAIL_GBR_STAGE_SWITCHED: return "SWITCHED";
        case RAIL_GBR_STAGE_RETIRED:  return "RETIRED";
        default:                      return "LEGACY";
    }
}

static const char *rail_store__gbr_action_name(rail_gbr_toc_action_t action)
{
    switch (action) {
        case RAIL_GBR_ACT_REVIEW: return "REVIEW";
        case RAIL_GBR_ACT_TRIAL:  return "TRIAL";
        case RAIL_GBR_ACT_SWITCH: return "SWITCH";
        case RAIL_GBR_ACT_REVERT: return "REVERT";
        case RAIL_GBR_ACT_RETIRE: return "RETIRE";
        default:                  return "UNKNOWN";
    }
}

static void rail_store__gbr_fill_counts(rail_store_gbr_state_t *st)
{
    uint32_t dfto_mask = rail_uk_dfto_consolidation_mask();
    uint8_t  retired = 0u;
    st->dfto_target_mask = dfto_mask;
    st->target_count     = (uint8_t)rail_store__popcnt64((uint64_t)dfto_mask);
    /* Reconcile legacy pre-staged rows where cutover_toc_mask had bits set while packed==0 */
    for (uint32_t tid = 0u; tid < 32u; ++tid) {
        uint32_t bit = UINT32_C(1) << tid;
        rail_gbr_toc_stage_t sg;
        if ((dfto_mask & bit) == 0u) continue;
        sg = rail_store_gbr_toc_stage_get(st, tid);
        if ((st->cutover_toc_mask & bit) != 0u && sg < RAIL_GBR_STAGE_SWITCHED) {
            sg = RAIL_GBR_STAGE_SWITCHED;
            rail_store__gbr_stage_set(st, tid, sg);
        }
        if (sg == RAIL_GBR_STAGE_RETIRED) retired++;
    }
    st->migrated_count = (uint8_t)rail_store__popcnt64((uint64_t)(st->cutover_toc_mask & dfto_mask));
    st->retired_count  = retired;
}

static rail_err_t rail_store__gbr_load_locked(rail_store_t *store, rail_store_gbr_state_t *out)
{
    sqlite3_stmt *stmt;
    int           rc;

    memset(out, 0, sizeof(*out));
    rail_store__copy_str(out->authority_code, sizeof(out->authority_code), "DFTO");

    stmt = rail_store__cached_stmt(store, RAIL_STMT_GBR_STATE_GET,
        "SELECT authority_code, cutover_toc_mask, toc_stages_packed, updated_utc_ms "
        "FROM gbr_authority WHERE id = 1;");
    if (!stmt) return RAIL_ERR_DB;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        rail_store__copy_col_str(stmt, 0, out->authority_code, sizeof(out->authority_code));
        out->cutover_toc_mask  = (uint32_t)sqlite3_column_int64(stmt, 1);
        out->toc_stages_packed = (uint64_t)sqlite3_column_int64(stmt, 2);
        out->updated_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 3);
    } else if (rc != SQLITE_DONE) {
        rail_store__stmt_reset(stmt);
        return RAIL_ERR_DB;
    }
    rail_store__stmt_reset(stmt);
    rail_store__gbr_fill_counts(out);
    return RAIL_OK;
}

static bool rail_store__valid_authority_code(const char *s)
{
    size_t len;
    if (!s) return false;
    len = strlen(s);
    if (len < 2u || len > 15u) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-');
        if (!ok) return false;
    }
    return true;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_gbr_state_get(
    rail_store_t *store,
    rail_store_gbr_state_t *out)
{
    rail_err_t err;
    if (!store || !store->is_open || !out) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    err = rail_store__gbr_load_locked(store, out);
    rail_mutex_unlock(&store->mu);
    return err;
}

typedef enum rail_store__gbr_mut_mode {
    RAIL_GBR_MUT_NOVATION       = 0,
    RAIL_GBR_MUT_STAGE_ACTION   = 1,
    RAIL_GBR_MUT_LEGACY_CUTOVER = 2
} rail_store__gbr_mut_mode_t;

static rail_err_t rail_store__gbr_mutate(
    rail_store_t *store,
    rail_store__gbr_mut_mode_t mode,
    uint8_t toc_id,
    rail_gbr_toc_action_t action,
    bool legacy_migrated,
    const char *new_authority,
    const char *actor_tag,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out)
{
    sqlite3                *db;
    sqlite3_stmt           *stmt = NULL;
    bool                    in_tx = false;
    bool                    audit_wrote = false;
    rail_comp_audit_entry_t aentry;
    rail_store_gbr_state_t  st;
    char                    prev_auth[16];
    char                    evt_json[320];
    rail_gbr_toc_stage_t    old_stage = RAIL_GBR_STAGE_LEGACY;
    rail_gbr_toc_stage_t    new_stage = RAIL_GBR_STAGE_LEGACY;
    rail_buf_t              ebuf;
    rail_err_t              err = RAIL_OK;
    int                     rc;

    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    err = rail_store__gbr_load_locked(store, &st);
    if (err != RAIL_OK) goto err_rb;
    rail_store__copy_str(prev_auth, sizeof(prev_auth), st.authority_code);

    if (mode == RAIL_GBR_MUT_NOVATION) {
        rail_store__copy_str(st.authority_code, sizeof(st.authority_code), new_authority);
    } else if (mode == RAIL_GBR_MUT_STAGE_ACTION) {
        uint32_t bit = UINT32_C(1) << toc_id;
        old_stage = rail_store_gbr_toc_stage_get(&st, (uint32_t)toc_id);
        switch (action) {
            case RAIL_GBR_ACT_REVIEW:
                if (old_stage == RAIL_GBR_STAGE_SWITCHED || old_stage == RAIL_GBR_STAGE_RETIRED) {
                    err = RAIL_ERR_CONFLICT; goto err_rb;
                }
                new_stage = RAIL_GBR_STAGE_REVIEWED;
                st.cutover_toc_mask &= ~bit;
                break;
            case RAIL_GBR_ACT_TRIAL:
                if (old_stage == RAIL_GBR_STAGE_SWITCHED || old_stage == RAIL_GBR_STAGE_RETIRED) {
                    err = RAIL_ERR_CONFLICT; goto err_rb;
                }
                new_stage = RAIL_GBR_STAGE_TRIAL;
                st.cutover_toc_mask &= ~bit;
                break;
            case RAIL_GBR_ACT_SWITCH:
                if (old_stage == RAIL_GBR_STAGE_RETIRED) {
                    err = RAIL_ERR_CONFLICT; goto err_rb;
                }
                new_stage = RAIL_GBR_STAGE_SWITCHED;
                st.cutover_toc_mask |= bit;
                break;
            case RAIL_GBR_ACT_REVERT:
                if (old_stage != RAIL_GBR_STAGE_SWITCHED) {
                    err = RAIL_ERR_CONFLICT; goto err_rb;
                }
                new_stage = RAIL_GBR_STAGE_TRIAL;
                st.cutover_toc_mask &= ~bit;
                break;
            case RAIL_GBR_ACT_RETIRE:
                if (old_stage != RAIL_GBR_STAGE_SWITCHED) {
                    err = RAIL_ERR_CONFLICT; goto err_rb;
                }
                new_stage = RAIL_GBR_STAGE_RETIRED;
                st.cutover_toc_mask |= bit;
                break;
            default:
                err = RAIL_ERR_INVALID; goto err_rb;
        }
        rail_store__gbr_stage_set(&st, (uint32_t)toc_id, new_stage);
    } else {
        uint32_t bit = UINT32_C(1) << toc_id;
        old_stage = rail_store_gbr_toc_stage_get(&st, (uint32_t)toc_id);
        if (legacy_migrated) {
            if (old_stage == RAIL_GBR_STAGE_RETIRED) {
                new_stage = RAIL_GBR_STAGE_RETIRED;
            } else {
                new_stage = RAIL_GBR_STAGE_SWITCHED;
            }
            st.cutover_toc_mask |= bit;
        } else {
            if (old_stage == RAIL_GBR_STAGE_RETIRED) {
                err = RAIL_ERR_CONFLICT; goto err_rb;
            }
            new_stage = (old_stage == RAIL_GBR_STAGE_SWITCHED)
                            ? RAIL_GBR_STAGE_TRIAL
                            : RAIL_GBR_STAGE_LEGACY;
            st.cutover_toc_mask &= ~bit;
        }
        rail_store__gbr_stage_set(&st, (uint32_t)toc_id, new_stage);
    }

    st.updated_utc_ms = now_utc_ms;
    rail_store__gbr_fill_counts(&st);

    rc = sqlite3_prepare_v2(db,
        "INSERT INTO gbr_authority(id,authority_code,cutover_toc_mask,toc_stages_packed,updated_utc_ms) "
        "VALUES(1,?1,?2,?3,?4) "
        "ON CONFLICT(id) DO UPDATE SET authority_code=excluded.authority_code,"
        "cutover_toc_mask=excluded.cutover_toc_mask,"
        "toc_stages_packed=excluded.toc_stages_packed,"
        "updated_utc_ms=excluded.updated_utc_ms;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_text_safe(stmt, 1, st.authority_code);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)st.cutover_toc_mask);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)st.toc_stages_packed);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)st.updated_utc_ms);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    rail_buf_init(&ebuf, evt_json, sizeof(evt_json));
    if (mode == RAIL_GBR_MUT_NOVATION) {
        (void)rail_buf_printf(&ebuf,
            "{\"event\":\"authority_novation\",\"from\":\"%s\",\"to\":\"%s\","
            "\"migrated_count\":%u,\"retired_count\":%u,\"target_count\":%u}",
            prev_auth, st.authority_code,
            (unsigned)st.migrated_count, (unsigned)st.retired_count, (unsigned)st.target_count);
    } else if (mode == RAIL_GBR_MUT_STAGE_ACTION) {
        const rail_uk_toc_t *toc = rail_uk_toc_get((rail_uk_toc_id_t)toc_id);
        (void)rail_buf_printf(&ebuf,
            "{\"event\":\"toc_transition\",\"authority\":\"%s\",\"toc_id\":%u,\"toc_code\":\"%s\","
            "\"action\":\"%s\",\"from_stage\":\"%s\",\"to_stage\":\"%s\","
            "\"migrated_count\":%u,\"retired_count\":%u,\"target_count\":%u}",
            st.authority_code, (unsigned)toc_id, toc ? toc->entity_code : "",
            rail_store__gbr_action_name(action),
            rail_store__gbr_stage_name(old_stage),
            rail_store__gbr_stage_name(new_stage),
            (unsigned)st.migrated_count, (unsigned)st.retired_count, (unsigned)st.target_count);
    } else {
        const rail_uk_toc_t *toc = rail_uk_toc_get((rail_uk_toc_id_t)toc_id);
        (void)rail_buf_printf(&ebuf,
            "{\"event\":\"toc_cutover\",\"authority\":\"%s\",\"toc_id\":%u,\"toc_code\":\"%s\","
            "\"migrated\":%s,\"stage\":\"%s\",\"migrated_count\":%u,\"retired_count\":%u,\"target_count\":%u}",
            st.authority_code, (unsigned)toc_id, toc ? toc->entity_code : "",
            legacy_migrated ? "true" : "false",
            rail_store__gbr_stage_name(new_stage),
            (unsigned)st.migrated_count, (unsigned)st.retired_count, (unsigned)st.target_count);
    }
    (void)rail_buf_finish_cstr(&ebuf);

    /* Enqueue zero-PII "rail.gbr.governance" outbox event */
    {
        sqlite3_stmt *ostmt = rail_store__cached_stmt(store, RAIL_STMT_OUTBOX_INS,
            "INSERT INTO outbox_events(aggregate_type,aggregate_id,topic,partition_key,"
            "payload_json,created_utc_ms,published_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,0);");
        if (!ostmt) { err = RAIL_ERR_DB; goto err_rb; }
        (void)rail_store__bind_text_safe(ostmt, 1, "GBR_AUTHORITY");
        (void)rail_store__bind_text_safe(ostmt, 2, st.authority_code);
        (void)rail_store__bind_text_safe(ostmt, 3, "rail.gbr.governance");
        (void)rail_store__bind_text_safe(ostmt, 4, "GBR");
        (void)rail_store__bind_text_safe(ostmt, 5, evt_json);
        sqlite3_bind_int64(ostmt, 6, (sqlite3_int64)now_utc_ms);
        rc = sqlite3_step(ostmt);
        rail_store__stmt_reset(ostmt);
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    }

    /* Append signed hash-chained audit_log entry when audit key is bound */
    if (store->has_audit_key) {
        const char   *actor = (actor_tag && actor_tag[0] != '\0')
                                  ? actor_tag
                                  : ((mode == RAIL_GBR_MUT_NOVATION) ? "ops:gbr_novation" : "ops:gbr_cutover");
        err = rail_comp_audit_build(store->audit_hmac_key, store->last_audit_hash,
                                    store->next_audit_seq, now_utc_ms,
                                    RAIL_AUDIT_GOV_OVERSIGHT_QUERY, RAIL_OK,
                                    actor, strlen(actor), NULL,
                                    evt_json, strlen(evt_json), &aentry);
        if (err != RAIL_OK) goto err_rb;
        err = rail_store__insert_audit(store, &aentry);
        if (err != RAIL_OK) goto err_rb;
        audit_wrote = true;
    }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    if (audit_wrote) {
        memcpy(store->last_audit_hash, aentry.entry_hash, 32u);
        store->next_audit_seq = aentry.seq + 1u;
    }
    rail_mutex_unlock(&store->mu);
    if (out) *out = st;
    return RAIL_OK;

err_rb:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_gbr_toc_transition(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *toc_code,
    rail_gbr_toc_action_t action,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out_state)
{
    const rail_uk_toc_t *toc;
    uint32_t             dfto_mask = rail_uk_dfto_consolidation_mask();
    char                 actor[32];
    rail_buf_t           abuf;

    if (!store || !store->is_open || !toc_code || toc_code[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    if (!principal || principal->role != RAIL_OP_ROLE_CLEARING_ADMIN ||
        !rail_op_can_mutate(principal)) {
        return RAIL_ERR_DENIED;
    }
    toc = rail_uk_find_toc_by_code(toc_code);
    if (!toc || (uint32_t)toc->id >= 32u ||
        (dfto_mask & (UINT32_C(1) << (uint32_t)toc->id)) == 0u) {
        return RAIL_ERR_INVALID;
    }
    rail_buf_init(&abuf, actor, sizeof(actor));
    (void)rail_buf_printf(&abuf, "admin:%llu", (unsigned long long)principal->operator_id);
    (void)rail_buf_finish_cstr(&abuf);
    return rail_store__gbr_mutate(store, RAIL_GBR_MUT_STAGE_ACTION, (uint8_t)toc->id,
                                  action, false, NULL, actor, now_utc_ms, out_state);
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_gbr_toc_cutover(
    rail_store_t *store,
    uint8_t toc_id,
    bool migrated,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out)
{
    uint32_t dfto_mask = rail_uk_dfto_consolidation_mask();
    if (!store || !store->is_open || toc_id >= 32u ||
        (dfto_mask & (UINT32_C(1) << toc_id)) == 0u) {
        return RAIL_ERR_INVALID;
    }
    if (migrated) {
        return rail_store__gbr_mutate(store, RAIL_GBR_MUT_STAGE_ACTION, toc_id,
                                      RAIL_GBR_ACT_SWITCH, true, NULL, "ops:gbr_cutover",
                                      now_utc_ms, out);
    }
    return rail_store__gbr_mutate(store, RAIL_GBR_MUT_LEGACY_CUTOVER, toc_id,
                                  RAIL_GBR_ACT_REVERT, false, NULL, "ops:gbr_cutover",
                                  now_utc_ms, out);
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_gbr_novate_authority(
    rail_store_t *store,
    const char *new_authority,
    uint64_t now_utc_ms,
    rail_store_gbr_state_t *out)
{
    if (!store || !store->is_open || !rail_store__valid_authority_code(new_authority)) {
        return RAIL_ERR_INVALID;
    }
    return rail_store__gbr_mutate(store, RAIL_GBR_MUT_NOVATION, 0u, RAIL_GBR_ACT_REVIEW,
                                  false, new_authority, "ops:gbr_novation", now_utc_ms, out);
}

/* ========================================================================= */
/* 6E. ZERO-MEDICAL-PII ASYNC PASSENGER ASSIST CONFIRMATION (TABLE #26)      */
/* ========================================================================= */

static void rail_store__read_assist_row(sqlite3_stmt *stmt, rail_store_assist_t *rec)
{
    memset(rec, 0, sizeof(*rec));
    rail_store__copy_col_str(stmt, 0, rec->assist_ref, sizeof(rec->assist_ref));
    rec->booking_id = (uint64_t)sqlite3_column_int64(stmt, 1);
    (void)rail_store__copy_col_blob(stmt, 2, rec->subject_id, RAIL_COMP_UUID_LEN);
    rail_store__copy_col_str(stmt, 3, rec->origin_crs, sizeof(rec->origin_crs));
    rail_store__copy_col_str(stmt, 4, rec->dest_crs, sizeof(rec->dest_crs));
    rail_store__copy_col_str(stmt, 5, rec->toc_code, sizeof(rec->toc_code));
    rec->status                = (rail_assist_status_t)sqlite3_column_int(stmt, 6);
    rec->requested_utc_ms      = (uint64_t)sqlite3_column_int64(stmt, 7);
    rec->reply_deadline_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 8);
    rec->confirmed_utc_ms      = (uint64_t)sqlite3_column_int64(stmt, 9);
    rail_store__copy_col_str(stmt, 10, rec->staff_ref, sizeof(rec->staff_ref));
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_assist_create(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    uint64_t booking_id,
    const char *origin_crs,
    const char *dest_crs,
    const char *toc_code,
    uint64_t now_ms,
    uint64_t reply_timeout_ms,
    rail_store_assist_t *out_rec)
{
    uint64_t            t0;
    uint8_t             rnd[8];
    rail_store_assist_t rec;
    sqlite3_stmt       *stmt = NULL;
    size_t              toc_len;
    rail_err_t          err = RAIL_OK;
    int                 rc;

    if (!store || !store->is_open || !subject_id ||
        rail_store__is_all_zero(subject_id, RAIL_COMP_UUID_LEN) ||
        !origin_crs || strlen(origin_crs) != 3u ||
        !dest_crs || strlen(dest_crs) != 3u ||
        !toc_code || reply_timeout_ms == 0u) {
        return RAIL_ERR_INVALID;
    }
    toc_len = strlen(toc_code);
    if (toc_len < 2u || toc_len > 3u) return RAIL_ERR_INVALID;
    if (now_ms > UINT64_MAX - reply_timeout_ms) return RAIL_ERR_OVERFLOW;

    memset(&rec, 0, sizeof(rec));
    err = rail_csprng(rnd, sizeof(rnd));
    if (err != RAIL_OK) return err;
    memcpy(rec.assist_ref, "AST-", 4u);
    (void)rail_hex_encode(rnd, sizeof(rnd), rec.assist_ref + 4u, sizeof(rec.assist_ref) - 4u);
    rail_secure_zero(rnd, sizeof(rnd));

    rec.booking_id            = booking_id;
    memcpy(rec.subject_id, subject_id, RAIL_COMP_UUID_LEN);
    rail_store__copy_str(rec.origin_crs, sizeof(rec.origin_crs), origin_crs);
    rail_store__copy_str(rec.dest_crs, sizeof(rec.dest_crs), dest_crs);
    rail_store__copy_str(rec.toc_code, sizeof(rec.toc_code), toc_code);
    rec.status                = RAIL_ASSIST_PENDING;
    rec.requested_utc_ms      = now_ms;
    rec.reply_deadline_utc_ms = now_ms + reply_timeout_ms;
    rec.confirmed_utc_ms      = 0u;
    rec.staff_ref[0]          = '\0';

    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    stmt = rail_store__cached_stmt(store, RAIL_STMT_ASSIST_INS,
        "INSERT INTO assist_requests(assist_ref,booking_id,subject_id,origin_crs,dest_crs,"
        "toc_code,status,requested_utc_ms,reply_deadline_utc_ms,confirmed_utc_ms,staff_ref) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,'');");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }

    (void)rail_store__bind_text_safe(stmt, 1, rec.assist_ref);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)rec.booking_id);
    (void)rail_store__bind_blob_safe(stmt, 3, rec.subject_id, RAIL_COMP_UUID_LEN);
    (void)rail_store__bind_text_safe(stmt, 4, rec.origin_crs);
    (void)rail_store__bind_text_safe(stmt, 5, rec.dest_crs);
    (void)rail_store__bind_text_safe(stmt, 6, rec.toc_code);
    sqlite3_bind_int(stmt, 7, (int)rec.status);
    sqlite3_bind_int64(stmt, 8, (sqlite3_int64)rec.requested_utc_ms);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)rec.reply_deadline_utc_ms);

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_store__map_sqlite_err(rc);
    if (err == RAIL_OK && out_rec) *out_rec = rec;

done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_assist_confirm(
    rail_store_t *store,
    const rail_op_principal_t *principal,
    const char *assist_ref,
    const char *staff_ref,
    uint64_t now_ms,
    rail_store_assist_t *out_rec)
{
    uint64_t                t0;
    sqlite3                *db;
    sqlite3_stmt           *stmt = NULL;
    sqlite3_stmt           *ustmt = NULL;
    bool                    in_tx = false;
    bool                    audit_wrote = false;
    rail_store_assist_t     rec;
    rail_comp_audit_entry_t aentry;
    char                    evt_json[256];
    char                    actor[32];
    rail_buf_t              ebuf, abuf;
    rail_err_t              err = RAIL_OK;
    int                     rc;

    if (!store || !store->is_open || !assist_ref || assist_ref[0] == '\0' ||
        !staff_ref || staff_ref[0] == '\0' || strlen(staff_ref) >= sizeof(rec.staff_ref)) {
        return RAIL_ERR_INVALID;
    }
    if (!principal || !rail_op_can_mutate(principal)) return RAIL_ERR_DENIED;
    if (rail_comp_text_contains_pan(staff_ref, strlen(staff_ref))) return RAIL_ERR_DENIED;

    memset(&rec, 0, sizeof(rec));
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    db  = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto err_unlock;
    in_tx = true;

    stmt = rail_store__cached_stmt(store, RAIL_STMT_ASSIST_GET,
        "SELECT assist_ref,booking_id,subject_id,origin_crs,dest_crs,toc_code,"
        "status,requested_utc_ms,reply_deadline_utc_ms,confirmed_utc_ms,staff_ref "
        "FROM assist_requests WHERE assist_ref=?1;");
    if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
    (void)rail_store__bind_text_safe(stmt, 1, assist_ref);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto err_rb; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto err_rb; }
    rail_store__read_assist_row(stmt, &rec);
    rail_store__stmt_reset(stmt);
    stmt = NULL;

    err = rail_op_authorize_tenant(principal, rec.toc_code);
    if (err != RAIL_OK) goto err_rb;

    rec.status           = RAIL_ASSIST_CONFIRMED;
    rec.confirmed_utc_ms = now_ms;
    rail_store__copy_str(rec.staff_ref, sizeof(rec.staff_ref), staff_ref);

    rc = sqlite3_prepare_v2(db,
        "UPDATE assist_requests SET status=?1, confirmed_utc_ms=?2, staff_ref=?3 "
        "WHERE assist_ref=?4;",
        -1, &ustmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
    sqlite3_bind_int(ustmt, 1, (int)rec.status);
    sqlite3_bind_int64(ustmt, 2, (sqlite3_int64)rec.confirmed_utc_ms);
    (void)rail_store__bind_text_safe(ustmt, 3, rec.staff_ref);
    (void)rail_store__bind_text_safe(ustmt, 4, rec.assist_ref);
    rc = sqlite3_step(ustmt);
    sqlite3_finalize(ustmt);
    ustmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }

    /* Atomically insert zero-medical-PII passenger notification inside the same transaction */
    {
        char         notif_msg[128];
        rail_buf_t   nbuf;
        sqlite3_stmt *nstmt = NULL;

        rail_buf_init(&nbuf, notif_msg, sizeof(notif_msg));
        (void)rail_buf_printf(&nbuf,
            "Station assistance confirmed: staff confirmed for assist_ref %s at %s->%s",
            rec.assist_ref, rec.origin_crs, rec.dest_crs);
        (void)rail_buf_finish_cstr(&nbuf);

        rc = sqlite3_prepare_v2(db,
            "INSERT INTO passenger_notifications(subject_id,booking_id,route_train_date,kind,"
            "delay_min,repay_minor,currency,platform,reason_code,reason_text,"
            "ticket_acceptance_tocs,created_utc_ms,acked_utc_ms) "
            "VALUES(?1,?2,?3,?4,0,0,?5,'','ASSIST_CONF',?6,'',?7,0);",
            -1, &nstmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto err_rb; }
        (void)rail_store__bind_blob_safe(nstmt, 1, rec.subject_id, RAIL_COMP_UUID_LEN);
        sqlite3_bind_int64(nstmt, 2, (sqlite3_int64)rec.booking_id);
        (void)rail_store__bind_text_safe(nstmt, 3, rec.assist_ref);
        sqlite3_bind_int(nstmt, 4, (int)RAIL_NOTIF_ASSIST_CONFIRMED);
        sqlite3_bind_int(nstmt, 5, (int)RAIL_CCY_GBP);
        (void)rail_store__bind_text_safe(nstmt, 6, notif_msg);
        sqlite3_bind_int64(nstmt, 7, (sqlite3_int64)now_ms);
        rc = sqlite3_step(nstmt);
        sqlite3_finalize(nstmt);
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    }

    /* Zero-PII, zero-medical-data confirmation outbox event */
    rail_buf_init(&ebuf, evt_json, sizeof(evt_json));
    (void)rail_buf_printf(&ebuf,
        "{\"assist_ref\":\"%s\",\"toc\":\"%s\",\"origin\":\"%s\",\"dest\":\"%s\","
        "\"status\":\"CONFIRMED\",\"confirmed_utc_ms\":%llu}",
        rec.assist_ref, rec.toc_code, rec.origin_crs, rec.dest_crs,
        (unsigned long long)rec.confirmed_utc_ms);
    (void)rail_buf_finish_cstr(&ebuf);

    {
        sqlite3_stmt *ostmt = rail_store__cached_stmt(store, RAIL_STMT_OUTBOX_INS,
            "INSERT INTO outbox_events(aggregate_type,aggregate_id,topic,partition_key,"
            "payload_json,created_utc_ms,published_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,0);");
        if (!ostmt) { err = RAIL_ERR_DB; goto err_rb; }
        (void)rail_store__bind_text_safe(ostmt, 1, "PASSENGER_ASSIST");
        (void)rail_store__bind_text_safe(ostmt, 2, rec.assist_ref);
        (void)rail_store__bind_text_safe(ostmt, 3, "rail.assist.confirmed");
        (void)rail_store__bind_text_safe(ostmt, 4, rec.toc_code);
        (void)rail_store__bind_text_safe(ostmt, 5, evt_json);
        sqlite3_bind_int64(ostmt, 6, (sqlite3_int64)now_ms);
        rc = sqlite3_step(ostmt);
        rail_store__stmt_reset(ostmt);
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto err_rb; }
    }

    if (store->has_audit_key) {
        rail_buf_init(&abuf, actor, sizeof(actor));
        (void)rail_buf_printf(&abuf, "ops:%llu", (unsigned long long)principal->operator_id);
        (void)rail_buf_finish_cstr(&abuf);
        err = rail_comp_audit_build(store->audit_hmac_key, store->last_audit_hash,
                                    store->next_audit_seq, now_ms,
                                    RAIL_AUDIT_OP_EXPORT, RAIL_OK,
                                    actor, strlen(actor), NULL,
                                    evt_json, strlen(evt_json), &aentry);
        if (err != RAIL_OK) goto err_rb;
        err = rail_store__insert_audit(store, &aentry);
        if (err != RAIL_OK) goto err_rb;
        audit_wrote = true;
    }

    err = rail_store__tx_commit(store);
    if (err != RAIL_OK) goto err_rb;
    if (audit_wrote) {
        memcpy(store->last_audit_hash, aentry.entry_hash, 32u);
        store->next_audit_seq = aentry.seq + 1u;
    }
    rail_mutex_unlock(&store->mu);
    if (out_rec) *out_rec = rec;
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return RAIL_OK;

err_rb:
    rail_store__stmt_reset(stmt);
    if (ustmt) sqlite3_finalize(ustmt);
    if (in_tx) rail_store__tx_rollback(store);
err_unlock:
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_assist_get(
    rail_store_t *store,
    const uint8_t subject_id[RAIL_COMP_UUID_LEN],
    const char *assist_ref,
    uint64_t now_ms,
    rail_store_assist_t *out_rec)
{
    uint64_t            t0;
    sqlite3_stmt       *stmt = NULL;
    rail_store_assist_t rec;
    rail_err_t          err = RAIL_OK;
    int                 rc;

    if (!store || !store->is_open || !subject_id ||
        rail_store__is_all_zero(subject_id, RAIL_COMP_UUID_LEN) ||
        !assist_ref || assist_ref[0] == '\0' || !out_rec) {
        return RAIL_ERR_INVALID;
    }

    memset(out_rec, 0, sizeof(*out_rec));
    memset(&rec, 0, sizeof(rec));
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);

    stmt = rail_store__cached_stmt(store, RAIL_STMT_ASSIST_GET,
        "SELECT assist_ref,booking_id,subject_id,origin_crs,dest_crs,toc_code,"
        "status,requested_utc_ms,reply_deadline_utc_ms,confirmed_utc_ms,staff_ref "
        "FROM assist_requests WHERE assist_ref=?1;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, assist_ref);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        rail_store__read_assist_row(stmt, &rec);
        if (!rail_ct_equal(rec.subject_id, subject_id, RAIL_COMP_UUID_LEN)) {
            err = RAIL_ERR_NOT_FOUND;
        } else {
            if (rec.status == RAIL_ASSIST_PENDING && now_ms > rec.reply_deadline_utc_ms) {
                rec.status = RAIL_ASSIST_NO_REPLY;
            }
            *out_rec = rec;
            err      = RAIL_OK;
        }
    } else if (rc == SQLITE_DONE) {
        err = RAIL_ERR_NOT_FOUND;
    } else {
        err = RAIL_ERR_DB;
    }

done:
    rail_store__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}


/* ---- Component 2 Enterprise Integration Layer: Webhooks + Backoff/DLQ State Machine ---- */

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_webhook_register(
    rail_store_t *store,
    const char *service_kind,
    const char *endpoint_url,
    const char *topic_filter,
    uint32_t max_retries,
    uint64_t now_utc_ms,
    rail_store_webhook_sub_t *out_sub)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err  = RAIL_OK;
    uint32_t      mret = (max_retries == 0u) ? 3u : ((max_retries > 8u) ? 8u : max_retries);
    const char   *tfil = (topic_filter && topic_filter[0] != '\0') ? topic_filter : "*";
    int           rc;

    if (!store || !store->is_open || !service_kind || service_kind[0] == '\0' ||
        !endpoint_url || endpoint_url[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO enterprise_webhooks(service_kind,endpoint_url,topic_filter,max_retries,"
        "active,delivered_count,dlq_count,last_error_code,created_utc_ms) "
        "VALUES(?1,?2,?3,?4,1,0,0,'',?5) "
        "ON CONFLICT(endpoint_url) DO UPDATE SET "
        "service_kind=excluded.service_kind, topic_filter=excluded.topic_filter, "
        "max_retries=excluded.max_retries, active=1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_store__bind_text_safe(stmt, 1, service_kind);
    (void)rail_store__bind_text_safe(stmt, 2, endpoint_url);
    (void)rail_store__bind_text_safe(stmt, 3, tfil);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)mret);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)now_utc_ms);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto done; }
    sqlite3_finalize(stmt);
    stmt = NULL;

    if (out_sub) {
        memset(out_sub, 0, sizeof(*out_sub));
        rc = sqlite3_prepare_v2(db,
            "SELECT sub_id,service_kind,endpoint_url,topic_filter,max_retries,active,"
            "delivered_count,dlq_count,last_error_code,created_utc_ms "
            "FROM enterprise_webhooks WHERE endpoint_url=?1;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
        (void)rail_store__bind_text_safe(stmt, 1, endpoint_url);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            out_sub->sub_id = (uint64_t)sqlite3_column_int64(stmt, 0);
            rail_store__copy_col_str(stmt, 1, out_sub->service_kind, sizeof(out_sub->service_kind));
            rail_store__copy_col_str(stmt, 2, out_sub->endpoint_url, sizeof(out_sub->endpoint_url));
            rail_store__copy_col_str(stmt, 3, out_sub->topic_filter, sizeof(out_sub->topic_filter));
            out_sub->max_retries     = (uint32_t)sqlite3_column_int64(stmt, 4);
            out_sub->active          = (sqlite3_column_int(stmt, 5) != 0);
            out_sub->delivered_count = (uint64_t)sqlite3_column_int64(stmt, 6);
            out_sub->dlq_count       = (uint64_t)sqlite3_column_int64(stmt, 7);
            rail_store__copy_col_str(stmt, 8, out_sub->last_error_code, sizeof(out_sub->last_error_code));
            out_sub->created_utc_ms  = (uint64_t)sqlite3_column_int64(stmt, 9);
        }
    }
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_webhook_list(
    rail_store_t *store,
    rail_store_webhook_sub_t *out_subs,
    size_t max_subs,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n    = 0u;
    rail_err_t    err  = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_count || (max_subs > 0u && !out_subs)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT sub_id,service_kind,endpoint_url,topic_filter,max_retries,active,"
        "delivered_count,dlq_count,last_error_code,created_utc_ms "
        "FROM enterprise_webhooks ORDER BY sub_id ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    rc = SQLITE_DONE;
    while (n < max_subs && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_webhook_sub_t *s = &out_subs[n];
        memset(s, 0, sizeof(*s));
        s->sub_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        rail_store__copy_col_str(stmt, 1, s->service_kind, sizeof(s->service_kind));
        rail_store__copy_col_str(stmt, 2, s->endpoint_url, sizeof(s->endpoint_url));
        rail_store__copy_col_str(stmt, 3, s->topic_filter, sizeof(s->topic_filter));
        s->max_retries     = (uint32_t)sqlite3_column_int64(stmt, 4);
        s->active          = (sqlite3_column_int(stmt, 5) != 0);
        s->delivered_count = (uint64_t)sqlite3_column_int64(stmt, 6);
        s->dlq_count       = (uint64_t)sqlite3_column_int64(stmt, 7);
        rail_store__copy_col_str(stmt, 8, s->last_error_code, sizeof(s->last_error_code));
        s->created_utc_ms  = (uint64_t)sqlite3_column_int64(stmt, 9);
        n++;
    }
    if (n < max_subs && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_outbox_record_delivery(
    rail_store_t *store,
    uint64_t event_id,
    uint64_t sub_id,
    bool success,
    const char *err_code_or_null,
    uint32_t max_retries,
    uint64_t now_utc_ms,
    bool *out_moved_to_dlq,
    uint64_t *out_next_retry_ms)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err  = RAIL_OK;
    bool          in_tx = false;
    bool          to_dlq = false;
    uint64_t      next_ms = 0u;
    uint32_t      mret = (max_retries == 0u) ? 3u : ((max_retries > 8u) ? 8u : max_retries);
    const char   *ec   = (err_code_or_null && err_code_or_null[0] != '\0') ? err_code_or_null : "HTTP_503";
    int           rc;

    if (out_moved_to_dlq) *out_moved_to_dlq = false;
    if (out_next_retry_ms) *out_next_retry_ms = 0u;
    if (!store || !store->is_open || event_id == 0u) return RAIL_ERR_INVALID;

    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    err = rail_store__tx_begin(store);
    if (err != RAIL_OK) goto done;
    in_tx = true;

    if (success) {
        rc = sqlite3_prepare_v2(db,
            "UPDATE outbox_events SET published_utc_ms=?1, dlq_utc_ms=0, dlq_reason='' "
            "WHERE event_id=?2;",
            -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)(now_utc_ms > 0u ? now_utc_ms : 1u));
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)event_id);
        rc = sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto done; }
        if (sqlite3_changes(db) == 0) { err = RAIL_ERR_NOT_FOUND; goto done; }
        if (sub_id > 0u) {
            rc = sqlite3_prepare_v2(db,
                "UPDATE enterprise_webhooks SET delivered_count=delivered_count+1, "
                "last_error_code='' WHERE sub_id=?1;",
                -1, &stmt, NULL);
            if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
            sqlite3_bind_int64(stmt, 1, (sqlite3_int64)sub_id);
            (void)sqlite3_step(stmt);
            sqlite3_finalize(stmt);
            stmt = NULL;
        }
    } else {
        uint32_t cur_ret = 0u;
        rc = sqlite3_prepare_v2(db, "SELECT retry_count FROM outbox_events WHERE event_id=?1;",
                                -1, &stmt, NULL);
        if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)event_id);
        rc = sqlite3_step(stmt);
        if (rc != SQLITE_ROW) { err = (rc == SQLITE_DONE) ? RAIL_ERR_NOT_FOUND : RAIL_ERR_DB; goto done; }
        cur_ret = (uint32_t)sqlite3_column_int64(stmt, 0) + 1u;
        sqlite3_finalize(stmt);
        stmt = NULL;

        if (cur_ret >= mret) {
            to_dlq = true;
            rc = sqlite3_prepare_v2(db,
                "UPDATE outbox_events SET retry_count=?1, dlq_utc_ms=?2, dlq_reason=?3 "
                "WHERE event_id=?4;",
                -1, &stmt, NULL);
            if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
            sqlite3_bind_int64(stmt, 1, (sqlite3_int64)cur_ret);
            sqlite3_bind_int64(stmt, 2, (sqlite3_int64)(now_utc_ms > 0u ? now_utc_ms : 1u));
            (void)rail_store__bind_text_safe(stmt, 3, ec);
            sqlite3_bind_int64(stmt, 4, (sqlite3_int64)event_id);
            rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt);
            stmt = NULL;
            if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto done; }
            if (sub_id > 0u) {
                rc = sqlite3_prepare_v2(db,
                    "UPDATE enterprise_webhooks SET dlq_count=dlq_count+1, last_error_code=?1 "
                    "WHERE sub_id=?2;",
                    -1, &stmt, NULL);
                if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
                (void)rail_store__bind_text_safe(stmt, 1, ec);
                sqlite3_bind_int64(stmt, 2, (sqlite3_int64)sub_id);
                (void)sqlite3_step(stmt);
                sqlite3_finalize(stmt);
                stmt = NULL;
            }
        } else {
            uint64_t shift = (cur_ret > 6u) ? 6u : (uint64_t)cur_ret;
            uint64_t delay = UINT64_C(1000) << shift; /* 2s, 4s, 8s, 16s... */
            next_ms = (now_utc_ms <= UINT64_MAX - delay) ? (now_utc_ms + delay) : UINT64_MAX;
            rc = sqlite3_prepare_v2(db,
                "UPDATE outbox_events SET retry_count=?1, next_retry_utc_ms=?2 WHERE event_id=?3;",
                -1, &stmt, NULL);
            if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
            sqlite3_bind_int64(stmt, 1, (sqlite3_int64)cur_ret);
            sqlite3_bind_int64(stmt, 2, (sqlite3_int64)next_ms);
            sqlite3_bind_int64(stmt, 3, (sqlite3_int64)event_id);
            rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt);
            stmt = NULL;
            if (rc != SQLITE_DONE) { err = rail_store__map_sqlite_err(rc); goto done; }
            if (sub_id > 0u) {
                rc = sqlite3_prepare_v2(db,
                    "UPDATE enterprise_webhooks SET last_error_code=?1 WHERE sub_id=?2;",
                    -1, &stmt, NULL);
                if (rc == SQLITE_OK) {
                    (void)rail_store__bind_text_safe(stmt, 1, ec);
                    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)sub_id);
                    (void)sqlite3_step(stmt);
                    sqlite3_finalize(stmt);
                    stmt = NULL;
                }
            }
        }
    }

    err = rail_store__tx_commit(store);
    if (err == RAIL_OK) {
        in_tx = false;
        if (out_moved_to_dlq) *out_moved_to_dlq = to_dlq;
        if (out_next_retry_ms) *out_next_retry_ms = next_ms;
    }
done:
    if (stmt) sqlite3_finalize(stmt);
    if (in_tx) rail_store__tx_rollback(store);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_outbox_dlq_list(
    rail_store_t *store,
    rail_store_outbox_event_t *out_events,
    size_t max_events,
    size_t *out_count)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    size_t        n    = 0u;
    rail_err_t    err  = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !out_count || (max_events > 0u && !out_events)) {
        return RAIL_ERR_INVALID;
    }
    *out_count = 0u;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "SELECT event_id,aggregate_type,aggregate_id,topic,partition_key,payload_json,"
        "created_utc_ms,published_utc_ms,retry_count,next_retry_utc_ms,dlq_utc_ms,dlq_reason "
        "FROM outbox_events WHERE dlq_utc_ms>0 ORDER BY dlq_utc_ms DESC, event_id DESC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    rc = SQLITE_DONE;
    while (n < max_events && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rail_store_outbox_event_t *ev = &out_events[n];
        memset(ev, 0, sizeof(*ev));
        ev->event_id = (uint64_t)sqlite3_column_int64(stmt, 0);
        rail_store__copy_col_str(stmt, 1, ev->aggregate_type, sizeof(ev->aggregate_type));
        rail_store__copy_col_str(stmt, 2, ev->aggregate_id, sizeof(ev->aggregate_id));
        rail_store__copy_col_str(stmt, 3, ev->topic, sizeof(ev->topic));
        rail_store__copy_col_str(stmt, 4, ev->partition_key, sizeof(ev->partition_key));
        rail_store__copy_col_str(stmt, 5, ev->payload_json, sizeof(ev->payload_json));
        ev->created_utc_ms    = (uint64_t)sqlite3_column_int64(stmt, 6);
        ev->published_utc_ms  = (uint64_t)sqlite3_column_int64(stmt, 7);
        ev->retry_count       = (uint32_t)sqlite3_column_int64(stmt, 8);
        ev->next_retry_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 9);
        ev->dlq_utc_ms        = (uint64_t)sqlite3_column_int64(stmt, 10);
        rail_store__copy_col_str(stmt, 11, ev->dlq_reason, sizeof(ev->dlq_reason));
        n++;
    }
    if (n < max_events && rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto done; }
    *out_count = n;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_outbox_dlq_replay(
    rail_store_t *store, uint64_t event_id)
{
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err  = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || event_id == 0u) return RAIL_ERR_INVALID;
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;
    rc = sqlite3_prepare_v2(db,
        "UPDATE outbox_events SET published_utc_ms=0, retry_count=0, "
        "next_retry_utc_ms=0, dlq_utc_ms=0, dlq_reason='' WHERE event_id=?1 AND dlq_utc_ms>0;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)event_id);
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) err = rail_store__map_sqlite_err(rc);
    else if (sqlite3_changes(db) == 0) err = RAIL_ERR_NOT_FOUND;
done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}


#undef RAIL_STORE__BK_COLS
#undef RAIL_STORE__MOB_ACCT_COLS

#endif /* RAIL_STORAGE_SQLITE_IMPL_DONE */
#endif /* RAIL_STORAGE_SQLITE_IMPLEMENTATION */
