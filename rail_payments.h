/*
 * rail_payments.h - Layer L4b Pure ISO C11 STB Single-Header Multi-PSP Payment Engine,
 * Double-Entry RSP Clearing, RSP Aztec eTicket Verifier & Unit Economics Auditor.
 *
 * UK/European Train Ticket Booking & Contactless Transit Platform (1B tx/day).
 *
 * Hardened Guiding-Star Architecture (Carmack + Torvalds + Sweeney):
 *   1. PCI-DSS v4.0.1 CDE Trust Boundary delegated strictly to "rail_pci_vault.h" (L4a):
 *      - Zero raw PAN/CVV types or CDE decryption paths in this orchestrator module;
 *        consumes opaque vault_token_id, par_hash, and single-use TAVV/DSRP cryptograms.
 *   2. 4-PSP Active-Active Redundant Orchestrator (Adyen, Worldpay/FIS, Stripe, Checkout.com)
 *      - Single-word _Atomic(uint64_t) CAS circuit breaker (cb_state|backoff|inflight|ok|epoch)
 *      - Cache-line-split read-mostly CB control vs write-hot telemetry + packed 60s window
 *      - Pure read-only route ranking (zero HALF_OPEN probe leaks on unused backups!)
 *      - 2-level HMAC-SHA256 idempotency + atomic intent claim row + PENDING_3DS replay +
 *        EOD replay fence + 400ms ambiguous-timeout re-query + circular RECONCILE_VOID ring
 *        backed by durable SQLite outbox_events for simulated PSP retries
 *      - Hard-decline zero-retry (ISO 04/14/41/43/59, Visa Cat 1, MC MAC 03/21)
 *      - PSD2 / UK FCA SCA 3DS2 (with funding preservation) + RTS Art. 12 Contactless MIT
 *   3. Double-Entry Financial Ledger & Carrier/Railway-Owner RSP Clearing
 *      - Strict rail_money_t (int64_t pence/cents), ZERO floats, ZERO hot-path malloc
 *      - Portable zero-intrinsic AVX2/NEON/RVV auto-vectorized balance & payout reducers
 *      - Penny-exact Carrier + Railway Owners (NR VUC+ICC, H1, HXI, ET) + SFO + TSA + PSP
 *      - Post-commit RAM balance updates + full-table restart hydration (GBP/EUR split)
 *      - Anti-fraud refund block on already-scanned/refunded/cancelled bookings
 *      - Full content-addressed SHA-256 T+1 payout manifests & GBR unit-economics auditor
 *   4. Signed UK RSP Aztec eTicket / 11-char UTN Issuer & Anti-Replay Gate Verifier
 *
 * Acyclic DAG: includes ONLY "rail_core.h", "rail_uk_data.h", "rail_compliance.h",
 *              "rail_storage_sqlite.h", and "rail_pci_vault.h".
 *              Zero <windows.h>, <openssl/ssl.h>, or <sqlite3.h>.
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_payments.h"
 *   In EXACTLY ONE .c file:   #define RAIL_PAYMENTS_IMPLEMENTATION
 *                             #include "rail_payments.h"
 */

#ifndef RAIL_PAYMENTS_H
#define RAIL_PAYMENTS_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"
#include "rail_storage_sqlite.h"
#include "rail_pci_vault.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, CAPACITY BOUNDS & ENUMERATIONS                              */
/* ========================================================================= */

#define RAIL_PAY_SIM_TX_CAP              2048u
#define RAIL_PAY_VOID_QUEUE_CAP          1024u
#define RAIL_PAY_AMBIGUOUS_REQUERY_MS    400u
#define RAIL_PAY_CB_OPEN_BASE_MS         UINT64_C(10000)
#define RAIL_PAY_CB_OPEN_MAX_MS          UINT64_C(120000)
#define RAIL_PAY_CB_WINDOW_MS            UINT64_C(60000)
#define RAIL_PAY_CB_ERR_TRIP_BPS         1500u
#define RAIL_PAY_CB_LATENCY_TRIP_US      UINT64_C(2500000)
#define RAIL_PAY_CB_CONSEC_FAIL_TRIP     5u
#define RAIL_PAY_CB_MIN_WINDOW_SAMPLES   20u
#define RAIL_PAY_CB_HALF_OPEN_PROBES     5u
#define RAIL_PAY_CB_HALF_OPEN_PASS_REQ   4u
#define RAIL_PAY_DEBT_MAX_14D            6u  /* Visa MTT 6-in-14-day transit cap */
#define RAIL_PAY_DEBT_MAX_30D            15u /* Scheme 30-day hard retry cap     */
#define RAIL_PAY_CHARGEBACK_FEE_MINOR    1500 /* GBP 15.00 / EUR 15.00 scheme fee */
#define RAIL_PAY_UTN_LEN                 11u  /* Standard 11-char UK RSP UTN      */

typedef enum rail_psp_cb_state {
    RAIL_PSP_CB_CLOSED    = 0,
    RAIL_PSP_CB_OPEN      = 1,
    RAIL_PSP_CB_HALF_OPEN = 2
} rail_psp_cb_state_t;

typedef enum rail_psp_fault_mode {
    RAIL_PSP_FAULT_NONE              = 0, /* Normal healthy processing                  */
    RAIL_PSP_FAULT_HTTP_5XX          = 1, /* Confirmed 503 transient -> failover        */
    RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT = 2, /* Timeout w/ secret auth -> auto-void fence  */
    RAIL_PSP_FAULT_SOFT_DECLINE      = 3, /* ISO 51 NSF soft decline                    */
    RAIL_PSP_FAULT_HARD_DECLINE      = 4, /* ISO 43 stolen / Visa Cat 1 -> zero retry   */
    RAIL_PSP_FAULT_SCA_REQUIRED      = 5, /* ISO 1A/65 issuer demands 3DS2 step-up      */
    RAIL_PSP_FAULT_SOFT_ISSUER       = 6  /* ISO 05 Do Not Honor / MC MAC 24 (no CB!)   */
} rail_psp_fault_mode_t;

typedef enum rail_pay_channel {
    RAIL_PAY_CH_ECOM_3DS2_GBP = 0, /* UK web/mobile 3DS2 (4-PSP weighted active-active) */
    RAIL_PAY_CH_ECOM_3DS2_EUR = 1, /* EEA/Eurostar EUR (Adyen/Checkout/Stripe)          */
    RAIL_PAY_CH_TRANSIT_CEMV  = 2, /* Contactless PAYG EOD (Worldpay -> Adyen -> ...)   */
    RAIL_PAY_CH_TRANSIT_DEBT  = 3  /* Contactless Debt Recovery MIT (scheme-capped)     */
} rail_pay_channel_t;

typedef enum rail_sca_mode {
    RAIL_SCA_3DS2_FRICTIONLESS          = 0,
    RAIL_SCA_3DS2_CHALLENGE             = 1,
    RAIL_SCA_EXEMPT_LOW_VALUE           = 2, /* <= 3000 minor units (GBP 30 / EUR 30) */
    RAIL_SCA_EXEMPT_TRA                 = 3, /* <= 10000 minor units (TRA Art. 18)    */
    RAIL_SCA_EXEMPT_RTS_ART12_TRANSIT   = 4  /* Unattended transport terminal / MIT   */
} rail_sca_mode_t;

typedef enum rail_decline_class {
    RAIL_DECLINE_NONE               = 0,
    RAIL_DECLINE_PSP_TRANSIENT      = 1, /* 5xx, timeout, ISO 91/96 -> failover       */
    RAIL_DECLINE_SCA_REQUIRED       = 2, /* ISO 1A/65 -> step-up 3DS2                 */
    RAIL_DECLINE_SOFT_RETRYABLE     = 3, /* ISO 05 non-Cat1, MC MAC 24..30            */
    RAIL_DECLINE_INSUFFICIENT_FUNDS = 4, /* ISO 51 -> stop e-comm; hotlist+debt PAYG  */
    RAIL_DECLINE_HARD_NEVER_RETRY   = 5  /* ISO 04/14/41/43/59, Visa Cat 1, MC 03/21  */
} rail_decline_class_t;

typedef enum rail_chargeback_stage {
    RAIL_CB_STAGE_OPENED = 1, /* Dispute opened + scheme dispute fee debited */
    RAIL_CB_STAGE_WON    = 2, /* 3DS2 representment won -> funds restored    */
    RAIL_CB_STAGE_LOST   = 3  /* Dispute lost -> TOC / loss expense debited  */
} rail_chargeback_stage_t;

/* ========================================================================= */
/* 2. LOCK-FREE PER-PSP HEALTH, CIRCUIT BREAKER & ORCHESTRATOR ENGINE        */
/* ========================================================================= */

typedef struct rail_psp_profile {
    rail_psp_id_t psp_id;
    const char   *code;
    const char   *display_name;
    const char   *idem_header;
    uint16_t      debit_fee_bps;       /* UK/EEA consumer debit IC++ bps    */
    uint16_t      credit_fee_bps;      /* UK/EEA consumer credit IC++ bps   */
    uint16_t      corp_fee_bps;        /* Corporate / inter-regional bps    */
    rail_money_t  fixed_fee_minor;     /* Per-tx fixed acquiring fee (p/c)  */
    uint32_t      ecom_weight;         /* Smooth active-active base weight  */
    int32_t       channel_affinity[4]; /* Routing affinity per channel      */
    uint64_t      sim_base_latency_us;
} rail_psp_profile_t;

/*
 * Cache-line-split lock-free per-PSP health & single-word CAS circuit breaker.
 * Cache line 0: Read-mostly FSM control word (cb_word packs state|backoff|inflight|ok|epoch).
 * Cache line 1: Write-hot telemetry counters & packed 60s sliding window (zero false sharing).
 */
typedef struct rail_psp_health {
    /* --- Cache Line 0: Read-mostly circuit breaker & fault control --- */
    RAIL_CACHELINE_ALIGN rail_psp_id_t psp_id;
    _Atomic(uint64_t) cb_word;            /* Single-CAS FSM: state|backoff|inflight|ok|epoch */
    _Atomic(uint64_t) open_until_ms;
    _Atomic(uint32_t) cb_state;           /* Mirrored shadow of cb_word state                */
    _Atomic(uint32_t) backoff_level;      /* Mirrored shadow of cb_word backoff_lvl          */
    _Atomic(uint32_t) fault_mode;         /* rail_psp_fault_mode_t                           */
    _Atomic(uint32_t) manual_force_open;
    _Atomic(uint64_t) cb_epoch;           /* Mirrored shadow of cb_word epoch                */

    /* --- Cache Line 1: Write-hot per-tx counters & packed 60s window --- */
    RAIL_CACHELINE_ALIGN _Atomic(uint32_t) consec_sys_fail;
    _Atomic(uint32_t) half_open_inflight; /* Mirrored shadow of cb_word inflight             */
    _Atomic(uint32_t) half_open_success;  /* Mirrored shadow of cb_word ok                   */
    _Atomic(uint64_t) ewma_latency_us;    /* Fixed-point integer EWMA (1/8), wrap-safe       */
    _Atomic(uint64_t) total_requests;
    _Atomic(uint64_t) total_sys_errors;
    _Atomic(uint64_t) total_auth_attempts;
    _Atomic(uint64_t) total_auth_approvals;
    _Atomic(uint64_t) total_failovers_out;
    _Atomic(uint64_t) total_ambig_voids;
    _Atomic(uint64_t) window_start_ms;
    _Atomic(uint64_t) window_req_err;     /* Packed (reqs:32 << 32) | errs:32 (race-free!)   */
    _Atomic(uint64_t) window_auth_att_ok; /* Packed (att:32  << 32) | ok:32   (race-free!)   */
} rail_psp_health_t;

/* Simulated upstream PSP tx log with atomic state flags for wait-free TSan-clean inspection */
typedef struct rail_pay_sim_tx {
    _Atomic(uint64_t) booking_id;
    rail_psp_id_t     psp_id;
    char              psp_idem_key[40];
    char              psp_tx_ref[48];
    rail_money_t      amount_minor;
    _Atomic(bool)     authorized;
    _Atomic(bool)     captured;
    _Atomic(bool)     voided;
    _Atomic(bool)     refunded;
    _Atomic(bool)     timeout_hidden;
} rail_pay_sim_tx_t;

/* Pending ambiguous-timeout auto-void reconciliation job (circular ring entry) */
typedef struct rail_pay_void_job {
    uint64_t      booking_id;
    rail_psp_id_t psp_id;
    char          psp_idem_key[40];
    char          psp_tx_ref[48];
    uint64_t      outbox_event_id;
    uint64_t      queued_utc_ms;
    bool          active;
} rail_pay_void_job_t;

/* Materialized per-entity T+1 clearing balances across all 28 UK rail entities */
typedef struct rail_pay_entity_balances {
    RAIL_CACHELINE_ALIGN rail_money_t carrier_credits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t infra_credits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t sfo_credits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t maltese_credits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t refund_debits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t delay_repay_debits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t chargeback_debits[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN uint64_t     tx_counts[RAIL_UK_ENTITY_COUNT];
    rail_money_t                      total_psp_fees;
    rail_money_t                      total_retail_comm;
} rail_pay_entity_balances_t;

/* Top-level Multi-PSP Payment & RSP Clearing Engine (zero hidden globals!) */
typedef struct rail_pay_engine {
    uint64_t                   node_id;
    rail_store_t              *store;
    const rail_comp_kek_ring_t *kek_ring;
    rail_pay_vault_t          *vault;
    rail_mutex_t               mu;
    uint8_t                    idem_hmac_key[32];
    uint8_t                    eticket_hmac_key[32];
    rail_psp_health_t          health[RAIL_PSP_COUNT];
    RAIL_CACHELINE_ALIGN _Atomic(uint64_t) next_payment_id;
    _Atomic(uint32_t)          sim_tx_count;
    uint32_t                   sim_tx_cursor;
    rail_pay_sim_tx_t          sim_txs[RAIL_PAY_SIM_TX_CAP];
    /* Circular bounded ring for pending ambiguous-timeout auto-voids (fail-closed!) */
    uint32_t                   void_head;
    uint32_t                   void_tail;
    uint32_t                   void_pending;
    rail_pay_void_job_t        void_jobs[RAIL_PAY_VOID_QUEUE_CAP];
    rail_pay_entity_balances_t balances_gbp;
    rail_pay_entity_balances_t balances_eur;
    bool                       initialized;
} rail_pay_engine_t;

/* ========================================================================= */
/* 4. PAYMENT, SETTLEMENT, DELAY REPAY, CHARGEBACK & ETICKET DTOs            */
/* ========================================================================= */

typedef struct rail_pay_charge_req {
    uint64_t            booking_id;
    uint32_t            attempt_group;
    rail_money_t        amount_minor;
    rail_currency_t     currency;
    rail_pay_channel_t  channel;
    char                vault_token_id[36];
    rail_card_funding_t funding;
    bool                require_3ds_challenge; /* Force 3DS2 challenge step       */
    bool                three_ds_verified;     /* True if challenge already done  */
    uint64_t            velocity_key_hash;     /* Optional caller/card risk key   */
} rail_pay_charge_req_t;

typedef struct rail_pay_charge_res {
    rail_err_t           err;
    rail_payment_state_t state;
    rail_psp_id_t        psp_used;
    rail_sca_mode_t      sca_mode;
    rail_decline_class_t decline_class;
    uint16_t             iso8583_code;
    uint8_t              attempts_made;
    uint8_t              failovers_occurred;
    bool                 idempotent_replay;
    bool                 ambiguous_void_queued;
    bool                 enter_debt_recovery;
    bool                 add_to_hotlist;
    bool                 retry_allowed;
    rail_money_t         psp_fee_minor;
    char                 intent_idem_key[65];
    char                 psp_idem_key[40];
    char                 psp_tx_ref[48];
    char                 acs_challenge_token[48]; /* Non-empty if PENDING_3DS */
    rail_pay_cryptogram_t cryptogram_used;
} rail_pay_charge_res_t;

typedef struct rail_pay_settlement_req {
    uint64_t                booking_id;
    uint32_t                settlement_batch_id;
    rail_money_t            gross_fare_minor;
    rail_currency_t         currency;
    rail_psp_id_t           psp_used;
    rail_card_funding_t     card_funding;
    rail_uk_sales_channel_t sales_channel;
    uint16_t                corridor_id;
    char                    origin_crs[4];
    char                    dest_crs[4];
    uint8_t                 channel_code;   /* 1=BOOKED_ONLINE, 2=CONTACTLESS_PAYG */
    uint8_t                 fare_band;      /* 1=ADV, 2=OFFPEAK, 3=ANYTIME, 4=PAYG */
    uint8_t                 railcard_id;    /* rail_uk_railcard_id_t (zero PII)    */
    bool                    is_peak;
    bool                    is_interavailable;
    bool                    is_season;
    bool                    has_maltese_cross;
    bool                    disruption_override;
    rail_uk_toc_id_t        disruption_carrying_toc;
    uint16_t                disruption_divert_bps;
    uint8_t                 leg_count;
    rail_uk_settle_leg_t    legs[RAIL_UK_MAX_JOURNEY_LEGS];
    char                    idempotency_key[65];
    const rail_eticket_t   *split_tickets;  /* Borrowed until the sale commits. */
    uint8_t                 split_count;
} rail_pay_settlement_req_t;

typedef struct rail_pay_settlement_res {
    uint64_t                journal_id;
    uint64_t                outbox_event_id;
    rail_money_t            psp_fee_minor;
    rail_uk_settle_result_t split;
} rail_pay_settlement_res_t;

typedef struct rail_pay_delay_repay_req {
    uint64_t               booking_id;
    uint32_t               settlement_batch_id;
    uint8_t                subject_id[RAIL_COMP_UUID_LEN];
    char                   responsible_toc_code[4];
    uint16_t               corridor_id;
    char                   origin_crs[4];
    char                   dest_crs[4];
    uint8_t                fare_band;
    uint8_t                railcard_id;
    bool                   is_peak;
    rail_delay_repay_req_t dr_req;
    char                   idempotency_key[65];
} rail_pay_delay_repay_req_t;

typedef struct rail_pay_delay_repay_res {
    rail_delay_repay_res_t dr_res;
    uint64_t               journal_id;
} rail_pay_delay_repay_res_t;

typedef struct rail_pay_refund_req {
    uint64_t        booking_id;
    rail_psp_id_t   original_psp;
    char            primary_toc_code[4];
    rail_money_t    refund_minor;
    rail_money_t    original_gross_minor;
    rail_currency_t currency;
    bool            full_refund;
    bool            disruption_override; /* Allows abandoned-journey refund if scanned */
    bool            issuance_recovery;   /* Only pending or unclear issuance may be recovered. */
    char            idempotency_key[65];
} rail_pay_refund_req_t;

typedef struct rail_pay_chargeback_req {
    uint64_t                booking_id;
    rail_psp_id_t           original_psp;
    char                    primary_toc_code[4];
    rail_chargeback_stage_t stage;
    rail_money_t            disputed_minor;
    rail_money_t            dispute_fee_minor; /* 0 -> default RAIL_PAY_CHARGEBACK_FEE_MINOR */
    rail_currency_t         currency;
    char                    idempotency_key[65];
} rail_pay_chargeback_req_t;

/* ========================================================================= */
/* 5. PUBLIC API DECLARATIONS (WITH KERNEL-DOC CONTRACTS)                    */
/* ========================================================================= */

/**
 * rail_psp_profile_get - Lookup immutable .rodata profile for one of the 4 Tier-1 PSPs.
 *
 * Purpose/WHY: Exposes IC++ basis-point fee schedules, idempotency header names, and
 *   channel routing affinities for Adyen, Worldpay/FIS, Stripe, and Checkout.com.
 * Preconditions: @psp in [RAIL_PSP_ADYEN..RAIL_PSP_CHECKOUT].
 * Ownership: Returned pointer resides in static .rodata (never freed); NULL if invalid.
 */
RAIL_DEF const rail_psp_profile_t *rail_psp_profile_get(rail_psp_id_t psp);

/**
 * rail_psp_name / rail_psp_cb_state_str / rail_psp_fault_str - Static ASCII label helpers.
 *
 * Ownership: Returned pointers reside in static .rodata (never NULL).
 */
RAIL_DEF const char *rail_psp_name(rail_psp_id_t psp);
RAIL_DEF const char *rail_psp_cb_state_str(rail_psp_cb_state_t st);
RAIL_DEF const char *rail_psp_fault_str(rail_psp_fault_mode_t mode);

/**
 * rail_pay_calc_psp_fee - Exact overflow-free integer half-even IC++ acquiring fee.
 *
 * Purpose/WHY: Computes round-half-even((gross * bps) / 10000) + fixed_fee_minor using
 *   exact modular remainder ((uint64_t)gross % 10000u) * bps (zero overflow up to INT64_MAX).
 * Preconditions: @psp valid; @gross_minor >= 0.
 * Returns: Exact fee in minor units clamped to [0..gross_minor].
 */
RAIL_DEF rail_money_t rail_pay_calc_psp_fee(
    rail_psp_id_t psp, rail_card_funding_t funding, rail_money_t gross_minor);

/**
 * rail_pay_unit_economics_t - Zero-PII Parliamentary & NAO unit-economics snapshot.
 *
 * Purpose/WHY: Exposes live acquiring basis points, exact pence-per-transaction, 4.5%
 *   third-party commission benchmark savings, and 4-PSP acquiring-bps routing arbitrage
 *   strictly in checked integer math (zero floats, zero PII) for 3FA /gov oversight.
 */
typedef struct rail_pay_unit_economics {
    int64_t       total_tx_count;
    rail_money_t  gross_volume_p;
    rail_money_t  total_psp_fees_p;
    rail_money_t  total_retail_comm_p;
    rail_money_t  total_retail_cost_p;
    int64_t       blended_acquiring_bps_x10;
    int64_t       all_in_retail_bps_x10;
    int64_t       cost_per_tx_p_x100;
    rail_money_t  benchmark_450bps_cost_p;
    rail_money_t  net_saving_vs_450bps_p;
    rail_psp_id_t lowest_debit_psp;
    uint16_t      lowest_debit_bps;
    uint16_t      highest_debit_bps;
    uint16_t      routing_spread_bps;
    uint16_t      pad_;
    int64_t       projected_3bn_annual_bps_saving_gbp;
} rail_pay_unit_economics_t;

/**
 * rail_pay_calc_unit_economics - Compute exact integer unit economics & 4-PSP bps spread.
 *
 * Purpose/WHY: Eliminates opaque mega-procurement assumptions by computing live acquiring
 *   fee bps, exact pence-per-transaction, net savings vs 450 bps (4.5%) benchmark, and
 *   projected annual GBP savings at £3bn volume from multi-PSP IC++ fee routing.
 * Preconditions: @out non-NULL; @eng_or_null may be NULL (defaults PSP fees to 0).
 * Invariants: Pure checked int64_t math, zero floats, zero heap allocation, zero PII.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_OVERFLOW.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_calc_unit_economics(
    rail_pay_engine_t *eng_or_null,
    int64_t total_bookings,
    rail_money_t gross_gbp_p,
    rail_money_t retail_comm_p,
    rail_pay_unit_economics_t *out);

/* --- Multi-PSP Engine Lifecycle, Routing, Circuit Breaker & Fault Injection --- */

/**
 * rail_pay_engine_init - Initialize 4-PSP engine and hydrate T+1 balances from SQLite.
 *
 * Purpose/WHY: Binds storage, KEK ring, and CDE vault; derives HKDF idempotency & eTicket
 *   keys; resets cache-line-split per-PSP health shards; hydrates persisted GBP/EUR entity
 *   balances from ticket_attributions so T+1 manifests survive restarts cleanly.
 * Preconditions: @eng, @store (open), @kek_ring, @vault non-NULL. Caller owns @eng lifetime.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOT_FOUND, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_engine_init(
    rail_pay_engine_t *eng,
    uint64_t node_id,
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    rail_pay_vault_t *vault);

/**
 * rail_pay_engine_destroy - Wipe derived HMAC keys & sim logs, and release mutex.
 *
 * Preconditions: @eng may be NULL (idempotent no-op).
 */
RAIL_DEF void rail_pay_engine_destroy(rail_pay_engine_t *eng);

/**
 * rail_pay_set_psp_fault / rail_pay_set_psp_force_open - Live chaos & failover drill controls.
 *
 * Purpose/WHY: Drives /api/v1/payments/failover live outage simulation and deterministic tests.
 * Preconditions: @eng initialized; @psp in [0..3].
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_set_psp_fault(
    rail_pay_engine_t *eng, rail_psp_id_t psp, rail_psp_fault_mode_t mode);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_set_psp_force_open(
    rail_pay_engine_t *eng, rail_psp_id_t psp, bool force_open);

/**
 * rail_pay_derive_intent_idem / rail_pay_derive_psp_idem - 2-level deterministic HMAC keys.
 *
 * Purpose/WHY: Guarantees concurrent retries for (booking_id, attempt_group, amount, currency)
 *   converge on one canonical intent_idem_key while each per-PSP retry carries a stable
 *   RFC-4122-formatted psp_idem_key wire header preventing double-authorization.
 * Preconditions: @eng initialized; valid currency (GBP/EUR); output buffers >=65B / >=37B.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_derive_intent_idem(
    const rail_pay_engine_t *eng,
    uint64_t booking_id,
    uint32_t attempt_group,
    rail_money_t amount_minor,
    rail_currency_t currency,
    char out_hex[65]);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_derive_psp_idem(
    const rail_pay_engine_t *eng,
    const char intent_idem_hex[65],
    rail_psp_id_t psp,
    uint16_t attempt_seq,
    char out_uuid[37]);

/**
 * rail_pay_classify_decline - Map HTTP/ISO 8583/Visa Cat/Mastercard MAC to retry policy.
 *
 * Purpose/WHY: Pure deterministic classifier enforcing scheme rules: hard declines
 *   (ISO 04/14/41/43/59, Visa Cat 1, MC MAC 03/21) NEVER retry; ISO 51 NSF stops e-comm
 *   and enters capped debt recovery on transit; HTTP 5xx/timeout/ISO 91/96 fail over.
 */
RAIL_DEF rail_decline_class_t rail_pay_classify_decline(
    uint16_t http_status,
    uint16_t iso8583_code,
    uint8_t visa_cat,
    uint8_t mc_mac,
    bool ambiguous_timeout);

/**
 * rail_pay_psp_health_score - Lock-free composite integer PSP health score (0..10000).
 *
 * Purpose/WHY: Combines packed 60s availability, issuer approval rate (excluding customer
 *   hard declines), wrap-safe EWMA latency, acquiring cost, and channel affinity.
 * Invariants: Zero locks, zero floats, zero malloc.
 */
RAIL_DEF uint32_t rail_pay_psp_health_score(
    const rail_pay_engine_t *eng, rail_psp_id_t psp, rail_pay_channel_t channel);

/**
 * rail_pay_psp_cb_try_acquire / rail_pay_psp_cb_record_outcome - Single-CAS circuit breaker.
 *
 * Purpose/WHY: Atomically manages CLOSED -> OPEN -> HALF_OPEN via ONE _Atomic(uint64_t)
 *   CAS word (state|backoff|inflight|ok|epoch), eliminating split-word races, premature close,
 *   and zombie HALF_OPEN probe leaks; deterministic SplitMix64 +-20% jittered backoff.
 * Preconditions: @eng initialized; @psp in [0..3].
 */
RAIL_DEF bool rail_pay_psp_cb_try_acquire(
    rail_pay_engine_t *eng, rail_psp_id_t psp, uint64_t now_utc_ms);

RAIL_DEF void rail_pay_psp_cb_record_outcome(
    rail_pay_engine_t *eng,
    rail_psp_id_t psp,
    uint64_t now_utc_ms,
    uint64_t latency_us,
    bool sys_error,
    bool count_auth,
    bool auth_approved);

/**
 * rail_pay_route_candidates - Pure read-only health-ordered active-active failover ranking.
 *
 * Purpose/WHY: Ranks eligible PSPs by channel policy + lock-free health score + thread-local
 *   spreader (zero global LOCK XADD, NEVER consumes HALF_OPEN probe slots on unused backups!).
 * Preconditions: @eng, @out_order, @out_count non-NULL.
 * Telemetry: Records RAIL_METRIC_PSP_CIRCUIT_ROUTE.
 * Returns: RAIL_OK, RAIL_ERR_PSP_UNAVAILABLE (all 4 OPEN), or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_route_candidates(
    rail_pay_engine_t *eng,
    rail_pay_channel_t channel,
    uint64_t now_utc_ms,
    rail_psp_id_t out_order[RAIL_PSP_COUNT],
    size_t *out_count);

/* --- Payment Execution, 3DS2, Contactless EOD MIT & Ambiguous Auto-Void --- */

/**
 * rail_pay_booking_charge - Multi-PSP active-active charge with atomic anti-double-charge fence.
 *
 * Purpose/WHY: Atomically checks/claims intent_idem_key (replaying CAPTURED or PENDING_3DS,
 *   rejecting concurrent INIT contention), checks velocity guard, evaluates PSD2/SCA, mints
 *   per-PSP TAVV/DSRP cryptogram, acquires CB probe only right before invoking order[i], runs
 *   2-step Auth->Capture with 400ms ambiguous re-query + durable RECONCILE_VOID fence, and
 *   defers failover audit logging until after PSP-B rescue succeeds.
 * Preconditions: @eng initialized; @req and @out_res non-NULL; amount_minor > 0; valid currency.
 * Telemetry: Records RAIL_METRIC_PSP_AUTH_CAPTURE and RAIL_CTR_PSP_FAILOVERS.
 * Returns: RAIL_OK (captured or PENDING_3DS), RAIL_ERR_HARD_DECLINE, RAIL_ERR_SOFT_DECLINE,
 *   RAIL_ERR_CONFLICT (in-flight race), RAIL_ERR_RATE_LIMIT, RAIL_ERR_PSP_UNAVAILABLE, or error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_booking_charge(
    rail_pay_engine_t *eng,
    const rail_pay_charge_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res);

/**
 * rail_pay_confirm_3ds2 - Atomically complete PSD2 3DS2 challenge preserving card funding.
 *
 * Purpose/WHY: Atomically claims PENDING_3DS -> AUTHORIZED (blocking concurrent double-capture),
 *   replays cleanly if already CAPTURED, preserves original card funding tier, and executes
 *   capture across active-active PSPs (caller-aliasing-safe on intent_idem_key).
 * Preconditions: @eng initialized; @intent_idem_key, @eci, @cavv_hex, @out_res non-NULL.
 * Returns: RAIL_OK on capture, RAIL_ERR_NOT_FOUND, RAIL_ERR_CONFLICT, RAIL_ERR_AUTH, or error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_confirm_3ds2(
    rail_pay_engine_t *eng,
    const char *intent_idem_key,
    const char *eci,
    const char *cavv_hex,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res);

/**
 * rail_pay_contactless_eod_capture - Idempotent PSD2 RTS Art. 12 deferred MIT capture.
 *
 * Purpose/WHY: Submits 04:30 aggregated contactless journeys or debt-recovery retries via
 *   Worldpay -> Adyen -> Stripe -> Checkout with idempotent replay protection (never double-
 *   charges already-CAPTURED EOD batches!), enforcing Visa MTT <=6/14d & scheme <=15/30d caps.
 * Preconditions: @eng initialized; @par_hash (32B) and @out_res non-NULL; valid currency; amt > 0.
 * Returns: RAIL_OK, RAIL_ERR_SOFT_DECLINE, RAIL_ERR_HARD_DECLINE, RAIL_ERR_DENIED, or CONFLICT.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_contactless_eod_capture(
    rail_pay_engine_t *eng,
    const uint8_t par_hash[32],
    uint32_t transit_day_yyyymmdd,
    rail_money_t amount_minor,
    rail_currency_t currency,
    uint8_t debt_attempt_14d,
    uint8_t debt_attempt_30d,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res);

/**
 * rail_pay_reconcile_outbox - Drain circular auto-void ring AND durable SQLite outbox_events.
 *
 * Purpose/WHY: Reverses any ambiguous-timeout upstream authorization both from the in-memory
 *   circular ring (reclaiming slots cleanly) AND from persisted SQLite outbox_events (surviving
 *   process restarts). Each call handles up to 2,048 durable rows after the ring.
 * Preconditions: @eng initialized; @out_voided_count optional.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or DB error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_reconcile_outbox(
    rail_pay_engine_t *eng, uint64_t now_utc_ms, size_t *out_voided_count);

/**
 * rail_pay_sim_count_tx_states - Wait-free atomic inspection of simulated PSP capture/void states.
 *
 * Purpose/WHY: Enables TSan-clean deterministic zero-double-charge verification per booking.
 */
RAIL_DEF void rail_pay_sim_count_tx_states(
    const rail_pay_engine_t *eng,
    uint64_t booking_id,
    size_t *out_total_auths,
    size_t *out_active_captures,
    size_t *out_voided);

/* --- Double-Entry Financial Ledger, RSP Clearing, Delay Repay & T+1 Manifests --- */

/**
 * rail_pay_verify_journal_balanced_vec - Portable auto-vectorized SoA debit/credit verifier.
 *
 * Purpose/WHY: Verifies SUM(debits[0..count-1]) == SUM(credits[0..count-1]) > 0 in pure
 *   ISO C11 (auto-vectorizes to AVX2/NEON/RVV without intrinsics) with checked fallback.
 * Preconditions: @debits and @credits non-overlapping arrays of @count minor-unit values.
 * Returns: RAIL_OK if balanced, RAIL_ERR_CONFLICT if unbalanced, RAIL_ERR_OVERFLOW/INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_verify_journal_balanced_vec(
    const rail_money_t * RAIL_RESTRICT debits,
    const rail_money_t * RAIL_RESTRICT credits,
    size_t count,
    rail_money_t *out_total);

/**
 * rail_pay_aggregate_entity_payouts_vec - Adaptive portable 28-entity payout reducer.
 *
 * Purpose/WHY: Uses AVX2/NEON/RVV masked vector scans for small batches (<=256) and switches
 *   to single-pass unsigned-accumulating scatter for large EOD batches (eliminating 28x DRAM bw).
 */
RAIL_DEF void rail_pay_aggregate_entity_payouts_vec(
    const rail_money_t * RAIL_RESTRICT amounts,
    const uint8_t * RAIL_RESTRICT entity_ids,
    size_t count,
    rail_money_t out_totals[RAIL_UK_ENTITY_COUNT]);

/**
 * rail_pay_commit_booking_settlement - Post balanced double-entry journal & zero-PII attributions.
 *
 * Purpose/WHY: Computes exact PSP IC++ fee, runs rail_uk_split_attributions() across Train
 *   Carriers (ORCATS/TOC-specific/Disruption override), Railway Owners (NR VUC+ICC, H1, HXI,
 *   ET), SFOs, Maltese Cross TfL, and TSA commission. The journal, allocation
 *   rows and T+1 event commit together before in-memory balances change.
 * Preconditions: @eng initialized; @req and @out_res non-NULL; valid currency; gross > 0.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_CONFLICT, RAIL_ERR_OVERFLOW, or DB/CRYPTO.
 */
/* Supply a new ticket to include its issuance in the same commit. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_commit_ticket_sale(
    rail_pay_engine_t *eng,
    const rail_store_booking_t *booking_or_null,
    const rail_pay_settlement_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_settlement_res_t *out_res);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_commit_booking_settlement(
    rail_pay_engine_t *eng,
    const rail_pay_settlement_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_settlement_res_t *out_res);

/**
 * rail_pay_process_delay_repay - Evaluate NRCoT/EU 2021/782 claim & post reverse ledger entry.
 *
 * Purpose/WHY: Calls rail_comp_calc_delay_repay(), commits idempotent reverse journal first
 *   (preventing duplicate claim inflation on retry!), persists claim & zero-PII attribution
 *   adjustment, updates checked T+1 balances post-commit, and appends hash-chained audit.
 * Preconditions: @eng initialized; @req and @out_res non-NULL; valid currency.
 * Returns: RAIL_OK, RAIL_ERR_DENIED (DUAA Art. 22B), RAIL_ERR_INVALID, RAIL_ERR_CONFLICT, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_process_delay_repay(
    rail_pay_engine_t *eng,
    const rail_pay_delay_repay_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_delay_repay_res_t *out_res);

/**
 * rail_pay_process_refund - Post balanced customer refund & block already-scanned ticket fraud.
 *
 * Purpose/WHY: Blocks unused-ticket refund fraud when persisted booking has scan_count > 0
 *   (unless disruption_override == true), posts balanced reverse journal, updates booking
 *   status and post-commit T+1 entity balances.
 * Preconditions: @eng initialized; @req non-NULL; valid currency; 0 < refund <= gross.
 * Returns: RAIL_OK, RAIL_ERR_DENIED (already scanned), RAIL_ERR_INVALID, CONFLICT, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_process_refund(
    rail_pay_engine_t *eng,
    const rail_pay_refund_req_t *req,
    uint64_t now_utc_ms,
    uint64_t *out_journal_id);

/**
 * rail_pay_process_chargeback - Post balanced chargeback lifecycle journal (post-DB mutation).
 *
 * Purpose/WHY: Tracks disputed funds + scheme fee on OPENED, restores PSP receivable on WON,
 *   and debits TOC/loss on LOST (mutating RAM balances ONLY AFTER rail_store_ledger_post OK!).
 * Preconditions: @eng initialized; @req non-NULL; valid currency; disputed_minor > 0.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_CONFLICT, RAIL_ERR_OVERFLOW, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_process_chargeback(
    rail_pay_engine_t *eng,
    const rail_pay_chargeback_req_t *req,
    uint64_t now_utc_ms,
    uint64_t *out_journal_id);

/**
 * rail_pay_rsp_payout_manifest_json - Build full content-addressed SHA-256 T+1 payout manifest.
 *
 * Purpose/WHY: Computes checked net T+1 payouts across all 24 TOCs + 4 Railway Owners (carrying
 *   negative balances forward safely without INT64_MIN UB), hashes the settlement totals
 *   (business_day, payout_day, currency, fees, commissions, payouts[], carry_fwd[]), escapes
 *   entity names cleanly, and emits bounded zero-malloc JSON into @out_buf.
 * Preconditions: @eng and @out_buf non-NULL; valid currency; @out_manifest_sha256 optional.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, RAIL_ERR_NOMEM, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_rsp_payout_manifest_json(
    rail_pay_engine_t *eng,
    uint32_t business_day_yyyymmdd,
    uint32_t payout_day_yyyymmdd,
    rail_currency_t currency,
    rail_buf_t *out_buf,
    uint8_t out_manifest_sha256[32]);

/* --- Signed UK RSP Aztec eTicket / 11-char UTN Issuer & Anti-Replay Verifier --- */

/* One order and one reserved seat. Each ticket covers only its own segment.
 * The booking's primary UTN identifies the first ticket, never a through fare. */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_issue_split(
    const rail_pay_engine_t *eng, rail_store_booking_t *bk, const rail_uk_split_result_t *split,
    rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS]);
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_split_list(
    const rail_pay_engine_t *eng, const rail_store_booking_t *bk,
    rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS], uint8_t *count);

/**
 * rail_pay_eticket_issue - Issue signed 11-char UK UTN & compact RSP Aztec eTicket payload.
 *
 * Purpose/WHY: Binds UTN, booking_id, origin/dest CRS, TOC, fare tier, Railcard, validity
 *   window, and max_scans under HKDF HMAC-SHA256; checks payload buffer truncation strictly.
 * Preconditions: @eng initialized; @booking and @out_ticket non-NULL; valid_until > valid_from.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_eticket_issue(
    const rail_pay_engine_t *eng,
    const rail_store_booking_t *booking,
    uint64_t valid_from_utc_ms,
    uint64_t valid_until_utc_ms,
    rail_eticket_t *out_ticket);

/**
 * rail_pay_eticket_verify_and_scan - Verify RSP eTicket signature & enforce gate anti-replay.
 *
 * Purpose/WHY: Verifies HMAC-SHA256 via constant-time rail_ct_equal(), checks validity window,
 *   cross-checks persisted booking signature, and atomically increments scan_count via
 *   rail_store_booking_mark_scanned() to reject cloned screenshots once max_scans is reached.
 * Preconditions: @eng initialized; @ticket non-NULL; @out_scan_count optional.
 * Returns: RAIL_OK, RAIL_ERR_TAMPERED, RAIL_ERR_TIMEOUT, RAIL_ERR_CONFLICT, DENIED, NOT_FOUND.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_eticket_verify_and_scan(
    rail_pay_engine_t *eng,
    const rail_eticket_t *ticket,
    uint64_t now_utc_ms,
    uint16_t *out_scan_count);

/* --- Live Multi-PSP Telemetry & Status JSON Exporter --- */

/**
 * rail_pay_status_json - Format lock-free Multi-PSP health, circuit & HDR latency JSON.
 *
 * Purpose/WHY: Backs GET /api/v1/payments/status and SSR Cluster Telemetry Dashboard.
 * Security: Emits aggregated HDR percentiles ONLY (zero PII, zero raw per-request cycles).
 * Preconditions: @eng and @out_buf non-NULL (caller-owned bounded buffer, zero malloc).
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pay_status_json(
    const rail_pay_engine_t *eng,
    rail_pay_channel_t channel,
    uint64_t now_utc_ms,
    rail_buf_t *out_buf);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_PAYMENTS_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_PAYMENTS_IMPLEMENTATION
#ifndef RAIL_PAYMENTS_IMPL_DONE
#define RAIL_PAYMENTS_IMPL_DONE

#define RAIL_PAY__MAG_SAFE_LIMIT (INT64_MAX / 4096)

/* Single-word _Atomic(uint64_t) circuit breaker bitfield helpers:
 *   [1:0]   state (2b) | [5:2] backoff_lvl (4b) | [13:6] inflight (8b)
 *   [21:14] ok    (8b) | [63:22] epoch (42b) */
#define RAIL_PAY__CB_PACK(st, lvl, inf, ok, ep) \
    (((uint64_t)((st)  & 0x03u))         | \
     ((uint64_t)((lvl) & 0x0Fu) << 2u)   | \
     ((uint64_t)((inf) & 0xFFu) << 6u)   | \
     ((uint64_t)((ok)  & 0xFFu) << 14u)  | \
     (((uint64_t)(ep)  & UINT64_C(0x3FFFFFFFFFF)) << 22u))
#define RAIL_PAY__CB_STATE(w)    ((uint32_t)((w) & 0x03u))
#define RAIL_PAY__CB_LVL(w)      ((uint32_t)(((w) >> 2u)  & 0x0Fu))
#define RAIL_PAY__CB_INFLIGHT(w) ((uint32_t)(((w) >> 6u)  & 0xFFu))
#define RAIL_PAY__CB_OK(w)       ((uint32_t)(((w) >> 14u) & 0xFFu))
#define RAIL_PAY__CB_EPOCH(w)    ((uint64_t)((w) >> 22u))

/* Packed 32|32 sliding window helpers (race-free atomic snapshot!) */
#define RAIL_PAY__WIN_HI(w) ((uint32_t)((w) >> 32u))
#define RAIL_PAY__WIN_LO(w) ((uint32_t)((w) & 0xFFFFFFFFu))

static _Thread_local uint64_t rail_pay__tls_rr = 0u;

/* ========================================================================= */
/* A. STATIC .RODATA PSP PROFILES & PURE HELPERS                             */
/* ========================================================================= */

static const rail_psp_profile_t rail_pay__profiles[RAIL_PSP_COUNT] = {
    /* RAIL_PSP_ADYEN */
    { RAIL_PSP_ADYEN, "ADYEN", "Adyen", "idempotency-key",
      40u, 50u, 170u, 3, 35u, { 1000, 1200, 1100, 1100 }, 180000u },
    /* RAIL_PSP_WORLDPAY */
    { RAIL_PSP_WORLDPAY, "WORLDPAY", "Worldpay (FIS)", "Idempotency-Key",
      38u, 48u, 165u, 2, 10u, { 750, 400, 1250, 1250 }, 165000u },
    /* RAIL_PSP_STRIPE */
    { RAIL_PSP_STRIPE, "STRIPE", "Stripe", "Idempotency-Key",
      50u, 60u, 185u, 4, 35u, { 1050, 800, 600, 600 }, 195000u },
    /* RAIL_PSP_CHECKOUT */
    { RAIL_PSP_CHECKOUT, "CHECKOUT", "Checkout.com", "Cko-Idempotency-Key",
      42u, 52u, 172u, 3, 20u, { 900, 1050, 500, 500 }, 190000u }
};

static void rail_pay__sat_add_i64(rail_money_t *dst, rail_money_t delta)
{
    rail_money_t next = 0;
    if (rail_add_i64(*dst, delta, &next)) {
        *dst = next;
    } else {
        *dst = (delta > 0) ? INT64_MAX : INT64_MIN;
    }
}

static uint64_t rail_pay__sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static uint32_t rail_pay__ratio_bps_u64(uint64_t num, uint64_t den)
{
    uint64_t r;
    if (den == 0u) return 0u;
    if (num >= den) return 10000u;
    if (num <= UINT64_MAX / 10000u) {
        r = (num * 10000u) / den;
    } else {
        r = num / (den / 10000u);
    }
    return (r > 10000u) ? 10000u : (uint32_t)r;
}

static bool rail_pay__all_hex(const char *s, size_t len)
{
    if (!s || len == 0u) return false;
    for (size_t i = 0u; i < len; ++i) {
        char c = s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

static bool rail_pay__parse_i64_nonneg(
    const char *s, const char **end_out, rail_money_t *out_val)
{
    rail_money_t v = 0;
    const char  *p = s;
    if (!s || !out_val || *p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9') {
        rail_money_t d = (rail_money_t)(*p - '0');
        if (!rail_mul_i64(v, 10, &v) || !rail_add_i64(v, d, &v)) return false;
        p++;
    }
    if (end_out) *end_out = p;
    *out_val = v;
    return true;
}

static bool rail_pay__valid_currency(rail_currency_t ccy)
{
    return ccy == RAIL_CCY_GBP || ccy == RAIL_CCY_EUR;
}

static uint64_t rail_pay__splitmix64(uint64_t x)
{
    x += UINT64_C(0x9E3779B97F4A7C15);
    x = (x ^ (x >> 30u)) * UINT64_C(0xBF58476D1CE4E5B9);
    x = (x ^ (x >> 27u)) * UINT64_C(0x94D049BB133111EB);
    return x ^ (x >> 31u);
}

static void rail_pay__copy_str(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static const uint8_t *rail_pay__find_kek(const rail_comp_kek_ring_t *ring, uint32_t ver)
{
    if (!ring) return NULL;
    for (uint32_t i = 0u; i < ring->count && i < RAIL_COMP_KEK_RING_MAX; ++i) {
        if (ring->entries[i].active && ring->entries[i].kek_version == ver) {
            return ring->entries[i].kek;
        }
    }
    return NULL;
}

static rail_psp_id_t rail_pay__find_psp_by_code(const char *code)
{
    if (!code) return RAIL_PSP_ADYEN;
    for (uint32_t i = 0u; i < RAIL_PSP_COUNT; ++i) {
        if (strcmp(rail_pay__profiles[i].code, code) == 0) return (rail_psp_id_t)i;
    }
    return RAIL_PSP_ADYEN;
}

static void rail_pay__encode_sca_funding(
    rail_sca_mode_t mode, rail_card_funding_t funding, char out[24])
{
    const char *base = "UNKNOWN";
    switch (mode) {
        case RAIL_SCA_3DS2_FRICTIONLESS:        base = "3DS2_FRIC"; break;
        case RAIL_SCA_3DS2_CHALLENGE:           base = "3DS2_CHAL"; break;
        case RAIL_SCA_EXEMPT_LOW_VALUE:         base = "EX_LOWVAL"; break;
        case RAIL_SCA_EXEMPT_TRA:               base = "EX_TRA";    break;
        case RAIL_SCA_EXEMPT_RTS_ART12_TRANSIT: base = "RTS12_MIT"; break;
        default: break;
    }
    (void)snprintf(out, 24u, "%s|F%u", base, (unsigned)funding);
}

static rail_card_funding_t rail_pay__decode_funding_from_sca(const char *sca_mode)
{
    const char *p;
    if (!sca_mode) return RAIL_FUNDING_DEBIT_UK_EEA;
    p = strstr(sca_mode, "|F");
    if (!p || p[2] == '\0') return RAIL_FUNDING_DEBIT_UK_EEA;
    if (p[2] == '1') return RAIL_FUNDING_CREDIT_UK_EEA;
    if (p[2] == '2') return RAIL_FUNDING_CORPORATE;
    return RAIL_FUNDING_DEBIT_UK_EEA;
}

static const char *rail_pay__psp_recv_acct(rail_psp_id_t psp)
{
    switch (psp) {
        case RAIL_PSP_ADYEN:    return "PSP_RECV_ADYEN";
        case RAIL_PSP_WORLDPAY: return "PSP_RECV_WORLDPAY";
        case RAIL_PSP_STRIPE:   return "PSP_RECV_STRIPE";
        case RAIL_PSP_CHECKOUT: return "PSP_RECV_CHECKOUT";
        default:                return "PSP_RECV_UNKNOWN";
    }
}

static const char *rail_pay__alloc_acct(rail_uk_alloc_kind_t kind)
{
    switch (kind) {
        case RAIL_ALLOC_CARRIER_ORCATS:    return "TOC_PAYABLE";
        case RAIL_ALLOC_CARRIER_DEDICATED: return "TOC_PAYABLE";
        case RAIL_ALLOC_DISRUPTION_ACCEPT: return "TOC_PAYABLE";
        case RAIL_ALLOC_INFRA_NR_VUC:      return "INFRA_NR_VUC_PAYABLE";
        case RAIL_ALLOC_INFRA_NR_ICC:      return "INFRA_NR_ICC_PAYABLE";
        case RAIL_ALLOC_INFRA_HS1:         return "INFRA_HS1_PAYABLE";
        case RAIL_ALLOC_INFRA_HEATHROW:    return "INFRA_HXI_PAYABLE";
        case RAIL_ALLOC_INFRA_EUROTUNNEL:  return "INFRA_ET_PAYABLE";
        case RAIL_ALLOC_SFO_STATION:       return "SFO_STATION_PAYABLE";
        case RAIL_ALLOC_TFL_MALTESE_CROSS: return "TFL_MALTESE_CROSS_PAYABLE";
        case RAIL_ALLOC_RETAIL_COMM:       return "RETAIL_COMM_REV";
        case RAIL_ALLOC_PSP_FEE:           return "PSP_FEE_RECOVERY";
        default:                           return "TOC_PAYABLE";
    }
}

static rail_pay_entity_balances_t *rail_pay__balances_for_ccy(
    rail_pay_engine_t *eng, rail_currency_t ccy)
{
    return (ccy == RAIL_CCY_EUR) ? &eng->balances_eur : &eng->balances_gbp;
}

static void rail_pay__format_uuid_from_16(const uint8_t b[16], char out[37])
{
    static const char hex[] = "0123456789abcdef";
    size_t pos = 0u;
    for (size_t i = 0u; i < 16u; ++i) {
        if (i == 4u || i == 6u || i == 8u || i == 10u) out[pos++] = '-';
        out[pos++] = hex[(b[i] >> 4u) & 0x0Fu];
        out[pos++] = hex[b[i] & 0x0Fu];
    }
    out[36] = '\0';
}

RAIL_DEF const rail_psp_profile_t *rail_psp_profile_get(rail_psp_id_t psp)
{
    if ((unsigned)psp >= RAIL_PSP_COUNT) return NULL;
    return &rail_pay__profiles[(unsigned)psp];
}

RAIL_DEF const char *rail_psp_name(rail_psp_id_t psp)
{
    const rail_psp_profile_t *p = rail_psp_profile_get(psp);
    return p ? p->display_name : "UNKNOWN";
}

RAIL_DEF const char *rail_psp_cb_state_str(rail_psp_cb_state_t st)
{
    switch (st) {
        case RAIL_PSP_CB_CLOSED:    return "CLOSED";
        case RAIL_PSP_CB_OPEN:      return "OPEN";
        case RAIL_PSP_CB_HALF_OPEN: return "HALF_OPEN";
        default:                    return "UNKNOWN";
    }
}

RAIL_DEF const char *rail_psp_fault_str(rail_psp_fault_mode_t mode)
{
    switch (mode) {
        case RAIL_PSP_FAULT_NONE:              return "NONE";
        case RAIL_PSP_FAULT_HTTP_5XX:          return "HTTP_5XX";
        case RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT: return "AMBIGUOUS_TIMEOUT";
        case RAIL_PSP_FAULT_SOFT_DECLINE:      return "SOFT_DECLINE";
        case RAIL_PSP_FAULT_HARD_DECLINE:      return "HARD_DECLINE";
        case RAIL_PSP_FAULT_SCA_REQUIRED:      return "SCA_REQUIRED";
        case RAIL_PSP_FAULT_SOFT_ISSUER:       return "SOFT_ISSUER";
        default:                               return "UNKNOWN";
    }
}

RAIL_DEF rail_money_t rail_pay_calc_psp_fee(
    rail_psp_id_t psp, rail_card_funding_t funding, rail_money_t gross_minor)
{
    const rail_psp_profile_t *prof = rail_psp_profile_get(psp);
    uint16_t                  bps;
    rail_money_t              var_part = 0, total = 0;
    uint64_t                  rem;

    if (!prof || gross_minor <= 0) return 0;
    bps = (funding == RAIL_FUNDING_DEBIT_UK_EEA)  ? prof->debit_fee_bps  :
          (funding == RAIL_FUNDING_CREDIT_UK_EEA) ? prof->credit_fee_bps :
                                                    prof->corp_fee_bps;

    if (!rail_muldiv_i64(gross_minor, (int64_t)bps, 10000, &var_part)) return 0;
    /* Overflow-free exact remainder up to INT64_MAX: ((gross % 10000) * bps) % 10000 */
    rem = (((uint64_t)gross_minor % 10000u) * (uint64_t)bps) % 10000u;
    if (rem > 5000u || (rem == 5000u && (var_part & 1) != 0)) {
        if (!rail_add_i64(var_part, 1, &var_part)) return gross_minor;
    }
    if (!rail_add_i64(var_part, prof->fixed_fee_minor, &total)) return gross_minor;
    if (total > gross_minor) total = gross_minor;
    if (total < 0) total = 0;
    return total;
}

RAIL_DEF rail_err_t rail_pay_calc_unit_economics(
    rail_pay_engine_t *eng_or_null,
    int64_t total_bookings,
    rail_money_t gross_gbp_p,
    rail_money_t retail_comm_p,
    rail_pay_unit_economics_t *out)
{
    rail_money_t  psp_fees = 0;
    rail_money_t  tot_cost = 0, bench = 0, saving = 0;
    uint16_t      lo_bps = UINT16_MAX, hi_bps = 0u;
    rail_psp_id_t lo_psp = RAIL_PSP_WORLDPAY;

    if (!out || total_bookings < 0 || gross_gbp_p < 0 || retail_comm_p < 0) {
        return RAIL_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    if (eng_or_null && eng_or_null->initialized) {
        rail_mutex_lock(&eng_or_null->mu);
        psp_fees = eng_or_null->balances_gbp.total_psp_fees;
        rail_mutex_unlock(&eng_or_null->mu);
        if (psp_fees < 0) psp_fees = 0;
    }

    for (size_t i = 0u; i < RAIL_PSP_COUNT; ++i) {
        uint16_t b = rail_pay__profiles[i].debit_fee_bps;
        if (b < lo_bps) {
            lo_bps = b;
            lo_psp = (rail_psp_id_t)i;
        }
        if (b > hi_bps) hi_bps = b;
    }
    if (lo_bps == UINT16_MAX) lo_bps = 0u;

    if (!rail_add_i64(psp_fees, retail_comm_p, &tot_cost)) return RAIL_ERR_OVERFLOW;
    if (gross_gbp_p > 0) {
        if (!rail_muldiv_i64(gross_gbp_p, 450, 10000, &bench)) return RAIL_ERR_OVERFLOW;
        if (!rail_muldiv_i64(psp_fees, 100000, gross_gbp_p, &out->blended_acquiring_bps_x10)) {
            return RAIL_ERR_OVERFLOW;
        }
        if (!rail_muldiv_i64(tot_cost, 100000, gross_gbp_p, &out->all_in_retail_bps_x10)) {
            return RAIL_ERR_OVERFLOW;
        }
    }
    if (!rail_sub_i64(bench, tot_cost, &saving)) return RAIL_ERR_OVERFLOW;
    if (total_bookings > 0) {
        if (!rail_muldiv_i64(tot_cost, 100, total_bookings, &out->cost_per_tx_p_x100)) {
            return RAIL_ERR_OVERFLOW;
        }
    }

    out->total_tx_count        = total_bookings;
    out->gross_volume_p        = gross_gbp_p;
    out->total_psp_fees_p      = psp_fees;
    out->total_retail_comm_p   = retail_comm_p;
    out->total_retail_cost_p   = tot_cost;
    out->benchmark_450bps_cost_p = bench;
    out->net_saving_vs_450bps_p  = saving;
    out->lowest_debit_psp      = lo_psp;
    out->lowest_debit_bps      = lo_bps;
    out->highest_debit_bps     = hi_bps;
    out->routing_spread_bps    = (hi_bps >= lo_bps) ? (uint16_t)(hi_bps - lo_bps) : 0u;
    if (!rail_muldiv_i64(INT64_C(3000000000), (int64_t)out->routing_spread_bps, 10000,
                         &out->projected_3bn_annual_bps_saving_gbp)) {
        return RAIL_ERR_OVERFLOW;
    }
    return RAIL_OK;
}

/* ========================================================================= */
/* B. ENGINE LIFECYCLE, HYDRATION, SINGLE-CAS CIRCUIT BREAKER & ROUTING      */
/* ========================================================================= */

static void rail_pay__sync_cb_shadows(rail_psp_health_t *h, uint64_t w)
{
    atomic_store_explicit(&h->cb_state, RAIL_PAY__CB_STATE(w), memory_order_release);
    atomic_store_explicit(&h->backoff_level, RAIL_PAY__CB_LVL(w), memory_order_relaxed);
    atomic_store_explicit(&h->half_open_inflight, RAIL_PAY__CB_INFLIGHT(w), memory_order_relaxed);
    atomic_store_explicit(&h->half_open_success, RAIL_PAY__CB_OK(w), memory_order_relaxed);
    atomic_store_explicit(&h->cb_epoch, RAIL_PAY__CB_EPOCH(w), memory_order_relaxed);
}

static RAIL_NODISCARD rail_err_t rail_pay__prepare_entity_adj_locked(
    rail_pay_engine_t *eng,
    rail_currency_t currency,
    const char *entity_code,
    rail_money_t refund_debits,
    rail_money_t chargeback_debits,
    uint64_t now_utc_ms,
    rail_store_payment_intent_t *out)
{
    rail_store_payment_intent_t pi;
    int                         kn, vn;

    memset(&pi, 0, sizeof(pi));
    pi.payment_id = atomic_fetch_add_explicit(&eng->next_payment_id, 1u, memory_order_relaxed);
    pi.booking_id = 0u;
    kn = snprintf(pi.intent_idem_key, sizeof(pi.intent_idem_key),
                  "RAIL_BAL_ADJ_V1|%s|%s",
                  (currency == RAIL_CCY_EUR) ? "EUR" : "GBP", entity_code);
    if (kn < 0 || (size_t)kn >= sizeof(pi.intent_idem_key)) return RAIL_ERR_INVALID;
    rail_pay__copy_str(pi.psp_id, sizeof(pi.psp_id), "RSP");
    rail_pay__copy_str(pi.vault_token_id, sizeof(pi.vault_token_id), "rsp_bal_adj");
    rail_pay__copy_str(pi.sca_mode, sizeof(pi.sca_mode), "BAL_ADJ");
    pi.amount_minor   = 0;
    pi.currency       = currency;
    pi.state          = (uint8_t)RAIL_PAY_ST_REFUNDED;
    pi.attempt_count  = 1u;
    vn = snprintf(pi.psp_tx_ref, sizeof(pi.psp_tx_ref), "R:%lld|C:%lld",
                  (long long)refund_debits, (long long)chargeback_debits);
    if (vn < 0 || (size_t)vn >= sizeof(pi.psp_tx_ref)) return RAIL_ERR_OVERFLOW;
    pi.created_utc_ms = now_utc_ms;
    pi.updated_utc_ms = now_utc_ms;
    *out = pi;
    return RAIL_OK;
}

static RAIL_NODISCARD rail_err_t rail_pay__persist_entity_adj_locked(
    rail_pay_engine_t *eng,
    rail_currency_t currency,
    const char *entity_code,
    rail_money_t refund_debits,
    rail_money_t chargeback_debits,
    uint64_t now_utc_ms)
{
    rail_store_payment_intent_t pi;
    rail_err_t err = rail_pay__prepare_entity_adj_locked(eng, currency, entity_code,
        refund_debits, chargeback_debits, now_utc_ms, &pi);
    return err == RAIL_OK ? rail_store_payment_intent_upsert(eng->store, &pi) : err;
}

static void rail_pay__hydrate_entity_adj(
    rail_pay_engine_t *eng,
    rail_currency_t currency,
    unsigned eid,
    const char *entity_code)
{
    char                        key[65];
    rail_store_payment_intent_t pi;
    const char                 *p = NULL;
    rail_money_t                ref_v = 0, cb_v = 0;

    (void)snprintf(key, sizeof(key), "RAIL_BAL_ADJ_V1|%s|%s",
                   (currency == RAIL_CCY_EUR) ? "EUR" : "GBP", entity_code);
    if (rail_store_payment_intent_get(eng->store, key, &pi) != RAIL_OK) return;
    if (pi.psp_tx_ref[0] != 'R' || pi.psp_tx_ref[1] != ':') return;
    if (!rail_pay__parse_i64_nonneg(pi.psp_tx_ref + 2, &p, &ref_v)) return;
    if (!p || p[0] != '|' || p[1] != 'C' || p[2] != ':') return;
    if (!rail_pay__parse_i64_nonneg(p + 3, &p, &cb_v)) return;

    {
        rail_pay_entity_balances_t *bal = rail_pay__balances_for_ccy(eng, currency);
        bal->refund_debits[eid]     = ref_v;
        bal->chargeback_debits[eid] = cb_v;
        if ((ref_v > 0 || cb_v > 0) && bal->tx_counts[eid] == 0u) bal->tx_counts[eid] = 1u;
    }
}

static void rail_pay__hydrate_balances_from_store(rail_pay_engine_t *eng)
{
    rail_op_principal_t     admin;
    rail_store_op_summary_t sum;

    memset(&admin, 0, sizeof(admin));
    admin.operator_id = 1u;
    memcpy(admin.entity_code, "RSP", 4u);
    admin.role         = RAIL_OP_ROLE_CLEARING_ADMIN;
    admin.mfa_verified = true;

    /* Full SQL GROUP BY hydration across ALL 28 entities (zero 256-row truncation, GBP/EUR split!) */
    for (unsigned eid = 0u; eid < RAIL_UK_ENTITY_COUNT; ++eid) {
        const rail_uk_toc_t *ent = rail_uk_toc_get((rail_uk_toc_id_t)eid);
        if (!ent) continue;

        if (rail_store_op_query_summary(eng->store, &admin, ent->entity_code, &sum) == RAIL_OK) {
            eng->balances_gbp.carrier_credits[eid] = sum.carrier_net_minor;
            rail_pay__sat_add_i64(&eng->balances_gbp.infra_credits[eid], sum.infra_vuc_minor);
            rail_pay__sat_add_i64(&eng->balances_gbp.infra_credits[eid], sum.infra_icc_minor);
            rail_pay__sat_add_i64(&eng->balances_gbp.infra_credits[eid], sum.infra_other_minor);
            eng->balances_gbp.sfo_credits[eid] = sum.sfo_fees_minor;
            if (sum.delay_repay_adj_minor < 0 && sum.delay_repay_adj_minor > INT64_MIN) {
                eng->balances_gbp.delay_repay_debits[eid] = -sum.delay_repay_adj_minor;
            }
            if (sum.passenger_count > 0) {
                eng->balances_gbp.tx_counts[eid] = (uint64_t)sum.passenger_count;
            } else if (sum.gross_attributed_minor != 0 || sum.delay_repay_adj_minor != 0) {
                eng->balances_gbp.tx_counts[eid] = 1u;
            }

            if (sum.has_eur_totals) {
                eng->balances_eur.carrier_credits[eid] = sum.eur_carrier_net_minor;
                rail_pay__sat_add_i64(&eng->balances_eur.infra_credits[eid], sum.eur_infra_vuc_minor);
                rail_pay__sat_add_i64(&eng->balances_eur.infra_credits[eid], sum.eur_infra_icc_minor);
                rail_pay__sat_add_i64(&eng->balances_eur.infra_credits[eid], sum.eur_infra_other_minor);
                eng->balances_eur.sfo_credits[eid] = sum.eur_sfo_fees_minor;
                if (sum.eur_delay_repay_adj_minor < 0 && sum.eur_delay_repay_adj_minor > INT64_MIN) {
                    eng->balances_eur.delay_repay_debits[eid] = -sum.eur_delay_repay_adj_minor;
                }
                if (sum.eur_gross_attributed_minor != 0 || sum.eur_delay_repay_adj_minor != 0) {
                    eng->balances_eur.tx_counts[eid] =
                        (sum.passenger_count > 0) ? (uint64_t)sum.passenger_count : 1u;
                }
            }
        }

        /* Reconstruct durable refund_debits & chargeback_debits for both GBP and EUR */
        rail_pay__hydrate_entity_adj(eng, RAIL_CCY_GBP, eid, ent->entity_code);
        rail_pay__hydrate_entity_adj(eng, RAIL_CCY_EUR, eid, ent->entity_code);
    }

    /* Full-table PSP acquiring fee & TSA retailer commission totals (GBP + EUR) */
    if (rail_store_op_query_summary(eng->store, &admin, "PSP", &sum) == RAIL_OK) {
        eng->balances_gbp.total_psp_fees = sum.gross_attributed_minor;
        if (sum.has_eur_totals) eng->balances_eur.total_psp_fees = sum.eur_gross_attributed_minor;
    }
    if (rail_store_op_query_summary(eng->store, &admin, "TPR", &sum) == RAIL_OK) {
        eng->balances_gbp.total_retail_comm = sum.gross_attributed_minor;
        if (sum.has_eur_totals) eng->balances_eur.total_retail_comm = sum.eur_gross_attributed_minor;
    }
}

RAIL_DEF rail_err_t rail_pay_engine_init(
    rail_pay_engine_t *eng,
    uint64_t node_id,
    rail_store_t *store,
    const rail_comp_kek_ring_t *kek_ring,
    rail_pay_vault_t *vault)
{
    const uint8_t *active_kek;
    static const uint8_t salt[]      = "RAIL_PAY_ENGINE_SALT_V1";
    static const uint8_t info_idem[] = "RAIL_PAY_IDEM_KEY_V1";
    static const uint8_t info_etk[]  = "RAIL_RSP_ETICKET_HMAC_V1";
    rail_err_t err;

    if (!eng || !store || !store->is_open || !kek_ring || !vault || !vault->initialized) {
        return RAIL_ERR_INVALID;
    }
    active_kek = rail_pay__find_kek(kek_ring, kek_ring->active_version);
    if (!active_kek) return RAIL_ERR_NOT_FOUND;

    memset(eng, 0, sizeof(*eng));
    err = rail_mutex_init(&eng->mu);
    if (err != RAIL_OK) return err;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, active_kek, RAIL_COMP_KEY_LEN,
                           info_idem, sizeof(info_idem) - 1u, eng->idem_hmac_key, 32u);
    if (err != RAIL_OK) goto fail;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u, active_kek, RAIL_COMP_KEY_LEN,
                           info_etk, sizeof(info_etk) - 1u, eng->eticket_hmac_key, 32u);
    if (err != RAIL_OK) goto fail;

    eng->node_id  = node_id;
    eng->store    = store;
    eng->kek_ring = kek_ring;
    eng->vault    = vault;
    {
        /* 61-bit CSPRNG base prevents payment_id PK collisions across process restarts */
        uint8_t  id_rnd[8];
        uint64_t id_base;
        err = rail_csprng(id_rnd, sizeof(id_rnd));
        if (err != RAIL_OK) goto fail;
        id_base = (rail_get_be64(id_rnd) & ((UINT64_C(1) << 61u) - UINT64_C(1))) | UINT64_C(1);
        rail_secure_zero(id_rnd, sizeof(id_rnd));
        atomic_init(&eng->next_payment_id, id_base);
    }
    atomic_init(&eng->sim_tx_count, 0u);

    for (uint32_t i = 0u; i < RAIL_PSP_COUNT; ++i) {
        rail_psp_health_t *h = &eng->health[i];
        uint64_t w0 = RAIL_PAY__CB_PACK(RAIL_PSP_CB_CLOSED, 0u, 0u, 0u, 0u);
        h->psp_id = (rail_psp_id_t)i;
        atomic_init(&h->cb_word, w0);
        atomic_init(&h->open_until_ms, 0u);
        atomic_init(&h->cb_state, (uint32_t)RAIL_PSP_CB_CLOSED);
        atomic_init(&h->backoff_level, 0u);
        atomic_init(&h->fault_mode, (uint32_t)RAIL_PSP_FAULT_NONE);
        atomic_init(&h->manual_force_open, 0u);
        atomic_init(&h->cb_epoch, 0u);
        atomic_init(&h->consec_sys_fail, 0u);
        atomic_init(&h->half_open_inflight, 0u);
        atomic_init(&h->half_open_success, 0u);
        atomic_init(&h->ewma_latency_us, rail_pay__profiles[i].sim_base_latency_us);
        atomic_init(&h->total_requests, 0u);
        atomic_init(&h->total_sys_errors, 0u);
        atomic_init(&h->total_auth_attempts, 0u);
        atomic_init(&h->total_auth_approvals, 0u);
        atomic_init(&h->total_failovers_out, 0u);
        atomic_init(&h->total_ambig_voids, 0u);
        atomic_init(&h->window_start_ms, 0u);
        atomic_init(&h->window_req_err, 0u);
        atomic_init(&h->window_auth_att_ok, 0u);
    }

    eng->initialized = true;
    /* Hydrate persisted GBP/EUR T+1 payout balances across restarts */
    rail_pay__hydrate_balances_from_store(eng);
    return RAIL_OK;

fail:
    rail_mutex_destroy(&eng->mu);
    rail_secure_zero(eng, sizeof(*eng));
    return err;
}

RAIL_DEF void rail_pay_engine_destroy(rail_pay_engine_t *eng)
{
    if (!eng) return;
    if (eng->initialized) rail_mutex_destroy(&eng->mu);
    rail_secure_zero(eng->idem_hmac_key, sizeof(eng->idem_hmac_key));
    rail_secure_zero(eng->eticket_hmac_key, sizeof(eng->eticket_hmac_key));
    rail_secure_zero(eng->sim_txs, sizeof(eng->sim_txs));
    eng->initialized = false;
}

RAIL_DEF rail_err_t rail_pay_set_psp_fault(
    rail_pay_engine_t *eng, rail_psp_id_t psp, rail_psp_fault_mode_t mode)
{
    if (!eng || !eng->initialized || (unsigned)psp >= RAIL_PSP_COUNT ||
        (unsigned)mode > RAIL_PSP_FAULT_SOFT_ISSUER) return RAIL_ERR_INVALID;
    atomic_store_explicit(&eng->health[(unsigned)psp].fault_mode, (uint32_t)mode, memory_order_release);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_set_psp_force_open(
    rail_pay_engine_t *eng, rail_psp_id_t psp, bool force_open)
{
    rail_psp_health_t *h;
    uint64_t           cur, next;
    if (!eng || !eng->initialized || (unsigned)psp >= RAIL_PSP_COUNT) return RAIL_ERR_INVALID;
    h = &eng->health[(unsigned)psp];
    atomic_store_explicit(&h->manual_force_open, force_open ? 1u : 0u, memory_order_release);
    cur = atomic_load_explicit(&h->cb_word, memory_order_acquire);
    do {
        next = force_open
                   ? RAIL_PAY__CB_PACK(RAIL_PSP_CB_OPEN, RAIL_PAY__CB_LVL(cur), 0u, 0u,
                                       RAIL_PAY__CB_EPOCH(cur) + 1u)
                   : RAIL_PAY__CB_PACK(RAIL_PSP_CB_CLOSED, 0u, 0u, 0u,
                                       RAIL_PAY__CB_EPOCH(cur) + 1u);
    } while (!atomic_compare_exchange_weak_explicit(&h->cb_word, &cur, next,
                                                    memory_order_acq_rel, memory_order_acquire));
    rail_pay__sync_cb_shadows(h, next);
    if (!force_open) atomic_store_explicit(&h->consec_sys_fail, 0u, memory_order_release);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_derive_intent_idem(
    const rail_pay_engine_t *eng,
    uint64_t booking_id,
    uint32_t attempt_group,
    rail_money_t amount_minor,
    rail_currency_t currency,
    char out_hex[65])
{
    uint8_t    msg[48];
    uint8_t    mac[32];
    rail_err_t err;

    if (!eng || !eng->initialized || !out_hex || amount_minor < 0 ||
        !rail_pay__valid_currency(currency)) {
        return RAIL_ERR_INVALID;
    }
    memcpy(msg, "RAIL_PAY_INTENT_V1", 18u);
    rail_put_be64(msg + 18u, booking_id);
    rail_put_be32(msg + 26u, attempt_group);
    rail_put_be64(msg + 30u, (uint64_t)amount_minor);
    rail_put_be32(msg + 38u, (uint32_t)currency);

    err = rail_hmac_sha256(eng->idem_hmac_key, 32u, msg, 42u, mac);
    if (err != RAIL_OK) return err;
    (void)rail_hex_encode(mac, 32u, out_hex, 65u);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_derive_psp_idem(
    const rail_pay_engine_t *eng,
    const char intent_idem_hex[65],
    rail_psp_id_t psp,
    uint16_t attempt_seq,
    char out_uuid[37])
{
    uint8_t    msg[80];
    uint8_t    mac[32];
    size_t     klen;
    rail_err_t err;

    if (!eng || !eng->initialized || !intent_idem_hex || !out_uuid ||
        (unsigned)psp >= RAIL_PSP_COUNT) {
        return RAIL_ERR_INVALID;
    }
    klen = strlen(intent_idem_hex);
    if (klen == 0u || klen > 64u) return RAIL_ERR_INVALID;

    memcpy(msg, "PSP|", 4u);
    memcpy(msg + 4u, intent_idem_hex, klen);
    msg[4u + klen] = (uint8_t)psp;
    rail_put_be16(msg + 5u + klen, attempt_seq);

    err = rail_hmac_sha256(eng->idem_hmac_key, 32u, msg, 7u + klen, mac);
    if (err != RAIL_OK) return err;

    mac[6] = (uint8_t)((mac[6] & 0x0Fu) | 0x50u);
    mac[8] = (uint8_t)((mac[8] & 0x3Fu) | 0x80u);
    rail_pay__format_uuid_from_16(mac, out_uuid);
    return RAIL_OK;
}

RAIL_DEF rail_decline_class_t rail_pay_classify_decline(
    uint16_t http_status,
    uint16_t iso8583_code,
    uint8_t visa_cat,
    uint8_t mc_mac,
    bool ambiguous_timeout)
{
    if (ambiguous_timeout || http_status == 408u || http_status == 429u || http_status >= 500u) {
        return RAIL_DECLINE_PSP_TRANSIENT;
    }
    if (iso8583_code == 91u || iso8583_code == 96u) return RAIL_DECLINE_PSP_TRANSIENT;
    if (visa_cat == 1u || mc_mac == 3u || mc_mac == 21u) return RAIL_DECLINE_HARD_NEVER_RETRY;
    switch (iso8583_code) {
        case 0u:    return RAIL_DECLINE_NONE;
        case 4u:
        case 14u:
        case 41u:
        case 43u:
        case 54u:
        case 57u:
        case 59u:
        case 62u:   return RAIL_DECLINE_HARD_NEVER_RETRY;
        case 51u:   return RAIL_DECLINE_INSUFFICIENT_FUNDS;
        case 0x1Au:
        case 65u:   return RAIL_DECLINE_SCA_REQUIRED;
        default:    return RAIL_DECLINE_SOFT_RETRYABLE;
    }
}

RAIL_DEF uint32_t rail_pay_psp_health_score(
    const rail_pay_engine_t *eng, rail_psp_id_t psp, rail_pay_channel_t channel)
{
    const rail_psp_health_t  *h;
    const rail_psp_profile_t *prof;
    uint64_t                  cbw, w_re, w_ao, ewma_us;
    uint32_t                  w_reqs, w_errs, w_att, w_ok;
    uint32_t                  err_bps = 0u, auth_bps = 9800u;
    int32_t                   avail_pts, auth_pts, lat_pts, cost_pts, aff_pts, score;

    if (!eng || !eng->initialized || (unsigned)psp >= RAIL_PSP_COUNT || (unsigned)channel >= 4u) {
        return 0u;
    }
    h    = &eng->health[(unsigned)psp];
    prof = &rail_pay__profiles[(unsigned)psp];
    cbw  = atomic_load_explicit(&h->cb_word, memory_order_acquire);

    if (atomic_load_explicit(&h->manual_force_open, memory_order_acquire) != 0u ||
        RAIL_PAY__CB_STATE(cbw) == (uint32_t)RAIL_PSP_CB_OPEN) {
        return 0u;
    }

    /* Single atomic 64-bit loads prevent w_errs > w_reqs window-roll races */
    w_re    = atomic_load_explicit(&h->window_req_err, memory_order_relaxed);
    w_ao    = atomic_load_explicit(&h->window_auth_att_ok, memory_order_relaxed);
    ewma_us = atomic_load_explicit(&h->ewma_latency_us, memory_order_relaxed);
    w_reqs  = RAIL_PAY__WIN_HI(w_re);
    w_errs  = RAIL_PAY__WIN_LO(w_re);
    w_att   = RAIL_PAY__WIN_HI(w_ao);
    w_ok    = RAIL_PAY__WIN_LO(w_ao);

    if (w_reqs > 0u) err_bps  = (uint32_t)(((uint64_t)w_errs * 10000u) / (uint64_t)w_reqs);
    if (w_att > 0u)  auth_bps = (uint32_t)(((uint64_t)w_ok * 10000u) / (uint64_t)w_att);
    if (err_bps > 10000u)  err_bps  = 10000u;
    if (auth_bps > 10000u) auth_bps = 10000u;

    avail_pts = (int32_t)(((uint64_t)(10000u - err_bps) * 4000u) / 10000u);
    auth_pts  = (int32_t)(((uint64_t)auth_bps * 3500u) / 10000u);

    if (ewma_us <= 150000u) {
        lat_pts = 1500;
    } else if (ewma_us >= RAIL_PAY_CB_LATENCY_TRIP_US) {
        lat_pts = 0;
    } else {
        uint64_t span = RAIL_PAY_CB_LATENCY_TRIP_US - 150000u;
        uint64_t over = ewma_us - 150000u;
        lat_pts = (int32_t)(1500u - (over * 1500u) / span);
    }

    cost_pts = 1000 - (int32_t)(prof->debit_fee_bps * 5u);
    if (cost_pts < 0) cost_pts = 0;
    aff_pts = prof->channel_affinity[(unsigned)channel];

    score = avail_pts + auth_pts + lat_pts + cost_pts + aff_pts;
    if (score < 0) score = 0;
    if (score > 10000) score = 10000;
    return (uint32_t)score;
}

/* Pure read-only eligibility check (NEVER mutates inflight or cb_word!) */
static bool rail_pay__cb_is_eligible_readonly(
    const rail_psp_health_t *h, uint64_t now_utc_ms)
{
    uint64_t w;
    uint32_t st;
    if (atomic_load_explicit(&h->manual_force_open, memory_order_acquire) != 0u) return false;
    w  = atomic_load_explicit(&h->cb_word, memory_order_acquire);
    st = RAIL_PAY__CB_STATE(w);
    if (st == (uint32_t)RAIL_PSP_CB_CLOSED) return true;
    if (st == (uint32_t)RAIL_PSP_CB_OPEN) {
        return now_utc_ms >= atomic_load_explicit(&h->open_until_ms, memory_order_acquire);
    }
    if (st == (uint32_t)RAIL_PSP_CB_HALF_OPEN) {
        return RAIL_PAY__CB_INFLIGHT(w) < RAIL_PAY_CB_HALF_OPEN_PROBES;
    }
    return false;
}

RAIL_DEF bool rail_pay_psp_cb_try_acquire(
    rail_pay_engine_t *eng, rail_psp_id_t psp, uint64_t now_utc_ms)
{
    rail_psp_health_t *h;
    uint64_t           cur;

    if (!eng || !eng->initialized || (unsigned)psp >= RAIL_PSP_COUNT) return false;
    h = &eng->health[(unsigned)psp];
    if (atomic_load_explicit(&h->manual_force_open, memory_order_acquire) != 0u) return false;

    cur = atomic_load_explicit(&h->cb_word, memory_order_acquire);
    for (;;) {
        uint32_t st  = RAIL_PAY__CB_STATE(cur);
        uint32_t lvl = RAIL_PAY__CB_LVL(cur);
        uint32_t inf = RAIL_PAY__CB_INFLIGHT(cur);
        uint32_t ok  = RAIL_PAY__CB_OK(cur);
        uint64_t ep  = RAIL_PAY__CB_EPOCH(cur);

        if (st == (uint32_t)RAIL_PSP_CB_CLOSED) return true;

        if (st == (uint32_t)RAIL_PSP_CB_OPEN) {
            uint64_t reopen = atomic_load_explicit(&h->open_until_ms, memory_order_acquire);
            if (now_utc_ms < reopen) return false;
            /* Single atomic CAS: OPEN -> HALF_OPEN with inflight=1, ok=0, epoch+1 */
            uint64_t next = RAIL_PAY__CB_PACK(RAIL_PSP_CB_HALF_OPEN, lvl, 1u, 0u, ep + 1u);
            if (atomic_compare_exchange_weak_explicit(&h->cb_word, &cur, next,
                                                      memory_order_acq_rel, memory_order_acquire)) {
                rail_pay__sync_cb_shadows(h, next);
                return true;
            }
            continue;
        }

        if (st == (uint32_t)RAIL_PSP_CB_HALF_OPEN) {
            if (inf >= RAIL_PAY_CB_HALF_OPEN_PROBES) return false;
            uint64_t next = RAIL_PAY__CB_PACK(RAIL_PSP_CB_HALF_OPEN, lvl, inf + 1u, ok, ep);
            if (atomic_compare_exchange_weak_explicit(&h->cb_word, &cur, next,
                                                      memory_order_acq_rel, memory_order_acquire)) {
                rail_pay__sync_cb_shadows(h, next);
                return true;
            }
            continue;
        }
        return false;
    }
}

static void rail_pay__trip_cb_open_cas(
    rail_psp_health_t *h, uint64_t now_utc_ms, uint64_t node_id)
{
    uint64_t cur = atomic_load_explicit(&h->cb_word, memory_order_acquire);
    for (;;) {
        uint32_t st  = RAIL_PAY__CB_STATE(cur);
        uint32_t lvl = RAIL_PAY__CB_LVL(cur);
        uint64_t ep  = RAIL_PAY__CB_EPOCH(cur);
        uint32_t next_lvl, shift;
        uint64_t base, jitter_span, rnd, dur, next;

        /* Already tripped to OPEN by another racing thread -> do not double-bump backoff! */
        if (st == (uint32_t)RAIL_PSP_CB_OPEN) return;

        shift       = (lvl > 4u) ? 4u : lvl;
        base        = RAIL_PAY_CB_OPEN_BASE_MS << shift;
        if (base > RAIL_PAY_CB_OPEN_MAX_MS) base = RAIL_PAY_CB_OPEN_MAX_MS;
        jitter_span = base / 5u;
        rnd         = rail_pay__splitmix64(((uint64_t)h->psp_id << 48u) ^ ((ep + 1u) << 16u) ^
                                           node_id ^ now_utc_ms);
        dur         = (base - jitter_span) + (rnd % (2u * jitter_span + 1u));
        next_lvl    = (lvl < 4u) ? (lvl + 1u) : 4u;
        next        = RAIL_PAY__CB_PACK(RAIL_PSP_CB_OPEN, next_lvl, 0u, 0u, ep + 1u);

        /* Publish open_until_ms BEFORE transitioning state to OPEN (overflow-safe) */
        atomic_store_explicit(&h->open_until_ms, rail_pay__sat_add_u64(now_utc_ms, dur),
                              memory_order_release);
        if (atomic_compare_exchange_weak_explicit(&h->cb_word, &cur, next,
                                                  memory_order_acq_rel, memory_order_acquire)) {
            rail_pay__sync_cb_shadows(h, next);
            return;
        }
    }
}

RAIL_DEF void rail_pay_psp_cb_record_outcome(
    rail_pay_engine_t *eng,
    rail_psp_id_t psp,
    uint64_t now_utc_ms,
    uint64_t latency_us,
    bool sys_error,
    bool count_auth,
    bool auth_approved)
{
    rail_psp_health_t *h;
    uint64_t           w_start, prev_ewma, next_ewma, w_re, cur;

    if (!eng || !eng->initialized || (unsigned)psp >= RAIL_PSP_COUNT) return;
    h = &eng->health[(unsigned)psp];

    /* Roll packed 60s sliding window atomically */
    w_start = atomic_load_explicit(&h->window_start_ms, memory_order_relaxed);
    if (w_start == 0u || now_utc_ms < w_start || (now_utc_ms - w_start) >= RAIL_PAY_CB_WINDOW_MS) {
        if (atomic_compare_exchange_strong_explicit(&h->window_start_ms, &w_start, now_utc_ms,
                                                    memory_order_acq_rel, memory_order_relaxed)) {
            atomic_store_explicit(&h->window_req_err, 0u, memory_order_relaxed);
            atomic_store_explicit(&h->window_auth_att_ok, 0u, memory_order_relaxed);
        }
    }

    atomic_fetch_add_explicit(&h->total_requests, 1u, memory_order_relaxed);
    w_re = atomic_fetch_add_explicit(&h->window_req_err,
                                     (UINT64_C(1) << 32u) | (sys_error ? UINT64_C(1) : UINT64_C(0)),
                                     memory_order_relaxed) +
           ((UINT64_C(1) << 32u) | (sys_error ? UINT64_C(1) : UINT64_C(0)));

    /* Wrap-safe fixed-point EWMA latency update (alpha = 1/8) */
    prev_ewma = atomic_load_explicit(&h->ewma_latency_us, memory_order_relaxed);
    if (prev_ewma > (UINT64_MAX / 8u)) prev_ewma = UINT64_MAX / 8u;
    if (latency_us > (UINT64_MAX / 8u)) latency_us = UINT64_MAX / 8u;
    next_ewma = (prev_ewma == 0u) ? latency_us : ((prev_ewma * 7u + latency_us) >> 3u);
    atomic_store_explicit(&h->ewma_latency_us, next_ewma, memory_order_relaxed);

    if (count_auth) {
        atomic_fetch_add_explicit(&h->total_auth_attempts, 1u, memory_order_relaxed);
        if (auth_approved) {
            atomic_fetch_add_explicit(&h->total_auth_approvals, 1u, memory_order_relaxed);
        }
        atomic_fetch_add_explicit(&h->window_auth_att_ok,
                                  (UINT64_C(1) << 32u) | (auth_approved ? UINT64_C(1) : UINT64_C(0)),
                                  memory_order_relaxed);
    }

    cur = atomic_load_explicit(&h->cb_word, memory_order_acquire);
    if (sys_error) {
        uint32_t consec = atomic_fetch_add_explicit(&h->consec_sys_fail, 1u, memory_order_relaxed) + 1u;
        uint32_t w_reqs = RAIL_PAY__WIN_HI(w_re);
        uint32_t w_errs = RAIL_PAY__WIN_LO(w_re);
        uint32_t st     = RAIL_PAY__CB_STATE(cur);
        atomic_fetch_add_explicit(&h->total_sys_errors, 1u, memory_order_relaxed);

        if (st == (uint32_t)RAIL_PSP_CB_HALF_OPEN) {
            rail_pay__trip_cb_open_cas(h, now_utc_ms, eng->node_id);
        } else if (st == (uint32_t)RAIL_PSP_CB_CLOSED) {
            uint32_t err_bps = (w_reqs > 0u) ? (uint32_t)(((uint64_t)w_errs * 10000u) / w_reqs) : 0u;
            if (consec >= RAIL_PAY_CB_CONSEC_FAIL_TRIP ||
                (w_reqs >= RAIL_PAY_CB_MIN_WINDOW_SAMPLES && err_bps >= RAIL_PAY_CB_ERR_TRIP_BPS) ||
                next_ewma >= RAIL_PAY_CB_LATENCY_TRIP_US) {
                rail_pay__trip_cb_open_cas(h, now_utc_ms, eng->node_id);
            }
        }
    } else {
        atomic_store_explicit(&h->consec_sys_fail, 0u, memory_order_relaxed);
        /* Single-CAS HALF_OPEN probe release & promotion to CLOSED */
        while (RAIL_PAY__CB_STATE(cur) == (uint32_t)RAIL_PSP_CB_HALF_OPEN) {
            uint32_t lvl = RAIL_PAY__CB_LVL(cur);
            uint32_t inf = RAIL_PAY__CB_INFLIGHT(cur);
            uint32_t ok  = RAIL_PAY__CB_OK(cur) + 1u;
            uint64_t ep  = RAIL_PAY__CB_EPOCH(cur);
            uint32_t ninf = (inf > 0u) ? (inf - 1u) : 0u;
            uint64_t next = (ok >= RAIL_PAY_CB_HALF_OPEN_PASS_REQ)
                                ? RAIL_PAY__CB_PACK(RAIL_PSP_CB_CLOSED, 0u, 0u, 0u, ep + 1u)
                                : RAIL_PAY__CB_PACK(RAIL_PSP_CB_HALF_OPEN, lvl, ninf, ok, ep);
            if (atomic_compare_exchange_weak_explicit(&h->cb_word, &cur, next,
                                                      memory_order_acq_rel, memory_order_acquire)) {
                rail_pay__sync_cb_shadows(h, next);
                break;
            }
        }
    }
}

RAIL_DEF rail_err_t rail_pay_route_candidates(
    rail_pay_engine_t *eng,
    rail_pay_channel_t channel,
    uint64_t now_utc_ms,
    rail_psp_id_t out_order[RAIL_PSP_COUNT],
    size_t *out_count)
{
    uint64_t      t0;
    rail_psp_id_t cand[RAIL_PSP_COUNT];
    uint32_t      scores[RAIL_PSP_COUNT];
    size_t        n = 0u;
    rail_psp_id_t preferred = RAIL_PSP_STRIPE;
    bool          use_spreader = (channel == RAIL_PAY_CH_ECOM_3DS2_GBP);

    if (!eng || !eng->initialized || !out_order || !out_count || (unsigned)channel >= 4u) {
        return RAIL_ERR_INVALID;
    }

    t0 = rail_cycles_start();
    if (use_spreader) {
        /* Thread-local spreader: ZERO contended global LOCK XADD on hot routing path! */
        uint32_t bucket = (uint32_t)((rail_pay__tls_rr++) % 100u);
        preferred = (bucket < 35u) ? RAIL_PSP_STRIPE   :
                    (bucket < 70u) ? RAIL_PSP_ADYEN    :
                    (bucket < 90u) ? RAIL_PSP_CHECKOUT :
                                     RAIL_PSP_WORLDPAY;
    }

    /* Pure read-only eligibility ranking (NEVER leaks HALF_OPEN probe slots!) */
    for (uint32_t i = 0u; i < RAIL_PSP_COUNT; ++i) {
        rail_psp_id_t psp = (rail_psp_id_t)i;
        if (rail_pay__cb_is_eligible_readonly(&eng->health[i], now_utc_ms)) {
            uint32_t sc = rail_pay_psp_health_score(eng, psp, channel);
            if (use_spreader && psp == preferred) sc += 250u;
            cand[n]   = psp;
            scores[n] = sc;
            n++;
        }
    }

    for (size_t i = 1u; i < n; ++i) {
        rail_psp_id_t kp = cand[i];
        uint32_t      ks = scores[i];
        size_t        j  = i;
        while (j > 0u && scores[j - 1u] < ks) {
            cand[j]   = cand[j - 1u];
            scores[j] = scores[j - 1u];
            j--;
        }
        cand[j]   = kp;
        scores[j] = ks;
    }

    for (size_t i = 0u; i < n; ++i) out_order[i] = cand[i];
    *out_count = n;
    rail_metric_record(RAIL_METRIC_PSP_CIRCUIT_ROUTE, t0);
    return (n > 0u) ? RAIL_OK : RAIL_ERR_PSP_UNAVAILABLE;
}

/* ========================================================================= */
/* D. SIMULATED 4-PSP TRANSPORT, ZERO-DOUBLE-CHARGE FENCE & PAYMENT FLOWS    */
/* ========================================================================= */

static rail_pay_sim_tx_t *rail_pay__sim_find_tx_locked(
    rail_pay_engine_t *eng, rail_psp_id_t psp, const char *psp_idem_key)
{
    uint32_t cnt = atomic_load_explicit(&eng->sim_tx_count, memory_order_relaxed);
    for (uint32_t i = 0u; i < cnt; ++i) {
        rail_pay_sim_tx_t *t = &eng->sim_txs[i];
        if (t->psp_id == psp && strcmp(t->psp_idem_key, psp_idem_key) == 0) return t;
    }
    return NULL;
}

static rail_err_t rail_pay__sim_authorize(
    rail_pay_engine_t *eng,
    uint64_t booking_id,
    rail_psp_id_t psp,
    const char *psp_idem_key,
    rail_money_t amount_minor,
    uint16_t *out_http,
    uint16_t *out_iso,
    uint8_t *out_visa_cat,
    uint8_t *out_mc_mac,
    bool *out_ambig,
    uint64_t *out_lat_us,
    char out_tx_ref[48])
{
    rail_psp_fault_mode_t     mode;
    const rail_psp_profile_t *prof = &rail_pay__profiles[(unsigned)psp];
    rail_pay_sim_tx_t        *existing;

    *out_http     = 200u;
    *out_iso      = 0u;
    *out_visa_cat = 0u;
    *out_mc_mac   = 0u;
    *out_ambig    = false;
    *out_lat_us   = prof->sim_base_latency_us;
    out_tx_ref[0] = '\0';

    mode = (rail_psp_fault_mode_t)atomic_load_explicit(
        &eng->health[(unsigned)psp].fault_mode, memory_order_acquire);

    rail_mutex_lock(&eng->mu);
    existing = rail_pay__sim_find_tx_locked(eng, psp, psp_idem_key);
    if (existing &&
        atomic_load_explicit(&existing->authorized, memory_order_relaxed) &&
        !atomic_load_explicit(&existing->voided, memory_order_relaxed)) {
        rail_pay__copy_str(out_tx_ref, 48u, existing->psp_tx_ref);
        rail_mutex_unlock(&eng->mu);
        return RAIL_OK;
    }

    if (mode == RAIL_PSP_FAULT_HTTP_5XX) {
        *out_http   = 503u;
        *out_iso    = 91u;
        *out_lat_us = 950000u;
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_PSP_UNAVAILABLE;
    }
    if (mode == RAIL_PSP_FAULT_HARD_DECLINE) {
        *out_http     = 200u;
        *out_iso      = 43u; /* Stolen card */
        *out_visa_cat = 1u;  /* Visa Category 1: NEVER retry */
        *out_mc_mac   = 3u;  /* MC MAC 03: Do Not Retry */
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_HARD_DECLINE;
    }
    if (mode == RAIL_PSP_FAULT_SOFT_DECLINE) {
        *out_http     = 200u;
        *out_iso      = 51u; /* Insufficient Funds */
        *out_visa_cat = 2u;  /* Soft retryable for transit debt */
        *out_mc_mac   = 24u; /* Retry later */
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_SOFT_DECLINE;
    }
    if (mode == RAIL_PSP_FAULT_SCA_REQUIRED) {
        *out_http     = 200u;
        *out_iso      = 0x1Au; /* ISO 1A: Additional Customer Authentication (SCA) Required */
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_AUTH;
    }
    if (mode == RAIL_PSP_FAULT_SOFT_ISSUER) {
        *out_http     = 200u;
        *out_iso      = 5u;  /* ISO 05: Do Not Honor (non-Cat1 issuer soft decline) */
        *out_visa_cat = 3u;
        *out_mc_mac   = 24u;
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_SOFT_DECLINE;
    }

    {
        uint32_t           idx = eng->sim_tx_cursor % RAIL_PAY_SIM_TX_CAP;
        uint32_t           cur_cnt = atomic_load_explicit(&eng->sim_tx_count, memory_order_relaxed);
        rail_pay_sim_tx_t *tx = &eng->sim_txs[idx];

        eng->sim_tx_cursor++;
        /* Invalidate the slot before reuse when the simulator ring wraps. */
        atomic_store_explicit(&tx->booking_id, 0u, memory_order_release);
        tx->psp_id       = psp;
        tx->amount_minor = amount_minor;
        rail_pay__copy_str(tx->psp_idem_key, sizeof(tx->psp_idem_key), psp_idem_key);
        (void)snprintf(tx->psp_tx_ref, sizeof(tx->psp_tx_ref),
                       "%s-%06llu-%03u", prof->code,
                       (unsigned long long)(booking_id % 1000000u), (unsigned)idx);
        atomic_store_explicit(&tx->authorized, true, memory_order_relaxed);
        atomic_store_explicit(&tx->captured, false, memory_order_relaxed);
        atomic_store_explicit(&tx->voided, false, memory_order_relaxed);
        atomic_store_explicit(&tx->refunded, false, memory_order_relaxed);
        atomic_store_explicit(&tx->timeout_hidden, (mode == RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT),
                              memory_order_relaxed);
        atomic_store_explicit(&tx->booking_id, booking_id, memory_order_release);
        if (cur_cnt < RAIL_PAY_SIM_TX_CAP) {
            atomic_store_explicit(&eng->sim_tx_count, cur_cnt + 1u, memory_order_release);
        }

        rail_pay__copy_str(out_tx_ref, 48u, tx->psp_tx_ref);
        if (mode == RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT) {
            *out_http   = 504u;
            *out_ambig  = true;
            *out_lat_us = 2600000u;
            rail_mutex_unlock(&eng->mu);
            return RAIL_ERR_TIMEOUT;
        }
    }
    rail_mutex_unlock(&eng->mu);
    return RAIL_OK;
}

/* Bounded 400ms status re-query probe for ambiguous timeouts */
static rail_err_t rail_pay__sim_query_status(
    rail_pay_engine_t *eng,
    rail_psp_id_t psp,
    const char *psp_idem_key,
    uint32_t budget_ms,
    bool *out_confirmed_authorized)
{
    rail_psp_fault_mode_t mode;
    rail_pay_sim_tx_t    *tx;
    (void)budget_ms;
    *out_confirmed_authorized = false;

    mode = (rail_psp_fault_mode_t)atomic_load_explicit(
        &eng->health[(unsigned)psp].fault_mode, memory_order_acquire);
    /* While PSP is actively suffering timeout outage, 400ms status probe also times out ->
     * caller MUST enqueue durable RECONCILE_VOID before failing over! */
    if (mode == RAIL_PSP_FAULT_AMBIGUOUS_TIMEOUT || mode == RAIL_PSP_FAULT_HTTP_5XX) {
        return RAIL_ERR_TIMEOUT;
    }

    rail_mutex_lock(&eng->mu);
    tx = rail_pay__sim_find_tx_locked(eng, psp, psp_idem_key);
    if (tx && atomic_load_explicit(&tx->authorized, memory_order_relaxed) &&
        !atomic_load_explicit(&tx->voided, memory_order_relaxed)) {
        *out_confirmed_authorized = true;
    }
    rail_mutex_unlock(&eng->mu);
    return RAIL_OK;
}

static rail_err_t rail_pay__sim_capture(
    rail_pay_engine_t *eng, rail_psp_id_t psp, const char *psp_idem_key)
{
    rail_pay_sim_tx_t *tx;
    rail_mutex_lock(&eng->mu);
    tx = rail_pay__sim_find_tx_locked(eng, psp, psp_idem_key);
    if (!tx || !atomic_load_explicit(&tx->authorized, memory_order_relaxed) ||
        atomic_load_explicit(&tx->voided, memory_order_relaxed)) {
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_CONFLICT;
    }
    atomic_store_explicit(&tx->captured, true, memory_order_release);
    rail_mutex_unlock(&eng->mu);
    return RAIL_OK;
}

static rail_err_t rail_pay__sim_void(
    rail_pay_engine_t *eng, rail_psp_id_t psp, const char *psp_idem_key)
{
    rail_pay_sim_tx_t *tx;
    rail_mutex_lock(&eng->mu);
    tx = rail_pay__sim_find_tx_locked(eng, psp, psp_idem_key);
    if (tx && atomic_load_explicit(&tx->authorized, memory_order_relaxed) &&
        !atomic_load_explicit(&tx->captured, memory_order_relaxed)) {
        atomic_store_explicit(&tx->voided, true, memory_order_release);
    }
    rail_mutex_unlock(&eng->mu);
    return RAIL_OK;
}

static rail_err_t rail_pay__enqueue_reconcile_void(
    rail_pay_engine_t *eng,
    uint64_t booking_id,
    rail_psp_id_t psp,
    const char *psp_idem_key,
    const char *psp_tx_ref,
    uint64_t now_utc_ms)
{
    char       agg_id[48];
    char       payload[256];
    uint64_t   ev_id = 0u;
    rail_err_t err;

    /* Check circular ring capacity fail-closed BEFORE enqueuing */
    rail_mutex_lock(&eng->mu);
    if (eng->void_pending >= RAIL_PAY_VOID_QUEUE_CAP) {
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_NOMEM;
    }
    rail_mutex_unlock(&eng->mu);

    (void)snprintf(agg_id, sizeof(agg_id), "book-%llu", (unsigned long long)booking_id);
    (void)snprintf(payload, sizeof(payload),
                   "{\"action\":\"RECONCILE_VOID\",\"psp\":\"%s\",\"psp_idem\":\"%s\"}",
                   rail_pay__profiles[(unsigned)psp].code, psp_idem_key);

    err = rail_store_outbox_enqueue(eng->store, "payment_void", agg_id,
                                    "rail.payments.reconcile_void", psp_idem_key,
                                    payload, now_utc_ms, &ev_id);
    if (err != RAIL_OK) return err;

    rail_mutex_lock(&eng->mu);
    if (eng->void_pending >= RAIL_PAY_VOID_QUEUE_CAP) {
        rail_mutex_unlock(&eng->mu);
        return RAIL_ERR_NOMEM;
    }
    {
        rail_pay_void_job_t *j = &eng->void_jobs[eng->void_tail];
        memset(j, 0, sizeof(*j));
        j->booking_id      = booking_id;
        j->psp_id          = psp;
        j->outbox_event_id = ev_id;
        j->queued_utc_ms   = now_utc_ms;
        j->active          = true;
        rail_pay__copy_str(j->psp_idem_key, sizeof(j->psp_idem_key), psp_idem_key);
        rail_pay__copy_str(j->psp_tx_ref, sizeof(j->psp_tx_ref), psp_tx_ref);
        eng->void_tail = (eng->void_tail + 1u) % RAIL_PAY_VOID_QUEUE_CAP;
        eng->void_pending++;
    }
    rail_mutex_unlock(&eng->mu);
    atomic_fetch_add_explicit(&eng->health[(unsigned)psp].total_ambig_voids, 1u, memory_order_relaxed);
    return RAIL_OK;
}

static rail_sca_mode_t rail_pay__determine_sca_mode(const rail_pay_charge_req_t *req)
{
    if (req->channel == RAIL_PAY_CH_TRANSIT_CEMV || req->channel == RAIL_PAY_CH_TRANSIT_DEBT) {
        return RAIL_SCA_EXEMPT_RTS_ART12_TRANSIT;
    }
    if (req->require_3ds_challenge) return RAIL_SCA_3DS2_CHALLENGE;
    if (req->amount_minor <= 3000)  return RAIL_SCA_EXEMPT_LOW_VALUE;
    if (req->amount_minor <= 10000) return RAIL_SCA_EXEMPT_TRA;
    return RAIL_SCA_3DS2_FRICTIONLESS;
}

static RAIL_NODISCARD rail_err_t rail_pay__persist_intent_state(
    rail_pay_engine_t *eng,
    uint64_t booking_id,
    const char intent_idem_key[65],
    const char *psp_idem_key,
    const char *psp_code,
    const char *vault_token_id,
    const uint8_t *par_hash_or_null,
    rail_money_t amount_minor,
    rail_currency_t currency,
    rail_sca_mode_t sca_mode,
    rail_card_funding_t funding,
    rail_payment_state_t state,
    uint32_t attempts,
    const char *psp_tx_ref,
    uint64_t now_utc_ms)
{
    rail_store_payment_intent_t pi;

    memset(&pi, 0, sizeof(pi));
    pi.payment_id = atomic_fetch_add_explicit(&eng->next_payment_id, 1u, memory_order_relaxed);
    pi.booking_id = booking_id;
    rail_pay__copy_str(pi.intent_idem_key, sizeof(pi.intent_idem_key), intent_idem_key);
    rail_pay__copy_str(pi.psp_idem_key, sizeof(pi.psp_idem_key), psp_idem_key ? psp_idem_key : "");
    rail_pay__copy_str(pi.psp_id, sizeof(pi.psp_id), psp_code ? psp_code : "");
    rail_pay__copy_str(pi.vault_token_id, sizeof(pi.vault_token_id),
                       (vault_token_id && vault_token_id[0]) ? vault_token_id : "contactless_mit");
    if (par_hash_or_null) {
        memcpy(pi.par_hash, par_hash_or_null, 32u);
        pi.has_par_hash = true;
    }
    pi.amount_minor = amount_minor;
    pi.currency     = currency;
    rail_pay__encode_sca_funding(sca_mode, funding, pi.sca_mode);
    pi.state          = (uint8_t)state;
    pi.attempt_count  = attempts;
    rail_pay__copy_str(pi.psp_tx_ref, sizeof(pi.psp_tx_ref), psp_tx_ref ? psp_tx_ref : "");
    pi.created_utc_ms = now_utc_ms;
    pi.updated_utc_ms = now_utc_ms;
    return rail_store_payment_intent_upsert(eng->store, &pi);
}

static rail_err_t rail_pay__execute_failover_loop(
    rail_pay_engine_t *eng,
    uint64_t booking_id,
    const char intent_idem_key[65],
    const char *vault_token_id,
    const uint8_t *par_hash_or_null,
    rail_money_t amount_minor,
    rail_currency_t currency,
    rail_pay_channel_t channel,
    rail_card_funding_t funding,
    rail_sca_mode_t sca_mode,
    uint64_t velocity_key,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res)
{
    rail_psp_id_t order[RAIL_PSP_COUNT];
    size_t        order_n = 0u;
    rail_err_t    err, final_err = RAIL_ERR_PSP_UNAVAILABLE;
    uint8_t       attempts = 0u, failovers = 0u;
    /* Deferred audit buffer: SQLITE_BUSY during audit NEVER aborts PSP-B rescue! */
    char          deferred_audits[RAIL_PSP_COUNT][96];
    rail_err_t    deferred_errs[RAIL_PSP_COUNT];
    size_t        deferred_cnt = 0u;

    err = rail_pay_route_candidates(eng, channel, now_utc_ms, order, &order_n);
    if (err != RAIL_OK) {
        rail_err_t perr;
        out_res->state = RAIL_PAY_ST_FAILED;
        perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, "", "",
                                              vault_token_id, par_hash_or_null, amount_minor,
                                              currency, sca_mode, funding, RAIL_PAY_ST_FAILED,
                                              0u, "", now_utc_ms);
        out_res->err = (perr != RAIL_OK) ? perr : RAIL_ERR_PSP_UNAVAILABLE;
        return out_res->err;
    }

    for (size_t i = 0u; i < order_n; ++i) {
        rail_psp_id_t        psp = order[i];
        char                 psp_idem[37];
        char                 tx_ref[48];
        uint16_t             http_st = 0u, iso_code = 0u;
        uint8_t              visa_cat = 0u, mc_mac = 0u;
        bool                 ambig = false;
        uint64_t             lat_us = 0u;
        rail_decline_class_t dcls;

        /* Acquire CB probe slot ONLY right before invoking THIS PSP (zero probe leaks!) */
        if (!rail_pay_psp_cb_try_acquire(eng, psp, now_utc_ms)) continue;

        attempts++;
        err = rail_pay_derive_psp_idem(eng, intent_idem_key, psp, (uint16_t)attempts, psp_idem);
        if (err != RAIL_OK) {
            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, 0u, false, false, false);
            final_err = err;
            goto flush_audits;
        }

        if (vault_token_id && vault_token_id[0] != '\0') {
            err = rail_pay_vault_mint_cryptogram(eng->vault, vault_token_id, psp,
                                                 amount_minor, currency, now_utc_ms,
                                                 &out_res->cryptogram_used);
            if (err != RAIL_OK) {
                rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, 0u, false, false, false);
                final_err = err;
                goto flush_audits;
            }
        }

        err = rail_pay__sim_authorize(eng, booking_id, psp, psp_idem, amount_minor,
                                      &http_st, &iso_code, &visa_cat, &mc_mac,
                                      &ambig, &lat_us, tx_ref);
        dcls = rail_pay_classify_decline(http_st, iso_code, visa_cat, mc_mac, ambig);

        /* Fast bounded 400ms status re-query if timeout was ambiguous */
        if (ambig) {
            bool confirmed_auth = false;
            if (rail_pay__sim_query_status(eng, psp, psp_idem,
                                           RAIL_PAY_AMBIGUOUS_REQUERY_MS,
                                           &confirmed_auth) == RAIL_OK && confirmed_auth) {
                err   = RAIL_OK;
                dcls  = RAIL_DECLINE_NONE;
                ambig = false;
            }
        }

        out_res->psp_used      = psp;
        out_res->iso8583_code  = iso_code;
        out_res->decline_class = dcls;
        out_res->attempts_made = attempts;
        rail_pay__copy_str(out_res->psp_idem_key, sizeof(out_res->psp_idem_key), psp_idem);
        rail_pay__copy_str(out_res->psp_tx_ref, sizeof(out_res->psp_tx_ref), tx_ref);

        if (err == RAIL_OK && dcls == RAIL_DECLINE_NONE) {
            rail_err_t perr = RAIL_ERR_DB;
            err = rail_pay__sim_capture(eng, psp, psp_idem);
            if (err != RAIL_OK) {
                rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, true, false, false);
                final_err = err;
                goto flush_audits;
            }

            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, false, true, true);
            out_res->state              = RAIL_PAY_ST_CAPTURED;
            out_res->failovers_occurred = failovers;
            out_res->psp_fee_minor      = rail_pay_calc_psp_fee(psp, funding, amount_minor);

            /* Persist CAPTURED with bounded retries; fail closed + alert outbox if DB persists fail! */
            for (int r = 0; r < 3; ++r) {
                perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                      rail_pay__profiles[(unsigned)psp].code,
                                                      vault_token_id, par_hash_or_null, amount_minor,
                                                      currency, sca_mode, funding,
                                                      RAIL_PAY_ST_CAPTURED, attempts, tx_ref,
                                                      now_utc_ms);
                if (perr == RAIL_OK) break;
            }
            if (perr != RAIL_OK) {
                char     cap_agg[48], cap_pay[256];
                uint64_t cap_ev = 0u;
                (void)snprintf(cap_agg, sizeof(cap_agg), "cap-%llu", (unsigned long long)booking_id);
                (void)snprintf(cap_pay, sizeof(cap_pay),
                               "{\"action\":\"RECONCILE_CAPTURE\",\"psp\":\"%s\","
                               "\"psp_idem\":\"%s\",\"psp_tx_ref\":\"%s\",\"amount_minor\":%lld}",
                               rail_pay__profiles[(unsigned)psp].code, psp_idem, tx_ref,
                               (long long)amount_minor);
                {
                    rail_err_t oerr = rail_store_outbox_enqueue(
                        eng->store, "payment_capture", cap_agg,
                        "rail.payments.reconcile_capture", intent_idem_key,
                        cap_pay, now_utc_ms, &cap_ev);
                    (void)oerr;
                }
                out_res->err = perr;
                final_err    = perr;
                goto flush_audits;
            }
            out_res->err = RAIL_OK;
            final_err    = RAIL_OK;
            goto flush_audits;
        }

        if (dcls == RAIL_DECLINE_HARD_NEVER_RETRY) {
            rail_err_t perr;
            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, false, false, false);
            rail_pay_vault_record_failure(eng->vault, velocity_key, now_utc_ms);
            out_res->state              = RAIL_PAY_ST_FAILED;
            out_res->failovers_occurred = failovers;
            out_res->retry_allowed      = false;
            out_res->add_to_hotlist     = (channel == RAIL_PAY_CH_TRANSIT_CEMV ||
                                           channel == RAIL_PAY_CH_TRANSIT_DEBT);
            perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                  rail_pay__profiles[(unsigned)psp].code,
                                                  vault_token_id, par_hash_or_null, amount_minor,
                                                  currency, sca_mode, funding, RAIL_PAY_ST_FAILED,
                                                  attempts, tx_ref, now_utc_ms);
            out_res->err = (perr != RAIL_OK) ? perr : RAIL_ERR_HARD_DECLINE;
            final_err    = out_res->err;
            goto flush_audits;
        }

        if (dcls == RAIL_DECLINE_INSUFFICIENT_FUNDS) {
            rail_payment_state_t st_fail;
            rail_err_t           perr;
            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, false, false, false);
            rail_pay_vault_record_failure(eng->vault, velocity_key, now_utc_ms);
            out_res->failovers_occurred = failovers;
            if (channel == RAIL_PAY_CH_TRANSIT_CEMV || channel == RAIL_PAY_CH_TRANSIT_DEBT) {
                st_fail                      = RAIL_PAY_ST_DEBT_RECOVERY;
                out_res->state               = RAIL_PAY_ST_DEBT_RECOVERY;
                out_res->enter_debt_recovery = true;
                out_res->add_to_hotlist      = true;
                out_res->retry_allowed       = true;
            } else {
                st_fail                = RAIL_PAY_ST_FAILED;
                out_res->state         = RAIL_PAY_ST_FAILED;
                out_res->retry_allowed = false;
            }
            perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                  rail_pay__profiles[(unsigned)psp].code,
                                                  vault_token_id, par_hash_or_null, amount_minor,
                                                  currency, sca_mode, funding, st_fail, attempts,
                                                  tx_ref, now_utc_ms);
            out_res->err = (perr != RAIL_OK) ? perr : RAIL_ERR_SOFT_DECLINE;
            final_err    = out_res->err;
            goto flush_audits;
        }

        if (dcls == RAIL_DECLINE_SCA_REQUIRED) {
            /* Issuer demands 3DS2 step-up (ISO 1A/65): PSP is healthy! Zero CB penalty, zero failover! */
            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, false, false, false);
            out_res->failovers_occurred = failovers;
            if (channel == RAIL_PAY_CH_TRANSIT_CEMV || channel == RAIL_PAY_CH_TRANSIT_DEBT) {
                rail_err_t perr;
                out_res->state          = RAIL_PAY_ST_FAILED;
                out_res->add_to_hotlist = true;
                out_res->retry_allowed  = false;
                perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                      rail_pay__profiles[(unsigned)psp].code,
                                                      vault_token_id, par_hash_or_null, amount_minor,
                                                      currency, sca_mode, funding, RAIL_PAY_ST_FAILED,
                                                      attempts, tx_ref, now_utc_ms);
                out_res->err = (perr != RAIL_OK) ? perr : RAIL_ERR_AUTH;
                final_err    = out_res->err;
                goto flush_audits;
            } else {
                uint8_t    chal_rnd[12];
                rail_err_t cerr = rail_csprng(chal_rnd, sizeof(chal_rnd));
                rail_err_t perr;
                if (cerr != RAIL_OK) {
                    out_res->state = RAIL_PAY_ST_FAILED;
                    out_res->err   = cerr;
                    final_err      = cerr;
                    goto flush_audits;
                }
                memcpy(out_res->acs_challenge_token, "3ds2_", 5u);
                (void)rail_hex_encode(chal_rnd, sizeof(chal_rnd),
                                      out_res->acs_challenge_token + 5u,
                                      sizeof(out_res->acs_challenge_token) - 5u);
                rail_secure_zero(chal_rnd, sizeof(chal_rnd));
                perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                      rail_pay__profiles[(unsigned)psp].code,
                                                      vault_token_id, par_hash_or_null, amount_minor,
                                                      currency, RAIL_SCA_3DS2_CHALLENGE, funding,
                                                      RAIL_PAY_ST_PENDING_3DS, attempts,
                                                      out_res->acs_challenge_token, now_utc_ms);
                if (perr != RAIL_OK) {
                    out_res->acs_challenge_token[0] = '\0';
                    out_res->state = RAIL_PAY_ST_FAILED;
                    out_res->err   = perr;
                    final_err      = perr;
                    goto flush_audits;
                }
                out_res->sca_mode      = RAIL_SCA_3DS2_CHALLENGE;
                out_res->state         = RAIL_PAY_ST_PENDING_3DS;
                out_res->retry_allowed = true;
                out_res->err           = RAIL_ERR_AUTH;
                final_err              = RAIL_ERR_AUTH;
                goto flush_audits;
            }
        }

        if (dcls == RAIL_DECLINE_SOFT_RETRYABLE) {
            /* Issuer soft decline (ISO 05 / MC MAC 24..30): PSP is healthy! Zero CB penalty, zero failover! */
            rail_payment_state_t st_fail;
            rail_err_t           perr;
            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, false, false, false);
            rail_pay_vault_record_failure(eng->vault, velocity_key, now_utc_ms);
            out_res->failovers_occurred = failovers;
            if (channel == RAIL_PAY_CH_TRANSIT_CEMV || channel == RAIL_PAY_CH_TRANSIT_DEBT) {
                st_fail                      = RAIL_PAY_ST_DEBT_RECOVERY;
                out_res->state               = RAIL_PAY_ST_DEBT_RECOVERY;
                out_res->enter_debt_recovery = true;
                out_res->add_to_hotlist      = true;
                out_res->retry_allowed       = true;
            } else {
                st_fail                = RAIL_PAY_ST_FAILED;
                out_res->state         = RAIL_PAY_ST_FAILED;
                out_res->retry_allowed = true;
            }
            perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                  rail_pay__profiles[(unsigned)psp].code,
                                                  vault_token_id, par_hash_or_null, amount_minor,
                                                  currency, sca_mode, funding, st_fail, attempts,
                                                  tx_ref, now_utc_ms);
            out_res->err = (perr != RAIL_OK) ? perr : RAIL_ERR_SOFT_DECLINE;
            final_err    = out_res->err;
            goto flush_audits;
        }

        /* Explicit guard: ONLY confirmed PSP transient faults (5xx / timeout / ISO 91/96) failover! */
        if (dcls != RAIL_DECLINE_PSP_TRANSIENT) {
            rail_err_t perr;
            rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, false, false, false);
            out_res->state              = RAIL_PAY_ST_FAILED;
            out_res->failovers_occurred = failovers;
            perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, psp_idem,
                                                  rail_pay__profiles[(unsigned)psp].code,
                                                  vault_token_id, par_hash_or_null, amount_minor,
                                                  currency, sca_mode, funding, RAIL_PAY_ST_FAILED,
                                                  attempts, tx_ref, now_utc_ms);
            out_res->err = (perr != RAIL_OK) ? perr : ((err != RAIL_OK) ? err : RAIL_ERR_SOFT_DECLINE);
            final_err    = out_res->err;
            goto flush_audits;
        }

        /* TRANSIENT 5XX OR AMBIGUOUS TIMEOUT -> FAILOVER TO NEXT HEALTHY PSP */
        rail_pay_psp_cb_record_outcome(eng, psp, now_utc_ms, lat_us, true, false, false);
        atomic_fetch_add_explicit(&eng->health[(unsigned)psp].total_failovers_out, 1u, memory_order_relaxed);
        rail_ctr_add(RAIL_CTR_PSP_FAILOVERS, 1u);

        if (ambig) {
            err = rail_pay__enqueue_reconcile_void(eng, booking_id, psp, psp_idem, tx_ref, now_utc_ms);
            if (err != RAIL_OK) {
                final_err = err;
                goto flush_audits;
            }
            out_res->ambiguous_void_queued = true;
        }

        if (deferred_cnt < RAIL_PSP_COUNT) {
            (void)snprintf(deferred_audits[deferred_cnt], sizeof(deferred_audits[deferred_cnt]),
                           "psp_failover:%s:http=%u:ambig=%u",
                           rail_pay__profiles[(unsigned)psp].code, (unsigned)http_st, ambig ? 1u : 0u);
            deferred_errs[deferred_cnt] = ambig ? RAIL_ERR_TIMEOUT : RAIL_ERR_PSP_UNAVAILABLE;
            deferred_cnt++;
        }

        failovers++;
        out_res->failovers_occurred = failovers;
    }

    {
        rail_err_t perr;
        out_res->state = RAIL_PAY_ST_FAILED;
        perr = rail_pay__persist_intent_state(eng, booking_id, intent_idem_key, "", "",
                                              vault_token_id, par_hash_or_null, amount_minor,
                                              currency, sca_mode, funding, RAIL_PAY_ST_FAILED,
                                              attempts, "", now_utc_ms);
        out_res->err = (perr != RAIL_OK) ? perr : RAIL_ERR_PSP_UNAVAILABLE;
        final_err    = out_res->err;
    }

flush_audits:
    for (size_t k = 0u; k < deferred_cnt; ++k) {
        rail_err_t aud_err = rail_store_audit_append(
            eng->store, eng->kek_ring, RAIL_AUDIT_PSP_FAILOVER, deferred_errs[k],
            "pay-orchestrator", 16u, NULL,
            deferred_audits[k], strlen(deferred_audits[k]), now_utc_ms, NULL);
        (void)aud_err; /* Failover rescue already succeeded; never retro-fail live customer */
    }
    return final_err;
}

RAIL_DEF rail_err_t rail_pay_booking_charge(
    rail_pay_engine_t *eng,
    const rail_pay_charge_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res)
{
    uint64_t                    t0;
    rail_err_t                  err;
    rail_store_payment_intent_t existing;
    rail_sca_mode_t             sca_mode;
    uint64_t                    vel_key;

    if (!eng || !eng->initialized || !req || !out_res ||
        req->amount_minor <= 0 || !rail_pay__valid_currency(req->currency) ||
        (unsigned)req->funding > RAIL_FUNDING_CORPORATE ||
        (unsigned)req->channel > RAIL_PAY_CH_TRANSIT_DEBT ||
        req->vault_token_id[0] == '\0') {
        return RAIL_ERR_INVALID;
    }

    t0 = rail_cycles_start();
    memset(out_res, 0, sizeof(*out_res));

    err = rail_pay_derive_intent_idem(eng, req->booking_id, req->attempt_group,
                                      req->amount_minor, req->currency, out_res->intent_idem_key);
    if (err != RAIL_OK) goto done;

    sca_mode          = rail_pay__determine_sca_mode(req);
    out_res->sca_mode = sca_mode;

    /* Atomic check-and-claim under eng->mu closes concurrent double-charge TOCTOU race */
    rail_mutex_lock(&eng->mu);
    /* Only a confirmed miss can be treated as a new intent. */
    err = rail_store_payment_intent_get(eng->store, out_res->intent_idem_key, &existing);
    if (err != RAIL_OK && err != RAIL_ERR_NOT_FOUND) {
        rail_mutex_unlock(&eng->mu);
        out_res->err = err;
        goto done;
    }
    if (err == RAIL_OK) {
        if (existing.state == (uint8_t)RAIL_PAY_ST_CAPTURED) {
            rail_mutex_unlock(&eng->mu);
            out_res->err               = RAIL_OK;
            out_res->state             = RAIL_PAY_ST_CAPTURED;
            out_res->idempotent_replay = true;
            out_res->psp_used          = rail_pay__find_psp_by_code(existing.psp_id);
            rail_pay__copy_str(out_res->psp_idem_key, sizeof(out_res->psp_idem_key), existing.psp_idem_key);
            rail_pay__copy_str(out_res->psp_tx_ref, sizeof(out_res->psp_tx_ref), existing.psp_tx_ref);
            out_res->psp_fee_minor = rail_pay_calc_psp_fee(out_res->psp_used,
                rail_pay__decode_funding_from_sca(existing.sca_mode), existing.amount_minor);
            err = RAIL_OK;
            goto done;
        }
        if (existing.state == (uint8_t)RAIL_PAY_ST_PENDING_3DS) {
            rail_mutex_unlock(&eng->mu);
            out_res->err               = RAIL_OK;
            out_res->state             = RAIL_PAY_ST_PENDING_3DS;
            out_res->sca_mode          = RAIL_SCA_3DS2_CHALLENGE;
            out_res->idempotent_replay = true;
            rail_pay__copy_str(out_res->acs_challenge_token, sizeof(out_res->acs_challenge_token),
                               existing.psp_tx_ref);
            err = RAIL_OK;
            goto done;
        }
        if (existing.state == (uint8_t)RAIL_PAY_ST_INIT ||
            existing.state == (uint8_t)RAIL_PAY_ST_AUTHORIZED) {
            rail_mutex_unlock(&eng->mu);
            out_res->err = RAIL_ERR_CONFLICT;
            err = RAIL_ERR_CONFLICT;
            goto done;
        }
    }

    /* Check velocity guard before inserting claim */
    vel_key = (req->velocity_key_hash != 0u)
                  ? req->velocity_key_hash
                  : rail_fnv1a64(req->vault_token_id, strlen(req->vault_token_id));
    err = rail_pay_vault_check_velocity(eng->vault, vel_key, now_utc_ms);
    if (err != RAIL_OK) {
        rail_mutex_unlock(&eng->mu);
        out_res->err   = err;
        out_res->state = RAIL_PAY_ST_FAILED;
        goto done;
    }

    if (sca_mode == RAIL_SCA_3DS2_CHALLENGE && !req->three_ds_verified) {
        uint8_t chal_rnd[12];
        err = rail_csprng(chal_rnd, sizeof(chal_rnd));
        if (err != RAIL_OK) {
            rail_mutex_unlock(&eng->mu);
            goto done;
        }
        memcpy(out_res->acs_challenge_token, "3ds2_", 5u);
        (void)rail_hex_encode(chal_rnd, sizeof(chal_rnd),
                              out_res->acs_challenge_token + 5u,
                              sizeof(out_res->acs_challenge_token) - 5u);
        rail_secure_zero(chal_rnd, sizeof(chal_rnd));
        err = rail_pay__persist_intent_state(eng, req->booking_id, out_res->intent_idem_key, "", "",
                                             req->vault_token_id, NULL, req->amount_minor,
                                             req->currency, sca_mode, req->funding,
                                             RAIL_PAY_ST_PENDING_3DS, 0u,
                                             out_res->acs_challenge_token, now_utc_ms);
        rail_mutex_unlock(&eng->mu);
        if (err != RAIL_OK) {
            out_res->acs_challenge_token[0] = '\0';
            out_res->err   = err;
            out_res->state = RAIL_PAY_ST_FAILED;
            goto done;
        }
        out_res->err   = RAIL_OK;
        out_res->state = RAIL_PAY_ST_PENDING_3DS;
        err = RAIL_OK;
        goto done;
    }

    /* Insert atomic INIT claim row BEFORE dropping lock so concurrent duplicate fails fast */
    err = rail_pay__persist_intent_state(eng, req->booking_id, out_res->intent_idem_key, "", "",
                                         req->vault_token_id, NULL, req->amount_minor,
                                         req->currency, sca_mode, req->funding,
                                         RAIL_PAY_ST_INIT, 0u, "", now_utc_ms);
    rail_mutex_unlock(&eng->mu);
    if (err != RAIL_OK) {
        out_res->err   = err;
        out_res->state = RAIL_PAY_ST_FAILED;
        goto done;
    }

    err = rail_pay__execute_failover_loop(eng, req->booking_id, out_res->intent_idem_key,
                                          req->vault_token_id, NULL, req->amount_minor,
                                          req->currency, req->channel, req->funding,
                                          sca_mode, vel_key, now_utc_ms, out_res);

done:
    rail_metric_record(RAIL_METRIC_PSP_AUTH_CAPTURE, t0);
    return err;
}

RAIL_DEF rail_err_t rail_pay_confirm_3ds2(
    rail_pay_engine_t *eng,
    const char *intent_idem_key,
    const char *eci,
    const char *cavv_hex,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res)
{
    uint64_t                    t0;
    char                        key_copy[65];
    rail_store_payment_intent_t pi;
    rail_pay_channel_t          ch;
    rail_card_funding_t         funding;
    rail_err_t                  err;

    if (!eng || !eng->initialized || !intent_idem_key || !eci || !cavv_hex || !out_res) {
        return RAIL_ERR_INVALID;
    }
    {
        size_t cavv_len = strlen(cavv_hex);
        if (strlen(eci) < 2u || cavv_len < 16u || cavv_len > 128u ||
            !rail_pay__all_hex(cavv_hex, cavv_len)) {
            return RAIL_ERR_AUTH;
        }
    }
    if (strcmp(eci, "05") != 0 && strcmp(eci, "02") != 0 && strcmp(eci, "06") != 0) {
        return RAIL_ERR_AUTH;
    }

    t0 = rail_cycles_start();
    rail_pay__copy_str(key_copy, sizeof(key_copy), intent_idem_key);
    memset(out_res, 0, sizeof(*out_res));

    /* Atomically claim PENDING_3DS -> AUTHORIZED so concurrent ACS callbacks never double-capture */
    rail_mutex_lock(&eng->mu);
    err = rail_store_payment_intent_get(eng->store, key_copy, &pi);
    if (err != RAIL_OK) {
        rail_mutex_unlock(&eng->mu);
        goto done;
    }
    funding = rail_pay__decode_funding_from_sca(pi.sca_mode);
    if (pi.state == (uint8_t)RAIL_PAY_ST_CAPTURED) {
        rail_mutex_unlock(&eng->mu);
        out_res->err               = RAIL_OK;
        out_res->state             = RAIL_PAY_ST_CAPTURED;
        out_res->idempotent_replay = true;
        out_res->psp_used          = rail_pay__find_psp_by_code(pi.psp_id);
        rail_pay__copy_str(out_res->intent_idem_key, sizeof(out_res->intent_idem_key), key_copy);
        rail_pay__copy_str(out_res->psp_idem_key, sizeof(out_res->psp_idem_key), pi.psp_idem_key);
        rail_pay__copy_str(out_res->psp_tx_ref, sizeof(out_res->psp_tx_ref), pi.psp_tx_ref);
        out_res->psp_fee_minor = rail_pay_calc_psp_fee(out_res->psp_used, funding, pi.amount_minor);
        err = RAIL_OK;
        goto done;
    }
    if (pi.state != (uint8_t)RAIL_PAY_ST_PENDING_3DS) {
        rail_mutex_unlock(&eng->mu);
        err = RAIL_ERR_CONFLICT;
        goto done;
    }

    pi.state          = (uint8_t)RAIL_PAY_ST_AUTHORIZED;
    pi.updated_utc_ms = now_utc_ms;
    err = rail_store_payment_intent_upsert(eng->store, &pi);
    rail_mutex_unlock(&eng->mu);
    if (err != RAIL_OK) goto done;

    rail_pay__copy_str(out_res->intent_idem_key, sizeof(out_res->intent_idem_key), key_copy);
    out_res->sca_mode = RAIL_SCA_3DS2_CHALLENGE;
    ch = (pi.currency == RAIL_CCY_EUR) ? RAIL_PAY_CH_ECOM_3DS2_EUR : RAIL_PAY_CH_ECOM_3DS2_GBP;

    err = rail_pay__execute_failover_loop(eng, pi.booking_id, out_res->intent_idem_key,
                                          pi.vault_token_id,
                                          pi.has_par_hash ? pi.par_hash : NULL,
                                          pi.amount_minor, pi.currency, ch, funding,
                                          RAIL_SCA_3DS2_CHALLENGE, 0u, now_utc_ms, out_res);

done:
    rail_metric_record(RAIL_METRIC_PSP_AUTH_CAPTURE, t0);
    return err;
}

RAIL_DEF rail_err_t rail_pay_contactless_eod_capture(
    rail_pay_engine_t *eng,
    const uint8_t par_hash[32],
    uint32_t transit_day_yyyymmdd,
    rail_money_t amount_minor,
    rail_currency_t currency,
    uint8_t debt_attempt_14d,
    uint8_t debt_attempt_30d,
    uint64_t now_utc_ms,
    rail_pay_charge_res_t *out_res)
{
    uint64_t                    t0;
    rail_pay_token_ref_t        tref;
    rail_store_payment_intent_t existing;
    bool                        has_vault_ref;
    uint64_t                    synthetic_id;
    rail_pay_channel_t          ch;
    rail_card_funding_t         funding;
    rail_err_t                  err;

    if (!eng || !eng->initialized || !par_hash || !out_res ||
        amount_minor <= 0 || !rail_pay__valid_currency(currency)) {
        return RAIL_ERR_INVALID;
    }

    if (debt_attempt_14d >= RAIL_PAY_DEBT_MAX_14D || debt_attempt_30d >= RAIL_PAY_DEBT_MAX_30D) {
        memset(out_res, 0, sizeof(*out_res));
        out_res->err            = RAIL_ERR_DENIED;
        out_res->state          = RAIL_PAY_ST_FAILED;
        out_res->add_to_hotlist = true;
        out_res->retry_allowed  = false;
        return RAIL_ERR_DENIED;
    }

    t0 = rail_cycles_start();
    memset(out_res, 0, sizeof(*out_res));

    synthetic_id = rail_get_be64(par_hash) ^ ((uint64_t)transit_day_yyyymmdd << 16u);
    err = rail_pay_derive_intent_idem(eng, synthetic_id, transit_day_yyyymmdd,
                                      amount_minor, currency, out_res->intent_idem_key);
    if (err != RAIL_OK) goto done;

    has_vault_ref = (rail_pay_vault_lookup_by_par_hash(eng->vault, par_hash, &tref) == RAIL_OK);
    funding       = has_vault_ref ? tref.funding : RAIL_FUNDING_DEBIT_UK_EEA;
    ch            = (debt_attempt_30d > 0u) ? RAIL_PAY_CH_TRANSIT_DEBT : RAIL_PAY_CH_TRANSIT_CEMV;
    out_res->sca_mode = RAIL_SCA_EXEMPT_RTS_ART12_TRANSIT;

    /* Atomic idempotent replay & in-flight claim check for Contactless EOD (zero double-charge!) */
    rail_mutex_lock(&eng->mu);
    err = rail_store_payment_intent_get(eng->store, out_res->intent_idem_key, &existing);
    if (err != RAIL_OK && err != RAIL_ERR_NOT_FOUND) {
        rail_mutex_unlock(&eng->mu);
        out_res->err = err;
        goto done;
    }
    if (err == RAIL_OK) {
        if (existing.state == (uint8_t)RAIL_PAY_ST_CAPTURED) {
            rail_mutex_unlock(&eng->mu);
            out_res->err               = RAIL_OK;
            out_res->state             = RAIL_PAY_ST_CAPTURED;
            out_res->idempotent_replay = true;
            out_res->psp_used          = rail_pay__find_psp_by_code(existing.psp_id);
            rail_pay__copy_str(out_res->psp_idem_key, sizeof(out_res->psp_idem_key), existing.psp_idem_key);
            rail_pay__copy_str(out_res->psp_tx_ref, sizeof(out_res->psp_tx_ref), existing.psp_tx_ref);
            out_res->psp_fee_minor = rail_pay_calc_psp_fee(out_res->psp_used,
                rail_pay__decode_funding_from_sca(existing.sca_mode), existing.amount_minor);
            err = RAIL_OK;
            goto done;
        }
        if (existing.state == (uint8_t)RAIL_PAY_ST_INIT) {
            rail_mutex_unlock(&eng->mu);
            out_res->err = RAIL_ERR_CONFLICT;
            err = RAIL_ERR_CONFLICT;
            goto done;
        }
    }
    err = rail_pay__persist_intent_state(eng, synthetic_id, out_res->intent_idem_key, "", "",
                                         has_vault_ref ? tref.vault_token_id : NULL, par_hash,
                                         amount_minor, currency, RAIL_SCA_EXEMPT_RTS_ART12_TRANSIT,
                                         funding, RAIL_PAY_ST_INIT, 0u, "", now_utc_ms);
    rail_mutex_unlock(&eng->mu);
    if (err != RAIL_OK) {
        out_res->err   = err;
        out_res->state = RAIL_PAY_ST_FAILED;
        goto done;
    }

    err = rail_pay__execute_failover_loop(eng, synthetic_id, out_res->intent_idem_key,
                                          has_vault_ref ? tref.vault_token_id : NULL,
                                          par_hash, amount_minor, currency, ch, funding,
                                          RAIL_SCA_EXEMPT_RTS_ART12_TRANSIT,
                                          0u, now_utc_ms, out_res);

done:
    rail_metric_record(RAIL_METRIC_PSP_AUTH_CAPTURE, t0);
    return err;
}

RAIL_DEF rail_err_t rail_pay_reconcile_outbox(
    rail_pay_engine_t *eng, uint64_t now_utc_ms, size_t *out_voided_count)
{
    size_t voided = 0u;
    if (!eng || !eng->initialized) return RAIL_ERR_INVALID;

    /* 1. Drain circular in-memory void ring cleanly under eng->mu (reclaiming slots!) */
    for (;;) {
        rail_pay_void_job_t job_copy;
        bool                has_job = false;

        rail_mutex_lock(&eng->mu);
        if (eng->void_pending > 0u) {
            job_copy = eng->void_jobs[eng->void_head];
            memset(&eng->void_jobs[eng->void_head], 0, sizeof(eng->void_jobs[eng->void_head]));
            eng->void_head = (eng->void_head + 1u) % RAIL_PAY_VOID_QUEUE_CAP;
            eng->void_pending--;
            has_job = job_copy.active;
        }
        rail_mutex_unlock(&eng->mu);
        if (!has_job) break;

        (void)rail_pay__sim_void(eng, job_copy.psp_id, job_copy.psp_idem_key);
        if (job_copy.outbox_event_id > 0u) {
            rail_err_t pub_err = rail_store_outbox_mark_published(
                eng->store, job_copy.outbox_event_id, now_utc_ms);
            if (pub_err != RAIL_OK) return pub_err;
        }
        voided++;
    }

    /* 2. Bound each reconciliation pass so a growing backlog cannot monopolise the worker. */
    for (size_t batch = 0u; batch < 64u; ++batch) {
        rail_store_outbox_event_t evs[32];
        size_t                    ev_cnt = 0u;
        rail_err_t                cerr = rail_store_outbox_claim_by_topic(
            eng->store, "rail.payments.reconcile_void", evs, 32u, &ev_cnt);
        if (cerr != RAIL_OK) return cerr;
        if (ev_cnt == 0u) break;
        for (size_t i = 0u; i < ev_cnt; ++i) {
            char psp_code[16], psp_idem[40];
            if (rail_json_find_str(evs[i].payload_json, strlen(evs[i].payload_json),
                                   "psp", psp_code, sizeof(psp_code), NULL) &&
                rail_json_find_str(evs[i].payload_json, strlen(evs[i].payload_json),
                                   "psp_idem", psp_idem, sizeof(psp_idem), NULL)) {
                (void)rail_pay__sim_void(eng, rail_pay__find_psp_by_code(psp_code), psp_idem);
                voided++;
            }
            {
                rail_err_t pub_err = rail_store_outbox_mark_published(
                    eng->store, evs[i].event_id, now_utc_ms);
                if (pub_err != RAIL_OK) return pub_err;
            }
        }
        if (ev_cnt < 32u) break;
    }

    if (out_voided_count) *out_voided_count = voided;
    return RAIL_OK;
}

RAIL_DEF void rail_pay_sim_count_tx_states(
    const rail_pay_engine_t *eng,
    uint64_t booking_id,
    size_t *out_total_auths,
    size_t *out_active_captures,
    size_t *out_voided)
{
    size_t   auths = 0u, caps = 0u, voids = 0u;
    uint32_t cnt;

    if (!eng || !eng->initialized) {
        if (out_total_auths)     *out_total_auths     = 0u;
        if (out_active_captures) *out_active_captures = 0u;
        if (out_voided)          *out_voided          = 0u;
        return;
    }

    cnt = atomic_load_explicit(&eng->sim_tx_count, memory_order_acquire);
    for (uint32_t i = 0u; i < cnt; ++i) {
        const rail_pay_sim_tx_t *t = &eng->sim_txs[i];
        if (atomic_load_explicit(&t->booking_id, memory_order_acquire) == booking_id) {
            if (atomic_load_explicit(&t->authorized, memory_order_acquire)) auths++;
            if (atomic_load_explicit(&t->captured, memory_order_acquire) &&
                !atomic_load_explicit(&t->refunded, memory_order_acquire)) caps++;
            if (atomic_load_explicit(&t->voided, memory_order_acquire)) voids++;
        }
    }
    if (out_total_auths)     *out_total_auths     = auths;
    if (out_active_captures) *out_active_captures = caps;
    if (out_voided)          *out_voided          = voids;
}

/* ========================================================================= */
/* E. AUTO-VECTORIZED LEDGER & MULTI-TOC RSP CLEARING ENGINE                 */
/* ========================================================================= */

RAIL_DEF RAIL_HOT rail_err_t rail_pay_verify_journal_balanced_vec(
    const rail_money_t * RAIL_RESTRICT debits,
    const rail_money_t * RAIL_RESTRICT credits,
    size_t count,
    rail_money_t *out_total)
{
    uint64_t u_dr = 0u, u_cr = 0u;
    uint64_t bad = 0u;

    if (!debits || !credits || count == 0u) return RAIL_ERR_INVALID;

    for (size_t i = 0u; i < count; ++i) {
        int64_t d = debits[i];
        int64_t c = credits[i];
        bad |= (uint64_t)((d < 0) | (c < 0) | (d > RAIL_PAY__MAG_SAFE_LIMIT) |
                          (c > RAIL_PAY__MAG_SAFE_LIMIT));
        u_dr += (uint64_t)d;
        u_cr += (uint64_t)c;
    }

    if (RAIL_LIKELY(bad == 0u && count <= 2048u)) {
        if (u_dr == 0u || u_dr != u_cr) return RAIL_ERR_CONFLICT;
        if (out_total) *out_total = (rail_money_t)u_dr;
        return RAIL_OK;
    }

    {
        int64_t s_dr = 0, s_cr = 0;
        for (size_t i = 0u; i < count; ++i) {
            if (debits[i] < 0 || credits[i] < 0) return RAIL_ERR_INVALID;
            if (!rail_add_i64(s_dr, debits[i], &s_dr) ||
                !rail_add_i64(s_cr, credits[i], &s_cr)) {
                return RAIL_ERR_OVERFLOW;
            }
        }
        if (s_dr <= 0 || s_dr != s_cr) return RAIL_ERR_CONFLICT;
        if (out_total) *out_total = s_dr;
        return RAIL_OK;
    }
}

RAIL_DEF RAIL_HOT void rail_pay_aggregate_entity_payouts_vec(
    const rail_money_t * RAIL_RESTRICT amounts,
    const uint8_t * RAIL_RESTRICT entity_ids,
    size_t count,
    rail_money_t out_totals[RAIL_UK_ENTITY_COUNT])
{
    if (!out_totals) return;
    if (!amounts || !entity_ids || count == 0u) {
        memset(out_totals, 0, sizeof(rail_money_t) * RAIL_UK_ENTITY_COUNT);
        return;
    }

    if (count <= 256u) {
        /* Small batches: L1-resident branchless vector scan */
        for (uint8_t eid = 0u; eid < RAIL_UK_ENTITY_COUNT; ++eid) {
            out_totals[eid] = rail_uk_sum_entity_money_vec(amounts, entity_ids, count, eid);
        }
    } else {
        /* Large EOD batches: single-pass unsigned accumulation (avoids 28x DRAM bandwidth!) */
        uint64_t acc[RAIL_UK_ENTITY_COUNT];
        memset(acc, 0, sizeof(acc));
        for (size_t i = 0u; i < count; ++i) {
            uint8_t eid = entity_ids[i];
            if (eid < RAIL_UK_ENTITY_COUNT) acc[eid] += (uint64_t)amounts[i];
        }
        for (size_t e = 0u; e < RAIL_UK_ENTITY_COUNT; ++e) {
            out_totals[e] = (rail_money_t)acc[e];
        }
    }
}

static rail_err_t rail_pay__journal_add_coalesced(
    rail_store_ledger_journal_t *j,
    const char *acct,
    const char *entity_code,
    rail_money_t debit_minor,
    rail_money_t credit_minor)
{
    if (debit_minor == 0 && credit_minor == 0) return RAIL_OK;
    for (uint32_t i = 0u; i < j->entry_count; ++i) {
        rail_store_ledger_entry_t *e = &j->entries[i];
        bool same_side = (debit_minor > 0 && e->debit_minor > 0) ||
                         (credit_minor > 0 && e->credit_minor > 0);
        if (same_side && strcmp(e->account_code, acct) == 0 &&
            strcmp(e->entity_code, entity_code) == 0) {
            if (!rail_add_i64(e->debit_minor, debit_minor, &e->debit_minor) ||
                !rail_add_i64(e->credit_minor, credit_minor, &e->credit_minor)) {
                return RAIL_ERR_OVERFLOW;
            }
            return RAIL_OK;
        }
    }
    if (j->entry_count >= RAIL_MAX_LEDGER_ENTRIES) return RAIL_ERR_OVERFLOW;
    {
        rail_store_ledger_entry_t *e = &j->entries[j->entry_count++];
        memset(e, 0, sizeof(*e));
        rail_pay__copy_str(e->account_code, sizeof(e->account_code), acct);
        rail_pay__copy_str(e->entity_code, sizeof(e->entity_code), entity_code);
        e->debit_minor  = debit_minor;
        e->credit_minor = credit_minor;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_commit_booking_settlement(
    rail_pay_engine_t *eng,
    const rail_pay_settlement_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_settlement_res_t *out_res)
{
    return rail_pay_commit_ticket_sale(eng, NULL, req, now_utc_ms, out_res);
}

RAIL_DEF rail_err_t rail_pay_commit_ticket_sale(
    rail_pay_engine_t *eng,
    const rail_store_booking_t *booking_or_null,
    const rail_pay_settlement_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_settlement_res_t *out_res)
{
    rail_uk_settle_req_t        uk_req;
    rail_store_ledger_journal_t jrnl;
    rail_store_attr_meta_t      meta;
    RAIL_CACHELINE_ALIGN rail_money_t dr_soa[RAIL_MAX_LEDGER_ENTRIES];
    RAIL_CACHELINE_ALIGN rail_money_t cr_soa[RAIL_MAX_LEDGER_ENTRIES];
    rail_money_t                psp_fee, net_psp_recv, check_total = 0;
    rail_err_t                  err;

    if (!eng || !eng->initialized || !req || !out_res ||
        req->gross_fare_minor <= 0 || !rail_pay__valid_currency(req->currency) ||
        req->split_count != (booking_or_null ? booking_or_null->split_count : 0u) ||
        (req->split_count != 0u) != (req->split_tickets != NULL) ||
        (unsigned)req->psp_used >= RAIL_PSP_COUNT ||
        (unsigned)req->card_funding > RAIL_FUNDING_CORPORATE ||
        req->leg_count == 0u || req->leg_count > RAIL_UK_MAX_JOURNEY_LEGS ||
        req->idempotency_key[0] == '\0') {
        return RAIL_ERR_INVALID;
    }

    memset(out_res, 0, sizeof(*out_res));
    psp_fee = rail_pay_calc_psp_fee(req->psp_used, req->card_funding, req->gross_fare_minor);
    if (!rail_sub_i64(req->gross_fare_minor, psp_fee, &net_psp_recv)) return RAIL_ERR_OVERFLOW;

    memset(&uk_req, 0, sizeof(uk_req));
    uk_req.gross_fare_p            = req->gross_fare_minor;
    uk_req.psp_fee_p               = psp_fee;
    uk_req.currency                = req->currency;
    uk_req.channel                 = req->sales_channel;
    uk_req.is_interavailable       = req->is_interavailable;
    uk_req.is_season               = req->is_season;
    uk_req.has_maltese_cross       = req->has_maltese_cross;
    uk_req.has_railcard            = (req->railcard_id != (uint8_t)RAIL_RC_NONE);
    uk_req.disruption_override     = req->disruption_override;
    uk_req.disruption_carrying_toc = req->disruption_carrying_toc;
    uk_req.disruption_divert_bps   = req->disruption_divert_bps;
    uk_req.leg_count               = req->leg_count;
    memcpy(uk_req.legs, req->legs, sizeof(rail_uk_settle_leg_t) * req->leg_count);

    err = rail_uk_split_attributions(&uk_req, &out_res->split);
    if (err != RAIL_OK) return err;
    RAIL_CHECK(out_res->split.reconciled_sum_p == req->gross_fare_minor);

    memset(&jrnl, 0, sizeof(jrnl));
    rail_pay__copy_str(jrnl.idempotency_key, sizeof(jrnl.idempotency_key), req->idempotency_key);
    rail_pay__copy_str(jrnl.event_type, sizeof(jrnl.event_type),
                       (req->channel_code == 2u) ? "CONTACTLESS_EOD" : "TICKET_SALE");
    jrnl.ref_id        = req->booking_id;
    jrnl.currency      = req->currency;
    jrnl.posted_utc_ms = now_utc_ms;

    if (net_psp_recv > 0) {
        err = rail_pay__journal_add_coalesced(&jrnl, rail_pay__psp_recv_acct(req->psp_used),
                                              "PSP", net_psp_recv, 0);
        if (err != RAIL_OK) return err;
    }
    if (psp_fee > 0) {
        err = rail_pay__journal_add_coalesced(&jrnl, "PSP_FEE_EXPENSE", "PSP", psp_fee, 0);
        if (err != RAIL_OK) return err;
    }

    for (uint8_t i = 0u; i < out_res->split.count; ++i) {
        const rail_uk_attribution_t *ln = &out_res->split.lines[i];
        if (ln->amount_p <= 0) continue;
        err = rail_pay__journal_add_coalesced(&jrnl, rail_pay__alloc_acct(ln->kind),
                                              ln->entity_code, 0, ln->amount_p);
        if (err != RAIL_OK) return err;
    }

    for (uint32_t i = 0u; i < jrnl.entry_count; ++i) {
        dr_soa[i] = jrnl.entries[i].debit_minor;
        cr_soa[i] = jrnl.entries[i].credit_minor;
    }
    err = rail_pay_verify_journal_balanced_vec(dr_soa, cr_soa, jrnl.entry_count, &check_total);
    if (err != RAIL_OK) return err;
    RAIL_CHECK(check_total == req->gross_fare_minor);

    memset(&meta, 0, sizeof(meta));
    meta.settlement_batch_id = req->settlement_batch_id;
    meta.corridor_id         = req->corridor_id;
    rail_pay__copy_str(meta.origin_crs, sizeof(meta.origin_crs), req->origin_crs);
    rail_pay__copy_str(meta.dest_crs, sizeof(meta.dest_crs), req->dest_crs);
    meta.channel        = (req->channel_code != 0u) ? req->channel_code : 1u;
    meta.fare_band      = (req->fare_band != 0u) ? req->fare_band : 2u;
    meta.railcard_id    = req->railcard_id;
    meta.is_peak        = req->is_peak ? 1u : 0u;
    meta.currency       = req->currency;
    meta.settled_utc_ms = now_utc_ms;

    err = rail_store_commit_sale_parts(eng->store, eng->kek_ring, booking_or_null, &jrnl, &meta,
                                      out_res->split.lines, out_res->split.count, req->gross_fare_minor,
                                      psp_fee, &out_res->journal_id, &out_res->outbox_event_id, req->split_tickets);
    if (err != RAIL_OK) return err;

    /* Post-DB checked balance accumulation across all 28 entities */
    rail_mutex_lock(&eng->mu);
    {
        rail_pay_entity_balances_t *bal = rail_pay__balances_for_ccy(eng, req->currency);
        for (uint8_t i = 0u; i < out_res->split.count; ++i) {
            const rail_uk_attribution_t *ln = &out_res->split.lines[i];
            if ((unsigned)ln->entity_id < RAIL_UK_ENTITY_COUNT) {
                unsigned eid = (unsigned)ln->entity_id;
                switch (ln->kind) {
                    case RAIL_ALLOC_CARRIER_ORCATS:
                    case RAIL_ALLOC_CARRIER_DEDICATED:
                    case RAIL_ALLOC_DISRUPTION_ACCEPT:
                        rail_pay__sat_add_i64(&bal->carrier_credits[eid], ln->amount_p);
                        bal->tx_counts[eid]++;
                        break;
                    case RAIL_ALLOC_INFRA_NR_VUC:
                    case RAIL_ALLOC_INFRA_NR_ICC:
                    case RAIL_ALLOC_INFRA_HS1:
                    case RAIL_ALLOC_INFRA_HEATHROW:
                    case RAIL_ALLOC_INFRA_EUROTUNNEL:
                        rail_pay__sat_add_i64(&bal->infra_credits[eid], ln->amount_p);
                        bal->tx_counts[eid]++;
                        break;
                    case RAIL_ALLOC_SFO_STATION:
                        rail_pay__sat_add_i64(&bal->sfo_credits[eid], ln->amount_p);
                        break;
                    case RAIL_ALLOC_TFL_MALTESE_CROSS:
                        rail_pay__sat_add_i64(&bal->maltese_credits[eid], ln->amount_p);
                        break;
                    default:
                        break;
                }
            } else if (ln->kind == RAIL_ALLOC_RETAIL_COMM) {
                rail_pay__sat_add_i64(&bal->total_retail_comm, ln->amount_p);
            } else if (ln->kind == RAIL_ALLOC_PSP_FEE) {
                rail_pay__sat_add_i64(&bal->total_psp_fees, ln->amount_p);
            }
        }
    }
    rail_mutex_unlock(&eng->mu);

    out_res->psp_fee_minor = psp_fee;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_process_delay_repay(
    rail_pay_engine_t *eng,
    const rail_pay_delay_repay_req_t *req,
    uint64_t now_utc_ms,
    rail_pay_delay_repay_res_t *out_res)
{
    rail_store_delay_repay_t claim;
    rail_err_t               err;

    if (!eng || !eng->initialized || !req || !out_res ||
        !rail_pay__valid_currency(req->dr_req.currency) ||
        req->responsible_toc_code[0] == '\0' || req->idempotency_key[0] == '\0') {
        return RAIL_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    err = rail_comp_calc_delay_repay(&req->dr_req, &out_res->dr_res);
    if (err != RAIL_OK) return err;

    /* Post idempotent reverse ledger journal FIRST so duplicate claims reject before DB side effects! */
    if (out_res->dr_res.approved && out_res->dr_res.payout_minor > 0) {
        rail_store_ledger_journal_t jrnl;
        rail_store_attr_meta_t      meta;

        memset(&jrnl, 0, sizeof(jrnl));
        rail_pay__copy_str(jrnl.idempotency_key, sizeof(jrnl.idempotency_key), req->idempotency_key);
        rail_pay__copy_str(jrnl.event_type, sizeof(jrnl.event_type), "DELAY_REPAY");
        jrnl.ref_id        = req->booking_id;
        jrnl.currency      = req->dr_req.currency;
        jrnl.posted_utc_ms = now_utc_ms;

        err = rail_pay__journal_add_coalesced(&jrnl, "TOC_PAYABLE", req->responsible_toc_code,
                                              out_res->dr_res.payout_minor, 0);
        if (err != RAIL_OK) return err;
        err = rail_pay__journal_add_coalesced(&jrnl, "CUSTOMER_REFUND_PAYABLE", "CUST",
                                              0, out_res->dr_res.payout_minor);
        if (err != RAIL_OK) return err;

        err = rail_store_ledger_post(eng->store, &jrnl, &out_res->journal_id);
        if (err != RAIL_OK) return err;

        memset(&meta, 0, sizeof(meta));
        meta.ledger_tx_id        = out_res->journal_id;
        meta.settlement_batch_id = req->settlement_batch_id;
        meta.corridor_id         = req->corridor_id;
        rail_pay__copy_str(meta.origin_crs, sizeof(meta.origin_crs), req->origin_crs);
        rail_pay__copy_str(meta.dest_crs, sizeof(meta.dest_crs), req->dest_crs);
        meta.channel        = 1u;
        meta.fare_band      = (req->fare_band != 0u) ? req->fare_band : 2u;
        meta.railcard_id    = req->railcard_id;
        meta.is_peak        = req->is_peak ? 1u : 0u;
        meta.currency       = req->dr_req.currency;
        meta.settled_utc_ms = now_utc_ms;

        err = rail_store_attribution_save_delay_repay(
            eng->store, eng->kek_ring, &meta, req->responsible_toc_code,
            out_res->dr_res.payout_minor, req->dr_req.ticket_price_minor);
        if (err != RAIL_OK) return err;
    }

    memset(&claim, 0, sizeof(claim));
    claim.booking_id = req->booking_id;
    memcpy(claim.subject_id, req->subject_id, RAIL_COMP_UUID_LEN);
    rail_pay__copy_str(claim.toc_code, sizeof(claim.toc_code), req->responsible_toc_code);
    claim.regime             = req->dr_req.regime;
    claim.delay_minutes      = req->dr_req.delay_minutes;
    claim.compensation_minor = out_res->dr_res.payout_minor;
    claim.currency           = req->dr_req.currency;
    claim.approved           = out_res->dr_res.approved;
    rail_pay__copy_str(claim.reason_code, sizeof(claim.reason_code), out_res->dr_res.reason_code);
    claim.created_utc_ms     = now_utc_ms;

    /* Persist claim row BEFORE mutating RAM balances or appending audit */
    err = rail_store_delay_repay_save(eng->store, &claim);
    if (err != RAIL_OK) return err;

    if (out_res->dr_res.approved && out_res->dr_res.payout_minor > 0) {
        const rail_uk_toc_t *toc = rail_uk_find_toc_by_code(req->responsible_toc_code);
        if (toc && (unsigned)toc->id < RAIL_UK_ENTITY_COUNT) {
            rail_mutex_lock(&eng->mu);
            rail_pay__sat_add_i64(
                &rail_pay__balances_for_ccy(eng, req->dr_req.currency)->delay_repay_debits[(unsigned)toc->id],
                out_res->dr_res.payout_minor);
            rail_mutex_unlock(&eng->mu);
        }
        err = rail_store_audit_append(eng->store, eng->kek_ring, RAIL_AUDIT_DELAY_REPAY, RAIL_OK,
                                      "delay-repay", 11u, req->subject_id,
                                      out_res->dr_res.reason_code, strlen(out_res->dr_res.reason_code),
                                      now_utc_ms, NULL);
        if (err != RAIL_OK) return err;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_process_refund(
    rail_pay_engine_t *eng,
    const rail_pay_refund_req_t *req,
    uint64_t now_utc_ms,
    uint64_t *out_journal_id)
{
    rail_store_ledger_journal_t jrnl;
    rail_store_booking_t        bk;
    const rail_uk_toc_t        *toc;
    rail_err_t                  err;

    if (!eng || !eng->initialized || !req || req->refund_minor <= 0 ||
        req->refund_minor > req->original_gross_minor ||
        !rail_pay__valid_currency(req->currency) ||
        req->primary_toc_code[0] == '\0' || req->idempotency_key[0] == '\0' ||
        (unsigned)req->original_psp >= RAIL_PSP_COUNT) {
        return RAIL_ERR_INVALID;
    }

    memset(&jrnl, 0, sizeof(jrnl));
    rail_pay__copy_str(jrnl.idempotency_key, sizeof(jrnl.idempotency_key), req->idempotency_key);
    rail_pay__copy_str(jrnl.event_type, sizeof(jrnl.event_type), "TICKET_REFUND");
    jrnl.ref_id        = req->booking_id;
    jrnl.currency      = req->currency;
    jrnl.posted_utc_ms = now_utc_ms;

    err = rail_pay__journal_add_coalesced(&jrnl, "TOC_PAYABLE", req->primary_toc_code,
                                          req->refund_minor, 0);
    if (err != RAIL_OK) return err;
    err = rail_pay__journal_add_coalesced(&jrnl, rail_pay__psp_recv_acct(req->original_psp),
                                          "PSP", 0, req->refund_minor);
    if (err != RAIL_OK) return err;

    toc = rail_uk_find_toc_by_code(req->primary_toc_code);
    if (!toc || (unsigned)toc->id >= RAIL_UK_TOC_COUNT) return RAIL_ERR_INVALID;
    rail_mutex_lock(&eng->mu);
    if (req->full_refund) {
        /* Keep the balance snapshot and journal in the same transaction as
         * ticket surrender. Storage rechecks scans and status under its lock. */
        rail_store_payment_intent_t adj;
        rail_pay_entity_balances_t *bal = rail_pay__balances_for_ccy(eng, req->currency);
        rail_money_t next_ref;
        if (!rail_add_i64(bal->refund_debits[toc->id], req->refund_minor, &next_ref)) {
            rail_mutex_unlock(&eng->mu);
            return RAIL_ERR_OVERFLOW;
        }
        err = rail_pay__prepare_entity_adj_locked(eng, req->currency, toc->entity_code,
            next_ref, bal->chargeback_debits[toc->id], now_utc_ms, &adj);
        if (err == RAIL_OK) {
            err = rail_store_booking_refund(eng->store, req->booking_id, now_utc_ms,
                req->disruption_override, req->issuance_recovery, &jrnl, &adj, out_journal_id);
        }
        if (err == RAIL_OK) bal->refund_debits[toc->id] = next_ref;
        rail_mutex_unlock(&eng->mu);
        return err;
    }

    /* A partial adjustment leaves the ticket in circulation. */
    if (req->booking_id > 0u) {
        rail_err_t bk_err = rail_store_booking_get(eng->store, req->booking_id, &bk);
        if (bk_err == RAIL_OK) {
            if (bk.status != (uint8_t)RAIL_BOOK_CONFIRMED) {
                rail_mutex_unlock(&eng->mu);
                return RAIL_ERR_CONFLICT;
            }
            if (bk.scan_count > 0u && !req->disruption_override) {
                rail_mutex_unlock(&eng->mu);
                return RAIL_ERR_DENIED;
            }
        } else {
            rail_mutex_unlock(&eng->mu);
            return bk_err;
        }
    }

    err = rail_store_ledger_post(eng->store, &jrnl, out_journal_id);
    if (err != RAIL_OK) {
        rail_mutex_unlock(&eng->mu);
        return err;
    }

    {
        unsigned                    eid = (unsigned)toc->id;
        rail_pay_entity_balances_t *bal = rail_pay__balances_for_ccy(eng, req->currency);
        rail_money_t                next_ref = bal->refund_debits[eid];
        rail_pay__sat_add_i64(&next_ref, req->refund_minor);
        err = rail_pay__persist_entity_adj_locked(eng, req->currency, toc->entity_code,
                                                  next_ref, bal->chargeback_debits[eid],
                                                  now_utc_ms);
        if (err != RAIL_OK) {
            rail_mutex_unlock(&eng->mu);
            return err;
        }
        bal->refund_debits[eid] = next_ref;
    }
    rail_mutex_unlock(&eng->mu);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_process_chargeback(
    rail_pay_engine_t *eng,
    const rail_pay_chargeback_req_t *req,
    uint64_t now_utc_ms,
    uint64_t *out_journal_id)
{
    rail_store_ledger_journal_t jrnl;
    rail_money_t                fee, total_cr = 0;
    rail_err_t                  err;

    if (!eng || !eng->initialized || !req || req->disputed_minor <= 0 ||
        !rail_pay__valid_currency(req->currency) ||
        req->primary_toc_code[0] == '\0' || req->idempotency_key[0] == '\0' ||
        (unsigned)req->original_psp >= RAIL_PSP_COUNT) {
        return RAIL_ERR_INVALID;
    }

    memset(&jrnl, 0, sizeof(jrnl));
    rail_pay__copy_str(jrnl.idempotency_key, sizeof(jrnl.idempotency_key), req->idempotency_key);
    jrnl.ref_id        = req->booking_id;
    jrnl.currency      = req->currency;
    jrnl.posted_utc_ms = now_utc_ms;

    if (req->stage == RAIL_CB_STAGE_OPENED) {
        fee = (req->dispute_fee_minor > 0) ? req->dispute_fee_minor : RAIL_PAY_CHARGEBACK_FEE_MINOR;
        if (!rail_add_i64(req->disputed_minor, fee, &total_cr)) return RAIL_ERR_OVERFLOW;
        rail_pay__copy_str(jrnl.event_type, sizeof(jrnl.event_type), "CHARGEBACK_OPEN");
        err = rail_pay__journal_add_coalesced(&jrnl, "CHARGEBACK_DISPUTE_RECV", "DSP", req->disputed_minor, 0);
        if (err != RAIL_OK) return err;
        err = rail_pay__journal_add_coalesced(&jrnl, "CHARGEBACK_LOSS_EXPENSE", "FEE", fee, 0);
        if (err != RAIL_OK) return err;
        err = rail_pay__journal_add_coalesced(&jrnl, rail_pay__psp_recv_acct(req->original_psp),
                                              "PSP", 0, total_cr);
        if (err != RAIL_OK) return err;
    } else if (req->stage == RAIL_CB_STAGE_WON) {
        rail_pay__copy_str(jrnl.event_type, sizeof(jrnl.event_type), "CHARGEBACK_WON");
        err = rail_pay__journal_add_coalesced(&jrnl, rail_pay__psp_recv_acct(req->original_psp),
                                              "PSP", req->disputed_minor, 0);
        if (err != RAIL_OK) return err;
        err = rail_pay__journal_add_coalesced(&jrnl, "CHARGEBACK_DISPUTE_RECV", "DSP", 0, req->disputed_minor);
        if (err != RAIL_OK) return err;
    } else if (req->stage == RAIL_CB_STAGE_LOST) {
        rail_pay__copy_str(jrnl.event_type, sizeof(jrnl.event_type), "CHARGEBACK_LOST");
        err = rail_pay__journal_add_coalesced(&jrnl, "TOC_PAYABLE", req->primary_toc_code,
                                              req->disputed_minor, 0);
        if (err != RAIL_OK) return err;
        err = rail_pay__journal_add_coalesced(&jrnl, "CHARGEBACK_DISPUTE_RECV", "DSP", 0, req->disputed_minor);
        if (err != RAIL_OK) return err;
    } else {
        return RAIL_ERR_INVALID;
    }

    /* Post durable journal FIRST; mutate RAM balances ONLY AFTER DB commit succeeds! */
    err = rail_store_ledger_post(eng->store, &jrnl, out_journal_id);
    if (err != RAIL_OK) return err;

    if (req->stage == RAIL_CB_STAGE_LOST) {
        const rail_uk_toc_t *toc = rail_uk_find_toc_by_code(req->primary_toc_code);
        if (toc && (unsigned)toc->id < RAIL_UK_ENTITY_COUNT) {
            unsigned                    eid = (unsigned)toc->id;
            rail_pay_entity_balances_t *bal = rail_pay__balances_for_ccy(eng, req->currency);
            rail_money_t                next_cb;
            rail_mutex_lock(&eng->mu);
            next_cb = bal->chargeback_debits[eid];
            rail_pay__sat_add_i64(&next_cb, req->disputed_minor);
            err = rail_pay__persist_entity_adj_locked(eng, req->currency, toc->entity_code,
                                                      bal->refund_debits[eid], next_cb,
                                                      now_utc_ms);
            if (err != RAIL_OK) {
                rail_mutex_unlock(&eng->mu);
                return err;
            }
            bal->chargeback_debits[eid] = next_cb;
            rail_mutex_unlock(&eng->mu);
        }
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_rsp_payout_manifest_json(
    rail_pay_engine_t *eng,
    uint32_t business_day_yyyymmdd,
    uint32_t payout_day_yyyymmdd,
    rail_currency_t currency,
    rail_buf_t *out_buf,
    uint8_t out_manifest_sha256[32])
{
    rail_pay_entity_balances_t        snap;
    RAIL_CACHELINE_ALIGN rail_money_t payouts[RAIL_UK_ENTITY_COUNT];
    RAIL_CACHELINE_ALIGN rail_money_t carry_fwd[RAIL_UK_ENTITY_COUNT];
    /* Full content-addressed header (28B) + 28 * 16B entity amounts = 476 bytes */
    uint8_t      canon[28u + RAIL_UK_ENTITY_COUNT * 16u];
    uint8_t      digest[32];
    char         sha_hex[65];
    rail_money_t total_payout = 0;
    rail_err_t   err;
    size_t       emitted = 0u;

    if (!eng || !eng->initialized || !out_buf || !rail_pay__valid_currency(currency)) {
        return RAIL_ERR_INVALID;
    }

    rail_mutex_lock(&eng->mu);
    snap = *rail_pay__balances_for_ccy(eng, currency);
    rail_mutex_unlock(&eng->mu);

    /* Overflow-checked + INT64_MIN-safe net payout computation across all 28 entities */
    for (size_t i = 0u; i < RAIL_UK_ENTITY_COUNT; ++i) {
        rail_money_t cr = 0, dr = 0, net = 0;
        if (!rail_add_i64(snap.carrier_credits[i], snap.infra_credits[i], &cr) ||
            !rail_add_i64(cr, snap.sfo_credits[i], &cr) ||
            !rail_add_i64(cr, snap.maltese_credits[i], &cr) ||
            !rail_add_i64(snap.refund_debits[i], snap.delay_repay_debits[i], &dr) ||
            !rail_add_i64(dr, snap.chargeback_debits[i], &dr) ||
            !rail_sub_i64(cr, dr, &net) ||
            net == INT64_MIN) {
            return RAIL_ERR_OVERFLOW;
        }
        payouts[i]   = (net > 0) ? net : 0;
        carry_fwd[i] = (net < 0) ? -net : 0;
    }

    /* Version 1 hashes dates, currency, fees and the fixed-order net payment
     * and carry amounts. Display labels and per-entity breakdowns are excluded. */
    rail_put_be32(canon + 0u,  business_day_yyyymmdd);
    rail_put_be32(canon + 4u,  payout_day_yyyymmdd);
    rail_put_be32(canon + 8u,  (uint32_t)currency);
    rail_put_be64(canon + 12u, (uint64_t)snap.total_psp_fees);
    rail_put_be64(canon + 20u, (uint64_t)snap.total_retail_comm);
    for (size_t i = 0u; i < RAIL_UK_ENTITY_COUNT; ++i) {
        rail_put_be64(canon + 28u + i * 16u,      (uint64_t)payouts[i]);
        rail_put_be64(canon + 28u + i * 16u + 8u, (uint64_t)carry_fwd[i]);
        if (!rail_add_i64(total_payout, payouts[i], &total_payout)) {
            return RAIL_ERR_OVERFLOW;
        }
    }

    err = rail_sha256(canon, sizeof(canon), digest);
    if (err != RAIL_OK) return err;
    if (out_manifest_sha256) memcpy(out_manifest_sha256, digest, 32u);
    (void)rail_hex_encode(digest, 32u, sha_hex, sizeof(sha_hex));

    err = rail_buf_printf(out_buf,
        "{\"manifest_version\":1,\"business_day\":%u,\"payout_day_t1\":%u,"
        "\"currency\":\"%s\",\"total_payout_minor\":%lld,"
        "\"total_psp_fees_minor\":%lld,\"total_retail_comm_minor\":%lld,"
        "\"manifest_sha256\":\"%s\",\"entities\":[",
        business_day_yyyymmdd, payout_day_yyyymmdd,
        (currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
        (long long)total_payout,
        (long long)snap.total_psp_fees,
        (long long)snap.total_retail_comm,
        sha_hex);
    if (err != RAIL_OK) return err;

    for (size_t i = 0u; i < RAIL_UK_ENTITY_COUNT; ++i) {
        const rail_uk_toc_t *ent = rail_uk_toc_get((rail_uk_toc_id_t)i);
        if (!ent) continue;
        if (payouts[i] == 0 && carry_fwd[i] == 0 && snap.tx_counts[i] == 0u) continue;
        if (emitted++ > 0u) {
            err = rail_buf_put_char(out_buf, ',');
            if (err != RAIL_OK) return err;
        }
        err = rail_buf_printf(out_buf, "{\"code\":\"%s\",\"name\":\"", ent->entity_code);
        if (err != RAIL_OK) return err;
        err = rail_json_escape(out_buf, ent->name, strlen(ent->name));
        if (err != RAIL_OK) return err;
        err = rail_buf_printf(out_buf,
            "\",\"role\":\"%s\","
            "\"carrier_minor\":%lld,\"infra_minor\":%lld,\"sfo_minor\":%lld,"
            "\"maltese_minor\":%lld,\"delay_repay_minor\":%lld,"
            "\"refund_minor\":%lld,\"chargeback_minor\":%lld,"
            "\"net_t1_payout_minor\":%lld,\"carry_forward_minor\":%lld,\"tx_count\":%llu}",
            rail_uk_entity_role_str(ent->portal_role),
            (long long)snap.carrier_credits[i],
            (long long)snap.infra_credits[i],
            (long long)snap.sfo_credits[i],
            (long long)snap.maltese_credits[i],
            (long long)snap.delay_repay_debits[i],
            (long long)snap.refund_debits[i],
            (long long)snap.chargeback_debits[i],
            (long long)payouts[i],
            (long long)carry_fwd[i],
            (unsigned long long)snap.tx_counts[i]);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(out_buf, "]}");
    return (err == RAIL_OK && !out_buf->truncated) ? RAIL_OK : RAIL_ERR_NOMEM;
}

/* ========================================================================= */
/* F. SIGNED UK RSP AZTEC ETICKET / UTN ISSUER & GATE ANTI-REPLAY VERIFIER   */
/* ========================================================================= */

static size_t rail_pay__eticket_serialize_canonical(
    const rail_eticket_t *tk, uint8_t out[64])
{
    size_t pos = 0u;
    memset(out, 0, 64u);
    memcpy(out + pos, "RSP1", 4u);              pos += 4u;
    memcpy(out + pos, tk->utn, 11u);            pos += 11u;
    memcpy(out + pos, tk->origin_crs, 3u);      pos += 3u;
    memcpy(out + pos, tk->dest_crs, 3u);        pos += 3u;
    memcpy(out + pos, tk->toc_code, 3u);        pos += 3u;
    out[pos++] = tk->fare_tier;
    out[pos++] = tk->railcard_id;
    out[pos++] = tk->is_return;
    out[pos++] = (uint8_t)tk->currency;
    rail_put_be16(out + pos, tk->max_scans);            pos += 2u;
    rail_put_be64(out + pos, tk->booking_id);           pos += 8u;
    rail_put_be64(out + pos, tk->valid_from_utc_ms);    pos += 8u;
    rail_put_be64(out + pos, tk->valid_until_utc_ms);   pos += 8u;
    rail_put_be64(out + pos, (uint64_t)tk->fare_minor); pos += 8u;
    return pos;
}

RAIL_DEF rail_err_t rail_pay_eticket_issue(
    const rail_pay_engine_t *eng,
    const rail_store_booking_t *booking,
    uint64_t valid_from_utc_ms,
    uint64_t valid_until_utc_ms,
    rail_eticket_t *out_ticket)
{
    static const char crockford[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    uint8_t    canon[64];
    size_t     canon_len;
    char       sig_b64[48];
    size_t     sig_b64_len = 0u;
    int        written;
    rail_err_t err;

    if (!eng || !eng->initialized || !booking || !out_ticket ||
        booking->booking_id == 0u || booking->net_fare_minor < 0 ||
        valid_until_utc_ms <= valid_from_utc_ms ||
        !rail_pay__valid_currency(booking->currency) ||
        booking->origin_crs[0] == '\0' || booking->dest_crs[0] == '\0') {
        return RAIL_ERR_INVALID;
    }

    memset(out_ticket, 0, sizeof(*out_ticket));

    if (memchr(booking->utn, 0, sizeof(booking->utn)) == booking->utn + RAIL_PAY_UTN_LEN) {
        memcpy(out_ticket->utn, booking->utn, RAIL_PAY_UTN_LEN);
        out_ticket->utn[RAIL_PAY_UTN_LEN] = '\0';
    } else {
        uint8_t rnd[9];
        err = rail_csprng(rnd, sizeof(rnd));
        if (err != RAIL_OK) return err;
        out_ticket->utn[0] = 'U';
        out_ticket->utn[1] = 'K';
        for (size_t i = 0u; i < 9u; ++i) {
            out_ticket->utn[2u + i] = crockford[rnd[i] & 31u];
        }
        out_ticket->utn[RAIL_PAY_UTN_LEN] = '\0';
        rail_secure_zero(rnd, sizeof(rnd));
    }

    out_ticket->booking_id         = booking->booking_id;
    rail_pay__copy_str(out_ticket->origin_crs, sizeof(out_ticket->origin_crs), booking->origin_crs);
    rail_pay__copy_str(out_ticket->dest_crs, sizeof(out_ticket->dest_crs), booking->dest_crs);
    rail_pay__copy_str(out_ticket->toc_code, sizeof(out_ticket->toc_code),
                       booking->toc_primary[0] ? booking->toc_primary : "GR");
    out_ticket->fare_tier          = booking->fare_tier;
    out_ticket->railcard_id        = booking->railcard_id;
    out_ticket->is_return          = booking->is_return;
    out_ticket->max_scans          = (booking->max_scans > 0u) ? booking->max_scans
                                                               : (booking->is_return ? 2u : 1u);
    out_ticket->valid_from_utc_ms  = valid_from_utc_ms;
    out_ticket->valid_until_utc_ms = valid_until_utc_ms;
    out_ticket->fare_minor         = booking->net_fare_minor;
    out_ticket->currency           = booking->currency;

    canon_len = rail_pay__eticket_serialize_canonical(out_ticket, canon);
    err = rail_hmac_sha256(eng->eticket_hmac_key, 32u, canon, canon_len, out_ticket->hmac_sig);
    if (err != RAIL_OK) return err;
    /* A saved split leg must reproduce its signature. In particular, never
     * use the first UTN to mint an extra through ticket for the whole order. */
    if (booking->split_count && !rail_ct_equal(booking->eticket_sig, out_ticket->hmac_sig, 32u)) {
        rail_secure_zero(out_ticket, sizeof(*out_ticket));
        return RAIL_ERR_TAMPERED;
    }

    err = rail_b64url_encode(out_ticket->hmac_sig, 32u, sig_b64, sizeof(sig_b64), &sig_b64_len);
    if (err != RAIL_OK) return err;
    sig_b64[sig_b64_len] = '\0';

    written = snprintf(out_ticket->compact_aztec_payload, sizeof(out_ticket->compact_aztec_payload),
                       "RSP1|%s|%s|%s|%s|%u|%u|%llu|%llu|%u|%s",
                       out_ticket->utn, out_ticket->origin_crs, out_ticket->dest_crs,
                       out_ticket->toc_code, (unsigned)out_ticket->fare_tier,
                       (unsigned)out_ticket->railcard_id,
                       (unsigned long long)out_ticket->valid_from_utc_ms,
                       (unsigned long long)out_ticket->valid_until_utc_ms,
                       (unsigned)out_ticket->max_scans, sig_b64);
    if (written < 0 || (size_t)written >= sizeof(out_ticket->compact_aztec_payload)) {
        return RAIL_ERR_NOMEM;
    }
    return RAIL_OK;
}

/* Reconstruction must use the original issuance window, even after a change of seat. */
static rail_err_t rail_pay__part_ticket(const rail_pay_engine_t *eng,
    const rail_store_booking_t *bk, rail_eticket_t *ticket)
{
    uint64_t issued = bk->created_utc_ms;
    return rail_pay_eticket_issue(eng, bk, issued > 60000u ? issued - 60000u : 0u,
                                  rail_pay__sat_add_u64(issued, UINT64_C(86400000)), ticket);
}

RAIL_DEF rail_err_t rail_pay_issue_split(
    const rail_pay_engine_t *eng, rail_store_booking_t *bk, const rail_uk_split_result_t *split,
    rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS])
{
    rail_money_t total = 0;
    if (!eng || !eng->initialized || !bk || !split || !parts || !split->is_split ||
        !split->nrcot_14_2_valid || split->split_count < 2u || split->split_count > RAIL_UK_MAX_SPLIT_LEGS ||
        split->split_total_p != bk->net_fare_minor || bk->net_fare_minor <= 0 || !bk->max_scans ||
        bk->scan_count || bk->split_count) return RAIL_ERR_INVALID;
    rail_store_booking_t leg = *bk;
    /* An empty UTN tells the normal issuer to mint a fresh 11-character reference. */
    leg.utn[0] = '\0';
    for (uint8_t i = 0u; i < split->split_count; ++i) {
        const rail_uk_split_leg_t *src = &split->legs[i];
        const rail_uk_toc_t *toc = rail_uk_toc_get(src->toc_id);
        if (!toc || src->fare_p < 0 || src->from_crs[3] || src->to_crs[3] ||
            strncmp(src->from_crs, i ? leg.dest_crs : bk->origin_crs, 4u) ||
            !strncmp(src->from_crs, src->to_crs, 4u)) return RAIL_ERR_INVALID;
        if (!rail_add_i64(total, src->fare_p, &total)) return RAIL_ERR_OVERFLOW;
        memcpy(leg.origin_crs, src->from_crs, 4u);
        memcpy(leg.dest_crs, src->to_crs, 4u);
        rail_pay__copy_str(leg.toc_primary, sizeof(leg.toc_primary), toc->entity_code);
        leg.net_fare_minor = src->fare_p;
        rail_err_t err = rail_pay__part_ticket(eng, &leg, &parts[i]);
        if (err != RAIL_OK) return err;
        for (uint8_t j = 0u; j < i; ++j)
            if (!strcmp(parts[i].utn, parts[j].utn)) return RAIL_ERR_CONFLICT;
    }
    if (total != bk->net_fare_minor || strncmp(leg.dest_crs, bk->dest_crs, 4u)) return RAIL_ERR_CONFLICT;
    memcpy(bk->utn, parts[0].utn, sizeof(parts[0].utn));
    memcpy(bk->eticket_sig, parts[0].hmac_sig, sizeof(bk->eticket_sig));
    bk->split_count = split->split_count;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_split_list(
    const rail_pay_engine_t *eng, const rail_store_booking_t *bk,
    rail_eticket_t parts[RAIL_UK_MAX_SPLIT_LEGS], uint8_t *count)
{
    rail_store_booking_t legs[RAIL_UK_MAX_SPLIT_LEGS];
    if (!eng || !eng->initialized || !bk || !parts || !count) return RAIL_ERR_INVALID;
    *count = 0u;
    if (!bk->split_count) return RAIL_OK;
    rail_err_t err = rail_store_split_list(eng->store, bk, legs);
    if (err != RAIL_OK) return err;
    for (uint8_t i = 0u; i < bk->split_count; ++i) {
        err = rail_pay__part_ticket(eng, &legs[i], &parts[i]);
        if (err != RAIL_OK) return err;
    }
    *count = bk->split_count;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pay_eticket_verify_and_scan(
    rail_pay_engine_t *eng,
    const rail_eticket_t *ticket,
    uint64_t now_utc_ms,
    uint16_t *out_scan_count)
{
    uint8_t              canon[64];
    uint8_t              expected_sig[32];
    size_t               canon_len;
    rail_store_booking_t bk;
    rail_err_t           err;

    if (!eng || !eng->initialized || !ticket ||
        memchr(ticket->utn, 0, sizeof(ticket->utn)) != ticket->utn + RAIL_PAY_UTN_LEN) {
        return RAIL_ERR_INVALID;
    }

    canon_len = rail_pay__eticket_serialize_canonical(ticket, canon);
    err = rail_hmac_sha256(eng->eticket_hmac_key, 32u, canon, canon_len, expected_sig);
    if (err != RAIL_OK) return err;

    if (!rail_ct_equal(expected_sig, ticket->hmac_sig, 32u)) {
        rail_secure_zero(expected_sig, sizeof(expected_sig));
        return RAIL_ERR_TAMPERED;
    }
    rail_secure_zero(expected_sig, sizeof(expected_sig));

    if (now_utc_ms < ticket->valid_from_utc_ms || now_utc_ms > ticket->valid_until_utc_ms) {
        return RAIL_ERR_TIMEOUT;
    }

    err = rail_store_ticket_get_by_utn(eng->store, ticket->utn, &bk);
    if (err != RAIL_OK) return err;
    if (bk.booking_id != ticket->booking_id ||
        !rail_ct_equal(bk.eticket_sig, ticket->hmac_sig, 32u)) {
        return RAIL_ERR_TAMPERED;
    }

    return rail_store_booking_mark_scanned(eng->store, ticket->utn, now_utc_ms, out_scan_count);
}

/* ========================================================================= */
/* G. LIVE MULTI-PSP TELEMETRY JSON EXPORTER (/api/v1/payments/status)       */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_pay_status_json(
    const rail_pay_engine_t *eng,
    rail_pay_channel_t channel,
    uint64_t now_utc_ms,
    rail_buf_t *out_buf)
{
    rail_telemetry_snap_t snap;
    rail_err_t            err;

    if (!eng || !eng->initialized || !out_buf || (unsigned)channel >= 4u) {
        return RAIL_ERR_INVALID;
    }

    rail_telemetry_snapshot(&snap);
    err = rail_buf_printf(out_buf,
        "{\"timestamp_ms\":%llu,\"channel\":%u,\"total_failovers\":%llu,"
        "\"bookings_committed\":%llu,\"hot_path_mallocs\":%llu,"
        "\"hdr_route_p50_ns\":%llu,\"hdr_route_p99_ns\":%llu,\"hdr_route_avg_cycles\":%llu,"
        "\"hdr_auth_p50_ns\":%llu,\"hdr_auth_p99_ns\":%llu,\"hdr_auth_avg_cycles\":%llu,"
        "\"hdr_ledger_p50_ns\":%llu,\"hdr_ledger_p99_ns\":%llu,\"psps\":[",
        (unsigned long long)now_utc_ms, (unsigned)channel,
        (unsigned long long)snap.counters[RAIL_CTR_PSP_FAILOVERS],
        (unsigned long long)snap.counters[RAIL_CTR_BOOKINGS_COMMITTED],
        (unsigned long long)snap.counters[RAIL_CTR_HOT_PATH_MALLOCS],
        (unsigned long long)snap.metrics[RAIL_METRIC_PSP_CIRCUIT_ROUTE].p50_ns,
        (unsigned long long)snap.metrics[RAIL_METRIC_PSP_CIRCUIT_ROUTE].p99_ns,
        (unsigned long long)snap.metrics[RAIL_METRIC_PSP_CIRCUIT_ROUTE].avg_cycles,
        (unsigned long long)snap.metrics[RAIL_METRIC_PSP_AUTH_CAPTURE].p50_ns,
        (unsigned long long)snap.metrics[RAIL_METRIC_PSP_AUTH_CAPTURE].p99_ns,
        (unsigned long long)snap.metrics[RAIL_METRIC_PSP_AUTH_CAPTURE].avg_cycles,
        (unsigned long long)snap.metrics[RAIL_METRIC_LEDGER_POST].p50_ns,
        (unsigned long long)snap.metrics[RAIL_METRIC_LEDGER_POST].p99_ns);
    if (err != RAIL_OK) return err;

    for (uint32_t i = 0u; i < RAIL_PSP_COUNT; ++i) {
        const rail_psp_health_t  *h    = &eng->health[i];
        const rail_psp_profile_t *prof = &rail_pay__profiles[i];
        uint64_t                  cbw  = atomic_load_explicit(&h->cb_word, memory_order_acquire);
        rail_psp_cb_state_t       st   = (rail_psp_cb_state_t)RAIL_PAY__CB_STATE(cbw);
        rail_psp_fault_mode_t     fm   = (rail_psp_fault_mode_t)atomic_load_explicit(&h->fault_mode, memory_order_acquire);
        uint32_t                  sc   = rail_pay_psp_health_score(eng, (rail_psp_id_t)i, channel);
        uint64_t                  reqs = atomic_load_explicit(&h->total_requests, memory_order_relaxed);
        uint64_t                  errs = atomic_load_explicit(&h->total_sys_errors, memory_order_relaxed);
        uint64_t                  att  = atomic_load_explicit(&h->total_auth_attempts, memory_order_relaxed);
        uint64_t                  ok   = atomic_load_explicit(&h->total_auth_approvals, memory_order_relaxed);
        uint32_t                  ebps = rail_pay__ratio_bps_u64(errs, reqs);
        uint32_t                  abps = (att > 0u) ? rail_pay__ratio_bps_u64(ok, att) : 10000u;

        if (i > 0u) {
            err = rail_buf_put_char(out_buf, ',');
            if (err != RAIL_OK) return err;
        }
        err = rail_buf_printf(out_buf,
            "{\"id\":%u,\"code\":\"%s\",\"name\":\"%s\",\"cb_state\":\"%s\","
            "\"fault_mode\":\"%s\",\"force_open\":%s,\"health_score\":%u,"
            "\"ewma_latency_us\":%llu,\"err_rate_bps\":%u,\"auth_rate_bps\":%u,"
            "\"total_requests\":%llu,\"failovers_out\":%llu,\"ambig_voids\":%llu}",
            i, prof->code, prof->display_name, rail_psp_cb_state_str(st),
            rail_psp_fault_str(fm),
            atomic_load_explicit(&h->manual_force_open, memory_order_acquire) ? "true" : "false",
            sc,
            (unsigned long long)atomic_load_explicit(&h->ewma_latency_us, memory_order_relaxed),
            ebps, abps,
            (unsigned long long)reqs,
            (unsigned long long)atomic_load_explicit(&h->total_failovers_out, memory_order_relaxed),
            (unsigned long long)atomic_load_explicit(&h->total_ambig_voids, memory_order_relaxed));
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(out_buf, "]}");
    return (err == RAIL_OK && !out_buf->truncated) ? RAIL_OK : RAIL_ERR_NOMEM;
}

#undef RAIL_PAY__MAG_SAFE_LIMIT
#undef RAIL_PAY__CB_PACK
#undef RAIL_PAY__CB_STATE
#undef RAIL_PAY__CB_LVL
#undef RAIL_PAY__CB_INFLIGHT
#undef RAIL_PAY__CB_OK
#undef RAIL_PAY__CB_EPOCH
#undef RAIL_PAY__WIN_HI
#undef RAIL_PAY__WIN_LO

#endif /* RAIL_PAYMENTS_IMPL_DONE */
#endif /* RAIL_PAYMENTS_IMPLEMENTATION */
