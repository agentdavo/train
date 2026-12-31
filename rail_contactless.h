/*
 * rail_contactless.h - Level 4 Pure ISO C11 STB Single-Header Contactless Gate Engine
 *
 * Station Contactless Travel (cEMV / PAYG), Multi-Media UK Gateline & TVM Engine:
 *   1. Sub-50ms Gate Validation Engine (<100 ns local hotlist, <1 us server compute)
 *      - 64-byte cache-line Blocked Bloom Filter (1 cache-line load, zero intrinsics,
 *        AVX2/NEON/RVV auto-vectorizing) + 32B Robin Hood exact Hotlist + wait-free
 *        single-pointer RCU swap with 64-stripe per-thread reader grace periods
 *      - Signed big-endian compact delta wire export/import + signed JSON deltas
 *        (GET /api/v1/contactless/hotlist?since_version=N) & batched EOD apply
 *      - EMV ODA (fDDA/CDA/SDA) & full-field constant-time device HMAC verification
 *      - RSSB passenger-safety invariant: deny hotlisted ENTRY (code 35), ALWAYS allow
 *        EXIT (amber LED), fail-safe emergency fire/evacuation open override
 *      - Anti-fraud: 90-second passback guard (code 21) & overflow-safe integer
 *        impossible-travel velocity check (>360 km/h, code 14)
 *      - Privacy-preserving EMV Tag 9F24 PAR keyed HMAC + dual par_hash/dpan_hash
 *        hotlisting & Apple Pay/Google Pay cross-device mismatch detection (code 68)
 *   2. Offline Store-and-Forward Batch Sync (POST /api/v1/contactless/batch)
 *      - O(N log N) stack-index chronological sort (zero 168B struct copies, zero malloc),
 *        tap_id deduplication preserving exact uk_reject_code, confluent out-of-order
 *        EXIT-before-ENTRY stitching, and 2-day rolling buckets preserving cross-04:30
 *        trips and prior-day unsettled journeys
 *   3. 04:30 UK Transit-Day EOD Engine (POST /api/v1/contactless/eod-settle)
 *      - Lock-free PSP/DB I/O: state_mu is NEVER held across external capture_fn() or
 *        SQLite writes (preserves <50ms barrier SLA during 04:30 EOD surges!)
 *      - Strictly idempotent per-card/per-day EOD settlement & post-commit weekly ledger
 *      - 16 verified UK OSIs, Pink Route Validators, verified 2025-2026 TfL Zones 1-9 &
 *        Project Oval Bands A-C SoA auto-vectorized Best-Fare Daily & Mon-Sun Weekly caps
 *      - Incomplete max fare (excluded from cap), auto-completion, dispute refund + debt
 *        clearance, penny-exact Carrier+NR/H1/HXI/ET+SFO attributions, & scheme-capped
 *        Debt Recovery (Visa MTT <=6/14d, MC <=15/30d; zero retries on hard decline)
 *   4. Multi-Media UK Gateline & Existing TVM Compliance
 *      - ITSO RFID smartcard "Tap to Collect" Action List (ISRN Luhn, IPE TYP14..24,
 *        ISAM MAC, 0x0207/0x0208/0x0209 logging), RSPS3001 Aztec / CCST ENTRY->RPI->EXIT
 *        with SQLite refunded/scanned fail-closed checks, and UK TVM ToD CTR + LENNON
 *
 * Acyclic DAG: includes ONLY "rail_core.h", "rail_uk_data.h", "rail_compliance.h",
 *              "rail_storage_sqlite.h" (zero <windows.h>, zero <openssl/ssl.h>, zero rail_payments.h).
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_contactless.h"
 *   In EXACTLY ONE .c file:   #define RAIL_CONTACTLESS_IMPLEMENTATION
 *                             #include "rail_contactless.h"
 */

#ifndef RAIL_CONTACTLESS_H
#define RAIL_CONTACTLESS_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"
#include "rail_storage_sqlite.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. COMPILE-TIME CONSTANTS, LIMITS & ENUMS                                 */
/* ========================================================================= */

#define RAIL_CL_PAR_LEN                   29u   /* EMV Tag 9F24 exact ASCII length */
#define RAIL_CL_HASH_LEN                  32u   /* Keyed HMAC-SHA256 PAR digest */
#define RAIL_CL_PREFIX_LEN                16u   /* 128-bit prefix in compact hotlist */
#define RAIL_CL_SIG_LEN                   32u   /* Device / hotlist HMAC-SHA256 sig */
#define RAIL_CL_GATE_ID_MAX               24u

#ifndef RAIL_CL_BLOOM_BLOCKS
  #define RAIL_CL_BLOOM_BLOCKS          1024u   /* 1024 * 64B = 64 KiB L2-resident (power of 2) */
#endif
#ifndef RAIL_CL_HOTLIST_SLOTS
  #define RAIL_CL_HOTLIST_SLOTS         4096u   /* 4096 * 32B = 128 KiB Robin Hood (power of 2) */
#endif
#ifndef RAIL_CL_DELTA_RING_CAP
  #define RAIL_CL_DELTA_RING_CAP        1024u   /* Monotonic delta history for since_version=N */
#endif
#ifndef RAIL_CL_MAX_CARDS
  #define RAIL_CL_MAX_CARDS              512u   /* Power-of-2 active card slot table */
#endif
#ifndef RAIL_CL_TAP_DEDUP_SLOTS
  #define RAIL_CL_TAP_DEDUP_SLOTS       4096u   /* Power-of-2 O(1) tap_id dedup table */
#endif
#ifndef RAIL_CL_MAX_DEBTS
  #define RAIL_CL_MAX_DEBTS              256u   /* Active debt recovery records */
#endif
#ifndef RAIL_CL_MAX_ITSO_ACTIONS
  #define RAIL_CL_MAX_ITSO_ACTIONS       128u   /* Queued ITSO "Tap to Collect" actions */
#endif
#ifndef RAIL_CL_MAX_BARCODE_TRACKS
  #define RAIL_CL_MAX_BARCODE_TRACKS     512u   /* Tracked RSPS3001 Aztec / CCST UTNs */
#endif
#ifndef RAIL_CL_MAX_TOD_RECORDS
  #define RAIL_CL_MAX_TOD_RECORDS        256u   /* Registered 8-char CTR ToD bookings */
#endif

#define RAIL_CL_READER_STRIPES            64u   /* Per-thread 64B RCU & counter stripes */
#define RAIL_CL_DAY_BUCKETS                2u   /* Rolling 2-day [cur_day, prev_day] slots */
#define RAIL_CL_MAX_CARD_JOURNEYS         16u   /* Max stitched journeys per card per day */
#define RAIL_CL_MAX_BATCH_TAPS          1024u   /* Max taps per offline /batch call */
#define RAIL_CL_OSI_RULE_COUNT            16u   /* Verified UK OSI pairs */

#define RAIL_CL_STD_DWELL_MS            2500u   /* Standard UK barrier open dwell time */
#define RAIL_CL_PRM_DWELL_MS            8000u   /* Wide-aisle PRM / Disabled Railcard dwell */
#define RAIL_CL_ITSO_ISRN_MAX             20u   /* 16-18 digit ITSO Smartcard Ref Number */
#define RAIL_CL_TOD_CTR_LEN                8u   /* 8-char UK Ticket-on-Departure CTR */

#define RAIL_CL_PASSBACK_WINDOW_MS     90000ULL /* 90-second duplicate ENTRY passback guard */
#define RAIL_CL_IMPOSSIBLE_KMH           360ULL /* >360 km/h inter-city velocity fraud threshold */
#define RAIL_CL_IMPOSSIBLE_MIN_KM         30u   /* Ignore short intra-city walking hops */
#define RAIL_CL_CROSS_DAY_MJT_MS    14400000ULL /* 4h cross-04:30 & late-ENTRY stitch window */
#define RAIL_CL_OFFLINE_VALID_MS    86400000ULL /* 24h local gate hotlist validity */
#define RAIL_CL_TRANSIT_CUTOFF_MIN       270u   /* 04:30 UK local transit day cutoff */
#define RAIL_CL_VISA_MAX_RETRIES           6u   /* Visa MTT: max 6 retries in 14 days */
#define RAIL_CL_VISA_RETRY_DAYS           14u
#define RAIL_CL_MC_MAX_RETRIES            15u   /* Mastercard Transit: max 15 retries in 30 days */
#define RAIL_CL_MC_RETRY_DAYS             30u
#define RAIL_CL_DISPUTE_WINDOW_DAYS       56u   /* 8-week incomplete journey dispute window */
#define RAIL_CL_DISPUTE_MAX_MONTH          3u   /* Max 3 self-service claims per month */

#define RAIL_CL_HOTLIST_WIRE_MAGIC  0x52484C31u /* "RHL1" big-endian */
#define RAIL_CL_HOTLIST_WIRE_HDR_SZ      120u   /* Exact big-endian serialized header bytes */
#define RAIL_CL_HOTLIST_DELTA_WIRE_SZ     32u   /* Exact big-endian serialized delta bytes */

/* Unified multi-media UK National Rail gate credential types */
typedef enum rail_gate_media {
    RAIL_MEDIA_CEMV_PHYSICAL  = 0, /* Contactless Visa/MC/Amex physical bank card */
    RAIL_MEDIA_APPLE_PAY_ECP  = 1, /* Apple Pay Express Transit (ECP v1/v2 DPAN) */
    RAIL_MEDIA_GOOGLE_PAY     = 2, /* Google Pay / Android wallet DPAN */
    RAIL_MEDIA_ITSO_RFID      = 3, /* UK National Rail DESFire/ITSO smartcard */
    RAIL_MEDIA_RSP_AZTEC      = 4, /* RDG RSPS3001 Type 06/11 2D Aztec eTicket */
    RAIL_MEDIA_CCST_MAGSTRIPE = 5  /* Legacy orange CCST magstripe rail ticket */
} rail_gate_media_t;

/* Official UK National Rail numeric gateline reject / advisory codes */
typedef enum rail_uk_gate_code {
    RAIL_UK_GATE_ACCEPT            =  0, /* Accept & open paddles */
    RAIL_UK_GATE_REJ_ALREADY_USED  =  9, /* Already used / scan limit exceeded */
    RAIL_UK_GATE_REJ_EXPIRED       = 11, /* Out of date / outside validity window */
    RAIL_UK_GATE_REJ_WRONG_STATION = 14, /* Wrong station / invalid route */
    RAIL_UK_GATE_REJ_PASSBACK      = 21, /* Double entry / passback violation */
    RAIL_UK_GATE_REJ_HOTLISTED     = 35, /* Card blocked / hotlisted - seek assistance */
    RAIL_UK_GATE_REJ_CRYPTO_FAIL   = 42, /* Invalid cryptographic sig / ODA / ISAM fail */
    RAIL_UK_GATE_WARN_CROSS_DEVICE = 68, /* Cross-device Apple Pay/Card tap mismatch warn */
    RAIL_UK_GATE_REJ_CARD_CLASH    = 71, /* Multiple contactless cards in RF field */
    RAIL_UK_GATE_REJ_BANK_REFUSAL  = 80, /* Bank/issuer refusal */
    RAIL_UK_GATE_REJ_INCOMPLETE    = 95, /* Incomplete journey / surcharge / cEMV debt */
    RAIL_UK_GATE_REJ_BARCODE_DENY  = 135 /* NR 3-digit RSPS3001 refunded/deny-list */
} rail_uk_gate_code_t;

/* ITSO Information Product Element (IPE) types (TS 1000 / RSPS3002) */
typedef enum rail_cl_itso_ipe {
    RAIL_ITSO_IPE_TYP14 = 14, /* Stored Travel Rights / Entitlement */
    RAIL_ITSO_IPE_TYP16 = 16, /* ID / ENCTS / Concessionary */
    RAIL_ITSO_IPE_TYP22 = 22, /* Season / Flexi Period Travel Pass */
    RAIL_ITSO_IPE_TYP23 = 23, /* Journey / Carnet Product */
    RAIL_ITSO_IPE_TYP24 = 24  /* Journey with Reservations / TOC Rules */
} rail_cl_itso_ipe_t;

/* RSPS3001 / CCST gate & on-train validation stages */
typedef enum rail_cl_scan_stage {
    RAIL_SCAN_ENTRY        = 0,
    RAIL_SCAN_ON_TRAIN_RPI = 1,
    RAIL_SCAN_EXIT         = 2
} rail_cl_scan_stage_t;

typedef enum rail_cl_scheme {
    RAIL_CL_SCHEME_UNKNOWN    = 0,
    RAIL_CL_SCHEME_VISA       = 1, /* EMV Kernel 3 (qVSDC / fDDA) */
    RAIL_CL_SCHEME_MASTERCARD = 2, /* EMV Kernel 2 (M/Chip / CDA) */
    RAIL_CL_SCHEME_AMEX       = 3, /* EMV Kernel 4 (ExpressPay) */
    RAIL_CL_SCHEME_DISCOVER   = 4,
    RAIL_CL_SCHEME_MAESTRO    = 5
} rail_cl_scheme_t;

typedef enum rail_cl_oda {
    RAIL_CL_ODA_NOT_PERFORMED = 0,
    RAIL_CL_ODA_FDDA_OK       = 1,
    RAIL_CL_ODA_CDA_OK        = 2,
    RAIL_CL_ODA_SDA_OK        = 3,
    RAIL_CL_ODA_FAILED        = 4,
    RAIL_CL_ODA_CARD_EXPIRED  = 5,
    RAIL_CL_ODA_AAC_DECLINED  = 6
} rail_cl_oda_t;

/* Aligned 1:1 with rail_store_tap_t.direction (0=IN, 1=OUT, 2=VALIDATOR) */
typedef enum rail_cl_dir {
    RAIL_CL_DIR_ENTRY          = 0,
    RAIL_CL_DIR_EXIT           = 1,
    RAIL_CL_DIR_PINK_VALIDATOR = 2, /* Route validator (avoiding Zone 1); never opens/closes */
    RAIL_CL_DIR_BIDIRECTIONAL  = 3,
    RAIL_CL_DIR_INSPECTOR_RID  = 4
} rail_cl_dir_t;

typedef enum rail_cl_decision {
    RAIL_CL_DECISION_ALLOW                  = 0,
    RAIL_CL_DECISION_ALLOW_OFFLINE_DEGRADED = 1,
    RAIL_CL_DECISION_ALLOW_EXIT_DEBT        = 2, /* RSSB safety: hotlisted EXIT ALWAYS opens */
    RAIL_CL_DECISION_DENY_HOTLIST           = 3,
    RAIL_CL_DECISION_DENY_INVALID_ODA       = 4,
    RAIL_CL_DECISION_DENY_PASSBACK          = 5, /* 90-second duplicate ENTRY guard */
    RAIL_CL_DECISION_DENY_IMPOSSIBLE_TRAVEL = 6, /* Velocity fraud check */
    RAIL_CL_DECISION_DENY_INVALID_SIG       = 7
} rail_cl_decision_t;

typedef enum rail_cl_barrier_code {
    RAIL_CL_BARRIER_GREEN_OK        = 0x01,
    RAIL_CL_BARRIER_GREEN_CAP_HIT   = 0x02,
    RAIL_CL_BARRIER_GREEN_PINK_OK   = 0x03,
    RAIL_CL_BARRIER_AMBER_EXIT_DEBT = 0x04,
    RAIL_CL_BARRIER_BLUE_OFFLINE    = 0x05,
    RAIL_CL_BARRIER_YELLOW_PASSBACK = 0x10,
    RAIL_CL_BARRIER_RED_HOTLIST     = 0x20,
    RAIL_CL_BARRIER_RED_INVALID_ODA = 0x21,
    RAIL_CL_BARRIER_RED_FRAUD       = 0x22
} rail_cl_barrier_code_t;

typedef enum rail_cl_hl_reason {
    RAIL_CL_HL_NONE          = 0,
    RAIL_CL_HL_UNPAID_DEBT   = 1, /* Soft decline (ISO 51 NSF); auto-retry active */
    RAIL_CL_HL_ISSUER_BLOCK  = 2, /* Hard decline (lost/stolen); zero retries */
    RAIL_CL_HL_FRAUD         = 3,
    RAIL_CL_HL_CHARGEBACK    = 4,
    RAIL_CL_HL_EXPIRED_RETRY = 5  /* Max retries exhausted; manual portal clear */
} rail_cl_hl_reason_t;

typedef enum rail_cl_hl_op {
    RAIL_CL_HL_OP_ADD_OR_UPDATE = 1,
    RAIL_CL_HL_OP_REMOVE        = 2
} rail_cl_hl_op_t;

typedef enum rail_cl_cap_band {
    RAIL_CL_CAP_NONE   = 0,
    RAIL_CL_CAP_Z1_2   = 1,  /* TfL Zones 1-2: £8.90 daily / £44.70 Mon-Sun weekly */
    RAIL_CL_CAP_Z1_3   = 2,  /* TfL Zones 1-3: £10.50 / £52.50 */
    RAIL_CL_CAP_Z1_4   = 3,  /* TfL Zones 1-4: £12.80 / £64.20 */
    RAIL_CL_CAP_Z1_5   = 4,  /* TfL Zones 1-5: £15.30 / £76.40 */
    RAIL_CL_CAP_Z1_6   = 5,  /* TfL Zones 1-6: £16.30 / £81.60 */
    RAIL_CL_CAP_Z1_7   = 6,  /* TfL Zones 1-7: £17.80 peak / £16.30 off-peak / £88.90 wk */
    RAIL_CL_CAP_Z1_8   = 7,  /* TfL Zones 1-8: £21.00 peak / £16.30 off-peak / £104.90 wk */
    RAIL_CL_CAP_Z1_9   = 8,  /* TfL Zones 1-9: £23.30 peak / £16.30 off-peak / £116.40 wk */
    RAIL_CL_CAP_OVAL_A = 9,  /* Project Oval A (RDG/LTN/SVG/SNF/SOC/HWY/BLY): £32.40/£21.60 */
    RAIL_CL_CAP_OVAL_B = 10, /* Project Oval B (GTW Gatwick): £40.80/£24.10 / £163.20 wk */
    RAIL_CL_CAP_OVAL_C = 11, /* Project Oval C / Regional PAYG: £46.20/£29.50 / £189.00 wk */
    RAIL_CL_CAP_BAND_COUNT = 12
} rail_cl_cap_band_t;

enum rail_cl_jrn_flags {
    RAIL_CL_JRN_NONE              = 0u,
    RAIL_CL_JRN_PEAK              = (1u << 0),
    RAIL_CL_JRN_OSI_STITCHED      = (1u << 1),
    RAIL_CL_JRN_AVOIDED_ZONE1     = (1u << 2), /* Pink validator tapped */
    RAIL_CL_JRN_INCOMPLETE        = (1u << 3), /* Missing tap-in or tap-out */
    RAIL_CL_JRN_EXCEEDED_MJT      = (1u << 4),
    RAIL_CL_JRN_AUTO_COMPLETED    = (1u << 5),
    RAIL_CL_JRN_DISPUTED_FIXED    = (1u << 6),
    RAIL_CL_JRN_OFFLINE_TAP       = (1u << 7),
    RAIL_CL_JRN_IMPOSSIBLE_TRAVEL = (1u << 8)
};

enum rail_cl_hl_flags {
    RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS = (1u << 0),
    RAIL_CL_HL_FLAG_HARD_BLOCK        = (1u << 1)
};

enum rail_cl_wire_flags {
    RAIL_CL_WIRE_FLAG_FULL_SNAPSHOT = (1u << 0),
    RAIL_CL_WIRE_FLAG_HAS_BLOOM     = (1u << 1)
};

/* ========================================================================= */
/* 2. CACHE-LINE BLOCKED BLOOM, RCU ROBIN HOOD HOTLIST & DOMAIN STRUCTURES   */
/* ========================================================================= */

/* 64-byte cache-line Blocked Bloom block (512 bits = 8 lanes x 64 bits) */
typedef struct rail_cl_bloom_block {
    RAIL_CACHELINE_ALIGN uint64_t words[8];
} rail_cl_bloom_block_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_bloom_block_t) == 64u, "Bloom block must be 64 bytes");
RAIL_STATIC_ASSERT((RAIL_CL_BLOOM_BLOCKS & (RAIL_CL_BLOOM_BLOCKS - 1u)) == 0u,
                   "RAIL_CL_BLOOM_BLOCKS must be power of two");
RAIL_STATIC_ASSERT((RAIL_CL_HOTLIST_SLOTS & (RAIL_CL_HOTLIST_SLOTS - 1u)) == 0u,
                   "RAIL_CL_HOTLIST_SLOTS must be power of two");
RAIL_STATIC_ASSERT((RAIL_CL_MAX_CARDS & (RAIL_CL_MAX_CARDS - 1u)) == 0u,
                   "RAIL_CL_MAX_CARDS must be power of two");
RAIL_STATIC_ASSERT((RAIL_CL_TAP_DEDUP_SLOTS & (RAIL_CL_TAP_DEDUP_SLOTS - 1u)) == 0u,
                   "RAIL_CL_TAP_DEDUP_SLOTS must be power of two");

typedef struct rail_cl_bloom {
    rail_cl_bloom_block_t blocks[RAIL_CL_BLOOM_BLOCKS];
    uint32_t              item_count;
    uint32_t              pad_;
} rail_cl_bloom_t;

/* 32-byte exact Robin Hood hotlist slot (2 entries per cache line, zero padding) */
typedef struct rail_cl_hotlist_entry {
    uint8_t      par_prefix[RAIL_CL_PREFIX_LEN]; /* First 128b of par_hash (all-0 == empty) */
    rail_money_t debt_pence;                     /* Unpaid fare balance (int64_t minor) */
    uint32_t     version;                        /* Monotonic version when updated */
    uint16_t     key_epoch;
    uint8_t      reason;                         /* rail_cl_hl_reason_t */
    uint8_t      flags;                          /* RAIL_CL_HL_FLAG_* */
} rail_cl_hotlist_entry_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_hotlist_entry_t) == 32u, "Hotlist entry must be 32 bytes");

/* 32-byte compact hotlist delta record for GET /api/v1/contactless/hotlist?since_version=N */
typedef struct rail_cl_hotlist_delta {
    uint8_t      op;                             /* rail_cl_hl_op_t */
    uint8_t      reason;                         /* rail_cl_hl_reason_t */
    uint8_t      flags;
    uint8_t      reserved;
    uint16_t     key_epoch;
    uint16_t     pad_;
    uint8_t      par_prefix[RAIL_CL_PREFIX_LEN];
    rail_money_t debt_pence;
} rail_cl_hotlist_delta_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_hotlist_delta_t) == 32u, "Hotlist delta must be 32 bytes");

typedef struct rail_cl_hotlist_wire_hdr {
    uint32_t magic;            /* RAIL_CL_HOTLIST_WIRE_MAGIC ("RHL1") */
    uint16_t format_version;   /* 1 */
    uint16_t flags;            /* RAIL_CL_WIRE_FLAG_* */
    uint64_t base_version;
    uint64_t head_version;
    uint64_t issued_utc_ms;
    uint64_t valid_until_utc_ms;
    uint32_t delta_count;
    uint32_t bloom_num_blocks;
    uint32_t key_id;
    uint32_t reserved;
    uint8_t  payload_sha256[32];
    uint8_t  signature[32];
} rail_cl_hotlist_wire_hdr_t;

typedef struct rail_cl_hotlist_buf {
    rail_cl_bloom_t         bloom;
    rail_cl_hotlist_entry_t slots[RAIL_CL_HOTLIST_SLOTS];
    uint32_t                count;
    uint32_t                buf_idx; /* 0 or 1: identifies buffer for RCU grace wait */
    uint64_t                version;
    uint64_t                valid_until_utc_ms;
} rail_cl_hotlist_buf_t;

/* Per-thread 64B cache-line-isolated RCU reader & telemetry stripe (zero MESI bouncing!) */
typedef struct rail_cl_reader_stripe {
    RAIL_CACHELINE_ALIGN _Atomic uint32_t active_readers[2]; /* Per-buffer RCU pin counts */
    _Atomic uint64_t                      bloom_probes;
    _Atomic uint64_t                      bloom_hits;
    _Atomic uint64_t                      bloom_false_positives;
    uint64_t                              pad_[4];
} rail_cl_reader_stripe_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_reader_stripe_t) == 64u, "Reader stripe must be 64 bytes");

/* Double-buffered wait-free RCU Hotlist with per-thread stripe grace periods */
typedef struct rail_cl_hotlist {
    rail_cl_hotlist_buf_t            buffers[2];
    RAIL_CACHELINE_ALIGN _Atomic uintptr_t active_buf_ptr;
    _Atomic uint64_t                 meta_seq;           /* Single-writer seqlock for (version,count) */
    _Atomic uint64_t                 published_version;  /* Wait-free readable without buffer deref */
    _Atomic uint32_t                 published_count;    /* Wait-free readable without buffer deref */
    uint32_t                         pub_pad_;
    RAIL_CACHELINE_ALIGN rail_cl_reader_stripe_t stripes[RAIL_CL_READER_STRIPES];
    RAIL_CACHELINE_ALIGN rail_mutex_t write_mu;
    uint32_t                         writer_idx;
    uint32_t                         pad_;
    uint64_t                         delta_ring_base_version;
    rail_cl_hotlist_delta_t          delta_ring[RAIL_CL_DELTA_RING_CAP];
    _Atomic uint64_t                 stat_delta_syncs;
} rail_cl_hotlist_t;

/* Static UK Out-of-Station Interchange (OSI) pair */
typedef struct rail_cl_osi_rule {
    uint16_t from_station_id;
    uint16_t to_station_id;
    uint16_t max_walk_min;
    uint16_t flags;
} rail_cl_osi_rule_t;

/* Verified 2025-2026 UK Daily & Mon-Sun Weekly Cap Rule (integer pence) */
typedef struct rail_cl_cap_rule {
    rail_cl_cap_band_t band;
    uint8_t            min_zone;
    uint8_t            max_zone;
    uint8_t            pad_[2];
    rail_money_t       anytime_daily_cap_p;
    rail_money_t       offpeak_daily_cap_p;
    rail_money_t       weekly_cap_p;          /* Strict Monday-Sunday cap */
    rail_money_t       max_fare_peak_p;       /* Incomplete journey max fare (peak) */
    rail_money_t       max_fare_offpeak_p;    /* Incomplete journey max fare (off-peak) */
} rail_cl_cap_rule_t;

/* Incoming tap request (POST /api/v1/contactless/tap & /batch element) */
typedef struct rail_cl_tap_req {
    uint64_t          tap_id;
    char              station_crs[4];                /* 3-char verified RDG CRS */
    char              gate_id[RAIL_CL_GATE_ID_MAX];  /* Barrier / validator ID */
    uint64_t          reader_utc_ms;                 /* Reader RTC UTC epoch ms */
    uint64_t          offline_seq;                   /* Per-gate monotonic counter */
    uint8_t           par_hash[RAIL_CL_HASH_LEN];    /* Keyed HMAC-SHA256 of Tag 9F24 PAR */
    uint8_t           dpan_hash[RAIL_CL_HASH_LEN];   /* Optional device DPAN hash */
    bool              has_dpan_hash;                 /* True when dpan_hash populated */
    bool              is_prm_wide_aisle;             /* True -> 8000ms PRM/Disabled dwell */
    rail_gate_media_t media;                         /* PHYSICAL / APPLE_PAY_ECP / GOOGLE_PAY */
    uint16_t          key_epoch;
    uint16_t          emv_atc;                       /* EMV Tag 9F36 */
    rail_cl_dir_t     direction;                     /* ENTRY / EXIT / PINK_VALIDATOR */
    rail_cl_scheme_t  scheme;                        /* VISA / MASTERCARD / AMEX */
    rail_cl_oda_t     oda_status;                    /* FDDA / CDA / SDA / FAILED */
    uint8_t           emv_cid;                       /* 0x00=AAC, 0x40=TC, 0x80=ARQC */
    bool              offline_degraded;              /* True when station WAN offline */
    bool              skip_sig_verify;               /* False in prod; true only if pre-verified */
    uint8_t           device_sig[RAIL_CL_SIG_LEN];   /* Constant-time gate HMAC signature */
} rail_cl_tap_req_t;

/* Active or stitched contactless journey */
typedef struct rail_cl_journey {
    uint64_t         journey_id;
    uint32_t         transit_day;      /* YYYYMMDD (04:30 Europe/London cutoff) */
    uint16_t         entry_station_id;
    uint16_t         exit_station_id;  /* RAIL_STN_INVALID while open/incomplete */
    uint16_t         via_validator_id; /* Pink validator station_id or RAIL_STN_INVALID */
    uint16_t         corridor_id;      /* Best-matching UK corridor for attribution */
    rail_uk_toc_id_t primary_toc;      /* Carrying TOC (GW/XR/GN/SW/LE/GR/etc.) */
    uint64_t         entry_utc_ms;
    uint64_t         exit_utc_ms;
    rail_money_t     raw_fare_p;       /* Uncapped single/OSI fare or incomplete max fare */
    rail_money_t     ext_fare_p;       /* Boundary extension cost if outside inner band */
    uint32_t         flags;            /* RAIL_CL_JRN_* bitmask */
    uint8_t          min_zone;         /* 1..12 */
    uint8_t          max_zone;         /* 1..12 */
    uint8_t          leg_count;        /* >1 when OSI stitched */
    uint8_t          status;           /* 0=OPEN, 1=COMPLETE, 2=INCOMPLETE, 3=SETTLED, 4=DEBT */
} rail_cl_journey_t;

/* Gate tap decision response (ZERO raw crypto cycle fields: anti-timing-oracle #18!) */
typedef struct rail_cl_tap_res {
    rail_cl_decision_t     decision;
    rail_cl_barrier_code_t barrier_code;
    rail_cl_hl_reason_t    hl_reason;
    uint8_t                uk_reject_code;           /* Official UK numeric gate code */
    bool                   barrier_open;
    bool                   is_duplicate;
    bool                   async_preauth_enqueued;
    bool                   osi_stitched;
    bool                   pink_route_applied;
    bool                   impossible_travel_flagged;
    bool                   cross_device_mismatch;    /* Same PAR, different DPAN (code 68) */
    bool                   emergency_open_override;  /* Station fire/evac fail-safe open */
    uint32_t               dwell_ms;                 /* 2500ms std vs 8000ms PRM/wide-aisle */
    uint32_t               barrier_open_ms;          /* Alias of dwell_ms for compatibility */
    uint32_t               transit_day;
    uint64_t               hotlist_version;
    rail_money_t           outstanding_debt_p;
    rail_money_t           tentative_leg_fare_p;
    rail_money_t           daily_spend_p;
    rail_money_t           daily_cap_p;
    rail_money_t           weekly_spend_p;
    rail_money_t           weekly_cap_p;
    char                   display_msg[48];          /* Gateline passenger LCD text */
    rail_cl_journey_t      active_journey;
} rail_cl_tap_res_t;

/* Rolling transit-day journey bucket (2 per card: preserves cross-04:30 & prior-day EOD) */
typedef struct rail_cl_day_bucket {
    uint32_t          transit_day;
    bool              settled;
    bool              settling_in_flight;
    bool              capture_committed;     /* True once capture_fn() succeeded (idempotent persist retry) */
    bool              retro_dirty;           /* True when late offline tap modified a settled day */
    bool              settled_as_debt;       /* True iff settled day went to unpaid debt (not paid) */
    uint8_t           retro_settle_seq;      /* Monotonic attempt offset for retro-delta captures */
    uint8_t           has_open_journey;
    uint8_t           open_entry_media;      /* Per-day open ENTRY media (zero cross-day clobber!) */
    uint8_t           has_open_dpan;         /* Per-day open ENTRY DPAN flag */
    uint8_t           pad_d_[3];
    uint8_t           open_entry_dpan_hash[RAIL_CL_HASH_LEN];
    uint16_t          open_journey_idx;
    uint16_t          last_exit_station_id;
    uint16_t          last_exit_journey_idx;
    uint16_t          pad2_;
    uint64_t          last_exit_utc_ms;
    rail_money_t      cached_daily_spend_p;
    rail_money_t      cached_daily_cap_p;
    rail_money_t      billed_final_p;        /* Total pence already captured or added to debt for day */
    rail_money_t      billed_weekly_elig_p;  /* Paid eligible pence already added to weekly ledger */
    rail_money_t      committed_psp_fee_p;   /* Cached PSP fee if capture succeeded & persist retried */
    uint32_t          journey_count;
    uint32_t          pad3_;
    rail_cl_journey_t journeys[RAIL_CL_MAX_CARD_JOURNEYS];
} rail_cl_day_bucket_t;

/* Per-card Mon-Sun weekly cap & 2-day rolling journey state */
typedef struct rail_cl_card_state {
    bool                 occupied;
    uint8_t              par_hash[RAIL_CL_HASH_LEN];
    rail_cl_scheme_t     scheme;
    uint32_t             week_monday_yyyymmdd; /* Strict Monday-Sunday cap week anchor */
    uint32_t             last_settled_day;
    uint32_t             dispute_month_yyyymm;
    uint8_t              disputes_this_month;
    uint8_t              last_preauth_dow;     /* 0..6 or 0xFF if not yet pre-authed */
    uint8_t              has_last_dpan;        /* 1 if last_dpan_hash populated (dual hotlist) */
    uint8_t              pad_[5];
    uint8_t              last_dpan_hash[RAIL_CL_HASH_LEN];
    rail_money_t         daily_eligible_p[7];  /* [0]=Mon..[6]=Sun post-daily-cap spend */
    uint16_t             daily_zone_mask[7];   /* Bitmask of bands/zones touched each day */
    rail_money_t         week_charged_elig_p;  /* Cumulative Mon..d charged eligible spend */
    /* Anti-passback & impossible-travel monotonic cursor */
    uint64_t             last_tap_utc_ms;
    uint16_t             last_tap_station_id;
    uint8_t              last_tap_dir;
    uint8_t              pad2_[5];
    /* Rolling 2-day journey buckets [0..1] */
    rail_cl_day_bucket_t days[RAIL_CL_DAY_BUCKETS];
} rail_cl_card_state_t;

/* Pure SoA cap calculation output for one card on one transit day */
typedef struct rail_cl_cap_calc {
    rail_cl_cap_band_t winning_daily_band;
    rail_cl_cap_band_t winning_weekly_band;
    rail_money_t       raw_eligible_p;
    rail_money_t       daily_capped_p;
    rail_money_t       daily_savings_p;
    rail_money_t       weekly_capped_p;
    rail_money_t       weekly_savings_p;
    rail_money_t       max_fare_p;          /* Incomplete journeys: EXCLUDED from cap */
    rail_money_t       final_capture_p;     /* weekly_capped_p + max_fare_p */
    uint16_t           zones_mask;
} rail_cl_cap_calc_t;

/* Scheme-compliant Debt Recovery record (Visa MTT <=6/14d, MC <=15/30d) */
typedef struct rail_cl_debt {
    bool             active;
    bool             in_flight;             /* Prevents duplicate concurrent retry */
    bool             is_hard_declined;      /* True -> ZERO automated retries! */
    bool             has_dpan_hash;
    uint8_t          par_hash[RAIL_CL_HASH_LEN];
    uint8_t          dpan_hash[RAIL_CL_HASH_LEN];
    rail_cl_scheme_t scheme;
    uint32_t         origin_transit_day;
    uint8_t          retry_count;
    uint8_t          max_retries;           /* 6 Visa MTT, 15 MC Transit, 0 hard decline */
    uint16_t         corridor_id;
    rail_uk_toc_id_t primary_toc;
    uint16_t         origin_station_id;
    uint16_t         dest_station_id;
    rail_money_t     owed_pence;
    uint64_t         first_failed_utc_ms;
    uint64_t         last_attempt_utc_ms;
    uint64_t         next_retry_utc_ms;
    uint64_t         window_expires_utc_ms;
    char             last_decline_code[8];
} rail_cl_debt_t;

/* Decoupled deferred EOD / Debt-Recovery capture callback (wired to rail_payments.h) */
typedef struct rail_cl_eod_capture_req {
    uint8_t          par_hash[RAIL_CL_HASH_LEN];
    uint8_t          idempotency_key[32];   /* Deterministic HMAC per card+day+attempt */
    rail_cl_scheme_t scheme;
    uint32_t         transit_day;
    rail_money_t     amount_pence;
    rail_currency_t  currency;
    bool             is_debt_recovery;
    uint8_t          retry_attempt;
} rail_cl_eod_capture_req_t;

typedef struct rail_cl_eod_capture_res {
    rail_money_t psp_fee_pence;             /* Acquiring fee deducted in attributions */
    char         psp_name[16];              /* e.g. "WORLDPAY", "ADYEN" */
    char         decline_code[8];           /* e.g. "00", "51", "41" */
} rail_cl_eod_capture_res_t;

typedef rail_err_t (*rail_cl_eod_capture_fn)(void *ctx,
                                             const rail_cl_eod_capture_req_t *req,
                                             rail_cl_eod_capture_res_t *out_res);

/* Summary returned by rail_cl_run_eod_settle() */
typedef struct rail_cl_eod_report {
    uint32_t     transit_day;
    uint32_t     cards_settled;
    uint32_t     journeys_stitched;
    uint32_t     osi_stitches;
    uint32_t     incomplete_journeys;
    uint32_t     auto_completed_journeys;
    uint32_t     captures_succeeded;
    uint32_t     captures_soft_declined;
    uint32_t     captures_hard_declined;
    uint32_t     attributions_persisted;
    rail_money_t total_raw_fare_p;
    rail_money_t total_daily_cap_savings_p;
    rail_money_t total_weekly_cap_savings_p;
    rail_money_t total_max_fare_p;
    rail_money_t total_captured_p;
    rail_money_t total_hotlisted_debt_p;
} rail_cl_eod_report_t;

/* Summary returned by rail_cl_ingest_batch() */
typedef struct rail_cl_batch_res {
    uint32_t accepted_count;
    uint32_t duplicate_count;
    uint32_t rejected_count;
    uint32_t retro_recalc_count;
    uint64_t latest_hotlist_version;
    bool     hotlist_sync_required;
} rail_cl_batch_res_t;

/* ITSO RFID Smartcard "Tap to Collect" Action List item */
typedef struct rail_cl_itso_action {
    bool               occupied;
    bool               fulfilled;
    uint64_t           action_id;
    char               isrn[RAIL_CL_ITSO_ISRN_MAX]; /* 16-18 digit smartcard ISRN */
    rail_cl_itso_ipe_t ipe_type;                    /* TYP14 / TYP16 / TYP22 / TYP23 / TYP24 */
    char               origin_crs[4];
    char               dest_crs[4];
    char               toc_code[4];
    rail_money_t       fare_pence;
    uint64_t           valid_from_utc_ms;
    uint64_t           valid_until_utc_ms;
    uint64_t           fulfilled_utc_ms;
    char               fulfilled_station_crs[4];
    uint64_t           last_entry_utc_ms;
    uint16_t           last_entry_station_id;
    bool               in_paid_area;
} rail_cl_itso_action_t;

typedef struct rail_cl_itso_tap_req {
    uint64_t           tap_id;
    char               isrn[RAIL_CL_ITSO_ISRN_MAX];
    char               station_crs[4];
    char               gate_id[RAIL_CL_GATE_ID_MAX];
    rail_cl_itso_ipe_t ipe_type;
    rail_cl_dir_t      direction;
    bool               is_prm_wide_aisle;
    uint64_t           reader_utc_ms;
    uint8_t            isam_mac[RAIL_CL_SIG_LEN]; /* Hardware ISAM HMAC-SHA256 */
} rail_cl_itso_tap_req_t;

typedef struct rail_cl_itso_tap_res {
    bool                   accepted;
    bool                   action_fulfilled;
    bool                   emergency_open_override;
    uint8_t                uk_reject_code;
    rail_cl_barrier_code_t barrier_code;
    uint32_t               dwell_ms;
    uint16_t               itso_msg_type;  /* 0x0207=Fulfill, 0x0208=Entry, 0x0209=Exit */
    uint64_t               fulfilled_action_id;
    char                   display_msg[48];
} rail_cl_itso_tap_res_t;

/* RSPS3001 Aztec 2D Barcode & Legacy CCST Magstripe Gate Scan */
typedef struct rail_cl_barcode_scan_req {
    rail_gate_media_t    media;           /* RAIL_MEDIA_RSP_AZTEC or RAIL_MEDIA_CCST_MAGSTRIPE */
    char                 utn[16];         /* 11-char UK UTN or CCST serial */
    char                 station_crs[4];
    char                 gate_id[RAIL_CL_GATE_ID_MAX];
    char                 origin_crs[4];
    char                 dest_crs[4];
    char                 toc_code[4];
    bool                 is_return;
    bool                 is_disabled_railcard; /* True -> 8000ms PRM wide-aisle dwell */
    uint64_t             valid_from_utc_ms;
    uint64_t             valid_until_utc_ms;
    uint64_t             scan_utc_ms;
    rail_cl_scan_stage_t stage;           /* ENTRY / ON_TRAIN_RPI / EXIT */
    uint8_t              payload_sig[RAIL_CL_SIG_LEN];
} rail_cl_barcode_scan_req_t;

typedef struct rail_cl_barcode_scan_res {
    bool                   accepted;
    bool                   refund_blocked; /* True once entered/scanned: blocks refund fraud */
    bool                   emergency_open_override;
    uint8_t                uk_reject_code;
    rail_cl_barrier_code_t barrier_code;
    uint32_t               dwell_ms;
    uint16_t               scan_count;
    uint8_t                leg_phase;      /* 0=Unused, 1=OutIn, 2=OutDone, 3=RetIn, 4=RetDone */
    char                   display_msg[48];
} rail_cl_barcode_scan_res_t;

typedef struct rail_cl_barcode_track {
    bool     occupied;
    bool     scan_in_flight;  /* Anti-clone TOCTOU fence across DB mark_scanned unlock */
    char     utn[16];
    uint8_t  leg_phase;       /* 0=Unused, 1=OutIn, 2=OutDone, 3=RetIn, 4=RetDone */
    bool     refund_blocked;
    bool     is_return;
    uint16_t scan_count;
    uint16_t last_station_id;
    uint64_t last_scan_utc_ms;
    uint8_t  last_stage;
} rail_cl_barcode_track_t;

/* Existing UK TVM Ticket-on-Departure (ToD 8-char CTR + LENNON TIS record) */
typedef struct rail_cl_tod_record {
    bool         occupied;
    bool         collected;
    char         ctr[12];                  /* 8-char alphanumeric CTR */
    uint8_t      card_verify_hash[32];     /* Tokenized card verification hash (zero PAN) */
    uint64_t     booking_id;
    char         utn[16];
    char         origin_crs[4];
    char         dest_crs[4];
    rail_money_t fare_pence;
    uint64_t     collected_utc_ms;
    char         collected_tvm_id[16];
} rail_cl_tod_record_t;

typedef struct rail_cl_tvm_tod_req {
    char     ctr[12];
    uint8_t  card_verify_hash[32];
    char     station_crs[4];
    char     tvm_machine_id[16];           /* e.g. "CUBIC-PAD-TVM04" */
    uint32_t tis_window_no;
    uint64_t collect_utc_ms;
} rail_cl_tvm_tod_req_t;

typedef struct rail_cl_tvm_tod_res {
    bool         collected;
    uint8_t      uk_reject_code;
    uint64_t     booking_id;
    char         utn[16];
    rail_money_t fare_pence;
    char         lennon_record[128];       /* LENNON TIS window/machine settlement record */
    char         display_msg[48];
} rail_cl_tvm_tod_res_t;

/* 16-byte dedup slot: preserves exact uk_reject_code with ZERO extra bytes! */
typedef struct rail_cl_dedup_slot {
    uint64_t tap_id;
    uint8_t  decision;
    uint8_t  barrier_code;
    uint8_t  uk_reject_code;
    uint8_t  pad_[5];
} rail_cl_dedup_slot_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_dedup_slot_t) == 16u, "Dedup slot must be 16 bytes");

/* Per-thread 64B decision counter stripe (eliminates global LOCK XADD cache bouncing) */
typedef struct rail_cl_tap_stripe {
    RAIL_CACHELINE_ALIGN _Atomic uint64_t taps_allowed;
    _Atomic uint64_t                      taps_offline;
    _Atomic uint64_t                      taps_exit_debt_open;
    _Atomic uint64_t                      taps_denied_hotlist;
    _Atomic uint64_t                      taps_denied_oda;
    _Atomic uint64_t                      taps_denied_passback;
    _Atomic uint64_t                      taps_denied_impossible;
    _Atomic uint64_t                      cross_device_warns;
} rail_cl_tap_stripe_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_tap_stripe_t) == 64u, "Tap counter stripe must be 64 bytes");

/* Wave G1e: Unified Signed RCU/Seqlock Disruption Policy (Missed-MCT + Cross-TOC Acceptance) */
typedef struct rail_cl_disruption_policy {
    uint64_t version;
    uint64_t corridor_mask;
    char     disrupted_toc[4];
    char     carrying_tocs[32];
    uint32_t pad_;
    uint64_t valid_until_utc_ms;
    uint8_t  sig[32];
} rail_cl_disruption_policy_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_disruption_policy_t) == 96u,
                   "rail_cl_disruption_policy_t must be 96 bytes (12 x 64-bit words)");

/* Wave G1e: Cache-line-aligned seqlock for wait-free disruption policy publication */
typedef struct rail_cl_seqlock {
    RAIL_CACHELINE_ALIGN _Atomic uint64_t seq;
} rail_cl_seqlock_t;

#define RAIL_CL_MCT_WIRE_BYTES 64u /* Canonical big-endian wire size of rail_cl_mct_endorse_t */

/* Wave G1e: Exact 64-byte Offline Signed Missed-MCT Barrier Endorsement (zero-signal gates) */
typedef struct rail_cl_mct_endorse {
    char     utn[16];            /* UTN ASCII, zero-padded */
    char     allowed_toc[4];     /* Carrying TOC code (e.g. "VT") or "*" for any TOC */
    char     from_crs[4];        /* Origin / missed-interchange CRS */
    char     to_crs[4];          /* Destination CRS */
    uint32_t delay_min;          /* Reported delay minutes causing missed MCT */
    uint64_t valid_until_utc_ms; /* Hard offline expiry UTC ms */
    uint8_t  sig[24];            /* Truncated 192-bit HMAC-SHA256 over canonical fields */
} rail_cl_mct_endorse_t;

RAIL_STATIC_ASSERT(sizeof(rail_cl_mct_endorse_t) == RAIL_CL_MCT_WIRE_BYTES,
                   "rail_cl_mct_endorse_t must be exactly 64 bytes (1 cache line)");

/* Main contactless engine instance (zero hidden global state, zero hot-path malloc!) */
typedef struct rail_cl_engine {
    rail_store_t               *store;          /* Optional SQLite3 WAL store */
    const rail_comp_kek_ring_t *kek_ring;       /* Optional KEK ring for ticket_attributions */
    uint8_t                     gate_hmac_key[32];
    uint8_t                     hotlist_sig_key[32];
    uint8_t                     idem_hmac_key[32];
    uint32_t                    hotlist_key_id;
    uint32_t                    pad_seq_;
    _Atomic uint64_t            settlement_batch_seq;
    uint64_t                    next_journey_id;
    _Atomic uint64_t            next_ledger_tx_id;
    /* Cache-line-isolated read-mostly fail-safe flag (zero false sharing with hot counters!) */
    RAIL_CACHELINE_ALIGN _Atomic bool emergency_evac_open;
    RAIL_CACHELINE_ALIGN rail_mutex_t state_mu;
    uint32_t                    dedup_evict_cursor;
    _Atomic uint32_t            active_cards_count;
    _Atomic uint32_t            active_debts_count;
    uint32_t                    pad_cnt_;
    rail_cl_hotlist_t           hotlist;
    rail_cl_card_state_t        cards[RAIL_CL_MAX_CARDS];
    rail_cl_dedup_slot_t        dedup[RAIL_CL_TAP_DEDUP_SLOTS];
    rail_cl_debt_t              debts[RAIL_CL_MAX_DEBTS];
    /* Multi-media UK Gateline & TVM state */
    rail_cl_itso_action_t       itso_actions[RAIL_CL_MAX_ITSO_ACTIONS];
    rail_cl_barcode_track_t     barcodes[RAIL_CL_MAX_BARCODE_TRACKS];
    rail_cl_tod_record_t        tod_records[RAIL_CL_MAX_TOD_RECORDS];
    /* Per-thread 64B hot-path counter stripes + cold operational counters */
    RAIL_CACHELINE_ALIGN rail_cl_tap_stripe_t tap_stripes[RAIL_CL_READER_STRIPES];
    RAIL_CACHELINE_ALIGN _Atomic uint64_t stat_itso_fulfillments;
    _Atomic uint64_t            stat_barcode_scans;
    _Atomic uint64_t            stat_tvm_tod_collections;
    _Atomic uint64_t            stat_total_cap_savings_p;
    _Atomic uint64_t            stat_debts_cleared;
    /* Wave G1e: Lock-free Seqlock Disruption Policy (zero malloc, C11 data-race-free words) */
    RAIL_CACHELINE_ALIGN rail_cl_seqlock_t disrupt_seq;
    _Atomic bool                           disrupt_active;
    uint8_t                                disrupt_pad_[7];
    _Atomic uint64_t                       disrupt_words[12];
    rail_cl_disruption_policy_t            disrupt_policy;
    bool                                   has_disrupt_policy;
    bool                        initialized;
} rail_cl_engine_t;

/* ========================================================================= */
/* 3. PUBLIC API DECLARATIONS (WITH KERNEL-DOC CONTRACTS)                    */
/* ========================================================================= */

/**
 * rail_cl_cap_rules() / rail_cl_osi_rules() - Read-only .rodata table accessors.
 *
 * Purpose/WHY: Exposes verified 2025-2026 UK TfL Zones 1-9 & Project Oval cap bands
 *   and 16 verified UK Out-of-Station Interchange (OSI) walking rules without globals.
 * Preconditions: @out_count optional; receives exact row count when non-NULL.
 * Ownership: Returned pointers reference immutable static .rodata (never freed).
 */
RAIL_DEF const rail_cl_cap_rule_t *rail_cl_cap_rules(size_t *out_count);
RAIL_DEF const rail_cl_osi_rule_t *rail_cl_osi_rules(size_t *out_count);

/**
 * rail_cl_find_osi() - Lookup symmetric UK Out-of-Station Interchange rule.
 *
 * Purpose/WHY: Determines whether exiting @exit_station_id and re-entering
 *   @next_entry_station_id within the permitted walking window stitches into 1 journey.
 * Return: Matching .rodata rail_cl_osi_rule_t pointer, or NULL if not an OSI pair.
 */
RAIL_DEF const rail_cl_osi_rule_t *rail_cl_find_osi(uint16_t exit_station_id,
                                                    uint16_t next_entry_station_id);

/**
 * rail_cl_hash_par() - Compute PCI-DSS Req 3.5.1.1 domain-separated HMAC of EMV PAR.
 *
 * Purpose/WHY: Links physical FPAN and Apple Pay / Google Pay DPANs via identical
 *   29-char uppercase alphanumeric EMV Tag 9F24 PAR without exposing raw PAN to transit.
 * Preconditions: @par_key (32B), @par_29 (exact 29 [A-Z0-9] chars), @out_hash non-NULL.
 * Invariants: Validates strict 29-char [A-Z0-9] format; delegates to rail_comp_par_hmac()
 *   ("RAIL_PAR_V1\0"); wipes intermediate buffers via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hash_par(
    const uint8_t par_key[32],
    const char *par_29,
    size_t par_len,
    uint8_t out_hash[RAIL_CL_HASH_LEN]);

/**
 * rail_cl_sign_tap() / rail_cl_verify_tap_sig() - Full-field constant-time SAM signature.
 *
 * Purpose/WHY: Authenticates every security-critical tap field (station, gate, direction,
 *   timestamps, seq, tap_id, par_hash, dpan_hash, media, oda_status, emv_cid, emv_atc,
 *   is_prm_wide_aisle) against rogue gate injection or MITM tampering.
 * Preconditions: @gate_key (32B) and @tap non-NULL; @out_sig non-NULL for sign.
 * Security: rail_cl_verify_tap_sig() compares digests solely via rail_ct_equal().
 * Returns: RAIL_OK / error for sign; true iff signature authentic for verify.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_sign_tap(
    const uint8_t gate_key[32],
    const rail_cl_tap_req_t *tap,
    uint8_t out_sig[RAIL_CL_SIG_LEN]);

RAIL_DEF bool rail_cl_verify_tap_sig(
    const uint8_t gate_key[32],
    const rail_cl_tap_req_t *tap);

/**
 * rail_cl_bloom_clear / insert / may_contain / or_merge / xor_patch / probe_batch -
 * 64-byte cache-line Blocked Bloom Filter (portable zero-intrinsic auto-vectorizing).
 *
 * Purpose/WHY: Rejects ~99.9% of non-hotlisted taps in 1 single 64B cache-line load
 *   (~10-15 ns) with zero extra hash computation (bits extracted directly from par_hash).
 * Preconditions: @bf, @par_hash non-NULL; @dst/@src non-overlapping for merge/patch.
 * Invariants: Zero false negatives; branchless 8-lane SIMD-friendly bitmask loops.
 */
RAIL_DEF void rail_cl_bloom_clear(rail_cl_bloom_t *bf);
RAIL_DEF RAIL_HOT void rail_cl_bloom_insert(rail_cl_bloom_t *bf,
                                            const uint8_t par_hash[RAIL_CL_HASH_LEN]);
RAIL_DEF RAIL_HOT bool rail_cl_bloom_may_contain(const rail_cl_bloom_t *bf,
                                                 const uint8_t par_hash[RAIL_CL_HASH_LEN]);
RAIL_DEF RAIL_HOT void rail_cl_bloom_or_merge(rail_cl_bloom_t * RAIL_RESTRICT dst,
                                              const rail_cl_bloom_t * RAIL_RESTRICT src);
RAIL_DEF RAIL_HOT void rail_cl_bloom_xor_patch(rail_cl_bloom_t * RAIL_RESTRICT dst,
                                               const rail_cl_bloom_t * RAIL_RESTRICT patch);
RAIL_DEF RAIL_HOT size_t rail_cl_bloom_probe_batch(const rail_cl_bloom_t * RAIL_RESTRICT bf,
                                                   const uint8_t (* RAIL_RESTRICT hashes)[RAIL_CL_HASH_LEN],
                                                   size_t count,
                                                   uint8_t * RAIL_RESTRICT out_hits);

/**
 * rail_cl_hotlist_init / destroy / lookup / upsert / remove / apply_batch /
 * export_delta / import_wire / delta_json - Wait-free RCU exact Hotlist with grace period.
 *
 * Purpose/WHY: Combines Blocked Bloom fast reject with a 32B Robin Hood exact table
 *   (0.000% false denies) and 64-stripe per-thread RCU reader pins so hot gate probes
 *   take zero mutexes, never suffer buffer-overwrite tearing, and avoid MESI bouncing.
 * Preconditions: Caller owns @hl; wire buffers sized by caller (zero hot-path malloc).
 * Invariants: Constant-time HMAC verification on wire & JSON deltas (signing FULL delta
 *   body); strict-aliasing-safe big-endian framing; single-copy batched EOD NSF apply.
 * Returns: RAIL_OK, RAIL_ERR_NOMEM, RAIL_ERR_TAMPERED, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_init(rail_cl_hotlist_t *hl,
                                                        uint64_t now_utc_ms);
RAIL_DEF void rail_cl_hotlist_destroy(rail_cl_hotlist_t *hl);

/**
 * rail_cl_hotlist_read_meta() / rail_cl_hotlist_version() - Wait-free RCU-safe metadata read.
 *
 * Purpose/WHY: Returns an atomically consistent (version, entry_count) snapshot via the
 *   hotlist seqlock without dereferencing inactive RCU buffers (zero data race / UAF).
 * Preconditions: @hl non-NULL; @out_ver and @out_count optional.
 */
RAIL_DEF void     rail_cl_hotlist_read_meta(const rail_cl_hotlist_t *hl,
                                            uint64_t *out_ver,
                                            uint32_t *out_count);
RAIL_DEF uint64_t rail_cl_hotlist_version(const rail_cl_hotlist_t *hl);

RAIL_DEF RAIL_HOT bool rail_cl_hotlist_lookup(rail_cl_hotlist_t *hl,
                                              const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                              rail_cl_hotlist_entry_t *out_entry);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_upsert(
    rail_cl_hotlist_t *hl,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    rail_cl_hl_reason_t reason,
    rail_money_t debt_pence,
    uint8_t flags,
    uint16_t key_epoch,
    uint64_t now_utc_ms,
    uint64_t *out_version);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_remove(
    rail_cl_hotlist_t *hl,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    uint64_t now_utc_ms,
    uint64_t *out_version);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_apply_batch(
    rail_cl_hotlist_t *hl,
    const rail_cl_hotlist_delta_t *deltas,
    size_t delta_count,
    uint64_t now_utc_ms,
    uint64_t *out_version);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_export_delta(
    rail_cl_hotlist_t *hl,
    uint64_t since_version,
    bool include_bloom,
    const uint8_t signing_key[32],
    uint32_t key_id,
    uint64_t now_utc_ms,
    uint8_t *out_wire,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_import_wire(
    rail_cl_hotlist_t *hl,
    const uint8_t *wire_buf,
    size_t wire_len,
    const uint8_t verify_key[32],
    uint64_t now_utc_ms);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_hotlist_delta_json(
    rail_cl_hotlist_t *hl,
    uint64_t since_version,
    const uint8_t signing_key[32],
    uint32_t key_id,
    uint64_t now_utc_ms,
    rail_buf_t *out_buf);

/**
 * rail_cl_uk_transit_day() / rail_cl_is_uk_peak() / rail_cl_station_band() -
 * Pure UK rail calendar (04:30 Europe/London GMT/BST) & peak/zone classifiers.
 */
RAIL_DEF uint32_t rail_cl_uk_transit_day(uint64_t utc_ms, uint8_t *out_dow_mon0);
RAIL_DEF uint32_t rail_cl_uk_week_monday(uint64_t utc_ms);
RAIL_DEF bool     rail_cl_is_uk_peak(uint64_t utc_ms, uint8_t entry_zone);
RAIL_DEF rail_cl_cap_band_t rail_cl_station_band(uint16_t station_id);
RAIL_DEF rail_money_t rail_cl_calc_leg_fare_p(uint16_t entry_station_id,
                                              uint16_t exit_station_id,
                                              bool is_peak,
                                              bool avoided_zone1);

/**
 * rail_cl_compute_caps() - Pure SoA auto-vectorized Best-Fare Daily & Weekly Capper.
 *
 * Purpose/WHY: Computes passenger-optimal integer-pence daily charge across all 12
 *   TfL/Project Oval bands and applies strict Mon-Sun weekly capping while segregating
 *   incomplete journey max fares.
 * Preconditions: @journeys valid for @journey_count; @out non-NULL; all fares >= 0 and
 *   ext_fare_p <= raw_fare_p; prev_week->week_charged_elig_p >= 0.
 * Invariants: Zero floating point, zero malloc, checked integer math, branchless SoA.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_OVERFLOW.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_compute_caps(
    const rail_cl_journey_t *journeys,
    size_t journey_count,
    const rail_cl_card_state_t *prev_week_or_null,
    uint8_t dow_mon0,
    rail_cl_cap_calc_t *out);

/**
 * rail_cl_engine_init() / rail_cl_engine_destroy() - Engine lifecycle (zero malloc!).
 *
 * Purpose/WHY: Binds caller-allocated @eng to optional SQLite3 WAL @store_or_null and
 *   @kek_ring_or_null, initializes RCU Hotlist & signing keys, and hydrates persisted
 *   active hotlist entries via single-flip batch import.
 * Security: Wipes all key material on init error (goto err_*) and on destroy().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_engine_init(
    rail_cl_engine_t *eng,
    rail_store_t *store_or_null,
    const rail_comp_kek_ring_t *kek_ring_or_null,
    const uint8_t gate_hmac_key[32],
    const uint8_t hotlist_sig_key[32],
    uint64_t now_utc_ms);

RAIL_DEF void rail_cl_engine_destroy(rail_cl_engine_t *eng);

/**
 * rail_cl_process_tap() - Hot-path barrier tap validation (POST /api/v1/contactless/tap).
 *
 * Purpose/WHY: Validates full-field SAM signature, EMV ODA, dual par_hash+dpan_hash
 *   wait-free Hotlist with RSSB exit-always-opens safety, 90s passback, overflow-safe
 *   impossible-travel check, cross-04:30 & confluent EXIT-before-ENTRY stitching, UK
 *   OSIs, Pink Route Validators, Apple Pay cross-device warning (code 68), and PRM dwell.
 * Preconditions: @eng initialized; @req and @out_res non-NULL; tap_id != 0; par_hash != 0.
 * Invariants: ZERO malloc/free; SQLite persistence runs outside state_mu; NEVER leaks
 *   raw rdtscp crypto cycles into @out_res (anti-timing-oracle #18).
 * Returns: RAIL_OK (inspect out_res->decision) or RAIL_ERR_INVALID / RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_process_tap(
    rail_cl_engine_t *eng,
    const rail_cl_tap_req_t *req,
    rail_cl_tap_res_t *out_res);

/**
 * rail_cl_ingest_batch() - Offline store-and-forward sync (POST /api/v1/contactless/batch).
 *
 * Purpose/WHY: Sorts up to 1,024 queued taps in O(N log N) via a 2 KiB stack index array
 *   (zero malloc, zero 168B struct copies), deduplicates tap_id, reconciles late ENTRY
 *   taps confluently against online EXITs, and flags retro re-settlement when settled.
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_ingest_batch(
    rail_cl_engine_t *eng,
    const rail_cl_tap_req_t *taps,
    size_t tap_count,
    rail_arena_t *scratch_arena_or_null,
    rail_cl_batch_res_t *out_res);

/**
 * rail_cl_run_eod_settle() - Lock-free-I/O idempotent 04:30 EOD settlement engine.
 *
 * Purpose/WHY: Snapshots unsettled cards for @transit_day_yyyymmdd under brief state_mu,
 *   UNLOCKS state_mu before calling @capture_fn() and SQLite attribution writes (so live
 *   barriers never stall!), commits weekly cap & settled state ONLY after capture+persist
 *   succeed, and batches NSF/hard-decline dual-hash hotlist updates into 1 RCU flip.
 * Invariants: Strictly idempotent per (par_hash, transit_day); zero swallowed errors;
 *   RAIL_CHECK(reconciled_sum_p == captured_amount_p).
 * Returns: RAIL_OK or error code from capture/storage/hotlist.
 */
RAIL_DEF RAIL_COLD RAIL_NODISCARD rail_err_t rail_cl_run_eod_settle(
    rail_cl_engine_t *eng,
    uint32_t transit_day_yyyymmdd,
    const uint8_t *opt_par_filter_or_null,
    rail_cl_eod_capture_fn capture_fn,
    void *capture_ctx,
    uint64_t now_utc_ms,
    rail_cl_eod_report_t *out_report);

/**
 * rail_cl_run_debt_recovery() - Lock-free-I/O scheme-capped debt recovery sweep.
 *
 * Purpose/WHY: Retries eligible soft-declined debts (Visa <=6/14d, MC <=15/30d) outside
 *   state_mu, stops on hard declines/exhaustion, persists Carrier+Infra attributions on
 *   recovery, and removes BOTH par_hash and dpan_hash from RCU & SQLite Hotlist.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_run_debt_recovery(
    rail_cl_engine_t *eng,
    rail_cl_eod_capture_fn capture_fn,
    void *capture_ctx,
    uint64_t now_utc_ms,
    uint32_t *out_recovered,
    uint32_t *out_exhausted);

/**
 * rail_cl_clear_debt() - Lock-free-I/O immediate portal/tap debt clearance.
 *
 * Purpose/WHY: Captures outstanding debt outside state_mu, persists attributions, and
 *   removes BOTH par_hash and dpan_hash from RCU & SQLite Hotlist (<30s fleet clearance).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_clear_debt(
    rail_cl_engine_t *eng,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    rail_cl_eod_capture_fn capture_fn,
    void *capture_ctx,
    uint64_t now_utc_ms,
    rail_money_t *out_cleared_p);

/**
 * rail_cl_submit_dispute() - Incomplete journey self-service resolution (<=8w, <=3/mo).
 *
 * Purpose/WHY: Validates transit_day, non-future date, missing-endpoint match, and
 *   monthly quota (<=3), recalculates caps against weekly ledger, adjusts/clears any
 *   associated debt & Hotlist block, and outputs exact refund delta.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_submit_dispute(
    rail_cl_engine_t *eng,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    uint32_t transit_day_yyyymmdd,
    uint64_t journey_id,
    const char *supplied_crs,
    bool is_missing_exit,
    uint64_t now_utc_ms,
    rail_money_t *out_refund_p);

/**
 * rail_cl_set_emergency_evac() - Lock-free fail-safe fire/evacuation open toggle.
 */
RAIL_DEF void rail_cl_set_emergency_evac(rail_cl_engine_t *eng, bool active);

/**
 * rail_cl_itso_queue_action() / sign_tap() / fulfill_on_tap() - UK ITSO RFID Smartcards.
 *
 * Security: Validates 16-18 digit ISRN (Luhn on 18-digit), rejects duplicate active ISRN,
 *   checks IPE type & station eligibility, verifies ISAM MAC via rail_ct_equal(), domain-
 *   separates ISRN hash ("RAIL_ITSO_ISRN_V1\0") and wipes transient hash via secure_zero.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_itso_queue_action(
    rail_cl_engine_t *eng,
    const rail_cl_itso_action_t *action);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_itso_sign_tap(
    const uint8_t isam_key[32],
    const rail_cl_itso_tap_req_t *req,
    uint8_t out_mac[RAIL_CL_SIG_LEN]);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_itso_fulfill_on_tap(
    rail_cl_engine_t *eng,
    const rail_cl_itso_tap_req_t *req,
    rail_cl_itso_tap_res_t *out_res);

/**
 * rail_cl_barcode_sign() / gate_scan() / is_refund_blocked() - RSPS3001 Aztec & CCST.
 *
 * Security: Binds is_disabled_railcard into signature, rejects unentered EXIT (phase 0),
 *   enforces outward/return leg direction, fails CLOSED if SQLite booking is refunded,
 *   cancelled, or scan-exhausted, and blocks fraudulent unused-ticket refunds once scanned.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_barcode_sign(
    const uint8_t rsp_key[32],
    const rail_cl_barcode_scan_req_t *req,
    uint8_t out_sig[RAIL_CL_SIG_LEN]);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_barcode_gate_scan(
    rail_cl_engine_t *eng,
    const rail_cl_barcode_scan_req_t *req,
    rail_cl_barcode_scan_res_t *out_res);

RAIL_DEF bool rail_cl_barcode_is_refund_blocked(
    rail_cl_engine_t *eng,
    const char *utn);

/**
 * rail_cl_tvm_register_tod() / tvm_tod_collect() - UK TVM Ticket-on-Departure (ToD CTR).
 *
 * Security: Rejects duplicate CTR, validates [A-Z0-9]{8}, compares CTR & card hash via
 *   rail_ct_equal(), blocks '|'/'\r'/'\n' LENNON injection in tvm_machine_id, and fences
 *   single print (code 09 on duplicate collection).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_tvm_register_tod(
    rail_cl_engine_t *eng,
    const char *ctr,
    const uint8_t card_verify_hash[32],
    uint64_t booking_id,
    const char *utn,
    const char *origin_crs,
    const char *dest_crs,
    rail_money_t fare_pence);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_tvm_tod_collect(
    rail_cl_engine_t *eng,
    const rail_cl_tvm_tod_req_t *req,
    rail_cl_tvm_tod_res_t *out_res);

/**
 * rail_cl_disruption_policy_sign() / publish() / allows() / snapshot() -
 * Unified Signed RCU/Seqlock Disruption Policy (Missed-Connection + Cross-TOC Acceptance).
 *
 * Purpose/WHY: Broadcasts authenticated corridor-level mutual ticket acceptance (e.g. LNER
 *   "GR" tickets accepted on Avanti "VT" / CrossCountry "XC" barriers during ECML disruption)
 *   to thousands of gatelines with wait-free O(1) reads, zero heap allocation, and strict
 *   monotonic anti-rollback + expiry enforcement.
 * Preconditions: @key (32B), @eng (initialized), @pol non-NULL; @corridor_id < 64.
 * Security: Constant-time HMAC-SHA256 verification via rail_ct_equal(); wipes transient MAC
 *   buffers via rail_secure_zero(); enforces whole-token CSV matching on carrying_tocs.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_TAMPERED, RAIL_ERR_TIMEOUT, RAIL_ERR_CONFLICT,
 *   or RAIL_ERR_CRYPTO; allows()/snapshot() return bool.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_disruption_policy_sign(
    const uint8_t key[32],
    rail_cl_disruption_policy_t *pol);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_disruption_policy_publish(
    rail_cl_engine_t *eng,
    const uint8_t key[32],
    const rail_cl_disruption_policy_t *pol,
    uint64_t now_utc_ms);

RAIL_DEF RAIL_HOT bool rail_cl_disruption_policy_allows(
    const rail_cl_engine_t *eng,
    uint16_t corridor_id,
    const char *ticket_toc,
    const char *gate_toc,
    uint64_t now_utc_ms);

RAIL_DEF bool rail_cl_disruption_policy_snapshot(
    const rail_cl_engine_t *eng,
    rail_cl_disruption_policy_t *out_pol);

/**
 * rail_cl_mct_endorse_issue() / verify() - 64-Byte Offline Signed Missed-MCT Endorsement.
 *
 * Purpose/WHY: Issues a 1-cache-line (64B) offline cryptographic barrier capability so rural
 *   zero-signal Wales/Highlands/tunnel gatelines can verify missed-connection re-routing
 *   locally in <500 ns with zero WAN round-trip and zero malloc.
 * Preconditions: @key (32B), @utn, @allowed_toc, @from_crs, @to_crs, @out/@end non-NULL.
 * Security: 192-bit truncated HMAC-SHA256 verified FIRST over all 40 payload bytes via
 *   rail_ct_equal() (any 1-bit flip -> RAIL_ERR_TAMPERED), followed by expiry (-> TIMEOUT)
 *   and UTN/TOC binding (-> DENIED).
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_TAMPERED, RAIL_ERR_TIMEOUT, RAIL_ERR_DENIED,
 *   or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_mct_endorse_issue(
    const uint8_t key[32],
    const char *utn,
    const char *allowed_toc,
    const char *from_crs,
    const char *to_crs,
    uint32_t delay_min,
    uint64_t valid_until_utc_ms,
    rail_cl_mct_endorse_t *out);

RAIL_DEF RAIL_HOT RAIL_NODISCARD rail_err_t rail_cl_mct_endorse_verify(
    const uint8_t key[32],
    const rail_cl_mct_endorse_t *end,
    const char *expected_utn,
    const char *gate_toc,
    uint64_t now_utc_ms);

/**
 * rail_cl_mct_endorse_encode() / decode() - Canonical 64-Byte Big-Endian Wire Codec.
 *
 * Purpose/WHY: Serializes and deserializes rail_cl_mct_endorse_t into a portable 64-byte
 *   network-order frame (utn[16] || allowed_toc[4] || from_crs[4] || to_crs[4] ||
 *   BE32(delay_min) || BE64(valid_until_utc_ms) || sig[24]) eliminating host-endian struct
 *   memcpy portability hazards across x86_64/ARM64/big-endian gateline readers.
 * Preconditions: @end/@out and wire buffers non-NULL (exact RAIL_CL_MCT_WIRE_BYTES = 64B).
 * Invariants: Strictly rejects missing NUL terminators, control/non-ASCII bytes, invalid
 *   TOC/CRS tokens, out-of-range timestamps, and any non-zero post-NUL smuggled wire bytes.
 * Returns: RAIL_OK or RAIL_ERR_INVALID (wiping @out on decode failure).
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_cl_mct_endorse_encode(
    const rail_cl_mct_endorse_t *end,
    uint8_t out[RAIL_CL_MCT_WIRE_BYTES]);

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_cl_mct_endorse_decode(
    const uint8_t in[RAIL_CL_MCT_WIRE_BYTES],
    rail_cl_mct_endorse_t *out);

/**
 * rail_cl_status_json() - Lock-free Zero-PII contactless engine & hotlist status JSON.
 *
 * Invariants: Reads ONLY atomic counters, per-thread stripes, and RCU snapshot (zero
 *   unlocked mutable array scans, zero PII/PAR exposure, zero heap allocation).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_cl_status_json(
    const rail_cl_engine_t *eng,
    rail_buf_t *out_buf);

/* Static ASCII label formatters (never NULL) */
RAIL_DEF const char *rail_cl_decision_str(rail_cl_decision_t d);
RAIL_DEF const char *rail_cl_barrier_str(rail_cl_barrier_code_t b);
RAIL_DEF const char *rail_cl_hl_reason_str(rail_cl_hl_reason_t r);
RAIL_DEF const char *rail_cl_cap_band_str(rail_cl_cap_band_t band);
RAIL_DEF const char *rail_gate_media_str(rail_gate_media_t m);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_CONTACTLESS_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_CONTACTLESS_IMPLEMENTATION
#ifndef RAIL_CONTACTLESS_IMPL_DONE
#define RAIL_CONTACTLESS_IMPL_DONE

#define RAIL_CL__MS_PER_MIN     UINT64_C(60000)
#define RAIL_CL__MS_PER_HOUR    UINT64_C(3600000)
#define RAIL_CL__MS_PER_DAY     UINT64_C(86400000)
#define RAIL_CL__MAX_UTC_MS     UINT64_C(253402300799999) /* 9999-12-31T23:59:59.999Z */
#define RAIL_CL__MAX_HL_LOAD    ((RAIL_CL_HOTLIST_SLOTS * 3u) / 4u)
#define RAIL_CL__WIRE_HDR_SIGN  88u /* Bytes [0..55] header + [56..87] payload_sha256 */
#define RAIL_CL__EOD_CHUNK_SZ   16u /* Bounded stack EOD work batch (zero malloc) */

/* Portable CPU pause hint for RCU grace-period wait loops */
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
  #define RAIL_CL__CPU_RELAX() __asm__ __volatile__("pause" : : : "memory")
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define RAIL_CL__CPU_RELAX() __asm__ __volatile__("yield" : : : "memory")
#else
  #define RAIL_CL__CPU_RELAX() ((void)0)
#endif

/* Per-thread stripe selector (assigned once per thread -> zero cross-core cache bounce) */
static _Atomic uint32_t rail_cl__next_stripe_id = 0u;
static _Thread_local uint32_t rail_cl__tls_stripe = 0xFFFFFFFFu;

RAIL_HOT static inline uint32_t rail_cl__thread_stripe(void)
{
    uint32_t s = rail_cl__tls_stripe;
    if (RAIL_UNLIKELY(s == 0xFFFFFFFFu)) {
        s = atomic_fetch_add_explicit(&rail_cl__next_stripe_id, 1u, memory_order_relaxed) &
            (RAIL_CL_READER_STRIPES - 1u);
        rail_cl__tls_stripe = s;
    }
    return s;
}

/* ========================================================================= */
/* A. VERIFIED 2025-2026 UK .RODATA TABLES (CAPS & 16 UK OSIs)               */
/* ========================================================================= */

static const rail_cl_cap_rule_t rail_cl__cap_rules[RAIL_CL_CAP_BAND_COUNT] = {
    { RAIL_CL_CAP_NONE,      0u,  0u, {0,0},      0,      0,      0,   1010,   1010 },
    { RAIL_CL_CAP_Z1_2,      1u,  2u, {0,0},    890,    890,   4470,   1010,   1010 },
    { RAIL_CL_CAP_Z1_3,      1u,  3u, {0,0},   1050,   1050,   5250,   1010,   1010 },
    { RAIL_CL_CAP_Z1_4,      1u,  4u, {0,0},   1280,   1280,   6420,   1010,   1010 },
    { RAIL_CL_CAP_Z1_5,      1u,  5u, {0,0},   1530,   1530,   7640,   1010,   1010 },
    { RAIL_CL_CAP_Z1_6,      1u,  6u, {0,0},   1630,   1630,   8160,   1010,   1010 },
    { RAIL_CL_CAP_Z1_7,      1u,  7u, {0,0},   1780,   1630,   8890,   1240,   1010 },
    { RAIL_CL_CAP_Z1_8,      1u,  8u, {0,0},   2100,   1630,  10490,   1440,   1010 },
    { RAIL_CL_CAP_Z1_9,      1u,  9u, {0,0},   2330,   1630,  11640,   1550,   1010 },
    { RAIL_CL_CAP_OVAL_A,    1u, 10u, {0,0},   3240,   2160,  14200,   2450,   1650 },
    { RAIL_CL_CAP_OVAL_B,    1u, 11u, {0,0},   4080,   2410,  16320,   3100,   2100 },
    { RAIL_CL_CAP_OVAL_C,    1u, 12u, {0,0},   4620,   2950,  18900,   3600,   2500 }
};

static const rail_cl_osi_rule_t rail_cl__osi_rules[RAIL_CL_OSI_RULE_COUNT] = {
    { RAIL_STN_KGX, RAIL_STN_STP, 20u, 0u },
    { RAIL_STN_STP, RAIL_STN_EUS, 20u, 0u },
    { RAIL_STN_KGX, RAIL_STN_EUS, 20u, 0u },
    { RAIL_STN_LST, RAIL_STN_FST, 20u, 0u },
    { RAIL_STN_PAD, RAIL_STN_PAD, 20u, 0u },
    { RAIL_STN_VIC, RAIL_STN_VIC, 15u, 0u },
    { RAIL_STN_WAT, RAIL_STN_LBG, 25u, 0u },
    { RAIL_STN_LBG, RAIL_STN_FST, 20u, 0u },
    { RAIL_STN_CLJ, RAIL_STN_CLJ, 15u, 0u },
    { RAIL_STN_SRA, RAIL_STN_SRA, 20u, 0u },
    { RAIL_STN_ZFD, RAIL_STN_STP, 20u, 0u },
    { RAIL_STN_ZFD, RAIL_STN_LST, 20u, 0u },
    { RAIL_STN_BHM, RAIL_STN_BMO, 20u, 0u },
    { RAIL_STN_MAN, RAIL_STN_MCV, 30u, 0u },
    { RAIL_STN_GLC, RAIL_STN_GLQ, 25u, 0u },
    { RAIL_STN_LIV, RAIL_STN_LVC, 15u, 0u }
};

/* ========================================================================= */
/* B. STATIC LABELS, BOUNDED STRING & CALENDAR / DISTANCE / FARE HELPERS     */
/* ========================================================================= */

RAIL_DEF const rail_cl_cap_rule_t *rail_cl_cap_rules(size_t *out_count)
{
    if (out_count) *out_count = RAIL_CL_CAP_BAND_COUNT;
    return rail_cl__cap_rules;
}

RAIL_DEF const rail_cl_osi_rule_t *rail_cl_osi_rules(size_t *out_count)
{
    if (out_count) *out_count = RAIL_CL_OSI_RULE_COUNT;
    return rail_cl__osi_rules;
}

RAIL_DEF const rail_cl_osi_rule_t *rail_cl_find_osi(uint16_t exit_station_id,
                                                    uint16_t next_entry_station_id)
{
    for (size_t i = 0u; i < RAIL_CL_OSI_RULE_COUNT; ++i) {
        const rail_cl_osi_rule_t *r = &rail_cl__osi_rules[i];
        if ((r->from_station_id == exit_station_id && r->to_station_id == next_entry_station_id) ||
            (r->to_station_id == exit_station_id && r->from_station_id == next_entry_station_id)) {
            return r;
        }
    }
    return NULL;
}

RAIL_DEF const char *rail_cl_decision_str(rail_cl_decision_t d)
{
    switch (d) {
        case RAIL_CL_DECISION_ALLOW:                  return "ALLOW";
        case RAIL_CL_DECISION_ALLOW_OFFLINE_DEGRADED: return "ALLOW_OFFLINE_DEGRADED";
        case RAIL_CL_DECISION_ALLOW_EXIT_DEBT:        return "ALLOW_EXIT_DEBT";
        case RAIL_CL_DECISION_DENY_HOTLIST:           return "DENY_HOTLIST";
        case RAIL_CL_DECISION_DENY_INVALID_ODA:       return "DENY_INVALID_ODA";
        case RAIL_CL_DECISION_DENY_PASSBACK:          return "DENY_PASSBACK";
        case RAIL_CL_DECISION_DENY_IMPOSSIBLE_TRAVEL: return "DENY_IMPOSSIBLE_TRAVEL";
        case RAIL_CL_DECISION_DENY_INVALID_SIG:       return "DENY_INVALID_SIG";
    }
    return "UNKNOWN";
}

RAIL_DEF const char *rail_cl_barrier_str(rail_cl_barrier_code_t b)
{
    switch (b) {
        case RAIL_CL_BARRIER_GREEN_OK:        return "LED_GREEN_BEEP_1";
        case RAIL_CL_BARRIER_GREEN_CAP_HIT:   return "LED_GREEN_CAP_REACHED";
        case RAIL_CL_BARRIER_GREEN_PINK_OK:   return "LED_PINK_ROUTE_OK";
        case RAIL_CL_BARRIER_AMBER_EXIT_DEBT: return "LED_AMBER_EXIT_DEBT";
        case RAIL_CL_BARRIER_BLUE_OFFLINE:    return "LED_BLUE_OFFLINE_DEGRADED";
        case RAIL_CL_BARRIER_YELLOW_PASSBACK: return "LED_YELLOW_PASSBACK";
        case RAIL_CL_BARRIER_RED_HOTLIST:     return "LED_RED_BEEP_3_HOTLIST";
        case RAIL_CL_BARRIER_RED_INVALID_ODA: return "LED_RED_BEEP_2_ODA_FAIL";
        case RAIL_CL_BARRIER_RED_FRAUD:       return "LED_RED_FRAUD_BLOCK";
    }
    return "LED_RED_UNKNOWN";
}

RAIL_DEF const char *rail_cl_hl_reason_str(rail_cl_hl_reason_t r)
{
    switch (r) {
        case RAIL_CL_HL_NONE:          return "NONE";
        case RAIL_CL_HL_UNPAID_DEBT:   return "UNPAID_DEBT";
        case RAIL_CL_HL_ISSUER_BLOCK:  return "ISSUER_BLOCK";
        case RAIL_CL_HL_FRAUD:         return "FRAUD";
        case RAIL_CL_HL_CHARGEBACK:    return "CHARGEBACK";
        case RAIL_CL_HL_EXPIRED_RETRY: return "EXPIRED_RETRY";
    }
    return "UNKNOWN";
}

RAIL_DEF const char *rail_cl_cap_band_str(rail_cl_cap_band_t band)
{
    switch (band) {
        case RAIL_CL_CAP_NONE:   return "NONE";
        case RAIL_CL_CAP_Z1_2:   return "Z1-Z2";
        case RAIL_CL_CAP_Z1_3:   return "Z1-Z3";
        case RAIL_CL_CAP_Z1_4:   return "Z1-Z4";
        case RAIL_CL_CAP_Z1_5:   return "Z1-Z5";
        case RAIL_CL_CAP_Z1_6:   return "Z1-Z6";
        case RAIL_CL_CAP_Z1_7:   return "Z1-Z7";
        case RAIL_CL_CAP_Z1_8:   return "Z1-Z8";
        case RAIL_CL_CAP_Z1_9:   return "Z1-Z9";
        case RAIL_CL_CAP_OVAL_A: return "OVAL_BAND_A";
        case RAIL_CL_CAP_OVAL_B: return "OVAL_BAND_B";
        case RAIL_CL_CAP_OVAL_C: return "OVAL_BAND_C";
        case RAIL_CL_CAP_BAND_COUNT: break;
    }
    return "UNKNOWN";
}

RAIL_DEF const char *rail_gate_media_str(rail_gate_media_t m)
{
    switch (m) {
        case RAIL_MEDIA_CEMV_PHYSICAL:  return "CEMV_PHYSICAL";
        case RAIL_MEDIA_APPLE_PAY_ECP:  return "APPLE_PAY_ECP";
        case RAIL_MEDIA_GOOGLE_PAY:     return "GOOGLE_PAY";
        case RAIL_MEDIA_ITSO_RFID:      return "ITSO_RFID";
        case RAIL_MEDIA_RSP_AZTEC:      return "RSP_AZTEC";
        case RAIL_MEDIA_CCST_MAGSTRIPE: return "CCST_MAGSTRIPE";
    }
    return "UNKNOWN";
}

static void rail_cl__copy_cstr(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint64_t rail_cl__sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static void rail_cl__sat_add_i64(rail_money_t *dst, rail_money_t delta)
{
    rail_money_t tmp;
    if (rail_add_i64(*dst, delta, &tmp)) *dst = tmp;
    else *dst = (delta >= 0) ? INT64_MAX : INT64_MIN;
}

static void rail_cl__civil_from_days(int64_t z, int32_t *out_y, uint32_t *out_m, uint32_t *out_d)
{
    int64_t  era, yoe, doy, mp, y;
    uint32_t d, m;
    z  += 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    yoe = z - era * 146097;
    y   = (yoe - yoe / 1460 + yoe / 36524 - yoe / 146096) / 365;
    doy = yoe - (365 * y + y / 4 - y / 100);
    mp  = (5 * doy + 2) / 153;
    d   = (uint32_t)(doy - (153 * mp + 2) / 5 + 1);
    m   = (uint32_t)(mp + (mp < 10 ? 3 : -9));
    y  += era * 400 + (m <= 2u ? 1 : 0);
    *out_y = (int32_t)y;
    *out_m = m;
    *out_d = d;
}

static int64_t rail_cl__days_from_civil(int32_t y, uint32_t m, uint32_t d)
{
    int64_t yy  = (int64_t)y - (m <= 2u ? 1 : 0);
    int64_t era = (yy >= 0 ? yy : yy - 399) / 400;
    int64_t yoe = yy - era * 400;
    int64_t mp  = (int64_t)m + (m > 2u ? -3 : 9);
    int64_t doy = (153 * mp + 2) / 5 + (int64_t)d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

static uint8_t rail_cl__dow_mon0_from_days(int64_t days)
{
    int64_t r = (days + 3) % 7;
    if (r < 0) r += 7;
    return (uint8_t)r;
}

static bool rail_cl__is_uk_bst(uint64_t utc_ms)
{
    int64_t  days;
    int32_t  y;
    uint32_t m, d;
    int64_t  mar31, oct31, bst_start_day, bst_end_day;
    uint64_t bst_start_ms, bst_end_ms;

    if (utc_ms > RAIL_CL__MAX_UTC_MS) return false;
    days = (int64_t)(utc_ms / RAIL_CL__MS_PER_DAY);
    rail_cl__civil_from_days(days, &y, &m, &d);
    if (m < 3u || m > 10u) return false;
    if (m > 3u && m < 10u) return true;

    mar31 = rail_cl__days_from_civil(y, 3u, 31u);
    oct31 = rail_cl__days_from_civil(y, 10u, 31u);
    bst_start_day = mar31 - (int64_t)((rail_cl__dow_mon0_from_days(mar31) + 1u) % 7u);
    bst_end_day   = oct31 - (int64_t)((rail_cl__dow_mon0_from_days(oct31) + 1u) % 7u);
    bst_start_ms  = (uint64_t)bst_start_day * RAIL_CL__MS_PER_DAY + RAIL_CL__MS_PER_HOUR;
    bst_end_ms    = (uint64_t)bst_end_day   * RAIL_CL__MS_PER_DAY + RAIL_CL__MS_PER_HOUR;
    return (utc_ms >= bst_start_ms && utc_ms < bst_end_ms);
}

static uint64_t rail_cl__uk_local_ms(uint64_t utc_ms)
{
    return rail_cl__is_uk_bst(utc_ms) ? rail_cl__sat_add_u64(utc_ms, RAIL_CL__MS_PER_HOUR) : utc_ms;
}

static uint32_t rail_cl__yyyymmdd_from_days(int64_t days)
{
    int32_t  y;
    uint32_t m, d;
    if (days <= 0) return 19700101u;
    if (days >= 2932896) return 99991231u; /* 9999-12-31 -> zero (uint32_t)y*10000 overflow! */
    rail_cl__civil_from_days(days, &y, &m, &d);
    if (y < 1970) return 19700101u;
    if (y > 9999) return 99991231u;
    return (uint32_t)y * 10000u + m * 100u + d;
}

RAIL_DEF uint32_t rail_cl_uk_transit_day(uint64_t utc_ms, uint8_t *out_dow_mon0)
{
    uint64_t local_ms = rail_cl__uk_local_ms(utc_ms);
    uint64_t cut_ms   = (uint64_t)RAIL_CL_TRANSIT_CUTOFF_MIN * RAIL_CL__MS_PER_MIN;
    uint64_t shifted  = (local_ms >= cut_ms) ? (local_ms - cut_ms) : 0u;
    int64_t  days     = (int64_t)(shifted / RAIL_CL__MS_PER_DAY);
    if (out_dow_mon0) *out_dow_mon0 = rail_cl__dow_mon0_from_days(days);
    return rail_cl__yyyymmdd_from_days(days);
}

RAIL_DEF uint32_t rail_cl_uk_week_monday(uint64_t utc_ms)
{
    uint64_t local_ms = rail_cl__uk_local_ms(utc_ms);
    uint64_t cut_ms   = (uint64_t)RAIL_CL_TRANSIT_CUTOFF_MIN * RAIL_CL__MS_PER_MIN;
    uint64_t shifted  = (local_ms >= cut_ms) ? (local_ms - cut_ms) : 0u;
    int64_t  days     = (int64_t)(shifted / RAIL_CL__MS_PER_DAY);
    uint8_t  dow      = rail_cl__dow_mon0_from_days(days);
    return rail_cl__yyyymmdd_from_days(days - (int64_t)dow);
}

RAIL_DEF bool rail_cl_is_uk_peak(uint64_t utc_ms, uint8_t entry_zone)
{
    uint64_t local_ms = rail_cl__uk_local_ms(utc_ms);
    int64_t  days     = (int64_t)(local_ms / RAIL_CL__MS_PER_DAY);
    uint8_t  dow      = rail_cl__dow_mon0_from_days(days);
    uint32_t min_day  = (uint32_t)((local_ms % RAIL_CL__MS_PER_DAY) / RAIL_CL__MS_PER_MIN);

    if (dow >= 5u) return false;
    if (min_day >= 390u && min_day < 570u) return true;
    if (min_day >= 960u && min_day < 1140u && entry_zone >= 1u && entry_zone <= 9u) return true;
    return false;
}

static uint32_t rail_cl__approx_dist_km(uint16_t stn_a, uint16_t stn_b)
{
    const rail_uk_station_t *sa = rail_uk_station_get(stn_a);
    const rail_uk_station_t *sb = rail_uk_station_get(stn_b);
    int64_t  dlat, dlon;
    uint64_t dy_km, dx_km, hi, lo;
    if (!sa || !sb || stn_a == stn_b) return 0u;

    dlat  = (int64_t)sa->lat_e5 - (int64_t)sb->lat_e5;
    dlon  = (int64_t)sa->lon_e5 - (int64_t)sb->lon_e5;
    if (dlat < 0) dlat = -dlat;
    if (dlon < 0) dlon = -dlon;

    dy_km = ((uint64_t)dlat * 111u) / 100000u;
    dx_km = ((uint64_t)dlon * 68u)  / 100000u;
    hi    = (dy_km >= dx_km) ? dy_km : dx_km;
    lo    = (dy_km <  dx_km) ? dy_km : dx_km;
    return (uint32_t)(hi + (lo * 414u) / 1000u);
}

RAIL_DEF rail_cl_cap_band_t rail_cl_station_band(uint16_t station_id)
{
    const rail_uk_station_t *s = rail_uk_station_get(station_id);
    if (!s) return RAIL_CL_CAP_OVAL_C;
    if (station_id == RAIL_STN_GTW) return RAIL_CL_CAP_OVAL_B;
    switch (s->contactless_zone) {
        case 1u:
        case 2u:  return RAIL_CL_CAP_Z1_2;
        case 3u:  return RAIL_CL_CAP_Z1_3;
        case 4u:  return RAIL_CL_CAP_Z1_4;
        case 5u:  return RAIL_CL_CAP_Z1_5;
        case 6u:  return RAIL_CL_CAP_Z1_6;
        case 7u:  return RAIL_CL_CAP_Z1_7;
        case 8u:  return RAIL_CL_CAP_Z1_8;
        case 9u:  return RAIL_CL_CAP_Z1_9;
        case 10u: return RAIL_CL_CAP_OVAL_A;
        default:  return RAIL_CL_CAP_OVAL_C;
    }
}

static uint8_t rail_cl__effective_zone(uint16_t station_id)
{
    const rail_uk_station_t *s = rail_uk_station_get(station_id);
    if (!s) return 12u;
    if (station_id == RAIL_STN_GTW) return 11u;
    if (s->contactless_zone >= 1u && s->contactless_zone <= 10u) return s->contactless_zone;
    return 12u;
}

static void rail_cl__resolve_corridor_toc(uint16_t stn_a, uint16_t stn_b,
                                          uint16_t *out_corridor_id,
                                          rail_uk_toc_id_t *out_toc)
{
    size_t                    ccount = 0u;
    const rail_uk_corridor_t *corrs  = rail_uk_corridors(&ccount);
    const rail_uk_station_t  *sa     = rail_uk_station_get(stn_a);

    for (size_t i = 0u; i < ccount; ++i) {
        bool has_a = false, has_b = false;
        for (uint8_t s = 0u; s < corrs[i].stop_count; ++s) {
            if (corrs[i].stops[s].station_id == stn_a) has_a = true;
            if (corrs[i].stops[s].station_id == stn_b) has_b = true;
        }
        if (has_a && has_b) {
            *out_corridor_id = corrs[i].id;
            *out_toc         = corrs[i].toc_id;
            return;
        }
    }
    for (size_t i = 0u; i < ccount; ++i) {
        for (uint8_t s = 0u; s < corrs[i].stop_count; ++s) {
            if (corrs[i].stops[s].station_id == stn_a) {
                *out_corridor_id = corrs[i].id;
                *out_toc         = corrs[i].toc_id;
                return;
            }
        }
    }
    *out_corridor_id = 0u;
    *out_toc         = (sa && sa->sfo_toc < RAIL_UK_TOC_COUNT) ? sa->sfo_toc : RAIL_TOC_ELIZABETH;
}

RAIL_DEF rail_money_t rail_cl_calc_leg_fare_p(uint16_t entry_station_id,
                                              uint16_t exit_station_id,
                                              bool is_peak,
                                              bool avoided_zone1)
{
    uint8_t      za = rail_cl__effective_zone(entry_station_id);
    uint8_t      zb = rail_cl__effective_zone(exit_station_id);
    uint8_t      lo = (za < zb) ? za : zb;
    uint8_t      hi = (za > zb) ? za : zb;
    rail_money_t fare = 0;

    if (entry_station_id == exit_station_id) return is_peak ? 290 : 250;

    if (entry_station_id == RAIL_STN_HXX || entry_station_id == RAIL_STN_HWV ||
        exit_station_id  == RAIL_STN_HXX || exit_station_id  == RAIL_STN_HWV) {
        fare = is_peak ? 1390 : 1280;
        if (avoided_zone1 && lo >= 2u) fare = is_peak ? 820 : 680;
        return fare;
    }
    if (entry_station_id == RAIL_STN_GTW || exit_station_id == RAIL_STN_GTW) {
        fare = is_peak ? 1950 : 1190;
        if (avoided_zone1 && lo >= 2u) fare = is_peak ? 1420 : 940;
        return fare;
    }
    if (hi == 10u) {
        fare = is_peak ? 1480 : 980;
        if (avoided_zone1 && lo >= 2u) fare = is_peak ? 1050 : 720;
        return fare;
    }
    if (hi >= 11u) {
        uint32_t     km   = rail_cl__approx_dist_km(entry_station_id, exit_station_id);
        rail_money_t base = (rail_money_t)km * (is_peak ? 24 : 16);
        if (base < 380)  base = 380;
        if (base > 2450) base = 2450;
        return avoided_zone1 ? (base * 75) / 100 : base;
    }

    static const rail_money_t z1_peak[10]    = { 0, 290, 340, 410, 490, 570, 640, 740, 860, 950 };
    static const rail_money_t z1_offpeak[10] = { 0, 270, 290, 330, 360, 410, 450, 520, 570, 610 };
    static const rail_money_t non_z1_pk[10]  = { 0, 240, 240, 270, 310, 350, 390, 450, 510, 560 };
    static const rail_money_t non_z1_op[10]  = { 0, 210, 210, 220, 250, 280, 310, 360, 400, 440 };

    if (avoided_zone1 || lo >= 2u) {
        fare = is_peak ? non_z1_pk[hi] : non_z1_op[hi];
    } else {
        fare = is_peak ? z1_peak[hi] : z1_offpeak[hi];
    }
    return fare;
}

/* ========================================================================= */
/* C. PRIVACY-PRESERVING PAR HMAC & FULL-FIELD DEVICE SIGNATURES             */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_cl_hash_par(
    const uint8_t par_key[32],
    const char *par_29,
    size_t par_len,
    uint8_t out_hash[RAIL_CL_HASH_LEN])
{
    if (!par_key || !par_29 || !out_hash || par_len != RAIL_CL_PAR_LEN) {
        return RAIL_ERR_INVALID;
    }
    for (size_t i = 0u; i < RAIL_CL_PAR_LEN; ++i) {
        unsigned char c = (unsigned char)par_29[i];
        bool is_alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z');
        if (!is_alnum) return RAIL_ERR_INVALID;
    }
    return rail_comp_par_hmac(par_key, par_29, par_len, out_hash);
}

/* Binds ALL security-critical tap fields incl. media, emv_cid, dpan_hash & is_prm_wide_aisle */
static size_t rail_cl__pack_tap_sig_input(const rail_cl_tap_req_t *tap, uint8_t *buf, size_t cap)
{
    static const uint8_t domain[16] = "RAIL_TAP_SIG_V2"; /* includes NUL at [15] */
    size_t gate_len = strlen(tap->gate_id);
    size_t need;
    size_t pos = 0u;

    if (gate_len >= RAIL_CL_GATE_ID_MAX) gate_len = RAIL_CL_GATE_ID_MAX - 1u;
    need = 16u + 3u + 1u + gate_len + 1u + 8u + 8u + 8u + 32u + 5u + 2u +
           (tap->has_dpan_hash ? 32u : 0u);
    if (cap < need) return 0u;

    memcpy(buf + pos, domain, 16u);                           pos += 16u;
    memcpy(buf + pos, tap->station_crs, 3u);                  pos += 3u;
    buf[pos++] = (uint8_t)gate_len;
    if (gate_len > 0u) { memcpy(buf + pos, tap->gate_id, gate_len); pos += gate_len; }
    buf[pos++] = (uint8_t)tap->direction;
    rail_put_be64(buf + pos, tap->reader_utc_ms);             pos += 8u;
    rail_put_be64(buf + pos, tap->offline_seq);               pos += 8u;
    rail_put_be64(buf + pos, tap->tap_id);                    pos += 8u;
    memcpy(buf + pos, tap->par_hash, 32u);                    pos += 32u;
    buf[pos++] = (uint8_t)tap->oda_status;
    buf[pos++] = tap->emv_cid;
    buf[pos++] = (uint8_t)tap->media;
    buf[pos++] = (uint8_t)(tap->is_prm_wide_aisle ? 1u : 0u);
    buf[pos++] = (uint8_t)(tap->has_dpan_hash ? 1u : 0u);
    if (tap->has_dpan_hash) {
        memcpy(buf + pos, tap->dpan_hash, 32u);               pos += 32u;
    }
    rail_put_be16(buf + pos, tap->emv_atc);                   pos += 2u;
    return pos;
}

RAIL_DEF rail_err_t rail_cl_sign_tap(
    const uint8_t gate_key[32],
    const rail_cl_tap_req_t *tap,
    uint8_t out_sig[RAIL_CL_SIG_LEN])
{
    uint8_t    msg[192];
    size_t     msg_len;
    rail_err_t err;

    if (!gate_key || !tap || !out_sig) return RAIL_ERR_INVALID;
    msg_len = rail_cl__pack_tap_sig_input(tap, msg, sizeof(msg));
    if (msg_len == 0u) return RAIL_ERR_INVALID;
    err = rail_hmac_sha256(gate_key, 32u, msg, msg_len, out_sig);
    rail_secure_zero(msg, sizeof(msg));
    return err;
}

RAIL_DEF bool rail_cl_verify_tap_sig(
    const uint8_t gate_key[32],
    const rail_cl_tap_req_t *tap)
{
    uint8_t expected[RAIL_CL_SIG_LEN];
    bool    ok;
    if (!gate_key || !tap) return false;
    if (rail_cl_sign_tap(gate_key, tap, expected) != RAIL_OK) return false;
    ok = rail_ct_equal(expected, tap->device_sig, RAIL_CL_SIG_LEN);
    rail_secure_zero(expected, sizeof(expected));
    return ok;
}

/* ========================================================================= */
/* D. 64-BYTE CACHE-LINE BLOCKED BLOOM FILTER (AUTO-VECTORIZING, 0 INTRIN)   */
/* ========================================================================= */

RAIL_DEF void rail_cl_bloom_clear(rail_cl_bloom_t *bf)
{
    if (!bf) return;
    memset(bf, 0, sizeof(*bf));
}

RAIL_HOT static inline void rail_cl__bloom_mask8(const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                                 uint32_t *out_blk_idx,
                                                 uint64_t out_mask[8])
{
    uint64_t h0 = rail_get_be64(&par_hash[0]);
    uint64_t h1 = rail_get_be64(&par_hash[8]);
    *out_blk_idx = (uint32_t)(h0 & (RAIL_CL_BLOOM_BLOCKS - 1u));
    out_mask[0] = UINT64_C(1) << ((h0 >> 16u) & 63u);
    out_mask[1] = UINT64_C(1) << ((h0 >> 22u) & 63u);
    out_mask[2] = UINT64_C(1) << ((h0 >> 28u) & 63u);
    out_mask[3] = UINT64_C(1) << ((h0 >> 34u) & 63u);
    out_mask[4] = UINT64_C(1) << ((h1 >>  0u) & 63u);
    out_mask[5] = UINT64_C(1) << ((h1 >>  6u) & 63u);
    out_mask[6] = UINT64_C(1) << ((h1 >> 12u) & 63u);
    out_mask[7] = UINT64_C(1) << ((h1 >> 18u) & 63u);
}

RAIL_DEF RAIL_HOT void rail_cl_bloom_insert(rail_cl_bloom_t *bf,
                                            const uint8_t par_hash[RAIL_CL_HASH_LEN])
{
    uint32_t blk_idx;
    RAIL_CACHELINE_ALIGN uint64_t mask[8];
    uint64_t * RAIL_RESTRICT w;

    if (!bf || !par_hash) return;
    rail_cl__bloom_mask8(par_hash, &blk_idx, mask);
    w = (uint64_t *)RAIL_ASSUME_ALIGNED(bf->blocks[blk_idx].words, 64);
    for (size_t i = 0u; i < 8u; ++i) {
        w[i] |= mask[i];
    }
    bf->item_count++;
}

RAIL_DEF RAIL_HOT bool rail_cl_bloom_may_contain(const rail_cl_bloom_t *bf,
                                                 const uint8_t par_hash[RAIL_CL_HASH_LEN])
{
    uint32_t blk_idx;
    RAIL_CACHELINE_ALIGN uint64_t mask[8];
    const uint64_t * RAIL_RESTRICT w;
    uint64_t miss = 0u;

    if (!bf || !par_hash) return false;
    rail_cl__bloom_mask8(par_hash, &blk_idx, mask);
    w = (const uint64_t *)RAIL_ASSUME_ALIGNED(bf->blocks[blk_idx].words, 64);
    for (size_t i = 0u; i < 8u; ++i) {
        miss |= (w[i] & mask[i]) ^ mask[i];
    }
    return miss == 0u;
}

RAIL_DEF RAIL_HOT void rail_cl_bloom_or_merge(rail_cl_bloom_t * RAIL_RESTRICT dst,
                                              const rail_cl_bloom_t * RAIL_RESTRICT src)
{
    if (!dst || !src) return;
    /* Each words[] is a distinct eight-element array under C11. */
    for (size_t b = 0u; b < RAIL_CL_BLOOM_BLOCKS; ++b) {
        for (size_t w = 0u; w < 8u; ++w) dst->blocks[b].words[w] |= src->blocks[b].words[w];
    }
}

RAIL_DEF RAIL_HOT void rail_cl_bloom_xor_patch(rail_cl_bloom_t * RAIL_RESTRICT dst,
                                               const rail_cl_bloom_t * RAIL_RESTRICT patch)
{
    if (!dst || !patch) return;
    for (size_t b = 0u; b < RAIL_CL_BLOOM_BLOCKS; ++b) {
        for (size_t w = 0u; w < 8u; ++w) dst->blocks[b].words[w] ^= patch->blocks[b].words[w];
    }
}

RAIL_DEF RAIL_HOT size_t rail_cl_bloom_probe_batch(const rail_cl_bloom_t * RAIL_RESTRICT bf,
                                                   const uint8_t (* RAIL_RESTRICT hashes)[RAIL_CL_HASH_LEN],
                                                   size_t count,
                                                   uint8_t * RAIL_RESTRICT out_hits)
{
    size_t hits = 0u;
    if (!bf || !hashes || !out_hits || count == 0u) return 0u;
    for (size_t i = 0u; i < count; ++i) {
        if (i + 4u < count) {
            uint64_t ph = rail_get_be64(&hashes[i + 4u][0]);
            RAIL_PREFETCH_R(&bf->blocks[ph & (RAIL_CL_BLOOM_BLOCKS - 1u)]);
        }
        {
            uint8_t h = (uint8_t)(rail_cl_bloom_may_contain(bf, hashes[i]) ? 1u : 0u);
            out_hits[i] = h;
            hits += (size_t)h;
        }
    }
    return hits;
}

/* ========================================================================= */
/* E. ROBIN HOOD EXACT HOTLIST + GRACE-PERIOD RCU + SIGNED DELTA WIRE/JSON   */
/* ========================================================================= */

static inline bool rail_cl__prefix_is_empty(const uint8_t p[RAIL_CL_PREFIX_LEN])
{
    return (rail_get_be64(&p[0]) | rail_get_be64(&p[8])) == 0u;
}

static inline bool rail_cl__hash_is_all_zero(const uint8_t h[RAIL_CL_HASH_LEN])
{
    return (rail_get_be64(&h[0])  | rail_get_be64(&h[8]) |
            rail_get_be64(&h[16]) | rail_get_be64(&h[24])) == 0u;
}

static inline uint32_t rail_cl__hl_home(const uint8_t p[RAIL_CL_PREFIX_LEN])
{
    return (uint32_t)(rail_get_be64(&p[0]) & (RAIL_CL_HOTLIST_SLOTS - 1u));
}

static inline uint32_t rail_cl__hl_probe_dist(uint32_t slot, uint32_t home)
{
    return (slot - home) & (RAIL_CL_HOTLIST_SLOTS - 1u);
}

static inline const rail_cl_hotlist_buf_t *rail_cl__hl_acquire(const rail_cl_hotlist_t *hl)
{
    return (const rail_cl_hotlist_buf_t *)atomic_load_explicit(&hl->active_buf_ptr,
                                                               memory_order_seq_cst);
}

static inline void rail_cl__hl_publish(rail_cl_hotlist_t *hl, const rail_cl_hotlist_buf_t *buf)
{
    uint64_t seq;
    atomic_store_explicit(&hl->active_buf_ptr, (uintptr_t)buf, memory_order_seq_cst);
    /* Single-writer seqlock updates (published_version, published_count) atomically.
     * Explicit release fence AFTER odd seq store prevents ARMv8 STLR->STR reordering! */
    seq = atomic_load_explicit(&hl->meta_seq, memory_order_relaxed);
    atomic_store_explicit(&hl->meta_seq, seq + 1u, memory_order_release);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&hl->published_version, buf->version, memory_order_relaxed);
    atomic_store_explicit(&hl->published_count, buf->count, memory_order_relaxed);
    atomic_store_explicit(&hl->meta_seq, seq + 2u, memory_order_release);
}

RAIL_DEF void rail_cl_hotlist_read_meta(const rail_cl_hotlist_t *hl,
                                        uint64_t *out_ver,
                                        uint32_t *out_count)
{
    if (!hl) {
        if (out_ver)   *out_ver   = 0u;
        if (out_count) *out_count = 0u;
        return;
    }
    for (;;) {
        uint64_t s1 = atomic_load_explicit(&hl->meta_seq, memory_order_acquire);
        uint64_t v;
        uint32_t c;
        uint64_t s2;
        if ((s1 & 1u) != 0u) {
            RAIL_CL__CPU_RELAX();
            continue;
        }
        v = atomic_load_explicit(&hl->published_version, memory_order_relaxed);
        c = atomic_load_explicit(&hl->published_count, memory_order_relaxed);
        atomic_thread_fence(memory_order_acquire);
        s2 = atomic_load_explicit(&hl->meta_seq, memory_order_acquire);
        if (s1 == s2) {
            if (out_ver)   *out_ver   = v;
            if (out_count) *out_count = c;
            return;
        }
        RAIL_CL__CPU_RELAX();
    }
}

RAIL_DEF uint64_t rail_cl_hotlist_version(const rail_cl_hotlist_t *hl)
{
    uint64_t v = 0u;
    rail_cl_hotlist_read_meta(hl, &v, NULL);
    return v;
}

/* Wait until zero preempted readers hold pins on inactive buffer @target_idx (RCU grace period) */
static void rail_cl__hl_wait_quiescent(const rail_cl_hotlist_t *hl, uint32_t target_idx)
{
    for (size_t s = 0u; s < RAIL_CL_READER_STRIPES; ++s) {
        while (atomic_load_explicit(&hl->stripes[s].active_readers[target_idx],
                                    memory_order_seq_cst) != 0u) {
            RAIL_CL__CPU_RELAX();
        }
    }
}

static void rail_cl__hl_rebuild_bloom(rail_cl_hotlist_buf_t *buf)
{
    uint8_t tmp_hash[RAIL_CL_HASH_LEN];
    rail_cl_bloom_clear(&buf->bloom);
    memset(tmp_hash, 0, sizeof(tmp_hash));
    for (size_t i = 0u; i < RAIL_CL_HOTLIST_SLOTS; ++i) {
        if (!rail_cl__prefix_is_empty(buf->slots[i].par_prefix)) {
            memcpy(tmp_hash, buf->slots[i].par_prefix, RAIL_CL_PREFIX_LEN);
            rail_cl_bloom_insert(&buf->bloom, tmp_hash);
        }
    }
}

static rail_err_t rail_cl__hl_buf_upsert(rail_cl_hotlist_buf_t *buf,
                                         const uint8_t prefix[RAIL_CL_PREFIX_LEN],
                                         rail_cl_hl_reason_t reason,
                                         rail_money_t debt_pence,
                                         uint8_t flags,
                                         uint16_t key_epoch,
                                         uint32_t version)
{
    rail_cl_hotlist_entry_t cur;
    uint32_t                pos, dist = 0u;
    uint8_t                 tmp_hash[RAIL_CL_HASH_LEN];

    if (rail_cl__prefix_is_empty(prefix) || debt_pence < 0) return RAIL_ERR_INVALID;

    memset(&cur, 0, sizeof(cur));
    memcpy(cur.par_prefix, prefix, RAIL_CL_PREFIX_LEN);
    cur.debt_pence = debt_pence;
    cur.version    = version;
    cur.key_epoch  = key_epoch;
    cur.reason     = (uint8_t)reason;
    cur.flags      = flags;

    pos = rail_cl__hl_home(prefix);
    for (uint32_t step = 0u; step < RAIL_CL_HOTLIST_SLOTS; ++step) {
        rail_cl_hotlist_entry_t *slot = &buf->slots[pos];
        if (rail_cl__prefix_is_empty(slot->par_prefix)) {
            if (buf->count >= RAIL_CL__MAX_HL_LOAD) return RAIL_ERR_NOMEM;
            *slot = cur;
            buf->count++;
            memset(tmp_hash, 0, sizeof(tmp_hash));
            memcpy(tmp_hash, prefix, RAIL_CL_PREFIX_LEN);
            rail_cl_bloom_insert(&buf->bloom, tmp_hash);
            return RAIL_OK;
        }
        if (memcmp(slot->par_prefix, cur.par_prefix, RAIL_CL_PREFIX_LEN) == 0) {
            slot->debt_pence = cur.debt_pence;
            slot->version    = cur.version;
            slot->key_epoch  = cur.key_epoch;
            slot->reason     = cur.reason;
            slot->flags      = cur.flags;
            return RAIL_OK;
        }
        {
            uint32_t slot_dist = rail_cl__hl_probe_dist(pos, rail_cl__hl_home(slot->par_prefix));
            if (slot_dist < dist) {
                rail_cl_hotlist_entry_t tmp = *slot;
                *slot = cur;
                cur   = tmp;
                dist  = slot_dist;
            }
        }
        pos = (pos + 1u) & (RAIL_CL_HOTLIST_SLOTS - 1u);
        dist++;
    }
    return RAIL_ERR_NOMEM;
}

/* Decoupled backward-shift Robin Hood delete (caller rebuilds Bloom once post-batch!) */
static bool rail_cl__hl_buf_remove_norebuild(rail_cl_hotlist_buf_t *buf,
                                             const uint8_t prefix[RAIL_CL_PREFIX_LEN])
{
    uint32_t pos = rail_cl__hl_home(prefix);
    uint32_t dist = 0u;

    for (uint32_t step = 0u; step < RAIL_CL_HOTLIST_SLOTS; ++step) {
        rail_cl_hotlist_entry_t *slot = &buf->slots[pos];
        if (rail_cl__prefix_is_empty(slot->par_prefix)) return false;
        {
            uint32_t slot_dist = rail_cl__hl_probe_dist(pos, rail_cl__hl_home(slot->par_prefix));
            if (slot_dist < dist) return false;
        }
        if (memcmp(slot->par_prefix, prefix, RAIL_CL_PREFIX_LEN) == 0) {
            uint32_t cur = pos;
            for (;;) {
                uint32_t next = (cur + 1u) & (RAIL_CL_HOTLIST_SLOTS - 1u);
                rail_cl_hotlist_entry_t *ns = &buf->slots[next];
                if (rail_cl__prefix_is_empty(ns->par_prefix) ||
                    rail_cl__hl_probe_dist(next, rail_cl__hl_home(ns->par_prefix)) == 0u) {
                    memset(&buf->slots[cur], 0, sizeof(buf->slots[cur]));
                    break;
                }
                buf->slots[cur] = *ns;
                cur = next;
            }
            if (buf->count > 0u) buf->count--;
            return true;
        }
        pos = (pos + 1u) & (RAIL_CL_HOTLIST_SLOTS - 1u);
        dist++;
    }
    return false;
}

static bool rail_cl__hl_buf_find(const rail_cl_hotlist_buf_t *buf,
                                 const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                 rail_cl_hotlist_entry_t *out_entry)
{
    uint32_t pos = rail_cl__hl_home(par_hash);
    uint32_t dist = 0u;

    for (uint32_t step = 0u; step < RAIL_CL_HOTLIST_SLOTS; ++step) {
        const rail_cl_hotlist_entry_t *slot = &buf->slots[pos];
        if (rail_cl__prefix_is_empty(slot->par_prefix)) return false;
        {
            uint32_t slot_dist = rail_cl__hl_probe_dist(pos, rail_cl__hl_home(slot->par_prefix));
            if (slot_dist < dist) return false;
        }
        if (memcmp(slot->par_prefix, par_hash, RAIL_CL_PREFIX_LEN) == 0) {
            if (out_entry) *out_entry = *slot;
            return true;
        }
        pos = (pos + 1u) & (RAIL_CL_HOTLIST_SLOTS - 1u);
        dist++;
    }
    return false;
}

/* Always indexes strictly by (new_ver - 1) % CAP so ring base never desyncs */
static void rail_cl__hl_record_delta_locked(rail_cl_hotlist_t *hl,
                                            uint64_t new_ver,
                                            const rail_cl_hotlist_delta_t *d)
{
    uint32_t idx = (uint32_t)((new_ver - 1u) % RAIL_CL_DELTA_RING_CAP);
    hl->delta_ring[idx] = *d;
    if (new_ver > (uint64_t)RAIL_CL_DELTA_RING_CAP) {
        uint64_t min_base = new_ver - (uint64_t)RAIL_CL_DELTA_RING_CAP;
        if (hl->delta_ring_base_version < min_base) {
            hl->delta_ring_base_version = min_base;
        }
    }
}

RAIL_DEF rail_err_t rail_cl_hotlist_init(rail_cl_hotlist_t *hl, uint64_t now_utc_ms)
{
    rail_err_t err;
    if (!hl) return RAIL_ERR_INVALID;
    memset(hl, 0, sizeof(*hl));
    err = rail_mutex_init(&hl->write_mu);
    if (err != RAIL_OK) return err;
    hl->buffers[0].buf_idx            = 0u;
    hl->buffers[1].buf_idx            = 1u;
    hl->buffers[0].valid_until_utc_ms = rail_cl__sat_add_u64(now_utc_ms, RAIL_CL_OFFLINE_VALID_MS);
    hl->buffers[1].valid_until_utc_ms = rail_cl__sat_add_u64(now_utc_ms, RAIL_CL_OFFLINE_VALID_MS);
    hl->writer_idx                    = 0u;
    rail_cl__hl_publish(hl, &hl->buffers[0]);
    return RAIL_OK;
}

RAIL_DEF void rail_cl_hotlist_destroy(rail_cl_hotlist_t *hl)
{
    if (!hl) return;
    rail_mutex_destroy(&hl->write_mu);
    memset(hl, 0, sizeof(*hl));
}

RAIL_DEF RAIL_HOT bool rail_cl_hotlist_lookup(rail_cl_hotlist_t *hl,
                                              const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                              rail_cl_hotlist_entry_t *out_entry)
{
    uint64_t                     t0 = rail_cycles_start();
    uint32_t                     s  = rail_cl__thread_stripe();
    rail_cl_reader_stripe_t     *st;
    const rail_cl_hotlist_buf_t *buf;
    uint32_t                     bidx;
    bool                         found = false;

    if (!hl || !par_hash) return false;
    st = &hl->stripes[s];

    /* Never dereference a buffer until pinned and rechecked. The SC ordering
     * ensures either the writer sees our pin or we observe its publication. */
    for (;;) {
        buf  = rail_cl__hl_acquire(hl);
        bidx = (buf == &hl->buffers[1]) ? 1u : 0u;
        atomic_fetch_add_explicit(&st->active_readers[bidx], 1u, memory_order_seq_cst);
        if (RAIL_LIKELY(rail_cl__hl_acquire(hl) == buf)) break;
        atomic_fetch_sub_explicit(&st->active_readers[bidx], 1u, memory_order_release);
    }

    atomic_fetch_add_explicit(&st->bloom_probes, 1u, memory_order_relaxed);
    if (RAIL_UNLIKELY(rail_cl_bloom_may_contain(&buf->bloom, par_hash))) {
        atomic_fetch_add_explicit(&st->bloom_hits, 1u, memory_order_relaxed);
        found = rail_cl__hl_buf_find(buf, par_hash, out_entry);
        if (!found) {
            atomic_fetch_add_explicit(&st->bloom_false_positives, 1u, memory_order_relaxed);
        }
    }

    atomic_fetch_sub_explicit(&st->active_readers[bidx], 1u, memory_order_release);
    rail_metric_record(RAIL_METRIC_TAP_HOTLIST_CHECK, t0);
    return found;
}

RAIL_DEF rail_err_t rail_cl_hotlist_apply_batch(
    rail_cl_hotlist_t *hl,
    const rail_cl_hotlist_delta_t *deltas,
    size_t delta_count,
    uint64_t now_utc_ms,
    uint64_t *out_version)
{
    uint32_t   cur_i, nxt_i;
    uint64_t   ver;
    bool       any_removed = false;
    bool       any_changed = false;
    rail_err_t err         = RAIL_OK;

    if (!hl || (delta_count > 0u && !deltas)) return RAIL_ERR_INVALID;
    if (delta_count == 0u) {
        if (out_version) *out_version = rail_cl_hotlist_version(hl);
        return RAIL_OK;
    }

    /* Pre-validate entire batch before mutating inactive buffer */
    for (size_t i = 0u; i < delta_count; ++i) {
        if (deltas[i].op != (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE &&
            deltas[i].op != (uint8_t)RAIL_CL_HL_OP_REMOVE) {
            return RAIL_ERR_INVALID;
        }
        if (deltas[i].reason > (uint8_t)RAIL_CL_HL_EXPIRED_RETRY ||
            deltas[i].debt_pence < 0 ||
            rail_cl__prefix_is_empty(deltas[i].par_prefix)) {
            return RAIL_ERR_INVALID;
        }
    }

    rail_mutex_lock(&hl->write_mu);
    cur_i = hl->writer_idx;
    nxt_i = cur_i ^ 1u;

    /* RCU grace period: wait until zero readers hold pins on inactive buffer nxt_i */
    rail_cl__hl_wait_quiescent(hl, nxt_i);

    memcpy(&hl->buffers[nxt_i], &hl->buffers[cur_i], sizeof(rail_cl_hotlist_buf_t));
    hl->buffers[nxt_i].buf_idx = nxt_i;
    ver = hl->buffers[cur_i].version;
    if (delta_count > UINT64_MAX - ver) {
        rail_mutex_unlock(&hl->write_mu);
        return RAIL_ERR_OVERFLOW;
    }

    for (size_t i = 0u; i < delta_count; ++i) {
        if (deltas[i].op == (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE) {
            ver++;
            err = rail_cl__hl_buf_upsert(&hl->buffers[nxt_i], deltas[i].par_prefix,
                                         (rail_cl_hl_reason_t)deltas[i].reason,
                                         deltas[i].debt_pence, deltas[i].flags,
                                         deltas[i].key_epoch, (uint32_t)ver);
            if (err != RAIL_OK) {
                /* Earlier records in this aborted batch may have displaced
                 * published ring entries. Force the next reader to resync. */
                hl->delta_ring_base_version = hl->buffers[cur_i].version;
                rail_mutex_unlock(&hl->write_mu);
                return err;
            }
            rail_cl__hl_record_delta_locked(hl, ver, &deltas[i]);
            any_changed = true;
        } else {
            if (rail_cl__hl_buf_remove_norebuild(&hl->buffers[nxt_i], deltas[i].par_prefix)) {
                ver++;
                rail_cl__hl_record_delta_locked(hl, ver, &deltas[i]);
                any_removed = true;
                any_changed = true;
            }
        }
    }

    if (any_changed) {
        if (any_removed) rail_cl__hl_rebuild_bloom(&hl->buffers[nxt_i]);
        hl->buffers[nxt_i].version            = ver;
        hl->buffers[nxt_i].valid_until_utc_ms = rail_cl__sat_add_u64(now_utc_ms, RAIL_CL_OFFLINE_VALID_MS);
        hl->writer_idx                        = nxt_i;
        rail_cl__hl_publish(hl, &hl->buffers[nxt_i]);
    }
    if (out_version) *out_version = hl->buffers[hl->writer_idx].version;
    rail_mutex_unlock(&hl->write_mu);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_cl_hotlist_upsert(
    rail_cl_hotlist_t *hl,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    rail_cl_hl_reason_t reason,
    rail_money_t debt_pence,
    uint8_t flags,
    uint16_t key_epoch,
    uint64_t now_utc_ms,
    uint64_t *out_version)
{
    rail_cl_hotlist_delta_t d;
    if (!hl || !par_hash) return RAIL_ERR_INVALID;
    memset(&d, 0, sizeof(d));
    d.op         = (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE;
    d.reason     = (uint8_t)reason;
    d.flags      = flags;
    d.key_epoch  = key_epoch;
    d.debt_pence = debt_pence;
    memcpy(d.par_prefix, par_hash, RAIL_CL_PREFIX_LEN);
    return rail_cl_hotlist_apply_batch(hl, &d, 1u, now_utc_ms, out_version);
}

RAIL_DEF rail_err_t rail_cl_hotlist_remove(
    rail_cl_hotlist_t *hl,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    uint64_t now_utc_ms,
    uint64_t *out_version)
{
    rail_cl_hotlist_delta_t d;
    if (!hl || !par_hash) return RAIL_ERR_INVALID;
    memset(&d, 0, sizeof(d));
    d.op = (uint8_t)RAIL_CL_HL_OP_REMOVE;
    memcpy(d.par_prefix, par_hash, RAIL_CL_PREFIX_LEN);
    return rail_cl_hotlist_apply_batch(hl, &d, 1u, now_utc_ms, out_version);
}

static void rail_cl__encode_delta_wire(uint8_t out[RAIL_CL_HOTLIST_DELTA_WIRE_SZ],
                                       const rail_cl_hotlist_delta_t *d)
{
    out[0] = d->op;
    out[1] = d->reason;
    out[2] = d->flags;
    out[3] = d->reserved;
    rail_put_be16(out + 4u, d->key_epoch);
    rail_put_be16(out + 6u, 0u);
    memcpy(out + 8u, d->par_prefix, RAIL_CL_PREFIX_LEN);
    rail_put_be64(out + 24u, (uint64_t)d->debt_pence);
}

static void rail_cl__decode_delta_wire(const uint8_t in[RAIL_CL_HOTLIST_DELTA_WIRE_SZ],
                                       rail_cl_hotlist_delta_t *d)
{
    memset(d, 0, sizeof(*d));
    d->op         = in[0];
    d->reason     = in[1];
    d->flags      = in[2];
    d->reserved   = in[3];
    d->key_epoch  = rail_get_be16(in + 4u);
    memcpy(d->par_prefix, in + 8u, RAIL_CL_PREFIX_LEN);
    d->debt_pence = (rail_money_t)rail_get_be64(in + 24u);
}

static void rail_cl__encode_wire_hdr(uint8_t out[RAIL_CL_HOTLIST_WIRE_HDR_SZ],
                                     const rail_cl_hotlist_wire_hdr_t *h)
{
    rail_put_be32(out + 0u,  h->magic);
    rail_put_be16(out + 4u,  h->format_version);
    rail_put_be16(out + 6u,  h->flags);
    rail_put_be64(out + 8u,  h->base_version);
    rail_put_be64(out + 16u, h->head_version);
    rail_put_be64(out + 24u, h->issued_utc_ms);
    rail_put_be64(out + 32u, h->valid_until_utc_ms);
    rail_put_be32(out + 40u, h->delta_count);
    rail_put_be32(out + 44u, h->bloom_num_blocks);
    rail_put_be32(out + 48u, h->key_id);
    rail_put_be32(out + 52u, h->reserved);
    memcpy(out + 56u, h->payload_sha256, 32u);
    memcpy(out + 88u, h->signature, 32u);
}

static void rail_cl__decode_wire_hdr(const uint8_t in[RAIL_CL_HOTLIST_WIRE_HDR_SZ],
                                     rail_cl_hotlist_wire_hdr_t *h)
{
    h->magic              = rail_get_be32(in + 0u);
    h->format_version     = rail_get_be16(in + 4u);
    h->flags              = rail_get_be16(in + 6u);
    h->base_version       = rail_get_be64(in + 8u);
    h->head_version       = rail_get_be64(in + 16u);
    h->issued_utc_ms      = rail_get_be64(in + 24u);
    h->valid_until_utc_ms = rail_get_be64(in + 32u);
    h->delta_count        = rail_get_be32(in + 40u);
    h->bloom_num_blocks   = rail_get_be32(in + 44u);
    h->key_id             = rail_get_be32(in + 48u);
    h->reserved           = rail_get_be32(in + 52u);
    memcpy(h->payload_sha256, in + 56u, 32u);
    memcpy(h->signature,      in + 88u, 32u);
}

RAIL_DEF rail_err_t rail_cl_hotlist_export_delta(
    rail_cl_hotlist_t *hl,
    uint64_t since_version,
    bool include_bloom,
    const uint8_t signing_key[32],
    uint32_t key_id,
    uint64_t now_utc_ms,
    uint8_t *out_wire,
    size_t out_cap,
    size_t *out_len)
{
    const rail_cl_hotlist_buf_t *buf;
    rail_cl_hotlist_wire_hdr_t   hdr;
    bool                         full_snap;
    uint32_t                     delta_cnt = 0u;
    size_t                       bloom_bytes, deltas_bytes, total_bytes, pos;
    rail_err_t                   err = RAIL_OK;

    if (!hl || !signing_key || !out_wire || !out_len) return RAIL_ERR_INVALID;

    rail_mutex_lock(&hl->write_mu);
    buf = &hl->buffers[hl->writer_idx];
    full_snap = (since_version == 0u) ||
                (since_version < hl->delta_ring_base_version) ||
                (since_version > buf->version) ||
                ((buf->version - since_version) > (uint64_t)RAIL_CL_DELTA_RING_CAP);

    delta_cnt    = full_snap ? buf->count : (uint32_t)(buf->version - since_version);
    bloom_bytes  = include_bloom ? ((size_t)RAIL_CL_BLOOM_BLOCKS * 64u) : 0u;
    deltas_bytes = (size_t)delta_cnt * RAIL_CL_HOTLIST_DELTA_WIRE_SZ;
    if (!rail_add_size(RAIL_CL_HOTLIST_WIRE_HDR_SZ, deltas_bytes, &total_bytes) ||
        !rail_add_size(total_bytes, bloom_bytes, &total_bytes) ||
        total_bytes > out_cap) {
        err = RAIL_ERR_NOMEM;
        goto out_unlock;
    }

    pos = RAIL_CL_HOTLIST_WIRE_HDR_SZ;
    if (full_snap) {
        uint32_t emitted = 0u;
        for (size_t i = 0u; i < RAIL_CL_HOTLIST_SLOTS && emitted < delta_cnt; ++i) {
            if (!rail_cl__prefix_is_empty(buf->slots[i].par_prefix)) {
                rail_cl_hotlist_delta_t d;
                memset(&d, 0, sizeof(d));
                d.op         = (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE;
                d.reason     = buf->slots[i].reason;
                d.flags      = buf->slots[i].flags;
                d.key_epoch  = buf->slots[i].key_epoch;
                d.debt_pence = buf->slots[i].debt_pence;
                memcpy(d.par_prefix, buf->slots[i].par_prefix, RAIL_CL_PREFIX_LEN);
                rail_cl__encode_delta_wire(out_wire + pos, &d);
                pos += RAIL_CL_HOTLIST_DELTA_WIRE_SZ;
                emitted++;
            }
        }
        delta_cnt    = emitted;
        deltas_bytes = (size_t)delta_cnt * RAIL_CL_HOTLIST_DELTA_WIRE_SZ;
    } else {
        for (uint64_t v = since_version; v < buf->version; ++v) {
            uint32_t ring_idx = (uint32_t)(v % RAIL_CL_DELTA_RING_CAP);
            rail_cl__encode_delta_wire(out_wire + pos, &hl->delta_ring[ring_idx]);
            pos += RAIL_CL_HOTLIST_DELTA_WIRE_SZ;
        }
    }

    if (include_bloom) {
        for (size_t b = 0u; b < RAIL_CL_BLOOM_BLOCKS; ++b) {
            for (size_t w = 0u; w < 8u; ++w) {
                rail_put_be64(out_wire + pos, buf->bloom.blocks[b].words[w]);
                pos += 8u;
            }
        }
    }

    memset(&hdr, 0, sizeof(hdr));
    hdr.magic              = RAIL_CL_HOTLIST_WIRE_MAGIC;
    hdr.format_version     = 1u;
    hdr.flags              = (uint16_t)((full_snap ? RAIL_CL_WIRE_FLAG_FULL_SNAPSHOT : 0u) |
                                        (include_bloom ? RAIL_CL_WIRE_FLAG_HAS_BLOOM : 0u));
    hdr.base_version       = full_snap ? 0u : since_version;
    hdr.head_version       = buf->version;
    hdr.issued_utc_ms      = now_utc_ms;
    hdr.valid_until_utc_ms = rail_cl__sat_add_u64(now_utc_ms, RAIL_CL_OFFLINE_VALID_MS);
    hdr.delta_count        = delta_cnt;
    hdr.bloom_num_blocks   = include_bloom ? RAIL_CL_BLOOM_BLOCKS : 0u;
    hdr.key_id             = key_id;

    err = rail_sha256(out_wire + RAIL_CL_HOTLIST_WIRE_HDR_SZ,
                      deltas_bytes + bloom_bytes, hdr.payload_sha256);
    if (err != RAIL_OK) goto out_unlock;

    rail_cl__encode_wire_hdr(out_wire, &hdr);
    err = rail_hmac_sha256(signing_key, 32u, out_wire, RAIL_CL__WIRE_HDR_SIGN, hdr.signature);
    if (err != RAIL_OK) goto out_unlock;
    memcpy(out_wire + 88u, hdr.signature, 32u);
    *out_len = pos;

out_unlock:
    rail_mutex_unlock(&hl->write_mu);
    return err;
}

RAIL_DEF rail_err_t rail_cl_hotlist_import_wire(
    rail_cl_hotlist_t *hl,
    const uint8_t *wire_buf,
    size_t wire_len,
    const uint8_t verify_key[32],
    uint64_t now_utc_ms)
{
    rail_cl_hotlist_wire_hdr_t hdr;
    uint8_t                    expected_sig[32];
    uint8_t                    actual_sha[32];
    size_t                     deltas_bytes, bloom_bytes, expected_len, pos;
    uint32_t                   cur_i, nxt_i;
    bool                       has_bloom, any_removed = false;
    rail_err_t                 err = RAIL_OK;

    if (!hl || !wire_buf || !verify_key || wire_len < RAIL_CL_HOTLIST_WIRE_HDR_SZ) {
        return RAIL_ERR_INVALID;
    }

    rail_cl__decode_wire_hdr(wire_buf, &hdr);
    if (hdr.magic != RAIL_CL_HOTLIST_WIRE_MAGIC || hdr.format_version != 1u) {
        return RAIL_ERR_INVALID;
    }
    if (hdr.valid_until_utc_ms < now_utc_ms) return RAIL_ERR_TIMEOUT;

    has_bloom = (hdr.flags & RAIL_CL_WIRE_FLAG_HAS_BLOOM) != 0u;
    if (has_bloom) {
        if (hdr.bloom_num_blocks != RAIL_CL_BLOOM_BLOCKS) return RAIL_ERR_INVALID;
    } else if (hdr.bloom_num_blocks != 0u) {
        return RAIL_ERR_INVALID;
    }

    err = rail_hmac_sha256(verify_key, 32u, wire_buf, RAIL_CL__WIRE_HDR_SIGN, expected_sig);
    if (err != RAIL_OK) return err;
    if (!rail_ct_equal(expected_sig, hdr.signature, 32u)) {
        rail_secure_zero(expected_sig, sizeof(expected_sig));
        return RAIL_ERR_TAMPERED;
    }
    rail_secure_zero(expected_sig, sizeof(expected_sig));

    if (!rail_mul_size((size_t)hdr.delta_count, RAIL_CL_HOTLIST_DELTA_WIRE_SZ, &deltas_bytes) ||
        !rail_mul_size((size_t)hdr.bloom_num_blocks, 64u, &bloom_bytes) ||
        !rail_add_size(RAIL_CL_HOTLIST_WIRE_HDR_SZ, deltas_bytes, &expected_len) ||
        !rail_add_size(expected_len, bloom_bytes, &expected_len) ||
        expected_len != wire_len) {
        return RAIL_ERR_INVALID;
    }

    err = rail_sha256(wire_buf + RAIL_CL_HOTLIST_WIRE_HDR_SZ,
                      deltas_bytes + bloom_bytes, actual_sha);
    if (err != RAIL_OK) return err;
    if (!rail_ct_equal(actual_sha, hdr.payload_sha256, 32u)) return RAIL_ERR_TAMPERED;

    /* Pre-validate every decoded delta record strictly before mutating state */
    pos = RAIL_CL_HOTLIST_WIRE_HDR_SZ;
    for (uint32_t i = 0u; i < hdr.delta_count; ++i) {
        rail_cl_hotlist_delta_t d;
        rail_cl__decode_delta_wire(wire_buf + pos, &d);
        pos += RAIL_CL_HOTLIST_DELTA_WIRE_SZ;
        if ((d.op != (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE && d.op != (uint8_t)RAIL_CL_HL_OP_REMOVE) ||
            d.reason > (uint8_t)RAIL_CL_HL_EXPIRED_RETRY ||
            d.debt_pence < 0 ||
            rail_cl__prefix_is_empty(d.par_prefix)) {
            return RAIL_ERR_INVALID;
        }
    }

    rail_mutex_lock(&hl->write_mu);
    cur_i = hl->writer_idx;
    nxt_i = cur_i ^ 1u;
    rail_cl__hl_wait_quiescent(hl, nxt_i);

    if ((hdr.flags & RAIL_CL_WIRE_FLAG_FULL_SNAPSHOT) != 0u) {
        memset(&hl->buffers[nxt_i], 0, sizeof(rail_cl_hotlist_buf_t));
    } else {
        if (hdr.base_version != hl->buffers[cur_i].version) {
            rail_mutex_unlock(&hl->write_mu);
            return RAIL_ERR_CONFLICT;
        }
        memcpy(&hl->buffers[nxt_i], &hl->buffers[cur_i], sizeof(rail_cl_hotlist_buf_t));
    }
    hl->buffers[nxt_i].buf_idx = nxt_i;

    pos = RAIL_CL_HOTLIST_WIRE_HDR_SZ;
    for (uint32_t i = 0u; i < hdr.delta_count; ++i) {
        rail_cl_hotlist_delta_t d;
        rail_cl__decode_delta_wire(wire_buf + pos, &d);
        pos += RAIL_CL_HOTLIST_DELTA_WIRE_SZ;
        if (d.op == (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE) {
            err = rail_cl__hl_buf_upsert(&hl->buffers[nxt_i], d.par_prefix,
                                         (rail_cl_hl_reason_t)d.reason, d.debt_pence,
                                         d.flags, d.key_epoch, (uint32_t)hdr.head_version);
            if (err != RAIL_OK) {
                rail_mutex_unlock(&hl->write_mu);
                return err;
            }
        } else {
            if (rail_cl__hl_buf_remove_norebuild(&hl->buffers[nxt_i], d.par_prefix)) {
                any_removed = true;
            }
        }
    }

    /* Use verified wire Bloom directly when present; else rebuild ONCE post-loop on REMOVE */
    if (has_bloom) {
        for (size_t b = 0u; b < RAIL_CL_BLOOM_BLOCKS; ++b) {
            for (size_t w = 0u; w < 8u; ++w) {
                hl->buffers[nxt_i].bloom.blocks[b].words[w] = rail_get_be64(wire_buf + pos);
                pos += 8u;
            }
        }
        hl->buffers[nxt_i].bloom.item_count = hl->buffers[nxt_i].count;
    } else if (any_removed) {
        rail_cl__hl_rebuild_bloom(&hl->buffers[nxt_i]);
    }

    hl->buffers[nxt_i].version            = hdr.head_version;
    hl->buffers[nxt_i].valid_until_utc_ms = hdr.valid_until_utc_ms;
    hl->delta_ring_base_version           = hdr.head_version; /* Keep ring base consistent! */
    hl->writer_idx                        = nxt_i;
    rail_cl__hl_publish(hl, &hl->buffers[nxt_i]);
    atomic_fetch_add_explicit(&hl->stat_delta_syncs, 1u, memory_order_relaxed);

    rail_mutex_unlock(&hl->write_mu);
    return RAIL_OK;
}

/* Signs BOTH header metadata AND SHA-256 of the entire JSON deltas[] array! */
RAIL_DEF rail_err_t rail_cl_hotlist_delta_json(
    rail_cl_hotlist_t *hl,
    uint64_t since_version,
    const uint8_t signing_key[32],
    uint32_t key_id,
    uint64_t now_utc_ms,
    rail_buf_t *out_buf)
{
    const rail_cl_hotlist_buf_t *buf;
    bool                         full_snap;
    uint32_t                     emitted = 0u;
    size_t                       deltas_start;
    uint8_t                      deltas_sha[32];
    uint8_t                      sig_in[64];
    uint8_t                      sig[32];
    char                         sig_hex[65];
    rail_err_t                   err = RAIL_OK;

    if (!hl || !signing_key || !out_buf) return RAIL_ERR_INVALID;

    rail_mutex_lock(&hl->write_mu);
    buf = &hl->buffers[hl->writer_idx];
    full_snap = (since_version == 0u) ||
                (since_version < hl->delta_ring_base_version) ||
                (since_version > buf->version) ||
                ((buf->version - since_version) > (uint64_t)RAIL_CL_DELTA_RING_CAP);

    err = rail_buf_printf(out_buf,
        "{\"sync_mode\":\"%s\",\"base_version\":%llu,\"head_version\":%llu,"
        "\"issued_utc_ms\":%llu,\"active_hotlist_count\":%u,\"bloom_blocks\":%u,"
        "\"key_id\":%u,\"deltas\":[",
        full_snap ? "FULL_SNAPSHOT" : "DELTA",
        (unsigned long long)(full_snap ? 0u : since_version),
        (unsigned long long)buf->version,
        (unsigned long long)now_utc_ms,
        buf->count,
        (unsigned)RAIL_CL_BLOOM_BLOCKS,
        key_id);
    if (err != RAIL_OK) goto out_unlock;

    deltas_start = out_buf->len;
    if (full_snap) {
        for (size_t i = 0u; i < RAIL_CL_HOTLIST_SLOTS; ++i) {
            if (!rail_cl__prefix_is_empty(buf->slots[i].par_prefix)) {
                char pfx_hex[33];
                (void)rail_hex_encode(buf->slots[i].par_prefix, RAIL_CL_PREFIX_LEN,
                                      pfx_hex, sizeof(pfx_hex));
                err = rail_buf_printf(out_buf,
                    "%s{\"op\":\"ADD\",\"par_prefix\":\"%s\",\"reason\":\"%s\","
                    "\"debt_pence\":%lld,\"flags\":%u}",
                    emitted ? "," : "",
                    pfx_hex,
                    rail_cl_hl_reason_str((rail_cl_hl_reason_t)buf->slots[i].reason),
                    (long long)buf->slots[i].debt_pence,
                    (unsigned)buf->slots[i].flags);
                if (err != RAIL_OK) goto out_unlock;
                emitted++;
            }
        }
    } else {
        for (uint64_t v = since_version; v < buf->version; ++v) {
            const rail_cl_hotlist_delta_t *d =
                &hl->delta_ring[(size_t)(v % RAIL_CL_DELTA_RING_CAP)];
            char pfx_hex[33];
            (void)rail_hex_encode(d->par_prefix, RAIL_CL_PREFIX_LEN, pfx_hex, sizeof(pfx_hex));
            err = rail_buf_printf(out_buf,
                "%s{\"op\":\"%s\",\"par_prefix\":\"%s\",\"reason\":\"%s\","
                "\"debt_pence\":%lld,\"flags\":%u}",
                emitted ? "," : "",
                (d->op == (uint8_t)RAIL_CL_HL_OP_REMOVE) ? "REMOVE" : "ADD",
                pfx_hex,
                rail_cl_hl_reason_str((rail_cl_hl_reason_t)d->reason),
                (long long)d->debt_pence,
                (unsigned)d->flags);
            if (err != RAIL_OK) goto out_unlock;
            emitted++;
        }
    }

    /* Hash FULL deltas JSON payload + header metadata into trailing HMAC signature */
    err = rail_sha256(out_buf->data + deltas_start, out_buf->len - deltas_start, deltas_sha);
    if (err != RAIL_OK) goto out_unlock;
    rail_put_be64(sig_in + 0u,  full_snap ? 0u : since_version);
    rail_put_be64(sig_in + 8u,  buf->version);
    rail_put_be64(sig_in + 16u, now_utc_ms);
    rail_put_be32(sig_in + 24u, buf->count);
    rail_put_be32(sig_in + 28u, key_id);
    memcpy(sig_in + 32u, deltas_sha, 32u);
    err = rail_hmac_sha256(signing_key, 32u, sig_in, sizeof(sig_in), sig);
    if (err != RAIL_OK) goto out_unlock;
    (void)rail_hex_encode(sig, 32u, sig_hex, sizeof(sig_hex));

    err = rail_buf_printf(out_buf, "],\"signature\":\"%s\"}", sig_hex);

out_unlock:
    rail_mutex_unlock(&hl->write_mu);
    return err;
}

/* ========================================================================= */
/* F. PURE SOA AUTO-VECTORIZED BEST-FARE DAILY & MON-SUN WEEKLY CAPPER       */
/* ========================================================================= */

RAIL_HOT static void rail_cl__eval_band_soa(
    const uint64_t * RAIL_RESTRICT raw_fare,
    const uint64_t * RAIL_RESTRICT ext_fare,
    const uint64_t * RAIL_RESTRICT max_zone,
    const uint64_t * RAIL_RESTRICT is_peak,
    size_t n,
    uint64_t band_max_zone,
    uint64_t *out_sum_peak,
    uint64_t *out_sum_offpeak,
    uint64_t *out_sum_ext_out,
    uint64_t *out_sum_raw_out)
{
    uint64_t acc_pk = 0u, acc_op = 0u, acc_ex = 0u, acc_ro = 0u;
    for (size_t i = 0u; i < n; ++i) {
        uint64_t in_band  = (uint64_t)0 - (uint64_t)(max_zone[i] <= band_max_zone);
        uint64_t out_band = ~in_band;
        uint64_t pk_mask  = (uint64_t)0 - is_peak[i];
        uint64_t op_mask  = ~pk_mask;
        acc_pk += raw_fare[i] & in_band & pk_mask;
        acc_op += raw_fare[i] & in_band & op_mask;
        acc_ex += ext_fare[i] & out_band;
        acc_ro += raw_fare[i] & out_band;
    }
    *out_sum_peak    = acc_pk;
    *out_sum_offpeak = acc_op;
    *out_sum_ext_out = acc_ex;
    *out_sum_raw_out = acc_ro;
}

/* A settled day can be recalculated under state_mu. Exclude its previous
 * charge without copying the whole card and both journey buckets. */
static rail_err_t rail_cl__compute_caps(
    const rail_cl_journey_t *journeys,
    size_t journey_count,
    const rail_cl_card_state_t *prev_week_or_null,
    uint8_t dow_mon0,
    rail_money_t exclude_p,
    rail_cl_cap_calc_t *out)
{
    RAIL_CACHELINE_ALIGN uint64_t soa_raw[RAIL_CL_MAX_CARD_JOURNEYS];
    RAIL_CACHELINE_ALIGN uint64_t soa_ext[RAIL_CL_MAX_CARD_JOURNEYS];
    RAIL_CACHELINE_ALIGN uint64_t soa_maxz[RAIL_CL_MAX_CARD_JOURNEYS];
    RAIL_CACHELINE_ALIGN uint64_t soa_peak[RAIL_CL_MAX_CARD_JOURNEYS];
    size_t                        elig_n = 0u;
    rail_money_t                  raw_elig_sum = 0;
    rail_money_t                  max_fare_sum = 0;
    rail_money_t                  best_daily;
    rail_cl_cap_band_t            best_daily_band = RAIL_CL_CAP_NONE;
    uint16_t                      day_zmask = 0u;
    uint8_t                       highest_zone = 0u;

    if (!out || (journey_count > 0u && !journeys) || journey_count > RAIL_CL_MAX_CARD_JOURNEYS) {
        return RAIL_ERR_INVALID;
    }
    if (prev_week_or_null && prev_week_or_null->week_charged_elig_p < 0) {
        return RAIL_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    /* Every band reads only [0, elig_n), populated together below. */
    for (size_t i = 0u; i < journey_count; ++i) {
        const rail_cl_journey_t *j = &journeys[i];
        rail_money_t             ext;
        if (j->raw_fare_p < 0 || j->ext_fare_p < 0 || j->ext_fare_p > j->raw_fare_p) {
            return RAIL_ERR_INVALID;
        }
        if ((j->flags & RAIL_CL_JRN_INCOMPLETE) != 0u) {
            if (!rail_add_i64(max_fare_sum, j->raw_fare_p, &max_fare_sum)) return RAIL_ERR_OVERFLOW;
            continue;
        }
        ext              = (j->ext_fare_p > 0) ? j->ext_fare_p : j->raw_fare_p;
        soa_raw[elig_n]  = (uint64_t)j->raw_fare_p;
        soa_ext[elig_n]  = (uint64_t)ext;
        soa_maxz[elig_n] = (uint64_t)(j->max_zone > 0u ? j->max_zone : 1u);
        soa_peak[elig_n] = (uint64_t)(((j->flags & RAIL_CL_JRN_PEAK) != 0u) ? 1u : 0u);
        if (j->max_zone > highest_zone) highest_zone = j->max_zone;
        if (j->max_zone >= 1u && j->max_zone <= 12u) {
            day_zmask |= (uint16_t)(1u << (j->max_zone - 1u));
        }
        if (!rail_add_i64(raw_elig_sum, j->raw_fare_p, &raw_elig_sum)) return RAIL_ERR_OVERFLOW;
        elig_n++;
    }

    out->raw_eligible_p = raw_elig_sum;
    out->max_fare_p     = max_fare_sum;
    out->zones_mask     = day_zmask;

    best_daily = raw_elig_sum;
    if (elig_n > 0u) {
        for (size_t b = 1u; b < RAIL_CL_CAP_BAND_COUNT; ++b) {
            const rail_cl_cap_rule_t *r = &rail_cl__cap_rules[b];
            uint64_t                  pk_u = 0u, op_u = 0u, ex_u = 0u, ro_u = 0u;
            rail_money_t              op_capped, cov_total, opt_natural, opt_buy_cap, band_cap, cand_total;

            rail_cl__eval_band_soa(soa_raw, soa_ext, soa_maxz, soa_peak,
                                   elig_n, (uint64_t)r->max_zone,
                                   &pk_u, &op_u, &ex_u, &ro_u);
            /* Since raw_elig_sum fit in int64_t and ext <= raw, all partial sums fit in int64_t */
            RAIL_CHECK(pk_u <= (uint64_t)INT64_MAX && op_u <= (uint64_t)INT64_MAX &&
                       ex_u <= (uint64_t)INT64_MAX && ro_u <= (uint64_t)INT64_MAX);

            op_capped = ((rail_money_t)op_u < r->offpeak_daily_cap_p)
                            ? (rail_money_t)op_u
                            : r->offpeak_daily_cap_p;
            if (!rail_add_i64((rail_money_t)pk_u, op_capped, &cov_total)) return RAIL_ERR_OVERFLOW;
            if (cov_total > r->anytime_daily_cap_p) cov_total = r->anytime_daily_cap_p;

            if (!rail_add_i64(cov_total, (rail_money_t)ro_u, &opt_natural)) return RAIL_ERR_OVERFLOW;
            band_cap = (pk_u > 0u) ? r->anytime_daily_cap_p : r->offpeak_daily_cap_p;
            if (!rail_add_i64(band_cap, (rail_money_t)ex_u, &opt_buy_cap)) return RAIL_ERR_OVERFLOW;

            cand_total = (opt_buy_cap < opt_natural) ? opt_buy_cap : opt_natural;
            if (cand_total < best_daily) {
                best_daily      = cand_total;
                best_daily_band = r->band;
            }
        }
    }

    out->winning_daily_band = best_daily_band;
    out->daily_capped_p     = best_daily;
    if (!rail_sub_i64(raw_elig_sum, best_daily, &out->daily_savings_p)) return RAIL_ERR_OVERFLOW;

    {
        uint16_t           week_zmask   = day_zmask;
        rail_money_t       prev_charged = 0;
        rail_cl_cap_band_t wk_band      = RAIL_CL_CAP_NONE;
        rail_money_t       wk_limit     = INT64_MAX;
        rail_money_t       after_week   = best_daily;

        if (prev_week_or_null) {
            uint8_t limit_d = (dow_mon0 < 7u) ? dow_mon0 : 7u;
            for (uint8_t d = 0u; d < limit_d; ++d) {
                week_zmask |= prev_week_or_null->daily_zone_mask[d];
            }
            prev_charged = prev_week_or_null->week_charged_elig_p;
            if (exclude_p > 0) {
                prev_charged = prev_charged > exclude_p ? prev_charged - exclude_p : 0;
            }
        }

        {
            uint8_t max_wk_z = highest_zone;
            for (uint8_t z = 12u; z >= 1u; --z) {
                if ((week_zmask & (uint16_t)(1u << (z - 1u))) != 0u) {
                    if (z > max_wk_z) max_wk_z = z;
                    break;
                }
            }
            if (max_wk_z > 0u) {
                for (size_t b = 1u; b < RAIL_CL_CAP_BAND_COUNT; ++b) {
                    if (rail_cl__cap_rules[b].max_zone >= max_wk_z) {
                        wk_band  = rail_cl__cap_rules[b].band;
                        wk_limit = rail_cl__cap_rules[b].weekly_cap_p;
                        break;
                    }
                }
            }
        }

        if (wk_band != RAIL_CL_CAP_NONE && elig_n > 0u) {
            rail_money_t cumul;
            if (!rail_add_i64(prev_charged, best_daily, &cumul)) return RAIL_ERR_OVERFLOW;
            if (cumul > wk_limit) {
                rail_money_t rem = 0;
                if (!rail_sub_i64(wk_limit, prev_charged, &rem)) return RAIL_ERR_OVERFLOW;
                after_week = (rem > 0) ? rem : 0;
            }
        }

        out->winning_weekly_band = wk_band;
        out->weekly_capped_p     = after_week;
        if (!rail_sub_i64(best_daily, after_week, &out->weekly_savings_p)) return RAIL_ERR_OVERFLOW;
        if (!rail_add_i64(after_week, max_fare_sum, &out->final_capture_p)) return RAIL_ERR_OVERFLOW;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_cl_compute_caps(
    const rail_cl_journey_t *journeys,
    size_t journey_count,
    const rail_cl_card_state_t *prev_week_or_null,
    uint8_t dow_mon0,
    rail_cl_cap_calc_t *out)
{
    return rail_cl__compute_caps(journeys, journey_count, prev_week_or_null, dow_mon0, 0, out);
}

/* ========================================================================= */
/* G. ENGINE STATE HELPERS (2-DAY BUCKETS, EVICTION, DEDUP, ATTRIBUTIONS)    */
/* ========================================================================= */

static void rail_cl__day_bucket_reset(rail_cl_day_bucket_t *b, uint32_t transit_day)
{
    memset(b, 0, sizeof(*b));
    b->transit_day          = transit_day;
    b->last_exit_station_id = RAIL_STN_INVALID;
}

static rail_cl_day_bucket_t *rail_cl__card_find_day(rail_cl_card_state_t *c,
                                                    uint32_t transit_day,
                                                    bool create)
{
    int evict_idx = -1;
    for (int i = 0; i < (int)RAIL_CL_DAY_BUCKETS; ++i) {
        if (c->days[i].transit_day == transit_day) return &c->days[i];
    }
    if (!create) return NULL;
    for (int i = 0; i < (int)RAIL_CL_DAY_BUCKETS; ++i) {
        if (c->days[i].transit_day == 0u) {
            rail_cl__day_bucket_reset(&c->days[i], transit_day);
            return &c->days[i];
        }
    }
    /* Prefer recycling an already-settled clean older bucket; never clobber settling_in_flight */
    for (int i = 0; i < (int)RAIL_CL_DAY_BUCKETS; ++i) {
        if (c->days[i].settled && !c->days[i].retro_dirty && !c->days[i].settling_in_flight) {
            if (evict_idx < 0 || c->days[i].transit_day < c->days[evict_idx].transit_day) {
                evict_idx = i;
            }
        }
    }
    if (evict_idx < 0) {
        for (int i = 0; i < (int)RAIL_CL_DAY_BUCKETS; ++i) {
            if (!c->days[i].settling_in_flight && !c->days[i].capture_committed) {
                if (evict_idx < 0 || c->days[i].transit_day < c->days[evict_idx].transit_day) {
                    evict_idx = i;
                }
            }
        }
    }
    if (evict_idx < 0) return NULL;
    rail_cl__day_bucket_reset(&c->days[evict_idx], transit_day);
    return &c->days[evict_idx];
}

static rail_cl_card_state_t *rail_cl__card_find_or_create(rail_cl_engine_t *eng,
                                                          const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                                          bool create)
{
    uint32_t              pos = (uint32_t)(rail_get_be64(&par_hash[0]) & (RAIL_CL_MAX_CARDS - 1u));
    rail_cl_card_state_t *evict_cand = NULL;

    for (uint32_t step = 0u; step < RAIL_CL_MAX_CARDS; ++step) {
        rail_cl_card_state_t *c = &eng->cards[pos];
        if (!c->occupied) {
            if (!create) return NULL;
            memset(c, 0, sizeof(*c));
            c->occupied            = true;
            c->last_preauth_dow    = 0xFFu;
            c->last_tap_station_id = RAIL_STN_INVALID;
            memcpy(c->par_hash, par_hash, RAIL_CL_HASH_LEN);
            atomic_fetch_add_explicit(&eng->active_cards_count, 1u, memory_order_relaxed);
            return c;
        }
        if (memcmp(c->par_hash, par_hash, RAIL_CL_HASH_LEN) == 0) return c;
        if (create && !evict_cand &&
            !c->days[0].has_open_journey && !c->days[1].has_open_journey &&
            !c->days[0].settling_in_flight && !c->days[1].settling_in_flight &&
            !c->days[0].retro_dirty && !c->days[1].retro_dirty &&
            !c->days[0].capture_committed && !c->days[1].capture_committed &&
            (c->days[0].settled || c->days[0].transit_day == 0u) &&
            (c->days[1].settled || c->days[1].transit_day == 0u)) {
            evict_cand = c;
        }
        pos = (pos + 1u) & (RAIL_CL_MAX_CARDS - 1u);
    }

    /* Reuse the first settled idle card in probe order only when full. */
    if (create && evict_cand) {
        memset(evict_cand, 0, sizeof(*evict_cand));
        evict_cand->occupied            = true;
        evict_cand->last_preauth_dow    = 0xFFu;
        evict_cand->last_tap_station_id = RAIL_STN_INVALID;
        memcpy(evict_cand->par_hash, par_hash, RAIL_CL_HASH_LEN);
        return evict_cand;
    }
    return NULL;
}

static bool rail_cl__dedup_check_or_insert(rail_cl_engine_t *eng,
                                           uint64_t tap_id,
                                           uint8_t *io_decision,
                                           uint8_t *io_barrier,
                                           uint8_t *io_uk_code,
                                           bool insert)
{
    uint32_t pos;
    if (tap_id == 0u) return false;
    pos = (uint32_t)((tap_id * UINT64_C(11400714819323198485)) >> 52u) &
          (RAIL_CL_TAP_DEDUP_SLOTS - 1u);
    for (uint32_t step = 0u; step < 32u; ++step) {
        rail_cl_dedup_slot_t *s = &eng->dedup[pos];
        if (s->tap_id == tap_id) {
            if (io_decision) *io_decision = s->decision;
            if (io_barrier)  *io_barrier  = s->barrier_code;
            if (io_uk_code)  *io_uk_code  = s->uk_reject_code;
            return true;
        }
        if (s->tap_id == 0u) {
            if (insert) {
                s->tap_id         = tap_id;
                s->decision       = io_decision ? *io_decision : 0u;
                s->barrier_code   = io_barrier  ? *io_barrier  : 0u;
                s->uk_reject_code = io_uk_code  ? *io_uk_code  : 0u;
            }
            return false;
        }
        pos = (pos + 1u) & (RAIL_CL_TAP_DEDUP_SLOTS - 1u);
    }
    if (insert) {
        /* Keep replacements within this key's 32-slot lookup window. */
        uint32_t vic = (pos - 32u + (eng->dedup_evict_cursor++ & 31u)) &
                       (RAIL_CL_TAP_DEDUP_SLOTS - 1u);
        eng->dedup[vic].tap_id         = tap_id;
        eng->dedup[vic].decision       = io_decision ? *io_decision : 0u;
        eng->dedup[vic].barrier_code   = io_barrier  ? *io_barrier  : 0u;
        eng->dedup[vic].uk_reject_code = io_uk_code  ? *io_uk_code  : 0u;
    }
    return false;
}

static rail_cl_debt_t *rail_cl__debt_find_or_alloc(rail_cl_engine_t *eng,
                                                   const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                                   bool alloc_if_missing)
{
    rail_cl_debt_t *free_slot = NULL;
    for (size_t i = 0u; i < RAIL_CL_MAX_DEBTS; ++i) {
        if (eng->debts[i].active) {
            if (memcmp(eng->debts[i].par_hash, par_hash, RAIL_CL_HASH_LEN) == 0) {
                return &eng->debts[i];
            }
        } else if (!free_slot) {
            free_slot = &eng->debts[i];
        }
    }
    if (alloc_if_missing && free_slot) {
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->active = true;
        memcpy(free_slot->par_hash, par_hash, RAIL_CL_HASH_LEN);
        atomic_fetch_add_explicit(&eng->active_debts_count, 1u, memory_order_relaxed);
        return free_slot;
    }
    return NULL;
}

static rail_err_t rail_cl__persist_attributions(rail_cl_engine_t *eng,
                                                uint32_t batch_seq,
                                                const rail_cl_journey_t *journeys,
                                                size_t journey_count,
                                                rail_money_t captured_pence,
                                                rail_money_t psp_fee_pence,
                                                uint64_t now_utc_ms,
                                                uint32_t *out_lines_saved)
{
    rail_uk_settle_req_t    sreq;
    rail_uk_settle_result_t sres;
    rail_store_attr_meta_t  meta;
    rail_err_t              err;
    uint8_t                 leg_n = 0u;
    bool                    any_peak = false;
    uint16_t                first_orig = RAIL_STN_PAD, last_dest = RAIL_STN_RDG;
    uint16_t                primary_corr = 0u;

    if (out_lines_saved) *out_lines_saved = 0u;
    if (captured_pence <= 0) return RAIL_OK;

    memset(&sreq, 0, sizeof(sreq));
    sreq.gross_fare_p      = captured_pence;
    sreq.psp_fee_p         = (psp_fee_pence >= 0 && psp_fee_pence < captured_pence)
                                 ? psp_fee_pence : 0;
    sreq.currency          = RAIL_CCY_GBP;
    sreq.channel           = RAIL_CH_TOC_DIRECT;
    sreq.is_interavailable = true;
    sreq.is_season         = false;

    for (size_t i = 0u; i < journey_count && leg_n < RAIL_UK_MAX_JOURNEY_LEGS; ++i) {
        const rail_cl_journey_t *j = &journeys[i];
        uint16_t orig = (j->entry_station_id < RAIL_UK_STATION_COUNT)
                            ? j->entry_station_id : RAIL_STN_PAD;
        uint16_t dest = (j->exit_station_id < RAIL_UK_STATION_COUNT)
                            ? j->exit_station_id : orig;
        rail_uk_settle_leg_t *sl = &sreq.legs[leg_n++];

        if (i == 0u) { first_orig = orig; primary_corr = j->corridor_id; }
        last_dest = dest;
        if ((j->flags & RAIL_CL_JRN_PEAK) != 0u) any_peak = true;

        sl->corridor_id       = j->corridor_id;
        sl->from_station_id   = orig;
        sl->to_station_id     = dest;
        sl->booked_toc_id     = (j->primary_toc < RAIL_UK_TOC_COUNT)
                                    ? j->primary_toc : RAIL_TOC_ELIZABETH;
        sl->dist_km           = (uint16_t)rail_cl__approx_dist_km(orig, dest);
        if (sl->dist_km == 0u) sl->dist_km = 5u;
        if (j->exit_utc_ms > j->entry_utc_ms) {
            uint64_t mins = (j->exit_utc_ms - j->entry_utc_ms) / RAIL_CL__MS_PER_MIN;
            sl->time_min  = (mins > (uint64_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)mins;
        } else {
            sl->time_min = 20u;
        }
        if (sl->time_min == 0u) sl->time_min = 10u;
        sl->standalone_fare_p = (j->raw_fare_p > 0) ? j->raw_fare_p : captured_pence;
    }

    if (leg_n == 0u) {
        sreq.legs[0].corridor_id       = 0u;
        sreq.legs[0].from_station_id   = RAIL_STN_PAD;
        sreq.legs[0].to_station_id     = RAIL_STN_RDG;
        sreq.legs[0].booked_toc_id     = RAIL_TOC_GWR;
        sreq.legs[0].dist_km           = 58u;
        sreq.legs[0].time_min          = 25u;
        sreq.legs[0].standalone_fare_p = captured_pence;
        leg_n = 1u;
    }
    sreq.leg_count = leg_n;

    err = rail_uk_split_attributions(&sreq, &sres);
    if (err != RAIL_OK) return err;
    RAIL_CHECK(sres.reconciled_sum_p == captured_pence);

    if (eng->store && eng->store->is_open && eng->kek_ring && sres.count > 0u) {
        const rail_uk_station_t *so = rail_uk_station_get(first_orig);
        const rail_uk_station_t *sd = rail_uk_station_get(last_dest);
        uint64_t tx_id = atomic_fetch_add_explicit(&eng->next_ledger_tx_id, 64u, memory_order_relaxed);
        memset(&meta, 0, sizeof(meta));
        meta.ledger_tx_id        = tx_id;
        meta.settlement_batch_id = batch_seq;
        meta.corridor_id         = primary_corr;
        memcpy(meta.origin_crs, so ? so->crs : "PAD", 4u);
        memcpy(meta.dest_crs,   sd ? sd->crs : "RDG", 4u);
        meta.channel             = 2u;
        meta.fare_band           = 4u;
        meta.railcard_id         = (uint8_t)RAIL_RC_NONE;
        meta.is_peak             = any_peak ? 1u : 0u;
        meta.currency            = RAIL_CCY_GBP;
        meta.settled_utc_ms      = now_utc_ms;

        err = rail_store_attributions_save(eng->store, eng->kek_ring, &meta,
                                           sres.lines, (size_t)sres.count, captured_pence);
        if (err != RAIL_OK) return err;
        if (out_lines_saved) *out_lines_saved = (uint32_t)sres.count;
    } else if (out_lines_saved) {
        *out_lines_saved = (uint32_t)sres.count;
    }
    return RAIL_OK;
}

static rail_err_t rail_cl__make_eod_idem_key(const rail_cl_engine_t *eng,
                                             const uint8_t par_hash[RAIL_CL_HASH_LEN],
                                             uint32_t transit_day,
                                             uint8_t retry_attempt,
                                             uint8_t out_key[32])
{
    uint8_t buf[12u + 32u + 4u + 1u];
    memcpy(buf, "RAIL_EOD_V1", 12u);
    memcpy(buf + 12u, par_hash, 32u);
    rail_put_be32(buf + 44u, transit_day);
    buf[48] = retry_attempt;
    return rail_hmac_sha256(eng->idem_hmac_key, 32u, buf, sizeof(buf), out_key);
}

/* ========================================================================= */
/* H. ENGINE INIT, DESTROY & HOT-PATH GATE TAP PROCESSING                    */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_cl_engine_init(
    rail_cl_engine_t *eng,
    rail_store_t *store_or_null,
    const rail_comp_kek_ring_t *kek_ring_or_null,
    const uint8_t gate_hmac_key[32],
    const uint8_t hotlist_sig_key[32],
    uint64_t now_utc_ms)
{
    rail_err_t err = RAIL_OK;
    bool       mu_init = false;
    bool       hl_init = false;

    if (!eng || !gate_hmac_key || !hotlist_sig_key) return RAIL_ERR_INVALID;

    memset(eng, 0, sizeof(*eng));
    eng->store                = store_or_null;
    eng->kek_ring             = kek_ring_or_null;
    eng->hotlist_key_id       = 1u;
    atomic_init(&eng->settlement_batch_seq, 1u);
    atomic_init(&eng->disrupt_seq.seq, 0u);
    atomic_init(&eng->disrupt_active, false);
    eng->next_journey_id      = 1u;
    atomic_store_explicit(&eng->next_ledger_tx_id, UINT64_C(0x434C000000000001), memory_order_relaxed);
    memcpy(eng->gate_hmac_key,   gate_hmac_key,   32u);
    memcpy(eng->hotlist_sig_key, hotlist_sig_key, 32u);

    err = rail_hkdf_sha256(NULL, 0u, hotlist_sig_key, 32u,
                           (const uint8_t *)"RAIL_CL_IDEM_V1", 15u,
                           eng->idem_hmac_key, 32u);
    if (err != RAIL_OK) goto err_wipe;

    err = rail_mutex_init(&eng->state_mu);
    if (err != RAIL_OK) goto err_wipe;
    mu_init = true;

    err = rail_cl_hotlist_init(&eng->hotlist, now_utc_ms);
    if (err != RAIL_OK) goto err_wipe;
    hl_init = true;

    /* Hydrate ALL persisted active hotlist entries in batches (single RCU flip per 256 rows!) */
    if (store_or_null && store_or_null->is_open) {
        uint64_t since = 0u;
        for (;;) {
            rail_store_hotlist_item_t items[256];
            rail_cl_hotlist_delta_t   deltas[256];
            size_t                    cnt = 0u, dcnt = 0u;
            uint64_t                  latest = 0u;
            err = rail_store_hotlist_delta(store_or_null, since, items, 256u, &cnt, &latest);
            if (err != RAIL_OK) goto err_wipe;
            if (cnt == 0u) break;
            for (size_t i = 0u; i < cnt; ++i) {
                if (items[i].active && !rail_cl__prefix_is_empty(items[i].par_hash)) {
                    uint8_t fl = RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS;
                    if (items[i].reason == (uint8_t)RAIL_CL_HL_ISSUER_BLOCK ||
                        items[i].reason == (uint8_t)RAIL_CL_HL_FRAUD) {
                        fl |= RAIL_CL_HL_FLAG_HARD_BLOCK;
                    }
                    memset(&deltas[dcnt], 0, sizeof(deltas[dcnt]));
                    deltas[dcnt].op         = (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE;
                    deltas[dcnt].reason     = items[i].reason;
                    deltas[dcnt].flags      = fl;
                    deltas[dcnt].key_epoch  = 2026u;
                    deltas[dcnt].debt_pence = items[i].debt_minor;
                    memcpy(deltas[dcnt].par_prefix, items[i].par_hash, RAIL_CL_PREFIX_LEN);
                    dcnt++;
                }
                if (items[i].version > since) since = items[i].version;
            }
            if (dcnt > 0u) {
                err = rail_cl_hotlist_apply_batch(&eng->hotlist, deltas, dcnt, now_utc_ms, NULL);
                if (err != RAIL_OK) goto err_wipe;
            }
            if (cnt < 256u || since >= latest) break;
        }
    }

    eng->initialized = true;
    return RAIL_OK;

err_wipe:
    if (hl_init) rail_cl_hotlist_destroy(&eng->hotlist);
    if (mu_init) rail_mutex_destroy(&eng->state_mu);
    rail_secure_zero(eng->gate_hmac_key,   sizeof(eng->gate_hmac_key));
    rail_secure_zero(eng->hotlist_sig_key, sizeof(eng->hotlist_sig_key));
    rail_secure_zero(eng->idem_hmac_key,   sizeof(eng->idem_hmac_key));
    return err;
}

RAIL_DEF void rail_cl_engine_destroy(rail_cl_engine_t *eng)
{
    if (!eng || !eng->initialized) return;
    rail_cl_hotlist_destroy(&eng->hotlist);
    rail_mutex_destroy(&eng->state_mu);
    rail_secure_zero(eng->gate_hmac_key,   sizeof(eng->gate_hmac_key));
    rail_secure_zero(eng->hotlist_sig_key, sizeof(eng->hotlist_sig_key));
    rail_secure_zero(eng->idem_hmac_key,   sizeof(eng->idem_hmac_key));
    eng->initialized = false;
}

static void rail_cl__build_tap_row(const rail_cl_tap_req_t *req,
                                   uint32_t transit_day,
                                   rail_cl_decision_t decision,
                                   rail_store_tap_t *out_row)
{
    memset(out_row, 0, sizeof(*out_row));
    out_row->tap_id = req->tap_id;
    memcpy(out_row->par_hash, req->par_hash, 32u);
    memcpy(out_row->station_crs, req->station_crs, 4u);
    rail_cl__copy_cstr(out_row->gate_id, sizeof(out_row->gate_id), req->gate_id);
    out_row->direction   = (uint8_t)req->direction;
    out_row->oda_status  = (uint8_t)req->oda_status;
    out_row->decision    = (uint8_t)decision;
    out_row->offline_seq = (uint32_t)req->offline_seq;
    out_row->transit_day = transit_day;
    out_row->tap_utc_ms  = req->reader_utc_ms;
}

static void rail_cl__build_jrn_row(const uint8_t par_hash[32],
                                   const rail_cl_journey_t *j,
                                   rail_money_t capped_fare_p,
                                   rail_store_cl_journey_t *out_row)
{
    const rail_uk_station_t *se = rail_uk_station_get(j->entry_station_id);
    const rail_uk_station_t *sx = (j->exit_station_id < RAIL_UK_STATION_COUNT)
                                      ? rail_uk_station_get(j->exit_station_id) : NULL;
    memset(out_row, 0, sizeof(*out_row));
    out_row->journey_id        = j->journey_id;
    memcpy(out_row->par_hash, par_hash, 32u);
    out_row->transit_day       = j->transit_day;
    memcpy(out_row->entry_crs, se ? se->crs : "PAD", 4u);
    if (sx) memcpy(out_row->exit_crs, sx->crs, 4u);
    out_row->entry_utc_ms      = j->entry_utc_ms;
    out_row->exit_utc_ms       = j->exit_utc_ms;
    out_row->raw_fare_minor    = j->raw_fare_p;
    out_row->capped_fare_minor = capped_fare_p;
    out_row->status            = j->status;
}

RAIL_DEF RAIL_HOT rail_err_t rail_cl_process_tap(
    rail_cl_engine_t *eng,
    const rail_cl_tap_req_t *req,
    rail_cl_tap_res_t *out_res)
{
    uint64_t                 t0 = rail_cycles_start();
    rail_cl_tap_stripe_t    *ts;
    const rail_uk_station_t *stn;
    rail_cl_hotlist_entry_t  hl_entry;
    bool                     is_hotlisted;
    uint8_t                  dow_mon0 = 0u;
    uint32_t                 transit_day, week_mon;
    rail_cl_card_state_t    *card;
    rail_cl_day_bucket_t    *day_bkt;
    rail_cl_dir_t            eff_dir;
    bool                     impossible_travel = false;
    bool                     persist_tap = false, persist_jrn = false;
    rail_store_tap_t         tap_row;
    rail_store_cl_journey_t  jrn_row;
    rail_err_t               err = RAIL_OK;

    if (!eng || !eng->initialized || !req || !out_res) {
        return RAIL_ERR_INVALID;
    }
    /* Reject tap_id == 0 (dedup bypass), extreme timestamps, all-zero par_hash or all-zero dpan_hash */
    if (req->tap_id == 0u ||
        req->reader_utc_ms > RAIL_CL__MAX_UTC_MS ||
        rail_cl__hash_is_all_zero(req->par_hash) ||
        rail_cl__prefix_is_empty(req->par_hash) ||
        (req->has_dpan_hash &&
         (rail_cl__hash_is_all_zero(req->dpan_hash) || rail_cl__prefix_is_empty(req->dpan_hash)))) {
        return RAIL_ERR_INVALID;
    }

    memset(out_res, 0, sizeof(*out_res));
    out_res->active_journey.entry_station_id = RAIL_STN_INVALID;
    out_res->active_journey.exit_station_id  = RAIL_STN_INVALID;
    out_res->active_journey.via_validator_id = RAIL_STN_INVALID;

    stn = rail_uk_find_station_by_crs(req->station_crs);
    if (!stn) {
        /* Fallback across all 2,595 official GB stations (e.g. barrier-free rural halts CRR/BYA/SUG) */
        const rail_uk_gb_station_t *gb = rail_uk_gb_station_find(req->station_crs);
        if (gb) {
            size_t                   sc = 0u;
            const rail_uk_station_t *hubs = rail_uk_stations(&sc);
            uint64_t                 best = UINT64_MAX;
            for (size_t hi = 0u; hi < sc; ++hi) {
                int64_t  dl = (int64_t)hubs[hi].lat_e5 - (int64_t)gb->lat_e5;
                int64_t  dg = (int64_t)hubs[hi].lon_e5 - (int64_t)gb->lon_e5;
                uint64_t d2 = (uint64_t)(dl * dl) + (uint64_t)(dg * dg);
                if (d2 < best) { best = d2; stn = &hubs[hi]; }
            }
        }
    }
    if (!stn) return RAIL_ERR_INVALID;

    ts                       = &eng->tap_stripes[rail_cl__thread_stripe()];
    transit_day              = rail_cl_uk_transit_day(req->reader_utc_ms, &dow_mon0);
    week_mon                 = rail_cl_uk_week_monday(req->reader_utc_ms);
    out_res->transit_day     = transit_day;
    out_res->dwell_ms        = req->is_prm_wide_aisle ? RAIL_CL_PRM_DWELL_MS : RAIL_CL_STD_DWELL_MS;
    out_res->barrier_open_ms = out_res->dwell_ms;

    /* 0. Fail-Safe Station Fire / Emergency Evacuation Override (RSSB safety) */
    if (RAIL_UNLIKELY(atomic_load_explicit(&eng->emergency_evac_open, memory_order_acquire))) {
        out_res->decision                = RAIL_CL_DECISION_ALLOW;
        out_res->barrier_code            = RAIL_CL_BARRIER_GREEN_OK;
        out_res->uk_reject_code          = (uint8_t)RAIL_UK_GATE_ACCEPT;
        out_res->barrier_open            = true;
        out_res->emergency_open_override = true;
        out_res->dwell_ms                = 0u;
        out_res->barrier_open_ms         = 0u;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "EMERGENCY EVACUATION - PROCEED");
        goto done_telemetry;
    }

    /* 1. Full-field Device SAM HMAC-SHA256 verification (constant time) */
    if (!req->skip_sig_verify && !rail_cl_verify_tap_sig(eng->gate_hmac_key, req)) {
        out_res->decision       = RAIL_CL_DECISION_DENY_INVALID_SIG;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_INVALID_ODA;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_CRYPTO_FAIL;
        out_res->barrier_open   = false;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "SEEK ASSISTANCE (42)");
        goto done_telemetry;
    }

    /* 2. EMV Offline Data Authentication (ODA) & card status gate */
    {
        bool oda_ok = (req->oda_status == RAIL_CL_ODA_FDDA_OK ||
                       req->oda_status == RAIL_CL_ODA_CDA_OK  ||
                       req->oda_status == RAIL_CL_ODA_SDA_OK) &&
                      (req->emv_cid != 0x00u);
        if (!oda_ok) {
            out_res->decision       = RAIL_CL_DECISION_DENY_INVALID_ODA;
            out_res->barrier_code   = RAIL_CL_BARRIER_RED_INVALID_ODA;
            out_res->uk_reject_code = (uint8_t)((req->oda_status == RAIL_CL_ODA_CARD_EXPIRED)
                                                    ? RAIL_UK_GATE_REJ_EXPIRED
                                                    : RAIL_UK_GATE_REJ_CRYPTO_FAIL);
            out_res->barrier_open   = false;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               (req->oda_status == RAIL_CL_ODA_CARD_EXPIRED)
                                   ? "CARD EXPIRED (11)" : "CARD NOT ACCEPTED (42)");
            atomic_fetch_add_explicit(&ts->taps_denied_oda, 1u, memory_order_relaxed);
            goto done_telemetry;
        }
    }

    /* 3. Wait-free 64B Blocked Bloom + Robin Hood Hotlist probe (BOTH par_hash & dpan_hash) */
    memset(&hl_entry, 0, sizeof(hl_entry));
    is_hotlisted = rail_cl_hotlist_lookup(&eng->hotlist, req->par_hash, &hl_entry);
    if (!is_hotlisted && req->has_dpan_hash && !rail_cl__prefix_is_empty(req->dpan_hash)) {
        is_hotlisted = rail_cl_hotlist_lookup(&eng->hotlist, req->dpan_hash, &hl_entry);
    }
    out_res->hotlist_version = rail_cl_hotlist_version(&eng->hotlist);

    rail_mutex_lock(&eng->state_mu);

    /* 4. O(1) tap_id idempotency deduplication (preserves exact uk_reject_code!) */
    {
        uint8_t prev_dec = 0u, prev_bar = 0u, prev_uk = 0u;
        if (rail_cl__dedup_check_or_insert(eng, req->tap_id, &prev_dec, &prev_bar, &prev_uk, false)) {
            out_res->decision       = (rail_cl_decision_t)prev_dec;
            out_res->barrier_code   = (rail_cl_barrier_code_t)prev_bar;
            out_res->uk_reject_code = prev_uk;
            out_res->barrier_open   = (prev_dec == (uint8_t)RAIL_CL_DECISION_ALLOW ||
                                       prev_dec == (uint8_t)RAIL_CL_DECISION_ALLOW_OFFLINE_DEGRADED ||
                                       prev_dec == (uint8_t)RAIL_CL_DECISION_ALLOW_EXIT_DEBT);
            out_res->is_duplicate   = true;
            rail_mutex_unlock(&eng->state_mu);
            goto done_telemetry;
        }
    }

    card = rail_cl__card_find_or_create(eng, req->par_hash, true);
    if (!card) {
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_NOMEM;
    }
    if (req->scheme != RAIL_CL_SCHEME_UNKNOWN) card->scheme = req->scheme;
    if (req->has_dpan_hash && !rail_cl__prefix_is_empty(req->dpan_hash)) {
        card->has_last_dpan = 1u;
        memcpy(card->last_dpan_hash, req->dpan_hash, RAIL_CL_HASH_LEN);
    }

    /* Reset strict Mon-Sun weekly accumulator only when advancing to a NEW Monday week */
    if (week_mon > card->week_monday_yyyymmdd) {
        card->week_monday_yyyymmdd = week_mon;
        card->week_charged_elig_p  = 0;
        memset(card->daily_eligible_p, 0, sizeof(card->daily_eligible_p));
        memset(card->daily_zone_mask,  0, sizeof(card->daily_zone_mask));
        card->last_preauth_dow     = 0xFFu;
    }

    /* Locate rolling 2-day bucket for this tap's transit_day (preserves cross-04:30 & live days!) */
    day_bkt = rail_cl__card_find_day(card, transit_day, true);
    if (!day_bkt) {
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_CONFLICT;
    }

    /* Cross-04:30 continuation: if EXIT on D+1 has no open journey in D+1, check D's open journey */
    if ((req->direction == RAIL_CL_DIR_EXIT || req->direction == RAIL_CL_DIR_BIDIRECTIONAL) &&
        !day_bkt->has_open_journey) {
        for (size_t bi = 0u; bi < RAIL_CL_DAY_BUCKETS; ++bi) {
            rail_cl_day_bucket_t *other = &card->days[bi];
            if (other != day_bkt && other->transit_day != 0u && other->transit_day < transit_day &&
                !other->settled && !other->settling_in_flight &&
                other->has_open_journey && other->journey_count > 0u) {
                const rail_cl_journey_t *oj = &other->journeys[other->open_journey_idx];
                if (req->reader_utc_ms >= oj->entry_utc_ms &&
                    (req->reader_utc_ms - oj->entry_utc_ms) <= RAIL_CL_CROSS_DAY_MJT_MS) {
                    day_bkt     = other;
                    transit_day = other->transit_day;
                    out_res->transit_day = transit_day;
                    break;
                }
            }
        }
    }

    /* Fence against EOD Phase B/C overwrite: never mutate a bucket currently settling in-flight! */
    if (day_bkt->settling_in_flight || day_bkt->capture_committed) {
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_CONFLICT;
    }

    eff_dir = req->direction;
    if (eff_dir == RAIL_CL_DIR_BIDIRECTIONAL) {
        eff_dir = day_bkt->has_open_journey ? RAIL_CL_DIR_EXIT : RAIL_CL_DIR_ENTRY;
    }

    /* 5. RSSB PASSENGER-SAFETY INVARIANT: Hotlisted ENTRY denied (35), EXIT ALWAYS allowed! */
    if (is_hotlisted) {
        out_res->hl_reason          = (rail_cl_hl_reason_t)hl_entry.reason;
        out_res->outstanding_debt_p = hl_entry.debt_pence;
        if (eff_dir != RAIL_CL_DIR_EXIT) {
            uint8_t d = (uint8_t)RAIL_CL_DECISION_DENY_HOTLIST;
            uint8_t b = (uint8_t)RAIL_CL_BARRIER_RED_HOTLIST;
            uint8_t u = (uint8_t)RAIL_UK_GATE_REJ_HOTLISTED;
            out_res->decision       = RAIL_CL_DECISION_DENY_HOTLIST;
            out_res->barrier_code   = RAIL_CL_BARRIER_RED_HOTLIST;
            out_res->uk_reject_code = u;
            out_res->barrier_open   = false;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               "CARD BLOCKED - SEEK ASSISTANCE (35)");
            (void)rail_cl__dedup_check_or_insert(eng, req->tap_id, &d, &b, &u, true);
            atomic_fetch_add_explicit(&ts->taps_denied_hotlist, 1u, memory_order_relaxed);
            rail_cl__build_tap_row(req, transit_day, out_res->decision, &tap_row);
            persist_tap = true;
            rail_mutex_unlock(&eng->state_mu);
            goto post_unlock_persist;
        }
        out_res->decision       = RAIL_CL_DECISION_ALLOW_EXIT_DEBT;
        out_res->barrier_code   = RAIL_CL_BARRIER_AMBER_EXIT_DEBT;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_ACCEPT;
        out_res->barrier_open   = true;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "EXIT OK - UNPAID BALANCE DUE");
        atomic_fetch_add_explicit(&ts->taps_exit_debt_open, 1u, memory_order_relaxed);
    }

    /* 6. Anti-Fraud Guard A: 90-Second Passback Protection on duplicate ENTRY */
    if (!is_hotlisted &&
        eff_dir == RAIL_CL_DIR_ENTRY &&
        card->last_tap_utc_ms > 0u &&
        card->last_tap_dir == (uint8_t)RAIL_CL_DIR_ENTRY &&
        card->last_tap_station_id == stn->id &&
        req->reader_utc_ms >= card->last_tap_utc_ms &&
        (req->reader_utc_ms - card->last_tap_utc_ms) < RAIL_CL_PASSBACK_WINDOW_MS) {
        uint8_t d = (uint8_t)RAIL_CL_DECISION_DENY_PASSBACK;
        uint8_t b = (uint8_t)RAIL_CL_BARRIER_YELLOW_PASSBACK;
        uint8_t u = (uint8_t)RAIL_UK_GATE_REJ_PASSBACK;
        out_res->decision       = RAIL_CL_DECISION_DENY_PASSBACK;
        out_res->barrier_code   = RAIL_CL_BARRIER_YELLOW_PASSBACK;
        out_res->uk_reject_code = u;
        out_res->barrier_open   = false;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "DOUBLE ENTRY PASSBACK (21)");
        (void)rail_cl__dedup_check_or_insert(eng, req->tap_id, &d, &b, &u, true);
        atomic_fetch_add_explicit(&ts->taps_denied_passback, 1u, memory_order_relaxed);
        rail_cl__build_tap_row(req, transit_day, out_res->decision, &tap_row);
        persist_tap = true;
        rail_mutex_unlock(&eng->state_mu);
        goto post_unlock_persist;
    }

    /* 7. Anti-Fraud Guard B: Overflow-Safe Pure-Integer Impossible-Travel Velocity (>360 km/h) */
    if (card->last_tap_utc_ms > 0u &&
        card->last_tap_station_id < RAIL_UK_STATION_COUNT &&
        card->last_tap_station_id != stn->id &&
        req->reader_utc_ms > card->last_tap_utc_ms) {
        uint64_t dt_ms = req->reader_utc_ms - card->last_tap_utc_ms;
        /* Only compare inside 24h window -> RAIL_CL_IMPOSSIBLE_KMH * dt_ms can NEVER overflow! */
        if (dt_ms < RAIL_CL__MS_PER_DAY) {
            uint32_t dist_km = rail_cl__approx_dist_km(card->last_tap_station_id, stn->id);
            if (dist_km >= RAIL_CL_IMPOSSIBLE_MIN_KM &&
                (uint64_t)dist_km * RAIL_CL__MS_PER_HOUR > RAIL_CL_IMPOSSIBLE_KMH * dt_ms) {
                impossible_travel                  = true;
                out_res->impossible_travel_flagged = true;
                if (eff_dir != RAIL_CL_DIR_EXIT) {
                    uint8_t d = (uint8_t)RAIL_CL_DECISION_DENY_IMPOSSIBLE_TRAVEL;
                    uint8_t b = (uint8_t)RAIL_CL_BARRIER_RED_FRAUD;
                    uint8_t u = (uint8_t)RAIL_UK_GATE_REJ_WRONG_STATION;
                    out_res->decision       = RAIL_CL_DECISION_DENY_IMPOSSIBLE_TRAVEL;
                    out_res->barrier_code   = RAIL_CL_BARRIER_RED_FRAUD;
                    out_res->uk_reject_code = u;
                    out_res->barrier_open   = false;
                    rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                                       "INVALID ROUTE VELOCITY (14)");
                    (void)rail_cl__dedup_check_or_insert(eng, req->tap_id, &d, &b, &u, true);
                    atomic_fetch_add_explicit(&ts->taps_denied_impossible, 1u, memory_order_relaxed);
                    rail_cl__build_tap_row(req, transit_day, out_res->decision, &tap_row);
                    persist_tap = true;
                    rail_mutex_unlock(&eng->state_mu);
                    goto post_unlock_persist;
                }
            }
        }
    }

    /* 8. Default ALLOW / ALLOW_OFFLINE_DEGRADED decision */
    if (!is_hotlisted) {
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_ACCEPT;
        if (req->offline_degraded) {
            out_res->decision     = RAIL_CL_DECISION_ALLOW_OFFLINE_DEGRADED;
            out_res->barrier_code = RAIL_CL_BARRIER_BLUE_OFFLINE;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               "PROCEED (OFFLINE MODE)");
            atomic_fetch_add_explicit(&ts->taps_offline, 1u, memory_order_relaxed);
        } else {
            out_res->decision     = RAIL_CL_DECISION_ALLOW;
            out_res->barrier_code = (eff_dir == RAIL_CL_DIR_PINK_VALIDATOR)
                                        ? RAIL_CL_BARRIER_GREEN_PINK_OK
                                        : RAIL_CL_BARRIER_GREEN_OK;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               (eff_dir == RAIL_CL_DIR_PINK_VALIDATOR)
                                   ? "ROUTE VALIDATED" : "PROCEED");
            atomic_fetch_add_explicit(&ts->taps_allowed, 1u, memory_order_relaxed);
        }
        out_res->barrier_open = true;
    }

    if (card->last_preauth_dow != dow_mon0) {
        card->last_preauth_dow          = dow_mon0;
        out_res->async_preauth_enqueued = true;
    }

    /* 9. Journey State Machine: ENTRY / PINK / EXIT + Confluent Out-of-Order + UK OSIs */
    {
        uint8_t cur_zone   = rail_cl__effective_zone(stn->id);
        bool    recalc_cap = false;

        if (eff_dir == RAIL_CL_DIR_PINK_VALIDATOR) {
            if (day_bkt->has_open_journey && day_bkt->journey_count > 0u) {
                rail_cl_journey_t *open_j = &day_bkt->journeys[day_bkt->open_journey_idx];
                open_j->via_validator_id   = stn->id;
                open_j->flags             |= RAIL_CL_JRN_AVOIDED_ZONE1;
                out_res->pink_route_applied = true;
                out_res->active_journey     = *open_j;
            }
        } else if (eff_dir == RAIL_CL_DIR_ENTRY) {
            bool merged = false;

            /* 9a. Confluent out-of-order reconciliation: match late offline ENTRY with prior
             *     unmatched EXIT (entry_station_id == RAIL_STN_INVALID) in same day bucket! */
            for (uint32_t ji = 0u; ji < day_bkt->journey_count; ++ji) {
                rail_cl_journey_t *uj = &day_bkt->journeys[ji];
                if ((uj->flags & RAIL_CL_JRN_INCOMPLETE) != 0u &&
                    uj->entry_station_id == RAIL_STN_INVALID &&
                    uj->exit_station_id < RAIL_UK_STATION_COUNT &&
                    req->reader_utc_ms <= uj->exit_utc_ms &&
                    (uj->exit_utc_ms - req->reader_utc_ms) <= RAIL_CL_CROSS_DAY_MJT_MS) {
                    bool pk    = rail_cl_is_uk_peak(req->reader_utc_ms, cur_zone);
                    bool no_z1 = (uj->flags & RAIL_CL_JRN_AVOIDED_ZONE1) != 0u;
                    uj->entry_station_id = stn->id;
                    uj->entry_utc_ms     = req->reader_utc_ms;
                    /* Replace the provisional EXIT peak classification with the ENTRY time. */
                    uj->flags           &= ~(uint32_t)(RAIL_CL_JRN_INCOMPLETE | RAIL_CL_JRN_PEAK);
                    if (pk) uj->flags   |= RAIL_CL_JRN_PEAK;
                    if (req->offline_degraded) uj->flags |= RAIL_CL_JRN_OFFLINE_TAP;
                    if (cur_zone < uj->min_zone) uj->min_zone = cur_zone;
                    if (cur_zone > uj->max_zone) uj->max_zone = cur_zone;
                    uj->status = 1u; /* COMPLETE! */
                    rail_cl__resolve_corridor_toc(uj->entry_station_id, uj->exit_station_id,
                                                  &uj->corridor_id, &uj->primary_toc);
                    uj->raw_fare_p = rail_cl_calc_leg_fare_p(uj->entry_station_id,
                                                             uj->exit_station_id, pk, no_z1);
                    uj->ext_fare_p = (uj->max_zone > 2u && uj->min_zone <= 2u)
                                         ? (uj->raw_fare_p * 65) / 100 : uj->raw_fare_p;
                    out_res->tentative_leg_fare_p = uj->raw_fare_p;
                    out_res->active_journey       = *uj;
                    rail_cl__build_jrn_row(req->par_hash, uj, uj->raw_fare_p, &jrn_row);
                    persist_jrn = true;
                    recalc_cap  = true;
                    merged      = true;
                    break;
                }
            }

            /* 9b. UK Out-of-Station Interchange (OSI) stitching from recent EXIT */
            if (!merged && !day_bkt->has_open_journey &&
                day_bkt->last_exit_utc_ms > 0u &&
                day_bkt->last_exit_station_id < RAIL_UK_STATION_COUNT &&
                day_bkt->journey_count > 0u &&
                req->reader_utc_ms >= day_bkt->last_exit_utc_ms) {
                const rail_cl_osi_rule_t *osi =
                    rail_cl_find_osi(day_bkt->last_exit_station_id, stn->id);
                if (osi &&
                    (req->reader_utc_ms - day_bkt->last_exit_utc_ms) <=
                        (uint64_t)osi->max_walk_min * RAIL_CL__MS_PER_MIN) {
                    rail_cl_journey_t *prev_j = &day_bkt->journeys[day_bkt->last_exit_journey_idx];
                    prev_j->exit_station_id  = RAIL_STN_INVALID;
                    prev_j->exit_utc_ms      = 0u;
                    prev_j->status           = 0u; /* OPEN */
                    prev_j->flags           |= RAIL_CL_JRN_OSI_STITCHED;
                    prev_j->leg_count        = (uint8_t)(prev_j->leg_count + 1u);
                    if (cur_zone < prev_j->min_zone) prev_j->min_zone = cur_zone;
                    if (cur_zone > prev_j->max_zone) prev_j->max_zone = cur_zone;
                    day_bkt->has_open_journey = 1u;
                    day_bkt->open_journey_idx = day_bkt->last_exit_journey_idx;
                    day_bkt->last_exit_utc_ms = 0u;
                    out_res->osi_stitched     = true;
                    out_res->active_journey   = *prev_j;
                    merged                    = true;
                }
            }

            /* 9c. Open new journey */
            if (!merged) {
                if (day_bkt->has_open_journey && day_bkt->journey_count > 0u) {
                    rail_cl_journey_t *inc = &day_bkt->journeys[day_bkt->open_journey_idx];
                    rail_cl_cap_band_t bnd = rail_cl_station_band(inc->entry_station_id);
                    bool               pk  = (inc->flags & RAIL_CL_JRN_PEAK) != 0u;
                    inc->status     = 2u; /* INCOMPLETE */
                    inc->flags     |= RAIL_CL_JRN_INCOMPLETE;
                    inc->raw_fare_p = pk ? rail_cl__cap_rules[bnd].max_fare_peak_p
                                         : rail_cl__cap_rules[bnd].max_fare_offpeak_p;
                    recalc_cap      = true;
                }
                if (day_bkt->journey_count < RAIL_CL_MAX_CARD_JOURNEYS) {
                    uint16_t           nidx = (uint16_t)day_bkt->journey_count++;
                    rail_cl_journey_t *nj   = &day_bkt->journeys[nidx];
                    memset(nj, 0, sizeof(*nj));
                    nj->journey_id       = eng->next_journey_id++;
                    nj->transit_day      = transit_day;
                    nj->entry_station_id = stn->id;
                    nj->exit_station_id  = RAIL_STN_INVALID;
                    nj->via_validator_id = RAIL_STN_INVALID;
                    nj->entry_utc_ms     = req->reader_utc_ms;
                    nj->min_zone         = cur_zone;
                    nj->max_zone         = cur_zone;
                    nj->leg_count        = 1u;
                    nj->status           = 0u; /* OPEN */
                    if (rail_cl_is_uk_peak(req->reader_utc_ms, cur_zone)) {
                        nj->flags |= RAIL_CL_JRN_PEAK;
                    }
                    if (req->offline_degraded) nj->flags |= RAIL_CL_JRN_OFFLINE_TAP;
                    nj->primary_toc = (stn->sfo_toc < RAIL_UK_TOC_COUNT)
                                          ? stn->sfo_toc : RAIL_TOC_ELIZABETH;
                    day_bkt->has_open_journey = 1u;
                    day_bkt->open_journey_idx = nidx;
                    day_bkt->open_entry_media = (uint8_t)req->media;
                    day_bkt->has_open_dpan    = req->has_dpan_hash ? 1u : 0u;
                    if (req->has_dpan_hash) {
                        memcpy(day_bkt->open_entry_dpan_hash, req->dpan_hash, RAIL_CL_HASH_LEN);
                    }
                    out_res->active_journey = *nj;
                }
            }
        } else if (eff_dir == RAIL_CL_DIR_EXIT) {
            recalc_cap = true;
            if (day_bkt->has_open_journey && day_bkt->journey_count > 0u) {
                rail_cl_journey_t *oj = &day_bkt->journeys[day_bkt->open_journey_idx];
                bool pk    = (oj->flags & RAIL_CL_JRN_PEAK) != 0u;
                bool no_z1 = (oj->flags & RAIL_CL_JRN_AVOIDED_ZONE1) != 0u;
                /* Cross-Device Apple Pay / Google Pay / Physical Card PAR awareness (code 68) */
                {
                    bool media_diff = (day_bkt->open_entry_media != (uint8_t)req->media);
                    bool dpan_diff  = (day_bkt->has_open_dpan != 0u && req->has_dpan_hash &&
                                       !rail_ct_equal(day_bkt->open_entry_dpan_hash,
                                                      req->dpan_hash, RAIL_CL_HASH_LEN));
                    if (media_diff || dpan_diff) {
                        out_res->cross_device_mismatch = true;
                        out_res->uk_reject_code        = (uint8_t)RAIL_UK_GATE_WARN_CROSS_DEVICE;
                        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                                           "EXIT OK - USE SAME DEVICE (68)");
                        atomic_fetch_add_explicit(&ts->cross_device_warns, 1u, memory_order_relaxed);
                    }
                }
                oj->exit_station_id = stn->id;
                oj->exit_utc_ms     = req->reader_utc_ms;
                oj->status          = 1u; /* COMPLETE */
                if (cur_zone < oj->min_zone) oj->min_zone = cur_zone;
                if (cur_zone > oj->max_zone) oj->max_zone = cur_zone;
                if (impossible_travel) oj->flags |= RAIL_CL_JRN_IMPOSSIBLE_TRAVEL;
                if (req->offline_degraded) oj->flags |= RAIL_CL_JRN_OFFLINE_TAP;
                rail_cl__resolve_corridor_toc(oj->entry_station_id, oj->exit_station_id,
                                              &oj->corridor_id, &oj->primary_toc);
                oj->raw_fare_p = rail_cl_calc_leg_fare_p(oj->entry_station_id,
                                                         oj->exit_station_id, pk, no_z1);
                oj->ext_fare_p = (oj->max_zone > 2u && oj->min_zone <= 2u)
                                     ? (oj->raw_fare_p * 65) / 100 : oj->raw_fare_p;
                day_bkt->has_open_journey      = 0u;
                day_bkt->last_exit_utc_ms      = req->reader_utc_ms;
                day_bkt->last_exit_station_id  = stn->id;
                day_bkt->last_exit_journey_idx = day_bkt->open_journey_idx;
                out_res->tentative_leg_fare_p  = oj->raw_fare_p;
                out_res->osi_stitched          = (oj->flags & RAIL_CL_JRN_OSI_STITCHED) != 0u;
                out_res->pink_route_applied    = no_z1;
                out_res->active_journey        = *oj;
                rail_cl__build_jrn_row(req->par_hash, oj, oj->raw_fare_p, &jrn_row);
                persist_jrn = true;
            } else if (day_bkt->journey_count < RAIL_CL_MAX_CARD_JOURNEYS) {
                rail_cl_journey_t *uj  = &day_bkt->journeys[day_bkt->journey_count++];
                rail_cl_cap_band_t bnd = rail_cl_station_band(stn->id);
                bool               pk  = rail_cl_is_uk_peak(req->reader_utc_ms, cur_zone);
                memset(uj, 0, sizeof(*uj));
                uj->journey_id       = eng->next_journey_id++;
                uj->transit_day      = transit_day;
                uj->entry_station_id = RAIL_STN_INVALID;
                uj->exit_station_id  = stn->id;
                uj->via_validator_id = RAIL_STN_INVALID;
                uj->exit_utc_ms      = req->reader_utc_ms;
                uj->min_zone         = cur_zone;
                uj->max_zone         = cur_zone;
                uj->leg_count        = 1u;
                uj->status           = 2u; /* INCOMPLETE */
                uj->flags            = RAIL_CL_JRN_INCOMPLETE | (pk ? RAIL_CL_JRN_PEAK : 0u);
                uj->raw_fare_p       = pk ? rail_cl__cap_rules[bnd].max_fare_peak_p
                                          : rail_cl__cap_rules[bnd].max_fare_offpeak_p;
                rail_cl__resolve_corridor_toc(stn->id, stn->id, &uj->corridor_id, &uj->primary_toc);
                out_res->tentative_leg_fare_p = uj->raw_fare_p;
                out_res->active_journey       = *uj;
                rail_cl__build_jrn_row(req->par_hash, uj, uj->raw_fare_p, &jrn_row);
                persist_jrn = true;
            }
        }

        /* If a late offline tap modified an already-settled day, flag for retro delta EOD! */
        if (day_bkt->settled) {
            day_bkt->retro_dirty = true;
        }

        /* Advance anti-passback/velocity cursor monotonically (never rewound by late offline tap!) */
        if (req->reader_utc_ms >= card->last_tap_utc_ms) {
            card->last_tap_utc_ms     = req->reader_utc_ms;
            card->last_tap_station_id = stn->id;
            card->last_tap_dir        = (uint8_t)eff_dir;
        }

        /* Recompute 11-band caps ONLY when spend changed (EXIT/merge), serve cached on ENTRY! */
        if (recalc_cap) {
            rail_cl_cap_calc_t calc;
            if (rail_cl_compute_caps(day_bkt->journeys, day_bkt->journey_count,
                                     card, dow_mon0, &calc) == RAIL_OK) {
                rail_cl_cap_band_t db = (calc.winning_daily_band != RAIL_CL_CAP_NONE)
                                            ? calc.winning_daily_band : rail_cl_station_band(stn->id);
                rail_cl_cap_band_t wb = (calc.winning_weekly_band != RAIL_CL_CAP_NONE)
                                            ? calc.winning_weekly_band : db;
                rail_money_t wk_sp = 0;
                day_bkt->cached_daily_spend_p = calc.daily_capped_p;
                day_bkt->cached_daily_cap_p   = rail_cl__cap_rules[db].anytime_daily_cap_p;
                out_res->daily_spend_p        = calc.daily_capped_p;
                out_res->daily_cap_p          = day_bkt->cached_daily_cap_p;
                if (rail_add_i64(card->week_charged_elig_p, calc.weekly_capped_p, &wk_sp)) {
                    out_res->weekly_spend_p = wk_sp;
                }
                out_res->weekly_cap_p = rail_cl__cap_rules[wb].weekly_cap_p;
                if (!is_hotlisted && !req->offline_degraded && eff_dir == RAIL_CL_DIR_EXIT &&
                    (calc.daily_savings_p > 0 || calc.weekly_savings_p > 0)) {
                    out_res->barrier_code = RAIL_CL_BARRIER_GREEN_CAP_HIT;
                }
            }
        } else {
            rail_cl_cap_band_t db = rail_cl_station_band(stn->id);
            rail_money_t       wk_sp = 0;
            out_res->daily_spend_p = day_bkt->cached_daily_spend_p;
            out_res->daily_cap_p   = (day_bkt->cached_daily_cap_p > 0)
                                         ? day_bkt->cached_daily_cap_p
                                         : rail_cl__cap_rules[db].anytime_daily_cap_p;
            if (rail_add_i64(card->week_charged_elig_p, day_bkt->cached_daily_spend_p, &wk_sp)) {
                out_res->weekly_spend_p = wk_sp;
            }
            out_res->weekly_cap_p = rail_cl__cap_rules[db].weekly_cap_p;
        }
    }

    {
        uint8_t d = (uint8_t)out_res->decision;
        uint8_t b = (uint8_t)out_res->barrier_code;
        uint8_t u = out_res->uk_reject_code;
        (void)rail_cl__dedup_check_or_insert(eng, req->tap_id, &d, &b, &u, true);
    }
    rail_cl__build_tap_row(req, transit_day, out_res->decision, &tap_row);
    persist_tap = true;

    rail_mutex_unlock(&eng->state_mu);

post_unlock_persist:
    /* Run SQLite persistence strictly OUTSIDE state_mu so disk I/O never stalls gates! */
    if (eng->store && eng->store->is_open) {
        if (persist_tap) {
            rail_err_t perr = rail_store_tap_save(eng->store, &tap_row);
            if (perr != RAIL_OK && err == RAIL_OK) err = perr;
        }
        if (persist_jrn) {
            rail_err_t jerr = rail_store_cl_journey_save(eng->store, &jrn_row);
            if (jerr != RAIL_OK && err == RAIL_OK) err = jerr;
        }
    }

done_telemetry:
    rail_ctr_add(RAIL_CTR_CONTACTLESS_TAPS, 1u);
    rail_metric_record(RAIL_METRIC_TAP_GATE_END2END, t0);
    return err;
}

/* ========================================================================= */
/* I. OFFLINE STORE-AND-FORWARD BATCH SYNC (O(N log N) STACK INDEX SORT)     */
/* ========================================================================= */

/* Iterative bottom-up stable merge sort over 2 KiB stack uint16_t index array (zero malloc!) */
static void rail_cl__sort_tap_indices(const rail_cl_tap_req_t *taps,
                                      uint16_t *idx,
                                      uint16_t *tmp,
                                      size_t n)
{
    for (size_t i = 0u; i < n; ++i) idx[i] = (uint16_t)i;
    for (size_t width = 1u; width < n; width <<= 1u) {
        for (size_t left = 0u; left < n; left += (width << 1u)) {
            size_t mid   = left + width;
            size_t right = left + (width << 1u);
            size_t i = left, j, k = left;
            if (mid > n)   mid   = n;
            if (right > n) right = n;
            j = mid;
            while (i < mid && j < right) {
                if (taps[idx[i]].reader_utc_ms <= taps[idx[j]].reader_utc_ms) {
                    tmp[k++] = idx[i++];
                } else {
                    tmp[k++] = idx[j++];
                }
            }
            while (i < mid)   tmp[k++] = idx[i++];
            while (j < right) tmp[k++] = idx[j++];
        }
        memcpy(idx, tmp, n * sizeof(uint16_t));
    }
}

RAIL_DEF rail_err_t rail_cl_ingest_batch(
    rail_cl_engine_t *eng,
    const rail_cl_tap_req_t *taps,
    size_t tap_count,
    rail_arena_t *scratch_arena_or_null,
    rail_cl_batch_res_t *out_res)
{
    uint16_t idx[RAIL_CL_MAX_BATCH_TAPS];
    uint16_t tmp[RAIL_CL_MAX_BATCH_TAPS];
    (void)scratch_arena_or_null; /* O(N log N) 4 KiB stack index sort needs zero arena! */

    if (!eng || !eng->initialized || !out_res ||
        (tap_count > 0u && !taps) || tap_count > RAIL_CL_MAX_BATCH_TAPS) {
        return RAIL_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));

    if (tap_count == 0u) {
        out_res->latest_hotlist_version = rail_cl_hotlist_version(&eng->hotlist);
        return RAIL_OK;
    }

    rail_cl__sort_tap_indices(taps, idx, tmp, tap_count);

    for (size_t k = 0u; k < tap_count; ++k) {
        rail_cl_tap_req_t cur = taps[idx[k]];
        rail_cl_tap_res_t tres;
        rail_err_t        err;
        uint32_t          tday;
        bool              retro = false;

        cur.offline_degraded = true;
        tday = rail_cl_uk_transit_day(cur.reader_utc_ms, NULL);

        rail_mutex_lock(&eng->state_mu);
        {
            rail_cl_card_state_t *c = rail_cl__card_find_or_create(eng, cur.par_hash, false);
            if (c) {
                const rail_cl_day_bucket_t *b = rail_cl__card_find_day(c, tday, false);
                if ((b && b->settled) || (c->last_settled_day >= tday && tday > 0u)) {
                    retro = true;
                }
            }
        }
        rail_mutex_unlock(&eng->state_mu);

        err = rail_cl_process_tap(eng, &cur, &tres);
        if (err != RAIL_OK) {
            out_res->rejected_count++;
            continue;
        }
        if (tres.is_duplicate) {
            out_res->duplicate_count++;
        } else if (tres.decision == RAIL_CL_DECISION_DENY_INVALID_SIG ||
                   tres.decision == RAIL_CL_DECISION_DENY_INVALID_ODA) {
            out_res->rejected_count++;
        } else {
            out_res->accepted_count++;
            if (retro) out_res->retro_recalc_count++;
        }
    }

    {
        uint64_t hv = rail_cl_hotlist_version(&eng->hotlist);
        out_res->latest_hotlist_version = hv;
        out_res->hotlist_sync_required  = (hv > 0u);
    }
    return RAIL_OK;
}

/* ========================================================================= */
/* J. LOCK-FREE-I/O IDEMPOTENT 04:30 EOD, DEBT RECOVERY & DISPUTES           */
/* ========================================================================= */

static uint8_t rail_cl__dow_from_yyyymmdd(uint32_t yyyymmdd)
{
    int32_t  y = (int32_t)(yyyymmdd / 10000u);
    uint32_t m = (yyyymmdd / 100u) % 100u;
    uint32_t d = yyyymmdd % 100u;
    if (m < 1u || m > 12u || d < 1u || d > 31u) return 0u;
    return rail_cl__dow_mon0_from_days(rail_cl__days_from_civil(y, m, d));
}

typedef struct rail_cl__eod_work {
    size_t                    card_idx;
    size_t                    day_idx;
    uint8_t                   par_hash[RAIL_CL_HASH_LEN];
    uint8_t                   dpan_hash[RAIL_CL_HASH_LEN];
    bool                      has_dpan;
    bool                      is_retro;
    bool                      already_captured;
    bool                      newly_captured;
    bool                      was_settled_as_debt;
    uint8_t                   retro_attempt;
    rail_cl_scheme_t          scheme;
    rail_cl_cap_calc_t        calc;
    rail_money_t              prev_billed_final_p;
    rail_money_t              prev_billed_weekly_elig_p;
    rail_money_t              delta_capture_p;
    rail_money_t              prior_debt_p;
    rail_money_t              committed_psp_fee_p;
    uint32_t                  journey_count;
    uint32_t                  osi_count;
    uint32_t                  incomplete_count;
    uint32_t                  auto_comp_count;
    rail_cl_journey_t         journeys[RAIL_CL_MAX_CARD_JOURNEYS];
    /* Outcomes computed OUTSIDE state_mu */
    rail_err_t                capture_err;
    rail_cl_eod_capture_res_t cres;
    uint32_t                  attr_lines;
    bool                      commit_ok;
} rail_cl__eod_work_t;

RAIL_DEF RAIL_COLD rail_err_t rail_cl_run_eod_settle(
    rail_cl_engine_t *eng,
    uint32_t transit_day_yyyymmdd,
    const uint8_t *opt_par_filter_or_null,
    rail_cl_eod_capture_fn capture_fn,
    void *capture_ctx,
    uint64_t now_utc_ms,
    rail_cl_eod_report_t *out_report)
{
    uint8_t    dow_mon0;
    uint32_t   batch_seq;
    size_t     scan_pos = 0u;
    rail_err_t first_err = RAIL_OK;

    if (!eng || !eng->initialized || !capture_fn || !out_report || transit_day_yyyymmdd == 0u) {
        return RAIL_ERR_INVALID;
    }
    memset(out_report, 0, sizeof(*out_report));
    out_report->transit_day = transit_day_yyyymmdd;
    dow_mon0 = rail_cl__dow_from_yyyymmdd(transit_day_yyyymmdd);

    batch_seq = (uint32_t)(atomic_fetch_add_explicit(&eng->settlement_batch_seq, 1u,
                                                     memory_order_relaxed) + 1u);

    /* Process unsettled/retro-dirty cards in bounded stack chunks (ZERO malloc, ZERO I/O under lock!) */
    while (scan_pos < RAIL_CL_MAX_CARDS) {
        rail_cl__eod_work_t     chunk[RAIL_CL__EOD_CHUNK_SZ];
        size_t                  chunk_n = 0u;
        rail_cl_hotlist_delta_t hl_batch[RAIL_CL__EOD_CHUNK_SZ * 2u];
        size_t                  hl_batch_n = 0u;

        /* --- Phase A: Brief state_mu snapshot of up to 16 unsettled/retro-dirty cards --- */
        rail_mutex_lock(&eng->state_mu);
        while (scan_pos < RAIL_CL_MAX_CARDS && chunk_n < RAIL_CL__EOD_CHUNK_SZ) {
            size_t                ci   = scan_pos++;
            rail_cl_card_state_t *card = &eng->cards[ci];
            rail_cl_day_bucket_t *bkt  = NULL;
            size_t                bi   = 0u;

            if (!card->occupied) continue;
            if (opt_par_filter_or_null &&
                memcmp(card->par_hash, opt_par_filter_or_null, RAIL_CL_HASH_LEN) != 0) {
                continue;
            }
            for (bi = 0u; bi < RAIL_CL_DAY_BUCKETS; ++bi) {
                if (card->days[bi].transit_day == transit_day_yyyymmdd) {
                    bkt = &card->days[bi];
                    break;
                }
            }
            /* Strictly idempotent: skip clean settled days or in-flight days! */
            if (!bkt || bkt->journey_count == 0u ||
                (bkt->settled && !bkt->retro_dirty) || bkt->settling_in_flight) {
                continue;
            }

            {
                rail_cl__eod_work_t   *w        = &chunk[chunk_n];
                const rail_cl_debt_t  *cur_debt = rail_cl__debt_find_or_alloc(eng, card->par_hash, false);
                rail_money_t           exclude_p = 0;
                memset(w, 0, sizeof(*w));
                w->card_idx                  = ci;
                w->day_idx                   = bi;
                w->scheme                    = (card->scheme != RAIL_CL_SCHEME_UNKNOWN)
                                                   ? card->scheme : RAIL_CL_SCHEME_VISA;
                w->has_dpan                  = (card->has_last_dpan != 0u);
                w->is_retro                  = (bkt->settled && bkt->retro_dirty);
                w->already_captured          = bkt->capture_committed;
                w->was_settled_as_debt       = bkt->settled_as_debt;
                w->retro_attempt             = w->is_retro
                                                   ? (uint8_t)(128u + (bkt->retro_settle_seq & 0x7Fu))
                                                   : 0u;
                w->prev_billed_final_p       = bkt->billed_final_p;
                w->prev_billed_weekly_elig_p = bkt->billed_weekly_elig_p;
                w->committed_psp_fee_p       = bkt->committed_psp_fee_p;
                w->prior_debt_p              = (cur_debt && cur_debt->active) ? cur_debt->owed_pence : 0;
                w->journey_count             = bkt->journey_count;
                memcpy(w->par_hash, card->par_hash, RAIL_CL_HASH_LEN);
                if (w->has_dpan) memcpy(w->dpan_hash, card->last_dpan_hash, RAIL_CL_HASH_LEN);
                memcpy(w->journeys, bkt->journeys, bkt->journey_count * sizeof(rail_cl_journey_t));

                if (w->is_retro && !bkt->settled_as_debt && dow_mon0 < 7u) {
                    exclude_p = w->prev_billed_weekly_elig_p;
                }

                /* Finalize OPEN journeys inside snapshot (anchor auto-complete or max fare) */
                for (uint32_t ji = 0u; ji < w->journey_count; ++ji) {
                    rail_cl_journey_t *j = &w->journeys[ji];
                    if ((j->flags & RAIL_CL_JRN_OSI_STITCHED) != 0u) w->osi_count++;
                    if (j->status == 0u) {
                        if (ji + 1u < w->journey_count &&
                            w->journeys[ji + 1u].entry_station_id < RAIL_UK_STATION_COUNT &&
                            w->journeys[ji + 1u].entry_station_id != j->entry_station_id) {
                            bool pk    = (j->flags & RAIL_CL_JRN_PEAK) != 0u;
                            bool no_z1 = (j->flags & RAIL_CL_JRN_AVOIDED_ZONE1) != 0u;
                            j->exit_station_id = w->journeys[ji + 1u].entry_station_id;
                            j->exit_utc_ms     = rail_cl__sat_add_u64(j->entry_utc_ms,
                                                                      30u * RAIL_CL__MS_PER_MIN);
                            j->status          = 1u;
                            j->flags          |= RAIL_CL_JRN_AUTO_COMPLETED;
                            j->raw_fare_p      = rail_cl_calc_leg_fare_p(j->entry_station_id,
                                                                         j->exit_station_id, pk, no_z1);
                            j->ext_fare_p      = j->raw_fare_p;
                            rail_cl__resolve_corridor_toc(j->entry_station_id, j->exit_station_id,
                                                          &j->corridor_id, &j->primary_toc);
                            w->auto_comp_count++;
                        } else {
                            rail_cl_cap_band_t bnd = rail_cl_station_band(j->entry_station_id);
                            bool               pk  = (j->flags & RAIL_CL_JRN_PEAK) != 0u;
                            j->status     = 2u;
                            j->flags     |= RAIL_CL_JRN_INCOMPLETE;
                            j->raw_fare_p = pk ? rail_cl__cap_rules[bnd].max_fare_peak_p
                                               : rail_cl__cap_rules[bnd].max_fare_offpeak_p;
                            j->ext_fare_p = j->raw_fare_p;
                            w->incomplete_count++;
                        }
                    } else if ((j->flags & RAIL_CL_JRN_INCOMPLETE) != 0u) {
                        w->incomplete_count++;
                    }
                }

                rail_err_t cap_err = rail_cl__compute_caps(w->journeys, w->journey_count, card,
                                                            dow_mon0, exclude_p, &w->calc);
                if (cap_err != RAIL_OK) {
                    if (first_err == RAIL_OK) first_err = cap_err;
                    continue;
                }
                if (w->is_retro) {
                    if (!rail_sub_i64(w->calc.final_capture_p, w->prev_billed_final_p,
                                      &w->delta_capture_p)) {
                        if (first_err == RAIL_OK) first_err = RAIL_ERR_OVERFLOW;
                        continue;
                    }
                } else {
                    w->delta_capture_p = w->calc.final_capture_p;
                }
                bkt->settling_in_flight = true;
                chunk_n++;
            }
        }
        rail_mutex_unlock(&eng->state_mu);

        if (chunk_n == 0u) break;

        /* --- Phase B: External PSP capture_fn() & SQLite I/O strictly OUTSIDE state_mu! --- */
        for (size_t wi = 0u; wi < chunk_n; ++wi) {
            rail_cl__eod_work_t *w = &chunk[wi];
            if (w->delta_capture_p <= 0) {
                w->capture_err = RAIL_OK;
                w->commit_ok   = true;
                /* If retro reconciliation reduced an unpaid debt balance, sync Hotlist! */
                if (w->delta_capture_p < 0 && w->prior_debt_p > 0) {
                    rail_money_t credit_p = -w->delta_capture_p;
                    rail_cl_hotlist_delta_t d;
                    memset(&d, 0, sizeof(d));
                    if (w->prior_debt_p <= credit_p) {
                        d.op = (uint8_t)RAIL_CL_HL_OP_REMOVE;
                        memcpy(d.par_prefix, w->par_hash, RAIL_CL_PREFIX_LEN);
                        hl_batch[hl_batch_n++] = d;
                        if (w->has_dpan && !rail_cl__prefix_is_empty(w->dpan_hash)) {
                            memcpy(d.par_prefix, w->dpan_hash, RAIL_CL_PREFIX_LEN);
                            hl_batch[hl_batch_n++] = d;
                        }
                        if (eng->store && eng->store->is_open) {
                            rail_err_t serr = rail_store_hotlist_upsert(
                                eng->store, w->par_hash, (uint8_t)RAIL_CL_HL_NONE,
                                0, false, now_utc_ms, NULL);
                            if (serr != RAIL_OK && first_err == RAIL_OK) first_err = serr;
                        }
                    } else {
                        rail_money_t rem_debt = w->prior_debt_p - credit_p;
                        d.op         = (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE;
                        d.reason     = (uint8_t)RAIL_CL_HL_UNPAID_DEBT;
                        d.flags      = (uint8_t)RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS;
                        d.key_epoch  = 2026u;
                        d.debt_pence = rem_debt;
                        memcpy(d.par_prefix, w->par_hash, RAIL_CL_PREFIX_LEN);
                        hl_batch[hl_batch_n++] = d;
                        if (w->has_dpan && !rail_cl__prefix_is_empty(w->dpan_hash)) {
                            memcpy(d.par_prefix, w->dpan_hash, RAIL_CL_PREFIX_LEN);
                            hl_batch[hl_batch_n++] = d;
                        }
                        if (eng->store && eng->store->is_open) {
                            rail_err_t serr = rail_store_hotlist_upsert(
                                eng->store, w->par_hash, (uint8_t)RAIL_CL_HL_UNPAID_DEBT,
                                rem_debt, true, now_utc_ms, NULL);
                            if (serr != RAIL_OK && first_err == RAIL_OK) first_err = serr;
                        }
                    }
                }
                continue;
            }

            if (w->already_captured) {
                /* Capture already committed on a prior attempt -> skip PSP, retry persist ONLY! */
                w->capture_err        = RAIL_OK;
                w->cres.psp_fee_pence = w->committed_psp_fee_p;
            } else {
                rail_cl_eod_capture_req_t creq;
                memset(&creq, 0, sizeof(creq));
                memcpy(creq.par_hash, w->par_hash, RAIL_CL_HASH_LEN);
                if (rail_cl__make_eod_idem_key(eng, w->par_hash, transit_day_yyyymmdd,
                                               w->retro_attempt, creq.idempotency_key) != RAIL_OK) {
                    w->capture_err = RAIL_ERR_CRYPTO;
                    if (first_err == RAIL_OK) first_err = RAIL_ERR_CRYPTO;
                    continue;
                }
                creq.scheme           = w->scheme;
                creq.transit_day      = transit_day_yyyymmdd;
                creq.amount_pence     = w->delta_capture_p;
                creq.currency         = RAIL_CCY_GBP;
                creq.is_debt_recovery = false;
                creq.retry_attempt    = w->retro_attempt;

                w->capture_err = capture_fn(capture_ctx, &creq, &w->cres);
                /* A transport or storage error is not an issuer decline.
                 * Leave the day pending instead of recording passenger debt. */
                if (w->capture_err != RAIL_OK && w->capture_err != RAIL_ERR_HARD_DECLINE &&
                    w->capture_err != RAIL_ERR_SOFT_DECLINE) {
                    if (first_err == RAIL_OK) first_err = w->capture_err;
                    continue;
                }
                if (w->capture_err == RAIL_OK) w->newly_captured = true;
            }

            if (w->capture_err == RAIL_OK) {
                rail_err_t aerr = rail_cl__persist_attributions(
                    eng, batch_seq, w->journeys, w->journey_count,
                    w->delta_capture_p, w->cres.psp_fee_pence, now_utc_ms, &w->attr_lines);
                if (aerr != RAIL_OK) {
                    if (first_err == RAIL_OK) first_err = aerr;
                    w->commit_ok = false;
                } else {
                    w->commit_ok = true;
                    if (eng->store && eng->store->is_open) {
                        for (uint32_t ji = 0u; ji < w->journey_count; ++ji) {
                            rail_store_cl_journey_t jrow;
                            w->journeys[ji].status = 3u;
                            rail_cl__build_jrn_row(w->par_hash, &w->journeys[ji],
                                (ji == 0u) ? w->calc.final_capture_p : 0, &jrow);
                            aerr = rail_store_cl_journey_save(eng->store, &jrow);
                            if (aerr != RAIL_OK && first_err == RAIL_OK) first_err = aerr;
                        }
                    }
                }
            } else {
                /* Stage CUMULATIVE unpaid debt (prior_debt + delta_capture) into Hotlist! */
                bool                is_hard = (w->capture_err == RAIL_ERR_HARD_DECLINE);
                rail_cl_hl_reason_t reason  = is_hard ? RAIL_CL_HL_ISSUER_BLOCK : RAIL_CL_HL_UNPAID_DEBT;
                uint8_t             hflags  = (uint8_t)(RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS |
                                                        (is_hard ? RAIL_CL_HL_FLAG_HARD_BLOCK : 0u));
                rail_money_t        cumul_debt_p = w->prior_debt_p;
                rail_cl_hotlist_delta_t d;
                rail_cl__sat_add_i64(&cumul_debt_p, w->delta_capture_p);
                memset(&d, 0, sizeof(d));
                d.op         = (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE;
                d.reason     = (uint8_t)reason;
                d.flags      = hflags;
                d.key_epoch  = 2026u;
                d.debt_pence = cumul_debt_p;
                memcpy(d.par_prefix, w->par_hash, RAIL_CL_PREFIX_LEN);
                hl_batch[hl_batch_n++] = d;
                if (w->has_dpan && !rail_cl__prefix_is_empty(w->dpan_hash)) {
                    memcpy(d.par_prefix, w->dpan_hash, RAIL_CL_PREFIX_LEN);
                    hl_batch[hl_batch_n++] = d;
                }
                if (eng->store && eng->store->is_open) {
                    rail_err_t serr = rail_store_hotlist_upsert(
                        eng->store, w->par_hash, (uint8_t)reason,
                        cumul_debt_p, true, now_utc_ms, NULL);
                    if (serr != RAIL_OK && first_err == RAIL_OK) first_err = serr;
                    for (uint32_t ji = 0u; ji < w->journey_count; ++ji) {
                        rail_store_cl_journey_t jrow;
                        w->journeys[ji].status = 4u;
                        rail_cl__build_jrn_row(w->par_hash, &w->journeys[ji],
                            (ji == 0u) ? w->calc.final_capture_p : 0, &jrow);
                        serr = rail_store_cl_journey_save(eng->store, &jrow);
                        if (serr != RAIL_OK && first_err == RAIL_OK) first_err = serr;
                    }
                }
                w->commit_ok = true;
            }
        }

        /* Apply ALL hotlist updates in ONE single 192 KiB copy + RCU flip! */
        if (hl_batch_n > 0u) {
            rail_err_t herr = rail_cl_hotlist_apply_batch(&eng->hotlist, hl_batch, hl_batch_n,
                                                          now_utc_ms, NULL);
            if (herr != RAIL_OK && first_err == RAIL_OK) first_err = herr;
        }

        /* --- Phase C: Brief state_mu commit ONLY after capture & persistence succeeded --- */
        rail_mutex_lock(&eng->state_mu);
        for (size_t wi = 0u; wi < chunk_n; ++wi) {
            rail_cl__eod_work_t  *w    = &chunk[wi];
            rail_cl_card_state_t *card = &eng->cards[w->card_idx];
            rail_cl_day_bucket_t *bkt  = &card->days[w->day_idx];

            bkt->settling_in_flight = false;
            if (!w->commit_ok) {
                /* If capture succeeded but persistence failed, freeze snapshot & mark
                 * capture_committed so a retry NEVER double-charges the card! */
                if (w->newly_captured) {
                    memcpy(bkt->journeys, w->journeys, w->journey_count * sizeof(rail_cl_journey_t));
                    bkt->has_open_journey    = 0u;
                    bkt->capture_committed   = true;
                    bkt->committed_psp_fee_p = w->cres.psp_fee_pence;
                    /* Keep the previous bill until persistence succeeds. A
                     * retro retry still needs it to reconstruct the delta. */
                }
                continue;
            }

            memcpy(bkt->journeys, w->journeys, w->journey_count * sizeof(rail_cl_journey_t));
            bkt->has_open_journey    = 0u;
            bkt->settled             = true;
            bkt->retro_dirty         = false;
            bkt->capture_committed   = false;
            bkt->committed_psp_fee_p = 0;
            bkt->billed_final_p      = w->calc.final_capture_p;
            if (w->is_retro) bkt->retro_settle_seq++;
            if (transit_day_yyyymmdd > card->last_settled_day) {
                card->last_settled_day = transit_day_yyyymmdd;
            }

            out_report->cards_settled++;
            out_report->journeys_stitched       += w->journey_count;
            out_report->osi_stitches            += w->osi_count;
            out_report->incomplete_journeys     += w->incomplete_count;
            out_report->auto_completed_journeys += w->auto_comp_count;
            rail_cl__sat_add_i64(&out_report->total_raw_fare_p, w->calc.raw_eligible_p);
            rail_cl__sat_add_i64(&out_report->total_daily_cap_savings_p, w->calc.daily_savings_p);
            rail_cl__sat_add_i64(&out_report->total_weekly_cap_savings_p, w->calc.weekly_savings_p);
            rail_cl__sat_add_i64(&out_report->total_max_fare_p, w->calc.max_fare_p);

            if (w->capture_err == RAIL_OK) {
                /* Advance Mon-Sun weekly cap ledger by exact paid delta ONLY (not unpaid debt!) */
                if (!w->was_settled_as_debt) {
                    rail_money_t delta_elig = 0;
                    if (rail_sub_i64(w->calc.weekly_capped_p, w->prev_billed_weekly_elig_p, &delta_elig)) {
                        if (dow_mon0 < 7u) {
                            card->daily_eligible_p[dow_mon0] = w->calc.weekly_capped_p;
                            card->daily_zone_mask[dow_mon0] |= w->calc.zones_mask;
                        }
                        rail_cl__sat_add_i64(&card->week_charged_elig_p, delta_elig);
                        if (card->week_charged_elig_p < 0) card->week_charged_elig_p = 0;
                        bkt->billed_weekly_elig_p = w->calc.weekly_capped_p;
                    }
                    bkt->settled_as_debt = false;
                }
                if (w->delta_capture_p < 0 && w->prior_debt_p > 0) {
                    rail_cl_debt_t *debt = rail_cl__debt_find_or_alloc(eng, w->par_hash, false);
                    rail_money_t    cred = -w->delta_capture_p;
                    if (debt && debt->active && !debt->in_flight) {
                        if (debt->owed_pence <= cred) {
                            debt->owed_pence = 0;
                            debt->active     = false;
                            bkt->settled_as_debt = false;
                            atomic_fetch_sub_explicit(&eng->active_debts_count, 1u, memory_order_relaxed);
                        } else {
                            debt->owed_pence -= cred;
                        }
                    }
                }
                if (!w->is_retro) {
                    atomic_fetch_add_explicit(&eng->stat_total_cap_savings_p,
                        (uint64_t)(w->calc.daily_savings_p + w->calc.weekly_savings_p),
                        memory_order_relaxed);
                }

                for (uint32_t ji = 0u; ji < bkt->journey_count; ++ji) {
                    bkt->journeys[ji].status = bkt->settled_as_debt ? 4u : 3u;
                }
                out_report->captures_succeeded++;
                out_report->attributions_persisted += w->attr_lines;
                if (w->delta_capture_p > 0) {
                    rail_cl__sat_add_i64(&out_report->total_captured_p, w->delta_capture_p);
                }
            } else {
                bool            is_hard = (w->capture_err == RAIL_ERR_HARD_DECLINE);
                rail_cl_debt_t *debt    = rail_cl__debt_find_or_alloc(eng, w->par_hash, true);
                bkt->settled_as_debt    = true;
                if (is_hard) out_report->captures_hard_declined++;
                else         out_report->captures_soft_declined++;
                rail_cl__sat_add_i64(&out_report->total_hotlisted_debt_p, w->delta_capture_p);

                if (debt) {
                    uint8_t  max_r    = is_hard ? 0u
                                                : ((w->scheme == RAIL_CL_SCHEME_MASTERCARD)
                                                       ? RAIL_CL_MC_MAX_RETRIES : RAIL_CL_VISA_MAX_RETRIES);
                    uint64_t win_days = is_hard ? 0u
                                                : ((w->scheme == RAIL_CL_SCHEME_MASTERCARD)
                                                       ? RAIL_CL_MC_RETRY_DAYS : RAIL_CL_VISA_RETRY_DAYS);
                    debt->is_hard_declined = is_hard;
                    debt->scheme           = w->scheme;
                    debt->has_dpan_hash    = w->has_dpan;
                    if (w->has_dpan) memcpy(debt->dpan_hash, w->dpan_hash, RAIL_CL_HASH_LEN);
                    debt->origin_transit_day    = transit_day_yyyymmdd;
                    rail_cl__sat_add_i64(&debt->owed_pence, w->delta_capture_p);
                    debt->max_retries           = max_r;
                    debt->first_failed_utc_ms   = now_utc_ms;
                    debt->last_attempt_utc_ms   = now_utc_ms;
                    debt->next_retry_utc_ms     = is_hard ? 0u : rail_cl__sat_add_u64(now_utc_ms, RAIL_CL__MS_PER_DAY);
                    debt->window_expires_utc_ms = rail_cl__sat_add_u64(now_utc_ms, win_days * RAIL_CL__MS_PER_DAY);
                    debt->corridor_id           = w->journeys[0].corridor_id;
                    debt->primary_toc           = w->journeys[0].primary_toc;
                    debt->origin_station_id     = w->journeys[0].entry_station_id;
                    debt->dest_station_id       = w->journeys[0].exit_station_id;
                    memcpy(debt->last_decline_code, w->cres.decline_code, sizeof(debt->last_decline_code));
                }
                for (uint32_t ji = 0u; ji < bkt->journey_count; ++ji) bkt->journeys[ji].status = 4u;
            }
        }
        rail_mutex_unlock(&eng->state_mu);
    }

    return first_err;
}

/* Executes ONE snapshotted debt capture completely OUTSIDE state_mu, then commits under lock */
static rail_err_t rail_cl__attempt_debt_unlocked(rail_cl_engine_t *eng,
                                                 size_t debt_idx,
                                                 const rail_cl_debt_t *snap,
                                                 rail_cl_eod_capture_fn capture_fn,
                                                 void *capture_ctx,
                                                 uint64_t now_utc_ms,
                                                 rail_money_t *out_cleared_p)
{
    rail_cl_eod_capture_req_t creq;
    rail_cl_eod_capture_res_t cres;
    rail_err_t                cerr, post_err = RAIL_OK;
    uint8_t                   next_attempt = (uint8_t)(snap->retry_count + 1u);

    memset(&creq, 0, sizeof(creq));
    memset(&cres, 0, sizeof(cres));
    memcpy(creq.par_hash, snap->par_hash, RAIL_CL_HASH_LEN);
    cerr = rail_cl__make_eod_idem_key(eng, snap->par_hash, snap->origin_transit_day,
                                      next_attempt, creq.idempotency_key);
    if (cerr != RAIL_OK) {
        rail_mutex_lock(&eng->state_mu);
        eng->debts[debt_idx].in_flight = false;
        rail_mutex_unlock(&eng->state_mu);
        return cerr;
    }
    creq.scheme           = snap->scheme;
    creq.transit_day      = snap->origin_transit_day;
    creq.amount_pence     = snap->owed_pence;
    creq.currency         = RAIL_CCY_GBP;
    creq.is_debt_recovery = true;
    creq.retry_attempt    = next_attempt;

    cerr = capture_fn(capture_ctx, &creq, &cres);
    if (cerr == RAIL_OK) {
        rail_cl_journey_t       synth;
        rail_cl_hotlist_delta_t rem[2];
        size_t                  rem_n = 0u;

        memset(&synth, 0, sizeof(synth));
        synth.corridor_id      = snap->corridor_id;
        synth.primary_toc      = snap->primary_toc;
        synth.entry_station_id = (snap->origin_station_id < RAIL_UK_STATION_COUNT)
                                     ? snap->origin_station_id : RAIL_STN_PAD;
        synth.exit_station_id  = (snap->dest_station_id < RAIL_UK_STATION_COUNT)
                                     ? snap->dest_station_id : RAIL_STN_RDG;
        synth.raw_fare_p       = snap->owed_pence;

        post_err = rail_cl__persist_attributions(
            eng,
            (uint32_t)atomic_load_explicit(&eng->settlement_batch_seq, memory_order_relaxed),
            &synth, 1u, snap->owed_pence, cres.psp_fee_pence, now_utc_ms, NULL);
        if (post_err == RAIL_OK) {
            memset(rem, 0, sizeof(rem));
            rem[rem_n].op = (uint8_t)RAIL_CL_HL_OP_REMOVE;
            memcpy(rem[rem_n].par_prefix, snap->par_hash, RAIL_CL_PREFIX_LEN);
            rem_n++;
            if (snap->has_dpan_hash && !rail_cl__prefix_is_empty(snap->dpan_hash)) {
                rem[rem_n].op = (uint8_t)RAIL_CL_HL_OP_REMOVE;
                memcpy(rem[rem_n].par_prefix, snap->dpan_hash, RAIL_CL_PREFIX_LEN);
                rem_n++;
            }
            post_err = rail_cl_hotlist_apply_batch(&eng->hotlist, rem, rem_n, now_utc_ms, NULL);
        }
        if (post_err == RAIL_OK && eng->store && eng->store->is_open) {
            post_err = rail_store_hotlist_upsert(eng->store, snap->par_hash,
                                                 (uint8_t)RAIL_CL_HL_NONE, 0,
                                                 false, now_utc_ms, NULL);
        }

        rail_mutex_lock(&eng->state_mu);
        eng->debts[debt_idx].in_flight           = false;
        eng->debts[debt_idx].last_attempt_utc_ms = now_utc_ms;
        eng->debts[debt_idx].retry_count         = next_attempt;
        if (post_err == RAIL_OK) {
            if (out_cleared_p) *out_cleared_p = snap->owed_pence;
            eng->debts[debt_idx].active     = false;
            eng->debts[debt_idx].owed_pence = 0;
            atomic_fetch_sub_explicit(&eng->active_debts_count, 1u, memory_order_relaxed);
            atomic_fetch_add_explicit(&eng->stat_debts_cleared, 1u, memory_order_relaxed);
        }
        rail_mutex_unlock(&eng->state_mu);
        return post_err;
    }

    /* Failed retry: update hotlist reason if hard-declined or exhausted */
    {
        bool hard      = (cerr == RAIL_ERR_HARD_DECLINE);
        bool exhausted = (!hard && (next_attempt >= snap->max_retries ||
                                    now_utc_ms >= snap->window_expires_utc_ms));
        if (hard || exhausted) {
            rail_cl_hl_reason_t nr = hard ? RAIL_CL_HL_ISSUER_BLOCK : RAIL_CL_HL_EXPIRED_RETRY;
            uint8_t             nf = (uint8_t)(RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS |
                                               (hard ? RAIL_CL_HL_FLAG_HARD_BLOCK : 0u));
            post_err = rail_cl_hotlist_upsert(&eng->hotlist, snap->par_hash, nr,
                                              snap->owed_pence, nf, 2026u, now_utc_ms, NULL);
            if (post_err == RAIL_OK && eng->store && eng->store->is_open) {
                post_err = rail_store_hotlist_upsert(eng->store, snap->par_hash, (uint8_t)nr,
                                                     snap->owed_pence, true, now_utc_ms, NULL);
            }
        }
        rail_mutex_lock(&eng->state_mu);
        eng->debts[debt_idx].in_flight           = false;
        eng->debts[debt_idx].last_attempt_utc_ms = now_utc_ms;
        eng->debts[debt_idx].retry_count         = next_attempt;
        if (hard) {
            eng->debts[debt_idx].is_hard_declined  = true;
            eng->debts[debt_idx].next_retry_utc_ms = 0u;
        } else if (exhausted) {
            eng->debts[debt_idx].next_retry_utc_ms = 0u;
        } else {
            eng->debts[debt_idx].next_retry_utc_ms =
                rail_cl__sat_add_u64(now_utc_ms, (uint64_t)(next_attempt + 1u) * RAIL_CL__MS_PER_DAY);
        }
        rail_mutex_unlock(&eng->state_mu);
    }
    return (post_err != RAIL_OK) ? post_err : cerr;
}

RAIL_DEF rail_err_t rail_cl_run_debt_recovery(
    rail_cl_engine_t *eng,
    rail_cl_eod_capture_fn capture_fn,
    void *capture_ctx,
    uint64_t now_utc_ms,
    uint32_t *out_recovered,
    uint32_t *out_exhausted)
{
    uint32_t rec = 0u, exh = 0u;
    if (!eng || !eng->initialized || !capture_fn) return RAIL_ERR_INVALID;

    for (size_t i = 0u; i < RAIL_CL_MAX_DEBTS; ++i) {
        rail_cl_debt_t snap;
        bool           run = false;

        rail_mutex_lock(&eng->state_mu);
        {
            rail_cl_debt_t *d = &eng->debts[i];
            if (d->active && !d->in_flight && !d->is_hard_declined &&
                d->next_retry_utc_ms > 0u && now_utc_ms >= d->next_retry_utc_ms) {
                if (d->retry_count >= d->max_retries || now_utc_ms > d->window_expires_utc_ms) {
                    d->next_retry_utc_ms = 0u;
                    exh++;
                } else {
                    d->in_flight = true;
                    snap         = *d;
                    run          = true;
                }
            }
        }
        rail_mutex_unlock(&eng->state_mu);

        if (run) {
            rail_err_t rerr = rail_cl__attempt_debt_unlocked(eng, i, &snap, capture_fn,
                                                             capture_ctx, now_utc_ms, NULL);
            if (rerr == RAIL_OK) {
                rec++;
            } else {
                rail_mutex_lock(&eng->state_mu);
                if (eng->debts[i].next_retry_utc_ms == 0u) exh++;
                rail_mutex_unlock(&eng->state_mu);
            }
        }
    }

    if (out_recovered) *out_recovered = rec;
    if (out_exhausted) *out_exhausted = exh;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_cl_clear_debt(
    rail_cl_engine_t *eng,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    rail_cl_eod_capture_fn capture_fn,
    void *capture_ctx,
    uint64_t now_utc_ms,
    rail_money_t *out_cleared_p)
{
    rail_cl_debt_t snap;
    size_t         found_idx = RAIL_CL_MAX_DEBTS;

    if (!eng || !eng->initialized || !par_hash || !capture_fn) return RAIL_ERR_INVALID;
    if (out_cleared_p) *out_cleared_p = 0;

    rail_mutex_lock(&eng->state_mu);
    for (size_t i = 0u; i < RAIL_CL_MAX_DEBTS; ++i) {
        if (eng->debts[i].active &&
            memcmp(eng->debts[i].par_hash, par_hash, RAIL_CL_HASH_LEN) == 0) {
            if (eng->debts[i].in_flight) {
                rail_mutex_unlock(&eng->state_mu);
                return RAIL_ERR_CONFLICT;
            }
            eng->debts[i].in_flight = true;
            snap                    = eng->debts[i];
            found_idx               = i;
            break;
        }
    }
    rail_mutex_unlock(&eng->state_mu);

    if (found_idx == RAIL_CL_MAX_DEBTS) return RAIL_ERR_NOT_FOUND;
    return rail_cl__attempt_debt_unlocked(eng, found_idx, &snap, capture_fn,
                                          capture_ctx, now_utc_ms, out_cleared_p);
}

RAIL_DEF rail_err_t rail_cl_submit_dispute(
    rail_cl_engine_t *eng,
    const uint8_t par_hash[RAIL_CL_HASH_LEN],
    uint32_t transit_day_yyyymmdd,
    uint64_t journey_id,
    const char *supplied_crs,
    bool is_missing_exit,
    uint64_t now_utc_ms,
    rail_money_t *out_refund_p)
{
    const rail_uk_station_t *sup_stn;
    rail_cl_card_state_t    *card;
    rail_cl_day_bucket_t    *bkt;
    rail_cl_journey_t       *target = NULL;
    uint32_t                 cur_day, cur_month;
    int64_t                  cur_days_i, jrn_days_i;
    uint8_t                  dow_mon0;
    rail_cl_cap_calc_t       before_calc, after_calc;
    rail_money_t             refund = 0;
    bool                     clear_hotlist = false;
    bool                     update_hotlist = false;
    bool                     debt_has_dpan = false;
    bool                     debt_is_hard  = false;
    bool                     persist_jrn   = false;
    rail_money_t             updated_debt_p = 0;
    uint8_t                  debt_dpan[RAIL_CL_HASH_LEN];
    rail_store_cl_journey_t  jrn_row;
    rail_err_t               err = RAIL_OK;

    if (!eng || !eng->initialized || !par_hash || !supplied_crs || !out_refund_p ||
        now_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }
    *out_refund_p = 0;
    sup_stn = rail_uk_find_station_by_crs(supplied_crs);
    if (!sup_stn) return RAIL_ERR_INVALID;

    /* Strict civil calendar validation on transit_day_yyyymmdd (rejects Feb 30, month 13, etc.) */
    {
        uint32_t jy = transit_day_yyyymmdd / 10000u;
        uint32_t jm = (transit_day_yyyymmdd / 100u) % 100u;
        uint32_t jd = transit_day_yyyymmdd % 100u;
        if (jy < 1970u || jy > 9999u || jm < 1u || jm > 12u || jd < 1u || jd > 31u) {
            return RAIL_ERR_INVALID;
        }
        jrn_days_i = rail_cl__days_from_civil((int32_t)jy, jm, jd);
        if (rail_cl__yyyymmdd_from_days(jrn_days_i) != transit_day_yyyymmdd) {
            return RAIL_ERR_INVALID;
        }
    }

    cur_day    = rail_cl_uk_transit_day(now_utc_ms, NULL);
    cur_month  = cur_day / 100u;
    cur_days_i = rail_cl__days_from_civil((int32_t)(cur_day / 10000u),
                                          (cur_day / 100u) % 100u, cur_day % 100u);
    /* Reject future dates AND disputes older than 8 weeks (56 days) */
    if (jrn_days_i > cur_days_i) return RAIL_ERR_INVALID;
    if (cur_days_i - jrn_days_i > (int64_t)RAIL_CL_DISPUTE_WINDOW_DAYS) return RAIL_ERR_DENIED;

    rail_mutex_lock(&eng->state_mu);
    card = rail_cl__card_find_or_create(eng, par_hash, false);
    if (!card) { err = RAIL_ERR_NOT_FOUND; goto out_unlock; }

    bkt = rail_cl__card_find_day(card, transit_day_yyyymmdd, false);
    if (!bkt) { err = RAIL_ERR_NOT_FOUND; goto out_unlock; }
    if (bkt->settling_in_flight || bkt->capture_committed) { err = RAIL_ERR_CONFLICT; goto out_unlock; }

    if (card->dispute_month_yyyymm != cur_month) {
        card->dispute_month_yyyymm = cur_month;
        card->disputes_this_month  = 0u;
    }
    if (card->disputes_this_month >= RAIL_CL_DISPUTE_MAX_MONTH) {
        err = RAIL_ERR_RATE_LIMIT;
        goto out_unlock;
    }

    for (uint32_t i = 0u; i < bkt->journey_count; ++i) {
        rail_cl_journey_t *cand = &bkt->journeys[i];
        if (cand->journey_id == journey_id &&
            cand->transit_day == transit_day_yyyymmdd &&
            (cand->flags & RAIL_CL_JRN_INCOMPLETE) != 0u) {
            /* Verify requested missing endpoint actually matches the incomplete side */
            bool endpoint_ok = is_missing_exit
                                   ? (cand->exit_station_id == RAIL_STN_INVALID)
                                   : (cand->entry_station_id == RAIL_STN_INVALID);
            if (!endpoint_ok) { err = RAIL_ERR_INVALID; goto out_unlock; }
            target = cand;
            break;
        }
    }
    if (!target) { err = RAIL_ERR_NOT_FOUND; goto out_unlock; }

    dow_mon0 = rail_cl__dow_from_yyyymmdd(transit_day_yyyymmdd);
    {
        const rail_money_t exclude_p = (dow_mon0 < 7u && bkt->settled && !bkt->settled_as_debt)
            ? card->daily_eligible_p[dow_mon0] : 0;
        rail_cl_journey_t saved_target = *target;

        err = rail_cl__compute_caps(bkt->journeys, bkt->journey_count, card,
                                    dow_mon0, exclude_p, &before_calc);
        if (err != RAIL_OK) goto out_unlock;

        {
            bool    pk    = (target->flags & RAIL_CL_JRN_PEAK) != 0u;
            bool    no_z1 = (target->flags & RAIL_CL_JRN_AVOIDED_ZONE1) != 0u;
            uint8_t sz    = rail_cl__effective_zone(sup_stn->id);
            if (is_missing_exit) target->exit_station_id  = sup_stn->id;
            else                 target->entry_station_id = sup_stn->id;
            if (sz < target->min_zone) target->min_zone = sz;
            if (sz > target->max_zone) target->max_zone = sz;
            target->flags &= ~(uint32_t)RAIL_CL_JRN_INCOMPLETE;
            target->flags |= RAIL_CL_JRN_DISPUTED_FIXED;
            target->status = bkt->settled_as_debt ? 4u : 3u;
            target->raw_fare_p = rail_cl_calc_leg_fare_p(target->entry_station_id,
                                                         target->exit_station_id, pk, no_z1);
            target->ext_fare_p = target->raw_fare_p;
            rail_cl__resolve_corridor_toc(target->entry_station_id, target->exit_station_id,
                                          &target->corridor_id, &target->primary_toc);
        }

        err = rail_cl__compute_caps(bkt->journeys, bkt->journey_count, card,
                                    dow_mon0, exclude_p, &after_calc);
        if (err != RAIL_OK) {
            *target = saved_target;
            goto out_unlock;
        }

        if (before_calc.final_capture_p > after_calc.final_capture_p) {
            if (!rail_sub_i64(before_calc.final_capture_p, after_calc.final_capture_p, &refund)) {
                *target = saved_target;
                err = RAIL_ERR_OVERFLOW;
                goto out_unlock;
            }
        }
    }

    /* Update weekly ledger ONLY on PAID (non-debt) settled days! */
    if (dow_mon0 < 7u && bkt->settled && !bkt->settled_as_debt &&
        after_calc.weekly_capped_p > before_calc.weekly_capped_p) {
        rail_money_t delta_elig = after_calc.weekly_capped_p - before_calc.weekly_capped_p;
        rail_cl__sat_add_i64(&card->daily_eligible_p[dow_mon0], delta_elig);
        rail_cl__sat_add_i64(&card->week_charged_elig_p, delta_elig);
        bkt->billed_weekly_elig_p = card->daily_eligible_p[dow_mon0];
    }
    bkt->billed_final_p = after_calc.final_capture_p;

    /* Reduce or clear active debt if this incomplete max fare was the unpaid balance */
    if (refund > 0) {
        rail_cl_debt_t *debt = rail_cl__debt_find_or_alloc(eng, par_hash, false);
        if (debt && debt->active && !debt->in_flight) {
            debt_has_dpan = debt->has_dpan_hash;
            debt_is_hard  = debt->is_hard_declined;
            if (debt_has_dpan) memcpy(debt_dpan, debt->dpan_hash, RAIL_CL_HASH_LEN);
            if (debt->owed_pence <= refund) {
                debt->owed_pence     = 0;
                debt->active         = false;
                bkt->settled_as_debt = false;
                target->status       = 3u;
                clear_hotlist        = true;
                atomic_fetch_sub_explicit(&eng->active_debts_count, 1u, memory_order_relaxed);
            } else {
                debt->owed_pence -= refund;
                updated_debt_p    = debt->owed_pence;
                update_hotlist    = true;
            }
        }
    }

    rail_cl__build_jrn_row(par_hash, target, after_calc.final_capture_p, &jrn_row);
    persist_jrn = true;

    card->disputes_this_month++;
    *out_refund_p = refund;

out_unlock:
    rail_mutex_unlock(&eng->state_mu);

    if (err == RAIL_OK && persist_jrn && eng->store && eng->store->is_open) {
        err = rail_store_cl_journey_save(eng->store, &jrn_row);
    }

    if (err == RAIL_OK && (clear_hotlist || update_hotlist)) {
        rail_cl_hotlist_delta_t d[2];
        size_t                  dn = 0u;
        memset(d, 0, sizeof(d));
        if (clear_hotlist) {
            d[dn].op = (uint8_t)RAIL_CL_HL_OP_REMOVE;
            memcpy(d[dn].par_prefix, par_hash, RAIL_CL_PREFIX_LEN);
            dn++;
            if (debt_has_dpan && !rail_cl__prefix_is_empty(debt_dpan)) {
                d[dn].op = (uint8_t)RAIL_CL_HL_OP_REMOVE;
                memcpy(d[dn].par_prefix, debt_dpan, RAIL_CL_PREFIX_LEN);
                dn++;
            }
            err = rail_cl_hotlist_apply_batch(&eng->hotlist, d, dn, now_utc_ms, NULL);
            if (err == RAIL_OK && eng->store && eng->store->is_open) {
                err = rail_store_hotlist_upsert(eng->store, par_hash, (uint8_t)RAIL_CL_HL_NONE,
                                                0, false, now_utc_ms, NULL);
            }
        } else {
            uint8_t hflags = (uint8_t)(RAIL_CL_HL_FLAG_ALLOW_EXIT_ALWAYS |
                                       (debt_is_hard ? RAIL_CL_HL_FLAG_HARD_BLOCK : 0u));
            uint8_t reason = (uint8_t)(debt_is_hard ? RAIL_CL_HL_ISSUER_BLOCK : RAIL_CL_HL_UNPAID_DEBT);
            d[dn].op = (uint8_t)RAIL_CL_HL_OP_ADD_OR_UPDATE;
            d[dn].reason = reason;
            d[dn].flags  = hflags;
            d[dn].debt_pence = updated_debt_p;
            memcpy(d[dn].par_prefix, par_hash, RAIL_CL_PREFIX_LEN);
            dn++;
            if (debt_has_dpan && !rail_cl__prefix_is_empty(debt_dpan)) {
                d[dn] = d[0];
                memcpy(d[dn].par_prefix, debt_dpan, RAIL_CL_PREFIX_LEN);
                dn++;
            }
            err = rail_cl_hotlist_apply_batch(&eng->hotlist, d, dn, now_utc_ms, NULL);
            if (err == RAIL_OK && eng->store && eng->store->is_open) {
                err = rail_store_hotlist_upsert(eng->store, par_hash, reason,
                                                updated_debt_p, true, now_utc_ms, NULL);
            }
        }
    }
    return err;
}

/* ========================================================================= */
/* K. MULTI-MEDIA UK GATELINE: EMERGENCY EVAC, ITSO RFID, AZTEC/CCST, TVM    */
/* ========================================================================= */

RAIL_DEF void rail_cl_set_emergency_evac(rail_cl_engine_t *eng, bool active)
{
    if (!eng) return;
    atomic_store_explicit(&eng->emergency_evac_open, active, memory_order_release);
}

static bool rail_cl__validate_isrn(const char *isrn)
{
    size_t len;
    if (!isrn) return false;
    len = strlen(isrn);
    if (len < 16u || len > 18u) return false;
    for (size_t i = 0u; i < len; ++i) {
        if (isrn[i] < '0' || isrn[i] > '9') return false;
    }
    if (len == 18u && !rail_luhn_check(isrn, len)) return false;
    return true;
}

static bool rail_cl__valid_ipe_type(rail_cl_itso_ipe_t t)
{
    return (t == RAIL_ITSO_IPE_TYP14 || t == RAIL_ITSO_IPE_TYP16 ||
            t == RAIL_ITSO_IPE_TYP22 || t == RAIL_ITSO_IPE_TYP23 ||
            t == RAIL_ITSO_IPE_TYP24);
}

RAIL_DEF rail_err_t rail_cl_itso_queue_action(
    rail_cl_engine_t *eng,
    const rail_cl_itso_action_t *action)
{
    rail_cl_itso_action_t *free_slot  = NULL;
    rail_cl_itso_action_t *evict_slot = NULL;

    if (!eng || !eng->initialized || !action ||
        !rail_cl__validate_isrn(action->isrn) ||
        !rail_cl__valid_ipe_type(action->ipe_type) ||
        action->fare_pence < 0 ||
        action->valid_until_utc_ms <= action->valid_from_utc_ms ||
        action->valid_until_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }
    if (action->origin_crs[0] != '\0' || action->dest_crs[0] != '\0') {
        if (!rail_uk_find_station_by_crs(action->origin_crs) ||
            !rail_uk_find_station_by_crs(action->dest_crs)) {
            return RAIL_ERR_INVALID;
        }
    }
    rail_mutex_lock(&eng->state_mu);
    for (size_t i = 0u; i < RAIL_CL_MAX_ITSO_ACTIONS; ++i) {
        rail_cl_itso_action_t *s = &eng->itso_actions[i];
        if (s->occupied) {
            if (strcmp(s->isrn, action->isrn) == 0) {
                rail_mutex_unlock(&eng->state_mu);
                return RAIL_ERR_CONFLICT; /* Reject duplicate active ISRN */
            }
            if (s->fulfilled && !s->in_paid_area) {
                if (!evict_slot || s->valid_until_utc_ms < evict_slot->valid_until_utc_ms) {
                    evict_slot = s;
                }
            }
        } else if (!free_slot) {
            free_slot = s;
        }
    }
    {
        rail_cl_itso_action_t *dst = free_slot ? free_slot : evict_slot;
        if (!dst) {
            rail_mutex_unlock(&eng->state_mu);
            return RAIL_ERR_NOMEM;
        }
        *dst                       = *action;
        dst->occupied              = true;
        dst->last_entry_station_id = RAIL_STN_INVALID;
    }
    rail_mutex_unlock(&eng->state_mu);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_cl_itso_sign_tap(
    const uint8_t isam_key[32],
    const rail_cl_itso_tap_req_t *req,
    uint8_t out_mac[RAIL_CL_SIG_LEN])
{
    uint8_t    msg[96];
    size_t     isrn_len, pos = 0u;
    rail_err_t err;
    if (!isam_key || !req || !out_mac || !rail_cl__validate_isrn(req->isrn)) {
        return RAIL_ERR_INVALID;
    }
    isrn_len = strlen(req->isrn);
    memcpy(msg + pos, "RAIL_ITSO_V1", 13u);          pos += 13u;
    msg[pos++] = (uint8_t)isrn_len;
    memcpy(msg + pos, req->isrn, isrn_len);          pos += isrn_len;
    memcpy(msg + pos, req->station_crs, 3u);         pos += 3u;
    msg[pos++] = (uint8_t)req->ipe_type;
    msg[pos++] = (uint8_t)req->direction;
    msg[pos++] = (uint8_t)(req->is_prm_wide_aisle ? 1u : 0u);
    rail_put_be64(msg + pos, req->reader_utc_ms);    pos += 8u;
    rail_put_be64(msg + pos, req->tap_id);           pos += 8u;
    err = rail_hmac_sha256(isam_key, 32u, msg, pos, out_mac);
    rail_secure_zero(msg, sizeof(msg));
    return err;
}

RAIL_DEF rail_err_t rail_cl_itso_fulfill_on_tap(
    rail_cl_engine_t *eng,
    const rail_cl_itso_tap_req_t *req,
    rail_cl_itso_tap_res_t *out_res)
{
    const rail_uk_station_t *stn;
    uint8_t                  exp_mac[RAIL_CL_SIG_LEN];
    rail_cl_itso_action_t   *card_act = NULL;
    bool                     persist_tap = false;
    rail_store_tap_t         tap_row;
    rail_err_t               err = RAIL_OK;

    if (!eng || !eng->initialized || !req || !out_res || req->reader_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->dwell_ms = req->is_prm_wide_aisle ? RAIL_CL_PRM_DWELL_MS : RAIL_CL_STD_DWELL_MS;

    if (RAIL_UNLIKELY(atomic_load_explicit(&eng->emergency_evac_open, memory_order_acquire))) {
        out_res->accepted                = true;
        out_res->emergency_open_override = true;
        out_res->uk_reject_code          = (uint8_t)RAIL_UK_GATE_ACCEPT;
        out_res->barrier_code            = RAIL_CL_BARRIER_GREEN_OK;
        out_res->dwell_ms                = 0u;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "EMERGENCY EVACUATION - PROCEED");
        return RAIL_OK;
    }

    stn = rail_uk_find_station_by_crs(req->station_crs);
    if (!stn || !rail_cl__validate_isrn(req->isrn) || req->reader_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }

    if (rail_cl_itso_sign_tap(eng->gate_hmac_key, req, exp_mac) != RAIL_OK ||
        !rail_ct_equal(exp_mac, req->isam_mac, RAIL_CL_SIG_LEN)) {
        rail_secure_zero(exp_mac, sizeof(exp_mac));
        out_res->accepted       = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_CRYPTO_FAIL;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_INVALID_ODA;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg), "ITSO ISAM FAIL (42)");
        return RAIL_OK;
    }
    rail_secure_zero(exp_mac, sizeof(exp_mac));

    rail_mutex_lock(&eng->state_mu);
    for (size_t i = 0u; i < RAIL_CL_MAX_ITSO_ACTIONS; ++i) {
        if (eng->itso_actions[i].occupied &&
            strcmp(eng->itso_actions[i].isrn, req->isrn) == 0) {
            card_act = &eng->itso_actions[i];
            break;
        }
    }

    if (!card_act || card_act->ipe_type != req->ipe_type) {
        out_res->accepted       = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_WRONG_STATION;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_HOTLIST;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "NO VALID ITSO PRODUCT (14)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }

    /* Validate station eligibility for point-to-point products (origin/dest/walk interchange) */
    if (card_act->origin_crs[0] != '\0' && card_act->dest_crs[0] != '\0') {
        const rail_uk_station_t *orig = rail_uk_find_station_by_crs(card_act->origin_crs);
        const rail_uk_station_t *dest = rail_uk_find_station_by_crs(card_act->dest_crs);
        bool stn_ok = (orig && stn->id == orig->id) || (dest && stn->id == dest->id);
        if (!stn_ok) {
            out_res->accepted       = false;
            out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_WRONG_STATION;
            out_res->barrier_code   = RAIL_CL_BARRIER_RED_FRAUD;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               "WRONG ITSO STATION (14)");
            rail_mutex_unlock(&eng->state_mu);
            return RAIL_OK;
        }
    }

    if (req->reader_utc_ms < card_act->valid_from_utc_ms ||
        req->reader_utc_ms > card_act->valid_until_utc_ms) {
        out_res->accepted       = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_EXPIRED;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_INVALID_ODA;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "SMARTCARD EXPIRED (11)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }

    if (req->direction == RAIL_CL_DIR_ENTRY &&
        card_act->in_paid_area &&
        card_act->last_entry_station_id == stn->id &&
        req->reader_utc_ms >= card_act->last_entry_utc_ms &&
        (req->reader_utc_ms - card_act->last_entry_utc_ms) < RAIL_CL_PASSBACK_WINDOW_MS) {
        out_res->accepted       = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_PASSBACK;
        out_res->barrier_code   = RAIL_CL_BARRIER_YELLOW_PASSBACK;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg), "ITSO PASSBACK (21)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }

    if (!card_act->fulfilled) {
        card_act->fulfilled        = true;
        card_act->fulfilled_utc_ms = req->reader_utc_ms;
        memcpy(card_act->fulfilled_station_crs, stn->crs, 4u);
        out_res->action_fulfilled    = true;
        out_res->fulfilled_action_id = card_act->action_id;
        out_res->itso_msg_type       = 0x0207u;
        atomic_fetch_add_explicit(&eng->stat_itso_fulfillments, 1u, memory_order_relaxed);
    } else {
        out_res->itso_msg_type = (req->direction == RAIL_CL_DIR_EXIT) ? 0x0209u : 0x0208u;
    }

    if (req->direction == RAIL_CL_DIR_ENTRY) {
        card_act->in_paid_area          = true;
        card_act->last_entry_utc_ms     = req->reader_utc_ms;
        card_act->last_entry_station_id = stn->id;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           out_res->action_fulfilled ? "TICKET COLLECTED - ENTER" : "ITSO ENTER OK");
    } else {
        card_act->in_paid_area = false;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg), "ITSO EXIT OK");
    }

    if (eng->store && eng->store->is_open) {
        uint8_t domain_in[40];
        uint8_t isrn_h[32];
        size_t  ilen = strlen(req->isrn);
        memcpy(domain_in, "RAIL_ITSO_ISRN_V1", 18u);
        memcpy(domain_in + 18u, req->isrn, ilen);
        if (rail_hmac_sha256(eng->gate_hmac_key, 32u, domain_in, 18u + ilen, isrn_h) == RAIL_OK) {
            memset(&tap_row, 0, sizeof(tap_row));
            tap_row.tap_id      = req->tap_id;
            memcpy(tap_row.par_hash, isrn_h, 32u);
            memcpy(tap_row.station_crs, stn->crs, 4u);
            rail_cl__copy_cstr(tap_row.gate_id, sizeof(tap_row.gate_id), req->gate_id);
            tap_row.direction   = (uint8_t)req->direction;
            tap_row.oda_status  = (uint8_t)req->ipe_type;
            tap_row.decision    = (uint8_t)RAIL_CL_DECISION_ALLOW;
            tap_row.transit_day = rail_cl_uk_transit_day(req->reader_utc_ms, NULL);
            tap_row.tap_utc_ms  = req->reader_utc_ms;
            persist_tap         = true;
        }
        rail_secure_zero(domain_in, sizeof(domain_in));
        rail_secure_zero(isrn_h, sizeof(isrn_h));
    }

    out_res->accepted       = true;
    out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_ACCEPT;
    out_res->barrier_code   = RAIL_CL_BARRIER_GREEN_OK;
    rail_mutex_unlock(&eng->state_mu);

    if (persist_tap) {
        err = rail_store_tap_save(eng->store, &tap_row);
        rail_secure_zero(tap_row.par_hash, sizeof(tap_row.par_hash));
    }
    return err;
}

RAIL_DEF rail_err_t rail_cl_barcode_sign(
    const uint8_t rsp_key[32],
    const rail_cl_barcode_scan_req_t *req,
    uint8_t out_sig[RAIL_CL_SIG_LEN])
{
    uint8_t    msg[96];
    size_t     utn_len, pos = 0u;
    rail_err_t err;
    if (!rsp_key || !req || !out_sig) return RAIL_ERR_INVALID;
    utn_len = strlen(req->utn);
    if (utn_len == 0u || utn_len >= sizeof(req->utn)) return RAIL_ERR_INVALID;

    memcpy(msg + pos, "RAIL_RSP3001_V2", 16u);       pos += 16u;
    msg[pos++] = (uint8_t)req->media;
    msg[pos++] = (uint8_t)utn_len;
    memcpy(msg + pos, req->utn, utn_len);            pos += utn_len;
    memcpy(msg + pos, req->origin_crs, 3u);          pos += 3u;
    memcpy(msg + pos, req->dest_crs, 3u);            pos += 3u;
    memcpy(msg + pos, req->toc_code, 3u);            pos += 3u;
    msg[pos++] = (uint8_t)(req->is_return ? 1u : 0u);
    msg[pos++] = (uint8_t)(req->is_disabled_railcard ? 1u : 0u);
    rail_put_be64(msg + pos, req->valid_from_utc_ms);  pos += 8u;
    rail_put_be64(msg + pos, req->valid_until_utc_ms); pos += 8u;
    err = rail_hmac_sha256(rsp_key, 32u, msg, pos, out_sig);
    rail_secure_zero(msg, sizeof(msg));
    return err;
}

static rail_cl_barcode_track_t *rail_cl__barcode_find_or_alloc(rail_cl_engine_t *eng,
                                                               const char *utn,
                                                               bool alloc_new)
{
    rail_cl_barcode_track_t *empty = NULL;
    rail_cl_barcode_track_t *evict = NULL;
    for (size_t i = 0u; i < RAIL_CL_MAX_BARCODE_TRACKS; ++i) {
        rail_cl_barcode_track_t *s = &eng->barcodes[i];
        if (s->occupied) {
            if (strcmp(s->utn, utn) == 0) return s;
            {
                uint8_t done_p = s->is_return ? 4u : 2u;
                if (!s->scan_in_flight && s->leg_phase >= done_p) {
                    if (!evict || s->last_scan_utc_ms < evict->last_scan_utc_ms) evict = s;
                }
            }
        } else if (!empty) {
            empty = s;
        }
    }
    if (alloc_new) {
        rail_cl_barcode_track_t *dst = empty ? empty : evict;
        if (dst) {
            memset(dst, 0, sizeof(*dst));
            dst->occupied        = true;
            dst->last_station_id = RAIL_STN_INVALID;
            rail_cl__copy_cstr(dst->utn, sizeof(dst->utn), utn);
            return dst;
        }
    }
    return NULL;
}

static bool rail_cl__stn_matches_endpoint(uint16_t stn_id, uint16_t endpoint_id)
{
    const rail_uk_interchange_t *ic;
    if (stn_id == endpoint_id) return true;
    ic = rail_uk_find_interchange(stn_id, endpoint_id);
    return (ic != NULL && !ic->is_cross_london);
}

RAIL_DEF rail_err_t rail_cl_barcode_gate_scan(
    rail_cl_engine_t *eng,
    const rail_cl_barcode_scan_req_t *req,
    rail_cl_barcode_scan_res_t *out_res)
{
    const rail_uk_station_t *stn, *orig, *dest;
    uint8_t                  exp_sig[RAIL_CL_SIG_LEN];
    rail_cl_barcode_track_t *tr;
    uint8_t                  max_phase;
    bool                     in_db_booking = false;

    if (!eng || !eng->initialized || !req || !out_res || req->scan_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    out_res->dwell_ms = req->is_disabled_railcard ? RAIL_CL_PRM_DWELL_MS : RAIL_CL_STD_DWELL_MS;

    if (RAIL_UNLIKELY(atomic_load_explicit(&eng->emergency_evac_open, memory_order_acquire))) {
        out_res->accepted                = true;
        out_res->emergency_open_override = true;
        out_res->uk_reject_code          = (uint8_t)RAIL_UK_GATE_ACCEPT;
        out_res->barrier_code            = RAIL_CL_BARRIER_GREEN_OK;
        out_res->dwell_ms                = 0u;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "EMERGENCY EVACUATION - PROCEED");
        return RAIL_OK;
    }

    stn  = rail_uk_find_station_by_crs(req->station_crs);
    orig = rail_uk_find_station_by_crs(req->origin_crs);
    dest = rail_uk_find_station_by_crs(req->dest_crs);
    if (!stn || !orig || !dest) return RAIL_ERR_INVALID;

    /* 1. Constant-time RSPS3001 / CCST cryptographic signature check (code 42) */
    if (rail_cl_barcode_sign(eng->gate_hmac_key, req, exp_sig) != RAIL_OK ||
        !rail_ct_equal(exp_sig, req->payload_sig, RAIL_CL_SIG_LEN)) {
        rail_secure_zero(exp_sig, sizeof(exp_sig));
        out_res->accepted       = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_CRYPTO_FAIL;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_INVALID_ODA;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "INVALID BARCODE SIG (42)");
        return RAIL_OK;
    }
    rail_secure_zero(exp_sig, sizeof(exp_sig));

    /* 2. Ticket validity window check (code 11) */
    if (req->scan_utc_ms < req->valid_from_utc_ms || req->scan_utc_ms > req->valid_until_utc_ms) {
        out_res->accepted       = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_EXPIRED;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_INVALID_ODA;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "OUT OF DATE TICKET (11)");
        return RAIL_OK;
    }

    /* 3. Fail-closed SQLite refunded/cancelled/exhausted UTN check (outside state_mu!) */
    if (eng->store && eng->store->is_open) {
        rail_store_booking_t bk;
        rail_err_t           berr = rail_store_ticket_get_by_utn(eng->store, req->utn, &bk);
        if (berr == RAIL_OK) {
            in_db_booking = true;
            if (bk.status == (uint8_t)RAIL_BOOK_REFUNDED ||
                bk.status == (uint8_t)RAIL_BOOK_CANCELLED) {
                out_res->accepted       = false;
                out_res->refund_blocked = true;
                out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_BARCODE_DENY;
                out_res->barrier_code   = RAIL_CL_BARRIER_RED_HOTLIST;
                rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                                   "TICKET REFUNDED/CANCELLED (135)");
                return RAIL_OK;
            }
        } else if (berr != RAIL_ERR_NOT_FOUND) {
            return berr;
        }
    }

    /* 4. Lifecycle state tracking + direction validation */
    max_phase = req->is_return ? 4u : 2u;
    rail_mutex_lock(&eng->state_mu);
    tr = rail_cl__barcode_find_or_alloc(eng, req->utn, true);
    if (!tr) {
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_NOMEM;
    }
    /* Anti-clone TOCTOU fence: reject parallel concurrent scan of the same UTN! */
    if (tr->scan_in_flight) {
        out_res->accepted       = false;
        out_res->refund_blocked = tr->refund_blocked;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_PASSBACK;
        out_res->barrier_code   = RAIL_CL_BARRIER_YELLOW_PASSBACK;
        out_res->scan_count     = tr->scan_count;
        out_res->leg_phase      = tr->leg_phase;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "DOUBLE ENTRY PASSBACK (21)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }
    tr->is_return = req->is_return;

    if (tr->leg_phase >= max_phase) {
        out_res->accepted       = false;
        out_res->refund_blocked = tr->refund_blocked;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_ALREADY_USED;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_HOTLIST;
        out_res->scan_count     = tr->scan_count;
        out_res->leg_phase      = tr->leg_phase;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "TICKET ALREADY USED (09)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }

    /* Block duplicate ENTRY passback/screenshot cloning (code 21) */
    if (req->stage == RAIL_SCAN_ENTRY && (tr->leg_phase == 1u || tr->leg_phase == 3u)) {
        out_res->accepted       = false;
        out_res->refund_blocked = tr->refund_blocked;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_PASSBACK;
        out_res->barrier_code   = RAIL_CL_BARRIER_YELLOW_PASSBACK;
        out_res->scan_count     = tr->scan_count;
        out_res->leg_phase      = tr->leg_phase;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "DOUBLE ENTRY PASSBACK (21)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }

    /* Block unentered EXIT from phase 0 or phase 2 (no entry scan recorded -> code 95!) */
    if (req->stage == RAIL_SCAN_EXIT && (tr->leg_phase == 0u || tr->leg_phase == 2u)) {
        out_res->accepted       = false;
        out_res->refund_blocked = tr->refund_blocked;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_INCOMPLETE;
        out_res->barrier_code   = RAIL_CL_BARRIER_RED_FRAUD;
        out_res->scan_count     = tr->scan_count;
        out_res->leg_phase      = tr->leg_phase;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "NO ENTRY RECORDED (95)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_OK;
    }

    /* Enforce directional station matching (Outward orig->dest, Return dest->orig -> code 14) */
    if (req->stage != RAIL_SCAN_ON_TRAIN_RPI) {
        bool dir_ok = false;
        if (req->stage == RAIL_SCAN_ENTRY) {
            dir_ok = (tr->leg_phase == 0u) ? rail_cl__stn_matches_endpoint(stn->id, orig->id)
                                           : rail_cl__stn_matches_endpoint(stn->id, dest->id);
        } else {
            dir_ok = (tr->leg_phase == 1u) ? rail_cl__stn_matches_endpoint(stn->id, dest->id)
                                           : rail_cl__stn_matches_endpoint(stn->id, orig->id);
        }
        if (!dir_ok) {
            out_res->accepted       = false;
            out_res->refund_blocked = tr->refund_blocked;
            out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_WRONG_STATION;
            out_res->barrier_code   = RAIL_CL_BARRIER_RED_FRAUD;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               "WRONG STATION (14)");
            rail_mutex_unlock(&eng->state_mu);
            return RAIL_OK;
        }
    }

    /* If backed by SQLite booking, enforce atomic DB scan limit with scan_in_flight TOCTOU fence! */
    if (in_db_booking) {
        uint16_t   db_scans = 0u;
        rail_err_t serr;
        tr->scan_in_flight = true;
        rail_mutex_unlock(&eng->state_mu);

        serr = rail_store_booking_mark_scanned(eng->store, req->utn, req->scan_utc_ms, &db_scans);

        rail_mutex_lock(&eng->state_mu);
        tr = rail_cl__barcode_find_or_alloc(eng, req->utn, false);
        if (tr) tr->scan_in_flight = false;
        if (serr == RAIL_ERR_CONFLICT) {
            out_res->accepted       = false;
            out_res->refund_blocked = true;
            out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_ALREADY_USED;
            out_res->barrier_code   = RAIL_CL_BARRIER_RED_HOTLIST;
            rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                               "SCAN LIMIT REACHED (09)");
            rail_mutex_unlock(&eng->state_mu);
            return RAIL_OK;
        }
        if (serr != RAIL_OK) {
            rail_mutex_unlock(&eng->state_mu);
            return serr;
        }
        if (!tr) {
            tr = rail_cl__barcode_find_or_alloc(eng, req->utn, true);
            if (!tr) { rail_mutex_unlock(&eng->state_mu); return RAIL_ERR_NOMEM; }
        }
    }

    if (req->stage == RAIL_SCAN_ENTRY) {
        if (tr->leg_phase == 0u)      tr->leg_phase = 1u;
        else if (tr->leg_phase == 2u) tr->leg_phase = 3u;
    } else if (req->stage == RAIL_SCAN_EXIT) {
        if (tr->leg_phase == 1u)      tr->leg_phase = 2u;
        else if (tr->leg_phase == 3u) tr->leg_phase = 4u;
    }
    tr->refund_blocked   = true;
    tr->scan_count++;
    tr->last_station_id  = stn->id;
    tr->last_scan_utc_ms = req->scan_utc_ms;
    tr->last_stage       = (uint8_t)req->stage;

    out_res->accepted       = true;
    out_res->refund_blocked = true;
    out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_ACCEPT;
    out_res->barrier_code   = RAIL_CL_BARRIER_GREEN_OK;
    out_res->scan_count     = tr->scan_count;
    out_res->leg_phase      = tr->leg_phase;
    rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                       (req->stage == RAIL_SCAN_ON_TRAIN_RPI) ? "RPI INSPECTED OK" : "PROCEED");
    atomic_fetch_add_explicit(&eng->stat_barcode_scans, 1u, memory_order_relaxed);
    rail_mutex_unlock(&eng->state_mu);
    return RAIL_OK;
}

RAIL_DEF bool rail_cl_barcode_is_refund_blocked(rail_cl_engine_t *eng, const char *utn)
{
    bool blocked = false;
    if (!eng || !eng->initialized || !utn || utn[0] == '\0') return false;
    rail_mutex_lock(&eng->state_mu);
    {
        const rail_cl_barcode_track_t *tr = rail_cl__barcode_find_or_alloc(eng, utn, false);
        if (tr) blocked = tr->refund_blocked;
    }
    rail_mutex_unlock(&eng->state_mu);
    return blocked;
}

static bool rail_cl__valid_ctr(const char *ctr)
{
    if (!ctr || strlen(ctr) != RAIL_CL_TOD_CTR_LEN) return false;
    for (size_t i = 0u; i < RAIL_CL_TOD_CTR_LEN; ++i) {
        unsigned char c = (unsigned char)ctr[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) return false;
    }
    return true;
}

static bool rail_cl__valid_tvm_id(const char *id)
{
    size_t len;
    if (!id) return false;
    len = strlen(id);
    if (len == 0u || len >= 16u) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)id[i];
        /* Block '|' / '\r' / '\n' / control chars to prevent LENNON record injection */
        if (c < 0x20u || c > 0x7Eu || c == '|') return false;
    }
    return true;
}

RAIL_DEF rail_err_t rail_cl_tvm_register_tod(
    rail_cl_engine_t *eng,
    const char *ctr,
    const uint8_t card_verify_hash[32],
    uint64_t booking_id,
    const char *utn,
    const char *origin_crs,
    const char *dest_crs,
    rail_money_t fare_pence)
{
    size_t                utn_len, orig_len, dest_len;
    rail_cl_tod_record_t *free_slot  = NULL;
    rail_cl_tod_record_t *evict_slot = NULL;

    if (!eng || !eng->initialized || !rail_cl__valid_ctr(ctr) || !card_verify_hash ||
        !utn || !origin_crs || !dest_crs || fare_pence < 0) {
        return RAIL_ERR_INVALID;
    }
    utn_len  = strlen(utn);
    orig_len = strlen(origin_crs);
    dest_len = strlen(dest_crs);
    if (utn_len == 0u || orig_len != 3u || dest_len != 3u) return RAIL_ERR_INVALID;
    if (utn_len >= sizeof(eng->tod_records[0].utn)) utn_len = sizeof(eng->tod_records[0].utn) - 1u;

    rail_mutex_lock(&eng->state_mu);
    for (size_t i = 0u; i < RAIL_CL_MAX_TOD_RECORDS; ++i) {
        rail_cl_tod_record_t *r = &eng->tod_records[i];
        if (r->occupied) {
            if (rail_ct_equal(r->ctr, ctr, RAIL_CL_TOD_CTR_LEN)) {
                rail_mutex_unlock(&eng->state_mu);
                return RAIL_ERR_CONFLICT; /* Reject duplicate CTR */
            }
            if (r->collected) {
                if (!evict_slot || r->collected_utc_ms < evict_slot->collected_utc_ms) {
                    evict_slot = r;
                }
            }
        } else if (!free_slot) {
            free_slot = r;
        }
    }
    {
        rail_cl_tod_record_t *dst = free_slot ? free_slot : evict_slot;
        if (!dst) {
            rail_mutex_unlock(&eng->state_mu);
            return RAIL_ERR_NOMEM;
        }
        memset(dst, 0, sizeof(*dst));
        dst->occupied   = true;
        dst->booking_id = booking_id;
        dst->fare_pence = fare_pence;
        memcpy(dst->ctr, ctr, RAIL_CL_TOD_CTR_LEN);
        memcpy(dst->card_verify_hash, card_verify_hash, 32u);
        memcpy(dst->utn, utn, utn_len);
        memcpy(dst->origin_crs, origin_crs, 3u);
        memcpy(dst->dest_crs, dest_crs, 3u);
    }
    rail_mutex_unlock(&eng->state_mu);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_cl_tvm_tod_collect(
    rail_cl_engine_t *eng,
    const rail_cl_tvm_tod_req_t *req,
    rail_cl_tvm_tod_res_t *out_res)
{
    const rail_uk_station_t *stn;
    rail_cl_tod_record_t    *rec = NULL;
    rail_err_t               outbox_err = RAIL_OK;
    char                     ctr_copy[12];
    char                     lennon_copy[128];

    if (!eng || !eng->initialized || !req || !out_res ||
        req->collect_utc_ms > RAIL_CL__MAX_UTC_MS ||
        !rail_cl__valid_ctr(req->ctr) || !rail_cl__valid_tvm_id(req->tvm_machine_id)) {
        return RAIL_ERR_INVALID;
    }
    memset(out_res, 0, sizeof(*out_res));
    stn = rail_uk_find_station_by_crs(req->station_crs);
    if (!stn) {
        /* Fallback across all 2,595 official GB stations (e.g. barrier-free rural halts CRR/BYA/SUG) */
        const rail_uk_gb_station_t *gb = rail_uk_gb_station_find(req->station_crs);
        if (gb) {
            size_t                   sc = 0u;
            const rail_uk_station_t *hubs = rail_uk_stations(&sc);
            uint64_t                 best = UINT64_MAX;
            for (size_t hi = 0u; hi < sc; ++hi) {
                int64_t  dl = (int64_t)hubs[hi].lat_e5 - (int64_t)gb->lat_e5;
                int64_t  dg = (int64_t)hubs[hi].lon_e5 - (int64_t)gb->lon_e5;
                uint64_t d2 = (uint64_t)(dl * dl) + (uint64_t)(dg * dg);
                if (d2 < best) { best = d2; stn = &hubs[hi]; }
            }
        }
    }
    if (!stn) return RAIL_ERR_INVALID;

    rail_mutex_lock(&eng->state_mu);
    for (size_t i = 0u; i < RAIL_CL_MAX_TOD_RECORDS; ++i) {
        if (eng->tod_records[i].occupied &&
            rail_ct_equal(eng->tod_records[i].ctr, req->ctr, RAIL_CL_TOD_CTR_LEN)) {
            rec = &eng->tod_records[i];
            break;
        }
    }
    if (!rec) {
        out_res->collected      = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_WRONG_STATION;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg), "CTR NOT FOUND (14)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_NOT_FOUND;
    }
    if (!rail_ct_equal(rec->card_verify_hash, req->card_verify_hash, 32u)) {
        out_res->collected      = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_CRYPTO_FAIL;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "PAYMENT CARD MISMATCH (42)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_AUTH;
    }
    if (rec->collected) {
        out_res->collected      = false;
        out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_REJ_ALREADY_USED;
        rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg),
                           "ALREADY COLLECTED (09)");
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_CONFLICT;
    }

    /* Format LENNON record BEFORE mutating rec->collected so formatting error leaves state clean */
    {
        rail_buf_t lb;
        rail_buf_init(&lb, out_res->lennon_record, sizeof(out_res->lennon_record));
        outbox_err = rail_buf_printf(
            &lb, "LENNON|BF|WIN=%04u|TVM=%s|STN=%s|CTR=%s|UTN=%s|OD=%s-%s|P=%lld",
            (unsigned)req->tis_window_no,
            req->tvm_machine_id,
            stn->crs,
            rec->ctr,
            rec->utn,
            rec->origin_crs,
            rec->dest_crs,
            (long long)rec->fare_pence);
        if (outbox_err != RAIL_OK) {
            out_res->collected = false;
            rail_mutex_unlock(&eng->state_mu);
            return outbox_err;
        }
    }

    rec->collected        = true;
    rec->collected_utc_ms = req->collect_utc_ms;
    rail_cl__copy_cstr(rec->collected_tvm_id, sizeof(rec->collected_tvm_id), req->tvm_machine_id);

    out_res->collected      = true;
    out_res->uk_reject_code = (uint8_t)RAIL_UK_GATE_ACCEPT;
    out_res->booking_id     = rec->booking_id;
    out_res->fare_pence     = rec->fare_pence;
    memcpy(out_res->utn, rec->utn, sizeof(out_res->utn));
    rail_cl__copy_cstr(out_res->display_msg, sizeof(out_res->display_msg), "PRINTING CCST TICKETS");

    memcpy(ctr_copy, rec->ctr, sizeof(ctr_copy));
    memcpy(lennon_copy, out_res->lennon_record, sizeof(lennon_copy));
    rail_mutex_unlock(&eng->state_mu);

    /* Enqueue LENNON outbox record strictly OUTSIDE state_mu; roll back collected on failure! */
    if (eng->store && eng->store->is_open) {
        outbox_err = rail_store_outbox_enqueue(
            eng->store, "TVM_TOD", ctr_copy, "rail.lennon.tod", ctr_copy,
            lennon_copy, req->collect_utc_ms, NULL);
        if (outbox_err != RAIL_OK) {
            rail_mutex_lock(&eng->state_mu);
            for (size_t i = 0u; i < RAIL_CL_MAX_TOD_RECORDS; ++i) {
                if (eng->tod_records[i].occupied &&
                    rail_ct_equal(eng->tod_records[i].ctr, ctr_copy, RAIL_CL_TOD_CTR_LEN)) {
                    eng->tod_records[i].collected           = false;
                    eng->tod_records[i].collected_utc_ms    = 0u;
                    eng->tod_records[i].collected_tvm_id[0] = '\0';
                    break;
                }
            }
            rail_mutex_unlock(&eng->state_mu);
            out_res->collected = false;
            return outbox_err;
        }
    }
    atomic_fetch_add_explicit(&eng->stat_tvm_tod_collections, 1u, memory_order_relaxed);
    return RAIL_OK;
}

/* ========================================================================= */
/* L. WAVE G1e: UNIFIED RCU DISRUPTION POLICY & 64B OFFLINE MCT ENDORSEMENT  */
/* ========================================================================= */

static bool rail_cl__valid_toc_token(const char *s, size_t max_buf, bool allow_star)
{
    size_t len = 0u;
    if (!s || max_buf < 2u) return false;
    while (len < max_buf && s[len] != '\0') len++;
    if (len == 0u || len >= max_buf) return false;
    if (allow_star && len == 1u && s[0] == '*') return true;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!ok) return false;
    }
    return true;
}

static bool rail_cl__valid_carrying_list(const char *s, size_t max_buf)
{
    size_t len = 0u;
    bool   any_tok = false;
    if (!s || max_buf < 2u) return false;
    while (len < max_buf && s[len] != '\0') len++;
    if (len == 0u || len >= max_buf) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == ',' || c == ' ' || c == '*';
        if (!ok) return false;
        if (c != ',' && c != ' ') any_tok = true;
    }
    return any_tok;
}

static bool rail_cl__csv_contains_token(const char *csv, size_t csv_cap, const char *tok)
{
    size_t tok_len;
    size_t i = 0u;
    if (!csv || !tok || tok[0] == '\0') return false;
    tok_len = strlen(tok);
    while (i < csv_cap && csv[i] != '\0') {
        size_t start, end, tlen;
        while (i < csv_cap && (csv[i] == ',' || csv[i] == ' ')) i++;
        if (i >= csv_cap || csv[i] == '\0') break;
        start = i;
        while (i < csv_cap && csv[i] != '\0' && csv[i] != ',') i++;
        end = i;
        while (end > start && csv[end - 1u] == ' ') end--;
        tlen = end - start;
        if ((tlen == 1u && csv[start] == '*') ||
            (tlen == tok_len && memcmp(csv + start, tok, tok_len) == 0)) {
            return true;
        }
    }
    return false;
}

static rail_err_t rail_cl__compute_disrupt_mac(const uint8_t key[32],
                                               const rail_cl_disruption_policy_t *pol,
                                               uint8_t out_mac[32])
{
    uint8_t    msg[80];
    char       dtoc[4];
    char       ctocs[32];
    size_t     pos = 0u;
    rail_err_t err;

    memset(dtoc, 0, sizeof(dtoc));
    memset(ctocs, 0, sizeof(ctocs));
    rail_cl__copy_cstr(dtoc, sizeof(dtoc), pol->disrupted_toc);
    rail_cl__copy_cstr(ctocs, sizeof(ctocs), pol->carrying_tocs);

    memcpy(msg + pos, "RAIL_DISRUPT_V1", 16u);            pos += 16u;
    rail_put_be64(msg + pos, pol->version);               pos += 8u;
    rail_put_be64(msg + pos, pol->corridor_mask);         pos += 8u;
    rail_put_be64(msg + pos, pol->valid_until_utc_ms);    pos += 8u;
    memcpy(msg + pos, dtoc, sizeof(dtoc));                pos += sizeof(dtoc);
    memcpy(msg + pos, ctocs, sizeof(ctocs));              pos += sizeof(ctocs);

    err = rail_hmac_sha256(key, 32u, msg, pos, out_mac);
    rail_secure_zero(msg, sizeof(msg));
    return err;
}

RAIL_DEF rail_err_t rail_cl_disruption_policy_sign(
    const uint8_t key[32],
    rail_cl_disruption_policy_t *pol)
{
    char       dtoc[4];
    char       ctocs[32];
    rail_err_t err;

    if (!key || !pol || pol->version == 0u || pol->valid_until_utc_ms > RAIL_CL__MAX_UTC_MS ||
        !rail_cl__valid_toc_token(pol->disrupted_toc, sizeof(pol->disrupted_toc), false) ||
        !rail_cl__valid_carrying_list(pol->carrying_tocs, sizeof(pol->carrying_tocs))) {
        return RAIL_ERR_INVALID;
    }

    /* Canonicalize zero-padding on fixed string buffers so struct layout is deterministic */
    memset(dtoc, 0, sizeof(dtoc));
    memset(ctocs, 0, sizeof(ctocs));
    rail_cl__copy_cstr(dtoc, sizeof(dtoc), pol->disrupted_toc);
    rail_cl__copy_cstr(ctocs, sizeof(ctocs), pol->carrying_tocs);
    memcpy(pol->disrupted_toc, dtoc, sizeof(pol->disrupted_toc));
    memcpy(pol->carrying_tocs, ctocs, sizeof(pol->carrying_tocs));
    pol->pad_ = 0u;

    err = rail_cl__compute_disrupt_mac(key, pol, pol->sig);
    return err;
}

RAIL_DEF rail_err_t rail_cl_disruption_policy_publish(
    rail_cl_engine_t *eng,
    const uint8_t key[32],
    const rail_cl_disruption_policy_t *pol,
    uint64_t now_utc_ms)
{
    uint8_t                     exp_sig[32];
    rail_cl_disruption_policy_t clean;
    uint64_t                    words[12];
    rail_err_t                  err;

    if (!eng || !eng->initialized || !key || !pol ||
        pol->version == 0u ||
        now_utc_ms > RAIL_CL__MAX_UTC_MS ||
        pol->valid_until_utc_ms > RAIL_CL__MAX_UTC_MS ||
        !rail_cl__valid_toc_token(pol->disrupted_toc, sizeof(pol->disrupted_toc), false) ||
        !rail_cl__valid_carrying_list(pol->carrying_tocs, sizeof(pol->carrying_tocs))) {
        return RAIL_ERR_INVALID;
    }

    /* Verify HMAC-SHA256 signature FIRST via constant-time rail_ct_equal() */
    err = rail_cl__compute_disrupt_mac(key, pol, exp_sig);
    if (err != RAIL_OK) {
        rail_secure_zero(exp_sig, sizeof(exp_sig));
        return err;
    }
    if (!rail_ct_equal(exp_sig, pol->sig, 32u)) {
        rail_secure_zero(exp_sig, sizeof(exp_sig));
        return RAIL_ERR_TAMPERED;
    }
    rail_secure_zero(exp_sig, sizeof(exp_sig));

    /* Reject already-expired disruption policy */
    if (pol->valid_until_utc_ms < now_utc_ms) {
        return RAIL_ERR_TIMEOUT;
    }

    /* Build canonical zero-padded copy */
    memset(&clean, 0, sizeof(clean));
    clean.version            = pol->version;
    clean.corridor_mask      = pol->corridor_mask;
    clean.valid_until_utc_ms = pol->valid_until_utc_ms;
    rail_cl__copy_cstr(clean.disrupted_toc, sizeof(clean.disrupted_toc), pol->disrupted_toc);
    rail_cl__copy_cstr(clean.carrying_tocs, sizeof(clean.carrying_tocs), pol->carrying_tocs);
    memcpy(clean.sig, pol->sig, sizeof(clean.sig));
    memcpy(words, &clean, sizeof(words));

    rail_mutex_lock(&eng->state_mu);
    if (eng->has_disrupt_policy && clean.version <= eng->disrupt_policy.version) {
        rail_mutex_unlock(&eng->state_mu);
        return RAIL_ERR_CONFLICT; /* Anti-rollback: strictly monotonic versions only! */
    }
    {
        uint64_t seq = atomic_load_explicit(&eng->disrupt_seq.seq, memory_order_relaxed);
        /* Release fence strictly AFTER odd seq store prevents ARMv8 STLR->STR payload leak! */
        atomic_store_explicit(&eng->disrupt_seq.seq, seq + 1u, memory_order_release);
        atomic_thread_fence(memory_order_release);
        for (size_t i = 0u; i < 12u; ++i) {
            atomic_store_explicit(&eng->disrupt_words[i], words[i], memory_order_relaxed);
        }
        eng->disrupt_policy     = clean;
        eng->has_disrupt_policy = true;
        atomic_store_explicit(&eng->disrupt_seq.seq, seq + 2u, memory_order_release);
        /* Publish disrupt_active strictly AFTER even seq commit (readers gate on s1 != 0u) */
        atomic_store_explicit(&eng->disrupt_active, true, memory_order_release);
    }
    rail_mutex_unlock(&eng->state_mu);
    return RAIL_OK;
}

RAIL_DEF bool rail_cl_disruption_policy_snapshot(
    const rail_cl_engine_t *eng,
    rail_cl_disruption_policy_t *out_pol)
{
    uint64_t words[12];
    if (!eng || !eng->initialized || !out_pol) return false;

    for (;;) {
        uint64_t s1 = atomic_load_explicit(&eng->disrupt_seq.seq, memory_order_acquire);
        uint64_t s2;
        if (s1 == 0u) return false; /* Never published: wait-free 1-load exit, zero race! */
        if (RAIL_UNLIKELY((s1 & 1u) != 0u)) {
            RAIL_CL__CPU_RELAX();
            continue;
        }
        for (size_t i = 0u; i < 12u; ++i) {
            words[i] = atomic_load_explicit(&eng->disrupt_words[i], memory_order_relaxed);
        }
        atomic_thread_fence(memory_order_acquire);
        s2 = atomic_load_explicit(&eng->disrupt_seq.seq, memory_order_acquire);
        if (RAIL_LIKELY(s1 == s2)) {
            memcpy(out_pol, words, sizeof(*out_pol));
            return true;
        }
        RAIL_CL__CPU_RELAX();
    }
}

RAIL_DEF RAIL_HOT bool rail_cl_disruption_policy_allows(
    const rail_cl_engine_t *eng,
    uint16_t corridor_id,
    const char *ticket_toc,
    const char *gate_toc,
    uint64_t now_utc_ms)
{
    rail_cl_disruption_policy_t snap;
    if (!eng || !eng->initialized || !ticket_toc || !gate_toc ||
        ticket_toc[0] == '\0' || gate_toc[0] == '\0' ||
        corridor_id >= 64u || now_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return false;
    }
    if (!rail_cl_disruption_policy_snapshot(eng, &snap)) return false;
    if (now_utc_ms > snap.valid_until_utc_ms) return false;
    if ((snap.corridor_mask & (UINT64_C(1) << corridor_id)) == 0u) return false;
    if (strcmp(ticket_toc, snap.disrupted_toc) != 0) return false;
    return rail_cl__csv_contains_token(snap.carrying_tocs, sizeof(snap.carrying_tocs), gate_toc);
}

static rail_err_t rail_cl__compute_mct_mac(const uint8_t key[32],
                                           const rail_cl_mct_endorse_t *end,
                                           uint8_t out_mac24[24])
{
    uint8_t    msg[56];
    uint8_t    full_mac[32];
    size_t     pos = 0u;
    rail_err_t err;

    /* Canonical input is the 16-byte domain followed by the 40-byte wire payload. */
    memcpy(msg + pos, "RAIL_MCT_END_V1", 16u);         pos += 16u;
    memcpy(msg + pos, end->utn, 16u);                  pos += 16u;
    memcpy(msg + pos, end->allowed_toc, 4u);           pos += 4u;
    memcpy(msg + pos, end->from_crs, 4u);              pos += 4u;
    memcpy(msg + pos, end->to_crs, 4u);                pos += 4u;
    rail_put_be32(msg + pos, end->delay_min);          pos += 4u;
    rail_put_be64(msg + pos, end->valid_until_utc_ms); pos += 8u;

    err = rail_hmac_sha256(key, 32u, msg, pos, full_mac);
    if (err == RAIL_OK) memcpy(out_mac24, full_mac, 24u);
    rail_secure_zero(msg, sizeof(msg));
    rail_secure_zero(full_mac, sizeof(full_mac));
    return err;
}

RAIL_DEF rail_err_t rail_cl_mct_endorse_issue(
    const uint8_t key[32],
    const char *utn,
    const char *allowed_toc,
    const char *from_crs,
    const char *to_crs,
    uint32_t delay_min,
    uint64_t valid_until_utc_ms,
    rail_cl_mct_endorse_t *out)
{
    size_t     utn_len;
    rail_err_t err;

    if (!key || !utn || !allowed_toc || !from_crs || !to_crs || !out ||
        valid_until_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }
    utn_len = strlen(utn);
    if (utn_len == 0u || utn_len >= sizeof(out->utn)) return RAIL_ERR_INVALID;
    for (size_t i = 0u; i < utn_len; ++i) {
        unsigned char c = (unsigned char)utn[i];
        if (c < 0x21u || c > 0x7Eu) return RAIL_ERR_INVALID;
    }
    if (!rail_cl__valid_toc_token(allowed_toc, sizeof(out->allowed_toc), true)) {
        return RAIL_ERR_INVALID;
    }
    if (!rail_uk_find_station_by_crs(from_crs) || !rail_uk_find_station_by_crs(to_crs)) {
        return RAIL_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    memcpy(out->utn, utn, utn_len);
    rail_cl__copy_cstr(out->allowed_toc, sizeof(out->allowed_toc), allowed_toc);
    memcpy(out->from_crs, from_crs, 3u);
    memcpy(out->to_crs,   to_crs,   3u);
    out->delay_min          = delay_min;
    out->valid_until_utc_ms = valid_until_utc_ms;

    err = rail_cl__compute_mct_mac(key, out, out->sig);
    if (err != RAIL_OK) memset(out, 0, sizeof(*out));
    return err;
}

RAIL_DEF RAIL_HOT rail_err_t rail_cl_mct_endorse_verify(
    const uint8_t key[32],
    const rail_cl_mct_endorse_t *end,
    const char *expected_utn,
    const char *gate_toc,
    uint64_t now_utc_ms)
{
    uint8_t    exp_mac[24];
    char       exp_utn_pad[16];
    size_t     exp_utn_len;
    rail_err_t err;

    if (!key || !end || !expected_utn || !gate_toc ||
        expected_utn[0] == '\0' || gate_toc[0] == '\0' ||
        now_utc_ms > RAIL_CL__MAX_UTC_MS) {
        return RAIL_ERR_INVALID;
    }

    /* 1. Constant-time 192-bit HMAC-SHA256 check FIRST over all 40 fixed payload bytes! */
    err = rail_cl__compute_mct_mac(key, end, exp_mac);
    if (err != RAIL_OK) {
        rail_secure_zero(exp_mac, sizeof(exp_mac));
        return err;
    }
    if (!rail_ct_equal(exp_mac, end->sig, sizeof(exp_mac))) {
        rail_secure_zero(exp_mac, sizeof(exp_mac));
        return RAIL_ERR_TAMPERED;
    }
    rail_secure_zero(exp_mac, sizeof(exp_mac));

    /* 2. Defensive NUL-termination sanity on authenticated payload */
    if (end->utn[15] != '\0' || end->allowed_toc[3] != '\0' ||
        end->from_crs[3] != '\0' || end->to_crs[3] != '\0') {
        return RAIL_ERR_INVALID;
    }

    /* 3. Hard offline expiry check */
    if (now_utc_ms > end->valid_until_utc_ms) {
        return RAIL_ERR_TIMEOUT;
    }

    /* 4. Exact UTN binding check (constant-time on 16B zero-padded canonical slot) */
    exp_utn_len = strlen(expected_utn);
    if (exp_utn_len == 0u || exp_utn_len >= sizeof(exp_utn_pad)) {
        return RAIL_ERR_DENIED;
    }
    memset(exp_utn_pad, 0, sizeof(exp_utn_pad));
    memcpy(exp_utn_pad, expected_utn, exp_utn_len);
    if (!rail_ct_equal(end->utn, exp_utn_pad, sizeof(exp_utn_pad))) {
        return RAIL_ERR_DENIED;
    }

    /* 5. Carrying TOC binding check (exact TOC or "*" universal mutual acceptance) */
    if (!(end->allowed_toc[0] == '*' && end->allowed_toc[1] == '\0') &&
        strcmp(end->allowed_toc, gate_toc) != 0) {
        return RAIL_ERR_DENIED;
    }

    return RAIL_OK;
}

/* Validates fixed-width zero-padded wire string: NUL-terminated, zero post-NUL smuggled bytes */
static bool rail_cl__valid_mct_wire_str(const uint8_t *buf,
                                        size_t cap,
                                        bool is_toc,
                                        bool is_crs)
{
    size_t nul_pos = cap;
    for (size_t i = 0u; i < cap; ++i) {
        if (buf[i] == 0u) {
            nul_pos = i;
            break;
        }
    }
    if (nul_pos == 0u || nul_pos >= cap) return false; /* Empty or missing NUL terminator */
    /* Reject ANY non-zero post-NUL smuggled wire bytes! */
    for (size_t i = nul_pos + 1u; i < cap; ++i) {
        if (buf[i] != 0u) return false;
    }
    if (is_crs) {
        if (nul_pos != 3u) return false;
        for (size_t i = 0u; i < 3u; ++i) {
            if (buf[i] < (uint8_t)'A' || buf[i] > (uint8_t)'Z') return false;
        }
        return rail_uk_find_station_by_crs((const char *)buf) != NULL;
    }
    if (is_toc) {
        return rail_cl__valid_toc_token((const char *)buf, cap, true);
    }
    for (size_t i = 0u; i < nul_pos; ++i) {
        if (buf[i] < 0x21u || buf[i] > 0x7Eu) return false;
    }
    return true;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_cl_mct_endorse_encode(
    const rail_cl_mct_endorse_t *end,
    uint8_t out[RAIL_CL_MCT_WIRE_BYTES])
{
    if (!end || !out || end->valid_until_utc_ms > RAIL_CL__MAX_UTC_MS ||
        !rail_cl__valid_mct_wire_str((const uint8_t *)end->utn, 16u, false, false) ||
        !rail_cl__valid_mct_wire_str((const uint8_t *)end->allowed_toc, 4u, true, false) ||
        !rail_cl__valid_mct_wire_str((const uint8_t *)end->from_crs, 4u, false, true) ||
        !rail_cl__valid_mct_wire_str((const uint8_t *)end->to_crs, 4u, false, true)) {
        return RAIL_ERR_INVALID;
    }
    memcpy(out + 0u,  end->utn,         16u);
    memcpy(out + 16u, end->allowed_toc,  4u);
    memcpy(out + 20u, end->from_crs,     4u);
    memcpy(out + 24u, end->to_crs,       4u);
    rail_put_be32(out + 28u, end->delay_min);
    rail_put_be64(out + 32u, end->valid_until_utc_ms);
    memcpy(out + 40u, end->sig,         24u);
    return RAIL_OK;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_cl_mct_endorse_decode(
    const uint8_t in[RAIL_CL_MCT_WIRE_BYTES],
    rail_cl_mct_endorse_t *out)
{
    uint32_t delay_min;
    uint64_t valid_until;

    if (!in || !out) return RAIL_ERR_INVALID;
    memset(out, 0, sizeof(*out));

    if (!rail_cl__valid_mct_wire_str(in + 0u,  16u, false, false) ||
        !rail_cl__valid_mct_wire_str(in + 16u,  4u, true,  false) ||
        !rail_cl__valid_mct_wire_str(in + 20u,  4u, false, true)  ||
        !rail_cl__valid_mct_wire_str(in + 24u,  4u, false, true)) {
        return RAIL_ERR_INVALID;
    }
    delay_min   = rail_get_be32(in + 28u);
    valid_until = rail_get_be64(in + 32u);
    if (valid_until > RAIL_CL__MAX_UTC_MS) return RAIL_ERR_INVALID;

    memcpy(out->utn,         in + 0u,  16u);
    memcpy(out->allowed_toc, in + 16u,  4u);
    memcpy(out->from_crs,    in + 20u,  4u);
    memcpy(out->to_crs,      in + 24u,  4u);
    out->delay_min          = delay_min;
    out->valid_until_utc_ms = valid_until;
    memcpy(out->sig,         in + 40u, 24u);
    return RAIL_OK;
}

/* ========================================================================= */
/* M. LOCK-FREE ZERO-PII STATUS & TELEMETRY JSON EXPORTER                    */
/* ========================================================================= */

RAIL_DEF rail_err_t rail_cl_status_json(const rail_cl_engine_t *eng, rail_buf_t *out_buf)
{
    uint64_t              hl_ver = 0u;
    uint32_t              hl_cnt = 0u;
    uint64_t              bloom_probes = 0u, bloom_hits = 0u, bloom_fps = 0u;
    uint64_t              t_allow = 0u, t_off = 0u, t_exit_d = 0u, t_hl = 0u;
    uint64_t              t_oda = 0u, t_pb = 0u, t_imp = 0u, t_xd = 0u;
    rail_telemetry_snap_t tsnap;

    if (!eng || !eng->initialized || !out_buf) return RAIL_ERR_INVALID;

    rail_cl_hotlist_read_meta(&eng->hotlist, &hl_ver, &hl_cnt);
    for (size_t s = 0u; s < RAIL_CL_READER_STRIPES; ++s) {
        bloom_probes += atomic_load_explicit(&eng->hotlist.stripes[s].bloom_probes, memory_order_relaxed);
        bloom_hits   += atomic_load_explicit(&eng->hotlist.stripes[s].bloom_hits, memory_order_relaxed);
        bloom_fps    += atomic_load_explicit(&eng->hotlist.stripes[s].bloom_false_positives, memory_order_relaxed);
        t_allow      += atomic_load_explicit(&eng->tap_stripes[s].taps_allowed, memory_order_relaxed);
        t_off        += atomic_load_explicit(&eng->tap_stripes[s].taps_offline, memory_order_relaxed);
        t_exit_d     += atomic_load_explicit(&eng->tap_stripes[s].taps_exit_debt_open, memory_order_relaxed);
        t_hl         += atomic_load_explicit(&eng->tap_stripes[s].taps_denied_hotlist, memory_order_relaxed);
        t_oda        += atomic_load_explicit(&eng->tap_stripes[s].taps_denied_oda, memory_order_relaxed);
        t_pb         += atomic_load_explicit(&eng->tap_stripes[s].taps_denied_passback, memory_order_relaxed);
        t_imp        += atomic_load_explicit(&eng->tap_stripes[s].taps_denied_impossible, memory_order_relaxed);
        t_xd         += atomic_load_explicit(&eng->tap_stripes[s].cross_device_warns, memory_order_relaxed);
    }
    rail_telemetry_snapshot(&tsnap);

    return rail_buf_printf(out_buf,
        "{\"hotlist_version\":%llu,\"hotlist_entries\":%u,\"bloom_blocks\":%u,"
        "\"bloom_probes\":%llu,\"bloom_hits\":%llu,\"bloom_false_positives\":%llu,"
        "\"hotlist_delta_syncs\":%llu,\"active_cards\":%u,\"active_debts\":%u,"
        "\"emergency_evac_open\":%s,\"taps_allowed\":%llu,\"taps_offline_degraded\":%llu,"
        "\"taps_exit_debt_safety_open\":%llu,\"taps_denied_hotlist\":%llu,"
        "\"taps_denied_oda\":%llu,\"taps_denied_passback\":%llu,"
        "\"taps_denied_impossible_travel\":%llu,\"cross_device_warns\":%llu,"
        "\"itso_fulfillments\":%llu,\"barcode_scans\":%llu,\"tvm_tod_collections\":%llu,"
        "\"total_cap_savings_pence\":%llu,\"debts_cleared\":%llu,"
        "\"hotlist_check_p50_ns\":%llu,\"hotlist_check_p99_ns\":%llu,"
        "\"tap_e2e_p50_ns\":%llu,\"tap_e2e_p99_ns\":%llu,"
        "\"hot_path_mallocs\":%llu}",
        (unsigned long long)hl_ver,
        hl_cnt,
        (unsigned)RAIL_CL_BLOOM_BLOCKS,
        (unsigned long long)bloom_probes,
        (unsigned long long)bloom_hits,
        (unsigned long long)bloom_fps,
        (unsigned long long)atomic_load_explicit(&eng->hotlist.stat_delta_syncs, memory_order_relaxed),
        atomic_load_explicit(&eng->active_cards_count, memory_order_relaxed),
        atomic_load_explicit(&eng->active_debts_count, memory_order_relaxed),
        atomic_load_explicit(&eng->emergency_evac_open, memory_order_acquire) ? "true" : "false",
        (unsigned long long)t_allow,
        (unsigned long long)t_off,
        (unsigned long long)t_exit_d,
        (unsigned long long)t_hl,
        (unsigned long long)t_oda,
        (unsigned long long)t_pb,
        (unsigned long long)t_imp,
        (unsigned long long)t_xd,
        (unsigned long long)atomic_load_explicit(&eng->stat_itso_fulfillments, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&eng->stat_barcode_scans, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&eng->stat_tvm_tod_collections, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&eng->stat_total_cap_savings_p, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&eng->stat_debts_cleared, memory_order_relaxed),
        (unsigned long long)tsnap.metrics[RAIL_METRIC_TAP_HOTLIST_CHECK].p50_ns,
        (unsigned long long)tsnap.metrics[RAIL_METRIC_TAP_HOTLIST_CHECK].p99_ns,
        (unsigned long long)tsnap.metrics[RAIL_METRIC_TAP_GATE_END2END].p50_ns,
        (unsigned long long)tsnap.metrics[RAIL_METRIC_TAP_GATE_END2END].p99_ns,
        (unsigned long long)tsnap.counters[RAIL_CTR_HOT_PATH_MALLOCS]);
}

#undef RAIL_CL__MS_PER_MIN
#undef RAIL_CL__MS_PER_HOUR
#undef RAIL_CL__MS_PER_DAY
#undef RAIL_CL__MAX_UTC_MS
#undef RAIL_CL__MAX_HL_LOAD
#undef RAIL_CL__WIRE_HDR_SIGN
#undef RAIL_CL__EOD_CHUNK_SZ
#undef RAIL_CL__CPU_RELAX

#endif /* RAIL_CONTACTLESS_IMPL_DONE */
#endif /* RAIL_CONTACTLESS_IMPLEMENTATION */
