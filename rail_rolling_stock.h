/*
 * rail_rolling_stock.h - Level 3c Pure ISO C11 STB Single-Header Rolling Stock & Seat Engine
 *
 * UK Rolling Stock Consist Catalog, 64-Stop Seat/Cycle Bitmasks & War-Room Simulator:
 *   1. Simulated UK National Rail & Eurostar seating plans (.rodata)
 *      - Class 801 9-Car Azuma (480 seats), Class 800 5-Car Azuma (280 seats),
 *        Class 390 11-Car Pendolino (512 seats), Class 221 5-Car Voyager (256 seats),
 *        Class 374 Eurostar e320 (512 reserve-block seats)
 *   2. 64-Stop Segment Occupancy Bitmask Engine (Cache-Aligned & Vectorized)
 *      - _Alignas(64) contiguous uint64_t[512] seats + PRM wheelchair + bike spaces
 *      - Two-phase TTL-bounded HOLD -> COMMIT / RELEASE / SWEEP + SEA2 WAL checkpoints
 *      - Atomic dedicated cycle bay commit (rail_store_bike_hold_commit) & uncommit
 *      - Attribute-aware preference holds & lock-free per-coach crowding (<100 ns)
 *   3. PRM-First Consist-Swap Engine & 100% Read-Only Counterfactual War-Room Simulator
 *      - Deterministic 3-pass priority re-seating (PRM -> First Class -> Standard)
 *      - Atomic WAL SEA2 checkpoint + active PRM/Bike hold remap + outbox + audit chain
 *
 * Acyclic DAG: includes ONLY "rail_core.h", "rail_uk_data.h", "rail_compliance.h",
 *              "rail_storage_sqlite.h" (zero <sqlite3.h> or OS headers in public decls).
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_rolling_stock.h"
 *   In EXACTLY ONE .c file:   #define RAIL_ROLLING_STOCK_IMPLEMENTATION
 *                             #include "rail_rolling_stock.h"
 */

#ifndef RAIL_ROLLING_STOCK_H
#define RAIL_ROLLING_STOCK_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"
#include "rail_storage_sqlite.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, CAPACITY LIMITS, ROLLING STOCK & SEAT ATTRIBUTE FLAGS       */
/* ========================================================================= */

#define RAIL_MAX_TRAIN_SEATS         512u
#define RAIL_MAX_PRM_SPACES            8u
#define RAIL_MAX_BIKE_SPACES          16u
#define RAIL_MAX_SEAT_HOLDS          512u

typedef enum rail_seat_space_kind {
    RAIL_SPACE_STANDARD       = 0,
    RAIL_SPACE_FIRST_CLASS    = 1,
    RAIL_SPACE_PRM_WHEELCHAIR = 2,
    RAIL_SPACE_BIKE           = 3
} rail_seat_space_kind_t;

typedef enum rail_seat_hold_state {
    RAIL_HOLD_EMPTY     = 0,
    RAIL_HOLD_HELD      = 1,
    RAIL_HOLD_COMMITTED = 2
} rail_seat_hold_state_t;

/* UK National Rail & Eurostar Rolling Stock Consist Templates (.rodata) */
typedef enum rail_rolling_stock_id {
    RAIL_STOCK_CLASS_801_9CAR  = 0, /* LNER/GWR Azuma 9-Car: 480 seats (Coaches A..J, skips I) */
    RAIL_STOCK_CLASS_800_5CAR  = 1, /* LNER/GWR Azuma 5-Car: 280 seats (Coaches A..E) */
    RAIL_STOCK_CLASS_390_11CAR = 2, /* Avanti West Coast Pendolino 11-Car: 512 seats (A..L) */
    RAIL_STOCK_CLASS_221_5CAR  = 3, /* CrossCountry Super Voyager 5-Car: 256 seats (A..E) */
    RAIL_STOCK_CLASS_374_E320  = 4, /* Eurostar e320 Velaro: 512 reserve-block seats (A..K) */
    RAIL_STOCK_COUNT_          = 5
} rail_rolling_stock_id_t;

/* Seat attribute bitflags (uint16_t) for preference matching & 3D coach rendering */
#define RAIL_SEAT_ATTR_FIRST_CLASS     ((uint16_t)(1u << 0u))
#define RAIL_SEAT_ATTR_STANDARD        ((uint16_t)(1u << 1u))
#define RAIL_SEAT_ATTR_WINDOW          ((uint16_t)(1u << 2u))
#define RAIL_SEAT_ATTR_AISLE           ((uint16_t)(1u << 3u))
#define RAIL_SEAT_ATTR_TABLE           ((uint16_t)(1u << 4u))
#define RAIL_SEAT_ATTR_FORWARD         ((uint16_t)(1u << 5u))
#define RAIL_SEAT_ATTR_BACKWARD        ((uint16_t)(1u << 6u))
#define RAIL_SEAT_ATTR_QUIET_COACH     ((uint16_t)(1u << 7u))
#define RAIL_SEAT_ATTR_POWER_SOCKET    ((uint16_t)(1u << 8u))
#define RAIL_SEAT_ATTR_PRM_WHEELCHAIR  ((uint16_t)(1u << 9u))
#define RAIL_SEAT_ATTR_BIKE            ((uint16_t)(1u << 10u))

typedef struct rail_rolling_stock_spec {
    rail_rolling_stock_id_t stock_id;
    const char             *code;
    const char             *name;
    const char             *coach_letters;
    uint8_t                 coach_count;
    uint8_t                 first_class_coaches;
    uint8_t                 quiet_coach_idx;
    uint8_t                 prm_count;
    uint8_t                 bike_count;
    uint16_t                active_seats;
    uint16_t                first_class_seats;
    uint16_t                coach_starts[12];
} rail_rolling_stock_spec_t;

typedef struct rail_seat_meta {
    char     coach_letter;
    uint8_t  coach_idx;
    uint8_t  row_num;
    char     seat_letter;
    uint16_t attr_mask;
    uint8_t  x_slot;
    bool     active;
} rail_seat_meta_t;

typedef struct rail_seat_hold {
    uint64_t                hold_id;
    uint64_t                leg_mask;
    uint64_t                expires_utc_ms;
    uint32_t                consist_epoch;
    uint16_t                seat_index;
    uint16_t                attr_mask;
    rail_rolling_stock_id_t stock_id;
    rail_seat_space_kind_t  space_kind;
    char                    coach_letter;
    uint8_t                 row_num;
    char                    seat_letter;
    bool                    formation_reversed;
} rail_seat_hold_t;

typedef struct rail_consist_swap_res {
    uint32_t                old_epoch;
    uint32_t                new_epoch;
    rail_rolling_stock_id_t old_stock;
    rail_rolling_stock_id_t new_stock;
    bool                    old_reversed;
    bool                    new_reversed;
    uint16_t                displaced_count;
    uint16_t                reseated_count;
    uint16_t                standing_voucher_count;
    uint16_t                prm_reseated_count;
    uint16_t                fc_reseated_count;
    uint16_t                std_reseated_count;
} rail_consist_swap_res_t;

typedef struct rail_seat_hold_slot {
    uint64_t hold_id;
    uint64_t leg_mask;
    uint64_t expires_utc_ms;
    uint64_t booking_id;
    uint16_t seat_index;
    uint8_t  space_kind;
    uint8_t  state;
    uint8_t  pad_[4];
} rail_seat_hold_slot_t;

/*
 * Cache-line-aligned 64-stop segment occupancy bitmasks for one train-date.
 * Bit i == 1 means segment i is occupied; free iff (seats[s] & leg_mask) == 0u.
 * hold_occupied_mask[8] fits 512 hold occupancy bits in 1 cache line (O(1) slot lookup).
 */
typedef struct rail_seat_inventory {
    RAIL_CACHELINE_ALIGN uint64_t seats[RAIL_MAX_TRAIN_SEATS];
    RAIL_CACHELINE_ALIGN uint64_t prm_spaces[RAIL_MAX_PRM_SPACES];
    RAIL_CACHELINE_ALIGN uint64_t bike_spaces[RAIL_MAX_BIKE_SPACES];
    RAIL_CACHELINE_ALIGN uint64_t hold_occupied_mask[RAIL_MAX_SEAT_HOLDS / 64u];
    char                          route_train_date[48];
    uint16_t                      corridor_id;
    uint16_t                      total_seats;
    uint16_t                      first_class_seats;
    uint8_t                       prm_count;
    uint8_t                       bike_count;
    uint8_t                       stop_count;
    bool                          inv_persisted;
    uint8_t                       pad_[2];
    uint32_t                      hold_count;
    uint64_t                      version;
    uint64_t                      earliest_expiry_ms;
    rail_seat_hold_slot_t         holds[RAIL_MAX_SEAT_HOLDS];
    rail_rolling_stock_id_t       stock_id;
    uint32_t                      consist_epoch;
    uint64_t                      owner_epoch; /* Fenced shard-lease epoch (defeats split-brain) */
    bool                          formation_reversed;
    uint8_t                       consist_pad_[3];
} rail_seat_inventory_t;


typedef enum rail_coach_crowd_level {
    RAIL_CROWD_QUIET    = 0, /* load_pct < 50%  */
    RAIL_CROWD_MODERATE = 1, /* 50% <= load_pct < 80% */
    RAIL_CROWD_BUSY     = 2  /* load_pct >= 80% */
} rail_coach_crowd_level_t;


/* Counterfactual Disruption War-Room "What-If" Simulation Result (100% read-only) */
typedef struct rail_store_warroom_sim {
    char            route_train_date[48];
    uint32_t        affected_bookings;
    bool            suppressed_small_cell; /* true when 0 < affected_bookings < 10 */
    rail_money_t    projected_repay_minor;
    rail_currency_t currency;
    uint32_t        projected_reassigned;
    uint32_t        projected_prm_preserved;
    uint32_t        projected_standing_vouchers;
    bool            would_trigger_ticket_acceptance;
    uint64_t        sim_ns;
} rail_store_warroom_sim_t;


/* Per-coach live seat-density crowding advisory (derived lock-free from bitmasks) */
typedef struct rail_store_coach_crowd {
    char     coach_letter;
    bool     is_first_class;
    uint16_t active_seats;
    uint16_t occupied_seats;
    uint16_t free_seats;
    uint8_t  load_pct;    /* 0..100 integer percentage */
    uint8_t  crowd_level; /* rail_coach_crowd_level_t: 0=QUIET, 1=MODERATE, 2=BUSY */
} rail_store_coach_crowd_t;


/* ========================================================================= */
/* 2. PUBLIC API: 64-STOP SEAT/CYCLE ENGINE, CONSIST-SWAP, CROWDING & SIM    */
/* ========================================================================= */

/**
 * rail_seat_inv_init - Initialize an empty 64-stop segment occupancy bitmask structure.
 *
 * Preconditions: @inv and @route_train_date non-NULL; stop_count in [2..64];
 *   total_seats in [1..RAIL_MAX_TRAIN_SEATS]; first_class_seats <= total_seats;
 *   prm_count <= RAIL_MAX_PRM_SPACES; bike_count <= RAIL_MAX_BIKE_SPACES.
 * Invariants: Zeroes all _Alignas(64) bitmask arrays and hold slots (zero malloc).
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_seat_inv_init(
    rail_seat_inventory_t *inv,
    const char *route_train_date,
    uint16_t corridor_id,
    uint8_t stop_count,
    uint16_t total_seats,
    uint16_t first_class_seats,
    uint8_t prm_count,
    uint8_t bike_count);

/**
 * rail_seat_inv_count_free - Auto-vectorized branchless 64-stop free space counter.
 *
 * Purpose/WHY: Counts seats/PRM/bike spaces where (arr[i] & @leg_mask) == 0u via
 *   rail_vec_count_bitmask_free_u64() (AVX2/NEON/RVV zero-intrinsic vectorization).
 * Preconditions: @inv non-NULL; @leg_mask != 0.
 * Returns: Number of available spaces for the requested journey segment mask.
 */
RAIL_DEF size_t rail_seat_inv_count_free(
    const rail_seat_inventory_t *inv,
    rail_seat_space_kind_t space_kind,
    uint64_t leg_mask);

/**
 * rail_store_seat_inv_save / rail_store_seat_inv_load - Persist/hydrate bitmasks in SQLite.
 *
 * Purpose/WHY: Durably checkpoints the 64-stop bitmask BLOB into train_inventory.
 * Preconditions: @store open; @inv non-NULL.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_inv_save(
    rail_store_t *store, const rail_seat_inventory_t *inv);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_inv_load(
    rail_store_t *store, const char *route_train_date, rail_seat_inventory_t *out_inv);

/**
 * rail_store_seat_hold - Allocate a TTL-bounded 64-stop overlapping-leg seat hold.
 *
 * Purpose/WHY: Two-phase reservation holding a seat bitmask without holding a DB
 *   transaction open during slow 3DS2/PSP auth; allows disjoint legs (e.g. KGX->YRK
 *   and YRK->EDB) to share the same physical seat cleanly.
 * Preconditions: @inv, @out_hold_id, @out_seat_index non-NULL; @leg_mask != 0;
 *   @ttl_ms > 0. @store may be NULL for pure in-memory actor benchmark mode.
 * Telemetry: Records RAIL_METRIC_SEAT_HOLD.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT (sold out / hold table full), RAIL_ERR_INVALID, or DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_hold(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    rail_seat_space_kind_t space_kind,
    uint64_t leg_mask,
    uint64_t ttl_ms,
    uint64_t now_utc_ms,
    uint64_t *out_hold_id,
    uint16_t *out_seat_index);

/**
 * rail_store_seat_commit - Permanently commit an active unexpired seat hold to @booking_id.
 *
 * Preconditions: @inv non-NULL; @hold_id > 0; @booking_id > 0; @store_or_null optional.
 * Invariants: Rejects expired holds (automatically releasing their bits) with RAIL_ERR_TIMEOUT.
 * Telemetry: Records RAIL_METRIC_SEAT_COMMIT.
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_TIMEOUT, RAIL_ERR_CONFLICT, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_commit(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t hold_id,
    uint64_t booking_id,
    uint64_t now_utc_ms);

/**
 * rail_store_seat_release - Release an uncommitted seat hold and clear its segment bits.
 *
 * Preconditions: @inv non-NULL; @hold_id > 0; @store_or_null optional.
 * Invariants: Refuses to release an already-COMMITTED seat (returns RAIL_ERR_CONFLICT).
 * Returns: RAIL_OK, RAIL_ERR_NOT_FOUND, RAIL_ERR_CONFLICT, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_release(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t hold_id);

/**
 * rail_store_seat_sweep_expired - Reclaim all HELD slots whose expires_utc_ms <= now_utc_ms.
 *
 * Preconditions: @inv non-NULL; @store_or_null and @out_released optional.
 * Returns: RAIL_OK or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_sweep_expired(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t now_utc_ms,
    size_t *out_released);

/**
 * rail_stock_get_spec - Return immutable .rodata UK Rolling Stock specification.
 *
 * Purpose/WHY: Exposes constant coach counts, seat ranges, and quiet/PRM layout metadata
 *   for UK National Rail and Eurostar consist templates with zero heap allocation.
 * Preconditions: @stock is a valid rail_rolling_stock_id_t (out-of-range defaults safely).
 * Invariants: Wait-free read from immutable .rodata; never returns NULL.
 * Returns: Non-NULL pointer to static const rail_rolling_stock_spec_t.
 */
RAIL_DEF const rail_rolling_stock_spec_t *rail_stock_get_spec(rail_rolling_stock_id_t stock);

/**
 * rail_seat_inv_init_stock - Initialize a train-date inventory from a UK rolling stock template.
 *
 * Purpose/WHY: Populates total_seats, first_class_seats, prm_count, bike_count, stock_id,
 *   consist_epoch=1, and formation_reversed cleanly from immutable .rodata specs.
 * Preconditions: @inv and non-empty @route_train_date; @stop_count in [2..64]; valid @stock_id.
 * Invariants: Zero heap allocation; all seat, PRM, and bike bitmasks initialized empty.
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_seat_inv_init_stock(
    rail_seat_inventory_t *inv,
    const char *route_train_date,
    uint16_t corridor_id,
    uint8_t stop_count,
    rail_rolling_stock_id_t stock_id,
    bool formation_reversed);

/**
 * rail_seat_get_meta - Pure O(1) seat metadata resolver (.rodata, zero malloc).
 *
 * Purpose/WHY: Maps physical @seat_idx to coach letter, row number, seat letter, layout
 *   x_slot (0..3), and attribute bitflags, automatically flipping FORWARD <-> BACKWARD
 *   when @reversed == true.
 * Preconditions: @out non-NULL.
 * Invariants: Pure functional; sets out->active = false if @seat_idx >= active_seats.
 * Returns: void (writes caller-owned *@out).
 */
RAIL_DEF void rail_seat_get_meta(
    rail_rolling_stock_id_t stock,
    bool reversed,
    uint16_t seat_idx,
    rail_seat_meta_t *out);

/**
 * rail_store_seat_hold_prefs - Attribute-aware seat hold with consist_epoch concurrency guard.
 *
 * Purpose/WHY: Allocates a specific seat or first free seat matching @required_attrs in
 *   <50 ns (RAM), rejecting stale seat-map views via @expected_consist_epoch_or_0 so a
 *   rolling-stock consist swap never silently mis-seats a passenger.
 * Preconditions: @inv and @out_hold non-NULL; @leg_mask != 0; @ttl_ms > 0.
 * Invariants: Mutates *@inv only after SQLite commit (when @store_or_null open); zero malloc.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT (epoch mismatch / no matching free seat),
 *   RAIL_ERR_OVERFLOW, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_hold_prefs(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    uint16_t required_attrs,
    int32_t specific_seat_or_neg1,
    uint32_t expected_consist_epoch_or_0,
    uint64_t now_utc_ms,
    uint64_t ttl_ms,
    rail_seat_hold_t *out_hold);

/**
 * rail_store_consist_swap - Operator rolling-stock swap with deterministic PRM-first re-seating.
 *
 * Purpose/WHY: Handles short-formations (e.g., 9-Car 480 seats -> 5-Car 280 seats) and
 *   reversed sets: increments consist_epoch, deterministically re-seats displaced passengers
 *   in strict priority (PRM Wheelchair -> First Class -> Window/Table/Direction Standard ->
 *   any remaining seat -> standing voucher), remaps FC/Standard/PRM/Bike holds atomically,
 *   and enqueues "rail.notify.consist_changed" outbox + signed audit entry.
 * Preconditions: @inv non-NULL; @new_stock < RAIL_STOCK_COUNT_; @out_res optional.
 * Invariants: When @store_or_null == NULL runs 100% in-memory with zero DB I/O; active holds
 *   never retain out-of-range indices after swap.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_COLD RAIL_NODISCARD rail_err_t rail_store_consist_swap(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    rail_rolling_stock_id_t new_stock,
    bool new_reversed,
    uint64_t now_utc_ms,
    rail_consist_swap_res_t *out_res);

/**
 * rail_store_seat_map_json - Emit live compact JSON seat-map snapshot for API & 3D selector.
 *
 * Purpose/WHY: Serializes rolling stock metadata, consist_epoch, formation_reversed, coach
 *   summaries, and per-seat state (0=free, 1=held, 2=reserved) + attributes into @out_buf
 *   with zero heap allocation. Pass @coach_idx_or_neg1 < 0 for all coaches or 0..coaches-1.
 * Preconditions: @inv and @out_buf non-NULL; @leg_mask != 0.
 * Invariants: Read-only on *@inv; zero malloc; bounded write into @out_buf.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM (buffer truncated).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_seat_map_json(
    const rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    int32_t coach_idx_or_neg1,
    rail_buf_t *out_buf);


/**
 * rail_store_bike_hold_commit - Atomically allocate and commit a dedicated cycle bay.
 *
 * Purpose/WHY: Allocates the first free cycle bay b in [0..inv->bike_count-1] whose 64-stop
 *   segment mask is disjoint from @leg_mask, sets bits, checkpoints SEA2 BLOB when
 *   @store_or_null is open, and returns 1-based bay number (1..16) in *@out_bike_slot_1based.
 * Preconditions: @inv and @out_bike_slot_1based non-NULL; @leg_mask != 0.
 * Invariants: Rolls back in-memory bitmask if WAL checkpoint fails; zero heap allocation.
 * Returns: RAIL_OK, RAIL_ERR_CONFLICT (all cycle bays full), RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_bike_hold_commit(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    uint64_t booking_id,
    uint64_t now_utc_ms,
    uint16_t *out_bike_slot_1based);

/**
 * rail_store_seat_uncommit - Release committed seat and optional cycle bay on refund/exchange.
 *
 * Purpose/WHY: Clears committed @leg_mask bits on @inv->seats[@seat_index] (when valid) and
 *   @inv->bike_spaces[@bike_slot_1based - 1] (when > 0), increments version, and atomically
 *   checkpoints the SEA2 BLOB to SQLite when @store_or_null is open.
 * Preconditions: @inv non-NULL; @leg_mask != 0; @seat_index < total_seats or 0xFFFFu;
 *   @bike_slot_1based <= inv->bike_count.
 * Invariants: Restores prior RAM bitmasks on DB error so RAM and WAL never diverge.
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_seat_uncommit(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    uint16_t seat_index,
    uint16_t bike_slot_1based,
    uint64_t now_utc_ms);



/**
 * rail_store_coach_crowding - Lock-free per-coach seat-occupancy & crowding advisory.
 *
 * Purpose/WHY: Computes exact per-coach active/occupied/free seat counts, integer load_pct,
 *   and QUIET(<50%)/MODERATE(50-79%)/BUSY(>=80%) advisory directly from @inv->seats[]
 *   64-stop bitmasks for @leg_mask in <2 us with zero malloc and zero DB I/O.
 * Preconditions: @inv and @out_count non-NULL; @leg_mask != 0; @out non-NULL when @max_coaches>0.
 * Invariants: Read-only on *@inv; branchless L1-resident scan; zero floating-point math.
 * Returns: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_coach_crowding(
    const rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    rail_store_coach_crowd_t *out,
    size_t max_coaches,
    size_t *out_count);


/**
 * rail_store_simulate_disruption / rail_store_simulate_disruption_ex - Counterfactual
 * Disruption War-Room "What-If" simulator.
 *
 * Purpose/WHY: Executes exact NRCoT/EU Delay Repay calculation over active bookings on
 *   @route_train_date (tenant-scoped by @toc_code) and (when @proposed_new_stock_or_neg1 >= 0
 *   && @inv_or_null != NULL) simulates PRM-first consist-swap reseating purely in memory.
 *   Passing caller-owned @scratch_inv_or_null to _ex avoids a 23 KiB stack copy on HTTP workers.
 * Preconditions: @store open; @principal authorized for @toc_code; @route_train_date,
 *   @toc_code, and @out non-NULL. Zero heap allocation.
 * Invariants: STRICTLY 100% READ-ONLY — performs ZERO SQLite writes and NEVER mutates
 *   *@inv_or_null. Returns k-anonymous aggregate metrics + measured sim_ns duration.
 * Returns: RAIL_OK, RAIL_ERR_DENIED, RAIL_ERR_INVALID, RAIL_ERR_OVERFLOW, or RAIL_ERR_DB.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_store_simulate_disruption_ex(
    rail_store_t *store,
    const rail_seat_inventory_t *inv_or_null,
    rail_seat_inventory_t *scratch_inv_or_null,
    const rail_op_principal_t *principal,
    const char *route_train_date,
    const char *toc_code,
    uint32_t proposed_delay_min,
    bool proposed_cancel,
    int32_t proposed_new_stock_or_neg1,
    bool proposed_reversed,
    uint64_t now_utc_ms,
    rail_store_warroom_sim_t *out);

/**
 * rail_seat_inv_count_any_free - Count active seats with >=1 free segment across the full route.
 *
 * Purpose/WHY: Drives wait-free sold-out fast-fail (409 SOLD_OUT in <200 ns before locks/DB/PSP)
 *   while guaranteeing ZERO false sold-out rejections for partial-leg journeys.
 */
RAIL_DEF RAIL_UNUSED uint16_t rail_seat_inv_count_any_free(const rail_seat_inventory_t *inv);

/**
 * rail_seat_inv_check_lease - Enforce monotonic shard-lease fencing on a train inventory.
 *
 * Purpose/WHY: Prevents split-brain double-booking under rolling DC partitions by rejecting any
 *   mutating write carrying a stale ring/lease epoch (@req_epoch < @inv->owner_epoch).
 * Returns: RAIL_OK (advancing owner_epoch if newer), RAIL_ERR_FENCED, or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_seat_inv_check_lease(
    rail_seat_inventory_t *inv, uint64_t req_epoch);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_store_simulate_disruption(
    rail_store_t *store,
    const rail_seat_inventory_t *inv_or_null,
    const rail_op_principal_t *principal,
    const char *route_train_date,
    const char *toc_code,
    uint32_t proposed_delay_min,
    bool proposed_cancel,
    int32_t proposed_new_stock_or_neg1,
    bool proposed_reversed,
    uint64_t now_utc_ms,
    rail_store_warroom_sim_t *out);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_ROLLING_STOCK_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_ROLLING_STOCK_IMPLEMENTATION
#ifndef RAIL_ROLLING_STOCK_IMPL_DONE
#define RAIL_ROLLING_STOCK_IMPL_DONE

#include <sqlite3.h>

#if defined(__GNUC__) || defined(__clang__)
  #define RAIL_RS__NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
  #define RAIL_RS__NOINLINE __declspec(noinline)
#else
  #define RAIL_RS__NOINLINE
#endif

#define RAIL_RS__BLOB_MAGIC_INV  0x53454154u /* "SEAT" (v1 legacy) */
#define RAIL_RS__BLOB_MAGIC_INV2 0x53454132u /* "SEA2" (v2 w/ rolling stock & consist_epoch) */

typedef enum rail_rs__stmt_id {
    RAIL_RS_STMT_TX_BEGIN_IMM = (int)RAIL_STORE_RS_STMT_BASE,
    RAIL_RS_STMT_TX_COMMIT,
    RAIL_RS_STMT_TX_ROLLBACK,
    RAIL_RS_STMT_SEAT_INV_UPSERT,
    RAIL_RS_STMT_SEAT_HOLD_INS,
    RAIL_RS_STMT_SEAT_HOLD_GET,
    RAIL_RS_STMT_SEAT_HOLD_DEL_EXP,
    RAIL_RS_STMT_SEAT_HOLD_COMMIT,
    RAIL_RS_STMT_SEAT_HOLD_DEL_ONE,
    RAIL_RS_STMT_SEAT_HOLD_REMAP,
    RAIL_RS_STMT_OUTBOX_INS,
    RAIL_RS_STMT_AUDIT_INS,
    RAIL_RS_STMT_SIM_DISRUPT_BK,
    RAIL_RS_STMT_COUNT_
} rail_rs__stmt_id_t;

RAIL_STATIC_ASSERT((size_t)RAIL_RS_STMT_COUNT_ <= (size_t)RAIL_STORE_STMT_CACHE_MAX,
                   "rail_rolling_stock.h statements must fit within RAIL_STORE_STMT_CACHE_MAX");

/* ========================================================================= */
/* INTERNAL HELPERS (SELF-CONTAINED rail_rs__* PREFIX, ZERO COLLISIONS)      */
/* ========================================================================= */

static void rail_rs__copy_str(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static rail_err_t rail_rs__exec_sql(sqlite3 *db, const char *sql)
{
    char *errmsg = NULL;
    int   rc;
    if (!db || !sql) return RAIL_ERR_INVALID;
    rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (errmsg) sqlite3_free(errmsg);
    return (rc == SQLITE_OK) ? RAIL_OK : RAIL_ERR_DB;
}

static rail_err_t rail_rs__map_sqlite_err(int rc);

/* Lazy SQLITE_PREPARE_PERSISTENT statement cache (eliminates per-query SQL parse/plan) */
static sqlite3_stmt *rail_rs__cached_stmt(
    rail_store_t *store, rail_rs__stmt_id_t id, const char *sql)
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

static void rail_rs__stmt_reset(sqlite3_stmt *stmt)
{
    if (stmt) {
        (void)sqlite3_reset(stmt);
        (void)sqlite3_clear_bindings(stmt);
    }
}

static rail_err_t rail_rs__tx_step(
    rail_store_t *store, rail_rs__stmt_id_t id, const char *sql)
{
    sqlite3_stmt *stmt = rail_rs__cached_stmt(store, id, sql);
    int           rc;
    if (!stmt) return RAIL_ERR_DB;
    rc = sqlite3_step(stmt);
    rail_rs__stmt_reset(stmt);
    return (rc == SQLITE_DONE) ? RAIL_OK : rail_rs__map_sqlite_err(rc);
}

static rail_err_t rail_rs__tx_begin(rail_store_t *store)
{
    return rail_rs__tx_step(store, RAIL_RS_STMT_TX_BEGIN_IMM, "BEGIN IMMEDIATE;");
}

static rail_err_t rail_rs__tx_commit(rail_store_t *store)
{
    return rail_rs__tx_step(store, RAIL_RS_STMT_TX_COMMIT, "COMMIT;");
}

static void rail_rs__tx_rollback(rail_store_t *store)
{
    if (!store || !store->db_handle) return;
    if (sqlite3_get_autocommit((sqlite3 *)store->db_handle) != 0) return;
    if (rail_rs__tx_step(store, RAIL_RS_STMT_TX_ROLLBACK, "ROLLBACK;") != RAIL_OK) {
        (void)rail_rs__exec_sql((sqlite3 *)store->db_handle, "ROLLBACK;");
    }
}

static uint32_t rail_rs__ctz64(uint64_t v)
{
    if (v == 0u) return 64u;
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(v);
#else
    {
        uint32_t n = 0u;
        while ((v & 1u) == 0u) { v >>= 1u; n++; }
        return n;
    }
#endif
}

static int rail_rs__bind_text_safe(sqlite3_stmt *stmt, int idx, const char *s)
{
    size_t len;
    if (!s) return sqlite3_bind_null(stmt, idx);
    len = strlen(s);
    if (len > (size_t)INT_MAX) return SQLITE_TOOBIG;
    return sqlite3_bind_text(stmt, idx, s, (int)len, SQLITE_TRANSIENT);
}

static int rail_rs__bind_blob_safe(sqlite3_stmt *stmt, int idx, const void *p, size_t len)
{
    if (!p) return sqlite3_bind_null(stmt, idx);
    if (len > (size_t)INT_MAX) return SQLITE_TOOBIG;
    return sqlite3_bind_blob(stmt, idx, p, (int)len, SQLITE_TRANSIENT);
}

static rail_err_t rail_rs__map_sqlite_err(int rc)
{
    if (rc == SQLITE_OK || rc == SQLITE_ROW || rc == SQLITE_DONE) return RAIL_OK;
    if (rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_UNIQUE ||
        rc == SQLITE_CONSTRAINT_PRIMARYKEY) {
        return RAIL_ERR_CONFLICT;
    }
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) return RAIL_ERR_TIMEOUT;
    if (rc == SQLITE_NOMEM) return RAIL_ERR_NOMEM;
    return RAIL_ERR_DB;
}

static rail_rights_regime_t rail_rs__regime_for_toc(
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


/* ========================================================================= */
/* 2. 64-STOP SEGMENT SEAT-OCCUPANCY BITMASK & ROLLING-STOCK CONSIST ENGINE  */
/* ========================================================================= */

/* Immutable .rodata UK National Rail & Eurostar Rolling Stock Consist Templates */
static const rail_rolling_stock_spec_t k_rail_stock_specs[RAIL_STOCK_COUNT_] = {
    {
        RAIL_STOCK_CLASS_801_9CAR,
        "CLASS_801_9CAR",
        "Class 801 Azuma (9-Car)",
        "ABCDEFGHJ", /* Real UK Azuma skips 'I' */
        9u, 2u, 2u, 4u, 6u, 480u, 96u,
        { 0u, 48u, 96u, 152u, 208u, 264u, 320u, 376u, 432u, 480u, 480u, 480u }
    },
    {
        RAIL_STOCK_CLASS_800_5CAR,
        "CLASS_800_5CAR",
        "Class 800 Azuma (5-Car)",
        "ABCDE",
        5u, 1u, 1u, 2u, 4u, 280u, 48u,
        { 0u, 48u, 108u, 168u, 224u, 280u, 280u, 280u, 280u, 280u, 280u, 280u }
    },
    {
        RAIL_STOCK_CLASS_390_11CAR,
        "CLASS_390_11CAR",
        "Class 390 Pendolino (11-Car)",
        "ABCDEFGHJKL",
        11u, 3u, 3u, 4u, 4u, 512u, 108u,
        { 0u, 36u, 72u, 108u, 160u, 212u, 264u, 316u, 368u, 416u, 464u, 512u }
    },
    {
        RAIL_STOCK_CLASS_221_5CAR,
        "CLASS_221_5CAR",
        "Class 221 Voyager (5-Car)",
        "ABCDE",
        5u, 1u, 1u, 2u, 4u, 256u, 36u,
        { 0u, 36u, 92u, 148u, 204u, 256u, 256u, 256u, 256u, 256u, 256u, 256u }
    },
    {
        RAIL_STOCK_CLASS_374_E320,
        "CLASS_374_E320",
        "Class 374 Eurostar e320",
        "ABCDEFGHJK",
        10u, 4u, 4u, 4u, 4u, 512u, 144u,
        { 0u, 36u, 72u, 108u, 144u, 208u, 272u, 332u, 392u, 452u, 512u, 512u }
    }
};

RAIL_DEF const rail_rolling_stock_spec_t *rail_stock_get_spec(rail_rolling_stock_id_t stock)
{
    if ((uint32_t)stock >= (uint32_t)RAIL_STOCK_COUNT_) {
        return &k_rail_stock_specs[RAIL_STOCK_CLASS_801_9CAR];
    }
    return &k_rail_stock_specs[stock];
}

RAIL_DEF void rail_seat_get_meta(
    rail_rolling_stock_id_t stock,
    bool reversed,
    uint16_t seat_idx,
    rail_seat_meta_t *out)
{
    const rail_rolling_stock_spec_t *spec;
    uint8_t                          cidx = 0u;
    uint16_t                         c_start, c_count, local_idx;
    uint16_t                         spr, row_0, rows_in_coach, col;
    bool                             is_fc, is_table, base_fwd, faces_fwd;
    uint16_t                         attrs = RAIL_SEAT_ATTR_POWER_SOCKET;

    if (!out) return;
    memset(out, 0, sizeof(*out));
    spec = rail_stock_get_spec(stock);
    if (seat_idx >= spec->active_seats) {
        out->active = false;
        return;
    }

    for (uint8_t c = 0u; c < spec->coach_count; ++c) {
        if (seat_idx < spec->coach_starts[c + 1u]) {
            cidx = c;
            break;
        }
    }
    c_start       = spec->coach_starts[cidx];
    c_count       = (uint16_t)(spec->coach_starts[cidx + 1u] - c_start);
    local_idx     = (uint16_t)(seat_idx - c_start);
    is_fc         = (cidx < spec->first_class_coaches);
    spr           = is_fc ? 3u : 4u;
    rows_in_coach = (uint16_t)(c_count / spr);
    row_0         = (uint16_t)(local_idx / spr);
    col           = (uint16_t)(local_idx % spr);

    attrs |= is_fc ? RAIL_SEAT_ATTR_FIRST_CLASS : RAIL_SEAT_ATTR_STANDARD;
    if (cidx == spec->quiet_coach_idx) attrs |= RAIL_SEAT_ATTR_QUIET_COACH;

    /* Dedicated accessible PRM wheelchair bay seats: front Standard coach + rear coach G on >=9-car */
    if ((cidx == spec->first_class_coaches && local_idx < 2u) ||
        (spec->coach_count >= 9u && cidx == 6u && local_idx < 2u)) {
        attrs |= RAIL_SEAT_ATTR_PRM_WHEELCHAIR;
    }

    if (is_fc) {
        /* Realistic UK 2+1 First Class layout: Solo left window ('A'), right aisle ('D'), right window ('F') */
        if (col == 0u)      { out->seat_letter = 'A'; out->x_slot = 0u; attrs |= RAIL_SEAT_ATTR_WINDOW; }
        else if (col == 1u) { out->seat_letter = 'D'; out->x_slot = 2u; attrs |= RAIL_SEAT_ATTR_AISLE;  }
        else                { out->seat_letter = 'F'; out->x_slot = 3u; attrs |= RAIL_SEAT_ATTR_WINDOW; }
    } else {
        /* Realistic UK 2+2 Standard layout: 'A' window, 'B' aisle, 'C' aisle, 'D' window */
        if (col == 0u)      { out->seat_letter = 'A'; out->x_slot = 0u; attrs |= RAIL_SEAT_ATTR_WINDOW; }
        else if (col == 1u) { out->seat_letter = 'B'; out->x_slot = 1u; attrs |= RAIL_SEAT_ATTR_AISLE;  }
        else if (col == 2u) { out->seat_letter = 'C'; out->x_slot = 2u; attrs |= RAIL_SEAT_ATTR_AISLE;  }
        else                { out->seat_letter = 'D'; out->x_slot = 3u; attrs |= RAIL_SEAT_ATTR_WINDOW; }
    }

    /* Facing 4-seat/2-seat table bays at row pairs (2,3), (8,9), and (12,13) when >=14 rows */
    is_table = (row_0 == 2u || row_0 == 3u || row_0 == 8u || row_0 == 9u ||
                (rows_in_coach >= 14u && (row_0 == 12u || row_0 == 13u)));
    if (is_table) {
        attrs   |= RAIL_SEAT_ATTR_TABLE;
        base_fwd = ((row_0 & 1u) == 0u);
    } else {
        base_fwd = (row_0 < (uint16_t)(rows_in_coach / 2u));
    }

    /* Flip FORWARD <-> BACKWARD cleanly whenever formation_reversed == true */
    faces_fwd = reversed ? !base_fwd : base_fwd;
    attrs    |= faces_fwd ? RAIL_SEAT_ATTR_FORWARD : RAIL_SEAT_ATTR_BACKWARD;

    out->coach_letter = spec->coach_letters[cidx];
    out->coach_idx    = cidx;
    out->row_num      = (uint8_t)(row_0 + 1u);
    out->attr_mask    = attrs;
    out->active       = true;
}

RAIL_DEF rail_err_t rail_seat_inv_init(
    rail_seat_inventory_t *inv,
    const char *route_train_date,
    uint16_t corridor_id,
    uint8_t stop_count,
    uint16_t total_seats,
    uint16_t first_class_seats,
    uint8_t prm_count,
    uint8_t bike_count)
{
    if (!inv || !route_train_date || !route_train_date[0] ||
        strlen(route_train_date) >= sizeof(inv->route_train_date)) return RAIL_ERR_INVALID;
    if (stop_count < 2u || stop_count > 64u) return RAIL_ERR_INVALID;
    if (total_seats == 0u || total_seats > RAIL_MAX_TRAIN_SEATS) return RAIL_ERR_INVALID;
    if (first_class_seats > total_seats) return RAIL_ERR_INVALID;
    if (prm_count > RAIL_MAX_PRM_SPACES || bike_count > RAIL_MAX_BIKE_SPACES) return RAIL_ERR_INVALID;

    memset(inv, 0, sizeof(*inv));
    rail_rs__copy_str(inv->route_train_date, sizeof(inv->route_train_date), route_train_date);
    inv->corridor_id        = corridor_id;
    inv->stop_count         = stop_count;
    inv->total_seats        = total_seats;
    inv->first_class_seats  = first_class_seats;
    inv->prm_count          = prm_count;
    inv->bike_count         = bike_count;
    inv->inv_persisted      = false;
    inv->version            = 1u;
    inv->earliest_expiry_ms = UINT64_MAX;
    inv->stock_id           = RAIL_STOCK_CLASS_801_9CAR;
    inv->consist_epoch      = 1u;
    inv->owner_epoch        = 1u;
    inv->formation_reversed = false;
    return RAIL_OK;
}

RAIL_DEF RAIL_UNUSED uint16_t rail_seat_inv_count_any_free(const rail_seat_inventory_t *inv)
{
    uint64_t full_mask;
    uint16_t n_seats;
    uint16_t free_cnt = 0u;

    if (!inv || inv->stop_count < 2u || inv->total_seats == 0u) return 0u;
    n_seats   = (inv->total_seats > RAIL_MAX_TRAIN_SEATS) ? (uint16_t)RAIL_MAX_TRAIN_SEATS : inv->total_seats;
    /* N stops form N-1 segments, including the 64-stop case (bits 0..62). */
    if (inv->stop_count > 64u) return 0u;
    full_mask = (UINT64_C(1) << (inv->stop_count - 1u)) - UINT64_C(1);

    for (uint16_t i = 0u; i < n_seats; ++i) {
        if ((inv->seats[i] & full_mask) != full_mask) {
            free_cnt++;
        }
    }
    return free_cnt;
}

RAIL_DEF RAIL_UNUSED RAIL_NODISCARD rail_err_t rail_seat_inv_check_lease(
    rail_seat_inventory_t *inv, uint64_t req_epoch)
{
    if (!inv) return RAIL_ERR_INVALID;
    if (req_epoch == 0u) return RAIL_OK;
    if (req_epoch < inv->owner_epoch) return RAIL_ERR_FENCED;
    if (req_epoch > inv->owner_epoch) inv->owner_epoch = req_epoch;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_seat_inv_init_stock(
    rail_seat_inventory_t *inv,
    const char *route_train_date,
    uint16_t corridor_id,
    uint8_t stop_count,
    rail_rolling_stock_id_t stock_id,
    bool formation_reversed)
{
    const rail_rolling_stock_spec_t *spec;
    rail_err_t                       err;

    if ((uint32_t)stock_id >= (uint32_t)RAIL_STOCK_COUNT_) return RAIL_ERR_INVALID;
    spec = rail_stock_get_spec(stock_id);
    err  = rail_seat_inv_init(inv, route_train_date, corridor_id, stop_count,
                              spec->active_seats, spec->first_class_seats,
                              spec->prm_count, spec->bike_count);
    if (err != RAIL_OK) return err;
    inv->stock_id           = stock_id;
    inv->consist_epoch      = 1u;
    inv->formation_reversed = formation_reversed;
    return RAIL_OK;
}

static bool rail_rs__space_slice(
    rail_seat_inventory_t *inv,
    rail_seat_space_kind_t kind,
    uint64_t **out_arr,
    size_t *out_start,
    size_t *out_count)
{
    switch (kind) {
        case RAIL_SPACE_FIRST_CLASS:
            *out_arr   = inv->seats;
            *out_start = 0u;
            *out_count = inv->first_class_seats;
            return true;
        case RAIL_SPACE_STANDARD:
            *out_arr   = inv->seats;
            *out_start = inv->first_class_seats;
            *out_count = (size_t)(inv->total_seats - inv->first_class_seats);
            return true;
        case RAIL_SPACE_PRM_WHEELCHAIR:
            *out_arr   = inv->prm_spaces;
            *out_start = 0u;
            *out_count = inv->prm_count;
            return true;
        case RAIL_SPACE_BIKE:
            *out_arr   = inv->bike_spaces;
            *out_start = 0u;
            *out_count = inv->bike_count;
            return true;
        default:
            return false;
    }
}

RAIL_DEF size_t rail_seat_inv_count_free(
    const rail_seat_inventory_t *inv,
    rail_seat_space_kind_t space_kind,
    uint64_t leg_mask)
{
    if (!inv || leg_mask == 0u) return 0u;
    switch (space_kind) {
        case RAIL_SPACE_FIRST_CLASS:
            return rail_vec_count_bitmask_free_u64(
                (const uint64_t *)RAIL_ASSUME_ALIGNED(inv->seats, 64),
                inv->first_class_seats, leg_mask);
        case RAIL_SPACE_STANDARD:
            return rail_vec_count_bitmask_free_u64(
                inv->seats + inv->first_class_seats,
                (size_t)(inv->total_seats - inv->first_class_seats), leg_mask);
        case RAIL_SPACE_PRM_WHEELCHAIR:
            return rail_vec_count_bitmask_free_u64(
                (const uint64_t *)RAIL_ASSUME_ALIGNED(inv->prm_spaces, 64),
                inv->prm_count, leg_mask);
        case RAIL_SPACE_BIKE:
            return rail_vec_count_bitmask_free_u64(
                (const uint64_t *)RAIL_ASSUME_ALIGNED(inv->bike_spaces, 64),
                inv->bike_count, leg_mask);
        default:
            return 0u;
    }
}

/*
 * Serialize ONLY committed seat/PRM/bike bitmasks into @out.
 * Strips all currently HELD (uncommitted) slot masks (except @committing_hold_id
 * when checkpointing an in-flight commit) so released/expired holds NEVER leave
 * ghost bits inside train_inventory.bitmasks_blob.
 */
static size_t rail_rs__serialize_inv_blob(
    const rail_seat_inventory_t *inv, uint64_t committing_hold_id, uint8_t *out, size_t cap)
{
    uint64_t seats_c[RAIL_MAX_TRAIN_SEATS];
    uint64_t prm_c[RAIL_MAX_PRM_SPACES];
    uint64_t bike_c[RAIL_MAX_BIKE_SPACES];
    size_t   total_u64 = (size_t)inv->total_seats + inv->prm_count + inv->bike_count;
    size_t   need      = 16u + total_u64 * 8u;
    size_t   pos       = 0u;
    if (need > cap || inv->total_seats > RAIL_MAX_TRAIN_SEATS ||
        inv->prm_count > RAIL_MAX_PRM_SPACES || inv->bike_count > RAIL_MAX_BIKE_SPACES) return 0u;

    memcpy(seats_c, inv->seats, (size_t)inv->total_seats * sizeof(uint64_t));
    if (inv->prm_count > 0u) {
        memcpy(prm_c, inv->prm_spaces, (size_t)inv->prm_count * sizeof(uint64_t));
    }
    if (inv->bike_count > 0u) {
        memcpy(bike_c, inv->bike_spaces, (size_t)inv->bike_count * sizeof(uint64_t));
    }

    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t                     b = rail_rs__ctz64(bits);
            const rail_seat_hold_slot_t *h = &inv->holds[(w << 6u) + (size_t)b];
            if (h->state == RAIL_HOLD_HELD && h->hold_id != committing_hold_id) {
                switch ((rail_seat_space_kind_t)h->space_kind) {
                    case RAIL_SPACE_FIRST_CLASS:
                    case RAIL_SPACE_STANDARD:
                        if (h->seat_index < inv->total_seats) seats_c[h->seat_index] &= ~h->leg_mask;
                        break;
                    case RAIL_SPACE_PRM_WHEELCHAIR:
                        if (h->seat_index < inv->prm_count) prm_c[h->seat_index] &= ~h->leg_mask;
                        break;
                    case RAIL_SPACE_BIKE:
                        if (h->seat_index < inv->bike_count) bike_c[h->seat_index] &= ~h->leg_mask;
                        break;
                    default:
                        break;
                }
            }
            bits &= (bits - 1u);
        }
    }

    /* SEA2 header (16 bytes): magic | stock_id | consist_epoch | flags(bit0=reversed) */
    rail_put_be32(out + 0u,  RAIL_RS__BLOB_MAGIC_INV2);
    rail_put_be32(out + 4u,  (uint32_t)inv->stock_id);
    rail_put_be32(out + 8u,  inv->consist_epoch);
    rail_put_be32(out + 12u, inv->formation_reversed ? 1u : 0u);
    pos = 16u;
    for (size_t i = 0u; i < inv->total_seats; ++i) {
        rail_put_be64(out + pos, seats_c[i]);
        pos += 8u;
    }
    for (size_t i = 0u; i < inv->prm_count; ++i) {
        rail_put_be64(out + pos, prm_c[i]);
        pos += 8u;
    }
    for (size_t i = 0u; i < inv->bike_count; ++i) {
        rail_put_be64(out + pos, bike_c[i]);
        pos += 8u;
    }
    return pos;
}

static rail_err_t rail_rs__seat_inv_save_locked(
    rail_store_t *store, const rail_seat_inventory_t *inv, uint64_t committing_hold_id)
{
    uint8_t       blob[16u + (RAIL_MAX_TRAIN_SEATS + RAIL_MAX_PRM_SPACES + RAIL_MAX_BIKE_SPACES) * 8u];
    size_t        blob_len;
    sqlite3_stmt *stmt;
    int           rc;
    rail_err_t    err;

    blob_len = rail_rs__serialize_inv_blob(inv, committing_hold_id, blob, sizeof(blob));
    if (blob_len == 0u) return RAIL_ERR_OVERFLOW;

    stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_SEAT_INV_UPSERT,
        "INSERT INTO train_inventory(route_train_date,corridor_id,stop_count,total_seats,"
        "first_class_seats,prm_count,bike_count,bitmasks_blob,version,updated_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) "
        "ON CONFLICT(route_train_date) DO UPDATE SET "
        "total_seats=excluded.total_seats, first_class_seats=excluded.first_class_seats, "
        "prm_count=excluded.prm_count, bike_count=excluded.bike_count, "
        "bitmasks_blob=excluded.bitmasks_blob, version=excluded.version, "
        "updated_utc_ms=excluded.updated_utc_ms;");
    if (!stmt) return RAIL_ERR_DB;

    (void)rail_rs__bind_text_safe(stmt, 1, inv->route_train_date);
    sqlite3_bind_int(stmt, 2, (int)inv->corridor_id);
    sqlite3_bind_int(stmt, 3, (int)inv->stop_count);
    sqlite3_bind_int(stmt, 4, (int)inv->total_seats);
    sqlite3_bind_int(stmt, 5, (int)inv->first_class_seats);
    sqlite3_bind_int(stmt, 6, (int)inv->prm_count);
    sqlite3_bind_int(stmt, 7, (int)inv->bike_count);
    (void)rail_rs__bind_blob_safe(stmt, 8, blob, blob_len);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)inv->version);
    sqlite3_bind_int64(stmt, 10, (sqlite3_int64)rail_unix_ms_now());

    rc  = sqlite3_step(stmt);
    err = (rc == SQLITE_DONE) ? RAIL_OK : rail_rs__map_sqlite_err(rc);
    rail_rs__stmt_reset(stmt);
    return err;
}

RAIL_DEF rail_err_t rail_store_seat_inv_save(rail_store_t *store, const rail_seat_inventory_t *inv)
{
    uint64_t   t0;
    rail_err_t err;
    if (!store || !store->is_open || !inv) return RAIL_ERR_INVALID;
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    err = rail_rs__seat_inv_save_locked(store, inv, 0u);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

/* Recompute earliest_expiry_ms by visiting ONLY occupied bits in 64B hold_occupied_mask[8] */
static void rail_rs__recompute_earliest_expiry(rail_seat_inventory_t *inv)
{
    uint64_t mn = UINT64_MAX;
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t b = rail_rs__ctz64(bits);
            size_t   idx = (w << 6u) + (size_t)b;
            const rail_seat_hold_slot_t *h = &inv->holds[idx];
            if (h->state == RAIL_HOLD_HELD && h->expires_utc_ms < mn) {
                mn = h->expires_utc_ms;
            }
            bits &= (bits - 1u);
        }
    }
    inv->earliest_expiry_ms = mn;
}

/* O(1) free slot lookup scanning 1 single 64-byte cache line (hold_occupied_mask[8]) */
static size_t rail_rs__find_free_hold_slot(const rail_seat_inventory_t *inv)
{
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t free_bits = ~inv->hold_occupied_mask[w];
        if (free_bits != 0u) {
            return (w << 6u) + (size_t)rail_rs__ctz64(free_bits);
        }
    }
    return RAIL_MAX_SEAT_HOLDS;
}

/* O(occupied) hold_id lookup visiting ONLY set bits in hold_occupied_mask[8] */
static size_t rail_rs__find_hold_slot(const rail_seat_inventory_t *inv, uint64_t hold_id)
{
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t b   = rail_rs__ctz64(bits);
            size_t   idx = (w << 6u) + (size_t)b;
            if (inv->holds[idx].hold_id == hold_id) return idx;
            bits &= (bits - 1u);
        }
    }
    return RAIL_MAX_SEAT_HOLDS;
}

static void rail_rs__set_hold_occupied(rail_seat_inventory_t *inv, size_t idx, bool occupied)
{
    size_t   w   = idx >> 6u;
    uint64_t bit = UINT64_C(1) << (idx & 63u);
    if (occupied) inv->hold_occupied_mask[w] |= bit;
    else          inv->hold_occupied_mask[w] &= ~bit;
}

RAIL_DEF rail_err_t rail_store_seat_inv_load(
    rail_store_t *store, const char *route_train_date, rail_seat_inventory_t *out_inv)
{
    uint64_t      t0;
    sqlite3      *db;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_OK;
    int           rc;

    if (!store || !store->is_open || !route_train_date || !out_inv) return RAIL_ERR_INVALID;
    t0 = rail_cycles_start();
    rail_mutex_lock(&store->mu);
    db = (sqlite3 *)store->db_handle;

    rc = sqlite3_prepare_v2(db,
        "SELECT corridor_id,stop_count,total_seats,first_class_seats,prm_count,bike_count,"
        "bitmasks_blob,version FROM train_inventory WHERE route_train_date=?1;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_rs__bind_text_safe(stmt, 1, route_train_date);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) { err = RAIL_ERR_NOT_FOUND; goto done; }
    if (rc != SQLITE_ROW) { err = RAIL_ERR_DB; goto done; }

    {
        uint16_t       corridor_id = (uint16_t)sqlite3_column_int(stmt, 0);
        uint8_t        stop_count  = (uint8_t)sqlite3_column_int(stmt, 1);
        uint16_t       total_seats = (uint16_t)sqlite3_column_int(stmt, 2);
        uint16_t       fc_seats    = (uint16_t)sqlite3_column_int(stmt, 3);
        uint8_t        prm_cnt     = (uint8_t)sqlite3_column_int(stmt, 4);
        uint8_t        bike_cnt    = (uint8_t)sqlite3_column_int(stmt, 5);
        const uint8_t *blob        = (const uint8_t *)sqlite3_column_blob(stmt, 6);
        int            blob_n      = sqlite3_column_bytes(stmt, 6);
        size_t         u64_bytes   = ((size_t)total_seats + prm_cnt + bike_cnt) * 8u;
        size_t         pos         = 4u;
        uint32_t       magic;

        err = rail_seat_inv_init(out_inv, route_train_date, corridor_id, stop_count,
                                 total_seats, fc_seats, prm_cnt, bike_cnt);
        if (err != RAIL_OK) goto done;
        if (!blob || blob_n < 4) { err = RAIL_ERR_TAMPERED; goto done; }
        magic = rail_get_be32(blob);
        if (magic == RAIL_RS__BLOB_MAGIC_INV2) {
            if ((size_t)blob_n != 16u + u64_bytes) { err = RAIL_ERR_TAMPERED; goto done; }
            {
                uint32_t st_raw = rail_get_be32(blob + 4u);
                uint32_t ep_raw = rail_get_be32(blob + 8u);
                uint32_t fl_raw = rail_get_be32(blob + 12u);
                if (st_raw >= (uint32_t)RAIL_STOCK_COUNT_ || ep_raw == 0u || fl_raw > 1u) {
                    err = RAIL_ERR_TAMPERED;
                    goto done;
                }
                out_inv->stock_id           = (rail_rolling_stock_id_t)st_raw;
                out_inv->consist_epoch      = ep_raw;
                out_inv->formation_reversed = ((fl_raw & 1u) != 0u);
            }
            pos = 16u;
        } else if (magic == RAIL_RS__BLOB_MAGIC_INV) {
            if ((size_t)blob_n != 4u + u64_bytes) { err = RAIL_ERR_TAMPERED; goto done; }
            pos = 4u;
        } else {
            err = RAIL_ERR_TAMPERED;
            goto done;
        }
        for (size_t i = 0u; i < total_seats; ++i) {
            out_inv->seats[i] = rail_get_be64(blob + pos);
            pos += 8u;
        }
        for (size_t i = 0u; i < prm_cnt; ++i) {
            out_inv->prm_spaces[i] = rail_get_be64(blob + pos);
            pos += 8u;
        }
        for (size_t i = 0u; i < bike_cnt; ++i) {
            out_inv->bike_spaces[i] = rail_get_be64(blob + pos);
            pos += 8u;
        }
        out_inv->version       = (uint64_t)sqlite3_column_int64(stmt, 7);
        out_inv->inv_persisted = true;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;

    /* Rehydrate ONLY live uncommitted HELD (state=1) rows; committed bits live in bitmasks_blob */
    rc = sqlite3_prepare_v2(db,
        "SELECT hold_id,space_kind,seat_index,leg_mask,booking_id,expires_utc_ms,state "
        "FROM seat_holds WHERE route_train_date=?1 AND state=1 ORDER BY hold_id ASC;",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) { err = RAIL_ERR_DB; goto done; }
    (void)rail_rs__bind_text_safe(stmt, 1, route_train_date);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        size_t slot_idx = rail_rs__find_free_hold_slot(out_inv);
        if (slot_idx >= RAIL_MAX_SEAT_HOLDS) {
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }
        {
            rail_seat_hold_slot_t *h = &out_inv->holds[slot_idx];
            uint64_t              *arr = NULL;
            size_t                 start = 0u, cnt = 0u;

            h->hold_id        = (uint64_t)sqlite3_column_int64(stmt, 0);
            h->space_kind     = (uint8_t)sqlite3_column_int(stmt, 1);
            h->seat_index     = (uint16_t)sqlite3_column_int(stmt, 2);
            h->leg_mask       = (uint64_t)sqlite3_column_int64(stmt, 3);
            h->booking_id     = (uint64_t)sqlite3_column_int64(stmt, 4);
            h->expires_utc_ms = (uint64_t)sqlite3_column_int64(stmt, 5);
            h->state          = (uint8_t)sqlite3_column_int(stmt, 6);

            rail_rs__set_hold_occupied(out_inv, slot_idx, true);
            out_inv->hold_count++;
            if (h->expires_utc_ms < out_inv->earliest_expiry_ms) {
                out_inv->earliest_expiry_ms = h->expires_utc_ms;
            }
            /* An overlapping hold could clear a paid reservation on expiry. */
            if (!h->hold_id || !h->leg_mask ||
                !rail_rs__space_slice(out_inv, (rail_seat_space_kind_t)h->space_kind,
                                      &arr, &start, &cnt) ||
                h->seat_index < start || h->seat_index >= start + cnt ||
                (arr[h->seat_index] & h->leg_mask) != 0u) {
                err = RAIL_ERR_TAMPERED;
                goto done;
            }
            arr[h->seat_index] |= h->leg_mask;
        }
    }
    if (rc != SQLITE_DONE) err = RAIL_ERR_DB;

done:
    if (stmt) sqlite3_finalize(stmt);
    rail_mutex_unlock(&store->mu);
    rail_metric_record(RAIL_METRIC_SQLITE_QUERY, t0);
    return err;
}

/* O(1) fast-path skip when no hold can be expired; otherwise visits ONLY occupied bits */
static size_t rail_rs__sweep_expired_mem(rail_seat_inventory_t *inv, uint64_t now_utc_ms)
{
    size_t   released = 0u;
    uint64_t next_min = UINT64_MAX;

    if (RAIL_LIKELY(inv->hold_count == 0u || now_utc_ms < inv->earliest_expiry_ms)) {
        return 0u;
    }

    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t               b   = rail_rs__ctz64(bits);
            size_t                 idx = (w << 6u) + (size_t)b;
            rail_seat_hold_slot_t *h   = &inv->holds[idx];
            if (h->state == RAIL_HOLD_HELD) {
                if (h->expires_utc_ms <= now_utc_ms) {
                    uint64_t *arr = NULL;
                    size_t    start = 0u, cnt = 0u;
                    if (rail_rs__space_slice(inv, (rail_seat_space_kind_t)h->space_kind,
                                                &arr, &start, &cnt)) {
                        if (h->seat_index >= start && h->seat_index < start + cnt) {
                            arr[h->seat_index] &= ~h->leg_mask;
                        }
                    }
                    memset(h, 0, sizeof(*h));
                    rail_rs__set_hold_occupied(inv, idx, false);
                    if (inv->hold_count > 0u) inv->hold_count--;
                    released++;
                } else if (h->expires_utc_ms < next_min) {
                    next_min = h->expires_utc_ms;
                }
            }
            bits &= (bits - 1u);
        }
    }
    inv->earliest_expiry_ms = next_min;
    if (released > 0u) inv->version++;
    return released;
}

/* Compute effective occupied mask for seat @abs_idx excluding expired holds (read-only staging) */
static uint64_t rail_rs__effective_seat_mask(
    const rail_seat_inventory_t *inv,
    const uint64_t *arr,
    rail_seat_space_kind_t space_kind,
    size_t abs_idx,
    uint64_t now_utc_ms)
{
    uint64_t cur = arr[abs_idx];
    if (RAIL_LIKELY(inv->hold_count == 0u || now_utc_ms < inv->earliest_expiry_ms)) {
        return cur;
    }
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t                     b   = rail_rs__ctz64(bits);
            const rail_seat_hold_slot_t *h   = &inv->holds[(w << 6u) + (size_t)b];
            if (h->state == RAIL_HOLD_HELD && h->expires_utc_ms <= now_utc_ms &&
                h->space_kind == (uint8_t)space_kind && h->seat_index == (uint16_t)abs_idx) {
                cur &= ~h->leg_mask;
            }
            bits &= (bits - 1u);
        }
    }
    return cur;
}

/* A full table can still have a reusable slot. The hold transaction deletes
 * expired rows before the RAM sweep makes this slot available. */
static size_t rail_rs__stage_hold_slot(const rail_seat_inventory_t *inv, bool has_expired,
                                       uint64_t now_utc_ms)
{
    size_t slot = rail_rs__find_free_hold_slot(inv);
    if (slot != RAIL_MAX_SEAT_HOLDS || !has_expired) return slot;
    for (size_t i = 0u; i < RAIL_MAX_SEAT_HOLDS; ++i) {
        if (inv->holds[i].state == RAIL_HOLD_HELD && inv->holds[i].expires_utc_ms <= now_utc_ms)
            return i;
    }
    return RAIL_MAX_SEAT_HOLDS;
}

/* Ordinary and preference holds publish the same RAM state after WAL commit. */
static rail_err_t rail_rs__seat_commit_hold_slot(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    rail_seat_space_kind_t space_kind,
    uint64_t *arr,
    uint16_t chosen,
    size_t free_slot,
    uint64_t leg_mask,
    uint64_t expires_at,
    uint64_t now_utc_ms,
    bool has_expired,
    uint64_t *out_hold_id)
{
    uint64_t   hold_id;
    rail_err_t err = RAIL_OK;

    hold_id = (store_or_null && store_or_null->is_open)
                  ? atomic_fetch_add_explicit(&store_or_null->next_hold_id, 1u, memory_order_relaxed)
                  : (inv->version + 1u);

    if (store_or_null && store_or_null->is_open) {
        sqlite3_stmt *stmt = NULL;
        bool          in_tx = false;
        int           rc;

        rail_mutex_lock(&store_or_null->mu);
        err = rail_rs__tx_begin(store_or_null);
        if (err != RAIL_OK) goto err_db_unlock;
        in_tx = true;

        if (has_expired) {
            stmt = rail_rs__cached_stmt(store_or_null, RAIL_RS_STMT_SEAT_HOLD_DEL_EXP,
                "DELETE FROM seat_holds WHERE route_train_date=?1 AND state=1 AND expires_utc_ms<=?2;");
            if (!stmt) { err = RAIL_ERR_DB; goto err_db_rb; }
            (void)rail_rs__bind_text_safe(stmt, 1, inv->route_train_date);
            sqlite3_bind_int64(stmt, 2, (sqlite3_int64)now_utc_ms);
            rc = sqlite3_step(stmt);
            rail_rs__stmt_reset(stmt);
            stmt = NULL;
            if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_db_rb; }
        }

        if (RAIL_UNLIKELY(!inv->inv_persisted)) {
            err = rail_rs__seat_inv_save_locked(store_or_null, inv, 0u);
            if (err != RAIL_OK) goto err_db_rb;
        }

        stmt = rail_rs__cached_stmt(store_or_null, RAIL_RS_STMT_SEAT_HOLD_INS,
            "INSERT INTO seat_holds(hold_id,route_train_date,space_kind,seat_index,"
            "leg_mask,booking_id,expires_utc_ms,state) VALUES(?1,?2,?3,?4,?5,0,?6,1);");
        if (!stmt) { err = RAIL_ERR_DB; goto err_db_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)hold_id);
        (void)rail_rs__bind_text_safe(stmt, 2, inv->route_train_date);
        sqlite3_bind_int(stmt, 3, (int)space_kind);
        sqlite3_bind_int(stmt, 4, (int)chosen);
        sqlite3_bind_int64(stmt, 5, (sqlite3_int64)leg_mask);
        sqlite3_bind_int64(stmt, 6, (sqlite3_int64)expires_at);
        rc = sqlite3_step(stmt);
        rail_rs__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_db_rb; }

        err = rail_rs__tx_commit(store_or_null);
        if (err != RAIL_OK) goto err_db_rb;
        rail_mutex_unlock(&store_or_null->mu);
        inv->inv_persisted = true;
        goto commit_ram;

    err_db_rb:
        rail_rs__stmt_reset(stmt);
        if (in_tx) rail_rs__tx_rollback(store_or_null);
    err_db_unlock:
        rail_mutex_unlock(&store_or_null->mu);
        return err;
    }

commit_ram:
    if (has_expired) (void)rail_rs__sweep_expired_mem(inv, now_utc_ms);
    arr[chosen] |= leg_mask;
    inv->version++;
    inv->holds[free_slot].hold_id        = hold_id;
    inv->holds[free_slot].leg_mask       = leg_mask;
    inv->holds[free_slot].expires_utc_ms = expires_at;
    inv->holds[free_slot].booking_id     = 0u;
    inv->holds[free_slot].seat_index     = chosen;
    inv->holds[free_slot].space_kind     = (uint8_t)space_kind;
    inv->holds[free_slot].state          = RAIL_HOLD_HELD;
    rail_rs__set_hold_occupied(inv, free_slot, true);
    inv->hold_count++;
    if (expires_at < inv->earliest_expiry_ms) inv->earliest_expiry_ms = expires_at;
    *out_hold_id = hold_id;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_seat_hold(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    rail_seat_space_kind_t space_kind,
    uint64_t leg_mask,
    uint64_t ttl_ms,
    uint64_t now_utc_ms,
    uint64_t *out_hold_id,
    uint16_t *out_seat_index)
{
    uint64_t   t0;
    uint64_t  *arr = NULL;
    size_t     start = 0u, cnt = 0u, free_slot = RAIL_MAX_SEAT_HOLDS;
    uint16_t   chosen = 0xFFFFu;
    uint64_t   expires_at;
    bool       has_expired = false;
    rail_err_t err = RAIL_OK;

    if (!inv || !out_hold_id || !out_seat_index || leg_mask == 0u || ttl_ms == 0u) {
        return RAIL_ERR_INVALID;
    }
    if (ttl_ms > UINT64_MAX - now_utc_ms) return RAIL_ERR_OVERFLOW;
    if (!rail_rs__space_slice(inv, space_kind, &arr, &start, &cnt) || cnt == 0u) {
        return RAIL_ERR_INVALID;
    }

    t0         = rail_cycles_start();
    expires_at = now_utc_ms + ttl_ms;
    has_expired = (inv->hold_count > 0u && now_utc_ms >= inv->earliest_expiry_ms);

    /* Stage candidate slot & seat WITHOUT mutating inv until DB commit succeeds */
    free_slot = rail_rs__stage_hold_slot(inv, has_expired, now_utc_ms);
    if (free_slot == RAIL_MAX_SEAT_HOLDS) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return RAIL_ERR_CONFLICT;
    }

    if (RAIL_LIKELY(!has_expired)) {
        for (size_t i = 0u; i < cnt; ++i) {
            if ((arr[start + i] & leg_mask) == 0u) {
                chosen = (uint16_t)(start + i);
                break;
            }
        }
    } else {
        for (size_t i = 0u; i < cnt; ++i) {
            uint64_t eff = rail_rs__effective_seat_mask(inv, arr, space_kind, start + i, now_utc_ms);
            if ((eff & leg_mask) == 0u) {
                chosen = (uint16_t)(start + i);
                break;
            }
        }
    }
    if (chosen == 0xFFFFu) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return RAIL_ERR_CONFLICT;
    }

    err = rail_rs__seat_commit_hold_slot(store_or_null, inv, space_kind, arr, chosen,
                                         free_slot, leg_mask, expires_at, now_utc_ms,
                                         has_expired, out_hold_id);
    if (err == RAIL_OK) *out_seat_index = chosen;
    rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
    return err;
}

/* Check durable seat_holds table for already-committed hold_id after RAM slot reclamation */
static rail_err_t rail_rs__seat_hold_lookup_db(
    rail_store_t *store, uint64_t hold_id, uint8_t *out_state, uint64_t *out_booking_id)
{
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err = RAIL_ERR_NOT_FOUND;
    int           rc;

    if (!store || !store->is_open) return RAIL_ERR_NOT_FOUND;
    rail_mutex_lock(&store->mu);
    stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_SEAT_HOLD_GET,
        "SELECT state, booking_id FROM seat_holds WHERE hold_id=?1;");
    if (!stmt) { err = RAIL_ERR_DB; goto done; }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)hold_id);
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        if (out_state)      *out_state      = (uint8_t)sqlite3_column_int(stmt, 0);
        if (out_booking_id) *out_booking_id = (uint64_t)sqlite3_column_int64(stmt, 1);
        err = RAIL_OK;
    } else if (rc != SQLITE_DONE) {
        err = RAIL_ERR_DB;
    }
done:
    rail_rs__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_seat_commit(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t hold_id,
    uint64_t booking_id,
    uint64_t now_utc_ms)
{
    uint64_t               t0;
    size_t                 slot_idx;
    rail_seat_hold_slot_t *slot;
    uint64_t               committed_exp;
    rail_err_t             err = RAIL_OK;

    if (!inv || hold_id == 0u || booking_id == 0u) return RAIL_ERR_INVALID;
    t0       = rail_cycles_start();
    slot_idx = rail_rs__find_hold_slot(inv, hold_id);
    if (slot_idx == RAIL_MAX_SEAT_HOLDS) {
        /* Committed holds free their RAM slot immediately; check durable seat_holds for idempotency */
        uint8_t  db_state = 0u;
        uint64_t db_bk_id = 0u;
        err = rail_rs__seat_hold_lookup_db(store_or_null, hold_id, &db_state, &db_bk_id);
        rail_metric_record(RAIL_METRIC_SEAT_COMMIT, t0);
        if (err == RAIL_OK && db_state == RAIL_HOLD_COMMITTED) {
            return (db_bk_id == booking_id) ? RAIL_OK : RAIL_ERR_CONFLICT;
        }
        return (err == RAIL_ERR_DB) ? RAIL_ERR_DB : RAIL_ERR_NOT_FOUND;
    }
    slot = &inv->holds[slot_idx];
    if (slot->state == RAIL_HOLD_COMMITTED) {
        rail_metric_record(RAIL_METRIC_SEAT_COMMIT, t0);
        return (slot->booking_id == booking_id) ? RAIL_OK : RAIL_ERR_CONFLICT;
    }
    if (slot->expires_utc_ms <= now_utc_ms) {
        rail_err_t rel_err = rail_store_seat_release(store_or_null, inv, hold_id);
        rail_metric_record(RAIL_METRIC_SEAT_COMMIT, t0);
        return (rel_err == RAIL_OK) ? RAIL_ERR_TIMEOUT : rel_err;
    }

    /* Phase 1: Durable DB commit with strict sqlite3_changes(db) == 1 guard BEFORE RAM update */
    if (store_or_null && store_or_null->is_open) {
        sqlite3      *db;
        sqlite3_stmt *stmt = NULL;
        bool          in_tx = false;
        int           rc;

        rail_mutex_lock(&store_or_null->mu);
        db  = (sqlite3 *)store_or_null->db_handle;
        err = rail_rs__tx_begin(store_or_null);
        if (err != RAIL_OK) { rail_mutex_unlock(&store_or_null->mu); goto fail_out; }
        in_tx = true;

        stmt = rail_rs__cached_stmt(store_or_null, RAIL_RS_STMT_SEAT_HOLD_COMMIT,
            "UPDATE seat_holds SET state=2, booking_id=?1 WHERE hold_id=?2 AND state=1;");
        if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)booking_id);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)hold_id);
        rc = sqlite3_step(stmt);
        rail_rs__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_rb; }
        if (sqlite3_changes(db) != 1) { err = RAIL_ERR_CONFLICT; goto err_rb; }

        /* Checkpoint committed-only train_inventory bitmask BLOB on commit */
        inv->version++;
        err = rail_rs__seat_inv_save_locked(store_or_null, inv, hold_id);
        if (err != RAIL_OK) { inv->version--; goto err_rb; }

        err = rail_rs__tx_commit(store_or_null);
        if (err != RAIL_OK) { inv->version--; goto err_rb; }
        rail_mutex_unlock(&store_or_null->mu);
        inv->inv_persisted = true;
        goto commit_ram;

    err_rb:
        rail_rs__stmt_reset(stmt);
        if (in_tx) rail_rs__tx_rollback(store_or_null);
        rail_mutex_unlock(&store_or_null->mu);
    fail_out:
        rail_metric_record(RAIL_METRIC_SEAT_COMMIT, t0);
        return err;
    } else {
        inv->version++;
    }

commit_ram:
    /* Seat bits are already permanently committed in inv->seats[] and bitmasks_blob:
     * immediately reclaim RAM hold slot so trains exceed 512 bookings and web slots evict cleanly! */
    committed_exp = slot->expires_utc_ms;
    memset(slot, 0, sizeof(*slot));
    rail_rs__set_hold_occupied(inv, slot_idx, false);
    if (inv->hold_count > 0u) inv->hold_count--;
    if (committed_exp == inv->earliest_expiry_ms) {
        rail_rs__recompute_earliest_expiry(inv);
    }
    rail_metric_record(RAIL_METRIC_SEAT_COMMIT, t0);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_seat_release(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t hold_id)
{
    size_t                 slot_idx;
    rail_seat_hold_slot_t *slot;
    uint64_t              *arr = NULL;
    size_t                 start = 0u, cnt = 0u;
    uint64_t               released_exp;

    if (!inv || hold_id == 0u) return RAIL_ERR_INVALID;
    slot_idx = rail_rs__find_hold_slot(inv, hold_id);
    if (slot_idx == RAIL_MAX_SEAT_HOLDS) {
        /* Reject releasing an already-committed hold whose RAM slot was reclaimed */
        uint8_t    db_state = 0u;
        rail_err_t lerr = rail_rs__seat_hold_lookup_db(store_or_null, hold_id, &db_state, NULL);
        if (lerr == RAIL_OK && db_state == RAIL_HOLD_COMMITTED) return RAIL_ERR_CONFLICT;
        return (lerr == RAIL_ERR_DB) ? RAIL_ERR_DB : RAIL_ERR_NOT_FOUND;
    }
    slot = &inv->holds[slot_idx];
    if (slot->state == RAIL_HOLD_COMMITTED) return RAIL_ERR_CONFLICT;

    /* Phase 1: Durable DB delete FIRST so DB error never causes RAM-vs-DB double-booking */
    if (store_or_null && store_or_null->is_open) {
        sqlite3_stmt *stmt = NULL;
        bool          in_tx = false;
        rail_err_t    err;
        int           rc;

        rail_mutex_lock(&store_or_null->mu);
        err = rail_rs__tx_begin(store_or_null);
        if (err != RAIL_OK) { rail_mutex_unlock(&store_or_null->mu); return err; }
        in_tx = true;

        stmt = rail_rs__cached_stmt(store_or_null, RAIL_RS_STMT_SEAT_HOLD_DEL_ONE,
            "DELETE FROM seat_holds WHERE hold_id=?1 AND state=1;");
        if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)hold_id);
        rc = sqlite3_step(stmt);
        rail_rs__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_rb; }

        err = rail_rs__tx_commit(store_or_null);
        if (err != RAIL_OK) goto err_rb;
        rail_mutex_unlock(&store_or_null->mu);
        goto release_ram;

    err_rb:
        rail_rs__stmt_reset(stmt);
        if (in_tx) rail_rs__tx_rollback(store_or_null);
        rail_mutex_unlock(&store_or_null->mu);
        return err;
    }

release_ram:
    released_exp = slot->expires_utc_ms;
    if (rail_rs__space_slice(inv, (rail_seat_space_kind_t)slot->space_kind,
                                &arr, &start, &cnt)) {
        if (slot->seat_index >= start && slot->seat_index < start + cnt) {
            arr[slot->seat_index] &= ~slot->leg_mask;
        }
    }
    memset(slot, 0, sizeof(*slot));
    rail_rs__set_hold_occupied(inv, slot_idx, false);
    if (inv->hold_count > 0u) inv->hold_count--;
    inv->version++;
    if (released_exp == inv->earliest_expiry_ms) {
        rail_rs__recompute_earliest_expiry(inv);
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_seat_sweep_expired(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t now_utc_ms,
    size_t *out_released)
{
    size_t released = 0u;
    if (!inv) return RAIL_ERR_INVALID;
    if (out_released) *out_released = 0u;

    if (RAIL_LIKELY(inv->hold_count == 0u || now_utc_ms < inv->earliest_expiry_ms)) {
        return RAIL_OK;
    }

    /* Delete expired seat_holds rows in SQLite FIRST before mutating RAM */
    if (store_or_null && store_or_null->is_open) {
        sqlite3_stmt *stmt = NULL;
        bool          in_tx = false;
        rail_err_t    err;
        int           rc;

        rail_mutex_lock(&store_or_null->mu);
        err = rail_rs__tx_begin(store_or_null);
        if (err != RAIL_OK) { rail_mutex_unlock(&store_or_null->mu); return err; }
        in_tx = true;

        stmt = rail_rs__cached_stmt(store_or_null, RAIL_RS_STMT_SEAT_HOLD_DEL_EXP,
            "DELETE FROM seat_holds WHERE route_train_date=?1 AND state=1 AND expires_utc_ms<=?2;");
        if (!stmt) { err = RAIL_ERR_DB; goto err_rb; }
        (void)rail_rs__bind_text_safe(stmt, 1, inv->route_train_date);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)now_utc_ms);
        rc = sqlite3_step(stmt);
        rail_rs__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_rb; }

        err = rail_rs__tx_commit(store_or_null);
        if (err != RAIL_OK) goto err_rb;
        rail_mutex_unlock(&store_or_null->mu);
        goto sweep_ram;

    err_rb:
        rail_rs__stmt_reset(stmt);
        if (in_tx) rail_rs__tx_rollback(store_or_null);
        rail_mutex_unlock(&store_or_null->mu);
        return err;
    }

sweep_ram:
    released = rail_rs__sweep_expired_mem(inv, now_utc_ms);
    if (out_released) *out_released = released;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_seat_hold_prefs(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    uint16_t required_attrs,
    int32_t specific_seat_or_neg1,
    uint32_t expected_consist_epoch_or_0,
    uint64_t now_utc_ms,
    uint64_t ttl_ms,
    rail_seat_hold_t *out_hold)
{
    uint64_t                         t0;
    const rail_rolling_stock_spec_t *spec;
    size_t                           free_slot;
    uint64_t                         expires_at, hold_id = 0u;
    bool                             has_expired;
    uint16_t                         chosen = 0xFFFFu;
    rail_seat_meta_t                 chosen_meta;
    rail_seat_space_kind_t           space_kind = RAIL_SPACE_STANDARD;
    uint64_t                        *target_arr = NULL;
    rail_err_t                       err;

    if (!inv || !out_hold || leg_mask == 0u || ttl_ms == 0u) return RAIL_ERR_INVALID;
    if (ttl_ms > UINT64_MAX - now_utc_ms) return RAIL_ERR_OVERFLOW;
    memset(out_hold, 0, sizeof(*out_hold));
    memset(&chosen_meta, 0, sizeof(chosen_meta));

    t0 = rail_cycles_start();

    /* Optimistic concurrency guard: reject stale seat-map views on consist swap */
    if (expected_consist_epoch_or_0 != 0u && expected_consist_epoch_or_0 != inv->consist_epoch) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return RAIL_ERR_CONFLICT;
    }

    /* Reject mutually exclusive attribute combinations immediately in O(1) */
    if (((required_attrs & (RAIL_SEAT_ATTR_FIRST_CLASS | RAIL_SEAT_ATTR_STANDARD)) ==
         (RAIL_SEAT_ATTR_FIRST_CLASS | RAIL_SEAT_ATTR_STANDARD)) ||
        ((required_attrs & (RAIL_SEAT_ATTR_WINDOW | RAIL_SEAT_ATTR_AISLE)) ==
         (RAIL_SEAT_ATTR_WINDOW | RAIL_SEAT_ATTR_AISLE)) ||
        ((required_attrs & (RAIL_SEAT_ATTR_FORWARD | RAIL_SEAT_ATTR_BACKWARD)) ==
         (RAIL_SEAT_ATTR_FORWARD | RAIL_SEAT_ATTR_BACKWARD))) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return RAIL_ERR_CONFLICT;
    }

    spec        = rail_stock_get_spec(inv->stock_id);
    expires_at  = now_utc_ms + ttl_ms;
    has_expired = (inv->hold_count > 0u && now_utc_ms >= inv->earliest_expiry_ms);

    free_slot = rail_rs__stage_hold_slot(inv, has_expired, now_utc_ms);
    if (free_slot == RAIL_MAX_SEAT_HOLDS) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return RAIL_ERR_CONFLICT;
    }

    /* Dedicated Bike space reservation path */
    if ((required_attrs & RAIL_SEAT_ATTR_BIKE) != 0u) {
        space_kind = RAIL_SPACE_BIKE;
        target_arr = inv->bike_spaces;
        if (specific_seat_or_neg1 >= 0) {
            uint32_t s = (uint32_t)specific_seat_or_neg1;
            if (s >= inv->bike_count) {
                rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
                return RAIL_ERR_CONFLICT;
            }
            {
                uint64_t eff = RAIL_LIKELY(!has_expired)
                                   ? inv->bike_spaces[s]
                                   : rail_rs__effective_seat_mask(inv, inv->bike_spaces,
                                                                     RAIL_SPACE_BIKE, s, now_utc_ms);
                if ((eff & leg_mask) == 0u) chosen = (uint16_t)s;
            }
        } else {
            for (size_t i = 0u; i < inv->bike_count; ++i) {
                uint64_t eff = RAIL_LIKELY(!has_expired)
                                   ? inv->bike_spaces[i]
                                   : rail_rs__effective_seat_mask(inv, inv->bike_spaces,
                                                                     RAIL_SPACE_BIKE, i, now_utc_ms);
                if ((eff & leg_mask) == 0u) { chosen = (uint16_t)i; break; }
            }
        }
        if (chosen == 0xFFFFu) {
            rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
            return RAIL_ERR_CONFLICT;
        }
        chosen_meta.coach_letter = spec->coach_letters[0];
        chosen_meta.row_num      = 1u;
        chosen_meta.seat_letter  = 'B';
        chosen_meta.attr_mask    = RAIL_SEAT_ATTR_BIKE;
        chosen_meta.active       = true;
    } else {
        uint16_t active_limit = (spec->active_seats < inv->total_seats)
                                    ? spec->active_seats
                                    : inv->total_seats;
        target_arr = inv->seats;
        if (specific_seat_or_neg1 >= 0) {
            uint32_t         s = (uint32_t)specific_seat_or_neg1;
            rail_seat_meta_t m;
            if (s >= active_limit) {
                rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
                return RAIL_ERR_CONFLICT;
            }
            rail_seat_get_meta(inv->stock_id, inv->formation_reversed, (uint16_t)s, &m);
            if (!m.active || (m.attr_mask & required_attrs) != required_attrs) {
                rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
                return RAIL_ERR_CONFLICT;
            }
            {
                rail_seat_space_kind_t sk = (s < inv->first_class_seats)
                                                ? RAIL_SPACE_FIRST_CLASS
                                                : RAIL_SPACE_STANDARD;
                uint64_t eff = RAIL_LIKELY(!has_expired)
                                   ? inv->seats[s]
                                   : rail_rs__effective_seat_mask(inv, inv->seats, sk, s, now_utc_ms);
                if ((eff & leg_mask) != 0u) {
                    rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
                    return RAIL_ERR_CONFLICT;
                }
                chosen      = (uint16_t)s;
                chosen_meta = m;
                space_kind  = sk;
            }
        } else {
            /* Zero-division coach-by-coach bitmask walk for <50 ns attribute-aware holds */
            uint8_t c_lo = 0u;
            uint8_t c_hi = spec->coach_count;
            bool    want_table = ((required_attrs & RAIL_SEAT_ATTR_TABLE) != 0u);
            bool    want_prm   = ((required_attrs & RAIL_SEAT_ATTR_PRM_WHEELCHAIR) != 0u);

            if ((required_attrs & RAIL_SEAT_ATTR_QUIET_COACH) != 0u &&
                spec->quiet_coach_idx < spec->coach_count) {
                c_lo = spec->quiet_coach_idx;
                c_hi = (uint8_t)(c_lo + 1u);
            } else if ((required_attrs & RAIL_SEAT_ATTR_FIRST_CLASS) != 0u) {
                c_hi = spec->first_class_coaches;
            } else if ((required_attrs & RAIL_SEAT_ATTR_STANDARD) != 0u) {
                c_lo = spec->first_class_coaches;
            }

            for (uint8_t c = c_lo; c < c_hi && chosen == 0xFFFFu; ++c) {
                bool     is_fc      = (c < spec->first_class_coaches);
                bool     coach_prm  = (c == spec->first_class_coaches ||
                                       (spec->coach_count >= 9u && c == 6u));
                uint16_t base_attrs = (uint16_t)(RAIL_SEAT_ATTR_POWER_SOCKET |
                                      (is_fc ? RAIL_SEAT_ATTR_FIRST_CLASS : RAIL_SEAT_ATTR_STANDARD) |
                                      (c == spec->quiet_coach_idx ? RAIL_SEAT_ATTR_QUIET_COACH : 0u));
                uint16_t coach_possible = (uint16_t)(base_attrs | RAIL_SEAT_ATTR_WINDOW |
                                          RAIL_SEAT_ATTR_AISLE | RAIL_SEAT_ATTR_TABLE |
                                          RAIL_SEAT_ATTR_FORWARD | RAIL_SEAT_ATTR_BACKWARD |
                                          (coach_prm ? RAIL_SEAT_ATTR_PRM_WHEELCHAIR : 0u));
                uint16_t s0, s1, spr, rows_in_coach, half_rows;
                rail_seat_space_kind_t sk;

                if ((coach_possible & required_attrs) != required_attrs) continue;
                s0 = spec->coach_starts[c];
                s1 = spec->coach_starts[c + 1u];
                if (s0 >= active_limit) break;
                if (s1 > active_limit) s1 = active_limit;
                spr           = is_fc ? 3u : 4u;
                rows_in_coach = (uint16_t)((spec->coach_starts[c + 1u] - s0) / spr);
                half_rows     = (uint16_t)(rows_in_coach >> 1u);
                sk            = is_fc ? RAIL_SPACE_FIRST_CLASS : RAIL_SPACE_STANDARD;

                for (uint16_t row_0 = want_table ? 2u : 0u;
                     row_0 < rows_in_coach && chosen == 0xFFFFu; ++row_0) {
                    bool     is_tbl = (row_0 == 2u || row_0 == 3u || row_0 == 8u || row_0 == 9u ||
                                       (rows_in_coach >= 14u && (row_0 == 12u || row_0 == 13u)));
                    bool     bfwd, ffwd;
                    uint16_t row_attrs, row_base_seat;
                    if (want_table && !is_tbl) {
                        if (row_0 < 8u) row_0 = 7u;
                        else if (rows_in_coach >= 14u && row_0 < 12u) row_0 = 11u;
                        else break;
                        continue;
                    }
                    if (want_prm && row_0 > 0u) break;
                    bfwd      = is_tbl ? ((row_0 & 1u) == 0u) : (row_0 < half_rows);
                    ffwd      = inv->formation_reversed ? !bfwd : bfwd;
                    row_attrs = (uint16_t)(base_attrs |
                                (is_tbl ? RAIL_SEAT_ATTR_TABLE : 0u) |
                                (ffwd ? RAIL_SEAT_ATTR_FORWARD : RAIL_SEAT_ATTR_BACKWARD));
                    if (((row_attrs | RAIL_SEAT_ATTR_WINDOW | RAIL_SEAT_ATTR_AISLE |
                          ((coach_prm && row_0 == 0u) ? RAIL_SEAT_ATTR_PRM_WHEELCHAIR : 0u)) &
                         required_attrs) != required_attrs) {
                        continue;
                    }
                    row_base_seat = (uint16_t)(s0 + row_0 * spr);
                    for (uint16_t col = 0u; col < spr; ++col) {
                        uint16_t s = (uint16_t)(row_base_seat + col);
                        uint16_t sa;
                        uint64_t eff;
                        if (s >= s1) break;
                        sa = (uint16_t)(row_attrs |
                             ((col == 0u || col == (uint16_t)(spr - 1u))
                                  ? RAIL_SEAT_ATTR_WINDOW
                                  : RAIL_SEAT_ATTR_AISLE) |
                             ((coach_prm && row_0 == 0u && col < 2u)
                                  ? RAIL_SEAT_ATTR_PRM_WHEELCHAIR
                                  : 0u));
                        if (!want_prm && (sa & RAIL_SEAT_ATTR_PRM_WHEELCHAIR)) continue;
                        if ((sa & required_attrs) != required_attrs) continue;
                        eff = RAIL_LIKELY(!has_expired)
                                  ? inv->seats[s]
                                  : rail_rs__effective_seat_mask(inv, inv->seats, sk, s, now_utc_ms);
                        if ((eff & leg_mask) == 0u) {
                            chosen     = s;
                            space_kind = sk;
                            rail_seat_get_meta(inv->stock_id, inv->formation_reversed, s, &chosen_meta);
                            break;
                        }
                    }
                }
            }
        }

        if (chosen == 0xFFFFu) {
            rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
            return RAIL_ERR_CONFLICT;
        }
    }

    err = rail_rs__seat_commit_hold_slot(store_or_null, inv, space_kind, target_arr,
                                            chosen, free_slot, leg_mask, expires_at,
                                            now_utc_ms, has_expired, &hold_id);
    if (err != RAIL_OK) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return err;
    }

    out_hold->hold_id            = hold_id;
    out_hold->leg_mask           = leg_mask;
    out_hold->expires_utc_ms     = expires_at;
    out_hold->consist_epoch      = inv->consist_epoch;
    out_hold->seat_index         = chosen;
    out_hold->attr_mask          = chosen_meta.attr_mask;
    out_hold->stock_id           = inv->stock_id;
    out_hold->space_kind         = space_kind;
    out_hold->coach_letter       = chosen_meta.coach_letter;
    out_hold->row_num            = chosen_meta.row_num;
    out_hold->seat_letter        = chosen_meta.seat_letter;
    out_hold->formation_reversed = inv->formation_reversed;
    rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
    return RAIL_OK;
}

/* Internal deterministic candidate picker for rail_store_consist_swap() */
static uint16_t rail_rs__consist_pick_seat(
    const uint64_t new_seats[RAIL_MAX_TRAIN_SEATS],
    rail_rolling_stock_id_t new_stock,
    bool new_reversed,
    uint16_t active_seats,
    uint64_t seg_mask,
    uint16_t req_mask,
    uint16_t match_bits)
{
    for (uint16_t i = 0u; i < active_seats; ++i) {
        if ((new_seats[i] & seg_mask) == 0u) {
            rail_seat_meta_t m;
            rail_seat_get_meta(new_stock, new_reversed, i, &m);
            if ((m.attr_mask & RAIL_SEAT_ATTR_PRM_WHEELCHAIR) &&
                !(match_bits & RAIL_SEAT_ATTR_PRM_WHEELCHAIR)) continue;
            if (m.active && (m.attr_mask & req_mask) == match_bits) {
                return i;
            }
        }
    }
    return 0xFFFFu;
}

typedef struct rail_rs__displaced_seat {
    uint64_t seg_mask;
    uint16_t old_idx;
    uint16_t old_attrs;
    uint8_t  priority;  /* 0=PRM, 1=First Class, 2=Standard */
    bool     from_prm_arr;
} rail_rs__displaced_seat_t;

/* Called with the train stripe and WAL transaction held. The map is the same
 * one used to checkpoint occupancy, including the no-seat sentinel. */
static rail_err_t rail_rs__move_bookings(rail_store_t *store, const rail_seat_inventory_t *inv,
    const rail_rolling_stock_spec_t *spec, bool reversed, const uint16_t *remap,
    const uint16_t *bikes, uint64_t now_ms)
{
    sqlite3 *db = (sqlite3 *)store->db_handle;
    sqlite3_stmt *rows = NULL, *move = NULL, *notice = NULL, *hold = NULL;
    rail_err_t err = RAIL_ERR_DB;
    int rc;
    if (sqlite3_prepare_v2(db, "SELECT booking_id,seat_index,bike_slot FROM bookings "
        "WHERE route_train_date=?1 AND status IN (0,1,5,6);", -1, &rows, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "UPDATE bookings SET seat_index=?1,bike_slot=?2,updated_utc_ms=?3 "
        "WHERE booking_id=?4;", -1, &move, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "UPDATE seat_holds SET seat_index=?1 WHERE booking_id=?2 "
        "AND state=2 AND route_train_date=?3 AND seat_index=?4;", -1, &hold, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "INSERT INTO passenger_notifications(subject_id,booking_id,"
        "route_train_date,kind,delay_min,repay_minor,currency,platform,reason_code,reason_text,"
        "ticket_acceptance_tocs,created_utc_ms) SELECT subject_id,booking_id,route_train_date,"
        "?1,0,0,currency,'',?2,?3,'',?4 FROM bookings WHERE booking_id=?5;",
        -1, &notice, NULL) != SQLITE_OK) goto done;
    (void)rail_rs__bind_text_safe(rows, 1, inv->route_train_date);
    while ((rc = sqlite3_step(rows)) == SQLITE_ROW) {
        sqlite3_int64 id = sqlite3_column_int64(rows, 0);
        uint16_t old = (uint16_t)sqlite3_column_int(rows, 1);
        uint16_t bike = (uint16_t)sqlite3_column_int(rows, 2);
        uint16_t next = old < inv->total_seats ? remap[old] : UINT16_MAX;
        uint16_t bay = bike && bike <= inv->bike_count ? bikes[bike - 1u] : UINT16_MAX;
        rail_seat_meta_t before, after;
        const char *code = "FORMATION";
        char message[128];
        rail_seat_get_meta(inv->stock_id, inv->formation_reversed, old, &before);
        rail_seat_get_meta(spec->stock_id, reversed, next, &after);
        if (!after.active) {
            code = "NO_SEAT";
            (void)snprintf(message, sizeof(message), "No replacement seat available. Speak to staff before boarding.");
        } else if (before.active && (before.coach_letter != after.coach_letter ||
                   before.row_num != after.row_num || before.seat_letter != after.seat_letter)) {
            code = "NEW_SEAT";
            (void)snprintf(message, sizeof(message),
                "Now coach %c, seat %u%c. Previously coach %c, seat %u%c.",
                after.coach_letter, (unsigned)after.row_num, after.seat_letter,
                before.coach_letter, (unsigned)before.row_num, before.seat_letter);
        } else {
            (void)snprintf(message, sizeof(message), "Coach %c, seat %u%c is unchanged.%s",
                after.coach_letter, (unsigned)after.row_num, after.seat_letter,
                reversed != inv->formation_reversed ? " The train orientation has changed." : "");
        }
        if (bike && bay == UINT16_MAX) {
            size_t n = strlen(message);
            (void)snprintf(message + n, sizeof(message) - n, " Cycle space lost. Contact staff.");
        }
        sqlite3_bind_int(move, 1, (int)next);
        sqlite3_bind_int(move, 2, bay == UINT16_MAX ? 0 : (int)bay + 1);
        sqlite3_bind_int64(move, 3, (sqlite3_int64)now_ms);
        sqlite3_bind_int64(move, 4, id);
        if (sqlite3_step(move) != SQLITE_DONE) goto done;
        sqlite3_reset(move);
        if (old != next) {
            sqlite3_bind_int(hold, 1, (int)next);
            sqlite3_bind_int64(hold, 2, id);
            (void)rail_rs__bind_text_safe(hold, 3, inv->route_train_date);
            sqlite3_bind_int(hold, 4, (int)old);
            if (sqlite3_step(hold) != SQLITE_DONE) goto done;
            sqlite3_reset(hold);
        }
        sqlite3_bind_int(notice, 1, RAIL_NOTIF_CONSIST_SWAP);
        (void)rail_rs__bind_text_safe(notice, 2, code);
        (void)rail_rs__bind_text_safe(notice, 3, message);
        sqlite3_bind_int64(notice, 4, (sqlite3_int64)now_ms);
        sqlite3_bind_int64(notice, 5, id);
        if (sqlite3_step(notice) != SQLITE_DONE) goto done;
        sqlite3_reset(notice);
    }
    if (rc == SQLITE_DONE) err = RAIL_OK;
done:
    sqlite3_finalize(notice);
    sqlite3_finalize(hold);
    sqlite3_finalize(move);
    sqlite3_finalize(rows);
    return err;
}

/* A held space must resolve identically in the transaction and the RAM cache.
 * Only a wheelchair space can fall back to a seat on a smaller formation. */
static bool rail_rs__remap_hold(
    const rail_seat_hold_slot_t *h, const rail_rolling_stock_spec_t *spec,
    const uint16_t *seats, const uint16_t *prm, const uint16_t *prm_seats,
    const uint16_t *bikes, uint16_t *idx, uint8_t *kind)
{
    uint16_t old = h->seat_index;
    *kind = h->space_kind;
    switch (h->space_kind) {
    case RAIL_SPACE_BIKE:
        if (old >= RAIL_MAX_BIKE_SPACES) return false;
        *idx = bikes[old];
        return *idx < spec->bike_count;
    case RAIL_SPACE_PRM_WHEELCHAIR:
        if (old >= RAIL_MAX_PRM_SPACES) return false;
        *idx = prm[old];
        if (*idx < spec->prm_count) return true;
        *idx = prm_seats[old];
        break;
    case RAIL_SPACE_FIRST_CLASS:
    case RAIL_SPACE_STANDARD:
        if (old >= RAIL_MAX_TRAIN_SEATS) return false;
        *idx = seats[old];
        break;
    default:
        return false;
    }
    if (*idx >= spec->active_seats) return false;
    *kind = (uint8_t)(*idx < spec->first_class_seats ? RAIL_SPACE_FIRST_CLASS : RAIL_SPACE_STANDARD);
    return true;
}

static RAIL_RS__NOINLINE rail_err_t rail_rs__consist_swap_persist(
    rail_store_t *store,
    const rail_seat_inventory_t *inv,
    const rail_rolling_stock_spec_t *new_spec,
    rail_rolling_stock_id_t new_stock,
    bool new_reversed,
    uint32_t new_epoch,
    uint64_t new_version,
    uint64_t now_utc_ms,
    const uint64_t new_seats[RAIL_MAX_TRAIN_SEATS],
    const uint64_t new_prm[RAIL_MAX_PRM_SPACES],
    const uint64_t new_bike[RAIL_MAX_BIKE_SPACES],
    const uint16_t remap[RAIL_MAX_TRAIN_SEATS],
    const uint16_t prm_remap[RAIL_MAX_PRM_SPACES],
    const uint16_t prm_seat_remap[RAIL_MAX_PRM_SPACES],
    const uint16_t bike_remap[RAIL_MAX_BIKE_SPACES],
    const char *evt_json)
{
    uint8_t                 blob[16u + (RAIL_MAX_TRAIN_SEATS + RAIL_MAX_PRM_SPACES + RAIL_MAX_BIKE_SPACES) * 8u];
    uint64_t                comm_seats[RAIL_MAX_TRAIN_SEATS];
    uint64_t                comm_prm[RAIL_MAX_PRM_SPACES];
    uint64_t                comm_bike[RAIL_MAX_BIKE_SPACES];
    sqlite3_stmt           *stmt = NULL;
    bool                    in_tx = false;
    bool                    audit_wrote = false;
    rail_comp_audit_entry_t aentry;
    size_t                  pos = 16u;
    rail_err_t              err = RAIL_OK;
    int                     rc;

    memcpy(comm_seats, new_seats, sizeof(comm_seats));
    memcpy(comm_prm, new_prm, sizeof(comm_prm));
    memcpy(comm_bike, new_bike, sizeof(comm_bike));

    /* Strip active HELD masks from committed checkpoint BLOB using remapped indices */
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t                     b = rail_rs__ctz64(bits);
            const rail_seat_hold_slot_t *h = &inv->holds[(w << 6u) + (size_t)b];
            if (h->state == RAIL_HOLD_HELD) {
                if (h->space_kind == RAIL_SPACE_FIRST_CLASS || h->space_kind == RAIL_SPACE_STANDARD) {
                    uint16_t ns = (h->seat_index < RAIL_MAX_TRAIN_SEATS) ? remap[h->seat_index] : 0xFFFFu;
                    if (ns < new_spec->active_seats) comm_seats[ns] &= ~h->leg_mask;
                } else if (h->space_kind == RAIL_SPACE_PRM_WHEELCHAIR) {
                    uint16_t np = (h->seat_index < RAIL_MAX_PRM_SPACES) ? prm_remap[h->seat_index] : 0xFFFFu;
                    if (np < new_spec->prm_count) {
                        comm_prm[np] &= ~h->leg_mask;
                    } else if (h->seat_index < RAIL_MAX_PRM_SPACES &&
                               prm_seat_remap[h->seat_index] < new_spec->active_seats) {
                        comm_seats[prm_seat_remap[h->seat_index]] &= ~h->leg_mask;
                    }
                } else if (h->space_kind == RAIL_SPACE_BIKE) {
                    uint16_t nb = (h->seat_index < RAIL_MAX_BIKE_SPACES) ? bike_remap[h->seat_index] : 0xFFFFu;
                    if (nb < new_spec->bike_count) comm_bike[nb] &= ~h->leg_mask;
                }
            }
            bits &= (bits - 1u);
        }
    }

    rail_put_be32(blob + 0u,  RAIL_RS__BLOB_MAGIC_INV2);
    rail_put_be32(blob + 4u,  (uint32_t)new_stock);
    rail_put_be32(blob + 8u,  new_epoch);
    rail_put_be32(blob + 12u, new_reversed ? 1u : 0u);
    for (size_t i = 0u; i < new_spec->active_seats; ++i) {
        rail_put_be64(blob + pos, comm_seats[i]); pos += 8u;
    }
    for (size_t i = 0u; i < new_spec->prm_count; ++i) {
        rail_put_be64(blob + pos, comm_prm[i]); pos += 8u;
    }
    for (size_t i = 0u; i < new_spec->bike_count; ++i) {
        rail_put_be64(blob + pos, comm_bike[i]); pos += 8u;
    }

    rail_mutex_lock(&store->mu);
    err = rail_rs__tx_begin(store);
    if (err != RAIL_OK) { rail_mutex_unlock(&store->mu); return err; }
    in_tx = true;

    /* Update train_inventory row */
    stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_SEAT_INV_UPSERT,
        "INSERT INTO train_inventory(route_train_date,corridor_id,stop_count,total_seats,"
        "first_class_seats,prm_count,bike_count,bitmasks_blob,version,updated_utc_ms) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) "
        "ON CONFLICT(route_train_date) DO UPDATE SET "
        "total_seats=excluded.total_seats, first_class_seats=excluded.first_class_seats, "
        "prm_count=excluded.prm_count, bike_count=excluded.bike_count, "
        "bitmasks_blob=excluded.bitmasks_blob, version=excluded.version, "
        "updated_utc_ms=excluded.updated_utc_ms;");
    if (!stmt) { err = RAIL_ERR_DB; goto err_swap_rb; }
    (void)rail_rs__bind_text_safe(stmt, 1, inv->route_train_date);
    sqlite3_bind_int(stmt, 2, (int)inv->corridor_id);
    sqlite3_bind_int(stmt, 3, (int)inv->stop_count);
    sqlite3_bind_int(stmt, 4, (int)new_spec->active_seats);
    sqlite3_bind_int(stmt, 5, (int)new_spec->first_class_seats);
    sqlite3_bind_int(stmt, 6, (int)new_spec->prm_count);
    sqlite3_bind_int(stmt, 7, (int)new_spec->bike_count);
    (void)rail_rs__bind_blob_safe(stmt, 8, blob, pos);
    sqlite3_bind_int64(stmt, 9, (sqlite3_int64)new_version);
    sqlite3_bind_int64(stmt, 10, (sqlite3_int64)now_utc_ms);
    rc = sqlite3_step(stmt);
    rail_rs__stmt_reset(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_swap_rb; }

    /* Remap or drop ALL affected active HELD seat_holds rows (FC, Std, PRM & Bike!) */
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t                     b = rail_rs__ctz64(bits);
            const rail_seat_hold_slot_t *h = &inv->holds[(w << 6u) + (size_t)b];
            if (h->state == RAIL_HOLD_HELD) {
                uint16_t new_idx;
                uint8_t  new_kind;
                if (rail_rs__remap_hold(h, new_spec, remap, prm_remap, prm_seat_remap,
                                        bike_remap, &new_idx, &new_kind)) {
                    if (new_idx != h->seat_index || new_kind != h->space_kind) {
                        stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_SEAT_HOLD_REMAP,
                            "UPDATE seat_holds SET seat_index=?1, space_kind=?2 "
                            "WHERE hold_id=?3 AND state=1;");
                        if (!stmt) { err = RAIL_ERR_DB; goto err_swap_rb; }
                        sqlite3_bind_int(stmt, 1, (int)new_idx);
                        sqlite3_bind_int(stmt, 2, (int)new_kind);
                        sqlite3_bind_int64(stmt, 3, (sqlite3_int64)h->hold_id);
                        rc = sqlite3_step(stmt);
                        rail_rs__stmt_reset(stmt);
                        stmt = NULL;
                        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_swap_rb; }
                    }
                } else {
                    stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_SEAT_HOLD_DEL_ONE,
                        "DELETE FROM seat_holds WHERE hold_id=?1 AND state=1;");
                    if (!stmt) { err = RAIL_ERR_DB; goto err_swap_rb; }
                    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)h->hold_id);
                    rc = sqlite3_step(stmt);
                    rail_rs__stmt_reset(stmt);
                    stmt = NULL;
                    if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_swap_rb; }
                }
            }
            bits &= (bits - 1u);
        }
    }

    if (inv->stock_id != new_stock || inv->formation_reversed != new_reversed) {
        err = rail_rs__move_bookings(store, inv, new_spec, new_reversed, remap, bike_remap, now_utc_ms);
        if (err != RAIL_OK) goto err_swap_rb;
    }

    /* Enqueue "rail.notify.consist_changed" outbox event atomically */
    stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_OUTBOX_INS,
        "INSERT INTO outbox_events(aggregate_type,aggregate_id,topic,partition_key,"
        "payload_json,created_utc_ms,published_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,0);");
    if (!stmt) { err = RAIL_ERR_DB; goto err_swap_rb; }
    (void)rail_rs__bind_text_safe(stmt, 1, "CONSIST");
    (void)rail_rs__bind_text_safe(stmt, 2, inv->route_train_date);
    (void)rail_rs__bind_text_safe(stmt, 3, "rail.notify.consist_changed");
    (void)rail_rs__bind_text_safe(stmt, 4, inv->route_train_date);
    (void)rail_rs__bind_text_safe(stmt, 5, evt_json);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)now_utc_ms);
    rc = sqlite3_step(stmt);
    rail_rs__stmt_reset(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_swap_rb; }

    /* Append cryptographically signed hash-chained audit entry if key bound, else outbox audit */
    if (store->has_audit_key) {
        err = rail_comp_audit_build(store->audit_hmac_key,
                                    store->last_audit_hash,
                                    store->next_audit_seq, now_utc_ms,
                                    RAIL_AUDIT_INCIDENT_OPENED, RAIL_OK,
                                    "ops:consist_swap", 16u, NULL,
                                    evt_json, strlen(evt_json), &aentry);
        if (err != RAIL_OK) goto err_swap_rb;
        stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_AUDIT_INS,
            "INSERT INTO audit_log(seq,timestamp_ms,event_type,outcome_err,actor_hmac,"
            "target_id,payload_hash,prev_hash,entry_hash,hmac_sig) "
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);");
        if (!stmt) { err = RAIL_ERR_DB; goto err_swap_rb; }
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)aentry.seq);
        sqlite3_bind_int64(stmt, 2, (sqlite3_int64)aentry.timestamp_ms);
        sqlite3_bind_int64(stmt, 3, (sqlite3_int64)aentry.event_type);
        sqlite3_bind_int(stmt, 4, (int)aentry.outcome_err);
        (void)rail_rs__bind_blob_safe(stmt, 5, aentry.actor_hmac, 32u);
        (void)rail_rs__bind_blob_safe(stmt, 6, aentry.target_id, RAIL_COMP_UUID_LEN);
        (void)rail_rs__bind_blob_safe(stmt, 7, aentry.payload_hash, 32u);
        (void)rail_rs__bind_blob_safe(stmt, 8, aentry.prev_hash, 32u);
        (void)rail_rs__bind_blob_safe(stmt, 9, aentry.entry_hash, 32u);
        (void)rail_rs__bind_blob_safe(stmt, 10, aentry.hmac_sig, 32u);
        rc = sqlite3_step(stmt);
        rail_rs__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_swap_rb; }
        audit_wrote = true;
    } else {
        stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_OUTBOX_INS,
            "INSERT INTO outbox_events(aggregate_type,aggregate_id,topic,partition_key,"
            "payload_json,created_utc_ms,published_utc_ms) VALUES(?1,?2,?3,?4,?5,?6,0);");
        if (!stmt) { err = RAIL_ERR_DB; goto err_swap_rb; }
        (void)rail_rs__bind_text_safe(stmt, 1, "AUDIT");
        (void)rail_rs__bind_text_safe(stmt, 2, inv->route_train_date);
        (void)rail_rs__bind_text_safe(stmt, 3, "rail.audit.consist_changed");
        (void)rail_rs__bind_text_safe(stmt, 4, inv->route_train_date);
        (void)rail_rs__bind_text_safe(stmt, 5, evt_json);
        sqlite3_bind_int64(stmt, 6, (sqlite3_int64)now_utc_ms);
        rc = sqlite3_step(stmt);
        rail_rs__stmt_reset(stmt);
        stmt = NULL;
        if (rc != SQLITE_DONE) { err = rail_rs__map_sqlite_err(rc); goto err_swap_rb; }
    }

    err = rail_rs__tx_commit(store);
    if (err != RAIL_OK) goto err_swap_rb;
    if (audit_wrote) {
        memcpy(store->last_audit_hash, aentry.entry_hash, 32u);
        store->next_audit_seq = aentry.seq + 1u;
    }
    rail_mutex_unlock(&store->mu);
    return RAIL_OK;

err_swap_rb:
    rail_rs__stmt_reset(stmt);
    if (in_tx) rail_rs__tx_rollback(store);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF RAIL_COLD rail_err_t rail_store_consist_swap(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    rail_rolling_stock_id_t new_stock,
    bool new_reversed,
    uint64_t now_utc_ms,
    rail_consist_swap_res_t *out_res)
{
    const rail_rolling_stock_spec_t *old_spec, *new_spec;
    uint64_t                         new_seats[RAIL_MAX_TRAIN_SEATS];
    uint64_t                         new_prm[RAIL_MAX_PRM_SPACES];
    uint64_t                         new_bike[RAIL_MAX_BIKE_SPACES];
    uint16_t                         remap[RAIL_MAX_TRAIN_SEATS];
    uint16_t                         prm_remap[RAIL_MAX_PRM_SPACES];
    uint16_t                         prm_seat_remap[RAIL_MAX_PRM_SPACES];
    uint16_t                         bike_remap[RAIL_MAX_BIKE_SPACES];
    rail_rs__displaced_seat_t     disp[RAIL_MAX_TRAIN_SEATS + RAIL_MAX_PRM_SPACES];
    size_t                           disp_cnt = 0u;
    rail_consist_swap_res_t          res;
    uint64_t                         new_version;
    char                             evt_json[512];
    rail_buf_t                       ebuf;
    rail_err_t                       err = RAIL_OK;

    if (!inv || (uint32_t)new_stock >= (uint32_t)RAIL_STOCK_COUNT_) return RAIL_ERR_INVALID;
    old_spec = rail_stock_get_spec(inv->stock_id);
    new_spec = rail_stock_get_spec(new_stock);

    memset(&res, 0, sizeof(res));
    res.old_epoch    = inv->consist_epoch;
    if (inv->consist_epoch == UINT32_MAX) return RAIL_ERR_OVERFLOW;
    res.new_epoch    = inv->consist_epoch + 1u;
    res.old_stock    = inv->stock_id;
    res.new_stock    = new_stock;
    res.old_reversed = inv->formation_reversed;
    res.new_reversed = new_reversed;
    new_version      = inv->version + 1u;

    memcpy(new_seats, inv->seats, sizeof(new_seats));
    memcpy(new_prm, inv->prm_spaces, sizeof(new_prm));
    memset(new_bike, 0, sizeof(new_bike));
    for (uint16_t i = 0u; i < RAIL_MAX_TRAIN_SEATS; ++i) remap[i] = i;
    for (uint16_t i = 0u; i < RAIL_MAX_PRM_SPACES; ++i) {
        prm_remap[i]      = (i < new_spec->prm_count) ? i : 0xFFFFu;
        prm_seat_remap[i] = 0xFFFFu;
    }
    for (uint16_t i = 0u; i < RAIL_MAX_BIKE_SPACES; ++i) {
        if (i < new_spec->bike_count && i < inv->bike_count) {
            new_bike[i]   = inv->bike_spaces[i];
            bike_remap[i] = i;
        } else {
            bike_remap[i] = 0xFFFFu;
        }
    }

    /* 1. Identify & clear all displaced seats (removed coaches, demoted FC, moved PRM bays) */
    for (uint16_t i = 0u; i < inv->total_seats; ++i) {
        if (inv->seats[i] == 0u) continue;
        {
            rail_seat_meta_t om, nm;
            bool             is_disp = false;
            rail_seat_get_meta(inv->stock_id, inv->formation_reversed, i, &om);
            rail_seat_get_meta(new_stock, new_reversed, i, &nm);
            if (i >= new_spec->active_seats) {
                is_disp = true;
            } else if (((om.attr_mask ^ nm.attr_mask) & RAIL_SEAT_ATTR_PRM_WHEELCHAIR) != 0u) {
                is_disp = true;
            } else if ((om.attr_mask & RAIL_SEAT_ATTR_FIRST_CLASS) != 0u &&
                       i >= new_spec->first_class_seats) {
                is_disp = true;
            }
            if (is_disp && disp_cnt < RAIL_COUNT_OF(disp)) {
                rail_rs__displaced_seat_t *d = &disp[disp_cnt++];
                d->seg_mask     = inv->seats[i];
                d->old_idx      = i;
                d->old_attrs    = om.attr_mask;
                d->from_prm_arr = false;
                if ((om.attr_mask & RAIL_SEAT_ATTR_PRM_WHEELCHAIR) != 0u) d->priority = 0u;
                else if ((om.attr_mask & RAIL_SEAT_ATTR_FIRST_CLASS) != 0u) d->priority = 1u;
                else d->priority = 2u;
                new_seats[i] = 0u;
                remap[i]     = 0xFFFFu;
                res.displaced_count++;
            }
        }
    }
    /* Clear any inactive tail bits above new_spec->active_seats */
    for (uint16_t i = new_spec->active_seats; i < RAIL_MAX_TRAIN_SEATS; ++i) {
        new_seats[i] = 0u;
    }

    /* Displaced dedicated prm_spaces[] beyond new_spec->prm_count */
    for (uint8_t p = new_spec->prm_count; p < inv->prm_count; ++p) {
        new_prm[p] = 0u;
        if (inv->prm_spaces[p] == 0u) continue;
        {
            uint64_t mask = inv->prm_spaces[p];
            bool     placed = false;
            prm_remap[p] = 0xFFFFu;
            res.displaced_count++;
            for (uint8_t np = 0u; np < new_spec->prm_count; ++np) {
                if ((new_prm[np] & mask) == 0u) {
                    new_prm[np] |= mask;
                    prm_remap[p] = np;
                    res.reseated_count++;
                    res.prm_reseated_count++;
                    placed = true;
                    break;
                }
            }
            if (!placed && disp_cnt < RAIL_COUNT_OF(disp)) {
                rail_rs__displaced_seat_t *d = &disp[disp_cnt++];
                d->seg_mask     = mask;
                d->old_idx      = p;
                d->old_attrs    = RAIL_SEAT_ATTR_PRM_WHEELCHAIR;
                d->priority     = 0u;
                d->from_prm_arr = true;
            }
        }
    }

    /* Displaced dedicated bike_spaces[] beyond new_spec->bike_count */
    for (uint8_t b = new_spec->bike_count; b < inv->bike_count; ++b) {
        uint64_t mask = inv->bike_spaces[b];
        if (mask == 0u) continue;
        bike_remap[b] = 0xFFFFu;
        for (uint8_t nb = 0u; nb < new_spec->bike_count; ++nb) {
            if ((new_bike[nb] & mask) == 0u) {
                new_bike[nb] |= mask;
                bike_remap[b] = nb;
                break;
            }
        }
    }

    /* 2. Deterministic 3-Pass Priority Re-Seater: PRM (0) -> First Class (1) -> Standard (2) */
    for (uint8_t prio = 0u; prio <= 2u; ++prio) {
        for (size_t k = 0u; k < disp_cnt; ++k) {
            rail_rs__displaced_seat_t *d = &disp[k];
            uint16_t dst = 0xFFFFu;
            uint16_t pref_full = (uint16_t)(d->old_attrs & (RAIL_SEAT_ATTR_WINDOW | RAIL_SEAT_ATTR_AISLE |
                                                            RAIL_SEAT_ATTR_TABLE | RAIL_SEAT_ATTR_FORWARD |
                                                            RAIL_SEAT_ATTR_BACKWARD));
            uint16_t pref_wtd  = (uint16_t)(d->old_attrs & (RAIL_SEAT_ATTR_WINDOW | RAIL_SEAT_ATTR_AISLE |
                                                            RAIL_SEAT_ATTR_TABLE));
            if (d->priority != prio) continue;

            if (prio == 0u) {
                /* Pass 1: PRM Wheelchair FIRST -> PRM seat -> First Class -> any Standard seat */
                dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                    new_spec->active_seats, d->seg_mask,
                                                    RAIL_SEAT_ATTR_PRM_WHEELCHAIR,
                                                    RAIL_SEAT_ATTR_PRM_WHEELCHAIR);
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask,
                                                        RAIL_SEAT_ATTR_FIRST_CLASS,
                                                        RAIL_SEAT_ATTR_FIRST_CLASS);
                }
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, 0u, 0u);
                }
            } else if (prio == 1u) {
                /* Pass 2: First Class -> matching FC -> any FC -> matching Standard -> any seat */
                uint16_t fc_req = (uint16_t)(RAIL_SEAT_ATTR_FIRST_CLASS | pref_full);
                dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                    new_spec->active_seats, d->seg_mask, fc_req, fc_req);
                if (dst == 0xFFFFu) {
                    uint16_t fc_wtd = (uint16_t)(RAIL_SEAT_ATTR_FIRST_CLASS | pref_wtd);
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, fc_wtd, fc_wtd);
                }
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask,
                                                        RAIL_SEAT_ATTR_FIRST_CLASS,
                                                        RAIL_SEAT_ATTR_FIRST_CLASS);
                }
                if (dst == 0xFFFFu) {
                    uint16_t st_req = (uint16_t)(RAIL_SEAT_ATTR_STANDARD | pref_full);
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, st_req, st_req);
                }
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, 0u, 0u);
                }
            } else {
                /* Pass 3: Standard -> exact Window/Table/Direction/Quiet -> W/T -> any Standard -> any */
                uint16_t qbit   = (uint16_t)(d->old_attrs & RAIL_SEAT_ATTR_QUIET_COACH);
                uint16_t r_all  = (uint16_t)(RAIL_SEAT_ATTR_STANDARD | pref_full | qbit);
                uint16_t r_dir  = (uint16_t)(RAIL_SEAT_ATTR_STANDARD | pref_full);
                uint16_t r_wtd  = (uint16_t)(RAIL_SEAT_ATTR_STANDARD | pref_wtd);
                dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                    new_spec->active_seats, d->seg_mask, r_all, r_all);
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, r_dir, r_dir);
                }
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, r_wtd, r_wtd);
                }
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask,
                                                        RAIL_SEAT_ATTR_STANDARD,
                                                        RAIL_SEAT_ATTR_STANDARD);
                }
                if (dst == 0xFFFFu) {
                    dst = rail_rs__consist_pick_seat(new_seats, new_stock, new_reversed,
                                                        new_spec->active_seats, d->seg_mask, 0u, 0u);
                }
            }

            if (dst != 0xFFFFu) {
                new_seats[dst] |= d->seg_mask;
                if (!d->from_prm_arr) remap[d->old_idx] = dst;
                else if (d->old_idx < RAIL_MAX_PRM_SPACES) prm_seat_remap[d->old_idx] = dst;
                res.reseated_count++;
                if (prio == 0u)      res.prm_reseated_count++;
                else if (prio == 1u) res.fc_reseated_count++;
                else                 res.std_reseated_count++;
            } else {
                res.standing_voucher_count++;
            }
        }
    }

    /* 3. Atomic SQLite WAL checkpoint (noinline cold path so dry-run stack frames stay tiny!) */
    if (store_or_null && store_or_null->is_open) {
        rail_buf_init(&ebuf, evt_json, sizeof(evt_json));
        (void)rail_buf_put_cstr(&ebuf, "{\"rtd\":\"");
        (void)rail_json_escape(&ebuf, inv->route_train_date, strlen(inv->route_train_date));
        (void)rail_buf_printf(&ebuf,
            "\",\"old_stock\":\"%s\",\"new_stock\":\"%s\",\"old_epoch\":%u,\"new_epoch\":%u,"
            "\"old_reversed\":%s,\"new_reversed\":%s,\"displaced\":%u,\"reseated\":%u,"
            "\"standing_vouchers\":%u,\"prm_reseated\":%u,\"fc_reseated\":%u,\"std_reseated\":%u}",
            old_spec->code, new_spec->code, res.old_epoch, res.new_epoch,
            res.old_reversed ? "true" : "false", res.new_reversed ? "true" : "false",
            (unsigned)res.displaced_count, (unsigned)res.reseated_count,
            (unsigned)res.standing_voucher_count, (unsigned)res.prm_reseated_count,
            (unsigned)res.fc_reseated_count, (unsigned)res.std_reseated_count);
        (void)rail_buf_finish_cstr(&ebuf);

        err = rail_rs__consist_swap_persist(store_or_null, inv, new_spec, new_stock,
                                               new_reversed, res.new_epoch, new_version,
                                               now_utc_ms, new_seats, new_prm, new_bike,
                                               remap, prm_remap, prm_seat_remap, bike_remap,
                                               evt_json);
        if (err != RAIL_OK) return err;
        inv->inv_persisted = true;
    }

    memcpy(inv->seats, new_seats, sizeof(inv->seats));
    memcpy(inv->prm_spaces, new_prm, sizeof(inv->prm_spaces));
    memcpy(inv->bike_spaces, new_bike, sizeof(inv->bike_spaces));

    /* Update ALL active RAM holds[] (FC, Std, PRM & Bike) or drop unseatable holds */
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t               b   = rail_rs__ctz64(bits);
            size_t                 idx = (w << 6u) + (size_t)b;
            rail_seat_hold_slot_t *h   = &inv->holds[idx];
            if (h->state == RAIL_HOLD_HELD) {
                uint16_t new_idx;
                uint8_t  new_kind;
                if (rail_rs__remap_hold(h, new_spec, remap, prm_remap, prm_seat_remap,
                                        bike_remap, &new_idx, &new_kind)) {
                    h->seat_index = new_idx;
                    h->space_kind = new_kind;
                } else {
                    memset(h, 0, sizeof(*h));
                    rail_rs__set_hold_occupied(inv, idx, false);
                    if (inv->hold_count > 0u) inv->hold_count--;
                }
            }
            bits &= (bits - 1u);
        }
    }
    inv->stock_id           = new_stock;
    inv->consist_epoch      = res.new_epoch;
    inv->formation_reversed = new_reversed;
    inv->total_seats        = new_spec->active_seats;
    inv->first_class_seats  = new_spec->first_class_seats;
    inv->prm_count          = new_spec->prm_count;
    inv->bike_count         = new_spec->bike_count;
    inv->version            = new_version;
    rail_rs__recompute_earliest_expiry(inv);

    if (out_res) *out_res = res;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_store_seat_map_json(
    const rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    int32_t coach_idx_or_neg1,
    rail_buf_t *out_buf)
{
    const rail_rolling_stock_spec_t *spec;
    uint64_t                         held_bits[RAIL_MAX_TRAIN_SEATS / 64u];
    uint16_t                         active_limit;
    uint8_t                          c_start_i = 0u, c_end_i;
    bool                             first_seat = true;
    rail_err_t                       err;

    if (!inv || !out_buf || leg_mask == 0u) return RAIL_ERR_INVALID;
    spec = rail_stock_get_spec(inv->stock_id);
    if (coach_idx_or_neg1 >= (int32_t)spec->coach_count) return RAIL_ERR_INVALID;

    active_limit = (spec->active_seats < inv->total_seats) ? spec->active_seats : inv->total_seats;
    memset(held_bits, 0, sizeof(held_bits));

    /* Build 64-byte stack bitmask of currently HELD seats overlapping @leg_mask */
    for (size_t w = 0u; w < (RAIL_MAX_SEAT_HOLDS / 64u); ++w) {
        uint64_t bits = inv->hold_occupied_mask[w];
        while (bits != 0u) {
            uint32_t                     b = rail_rs__ctz64(bits);
            const rail_seat_hold_slot_t *h = &inv->holds[(w << 6u) + (size_t)b];
            if (h->state == RAIL_HOLD_HELD && (h->leg_mask & leg_mask) != 0u &&
                (h->space_kind == RAIL_SPACE_FIRST_CLASS || h->space_kind == RAIL_SPACE_STANDARD) &&
                h->seat_index < active_limit) {
                held_bits[h->seat_index >> 6u] |= (UINT64_C(1) << (h->seat_index & 63u));
            }
            bits &= (bits - 1u);
        }
    }

    uint8_t                          free_bikes = 0u;
    for (uint8_t bi = 0u; bi < inv->bike_count && bi < RAIL_MAX_BIKE_SPACES; ++bi) {
        if ((inv->bike_spaces[bi] & leg_mask) == 0u) free_bikes++;
    }

    err = rail_buf_put_cstr(out_buf, "{\"rtd\":\"");
    if (err != RAIL_OK) return err;
    err = rail_json_escape(out_buf, inv->route_train_date, strlen(inv->route_train_date));
    if (err != RAIL_OK) return err;
    err = rail_buf_printf(out_buf,
        "\",\"stock_id\":%u,\"stock_code\":\"%s\",\"stock_name\":\"%s\","
        "\"coaches\":%u,\"first_class_coaches\":%u,\"quiet_coach_idx\":%u,"
        "\"active_seats\":%u,\"first_class_seats\":%u,\"bike_count\":%u,\"free_bikes\":%u,"
        "\"consist_epoch\":%u,\"formation_reversed\":%s,\"leg_mask\":%llu,\"coach_filter\":%d,\"coach_list\":[",
        (unsigned)spec->stock_id, spec->code, spec->name,
        (unsigned)spec->coach_count, (unsigned)spec->first_class_coaches,
        (unsigned)spec->quiet_coach_idx, (unsigned)active_limit,
        (unsigned)inv->first_class_seats, (unsigned)inv->bike_count, (unsigned)free_bikes,
        inv->consist_epoch,
        inv->formation_reversed ? "true" : "false",
        (unsigned long long)leg_mask, (int)coach_idx_or_neg1);
    if (err != RAIL_OK) return err;

    for (uint8_t c = 0u; c < spec->coach_count; ++c) {
        uint16_t s0   = spec->coach_starts[c];
        uint16_t s1   = spec->coach_starts[c + 1u];
        uint16_t free_c = 0u;
        bool     is_fc = (c < spec->first_class_coaches);
        if (s1 > active_limit) s1 = active_limit;
        for (uint16_t s = s0; s < s1; ++s) {
            if ((inv->seats[s] & leg_mask) == 0u) free_c++;
        }
        if (c > 0u && (err = rail_buf_put_char(out_buf, ',')) != RAIL_OK) return err;
        err = rail_buf_printf(out_buf,
            "{\"idx\":%u,\"letter\":\"%c\",\"first_class\":%s,\"quiet\":%s,"
            "\"seats_per_row\":%u,\"start_seat\":%u,\"seat_count\":%u,\"free_count\":%u}",
            (unsigned)c, spec->coach_letters[c], is_fc ? "true" : "false",
            (c == spec->quiet_coach_idx) ? "true" : "false",
            is_fc ? 3u : 4u, (unsigned)s0, (s1 > s0) ? (unsigned)(s1 - s0) : 0u,
            (unsigned)free_c);
        if (err != RAIL_OK) return err;
    }

    if ((err = rail_buf_put_cstr(out_buf, "],\"seats\":[")) != RAIL_OK) return err;

    if (coach_idx_or_neg1 >= 0) {
        c_start_i = (uint8_t)coach_idx_or_neg1;
        c_end_i   = (uint8_t)(c_start_i + 1u);
    } else {
        c_start_i = 0u;
        c_end_i   = spec->coach_count;
    }

    for (uint8_t c = c_start_i; c < c_end_i; ++c) {
        uint16_t s0 = spec->coach_starts[c];
        uint16_t s1 = spec->coach_starts[c + 1u];
        if (s1 > active_limit) s1 = active_limit;
        for (uint16_t s = s0; s < s1; ++s) {
            rail_seat_meta_t m;
            uint8_t          st = 0u;
            rail_seat_get_meta(inv->stock_id, inv->formation_reversed, s, &m);
            if (!m.active) continue;
            if ((inv->seats[s] & leg_mask) != 0u) {
                bool is_held = ((held_bits[s >> 6u] & (UINT64_C(1) << (s & 63u))) != 0u);
                st = is_held ? 1u : 2u;
            }
            if (!first_seat && (err = rail_buf_put_char(out_buf, ',')) != RAIL_OK) return err;
            first_seat = false;
            err = rail_buf_printf(out_buf,
                "{\"i\":%u,\"c\":\"%c\",\"r\":%u,\"l\":\"%c\",\"x\":%u,\"a\":%u,\"s\":%u}",
                (unsigned)s, m.coach_letter, (unsigned)m.row_num, m.seat_letter,
                (unsigned)m.x_slot, (unsigned)m.attr_mask, (unsigned)st);
            if (err != RAIL_OK) return err;
        }
    }

    err = rail_buf_put_cstr(out_buf, "]}");
    if (err == RAIL_OK && out_buf->truncated) err = RAIL_ERR_NOMEM;
    return err;
}


RAIL_DEF RAIL_UNUSED rail_err_t rail_store_bike_hold_commit(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    uint64_t booking_id,
    uint64_t now_utc_ms,
    uint16_t *out_bike_slot_1based)
{
    uint64_t   t0;
    uint16_t   chosen = 0xFFFFu;
    uint64_t   prev_mask = 0u, prev_ver = 0u;
    rail_err_t err = RAIL_OK;

    (void)booking_id;
    if (!inv || !out_bike_slot_1based || leg_mask == 0u ||
        inv->bike_count == 0u || inv->bike_count > RAIL_MAX_BIKE_SPACES) {
        return RAIL_ERR_INVALID;
    }

    t0 = rail_cycles_start();
    /* A reused bay must not retain the old hold. Otherwise checkpointing or
     * sweeping that hold later would also erase the new reservation. */
    if (inv->hold_count && now_utc_ms >= inv->earliest_expiry_ms) {
        err = rail_store_seat_sweep_expired(store_or_null, inv, now_utc_ms, NULL);
        if (err != RAIL_OK) return err;
    }
    for (uint8_t b = 0u; b < inv->bike_count; ++b) {
        if ((inv->bike_spaces[b] & leg_mask) == 0u) {
            chosen = b;
            break;
        }
    }
    if (chosen == 0xFFFFu) {
        rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
        return RAIL_ERR_CONFLICT;
    }

    prev_mask = inv->bike_spaces[chosen];
    prev_ver  = inv->version;
    inv->bike_spaces[chosen] |= leg_mask;
    inv->version++;

    if (store_or_null && store_or_null->is_open) {
        bool in_tx = false;
        rail_mutex_lock(&store_or_null->mu);
        err = rail_rs__tx_begin(store_or_null);
        if (err != RAIL_OK) {
            rail_mutex_unlock(&store_or_null->mu);
            inv->bike_spaces[chosen] = prev_mask;
            inv->version             = prev_ver;
            rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
            return err;
        }
        in_tx = true;
        err   = rail_rs__seat_inv_save_locked(store_or_null, inv, 0u);
        if (err == RAIL_OK) err = rail_rs__tx_commit(store_or_null);
        if (err != RAIL_OK) {
            if (in_tx) rail_rs__tx_rollback(store_or_null);
            rail_mutex_unlock(&store_or_null->mu);
            inv->bike_spaces[chosen] = prev_mask;
            inv->version             = prev_ver;
            rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
            return err;
        }
        rail_mutex_unlock(&store_or_null->mu);
        inv->inv_persisted = true;
    }

    *out_bike_slot_1based = (uint16_t)(chosen + 1u);
    rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
    return RAIL_OK;
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_seat_uncommit(
    rail_store_t *store_or_null,
    rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    uint16_t seat_index,
    uint16_t bike_slot_1based,
    uint64_t now_utc_ms)
{
    uint64_t   t0;
    uint64_t   prev_seat = 0u, prev_bike = 0u, prev_ver = 0u;
    bool       has_seat, has_bike;
    rail_err_t err = RAIL_OK;

    (void)now_utc_ms;
    if (!inv || leg_mask == 0u) return RAIL_ERR_INVALID;
    if (seat_index != 0xFFFFu && seat_index >= inv->total_seats) return RAIL_ERR_INVALID;
    if (bike_slot_1based > inv->bike_count) return RAIL_ERR_INVALID;

    has_seat = (seat_index != 0xFFFFu && seat_index < inv->total_seats);
    has_bike = (bike_slot_1based > 0u && bike_slot_1based <= inv->bike_count);
    if (!has_seat && !has_bike) return RAIL_ERR_INVALID;

    t0       = rail_cycles_start();
    prev_ver = inv->version;
    if (has_seat) {
        prev_seat = inv->seats[seat_index];
        inv->seats[seat_index] &= ~leg_mask;
    }
    if (has_bike) {
        prev_bike = inv->bike_spaces[bike_slot_1based - 1u];
        inv->bike_spaces[bike_slot_1based - 1u] &= ~leg_mask;
    }
    inv->version++;

    if (store_or_null && store_or_null->is_open) {
        bool in_tx = false;
        rail_mutex_lock(&store_or_null->mu);
        err = rail_rs__tx_begin(store_or_null);
        if (err == RAIL_OK) {
            in_tx = true;
            err   = rail_rs__seat_inv_save_locked(store_or_null, inv, 0u);
        }
        if (err == RAIL_OK) err = rail_rs__tx_commit(store_or_null);
        if (err != RAIL_OK) {
            if (in_tx) rail_rs__tx_rollback(store_or_null);
            rail_mutex_unlock(&store_or_null->mu);
            if (has_seat) inv->seats[seat_index] = prev_seat;
            if (has_bike) inv->bike_spaces[bike_slot_1based - 1u] = prev_bike;
            inv->version = prev_ver;
            rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
            return err;
        }
        rail_mutex_unlock(&store_or_null->mu);
        inv->inv_persisted = true;
    }

    rail_metric_record(RAIL_METRIC_SEAT_HOLD, t0);
    return RAIL_OK;
}


RAIL_DEF rail_err_t rail_store_coach_crowding(
    const rail_seat_inventory_t *inv,
    uint64_t leg_mask,
    rail_store_coach_crowd_t *out,
    size_t max_coaches,
    size_t *out_count)
{
    const rail_rolling_stock_spec_t *spec;
    size_t                           cnt;

    if (!inv || leg_mask == 0u || !out_count || (max_coaches > 0u && !out)) {
        return RAIL_ERR_INVALID;
    }
    spec = rail_stock_get_spec(inv->stock_id);
    cnt  = ((size_t)spec->coach_count < max_coaches) ? (size_t)spec->coach_count : max_coaches;

    for (size_t c = 0u; c < cnt; ++c) {
        uint16_t s0  = spec->coach_starts[c];
        uint16_t s1  = spec->coach_starts[c + 1u];
        uint32_t occ = 0u;
        uint16_t act, occ16, fre;
        uint8_t  pct, lvl;

        if (s0 > inv->total_seats) s0 = inv->total_seats;
        if (s1 > inv->total_seats) s1 = inv->total_seats;
        act = (s1 > s0) ? (uint16_t)(s1 - s0) : 0u;

        /* Branchless L1-resident bitmask density loop (auto-vectorizable, <200 ns full train) */
        for (uint16_t s = s0; s < s1; ++s) {
            occ += (uint32_t)((inv->seats[s] & leg_mask) != 0u);
        }
        occ16 = (uint16_t)occ;
        fre   = (uint16_t)(act - occ16);
        pct   = (act > 0u) ? (uint8_t)((occ * 100u) / (uint32_t)act) : 0u;
        lvl   = (pct >= 80u) ? (uint8_t)RAIL_CROWD_BUSY
                             : ((pct >= 50u) ? (uint8_t)RAIL_CROWD_MODERATE
                                             : (uint8_t)RAIL_CROWD_QUIET);

        out[c].coach_letter   = spec->coach_letters[c];
        out[c].is_first_class = (c < (size_t)spec->first_class_coaches);
        out[c].active_seats   = act;
        out[c].occupied_seats = occ16;
        out[c].free_seats     = fre;
        out[c].load_pct       = pct;
        out[c].crowd_level    = lvl;
    }

    *out_count = cnt;
    return RAIL_OK;
}

/* ========================================================================= */

/* Isolated noinline fallback when caller omits scratch_inv_or_null (keeps _ex frame tiny!) */
static RAIL_RS__NOINLINE rail_err_t rail_rs__simulate_consist_stack(
    const rail_seat_inventory_t *inv,
    rail_rolling_stock_id_t new_stock,
    bool proposed_reversed,
    uint64_t now_utc_ms,
    rail_consist_swap_res_t *out_sres)
{
    rail_seat_inventory_t sim_inv = *inv;
    return rail_store_consist_swap(NULL, &sim_inv, new_stock, proposed_reversed,
                                   now_utc_ms, out_sres);
}

RAIL_DEF RAIL_UNUSED rail_err_t rail_store_simulate_disruption_ex(
    rail_store_t *store,
    const rail_seat_inventory_t *inv_or_null,
    rail_seat_inventory_t *scratch_inv_or_null,
    const rail_op_principal_t *principal,
    const char *route_train_date,
    const char *toc_code,
    uint32_t proposed_delay_min,
    bool proposed_cancel,
    int32_t proposed_new_stock_or_neg1,
    bool proposed_reversed,
    uint64_t now_utc_ms,
    rail_store_warroom_sim_t *out)
{
    uint64_t      ns0, ns1;
    sqlite3_stmt *stmt = NULL;
    rail_err_t    err;
    int           rc;

    if (!store || !store->is_open || !principal || !route_train_date ||
        route_train_date[0] == '\0' || !toc_code || toc_code[0] == '\0' || !out) {
        return RAIL_ERR_INVALID;
    }
    if (proposed_new_stock_or_neg1 >= (int32_t)RAIL_STOCK_COUNT_) {
        return RAIL_ERR_INVALID;
    }
    err = rail_op_authorize_tenant(principal, toc_code);
    if (err != RAIL_OK) return err;

    ns0 = rail_ns_now();
    memset(out, 0, sizeof(*out));
    rail_rs__copy_str(out->route_train_date, sizeof(out->route_train_date), route_train_date);
    out->currency = RAIL_CCY_GBP;

    /* 1. Strictly read-only, tenant-scoped scan of active bookings (ZERO PII, cached stmt) */
    rail_mutex_lock(&store->mu);
    stmt = rail_rs__cached_stmt(store, RAIL_RS_STMT_SIM_DISRUPT_BK,
        "SELECT is_return, currency, net_fare_minor, travel_utc_ms "
        "FROM bookings WHERE route_train_date=?1 AND status NOT IN (2, 3, 4) "
        "AND (?2 = '' OR ?2 = 'NR' OR ?2 = 'RSP' OR ?2 = 'GOV' OR toc_primary = ?2);");
    if (!stmt) { err = RAIL_ERR_DB; goto err_unlock; }
    (void)rail_rs__bind_text_safe(stmt, 1, route_train_date);
    (void)rail_rs__bind_text_safe(stmt, 2, toc_code);

    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        bool            is_ret = (sqlite3_column_int(stmt, 0) != 0);
        rail_currency_t bk_ccy = (rail_currency_t)sqlite3_column_int(stmt, 1);
        rail_money_t    net_p  = sqlite3_column_int64(stmt, 2);
        uint64_t        trv_ms = (uint64_t)sqlite3_column_int64(stmt, 3);
        rail_money_t    repay_p = 0;

        if (net_p > 0 && (proposed_cancel || proposed_delay_min > 0u)) {
            rail_delay_repay_req_t dreq;
            rail_delay_repay_res_t dres;
            uint64_t               ref_trv = (trv_ms > 0u) ? trv_ms : now_utc_ms;
            memset(&dreq, 0, sizeof(dreq));
            memset(&dres, 0, sizeof(dres));
            dreq.regime              = rail_rs__regime_for_toc(toc_code, bk_ccy);
            dreq.ticket_kind         = is_ret ? RAIL_TICKET_RETURN : RAIL_TICKET_SINGLE;
            dreq.cause               = RAIL_CAUSE_OPERATOR_FAULT;
            dreq.currency            = bk_ccy;
            dreq.ticket_price_minor  = net_p;
            dreq.delay_minutes       = proposed_delay_min;
            dreq.travel_utc_ms       = ref_trv;
            dreq.claim_utc_ms        = (now_utc_ms >= ref_trv) ? now_utc_ms : ref_trv;
            dreq.is_through_ticket   = true;
            dreq.journey_abandoned   = proposed_cancel;
            dreq.travelled_on_ticket = !proposed_cancel;
            if (rail_comp_calc_delay_repay(&dreq, &dres) == RAIL_OK && dres.approved) {
                repay_p = dres.payout_minor;
            }
        }
        if (!rail_add_i64(out->projected_repay_minor, repay_p, &out->projected_repay_minor)) {
            err = RAIL_ERR_OVERFLOW;
            goto err_unlock;
        }
        if (out->affected_bookings == 0u) out->currency = bk_ccy;
        out->affected_bookings++;
    }
    if (rc != SQLITE_DONE) { err = RAIL_ERR_DB; goto err_unlock; }
    rail_rs__stmt_reset(stmt);
    stmt = NULL;
    rail_mutex_unlock(&store->mu);

    out->suppressed_small_cell           = (out->affected_bookings > 0u && out->affected_bookings < 10u);
    out->would_trigger_ticket_acceptance = (proposed_cancel || proposed_delay_min >= 30u);

    /* 2. Counterfactual pure-RAM consist-swap (uses caller scratch_inv when provided; NEVER mutates *inv_or_null) */
    if (proposed_new_stock_or_neg1 >= 0 && inv_or_null != NULL) {
        rail_consist_swap_res_t sres;
        /* The caller may have passed the live inventory as its own scratch. */
        if (scratch_inv_or_null && scratch_inv_or_null != inv_or_null) {
            memcpy(scratch_inv_or_null, inv_or_null, sizeof(*scratch_inv_or_null));
            err = rail_store_consist_swap(NULL, scratch_inv_or_null,
                                          (rail_rolling_stock_id_t)proposed_new_stock_or_neg1,
                                          proposed_reversed, now_utc_ms, &sres);
        } else {
            err = rail_rs__simulate_consist_stack(inv_or_null,
                                                     (rail_rolling_stock_id_t)proposed_new_stock_or_neg1,
                                                     proposed_reversed, now_utc_ms, &sres);
        }
        if (err != RAIL_OK) return err;
        out->projected_reassigned        = sres.reseated_count;
        out->projected_prm_preserved     = sres.prm_reseated_count;
        out->projected_standing_vouchers = sres.standing_voucher_count;
    }

    ns1         = rail_ns_now();
    out->sim_ns = (ns1 >= ns0) ? (ns1 - ns0) : 0u;
    return RAIL_OK;

err_unlock:
    rail_rs__stmt_reset(stmt);
    rail_mutex_unlock(&store->mu);
    return err;
}

RAIL_DEF rail_err_t rail_store_simulate_disruption(
    rail_store_t *store,
    const rail_seat_inventory_t *inv_or_null,
    const rail_op_principal_t *principal,
    const char *route_train_date,
    const char *toc_code,
    uint32_t proposed_delay_min,
    bool proposed_cancel,
    int32_t proposed_new_stock_or_neg1,
    bool proposed_reversed,
    uint64_t now_utc_ms,
    rail_store_warroom_sim_t *out)
{
    return rail_store_simulate_disruption_ex(store, inv_or_null, NULL, principal,
                                             route_train_date, toc_code,
                                             proposed_delay_min, proposed_cancel,
                                             proposed_new_stock_or_neg1, proposed_reversed,
                                             now_utc_ms, out);
}


#undef RAIL_RS__NOINLINE
#undef RAIL_RS__BLOB_MAGIC_INV
#undef RAIL_RS__BLOB_MAGIC_INV2

#endif /* RAIL_ROLLING_STOCK_IMPL_DONE */
#endif /* RAIL_ROLLING_STOCK_IMPLEMENTATION */
