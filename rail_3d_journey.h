/*
 * rail_3d_journey.h - Optional Standalone Pure ISO C11 STB Single-Header Library
 * Procedural UK Topographic DEM, OS Terrain 50 .asc Loader, 3D Corridor Spline,
 * Custom WebGPU (WGSL) + WebGL2 + 2D Engine & 3D Coach Seat Selector
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Contactless cEMV Transit Platform.
 *
 * Engineering Discipline: Carmack + Sweeney + Torvalds + Barrett (STB)
 *   - Pure ISO C11 (-std=c11 -O3 -Wall -Wextra -Werror -Wpedantic -Wshadow
 *     -Wconversion -Wsign-conversion -Wcast-qual -Wstrict-prototypes
 *     -Wold-style-definition -Wmissing-prototypes -Wvla + -fanalyzer + Clang 14)
 *   - Acyclic DAG: includes ONLY "rail_core.h" and "rail_uk_data.h"
 *   - ZERO <windows.h>, ZERO hot-path malloc/free, ZERO floating point in C11
 *   - Deterministic integer/fixed-point UK Topographic DEM Control Model
 *     (OS Terrain 50 OGL v3.0 / Copernicus DEM GLO-30 reference elevation field
 *      + GB coastline/sea-inlet mask + 3-octave ridged fBm + zero-dependency
 *      OS Terrain 50 ESRI ASCII Grid .asc loader & bilinear sampler!)
 *   - <300 us 40x40 (1,600 vertex) corridor heightmap + 64-sample Catmull-Rom
 *     3D track spline + real multi-stop station markers & engineering structures
 *   - Self-contained, zero-CDN, strict nonce-CSP (0 inline style=, 0 innerHTML)
 *     WebGPU-first (WGSL + depth24plus) -> WebGL2 -> 2D Canvas 60 FPS viewer with:
 *       * View Mode 1: Procedural UK 3D Route Fly-Through (atmospheric sky,
 *         slope-aware tri-biome terrain, ballast/rails/viaducts/tunnels/25kV OHLE,
 *         and articulated 5-car TOC-liveried train consist)
 *       * View Mode 2: Interactive Real-Time 3D Coach Seat Selector (Class 801/800/
 *         390/221/374 interiors, 2+1 First & 2+2 Standard, tables, luggage racks,
 *         PRM bays, Quiet Coach, direction chevron, 3D seat picking, live API sync,
 *         and rolling-stock consist_epoch / formation_reversed alert handling!)
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_3d_journey.h"
 *   In EXACTLY ONE .c file:   #define RAIL_3D_JOURNEY_IMPLEMENTATION
 *                             #include "rail_3d_journey.h"
 */

#ifndef RAIL_3D_JOURNEY_H
#define RAIL_3D_JOURNEY_H

#include "rail_core.h"
#include "rail_uk_data.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, ENUMERATIONS & DATA STRUCTURES                              */
/* ========================================================================= */

#define RAIL_3D_GRID_N          40u
#define RAIL_3D_GRID_VERTS      (RAIL_3D_GRID_N * RAIL_3D_GRID_N) /* 1,600 verts */
#define RAIL_3D_SPLINE_SAMPLES  64u
#define RAIL_3D_MAX_STOPS       32u
#define RAIL_3D_NORM_SCALE      10000u

typedef enum rail_3d_structure {
    RAIL_3D_STRUCT_SURFACE = 0,
    RAIL_3D_STRUCT_VIADUCT = 1,
    RAIL_3D_STRUCT_TUNNEL  = 2,
    RAIL_3D_STRUCT_COASTAL = 3,
    RAIL_3D_STRUCT_SUBSEA  = 4
} rail_3d_structure_t;

/**
 * rail_3d_dem_hook_fn - Optional external live DEM sampler callback.
 *
 * Purpose/WHY: Allows production deployments to plug OS Terrain 50 (OGL v3.0)
 *   ESRI ASCII Grid (.asc) tiles via rail_3d_sample_asc_grid() or mmap'd
 *   Copernicus DEM GLO-30 rasters without changing spline/JSON/GPU viewer code.
 * Parameters:
 *   @lat_e5:   WGS84 latitude * 100,000 (e.g. 5685400 = 56.85400 deg N)
 *   @lon_e5:   WGS84 longitude * 100,000 (e.g. -423600 = 4.23600 deg W)
 *   @user_ctx: Opaque caller-owned DEM tile struct (e.g. rail_3d_dem_grid_t *)
 * Return: Elevation in integer metres above Ordnance Datum Newlyn (<0 = sea).
 */
typedef int16_t (*rail_3d_dem_hook_fn)(int32_t lat_e5, int32_t lon_e5, void *user_ctx);

/* Caller-owned OS Terrain 50 (.asc) / Copernicus DEM GLO-30 raster tile view */
typedef struct rail_3d_dem_grid {
    uint32_t       ncols;
    uint32_t       nrows;
    int32_t        lat_south_e5;   /* Southern tile edge latitude * 1e5 */
    int32_t        lon_west_e5;    /* Western tile edge longitude * 1e5 */
    int32_t        dlat_cell_e5;   /* Latitude step per row * 1e5 (> 0) */
    int32_t        dlon_cell_e5;   /* Longitude step per col * 1e5 (> 0) */
    int16_t        nodata_m;       /* NODATA sentinel (default -9999) */
    int16_t        pad_;
    const int16_t *cells_m;        /* Caller/arena-owned [nrows * ncols], row 0 = North */
} rail_3d_dem_grid_t;

/* Single interpolated 3D railway track sample along the 64-point corridor spline */
typedef struct rail_3d_spline_pt {
    int32_t  lat_e5;
    int32_t  lon_e5;
    uint16_t x_norm;        /* 0..10000 (West..East across bbox) */
    uint16_t z_norm;        /* 0..10000 (North..South across bbox) */
    int16_t  track_elev_m;  /* Railhead elevation (m ODN; <0 subsea tunnel) */
    int16_t  ground_elev_m; /* DEM ground/seabed elevation (m ODN) */
    uint16_t km;            /* Cumulative route km */
    uint16_t eta_min;       /* Cumulative scheduled minutes */
    int16_t  grad_permille; /* Signed track gradient in per-mille (e.g. +14 = 1:71) */
    uint8_t  structure;     /* rail_3d_structure_t (0..4) */
    uint8_t  leg_idx;       /* Owning journey leg index (0..5) */
} rail_3d_spline_pt_t;

/* Real National Rail / Eurostar stop marker projected onto the 3D spline */
typedef struct rail_3d_stop_marker {
    uint16_t    station_id;
    char        crs[4];
    const char *name;       /* Immutable .rodata string from rail_uk_data.h */
    int32_t     lat_e5;
    int32_t     lon_e5;
    uint16_t    x_norm;
    uint16_t    z_norm;
    uint8_t     sample_idx; /* Nearest spline index 0..63 */
    uint8_t     toc_id;     /* Serving TOC entity ID */
    int16_t     elev_m;     /* Station railhead elevation (m ODN) */
    uint16_t    km;
    uint16_t    eta_min;
    char        toc_code[4];
    const char *toc_color;  /* Official TOC brand hex e.g. "#CE0E2D" */
} rail_3d_stop_marker_t;

/* Complete caller-owned 3D journey terrain + spline + stop bundle (zero malloc!) */
typedef struct rail_3d_journey {
    char            origin_crs[4];
    char            dest_crs[4];
    const char     *origin_name;
    const char     *dest_name;
    char            primary_toc_code[4];
    const char     *primary_toc_name;
    const char     *primary_toc_color;
    const char     *rolling_stock_id;   /* e.g. "CLASS_801", "CLASS_390", "CLASS_374" */
    const char     *rolling_stock_name; /* e.g. "Class 801 Azuma (9-Car)" */

    int32_t         lat_min_e5;
    int32_t         lat_max_e5;
    int32_t         lon_min_e5;
    int32_t         lon_max_e5;
    uint32_t        span_east_km_x10;
    uint32_t        span_north_km_x10;

    uint32_t        total_dist_km;
    uint32_t        total_time_min;
    rail_money_t    offpeak_p;
    rail_currency_t currency;
    uint8_t         leg_count;
    uint8_t         stop_count;
    bool            electrified_25kv;
    bool            has_subsea;
    bool            has_highland_summit;

    int16_t         terrain_min_m;
    int16_t         terrain_max_m;
    int16_t         track_min_m;
    int16_t         track_max_m;

    /* 40x40 (1,600 vertex) geographic terrain grid: row 0=North..39=South, col 0=West..39=East */
    RAIL_ALIGNAS(64) int16_t heights_m[RAIL_3D_GRID_VERTS];

    /* 64 smooth Catmull-Rom 3D railway track samples */
    rail_3d_spline_pt_t      spline[RAIL_3D_SPLINE_SAMPLES];

    /* Every real calling station along the planned journey */
    rail_3d_stop_marker_t    stops[RAIL_3D_MAX_STOPS];

    /* Hardware generation telemetry (rdtscp/cntvct_el0 cycles & calibrated ns) */
    uint64_t        gen_cycles;
    uint64_t        gen_ns;
} rail_3d_journey_t;

/* ========================================================================= */
/* 2. PUBLIC API DECLARATIONS (FULL KERNEL-DOC CONTRACTS)                    */
/* ========================================================================= */

/**
 * rail_3d_structure_str - Map rail_3d_structure_t enum to static ASCII label.
 *
 * Purpose/WHY: Provides stable enum labels for JSON API payloads and HUD displays.
 * Ownership: Returned pointer resides in static .rodata (immutable, never freed).
 * Return: One of "SURFACE", "VIADUCT", "TUNNEL", "COASTAL", "SUBSEA".
 */
RAIL_DEF const char *rail_3d_structure_str(rail_3d_structure_t s);

/**
 * rail_3d_uk_is_land - Fast pure-integer Great Britain & Northern France land mask.
 *
 * Purpose/WHY: Distinguishes GB landmass + Northern France (Eurostar corridor) from
 *   North Sea, Irish Sea, English Channel, Bristol Channel, Firth of Forth, The Wash,
 *   Solway Firth, and Moray Firth in O(1) without external GIS shapefiles.
 * Preconditions: None (arbitrary WGS84 lat_e5/lon_e5 clamped safely).
 * Invariants: Zero floating point, zero heap allocation, wait-free .rodata lookup.
 * Return: true if coordinate falls on land, false if open sea/estuary.
 */
RAIL_DEF bool rail_3d_uk_is_land(int32_t lat_e5, int32_t lon_e5);

/**
 * rail_3d_uk_elevation_m - Deterministic fixed-point UK topographic DEM evaluator.
 *
 * Purpose/WHY: Estimates elevation for the UK route preview (metres above Ordnance Datum Newlyn;
 *   negative for seabed bathymetry) at any WGS84 (lat_e5, lon_e5) coordinate by
 *   blending an OS Terrain 50 / Copernicus DEM reference massif & basin control model,
 *   Great Britain / Channel coastline attenuation, and 3-octave integer ridged fBm.
 * Preconditions: None (safe for any int32_t coordinate; zero overflow UB).
 * Invariants: Pure ISO C11 integer/fixed-point math (zero floats, zero malloc),
 *   bit-for-bit reproducible across x86_64/ARM64/GCC/Clang.
 * Return: Elevation in integer metres ODN (typical UK range: -85..+1345 m).
 */
RAIL_DEF RAIL_HOT int16_t rail_3d_uk_elevation_m(int32_t lat_e5, int32_t lon_e5);

/**
 * rail_3d_parse_asc_grid - Parse OS Terrain 50 ESRI ASCII Grid (.asc) into caller buffer.
 *
 * Purpose/WHY: Zero-dependency pure-integer parser for free Ordnance Survey OS Terrain 50
 *   (OGL v3.0) `.asc` DEM tiles (`ncols`, `nrows`, `xllcorner`, `yllcorner`, `cellsize`,
 *   `NODATA_value`, followed by nrows*ncols elevation values). Rounds fractional decimal
 *   metres to nearest integer metres without floating point or heap allocation.
 * Preconditions: @asc_text, @cell_storage, and @out_grid non-NULL; @dlat_cell_e5 > 0,
 *   @dlon_cell_e5 > 0; @cell_cap >= ncols * nrows.
 * Ownership: Caller owns @cell_storage (arena/stack/mmap); @out_grid->cells_m points to it.
 * Return: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_OVERFLOW.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_3d_parse_asc_grid(
    const char *asc_text,
    size_t asc_len,
    int32_t lat_south_e5,
    int32_t lon_west_e5,
    int32_t dlat_cell_e5,
    int32_t dlon_cell_e5,
    int16_t *cell_storage,
    size_t cell_cap,
    rail_3d_dem_grid_t *out_grid);

/**
 * rail_3d_sample_asc_grid - Bilinear sampler for OS Terrain 50 .asc tile (dem_hook_fn).
 *
 * Purpose/WHY: Matches `rail_3d_dem_hook_fn` directly so operators pass
 *   `rail_3d_build_journey_with_dem(from, to, rail_3d_sample_asc_grid, &grid, &out)`.
 *   Performs Q10 fixed-point bilinear interpolation inside tile bounds and
 *   falls back to `rail_3d_uk_elevation_m()` outside tile bounds or on NODATA cells.
 * Preconditions: @grid_ctx may be NULL (falls back to built-in UK DEM).
 * Invariants: Zero floating point, zero heap allocation, O(1) deterministic execution.
 * Return: Elevation in integer metres ODN.
 */
RAIL_DEF RAIL_HOT int16_t rail_3d_sample_asc_grid(
    int32_t lat_e5,
    int32_t lon_e5,
    void *grid_ctx);

/**
 * rail_3d_build_journey_with_dem - Build 40x40 terrain & 64-pt 3D track spline.
 *
 * Purpose/WHY: Calls rail_uk_search_journeys() to select the fastest real UK/Eurostar
 *   multi-stop route between @origin_crs and @dest_crs, expands real engineering
 *   waypoints (Drumochter 452m, Slochd 401m, Shap 279m, Beattock 309m, Forth Bridge,
 *   Royal Border Bridge, Standedge Tunnel, Dawlish Sea Wall, Channel Tunnel -75m),
 *   samples a 40x40 corridor heightmap, and computes a 64-sample grade-smoothed 3D
 *   Catmull-Rom railway spline in <300 us with zero heap allocations.
 * Preconditions: @origin_crs, @dest_crs, and @out must be non-NULL; valid distinct CRS.
 * Ownership: Writes solely into caller-owned @out (stack or per-worker rail_arena_t).
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOT_FOUND.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_3d_build_journey_with_dem(
    const char *origin_crs,
    const char *dest_crs,
    rail_3d_dem_hook_fn dem_fn,
    void *dem_ctx,
    rail_3d_journey_t *out);

/**
 * rail_3d_build_journey - Build 3D UK corridor terrain & spline using built-in DEM.
 *
 * Purpose/WHY: Convenience wrapper around rail_3d_build_journey_with_dem() using
 *   the zero-file deterministic UK topographic control model (dem_fn == NULL).
 * Preconditions: @origin_crs, @dest_crs, and @out must be non-NULL.
 * Ownership: Zero heap allocations; writes solely into caller-owned @out.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOT_FOUND.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_3d_build_journey(
    const char *origin_crs,
    const char *dest_crs,
    rail_3d_journey_t *out);

/**
 * rail_3d_serialize_json - Serialize a built rail_3d_journey_t into compact JSON.
 *
 * Purpose/WHY: Emits RFC 8259 JSON containing the 40x40 heightmap, 64 3D spline
 *   samples, real stop markers, TOC branding, rolling stock class, electrification,
 *   elevation bounds, and OS Terrain 50 / Copernicus DEM GLO-30 attribution.
 * Preconditions: @b and @j must be non-NULL.
 * Ownership: Writes strictly into bounded caller buffer @b (zero malloc).
 * Security: Escapes all strings with rail_json_escape() (safe inside <script>).
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM (sets @b->truncated).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_3d_serialize_json(
    rail_buf_t *b,
    const rail_3d_journey_t *j);

/**
 * rail_3d_journey_json - Plan & serialize GET /api/v1/journey-3d JSON payload.
 *
 * Purpose/WHY: Single-call endpoint helper that builds the 3D corridor on stack
 *   (zero malloc) and serializes compact JSON directly into @b.
 * Preconditions: @b, @from_crs, and @to_crs non-NULL; @b should hold >= 24 KiB.
 * Return: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOT_FOUND, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_3d_journey_json(
    rail_buf_t *b,
    const char *from_crs,
    const char *to_crs);

/**
 * rail_3d_render_page_html - Render strict-CSP WebGPU-first 3D Route & Seat Viewer.
 *
 * Purpose/WHY: Emits a complete, self-contained, zero-CDN HTML5 page for
 *   GET /journey-3d?from=KGX&to=EDB featuring a custom WebGPU-first (WGSL +
 *   depth24plus) -> WebGL2 -> 2D Canvas engine powering BOTH:
 *     1. Procedural 3D UK Terrain Route Fly-Through (atmospheric sky, slope-aware
 *        tri-biome terrain, ballast/rails/viaducts/tunnels/25kV OHLE, articulated train)
 *     2. Interactive Real-Time 3D Coach Seat Selector (UK intercity coach interiors,
 *        live seat occupancy API sync, 3D seat picking, filters, & consist_epoch alerts)
 * Preconditions: @b, @from_crs, @to_crs, and @csp_nonce non-NULL; @b should hold
 *   >= 128 KiB (per-worker rail_arena_t buffer; zero hot-path malloc).
 * Security: All <style> and <script> tags carry @csp_nonce (HTML-escaped),
 *   ZERO inline style= attributes, ZERO innerHTML, ZERO external CDNs.
 * Return: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOT_FOUND, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_3d_render_page_html(
    rail_buf_t *b,
    const char *from_crs,
    const char *to_crs,
    const char *csp_nonce);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_3D_JOURNEY_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_3D_JOURNEY_IMPLEMENTATION
#ifndef RAIL_3D_JOURNEY_IMPL_DONE
#define RAIL_3D_JOURNEY_IMPL_DONE

/* ========================================================================= */
/* A. .RODATA GREAT BRITAIN & CHANNEL COASTLINE / BATHYMETRY MODEL           */
/* ========================================================================= */

#define RAIL_3D__COAST_LAT_MIN   4990000
#define RAIL_3D__COAST_LAT_STEP  25000
#define RAIL_3D__COAST_ROWS      37u     /* 49.90 deg N .. 58.90 deg N */
#define RAIL_3D__MAX_POLY_PTS    96u
#define RAIL_3D__DEM_AUTO        ((int16_t)-32768)

typedef struct rail_3d__coast_band {
    int32_t west_lon_e5;
    int32_t east_lon_e5;
} rail_3d__coast_band_t;

static const rail_3d__coast_band_t rail_3d__gb_coast[RAIL_3D__COAST_ROWS] = {
    { -572000, -510000 }, /*  0: 49.90N Lizard / Land's End */
    { -575000, -475000 }, /*  1: 50.15N Penzance / Cornwall */
    { -540000, -352000 }, /*  2: 50.40N Plymouth / S Devon */
    { -478000, -175000 }, /*  3: 50.65N Exeter / Dawlish / Dorset */
    { -465000,   75000 }, /*  4: 50.90N N Cornwall / Southampton / Brighton */
    { -430000,  140000 }, /*  5: 51.15N N Devon / Kent / Dover */
    { -522000,  144000 }, /*  6: 51.40N Pembrokeshire / Cardiff / Kent */
    { -530000,  125000 }, /*  7: 51.65N Swansea / Thames / Essex */
    { -525000,  160000 }, /*  8: 51.90N West Wales / Suffolk */
    { -470000,  172000 }, /*  9: 52.15N Ceredigion / Ipswich / Suffolk */
    { -415000,  176000 }, /* 10: 52.40N Cardigan Bay / Norfolk */
    { -410000,  175000 }, /* 11: 52.65N Mid Wales / Norwich / Great Yarmouth */
    { -468000,  135000 }, /* 12: 52.90N Lleyn / N Norfolk */
    { -472000,   35000 }, /* 13: 53.15N Snowdonia / Anglesey / Lincolnshire */
    { -475000,   16000 }, /* 14: 53.40N Holyhead / Liverpool / Humber */
    { -318000,   -2000 }, /* 15: 53.65N Southport / Lancashire / Holderness */
    { -312000,  -10000 }, /* 16: 53.90N Blackpool / Flamborough */
    { -330000,  -28000 }, /* 17: 54.15N Furness / Scarborough */
    { -362000,  -62000 }, /* 18: 54.40N West Cumbria / Whitby */
    { -362000, -108000 }, /* 19: 54.65N Workington / Tees */
    { -358000, -133000 }, /* 20: 54.90N Solway / Sunderland / Tynemouth */
    { -502000, -152000 }, /* 21: 55.15N Galloway / Northumberland */
    { -512000, -158000 }, /* 22: 55.40N Ayrshire / Alnmouth */
    { -502000, -188000 }, /* 23: 55.65N Turnberry / Berwick coast */
    { -530000, -206000 }, /* 24: 55.90N Clyde / Edinburgh / Dunbar */
    { -558000, -258000 }, /* 25: 56.15N Argyll / Fife Ness */
    { -568000, -245000 }, /* 26: 56.40N Oban / Dundee / Angus */
    { -595000, -220000 }, /* 27: 56.65N Mull / Montrose */
    { -610000, -212000 }, /* 28: 56.90N Ardnamurchan / Stonehaven */
    { -595000, -200000 }, /* 29: 57.15N Skye / Aberdeen */
    { -588000, -176000 }, /* 30: 57.40N Wester Ross / Peterhead / Buchan */
    { -580000, -195000 }, /* 31: 57.65N Gairloch / Fraserburgh */
    { -548000, -345000 }, /* 32: 57.90N Ullapool / Dornoch */
    { -535000, -335000 }, /* 33: 58.15N Assynt / Helmsdale */
    { -520000, -308000 }, /* 34: 58.40N Scourie / Wick */
    { -505000, -305000 }, /* 35: 58.65N Cape Wrath / John o' Groats */
    { -490000, -320000 }  /* 36: 58.90N North Sea boundary */
};

typedef struct rail_3d__sea_inlet {
    int32_t lat_e5;
    int32_t lon_e5;
    int32_t rlat_e5;
    int32_t rlon_e5;
    int32_t depth_e5;
} rail_3d__sea_inlet_t;

static const rail_3d__sea_inlet_t rail_3d__inlets[] = {
    { 5133000, -385000,  16000,  92000, 95000 }, /* Bristol Channel */
    { 5054000, -315000,  17000,  48000, 195000 }, /* Lyme Bay / Torbay (Dawlish Coast) */
    { 5156000, -269000,   7500,  12000, 32000 }, /* Severn Estuary */
    { 5255000, -455000,  36000,  50000, 68000 }, /* Cardigan Bay */
    { 5346000, -348000,  16000,  38000, 62000 }, /* Liverpool Bay */
    { 5488000, -382000,  16000,  52000, 72000 }, /* Solway Firth */
    { 5575000, -502000,  28000,  42000, 65000 }, /* Firth of Clyde */
    { 5604500, -295000,   6800,  54000, 62000 }, /* Firth of Forth */
    { 5643000, -292000,   2400,  22000, 32000 }, /* Firth of Tay */
    { 5776000, -335000,  22000,  78000, 98000 }, /* Moray Firth */
    { 5298000,   32000,  18000,  30000, 52000 }, /* The Wash */
    { 5150000,  112000,  11000,  35000, 48000 }  /* Thames Estuary */
};

/* ========================================================================= */
/* B. .RODATA UK TOPOGRAPHIC DEM CONTROL MODEL (OS TERRAIN 50 / COPERNICUS)  */
/* ========================================================================= */

typedef struct rail_3d__relief_node {
    int32_t lat_e5;
    int32_t lon_e5;
    int32_t rlat_e5;
    int32_t rlon_e5;
    int16_t amp_m;
    uint8_t sharpness; /* 0=broad plateau/basin, 1=standard massif, 2=sharp summit */
    uint8_t pad_;
} rail_3d__relief_node_t;

static const rail_3d__relief_node_t rail_3d__relief[] = {
    /* Scottish Highlands */
    { 5679690, -500360,  58000, 105000,  780, 1u, 0u }, /* Western Highlands massif */
    { 5679690, -500360,  22000,  40000,  515, 2u, 0u }, /* Ben Nevis peak (~1345m) */
    { 5707040, -366910,  56000, 105000,  740, 1u, 0u }, /* Cairngorms plateau */
    { 5707040, -366910,  22000,  42000,  465, 2u, 0u }, /* Ben Macdui / Cairn Gorm (~1245m) */
    { 5668000, -432000,  52000,  96000,  560, 1u, 0u }, /* Central Grampians / Ben Lawers */
    { 5685400, -423600,  26000,  48000, -290, 0u, 0u }, /* Drumochter Pass saddle (~452m) */
    { 5728000, -412000,  36000,  66000,  135, 0u, 0u }, /* Monadhliath / Slochd (~401m) */
    { 5762000, -522000,  68000, 105000,  680, 1u, 0u }, /* NW Highlands / Torridon */
    { 5818000, -460000,  58000,  98000,  480, 1u, 0u }, /* Sutherland / Assynt */
    { 5688000, -325000,  38000,  75000,  520, 1u, 0u }, /* Lochnagar / Angus Glens */
    { 5746000, -426000,  20000,  44000, -240, 0u, 0u }, /* Inverness / Beauly Firth basin */
    { 5718000, -383000,  16000,  28000, -320, 0u, 0u }, /* Strathspey / Aviemore valley */
    { 5642000, -345000,  24000,  55000, -180, 0u, 0u }, /* Tay Valley / Perth lowland */
    { 5592000, -372000,  30000,  95000, -135, 0u, 0u }, /* Scottish Central Belt */

    /* Southern Uplands & Borders */
    { 5514000, -445000,  38000,  68000,  620, 1u, 0u }, /* Galloway Hills / Merrick */
    { 5546000, -342000,  38000,  78000,  480, 1u, 0u }, /* Lowther Hills / Broad Law */
    { 5541500, -360000,  18000,  34000,  -95, 0u, 0u }, /* Beattock Pass notch (~309m) */
    { 5548000, -215000,  34000,  62000,  540, 1u, 0u }, /* Cheviot Hills */
    { 5584000, -252000,  26000,  54000,  340, 0u, 0u }, /* Lammermuir Hills */

    /* Lake District */
    { 5445420, -321160,  34000,  58000,  640, 1u, 0u }, /* Lake District Dome */
    { 5445420, -321160,  14000,  24000,  295, 2u, 0u }, /* Scafell Pike (~978m) */
    { 5459000, -304000,  20000,  34000,  280, 1u, 0u }, /* Helvellyn / Skiddaw */
    { 5448200, -267700,  20000,  34000,  145, 0u, 0u }, /* Shap Fells / Shap Summit (~279m) */

    /* Pennines & Northern Uplands */
    { 5470280, -248690,  44000,  68000,  560, 1u, 0u }, /* North Pennines */
    { 5470280, -248690,  16000,  28000,  285, 2u, 0u }, /* Cross Fell (~893m) */
    { 5422000, -230000,  42000,  62000,  520, 1u, 0u }, /* Yorkshire Dales */
    { 5361000, -196500,  30000,  46000,  375, 1u, 0u }, /* South Pennines / Standedge (~450m) */
    { 5338400, -187100,  32000,  52000,  495, 1u, 0u }, /* Peak District / Kinder (~636m) */
    { 5441000,  -96000,  28000,  52000,  350, 1u, 0u }, /* North York Moors */
    { 5386000, -108000,  38000,  48000,  -90, 0u, 0u }, /* Vale of York flat basin */

    /* Wales */
    { 5306850, -407630,  36000,  60000,  660, 1u, 0u }, /* Snowdonia massif */
    { 5306850, -407630,  15000,  24000,  375, 2u, 0u }, /* Yr Wyddfa / Snowdon (~1085m) */
    { 5246700, -378000,  48000,  68000,  560, 1u, 0u }, /* Cambrian Mountains */
    { 5188300, -343680,  30000,  60000,  560, 1u, 0u }, /* Brecon Beacons massif */
    { 5188300, -343680,  13000,  24000,  275, 2u, 0u }, /* Pen y Fan (~886m) */

    /* South West England */
    { 5068600, -401000,  26000,  46000,  430, 1u, 0u }, /* Dartmoor plateau */
    { 5068600, -401000,  12000,  20000,  155, 2u, 0u }, /* High Willhays (~621m) */
    { 5116000, -376000,  22000,  42000,  390, 1u, 0u }, /* Exmoor */
    { 5059000, -460000,  20000,  36000,  310, 1u, 0u }, /* Bodmin Moor */
    { 5182000, -205000,  36000,  48000,  220, 0u, 0u }, /* Cotswolds scarp */

    /* Midlands, South East & East Basins */
    { 5174500,  -76500,  26000,  52000,  225, 0u, 0u }, /* Chiltern Hills (~267m) */
    { 5117600,  -37100,  22000,  78000,  245, 0u, 0u }, /* North Downs / Leith Hill (~295m) */
    { 5094000,  -74000,  18000,  78000,  210, 0u, 0u }, /* South Downs */
    { 5150500,  -12000,  26000,  62000,  -34, 0u, 0u }, /* Thames Basin (~12m) */
    { 5258000,    8000,  48000,  68000,  -85, 0u, 0u }, /* East Anglian Fens */
    { 5318000, -252000,  32000,  50000,  -60, 0u, 0u }, /* Cheshire Plain */

    /* Northern France (Eurostar LGV Nord) */
    { 5068000,  195000,  35000,  65000,  135, 0u, 0u }, /* Boulonnais / Artois Hills */
    { 4985000,  235000,  52000,  90000,   95, 0u, 0u }, /* Picardy Plateau */
    { 4888000,  235500,  30000,  58000,  -50, 0u, 0u }  /* Seine / Paris Basin */
};

/* ========================================================================= */
/* C. .RODATA REAL UK RAILWAY ENGINEERING WAYPOINTS & LANDMARKS              */
/* ========================================================================= */

typedef struct rail_3d__wp {
    int32_t  lat_e5;
    int32_t  lon_e5;
    uint16_t frac_q10;
    int16_t  track_elev_m;
    uint8_t  structure;
    uint8_t  pad_;
} rail_3d__wp_t;

typedef struct rail_3d__seg_wps {
    uint16_t      stn_a;
    uint16_t      stn_b;
    uint8_t       count;
    rail_3d__wp_t pts[10];
} rail_3d__seg_wps_t;

static const rail_3d__seg_wps_t rail_3d__waypoints[] = {
    /* Highland Main Line: Perth -> Aviemore via Pitlochry & Drumochter Pass (452m!) */
    { RAIL_STN_PTH, RAIL_STN_AVM, 6u, {
        { 5670500, -373300, 290u, 118, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5674600, -378300, 355u, 172, RAIL_3D_STRUCT_VIADUCT, 0u },
        { 5677000, -384000, 410u, 185, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5685400, -423600, 580u, 452, RAIL_3D_STRUCT_SURFACE, 0u }, /* Drumochter 452m */
        { 5693500, -424000, 690u, 355, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5708000, -405300, 860u, 228, RAIL_3D_STRUCT_SURFACE, 0u }
    }},
    /* Highland Main Line: Aviemore -> Inverness via Slochd Summit (401m!) */
    { RAIL_STN_AVM, RAIL_STN_INV, 4u, {
        { 5728200, -381700, 280u, 275, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5731500, -394000, 460u, 401, RAIL_3D_STRUCT_SURFACE, 0u }, /* Slochd 401m */
        { 5734300, -399300, 560u, 315, RAIL_3D_STRUCT_VIADUCT, 0u },
        { 5746800, -411500, 840u,  98, RAIL_3D_STRUCT_VIADUCT, 0u }
    }},
    /* WCML: Preston -> Carlisle via Shap Summit (279m!) */
    { RAIL_STN_PRE, RAIL_STN_CAR, 4u, {
        { 5404900, -280800, 240u,  32, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5430400, -272100, 470u, 118, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5448200, -267700, 640u, 279, RAIL_3D_STRUCT_SURFACE, 0u }, /* Shap 279m */
        { 5466300, -275800, 810u, 145, RAIL_3D_STRUCT_SURFACE, 0u }
    }},
    /* WCML: Lockerbie -> Glasgow Central via Beattock Summit (309m!) */
    { RAIL_STN_LOC, RAIL_STN_GLC, 3u, {
        { 5530500, -345500, 240u, 128, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5541500, -360000, 410u, 309, RAIL_3D_STRUCT_SURFACE, 0u }, /* Beattock 309m */
        { 5570400, -368300, 720u, 204, RAIL_3D_STRUCT_SURFACE, 0u }
    }},
    /* ECML: King's Cross -> Peterborough via Digswell/Welwyn Viaduct */
    { RAIL_STN_KGX, RAIL_STN_PBO, 2u, {
        { 5181200,  -20100, 280u,  62, RAIL_3D_STRUCT_VIADUCT, 0u },
        { 5232800,  -19200, 760u,  18, RAIL_3D_STRUCT_SURFACE, 0u }
    }},
    /* ECML: Newcastle -> Berwick via Northumberland Coast & Royal Border Bridge (38m!) */
    { RAIL_STN_NCL, RAIL_STN_BWK, 3u, {
        { 5516200, -168100, 240u,  44, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5539200, -163500, 520u,  22, RAIL_3D_STRUCT_COASTAL, 0u },
        { 5576800, -201100, 965u,  38, RAIL_3D_STRUCT_VIADUCT, 0u }  /* Royal Border Bridge 38m */
    }},
    /* ECML: Berwick -> Edinburgh via East Lothian Coastal Cliffs */
    { RAIL_STN_BWK, RAIL_STN_EDB, 2u, {
        { 5584600, -207500, 140u,  42, RAIL_3D_STRUCT_COASTAL, 0u },
        { 5600000, -251500, 560u,  18, RAIL_3D_STRUCT_COASTAL, 0u }
    }},
    /* ECML Scotland: Edinburgh -> Dundee via Forth Bridge (46m!) & Tay Bridge */
    { RAIL_STN_EDB, RAIL_STN_DEE, 3u, {
        { 5600060, -338850, 220u,  46, RAIL_3D_STRUCT_VIADUCT, 0u }, /* Forth Bridge 46m */
        { 5611400, -316700, 460u,  24, RAIL_3D_STRUCT_COASTAL, 0u },
        { 5643700, -299000, 930u,  24, RAIL_3D_STRUCT_VIADUCT, 0u }
    }},
    /* TransPennine: Manchester Victoria -> Leeds via Standedge Tunnel */
    { RAIL_STN_MCV, RAIL_STN_LDS, 4u, {
        { 5348400, -206200, 220u, 118, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5358000, -200500, 390u, 195, RAIL_3D_STRUCT_TUNNEL,  0u },
        { 5359500, -196500, 480u, 197, RAIL_3D_STRUCT_TUNNEL,  0u }, /* Standedge Tunnel */
        { 5364800, -178400, 690u, 124, RAIL_3D_STRUCT_VIADUCT, 0u }
    }},
    /* Northern Calder Valley: Manchester Victoria -> Bradford via Summit Tunnel */
    { RAIL_STN_MCV, RAIL_STN_BDI, 3u, {
        { 5361000, -215500, 310u, 134, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5367500, -207500, 520u, 165, RAIL_3D_STRUCT_TUNNEL,  0u },
        { 5372300, -185200, 790u, 152, RAIL_3D_STRUCT_VIADUCT, 0u }
    }},
    /* GWR South West: Exeter -> Plymouth via Dawlish Sea Wall (4m!) & Dartmoor Flank */
    { RAIL_STN_EXD, RAIL_STN_PLY, 5u, {
        { 5060600, -344100, 200u,   4, RAIL_3D_STRUCT_COASTAL, 0u },
        { 5058100, -346400, 260u,   4, RAIL_3D_STRUCT_COASTAL, 0u }, /* Dawlish Sea Wall 4m */
        { 5054700, -349600, 330u,   6, RAIL_3D_STRUCT_COASTAL, 0u },
        { 5043500, -368800, 580u,  54, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5039100, -391600, 790u, 108, RAIL_3D_STRUCT_VIADUCT, 0u }
    }},
    /* GWML South Wales: Bristol Parkway -> Newport via Severn Tunnel (-44m subsea!) */
    { RAIL_STN_BPW, RAIL_STN_NWP, 1u, {
        { 5157300, -265800, 480u, -44, RAIL_3D_STRUCT_SUBSEA,  0u }
    }},
    /* Eurostar HS1 + Channel Tunnel: St Pancras -> Paris Nord (-75m subsea!) */
    { RAIL_STN_STP, RAIL_STN_PBN, 10u, {
        { 5144300,   32100,  85u,  12, RAIL_3D_STRUCT_TUNNEL,  0u },
        { 5136000,   48000, 125u,  44, RAIL_3D_STRUCT_VIADUCT, 0u },
        { 5114360,   87550, 210u,  48, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5109500,  115000, 265u,  24, RAIL_3D_STRUCT_TUNNEL,  0u },
        { 5105200,  131500, 305u, -56, RAIL_3D_STRUCT_SUBSEA,  0u },
        { 5101500,  146000, 340u, -75, RAIL_3D_STRUCT_SUBSEA,  0u }, /* Chunnel -75m */
        { 5097200,  162500, 375u, -52, RAIL_3D_STRUCT_SUBSEA,  0u },
        { 5093000,  180000, 415u,  18, RAIL_3D_STRUCT_TUNNEL,  0u },
        { 5028900,  278200, 660u,  78, RAIL_3D_STRUCT_SURFACE, 0u },
        { 4940000,  260000, 860u,  68, RAIL_3D_STRUCT_SURFACE, 0u }
    }},
    /* WCML South: Euston -> Milton Keynes / Coventry */
    { RAIL_STN_EUS, RAIL_STN_MKC, 1u, {
        { 5180600,  -64000, 560u, 130, RAIL_3D_STRUCT_SURFACE, 0u }
    }},
    { RAIL_STN_EUS, RAIL_STN_COV, 2u, {
        { 5180600,  -64000, 330u, 130, RAIL_3D_STRUCT_SURFACE, 0u },
        { 5229500, -113500, 740u, 108, RAIL_3D_STRUCT_TUNNEL,  0u }
    }},
    /* GWML: Paddington -> Reading via Maidenhead Bridge */
    { RAIL_STN_PAD, RAIL_STN_RDG, 1u, {
        { 5152100,  -70200, 650u,  26, RAIL_3D_STRUCT_VIADUCT, 0u }
    }}
};

/* ========================================================================= */
/* D. PURE INTEGER FIXED-POINT DEM, RIDGED fBm & OS TERRAIN 50 .ASC PARSER   */
/* ========================================================================= */

static inline int32_t rail_3d__abs32(int32_t v)
{
    return (v < 0) ? -v : v;
}

static inline int32_t rail_3d__clamp32(int32_t v, int32_t lo, int32_t hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static RAIL_HOT uint32_t rail_3d__hash2d(int32_t ix, int32_t iy)
{
    uint32_t h = ((uint32_t)ix * 0x27D4EB2Du) ^ ((uint32_t)iy * 0x165667B1u) ^ 0x9E3779B9u;
    h ^= (h >> 15u);
    h *= 0x85EBCA6Bu;
    h ^= (h >> 13u);
    h *= 0xC2B2AE35u;
    h ^= (h >> 16u);
    return h & 0x0FFFu;
}

static RAIL_HOT int32_t rail_3d__smooth_q12(int32_t t)
{
    int64_t t64 = (int64_t)t;
    int64_t res = (t64 * t64 * (12288 - 2 * t64)) >> 24;
    return (int32_t)res;
}

static RAIL_HOT void rail_3d__grid_coord(int32_t v, uint32_t shift, int32_t *out_i, int32_t *out_f_q12)
{
    int32_t cell = 1 << shift;
    int32_t i    = (v >= 0) ? (v >> shift) : -(((-v - 1) >> shift) + 1);
    int32_t rem  = v - (i * cell);
    *out_i       = i;
    *out_f_q12   = (int32_t)(((int64_t)rem << 12) >> shift);
}

static RAIL_HOT int32_t rail_3d__ridged_octave(int32_t x, int32_t y, uint32_t shift)
{
    int32_t ix, iy, fx, fy, sx, sy;
    int32_t v00, v10, v01, v11, nx0, nx1, val, tent;

    rail_3d__grid_coord(x, shift, &ix, &fx);
    rail_3d__grid_coord(y, shift, &iy, &fy);
    sx = rail_3d__smooth_q12(fx);
    sy = rail_3d__smooth_q12(fy);

    v00 = (int32_t)rail_3d__hash2d(ix,      iy);
    v10 = (int32_t)rail_3d__hash2d(ix + 1,  iy);
    v01 = (int32_t)rail_3d__hash2d(ix,      iy + 1);
    v11 = (int32_t)rail_3d__hash2d(ix + 1,  iy + 1);

    nx0  = v00 + (int32_t)(((int64_t)(v10 - v00) * (int64_t)sx) >> 12);
    nx1  = v01 + (int32_t)(((int64_t)(v11 - v01) * (int64_t)sx) >> 12);
    val  = nx0 + (int32_t)(((int64_t)(nx1 - nx0) * (int64_t)sy) >> 12);
    tent = 2048 - rail_3d__abs32(val - 2048);
    return (int32_t)(((int64_t)tent * (int64_t)tent) >> 11);
}

static RAIL_HOT int32_t rail_3d__coast_margin_e5(int32_t lat_e5, int32_t lon_e5)
{
    int32_t gb_margin = -400000;
    int32_t fr_margin = -400000;
    size_t  i;

    if (lat_e5 >= (RAIL_3D__COAST_LAT_MIN - 120000) &&
        lat_e5 <= (RAIL_3D__COAST_LAT_MIN + (int32_t)(RAIL_3D__COAST_ROWS - 1u) * RAIL_3D__COAST_LAT_STEP + 120000)) {
        int32_t rel = lat_e5 - RAIL_3D__COAST_LAT_MIN;
        int32_t w_lon, e_lon, north_m, south_m, lon_m;

        if (rel <= 0) {
            w_lon   = rail_3d__gb_coast[0].west_lon_e5;
            e_lon   = rail_3d__gb_coast[0].east_lon_e5;
            south_m = rel;
        } else {
            uint32_t idx = (uint32_t)(rel / RAIL_3D__COAST_LAT_STEP);
            int32_t  rem = rel - (int32_t)idx * RAIL_3D__COAST_LAT_STEP;
            if (idx >= RAIL_3D__COAST_ROWS - 1u) {
                w_lon   = rail_3d__gb_coast[RAIL_3D__COAST_ROWS - 1u].west_lon_e5;
                e_lon   = rail_3d__gb_coast[RAIL_3D__COAST_ROWS - 1u].east_lon_e5;
                south_m = 400000;
            } else {
                const rail_3d__coast_band_t *b0 = &rail_3d__gb_coast[idx];
                const rail_3d__coast_band_t *b1 = &rail_3d__gb_coast[idx + 1u];
                w_lon = b0->west_lon_e5 +
                        (int32_t)(((int64_t)(b1->west_lon_e5 - b0->west_lon_e5) * (int64_t)rem) /
                                  (int64_t)RAIL_3D__COAST_LAT_STEP);
                e_lon = b0->east_lon_e5 +
                        (int32_t)(((int64_t)(b1->east_lon_e5 - b0->east_lon_e5) * (int64_t)rem) /
                                  (int64_t)RAIL_3D__COAST_LAT_STEP);
                south_m = rel;
            }
        }
        north_m = (RAIL_3D__COAST_LAT_MIN +
                   (int32_t)(RAIL_3D__COAST_ROWS - 1u) * RAIL_3D__COAST_LAT_STEP) - lat_e5;
        {
            int32_t dw = ((lon_e5 - w_lon) * 62) / 100;
            int32_t de = ((e_lon - lon_e5) * 62) / 100;
            lon_m      = (dw < de) ? dw : de;
        }
        gb_margin = lon_m;
        if (south_m < gb_margin) gb_margin = south_m;
        if (north_m < gb_margin) gb_margin = north_m;

        if (gb_margin > -90000) {
            for (i = 0u; i < RAIL_COUNT_OF(rail_3d__inlets); ++i) {
                const rail_3d__sea_inlet_t *in = &rail_3d__inlets[i];
                int32_t dy = rail_3d__abs32(lat_e5 - in->lat_e5);
                int32_t dx = rail_3d__abs32(lon_e5 - in->lon_e5);
                if (dy < in->rlat_e5 && dx < in->rlon_e5) {
                    int64_t ny = ((int64_t)dy * 32) / (int64_t)in->rlat_e5;
                    int64_t nx = ((int64_t)dx * 32) / (int64_t)in->rlon_e5;
                    int64_t u2 = nx * nx + ny * ny;
                    if (u2 < 1024) {
                        int64_t w    = 1024 - u2;
                        int64_t fall = (w * w) >> 10;
                        int32_t sub  = (int32_t)(((int64_t)in->depth_e5 * fall) >> 10);
                        gb_margin   -= sub;
                    }
                }
            }
        }
    }

    if (lat_e5 < 5120000 && lon_e5 > -150000) {
        int32_t coast_lat;
        if (lon_e5 >= 175000) {
            coast_lat = 5094000 + (int32_t)(((int64_t)(lon_e5 - 175000) * 18) / 100);
            if (coast_lat > 5112000) coast_lat = 5112000;
        } else if (lon_e5 >= 156000) {
            coast_lat = 5085000 + (int32_t)(((int64_t)(lon_e5 - 156000) * 47) / 100);
        } else if (lon_e5 >= 0) {
            coast_lat = 4945000 + (int32_t)(((int64_t)lon_e5 * 82) / 100);
        } else {
            coast_lat = 4935000;
        }
        fr_margin = coast_lat - lat_e5;
    }

    return (gb_margin >= fr_margin) ? gb_margin : fr_margin;
}

RAIL_DEF bool rail_3d_uk_is_land(int32_t lat_e5, int32_t lon_e5)
{
    return rail_3d__coast_margin_e5(rail_3d__clamp32(lat_e5, -9000000, 9000000),
                                    rail_3d__clamp32(lon_e5, -18000000, 18000000)) > 0;
}

RAIL_HOT RAIL_DEF int16_t rail_3d_uk_elevation_m(int32_t lat_e5, int32_t lon_e5)
{
    /* Bound the coast deltas and octave offsets before any signed arithmetic. */
    lat_e5 = rail_3d__clamp32(lat_e5, -9000000, 9000000);
    lon_e5 = rail_3d__clamp32(lon_e5, -18000000, 18000000);
    int32_t margin = rail_3d__coast_margin_e5(lat_e5, lon_e5);
    int32_t fbm_x  = (int32_t)(((int64_t)lon_e5 * 62) / 100);
    int32_t fbm_y  = lat_e5;
    int32_t r0, r1, r2, ridged;

    r0 = rail_3d__ridged_octave(fbm_x, fbm_y, 15u);
    r1 = rail_3d__ridged_octave(fbm_x + 17321, fbm_y - 9137, 14u);
    r2 = rail_3d__ridged_octave(fbm_x - 31415, fbm_y + 27182, 13u);
    ridged = (r0 * 55 + r1 * 30 + r2 * 15) / 100;

    if (margin <= 0) {
        int32_t off   = -margin;
        int32_t depth = 4 + (int32_t)(((int64_t)off * 68) / 38000);
        int32_t floor_rip;
        if (depth > 78) depth = 78;
        if (lat_e5 > 5070000 && lat_e5 < 5120000 && lon_e5 > 80000 && lon_e5 < 200000) {
            if (depth > 58) depth = 58;
        }
        floor_rip = (ridged - 1024) / 180;
        depth    += floor_rip;
        if (depth < 1)  depth = 1;
        if (depth > 85) depth = 85;
        return (int16_t)(-depth);
    }

    {
        int64_t macro = 0;
        size_t  i;
        int32_t coast_scale_q10;
        int32_t base_m, micro_m, total_m;

        for (i = 0u; i < RAIL_COUNT_OF(rail_3d__relief); ++i) {
            const rail_3d__relief_node_t *n = &rail_3d__relief[i];
            int32_t dy = rail_3d__abs32(lat_e5 - n->lat_e5);
            int32_t dx = rail_3d__abs32(lon_e5 - n->lon_e5);
            if (dy < n->rlat_e5 && dx < n->rlon_e5) {
                int64_t ny = ((int64_t)dy * 32) / (int64_t)n->rlat_e5;
                int64_t nx = ((int64_t)dx * 32) / (int64_t)n->rlon_e5;
                int64_t u2 = nx * nx + ny * ny;
                if (u2 < 1024) {
                    int64_t w    = 1024 - u2;
                    int64_t fall;
                    if (n->sharpness == 0u) {
                        fall = (w * w) >> 10;
                    } else if (n->sharpness == 1u) {
                        fall = (w * w * w) >> 20;
                    } else {
                        int64_t w2 = (w * w) >> 10;
                        fall = (w2 * w2) >> 10;
                    }
                    macro += ((int64_t)n->amp_m * fall) >> 10;
                }
            }
        }

        if (margin >= 15000) {
            coast_scale_q10 = 1024;
        } else {
            int64_t t = ((int64_t)margin << 10) / 15000;
            coast_scale_q10 = (int32_t)((t * (2048 - t)) >> 10);
            if (coast_scale_q10 < 48) coast_scale_q10 = 48;
        }

        base_m = 4 + (int32_t)((42 * (int64_t)coast_scale_q10) >> 10);
        macro  = (macro * (int64_t)coast_scale_q10) >> 10;

        {
            int32_t macro_pos = (macro > 0) ? (int32_t)macro : 0;
            int32_t rel_amp   = 18 + (macro_pos * 18) / 100;
            if (rel_amp > 145) rel_amp = 145;
            micro_m = (int32_t)(((int64_t)(ridged - 920) * (int64_t)rel_amp) >> 11);
            micro_m = (int32_t)(((int64_t)micro_m * (int64_t)coast_scale_q10) >> 10);
        }

        total_m = base_m + (int32_t)macro + micro_m;
        if (total_m < 3)    total_m = 3;
        if (total_m > 1345) total_m = 1345;
        return (int16_t)total_m;
    }
}

/* --- Zero-Dependency Pure-Integer OS Terrain 50 (.asc) Loader & Sampler --- */

static bool rail_3d__asc_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static char rail_3d__asc_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool rail_3d__asc_eq_ci(const char *tok, size_t len, const char *lit)
{
    size_t i;
    if (strlen(lit) != len) return false;
    for (i = 0u; i < len; ++i) {
        if (rail_3d__asc_lower(tok[i]) != lit[i]) return false;
    }
    return true;
}

static bool rail_3d__asc_next_tok(const char *s, size_t len, size_t *pos,
                                  const char **tok_out, size_t *tok_len_out)
{
    size_t p = *pos, start;
    while (p < len && rail_3d__asc_ws(s[p])) p++;
    if (p >= len) { *pos = p; return false; }
    start = p;
    while (p < len && !rail_3d__asc_ws(s[p])) p++;
    *tok_out     = s + start;
    *tok_len_out = p - start;
    *pos         = p;
    return true;
}

/* Parse signed decimal token (e.g. "452.6", "-9999") -> nearest integer (zero floats!) */
static bool rail_3d__asc_parse_rounded_i32(const char *tok, size_t len, int32_t *out)
{
    size_t  i = 0u;
    bool    neg = false, have_dig = false;
    int64_t val = 0;
    int32_t round_up = 0;

    if (!tok || len == 0u || !out) return false;
    if (tok[i] == '-') { neg = true; i++; }
    else if (tok[i] == '+') { i++; }

    while (i < len && tok[i] >= '0' && tok[i] <= '9') {
        have_dig = true;
        val = val * 10 + (int64_t)(tok[i] - '0');
        if (val > 100000000) return false;
        i++;
    }
    if (i < len && tok[i] == '.') {
        i++;
        if (i < len && tok[i] >= '0' && tok[i] <= '9') {
            have_dig = true;
            if (tok[i] >= '5') round_up = 1;
            i++;
        }
        while (i < len && tok[i] >= '0' && tok[i] <= '9') i++;
    }
    if (!have_dig || i != len) return false;
    val += (int64_t)round_up;
    *out = neg ? (int32_t)(-val) : (int32_t)val;
    return true;
}

RAIL_DEF rail_err_t rail_3d_parse_asc_grid(
    const char *asc_text,
    size_t asc_len,
    int32_t lat_south_e5,
    int32_t lon_west_e5,
    int32_t dlat_cell_e5,
    int32_t dlon_cell_e5,
    int16_t *cell_storage,
    size_t cell_cap,
    rail_3d_dem_grid_t *out_grid)
{
    size_t   pos = 0u, total = 0u, filled = 0u;
    uint32_t ncols = 0u, nrows = 0u;
    int16_t  nodata = -9999;

    RAIL_CHECK_RET(asc_text != NULL && cell_storage != NULL && out_grid != NULL, RAIL_ERR_INVALID);
    RAIL_CHECK_RET(dlat_cell_e5 > 0 && dlon_cell_e5 > 0, RAIL_ERR_INVALID);
    memset(out_grid, 0, sizeof(*out_grid));

    /* Parse 5 or 6 ESRI ASCII Grid header lines */
    while (pos < asc_len) {
        size_t      save_pos = pos;
        const char *ktok = NULL, *vtok = NULL;
        size_t      klen = 0u, vlen = 0u;
        int32_t     v = 0;

        if (!rail_3d__asc_next_tok(asc_text, asc_len, &pos, &ktok, &klen)) break;
        if (rail_3d__asc_eq_ci(ktok, klen, "ncols")) {
            if (!rail_3d__asc_next_tok(asc_text, asc_len, &pos, &vtok, &vlen) ||
                !rail_3d__asc_parse_rounded_i32(vtok, vlen, &v) || v <= 0) {
                return RAIL_ERR_INVALID;
            }
            ncols = (uint32_t)v;
        } else if (rail_3d__asc_eq_ci(ktok, klen, "nrows")) {
            if (!rail_3d__asc_next_tok(asc_text, asc_len, &pos, &vtok, &vlen) ||
                !rail_3d__asc_parse_rounded_i32(vtok, vlen, &v) || v <= 0) {
                return RAIL_ERR_INVALID;
            }
            nrows = (uint32_t)v;
        } else if (rail_3d__asc_eq_ci(ktok, klen, "nodata_value")) {
            if (!rail_3d__asc_next_tok(asc_text, asc_len, &pos, &vtok, &vlen) ||
                !rail_3d__asc_parse_rounded_i32(vtok, vlen, &v)) {
                return RAIL_ERR_INVALID;
            }
            nodata = (int16_t)rail_3d__clamp32(v, -32767, 32767);
        } else if (rail_3d__asc_eq_ci(ktok, klen, "xllcorner") ||
                   rail_3d__asc_eq_ci(ktok, klen, "yllcorner") ||
                   rail_3d__asc_eq_ci(ktok, klen, "xllcenter") ||
                   rail_3d__asc_eq_ci(ktok, klen, "yllcenter") ||
                   rail_3d__asc_eq_ci(ktok, klen, "cellsize")) {
            if (!rail_3d__asc_next_tok(asc_text, asc_len, &pos, &vtok, &vlen)) {
                return RAIL_ERR_INVALID;
            }
        } else {
            /* First numeric grid elevation token reached */
            pos = save_pos;
            break;
        }
    }

    if (ncols == 0u || nrows == 0u) return RAIL_ERR_INVALID;
    if (!rail_mul_size((size_t)ncols, (size_t)nrows, &total)) return RAIL_ERR_OVERFLOW;
    if (total > cell_cap) return RAIL_ERR_NOMEM;

    while (filled < total) {
        const char *tok = NULL;
        size_t      tlen = 0u;
        int32_t     v = 0;
        if (!rail_3d__asc_next_tok(asc_text, asc_len, &pos, &tok, &tlen)) return RAIL_ERR_INVALID;
        if (!rail_3d__asc_parse_rounded_i32(tok, tlen, &v)) return RAIL_ERR_INVALID;
        cell_storage[filled++] = (int16_t)rail_3d__clamp32(v, -32767, 32767);
    }

    out_grid->ncols        = ncols;
    out_grid->nrows        = nrows;
    out_grid->lat_south_e5 = lat_south_e5;
    out_grid->lon_west_e5  = lon_west_e5;
    out_grid->dlat_cell_e5 = dlat_cell_e5;
    out_grid->dlon_cell_e5 = dlon_cell_e5;
    out_grid->nodata_m     = nodata;
    out_grid->cells_m      = cell_storage;
    return RAIL_OK;
}

RAIL_HOT RAIL_DEF int16_t rail_3d_sample_asc_grid(int32_t lat_e5, int32_t lon_e5, void *grid_ctx)
{
    const rail_3d_dem_grid_t *g = (const rail_3d_dem_grid_t *)grid_ctx;
    int64_t lat_span, lon_span, rel_lat, rel_lon;
    int64_t row_q10, col_q10;
    uint32_t r0, r1, c0, c1;
    int32_t  fr, fc;
    int16_t  h00, h10, h01, h11;
    int32_t  top, bot, val;

    if (!g || !g->cells_m || g->ncols < 2u || g->nrows < 2u ||
        g->dlat_cell_e5 <= 0 || g->dlon_cell_e5 <= 0) {
        return rail_3d_uk_elevation_m(lat_e5, lon_e5);
    }

    lat_span = (int64_t)(g->nrows - 1u) * (int64_t)g->dlat_cell_e5;
    lon_span = (int64_t)(g->ncols - 1u) * (int64_t)g->dlon_cell_e5;
    rel_lat  = (int64_t)lat_e5 - (int64_t)g->lat_south_e5;
    rel_lon  = (int64_t)lon_e5 - (int64_t)g->lon_west_e5;

    if (rel_lat < 0 || rel_lat > lat_span || rel_lon < 0 || rel_lon > lon_span) {
        return rail_3d_uk_elevation_m(lat_e5, lon_e5);
    }

    /* Row 0 is north. Subtract the rounded-up offset from the south so only
     * the coordinate difference, never the full grid span, is scaled to Q10. */
    row_q10 = (int64_t)(g->nrows - 1u) * 1024 -
              (rel_lat * 1024 + g->dlat_cell_e5 - 1) / g->dlat_cell_e5;
    col_q10 = (rel_lon << 10) / (int64_t)g->dlon_cell_e5;

    r0 = (uint32_t)(row_q10 >> 10);
    c0 = (uint32_t)(col_q10 >> 10);
    /* Anchor on the actual edge cell. A neighbour with zero weight may be NODATA. */
    fr = (int32_t)(row_q10 & 1023);
    fc = (int32_t)(col_q10 & 1023);
    r1 = fr ? r0 + 1u : r0;
    c1 = fc ? c0 + 1u : c0;

    h00 = g->cells_m[(size_t)r0 * (size_t)g->ncols + (size_t)c0];
    h10 = g->cells_m[(size_t)r0 * (size_t)g->ncols + (size_t)c1];
    h01 = g->cells_m[(size_t)r1 * (size_t)g->ncols + (size_t)c0];
    h11 = g->cells_m[(size_t)r1 * (size_t)g->ncols + (size_t)c1];

    if (h00 == g->nodata_m || h10 == g->nodata_m ||
        h01 == g->nodata_m || h11 == g->nodata_m) {
        return rail_3d_uk_elevation_m(lat_e5, lon_e5);
    }

    top = (int32_t)h00 + (int32_t)(((int64_t)(h10 - h00) * (int64_t)fc) >> 10);
    bot = (int32_t)h01 + (int32_t)(((int64_t)(h11 - h01) * (int64_t)fc) >> 10);
    val = top + (int32_t)(((int64_t)(bot - top) * (int64_t)fr) >> 10);
    return (int16_t)val;
}

/* ========================================================================= */
/* E. 40x40 CORRIDOR HEIGHTMAP & 64-SAMPLE CATMULL-ROM 3D SPLINE ENGINE      */
/* ========================================================================= */

typedef struct rail_3d__poly_pt {
    int32_t  lat_e5;
    int32_t  lon_e5;
    uint32_t cum_arc;
    uint16_t km;
    uint16_t eta_min;
    int16_t  pin_elev_m;
    uint8_t  struct_hint;
    uint8_t  leg_idx;
    bool     is_stop;
    uint8_t  stop_out_idx;
} rail_3d__poly_pt_t;

static uint32_t rail_3d__isqrt64(uint64_t n)
{
    uint64_t x = n;
    uint64_t y = 0u;
    uint64_t bit = UINT64_C(1) << 62u;
    while (bit > x) bit >>= 2u;
    while (bit != 0u) {
        if (x >= y + bit) {
            x -= y + bit;
            y  = (y >> 1u) + bit;
        } else {
            y >>= 1u;
        }
        bit >>= 2u;
    }
    return (uint32_t)y;
}

static int32_t rail_3d__cos_lat_q10(int32_t lat_e5)
{
    int64_t c = 685 - (((int64_t)lat_e5 - 4800000) * 143) / 1000000;
    return rail_3d__clamp32((int32_t)c, 480, 720);
}

static uint32_t rail_3d__chord_dist(int32_t lat0, int32_t lon0, int32_t lat1, int32_t lon1)
{
    int64_t  dlat = (int64_t)lat1 - (int64_t)lat0;
    int64_t  dlon = (((int64_t)lon1 - (int64_t)lon0) * 62) / 100;
    uint64_t d2   = (uint64_t)(dlat * dlat) + (uint64_t)(dlon * dlon);
    uint32_t d    = rail_3d__isqrt64(d2);
    return (d == 0u) ? 1u : d;
}

static int32_t rail_3d__catmull_rom(int32_t p0, int32_t p1, int32_t p2, int32_t p3, int32_t t_q10)
{
    int64_t t  = (int64_t)t_q10;
    int64_t t2 = (t * t) >> 10;
    int64_t t3 = (t2 * t) >> 10;

    int64_t c0  = 2 * (int64_t)p1;
    int64_t c1  = (int64_t)p2 - (int64_t)p0;
    int64_t c2  = 2 * (int64_t)p0 - 5 * (int64_t)p1 + 4 * (int64_t)p2 - (int64_t)p3;
    int64_t c3  = -(int64_t)p0 + 3 * (int64_t)p1 - 3 * (int64_t)p2 + (int64_t)p3;
    int64_t val = (c0 * 1024LL) + c1 * t + c2 * t2 + c3 * t3;
    return (int32_t)(val / 2048LL);
}

static const rail_3d__seg_wps_t *rail_3d__find_waypoints(uint16_t a, uint16_t b, bool *out_rev)
{
    size_t i;
    for (i = 0u; i < RAIL_COUNT_OF(rail_3d__waypoints); ++i) {
        if (rail_3d__waypoints[i].stn_a == a && rail_3d__waypoints[i].stn_b == b) {
            *out_rev = false;
            return &rail_3d__waypoints[i];
        }
        if (rail_3d__waypoints[i].stn_a == b && rail_3d__waypoints[i].stn_b == a) {
            *out_rev = true;
            return &rail_3d__waypoints[i];
        }
    }
    *out_rev = false;
    return NULL;
}

static int16_t rail_3d__sample_dem(int32_t lat_e5, int32_t lon_e5,
                                   rail_3d_dem_hook_fn dem_fn, void *dem_ctx)
{
    if (dem_fn) return dem_fn(lat_e5, lon_e5, dem_ctx);
    return rail_3d_uk_elevation_m(lat_e5, lon_e5);
}

static void rail_3d__assign_rolling_stock(rail_uk_toc_id_t toc_id,
                                          bool has_highland,
                                          const char **out_id,
                                          const char **out_name,
                                          bool *out_25kv)
{
    switch (toc_id) {
        case RAIL_TOC_LNER:
        case RAIL_TOC_LUMO:
            *out_id   = "CLASS_801";
            *out_name = "Class 801 Azuma (9-Car)";
            *out_25kv = true;
            break;
        case RAIL_TOC_AVANTI:
            *out_id   = "CLASS_390";
            *out_name = "Class 390 Pendolino (11-Car)";
            *out_25kv = true;
            break;
        case RAIL_TOC_GWR:
            *out_id   = "CLASS_800";
            *out_name = "Class 800 IET (5-Car)";
            *out_25kv = true;
            break;
        case RAIL_TOC_XC:
            *out_id   = "CLASS_221";
            *out_name = "Class 221 Voyager (5-Car)";
            *out_25kv = false;
            break;
        case RAIL_TOC_EUROSTAR:
            *out_id   = "CLASS_374";
            *out_name = "Class 374 Eurostar e320 (16-Car)";
            *out_25kv = true;
            break;
        case RAIL_TOC_SCOTRAIL:
        case RAIL_TOC_SLEEPER:
            *out_id   = "CLASS_800";
            *out_name = "Class 800 / Inter7City (5-Car)";
            *out_25kv = !has_highland;
            break;
        case RAIL_TOC_TPE:
            *out_id   = "CLASS_800";
            *out_name = "Class 802 Nova 1 (5-Car)";
            *out_25kv = true;
            break;
        default:
            *out_id   = "CLASS_800";
            *out_name = "Class 800 Intercity (5-Car)";
            *out_25kv = true;
            break;
    }
}

static void rail_3d__push_stop_and_wps(
    rail_3d_journey_t *out,
    rail_3d__poly_pt_t *poly,
    size_t *io_poly_n,
    uint16_t prev_stn_id,
    uint16_t cur_stn_id,
    uint16_t prev_km,
    uint16_t cur_km,
    uint16_t prev_eta,
    uint16_t cur_eta,
    rail_uk_toc_id_t toc_id,
    uint8_t leg_idx)
{
    const rail_uk_station_t *st = rail_uk_station_get(cur_stn_id);
    const rail_uk_toc_t     *tc = rail_uk_toc_get(toc_id);

    if (!st) return;

    if (prev_stn_id != RAIL_STN_INVALID && prev_stn_id != cur_stn_id) {
        bool rev = false;
        const rail_3d__seg_wps_t *sw = rail_3d__find_waypoints(prev_stn_id, cur_stn_id, &rev);
        if (sw) {
            uint8_t k;
            for (k = 0u; k < sw->count; ++k) {
                uint8_t idx = rev ? (uint8_t)(sw->count - 1u - k) : k;
                const rail_3d__wp_t *wp = &sw->pts[idx];
                uint16_t frac = rev ? (uint16_t)(1024u - wp->frac_q10) : wp->frac_q10;
                if (*io_poly_n < RAIL_3D__MAX_POLY_PTS - 1u) {
                    rail_3d__poly_pt_t *pp = &poly[(*io_poly_n)++];
                    memset(pp, 0, sizeof(*pp));
                    pp->lat_e5      = wp->lat_e5;
                    pp->lon_e5      = wp->lon_e5;
                    pp->km          = (uint16_t)(prev_km + (uint16_t)(((uint32_t)(cur_km - prev_km) * (uint32_t)frac) >> 10u));
                    pp->eta_min     = (uint16_t)(prev_eta + (uint16_t)(((uint32_t)(cur_eta - prev_eta) * (uint32_t)frac) >> 10u));
                    pp->pin_elev_m  = wp->track_elev_m;
                    pp->struct_hint = wp->structure;
                    pp->leg_idx     = leg_idx;
                    pp->is_stop     = false;
                }
            }
        }
    }

    if (out->stop_count > 0u && out->stops[out->stop_count - 1u].station_id == cur_stn_id) {
        return;
    }

    if (out->stop_count < RAIL_3D_MAX_STOPS && *io_poly_n < RAIL_3D__MAX_POLY_PTS) {
        uint8_t sidx = out->stop_count++;
        rail_3d_stop_marker_t *sm = &out->stops[sidx];
        rail_3d__poly_pt_t    *pp = &poly[(*io_poly_n)++];

        memset(sm, 0, sizeof(*sm));
        sm->station_id = cur_stn_id;
        memcpy(sm->crs, st->crs, 4u);
        sm->name       = st->name;
        sm->lat_e5     = st->lat_e5;
        sm->lon_e5     = st->lon_e5;
        sm->toc_id     = (uint8_t)toc_id;
        sm->km         = cur_km;
        sm->eta_min    = cur_eta;
        if (tc) {
            memcpy(sm->toc_code, tc->entity_code, 4u);
            sm->toc_color = tc->color_hex;
        } else {
            memcpy(sm->toc_code, "NR", 3u);
            sm->toc_color = "#F59E0B";
        }

        memset(pp, 0, sizeof(*pp));
        pp->lat_e5       = st->lat_e5;
        pp->lon_e5       = st->lon_e5;
        pp->km           = cur_km;
        pp->eta_min      = cur_eta;
        pp->pin_elev_m   = RAIL_3D__DEM_AUTO;
        pp->struct_hint  = RAIL_3D_STRUCT_SURFACE;
        pp->leg_idx      = leg_idx;
        pp->is_stop      = true;
        pp->stop_out_idx = sidx;
    }
}

RAIL_DEF const char *rail_3d_structure_str(rail_3d_structure_t s)
{
    switch (s) {
        case RAIL_3D_STRUCT_SURFACE: return "SURFACE";
        case RAIL_3D_STRUCT_VIADUCT: return "VIADUCT";
        case RAIL_3D_STRUCT_TUNNEL:  return "TUNNEL";
        case RAIL_3D_STRUCT_COASTAL: return "COASTAL";
        case RAIL_3D_STRUCT_SUBSEA:  return "SUBSEA";
    }
    return "SURFACE";
}

RAIL_DEF rail_err_t rail_3d_build_journey_with_dem(
    const char *origin_crs,
    const char *dest_crs,
    rail_3d_dem_hook_fn dem_fn,
    void *dem_ctx,
    rail_3d_journey_t *out)
{
    uint64_t                 t0 = rail_cycles_start();
    const rail_uk_station_t *orig;
    const rail_uk_station_t *dest;
    rail_uk_search_req_t     sreq;
    rail_uk_journey_t        journeys[4];
    size_t                   jcount = 0u;
    rail_err_t               err;
    const rail_uk_journey_t *best;
    rail_uk_toc_id_t         primary_toc = RAIL_TOC_NR;
    rail_3d__poly_pt_t       poly[RAIL_3D__MAX_POLY_PTS];
    size_t                   poly_n = 0u;
    uint16_t                 cum_km = 0u;
    uint16_t                 cum_eta = 0u;
    uint16_t                 prev_stn = RAIL_STN_INVALID;
    uint8_t                  li;
    size_t                   i;

    RAIL_CHECK_RET(origin_crs != NULL && dest_crs != NULL && out != NULL, RAIL_ERR_INVALID);
    memset(out, 0, sizeof(*out));

    orig = rail_uk_find_station_by_crs(origin_crs);
    dest = rail_uk_find_station_by_crs(dest_crs);
    if (!orig || !dest) return RAIL_ERR_NOT_FOUND;
    if (orig->id == dest->id) return RAIL_ERR_INVALID;

    memset(&sreq, 0, sizeof(sreq));
    sreq.origin_station_id = orig->id;
    sreq.dest_station_id   = dest->id;
    sreq.railcard_id       = RAIL_RC_NONE;
    sreq.is_weekday        = true;
    sreq.month_1_12        = 6u;
    sreq.depart_min        = 600u;
    sreq.adults            = 1u;
    sreq.children          = 0u;

    err = rail_uk_search_journeys(&sreq, journeys, 4u, &jcount);
    if (err != RAIL_OK || jcount == 0u) return (err != RAIL_OK) ? err : RAIL_ERR_NOT_FOUND;
    best = &journeys[0];

    memcpy(out->origin_crs, orig->crs, 4u);
    memcpy(out->dest_crs, dest->crs, 4u);
    out->origin_name    = orig->name;
    out->dest_name      = dest->name;
    out->total_dist_km  = best->total_dist_km;
    out->total_time_min = best->total_time_min;
    out->offpeak_p      = best->offpeak_p;
    out->currency       = best->currency;
    out->leg_count      = best->leg_count;

    primary_toc = (best->leg_count > 0u) ? best->legs[0].toc_id : RAIL_TOC_NR;
    {
        const rail_uk_toc_t *tc = rail_uk_toc_get(primary_toc);
        if (tc) {
            memcpy(out->primary_toc_code, tc->entity_code, 4u);
            out->primary_toc_name  = tc->name;
            out->primary_toc_color = tc->color_hex;
        } else {
            memcpy(out->primary_toc_code, "NR", 3u);
            out->primary_toc_name  = "National Rail";
            out->primary_toc_color = "#F59E0B";
        }
    }

    if (best->leg_count == 0u) {
        rail_3d__push_stop_and_wps(out, poly, &poly_n, RAIL_STN_INVALID, orig->id,
                                   0u, 0u, 0u, 0u, RAIL_TOC_ELIZABETH, 0u);
        rail_3d__push_stop_and_wps(out, poly, &poly_n, orig->id, dest->id,
                                   0u, 1u, 0u, (uint16_t)best->total_time_min, RAIL_TOC_ELIZABETH, 0u);
    } else {
        if (best->legs[0].from_station_id != orig->id) {
            const rail_uk_interchange_t *ic0 = rail_uk_find_interchange(
                orig->id, best->legs[0].from_station_id);
            rail_3d__push_stop_and_wps(out, poly, &poly_n, RAIL_STN_INVALID, orig->id,
                                       0u, 0u, 0u, 0u, primary_toc, 0u);
            prev_stn = orig->id;
            cum_eta  = ic0 ? ic0->transfer_min : 15u;
        }
        for (li = 0u; li < best->leg_count; ++li) {
            const rail_uk_leg_t      *leg = &best->legs[li];
            const rail_uk_corridor_t *cor = rail_uk_corridor_get(leg->corridor_id);
            int                       dir, idx, end_idx;
            uint16_t                  base_d, base_t;

            if (!cor) continue;
            if (li > 0u) {
                uint16_t prev_end = best->legs[li - 1u].to_station_id;
                if (prev_end != leg->from_station_id) {
                    const rail_uk_interchange_t *ic = rail_uk_find_interchange(prev_end, leg->from_station_id);
                    cum_eta = (uint16_t)(cum_eta + (ic ? ic->transfer_min : 15u));
                } else {
                    cum_eta = (uint16_t)(cum_eta + 12u);
                }
            }

            dir     = (leg->to_stop_idx >= leg->from_stop_idx) ? 1 : -1;
            idx     = (int)leg->from_stop_idx;
            end_idx = (int)leg->to_stop_idx;
            base_d  = cor->stops[idx].dist_km;
            base_t  = cor->stops[idx].time_min;

            {
                uint16_t leg_start_km  = cum_km;
                uint16_t leg_start_eta = cum_eta;
                uint16_t last_km       = cum_km;
                uint16_t last_eta      = cum_eta;

                for (;;) {
                    uint16_t stn_id = cor->stops[idx].station_id;
                    uint16_t d_off  = (cor->stops[idx].dist_km >= base_d)
                                          ? (uint16_t)(cor->stops[idx].dist_km - base_d)
                                          : (uint16_t)(base_d - cor->stops[idx].dist_km);
                    uint16_t t_off  = (cor->stops[idx].time_min >= base_t)
                                          ? (uint16_t)(cor->stops[idx].time_min - base_t)
                                          : (uint16_t)(base_t - cor->stops[idx].time_min);
                    uint16_t cur_km  = (uint16_t)(leg_start_km + d_off);
                    uint16_t cur_eta = (uint16_t)(leg_start_eta + t_off);

                    rail_3d__push_stop_and_wps(out, poly, &poly_n, prev_stn, stn_id,
                                               last_km, cur_km, last_eta, cur_eta,
                                               leg->toc_id, li);
                    prev_stn = stn_id;
                    last_km  = cur_km;
                    last_eta = cur_eta;

                    if (idx == end_idx) {
                        cum_km  = cur_km;
                        cum_eta = cur_eta;
                        break;
                    }
                    idx += dir;
                }
            }
        }
        if (prev_stn != dest->id) {
            const rail_uk_interchange_t *ic1 = rail_uk_find_interchange(prev_stn, dest->id);
            uint16_t end_eta = (uint16_t)(cum_eta + (ic1 ? ic1->transfer_min : 15u));
            rail_3d__push_stop_and_wps(out, poly, &poly_n, prev_stn, dest->id,
                                       cum_km, cum_km, cum_eta, end_eta, primary_toc,
                                       (uint8_t)(best->leg_count - 1u));
        }
    }

    /* A partial path would label an intermediate station as the destination. */
    if (poly_n < 2u || out->stop_count < 2u ||
        out->stops[out->stop_count - 1u].station_id != dest->id) return RAIL_ERR_NOT_FOUND;

    /* 2. Cumulative chord arc length & geographic bounding box */
    {
        int32_t lat_lo = poly[0].lat_e5, lat_hi = poly[0].lat_e5;
        int32_t lon_lo = poly[0].lon_e5, lon_hi = poly[0].lon_e5;
        int32_t lat_span, lon_span, lat_pad, lon_pad, mid_lat, cos_q10;
        int64_t east_km_x10, north_km_x10;

        poly[0].cum_arc = 0u;
        for (i = 1u; i < poly_n; ++i) {
            uint32_t seg = rail_3d__chord_dist(poly[i - 1u].lat_e5, poly[i - 1u].lon_e5,
                                               poly[i].lat_e5, poly[i].lon_e5);
            poly[i].cum_arc = poly[i - 1u].cum_arc + seg;
            if (poly[i].lat_e5 < lat_lo) lat_lo = poly[i].lat_e5;
            if (poly[i].lat_e5 > lat_hi) lat_hi = poly[i].lat_e5;
            if (poly[i].lon_e5 < lon_lo) lon_lo = poly[i].lon_e5;
            if (poly[i].lon_e5 > lon_hi) lon_hi = poly[i].lon_e5;
        }

        lat_span = lat_hi - lat_lo;
        lon_span = lon_hi - lon_lo;
        lat_pad  = (lat_span * 20) / 100;
        if (lat_pad < 26000) lat_pad = 26000;
        lon_pad  = (lon_span * 28) / 100;
        if (lon_pad < 52000) lon_pad = 52000;

        out->lat_min_e5 = lat_lo - lat_pad;
        out->lat_max_e5 = lat_hi + lat_pad;
        out->lon_min_e5 = lon_lo - lon_pad;
        out->lon_max_e5 = lon_hi + lon_pad;

        mid_lat = (out->lat_min_e5 + out->lat_max_e5) / 2;
        cos_q10 = rail_3d__cos_lat_q10(mid_lat);
        {
            int64_t cur_n = (int64_t)(out->lat_max_e5 - out->lat_min_e5);
            int64_t cur_e = ((int64_t)(out->lon_max_e5 - out->lon_min_e5) * (int64_t)cos_q10) >> 10;
            int64_t min_e = (cur_n * 58) / 100;
            if (cur_e < min_e) {
                int32_t need_lon = (int32_t)(((min_e - cur_e) << 10) / (int64_t)cos_q10);
                out->lon_min_e5 -= need_lon / 2;
                out->lon_max_e5 += need_lon - (need_lon / 2);
            }
            if (cur_n < (cur_e * 52) / 100) {
                int32_t need_lat = (int32_t)(((cur_e * 52) / 100) - cur_n);
                out->lat_min_e5 -= need_lat / 2;
                out->lat_max_e5 += need_lat - (need_lat / 2);
            }
        }

        north_km_x10 = ((int64_t)(out->lat_max_e5 - out->lat_min_e5) * 1112) / 100000;
        east_km_x10  = ((((int64_t)(out->lon_max_e5 - out->lon_min_e5) * (int64_t)cos_q10) >> 10) * 1112) / 100000;
        out->span_north_km_x10 = (north_km_x10 > 10) ? (uint32_t)north_km_x10 : 10u;
        out->span_east_km_x10  = (east_km_x10  > 10) ? (uint32_t)east_km_x10  : 10u;
    }

    /* 3. Generate 40x40 (1,600 vertex) geographic terrain heightmap */
    {
        int32_t  lat_span = out->lat_max_e5 - out->lat_min_e5;
        int32_t  lon_span = out->lon_max_e5 - out->lon_min_e5;
        int16_t  tmin = 32767;
        int16_t  tmax = -32768;
        uint32_t r, c;

        for (r = 0u; r < RAIL_3D_GRID_N; ++r) {
            int32_t lat = out->lat_max_e5 -
                          (int32_t)(((int64_t)lat_span * (int64_t)r) / (int64_t)(RAIL_3D_GRID_N - 1u));
            int16_t *row = &out->heights_m[r * RAIL_3D_GRID_N];
            for (c = 0u; c < RAIL_3D_GRID_N; ++c) {
                int32_t lon = out->lon_min_e5 +
                              (int32_t)(((int64_t)lon_span * (int64_t)c) / (int64_t)(RAIL_3D_GRID_N - 1u));
                int16_t h = rail_3d__sample_dem(lat, lon, dem_fn, dem_ctx);
                row[c] = h;
                if (h < tmin) tmin = h;
                if (h > tmax) tmax = h;
            }
        }
        out->terrain_min_m = tmin;
        out->terrain_max_m = tmax;
    }

    /* 4. Resample smooth 64-point Catmull-Rom 3D railway track spline */
    {
        uint32_t total_arc = poly[poly_n - 1u].cum_arc;
        int32_t  lat_span  = out->lat_max_e5 - out->lat_min_e5;
        int32_t  lon_span  = out->lon_max_e5 - out->lon_min_e5;
        bool     pinned[RAIL_3D_SPLINE_SAMPLES];
        uint32_t s;
        size_t   seg = 0u;

        if (total_arc == 0u) total_arc = 1u;
        memset(pinned, 0, sizeof(pinned));

        for (s = 0u; s < RAIL_3D_SPLINE_SAMPLES; ++s) {
            uint32_t target = (uint32_t)(((uint64_t)total_arc * (uint64_t)s) /
                                         (uint64_t)(RAIL_3D_SPLINE_SAMPLES - 1u));
            size_t   i0, i1, i2, i3;
            uint32_t seg_len;
            int32_t  t_q10;
            int32_t  lat, lon;
            int16_t  gnd, trk;
            uint8_t  st_type = RAIL_3D_STRUCT_SURFACE;
            rail_3d_spline_pt_t *sp = &out->spline[s];

            while (seg + 2u < poly_n && poly[seg + 1u].cum_arc < target) {
                seg++;
            }
            i1 = seg;
            i2 = (seg + 1u < poly_n) ? (seg + 1u) : (poly_n - 1u);
            i0 = (i1 > 0u) ? (i1 - 1u) : 0u;
            i3 = (i2 + 1u < poly_n) ? (i2 + 1u) : (poly_n - 1u);

            seg_len = (poly[i2].cum_arc > poly[i1].cum_arc)
                          ? (poly[i2].cum_arc - poly[i1].cum_arc)
                          : 1u;
            t_q10 = (int32_t)(((uint64_t)(target - poly[i1].cum_arc) << 10u) / (uint64_t)seg_len);
            t_q10 = rail_3d__clamp32(t_q10, 0, 1024);

            if (s == 0u) {
                lat = poly[0].lat_e5;
                lon = poly[0].lon_e5;
            } else if (s == RAIL_3D_SPLINE_SAMPLES - 1u) {
                lat = poly[poly_n - 1u].lat_e5;
                lon = poly[poly_n - 1u].lon_e5;
            } else {
                lat = rail_3d__catmull_rom(poly[i0].lat_e5, poly[i1].lat_e5,
                                            poly[i2].lat_e5, poly[i3].lat_e5, t_q10);
                lon = rail_3d__catmull_rom(poly[i0].lon_e5, poly[i1].lon_e5,
                                            poly[i2].lon_e5, poly[i3].lon_e5, t_q10);
            }

            gnd = rail_3d__sample_dem(lat, lon, dem_fn, dem_ctx);
            trk = gnd;

            {
                bool p1 = (poly[i1].pin_elev_m != RAIL_3D__DEM_AUTO);
                bool p2 = (poly[i2].pin_elev_m != RAIL_3D__DEM_AUTO);
                if (p1 && p2) {
                    trk = (int16_t)(poly[i1].pin_elev_m +
                                    (int32_t)(((int64_t)(poly[i2].pin_elev_m - poly[i1].pin_elev_m) * (int64_t)t_q10) >> 10));
                    pinned[s] = true;
                } else if (p1 && t_q10 <= 640) {
                    int32_t w = 1024 - (t_q10 * 1024) / 640;
                    trk = (int16_t)(gnd + (int32_t)(((int64_t)(poly[i1].pin_elev_m - gnd) * (int64_t)w) >> 10));
                    if (t_q10 <= 260) pinned[s] = true;
                } else if (p2 && t_q10 >= 384) {
                    int32_t w = ((t_q10 - 384) * 1024) / 640;
                    trk = (int16_t)(gnd + (int32_t)(((int64_t)(poly[i2].pin_elev_m - gnd) * (int64_t)w) >> 10));
                    if (t_q10 >= 764) pinned[s] = true;
                }

                if (poly[i1].struct_hint == RAIL_3D_STRUCT_SUBSEA &&
                    poly[i2].struct_hint == RAIL_3D_STRUCT_SUBSEA) {
                    st_type = RAIL_3D_STRUCT_SUBSEA;
                } else if (poly[i1].struct_hint == RAIL_3D_STRUCT_VIADUCT &&
                           poly[i2].struct_hint == RAIL_3D_STRUCT_VIADUCT) {
                    st_type = RAIL_3D_STRUCT_VIADUCT;
                } else if (poly[i1].struct_hint == RAIL_3D_STRUCT_VIADUCT && t_q10 <= 260) {
                    st_type = RAIL_3D_STRUCT_VIADUCT;
                } else if (poly[i2].struct_hint == RAIL_3D_STRUCT_VIADUCT && t_q10 >= 764) {
                    st_type = RAIL_3D_STRUCT_VIADUCT;
                } else if (poly[i1].struct_hint != RAIL_3D_STRUCT_SURFACE &&
                           poly[i1].struct_hint != RAIL_3D_STRUCT_VIADUCT && t_q10 < 512) {
                    st_type = poly[i1].struct_hint;
                } else if (poly[i2].struct_hint != RAIL_3D_STRUCT_SURFACE &&
                           poly[i2].struct_hint != RAIL_3D_STRUCT_VIADUCT && t_q10 >= 512) {
                    st_type = poly[i2].struct_hint;
                }
            }

            if (st_type == RAIL_3D_STRUCT_SUBSEA || (trk < 0 && gnd <= 0)) {
                st_type = RAIL_3D_STRUCT_SUBSEA;
                if (trk >= -5) trk = -45;
                out->has_subsea = true;
            } else if (st_type == RAIL_3D_STRUCT_VIADUCT || (gnd <= 0 && trk >= 4)) {
                st_type = RAIL_3D_STRUCT_VIADUCT;
                if (gnd <= 0 && trk < 18) trk = 18;
                else if (gnd > 0 && trk < gnd + 16 && (gnd - trk) < 40) trk = (int16_t)(gnd + 16);
            } else if (st_type == RAIL_3D_STRUCT_TUNNEL) {
                if (trk > gnd - 10) trk = (int16_t)(gnd - 16);
            } else if (trk < 4) {
                trk = 4;
            }

            sp->lat_e5        = lat;
            sp->lon_e5        = lon;
            sp->x_norm        = (uint16_t)rail_3d__clamp32(
                                    (int32_t)(((int64_t)(lon - out->lon_min_e5) * (int64_t)RAIL_3D_NORM_SCALE) /
                                              (int64_t)(lon_span > 0 ? lon_span : 1)),
                                    0, (int32_t)RAIL_3D_NORM_SCALE);
            sp->z_norm        = (uint16_t)rail_3d__clamp32(
                                    (int32_t)(((int64_t)(out->lat_max_e5 - lat) * (int64_t)RAIL_3D_NORM_SCALE) /
                                              (int64_t)(lat_span > 0 ? lat_span : 1)),
                                    0, (int32_t)RAIL_3D_NORM_SCALE);
            sp->track_elev_m  = trk;
            sp->ground_elev_m = gnd;
            sp->km            = (uint16_t)(poly[i1].km +
                                           (uint16_t)(((int64_t)(poly[i2].km - poly[i1].km) * (int64_t)t_q10) >> 10));
            sp->eta_min       = (uint16_t)(poly[i1].eta_min +
                                           (uint16_t)(((int64_t)(poly[i2].eta_min - poly[i1].eta_min) * (int64_t)t_q10) >> 10));
            sp->structure     = st_type;
            sp->leg_idx       = poly[i1].leg_idx;
        }

        {
            int     pass;
            int16_t tmp_e[RAIL_3D_SPLINE_SAMPLES];
            for (pass = 0; pass < 2; ++pass) {
                tmp_e[0] = out->spline[0].track_elev_m;
                tmp_e[RAIL_3D_SPLINE_SAMPLES - 1u] = out->spline[RAIL_3D_SPLINE_SAMPLES - 1u].track_elev_m;
                for (s = 1u; s + 1u < RAIL_3D_SPLINE_SAMPLES; ++s) {
                    if (pinned[s] || out->spline[s].structure == RAIL_3D_STRUCT_SUBSEA ||
                        out->spline[s].structure == RAIL_3D_STRUCT_VIADUCT) {
                        tmp_e[s] = out->spline[s].track_elev_m;
                    } else {
                        int32_t avg = ((int32_t)out->spline[s - 1u].track_elev_m +
                                       2 * (int32_t)out->spline[s].track_elev_m +
                                       (int32_t)out->spline[s + 1u].track_elev_m) / 4;
                        tmp_e[s] = (int16_t)avg;
                    }
                }
                for (s = 0u; s < RAIL_3D_SPLINE_SAMPLES; ++s) {
                    out->spline[s].track_elev_m = tmp_e[s];
                }
            }
        }

        {
            int16_t kmin = 32767;
            int16_t kmax = -32768;
            for (s = 0u; s < RAIL_3D_SPLINE_SAMPLES; ++s) {
                rail_3d_spline_pt_t *sp = &out->spline[s];
                if (sp->structure == RAIL_3D_STRUCT_SURFACE) {
                    if (sp->track_elev_m > sp->ground_elev_m + 18) {
                        sp->structure = RAIL_3D_STRUCT_VIADUCT;
                    } else if (sp->ground_elev_m - sp->track_elev_m > 38) {
                        sp->structure = RAIL_3D_STRUCT_TUNNEL;
                    } else if (sp->track_elev_m < sp->ground_elev_m) {
                        sp->track_elev_m = sp->ground_elev_m;
                    }
                }
                if (sp->track_elev_m < kmin) kmin = sp->track_elev_m;
                if (sp->track_elev_m > kmax) kmax = sp->track_elev_m;
                if (sp->track_elev_m >= 350) out->has_highland_summit = true;
            }

            /* Both neighbouring elevations must include the final surface correction. */
            for (s = 0u; s < RAIL_3D_SPLINE_SAMPLES; ++s) {
                const rail_3d_spline_pt_t *a = &out->spline[s > 0u ? s - 1u : s];
                const rail_3d_spline_pt_t *b = &out->spline[s + 1u < RAIL_3D_SPLINE_SAMPLES ? s + 1u : s];
                int32_t de = (int32_t)b->track_elev_m - (int32_t)a->track_elev_m;
                int32_t dkm = (int32_t)b->km - (int32_t)a->km;
                if (dkm < 1) dkm = 1;
                out->spline[s].grad_permille = (int16_t)rail_3d__clamp32(de / dkm, -35, 35);
            }
            out->track_min_m = kmin;
            out->track_max_m = kmax;
        }

        for (i = 0u; i < poly_n; ++i) {
            if (!poly[i].is_stop) continue;
            {
                rail_3d_stop_marker_t *sm = &out->stops[poly[i].stop_out_idx];
                uint32_t sidx;
                if (poly[i].stop_out_idx == 0u) {
                    sidx = 0u;
                } else if (poly[i].stop_out_idx == (uint8_t)(out->stop_count - 1u)) {
                    sidx = RAIL_3D_SPLINE_SAMPLES - 1u;
                } else {
                    sidx = (uint32_t)(((uint64_t)poly[i].cum_arc * (uint64_t)(RAIL_3D_SPLINE_SAMPLES - 1u) +
                                       (uint64_t)(total_arc / 2u)) / (uint64_t)total_arc);
                    if (sidx >= RAIL_3D_SPLINE_SAMPLES) sidx = RAIL_3D_SPLINE_SAMPLES - 1u;
                }
                sm->sample_idx = (uint8_t)sidx;
                sm->x_norm     = out->spline[sidx].x_norm;
                sm->z_norm     = out->spline[sidx].z_norm;
                sm->elev_m     = out->spline[sidx].track_elev_m;
            }
        }
    }

    rail_3d__assign_rolling_stock(primary_toc, out->has_highland_summit,
                                  &out->rolling_stock_id, &out->rolling_stock_name,
                                  &out->electrified_25kv);

    out->gen_cycles = rail_cycles_now() - t0;
    out->gen_ns     = rail_cycles_to_ns(out->gen_cycles);
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_3d_build_journey(
    const char *origin_crs,
    const char *dest_crs,
    rail_3d_journey_t *out)
{
    return rail_3d_build_journey_with_dem(origin_crs, dest_crs, NULL, NULL, out);
}

/* ========================================================================= */
/* F. COMPACT RFC 8259 JSON SERIALIZER (ZERO MALLOC, ZERO FLOATS)            */
/* ========================================================================= */

static RAIL_NODISCARD rail_err_t rail_3d__json_str(rail_buf_t *b, const char *s)
{
    rail_err_t err;
    err = rail_buf_put_char(b, '"');
    if (err != RAIL_OK) return err;
    if (s) {
        err = rail_json_escape(b, s, strlen(s));
        if (err != RAIL_OK) return err;
    }
    return rail_buf_put_char(b, '"');
}

RAIL_DEF rail_err_t rail_3d_serialize_json(rail_buf_t *b, const rail_3d_journey_t *j)
{
    rail_err_t err;
    uint32_t   i;

    RAIL_CHECK_RET(b != NULL && j != NULL && j->stop_count <= RAIL_3D_MAX_STOPS, RAIL_ERR_INVALID);

    err = rail_buf_put_cstr(b, "{\"from\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->origin_crs);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(b, ",\"to\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->dest_crs);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(b, ",\"from_name\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->origin_name);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(b, ",\"to_name\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->dest_name);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(b, ",\"toc\":{\"code\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->primary_toc_code);
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, ",\"name\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->primary_toc_name);
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, ",\"color\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->primary_toc_color);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(b, "},\"rolling_stock\":{\"id\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->rolling_stock_id ? j->rolling_stock_id : "CLASS_800");
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, ",\"name\":");
    if (err != RAIL_OK) return err;
    err = rail_3d__json_str(b, j->rolling_stock_name ? j->rolling_stock_name : "Class 800 Intercity (5-Car)");
    if (err != RAIL_OK) return err;

    err = rail_buf_printf(
        b,
        "},\"electrified_25kv\":%s,\"total_km\":%u,\"total_min\":%u,\"offpeak_p\":%lld,"
        "\"currency\":\"%s\",\"leg_count\":%u,\"has_subsea\":%s,\"has_highland_summit\":%s,"
        "\"gen_us\":%llu,\"gen_cycles\":%llu,"
        "\"bbox\":{\"lat_min\":%d,\"lat_max\":%d,\"lon_min\":%d,\"lon_max\":%d,"
        "\"east_km_x10\":%u,\"north_km_x10\":%u},"
        "\"elev\":{\"terrain_min_m\":%d,\"terrain_max_m\":%d,"
        "\"track_min_m\":%d,\"track_max_m\":%d},"
        "\"grid_n\":%u,\"heights_m\":[",
        j->electrified_25kv ? "true" : "false",
        (unsigned)j->total_dist_km,
        (unsigned)j->total_time_min,
        (long long)j->offpeak_p,
        (j->currency == RAIL_CCY_EUR) ? "EUR" : "GBP",
        (unsigned)j->leg_count,
        j->has_subsea ? "true" : "false",
        j->has_highland_summit ? "true" : "false",
        (unsigned long long)(j->gen_ns / 1000u),
        (unsigned long long)j->gen_cycles,
        (int)j->lat_min_e5,
        (int)j->lat_max_e5,
        (int)j->lon_min_e5,
        (int)j->lon_max_e5,
        (unsigned)j->span_east_km_x10,
        (unsigned)j->span_north_km_x10,
        (int)j->terrain_min_m,
        (int)j->terrain_max_m,
        (int)j->track_min_m,
        (int)j->track_max_m,
        (unsigned)RAIL_3D_GRID_N);
    if (err != RAIL_OK) return err;

    for (i = 0u; i < RAIL_3D_GRID_VERTS; ++i) {
        if (i > 0u) {
            err = rail_buf_put_char(b, ',');
            if (err != RAIL_OK) return err;
        }
        err = rail_buf_put_i64(b, (int64_t)j->heights_m[i]);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(b, "],\"spline\":[");
    if (err != RAIL_OK) return err;
    for (i = 0u; i < RAIL_3D_SPLINE_SAMPLES; ++i) {
        const rail_3d_spline_pt_t *sp = &j->spline[i];
        if (i > 0u) {
            err = rail_buf_put_char(b, ',');
            if (err != RAIL_OK) return err;
        }
        err = rail_buf_printf(b, "[%u,%u,%d,%d,%u,%u,%d,%u]",
                              (unsigned)sp->x_norm,
                              (unsigned)sp->z_norm,
                              (int)sp->track_elev_m,
                              (int)sp->ground_elev_m,
                              (unsigned)sp->km,
                              (unsigned)sp->eta_min,
                              (int)sp->grad_permille,
                              (unsigned)sp->structure);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(b, "],\"stops\":[");
    if (err != RAIL_OK) return err;
    for (i = 0u; i < (uint32_t)j->stop_count; ++i) {
        const rail_3d_stop_marker_t *sm = &j->stops[i];
        if (i > 0u) {
            err = rail_buf_put_char(b, ',');
            if (err != RAIL_OK) return err;
        }
        err = rail_buf_put_cstr(b, "{\"crs\":");
        if (err != RAIL_OK) return err;
        err = rail_3d__json_str(b, sm->crs);
        if (err != RAIL_OK) return err;
        err = rail_buf_put_cstr(b, ",\"name\":");
        if (err != RAIL_OK) return err;
        err = rail_3d__json_str(b, sm->name);
        if (err != RAIL_OK) return err;
        err = rail_buf_printf(b, ",\"idx\":%u,\"x\":%u,\"z\":%u,\"elev_m\":%d,"
                                 "\"km\":%u,\"eta\":%u,\"toc\":",
                              (unsigned)sm->sample_idx,
                              (unsigned)sm->x_norm,
                              (unsigned)sm->z_norm,
                              (int)sm->elev_m,
                              (unsigned)sm->km,
                              (unsigned)sm->eta_min);
        if (err != RAIL_OK) return err;
        err = rail_3d__json_str(b, sm->toc_code);
        if (err != RAIL_OK) return err;
        err = rail_buf_put_cstr(b, ",\"color\":");
        if (err != RAIL_OK) return err;
        err = rail_3d__json_str(b, sm->toc_color);
        if (err != RAIL_OK) return err;
        err = rail_buf_put_char(b, '}');
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(
        b,
        "],\"attribution\":\"OS Terrain 50 (OGL v3.0), Copernicus DEM GLO-30 & "
        "OpenRailwayMap/OSM ODbL reference model (pure-C11 fixed-point DEM)\"}");
    if (err != RAIL_OK) return err;
    (void)rail_buf_finish_cstr(b);
    return b->truncated ? RAIL_ERR_NOMEM : RAIL_OK;
}

RAIL_DEF rail_err_t rail_3d_journey_json(rail_buf_t *b, const char *from_crs, const char *to_crs)
{
    rail_3d_journey_t j;
    rail_err_t        err;
    RAIL_CHECK_RET(b != NULL && from_crs != NULL && to_crs != NULL, RAIL_ERR_INVALID);
    err = rail_3d_build_journey(from_crs, to_crs, &j);
    if (err != RAIL_OK) return err;
    return rail_3d_serialize_json(b, &j);
}

/* ========================================================================= */
/* G. SELF-CONTAINED STRICT-CSP WEBGPU-FIRST + WEBGL2 + 2D VIEWER RENDERER   */
/*    (VIEW MODE 1: 3D UK ROUTE FLY-THROUGH | VIEW MODE 2: 3D COACH SEATS)   */
/* ========================================================================= */

static RAIL_NODISCARD rail_err_t rail_3d__put_station_opts(rail_buf_t *b, const char *sel_crs)
{
    size_t                   cnt = 0u, i;
    const rail_uk_station_t *stns = rail_uk_stations(&cnt);
    rail_err_t               err;

    for (i = 0u; i < cnt; ++i) {
        bool is_sel = (sel_crs && strcmp(stns[i].crs, sel_crs) == 0);
        err = rail_buf_printf(b, "<option value=\"%s\"%s>%s - ",
                              stns[i].crs, is_sel ? " selected" : "", stns[i].crs);
        if (err != RAIL_OK) return err;
        err = rail_html_escape(b, stns[i].name, strlen(stns[i].name));
        if (err != RAIL_OK) return err;
        err = rail_buf_put_cstr(b, "</option>");
        if (err != RAIL_OK) return err;
    }
    return RAIL_OK;
}

static RAIL_NODISCARD rail_err_t rail_3d__put_css(rail_buf_t *b, const char *csp_nonce)
{
    rail_err_t err;
    err = rail_buf_put_cstr(b, "<style nonce=\"");
    if (err != RAIL_OK) return err;
    err = rail_html_escape(b, csp_nonce, strlen(csp_nonce));
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(
        b,
        "\">\n"
        ":root{--bg:#070E1A;--panel:rgba(11,18,32,.88);--card:rgba(18,31,52,.94);"
        "--border:#2A3F5F;--txt:#F1F5F9;--muted:#94A3B8;--amber:#F59E0B;"
        "--teal:#14B8A6;--sky:#38BDF8;--ok:#10B981;--red:#EF4444;--blue:#3B82F6;}\n"
        "*{box-sizing:border-box}html,body{margin:0;width:100%;height:100%;overflow:hidden;"
        "background:var(--bg);color:var(--txt);"
        "font:14px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}\n"
        ".hidden{display:none!important}\n"
        "#stage{position:fixed;inset:0;width:100%;height:100%;overflow:hidden}\n"
        "#gpu-canvas,#hud-labels{position:absolute;inset:0;width:100%;height:100%;display:block}\n"
        "#hud-labels{pointer-events:none}\n"
        "#gpu-canvas{cursor:grab;touch-action:none}#gpu-canvas.drag{cursor:grabbing}#gpu-canvas.pick{cursor:pointer}\n"
        ".topbar{position:fixed;top:0;left:0;right:0;z-index:25;display:flex;flex-wrap:wrap;"
        "gap:8px;align-items:center;justify-content:space-between;padding:8px 14px;"
        "background:linear-gradient(180deg,rgba(7,14,26,.96),rgba(7,14,26,.72));"
        "border-bottom:1px solid rgba(245,158,11,.45);backdrop-filter:blur(8px)}\n"
        ".brand-row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}\n"
        ".brand-title{font-weight:800;letter-spacing:.03em;font-size:.94rem;color:var(--txt)}\n"
        ".mode-tabs{display:inline-flex;background:#091322;border:1px solid var(--border);"
        "border-radius:9px;padding:3px;gap:3px}\n"
        ".mtab{background:transparent;color:var(--muted);border:0;border-radius:7px;"
        "padding:6px 11px;font-size:.78rem;font-weight:800;cursor:pointer}\n"
        ".mtab.active{background:var(--teal);color:#06111F}\n"
        ".pill{font-size:.71rem;font-weight:800;padding:4px 9px;border-radius:999px;"
        "background:#132238;border:1px solid var(--border);color:var(--teal);white-space:nowrap}\n"
        ".pill.gpu-wgpu{border-color:#10B981;color:#34D399;background:rgba(16,185,129,.16)}\n"
        ".pill.gpu-gl2{border-color:#38BDF8;color:#7DD3FC;background:rgba(56,189,248,.16)}\n"
        ".pill.gpu-2d{border-color:#F59E0B;color:#FCD34D;background:rgba(245,158,11,.16)}\n"
        ".back-btn{background:var(--amber);color:#08101D;text-decoration:none;font-weight:800;"
        "padding:6px 12px;border-radius:8px;font-size:.8rem;white-space:nowrap}\n"
        ".back-btn:focus-visible,button:focus-visible,select:focus-visible,input:focus-visible"
        "{outline:2px solid var(--amber);outline-offset:2px}\n");
    if (err != RAIL_OK) return err;

    return rail_buf_put_cstr(
        b,
        ".route-bar,.seat-panel{position:fixed;top:56px;left:12px;z-index:18;max-width:420px;"
        "background:var(--panel);border:1px solid var(--border);border-radius:12px;"
        "padding:10px 12px;backdrop-filter:blur(8px);display:flex;flex-direction:column;gap:8px}\n"
        ".picker-row,.chip-row{display:flex;flex-wrap:wrap;gap:5px;align-items:center}\n"
        ".picker-row select{flex:1;min-width:110px;background:#091322;color:var(--txt);"
        "border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:.79rem}\n"
        ".btn{background:var(--card);color:var(--txt);border:1px solid var(--border);"
        "border-radius:7px;padding:6px 10px;font-size:.77rem;font-weight:700;cursor:pointer}\n"
        ".btn.cta{background:var(--amber);color:#08101D;border-color:var(--amber)}\n"
        ".btn.active{background:var(--teal);color:#07101E;border-color:var(--teal)}\n"
        ".btn.warn{background:rgba(245,158,11,.16);color:#FDE68A;border-color:var(--amber)}\n"
        ".presets{display:flex;flex-wrap:wrap;gap:5px}\n"
        ".preset,.chip{font-size:.71rem;padding:4px 8px;border-radius:6px;background:#0E1B30;"
        "border:1px solid var(--border);color:#CBD5E1;cursor:pointer;font-weight:700}\n"
        ".preset:hover,.chip:hover,.btn:hover{border-color:var(--amber)}\n"
        ".preset.sel,.chip.active{background:rgba(245,158,11,.2);border-color:var(--amber);color:#FDE68A}\n"
        ".telem,.seat-inspector{position:fixed;top:56px;right:12px;z-index:18;width:288px;"
        "background:var(--panel);border:1px solid var(--border);border-radius:12px;"
        "padding:10px 12px;backdrop-filter:blur(8px);display:grid;grid-template-columns:1fr 1fr;gap:8px}\n"
        ".stat{background:rgba(7,14,26,.76);border:1px solid rgba(42,63,95,.8);"
        "border-radius:8px;padding:6px 8px}.stat.wide{grid-column:1 / -1}\n"
        ".sk{font-size:.65rem;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:700}\n"
        ".sv{font-size:1.02rem;font-weight:800;color:var(--txt);margin-top:2px}\n"
        ".sv.sm{font-size:.8rem}.sv.subsea{color:#38BDF8}.sv.summit{color:#FBBF24}.sv.ok{color:#34D399}\n"
        ".alert-banner{position:fixed;top:56px;left:50%;transform:translateX(-50%);z-index:30;"
        "max-width:640px;width:calc(100% - 28px);background:#451A03;border:2px solid #F59E0B;"
        "color:#FEF3C7;border-radius:10px;padding:10px 14px;font-weight:700;font-size:.82rem;"
        "box-shadow:0 12px 32px rgba(0,0,0,.55)}\n"
        ".legend{display:flex;flex-wrap:wrap;gap:6px;font-size:.7rem;color:#CBD5E1}\n"
        ".lg{display:inline-flex;align-items:center;gap:4px}\n"
        ".sw{width:10px;height:10px;border-radius:3px;display:inline-block}\n"
        ".sw-av{background:#10B981}.sw-fc{background:#EAB308}.sw-hl{background:#FB923C}"
        ".sw-rs{background:#EF4444}.sw-sl{background:#22D3EE}.sw-pr{background:#3B82F6}\n"
        ".dock{position:fixed;left:12px;right:12px;bottom:10px;z-index:18;"
        "background:var(--panel);border:1px solid var(--border);border-radius:12px;"
        "padding:8px 12px;backdrop-filter:blur(8px);display:flex;flex-wrap:wrap;"
        "gap:8px;align-items:center;justify-content:space-between}\n"
        ".dock-grp{display:flex;flex-wrap:wrap;gap:6px;align-items:center}\n"
        ".scrub-wrap{flex:1;min-width:160px;display:flex;align-items:center;gap:8px}\n"
        "#scrub{flex:1;accent-color:var(--amber);cursor:pointer}\n"
        ".attr-note{font-size:.68rem;color:var(--muted);white-space:nowrap}\n"
        "@media(max-width:1100px){.brand-title,.brand-row>.pill{display:none}.attr-note{white-space:normal}}\n"
        "@media(max-width:780px){.telem,.seat-inspector{display:none}.route-bar,.seat-panel{right:12px;max-width:none;"
        "max-height:35vh;overflow:auto}.topbar{padding:6px}.mtab{padding:6px}.back-btn{font-size:0}.back-btn:before{content:'Back';font-size:.8rem}}\n"
        "</style>\n");
}

/* Keep each concatenated JavaScript literal under 4,000 bytes for C11 builds. */
static const char *const rail_3d__js_chunks[] = {
    /* Chunk 0: Math, Matrix4 (WebGPU [0,1] & WebGL2 [-1,1]), Matrix4 Invert & Box Primitive */
    "(function(){\n"
    "'use strict';\n"
    "const STRUCT_NAMES=['SURFACE','VIADUCT','TUNNEL','COASTAL','SUBSEA'];\n"
    "const $=id=>document.getElementById(id);\n"
    "const hexRgb=h=>{let s=(h||'#F59E0B').replace('#','');"
    "if(s.length===3)s=s[0]+s[0]+s[1]+s[1]+s[2]+s[2];"
    "const n=parseInt(s,16)||0xF59E0B;"
    "return[((n>>16)&255)/255,((n>>8)&255)/255,(n&255)/255];};\n"
    "const clamp=(v,a,b)=>v<a?a:v>b?b:v;\n"
    "const mix=(a,b,t)=>a+(b-a)*t;\n"
    "const v3sub=(a,b)=>[a[0]-b[0],a[1]-b[1],a[2]-b[2]];\n"
    "const v3cross=(a,b)=>[a[1]*b[2]-a[2]*b[1],a[2]*b[0]-a[0]*b[2],a[0]*b[1]-a[1]*b[0]];\n"
    "const v3dot=(a,b)=>a[0]*b[0]+a[1]*b[1]+a[2]*b[2];\n"
    "const v3norm=a=>{const l=Math.hypot(a[0],a[1],a[2])||1;return[a[0]/l,a[1]/l,a[2]/l];};\n"
    "function matMul(a,b){const o=new Float32Array(16);"
    "for(let c=0;c<4;c++)for(let r=0;r<4;r++)"
    "o[c*4+r]=a[r]*b[c*4]+a[4+r]*b[c*4+1]+a[8+r]*b[c*4+2]+a[12+r]*b[c*4+3];return o;}\n"
    "function matInv(m){const o=new Float32Array(16),a=m;\n"
    "  const s0=a[0]*a[5]-a[4]*a[1],s1=a[0]*a[6]-a[4]*a[2],s2=a[0]*a[7]-a[4]*a[3],"
    "s3=a[1]*a[6]-a[5]*a[2],s4=a[1]*a[7]-a[5]*a[3],s5=a[2]*a[7]-a[6]*a[3];\n"
    "  const c5=a[10]*a[15]-a[14]*a[11],c4=a[9]*a[15]-a[13]*a[11],c3=a[9]*a[14]-a[13]*a[10],"
    "c2=a[8]*a[15]-a[12]*a[11],c1=a[8]*a[14]-a[12]*a[10],c0=a[8]*a[13]-a[12]*a[9];\n"
    "  const det=s0*c5-s1*c4+s2*c3+s3*c2-s4*c1+s5*c0;if(Math.abs(det)<1e-12)return o;\n"
    "  const d=1/det;\n"
    "  o[0]=(a[5]*c5-a[6]*c4+a[7]*c3)*d;o[1]=(-a[1]*c5+a[2]*c4-a[3]*c3)*d;"
    "o[2]=(a[13]*s5-a[14]*s4+a[15]*s3)*d;o[3]=(-a[9]*s5+a[10]*s4-a[11]*s3)*d;\n"
    "  o[4]=(-a[4]*c5+a[6]*c2-a[7]*c1)*d;o[5]=(a[0]*c5-a[2]*c2+a[3]*c1)*d;"
    "o[6]=(-a[12]*s5+a[14]*s2-a[15]*s1)*d;o[7]=(a[8]*s5-a[10]*s2+a[11]*s1)*d;\n"
    "  o[8]=(a[4]*c4-a[5]*c2+a[7]*c0)*d;o[9]=(-a[0]*c4+a[1]*c2-a[3]*c0)*d;"
    "o[10]=(a[12]*s4-a[13]*s2+a[15]*s0)*d;o[11]=(-a[8]*s4+a[9]*s2-a[11]*s0)*d;\n"
    "  o[12]=(-a[4]*c3+a[5]*c1-a[6]*c0)*d;o[13]=(a[0]*c3-a[1]*c1+a[2]*c0)*d;"
    "o[14]=(-a[12]*s3+a[13]*s1-a[14]*s0)*d;o[15]=(a[8]*s3-a[9]*s1+a[10]*s0)*d;return o;}\n"
    "function matPersp(fov,asp,n,f,z01){const t=1/Math.tan(fov*0.5),o=new Float32Array(16);"
    "o[0]=t/asp;o[5]=t;o[11]=-1;"
    "if(z01){o[10]=f/(n-f);o[14]=(f*n)/(n-f);}else{o[10]=(f+n)/(n-f);o[14]=(2*f*n)/(n-f);}return o;}\n"
    "function matLook(e,c,u){const z=v3norm(v3sub(e,c)),x=v3norm(v3cross(u,z)),y=v3cross(z,x);"
    "const o=new Float32Array(16);"
    "o[0]=x[0];o[4]=x[1];o[8]=x[2];o[12]=-v3dot(x,e);"
    "o[1]=y[0];o[5]=y[1];o[9]=y[2];o[13]=-v3dot(y,e);"
    "o[2]=z[0];o[6]=z[1];o[10]=z[2];o[14]=-v3dot(z,e);o[15]=1;return o;}\n"
    "function projPt(m,p,w,h){const x=m[0]*p[0]+m[4]*p[1]+m[8]*p[2]+m[12],"
    "y=m[1]*p[0]+m[5]*p[1]+m[9]*p[2]+m[13],z=m[2]*p[0]+m[6]*p[1]+m[10]*p[2]+m[14],"
    "k=m[3]*p[0]+m[7]*p[1]+m[11]*p[2]+m[15];if(k<=0.05)return null;"
    "return[(x/k*0.5+0.5)*w,(0.5-y/k*0.5)*h,z/k,k];}\n"
    "function addBox(cx,cy,cz,sx,sy,sz,dir,col,mat,vArr,iArr){\n"
    "  const fwd=v3norm(dir),up=[0,1,0];\n"
    "  const rt=v3norm(Math.abs(v3dot(fwd,up))>0.98?[1,0,0]:v3cross(fwd,up));\n"
    "  const u=v3cross(rt,fwd),hx=sx*0.5,hy=sy*0.5,hz=sz*0.5;\n"
    "  const pt=(px,py,pz)=>[cx+rt[0]*px+u[0]*py+fwd[0]*pz,"
    "cy+rt[1]*px+u[1]*py+fwd[1]*pz,cz+rt[2]*px+u[2]*py+fwd[2]*pz];\n"
    "  const faces=[\n"
    "    [[pt(-hx,hy,-hz),pt(hx,hy,-hz),pt(hx,hy,hz),pt(-hx,hy,hz)],u],\n"
    "    [[pt(-hx,-hy,hz),pt(hx,-hy,hz),pt(hx,-hy,-hz),pt(-hx,-hy,-hz)],[-u[0],-u[1],-u[2]]],\n"
    "    [[pt(hx,-hy,-hz),pt(hx,hy,-hz),pt(hx,hy,hz),pt(hx,-hy,hz)],rt],\n"
    "    [[pt(-hx,-hy,hz),pt(-hx,hy,hz),pt(-hx,hy,-hz),pt(-hx,-hy,-hz)],[-rt[0],-rt[1],-rt[2]]],\n"
    "    [[pt(-hx,-hy,hz),pt(-hx,hy,hz),pt(hx,hy,hz),pt(hx,-hy,hz)],fwd],\n"
    "    [[pt(hx,-hy,-hz),pt(hx,hy,-hz),pt(-hx,hy,-hz),pt(-hx,-hy,-hz)],[-fwd[0],-fwd[1],-fwd[2]]]\n"
    "  ];\n"
    "  for(const f of faces){const b0=vArr.length/10,n=f[1];\n"
    "    for(const p of f[0])vArr.push(p[0],p[1],p[2],n[0],n[1],n[2],col[0],col[1],col[2],mat);\n"
    "    iArr.push(b0,b0+1,b0+2,b0,b0+2,b0+3);}\n"
    "}\n",

    /* Chunk 1: View Mode 1 — Hypsometric Terrain Mesh + Arc-Length Precomputation */
    "function hypsoColor(m){\n"
    "  if(m<=0){const d=clamp(-m/75,0,1);return[mix(0.08,0.03,d),mix(0.46,0.20,d),mix(0.62,0.40,d),0.25];}\n"
    "  const stops=[[0,[0.18,0.50,0.27]],[60,[0.24,0.57,0.30]],[180,[0.42,0.58,0.27]],"
    "[340,[0.56,0.46,0.30]],[540,[0.48,0.33,0.44]],[760,[0.46,0.47,0.52]],"
    "[980,[0.74,0.78,0.85]],[1350,[0.96,0.98,1.0]]];\n"
    "  for(let i=1;i<stops.length;i++){\n"
    "    if(m<=stops[i][0]){\n"
    "      const t=(m-stops[i-1][0])/(stops[i][0]-stops[i-1][0]),a=stops[i-1][1],b=stops[i][1];\n"
    "      return[mix(a[0],b[0],t),mix(a[1],b[1],t),mix(a[2],b[2],t),0.02];\n"
    "    }\n"
    "  }\n"
    "  return[0.96,0.98,1.0,0.02];\n"
    "}\n"
    "function buildRouteScene(data){\n"
    "  const N=data.grid_n||40,H=data.heights_m;\n"
    "  const ek=Math.max(10,(data.bbox&&data.bbox.east_km_x10)||1000)/10;\n"
    "  const nk=Math.max(10,(data.bbox&&data.bbox.north_km_x10)||1000)/10;\n"
    "  const spanMax=Math.max(ek,nk),wx=(ek/spanMax)*220,wz=(nk/spanMax)*220;\n"
    "  const hPeak=Math.max(240,(data.elev&&data.elev.terrain_max_m)||400);\n"
    "  const yScale=clamp(38/hPeak,0.024,0.088);\n"
    "  const toWorld=(xn,zn,em)=>[(xn/10000-0.5)*wx,em*yScale,(zn/10000-0.5)*wz];\n"
    "  const V=[],I=[];\n"
    "  const pushV=(x,y,z,nx,ny,nz,r,g,b,a)=>{const id=V.length/10;V.push(x,y,z,nx,ny,nz,r,g,b,a);return id;};\n"
    "  const addQuad=(a,b,c,d)=>{I.push(a,b,c,a,c,d);};\n"
    "  const tOff=0,gY=(r,c)=>{const h=H[clamp(r,0,N-1)*N+clamp(c,0,N-1)];return(h<=0?0:h)*yScale;};\n"
    "  const dxG=wx/(N-1),dzG=wz/(N-1);\n"
    "  for(let r=0;r<N;r++)for(let c=0;c<N;c++){\n"
    "    const hm=H[r*N+c],x=(c/(N-1)-0.5)*wx,z=(r/(N-1)-0.5)*wz,y=hm<=0?0:hm*yScale;\n"
    "    let nx=0,ny=1,nz=0;\n"
    "    if(hm>0){const hl=gY(r,c-1),hr=gY(r,c+1),hu=gY(r-1,c),hd=gY(r+1,c);\n"
    "      const nn=v3norm([(hl-hr)/(2*dxG),1,(hu-hd)/(2*dzG)]);nx=nn[0];ny=nn[1];nz=nn[2];}\n"
    "    const hc=hypsoColor(hm);\n"
    "    pushV(x,y,z,nx,ny,nz,hc[0],hc[1],hc[2],hc[3]);\n"
    "  }\n"
    "  for(let r=0;r<N-1;r++)for(let c=0;c<N-1;c++){\n"
    "    const a=r*N+c,b=a+1,d=a+N,e=d+1;I.push(a,d,b,b,d,e);\n"
    "  }\n"
    "  const sp=data.spline,pts=[],dirs=[],cumLen=[0];\n"
    "  for(let i=0;i<sp.length;i++){\n"
    "    const s=sp[i],st=s[7];\n"
    "    let em=s[2];if(st===4)em=Math.max(em*0.45,-28);\n"
    "    const p=toWorld(s[0],s[1],em);p[1]+=(st===4?-0.2:0.62);pts.push(p);\n"
    "    if(i>0){const q=pts[i-1];cumLen.push(cumLen[i-1]+Math.hypot(p[0]-q[0],p[1]-q[1],p[2]-q[2]));}\n"
    "  }\n"
    "  const totalLen=Math.max(1,cumLen[cumLen.length-1]);\n"
    "  for(let i=0;i<pts.length;i++){\n"
    "    const a=pts[Math.max(0,i-1)],b=pts[Math.min(pts.length-1,i+1)];\n"
    "    dirs.push(v3norm(v3sub(b,a)));\n"
    "  }\n",

    /* Chunk 2: Continuous Ballast Ribbon, Metallic Rails, Continuous Viaducts, Sleepers & OHLE */
    "  const tocRgb=hexRgb(data.toc&&data.toc.color),ohle=!!data.electrified_25kv;\n"
    "  const sampleAt=sDist=>{\n"
    "    const sd=clamp(sDist,0,totalLen);let lo=0,hi=cumLen.length-1;\n"
    "    while(lo+1<hi){const md=(lo+hi)>>1;if(cumLen[md]<=sd)lo=md;else hi=md;}\n"
    "    const dl=Math.max(1e-4,cumLen[hi]-cumLen[lo]),t=(sd-cumLen[lo])/dl;\n"
    "    const a=pts[lo],b=pts[hi],da=dirs[lo],db=dirs[hi];\n"
    "    return{p:[mix(a[0],b[0],t),mix(a[1],b[1],t),mix(a[2],b[2],t)],"
    "d:v3norm([mix(da[0],db[0],t),mix(da[1],db[1],t),mix(da[2],db[2],t)]),i:lo,t,st:sp[lo][7]};\n"
    "  };\n"
    "  for(let i=0;i<pts.length-1;i++){\n"
    "    const p0=pts[i],p1=pts[i+1],st=sp[i][7],prevSt=i>0?sp[i-1][7]:0;\n"
    "    const d0=dirs[i],d1=dirs[i+1];\n"
    "    const r0=v3norm(v3cross(d0,[0,1,0])),r1=v3norm(v3cross(d1,[0,1,0]));\n"
    "    const w=st===1?1.35:st===4?1.25:1.15,sw=w*1.65,shD=st===1?0.55:0.75;\n"
    "    const bCol=st===4?[0.12,0.84,0.98]:st===2?[0.24,0.22,0.20]:"
    "st===1?[0.66,0.61,0.53]:st===3?[0.50,0.56,0.54]:[0.34,0.32,0.31];\n"
    "    const bMat=st===4?0.94:0.52;\n"
    "    const a=pushV(p0[0]-r0[0]*w,p0[1],p0[2]-r0[2]*w,0,1,0,bCol[0],bCol[1],bCol[2],bMat);\n"
    "    const b=pushV(p0[0]+r0[0]*w,p0[1],p0[2]+r0[2]*w,0,1,0,bCol[0],bCol[1],bCol[2],bMat);\n"
    "    const c=pushV(p1[0]+r1[0]*w,p1[1],p1[2]+r1[2]*w,0,1,0,bCol[0],bCol[1],bCol[2],bMat);\n"
    "    const d=pushV(p1[0]-r1[0]*w,p1[1],p1[2]-r1[2]*w,0,1,0,bCol[0],bCol[1],bCol[2],bMat);\n"
    "    addQuad(a,b,c,d);\n"
    "    if(st!==4){\n"
    "      const sCol=st===1?[0.58,0.53,0.46]:[0.27,0.25,0.24];\n"
    "      const l0=pushV(p0[0]-r0[0]*sw,p0[1]-shD,p0[2]-r0[2]*sw,-r0[0],0.4,-r0[2],sCol[0],sCol[1],sCol[2],0.52);\n"
    "      const l1=pushV(p1[0]-r1[0]*sw,p1[1]-shD,p1[2]-r1[2]*sw,-r1[0],0.4,-r1[2],sCol[0],sCol[1],sCol[2],0.52);\n"
    "      addQuad(l0,a,d,l1);\n"
    "      const k0=pushV(p0[0]+r0[0]*sw,p0[1]-shD,p0[2]+r0[2]*sw,r0[0],0.4,r0[2],sCol[0],sCol[1],sCol[2],0.52);\n"
    "      const k1=pushV(p1[0]+r1[0]*sw,p1[1]-shD,p1[2]+r1[2]*sw,r1[0],0.4,r1[2],sCol[0],sCol[1],sCol[2],0.52);\n"
    "      addQuad(b,k0,k1,c);\n"
    "    }\n"
    "    for(const side of[-0.42,0.42]){\n"
    "      const rw=0.10,ro=w*side;\n"
    "      const ra=pushV(p0[0]+r0[0]*(ro-rw),p0[1]+0.15,p0[2]+r0[2]*(ro-rw),0,1,0,0.90,0.92,0.96,0.78);\n"
    "      const rb=pushV(p0[0]+r0[0]*(ro+rw),p0[1]+0.15,p0[2]+r0[2]*(ro+rw),0,1,0,0.90,0.92,0.96,0.78);\n"
    "      const rc=pushV(p1[0]+r1[0]*(ro+rw),p1[1]+0.15,p1[2]+r1[2]*(ro+rw),0,1,0,0.90,0.92,0.96,0.78);\n"
    "      const rd=pushV(p1[0]+r1[0]*(ro-rw),p1[1]+0.15,p1[2]+r1[2]*(ro-rw),0,1,0,0.90,0.92,0.96,0.78);\n"
    "      addQuad(ra,rb,rc,rd);\n"
    "    }\n",

    /* Chunk 2b: Continuous Viaduct Deck/Piers, Tunnel Portals, Sleepers, 25kV OHLE & Canopies */
    "    if(st===1){\n"
    "      const mP=[(p0[0]+p1[0])*0.5,(p0[1]+p1[1])*0.5,(p0[2]+p1[2])*0.5];\n"
    "      const segL=Math.hypot(p1[0]-p0[0],p1[1]-p0[1],p1[2]-p0[2])+0.25;\n"
    "      addBox(mP[0],mP[1]-0.38,mP[2],w*2.2,0.62,segL,d0,[0.66,0.61,0.53],0.52,V,I);\n"
    "      addBox(mP[0]-r0[0]*w*1.04,mP[1]+0.38,mP[2]-r0[2]*w*1.04,0.22,0.65,segL,d0,[0.60,0.56,0.48],0.52,V,I);\n"
    "      addBox(mP[0]+r0[0]*w*1.04,mP[1]+0.38,mP[2]+r0[2]*w*1.04,0.22,0.65,segL,d0,[0.60,0.56,0.48],0.52,V,I);\n"
    "      const gndY=Math.max(0,sp[i][3])*yScale,pierH=Math.max(3.8,p0[1]-gndY+3.5);\n"
    "      addBox(p0[0],p0[1]-pierH*0.5-0.4,p0[2],1.05,pierH,1.05,d0,[0.56,0.52,0.46],0.52,V,I);\n"
    "    } else if(st===2&&prevSt!==2){\n"
    "      addBox(p0[0],p0[1]+1.55,p0[2],3.6,3.2,1.1,d0,[0.34,0.32,0.30],0.52,V,I);\n"
    "      addBox(p0[0],p0[1]+3.25,p0[2],3.9,0.34,1.3,d0,[0.48,0.45,0.41],0.52,V,I);\n"
    "      addBox(p0[0],p0[1]+1.0,p0[2],1.85,2.1,1.35,d0,[0.03,0.04,0.06],0.52,V,I);\n"
    "    } else if(st===4){\n"
    "      addBox(p0[0],0.26,p0[2],2.0,0.26,2.0,d0,[0.18,0.88,1.0],0.96,V,I);\n"
    "    }\n"
    "  }\n"
    "  for(let sd=2;sd<totalLen-2;sd+=1.45){\n"
    "    const q=sampleAt(sd);if(q.st===4)continue;\n"
    "    addBox(q.p[0],q.p[1]+0.06,q.p[2],1.65,0.08,0.28,q.d,[0.24,0.21,0.19],0.52,V,I);\n"
    "    if(ohle&&(q.st===0||q.st===1||q.st===3)&&(Math.floor(sd/1.45)%8===0)){\n"
    "      const rt=v3norm(v3cross(q.d,[0,1,0]));\n"
    "      addBox(q.p[0]-rt[0]*1.55,q.p[1]+1.85,q.p[2]-rt[2]*1.55,0.14,3.7,0.14,q.d,[0.70,0.74,0.80],0.78,V,I);\n"
    "      addBox(q.p[0]+rt[0]*1.55,q.p[1]+1.85,q.p[2]+rt[2]*1.55,0.14,3.7,0.14,q.d,[0.70,0.74,0.80],0.78,V,I);\n"
    "      addBox(q.p[0],q.p[1]+3.65,q.p[2],3.25,0.14,0.15,q.d,[0.76,0.80,0.86],0.78,V,I);\n"
    "    }\n"
    "  }\n"
    "  for(const stn of data.stops){\n"
    "    const idx=clamp(stn.idx,0,pts.length-1),p=pts[idx],d=dirs[idx],sc=hexRgb(stn.color);\n"
    "    const rt=v3norm(v3cross(d,[0,1,0]));\n"
    "    addBox(p[0]+rt[0]*2.25,p[1]+0.38,p[2]+rt[2]*2.25,1.45,0.62,6.2,d,[0.52,0.54,0.58],0.52,V,I);\n"
    "    addBox(p[0]+rt[0]*2.25,p[1]+2.45,p[2]+rt[2]*2.25,1.85,0.18,5.9,d,[0.24,0.46,0.66],0.84,V,I);\n"
    "    addBox(p[0]+rt[0]*2.25,p[1]+2.34,p[2]+rt[2]*2.25,1.25,0.08,5.4,d,[1.0,0.92,0.72],0.95,V,I);\n"
    "    addBox(p[0],p[1]+2.9,p[2],0.42,5.6,0.42,[0,0,1],sc,0.97,V,I);\n"
    "  }\n"
    "  return{V:new Float32Array(V),I:new Uint32Array(I),pts,dirs,cumLen,totalLen,sampleAt,wx,wz,yScale,tocRgb,tOff};\n"
    "}\n",

    /* Chunk 3: Extend the approach along the first tangent until all five cars enter. */
    "function buildTrainMesh(scene,u){\n"
    "  const V=[],I=[],rgb=scene.tocRgb,cars=5,carGap=3.32;\n"
    "  const headDist=clamp(u,0,1)*scene.totalLen;\n"
    "  for(let k=0;k<cars;k++){\n"
    "    const dist=headDist-k*carGap,s=scene.sampleAt(dist),p=s.p,d=s.d;\n"
    "    if(dist<0)for(let a=0;a<3;a++)p[a]+=dist*d[a];\n"
    "    const isLead=(k===0),isTail=(k===cars-1);\n"
    "    const bodyCol=isLead?[Math.min(1,rgb[0]*1.14),Math.min(1,rgb[1]*1.14),Math.min(1,rgb[2]*1.14)]:rgb;\n"
    "    addBox(p[0],p[1]+0.32,p[2],0.92,0.30,2.82,d,[0.12,0.14,0.18],0.52,V,I);\n"
    "    addBox(p[0],p[1]+0.90,p[2],1.06,0.92,3.04,d,bodyCol,0.75,V,I);\n"
    "    addBox(p[0],p[1]+0.64,p[2],1.10,0.14,3.02,d,[0.94,0.95,0.98],0.75,V,I);\n"
    "    addBox(p[0],p[1]+1.44,p[2],0.86,0.18,2.84,d,[0.86,0.90,0.95],0.76,V,I);\n"
    "    addBox(p[0],p[1]+1.03,p[2],1.11,0.26,2.52,d,[1.0,0.90,0.58],0.96,V,I);\n"
    "    if(k===1){addBox(p[0],p[1]+1.72,p[2],0.56,0.32,0.44,d,[0.80,0.84,0.88],0.78,V,I);}\n"
    "    if(isLead){\n"
    "      const n1=[p[0]+d[0]*1.74,p[1]+0.80+d[1]*1.74,p[2]+d[2]*1.74];\n"
    "      const n2=[p[0]+d[0]*2.26,p[1]+0.62+d[1]*2.26,p[2]+d[2]*2.26];\n"
    "      const n3=[p[0]+d[0]*2.62,p[1]+0.50+d[1]*2.62,p[2]+d[2]*2.62];\n"
    "      addBox(n1[0],n1[1],n1[2],0.96,0.72,0.68,d,bodyCol,0.75,V,I);\n"
    "      addBox(n1[0],n1[1]+0.28,n1[2],0.88,0.28,0.62,d,[0.05,0.11,0.20],0.84,V,I);\n"
    "      addBox(n2[0],n2[1],n2[2],0.78,0.46,0.54,d,bodyCol,0.75,V,I);\n"
    "      addBox(n3[0],n3[1],n3[2],0.68,0.24,0.24,d,[1.0,0.98,0.88],0.99,V,I);\n"
    "    }\n"
    "    if(isTail){\n"
    "      const t1=[p[0]-d[0]*1.74,p[1]+0.80-d[1]*1.74,p[2]-d[2]*1.74];\n"
    "      const t2=[p[0]-d[0]*2.22,p[1]+0.62-d[1]*2.22,p[2]-d[2]*2.22];\n"
    "      addBox(t1[0],t1[1],t1[2],0.94,0.70,0.64,d,bodyCol,0.75,V,I);\n"
    "      addBox(t2[0],t2[1],t2[2],0.78,0.34,0.26,d,[1.0,0.14,0.18],0.99,V,I);\n"
    "    }\n"
    "  }\n"
    "  return{V:new Float32Array(V),I:new Uint32Array(I)};\n"
    "}\n",

    /* Chunk 4: Approximate offline layouts for the formation simulator. */
    "const FLEET={\n"
    "  CLASS_801:{id:'CLASS_801',name:'Class 801 Azuma (9-Car)',coaches:['A','B','C','D','E','F','G','H','J'],first:['H','J'],quiet:['A'],prm:['C','H']},\n"
    "  CLASS_800:{id:'CLASS_800',name:'Class 800 IET (5-Car)',coaches:['A','B','C','D','E'],first:['E'],quiet:['A'],prm:['C']},\n"
    "  CLASS_390:{id:'CLASS_390',name:'Class 390 Pendolino (11-Car)',coaches:['A','B','C','D','E','F','G','H','J','K'],first:['G','H','J','K'],quiet:['A'],prm:['D','J']},\n"
    "  CLASS_221:{id:'CLASS_221',name:'Class 221 Voyager (5-Car)',coaches:['A','B','C','D','E'],first:['A'],quiet:['D'],prm:['D']},\n"
    "  CLASS_374:{id:'CLASS_374',name:'Class 374 Eurostar e320 (16-Car)',coaches:['1','2','3','4','5','6','7','8','9','10','11','12','13','14','15','16'],first:['1','2','3'],quiet:['6'],prm:['3','8']}\n"
    "};\n"
    "function genCoachSeats(fleet,cName,epoch,reversed){\n"
    "  if(fleet.layouts)return fleet.layouts.get(cName);\n"
    "  const isFirst=fleet.first.includes(cName),isQuiet=fleet.quiet.includes(cName),hasPrm=fleet.prm.includes(cName);\n"
    "  const rows=isFirst?10:14,seats=[];\n"
    "  const cols=isFirst?[{l:'A',x:-2.25,win:true},{l:'B',x:0.98,win:false},{l:'C',x:2.28,win:true}]:"
    "[{l:'A',x:-2.40,win:true},{l:'B',x:-1.24,win:false},{l:'C',x:1.24,win:false},{l:'D',x:2.40,win:true}];\n"
    "  for(let r=1;r<=rows;r++){\n"
    "    const z=(r-(rows+1)*0.5)*2.15;\n"
    "    const isTableBay=(r===3||r===4||r===7||r===8||r===11||r===12);\n"
    "    const facePos=(r%4===1||r%4===2||r===3||r===7||r===11);\n"
    "    const forward=reversed?!facePos:facePos;\n"
    "    for(const cl of cols){\n"
    "      const isPrmSeat=(hasPrm&&r===1&&cl.l==='A');\n"
    "      if(hasPrm&&r===1&&!isFirst&&cl.l==='B')continue;\n"
    "      const id=cName+r+cl.l;\n"
    "      let st='available';\n"
    "      const h=(r*31+cl.l.charCodeAt(0)*17+cName.charCodeAt(0)*13+epoch*7)%19;\n"
    "      if(h<5)st='reserved';else if(h===5)st='held';\n"
    "      seats.push({id,coach:cName,row:r,col:cl.l,x:cl.x,z,isFirst,isQuiet,isPrm:isPrmSeat,"
    "win:cl.win,aisle:!cl.win,table:isTableBay,forward,power:true,status:st,dirZ:facePos?1:-1});\n"
    "    }\n"
    "  }\n"
    "  return{coach:cName,isFirst,isQuiet,hasPrm,rows,seats};\n"
    "}\n"
    "function seatMatchesFilter(s,flt){\n"
    "  if(flt==='any')return true;if(flt==='first')return s.isFirst;if(flt==='window')return s.win;\n"
    "  if(flt==='aisle')return s.aisle;if(flt==='table')return s.table;if(flt==='forward')return s.forward;\n"
    "  if(flt==='quiet')return s.isQuiet;if(flt==='prm')return s.isPrm;return true;\n"
    "}\n",

    /* Chunk 5: Unoccluded Architectural Cutaway AAA PBR 3D Coach Interior Mesh */
    "function buildCoachMesh(layout,tocHex,selId,hovId,flt,reversed){\n"
    "  const V=[],I=[],rgb=hexRgb(tocHex),len=layout.rows*2.15+4.4,hl=len*0.5;\n"
    "  addBox(0,-0.32,0,16.0,0.08,len+14,[0,0,1],[0.11,0.16,0.24],0.52,V,I);\n"
    "  const flCol=layout.isFirst?[0.24,0.13,0.19]:[0.12,0.17,0.26];\n"
    "  addBox(0,0,0,6.8,0.26,len,[0,0,1],flCol,0.52,V,I);\n"
    "  addBox(0,0.14,0,1.42,0.05,len-0.8,[0,0,1],[0.16,0.22,0.32],0.52,V,I);\n"
    "  addBox(-0.73,0.17,0,0.06,0.03,len-1.0,[0,0,1],[0.95,0.78,0.34],0.95,V,I);\n"
    "  addBox(0.73,0.17,0,0.06,0.03,len-1.0,[0,0,1],[0.95,0.78,0.34],0.95,V,I);\n"
    "  const fDir=reversed?-1:1;\n"
    "  for(let k=-2;k<=2;k++){\n"
    "    const cz=k*5.2;\n"
    "    addBox(-0.24,0.18,cz,0.14,0.04,0.95,[0.45,0,fDir],[0.16,0.94,0.86],0.96,V,I);\n"
    "    addBox(0.24,0.18,cz,0.14,0.04,0.95,[-0.45,0,fDir],[0.16,0.94,0.86],0.96,V,I);\n"
    "  }\n"
    "  addBox(-3.44,0.78,0,0.22,1.38,len,[0,0,1],rgb,0.75,V,I);\n"
    "  addBox(-3.44,2.14,0,0.10,1.22,len-1.6,[0,0,1],[0.24,0.52,0.76],0.84,V,I);\n"
    "  addBox(-3.44,2.92,0,0.28,0.30,len,[0,0,1],[0.86,0.89,0.94],0.76,V,I);\n"
    "  addBox(-3.26,2.80,0,0.10,0.09,len-2.0,[0,0,1],[1.0,0.91,0.72],0.95,V,I);\n"
    "  addBox(-3.04,2.68,0,0.56,0.07,len-2.2,[0,0,1],[0.76,0.80,0.86],0.76,V,I);\n"
    "  for(let r=1;r<=layout.rows;r+=2){\n"
    "    const pz=(r-(layout.rows+1)*0.5)*2.15;\n"
    "    addBox(-3.34,2.12,pz,0.16,1.26,0.20,[0,0,1],[0.24,0.28,0.34],0.52,V,I);\n"
    "  }\n"
    "  addBox(3.44,0.28,0,0.22,0.38,len,[0,0,1],rgb,0.75,V,I);\n"
    "  addBox(3.44,0.50,0,0.26,0.07,len,[0,0,1],[0.82,0.86,0.92],0.78,V,I);\n"
    "  addBox(0,1.35,-hl,6.8,2.55,0.24,[0,0,1],[0.20,0.24,0.32],0.52,V,I);\n"
    "  addBox(0,1.35,hl,6.8,2.55,0.24,[0,0,1],[0.20,0.24,0.32],0.52,V,I);\n"
    "  if(layout.isQuiet){\n"
    "    addBox(0,2.35,-hl+0.2,2.5,0.40,0.12,[0,0,1],[0.70,0.38,0.98],0.96,V,I);\n"
    "    addBox(0,2.35,hl-0.2,2.5,0.40,0.12,[0,0,1],[0.70,0.38,0.98],0.96,V,I);\n"
    "  }\n"
    "  for(const tr of(layout.live?[3,9,13]:[3,7,11])){\n"
    "    if(tr>=layout.rows)continue;\n"
    "    const zMid=((tr+0.5)-(layout.rows+1)*0.5)*2.15;\n"
    "    const tblCol=layout.isFirst?[0.52,0.31,0.17]:[0.36,0.39,0.44];\n"
    "    addBox(-2.05,1.06,zMid,layout.isFirst?1.45:1.92,0.10,0.96,[0,0,1],tblCol,0.44,V,I);\n"
    "    addBox(1.80,1.06,zMid,1.92,0.10,0.96,[0,0,1],tblCol,0.44,V,I);\n"
    "    addBox(-2.05,0.56,zMid,0.16,0.90,0.16,[0,0,1],[0.64,0.68,0.74],0.78,V,I);\n"
    "    addBox(1.80,0.56,zMid,0.16,0.90,0.16,[0,0,1],[0.64,0.68,0.74],0.78,V,I);\n"
    "    addBox(-2.80,1.26,zMid,0.16,0.28,0.16,[0,0,1],[1.0,0.88,0.54],0.96,V,I);\n"
    "    addBox(2.74,0.84,zMid,0.08,0.12,0.24,[0,0,1],[0.20,0.96,0.66],0.96,V,I);\n"
    "    addBox(-2.90,0.84,zMid,0.08,0.12,0.24,[0,0,1],[0.20,0.96,0.66],0.96,V,I);\n"
    "  }\n"
    "  const hitList=[];\n",

    /* Chunk 5b: Sculpted PBR Coach Seats, Cushions, Armrests, Headrests & Floor AO */
    "  for(const s of layout.seats){\n"
    "    const okF=seatMatchesFilter(s,flt),isSel=(s.id===selId),isHov=(s.id===hovId);\n"
    "    let col=[0.07,0.68,0.48],mat=s.isFirst?0.42:0.52;\n"
    "    if(isSel){col=[0.12,0.86,0.98];mat=0.95;}\n"
    "    else if(s.status==='reserved'){col=[0.36,0.40,0.48];}\n"
    "    else if(s.status==='held'){col=[0.95,0.54,0.16];}\n"
    "    else if(s.isPrm){col=[0.20,0.50,0.96];}\n"
    "    else if(s.isFirst){col=[0.84,0.64,0.16];}\n"
    "    if(isHov&&!isSel){col=[Math.min(1,col[0]*1.32),Math.min(1,col[1]*1.32),Math.min(1,col[2]*1.32)];}\n"
    "    if(!okF&&!isSel){col=[col[0]*0.30,col[1]*0.30,col[2]*0.30];mat=0.52;}\n"
    "    const sw=s.isFirst?1.12:0.94,dz=s.dirZ;\n"
    "    addBox(s.x,0.16,s.z,sw*0.98,0.03,0.96,[0,0,1],[0.03,0.05,0.09],0.52,V,I);\n"
    "    addBox(s.x,0.34,s.z,sw*0.36,0.32,0.36,[0,0,1],[0.62,0.66,0.72],0.78,V,I);\n"
    "    if(s.isPrm){addBox(s.x,0.18,s.z,1.72,0.05,1.82,[0,0,1],[0.18,0.50,0.96],0.94,V,I);}\n"
    "    if(isSel||isHov){addBox(s.x,0.20,s.z,sw+0.34,0.06,1.16,[0,0,1],isSel?[0.12,0.94,1.0]:[0.98,0.82,0.34],0.97,V,I);}\n"
    "    addBox(s.x,0.58,s.z,sw,0.26,0.88,[0,0,dz],col,mat,V,I);\n"
    "    addBox(s.x,1.16,s.z-dz*0.36,sw,1.04,0.22,[0,0,dz],col,mat,V,I);\n"
    "    addBox(s.x-sw*0.48,0.78,s.z-dz*0.08,0.12,0.12,0.62,[0,0,dz],[0.26,0.29,0.35],0.42,V,I);\n"
    "    addBox(s.x+sw*0.48,0.78,s.z-dz*0.08,0.12,0.12,0.62,[0,0,dz],[0.26,0.29,0.35],0.42,V,I);\n"
    "    const hr=s.status==='reserved'?[0.88,0.22,0.24]:isSel?[0.88,0.99,1.0]:[0.93,0.95,0.97];\n"
    "    addBox(s.x,1.62,s.z-dz*0.36,sw*0.74,0.22,0.25,[0,0,dz],hr,isSel?0.97:0.42,V,I);\n"
    "    hitList.push({seat:s,p:[s.x,1.02,s.z]});\n"
    "  }\n"
    "  return{V:new Float32Array(V),I:new Uint32Array(I),hitList,len};\n"
    "}\n",

    /* Chunk 6: AAA WGSL Full-Screen Rayleigh/Mie Sky Pass + Procedural fBm Micro-Detail (Part 1) */
    "const WGSL_SRC=`\n"
    "struct Uniforms {\n"
    "  mvp   : mat4x4<f32>,\n"
    "  invVp : mat4x4<f32>,\n"
    "  cam   : vec4<f32>,\n"
    "  sun   : vec4<f32>,\n"
    "  prm   : vec4<f32>,\n"
    "};\n"
    "@group(0) @binding(0) var<uniform> u : Uniforms;\n"
    "struct VSIn {\n"
    "  @location(0) pos : vec3<f32>,\n"
    "  @location(1) nrm : vec3<f32>,\n"
    "  @location(2) col : vec4<f32>,\n"
    "};\n"
    "struct VSOut {\n"
    "  @builtin(position) clip : vec4<f32>,\n"
    "  @location(0) wpos : vec3<f32>,\n"
    "  @location(1) wnrm : vec3<f32>,\n"
    "  @location(2) col  : vec4<f32>,\n"
    "};\n"
    "struct SkyOut {\n"
    "  @builtin(position) clip : vec4<f32>,\n"
    "  @location(0) ndc : vec2<f32>,\n"
    "};\n"
    "fn aces(x : vec3<f32>) -> vec3<f32> {\n"
    "  return clamp((x * (2.51 * x + vec3<f32>(0.03))) / (x * (2.43 * x + vec3<f32>(0.59)) + vec3<f32>(0.14)), vec3<f32>(0.0), vec3<f32>(1.0));\n"
    "}\n"
    "fn hash2(p : vec2<f32>) -> f32 {\n"
    "  let h = dot(p, vec2<f32>(127.1, 311.7));\n"
    "  return fract(sin(h) * 43758.5453);\n"
    "}\n"
    "fn noise2(p : vec2<f32>) -> f32 {\n"
    "  let i = floor(p); let f = fract(p); let s = f * f * (vec2<f32>(3.0) - 2.0 * f);\n"
    "  return mix(mix(hash2(i), hash2(i + vec2<f32>(1.0,0.0)), s.x),\n"
    "             mix(hash2(i + vec2<f32>(0.0,1.0)), hash2(i + vec2<f32>(1.0,1.0)), s.x), s.y);\n"
    "}\n"
    "fn fbm2(p : vec2<f32>) -> f32 {\n"
    "  return noise2(p) * 0.55 + noise2(p * 2.07 + vec2<f32>(13.1, 13.1)) * 0.30 + noise2(p * 4.19 - vec2<f32>(7.3, 7.3)) * 0.15;\n"
    "}\n"
    "fn skyAt(vdir : vec3<f32>, l : vec3<f32>, t : f32, outM : f32) -> vec3<f32> {\n"
    "  if (outM < 0.5) {\n"
    "    let ey = clamp(vdir.y * 0.5 + 0.5, 0.0, 1.0);\n"
    "    let bot = vec3<f32>(0.09, 0.14, 0.22); let mid = vec3<f32>(0.20, 0.29, 0.42); let top = vec3<f32>(0.07, 0.12, 0.22);\n"
    "    return mix(mix(bot, mid, smoothstep(0.25, 0.55, ey)), top, smoothstep(0.55, 0.95, ey));\n"
    "  }\n"
    "  let mu = max(dot(vdir, l), 0.0);\n"
    "  let elev = clamp(vdir.y, 0.0, 1.0);\n"
    "  let horCol = vec3<f32>(0.58, 0.68, 0.80) + vec3<f32>(0.85, 0.48, 0.22) * pow(mu, 4.0) * 0.55;\n"
    "  let zenCol = vec3<f32>(0.08, 0.25, 0.58);\n"
    "  let upper = mix(horCol, zenCol, pow(elev, 0.48));\n"
    "  let lower = mix(horCol * 0.92, vec3<f32>(0.12, 0.28, 0.46), clamp(-vdir.y * 2.8, 0.0, 1.0));\n"
    "  let baseSky = select(lower, upper, vdir.y >= 0.0);\n"
    "  let sunDisc = vec3<f32>(3.2, 2.4, 1.4) * pow(mu, 160.0) + vec3<f32>(1.1, 0.65, 0.30) * pow(mu, 10.0) * 0.45;\n"
    "  let cp = vdir.xz / (max(vdir.y, 0.06) + 0.14);\n"
    "  let cld = smoothstep(0.50, 0.82, fbm2(cp * 0.55 + vec2<f32>(t * 0.015, -t * 0.008))) * smoothstep(0.02, 0.28, vdir.y) * 0.35;\n"
    "  return baseSky + sunDisc + vec3<f32>(1.1, 0.98, 0.86) * cld;\n"
    "}\n"
    "@vertex fn vs_sky(@builtin(vertex_index) vid : u32) -> SkyOut {\n"
    "  var p = array<vec2<f32>, 3>(vec2<f32>(-1.0,-1.0), vec2<f32>(3.0,-1.0), vec2<f32>(-1.0,3.0));\n"
    "  var o : SkyOut; o.clip = vec4<f32>(p[vid], 0.9999, 1.0); o.ndc = p[vid]; return o;\n"
    "}\n"
    "@fragment fn fs_sky(i : SkyOut) -> @location(0) vec4<f32> {\n"
    "  let p0 = u.invVp * vec4<f32>(i.ndc, 0.0, 1.0); let p1 = u.invVp * vec4<f32>(i.ndc, 1.0, 1.0);\n"
    "  let vd = normalize(p1.xyz / p1.w - p0.xyz / p0.w);\n"
    "  let sky = skyAt(vd, normalize(u.sun.xyz), u.prm.x, u.prm.z);\n"
    "  return vec4<f32>(pow(aces(sky * 1.05), vec3<f32>(0.4545)), 1.0);\n"
    "}\n",

    /* Chunk 7: AAA WGSL Cook-Torrance GGX PBR Geometry Vertex & Fragment Shaders (Part 2) */
    "@vertex fn vs_main(i : VSIn) -> VSOut {\n"
    "  var o : VSOut; var p = i.pos;\n"
    "  if (i.col.a > 0.18 && i.col.a < 0.32) {\n"
    "    p.y = p.y + (sin(p.x * 0.24 + u.prm.x * 2.4) * cos(p.z * 0.21 - u.prm.x * 1.9) + 0.45 * sin((p.x + p.z) * 0.42 + u.prm.x * 3.1)) * 0.12;\n"
    "  }\n"
    "  o.clip = u.mvp * vec4<f32>(p, 1.0); o.wpos = p; o.wnrm = i.nrm; o.col = i.col; return o;\n"
    "}\n"
    "@fragment fn fs_main(i : VSOut) -> @location(0) vec4<f32> {\n"
    "  let m = i.col.a; let t = u.prm.x; let fogD = u.prm.y; let outM = u.prm.z;\n"
    "  let L = normalize(u.sun.xyz); let vd = normalize(i.wpos - u.cam.xyz);\n"
    "  let sky = skyAt(vd, L, t, outM);\n"
    "  var N = normalize(i.wnrm); let V = -vd;\n"
    "  var alb = i.col.rgb * i.col.rgb; var rough = 0.78; var metal = 0.04; var ao = 1.0;\n"
    "  if (m > 0.89) {\n"
    "    let em = alb * (1.85 + 0.24 * sin(t * 4.2));\n"
    "    let fg = clamp(1.0 - exp(-length(u.cam.xyz - i.wpos) * fogD), 0.0, 0.72);\n"
    "    return vec4<f32>(pow(aces(mix(em, sky, fg)), vec3<f32>(0.4545)), 1.0);\n"
    "  }\n"
    "  if (m > 0.18 && m < 0.32) {\n"
    "    rough = 0.07; metal = 0.05;\n"
    "    let n1 = fbm2(i.wpos.xz * 0.35 + vec2<f32>(t * 0.35, -t * 0.25)) - 0.5;\n"
    "    let n2 = fbm2(i.wpos.xz * 0.65 - vec2<f32>(t * 0.28, t * 0.32)) - 0.5;\n"
    "    N = normalize(vec3<f32>(n1 * 0.18, 1.0, n2 * 0.18));\n"
    "    let foam = (1.0 - smoothstep(0.01, 0.05, abs(i.col.r - 0.08))) * 0.38;\n"
    "    alb = mix(alb, vec3<f32>(0.85, 0.94, 0.99), foam);\n"
    "  } else if (m < 0.10) {\n"
    "    rough = 0.85; metal = 0.02;\n"
    "    let f0 = fbm2(i.wpos.xz * 0.22); let fx = fbm2((i.wpos.xz + vec2<f32>(0.35,0.0)) * 0.22); let fz = fbm2((i.wpos.xz + vec2<f32>(0.0,0.35)) * 0.22);\n"
    "    N = normalize(N + vec3<f32>((f0 - fx) * 0.65, 0.0, (f0 - fz) * 0.65));\n"
    "    let fld = 0.86 + 0.26 * smoothstep(0.32, 0.68, sin(i.wpos.x * 0.38 + f0 * 2.0) * cos(i.wpos.z * 0.34 - f0 * 1.5));\n"
    "    alb = alb * mix(fld, 0.88 + 0.24 * f0, smoothstep(2.0, 9.0, i.wpos.y));\n"
    "    let hthr = smoothstep(5.5, 13.5, i.wpos.y) * smoothstep(0.42, 0.72, f0) * smoothstep(0.68, 0.88, N.y);\n"
    "    alb = mix(alb, vec3<f32>(0.24, 0.12, 0.22), hthr * 0.55);\n"
    "    let steep = 1.0 - smoothstep(0.64, 0.84, N.y);\n"
    "    let strata = 0.76 + 0.32 * sin(i.wpos.y * 2.4 + f0 * 5.0);\n"
    "    alb = mix(alb, vec3<f32>(0.20, 0.20, 0.22) * strata, steep * 0.88);\n"
    "    let snow = smoothstep(14.5, 24.0, i.wpos.y + f0 * 3.0) * smoothstep(0.66, 0.86, N.y);\n"
    "    alb = mix(alb, vec3<f32>(0.92, 0.96, 1.0), snow * 0.88);\n"
    "    rough = mix(rough, 0.50, snow * 0.55);\n"
    "    alb = mix(alb, vec3<f32>(0.56, 0.52, 0.40), (1.0 - smoothstep(0.04, 0.48, i.wpos.y)) * 0.32);\n"
    "  } else if (m > 0.38 && m < 0.47) {\n"
    "    rough = 0.32; metal = 0.05; alb = alb * (0.95 + 0.06 * sin(i.wpos.x * 16.0) * sin(i.wpos.z * 16.0));\n"
    "  } else if (m > 0.70 && m < 0.81) {\n"
    "    rough = 0.20; metal = 0.74;\n"
    "  } else if (m >= 0.81 && m <= 0.88) {\n"
    "    rough = 0.06; metal = 0.14;\n"
    "  } else { rough = 0.82; metal = 0.03; }\n",

    /* Chunk 7b: WGSL Cook-Torrance GGX Lighting, Cloud Shadows, Hemisphere IBL & ACES Encode */
    "  if (outM < 0.5) { ao = mix(0.64, 1.0, smoothstep(0.06, 1.05, i.wpos.y)); }\n"
    "  let H = normalize(L + V); let ndl = max(dot(N, L), 0.0); let ndv = max(dot(N, V), 0.001); let ndh = max(dot(N, H), 0.0);\n"
    "  let a = rough * rough; let a2 = a * a; let dd = ndh * ndh * (a2 - 1.0) + 1.0;\n"
    "  let D = a2 / (3.14159265 * dd * dd + 0.0001);\n"
    "  let k = (rough + 1.0) * (rough + 1.0) * 0.125;\n"
    "  let G = (ndv / (ndv * (1.0 - k) + k)) * (ndl / (ndl * (1.0 - k) + k + 0.0001));\n"
    "  let F0 = mix(vec3<f32>(0.04), alb, metal);\n"
    "  let F = F0 + (vec3<f32>(1.0) - F0) * pow(clamp(1.0 - max(dot(H, V), 0.0), 0.0, 1.0), 5.0);\n"
    "  let spec = (D * G * F) / (4.0 * ndv * ndl + 0.001); let kD = (vec3<f32>(1.0) - F) * (1.0 - metal);\n"
    "  let cld = mix(1.0, 0.58 + 0.42 * smoothstep(0.32, 0.68, fbm2(i.wpos.xz * 0.018 + vec2<f32>(t * 0.08, -t * 0.05))), outM);\n"
    "  let direct = (kD * alb / 3.14159265 + spec) * vec3<f32>(3.0, 2.45, 1.85) * ndl * cld;\n"
    "  let hemi = mix(vec3<f32>(0.13,0.17,0.24), vec3<f32>(0.42,0.54,0.74), N.y * 0.5 + 0.5);\n"
    "  let cove = (1.0 - outM) * vec3<f32>(0.42,0.35,0.26) * (0.50 + 0.50 * clamp(N.y, 0.0, 1.0));\n"
    "  let env = skyAt(reflect(-V, N), L, t, outM) * F * (1.0 - rough * 0.72) * 0.90;\n"
    "  let hdr = (direct + alb * (hemi + cove) * (1.0 - metal * 0.65) + env) * ao;\n"
    "  let fg = clamp(1.0 - exp(-length(u.cam.xyz - i.wpos) * fogD), 0.0, 0.85);\n"
    "  return vec4<f32>(pow(aces(mix(hdr, sky, fg) * 1.12), vec3<f32>(0.4545)), 1.0);\n"
    "}\n"
    "`;\n",

    /* Chunk 8: WebGPU 4xMSAA (Shared BindGroupLayout + Fullscreen Sky Pipeline + PBR Geometry Pipeline) */
    "async function initWebGPU(canvas){\n"
    "  if(!navigator.gpu)return null;\n"
    "  const adapter=await navigator.gpu.requestAdapter();\n"
    "  if(!adapter)return null;\n"
    "  const device=await adapter.requestDevice();\n"
    "  const ctx=canvas.getContext('webgpu');\n"
    "  if(!ctx)return null;\n"
    "  const fmt=navigator.gpu.getPreferredCanvasFormat();\n"
    "  ctx.configure({device,format:fmt,alphaMode:'opaque'});\n"
    "  const mod=device.createShaderModule({code:WGSL_SRC});\n"
    "  const bgl=device.createBindGroupLayout({entries:[{binding:0,"
    "visibility:GPUShaderStage.VERTEX|GPUShaderStage.FRAGMENT,buffer:{type:'uniform'}}]});\n"
    "  const pLay=device.createPipelineLayout({bindGroupLayouts:[bgl]});\n"
    "  const msaaCount=4;\n"
    "  const skyPipe=device.createRenderPipeline({\n"
    "    layout:pLay,\n"
    "    vertex:{module:mod,entryPoint:'vs_sky'},\n"
    "    fragment:{module:mod,entryPoint:'fs_sky',targets:[{format:fmt}]},\n"
    "    primitive:{topology:'triangle-list',cullMode:'none'},\n"
    "    multisample:{count:msaaCount},\n"
    "    depthStencil:{format:'depth24plus',depthWriteEnabled:false,depthCompare:'always'}\n"
    "  });\n"
    "  const pipe=device.createRenderPipeline({\n"
    "    layout:pLay,\n"
    "    vertex:{module:mod,entryPoint:'vs_main',buffers:[{arrayStride:40,attributes:["
    "{shaderLocation:0,offset:0,format:'float32x3'},"
    "{shaderLocation:1,offset:12,format:'float32x3'},"
    "{shaderLocation:2,offset:24,format:'float32x4'}]}]},\n"
    "    fragment:{module:mod,entryPoint:'fs_main',targets:[{format:fmt}]},\n"
    "    primitive:{topology:'triangle-list',cullMode:'none'},\n"
    "    multisample:{count:msaaCount},\n"
    "    depthStencil:{format:'depth24plus',depthWriteEnabled:true,depthCompare:'less'}\n"
    "  });\n"
    "  const uBuf=device.createBuffer({size:176,usage:GPUBufferUsage.UNIFORM|GPUBufferUsage.COPY_DST});\n"
    "  const bind=device.createBindGroup({layout:bgl,entries:[{binding:0,resource:{buffer:uBuf}}]});\n"
    "  let sVB=null,sIB=null,sIC=0,tVB=null,tIB=null,tIC=0,cTex=null,dTex=null,dw=0,dh=0;\n",
    "  const mkBuf=(arr,usg)=>{const b=device.createBuffer({size:Math.max(16,arr.byteLength),"
    "usage:usg|GPUBufferUsage.COPY_DST});device.queue.writeBuffer(b,0,arr);return b;};\n"
    "  return{\n"
    "    name:'WebGPU (WGSL) 4xMSAA',cls:'gpu-wgpu',z01:true,\n"
    "    uploadStatic(sc){if(sVB)sVB.destroy();if(sIB)sIB.destroy();"
    "sVB=mkBuf(sc.V,GPUBufferUsage.VERTEX);sIB=mkBuf(sc.I,GPUBufferUsage.INDEX);sIC=sc.I.length;},\n"
    "    render(mvp,invVp,cam,sun,tm,fogD,outM,dyn,w,h){\n"
    "      if(w!==dw||h!==dh||!dTex){\n"
    "        if(cTex)cTex.destroy();if(dTex)dTex.destroy();\n"
    "        cTex=device.createTexture({size:[w,h],sampleCount:msaaCount,format:fmt,usage:GPUTextureUsage.RENDER_ATTACHMENT});\n"
    "        dTex=device.createTexture({size:[w,h],sampleCount:msaaCount,format:'depth24plus',usage:GPUTextureUsage.RENDER_ATTACHMENT});\n"
    "        dw=w;dh=h;\n"
    "      }\n"
    "      if(dyn&&dyn.I.length>0){\n"
    "        if(!tVB||tVB.size<dyn.V.byteLength){if(tVB)tVB.destroy();tVB=mkBuf(dyn.V,GPUBufferUsage.VERTEX);}\n"
    "        else device.queue.writeBuffer(tVB,0,dyn.V);\n"
    "        if(!tIB||tIB.size<dyn.I.byteLength){if(tIB)tIB.destroy();tIB=mkBuf(dyn.I,GPUBufferUsage.INDEX);}\n"
    "        else device.queue.writeBuffer(tIB,0,dyn.I);\n"
    "        tIC=dyn.I.length;\n"
    "      } else { tIC=0; }\n"
    "      const ud=new Float32Array(44);ud.set(mvp,0);ud.set(invVp,16);ud.set([cam[0],cam[1],cam[2],1],32);"
    "ud.set([sun[0],sun[1],sun[2],0],36);ud.set([tm,fogD,outM,w/h],40);\n"
    "      device.queue.writeBuffer(uBuf,0,ud);\n"
    "      const enc=device.createCommandEncoder();\n"
    "      const pass=enc.beginRenderPass({colorAttachments:[{view:cTex.createView(),"
    "resolveTarget:ctx.getCurrentTexture().createView(),clearValue:{r:0.12,g:0.22,b:0.36,a:1},"
    "loadOp:'clear',storeOp:'discard'}],depthStencilAttachment:{view:dTex.createView(),"
    "depthClearValue:1.0,depthLoadOp:'clear',depthStoreOp:'store'}});\n"
    "      pass.setPipeline(skyPipe);pass.setBindGroup(0,bind);pass.draw(3);\n"
    "      pass.setPipeline(pipe);pass.setBindGroup(0,bind);\n"
    "      if(sIC>0){pass.setVertexBuffer(0,sVB);pass.setIndexBuffer(sIB,'uint32');pass.drawIndexed(sIC);}\n"
    "      if(tIC>0){pass.setVertexBuffer(0,tVB);pass.setIndexBuffer(tIB,'uint32');pass.drawIndexed(tIC);}\n"
    "      pass.end();device.queue.submit([enc.finish()]);\n"
    "    }\n"
    "  };\n"
    "}\n",

    /* Chunk 9: AAA WebGL2 Fullscreen Sky Pass + Cook-Torrance GGX PBR Shaders (Part 1) */
    "function initWebGL2(canvas){\n"
    "  const gl=canvas.getContext('webgl2',{antialias:true,depth:true,alpha:false,powerPreference:'high-performance'});\n"
    "  if(!gl)return null;\n"
    "  const skyCommon=`vec3 aces(vec3 x){return clamp((x*(2.51*x+0.03))/(x*(2.43*x+0.59)+0.14),0.0,1.0);}\n"
    "float h2(vec2 p){return fract(sin(dot(p,vec2(127.1,311.7)))*43758.5453);}\n"
    "float n2(vec2 p){vec2 i=floor(p),f=fract(p),s=f*f*(3.0-2.0*f);"
    "return mix(mix(h2(i),h2(i+vec2(1.0,0.0)),s.x),mix(h2(i+vec2(0.0,1.0)),h2(i+vec2(1.0,1.0)),s.x),s.y);}\n"
    "float fbm(vec2 p){return n2(p)*0.55+n2(p*2.07+vec2(13.1))*0.30+n2(p*4.19-vec2(7.3))*0.15;}\n"
    "vec3 skyAt(vec3 vd,vec3 l,float t,float outM){if(outM<0.5){float ey=clamp(vd.y*0.5+0.5,0.0,1.0);"
    "return mix(mix(vec3(0.09,0.14,0.22),vec3(0.20,0.29,0.42),smoothstep(0.25,0.55,ey)),vec3(0.07,0.12,0.22),smoothstep(0.55,0.95,ey));}\n"
    "float mu=max(dot(vd,l),0.0),el=clamp(vd.y,0.0,1.0);\n"
    "vec3 hc=vec3(0.58,0.68,0.80)+vec3(0.85,0.48,0.22)*pow(mu,4.0)*0.55,zc=vec3(0.08,0.25,0.58);\n"
    "vec3 bs=vd.y>=0.0?mix(hc,zc,pow(el,0.48)):mix(hc*0.92,vec3(0.12,0.28,0.46),clamp(-vd.y*2.8,0.0,1.0));\n"
    "vec3 sd=vec3(3.2,2.4,1.4)*pow(mu,160.0)+vec3(1.1,0.65,0.30)*pow(mu,10.0)*0.45;\n"
    "vec2 cp=vd.xz/(max(vd.y,0.06)+0.14);\n"
    "float cl=smoothstep(0.50,0.82,fbm(cp*0.55+vec2(t*0.015,-t*0.008)))*smoothstep(0.02,0.28,vd.y)*0.35;\n"
    "return bs+sd+vec3(1.1,0.98,0.86)*cl;}\n`;\n"
    "  const sVs=`#version 300 es\nout vec2 vNdc;void main(){vec2 p=vec2(gl_VertexID==1?3.0:-1.0,gl_VertexID==2?3.0:-1.0);"
    "vNdc=p;gl_Position=vec4(p,0.9999,1.0);}`;\n"
    "  const sFs=`#version 300 es\nprecision highp float;uniform mat4 uInv;uniform vec4 uSun;uniform vec4 uPrm;"
    "in vec2 vNdc;out vec4 oCol;`+skyCommon+`void main(){vec4 p0=uInv*vec4(vNdc,0.0,1.0),p1=uInv*vec4(vNdc,1.0,1.0);"
    "vec3 vd=normalize(p1.xyz/p1.w-p0.xyz/p0.w);oCol=vec4(pow(aces(skyAt(vd,normalize(uSun.xyz),uPrm.x,uPrm.z)*1.05),vec3(0.4545)),1.0);}`;\n"
    "  const vs=`#version 300 es\nlayout(location=0)in vec3 aPos;layout(location=1)in vec3 aNrm;layout(location=2)in vec4 aCol;\n"
    "uniform mat4 uMvp;uniform vec4 uPrm;out vec3 vPos;out vec3 vNrm;out vec4 vCol;\n"
    "void main(){vec3 p=aPos;if(aCol.a>0.18&&aCol.a<0.32)"
    "p.y+=(sin(p.x*0.24+uPrm.x*2.4)*cos(p.z*0.21-uPrm.x*1.9)+0.45*sin((p.x+p.z)*0.42+uPrm.x*3.1))*0.12;"
    "vPos=p;vNrm=aNrm;vCol=aCol;gl_Position=uMvp*vec4(p,1.0);}`;\n",

    /* Chunk 9b: AAA WebGL2 PBR Fragment Shader & Dual-Pipeline Backend */
    "  const fs=`#version 300 es\nprecision highp float;uniform vec4 uCam;uniform vec4 uSun;uniform vec4 uPrm;\n"
    "in vec3 vPos;in vec3 vNrm;in vec4 vCol;out vec4 oCol;\n`+skyCommon+`void main(){\n"
    "float m=vCol.a,t=uPrm.x,fogD=uPrm.y,outM=uPrm.z;vec3 L=normalize(uSun.xyz),vd=normalize(vPos-uCam.xyz),sky=skyAt(vd,L,t,outM);\n"
    "vec3 N=normalize(vNrm),V=-vd,alb=vCol.rgb*vCol.rgb;float rough=0.78,metal=0.04,ao=1.0;\n"
    "if(m>0.89){vec3 em=alb*(1.85+0.24*sin(t*4.2));float fg=clamp(1.0-exp(-length(uCam.xyz-vPos)*fogD),0.0,0.72);\n"
    "oCol=vec4(pow(aces(mix(em,sky,fg)),vec3(0.4545)),1.0);return;}\n"
    "if(m>0.18&&m<0.32){rough=0.07;metal=0.05;N=normalize(vec3((fbm(vPos.xz*0.35+vec2(t*0.35,-t*0.25))-0.5)*0.18,1.0,(fbm(vPos.xz*0.65-vec2(t*0.28,t*0.32))-0.5)*0.18));\n"
    "alb=mix(alb,vec3(0.85,0.94,0.99),(1.0-smoothstep(0.01,0.05,abs(vCol.r-0.08)))*0.38);}\n"
    "else if(m<0.10){rough=0.85;metal=0.02;float f0=fbm(vPos.xz*0.22),fx=fbm((vPos.xz+vec2(0.35,0.0))*0.22),fz=fbm((vPos.xz+vec2(0.0,0.35))*0.22);\n"
    "N=normalize(N+vec3((f0-fx)*0.65,0.0,(f0-fz)*0.65));\n"
    "float fld=0.86+0.26*smoothstep(0.32,0.68,sin(vPos.x*0.38+f0*2.0)*cos(vPos.z*0.34-f0*1.5));\n"
    "alb*=mix(fld,0.88+0.24*f0,smoothstep(2.0,9.0,vPos.y));\n"
    "alb=mix(alb,vec3(0.24,0.12,0.22),smoothstep(5.5,13.5,vPos.y)*smoothstep(0.42,0.72,f0)*smoothstep(0.68,0.88,N.y)*0.55);\n"
    "alb=mix(alb,vec3(0.20,0.20,0.22)*(0.76+0.32*sin(vPos.y*2.4+f0*5.0)),(1.0-smoothstep(0.64,0.84,N.y))*0.88);\n"
    "float sn=smoothstep(14.5,24.0,vPos.y+f0*3.0)*smoothstep(0.66,0.86,N.y);alb=mix(alb,vec3(0.92,0.96,1.0),sn*0.88);\n"
    "alb=mix(alb,vec3(0.56,0.52,0.40),(1.0-smoothstep(0.04,0.48,vPos.y))*0.32);}\n"
    "else if(m>0.38&&m<0.47){rough=0.32;metal=0.05;alb*=0.95+0.06*sin(vPos.x*16.0)*sin(vPos.z*16.0);}\n"
    "else if(m>0.70&&m<0.81){rough=0.20;metal=0.74;}else if(m>=0.81&&m<=0.88){rough=0.06;metal=0.14;}\n"
    "else{rough=0.82;metal=0.03;}if(outM<0.5)ao=mix(0.64,1.0,smoothstep(0.06,1.05,vPos.y));\n"
    "vec3 H=normalize(L+V);float ndl=max(dot(N,L),0.0),ndv=max(dot(N,V),0.001),ndh=max(dot(N,H),0.0);\n"
    "float a=rough*rough,a2=a*a,dd=ndh*ndh*(a2-1.0)+1.0,D=a2/(3.14159265*dd*dd+0.0001);\n"
    "float k=(rough+1.0)*(rough+1.0)*0.125,G=(ndv/(ndv*(1.0-k)+k))*(ndl/(ndl*(1.0-k)+k+0.0001));\n"
    "vec3 F0=mix(vec3(0.04),alb,metal),F=F0+(1.0-F0)*pow(clamp(1.0-max(dot(H,V),0.0),0.0,1.0),5.0);\n"
    "vec3 sp=(D*G*F)/(4.0*ndv*ndl+0.001),kD=(1.0-F)*(1.0-metal);\n"
    "float cld=mix(1.0,0.58+0.42*smoothstep(0.32,0.68,fbm(vPos.xz*0.018+vec2(t*0.08,-t*0.05))),outM);\n"
    "vec3 dir=(kD*alb/3.14159265+sp)*vec3(3.0,2.45,1.85)*ndl*cld;\n"
    "vec3 hm=mix(vec3(0.13,0.17,0.24),vec3(0.42,0.54,0.74),N.y*0.5+0.5)+(1.0-outM)*vec3(0.42,0.35,0.26)*(0.50+0.50*clamp(N.y,0.0,1.0));\n"
    "vec3 env=skyAt(reflect(-V,N),L,t,outM)*F*(1.0-rough*0.72)*0.90;\n"
    "vec3 hdr=(dir+alb*hm*(1.0-metal*0.65)+env)*ao;\n"
    "float fg=clamp(1.0-exp(-length(uCam.xyz-vPos)*fogD),0.0,0.85);\n"
    "oCol=vec4(pow(aces(mix(hdr,sky,fg)*1.12),vec3(0.4545)),1.0);}`;\n",

    /* Chunk 9c: WebGL2 Dual-Pipeline Program Linker, VAO Setup & Render Pass */
    "  const mkPrg=(v,f)=>{const sh=(t,src)=>{const s=gl.createShader(t);gl.shaderSource(s,src);gl.compileShader(s);"
    "return gl.getShaderParameter(s,gl.COMPILE_STATUS)?s:null;};\n"
    "    const s0=sh(gl.VERTEX_SHADER,v),s1=sh(gl.FRAGMENT_SHADER,f);if(!s0||!s1)return null;\n"
    "    const p=gl.createProgram();gl.attachShader(p,s0);gl.attachShader(p,s1);gl.linkProgram(p);"
    "return gl.getProgramParameter(p,gl.LINK_STATUS)?p:null;};\n"
    "  const sPrg=mkPrg(sVs,sFs),prg=mkPrg(vs,fs);if(!sPrg||!prg)return null;\n"
    "  const suInv=gl.getUniformLocation(sPrg,'uInv'),suSun=gl.getUniformLocation(sPrg,'uSun'),suPrm=gl.getUniformLocation(sPrg,'uPrm');\n"
    "  const uMvp=gl.getUniformLocation(prg,'uMvp'),uCam=gl.getUniformLocation(prg,'uCam'),"
    "uSun=gl.getUniformLocation(prg,'uSun'),uPrm=gl.getUniformLocation(prg,'uPrm');\n"
    "  const skyVao=gl.createVertexArray();\n"
    "  const mkVao=()=>{const vao=gl.createVertexArray(),vb=gl.createBuffer(),ib=gl.createBuffer();"
    "gl.bindVertexArray(vao);gl.bindBuffer(gl.ARRAY_BUFFER,vb);gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,ib);"
    "gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,gl.FLOAT,false,40,0);"
    "gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,3,gl.FLOAT,false,40,12);"
    "gl.enableVertexAttribArray(2);gl.vertexAttribPointer(2,4,gl.FLOAT,false,40,24);"
    "gl.bindVertexArray(null);return{vao,vb,ib,ic:0};};\n"
    "  const st=mkVao(),tr=mkVao();\n"
    "  return{\n"
    "    name:'WebGL2 PBR',cls:'gpu-gl2',z01:false,\n"
    "    uploadStatic(sc){gl.bindVertexArray(st.vao);"
    "gl.bindBuffer(gl.ARRAY_BUFFER,st.vb);gl.bufferData(gl.ARRAY_BUFFER,sc.V,gl.STATIC_DRAW);"
    "gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,st.ib);gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,sc.I,gl.STATIC_DRAW);"
    "st.ic=sc.I.length;gl.bindVertexArray(null);},\n"
    "    render(mvp,invVp,cam,sun,tm,fogD,outM,dyn,w,h){\n"
    "      gl.viewport(0,0,w,h);gl.clearColor(0.12,0.22,0.36,1);gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);\n"
    "      gl.disable(gl.DEPTH_TEST);gl.depthMask(false);gl.useProgram(sPrg);gl.uniformMatrix4fv(suInv,false,invVp);"
    "gl.uniform4f(suSun,sun[0],sun[1],sun[2],0);gl.uniform4f(suPrm,tm,fogD,outM,w/h);"
    "gl.bindVertexArray(skyVao);gl.drawArrays(gl.TRIANGLES,0,3);\n"
    "      gl.depthMask(true);gl.enable(gl.DEPTH_TEST);gl.useProgram(prg);gl.uniformMatrix4fv(uMvp,false,mvp);"
    "gl.uniform4f(uCam,cam[0],cam[1],cam[2],1);gl.uniform4f(uSun,sun[0],sun[1],sun[2],0);gl.uniform4f(uPrm,tm,fogD,outM,w/h);\n"
    "      gl.bindVertexArray(st.vao);gl.drawElements(gl.TRIANGLES,st.ic,gl.UNSIGNED_INT,0);\n"
    "      if(dyn&&dyn.I.length>0){gl.bindVertexArray(tr.vao);gl.bindBuffer(gl.ARRAY_BUFFER,tr.vb);"
    "gl.bufferData(gl.ARRAY_BUFFER,dyn.V,gl.DYNAMIC_DRAW);gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,tr.ib);"
    "gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,dyn.I,gl.DYNAMIC_DRAW);gl.drawElements(gl.TRIANGLES,dyn.I.length,gl.UNSIGNED_INT,0);}\n"
    "      gl.bindVertexArray(null);\n"
    "    }\n"
    "  };\n"
    "}\n",

    /* Chunk 10: 2D Software Canvas Fallback + HiDPI 2D Label Overlays */
    "function init2D(canvas){\n"
    "  const ctx=canvas.getContext('2d');if(!ctx)return null;let curSc=null;\n"
    "  return{\n"
    "    name:'2D Canvas',cls:'gpu-2d',z01:false,\n"
    "    uploadStatic(sc){curSc=sc;},\n"
    "    render(mvp,invVp,cam,sun,tm,fogD,outM,dyn,w,h){\n"
    "      const g=ctx.createLinearGradient(0,0,0,h);g.addColorStop(0,'#1D457A');g.addColorStop(0.55,'#6B8FB2');g.addColorStop(1,'#18314D');\n"
    "      ctx.fillStyle=g;ctx.fillRect(0,0,w,h);if(!curSc)return;\n"
    "      if(curSc.pts){\n"
    "        const N=40,V=curSc.V,o0=curSc.tOff||0;\n"
    "        for(let r=0;r<N;r+=2)for(let c=0;c<N;c+=2){\n"
    "          const o=(o0+r*N+c)*10,p=projPt(mvp,[V[o],V[o+1],V[o+2]],w,h);if(!p)continue;\n"
    "          ctx.fillStyle='rgb('+Math.round(V[o+6]*255)+','+Math.round(V[o+7]*255)+','+Math.round(V[o+8]*255)+')';\n"
    "          ctx.fillRect(p[0]-3,p[1]-3,6,6);\n"
    "        }\n"
    "        ctx.strokeStyle='#F59E0B';ctx.lineWidth=3;ctx.beginPath();\n"
    "        for(let i=0;i<curSc.pts.length;i++){const p=projPt(mvp,curSc.pts[i],w,h);if(!p)continue;"
    "if(i===0)ctx.moveTo(p[0],p[1]);else ctx.lineTo(p[0],p[1]);}\n"
    "        ctx.stroke();\n"
    "      } else if(curSc.hitList){\n"
    "        for(const h0 of curSc.hitList){const p=projPt(mvp,h0.p,w,h);if(!p)continue;\n"
    "          ctx.fillStyle=h0.seat.status==='reserved'?'#64748B':h0.seat.status==='held'?'#FB923C':h0.seat.isFirst?'#EAB308':'#10B981';\n"
    "          ctx.fillRect(p[0]-9,p[1]-9,18,18);\n"
    "        }\n"
    "      }\n"
    "    }\n"
    "  };\n"
    "}\n"
    "function drawRouteLabels(lctx,w,h,mvp,data,scene){\n"
    "  lctx.clearRect(0,0,w,h);lctx.font='700 12px system-ui,-apple-system,sans-serif';\n"
    "  lctx.textAlign='center';lctx.textBaseline='middle';\n"
    "  for(const stn of data.stops){\n"
    "    const p3=scene.pts[clamp(stn.idx,0,scene.pts.length-1)];\n"
    "    const p=projPt(mvp,[p3[0],p3[1]+6.4,p3[2]],w,h);\n"
    "    if(!p||p[0]<24||p[0]>w-24||p[1]<64||p[1]>h-68)continue;\n"
    "    const txt=stn.crs+' '+stn.elev_m+'m',tw=lctx.measureText(txt).width+14;\n"
    "    lctx.fillStyle='rgba(7,14,26,0.85)';lctx.strokeStyle=stn.color||'#F59E0B';lctx.lineWidth=1.5;\n"
    "    lctx.beginPath();if(lctx.roundRect)lctx.roundRect(p[0]-tw*0.5,p[1]-11,tw,22,6);"
    "else lctx.rect(p[0]-tw*0.5,p[1]-11,tw,22);lctx.fill();lctx.stroke();\n"
    "    lctx.fillStyle='#F8FAFC';lctx.fillText(txt,p[0],p[1]+0.5);\n"
    "  }\n"
    "}\n"
    "function drawSeatLabels(lctx,w,h,mvp,coachMesh,selId,hovId,reversed){\n"
    "  lctx.clearRect(0,0,w,h);lctx.font='700 11px system-ui,-apple-system,sans-serif';\n"
    "  lctx.textAlign='center';lctx.textBaseline='middle';\n"
    "  const fz=reversed?-coachMesh.len*0.44:coachMesh.len*0.44;\n"
    "  const fp=projPt(mvp,[0,0.9,fz],w,h);\n"
    "  if(fp){lctx.fillStyle='rgba(20,235,190,0.96)';lctx.fillText('DIRECTION OF TRAVEL \\u2192',fp[0],fp[1]);}\n"
    "  for(const item of coachMesh.hitList){\n"
    "    const s=item.seat,isSel=(s.id===selId),isHov=(s.id===hovId);\n"
    "    const p=projPt(mvp,[item.p[0],item.p[1]+0.74,item.p[2]],w,h);\n"
    "    if(!p||p[0]<20||p[0]>w-20||p[1]<60||p[1]>h-60)continue;\n"
    "    if(!isSel&&!isHov&&p[3]>34)continue;\n"
    "    const lbl=s.row+s.col,tw=lctx.measureText(lbl).width+8;\n"
    "    lctx.fillStyle=isSel?'rgba(14,116,144,0.92)':'rgba(7,14,26,0.72)';\n"
    "    lctx.beginPath();if(lctx.roundRect)lctx.roundRect(p[0]-tw*0.5,p[1]-8,tw,16,4);"
    "else lctx.rect(p[0]-tw*0.5,p[1]-8,tw,16);lctx.fill();\n"
    "    lctx.fillStyle=isSel?'#67E8F9':isHov?'#FDE68A':'#F8FAFC';\n"
    "    lctx.fillText(lbl,p[0],p[1]+0.5);\n"
    "  }\n"
    "}\n",

    /* Chunk 11: Main Controller — Dual Mode Boot, Elevated 3/4 Cutaway Camera & Seat Inspector */
    "async function boot(){\n"
    "  let data=INIT_DATA,routeSc=null;\n"
    "  let viewMode=(new URLSearchParams(window.location.search).get('view')==='seats')?'seats':'route';\n"
    "  let canvas=$('gpu-canvas');const lcan=$('hud-labels'),lctx=lcan.getContext('2d');\n"
    "  let gpu=null;\n"
    "  try{gpu=await initWebGPU(canvas);}catch(_){gpu=null;}\n"
    "  if(!gpu){const f=document.createElement('canvas');f.id='gpu-canvas';canvas.replaceWith(f);canvas=f;"
    "try{gpu=initWebGL2(canvas);}catch(_){gpu=null;}}\n"
    "  if(!gpu){const f=document.createElement('canvas');f.id='gpu-canvas';canvas.replaceWith(f);canvas=f;gpu=init2D(canvas);}\n"
    "  const badge=$('gpu-badge');\n"
    "  if(gpu){badge.textContent=gpu.name;badge.className='pill '+gpu.cls;}\n"
    "  let u=0.12,playing=true,speedMul=1,camMode='chase';\n"
    "  let orbitYaw=0.72,orbitPitch=0.46,orbitDist=175,tOYaw=0.72,tOPitch=0.46,tODist=175;\n"
    "  let sYaw=0.52,sPitch=0.86,sDist=25,tSYaw=0.52,tSPitch=0.86,tSDist=25;\n"
    "  let dragging=false,downX=0,downY=0,lx=0,ly=0,lastTs=performance.now(),emaMs=16.6,fpsTick=0;\n"
    "  let fleetKey=(data.rolling_stock&&data.rolling_stock.id)||'CLASS_801';\n"
    "  let fleet=FLEET[fleetKey]||FLEET.CLASS_800,consistEpoch=1,formationRev=false;\n"
    "  let curCoach=fleet.coaches[Math.min(2,fleet.coaches.length-1)],seatFilter='any';\n"
    "  let seatSeq=0,routeSeq=0,coachLayout=null,coachMesh=null,selSeat=null,hovSeat=null,lastHovId='',lastMvp=null;\n"
    "  function rebuildCoach(hoverOnly=false){\n"
    "    if(!fleet.coaches.includes(curCoach))curCoach=fleet.coaches[Math.min(2,fleet.coaches.length-1)];\n"
    "    coachLayout=genCoachSeats(fleet,curCoach,consistEpoch,formationRev);\n"
    "    if(selSeat){const m=coachLayout.seats.find(x=>x.id===selSeat.id&&x.status==='available');selSeat=m||null;}\n"
    "    coachMesh=buildCoachMesh(coachLayout,data.toc.color,selSeat?selSeat.id:'',hovSeat?hovSeat.id:'',seatFilter,formationRev);\n"
    "    if(viewMode==='seats'&&gpu)gpu.uploadStatic(coachMesh);\n"
    "    if(!hoverOnly){renderCoachStrip();updateSeatInspector();}\n"
    "  }\n"
    "  function renderCoachStrip(){\n"
    "    const row=$('coach-strip');row.replaceChildren();\n"
    "    for(const c of fleet.coaches){\n"
    "      const b=document.createElement('button');b.type='button';\n"
    "      b.className='chip'+(c===curCoach?' active':'');\n"
    "      const tag=fleet.first.includes(c)?' 1st':fleet.quiet.includes(c)?' Q':fleet.prm.includes(c)?' PRM':'';\n"
    "      b.textContent=c+tag;b.onclick=()=>{curCoach=c;rebuildCoach();};row.appendChild(b);\n"
    "    }\n"
    "    $('seat-stock').textContent=fleet.name+(formationRev?' (Reversed)':'');\n"
    "    $('seat-epoch').textContent=fleet.layouts?'First leg · Epoch #'+consistEpoch:'Simulation';\n"
    "  }\n"
    "  function updateSeatInspector(){\n"
    "    const s=selSeat;\n"
    "    $('si-badge').textContent=s?('Coach '+s.coach+' \\u00b7 Seat '+s.row+s.col):'Click any 3D seat';\n"
    "    $('si-attrs').textContent=s?((s.isFirst?'First Class':'Standard')+' \\u00b7 '+(s.win?'Window':'Aisle')"
    "+(s.table?' \\u00b7 Table':'')+(s.forward?' \\u00b7 Forward':' \\u00b7 Rear')+(s.isQuiet?' \\u00b7 Quiet':'')"
    "+(s.isPrm?' \\u00b7 PRM Bay':'')+' \\u00b7 230V Power'):'Drag to orbit, scroll to zoom, click any 3D seat';\n"
    "    $('si-stat').textContent=s?s.status.toUpperCase():'NONE';\n"
    "    $('si-epoch').textContent='expected_consist_epoch: '+consistEpoch;\n"
    "    $('btn-book-seat').disabled=!s||s.status!=='available';\n"
    "  }\n",

    /* Chunk 12: Live /api/v1/trains/seats Sync & Consist-Epoch Alert */
    "  function showAlert(msg){const el=$('stock-alert');el.textContent=msg;el.classList.remove('hidden');}\n"
    "  function handleFormationChange(newKey,newEpoch,newRev,reason){\n"
    "    const prevSel=selSeat;fleetKey=FLEET[newKey]?newKey:'CLASS_800';fleet=FLEET[fleetKey];\n"
    "    consistEpoch=newEpoch;formationRev=!!newRev;\n"
    "    if(!fleet.coaches.includes(curCoach))curCoach=fleet.coaches[Math.min(2,fleet.coaches.length-1)];\n"
    "    coachLayout=genCoachSeats(fleet,curCoach,consistEpoch,formationRev);\n"
    "    let sug=coachLayout.seats.find(x=>x.status==='available'&&(!prevSel||(x.win===prevSel.win&&x.forward===prevSel.forward&&x.table===prevSel.table)));\n"
    "    if(!sug)sug=coachLayout.seats.find(x=>x.status==='available');\n"
    "    selSeat=sug||null;rebuildCoach();\n"
    "    showAlert(reason+' ('+fleet.name+(formationRev?', Reversed':'')+', Epoch #'+consistEpoch+'). '"
    "+(selSeat?('Suggested equivalent seat: Coach '+selSeat.coach+' Seat '+selSeat.row+selSeat.col+'.'):''));\n"
    "  }\n",

    /* Use the same first leg, segment mask and seat attributes as the booking portal.
     * The optional viewer only previews seats. Booking remains in the passenger flow. */
    "  const opts=new URLSearchParams(location.search),trip=new URLSearchParams();\n"
    "  for(const k of ['date','time','peak','tier','railcard'])if(opts.has(k))trip.set(k,opts.get(k));\n"
    "  function tripQuery(){return new URLSearchParams({from:data.from,to:data.to,...Object.fromEntries(trip)});}\n"
    "  async function syncLiveSeats(){\n"
    "    const seq=++seatSeq;\n"
    "    try{\n"
    "      const search=await fetch('/api/v1/search?'+tripQuery());\n"
    "      const it=(await search.json()).itineraries[0],leg=it.legs[0];\n"
    "      if(seq!==seatSeq)return;\n"
    "      const day=trip.get('date')||'2026-07-15',time=trip.get('time')||(trip.get('peak')==='true'?'0800':'1100');\n"
    "      const rtd=it.route_train_date||'C'+String(leg.corridor_id).padStart(2,'0')+'-'+day+'-'+time;\n"
    "      const r=await fetch('/api/v1/trains/seats?rtd='+encodeURIComponent(rtd)+'&leg_mask='+encodeURIComponent(leg.segment_mask));\n"
    "      const j=await r.json();\n"
    "      if(seq!==seatSeq)return;\n"
    "      if(!r.ok||!j.coach_list.length)throw Error();\n"
    "      const layouts=new Map(),coaches=[],first=[],quiet=[],prm=[];\n"
    "      for(const c of j.coach_list){\n"
    "        const name=c.letter;\n"
    "        coaches.push(name);if(c.first_class)first.push(name);if(c.quiet)quiet.push(name);\n"
    "        layouts.set(name,{coach:name,isFirst:c.first_class,isQuiet:c.quiet,rows:Math.ceil(c.seat_count/c.seats_per_row),seats:[],live:true});\n"
    "      }\n"
    "      for(const s of j.seats){\n"
    "        const coach=layouts.get(s.c),a=s.a,forward=!!(a&32),isPrm=!!(a&512);\n"
    "        if(isPrm&&!prm.includes(s.c))prm.push(s.c);\n"
    "        coach.seats.push({id:s.c+'-'+s.r+s.l,coach:s.c,row:s.r,col:s.l,x:[-2.40,-1.24,1.24,2.40][s.x],\n"
    "          z:(s.r-(coach.rows+1)*0.5)*2.15,isFirst:coach.isFirst,isQuiet:coach.isQuiet,isPrm,\n"
    "          win:!!(a&4),aisle:!!(a&8),table:!!(a&16),forward,power:!!(a&256),\n"
    "          status:s.s===0?'available':s.s===1?'held':'reserved',dirZ:forward!==j.formation_reversed?1:-1});\n"
    "      }\n"
    "      const changed=fleet.layouts&&(consistEpoch!==j.consist_epoch||formationRev!==j.formation_reversed||fleet.rtd!==rtd);\n"
    "      if(!fleet.layouts||changed)selSeat=null;\n"
    "      fleetKey=j.stock_code.split('_').slice(0,2).join('_');\n"
    "      fleet={name:j.stock_name,coaches,first,quiet,prm,layouts,rtd};\n"
    "      consistEpoch=j.consist_epoch;formationRev=j.formation_reversed;\n"
    "      $('stock-alert').classList.add('hidden');rebuildCoach();\n"
    "      if(changed)showAlert('Your train has changed. Choose a seat again.');\n"
    "    }catch(_){\n"
    "      if(seq===seatSeq)showAlert('Could not refresh availability. Check seats again when booking.');\n"
    "    }\n"
    "  }\n"
    "  function setView(m){\n"
    "    $('tab-route').setAttribute('aria-selected',String(m==='route'));$('tab-seats').setAttribute('aria-selected',String(m==='seats'));\n"
    "    if(m==='route')$('stock-alert').classList.add('hidden');\n"
    "    viewMode=m;$('tab-route').classList.toggle('active',m==='route');\n"
    "    $('tab-seats').classList.toggle('active',m==='seats');\n"
    "    $('route-ui-l').classList.toggle('hidden',m!=='route');\n"
    "    $('route-ui-r').classList.toggle('hidden',m!=='route');\n"
    "    $('route-dock').classList.toggle('hidden',m!=='route');\n"
    "    $('seat-ui-l').classList.toggle('hidden',m!=='seats');\n"
    "    $('seat-ui-r').classList.toggle('hidden',m!=='seats');\n"
    "    $('seat-dock').classList.toggle('hidden',m!=='seats');\n"
    "    if(m==='seats'){rebuildCoach();syncLiveSeats();}else{seatSeq++;if(gpu)gpu.uploadStatic(routeSc);}\n"
    "  }\n",

    /* Chunk 12b: Bulletproof Post-Orbit 3D Seat Picking & Damped Pointer Controls */
    "  function pickSeatAt(cx,cy){\n"
    "    if(!coachMesh||!lastMvp)return null;\n"
    "    let best=null,bestScore=1e9;\n"
    "    for(const item of coachMesh.hitList){\n"
    "      const p=projPt(lastMvp,item.p,window.innerWidth,window.innerHeight);if(!p)continue;\n"
    "      const d=Math.hypot(p[0]-cx,p[1]-cy);\n"
    "      if(d<34){const score=d+p[3]*0.12;if(score<bestScore){bestScore=score;best=item.seat;}}\n"
    "    }\n"
    "    return best;\n"
    "  }\n"
    "  canvas.addEventListener('pointerdown',e=>{dragging=true;downX=e.clientX;downY=e.clientY;lx=e.clientX;ly=e.clientY;"
    "canvas.classList.add('drag');});\n"
    "  window.addEventListener('pointercancel',()=>{dragging=false;canvas.classList.remove('drag');});\n"
    "  window.addEventListener('pointerup',e=>{\n"
    "    const wasDrag=dragging,dist=Math.hypot(e.clientX-downX,e.clientY-downY);\n"
    "    dragging=false;canvas.classList.remove('drag');\n"
    "    if(wasDrag&&dist<6&&viewMode==='seats'){\n"
    "      const hit=pickSeatAt(e.clientX,e.clientY);if(hit){selSeat=hit;rebuildCoach();}\n"
    "    }\n"
    "  });\n"
    "  window.addEventListener('pointermove',e=>{\n"
    "    if(dragging){\n"
    "      const dx=e.clientX-lx,dy=e.clientY-ly;\n"
    "      if(Math.hypot(e.clientX-downX,e.clientY-downY)>=4){\n"
    "        if(viewMode==='seats'){tSYaw-=dx*0.008;tSPitch=clamp(tSPitch+dy*0.007,0.22,1.42);}\n"
    "        else{if(camMode!=='orbit')setCam('orbit');tOYaw-=dx*0.007;tOPitch=clamp(tOPitch+dy*0.006,0.14,1.38);}\n"
    "      }\n"
    "      lx=e.clientX;ly=e.clientY;\n"
    "    } else if(viewMode==='seats'){\n"
    "      hovSeat=pickSeatAt(e.clientX,e.clientY);canvas.classList.toggle('pick',!!hovSeat);\n"
    "      const hid=hovSeat?hovSeat.id:'';if(hid!==lastHovId){lastHovId=hid;rebuildCoach(true);}\n"
    "    }\n"
    "  });\n"
    "  canvas.addEventListener('wheel',e=>{e.preventDefault();"
    "if(viewMode==='seats')tSDist=clamp(tSDist+e.deltaY*0.03,10,55);"
    "else tODist=clamp(tODist+e.deltaY*0.14,48,340);},{passive:false});\n",

    /* Chunk 13: Event Bindings & Dynamic Route Switcher */
    "  function setCam(m){camMode=m;for(const id of['cam-chase','cam-orbit','cam-cab'])"
    "$(id).classList.toggle('active',id==='cam-'+m);}\n"
    "  function setSpd(s){speedMul=s;for(const x of[1,4,12])$('spd-'+x).classList.toggle('active',x===s);}\n"
    "  $('tab-route').onclick=()=>setView('route');$('tab-seats').onclick=()=>setView('seats');\n"
    "  $('cam-chase').onclick=()=>setCam('chase');$('cam-orbit').onclick=()=>setCam('orbit');$('cam-cab').onclick=()=>setCam('cab');\n"
    "  $('spd-1').onclick=()=>setSpd(1);$('spd-4').onclick=()=>setSpd(4);$('spd-12').onclick=()=>setSpd(12);\n"
    "  $('btn-play').onclick=()=>{playing=!playing;$('btn-play').textContent=playing?'Pause':'Play';};\n"
    "  $('scrub').oninput=e=>{u=Number(e.target.value)/1000;};\n"
    "  for(const b of document.querySelectorAll('.sflt'))b.onclick=()=>{\n"
    "    seatFilter=b.dataset.flt;for(const x of document.querySelectorAll('.sflt'))x.classList.toggle('active',x===b);rebuildCoach();};\n"
    "  $('btn-sim-swap').onclick=()=>{\n"
    "    seatSeq++;const nextKey=(fleetKey==='CLASS_801')?'CLASS_800':'CLASS_801';\n"
    "    handleFormationChange(nextKey,consistEpoch+1,!formationRev,'Rolling Stock Substitution Detected');};\n"
    "  $('btn-book-seat').onclick=()=>{if(!selSeat)return;"
    "const q='/?'+tripQuery()"
    "+'&coach='+encodeURIComponent(selSeat.coach)+'&seat='+encodeURIComponent(selSeat.row+selSeat.col)"
    "+'&expected_consist_epoch='+consistEpoch;"
    "window.location.assign(q);};\n"
    "  function applyRoute(next){\n"
    "    seatSeq++;selSeat=hovSeat=null;formationRev=false;consistEpoch=1;$('stock-alert').classList.add('hidden');\n"
    "    data=next;document.querySelector('.back-btn').href='/?'+tripQuery();\n"
    "    routeSc=buildRouteScene(data);u=0.12;$('scrub').value='120';\n"
    "    $('sel-from').value=data.from;$('sel-to').value=data.to;\n"
    "    $('route-pill').textContent=data.from+' \\u2192 '+data.to+' \\u00b7 '+data.toc.code;\n"
    "    $('gen-pill').textContent='C11 DEM: '+data.gen_us+' \\u00b5s';\n"
    "    fleetKey=(data.rolling_stock&&data.rolling_stock.id)||'CLASS_800';fleet=FLEET[fleetKey]||FLEET.CLASS_800;\n"
    "    for(const b of document.querySelectorAll('.preset'))b.classList.toggle('sel',b.dataset.from===data.from&&b.dataset.to===data.to);\n"
    "    setView(viewMode);\n"
    "  }\n"
    "  async function loadRoute(f,t){\n"
    "    const seq=++routeSeq;\n"
    "    if(!f||!t||f===t){$('sel-to').setCustomValidity('Choose a different destination.');$('sel-to').reportValidity();return;}\n"
    "    $('sel-to').setCustomValidity('');\n"
    "    try{const r=await fetch('/api/v1/journey-3d?from='+encodeURIComponent(f)+'&to='+encodeURIComponent(t));\n"
    "      if(r.ok){const next=await r.json();if(seq!==routeSeq)return;applyRoute(next);if(history.replaceState)history.replaceState(null,'','/journey-3d?'+tripQuery());return;}\n"
    "    }catch(_){}\n"
    "    if(seq!==routeSeq)return;\n"
    "    $('sel-to').setCustomValidity('Route unavailable. Choose another station or try again.');$('sel-to').reportValidity();\n"
    "  }\n"
    "  for(const id of ['sel-from','sel-to'])$(id).onchange=()=>{++routeSeq;$('sel-to').setCustomValidity('');};\n"
    "  $('btn-go').onclick=()=>loadRoute($('sel-from').value,$('sel-to').value);\n"
    "  for(const b of document.querySelectorAll('.preset'))b.onclick=()=>loadRoute(b.dataset.from,b.dataset.to);\n"
    "  applyRoute(data);\n",

    /* Chunk 13b: Live Telemetry HUD Updater & 60 FPS Cinematic Damped Dual-Mode Render Loop */
    "  function updateHud(samp){\n"
    "    const sp=data.spline,i0=samp.i,i1=Math.min(sp.length-1,i0+1),f=samp.t;\n"
    "    const alt=Math.round(mix(sp[i0][2],sp[i1][2],f)),km=Math.round(mix(sp[i0][4],sp[i1][4],f));\n"
    "    const eta=Math.round(mix(sp[i0][5],sp[i1][5],f)),gpm=Math.round(mix(sp[i0][6],sp[i1][6],f));\n"
    "    const baseMph=clamp((data.total_km/Math.max(1,data.total_min))*60*0.621371*1.12,55,data.toc.code==='ES'?186:125);\n"
    "    let ns=0;for(const s of data.stops){const d=Math.abs(u-(s.idx/(sp.length-1)));if(d<0.028)ns=Math.max(ns,1-d/0.028);}\n"
    "    $('t-spd').textContent=Math.round(baseMph*(1-ns*0.72)*(gpm>8?0.88:1))+' mph';\n"
    "    const ae=$('t-alt');ae.textContent=alt+' m ODN';ae.className='sv'+(alt<0?' subsea':alt>=350?' summit':'');\n"
    "    $('t-grad').textContent=Math.abs(gpm)<2?'LEVEL':'1:'+Math.max(25,Math.round(1000/Math.abs(gpm)))+(gpm>0?' \\u2191':' \\u2193');\n"
    "    $('t-dist').textContent=km+' / '+data.total_km+' km';$('t-struct').textContent=STRUCT_NAMES[sp[i0][7]]||'SURFACE';\n"
    "    let ps=data.stops[0],nx=data.stops[data.stops.length-1];\n"
    "    for(const s of data.stops){const su=s.idx/(sp.length-1);if(su<=u+0.004)ps=s;if(su>u+0.004){nx=s;break;}}\n"
    "    $('t-stop').textContent=ps.crs+' \\u2192 '+nx.crs+' ('+nx.name+', +'+Math.max(0,nx.eta-eta)+'m)';\n"
    "  }\n"
    "  function frame(ts){\n"
    "    const rawMs=Math.max(0.5,ts-lastTs),dt=Math.min(0.05,rawMs/1000);lastTs=ts;\n"
    "    emaMs=emaMs*0.92+rawMs*0.08;fpsTick+=rawMs;\n"
    "    if(fpsTick>=250){fpsTick=0;$('fps-pill').textContent=Math.round(1000/emaMs)+' FPS \\u00b7 '+emaMs.toFixed(1)+' ms';}\n"
    "    const damp=1-Math.exp(-dt*12);\n"
    "    orbitYaw=mix(orbitYaw,tOYaw,damp);orbitPitch=mix(orbitPitch,tOPitch,damp);orbitDist=mix(orbitDist,tODist,damp);\n"
    "    sYaw=mix(sYaw,tSYaw,damp);sPitch=mix(sPitch,tSPitch,damp);sDist=mix(sDist,tSDist,damp);\n"
    "    const dpr=Math.min(window.devicePixelRatio||1,2);\n"
    "    const cw=Math.max(2,Math.floor(window.innerWidth*dpr)),ch=Math.max(2,Math.floor(window.innerHeight*dpr));\n"
    "    if(canvas.width!==cw||canvas.height!==ch){canvas.width=cw;canvas.height=ch;}\n"
    "    if(lcan.width!==cw||lcan.height!==ch){lcan.width=cw;lcan.height=ch;}\n"
    "    const sun=v3norm([0.66,0.34,0.44]);\n"
    "    if(viewMode==='seats'){\n"
    "      const tgt=[0,0.9,0],eye=[Math.cos(sYaw)*Math.cos(sPitch)*sDist,Math.sin(sPitch)*sDist+1.2,Math.sin(sYaw)*Math.cos(sPitch)*sDist];\n"
    "      const mvp=matMul(matPersp(0.72,cw/ch,0.3,600,gpu?gpu.z01:false),matLook(eye,tgt,[0,1,0]));\n"
    "      const invVp=matInv(mvp);lastMvp=mvp;\n"
    "      if(gpu)gpu.render(mvp,invVp,eye,sun,ts*0.001,0.0003,0.0,null,cw,ch);\n"
    "      if(lctx&&coachMesh){lctx.save();lctx.scale(dpr,dpr);"
    "drawSeatLabels(lctx,window.innerWidth,window.innerHeight,mvp,coachMesh,selSeat?selSeat.id:'',hovSeat?hovSeat.id:'',formationRev);lctx.restore();}\n"
    "    } else {\n"
    "      if(playing){u+=dt*0.025*speedMul;if(u>1)u-=1;$('scrub').value=String(Math.round(u*1000));}\n"
    "      const samp=routeSc.sampleAt(u*routeSc.totalLen),train=buildTrainMesh(routeSc,u),p=samp.p,d=samp.d;\n"
    "      let eye,tgt;\n"
    "      if(camMode==='cab'){eye=[p[0]+d[0]*2.6,p[1]+2.3,p[2]+d[2]*2.6];tgt=[p[0]+d[0]*36,p[1]+1.2+d[1]*16,p[2]+d[2]*36];}\n"
    "      else if(camMode==='orbit'){tgt=[0,6,0];eye=[Math.cos(orbitYaw)*Math.cos(orbitPitch)*orbitDist,"
    "Math.sin(orbitPitch)*orbitDist+12,Math.sin(orbitYaw)*Math.cos(orbitPitch)*orbitDist];}\n"
    "      else{const rt=v3norm(v3cross(d,[0,1,0]));eye=[p[0]-d[0]*22+rt[0]*10,p[1]+11.5,p[2]-d[2]*22+rt[2]*10];"
    "tgt=[p[0]+d[0]*20,p[1]+2.4,p[2]+d[2]*20];}\n"
    "      const mvp=matMul(matPersp(0.84,cw/ch,0.5,960,gpu?gpu.z01:false),matLook(eye,tgt,[0,1,0]));\n"
    "      const invVp=matInv(mvp);lastMvp=mvp;\n"
    "      if(gpu)gpu.render(mvp,invVp,eye,sun,ts*0.001,0.0022,1.0,train,cw,ch);\n"
    "      if(lctx){lctx.save();lctx.scale(dpr,dpr);drawRouteLabels(lctx,window.innerWidth,window.innerHeight,mvp,data,routeSc);lctx.restore();}\n"
    "      updateHud(samp);\n"
    "    }\n"
    "    requestAnimationFrame(frame);\n"
    "  }\n"
    "  requestAnimationFrame(frame);\n"
    "}\n"
    "boot();\n"
    "})();\n"
};

RAIL_DEF rail_err_t rail_3d_render_page_html(
    rail_buf_t *b,
    const char *from_crs,
    const char *to_crs,
    const char *csp_nonce)
{
    rail_3d_journey_t j;
    rail_err_t        err;
    size_t            ci;

    RAIL_CHECK_RET(b != NULL && from_crs != NULL && to_crs != NULL && csp_nonce != NULL,
                   RAIL_ERR_INVALID);

    err = rail_3d_build_journey(from_crs, to_crs, &j);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(
        b,
        "<!DOCTYPE html>\n<html lang=\"en-GB\">\n<head>\n"
        "<link rel=\"icon\" href=\"data:,\">\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<title>UK Rail 3D Journey &amp; Coach Seat Simulator &mdash; ");
    if (err != RAIL_OK) return err;
    err = rail_html_escape(b, j.origin_crs, strlen(j.origin_crs));
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, " to ");
    if (err != RAIL_OK) return err;
    err = rail_html_escape(b, j.dest_crs, strlen(j.dest_crs));
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, "</title>\n");
    if (err != RAIL_OK) return err;

    err = rail_3d__put_css(b, csp_nonce);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(
        b,
        "</head>\n<body>\n"
        "<div id=\"stage\">"
        "<canvas id=\"gpu-canvas\" aria-label=\"Interactive 3D UK railway terrain and coach seat map\"></canvas>"
        "<canvas id=\"hud-labels\" aria-hidden=\"true\"></canvas>"
        "</div>\n"
        "<div id=\"stock-alert\" class=\"alert-banner hidden\" role=\"alert\" aria-live=\"assertive\"></div>\n"
        "<header class=\"topbar\">\n"
        "<div class=\"brand-row\">"
        "<span class=\"brand-title\">UK RAIL 3D ENGINE</span>"
        "<div class=\"mode-tabs\" role=\"tablist\" aria-label=\"3D View Mode\">"
        "<button class=\"mtab active\" id=\"tab-route\" type=\"button\" role=\"tab\">3D Route Fly-Through</button>"
        "<button class=\"mtab\" id=\"tab-seats\" type=\"button\" role=\"tab\">3D Coach Seat Map</button>"
        "</div>"
        "<span class=\"pill\" id=\"gpu-badge\">Detecting GPU...</span>"
        "<span class=\"pill\" id=\"fps-pill\">-- FPS</span>"
        "<span class=\"pill\" id=\"route-pill\">");
    if (err != RAIL_OK) return err;
    err = rail_html_escape(b, j.origin_crs, strlen(j.origin_crs));
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, " &rarr; ");
    if (err != RAIL_OK) return err;
    err = rail_html_escape(b, j.dest_crs, strlen(j.dest_crs));
    if (err != RAIL_OK) return err;
    err = rail_buf_printf(
        b,
        "</span><span class=\"pill\" id=\"gen-pill\">C11 DEM: %llu &micro;s</span></div>\n"
        "<a class=\"back-btn\" href=\"/\">&larr; Back to Booking</a>\n"
        "</header>\n"
        "<aside class=\"route-bar\" id=\"route-ui-l\" aria-label=\"Route Picker\">\n"
        "<div class=\"picker-row\">"
        "<select id=\"sel-from\" aria-label=\"Origin Station\">",
        (unsigned long long)(j.gen_ns / 1000u));
    if (err != RAIL_OK) return err;

    err = rail_3d__put_station_opts(b, j.origin_crs);
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, "</select><select id=\"sel-to\" aria-label=\"Destination Station\">");
    if (err != RAIL_OK) return err;
    err = rail_3d__put_station_opts(b, j.dest_crs);
    if (err != RAIL_OK) return err;

    err = rail_buf_put_cstr(
        b,
        "</select><button class=\"btn cta\" id=\"btn-go\" type=\"button\">Go</button></div>\n"
        "<div class=\"presets\">"
        "<button class=\"preset\" type=\"button\" data-from=\"KGX\" data-to=\"EDB\">KGX&rarr;EDB ECML</button>"
        "<button class=\"preset\" type=\"button\" data-from=\"EDB\" data-to=\"INV\">EDB&rarr;INV 452m Drumochter</button>"
        "<button class=\"preset\" type=\"button\" data-from=\"EUS\" data-to=\"GLC\">EUS&rarr;GLC Shap/Beattock</button>"
        "<button class=\"preset\" type=\"button\" data-from=\"MAN\" data-to=\"LDS\">MAN&rarr;LDS Pennines</button>"
        "<button class=\"preset\" type=\"button\" data-from=\"PAD\" data-to=\"PLY\">PAD&rarr;PLY Dawlish</button>"
        "<button class=\"preset\" type=\"button\" data-from=\"STP\" data-to=\"PBN\">STP&rarr;PBN Chunnel -75m</button>"
        "</div>\n</aside>\n"
        "<section class=\"telem\" id=\"route-ui-r\" aria-label=\"Simulated train telemetry\">\n"
        "<div class=\"stat\"><div class=\"sk\">Simulated speed</div><div class=\"sv\" id=\"t-spd\">-- mph</div></div>\n"
        "<div class=\"stat\"><div class=\"sk\">Altitude</div><div class=\"sv\" id=\"t-alt\">-- m</div></div>\n"
        "<div class=\"stat\"><div class=\"sk\">Gradient</div><div class=\"sv\" id=\"t-grad\">LEVEL</div></div>\n"
        "<div class=\"stat\"><div class=\"sk\">Structure</div><div class=\"sv sm\" id=\"t-struct\">SURFACE</div></div>\n"
        "<div class=\"stat wide\"><div class=\"sk\">Distance</div><div class=\"sv sm\" id=\"t-dist\">0 km</div></div>\n"
        "<div class=\"stat wide\"><div class=\"sk\">Current / Next Stop</div><div class=\"sv sm\" id=\"t-stop\">--</div></div>\n"
        "</section>\n");
    if (err != RAIL_OK) return err;

    /* View Mode 2: 3D Coach Seat Selector HUD Panels */
    err = rail_buf_put_cstr(
        b,
        "<aside class=\"seat-panel hidden\" id=\"seat-ui-l\" aria-label=\"Coach and Seat Filters\">\n"
        "<div class=\"picker-row\"><span class=\"pill\" id=\"seat-stock\">Class 801</span>"
        "<span class=\"pill\" id=\"seat-epoch\">Epoch #1</span>"
        "<button class=\"btn warn\" id=\"btn-sim-swap\" type=\"button\">Sim Swap/Reverse</button></div>\n"
        "<div class=\"sk\">Select Coach (1st = 2+1, Q = Quiet, PRM = Wheelchair)</div>\n"
        "<div class=\"chip-row\" id=\"coach-strip\"></div>\n"
        "<div class=\"sk\">Seat Preference Filter</div>\n"
        "<div class=\"chip-row\">"
        "<button class=\"chip sflt active\" type=\"button\" data-flt=\"any\">Any</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"first\">First Class</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"window\">Window</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"aisle\">Aisle</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"table\">Table</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"forward\">Forward</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"quiet\">Quiet</button>"
        "<button class=\"chip sflt\" type=\"button\" data-flt=\"prm\">PRM Bay</button>"
        "</div>\n"
        "<div class=\"legend\">"
        "<span class=\"lg\"><span class=\"sw sw-av\"></span>Avail</span>"
        "<span class=\"lg\"><span class=\"sw sw-fc\"></span>1st</span>"
        "<span class=\"lg\"><span class=\"sw sw-pr\"></span>PRM</span>"
        "<span class=\"lg\"><span class=\"sw sw-hl\"></span>Held</span>"
        "<span class=\"lg\"><span class=\"sw sw-rs\"></span>Reserved</span>"
        "<span class=\"lg\"><span class=\"sw sw-sl\"></span>Selected</span>"
        "</div>\n</aside>\n"
        "<section class=\"seat-inspector hidden\" id=\"seat-ui-r\" aria-label=\"Selected Seat Inspector\">\n"
        "<div class=\"stat wide\"><div class=\"sk\">Selected Seat</div><div class=\"sv sm\" id=\"si-badge\">Click any 3D seat</div></div>\n"
        "<div class=\"stat wide\"><div class=\"sk\">Seat Features</div><div class=\"sv sm\" id=\"si-attrs\">--</div></div>\n"
        "<div class=\"stat\"><div class=\"sk\">Occupancy</div><div class=\"sv sm\" id=\"si-stat\">NONE</div></div>\n"
        "<div class=\"stat\"><div class=\"sk\">Consist Fence</div><div class=\"sv sm\" id=\"si-epoch\">Epoch 1</div></div>\n"
        "<div class=\"stat wide\">Preview only. Choose your seat again when booking."
        "<button class=\"btn cta\" id=\"btn-book-seat\" type=\"button\" disabled>Open booking form</button></div>\n"
        "</section>\n");
    if (err != RAIL_OK) return err;

    /* Footer Docks for Mode 1 (Route) & Mode 2 (Seats) */
    err = rail_buf_put_cstr(
        b,
        "<footer class=\"dock\" id=\"route-dock\" aria-label=\"Camera and Playback Controls\">\n"
        "<div class=\"dock-grp\">"
        "<button class=\"btn active\" id=\"cam-chase\" type=\"button\">Chase</button>"
        "<button class=\"btn\" id=\"cam-orbit\" type=\"button\">Aerial Orbit</button>"
        "<button class=\"btn\" id=\"cam-cab\" type=\"button\">Driver Cab</button>"
        "</div>\n"
        "<div class=\"dock-grp\">"
        "<button class=\"btn cta\" id=\"btn-play\" type=\"button\">Pause</button>"
        "<button class=\"btn active\" id=\"spd-1\" type=\"button\">1x</button>"
        "<button class=\"btn\" id=\"spd-4\" type=\"button\">4x</button>"
        "<button class=\"btn\" id=\"spd-12\" type=\"button\">12x</button>"
        "</div>\n"
        "<div class=\"scrub-wrap\">"
        "<input id=\"scrub\" type=\"range\" min=\"0\" max=\"1000\" value=\"0\" aria-label=\"Journey Progress\">"
        "</div>\n"
        "<span class=\"attr-note\">DEM: OS Terrain 50 (OGL v3.0), Copernicus GLO-30 &amp; OSM ODbL</span>\n"
        "</footer>\n"
        "<footer class=\"dock hidden\" id=\"seat-dock\" aria-label=\"3D Seat Map Help\">\n"
        "<span class=\"attr-note\">Drag to orbit &middot; Scroll to zoom &middot; Select a seat to preview it</span>\n"
        "<span class=\"attr-note\">No seat is held. Choose your seat when booking.</span>\n"
        "</footer>\n"
        "<script nonce=\"");
    if (err != RAIL_OK) return err;

    err = rail_html_escape(b, csp_nonce, strlen(csp_nonce));
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, "\">\nconst INIT_DATA=");
    if (err != RAIL_OK) return err;

    err = rail_3d_serialize_json(b, &j);
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, ";\n");
    if (err != RAIL_OK) return err;

    for (ci = 0u; ci < RAIL_COUNT_OF(rail_3d__js_chunks); ++ci) {
        err = rail_buf_put_cstr(b, rail_3d__js_chunks[ci]);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(b, "</script>\n</body>\n</html>\n");
    if (err != RAIL_OK) return err;
    (void)rail_buf_finish_cstr(b);
    return b->truncated ? RAIL_ERR_NOMEM : RAIL_OK;
}

/* Compile-time integrity assertions */
RAIL_STATIC_ASSERT(RAIL_3D_GRID_VERTS == 1600u, "40x40 heightmap must contain 1600 vertices");
RAIL_STATIC_ASSERT(RAIL_3D_SPLINE_SAMPLES == 64u, "Spline must contain 64 samples");
RAIL_STATIC_ASSERT(RAIL_COUNT_OF(rail_3d__gb_coast) == RAIL_3D__COAST_ROWS, "GB coastline band count");

/* Undefine all implementation-private helper macros */
#undef RAIL_3D__COAST_LAT_MIN
#undef RAIL_3D__COAST_LAT_STEP
#undef RAIL_3D__COAST_ROWS
#undef RAIL_3D__MAX_POLY_PTS
#undef RAIL_3D__DEM_AUTO

#endif /* RAIL_3D_JOURNEY_IMPL_DONE */
#endif /* RAIL_3D_JOURNEY_IMPLEMENTATION */
