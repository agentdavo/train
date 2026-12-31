/*
 * rail_ui_ssr.h - Level 5c Pure ISO C11 STB Single-Header WCAG 2.2 AA
 * Server-Side Rendered (SSR) HTML/CSS/SVG/JS Templates & Zero-PII Portal UIs.
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Contactless cEMV Transit Platform (1B transactions/day architecture).
 *
 * Engineering Discipline: Carmack + Torvalds + Sweeney
 *   - Pure ISO C11 (-std=c11 -Wall -Wextra -Werror -Wpedantic -Wvla)
 *   - No inline style attributes or external dependencies in the rendered pages
 *   - Strict nonce-CSP on every <style nonce="..."> and <script nonce="...">
 *   - Pre-renders immutable UK National Rail SVG map (98 CRS stations, 30
 *     color-coded corridors) + <option> lists once at boot
 *   - Zero dependency on rail_api.h: accepts explicit read-only context pointers
 *   - Parliamentary oversight shows GBR unit economics, acquiring costs and
 *     progress across the 14-TOC DFTO estate
 *
 * Acyclic DAG: includes ONLY L0..L5a lower headers (zero OS/OpenSSL/zlib/SQLite
 * headers in either public or implementation sections!).
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_ui_ssr.h"
 *   In EXACTLY ONE .c file:   #define RAIL_UI_SSR_IMPLEMENTATION
 *                             #include "rail_ui_ssr.h"
 */

#ifndef RAIL_UI_SSR_H
#define RAIL_UI_SSR_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_compliance.h"
#include "rail_storage_sqlite.h"
#include "rail_rolling_stock.h"
#include "rail_payments.h"
#include "rail_contactless.h"
#include "rail_http.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. IMMUTABLE PRE-RENDERED UI CACHE & ROUTE DESCRIPTOR VIEW                */
/* ========================================================================= */

typedef struct rail_ui_static_cache {
    char       *slab;
    const char *svg_map_ptr;
    size_t      svg_map_len;
    const char *opts_from_ptr;
    size_t      opts_from_len;
    const char *opts_to_ptr;
    size_t      opts_to_len;
    const char *opts_rc_ptr;
    size_t      opts_rc_len;
} rail_ui_static_cache_t;

/* Shared route metadata descriptor (single source of truth for /docs & OpenAPI) */
typedef struct rail_ui_route_entry {
    rail_http_method_t   method;
    const char          *path;
    rail_web_prio_t      prio;
    rail_web_auth_kind_t auth;
    const char          *cache_control;
    const char          *tag;
    const char          *summary;
} rail_ui_route_entry_t;

/* ========================================================================= */
/* 2. PUBLIC SSR RENDERING API DECLARATIONS (KERNEL-DOC CONTRACTS)           */
/* ========================================================================= */

/**
 * rail_ui_static_cache_init - Pre-render immutable UK SVG map + station/railcard <option>s at boot.
 *
 * Reuse the rendered bytes on GET / instead of projecting and escaping each station.
 * Preconditions: @cache non-NULL; caller must pair with rail_ui_static_cache_destroy().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_ui_static_cache_init(rail_ui_static_cache_t *cache);

/**
 * rail_ui_static_cache_destroy - Free boot-time pre-rendered UI slab safely.
 */
RAIL_DEF void rail_ui_static_cache_destroy(rail_ui_static_cache_t *cache);

/**
 * rail_ui_render_docs_ssr - Render interactive WCAG 2.2 AA /docs OpenAPI 3.1.0 explorer page.
 */
RAIL_DEF RAIL_COLD uint16_t rail_ui_render_docs_ssr(const rail_ui_route_entry_t *routes,
                                          size_t route_count,
                                          bool has_3d_module,
                                          const char *nonce,
                                          rail_buf_t *b);

/**
 * rail_ui_render_passenger_ssr - Render three passenger views and the inline UK SVG map.
 *
 * When @feed_stale is true, emits a zero-inline-style WCAG 2.2 AA alert banner advising passengers
 * that live rail travel updates are currently delayed.
 */
RAIL_DEF uint16_t rail_ui_render_passenger_ssr(const rail_ui_static_cache_t *cache,
                                               bool has_3d_module,
                                               bool feed_stale,
                                               const char *nonce,
                                               rail_buf_t *b);

/**
 * rail_ui_render_op_login_ssr - Render PBKDF2 + TOTP Operator & Railway Owner Login (/operator/login).
 */
RAIL_DEF RAIL_COLD uint16_t rail_ui_render_op_login_ssr(bool dev_mode,
                                              const rail_store_op_seed_info_t *demo_seeds,
                                              size_t demo_seed_count,
                                              const char *nonce,
                                              rail_buf_t *b);

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_op_demo_login_ssr(
    const rail_store_op_seed_info_t *demo_seeds, size_t demo_seed_count,
    const char *nonce, rail_buf_t *b);

/**
 * rail_ui_render_op_dashboard_ssr - Render authenticated Zero-PII Operator & Railway Owner Portal (/operator).
 */
RAIL_DEF RAIL_COLD uint16_t rail_ui_render_op_dashboard_ssr(rail_store_t *store,
                                                  const rail_comp_kek_ring_t *kek_ring,
                                                  const rail_op_principal_t *p,
                                                  const char *nonce,
                                                  rail_arena_t *arena,
                                                  rail_buf_t *b);

/**
 * rail_ui_render_gov_login_ssr - Render 3FA UK Parliament Select Committee Sign-In (/gov/login).
 */
RAIL_DEF RAIL_COLD uint16_t rail_ui_render_gov_login_ssr(bool dev_mode,
                                               const rail_store_op_seed_info_t *demo_seeds,
                                               size_t demo_seed_count,
                                               const char *nonce,
                                               rail_buf_t *b);

/**
 * rail_ui_render_gov_dashboard_ssr - Render 3FA Parliamentary Oversight Dashboard (/gov).
 *
 * Includes national fare economics, ORR PPM/CaSL, Net Zero CO2, Wave H5 GBR Procurement Unit
 * Economics & 4-PSP Acquiring BPS spread, 14-TOC DFTO estate retirement progress, and k-anonymized
 * top UK route economics.
 */
RAIL_DEF RAIL_COLD uint16_t rail_ui_render_gov_dashboard_ssr(rail_store_t *store,
                                                   const rail_comp_kek_ring_t *kek_ring,
                                                   rail_pay_engine_t *payments,
                                                   rail_flight_ring_t *flight_ring,
                                                   const char *epoch_hex,
                                                   bool ledger_balanced,
                                                   const rail_op_principal_t *p,
                                                   const char *nonce,
                                                   rail_arena_t *arena,
                                                   rail_buf_t *b);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_UI_SSR_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_UI_SSR_IMPLEMENTATION
#ifndef RAIL_UI_SSR_IMPL_DONE
#define RAIL_UI_SSR_IMPL_DONE

/* Match the simplified Natural Earth 1:50m land outline, about 44 x 75 px per degree.
 * Keep the existing projector's Channel inset for the continental terminus. */
static void rail_ui__map_point(const rail_uk_station_t *st, int32_t *x, int32_t *y)
{
    rail_uk_project_svg(st->lat_e5, st->lon_e5, 374, 629, x, y);
    *x += 63;
    *y += 74;
    /* Separate adjacent stations on this small schematic. Apply the same
     * offsets to the corridor endpoints so each marker stays on its line. */
    switch (st->id) {
    case RAIL_STN_BLY: *x += 4; *y += 6; break;
    case RAIL_STN_BPW: *x += 2; *y -= 6; break;
    case RAIL_STN_BMO: *x += 9; *y -= 5; break;
    case RAIL_STN_MCV: *y -= 10; break;
    case RAIL_STN_MIA: *x -= 3; *y += 3; break;
    case RAIL_STN_SPT: *x += 6; *y += 1; break;
    case RAIL_STN_LVC: *x += 10; *y += 3; break;
    case RAIL_STN_GLQ: *y -= 10; break;
    case RAIL_STN_BDI: *x -= 2; break;
    case RAIL_STN_LMS: *y += 1; break;
    default: break;
    }
}

static void rail_ui__render_uk_svg_map(rail_buf_t *b)
{
    size_t                    cc = 0u, sc = 0u;
    const rail_uk_corridor_t *cors = rail_uk_corridors(&cc);
    const rail_uk_station_t  *stns = rail_uk_stations(&sc);
    /* Schematic London positions keyed by the contiguous KGX..HWV station IDs. */
    static const uint16_t london[][2] = {
        {207,32},{147,32},{87,32},{32,131},{137,176},{197,208},{257,203},{265,87},{82,82},
        {319,125},{195,100},{111,249},{326,33},{205,280},{383,83},{80,193},{27,222}
    };
    _Static_assert(RAIL_STN_HWV + 1 == sizeof(london) / sizeof(london[0]), "London inset");
    (void)rail_buf_put_cstr(b,
        "<div id=\"maps\"><svg id=\"uk-rail-map\" viewBox=\"0 0 432 700\" role=\"group\" aria-labelledby=\"map-t map-d\">\n"
        "<title id=\"map-t\">Rail routes in Great Britain</title>\n"
        "<desc id=\"map-d\">Choose a station on one of 30 corridors. London stations have a separate inset.</desc>\n"
        "<rect width=\"432\" height=\"700\" fill=\"#f3f2f1\"/>\n"
        "<path fill=\"#ffffff\" stroke=\"#505a5f\" stroke-linejoin=\"round\" d=\"M199 36 199 44 195 51 160 78 158 86 166 89 157 99 154 107 166 105 186 97 202 100 245 97 254 104 258 114 247 "
        "131 237 160 222 183 214 189 202 191 190 198 209 195 219 201 218 206 214 210 205 210 196 219 188 223 169 218 "
        "177 224 202 229 211 223 222 223 242 232 263 257 282 322 306 337 332 366 327 373 341 404 333 402 324 395 307 "
        "396 323 398 342 415 348 425 352 438 338 457 348 464 353 463 361 452 382 453 397 458 409 468 413 490 406 516 "
        "398 525 394 528 390 527 392 537 388 540 378 539 369 545 376 548 375 557 355 565 359 564 366 571 375 573 398 "
        "573 397 586 382 596 378 606 370 605 345 618 327 614 301 618 274 608 277 613 269 619 247 621 250 628 246 630 "
        "233 627 229 630 214 622 204 621 186 628 174 657 169 658 151 646 128 653 116 663 111 672 106 673 97 667 89 "
        "671 87 665 91 660 101 657 116 638 121 635 134 617 137 602 147 598 152 586 167 583 198 585 229 544 215 556 "
        "205 560 191 571 179 569 165 556 150 557 156 551 148 549 143 544 134 545 120 553 109 544 107 535 104 534 108 "
        "529 150 504 161 484 157 479 158 472 155 463 156 456 144 458 130 465 132 458 142 449 148 439 170 427 190 424 "
        "200 430 197 420 201 418 208 427 215 427 208 424 201 412 201 406 207 395 203 392 203 382 208 378 211 365 210 "
        "362 197 365 179 340 178 333 184 317 192 307 202 304 180 304 162 316 154 317 149 311 137 318 124 312 120 323 "
        "115 318 110 311 108 301 111 299 114 301 130 262 128 255 121 248 122 234 124 229 134 230 123 221 125 213 119 "
        "223 112 226 106 234 106 220 116 207 112 210 98 225 99 242 92 271 89 275 84 275 82 270 86 253 94 240 89 239 "
        "89 221 99 186 108 168 87 185 78 183 73 173 66 172 84 161 78 157 90 142 91 133 87 125 81 122 81 115 90 109 86 "
        "107 83 100 89 84 101 84 103 82 109 84 98 70 101 57 116 55 112 46 115 33 124 32 129 37 138 32 141 37 193 26 "
        "202 27ZM142 361 133 371 125 370 129 358 141 344 145 355ZM111 266 101 264 99 254 102 247 105 246 109 250ZM82 "
        "199 58 203 59 200 64 198 66 188 58 184 59 180 67 177 74 185 83 188ZM66 230 70 248 68 251 59 254 59 242 50 "
        "248 52 239 56 235 58 236ZM73 239 70 239 69 233 76 227 73 226 75 222 84 216ZM151 426 158 427 156 430 144 440 "
        "136 430 135 421 146 419ZM63 48 58 61 48 68 54 69 53 73 30 94 27 93 24 89 34 81 25 75 29 71 25 69 24 61 27 58 "
        "33 61 40 61 38 52 62 37ZM66 112 66 126 86 131 85 135 74 147 71 146 70 135 58 135 53 125 42 123 39 117 41 113 "
        "46 112 45 108 55 105 56 100 61 101ZM19 99 24 103 20 110 14 110 5 105 7 101ZM17 141 11 140 10 121 16 122ZM289 "
        "623 281 631 267 625 278 617Z\"/>\n"
        "<rect x=\"350\" y=\"628\" width=\"74\" height=\"55\" fill=\"white\" stroke=\"#505a5f\"/>\n");

    /* Layer 1: All 30 color-coded UK corridors from rail_uk_data.h */
    (void)rail_buf_put_cstr(b, "<g id=\"layer-corridors\" fill=\"none\" stroke-linecap=\"round\">\n");
    for (size_t i = 0u; i < cc; ++i) {
        static const char *const colours[] = {
            "#1d70b8", "#00703c", "#912b88", "#b13b0c", "#4c2c92", "#006c72", "#a1213d"
        };
        const char *col = colours[(size_t)cors[i].toc_id % (sizeof(colours) / sizeof(colours[0]))];
        (void)rail_buf_printf(b, "<polyline data-cor=\"%s\" stroke=\"%s\" stroke-width=\"2.2\" "
                              "points=\"",
                              cors[i].code, col);
        for (uint8_t s = 0u; s < cors[i].stop_count; ++s) {
            const rail_uk_station_t *st = rail_uk_station_get(cors[i].stops[s].station_id);
            int32_t x = 0, y = 0;
            if (!st) continue;
            rail_ui__map_point(st, &x, &y);
            if (s > 0u) (void)rail_buf_put_char(b, ' ');
            (void)rail_buf_printf(b, "%d,%d", (int)x, (int)y);
        }
        (void)rail_buf_put_cstr(b, "\"/>\n");
    }
    (void)rail_buf_put_cstr(b, "</g>\n");
    (void)rail_buf_put_cstr(b,
        "<g id=\"layer-stations\"><a href=\"#london-map\" aria-label=\"Choose a London station\">"
        "<circle cx=\"330\" cy=\"561\" r=\"10\" fill=\"#0b0c0c\" stroke=\"white\" stroke-width=\"2\"/>"
        "<text x=\"342\" y=\"556\">London</text></a>");
    for (size_t i = 0u; i < sc; ++i) {
        int32_t x, y;
        const char *label = NULL;
        bool hub = (stns[i].flags & RAIL_STN_FLAG_MAJOR_HUB) != 0u;
        if (stns[i].id <= RAIL_STN_HWV) continue;
        rail_ui__map_point(&stns[i], &x, &y);
        (void)rail_buf_printf(b, "<circle class=\"stn\" tabindex=\"0\" role=\"button\" data-crs=\"%s\" aria-label=\"", stns[i].crs);
        (void)rail_html_escape(b, stns[i].name, strlen(stns[i].name));
        (void)rail_buf_printf(b, " (%s)\" cx=\"%d\" cy=\"%d\" r=\"%s\"/>", stns[i].crs, (int)x, (int)y, hub ? "4.6" : "2.8");
        switch (stns[i].id) {
        case RAIL_STN_INV: label = "Inverness"; break;
        case RAIL_STN_ABD: label = "Aberdeen"; break;
        case RAIL_STN_EDB: label = "Edinburgh"; break;
        case RAIL_STN_GLC: label = "Glasgow"; x -= 76; break;
        case RAIL_STN_NCL: label = "Newcastle"; break;
        case RAIL_STN_YRK: label = "York"; break;
        case RAIL_STN_MAN: label = "Manchester"; x -= 125; y -= 7; break;
        case RAIL_STN_BHM: label = "Birmingham"; x -= 111; y += 18; break;
        case RAIL_STN_CDF: label = "Cardiff"; x -= 62; y += 21; break;
        case RAIL_STN_BRI: label = "Bristol"; y += 22; break;
        case RAIL_STN_EXD: label = "Exeter"; break;
        case RAIL_STN_BTN: label = "Brighton"; break;
        case RAIL_STN_PBN: label = "Paris"; x -= 24; y -= 6; break;
        default: break;
        }
        if (label) (void)rail_buf_printf(b, "<text x=\"%d\" y=\"%d\">%s</text>", (int)x + 8, (int)y - 6, label);
    }
    (void)rail_buf_put_cstr(b,
        "</g></svg><div><h3>London stations</h3><p class=\"muted-sm\">Select a code on this schematic map.</p>"
        "<svg id=\"london-map\" viewBox=\"0 0 410 310\" tabindex=\"-1\" role=\"group\" aria-label=\"London stations\">"
        "<path d=\"M0 160Q43 169 54 143T100 192T170 203T223 163T290 161T344 178T412 135\" stroke=\"#8eb8dc\" stroke-width=\"12\" fill=\"none\"/>"
        "<text x=\"284\" y=\"251\" fill=\"#144e81\">River Thames</text>");
    for (size_t i = 0u; i < sc; ++i) {
        if (stns[i].id > RAIL_STN_HWV) continue;
        const uint16_t *xy = london[stns[i].id];
        (void)rail_buf_printf(b, "<g class=\"stn\" tabindex=\"0\" role=\"button\" transform=\"translate(%u %u)\" "
                              "data-crs=\"%s\" aria-label=\"", (unsigned)xy[0], (unsigned)xy[1], stns[i].crs);
        (void)rail_html_escape(b, stns[i].name, strlen(stns[i].name));
        (void)rail_buf_printf(b, " (%s)\"><rect x=\"-24\" y=\"-18\" width=\"48\" height=\"36\"/>"
                              "<text y=\"6\" text-anchor=\"middle\">%s</text></g>", stns[i].crs, stns[i].crs);
    }
    (void)rail_buf_put_cstr(b, "</svg><p id=\"map-name\" role=\"status\">Choose a station to see its name.</p>"
                              "<a href=\"#c-from\">Back to journey planner</a>"
                              "<p class=\"muted-sm\">98 stations · 30 corridors<br>Coastline from Natural Earth</p></div></div>");
}

static void rail_ui__render_station_options(rail_buf_t *b, const char *selected_crs)
{
    size_t                   sc = 0u;
    const rail_uk_station_t *stns = rail_uk_stations(&sc);
    for (size_t i = 0u; i < sc; ++i) {
        (void)rail_buf_printf(b, "<option value=\"%s\"%s>%s - ",
                              stns[i].crs,
                              (selected_crs && strcmp(stns[i].crs, selected_crs) == 0)
                                  ? " selected" : "",
                              stns[i].crs);
        (void)rail_html_escape(b, stns[i].name, strlen(stns[i].name));
        (void)rail_buf_put_cstr(b, "</option>");
    }
}

static void rail_ui__render_railcard_options(rail_buf_t *b)
{
    size_t                    rc = 0u;
    const rail_uk_railcard_t *rcs = rail_uk_railcards(&rc);
    for (size_t i = 0u; i < rc; ++i) {
        (void)rail_buf_printf(b, "<option value=\"%s\">", rcs[i].rdg_code);
        (void)rail_html_escape(b, rcs[i].name, strlen(rcs[i].name));
        (void)rail_buf_put_cstr(b, "</option>");
    }
}

RAIL_DEF rail_err_t rail_ui_static_cache_init(rail_ui_static_cache_t *cache)
{
    const size_t cap = 65536u;
    char        *slab;
    rail_buf_t   b;
    size_t       off;

    if (!cache) return RAIL_ERR_INVALID;
    memset(cache, 0, sizeof(*cache));

    slab = (char *)calloc(1u, cap);
    if (!slab) return RAIL_ERR_NOMEM;
    rail_buf_init(&b, slab, cap);

    off = b.len;
    rail_ui__render_uk_svg_map(&b);
    cache->svg_map_ptr = slab + off;
    cache->svg_map_len = b.len - off;

    off = b.len;
    rail_ui__render_station_options(&b, "KGX");
    cache->opts_from_ptr = slab + off;
    cache->opts_from_len = b.len - off;

    off = b.len;
    rail_ui__render_station_options(&b, "EDB");
    cache->opts_to_ptr = slab + off;
    cache->opts_to_len = b.len - off;

    off = b.len;
    rail_ui__render_railcard_options(&b);
    cache->opts_rc_ptr = slab + off;
    cache->opts_rc_len = b.len - off;

    if (b.truncated) {
        free(slab);
        memset(cache, 0, sizeof(*cache));
        return RAIL_ERR_NOMEM;
    }
    cache->slab = slab;
    return RAIL_OK;
}

RAIL_DEF void rail_ui_static_cache_destroy(rail_ui_static_cache_t *cache)
{
    if (!cache) return;
    if (cache->slab) {
        free(cache->slab);
    }
    memset(cache, 0, sizeof(*cache));
}

enum rail_ui__page { RAIL_UI__PASSENGER, RAIL_UI__DOCS, RAIL_UI__OPERATOR, RAIL_UI__PARLIAMENT };

/* The local component styles and scripts share the response nonce. */
static void rail_ui__begin(rail_buf_t *b, const char *nonce, enum rail_ui__page page,
                           bool wide, const char *title, const char *id, const char *notice)
{
    bool gov = page == RAIL_UI__PARLIAMENT;
    const char *phase = gov ? "3FA READ-ONLY" : page == RAIL_UI__OPERATOR ? "ZERO-PII" :
                        page == RAIL_UI__PASSENGER ? "DEMO" : "SIMULATION";
    (void)rail_buf_printf(b,
        "<!doctype html><html lang=\"en-GB\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<link rel=\"icon\" href=\"data:,\"><title>%s — UK National Rail</title>\n"
        "<style nonce=\"%s\">\n", title, nonce);
    (void)rail_buf_put_cstr(b,
        "*{box-sizing:border-box}\n"
        "body{--ink:#0b0c0c;--grey:#505a5f;--line:#b1b4b6;--tint:#f3f2f1;--blue:#1d70b8;--green:#00703c;--accent:var(--blue);--width:960px;\n"
        "margin:0;background:#ffffff;color:var(--ink);font:1.0625rem/1.5 system-ui,-apple-system,\"Segoe UI\",Roboto,Arial,sans-serif;font-variant-numeric:tabular-nums}\n"
        "body.wide{--width:1100px}body.parliament{--accent:var(--green)}\n" ".wrap,main{width:calc(100% - 60px);max-width:var(--width);margin:auto}\n"
        "a,summary,.pill,.link{color:var(--blue);text-decoration:underline;text-underline-offset:.15em;cursor:pointer}\n" "a:visited{color:#4c2c92}\n"
        "a:hover,summary:hover,.pill:hover,.link:hover{color:#003078;text-decoration-thickness:2px}\n"
        ".skip{position:absolute;top:0;left:0;z-index:10;width:100%;padding:12px;text-align:center;font-weight:bold;transform:translateY(-120%)}\n" ".skip:focus{transform:none}\n"
        "header{background:#0b0c0c;color:white;border-bottom:8px solid var(--accent)}\n"
        ".bar,.heading,.row,header nav,footer nav,.pills,.coach-bar,.legend{display:flex;align-items:center;flex-wrap:wrap;gap:15px 25px}\n"
        ".bar,.heading{justify-content:space-between;padding:13px 0}\n" "header a,header a:visited,header a:hover{color:white;font-weight:700;text-decoration:none}\n"
        "header a:hover,header a[aria-current]{text-decoration:underline;text-decoration-thickness:2px}\n"
        ".brand{display:flex;align-items:center;gap:12px;font-size:1.625rem;letter-spacing:-.03em}\n" "header nav,footer{font-size:1rem}\n"
        ".phase{display:flex;align-items:baseline;gap:12px;border-bottom:1px solid var(--line);padding:12px 0;font-size:1rem}\n"
        ".phase b{padding:2px 9px;background:var(--blue);color:white;letter-spacing:.04em;font-size:.875rem;white-space:nowrap}\n"
        "footer{background:var(--tint);border-top:1px solid var(--line);margin-top:50px;padding:30px 0;color:var(--grey)}\n" "footer p{margin:20px 0 0}\n"
        "main{padding-top:32px;min-height:60vh}\n" "h1,h2,h3{line-height:1.2;margin:0 0 16px}\n" "h1{font-size:2.25rem;letter-spacing:-.025em}h2{font-size:1.5rem}h3{font-size:1.1875rem}\n"
        ".heading{padding:0;margin-bottom:25px}.heading h1,.heading .row,.m0{margin:0}\n"
        "p{margin:10px 0 20px}.muted-sm,.kpi-sub,.hint{color:var(--grey);font-size:1rem;font-weight:400}\n" ".hint{display:block;margin-top:3px}\n"
        ".hidden,[hidden]{display:none!important}\n" ".row{align-items:flex-end;margin:20px 0;gap:16px}\n" "label{display:block;font-weight:bold;min-width:0;max-width:100%}\n"
        "input,select,button,a.cta,a.sec{font:inherit;font-variant-numeric:tabular-nums;border-radius:0;color:inherit;max-width:100%}\n"
        "input,select{display:block;margin-top:6px;background:white;color:var(--ink);border:2px solid var(--ink);min-height:44px;padding:6px 9px;font-weight:400;width:100%}\n"
        "input::placeholder{color:var(--grey)}\n" ".chk-row{display:flex;align-items:center;gap:10px;min-height:42px;cursor:pointer;font-weight:400}\n"
        "input[type=checkbox]{width:30px;height:30px;min-height:0;margin:0;accent-color:var(--ink)}\n"
        "button,a.cta,a.sec{display:inline-block;cursor:pointer;border:0;padding:9px 17px;line-height:1.35;font-weight:bold;text-align:center;text-decoration:none;background:white}\n"
        ".cta,a.cta{background:#00703c;color:white;box-shadow:0 2px 0 #002d18}\n" ".cta:hover,a.cta:hover{background:#005a30}\n"
        ".sec,a.sec{background:#f3f2f1;color:var(--ink);box-shadow:0 2px 0 #929191}\n"
        ".sec:hover,a.sec:hover{background:#dbdad9}\n");
    (void)rail_buf_put_cstr(b,
        ".warn{background:#d4351c;color:white;box-shadow:0 2px 0 #55150b}.warn:hover{background:#aa2a16}\n" "button:disabled{cursor:default}\n"
        ".pill,.link{padding:2px 0;min-height:30px}\n"
        "[role=tablist]{display:flex;gap:5px;border-bottom:1px solid var(--line);align-items:flex-end}\n"
        ".tab{background:var(--tint);text-decoration:underline;text-underline-offset:.15em;padding:12px 20px;font-weight:400}\n" ".tab:hover{background:#dbdad9}\n"
        ".tab[aria-selected=true]{border:1px solid var(--line);border-bottom-color:white;background:white;margin-bottom:-1px;padding-block:16px;text-decoration:none;font-weight:700}\n"
        "[role=tabpanel]{padding-top:28px}\n"
        "details{margin:20px 0}summary{width:fit-content;font-weight:500}\n" "details>:not(summary){border-left:5px solid var(--line);padding:12px 0 12px 20px;margin:10px 0}\n"
        "pre{padding:16px;background:var(--tint);white-space:pre-wrap;overflow-wrap:anywhere;max-height:28rem;overflow:auto}\n" "code,pre{font:1rem/1.5 Consolas,monospace}\n"
        ".scroll{overflow:auto;padding:4px 0;max-width:100%}\n" "table{border-collapse:collapse;width:100%;font-size:1rem;text-align:left}\n"
        "th,td{border-bottom:1px solid var(--line);padding:11px 14px 11px 0;vertical-align:top}\n" "th{font-weight:700;vertical-align:bottom}th:last-child,td:last-child{padding-right:0}\n"
        ".ok{color:#005a30;font-weight:700}\n"
        ".badge,.crs-tag,.pill-ok,.pill-warn,.method{display:inline-block;padding:2px 8px;font-size:.9375rem;font-weight:700;background:#eeefef;color:#383f43}\n"
        ".pill-ok,.m-post{background:#cce2d8;color:#005a30}\n" ".crs-tag,.m-get{background:#d2e2f1;color:#144e81}.m-delete{background:#f6d7d2;color:#942514}\n"
        ".pill-warn,.m-put,.m-patch{background:#fff7bf;color:#594d00}\n"
        ".feed-warn{margin:20px 0;border:4px solid #d4351c;color:var(--ink);background:white;padding:16px;font-weight:700}\n");
    if (page == RAIL_UI__PASSENGER || wide) {
        (void)rail_buf_put_cstr(b,
            ".kpi-grid,.fare-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin:28px 0}\n"
            ".kpi-lbl{font-weight:700}.kpi-val,.price-big{font-weight:700;font-size:1.75rem;line-height:1.3;margin:6px 0}\n");
    }
    if (wide) {
        (void)rail_buf_put_cstr(b,
            "#route-fields{padding:0;border:0;margin:15px 0;min-width:0}#route-fields legend{font-weight:bold;padding:0}\n"
            "#calls{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,290px),1fr));gap:5px 20px}#calls label{border-bottom:1px solid var(--line);padding:6px 0}\n"
            "#route-status:not(:empty){border-left:5px solid var(--accent);padding:10px 15px;background:var(--tint)}\n"
            ".bars{margin-bottom:30px}.bars p{display:grid;grid-template-columns:12rem 1fr 7rem;gap:12px;align-items:center;margin:8px 0}\n"
            ".bars strong{text-align:right}.bars meter{width:100%;height:24px;appearance:none;background:var(--tint);border:none}\n"
            "meter::-webkit-meter-bar{border:none;background:var(--tint);border-radius:0}meter::-webkit-meter-optimum-value{background:var(--accent)}meter::-moz-meter-bar{background:var(--accent)}\n"
            "@media(max-width:620px){.bars p{grid-template-columns:auto 1fr;gap:5px}.bars meter{grid-row:2;grid-column:1/-1;height:15px}.bars{margin-bottom:24px}}\n"
            ".wide [role=tabpanel]{padding-top:4px}\n" ".hero-card+.hero-card{margin-top:36px}\n" ".parliament .kpi-grid{grid-template-columns:repeat(3,minmax(0,1fr))}\n"
            ".kpi-card{background:var(--tint);padding:15px;border-top:4px solid var(--accent);overflow-wrap:anywhere}\n" ".wide table{text-align:right}.wide td{white-space:nowrap}\n"
            "#op1 tr>:first-child,#op1 .corridors tr>:nth-child(2),#op1 .ledger tr>:nth-child(-n+4),#gp3 tr>:nth-child(-n+2){text-align:left}\n"
            "@media(max-width:800px){.wide table,.wide tbody,.wide tr{display:block}.wide thead{position:absolute;clip-path:inset(50%);width:1px;overflow:hidden}\n"
            ".wide tr{border-top:2px solid var(--ink);margin-bottom:14px}.wide td{display:flex;justify-content:space-between;gap:12px;padding-right:0;white-space:normal;overflow-wrap:anywhere;text-align:right!important}\n"
            ".wide td:before{content:attr(data-label);font-weight:bold;text-align:left;color:var(--ink);flex:0 0 42%}.wide td code{min-width:0}}\n");
    } else if (page == RAIL_UI__DOCS) {
        (void)rail_buf_put_cstr(b,
            "#docs-tbl code{overflow-wrap:anywhere}#docs-tbl th{white-space:nowrap}\n" "#docs-tbl td:nth-child(2){width:36%}#docs-tbl td:nth-child(3){width:30%}\n"
            "#docs-tbl .hint{margin-top:6px}#docs-tbl .method{min-width:4.5rem;text-align:center}\n" "@media(max-width:800px){\n"
            "#docs-tbl,#docs-tbl tbody,#docs-tbl tr,#docs-tbl td{display:block;width:auto!important}\n"
            "#docs-tbl thead{position:absolute;clip-path:inset(50%);width:1px;overflow:hidden}\n"
            "#docs-tbl tr{border-top:1px solid var(--line);padding:12px 0}#docs-tbl td{border:none;padding:3px 0}}\n");
    } else if (page == RAIL_UI__OPERATOR || gov) {
        (void)rail_buf_put_cstr(b,
            ".signin{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:50px;align-items:start;margin-top:24px}\n"
            ".signin aside{padding:20px;border-top:5px solid var(--accent);background:var(--tint)}.signin ol{padding-left:22px;margin-bottom:0}.signin li+li{margin-top:12px}\n"
            ".signin .row:first-child{margin-top:0}.password{position:relative}.password input{padding-right:82px}.signin .password button{position:absolute;right:10px;bottom:6px;z-index:3}\n"
            "@media(max-width:740px){.signin{grid-template-columns:100%;gap:26px}}\n" ".login{max-width:36rem}.login label{width:100%}input[inputmode=numeric]{width:9rem}\n"
            ".login .cta{margin-top:5px}.demo{margin-top:38px;border-top:1px solid var(--line);padding-top:24px}\n"
            ".demo code{overflow-wrap:anywhere}#op-login .demo code{white-space:nowrap}.demo th{white-space:nowrap}\n");
    }
    (void)rail_buf_put_cstr(b,
        "@media(max-width:800px){\n" ".wrap,main{width:calc(100% - 36px)}.bar{gap:8px}.brand{font-size:1.4rem}header nav,footer nav{gap:8px 16px}\n"
        ".tab{padding:12px 9px}.kpi-grid,.parliament .kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}\n"
        "}\n"
        "@media(max-width:620px){\n" "body{font-size:1rem}main{padding-top:24px}.phase{display:block}.phase b{display:inline-block;margin:0 8px 3px 0}\n"
        "h1{font-size:1.875rem}h2{font-size:1.375rem}.heading{margin-bottom:20px}\n" ".row>label{width:100%}[role=tablist]{flex-direction:column;align-items:stretch;gap:3px;border:0}\n"
        ".tab,.tab[aria-selected=true]{text-align:left;padding:10px 12px;border:none;margin:0;border-left:5px solid transparent}\n"
        ".tab[aria-selected=true]{border-left-color:var(--accent);background:var(--tint)}\n"
        ".kpi-grid,.parliament .kpi-grid{gap:10px}.kpi-card{padding:10px}.kpi-val{font-size:1.375rem}\n" "details>:not(summary){padding-left:12px}.demo th{white-space:normal}}\n"
        "@media(max-width:450px){.kpi-card{font-size:.9375rem}.kpi-val{margin:4px 0}.kpi-sub{font-size:.875rem}}\n");
    if (page == RAIL_UI__PASSENGER) {
        (void)rail_buf_put_cstr(b,

            ".price-guide:not(:empty){margin:18px 0 10px;padding:15px;background:var(--tint);border-left:5px solid var(--blue)}\n"
            ".price-list{display:grid;grid-template-columns:1fr auto;margin:8px 0}.price-list>*{margin:0;padding:5px 0;border-bottom:1px solid var(--line)}\n"
            ".price-list dd{font-weight:bold;font-variant-numeric:tabular-nums;text-align:right}.price-diff{display:block;color:#0b0c0c;margin:8px 0}\n"
            ".price-guide p{margin:6px 0}.price-guide label{margin-top:14px}\n");
        (void)rail_buf_put_cstr(b,
            ".pax-wrap [role=tabpanel]{padding:28px 30px;border:1px solid var(--line);border-top:0}\n"
            ".update{display:block;padding:12px 16px;border-left:5px solid var(--blue);background:var(--tint);margin-bottom:10px}.update .link,.choice .link{background:transparent}#updates{margin-top:0}\n"
            ".actions{align-items:center}.pax-wrap .heading{align-items:baseline}.pax-wrap .heading details{margin:0}.pax-wrap .heading details[open]{width:100%}\n"
            ".pax-wrap .heading summary{font-weight:bold}\n" ".stations,.options{display:grid;align-items:end;grid-template-columns:minmax(0,1fr) auto minmax(0,1fr);gap:18px}\n"
            ".options{grid-template-columns:1.15fr .9fr .85fr minmax(18rem,1.6fr);gap:18px}\n"
            ".times{max-height:310px;overflow:auto}.times th{background:white;position:sticky;top:0;z-index:3}.times tr[aria-current]{background:#cce2d8}.times .link{margin:0}\n"
            ".split-choice{padding:12px 16px;border-left:5px solid var(--green);background:var(--tint)}.split-choice label{font-weight:bold}.split-choice input{flex:none}.split-choice details{margin:6px 0 0}\n"
            ".pass-list .eticket{background:white}.pass-list .row{margin-bottom:8px}.pass-list button{margin-top:0}.pass-list summary{overflow-wrap:anywhere}\n"
            ".combo-wrap{position:relative}.combo-list{list-style:none;padding:0;background:white;position:absolute;top:100%;left:0;right:0;z-index:5;margin:0;border:2px solid var(--ink);max-height:176px;overflow:auto;overscroll-behavior:contain}\n"
            ".combo-opt{display:flex;justify-content:space-between;padding:8px;cursor:pointer;gap:8px}\n"
            ".combo-opt:hover,.combo-opt[aria-selected=true]{background:var(--blue);color:white}\n" "#btn-swap{font-size:1.4rem;padding:5px 13px}\n"
            ".pills{gap:6px 14px;font-size:1rem;margin:8px 0 22px}\n"
            "#btn-search{font-size:1.1875rem}#btn-search:after{content:'';display:inline-block;width:9px;height:9px;border:solid currentColor;border-width:3px 3px 0 0;transform:rotate(45deg);margin:0 2px 1px 14px}\n"
            ".booking{border-top:1px solid var(--line);margin:26px 0 0;padding-top:18px;align-items:center}\n"
            "#fare-title{margin-bottom:6px}.service{display:block;margin-top:3px}.split-choice label span{display:flex;flex-wrap:wrap;gap:0 12px}.split-choice b{color:#005a30}\n"
            "#btn-book:disabled,#btn-seats:disabled{background:#eeefef;color:#505a5f;box-shadow:none}.pass-list details{margin:14px 0}\n"
            ".fare-card,#seat-panel,.eticket{padding:20px;border:1px solid var(--line)}\n");
        (void)rail_buf_put_cstr(b,
            "#fare-results:not(:empty),#p3 h2:not(:first-child){margin-top:30px}.fare-grid{grid-template-columns:repeat(3,minmax(0,1fr));margin:14px 0}\n"
            ".fare-card{cursor:pointer;display:grid;grid-template-columns:auto 1fr;align-items:center;gap:6px 10px;padding:16px;align-content:start}\n"
            ".fare-card input{margin:0;width:22px;height:22px;min-height:0;accent-color:var(--green)}\n"
            ".fare-card strong,.fare-card .pill-ok{grid-column:1/-1;justify-self:start}.fare-card:hover{border-color:var(--green)}\n"
            ".fare-card:has(:checked){border:3px solid var(--green);padding:14px;background:#f2faf6}.fare-card:focus-within{outline:3px solid #ffdd00}\n"
            ".selected-fare{font-weight:bold;color:#005a30}.report,.choice{background:var(--tint);padding:18px;border-left:5px solid var(--accent);margin:15px 0}\n"
            ".report dl{display:grid;grid-template-columns:35% 1fr;margin-bottom:0;overflow-wrap:anywhere}.report button{margin-top:14px}\n"
            ".coach-layout,#maps{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:26px}.car{background:var(--tint);padding:10px;border:1px solid var(--line);text-align:center}\n"
            "#direction{display:block;margin-bottom:6px}.choice{margin:0 0 20px;border-color:var(--green)}#chosen{font-size:1.1875rem}\n"
            "#maps svg{width:100%;border:1px solid var(--line)}#london-map{background:var(--tint)}#london-map text{fill:var(--ink);stroke:none;font-size:17px;font-weight:700}\n"
            "#map-name{font-weight:bold;min-height:3em}#layer-stations a:focus circle{fill:#ffdd00;stroke:black}\n"
            "@media(max-width:740px){.coach-layout,#maps,.fare-grid{grid-template-columns:minmax(0,1fr)}.fare-grid{gap:10px}\n"
            ".fare-card{grid-template-columns:auto 1fr auto}.fare-card strong{grid-column:3;grid-row:1;font-size:1.25rem;margin:0}.fare-card .pill-ok{grid-column:2/-1}.car{padding:4px}}\n");
        (void)rail_buf_put_cstr(b,
            "#seat-panel{margin-top:25px}.coach-bar,.legend{gap:10px;margin-bottom:18px}.coach-bar button{font-size:1rem;padding:8px}\n"
            "#seat-meta{margin-bottom:15px}.legend{font-size:1rem;gap:10px 18px}\n"
            ".legend span:before{content:'';display:inline-block;width:14px;height:14px;vertical-align:-2px;border:2px solid var(--ink);margin-right:6px;background:var(--fill,white)}\n"
            ".seat-grid{display:grid;grid-template-columns:repeat(2,1fr) .7fr repeat(2,1fr);grid-auto-rows:42px;gap:7px;padding:8px;max-width:350px;margin:auto;max-height:352px;overflow:auto}\n"
            ".seat-btn{font-size:1rem;border:2px solid var(--ink);padding:7px 0;background:var(--fill,white);scroll-margin:8px}\n"
            ".seat-btn:hover:not(:disabled){outline:3px solid var(--blue)}\n" ".x0{grid-column:1}.x1{grid-column:2}.x2{grid-column:4}.x3{grid-column:5}\n"
            ".prm{--fill:var(--blue)}.seat-btn.prm,.seat-btn.picked{color:white}\n"
            ".picked{--fill:var(--green)}.seat-btn.picked{outline:3px solid #002d18;outline-offset:1px}.seat-btn.picked:before{content:'✓';margin-right:2px}\n"
            ".taken{--fill:var(--line)}.seat-btn.taken{color:var(--ink);text-decoration:line-through}\n"
            ".cycle{--fill:#4c2c92}#cycle{background:#4c2c92;color:white;box-shadow:0 2px 0 #28174d}\n" "#cycle[aria-pressed=true]{background:var(--green)}\n"
            ".eticket{margin-top:22px;border-top:8px solid #d4351c}\n" ".eticket-banner{color:#942514;letter-spacing:.035em;font-size:1.4rem;font-weight:bold}\n"
            ".eticket-body{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:25px;align-items:center}\n"
            ".eticket dl{display:grid;grid-template-columns:35% 1fr;overflow-wrap:anywhere}\n"
            "dt,dd{border-bottom:1px solid var(--line);margin:0;padding:9px 4px 9px 0}dt{font-weight:700}\n"
            ".aztec-box{text-align:center;font-weight:700}.aztec-box svg{display:block;margin:14px auto;shape-rendering:crispEdges}\n"
            "#uk-rail-map{width:100%;max-width:640px;display:block;margin:auto}\n" ".stn{cursor:pointer;stroke:#0b0c0c;stroke-width:1.5px;fill:white}.stn[r='2.8']{fill:var(--blue)}\n"
            "#layer-stations text{pointer-events:none;font-size:14px;font-weight:700;paint-order:stroke;stroke:white;stroke-width:3px}\n");
        (void)rail_buf_put_cstr(b,
            ".stn:hover,.stn:focus-visible{stroke:var(--ink);stroke-width:3px;fill:#ffdd00;r:7px}\n" "#p1>details{margin-bottom:0}\n"
            "@media(max-width:860px){.options{grid-template-columns:1fr 1.5fr}}@media(max-width:800px){.eticket-body{grid-template-columns:minmax(0,1fr)}}\n" "@media(max-width:620px){\n"
            ".pax-wrap [role=tabpanel]{padding:24px 0 0;border:0}\n"
            ".pax-wrap [role=tablist]{flex-direction:row;border-bottom:1px solid var(--line)}.pax-wrap .tab span{display:none}#t3:first-letter{text-transform:uppercase}\n"
            ".pax-wrap .tab{flex:1;text-align:center;padding:9px 4px;border:none}.pax-wrap .tab[aria-selected=true]{border:1px solid var(--line);border-bottom-color:white;background:white;margin-bottom:-1px}\n"
            ".pax-wrap .heading{gap:6px;margin-bottom:14px}.pax-wrap h1{font-size:1.75rem}.feed-warn{margin:0 0 16px;padding:10px}\n"
            ".stations{grid-template-columns:minmax(0,1fr) auto;gap:10px}.stations .combo-wrap{grid-column:1}\n"
            "#btn-swap{grid-column:2;grid-row:1/3;align-self:center;margin-top:26px}.fare-grid{grid-template-columns:minmax(0,1fr)}\n"
            ".options{grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:12px}.options label:nth-child(n+3){grid-column:1/-1}\n"
            ".pills{gap:3px 11px;margin-bottom:12px}.pills span{width:100%}#station-hint{margin-bottom:12px}.eticket,#seat-panel{padding:12px}\n"
            ".actions{gap:10px;margin-top:12px}.actions button{padding-inline:12px}.booking{gap:14px}.legend{font-size:.9375rem}.coach-bar button{flex:auto}}\n");
    }
    (void)rail_buf_put_cstr(b,
        ":is(a,button,summary,input,select):focus-visible,.skip:focus{background-color:#ffdd00!important;color:#0b0c0c!important;outline:3px solid transparent!important;box-shadow:0 -2px #ffdd00,0 4px #0b0c0c!important;text-decoration:none;position:relative;z-index:2}\n"
        ".skip:focus{position:absolute}\n"
        "input:focus-visible,select:focus-visible{background-color:white!important;outline:3px solid #ffdd00!important;outline-offset:0;box-shadow:inset 0 0 0 2px #0b0c0c!important}\n"
        "main:focus{outline:0}\n");
    (void)rail_buf_printf(b,
        "</style></head><body class=\"%s%s\"><a class=\"skip\" href=\"#%s\">Skip to main content</a>\n"
        "<header><div class=\"wrap bar\"><a class=\"brand\" href=\"/\">"
        "<svg aria-hidden=\"true\" width=\"46\" height=\"32\" viewBox=\"0 0 46 32\">"
        "<path d=\"M0 10H46M0 22H46M13 1L32 10 13 22 32 31\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"4\"/>"
        "</svg>UK National Rail</a><nav aria-label=\"Main\">"
        "<a href=\"/docs\"%s>API reference</a><a href=\"/operator\"%s>Operators</a>"
        "<a href=\"/gov\"%s>Parliament</a></nav></div></header>\n"
        "<div class=\"wrap phase\" role=\"note\"><b>%s</b><span>%s</span></div>\n"
        "<main id=\"%s\" class=\"%s\" tabindex=\"-1\">\n",
        gov ? "parliament" : "", wide ? " wide" : "", id,
        page == RAIL_UI__DOCS ? " aria-current=\"page\"" : "",
        page == RAIL_UI__OPERATOR ? " aria-current=\"true\"" : "", gov ? " aria-current=\"true\"" : "",
        phase, notice, id, page == RAIL_UI__PASSENGER ? "pax-wrap" : "portal-wrap");
}

static void rail_ui__footer(rail_buf_t *b)
{
    (void)rail_buf_put_cstr(b,
        "</main><footer><div class=\"wrap\"><nav aria-label=\"Footer\">\n"
        "<a href=\"/\">Passenger services</a><a href=\"/docs\">API reference</a>\n"
        "<a href=\"/operator\">Operator portal</a><a href=\"/gov\">Parliamentary oversight</a></nav>\n"
        "<p>Station data from the Office of Rail and Road and DfT NaPTAN, licensed under the Open Government Licence v3.0.</p>\n"
        "</div></footer>\n");
}

/* Start the nonced page script with shared tabs. Each renderer closes it after its own listeners. */
static void rail_ui__tabs(rail_buf_t *b, const char *nonce)
{
    (void)rail_buf_printf(b, "<script nonce=\"%s\">\n", nonce);
    (void)rail_buf_put_cstr(b,
        "document.querySelectorAll('.wide table').forEach(function(t){\n"
        "  var labels=Array.from(t.tHead.rows[0].cells,h=>h.textContent);\n"
        "  for(var row of t.tBodies[0].rows)for(var cell of row.cells)cell.dataset.label=labels[cell.cellIndex];\n"
        "});\n"
        "document.querySelectorAll('[role=tablist]').forEach(function(group){\n"
        "  var tabs=Array.from(group.querySelectorAll('[role=tab]'));\n"
        "  tabs.forEach(function(tab,i){\n"
        "    tab.tabIndex=tab.getAttribute('aria-selected')==='true'?0:-1;\n"
        "    tab.addEventListener('click',function(){\n"
        "      tabs.forEach(function(t){\n"
        "        t.tabIndex=t===tab?0:-1;t.setAttribute('aria-selected',String(t===tab));\n"
        "        document.getElementById(t.getAttribute('aria-controls')).classList.toggle('hidden',t!==tab);\n"
        "      });\n"
        "    });\n"
        "    tab.addEventListener('keydown',function(e){\n"
        "      var vertical=group.getAttribute('aria-orientation')==='vertical',n=tabs.length;\n"
        "      var j=e.key==='Home'?0:e.key==='End'?n-1:e.key===(vertical?'ArrowDown':'ArrowRight')?(i+1)%n:\n"
        "        e.key===(vertical?'ArrowUp':'ArrowLeft')?(i+n-1)%n:-1;\n"
        "      if(j>=0){e.preventDefault();tabs[j].focus();tabs[j].click();}\n"
        "    });\n"
        "  });\n"
        "  var mq=matchMedia('(max-width:620px)');\n"
        "  function orient(){group.setAttribute('aria-orientation',mq.matches&&!group.closest('.pax-wrap')?'vertical':'horizontal');}\n"
        "  orient();mq.addEventListener('change',orient);\n"
        "});\n"
        "\n");
}

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_docs_ssr(const rail_ui_route_entry_t *routes,
                                          size_t route_count,
                                          bool has_3d_module,
                                          const char *nonce,
                                          rail_buf_t *b)
{
    size_t paths = 0u;
    for (size_t i = 0u; routes && i < route_count; ++i) {
        size_t j = 0u;
        if (!routes[i].path) continue;
        for (; j < i; ++j) {
            if (routes[j].path && strcmp(routes[j].path, routes[i].path) == 0) break;
        }
        if (j == i) ++paths;
    }
    rail_ui__begin(b, nonce, RAIL_UI__DOCS, false, "API reference", "docs-main",
                   "Requests on this page use the rail simulation.");
    (void)rail_buf_printf(b,
        "<div class=\"heading\"><h1>Rail API reference</h1>"
        "<a href=\"/api/v1/openapi.json\">OpenAPI 3.1.0 (JSON)</a></div>"
        "<p>%llu paths and %llu operations. Filter by method, path, tag or description.</p>",
        (unsigned long long)paths, (unsigned long long)route_count);
    if (has_3d_module) {
        (void)rail_buf_put_cstr(b, "<a href=\"/journey-3d?from=KGX&amp;to=EDB\">3D viewer</a>");
    }
    (void)rail_buf_put_cstr(b,
        "<div class=\"row\"><label>Filter operations<input id=\"doc-filter\" type=\"search\" placeholder=\"For example, GET seats\" size=\"30\"></label>\n"
        "<button class=\"sec\" id=\"doc-clear\" disabled>Clear filter</button></div>\n"
        "<div class=\"row\"><button class=\"cta\" id=\"btn-try-search\">Try a ticket search</button>\n"
        "<button class=\"sec\" id=\"btn-try-health\">Try GET /api/v1/health</button>\n"
        "<button class=\"sec\" id=\"btn-try-live\">Try GET /api/v1/trains/live</button></div>\n"
        "<pre id=\"docs-out\" class=\"hidden\" aria-live=\"polite\"></pre>\n"
        "<p role=\"status\" id=\"matches\"></p>\n"
        "<table id=\"docs-tbl\"><thead><tr><th>Method</th><th>Path and tag</th><th>Summary</th>\n"
        "<th>Access and caching</th></tr></thead><tbody>\n");

    for (size_t i = 0u; i < route_count && routes != NULL; ++i) {
        const rail_ui_route_entry_t *r = &routes[i];
        const char *mcls = r->method == RAIL_HTTP_GET ? "m-get" :
                           r->method == RAIL_HTTP_POST ? "m-post" :
                           r->method == RAIL_HTTP_DELETE ? "m-delete" :
                           r->method == RAIL_HTTP_PUT ? "m-put" : "m-patch";
        (void)rail_buf_printf(b, "<tr><td><span class=\"method %s\">%s</span></td><td><code>",
                              mcls, rail_http_method_upper(r->method));
        if (r->path) (void)rail_html_escape(b, r->path, strlen(r->path));
        (void)rail_buf_put_cstr(b, "</code><span class=\"hint\">");
        (void)rail_html_escape(b, r->tag, strlen(r->tag));
        (void)rail_buf_printf(b, " <span class=\"badge\">%s</span></span></td><td>", rail_http_prio_str(r->prio));
        (void)rail_html_escape(b, r->summary, strlen(r->summary));
        (void)rail_buf_printf(b, "</td><td>%s<span class=\"hint\">%s</span></td></tr>\n",
                              rail_http_auth_str(r->auth), r->cache_control);
    }
    (void)rail_buf_put_cstr(b, "</tbody></table>\n");
    rail_ui__footer(b);
    (void)rail_buf_printf(b, "<script nonce=\"%s\">\n", nonce);
    (void)rail_buf_put_cstr(b,
        "(function(){\n"
        "var inp=document.getElementById('doc-filter'),out=document.getElementById('docs-out');\n"
        "var rows=Array.from(document.querySelectorAll('#docs-tbl tbody tr'),tr=>[tr,Array.from(tr.cells,c=>c.textContent).join(' ').toLowerCase()]);\n"
        "var clear=document.getElementById('doc-clear'),seq=0;\n"
        "function filter(){\n"
        "  var terms=inp.value.trim().toLowerCase().split(/\\s+/),count=0;\n"
        "  rows.forEach(function([tr,label]){\n"
        "    var hide=!terms.every(t=>label.includes(t));if(tr.hidden!==hide)tr.hidden=hide;if(!hide)count++;\n"
        "  });\n"
        "  clear.disabled=!inp.value;document.getElementById('docs-tbl').hidden=!count;\n"
        "  document.getElementById('matches').textContent=count?count+' matching operation'+(count===1?'':'s'):'No matching operations. Check the spelling or clear the filter.';\n"
        "}\n"
        "inp.addEventListener('input',filter);if(inp.value)filter();\n"
        "clear.addEventListener('click',()=>{inp.value='';filter();inp.focus();});\n"
        "async function probe(u){var id=++seq;out.classList.remove('hidden');out.textContent='Requesting '+u+'…';\n"
        "  try{var r=await fetch(u),body=await r.text();if(id!==seq)return;\n"
        "    try{body=JSON.stringify(JSON.parse(body),null,2);}catch(e){}\n"
        "    out.textContent='GET '+u+' · HTTP '+r.status+'\\n'+body;}\n"
        "  catch(e){if(id===seq)out.textContent='Could not reach '+u+'. Check your connection.';}}\n"
        "document.getElementById('btn-try-search').addEventListener('click',function(){probe('/api/v1/search?from=KGX&to=EDB');});\n"
        "document.getElementById('btn-try-health').addEventListener('click',function(){probe('/api/v1/health');});\n"
        "document.getElementById('btn-try-live').addEventListener('click',function(){probe('/api/v1/trains/live');});\n"
        "})();\n</script>\n</body>\n</html>\n");
    return 200u;
}

RAIL_DEF uint16_t rail_ui_render_passenger_ssr(const rail_ui_static_cache_t *cache,
                                               bool has_3d_module,
                                               bool feed_stale,
                                               const char *nonce,
                                               rail_buf_t *b)
{
    rail_telemetry_snap_t tsnap;

    rail_telemetry_snapshot(&tsnap);
    rail_ui__begin(b, nonce, RAIL_UI__PASSENGER, false, "Rail tickets and travel", "main-content",
        "This is a demo. No money is taken. Tickets and Wallet files are <strong>NOT VALID FOR TRAVEL</strong>.");
    (void)rail_buf_put_cstr(b,
        "<div class=\"heading\"><h1>Rail tickets and travel</h1>\n"
        "<details><summary>Sign in or register</summary><div>\n"
        "<p class=\"muted-sm\" id=\"acct-status\" role=\"status\">Sign in to manage your bookings and wallet passes.</p>\n"
        "<form id=\"acct-form\" method=\"post\" action=\"/api/v1/mobile/login\" class=\"row\"><label>Email address<input id=\"a-email\" type=\"email\" required maxlength=\"95\" autocomplete=\"username\" size=\"24\"></label>\n"
        "<label>Password<input id=\"a-pw\" type=\"password\" required minlength=\"8\" maxlength=\"127\" autocomplete=\"current-password\" placeholder=\"At least 8 characters\" size=\"18\"></label>\n"
        "<button class=\"cta\" type=\"submit\" id=\"btn-acct-login\">Sign in</button>\n"
        "<button class=\"sec\" type=\"submit\" id=\"btn-acct-reg\">Register</button></form><button type=\"button\" id=\"acct-out\" class=\"sec hidden\">Sign out on all devices</button></div></details></div>\n"
        "<details class=\"hidden\" id=\"updates\"><summary>Travel updates</summary><div><div id=\"alerts\" aria-live=\"polite\"></div><button class=\"link\" id=\"refresh-alerts\">Refresh updates</button></div></details>"

        "<div role=\"tablist\" aria-label=\"Passenger services\">\n"
        "<button class=\"tab\" role=\"tab\" id=\"t1\" aria-selected=\"true\" aria-controls=\"p1\">Plan &amp; book</button>\n"
        "<button class=\"tab\" role=\"tab\" id=\"t2\" aria-label=\"Demo departure board\" aria-selected=\"false\" aria-controls=\"p2\">Departure board</button>\n"
        "<button class=\"tab\" role=\"tab\" id=\"t3\" aria-label=\"My tickets and Delay Repay\" aria-selected=\"false\" aria-controls=\"p3\"><span>My </span>tickets <span>&amp; Delay Repay</span></button></div>\n"
        "<section id=\"p1\" role=\"tabpanel\" aria-labelledby=\"t1\">\n"
        "<div class=\"hero-card\"><h2>Plan your journey</h2>\n"
        "<p class=\"muted-sm\" id=\"station-hint\">Search 2,595 GB stations. Train times and bookings are simulated.</p>\n"
        "<div class=\"stations\">\n");
    (void)rail_buf_put_cstr(b,
        "<div class=\"combo-wrap\"><label for=\"c-from\">From"
        "<input id=\"c-from\" role=\"combobox\" aria-describedby=\"station-hint\" aria-autocomplete=\"list\" aria-expanded=\"false\" "
        "aria-controls=\"lb-from\" autocomplete=\"off\" value=\"KGX - London King’s Cross\"></label>"
        "<ul id=\"lb-from\" role=\"listbox\" class=\"combo-list hidden\"></ul></div>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-swap\" aria-label=\"Swap Origin and Destination\">&#8644;</button>\n"
        "<div class=\"combo-wrap\"><label for=\"c-to\">To"
        "<input id=\"c-to\" role=\"combobox\" aria-describedby=\"station-hint\" aria-autocomplete=\"list\" aria-expanded=\"false\" "
        "aria-controls=\"lb-to\" autocomplete=\"off\" value=\"EDB - Edinburgh Waverley\"></label>"
        "<ul id=\"lb-to\" role=\"listbox\" class=\"combo-list hidden\"></ul></div>\n"
        "</div>\n"
        "<div class=\"pills\"><span class=\"muted-sm\">Popular stations</span>\n"
        "<button class=\"pill\" type=\"button\" data-hub=\"KGX\" title=\"London King’s Cross\" data-name=\"London King’s Cross\">KGX</button>\n"
        "<button class=\"pill\" type=\"button\" data-hub=\"EUS\" title=\"London Euston\" data-name=\"London Euston\">EUS</button>\n"
        "<button class=\"pill\" type=\"button\" data-hub=\"PAD\" title=\"London Paddington\" data-name=\"London Paddington\">PAD</button>\n"
        "<button class=\"pill\" type=\"button\" data-hub=\"EDB\" title=\"Edinburgh Waverley\" data-name=\"Edinburgh Waverley\">EDB</button>\n"
        "<button class=\"pill\" type=\"button\" data-hub=\"MAN\" title=\"Manchester Piccadilly\" data-name=\"Manchester Piccadilly\">MAN</button>\n"
        "<button class=\"pill\" type=\"button\" data-hub=\"BHM\" title=\"Birmingham New Street\" data-name=\"Birmingham New Street\">BHM</button>\n"
        "</div>\n");
    (void)rail_buf_put_cstr(b,
        "<div id=\"test-planner\"><div class=\"options\">\n"
        "<label>Simulation date<input type=\"date\" id=\"b-date\" required value=\"2026-07-15\" min=\"2025-01-01\" max=\"2035-12-31\"></label>\n"
        "<label>Departure<select id=\"b-time\">");
    for (unsigned m = 5u * 60u; m <= 23u * 60u; m += 30u) {
        (void)rail_buf_printf(b, "<option value=\"%02u%02u\"%s>%02u:%02u</option>",
                              m / 60u, m % 60u, m == 11u * 60u ? " selected" : "", m / 60u, m % 60u);
    }
    (void)rail_buf_put_cstr(b,
        "</select></label>\n"
        "<label>Ticket type<select id=\"b-tier\">"
        "<option value=\"advance\">Advance</option>"
        "<option value=\"offpeak\" selected>Off-Peak</option>"
        "<option value=\"anytime\">Anytime</option></select></label>\n"
        "<label>Railcard<select id=\"b-rc\"><option value=\"NONE\">None</option>");
    if (cache && cache->opts_rc_ptr && cache->opts_rc_len > 0u) {
        (void)rail_buf_put_bytes(b, cache->opts_rc_ptr, cache->opts_rc_len);
    } else {
        rail_ui__render_railcard_options(b);
    }
    (void)rail_buf_put_cstr(b,
        "</select></label></div>\n"
        "<div class=\"row actions\"><button class=\"cta\" type=\"button\" id=\"btn-search\">Find best fares</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-seats\" aria-expanded=\"false\" aria-controls=\"seat-panel\">Choose a seat</button>\n"
        "<label class=\"chk-row\"><input type=\"checkbox\" id=\"b-bike\">Reserve a free cycle space</label></div>\n");
    if (has_3d_module) {
        (void)rail_buf_put_cstr(b, "<a id=\"lnk-3d\" href=\"/journey-3d?from=KGX&amp;to=EDB\">3D seat view</a>");
    }
    (void)rail_buf_put_cstr(b,
        "<div id=\"fare-results\" aria-live=\"polite\"></div>\n"
        "<div id=\"seat-error\" role=\"alert\"></div>\n"
        "<div id=\"seat-panel\" class=\"hidden\"><h3>Choose a coach and seat</h3>\n"
        "<div id=\"coach-tabs\" class=\"coach-bar\"></div><p id=\"seat-meta\" role=\"status\"></p>\n"
        "<div class=\"coach-layout\"><div class=\"car\"><strong id=\"direction\"></strong>\n"
        "<div id=\"seat-grid\" class=\"seat-grid\"></div></div>\n"
        "<div><div class=\"choice\" role=\"status\"><b id=\"chosen\">Choose an available seat</b>\n"
        "<div id=\"features\">Leave blank for automatic allocation.</div><button class=\"link hidden\" id=\"clear-seat\">Clear selection</button></div>\n"
        "<div class=\"legend\"><span>Available</span><span class=\"picked\">Selected</span><span class=\"taken\">Reserved</span>\n"
        "<span class=\"prm\">Wheelchair space</span><span class=\"cycle\">Cycle space</span></div>\n"
        "<button id=\"cycle\" aria-pressed=\"false\">Reserve cycle space</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-bike-only\">Reserve bike space only (existing ticket)</button>\n"
        "<p class=\"muted-sm\">You can book a free cycle space even when all seats are taken.</p></div></div></div>\n"
        "<div id=\"bike-out\" aria-live=\"polite\"></div>\n"
        "<div class=\"row booking\"><button class=\"sec\" type=\"button\" id=\"btn-book\">Book a test ticket</button>\n"
        "<span class=\"muted-sm\" id=\"booking-hint\">Sign in before booking to keep your tickets after a reload. Guest tickets last only on this page.</span></div>\n"
        "<div id=\"booking-error\" role=\"alert\"></div><div id=\"ticket-area\" aria-live=\"polite\"></div>\n"
        "<button class=\"link hidden\" type=\"button\" id=\"btn-verify-utn\">Test ticket at a station gate</button><p id=\"gate-result\" role=\"status\"></p>\n"
        "</div></div><details><summary>View the UK rail network map</summary><div>\n"
        "<p id=\"map-choice\" role=\"status\">Select a station for your starting point, then another for your destination.</p>\n");
    if (cache && cache->svg_map_ptr && cache->svg_map_len > 0u) {
        (void)rail_buf_put_bytes(b, cache->svg_map_ptr, cache->svg_map_len);
    } else {
        rail_ui__render_uk_svg_map(b);
    }
    (void)rail_buf_put_cstr(b,
        "</div></details>\n</section>\n");
    (void)rail_buf_put_cstr(b,
        /* VIEW 2: LIVE DEPARTURE BOARDS + STALE-FEED HONESTY */
        "<section id=\"p2\" role=\"tabpanel\" aria-labelledby=\"t2\" class=\"hidden\">\n"
        "<div class=\"hero-card\">\n"
        "<div id=\"test-departures\"><h2>Simulated departures</h2>\n");
    if (feed_stale)
        (void)rail_buf_put_cstr(b, "<div class=\"feed-warn\" role=\"alert\">Simulated feed updates are delayed.</div>\n");
    (void)rail_buf_put_cstr(b,
        "<div class=\"row\">\n"
        "<label>Operator code (optional)<input id=\"lv-toc\" placeholder=\"e.g. GR, GW, VT\" maxlength=\"3\" size=\"12\"></label>\n"
        "<button class=\"cta\" type=\"button\" id=\"btn-live-refresh\">Refresh departures</button>\n"
        "<span id=\"feed-pill\" class=\"badge\">Checking test feed...</span>\n"
        "</div>\n"
        "<div id=\"live-board\" class=\"scroll\" aria-live=\"polite\"></div></div>\n"
        "</div>\n</section>\n"
        /* VIEW 3: MY TICKETS, DELAY REPAY, UNIFIED AFTERCARE & SANDBOX */
        "<section id=\"p3\" role=\"tabpanel\" aria-labelledby=\"t3\" class=\"hidden\">\n"
        "<div class=\"hero-card\">\n"
        "<h2>My test tickets</h2><div class=\"row\">\n"
        "<label>Booking ID<input id=\"af-bk\" type=\"text\" inputmode=\"numeric\" pattern=\"[1-9][0-9]{0,14}\" maxlength=\"15\" placeholder=\"Booking number\" required></label>\n"
        "<button class=\"cta\" type=\"button\" id=\"btn-aftercare\">Check ticket options</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-recover\">Recover ticket</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-my-bks\">Show my bookings</button>\n"
        "</div>\n"
        "<div id=\"aftercare-out\" aria-live=\"polite\"></div>\n"
        "<h2>Delay Repay</h2><p>Enter a booking ID above. Your test claim uses the recorded delay, fare and operator’s scheme.</p>\n"
        "<button class=\"cta\" type=\"button\" id=\"btn-dr\">Submit test claim</button>\n"
        "<div id=\"dr-out\" aria-live=\"polite\"></div>\n"
        "<h3>Estimate compensation</h3><p class=\"hint\">Try different delays and fares without submitting a claim.</p>\n"
        "<div class=\"row\">\n"
        "<label>Compensation scheme<select id=\"dr-reg\"><option value=\"UK_DR15\">UK NRCoT Delay Repay 15</option>"
        "<option value=\"UK_DR30\">UK NRCoT Delay Repay 30</option>"
        "<option value=\"UK_DR60\">UK NRCoT Delay Repay 60</option>"
        "<option value=\"EU_2021_782\">Reg (EU) 2021/782</option></select></label>\n"
        "<label>Delay (minutes)<input id=\"dr-min\" type=\"number\" value=\"45\" min=\"0\" max=\"10080\" required></label>\n"
        "<label><span id=\"dr-unit\">Ticket price (pence)</span><input id=\"dr-fare\" type=\"number\" value=\"8300\" min=\"0\" max=\"9007199254740991\" required></label>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-estimate\">Estimate compensation</button>\n"
        "</div>\n"
        "<div id=\"estimate-out\" aria-live=\"polite\"></div>\n"
        "<h2>Pay-as-you-go GPS (barrier-free rural stations)</h2>\n"
        "<p class=\"hint\">Find a nearby station by sending your location once, with your permission. Simulations use only the preset. Choose a start for check-in, then a destination for automatic check-out. You can also try check-out alone.</p>\n"
        "<div class=\"row\">\n"
        "<label>Remote rural halt preset<select id=\"gps-preset\">"
        "<option value=\"5676021,-469060,CRR\">Corrour (CRR) — Highland halt (no road, no barriers, no signal)</option>"
        "<option value=\"5258979,163038,BYA\">Berney Arms (BYA) — Norfolk Broads request stop</option>"
        "<option value=\"5208227,-368695,SUG\">Sugar Loaf (SUG) — Heart of Wales rural halt</option>"
        "<option value=\"5700599,-582960,MLG\">Mallaig (MLG) — West Highland terminus</option>"
        "</select></label>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-gps-perm\">Find station near me</button>\n"
        "<button class=\"cta\" type=\"button\" id=\"btn-gps-in\">Simulate GPS check-in</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-gps-beout\">Simulate automatic check-out (Be-Out)</button>\n"
        "</div>\n"
        "<div id=\"gps-out\" aria-live=\"polite\"></div>\n"
        "</div>\n"
        "<details class=\"drawer\"><summary>Engineering sandbox</summary><div>Hot path allocations (hot_path_mallocs): ");
    (void)rail_buf_put_u64(b, tsnap.counters[RAIL_CTR_HOT_PATH_MALLOCS]);
    (void)rail_buf_put_cstr(b,
        "<div class=\"row\">\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-gate-sim\">Simulate Contactless Tap (PAD)</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-settle\">GBP T+1 RSP Settlement</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-rdg-gw\">6 RDG/NR Industry Gateways</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-audit\">Verify SHA-256 Audit Chain</button>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-sbom\">CycloneDX SBOM</button>\n"
        "</div>\n"
        "<pre id=\"out-sandbox\" tabindex=\"0\" role=\"region\" aria-label=\"Sandbox result\" class=\"hidden\"></pre>\n"
        "</div></details>\n</section>\n");
    rail_ui__footer(b);
    rail_ui__tabs(b, nonce);
    (void)rail_buf_put_cstr(b,
        "(function(){\nvar operators={TL:'Thameslink',SN:'Southern',GX:'Gatwick Express',");
    size_t toc_count = 0u;
    const rail_uk_toc_t *tocs = rail_uk_tocs(&toc_count);
    for (size_t i = 0u; i < toc_count; ++i) {
        if (tocs[i].portal_role != RAIL_UK_ROLE_TOC || strchr(tocs[i].name, '<')) continue;
        (void)rail_buf_printf(b, "\"%s\":\"", tocs[i].entity_code);
        (void)rail_json_escape(b, tocs[i].name, strlen(tocs[i].name));
        (void)rail_buf_put_cstr(b, "\",");
    }
    (void)rail_buf_put_cstr(b,
        "};function operatorName(code){return operators[code]||code;}\n"
        "var st={from:'KGX',to:'EDB',token:'',subId:'',lastUtn:'',lastBk:0,rtd:'',seatIdx:-1,epoch:0,coaches:[],curCoach:0,pickTo:false,reqSeq:0};\n"
        "var hubs=[{c:'KGX',n:'London King’s Cross'},{c:'EUS',n:'London Euston'},{c:'PAD',n:'London Paddington'},"
        "{c:'STP',n:'London St Pancras International'},{c:'WAT',n:'London Waterloo'},{c:'EDB',n:'Edinburgh Waverley'},"
        "{c:'GLC',n:'Glasgow Central'},{c:'MAN',n:'Manchester Piccadilly'},{c:'BHM',n:'Birmingham New Street'},"
        "{c:'BRI',n:'Bristol Temple Meads'},{c:'YRK',n:'York'},{c:'NCL',n:'Newcastle'},{c:'CDF',n:'Cardiff Central'},"
        "{c:'LDS',n:'Leeds'},{c:'PNZ',n:'Penzance'},{c:'MLG',n:'Mallaig',regional:true}];\n"
        "var stCache=new Map();\n"
        "function $(id){return document.getElementById(id);}\n"
        "function el(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt!==undefined)e.textContent=String(txt);return e;}\n"
        "function clr(node){while(node.firstChild)node.removeChild(node.firstChild);}\n"
        "async function api(url,body,auth){\n"
        "  var hdrs={};if(body)hdrs['Content-Type']='application/json';\n"
        "  if(auth&&st.token)hdrs['Authorization']='Bearer '+st.token;\n"
        "  try{\n"
        "    var r=await fetch(url,{method:body?'POST':'GET',headers:hdrs,cache:url.startsWith('/api/v1/trains/live')||url.startsWith('/api/v1/rail/')?'no-store':'default',body:body?JSON.stringify(body):undefined});\n"
        "    var t=await r.text();try{return{status:r.status,data:JSON.parse(t)};}catch(e){return{status:r.status,data:t};}\n"
        "  }catch(e){return{status:503,data:{error:{message:'Connection lost. Check your account before trying again.'}}};}\n"
        "}\n"
        "var boardSeq=0;\n");
    (void)rail_buf_put_cstr(b,
        "var picked={},keys=['from','to'],combos={};\n"
        "function norm(s){return s.toLowerCase().replace(/[ ’‘'.-]/g,'');}\n"
        "async function lookup(q,signal){\n"
        "  q=norm(q);if(q.length<2)return hubs;\n"
        "  if(stCache.has(q))return stCache.get(q);\n"
        "  var r=await fetch('/api/v1/stations?q='+encodeURIComponent(q)+'&scope=gb&limit=10',{signal});\n"
        "  if(!r.ok)throw Error();\n"
        "  var list=(await r.json()).stations.map(s=>({c:s.crs,n:s.name,regional:s.regional}));\n"
        "  if(stCache.size>=64)stCache.clear();stCache.set(q,list);return list;\n"
        "}\n"
        "function pick(k,it){\n"
        "  combos[k].close();var inp=$('c-'+k);\n"
        "  inp.setCustomValidity('');inp.value=it.c+' - '+it.n;st[k]=it.c;picked[k]=it;\n"

        "  st.pickTo=k==='from';sync3d();\n"
        "}\n"
        "function wireCombo(key){\n"
        "  var inp=$('c-'+key),lb=$('lb-'+key),timer,ctrl,idx=-1,items=[];\n"
        "  function close(){\n"
        "    clearTimeout(timer);ctrl?.abort();inp.removeAttribute('aria-activedescendant');\n"
        "    lb.classList.add('hidden');inp.setAttribute('aria-expanded','false');idx=-1;\n"
        "  }\n"
        "  function draw(list,error){\n"
        "    items=list.slice(0,10);clr(lb);idx=-1;\n"
        "    if(!items.length)lb.append(el('li','combo-opt',error||'No matching GB stations'));\n"
        "    items.forEach((it,i)=>{\n"
        "      var li=el('li','combo-opt');li.id=lb.id+'-'+i;li.setAttribute('role','option');li.setAttribute('aria-selected','false');\n"
        "      li.append(el('span','',it.n),el('span','crs-tag',it.c));\n"
        "      li.addEventListener('mousedown',e=>e.preventDefault());li.addEventListener('click',()=>pick(key,it));lb.append(li);\n"
        "    });\n"
        "    lb.classList.remove('hidden');inp.setAttribute('aria-expanded','true');\n"
        "  }\n"
        "  async function query(){\n"
        "    close();ctrl=new AbortController();var signal=ctrl.signal;\n"
        "    try{var list=await lookup(inp.value.split(' - ')[0],signal);if(!signal.aborted)draw(list);}\n"
        "    catch(e){if(!signal.aborted)draw([],'Station search unavailable. Try again.');}\n"
        "  }\n"
        "  inp.addEventListener('focus',()=>{st.pickTo=key==='to';if(!inp.value)draw(hubs);else if(st[key])inp.select();});\n"
        "  inp.addEventListener('input',()=>{\n"
        "    close();inp.setCustomValidity('');st[key]='';picked[key]=null;timer=setTimeout(query,100);\n"
        "    sync3d();\n"
        "  });\n"
        "  inp.addEventListener('blur',close);\n"
        "  inp.addEventListener('keydown',e=>{\n"
        "    if(e.isComposing)return;\n"
        "    if(e.key==='Escape'){close();return;}\n"
        "    if(e.key==='Enter'){\n"
        "      e.preventDefault();\n"
        "      if(idx>=0)pick(key,items[idx]);else{close();$('btn-search').click();}\n"
        "      return;\n"
        "    }\n"
        "    if(!['ArrowDown','ArrowUp'].includes(e.key))return;\n");
    (void)rail_buf_put_cstr(b,
        "    e.preventDefault();if(lb.classList.contains('hidden')){query();return;}\n"
        "    if(!items.length)return;\n"
        "    idx=e.key==='ArrowDown'?(idx+1)%items.length:idx<=0?items.length-1:idx-1;\n"
        "    Array.from(lb.children).forEach((li,i)=>li.setAttribute('aria-selected',String(i===idx)));\n"
        "    inp.setAttribute('aria-activedescendant',lb.children[idx].id);lb.children[idx].scrollIntoView({block:'nearest'});\n"
        "  });\n"
        "  combos[key]={close,draw};\n"
        "}\n"
        "keys.forEach(wireCombo);\n"
        "async function validStations(){\n"
        "  var out=$('fare-results'),version=()=>st.reqSeq;\n"
        "  for(var k of keys){\n"
        "    if(st[k])continue;\n"
        "    combos[k].close();\n"
        "    var inp=$('c-'+k),q=norm(inp.value),seq=version(),it;\n"
        "    try{\n"
        "      var list=q.length>=2?await lookup(q):[];\n"
        "      if(seq!==version())return false;\n"
        "      it=list.find(s=>s.c.toLowerCase()===q)||list.find(s=>norm(s.n)===q);\n"
        "      if(!it&&list.length===1&&norm(list[0].n).includes(q))it=list[0];\n"
        "    }catch(e){if(seq===version())out.textContent='Station search unavailable. Try again.';return false;}\n"
        "    if(!it){\n"
        "      if(list.length){\n"
        "        inp.focus();combos[k].draw(list);\n"
        "        out.textContent='Choose a '+(k==='to'?'destination':'departure')+' station from the list.';return false;\n"
        "      }\n"
        "      inp.setCustomValidity('Enter a station code or choose a station from the list.');inp.reportValidity();return false;\n"
        "    }\n"
        "    pick(k,it);\n"
        "  }\n"

        "  if(st.from===st.to){out.textContent='Choose different stations for your journey.';return false;}\n"
        "  return $('b-date').reportValidity();\n"
        "}\n"
        "function availability(cancelled){\n"
        "  st.cancelled=cancelled;$('btn-book').disabled=cancelled||!!st.booking;\n"
        "  $('btn-seats').disabled=$('b-bike').disabled=cancelled;\n"
        "  if(cancelled)$('btn-book').textContent='Service cancelled';\n"
        "}\n"
        "function sync3d(){\n"
        "  $('b-bike').checked=false;syncCycle();\n"
        "  st.reqSeq++;chooseSeat(null);st.rtd='';st.epoch=0;st.leg=0;st.curCoach=-1;st.quote=null;\n"
        "  clr($('seat-error'));clr($('booking-error'));clr($('fare-results'));\n"
        "  availability(false);$('btn-book').className='sec';$('btn-book').textContent='Book a test ticket';\n"
        "  $('seat-panel').classList.add('hidden');$('btn-seats').setAttribute('aria-expanded','false');\n"
        "  var l=$('lnk-3d');if(l){l.hidden=!st.from||!st.to||st.from===st.to||keys.some(k=>picked[k]?.regional);l.href='/journey-3d?'+new URLSearchParams(journey());}\n"
        "  $('map-choice').textContent='From '+(st.from||'…')+' to '+(st.to||'…')+'. Next selection changes '+(st.pickTo?'destination.':'origin.');\n"
        "}\n"
        "$('btn-swap').addEventListener('click',()=>{\n"
        "  [st.from,st.to]=[st.to,st.from];[picked.from,picked.to]=[picked.to,picked.from];\n"
        "  var a=$('c-from'),b=$('c-to');[a.value,b.value]=[b.value,a.value];a.setCustomValidity('');b.setCustomValidity('');\n"
        "  sync3d();\n"
        "});\n"
        "document.querySelectorAll('button.pill').forEach(b=>b.addEventListener('click',()=>{\n"
        "  pick(st.pickTo?'to':'from',{c:b.dataset.hub,n:b.dataset.name});\n"
        "}));\n"
        "function selectStation(e){\n"
        "  var g=e.target.closest('.stn');if(!g||(e.type==='keydown'&&e.key!=='Enter'&&e.key!==' '))return;\n"
        "  e.preventDefault();pick(st.pickTo?'to':'from',{c:g.dataset.crs,n:g.getAttribute('aria-label').slice(0,-6)});\n"
        "}\n"
        "$('maps').addEventListener('click',selectStation);$('maps').addEventListener('keydown',selectStation);\n"
        "['focusin','pointerover','click'].forEach(ev=>$('maps').addEventListener(ev,e=>{var g=e.target.closest('.stn');if(g)$('map-name').textContent=g.getAttribute('aria-label');}));\n");
    (void)rail_buf_put_cstr(b,
        "/* Passenger account updates */\n");
    (void)rail_buf_put_cstr(b,
        "var alertSeq=0,lastNotice=0;\n"
        "async function updates(){\n"
        "  if(!st.token||document.hidden)return;\n"
        "  var seq=++alertSeq,box=$('alerts'),cards=[],names={CANCELLED:'Cancelled',DELAY:'Delayed',PLATFORM_CHANGE:'Platform change',CONSIST_SWAP:'Train formation changed',DELAY_REPAY_READY:'Delay Repay available',ASSIST_CONFIRMED:'Assistance confirmed'};\n"
        "  try{\n"
        "    var r=await api('/api/v1/mobile/notifications?unacked=1',null,true);\n"
        "    if(seq!==alertSeq)return;if(r.status===401){expired();return;}\n"
        "    if(!r.data.notifications)throw Error();var changed=false;\n"
        "    for(var n of r.data.notifications){\n"
        "      let id=n.notif_id,card=el('div','update'),ack=el('button','link','Mark as read');card.dataset.notice=id;\n"
        "      var title=names[n.kind]||'Journey update';\n"
        "      if(n.kind==='CONSIST_SWAP'){\n"
        "        if(n.reason_code==='NEW_SEAT')title='Your seat has changed';else if(n.reason_code==='NO_SEAT')title='Seat unavailable';\n"
        "        if(n.booking_id===st.lastBk)changed=true;\n"
        "      }\n"
        "      card.append(el('b','',title+' · Booking '+n.booking_id));\n"
        "      card.append(el('div','',[n.delay_min?n.delay_min+' min':'',n.platform&&(/^(plat|platform) /i.test(n.platform)?n.platform:'Platform '+n.platform),n.reason_text,n.repay_minor?money(n.repay_minor,n.currency):''].filter(Boolean).join(' · ')),ack);\n"
        "      ack.addEventListener('click',async()=>{ack.disabled=true;\n"
        "        var a=await api('/api/v1/mobile/notifications/ack',{notif_id:id},true);ack.disabled=false;\n"
        "        if(a.status<300){head.focus();updates();}else ack.textContent='Could not mark as read. Try again.';});\n"
        "      cards.push(card);\n"
        "    }\n"
        "    if(r.data.notifications.length&&r.data.notifications[0].notif_id>lastNotice){\n"
        "      lastNotice=r.data.notifications[0].notif_id;$('updates').open=true;\n"
        "      if($('aftercare-out').querySelector('.report details'))care('my-bks',true);\n"
        "    }\n"
        "    var head=document.querySelector('#updates summary');head.textContent=cards.length?cards.length+' travel update'+(cards.length===1?'':'s'):'Travel updates';head.classList.toggle('pill-warn',!!cards.length);\n"
        "    if(changed&&$('ticket-area').querySelector('.eticket-body')){\n"
        "      st.lastUtn='';clr($('gate-result'));$('btn-verify-utn').classList.add('hidden');\n"
        "      $('ticket-area').replaceChildren(el('p','feed-warn','Train changed. See My tickets for your current seat and download a fresh pass.'));\n"
        "    }\n"
        "    if(!cards.length)cards.push(el('span','','No unread alerts.'));\n"
        "    var focus=box.contains(document.activeElement);\n"
        "    if(focus&&box.children.length===cards.length&&cards.every((c,i)=>c.dataset.notice===box.children[i].dataset.notice))return;\n"
        "    box.replaceChildren(...cards);if(focus)head.focus();\n"
        "  }catch(e){if(seq===alertSeq)box.textContent='Updates unavailable. Refresh or sign in again.';}\n"
        "}\n"
        "$('t3').addEventListener('click',updates);$('refresh-alerts').addEventListener('click',updates);\n"
        "document.addEventListener('visibilitychange',updates);setInterval(updates,60000);\n");
    (void)rail_buf_put_cstr(b,
        "var signingIn=false;\n"
        "function resetResult(id){var box=$(id);clr(box);box.dataset.seq=String(+(box.dataset.seq||0)+1);}\n"
        "function clearAccount(){\n"
        "  ++alertSeq;++gpsSeq;gpsStart='';lastNotice=0;st.lastUtn=st.lastRtd=st.lastRoute='';st.lastBk=0;st.token='';st.subId='';\n"
        "  ['aftercare-out','dr-out','estimate-out','ticket-area','gate-result','bike-out','booking-error','alerts','gps-out'].forEach(resetResult);\n"
        "  $('btn-verify-utn').classList.add('hidden');$('af-bk').value='';$('dr-fare').value='';$('dr-min').value='';\n"
        "}\n"
        "function expired(){\n"
        "  clearAccount();$('updates').classList.add('hidden');$('acct-form').hidden=false;$('acct-out').classList.add('hidden');\n"
        "  document.querySelector('.heading summary').textContent='Sign in or register';document.querySelector('.heading details').open=true;\n"
        "  $('booking-hint').textContent='Sign in before booking to keep your tickets after a reload. Guest tickets last only on this page.';\n"
        "  $('acct-status').textContent='Your session has ended. Sign in again.';\n"
        "}\n"
        "async function doAuth(isReg,demo=false){\n"
        "  if(signingIn)return;\n"
        "  var em=$('a-email').value.trim(),pw=$('a-pw').value;\n"
        "  if(demo){\n"
        "    if(em||pw){document.querySelector('.heading details').open=true;$('acct-status').textContent='Sign in or register to continue.';return;}\n"
        /* Keep generated identifiers distinct from card numbers rejected by PII validation. */
        "    var ids=crypto.getRandomValues(new Uint32Array(6));em='pax'+ids[0].toString(36)+'x'+ids[1].toString(36)+'@example.test';pw='Demo!'+ids.slice(2).join('-');\n"
        "  }else if(!$('a-email').reportValidity()||!$('a-pw').reportValidity())return;\n"
        "  signingIn=$('btn-acct-login').disabled=$('btn-acct-reg').disabled=true;\n"
        "  $('acct-status').textContent=isReg?'Creating your account…':'Signing in…';\n"
        "  var r=await api(isReg?'/api/v1/mobile/register':'/api/v1/mobile/login',{email:em,password:pw,name:'Demo Commuter'});\n"
        "  signingIn=$('btn-acct-login').disabled=$('btn-acct-reg').disabled=false;\n"
        "  if(r.data&&r.data.access_token){clearAccount();st.token=r.data.access_token;st.subId=r.data.subject_id||'';$('acct-status').textContent='Signed in as '+em;\n"
        "    if(demo)$('acct-status').textContent='Temporary test account. Sign out to use your own account.';\n"
        "    if(!demo)$('booking-hint').textContent='Test tickets are saved to your demo account. No money will be taken.';\n"
        "    document.querySelector('.heading summary').textContent='Your account';$('a-pw').value='';\n"
        "    $('acct-form').hidden=true;$('acct-out').classList.remove('hidden');document.querySelector('.heading details').open=false;\n"
        "    if(!demo)document.querySelector('.heading summary').focus();$('updates').classList.remove('hidden');updates();}\n"
        "  else{$('acct-status').textContent=r.data?.error?.message||r.data?.message||'Could not sign in. Check your details.';}\n"
        "}\n"
        "$('acct-out').addEventListener('click',async function(){\n"
        "  var r=await api('/api/v1/mobile/logout',{},true);if(r.status===200||r.status===401)location.reload();else $('acct-status').textContent='Could not sign out. Try again.';});\n"
        "$('acct-form').addEventListener('submit',function(e){e.preventDefault();doAuth(e.submitter===$('btn-acct-reg'));});\n");
    (void)rail_buf_put_cstr(b,
        "function journey(){\n"
        "  return {from:st.from,to:st.to,date:$('b-date').value,time:$('b-time').value,tier:$('b-tier').value,railcard:$('b-rc').value};\n"
        "}\n"
        "function departure(j){return j.date.split('-').reverse().join('/')+' · '+j.time.slice(0,2)+':'+j.time.slice(2);}\n"
        "function arrival(it){return it.arr_hhmm+(it.arrival_day_offset?' (+'+it.arrival_day_offset+' day)':'');}\n"
        "function money(p,c){return (c==='EUR'?'€':'£')+(p/100).toFixed(2);}\n"
        "function stops(leg){return (leg.from_name||leg.from)+' → '+(leg.to_name||leg.to);}\n"
        "function setService(it){\n"
        "  var leg=it.legs[0],rtd=it.route_train_date||'C'+String(leg.corridor_id).padStart(2,'0')+'-'+$('b-date').value+'-'+$('b-time').value;\n"
        "  if(st.rtd&&(st.rtd!==rtd||st.leg!==leg.segment_mask))sync3d();\n"
        "  st.rtd=rtd;st.leg=leg.segment_mask;st.first=leg.from+' → '+leg.to;\n"
        "  if($('lnk-3d'))$('lnk-3d').hidden=!!it.regional||!!it.cancelled;\n"
        "}\n"
        "function timetable(it,tier,fmt){\n"
        "  var details=el('details');\n"
        "  details.append(el('summary','','Compare departure times and '+tier+' fares'));\n"
        "  details.addEventListener('toggle',()=>{\n"
        "    if(!details.open||details.children.length>1)return;\n"
        "    var wrap=el('div','times'),table=el('table'),head=el('thead'),row=el('tr'),body=el('tbody');\n"
        "    for(var title of ['Depart','Est. arrival','Through fare'])row.append(el('th','',title));\n"
        "    head.append(row);table.append(head,body);wrap.append(table);details.append(wrap);\n"
        "    for(let d of it.departures){\n"
        "      var tr=el('tr'),td=el('td'),time=el('button','link',d.dep_hhmm);\n"
        "      time.type='button';time.setAttribute('aria-label','Choose '+d.dep_hhmm+' departure');\n"
        "      if(d.time===$('b-time').value){tr.setAttribute('aria-current','true');td.append(el('strong','',d.dep_hhmm));}\n"
        "      else{\n"
        "        time.addEventListener('click',async()=>{\n"
        "          $('b-time').value=d.time;sync3d();\n"
        "          await search();$('fare-title')?.focus();\n"
        "        });\n"
        "        td.append(time);\n"
        "      }\n"
        "      tr.append(td,el('td','',arrival(d)),el('td','',fmt(d.selected_fare_p)));body.append(tr);\n"
        "    }\n"
        "  });\n"
        "  return details;\n"
        "}\n"
        "function drawFares(bf,sp,sr){\n"
        "  var out=$('fare-results'),it=sr.itineraries[0],j=journey();clr(out);\n"
        "  if(it.cancelled)sync3d();setService(it);availability(!!it.cancelled);\n"
        "  var tier=$('b-tier'),fmt=p=>money(p,it.currency),grid=el('div','fare-grid'),cta=$('btn-book');\n"
        "  var options=Array.from(tier.options,o=>({key:o.value,name:o.text,p:o.value===j.tier?it.selected_fare_p:it['discounted_'+o.value+'_p']}));\n"
        "  var low=Math.min(...options.map(o=>o.p)),saved=sp.co2_estimate?.saved_vs_car_g;\n"
        "  var title=el('h3','',st.from+' → '+st.to+' · '+it.dep_hhmm+' – '+arrival(it));\n"
        "  title.id='fare-title';title.tabIndex=-1;out.append(title);\n"
        "  var direct=it.legs.length===1&&it.legs[0].from===st.from&&it.legs[0].to===st.to;\n"
        "  var steps=it.regional?'Regional'+(it.via?' via '+it.via:''):direct?it.legs[0].toc:it.legs.map(l=>l.from+' → '+l.to+' ('+l.toc+')').join(' · ');\n"
        "  var mins=it.total_time_min,duration=(mins>=60?Math.floor(mins/60)+'h ':'')+(mins%60?mins%60+'m':'');\n"
        "  var info=el('div','muted-sm','Simulation · '+j.date.split('-').reverse().join('/')+' · '+duration+' · '+it.total_dist_km+' km');\n"
        "  info.append(el('span','service',steps+' · Service '+st.rtd));out.append(info);\n"
        "  if(it.cancelled||it.delay_min>0){\n"
        "    var warning=el('p',it.cancelled?'feed-warn':'pill-warn',it.cancelled?'This train is cancelled. Choose another departure.':'Delayed by '+it.delay_min+' min. Scheduled times shown above.');\n"
        "    warning.setAttribute('role','alert');out.append(warning);\n"
        "  }\n"
        "  if(it.legs[0].from!==st.from||it.legs.at(-1).to!==st.to)out.append(el('p','pill-warn','Includes a transfer between stations. Check the route above.'));\n"
        "  if(it.railcard_note&&j.railcard!=='NONE')out.append(el('p','muted-sm',it.railcard_note));\n"
        "  var times=el('div'),split=el('div'),note=el('p','selected-fare');\n");
    (void)rail_buf_put_cstr(b,
        "  if(it.departures?.length)times.append(timetable(it,tier.selectedOptions[0].text,fmt));\n"
        "  if(it.cancelled){out.append(times);return;}\n"
        "  grid.setAttribute('role','radiogroup');grid.setAttribute('aria-label','Choose a ticket type');\n"
        "  function summary(o,offer){\n"
        "    var count=offer?.legs.length,p=offer?offer.split_total_p:o.p;\n"
        "    st.quote={expected_fare_p:p,split:!!offer};\n"
        "    note.textContent='✓ '+o.name+' · '+(count?count+' tickets':'Through ticket')+' · '+fmt(p);\n"
        "    if(!offer&&p===bf.guaranteed_lowest_p&&bf.saving_vs_through_p>0)note.textContent+=' · Save '+fmt(bf.saving_vs_through_p)+' against '+fmt(bf.through_fare_p);\n"
        "    cta.className='cta';cta.textContent=(count?'Book '+count+' test tickets':'Book a test ticket')+' · '+fmt(p);\n"
        "  }\n"
        "  function showSplit(s,o){\n"
        "    if(!s?.is_split||!s.nrcot_14_2_valid||!(s.legs?.length>1)||s.through_fare_p!==o.p||s.split_total_p>=o.p)return;\n"
        "    var choice=el('div','split-choice'),label=el('label','chk-row'),use=el('input'),details=el('details'),legs=el('div');\n"
        "    use.type='checkbox';use.id='b-split';\n"
        "    var offer=el('span','',s.legs.length+' split tickets for '+fmt(s.split_total_p));\n"
        "    offer.append(el('b','','Save '+fmt(o.p-s.split_total_p)));label.append(use,offer);\n"
        "    use.addEventListener('change',()=>{st.reqSeq++;summary(o,use.checked?s:null);});\n"
        "    details.append(el('summary','','View ticket breakdown'));\n"
        "    legs.append(el('p','muted-sm','Keep all the tickets for this journey. Each has its own number and Wallet pass.'));\n"
        "    s.legs.forEach(l=>legs.append(el('div','',stops(l)+' · '+fmt(l.fare_p))));\n"
        "    if(s.nrcot_14_2_valid)legs.append(el('p','muted-sm','Split ticketing · NRCoT §14.2'));\n"
        "    details.append(legs);choice.append(label,details);split.append(choice);\n"
        "  }\n"
        "  for(let o of options){\n"
        "    var label=el('label','fare-card'),radio=el('input');\n"
        "    radio.type='radio';radio.name='fare';radio.value=o.key;radio.checked=o.key===j.tier;\n"
        "    label.append(radio,el('span','',o.name),el('strong','price-big',fmt(o.p)));\n"
        "    if(o.p===low)label.append(el('span','pill-ok','Lowest through fare'));\n"
        "    radio.addEventListener('change',async()=>{\n"
        "      tier.value=o.key;summary(o);clr(split);clr(times);var seq=++st.reqSeq,qs=new URLSearchParams(journey());\n"
        "      if($('lnk-3d'))$('lnk-3d').href='/journey-3d?'+qs;\n"
        "      var [s,r]=await Promise.all([api('/api/v1/search/split-tickets?'+qs),api('/api/v1/search?'+qs)]);\n"
        "      if(seq!==st.reqSeq)return;\n"
        "      var current=r.data?.itineraries?.[0];\n"
        "      if(current?.route_train_date!==it.route_train_date||current?.selected_fare_p!==o.p){\n"
        "        sync3d();out.textContent='The service or fare may have changed. Search again before booking.';return;\n"
        "      }\n"
        "      if(current.cancelled||current.delay_min!==it.delay_min){drawFares(bf,s.data||{},r.data);return;}\n"
        "      if(current.departures?.length)times.append(timetable(current,o.name,fmt));\n"
        "      showSplit(s.data,o);\n"
        "    });\n"
        "    grid.append(label);\n"
        "  }\n"
        "  out.append(times,grid,split,note);\n"
        "  var selected=options.find(o=>o.key===j.tier);summary(selected);showSplit(sp,selected);\n"
        "  var other={PAYG_CAP:'Pay as you go cap',FLEXI_8IN28:'Flexi season per trip'}[bf.best_option];\n"
        "  if(other)out.append(el('p','',other+': '+fmt(bf.guaranteed_lowest_p)+' (comparison only).'));\n");
    (void)rail_buf_put_cstr(b,
        "  if(saved)out.append(el('span','muted-sm','Estimated CO₂ saving compared with driving: '+(saved/1000).toFixed(1)+' kg.'));\n"
        "  comparison(out,it,j);\n"
        "}\n"
        "$('b-date').value=new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/London'}).format(new Date());\n"
        "['b-date','b-time','b-tier','b-rc'].forEach(id=>$(id).addEventListener('input',sync3d));\n"
        "async function search(){\n"
        "  if(!await validStations())return false;\n"
        "  var seq=++st.reqSeq,qs=new URLSearchParams(journey()),out=$('fare-results');\n"
        "  st.quote=null;out.textContent='Checking fares…';\n"
        "  var res=await Promise.all([api('/api/v1/fares/best-guidance?'+qs),api('/api/v1/search/split-tickets?'+qs),api('/api/v1/search?'+qs)]);\n"
        "  if(seq!==st.reqSeq)return false;\n"
        "  if(!res[2].data?.itineraries?.[0]?.legs?.length){\n"
        "    sync3d();out.textContent=[400,404].includes(res[2].status)?'No simulated fare from '+st.from+' to '+st.to+'. Check your stations, date and time.':'Fares unavailable. Try again.';return false;\n"
        "  }\n"
        "  drawFares(res[0].data||{},res[1].data||{},res[2].data);return !st.cancelled;\n"
        "}\n"
        "$('btn-search').addEventListener('click',async()=>{\n"
        "  clr($('booking-error'));await search();var out=$('fare-results');\n"
        "  if(out.textContent&&out.getBoundingClientRect().bottom>innerHeight)out.scrollIntoView({block:'nearest'});\n"
        "});\n");
    (void)rail_buf_put_cstr(b,
        "function chooseSeat(s){\n"
        "  st.seatIdx=s?s.i:-1;\n"
        "  $('chosen').textContent=s?'✓ Coach '+s.c+' · Seat '+s.r+s.l:'Choose an available seat';\n"
        "  $('features').textContent=s?[(s.a&512)?'Wheelchair space':(s.a&4)?'Window':'Aisle',(s.a&32)?'Forward facing':'Rear facing',(s.a&16)?'Table':''].filter(Boolean).join(' · '):'Leave blank for automatic allocation.';\n"
        "  $('clear-seat').classList.toggle('hidden',!s);\n"
        "}\n"
        "$('clear-seat').addEventListener('click',()=>{\n"
        "  chooseSeat(null);var b=$('seat-grid').querySelector('.picked');\n"
        "  if(b){b.classList.remove('picked');b.setAttribute('aria-pressed','false');b.focus();}\n"
        "});\n"
        "async function loadCoach(ci){\n"
        "  if(st.cancelled||(!st.rtd&&!await search()))return;\n"
        "  st.curCoach=ci;clr($('seat-error'));var rtd=st.rtd;\n"
        "  var r=await api('/api/v1/trains/seats?rtd='+encodeURIComponent(rtd)+'&coach='+ci+(st.leg?'&leg_mask='+st.leg:''));\n"
        "  if(ci!==st.curCoach||rtd!==st.rtd)return;\n"
        "  if(!r.data?.coach_list?.length){$('seat-error').textContent='Coach unavailable. Try choosing a seat again.';return;}\n"
        "  var changed=st.epoch&&st.epoch!==r.data.consist_epoch;if(changed)chooseSeat(null);\n"
        "  st.coaches=r.data.coach_list;st.epoch=r.data.consist_epoch||0;\n"
        "  $('btn-book').className='cta';$('seat-panel').classList.remove('hidden');$('btn-seats').setAttribute('aria-expanded','true');\n"
        "  var tb=$('coach-tabs'),restore=tb.contains(document.activeElement);clr(tb);\n"
        "  st.coaches.forEach(function(c){\n"
        "    var b=el('button',c.idx===ci?'cta':'sec',c.letter+(c.first_class?' 1st':'')+' · '+c.free_count+' free');\n"
        "    b.type='button';b.setAttribute('aria-label','Coach '+b.textContent);b.setAttribute('aria-pressed',String(c.idx===ci));\n"
        "    b.addEventListener('click',function(){loadCoach(c.idx);});tb.appendChild(b);\n"
        "    if(restore&&c.idx===ci)b.focus();\n"
        "  });\n"
        "  var c=st.coaches[ci]||st.coaches[0],g=$('seat-grid');clr(g);g.scrollTop=0;\n"
        "  $('direction').textContent=r.data.formation_reversed?'↓ Front of train':'↑ Front of train';\n"
        "  if((r.data.seats||[]).some(s=>s.i===st.seatIdx&&s.s))chooseSeat(null);\n"
        "  $('seat-meta').textContent=(changed?'Train changed. Choose a seat again. ':'')+st.first+' · '+(r.data.stock_name||r.data.stock_code)+' · Coach '+c.letter+(c.quiet?' (Quiet)':'')+' · Free: '+c.free_count+'/'+c.seat_count+(r.data.bike_count?' · Cycle bays: '+r.data.free_bikes+'/'+r.data.bike_count:' · No cycle bays');\n");
    (void)rail_buf_put_cstr(b,
        "  (r.data.seats||[]).forEach(function(s){\n"
        "    var avail=s.s===0,prm=(s.a&512)!==0,lbl=s.r+s.l;\n"
        "    var b=el('button','seat-btn x'+s.x+(avail?'':' taken')+(prm?' prm':''),lbl);\n"
        "    b.type='button';b.disabled=!avail;\n"
        "    b.setAttribute('aria-label','Coach '+s.c+' Seat '+lbl+(prm?' Wheelchair PRM':'')+(avail?' Available':' Reserved'));\n"
        "    b.setAttribute('aria-pressed',String(b.classList.toggle('picked',avail&&st.seatIdx===s.i)));\n"
        "    b.addEventListener('click',function(){\n"
        "      chooseSeat(st.seatIdx===s.i?null:s);\n"
        "      g.querySelectorAll('button').forEach(function(x){\n"
        "        x.setAttribute('aria-pressed',String(x.classList.toggle('picked',x===b&&st.seatIdx===s.i)));\n"
        "      });\n"
        "    });\n"
        "    g.appendChild(b);\n"
        "  });return true;\n"
        "}\n"
        "$('btn-seats').addEventListener('click',function(){\n"
        "  if($('seat-panel').classList.contains('hidden'))loadCoach(0);\n"
        "  else{st.curCoach=-1;clr($('seat-error'));$('seat-panel').classList.add('hidden');this.setAttribute('aria-expanded','false');}\n"
        "});\n"
        "function syncCycle(){$('cycle').textContent=$('b-bike').checked?'✓ Cycle space selected':'Reserve cycle space';$('cycle').setAttribute('aria-pressed',String($('b-bike').checked));}\n"
        "$('b-bike').addEventListener('change',syncCycle);\n"
        "$('cycle').addEventListener('click',function(){$('b-bike').click();syncCycle();});syncCycle();\n");
    (void)rail_buf_put_cstr(b,
        "$('btn-bike-only').addEventListener('click',async function(){\n"
        "  if(!st.rtd||!await validStations())return;var btn=this;btn.disabled=true;\n"
        "  try{\n"
        "    var linked=st.lastRtd===st.rtd&&st.lastRoute===st.from+st.to&&st.lastUtn;\n"
        "    var req={from:st.from,to:st.to,ticket_ref:linked||'OPEN_SEASON',cycle_type:'STANDARD'};\n"
        "    if(st.rtd)req.rtd=st.rtd;if(st.leg)req.leg_mask=st.leg;if(st.epoch>0)req.expected_consist_epoch=st.epoch;\n"
        "    var area=$('bike-out'),seq=area.dataset.seq;clr($('seat-error'));\n"
        "    var r=await api('/api/v1/trains/cycle-reserve',req),d=r.data;if(seq!==area.dataset.seq)return;\n"
        "    function refresh(){if(st.rtd===req.rtd&&st.curCoach>=0)loadCoach(st.curCoach);}\n"
        "    if(r.status!==200||!d?.bike_slot){$('seat-error').textContent=d?.message||d?.error?.message||'Could not reserve a cycle bay. Check the train and try again.';refresh();return;}\n"
        "    var card=el('div','eticket');card.appendChild(el('div','eticket-banner','NOT VALID FOR TRAVEL · FREE CYCLE RESERVATION'));\n"
        "    var dl=el('dl');function ci(k,v){dl.append(el('dt','',k),el('dd','',v));}\n"
        "    ci('Reference',d.cycle_ref);ci('Journey',d.from+' → '+d.to);ci('Service',d.rtd);ci('Cycle bay','Bay '+d.bike_slot+' of '+d.bike_count);\n"
        "    ci('Linked ticket',d.ticket_ref);ci('Fee','Free');\n"
        "    var rel=el('button','sec','Cancel bike reservation');rel.type='button';\n"
        "    rel.addEventListener('click',async function(){\n"
        "      rel.disabled=true;\n"
        "      var rr=await api('/api/v1/trains/cycle-reserve/release',{rtd:d.rtd,bike_slot:d.bike_slot,leg_mask:d.leg_mask,ticket_ref:d.ticket_ref,consist_epoch:d.consist_epoch,release_token:d.release_token});\n"
        "      if(rr.status===200){card.replaceWith(el('p','muted-sm','Cycle bay '+d.bike_slot+' released ('+rr.data.free_bikes_remaining+'/'+rr.data.bike_count+' free).'));refresh();}\n"
        "      else{rel.disabled=false;card.appendChild(el('p','feed-warn','Could not release cycle bay.'));}\n"
        "    });\n"
        "    card.append(dl,rel);area.prepend(card);refresh();\n"
        "  }finally{btn.disabled=false;}\n"
        "});\n");
    (void)rail_buf_put_cstr(b,
        "function makeAztecSvg(seed){\n"
        "  var ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');\n"
        "  svg.setAttribute('width','108');svg.setAttribute('height','108');svg.setAttribute('viewBox','0 0 21 21');\n"
        "  svg.setAttribute('role','img');svg.setAttribute('aria-label','Simulated RSPS3001 Aztec Barcode NOT VALID FOR TRAVEL');\n"
        "  var path=document.createElementNS(ns,'path'),cells='';\n"
        "  var h=2166136261>>>0;for(var k=0;k<seed.length;++k){h^=seed.charCodeAt(k);h=Math.imul(h,16777619)>>>0;}\n"
        "  for(var y=0;y<21;++y)for(var x=0;x<21;++x){\n"
        "    var d=Math.max(Math.abs(x-10),Math.abs(y-10));\n"
        "    var on=(d<=3)?(d%2===0):(((h^(x*73+y*131))>>>((x+y)&7))&1)===1;\n"
        "    if(on)cells+='M'+x+' '+y+'h1v1h-1z';\n"
        "  }\n"
        "  path.setAttribute('d',cells);path.setAttribute('fill','#000');svg.append(path);\n"
        "  return svg;\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "async function walletFile(utn,apple,button,status){\n"
        "  if(!st.token){status.textContent='Sign in to download your pass.';return;}\n"
        "  var token=st.token;button.disabled=true;status.textContent='Preparing pass…';\n"
        "  try{\n"
        "    var key=encodeURIComponent(utn),file,name;\n"
        "    if(apple){\n"
        "      var r=await fetch('/api/v1/mobile/tickets/apple-wallet?utn='+key+'&format=pkpass',{headers:{Authorization:'Bearer '+token}});\n"
        "      if(!r.ok)throw Error();file=await r.blob();name=utn+'-NOT-VALID-FOR-TRAVEL.pkpass';\n"
        "    }else{\n"
        "      var g=await api('/api/v1/mobile/tickets/google-wallet?utn='+key,null,true);\n"
        "      if(!g.data?.jwt)throw Error();file=new Blob([g.data.jwt],{type:'application/jwt'});name=utn+'-NOT-VALID-FOR-TRAVEL.jwt';\n"
        "    }\n"
        "    if(token!==st.token||!button.isConnected)return;\n"
        "    var url=URL.createObjectURL(file),a=el('a');a.href=url;a.download=name;a.click();\n"
        "    setTimeout(()=>URL.revokeObjectURL(url),1500);status.textContent='Download started.';\n"
        "  }catch(e){status.textContent='Pass unavailable. Check your ticket and try again.';}\n"
        "  finally{button.disabled=false;}\n"
        "}\n"
        "function wallets(utn){\n"
        "  var box=el('div'),actions=el('div','row'),status=el('div','hint');status.setAttribute('role','status');\n"
        "  for(let apple of [true,false]){\n"
        "    let b=el('button',apple?'cta':'sec',apple?'Download Apple test pass (.pkpass)':'Download Google test pass (.jwt)');\n"
        "    b.type='button';b.addEventListener('click',()=>walletFile(utn,apple,b,status));actions.append(b);\n"
        "  }\n"
        "  box.append(el('p','hint','Demo files for testing only. They cannot be added to Apple Wallet or Google Wallet.'),actions,status);return box;\n"
        "}\n"
        "async function verifyTicket(utn,button,result){\n"
        "  if(!utn)return;\n"
        "  button.disabled=true;\n"
        "  try{\n"
        "    var r=await api('/api/v1/tickets/verify',{utn});\n"
        "    if(button===$('btn-verify-utn')&&utn!==st.lastUtn)return;\n"
        "    result.textContent=r.data?.valid?'Test ticket accepted · Scan '+r.data.scan_count+' of '+r.data.max_scans:\n"
        "      r.status>=500?'Gate check unavailable. Try again.':'Test ticket rejected. Check the ticket number and scan limit.';\n"
        "  }finally{button.disabled=false;}\n"
        "}\n"
        "function ticketCard(d,part,req,individualGate){\n"
        "  var card=el('div','eticket'),body=el('div','eticket-body'),dl=el('dl'),az=el('div','aztec-box','Test eTicket');\n"
        "  function item(k,v){if(v!==undefined&&v!==null)dl.append(el('dt','',k),el('dd','',v));}\n"
        "  item('Journey',stops(part));\n"
        "  if(req)item(d.split_tickets?.length>1?'Journey starts at '+d.from:'Train departure',departure(req));\n"
        "  item('Service',d.route_train_date);item('Operator',operatorName(part.toc||d.toc));item('Coach',d.coach_letter);item('Seat',d.seat_label);\n"
        "  if(d.bike_slot)item('Cycle bay',d.bike_slot);\n"
        "  item('UTN',part.utn);item('Booking',d.booking_id);\n"
        "  if(Number.isSafeInteger(part.fare_p)&&d.currency)item('Fare',money(part.fare_p,d.currency));\n"
        "  az.append(makeAztecSvg(part.aztec_payload||part.utn));body.append(dl,az);\n"
        "  card.append(el('div','eticket-banner','NOT VALID FOR TRAVEL'),body,wallets(part.utn));\n"
        "  if(individualGate){\n"
        "    var b=el('button','link','Test this ticket at a station gate'),result=el('div','hint');\n"
        "    b.type='button';result.setAttribute('role','status');\n"
        "    b.addEventListener('click',()=>verifyTicket(part.utn,b,result));card.append(b,result);\n"
        "  }\n"
        "  return card;\n"
        "}\n"
        "function ticketPasses(box,d,req){\n");
    (void)rail_buf_put_cstr(b,
        "  var split=d.split_tickets?.length>1,parts=split?d.split_tickets:\n"
        "    [{from:d.from,to:d.to,utn:d.eticket?.utn||d.utn,fare_p:d.net_fare_p??d.net_fare_minor}];\n"
        "  if(req&&!split){box.append(ticketCard(d,parts[0],req,false));return;}\n"
        "  var list=el('div','pass-list');\n"
        "  if(split){\n"
        "    if(req)list.append(el('h3','',d.from+' → '+d.to+' · '+parts.length+' tickets · '+money(d.net_fare_p,d.currency)));\n"
        "    list.append(el('p','','Keep all '+parts.length+' tickets for this journey. Download each pass separately.'));\n"
        "  }\n"
        "  parts.forEach((part,i)=>{\n"
        "    var w=el('details'),title=split?'Ticket '+(i+1)+' of '+parts.length+' · '+part.from+' → '+part.to+' · '+part.utn:'View eTicket and download Wallet pass';\n"
        "    w.append(el('summary','',title));\n"
        "    // Build the ticket when opened to keep long booking lists small.\n"
        "    w.addEventListener('toggle',()=>{if(w.open&&w.children.length===1)w.append(ticketCard(d,part,req,true));});\n"
        "    if(req&&i===0){w.append(ticketCard(d,part,req,true));w.open=true;}\n"
        "    list.append(w);\n"
        "  });\n"
        "  box.append(list);\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "$('btn-book').addEventListener('click',async function(){\n"

        "  var btn=$('btn-book'),err=$('booking-error');st.booking=btn.disabled=true;clr(err);\n"
        "  try{\n"
        "    if(!st.quote&&!await search())return;\n"
        "    var seq=st.reqSeq,req={...journey(),...st.quote,rtd:st.rtd,reserve_cycle:$('b-bike').checked};\n"
        "    if(st.seatIdx>=0)req.specific_seat=st.seatIdx;\n"
        "    if(st.epoch>0)req.expected_consist_epoch=st.epoch;\n"
        "    if(!st.token)await doAuth(true,true);\n"
        "    if(!st.token){err.textContent='Sign in or register before booking.';return;}\n"
        "    if(seq!==st.reqSeq||(req.specific_seat?? -1)!==st.seatIdx||req.reserve_cycle!==$('b-bike').checked){err.textContent='Journey changed. Check your selections and book again.';return;}\n"
        "    if(st.subId)req.subject_id=st.subId;\n"
        "    var token=st.token,r=await api('/api/v1/bookings',req,true),d=r.data,area=$('ticket-area');if(st.token!==token)return;\n"
        "    if(!d?.eticket){\n"
        "      var changed=d?.error==='CONSIST_CHANGED';\n"
        "      if(r.status===409&&seq===st.reqSeq){sync3d();if(changed)loadCoach(0);else if(d?.error?.code?.includes('CANCEL'))availability(true);}\n"
        "      err.textContent=changed?'The train has changed. Choose a seat again.':d?.error?.message||'Could not issue a ticket. Try again.';return;\n"
        "    }\n"
        "    clr(area);st.lastRtd=d.route_train_date;st.lastRoute=d.from+d.to;\n"
        "    $('gate-result').textContent='';st.lastUtn=d.eticket.utn;st.lastBk=d.booking_id||0;if(st.lastBk)$('af-bk').value=String(st.lastBk);\n"
        "    resetResult('aftercare-out');resetResult('dr-out');fillEstimate(d.net_fare_p,0,d.currency);\n"
        "    if(seq===st.reqSeq){chooseSeat(null);st.epoch=0;st.curCoach=-1;clr($('seat-error'));$('seat-panel').classList.add('hidden');$('btn-seats').setAttribute('aria-expanded','false');}\n");
    (void)rail_buf_put_cstr(b,
        "    ticketPasses(area,d,req);$('btn-verify-utn').classList.toggle('hidden',d.split_tickets?.length>1);\n"
        "    var dr=el('details','drawer');dr.appendChild(el('summary','','4-PSP payment and Hamilton ORCATS settlement'));\n"
        "    dr.appendChild(el('pre','',JSON.stringify({psp_used:d.psp_used,net_fare_p:d.net_fare_p,attributions:d.attributions,tod_ctr:d.tod_ctr},null,2)));\n"
        "    area.append(dr);area.scrollIntoView({block:'start'});\n"
        "  }finally{st.booking=false;btn.disabled=!!st.cancelled;}\n"
        "});\n");
    (void)rail_buf_put_cstr(b,
        "$('btn-verify-utn').addEventListener('click',function(){verifyTicket(st.lastUtn,this,$('gate-result'));});\n");
    /* Reference prices are fetched only when requested. They never enter checkout. */
    (void)rail_buf_put_cstr(b,
        "$('t2').addEventListener('click',loadLive);\n"
        "function comparison(out,it,j){\n"
        "  if(it.currency!=='GBP')return;\n"
        "  const panel=el('details'),inside=el('div'),offer=el('div');\n"
        "  panel.append(el('summary','','Compare reference fares'),inside);out.append(panel);\n"
        "  panel.addEventListener('toggle',async()=>{\n"
        "    if(!panel.open||inside.childElementCount)return;\n"
        "    inside.append(el('p','hint','For comparison only. Your test booking uses the simulated fare above.'),offer);\n"
        "    const guide=fareGuide(j.from,j.to);\n"
        "    function show(via){offer.replaceChildren();guide(offer,via);}\n"
        "    show();\n"
        "    const routes=(await api('/api/v1/routes')).data?.corridors;\n"
        "    if(!panel.isConnected||!Array.isArray(routes))return;\n"
        "    const options=new Set();\n"
        "    for(const leg of it.legs){\n"
        "      const stops=routes.find(c=>c.id===leg.corridor_id)?.stops||[],a=stops.indexOf(leg.from),b=stops.indexOf(leg.to);\n"
        "      if(a<0||b<0||a===b)continue;\n"
        "      for(let i=a;i!==b;i+=Math.sign(b-a))if(stops[i]!==j.from&&stops[i]!==j.to)options.add(stops[i]);\n"
        "    }\n"
        "    if(!options.size)return;\n"
        "    const label=el('label','','Compare a split at'),select=el('select');\n"
        "    for(const code of ['',...options]){\n"
        "      const o=el('option','',code||'Through ticket only');o.value=code;select.append(o);\n"
        "    }\n"
        "    select.addEventListener('change',()=>show(select.value));label.append(select);inside.insertBefore(label,offer);\n"
        "  });\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "function fareGuide(from,to){\n"
        "  var cache=new Map();\n"
        "  function offers(pair){\n"
        "    if(!cache.has(pair))cache.set(pair,api('/api/v1/rail/fares?'+pair).then(readGuide));\n"
        "    return cache.get(pair);\n"
        "  }\n"
        "  function readGuide(r){\n"
        "    var d=r.data;\n"
        "    if(r.status!==200)return null;\n"
        "    if(Array.isArray(d)){\n"
        "      // Exclude pay-as-you-go. Two taps are not two paper tickets.\n"
        "      for(var section of d)for(var row of section.rows||[]){\n"
        "        var day=new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/London'}).format(new Date());\n"
        "        if(row.displayOrder!==0||row.specialFare||row.passengerType!=='Adult'||!row.startDate||!row.endDate||\n"
        "            row.startDate.slice(0,10)>day||row.endDate.slice(0,10)<day)continue;\n"
        "        for(var t of row.ticketsAvailable||[]){\n"
        "          if(t.passengerType!=='Adult'||t.ticketType?.type!=='CashSingle'||t.ticketTime?.type!=='Anytime')continue;\n"
        "          if(!/^\\d{1,5}\\.\\d\\d$/.test(t.cost))continue;\n"
        "          var cost=Number(t.cost.replace('.',''));\n"
        "          if(cost)return {source:'tfl',name:'Anytime cash single',price:cost,route:row.routeDescription,open:true};\n"
        "        }\n"
        "      }\n"
        "      return null;\n"
        "    }\n"
        "    if(!d?.configured||!Array.isArray(d.fares))return null;\n"
        "    var list=d.fares.filter(f=>f.category==='anytime'&&f.class==='standard'&&f.type==='single'&&Number.isSafeInteger(f.price_pence)&&f.price_pence>0).sort((a,b)=>a.price_pence-b.price_pence);\n"
        "    function open(f){return !f.restriction&&!f.reservation_required&&/^any permitted( route)?$/i.test(f.route?.description?.trim());}\n"
        "    var f=list.find(open)||list[0];if(!f)return null;\n"
        "    return {source:d.source||'transcapi',date:d.as_of,setter:d.fare_setter,name:f.name,price:f.price_pence,open:open(f),\n"
        "      route:[f.route?.description,f.restriction?.outward||f.restriction?.description,f.reservation_required?'Reservation required':''].filter(Boolean).join(' · ')};\n"
        "  }\n"
        "  function credit(a){\n"
        "    if(a.source==='rdg_snapshot')return 'Rail Delivery Group fare data · Powered by National Rail Enquiries.';\n"
        "    if(a.source==='tfl')return 'Powered by TfL Open Data. Contains OS data © Crown copyright and database rights 2016. Geomni UK Map data © and database rights [2019].';\n"
        "    return 'Fares from TransCAPI. Powered by National Rail Enquiries. Contains public sector information licensed under the Open Government Licence v3.0.';\n"
        "  }\n");
    (void)rail_buf_put_cstr(b,
        "  function pair(a,b){return new URLSearchParams({from:a,to:b}).toString();}\n"
        "  return function(inside,via){\n"
        "    var through=pair(from,to),pairs=via?[pair(from,via),pair(via,to)]:[through],box=el('div','price-guide');\n"
        "    var links=el('p','muted-sm','Check current fares on BR Fares (opens a new tab) ');\n"
        "    (via?[through,...pairs]:pairs).forEach((p,i)=>{\n"
        "      var a=el('a','',i===0?from+' → '+to:i===1?from+' → '+via:via+' → '+to);\n"
        "      a.href='/api/v1/rail/prices?'+p;a.target='_blank';a.rel='noreferrer';\n"
        "      if(i)links.append(' · ');links.append(a);\n"
        "    });\n"
        "    inside.append(box,links,el('p','muted-sm','Select Expert Mode on BR Fares to check ticket types and restrictions.'));\n"
        "    (async()=>{\n"
        "      box.textContent='Checking fares…';\n"
        "      var a=await offers(through);\n"
        "      if(!box.isConnected)return;\n"
        "      if(!a){box.textContent='No comparable single fare available here. Check with a retailer.';return;}\n"
        "      var hist=a.source==='rdg_snapshot';\n"
        "      box.replaceChildren(el('strong',hist?'pill-warn':'crs-tag',hist?'Historical demo · '+a.date.split('-').reverse().join('/'):'Fare guide'));\n"
        "      var list=el('dl','price-list');\n"
        "      function line(label,p){list.append(el('dt','',label),el('dd','',money(p)));}\n"
        "      line('Through ticket',a.price);\n"
        "      box.append(list);if(a.setter)box.append(el('p','hint','Through fare set by '+operatorName(a.setter)));\n"
        "      if(via){\n"
        "        var parts=a.open?await Promise.all(pairs.map(offers)):[];\n"
        "        if(parts.length===2&&parts.every(p=>p?.open&&p.source===a.source&&p.date===a.date)&&Number.isSafeInteger(parts[0].price+parts[1].price)){\n"
        "          var total=parts[0].price+parts[1].price;\n"
        "          line('Split at '+via,total);\n"
        "          parts.forEach((p,i)=>box.append(el('p','hint',(i?via+' to '+to:from+' to '+via)+' '+money(p.price)+(p.setter?' · Fare set by '+operatorName(p.setter):''))));\n"
        "          box.append(el('b','price-diff',total===a.price?'Same price':money(Math.abs(a.price-total))+(total<a.price?' less with two tickets':' more with two tickets')));\n"
        "        }else box.append(el('p','hint','No comparable pair of singles for this change.'));\n"
        "      }\n"
        "      box.append(el('p','hint','Adult · '+a.name+' · '+a.route),el('p','hint',hist?'Past prices only. These fares cannot be booked.':'Check route, train and ticket validity before buying.'),el('p','muted-sm',credit(a)));\n"
        "    })();\n"
        "  };\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "async function loadLive(){\n"
        "  var seq=++boardSeq,toc=$('lv-toc').value.trim().toUpperCase();\n"
        "  var box=$('live-board');if(toc&&!/^[A-Z0-9]{2,3}$/.test(toc)){box.textContent='Enter a 2 or 3 character operator code, such as GR.';return;}\n"
        "  box.textContent='Checking departures…';\n"
        "  var res=await Promise.all([api('/api/v1/trains/live'+(toc?'?toc='+encodeURIComponent(toc):'')),api('/api/v1/trains/feed-health')]);\n"
        "  if(seq!==boardSeq)return;\n"
        "  var fh=res[1].data||{},pill=$('feed-pill'),known=typeof fh.stale_data_detected==='boolean';\n"
        "  pill.className=!known||fh.stale_data_detected?'pill-warn':'pill-ok';\n"
        "  pill.textContent=!known?'Test feed unavailable':fh.stale_data_detected?'STALE FEED WARNING ('+(fh.stale_seconds||0)+'s)':'Test update '+(fh.stale_seconds||0)+'s ago';\n"
        "  clr(box);\n"
        "  var svcs=res[0].data?.services;\n"
        "  if(!Array.isArray(svcs)){box.textContent='Live departures unavailable. Try refreshing the board.';return;}\n"
        "  if(!svcs.length){box.appendChild(el('p','muted-sm','No departure updates available'+(toc?' for '+toc:'')+'. Updates appear when an operator changes a service.'));return;}\n"
        "  var tbl=el('table',''),th=el('thead',''),tr=el('tr','');\n"
        "  ['Service','Route','TOC','Dep','Platform','Status'].forEach(function(h){tr.appendChild(el('th','',h));});\n"
        "  th.appendChild(tr);tbl.appendChild(th);var tb=el('tbody','');\n"
        "  svcs.forEach(function(s){\n"
        "    var row=el('tr','');\n"
        "    [s.route_train_date,s.origin_crs&&s.dest_crs?s.origin_crs+' → '+s.dest_crs:'—',s.toc_code,s.sched_dep_hhmm||'—',s.platform||'—',"
        "     s.cancelled?'Cancelled':(s.delay_min>0?('Delayed +'+s.delay_min+'m'):!known||fh.stale_data_detected?'Unconfirmed':'On time')].forEach(function(v){row.appendChild(el('td','',v));});\n"
        "    tb.appendChild(row);\n"
        "  });\n"
        "  tbl.appendChild(tb);box.appendChild(tbl);\n"
        "}\n"
        "$('lv-toc').addEventListener('input',()=>{boardSeq++;$('live-board').textContent='Refresh departures to apply this filter.';});\n"
        "$('lv-toc').addEventListener('keydown',e=>{if(e.key==='Enter')loadLive();});\n"
        "$('btn-live-refresh').addEventListener('click',loadLive);\n");
    (void)rail_buf_put_cstr(b,
        "function report(box,title,rows){\n"
        "  var card=el('div','report'),dl=el('dl');\n"
        "  for(var [label,value] of rows)dl.append(el('dt','',label),el('dd','',value));\n"
        "  card.append(el('h3','',title),dl);box.append(card);return card;\n"
        "}\n"
        "function fillEstimate(fare,delay,currency){\n"
        "  resetResult('estimate-out');$('dr-fare').value=fare;$('dr-min').value=delay;\n"
        "  if(currency==='EUR')$('dr-reg').value='EU_2021_782';else if($('dr-reg').value==='EU_2021_782')$('dr-reg').value='UK_DR15';\n"
        "  $('dr-unit').textContent=currency==='EUR'?'Ticket price (euro cents)':'Ticket price (pence)';\n"
        "}\n"
        "function ticketFilter(box,bookings){\n"
        "  var label=el('label','','Search these tickets'),input=el('input'),msg=el('p','hint');\n"
        "  input.type='search';input.id='ticket-filter';input.autocomplete='off';\n"
        "  input.placeholder='Booking reference, ticket number or station code';label.append(input);\n"
        "  msg.setAttribute('role','status');box.prepend(label,msg);\n"
        "  var keys=bookings.map(b=>[b.booking_id,b.booking_ref,b.utn,b.from,b.to,b.route_train_date,\n"
        "    ...(b.split_tickets||[]).flatMap(t=>[t.utn,t.from,t.to,t.from_name,t.to_name])].join(' ').toLowerCase());\n"
        "  function filter(){\n"
        "    var q=input.value.toLowerCase().trim().split(/\\s+/),count=0;\n"
        "    box.querySelectorAll('.report').forEach((card,i)=>{card.hidden=!q.every(t=>keys[i].includes(t));if(!card.hidden)count++;});\n"
        "    msg.textContent=count?'Showing '+count+' of '+keys.length+' recent bookings':'No tickets match. Clear the search or enter a booking ID above.';\n"
        "  }\n"
        "  input.addEventListener('input',filter);filter();\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "function showAf(box,d,refresh){\n"
        "  var fmt=p=>money(p,d.currency),n=d.booking_id,ref='Ticket '+n;\n"
        "  if(d.bookings){\n"
        "    if(!d.bookings.length)box.textContent='You have no bookings yet.';\n"
        "    var states=['Payment pending','Confirmed','Cancelled','Refunded','Exchanged','Issue pending','Check ticket status'];\n"
        "    if(!refresh&&d.bookings.length===1){var only=d.bookings[0];$('af-bk').value=only.booking_id;fillEstimate(only.net_fare_minor,only.live_timing?.delay_min||0,only.currency);}\n"
        "    d.bookings.forEach(b=>{\n"
        "      var tickets=b.split_tickets?.length>1?['Split tickets',b.split_tickets.length]:['Ticket number',b.utn||'Pending'];\n"
        "      var card=report(box,b.from+' → '+b.to,[['Booking',b.booking_id+' · '+b.booking_ref],['Service',b.route_train_date],['Operator',operatorName(b.toc)],['Status',states[b.status]],...(b.bike_slot?[['Cycle bay',b.bike_slot]]:[]),['Seat',b.seat_label||'Check with staff'],['Fare',money(b.net_fare_minor,b.currency)],tickets]);\n"
        "      if(b.live_timing)card.append(el('p','',b.live_timing.cancelled?'Cancelled':'Delay: '+b.live_timing.delay_min+' min'));\n"
        "      if(b.status===1&&b.utn)ticketPasses(card,b);\n"
        "      var btn=el('button','sec','Check ticket options');\n"
        "      btn.addEventListener('click',()=>{$('af-bk').value=b.booking_id;resetResult('dr-out');$('btn-aftercare').click();$('btn-aftercare').focus();});card.append(btn);\n"
        "    });\n"
        "    if(d.bookings.length>1||d.bookings[0]?.split_tickets?.length>1)ticketFilter(box,d.bookings);return;\n"
        "  }\n"
        "  if(d.change){\n"
        "    var r=d.refund,a=d.delay_repay;\n"
        "    fillEstimate(d.change.current_fare_p,a.delay_min,d.currency);\n"
        "    report(box,d.origin_crs+' → '+d.dest_crs+' · '+ref,[['Current fare',fmt(d.change.current_fare_p)],\n"
        "      ['Change',d.change.eligible?'Available. A fare difference may apply.':'Unavailable'],\n"
        "      ['Refund',r.eligible?fmt(r.money_due_p)+(r.disruption_waiver?' · Fee waived':' after a '+fmt(r.admin_fee_p)+' fee'):'Unavailable'],\n"
        "      ['Delay Repay',a.claim_status==='PAID'?'Compensation paid':a.eligible?fmt(a.compensation_p)+' · Claim within '+a.claim_window_days+' days':a.claim_status==='WINDOW_EXPIRED'?'Claim period ended':'No qualifying delay recorded'],\n"
        "      ['Recorded delay',a.delay_min+' min · '+a.operating_toc]]);\n"
        "    return;\n"
        "  }\n"
        "  if(d.recovery_state){\n"
        "    var split=d.split_tickets?.length>1;\n"
        "    var found=report(box,d.utn?'Booking found':'Ticket still pending',[['Booking',n],split?['Split tickets',d.split_tickets.length]:['Ticket number',d.utn||'Check again later'],['New charge','None']]);\n"
        "    if(d.utn&&d.route_train_date)ticketPasses(found,d);else if(d.utn)found.append(wallets(d.utn));return;\n"
        "  }\n"
        "  var title=d.preview?'Estimate only':ref+' · '+(d.approved?'Compensation approved':'No compensation due');\n"
        "  report(box,title,[['Delay',d.delay_minutes+' min'],['Refund rate',d.refund_bps/100+'%'],[d.preview?'Estimated compensation':'Payout',fmt(d.payout_minor)]]);\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "async function care(kind,refresh=false){\n"
        "  var box=$(kind==='estimate'?'estimate-out':kind==='dr'?'dr-out':'aftercare-out'),inp=$('af-bk'),id=inp.value,req;\n"
        "  if(kind!=='estimate'&&!st.token){box.textContent='Sign in to manage your tickets.';document.querySelector('.heading details').open=true;$('a-email').focus();return;}\n"
        "  if(kind==='estimate'){\n"
        "    if(!$('dr-min').reportValidity()||!$('dr-fare').reportValidity())return;\n"
        "    req=api('/api/v1/delay-repay',{preview:true,regime:$('dr-reg').value,delay_minutes:+$('dr-min').value,ticket_price_p:+$('dr-fare').value});\n"
        "  }else if(kind==='my-bks')req=api('/api/v1/mobile/bookings',null,true);\n"
        "  else if(!inp.reportValidity())return;\n"
        "  else if(kind==='dr'){$('btn-dr').disabled=true;req=api('/api/v1/mobile/delay-repay',{booking_id:+id},true);}\n"
        "  else if(kind==='recover')req=api('/api/v1/mobile/bookings/recover',{booking_id:+id,action:'CHECK'},true);\n"
        "  else req=api('/api/v1/mobile/aftercare?booking_id='+encodeURIComponent(id),null,true);\n"
        "  var seq=String(+(box.dataset.seq||0)+1);box.dataset.seq=seq;if(!refresh)box.textContent='Checking…';\n"
        "  try{\n"
        "    var r=await req;if(seq!==box.dataset.seq)return;\n"
        "    var old=refresh&&$('ticket-filter'),focused=old&&old===document.activeElement;clr(box);\n"
        "    if(r.status===401&&kind!=='estimate'){expired();box.textContent='Sign in again to continue.';}\n"
        "    else if(r.status>=400)box.textContent=r.data?.error?.message||'Check your details and try again.';\n"
        "    else showAf(box,r.data,refresh);\n"
        "    if(kind==='dr'&&(r.data?.approved||r.status===409))updates();\n"
        "    var field=old&&$('ticket-filter');if(field){field.value=old.value;field.dispatchEvent(new Event('input'));\n"
        "      if(focused){field.focus({preventScroll:true});field.setSelectionRange(old.selectionStart,old.selectionEnd);}}\n"
        "  }catch(e){if(seq===box.dataset.seq)box.textContent='Unable to connect. Try again.';}\n"
        "  finally{if(kind==='dr')$('btn-dr').disabled=false;}\n"
        "}\n"
        "['dr','estimate','my-bks','recover','aftercare'].forEach(k=>$('btn-'+k).addEventListener('click',()=>care(k)));\n"
        "$('af-bk').addEventListener('keydown',e=>{if(e.key==='Enter')care('aftercare');});\n"
        "$('af-bk').addEventListener('input',()=>{resetResult('aftercare-out');resetResult('dr-out');});\n"
        "for(let id of ['dr-fare','dr-min','dr-reg'])$(id).addEventListener('input',()=>resetResult('estimate-out'));\n"
        "$('dr-reg').addEventListener('change',()=>{$('dr-unit').textContent=$('dr-reg').value==='EU_2021_782'?'Ticket price (euro cents)':'Ticket price (pence)';});\n");
    (void)rail_buf_put_cstr(b,
        "var gpsSeq=0,gpsStart='';\n"
        "$('gps-preset').addEventListener('change',()=>{++gpsSeq;$('gps-out').textContent=gpsStart?'Checked in at '+gpsStart+'. Choose automatic check-out to finish.':'';});\n"
        "$('btn-gps-perm').addEventListener('click',function(){\n"
        "  var box=$('gps-out'),seq=++gpsSeq;clr(box);\n"
        "  if(!navigator.geolocation){box.textContent='Browser geolocation is not available.';return;}\n"
        "  box.textContent='Requesting browser location permission…';\n"
        "  navigator.geolocation.getCurrentPosition(async function(pos){\n"
        "    if(seq!==gpsSeq)return;\n"
        "    var la=Math.round(pos.coords.latitude*1e5),lo=Math.round(pos.coords.longitude*1e5);\n"
        "    var r=await api('/api/v1/stations/nearest?lat_e5='+la+'&lon_e5='+lo+'&radius_m=50000');\n"
        "    if(seq!==gpsSeq)return;clr(box);\n"
        "    if(r.status!==200){box.textContent=r.status===404?'No GB station within 50 km.':'Station lookup unavailable. Try again.';return;}\n"
        "    var d=r.data;report(box,'Nearest GB station (browser location granted)',[['Station',d.station_crs+' · '+d.station_name],['Distance',d.dist_m+' m'],['Within 500 m check-in',d.within_500m_checkin?'Yes':'No'],['Stations scanned',d.gb_stations_scanned+' (OGL v3.0)']]);\n"
        "  },function(err){if(seq===gpsSeq)box.textContent='Location '+(err.code===1?'permission denied':'unavailable')+'. You can still simulate a journey.';},{enableHighAccuracy:true,timeout:8000});\n"
        "});\n"
        "for(let id of ['btn-gps-in','btn-gps-beout'])$(id).addEventListener('click',async function(){\n"
        "  var controls=this.closest('.row').querySelectorAll('button,select');gpsSeq++;\n"
        "  controls.forEach(c=>c.disabled=true);\n"
        "  try{await simulateGps(id==='btn-gps-beout');}finally{controls.forEach(c=>c.disabled=false);}\n"
        "});\n");
    (void)rail_buf_put_cstr(b,
        "async function simulateGps(beOut){\n"
        "  var box=$('gps-out');box.textContent='Checking journey…';if(!st.token)await doAuth(true,true);\n"
        "  if(!st.token){box.textContent='Sign in to simulate a journey.';return;}\n"
        "  if(!beOut&&gpsStart){box.textContent='Already checked in at '+gpsStart+'. Choose automatic check-out first.';return;}\n"
        "  var token=st.token,p=$('gps-preset').value.split(','),g={lat:+p[0],lon:+p[1]},t0=Date.now()-18*60000;\n"
        "  if(!gpsStart){\n"
        "    var from=beOut?({BYA:[5262700,130700],SUG:[5199531,-380283]}[p[2]]||[5682044,-510614]):[g.lat,g.lon];\n"
        "    var start={lat_e5:from[0],lon_e5:from[1],client_utc_ms:t0-60*60000};\n"
        "    var entry=await api('/api/v1/mobile/digital-payg/checkin',start,true),d=entry.data;if(token!==st.token)return;\n"
        "    if(entry.status===401){expired();return;}\n"
        "    if(entry.status!==200||!d.barrier_open){box.textContent=d.error?.message||'Check-in declined. '+(d.decision||'')+' · Repeated or distant taps may be blocked. Try later.';return;}\n"
        "    gpsStart=d.station_crs+' · '+d.station_name;\n"
        "    if(!beOut){clr(box);report(box,'Simulated GPS check-in',[['Station',gpsStart],['Distance',d.dist_m+' m (500 m geofence)'],['Status',d.decision]]);return;}\n"
        "  }\n"
        "  var fixes=[[g.lat-900,g.lon-900,t0-240000,2400,15],[g.lat,g.lon,t0,80,18],[g.lat+85,g.lon+45,t0+45000,130,300],[g.lat+100,g.lon+55,t0+60000,125,22],[g.lat+185,g.lon+95,t0+120000,115,20]];\n"
        "  var r=await api('/api/v1/mobile/digital-payg/be-out',{fixes:fixes},true);\n"
        "  if(token!==st.token)return;if(r.status===401){expired();return;}\n"
        "  if(r.status!==200||!r.data.be_out_triggered){box.textContent=r.data.error?.message||r.data.message||'Be-Out did not trigger.';return;}\n"
        "  var d=r.data;clr(box);report(box,'Automatic check-out confirmed',[['Checked in at',gpsStart],['Alighting station',d.station_crs+' · '+d.station_name],['Walked away',d.walk_away_dist_m+' m over '+Math.round(d.walk_away_ms/1000)+' s'],['Upload',d.offline_deferred?'Deferred · original exit time kept':'Live'],['Noisy fixes ignored',d.filtered_noisy_cnt],['Test fare',money(d.fare_charged_p,0)+' · '+d.gate_id]]);gpsStart='';\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "var sbSeq=0;\n"
        "async function sb(url,body){\n"
        "  var seq=++sbSeq,p=$('out-sandbox');p.classList.remove('hidden');p.textContent='Loading…';\n"
        "  var r=await api(url,body);if(seq!==sbSeq)return;p.scrollTop=0;p.textContent=JSON.stringify(r.data,null,2);\n"
        "}\n"
        "$('btn-gate-sim').addEventListener('click',function(){sb('/api/v1/gate/tap',{media:'cemv',station_crs:'PAD',direction:'ENTRY'});});\n"
        "$('btn-settle').addEventListener('click',function(){sb('/api/v1/settlement/tocs');});\n"
        "$('btn-rdg-gw').addEventListener('click',function(){sb('/api/v1/integration/rdg-gateways');});\n"
        "$('btn-audit').addEventListener('click',function(){sb('/api/v1/compliance/audit');});\n"
        "$('btn-sbom').addEventListener('click',function(){sb('/api/v1/compliance/sbom');});\n");
    if (has_3d_module) {
        /* A preview can suggest a seat. Only the current inventory determines availability. */
        (void)rail_buf_put_cstr(b,
        "async function fromViewer(){\n"
        "  var q=new URLSearchParams(location.search),map=Array.from(document.querySelectorAll('#maps [data-crs]'));\n"
        "  var pair=keys.map(k=>map.find(m=>m.dataset.crs===q.get(k)));\n"
        "  if(!pair[0]||!pair[1]||pair[0]===pair[1])return;\n"

        "  if(q.has('date'))$('b-date').value=q.get('date');\n"
        "  var time=q.get('time');if(Array.from($('b-time').options).some(o=>o.value===time))$('b-time').value=time;\n"
        "  else if(q.get('peak')==='true')$('b-time').value='0800';\n"
        "  for(var [id,k] of [['b-tier','tier'],['b-rc','railcard']])if(Array.from($(id).options).some(o=>o.value===q.get(k)))$(id).value=q.get(k);\n"
        "  pair.forEach((m,i)=>pick(keys[i],{c:m.dataset.crs,n:m.getAttribute('aria-label').slice(0,-6)}));\n"
        "  if(!await search()||!q.has('seat'))return;\n"
        "  var seq=st.reqSeq;if(!await loadCoach(0)||seq!==st.reqSeq)return;\n"
        "  var coach=st.coaches.find(c=>c.letter===q.get('coach'));\n"
        "  if(!coach){$('seat-error').textContent='That coach is unavailable. Choose another coach.';return;}\n"
        "  if(coach.idx&&!await loadCoach(coach.idx))return;\n"
        "  if(seq!==st.reqSeq||st.curCoach!==coach.idx)return;\n"
        "  var btn=Array.from($('seat-grid').children).find(b=>b.textContent===q.get('seat')&&!b.disabled);\n"
        "  if(!btn||st.epoch!==Number(q.get('expected_consist_epoch'))){$('seat-error').textContent='The train or seat has changed. Choose an available seat.';return;}\n"
        "  $('chosen').textContent='Select '+coach.letter+' '+btn.textContent+' to confirm your preview or choose another seat.';btn.focus();\n"
        "}\n"
        "fromViewer();\n");
    }
    (void)rail_buf_put_cstr(b,
        "})();\n</script>\n</body>\n</html>\n");
    return 200u;
}

static void rail_ui__login_help(rail_buf_t *b, const char *nonce, bool gov)
{
    (void)rail_buf_put_cstr(b, "<aside><h2>Before you sign in</h2><ol><li>Use your assigned username and password.</li>"
                            "<li>Enter a fresh code from your authenticator app.</li>");
    (void)rail_buf_put_cstr(b, gov ? "<li>Have your hardware key ready. Each challenge lasts 60 seconds.</li></ol>"
                            "<p class=\"m0\"><br>Read-only access to national rail performance and procurement.</p>" :
                            "</ol><p class=\"m0\"><br>Your role controls which services and financial reports you can access.</p>");
    (void)rail_buf_printf(b, "</aside></div><script nonce=\"%s\">", nonce);
    (void)rail_buf_put_cstr(b,
        "(()=>{const p=document.querySelector('.password input'),b=document.createElement('button');"
        "b.type='button';b.className='link';b.setAttribute('aria-controls',p.id);"
        "function label(){b.textContent=p.type==='password'?'Show':'Hide';b.setAttribute('aria-label',b.textContent+' password');}"
        "b.addEventListener('click',()=>{p.type=p.type==='password'?'text':'password';label();});"
        "label();p.closest('.password').append(b);})();</script>\n");
}

static RAIL_COLD uint16_t rail_ui__operator_login(bool dev_mode, bool picker,
                                              const rail_store_op_seed_info_t *demo_seeds,
                                              size_t demo_seed_count,
                                              const char *nonce,
                                              rail_buf_t *b)
{
    uint64_t step = (rail_unix_ms_now() / 1000u) / 30u;
    rail_ui__begin(b, nonce, RAIL_UI__OPERATOR, false, "Operator sign in", "op-login",
                   "You can only see your organisation’s data. Passenger identities are hidden.");
    (void)rail_buf_put_cstr(b, "<p class=\"muted-sm m0\">Operators and railway owners</p><h1>Sign in to the operator portal</h1>\n");
    if (picker) {
        const rail_uk_toc_t *sorted[RAIL_UK_TOC_COUNT];
        size_t count = 0u;
        for (size_t i = 0u; i < RAIL_UK_TOC_COUNT; ++i) {
            const rail_uk_toc_t *toc = &RAIL_TOCS[i];
            if (toc->portal_role != RAIL_UK_ROLE_TOC) continue;
            size_t pos = count++;
            while (pos && strcmp(sorted[pos - 1u]->name, toc->name) > 0) {
                sorted[pos] = sorted[pos - 1u];
                --pos;
            }
            sorted[pos] = toc;
        }
        (void)rail_buf_put_cstr(b,
            "<div class=\"signin\"><form class=\"login\" method=\"post\" action=\"/operator/login\">"
            "<div class=\"row\"><label>Train operator<span class=\"hint\">Choose an operator to try its dashboard without a password.</span>"
            "<select id=\"demo-operator\" name=\"demo_operator\">");
        for (size_t i = 0u; i < count; ++i) {
            (void)rail_buf_printf(b, "<option value=\"%s\">", sorted[i]->entity_code);
            (void)rail_html_escape(b, sorted[i]->name, strlen(sorted[i]->name));
            (void)rail_buf_put_cstr(b, "</option>");
        }
        (void)rail_buf_put_cstr(b,
            "</select></label></div><button class=\"cta\" id=\"demo-open\" type=\"submit\">Open demo dashboard</button></form>"
            "<aside><h2>Local demo</h2><p>Explore revenue, edit routes and assign rolling stock for one operator at a time.</p>"
            "<p class=\"m0\">Sign out to switch operators. Changes reset when the server restarts.</p></aside></div>"
            "<details><summary>Sign in with a password and security code</summary><div>");
    }
    (void)rail_buf_printf(b,
        "<div class=\"signin\"><div class=\"login\">\n"
        "<form method=\"POST\" action=\"/operator/login\" id=\"f-login\">\n"
        "<div class=\"row\"><label>Username<input name=\"username\" id=\"u\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required maxlength=\"47\" value=\"%s\"></label></div>\n"
        "<div class=\"row password\"><label>Password<span class=\"hint\">Use at least 12 characters.</span>\n"
        "<input name=\"password\" id=\"p\" type=\"password\" autocomplete=\"current-password\" required></label></div>\n"
        "<div class=\"row\"><label>Security code<span class=\"hint\">Enter the 6-digit code from your authenticator app.</span>\n"
        "<input name=\"totp\" id=\"t\" autocomplete=\"one-time-code\" inputmode=\"numeric\" pattern=\"[0-9]{6}\" maxlength=\"6\" required></label></div>\n"
        "<button class=\"cta\" type=\"submit\">Sign in</button></form><p id=\"login-msg\" class=\"hidden feed-warn\" role=\"alert\"></p></div>\n",
        dev_mode ? "lner_ops" : "");
    rail_ui__login_help(b, nonce, false);
    if (dev_mode && demo_seeds && demo_seed_count > 0u) {
        (void)rail_buf_put_cstr(b,
            "<div class=\"demo\"><h2>Development accounts</h2>\n"
            "<p class=\"muted-sm\">Select Fill to use a test account. Codes change every 30 seconds. Reload the page for a new code.</p>\n"
            "<div class=\"scroll\" tabindex=\"0\"><table><thead><tr><th>Username</th><th>Entity</th><th>Test password</th><th>Security code</th><th>Action</th></tr></thead><tbody>\n");
        for (size_t i = 0u; i < demo_seed_count; ++i) {
            const char *pw_hint = "RailOps!2026#...";
            uint32_t    code;
            if (strcmp(demo_seeds[i].entity_code, "GOV") == 0) continue;
            code = rail_totp_compute(demo_seeds[i].totp_secret, 20u, step);
            if (strcmp(demo_seeds[i].entity_code, "GR") == 0)       pw_hint = "RailOps!2026#LNER";
            else if (strcmp(demo_seeds[i].entity_code, "GW") == 0)  pw_hint = "RailOps!2026#GWR!";
            else if (strcmp(demo_seeds[i].entity_code, "VT") == 0)  pw_hint = "RailOps!2026#AVNT";
            else if (strcmp(demo_seeds[i].entity_code, "XC") == 0)  pw_hint = "RailOps!2026#XC!!";
            else if (strcmp(demo_seeds[i].entity_code, "NR") == 0)  pw_hint = "RailOps!2026#NR!!";
            else if (strcmp(demo_seeds[i].entity_code, "H1") == 0)  pw_hint = "RailOps!2026#HS1!";
            else if (strcmp(demo_seeds[i].entity_code, "RSP") == 0) pw_hint = "RailOps!2026#RSP!";
            (void)rail_buf_printf(
                b,
                "<tr><td>%s</td><td><span class=\"crs-tag\">%s</span></td><td><code>%s</code></td>"
                "<td class=\"ok\"><code>%06u</code></td>"
                "<td><button class=\"sec btn-fill-op\" type=\"button\" data-u=\"%s\" data-p=\"%s\" data-t=\"%06u\" aria-label=\"Fill for %s\">Fill</button></td></tr>\n",
                demo_seeds[i].username, demo_seeds[i].entity_code,
                pw_hint, (unsigned)code,
                demo_seeds[i].username, pw_hint, (unsigned)code, demo_seeds[i].username);
        }
        (void)rail_buf_put_cstr(b, "</tbody></table></div></div>\n");
    }
    if (picker) (void)rail_buf_put_cstr(b, "</div></details>");
    rail_ui__footer(b);
    /* Keep the POST form for non-scripted login. Handle errors here so a stale
     * code doesn't replace the sign-in screen with an API response. */
    (void)rail_buf_printf(b, "<script nonce=\"%s\">\n", nonce);
    (void)rail_buf_put_cstr(b,
        "document.getElementById('f-login').addEventListener('submit',async function(e){\n"
        "  e.preventDefault();const btn=this.querySelector('[type=submit]'),msg=document.getElementById('login-msg');\n"
        "  if(btn.disabled)return;btn.disabled=true;msg.classList.add('hidden');\n"
        "  try{const r=await fetch(this.action,{method:'POST',body:new URLSearchParams(new FormData(this)),redirect:'manual'});\n"
        "    if(r.type==='opaqueredirect'){location.assign('/operator');return;}\n"
        "    msg.textContent=r.status===423?'This account is temporarily locked. Try again later.':\n"
        "      r.status===401?'Check your username and password, then enter a fresh security code.':'Sign in failed. Reload this page and try again.';\n"
        "  }catch{msg.textContent='Could not reach the service. Check your connection and try again.';}\n"
        "  btn.disabled=false;msg.classList.remove('hidden');this.elements.totp.value='';this.elements.totp.focus();\n"
        "});\n");
    if (dev_mode) {
        (void)rail_buf_put_cstr(b,
            "(function(){document.querySelectorAll('.btn-fill-op').forEach(function(b){\n"
            "  b.addEventListener('click',function(){document.getElementById('u').value=b.getAttribute('data-u');\n"
            "    document.getElementById('p').value=b.getAttribute('data-p');\n"
            "    document.getElementById('t').value=b.getAttribute('data-t');document.querySelector('#f-login button[type=submit]').focus();});\n"
            "});})();\n");
    }
    (void)rail_buf_put_cstr(b, "</script>\n</body>\n</html>\n");
    return 200u;
}

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_op_login_ssr(bool dev_mode,
                                              const rail_store_op_seed_info_t *demo_seeds,
                                              size_t demo_seed_count,
                                              const char *nonce,
                                              rail_buf_t *b)
{
    return rail_ui__operator_login(dev_mode, false, demo_seeds, demo_seed_count, nonce, b);
}

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_op_demo_login_ssr(
    const rail_store_op_seed_info_t *demo_seeds, size_t demo_seed_count,
    const char *nonce, rail_buf_t *b)
{
    return rail_ui__operator_login(true, true, demo_seeds, demo_seed_count, nonce, b);
}

/* Compare only role-visible aggregates. An adjustment below zero stays in the signed table. */
static void rail_ui__bar(rail_buf_t *b, const char *label, int64_t value, int64_t scale, const char *unit)
{
    if (value < 0 || scale <= 0 || scale < value) return;
    (void)rail_buf_printf(b, "<p>%s<meter aria-hidden=\"true\" max=\"%lld\" value=\"%lld\"></meter><strong>",
                          label, (long long)scale, (long long)value);
    if (!unit) (void)rail_http_format_money(b, value, RAIL_CCY_GBP);
    else if (strcmp(unit, "bps") == 0)
        (void)rail_buf_printf(b, "%lld.%lld bps", (long long)(value / 10), (long long)(value % 10));
    else (void)rail_buf_printf(b, "%lld %s", (long long)value, unit);
    (void)rail_buf_put_cstr(b, "</strong></p>");
}

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_op_dashboard_ssr(rail_store_t *store,
                                                  const rail_comp_kek_ring_t *kek_ring,
                                                  const rail_op_principal_t *p,
                                                  const char *nonce,
                                                  rail_arena_t *arena,
                                                  rail_buf_t *b)
{
    rail_store_op_summary_t          sum;
    int64_t                          access_total;
    rail_operator_txn_view_t        *txns = RAIL_ARENA_PUSH_ARRAY(arena, rail_operator_txn_view_t, 32u);
    rail_store_op_corridor_metric_t *cms  = RAIL_ARENA_PUSH_ARRAY(arena, rail_store_op_corridor_metric_t, 32u);
    size_t                           tcnt = 0u, ccnt = 0u;
    const char                      *role_lbl = "Train Operating Company (TOC)";
    char                             csrf_hex[65];

    if (!rail_op_can_mutate(p)) return 403u;
    if (p->role == RAIL_OP_ROLE_RAILWAY_OWNER)       role_lbl = "Railway Infrastructure Owner";
    else if (p->role == RAIL_OP_ROLE_CLEARING_ADMIN) role_lbl = "RSP Clearing House Admin";

    memset(&sum, 0, sizeof(sum));
    if (!txns || !cms ||
        rail_store_op_query_summary(store, p, NULL, &sum) != RAIL_OK ||
        rail_store_op_query_txns(store, p, NULL, txns, 32u, &tcnt) != RAIL_OK ||
        rail_store_op_query_corridor_metrics(store, p, NULL, cms, 32u, &ccnt) != RAIL_OK) {
        (void)rail_buf_put_cstr(
            b, "<!DOCTYPE html><html lang=\"en-GB\"><body><h1>500 Operator Storage Unavailable</h1></body></html>");
        return 500u;
    }
    if (rail_op_csrf_token(kek_ring->op_session_key, p->jti, csrf_hex) != RAIL_OK) {
        rail_secure_zero(csrf_hex, sizeof(csrf_hex));
        (void)rail_buf_put_cstr(
            b, "<!DOCTYPE html><html lang=\"en-GB\"><body><h1>500 Crypto Error</h1></body></html>");
        return 500u;
    }

    if (!rail_add_i64(sum.infra_vuc_minor, sum.infra_icc_minor, &access_total) ||
        !rail_add_i64(access_total, sum.infra_other_minor, &access_total) ||
        !rail_add_i64(access_total, sum.sfo_fees_minor, &access_total)) {
        rail_secure_zero(csrf_hex, sizeof(csrf_hex));
        return 500u;
    }
    rail_ui__begin(b, nonce, RAIL_UI__OPERATOR, true, "Operator console", "op-main",
                   "Only your organisation’s figures are shown. Counts below 10 are suppressed.");
    (void)rail_buf_put_cstr(b, "<div class=\"heading\"><div><h1>Operator console</h1><strong>");
    const rail_uk_toc_t *carrier = rail_uk_find_toc_by_code(p->entity_code);
    if (carrier && p->role == RAIL_OP_ROLE_TOC) {
        (void)rail_html_escape(b, carrier->name, strlen(carrier->name));
        (void)rail_buf_put_cstr(b, " · ");
    }
    (void)rail_html_escape(b, p->entity_code, strlen(p->entity_code));
    (void)rail_buf_printf(b,
        "</strong> · %s</div><div class=\"row\"><a href=\"/api/v1/operator/export\">Download signed CSV</a>"
        "<form method=\"POST\" action=\"/operator/logout\" class=\"m0\">"
        "<input type=\"hidden\" id=\"op-csrf\" name=\"csrf_token\" value=\"%s\">"
        "<button class=\"sec\" type=\"submit\">Sign out</button></form></div></div>\n"
        "<div role=\"tablist\" aria-label=\"Operator Backend Consoles\">\n"
        "<button class=\"tab\" role=\"tab\" id=\"ot1\" aria-selected=\"true\" aria-controls=\"op1\">Revenue and corridors</button>\n"
        "<button class=\"tab\" role=\"tab\" id=\"ot2\" aria-selected=\"false\" aria-controls=\"op2\">Live operations</button>\n"
        "<button class=\"tab\" role=\"tab\" id=\"ot3\" aria-selected=\"false\" aria-controls=\"op3\">Webhooks and GBR cutover</button>\n"
        "</div>\n"
        "<div class=\"kpi-grid\">\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Total attributed (GBP)</div><div class=\"kpi-val\">",
        role_lbl, csrf_hex);
    rail_secure_zero(csrf_hex, sizeof(csrf_hex));
    (void)rail_http_format_money(b, sum.gross_attributed_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b,
        "</div><div class=\"kpi-sub\">After Delay Repay</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Carrier share</div><div class=\"kpi-val\">");
    (void)rail_http_format_money(b, sum.carrier_net_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b,
        "</div><div class=\"kpi-sub\">Before Delay Repay</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Track &amp; Station Access</div><div class=\"kpi-val\">");
    (void)rail_http_format_money(
        b, access_total,
        RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b,
        "</div><div class=\"kpi-sub\">NR VUC/ICC + HS1/HXI/SFO</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Passengers (k&ge;10)</div><div class=\"kpi-val\">");
    if (sum.passenger_count == RAIL_OP_COUNT_SUPPRESSED) (void)rail_buf_put_cstr(b, "&lt;10");
    else (void)rail_buf_put_i64(b, sum.passenger_count);
    (void)rail_buf_put_cstr(b,
        "</div><div class=\"kpi-sub\">Small-cell k-anonymized</div></div>\n"
        "</div>\n"
        /* TAB 1: REVENUE, CORRIDOR METRICS & ZERO-PII LEDGER */
        "<section id=\"op1\" role=\"tabpanel\" aria-labelledby=\"ot1\">\n");
    if (sum.gross_attributed_minor > 0) {
        int64_t scale = sum.gross_attributed_minor;
        if (sum.carrier_net_minor > scale) scale = sum.carrier_net_minor;
        if (access_total > scale) scale = access_total;
        (void)rail_buf_put_cstr(b, "<div class=\"bars\"><h2>Revenue and access costs in pounds</h2>");
        rail_ui__bar(b, "Total attributed", sum.gross_attributed_minor, scale, NULL);
        rail_ui__bar(b, "Carrier share", sum.carrier_net_minor, scale, NULL);
        rail_ui__bar(b, "Track and station access", access_total, scale, NULL);
        (void)rail_buf_put_cstr(b, "</div>");
    }
    (void)rail_buf_put_cstr(b,
        "<div class=\"hero-card\"><h2>Financial attribution by currency</h2>\n"
        "<div class=\"scroll\" tabindex=\"0\"><table><thead><tr><th>Currency</th><th>Total attributed</th><th>Carrier share</th>"
        "<th>Infra VUC</th><th>Infra ICC</th><th>Infra HS1/HXI/ET</th><th>SFO Fees</th>"
        "<th>Delay Repay Adj</th></tr></thead><tbody><tr><td>GBP</td><td>");

    (void)rail_http_format_money(b, sum.gross_attributed_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, sum.carrier_net_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, sum.infra_vuc_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, sum.infra_icc_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, sum.infra_other_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, sum.sfo_fees_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, sum.delay_repay_adj_minor, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td></tr>");

    if (sum.has_eur_totals) {
        (void)rail_buf_put_cstr(b, "<tr><td>EUR</td><td>");
        (void)rail_http_format_money(b, sum.eur_gross_attributed_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, sum.eur_carrier_net_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, sum.eur_infra_vuc_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, sum.eur_infra_icc_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, sum.eur_infra_other_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, sum.eur_sfo_fees_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, sum.eur_delay_repay_adj_minor, RAIL_CCY_EUR);
        (void)rail_buf_put_cstr(b, "</td></tr>");
    }
    (void)rail_buf_put_cstr(b,
        "</tbody></table></div></div>\n"
        "<div class=\"hero-card\"><h2>Passenger counts by corridor</h2>\n"
        "<div class=\"scroll\" tabindex=\"0\"><table class=\"corridors\"><thead><tr><th>Corridor</th><th>Currency</th><th>Attributed</th><th>Passengers</th>"
        "<th>Peak</th><th>Contactless</th></tr></thead><tbody>\n");
    for (size_t i = 0u; i < ccnt; ++i) {
        const rail_uk_corridor_t *cor = rail_uk_corridor_get(cms[i].corridor_id);
        (void)rail_buf_printf(b, "<tr><td>%s</td><td>%s</td><td>",
                              cor ? cor->code : "UNK",
                              (cms[i].currency == RAIL_CCY_EUR) ? "EUR" : "GBP");
        (void)rail_http_format_money(b, cms[i].attributed_minor, cms[i].currency);
        (void)rail_buf_put_cstr(b, "</td><td>");
        if (cms[i].passenger_count == RAIL_OP_COUNT_SUPPRESSED) (void)rail_buf_put_cstr(b, "&lt;10 (suppressed)");
        else (void)rail_buf_put_i64(b, cms[i].passenger_count);
        (void)rail_buf_put_cstr(b, "</td><td>");
        if (cms[i].peak_count == RAIL_OP_COUNT_SUPPRESSED) (void)rail_buf_put_cstr(b, "&lt;10");
        else (void)rail_buf_put_i64(b, cms[i].peak_count);
        (void)rail_buf_put_cstr(b, "</td><td>");
        if (cms[i].contactless_count == RAIL_OP_COUNT_SUPPRESSED) (void)rail_buf_put_cstr(b, "&lt;10");
        else (void)rail_buf_put_i64(b, cms[i].contactless_count);
        (void)rail_buf_put_cstr(b, "</td></tr>\n");
    }
    (void)rail_buf_put_cstr(b,
        "</tbody></table></div></div>\n"
        "<div class=\"hero-card\"><h2>Transaction attribution ledger</h2>\n"
        "<div class=\"scroll\" tabindex=\"0\"><table class=\"ledger\"><thead><tr><th>Line reference (HMAC)</th><th>Origin</th><th>Dest</th>"
        "<th>Kind</th><th>Gross</th><th>Attributed</th></tr></thead><tbody>\n");
    for (size_t i = 0u; i < tcnt; ++i) {
        char lref[33];
        const char *klabel = "OTHER";
        switch (txns[i].attribution_kind) {
        case RAIL_OP_ATTR_CARRIER_ORCATS:    klabel = "CARRIER_ORCATS"; break;
        case RAIL_OP_ATTR_CARRIER_DEDICATED: klabel = "CARRIER_DEDICATED"; break;
        case RAIL_OP_ATTR_MALTESE_CROSS_TFL: klabel = "MALTESE_CROSS_TFL"; break;
        case RAIL_OP_ATTR_INFRA_NR_VUC:      klabel = "INFRA_NR_VUC"; break;
        case RAIL_OP_ATTR_INFRA_NR_ICC:      klabel = "INFRA_NR_ICC"; break;
        case RAIL_OP_ATTR_INFRA_HS1:         klabel = "INFRA_HS1"; break;
        case RAIL_OP_ATTR_INFRA_HEATHROW:    klabel = "INFRA_HEATHROW"; break;
        case RAIL_OP_ATTR_INFRA_EUROTUNNEL:  klabel = "INFRA_EUROTUNNEL"; break;
        case RAIL_OP_ATTR_STATION_SFO:       klabel = "STATION_SFO"; break;
        case RAIL_OP_ATTR_PSP_FEE:           klabel = "PSP_FEE"; break;
        case RAIL_OP_ATTR_TSA_COMMISSION:    klabel = "TSA_COMMISSION"; break;
        case RAIL_OP_ATTR_DELAY_REPAY:       klabel = "DELAY_REPAY"; break;
        default: break;
        }
        (void)rail_hex_encode(txns[i].settlement_line_hmac, 16u, lref, sizeof(lref));
        (void)rail_buf_printf(b, "<tr><td><code>%s</code></td><td>", lref);
        (void)rail_html_escape(b, txns[i].origin_crs, strlen(txns[i].origin_crs));
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_html_escape(b, txns[i].dest_crs, strlen(txns[i].dest_crs));
        (void)rail_buf_printf(b, "</td><td><code>%s</code></td><td>", klabel);
        (void)rail_http_format_money(b, txns[i].gross_fare_minor, txns[i].currency);
        (void)rail_buf_put_cstr(b, "</td><td class=\"ok\">");
        (void)rail_http_format_money(b, txns[i].attributed_minor, txns[i].currency);
        (void)rail_buf_put_cstr(b, "</td></tr>\n");
    }
    (void)rail_buf_put_cstr(b,
        "</tbody></table></div></div>\n</section>\n"
        /* TAB 2: LIVE OPERATIONS, CONSIST SWAP, DELAYS & WAR-ROOM */
        "<section id=\"op2\" role=\"tabpanel\" aria-labelledby=\"ot2\" class=\"hidden\">\n");
    const bool owner = p->role == RAIL_OP_ROLE_RAILWAY_OWNER;
    const bool network = owner && strcmp(p->entity_code, "NR") == 0;
    (void)rail_buf_printf(b, "<div class=\"hero-card\"%s><h2>Manage a service</h2><label>Route<select id=\"route-choice\">"
        "<option value=\"\">Enter a service ID below</option>", owner && !network ? " hidden" : "");
    size_t route_count;
    const rail_uk_corridor_t *routes = rail_uk_corridors(&route_count);
    for (size_t i = 0u; i < route_count; ++i) {
        const rail_uk_toc_t *toc = rail_uk_toc_get(routes[i].toc_id);
        /* Listing other operators' corridors would count every skipped row as a tenant violation. */
        if (!toc || (!network && p->role != RAIL_OP_ROLE_CLEARING_ADMIN && strcmp(p->entity_code, toc->entity_code))) continue;
        if (!network && rail_op_authorize_tenant(p, toc->entity_code) != RAIL_OK) continue;
        (void)rail_buf_printf(b, "<option value=\"C%02u\" data-toc=\"%s\">%s · ", (unsigned)routes[i].id, toc->entity_code, toc->entity_code);
        (void)rail_html_escape(b, routes[i].name, strlen(routes[i].name));
        (void)rail_buf_put_cstr(b, "</option>");
    }
    (void)rail_buf_printf(b, "</select></label><p class=\"hint\">Check the service date and departure time before applying changes.</p>"
        "<div id=\"train-controls\"%s>", owner ? " hidden" : "");
    (void)rail_buf_put_cstr(b,
        "<details id=\"route-editor\" hidden><summary>Edit route stops and default train</summary><div>\n"
        "<p class=\"hint\">Changes apply to new journey searches. Existing reservations keep their train until you change the individual service below.</p>\n"
        "<fieldset id=\"route-fields\"><legend>Calling points</legend><p class=\"hint\">Clear a stop to run through it. The first and last stops are fixed.</p>\n"
        "<div id=\"calls\"></div></fieldset><div class=\"row\"><label>Default rolling stock<select id=\"fleet\"></select></label>\n"
        "<button type=\"button\" id=\"save-route\" class=\"cta\">Save route</button><button type=\"button\" class=\"sec\" id=\"reset-route\">Reload route</button></div>\n"
        "<p id=\"route-status\" role=\"status\"></p></div></details>\n"
        "<h3>Change one train</h3><p class=\"hint\">The two service ID fields stay in sync. The preview includes the delay and cancellation settings below.</p>\n"
        "<div class=\"row\">"
        "<label>Service ID<input id=\"cs-rtd\" value=\"C00-2026-07-15-1100\" size=\"22\" required pattern=\"[A-Z0-9\\-]{4,32}\" maxlength=\"32\"></label>"
        "<label>New rolling stock<select id=\"cs-stock\">"
        "<option value=\"CLASS_800_5CAR\">Class 800 Azuma (5-Car Short Form)</option>"
        "<option value=\"CLASS_801_9CAR\">Class 801 Azuma (9-Car)</option>"
        "<option value=\"CLASS_390_11CAR\">Class 390 Pendolino (11-Car)</option>"
        "<option value=\"CLASS_221_5CAR\">Class 221 Voyager (5-Car)</option>"
        "<option value=\"CLASS_374_E320\">Class 374 Eurostar e320</option></select></label>"
        "<label class=\"chk-row\"><input type=\"checkbox\" id=\"cs-rev\">Reversed</label>"
        "<button class=\"warn\" type=\"button\" id=\"btn-cs-swap\">Apply formation change</button>"
        "<button class=\"sec\" type=\"button\" id=\"btn-war-sim\">Preview impact</button></div>\n"
        "<pre id=\"out-cs\" role=\"status\">A swap updates the formation and reassigns seats, giving priority to passengers with reduced mobility.</pre>\n"
        "</div></div>\n");
    (void)rail_buf_printf(b, "<div class=\"hero-card\"><h2>Report a delay or cancellation</h2>\n"
        "<div class=\"row\">"
        "<label>Service ID<input id=\"dl-rtd\" size=\"22\" required pattern=\"[A-Z0-9\\-]{4,32}\" maxlength=\"32\"></label>"
        "<label>TOC<input id=\"dl-toc\" required pattern=\"[A-Z0-9]{2,3}\"%s value=\"",
        network || p->role == RAIL_OP_ROLE_CLEARING_ADMIN ? "" : " readonly");
    (void)rail_html_escape(b, p->entity_code, strlen(p->entity_code));
    (void)rail_buf_put_cstr(b,
        "\" maxlength=\"3\" size=\"6\"></label>"
        "<label>Delay (min)<input id=\"dl-min\" type=\"number\" required value=\"35\" min=\"0\" max=\"10080\"></label>"
        "<label>Platform<input id=\"dl-plat\" value=\"Plat 4\" size=\"9\" maxlength=\"15\"></label>"
        "<label>Reason code<input id=\"dl-rc\" value=\"SIG-FAULT\" size=\"11\" maxlength=\"15\"></label>"
        "<label>Other operators accepting tickets<input id=\"dl-acc\" placeholder=\"VT,TP,XC\" size=\"10\" maxlength=\"63\"></label>"
        "<label class=\"chk-row\"><input type=\"checkbox\" id=\"dl-can\">Cancelled</label>"
        "<button class=\"cta\" type=\"button\" id=\"btn-dl-push\">Send service update</button></div>\n"
        "<pre id=\"out-dl\" role=\"status\">Updates the departure board, passenger alerts and Darwin feed health.</pre>\n"
        "</div>\n</section>\n"
        /* TAB 3: ENTERPRISE WEBHOOKS, DARWIN RCU & 5-STAGE 14-TOC GBR CUTOVER */
        "<section id=\"op3\" role=\"tabpanel\" aria-labelledby=\"ot3\" class=\"hidden\">\n"
        "<div class=\"hero-card\"><h2>Enterprise webhooks and GBR cutover</h2>\n"
        "<div class=\"row\">"
        "<label>Service<select id=\"wh-kind\"><option value=\"CRM\">CRM</option><option value=\"DELAY_REPAY\">Delay Repay</option><option value=\"GBR_APP\">GBR app</option><option value=\"ANALYTICS\">Analytics</option><option value=\"RDG_TIS\">RDG TIS</option></select></label>"
        "<label>HTTPS endpoint<input id=\"wh-url\" type=\"url\" required pattern=\"https://.+\" maxlength=\"191\" placeholder=\"Enter a public HTTPS URL\" size=\"34\"></label>"
        "<button class=\"cta\" type=\"button\" id=\"btn-wh-reg\">Register webhook</button>"
        "<button class=\"sec\" type=\"button\" id=\"btn-wh-list\">List subscribers and failed deliveries</button>"
        "<button class=\"sec\" type=\"button\" id=\"btn-gbr-st\">Check GBR cutover status</button></div>\n"
        "<pre id=\"out-ent\" role=\"status\">View subscribers, failed deliveries or the cutover status for 14 operators.</pre>\n"
        "</div>\n</section>\n");
    rail_ui__footer(b);
    rail_ui__tabs(b, nonce);
    (void)rail_buf_put_cstr(b,
        "(function(){\n"
        "function $(id){return document.getElementById(id);}\n"
        "var route=$('route-choice'),editor=$('route-editor'),save=$('save-route'),msg=$('route-status'),revision,loadId=0;\n"
        "for(var opt of $('cs-stock').options){var o=document.createElement('option');o.value=opt.value;o.textContent=opt.text;$('fleet').add(o);}\n"
        "if(route.options.length>1){\n"
        "  var first=route.options[1],today=new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/London'}).format(new Date());\n"
        "  route.selectedIndex=1;$('cs-rtd').value=$('dl-rtd').value=first.value+'-'+today+'-1100';$('dl-toc').value=first.dataset.toc;\n"
        "}\n"
        "async function editRoute(write){\n"
        "  var seq=++loadId,id=Number(route.value.slice(1)),url='/api/v1/operator/route?id='+id;\n"
        "  var opts={},skip=0;\n"
        "  if(write){\n"
        "    document.querySelectorAll('#calls input').forEach((c,i)=>{if(!c.checked)skip|=1<<i;});\n"
        "    opts={method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':$('op-csrf').value},\n"
        "      body:JSON.stringify({revision,skip,stock:$('fleet').value})};\n"
        "  }\n"
        "  save.disabled=$('route-fields').disabled=$('fleet').disabled=true;\n"
        "  $('reset-route').disabled=route.disabled=write;\n"
        "  msg.textContent=write?'Saving…':'Loading stops…';\n"
        "  try{\n"
        "    var r=await fetch(url,opts),d=await r.json();if(seq!==loadId)return;\n"
        "    if(!r.ok){msg.textContent=d.error?.message||'Reload the route and try again.';return;}\n"
        "    revision=d.revision;$('fleet').value=d.stock;$('calls').replaceChildren();\n"
        "    d.stops.forEach((stop,i)=>{\n"
        "      var l=document.createElement('label'),box=document.createElement('input');\n"
        "      l.className='chk-row';box.type='checkbox';box.checked=stop.call;box.disabled=!i||i===d.stops.length-1;\n"
        "      l.append(box,stop.name+' ('+stop.crs+')');$('calls').append(l);\n"
        "    });\n"
        "    msg.textContent=write?'Route saved. '+d.stops.filter(s=>s.call).length+' stops · '+$('fleet').selectedOptions[0].text:'';\n"
        "    save.disabled=$('route-fields').disabled=$('fleet').disabled=false;\n"
        "  }catch(e){if(seq===loadId)msg.textContent='Could not confirm the route. Reload to check.';}\n"
        "  finally{if(seq===loadId)$('reset-route').disabled=route.disabled=false;}\n"
        "}\n"
        "save.addEventListener('click',()=>editRoute(true));$('reset-route').addEventListener('click',()=>editRoute(false));\n"
        "route.addEventListener('change',function(){\n"
        "  editor.hidden=!this.value||$('train-controls').hidden;loadId++;$('calls').replaceChildren();if(!this.value)return;if(!editor.hidden)editRoute(false);\n"
        "  var suffix=$('cs-rtd').value.slice(3);$('cs-rtd').value=$('dl-rtd').value=this.value+(/^-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4}$/.test(suffix)?suffix:$('cs-rtd').defaultValue.slice(3));\n"
        "  $('dl-toc').value=this.selectedOptions[0].dataset.toc;});\n"
        "if(route.value)route.dispatchEvent(new Event('change'));\n"
        "for(const id of ['cs-rtd','dl-rtd'])$(id).addEventListener('input',function(){\n"
        "  const other=id==='dl-rtd'?$('cs-rtd'):$('dl-rtd');other.value=this.value;\n"
        "  const opt=Array.from(route.options).find(o=>o.value&&this.value.startsWith(o.value+'-'));\n"
        "  if(opt)$('dl-toc').value=opt.dataset.toc;\n"
        "  if(!route.disabled&&opt&&route.value!==opt.value&&/^C[0-9]{2}-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4}$/.test(this.value)){\n"
        "    route.value=opt.value;route.dispatchEvent(new Event('change'));\n"
        "  }\n"
        "});\n");
    (void)rail_buf_put_cstr(b,
        "async function callOp(url,body,outId){\n"
        "  var opts=body?{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':$('op-csrf').value},body:JSON.stringify(body)}:{};\n"
        "  var out=$(outId),buttons=out.previousElementSibling.querySelectorAll('button');\n"
        "  if(out.ariaBusy==='true')return;out.ariaBusy='true';buttons.forEach(b=>b.disabled=true);out.textContent='Checking…';\n"
        "  try{\n"
        "    var r=await fetch(url,opts),d=await r.json();\n"
        "    if(r.status===401)out.textContent='Your session has expired. Sign in again.';\n"
        "    else if(d.error)out.textContent=d.error.message;\n"
        "    else if(d.new_stock)out.textContent=d.rtd+' · Formation updated: '+d.new_stock+(d.new_reversed?' (reversed)':'');\n"
        "    else if(d.pushed)out.textContent=d.route_train_date+' · '+(d.cancelled?'Cancelled':d.delay_min+' min delay')+' · Affected bookings: '+d.affected_bookings_display;\n"
        "    else if(d.read_only){\n"
        "      out.textContent='Preview only · '+d.route_train_date+' · '+(body.cancel?'Cancellation':body.delay_min+' min delay')+' · Affected bookings: '+d.affected_bookings_display;\n"
        "      if(!d.suppressed_small_cell)out.textContent+=' · Seats reassigned: '+d.projected_reassigned+\n"
        "        ' · Projected compensation: '+(d.currency==='EUR'?'€':'£')+(d.projected_repay_minor/100).toFixed(2);\n"
        "    }else if(d.registered)out.textContent='Registered '+d.service_kind+' · '+d.endpoint_url;\n"
        "    else if(d.subscribers)out.textContent='Subscribers: '+d.count+' · Failed deliveries: '+d.dlq_pending_count+\n"
        "      d.subscribers.map(s=>'\\n'+s.service_kind+' · '+(s.active?'Active':'Inactive')+' · '+s.endpoint_url+' · Delivered: '+s.delivered_count+' · Failed: '+s.dlq_count).join('');\n"
        "    else if(d.tocs)out.textContent=d.migrated_count+' of '+d.target_count+' operators migrated · '+d.retired_count+' retired'+\n"
        "      d.tocs.map(t=>'\\n'+t.entity_code+' · '+t.name+' · '+t.stage+' · '+t.channel).join('');\n"
        "    else out.textContent=JSON.stringify(d,null,2);\n"
        "  }catch(e){out.textContent='Could not confirm the result. Check service status before trying again.';}\n"
        "  finally{buttons.forEach(b=>b.disabled=false);out.ariaBusy='false';}\n"
        "}\n");
    (void)rail_buf_put_cstr(b,
        "function valid(id){\n"
        "  const train=$(id),toc=$('dl-toc');\n"
        "  if(!train.reportValidity()||!toc.reportValidity())return false;\n"
        "  const opt=Array.from(route.options).find(o=>o.value&&train.value.startsWith(o.value+'-'));\n"
        "  if(/^C[0-9]{2}-/.test(train.value)&&(!opt||opt.dataset.toc!==toc.value)){\n"
        "    $(id==='cs-rtd'?'out-cs':'out-dl').textContent='Check the service ID and operator code for this route.';return false;\n"
        "  }return true;\n"
        "}\n"
        "$('btn-cs-swap').addEventListener('click',function(){if(valid('cs-rtd'))callOp('/api/v1/operator/consist-swap',"
        "{rtd:$('cs-rtd').value,new_stock:$('cs-stock').value,reversed:$('cs-rev').checked},'out-cs');});\n"
        "$('btn-war-sim').addEventListener('click',function(){if(valid('cs-rtd')&&$('dl-min').reportValidity())callOp('/api/v1/operator/war-room/simulate',"
        "{rtd:$('cs-rtd').value,toc:$('dl-toc').value,cancel:$('dl-can').checked,toc_code:$('dl-toc').value,delay_min:+$('dl-min').value,new_stock:$('cs-stock').value,reversed:$('cs-rev').checked},'out-cs');});\n"
        "$('btn-dl-push').addEventListener('click',function(){if(valid('dl-rtd')&&$('dl-min').reportValidity())callOp('/api/v1/operator/delays',"
        "{route_train_date:$('dl-rtd').value,toc_code:$('dl-toc').value,delay_min:+$('dl-min').value,"
        "platform:$('dl-plat').value,reason_code:$('dl-rc').value,ticket_acceptance_tocs:$('dl-acc').value,"
        "reason_text:!$('dl-can').checked&&+$('dl-min').value===0?'':$('dl-rc').value==='SIG-FAULT'?'Signalling system fault':$('dl-rc').value,"
        "cancelled:$('dl-can').checked},'out-dl');});\n"
        "$('btn-wh-reg').addEventListener('click',function(){if($('wh-url').reportValidity())callOp('/api/v1/enterprise/webhooks',"
        "{service_kind:$('wh-kind').value,endpoint_url:$('wh-url').value,max_retries:3},'out-ent');});\n"
        "$('btn-wh-list').addEventListener('click',function(){callOp('/api/v1/enterprise/webhooks',null,'out-ent');});\n"
        "$('btn-gbr-st').addEventListener('click',function(){callOp('/api/v1/gbr/cutover-status',null,'out-ent');});\n"
        "})();\n</script>\n</body>\n</html>\n");
    return 200u;
}

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_gov_login_ssr(bool dev_mode,
                                               const rail_store_op_seed_info_t *demo_seeds,
                                               size_t demo_seed_count,
                                               const char *nonce,
                                               rail_buf_t *b)
{
    uint64_t step = (rail_unix_ms_now() / 1000u) / 30u;
    rail_ui__begin(b, nonce, RAIL_UI__PARLIAMENT, false, "Select Committee sign in", "gov-login",
                   "The committee can view national figures only. Passenger identities are hidden.");
    (void)rail_buf_printf(b,
        "<p class=\"muted-sm m0\">UK Parliament · Transport Select Committee</p><h1>Sign in to parliamentary oversight</h1>\n"
        "<div class=\"signin\"><div class=\"login\">\n"
        "<form id=\"gov-signin\"><div class=\"row\"><label>Username<input id=\"g-u\" required value=\"%s\" autocomplete=\"username\"></label></div>\n"
        "<div class=\"row password\"><label>Password<input id=\"g-p\" required type=\"password\" autocomplete=\"current-password\"></label></div>\n"
        "<div class=\"row\"><label>Security code<span class=\"hint\">Enter the 6-digit code from your authenticator app.</span>\n"
        "<input id=\"g-t\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required pattern=\"[0-9]{6}\" maxlength=\"6\"></label></div>\n"
        "<h2>Verify your hardware key</h2><p class=\"muted-sm\">Request a single-use challenge, then sign it and enter the proof within 60 seconds.</p>\n"
        "<button class=\"sec\" type=\"button\" id=\"btn-ch\">Get a challenge</button>\n"
        "<div class=\"row\"><label>Challenge (hex)<input id=\"g-ch\" readonly></label></div>\n"
        "<div class=\"row\"><label>Hardware key proof (HMAC-SHA256)<span class=\"hint\">Enter 64 hexadecimal characters.</span><input id=\"g-pr\" required pattern=\"[0-9a-fA-F]{64}\"></label></div>\n"
        "<div class=\"row\">\n", dev_mode ? "select_committee" : "");
    if (dev_mode) {
        (void)rail_buf_put_cstr(
            b, "<button class=\"sec\" type=\"button\" id=\"btn-dev-3fa\">Fill and sign with test key</button>");
    }
    (void)rail_buf_put_cstr(b,
        "<button class=\"cta\" type=\"submit\" id=\"btn-3fa\">Sign in</button></div></form>\n"
        "<p id=\"gov-msg\" role=\"status\" class=\"hidden\"></p>\n</div>\n");
    rail_ui__login_help(b, nonce, true);
    if (dev_mode && demo_seeds && demo_seed_count > 0u) {
        const rail_store_op_seed_info_t *gov_s = NULL;
        for (size_t i = 0u; i < demo_seed_count; ++i) {
            if (strcmp(demo_seeds[i].entity_code, "GOV") == 0 && demo_seeds[i].has_hw_key) {
                gov_s = &demo_seeds[i];
                break;
            }
        }
        if (gov_s) {
            uint32_t code = rail_totp_compute(gov_s->totp_secret, 20u, step);
            char     hw_hex[65];
            (void)rail_hex_encode(gov_s->demo_hw_key, 32u, hw_hex, sizeof(hw_hex));
            (void)rail_buf_printf(
                b,
                "<div class=\"demo\"><h2>Development credentials</h2>\n"
                "<p class=\"muted-sm\">Only available in development mode. Reload the page for a new 30-second code.</p>\n"
                "<div class=\"scroll\" tabindex=\"0\"><table><tbody>"
                "<tr><th>Username</th><td><code id=\"dev-gu\">%s</code></td></tr>"
                "<tr><th>Password</th><td><code id=\"dev-gp\">GovSelect#2026!</code></td></tr>"
                "<tr><th>Security code</th><td class=\"ok\"><code id=\"dev-gt\">%06u</code></td></tr>"
                "<tr><th>Hardware key</th><td><code id=\"dev-hwk\">%s</code></td></tr>"
                "</tbody></table></div></div>\n",
                gov_s->username, (unsigned)code, hw_hex);
            rail_secure_zero(hw_hex, sizeof(hw_hex));
        }
    }
    rail_ui__footer(b);
    (void)rail_buf_printf(b, "<script nonce=\"%s\">\n", nonce);
    (void)rail_buf_put_cstr(b,
        "(function(){\n"
        "var chObj=null; function $(id){return document.getElementById(id);}\n"
        "function msg(t){var m=$('gov-msg');m.classList.remove('hidden');m.textContent=t;}\n"
        "var challengeSeq=0;\n"
        "function resetChallenge(){challengeSeq++;chObj=null;$('g-ch').value=$('g-pr').value='';}\n"
        "$('g-u').addEventListener('input',resetChallenge);\n"
        "async function fetchCh(){\n"
        "  resetChallenge();if(!$('g-u').reportValidity())return;\n"
        "  var seq=challengeSeq,username=$('g-u').value;\n"
        "  try{\n"
        "    var r=await fetch('/api/v1/gov/challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username})});\n"
        "    var d=await r.json();if(seq!==challengeSeq)return;\n"
        "    if(!r.ok||!d.challenge_hex||d.username!==username)throw Error();\n"
        "    chObj=d;$('g-ch').value=d.challenge_hex;msg('Challenge issued. You have 60 seconds to sign in.');\n"
        "  }catch(e){if(seq===challengeSeq)msg('Could not get a challenge. Try again.');}\n"
        "}\n"
        "$('btn-ch').addEventListener('click',fetchCh);\n");
    if (dev_mode) {
        (void)rail_buf_put_cstr(b,
        "function hex2u8(h){var a=new Uint8Array(h.length/2);for(var i=0;i<a.length;++i)a[i]=parseInt(h.substr(i*2,2),16);return a;}\n"
        "function u82hex(b){return Array.prototype.map.call(new Uint8Array(b),function(x){return('0'+x.toString(16)).slice(-2);}).join('');}\n"
        "$('btn-dev-3fa').addEventListener('click',async function(){\n"
        "  if($('dev-gu'))$('g-u').value=$('dev-gu').textContent;\n"
        "  if($('dev-gp'))$('g-p').value=$('dev-gp').textContent;\n"
        "  if($('dev-gt'))$('g-t').value=$('dev-gt').textContent;\n"
        "  if(!chObj||chObj.username!==$('g-u').value||Date.now()>=chObj.expires_utc_ms)await fetchCh();\n"
        "  if(!chObj||!chObj.challenge_hex||!$('dev-hwk'))return;\n"
        "  var seq=challengeSeq;\n"
        "  try{\n"
        "  var keyBytes=hex2u8($('dev-hwk').textContent.trim()),chalBytes=hex2u8(chObj.challenge_hex);\n"
        "  var enc=new TextEncoder(),p1=enc.encode('UK-GOV-3FA-V1:'),p2=enc.encode(':'+$('g-u').value+':GOV');\n"
        "  var m=new Uint8Array(p1.length+chalBytes.length+p2.length);\n"
        "  m.set(p1,0);m.set(chalBytes,p1.length);m.set(p2,p1.length+chalBytes.length);\n"
        "  var ck=await crypto.subtle.importKey('raw',keyBytes,{name:'HMAC',hash:'SHA-256'},false,['sign']);\n"
        "  var sig=await crypto.subtle.sign('HMAC',ck,m);\n"
        "  if(seq!==challengeSeq)return;\n"
        "  $('g-pr').value=u82hex(sig); msg('Test key signed. Select Sign in to continue.');\n"
        "  }catch(e){msg('Test key unavailable. Use HTTPS or localhost with WebCrypto support.');}\n"
        "});\n");
    }
    (void)rail_buf_put_cstr(b,
        "$('gov-signin').addEventListener('submit',async function(e){e.preventDefault();\n"
        "  if(!chObj||chObj.username!==$('g-u').value||Date.now()>=chObj.expires_utc_ms){resetChallenge();msg('Get a new challenge before signing in.');return;}\n"
        "  $('btn-3fa').disabled=true;\n"
        "  try{\n"
        "  var r=await fetch('/api/v1/gov/login',{method:'POST',headers:{'Content-Type':'application/json'},\n"
        "    body:JSON.stringify({username:$('g-u').value,password:$('g-p').value,totp_code:$('g-t').value,\n"
        "      challenge_hex:chObj.challenge_hex,issued_utc_ms:chObj.issued_utc_ms,\n"
        "      expires_utc_ms:chObj.expires_utc_ms,mac_hex:chObj.mac_hex,hw_proof_hex:$('g-pr').value})});\n"
        "  var d=await r.json();if(r.ok&&d.authenticated){window.location.href='/gov';}else{resetChallenge();msg('Sign-in failed. Check your details and request a new challenge.');}\n"
        "  }catch(e){msg('Could not confirm sign-in. Check your connection.');}finally{$('btn-3fa').disabled=false;}\n"
        "});\n"
        "})();\n</script>\n</body>\n</html>\n");
    return 200u;
}

RAIL_DEF RAIL_COLD uint16_t rail_ui_render_gov_dashboard_ssr(rail_store_t *store,
                                                   const rail_comp_kek_ring_t *kek_ring,
                                                   rail_pay_engine_t *payments,
                                                   rail_flight_ring_t *flight_ring,
                                                   const char *epoch_hex,
                                                   bool ledger_balanced,
                                                   const rail_op_principal_t *p,
                                                   const char *nonce,
                                                   rail_arena_t *arena,
                                                   rail_buf_t *b)
{
    rail_store_gov_oversight_t *rep = RAIL_ARENA_PUSH(arena, rail_store_gov_oversight_t);
    rail_store_gbr_state_t      gs;
    rail_pay_unit_economics_t   ue;
    rail_money_t                nr_access, other_access;
    uint64_t                    now_ms = rail_unix_ms_now();
    char                        csrf_hex[65];

    /* Never present failed queries as zero expenditure or a completed reconciliation. */
    if (!rep || rail_store_gov_oversight_query(store, p, now_ms, rep) != RAIL_OK ||
        rail_store_gbr_state_get(store, &gs) != RAIL_OK ||
        rail_pay_calc_unit_economics(payments, rep->total_bookings,
                                      rep->total_gross_gbp_p, rep->retail_comm_p, &ue) != RAIL_OK ||
        !rail_add_i64(rep->infra_nr_vuc_p, rep->infra_nr_icc_p, &nr_access) ||
        !rail_add_i64(rep->infra_hs1_p, rep->infra_hxi_et_p, &other_access) ||
        !rail_add_i64(other_access, rep->sfo_station_p, &other_access) ||
        rail_op_csrf_token(kek_ring->op_session_key, p->jti, csrf_hex) != RAIL_OK) {
        rail_secure_zero(csrf_hex, sizeof(csrf_hex));
        (void)rail_buf_put_cstr(
            b, "<!DOCTYPE html><html lang=\"en-GB\"><body><h1>500 Oversight Report Unavailable</h1></body></html>");
        return 500u;
    }
    if (flight_ring) {
        (void)rail_flight_record(flight_ring, RAIL_FLIGHT_GOV_QUERY, now_ms,
                                 p->operator_id, rep->total_bookings, rep->total_gross_gbp_p, 200, "GOV");
    }
    rail_ui__begin(b, nonce, RAIL_UI__PARLIAMENT, true, "National rail oversight", "gov-main",
                   "The Transport Select Committee can view aggregate data only. Passenger identities are hidden.");
    (void)rail_buf_printf(b,
        "<div class=\"heading\"><div><h1>National rail oversight</h1>"
        "<span class=\"muted-sm\">Epoch: %.12s</span></div>"
        "<div class=\"row\"><a class=\"cta\" href=\"/api/v1/gov/oversight?format=csv\">Download CSV</a>"
        "<a href=\"/api/v1/gov/oversight\">View JSON</a><input type=\"hidden\" id=\"gov-csrf\" value=\"%s\">"
        "<button class=\"sec\" type=\"button\" id=\"btn-gov-logout\">Sign out (3FA)</button></div></div>\n"
        "<div id=\"logout-status\" role=\"alert\"></div>\n"
        "<div role=\"tablist\" aria-label=\"Parliamentary Oversight Views\">\n"
        "<button class=\"tab\" role=\"tab\" id=\"gt1\" aria-selected=\"true\" aria-controls=\"gp1\">Fares and punctuality</button>\n"
        "<button class=\"tab\" role=\"tab\" id=\"gt2\" aria-selected=\"false\" aria-controls=\"gp2\">Procurement and UK4 readiness</button>\n"
        "<button class=\"tab\" role=\"tab\" id=\"gt3\" aria-selected=\"false\" aria-controls=\"gp3\">Top UK routes</button>\n"
        "</div>\n"
        "<div class=\"kpi-grid\">\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Avg Pence / Mile</div><div class=\"kpi-val\">%lld.%lldp</div>"
        "<div class=\"kpi-sub\">%lld.%lldp / km</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Gross GBP Volume</div><div class=\"kpi-val\">",
        epoch_hex ? epoch_hex : "000000000000", csrf_hex,
        (long long)(rep->avg_pence_per_mile_x10 / 10),
        (long long)(rep->avg_pence_per_mile_x10 % 10),
        (long long)(rep->avg_pence_per_km_x10 / 10),
        (long long)(rep->avg_pence_per_km_x10 % 10));
    rail_secure_zero(csrf_hex, sizeof(csrf_hex));
    (void)rail_http_format_money(b, rep->total_gross_gbp_p, RAIL_CCY_GBP);
    (void)rail_buf_printf(
        b,
        "</div><div class=\"kpi-sub\">Conservation: %s</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">ORR Punctuality (PPM)</div><div class=\"kpi-val\">%u.%02u%%</div>"
        "<div class=\"kpi-sub\">CaSL: %u.%02u%%</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Blended Acquiring BPS</div><div class=\"kpi-val\">%lld.%lld bps</div>"
        "<div class=\"kpi-sub\">4-PSP Spread: &pound;%lld/yr</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">Net Saving vs 4.5%%</div><div class=\"kpi-val\">",
        rep->attribution_conserved ? "EXACT (0p drift)" : "CHECK",
        (unsigned)(rep->ppm_bps / 100u), (unsigned)(rep->ppm_bps % 100u),
        (unsigned)(rep->casl_bps / 100u), (unsigned)(rep->casl_bps % 100u),
        (long long)(ue.blended_acquiring_bps_x10 / 10),
        (long long)(ue.blended_acquiring_bps_x10 % 10),
        (long long)ue.projected_3bn_annual_bps_saving_gbp);
    (void)rail_http_format_money(b, ue.net_saving_vs_450bps_p, RAIL_CCY_GBP);
    (void)rail_buf_printf(
        b,
        "</div><div class=\"kpi-sub\">Cost/Tx: %lld.%02lldp</div></div>\n"
        "<div class=\"kpi-card\"><div class=\"kpi-lbl\">DFTO Estates Retired</div><div class=\"kpi-val\">%u / %u</div>"
        "<div class=\"kpi-sub\">Authority: %s</div></div>\n"
        "</div>\n"
        /* TAB 1: NATIONAL ECONOMICS & PUNCTUALITY */
        "<section id=\"gp1\" role=\"tabpanel\" aria-labelledby=\"gt1\">\n",

        (long long)(ue.cost_per_tx_p_x100 / 100), (long long)(ue.cost_per_tx_p_x100 % 100),
        (unsigned)gs.migrated_count, (unsigned)(gs.target_count ? gs.target_count : 14u),
        gs.authority_code[0] ? gs.authority_code : "DFTO");
    int64_t co2 = rep->co2_saved_vs_car_kg > rep->co2_saved_vs_flight_kg ? rep->co2_saved_vs_car_kg : rep->co2_saved_vs_flight_kg;
    if (co2 > 0) {
        (void)rail_buf_put_cstr(b, "<div class=\"bars\"><h2>Estimated CO₂ savings by rail</h2>");
        rail_ui__bar(b, "Compared with driving", rep->co2_saved_vs_car_kg, co2, "kg");
        rail_ui__bar(b, "Compared with flying", rep->co2_saved_vs_flight_kg, co2, "kg");
        (void)rail_buf_put_cstr(b, "</div>");
    }
    (void)rail_buf_put_cstr(b, "<div class=\"hero-card\"><h2>National fare economics and net zero</h2>"
        "<div class=\"scroll\" tabindex=\"0\"><table><thead><tr><th>Gross GBP</th><th>Carrier ORCATS</th><th>NR VUC+ICC</th>"
        "<th>HS1 / HXI / ET / SFO</th><th>Delay Repay</th><th>Ledger &amp; Conservation</th></tr></thead>"
        "<tbody><tr><td>");
    (void)rail_http_format_money(b, rep->total_gross_gbp_p, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, rep->carrier_orcats_p, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, nr_access, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, other_access, RAIL_CCY_GBP);
    (void)rail_buf_put_cstr(b, "</td><td>");
    (void)rail_http_format_money(b, rep->delay_repay_paid_p, RAIL_CCY_GBP);
    (void)rail_buf_printf(
        b,
        "</td><td><span class=\"%s\">%s (Ledger: %s)</span></td></tr></tbody></table></div>\n"
        "<div class=\"scroll\" tabindex=\"0\"><table><thead><tr><th>On-Time / Tracked</th><th>Short-Form Swaps</th>"
        "<th>Disabled Railcard (Art.9 k&ge;25)</th><th>CO2 Saved vs Car</th>"
        "<th>CO2 Saved vs Flight</th></tr></thead><tbody>"
        "<tr><td>%u / %u</td><td>%u</td><td>",
        rep->attribution_conserved && ledger_balanced ? "ok" : "pill-warn",
        rep->attribution_conserved ? "EXACT" : "CHECK",
        ledger_balanced ? "BALANCED" : "CHECK",
        (unsigned)rep->on_time_count, (unsigned)rep->services_tracked,
        (unsigned)rep->consist_swaps_count);
    if (rep->disabled_railcard_count == RAIL_OP_COUNT_SUPPRESSED) {
        (void)rail_buf_put_cstr(b, "&lt;25 (suppressed)");
    } else {
        (void)rail_buf_put_i64(b, rep->disabled_railcard_count);
    }
    (void)rail_buf_printf(
        b,
        "</td><td class=\"ok\">%lld kg</td><td class=\"ok\">%lld kg</td></tr></tbody></table></div></div>\n</section>\n"
        /* TAB 2: GBR PROCUREMENT, 4-PSP ACQUIRING BPS & LIVE UK4 READINESS */
        "<section id=\"gp2\" role=\"tabpanel\" aria-labelledby=\"gt2\" class=\"hidden\">\n"
        "<div class=\"hero-card\"><h2>GBR procurement unit economics</h2><p class=\"muted-sm\">FTS 120045-2026 / DFTO 069/25</p><h3>Acquiring costs across 4 providers</h3>\n",
        (long long)rep->co2_saved_vs_car_kg, (long long)rep->co2_saved_vs_flight_kg);
    int64_t scale = ue.all_in_retail_bps_x10 > 4500 ? ue.all_in_retail_bps_x10 : 4500;
    (void)rail_buf_put_cstr(b, "<div class=\"bars\">");
    rail_ui__bar(b, "Blended acquiring", ue.blended_acquiring_bps_x10, scale, "bps");
    rail_ui__bar(b, "All-in retail", ue.all_in_retail_bps_x10, scale, "bps");
    rail_ui__bar(b, "4.5% benchmark", 4500, scale, "bps");
    (void)rail_buf_printf(b, "</div>"
        "<div class=\"scroll\" tabindex=\"0\"><table><thead><tr><th>Blended Acquiring</th><th>All-In Retail</th><th>Cost / Tx</th>"
        "<th>Net Saving vs 4.5%%</th><th>Lowest Debit Acquirer</th><th>4-PSP Spread (&pound;3bn/yr)</th>"
        "<th>DFTO Estates Retired</th></tr></thead><tbody><tr>"
        "<td>%lld.%lld bps</td><td>%lld.%lld bps</td><td>%lld.%02lldp</td><td class=\"ok\">",
        (long long)(ue.blended_acquiring_bps_x10 / 10),
        (long long)(ue.blended_acquiring_bps_x10 % 10),
        (long long)(ue.all_in_retail_bps_x10 / 10),
        (long long)(ue.all_in_retail_bps_x10 % 10),
        (long long)(ue.cost_per_tx_p_x100 / 100),
        (long long)(ue.cost_per_tx_p_x100 % 100));
    (void)rail_http_format_money(b, ue.net_saving_vs_450bps_p, RAIL_CCY_GBP);
    (void)rail_buf_printf(
        b,
        "</td><td>%s (%u bps)</td><td>%u bps (&pound;%lld/yr)</td><td>%u / %u</td></tr></tbody></table></div>\n"
        "<div class=\"row\">"
        "<button class=\"cta\" type=\"button\" id=\"btn-uk4-audit\">Check UK4 readiness</button>"
        "<button class=\"sec\" type=\"button\" id=\"btn-kpi-json\">View procurement KPIs (50/30/20)</button></div>\n"
        "<pre id=\"out-uk4\" role=\"status\">Select a report to see the latest results.</pre>\n"
        "</div>\n</section>\n"
        /* TAB 3: TOP UK ROUTES (k-ANONYMIZED) & READ-ONLY WAR ROOM */
        "<section id=\"gp3\" role=\"tabpanel\" aria-labelledby=\"gt3\" class=\"hidden\">\n"
        "<div class=\"hero-card\"><h2>Top UK routes by fare revenue</h2>\n"
        "<div class=\"scroll\" tabindex=\"0\"><table><thead><tr><th>Route</th><th>TOC</th><th>Miles</th><th>Bookings</th>"
        "<th>Gross Fare</th><th>p/Mile</th><th>Delay Repay</th><th>Cancelled</th></tr></thead><tbody>\n",
        rail_psp_name(ue.lowest_debit_psp), (unsigned)ue.lowest_debit_bps,
        (unsigned)ue.routing_spread_bps, (long long)ue.projected_3bn_annual_bps_saving_gbp,
        (unsigned)gs.migrated_count, (unsigned)(gs.target_count ? gs.target_count : 14u));

    if (!rep->corridor_count)
        (void)rail_buf_put_cstr(b, "<tr><td colspan=\"8\">No routes to report for this period.</td></tr>");
    for (size_t i = 0u; i < rep->corridor_count; ++i) {
        const rail_store_gov_corridor_kpi_t *c = &rep->corridors[i];
        (void)rail_buf_put_cstr(b, "<tr><td>");
        (void)rail_html_escape(b, c->origin_crs, strlen(c->origin_crs));
        (void)rail_buf_put_cstr(b, " &rarr; ");
        (void)rail_html_escape(b, c->dest_crs, strlen(c->dest_crs));
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_html_escape(b, c->toc_code, strlen(c->toc_code));
        (void)rail_buf_printf(b, "</td><td>%u</td><td>", (unsigned)c->dist_miles);
        if (c->suppressed_small_cell || c->bookings_count == RAIL_OP_COUNT_SUPPRESSED) {
            (void)rail_buf_put_cstr(b, "&lt;10 (suppressed)");
        } else {
            (void)rail_buf_put_i64(b, c->bookings_count);
        }
        (void)rail_buf_put_cstr(b, "</td><td>");
        (void)rail_http_format_money(b, c->gross_fare_p, RAIL_CCY_GBP);
        (void)rail_buf_printf(b, "</td><td>%lld.%lldp</td><td>",
                              (long long)(c->pence_per_mile_x10 / 10),
                              (long long)(c->pence_per_mile_x10 % 10));
        (void)rail_http_format_money(b, c->delay_repay_p, RAIL_CCY_GBP);
        (void)rail_buf_printf(b, "</td><td>%u</td></tr>\n", (unsigned)c->cancelled_count);
    }
    (void)rail_buf_put_cstr(b, "</tbody></table></div></div>\n</section>\n");
    rail_ui__footer(b);
    rail_ui__tabs(b, nonce);
    (void)rail_buf_put_cstr(b,
        "(function(){\n"
        "function $(id){return document.getElementById(id);}\n"
        "var reportSeq=0;\n"
        "async function getGov(u){var id=++reportSeq,out=$('out-uk4');out.textContent='Loading report…';\n"
        "  try{var r=await fetch(u),data=await r.json();if(id!==reportSeq)return;\n"
        "    if(!r.ok)throw Error();out.textContent=JSON.stringify(data,null,2);}\n"
        "  catch(e){if(id===reportSeq)out.textContent='Report unavailable. Try again or sign in again.';}}\n"
        "if($('btn-uk4-audit'))$('btn-uk4-audit').addEventListener('click',function(){getGov('/api/v1/gov/uk4-readiness');});\n"
        "if($('btn-kpi-json'))$('btn-kpi-json').addEventListener('click',function(){getGov('/api/v1/gov/procurement-kpis');});\n"
        "var b=$('btn-gov-logout');if(b){b.addEventListener('click',async function(){\n"
        "  b.disabled=true;\n"
        "  try{var r=await fetch('/api/v1/gov/logout',{method:'POST',headers:{'Content-Type':'application/json',"
        "    'X-CSRF-Token':$('gov-csrf').value},body:'{}'});\n"
        "    if(!r.ok||!(await r.json()).logged_out)throw Error();\n"
        "    window.location.replace('/gov/login');\n"
        "  }catch(e){b.disabled=false;$('logout-status').textContent='Could not confirm sign out. Try again.';}\n"
        "});}\n"
        "})();\n</script>\n</body>\n</html>\n");
    return 200u;
}

#endif /* RAIL_UI_SSR_IMPL_DONE */
#endif /* RAIL_UI_SSR_IMPLEMENTATION */
