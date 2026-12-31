/*
 * rail_wallet.h - Level 5b Pure ISO C11 STB Single-Header Zero-Malloc
 * Apple Wallet (.pkpass STORE ZIP) & Google Wallet (HS256 transitObject JWT)
 * Simulation pass generator. These locally signed test passes are not
 * production issuer credentials or valid tickets.
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Contactless cEMV Transit Platform (1B transactions/day architecture).
 *
 * Engineering Discipline: Carmack + Torvalds + Sweeney
 *   - Pure ISO C11 (-std=c11 -Wall -Wextra -Werror -Wpedantic -Wvla)
 *   - ZERO hot-path malloc/free (allocates strictly from caller rail_arena_t)
 *   - ONLY file in the repository that includes <zlib.h> (confined strictly
 *     inside #ifdef RAIL_WALLET_IMPLEMENTATION for STORE ZIP CRC-32)
 *   - Emits RSPS3001 Aztec barcode payload, station GPS geofence (98 hubs,
 *     2,595 compiled GB stations or DfT NaPTAN CSV), live status and optional
 *     reserved Cycle Bay field
 *   - Passes contain no update credentials. Local HMAC scratch buffers are
 *     wiped with rail_secure_zero() before return.
 *
 * Acyclic DAG: public section includes ONLY "rail_core.h", "rail_uk_data.h",
 * "rail_storage_sqlite.h", and "rail_payments.h".
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_wallet.h"
 *   In EXACTLY ONE .c file:   #define RAIL_WALLET_IMPLEMENTATION
 *                             #include "rail_wallet.h"
 */

#ifndef RAIL_WALLET_H
#define RAIL_WALLET_H

#include "rail_core.h"
#include "rail_uk_data.h"
#include "rail_storage_sqlite.h"
#include "rail_payments.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. PUBLIC WALLET PASS GENERATION API (ZERO-MALLOC ARENA)                  */
/* ========================================================================= */

/**
 * rail_wallet_build_apple_pkpass - Build an Apple Wallet PassKit JSON bundle or binary .pkpass ZIP.
 *
 * Purpose/WHY: Generates a simulated PassKit boardingPass (pass.json with RSPS3001 Aztec barcode,
 *   origin station GPS geofence, seat label, optional cycle bay, and platform/delay snapshot),
 *   SHA-256 manifest.json, and HMAC-SHA256 detached signature, packed into either a STORE (method 0)
 *   .pkpass ZIP archive (@want_pkpass == true) or JSON metadata envelope (@want_pkpass == false).
 * Preconditions: @bk, @etk, @apple_wallet_key, @seat_label, @arena, @out_body non-NULL.
 *   @timing_or_null, @ext_stations_or_null and @out_content_disp may be NULL.
 *   @wallet_auth_token_or_null is retained for source compatibility and ignored.
 * Ownership: Uses strictly caller @arena for scratch and writes output into @out_body (zero malloc).
 * Security: Wipes signature material with rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, RAIL_ERR_OVERFLOW, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_wallet_build_apple_pkpass(
    const rail_store_booking_t *bk,
    const rail_eticket_t *etk,
    const rail_store_service_timing_t *timing_or_null,
    const rail_uk_ext_dir_t *ext_stations_or_null,
    const uint8_t apple_wallet_key[32],
    const uint8_t *wallet_auth_token_or_null,
    const char *seat_label,
    bool want_pkpass,
    rail_arena_t *arena,
    rail_buf_t *out_body,
    char out_content_disp[96]);

/**
 * rail_wallet_build_google_jwt - Build a locally signed test HS256 transitObject JWT.
 *
 * Purpose/WHY: Serializes transitClasses + transitObjects (origin/dest CRS & names, carriage,
 *   seat label, optional cycleBay, RSPS3001 Aztec barcode) into a base64url HS256 JWT signed
 *   with domain-separated @google_wallet_key. The save_url is a compatibility field only.
 * Preconditions: @bk, @etk, @google_wallet_key, @seat_label, @arena, @out_body non-NULL.
 * Ownership: Uses strictly caller @arena for scratch and writes JSON into @out_body (zero malloc).
 * Security: Wipes HMAC digest buffer via rail_secure_zero().
 * Returns: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_wallet_build_google_jwt(
    const rail_store_booking_t *bk,
    const rail_eticket_t *etk,
    const uint8_t google_wallet_key[32],
    const char *seat_label,
    char coach_letter,
    uint64_t now_utc_ms,
    rail_arena_t *arena,
    rail_buf_t *out_body);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_WALLET_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_WALLET_IMPLEMENTATION
#ifndef RAIL_WALLET_IMPL_DONE
#define RAIL_WALLET_IMPL_DONE

#include <zlib.h>

#define RAIL_WALLET__MAX_ZIP_ENTRIES 16u

typedef struct rail_wallet__zip_entry {
    const char    *name;
    const uint8_t *data;
    size_t         len;
} rail_wallet__zip_entry_t;

static inline void rail_wallet__put_le16(uint8_t dst[2], uint16_t v)
{
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static inline void rail_wallet__put_le32(uint8_t dst[4], uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static rail_err_t rail_wallet__put_json_str(rail_buf_t *b, const char *s)
{
    rail_err_t err = rail_buf_put_char(b, '"');
    if (err != RAIL_OK) return err;
    if (s) {
        err = rail_json_escape(b, s, strlen(s));
        if (err != RAIL_OK) return err;
    }
    return rail_buf_put_char(b, '"');
}

/* Pure-C11 zero-malloc STORE (method 0) ZIP archive builder using zlib crc32() for .pkpass */
static rail_err_t rail_wallet__zip_write_store(const rail_wallet__zip_entry_t *entries,
                                               size_t count,
                                               rail_buf_t *out)
{
    uint32_t offsets[RAIL_WALLET__MAX_ZIP_ENTRIES];
    uint32_t crcs[RAIL_WALLET__MAX_ZIP_ENTRIES];
    uint32_t cd_off, cd_sz;

    if (!entries || !out || count == 0u || count > RAIL_WALLET__MAX_ZIP_ENTRIES) {
        return RAIL_ERR_INVALID;
    }

    for (size_t i = 0u; i < count; ++i) {
        size_t   nlen;
        uint8_t  lh[30];
        uint32_t crc;
        if (!entries[i].name || (!entries[i].data && entries[i].len > 0u)) {
            return RAIL_ERR_INVALID;
        }
        nlen = strlen(entries[i].name);
        if (nlen == 0u || nlen > 255u || entries[i].len > (size_t)UINT32_MAX ||
            out->len > (size_t)UINT32_MAX) {
            return RAIL_ERR_OVERFLOW;
        }
        offsets[i] = (uint32_t)out->len;
        crc = (uint32_t)crc32(
            crc32(0UL, Z_NULL, 0u),
            (const Bytef *)(entries[i].len > 0u ? entries[i].data : (const uint8_t *)""),
            (uInt)entries[i].len);
        crcs[i] = crc;

        memset(lh, 0, sizeof(lh));
        rail_wallet__put_le32(lh + 0u,  0x04034B50u);
        rail_wallet__put_le16(lh + 4u,  20u);
        rail_wallet__put_le16(lh + 6u,  0u);
        rail_wallet__put_le16(lh + 8u,  0u);      /* Method 0: STORE */
        rail_wallet__put_le16(lh + 10u, 0u);
        rail_wallet__put_le16(lh + 12u, 0x5C81u); /* 2026-04-01 */
        rail_wallet__put_le32(lh + 14u, crc);
        rail_wallet__put_le32(lh + 18u, (uint32_t)entries[i].len);
        rail_wallet__put_le32(lh + 22u, (uint32_t)entries[i].len);
        rail_wallet__put_le16(lh + 26u, (uint16_t)nlen);
        rail_wallet__put_le16(lh + 28u, 0u);

        if (rail_buf_put_bytes(out, lh, sizeof(lh)) != RAIL_OK ||
            rail_buf_put_bytes(out, entries[i].name, nlen) != RAIL_OK ||
            (entries[i].len > 0u &&
             rail_buf_put_bytes(out, entries[i].data, entries[i].len) != RAIL_OK)) {
            return RAIL_ERR_NOMEM;
        }
    }

    if (out->len > (size_t)UINT32_MAX) return RAIL_ERR_OVERFLOW;
    cd_off = (uint32_t)out->len;

    for (size_t i = 0u; i < count; ++i) {
        size_t  nlen = strlen(entries[i].name);
        uint8_t cd[46];
        memset(cd, 0, sizeof(cd));
        rail_wallet__put_le32(cd + 0u,  0x02014B50u);
        rail_wallet__put_le16(cd + 4u,  20u);
        rail_wallet__put_le16(cd + 6u,  20u);
        rail_wallet__put_le16(cd + 8u,  0u);
        rail_wallet__put_le16(cd + 10u, 0u);
        rail_wallet__put_le16(cd + 12u, 0u);
        rail_wallet__put_le16(cd + 14u, 0x5C81u);
        rail_wallet__put_le32(cd + 16u, crcs[i]);
        rail_wallet__put_le32(cd + 20u, (uint32_t)entries[i].len);
        rail_wallet__put_le32(cd + 24u, (uint32_t)entries[i].len);
        rail_wallet__put_le16(cd + 28u, (uint16_t)nlen);
        rail_wallet__put_le32(cd + 42u, offsets[i]);

        if (rail_buf_put_bytes(out, cd, sizeof(cd)) != RAIL_OK ||
            rail_buf_put_bytes(out, entries[i].name, nlen) != RAIL_OK) {
            return RAIL_ERR_NOMEM;
        }
    }

    if (out->len > (size_t)UINT32_MAX) return RAIL_ERR_OVERFLOW;
    cd_sz = (uint32_t)out->len - cd_off;
    {
        uint8_t eocd[22];
        memset(eocd, 0, sizeof(eocd));
        rail_wallet__put_le32(eocd + 0u,  0x06054B50u);
        rail_wallet__put_le16(eocd + 8u,  (uint16_t)count);
        rail_wallet__put_le16(eocd + 10u, (uint16_t)count);
        rail_wallet__put_le32(eocd + 12u, cd_sz);
        rail_wallet__put_le32(eocd + 16u, cd_off);
        if (rail_buf_put_bytes(out, eocd, sizeof(eocd)) != RAIL_OK) {
            return RAIL_ERR_NOMEM;
        }
    }
    return out->truncated ? RAIL_ERR_NOMEM : RAIL_OK;
}

RAIL_DEF rail_err_t rail_wallet_build_apple_pkpass(
    const rail_store_booking_t *bk,
    const rail_eticket_t *etk,
    const rail_store_service_timing_t *timing_or_null,
    const rail_uk_ext_dir_t *ext_stations_or_null,
    const uint8_t apple_wallet_key[32],
    const uint8_t *wallet_auth_token_or_null,
    const char *seat_label,
    bool want_pkpass,
    rail_arena_t *arena,
    rail_buf_t *out_body,
    char out_content_disp[96])
{
    char                     pass_sha_hex[65], sig_hex[65];
    uint8_t                  pass_sha[32], sig_mac[32];
    char                    *pass_mem, *man_mem;
    rail_buf_t               pbuf, mbuf;
    const rail_uk_station_t    *st_o, *st_d;
    const rail_uk_gb_station_t *gb_o, *gb_d;
    const char                 *orig_nm, *dest_nm;
    bool                        has_tm = (timing_or_null != NULL);
    rail_err_t                  err = RAIL_OK;

    if (!bk || !etk || !apple_wallet_key || !seat_label || !arena || !out_body) {
        return RAIL_ERR_INVALID;
    }
    if (out_content_disp) out_content_disp[0] = '\0';

    /* A demo file has no pass-update service. Never copy account credentials into it. */
    (void)wallet_auth_token_or_null;

    st_o    = rail_uk_find_station_by_crs(bk->origin_crs);
    st_d    = rail_uk_find_station_by_crs(bk->dest_crs);
    gb_o    = st_o ? NULL : rail_uk_gb_station_find(bk->origin_crs);
    gb_d    = st_d ? NULL : rail_uk_gb_station_find(bk->dest_crs);
    orig_nm = st_o ? st_o->name : (gb_o ? rail_uk_gb_station_name(gb_o) : bk->origin_crs);
    dest_nm = st_d ? st_d->name : (gb_d ? rail_uk_gb_station_name(gb_d) : bk->dest_crs);

    pass_mem = (char *)rail_arena_alloc(arena, 8192u, 1u);
    man_mem  = (char *)rail_arena_alloc(arena, 512u, 1u);
    if (!pass_mem || !man_mem) return RAIL_ERR_NOMEM;

    rail_buf_init(&pbuf, pass_mem, 8192u);
    (void)rail_buf_put_cstr(
        &pbuf,
        "{\"formatVersion\":1,\"passTypeIdentifier\":\"pass.uk.rail.eticket\",\"serialNumber\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->utn);
    (void)rail_buf_put_cstr(
        &pbuf,
        ",\"teamIdentifier\":\"UKRAIL2026\",\"organizationName\":\"UK Rail simulation\","
        "\"description\":\"NOT VALID FOR TRAVEL - Test ticket ");
    (void)rail_json_escape(&pbuf, bk->origin_crs, strlen(bk->origin_crs));
    (void)rail_buf_put_char(&pbuf, '-');
    (void)rail_json_escape(&pbuf, bk->dest_crs, strlen(bk->dest_crs));
    (void)rail_buf_put_cstr(
        &pbuf,
        "\",\"backgroundColor\":\"rgb(255,255,255)\",\"foregroundColor\":\"rgb(11,12,12)\","
        "\"labelColor\":\"rgb(148,37,20)\","
        "\"barcodes\":[{\"format\":\"PKBarcodeFormatAztec\",\"message\":");
    (void)rail_wallet__put_json_str(&pbuf, etk->compact_aztec_payload);
    (void)rail_buf_put_cstr(&pbuf, ",\"messageEncoding\":\"iso-8859-1\",\"altText\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->utn);
    (void)rail_buf_put_cstr(
        &pbuf,
        "}],\"boardingPass\":{\"transitType\":\"PKTransitTypeTrain\","
        "\"headerFields\":[{\"key\":\"toc\",\"label\":\"OPERATOR\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->toc_primary);
    (void)rail_buf_put_cstr(&pbuf, "},{\"key\":\"platform\",\"label\":\"PLATFORM\",\"value\":");
    (void)rail_wallet__put_json_str(
        &pbuf, (has_tm && timing_or_null->platform[0]) ? timing_or_null->platform : "TBA");
    (void)rail_buf_put_cstr(&pbuf, "}],\"primaryFields\":[{\"key\":\"origin\",\"label\":");
    (void)rail_wallet__put_json_str(&pbuf, orig_nm);
    (void)rail_buf_put_cstr(&pbuf, ",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->origin_crs);
    (void)rail_buf_put_cstr(&pbuf, "},{\"key\":\"dest\",\"label\":");
    (void)rail_wallet__put_json_str(&pbuf, dest_nm);
    (void)rail_buf_put_cstr(&pbuf, ",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->dest_crs);
    (void)rail_buf_put_cstr(&pbuf, "}],\"secondaryFields\":[{\"key\":\"seat\",\"label\":\"SEAT\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, seat_label);
    (void)rail_buf_put_cstr(&pbuf, "},{\"key\":\"utn\",\"label\":\"UTN\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->utn);
    (void)rail_buf_put_cstr(&pbuf, "},{\"key\":\"service\",\"label\":\"SERVICE\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->route_train_date);
    if (bk->bike_slot_1based > 0u) {
        (void)rail_buf_printf(&pbuf, "},{\"key\":\"cycle\",\"label\":\"CYCLE BAY\",\"value\":\"Cycle Bay %u\"",
                              (unsigned)bk->bike_slot_1based);
    }
    (void)rail_buf_printf(
        &pbuf,
        "}],\"auxiliaryFields\":[{\"key\":\"delay\",\"label\":\"TEST STATUS\",\"value\":\"%s\"},"
        "{\"key\":\"notice\",\"label\":\"NOTICE\",\"value\":\"NOT VALID FOR TRAVEL - SIMULATION\"}]}",
        !has_tm ? "AWAITING UPDATE" : timing_or_null->cancelled ? "CANCELLED" :
            timing_or_null->delay_min > 0u ? "DELAYED" : "ON TIME");

    /* PassKit GPS geofence lock-screen trigger (98 hubs -> 2,595 compiled GB stations -> runtime CSV) */
    {
        bool    has_geo = false;
        int32_t lat_e5 = 0, lon_e5 = 0;
        if (st_o) {
            has_geo = true; lat_e5 = st_o->lat_e5; lon_e5 = st_o->lon_e5;
        } else if (gb_o) {
            has_geo = true; lat_e5 = gb_o->lat_e5; lon_e5 = gb_o->lon_e5;
        } else if (ext_stations_or_null) {
            const rail_uk_ext_station_t *ext = rail_uk_ext_station_find(ext_stations_or_null, bk->origin_crs);
            if (ext) { has_geo = true; lat_e5 = ext->lat_e5; lon_e5 = ext->lon_e5; }
        }
        if (has_geo) {
            int64_t la = (lat_e5 < 0) ? -(int64_t)lat_e5 : (int64_t)lat_e5;
            int64_t lo = (lon_e5 < 0) ? -(int64_t)lon_e5 : (int64_t)lon_e5;
            (void)rail_buf_printf(
                &pbuf,
                ",\"locations\":[{\"latitude\":%s%lld.%05lld,\"longitude\":%s%lld.%05lld,"
                "\"relevantText\":\"Test ticket - NOT VALID FOR TRAVEL - ",
                (lat_e5 < 0) ? "-" : "", (long long)(la / 100000), (long long)(la % 100000),
                (lon_e5 < 0) ? "-" : "", (long long)(lo / 100000), (long long)(lo % 100000));
            (void)rail_json_escape(&pbuf, bk->origin_crs, strlen(bk->origin_crs));
            (void)rail_buf_put_cstr(&pbuf, "\"}]");
        }
    }
    (void)rail_buf_put_char(&pbuf, '}');

    if (pbuf.truncated) return RAIL_ERR_NOMEM;
    if (rail_sha256(pbuf.data, pbuf.len, pass_sha) != RAIL_OK) {
        return RAIL_ERR_CRYPTO;
    }
    (void)rail_hex_encode(pass_sha, 32u, pass_sha_hex, sizeof(pass_sha_hex));

    rail_buf_init(&mbuf, man_mem, 512u);
    (void)rail_buf_printf(&mbuf, "{\"pass.json\":\"%s\"}", pass_sha_hex);
    if (mbuf.truncated) return RAIL_ERR_NOMEM;
    if (rail_hmac_sha256(apple_wallet_key, 32u, mbuf.data, mbuf.len, sig_mac) != RAIL_OK) {
        rail_secure_zero(sig_mac, sizeof(sig_mac));
        return RAIL_ERR_CRYPTO;
    }
    if (want_pkpass) {
        rail_wallet__zip_entry_t zents[3];
        zents[0].name = "pass.json";
        zents[0].data = (const uint8_t *)pbuf.data;
        zents[0].len  = pbuf.len;
        zents[1].name = "manifest.json";
        zents[1].data = (const uint8_t *)mbuf.data;
        zents[1].len  = mbuf.len;
        zents[2].name = "signature";
        zents[2].data = sig_mac;
        zents[2].len  = sizeof(sig_mac);
        err = rail_wallet__zip_write_store(zents, 3u, out_body);
        rail_secure_zero(sig_mac, sizeof(sig_mac));
        if (err != RAIL_OK) return err;
        if (out_content_disp) {
            (void)snprintf(out_content_disp, 96u, "attachment; filename=\"%s-NOT-VALID-FOR-TRAVEL.pkpass\"", bk->utn);
        }
        return RAIL_OK;
    }

    (void)rail_hex_encode(sig_mac, sizeof(sig_mac), sig_hex, sizeof(sig_hex));
    rail_secure_zero(sig_mac, sizeof(sig_mac));
    (void)rail_buf_printf(
        out_body,
        "{\"format\":\"apple-wallet-passkit\",\"simulation\":true,\"utn\":\"%s\","
        "\"pkpass_url\":\"/api/v1/mobile/tickets/apple-wallet?utn=%s&format=pkpass\","
        "\"signature_hmac_sha256\":\"%s\",\"manifest\":",
        bk->utn, bk->utn, sig_hex);
    rail_secure_zero(sig_hex, sizeof(sig_hex));
    (void)rail_buf_put_bytes(out_body, mbuf.data, mbuf.len);
    (void)rail_buf_put_cstr(out_body, ",\"pass\":");
    (void)rail_buf_put_bytes(out_body, pbuf.data, pbuf.len);
    (void)rail_buf_put_char(out_body, '}');
    return out_body->truncated ? RAIL_ERR_NOMEM : RAIL_OK;
}

RAIL_DEF rail_err_t rail_wallet_build_google_jwt(
    const rail_store_booking_t *bk,
    const rail_eticket_t *etk,
    const uint8_t google_wallet_key[32],
    const char *seat_label,
    char coach_letter,
    uint64_t now_utc_ms,
    rail_arena_t *arena,
    rail_buf_t *out_body)
{
    static const char           gw_hdr[] = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
    const rail_uk_station_t    *st_o, *st_d;
    const rail_uk_gb_station_t *gb_o, *gb_d;
    const char                 *orig_nm, *dest_nm;
    enum { JWT_CAP = 8400 }; /* Header, up to 8192 base64url claim chars, signature, separators and NUL. */
    char                       *pay_mem, *claims_mem, *jwt_out;
    rail_buf_t                  pbuf, cbuf;
    uint8_t                     mac[32];
    size_t                      pos = 0u, plen = 0u;
    uint64_t                    iat_sec = now_utc_ms / 1000u;

    if (!bk || !etk || !google_wallet_key || !seat_label || !arena || !out_body) {
        return RAIL_ERR_INVALID;
    }

    st_o    = rail_uk_find_station_by_crs(bk->origin_crs);
    st_d    = rail_uk_find_station_by_crs(bk->dest_crs);
    gb_o    = st_o ? NULL : rail_uk_gb_station_find(bk->origin_crs);
    gb_d    = st_d ? NULL : rail_uk_gb_station_find(bk->dest_crs);
    orig_nm = st_o ? st_o->name : (gb_o ? rail_uk_gb_station_name(gb_o) : bk->origin_crs);
    dest_nm = st_d ? st_d->name : (gb_d ? rail_uk_gb_station_name(gb_d) : bk->dest_crs);

    pay_mem    = (char *)rail_arena_alloc(arena, 4096u, 1u);
    claims_mem = (char *)rail_arena_alloc(arena, 6144u, 1u);
    jwt_out    = (char *)rail_arena_alloc(arena, JWT_CAP, 1u);
    if (!pay_mem || !claims_mem || !jwt_out) {
        return RAIL_ERR_NOMEM;
    }

    rail_buf_init(&pbuf, pay_mem, 4096u);
    (void)rail_buf_put_cstr(&pbuf, "{\"transitClasses\":[{\"id\":\"3388000000022222222.uk_rail_");
    (void)rail_json_escape(&pbuf, bk->toc_primary, strlen(bk->toc_primary));
    (void)rail_buf_put_cstr(&pbuf, "\",\"issuerName\":\"UK Rail simulation (");
    (void)rail_json_escape(&pbuf, bk->toc_primary, strlen(bk->toc_primary));
    (void)rail_buf_put_cstr(&pbuf, ")\",\"transitType\":\"RAIL\",\"reviewStatus\":\"UNDER_REVIEW\"}],"
                                   "\"transitObjects\":[{\"id\":\"3388000000022222222.");
    (void)rail_json_escape(&pbuf, bk->utn, strlen(bk->utn));
    (void)rail_buf_put_cstr(&pbuf, "\",\"classId\":\"3388000000022222222.uk_rail_");
    (void)rail_json_escape(&pbuf, bk->toc_primary, strlen(bk->toc_primary));
    (void)rail_buf_printf(&pbuf, "\",\"state\":\"ACTIVE\",\"tripType\":\"%s\",\"ticketNumber\":",
                          bk->is_return ? "ROUND_TRIP" : "ONE_WAY");
    (void)rail_wallet__put_json_str(&pbuf, bk->utn);
    (void)rail_buf_put_cstr(&pbuf, ",\"ticketLeg\":{\"originStationCode\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->origin_crs);
    (void)rail_buf_put_cstr(&pbuf, ",\"originName\":{\"defaultValue\":{\"language\":\"en-GB\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, orig_nm);
    (void)rail_buf_put_cstr(&pbuf, "}},\"destinationStationCode\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->dest_crs);
    (void)rail_buf_put_cstr(&pbuf, ",\"destinationName\":{\"defaultValue\":{\"language\":\"en-GB\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, dest_nm);
    (void)rail_buf_printf(&pbuf, "}},\"carriage\":\"%c\",\"seat\":",
                          coach_letter ? coach_letter : 'C');
    (void)rail_wallet__put_json_str(&pbuf, seat_label);
    if (bk->bike_slot_1based > 0u) {
        (void)rail_buf_printf(&pbuf, ",\"cycleBay\":\"Cycle Bay %u\"", (unsigned)bk->bike_slot_1based);
    }
    (void)rail_buf_put_cstr(&pbuf, "},\"ticketRestrictions\":{\"otherRestrictions\":{\"defaultValue\":{\"language\":\"en-GB\",\"value\":\"NOT VALID FOR TRAVEL - SIMULATION TEST TICKET\"}}},\"barcode\":{\"type\":\"AZTEC\",\"value\":");
    (void)rail_wallet__put_json_str(&pbuf, etk->compact_aztec_payload);
    (void)rail_buf_put_cstr(&pbuf, ",\"alternateText\":");
    (void)rail_wallet__put_json_str(&pbuf, bk->utn);
    (void)rail_buf_put_cstr(&pbuf, "}}]}");

    rail_buf_init(&cbuf, claims_mem, 6144u);
    (void)rail_buf_printf(
        &cbuf,
        "{\"iss\":\"rail-wallet@uk-rail.iam.gserviceaccount.com\","
        "\"aud\":\"google\",\"typ\":\"savetowallet\",\"iat\":%llu,"
        "\"origins\":[\"https://rail.uk\"],\"payload\":",
        (unsigned long long)iat_sec);
    (void)rail_buf_put_bytes(&cbuf, pbuf.data, pbuf.len);
    (void)rail_buf_put_char(&cbuf, '}');

    /* Reuse each encoder's trailing NUL for the separator. Sign exactly
     * header.payload before appending the final dot and signature. */
    if (pbuf.truncated || cbuf.truncated) return RAIL_ERR_NOMEM;
    if (rail_b64url_encode((const uint8_t *)gw_hdr, sizeof(gw_hdr) - 1u,
                           jwt_out, JWT_CAP, &pos) != RAIL_OK) return RAIL_ERR_NOMEM;
    jwt_out[pos++] = '.';
    if (rail_b64url_encode((const uint8_t *)cbuf.data, cbuf.len,
                           jwt_out + pos, JWT_CAP - pos, &plen) != RAIL_OK) return RAIL_ERR_NOMEM;
    pos += plen;
    if (rail_hmac_sha256(google_wallet_key, 32u, jwt_out, pos, mac) != RAIL_OK) {
        rail_secure_zero(mac, sizeof(mac));
        return RAIL_ERR_CRYPTO;
    }
    jwt_out[pos++] = '.';
    rail_err_t enc = rail_b64url_encode(mac, sizeof(mac), jwt_out + pos, JWT_CAP - pos, NULL);
    rail_secure_zero(mac, sizeof(mac));
    if (enc != RAIL_OK) return RAIL_ERR_NOMEM;

    (void)rail_buf_printf(
        out_body,
        "{\"format\":\"google-wallet-transit\",\"simulation\":true,\"utn\":\"%s\","
        "\"jwt\":\"%s\",\"save_url\":\"https://pay.google.com/gp/v/save/%s\",\"payload\":",
        bk->utn, jwt_out, jwt_out);
    (void)rail_buf_put_bytes(out_body, pbuf.data, pbuf.len);
    (void)rail_buf_put_char(out_body, '}');
    return out_body->truncated ? RAIL_ERR_NOMEM : RAIL_OK;
}

#undef RAIL_WALLET__MAX_ZIP_ENTRIES

#endif /* RAIL_WALLET_IMPL_DONE */
#endif /* RAIL_WALLET_IMPLEMENTATION */
