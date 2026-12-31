/*
 * rail_storage_pgwire.h - Level 3a Pure ISO C11 STB Single-Header PostgreSQL v3.0 Client
 *
 * Pure-C11 Zero-libpq PostgreSQL 17 v3.0 Wire-Protocol Client:
 *   - TCP + OpenSSL TLS 1.3 SSLRequest (fail-closed SSL_VERIFY_PEER + hostname/IP SAN)
 *   - StartupMessage + RFC 7677 SCRAM-SHA-256 (PBKDF2-HMAC-SHA256, min 4,096 iters)
 *   - Parameterized Extended Query (Parse/Bind/Describe/Execute/Sync) into rail_arena_t
 *   - Buffered 16 KiB read-ahead rx_buf with zero hot-path mallocs
 *
 * Acyclic DAG: includes ONLY "rail_core.h".
 * Zero <windows.h>, <winsock2.h>, <sqlite3.h>, or <openssl/ssl.h> in public decls.
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_storage_pgwire.h"
 *   In EXACTLY ONE .c file:   #define RAIL_STORAGE_PGWIRE_IMPLEMENTATION
 *                             #include "rail_storage_pgwire.h"
 */

#ifndef RAIL_STORAGE_PGWIRE_H
#define RAIL_STORAGE_PGWIRE_H

#include "rail_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, CAPACITY LIMITS & ENUMS                                     */
/* ========================================================================= */

#define RAIL_PG_PROTO_V3       0x00030000u
#define RAIL_PG_SSL_REQ_CODE    80877103u
#define RAIL_PG_RX_BUF_CAP         16384u
#define RAIL_PG_SCRAM_MIN_ITER      4096u

typedef enum rail_pg_param_type {
    RAIL_PG_PARAM_NULL = 0,
    RAIL_PG_PARAM_I64  = 1,
    RAIL_PG_PARAM_TEXT = 2,
    RAIL_PG_PARAM_BLOB = 3
} rail_pg_param_type_t;


/* ========================================================================= */
/* 2. PURE-C11 ZERO-LIBPQ POSTGRESQL v3.0 WIRE-PROTOCOL CLIENT TYPES         */
/* ========================================================================= */

typedef struct rail_pg_config {
    const char *host;
    uint16_t    port;
    const char *database;
    const char *user;
    const char *password;
    const char *app_name;
    bool        require_tls;
    uint32_t    timeout_ms;
    const char *ca_pem_path;             /* Optional CA bundle PEM; NULL -> system CA store */
    bool        allow_insecure_dev_cert; /* Default false -> fail-closed SSL_VERIFY_PEER + host */
} rail_pg_config_t;

typedef struct rail_pg_param {
    rail_pg_param_type_t type;
    int64_t              i64;
    const void          *ptr;
    size_t               len;
} rail_pg_param_t;

typedef struct rail_pg_scram_ctx {
    char    client_nonce[32];      /* Base64 of 18B CSPRNG nonce (24 chars + NUL) */
    char    client_first_bare[64]; /* "n=,r=<nonce>" */
    uint8_t expected_server_sig[32];
    bool    has_client_first;
    bool    has_server_sig;
} rail_pg_scram_ctx_t;

/* Opaque SSL_CTX and SSL pointers keep <openssl/ssl.h> out of public header */
typedef struct rail_pg_conn {
    intptr_t sock_fd;
    void    *ssl_ctx;
    void    *ssl;
    bool     use_tls;
    bool     connected;
    bool     wsa_acquired;
    char     tx_state;
    int32_t  backend_pid;
    int32_t  backend_secret;
    uint32_t timeout_ms;
    char     last_sqlstate[6];
    char     last_error[256];
    uint8_t  rx_buf[RAIL_PG_RX_BUF_CAP];
    size_t   rx_pos;
    size_t   rx_len;
} rail_pg_conn_t;

/* ========================================================================= */
/* 3. PUBLIC API: PURE-C11 ZERO-LIBPQ POSTGRESQL v3.0 WIRE CLIENT            */
/* ========================================================================= */


/**
 * rail_pg_encode_ssl_request / startup / parse / bind / describe_execute_sync /
 * simple_query / terminate - Pure-C11 PostgreSQL v3.0 big-endian wire encoders.
 *
 * Purpose/WHY: Strict-aliasing-safe, zero-malloc framing into caller buffers; cleanly
 *   unit-testable offline and used verbatim by live rail_pg_connect()/exec() sockets.
 */
RAIL_DEF void rail_pg_encode_ssl_request(uint8_t out[8]);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_encode_startup(
    const char *user,
    const char *database,
    const char *app_name,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_encode_parse(
    const char *stmt_name,
    const char *sql,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_encode_bind(
    const char *portal_name,
    const char *stmt_name,
    const rail_pg_param_t *params,
    size_t param_count,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_encode_describe_execute_sync(
    const char *portal_name,
    int32_t max_rows,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_encode_simple_query(
    const char *sql,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF void rail_pg_encode_terminate(uint8_t out[5]);

/**
 * rail_pg_scram_client_first / client_final / verify_server_final - RFC 7677 SCRAM-SHA-256.
 *
 * Purpose/WHY: Complete client-side SCRAM-SHA-256 authenticator backed by OpenSSL
 *   PBKDF2-HMAC-SHA256 & HMAC-SHA256; rejects weak iteration counts (<4096), nonce
 *   mismatches, and forged server signatures (constant-time rail_ct_equal()).
 * Preconditions: @nonce_b64_opt may be NULL (generates 18B CSPRNG nonce) or explicit
 *   test vector string for deterministic RFC 7677 unit verification.
 * Invariants: Unconditionally wipes SaltedPassword/ClientKey/ServerKey via rail_secure_zero().
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_scram_client_first(
    rail_pg_scram_ctx_t *ctx,
    const char *nonce_b64_opt,
    char *out_msg,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_scram_client_final(
    rail_pg_scram_ctx_t *ctx,
    const char *password,
    size_t pw_len,
    const char *server_first,
    size_t sf_len,
    char *out_msg,
    size_t out_cap,
    size_t *out_len);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_scram_verify_server_final(
    rail_pg_scram_ctx_t *ctx,
    const char *server_final,
    size_t sf_len);

/**
 * rail_pg_connect / exec_simple / exec_params / close - Live PostgreSQL 17 v3.0 client.
 *
 * Purpose/WHY: Connects over TCP + optional OpenSSL TLS 1.3 (SSLRequest), performs
 *   SCRAM-SHA-256 (cleartext password only over TLS or with a dev override), executes
 *   simple or parameterized
 *   Extended Query statements into caller @arena with zero hot-path mallocs.
 * exec_params counts rows even without out_cells and rewinds partial results on error.
 * On success, each non-NULL cell and its text live in the caller's arena until rewind.
 * Connect initializes the handle. Call close before reusing it for another connection.
 * Telemetry: Records RAIL_METRIC_PG_WIRE_QUERY.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_connect(
    rail_pg_conn_t *conn, const rail_pg_config_t *cfg);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_exec_simple(
    rail_pg_conn_t *conn, const char *sql);

RAIL_DEF RAIL_NODISCARD rail_err_t rail_pg_exec_params(
    rail_pg_conn_t *conn,
    const char *sql,
    const rail_pg_param_t *params,
    size_t param_count,
    rail_arena_t *arena,
    rail_str_t **out_cells,
    size_t *out_rows,
    size_t *out_cols);

RAIL_DEF void rail_pg_close(rail_pg_conn_t *conn);


#ifdef __cplusplus
}
#endif

#endif /* RAIL_STORAGE_PGWIRE_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_STORAGE_PGWIRE_IMPLEMENTATION
#ifndef RAIL_STORAGE_PGWIRE_IMPL_DONE
#define RAIL_STORAGE_PGWIRE_IMPL_DONE

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET rail_pg__sock_t;
  typedef int    rail_pg__socklen_t;
  #define RAIL_PG__INVALID_SOCK INVALID_SOCKET
  #define RAIL_PG__CLOSE_SOCK(s) closesocket((s))
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <errno.h>
  typedef int       rail_pg__sock_t;
  typedef socklen_t rail_pg__socklen_t;
  #define RAIL_PG__INVALID_SOCK (-1)
  #define RAIL_PG__CLOSE_SOCK(s) close((s))
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

/* ========================================================================= */
/* INTERNAL HELPERS: BOUNDED COPY & STANDARD BASE64 (RFC 4648)               */
/* ========================================================================= */

static void rail_pg__copy_str(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Standard Base64 (RFC 4648 with '+', '/', '=') required by PostgreSQL SCRAM-SHA-256 */
static rail_err_t rail_pg__b64_std_encode(
    const uint8_t *src, size_t src_len, char *dst, size_t dst_cap, size_t *out_len)
{
    static const char k_tbl[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0u, o = 0u, need;
    if (!dst || (src_len > 0u && !src)) return RAIL_ERR_INVALID;
    if (src_len > (SIZE_MAX - 2u) / 4u * 3u) return RAIL_ERR_OVERFLOW;
    need = ((src_len + 2u) / 3u) * 4u;
    if (need + 1u > dst_cap) return RAIL_ERR_NOMEM;
    while (i + 3u <= src_len) {
        uint32_t v = ((uint32_t)src[i] << 16u) | ((uint32_t)src[i + 1u] << 8u) | src[i + 2u];
        dst[o++] = k_tbl[(v >> 18u) & 63u];
        dst[o++] = k_tbl[(v >> 12u) & 63u];
        dst[o++] = k_tbl[(v >>  6u) & 63u];
        dst[o++] = k_tbl[ v         & 63u];
        i += 3u;
    }
    if (i < src_len) {
        uint32_t v = (uint32_t)src[i] << 16u;
        if (i + 1u < src_len) v |= (uint32_t)src[i + 1u] << 8u;
        dst[o++] = k_tbl[(v >> 18u) & 63u];
        dst[o++] = k_tbl[(v >> 12u) & 63u];
        dst[o++] = (i + 1u < src_len) ? k_tbl[(v >> 6u) & 63u] : '=';
        dst[o++] = '=';
    }
    dst[o] = '\0';
    if (out_len) *out_len = o;
    return RAIL_OK;
}

static int rail_pg__b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static rail_err_t rail_pg__b64_std_decode(
    const char *src, size_t src_len, uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    size_t i = 0u, o = 0u;
    if (!src || !dst || (src_len & 3u) != 0u) return RAIL_ERR_INVALID;
    while (i < src_len) {
        int a = rail_pg__b64_val((unsigned char)src[i]);
        int b = rail_pg__b64_val((unsigned char)src[i + 1u]);
        int c = (src[i + 2u] == '=') ? -2 : rail_pg__b64_val((unsigned char)src[i + 2u]);
        int d = (src[i + 3u] == '=') ? -2 : rail_pg__b64_val((unsigned char)src[i + 3u]);
        uint32_t v;
        if (a < 0 || b < 0 || c == -1 || d == -1) return RAIL_ERR_INVALID;
        if (c == -2 && d != -2) return RAIL_ERR_INVALID;
        if (o >= dst_cap) return RAIL_ERR_NOMEM;
        v = ((uint32_t)a << 18u) | ((uint32_t)b << 12u) |
            ((uint32_t)(c >= 0 ? c : 0) << 6u) | (uint32_t)(d >= 0 ? d : 0);
        dst[o++] = (uint8_t)((v >> 16u) & 0xFFu);
        if (c >= 0) {
            if (o >= dst_cap) return RAIL_ERR_NOMEM;
            dst[o++] = (uint8_t)((v >> 8u) & 0xFFu);
        }
        if (d >= 0) {
            if (o >= dst_cap) return RAIL_ERR_NOMEM;
            dst[o++] = (uint8_t)(v & 0xFFu);
        }
        i += 4u;
    }
    if (out_len) *out_len = o;
    return RAIL_OK;
}


/* ========================================================================= */
/* 7. PURE-C11 ZERO-LIBPQ POSTGRESQL v3.0 WIRE PROTOCOL & RFC 7677 SCRAM     */
/* ========================================================================= */

RAIL_DEF void rail_pg_encode_ssl_request(uint8_t out[8])
{
    RAIL_CHECK(out != NULL);
    rail_put_be32(out,      8u);
    rail_put_be32(out + 4u, RAIL_PG_SSL_REQ_CODE);
}

RAIL_DEF void rail_pg_encode_terminate(uint8_t out[5])
{
    RAIL_CHECK(out != NULL);
    out[0] = (uint8_t)'X';
    rail_put_be32(out + 1u, 4u);
}

static rail_err_t rail_pg__put_cstr(
    uint8_t *out, size_t cap, size_t *pos, const char *s)
{
    size_t len = strlen(s) + 1u;
    size_t end;
    if (!rail_add_size(*pos, len, &end) || end > cap) return RAIL_ERR_NOMEM;
    memcpy(out + *pos, s, len);
    *pos = end;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pg_encode_startup(
    const char *user,
    const char *database,
    const char *app_name,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    size_t     pos = 8u;
    rail_err_t err;

    if (!user || user[0] == '\0' || !out || !out_len || out_cap < 16u) return RAIL_ERR_INVALID;
    rail_put_be32(out + 4u, RAIL_PG_PROTO_V3);

    if ((err = rail_pg__put_cstr(out, out_cap, &pos, "user")) != RAIL_OK ||
        (err = rail_pg__put_cstr(out, out_cap, &pos, user)) != RAIL_OK) {
        return err;
    }
    if (database && database[0] != '\0') {
        if ((err = rail_pg__put_cstr(out, out_cap, &pos, "database")) != RAIL_OK ||
            (err = rail_pg__put_cstr(out, out_cap, &pos, database)) != RAIL_OK) {
            return err;
        }
    }
    if (app_name && app_name[0] != '\0') {
        if ((err = rail_pg__put_cstr(out, out_cap, &pos, "application_name")) != RAIL_OK ||
            (err = rail_pg__put_cstr(out, out_cap, &pos, app_name)) != RAIL_OK) {
            return err;
        }
    }
    if (pos == out_cap) return RAIL_ERR_NOMEM;
    out[pos++] = 0u; /* terminating extra NUL byte */
    if (pos > (size_t)UINT32_MAX) return RAIL_ERR_OVERFLOW;
    rail_put_be32(out, (uint32_t)pos);
    *out_len = pos;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pg_encode_simple_query(
    const char *sql, uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t slen, total;
    if (!sql || !out || !out_len) return RAIL_ERR_INVALID;
    slen = strlen(sql) + 1u;
    if (!rail_add_size(5u, slen, &total) || total > out_cap) return RAIL_ERR_NOMEM;
    if (slen + 4u > (size_t)UINT32_MAX) return RAIL_ERR_OVERFLOW;
    out[0] = (uint8_t)'Q';
    rail_put_be32(out + 1u, (uint32_t)(slen + 4u));
    memcpy(out + 5u, sql, slen);
    *out_len = total;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pg_encode_parse(
    const char *stmt_name, const char *sql, uint8_t *out, size_t out_cap, size_t *out_len)
{
    const char *sn  = stmt_name ? stmt_name : "";
    size_t      pos = 5u;
    rail_err_t  err;
    if (!sql || !out || !out_len || out_cap < 9u) return RAIL_ERR_INVALID;
    out[0] = (uint8_t)'P';
    if ((err = rail_pg__put_cstr(out, out_cap, &pos, sn)) != RAIL_OK ||
        (err = rail_pg__put_cstr(out, out_cap, &pos, sql)) != RAIL_OK) {
        return err;
    }
    if (out_cap - pos < 2u) return RAIL_ERR_NOMEM;
    if (pos > UINT32_MAX - 1u) return RAIL_ERR_OVERFLOW;
    rail_put_be16(out + pos, 0u); /* 0 explicit OIDs: PG17 infers types */
    pos += 2u;
    rail_put_be32(out + 1u, (uint32_t)(pos - 1u));
    *out_len = pos;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pg_encode_bind(
    const char *portal_name,
    const char *stmt_name,
    const rail_pg_param_t *params,
    size_t param_count,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    const char *pn  = portal_name ? portal_name : "";
    const char *sn  = stmt_name ? stmt_name : "";
    size_t      pos = 5u;
    rail_err_t  err;

    /* An unnamed portal and statement with no parameters take exactly 13 bytes. */
    if (!out || !out_len || out_cap < 13u || param_count > 1024u ||
        (param_count > 0u && !params)) {
        return RAIL_ERR_INVALID;
    }
    out[0] = (uint8_t)'B';
    if ((err = rail_pg__put_cstr(out, out_cap, &pos, pn)) != RAIL_OK ||
        (err = rail_pg__put_cstr(out, out_cap, &pos, sn)) != RAIL_OK) {
        return err;
    }

    /* Parameter format codes (1 per param: 0=text, 1=binary for BLOB) */
    if (out_cap - pos < 4u + param_count * 2u) return RAIL_ERR_NOMEM;
    rail_put_be16(out + pos, (uint16_t)param_count);
    pos += 2u;
    for (size_t i = 0u; i < param_count; ++i) {
        uint16_t fmt = (params[i].type == RAIL_PG_PARAM_BLOB) ? 1u : 0u;
        if ((unsigned)params[i].type > RAIL_PG_PARAM_BLOB) return RAIL_ERR_INVALID;
        rail_put_be16(out + pos, fmt);
        pos += 2u;
    }

    /* Parameter count & values */
    rail_put_be16(out + pos, (uint16_t)param_count);
    pos += 2u;
    for (size_t i = 0u; i < param_count; ++i) {
        if (params[i].type == RAIL_PG_PARAM_NULL) {
            if (out_cap - pos < 4u) return RAIL_ERR_NOMEM;
            rail_put_be32(out + pos, 0xFFFFFFFFu); /* -1 == SQL NULL */
            pos += 4u;
        } else if (params[i].type == RAIL_PG_PARAM_I64) {
            char num[32];
            int  n = snprintf(num, sizeof(num), "%lld", (long long)params[i].i64);
            if (n < 0 || (size_t)n >= sizeof(num)) return RAIL_ERR_OVERFLOW;
            if (out_cap - pos < 4u + (size_t)n) return RAIL_ERR_NOMEM;
            rail_put_be32(out + pos, (uint32_t)n);
            pos += 4u;
            memcpy(out + pos, num, (size_t)n);
            pos += (size_t)n;
        } else {
            size_t len = params[i].len;
            if (len > 0u && !params[i].ptr) return RAIL_ERR_INVALID;
            if (len > (size_t)INT32_MAX || out_cap - pos < 4u + len) return RAIL_ERR_NOMEM;
            rail_put_be32(out + pos, (uint32_t)len);
            pos += 4u;
            if (len > 0u) {
                memcpy(out + pos, params[i].ptr, len);
                pos += len;
            }
        }
    }

    /* Result format codes: 0 (all columns returned as text for portable parsing) */
    if (out_cap - pos < 2u) return RAIL_ERR_NOMEM;
    if (pos > UINT32_MAX - 1u) return RAIL_ERR_OVERFLOW;
    rail_put_be16(out + pos, 0u);
    pos += 2u;

    rail_put_be32(out + 1u, (uint32_t)(pos - 1u));
    *out_len = pos;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pg_encode_describe_execute_sync(
    const char *portal_name, int32_t max_rows, uint8_t *out, size_t out_cap, size_t *out_len)
{
    const char *pn   = portal_name ? portal_name : "";
    size_t      plen = strlen(pn) + 1u;
    size_t      need;
    size_t      pos  = 0u;

    if (!out || !out_len || max_rows < 0) return RAIL_ERR_INVALID;
    /* Describe, Execute and Sync have 20 fixed bytes and two copies of pn. */
    if (plen > UINT32_MAX - 8u || !rail_mul_size(plen, 2u, &need) ||
        !rail_add_size(need, 20u, &need)) return RAIL_ERR_OVERFLOW;
    if (need > out_cap) return RAIL_ERR_NOMEM;

    /* 'D' Describe Portal */
    out[pos++] = (uint8_t)'D';
    rail_put_be32(out + pos, (uint32_t)(5u + plen)); pos += 4u;
    out[pos++] = (uint8_t)'P';
    memcpy(out + pos, pn, plen); pos += plen;

    /* 'E' Execute Portal */
    out[pos++] = (uint8_t)'E';
    rail_put_be32(out + pos, (uint32_t)(4u + plen + 4u)); pos += 4u;
    memcpy(out + pos, pn, plen); pos += plen;
    rail_put_be32(out + pos, (uint32_t)max_rows); pos += 4u;

    /* 'S' Sync */
    out[pos++] = (uint8_t)'S';
    rail_put_be32(out + pos, 4u); pos += 4u;

    *out_len = pos;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_pg_scram_client_first(
    rail_pg_scram_ctx_t *ctx,
    const char *nonce_b64_opt,
    char *out_msg,
    size_t out_cap,
    size_t *out_len)
{
    rail_err_t err;
    size_t     nlen = 0u, mlen;

    if (!ctx || !out_msg || !out_len) return RAIL_ERR_INVALID;
    memset(ctx, 0, sizeof(*ctx));

    if (nonce_b64_opt && nonce_b64_opt[0] != '\0') {
        nlen = strlen(nonce_b64_opt);
        if (nlen >= sizeof(ctx->client_nonce)) return RAIL_ERR_INVALID;
        memcpy(ctx->client_nonce, nonce_b64_opt, nlen + 1u);
    } else {
        uint8_t raw_nonce[18];
        err = rail_csprng(raw_nonce, sizeof(raw_nonce));
        if (err != RAIL_OK) return err;
        err = rail_pg__b64_std_encode(raw_nonce, sizeof(raw_nonce),
                                         ctx->client_nonce, sizeof(ctx->client_nonce), &nlen);
        rail_secure_zero(raw_nonce, sizeof(raw_nonce));
        if (err != RAIL_OK) return err;
    }

    {
        int n1 = snprintf(ctx->client_first_bare, sizeof(ctx->client_first_bare),
                          "n=,r=%s", ctx->client_nonce);
        int n2 = snprintf(out_msg, out_cap, "n,,%s", ctx->client_first_bare);
        if (n1 < 0 || (size_t)n1 >= sizeof(ctx->client_first_bare) ||
            n2 < 0 || (size_t)n2 >= out_cap) {
            return RAIL_ERR_NOMEM;
        }
        mlen = (size_t)n2;
    }
    ctx->has_client_first = true;
    *out_len = mlen;
    return RAIL_OK;
}

static bool rail_pg__scram_find_attr(
    const char *msg, size_t msg_len, char key, const char **out_val, size_t *out_len)
{
    size_t i = 0u;
    while (i + 2u <= msg_len) {
        size_t start = i;
        while (i < msg_len && msg[i] != ',') i++;
        if (i - start >= 2u && msg[start] == key && msg[start + 1u] == '=') {
            *out_val = msg + start + 2u;
            *out_len = (i - start) - 2u;
            return true;
        }
        if (i < msg_len && msg[i] == ',') i++;
    }
    return false;
}

RAIL_DEF rail_err_t rail_pg_scram_client_final(
    rail_pg_scram_ctx_t *ctx,
    const char *password,
    size_t pw_len,
    const char *server_first,
    size_t sf_len,
    char *out_msg,
    size_t out_cap,
    size_t *out_len)
{
    const char *r_val = NULL, *s_val = NULL, *i_val = NULL;
    size_t      r_len = 0u, s_len = 0u, i_len = 0u, salt_len = 0u, proof_b64_len = 0u;
    size_t      cn_len, auth_len;
    uint32_t    iters = 0u;
    uint8_t     salt[64];
    uint8_t     salted_pw[32], client_key[32], stored_key[32], client_sig[32];
    uint8_t     client_proof[32], server_key[32];
    char        final_wo_proof[192], auth_msg[512], proof_b64[64];
    rail_err_t  err = RAIL_OK;

    if (!ctx || !ctx->has_client_first || !password || !server_first || !out_msg || !out_len) {
        return RAIL_ERR_INVALID;
    }

    if (!rail_pg__scram_find_attr(server_first, sf_len, 'r', &r_val, &r_len) ||
        !rail_pg__scram_find_attr(server_first, sf_len, 's', &s_val, &s_len) ||
        !rail_pg__scram_find_attr(server_first, sf_len, 'i', &i_val, &i_len)) {
        return RAIL_ERR_AUTH;
    }

    /* Validate server combined nonce starts with client nonce */
    cn_len = strlen(ctx->client_nonce);
    if (r_len <= cn_len || r_len > 128u || memcmp(r_val, ctx->client_nonce, cn_len) != 0) {
        return RAIL_ERR_AUTH;
    }

    /* Parse iteration count safely (RFC 7677 / PG minimum >= 4096) */
    if (i_len == 0u || i_len > 9u) return RAIL_ERR_AUTH;
    for (size_t k = 0u; k < i_len; ++k) {
        if (i_val[k] < '0' || i_val[k] > '9') return RAIL_ERR_AUTH;
        iters = iters * 10u + (uint32_t)(i_val[k] - '0');
    }
    if (iters < RAIL_PG_SCRAM_MIN_ITER) return RAIL_ERR_AUTH;

    err = rail_pg__b64_std_decode(s_val, s_len, salt, sizeof(salt), &salt_len);
    if (err != RAIL_OK || salt_len == 0u) return RAIL_ERR_AUTH;

    /* c=biws is standard Base64("n,,") */
    {
        int n1 = snprintf(final_wo_proof, sizeof(final_wo_proof), "c=biws,r=%.*s",
                          (int)r_len, r_val);
        int n2 = snprintf(auth_msg, sizeof(auth_msg), "%s,%.*s,%s",
                          ctx->client_first_bare, (int)sf_len, server_first, final_wo_proof);
        if (n1 < 0 || (size_t)n1 >= sizeof(final_wo_proof) ||
            n2 < 0 || (size_t)n2 >= sizeof(auth_msg)) {
            err = RAIL_ERR_NOMEM;
            goto wipe;
        }
        auth_len = (size_t)n2;
    }

    err = rail_pbkdf2_hmac_sha256(password, pw_len, salt, salt_len, iters,
                                  salted_pw, sizeof(salted_pw));
    if (err != RAIL_OK) goto wipe;

    err = rail_hmac_sha256(salted_pw, 32u, "Client Key", 10u, client_key);
    if (err != RAIL_OK) goto wipe;
    err = rail_sha256(client_key, 32u, stored_key);
    if (err != RAIL_OK) goto wipe;
    err = rail_hmac_sha256(stored_key, 32u, auth_msg, auth_len, client_sig);
    if (err != RAIL_OK) goto wipe;

    for (size_t k = 0u; k < 32u; ++k) {
        client_proof[k] = (uint8_t)(client_key[k] ^ client_sig[k]);
    }

    err = rail_hmac_sha256(salted_pw, 32u, "Server Key", 10u, server_key);
    if (err != RAIL_OK) goto wipe;
    err = rail_hmac_sha256(server_key, 32u, auth_msg, auth_len, ctx->expected_server_sig);
    if (err != RAIL_OK) goto wipe;
    ctx->has_server_sig = true;

    err = rail_pg__b64_std_encode(client_proof, 32u, proof_b64, sizeof(proof_b64), &proof_b64_len);
    if (err != RAIL_OK) goto wipe;

    {
        int n3 = snprintf(out_msg, out_cap, "%s,p=%s", final_wo_proof, proof_b64);
        if (n3 < 0 || (size_t)n3 >= out_cap) { err = RAIL_ERR_NOMEM; goto wipe; }
        *out_len = (size_t)n3;
    }

wipe:
    rail_secure_zero(salt, sizeof(salt));
    rail_secure_zero(salted_pw, sizeof(salted_pw));
    rail_secure_zero(client_key, sizeof(client_key));
    rail_secure_zero(stored_key, sizeof(stored_key));
    rail_secure_zero(client_sig, sizeof(client_sig));
    rail_secure_zero(client_proof, sizeof(client_proof));
    rail_secure_zero(server_key, sizeof(server_key));
    rail_secure_zero(auth_msg, sizeof(auth_msg));
    return err;
}

RAIL_DEF rail_err_t rail_pg_scram_verify_server_final(
    rail_pg_scram_ctx_t *ctx, const char *server_final, size_t sf_len)
{
    const char *v_val = NULL;
    size_t      v_len = 0u, sig_len = 0u;
    uint8_t     got_sig[48];
    rail_err_t  err;

    if (!ctx || !ctx->has_server_sig || !server_final) return RAIL_ERR_INVALID;
    if (!rail_pg__scram_find_attr(server_final, sf_len, 'v', &v_val, &v_len)) {
        rail_secure_zero(ctx, sizeof(*ctx));
        return RAIL_ERR_AUTH;
    }
    err = rail_pg__b64_std_decode(v_val, v_len, got_sig, sizeof(got_sig), &sig_len);
    if (err != RAIL_OK || sig_len != 32u ||
        !rail_ct_equal(got_sig, ctx->expected_server_sig, 32u)) {
        rail_secure_zero(got_sig, sizeof(got_sig));
        rail_secure_zero(ctx, sizeof(*ctx));
        return RAIL_ERR_AUTH;
    }
    rail_secure_zero(got_sig, sizeof(got_sig));
    rail_secure_zero(ctx, sizeof(*ctx));
    return RAIL_OK;
}

/* --- Low-Level Cross-Platform Socket / OpenSSL TLS 1.3 Transport for PG v3 --- */

#if defined(_WIN32)
static rail_err_t rail_pg__net_acquire(rail_pg_conn_t *conn)
{
    WSADATA wsa;
    if (conn->wsa_acquired) return RAIL_OK;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return RAIL_ERR_IO;
    conn->wsa_acquired = true;
    return RAIL_OK;
}

static void rail_pg__net_release(rail_pg_conn_t *conn)
{
    if (!conn || !conn->wsa_acquired) return;
    conn->wsa_acquired = false;
    (void)WSACleanup();
}
#else
static rail_err_t rail_pg__net_acquire(rail_pg_conn_t *conn)
{
    (void)conn;
    return RAIL_OK;
}

static void rail_pg__net_release(rail_pg_conn_t *conn)
{
    (void)conn;
}
#endif

static bool rail_pg__is_ip_literal(const char *host)
{
    struct in_addr  v4;
    struct in6_addr v6;
    if (!host || host[0] == '\0') return false;
    if (inet_pton(AF_INET, host, &v4) == 1) return true;
    if (inet_pton(AF_INET6, host, &v6) == 1) return true;
    return false;
}

static void rail_pg__mark_broken(rail_pg_conn_t *conn)
{
    if (!conn) return;
    conn->connected = false;
    conn->rx_pos    = 0u;
    conn->rx_len    = 0u;
}

static rail_err_t rail_pg__send_all(rail_pg_conn_t *conn, const uint8_t *buf, size_t len)
{
    size_t   sent = 0u;
    uint32_t want_retries = 0u;
    while (sent < len) {
        int chunk = (len - sent > (size_t)INT_MAX) ? INT_MAX : (int)(len - sent);
        int n;
        if (conn->use_tls && conn->ssl) {
            n = SSL_write((SSL *)conn->ssl, buf + sent, chunk);
            if (n <= 0) {
                int serr = SSL_get_error((SSL *)conn->ssl, n);
                if ((serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) &&
                    want_retries++ < 64u) {
                    RAIL_CPU_RELAX();
                    continue;
                }
#if !defined(_WIN32)
                if (serr == SSL_ERROR_SYSCALL && errno == EINTR) continue;
#endif
                rail_pg__mark_broken(conn);
                return RAIL_ERR_IO;
            }
            want_retries = 0u;
        } else {
#if defined(_WIN32)
            n = send((SOCKET)conn->sock_fd, (const char *)(buf + sent), chunk, 0);
            if (n == SOCKET_ERROR && WSAGetLastError() == WSAEINTR) continue;
#else
            int     flags = 0;
#ifdef MSG_NOSIGNAL
            flags = MSG_NOSIGNAL;
#endif
            ssize_t r = send((int)conn->sock_fd, buf + sent, (size_t)chunk, flags);
            if (r < 0 && errno == EINTR) continue;
            n = (r < 0) ? -1 : (int)r;
#endif
            if (n <= 0) {
                rail_pg__mark_broken(conn);
                return RAIL_ERR_IO;
            }
        }
        sent += (size_t)n;
    }
    return RAIL_OK;
}

static int rail_pg__recv_once(rail_pg_conn_t *conn, uint8_t *dst, size_t cap)
{
    int      chunk = (cap > (size_t)INT_MAX) ? INT_MAX : (int)cap;
    uint32_t want_retries = 0u;
    for (;;) {
        if (conn->use_tls && conn->ssl) {
            int n = SSL_read((SSL *)conn->ssl, dst, chunk);
            if (n > 0) return n;
            {
                int serr = SSL_get_error((SSL *)conn->ssl, n);
                if ((serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) &&
                    want_retries++ < 64u) {
                    RAIL_CPU_RELAX();
                    continue;
                }
#if !defined(_WIN32)
                if (serr == SSL_ERROR_SYSCALL && errno == EINTR) continue;
#endif
            }
            return -1;
        }
#if defined(_WIN32)
        {
            int n = recv((SOCKET)conn->sock_fd, (char *)dst, chunk, 0);
            if (n == SOCKET_ERROR && WSAGetLastError() == WSAEINTR) continue;
            return n;
        }
#else
        {
            ssize_t r = recv((int)conn->sock_fd, dst, (size_t)chunk, 0);
            if (r < 0 && errno == EINTR) continue;
            return (r < 0) ? -1 : (int)r;
        }
#endif
    }
}

/* Unbuffered raw read used exclusively for the 1-byte SSLRequest 'S'/'N' reply pre-TLS */
static rail_err_t rail_pg__recv_raw(rail_pg_conn_t *conn, uint8_t *dst, size_t len)
{
    size_t got = 0u;
    while (got < len) {
        int n = rail_pg__recv_once(conn, dst + got, len - got);
        if (n <= 0) {
            rail_pg__mark_broken(conn);
            return RAIL_ERR_IO;
        }
        got += (size_t)n;
    }
    return RAIL_OK;
}

/* Buffered read-ahead using conn->rx_buf[16384] (collapses N rows into 1 syscall) */
static rail_err_t rail_pg__recv_exact(rail_pg_conn_t *conn, uint8_t *dst, size_t len)
{
    size_t got = 0u;
    while (got < len) {
        size_t need = len - got;
        if (conn->rx_pos < conn->rx_len) {
            size_t avail = conn->rx_len - conn->rx_pos;
            size_t take  = (need < avail) ? need : avail;
            memcpy(dst + got, conn->rx_buf + conn->rx_pos, take);
            conn->rx_pos += take;
            got += take;
            continue;
        }
        conn->rx_pos = 0u;
        conn->rx_len = 0u;
        if (need >= sizeof(conn->rx_buf)) {
            int n = rail_pg__recv_once(conn, dst + got, need);
            if (n <= 0) {
                rail_pg__mark_broken(conn);
                return RAIL_ERR_IO;
            }
            got += (size_t)n;
        } else {
            int n = rail_pg__recv_once(conn, conn->rx_buf, sizeof(conn->rx_buf));
            if (n <= 0) {
                rail_pg__mark_broken(conn);
                return RAIL_ERR_IO;
            }
            conn->rx_len = (size_t)n;
        }
    }
    return RAIL_OK;
}

static rail_err_t rail_pg__read_msg(
    rail_pg_conn_t *conn, uint8_t *out_type, uint8_t *payload, size_t cap, size_t *out_len)
{
    uint8_t    hdr[5];
    uint32_t   mlen;
    size_t     plen;
    rail_err_t err;

    err = rail_pg__recv_exact(conn, hdr, 5u);
    if (err != RAIL_OK) return err;
    *out_type = hdr[0];
    mlen      = rail_get_be32(hdr + 1u);
    if (mlen < 4u) {
        rail_pg__mark_broken(conn);
        return RAIL_ERR_IO;
    }
    plen = (size_t)(mlen - 4u);
    if (plen > cap) {
        /* Unread payload bytes remain on the wire -> mark stream broken to prevent desync */
        rail_pg__mark_broken(conn);
        return RAIL_ERR_NOMEM;
    }
    if (plen > 0u) {
        err = rail_pg__recv_exact(conn, payload, plen);
        if (err != RAIL_OK) return err;
    }
    *out_len = plen;
    return RAIL_OK;
}

static void rail_pg__copy_bounded(char *dst, size_t dst_cap, const char *src, size_t src_len)
{
    size_t n;
    if (!dst || dst_cap == 0u) return;
    if (!src || src_len == 0u) { dst[0] = '\0'; return; }
    n = (src_len >= dst_cap) ? (dst_cap - 1u) : src_len;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void rail_pg__parse_error(rail_pg_conn_t *conn, const uint8_t *p, size_t len)
{
    size_t i = 0u;
    conn->last_sqlstate[0] = '\0';
    conn->last_error[0]    = '\0';
    while (i < len && p[i] != 0u) {
        uint8_t     ft = p[i++];
        const char *val = (const char *)(p + i);
        size_t      vlen = 0u;
        while (i + vlen < len && p[i + vlen] != 0u) vlen++;
        if (ft == (uint8_t)'C') {
            rail_pg__copy_bounded(conn->last_sqlstate, sizeof(conn->last_sqlstate), val, vlen);
        } else if (ft == (uint8_t)'M') {
            rail_pg__copy_bounded(conn->last_error, sizeof(conn->last_error), val, vlen);
        }
        i += vlen + (i + vlen < len ? 1u : 0u);
    }
}

static bool rail_pg__sasl_has_scram(const uint8_t *p, size_t len)
{
    size_t i = 0u;
    while (i < len && p[i] != 0u) {
        size_t start = i;
        while (i < len && p[i] != 0u) i++;
        if ((i - start) == 13u && memcmp(p + start, "SCRAM-SHA-256", 13u) == 0) return true;
        if (i < len) i++;
    }
    return false;
}

static rail_err_t rail_pg__send_sasl_initial(
    rail_pg_conn_t *conn, const char *mech, const char *data, size_t data_len)
{
    uint8_t    frame[512];
    size_t     mlen = strlen(mech) + 1u;
    size_t     pos  = 5u;
    rail_err_t err;
    if (5u + mlen + 4u + data_len > sizeof(frame)) return RAIL_ERR_NOMEM;
    frame[0] = (uint8_t)'p';
    memcpy(frame + pos, mech, mlen); pos += mlen;
    rail_put_be32(frame + pos, (uint32_t)data_len); pos += 4u;
    memcpy(frame + pos, data, data_len); pos += data_len;
    rail_put_be32(frame + 1u, (uint32_t)(pos - 1u));
    err = rail_pg__send_all(conn, frame, pos);
    rail_secure_zero(frame, sizeof(frame));
    return err;
}

static rail_err_t rail_pg__send_pw_frame(
    rail_pg_conn_t *conn, const void *data, size_t data_len)
{
    uint8_t    frame[512];
    rail_err_t err;
    if (5u + data_len > sizeof(frame)) return RAIL_ERR_NOMEM;
    frame[0] = (uint8_t)'p';
    rail_put_be32(frame + 1u, (uint32_t)(4u + data_len));
    memcpy(frame + 5u, data, data_len);
    err = rail_pg__send_all(conn, frame, 5u + data_len);
    rail_secure_zero(frame, sizeof(frame));
    return err;
}

RAIL_DEF rail_err_t rail_pg_connect(rail_pg_conn_t *conn, const rail_pg_config_t *cfg)
{
    struct addrinfo      hints, *res = NULL, *it = NULL;
    char                 port_str[16];
    rail_pg__sock_t      sock = RAIL_PG__INVALID_SOCK;
    uint8_t              buf[4096];
    size_t               buflen = 0u;
    rail_pg_scram_ctx_t  scram;
    rail_err_t           err = RAIL_OK;

    if (!conn) return RAIL_ERR_INVALID;
    /* The caller can close after any failure. Zero is a valid POSIX descriptor. */
    memset(conn, 0, sizeof(*conn));
    conn->sock_fd    = (intptr_t)RAIL_PG__INVALID_SOCK;
    if (!cfg || !cfg->host || !cfg->host[0] || !cfg->user || !cfg->user[0] ||
        cfg->port == 0u) return RAIL_ERR_INVALID;
    memset(&scram, 0, sizeof(scram));
    conn->timeout_ms = (cfg->timeout_ms > 0u) ? cfg->timeout_ms : 5000u;

    err = rail_pg__net_acquire(conn);
    if (err != RAIL_OK) return err;

    snprintf(port_str, sizeof(port_str), "%u", (unsigned)cfg->port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(cfg->host, port_str, &hints, &res) != 0 || !res) {
        err = RAIL_ERR_IO;
        goto err_close;
    }

    for (it = res; it != NULL; it = it->ai_next) {
        sock = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (sock == RAIL_PG__INVALID_SOCK) continue;
        {
            int nodelay = 1;
            (void)setsockopt(sock, IPPROTO_TCP, TCP_NODELAY,
                             (const char *)&nodelay, (rail_pg__socklen_t)sizeof(nodelay));
#if defined(_WIN32)
            {
                DWORD tv = (DWORD)conn->timeout_ms;
                (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, (int)sizeof(tv));
                (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, (int)sizeof(tv));
            }
#else
            {
                struct timeval tv;
                tv.tv_sec  = (time_t)(conn->timeout_ms / 1000u);
                tv.tv_usec = (suseconds_t)((conn->timeout_ms % 1000u) * 1000u);
                (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
                (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
            }
#endif
        }
        if (connect(sock, it->ai_addr, (rail_pg__socklen_t)it->ai_addrlen) == 0) break;
        RAIL_PG__CLOSE_SOCK(sock);
        sock = RAIL_PG__INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (sock == RAIL_PG__INVALID_SOCK) {
        err = RAIL_ERR_IO;
        goto err_close;
    }
    conn->sock_fd = (intptr_t)sock;

    /* 1. Optional SSLRequest + Fail-Closed OpenSSL TLS 1.3 Upgrade (Cert + Host/IP Verify) */
    if (cfg->require_tls) {
        uint8_t  ssl_req[8], reply = 0u;
        SSL_CTX *ctx = NULL;
        SSL     *ssl = NULL;
        BIO     *bio = NULL;
        rail_pg_encode_ssl_request(ssl_req);
        err = rail_pg__send_all(conn, ssl_req, 8u);
        if (err != RAIL_OK) goto err_close;
        /* Read raw 1-byte reply before TLS so rx_buf stays empty for OpenSSL BIO */
        err = rail_pg__recv_raw(conn, &reply, 1u);
        if (err != RAIL_OK || reply != (uint8_t)'S') { err = RAIL_ERR_CRYPTO; goto err_close; }

        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx ||
            SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
            SSL_CTX_set_max_early_data(ctx, 0u) != 1) {
            if (ctx) SSL_CTX_free(ctx);
            err = RAIL_ERR_CRYPTO;
            goto err_close;
        }

        if (!cfg->allow_insecure_dev_cert) {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
            if (cfg->ca_pem_path && cfg->ca_pem_path[0] != '\0') {
                if (SSL_CTX_load_verify_locations(ctx, cfg->ca_pem_path, NULL) != 1) {
                    SSL_CTX_free(ctx);
                    err = RAIL_ERR_CRYPTO;
                    goto err_close;
                }
            } else {
                if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
                    SSL_CTX_free(ctx);
                    err = RAIL_ERR_CRYPTO;
                    goto err_close;
                }
            }
        } else {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
        }

        ssl = SSL_new(ctx);
#if defined(_WIN32)
        if (!ssl || (uintptr_t)sock > (uintptr_t)INT_MAX) {
#else
        if (!ssl) {
#endif
            if (ssl) SSL_free(ssl);
            SSL_CTX_free(ctx);
            err = RAIL_ERR_CRYPTO;
            goto err_close;
        }

        /* Enforce strict IP-SAN or DNS-SAN + SNI matching (fail-closed unless dev override) */
        if (!rail_pg__is_ip_literal(cfg->host)) {
            char sni_host[256];
            rail_pg__copy_str(sni_host, sizeof(sni_host), cfg->host);
            (void)SSL_set_tlsext_host_name(ssl, sni_host);
        }
        if (!cfg->allow_insecure_dev_cert) {
            X509_VERIFY_PARAM *vparam = SSL_get0_param(ssl);
            if (!vparam) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                err = RAIL_ERR_CRYPTO;
                goto err_close;
            }
            if (rail_pg__is_ip_literal(cfg->host)) {
                if (X509_VERIFY_PARAM_set1_ip_asc(vparam, cfg->host) != 1) {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    err = RAIL_ERR_CRYPTO;
                    goto err_close;
                }
            } else {
                X509_VERIFY_PARAM_set_hostflags(vparam, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
                if (X509_VERIFY_PARAM_set1_host(vparam, cfg->host, 0u) != 1) {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    err = RAIL_ERR_CRYPTO;
                    goto err_close;
                }
            }
        }

        bio = BIO_new_socket((int)sock, BIO_NOCLOSE);
        if (!bio) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            err = RAIL_ERR_CRYPTO;
            goto err_close;
        }
        SSL_set_bio(ssl, bio, bio);
        if (SSL_connect(ssl) != 1) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            err = RAIL_ERR_CRYPTO;
            goto err_close;
        }

        if (!cfg->allow_insecure_dev_cert) {
            X509 *peer_cert = SSL_get1_peer_certificate(ssl);
            long  vres      = SSL_get_verify_result(ssl);
            if (!peer_cert || vres != X509_V_OK) {
                if (peer_cert) X509_free(peer_cert);
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                err = RAIL_ERR_CRYPTO;
                goto err_close;
            }
            X509_free(peer_cert);
        }

        conn->ssl_ctx = ctx;
        conn->ssl     = ssl;
        conn->use_tls = true;
    }

    /* 2. StartupMessage (v3.0 = 0x00030000) */
    err = rail_pg_encode_startup(cfg->user, cfg->database,
                                 cfg->app_name ? cfg->app_name : "rail_c11",
                                 buf, sizeof(buf), &buflen);
    if (err != RAIL_OK) goto err_close;
    err = rail_pg__send_all(conn, buf, buflen);
    if (err != RAIL_OK) goto err_close;

    /* 3. Strict Mutual-Auth Startup Handshake State Machine until 'Z' (ReadyForQuery) */
    {
        bool has_password     = (cfg->password != NULL && cfg->password[0] != '\0');
        bool sasl_started     = false;
        bool sasl_continue_ok = false;
        bool sasl_final_ok    = false;
        bool cleartext_sent   = false;
        bool auth_ok_seen     = false;

        for (;;) {
            uint8_t mtype = 0u;
            size_t  mlen  = 0u;
            err = rail_pg__read_msg(conn, &mtype, buf, sizeof(buf), &mlen);
            if (err != RAIL_OK) goto err_close;

            if (mtype == (uint8_t)'R') {
                uint32_t auth_type;
                if (mlen < 4u) { err = RAIL_ERR_AUTH; goto err_close; }
                auth_type = rail_get_be32(buf);
                if (auth_type == 0u) {
                    /* AuthenticationOk: enforce RFC 7677 mutual auth & anti-downgrade */
                    if (sasl_started && !sasl_final_ok) {
                        err = RAIL_ERR_AUTH;
                        goto err_close;
                    }
                    if (has_password && !sasl_final_ok &&
                        !(cleartext_sent && (conn->use_tls || cfg->allow_insecure_dev_cert))) {
                        err = RAIL_ERR_AUTH;
                        goto err_close;
                    }
                    auth_ok_seen = true;
                } else if (auth_type == 3u) {
                    /* AuthenticationCleartextPassword: forbid without TLS unless explicit dev override */
                    const char *pw = cfg->password ? cfg->password : "";
                    if (sasl_started || auth_ok_seen ||
                        (!conn->use_tls && !cfg->allow_insecure_dev_cert)) {
                        err = RAIL_ERR_AUTH;
                        goto err_close;
                    }
                    err = rail_pg__send_pw_frame(conn, pw, strlen(pw) + 1u);
                    if (err != RAIL_OK) goto err_close;
                    cleartext_sent = true;
                } else if (auth_type == 10u) {
                    /* AuthenticationSASL -> verify server offers SCRAM-SHA-256 */
                    char   cfirst[128];
                    size_t cfirst_len = 0u;
                    if (sasl_started || cleartext_sent || auth_ok_seen ||
                        !rail_pg__sasl_has_scram(buf + 4u, mlen - 4u)) {
                        err = RAIL_ERR_AUTH;
                        goto err_close;
                    }
                    err = rail_pg_scram_client_first(&scram, NULL, cfirst, sizeof(cfirst), &cfirst_len);
                    if (err != RAIL_OK) goto err_close;
                    err = rail_pg__send_sasl_initial(conn, "SCRAM-SHA-256", cfirst, cfirst_len);
                    rail_secure_zero(cfirst, sizeof(cfirst));
                    if (err != RAIL_OK) goto err_close;
                    sasl_started = true;
                } else if (auth_type == 11u) {
                    /* AuthenticationSASLContinue */
                    const char *pw = cfg->password ? cfg->password : "";
                    char        cfinal[256];
                    size_t      cfinal_len = 0u;
                    if (!sasl_started || sasl_continue_ok || sasl_final_ok) {
                        err = RAIL_ERR_AUTH;
                        goto err_close;
                    }
                    err = rail_pg_scram_client_final(&scram, pw, strlen(pw),
                                                     (const char *)(buf + 4u), mlen - 4u,
                                                     cfinal, sizeof(cfinal), &cfinal_len);
                    if (err != RAIL_OK) goto err_close;
                    err = rail_pg__send_pw_frame(conn, cfinal, cfinal_len);
                    rail_secure_zero(cfinal, sizeof(cfinal));
                    if (err != RAIL_OK) goto err_close;
                    sasl_continue_ok = true;
                } else if (auth_type == 12u) {
                    /* AuthenticationSASLFinal -> cryptographically authenticates the server! */
                    if (!sasl_started || !sasl_continue_ok || sasl_final_ok) {
                        err = RAIL_ERR_AUTH;
                        goto err_close;
                    }
                    err = rail_pg_scram_verify_server_final(&scram, (const char *)(buf + 4u), mlen - 4u);
                    if (err != RAIL_OK) goto err_close;
                    sasl_final_ok = true;
                } else {
                    err = RAIL_ERR_AUTH;
                    goto err_close;
                }
            } else if (mtype == (uint8_t)'K' && mlen >= 8u) {
                conn->backend_pid    = (int32_t)rail_get_be32(buf);
                conn->backend_secret = (int32_t)rail_get_be32(buf + 4u);
            } else if (mtype == (uint8_t)'Z' && mlen >= 1u) {
                if (!auth_ok_seen || (sasl_started && !sasl_final_ok) ||
                    (has_password && !sasl_final_ok &&
                     !(cleartext_sent && (conn->use_tls || cfg->allow_insecure_dev_cert)))) {
                    err = RAIL_ERR_AUTH;
                    goto err_close;
                }
                conn->tx_state  = (char)buf[0];
                conn->connected = true;
                break;
            } else if (mtype == (uint8_t)'E') {
                rail_pg__parse_error(conn, buf, mlen);
                err = RAIL_ERR_AUTH;
                goto err_close;
            }
        }
    }
    return RAIL_OK;

err_close:
    rail_secure_zero(&scram, sizeof(scram));
    rail_pg_close(conn);
    return err;
}

RAIL_DEF rail_err_t rail_pg_exec_simple(rail_pg_conn_t *conn, const char *sql)
{
    uint64_t   t0;
    uint8_t    frame[4096];
    uint8_t    msg_buf[RAIL_PG_RX_BUF_CAP];
    size_t     flen = 0u;
    rail_err_t err, qerr = RAIL_OK;

    if (!conn || !conn->connected || !sql) return RAIL_ERR_INVALID;
    t0  = rail_cycles_start();
    err = rail_pg_encode_simple_query(sql, frame, sizeof(frame), &flen);
    if (err != RAIL_OK) return err;
    err = rail_pg__send_all(conn, frame, flen);
    if (err != RAIL_OK) return err;

    for (;;) {
        uint8_t mtype = 0u;
        size_t  mlen  = 0u;
        err = rail_pg__read_msg(conn, &mtype, msg_buf, sizeof(msg_buf), &mlen);
        if (err != RAIL_OK) { rail_metric_record(RAIL_METRIC_PG_WIRE_QUERY, t0); return err; }
        if (mtype == (uint8_t)'E') {
            rail_pg__parse_error(conn, msg_buf, mlen);
            qerr = RAIL_ERR_DB;
        } else if (mtype == (uint8_t)'Z' && mlen >= 1u) {
            conn->tx_state = (char)msg_buf[0];
            break;
        }
    }
    rail_metric_record(RAIL_METRIC_PG_WIRE_QUERY, t0);
    return qerr;
}

RAIL_DEF rail_err_t rail_pg_exec_params(
    rail_pg_conn_t *conn,
    const char *sql,
    const rail_pg_param_t *params,
    size_t param_count,
    rail_arena_t *arena,
    rail_str_t **out_cells,
    size_t *out_rows,
    size_t *out_cols)
{
    uint64_t   t0;
    uint8_t    tx[8192];
    uint8_t    msg_buf[RAIL_PG_RX_BUF_CAP];
    size_t     l1 = 0u, l2 = 0u, l3 = 0u;
    size_t     cols = 0u, rows = 0u, cap_cells = 0u, used_cells = 0u;
    bool       described = false;
    rail_str_t *cells = NULL;
    rail_arena_mark_t mark;
    rail_err_t err, qerr = RAIL_OK;

    if (!conn || !conn->connected || !sql || !arena) return RAIL_ERR_INVALID;
    if (out_cells) *out_cells = NULL;
    if (out_rows)  *out_rows  = 0u;
    if (out_cols)  *out_cols  = 0u;
    mark = rail_arena_mark(arena);

    t0 = rail_cycles_start();
    err = rail_pg_encode_parse("", sql, tx, sizeof(tx), &l1);
    if (err != RAIL_OK) return err;
    err = rail_pg_encode_bind("", "", params, param_count, tx + l1, sizeof(tx) - l1, &l2);
    if (err != RAIL_OK) return err;
    err = rail_pg_encode_describe_execute_sync("", 0, tx + l1 + l2, sizeof(tx) - l1 - l2, &l3);
    if (err != RAIL_OK) return err;

    err = rail_pg__send_all(conn, tx, l1 + l2 + l3);
    if (err != RAIL_OK) return err;

    for (;;) {
        uint8_t mtype = 0u;
        size_t  mlen  = 0u;
        err = rail_pg__read_msg(conn, &mtype, msg_buf, sizeof(msg_buf), &mlen);
        if (err != RAIL_OK) { qerr = err; break; }

        /* An extended query describes a single portal. Drain to ReadyForQuery
         * after a local error, without allocating or exposing partial results. */
        if (mtype == (uint8_t)'T' && qerr == RAIL_OK) {
            if (described || mlen < 2u) { qerr = RAIL_ERR_IO; continue; }
            described = true;
            cols = rail_get_be16(msg_buf);
        } else if (mtype == (uint8_t)'D' && qerr == RAIL_OK) {
            size_t rcols;
            size_t off        = 2u;
            size_t need_cells = 0u;
            if (!described || mlen < 2u) { qerr = RAIL_ERR_IO; continue; }
            rcols = rail_get_be16(msg_buf);
            if (rcols != cols) { qerr = RAIL_ERR_IO; continue; }
            if (rows == SIZE_MAX || !rail_add_size(used_cells, rcols, &need_cells)) {
                qerr = RAIL_ERR_OVERFLOW;
                continue;
            }
            if (out_cells && need_cells > cap_cells) {
                /* Delay the first allocation until a row actually arrives. */
                size_t      new_cap;
                rail_str_t *nc;
                if (!rail_mul_size(cap_cells ? cap_cells : cols, cap_cells ? 2u : 64u, &new_cap)) {
                    qerr = RAIL_ERR_OVERFLOW;
                    continue;
                }
                nc = RAIL_ARENA_PUSH_ARRAY(arena, rail_str_t, new_cap);
                if (!nc) { qerr = RAIL_ERR_NOMEM; continue; }
                if (used_cells > 0u) memcpy(nc, cells, used_cells * sizeof(rail_str_t));
                cells     = nc;
                cap_cells = new_cap;
            }
            for (size_t c = 0u; c < rcols; ++c) {
                size_t  next_off = 0u;
                int32_t clen;
                if (!rail_add_size(off, 4u, &next_off) || next_off > mlen) {
                    qerr = RAIL_ERR_IO;
                    break;
                }
                clen = (int32_t)rail_get_be32(msg_buf + off);
                off  = next_off;
                if (clen == -1) {
                    if (out_cells) cells[used_cells++] = (rail_str_t){ NULL, 0u };
                } else if (clen < -1) {
                    qerr = RAIL_ERR_IO;
                    break;
                } else {
                    size_t ulen    = (size_t)clen;
                    size_t end_off = 0u;
                    char  *dup;
                    if (!rail_add_size(off, ulen, &end_off) || end_off > mlen) {
                        qerr = RAIL_ERR_IO;
                        break;
                    }
                    if (out_cells) {
                        dup = rail_arena_strdup(arena, (const char *)(msg_buf + off), ulen);
                        if (!dup) { qerr = RAIL_ERR_NOMEM; break; }
                        cells[used_cells++] = (rail_str_t){ dup, ulen };
                    }
                    off = end_off;
                }
            }
            if (qerr == RAIL_OK && off != mlen) qerr = RAIL_ERR_IO;
            if (qerr == RAIL_OK) rows++;
        } else if (mtype == (uint8_t)'E') {
            rail_pg__parse_error(conn, msg_buf, mlen);
            qerr = RAIL_ERR_DB;
        } else if (mtype == (uint8_t)'Z' && mlen >= 1u) {
            conn->tx_state = (char)msg_buf[0];
            break;
        }
    }

    if (qerr == RAIL_ERR_IO) rail_pg__mark_broken(conn);
    rail_metric_record(RAIL_METRIC_PG_WIRE_QUERY, t0);
    if (qerr != RAIL_OK) {
        rail_arena_rewind(arena, mark);
        return qerr;
    }
    if (out_cells) *out_cells = cells;
    if (out_rows)  *out_rows  = rows;
    if (out_cols)  *out_cols  = cols;
    return RAIL_OK;
}

RAIL_DEF void rail_pg_close(rail_pg_conn_t *conn)
{
    if (!conn) return;
    if (conn->connected) {
        uint8_t term[5];
        rail_pg_encode_terminate(term);
        (void)rail_pg__send_all(conn, term, 5u);
    }
    if (conn->ssl) {
        SSL_set_quiet_shutdown((SSL *)conn->ssl, 1);
        (void)SSL_shutdown((SSL *)conn->ssl);
        SSL_free((SSL *)conn->ssl);
        conn->ssl = NULL;
    }
    if (conn->ssl_ctx) {
        SSL_CTX_free((SSL_CTX *)conn->ssl_ctx);
        conn->ssl_ctx = NULL;
    }
    if (conn->sock_fd != (intptr_t)RAIL_PG__INVALID_SOCK) {
        RAIL_PG__CLOSE_SOCK((rail_pg__sock_t)conn->sock_fd);
        conn->sock_fd = (intptr_t)RAIL_PG__INVALID_SOCK;
    }
    rail_pg__net_release(conn);
    rail_secure_zero(&conn->backend_secret, sizeof(conn->backend_secret));
    rail_secure_zero(conn->rx_buf, sizeof(conn->rx_buf));
    conn->rx_pos    = 0u;
    conn->rx_len    = 0u;
    conn->connected = false;
    conn->use_tls   = false;
}

#undef RAIL_PG__INVALID_SOCK
#undef RAIL_PG__CLOSE_SOCK

#endif /* RAIL_STORAGE_PGWIRE_IMPL_DONE */
#endif /* RAIL_STORAGE_PGWIRE_IMPLEMENTATION */
