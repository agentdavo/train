/*
 * rail_http.h - Level 5a Pure ISO C11 STB Single-Header RFC 9112 HTTP/1.1
 * Security Core, Anti-Smuggling FSM Parser, Lock-Free Rate Limiter,
 * Centralized Nonce-CSP Response Framer & Cross-Platform Socket PAL.
 *
 * UK/European Train Ticket Booking, Multi-TOC Financial Settlement &
 * Contactless cEMV Transit Platform (1B transactions/day architecture).
 *
 * Engineering Discipline: Carmack + Torvalds + Sweeney
 *   - Pure ISO C11 (-std=c11 -Wall -Wextra -Werror -Wpedantic -Wvla)
 *   - ZERO hot-path malloc/free (allocates strictly from caller rail_arena_t)
 *   - Strict RFC 9112 anti-smuggling parser (rejects CL.CL, CL.TE, TE.CL,
 *     obs-fold, bare CR/LF, NUL, whitespace before ':', path traversal)
 *   - 64-byte cache-line-padded lock-free CAS token-bucket rate limiter
 *   - Mandatory centralized security headers (per-request 128-bit CSPRNG
 *     nonce CSP, HSTS, X-Frame-Options: DENY, COOP/CORP, nosniff)
 *   - Anti-timing-oracle compliant: NEVER echoes raw rdtscp cycles in headers
 *   - Cross-platform non-blocking sockets: Linux epoll/SO_REUSEPORT + POSIX
 *     poll + Windows Winsock2 SO_EXCLUSIVEADDRUSE/WSAPoll/Event wake
 *
 * Acyclic DAG: public section includes ONLY "rail_core.h".
 * Zero Windows/POSIX socket, epoll, OpenSSL, SQLite, or zlib includes in public
 * declarations (OS socket headers confined strictly inside #ifdef RAIL_HTTP_IMPLEMENTATION).
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_http.h"
 *   In EXACTLY ONE .c file:   #define RAIL_HTTP_IMPLEMENTATION
 *                             #include "rail_http.h"
 */

#ifndef RAIL_HTTP_H
#define RAIL_HTTP_H

#include "rail_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. HTTP PROTOCOL CONSTANTS, CAPACITY LIMITS & ENUMERATIONS                */
/* ========================================================================= */

#define RAIL_WEB_MAX_URI               2048u
#define RAIL_WEB_MAX_HEADERS           48u
#define RAIL_WEB_MAX_HEADER_BYTES      8192u
#define RAIL_WEB_MAX_BODY_DEFAULT      65536u               /* 64 KiB API cap */
#define RAIL_WEB_MAX_BODY_BATCH        (2u * 1024u * 1024u) /* 2 MiB batch cap */
#define RAIL_WEB_MAX_WORKERS           64u
#define RAIL_WEB_DEFAULT_WORKERS       4u
#define RAIL_WEB_DEFAULT_ARENA_BYTES   (512u * 1024u)       /* 512 KiB/worker slab */
#define RAIL_WEB_MIN_TX_BYTES          (256u * 1024u)       /* 256 KiB min TX */
#define RAIL_WEB_DEFAULT_READ_CAP      (128u * 1024u)       /* 128 KiB RX default */
#define RAIL_WEB_DEFAULT_TIMEOUT_MS    5000u                /* Slowloris / idle */
#define RAIL_WEB_MAX_INFLIGHT_DEFAULT  4096u                /* Server-wide request cap */
#define RAIL_WEB_RL_SLOTS              16384u               /* Power of 2 (1 MiB, 4-way probed) */
#define RAIL_WEB_RL_MASK               (RAIL_WEB_RL_SLOTS - 1u)
#define RAIL_WEB_INV_STRIPES           64u                  /* 64 cache-line-aligned train mutexes */
#define RAIL_WEB_INV_WAYS_DEFAULT      8u                   /* 512 concurrent morning departures */
#define RAIL_WEB_INV_WAYS_MAX          32u                  /* Up to 2,048 active departures */
#define RAIL_WEB_INV_SLOTS             (RAIL_WEB_INV_STRIPES * RAIL_WEB_INV_WAYS_DEFAULT)
#define RAIL_WEB_NONCE_LEN             22u                  /* 128-bit b64url */

RAIL_STATIC_ASSERT((RAIL_WEB_RL_SLOTS & (RAIL_WEB_RL_SLOTS - 1u)) == 0u,
                   "RAIL_WEB_RL_SLOTS must be power of two");

typedef enum rail_http_method {
    RAIL_HTTP_METHOD_UNKNOWN = 0,
    RAIL_HTTP_GET            = 1,
    RAIL_HTTP_POST           = 2,
    RAIL_HTTP_PUT            = 3,
    RAIL_HTTP_DELETE         = 4,
    RAIL_HTTP_HEAD           = 5,
    RAIL_HTTP_OPTIONS        = 6,
    RAIL_HTTP_PATCH          = 7
} rail_http_method_t;

typedef enum rail_web_prio {
    RAIL_WEB_PRIO_P0_GATE   = 0, /* Contactless / Gateline: NEVER soft-shed */
    RAIL_WEB_PRIO_P1_BOOK   = 1, /* Bookings, Payments, GDPR, Operator auth */
    RAIL_WEB_PRIO_P2_SEARCH = 2, /* Journey search, SSR UI, Static tables */
    RAIL_WEB_PRIO_P3_TELEM  = 3  /* Telemetry, Cluster status, Metrics */
} rail_web_prio_t;

typedef enum rail_web_auth_kind {
    RAIL_AUTH_PUBLIC    = 0,
    RAIL_AUTH_GATE_HMAC = 1,
    RAIL_AUTH_OP_COOKIE = 2,
    RAIL_AUTH_OP_CSRF   = 3,
    RAIL_AUTH_MOBILE    = 4,
    RAIL_AUTH_DEV_ONLY  = 5,
    RAIL_AUTH_GOV_3FA   = 6
} rail_web_auth_kind_t;

typedef rail_web_auth_kind_t rail_web_auth_t;

/* ========================================================================= */
/* 2. HTTP REQUEST / RESPONSE VIEWS & LOCK-FREE RATE LIMITER                 */
/* ========================================================================= */

typedef struct rail_http_hdr {
    rail_str_t name;
    rail_str_t value;
} rail_http_hdr_t;

/* Zero-copy parsed RFC 9112 HTTP/1.1 request (slices reference RX buffer / arena) */
typedef struct rail_http_req {
    rail_http_method_t method;
    uint8_t            http_major;
    uint8_t            http_minor;
    bool               keep_alive;
    bool               is_chunked;
    uint16_t           err_status;      /* 400, 405, 413, 414, 431, 501, 505 */
    rail_str_t         raw_target;
    rail_str_t         path;            /* Normalized, traversal-free in arena */
    rail_str_t         query;           /* Raw query slice after '?' */
    rail_http_hdr_t    headers[RAIL_WEB_MAX_HEADERS];
    uint16_t           header_count;
    size_t             header_bytes;
    size_t             total_consumed;  /* Exact raw bytes consumed for framing */
    const uint8_t     *body;
    size_t             body_len;

    /* Fast-indexed security & routing header views */
    rail_str_t         hdr_host;
    rail_str_t         hdr_cookie;
    rail_str_t         hdr_csrf;
    rail_str_t         hdr_content_type;
    rail_str_t         hdr_idempotency_key;
    rail_str_t         hdr_origin;
    rail_str_t         hdr_sec_fetch_site;
    rail_str_t         hdr_gate_sig;
    rail_str_t         hdr_auth;
    rail_str_t         hdr_x_forwarded_proto;
    rail_str_t         hdr_retailer_id;
} rail_http_req_t;

typedef struct rail_http_resp_opt {
    uint16_t    status;
    const char *content_type;
    const char *csp_nonce;          /* Non-NULL for HTML pages */
    const char *set_cookie;         /* Optional Set-Cookie header value */
    const char *location;           /* Optional redirect Location */
    const char *cache_control;      /* Optional Cache-Control (NULL -> no-store, max-age=0) */
    const char *extra_hdr_name;     /* Optional e.g. X-Manifest-SHA256 or X-Rail-Mesh-Peer */
    const char *extra_hdr_val;
    const char *extra_hdr2_name;    /* Optional 2nd header e.g. X-Rail-Mesh-DC */
    const char *extra_hdr2_val;
    const char *content_disp;       /* Optional Content-Disposition */
    bool        is_html;
    bool        is_tls;
    bool        keep_alive;
    bool        head_only;
    bool        allow_geolocation;   /* Only the passenger page offers GPS check-in. */
} rail_http_resp_opt_t;

typedef rail_http_resp_opt_t rail_web_resp_opts_t;

/* 64-byte cache-line-padded lock-free CAS token-bucket rate limiter slot */
typedef struct rail_web_rl_slot {
    _Atomic(uint64_t) key_tag; /* non-zero hashed (policy | client_ip), UINT64_MAX = busy */
    _Atomic(uint64_t) state;   /* [63:24] last_ms (40b) | [23:0] tokens_q8 (24b) */
    uint64_t          pad_[6];
} rail_web_rl_slot_t;

RAIL_STATIC_ASSERT(sizeof(rail_web_rl_slot_t) == 64u,
                   "rail_web_rl_slot_t must be 64 bytes to prevent cross-IP false sharing");

typedef struct rail_web_rl_table {
    uint64_t           seed;
    rail_web_rl_slot_t slots[RAIL_WEB_RL_SLOTS];
} rail_web_rl_table_t;

typedef rail_web_rl_table_t rail_rate_limiter_t;

/* ========================================================================= */
/* 3. PUBLIC API DECLARATIONS (WITH KERNEL-DOC CONTRACTS)                    */
/* ========================================================================= */

/**
 * rail_web_rl_allow - Lock-free CAS token-bucket rate limiter check.
 *
 * Purpose: Enforce per-key burst and refill limits with bounded CAS retries.
 * Preconditions: @rl non-NULL; @rate_per_sec and @burst > 0.
 * Returns: true if request permitted, false if rate limit exceeded (caller returns 429).
 */
RAIL_DEF bool rail_web_rl_allow(rail_web_rl_table_t *rl,
                                uint64_t key_hash,
                                uint64_t now_ms,
                                uint32_t rate_per_sec,
                                uint32_t burst);

/**
 * rail_http_normalize_path - Strictly decode & normalize an HTTP request-target path.
 *
 * Decode the path exactly once, rejecting dot segments, NUL, backslashes and
 * control characters. Route the returned bytes directly without decoding again.
 * Preconditions: @arena, @out_path, @out_query non-NULL; @raw_target bounded <= 2048B.
 * Ownership: Normalized @out_path allocates strictly from @arena (zero malloc).
 * Returns: RAIL_OK, RAIL_ERR_INVALID (400), RAIL_ERR_OVERFLOW (414), or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_http_normalize_path(rail_arena_t *arena,
                                                            rail_str_t raw_target,
                                                            rail_str_t *out_path,
                                                            rail_str_t *out_query);

/**
 * rail_http_parse - Strict RFC 9112 anti-smuggling HTTP/1.1 finite-state parser.
 *
 * Purpose/WHY: Eliminates CL.CL, CL.TE, TE.CL, obs-fold, bare LF/CR, NUL, and whitespace-
 *   before-colon smuggling classes with portable branchless byte validation.
 * Preconditions: @raw (when @raw_len > 0), @arena, @out_req non-NULL.
 * Invariants: Sets out_req->err_status (400/405/413/414/431/501/505) on rejection;
 *   returns RAIL_ERR_TIMEOUT (need more bytes) if incomplete; records RAIL_METRIC_HTTP_PARSE.
 * Returns: RAIL_OK (complete request), RAIL_ERR_TIMEOUT (incomplete), or error code.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_http_parse(const uint8_t *raw,
                                                   size_t raw_len,
                                                   rail_arena_t *arena,
                                                   rail_http_req_t *out_req);

/**
 * rail_http_format_response - Centralized HTTP/1.1 response framer with mandatory security headers.
 *
 * Purpose/WHY: Enforces strict nonce CSP, HSTS, X-Frame-Options: DENY, COOP/CORP, nosniff,
 *   and CRLF-injection defense across every HTML/JSON/binary response; never echoes rdtscp cycles.
 * Preconditions: @opt, @out, @out_len non-NULL. Only HEAD may omit a nonempty body.
 * Returns: RAIL_OK, RAIL_ERR_INVALID (header control-char reject), or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_http_format_response(const rail_http_resp_opt_t *opt,
                                                             const uint8_t *body,
                                                             size_t body_len,
                                                             uint8_t *out,
                                                             size_t out_cap,
                                                             size_t *out_len);

/**
 * rail_http_gen_nonce - Generate a 128-bit CSPRNG base64url CSP nonce (22 chars + NUL).
 *
 * Preconditions: @out_nonce points to at least RAIL_WEB_NONCE_LEN + 1 bytes.
 * Returns: RAIL_OK or RAIL_ERR_CRYPTO (fail-closed; wipes temp entropy via rail_secure_zero).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_http_gen_nonce(char out_nonce[RAIL_WEB_NONCE_LEN + 1u]);

/**
 * rail_http_str_ieq - ASCII case-insensitive equality between bounded slice @s and C literal @lit.
 */
RAIL_DEF bool rail_http_str_ieq(rail_str_t s, const char *lit);

/**
 * rail_http_parse_u64_strict - Parse strict unsigned base-10 integer (no sign/spaces/overflow).
 */
RAIL_DEF bool rail_http_parse_u64_strict(rail_str_t s, uint64_t *out);

/**
 * rail_http_parse_u64_hex_or_dec - Parse strict 0x-prefixed hex or base-10 uint64_t.
 */
RAIL_DEF bool rail_http_parse_u64_hex_or_dec(const char *s, uint64_t *out);

/**
 * rail_http_query_has_key - Check whether URL query/form slice @query contains @key.
 */
RAIL_DEF bool rail_http_query_has_key(rail_str_t query, const char *key);

/**
 * rail_http_query_get - Extract & strictly percent-decode @key from @query into @out.
 *
 * Security: Rejects malformed/truncated % escapes, control/NUL chars, and silent truncation.
 */
RAIL_DEF bool rail_http_query_get(rail_str_t query,
                                  const char *key,
                                  char *out,
                                  size_t out_cap);

/**
 * rail_http_cookie_get - Extract named cookie value from bounded Cookie header slice.
 */
RAIL_DEF bool rail_http_cookie_get(rail_str_t cookie_hdr,
                                   const char *name,
                                   char *out,
                                   size_t out_cap);

/**
 * rail_http_cookie_has_nonempty - Check if Cookie header carries a non-empty cookie @name.
 */
RAIL_DEF bool rail_http_cookie_has_nonempty(rail_str_t cookie_hdr, const char *name);

/**
 * rail_http_origin_matches_host - Enforce strict Origin + Sec-Fetch-Site same-origin validation.
 */
RAIL_DEF bool rail_http_origin_matches_host(const rail_http_req_t *req);

/**
 * rail_http_json_str - Append a JSON-escaped quoted string to @b.
 */
RAIL_DEF rail_err_t rail_http_json_str(rail_buf_t *b, const char *s);

/**
 * rail_http_json_error - Append canonical {"error":{"code":...,"message":...}} JSON to @b.
 */
RAIL_DEF rail_err_t rail_http_json_error(rail_buf_t *b, const char *code, const char *msg);

/**
 * rail_http_format_money - Format integer minor-unit money (GBP/EUR) with zero floats.
 */
RAIL_DEF rail_err_t rail_http_format_money(rail_buf_t *b, rail_money_t minor, rail_currency_t ccy);

/**
 * rail_http_method_lower / upper / auth_str / prio_str - Static .rodata enum stringifiers.
 */
RAIL_DEF const char *rail_http_method_lower(rail_http_method_t m);
RAIL_DEF const char *rail_http_method_upper(rail_http_method_t m);
RAIL_DEF const char *rail_http_auth_str(rail_web_auth_kind_t a);
RAIL_DEF const char *rail_http_prio_str(rail_web_prio_t p);

/* ---- Cross-Platform Non-Blocking Socket, Poll, epoll & Wake PAL ---- */

/**
 * rail_http_ignore_sigpipe_once - Idempotently ignore SIGPIPE on POSIX platforms.
 */
RAIL_DEF void rail_http_ignore_sigpipe_once(void);

/**
 * rail_http_can_reuseport - Return true on platforms supporting SO_REUSEPORT + epoll (Linux).
 */
RAIL_DEF bool rail_http_can_reuseport(void);

/**
 * rail_http_sock_close - Close an opaque socket handle (>= 0) safely across Win32/POSIX.
 */
RAIL_DEF void rail_http_sock_close(intptr_t sock_h);

/**
 * rail_http_sock_set_nonblock - Toggle O_NONBLOCK / FIONBIO on @sock_h.
 */
RAIL_DEF void rail_http_sock_set_nonblock(intptr_t sock_h, bool nb);

/**
 * rail_http_sock_tune_client - Enable TCP_NODELAY and apply bounded SO_RCVTIMEO/SO_SNDTIMEO.
 */
RAIL_DEF void rail_http_sock_tune_client(intptr_t sock_h, uint32_t timeout_ms);

/**
 * rail_http_sock_bind_listener - Create, harden, bind, and listen on a non-blocking TCP socket.
 *
 * Security: Enables SO_EXCLUSIVEADDRUSE on Windows and SO_REUSEADDR (+ optional SO_REUSEPORT)
 *   on POSIX. Publishes the bound port (including ephemeral port 0) to @out_bound_port.
 * Returns: Non-negative socket handle on success, or -1 on failure.
 */
RAIL_DEF intptr_t rail_http_sock_bind_listener(const char *host,
                                               uint16_t port,
                                               bool reuseport,
                                               uint16_t *out_bound_port);

/**
 * rail_http_sock_poll_io - Poll @sock_h for readability or writability up to @timeout_ms.
 */
RAIL_DEF bool rail_http_sock_poll_io(intptr_t sock_h, bool wait_write, uint32_t timeout_ms);

/**
 * rail_http_sock_accept_one - Accept one client socket, setting FD_CLOEXEC and formatting peer IP.
 *
 * Returns: Client handle >= 0 on success, or -1 when no connection ready (sets @out_retry if EINTR).
 */
RAIL_DEF intptr_t rail_http_sock_accept_one(intptr_t listen_h, char out_ip[48], bool *out_retry);

/**
 * rail_http_sock_recv - Receive up to 64 KiB from @sock_h; sets @out_would_block on EAGAIN/EINTR.
 */
RAIL_DEF int rail_http_sock_recv(intptr_t sock_h, uint8_t *buf, size_t cap, bool *out_would_block);

/**
 * rail_http_sock_send - Send up to 64 KiB on @sock_h; sets @out_would_block on EAGAIN/EINTR.
 */
RAIL_DEF int rail_http_sock_send(intptr_t sock_h, const uint8_t *buf, size_t len, bool *out_would_block);

/**
 * rail_http_epoll_open / wait_ready / close - Edge-triggered Linux epoll listener helpers.
 *
 * Returns: epoll fd >= 0 on Linux, or -1 on platforms using accept+worker queue dispatch.
 */
RAIL_DEF intptr_t rail_http_epoll_open(intptr_t listen_h);
RAIL_DEF bool rail_http_epoll_wait_ready(intptr_t ep_h, uint32_t timeout_ms);
RAIL_DEF void rail_http_epoll_close(intptr_t ep_h);

/**
 * rail_http_wake_create / signal / wait / destroy - Win32 event or 1 ms POSIX polling.
 */
RAIL_DEF void *rail_http_wake_create(void);
RAIL_DEF void rail_http_wake_signal(void *wake_handle);
RAIL_DEF void rail_http_wake_wait(void *wake_handle, uint32_t timeout_ms);
RAIL_DEF void rail_http_wake_destroy(void *wake_handle);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_HTTP_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_HTTP_IMPLEMENTATION
#ifndef RAIL_HTTP_IMPL_DONE
#define RAIL_HTTP_IMPL_DONE

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET rail_http__sock_t;
  typedef int    rail_http__socklen_t;
  #define RAIL_HTTP__BAD_SOCK INVALID_SOCKET
#else
  #include <unistd.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <signal.h>
  #include <poll.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #if defined(__linux__)
    #include <sys/epoll.h>
  #endif
  typedef int       rail_http__sock_t;
  typedef socklen_t rail_http__socklen_t;
  #define RAIL_HTTP__BAD_SOCK (-1)
#endif

/* ---- Portable ASCII / RFC 9110 Lookup Tables (Zero ctype UB!) ---- */

/* Bit 0: tchar (RFC 9110 header name token), Bit 1: vchar/OWS (header value), Bit 2: hex */
static const uint8_t rail_http__char_lut[256] = {
    /* 0x00..0x0F */ 0,0,0,0,0,0,0,0, 0,2,0,0,0,0,0,0,
    /* 0x10..0x1F */ 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    /* 0x20..0x2F */ 2,3,2,3,3,3,3,3, 2,2,3,3,2,3,3,2,
    /* 0x30..0x3F */ 7,7,7,7,7,7,7,7, 7,7,2,2,2,2,2,2,
    /* 0x40..0x4F */ 2,7,7,7,7,7,7,3, 3,3,3,3,3,3,3,3,
    /* 0x50..0x5F */ 3,3,3,3,3,3,3,3, 3,3,3,2,2,2,3,3,
    /* 0x60..0x6F */ 3,7,7,7,7,7,7,3, 3,3,3,3,3,3,3,3,
    /* 0x70..0x7F */ 3,3,3,3,3,3,3,3, 3,3,3,2,3,2,3,0,
    /* 0x80..0xFF */ 0
};

static inline intptr_t rail_http__sock_to_handle(rail_http__sock_t s)
{
    return (s == RAIL_HTTP__BAD_SOCK) ? (intptr_t)(-1) : (intptr_t)s;
}

static inline rail_http__sock_t rail_http__handle_to_sock(intptr_t h)
{
    return (h < 0) ? RAIL_HTTP__BAD_SOCK : (rail_http__sock_t)h;
}

static inline uint8_t rail_http__ascii_lower(uint8_t c)
{
    return (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ? (uint8_t)(c + 32u) : c;
}

static inline int rail_http__hex_val(uint8_t c)
{
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') return (int)(c - (uint8_t)'0');
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') return 10 + (int)(c - (uint8_t)'a');
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') return 10 + (int)(c - (uint8_t)'A');
    return -1;
}

/* Portable branchless countable RFC 9110 span validator (auto-vectorizable!) */
RAIL_HOT static bool rail_http__span_has_mask(const uint8_t * RAIL_RESTRICT s,
                                              size_t len,
                                              uint8_t required_bit)
{
    uint32_t bad = 0u;
    for (size_t i = 0u; i < len; ++i) {
        bad |= (uint32_t)((rail_http__char_lut[s[i]] & required_bit) == 0u);
    }
    return bad == 0u;
}

static bool rail_http__host_valid(rail_str_t host)
{
    if (!host.ptr || host.len == 0u || host.len > 255u) return false;
    for (size_t i = 0u; i < host.len; ++i) {
        uint8_t c = (uint8_t)host.ptr[i];
        if (c < 0x21u || c >= 0x7Fu || c == (uint8_t)'@' || c == (uint8_t)'/' ||
            c == (uint8_t)'\\' || c == (uint8_t)'?' || c == (uint8_t)'#') {
            return false;
        }
    }
    return true;
}

static void rail_http__parse_connection_hdr(rail_str_t hval, bool *out_close, bool *out_ka)
{
    size_t i = 0u;
    while (i < hval.len) {
        size_t s = i;
        size_t e;
        while (i < hval.len && hval.ptr[i] != ',') i++;
        e = i;
        while (s < e && (hval.ptr[s] == ' ' || hval.ptr[s] == '\t')) s++;
        while (e > s && (hval.ptr[e - 1u] == ' ' || hval.ptr[e - 1u] == '\t')) e--;
        if (e > s) {
            rail_str_t tok = { hval.ptr + s, e - s };
            if (rail_http_str_ieq(tok, "close")) *out_close = true;
            else if (rail_http_str_ieq(tok, "keep-alive")) *out_ka = true;
        }
        if (i < hval.len && hval.ptr[i] == ',') i++;
    }
}

static rail_err_t rail_http__decode_chunked(const uint8_t *src,
                                            size_t src_len,
                                            size_t max_body,
                                            rail_arena_t *arena,
                                            const uint8_t **out_body,
                                            size_t *out_body_len,
                                            size_t *out_consumed)
{
    size_t   pos = 0u;
    uint8_t *dst = NULL;
    size_t   dst_len = 0u;
    size_t   dst_cap = (src_len < max_body) ? src_len : max_body;

    if (dst_cap == 0u) dst_cap = 1u;
    dst = (uint8_t *)rail_arena_alloc(arena, dst_cap, 1u);
    if (!dst) return RAIL_ERR_NOMEM;

    for (;;) {
        uint64_t chunk_sz = 0u;
        size_t   digits = 0u;
        size_t   next_len;

        while (pos < src_len) {
            int hv = rail_http__hex_val(src[pos]);
            if (hv < 0) break;
            if (digits >= 16u || chunk_sz > (UINT64_MAX >> 4u)) return RAIL_ERR_INVALID;
            chunk_sz = (chunk_sz << 4u) | (uint64_t)hv;
            digits++;
            pos++;
        }
        if (pos >= src_len) return RAIL_ERR_TIMEOUT;
        if (digits == 0u) return RAIL_ERR_INVALID;
        if (src[pos] == ';') {
            while (pos < src_len && src[pos] != '\r') {
                uint8_t eb = src[pos];
                if ((eb < 0x20u && eb != (uint8_t)'\t') || eb >= 0x7Fu) return RAIL_ERR_INVALID;
                pos++;
            }
        }
        if (pos + 1u >= src_len) return RAIL_ERR_TIMEOUT;
        if (src[pos] != '\r' || src[pos + 1u] != '\n') return RAIL_ERR_INVALID;
        pos += 2u;

        if (chunk_sz == 0u) {
            if (pos + 1u >= src_len) return RAIL_ERR_TIMEOUT;
            if (src[pos] != '\r' || src[pos + 1u] != '\n') return RAIL_ERR_INVALID;
            pos += 2u;
            *out_body     = dst;
            *out_body_len = dst_len;
            *out_consumed = pos;
            return RAIL_OK;
        }
        if (chunk_sz > (uint64_t)max_body ||
            !rail_add_size(dst_len, (size_t)chunk_sz, &next_len) ||
            next_len > max_body) {
            return RAIL_ERR_OVERFLOW;
        }
        if (pos + (size_t)chunk_sz + 2u > src_len) return RAIL_ERR_TIMEOUT;
        if (src[pos + (size_t)chunk_sz] != '\r' || src[pos + (size_t)chunk_sz + 1u] != '\n') {
            return RAIL_ERR_INVALID;
        }
        if (next_len > dst_cap) return RAIL_ERR_NOMEM;
        memcpy(dst + dst_len, src + pos, (size_t)chunk_sz);
        dst_len = next_len;
        pos += (size_t)chunk_sz + 2u;
    }
}

static const char *rail_http__reason_phrase(uint16_t status)
{
    switch (status) {
        case 200u: return "OK";
        case 201u: return "Created";
        case 202u: return "Accepted";
        case 204u: return "No Content";
        case 302u: return "Found";
        case 303u: return "See Other";
        case 400u: return "Bad Request";
        case 401u: return "Unauthorized";
        case 403u: return "Forbidden";
        case 404u: return "Not Found";
        case 405u: return "Method Not Allowed";
        case 409u: return "Conflict";
        case 410u: return "Gone";
        case 413u: return "Content Too Large";
        case 414u: return "URI Too Long";
        case 423u: return "Locked";
        case 429u: return "Too Many Requests";
        case 431u: return "Request Header Fields Too Large";
        case 500u: return "Internal Server Error";
        case 501u: return "Not Implemented";
        case 503u: return "Service Unavailable";
        case 505u: return "HTTP Version Not Supported";
        default:   return "Error";
    }
}

static bool rail_http__hdr_val_safe(const char *s)
{
    if (!s) return true;
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        uint8_t c = (uint8_t)s[i];
        if ((c < 0x20u && c != (uint8_t)'\t') || c >= 0x7Fu) return false;
    }
    return true;
}

/* ---- Public Utility Implementations ---- */

RAIL_DEF bool rail_http_str_ieq(rail_str_t s, const char *lit)
{
    size_t n = strlen(lit);
    if (s.len != n || !s.ptr) return false;
    for (size_t i = 0u; i < n; ++i) {
        if (rail_http__ascii_lower((uint8_t)s.ptr[i]) != rail_http__ascii_lower((uint8_t)lit[i])) {
            return false;
        }
    }
    return true;
}

RAIL_DEF bool rail_http_parse_u64_strict(rail_str_t s, uint64_t *out)
{
    uint64_t v = 0u;
    if (!s.ptr || s.len == 0u || s.len > 20u || !out) return false;
    for (size_t i = 0u; i < s.len; ++i) {
        uint8_t c = (uint8_t)s.ptr[i];
        if (c < (uint8_t)'0' || c > (uint8_t)'9') return false;
        if (v > (UINT64_MAX - (uint64_t)(c - (uint8_t)'0')) / 10u) return false;
        v = v * 10u + (uint64_t)(c - (uint8_t)'0');
    }
    *out = v;
    return true;
}

RAIL_DEF bool rail_http_parse_u64_hex_or_dec(const char *s, uint64_t *out)
{
    uint64_t v = 0u;
    size_t   len;
    if (!s || !out || s[0] == '\0') return false;
    len = strlen(s);
    if (len > 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        if (len - 2u > 16u) return false;
        for (size_t i = 2u; i < len; ++i) {
            int hv = rail_http__hex_val((uint8_t)s[i]);
            if (hv < 0) return false;
            v = (v << 4u) | (uint64_t)hv;
        }
        *out = v;
        return true;
    }
    return rail_http_parse_u64_strict((rail_str_t){ s, len }, out);
}

/* ---- Lock-Free CAS Token-Bucket Rate Limiter ---- */

RAIL_DEF bool rail_web_rl_allow(rail_web_rl_table_t *rl,
                                uint64_t key_hash,
                                uint64_t now_ms,
                                uint32_t rate_per_sec,
                                uint32_t burst)
{
    uint64_t tag;
    uint32_t idx;
    uint64_t max_q8;

    if (!rl || rate_per_sec == 0u || burst == 0u) return true;
    tag    = ((key_hash ^ rl->seed) | UINT64_C(1)) & ~UINT64_C(2);
    idx    = (uint32_t)(tag & RAIL_WEB_RL_MASK);
    max_q8 = ((uint64_t)burst) << 8u;
    if (max_q8 > UINT64_C(0xFFFFFF)) max_q8 = UINT64_C(0xFFFFFF);

    for (uint32_t probe = 0u; probe < 4u; ++probe) {
        uint32_t            slot_i  = (idx + probe) & RAIL_WEB_RL_MASK;
        rail_web_rl_slot_t *sl      = &rl->slots[slot_i];
        uint64_t            cur_tag = atomic_load_explicit(&sl->key_tag, memory_order_acquire);
        uint64_t            now40   = now_ms & UINT64_C(0xFFFFFFFFFF);

        if (cur_tag == UINT64_MAX) {
            if (probe < 3u) continue;
            return false;
        }

        if (cur_tag == 0u) {
            uint64_t init_state = (now40 << 24u) | (max_q8 - 256u);
            if (atomic_compare_exchange_strong_explicit(
                    &sl->key_tag, &cur_tag, UINT64_MAX,
                    memory_order_acq_rel, memory_order_acquire)) {
                atomic_store_explicit(&sl->state, init_state, memory_order_release);
                atomic_store_explicit(&sl->key_tag, tag, memory_order_release);
                return true;
            }
            if (cur_tag == UINT64_MAX) {
                if (probe < 3u) continue;
                return false;
            }
        }

        if (cur_tag == tag || probe == 3u) {
            if (cur_tag != tag) {
                uint64_t reset_st = (now40 << 24u) | (max_q8 - 256u);
                if (atomic_compare_exchange_strong_explicit(
                        &sl->key_tag, &cur_tag, UINT64_MAX,
                        memory_order_acq_rel, memory_order_acquire)) {
                    atomic_store_explicit(&sl->state, reset_st, memory_order_release);
                    atomic_store_explicit(&sl->key_tag, tag, memory_order_release);
                    return true;
                }
                return false;
            }
            for (uint32_t tries = 0u; tries < 8u; ++tries) {
                uint64_t st      = atomic_load_explicit(&sl->state, memory_order_acquire);
                uint64_t chk_tag = atomic_load_explicit(&sl->key_tag, memory_order_acquire);
                uint64_t last_ms, tok_q8, dt, add_q8, avail, next_st;
                if (chk_tag != tag) return false;
                last_ms = st >> 24u;
                tok_q8  = st & UINT64_C(0xFFFFFF);
                /* Workers can arrive out of order. Do not move the refill
                 * clock backwards, but allow the 40-bit counter to wrap. */
                dt      = (now40 - last_ms) & UINT64_C(0xFFFFFFFFFF);
                if (dt >= (UINT64_C(1) << 39u)) dt = 0u;
                add_q8  = (dt > UINT64_C(60000)) ? max_q8 : ((dt * (uint64_t)rate_per_sec * 256u) / 1000u);
                avail   = tok_q8 + add_q8;
                if (avail > max_q8) avail = max_q8;
                if (avail < 256u) return false;
                next_st = ((dt ? now40 : last_ms) << 24u) | (avail - 256u);
                if (atomic_compare_exchange_weak_explicit(
                        &sl->state, &st, next_st, memory_order_acq_rel, memory_order_relaxed)) {
                    return true;
                }
            }
            return false;
        }
    }
    return false;
}

/* ---- Strict Path Normalization & Traversal Blocker ---- */

RAIL_DEF rail_err_t rail_http_normalize_path(rail_arena_t *arena,
                                             rail_str_t raw_target,
                                             rail_str_t *out_path,
                                             rail_str_t *out_query)
{
    size_t qpos = raw_target.len;
    size_t raw_path_len;
    char  *dec;
    size_t dlen = 0u;

    if (!arena || !out_path || !out_query || !raw_target.ptr || raw_target.len == 0u) {
        return RAIL_ERR_INVALID;
    }
    if (raw_target.len > RAIL_WEB_MAX_URI) return RAIL_ERR_OVERFLOW;
    if (raw_target.ptr[0] != '/') return RAIL_ERR_INVALID;

    for (size_t i = 0u; i < raw_target.len; ++i) {
        uint8_t c = (uint8_t)raw_target.ptr[i];
        if (c < 0x21u || c >= 0x7Fu || c == (uint8_t)'#' || c == (uint8_t)'\\') {
            return RAIL_ERR_INVALID;
        }
        if (c == (uint8_t)'?' && qpos == raw_target.len) {
            qpos = i;
        }
    }

    raw_path_len = qpos;
    if (raw_path_len == 0u) return RAIL_ERR_INVALID;

    dec = (char *)rail_arena_alloc(arena, raw_path_len + 1u, 1u);
    if (!dec) return RAIL_ERR_NOMEM;

    for (size_t i = 0u; i < raw_path_len; ++i) {
        uint8_t c = (uint8_t)raw_target.ptr[i];
        if (c == (uint8_t)'%') {
            int hi, lo;
            if (i + 2u >= raw_path_len) return RAIL_ERR_INVALID;
            hi = rail_http__hex_val((uint8_t)raw_target.ptr[i + 1u]);
            lo = rail_http__hex_val((uint8_t)raw_target.ptr[i + 2u]);
            if (hi < 0 || lo < 0) return RAIL_ERR_INVALID;
            c = (uint8_t)((hi << 4) | lo);
            i += 2u;
        }
        if (c < 0x20u || c >= 0x7Fu || c == (uint8_t)'\\') {
            return RAIL_ERR_INVALID;
        }
        if (c == (uint8_t)'/' && dlen > 0u && dec[dlen - 1u] == '/') {
            return RAIL_ERR_INVALID;
        }
        dec[dlen++] = (char)c;
    }
    dec[dlen] = '\0';

    {
        size_t seg_start = 1u;
        for (size_t i = 1u; i <= dlen; ++i) {
            if (i == dlen || dec[i] == '/') {
                size_t seg_len = i - seg_start;
                if ((seg_len == 1u && dec[seg_start] == '.') ||
                    (seg_len == 2u && dec[seg_start] == '.' && dec[seg_start + 1u] == '.')) {
                    return RAIL_ERR_INVALID;
                }
                seg_start = i + 1u;
            }
        }
    }

    out_path->ptr = dec;
    out_path->len = dlen;
    if (qpos < raw_target.len) {
        out_query->ptr = raw_target.ptr + qpos + 1u;
        out_query->len = raw_target.len - qpos - 1u;
    } else {
        out_query->ptr = "";
        out_query->len = 0u;
    }
    return RAIL_OK;
}

/* ---- Strict RFC 9112 Anti-Smuggling HTTP/1.1 FSM Parser ---- */

RAIL_DEF rail_err_t rail_http_parse(const uint8_t *raw,
                                    size_t raw_len,
                                    rail_arena_t *arena,
                                    rail_http_req_t *out_req)
{
    uint64_t   t0 = rail_cycles_start();
    size_t     pos = 0u;
    size_t     line_end = 0u;
    size_t     sp1 = 0u, sp2 = 0u;
    bool       found_req_line = false;
    bool       seen_host = false;
    bool       seen_cl = false;
    bool       seen_te = false;
    bool       seen_csrf = false;
    bool       seen_origin = false;
    bool       seen_sfs = false;
    bool       seen_auth = false;
    bool       seen_idem = false;
    bool       seen_gate_sig = false;
    bool       seen_ct = false;
    bool       seen_retailer = false;
    size_t     cookie_bytes = 0u;
    bool       conn_close = false;
    bool       conn_ka = false;
    uint64_t   cl_val = 0u;
    size_t     max_body = RAIL_WEB_MAX_BODY_DEFAULT;
    rail_err_t err = RAIL_OK;

    if (!arena || !out_req) return RAIL_ERR_INVALID;
    memset(out_req, 0, sizeof(*out_req));
    if (!raw || raw_len == 0u) return RAIL_ERR_TIMEOUT;

    if (raw_len >= 2u && raw[0] == '\r' && raw[1] == '\n') {
        out_req->err_status = 400u;
        err = RAIL_ERR_INVALID;
        goto done;
    }

    for (pos = 0u; pos < raw_len; ++pos) {
        if (raw[pos] == 0u || raw[pos] == '\n') {
            out_req->err_status = 400u;
            err = RAIL_ERR_INVALID;
            goto done;
        }
        if (raw[pos] == '\r') {
            if (pos + 1u >= raw_len) { err = RAIL_ERR_TIMEOUT; goto done; }
            if (raw[pos + 1u] != '\n') { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
            line_end = pos;
            pos += 2u;
            found_req_line = true;
            break;
        }
        if (pos > RAIL_WEB_MAX_URI + 32u) {
            out_req->err_status = 414u;
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }
    }
    if (!found_req_line) { err = RAIL_ERR_TIMEOUT; goto done; }
    if (line_end == 0u) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }

    for (size_t i = 0u; i < line_end; ++i) {
        if (raw[i] == ' ') {
            if (sp1 == 0u) sp1 = i;
            else if (sp2 == 0u) sp2 = i;
            else { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
        }
    }
    if (sp1 == 0u || sp2 == 0u || sp2 <= sp1 + 1u || sp2 + 1u >= line_end) {
        out_req->err_status = 400u;
        err = RAIL_ERR_INVALID;
        goto done;
    }

    {
        rail_str_t m = { (const char *)raw, sp1 };
        if (rail_str_eq(m, RAIL_STR("GET")))          out_req->method = RAIL_HTTP_GET;
        else if (rail_str_eq(m, RAIL_STR("POST")))    out_req->method = RAIL_HTTP_POST;
        else if (rail_str_eq(m, RAIL_STR("PUT")))     out_req->method = RAIL_HTTP_PUT;
        else if (rail_str_eq(m, RAIL_STR("DELETE")))  out_req->method = RAIL_HTTP_DELETE;
        else if (rail_str_eq(m, RAIL_STR("HEAD")))    out_req->method = RAIL_HTTP_HEAD;
        else if (rail_str_eq(m, RAIL_STR("OPTIONS"))) out_req->method = RAIL_HTTP_OPTIONS;
        else if (rail_str_eq(m, RAIL_STR("PATCH")))   out_req->method = RAIL_HTTP_PATCH;
        else { out_req->err_status = 405u; err = RAIL_ERR_INVALID; goto done; }
    }

    {
        rail_str_t v = { (const char *)(raw + sp2 + 1u), line_end - (sp2 + 1u) };
        if (rail_str_eq(v, RAIL_STR("HTTP/1.1"))) {
            out_req->http_major = 1u;
            out_req->http_minor = 1u;
        } else if (rail_str_eq(v, RAIL_STR("HTTP/1.0"))) {
            out_req->http_major = 1u;
            out_req->http_minor = 0u;
        } else {
            out_req->err_status = 505u;
            err = RAIL_ERR_INVALID;
            goto done;
        }
    }

    out_req->raw_target.ptr = (const char *)(raw + sp1 + 1u);
    out_req->raw_target.len = sp2 - (sp1 + 1u);
    err = rail_http_normalize_path(arena, out_req->raw_target, &out_req->path, &out_req->query);
    if (err != RAIL_OK) {
        out_req->err_status = (err == RAIL_ERR_OVERFLOW) ? 414u : 400u;
        goto done;
    }

    {
        size_t hdr_start = pos;
        for (;;) {
            size_t hline_start = pos;
            size_t hline_end   = 0u;
            size_t colon       = 0u;
            bool   found_eol   = false;

            for (; pos < raw_len; ++pos) {
                /* Reserve room for CRLF even while the line is incomplete. */
                if (pos - hdr_start > RAIL_WEB_MAX_HEADER_BYTES - 2u) {
                    out_req->err_status = 431u;
                    err = RAIL_ERR_OVERFLOW;
                    goto done;
                }
                if (raw[pos] == 0u || raw[pos] == '\n') {
                    out_req->err_status = 400u;
                    err = RAIL_ERR_INVALID;
                    goto done;
                }
                if (raw[pos] == '\r') {
                    if (pos + 1u >= raw_len) { err = RAIL_ERR_TIMEOUT; goto done; }
                    if (raw[pos + 1u] != '\n') {
                        out_req->err_status = 400u;
                        err = RAIL_ERR_INVALID;
                        goto done;
                    }
                    hline_end = pos;
                    pos += 2u;
                    found_eol = true;
                    break;
                }
                if (raw[pos] == ':' && colon == 0u) colon = pos;
            }
            if (!found_eol) { err = RAIL_ERR_TIMEOUT; goto done; }
            if (hline_end == hline_start) {
                out_req->header_bytes = pos;
                break;
            }
            if (raw[hline_start] == ' ' || raw[hline_start] == '\t' || colon <= hline_start) {
                out_req->err_status = 400u;
                err = RAIL_ERR_INVALID;
                goto done;
            }
            if (out_req->header_count >= RAIL_WEB_MAX_HEADERS) {
                out_req->err_status = 431u;
                err = RAIL_ERR_OVERFLOW;
                goto done;
            }

            {
                rail_str_t hname = { (const char *)(raw + hline_start), colon - hline_start };
                size_t     vstart = colon + 1u;
                size_t     vend   = hline_end;
                rail_str_t hval;

                if (!rail_http__span_has_mask(raw + hline_start, hname.len, 1u)) {
                    out_req->err_status = 400u;
                    err = RAIL_ERR_INVALID;
                    goto done;
                }
                while (vstart < vend && (raw[vstart] == ' ' || raw[vstart] == '\t')) vstart++;
                while (vend > vstart && (raw[vend - 1u] == ' ' || raw[vend - 1u] == '\t')) vend--;
                if (!rail_http__span_has_mask(raw + vstart, vend - vstart, 2u)) {
                    out_req->err_status = 400u;
                    err = RAIL_ERR_INVALID;
                    goto done;
                }
                hval.ptr = (const char *)(raw + vstart);
                hval.len = vend - vstart;

                out_req->headers[out_req->header_count].name  = hname;
                out_req->headers[out_req->header_count].value = hval;
                out_req->header_count++;

                if (rail_http_str_ieq(hname, "host")) {
                    if (seen_host || !rail_http__host_valid(hval)) {
                        out_req->err_status = 400u;
                        err = RAIL_ERR_INVALID;
                        goto done;
                    }
                    seen_host = true;
                    out_req->hdr_host = hval;
                } else if (rail_http_str_ieq(hname, "content-length")) {
                    if (seen_cl || seen_te || !rail_http_parse_u64_strict(hval, &cl_val)) {
                        out_req->err_status = 400u;
                        err = RAIL_ERR_INVALID;
                        goto done;
                    }
                    seen_cl = true;
                } else if (rail_http_str_ieq(hname, "transfer-encoding")) {
                    if (seen_cl || seen_te || out_req->http_minor == 0u) {
                        out_req->err_status = 400u;
                        err = RAIL_ERR_INVALID;
                        goto done;
                    }
                    if (!rail_http_str_ieq(hval, "chunked")) {
                        out_req->err_status = 501u;
                        err = RAIL_ERR_INVALID;
                        goto done;
                    }
                    seen_te = true;
                    out_req->is_chunked = true;
                } else if (rail_http_str_ieq(hname, "connection")) {
                    rail_http__parse_connection_hdr(hval, &conn_close, &conn_ka);
                } else if (rail_http_str_ieq(hname, "cookie")) {
                    if (hval.len > 0u) {
                        if (cookie_bytes == 0u) out_req->hdr_cookie = hval;
                        /* Each field occupied more than two bytes of framing,
                         * so the joined size fits the checked header limit. */
                        cookie_bytes += hval.len + (cookie_bytes ? 2u : 0u);
                    }
                } else if (rail_http_str_ieq(hname, "x-csrf-token")) {
                    if (seen_csrf) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_csrf = true;
                    out_req->hdr_csrf = hval;
                } else if (rail_http_str_ieq(hname, "content-type")) {
                    if (seen_ct) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_ct = true;
                    out_req->hdr_content_type = hval;
                } else if (rail_http_str_ieq(hname, "idempotency-key")) {
                    if (seen_idem) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_idem = true;
                    out_req->hdr_idempotency_key = hval;
                } else if (rail_http_str_ieq(hname, "origin")) {
                    if (seen_origin) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_origin = true;
                    out_req->hdr_origin = hval;
                } else if (rail_http_str_ieq(hname, "sec-fetch-site")) {
                    if (seen_sfs) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_sfs = true;
                    out_req->hdr_sec_fetch_site = hval;
                } else if (rail_http_str_ieq(hname, "x-rail-gate-sig")) {
                    if (seen_gate_sig) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_gate_sig = true;
                    out_req->hdr_gate_sig = hval;
                } else if (rail_http_str_ieq(hname, "authorization")) {
                    if (seen_auth) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_auth = true;
                    out_req->hdr_auth = hval;
                } else if (rail_http_str_ieq(hname, "x-forwarded-proto")) {
                    out_req->hdr_x_forwarded_proto = hval;
                } else if (rail_http_str_ieq(hname, "x-rail-retailer-id")) {
                    if (seen_retailer) { out_req->err_status = 400u; err = RAIL_ERR_INVALID; goto done; }
                    seen_retailer = true;
                    out_req->hdr_retailer_id = hval;
                }
            }
        }
    }

    if (out_req->http_minor == 1u && !seen_host) {
        out_req->err_status = 400u;
        err = RAIL_ERR_INVALID;
        goto done;
    }

    out_req->keep_alive = !conn_close && (out_req->http_minor == 1u || conn_ka);

    /* A single Cookie stays zero-copy. Join split fields once so arena
     * usage stays linear even when every field is a separate cookie. */
    if (cookie_bytes > out_req->hdr_cookie.len) {
        char *joined = (char *)rail_arena_alloc(arena, cookie_bytes + 1u, 1u);
        size_t used = 0u;
        if (!joined) {
            out_req->err_status = 500u;
            err = RAIL_ERR_NOMEM;
            goto done;
        }
        for (size_t i = 0u; i < out_req->header_count; ++i) {
            const rail_http_hdr_t *h = &out_req->headers[i];
            if (!h->value.len || !rail_http_str_ieq(h->name, "cookie")) continue;
            if (used) { joined[used++] = ';'; joined[used++] = ' '; }
            memcpy(joined + used, h->value.ptr, h->value.len);
            used += h->value.len;
        }
        joined[used] = '\0';
        out_req->hdr_cookie = (rail_str_t){ joined, used };
    }

    if (rail_str_eq(out_req->path, RAIL_STR("/api/v1/contactless/batch"))) {
        max_body = RAIL_WEB_MAX_BODY_BATCH;
    }

    if (seen_te) {
        size_t chunk_consumed = 0u;
        if (out_req->method == RAIL_HTTP_GET || out_req->method == RAIL_HTTP_HEAD) {
            out_req->err_status = 400u;
            err = RAIL_ERR_INVALID;
            goto done;
        }
        err = rail_http__decode_chunked(raw + pos, raw_len - pos, max_body, arena,
                                        &out_req->body, &out_req->body_len, &chunk_consumed);
        if (err != RAIL_OK) {
            if (err == RAIL_ERR_OVERFLOW) out_req->err_status = 413u;
            else if (err != RAIL_ERR_TIMEOUT) out_req->err_status = 400u;
            goto done;
        }
        out_req->total_consumed = pos + chunk_consumed;
    } else if (seen_cl) {
        if (cl_val > 0u && (out_req->method == RAIL_HTTP_GET || out_req->method == RAIL_HTTP_HEAD)) {
            out_req->err_status = 400u;
            err = RAIL_ERR_INVALID;
            goto done;
        }
        if (cl_val > (uint64_t)max_body) {
            out_req->err_status = 413u;
            err = RAIL_ERR_OVERFLOW;
            goto done;
        }
        if (raw_len - pos < (size_t)cl_val) {
            err = RAIL_ERR_TIMEOUT;
            goto done;
        }
        out_req->body           = raw + pos;
        out_req->body_len       = (size_t)cl_val;
        out_req->total_consumed = pos + (size_t)cl_val;
    } else {
        out_req->body           = NULL;
        out_req->body_len       = 0u;
        out_req->total_consumed = pos;
    }

done:
    rail_metric_record(RAIL_METRIC_HTTP_PARSE, t0);
    return err;
}

/* ---- Query, Cookie, Origin, Nonce & Response Framer ---- */

/* Both callers must agree on the first matching field. A bare flag has
 * an empty value regardless of where it appears in the query. */
static bool rail_http__query_value(rail_str_t query, const char *key, rail_str_t *value)
{
    size_t klen, pos = 0u;
    if (!query.ptr || !key || !key[0]) return false;
    klen = strlen(key);
    while (pos < query.len) {
        size_t eq = pos, end;
        while (eq < query.len && query.ptr[eq] != '=' && query.ptr[eq] != '&') eq++;
        end = eq;
        while (end < query.len && query.ptr[end] != '&') end++;
        if (eq - pos == klen && memcmp(query.ptr + pos, key, klen) == 0) {
            if (eq < end) eq++;
            if (value) *value = (rail_str_t){ query.ptr + eq, end - eq };
            return true;
        }
        if (end == query.len) break;
        pos = end + 1u;
    }
    return false;
}

RAIL_DEF bool rail_http_query_has_key(rail_str_t query, const char *key)
{
    return rail_http__query_value(query, key, NULL);
}

RAIL_DEF bool rail_http_query_get(rail_str_t query,
                                  const char *key,
                                  char *out,
                                  size_t out_cap)
{
    rail_str_t value;
    size_t pos = 0u, olen = 0u;
    if (!out || out_cap == 0u) return false;
    out[0] = '\0';
    if (!rail_http__query_value(query, key, &value)) return false;

    while (pos < value.len) {
        uint8_t b = (uint8_t)value.ptr[pos++];
        if (b == (uint8_t)'+') {
            b = (uint8_t)' ';
        } else if (b == (uint8_t)'%') {
            int hi, lo;
            if (value.len - pos < 2u) goto invalid;
            hi = rail_http__hex_val((uint8_t)value.ptr[pos]);
            lo = rail_http__hex_val((uint8_t)value.ptr[pos + 1u]);
            if (hi < 0 || lo < 0) goto invalid;
            b = (uint8_t)((hi << 4) | lo);
            pos += 2u;
        }
        if (b < 0x20u || b >= 0x7Fu || olen + 1u >= out_cap) goto invalid;
        out[olen++] = (char)b;
    }
    out[olen] = '\0';
    return true;

invalid:
    out[0] = '\0';
    return false;
}

RAIL_DEF bool rail_http_cookie_has_nonempty(rail_str_t cookie_hdr, const char *name)
{
    size_t nlen;
    size_t pos = 0u;
    if (!name || !cookie_hdr.ptr || cookie_hdr.len == 0u) return false;
    nlen = strlen(name);
    while (pos < cookie_hdr.len) {
        size_t semi, eq;
        while (pos < cookie_hdr.len &&
               (cookie_hdr.ptr[pos] == ' ' || cookie_hdr.ptr[pos] == '\t' || cookie_hdr.ptr[pos] == ';')) {
            pos++;
        }
        semi = pos;
        eq   = cookie_hdr.len;
        while (semi < cookie_hdr.len && cookie_hdr.ptr[semi] != ';') {
            if (cookie_hdr.ptr[semi] == '=' && eq == cookie_hdr.len) eq = semi;
            semi++;
        }
        if (eq > pos && eq < semi && (eq - pos) == nlen &&
            memcmp(cookie_hdr.ptr + pos, name, nlen) == 0) {
            size_t vpos = eq + 1u;
            size_t vend = semi;
            while (vpos < vend && (cookie_hdr.ptr[vpos] == ' ' || cookie_hdr.ptr[vpos] == '\t')) vpos++;
            while (vend > vpos && (cookie_hdr.ptr[vend - 1u] == ' ' || cookie_hdr.ptr[vend - 1u] == '\t')) vend--;
            if (vend > vpos) return true;
        }
        pos = (semi < cookie_hdr.len) ? (semi + 1u) : cookie_hdr.len;
    }
    return false;
}

RAIL_DEF bool rail_http_cookie_get(rail_str_t cookie_hdr,
                                   const char *name,
                                   char *out,
                                   size_t out_cap)
{
    size_t nlen;
    size_t pos = 0u;

    if (!name || !out || out_cap == 0u) return false;
    out[0] = '\0';
    if (!cookie_hdr.ptr || cookie_hdr.len == 0u) return false;
    nlen = strlen(name);

    while (pos < cookie_hdr.len) {
        size_t semi, eq;
        while (pos < cookie_hdr.len && (cookie_hdr.ptr[pos] == ' ' ||
               cookie_hdr.ptr[pos] == '\t' || cookie_hdr.ptr[pos] == ';')) {
            pos++;
        }
        semi = pos;
        eq   = cookie_hdr.len;
        while (semi < cookie_hdr.len && cookie_hdr.ptr[semi] != ';') {
            if (cookie_hdr.ptr[semi] == '=' && eq == cookie_hdr.len) eq = semi;
            semi++;
        }
        if (eq > pos && eq < semi && (eq - pos) == nlen &&
            memcmp(cookie_hdr.ptr + pos, name, nlen) == 0) {
            size_t vlen = semi - (eq + 1u);
            if (vlen >= out_cap) return false;
            if (vlen > 0u) memcpy(out, cookie_hdr.ptr + eq + 1u, vlen);
            out[vlen] = '\0';
            return true;
        }
        pos = (semi < cookie_hdr.len) ? (semi + 1u) : cookie_hdr.len;
    }
    return false;
}

RAIL_DEF bool rail_http_origin_matches_host(const rail_http_req_t *req)
{
    rail_str_t orig;
    rail_str_t host_part;
    size_t     off = 0u;

    if (!req) return false;
    orig = req->hdr_origin;
    if (orig.len == 0u) {
        if (req->hdr_sec_fetch_site.len > 0u &&
            !rail_http_str_ieq(req->hdr_sec_fetch_site, "same-origin") &&
            !rail_http_str_ieq(req->hdr_sec_fetch_site, "none")) {
            return false;
        }
        return true;
    }
    if (rail_http_str_ieq(orig, "null")) {
        return rail_http_str_ieq(req->hdr_sec_fetch_site, "same-origin");
    }
    if (req->hdr_host.len == 0u) return false;

    if (orig.len > 8u && memcmp(orig.ptr, "https://", 8u) == 0) {
        off = 8u;
    } else if (orig.len > 7u && memcmp(orig.ptr, "http://", 7u) == 0) {
        off = 7u;
    } else {
        return false;
    }
    host_part.ptr = orig.ptr + off;
    host_part.len = orig.len - off;
    if (host_part.len == 0u || host_part.len != req->hdr_host.len) return false;
    for (size_t i = 0u; i < host_part.len; ++i) {
        uint8_t a = rail_http__ascii_lower((uint8_t)host_part.ptr[i]);
        uint8_t b = rail_http__ascii_lower((uint8_t)req->hdr_host.ptr[i]);
        if (a != b || a == (uint8_t)'/' || a == (uint8_t)'@') return false;
    }
    return true;
}

RAIL_DEF rail_err_t rail_http_gen_nonce(char out_nonce[RAIL_WEB_NONCE_LEN + 1u])
{
    uint8_t    rnd[16];
    size_t     n = 0u;
    rail_err_t err;

    err = rail_csprng(rnd, sizeof(rnd));
    if (err != RAIL_OK) {
        rail_secure_zero(rnd, sizeof(rnd));
        out_nonce[0] = '\0';
        return RAIL_ERR_CRYPTO;
    }
    err = rail_b64url_encode(rnd, sizeof(rnd), out_nonce, RAIL_WEB_NONCE_LEN + 1u, &n);
    rail_secure_zero(rnd, sizeof(rnd));
    if (err != RAIL_OK || n != RAIL_WEB_NONCE_LEN) {
        out_nonce[0] = '\0';
        return RAIL_ERR_CRYPTO;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_http_format_response(const rail_http_resp_opt_t *opt,
                                              const uint8_t *body,
                                              size_t body_len,
                                              uint8_t *out,
                                              size_t out_cap,
                                              size_t *out_len)
{
    rail_buf_t  b;
    rail_err_t  err;
    const char *cc;

    if (!opt || !out || !out_len) return RAIL_ERR_INVALID;
    if (body_len && ((!body && !opt->head_only) || opt->status == 204u)) return RAIL_ERR_INVALID;
    cc = (opt->cache_control && opt->cache_control[0] != '\0')
             ? opt->cache_control : "no-store, max-age=0";

    if (!rail_http__hdr_val_safe(opt->content_type) ||
        !rail_http__hdr_val_safe(opt->csp_nonce) ||
        !rail_http__hdr_val_safe(opt->set_cookie) ||
        !rail_http__hdr_val_safe(opt->location) ||
        !rail_http__hdr_val_safe(cc) ||
        !rail_http__hdr_val_safe(opt->content_disp) ||
        !rail_http__hdr_val_safe(opt->extra_hdr_name) ||
        !rail_http__hdr_val_safe(opt->extra_hdr_val) ||
        !rail_http__hdr_val_safe(opt->extra_hdr2_name) ||
        !rail_http__hdr_val_safe(opt->extra_hdr2_val)) {
        return RAIL_ERR_INVALID;
    }

    rail_buf_init(&b, out, out_cap);
    err = rail_buf_printf(&b, "HTTP/1.1 %u %s\r\n",
                          (unsigned)opt->status, rail_http__reason_phrase(opt->status));
    if (err != RAIL_OK) return err;

    /* 204 ends at the header terminator and must omit Content-Length. */
    if (opt->status == 204u) {
        err = rail_buf_printf(&b, "Connection: %s\r\n", opt->keep_alive ? "keep-alive" : "close");
    } else {
        err = rail_buf_printf(&b, "Content-Type: %s\r\nContent-Length: %llu\r\nConnection: %s\r\n",
                              opt->content_type ? opt->content_type : "application/json; charset=utf-8",
                              (unsigned long long)body_len,
                              opt->keep_alive ? "keep-alive" : "close");
    }
    if (err != RAIL_OK) return err;

    if (opt->is_html && opt->csp_nonce && opt->csp_nonce[0] != '\0') {
        err = rail_buf_printf(
            &b,
            "Content-Security-Policy: default-src 'self'; script-src 'nonce-%s'; "
            "style-src 'nonce-%s'; img-src 'self' data:; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'\r\n",
            opt->csp_nonce, opt->csp_nonce);
    } else {
        err = rail_buf_put_cstr(
            &b, "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n");
    }
    if (err != RAIL_OK) return err;

    err = rail_buf_printf(
        &b,
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Permissions-Policy: geolocation=(%s), microphone=(), camera=()\r\n"
        "Cross-Origin-Opener-Policy: same-origin\r\n"
        "Cross-Origin-Resource-Policy: same-origin\r\n"
        "Cache-Control: %s\r\n",
        opt->is_html && opt->status == 200u && opt->allow_geolocation ? "self" : "", cc);
    if (err != RAIL_OK) return err;

    if (opt->is_tls) {
        err = rail_buf_put_cstr(
            &b, "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n");
        if (err != RAIL_OK) return err;
    }
    if (opt->location && opt->location[0] != '\0') {
        err = rail_buf_printf(&b, "Location: %s\r\n", opt->location);
        if (err != RAIL_OK) return err;
    }
    if (opt->set_cookie && opt->set_cookie[0] != '\0') {
        err = rail_buf_printf(&b, "Set-Cookie: %s\r\n", opt->set_cookie);
        if (err != RAIL_OK) return err;
    }
    if (opt->content_disp && opt->content_disp[0] != '\0') {
        err = rail_buf_printf(&b, "Content-Disposition: %s\r\n", opt->content_disp);
        if (err != RAIL_OK) return err;
    }
    if (opt->extra_hdr_name && opt->extra_hdr_val) {
        err = rail_buf_printf(&b, "%s: %s\r\n", opt->extra_hdr_name, opt->extra_hdr_val);
        if (err != RAIL_OK) return err;
    }
    if (opt->extra_hdr2_name && opt->extra_hdr2_val) {
        err = rail_buf_printf(&b, "%s: %s\r\n", opt->extra_hdr2_name, opt->extra_hdr2_val);
        if (err != RAIL_OK) return err;
    }

    err = rail_buf_put_cstr(&b, "\r\n");
    if (err != RAIL_OK) return err;

    if (!opt->head_only && body && body_len > 0u) {
        err = rail_buf_put_bytes(&b, body, body_len);
        if (err != RAIL_OK) return err;
    }
    *out_len = b.len;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_http_json_str(rail_buf_t *b, const char *s)
{
    rail_err_t err = rail_buf_put_char(b, '"');
    if (err != RAIL_OK) return err;
    if (s) {
        err = rail_json_escape(b, s, strlen(s));
        if (err != RAIL_OK) return err;
    }
    return rail_buf_put_char(b, '"');
}

RAIL_DEF rail_err_t rail_http_json_error(rail_buf_t *b, const char *code, const char *msg)
{
    rail_err_t err = rail_buf_put_cstr(b, "{\"error\":{\"code\":");
    if (err != RAIL_OK) return err;
    err = rail_http_json_str(b, code);
    if (err != RAIL_OK) return err;
    err = rail_buf_put_cstr(b, ",\"message\":");
    if (err != RAIL_OK) return err;
    err = rail_http_json_str(b, msg);
    if (err != RAIL_OK) return err;
    return rail_buf_put_cstr(b, "}}");
}

RAIL_DEF rail_err_t rail_http_format_money(rail_buf_t *b, rail_money_t minor, rail_currency_t ccy)
{
    const char *sym = (ccy == RAIL_CCY_EUR) ? "&euro;" : "&pound;";
    bool        neg = (minor < 0);
    uint64_t    am  = neg ? ((uint64_t)(-(minor + 1)) + 1u) : (uint64_t)minor;
    return rail_buf_printf(b, "%s%s%llu.%02llu",
                           neg ? "-" : "", sym,
                           (unsigned long long)(am / 100u),
                           (unsigned long long)(am % 100u));
}

RAIL_DEF const char *rail_http_method_lower(rail_http_method_t m)
{
    switch (m) {
        case RAIL_HTTP_GET:    return "get";
        case RAIL_HTTP_POST:   return "post";
        case RAIL_HTTP_PUT:    return "put";
        case RAIL_HTTP_DELETE: return "delete";
        case RAIL_HTTP_HEAD:   return "head";
        case RAIL_HTTP_PATCH:  return "patch";
        case RAIL_HTTP_OPTIONS: return "options";
        default:               return "get";
    }
}

RAIL_DEF const char *rail_http_method_upper(rail_http_method_t m)
{
    switch (m) {
        case RAIL_HTTP_GET:    return "GET";
        case RAIL_HTTP_POST:   return "POST";
        case RAIL_HTTP_PUT:    return "PUT";
        case RAIL_HTTP_DELETE: return "DELETE";
        case RAIL_HTTP_HEAD:   return "HEAD";
        case RAIL_HTTP_PATCH:  return "PATCH";
        case RAIL_HTTP_OPTIONS: return "OPTIONS";
        default:               return "GET";
    }
}

RAIL_DEF const char *rail_http_auth_str(rail_web_auth_kind_t a)
{
    switch (a) {
        case RAIL_AUTH_PUBLIC:    return "public";
        case RAIL_AUTH_GATE_HMAC: return "gate_hmac";
        case RAIL_AUTH_OP_COOKIE: return "operator_cookie";
        case RAIL_AUTH_OP_CSRF:   return "operator_cookie+csrf";
        case RAIL_AUTH_MOBILE:    return "mobile_bearer_jwt";
        case RAIL_AUTH_DEV_ONLY:  return "dev_mode_only";
        case RAIL_AUTH_GOV_3FA:   return "parliamentary_3fa_readonly";
        default:                  return "public";
    }
}

RAIL_DEF const char *rail_http_prio_str(rail_web_prio_t p)
{
    switch (p) {
        case RAIL_WEB_PRIO_P0_GATE:   return "P0_GATE";
        case RAIL_WEB_PRIO_P1_BOOK:   return "P1_BOOK";
        case RAIL_WEB_PRIO_P2_SEARCH: return "P2_SEARCH";
        default:                      return "P3_TELEM";
    }
}

/* ---- Cross-Platform Socket, Poll, epoll & Wake PAL ---- */

RAIL_DEF void rail_http_ignore_sigpipe_once(void)
{
#if !defined(_WIN32)
    static _Atomic(uint32_t) sigpipe_done = 0u;
    uint32_t expected = 0u;
    if (atomic_compare_exchange_strong_explicit(
            &sigpipe_done, &expected, 1u, memory_order_acq_rel, memory_order_relaxed)) {
        (void)signal(SIGPIPE, SIG_IGN);
    }
#endif
}

RAIL_DEF bool rail_http_can_reuseport(void)
{
#if defined(__linux__) && defined(SO_REUSEPORT)
    return true;
#else
    return false;
#endif
}

RAIL_DEF void rail_http_sock_close(intptr_t sock_h)
{
    rail_http__sock_t s = rail_http__handle_to_sock(sock_h);
    if (s == RAIL_HTTP__BAD_SOCK) return;
#if defined(_WIN32)
    closesocket(s);
#else
    close(s);
#endif
}

RAIL_DEF void rail_http_sock_set_nonblock(intptr_t sock_h, bool nb)
{
    rail_http__sock_t s = rail_http__handle_to_sock(sock_h);
    if (s == RAIL_HTTP__BAD_SOCK) return;
#if defined(_WIN32)
    {
        u_long mode = nb ? 1u : 0u;
        (void)ioctlsocket(s, (long)FIONBIO, &mode);
    }
#else
    {
        int fl = fcntl(s, F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(s, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
        }
    }
#endif
}

RAIL_DEF void rail_http_sock_tune_client(intptr_t sock_h, uint32_t timeout_ms)
{
    rail_http__sock_t s = rail_http__handle_to_sock(sock_h);
    int               one = 1;
    if (s == RAIL_HTTP__BAD_SOCK) return;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, (rail_http__socklen_t)sizeof(one));
#if defined(_WIN32)
    {
        DWORD tv = (DWORD)(timeout_ms > 0u ? timeout_ms : RAIL_WEB_DEFAULT_TIMEOUT_MS);
        (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, (int)sizeof(tv));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, (int)sizeof(tv));
    }
#else
    {
        struct timeval tv;
        uint32_t ms = (timeout_ms > 0u) ? timeout_ms : RAIL_WEB_DEFAULT_TIMEOUT_MS;
        tv.tv_sec  = (time_t)(ms / 1000u);
        tv.tv_usec = (suseconds_t)((ms % 1000u) * 1000u);
        (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
    }
#endif
}

RAIL_DEF intptr_t rail_http_sock_bind_listener(const char *host,
                                               uint16_t port,
                                               bool reuseport,
                                               uint16_t *out_bound_port)
{
    rail_http__sock_t    s;
    struct sockaddr_in   addr;
    rail_http__socklen_t alen;
    int                  one = 1;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == RAIL_HTTP__BAD_SOCK) return (intptr_t)(-1);

#if defined(_WIN32)
    (void)reuseport;
    (void)setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, (int)sizeof(one));
#else
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
  #if defined(SO_REUSEPORT)
    if (reuseport) {
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, (socklen_t)sizeof(one));
    }
  #else
    (void)reuseport;
  #endif
#endif

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (!host || host[0] == '\0' || strcmp(host, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        rail_http_sock_close(rail_http__sock_to_handle(s));
        return (intptr_t)(-1);
    }

    if (bind(s, (struct sockaddr *)&addr, (rail_http__socklen_t)sizeof(addr)) != 0 ||
        listen(s, 4096) != 0) {
        rail_http_sock_close(rail_http__sock_to_handle(s));
        return (intptr_t)(-1);
    }

    alen = (rail_http__socklen_t)sizeof(addr);
    if (out_bound_port && getsockname(s, (struct sockaddr *)&addr, &alen) == 0) {
        *out_bound_port = ntohs(addr.sin_port);
    }
    rail_http_sock_set_nonblock(rail_http__sock_to_handle(s), true);
    return rail_http__sock_to_handle(s);
}

RAIL_DEF bool rail_http_sock_poll_io(intptr_t sock_h, bool wait_write, uint32_t timeout_ms)
{
    rail_http__sock_t s = rail_http__handle_to_sock(sock_h);
    if (s == RAIL_HTTP__BAD_SOCK) return false;
#if defined(_WIN32)
    {
        WSAPOLLFD pfd;
        pfd.fd      = s;
        pfd.events  = wait_write ? POLLWRNORM : POLLRDNORM;
        pfd.revents = 0;
        return WSAPoll(&pfd, 1u, (INT)timeout_ms) > 0 &&
               ((pfd.revents & (wait_write ? (POLLWRNORM | POLLHUP | POLLERR)
                                           : (POLLRDNORM | POLLHUP | POLLERR))) != 0);
    }
#else
    {
        struct pollfd pfd;
        pfd.fd      = s;
        pfd.events  = wait_write ? POLLOUT : POLLIN;
        pfd.revents = 0;
        return poll(&pfd, (nfds_t)1u, (int)timeout_ms) > 0 &&
               ((pfd.revents & (wait_write ? (POLLOUT | POLLHUP | POLLERR)
                                           : (POLLIN | POLLHUP | POLLERR))) != 0);
    }
#endif
}

RAIL_DEF intptr_t rail_http_sock_accept_one(intptr_t listen_h, char out_ip[48], bool *out_retry)
{
    rail_http__sock_t    ls = rail_http__handle_to_sock(listen_h);
    struct sockaddr_in   caddr;
    rail_http__socklen_t clen = (rail_http__socklen_t)sizeof(caddr);
    rail_http__sock_t    cs;

    if (out_retry) *out_retry = false;
    if (out_ip) {
        memcpy(out_ip, "127.0.0.1", 10u);
    }
    if (ls == RAIL_HTTP__BAD_SOCK) return (intptr_t)(-1);

    cs = accept(ls, (struct sockaddr *)&caddr, &clen);
    if (cs == RAIL_HTTP__BAD_SOCK) {
#if !defined(_WIN32)
        if (errno == EINTR && out_retry) *out_retry = true;
#endif
        return (intptr_t)(-1);
    }
#if !defined(_WIN32)
    (void)fcntl(cs, F_SETFD, FD_CLOEXEC);
#endif
    if (out_ip) {
        (void)inet_ntop(AF_INET, &caddr.sin_addr, out_ip, 48u);
    }
    return rail_http__sock_to_handle(cs);
}

RAIL_DEF int rail_http_sock_recv(intptr_t sock_h, uint8_t *buf, size_t cap, bool *out_would_block)
{
    rail_http__sock_t s = rail_http__handle_to_sock(sock_h);
    int               space;

    if (out_would_block) *out_would_block = false;
    if (s == RAIL_HTTP__BAD_SOCK || !buf || cap == 0u) return -1;
    space = (cap > 65536u) ? 65536 : (int)cap;
#if defined(_WIN32)
    {
        int n = recv(s, (char *)buf, space, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK && out_would_block) *out_would_block = true;
            return -1;
        }
        return n;
    }
#else
    {
        ssize_t r = recv(s, buf, (size_t)space, 0);
        if (r < 0) {
            if ((errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) && out_would_block) {
                *out_would_block = true;
            }
            return -1;
        }
        return (int)r;
    }
#endif
}

RAIL_DEF int rail_http_sock_send(intptr_t sock_h, const uint8_t *buf, size_t len, bool *out_would_block)
{
    rail_http__sock_t s = rail_http__handle_to_sock(sock_h);
    int               chunk;

    if (out_would_block) *out_would_block = false;
    if (s == RAIL_HTTP__BAD_SOCK || !buf || len == 0u) return -1;
    chunk = (len > 65536u) ? 65536 : (int)len;
#if defined(_WIN32)
    {
        int n = send(s, (const char *)buf, chunk, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK && out_would_block) *out_would_block = true;
            return -1;
        }
        return n;
    }
#else
    {
        ssize_t r = send(s, buf, (size_t)chunk, MSG_NOSIGNAL);
        if (r < 0) {
            if ((errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) && out_would_block) {
                *out_would_block = true;
            }
            return -1;
        }
        return (int)r;
    }
#endif
}

RAIL_DEF intptr_t rail_http_epoll_open(intptr_t listen_h)
{
#if defined(__linux__)
    rail_http__sock_t  ls = rail_http__handle_to_sock(listen_h);
    int                ep;
    struct epoll_event ev;
    if (ls == RAIL_HTTP__BAD_SOCK) return (intptr_t)(-1);
    ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return (intptr_t)(-1);
    memset(&ev, 0, sizeof(ev));
    ev.events  = EPOLLIN | EPOLLET;
    ev.data.fd = ls;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev) != 0) {
        close(ep);
        return (intptr_t)(-1);
    }
    return (intptr_t)ep;
#else
    (void)listen_h;
    return (intptr_t)(-1);
#endif
}

RAIL_DEF bool rail_http_epoll_wait_ready(intptr_t ep_h, uint32_t timeout_ms)
{
#if defined(__linux__)
    struct epoll_event events[16];
    if (ep_h < 0) return false;
    return epoll_wait((int)ep_h, events, 16, (int)timeout_ms) > 0;
#else
    (void)ep_h;
    (void)timeout_ms;
    return false;
#endif
}

RAIL_DEF void rail_http_epoll_close(intptr_t ep_h)
{
#if defined(__linux__)
    if (ep_h >= 0) close((int)ep_h);
#else
    (void)ep_h;
#endif
}

RAIL_DEF void *rail_http_wake_create(void)
{
#if defined(_WIN32)
    return (void *)CreateEventA(NULL, FALSE, FALSE, NULL);
#else
    return (void *)(uintptr_t)1u;
#endif
}

RAIL_DEF void rail_http_wake_signal(void *wake_handle)
{
#if defined(_WIN32)
    if (wake_handle) (void)SetEvent((HANDLE)wake_handle);
#else
    (void)wake_handle;
#endif
}

RAIL_DEF void rail_http_wake_wait(void *wake_handle, uint32_t timeout_ms)
{
#if defined(_WIN32)
    if (wake_handle) {
        (void)WaitForSingleObject((HANDLE)wake_handle, (DWORD)timeout_ms);
    } else {
        rail_sleep_ms(1u);
    }
#else
    (void)wake_handle;
    (void)timeout_ms;
    rail_sleep_ms(1u);
#endif
}

RAIL_DEF void rail_http_wake_destroy(void *wake_handle)
{
#if defined(_WIN32)
    if (wake_handle) (void)CloseHandle((HANDLE)wake_handle);
#else
    (void)wake_handle;
#endif
}

#undef RAIL_HTTP__BAD_SOCK

#endif /* RAIL_HTTP_IMPL_DONE */
#endif /* RAIL_HTTP_IMPLEMENTATION */
