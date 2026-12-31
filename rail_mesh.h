/*
 * rail_mesh.h - Level 2 Pure ISO C11 STB Single-Header Inter-Server mTLS 1.3 Mesh
 *
 * Multi-tier separate-process (--role=edge|shard|payment|cluster) OpenSSL 3.x
 * Mutual TLS 1.3 binary RPC mesh, 3-mode programmatic SPIFFE X.509 PKI,
 * pre-warmed persistent connection pools with TLS 1.3 session ticket resumption,
 * strict 0-RTT write gate, SWIM peer-awareness gossip, 128-vnode consistent-hash
 * ring with AZ-diverse failover, P2C EWMA/queue-depth routing, hedged reads,
 * zero-float integer CoDel/AIMD load shedding, and graceful drain.
 *
 * Strict Acyclic DAG: includes ONLY "rail_core.h" in public section.
 * Platform & OpenSSL SSL/X509 headers live strictly inside RAIL_MESH_IMPLEMENTATION.
 *
 * USAGE:
 *   In headers / consumers:   #include "rail_mesh.h"
 *   In EXACTLY ONE .c file:   #define RAIL_MESH_IMPLEMENTATION
 *                             #include "rail_mesh.h"
 */

#ifndef RAIL_MESH_H
#define RAIL_MESH_H

#include "rail_core.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================= */
/* 1. CONSTANTS, ROLES, PKI MODES & SWIM PEER STATES                         */
/* ========================================================================= */

#define RAIL_MESH_MAX_PEERS            64u
#define RAIL_MESH_RCU_STRIPES          64u
#define RAIL_MESH_VNODES_PER_PEER     128u
#define RAIL_MESH_RING_SLOTS         4096u
#define RAIL_MESH_MAX_CONNS_PER_PEER   16u
#define RAIL_MESH_MAX_SERVER_CONNS    256u
#define RAIL_MESH_SPIFFE_MAX          128u
#define RAIL_MESH_HOST_MAX             64u
#define RAIL_MESH_DEFAULT_TIMEOUT_MS 5000u
#define RAIL_MESH_DEFAULT_DRAIN_MS   5000u
#define RAIL_MESH_SWIM_MEMBER_WIRE_SZ  48u
#define RAIL_MESH_SWIM_MAX_DIGEST      16u
#define RAIL_MESH_SERVER_IO_BUF_CAP  (256u * 1024u)
#define RAIL_MESH_SERVER_ARENA_CAP   (256u * 1024u)
#define RAIL_MESH_POOL_IO_BUF_CAP     (64u * 1024u)
#define RAIL_MESH_MAX_BATCH_SIZE       64u

#ifndef RAIL_RPC_OP_GOSSIP_HEARTBEAT
  #define RAIL_RPC_OP_GOSSIP_HEARTBEAT RAIL_RPC_OP_PING
#endif

typedef enum rail_mesh_role {
    RAIL_ROLE_EDGE    = 0,
    RAIL_ROLE_SHARD   = 1,
    RAIL_ROLE_PAYMENT = 2,
    RAIL_ROLE_CLUSTER = 3
} rail_mesh_role_t;

typedef enum rail_pki_mode {
    RAIL_PKI_DEV_SEED   = 0, /* HKDF deterministic Ed25519 CA + fresh P-256 leaf (refused in prod!) */
    RAIL_PKI_AUTO_DIR   = 1, /* Atomic file-locked random P-256 CA dir + per-node RAM leaf */
    RAIL_PKI_PEM_SPIFFE = 2  /* Production SPIRE / Vault X.509-SVID PEM files */
} rail_pki_mode_t;

typedef enum rail_node_state {
    RAIL_NODE_ALIVE    = 0,
    RAIL_NODE_SUSPECT  = 1,
    RAIL_NODE_DRAINING = 2,
    RAIL_NODE_DEAD     = 3
} rail_node_state_t;

/* ========================================================================= */
/* 2. PROGRAMMATIC X.509 PKI & SPIFFE IDENTITY                               */
/* ========================================================================= */

typedef struct rail_mesh_pki_cfg {
    rail_pki_mode_t  mode;
    bool             is_prod;        /* true => RAIL_PKI_DEV_SEED hard-refused */
    bool             allow_0rtt;     /* Forced false automatically for RAIL_ROLE_PAYMENT */
    rail_mesh_role_t role;
    uint8_t          cell_id;
    uint32_t         node_id;
    const char      *cell_name;      /* e.g. "uk-lon-1" */
    const char      *node_name;      /* e.g. "edge-01", "shard-101", "payment-201" */
    const char      *bind_ip;        /* e.g. "127.0.0.1" */
    const char      *cluster_secret; /* RAIL_PKI_DEV_SEED secret */
    const char      *auto_dir;       /* RAIL_PKI_AUTO_DIR path */
    const char      *ca_pem_path;    /* RAIL_PKI_PEM_SPIFFE CA bundle */
    const char      *cert_pem_path;  /* RAIL_PKI_PEM_SPIFFE leaf cert */
    const char      *key_pem_path;   /* RAIL_PKI_PEM_SPIFFE leaf key */
} rail_mesh_pki_cfg_t;

typedef struct rail_mesh_pki {
    void            *client_ctx; /* SSL_CTX* */
    void            *server_ctx; /* SSL_CTX* */
    void            *ca_cert;    /* X509*    */
    void            *ca_key;     /* EVP_PKEY* (NULL in PEM_SPIFFE mode) */
    void            *leaf_cert;  /* X509*    */
    void            *leaf_key;   /* EVP_PKEY* */
    rail_mesh_role_t role;
    rail_pki_mode_t  mode;
    uint8_t          cell_id;
    bool             allow_0rtt;
    bool             initialized;
    char             cell_name[32];
    char             spiffe_uri[RAIL_MESH_SPIFFE_MAX];
} rail_mesh_pki_t;

/* ========================================================================= */
/* 3. SWIM PEER MEMBERSHIP, CONSISTENT-HASH RING & CODEL/AIMD LIMITER        */
/* ========================================================================= */

typedef struct rail_mesh_peer {
    RAIL_CACHELINE_ALIGN uint32_t node_id;
    _Atomic(uint32_t)             incarnation;
    _Atomic(uint16_t)             port;
    _Atomic(uint8_t)              az_id;
    _Atomic(uint8_t)              role;   /* rail_mesh_role_t */
    _Atomic(uint8_t)              state;  /* rail_node_state_t */
    _Atomic(uint8_t)              weight; /* 1..255, default 100 */
    uint16_t                      pad0;
    char                          host[RAIL_MESH_HOST_MAX];
    char                          spiffe_id[RAIL_MESH_SPIFFE_MAX];
    _Atomic(uint32_t)             queue_depth;
    _Atomic(uint32_t)             ewma_latency_us;
    _Atomic(uint32_t)             p99_latency_us;
    _Atomic(uint32_t)             ring_epoch;
    _Atomic(uint64_t)             fencing_token;
    _Atomic(uint64_t)             hotlist_version;
    _Atomic(uint64_t)             last_seen_ns;
    _Atomic(uint32_t)             missed_probes;
    uint32_t                      pad1;
    _Atomic(uint64_t)             requests_routed;
    _Atomic(uint64_t)             errors_total;
} rail_mesh_peer_t;

RAIL_STATIC_ASSERT(RAIL_MESH_MAX_PEERS <= 254u, "ring snapshot uses uint8_t peer indices");

typedef struct rail_mesh_ring_vnode {
    uint64_t hash;
    uint16_t peer_idx;
    uint8_t  az_id;
    uint8_t  role;
    uint32_t reserved;
} rail_mesh_ring_vnode_t;

RAIL_STATIC_ASSERT(sizeof(rail_mesh_ring_vnode_t) == 16u, "ring vnode must be 16 bytes");

/* Immutable L1-resident consistent-hash ring snapshot (~8.25 KiB; published via release/acquire) */
typedef struct rail_mesh_ring_snap {
    uint32_t ring_epoch;
    uint32_t peer_count;
    uint32_t buf_idx; /* 0 or 1: identifies which RCU reader stripe counter protects this buffer */
    uint32_t pad0;
    uint32_t peer_node_ids[RAIL_MESH_MAX_PEERS];
    uint8_t  slot_primary[RAIL_MESH_RING_SLOTS];
    uint8_t  slot_backup[RAIL_MESH_RING_SLOTS];
} rail_mesh_ring_snap_t;

/* Per-thread 64B cache-line-isolated RCU reader pin stripe for ring_snaps[0..1] (zero MESI bounce) */
typedef struct rail_mesh_rcu_stripe {
    RAIL_CACHELINE_ALIGN _Atomic(uint32_t) active[2];
} rail_mesh_rcu_stripe_t;

RAIL_STATIC_ASSERT(sizeof(rail_mesh_rcu_stripe_t) == 64u, "RCU stripe must be 64 bytes");

/* Zero-float integer CoDel + Gradient2 AIMD concurrency controller (cache-line isolated) */
typedef struct rail_mesh_aimd {
    RAIL_CACHELINE_ALIGN uint32_t          min_limit;
    uint32_t                               max_limit;
    RAIL_CACHELINE_ALIGN _Atomic(uint32_t) inflight;
    RAIL_CACHELINE_ALIGN _Atomic(uint32_t) limit;
    _Atomic(uint32_t)                      min_rtt_us;
    _Atomic(uint32_t)                      ewma_rtt_us;
    _Atomic(uint64_t)                      min_rtt_reset_ns;
    _Atomic(uint64_t)                      release_cnt;
    _Atomic(uint64_t)                      shed_p1_total;
    _Atomic(uint64_t)                      shed_p2_total;
    _Atomic(uint64_t)                      shed_p3_total;
} rail_mesh_aimd_t;

RAIL_STATIC_ASSERT(sizeof(rail_mesh_aimd_t) % 64u == 0u, "rail_mesh_aimd_t must be 64B aligned");

/* Two initial hedges, one more per 20 reads, at most ten saved. */
typedef struct rail_mesh_hedge_budget {
    _Atomic(uint64_t) reads_total;
    _Atomic(uint64_t) hedges_fired;
    _Atomic(uint64_t) hedges_won;
    _Atomic(int64_t)  tokens_q20; /* +1 per read, -20 per hedge */
} rail_mesh_hedge_budget_t;

typedef struct rail_mesh_cluster {
    rail_mutex_t                           lock;
    uint32_t                               self_node_id;
    _Atomic(uint32_t)                      self_incarnation;
    uint32_t                               ring_epoch;
    _Atomic(uint32_t)                      ring_epoch_atomic;
    uint8_t                                self_az;
    uint8_t                                self_role;
    _Atomic(uint8_t)                       self_state;
    uint8_t                                psk_enabled;
    uint8_t                                cluster_psk[32];
    void                                  *hmac_mac; /* Pre-fetched OpenSSL EVP_MAC* (zero per-RPC lookup) */
    _Atomic(uint32_t)                      peer_count;
    _Atomic(uint32_t)                      vnode_count;
    uint32_t                               active_ring_idx;
    _Atomic(const rail_mesh_ring_snap_t *) active_ring;
    rail_mesh_rcu_stripe_t                *ring_readers_mut;
    rail_mesh_rcu_stripe_t                 ring_readers[RAIL_MESH_RCU_STRIPES];
    rail_mesh_peer_t                       peers[RAIL_MESH_MAX_PEERS];
    rail_mesh_ring_snap_t                  ring_snaps[2];
    rail_mesh_ring_vnode_t                 vnodes[RAIL_MESH_MAX_PEERS * RAIL_MESH_VNODES_PER_PEER];
    rail_mesh_aimd_t                       aimd;
    rail_mesh_hedge_budget_t               hedge;
    _Atomic(uint64_t)                      swim_probes_sent;
    _Atomic(uint64_t)                      swim_suspects;
    _Atomic(uint64_t)                      swim_failovers;
    _Atomic(uint64_t)                      swim_drains;
    _Atomic(uint64_t)                      tls_0rtt_accepted;
    _Atomic(uint64_t)                      tls_0rtt_policy_blocks;
    _Atomic(uint64_t)                      tls_rogue_cert_rejects;
    _Atomic(uint64_t)                      crc_hmac_errors;
} rail_mesh_cluster_t;

/* ========================================================================= */
/* 4. PRE-WARMED PERSISTENT POOLED mTLS 1.3 CLIENT                           */
/* ========================================================================= */

typedef struct rail_mesh_pool_conn {
    RAIL_CACHELINE_ALIGN rail_mutex_t io_lock;
    intptr_t                          sock_fd;
    void                             *ssl;      /* SSL* */
    void                             *hmac_ctx; /* Pre-keyed EVP_MAC_CTX* (zero per-RPC alloc/key-schedule) */
    uint8_t                          *tx_buf;   /* Pre-allocated RAIL_MESH_POOL_IO_BUF_CAP coalesced TX slab */
    uint8_t                          *rx_buf;   /* Pre-allocated RAIL_MESH_POOL_IO_BUF_CAP read-ahead RX slab */
    size_t                            rx_pos;
    size_t                            rx_len;
    bool                              connected;
    bool                              session_reused;
    uint32_t                          peer_node_id;
    uint32_t                          pending_discard; /* In-flight frames from lost hedges to drain FIFO */
    _Atomic(uint32_t)                 claimed;         /* 1 = exclusively owned (enables lock-free trylock) */
    uint32_t                          pad_conn;
    uint64_t                          last_used_ns;
    uint64_t                          frames_sent;
    uint64_t                          frames_recv;
    char                              peer_spiffe[RAIL_MESH_SPIFFE_MAX];
} rail_mesh_pool_conn_t;

RAIL_STATIC_ASSERT(sizeof(rail_mesh_pool_conn_t) % 64u == 0u,
                   "rail_mesh_pool_conn_t must be 64B aligned to prevent false sharing");

typedef struct rail_mesh_pool_peer {
    uint32_t              node_id;
    uint32_t              conn_count;
    _Atomic(uint32_t)     rr_cursor;
    rail_mutex_t          ticket_lock;
    void                 *ticket;    /* SSL_SESSION* single-use TLS 1.3 ticket */
    uint8_t              *io_slab;   /* Single bucket slab backing all conn tx/rx bufs */
    rail_mesh_pool_conn_t conns[RAIL_MESH_MAX_CONNS_PER_PEER];
} rail_mesh_pool_peer_t;

/* Pipelined batch RPC request / response descriptors (up to RAIL_MESH_MAX_BATCH_SIZE in flight) */
typedef struct rail_mesh_batch_req {
    rail_shard_domain_t domain;
    uint64_t            shard_key;
    rail_rpc_op_t       opcode;
    uint16_t            flags;
    uint16_t            pad0;
    const uint8_t      *payload;
    uint32_t            payload_len;
} rail_mesh_batch_req_t;

typedef struct rail_mesh_batch_resp {
    rail_err_t     err;
    rail_rpc_hdr_t hdr;
    uint8_t       *buf;
    uint32_t       cap;
    uint32_t       len;
} rail_mesh_batch_resp_t;

typedef struct rail_mesh_pool {
    rail_mesh_pki_t      *pki;
    rail_mesh_cluster_t  *cluster;
    uint32_t              conns_per_peer;
    uint32_t              timeout_ms;
    bool                  net_inited;
    _Atomic(uint64_t)     next_req_id;
    rail_mutex_t          pool_lock;
    _Atomic(uint32_t)     bucket_count;
    rail_mesh_pool_peer_t buckets[RAIL_MESH_MAX_PEERS];
} rail_mesh_pool_t;

/* ========================================================================= */
/* 5. MULTI-ROLE mTLS 1.3 RPC SERVER                                         */
/* ========================================================================= */

typedef rail_err_t (*rail_mesh_handler_fn)(
    void                 *user_ctx,
    const rail_rpc_hdr_t *req_hdr,
    const char           *caller_spiffe_uri,
    const uint8_t        *req_payload,
    uint32_t              req_len,
    rail_arena_t         *req_arena,
    uint8_t              *resp_buf,
    uint32_t              resp_cap,
    uint32_t             *out_resp_len);

typedef struct rail_mesh_srv_slot {
    struct rail_mesh_server *srv;
    intptr_t                 sock_fd;
    rail_thread_t            thread;
    _Atomic(uint32_t)        in_use;
    uint32_t                 slot_idx;
    uint8_t                 *rx_buf;    /* Pre-allocated at server start */
    uint8_t                 *tx_buf;    /* Pre-allocated at server start */
    uint8_t                 *arena_mem; /* Pre-allocated at server start */
    void                    *hmac_ctx;  /* Pre-keyed EVP_MAC_CTX* */
} rail_mesh_srv_slot_t;

typedef struct rail_mesh_server {
    rail_mesh_pki_t     *pki;
    rail_mesh_cluster_t *cluster;
    rail_mesh_handler_fn handler;
    void                *user_ctx;
    intptr_t             listen_fd;
    uint16_t             bound_port;
    uint16_t             pad0;
    uint32_t             io_timeout_ms;
    _Atomic(uint32_t)    running;
    _Atomic(uint32_t)    draining;
    _Atomic(uint32_t)    active_conns;
    _Atomic(uint32_t)    inflight_rpcs;
    rail_thread_t        accept_thread;
    bool                 accept_started;
    bool                 net_inited;
    uint8_t             *slab_mem; /* Single startup slab backing ALL server slot buffers */
    size_t               slab_bytes;
    uint32_t             max_conns;
    rail_mesh_srv_slot_t slots[RAIL_MESH_MAX_SERVER_CONNS];
} rail_mesh_server_t;

/* ========================================================================= */
/* 6. PUBLIC FUNCTION DECLARATIONS (kernel-doc contracts)                    */
/* ========================================================================= */

/**
 * rail_mesh_net_init - Initialize platform socket subsystem (idempotent, refcounted).
 *
 * Preconditions: Thread-safe; pair each successful call with rail_mesh_net_cleanup().
 * Invariants: Acquire a Winsock reference on Windows or ignore SIGPIPE on POSIX.
 * Return: RAIL_OK on success, RAIL_ERR_IO if OS socket init fails.
 */
RAIL_DEF rail_err_t  rail_mesh_net_init(void);

/**
 * rail_mesh_net_cleanup - Release one reference to the platform socket subsystem.
 *
 * Preconditions: Must match a prior successful rail_mesh_net_init().
 * Invariants: Winsock releases resources when its last reference is dropped.
 */
RAIL_DEF void        rail_mesh_net_cleanup(void);

/* Read-only passenger feeds. Each accepts only origin-relative paths on its
 * own service. Complete HTTP responses (including errors) replace body and
 * set status. Reserve one byte for NUL. Transport failures publish no data. */
RAIL_DEF rail_err_t rail_mesh_transcapi_get(const char *path, const char *key,
                                           rail_buf_t *body, unsigned *status);
/* For registered TfL data users. Callers manage opt-in, rate limits and credits. */
RAIL_DEF rail_err_t rail_mesh_tfl_get(const char *path, rail_buf_t *body, unsigned *status);

/**
 * rail_mesh_role_str - Map a mesh server role enum to its canonical lowercase SPIFFE segment.
 *
 * Preconditions: None.
 * Invariants: Pure, static .rodata pointer; never returns NULL.
 * Return: "edge", "shard", "payment", "cluster", or "unknown".
 */
RAIL_DEF const char *rail_mesh_role_str(rail_mesh_role_t role);

/**
 * rail_mesh_node_state_str - Map a SWIM membership state to its uppercase ASCII label.
 *
 * Preconditions: None.
 * Invariants: Pure, static .rodata pointer; never returns NULL.
 * Return: "ALIVE", "SUSPECT", "DRAINING", "DEAD", or "UNKNOWN".
 */
RAIL_DEF const char *rail_mesh_node_state_str(rail_node_state_t state);

/**
 * rail_mesh_uk_dc_code - Map a UK datacenter / AZ index (0..7) to its canonical UK DC code.
 *
 * Preconditions: None.
 * Invariants: Pure, static .rodata pointer; maps 0..7 to LON-E, LON-W, MAN, BHX, BRS, EDB,
 *   LDS, NCL; returns "UK-DC" for out-of-range indices (never returns NULL).
 * Return: Static NUL-terminated UK datacenter code string.
 */
RAIL_DEF const char *rail_mesh_uk_dc_code(uint8_t az_id);

/* ---- PKI & SPIFFE Authorization ---- */

/**
 * rail_mesh_pki_init - Initialize mTLS 1.3 client/server SSL_CTX pair and node X.509 identity.
 *
 * Purpose: Establishes zero-trust TLS 1.3 Mutual TLS across separate OS processes via
 *   DEV_SEED (HKDF Ed25519 dev CA), AUTO_DIR (file-locked random P-256 CA), or PEM_SPIFFE.
 * Preconditions: @pki and @cfg must be non-NULL; caller owns @pki and calls rail_mesh_pki_destroy().
 * Invariants/Security: Hard-refuses RAIL_PKI_DEV_SEED when cfg->is_prod is true; forces
 *   TLS1_3_VERSION min/max, ALPN "rail-mesh/1", SSL_VERIFY_PEER|FAIL_IF_NO_PEER_CERT,
 *   SSL_CTX_set_session_id_context(), and max_early_data=0 for RAIL_ROLE_PAYMENT (PCI CDE).
 * Return: RAIL_OK, RAIL_ERR_DENIED (DEV_SEED in prod), RAIL_ERR_INVALID, RAIL_ERR_IO,
 *   RAIL_ERR_TIMEOUT, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_pki_init(rail_mesh_pki_t *pki,
                                                      const rail_mesh_pki_cfg_t *cfg);

/**
 * rail_mesh_pki_destroy - Free OpenSSL SSL_CTX, X509, and EVP_PKEY handles inside @pki.
 *
 * Preconditions: All pools and servers referencing @pki must already be stopped/destroyed.
 * Invariants: Safe on NULL or zero-initialized @pki; zeroes struct on completion.
 */
RAIL_DEF void                      rail_mesh_pki_destroy(rail_mesh_pki_t *pki);

/**
 * rail_mesh_spiffe_parse - Parse a rail.uk SPIFFE URI SAN into cell, role, and node components.
 *
 * Preconditions: @uri must be NUL-terminated; output buffers are optional (may be NULL).
 * Invariants: Pure, bounded copy; enforces strict "spiffe://rail.uk/cell/<c>/role/<r>/node/<n>" format.
 * Return: true if valid and all requested outputs fit; false otherwise (fail-closed).
 */
RAIL_DEF bool                      rail_mesh_spiffe_parse(const char *uri,
                                                          char *out_cell, size_t cell_cap,
                                                          rail_mesh_role_t *out_role,
                                                          char *out_node, size_t node_cap);

/**
 * rail_mesh_authorize_op - Enforce zero-trust inter-tier RBAC for (caller_role -> target_role, opcode).
 *
 * Preconditions: Roles parsed from verified peer X.509 SPIFFE URI SANs.
 * Invariants/Security: Pure fail-closed allowlist isolating CDE payment opcodes (0x0300)
 *   and shard data planes (0x0100/0x0200/0x0400) from unauthorized lateral calls.
 * Return: true if permitted, false if denied.
 */
RAIL_DEF bool                      rail_mesh_authorize_op(rail_mesh_role_t caller_role,
                                                          rail_mesh_role_t target_role,
                                                          uint16_t opcode);

/* ---- Peer-Aware SWIM Cluster, Consistent-Hash Ring, P2C & CoDel/AIMD ---- */

/**
 * rail_mesh_cluster_init - Initialize peer membership table, consistent-hash ring, and CoDel/AIMD state.
 *
 * Preconditions: @c non-NULL; @psk32 optional (32 bytes for defense-in-depth per-frame HMAC-SHA256).
 * Invariants: Initializes AIMD limits (min=8, init=128, max=4096) and hedge read token bucket.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_IO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_cluster_init(rail_mesh_cluster_t *c,
                                                          uint32_t self_node_id,
                                                          uint8_t self_az,
                                                          rail_mesh_role_t self_role,
                                                          const uint8_t *psk32);

/**
 * rail_mesh_cluster_destroy - Wipe cluster PSK via rail_secure_zero() and destroy internal mutex.
 *
 * Preconditions: No active pools or servers referencing @c.
 * Invariants: Safe on NULL; zeroizes sensitive PSK material immune to dead-store elimination.
 */
RAIL_DEF void                      rail_mesh_cluster_destroy(rail_mesh_cluster_t *c);

/**
 * rail_mesh_cluster_upsert_peer - Insert or update a peer and rebuild the 128-vnode consistent-hash ring.
 *
 * Preconditions: @c and @peer non-NULL; peer->node_id != 0 and peer->port != 0.
 * Invariants: Thread-safe; bumps ring_epoch and rebuilds 4096-slot L1 AZ-diverse primary/backup map.
 *   For an existing node_id, host and spiffe_id remain immutable once published (100% TSan data-race free).
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM (peer table full).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_cluster_upsert_peer(rail_mesh_cluster_t *c,
                                                                 const rail_mesh_peer_t *peer);

/**
 * rail_mesh_cluster_seed_uk_8dc - Pre-seed an 8-datacenter UK shard topology into @c.
 *
 * Purpose: Populates 8 AZ-diverse UK shard peers (LON-E, LON-W, MAN, BHX, BRS, EDB, LDS, NCL;
 *   node_id=101..108, az_id=0..7, port=base_port+0..7) with canonical rail.uk SPIFFE URIs.
 * Preconditions: @c non-NULL and initialized; @base_port in [1024, 65528].
 * Invariants: Thread-safe; publishes an immutable 4096-slot ring snapshot where every slot
 *   receives distinct primary and backup UK datacenters.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_cluster_seed_uk_8dc(rail_mesh_cluster_t *c,
                                                                 uint16_t base_port);

/**
 * rail_mesh_cluster_set_peer_state - Transition a peer's SWIM state (ALIVE/SUSPECT/DRAINING/DEAD).
 *
 * Preconditions: @c non-NULL.
 * Invariants: Monotonic incarnation guard ignores stale gossip; rebuilds ring on state transition.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOT_FOUND.
 */
RAIL_DEF rail_err_t                rail_mesh_cluster_set_peer_state(rail_mesh_cluster_t *c,
                                                                    uint32_t node_id,
                                                                    rail_node_state_t state,
                                                                    uint32_t incarnation);

/**
 * rail_mesh_cluster_record_peer_sample - Feed live RTT (us), queue depth, and outcome into peer EWMA.
 *
 * Preconditions: @c non-NULL.
 * Invariants: Pure integer EWMA (alpha=1/8, zero floats); resets missed_probes on ok==true.
 */
RAIL_DEF void                      rail_mesh_cluster_record_peer_sample(rail_mesh_cluster_t *c,
                                                                        uint32_t node_id,
                                                                        uint32_t rtt_us,
                                                                        uint32_t queue_depth,
                                                                        bool ok);

/**
 * rail_mesh_cluster_mark_self_draining - Transition local node state to RAIL_NODE_DRAINING for shutdown.
 *
 * Preconditions: @c non-NULL.
 * Invariants: Bumps self_incarnation so SWIM digests immediately advertise graceful drain to peers.
 */
RAIL_DEF void                      rail_mesh_cluster_mark_self_draining(rail_mesh_cluster_t *c);

/**
 * rail_mesh_route_shard - Resolve deterministic primary and AZ-diverse backup peer for (domain, shard_key).
 *
 * Preconditions: @c and @out_primary_node_id non-NULL; @out_backup_node_id optional.
 * Invariants: O(1) L1-resident 4096-slot lookup for shard domains; P2C routing for RAIL_DOMAIN_PAYMENT_CDE.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOT_FOUND (no ALIVE peer in target tier).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_route_shard(const rail_mesh_cluster_t *c,
                                                         rail_shard_domain_t domain,
                                                         uint64_t shard_key,
                                                         uint32_t *out_primary_node_id,
                                                         uint32_t *out_backup_node_id);

/**
 * rail_mesh_pick_p2c - Power-of-Two-Choices selection weighted by EWMA latency, queue depth, and local AZ.
 *
 * Preconditions: @c and @out_node_id non-NULL.
 * Invariants: Zero floating-point math; prefers same-AZ ALIVE peers (+800us cross-AZ penalty).
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOT_FOUND.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_pick_p2c(const rail_mesh_cluster_t *c,
                                                      rail_mesh_role_t target_role,
                                                      uint64_t seed,
                                                      uint32_t *out_node_id);

/**
 * rail_mesh_admit - Lock-free integer CoDel sojourn + Gradient2 AIMD concurrency admission gate.
 *
 * Preconditions: @c non-NULL; @prio in 0..3 (0=P0 Contactless Gate, 1=Pay, 2=Book, 3=Search).
 * Invariants: P0 Contactless traffic bypasses soft AIMD/CoDel shedding up to hard max_limit;
 *   every true return MUST be paired with rail_mesh_admit_release().
 * Return: true if admitted, false if shed.
 */
RAIL_DEF RAIL_NODISCARD bool       rail_mesh_admit(rail_mesh_cluster_t *c,
                                                   uint8_t prio,
                                                   uint32_t queue_sojourn_us);

/**
 * rail_mesh_admit_release - Release an admitted slot and adapt AIMD concurrency limit from observed RTT.
 *
 * Preconditions: Paired with a prior true return from rail_mesh_admit().
 * Invariants: Zero floats; additive increase (+1) when ewma<=1.25*min_rtt, multiplicative cut (*7/8) on overload/error.
 */
RAIL_DEF void                      rail_mesh_admit_release(rail_mesh_cluster_t *c,
                                                           uint32_t sample_rtt_us,
                                                           bool ok);

/**
 * rail_mesh_swim_encode_digest - Serialize local + peer SWIM states into big-endian 48-byte wire entries.
 *
 * Preconditions: @c, @out, @out_len non-NULL; caller owns @out (zero hot-path malloc).
 * Invariants: Strict-aliasing-safe big-endian encoding via rail_put_be*(); capped at RAIL_MESH_SWIM_MAX_DIGEST.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_swim_encode_digest(const rail_mesh_cluster_t *c,
                                                                uint8_t *out, uint32_t out_cap,
                                                                uint32_t *out_len);

/**
 * rail_mesh_swim_apply_digest - Merge an incoming SWIM gossip digest with Lifeguard self-refutation.
 *
 * Preconditions: @c and @in non-NULL; @in_len >= 4.
 * Invariants: Bumps self_incarnation if another node falsely marks self SUSPECT; rebuilds ring if membership changes.
 * Return: RAIL_OK or RAIL_ERR_INVALID.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_swim_apply_digest(rail_mesh_cluster_t *c,
                                                               const uint8_t *in, uint32_t in_len);

/**
 * rail_mesh_status_json - Format cluster topology, AIMD, hedged, SWIM, and security counters as JSON.
 *
 * Preconditions: @c and @out non-NULL; @out initialized with caller backing buffer.
 * Invariants: Bounded zero-malloc append; escapes host strings via rail_json_escape(); emits zero PII.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_NOMEM.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_status_json(const rail_mesh_cluster_t *c,
                                                         rail_buf_t *out);

/* ---- Pre-Warmed Persistent Pooled mTLS 1.3 Client ---- */

/**
 * rail_mesh_pool_init - Initialize a persistent per-peer mTLS 1.3 connection pool.
 *
 * Preconditions: @pool, initialized @pki, and @cluster non-NULL; @pki/@cluster must outlive @pool.
 * Invariants: Zero per-request handshakes once warmed; captures TLS 1.3 session tickets per peer via SSL app_data.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_IO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_pool_init(rail_mesh_pool_t *pool,
                                                       rail_mesh_pki_t *pki,
                                                       rail_mesh_cluster_t *cluster,
                                                       uint32_t conns_per_peer,
                                                       uint32_t timeout_ms);

/**
 * rail_mesh_pool_destroy - Gracefully close all pooled TLS 1.3 sockets and free cached session tickets.
 *
 * Preconditions: No concurrent rail_mesh_call*() invocations active on @pool.
 * Invariants: Safe on NULL; executes clean SSL_shutdown before SSL_free to uphold TLS hygiene.
 */
RAIL_DEF void                      rail_mesh_pool_destroy(rail_mesh_pool_t *pool);

/**
 * rail_mesh_pool_prewarm - Eagerly establish persistent TCP_NODELAY mTLS 1.3 sockets to all ALIVE peers.
 *
 * Preconditions: @pool initialized with peers already registered in pool->cluster.
 * Invariants: Verifies peer SPIFFE URI SAN & cell match on every warmed socket.
 * Return: RAIL_OK if all peers warmed, or first encountered rail_err_t.
 */
RAIL_DEF rail_err_t                rail_mesh_pool_prewarm(rail_mesh_pool_t *pool);

/**
 * rail_mesh_pool_close_peer - Close active sockets to @node_id while retaining its TLS 1.3 session ticket.
 *
 * Preconditions: @pool initialized.
 * Invariants: Clean close_notify shutdown preserves cached ticket resumability on next reconnect.
 */
RAIL_DEF void                      rail_mesh_pool_close_peer(rail_mesh_pool_t *pool,
                                                             uint32_t node_id);

/**
 * rail_mesh_call_peer - Execute one canonical 64-byte framed RPC over a pooled mTLS 1.3 link to @target_node_id.
 *
 * Preconditions: @pool non-NULL; @resp_buf caller-owned (zero hot-path malloc).
 * Invariants/Security: Forces RAIL_RPC_FLAG_NO_0RTT on non-read/CDE opcodes; verifies response CRC32C,
 *   32-byte HMAC-SHA256 (if PSK enabled), ±30s anti-replay, and request_id match; records cycle+ns HDR metrics.
 * Return: RAIL_OK on remote status 0, remote error code, or transport/auth error (RAIL_ERR_IO/TIMEOUT/AUTH/TAMPERED).
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_call_peer(rail_mesh_pool_t *pool,
                                                       uint32_t target_node_id,
                                                       rail_shard_domain_t domain,
                                                       uint64_t shard_key,
                                                       rail_rpc_op_t opcode,
                                                       uint16_t flags,
                                                       uint32_t deadline_ms,
                                                       const uint8_t *req_payload,
                                                       uint32_t req_len,
                                                       uint8_t *resp_buf,
                                                       uint32_t resp_cap,
                                                       uint32_t *out_resp_len,
                                                       rail_rpc_hdr_t *out_resp_hdr);

/**
 * rail_mesh_call - Route (domain, shard_key) via consistent-hash ring and execute over pooled mTLS 1.3 with failover.
 *
 * Preconditions: @pool initialized; @resp_buf caller-owned.
 * Invariants: Marks failed primary SUSPECT and fails over idempotent/read-only calls to AZ-diverse backup peer.
 * Return: RAIL_OK or error code from primary/failover execution.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_call(rail_mesh_pool_t *pool,
                                                  rail_shard_domain_t domain,
                                                  uint64_t shard_key,
                                                  rail_rpc_op_t opcode,
                                                  uint16_t flags,
                                                  uint32_t deadline_ms,
                                                  const uint8_t *req_payload,
                                                  uint32_t req_len,
                                                  uint8_t *resp_buf,
                                                  uint32_t resp_cap,
                                                  uint32_t *out_resp_len,
                                                  rail_rpc_hdr_t *out_resp_hdr);

/**
 * rail_mesh_call_hedged - Tail-tolerant hedged read firing a speculative backup-AZ copy past @hedge_delay_ms.
 *
 * Preconditions: @opcode MUST satisfy rail_rpc_op_allows_0rtt() (pure read-only idempotent).
 * Invariants: Refuses mutating opcodes (RAIL_ERR_DENIED). Hedge budget refills at 5% of reads.
 * Return: RAIL_OK, RAIL_ERR_DENIED (non-idempotent opcode), or underlying RPC error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_call_hedged(rail_mesh_pool_t *pool,
                                                         rail_shard_domain_t domain,
                                                         uint64_t shard_key,
                                                         rail_rpc_op_t opcode,
                                                         uint32_t hedge_delay_ms,
                                                         uint32_t deadline_ms,
                                                         const uint8_t *req_payload,
                                                         uint32_t req_len,
                                                         uint8_t *resp_buf,
                                                         uint32_t resp_cap,
                                                         uint32_t *out_resp_len,
                                                         rail_rpc_hdr_t *out_resp_hdr);

/**
 * rail_mesh_call_0rtt_probe - Execute an explicit TLS 1.3 0-RTT resumed RPC using peer's cached session ticket.
 *
 * Purpose: Supports read-only 0-RTT reconnect acceleration and live security verification of the 0-RTT write gate.
 * Preconditions: @req_len <= 1500; peer bucket must hold a cached TLS 1.3 ticket.
 * Invariants/Security: Immediately returns RAIL_ERR_DENIED if server ticket advertises max_early_data==0 (CDE),
 *   and drives SSL_connect() immediately after SSL_write_early_data() to prevent EndOfEarlyData deadlock.
 * Return: RAIL_OK (allowed read-only 0-RTT), RAIL_ERR_DENIED (0-RTT blocked by policy/TLS), or transport error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_call_0rtt_probe(rail_mesh_pool_t *pool,
                                                             uint32_t target_node_id,
                                                             rail_rpc_op_t opcode,
                                                             uint16_t flags,
                                                             const uint8_t *req_payload,
                                                             uint32_t req_len,
                                                             uint8_t *resp_buf,
                                                             uint32_t resp_cap,
                                                             uint32_t *out_resp_len,
                                                             rail_rpc_hdr_t *out_resp_hdr,
                                                             bool *out_resumed,
                                                             bool *out_early_accepted);

/**
 * rail_mesh_call_batch - Pipeline up to 64 RPCs in one coalesced TLS 1.3 flight on one pooled socket.
 *
 * Purpose: Amortizes kernel syscalls and TLS 1.3 record framing across pipelined Edge->Shard batches.
 * Preconditions: @pool, @reqs, @resps non-NULL; 1 <= @count <= RAIL_MESH_MAX_BATCH_SIZE;
 *   each resps[i].buf caller-owned (zero hot-path malloc).
 * Invariants/Security: Coalesces all @count frames into conn->tx_buf -> single SSL_write();
 *   drains all @count responses via buffered read-ahead SSL_read() verifying request_id, CRC32C,
 *   optional pre-keyed HMAC-SHA256, and ±30s anti-replay on every frame.
 * Return: RAIL_OK if transport succeeded (check resps[i].err per item), or transport/invalid error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_call_batch(
    rail_mesh_pool_t *pool,
    uint32_t target_node_id,
    uint32_t deadline_ms,
    const rail_mesh_batch_req_t * RAIL_RESTRICT reqs,
    rail_mesh_batch_resp_t * RAIL_RESTRICT resps,
    uint32_t count);

/**
 * rail_mesh_bench_tls13_crypto - Measure pure OpenSSL 3.x TLS 1.3 AES-128-GCM encrypt+decrypt latency.
 *
 * Purpose: Isolates genuine TLS 1.3 hardware AES-NI/AVX2/VPCLMULQDQ crypto cost via an in-memory
 *   OpenSSL BIO pair (BIO_new_bio_pair) with zero OS socket or scheduler jitter.
 * Preconditions: Initialized @pki, @out_summary non-NULL; @iterations > 0; 1 <= @payload_bytes <= 16384.
 * Invariants: Executes full mTLS 1.3 handshake over memory BIOs, verifies payload byte identity,
 *   and populates @out_summary with exact p50/p95/p99/p999 ns and avg_cycles.
 * Return: RAIL_OK, RAIL_ERR_INVALID, or RAIL_ERR_CRYPTO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_bench_tls13_crypto(const rail_mesh_pki_t *pki,
                                                                uint32_t iterations,
                                                                uint32_t payload_bytes,
                                                                rail_hdr_summary_t *out_summary,
                                                                uint64_t *out_bytes_total);

/**
 * rail_mesh_swim_probe_peer - Send a SWIM heartbeat RPC carrying a piggybacked membership digest.
 *
 * Preconditions: @pool initialized; @target_node_id registered in pool->cluster.
 * Invariants: Applies peer digest on success; advances ALIVE -> SUSPECT (1 miss) -> DEAD (3 misses) on failure.
 * Return: RAIL_OK on healthy ACK, or transport/timeout error.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_swim_probe_peer(rail_mesh_pool_t *pool,
                                                             uint32_t target_node_id);

/* ---- Multi-Role mTLS 1.3 RPC Server ---- */

/**
 * rail_mesh_server_start - Bind an mTLS 1.3 binary RPC listener and launch the accept/worker engine.
 *
 * Preconditions: @srv, initialized @pki, and @cluster non-NULL; @port==0 binds an ephemeral OS port.
 * Invariants/Security: Allocates a single startup slab for all slot RX/TX/arena buffers (zero hot-path malloc);
 *   enforces mutual TLS 1.3, cell+role SPIFFE RBAC, 0-RTT write/CDE gate, CRC32C+HMAC, and CoDel/AIMD shedding.
 * Return: RAIL_OK, RAIL_ERR_INVALID, RAIL_ERR_NOMEM, RAIL_ERR_OVERFLOW, or RAIL_ERR_IO.
 */
RAIL_DEF RAIL_NODISCARD rail_err_t rail_mesh_server_start(rail_mesh_server_t *srv,
                                                          rail_mesh_pki_t *pki,
                                                          rail_mesh_cluster_t *cluster,
                                                          const char *bind_ip,
                                                          uint16_t port,
                                                          uint32_t max_conns,
                                                          rail_mesh_handler_fn handler,
                                                          void *user_ctx);

/**
 * rail_mesh_server_drain - Mark node DRAINING, stop accepting new connections, and wait for inflight RPCs.
 *
 * Preconditions: @srv started via rail_mesh_server_start().
 * Invariants: Bounded by @drain_timeout_ms; responses piggyback RAIL_RPC_FLAG_DRAINING to steer Edge peers away.
 */
RAIL_DEF void                      rail_mesh_server_drain(rail_mesh_server_t *srv,
                                                          uint32_t drain_timeout_ms);

/**
 * rail_mesh_server_stop - Drain, terminate accept/connection threads, close listener, and free startup slab.
 *
 * Preconditions: @srv started via rail_mesh_server_start().
 * Invariants: Joins all active threads cleanly before freeing slab_mem (ASan/UBSan leak-free).
 */
RAIL_DEF void                      rail_mesh_server_stop(rail_mesh_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* RAIL_MESH_H */

/* ========================================================================= */
/*                         IMPLEMENTATION SECTION                            */
/* ========================================================================= */
#ifdef RAIL_MESH_IMPLEMENTATION
#ifndef RAIL_MESH_IMPL_DONE
#define RAIL_MESH_IMPL_DONE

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
  #include <direct.h>
  typedef SOCKET rail_mesh__sock_t;
  typedef int    rail_mesh__socklen_t;
  #define RAIL_MESH__BAD_SOCK INVALID_SOCKET
#else
  #include <unistd.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <signal.h>
  #include <poll.h>
  #include <time.h>
  #include <netdb.h>
  #include <sys/stat.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  typedef int       rail_mesh__sock_t;
  typedef socklen_t rail_mesh__socklen_t;
  #define RAIL_MESH__BAD_SOCK (-1)
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>

#define RAIL_MESH__SLOT_NONE 0xFFu

/* Portable CPU pause hint for RCU grace-period wait loops */
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
  #define RAIL_MESH__CPU_RELAX() __asm__ __volatile__("pause" : : : "memory")
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define RAIL_MESH__CPU_RELAX() __asm__ __volatile__("yield" : : : "memory")
#else
  #define RAIL_MESH__CPU_RELAX() ((void)0)
#endif

static _Atomic(uint32_t) rail_mesh__rcu_next_stripe = 0u;
static _Thread_local uint32_t rail_mesh__rcu_tls_stripe = 0xFFFFFFFFu;

static inline uint32_t rail_mesh__tls_rcu_stripe(void)
{
    uint32_t s = rail_mesh__rcu_tls_stripe;
    if (RAIL_UNLIKELY(s == 0xFFFFFFFFu)) {
        s = atomic_fetch_add_explicit(&rail_mesh__rcu_next_stripe, 1u, memory_order_relaxed) &
            (RAIL_MESH_RCU_STRIPES - 1u);
        rail_mesh__rcu_tls_stripe = s;
    }
    return s;
}

/* ALPN wire format: length-prefixed "rail-mesh/1" */
static const unsigned char rail_mesh__alpn_wire[] = {
    11, 'r', 'a', 'i', 'l', '-', 'm', 'e', 's', 'h', '/', '1'
};

static inline uint64_t rail_mesh__cycles_delta(uint64_t start_cyc)
{
    uint64_t now = rail_cycles_now();
    return (now >= start_cyc) ? (now - start_cyc) : 0u;
}

static inline intptr_t rail_mesh__sock_to_handle(rail_mesh__sock_t s)
{
    return (s == RAIL_MESH__BAD_SOCK) ? (intptr_t)(-1) : (intptr_t)s;
}

static inline rail_mesh__sock_t rail_mesh__handle_to_sock(intptr_t h)
{
    return (h < 0) ? RAIL_MESH__BAD_SOCK : (rail_mesh__sock_t)h;
}

static void rail_mesh__sock_close(rail_mesh__sock_t s)
{
    if (s == RAIL_MESH__BAD_SOCK) return;
#if defined(_WIN32)
    (void)closesocket(s);
#else
    (void)close(s);
#endif
}

static bool rail_mesh__sock_set_nonblock(rail_mesh__sock_t s)
{
#if defined(_WIN32)
    u_long mode = 1u;
    return ioctlsocket(s, (long)FIONBIO, &mode) == 0;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return false;
    return fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static void rail_mesh__sock_tune(rail_mesh__sock_t s)
{
    int one    = 1;
    int buf_sz = 262144;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY,
                     (const char *)&one, (rail_mesh__socklen_t)sizeof(one));
    (void)setsockopt(s, SOL_SOCKET, SO_KEEPALIVE,
                     (const char *)&one, (rail_mesh__socklen_t)sizeof(one));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF,
                     (const char *)&buf_sz, (rail_mesh__socklen_t)sizeof(buf_sz));
    (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF,
                     (const char *)&buf_sz, (rail_mesh__socklen_t)sizeof(buf_sz));
#if defined(_WIN32)
    {
        /* Enable Windows SIO_LOOPBACK_FAST_PATH when available (no-op on Win11 where default) */
        DWORD ret_bytes = 0u;
        int   fp_on     = 1;
        (void)WSAIoctl(s, (DWORD)_WSAIOW(IOC_VENDOR, 16), &fp_on, (DWORD)sizeof(fp_on),
                       NULL, 0u, &ret_bytes, NULL, NULL);
    }
#else
  #ifdef TCP_QUICKACK
    (void)setsockopt(s, IPPROTO_TCP, TCP_QUICKACK,
                     (const char *)&one, (rail_mesh__socklen_t)sizeof(one));
  #endif
  #ifdef SO_BUSY_POLL
    {
        int busy_us = 50;
        (void)setsockopt(s, SOL_SOCKET, SO_BUSY_POLL,
                         (const char *)&busy_us, (rail_mesh__socklen_t)sizeof(busy_us));
    }
  #endif
#endif
}

/**
 * rail_mesh__sock_wait - Poll one socket for read/write readiness with bounded timeout.
 *
 * Preconditions: @want_bits uses bit 0 = READ, bit 1 = WRITE.
 * Return: >0 when ready, 0 on timeout, <0 on fatal poll error (retries EINTR on POSIX).
 */
static int rail_mesh__sock_wait(rail_mesh__sock_t s, uint8_t want_bits, int timeout_ms)
{
    if (s == RAIL_MESH__BAD_SOCK) return -1;
#if defined(_WIN32)
    WSAPOLLFD pfd;
    pfd.fd      = s;
    pfd.events  = 0;
    pfd.revents = 0;
    if (want_bits & 1u) pfd.events = (SHORT)(pfd.events | POLLRDNORM);
    if (want_bits & 2u) pfd.events = (SHORT)(pfd.events | POLLWRNORM);
    return WSAPoll(&pfd, 1UL, timeout_ms);
#else
    struct pollfd pfd;
    pfd.fd      = s;
    pfd.events  = 0;
    pfd.revents = 0;
    if (want_bits & 1u) pfd.events = (short)(pfd.events | POLLIN);
    if (want_bits & 2u) pfd.events = (short)(pfd.events | POLLOUT);
    for (;;) {
        int r = poll(&pfd, (nfds_t)1u, timeout_ms);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
#endif
}

/**
 * rail_mesh__sock_wait2 - Poll up to two sockets for read/write readiness in one syscall.
 *
 * Preconditions: @want0/@want1 use bit 0 = READ, bit 1 = WRITE (0 skips that FD).
 * Return: >0 when >=1 socket ready, 0 on timeout, <0 on fatal error.
 */
static int rail_mesh__sock_wait2(rail_mesh__sock_t s0, uint8_t want0,
                                 rail_mesh__sock_t s1, uint8_t want1,
                                 int timeout_ms,
                                 bool *out_r0, bool *out_r1)
{
    int idx0 = -1, idx1 = -1;
#if defined(_WIN32)
    WSAPOLLFD pfds[2];
    ULONG     nfds = 0u;
    int       rc;
#else
    struct pollfd pfds[2];
    nfds_t        nfds = 0u;
    int           rc;
#endif
    if (out_r0) *out_r0 = false;
    if (out_r1) *out_r1 = false;

    if (s0 != RAIL_MESH__BAD_SOCK && want0 != 0u) {
        idx0 = (int)nfds;
        pfds[nfds].fd      = s0;
        pfds[nfds].events  = 0;
        pfds[nfds].revents = 0;
#if defined(_WIN32)
        if (want0 & 1u) pfds[nfds].events = (SHORT)(pfds[nfds].events | POLLRDNORM);
        if (want0 & 2u) pfds[nfds].events = (SHORT)(pfds[nfds].events | POLLWRNORM);
#else
        if (want0 & 1u) pfds[nfds].events = (short)(pfds[nfds].events | POLLIN);
        if (want0 & 2u) pfds[nfds].events = (short)(pfds[nfds].events | POLLOUT);
#endif
        nfds++;
    }
    if (s1 != RAIL_MESH__BAD_SOCK && want1 != 0u) {
        idx1 = (int)nfds;
        pfds[nfds].fd      = s1;
        pfds[nfds].events  = 0;
        pfds[nfds].revents = 0;
#if defined(_WIN32)
        if (want1 & 1u) pfds[nfds].events = (SHORT)(pfds[nfds].events | POLLRDNORM);
        if (want1 & 2u) pfds[nfds].events = (SHORT)(pfds[nfds].events | POLLWRNORM);
#else
        if (want1 & 1u) pfds[nfds].events = (short)(pfds[nfds].events | POLLIN);
        if (want1 & 2u) pfds[nfds].events = (short)(pfds[nfds].events | POLLOUT);
#endif
        nfds++;
    }
    if (nfds == 0u) return -1;

#if defined(_WIN32)
    rc = WSAPoll(pfds, nfds, timeout_ms);
#else
    for (;;) {
        rc = poll(pfds, nfds, timeout_ms);
        if (rc < 0 && errno == EINTR) continue;
        break;
    }
#endif
    if (rc > 0) {
        if (idx0 >= 0 && pfds[idx0].revents != 0 && out_r0) *out_r0 = true;
        if (idx1 >= 0 && pfds[idx1].revents != 0 && out_r1) *out_r1 = true;
    }
    return rc;
}

static inline rail_err_t rail_mesh__wire_status_to_err(uint16_t status_code)
{
    int neg;
    if (status_code == 0u) return RAIL_OK;
    if (status_code > (uint16_t)(-RAIL_ERR_FENCED)) return RAIL_ERR_IO;
    neg = -(int)status_code;
    return (rail_err_t)neg;
}

static int rail_mesh__remaining_ms(uint64_t deadline_ns, int cap_ms)
{
    uint64_t now = rail_ns_now();
    uint64_t rem_ms;
    if (now >= deadline_ns) return 0;
    rem_ms = (deadline_ns - now) / UINT64_C(1000000);
    if (rem_ms == 0u) rem_ms = 1u;
    if (cap_ms > 0 && rem_ms > (uint64_t)cap_ms) return cap_ms;
    return (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
}

/* Safe Win64 SOCKET -> OpenSSL int BIO attachment (zero -Wconversion warnings) */
static bool rail_mesh__attach_ssl_socket(SSL *ssl, rail_mesh__sock_t sock)
{
    BIO *bio;
    if (!ssl || sock == RAIL_MESH__BAD_SOCK) return false;
#if defined(_WIN32)
    if (sock > (rail_mesh__sock_t)INT_MAX) return false;
#endif
    bio = BIO_new_socket((int)sock, BIO_NOCLOSE);
    if (!bio) return false;
    SSL_set_bio(ssl, bio, bio);
    return true;
}

/* Graceful TLS 1.3 close_notify + quiet-shutdown fallback so SSL_free() never
   poisons cached TLS 1.3 session tickets as not_resumable! */
static void rail_mesh__ssl_close_clean(SSL *ssl)
{
    if (!ssl) return;
    if (SSL_shutdown(ssl) == 0) {
        SSL_set_quiet_shutdown(ssl, 1);
        (void)SSL_shutdown(ssl);
    } else {
        SSL_set_quiet_shutdown(ssl, 1);
    }
    SSL_free(ssl);
}

/* ---- Network Init & String Helpers ---- */

RAIL_DEF rail_err_t rail_mesh_net_init(void)
{
#if defined(_WIN32)
    /* Winsock counts successful starts. A separate counter would let a
     * concurrent caller return before the first startup has completed. */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return RAIL_ERR_IO;
#else
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return RAIL_ERR_IO;
#endif
    return RAIL_OK;
}

RAIL_DEF void rail_mesh_net_cleanup(void)
{
#if defined(_WIN32)
    (void)WSACleanup();
#endif
}

RAIL_DEF const char *rail_mesh_role_str(rail_mesh_role_t role)
{
    switch (role) {
        case RAIL_ROLE_EDGE:    return "edge";
        case RAIL_ROLE_SHARD:   return "shard";
        case RAIL_ROLE_PAYMENT: return "payment";
        case RAIL_ROLE_CLUSTER: return "cluster";
    }
    return "unknown";
}

RAIL_DEF const char *rail_mesh_node_state_str(rail_node_state_t state)
{
    switch (state) {
        case RAIL_NODE_ALIVE:    return "ALIVE";
        case RAIL_NODE_SUSPECT:  return "SUSPECT";
        case RAIL_NODE_DRAINING: return "DRAINING";
        case RAIL_NODE_DEAD:     return "DEAD";
    }
    return "UNKNOWN";
}

RAIL_DEF const char *rail_mesh_uk_dc_code(uint8_t az_id)
{
    static const char *const k_uk_dcs[8] = {
        "LON-E", "LON-W", "MAN", "BHX", "BRS", "EDB", "LDS", "NCL"
    };
    return (az_id < 8u) ? k_uk_dcs[az_id] : "UK-DC";
}

/* ========================================================================= */
/* SPIFFE URI PARSING & ZERO-TRUST ROLE/OPCODE RBAC                          */
/* ========================================================================= */

RAIL_DEF bool rail_mesh_spiffe_parse(const char *uri,
                                     char *out_cell, size_t cell_cap,
                                     rail_mesh_role_t *out_role,
                                     char *out_node, size_t node_cap)
{
    static const char prefix[] = "spiffe://rail.uk/cell/";
    const char *p, *role_tag, *node_tag;
    size_t cell_len, role_len, node_len;
    rail_mesh_role_t role;

    if (!uri) return false;
    if (strncmp(uri, prefix, sizeof(prefix) - 1u) != 0) return false;
    p = uri + (sizeof(prefix) - 1u);

    role_tag = strstr(p, "/role/");
    if (!role_tag || role_tag == p) return false;
    cell_len = (size_t)(role_tag - p);

    role_tag += 6u; /* skip "/role/" */
    node_tag = strstr(role_tag, "/node/");
    if (!node_tag || node_tag == role_tag) return false;
    role_len = (size_t)(node_tag - role_tag);

    node_tag += 6u; /* skip "/node/" */
    node_len = strlen(node_tag);
    if (node_len == 0u || memchr(p, '/', cell_len) || strchr(node_tag, '/')) return false;
    if ((out_cell && cell_len >= cell_cap) || (out_node && node_len >= node_cap)) return false;

    /* Validate the whole identity even when the caller needs just one field. */
    if (role_len == 4u && memcmp(role_tag, "edge", 4u) == 0) {
        role = RAIL_ROLE_EDGE;
    } else if (role_len == 5u && memcmp(role_tag, "shard", 5u) == 0) {
        role = RAIL_ROLE_SHARD;
    } else if (role_len == 7u && memcmp(role_tag, "payment", 7u) == 0) {
        role = RAIL_ROLE_PAYMENT;
    } else if (role_len == 7u && memcmp(role_tag, "cluster", 7u) == 0) {
        role = RAIL_ROLE_CLUSTER;
    } else {
        return false;
    }

    if (out_role) *out_role = role;
    if (out_cell) {
        memcpy(out_cell, p, cell_len);
        out_cell[cell_len] = '\0';
    }
    if (out_node) {
        memcpy(out_node, node_tag, node_len);
        out_node[node_len] = '\0';
    }
    return true;
}

RAIL_DEF bool rail_mesh_authorize_op(rail_mesh_role_t caller_role,
                                     rail_mesh_role_t target_role,
                                     uint16_t opcode)
{
    uint16_t grp = (uint16_t)(opcode & 0xFF00u);

    /* Control plane (SWIM gossip / ping / drain) allowed between any valid mesh peers */
    if (grp == 0x0000u || opcode == RAIL_RPC_OP_CLUSTER_METRICS) return true;
    /* Single-process cluster test role may invoke any plane */
    if (caller_role == RAIL_ROLE_CLUSTER || target_role == RAIL_ROLE_CLUSTER) return true;

    if (target_role == RAIL_ROLE_SHARD) {
        if (caller_role == RAIL_ROLE_EDGE) {
            return (grp == 0x0100u || grp == 0x0200u || grp == 0x0400u ||
                    opcode == RAIL_RPC_OP_OPERATOR_SUMMARY ||
                    opcode == RAIL_RPC_OP_OPERATOR_TXNS ||
                    opcode == RAIL_RPC_OP_OPERATOR_METRICS);
        }
        if (caller_role == RAIL_ROLE_SHARD) {
            return (opcode == RAIL_RPC_OP_SHRED_NOTIFY || grp == 0x0100u || grp == 0x0200u);
        }
        if (caller_role == RAIL_ROLE_PAYMENT) {
            return (opcode == RAIL_RPC_OP_HOTLIST_DELTA || opcode == RAIL_RPC_OP_SHRED_NOTIFY);
        }
        return false;
    }

    if (target_role == RAIL_ROLE_PAYMENT) {
        if (caller_role == RAIL_ROLE_EDGE) {
            return (grp == 0x0300u);
        }
        if (caller_role == RAIL_ROLE_SHARD) {
            return (opcode == RAIL_RPC_OP_PSP_AUTHORIZE ||
                    opcode == RAIL_RPC_OP_PSP_CAPTURE ||
                    opcode == RAIL_RPC_OP_PSP_CONFIRM_3DS ||
                    opcode == RAIL_RPC_OP_LEDGER_POST ||
                    opcode == RAIL_RPC_OP_TOC_SETTLEMENT);
        }
        return false;
    }

    if (target_role == RAIL_ROLE_EDGE) {
        return (opcode == RAIL_RPC_OP_SHRED_NOTIFY || opcode == RAIL_RPC_OP_HOTLIST_DELTA);
    }

    return false;
}

static bool rail_mesh__extract_peer_spiffe(const SSL *ssl, char *out_uri, size_t out_cap)
{
    X509          *peer = NULL;
    GENERAL_NAMES *gens = NULL;
    bool           ok   = false;
    int            cnt, i;

    if (!ssl || !out_uri || out_cap < 16u) return false;
    out_uri[0] = '\0';

    peer = SSL_get1_peer_certificate(ssl);
    if (!peer) return false;

    gens = (GENERAL_NAMES *)X509_get_ext_d2i(peer, NID_subject_alt_name, NULL, NULL);
    if (!gens) goto cleanup;

    cnt = sk_GENERAL_NAME_num(gens);
    for (i = 0; i < cnt; i++) {
        const GENERAL_NAME *gn = sk_GENERAL_NAME_value(gens, i);
        if (gn && gn->type == GEN_URI && gn->d.uniformResourceIdentifier) {
            const unsigned char *data = ASN1_STRING_get0_data(gn->d.uniformResourceIdentifier);
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x40100000L
            size_t               len  = ASN1_STRING_get_length(gn->d.uniformResourceIdentifier);
#else
            int                  ilen = ASN1_STRING_length(gn->d.uniformResourceIdentifier);
            size_t               len  = (ilen > 0) ? (size_t)ilen : 0u;
#endif
            if (len > 9u && len < out_cap && memcmp(data, "spiffe://", 9u) == 0) {
                memcpy(out_uri, data, len);
                out_uri[len] = '\0';
                ok = true;
                break;
            }
        }
    }

cleanup:
    if (gens) GENERAL_NAMES_free(gens);
    if (peer) X509_free(peer);
    return ok;
}

/* ========================================================================= */
/* OPENSSL 3.6.4 PROGRAMMATIC 3-MODE X.509 PKI & TLS 1.3 CONTEXT BUILDER     */
/* ========================================================================= */

static int rail_mesh__alpn_select_cb(SSL *ssl,
                                     const unsigned char **out,
                                     unsigned char *outlen,
                                     const unsigned char *in,
                                     unsigned int inlen,
                                     void *arg)
{
    unsigned char *selected = NULL;
    unsigned char  sel_len  = 0u;
    (void)ssl;
    (void)arg;
    if (SSL_select_next_proto(&selected, &sel_len,
                              rail_mesh__alpn_wire, (unsigned int)sizeof(rail_mesh__alpn_wire),
                              in, inlen) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    *out    = selected;
    *outlen = sel_len;
    return SSL_TLSEXT_ERR_OK;
}

/* Session ticket capture callback: stores owned SSL_SESSION* on per-peer pool bucket (zero globals!) */
static int rail_mesh__client_new_session_cb(SSL *ssl, SSL_SESSION *sess)
{
    rail_mesh_pool_peer_t *bucket = (rail_mesh_pool_peer_t *)SSL_get_app_data(ssl);
    if (!bucket || !sess) return 0;
    rail_mutex_lock(&bucket->ticket_lock);
    if (bucket->ticket) {
        SSL_SESSION_free((SSL_SESSION *)bucket->ticket);
    }
    bucket->ticket = sess;
    rail_mutex_unlock(&bucket->ticket_lock);
    return 1; /* CRITICAL OpenSSL 3.6.4 invariant: return 1 to take ownership directly */
}

static bool rail_mesh__add_x509_ext(X509 *cert, X509 *issuer, int nid, const char *val)
{
    X509V3_CTX      vctx;
    X509_EXTENSION *ext;
    int             ok;
    X509V3_set_ctx_nodb(&vctx);
    X509V3_set_ctx(&vctx, issuer ? issuer : cert, cert, NULL, NULL, 0);
    ext = X509V3_EXT_nconf_nid(NULL, &vctx, nid, val);
    if (!ext) return false;
    ok = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return ok == 1;
}

/* Mode 1: Deterministic cross-process Ed25519 dev-seed Root CA (HKDF-SHA256) */
static rail_err_t rail_mesh__gen_seed_ca(const char *secret, const char *cell_name,
                                         EVP_PKEY **out_key, X509 **out_cert)
{
    static const uint8_t salt[] = "rail-mtls-ca-v1";
    uint8_t              seed[32];
    EVP_PKEY            *pkey = NULL;
    X509                *cert = NULL;
    X509_NAME           *name = NULL;
    ASN1_TIME           *t_nb = NULL;
    ASN1_TIME           *t_na = NULL;
    rail_err_t           err  = RAIL_ERR_CRYPTO;

    err = rail_hkdf_sha256(salt, sizeof(salt) - 1u,
                           (const uint8_t *)secret, strlen(secret),
                           (const uint8_t *)cell_name, strlen(cell_name),
                           seed, sizeof(seed));
    if (err != RAIL_OK) goto cleanup;

    err = RAIL_ERR_CRYPTO;
    pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, sizeof(seed));
    if (!pkey) goto cleanup;

    cert = X509_new();
    if (!cert || !X509_set_version(cert, 2L)) goto cleanup;
    if (!ASN1_INTEGER_set(X509_get_serialNumber(cert), 1L)) goto cleanup;

    t_nb = ASN1_TIME_new();
    t_na = ASN1_TIME_new();
    if (!t_nb || !t_na) goto cleanup;
    if (!ASN1_TIME_set_string_X509(t_nb, "20250101000000Z")) goto cleanup;
    if (!ASN1_TIME_set_string_X509(t_na, "20350101000000Z")) goto cleanup;
    if (!X509_set1_notBefore(cert, t_nb) || !X509_set1_notAfter(cert, t_na)) goto cleanup;

    if (!X509_set_pubkey(cert, pkey)) goto cleanup;
    name = X509_NAME_new();
    if (!name) goto cleanup;
    if (!X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                                    (const unsigned char *)"UK-Rail-Mesh", -1, -1, 0)) goto cleanup;
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    (const unsigned char *)"rail.uk Ephemeral Dev Root CA", -1, -1, 0)) goto cleanup;
    if (!X509_set_subject_name(cert, name) || !X509_set_issuer_name(cert, name)) goto cleanup;

    if (!rail_mesh__add_x509_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, cert, NID_subject_key_identifier, "hash")) goto cleanup;

    /* Ed25519 signs with digest == NULL */
    if (X509_sign(cert, pkey, NULL) <= 0) goto cleanup;

    *out_key  = pkey; pkey = NULL;
    *out_cert = cert; cert = NULL;
    err = RAIL_OK;

cleanup:
    rail_secure_zero(seed, sizeof(seed));
    if (name) X509_NAME_free(name);
    if (t_nb) ASN1_TIME_free(t_nb);
    if (t_na) ASN1_TIME_free(t_na);
    if (cert) X509_free(cert);
    if (pkey) EVP_PKEY_free(pkey);
    return err;
}

/* Generate fresh CSPRNG ECDSA P-256 Root CA for RAIL_PKI_AUTO_DIR */
static rail_err_t rail_mesh__gen_random_p256_ca(EVP_PKEY **out_key, X509 **out_cert)
{
    EVP_PKEY     *pkey = NULL;
    X509         *cert = NULL;
    X509_NAME    *name = NULL;
    ASN1_INTEGER *ser  = NULL;
    BIGNUM       *bn   = NULL;
    unsigned char rser[16];
    rail_err_t    err  = RAIL_ERR_CRYPTO;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!pkey) goto cleanup;

    cert = X509_new();
    if (!cert || !X509_set_version(cert, 2L)) goto cleanup;
    if (RAND_bytes(rser, (int)sizeof(rser)) != 1) goto cleanup;
    rser[0] &= 0x7Fu;
    bn = BN_bin2bn(rser, (int)sizeof(rser), NULL);
    if (!bn) goto cleanup;
    ser = BN_to_ASN1_INTEGER(bn, NULL);
    if (!ser || !X509_set_serialNumber(cert, ser)) goto cleanup;

    if (!X509_gmtime_adj(X509_getm_notBefore(cert), -300L)) goto cleanup;
    if (!X509_gmtime_adj(X509_getm_notAfter(cert), 86400L * 365L)) goto cleanup;
    if (!X509_set_pubkey(cert, pkey)) goto cleanup;

    name = X509_NAME_new();
    if (!name) goto cleanup;
    if (!X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                                    (const unsigned char *)"UK-Rail-Mesh", -1, -1, 0)) goto cleanup;
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    (const unsigned char *)"rail.uk Auto-Dir Root CA", -1, -1, 0)) goto cleanup;
    if (!X509_set_subject_name(cert, name) || !X509_set_issuer_name(cert, name)) goto cleanup;

    if (!rail_mesh__add_x509_ext(cert, cert, NID_basic_constraints, "critical,CA:TRUE,pathlen:0")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, cert, NID_key_usage, "critical,keyCertSign,cRLSign")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, cert, NID_subject_key_identifier, "hash")) goto cleanup;

    if (X509_sign(cert, pkey, EVP_sha256()) <= 0) goto cleanup;

    *out_key  = pkey; pkey = NULL;
    *out_cert = cert; cert = NULL;
    err = RAIL_OK;

cleanup:
    if (name) X509_NAME_free(name);
    if (ser)  ASN1_INTEGER_free(ser);
    if (bn)   BN_free(bn);
    if (cert) X509_free(cert);
    if (pkey) EVP_PKEY_free(pkey);
    return err;
}

static bool rail_mesh__try_lockfile(const char *lock_path)
{
#if defined(_WIN32)
    HANDLE h = CreateFileA(lock_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
#else
    int fd = open(lock_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) return false;
    (void)close(fd);
    return true;
#endif
}

static rail_err_t rail_mesh__load_pem_ca(const char *crt_path, const char *key_path,
                                         EVP_PKEY **out_key, X509 **out_cert)
{
    FILE     *fp_crt = NULL;
    FILE     *fp_key = NULL;
    X509     *cert   = NULL;
    EVP_PKEY *pkey   = NULL;
    rail_err_t err   = RAIL_ERR_IO;

    fp_crt = fopen(crt_path, "rb");
    if (!fp_crt) goto cleanup;
    cert = PEM_read_X509(fp_crt, NULL, NULL, NULL);
    if (!cert) { err = RAIL_ERR_CRYPTO; goto cleanup; }

    if (key_path && out_key) {
        fp_key = fopen(key_path, "rb");
        if (!fp_key) goto cleanup;
        pkey = PEM_read_PrivateKey(fp_key, NULL, NULL, NULL);
        if (!pkey) { err = RAIL_ERR_CRYPTO; goto cleanup; }
        *out_key = pkey; pkey = NULL;
    }

    *out_cert = cert; cert = NULL;
    err = RAIL_OK;

cleanup:
    if (fp_crt) fclose(fp_crt);
    if (fp_key) fclose(fp_key);
    if (cert)   X509_free(cert);
    if (pkey)   EVP_PKEY_free(pkey);
    return err;
}

static bool rail_mesh__atomic_replace_file(const char *src_tmp, const char *dst_path)
{
#if defined(_WIN32)
    return MoveFileExA(src_tmp, dst_path,
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
    return rename(src_tmp, dst_path) == 0;
#endif
}

/* Reap a stale lockfile left behind by a crashed bootstrapping process (older than stale_sec) */
static void rail_mesh__try_reap_stale_lockfile(const char *lock_path, uint64_t stale_sec)
{
#if defined(_WIN32)
    WIN32_FILE_ATTRIBUTE_DATA fad;
    FILETIME                  now_ft;
    uint64_t                  ft_mod, ft_now;
    if (!GetFileAttributesExA(lock_path, GetFileExInfoStandard, &fad)) return;
    GetSystemTimeAsFileTime(&now_ft);
    ft_mod = ((uint64_t)fad.ftLastWriteTime.dwHighDateTime << 32u) |
             (uint64_t)fad.ftLastWriteTime.dwLowDateTime;
    ft_now = ((uint64_t)now_ft.dwHighDateTime << 32u) |
             (uint64_t)now_ft.dwLowDateTime;
    if (ft_now > ft_mod && (ft_now - ft_mod) > stale_sec * UINT64_C(10000000)) {
        (void)DeleteFileA(lock_path);
    }
#else
    struct stat st;
    time_t      now_s;
    if (stat(lock_path, &st) != 0) return;
    now_s = time(NULL);
    if (now_s > st.st_mtime && (uint64_t)(now_s - st.st_mtime) > stale_sec) {
        (void)unlink(lock_path);
    }
#endif
}

static rail_err_t rail_mesh__init_auto_dir_ca(const char *dir, EVP_PKEY **out_key, X509 **out_cert)
{
    char crt_path[256], key_path[256], lock_path[256], crt_tmp[256], key_tmp[256];
    int  n1, n2, n3, n4, n5, attempt;
    bool got_lock;

    if (!dir || dir[0] == '\0') return RAIL_ERR_INVALID;
#if defined(_WIN32)
    (void)_mkdir(dir);
#else
    (void)mkdir(dir, 0700);
#endif
    n1 = snprintf(crt_path,  sizeof(crt_path),  "%s/ca.crt",     dir);
    n2 = snprintf(key_path,  sizeof(key_path),  "%s/ca.key",     dir);
    n3 = snprintf(lock_path, sizeof(lock_path), "%s/ca.lock",    dir);
    n4 = snprintf(crt_tmp,   sizeof(crt_tmp),   "%s/ca.crt.tmp", dir);
    n5 = snprintf(key_tmp,   sizeof(key_tmp),   "%s/ca.key.tmp", dir);
    if (n1 <= 0 || n2 <= 0 || n3 <= 0 || n4 <= 0 || n5 <= 0 ||
        (size_t)n1 >= sizeof(crt_path) || (size_t)n2 >= sizeof(key_path) ||
        (size_t)n3 >= sizeof(lock_path) || (size_t)n4 >= sizeof(crt_tmp) ||
        (size_t)n5 >= sizeof(key_tmp)) {
        return RAIL_ERR_INVALID;
    }

    if (rail_mesh__load_pem_ca(crt_path, key_path, out_key, out_cert) == RAIL_OK) {
        return RAIL_OK;
    }

    got_lock = rail_mesh__try_lockfile(lock_path);
    if (!got_lock) {
        rail_mesh__try_reap_stale_lockfile(lock_path, 15u);
        got_lock = rail_mesh__try_lockfile(lock_path);
    }

    if (got_lock) {
        EVP_PKEY  *pkey = NULL;
        X509      *cert = NULL;
        FILE      *fk   = NULL;
        FILE      *fc   = NULL;
        rail_err_t err;

        /* Re-check after acquiring lock in case a peer just finished writing ca.crt/ca.key */
        if (rail_mesh__load_pem_ca(crt_path, key_path, out_key, out_cert) == RAIL_OK) {
            (void)remove(lock_path);
            return RAIL_OK;
        }

        err = rail_mesh__gen_random_p256_ca(&pkey, &cert);
        if (err == RAIL_OK) {
            fk = fopen(key_tmp, "wb");
            fc = fopen(crt_tmp, "wb");
            if (!fk || !fc ||
                PEM_write_PrivateKey(fk, pkey, NULL, NULL, 0, NULL, NULL) != 1 ||
                PEM_write_X509(fc, cert) != 1) {
                err = RAIL_ERR_IO;
            }
            if (fk) fclose(fk);
            if (fc) fclose(fc);
#if !defined(_WIN32)
            (void)chmod(key_tmp, 0600);
#endif
            if (err == RAIL_OK) {
                if (!rail_mesh__atomic_replace_file(key_tmp, key_path) ||
                    !rail_mesh__atomic_replace_file(crt_tmp, crt_path)) {
                    err = RAIL_ERR_IO;
                }
            }
            if (err != RAIL_OK) {
                (void)remove(key_tmp);
                (void)remove(crt_tmp);
            }
        }
        (void)remove(lock_path);
        if (err == RAIL_OK) {
            *out_key  = pkey;
            *out_cert = cert;
            return RAIL_OK;
        }
        if (cert) X509_free(cert);
        if (pkey) EVP_PKEY_free(pkey);
        return err;
    }

    /* Lost race to another bootstrapping OS process: wait briefly for CA files */
    for (attempt = 0; attempt < 200; attempt++) {
        rail_sleep_ms(10u);
        if (rail_mesh__load_pem_ca(crt_path, key_path, out_key, out_cert) == RAIL_OK) {
            return RAIL_OK;
        }
    }
    return RAIL_ERR_TIMEOUT;
}

/* Generate fresh CSPRNG ECDSA P-256 node leaf cert carrying SPIFFE URI SAN */
static rail_err_t rail_mesh__gen_leaf_cert(EVP_PKEY *ca_key, X509 *ca_cert, bool ca_is_ed25519,
                                           const char *cn, const char *spiffe_uri,
                                           const char *bind_ip,
                                           EVP_PKEY **out_key, X509 **out_cert)
{
    EVP_PKEY     *leaf_key = NULL;
    X509         *cert     = NULL;
    X509_NAME    *subj     = NULL;
    ASN1_INTEGER *serial   = NULL;
    BIGNUM       *bn       = NULL;
    unsigned char rand_ser[16];
    char          san[256];
    int           n;
    rail_err_t    err      = RAIL_ERR_CRYPTO;

    leaf_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!leaf_key) goto cleanup;

    cert = X509_new();
    if (!cert || !X509_set_version(cert, 2L)) goto cleanup;

    if (RAND_bytes(rand_ser, (int)sizeof(rand_ser)) != 1) goto cleanup;
    rand_ser[0] &= 0x7Fu;
    bn = BN_bin2bn(rand_ser, (int)sizeof(rand_ser), NULL);
    if (!bn) goto cleanup;
    serial = BN_to_ASN1_INTEGER(bn, NULL);
    if (!serial || !X509_set_serialNumber(cert, serial)) goto cleanup;

    if (!X509_gmtime_adj(X509_getm_notBefore(cert), -300L)) goto cleanup;
    if (!X509_gmtime_adj(X509_getm_notAfter(cert), 86400L)) goto cleanup;
    if (!X509_set_pubkey(cert, leaf_key)) goto cleanup;

    subj = X509_NAME_new();
    if (!subj) goto cleanup;
    if (!X509_NAME_add_entry_by_txt(subj, "O", MBSTRING_ASC,
                                    (const unsigned char *)"UK-Rail-Mesh", -1, -1, 0)) goto cleanup;
    if (!X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
                                    (const unsigned char *)cn, -1, -1, 0)) goto cleanup;
    if (!X509_set_subject_name(cert, subj)) goto cleanup;
    if (!X509_set_issuer_name(cert, X509_get_subject_name(ca_cert))) goto cleanup;

    n = snprintf(san, sizeof(san), "URI:%s,DNS:localhost,IP:%s",
                 spiffe_uri, (bind_ip && bind_ip[0]) ? bind_ip : "127.0.0.1");
    if (n <= 0 || (size_t)n >= sizeof(san)) goto cleanup;

    if (!rail_mesh__add_x509_ext(cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, ca_cert, NID_key_usage, "critical,digitalSignature")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, ca_cert, NID_ext_key_usage, "serverAuth,clientAuth")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, ca_cert, NID_subject_alt_name, san)) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, ca_cert, NID_subject_key_identifier, "hash")) goto cleanup;
    if (!rail_mesh__add_x509_ext(cert, ca_cert, NID_authority_key_identifier, "keyid:always")) goto cleanup;

    if (X509_sign(cert, ca_key, ca_is_ed25519 ? NULL : EVP_sha256()) <= 0) goto cleanup;

    *out_key  = leaf_key; leaf_key = NULL;
    *out_cert = cert;     cert     = NULL;
    err = RAIL_OK;

cleanup:
    if (subj)     X509_NAME_free(subj);
    if (serial)   ASN1_INTEGER_free(serial);
    if (bn)       BN_free(bn);
    if (cert)     X509_free(cert);
    if (leaf_key) EVP_PKEY_free(leaf_key);
    return err;
}

static SSL_CTX *rail_mesh__build_ssl_ctx(bool is_server, bool allow_0rtt,
                                         X509 *ca_cert, X509 *leaf_cert, EVP_PKEY *leaf_key)
{
    static const unsigned char sid_ctx[] = "rail-mtls-mesh-v1";
    SSL_CTX *ctx = SSL_CTX_new(is_server ? TLS_server_method() : TLS_client_method());
    if (!ctx) return NULL;

    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)) goto fail;
    if (!SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)) goto fail;
    if (!SSL_CTX_set_ciphersuites(ctx,
        "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384")) goto fail;

    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                             SSL_OP_CIPHER_SERVER_PREFERENCE);
#ifdef SSL_OP_ENABLE_KTLS
    SSL_CTX_set_options(ctx, SSL_OP_ENABLE_KTLS);
#endif

    if (!SSL_CTX_use_certificate(ctx, leaf_cert)) goto fail;
    if (!SSL_CTX_use_PrivateKey(ctx, leaf_key)) goto fail;
    if (!SSL_CTX_check_private_key(ctx)) goto fail;
    if (!X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), ca_cert)) goto fail;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_verify_depth(ctx, 2);

    if (is_server) {
        /* Mandatory for TLS 1.3 mTLS session resumption on servers with SSL_VERIFY_PEER.
           Keep default SSL_SESS_CACHE_SERVER so OpenSSL 3.x stateful 0-RTT anti-replay works! */
        if (!SSL_CTX_set_session_id_context(ctx, sid_ctx, (unsigned int)(sizeof(sid_ctx) - 1u))) goto fail;
        SSL_CTX_set_alpn_select_cb(ctx, rail_mesh__alpn_select_cb, NULL);
        if (!SSL_CTX_set_max_early_data(ctx, allow_0rtt ? 16384u : 0u)) goto fail;
        if (!SSL_CTX_set_num_tickets(ctx, 2u)) goto fail;
    } else {
        if (SSL_CTX_set_alpn_protos(ctx, rail_mesh__alpn_wire,
                                    (unsigned int)sizeof(rail_mesh__alpn_wire)) != 0) goto fail;
        if (!SSL_CTX_set_max_early_data(ctx, allow_0rtt ? 16384u : 0u)) goto fail;
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(ctx, rail_mesh__client_new_session_cb);
    }
    return ctx;

fail:
    SSL_CTX_free(ctx);
    return NULL;
}

RAIL_DEF rail_err_t rail_mesh_pki_init(rail_mesh_pki_t *pki, const rail_mesh_pki_cfg_t *cfg)
{
    const char *cell_name;
    const char *node_name;
    const char *secret;
    bool        ca_ed25519 = false;
    bool        eff_0rtt;
    X509       *ca_cert   = NULL;
    EVP_PKEY   *ca_key    = NULL;
    X509       *leaf_cert = NULL;
    EVP_PKEY   *leaf_key  = NULL;
    SSL_CTX    *cli_ctx   = NULL;
    SSL_CTX    *srv_ctx   = NULL;
    int         n;
    rail_err_t  err       = RAIL_ERR_INVALID;

    if (!pki || !cfg) return RAIL_ERR_INVALID;
    memset(pki, 0, sizeof(*pki));

    /* Security hard guard: NEVER permit DEV_SEED PKI in production! */
    if (cfg->is_prod && cfg->mode == RAIL_PKI_DEV_SEED) {
        return RAIL_ERR_DENIED;
    }

    cell_name = (cfg->cell_name && cfg->cell_name[0]) ? cfg->cell_name : "uk-lon-1";
    node_name = (cfg->node_name && cfg->node_name[0]) ? cfg->node_name : "node-01";
    secret    = (cfg->cluster_secret && cfg->cluster_secret[0])
                    ? cfg->cluster_secret : "rail-uk-ephemeral-dev-seed-2026";
    /* Payment CDE process ALWAYS hard-disables TLS 1.3 0-RTT! */
    eff_0rtt  = (cfg->role == RAIL_ROLE_PAYMENT) ? false : cfg->allow_0rtt;

    n = snprintf(pki->spiffe_uri, sizeof(pki->spiffe_uri),
                 "spiffe://rail.uk/cell/%s/role/%s/node/%s",
                 cell_name, rail_mesh_role_str(cfg->role), node_name);
    if (n <= 0 || (size_t)n >= sizeof(pki->spiffe_uri)) return RAIL_ERR_INVALID;

    n = snprintf(pki->cell_name, sizeof(pki->cell_name), "%s", cell_name);
    if (n <= 0 || (size_t)n >= sizeof(pki->cell_name)) return RAIL_ERR_INVALID;

    if (cfg->mode == RAIL_PKI_DEV_SEED) {
        ca_ed25519 = true;
        err = rail_mesh__gen_seed_ca(secret, cell_name, &ca_key, &ca_cert);
        if (err != RAIL_OK) goto cleanup;
        err = rail_mesh__gen_leaf_cert(ca_key, ca_cert, ca_ed25519, node_name,
                                       pki->spiffe_uri, cfg->bind_ip, &leaf_key, &leaf_cert);
        if (err != RAIL_OK) goto cleanup;
    } else if (cfg->mode == RAIL_PKI_AUTO_DIR) {
        ca_ed25519 = false;
        err = rail_mesh__init_auto_dir_ca(cfg->auto_dir ? cfg->auto_dir : ".rail-pki",
                                          &ca_key, &ca_cert);
        if (err != RAIL_OK) goto cleanup;
        err = rail_mesh__gen_leaf_cert(ca_key, ca_cert, ca_ed25519, node_name,
                                       pki->spiffe_uri, cfg->bind_ip, &leaf_key, &leaf_cert);
        if (err != RAIL_OK) goto cleanup;
    } else if (cfg->mode == RAIL_PKI_PEM_SPIFFE) {
        if (!cfg->ca_pem_path || !cfg->cert_pem_path || !cfg->key_pem_path) {
            err = RAIL_ERR_INVALID;
            goto cleanup;
        }
        err = rail_mesh__load_pem_ca(cfg->ca_pem_path, NULL, NULL, &ca_cert);
        if (err != RAIL_OK) goto cleanup;
        err = rail_mesh__load_pem_ca(cfg->cert_pem_path, cfg->key_pem_path, &leaf_key, &leaf_cert);
        if (err != RAIL_OK) goto cleanup;
    } else {
        err = RAIL_ERR_INVALID;
        goto cleanup;
    }

    cli_ctx = rail_mesh__build_ssl_ctx(false, eff_0rtt, ca_cert, leaf_cert, leaf_key);
    srv_ctx = rail_mesh__build_ssl_ctx(true,  eff_0rtt, ca_cert, leaf_cert, leaf_key);
    if (!cli_ctx || !srv_ctx) {
        err = RAIL_ERR_CRYPTO;
        goto cleanup;
    }

    pki->client_ctx  = cli_ctx;   cli_ctx   = NULL;
    pki->server_ctx  = srv_ctx;   srv_ctx   = NULL;
    pki->ca_cert     = ca_cert;   ca_cert   = NULL;
    pki->ca_key      = ca_key;    ca_key    = NULL;
    pki->leaf_cert   = leaf_cert; leaf_cert = NULL;
    pki->leaf_key    = leaf_key;  leaf_key  = NULL;
    pki->role        = cfg->role;
    pki->mode        = cfg->mode;
    pki->cell_id     = cfg->cell_id;
    pki->allow_0rtt  = eff_0rtt;
    pki->initialized = true;
    return RAIL_OK;

cleanup:
    if (cli_ctx)   SSL_CTX_free(cli_ctx);
    if (srv_ctx)   SSL_CTX_free(srv_ctx);
    if (leaf_cert) X509_free(leaf_cert);
    if (leaf_key)  EVP_PKEY_free(leaf_key);
    if (ca_cert)   X509_free(ca_cert);
    if (ca_key)    EVP_PKEY_free(ca_key);
    return err;
}

RAIL_DEF void rail_mesh_pki_destroy(rail_mesh_pki_t *pki)
{
    if (!pki) return;
    if (pki->client_ctx) SSL_CTX_free((SSL_CTX *)pki->client_ctx);
    if (pki->server_ctx) SSL_CTX_free((SSL_CTX *)pki->server_ctx);
    if (pki->leaf_cert)  X509_free((X509 *)pki->leaf_cert);
    if (pki->leaf_key)   EVP_PKEY_free((EVP_PKEY *)pki->leaf_key);
    if (pki->ca_cert)    X509_free((X509 *)pki->ca_cert);
    if (pki->ca_key)     EVP_PKEY_free((EVP_PKEY *)pki->ca_key);
    memset(pki, 0, sizeof(*pki));
}

/* ========================================================================= */
/* SWIM MEMBERSHIP, 128-VNODE CONSISTENT-HASH RING, P2C & CODEL/AIMD         */
/* ========================================================================= */

static int rail_mesh__vnode_cmp(const void *a, const void *b)
{
    const rail_mesh_ring_vnode_t *va = (const rail_mesh_ring_vnode_t *)a;
    const rail_mesh_ring_vnode_t *vb = (const rail_mesh_ring_vnode_t *)b;
    if (va->hash < vb->hash) return -1;
    if (va->hash > vb->hash) return  1;
    if (va->peer_idx < vb->peer_idx) return -1;
    if (va->peer_idx > vb->peer_idx) return  1;
    return 0;
}

static inline uint64_t rail_mesh__mix64(uint64_t z)
{
    z = (z ^ (z >> 30u)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27u)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31u);
}

typedef struct rail_mesh__peer_snap {
    uint32_t node_id;
    uint32_t incarnation;
    uint16_t port;
    uint8_t  az_id;
    uint8_t  role;
    uint8_t  state;
    uint8_t  weight;
    char     host[RAIL_MESH_HOST_MAX];
    char     spiffe_id[RAIL_MESH_SPIFFE_MAX];
    uint32_t queue_depth;
    uint32_t ewma_latency_us;
    uint32_t p99_latency_us;
    uint32_t ring_epoch;
    uint64_t fencing_token;
    uint64_t hotlist_version;
    uint64_t last_seen_ns;
    uint32_t missed_probes;
    uint64_t requests_routed;
    uint64_t errors_total;
} rail_mesh__peer_snap_t;

static void rail_mesh__copy_cstr(char *dst, size_t dst_cap, const char *src)
{
    size_t len;
    if (!dst || dst_cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    len = strnlen(src, dst_cap - 1u);
    if (len > 0u) memcpy(dst, src, len);
    dst[len] = '\0';
}

static void rail_mesh__peer_read_snap(const rail_mesh_peer_t *p, rail_mesh__peer_snap_t *out)
{
    memset(out, 0, sizeof(*out));
    out->node_id         = p->node_id;
    out->incarnation     = atomic_load_explicit(&p->incarnation, memory_order_relaxed);
    out->port            = atomic_load_explicit(&p->port, memory_order_relaxed);
    out->az_id           = atomic_load_explicit(&p->az_id, memory_order_relaxed);
    out->role            = atomic_load_explicit(&p->role, memory_order_relaxed);
    out->state           = atomic_load_explicit(&p->state, memory_order_relaxed);
    out->weight          = atomic_load_explicit(&p->weight, memory_order_relaxed);
    rail_mesh__copy_cstr(out->host, sizeof(out->host), p->host);
    rail_mesh__copy_cstr(out->spiffe_id, sizeof(out->spiffe_id), p->spiffe_id);
    out->queue_depth     = atomic_load_explicit(&p->queue_depth, memory_order_relaxed);
    out->ewma_latency_us = atomic_load_explicit(&p->ewma_latency_us, memory_order_relaxed);
    out->p99_latency_us  = atomic_load_explicit(&p->p99_latency_us, memory_order_relaxed);
    out->ring_epoch      = atomic_load_explicit(&p->ring_epoch, memory_order_relaxed);
    out->fencing_token   = atomic_load_explicit(&p->fencing_token, memory_order_relaxed);
    out->hotlist_version = atomic_load_explicit(&p->hotlist_version, memory_order_relaxed);
    out->last_seen_ns    = atomic_load_explicit(&p->last_seen_ns, memory_order_relaxed);
    out->missed_probes   = atomic_load_explicit(&p->missed_probes, memory_order_relaxed);
    out->requests_routed = atomic_load_explicit(&p->requests_routed, memory_order_relaxed);
    out->errors_total    = atomic_load_explicit(&p->errors_total, memory_order_relaxed);
}

static void rail_mesh__peer_write_snap(rail_mesh_peer_t *dst,
                                       const rail_mesh__peer_snap_t *src,
                                       bool is_new)
{
    /* node_id, host, and spiffe_id are written ONLY before peer_count release and remain
       strictly immutable once published -> 100% TSan data-race free for lock-free readers! */
    if (is_new) {
        dst->node_id = src->node_id;
        rail_mesh__copy_cstr(dst->host, sizeof(dst->host), src->host);
        rail_mesh__copy_cstr(dst->spiffe_id, sizeof(dst->spiffe_id), src->spiffe_id);
    }
    atomic_store_explicit(&dst->incarnation, src->incarnation, memory_order_relaxed);
    atomic_store_explicit(&dst->port, src->port, memory_order_relaxed);
    atomic_store_explicit(&dst->az_id, src->az_id, memory_order_relaxed);
    atomic_store_explicit(&dst->role, src->role, memory_order_relaxed);
    atomic_store_explicit(&dst->state, src->state, memory_order_relaxed);
    atomic_store_explicit(&dst->weight, src->weight, memory_order_relaxed);
    atomic_store_explicit(&dst->queue_depth, src->queue_depth, memory_order_relaxed);
    atomic_store_explicit(&dst->ewma_latency_us, src->ewma_latency_us, memory_order_relaxed);
    atomic_store_explicit(&dst->p99_latency_us, src->p99_latency_us, memory_order_relaxed);
    atomic_store_explicit(&dst->ring_epoch, src->ring_epoch, memory_order_relaxed);
    atomic_store_explicit(&dst->fencing_token, src->fencing_token, memory_order_relaxed);
    atomic_store_explicit(&dst->hotlist_version, src->hotlist_version, memory_order_relaxed);
    atomic_store_explicit(&dst->last_seen_ns, src->last_seen_ns, memory_order_relaxed);
    atomic_store_explicit(&dst->missed_probes, src->missed_probes, memory_order_relaxed);
    atomic_store_explicit(&dst->requests_routed, src->requests_routed, memory_order_relaxed);
    atomic_store_explicit(&dst->errors_total, src->errors_total, memory_order_relaxed);
}

static bool rail_mesh__find_peer_lockfree(const rail_mesh_cluster_t *c, uint32_t node_id,
                                          rail_mesh__peer_snap_t *out_peer)
{
    uint32_t cnt = atomic_load_explicit(&c->peer_count, memory_order_acquire);
    uint32_t i;
    if (cnt > RAIL_MESH_MAX_PEERS) cnt = RAIL_MESH_MAX_PEERS;
    for (i = 0u; i < cnt; i++) {
        if (c->peers[i].node_id == node_id) {
            if (out_peer) rail_mesh__peer_read_snap(&c->peers[i], out_peer);
            return true;
        }
    }
    return false;
}

static bool rail_mesh__spiffe_matches_peer(const rail_mesh_cluster_t *c,
                                           const char *caller_spiffe,
                                           uint32_t claimed_node_id)
{
    rail_mesh_role_t       parsed_role = RAIL_ROLE_EDGE;
    char                   caller_node[64];
    rail_mesh__peer_snap_t ps;
    bool                   has_peer;
    size_t                 len, start, k;
    uint64_t               val = 0u;

    if (!c || !caller_spiffe || claimed_node_id == 0u) return false;
    if (!rail_mesh_spiffe_parse(caller_spiffe, NULL, 0u, &parsed_role,
                                caller_node, sizeof(caller_node))) {
        return false;
    }

    has_peer = rail_mesh__find_peer_lockfree(c, claimed_node_id, &ps);
    if (has_peer) {
        if (ps.role != (uint8_t)parsed_role) return false;
        if (ps.spiffe_id[0] != '\0') {
            return strcmp(ps.spiffe_id, caller_spiffe) == 0;
        }
    }

    /* Fallback for peers registered without explicit spiffe_id: verify trailing numeric node ID */
    len = strlen(caller_node);
    if (len == 0u) return false;
    start = len;
    while (start > 0u && caller_node[start - 1u] >= '0' && caller_node[start - 1u] <= '9') {
        start--;
    }
    if (start == len) return false;
    if (start > 0u && caller_node[start - 1u] != '-' && caller_node[start - 1u] != '_') {
        return false;
    }
    for (k = start; k < len; k++) {
        val = val * 10u + (uint64_t)(caller_node[k] - '0');
        if (val > (uint64_t)UINT32_MAX) return false;
    }
    return val == (uint64_t)claimed_node_id;
}

static void rail_mesh__clear_ring_slots(uint8_t * RAIL_RESTRICT prim,
                                        uint8_t * RAIL_RESTRICT bak,
                                        size_t count)
{
    size_t i;
    for (i = 0u; i < count; i++) {
        prim[i] = (uint8_t)RAIL_MESH__SLOT_NONE;
        bak[i]  = (uint8_t)RAIL_MESH__SLOT_NONE;
    }
}

/* Wait until all 64 RCU reader stripes have drained from target_idx (0 or 1) */
static void rail_mesh__ring_wait_quiescent(const rail_mesh_cluster_t *c, uint32_t target_idx)
{
    uint32_t s;
    for (s = 0u; s < RAIL_MESH_RCU_STRIPES; s++) {
        while (atomic_load_explicit(&c->ring_readers[s].active[target_idx & 1u],
                                    memory_order_seq_cst) != 0u) {
            RAIL_MESH__CPU_RELAX();
        }
    }
}

/* Caller MUST hold c->lock. Drains RCU readers on inactive buffer before rebuilding & publishing. */
static void rail_mesh__rebuild_ring_locked(rail_mesh_cluster_t *c)
{
    uint32_t               pcnt     = atomic_load_explicit(&c->peer_count, memory_order_relaxed);
    uint32_t               next_idx = (c->active_ring_idx ^ 1u) & 1u;
    rail_mesh_ring_snap_t *next     = &c->ring_snaps[next_idx];
    uint32_t               i, v, s;
    uint32_t               vcnt = 0u;

    /* RCU grace period: guarantee zero lock-free readers remain pinned on ring_snaps[next_idx] */
    rail_mesh__ring_wait_quiescent(c, next_idx);

    if (pcnt > RAIL_MESH_MAX_PEERS) pcnt = RAIL_MESH_MAX_PEERS;
    next->ring_epoch = c->ring_epoch;
    next->peer_count = pcnt;
    /* buf_idx stays immutable after init. Readers need it before pinning. */
    next->pad0       = 0u;
    for (i = 0u; i < pcnt; i++) {
        next->peer_node_ids[i] = c->peers[i].node_id;
    }

    for (i = 0u; i < pcnt; i++) {
        const rail_mesh_peer_t *p     = &c->peers[i];
        uint8_t                 state = atomic_load_explicit(&p->state, memory_order_relaxed);
        uint8_t                 role  = atomic_load_explicit(&p->role, memory_order_relaxed);
        uint8_t                 az_id = atomic_load_explicit(&p->az_id, memory_order_relaxed);
        uint32_t                target_vnodes;
        if (state != (uint8_t)RAIL_NODE_ALIVE) continue;
        if (role != (uint8_t)RAIL_ROLE_SHARD && role != (uint8_t)RAIL_ROLE_CLUSTER) continue;
        target_vnodes = RAIL_MESH_VNODES_PER_PEER;
        for (v = 0u; v < target_vnodes && vcnt < (RAIL_MESH_MAX_PEERS * RAIL_MESH_VNODES_PER_PEER); v++) {
            uint64_t raw = (((uint64_t)p->node_id) << 32u) | (uint64_t)v;
            c->vnodes[vcnt].hash     = rail_mesh__mix64(raw ^ UINT64_C(0x5241494C4D455348));
            c->vnodes[vcnt].peer_idx = (uint16_t)i;
            c->vnodes[vcnt].az_id    = az_id;
            c->vnodes[vcnt].role     = role;
            c->vnodes[vcnt].reserved = 0u;
            vcnt++;
        }
    }

    if (vcnt > 1u) {
        qsort(c->vnodes, (size_t)vcnt, sizeof(rail_mesh_ring_vnode_t), rail_mesh__vnode_cmp);
    }

    rail_mesh__clear_ring_slots(next->slot_primary, next->slot_backup, (size_t)RAIL_MESH_RING_SLOTS);

    if (vcnt > 0u) {
        /* Populate L1-resident 4096-slot table with primary + AZ-diverse backup peer */
        for (s = 0u; s < RAIL_MESH_RING_SLOTS; s++) {
            uint64_t slot_hash = rail_mesh__mix64((uint64_t)s ^ UINT64_C(0x9E3779B97F4A7C15));
            uint32_t lo = 0u, hi = vcnt;
            uint32_t pos, step;
            uint8_t  prim_idx;
            uint8_t  prim_az;
            uint8_t  same_az_fallback = (uint8_t)RAIL_MESH__SLOT_NONE;

            while (lo < hi) {
                uint32_t mid = lo + ((hi - lo) >> 1u);
                if (c->vnodes[mid].hash < slot_hash) lo = mid + 1u;
                else hi = mid;
            }
            pos      = (lo < vcnt) ? lo : 0u;
            prim_idx = (uint8_t)c->vnodes[pos].peer_idx;
            prim_az  = c->vnodes[pos].az_id;
            next->slot_primary[s] = prim_idx;

            /* Walk clockwise to find first distinct peer, strongly preferring a different AZ */
            for (step = 1u; step < vcnt; step++) {
                uint32_t idx  = (pos + step) % vcnt;
                uint8_t  cand = (uint8_t)c->vnodes[idx].peer_idx;
                if (cand == prim_idx) continue;
                if (c->vnodes[idx].az_id != prim_az) {
                    next->slot_backup[s] = cand;
                    break;
                }
                if (same_az_fallback == (uint8_t)RAIL_MESH__SLOT_NONE) {
                    same_az_fallback = cand;
                }
            }
            if (next->slot_backup[s] == (uint8_t)RAIL_MESH__SLOT_NONE) {
                next->slot_backup[s] = same_az_fallback;
            }
        }
    }

    c->active_ring_idx = next_idx;
    atomic_store_explicit(&c->vnode_count, vcnt, memory_order_release);
    atomic_store_explicit(&c->ring_epoch_atomic, c->ring_epoch, memory_order_release);
    /* seq_cst pairs with reader's seq_cst pin before active_ring re-check (Dekker guarantee) */
    atomic_store_explicit(&c->active_ring, (const rail_mesh_ring_snap_t *)next, memory_order_seq_cst);
}

RAIL_DEF rail_err_t rail_mesh_cluster_init(rail_mesh_cluster_t *c,
                                           uint32_t self_node_id,
                                           uint8_t self_az,
                                           rail_mesh_role_t self_role,
                                           const uint8_t *psk32)
{
    if (!c) return RAIL_ERR_INVALID;
    memset(c, 0, sizeof(*c));
    if (rail_mutex_init(&c->lock) != RAIL_OK) return RAIL_ERR_IO;

    c->self_node_id = self_node_id;
    atomic_store_explicit(&c->self_incarnation, 1u, memory_order_relaxed);
    c->ring_epoch   = 1u;
    atomic_store_explicit(&c->ring_epoch_atomic, 1u, memory_order_relaxed);
    c->self_az      = self_az;
    c->self_role    = (uint8_t)self_role;
    atomic_store_explicit(&c->self_state, (uint8_t)RAIL_NODE_ALIVE, memory_order_relaxed);
    atomic_store_explicit(&c->peer_count, 0u, memory_order_relaxed);
    atomic_store_explicit(&c->vnode_count, 0u, memory_order_relaxed);

    if (psk32) {
        memcpy(c->cluster_psk, psk32, 32u);
        c->psk_enabled = 1u;
        c->hmac_mac    = EVP_MAC_fetch(NULL, "HMAC", NULL);
    }

    c->ring_snaps[0].ring_epoch = 1u;
    c->ring_snaps[0].buf_idx    = 0u;
    c->ring_snaps[1].ring_epoch = 1u;
    c->ring_snaps[1].buf_idx    = 1u;
    rail_mesh__clear_ring_slots(c->ring_snaps[0].slot_primary, c->ring_snaps[0].slot_backup,
                                (size_t)RAIL_MESH_RING_SLOTS);
    rail_mesh__clear_ring_slots(c->ring_snaps[1].slot_primary, c->ring_snaps[1].slot_backup,
                                (size_t)RAIL_MESH_RING_SLOTS);
    c->ring_readers_mut = c->ring_readers;
    c->active_ring_idx  = 0u;
    atomic_store_explicit(&c->active_ring, (const rail_mesh_ring_snap_t *)&c->ring_snaps[0],
                          memory_order_seq_cst);

    c->aimd.min_limit = 8u;
    c->aimd.max_limit = 4096u;
    atomic_store_explicit(&c->aimd.inflight, 0u, memory_order_relaxed);
    atomic_store_explicit(&c->aimd.limit, 128u, memory_order_relaxed);
    atomic_store_explicit(&c->aimd.min_rtt_us, 0u, memory_order_relaxed);
    atomic_store_explicit(&c->aimd.ewma_rtt_us, 0u, memory_order_relaxed);
    atomic_store_explicit(&c->aimd.min_rtt_reset_ns, rail_ns_now(), memory_order_relaxed);
    atomic_store_explicit(&c->aimd.release_cnt, 0u, memory_order_relaxed);

    atomic_store_explicit(&c->hedge.tokens_q20, 40, memory_order_relaxed);
    return RAIL_OK;
}

RAIL_DEF void rail_mesh_cluster_destroy(rail_mesh_cluster_t *c)
{
    if (!c) return;
    if (c->hmac_mac) {
        EVP_MAC_free((EVP_MAC *)c->hmac_mac);
        c->hmac_mac = NULL;
    }
    rail_secure_zero(c->cluster_psk, sizeof(c->cluster_psk));
    rail_mutex_destroy(&c->lock);
    memset(c, 0, sizeof(*c));
}

RAIL_DEF rail_err_t rail_mesh_cluster_upsert_peer(rail_mesh_cluster_t *c,
                                                  const rail_mesh_peer_t *peer)
{
    rail_mesh__peer_snap_t in_snap;
    uint32_t               cnt, i;
    rail_err_t             err = RAIL_OK;

    if (!c || !peer) return RAIL_ERR_INVALID;
    rail_mesh__peer_read_snap(peer, &in_snap);
    if (in_snap.node_id == 0u || in_snap.port == 0u ||
        in_snap.role > (uint8_t)RAIL_ROLE_CLUSTER ||
        in_snap.state > (uint8_t)RAIL_NODE_DEAD) {
        return RAIL_ERR_INVALID;
    }
    if (in_snap.weight == 0u) in_snap.weight = 100u;
    if (in_snap.incarnation == 0u) in_snap.incarnation = 1u;
    if (in_snap.last_seen_ns == 0u) in_snap.last_seen_ns = rail_ns_now();

    rail_mutex_lock(&c->lock);
    cnt = atomic_load_explicit(&c->peer_count, memory_order_relaxed);
    for (i = 0u; i < cnt; i++) {
        if (c->peers[i].node_id == in_snap.node_id) {
            bool changed = (atomic_load_explicit(&c->peers[i].state, memory_order_relaxed) != in_snap.state ||
                            atomic_load_explicit(&c->peers[i].port, memory_order_relaxed)  != in_snap.port  ||
                            atomic_load_explicit(&c->peers[i].role, memory_order_relaxed)  != in_snap.role  ||
                            atomic_load_explicit(&c->peers[i].az_id, memory_order_relaxed) != in_snap.az_id);
            rail_mesh__peer_write_snap(&c->peers[i], &in_snap, false);
            if (changed) {
                c->ring_epoch++;
                rail_mesh__rebuild_ring_locked(c);
            }
            goto unlock;
        }
    }

    if (cnt >= RAIL_MESH_MAX_PEERS) {
        err = RAIL_ERR_NOMEM;
        goto unlock;
    }

    rail_mesh__peer_write_snap(&c->peers[cnt], &in_snap, true);
    atomic_store_explicit(&c->peer_count, cnt + 1u, memory_order_release);
    c->ring_epoch++;
    rail_mesh__rebuild_ring_locked(c);

unlock:
    rail_mutex_unlock(&c->lock);
    return err;
}

RAIL_DEF rail_err_t rail_mesh_cluster_seed_uk_8dc(rail_mesh_cluster_t *c, uint16_t base_port)
{
    static const char *const k_dc_slug[8] = {
        "lon-e", "lon-w", "man", "bhx", "brs", "edb", "lds", "ncl"
    };
    uint32_t i;

    if (!c || base_port < 1024u || base_port > (uint16_t)(65535u - 7u)) {
        return RAIL_ERR_INVALID;
    }
    for (i = 0u; i < 8u; i++) {
        rail_mesh_peer_t p;
        int              n;
        rail_err_t       err;

        memset(&p, 0, sizeof(p));
        p.node_id = 101u + i;
        atomic_store_explicit(&p.incarnation, 1u, memory_order_relaxed);
        atomic_store_explicit(&p.port, (uint16_t)(base_port + (uint16_t)i), memory_order_relaxed);
        atomic_store_explicit(&p.az_id, (uint8_t)i, memory_order_relaxed);
        atomic_store_explicit(&p.role, (uint8_t)RAIL_ROLE_SHARD, memory_order_relaxed);
        atomic_store_explicit(&p.state, (uint8_t)RAIL_NODE_ALIVE, memory_order_relaxed);
        atomic_store_explicit(&p.weight, 100u, memory_order_relaxed);
        (void)snprintf(p.host, sizeof(p.host), "127.0.0.1");
        n = snprintf(p.spiffe_id, sizeof(p.spiffe_id),
                     "spiffe://rail.uk/cell/uk-lon-1/role/shard/node/shard-%s-%u",
                     k_dc_slug[i], 101u + i);
        if (n <= 0 || (size_t)n >= sizeof(p.spiffe_id)) return RAIL_ERR_INVALID;
        err = rail_mesh_cluster_upsert_peer(c, &p);
        if (err != RAIL_OK) return err;
    }
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_mesh_cluster_set_peer_state(rail_mesh_cluster_t *c,
                                                     uint32_t node_id,
                                                     rail_node_state_t state,
                                                     uint32_t incarnation)
{
    uint32_t   cnt, i;
    rail_err_t err = RAIL_ERR_NOT_FOUND;
    if (!c || (unsigned)state > (unsigned)RAIL_NODE_DEAD) return RAIL_ERR_INVALID;

    rail_mutex_lock(&c->lock);
    cnt = atomic_load_explicit(&c->peer_count, memory_order_relaxed);
    for (i = 0u; i < cnt; i++) {
        if (c->peers[i].node_id == node_id) {
            uint32_t cur_inc = atomic_load_explicit(&c->peers[i].incarnation, memory_order_relaxed);
            uint8_t  cur_st  = atomic_load_explicit(&c->peers[i].state, memory_order_relaxed);
            if (incarnation > 0u && incarnation < cur_inc) {
                err = RAIL_OK; /* Ignore stale gossip incarnation */
                goto unlock;
            }
            if (incarnation > cur_inc) {
                atomic_store_explicit(&c->peers[i].incarnation, incarnation, memory_order_relaxed);
            }
            if (cur_st != (uint8_t)state) {
                atomic_store_explicit(&c->peers[i].state, (uint8_t)state, memory_order_release);
                c->ring_epoch++;
                if (state == RAIL_NODE_SUSPECT) {
                    atomic_fetch_add_explicit(&c->swim_suspects, 1u, memory_order_relaxed);
                } else if (state == RAIL_NODE_DRAINING) {
                    atomic_fetch_add_explicit(&c->swim_drains, 1u, memory_order_relaxed);
                } else if (state == RAIL_NODE_DEAD) {
                    atomic_fetch_add_explicit(&c->swim_failovers, 1u, memory_order_relaxed);
                }
                rail_mesh__rebuild_ring_locked(c);
            }
            if (state == RAIL_NODE_ALIVE) {
                atomic_store_explicit(&c->peers[i].last_seen_ns, rail_ns_now(), memory_order_relaxed);
                atomic_store_explicit(&c->peers[i].missed_probes, 0u, memory_order_relaxed);
            }
            err = RAIL_OK;
            break;
        }
    }
unlock:
    rail_mutex_unlock(&c->lock);
    return err;
}

/* Lock-free peer telemetry sample recorder (zero global mutex contention!) */
RAIL_DEF void rail_mesh_cluster_record_peer_sample(rail_mesh_cluster_t *c,
                                                   uint32_t node_id,
                                                   uint32_t rtt_us,
                                                   uint32_t queue_depth,
                                                   bool ok)
{
    uint32_t cnt, i;
    if (!c) return;
    cnt = atomic_load_explicit(&c->peer_count, memory_order_acquire);
    if (cnt > RAIL_MESH_MAX_PEERS) cnt = RAIL_MESH_MAX_PEERS;
    for (i = 0u; i < cnt; i++) {
        if (c->peers[i].node_id == node_id) {
            rail_mesh_peer_t *p        = &c->peers[i];
            uint32_t          sample   = (rtt_us == 0u) ? 1u : rtt_us;
            uint32_t          ewma     = atomic_load_explicit(&p->ewma_latency_us, memory_order_relaxed);
            uint32_t          p99      = atomic_load_explicit(&p->p99_latency_us, memory_order_relaxed);
            uint32_t          new_ewma = (ewma == 0u) ? sample
                                         : (uint32_t)(((uint64_t)ewma * 7u + (uint64_t)sample) >> 3u);
            uint32_t          new_p99  = (sample > p99) ? sample
                                         : (uint32_t)(((uint64_t)p99 * 15u + (uint64_t)sample) >> 4u);
            atomic_store_explicit(&p->ewma_latency_us, new_ewma, memory_order_relaxed);
            atomic_store_explicit(&p->p99_latency_us,  new_p99,  memory_order_relaxed);
            atomic_store_explicit(&p->queue_depth,     queue_depth, memory_order_relaxed);
            atomic_fetch_add_explicit(&p->requests_routed, 1u, memory_order_relaxed);
            if (ok) {
                atomic_store_explicit(&p->last_seen_ns, rail_ns_now(), memory_order_relaxed);
                atomic_store_explicit(&p->missed_probes, 0u, memory_order_relaxed);
            } else {
                atomic_fetch_add_explicit(&p->errors_total, 1u, memory_order_relaxed);
            }
            return;
        }
    }
}

RAIL_DEF void rail_mesh_cluster_mark_self_draining(rail_mesh_cluster_t *c)
{
    if (!c) return;
    /* Application shutdown, drain and stop all request the same transition. */
    if (atomic_exchange_explicit(&c->self_state, (uint8_t)RAIL_NODE_DRAINING,
                                 memory_order_acq_rel) == (uint8_t)RAIL_NODE_DRAINING) return;
    atomic_fetch_add_explicit(&c->self_incarnation, 1u, memory_order_acq_rel);
    atomic_fetch_add_explicit(&c->swim_drains, 1u, memory_order_relaxed);
}

/* Lock-free Power-of-Two-Choices selection (genuinely const, zero cluster->lock!) */
RAIL_DEF rail_err_t rail_mesh_pick_p2c(const rail_mesh_cluster_t *c,
                                       rail_mesh_role_t target_role,
                                       uint64_t seed,
                                       uint32_t *out_node_id)
{
    uint16_t cands[RAIL_MESH_MAX_PEERS];
    uint32_t pcnt, cnt = 0u, i;
    uint32_t idx_a, idx_b;
    uint64_t score_a, score_b;

    if (!c || !out_node_id) return RAIL_ERR_INVALID;
    *out_node_id = 0u;

    pcnt = atomic_load_explicit(&c->peer_count, memory_order_acquire);
    if (pcnt > RAIL_MESH_MAX_PEERS) pcnt = RAIL_MESH_MAX_PEERS;
    for (i = 0u; i < pcnt; i++) {
        uint8_t st   = atomic_load_explicit(&c->peers[i].state, memory_order_acquire);
        uint8_t role = atomic_load_explicit(&c->peers[i].role, memory_order_relaxed);
        if (st != (uint8_t)RAIL_NODE_ALIVE) continue;
        if (role == (uint8_t)target_role || role == (uint8_t)RAIL_ROLE_CLUSTER) {
            cands[cnt++] = (uint16_t)i;
        }
    }
    if (cnt == 0u) return RAIL_ERR_NOT_FOUND;
    if (cnt == 1u) {
        *out_node_id = c->peers[cands[0]].node_id;
        return RAIL_OK;
    }

    idx_a = (uint32_t)(seed % cnt);
    idx_b = (uint32_t)(((seed >> 17u) ^ (seed * UINT64_C(0x9E3779B97F4A7C15))) % cnt);
    if (idx_b == idx_a) idx_b = (idx_a + 1u) % cnt;

    {
        const rail_mesh_peer_t *pa   = &c->peers[cands[idx_a]];
        const rail_mesh_peer_t *pb   = &c->peers[cands[idx_b]];
        uint32_t                ea   = atomic_load_explicit(&pa->ewma_latency_us, memory_order_relaxed);
        uint32_t                eb   = atomic_load_explicit(&pb->ewma_latency_us, memory_order_relaxed);
        uint32_t                qa   = atomic_load_explicit(&pa->queue_depth, memory_order_relaxed);
        uint32_t                qb   = atomic_load_explicit(&pb->queue_depth, memory_order_relaxed);
        uint8_t                 aza  = atomic_load_explicit(&pa->az_id, memory_order_relaxed);
        uint8_t                 azb  = atomic_load_explicit(&pb->az_id, memory_order_relaxed);
        uint64_t                lata = (ea > 100u) ? (uint64_t)ea : 100u;
        uint64_t                latb = (eb > 100u) ? (uint64_t)eb : 100u;
        score_a = lata * (1u + (uint64_t)qa) + ((aza == c->self_az) ? 0u : 800u);
        score_b = latb * (1u + (uint64_t)qb) + ((azb == c->self_az) ? 0u : 800u);
        *out_node_id = (score_a <= score_b) ? pa->node_id : pb->node_id;
    }
    return RAIL_OK;
}

/* One slot lookup after pinning the ring. Retry the pin if a writer publishes a new ring. */
RAIL_DEF rail_err_t rail_mesh_route_shard(const rail_mesh_cluster_t *c,
                                          rail_shard_domain_t domain,
                                          uint64_t shard_key,
                                          uint32_t *out_primary_node_id,
                                          uint32_t *out_backup_node_id)
{
    rail_mesh_rcu_stripe_t      *rs;
    const rail_mesh_ring_snap_t *snap;
    uint32_t                     slot, bidx = 0u;
    uint8_t                      p_idx, b_idx;
    rail_err_t                   err = RAIL_OK;

    if (!c || !out_primary_node_id) return RAIL_ERR_INVALID;
    *out_primary_node_id = 0u;
    if (out_backup_node_id) *out_backup_node_id = 0u;

    /* Payment CDE domain routes exclusively to healthy RAIL_ROLE_PAYMENT peers via P2C */
    if (domain == RAIL_DOMAIN_PAYMENT_CDE) {
        err = rail_mesh_pick_p2c(c, RAIL_ROLE_PAYMENT, shard_key, out_primary_node_id);
        if (err == RAIL_OK && out_backup_node_id) {
            uint32_t alt = 0u;
            if (rail_mesh_pick_p2c(c, RAIL_ROLE_PAYMENT, shard_key ^ UINT64_C(0xA5A5A5A5A5A5A5A5), &alt) == RAIL_OK &&
                alt != *out_primary_node_id) {
                *out_backup_node_id = alt;
            }
        }
        return err;
    }

    if (!c->ring_readers_mut) return RAIL_ERR_NOT_FOUND;
    rs = &c->ring_readers_mut[rail_mesh__tls_rcu_stripe()];

    /* Pin current ring_snaps[bidx] so concurrent rebuild waits for grace period before overwriting */
    for (;;) {
        snap = atomic_load_explicit(&c->active_ring, memory_order_acquire);
        if (!snap) return RAIL_ERR_NOT_FOUND;
        bidx = snap->buf_idx & 1u;
        atomic_fetch_add_explicit(&rs->active[bidx], 1u, memory_order_seq_cst);
        if (RAIL_LIKELY(atomic_load_explicit(&c->active_ring, memory_order_seq_cst) == snap)) {
            break;
        }
        atomic_fetch_sub_explicit(&rs->active[bidx], 1u, memory_order_release);
    }

    slot  = (uint32_t)(shard_key & (RAIL_MESH_RING_SLOTS - 1u));
    p_idx = snap->slot_primary[slot];
    b_idx = snap->slot_backup[slot];

    if (p_idx == (uint8_t)RAIL_MESH__SLOT_NONE || (uint32_t)p_idx >= snap->peer_count) {
        err = RAIL_ERR_NOT_FOUND;
    } else {
        *out_primary_node_id = snap->peer_node_ids[p_idx];
        if (out_backup_node_id && b_idx != (uint8_t)RAIL_MESH__SLOT_NONE && (uint32_t)b_idx < snap->peer_count) {
            *out_backup_node_id = snap->peer_node_ids[b_idx];
        }
    }

    atomic_fetch_sub_explicit(&rs->active[bidx], 1u, memory_order_release);
    return err;
}

/* Zero-float integer CoDel + AIMD admission control with CAS cap guard (P0 Contactless protected!) */
RAIL_DEF bool rail_mesh_admit(rail_mesh_cluster_t *c, uint8_t prio, uint32_t queue_sojourn_us)
{
    uint32_t cur, eff_cap;
    if (!c || prio > 3u) return false;

    if (prio == 0u) {
        eff_cap = c->aimd.max_limit;
    } else {
        uint32_t cap         = atomic_load_explicit(&c->aimd.limit, memory_order_relaxed);
        uint32_t max_sojourn = (prio == 3u) ? 10000u : (prio == 2u ? 20000u : 50000u);
        if (queue_sojourn_us > max_sojourn) {
            if (prio == 3u) atomic_fetch_add_explicit(&c->aimd.shed_p3_total, 1u, memory_order_relaxed);
            else if (prio == 2u) atomic_fetch_add_explicit(&c->aimd.shed_p2_total, 1u, memory_order_relaxed);
            else atomic_fetch_add_explicit(&c->aimd.shed_p1_total, 1u, memory_order_relaxed);
            return false;
        }
        eff_cap = (prio == 3u) ? (uint32_t)(((uint64_t)cap * 75u) / 100u) :
                  (prio == 2u) ? (uint32_t)(((uint64_t)cap * 90u) / 100u) : cap;
        if (eff_cap < 1u) eff_cap = 1u;
    }

    cur = atomic_load_explicit(&c->aimd.inflight, memory_order_relaxed);
    for (;;) {
        if (cur >= eff_cap) {
            if (prio == 3u) atomic_fetch_add_explicit(&c->aimd.shed_p3_total, 1u, memory_order_relaxed);
            else if (prio == 2u) atomic_fetch_add_explicit(&c->aimd.shed_p2_total, 1u, memory_order_relaxed);
            else if (prio == 1u) atomic_fetch_add_explicit(&c->aimd.shed_p1_total, 1u, memory_order_relaxed);
            return false;
        }
        if (atomic_compare_exchange_weak_explicit(&c->aimd.inflight, &cur, cur + 1u,
                                                  memory_order_acq_rel, memory_order_relaxed)) {
            return true;
        }
    }
}

RAIL_DEF void rail_mesh_admit_release(rail_mesh_cluster_t *c, uint32_t sample_rtt_us, bool ok)
{
    uint32_t inf, ewma, next_ewma, min_rtt, eff_min, cur_lim, next_lim;
    uint64_t rel_cnt;

    if (!c) return;

    /* CAS-guarded inflight decrement: immune to underflow wrap to UINT32_MAX on double-release */
    inf = atomic_load_explicit(&c->aimd.inflight, memory_order_relaxed);
    while (inf > 0u) {
        if (atomic_compare_exchange_weak_explicit(&c->aimd.inflight, &inf, inf - 1u,
                                                  memory_order_release, memory_order_relaxed)) {
            break;
        }
    }

    if (sample_rtt_us == 0u) sample_rtt_us = 1u;

    ewma = atomic_load_explicit(&c->aimd.ewma_rtt_us, memory_order_relaxed);
    for (;;) {
        next_ewma = (ewma == 0u) ? sample_rtt_us
                                 : (uint32_t)(((uint64_t)ewma * 7u + (uint64_t)sample_rtt_us) >> 3u);
        if (atomic_compare_exchange_weak_explicit(&c->aimd.ewma_rtt_us, &ewma, next_ewma,
                                                  memory_order_relaxed, memory_order_relaxed)) {
            break;
        }
    }

    min_rtt = atomic_load_explicit(&c->aimd.min_rtt_us, memory_order_relaxed);
    rel_cnt = atomic_fetch_add_explicit(&c->aimd.release_cnt, 1u, memory_order_relaxed);

    if (min_rtt == 0u || sample_rtt_us < min_rtt) {
        atomic_store_explicit(&c->aimd.min_rtt_us, sample_rtt_us, memory_order_relaxed);
        if (min_rtt == 0u || (rel_cnt & 63u) == 0u) {
            atomic_store_explicit(&c->aimd.min_rtt_reset_ns, rail_ns_now(), memory_order_relaxed);
        }
        min_rtt = sample_rtt_us;
    } else if ((rel_cnt & 63u) == 0u) {
        uint64_t now_ns   = rail_ns_now();
        uint64_t last_rst = atomic_load_explicit(&c->aimd.min_rtt_reset_ns, memory_order_relaxed);
        if (now_ns >= last_rst && (now_ns - last_rst) > UINT64_C(10000000000)) {
            atomic_store_explicit(&c->aimd.min_rtt_us, sample_rtt_us, memory_order_relaxed);
            atomic_store_explicit(&c->aimd.min_rtt_reset_ns, now_ns, memory_order_relaxed);
            min_rtt = sample_rtt_us;
        }
    }

    /* 200 us quantization floor prevents sub-us loopback jitter from collapsing AIMD limit -> 8 */
    eff_min = (min_rtt < 200u) ? 200u : min_rtt;

    cur_lim = atomic_load_explicit(&c->aimd.limit, memory_order_relaxed);
    for (;;) {
        next_lim = cur_lim;
        if (!ok || (uint64_t)next_ewma * 2u > (uint64_t)eff_min * 3u) {
            next_lim = (uint32_t)(((uint64_t)cur_lim * 7u) >> 3u);
            if (next_lim < c->aimd.min_limit) next_lim = c->aimd.min_limit;
        } else if ((uint64_t)next_ewma * 4u <= (uint64_t)eff_min * 5u) {
            if (cur_lim < c->aimd.max_limit) next_lim = cur_lim + 1u;
        }
        if (next_lim == cur_lim) break;
        if (atomic_compare_exchange_weak_explicit(&c->aimd.limit, &cur_lim, next_lim,
                                                  memory_order_relaxed, memory_order_relaxed)) {
            break;
        }
    }
}

/* ---- 48-Byte SWIM Membership Digest Wire Codec ---- */

static void rail_mesh__encode_member48_snap(uint8_t dst[48], const rail_mesh__peer_snap_t *p)
{
    memset(dst, 0, 48u);
    rail_put_be32(dst +  0u, p->node_id);
    rail_put_be32(dst +  4u, p->incarnation);
    dst[8]  = p->role;
    dst[9]  = p->az_id;
    dst[10] = p->state;
    dst[11] = p->weight;
    rail_put_be16(dst + 12u, p->port);
    rail_put_be16(dst + 14u, (uint16_t)(p->queue_depth > 65535u ? 65535u : p->queue_depth));
    rail_put_be32(dst + 16u, p->ewma_latency_us);
    rail_put_be32(dst + 20u, p->p99_latency_us);
    rail_put_be32(dst + 24u, p->ring_epoch);
    rail_put_be32(dst + 28u, 0u); /* reserved / ipv4 optional */
    rail_put_be64(dst + 32u, p->fencing_token);
    rail_put_be64(dst + 40u, p->hotlist_version);
}

/* Lock-free SWIM digest encoder (genuinely const, zero cluster->lock!) */
RAIL_DEF rail_err_t rail_mesh_swim_encode_digest(const rail_mesh_cluster_t *c,
                                                 uint8_t *out, uint32_t out_cap,
                                                 uint32_t *out_len)
{
    uint32_t               pcnt, cnt, need, i;
    rail_mesh__peer_snap_t self_entry;

    if (!c || !out || !out_len) return RAIL_ERR_INVALID;

    pcnt = atomic_load_explicit(&c->peer_count, memory_order_acquire);
    if (pcnt > RAIL_MESH_MAX_PEERS) pcnt = RAIL_MESH_MAX_PEERS;
    cnt = pcnt + 1u; /* include self entry first */
    if (cnt > RAIL_MESH_SWIM_MAX_DIGEST) cnt = RAIL_MESH_SWIM_MAX_DIGEST;
    need = 4u + cnt * RAIL_MESH_SWIM_MEMBER_WIRE_SZ;
    if (need > out_cap) return RAIL_ERR_NOMEM;

    rail_put_be32(out, cnt);
    memset(&self_entry, 0, sizeof(self_entry));
    self_entry.node_id         = c->self_node_id;
    self_entry.incarnation     = atomic_load_explicit(&c->self_incarnation, memory_order_relaxed);
    self_entry.role            = c->self_role;
    self_entry.az_id           = c->self_az;
    self_entry.state           = atomic_load_explicit(&c->self_state, memory_order_acquire);
    self_entry.weight          = 100u;
    self_entry.queue_depth     = atomic_load_explicit(&c->aimd.inflight, memory_order_relaxed);
    self_entry.ewma_latency_us = atomic_load_explicit(&c->aimd.ewma_rtt_us, memory_order_relaxed);
    self_entry.ring_epoch      = atomic_load_explicit(&c->ring_epoch_atomic, memory_order_acquire);
    rail_mesh__encode_member48_snap(out + 4u, &self_entry);

    for (i = 0u; i + 1u < cnt; i++) {
        rail_mesh__peer_snap_t ps;
        rail_mesh__peer_read_snap(&c->peers[i], &ps);
        rail_mesh__encode_member48_snap(out + 4u + (i + 1u) * RAIL_MESH_SWIM_MEMBER_WIRE_SZ, &ps);
    }

    *out_len = need;
    return RAIL_OK;
}

RAIL_DEF rail_err_t rail_mesh_swim_apply_digest(rail_mesh_cluster_t *c,
                                                const uint8_t *in, uint32_t in_len)
{
    uint32_t cnt, pcnt, i;
    bool     ring_dirty = false;

    if (!c || !in || in_len < 4u) return RAIL_ERR_INVALID;
    cnt = rail_get_be32(in);
    if (cnt > RAIL_MESH_SWIM_MAX_DIGEST ||
        in_len < 4u + cnt * RAIL_MESH_SWIM_MEMBER_WIRE_SZ) {
        return RAIL_ERR_INVALID;
    }

    /* Fail-closed wire enum validation pass BEFORE mutating cluster membership! */
    for (i = 0u; i < cnt; i++) {
        const uint8_t *m    = in + 4u + i * RAIL_MESH_SWIM_MEMBER_WIRE_SZ;
        uint8_t        role = m[8];
        uint8_t        st   = m[10];
        if (role > (uint8_t)RAIL_ROLE_CLUSTER || st > (uint8_t)RAIL_NODE_DEAD) {
            return RAIL_ERR_INVALID;
        }
    }

    rail_mutex_lock(&c->lock);
    pcnt = atomic_load_explicit(&c->peer_count, memory_order_relaxed);
    for (i = 0u; i < cnt; i++) {
        const uint8_t *m    = in + 4u + i * RAIL_MESH_SWIM_MEMBER_WIRE_SZ;
        uint32_t       nid  = rail_get_be32(m +  0u);
        uint32_t       inc  = rail_get_be32(m +  4u);
        uint8_t        st   = m[10];
        uint16_t       qd   = rail_get_be16(m + 14u);
        uint32_t       ewma = rail_get_be32(m + 16u);
        uint32_t       p99  = rail_get_be32(m + 20u);
        uint32_t       ep   = rail_get_be32(m + 24u);
        uint64_t       fenc = rail_get_be64(m + 32u);
        uint64_t       hlv  = rail_get_be64(m + 40u);
        uint32_t       j;

        /* SWIM Lifeguard self-refutation: if someone claims we are SUSPECT, bump incarnation! */
        if (nid == c->self_node_id) {
            uint32_t my_inc = atomic_load_explicit(&c->self_incarnation, memory_order_relaxed);
            if (st == (uint8_t)RAIL_NODE_SUSPECT && inc >= my_inc) {
                atomic_store_explicit(&c->self_incarnation, inc + 1u, memory_order_release);
            }
            continue;
        }

        for (j = 0u; j < pcnt; j++) {
            rail_mesh_peer_t *p = &c->peers[j];
            uint32_t          cur_inc;
            uint8_t           cur_st;
            if (p->node_id != nid) continue;

            cur_inc = atomic_load_explicit(&p->incarnation, memory_order_relaxed);
            cur_st  = atomic_load_explicit(&p->state, memory_order_relaxed);
            if (inc > cur_inc || (inc == cur_inc && st > cur_st)) {
                atomic_store_explicit(&p->incarnation, inc, memory_order_relaxed);
                if (cur_st != st) {
                    atomic_store_explicit(&p->state, st, memory_order_release);
                    ring_dirty = true;
                }
            }
            atomic_store_explicit(&p->queue_depth, (uint32_t)qd, memory_order_relaxed);
            if (ewma > 0u) atomic_store_explicit(&p->ewma_latency_us, ewma, memory_order_relaxed);
            if (p99  > 0u) atomic_store_explicit(&p->p99_latency_us,  p99,  memory_order_relaxed);
            if (ep   > atomic_load_explicit(&p->ring_epoch, memory_order_relaxed)) {
                atomic_store_explicit(&p->ring_epoch, ep, memory_order_relaxed);
            }
            if (fenc > atomic_load_explicit(&p->fencing_token, memory_order_relaxed)) {
                atomic_store_explicit(&p->fencing_token, fenc, memory_order_relaxed);
            }
            if (hlv  > atomic_load_explicit(&p->hotlist_version, memory_order_relaxed)) {
                atomic_store_explicit(&p->hotlist_version, hlv, memory_order_relaxed);
            }
            if (st == (uint8_t)RAIL_NODE_ALIVE) {
                atomic_store_explicit(&p->last_seen_ns, rail_ns_now(), memory_order_relaxed);
            }
            break;
        }
    }
    if (ring_dirty) {
        c->ring_epoch++;
        rail_mesh__rebuild_ring_locked(c);
    }
    rail_mutex_unlock(&c->lock);
    return RAIL_OK;
}

/* Lock-free zero-PII JSON status projection (genuinely const, zero cluster->lock!) */
RAIL_DEF rail_err_t rail_mesh_status_json(const rail_mesh_cluster_t *c, rail_buf_t *out)
{
    rail_err_t err;
    uint32_t   pcnt, i;

    if (!c || !out) return RAIL_ERR_INVALID;

    pcnt = atomic_load_explicit(&c->peer_count, memory_order_acquire);
    if (pcnt > RAIL_MESH_MAX_PEERS) pcnt = RAIL_MESH_MAX_PEERS;

    err = rail_buf_printf(out,
        "{\"self_node_id\":%u,\"self_role\":\"%s\",\"self_az\":%u,\"self_dc\":\"%s\","
        "\"self_state\":\"%s\",\"ring_epoch\":%u,\"vnodes\":%u,"
        "\"aimd\":{\"inflight\":%u,\"limit\":%u,"
        "\"min_rtt_us\":%u,\"ewma_rtt_us\":%u,\"shed_p1\":%llu,\"shed_p2\":%llu,\"shed_p3\":%llu},"
        "\"hedged\":{\"reads\":%llu,\"fired\":%llu,\"won\":%llu},"
        "\"security\":{\"zero_rtt_accepted\":%llu,\"zero_rtt_blocked\":%llu,"
        "\"rogue_cert_rejects\":%llu,\"crc_hmac_errors\":%llu},"
        "\"swim\":{\"probes\":%llu,\"suspects\":%llu,\"drains\":%llu,\"failovers\":%llu},\"peers\":[",
        c->self_node_id,
        rail_mesh_role_str((rail_mesh_role_t)c->self_role),
        (unsigned)c->self_az,
        rail_mesh_uk_dc_code(c->self_az),
        rail_mesh_node_state_str((rail_node_state_t)atomic_load_explicit(&c->self_state, memory_order_acquire)),
        atomic_load_explicit(&c->ring_epoch_atomic, memory_order_acquire),
        atomic_load_explicit(&c->vnode_count, memory_order_acquire),
        atomic_load_explicit(&c->aimd.inflight, memory_order_relaxed),
        atomic_load_explicit(&c->aimd.limit, memory_order_relaxed),
        atomic_load_explicit(&c->aimd.min_rtt_us, memory_order_relaxed),
        atomic_load_explicit(&c->aimd.ewma_rtt_us, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->aimd.shed_p1_total, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->aimd.shed_p2_total, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->aimd.shed_p3_total, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->hedge.reads_total, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->hedge.hedges_fired, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->hedge.hedges_won, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->tls_0rtt_accepted, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->tls_0rtt_policy_blocks, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->tls_rogue_cert_rejects, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->crc_hmac_errors, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->swim_probes_sent, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->swim_suspects, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->swim_drains, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&c->swim_failovers, memory_order_relaxed));

    for (i = 0u; err == RAIL_OK && i < pcnt; i++) {
        rail_mesh__peer_snap_t ps;
        rail_mesh__peer_read_snap(&c->peers[i], &ps);
        err = rail_buf_printf(out, "%s{\"node_id\":%u,\"host\":\"", (i > 0u) ? "," : "", ps.node_id);
        if (err == RAIL_OK) err = rail_json_escape(out, ps.host, strlen(ps.host));
        if (err == RAIL_OK) {
            err = rail_buf_printf(out,
                "\",\"port\":%u,\"role\":\"%s\",\"az\":%u,\"dc\":\"%s\",\"state\":\"%s\","
                "\"incarnation\":%u,\"ewma_us\":%u,\"p99_us\":%u,\"queue_depth\":%u,"
                "\"routed\":%llu,\"errors\":%llu}",
                (unsigned)ps.port,
                rail_mesh_role_str((rail_mesh_role_t)ps.role),
                (unsigned)ps.az_id,
                rail_mesh_uk_dc_code(ps.az_id),
                rail_mesh_node_state_str((rail_node_state_t)ps.state),
                ps.incarnation,
                ps.ewma_latency_us,
                ps.p99_latency_us,
                ps.queue_depth,
                (unsigned long long)ps.requests_routed,
                (unsigned long long)ps.errors_total);
        }
    }

    if (err == RAIL_OK) err = rail_buf_put_cstr(out, "]}");
    return err;
}

/* ========================================================================= */
/* COALESCED NON-BLOCKING TLS 1.3 I/O, PRE-KEYED HMAC & BUFFERED READ-AHEAD  */
/* ========================================================================= */

static void *rail_mesh__hmac_ctx_create(const rail_mesh_cluster_t *cluster)
{
    EVP_MAC     *mac;
    EVP_MAC_CTX *mctx;
    OSSL_PARAM   params[2];
    char         dig[] = "SHA256";

    if (!cluster || !cluster->psk_enabled || !cluster->hmac_mac) return NULL;
    mac  = (EVP_MAC *)cluster->hmac_mac;
    mctx = EVP_MAC_CTX_new(mac);
    if (!mctx) return NULL;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, dig, 0u);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_MAC_init(mctx, cluster->cluster_psk, 32u, params) != 1) {
        EVP_MAC_CTX_free(mctx);
        return NULL;
    }
    return mctx;
}

static void rail_mesh__hmac_ctx_free(void *hmac_ctx)
{
    if (hmac_ctx) EVP_MAC_CTX_free((EVP_MAC_CTX *)hmac_ctx);
}

/* Opt-in trailing 32B HMAC: mandatory on CDE payment, GDPR shred/erase, and operator auth;
   hot shard/search/contactless frames rely on TLS 1.3 AES-128-GCM AEAD + slicing-by-8 CRC32C
   unless caller explicitly sets RAIL_RPC_FLAG_HMAC_AUTH! */
static inline bool rail_mesh__needs_frame_hmac(const rail_mesh_cluster_t *cluster,
                                               uint8_t domain, uint16_t opcode, uint16_t flags)
{
    if (!cluster || !cluster->psk_enabled) return false;
    if ((flags & RAIL_RPC_FLAG_HMAC_AUTH) != 0u) return true;
    if (domain == (uint8_t)RAIL_DOMAIN_PAYMENT_CDE) return true;
    return (opcode == (uint16_t)RAIL_RPC_OP_GDPR_ERASE ||
            opcode == (uint16_t)RAIL_RPC_OP_SHRED_NOTIFY ||
            opcode == (uint16_t)RAIL_RPC_OP_OPERATOR_AUTH);
}

/* Zero-alloc HMAC-SHA256 using pre-keyed per-connection EVP_MAC_CTX* (no provider fetch!) */
static rail_err_t rail_mesh__frame_hmac_fast(void *hmac_ctx,
                                             const rail_mesh_cluster_t *cluster,
                                             const uint8_t *frame_no_mac, size_t len,
                                             uint8_t out_mac[32])
{
    EVP_MAC_CTX *mctx     = (EVP_MAC_CTX *)hmac_ctx;
    bool         temp_ctx = false;
    size_t       olen     = 0u;
    rail_err_t   err      = RAIL_ERR_CRYPTO;

    if (!mctx) {
        mctx = (EVP_MAC_CTX *)rail_mesh__hmac_ctx_create(cluster);
        if (!mctx) return RAIL_ERR_CRYPTO;
        temp_ctx = true;
    } else {
        /* Re-arm existing pre-keyed context with zero heap alloc and zero key re-schedule! */
        if (EVP_MAC_init(mctx, NULL, 0u, NULL) != 1) goto cleanup;
    }

    if (EVP_MAC_update(mctx, frame_no_mac, len) != 1) goto cleanup;
    if (EVP_MAC_final(mctx, out_mac, &olen, 32u) != 1 || olen != 32u) goto cleanup;
    err = RAIL_OK;

cleanup:
    if (temp_ctx && mctx) EVP_MAC_CTX_free(mctx);
    return err;
}

static rail_err_t rail_mesh__ssl_write_all(SSL *ssl, rail_mesh__sock_t sock,
                                           const uint8_t *buf, size_t len,
                                           uint64_t deadline_ns)
{
    size_t off = 0u;

    while (off < len) {
        size_t   rem   = len - off;
        int      chunk = (rem > (size_t)INT_MAX) ? INT_MAX : (int)rem;
        uint64_t t0    = rail_cycles_start();
        int      n     = SSL_write(ssl, buf + off, chunk);
        if (n > 0) {
            rail_metric_record(RAIL_METRIC_MTLS_ENCRYPT_DECRYPT, t0);
            off += (size_t)n;
            rail_ctr_add(RAIL_CTR_RPC_BYTES_TX, (uint64_t)n);
            continue;
        }
        {
            int e = SSL_get_error(ssl, n);
            int wait_ms;
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                return RAIL_ERR_IO;
            }
            wait_ms = rail_mesh__remaining_ms(deadline_ns, 50);
            if (wait_ms <= 0) return RAIL_ERR_TIMEOUT;
            if (rail_mesh__sock_wait(sock, (e == SSL_ERROR_WANT_READ) ? 1u : 2u, wait_ms) < 0) {
                return RAIL_ERR_IO;
            }
        }
    }
    return RAIL_OK;
}

/* Buffered read-ahead TLS 1.3 receiver: pulls full coalesced/pipelined flights in 1 SSL_read,
   timing ONLY the pure SSL_read crypto execution (never poll/WSAPoll wait time!). */
static rail_err_t rail_mesh__rxbuf_ensure(SSL *ssl, rail_mesh__sock_t sock,
                                          uint8_t *rx_buf, size_t rx_cap,
                                          size_t *rx_pos, size_t *rx_len,
                                          size_t need, uint64_t deadline_ns,
                                          const _Atomic(uint32_t) *stop_flag)
{
    if (need > rx_cap) return RAIL_ERR_NOMEM;

    while ((*rx_len - *rx_pos) < need) {
        size_t avail = *rx_len - *rx_pos;
        if (*rx_pos > 0u) {
            if (avail > 0u) memmove(rx_buf, rx_buf + *rx_pos, avail);
            *rx_pos = 0u;
            *rx_len = avail;
        }
        {
            size_t   space = rx_cap - *rx_len;
            int      chunk = (space > (size_t)INT_MAX) ? INT_MAX : (int)space;
            uint64_t t0    = rail_cycles_start();
            int      n     = SSL_read(ssl, rx_buf + *rx_len, chunk);
            if (n > 0) {
                rail_metric_record(RAIL_METRIC_MTLS_ENCRYPT_DECRYPT, t0);
                *rx_len += (size_t)n;
                rail_ctr_add(RAIL_CTR_RPC_BYTES_RX, (uint64_t)n);
                continue;
            }
            {
                int e = SSL_get_error(ssl, n);
                int wait_ms;
                if (e == SSL_ERROR_ZERO_RETURN) return RAIL_ERR_CLOSED;
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    return RAIL_ERR_IO;
                }
                if (stop_flag && atomic_load_explicit(stop_flag, memory_order_acquire) == 0u) {
                    return RAIL_ERR_CLOSED;
                }
                wait_ms = rail_mesh__remaining_ms(deadline_ns, 50);
                if (wait_ms <= 0) return RAIL_ERR_TIMEOUT;
                if (rail_mesh__sock_wait(sock, (e == SSL_ERROR_WANT_READ) ? 1u : 2u, wait_ms) < 0) {
                    return RAIL_ERR_IO;
                }
            }
        }
    }
    return RAIL_OK;
}

/* Pack [64B hdr | payload | optional 32B HMAC] into one contiguous buffer (0 extra syscalls!) */
static rail_err_t rail_mesh__pack_frame(uint8_t *dst, size_t dst_cap,
                                        void *hmac_ctx,
                                        const rail_mesh_cluster_t *cluster,
                                        rail_rpc_hdr_t *hdr,
                                        const uint8_t *payload,
                                        bool payload_in_place,
                                        size_t *out_total_len)
{
    bool   use_hmac;
    size_t body_end, total;

    if (!dst || !hdr || !out_total_len) return RAIL_ERR_INVALID;
    if (!payload_in_place && hdr->payload_len > 0u && !payload) return RAIL_ERR_INVALID;

    use_hmac = rail_mesh__needs_frame_hmac(cluster, hdr->shard_domain, hdr->opcode, hdr->flags);
    body_end = 64u + (size_t)hdr->payload_len;
    total    = body_end + (use_hmac ? 32u : 0u);
    if (total > dst_cap) return RAIL_ERR_NOMEM;

    hdr->magic        = RAIL_RPC_MAGIC;
    hdr->version      = RAIL_RPC_VERSION;
    hdr->timestamp_ms = rail_unix_ms_now();
    hdr->crc32c       = 0u;
    if (use_hmac) {
        hdr->flags |= (uint16_t)RAIL_RPC_FLAG_HMAC_AUTH;
    } else {
        hdr->flags &= (uint16_t)(~RAIL_RPC_FLAG_HMAC_AUTH);
    }

    if (!payload_in_place && hdr->payload_len > 0u) {
        memcpy(dst + 64u, payload, (size_t)hdr->payload_len);
    }
    rail_rpc_hdr_encode(dst, hdr);
    hdr->crc32c = rail_rpc_frame_crc32c(dst, hdr->payload_len > 0u ? (dst + 64u) : NULL,
                                        (size_t)hdr->payload_len);
    rail_put_be32(dst + 48u, hdr->crc32c);

    if (use_hmac) {
        rail_err_t err = rail_mesh__frame_hmac_fast(hmac_ctx, cluster, dst, body_end, dst + body_end);
        if (err != RAIL_OK) return err;
    }
    *out_total_len = total;
    return RAIL_OK;
}

static rail_err_t rail_mesh__validate_frame(rail_mesh_cluster_t *cluster,
                                            void *hmac_ctx,
                                            const uint8_t *frame_start,
                                            const rail_rpc_hdr_t *hdr)
{
    const uint8_t *payload  = (hdr->payload_len > 0u) ? (frame_start + 64u) : NULL;
    uint32_t       calc_crc = rail_rpc_frame_crc32c(frame_start, payload, (size_t)hdr->payload_len);
    uint64_t       now_ms   = rail_unix_ms_now();
    uint64_t       diff_ms;
    bool           has_mac  = (hdr->flags & RAIL_RPC_FLAG_HMAC_AUTH) != 0u;
    bool           req_mac  = rail_mesh__needs_frame_hmac(cluster, hdr->shard_domain, hdr->opcode, hdr->flags);

    if (calc_crc != hdr->crc32c) {
        if (cluster) atomic_fetch_add_explicit(&cluster->crc_hmac_errors, 1u, memory_order_relaxed);
        return RAIL_ERR_TAMPERED;
    }

    diff_ms = (now_ms >= hdr->timestamp_ms) ? (now_ms - hdr->timestamp_ms) : (hdr->timestamp_ms - now_ms);
    if (diff_ms > (uint64_t)RAIL_RPC_REPLAY_WINDOW_MS) {
        if (cluster) atomic_fetch_add_explicit(&cluster->crc_hmac_errors, 1u, memory_order_relaxed);
        return RAIL_ERR_AUTH;
    }

    if (req_mac || (has_mac && cluster && cluster->psk_enabled)) {
        uint8_t        expect_mac[32];
        const uint8_t *rx_mac = frame_start + 64u + (size_t)hdr->payload_len;
        rail_err_t     err;
        if (!has_mac) {
            if (cluster) atomic_fetch_add_explicit(&cluster->crc_hmac_errors, 1u, memory_order_relaxed);
            return RAIL_ERR_AUTH;
        }
        err = rail_mesh__frame_hmac_fast(hmac_ctx, cluster, frame_start,
                                         64u + (size_t)hdr->payload_len, expect_mac);
        if (err != RAIL_OK || !rail_ct_equal(expect_mac, rx_mac, 32u)) {
            rail_secure_zero(expect_mac, sizeof(expect_mac));
            if (cluster) atomic_fetch_add_explicit(&cluster->crc_hmac_errors, 1u, memory_order_relaxed);
            return RAIL_ERR_TAMPERED;
        }
        rail_secure_zero(expect_mac, sizeof(expect_mac));
    }
    return RAIL_OK;
}

/* Non-blocking single-step frame pull for two-FD hedged racing:
 * Returns:  1 = full validated frame ready, 0 = would-block (*out_want_bits = 1|2),
 *          <0 = fatal rail_err_t. */
static int rail_mesh__rx_try_frame_nb(SSL *ssl,
                                      rail_mesh_cluster_t *cluster,
                                      void *hmac_ctx,
                                      uint8_t *rx_buf, size_t rx_cap,
                                      size_t *rx_pos, size_t *rx_len,
                                      rail_rpc_hdr_t *out_hdr,
                                      const uint8_t **out_pay_view,
                                      uint8_t *out_want_bits)
{
    if (out_want_bits) *out_want_bits = 1u;

    for (;;) {
        size_t avail = *rx_len - *rx_pos;
        if (avail >= 64u) {
            rail_err_t derr = rail_rpc_hdr_decode(rx_buf + *rx_pos, out_hdr);
            size_t     need;
            if (derr != RAIL_OK) return (int)derr;
            need = 64u + (size_t)out_hdr->payload_len +
                   (((out_hdr->flags & RAIL_RPC_FLAG_HMAC_AUTH) != 0u) ? 32u : 0u);
            if (need > rx_cap) return (int)RAIL_ERR_NOMEM;
            if (avail >= need) {
                rail_err_t verr = rail_mesh__validate_frame(cluster, hmac_ctx, rx_buf + *rx_pos, out_hdr);
                if (verr != RAIL_OK) return (int)verr;
                if (out_pay_view) {
                    *out_pay_view = (out_hdr->payload_len > 0u) ? (rx_buf + *rx_pos + 64u) : NULL;
                }
                *rx_pos += need;
                if (*rx_pos == *rx_len) {
                    *rx_pos = 0u;
                    *rx_len = 0u;
                }
                return 1;
            }
        }

        if (*rx_pos > 0u) {
            if (avail > 0u) memmove(rx_buf, rx_buf + *rx_pos, avail);
            *rx_pos = 0u;
            *rx_len = avail;
        }
        {
            size_t   space = rx_cap - *rx_len;
            int      chunk = (space > (size_t)INT_MAX) ? INT_MAX : (int)space;
            uint64_t t0    = rail_cycles_start();
            int      n     = SSL_read(ssl, rx_buf + *rx_len, chunk);
            if (n > 0) {
                rail_metric_record(RAIL_METRIC_MTLS_ENCRYPT_DECRYPT, t0);
                *rx_len += (size_t)n;
                rail_ctr_add(RAIL_CTR_RPC_BYTES_RX, (uint64_t)n);
                continue;
            }
            {
                int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_ZERO_RETURN) return (int)RAIL_ERR_CLOSED;
                if (e == SSL_ERROR_WANT_READ)  { if (out_want_bits) *out_want_bits = 1u; return 0; }
                if (e == SSL_ERROR_WANT_WRITE) { if (out_want_bits) *out_want_bits = 2u; return 0; }
                return (int)RAIL_ERR_IO;
            }
        }
    }
}

/* Read one validated frame from buffered RX slab (zero-copy view into rx_buf!) */
static rail_err_t rail_mesh__recv_frame_buffered(SSL *ssl, rail_mesh__sock_t sock,
                                                 rail_mesh_cluster_t *cluster,
                                                 void *hmac_ctx,
                                                 uint8_t *rx_buf, size_t rx_cap,
                                                 size_t *rx_pos, size_t *rx_len,
                                                 rail_rpc_hdr_t *out_hdr,
                                                 const uint8_t **out_payload_view,
                                                 uint64_t deadline_ns,
                                                 const _Atomic(uint32_t) *stop_flag)
{
    rail_err_t err;
    size_t     total_need;

    err = rail_mesh__rxbuf_ensure(ssl, sock, rx_buf, rx_cap, rx_pos, rx_len, 64u, deadline_ns, stop_flag);
    if (err != RAIL_OK) return err;

    err = rail_rpc_hdr_decode(rx_buf + *rx_pos, out_hdr);
    if (err != RAIL_OK) return err;

    total_need = 64u + (size_t)out_hdr->payload_len +
                 (((out_hdr->flags & RAIL_RPC_FLAG_HMAC_AUTH) != 0u) ? 32u : 0u);
    if (total_need > rx_cap) return RAIL_ERR_NOMEM;

    err = rail_mesh__rxbuf_ensure(ssl, sock, rx_buf, rx_cap, rx_pos, rx_len,
                                  total_need, deadline_ns, stop_flag);
    if (err != RAIL_OK) return err;

    err = rail_mesh__validate_frame(cluster, hmac_ctx, rx_buf + *rx_pos, out_hdr);
    if (err != RAIL_OK) return err;

    if (out_payload_view) {
        *out_payload_view = (out_hdr->payload_len > 0u) ? (rx_buf + *rx_pos + 64u) : NULL;
    }
    *rx_pos += total_need;
    if (*rx_pos == *rx_len) {
        *rx_pos = 0u;
        *rx_len = 0u;
    }
    return RAIL_OK;
}

/* ========================================================================= */
/* TCP CONNECT & NON-BLOCKING mTLS 1.3 CLIENT HANDSHAKE                      */
/* ========================================================================= */

static rail_err_t rail_mesh__tcp_connect(const char *host, uint16_t port,
                                         uint64_t deadline_ns, rail_mesh__sock_t *out_sock)
{
    const char        *eff_host = (host && host[0]) ? host : "127.0.0.1";
    struct sockaddr_in sa;
    rail_mesh__sock_t  s;
    int                rc;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(port);
    if (inet_pton(AF_INET, eff_host, &sa.sin_addr) != 1) {
        /* Fallback to IPv4 DNS resolution (supports container hostnames & "localhost") */
        struct addrinfo    hints;
        struct addrinfo   *res = NULL;
        struct sockaddr_in resolved_sa;

        memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(eff_host, NULL, &hints, &res) != 0 || !res) {
            return RAIL_ERR_INVALID;
        }
        if (res->ai_family != AF_INET || !res->ai_addr ||
            (size_t)res->ai_addrlen < sizeof(resolved_sa)) {
            freeaddrinfo(res);
            return RAIL_ERR_INVALID;
        }
        memcpy(&resolved_sa, res->ai_addr, sizeof(resolved_sa));
        sa.sin_addr = resolved_sa.sin_addr;
        freeaddrinfo(res);
    }

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == RAIL_MESH__BAD_SOCK) return RAIL_ERR_IO;
    rail_mesh__sock_tune(s);
    if (!rail_mesh__sock_set_nonblock(s)) {
        rail_mesh__sock_close(s);
        return RAIL_ERR_IO;
    }

    rc = connect(s, (const struct sockaddr *)&sa, (rail_mesh__socklen_t)sizeof(sa));
    if (rc != 0) {
        int                  wait_ms;
        int                  so_err = 0;
        rail_mesh__socklen_t slen   = (rail_mesh__socklen_t)sizeof(so_err);
#if defined(_WIN32)
        int we = WSAGetLastError();
        if (we != WSAEWOULDBLOCK && we != WSAEINPROGRESS) {
            rail_mesh__sock_close(s);
            return RAIL_ERR_IO;
        }
#else
        if (errno != EINPROGRESS) {
            rail_mesh__sock_close(s);
            return RAIL_ERR_IO;
        }
#endif
        wait_ms = rail_mesh__remaining_ms(deadline_ns, 0);
        if (wait_ms <= 0 || rail_mesh__sock_wait(s, 2u, wait_ms) <= 0) {
            rail_mesh__sock_close(s);
            return RAIL_ERR_TIMEOUT;
        }
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) != 0 || so_err != 0) {
            rail_mesh__sock_close(s);
            return RAIL_ERR_IO;
        }
    }

    *out_sock = s;
    return RAIL_OK;
}

static rail_err_t rail_mesh__ssl_drive_connect(SSL *ssl, rail_mesh__sock_t sock, uint64_t deadline_ns)
{
    for (;;) {
        int rc = SSL_connect(ssl);
        if (rc == 1) return RAIL_OK;
        {
            int e = SSL_get_error(ssl, rc);
            int wait_ms;
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                return RAIL_ERR_AUTH;
            }
            wait_ms = rail_mesh__remaining_ms(deadline_ns, 50);
            if (wait_ms <= 0) return RAIL_ERR_TIMEOUT;
            if (rail_mesh__sock_wait(sock, (e == SSL_ERROR_WANT_READ) ? 1u : 2u, wait_ms) < 0) {
                return RAIL_ERR_IO;
            }
        }
    }
}

/* Fare feeds have distinct origins and trust roots from
 * the internal mesh. Never follow redirects or forward passenger headers. */
typedef struct rail_mesh__origin {
    char           host[32]; /* OpenSSL's SNI macro takes a mutable buffer. */
    atomic_flag    lock;
    _Atomic(bool)  done;
    rail_thread_t  worker;
    uint64_t       expires_ns;
    char           addr[INET_ADDRSTRLEN];
} rail_mesh__origin_t;

/* getaddrinfo can block beyond a request's deadline. Use one bounded slot per
 * fixed origin. A timed-out lookup retains only static storage and its own
 * Winsock reference. The next caller reaps it before starting another. */
static void *rail_mesh__resolve_feed(void *arg)
{
    rail_mesh__origin_t *o = arg;
    struct addrinfo hints = {0}, *res = NULL;
    memset(o->addr, 0, sizeof(o->addr));
    if (rail_mesh_net_init() == RAIL_OK) {
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(o->host, NULL, &hints, &res) == 0 && res) {
            struct sockaddr_in sa;
            if (res->ai_addr && (size_t)res->ai_addrlen >= sizeof(sa)) {
                memcpy(&sa, res->ai_addr, sizeof(sa));
                if (!inet_ntop(AF_INET, &sa.sin_addr, o->addr, sizeof(o->addr))) o->addr[0] = 0;
            }
            freeaddrinfo(res);
        }
        rail_mesh_net_cleanup();
    }
    o->expires_ns = rail_ns_now() + (o->addr[0] ? UINT64_C(60000000000) : UINT64_C(1000000000));
    atomic_store_explicit(&o->done, true, memory_order_release);
    return NULL;
}

static rail_err_t rail_mesh__feed_connect(rail_mesh__origin_t *o, uint64_t deadline,
                                          rail_mesh__sock_t *sock)
{
    char addr[INET_ADDRSTRLEN];
    rail_err_t err = RAIL_OK;
    while (atomic_flag_test_and_set_explicit(&o->lock, memory_order_acquire)) {
        if (rail_ns_now() >= deadline) return RAIL_ERR_TIMEOUT;
        rail_sleep_ms(1);
    }
    if (!o->worker.active && rail_ns_now() >= o->expires_ns) {
        atomic_store_explicit(&o->done, false, memory_order_relaxed);
        err = rail_thread_create(&o->worker, rail_mesh__resolve_feed, o);
        if (err != RAIL_OK) goto unlock;
    }
    if (o->worker.active) {
        while (!atomic_load_explicit(&o->done, memory_order_acquire)) {
            if (rail_ns_now() >= deadline) { err = RAIL_ERR_TIMEOUT; goto unlock; }
            rail_sleep_ms(1);
        }
        err = rail_thread_join(&o->worker);
        if (err != RAIL_OK) goto unlock;
    }
    memcpy(addr, o->addr, sizeof(addr));
    if (!addr[0]) err = RAIL_ERR_IO;
unlock:
    atomic_flag_clear_explicit(&o->lock, memory_order_release);
    if (err != RAIL_OK) return err;
    if (rail_ns_now() >= deadline) return RAIL_ERR_TIMEOUT;
    return rail_mesh__tcp_connect(addr, 443u, deadline, sock);
}

typedef struct rail_mesh__feed {
    SSL              *ssl;
    rail_mesh__sock_t sock;
    uint64_t          deadline;
    size_t            pos, len;
    char              bytes[8192];
} rail_mesh__feed_t;

/* One small write with SSL_MODE_ENABLE_PARTIAL_WRITE disabled, then buffered
 * reads. Keep these bytes out of RPC telemetry and respect one total deadline. */
static rail_err_t rail_mesh__feed_io(rail_mesh__feed_t *f, const char *req, int len)
{
    for (;;) {
        int n, e, ms;
        if (rail_ns_now() >= f->deadline) return RAIL_ERR_TIMEOUT;
        ERR_clear_error();
        n = req ? SSL_write(f->ssl, req, len) : SSL_read(f->ssl, f->bytes, (int)sizeof(f->bytes));
        if (n > 0) {
            if (req) return n == len ? RAIL_OK : RAIL_ERR_IO;
            f->pos = 0u;
            f->len = (size_t)n;
            return RAIL_OK;
        }
        e = SSL_get_error(f->ssl, n);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return RAIL_ERR_IO;
        ms = rail_mesh__remaining_ms(f->deadline, 0);
        if (!ms) return RAIL_ERR_TIMEOUT;
        if (rail_mesh__sock_wait(f->sock, e == SSL_ERROR_WANT_READ ? 1u : 2u, ms) < 0)
            return RAIL_ERR_IO;
    }
}

static rail_err_t rail_mesh__feed_line(rail_mesh__feed_t *f, char *line, size_t cap)
{
    size_t n = 0u;
    bool cr = false;
    for (;;) {
        unsigned char c;
        if (f->pos == f->len) {
            rail_err_t err = rail_mesh__feed_io(f, NULL, 0);
            if (err != RAIL_OK) return err;
        }
        c = (unsigned char)f->bytes[f->pos++];
        if (cr) {
            line[n] = 0;
            return c == '\n' ? RAIL_OK : RAIL_ERR_INVALID;
        }
        if (c == '\r') { cr = true; continue; }
        if ((c < 32u && c != '\t') || c == 127u || n + 1u >= cap) return RAIL_ERR_INVALID;
        line[n++] = (char)c;
    }
}

static bool rail_mesh__feed_number(const char *s, unsigned base, size_t *out)
{
    size_t n = 0;
    if (!*s) return false;
    for (; *s; ++s) {
        unsigned d;
        if (*s >= '0' && *s <= '9') d = (unsigned)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a') + 10u;
        else if (*s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A') + 10u;
        else return false;
        if (d >= base || n > (SIZE_MAX - d) / base) return false;
        n = n * base + d;
    }
    *out = n;
    return true;
}

/* A single response per connection. Only explicit lengths or chunked framing
 * are accepted, so EOF never turns an incomplete document into a success. */
static rail_err_t rail_mesh__feed_response(rail_mesh__feed_t *f, rail_buf_t *body, unsigned *status)
{
    char line[2048];
    bool chunked = false, sized = false;
    size_t n = 0, headers = 0;
    rail_err_t err = rail_mesh__feed_line(f, line, sizeof(line));
    if (err != RAIL_OK) return err;
    if (strncmp(line, "HTTP/1.1 ", 9u) || line[9] < '2' || line[9] > '5' ||
        line[10] < '0' || line[10] > '9' || line[11] < '0' || line[11] > '9' ||
        (line[12] != ' ' && line[12] != 0)) return RAIL_ERR_INVALID;
    *status = (unsigned)((line[9] - '0') * 100 + (line[10] - '0') * 10 + line[11] - '0');
    for (;;) {
        char *v, *end;
        err = rail_mesh__feed_line(f, line, sizeof(line));
        if (err != RAIL_OK) return err;
        if (!line[0]) break;
        headers += strlen(line) + 2u;
        v = strchr(line, ':');
        if (headers > 16384u || !v || v == line) return RAIL_ERR_INVALID;
        *v++ = 0;
        if (strpbrk(line, " \t")) return RAIL_ERR_INVALID;
        while (*v == ' ' || *v == '\t') ++v;
        end = v + strlen(v);
        while (end > v && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
        if (!OPENSSL_strcasecmp(line, "Content-Length")) {
            if (sized || chunked || !rail_mesh__feed_number(v, 10u, &n)) return RAIL_ERR_INVALID;
            sized = true;
        } else if (!OPENSSL_strcasecmp(line, "Transfer-Encoding")) {
            if (sized || chunked || OPENSSL_strcasecmp(v, "chunked")) return RAIL_ERR_INVALID;
            chunked = true;
        } else if (!OPENSSL_strcasecmp(line, "Content-Encoding") && OPENSSL_strcasecmp(v, "identity"))
            return RAIL_ERR_INVALID;
    }
    if (*status == 204u || *status == 304u) return RAIL_OK;
    if (!sized && !chunked) return RAIL_ERR_INVALID;
    for (;;) {
        if (chunked) {
            char *ext;
            err = rail_mesh__feed_line(f, line, sizeof(line));
            if (err != RAIL_OK) return err;
            ext = strchr(line, ';');
            if (ext) *ext = 0;
            if (!rail_mesh__feed_number(line, 16u, &n)) return RAIL_ERR_INVALID;
        }
        if (n >= body->cap - body->len) return RAIL_ERR_NOMEM;
        bool last = n == 0u;
        while (n) {
            size_t take;
            if (f->pos == f->len) {
                err = rail_mesh__feed_io(f, NULL, 0);
                if (err != RAIL_OK) return err;
            }
            take = f->len - f->pos;
            if (take > n) take = n;
            memcpy(body->data + body->len, f->bytes + f->pos, take);
            body->len += take;
            f->pos += take;
            n -= take;
        }
        if (!chunked) return RAIL_OK;
        /* Neither service uses trailers. Reject them instead of merging fields. */
        err = rail_mesh__feed_line(f, line, sizeof(line));
        if (err != RAIL_OK) return err;
        if (line[0]) return RAIL_ERR_INVALID;
        if (last) return RAIL_OK;
    }
}

typedef enum rail_mesh__feed_id {
    RAIL_MESH__TRANSCAPI, RAIL_MESH__TFL
} rail_mesh__feed_id_t;

/* Only two NaPTAN rail stop IDs. No query, escaping or suffix is needed. */
static bool rail_mesh__tfl_path(const char *p)
{
    for (unsigned i = 0u; i < 2u; ++i) {
        const char *prefix = i == 0u ? "/StopPoint/" : "/FareTo/";
        size_t n = strlen(prefix);
        if (strncmp(p, prefix, n)) return false;
        p += n;
        if (strncmp(p, "910G", 4u)) return false;
        n = 4u;
        while (n < 20u && ((p[n] >= 'A' && p[n] <= 'Z') || (p[n] >= '0' && p[n] <= '9'))) ++n;
        if (n < 5u) return false;
        p += n;
    }
    return *p == 0;
}

static bool rail_mesh__feed_path(const char *path, rail_mesh__feed_id_t id)
{
    static const char prefix[] = "/v1/rail/fares.json?";
    const char *q;
    if (!path) return false;
    if (id == RAIL_MESH__TFL) return rail_mesh__tfl_path(path);
    if (id != RAIL_MESH__TRANSCAPI || strncmp(path, prefix, sizeof(prefix) - 1u)) return false;
    q = path + sizeof(prefix) - 1u;
    if (!*q) return false;
    for (; *q; ++q) {
        if (q - path >= 1024) return false;
        if ((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') ||
            (*q >= '0' && *q <= '9') || strchr("=&-_.:,", *q)) continue;
        return false;
    }
    return true;
}

static rail_err_t rail_mesh__feed_get(rail_mesh__feed_id_t id, const char *path,
                                      const char *key, rail_buf_t *body, unsigned *status)
{
    static rail_mesh__origin_t origins[] = {
        [RAIL_MESH__TRANSCAPI] = { .host = "api.transcapi.com", .lock = ATOMIC_FLAG_INIT },
        [RAIL_MESH__TFL]       = { .host = "api.tfl.gov.uk", .lock = ATOMIC_FLAG_INIT }
    };
    rail_mesh__origin_t *o = &origins[id];
    const bool needs_key = id == RAIL_MESH__TRANSCAPI;
    rail_mesh__feed_t f = { .sock = RAIL_MESH__BAD_SOCK };
    SSL_CTX *ctx = NULL;
    X509_VERIFY_PARAM *param;
    char request[2048];
    int len;
    rail_err_t err;
    if (status) *status = 0u;
    if (!body || !body->data || !body->cap) return RAIL_ERR_INVALID;
    rail_buf_init(body, body->data, body->cap);
    if (!status || !rail_mesh__feed_path(path, id)) return RAIL_ERR_INVALID;
    if (needs_key) {
        if (!key || !*key) return RAIL_ERR_INVALID;
        for (size_t i = 0u; key[i]; ++i)
            if (i >= 512u || key[i] < '!' || key[i] > '~') return RAIL_ERR_INVALID;
    }
    f.deadline = rail_ns_now() + UINT64_C(6000000000);
    err = rail_mesh_net_init();
    if (err != RAIL_OK) return err;
    err = rail_mesh__feed_connect(o, f.deadline, &f.sock);
    if (err != RAIL_OK) goto cleanup;
    err = RAIL_ERR_AUTH;
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) goto cleanup;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
#if defined(_WIN32) && OPENSSL_VERSION_NUMBER >= 0x30200000L
    if (SSL_CTX_load_verify_store(ctx, "org.openssl.winstore:") != 1) goto cleanup;
#else
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) goto cleanup;
#endif
    f.ssl = SSL_new(ctx);
    if (!f.ssl || !rail_mesh__attach_ssl_socket(f.ssl, f.sock) ||
        SSL_set_tlsext_host_name(f.ssl, o->host) != 1) goto cleanup;
    param = SSL_get0_param(f.ssl);
    if (!param || X509_VERIFY_PARAM_set1_host(param, o->host, 0u) != 1) goto cleanup;
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    ERR_clear_error();
    err = rail_mesh__ssl_drive_connect(f.ssl, f.sock, f.deadline);
    if (err != RAIL_OK) goto cleanup;
    if (SSL_get_verify_result(f.ssl) != X509_V_OK) { err = RAIL_ERR_AUTH; goto cleanup; }
    len = snprintf(request, sizeof(request),
                   "GET %s HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\n"
                   "Accept-Encoding: identity\r\nConnection: close\r\nUser-Agent: Rail/2\r\n%s%s%s\r\n",
                   path, o->host, needs_key ? "X-Api-Key: " : "", needs_key ? key : "",
                   needs_key ? "\r\n" : "");
    err = len > 0 && (size_t)len < sizeof(request)
        ? rail_mesh__feed_io(&f, request, len) : RAIL_ERR_OVERFLOW;
    rail_secure_zero(request, sizeof(request));
    if (err == RAIL_OK) err = rail_mesh__feed_response(&f, body, status);
cleanup:
    if (err == RAIL_OK) {
        body->data[body->len] = 0;
        (void)SSL_shutdown(f.ssl);
    } else {
        *status = 0u;
        body->len = 0u;
        body->data[0] = 0;
        body->truncated = err == RAIL_ERR_NOMEM;
    }
    SSL_free(f.ssl);
    SSL_CTX_free(ctx);
    rail_mesh__sock_close(f.sock);
    rail_mesh_net_cleanup();
    ERR_clear_error();
    return err;
}

RAIL_DEF rail_err_t rail_mesh_transcapi_get(const char *path, const char *key,
                                           rail_buf_t *body, unsigned *status)
{
    return rail_mesh__feed_get(RAIL_MESH__TRANSCAPI, path, key, body, status);
}

RAIL_DEF rail_err_t rail_mesh_tfl_get(const char *path, rail_buf_t *body, unsigned *status)
{
    return rail_mesh__feed_get(RAIL_MESH__TFL, path, NULL, body, status);
}

/* ========================================================================= */
/* PRE-WARMED PERSISTENT POOLED mTLS 1.3 CLIENT                              */
/* ========================================================================= */

/* Published buckets remain valid until the pool is destroyed. */
static rail_mesh_pool_peer_t *rail_mesh__pool_find_bucket(rail_mesh_pool_t *pool, uint32_t node_id)
{
    uint32_t cnt = atomic_load_explicit(&pool->bucket_count, memory_order_acquire);
    for (uint32_t i = 0u; i < cnt; ++i) {
        if (pool->buckets[i].node_id == node_id) return &pool->buckets[i];
    }
    return NULL;
}

static rail_mesh_pool_peer_t *rail_mesh__pool_get_bucket(rail_mesh_pool_t *pool, uint32_t node_id)
{
    uint32_t               k, cur_cnt;
    size_t                 per_conn, slab_sz;
    uint8_t               *slab = NULL;
    rail_mesh_pool_peer_t *b = rail_mesh__pool_find_bucket(pool, node_id);
    if (b) return b;

    /* Cold path: allocate I/O slab OUTSIDE pool_lock so concurrent peers never stall on allocator */
    per_conn = (size_t)RAIL_MESH_POOL_IO_BUF_CAP * 2u;
    slab_sz  = (size_t)pool->conns_per_peer * per_conn;
    slab     = (uint8_t *)calloc(1u, slab_sz);
    if (!slab) return NULL;

    rail_mutex_lock(&pool->pool_lock);
    b = rail_mesh__pool_find_bucket(pool, node_id);
    if (b) goto unlock;
    cur_cnt = atomic_load_explicit(&pool->bucket_count, memory_order_relaxed);
    if (cur_cnt < RAIL_MESH_MAX_PEERS) {
        b = &pool->buckets[cur_cnt];
        memset(b, 0, sizeof(*b));
        b->node_id    = node_id;
        b->conn_count = pool->conns_per_peer;
        if (rail_mutex_init(&b->ticket_lock) != RAIL_OK) {
            b = NULL;
            goto unlock;
        }
        for (k = 0u; k < b->conn_count; k++) {
            uint8_t *cbase = slab + (size_t)k * per_conn;
            if (rail_mutex_init(&b->conns[k].io_lock) != RAIL_OK) goto err_connections;
            b->conns[k].sock_fd         = (intptr_t)(-1);
            b->conns[k].peer_node_id    = node_id;
            b->conns[k].pending_discard = 0u;
            atomic_store_explicit(&b->conns[k].claimed, 0u, memory_order_relaxed);
            b->conns[k].tx_buf          = cbase;
            b->conns[k].rx_buf          = cbase + RAIL_MESH_POOL_IO_BUF_CAP;
            b->conns[k].hmac_ctx        = rail_mesh__hmac_ctx_create(pool->cluster);
        }
        b->io_slab = slab;
        slab = NULL; /* Transfer only after every connection is ready. */
        atomic_store_explicit(&pool->bucket_count, cur_cnt + 1u, memory_order_release);
    }
    goto unlock;

err_connections:
    while (k > 0u) {
        --k;
        rail_mesh__hmac_ctx_free(b->conns[k].hmac_ctx);
        rail_mutex_destroy(&b->conns[k].io_lock);
    }
    rail_mutex_destroy(&b->ticket_lock);
    b = NULL;
unlock:
    rail_mutex_unlock(&pool->pool_lock);
    if (slab) free(slab);
    return b;
}

/* Blocking exclusive connection claim (serializes normal callers via OS mutex + claimed bit) */
static void rail_mesh__conn_lock(rail_mesh_pool_conn_t *c)
{
    uint32_t spins = 0u;
    rail_mutex_lock(&c->io_lock);
    for (;;) {
        uint32_t expected = 0u;
        if (atomic_compare_exchange_weak_explicit(&c->claimed, &expected, 1u,
                                                  memory_order_acquire, memory_order_relaxed)) {
            return;
        }
        if (++spins < 64u) RAIL_MESH__CPU_RELAX();
        else rail_sleep_ms(1u);
    }
}

static void rail_mesh__conn_unlock(rail_mesh_pool_conn_t *c)
{
    atomic_store_explicit(&c->claimed, 0u, memory_order_release);
    rail_mutex_unlock(&c->io_lock);
}

/* Never wait for a second connection while holding the primary. */
static bool rail_mesh__conn_trylock_noblock(rail_mesh_pool_conn_t *c)
{
    uint32_t expected = 0u;
    return atomic_compare_exchange_strong_explicit(&c->claimed, &expected, 1u,
                                                   memory_order_acquire, memory_order_relaxed);
}

static void rail_mesh__conn_unlock_noblock(rail_mesh_pool_conn_t *c)
{
    atomic_store_explicit(&c->claimed, 0u, memory_order_release);
}

/* Caller must exclusively own the connection via its claimed bit. */
static void rail_mesh__pool_conn_reset_locked(rail_mesh_pool_conn_t *c)
{
    if (c->ssl) {
        rail_mesh__ssl_close_clean((SSL *)c->ssl);
        c->ssl = NULL;
    }
    if (c->sock_fd >= 0) {
        rail_mesh__sock_close(rail_mesh__handle_to_sock(c->sock_fd));
        c->sock_fd = (intptr_t)(-1);
    }
    c->rx_pos          = 0u;
    c->rx_len          = 0u;
    c->pending_discard = 0u;
    c->connected       = false;
    c->session_reused  = false;
    c->peer_spiffe[0]  = '\0';
}

/* Drain any FIFO stale replies left in-flight by earlier non-destructive hedged wins.
 * Caller MUST hold conn->io_lock. */
static rail_err_t rail_mesh__pool_drain_stale_locked(rail_mesh_pool_t *pool,
                                                     rail_mesh_pool_conn_t *conn,
                                                     uint64_t deadline_ns)
{
    while (conn->pending_discard > 0u) {
        rail_rpc_hdr_t disc_hdr;
        const uint8_t *disc_pay = NULL;
        rail_err_t     derr;

        derr = rail_mesh__recv_frame_buffered((SSL *)conn->ssl,
                                              rail_mesh__handle_to_sock(conn->sock_fd),
                                              pool->cluster, conn->hmac_ctx,
                                              conn->rx_buf, RAIL_MESH_POOL_IO_BUF_CAP,
                                              &conn->rx_pos, &conn->rx_len,
                                              &disc_hdr, &disc_pay, deadline_ns, NULL);
        if (derr != RAIL_OK) {
            return derr;
        }
        conn->frames_recv++;
        conn->pending_discard--;
    }
    return RAIL_OK;
}

/* Both the regular lock and the backup trylock acquire the claimed bit. */
static rail_err_t rail_mesh__pool_conn_ensure_locked(rail_mesh_pool_t *pool,
                                                     rail_mesh_pool_peer_t *bucket,
                                                     rail_mesh_pool_conn_t *c,
                                                     const rail_mesh__peer_snap_t *peer_info,
                                                     uint64_t deadline_ns)
{
    rail_mesh__sock_t sock = RAIL_MESH__BAD_SOCK;
    SSL              *ssl  = NULL;
    SSL_SESSION      *tick = NULL;
    char              peer_cell[32];
    rail_mesh_role_t  peer_role;
    rail_err_t        err;

    if (c->connected && c->ssl && c->sock_fd >= 0) {
        rail_ctr_add(RAIL_CTR_MTLS_POOL_HITS, 1u);
        return RAIL_OK;
    }

    rail_mesh__pool_conn_reset_locked(c);
    err = rail_mesh__tcp_connect(peer_info->host, peer_info->port, deadline_ns, &sock);
    if (err != RAIL_OK) return err;

    ssl = SSL_new((SSL_CTX *)pool->pki->client_ctx);
    if (!ssl || !rail_mesh__attach_ssl_socket(ssl, sock)) {
        err = RAIL_ERR_CRYPTO;
        goto fail;
    }
    SSL_set_app_data(ssl, bucket);

    /* Pop single-use TLS 1.3 session ticket if cached for this peer */
    rail_mutex_lock(&bucket->ticket_lock);
    tick = (SSL_SESSION *)bucket->ticket;
    bucket->ticket = NULL;
    rail_mutex_unlock(&bucket->ticket_lock);

    if (tick) {
        (void)SSL_set_session(ssl, tick);
        SSL_SESSION_free(tick);
        tick = NULL;
    }

    err = rail_mesh__ssl_drive_connect(ssl, sock, deadline_ns);
    if (err != RAIL_OK) {
        if (pool->cluster) {
            atomic_fetch_add_explicit(&pool->cluster->tls_rogue_cert_rejects, 1u, memory_order_relaxed);
        }
        goto fail;
    }

    /* Fail-closed SPIFFE URI SAN, cell, role, and pinned-SPIFFE verification */
    if (!rail_mesh__extract_peer_spiffe(ssl, c->peer_spiffe, sizeof(c->peer_spiffe)) ||
        !rail_mesh_spiffe_parse(c->peer_spiffe, peer_cell, sizeof(peer_cell), &peer_role, NULL, 0u) ||
        strcmp(peer_cell, pool->pki->cell_name) != 0 ||
        (peer_role != (rail_mesh_role_t)peer_info->role &&
         peer_role != RAIL_ROLE_CLUSTER &&
         peer_info->role != (uint8_t)RAIL_ROLE_CLUSTER) ||
        (peer_info->spiffe_id[0] != '\0' && strcmp(c->peer_spiffe, peer_info->spiffe_id) != 0)) {
        if (pool->cluster) {
            atomic_fetch_add_explicit(&pool->cluster->tls_rogue_cert_rejects, 1u, memory_order_relaxed);
        }
        err = RAIL_ERR_AUTH;
        goto fail;
    }

    c->sock_fd        = rail_mesh__sock_to_handle(sock);
    c->ssl            = ssl;
    c->connected      = true;
    c->session_reused = (SSL_session_reused(ssl) == 1);
    c->last_used_ns   = rail_ns_now();

    if (c->session_reused) {
        rail_ctr_add(RAIL_CTR_MTLS_SESSION_REUSES, 1u);
    } else {
        rail_ctr_add(RAIL_CTR_MTLS_HANDSHAKES, 1u);
    }
    return RAIL_OK;

fail:
    if (ssl) rail_mesh__ssl_close_clean(ssl);
    if (sock != RAIL_MESH__BAD_SOCK) rail_mesh__sock_close(sock);
    return err;
}

RAIL_DEF rail_err_t rail_mesh_pool_init(rail_mesh_pool_t *pool,
                                        rail_mesh_pki_t *pki,
                                        rail_mesh_cluster_t *cluster,
                                        uint32_t conns_per_peer,
                                        uint32_t timeout_ms)
{
    if (!pool || !pki || !pki->initialized || !cluster) return RAIL_ERR_INVALID;
    memset(pool, 0, sizeof(*pool));
    if (rail_mesh_net_init() != RAIL_OK) return RAIL_ERR_IO;
    if (rail_mutex_init(&pool->pool_lock) != RAIL_OK) {
        rail_mesh_net_cleanup();
        return RAIL_ERR_IO;
    }

    pool->pki            = pki;
    pool->cluster        = cluster;
    pool->conns_per_peer = (conns_per_peer == 0u) ? 2u :
                           (conns_per_peer > RAIL_MESH_MAX_CONNS_PER_PEER ? RAIL_MESH_MAX_CONNS_PER_PEER : conns_per_peer);
    pool->timeout_ms     = (timeout_ms == 0u) ? RAIL_MESH_DEFAULT_TIMEOUT_MS : timeout_ms;
    pool->net_inited     = true;
    atomic_store_explicit(&pool->next_req_id, 1u, memory_order_relaxed);
    atomic_store_explicit(&pool->bucket_count, 0u, memory_order_relaxed);
    return RAIL_OK;
}

RAIL_DEF void rail_mesh_pool_destroy(rail_mesh_pool_t *pool)
{
    uint32_t cnt, i, k;
    if (!pool || !pool->net_inited) return;

    cnt = atomic_load_explicit(&pool->bucket_count, memory_order_acquire);
    if (cnt > RAIL_MESH_MAX_PEERS) cnt = RAIL_MESH_MAX_PEERS;
    for (i = 0u; i < cnt; i++) {
        rail_mesh_pool_peer_t *b = &pool->buckets[i];
        for (k = 0u; k < b->conn_count; k++) {
            rail_mesh__conn_lock(&b->conns[k]);
            rail_mesh__pool_conn_reset_locked(&b->conns[k]);
            rail_mesh__hmac_ctx_free(b->conns[k].hmac_ctx);
            b->conns[k].hmac_ctx = NULL;
            rail_mesh__conn_unlock(&b->conns[k]);
            rail_mutex_destroy(&b->conns[k].io_lock);
        }
        free(b->io_slab);
        b->io_slab = NULL;
        rail_mutex_lock(&b->ticket_lock);
        if (b->ticket) {
            SSL_SESSION_free((SSL_SESSION *)b->ticket);
            b->ticket = NULL;
        }
        rail_mutex_unlock(&b->ticket_lock);
        rail_mutex_destroy(&b->ticket_lock);
    }
    rail_mutex_destroy(&pool->pool_lock);
    memset(pool, 0, sizeof(*pool));
    rail_mesh_net_cleanup();
}

RAIL_DEF void rail_mesh_pool_close_peer(rail_mesh_pool_t *pool, uint32_t node_id)
{
    rail_mesh_pool_peer_t *b;
    uint32_t k;
    if (!pool) return;
    b = rail_mesh__pool_find_bucket(pool, node_id);
    if (!b) return;
    for (k = 0u; k < b->conn_count; k++) {
        rail_mesh__conn_lock(&b->conns[k]);
        rail_mesh__pool_conn_reset_locked(&b->conns[k]);
        rail_mesh__conn_unlock(&b->conns[k]);
    }
}

RAIL_DEF rail_err_t rail_mesh_pool_prewarm(rail_mesh_pool_t *pool)
{
    rail_mesh__peer_snap_t snapshot[RAIL_MESH_MAX_PEERS];
    uint32_t               cnt = 0u, i, k;
    uint64_t               deadline_ns;
    rail_err_t             first_err = RAIL_OK;

    if (!pool || !pool->cluster) return RAIL_ERR_INVALID;
    cnt = atomic_load_explicit(&pool->cluster->peer_count, memory_order_acquire);
    if (cnt > RAIL_MESH_MAX_PEERS) cnt = RAIL_MESH_MAX_PEERS;
    for (i = 0u; i < cnt; i++) {
        rail_mesh__peer_read_snap(&pool->cluster->peers[i], &snapshot[i]);
    }

    deadline_ns = rail_ns_now() + (uint64_t)pool->timeout_ms * UINT64_C(1000000);
    for (i = 0u; i < cnt; i++) {
        rail_mesh_pool_peer_t *b;
        if (snapshot[i].state != (uint8_t)RAIL_NODE_ALIVE) continue;
        b = rail_mesh__pool_get_bucket(pool, snapshot[i].node_id);
        if (!b) {
            if (first_err == RAIL_OK) first_err = RAIL_ERR_NOMEM;
            continue;
        }
        for (k = 0u; k < b->conn_count; k++) {
            rail_err_t err;
            rail_mesh__conn_lock(&b->conns[k]);
            err = rail_mesh__pool_conn_ensure_locked(pool, b, &b->conns[k], &snapshot[i], deadline_ns);
            rail_mesh__conn_unlock(&b->conns[k]);
            if (err != RAIL_OK && first_err == RAIL_OK) first_err = err;
        }
    }
    return first_err;
}

RAIL_DEF rail_err_t rail_mesh_call_peer(rail_mesh_pool_t *pool,
                                        uint32_t target_node_id,
                                        rail_shard_domain_t domain,
                                        uint64_t shard_key,
                                        rail_rpc_op_t opcode,
                                        uint16_t flags,
                                        uint32_t deadline_ms,
                                        const uint8_t *req_payload,
                                        uint32_t req_len,
                                        uint8_t *resp_buf,
                                        uint32_t resp_cap,
                                        uint32_t *out_resp_len,
                                        rail_rpc_hdr_t *out_resp_hdr)
{
    rail_mesh__peer_snap_t peer_info;
    rail_mesh_pool_peer_t *bucket;
    rail_mesh_pool_conn_t *conn;
    rail_rpc_hdr_t         req_hdr, rx_hdr;
    uint32_t               slot_idx, eff_dl, cur_epoch, self_id;
    uint64_t               t_acq, t_rtt, deadline_ns;
    int                    attempt;
    rail_err_t             err = RAIL_ERR_IO;

    if (!pool || !pool->cluster || (!req_payload && req_len > 0u)) return RAIL_ERR_INVALID;
    if (!resp_buf && resp_cap > 0u) return RAIL_ERR_INVALID;
    if (out_resp_len) *out_resp_len = 0u;

    /* 100% lock-free peer lookup & epoch read (zero cluster->lock!) */
    if (!rail_mesh__find_peer_lockfree(pool->cluster, target_node_id, &peer_info)) {
        return RAIL_ERR_NOT_FOUND;
    }
    cur_epoch = atomic_load_explicit(&pool->cluster->ring_epoch_atomic, memory_order_acquire);
    self_id   = pool->cluster->self_node_id;

    eff_dl      = (deadline_ms == 0u) ? pool->timeout_ms : deadline_ms;
    deadline_ns = rail_ns_now() + (uint64_t)eff_dl * UINT64_C(1000000);

    t_acq  = rail_cycles_start();
    bucket = rail_mesh__pool_get_bucket(pool, target_node_id);
    if (!bucket || bucket->conn_count == 0u) return RAIL_ERR_NOMEM;
    slot_idx = atomic_fetch_add_explicit(&bucket->rr_cursor, 1u, memory_order_relaxed) % bucket->conn_count;
    conn     = &bucket->conns[slot_idx];
    rail_mesh__conn_lock(conn);
    rail_metric_record(RAIL_METRIC_MTLS_POOL_ACQUIRE, t_acq);

    t_rtt = rail_cycles_start();

    memset(&req_hdr, 0, sizeof(req_hdr));
    req_hdr.magic          = RAIL_RPC_MAGIC;
    req_hdr.version        = RAIL_RPC_VERSION;
    req_hdr.shard_domain   = (uint8_t)domain;
    req_hdr.opcode         = (uint16_t)opcode;
    req_hdr.flags          = (uint16_t)(flags | RAIL_RPC_FLAG_REQUEST);
    if (!rail_rpc_op_allows_0rtt((uint16_t)opcode) || domain == RAIL_DOMAIN_PAYMENT_CDE) {
        req_hdr.flags |= (uint16_t)RAIL_RPC_FLAG_NO_0RTT;
    }
    req_hdr.payload_len    = req_len;
    req_hdr.request_id     = atomic_fetch_add_explicit(&pool->next_req_id, 1u, memory_order_relaxed);
    req_hdr.shard_key      = shard_key;
    req_hdr.ring_epoch     = cur_epoch;
    req_hdr.deadline_ms    = eff_dl;
    req_hdr.fencing_token  = peer_info.fencing_token;
    req_hdr.sender_node_id = self_id;

    /* A stale connection may drop the reply after a write committed. Use
     * the same replay policy for reconnects as for cross-peer failover. */
    for (attempt = 0; attempt < 2; attempt++) {
        bool can_retry = conn->connected && attempt == 0 &&
            ((flags & RAIL_RPC_FLAG_IDEMPOTENT) != 0u || rail_rpc_op_allows_0rtt((uint16_t)opcode));
        size_t         tx_len        = 0u;
        const uint8_t *rx_payload    = NULL;

        err = rail_mesh__pool_conn_ensure_locked(pool, bucket, conn, &peer_info, deadline_ns);
        if (err != RAIL_OK) break;

        err = rail_mesh__pack_frame(conn->tx_buf, RAIL_MESH_POOL_IO_BUF_CAP, conn->hmac_ctx,
                                    pool->cluster, &req_hdr, req_payload, false, &tx_len);
        if (err != RAIL_OK) break;

        err = rail_mesh__ssl_write_all((SSL *)conn->ssl, rail_mesh__handle_to_sock(conn->sock_fd),
                                       conn->tx_buf, tx_len, deadline_ns);
        if (err != RAIL_OK) {
            rail_mesh__pool_conn_reset_locked(conn);
            if (can_retry) continue;
            break;
        }
        conn->frames_sent++;

        if (conn->pending_discard > 0u) {
            err = rail_mesh__pool_drain_stale_locked(pool, conn, deadline_ns);
            if (err != RAIL_OK) {
                rail_mesh__pool_conn_reset_locked(conn);
                if (can_retry && (err == RAIL_ERR_CLOSED || err == RAIL_ERR_IO)) {
                    continue;
                }
                break;
            }
        }

        err = rail_mesh__recv_frame_buffered((SSL *)conn->ssl, rail_mesh__handle_to_sock(conn->sock_fd),
                                             pool->cluster, conn->hmac_ctx,
                                             conn->rx_buf, RAIL_MESH_POOL_IO_BUF_CAP,
                                             &conn->rx_pos, &conn->rx_len,
                                             &rx_hdr, &rx_payload, deadline_ns, NULL);
        if (err != RAIL_OK) {
            rail_mesh__pool_conn_reset_locked(conn);
            if (can_retry && (err == RAIL_ERR_CLOSED || err == RAIL_ERR_IO)) {
                continue;
            }
            break;
        }

        conn->frames_recv++;
        conn->last_used_ns = rail_ns_now();

        if (rx_hdr.request_id != req_hdr.request_id) {
            rail_mesh__pool_conn_reset_locked(conn);
            err = RAIL_ERR_TAMPERED;
            break;
        }
        if (rx_hdr.payload_len > resp_cap) {
            err = RAIL_ERR_NOMEM;
            break;
        }
        if (rx_hdr.payload_len > 0u && rx_payload && resp_buf) {
            memcpy(resp_buf, rx_payload, (size_t)rx_hdr.payload_len);
        }
        if ((rx_hdr.flags & RAIL_RPC_FLAG_DRAINING) != 0u) {
            (void)rail_mesh_cluster_set_peer_state(pool->cluster, target_node_id, RAIL_NODE_DRAINING, 0u);
        }
        if (out_resp_len) *out_resp_len = rx_hdr.payload_len;
        if (out_resp_hdr) *out_resp_hdr = rx_hdr;
        err = rail_mesh__wire_status_to_err(rx_hdr.status_code);
        break;
    }

    rail_mesh__conn_unlock(conn);

    {
        uint64_t dt_cyc = rail_mesh__cycles_delta(t_rtt);
        uint32_t rtt_us = (uint32_t)(rail_cycles_to_ns(dt_cyc) / 1000u);
        rail_metric_record_cycles(RAIL_METRIC_MTLS_WIRE_RTT, dt_cyc);
        rail_mesh_cluster_record_peer_sample(pool->cluster, target_node_id, rtt_us, 0u, err == RAIL_OK);
    }
    return err;
}

RAIL_DEF rail_err_t rail_mesh_call(rail_mesh_pool_t *pool,
                                   rail_shard_domain_t domain,
                                   uint64_t shard_key,
                                   rail_rpc_op_t opcode,
                                   uint16_t flags,
                                   uint32_t deadline_ms,
                                   const uint8_t *req_payload,
                                   uint32_t req_len,
                                   uint8_t *resp_buf,
                                   uint32_t resp_cap,
                                   uint32_t *out_resp_len,
                                   rail_rpc_hdr_t *out_resp_hdr)
{
    uint32_t   prim_id = 0u, bak_id = 0u;
    rail_err_t err;

    if (!pool || !pool->cluster) return RAIL_ERR_INVALID;
    err = rail_mesh_route_shard(pool->cluster, domain, shard_key, &prim_id, &bak_id);
    if (err != RAIL_OK) return err;

    err = rail_mesh_call_peer(pool, prim_id, domain, shard_key, opcode, flags, deadline_ms,
                              req_payload, req_len, resp_buf, resp_cap, out_resp_len, out_resp_hdr);
    if (err == RAIL_OK) return RAIL_OK;

    /* Automatic failover to AZ-diverse backup peer on transport/timeout failure */
    if (bak_id != 0u && (err == RAIL_ERR_IO || err == RAIL_ERR_TIMEOUT || err == RAIL_ERR_CLOSED)) {
        (void)rail_mesh_cluster_set_peer_state(pool->cluster, prim_id, RAIL_NODE_SUSPECT, 0u);
        if ((flags & RAIL_RPC_FLAG_IDEMPOTENT) != 0u || rail_rpc_op_allows_0rtt((uint16_t)opcode)) {
            err = rail_mesh_call_peer(pool, bak_id, domain, shard_key, opcode, flags, deadline_ms,
                                      req_payload, req_len, resp_buf, resp_cap, out_resp_len, out_resp_hdr);
        }
    }
    return err;
}

/* Helper for non-destructive hedged read: try pulling matching response (discarding FIFO stale replies).
 * Returns: 1 = matched response parsed, 0 = still pending (*want_bits updated), <0 = fatal rail_err_t. */
static int rail_mesh__hedged_try_recv(rail_mesh_pool_t *pool,
                                      rail_mesh_pool_conn_t *conn,
                                      uint64_t expected_req_id,
                                      rail_rpc_hdr_t *out_hdr,
                                      const uint8_t **out_pay,
                                      uint8_t *out_want_bits)
{
    for (;;) {
        int r = rail_mesh__rx_try_frame_nb((SSL *)conn->ssl, pool->cluster, conn->hmac_ctx,
                                           conn->rx_buf, RAIL_MESH_POOL_IO_BUF_CAP,
                                           &conn->rx_pos, &conn->rx_len,
                                           out_hdr, out_pay, out_want_bits);
        if (r != 1) return r;
        conn->frames_recv++;
        if (out_hdr->request_id == expected_req_id) return 1;
        if (conn->pending_discard > 0u) {
            conn->pending_discard--;
            continue;
        }
        return (int)RAIL_ERR_TAMPERED;
    }
}

/* Non-destructive loser cleanup: consumes reply immediately if ready, else marks FIFO pending_discard
 * so healthy pooled TLS 1.3 socket stays warm (only resets if >=4 unconsumed replies pile up). */
static void rail_mesh__hedged_retire_loser(rail_mesh_pool_t *pool, rail_mesh_pool_conn_t *loser)
{
    rail_rpc_hdr_t tmp_hdr;
    const uint8_t *tmp_pay = NULL;
    uint8_t        want    = 1u;
    int            r;

    if (!loser || !loser->connected || !loser->ssl) return;
    r = rail_mesh__rx_try_frame_nb((SSL *)loser->ssl, pool->cluster, loser->hmac_ctx,
                                   loser->rx_buf, RAIL_MESH_POOL_IO_BUF_CAP,
                                   &loser->rx_pos, &loser->rx_len,
                                   &tmp_hdr, &tmp_pay, &want);
    if (r == 1) {
        loser->frames_recv++;
        loser->last_used_ns = rail_ns_now();
    } else if (r == 0) {
        if (loser->pending_discard < 4u) {
            loser->pending_discard++;
        } else {
            rail_mesh__pool_conn_reset_locked(loser);
        }
    } else {
        rail_mesh__pool_conn_reset_locked(loser);
    }
}

/* Race read-only requests on two sockets. Retire the losing reply in FIFO
 * order so the connection can serve another request without a TLS handshake. */
RAIL_DEF rail_err_t rail_mesh_call_hedged(rail_mesh_pool_t *pool,
                                          rail_shard_domain_t domain,
                                          uint64_t shard_key,
                                          rail_rpc_op_t opcode,
                                          uint32_t hedge_delay_ms,
                                          uint32_t deadline_ms,
                                          const uint8_t *req_payload,
                                          uint32_t req_len,
                                          uint8_t *resp_buf,
                                          uint32_t resp_cap,
                                          uint32_t *out_resp_len,
                                          rail_rpc_hdr_t *out_resp_hdr)
{
    uint32_t               prim_id = 0u, bak_id = 0u;
    rail_mesh__peer_snap_t prim_info, bak_info;
    rail_mesh_pool_peer_t *prim_bucket, *bak_bucket = NULL;
    rail_mesh_pool_conn_t *prim_conn, *bak_conn = NULL;
    rail_rpc_hdr_t         prim_hdr, bak_hdr, win_hdr;
    const uint8_t         *win_pay = NULL;
    uint32_t               eff_hedge_ms, eff_dl, cur_epoch, self_id, slot_p;
    uint64_t               t_rtt, now_ns, deadline_ns, hedge_at_ns;
    bool                   prim_active = false, bak_active = false, hedge_fired = false;
    bool                   bak_claimed = false;
    uint8_t                prim_want = 1u, bak_want = 1u;
    int                    winner = 0; /* 1 = primary, 2 = backup */
    uint32_t               win_node_id = 0u;
    rail_err_t             err = RAIL_ERR_IO;

    if (!pool || !pool->cluster || (!req_payload && req_len > 0u)) return RAIL_ERR_INVALID;
    if (!resp_buf && resp_cap > 0u) return RAIL_ERR_INVALID;
    if (out_resp_len) *out_resp_len = 0u;

    /* Hard guard: hedging permitted ONLY on read-only idempotent opcodes! */
    if (!rail_rpc_op_allows_0rtt((uint16_t)opcode)) return RAIL_ERR_DENIED;

    atomic_fetch_add_explicit(&pool->cluster->hedge.reads_total, 1u, memory_order_relaxed);
    {
        int64_t tok = atomic_load_explicit(&pool->cluster->hedge.tokens_q20, memory_order_relaxed);
        while (tok < 200) {
            if (atomic_compare_exchange_weak_explicit(&pool->cluster->hedge.tokens_q20,
                                                      &tok, tok + 1,
                                                      memory_order_relaxed, memory_order_relaxed)) {
                break;
            }
        }
    }

    err = rail_mesh_route_shard(pool->cluster, domain, shard_key, &prim_id, &bak_id);
    if (err != RAIL_OK) return err;

    if (bak_id == 0u || bak_id == prim_id ||
        !rail_mesh__find_peer_lockfree(pool->cluster, prim_id, &prim_info) ||
        !rail_mesh__find_peer_lockfree(pool->cluster, bak_id, &bak_info)) {
        return rail_mesh_call_peer(pool, prim_id, domain, shard_key, opcode,
                                   (uint16_t)(RAIL_RPC_FLAG_IDEMPOTENT | RAIL_RPC_FLAG_READ_REPLICA_OK),
                                   deadline_ms, req_payload, req_len, resp_buf, resp_cap,
                                   out_resp_len, out_resp_hdr);
    }

    prim_bucket = rail_mesh__pool_get_bucket(pool, prim_id);
    if (!prim_bucket || prim_bucket->conn_count == 0u) return RAIL_ERR_NOMEM;

    slot_p    = atomic_fetch_add_explicit(&prim_bucket->rr_cursor, 1u, memory_order_relaxed) % prim_bucket->conn_count;
    prim_conn = &prim_bucket->conns[slot_p];

    /* Defer acquiring a backup connection until the primary stalls or fails. */
    rail_mesh__conn_lock(prim_conn);

    t_rtt        = rail_cycles_start();
    cur_epoch    = atomic_load_explicit(&pool->cluster->ring_epoch_atomic, memory_order_acquire);
    self_id      = pool->cluster->self_node_id;
    eff_dl       = (deadline_ms == 0u) ? pool->timeout_ms : deadline_ms;
    eff_hedge_ms = (hedge_delay_ms == 0u) ? 4u : hedge_delay_ms;
    now_ns       = rail_ns_now();
    deadline_ns  = now_ns + (uint64_t)eff_dl * UINT64_C(1000000);
    hedge_at_ns  = now_ns + (uint64_t)eff_hedge_ms * UINT64_C(1000000);
    if (hedge_at_ns > deadline_ns) hedge_at_ns = deadline_ns;

    memset(&prim_hdr, 0, sizeof(prim_hdr));
    prim_hdr.shard_domain   = (uint8_t)domain;
    prim_hdr.opcode         = (uint16_t)opcode;
    prim_hdr.flags          = (uint16_t)(RAIL_RPC_FLAG_REQUEST | RAIL_RPC_FLAG_IDEMPOTENT |
                                         RAIL_RPC_FLAG_READ_REPLICA_OK);
    prim_hdr.payload_len    = req_len;
    prim_hdr.request_id     = atomic_fetch_add_explicit(&pool->next_req_id, 1u, memory_order_relaxed);
    prim_hdr.shard_key      = shard_key;
    prim_hdr.ring_epoch     = cur_epoch;
    prim_hdr.deadline_ms    = eff_dl;
    prim_hdr.fencing_token  = prim_info.fencing_token;
    prim_hdr.sender_node_id = self_id;

    /* Phase A: send primary request on pooled mTLS 1.3 socket */
    if (prim_conn->pending_discard >= 4u) rail_mesh__pool_conn_reset_locked(prim_conn);
    err = rail_mesh__pool_conn_ensure_locked(pool, prim_bucket, prim_conn, &prim_info, deadline_ns);
    if (err == RAIL_OK) {
        size_t tx_len = 0u;
        err = rail_mesh__pack_frame(prim_conn->tx_buf, RAIL_MESH_POOL_IO_BUF_CAP, prim_conn->hmac_ctx,
                                    pool->cluster, &prim_hdr, req_payload, false, &tx_len);
        if (err == RAIL_OK) {
            err = rail_mesh__ssl_write_all((SSL *)prim_conn->ssl,
                                           rail_mesh__handle_to_sock(prim_conn->sock_fd),
                                           prim_conn->tx_buf, tx_len, deadline_ns);
            if (err == RAIL_OK) {
                prim_conn->frames_sent++;
                prim_active = true;
            } else {
                rail_mesh__pool_conn_reset_locked(prim_conn);
            }
        }
    }

    /* Wait up to hedge_at_ns on primary WITHOUT tearing down its healthy TLS socket! */
    while (prim_active) {
        int r = rail_mesh__hedged_try_recv(pool, prim_conn, prim_hdr.request_id,
                                           &win_hdr, &win_pay, &prim_want);
        if (r == 1) {
            winner      = 1;
            win_node_id = prim_id;
            prim_active = false;
            err         = RAIL_OK;
            break;
        }
        if (r < 0) {
            err = (rail_err_t)r;
            rail_mesh__pool_conn_reset_locked(prim_conn);
            prim_active = false;
            break;
        }
        {
            int wms = rail_mesh__remaining_ms(hedge_at_ns, 25);
            if (wms <= 0) break; /* Hedge delay reached: primary remains LIVE & IN-FLIGHT! */
            if (rail_mesh__sock_wait(rail_mesh__handle_to_sock(prim_conn->sock_fd),
                                     prim_want, wms) < 0) {
                err = RAIL_ERR_IO;
                rail_mesh__pool_conn_reset_locked(prim_conn);
                prim_active = false;
                break;
            }
        }
    }

    /* Phase B: attempt a backup. Only speculative duplicates spend tokens. */
    if (winner == 0 && rail_ns_now() < deadline_ns) {
        bak_bucket = rail_mesh__pool_get_bucket(pool, bak_id);
        if (bak_bucket && bak_bucket->conn_count > 0u) {
            uint32_t start_b = atomic_fetch_add_explicit(&bak_bucket->rr_cursor, 1u, memory_order_relaxed)
                               % bak_bucket->conn_count;
            uint32_t k;
            for (k = 0u; k < bak_bucket->conn_count; k++) {
                rail_mesh_pool_conn_t *cand = &bak_bucket->conns[(start_b + k) % bak_bucket->conn_count];
                if (rail_mesh__conn_trylock_noblock(cand)) {
                    bak_conn    = cand;
                    bak_claimed = true;
                    break;
                }
            }
        }

        if (bak_claimed) {
            bool allow_backup = !prim_active; /* Always fail over if primary transport failed */
            if (prim_active) {
                int64_t cur_tok = atomic_load_explicit(&pool->cluster->hedge.tokens_q20, memory_order_relaxed);
                while (cur_tok >= 20) {
                    if (atomic_compare_exchange_weak_explicit(&pool->cluster->hedge.tokens_q20,
                                                              &cur_tok, cur_tok - 20,
                                                              memory_order_acq_rel, memory_order_relaxed)) {
                        allow_backup = true;
                        break;
                    }
                }
            }

            if (allow_backup) {
                size_t     btx_len = 0u;
                rail_err_t berr;

                memset(&bak_hdr, 0, sizeof(bak_hdr));
                bak_hdr.shard_domain   = (uint8_t)domain;
                bak_hdr.opcode         = (uint16_t)opcode;
                bak_hdr.flags          = (uint16_t)(RAIL_RPC_FLAG_REQUEST | RAIL_RPC_FLAG_IDEMPOTENT |
                                                    RAIL_RPC_FLAG_READ_REPLICA_OK | RAIL_RPC_FLAG_HEDGED);
                bak_hdr.payload_len    = req_len;
                bak_hdr.request_id     = atomic_fetch_add_explicit(&pool->next_req_id, 1u, memory_order_relaxed);
                bak_hdr.shard_key      = shard_key;
                bak_hdr.ring_epoch     = cur_epoch;
                bak_hdr.deadline_ms    = eff_dl;
                bak_hdr.fencing_token  = bak_info.fencing_token;
                bak_hdr.sender_node_id = self_id;

                if (bak_conn->pending_discard >= 4u) rail_mesh__pool_conn_reset_locked(bak_conn);
                berr = rail_mesh__pool_conn_ensure_locked(pool, bak_bucket, bak_conn, &bak_info, deadline_ns);
                if (berr == RAIL_OK) {
                    berr = rail_mesh__pack_frame(bak_conn->tx_buf, RAIL_MESH_POOL_IO_BUF_CAP, bak_conn->hmac_ctx,
                                                 pool->cluster, &bak_hdr, req_payload, false, &btx_len);
                    if (berr == RAIL_OK) {
                        berr = rail_mesh__ssl_write_all((SSL *)bak_conn->ssl,
                                                        rail_mesh__handle_to_sock(bak_conn->sock_fd),
                                                        bak_conn->tx_buf, btx_len, deadline_ns);
                        if (berr == RAIL_OK) {
                            bak_conn->frames_sent++;
                            bak_active  = true;
                            hedge_fired = prim_active;
                            if (hedge_fired) {
                                atomic_fetch_add_explicit(&pool->cluster->hedge.hedges_fired, 1u,
                                                          memory_order_relaxed);
                            }
                        } else {
                            rail_mesh__pool_conn_reset_locked(bak_conn);
                        }
                    }
                }
                if (!prim_active && !bak_active) err = berr;
            }
            if (!bak_active) {
                rail_mesh__conn_unlock_noblock(bak_conn);
                bak_conn    = NULL;
                bak_claimed = false;
            }
        }
    }

    /* Phase C: Two-FD race loop until either primary or backup replies or full deadline_ns expires */
    while (winner == 0 && (prim_active || bak_active)) {
        if (prim_active) {
            int r = rail_mesh__hedged_try_recv(pool, prim_conn, prim_hdr.request_id,
                                               &win_hdr, &win_pay, &prim_want);
            if (r == 1) {
                winner      = 1;
                win_node_id = prim_id;
                prim_active = false;
                err         = RAIL_OK;
                break;
            }
            if (r < 0) {
                err = (rail_err_t)r;
                rail_mesh__pool_conn_reset_locked(prim_conn);
                prim_active = false;
            }
        }
        if (bak_active && bak_conn) {
            int r = rail_mesh__hedged_try_recv(pool, bak_conn, bak_hdr.request_id,
                                               &win_hdr, &win_pay, &bak_want);
            if (r == 1) {
                winner      = 2;
                win_node_id = bak_id;
                bak_active  = false;
                err         = RAIL_OK;
                if (hedge_fired) {
                    atomic_fetch_add_explicit(&pool->cluster->hedge.hedges_won, 1u,
                                              memory_order_relaxed);
                }
                break;
            }
            if (r < 0) {
                err = (rail_err_t)r;
                rail_mesh__pool_conn_reset_locked(bak_conn);
                bak_active = false;
            }
        }
        if (!prim_active && !bak_active) break;

        {
            int  wms = rail_mesh__remaining_ms(deadline_ns, 25);
            bool r0  = false, r1 = false;
            if (wms <= 0) {
                err = RAIL_ERR_TIMEOUT;
                if (prim_active)            { rail_mesh__pool_conn_reset_locked(prim_conn); prim_active = false; }
                if (bak_active && bak_conn) { rail_mesh__pool_conn_reset_locked(bak_conn);  bak_active  = false; }
                break;
            }
            if (rail_mesh__sock_wait2(
                    prim_active ? rail_mesh__handle_to_sock(prim_conn->sock_fd) : RAIL_MESH__BAD_SOCK,
                    prim_active ? prim_want : 0u,
                    (bak_active && bak_conn) ? rail_mesh__handle_to_sock(bak_conn->sock_fd) : RAIL_MESH__BAD_SOCK,
                    (bak_active && bak_conn) ? bak_want : 0u,
                    wms, &r0, &r1) < 0) {
                err = RAIL_ERR_IO;
                if (prim_active)            { rail_mesh__pool_conn_reset_locked(prim_conn); prim_active = false; }
                if (bak_active && bak_conn) { rail_mesh__pool_conn_reset_locked(bak_conn);  bak_active  = false; }
                break;
            }
        }
    }

    /* Copy winner payload while winner's claim is still held */
    if (winner != 0) {
        rail_mesh_pool_conn_t *wconn = (winner == 1) ? prim_conn : bak_conn;
        if (wconn) wconn->last_used_ns = rail_ns_now();
        if (win_hdr.payload_len > resp_cap) {
            err = RAIL_ERR_NOMEM;
        } else {
            if (win_hdr.payload_len > 0u && win_pay && resp_buf) {
                memcpy(resp_buf, win_pay, (size_t)win_hdr.payload_len);
            }
            if (out_resp_len) *out_resp_len = win_hdr.payload_len;
            if (out_resp_hdr) *out_resp_hdr = win_hdr;
            err = rail_mesh__wire_status_to_err(win_hdr.status_code);
        }
        /* Retire slower losing socket NON-DESTRUCTIVELY so warm TLS 1.3 link survives! */
        if (prim_active)            rail_mesh__hedged_retire_loser(pool, prim_conn);
        if (bak_active && bak_conn) rail_mesh__hedged_retire_loser(pool, bak_conn);
    }

    if (bak_claimed && bak_conn) {
        rail_mesh__conn_unlock_noblock(bak_conn);
    }
    rail_mesh__conn_unlock(prim_conn);

    if (winner != 0 && (win_hdr.flags & RAIL_RPC_FLAG_DRAINING) != 0u) {
        (void)rail_mesh_cluster_set_peer_state(pool->cluster, win_node_id, RAIL_NODE_DRAINING, 0u);
    }

    {
        uint64_t dt_cyc = rail_mesh__cycles_delta(t_rtt);
        uint32_t rtt_us = (uint32_t)(rail_cycles_to_ns(dt_cyc) / 1000u);
        rail_metric_record_cycles(RAIL_METRIC_MTLS_WIRE_RTT, dt_cyc);
        rail_mesh_cluster_record_peer_sample(pool->cluster,
                                             (win_node_id != 0u) ? win_node_id : prim_id,
                                             rtt_us, 0u, err == RAIL_OK);
    }
    return err;
}

/* Explicit TLS 1.3 0-RTT resumed probe: verifies read-only 0-RTT & server write-gate rejection */
RAIL_DEF rail_err_t rail_mesh_call_0rtt_probe(rail_mesh_pool_t *pool,
                                              uint32_t target_node_id,
                                              rail_rpc_op_t opcode,
                                              uint16_t flags,
                                              const uint8_t *req_payload,
                                              uint32_t req_len,
                                              uint8_t *resp_buf,
                                              uint32_t resp_cap,
                                              uint32_t *out_resp_len,
                                              rail_rpc_hdr_t *out_resp_hdr,
                                              bool *out_resumed,
                                              bool *out_early_accepted)
{
    rail_mesh__peer_snap_t peer_info;
    rail_mesh_pool_peer_t *bucket;
    rail_mesh__sock_t      sock = RAIL_MESH__BAD_SOCK;
    SSL                   *ssl  = NULL;
    SSL_SESSION           *tick = NULL;
    rail_rpc_hdr_t         req_hdr, rx_hdr;
    uint8_t                frame_buf[2048];
    size_t                 frame_len = 0u, written = 0u;
    uint64_t               deadline_ns;
    rail_err_t             err = RAIL_ERR_IO;

    if (!pool || !pool->cluster || req_len > 1500u ||
        (!req_payload && req_len > 0u) || (!resp_buf && resp_cap > 0u)) {
        return RAIL_ERR_INVALID;
    }
    if (out_resumed)        *out_resumed        = false;
    if (out_early_accepted) *out_early_accepted = false;
    if (out_resp_len)       *out_resp_len       = 0u;

    if (!rail_mesh__find_peer_lockfree(pool->cluster, target_node_id, &peer_info)) {
        return RAIL_ERR_NOT_FOUND;
    }

    bucket = rail_mesh__pool_get_bucket(pool, target_node_id);
    if (!bucket) return RAIL_ERR_NOMEM;

    rail_mutex_lock(&bucket->ticket_lock);
    tick = (SSL_SESSION *)bucket->ticket;
    bucket->ticket = NULL;
    rail_mutex_unlock(&bucket->ticket_lock);
    if (!tick) return RAIL_ERR_NOT_FOUND;

    /* Server policy (e.g. --role=payment CDE max_early_data == 0) forbids 0-RTT at TLS layer */
    if (SSL_SESSION_get_max_early_data(tick) == 0u) {
        SSL_SESSION_free(tick);
        if (pool->cluster) {
            atomic_fetch_add_explicit(&pool->cluster->tls_0rtt_policy_blocks, 1u, memory_order_relaxed);
        }
        return RAIL_ERR_DENIED;
    }

    deadline_ns = rail_ns_now() + (uint64_t)pool->timeout_ms * UINT64_C(1000000);
    err = rail_mesh__tcp_connect(peer_info.host, peer_info.port, deadline_ns, &sock);
    if (err != RAIL_OK) {
        SSL_SESSION_free(tick);
        return err;
    }

    ssl = SSL_new((SSL_CTX *)pool->pki->client_ctx);
    if (!ssl || !rail_mesh__attach_ssl_socket(ssl, sock)) {
        SSL_SESSION_free(tick);
        err = RAIL_ERR_CRYPTO;
        goto cleanup;
    }
    SSL_set_app_data(ssl, bucket);
    if (SSL_set_session(ssl, tick) != 1) {
        SSL_SESSION_free(tick);
        err = RAIL_ERR_CRYPTO;
        goto cleanup;
    }
    SSL_SESSION_free(tick);
    tick = NULL;
    SSL_set_connect_state(ssl);

    /* Assemble canonical binary frame via rail_mesh__pack_frame (single coalesced record) */
    memset(&req_hdr, 0, sizeof(req_hdr));
    req_hdr.shard_domain   = (uint8_t)RAIL_DOMAIN_CONTROL;
    req_hdr.opcode         = (uint16_t)opcode;
    req_hdr.flags          = (uint16_t)(flags | RAIL_RPC_FLAG_REQUEST);
    req_hdr.payload_len    = req_len;
    req_hdr.request_id     = atomic_fetch_add_explicit(&pool->next_req_id, 1u, memory_order_relaxed);
    req_hdr.ring_epoch     = atomic_load_explicit(&pool->cluster->ring_epoch_atomic, memory_order_acquire);
    req_hdr.deadline_ms    = pool->timeout_ms;
    req_hdr.sender_node_id = pool->cluster->self_node_id;
    err = rail_mesh__pack_frame(frame_buf, sizeof(frame_buf), NULL, pool->cluster,
                                &req_hdr, req_payload, false, &frame_len);
    if (err != RAIL_OK) goto cleanup;

    /* Send early data, then IMMEDIATELY drive SSL_connect() (Empirical OpenSSL 3.6.4 Gotcha #3!) */
    for (;;) {
        int w = SSL_write_early_data(ssl, frame_buf, frame_len, &written);
        if (w == 1) break;
        {
            int e = SSL_get_error(ssl, w);
            int wms;
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                err = RAIL_ERR_IO;
                goto cleanup;
            }
            wms = rail_mesh__remaining_ms(deadline_ns, 50);
            if (wms <= 0) { err = RAIL_ERR_TIMEOUT; goto cleanup; }
            if (rail_mesh__sock_wait(sock, (e == SSL_ERROR_WANT_READ) ? 1u : 2u, wms) < 0) {
                err = RAIL_ERR_IO;
                goto cleanup;
            }
        }
    }

    err = rail_mesh__ssl_drive_connect(ssl, sock, deadline_ns);
    if (err != RAIL_OK) goto cleanup;

    {
        char             probe_spiffe[RAIL_MESH_SPIFFE_MAX];
        char             probe_cell[32];
        rail_mesh_role_t probe_role = RAIL_ROLE_EDGE;
        if (!rail_mesh__extract_peer_spiffe(ssl, probe_spiffe, sizeof(probe_spiffe)) ||
            !rail_mesh_spiffe_parse(probe_spiffe, probe_cell, sizeof(probe_cell), &probe_role, NULL, 0u) ||
            strcmp(probe_cell, pool->pki->cell_name) != 0 ||
            (probe_role != (rail_mesh_role_t)peer_info.role &&
             probe_role != RAIL_ROLE_CLUSTER &&
             peer_info.role != (uint8_t)RAIL_ROLE_CLUSTER) ||
            (peer_info.spiffe_id[0] != '\0' && strcmp(probe_spiffe, peer_info.spiffe_id) != 0)) {
            if (pool->cluster) {
                atomic_fetch_add_explicit(&pool->cluster->tls_rogue_cert_rejects, 1u, memory_order_relaxed);
            }
            err = RAIL_ERR_AUTH;
            goto cleanup;
        }
    }

    if (out_resumed)        *out_resumed        = (SSL_session_reused(ssl) == 1);
    if (out_early_accepted) *out_early_accepted = (SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED);
    if (SSL_session_reused(ssl) == 1) rail_ctr_add(RAIL_CTR_MTLS_SESSION_REUSES, 1u);

    /* If server rejected 0-RTT (e.g. --role=payment max_early_data=0), report DENIED if caller probed 0-RTT */
    if (SSL_get_early_data_status(ssl) != SSL_EARLY_DATA_ACCEPTED) {
        err = RAIL_ERR_DENIED;
        goto cleanup;
    }

    {
        uint8_t        rx_tmp[2048];
        size_t         rx_pos = 0u, rx_len = 0u;
        const uint8_t *rx_pay = NULL;
        err = rail_mesh__recv_frame_buffered(ssl, sock, pool->cluster, NULL,
                                             rx_tmp, sizeof(rx_tmp), &rx_pos, &rx_len,
                                             &rx_hdr, &rx_pay, deadline_ns, NULL);
        if (err == RAIL_OK) {
            if (rx_hdr.request_id != req_hdr.request_id) {
                err = RAIL_ERR_TAMPERED;
            } else if (rx_hdr.payload_len > resp_cap) {
                err = RAIL_ERR_NOMEM;
            } else {
                if (rx_hdr.payload_len > 0u && rx_pay && resp_buf) {
                    memcpy(resp_buf, rx_pay, (size_t)rx_hdr.payload_len);
                }
                if (out_resp_len) *out_resp_len = rx_hdr.payload_len;
                if (out_resp_hdr) *out_resp_hdr = rx_hdr;
                err = rail_mesh__wire_status_to_err(rx_hdr.status_code);
            }
        }
    }

cleanup:
    if (ssl) rail_mesh__ssl_close_clean(ssl);
    if (sock != RAIL_MESH__BAD_SOCK) rail_mesh__sock_close(sock);
    return err;
}

RAIL_DEF rail_err_t rail_mesh_call_batch(rail_mesh_pool_t *pool,
                                         uint32_t target_node_id,
                                         uint32_t deadline_ms,
                                         const rail_mesh_batch_req_t * RAIL_RESTRICT reqs,
                                         rail_mesh_batch_resp_t * RAIL_RESTRICT resps,
                                         uint32_t count)
{
    rail_mesh__peer_snap_t peer_info;
    rail_mesh_pool_peer_t *bucket;
    rail_mesh_pool_conn_t *conn;
    uint64_t               req_ids[RAIL_MESH_MAX_BATCH_SIZE];
    uint32_t               slot_idx, eff_dl, cur_epoch, self_id, i;
    uint64_t               t_acq, t_rtt, deadline_ns;
    size_t                 tx_off = 0u;
    rail_err_t             err    = RAIL_OK;

    if (!pool || !pool->cluster || !reqs || !resps ||
        count == 0u || count > RAIL_MESH_MAX_BATCH_SIZE) {
        return RAIL_ERR_INVALID;
    }

    /* Fail-closed upfront validation of ALL batch items before touching locks or tx_buf */
    for (i = 0u; i < count; i++) {
        resps[i].err = RAIL_ERR_INVALID;
        resps[i].len = 0u;
        if (reqs[i].payload_len > 0u && !reqs[i].payload) return RAIL_ERR_INVALID;
        if (resps[i].cap > 0u && !resps[i].buf) return RAIL_ERR_INVALID;
    }

    if (!rail_mesh__find_peer_lockfree(pool->cluster, target_node_id, &peer_info)) {
        return RAIL_ERR_NOT_FOUND;
    }
    cur_epoch = atomic_load_explicit(&pool->cluster->ring_epoch_atomic, memory_order_acquire);
    self_id   = pool->cluster->self_node_id;

    eff_dl      = (deadline_ms == 0u) ? pool->timeout_ms : deadline_ms;
    deadline_ns = rail_ns_now() + (uint64_t)eff_dl * UINT64_C(1000000);

    t_acq  = rail_cycles_start();
    bucket = rail_mesh__pool_get_bucket(pool, target_node_id);
    if (!bucket || bucket->conn_count == 0u) return RAIL_ERR_NOMEM;
    slot_idx = atomic_fetch_add_explicit(&bucket->rr_cursor, 1u, memory_order_relaxed) % bucket->conn_count;
    conn     = &bucket->conns[slot_idx];
    rail_mesh__conn_lock(conn);
    rail_metric_record(RAIL_METRIC_MTLS_POOL_ACQUIRE, t_acq);

    t_rtt = rail_cycles_start();
    err   = rail_mesh__pool_conn_ensure_locked(pool, bucket, conn, &peer_info, deadline_ns);
    if (err != RAIL_OK) goto unlock;

    /* Coalesce ALL count frames contiguously into conn->tx_buf for ONE single SSL_write()! */
    for (i = 0u; i < count; i++) {
        rail_rpc_hdr_t hdr;
        size_t         flen = 0u;
        memset(&hdr, 0, sizeof(hdr));
        hdr.shard_domain   = (uint8_t)reqs[i].domain;
        hdr.opcode         = (uint16_t)reqs[i].opcode;
        hdr.flags          = (uint16_t)(reqs[i].flags | RAIL_RPC_FLAG_REQUEST);
        if (!rail_rpc_op_allows_0rtt((uint16_t)reqs[i].opcode) ||
            reqs[i].domain == RAIL_DOMAIN_PAYMENT_CDE) {
            hdr.flags |= (uint16_t)RAIL_RPC_FLAG_NO_0RTT;
        }
        hdr.payload_len    = reqs[i].payload_len;
        hdr.request_id     = atomic_fetch_add_explicit(&pool->next_req_id, 1u, memory_order_relaxed);
        hdr.shard_key      = reqs[i].shard_key;
        hdr.ring_epoch     = cur_epoch;
        hdr.deadline_ms    = eff_dl;
        hdr.fencing_token  = peer_info.fencing_token;
        hdr.sender_node_id = self_id;
        req_ids[i]         = hdr.request_id;

        err = rail_mesh__pack_frame(conn->tx_buf + tx_off, RAIL_MESH_POOL_IO_BUF_CAP - tx_off,
                                    conn->hmac_ctx, pool->cluster, &hdr,
                                    reqs[i].payload, false, &flen);
        if (err != RAIL_OK) goto unlock;
        tx_off += flen;
    }

    err = rail_mesh__ssl_write_all((SSL *)conn->ssl, rail_mesh__handle_to_sock(conn->sock_fd),
                                   conn->tx_buf, tx_off, deadline_ns);
    if (err != RAIL_OK) {
        rail_mesh__pool_conn_reset_locked(conn);
        goto unlock;
    }
    conn->frames_sent += (uint64_t)count;

    if (conn->pending_discard > 0u) {
        err = rail_mesh__pool_drain_stale_locked(pool, conn, deadline_ns);
        if (err != RAIL_OK) {
            rail_mesh__pool_conn_reset_locked(conn);
            goto unlock;
        }
    }

    /* Drain ALL count coalesced responses via buffered read-ahead SSL_read() */
    for (i = 0u; i < count; i++) {
        rail_rpc_hdr_t rx_hdr;
        const uint8_t *rx_pay = NULL;
        err = rail_mesh__recv_frame_buffered((SSL *)conn->ssl, rail_mesh__handle_to_sock(conn->sock_fd),
                                             pool->cluster, conn->hmac_ctx,
                                             conn->rx_buf, RAIL_MESH_POOL_IO_BUF_CAP,
                                             &conn->rx_pos, &conn->rx_len,
                                             &rx_hdr, &rx_pay, deadline_ns, NULL);
        if (err != RAIL_OK) {
            rail_mesh__pool_conn_reset_locked(conn);
            goto unlock;
        }
        if (rx_hdr.request_id != req_ids[i]) {
            rail_mesh__pool_conn_reset_locked(conn);
            err = RAIL_ERR_TAMPERED;
            goto unlock;
        }
        resps[i].hdr = rx_hdr;
        if (rx_hdr.payload_len > resps[i].cap) {
            resps[i].len = 0u;
            resps[i].err = RAIL_ERR_NOMEM;
        } else {
            if (rx_hdr.payload_len > 0u && rx_pay && resps[i].buf) {
                memcpy(resps[i].buf, rx_pay, (size_t)rx_hdr.payload_len);
            }
            resps[i].len = rx_hdr.payload_len;
            resps[i].err = rail_mesh__wire_status_to_err(rx_hdr.status_code);
        }
    }
    conn->frames_recv += (uint64_t)count;
    conn->last_used_ns = rail_ns_now();

unlock:
    rail_mesh__conn_unlock(conn);
    if (err == RAIL_OK) {
        uint64_t dt_cyc  = rail_mesh__cycles_delta(t_rtt);
        uint64_t per_cyc = dt_cyc / (uint64_t)count;
        uint32_t rtt_us  = (uint32_t)(rail_cycles_to_ns(per_cyc) / 1000u);
        rail_metric_record_cycles(RAIL_METRIC_MTLS_WIRE_RTT, per_cyc);
        rail_mesh_cluster_record_peer_sample(pool->cluster, target_node_id, rtt_us, 0u, true);
    }
    return err;
}

RAIL_DEF rail_err_t rail_mesh_bench_tls13_crypto(const rail_mesh_pki_t *pki,
                                                 uint32_t iterations,
                                                 uint32_t payload_bytes,
                                                 rail_hdr_summary_t *out_summary,
                                                 uint64_t *out_bytes_total)
{
    SSL            *cli = NULL, *srv = NULL;
    BIO            *b_cli = NULL, *b_srv = NULL;
    uint8_t         tx[16384], rx[16384];
    rail_hdr_hist_t hist;
    int             c_done = 0, s_done = 0, step;
    uint32_t        i;
    rail_err_t      err = RAIL_ERR_CRYPTO;

    if (!pki || !pki->initialized || !out_summary ||
        iterations == 0u || payload_bytes == 0u || payload_bytes > sizeof(tx)) {
        return RAIL_ERR_INVALID;
    }

    if (BIO_new_bio_pair(&b_cli, 65536u, &b_srv, 65536u) != 1) return RAIL_ERR_CRYPTO;
    cli = SSL_new((SSL_CTX *)pki->client_ctx);
    srv = SSL_new((SSL_CTX *)pki->server_ctx);
    if (!cli || !srv) goto cleanup;

    /* SSL_set_bio takes ownership of b_cli / b_srv */
    SSL_set_bio(cli, b_cli, b_cli); b_cli = NULL;
    SSL_set_bio(srv, b_srv, b_srv); b_srv = NULL;

    for (step = 0; step < 64 && (!c_done || !s_done); step++) {
        if (!c_done) {
            int r = SSL_connect(cli);
            if (r == 1) c_done = 1;
            else {
                int e = SSL_get_error(cli, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) goto cleanup;
            }
        }
        if (!s_done) {
            int r = SSL_accept(srv);
            if (r == 1) s_done = 1;
            else {
                int e = SSL_get_error(srv, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) goto cleanup;
            }
        }
    }
    if (!c_done || !s_done) goto cleanup;

    for (i = 0u; i < payload_bytes; i++) tx[i] = (uint8_t)((i * 37u) ^ 0x5Au);

    /* Warm up TLS 1.3 NewSessionTicket + AES-GCM key schedules (16 rounds) */
    for (i = 0u; i < 16u; i++) {
        if (SSL_write(cli, tx, (int)payload_bytes) != (int)payload_bytes) goto cleanup;
        if (SSL_read(srv, rx, (int)payload_bytes) != (int)payload_bytes) goto cleanup;
    }

    rail_hdr_init(&hist);
    for (i = 0u; i < iterations; i++) {
        uint64_t t0 = rail_cycles_start();
        int      w  = SSL_write(cli, tx, (int)payload_bytes);
        int      r  = SSL_read(srv, rx, (int)payload_bytes);
        uint64_t dt = rail_mesh__cycles_delta(t0);
        if (w != (int)payload_bytes || r != (int)payload_bytes) goto cleanup;
        rail_hdr_record(&hist, dt);
    }
    if (memcmp(tx, rx, (size_t)payload_bytes) != 0) {
        err = RAIL_ERR_TAMPERED;
        goto cleanup;
    }

    rail_hdr_summary(&hist, out_summary);
    if (out_bytes_total) *out_bytes_total = (uint64_t)iterations * (uint64_t)payload_bytes;
    err = RAIL_OK;

cleanup:
    if (cli)   rail_mesh__ssl_close_clean(cli);
    if (srv)   rail_mesh__ssl_close_clean(srv);
    if (b_cli) BIO_free(b_cli);
    if (b_srv) BIO_free(b_srv);
    return err;
}

RAIL_DEF rail_err_t rail_mesh_swim_probe_peer(rail_mesh_pool_t *pool, uint32_t target_node_id)
{
    uint8_t        req_dig[4u + RAIL_MESH_SWIM_MAX_DIGEST * RAIL_MESH_SWIM_MEMBER_WIRE_SZ];
    uint8_t        resp_dig[4u + RAIL_MESH_SWIM_MAX_DIGEST * RAIL_MESH_SWIM_MEMBER_WIRE_SZ];
    uint32_t       req_len = 0u, resp_len = 0u;
    rail_rpc_hdr_t rx_hdr;
    rail_err_t     err;

    if (!pool || !pool->cluster) return RAIL_ERR_INVALID;
    atomic_fetch_add_explicit(&pool->cluster->swim_probes_sent, 1u, memory_order_relaxed);

    err = rail_mesh_swim_encode_digest(pool->cluster, req_dig, (uint32_t)sizeof(req_dig), &req_len);
    if (err != RAIL_OK) return err;

    err = rail_mesh_call_peer(pool, target_node_id, RAIL_DOMAIN_CONTROL, (uint64_t)target_node_id,
                              RAIL_RPC_OP_GOSSIP_HEARTBEAT,
                              (uint16_t)(RAIL_RPC_FLAG_IDEMPOTENT | RAIL_RPC_FLAG_GOSSIP_PIGGY),
                              1000u, req_dig, req_len, resp_dig, (uint32_t)sizeof(resp_dig),
                              &resp_len, &rx_hdr);
    if (err == RAIL_OK) {
        if (resp_len >= 4u) {
            rail_err_t apply_err = rail_mesh_swim_apply_digest(pool->cluster, resp_dig, resp_len);
            if (apply_err != RAIL_OK) return apply_err;
        }
        return RAIL_OK;
    }

    /* Update SWIM failure suspicion -> DEAD progression */
    rail_mutex_lock(&pool->cluster->lock);
    {
        uint32_t pcnt = atomic_load_explicit(&pool->cluster->peer_count, memory_order_relaxed);
        uint32_t i;
        for (i = 0u; i < pcnt; i++) {
            if (pool->cluster->peers[i].node_id == target_node_id) {
                uint32_t misses = atomic_fetch_add_explicit(&pool->cluster->peers[i].missed_probes,
                                                            1u, memory_order_acq_rel) + 1u;
                uint8_t  cur_st = atomic_load_explicit(&pool->cluster->peers[i].state, memory_order_relaxed);
                if (misses >= 3u) {
                    if (cur_st != (uint8_t)RAIL_NODE_DEAD) {
                        atomic_store_explicit(&pool->cluster->peers[i].state,
                                              (uint8_t)RAIL_NODE_DEAD, memory_order_release);
                        pool->cluster->ring_epoch++;
                        atomic_fetch_add_explicit(&pool->cluster->swim_failovers, 1u, memory_order_relaxed);
                        rail_mesh__rebuild_ring_locked(pool->cluster);
                    }
                } else if (cur_st == (uint8_t)RAIL_NODE_ALIVE) {
                    atomic_store_explicit(&pool->cluster->peers[i].state,
                                          (uint8_t)RAIL_NODE_SUSPECT, memory_order_release);
                    pool->cluster->ring_epoch++;
                    atomic_fetch_add_explicit(&pool->cluster->swim_suspects, 1u, memory_order_relaxed);
                    rail_mesh__rebuild_ring_locked(pool->cluster);
                }
                break;
            }
        }
    }
    rail_mutex_unlock(&pool->cluster->lock);
    return err;
}

/* ========================================================================= */
/* MULTI-ROLE mTLS 1.3 RPC SERVER (ZERO HOT-PATH MALLOC, GRACEFUL DRAIN)     */
/* ========================================================================= */

/* Zero-copy response packing: handler writes payload directly at out_frame + 64 (sk_buff headroom!) */
static rail_err_t rail_mesh__srv_dispatch_pack(rail_mesh_server_t *srv,
                                               void *hmac_ctx,
                                               const char *caller_spiffe,
                                               rail_mesh_role_t caller_role,
                                               const rail_rpc_hdr_t *req_hdr,
                                               const uint8_t *req_payload,
                                               rail_arena_t *req_arena,
                                               uint8_t *out_frame, size_t out_cap,
                                               size_t *out_frame_len,
                                               bool via_0rtt)
{
    rail_rpc_hdr_t resp_hdr;
    uint32_t       resp_len = 0u;
    uint32_t       pay_cap;
    rail_err_t     h_err    = RAIL_OK;
    uint8_t        prio     = (uint8_t)((req_hdr->flags & RAIL_RPC_PRIO_MASK) >> RAIL_RPC_PRIO_SHIFT);
    uint64_t       t0       = rail_cycles_start();

    if (out_cap < 128u) return RAIL_ERR_NOMEM;
    pay_cap = (uint32_t)(out_cap - 96u); /* Reserve 64B header headroom + 32B optional HMAC */

    memset(&resp_hdr, 0, sizeof(resp_hdr));
    resp_hdr.shard_domain   = req_hdr->shard_domain;
    resp_hdr.opcode         = req_hdr->opcode;
    resp_hdr.flags          = (uint16_t)(RAIL_RPC_FLAG_RESPONSE |
                                         (req_hdr->flags & RAIL_RPC_FLAG_HMAC_AUTH));
    resp_hdr.request_id     = req_hdr->request_id;
    resp_hdr.shard_key      = req_hdr->shard_key;
    resp_hdr.ring_epoch     = atomic_load_explicit(&srv->cluster->ring_epoch_atomic, memory_order_acquire);
    resp_hdr.sender_node_id = srv->cluster->self_node_id;
    if (atomic_load_explicit(&srv->draining, memory_order_acquire) != 0u) {
        resp_hdr.flags |= (uint16_t)RAIL_RPC_FLAG_DRAINING;
    }

    /* 1. Strict 0-RTT security gate (NEVER allow writes/payments/operator/shreds on 0-RTT!) */
    if (via_0rtt) {
        if (!srv->pki->allow_0rtt ||
            !rail_rpc_op_allows_0rtt(req_hdr->opcode) ||
            (req_hdr->flags & RAIL_RPC_FLAG_NO_0RTT) != 0u) {
            atomic_fetch_add_explicit(&srv->cluster->tls_0rtt_policy_blocks, 1u, memory_order_relaxed);
            resp_hdr.status_code = (uint16_t)(-(int)RAIL_ERR_DENIED);
            resp_hdr.payload_len = 0u;
            return rail_mesh__pack_frame(out_frame, out_cap, hmac_ctx, srv->cluster,
                                         &resp_hdr, NULL, true, out_frame_len);
        }
        atomic_fetch_add_explicit(&srv->cluster->tls_0rtt_accepted, 1u, memory_order_relaxed);
    }

    /* 2. Zero-Trust SPIFFE Role / Opcode RBAC */
    if (!rail_mesh_authorize_op(caller_role, srv->pki->role, req_hdr->opcode)) {
        resp_hdr.status_code = (uint16_t)(-(int)RAIL_ERR_AUTH);
        resp_hdr.payload_len = 0u;
        return rail_mesh__pack_frame(out_frame, out_cap, hmac_ctx, srv->cluster,
                                     &resp_hdr, NULL, true, out_frame_len);
    }

    /* 3. CoDel / AIMD Priority Load Shedding (P0 Contactless protected!) */
    if (!rail_mesh_admit(srv->cluster, prio, 0u)) {
        resp_hdr.status_code = (uint16_t)(-(int)RAIL_ERR_SHED);
        resp_hdr.payload_len = 0u;
        return rail_mesh__pack_frame(out_frame, out_cap, hmac_ctx, srv->cluster,
                                     &resp_hdr, NULL, true, out_frame_len);
    }

    atomic_fetch_add_explicit(&srv->inflight_rpcs, 1u, memory_order_acq_rel);
    rail_arena_reset(req_arena);

    if (req_hdr->opcode == RAIL_RPC_OP_PING || req_hdr->opcode == RAIL_RPC_OP_GOSSIP_SYNC) {
        if (req_hdr->payload_len >= 4u) {
            rail_err_t apply_err = rail_mesh_swim_apply_digest(srv->cluster, req_payload, req_hdr->payload_len);
            if (apply_err != RAIL_OK) h_err = apply_err;
        }
        if (h_err == RAIL_OK) {
            h_err = rail_mesh_swim_encode_digest(srv->cluster, out_frame + 64u, pay_cap, &resp_len);
        }
    } else if (req_hdr->opcode == RAIL_RPC_OP_DRAIN_NOTIFY) {
        /* Fail-closed zero-trust guard: verify sender_node_id matches authenticated TLS SPIFFE URI! */
        if (!rail_mesh__spiffe_matches_peer(srv->cluster, caller_spiffe, req_hdr->sender_node_id)) {
            atomic_fetch_add_explicit(&srv->cluster->tls_rogue_cert_rejects, 1u, memory_order_relaxed);
            resp_len = 0u;
            h_err    = RAIL_ERR_AUTH;
        } else {
            (void)rail_mesh_cluster_set_peer_state(srv->cluster, req_hdr->sender_node_id,
                                                   RAIL_NODE_DRAINING, 0u);
            resp_len = 0u;
            h_err    = RAIL_OK;
        }
    } else if (srv->handler) {
        h_err = srv->handler(srv->user_ctx, req_hdr, caller_spiffe,
                             req_payload, req_hdr->payload_len,
                             req_arena, out_frame + 64u, pay_cap, &resp_len);
        if (h_err == RAIL_OK && resp_len > pay_cap) h_err = RAIL_ERR_NOMEM;
    } else {
        h_err = RAIL_ERR_NOT_FOUND;
    }

    atomic_fetch_sub_explicit(&srv->inflight_rpcs, 1u, memory_order_release);
    {
        uint32_t dt_us = (uint32_t)(rail_cycles_to_ns(rail_mesh__cycles_delta(t0)) / 1000u);
        rail_mesh_admit_release(srv->cluster, dt_us, h_err == RAIL_OK);
    }

    resp_hdr.status_code = (h_err == RAIL_OK) ? 0u : (uint16_t)(-(int)h_err);
    resp_hdr.payload_len = (h_err == RAIL_OK) ? resp_len : 0u;
    return rail_mesh__pack_frame(out_frame, out_cap, hmac_ctx, srv->cluster,
                                 &resp_hdr, NULL, true, out_frame_len);
}

static rail_err_t rail_mesh__srv_handshake(rail_mesh_server_t *srv, SSL *ssl,
                                           rail_mesh__sock_t sock, uint64_t deadline_ns,
                                           uint8_t *early_buf, size_t early_cap,
                                           size_t *out_early_len)
{
    *out_early_len = 0u;
    SSL_set_accept_state(ssl);

    /* If 0-RTT is enabled on this role, read early data first, then ALWAYS drive SSL_accept()! */
    if (srv->pki->allow_0rtt) {
        for (;;) {
            size_t rbytes = 0u;
            int    r      = SSL_read_early_data(ssl, early_buf + *out_early_len,
                                                early_cap - *out_early_len, &rbytes);
            if (r == SSL_READ_EARLY_DATA_FINISH) {
                break;
            }
            if (r == SSL_READ_EARLY_DATA_SUCCESS) {
                *out_early_len += rbytes;
                if (*out_early_len >= early_cap) break;
                continue;
            }
            {
                int e = SSL_get_error(ssl, r);
                int wms;
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    return RAIL_ERR_AUTH;
                }
                if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0u) {
                    return RAIL_ERR_CLOSED;
                }
                wms = rail_mesh__remaining_ms(deadline_ns, 50);
                if (wms <= 0) return RAIL_ERR_TIMEOUT;
                if (rail_mesh__sock_wait(sock, (e == SSL_ERROR_WANT_READ) ? 1u : 2u, wms) < 0) {
                    return RAIL_ERR_IO;
                }
            }
        }
    }

    /* Drive full SSL_accept() to completion (Empirical OpenSSL 3.6.4 Gotcha #3!) */
    for (;;) {
        int rc = SSL_accept(ssl);
        if (rc == 1) return RAIL_OK;
        {
            int e = SSL_get_error(ssl, rc);
            int wms;
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                return RAIL_ERR_AUTH;
            }
            if (atomic_load_explicit(&srv->running, memory_order_acquire) == 0u) {
                return RAIL_ERR_CLOSED;
            }
            wms = rail_mesh__remaining_ms(deadline_ns, 50);
            if (wms <= 0) return RAIL_ERR_TIMEOUT;
            if (rail_mesh__sock_wait(sock, (e == SSL_ERROR_WANT_READ) ? 1u : 2u, wms) < 0) {
                return RAIL_ERR_IO;
            }
        }
    }
}

/* Coalesce only complete buffered requests. A partial next frame must not
 * delay an already completed response until the socket read timeout. */
static bool rail_mesh__frame_buffered(const uint8_t *buf, size_t available)
{
    rail_rpc_hdr_t hdr;
    if (available < 64u || rail_rpc_hdr_decode(buf, &hdr) != RAIL_OK) return false;
    return available >= 64u + (size_t)hdr.payload_len +
                        ((hdr.flags & RAIL_RPC_FLAG_HMAC_AUTH) ? 32u : 0u);
}

static void *rail_mesh__srv_conn_worker(void *arg)
{
    rail_mesh_srv_slot_t *slot = (rail_mesh_srv_slot_t *)arg;
    rail_mesh_server_t   *srv  = slot->srv;
    rail_mesh__sock_t     sock = rail_mesh__handle_to_sock(slot->sock_fd);
    SSL                  *ssl  = NULL;
    rail_arena_t          req_arena;
    char                  caller_spiffe[RAIL_MESH_SPIFFE_MAX];
    char                  caller_cell[32];
    rail_mesh_role_t      caller_role = RAIL_ROLE_EDGE;
    uint8_t               early_buf[4096];
    size_t                early_len = 0u;
    uint64_t              hs_deadline;

    rail_arena_init(&req_arena, slot->arena_mem, RAIL_MESH_SERVER_ARENA_CAP);
    ssl = SSL_new((SSL_CTX *)srv->pki->server_ctx);
    if (!ssl || !rail_mesh__attach_ssl_socket(ssl, sock)) goto cleanup;

    hs_deadline = rail_ns_now() + (uint64_t)srv->io_timeout_ms * UINT64_C(1000000);
    if (rail_mesh__srv_handshake(srv, ssl, sock, hs_deadline,
                                 early_buf, sizeof(early_buf), &early_len) != RAIL_OK) {
        atomic_fetch_add_explicit(&srv->cluster->tls_rogue_cert_rejects, 1u, memory_order_relaxed);
        goto cleanup;
    }

    /* Fail-closed SPIFFE URI SAN & cell verification (preserved on resumed TLS 1.3 too!) */
    if (!rail_mesh__extract_peer_spiffe(ssl, caller_spiffe, sizeof(caller_spiffe)) ||
        !rail_mesh_spiffe_parse(caller_spiffe, caller_cell, sizeof(caller_cell), &caller_role, NULL, 0u) ||
        strcmp(caller_cell, srv->pki->cell_name) != 0) {
        atomic_fetch_add_explicit(&srv->cluster->tls_rogue_cert_rejects, 1u, memory_order_relaxed);
        goto cleanup;
    }

    /* Process 0-RTT early-data frame if any arrived (guarded by strict write-block gate!) */
    if (early_len >= 64u) {
        rail_rpc_hdr_t ehdr;
        if (rail_rpc_hdr_decode(early_buf, &ehdr) == RAIL_OK) {
            bool   has_mac = (ehdr.flags & RAIL_RPC_FLAG_HMAC_AUTH) != 0u;
            size_t need    = 64u + (size_t)ehdr.payload_len + (has_mac ? 32u : 0u);
            if (early_len >= need &&
                rail_mesh__validate_frame(srv->cluster, slot->hmac_ctx, early_buf, &ehdr) == RAIL_OK) {
                uint64_t dl   = rail_ns_now() + (uint64_t)srv->io_timeout_ms * UINT64_C(1000000);
                size_t   flen = 0u;
                if (rail_mesh__srv_dispatch_pack(srv, slot->hmac_ctx, caller_spiffe, caller_role,
                                                 &ehdr, early_buf + 64u, &req_arena,
                                                 slot->tx_buf, RAIL_MESH_SERVER_IO_BUF_CAP,
                                                 &flen, true) != RAIL_OK ||
                    rail_mesh__ssl_write_all(ssl, sock, slot->tx_buf, flen, dl) != RAIL_OK) {
                    goto cleanup;
                }
            }
        }
    }

    /* Persistent pipelined keep-alive binary RPC loop (read-ahead RX + coalesced TX flush!) */
    {
        size_t   rx_pos       = 0u, rx_len = 0u;
        size_t   tx_len       = 0u;
        uint32_t batch_cnt    = 0u;
        bool     write_failed = false;

        while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u) {
            rail_rpc_hdr_t hdr;
            const uint8_t *rx_pay = NULL;
            size_t         flen   = 0u;
            uint64_t       dl     = rail_ns_now() + (uint64_t)srv->io_timeout_ms * UINT64_C(1000000);
            rail_err_t     err;

            err = rail_mesh__recv_frame_buffered(ssl, sock, srv->cluster, slot->hmac_ctx,
                                                 slot->rx_buf, RAIL_MESH_SERVER_IO_BUF_CAP,
                                                 &rx_pos, &rx_len, &hdr, &rx_pay,
                                                 dl, &srv->running);
            if (err == RAIL_ERR_TIMEOUT) {
                if (tx_len > 0u) {
                    if (rail_mesh__ssl_write_all(ssl, sock, slot->tx_buf, tx_len, dl) != RAIL_OK) {
                        write_failed = true;
                        break;
                    }
                    tx_len    = 0u;
                    batch_cnt = 0u;
                }
                if (atomic_load_explicit(&srv->draining, memory_order_acquire) != 0u) break;
                continue;
            }
            if (err != RAIL_OK) {
                if (err == RAIL_ERR_CLOSED && tx_len > 0u) {
                    (void)rail_mesh__ssl_write_all(ssl, sock, slot->tx_buf, tx_len, dl);
                    tx_len    = 0u;
                    batch_cnt = 0u;
                }
                break;
            }

            /* Dispatch once. A handler may commit a write before reporting
             * that its response did not fit the remaining buffer. */
            {
                rail_err_t derr = rail_mesh__srv_dispatch_pack(
                    srv, slot->hmac_ctx, caller_spiffe, caller_role,
                    &hdr, rx_pay, &req_arena,
                    slot->tx_buf + tx_len,
                    RAIL_MESH_SERVER_IO_BUF_CAP - tx_len,
                    &flen, false);
                if (derr != RAIL_OK) break;
            }
            tx_len += flen;
            batch_cnt++;

            if (batch_cnt >= RAIL_MESH_MAX_BATCH_SIZE ||
                tx_len + 65536u >= RAIL_MESH_SERVER_IO_BUF_CAP ||
                !rail_mesh__frame_buffered(slot->rx_buf + rx_pos, rx_len - rx_pos)) {
                if (rail_mesh__ssl_write_all(ssl, sock, slot->tx_buf, tx_len, dl) != RAIL_OK) {
                    write_failed = true;
                    break;
                }
                tx_len    = 0u;
                batch_cnt = 0u;
            }
        }
        if (!write_failed && tx_len > 0u) {
            uint64_t flush_dl = rail_ns_now() + UINT64_C(250000000);
            (void)rail_mesh__ssl_write_all(ssl, sock, slot->tx_buf, tx_len, flush_dl);
        }
    }

cleanup:
    if (ssl) rail_mesh__ssl_close_clean(ssl);
    rail_mesh__sock_close(sock);
    slot->sock_fd = (intptr_t)(-1);
    rail_core_thread_cleanup();
    atomic_fetch_sub_explicit(&srv->active_conns, 1u, memory_order_acq_rel);
    atomic_store_explicit(&slot->in_use, 0u, memory_order_release);
    return NULL;
}

static void *rail_mesh__srv_accept_loop(void *arg)
{
    rail_mesh_server_t *srv         = (rail_mesh_server_t *)arg;
    rail_mesh__sock_t   listen_sock = rail_mesh__handle_to_sock(srv->listen_fd);

    while (atomic_load_explicit(&srv->running, memory_order_acquire) != 0u &&
           atomic_load_explicit(&srv->draining, memory_order_acquire) == 0u) {
        int r = rail_mesh__sock_wait(listen_sock, 1u, 25);
        if (r <= 0) continue;

        for (;;) {
            rail_mesh__sock_t cli = accept(listen_sock, NULL, NULL);
            uint32_t          i;
            bool              assigned = false;

            if (cli == RAIL_MESH__BAD_SOCK) break;
            if (atomic_load_explicit(&srv->draining, memory_order_acquire) != 0u) {
                rail_mesh__sock_close(cli);
                break;
            }
            rail_mesh__sock_tune(cli);
            if (!rail_mesh__sock_set_nonblock(cli)) {
                rail_mesh__sock_close(cli);
                continue;
            }

            for (i = 0u; i < srv->max_conns; i++) {
                uint32_t expected = 0u;
                if (atomic_compare_exchange_strong_explicit(&srv->slots[i].in_use, &expected, 1u,
                                                            memory_order_acq_rel, memory_order_acquire)) {
                    /* Join previous finished thread handle on this slot if still active */
                    if (srv->slots[i].thread.active) {
                        (void)rail_thread_join(&srv->slots[i].thread);
                    }
                    srv->slots[i].sock_fd = rail_mesh__sock_to_handle(cli);
                    atomic_fetch_add_explicit(&srv->active_conns, 1u, memory_order_acq_rel);
                    if (rail_thread_create(&srv->slots[i].thread, rail_mesh__srv_conn_worker,
                                           &srv->slots[i]) != RAIL_OK) {
                        /* The accept loop owns cli until worker creation succeeds. */
                        srv->slots[i].sock_fd = (intptr_t)(-1);
                        atomic_fetch_sub_explicit(&srv->active_conns, 1u, memory_order_acq_rel);
                        atomic_store_explicit(&srv->slots[i].in_use, 0u, memory_order_release);
                    } else {
                        assigned = true;
                    }
                    break;
                }
            }
            if (!assigned) rail_mesh__sock_close(cli);
        }
    }
    rail_core_thread_cleanup();
    return NULL;
}

RAIL_DEF rail_err_t rail_mesh_server_start(rail_mesh_server_t *srv,
                                           rail_mesh_pki_t *pki,
                                           rail_mesh_cluster_t *cluster,
                                           const char *bind_ip,
                                           uint16_t port,
                                           uint32_t max_conns,
                                           rail_mesh_handler_fn handler,
                                           void *user_ctx)
{
    struct sockaddr_in   sa;
    rail_mesh__socklen_t slen = (rail_mesh__socklen_t)sizeof(sa);
    rail_mesh__sock_t    lst  = RAIL_MESH__BAD_SOCK;
    uint32_t             eff_max = 0u, i;
    size_t               per_slot, total_slab;
    int                  one = 1;
    rail_err_t           err = RAIL_ERR_IO;

    if (!srv || !pki || !pki->initialized || !cluster) return RAIL_ERR_INVALID;
    memset(srv, 0, sizeof(*srv));
    if (rail_mesh_net_init() != RAIL_OK) return RAIL_ERR_IO;
    srv->net_inited = true;

    eff_max = (max_conns == 0u) ? 16u :
              (max_conns > RAIL_MESH_MAX_SERVER_CONNS ? RAIL_MESH_MAX_SERVER_CONNS : max_conns);

    /* Single startup slab allocation backing ALL server slot RX/TX/Arena buffers (0 hot-path mallocs!) */
    per_slot = (size_t)RAIL_MESH_SERVER_IO_BUF_CAP * 2u + (size_t)RAIL_MESH_SERVER_ARENA_CAP;
    if (!rail_mul_size((size_t)eff_max, per_slot, &total_slab)) {
        err = RAIL_ERR_OVERFLOW;
        goto fail;
    }

    srv->slab_mem = (uint8_t *)calloc(1u, total_slab);
    if (!srv->slab_mem) {
        err = RAIL_ERR_NOMEM;
        goto fail;
    }
    srv->slab_bytes = total_slab;

    lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (lst == RAIL_MESH__BAD_SOCK) goto fail;

#if defined(_WIN32)
    (void)setsockopt(lst, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                     (const char *)&one, (rail_mesh__socklen_t)sizeof(one));
#else
    (void)setsockopt(lst, SOL_SOCKET, SO_REUSEADDR,
                     (const char *)&one, (rail_mesh__socklen_t)sizeof(one));
#endif

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(port);
    if (inet_pton(AF_INET, (bind_ip && bind_ip[0]) ? bind_ip : "127.0.0.1", &sa.sin_addr) != 1) {
        err = RAIL_ERR_INVALID;
        goto fail;
    }

    if (bind(lst, (const struct sockaddr *)&sa, (rail_mesh__socklen_t)sizeof(sa)) != 0) goto fail;
    if (listen(lst, 512) != 0) goto fail;
    if (getsockname(lst, (struct sockaddr *)&sa, &slen) != 0) goto fail;
    if (!rail_mesh__sock_set_nonblock(lst)) goto fail;

    srv->pki           = pki;
    srv->cluster       = cluster;
    srv->handler       = handler;
    srv->user_ctx      = user_ctx;
    srv->listen_fd     = rail_mesh__sock_to_handle(lst);
    srv->bound_port    = ntohs(sa.sin_port);
    srv->io_timeout_ms = 2000u;
    srv->max_conns     = eff_max;
    atomic_store_explicit(&srv->running, 1u, memory_order_release);
    atomic_store_explicit(&srv->draining, 0u, memory_order_release);

    for (i = 0u; i < eff_max; i++) {
        uint8_t *base = srv->slab_mem + (size_t)i * per_slot;
        srv->slots[i].srv       = srv;
        srv->slots[i].sock_fd   = (intptr_t)(-1);
        srv->slots[i].slot_idx  = i;
        srv->slots[i].rx_buf    = base;
        srv->slots[i].tx_buf    = base + RAIL_MESH_SERVER_IO_BUF_CAP;
        srv->slots[i].arena_mem = base + (size_t)RAIL_MESH_SERVER_IO_BUF_CAP * 2u;
        srv->slots[i].hmac_ctx  = rail_mesh__hmac_ctx_create(cluster);
    }

    err = rail_thread_create(&srv->accept_thread, rail_mesh__srv_accept_loop, srv);
    if (err != RAIL_OK) goto fail;
    srv->accept_started = true;
    return RAIL_OK;

fail:
    if (lst != RAIL_MESH__BAD_SOCK) rail_mesh__sock_close(lst);
    for (i = 0u; i < eff_max; i++) {
        rail_mesh__hmac_ctx_free(srv->slots[i].hmac_ctx);
        srv->slots[i].hmac_ctx = NULL;
    }
    free(srv->slab_mem);
    if (srv->net_inited) rail_mesh_net_cleanup();
    memset(srv, 0, sizeof(*srv));
    return err;
}

RAIL_DEF void rail_mesh_server_drain(rail_mesh_server_t *srv, uint32_t drain_timeout_ms)
{
    uint64_t deadline_ns;
    uint32_t eff_ms;
    if (!srv) return;

    eff_ms = (drain_timeout_ms == 0u) ? RAIL_MESH_DEFAULT_DRAIN_MS : drain_timeout_ms;
    atomic_store_explicit(&srv->draining, 1u, memory_order_release);
    if (srv->cluster) rail_mesh_cluster_mark_self_draining(srv->cluster);

    /* Wait for all inflight RPCs to complete within bounded drain window */
    deadline_ns = rail_ns_now() + (uint64_t)eff_ms * UINT64_C(1000000);
    while (atomic_load_explicit(&srv->inflight_rpcs, memory_order_acquire) > 0u &&
           rail_ns_now() < deadline_ns) {
        rail_sleep_ms(5u);
    }
}

RAIL_DEF void rail_mesh_server_stop(rail_mesh_server_t *srv)
{
    uint32_t i;
    if (!srv || !srv->net_inited) return;

    rail_mesh_server_drain(srv, 500u);
    atomic_store_explicit(&srv->running, 0u, memory_order_release);

    if (srv->accept_started) {
        (void)rail_thread_join(&srv->accept_thread);
        srv->accept_started = false;
    }
    if (srv->listen_fd >= 0) {
        rail_mesh__sock_close(rail_mesh__handle_to_sock(srv->listen_fd));
        srv->listen_fd = (intptr_t)(-1);
    }

    for (i = 0u; i < srv->max_conns; i++) {
        if (srv->slots[i].thread.active) {
            (void)rail_thread_join(&srv->slots[i].thread);
        }
        rail_mesh__hmac_ctx_free(srv->slots[i].hmac_ctx);
        srv->slots[i].hmac_ctx = NULL;
    }

    free(srv->slab_mem);
    srv->slab_mem   = NULL;
    srv->slab_bytes = 0u;
    srv->net_inited = false;
    rail_mesh_net_cleanup();
}

#undef RAIL_MESH__BAD_SOCK
#undef RAIL_MESH__SLOT_NONE
#undef RAIL_MESH__CPU_RELAX

#endif /* RAIL_MESH_IMPL_DONE */
#endif /* RAIL_MESH_IMPLEMENTATION */
