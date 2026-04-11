/**
 * @file vpn_session.h
 * @brief VPN session table: session_id → { keys, assigned_ip, peer_addr }.
 *
 * Hash table with O(1) lookup per UDP packet. Thread-safe for concurrent
 * reads from data plane and writes from control plane.
 */

#ifndef MIK_VPN_SESSION_H
#define MIK_VPN_SESSION_H

#include <stdint.h>
#include <netinet/in.h>
#include <pthread.h>
#include <time.h>

#define VPN_MAX_SESSIONS   64
#define VPN_REPLAY_WORDS   32   /* 2048 bits = 32 * 64 */

/** Per-session crypto and routing state. */
typedef struct {
    int         active;
    uint32_t    session_id;
    uint8_t     client_key[32];     /**< AES-256 key: decrypt client→server */
    uint8_t     server_key[32];     /**< AES-256 key: encrypt server→client */
    uint32_t    assigned_ip;        /**< Network byte order */
    struct sockaddr_in peer_addr;   /**< Client's UDP source address */
    char        peer_id[64];        /**< Peer ID from enrollment */
    char        peer_name[64];      /**< Human-readable name */

    /* Anti-replay: sliding window */
    uint64_t    replay_highest;
    uint64_t    replay_bitmap[VPN_REPLAY_WORDS];

    /* Counters */
    uint64_t    send_counter;       /**< Monotonic, for server→client nonce */
    uint64_t    bytes_rx;
    uint64_t    bytes_tx;
    uint64_t    packets_rx;
    uint64_t    packets_tx;
    uint64_t    replay_drops;
    uint64_t    decrypt_errors;

    /* Timestamps */
    time_t      created_at;
    time_t      last_seen;

    /* Control channel (TLS) */
    int         control_fd;         /**< TCP socket for TLS control */
    void       *control_tls;        /**< mik_tls_t* for control channel */
    pthread_t   control_tid;        /**< Keepalive thread */
    int         control_alive;      /**< Set to 0 on DPD timeout */
} vpn_session_t;

/** Session table. */
typedef struct {
    vpn_session_t sessions[VPN_MAX_SESSIONS];
    pthread_rwlock_t lock;
} vpn_session_table_t;

/** Initialize session table. */
void vpn_session_table_init(vpn_session_table_t *st);

/** Destroy session table. */
void vpn_session_table_destroy(vpn_session_table_t *st);

/** Create a new session. Returns session pointer or NULL if full. */
vpn_session_t *vpn_session_create(vpn_session_table_t *st,
                                   uint32_t session_id,
                                   const uint8_t client_key[32],
                                   const uint8_t server_key[32],
                                   uint32_t assigned_ip,
                                   const char *peer_id,
                                   const char *peer_name);

/** Lookup by session_id (read lock). Returns NULL if not found. */
vpn_session_t *vpn_session_lookup(vpn_session_table_t *st, uint32_t session_id);

/** Lookup by assigned_ip (for TUN→UDP routing). */
vpn_session_t *vpn_session_lookup_by_ip(vpn_session_table_t *st, uint32_t ip);

/** Remove session by session_id. */
void vpn_session_remove(vpn_session_table_t *st, uint32_t session_id);

/** Anti-replay check. Returns 1 if valid, 0 if replay/too-old. */
int vpn_session_replay_check(vpn_session_t *s, uint64_t counter);

#endif /* MIK_VPN_SESSION_H */
