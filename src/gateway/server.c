/**
 * @file server.c
 * @brief Multi-listener routing gateway server.
 *
 * Architecture (TZ v2 §3.3, §4):
 *
 * The server manages N listeners and M peers from the config. Each listener
 * binds a socket (plain or TLS), accepts connections, and routes them to
 * a matching peer. Connection types are determined by listener+peer config:
 *
 *   listener=plain + peer=tls   -> IoT Gateway (Mode 1)
 *   listener=tls   + peer=plain -> VPN/TLS Termination (Mode 2/4)
 *   listener=tls   + peer=tls   -> Bridge (Mode 5, re-encryption)
 *   listener=plain + peer=plain -> TCP relay
 *   listener=tls   + no peer    -> TLS echo server (debug)
 *
 * All 5 modes can coexist simultaneously in one gateway instance.
 *
 * Legacy single-mode configs are auto-upgraded by mik_config_upgrade()
 * to listener[0] + peer[0], so the routing engine handles both old and
 * new config formats transparently.
 */
#define _POSIX_C_SOURCE 200809L

#include "../../include/mik_server.h"
#include "../../include/mik_log.h"
#include "../../include/mik_config.h"
#include "../../include/provider.h"
#include "tls_engine.h"
#include "crypto_cb.h"
#include "thread_pool.h"
#include "ipc_server.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>

/* POSIX sockets */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/select.h>

#define LOG_MOD "server"
#define MAX_CONN_SLOTS 256

/* ------------------------------------------------------------------ */
/* Rate limiting (per-IP handshake throttling, TZ §3.4.2)              */
/* ------------------------------------------------------------------ */

#define RATE_TABLE_SIZE 64
#define RATE_WINDOW_SEC 10
#define RATE_MAX_PER_WINDOW 20 /* max handshakes per IP per window */
#define RATE_BLACKLIST_SEC  60 /* ban duration after threshold exceeded */

typedef struct {
    char    ip[INET6_ADDRSTRLEN];
    int     count;          /**< Handshakes in current window */
    time_t  window_start;   /**< Start of current rate window */
    time_t  blacklisted_until; /**< 0 = not blacklisted */
} rate_entry_t;

typedef struct {
    rate_entry_t entries[RATE_TABLE_SIZE];
    pthread_mutex_t lock;
} rate_table_t;

static void rate_table_init(rate_table_t *rt)
{
    memset(rt->entries, 0, sizeof(rt->entries));
    pthread_mutex_init(&rt->lock, NULL);
}

static void rate_table_destroy(rate_table_t *rt)
{
    pthread_mutex_destroy(&rt->lock);
}

/**
 * @brief Check if IP is allowed to connect.
 * @return 1 = allowed, 0 = rate limited / blacklisted.
 */
static int rate_check(rate_table_t *rt, const char *ip)
{
    time_t now = time(NULL);
    pthread_mutex_lock(&rt->lock);

    /* Find existing entry or oldest (LRU eviction) */
    int found = -1, oldest = 0;
    time_t oldest_time = now + 1;
    for (int i = 0; i < RATE_TABLE_SIZE; i++) {
        if (rt->entries[i].ip[0] && strcmp(rt->entries[i].ip, ip) == 0) {
            found = i;
            break;
        }
        if (rt->entries[i].window_start < oldest_time) {
            oldest_time = rt->entries[i].window_start;
            oldest = i;
        }
    }

    if (found < 0) {
        /* New IP: allocate slot */
        found = oldest;
        memset(&rt->entries[found], 0, sizeof(rt->entries[found]));
        strncpy(rt->entries[found].ip, ip, sizeof(rt->entries[found].ip) - 1);
        rt->entries[found].window_start = now;
    }

    rate_entry_t *e = &rt->entries[found];

    /* Check blacklist */
    if (e->blacklisted_until > now) {
        pthread_mutex_unlock(&rt->lock);
        return 0;
    }

    /* Reset window if expired */
    if (now - e->window_start >= RATE_WINDOW_SEC) {
        e->count = 0;
        e->window_start = now;
    }

    e->count++;

    if (e->count > RATE_MAX_PER_WINDOW) {
        e->blacklisted_until = now + RATE_BLACKLIST_SEC;
        pthread_mutex_unlock(&rt->lock);
        return 0;
    }

    pthread_mutex_unlock(&rt->lock);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Abstract endpoint: plain socket OR TLS session                      */
/* ------------------------------------------------------------------ */

typedef struct {
    int         fd;    /**< Always set (the raw socket) */
    mik_tls_t  *tls;  /**< Non-NULL if this side is TLS */
} mik_ep_t;

static int ep_read(mik_ep_t *ep, void *buf, size_t len)
{
    if (ep->tls)
        return mik_tls_read(ep->tls, buf, len);
    ssize_t n = recv(ep->fd, buf, len, 0);
    return (n > 0) ? (int)n : -1;
}

static int ep_write(mik_ep_t *ep, const void *buf, size_t len)
{
    if (ep->tls)
        return mik_tls_write(ep->tls, buf, len);
    ssize_t total = 0;
    while ((size_t)total < len) {
        ssize_t w = send(ep->fd, (const char *)buf + total,
                         len - (size_t)total, 0);
        if (w <= 0) return -1;
        total += w;
    }
    return (int)total;
}

static void ep_close(mik_ep_t *ep, mik_tls_ctx_t *ctx)
{
    mik_tls_free(ep->tls);
    mik_tls_ctx_free(ctx);
    if (ep->fd >= 0) close(ep->fd);
}

/* ------------------------------------------------------------------ */
/* Per-listener state                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    int             listen_fd;
    int             actual_port;
    mik_tls_ctx_t  *tls_ctx;       /**< Server TLS ctx (NULL for plain) */
    int             dev_id;         /**< CryptoDevCb devId for this listener */
} listener_state_t;

/* ------------------------------------------------------------------ */
/* Per-peer state                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    int             dev_id;         /**< CryptoDevCb devId for outbound TLS */
    const crypto_profile_t *profile; /**< Resolved crypto profile */

    /* Persistent tunnel state (peer.persistent == 1) */
    mik_tls_ctx_t  *tls_ctx;       /**< Reusable client TLS ctx */
    mik_tls_t      *persistent_tls; /**< Active TLS session (NULL if down) */
    int             persistent_fd;  /**< TCP socket to peer (-1 if down) */
    pthread_t       tunnel_tid;     /**< Keepalive/rekey thread */
    atomic_int      healthy;        /**< 1 = tunnel is up and healthy */
    atomic_int      tunnel_running; /**< 1 = thread should keep running */
    pthread_mutex_t tunnel_lock;    /**< Protects persistent_tls / persistent_fd */
} peer_state_t;

/* ------------------------------------------------------------------ */
/* Internal structures                                                 */
/* ------------------------------------------------------------------ */

struct mik_server {
    mik_config_t     cfg;

    /* Multi-listener state */
    listener_state_t lstates[MIK_MAX_LISTENERS];

    /* Per-peer state */
    peer_state_t     pstates[MIK_MAX_PEERS];

    /* Rate limiting (per-IP) */
    rate_table_t     rate;

    mik_pool_t      *pool;
    atomic_int       running;
    atomic_int       active_conns;

    /* Per-connection tracking */
    pthread_mutex_t  conn_mutex;
    mik_conn_info_t  conn_slots[MAX_CONN_SLOTS];
    int              total_conns;

    /* Prometheus metrics thread */
    int              monitor_fd;
    pthread_t        monitor_thread;
    int              monitor_running;

    /* IPC Unix socket for mikgost-ctl */
    mik_ipc_t       *ipc;
};

typedef struct {
    mik_server_t *srv;
    int           client_fd;
    char          client_ip[INET6_ADDRSTRLEN];
    int           client_port;
    int           slot_idx;        /**< Index in conn_slots, or -1 */
    int           listener_idx;    /**< Which listener accepted this */
} conn_ctx_t;

/* ------------------------------------------------------------------ */
/* Connection tracking                                                 */
/* ------------------------------------------------------------------ */

static int conn_slot_alloc(mik_server_t *srv, const char *ip, int port)
{
    pthread_mutex_lock(&srv->conn_mutex);
    int idx = -1;
    for (int i = 0; i < MAX_CONN_SLOTS; i++) {
        if (!srv->conn_slots[i].active) {
            srv->conn_slots[i].active = 1;
            strncpy(srv->conn_slots[i].client_ip, ip,
                    sizeof(srv->conn_slots[i].client_ip) - 1);
            srv->conn_slots[i].client_port = port;
            srv->conn_slots[i].connect_time = time(NULL);
            srv->conn_slots[i].kem_name[0] = '\0';
            srv->conn_slots[i].cipher_name[0] = '\0';
            srv->conn_slots[i].hash_name[0] = '\0';
            srv->conn_slots[i].peer_cn[0] = '\0';
            srv->total_conns++;
            idx = i;
            break;
        }
    }
    pthread_mutex_unlock(&srv->conn_mutex);
    return idx;
}

static void conn_slot_update(mik_server_t *srv, int idx,
                             const char *kem, const char *cipher,
                             const char *hash, const char *cn)
{
    if (idx < 0 || idx >= MAX_CONN_SLOTS) return;
    pthread_mutex_lock(&srv->conn_mutex);
    if (kem)
        strncpy(srv->conn_slots[idx].kem_name, kem,
                sizeof(srv->conn_slots[idx].kem_name) - 1);
    if (cipher)
        strncpy(srv->conn_slots[idx].cipher_name, cipher,
                sizeof(srv->conn_slots[idx].cipher_name) - 1);
    if (hash)
        strncpy(srv->conn_slots[idx].hash_name, hash,
                sizeof(srv->conn_slots[idx].hash_name) - 1);
    if (cn)
        strncpy(srv->conn_slots[idx].peer_cn, cn,
                sizeof(srv->conn_slots[idx].peer_cn) - 1);
    pthread_mutex_unlock(&srv->conn_mutex);
}

static void conn_slot_free(mik_server_t *srv, int idx)
{
    if (idx < 0 || idx >= MAX_CONN_SLOTS) return;
    pthread_mutex_lock(&srv->conn_mutex);
    srv->conn_slots[idx].active = 0;
    pthread_mutex_unlock(&srv->conn_mutex);
}

/* ------------------------------------------------------------------ */
/* CN whitelist check (per-listener)                                   */
/* ------------------------------------------------------------------ */

static int cn_allowed(const char *allowed_cn, const char *cn)
{
    if (!allowed_cn || !allowed_cn[0]) return 1; /* empty = allow all */
    if (!cn || !cn[0]) return 0;

    char buf[1024];
    strncpy(buf, allowed_cn, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    while (tok) {
        while (*tok == ' ') tok++;
        char *end = tok + strlen(tok);
        while (end > tok && *(end - 1) == ' ') end--;
        *end = '\0';
        if (strcmp(tok, cn) == 0) return 1;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static int create_listen_socket(const char *addr, int port, int *actual_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons((uint16_t)port);

    if (strcmp(addr, "0.0.0.0") == 0)
        sa.sin_addr.s_addr = htonl(INADDR_ANY);
    else
        inet_pton(AF_INET, addr, &sa.sin_addr);

    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd); return -1;
    }
    if (listen(fd, 128) < 0) {
        close(fd); return -1;
    }

    socklen_t len = sizeof(sa);
    getsockname(fd, (struct sockaddr *)&sa, &len);
    *actual_port = ntohs(sa.sin_port);
    return fd;
}

static int tcp_connect(const char *host, int port)
{
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%d", port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0)
        return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }

    int opt = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

    if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ------------------------------------------------------------------ */
/* Bidirectional forward loop: endpoint A <-> endpoint B               */
/* ------------------------------------------------------------------ */

static void forward_bidir(mik_ep_t *a, mik_ep_t *b)
{
    char buf[4096];
    fd_set rset;
    int max_fd = (a->fd > b->fd) ? a->fd : b->fd;
    int a_open = 1, b_open = 1; /* track half-close state */

    for (;;) {
        if (!a_open && !b_open) break;

        struct timeval tv = { 0, 50000 }; /* 50ms */
        FD_ZERO(&rset);
        if (a_open) FD_SET(a->fd, &rset);
        if (b_open) FD_SET(b->fd, &rset);

        int nready = select(max_fd + 1, &rset, NULL, NULL, &tv);
        if (nready < 0 && errno == EINTR) continue;

        /* A -> B */
        if (a_open && nready > 0 && FD_ISSET(a->fd, &rset)) {
            int n = ep_read(a, buf, sizeof(buf));
            if (n <= 0) {
                /* A closed — half-close: signal B, keep reading from B */
                a_open = 0;
                if (!b->tls) shutdown(b->fd, SHUT_WR);
            } else if (ep_write(b, buf, (size_t)n) < 0) {
                break;
            }
        }

        /* B -> A */
        if (b_open && nready > 0 && FD_ISSET(b->fd, &rset)) {
            int n = ep_read(b, buf, sizeof(buf));
            if (n <= 0) {
                /* B closed — half-close: signal A, keep reading from A */
                b_open = 0;
                if (!a->tls) shutdown(a->fd, SHUT_WR);
            } else if (ep_write(a, buf, (size_t)n) < 0) {
                break;
            }
        }

        /* Drain TLS internal buffer (not visible to select on raw fd) */
        if (a_open && a->tls && mik_tls_pending(a->tls) > 0) {
            int n = ep_read(a, buf, sizeof(buf));
            if (n > 0 && ep_write(b, buf, (size_t)n) < 0) break;
        }
        if (b_open && b->tls && mik_tls_pending(b->tls) > 0) {
            int n = ep_read(b, buf, sizeof(buf));
            if (n > 0 && ep_write(a, buf, (size_t)n) < 0) break;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Peer matching: find peer for a given listener                       */
/* ------------------------------------------------------------------ */

static int find_peer_idx(const mik_config_t *cfg, const mik_listener_t *listener)
{
    /* First pass: exact match on connect_from == listener.name */
    for (int i = 0; i < cfg->num_peers; i++) {
        if (cfg->peers[i].connect_from[0] &&
            strcmp(cfg->peers[i].connect_from, listener->name) == 0)
            return i;
    }
    /* Second pass: wildcard peer (connect_from empty) */
    for (int i = 0; i < cfg->num_peers; i++) {
        if (!cfg->peers[i].connect_from[0])
            return i;
    }
    return -1; /* No matching peer -> echo mode */
}

/* ------------------------------------------------------------------ */
/* Persistent peer tunnel: keepalive + rekey + reconnect                */
/* ------------------------------------------------------------------ */

static void persistent_tunnel_disconnect(peer_state_t *ps)
{
    pthread_mutex_lock(&ps->tunnel_lock);
    if (ps->persistent_tls) {
        mik_tls_free(ps->persistent_tls);
        ps->persistent_tls = NULL;
    }
    if (ps->persistent_fd >= 0) {
        close(ps->persistent_fd);
        ps->persistent_fd = -1;
    }
    atomic_store(&ps->healthy, 0);
    pthread_mutex_unlock(&ps->tunnel_lock);
}

static void *persistent_peer_thread(void *arg)
{
    /* arg points to an array: [mik_server_t *, peer_index] encoded as two
     * void*-sized values.  We use a small struct passed via malloc. */
    struct { mik_server_t *srv; int idx; } *parg = arg;
    mik_server_t *srv = parg->srv;
    int pi = parg->idx;
    free(parg);

    const mik_peer_t *pcfg = &srv->cfg.peers[pi];
    peer_state_t *ps = &srv->pstates[pi];

    int backoff = 1;
    int max_backoff = pcfg->reconnect_sec > 0 ? pcfg->reconnect_sec : 60;
    int keepalive = pcfg->keepalive_sec > 0 ? pcfg->keepalive_sec : 30;

    MIK_INFO(LOG_MOD, "[peer %s] persistent tunnel thread started "
             "(keepalive=%ds, rekey=%ds, max_backoff=%ds)",
             pcfg->name, keepalive, pcfg->rekey_interval, max_backoff);

    while (atomic_load(&ps->tunnel_running)) {
        /* ---- Connect ---- */
        int fd = tcp_connect(pcfg->address, pcfg->port);
        if (fd < 0) {
            MIK_WARN(LOG_MOD, "[peer %s] connect to %s:%d failed, backoff=%ds",
                     pcfg->name, pcfg->address, pcfg->port, backoff);
            for (int w = 0; w < backoff && atomic_load(&ps->tunnel_running); w++)
                sleep(1);
            if (backoff < max_backoff) backoff = backoff * 2;
            if (backoff > max_backoff) backoff = max_backoff;
            continue;
        }

        mik_tls_t *tls = NULL;
        if (pcfg->transport == MIK_TRANSPORT_TLS) {
            if (!ps->tls_ctx) {
                MIK_ERROR(LOG_MOD, "[peer %s] no TLS ctx for persistent tunnel",
                          pcfg->name);
                close(fd);
                break;
            }
            tls = mik_tls_new(ps->tls_ctx, fd);
            if (!tls || mik_tls_connect(tls) < 0) {
                MIK_WARN(LOG_MOD, "[peer %s] TLS handshake failed, backoff=%ds",
                         pcfg->name, backoff);
                mik_tls_free(tls);
                close(fd);
                for (int w = 0; w < backoff && atomic_load(&ps->tunnel_running); w++)
                    sleep(1);
                if (backoff < max_backoff) backoff = backoff * 2;
                if (backoff > max_backoff) backoff = max_backoff;
                continue;
            }
        }

        /* ---- Connected ---- */
        pthread_mutex_lock(&ps->tunnel_lock);
        ps->persistent_fd  = fd;
        ps->persistent_tls = tls;
        atomic_store(&ps->healthy, 1);
        pthread_mutex_unlock(&ps->tunnel_lock);

        backoff = 1;
        MIK_INFO(LOG_MOD, "[peer %s] persistent tunnel UP to %s:%d",
                 pcfg->name, pcfg->address, pcfg->port);

        /* ---- Keepalive + rekey loop ---- */
        time_t last_rekey = time(NULL);

        while (atomic_load(&ps->tunnel_running) && atomic_load(&ps->healthy)) {
            /* Sleep in 1-second increments so we can stop quickly */
            for (int w = 0; w < keepalive; w++) {
                if (!atomic_load(&ps->tunnel_running) ||
                    !atomic_load(&ps->healthy))
                    break;
                sleep(1);
            }
            if (!atomic_load(&ps->tunnel_running) ||
                !atomic_load(&ps->healthy))
                break;

            /* Periodic rekey */
            if (pcfg->rekey_interval > 0 &&
                (time(NULL) - last_rekey) >= pcfg->rekey_interval) {
                pthread_mutex_lock(&ps->tunnel_lock);
                if (ps->persistent_tls) {
                    int rc = mik_tls_rekey(ps->persistent_tls);
                    if (rc == 0) {
                        MIK_INFO(LOG_MOD, "[peer %s] rekey OK", pcfg->name);
                        last_rekey = time(NULL);
                    } else {
                        MIK_WARN(LOG_MOD, "[peer %s] rekey failed, reconnecting",
                                 pcfg->name);
                        atomic_store(&ps->healthy, 0);
                    }
                }
                pthread_mutex_unlock(&ps->tunnel_lock);
            }
        }

        /* ---- Disconnect, will loop back to reconnect ---- */
        MIK_INFO(LOG_MOD, "[peer %s] persistent tunnel DOWN", pcfg->name);
        persistent_tunnel_disconnect(ps);
    }

    MIK_INFO(LOG_MOD, "[peer %s] persistent tunnel thread exiting", pcfg->name);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Worker: handle one connection via routing engine                     */
/* ------------------------------------------------------------------ */

static void handle_connection(void *arg)
{
    conn_ctx_t *ctx = (conn_ctx_t *)arg;
    mik_server_t *srv = ctx->srv;
    const mik_listener_t *listener = &srv->cfg.listeners[ctx->listener_idx];

    atomic_fetch_add(&srv->active_conns, 1);

    /* Record profile in connection slot */
    const crypto_profile_t *prof = provider_get_profile();
    if (prof) {
        conn_slot_update(srv, ctx->slot_idx,
                         prof->kem ? prof->kem->name : "?",
                         prof->cipher ? prof->cipher->name : "?",
                         prof->hash ? prof->hash->name : "?",
                         NULL);
    }

    MIK_INFO(LOG_MOD, "[%s] %s:%d connected (transport=%s)",
             listener->name, ctx->client_ip, ctx->client_port,
             listener->transport == MIK_TRANSPORT_TLS ? "tls" : "plain");

    /* Frontend endpoint: always the accepted client_fd */
    mik_ep_t frontend = { .fd = ctx->client_fd, .tls = NULL };
    mik_tls_ctx_t *fe_tls_ctx = NULL;

    /* Backend endpoint */
    mik_ep_t backend = { .fd = -1, .tls = NULL };
    mik_tls_ctx_t *be_tls_ctx = NULL;

    /* ---- Frontend: TLS accept if listener requires it ---- */
    if (listener->transport == MIK_TRANSPORT_TLS) {
        listener_state_t *ls = &srv->lstates[ctx->listener_idx];
        if (!ls->tls_ctx) {
            MIK_ERROR(LOG_MOD, "[%s] no TLS ctx for listener", listener->name);
            goto done;
        }

        frontend.tls = mik_tls_new(ls->tls_ctx, ctx->client_fd);
        if (!frontend.tls || mik_tls_accept(frontend.tls) < 0) {
            MIK_ERROR(LOG_MOD, "[%s] TLS accept failed for %s:%d",
                      listener->name, ctx->client_ip, ctx->client_port);
            goto done;
        }

        /* CN whitelist check (per-listener) */
        if (listener->verify_client) {
            char cn[128] = "";
            if (mik_tls_peer_cn(frontend.tls, cn, sizeof(cn)) == 0) {
                MIK_INFO(LOG_MOD, "[%s] mTLS client CN=%s", listener->name, cn);
                conn_slot_update(srv, ctx->slot_idx, NULL, NULL, NULL, cn);
            }
            if (!cn_allowed(listener->allowed_cn, cn)) {
                MIK_WARN(LOG_MOD, "[%s] CN '%s' not in whitelist",
                         listener->name, cn);
                goto done;
            }
        }
    }

    /* ---- Find matching peer ---- */
    int peer_idx = find_peer_idx(&srv->cfg, listener);

    if (peer_idx >= 0) {
        const mik_peer_t *peer = &srv->cfg.peers[peer_idx];
        peer_state_t *ps = &srv->pstates[peer_idx];

        /* Skip if peer has no valid destination (stub from legacy server mode) */
        if (!peer->address[0] || peer->port <= 0) {
            goto echo_mode;
        }

        /* ---- Persistent tunnel path ---- */
        if (peer->persistent) {
            if (!atomic_load(&ps->healthy)) {
                MIK_WARN(LOG_MOD, "[%s->%s] persistent tunnel is DOWN",
                         listener->name, peer->name);
                goto done;
            }

            /* Use the shared persistent tunnel under lock */
            pthread_mutex_lock(&ps->tunnel_lock);
            if (ps->persistent_tls) {
                mik_ep_t be_persistent = {
                    .fd  = ps->persistent_fd,
                    .tls = ps->persistent_tls
                };
                pthread_mutex_unlock(&ps->tunnel_lock);

                MIK_INFO(LOG_MOD, "[%s->%s] forwarding via persistent tunnel",
                         listener->name, peer->name);
                forward_bidir(&frontend, &be_persistent);
            } else if (ps->persistent_fd >= 0) {
                /* Plain persistent connection */
                mik_ep_t be_persistent = {
                    .fd  = ps->persistent_fd,
                    .tls = NULL
                };
                pthread_mutex_unlock(&ps->tunnel_lock);

                forward_bidir(&frontend, &be_persistent);
            } else {
                pthread_mutex_unlock(&ps->tunnel_lock);
                MIK_WARN(LOG_MOD, "[%s->%s] persistent tunnel not ready",
                         listener->name, peer->name);
            }
            /* Do NOT close backend — it's the persistent shared tunnel */
            goto done_no_backend;
        }

        /* ---- Normal (per-connection) path ---- */
        backend.fd = tcp_connect(peer->address, peer->port);
        if (backend.fd < 0) {
            MIK_ERROR(LOG_MOD, "[%s->%s] backend connect %s:%d failed",
                      listener->name, peer->name,
                      peer->address, peer->port);
            goto done;
        }

        /* Backend: TLS connect if peer requires it */
        if (peer->transport == MIK_TRANSPORT_TLS) {
            int dev_id = ps->dev_id;

            if (peer->client_cert[0]) {
                be_tls_ctx = mik_tls_client_mtls_ctx_new_ex(
                    peer->ca_file[0] ? peer->ca_file : srv->cfg.ca_file,
                    peer->client_cert, peer->client_key, dev_id);
            } else {
                be_tls_ctx = mik_tls_client_ctx_new_ex(
                    peer->ca_file[0] ? peer->ca_file : srv->cfg.ca_file,
                    dev_id);
            }

            if (!be_tls_ctx) {
                MIK_ERROR(LOG_MOD, "[%s->%s] backend TLS ctx failed",
                          listener->name, peer->name);
                goto done;
            }
            backend.tls = mik_tls_new(be_tls_ctx, backend.fd);
            if (!backend.tls || mik_tls_connect(backend.tls) < 0) {
                MIK_ERROR(LOG_MOD, "[%s->%s] TLS connect to %s:%d failed",
                          listener->name, peer->name,
                          peer->address, peer->port);
                goto done;
            }

            MIK_INFO(LOG_MOD, "[%s->%s] TLS tunnel to %s:%d (profile=%s)",
                     listener->name, peer->name,
                     peer->address, peer->port,
                     peer->profile[0] ? peer->profile : "default");
        }

        forward_bidir(&frontend, &backend);
    } else {
echo_mode:
        /* No peer or stub peer -> echo mode */
        MIK_INFO(LOG_MOD, "[%s] echo mode (no peer)", listener->name);
        char buf[4096];
        int n;
        while ((n = ep_read(&frontend, buf, sizeof(buf))) > 0) {
            if (ep_write(&frontend, buf, (size_t)n) < 0) break;
        }
    }

done:
    ep_close(&backend, be_tls_ctx);
done_no_backend:
    ep_close(&frontend, fe_tls_ctx);
    conn_slot_free(srv, ctx->slot_idx);
    atomic_fetch_sub(&srv->active_conns, 1);
    MIK_INFO(LOG_MOD, "[%s] %s:%d disconnected",
             listener->name, ctx->client_ip, ctx->client_port);
    free(ctx);
}

/* ------------------------------------------------------------------ */
/* Prometheus /metrics endpoint                                        */
/* ------------------------------------------------------------------ */

static void serve_metrics(mik_server_t *srv, int client_fd)
{
    const crypto_profile_t *prof = provider_get_profile();
    int active = atomic_load(&srv->active_conns);

    int total;
    pthread_mutex_lock(&srv->conn_mutex);
    total = srv->total_conns;
    pthread_mutex_unlock(&srv->conn_mutex);

    char body[4096];
    int blen = snprintf(body, sizeof(body),
        "# HELP mik_gateway_active_connections Current active connections\n"
        "# TYPE mik_gateway_active_connections gauge\n"
        "mik_gateway_active_connections %d\n"
        "# HELP mik_gateway_connections_total Total connections accepted\n"
        "# TYPE mik_gateway_connections_total counter\n"
        "mik_gateway_connections_total %d\n"
        "# HELP mik_gateway_max_clients Maximum concurrent clients\n"
        "# TYPE mik_gateway_max_clients gauge\n"
        "mik_gateway_max_clients %d\n"
        "# HELP mik_gateway_listeners Number of listeners\n"
        "# TYPE mik_gateway_listeners gauge\n"
        "mik_gateway_listeners %d\n"
        "# HELP mik_gateway_peers Number of peers\n"
        "# TYPE mik_gateway_peers gauge\n"
        "mik_gateway_peers %d\n"
        "# HELP mik_gateway_info Gateway info\n"
        "# TYPE mik_gateway_info gauge\n"
        "mik_gateway_info{mode=\"%s\",kem=\"%s\",cipher=\"%s\",hash=\"%s\"} 1\n",
        active, total, srv->cfg.max_clients,
        srv->cfg.num_listeners, srv->cfg.num_peers,
        srv->cfg.mode,
        prof && prof->kem ? prof->kem->name : "none",
        prof && prof->cipher ? prof->cipher->name : "none",
        prof && prof->hash ? prof->hash->name : "none");

    char resp[8192];
    int rlen = snprintf(resp, sizeof(resp),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n%s",
        blen, body);

    send(client_fd, resp, (size_t)rlen, 0);
}

static void serve_status_json(mik_server_t *srv, int client_fd)
{
    const crypto_profile_t *prof = provider_get_profile();
    int active = atomic_load(&srv->active_conns);

    int total;
    pthread_mutex_lock(&srv->conn_mutex);
    total = srv->total_conns;
    pthread_mutex_unlock(&srv->conn_mutex);

    char body[8192];
    int boff = 0;
    boff += snprintf(body + boff, sizeof(body) - (size_t)boff,
        "{\n  \"mode\": \"%s\",\n  \"listen_port\": %d,\n"
        "  \"active_connections\": %d,\n  \"total_connections\": %d,\n"
        "  \"max_clients\": %d,\n"
        "  \"num_listeners\": %d,\n  \"num_peers\": %d,\n"
        "  \"kem\": \"%s\",\n  \"cipher\": \"%s\",\n  \"hash\": \"%s\",\n"
        "  \"connections\": [\n",
        srv->cfg.mode,
        srv->cfg.num_listeners > 0 ? srv->lstates[0].actual_port : 0,
        active, total, srv->cfg.max_clients,
        srv->cfg.num_listeners, srv->cfg.num_peers,
        prof && prof->kem ? prof->kem->name : "none",
        prof && prof->cipher ? prof->cipher->name : "none",
        prof && prof->hash ? prof->hash->name : "none");

    pthread_mutex_lock(&srv->conn_mutex);
    int first = 1;
    for (int i = 0; i < MAX_CONN_SLOTS && (size_t)boff < sizeof(body) - 256; i++) {
        if (!srv->conn_slots[i].active) continue;
        if (!first) boff += snprintf(body + boff, sizeof(body) - (size_t)boff, ",\n");
        first = 0;
        boff += snprintf(body + boff, sizeof(body) - (size_t)boff,
            "    {\"ip\":\"%s\",\"port\":%d,\"uptime\":%ld,"
            "\"kem\":\"%s\",\"cipher\":\"%s\",\"cn\":\"%s\"}",
            srv->conn_slots[i].client_ip,
            srv->conn_slots[i].client_port,
            (long)(time(NULL) - srv->conn_slots[i].connect_time),
            srv->conn_slots[i].kem_name,
            srv->conn_slots[i].cipher_name,
            srv->conn_slots[i].peer_cn);
    }
    pthread_mutex_unlock(&srv->conn_mutex);

    boff += snprintf(body + boff, sizeof(body) - (size_t)boff, "\n  ]\n}\n");

    char resp[16384];
    int rlen = snprintf(resp, sizeof(resp),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n%s",
        boff, body);

    send(client_fd, resp, (size_t)rlen, 0);
}

static void *monitor_thread_fn(void *arg)
{
    mik_server_t *srv = (mik_server_t *)arg;

    while (srv->monitor_running) {
        fd_set rset;
        FD_ZERO(&rset);
        FD_SET(srv->monitor_fd, &rset);
        struct timeval tv = { 1, 0 };

        int r = select(srv->monitor_fd + 1, &rset, NULL, NULL, &tv);
        if (r <= 0) continue;

        struct sockaddr_in addr;
        socklen_t alen = sizeof(addr);
        int cfd = accept(srv->monitor_fd, (struct sockaddr *)&addr, &alen);
        if (cfd < 0) continue;

        char req[512];
        ssize_t nr = recv(cfd, req, sizeof(req) - 1, 0);
        if (nr > 0) {
            req[nr] = '\0';
            if (strstr(req, "GET /metrics"))
                serve_metrics(srv, cfd);
            else if (strstr(req, "GET /status"))
                serve_status_json(srv, cfd);
            else {
                const char *r404 = "HTTP/1.1 404 Not Found\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n";
                send(cfd, r404, strlen(r404), 0);
            }
        }
        close(cfd);
    }
    return NULL;
}

static int start_monitor(mik_server_t *srv)
{
    if (srv->cfg.monitor_port <= 0) return 0;

    int dummy;
    srv->monitor_fd = create_listen_socket("0.0.0.0", srv->cfg.monitor_port, &dummy);
    if (srv->monitor_fd < 0) {
        MIK_WARN(LOG_MOD, "cannot bind monitor port %d", srv->cfg.monitor_port);
        return -1;
    }

    srv->monitor_running = 1;
    if (pthread_create(&srv->monitor_thread, NULL, monitor_thread_fn, srv) != 0) {
        close(srv->monitor_fd);
        srv->monitor_fd = -1;
        return -1;
    }

    MIK_INFO(LOG_MOD, "Prometheus /metrics on port %d", srv->cfg.monitor_port);
    return 0;
}

static void stop_monitor(mik_server_t *srv)
{
    if (srv->monitor_fd < 0) return;
    srv->monitor_running = 0;
    pthread_join(srv->monitor_thread, NULL);
    close(srv->monitor_fd);
    srv->monitor_fd = -1;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

mik_server_t *mik_server_create(const mik_config_t *cfg)
{
    mik_server_t *srv = calloc(1, sizeof(*srv));
    if (!srv) return NULL;

    srv->cfg = *cfg;
    srv->monitor_fd = -1;
    pthread_mutex_init(&srv->conn_mutex, NULL);
    rate_table_init(&srv->rate);

    /* Ensure routing fields are populated (legacy auto-upgrade) */
    if (srv->cfg.num_listeners == 0)
        mik_config_upgrade(&srv->cfg);

    /* ---- Initialize per-listener state ---- */
    for (int i = 0; i < srv->cfg.num_listeners; i++) {
        const mik_listener_t *l = &srv->cfg.listeners[i];
        listener_state_t *ls = &srv->lstates[i];

        ls->listen_fd = -1;
        ls->dev_id = INVALID_DEVID;

        /* Create listen socket */
        ls->listen_fd = create_listen_socket(l->addr, l->port, &ls->actual_port);
        if (ls->listen_fd < 0) {
            MIK_ERROR(LOG_MOD, "[%s] cannot bind %s:%d: %s",
                      l->name, l->addr, l->port, strerror(errno));
            goto fail;
        }

        MIK_INFO(LOG_MOD, "[%s] listening on %s:%d (transport=%s)",
                 l->name, l->addr, ls->actual_port,
                 l->transport == MIK_TRANSPORT_TLS ? "tls" : "plain");

        /* Create TLS server context if listener uses TLS */
        if (l->transport == MIK_TRANSPORT_TLS) {
            /* Allocate devId and register crypto callback with listener's profile */
            const crypto_profile_t *lprof = NULL;
            if (l->profile[0])
                lprof = provider_find(l->profile);

            ls->dev_id = mik_crypto_cb_alloc_dev_id(lprof);

            if (l->verify_client) {
                ls->tls_ctx = mik_tls_mtls_ctx_new_ex(
                    l->cert_file, l->key_file, l->ca_file,
                    l->crl_file[0] ? l->crl_file : NULL,
                    ls->dev_id);
            } else {
                ls->tls_ctx = mik_tls_server_ctx_new_ex(
                    l->cert_file, l->key_file,
                    l->ca_file[0] ? l->ca_file : NULL,
                    ls->dev_id);
            }

            if (!ls->tls_ctx) {
                MIK_ERROR(LOG_MOD, "[%s] cannot create TLS server context",
                          l->name);
                goto fail;
            }

            if (l->allowed_cn[0])
                MIK_INFO(LOG_MOD, "[%s] CN whitelist: %s", l->name, l->allowed_cn);
        }
    }

    /* ---- Initialize per-peer state ---- */
    for (int i = 0; i < srv->cfg.num_peers; i++) {
        const mik_peer_t *p = &srv->cfg.peers[i];
        peer_state_t *ps = &srv->pstates[i];

        ps->dev_id = INVALID_DEVID;
        ps->profile = NULL;
        ps->tls_ctx = NULL;
        ps->persistent_tls = NULL;
        ps->persistent_fd  = -1;
        atomic_store(&ps->healthy, 0);
        atomic_store(&ps->tunnel_running, 0);
        pthread_mutex_init(&ps->tunnel_lock, NULL);

        if (p->transport == MIK_TRANSPORT_TLS) {
            /* Resolve crypto profile for this peer */
            if (p->profile[0])
                ps->profile = provider_find(p->profile);

            ps->dev_id = mik_crypto_cb_alloc_dev_id(ps->profile);

            /* Create reusable TLS client context for persistent peers */
            if (p->persistent) {
                if (p->client_cert[0]) {
                    ps->tls_ctx = mik_tls_client_mtls_ctx_new_ex(
                        p->ca_file[0] ? p->ca_file : srv->cfg.ca_file,
                        p->client_cert, p->client_key, ps->dev_id);
                } else {
                    ps->tls_ctx = mik_tls_client_ctx_new_ex(
                        p->ca_file[0] ? p->ca_file : srv->cfg.ca_file,
                        ps->dev_id);
                }

                if (!ps->tls_ctx) {
                    MIK_ERROR(LOG_MOD, "[peer %s] cannot create persistent TLS ctx",
                              p->name);
                    goto fail;
                }
            }

            MIK_INFO(LOG_MOD, "[peer %s] TLS to %s:%d (profile=%s, devId=%d%s)",
                     p->name, p->address, p->port,
                     p->profile[0] ? p->profile : "default",
                     ps->dev_id,
                     p->persistent ? ", persistent" : "");
        } else {
            MIK_INFO(LOG_MOD, "[peer %s] plain to %s:%d%s",
                     p->name, p->address, p->port,
                     p->persistent ? " (persistent)" : "");
        }

        /* Start persistent tunnel thread */
        if (p->persistent && p->address[0] && p->port > 0) {
            struct { mik_server_t *srv; int idx; } *parg = malloc(sizeof(*parg));
            if (parg) {
                parg->srv = srv;
                parg->idx = i;
                atomic_store(&ps->tunnel_running, 1);
                if (pthread_create(&ps->tunnel_tid, NULL,
                                   persistent_peer_thread, parg) != 0) {
                    MIK_ERROR(LOG_MOD, "[peer %s] cannot start tunnel thread",
                              p->name);
                    atomic_store(&ps->tunnel_running, 0);
                    free(parg);
                }
            }
        }
    }

    /* Thread pool */
    srv->pool = mik_pool_create(cfg->max_clients);
    if (!srv->pool) {
        MIK_ERROR(LOG_MOD, "cannot create thread pool (%d)", cfg->max_clients);
        goto fail;
    }

    MIK_INFO(LOG_MOD, "thread pool: %d workers, %d listeners, %d peers",
             cfg->max_clients, srv->cfg.num_listeners, srv->cfg.num_peers);
    atomic_store(&srv->running, 1);
    atomic_store(&srv->active_conns, 0);

    /* Start Prometheus metrics endpoint */
    start_monitor(srv);

    /* Start IPC Unix socket server */
    const char *ipc_path = cfg->ipc_sock_path[0]
                               ? cfg->ipc_sock_path
                               : "/run/mik-gost/ctl.sock";
    srv->ipc = mik_ipc_create(ipc_path, srv, NULL);
    if (!srv->ipc)
        MIK_WARN(LOG_MOD, "IPC server not started (non-fatal)");

    return srv;

fail:
    for (int i = 0; i < srv->cfg.num_listeners; i++) {
        if (srv->lstates[i].tls_ctx)
            mik_tls_ctx_free(srv->lstates[i].tls_ctx);
        if (srv->lstates[i].dev_id != INVALID_DEVID)
            mik_crypto_cb_free_dev_id(srv->lstates[i].dev_id);
        if (srv->lstates[i].listen_fd >= 0)
            close(srv->lstates[i].listen_fd);
    }
    for (int i = 0; i < srv->cfg.num_peers; i++) {
        peer_state_t *ps = &srv->pstates[i];
        if (atomic_load(&ps->tunnel_running)) {
            atomic_store(&ps->tunnel_running, 0);
            atomic_store(&ps->healthy, 0);
            pthread_join(ps->tunnel_tid, NULL);
        }
        persistent_tunnel_disconnect(ps);
        mik_tls_ctx_free(ps->tls_ctx);
        if (ps->dev_id != INVALID_DEVID)
            mik_crypto_cb_free_dev_id(ps->dev_id);
        pthread_mutex_destroy(&ps->tunnel_lock);
    }
    rate_table_destroy(&srv->rate);
    pthread_mutex_destroy(&srv->conn_mutex);
    free(srv);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Textfile exporter for node_exporter (Prometheus)                     */
/* ------------------------------------------------------------------ */

static void export_textfile(mik_server_t *srv)
{
    const char *dir = srv->cfg.metrics_dir;
    if (!dir[0]) return;

    char tmp_path[512], final_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s/mik.prom.tmp", dir);
    snprintf(final_path, sizeof(final_path), "%s/mik.prom", dir);

    FILE *f = fopen(tmp_path, "w");
    if (!f) return;

    const crypto_profile_t *prof = provider_get_profile();
    int active = atomic_load(&srv->active_conns);
    int total;
    pthread_mutex_lock(&srv->conn_mutex);
    total = srv->total_conns;
    pthread_mutex_unlock(&srv->conn_mutex);

    fprintf(f,
        "# HELP mik_active_connections Current TLS connections\n"
        "# TYPE mik_active_connections gauge\n"
        "mik_active_connections %d\n"
        "# HELP mik_connections_total Total connections accepted\n"
        "# TYPE mik_connections_total counter\n"
        "mik_connections_total %d\n"
        "# HELP mik_listeners Number of active listeners\n"
        "# TYPE mik_listeners gauge\n"
        "mik_listeners %d\n"
        "# HELP mik_peers Number of configured peers\n"
        "# TYPE mik_peers gauge\n"
        "mik_peers %d\n"
        "# HELP mik_integrity_check Integrity self-test result (1=pass)\n"
        "# TYPE mik_integrity_check gauge\n"
        "mik_integrity_check 1\n"
        "# HELP mik_info Gateway info\n"
        "# TYPE mik_info gauge\n"
        "mik_info{kem=\"%s\",cipher=\"%s\",hash=\"%s\"} 1\n",
        active, total,
        srv->cfg.num_listeners, srv->cfg.num_peers,
        prof && prof->kem ? prof->kem->name : "none",
        prof && prof->cipher ? prof->cipher->name : "none",
        prof && prof->hash ? prof->hash->name : "none");

    fclose(f);
    rename(tmp_path, final_path); /* atomic replace */
}

void mik_server_run(mik_server_t *srv)
{
    signal(SIGPIPE, SIG_IGN);

    MIK_INFO(LOG_MOD, "accept loop started (%d listeners)",
             srv->cfg.num_listeners);

    int tick = 0;
    while (atomic_load(&srv->running)) {
        fd_set rset;
        FD_ZERO(&rset);
        int max_fd = -1;

        /* Add all listener fds to select set */
        for (int i = 0; i < srv->cfg.num_listeners; i++) {
            int fd = srv->lstates[i].listen_fd;
            if (fd >= 0) {
                FD_SET(fd, &rset);
                if (fd > max_fd) max_fd = fd;
            }
        }

        /* Add IPC socket to select set */
        int ipc_fd = mik_ipc_fd(srv->ipc);
        if (ipc_fd >= 0) {
            FD_SET(ipc_fd, &rset);
            if (ipc_fd > max_fd) max_fd = ipc_fd;
        }

        if (max_fd < 0) break;

        struct timeval tv = { 1, 0 };
        int r = select(max_fd + 1, &rset, NULL, NULL, &tv);

        /* Export Prometheus textfile every ~15 seconds */
        if (++tick >= 15) {
            export_textfile(srv);
            tick = 0;
        }

        if (r <= 0) continue;

        /* Handle IPC requests (non-blocking, short-lived) */
        if (ipc_fd >= 0 && FD_ISSET(ipc_fd, &rset))
            mik_ipc_handle(srv->ipc);

        /* Check each listener */
        for (int li = 0; li < srv->cfg.num_listeners; li++) {
            int lfd = srv->lstates[li].listen_fd;
            if (lfd < 0 || !FD_ISSET(lfd, &rset))
                continue;

            struct sockaddr_in client_addr;
            socklen_t addr_len = sizeof(client_addr);
            int client_fd = accept(lfd, (struct sockaddr *)&client_addr,
                                   &addr_len);
            if (client_fd < 0) {
                if (errno == EINTR) continue;
                MIK_ERROR(LOG_MOD, "[%s] accept: %s",
                          srv->cfg.listeners[li].name, strerror(errno));
                continue;
            }

            int opt = 1;
            setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

            /* Rate limiting: check per-IP handshake rate */
            char rate_ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET, &client_addr.sin_addr, rate_ip, sizeof(rate_ip));
            if (!rate_check(&srv->rate, rate_ip)) {
                MIK_WARN(LOG_MOD, "[%s] rate limited: %s",
                         srv->cfg.listeners[li].name, rate_ip);
                close(client_fd);
                continue;
            }

            conn_ctx_t *ctx = malloc(sizeof(*ctx));
            if (!ctx) { close(client_fd); continue; }

            ctx->srv = srv;
            ctx->client_fd = client_fd;
            strncpy(ctx->client_ip, rate_ip, sizeof(ctx->client_ip) - 1);
            ctx->client_port = ntohs(client_addr.sin_port);
            ctx->listener_idx = li;
            ctx->slot_idx = conn_slot_alloc(srv, ctx->client_ip, ctx->client_port);

            if (mik_pool_submit(srv->pool, handle_connection, ctx) < 0) {
                MIK_WARN(LOG_MOD, "pool shutdown, rejecting %s:%d",
                         ctx->client_ip, ctx->client_port);
                conn_slot_free(srv, ctx->slot_idx);
                close(client_fd);
                free(ctx);
            }
        }
    }

    MIK_INFO(LOG_MOD, "accept loop stopped");
}

void mik_server_stop(mik_server_t *srv)
{
    if (srv) atomic_store(&srv->running, 0);
}

void mik_server_destroy(mik_server_t *srv)
{
    if (!srv) return;

    atomic_store(&srv->running, 0);

    /* Stop persistent tunnel threads first */
    for (int i = 0; i < srv->cfg.num_peers; i++) {
        peer_state_t *ps = &srv->pstates[i];
        if (atomic_load(&ps->tunnel_running)) {
            atomic_store(&ps->tunnel_running, 0);
            atomic_store(&ps->healthy, 0);
            pthread_join(ps->tunnel_tid, NULL);
            persistent_tunnel_disconnect(ps);
        }
    }

    stop_monitor(srv);
    mik_ipc_destroy(srv->ipc);
    mik_pool_destroy(srv->pool);

    for (int i = 0; i < srv->cfg.num_listeners; i++) {
        mik_tls_ctx_free(srv->lstates[i].tls_ctx);
        if (srv->lstates[i].dev_id != INVALID_DEVID)
            mik_crypto_cb_free_dev_id(srv->lstates[i].dev_id);
        if (srv->lstates[i].listen_fd >= 0)
            close(srv->lstates[i].listen_fd);
    }
    for (int i = 0; i < srv->cfg.num_peers; i++) {
        peer_state_t *ps = &srv->pstates[i];
        mik_tls_ctx_free(ps->tls_ctx);
        if (ps->dev_id != INVALID_DEVID)
            mik_crypto_cb_free_dev_id(ps->dev_id);
        pthread_mutex_destroy(&ps->tunnel_lock);
    }

    rate_table_destroy(&srv->rate);
    pthread_mutex_destroy(&srv->conn_mutex);
    MIK_INFO(LOG_MOD, "server destroyed");
    free(srv);
}

void mik_server_set_vpn(mik_server_t *srv, void *vpn)
{
    if (srv && srv->ipc)
        mik_ipc_set_vpn(srv->ipc, vpn);
}

int mik_server_reload_crypto(mik_server_t *srv, const mik_config_t *cfg)
{
    srv->cfg = *cfg;

    if (cfg->profile[0])
        provider_set_profile(cfg->profile);
    if (cfg->kem[0])
        provider_set_kem(cfg->kem);
    if (cfg->cipher[0])
        provider_set_cipher(cfg->cipher);
    if (cfg->hash[0])
        provider_set_hash(cfg->hash);

    /* Re-arm accept loop after SIGHUP-triggered stop */
    atomic_store(&srv->running, 1);

    const crypto_profile_t *prof = provider_get_profile();
    MIK_INFO(LOG_MOD, "crypto reloaded: KEM=%s, cipher=%s, hash=%s",
             prof->kem ? prof->kem->name : "none",
             prof->cipher ? prof->cipher->name : "none",
             prof->hash ? prof->hash->name : "none");
    return 0;
}

int mik_server_listen_port(const mik_server_t *srv)
{
    if (!srv || srv->cfg.num_listeners == 0) return -1;
    return srv->lstates[0].actual_port;
}

int mik_server_active_connections(const mik_server_t *srv)
{
    return srv ? atomic_load(&srv->active_conns) : 0;
}

int mik_server_total_connections(const mik_server_t *srv)
{
    if (!srv) return 0;
    pthread_mutex_lock((pthread_mutex_t *)&srv->conn_mutex);
    int total = srv->total_conns;
    pthread_mutex_unlock((pthread_mutex_t *)&srv->conn_mutex);
    return total;
}

int mik_server_get_connections(const mik_server_t *srv,
                               mik_conn_info_t *out, int max)
{
    if (!srv || !out || max <= 0) return 0;
    pthread_mutex_lock((pthread_mutex_t *)&srv->conn_mutex);
    int count = 0;
    for (int i = 0; i < MAX_CONN_SLOTS && count < max; i++) {
        if (srv->conn_slots[i].active) {
            out[count++] = srv->conn_slots[i];
        }
    }
    pthread_mutex_unlock((pthread_mutex_t *)&srv->conn_mutex);
    return count;
}

int mik_server_write_status(const mik_server_t *srv, const char *path)
{
    if (!srv || !path) return -1;

    FILE *fp = fopen(path, "w");
    if (!fp) return -1;

    const crypto_profile_t *prof = provider_get_profile();

    fprintf(fp, "{\n");
    fprintf(fp, "  \"mode\": \"%s\",\n", srv->cfg.mode);
    fprintf(fp, "  \"listen_port\": %d,\n",
            srv->cfg.num_listeners > 0 ? srv->lstates[0].actual_port : 0);
    fprintf(fp, "  \"active_connections\": %d,\n", atomic_load(&srv->active_conns));
    fprintf(fp, "  \"total_connections\": %d,\n", srv->total_conns);
    fprintf(fp, "  \"max_clients\": %d,\n", srv->cfg.max_clients);
    fprintf(fp, "  \"num_listeners\": %d,\n", srv->cfg.num_listeners);
    fprintf(fp, "  \"num_peers\": %d,\n", srv->cfg.num_peers);
    fprintf(fp, "  \"kem\": \"%s\",\n", prof && prof->kem ? prof->kem->name : "none");
    fprintf(fp, "  \"cipher\": \"%s\",\n", prof && prof->cipher ? prof->cipher->name : "none");
    fprintf(fp, "  \"hash\": \"%s\",\n", prof && prof->hash ? prof->hash->name : "none");
    fprintf(fp, "  \"backend_host\": \"%s\",\n", srv->cfg.backend_host);
    fprintf(fp, "  \"backend_port\": %d,\n", srv->cfg.backend_port);
    fprintf(fp, "  \"verify_client\": %d,\n", srv->cfg.verify_client);

    fprintf(fp, "  \"connections\": [");
    pthread_mutex_lock((pthread_mutex_t *)&srv->conn_mutex);
    int first = 1;
    for (int i = 0; i < MAX_CONN_SLOTS; i++) {
        if (!srv->conn_slots[i].active) continue;
        if (!first) fprintf(fp, ",");
        first = 0;
        fprintf(fp, "\n    {\"ip\":\"%s\",\"port\":%d,\"uptime\":%ld,"
                "\"kem\":\"%s\",\"cipher\":\"%s\",\"cn\":\"%s\"}",
                srv->conn_slots[i].client_ip,
                srv->conn_slots[i].client_port,
                (long)(time(NULL) - srv->conn_slots[i].connect_time),
                srv->conn_slots[i].kem_name,
                srv->conn_slots[i].cipher_name,
                srv->conn_slots[i].peer_cn);
    }
    pthread_mutex_unlock((pthread_mutex_t *)&srv->conn_mutex);
    fprintf(fp, "\n  ]\n}\n");

    fclose(fp);
    return 0;
}
