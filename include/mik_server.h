/**
 * @file mik_server.h
 * @brief Multi-client TLS gateway server with thread pool.
 *
 * Replaces mik_proxy_run_once() single-connection model with
 * accept-loop + pthread thread pool. Each worker handles one
 * TLS connection from accept() to close().
 */

#ifndef MIK_SERVER_H
#define MIK_SERVER_H

#include "mik_config.h"

/** Opaque server handle. */
typedef struct mik_server mik_server_t;

/**
 * @brief Create and start the gateway server.
 *
 * Creates listen socket, thread pool, and TLS contexts.
 * Returns immediately; call mik_server_run() for the accept loop.
 *
 * @param cfg  Gateway configuration.
 * @return Server handle, or NULL on error.
 */
mik_server_t *mik_server_create(const mik_config_t *cfg);

/**
 * @brief Run the accept loop (blocks until mik_server_stop).
 *
 * Accepts connections and dispatches to thread pool workers.
 * Returns when mik_server_stop() is called from a signal handler.
 */
void mik_server_run(mik_server_t *srv);

/**
 * @brief Signal the server to stop accepting.
 *
 * Safe to call from a signal handler (uses atomic flag).
 * Active connections finish gracefully, then workers exit.
 */
void mik_server_stop(mik_server_t *srv);

/**
 * @brief Destroy server: join threads, close sockets, free memory.
 */
void mik_server_destroy(mik_server_t *srv);

/**
 * @brief Reload crypto profile from config (hot-swap).
 *
 * Called on SIGHUP. Re-reads the profile/kem/cipher/hash from cfg
 * and applies via provider_set_profile(). Active sessions finish
 * with old profile; new sessions use the new one.
 *
 * @return 0 on success.
 */
int mik_server_reload_crypto(mik_server_t *srv, const mik_config_t *cfg);

/**
 * @brief Set VPN handle on the IPC server for vpn_peers/vpn_status commands.
 * Call after both mik_server_create() and vpn_create().
 */
void mik_server_set_vpn(mik_server_t *srv, void *vpn);

/**
 * @brief Get actual listen port (useful when config says port=0).
 */
int mik_server_listen_port(const mik_server_t *srv);

/**
 * @brief Get number of currently active connections.
 */
int mik_server_active_connections(const mik_server_t *srv);

/**
 * @brief Write a JSON status file for monitoring (mik status --detailed).
 * @param path  File path (e.g. /var/run/mik-gost/status.json).
 */
int mik_server_write_status(const mik_server_t *srv, const char *path);

/* ------------------------------------------------------------------ */
/* Per-connection metrics (§3.3.5)                                     */
/* ------------------------------------------------------------------ */

#include <time.h>

/** Per-connection info for monitoring and metrics. */
typedef struct {
    int      active;
    char     client_ip[64];
    int      client_port;
    time_t   connect_time;
    char     kem_name[64];
    char     cipher_name[64];
    char     hash_name[64];
    char     peer_cn[128];
} mik_conn_info_t;

/**
 * @brief Snapshot active connections into caller-supplied array.
 * @param out  Output array (must have room for max entries).
 * @param max  Capacity of the output array.
 * @return Number of active connections written.
 */
int mik_server_get_connections(const mik_server_t *srv,
                               mik_conn_info_t *out, int max);

/**
 * @brief Return lifetime total connections accepted.
 */
int mik_server_total_connections(const mik_server_t *srv);

#endif /* MIK_SERVER_H */
