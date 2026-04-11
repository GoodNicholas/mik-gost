/**
 * @file vpn_control.h
 * @brief VPN control plane: TLS tunnel_init/config, keepalive, key derivation.
 *
 * Listens on the same TLS port as the proxy, but handles tunnel_init messages
 * to set up VPN sessions. Derives symmetric data keys from TLS master secret
 * via HKDF (ExportKeyingMaterial equivalent).
 */

#ifndef MIK_VPN_CONTROL_H
#define MIK_VPN_CONTROL_H

#include "vpn_session.h"
#include "vpn_tun.h"
#include "vpn_data.h"
#include "tls_engine.h"
#include <stdatomic.h>

/** VPN control plane configuration. */
typedef struct {
    char    listen_addr[64];        /**< Bind address for TLS control */
    int     listen_port;            /**< TLS control port (e.g. 4433) */
    char    cert_file[256];         /**< Server cert */
    char    key_file[256];          /**< Server key */
    char    ca_file[256];           /**< CA cert for client verification */
    int     data_port;              /**< UDP data port (e.g. 4434) */
    char    gateway_ip[32];         /**< VPN gateway IP (e.g. "10.8.0.1") */
    char    vpn_cidr[32];           /**< VPN subnet (e.g. "10.8.0.0/24") */
    int     keepalive_sec;          /**< Keepalive interval */
} vpn_control_config_t;

/** VPN control plane state. */
typedef struct {
    vpn_control_config_t    config;
    int                     listen_fd;
    mik_tls_ctx_t          *tls_ctx;
    vpn_session_table_t    *sessions;
    vpn_tun_t              *tun;
    vpn_data_t             *data;

    /* IP address allocator */
    uint32_t                pool_base;      /**< Network base (e.g. 10.8.0.0) */
    uint32_t                pool_mask;
    uint32_t                pool_next;      /**< Next IP to allocate */
    pthread_mutex_t         pool_lock;

    atomic_int              running;
    pthread_t               accept_tid;
} vpn_control_t;

/**
 * @brief Create VPN control plane.
 * @param cfg       VPN control configuration.
 * @param sessions  Shared session table.
 * @param tun       Shared TUN device.
 * @param data      Shared data plane (for port info).
 * @return Control plane handle, or NULL on error.
 */
vpn_control_t *vpn_control_create(const vpn_control_config_t *cfg,
                                   vpn_session_table_t *sessions,
                                   vpn_tun_t *tun,
                                   vpn_data_t *data);

/**
 * @brief Start the TLS accept loop for VPN connections.
 */
int vpn_control_start(vpn_control_t *ctl);

/**
 * @brief Stop the control plane.
 */
void vpn_control_stop(vpn_control_t *ctl);

/**
 * @brief Destroy control plane.
 */
void vpn_control_destroy(vpn_control_t *ctl);

#endif /* MIK_VPN_CONTROL_H */
