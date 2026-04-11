/**
 * @file vpn.h
 * @brief VPN tunnel mode orchestrator.
 *
 * Combines control plane (TLS), data plane (UDP), TUN device,
 * and session table into a single VPN subsystem.
 */

#ifndef MIK_VPN_H
#define MIK_VPN_H

#include "vpn_session.h"
#include "vpn_tun.h"
#include "vpn_data.h"
#include "vpn_control.h"

/** VPN configuration (parsed from [vpn] section in mik.conf). */
typedef struct {
    int     enabled;                /**< 1 = VPN tunnel mode active */
    char    tun_name[32];           /**< TUN device name (e.g. "mik-tun0") */
    char    listen_addr[64];        /**< Control plane bind (e.g. "0.0.0.0") */
    int     control_port;           /**< TLS control port (e.g. 4433) */
    int     data_port;              /**< UDP data port (e.g. 4434) */
    char    address_pool[32];       /**< VPN subnet (e.g. "10.8.0.0/24") */
    char    gateway_ip[32];         /**< Gateway IP (e.g. "10.8.0.1") */
    int     mtu;                    /**< MTU (default 1400) */
    int     keepalive_sec;          /**< Keepalive interval (default 25) */
    char    cert_file[256];         /**< Server cert */
    char    key_file[256];          /**< Server key */
    char    ca_file[256];           /**< CA cert for client verification */
    int     enable_nat;             /**< 1 = enable NAT masquerade */
} vpn_config_t;

/** VPN subsystem handle. */
typedef struct {
    vpn_config_t            config;
    vpn_session_table_t     sessions;
    vpn_tun_t              *tun;
    vpn_data_t             *data;
    vpn_control_t          *control;
} vpn_t;

/**
 * @brief Create and start the VPN subsystem.
 * @param cfg  VPN configuration.
 * @return VPN handle, or NULL on error.
 */
vpn_t *vpn_create(const vpn_config_t *cfg);

/**
 * @brief Start VPN (control + data planes).
 */
int vpn_start(vpn_t *vpn);

/**
 * @brief Stop VPN gracefully.
 */
void vpn_stop(vpn_t *vpn);

/**
 * @brief Destroy VPN: teardown TUN, close sockets, free memory.
 */
void vpn_destroy(vpn_t *vpn);

/**
 * @brief Get number of active VPN sessions.
 */
int vpn_active_sessions(const vpn_t *vpn);

#endif /* MIK_VPN_H */
