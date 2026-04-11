/**
 * @file vpn_data.h
 * @brief VPN UDP data plane: encrypted IP packet relay.
 *
 * Packet format:
 *   [Type 1B][Reserved 3B][Session ID 4B][Counter 8B][Encrypted Payload][GCM Tag 16B]
 *
 * Type: 0x01 = data, 0x02 = keepalive (empty payload)
 */

#ifndef MIK_VPN_DATA_H
#define MIK_VPN_DATA_H

#include "vpn_session.h"
#include "vpn_tun.h"
#include <stdatomic.h>

#define VPN_PKT_TYPE_DATA       0x01
#define VPN_PKT_TYPE_KEEPALIVE  0x02
#define VPN_HEADER_SIZE         16      /* type(1) + reserved(3) + session_id(4) + counter(8) */
#define VPN_GCM_TAG_SIZE        16
#define VPN_MAX_MTU             1500

/** VPN data plane state. */
typedef struct {
    int                     udp_fd;     /**< UDP socket */
    int                     port;       /**< Actual bound port */
    vpn_session_table_t    *sessions;   /**< Shared session table */
    vpn_tun_t              *tun;        /**< Shared TUN device */
    atomic_int              running;
    pthread_t               inbound_tid;    /**< UDP→TUN thread */
    pthread_t               outbound_tid;   /**< TUN→UDP thread */

    /* Metrics */
    uint64_t                total_packets_in;
    uint64_t                total_packets_out;
    uint64_t                total_bytes_in;
    uint64_t                total_bytes_out;
    uint64_t                total_replay_drops;
    uint64_t                total_decrypt_errors;
    uint64_t                total_unknown_session;
} vpn_data_t;

/**
 * @brief Create UDP data plane and bind to port.
 * @param bind_addr  Bind address (e.g. "0.0.0.0").
 * @param port       UDP port (e.g. 4434).
 * @param sessions   Shared session table.
 * @param tun        Shared TUN device.
 * @return Data plane handle, or NULL on error.
 */
vpn_data_t *vpn_data_create(const char *bind_addr, int port,
                             vpn_session_table_t *sessions,
                             vpn_tun_t *tun);

/**
 * @brief Start inbound (UDP→TUN) and outbound (TUN→UDP) threads.
 */
int vpn_data_start(vpn_data_t *dp);

/**
 * @brief Stop data plane threads.
 */
void vpn_data_stop(vpn_data_t *dp);

/**
 * @brief Destroy data plane: close socket, free memory.
 */
void vpn_data_destroy(vpn_data_t *dp);

#endif /* MIK_VPN_DATA_H */
