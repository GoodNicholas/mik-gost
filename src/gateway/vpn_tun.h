/**
 * @file vpn_tun.h
 * @brief Server-side TUN device management for VPN tunnel mode.
 *
 * Creates and configures a TUN device (e.g. mik-tun0) for routing
 * decrypted VPN traffic into the local network.
 */

#ifndef MIK_VPN_TUN_H
#define MIK_VPN_TUN_H

#define VPN_TUN_NAMESIZE 16

/** TUN device handle. */
typedef struct {
    int     fd;                     /**< TUN file descriptor */
    char    name[VPN_TUN_NAMESIZE]; /**< Actual device name */
    char    gateway_ip[32];         /**< Gateway IP (e.g. "10.8.0.1") */
    char    cidr[32];               /**< Subnet CIDR (e.g. "10.8.0.0/24") */
    int     mtu;
} vpn_tun_t;

/**
 * @brief Create and configure a TUN device.
 *
 * @param name       Desired device name (e.g. "mik-tun0").
 * @param gateway_ip Gateway IP address (e.g. "10.8.0.1").
 * @param cidr       Subnet CIDR (e.g. "10.8.0.0/24").
 * @param mtu        MTU (typically 1400).
 * @return TUN handle, or NULL on error.
 */
vpn_tun_t *vpn_tun_create(const char *name, const char *gateway_ip,
                           const char *cidr, int mtu);

/**
 * @brief Read an IP packet from TUN.
 * @return Bytes read, or -1 on error.
 */
int vpn_tun_read(vpn_tun_t *tun, void *buf, int bufsz);

/**
 * @brief Write an IP packet to TUN.
 * @return Bytes written, or -1 on error.
 */
int vpn_tun_write(vpn_tun_t *tun, const void *buf, int len);

/**
 * @brief Enable IP forwarding and NAT masquerade for VPN subnet.
 * @return 0 on success, -1 on error.
 */
int vpn_tun_setup_nat(const char *cidr);

/**
 * @brief Destroy TUN device, remove routes.
 */
void vpn_tun_destroy(vpn_tun_t *tun);

#endif /* MIK_VPN_TUN_H */
