/**
 * @file vpn_tun.c
 * @brief Server-side TUN device management (Linux).
 */

#define _POSIX_C_SOURCE 200809L

#include "vpn_tun.h"
#include "../../include/mik_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __linux__
#include <linux/if.h>
#include <linux/if_tun.h>
#endif

#define LOG_MOD "vpn_tun"

vpn_tun_t *vpn_tun_create(const char *name, const char *gateway_ip,
                           const char *cidr, int mtu)
{
#ifndef __linux__
    MIK_ERROR(LOG_MOD, "TUN device only supported on Linux");
    return NULL;
#else
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        MIK_ERROR(LOG_MOD, "open /dev/net/tun: %s", strerror(errno));
        return NULL;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (name && name[0]) {
        strncpy(ifr.ifr_name, name, VPN_TUN_NAMESIZE - 1);
    }

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        MIK_ERROR(LOG_MOD, "TUNSETIFF: %s", strerror(errno));
        close(fd);
        return NULL;
    }

    vpn_tun_t *tun = calloc(1, sizeof(vpn_tun_t));
    if (!tun) {
        close(fd);
        return NULL;
    }
    tun->fd = fd;
    strncpy(tun->name, ifr.ifr_name, VPN_TUN_NAMESIZE - 1);
    tun->mtu = mtu > 0 ? mtu : 1400;

    if (gateway_ip) {
        strncpy(tun->gateway_ip, gateway_ip, sizeof(tun->gateway_ip) - 1);
    }
    if (cidr) {
        strncpy(tun->cidr, cidr, sizeof(tun->cidr) - 1);
    }

    /* Parse subnet mask from CIDR */
    int prefix = 24;
    char ip_part[32];
    strncpy(ip_part, cidr ? cidr : "10.8.0.0/24", sizeof(ip_part) - 1);
    char *slash = strchr(ip_part, '/');
    if (slash) {
        prefix = atoi(slash + 1);
        *slash = '\0';
    }

    /* Calculate netmask */
    uint32_t mask = prefix == 0 ? 0 : (~0U << (32 - prefix));
    char netmask[16];
    snprintf(netmask, sizeof(netmask), "%u.%u.%u.%u",
             (mask >> 24) & 0xff, (mask >> 16) & 0xff,
             (mask >> 8) & 0xff, mask & 0xff);

    /* Configure interface */
    char cmd[256];

    /* Set IP address */
    snprintf(cmd, sizeof(cmd), "ip addr add %s/%d dev %s",
             gateway_ip, prefix, tun->name);
    if (system(cmd) != 0) {
        MIK_WARN(LOG_MOD, "ip addr add failed (may already exist)");
    }

    /* Set MTU */
    snprintf(cmd, sizeof(cmd), "ip link set dev %s mtu %d", tun->name, tun->mtu);
    system(cmd);

    /* Bring up */
    snprintf(cmd, sizeof(cmd), "ip link set dev %s up", tun->name);
    if (system(cmd) != 0) {
        MIK_ERROR(LOG_MOD, "ip link set up failed");
        close(fd);
        free(tun);
        return NULL;
    }

    MIK_INFO(LOG_MOD, "TUN %s created: %s/%d mtu=%d",
             tun->name, gateway_ip, prefix, tun->mtu);
    return tun;
#endif /* __linux__ */
}

int vpn_tun_read(vpn_tun_t *tun, void *buf, int bufsz)
{
    return (int)read(tun->fd, buf, (size_t)bufsz);
}

int vpn_tun_write(vpn_tun_t *tun, const void *buf, int len)
{
    return (int)write(tun->fd, buf, (size_t)len);
}

int vpn_tun_setup_nat(const char *cidr)
{
#ifndef __linux__
    (void)cidr;
    return -1;
#else
    char cmd[512];

    /* Enable IP forwarding */
    if (system("sysctl -w net.ipv4.ip_forward=1 > /dev/null 2>&1") != 0) {
        MIK_WARN(LOG_MOD, "sysctl ip_forward failed (may need root)");
    }

    /* Add NAT masquerade via nftables */
    snprintf(cmd, sizeof(cmd),
             "nft add table inet mik_vpn_nat 2>/dev/null; "
             "nft 'add chain inet mik_vpn_nat postrouting { type nat hook postrouting priority srcnat; }' 2>/dev/null; "
             "nft add rule inet mik_vpn_nat postrouting ip saddr %s masquerade 2>/dev/null",
             cidr);
    int rc = system(cmd);
    if (rc != 0) {
        MIK_WARN(LOG_MOD, "nft NAT setup returned %d (may need root or nft)", rc);
        /* Fallback: try iptables */
        snprintf(cmd, sizeof(cmd),
                 "iptables -t nat -C POSTROUTING -s %s -j MASQUERADE 2>/dev/null || "
                 "iptables -t nat -A POSTROUTING -s %s -j MASQUERADE 2>/dev/null",
                 cidr, cidr);
        system(cmd);
    }

    MIK_INFO(LOG_MOD, "NAT masquerade configured for %s", cidr);
    return 0;
#endif
}

void vpn_tun_destroy(vpn_tun_t *tun)
{
    if (!tun) return;

#ifdef __linux__
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ip link delete %s 2>/dev/null", tun->name);
    system(cmd);
#endif

    if (tun->fd >= 0) close(tun->fd);
    MIK_INFO(LOG_MOD, "TUN %s destroyed", tun->name);
    free(tun);
}
