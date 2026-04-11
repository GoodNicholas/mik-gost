/**
 * @file vpn_data.c
 * @brief VPN UDP data plane: AES-256-GCM encrypt/decrypt IP packets.
 */

#define _POSIX_C_SOURCE 200809L

#include "vpn_data.h"
#include "../../include/mik_log.h"
#include "../../include/provider.h"

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <sys/socket.h>
#include <sys/select.h>

#define LOG_MOD "vpn_data"

/* ------------------------------------------------------------------ */
/* Packet encrypt/decrypt using L3 cipher provider                     */
/* ------------------------------------------------------------------ */

/**
 * Encrypt IP packet → VPN UDP packet.
 * Returns total packet size, or -1 on error.
 */
static int encrypt_packet(const uint8_t key[32],
                          uint32_t session_id,
                          uint64_t counter,
                          const uint8_t *plaintext, int pt_len,
                          uint8_t *out, int out_cap)
{
    int needed = VPN_HEADER_SIZE + pt_len + VPN_GCM_TAG_SIZE;
    if (out_cap < needed) return -1;

    /* Build header */
    uint8_t header[VPN_HEADER_SIZE];
    header[0] = VPN_PKT_TYPE_DATA;
    header[1] = header[2] = header[3] = 0; /* reserved */
    header[4] = (session_id >> 24) & 0xff;
    header[5] = (session_id >> 16) & 0xff;
    header[6] = (session_id >> 8) & 0xff;
    header[7] = session_id & 0xff;
    for (int i = 0; i < 8; i++) {
        header[8 + i] = (counter >> (56 - i * 8)) & 0xff;
    }

    /* Nonce: 12 bytes, counter in last 8 */
    uint8_t nonce[12];
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] = (counter >> (56 - i * 8)) & 0xff;
    }

    /* AAD: first 8 bytes of header (type + reserved + session_id) */
    uint8_t aad[8];
    memcpy(aad, header, 8);

    /* Encrypt using L3 cipher provider */
    const crypto_profile_t *profile = provider_get_profile();
    const cipher_provider_t *cipher = profile->cipher;

    uint8_t *ct = out + VPN_HEADER_SIZE;
    uint8_t *tag = ct + pt_len;

    int rc = cipher->encrypt(key, nonce, plaintext, (size_t)pt_len,
                              aad, sizeof(aad), ct, tag);
    if (rc != 0) return -1;

    memcpy(out, header, VPN_HEADER_SIZE);
    return needed;
}

/**
 * Decrypt VPN UDP packet → IP packet.
 * Returns plaintext length, or -1 on error.
 * Sets *counter_out and *session_id_out.
 */
static int decrypt_packet(const uint8_t key[32],
                          const uint8_t *pkt, int pkt_len,
                          uint8_t *plaintext, int pt_cap,
                          uint32_t *session_id_out,
                          uint64_t *counter_out)
{
    if (pkt_len < VPN_HEADER_SIZE + VPN_GCM_TAG_SIZE) return -1;

    /* Parse header */
    *session_id_out = ((uint32_t)pkt[4] << 24) | ((uint32_t)pkt[5] << 16) |
                      ((uint32_t)pkt[6] << 8)  | pkt[7];
    *counter_out = 0;
    for (int i = 0; i < 8; i++) {
        *counter_out = (*counter_out << 8) | pkt[8 + i];
    }

    int ct_len = pkt_len - VPN_HEADER_SIZE - VPN_GCM_TAG_SIZE;
    if (ct_len < 0 || ct_len > pt_cap) return -1;

    const uint8_t *ct = pkt + VPN_HEADER_SIZE;
    const uint8_t *tag = ct + ct_len;

    /* Nonce: 12 bytes */
    uint8_t nonce[12];
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] = ((*counter_out) >> (56 - i * 8)) & 0xff;
    }

    /* AAD */
    uint8_t aad[8];
    memcpy(aad, pkt, 8);

    const crypto_profile_t *profile = provider_get_profile();
    const cipher_provider_t *cipher = profile->cipher;

    int rc = cipher->decrypt(key, nonce, ct, (size_t)ct_len,
                              aad, sizeof(aad), tag, plaintext);
    if (rc != 0) return -1;

    return ct_len;
}

/* ------------------------------------------------------------------ */
/* Inbound: UDP → TUN                                                  */
/* ------------------------------------------------------------------ */

static void *inbound_thread(void *arg)
{
    vpn_data_t *dp = (vpn_data_t *)arg;
    uint8_t pkt_buf[VPN_MAX_MTU + VPN_HEADER_SIZE + VPN_GCM_TAG_SIZE + 64];
    uint8_t pt_buf[VPN_MAX_MTU + 64];

    MIK_INFO(LOG_MOD, "inbound thread started (UDP→TUN)");

    while (atomic_load(&dp->running)) {
        struct sockaddr_in src_addr;
        socklen_t src_len = sizeof(src_addr);

        int n = (int)recvfrom(dp->udp_fd, pkt_buf, sizeof(pkt_buf), 0,
                               (struct sockaddr *)&src_addr, &src_len);
        if (n <= 0) {
            if (errno == EINTR) continue;
            if (!atomic_load(&dp->running)) break;
            MIK_WARN(LOG_MOD, "recvfrom: %s", strerror(errno));
            continue;
        }

        if (n < VPN_HEADER_SIZE) continue;

        uint8_t pkt_type = pkt_buf[0];

        /* Extract session_id from header */
        uint32_t session_id = ((uint32_t)pkt_buf[4] << 24) |
                               ((uint32_t)pkt_buf[5] << 16) |
                               ((uint32_t)pkt_buf[6] << 8) | pkt_buf[7];

        vpn_session_t *sess = vpn_session_lookup(dp->sessions, session_id);
        if (!sess) {
            dp->total_unknown_session++;
            continue;
        }

        /* Update peer address (NAT traversal) */
        sess->peer_addr = src_addr;
        sess->last_seen = time(NULL);

        if (pkt_type == VPN_PKT_TYPE_KEEPALIVE) {
            /* Keepalive — just update last_seen, no data */
            continue;
        }

        if (pkt_type != VPN_PKT_TYPE_DATA) continue;

        /* Decrypt */
        uint32_t sid;
        uint64_t counter;
        int pt_len = decrypt_packet(sess->client_key, pkt_buf, n,
                                     pt_buf, sizeof(pt_buf),
                                     &sid, &counter);
        if (pt_len < 0) {
            sess->decrypt_errors++;
            dp->total_decrypt_errors++;
            continue;
        }

        /* Anti-replay check */
        if (!vpn_session_replay_check(sess, counter)) {
            sess->replay_drops++;
            dp->total_replay_drops++;
            continue;
        }

        /* Validate source IP matches assigned IP */
        if (pt_len >= 20) {
            struct iphdr *iph = (struct iphdr *)pt_buf;
            if (iph->saddr != sess->assigned_ip) {
                MIK_WARN(LOG_MOD, "IP spoof from session 0x%08x", session_id);
                continue;
            }
        }

        /* Write to TUN */
        vpn_tun_write(dp->tun, pt_buf, pt_len);

        sess->bytes_rx += (uint64_t)pt_len;
        sess->packets_rx++;
        dp->total_packets_in++;
        dp->total_bytes_in += (uint64_t)pt_len;
    }

    MIK_INFO(LOG_MOD, "inbound thread stopped");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Outbound: TUN → UDP                                                 */
/* ------------------------------------------------------------------ */

static void *outbound_thread(void *arg)
{
    vpn_data_t *dp = (vpn_data_t *)arg;
    uint8_t ip_buf[VPN_MAX_MTU + 64];
    uint8_t out_buf[VPN_MAX_MTU + VPN_HEADER_SIZE + VPN_GCM_TAG_SIZE + 64];

    MIK_INFO(LOG_MOD, "outbound thread started (TUN→UDP)");

    while (atomic_load(&dp->running)) {
        /* Use select with 1s timeout so we can check running flag */
        fd_set rfds;
        struct timeval tv;
        FD_ZERO(&rfds);
        FD_SET(dp->tun->fd, &rfds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        int sel = select(dp->tun->fd + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue; /* timeout or error — recheck running */

        int n = vpn_tun_read(dp->tun, ip_buf, sizeof(ip_buf));
        if (n <= 0) {
            if (errno == EINTR) continue;
            if (!atomic_load(&dp->running)) break;
            continue;
        }

        /* Extract destination IP from IP header */
        if (n < 20) continue;
        struct iphdr *iph = (struct iphdr *)ip_buf;
        uint32_t dst_ip = iph->daddr;

        /* Find session by destination IP */
        vpn_session_t *sess = vpn_session_lookup_by_ip(dp->sessions, dst_ip);
        if (!sess) {
            /* No session for this destination — drop silently */
            continue;
        }

        /* Encrypt */
        uint64_t counter = __atomic_add_fetch(&sess->send_counter, 1, __ATOMIC_SEQ_CST);
        int pkt_len = encrypt_packet(sess->server_key, sess->session_id,
                                      counter, ip_buf, n,
                                      out_buf, sizeof(out_buf));
        if (pkt_len < 0) continue;

        /* Send via UDP to client */
        sendto(dp->udp_fd, out_buf, (size_t)pkt_len, 0,
               (struct sockaddr *)&sess->peer_addr, sizeof(sess->peer_addr));

        sess->bytes_tx += (uint64_t)n;
        sess->packets_tx++;
        dp->total_packets_out++;
        dp->total_bytes_out += (uint64_t)n;
    }

    MIK_INFO(LOG_MOD, "outbound thread stopped");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

vpn_data_t *vpn_data_create(const char *bind_addr, int port,
                             vpn_session_table_t *sessions,
                             vpn_tun_t *tun)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        MIK_ERROR(LOG_MOD, "socket: %s", strerror(errno));
        return NULL;
    }

    int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (bind_addr && bind_addr[0]) {
        inet_pton(AF_INET, bind_addr, &addr.sin_addr);
    } else {
        addr.sin_addr.s_addr = INADDR_ANY;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        MIK_ERROR(LOG_MOD, "bind UDP :%d: %s", port, strerror(errno));
        close(fd);
        return NULL;
    }

    /* Get actual port if ephemeral */
    socklen_t alen = sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);

    vpn_data_t *dp = calloc(1, sizeof(vpn_data_t));
    if (!dp) {
        close(fd);
        return NULL;
    }
    dp->udp_fd = fd;
    dp->port = ntohs(addr.sin_port);
    dp->sessions = sessions;
    dp->tun = tun;
    atomic_init(&dp->running, 0);

    MIK_INFO(LOG_MOD, "UDP data plane bound on :%d", dp->port);
    return dp;
}

int vpn_data_start(vpn_data_t *dp)
{
    atomic_store(&dp->running, 1);

    if (pthread_create(&dp->inbound_tid, NULL, inbound_thread, dp) != 0) {
        MIK_ERROR(LOG_MOD, "failed to start inbound thread");
        atomic_store(&dp->running, 0);
        return -1;
    }

    if (pthread_create(&dp->outbound_tid, NULL, outbound_thread, dp) != 0) {
        MIK_ERROR(LOG_MOD, "failed to start outbound thread");
        atomic_store(&dp->running, 0);
        pthread_cancel(dp->inbound_tid);
        return -1;
    }

    return 0;
}

void vpn_data_stop(vpn_data_t *dp)
{
    if (!dp) return;
    atomic_store(&dp->running, 0);

    /* Unblock recvfrom/read by closing fds temporarily */
    shutdown(dp->udp_fd, SHUT_RDWR);

    pthread_join(dp->inbound_tid, NULL);
    pthread_join(dp->outbound_tid, NULL);
}

void vpn_data_destroy(vpn_data_t *dp)
{
    if (!dp) return;
    if (dp->udp_fd >= 0) close(dp->udp_fd);

    MIK_INFO(LOG_MOD, "data plane destroyed (in=%lu out=%lu replay=%lu decrypt_err=%lu)",
             dp->total_packets_in, dp->total_packets_out,
             dp->total_replay_drops, dp->total_decrypt_errors);
    free(dp);
}
