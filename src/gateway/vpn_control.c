/**
 * @file vpn_control.c
 * @brief VPN control plane: TLS accept, tunnel_init, key derivation, keepalive.
 */

#define _POSIX_C_SOURCE 200809L

#include "vpn_control.h"
#include "crypto_cb.h"
#include "../../include/mik_log.h"
#include "../../include/provider.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <time.h>
#include <signal.h>
#include <sys/select.h>

/* wolfSSL for HKDF / export keying material */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#define LOG_MOD "vpn_ctl"

/* Simple JSON parser (no external dependency) */
static int json_str(const char *json, const char *key, char *out, int outsz)
{
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p = strchr(p + strlen(pat), ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"') {
        p++;
        int i = 0;
        while (*p && *p != '"' && i < outsz - 1) {
            out[i++] = *p++;
        }
        out[i] = 0;
        return 0;
    }
    return -1;
}

static int json_int(const char *json, const char *key)
{
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p = strchr(p + strlen(pat), ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    return atoi(p);
}

/* ------------------------------------------------------------------ */
/* IP address pool                                                     */
/* ------------------------------------------------------------------ */

static uint32_t parse_ip(const char *s)
{
    struct in_addr addr;
    inet_pton(AF_INET, s, &addr);
    return addr.s_addr; /* network byte order */
}

static uint32_t allocate_ip(vpn_control_t *ctl)
{
    pthread_mutex_lock(&ctl->pool_lock);

    /* pool_next is in host byte order (incremented simply) */
    uint32_t ip_host = ctl->pool_next;
    ctl->pool_next++;

    /* Check bounds */
    uint32_t base_host = ntohl(ctl->pool_base);
    uint32_t mask_host = ntohl(ctl->pool_mask);
    uint32_t max_host = base_host | (~mask_host);

    if (ip_host >= max_host) {
        pthread_mutex_unlock(&ctl->pool_lock);
        MIK_ERROR(LOG_MOD, "IP pool exhausted");
        return 0;
    }

    pthread_mutex_unlock(&ctl->pool_lock);
    return htonl(ip_host); /* back to network byte order */
}

/* ------------------------------------------------------------------ */
/* Key derivation via wolfSSL ExportKeyingMaterial                      */
/* ------------------------------------------------------------------ */

static int derive_keys(WOLFSSL *ssl, uint8_t client_key[32],
                        uint8_t server_key[32], uint32_t *session_id)
{
    uint8_t material[68]; /* 32 + 32 + 4 */
    int rc = wolfSSL_export_keying_material(ssl, material, sizeof(material),
                                            "mik-gost-data-keys", 19,
                                            NULL, 0, 0);
    if (rc != WOLFSSL_SUCCESS) {
        MIK_ERROR(LOG_MOD, "ExportKeyingMaterial failed: %d", rc);
        return -1;
    }

    memcpy(client_key, material, 32);
    memcpy(server_key, material + 32, 32);
    *session_id = ((uint32_t)material[64] << 24) |
                  ((uint32_t)material[65] << 16) |
                  ((uint32_t)material[66] << 8) |
                  material[67];

    /* Zeroize material */
    memset(material, 0, sizeof(material));
    return 0;
}

/* ------------------------------------------------------------------ */
/* Per-client handler (runs in separate thread)                        */
/* ------------------------------------------------------------------ */

typedef struct {
    vpn_control_t *ctl;
    int client_fd;
    char client_ip[64];
} client_ctx_t;

static void *client_handler(void *arg)
{
    client_ctx_t *ctx = (client_ctx_t *)arg;
    vpn_control_t *ctl = ctx->ctl;
    int fd = ctx->client_fd;

    /* Detach thread so resources are freed on exit */
    pthread_detach(pthread_self());

    /* Ignore SIGPIPE for this thread */
    signal(SIGPIPE, SIG_IGN);

    MIK_INFO(LOG_MOD, "VPN control connection from %s", ctx->client_ip);

    /* TLS handshake */
    mik_tls_t *tls = mik_tls_new(ctl->tls_ctx, fd);
    if (!tls) {
        MIK_ERROR(LOG_MOD, "TLS session create failed for %s", ctx->client_ip);
        close(fd);
        free(ctx);
        return NULL;
    }

    /* Keep arrays for wolfSSL_export_keying_material after handshake */
    mik_tls_keep_arrays(tls);

    if (mik_tls_accept(tls) < 0) {
        MIK_ERROR(LOG_MOD, "TLS handshake failed for %s: %s",
                  ctx->client_ip, mik_tls_error_str(tls));
        mik_tls_free(tls);
        close(fd);
        free(ctx);
        return NULL;
    }

    char peer_cn[128] = {0};
    mik_tls_peer_cn(tls, peer_cn, sizeof(peer_cn));
    MIK_INFO(LOG_MOD, "TLS handshake OK: %s (CN=%s)", ctx->client_ip, peer_cn);

    /* Read tunnel_init JSON */
    char buf[4096];
    int n = mik_tls_read(tls, buf, sizeof(buf) - 1);
    if (n <= 0) {
        MIK_ERROR(LOG_MOD, "read tunnel_init failed");
        goto cleanup;
    }
    buf[n] = 0;

    /* Parse tunnel_init */
    char msg_type[32] = {0};
    char peer_id[64] = {0};
    json_str(buf, "type", msg_type, sizeof(msg_type));
    json_str(buf, "peer_id", peer_id, sizeof(peer_id));

    if (strcmp(msg_type, "tunnel_init") != 0) {
        MIK_WARN(LOG_MOD, "expected tunnel_init, got '%s'", msg_type);
        goto cleanup;
    }

    MIK_INFO(LOG_MOD, "tunnel_init from peer_id=%s", peer_id);

    /* Derive data keys from TLS master secret */
    uint8_t client_key[32], server_key[32];
    uint32_t session_id;

    /* Get underlying WOLFSSL* for key derivation */
    WOLFSSL *ssl = NULL;
    /* The tls_engine wraps WOLFSSL as first member */
    struct mik_tls_internal { WOLFSSL *ssl; };
    ssl = ((struct mik_tls_internal *)tls)->ssl;

    if (derive_keys(ssl, client_key, server_key, &session_id) < 0) {
        MIK_ERROR(LOG_MOD, "key derivation failed for %s", peer_id);
        goto cleanup;
    }

    /* Allocate IP */
    uint32_t assigned_ip = allocate_ip(ctl);
    if (assigned_ip == 0) {
        const char *err = "{\"type\":\"error\",\"message\":\"IP pool exhausted\"}";
        mik_tls_write(tls, err, (int)strlen(err));
        goto cleanup;
    }

    /* Create session */
    vpn_session_t *sess = vpn_session_create(
        ctl->sessions, session_id, client_key, server_key,
        assigned_ip, peer_id, peer_cn[0] ? peer_cn : peer_id);
    if (!sess) {
        const char *err = "{\"type\":\"error\",\"message\":\"session table full\"}";
        mik_tls_write(tls, err, (int)strlen(err));
        goto cleanup;
    }

    /* Store control channel in session */
    sess->control_fd = fd;
    sess->control_tls = tls;
    sess->control_alive = 1;

    /* Format assigned IP string */
    struct in_addr ip_addr;
    ip_addr.s_addr = assigned_ip;
    char ip_str[32];
    inet_ntop(AF_INET, &ip_addr, ip_str, sizeof(ip_str));

    /* Get external server IP */
    struct sockaddr_in local_addr;
    socklen_t local_len = sizeof(local_addr);
    getsockname(fd, (struct sockaddr *)&local_addr, &local_len);
    char server_ip[32];
    inet_ntop(AF_INET, &local_addr.sin_addr, server_ip, sizeof(server_ip));

    /* Send tunnel_config */
    char config_json[2048];
    snprintf(config_json, sizeof(config_json),
             "{\"type\":\"tunnel_config\","
             "\"session_id\":\"%08x\","
             "\"assigned_ip\":\"%s/24\","
             "\"gateway_ip\":\"%s\","
             "\"dns\":[\"%s\"],"
             "\"routes\":[\"10.8.0.0/24\"],"
             "\"udp_endpoint\":\"%s:%d\","
             "\"mtu\":1400,"
             "\"keepalive_sec\":%d,"
             "\"rekey_after_bytes\":1073741824,"
             "\"rekey_after_sec\":3600}",
             session_id, ip_str, ctl->config.gateway_ip,
             ctl->config.gateway_ip,
             server_ip, ctl->config.data_port,
             ctl->config.keepalive_sec > 0 ? ctl->config.keepalive_sec : 25);

    mik_tls_write(tls, config_json, (int)strlen(config_json));
    MIK_INFO(LOG_MOD, "tunnel_config sent: session=0x%08x ip=%s peer=%s",
             session_id, ip_str, peer_id);

    /* Zeroize local key copies */
    memset(client_key, 0, sizeof(client_key));
    memset(server_key, 0, sizeof(server_key));

    /* Keepalive loop on control channel */
    while (atomic_load(&ctl->running) && sess->control_alive) {
        /* Read with timeout (keepalive or rekey messages) */
        fd_set rfds;
        struct timeval tv;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        tv.tv_sec = ctl->config.keepalive_sec > 0 ? ctl->config.keepalive_sec : 30;
        tv.tv_usec = 0;

        int sel = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (sel == 0) {
            /* Timeout: check if session still alive via last_seen */
            time_t now = time(NULL);
            if (now - sess->last_seen > (time_t)(ctl->config.keepalive_sec * 3 + 30)) {
                MIK_WARN(LOG_MOD, "DPD timeout for session 0x%08x", session_id);
                break;
            }
            /* Send keepalive */
            const char *ka = "{\"type\":\"keepalive\"}";
            if (mik_tls_write(tls, ka, (int)strlen(ka)) < 0) {
                MIK_WARN(LOG_MOD, "keepalive write failed for 0x%08x", session_id);
                break;
            }
            continue;
        }

        /* Read message */
        n = mik_tls_read(tls, buf, sizeof(buf) - 1);
        if (n <= 0) {
            MIK_INFO(LOG_MOD, "control channel closed for 0x%08x", session_id);
            break;
        }
        buf[n] = 0;

        char mtype[32] = {0};
        json_str(buf, "type", mtype, sizeof(mtype));

        if (strcmp(mtype, "keepalive") == 0) {
            /* Respond with keepalive_ack */
            char ack[128];
            snprintf(ack, sizeof(ack),
                     "{\"type\":\"keepalive_ack\",\"timestamp_ms\":%lld}",
                     (long long)(time(NULL) * 1000LL));
            mik_tls_write(tls, ack, (int)strlen(ack));
            sess->last_seen = time(NULL);
        } else if (strcmp(mtype, "disconnect") == 0) {
            MIK_INFO(LOG_MOD, "client disconnect for 0x%08x", session_id);
            break;
        }
    }

    /* Remove session */
    vpn_session_remove(ctl->sessions, session_id);

cleanup:
    if (tls) mik_tls_free(tls);
    close(fd);
    free(ctx);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Accept loop                                                         */
/* ------------------------------------------------------------------ */

static void *accept_thread(void *arg)
{
    vpn_control_t *ctl = (vpn_control_t *)arg;

    MIK_INFO(LOG_MOD, "VPN control accept loop started on :%d",
             ctl->config.listen_port);

    while (atomic_load(&ctl->running)) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        int client_fd = accept(ctl->listen_fd,
                                (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            if (!atomic_load(&ctl->running)) break;
            MIK_WARN(LOG_MOD, "accept: %s", strerror(errno));
            continue;
        }

        /* Set TCP_NODELAY */
        int opt = 1;
        setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

        client_ctx_t *ctx = calloc(1, sizeof(client_ctx_t));
        if (!ctx) {
            close(client_fd);
            continue;
        }
        ctx->ctl = ctl;
        ctx->client_fd = client_fd;
        inet_ntop(AF_INET, &client_addr.sin_addr, ctx->client_ip, sizeof(ctx->client_ip));

        pthread_t tid;
        if (pthread_create(&tid, NULL, client_handler, ctx) != 0) {
            MIK_ERROR(LOG_MOD, "pthread_create failed");
            close(client_fd);
            free(ctx);
        }
    }

    MIK_INFO(LOG_MOD, "VPN control accept loop stopped");
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

vpn_control_t *vpn_control_create(const vpn_control_config_t *cfg,
                                   vpn_session_table_t *sessions,
                                   vpn_tun_t *tun,
                                   vpn_data_t *data)
{
    vpn_control_t *ctl = calloc(1, sizeof(vpn_control_t));
    if (!ctl) return NULL;

    ctl->config = *cfg;
    ctl->sessions = sessions;
    ctl->tun = tun;
    ctl->data = data;
    atomic_init(&ctl->running, 0);
    pthread_mutex_init(&ctl->pool_lock, NULL);

    /* Parse IP pool from CIDR */
    char cidr_copy[32];
    strncpy(cidr_copy, cfg->vpn_cidr, sizeof(cidr_copy) - 1);
    char *slash = strchr(cidr_copy, '/');
    int prefix = 24;
    if (slash) {
        prefix = atoi(slash + 1);
        *slash = 0;
    }

    ctl->pool_base = parse_ip(cidr_copy);
    uint32_t mask_host = prefix == 0 ? 0 : (~0U << (32 - prefix));
    ctl->pool_mask = htonl(mask_host);
    /* Start from .2 (gateway is .1) */
    ctl->pool_next = ntohl(ctl->pool_base) + 2;

    /* Create mTLS server context — use INVALID_DEVID (no CryptoCb)
     * so VPN control plane uses standard AES-256-GCM, enabling interop
     * with Go/OpenSSL TLS clients.  Custom cipher is data-plane only. */
    ctl->tls_ctx = mik_tls_mtls_ctx_new_ex(cfg->cert_file, cfg->key_file,
                                             cfg->ca_file, NULL,
                                             INVALID_DEVID);
    if (!ctl->tls_ctx) {
        MIK_ERROR(LOG_MOD, "failed to create VPN TLS context");
        free(ctl);
        return NULL;
    }

    /* Bind TCP listen socket */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        MIK_ERROR(LOG_MOD, "socket: %s", strerror(errno));
        mik_tls_ctx_free(ctl->tls_ctx);
        free(ctl);
        return NULL;
    }

    int optval = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)cfg->listen_port);
    if (cfg->listen_addr[0]) {
        inet_pton(AF_INET, cfg->listen_addr, &addr.sin_addr);
    } else {
        addr.sin_addr.s_addr = INADDR_ANY;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        MIK_ERROR(LOG_MOD, "bind :%d: %s", cfg->listen_port, strerror(errno));
        close(fd);
        mik_tls_ctx_free(ctl->tls_ctx);
        free(ctl);
        return NULL;
    }

    if (listen(fd, 16) < 0) {
        MIK_ERROR(LOG_MOD, "listen: %s", strerror(errno));
        close(fd);
        mik_tls_ctx_free(ctl->tls_ctx);
        free(ctl);
        return NULL;
    }

    ctl->listen_fd = fd;

    MIK_INFO(LOG_MOD, "VPN control plane created: TLS :%d, pool %s",
             cfg->listen_port, cfg->vpn_cidr);
    return ctl;
}

int vpn_control_start(vpn_control_t *ctl)
{
    atomic_store(&ctl->running, 1);
    if (pthread_create(&ctl->accept_tid, NULL, accept_thread, ctl) != 0) {
        MIK_ERROR(LOG_MOD, "failed to start accept thread");
        atomic_store(&ctl->running, 0);
        return -1;
    }
    return 0;
}

void vpn_control_stop(vpn_control_t *ctl)
{
    if (!ctl) return;
    atomic_store(&ctl->running, 0);
    shutdown(ctl->listen_fd, SHUT_RDWR);
    pthread_join(ctl->accept_tid, NULL);
}

void vpn_control_destroy(vpn_control_t *ctl)
{
    if (!ctl) return;
    if (ctl->listen_fd >= 0) close(ctl->listen_fd);
    if (ctl->tls_ctx) mik_tls_ctx_free(ctl->tls_ctx);
    pthread_mutex_destroy(&ctl->pool_lock);
    MIK_INFO(LOG_MOD, "VPN control plane destroyed");
    free(ctl);
}
