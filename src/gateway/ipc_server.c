/**
 * @file ipc_server.c
 * @brief IPC Unix socket server for mikgost-ctl integration.
 *
 * Provides a Unix domain socket at /run/mik-gost/ctl.sock that the
 * mikgost-ctl web panel (Go) connects to for querying gateway status,
 * switching crypto profiles, and receiving metrics.
 *
 * Protocol: length-prefixed JSON.
 *   [4 bytes uint32_t BE length][JSON payload]
 *
 * Each client connection is short-lived: send one request, receive
 * one response, disconnect. This avoids threading complexity.
 */

#define _GNU_SOURCE

#include "ipc_server.h"
#include "vpn.h"
#include "../../include/mik_server.h"
#include "../../include/mik_log.h"
#include "../../include/provider.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <arpa/inet.h>   /* htonl / ntohl */
#include <sys/time.h>    /* struct timeval */
#include <time.h>

#define LOG_MOD "ipc"
#define IPC_MAX_MSG   (64 * 1024)   /* 64 KB max message */
#define IPC_BACKLOG   4

/* ------------------------------------------------------------------ */
/* IPC handle                                                          */
/* ------------------------------------------------------------------ */

struct mik_ipc {
    int               listen_fd;
    char              sock_path[256];
    struct mik_server *srv;
    vpn_t            *vpn;
};

/* ------------------------------------------------------------------ */
/* Simple JSON helpers (no external dependency)                         */
/* ------------------------------------------------------------------ */

/**
 * Extract a string value for a given key from a JSON-like buffer.
 * Only handles flat {"key":"value",...} — sufficient for IPC commands.
 * Returns pointer into buf (not NUL-terminated) and sets *len.
 */
static const char *json_get_str(const char *buf, size_t buf_len,
                                const char *key, size_t *out_len)
{
    /* Build search pattern: "key": (with optional whitespace before value) */
    char pat[128];
    int plen = snprintf(pat, sizeof(pat), "\"%s\":", key);
    if (plen < 0 || (size_t)plen >= sizeof(pat)) return NULL;

    const char *p = memmem(buf, buf_len, pat, (size_t)plen);
    if (!p) return NULL;

    /* Skip past "key": and optional whitespace */
    const char *after = p + plen;
    const char *buf_end = buf + buf_len;
    while (after < buf_end && (*after == ' ' || *after == '\t'))
        after++;

    /* Expect opening quote */
    if (after >= buf_end || *after != '"') return NULL;
    after++; /* skip opening quote */

    const char *end = memchr(after, '"', (size_t)(buf_end - after));
    if (!end) return NULL;

    *out_len = (size_t)(end - after);
    return after;
}

/**
 * Copy a JSON string value into a NUL-terminated buffer.
 */
static int json_get_str_copy(const char *buf, size_t buf_len,
                             const char *key, char *out, size_t out_sz)
{
    size_t len = 0;
    const char *val = json_get_str(buf, buf_len, key, &len);
    if (!val) return -1;
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, val, len);
    out[len] = '\0';
    return 0;
}

/* ------------------------------------------------------------------ */
/* Send a length-prefixed response                                     */
/* ------------------------------------------------------------------ */

static void ipc_send(int fd, const char *json, size_t len)
{
    uint32_t nlen = htonl((uint32_t)len);

    /* Best-effort write; client is local so unlikely to block */
    ssize_t w = write(fd, &nlen, 4);
    if (w == 4)
        write(fd, json, len);
}

static void ipc_send_str(int fd, const char *json)
{
    ipc_send(fd, json, strlen(json));
}

static void ipc_send_error(int fd, const char *msg)
{
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "{\"ok\":false,\"error\":\"%s\"}", msg);
    ipc_send(fd, buf, (size_t)n);
}

/* ------------------------------------------------------------------ */
/* Command handlers                                                    */
/* ------------------------------------------------------------------ */

static void cmd_ping(int fd)
{
    ipc_send_str(fd, "{\"ok\":true}");
}

static void cmd_status(int fd, struct mik_server *srv)
{
    const crypto_profile_t *prof = provider_get_profile();

    int active = mik_server_active_connections(srv);
    int total  = mik_server_total_connections(srv);

    char buf[4096];
    int n = snprintf(buf, sizeof(buf),
        "{"
        "\"ok\":true,"
        "\"active_connections\":%d,"
        "\"total_connections\":%d,"
        "\"kem\":\"%s\","
        "\"cipher\":\"%s\","
        "\"hash\":\"%s\","
        "\"profile\":\"%s\","
        "\"uptime\":%ld"
        "}",
        active, total,
        prof && prof->kem    ? prof->kem->name    : "none",
        prof && prof->cipher ? prof->cipher->name : "none",
        prof && prof->hash   ? prof->hash->name   : "none",
        prof                 ? prof->name          : "none",
        (long)time(NULL));

    ipc_send(fd, buf, (size_t)n);
}

static void cmd_connections(int fd, struct mik_server *srv)
{
    mik_conn_info_t conns[64];
    int count = mik_server_get_connections(srv, conns, 64);

    /* Build JSON array */
    char buf[IPC_MAX_MSG];
    int off = 0;

    off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                    "{\"ok\":true,\"count\":%d,\"connections\":[", count);

    for (int i = 0; i < count && off < (int)sizeof(buf) - 256; i++) {
        if (i > 0) buf[off++] = ',';
        off += snprintf(buf + off, sizeof(buf) - (size_t)off,
            "{\"ip\":\"%s\",\"port\":%d,\"uptime\":%ld,"
            "\"kem\":\"%s\",\"cipher\":\"%s\",\"hash\":\"%s\",\"cn\":\"%s\"}",
            conns[i].client_ip, conns[i].client_port,
            (long)(time(NULL) - conns[i].connect_time),
            conns[i].kem_name, conns[i].cipher_name,
            conns[i].hash_name, conns[i].peer_cn);
    }

    off += snprintf(buf + off, sizeof(buf) - (size_t)off, "]}");
    ipc_send(fd, buf, (size_t)off);
}

static void cmd_algorithms(int fd)
{
    char buf[4096];
    int off = 0;

    off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                    "{\"ok\":true,\"kems\":[");

    const char *names[16];
    int n = provider_list_kems(names, 16);
    for (int i = 0; i < n; i++) {
        if (i > 0) buf[off++] = ',';
        off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                        "\"%s\"", names[i]);
    }

    off += snprintf(buf + off, sizeof(buf) - (size_t)off, "],\"hashes\":[");
    n = provider_list_hashes(names, 16);
    for (int i = 0; i < n; i++) {
        if (i > 0) buf[off++] = ',';
        off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                        "\"%s\"", names[i]);
    }

    off += snprintf(buf + off, sizeof(buf) - (size_t)off, "],\"ciphers\":[");
    n = provider_list_ciphers(names, 16);
    for (int i = 0; i < n; i++) {
        if (i > 0) buf[off++] = ',';
        off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                        "\"%s\"", names[i]);
    }

    off += snprintf(buf + off, sizeof(buf) - (size_t)off, "],\"profiles\":[");
    n = provider_list(names, 16);
    for (int i = 0; i < n; i++) {
        if (i > 0) buf[off++] = ',';
        off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                        "\"%s\"", names[i]);
    }

    off += snprintf(buf + off, sizeof(buf) - (size_t)off, "]}");
    ipc_send(fd, buf, (size_t)off);
}

static void cmd_set_profile(int fd, const char *msg, size_t msg_len)
{
    char name[64];
    if (json_get_str_copy(msg, msg_len, "name", name, sizeof(name)) < 0) {
        ipc_send_error(fd, "missing 'name' field");
        return;
    }

    int rc = provider_set_profile(name);
    if (rc == 0) {
        MIK_INFO(LOG_MOD, "profile switched to '%s' via IPC", name);
        ipc_send_str(fd, "{\"ok\":true}");
    } else {
        MIK_WARN(LOG_MOD, "IPC set_profile '%s' failed", name);
        ipc_send_error(fd, "unknown profile");
    }
}

static void cmd_set_kem(int fd, const char *msg, size_t msg_len)
{
    char name[64];
    if (json_get_str_copy(msg, msg_len, "name", name, sizeof(name)) < 0) {
        ipc_send_error(fd, "missing 'name' field");
        return;
    }

    int rc = provider_set_kem(name);
    if (rc == 0) {
        MIK_INFO(LOG_MOD, "KEM switched to '%s' via IPC", name);
        ipc_send_str(fd, "{\"ok\":true}");
    } else {
        ipc_send_error(fd, "unknown KEM");
    }
}

static void cmd_set_cipher(int fd, const char *msg, size_t msg_len)
{
    char name[64];
    if (json_get_str_copy(msg, msg_len, "name", name, sizeof(name)) < 0) {
        ipc_send_error(fd, "missing 'name' field");
        return;
    }

    int rc = provider_set_cipher(name);
    if (rc == 0) {
        MIK_INFO(LOG_MOD, "cipher switched to '%s' via IPC", name);
        ipc_send_str(fd, "{\"ok\":true}");
    } else {
        ipc_send_error(fd, "unknown cipher");
    }
}

static void cmd_set_hash(int fd, const char *msg, size_t msg_len)
{
    char name[64];
    if (json_get_str_copy(msg, msg_len, "name", name, sizeof(name)) < 0) {
        ipc_send_error(fd, "missing 'name' field");
        return;
    }

    int rc = provider_set_hash(name);
    if (rc == 0) {
        MIK_INFO(LOG_MOD, "hash switched to '%s' via IPC", name);
        ipc_send_str(fd, "{\"ok\":true}");
    } else {
        ipc_send_error(fd, "unknown hash");
    }
}

/* ------------------------------------------------------------------ */
/* VPN command handlers                                                */
/* ------------------------------------------------------------------ */

static void cmd_vpn_status(int fd, vpn_t *vpn)
{
    if (!vpn) {
        ipc_send_str(fd, "{\"ok\":true,\"vpn_enabled\":false}");
        return;
    }

    int active = vpn_active_sessions(vpn);
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
        "{"
        "\"ok\":true,"
        "\"vpn_enabled\":true,"
        "\"tun_name\":\"%s\","
        "\"gateway_ip\":\"%s\","
        "\"address_pool\":\"%s\","
        "\"control_port\":%d,"
        "\"data_port\":%d,"
        "\"mtu\":%d,"
        "\"active_sessions\":%d"
        "}",
        vpn->config.tun_name,
        vpn->config.gateway_ip,
        vpn->config.address_pool,
        vpn->config.control_port,
        vpn->config.data_port,
        vpn->config.mtu,
        active);
    ipc_send(fd, buf, (size_t)n);
}

static void cmd_vpn_peers(int fd, vpn_t *vpn)
{
    if (!vpn) {
        ipc_send_str(fd, "{\"ok\":true,\"count\":0,\"peers\":[]}");
        return;
    }

    vpn_session_table_t *st = &vpn->sessions;
    char buf[IPC_MAX_MSG];
    int off = 0;

    pthread_rwlock_rdlock(&st->lock);

    int count = 0;
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (st->sessions[i].active) count++;
    }

    off += snprintf(buf + off, sizeof(buf) - (size_t)off,
                    "{\"ok\":true,\"count\":%d,\"peers\":[", count);

    int first = 1;
    for (int i = 0; i < VPN_MAX_SESSIONS && off < (int)sizeof(buf) - 512; i++) {
        const vpn_session_t *s = &st->sessions[i];
        if (!s->active) continue;

        if (!first) buf[off++] = ',';
        first = 0;

        /* Convert assigned IP to string */
        char ip_str[INET_ADDRSTRLEN];
        struct in_addr addr;
        addr.s_addr = s->assigned_ip;
        inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));

        /* Convert peer UDP address */
        char peer_addr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &s->peer_addr.sin_addr, peer_addr, sizeof(peer_addr));

        off += snprintf(buf + off, sizeof(buf) - (size_t)off,
            "{"
            "\"session_id\":\"0x%08x\","
            "\"peer_id\":\"%s\","
            "\"peer_name\":\"%s\","
            "\"assigned_ip\":\"%s\","
            "\"peer_addr\":\"%s:%d\","
            "\"bytes_rx\":%lu,"
            "\"bytes_tx\":%lu,"
            "\"packets_rx\":%lu,"
            "\"packets_tx\":%lu,"
            "\"replay_drops\":%lu,"
            "\"decrypt_errors\":%lu,"
            "\"connected_at\":%ld,"
            "\"last_seen\":%ld"
            "}",
            s->session_id,
            s->peer_id,
            s->peer_name,
            ip_str,
            peer_addr, ntohs(s->peer_addr.sin_port),
            (unsigned long)s->bytes_rx,
            (unsigned long)s->bytes_tx,
            (unsigned long)s->packets_rx,
            (unsigned long)s->packets_tx,
            (unsigned long)s->replay_drops,
            (unsigned long)s->decrypt_errors,
            (long)s->created_at,
            (long)s->last_seen);
    }

    pthread_rwlock_unlock(&st->lock);

    off += snprintf(buf + off, sizeof(buf) - (size_t)off, "]}");
    ipc_send(fd, buf, (size_t)off);
}

/* ------------------------------------------------------------------ */
/* Dispatch                                                            */
/* ------------------------------------------------------------------ */

static void dispatch(int fd, const char *msg, size_t len,
                     struct mik_ipc *ipc)
{
    /* Extract "cmd" field */
    char cmd[32];
    if (json_get_str_copy(msg, len, "cmd", cmd, sizeof(cmd)) < 0) {
        ipc_send_error(fd, "missing 'cmd' field");
        return;
    }

    if (strcmp(cmd, "ping") == 0) {
        cmd_ping(fd);
    } else if (strcmp(cmd, "status") == 0) {
        cmd_status(fd, ipc->srv);
    } else if (strcmp(cmd, "connections") == 0) {
        cmd_connections(fd, ipc->srv);
    } else if (strcmp(cmd, "algorithms") == 0) {
        cmd_algorithms(fd);
    } else if (strcmp(cmd, "set_profile") == 0) {
        cmd_set_profile(fd, msg, len);
    } else if (strcmp(cmd, "set_kem") == 0) {
        cmd_set_kem(fd, msg, len);
    } else if (strcmp(cmd, "set_cipher") == 0) {
        cmd_set_cipher(fd, msg, len);
    } else if (strcmp(cmd, "set_hash") == 0) {
        cmd_set_hash(fd, msg, len);
    } else if (strcmp(cmd, "vpn_peers") == 0) {
        cmd_vpn_peers(fd, ipc->vpn);
    } else if (strcmp(cmd, "vpn_status") == 0) {
        cmd_vpn_status(fd, ipc->vpn);
    } else {
        ipc_send_error(fd, "unknown command");
    }
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

mik_ipc_t *mik_ipc_create(const char *sock_path, struct mik_server *srv,
                           void *vpn)
{
    if (!sock_path || !sock_path[0] || !srv) return NULL;

    mik_ipc_t *ipc = calloc(1, sizeof(*ipc));
    if (!ipc) return NULL;

    ipc->srv = srv;
    ipc->vpn = (vpn_t *)vpn;
    ipc->listen_fd = -1;
    strncpy(ipc->sock_path, sock_path, sizeof(ipc->sock_path) - 1);

    /* Remove stale socket file */
    unlink(sock_path);

    /* Create Unix domain socket */
    ipc->listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ipc->listen_fd < 0) {
        MIK_ERROR(LOG_MOD, "IPC socket(): %s", strerror(errno));
        free(ipc);
        return NULL;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);

    if (bind(ipc->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        MIK_ERROR(LOG_MOD, "IPC bind(%s): %s", sock_path, strerror(errno));
        close(ipc->listen_fd);
        free(ipc);
        return NULL;
    }

    /* Allow mikgost-ctl (same group) to connect */
    chmod(sock_path, 0660);

    if (listen(ipc->listen_fd, IPC_BACKLOG) < 0) {
        MIK_ERROR(LOG_MOD, "IPC listen: %s", strerror(errno));
        close(ipc->listen_fd);
        unlink(sock_path);
        free(ipc);
        return NULL;
    }

    MIK_INFO(LOG_MOD, "IPC server listening on %s", sock_path);
    return ipc;
}

void mik_ipc_set_vpn(mik_ipc_t *ipc, void *vpn)
{
    if (ipc) ipc->vpn = (vpn_t *)vpn;
}

int mik_ipc_fd(const mik_ipc_t *ipc)
{
    return ipc ? ipc->listen_fd : -1;
}

void mik_ipc_handle(mik_ipc_t *ipc)
{
    if (!ipc || ipc->listen_fd < 0) return;

    int client = accept(ipc->listen_fd, NULL, NULL);
    if (client < 0) {
        if (errno != EINTR && errno != EAGAIN)
            MIK_WARN(LOG_MOD, "IPC accept: %s", strerror(errno));
        return;
    }

    /* Set a short read timeout (client should send immediately) */
    struct timeval tv = { 2, 0 };
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    /* Read 4-byte length header */
    uint32_t nlen = 0;
    ssize_t r = read(client, &nlen, 4);
    if (r != 4) {
        MIK_DEBUG(LOG_MOD, "IPC short header (got %zd)", r);
        close(client);
        return;
    }

    uint32_t msg_len = ntohl(nlen);
    if (msg_len == 0 || msg_len > IPC_MAX_MSG) {
        MIK_WARN(LOG_MOD, "IPC invalid message length: %u", msg_len);
        close(client);
        return;
    }

    /* Read message body */
    char *msg = malloc(msg_len + 1);
    if (!msg) {
        close(client);
        return;
    }

    size_t total = 0;
    while (total < msg_len) {
        r = read(client, msg + total, msg_len - total);
        if (r <= 0) break;
        total += (size_t)r;
    }

    if (total != msg_len) {
        MIK_WARN(LOG_MOD, "IPC incomplete message (%zu/%u)", total, msg_len);
        free(msg);
        close(client);
        return;
    }

    msg[msg_len] = '\0';
    MIK_DEBUG(LOG_MOD, "IPC request: %s", msg);

    /* Dispatch command */
    dispatch(client, msg, msg_len, ipc);

    free(msg);
    close(client);
}

void mik_ipc_destroy(mik_ipc_t *ipc)
{
    if (!ipc) return;

    if (ipc->listen_fd >= 0) {
        close(ipc->listen_fd);
        ipc->listen_fd = -1;
    }

    if (ipc->sock_path[0]) {
        unlink(ipc->sock_path);
        MIK_INFO(LOG_MOD, "IPC server stopped (%s removed)", ipc->sock_path);
    }

    free(ipc);
}
