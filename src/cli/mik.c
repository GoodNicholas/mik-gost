/**
 * @file mik.c
 * @brief MIK-GOST CLI — gateway management tool (TZ §5).
 *
 * Commands:
 *   mik status         — current crypto profile
 *   mik set-kem <n>    — switch KEM algorithm
 *   mik set-hash <n>   — switch hash algorithm
 *   mik set-cipher <n> — switch cipher algorithm
 *   mik set-profile <n>— switch to preset profile
 *   mik rekey          — trigger TLS KeyUpdate (requires running gateway)
 *   mik benchmark      — measure all algorithm combinations
 *   mik list           — list available algorithms
 *   mik vpn-peers      — list connected VPN peers (via IPC)
 *   mik vpn-status     — show VPN subsystem status (via IPC)
 */

#include "../../include/provider.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>

/* ------------------------------------------------------------------ */
/* Timing helper                                                       */
/* ------------------------------------------------------------------ */

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

/* ------------------------------------------------------------------ */
/* cmd_status                                                          */
/* ------------------------------------------------------------------ */

#define MIK_STATUS_FILE "/var/run/mik-gost/status.json"

static int cmd_status(int detailed)
{
    const crypto_profile_t *p = provider_get_profile();

    printf("MIK-GOST Crypto Gateway v0.2\n");
    printf("-----------------------------------\n");
    printf("  KEM:     %s\n", p->kem->name);
    printf("  Hash:    %s\n", p->hash->name);
    printf("  Cipher:  %s\n", p->cipher->name);
    printf("-----------------------------------\n");

    /* Find matching preset */
    const char *names[8];
    int n = provider_list(names, 8);
    const char *preset = "custom";
    for (int i = 0; i < n; i++) {
        const crypto_profile_t *bp = provider_find(names[i]);
        if (bp && bp->kem == p->kem && bp->hash == p->hash && bp->cipher == p->cipher) {
            preset = bp->name;
            break;
        }
    }
    printf("  Profile: %s\n", preset);

    /* Detailed: read daemon status file */
    if (detailed) {
        printf("\n--- Gateway Status ---\n");
        FILE *fp = fopen(MIK_STATUS_FILE, "r");
        if (!fp) {
            printf("  (daemon not running or status file not found)\n");
            printf("  Expected: %s\n", MIK_STATUS_FILE);
        } else {
            char line[256];
            while (fgets(line, sizeof(line), fp))
                printf("  %s", line);
            fclose(fp);
        }
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_set_*                                                           */
/* ------------------------------------------------------------------ */

static int cmd_set_kem(const char *name)
{
    if (provider_set_kem(name) != 0) {
        fprintf(stderr, "ERROR: unknown KEM '%s'\n", name);
        const char *names[8];
        int n = provider_list_kems(names, 8);
        fprintf(stderr, "Available:");
        for (int i = 0; i < n; i++) fprintf(stderr, " %s", names[i]);
        fprintf(stderr, "\n");
        return 1;
    }
    printf("OK: KEM set to %s\n", name);
    return 0;
}

static int cmd_set_hash(const char *name)
{
    if (provider_set_hash(name) != 0) {
        fprintf(stderr, "ERROR: unknown hash '%s'\n", name);
        const char *names[8];
        int n = provider_list_hashes(names, 8);
        fprintf(stderr, "Available:");
        for (int i = 0; i < n; i++) fprintf(stderr, " %s", names[i]);
        fprintf(stderr, "\n");
        return 1;
    }
    printf("OK: hash set to %s\n", name);
    return 0;
}

static int cmd_set_cipher(const char *name)
{
    if (provider_set_cipher(name) != 0) {
        fprintf(stderr, "ERROR: unknown cipher '%s'\n", name);
        const char *names[8];
        int n = provider_list_ciphers(names, 8);
        fprintf(stderr, "Available:");
        for (int i = 0; i < n; i++) fprintf(stderr, " %s", names[i]);
        fprintf(stderr, "\n");
        return 1;
    }
    printf("OK: cipher set to %s\n", name);
    return 0;
}

static int cmd_set_profile(const char *name)
{
    if (provider_set_profile(name) != 0) {
        fprintf(stderr, "ERROR: unknown profile '%s'\n", name);
        const char *names[8];
        int n = provider_list(names, 8);
        fprintf(stderr, "Available:");
        for (int i = 0; i < n; i++) fprintf(stderr, " %s", names[i]);
        fprintf(stderr, "\n");
        return 1;
    }
    printf("OK: profile set to %s\n", name);
    cmd_status(0);
    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_rekey                                                           */
/* ------------------------------------------------------------------ */

static int cmd_rekey(void)
{
    printf("NOTE: rekey requires a running gateway session.\n");
    printf("      Use mik_tls_rekey() API from L4 (wolfSSL_update_keys).\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_list                                                            */
/* ------------------------------------------------------------------ */

static int cmd_list(void)
{
    const char *names[16];
    int n;

    printf("KEM algorithms:\n");
    n = provider_list_kems(names, 16);
    for (int i = 0; i < n; i++) printf("  %s\n", names[i]);

    printf("Hash algorithms:\n");
    n = provider_list_hashes(names, 16);
    for (int i = 0; i < n; i++) printf("  %s\n", names[i]);

    printf("Cipher algorithms:\n");
    n = provider_list_ciphers(names, 16);
    for (int i = 0; i < n; i++) printf("  %s\n", names[i]);

    printf("Profiles:\n");
    n = provider_list(names, 16);
    for (int i = 0; i < n; i++) printf("  %s\n", names[i]);

    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_benchmark                                                       */
/* ------------------------------------------------------------------ */

#define BENCH_KEM_ITERS  1000
#define BENCH_DATA_SIZE  (10 * 1024 * 1024)  /* 10 MB */

static int cmd_benchmark(void)
{
    const crypto_profile_t *p = provider_get_profile();

    /* ---- KEM benchmark ---- */
    printf("KEM benchmark (%s, %d iterations):\n", p->kem->name, BENCH_KEM_ITERS);

    uint8_t *pk = (uint8_t *)malloc(p->kem->pk_bytes);
    uint8_t *sk = (uint8_t *)malloc(p->kem->sk_bytes);
    uint8_t *ct = (uint8_t *)malloc(p->kem->ct_bytes);
    uint8_t ss1[64], ss2[64];

    if (!pk || !sk || !ct) {
        fprintf(stderr, "ERROR: malloc failed\n");
        free(pk); free(sk); free(ct);
        return 1;
    }

    /* KeyGen */
    double t0 = now_ms();
    for (int i = 0; i < BENCH_KEM_ITERS; i++)
        p->kem->keygen(pk, sk);
    double t_keygen = (now_ms() - t0) / BENCH_KEM_ITERS;

    /* Encaps */
    t0 = now_ms();
    for (int i = 0; i < BENCH_KEM_ITERS; i++)
        p->kem->encaps(pk, ct, ss1);
    double t_encaps = (now_ms() - t0) / BENCH_KEM_ITERS;

    /* Decaps */
    t0 = now_ms();
    for (int i = 0; i < BENCH_KEM_ITERS; i++)
        p->kem->decaps(sk, ct, ss2);
    double t_decaps = (now_ms() - t0) / BENCH_KEM_ITERS;

    printf("  keygen: %.3f ms  encaps: %.3f ms  decaps: %.3f ms\n",
           t_keygen, t_encaps, t_decaps);
    free(pk); free(sk); free(ct);

    /* ---- Hash benchmark ---- */
    printf("\nHash benchmarks (10 MB):\n");

    uint8_t *data = (uint8_t *)malloc(BENCH_DATA_SIZE);
    if (!data) { fprintf(stderr, "ERROR: malloc failed\n"); return 1; }
    memset(data, 0xAB, BENCH_DATA_SIZE);
    uint8_t digest[64];

    const char *hnames[8];
    int nh = provider_list_hashes(hnames, 8);
    for (int h = 0; h < nh; h++) {
        provider_set_hash(hnames[h]);
        const hash_provider_t *hp = provider_get_profile()->hash;

        t0 = now_ms();
        hp->hash_oneshot(data, BENCH_DATA_SIZE, digest);
        double dt = now_ms() - t0;
        double mbps = (BENCH_DATA_SIZE / (1024.0 * 1024.0)) / (dt / 1000.0);
        printf("  %-14s  %.1f MB/s\n", hnames[h], mbps);
    }

    /* ---- Cipher benchmark ---- */
    printf("\nCipher benchmarks (10 MB):\n");

    uint8_t key[32], iv[16], tag[16];
    memset(key, 0x42, 32);
    memset(iv, 0x00, 16);
    uint8_t *ct_buf = (uint8_t *)malloc(BENCH_DATA_SIZE);
    if (!ct_buf) { free(data); fprintf(stderr, "ERROR: malloc failed\n"); return 1; }

    const char *cnames[8];
    int nc = provider_list_ciphers(cnames, 8);
    for (int c = 0; c < nc; c++) {
        provider_set_cipher(cnames[c]);
        const cipher_provider_t *cp = provider_get_profile()->cipher;

        t0 = now_ms();
        cp->encrypt(key, iv, data, BENCH_DATA_SIZE, NULL, 0, ct_buf, tag);
        double dt = now_ms() - t0;
        double mbps = (BENCH_DATA_SIZE / (1024.0 * 1024.0)) / (dt / 1000.0);
        printf("  %-24s  %.1f MB/s\n", cnames[c], mbps);
    }
    free(ct_buf);

    /* ---- Provider switch latency ---- */
    printf("\nProvider switch latency:\n");
    t0 = now_ms();
    for (int i = 0; i < 100000; i++) {
        provider_set_profile("NIST-DEFAULT");
        provider_set_profile("GOST-DEFAULT");
    }
    double t_switch = (now_ms() - t0) / 200000.0 * 1000.0; /* us */
    printf("  %.2f us\n", t_switch);

    /* Restore default profile */
    provider_set_profile("NIST-DEFAULT");

    free(data);
    printf("\nBenchmark complete.\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* Certificate management (TZ v2 §3.3.4)                              */
/* ------------------------------------------------------------------ */

#define MIK_PKI_DIR "/etc/mik-gost/pki"

static int ensure_dir(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode))
        return 0;
    if (mkdir(path, 0700) < 0 && errno != EEXIST) {
        fprintf(stderr, "ERROR: cannot create %s: %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int cmd_cert_init_ca(const char *dir)
{
    const char *pki = dir ? dir : MIK_PKI_DIR;
    if (ensure_dir(pki) < 0) return 1;

    char cmd[1024];

    /* Generate ECDSA P-256 CA key + self-signed cert (10 years) */
    snprintf(cmd, sizeof(cmd),
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 "
        "-keyout %s/ca.key -out %s/ca.pem "
        "-days 3650 -nodes -subj '/CN=MIK-GOST CA/O=MIK-GOST' -batch 2>&1",
        pki, pki);

    printf("Generating CA in %s ...\n", pki);
    int rc = system(cmd);
    if (rc != 0) {
        fprintf(stderr, "ERROR: openssl failed (rc=%d)\n", rc);
        return 1;
    }

    /* Create serial file */
    snprintf(cmd, sizeof(cmd), "echo '01' > %s/serial", pki);
    system(cmd);

    /* Create empty CRL */
    snprintf(cmd, sizeof(cmd),
        "openssl ca -gencrl -keyfile %s/ca.key -cert %s/ca.pem "
        "-out %s/crl.pem -config /dev/null 2>/dev/null || true",
        pki, pki, pki);
    system(cmd);

    /* Create index */
    snprintf(cmd, sizeof(cmd), "touch %s/index.txt", pki);
    system(cmd);

    printf("CA initialized:\n");
    printf("  CA cert: %s/ca.pem\n", pki);
    printf("  CA key:  %s/ca.key\n", pki);
    return 0;
}

static int cmd_cert_issue(const char *cn, const char *dir)
{
    const char *pki = dir ? dir : MIK_PKI_DIR;

    if (!cn || cn[0] == '\0') {
        fprintf(stderr, "ERROR: CN (common name) is required\n");
        fprintf(stderr, "Usage: mik cert issue <CN> [pki_dir]\n");
        return 1;
    }

    /* Check CA exists */
    char ca_cert[512], ca_key[512];
    snprintf(ca_cert, sizeof(ca_cert), "%s/ca.pem", pki);
    snprintf(ca_key, sizeof(ca_key), "%s/ca.key", pki);

    struct stat st;
    if (stat(ca_cert, &st) != 0 || stat(ca_key, &st) != 0) {
        fprintf(stderr, "ERROR: CA not found in %s. Run 'mik cert init-ca' first.\n", pki);
        return 1;
    }

    char cmd[2048];

    /* Generate key + CSR */
    snprintf(cmd, sizeof(cmd),
        "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 "
        "-keyout %s/%s.key -out %s/%s.csr "
        "-nodes -subj '/CN=%s/O=MIK-GOST' -batch 2>&1",
        pki, cn, pki, cn, cn);

    printf("Issuing certificate for CN=%s ...\n", cn);
    int rc = system(cmd);
    if (rc != 0) { fprintf(stderr, "ERROR: CSR generation failed\n"); return 1; }

    /* Sign with CA (1 year, with SAN) */
    snprintf(cmd, sizeof(cmd),
        "openssl x509 -req -in %s/%s.csr "
        "-CA %s/ca.pem -CAkey %s/ca.key -CAcreateserial "
        "-out %s/%s.pem -days 365 "
        "-extfile <(printf 'subjectAltName=DNS:%s,IP:127.0.0.1') 2>&1",
        pki, cn, pki, pki, pki, cn, cn);

    /* Use bash -c for process substitution */
    char bash_cmd[2200];
    snprintf(bash_cmd, sizeof(bash_cmd), "bash -c '%s'", cmd);
    rc = system(bash_cmd);
    if (rc != 0) {
        /* Fallback without SAN if bash not available */
        snprintf(cmd, sizeof(cmd),
            "openssl x509 -req -in %s/%s.csr "
            "-CA %s/ca.pem -CAkey %s/ca.key -CAcreateserial "
            "-out %s/%s.pem -days 365 2>&1",
            pki, cn, pki, pki, pki, cn);
        rc = system(cmd);
        if (rc != 0) { fprintf(stderr, "ERROR: signing failed\n"); return 1; }
    }

    /* Cleanup CSR */
    snprintf(cmd, sizeof(cmd), "rm -f %s/%s.csr", pki, cn);
    system(cmd);

    printf("Certificate issued:\n");
    printf("  cert: %s/%s.pem\n", pki, cn);
    printf("  key:  %s/%s.key\n", pki, cn);
    return 0;
}

static int cmd_cert_revoke(const char *cn, const char *dir)
{
    const char *pki = dir ? dir : MIK_PKI_DIR;

    if (!cn || cn[0] == '\0') {
        fprintf(stderr, "Usage: mik cert revoke <CN> [pki_dir]\n");
        return 1;
    }

    char cert_path[512];
    snprintf(cert_path, sizeof(cert_path), "%s/%s.pem", pki, cn);

    struct stat st;
    if (stat(cert_path, &st) != 0) {
        fprintf(stderr, "ERROR: certificate %s not found\n", cert_path);
        return 1;
    }

    /* Mark as revoked by renaming */
    char revoked_path[512];
    snprintf(revoked_path, sizeof(revoked_path), "%s/%s.pem.revoked", pki, cn);
    if (rename(cert_path, revoked_path) != 0) {
        fprintf(stderr, "ERROR: cannot revoke: %s\n", strerror(errno));
        return 1;
    }

    printf("Certificate revoked: %s → %s\n", cert_path, revoked_path);
    printf("NOTE: restart gateway to apply revocation.\n");
    return 0;
}

static int cmd_cert_list(const char *dir)
{
    const char *pki = dir ? dir : MIK_PKI_DIR;

    char cmd[512];
    snprintf(cmd, sizeof(cmd),
        "ls -la %s/*.pem %s/*.key 2>/dev/null || echo '  (no certificates found)'",
        pki, pki);

    printf("Certificates in %s:\n", pki);
    printf("-----------------------------------\n");
    system(cmd);

    /* Show details for each .pem */
    snprintf(cmd, sizeof(cmd),
        "for f in %s/*.pem; do "
        "  [ -f \"$f\" ] && echo \"\" && echo \"$f:\" && "
        "  openssl x509 -in \"$f\" -noout -subject -dates -issuer 2>/dev/null; "
        "done", pki);
    system(cmd);

    return 0;
}

static int cmd_cert(int argc, char *argv[])
{
    if (argc < 3) {
        fprintf(stderr, "Usage: mik cert <subcommand> [args]\n");
        fprintf(stderr, "  init-ca [dir]        Create self-signed CA\n");
        fprintf(stderr, "  issue <CN> [dir]     Issue certificate\n");
        fprintf(stderr, "  revoke <CN> [dir]    Revoke certificate\n");
        fprintf(stderr, "  list [dir]           List certificates\n");
        return 1;
    }

    const char *sub = argv[2];

    if (strcmp(sub, "init-ca") == 0)
        return cmd_cert_init_ca(argc >= 4 ? argv[3] : NULL);
    if (strcmp(sub, "issue") == 0)
        return cmd_cert_issue(argc >= 4 ? argv[3] : NULL,
                              argc >= 5 ? argv[4] : NULL);
    if (strcmp(sub, "revoke") == 0)
        return cmd_cert_revoke(argc >= 4 ? argv[3] : NULL,
                               argc >= 5 ? argv[4] : NULL);
    if (strcmp(sub, "list") == 0)
        return cmd_cert_list(argc >= 4 ? argv[3] : NULL);

    fprintf(stderr, "Unknown cert subcommand: %s\n", sub);
    return 1;
}

/* ------------------------------------------------------------------ */
/* IPC client helper                                                   */
/* ------------------------------------------------------------------ */

#define IPC_SOCK_PATH "/run/mik-gost/ctl.sock"

/**
 * Send a JSON command to the daemon via IPC and print the response.
 * Returns 0 on success, 1 on error.
 */
static int ipc_command(const char *json_cmd)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "ERROR: socket: %s\n", strerror(errno));
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, IPC_SOCK_PATH, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "ERROR: connect(%s): %s\n", IPC_SOCK_PATH, strerror(errno));
        fprintf(stderr, "Is mik-gostd running?\n");
        close(fd);
        return 1;
    }

    /* Send length-prefixed JSON */
    uint32_t len = (uint32_t)strlen(json_cmd);
    uint32_t nlen = htonl(len);
    if (write(fd, &nlen, 4) != 4 || write(fd, json_cmd, len) != (ssize_t)len) {
        fprintf(stderr, "ERROR: write failed\n");
        close(fd);
        return 1;
    }

    /* Read length-prefixed response */
    uint32_t rlen;
    if (read(fd, &rlen, 4) != 4) {
        fprintf(stderr, "ERROR: no response from daemon\n");
        close(fd);
        return 1;
    }
    rlen = ntohl(rlen);
    if (rlen == 0 || rlen > 65536) {
        fprintf(stderr, "ERROR: invalid response length: %u\n", rlen);
        close(fd);
        return 1;
    }

    char *resp = malloc(rlen + 1);
    if (!resp) { close(fd); return 1; }

    size_t total = 0;
    while (total < rlen) {
        ssize_t r = read(fd, resp + total, rlen - total);
        if (r <= 0) break;
        total += (size_t)r;
    }
    resp[rlen] = '\0';
    close(fd);

    printf("%s\n", resp);
    free(resp);
    return 0;
}

/* ------------------------------------------------------------------ */
/* VPN commands (via IPC to running daemon)                            */
/* ------------------------------------------------------------------ */

static int cmd_vpn_peers(void)
{
    return ipc_command("{\"cmd\":\"vpn_peers\"}");
}

static int cmd_vpn_status(void)
{
    return ipc_command("{\"cmd\":\"vpn_status\"}");
}

/* ------------------------------------------------------------------ */
/* cmd_help                                                            */
/* ------------------------------------------------------------------ */

static void cmd_help(void)
{
    printf("Usage: mik <command> [args]\n\n");
    printf("Commands:\n");
    printf("  status              Show current crypto profile\n");
    printf("  set-kem <name>      Switch KEM algorithm\n");
    printf("  set-hash <name>     Switch hash algorithm\n");
    printf("  set-cipher <name>   Switch cipher algorithm\n");
    printf("  set-profile <name>  Switch to preset profile\n");
    printf("  rekey               Trigger TLS KeyUpdate\n");
    printf("  benchmark           Measure all algorithms\n");
    printf("  list                List available algorithms\n");
    printf("  cert init-ca [dir]  Create self-signed CA\n");
    printf("  cert issue <CN>     Issue certificate for CN\n");
    printf("  cert revoke <CN>    Revoke certificate\n");
    printf("  cert list [dir]     List certificates\n");
    printf("  vpn-peers           List connected VPN peers (via IPC)\n");
    printf("  vpn-status          Show VPN subsystem status (via IPC)\n");
    printf("  help                Show this help\n");
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    provider_init();

    if (argc < 2) { cmd_help(); return 1; }

    const char *cmd = argv[1];

    if (strcmp(cmd, "status") == 0) {
        int detailed = (argc >= 3 && strcmp(argv[2], "--detailed") == 0);
        return cmd_status(detailed);
    }
    if (strcmp(cmd, "set-kem") == 0 && argc >= 3)           return cmd_set_kem(argv[2]);
    if (strcmp(cmd, "set-hash") == 0 && argc >= 3)          return cmd_set_hash(argv[2]);
    if (strcmp(cmd, "set-cipher") == 0 && argc >= 3)        return cmd_set_cipher(argv[2]);
    if (strcmp(cmd, "set-profile") == 0 && argc >= 3)       return cmd_set_profile(argv[2]);
    if (strcmp(cmd, "rekey") == 0)                          return cmd_rekey();
    if (strcmp(cmd, "benchmark") == 0)                      return cmd_benchmark();
    if (strcmp(cmd, "list") == 0)                           return cmd_list();
    if (strcmp(cmd, "cert") == 0)                           return cmd_cert(argc, argv);
    if (strcmp(cmd, "vpn-peers") == 0)                     return cmd_vpn_peers();
    if (strcmp(cmd, "vpn-status") == 0)                    return cmd_vpn_status();
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0)
        { cmd_help(); return 0; }

    fprintf(stderr, "Unknown command: %s\n", cmd);
    cmd_help();
    return 1;
}
