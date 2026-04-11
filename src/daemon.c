/**
 * @file daemon.c
 * @brief MIK-GOST gateway daemon entry point.
 *
 * Loads config, initializes logging, starts the multi-client
 * TLS server. Handles SIGTERM (graceful stop) and SIGHUP
 * (config reload + crypto hot-swap).
 *
 * Usage: mik-gostd [-c /etc/mik-gost/mik.conf]
 */

#include "../include/mik_config.h"
#include "../include/mik_log.h"
#include "../include/mik_server.h"
#include "../include/provider.h"
#include "../include/integrity.h"
#include "gateway/tls_engine.h"
#include "gateway/vpn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <stdatomic.h>
#include <getopt.h>

/* ------------------------------------------------------------------ */
/* Globals for signal handlers                                         */
/* ------------------------------------------------------------------ */

static mik_server_t  *g_server = NULL;
static vpn_t         *g_vpn    = NULL;
static atomic_int     g_reload = 0;
static const char    *g_config_path = "/etc/mik-gost/mik.conf";

/* ------------------------------------------------------------------ */
/* Signal handlers                                                     */
/* ------------------------------------------------------------------ */

static void on_sigterm(int sig)
{
    (void)sig;
    if (g_server) mik_server_stop(g_server);
}

static void on_sighup(int sig)
{
    (void)sig;
    atomic_store(&g_reload, 1);
    /* Break accept loop so main() can reload config */
    if (g_server) mik_server_stop(g_server);
}

/* ------------------------------------------------------------------ */
/* Logging level from string                                           */
/* ------------------------------------------------------------------ */

static mik_log_level_t parse_log_level(const char *s)
{
    if (strcmp(s, "DEBUG") == 0) return MIK_LOG_DEBUG;
    if (strcmp(s, "WARN") == 0)  return MIK_LOG_WARN;
    if (strcmp(s, "ERROR") == 0) return MIK_LOG_ERROR;
    return MIK_LOG_INFO;
}

/* ------------------------------------------------------------------ */
/* Apply crypto config                                                 */
/* ------------------------------------------------------------------ */

static void apply_crypto_config(const mik_config_t *cfg)
{
    if (cfg->profile[0])
        provider_set_profile(cfg->profile);
    if (cfg->kem[0])
        provider_set_kem(cfg->kem);
    if (cfg->cipher[0])
        provider_set_cipher(cfg->cipher);
    if (cfg->hash[0])
        provider_set_hash(cfg->hash);
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    int opt;
    while ((opt = getopt(argc, argv, "c:h")) != -1) {
        switch (opt) {
        case 'c':
            g_config_path = optarg;
            break;
        case 'h':
        default:
            fprintf(stderr, "Usage: %s [-c config_file]\n", argv[0]);
            return (opt == 'h') ? 0 : 1;
        }
    }

    /* Load config */
    mik_config_t cfg;
    mik_config_defaults(&cfg);

    int rc = mik_config_load(g_config_path, &cfg);
    if (rc < 0) {
        fprintf(stderr, "warning: cannot open %s, using defaults\n", g_config_path);
    } else if (rc > 0) {
        fprintf(stderr, "error: parse error at line %d in %s\n", rc, g_config_path);
        return 1;
    }

    /* Init logging */
    mik_log_config_t log_cfg = {
        .level      = parse_log_level(cfg.log_level),
        .log_file   = cfg.log_file[0] ? cfg.log_file : NULL,
        .use_syslog = cfg.log_syslog,
        .use_stderr = 1
    };
    if (mik_log_init(&log_cfg) < 0)
        fprintf(stderr, "warning: cannot open log file %s\n", cfg.log_file);

    MIK_INFO("daemon", "MIK-GOST gateway starting (config=%s)", g_config_path);
    mik_config_dump(&cfg);

    /* Init TLS engine + crypto provider */
    const crypto_profile_t *prof = provider_get_profile();
    if (mik_tls_engine_init(prof) < 0) {
        MIK_ERROR("daemon", "TLS engine init failed");
        mik_log_cleanup();
        return 1;
    }

    apply_crypto_config(&cfg);

    /* Integrity self-test + KAT (FPT_TST.1) */
    if (mik_kat_kuznyechik() != 0) {
        MIK_ERROR("daemon", "KAT Кузнечик FAILED — aborting");
        mik_tls_engine_cleanup();
        mik_log_cleanup();
        return 1;
    }
    if (mik_kat_streebog() != 0) {
        MIK_ERROR("daemon", "KAT Streebog FAILED — aborting");
        mik_tls_engine_cleanup();
        mik_log_cleanup();
        return 1;
    }
    if (mik_integrity_check(cfg.manifest_path[0] ? cfg.manifest_path : NULL) != 0) {
        MIK_ERROR("daemon", "Integrity check FAILED — aborting");
        mik_tls_engine_cleanup();
        mik_log_cleanup();
        return 1;
    }

    /* Install signal handlers */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));

    sa.sa_handler = on_sigterm;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);

    sa.sa_handler = on_sighup;
    sigaction(SIGHUP, &sa, NULL);

    /* Unified routing engine handles all modes (including tunnel as
     * persistent peers). Legacy tunnel configs are auto-upgraded by
     * mik_config_upgrade() inside mik_server_create(). */
    g_server = mik_server_create(&cfg);
    if (!g_server) {
        MIK_ERROR("daemon", "cannot create server");
        mik_tls_engine_cleanup();
        mik_log_cleanup();
        return 1;
    }

    MIK_INFO("daemon", "gateway ready (%d listeners, %d peers)",
             cfg.num_listeners, cfg.num_peers);

    /* Start VPN tunnel mode if enabled */
    if (cfg.vpn_enabled) {
        vpn_config_t vpn_cfg;
        memset(&vpn_cfg, 0, sizeof(vpn_cfg));
        vpn_cfg.enabled = 1;
        strncpy(vpn_cfg.tun_name, cfg.vpn_tun_name, sizeof(vpn_cfg.tun_name) - 1);
        strncpy(vpn_cfg.listen_addr, cfg.listen_addr, sizeof(vpn_cfg.listen_addr) - 1);
        vpn_cfg.control_port = cfg.vpn_control_port;
        vpn_cfg.data_port = cfg.vpn_data_port;
        strncpy(vpn_cfg.address_pool, cfg.vpn_address_pool, sizeof(vpn_cfg.address_pool) - 1);
        strncpy(vpn_cfg.gateway_ip, cfg.vpn_gateway_ip, sizeof(vpn_cfg.gateway_ip) - 1);
        vpn_cfg.mtu = cfg.vpn_mtu;
        vpn_cfg.keepalive_sec = cfg.vpn_keepalive_sec;
        strncpy(vpn_cfg.cert_file, cfg.cert_file, sizeof(vpn_cfg.cert_file) - 1);
        strncpy(vpn_cfg.key_file, cfg.key_file, sizeof(vpn_cfg.key_file) - 1);
        strncpy(vpn_cfg.ca_file, cfg.ca_file, sizeof(vpn_cfg.ca_file) - 1);
        vpn_cfg.enable_nat = cfg.vpn_enable_nat;

        g_vpn = vpn_create(&vpn_cfg);
        if (g_vpn) {
            if (vpn_start(g_vpn) < 0) {
                MIK_ERROR("daemon", "VPN start failed");
                vpn_destroy(g_vpn);
                g_vpn = NULL;
            } else {
                MIK_INFO("daemon", "VPN tunnel mode active");
                mik_server_set_vpn(g_server, g_vpn);
            }
        } else {
            MIK_ERROR("daemon", "VPN creation failed (continuing without VPN)");
        }
    }

    /* Accept loop — blocks until SIGTERM */
    while (1) {
        mik_server_run(g_server);

        /* If we got here because of SIGHUP, reload and re-enter */
        if (atomic_exchange(&g_reload, 0)) {
            MIK_INFO("daemon", "SIGHUP: reloading config from %s", g_config_path);
            mik_config_t new_cfg;
            mik_config_defaults(&new_cfg);
            rc = mik_config_load(g_config_path, &new_cfg);
            if (rc == 0) {
                mik_server_reload_crypto(g_server, &new_cfg);
                MIK_INFO("daemon", "config reloaded successfully");
            } else {
                MIK_ERROR("daemon", "config reload failed (rc=%d), keeping old", rc);
            }
            continue;
        }
        break; /* Normal SIGTERM exit */
    }

    /* Graceful shutdown */
    MIK_INFO("daemon", "shutting down...");
    if (g_vpn) {
        vpn_stop(g_vpn);
        vpn_destroy(g_vpn);
        g_vpn = NULL;
    }
    mik_server_destroy(g_server);
    mik_tls_engine_cleanup();
    MIK_INFO("daemon", "goodbye");
    mik_log_cleanup();
    return 0;
}
