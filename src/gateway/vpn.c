/**
 * @file vpn.c
 * @brief VPN tunnel mode orchestrator.
 */

#include "vpn.h"
#include "../../include/mik_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_MOD "vpn"

vpn_t *vpn_create(const vpn_config_t *cfg)
{
    if (!cfg->enabled) return NULL;

    vpn_t *vpn = calloc(1, sizeof(vpn_t));
    if (!vpn) return NULL;
    vpn->config = *cfg;

    MIK_INFO(LOG_MOD, "initializing VPN tunnel mode");
    MIK_INFO(LOG_MOD, "  TUN: %s  gateway: %s  pool: %s",
             cfg->tun_name, cfg->gateway_ip, cfg->address_pool);
    MIK_INFO(LOG_MOD, "  control: :%d  data: :%d  mtu: %d",
             cfg->control_port, cfg->data_port,
             cfg->mtu > 0 ? cfg->mtu : 1400);

    /* 1. Session table */
    vpn_session_table_init(&vpn->sessions);

    /* 2. TUN device */
    vpn->tun = vpn_tun_create(cfg->tun_name, cfg->gateway_ip,
                               cfg->address_pool,
                               cfg->mtu > 0 ? cfg->mtu : 1400);
    if (!vpn->tun) {
        MIK_ERROR(LOG_MOD, "TUN creation failed");
        vpn_session_table_destroy(&vpn->sessions);
        free(vpn);
        return NULL;
    }

    /* 3. NAT */
    if (cfg->enable_nat) {
        vpn_tun_setup_nat(cfg->address_pool);
    }

    /* 4. UDP data plane */
    vpn->data = vpn_data_create(cfg->listen_addr, cfg->data_port,
                                 &vpn->sessions, vpn->tun);
    if (!vpn->data) {
        MIK_ERROR(LOG_MOD, "UDP data plane creation failed");
        vpn_tun_destroy(vpn->tun);
        vpn_session_table_destroy(&vpn->sessions);
        free(vpn);
        return NULL;
    }

    /* 5. TLS control plane */
    vpn_control_config_t ctl_cfg;
    memset(&ctl_cfg, 0, sizeof(ctl_cfg));
    strncpy(ctl_cfg.listen_addr, cfg->listen_addr, sizeof(ctl_cfg.listen_addr) - 1);
    ctl_cfg.listen_port = cfg->control_port;
    strncpy(ctl_cfg.cert_file, cfg->cert_file, sizeof(ctl_cfg.cert_file) - 1);
    strncpy(ctl_cfg.key_file, cfg->key_file, sizeof(ctl_cfg.key_file) - 1);
    strncpy(ctl_cfg.ca_file, cfg->ca_file, sizeof(ctl_cfg.ca_file) - 1);
    ctl_cfg.data_port = cfg->data_port;
    strncpy(ctl_cfg.gateway_ip, cfg->gateway_ip, sizeof(ctl_cfg.gateway_ip) - 1);
    strncpy(ctl_cfg.vpn_cidr, cfg->address_pool, sizeof(ctl_cfg.vpn_cidr) - 1);
    ctl_cfg.keepalive_sec = cfg->keepalive_sec > 0 ? cfg->keepalive_sec : 25;

    vpn->control = vpn_control_create(&ctl_cfg, &vpn->sessions,
                                       vpn->tun, vpn->data);
    if (!vpn->control) {
        MIK_ERROR(LOG_MOD, "control plane creation failed");
        vpn_data_destroy(vpn->data);
        vpn_tun_destroy(vpn->tun);
        vpn_session_table_destroy(&vpn->sessions);
        free(vpn);
        return NULL;
    }

    MIK_INFO(LOG_MOD, "VPN tunnel mode initialized");
    return vpn;
}

int vpn_start(vpn_t *vpn)
{
    if (!vpn) return -1;

    MIK_INFO(LOG_MOD, "starting VPN...");

    if (vpn_data_start(vpn->data) < 0) {
        MIK_ERROR(LOG_MOD, "data plane start failed");
        return -1;
    }

    if (vpn_control_start(vpn->control) < 0) {
        MIK_ERROR(LOG_MOD, "control plane start failed");
        vpn_data_stop(vpn->data);
        return -1;
    }

    MIK_INFO(LOG_MOD, "VPN tunnel mode running (control :%d, data UDP :%d)",
             vpn->config.control_port, vpn->config.data_port);
    return 0;
}

void vpn_stop(vpn_t *vpn)
{
    if (!vpn) return;
    MIK_INFO(LOG_MOD, "stopping VPN...");
    vpn_control_stop(vpn->control);
    vpn_data_stop(vpn->data);
}

void vpn_destroy(vpn_t *vpn)
{
    if (!vpn) return;
    vpn_control_destroy(vpn->control);
    vpn_data_destroy(vpn->data);
    vpn_tun_destroy(vpn->tun);
    vpn_session_table_destroy(&vpn->sessions);
    MIK_INFO(LOG_MOD, "VPN tunnel mode destroyed");
    free(vpn);
}

int vpn_active_sessions(const vpn_t *vpn)
{
    if (!vpn) return 0;
    int count = 0;
    /* Read-only scan, no lock needed for approximate count */
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (vpn->sessions.sessions[i].active) count++;
    }
    return count;
}
