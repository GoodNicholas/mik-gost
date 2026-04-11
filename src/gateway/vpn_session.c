/**
 * @file vpn_session.c
 * @brief VPN session table implementation.
 */

#include "vpn_session.h"
#include "../../include/mik_log.h"
#include "../../include/secure_mem.h"

/* Use secure_zero from secure_mem.h for key zeroization */

#include <string.h>
#include <stdlib.h>

#define LOG_MOD "vpn_session"

void vpn_session_table_init(vpn_session_table_t *st)
{
    memset(st->sessions, 0, sizeof(st->sessions));
    pthread_rwlock_init(&st->lock, NULL);
}

void vpn_session_table_destroy(vpn_session_table_t *st)
{
    pthread_rwlock_wrlock(&st->lock);
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (st->sessions[i].active) {
            /* Zeroize keys */
            secure_zero(st->sessions[i].client_key, 32);
            secure_zero(st->sessions[i].server_key, 32);
            st->sessions[i].active = 0;
        }
    }
    pthread_rwlock_unlock(&st->lock);
    pthread_rwlock_destroy(&st->lock);
}

vpn_session_t *vpn_session_create(vpn_session_table_t *st,
                                   uint32_t session_id,
                                   const uint8_t client_key[32],
                                   const uint8_t server_key[32],
                                   uint32_t assigned_ip,
                                   const char *peer_id,
                                   const char *peer_name)
{
    pthread_rwlock_wrlock(&st->lock);

    /* Find a free slot */
    int idx = -1;
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (!st->sessions[i].active) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        pthread_rwlock_unlock(&st->lock);
        MIK_ERROR(LOG_MOD, "session table full (%d max)", VPN_MAX_SESSIONS);
        return NULL;
    }

    vpn_session_t *s = &st->sessions[idx];
    memset(s, 0, sizeof(*s));
    s->active = 1;
    s->session_id = session_id;
    memcpy(s->client_key, client_key, 32);
    memcpy(s->server_key, server_key, 32);
    s->assigned_ip = assigned_ip;
    s->created_at = time(NULL);
    s->last_seen = s->created_at;
    s->control_fd = -1;

    if (peer_id) {
        strncpy(s->peer_id, peer_id, sizeof(s->peer_id) - 1);
    }
    if (peer_name) {
        strncpy(s->peer_name, peer_name, sizeof(s->peer_name) - 1);
    }

    pthread_rwlock_unlock(&st->lock);

    MIK_INFO(LOG_MOD, "session created: id=0x%08x peer=%s ip=%u.%u.%u.%u",
             session_id, peer_name ? peer_name : "?",
             (assigned_ip) & 0xff, (assigned_ip >> 8) & 0xff,
             (assigned_ip >> 16) & 0xff, (assigned_ip >> 24) & 0xff);
    return s;
}

vpn_session_t *vpn_session_lookup(vpn_session_table_t *st, uint32_t session_id)
{
    pthread_rwlock_rdlock(&st->lock);
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (st->sessions[i].active && st->sessions[i].session_id == session_id) {
            pthread_rwlock_unlock(&st->lock);
            return &st->sessions[i];
        }
    }
    pthread_rwlock_unlock(&st->lock);
    return NULL;
}

vpn_session_t *vpn_session_lookup_by_ip(vpn_session_table_t *st, uint32_t ip)
{
    pthread_rwlock_rdlock(&st->lock);
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (st->sessions[i].active && st->sessions[i].assigned_ip == ip) {
            pthread_rwlock_unlock(&st->lock);
            return &st->sessions[i];
        }
    }
    pthread_rwlock_unlock(&st->lock);
    return NULL;
}

void vpn_session_remove(vpn_session_table_t *st, uint32_t session_id)
{
    pthread_rwlock_wrlock(&st->lock);
    for (int i = 0; i < VPN_MAX_SESSIONS; i++) {
        if (st->sessions[i].active && st->sessions[i].session_id == session_id) {
            MIK_INFO(LOG_MOD, "session removed: id=0x%08x peer=%s",
                     session_id, st->sessions[i].peer_name);
            secure_zero(st->sessions[i].client_key, 32);
            secure_zero(st->sessions[i].server_key, 32);
            st->sessions[i].active = 0;
            break;
        }
    }
    pthread_rwlock_unlock(&st->lock);
}

/* ------------------------------------------------------------------ */
/* Anti-replay sliding window                                          */
/* ------------------------------------------------------------------ */

static void replay_shift(vpn_session_t *s, uint64_t shift)
{
    if (shift >= 2048) {
        memset(s->replay_bitmap, 0, sizeof(s->replay_bitmap));
        return;
    }

    uint64_t word_shift = shift / 64;
    uint64_t bit_shift = shift % 64;

    if (word_shift > 0) {
        for (int i = VPN_REPLAY_WORDS - 1; i >= 0; i--) {
            if ((uint64_t)i >= word_shift) {
                s->replay_bitmap[i] = s->replay_bitmap[i - (int)word_shift];
            } else {
                s->replay_bitmap[i] = 0;
            }
        }
    }

    if (bit_shift > 0) {
        for (int i = VPN_REPLAY_WORDS - 1; i > 0; i--) {
            s->replay_bitmap[i] = (s->replay_bitmap[i] << bit_shift) |
                                   (s->replay_bitmap[i - 1] >> (64 - bit_shift));
        }
        s->replay_bitmap[0] <<= bit_shift;
    }
}

static void replay_set_bit(vpn_session_t *s, uint64_t pos)
{
    uint64_t word = pos / 64;
    uint64_t bit = pos % 64;
    if (word < VPN_REPLAY_WORDS) {
        s->replay_bitmap[word] |= (1ULL << bit);
    }
}

static int replay_get_bit(vpn_session_t *s, uint64_t pos)
{
    uint64_t word = pos / 64;
    uint64_t bit = pos % 64;
    if (word >= VPN_REPLAY_WORDS) return 0;
    return (s->replay_bitmap[word] & (1ULL << bit)) != 0;
}

int vpn_session_replay_check(vpn_session_t *s, uint64_t counter)
{
    if (counter == 0) return 0;

    if (counter > s->replay_highest) {
        uint64_t shift = counter - s->replay_highest;
        replay_shift(s, shift);
        s->replay_highest = counter;
        replay_set_bit(s, 0);
        return 1;
    }

    uint64_t diff = s->replay_highest - counter;
    if (diff >= 2048) return 0; /* too old */

    if (replay_get_bit(s, diff)) return 0; /* already seen */
    replay_set_bit(s, diff);
    return 1;
}
