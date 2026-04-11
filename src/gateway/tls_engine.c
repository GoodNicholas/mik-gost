/**
 * @file tls_engine.c
 * @brief wolfSSL TLS 1.3 engine — server and client session management.
 *
 * TLS 1.3 with ML-KEM-768 key exchange via wolfSSL's built-in PQC support
 * (--enable-kyber --enable-experimental).  wolfSSL's default supported
 * groups already include ML-KEM-512/768/1024, X25519, P-256, etc.
 *
 * The L3 cipher provider (e.g. Кузнечик) intercepts AES-GCM record-layer
 * operations via CryptoDevCb (see crypto_cb.c).  Every server/client CTX
 * is bound to MIK_DEV_ID so the callback fires automatically.
 *
 * Per TZ §4.2: provider_get_profile() is used at callback time (not cached),
 * allowing runtime cipher/hash switching via L3 API.
 */

/* wolfSSL headers FIRST — must precede any OpenSSL includes */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

#include "tls_engine.h"
#include "crypto_cb.h"
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Internal structures                                                 */
/* ------------------------------------------------------------------ */

struct mik_tls_ctx {
    WOLFSSL_CTX *ctx;
};

struct mik_tls {
    WOLFSSL *ssl;
};

/* ------------------------------------------------------------------ */
/* Engine init / cleanup                                               */
/* ------------------------------------------------------------------ */

int mik_tls_engine_init(const crypto_profile_t *profile)
{
    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        return -1;

    return mik_crypto_cb_register(profile);
}

void mik_tls_engine_cleanup(void)
{
    mik_crypto_cb_unregister();
    wolfSSL_Cleanup();
}

/* ------------------------------------------------------------------ */
/* Context creation                                                    */
/* ------------------------------------------------------------------ */

/* ---- Extended (explicit devId) variants ---- */

mik_tls_ctx_t *mik_tls_server_ctx_new_ex(const char *cert_pem,
                                           const char *key_pem,
                                           const char *ca_pem,
                                           int dev_id)
{
    WOLFSSL_CTX *wctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!wctx) return NULL;

    wolfSSL_CTX_SetDevId(wctx, dev_id);

    if (wolfSSL_CTX_use_certificate_file(wctx, cert_pem,
                                          WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx);
        return NULL;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(wctx, key_pem,
                                         WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx);
        return NULL;
    }
    if (ca_pem)
        wolfSSL_CTX_load_verify_locations(wctx, ca_pem, NULL);

    mik_tls_ctx_t *c = malloc(sizeof(*c));
    if (!c) { wolfSSL_CTX_free(wctx); return NULL; }
    c->ctx = wctx;
    return c;
}

mik_tls_ctx_t *mik_tls_server_ctx_new(const char *cert_pem,
                                       const char *key_pem,
                                       const char *ca_pem)
{
    return mik_tls_server_ctx_new_ex(cert_pem, key_pem, ca_pem, MIK_DEV_ID);
}

mik_tls_ctx_t *mik_tls_client_ctx_new_ex(const char *ca_pem, int dev_id)
{
    WOLFSSL_CTX *wctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!wctx) return NULL;

    wolfSSL_CTX_SetDevId(wctx, dev_id);

    if (wolfSSL_CTX_load_verify_locations(wctx, ca_pem, NULL) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx);
        return NULL;
    }

    mik_tls_ctx_t *c = malloc(sizeof(*c));
    if (!c) { wolfSSL_CTX_free(wctx); return NULL; }
    c->ctx = wctx;
    return c;
}

mik_tls_ctx_t *mik_tls_client_ctx_new(const char *ca_pem)
{
    return mik_tls_client_ctx_new_ex(ca_pem, MIK_DEV_ID);
}

void mik_tls_ctx_free(mik_tls_ctx_t *ctx)
{
    if (!ctx) return;
    wolfSSL_CTX_free(ctx->ctx);
    free(ctx);
}

/* ------------------------------------------------------------------ */
/* Session management                                                  */
/* ------------------------------------------------------------------ */

mik_tls_t *mik_tls_new(mik_tls_ctx_t *ctx, int fd)
{
    if (!ctx) return NULL;
    WOLFSSL *ssl = wolfSSL_new(ctx->ctx);
    if (!ssl) return NULL;

    wolfSSL_set_fd(ssl, fd);

    mik_tls_t *s = malloc(sizeof(*s));
    if (!s) { wolfSSL_free(ssl); return NULL; }
    s->ssl = ssl;
    return s;
}

void mik_tls_free(mik_tls_t *tls)
{
    if (!tls) return;
    wolfSSL_free(tls->ssl);
    free(tls);
}

int mik_tls_accept(mik_tls_t *tls)
{
    return wolfSSL_accept(tls->ssl) == WOLFSSL_SUCCESS ? 0 : -1;
}

int mik_tls_connect(mik_tls_t *tls)
{
    return wolfSSL_connect(tls->ssl) == WOLFSSL_SUCCESS ? 0 : -1;
}

int mik_tls_write(mik_tls_t *tls, const void *buf, size_t len)
{
    int rc = wolfSSL_write(tls->ssl, buf, (int)len);
    return rc > 0 ? rc : -1;
}

int mik_tls_read(mik_tls_t *tls, void *buf, size_t len)
{
    int rc = wolfSSL_read(tls->ssl, buf, (int)len);
    return rc > 0 ? rc : -1;
}

int mik_tls_rekey(mik_tls_t *tls)
{
    if (!tls) return -1;
    return wolfSSL_update_keys(tls->ssl) == WOLFSSL_SUCCESS ? 0 : -1;
}

const char *mik_tls_error_str(mik_tls_t *tls)
{
    int err = wolfSSL_get_error(tls->ssl, 0);
    return wolfSSL_ERR_error_string((unsigned long)err, NULL);
}

/* ------------------------------------------------------------------ */
/* mTLS support                                                        */
/* ------------------------------------------------------------------ */

mik_tls_ctx_t *mik_tls_mtls_ctx_new_ex(const char *cert_pem,
                                          const char *key_pem,
                                          const char *ca_pem,
                                          const char *crl_pem,
                                          int dev_id)
{
    WOLFSSL_CTX *wctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!wctx) return NULL;

    wolfSSL_CTX_SetDevId(wctx, dev_id);

    if (wolfSSL_CTX_use_certificate_file(wctx, cert_pem,
                                          WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx); return NULL;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(wctx, key_pem,
                                         WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx); return NULL;
    }
    if (wolfSSL_CTX_load_verify_locations(wctx, ca_pem, NULL) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx); return NULL;
    }

    wolfSSL_CTX_set_verify(wctx,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    if (crl_pem) {
        wolfSSL_CTX_EnableCRL(wctx, WOLFSSL_CRL_CHECK);
        wolfSSL_CTX_LoadCRL(wctx, crl_pem, WOLFSSL_FILETYPE_PEM, 0);
    }

    mik_tls_ctx_t *c = malloc(sizeof(*c));
    if (!c) { wolfSSL_CTX_free(wctx); return NULL; }
    c->ctx = wctx;
    return c;
}

mik_tls_ctx_t *mik_tls_mtls_ctx_new(const char *cert_pem,
                                      const char *key_pem,
                                      const char *ca_pem,
                                      const char *crl_pem)
{
    return mik_tls_mtls_ctx_new_ex(cert_pem, key_pem, ca_pem, crl_pem, MIK_DEV_ID);
}

mik_tls_ctx_t *mik_tls_client_mtls_ctx_new_ex(const char *ca_pem,
                                                 const char *cert_pem,
                                                 const char *key_pem,
                                                 int dev_id)
{
    WOLFSSL_CTX *wctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!wctx) return NULL;

    wolfSSL_CTX_SetDevId(wctx, dev_id);

    if (wolfSSL_CTX_load_verify_locations(wctx, ca_pem, NULL) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx); return NULL;
    }
    if (wolfSSL_CTX_use_certificate_file(wctx, cert_pem,
                                          WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx); return NULL;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(wctx, key_pem,
                                         WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(wctx); return NULL;
    }

    mik_tls_ctx_t *c = malloc(sizeof(*c));
    if (!c) { wolfSSL_CTX_free(wctx); return NULL; }
    c->ctx = wctx;
    return c;
}

mik_tls_ctx_t *mik_tls_client_mtls_ctx_new(const char *ca_pem,
                                             const char *cert_pem,
                                             const char *key_pem)
{
    return mik_tls_client_mtls_ctx_new_ex(ca_pem, cert_pem, key_pem, MIK_DEV_ID);
}

/* ------------------------------------------------------------------ */
/* Backend client contexts (bridge mode, MIK_DEV_ID_BACKEND)           */
/* ------------------------------------------------------------------ */

mik_tls_ctx_t *mik_tls_backend_client_ctx_new(const char *ca_pem)
{
    return mik_tls_client_ctx_new_ex(ca_pem, MIK_DEV_ID_BACKEND);
}

mik_tls_ctx_t *mik_tls_backend_client_mtls_ctx_new(const char *ca_pem,
                                                      const char *cert_pem,
                                                      const char *key_pem)
{
    return mik_tls_client_mtls_ctx_new_ex(ca_pem, cert_pem, key_pem, MIK_DEV_ID_BACKEND);
}

/* ------------------------------------------------------------------ */
/* Peer info                                                           */
/* ------------------------------------------------------------------ */

int mik_tls_peer_cn(mik_tls_t *tls, char *buf, size_t bufsz)
{
    if (!tls) return -1;

    WOLFSSL_X509 *peer = wolfSSL_get_peer_certificate(tls->ssl);
    if (!peer) return -1;

    /* Use wolfSSL native API (doesn't need opensslextra) */
    char *cn = wolfSSL_X509_get_subjectCN(peer);
    if (!cn) return -1;

    size_t len = strlen(cn);
    if (len >= bufsz) len = bufsz - 1;
    memcpy(buf, cn, len);
    buf[len] = '\0';
    return 0;
}

void mik_tls_keep_arrays(mik_tls_t *tls)
{
    if (tls) wolfSSL_KeepArrays(tls->ssl);
}

int mik_tls_get_fd(mik_tls_t *tls)
{
    if (!tls) return -1;
    return wolfSSL_get_fd(tls->ssl);
}

int mik_tls_pending(mik_tls_t *tls)
{
    if (!tls) return 0;
    return wolfSSL_pending(tls->ssl);
}
