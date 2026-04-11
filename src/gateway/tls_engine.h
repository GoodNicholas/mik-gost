/**
 * @file tls_engine.h
 * @brief TLS 1.3 engine wrapping wolfSSL with L3 provider integration.
 *
 * Provides minimal server/client TLS 1.3 session objects:
 *   - Server: loads certificate + private key, accepts connections
 *   - Client: loads CA cert, connects with ML-KEM-768 or X25519 key exchange
 *   - Both: cipher interception via CryptoDevCb (uses L3 profile's cipher)
 *
 * Lifecycle:
 * @code
 *   mik_tls_engine_init(profile);            // wolfSSL_Init + crypto_cb
 *
 *   mik_tls_ctx_t *srv = mik_tls_server_ctx_new("server.pem","server.key","ca.pem");
 *   mik_tls_ctx_t *cli = mik_tls_client_ctx_new("ca.pem");
 *
 *   // create socketpair / accept fd
 *   mik_tls_t *s = mik_tls_new(srv, server_fd);
 *   mik_tls_t *c = mik_tls_new(cli, client_fd);
 *
 *   mik_tls_accept(s);   // server handshake
 *   mik_tls_connect(c);  // client handshake
 *
 *   mik_tls_write(c, buf, len);
 *   mik_tls_read (s, buf, sizeof(buf));
 *
 *   mik_tls_free(s);   mik_tls_free(c);
 *   mik_tls_ctx_free(srv); mik_tls_ctx_free(cli);
 *   mik_tls_engine_cleanup();
 * @endcode
 */

#ifndef MIK_TLS_ENGINE_H
#define MIK_TLS_ENGINE_H

#include "../../include/provider.h"
#include <stddef.h>

/** Opaque TLS context (holds WOLFSSL_CTX). */
typedef struct mik_tls_ctx mik_tls_ctx_t;

/** Opaque TLS session (holds WOLFSSL). */
typedef struct mik_tls mik_tls_t;

/**
 * @brief Initialise wolfSSL and register the L3 cipher via CryptoDevCb.
 *
 * Must be called once before any other mik_tls_* function.
 * profile->cipher is used for all AES-GCM record-layer operations.
 *
 * @return 0 on success, -1 on wolfSSL initialisation error.
 */
int mik_tls_engine_init(const crypto_profile_t *profile);

/**
 * @brief Cleanup: unregister CryptoDevCb and call wolfSSL_Cleanup().
 */
void mik_tls_engine_cleanup(void);

/**
 * @brief Create a TLS server context.
 *
 * @param cert_pem  Path to server certificate (PEM).
 * @param key_pem   Path to server private key (PEM, unencrypted).
 * @param ca_pem    Path to CA certificate for client verification (may be NULL).
 * @return New context, or NULL on error.
 */
mik_tls_ctx_t *mik_tls_server_ctx_new(const char *cert_pem,
                                       const char *key_pem,
                                       const char *ca_pem);

/**
 * @brief Create a TLS client context.
 *
 * @param ca_pem  Path to CA certificate for server verification.
 * @return New context, or NULL on error.
 */
mik_tls_ctx_t *mik_tls_client_ctx_new(const char *ca_pem);

/** Free a TLS context and all associated resources. */
void mik_tls_ctx_free(mik_tls_ctx_t *ctx);

/**
 * @brief Wrap a connected socket in a TLS session.
 *
 * @param ctx   Server or client context.
 * @param fd    Connected TCP socket file descriptor.
 * @return New TLS session, or NULL on error.
 */
mik_tls_t *mik_tls_new(mik_tls_ctx_t *ctx, int fd);

/** Free a TLS session (does NOT close the underlying fd). */
void mik_tls_free(mik_tls_t *tls);

/**
 * @brief Perform TLS server handshake.
 * @return 0 on success, -1 on error.
 */
int mik_tls_accept(mik_tls_t *tls);

/**
 * @brief Perform TLS client handshake.
 * @return 0 on success, -1 on error.
 */
int mik_tls_connect(mik_tls_t *tls);

/**
 * @brief Write plaintext application data.
 * @return bytes written on success, -1 on error.
 */
int mik_tls_write(mik_tls_t *tls, const void *buf, size_t len);

/**
 * @brief Read plaintext application data.
 * @return bytes read on success, -1 on error.
 */
int mik_tls_read(mik_tls_t *tls, void *buf, size_t len);

/**
 * @brief Trigger TLS 1.3 KeyUpdate (rekey) on an active session.
 *
 * Sends a KeyUpdate message; the peer responds automatically.
 * After this call, both sides use fresh traffic keys.
 *
 * @return 0 on success, -1 on error.
 */
int mik_tls_rekey(mik_tls_t *tls);

/**
 * @brief Return human-readable description of last wolfSSL error.
 * Valid until the next mik_tls_* call on any session.
 */
const char *mik_tls_error_str(mik_tls_t *tls);

/* ------------------------------------------------------------------ */
/* mTLS (Mutual TLS) support                                           */
/* ------------------------------------------------------------------ */

/**
 * @brief Create a TLS server context with mandatory client authentication.
 *
 * Like mik_tls_server_ctx_new, but also requires clients to present
 * a valid certificate signed by the given CA.
 *
 * @param cert_pem  Server certificate PEM path.
 * @param key_pem   Server private key PEM path.
 * @param ca_pem    CA certificate for verifying clients.
 * @param crl_pem   CRL PEM path (NULL to skip revocation checks).
 * @return New context, or NULL on error.
 */
mik_tls_ctx_t *mik_tls_mtls_ctx_new(const char *cert_pem,
                                      const char *key_pem,
                                      const char *ca_pem,
                                      const char *crl_pem);

/**
 * @brief Create a TLS client context with client certificate.
 *
 * @param ca_pem    CA cert for verifying the server.
 * @param cert_pem  Client certificate PEM path.
 * @param key_pem   Client private key PEM path.
 * @return New context, or NULL on error.
 */
mik_tls_ctx_t *mik_tls_client_mtls_ctx_new(const char *ca_pem,
                                             const char *cert_pem,
                                             const char *key_pem);

/**
 * @brief Get peer certificate common name (CN) after handshake.
 * @param buf   Output buffer.
 * @param bufsz Buffer size.
 * @return 0 on success, -1 if no peer cert or CN not found.
 */
int mik_tls_peer_cn(mik_tls_t *tls, char *buf, size_t bufsz);

/**
 * @brief Create a TLS client context bound to the BACKEND crypto device.
 *
 * Used in bridge mode: backend uses MIK_DEV_ID_BACKEND (different profile
 * from frontend). Call mik_crypto_cb_register_backend() first.
 */
mik_tls_ctx_t *mik_tls_backend_client_ctx_new(const char *ca_pem);

/**
 * @brief Create a backend mTLS client context (bridge + mTLS).
 */
mik_tls_ctx_t *mik_tls_backend_client_mtls_ctx_new(const char *ca_pem,
                                                      const char *cert_pem,
                                                      const char *key_pem);

/**
 * @brief Keep TLS arrays for post-handshake operations.
 *
 * Must be called BEFORE the handshake (accept/connect) if the caller
 * needs wolfSSL_export_keying_material() afterwards. Without this,
 * wolfSSL frees the exporter master secret after handshake.
 */
void mik_tls_keep_arrays(mik_tls_t *tls);

/**
 * @brief Get underlying socket fd from TLS session.
 */
int mik_tls_get_fd(mik_tls_t *tls);

/**
 * @brief Check if TLS session has buffered data ready for reading.
 * @return Number of buffered bytes, or 0 if none.
 */
int mik_tls_pending(mik_tls_t *tls);

/* ------------------------------------------------------------------ */
/* Extended context creation (explicit devId for routing engine)        */
/* ------------------------------------------------------------------ */

/** Create server TLS context with explicit devId. */
mik_tls_ctx_t *mik_tls_server_ctx_new_ex(const char *cert_pem,
                                           const char *key_pem,
                                           const char *ca_pem,
                                           int dev_id);

/** Create mTLS server context with explicit devId. */
mik_tls_ctx_t *mik_tls_mtls_ctx_new_ex(const char *cert_pem,
                                          const char *key_pem,
                                          const char *ca_pem,
                                          const char *crl_pem,
                                          int dev_id);

/** Create client TLS context with explicit devId. */
mik_tls_ctx_t *mik_tls_client_ctx_new_ex(const char *ca_pem, int dev_id);

/** Create mTLS client context with explicit devId. */
mik_tls_ctx_t *mik_tls_client_mtls_ctx_new_ex(const char *ca_pem,
                                                 const char *cert_pem,
                                                 const char *key_pem,
                                                 int dev_id);

#endif /* MIK_TLS_ENGINE_H */
