/**
 * @file ipc_server.h
 * @brief IPC Unix socket server for mikgost-ctl web panel integration.
 *
 * Protocol: length-prefixed JSON over Unix domain socket.
 *   Request:  [4 bytes uint32_t BE length][JSON command]
 *   Response: [4 bytes uint32_t BE length][JSON response]
 *
 * Commands:
 *   {"cmd":"ping"}                          → {"ok":true}
 *   {"cmd":"status"}                        → full gateway status JSON
 *   {"cmd":"connections"}                   → active connection list
 *   {"cmd":"set_profile","name":"..."}      → switch crypto profile
 *   {"cmd":"set_kem","name":"..."}          → switch KEM
 *   {"cmd":"set_cipher","name":"..."}       → switch cipher
 *   {"cmd":"set_hash","name":"..."}         → switch hash
 *   {"cmd":"reload"}                        → trigger config reload
 *   {"cmd":"vpn_peers"}                    → list connected VPN peers
 *   {"cmd":"vpn_status"}                   → VPN subsystem status
 */

#ifndef MIK_IPC_SERVER_H
#define MIK_IPC_SERVER_H

/* Forward declaration — avoids circular include */
struct mik_server;

/** Opaque IPC server handle. */
typedef struct mik_ipc mik_ipc_t;

/**
 * @brief Create IPC server: bind Unix socket, listen.
 * @param sock_path  Unix socket path (e.g. /run/mik-gost/ctl.sock).
 * @param srv        Parent gateway server (for querying state).
 * @param vpn        VPN subsystem handle (may be NULL if VPN disabled).
 * @return IPC handle, or NULL on error.
 */
mik_ipc_t *mik_ipc_create(const char *sock_path, struct mik_server *srv,
                            void *vpn);

/**
 * @brief Get the listen fd for inclusion in select() fd_set.
 * @return fd >= 0, or -1 if IPC is not active.
 */
int mik_ipc_fd(const mik_ipc_t *ipc);

/**
 * @brief Handle activity on the IPC socket (accept + dispatch).
 *
 * Call this when select() indicates the IPC fd is readable.
 * Handles one client connection synchronously (short-lived).
 */
void mik_ipc_handle(mik_ipc_t *ipc);

/**
 * @brief Set VPN subsystem handle (may be called after create).
 */
void mik_ipc_set_vpn(mik_ipc_t *ipc, void *vpn);

/**
 * @brief Destroy IPC server: close socket, unlink path.
 */
void mik_ipc_destroy(mik_ipc_t *ipc);

#endif /* MIK_IPC_SERVER_H */
