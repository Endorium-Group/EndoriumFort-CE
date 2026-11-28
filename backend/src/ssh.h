#pragma once
// ─── EndoriumFort — SSH proxy (libssh2) ─────────────────────────────────
// TCP socket helpers, SSH connect/disconnect, and the /api/ws/ssh route.

#include <string>

#include "models.h"
#include "security_middleware.h"

struct AppContext;

#ifdef ENDORIUMFORT_SSH_ENABLED
#ifndef _WIN32

int open_tcp_socket(const std::string &host, int port, std::string &error);

// `socket_fd` >= 0: an already connected socket to use (one through a relay,
// #160), owned by the connection from then on; otherwise the target is
// dialed directly.
bool ssh_connect(SshConnection &connection, const Session &session,
                 const std::string &password, int cols, int rows,
                 std::string &error, int socket_fd = -1);

void ssh_disconnect(SshConnection &connection);

#endif
#endif

// Registers /api/ws/ssh WebSocket route (or 501 stub on unsupported platforms).
void register_ssh_routes(CrowApp &app, AppContext &ctx);

// File transfer (SFTP, SCP fallback) on an SSH session's target, from the
// session page: /api/sessions/<id>/files[/download|/upload] (ssh_transfer.cc).
void register_ssh_transfer_routes(CrowApp &app, AppContext &ctx);
