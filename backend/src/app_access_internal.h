#pragma once
// ─── EndoriumFort — internal header of the direct web access sources ───
// Shared by app_access.cc (tickets, gate session check) and
// app_access_admin.cc (domain, DNS check, certificate, nginx state). Not a
// public API (see routes.h for that).

#include <string>

namespace app_access_detail {

// The gate's shared secret (ENDORIUMFORT_APPGATE_SECRET or _FILE).
std::string appgate_secret();
// The applications domain, lower case, no trailing dot ("" = off). From
// Administration › Application access when set there, else the environment.
std::string apps_domain();

// Where the bastion keeps the applications certificate
// (ENDORIUMFORT_APPS_STATE_DIR, default "apps" under the working directory).
std::string apps_state_dir();

// Installs a certificate (PEM chain) and its private key for the applications
// domain: the key must match, the certificate must cover *.<domain> and not
// be expired. Written atomically (key 0600); the entrypoint picks it up.
// `source` is "imported" or "acme". On refusal returns false with an HTTP
// status (400/409/413/500) and a message.
bool install_app_certificate(const std::string &cert_pem,
                             const std::string &key_pem,
                             const std::string &source, int &status,
                             std::string &error,
                             std::string *not_after = nullptr);

// Where the certificate nginx serves for applications came from ("imported",
// "acme", or "console" when none is installed) and how many days it has left
// (INT_MIN when there is no readable certificate).
std::string app_certificate_source();
int app_certificate_days_left(const std::string &domain);

}  // namespace app_access_detail
