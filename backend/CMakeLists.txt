cmake_minimum_required(VERSION 3.16)
project(endoriumfort_backend LANGUAGES CXX)

include(CTest)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

FetchContent_Declare(
  asio
  GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
  GIT_TAG asio-1-30-2
)

FetchContent_Declare(
  crow
  GIT_REPOSITORY https://github.com/CrowCpp/Crow.git
  GIT_TAG v1.3.5
)

FetchContent_MakeAvailable(asio)
set(ASIO_INCLUDE_DIR "${asio_SOURCE_DIR}/asio/include" CACHE PATH "" FORCE)
FetchContent_MakeAvailable(crow)

find_package(Threads REQUIRED)
find_package(SQLite3 REQUIRED)
find_package(OpenSSL REQUIRED)

# ── libssh2 (SSH proxy, SFTP transfer, vault rotation) ──
# ENDORIUMFORT_LIBSSH2_TARGET ends up as the target to link, or empty when SSH
# support is disabled. Resolution order:
#   1. the bundled copy in lib/vendor/libssh2 (see lib/vendor/README.md), built
#      statically against the same OpenSSL as the backend (default);
#   2. a system libssh2 (find_package, then pkg-config).
# -DENDORIUMFORT_VENDORED_LIBSSH2=OFF forces the system copy (distro packaging).
option(ENDORIUMFORT_VENDORED_LIBSSH2
  "Build the bundled libssh2 from lib/vendor/libssh2" ON)
set(ENDORIUMFORT_LIBSSH2_TARGET "")
set(_ef_vendored_libssh2 "${CMAKE_CURRENT_SOURCE_DIR}/lib/vendor/libssh2")

# Function scope keeps the settings below from leaking into the rest of the
# build (BUILD_TESTING in particular is ours). The policy defaults make
# libssh2's option()/set(CACHE) honor these values: its
# cmake_minimum_required(3.7) would otherwise reset CMP0077/CMP0126 to OLD.
function(_ef_add_vendored_libssh2 dir)
  set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
  set(CMAKE_POLICY_DEFAULT_CMP0126 NEW)
  set(BUILD_SHARED_LIBS OFF)
  set(BUILD_STATIC_LIBS ON)
  set(BUILD_EXAMPLES OFF)
  set(BUILD_TESTING OFF)
  set(CRYPTO_BACKEND OpenSSL)
  set(ENABLE_ZLIB_COMPRESSION OFF)
  set(ENABLE_DEBUG_LOGGING OFF)  # the trace can contain protocol secrets
  # EXCLUDE_FROM_ALL: only what the backend links is built; nothing of
  # libssh2 (headers, man pages) is installed into our packages.
  add_subdirectory("${dir}" "${CMAKE_CURRENT_BINARY_DIR}/libssh2" EXCLUDE_FROM_ALL)
endfunction()

if (ENDORIUMFORT_VENDORED_LIBSSH2 AND EXISTS "${_ef_vendored_libssh2}/CMakeLists.txt")
  _ef_add_vendored_libssh2("${_ef_vendored_libssh2}")
  set(ENDORIUMFORT_LIBSSH2_TARGET libssh2::libssh2)
  message(STATUS "libssh2: bundled copy (lib/vendor/libssh2)")
else()
  find_package(LibSSH2 QUIET)
  if (LibSSH2_FOUND)
    set(ENDORIUMFORT_LIBSSH2_TARGET LibSSH2::LibSSH2)
  else()
    find_package(PkgConfig QUIET)
    if (PkgConfig_FOUND)
      pkg_check_modules(LIBSSH2 QUIET IMPORTED_TARGET libssh2)
    endif()
    if (TARGET PkgConfig::LIBSSH2)
      set(ENDORIUMFORT_LIBSSH2_TARGET PkgConfig::LIBSSH2)
    endif()
  endif()
  if (ENDORIUMFORT_LIBSSH2_TARGET)
    message(STATUS "libssh2: system copy (${ENDORIUMFORT_LIBSSH2_TARGET})")
  endif()
endif()

# Links libssh2 into <tgt> and turns the SSH code paths on. Test targets that
# compile ssh-dependent sources (models.h, app_context.h) call it too, so the
# struct layouts match the backend.
function(endoriumfort_enable_ssh tgt)
  if (ENDORIUMFORT_LIBSSH2_TARGET)
    target_link_libraries(${tgt} PRIVATE ${ENDORIUMFORT_LIBSSH2_TARGET})
    target_compile_definitions(${tgt} PRIVATE ENDORIUMFORT_SSH_ENABLED)
  endif()
endfunction()

# Version is now managed by build-all.sh/ps1 (change-detection based).
# Manual fallback: increment on every build if version.h is missing.
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h")
  add_custom_target(increment_version
      COMMAND ${CMAKE_COMMAND} -DVERSION_FILE=${CMAKE_CURRENT_SOURCE_DIR}/VERSION -DVERSION_HEADER_FILE=${CMAKE_CURRENT_SOURCE_DIR}/src/version.h -P ${CMAKE_CURRENT_SOURCE_DIR}/scripts/increment_version.cmake
      COMMENT "Generating version.h (first build)..."
  )
else()
  add_custom_target(increment_version
      COMMENT "Version managed by build-all.sh — skipping auto-increment."
  )
endif()

# ── Database seam ───────────────────────────────────────────────────────────
# One small library so every target shares the same backend selection, and so
# adding a backend never means editing five source lists. SQLite is always
# built in (default store, air-gap friendly); PostgreSQL is opt-in for
# production deployments and is selected at RUNTIME from the DSN.
option(ENDORIUMFORT_POSTGRES "Build the PostgreSQL database backend" OFF)

set(EF_DB_SOURCES src/database.cc src/db_sqlite.cc)
if (ENDORIUMFORT_POSTGRES)
  list(APPEND EF_DB_SOURCES src/db_postgres.cc)
endif()

add_library(endoriumfort_db STATIC ${EF_DB_SOURCES})
target_include_directories(endoriumfort_db PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(endoriumfort_db PUBLIC SQLite::SQLite3)

if (ENDORIUMFORT_POSTGRES)
  find_package(PostgreSQL REQUIRED)
  target_link_libraries(endoriumfort_db PUBLIC PostgreSQL::PostgreSQL)
  target_compile_definitions(endoriumfort_db PUBLIC ENDORIUMFORT_POSTGRES)
  message(STATUS "EndoriumFort: PostgreSQL backend enabled")
endif()

# ── Core (Community edition) sources — no premium code ──
# Remote Browser Isolation: the WebSocket routes and the Chromium / CDP engine.
set(ENDORIUMFORT_RBI_SRCS
  src/rbi.cc
  src/rbi_engine.cc
  src/rbi_files.cc
  src/rbi_drive.cc
)

# HTTP reverse proxy (http_proxy.h): the raw client and the request handling.
set(ENDORIUMFORT_HTTP_PROXY_SRCS
  src/http_proxy.cc
  src/http_proxy_client.cc
)

# Runtime integration settings (settings.h): the store and the key catalog.
set(ENDORIUMFORT_SETTINGS_SRCS
  src/settings.cc
  src/settings_catalog.cc
)

# AppContext implementation, one file per domain (src/context/). Test targets
# that need the context list the same sources through this variable.
set(ENDORIUMFORT_CONTEXT_SRCS
  src/context/app_context_auth_sessions.cc
  src/context/app_context_rate_limit.cc
  src/context/app_context_ssrf_guard.cc
  src/context/app_context_lifecycle.cc
  src/context/app_context_audit.cc
  src/context/app_context_devices.cc
  src/context/app_context_api_tokens.cc
  src/context/app_context_known_devices.cc
  src/context/app_context_sessions.cc
  src/context/app_context_resources.cc
  src/context/app_context_users.cc
  src/context/app_context_permissions.cc
  src/context/app_context_mfa.cc
  src/context/app_context_recordings.cc
  src/context/app_context_governance.cc
)

# Route handlers, one file per API domain (src/routes/). Test targets that
# exercise the routes list the same sources through this variable.
set(ENDORIUMFORT_ROUTES_SRCS
  src/jumphost.cc
  src/routes/routes_helpers.cc
  src/routes/health_routes.cc
  src/routes/auth_routes.cc
  src/routes/totp_routes.cc
  src/routes/device_routes.cc
  src/routes/known_device_routes.cc
  src/routes/user_routes.cc
  src/routes/resource_routes.cc
  src/routes/session_routes.cc
  src/routes/session_policy.cc
  src/routes/audit_routes.cc
  src/routes/report_routes.cc
  src/routes/stats_routes.cc
)

add_executable(endoriumfort_backend
  src/main.cc
  ${ENDORIUMFORT_CONTEXT_SRCS}
  ${ENDORIUMFORT_HTTP_PROXY_SRCS}
  src/scim_query.cc
  src/audit_query.cc
  src/reporting.cc
  ${ENDORIUMFORT_ROUTES_SRCS}
  src/route_common.cc
  ${ENDORIUMFORT_SETTINGS_SRCS}
  src/settings_routes.cc
  src/ssh_guard.cc
  src/ssh_guard_routes.cc
  src/api_token_routes.cc
  src/metrics_routes.cc
  src/iam_common.cc
  src/license.cc
  src/ssh.cc
  src/ssh_transfer.cc
  ${ENDORIUMFORT_RBI_SRCS}
  src/fileshare.cc
  src/app_access.cc
  src/app_access_admin.cc
  src/session_recording.cc
)

add_dependencies(endoriumfort_backend increment_version)

target_include_directories(endoriumfort_backend
  PRIVATE
    ${crow_SOURCE_DIR}/include
    ${asio_SOURCE_DIR}/asio/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_definitions(endoriumfort_backend
  PRIVATE ASIO_STANDALONE
)

# Dev/local builds may embed the non-production dev license issuer key so that
# scripts/gen-dev-license.sh tokens validate. NEVER enable for release images.
option(ENDORIUMFORT_LICENSE_DEV_KEY "Embed the dev license issuer public key" OFF)
if (ENDORIUMFORT_LICENSE_DEV_KEY)
  target_compile_definitions(endoriumfort_backend PRIVATE ENDORIUMFORT_LICENSE_DEV_KEY)
endif()

# A developer machine may embed its own test issuer (see backend/build-wsl.sh):
# set the kid and both public keys (base64url SPKI DER). NEVER for release images.
set(ENDORIUMFORT_LICENSE_LOCAL_KID "" CACHE STRING "Machine-local test license issuer kid")
set(ENDORIUMFORT_LICENSE_LOCAL_ED25519 "" CACHE STRING "Its Ed25519 public key (base64url SPKI DER)")
set(ENDORIUMFORT_LICENSE_LOCAL_MLDSA "" CACHE STRING "Its ML-DSA-65 public key (base64url SPKI DER)")
# Environment fallback (set by mise from keys/dev/license-dev.env, see
# scripts/gen-dev-license.sh): each developer uses their own issuer without
# editing license.h. An explicit -D value wins.
foreach(_v KID ED25519 MLDSA)
  if (NOT ENDORIUMFORT_LICENSE_LOCAL_${_v} AND DEFINED ENV{ENDORIUMFORT_LICENSE_LOCAL_${_v}})
    set(ENDORIUMFORT_LICENSE_LOCAL_${_v} "$ENV{ENDORIUMFORT_LICENSE_LOCAL_${_v}}" CACHE STRING "" FORCE)
  endif()
endforeach()
if (ENDORIUMFORT_LICENSE_LOCAL_KID)
  target_compile_definitions(endoriumfort_backend PRIVATE
    ENDORIUMFORT_LICENSE_LOCAL_KID="${ENDORIUMFORT_LICENSE_LOCAL_KID}"
    ENDORIUMFORT_LICENSE_LOCAL_ED25519="${ENDORIUMFORT_LICENSE_LOCAL_ED25519}"
    ENDORIUMFORT_LICENSE_LOCAL_MLDSA="${ENDORIUMFORT_LICENSE_LOCAL_MLDSA}")
endif()

# Production release builds embed the prod issuer public key (once populated in
# backend/src/license.h issuer_keys()). Off by default so dev/CI builds fail-safe.
option(ENDORIUMFORT_LICENSE_PROD_KEY "Embed the production license issuer public key" OFF)
if (ENDORIUMFORT_LICENSE_PROD_KEY)
  target_compile_definitions(endoriumfort_backend PRIVATE ENDORIUMFORT_LICENSE_PROD_KEY)
endif()

# Open-core edition switch. ON = Enterprise (compile pro/ premium modules).
# OFF = Community (premium code physically absent; a no-op stub is linked).
# Default is auto-detected from the presence of the pro/ overlay, so the public
# Community repo (no pro/) builds CE and the private repo builds EE without any
# flag. Override explicitly with -DENDORIUMFORT_PRO=ON/OFF when needed.
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/pro/pro_features.cc")
  set(_ef_pro_default ON)
else()
  set(_ef_pro_default OFF)
endif()
option(ENDORIUMFORT_PRO "Build the Enterprise edition (include pro/ modules)" ${_ef_pro_default})
if (ENDORIUMFORT_PRO)
  # Premium modules that are split over several files (each list is also used
  # by the test targets that exercise them).
  set(ENDORIUMFORT_PRO_TUNNEL_SRCS
    src/pro/tunnel.cc
    src/pro/tunnel_support.cc
    src/pro/tunnel_ticket_routes.cc
    src/pro/tunnel_ws_routes.cc
  )
  set(ENDORIUMFORT_PRO_ENTERPRISE_SRCS
    src/pro/enterprise.cc
    src/pro/enterprise_support.cc
    src/pro/enterprise_sso.cc
    src/pro/enterprise_scim.cc
    src/pro/enterprise_integrations.cc
  )
  set(ENDORIUMFORT_PRO_SIEM_SRCS
    src/pro/siem.cc
    src/pro/siem_format.cc
  )
  # ACME DNS-01 for the applications domain (#133): client, DNS providers,
  # routes + renewal. POSIX sockets and the resolver: not on Windows.
  set(ENDORIUMFORT_PRO_ACME_SRCS
    src/pro/acme_client.cc
    src/pro/acme_dns.cc
    src/pro/acme_routes.cc
  )
  # Relay (#114): control plane, outbound link route + dial seam, and the
  # transport-agnostic stream multiplexer (relay_link.cc, unit-tested).
  set(ENDORIUMFORT_PRO_RELAY_SRCS
    src/pro/relay.cc
    src/pro/relay_tunnel.cc
    src/pro/relay_proxy.cc
    src/pro/relay_store.cc
    src/pro/relay_enroll.cc
    src/pro/relay_link.cc
  )
  # ITDR (#75): rules, playbooks and admin routes (itdr.cc), persisted journal
  # reader and aggregates (itdr_journal.cc, #203); shared header itdr_internal.h.
  set(ENDORIUMFORT_PRO_ITDR_SRCS
    src/pro/itdr.cc
    src/pro/itdr_journal.cc
  )
  target_sources(endoriumfort_backend PRIVATE
    src/pro/pro_features.cc
    src/pro/cluster.cc
    ${ENDORIUMFORT_PRO_RELAY_SRCS}
    src/pro/rdp.cc
    src/pro/vnc.cc
    ${ENDORIUMFORT_PRO_TUNNEL_SRCS}
    src/pro/recording.cc
    src/pro/access_governance.cc
    ${ENDORIUMFORT_PRO_ENTERPRISE_SRCS}
    ${ENDORIUMFORT_PRO_SIEM_SRCS}
    src/pro/security_center.cc
    src/pro/governance.cc
    src/pro/session_premium.cc
    src/pro/scheduler.cc
    src/pro/vault_rotation.cc
    src/pro/vault_dynamic.cc
    ${ENDORIUMFORT_PRO_ITDR_SRCS}
    src/pro/k8s.cc
    src/pro/branding.cc
    src/pro/rbi_recording.cc
    src/pro/rbi_transfer.cc
    src/pro/push.cc
    src/pro/db_proxy.cc
    src/pro/db_dynamic.cc
    src/pro/db_guard.cc
    src/pro/db_guard_sql.cc
    src/pro/db_guard_routes.cc
    src/pro/fileshare_dav.cc
    src/pro/fileshare_evidence.cc
    src/pro/evidence.cc
    src/pro/fileshare_view.cc
    src/pro/fileshare_versions.cc
    src/pro/office_anomaly.cc
    src/pro/web_autologin.cc
    src/pro/web_dlp.cc
    src/pro/recording_search.cc
  )
  if (NOT WIN32)
    target_sources(endoriumfort_backend PRIVATE ${ENDORIUMFORT_PRO_ACME_SRCS})
    target_link_libraries(endoriumfort_backend PRIVATE resolv)
  endif()
  target_compile_definitions(endoriumfort_backend PRIVATE ENDORIUMFORT_PRO)
  # forkpty(3) for the Kubernetes exec PTY bridge (Linux: libutil).
  if (NOT WIN32)
    target_link_libraries(endoriumfort_backend PRIVATE util)
  endif()
else()
  target_sources(endoriumfort_backend PRIVATE src/pro_stub.cc)
endif()

target_link_libraries(endoriumfort_backend PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto)

if (ENDORIUMFORT_LIBSSH2_TARGET)
  endoriumfort_enable_ssh(endoriumfort_backend)
else()
  message(WARNING "LibSSH2 not found: SSH proxy disabled")
endif()

if (WIN32)
  target_link_libraries(endoriumfort_backend PRIVATE ws2_32 mswsock)
endif()

# Dev/test stand-in for the RBI "tiles" engine helper (no CEF needed). Point
# ENDORIUMFORT_RBI_HELPER at it and set ENDORIUMFORT_RBI_ENGINE=tiles to exercise
# the homemade dirty-rect transport end-to-end. Not shipped in the image — and the
# Docker backend-build stage does not copy backend/tools/, so guard on the source
# being present (mirrors the pro/ block) to keep `cmake` generate happy there.
if (NOT WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/rbi_stub_helper.cc")
  add_executable(endoriumfort_rbi_stub tools/rbi_stub_helper.cc)
  find_package(Threads REQUIRED)
  target_link_libraries(endoriumfort_rbi_stub PRIVATE Threads::Threads)
endif()

if (BUILD_TESTING)
  add_executable(endoriumfort_backend_tests
    tests/utils_test.cc
  )

  add_executable(endoriumfort_backend_jumphost_tests
    tests/jumphost_test.cc
    src/jumphost.cc
  )
  target_include_directories(endoriumfort_backend_jumphost_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  find_package(Threads REQUIRED)
  target_link_libraries(endoriumfort_backend_jumphost_tests PRIVATE Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_jumphost_tests PRIVATE ws2_32)
  endif()

  add_executable(endoriumfort_backend_auth_mfa_tests
    tests/auth_mfa_test.cc
  )

  add_executable(endoriumfort_backend_runtime_config_tests
    tests/runtime_config_test.cc
  )

  add_executable(endoriumfort_backend_scim_query_tests
    tests/scim_query_test.cc
    src/scim_query.cc
  )

  add_executable(endoriumfort_backend_audit_query_tests
    tests/audit_query_test.cc
    src/audit_query.cc
  )

  add_executable(endoriumfort_backend_reporting_tests
    tests/reporting_test.cc
    src/reporting.cc
    src/audit_query.cc
  )

  add_executable(endoriumfort_backend_settings_tests
    tests/settings_test.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    src/route_common.cc
    src/iam_common.cc
    src/license.cc
  )

  add_executable(endoriumfort_backend_ssh_guard_tests
    tests/ssh_guard_test.cc
    src/ssh_guard.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    src/route_common.cc
    src/iam_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/license.cc
  )

  add_executable(endoriumfort_backend_device_tests
    tests/device_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )

  add_executable(endoriumfort_backend_api_tokens_tests
    tests/api_tokens_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )

  if (ENDORIUMFORT_PRO)  # premium-dependent test targets (need src/pro/)
  add_executable(endoriumfort_backend_scim_routes_tests
    tests/scim_routes_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    ${ENDORIUMFORT_ROUTES_SRCS}
    src/reporting.cc  # the route sources serve /api/reports
    src/fileshare.cc  # the route sources call fileshare_purge_space()
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    src/pro/cluster.cc
    src/pro/vnc.cc
    ${ENDORIUMFORT_PRO_ENTERPRISE_SRCS}
    ${ENDORIUMFORT_PRO_SIEM_SRCS}
  )

  add_executable(endoriumfort_backend_security_alerts_tests
    tests/security_alerts_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    ${ENDORIUMFORT_ROUTES_SRCS}
    src/reporting.cc  # the route sources serve /api/reports
    src/fileshare.cc  # the route sources call fileshare_purge_space()
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    src/pro/security_center.cc
  )

  add_executable(endoriumfort_backend_siem_tests
    tests/siem_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    ${ENDORIUMFORT_PRO_SIEM_SRCS}
  )

  add_executable(endoriumfort_backend_vault_gen_tests
    tests/vault_gen_test.cc
  )

  add_executable(endoriumfort_backend_itdr_geo_tests
    tests/itdr_geo_test.cc
  )
  endif()

  add_executable(endoriumfort_backend_license_tests
    tests/license_test.cc
  )

  target_include_directories(endoriumfort_backend_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_auth_mfa_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_runtime_config_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_scim_query_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_settings_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_ssh_guard_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_device_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_include_directories(endoriumfort_backend_api_tokens_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  if (ENDORIUMFORT_PRO)  # pro test include dirs
  target_include_directories(endoriumfort_backend_scim_routes_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_siem_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_security_alerts_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_vault_gen_tests
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_include_directories(endoriumfort_backend_itdr_geo_tests
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  endif()

  target_include_directories(endoriumfort_backend_license_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_compile_definitions(endoriumfort_backend_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_auth_mfa_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_runtime_config_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_scim_query_tests
    PRIVATE ASIO_STANDALONE
  )

  target_include_directories(endoriumfort_backend_audit_query_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_compile_definitions(endoriumfort_backend_audit_query_tests
    PRIVATE ASIO_STANDALONE
  )

  target_include_directories(endoriumfort_backend_reporting_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )

  target_compile_definitions(endoriumfort_backend_reporting_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_device_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_api_tokens_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_settings_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_ssh_guard_tests
    PRIVATE ASIO_STANDALONE
  )

  if (ENDORIUMFORT_PRO)  # pro test defs
  target_compile_definitions(endoriumfort_backend_scim_routes_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_security_alerts_tests
    PRIVATE ASIO_STANDALONE
  )

  target_compile_definitions(endoriumfort_backend_siem_tests
    PRIVATE ASIO_STANDALONE
  )
  endif()

  target_compile_definitions(endoriumfort_backend_license_tests
    PRIVATE ASIO_STANDALONE
  )

  target_link_libraries(endoriumfort_backend_tests PRIVATE OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_auth_mfa_tests PRIVATE OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_runtime_config_tests PRIVATE OpenSSL::Crypto endoriumfort_db)
  target_link_libraries(endoriumfort_backend_scim_query_tests PRIVATE OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_audit_query_tests PRIVATE OpenSSL::Crypto Threads::Threads)
  target_link_libraries(endoriumfort_backend_reporting_tests PRIVATE OpenSSL::Crypto Threads::Threads)
  target_link_libraries(endoriumfort_backend_device_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_api_tokens_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_settings_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  target_link_libraries(endoriumfort_backend_ssh_guard_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (ENDORIUMFORT_PRO)  # pro test libs
  target_link_libraries(endoriumfort_backend_scim_routes_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_security_alerts_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto)
  target_link_libraries(endoriumfort_backend_siem_tests PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  endif()
  target_link_libraries(endoriumfort_backend_license_tests PRIVATE OpenSSL::SSL OpenSSL::Crypto)

  if (ENDORIUMFORT_PRO)  # pro test ssh defs
  endoriumfort_enable_ssh(endoriumfort_backend_scim_routes_tests)
  endoriumfort_enable_ssh(endoriumfort_backend_security_alerts_tests)
  endif()

  if (ENDORIUMFORT_PRO)  # pro test win32
  if (WIN32)
    target_link_libraries(endoriumfort_backend_scim_routes_tests PRIVATE ws2_32 mswsock)
    target_link_libraries(endoriumfort_backend_security_alerts_tests PRIVATE ws2_32 mswsock)
  endif()
  endif()

  add_test(NAME backend_utils_test COMMAND endoriumfort_backend_tests)
  add_test(NAME backend_jumphost_test COMMAND endoriumfort_backend_jumphost_tests)
  add_test(NAME backend_auth_mfa_test COMMAND endoriumfort_backend_auth_mfa_tests)
  add_test(NAME backend_runtime_config_test COMMAND endoriumfort_backend_runtime_config_tests)
  add_test(NAME backend_scim_query_test COMMAND endoriumfort_backend_scim_query_tests)
  add_test(NAME backend_audit_query_test COMMAND endoriumfort_backend_audit_query_tests)
  add_test(NAME backend_reporting_test COMMAND endoriumfort_backend_reporting_tests)
  add_test(NAME backend_device_test COMMAND endoriumfort_backend_device_tests)
  add_test(NAME backend_api_tokens_test COMMAND endoriumfort_backend_api_tokens_tests)

  # Resource secrets survive a restart and an edit, with or without vault key.
  add_executable(endoriumfort_backend_resource_secret_tests
    tests/resource_secret_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )
  target_include_directories(endoriumfort_backend_resource_secret_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_resource_secret_tests
    PRIVATE ASIO_STANDALONE
  )
  target_link_libraries(endoriumfort_backend_resource_secret_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_resource_secret_tests PRIVATE ws2_32 mswsock)
  endif()
  add_test(NAME backend_resource_secret_test COMMAND endoriumfort_backend_resource_secret_tests)

  # Failed sign-ins: no block for a few typos, backoff from 10 failures.
  add_executable(endoriumfort_backend_login_backoff_tests
    tests/login_backoff_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )
  target_include_directories(endoriumfort_backend_login_backoff_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_login_backoff_tests
    PRIVATE ASIO_STANDALONE
  )
  target_link_libraries(endoriumfort_backend_login_backoff_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_login_backoff_tests PRIVATE ws2_32 mswsock)
  endif()
  add_test(NAME backend_login_backoff_test COMMAND endoriumfort_backend_login_backoff_tests)

  # Prometheus registry and exposition format (header-only, see src/metrics.h).
  add_executable(endoriumfort_backend_metrics_tests tests/metrics_test.cc)
  target_include_directories(endoriumfort_backend_metrics_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(endoriumfort_backend_metrics_tests PRIVATE Threads::Threads)
  add_test(NAME backend_metrics_test COMMAND endoriumfort_backend_metrics_tests)
  add_test(NAME backend_settings_test COMMAND endoriumfort_backend_settings_tests)
  add_test(NAME backend_ssh_guard_test COMMAND endoriumfort_backend_ssh_guard_tests)
  if (ENDORIUMFORT_PRO)  # pro tests
  add_test(NAME backend_scim_routes_test COMMAND endoriumfort_backend_scim_routes_tests)
  add_test(NAME backend_security_alerts_test COMMAND endoriumfort_backend_security_alerts_tests)
  add_test(NAME backend_siem_test COMMAND endoriumfort_backend_siem_tests)
  add_test(NAME backend_vault_gen_test COMMAND endoriumfort_backend_vault_gen_tests)
  add_test(NAME backend_itdr_geo_test COMMAND endoriumfort_backend_itdr_geo_tests)

  # Outbound relay stream multiplexer (#159): framing, flow control, half-close.
  add_executable(endoriumfort_backend_relay_link_tests
    tests/relay_link_test.cc
    src/pro/relay_link.cc
  )
  target_include_directories(endoriumfort_backend_relay_link_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(endoriumfort_backend_relay_link_tests PRIVATE Threads::Threads)
  add_test(NAME backend_relay_link_test COMMAND endoriumfort_backend_relay_link_tests)

  # Agent tunnels follow the session access policy (pro/tunnel_ticket_routes.cc, pro/tunnel_ws_routes.cc).
  add_executable(endoriumfort_backend_agent_tunnel_jit_tests
    tests/agent_tunnel_jit_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    ${ENDORIUMFORT_ROUTES_SRCS}
    src/reporting.cc  # the route sources serve /api/reports
    src/fileshare.cc  # the route sources call fileshare_purge_space()
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    ${ENDORIUMFORT_PRO_TUNNEL_SRCS}
    src/pro/db_proxy.cc   # tunnel.cc hands "postgres" resources to the proxy
    src/pro/db_dynamic.cc
    src/pro/db_guard.cc
    src/pro/db_guard_sql.cc
  )
  target_include_directories(endoriumfort_backend_agent_tunnel_jit_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_agent_tunnel_jit_tests
    PRIVATE ASIO_STANDALONE
  )
  target_link_libraries(endoriumfort_backend_agent_tunnel_jit_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_agent_tunnel_jit_tests PRIVATE ws2_32 mswsock)
  endif()
  add_test(NAME backend_agent_tunnel_jit_test COMMAND endoriumfort_backend_agent_tunnel_jit_tests)

  # File traceability (#107): core search route + EE evidence pack against a
  # fake file share service (POSIX sockets).
  if (NOT WIN32)
    add_executable(endoriumfort_backend_fileshare_trace_tests
      tests/fileshare_trace_test.cc
      ${ENDORIUMFORT_CONTEXT_SRCS}
      ${ENDORIUMFORT_HTTP_PROXY_SRCS}
      src/fileshare.cc
      src/route_common.cc
      ${ENDORIUMFORT_SETTINGS_SRCS}
      src/iam_common.cc
      src/license.cc
      src/pro/fileshare_evidence.cc
      src/pro/evidence.cc
      src/pro/fileshare_view.cc
    )
    target_include_directories(endoriumfort_backend_fileshare_trace_tests
      PRIVATE
        ${crow_SOURCE_DIR}/include
        ${asio_SOURCE_DIR}/asio/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(endoriumfort_backend_fileshare_trace_tests PRIVATE ASIO_STANDALONE)
    endoriumfort_enable_ssh(endoriumfort_backend_fileshare_trace_tests)
    target_link_libraries(endoriumfort_backend_fileshare_trace_tests
      PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    add_test(NAME backend_fileshare_trace_test COMMAND endoriumfort_backend_fileshare_trace_tests)
  endif()

  # Server-side sign-in (#134): resource fields, plan, sealed ticket claim and,
  # with ENDORIUMFORT_RBI_CHROMIUM set, the isolated browser signing in.
  if (NOT WIN32)
    add_executable(endoriumfort_backend_web_autologin_tests
      tests/web_autologin_test.cc
      ${ENDORIUMFORT_CONTEXT_SRCS}
      ${ENDORIUMFORT_HTTP_PROXY_SRCS}
      ${ENDORIUMFORT_RBI_SRCS}
      src/scim_query.cc
      src/audit_query.cc
      ${ENDORIUMFORT_ROUTES_SRCS}
      src/reporting.cc
      src/fileshare.cc
      src/app_access.cc
      src/app_access_admin.cc
      src/route_common.cc
      ${ENDORIUMFORT_SETTINGS_SRCS}
      src/iam_common.cc
      src/license.cc
      src/pro/web_autologin.cc
    )
    target_include_directories(endoriumfort_backend_web_autologin_tests
      PRIVATE
        ${crow_SOURCE_DIR}/include
        ${asio_SOURCE_DIR}/asio/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(endoriumfort_backend_web_autologin_tests PRIVATE ASIO_STANDALONE)
    endoriumfort_enable_ssh(endoriumfort_backend_web_autologin_tests)
    target_link_libraries(endoriumfort_backend_web_autologin_tests
      PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
    add_test(NAME backend_web_autologin_test COMMAND endoriumfort_backend_web_autologin_tests)
  endif()

  # ACME DNS-01 (#133): JWS, CSR, provider signatures (SigV4, OVH, TSIG) and,
  # when EF_ACME_E2E points at a Pebble directory, a full issuance.
  if (NOT WIN32)
    add_executable(endoriumfort_backend_acme_tests
      tests/acme_test.cc
      ${ENDORIUMFORT_CONTEXT_SRCS}
      ${ENDORIUMFORT_HTTP_PROXY_SRCS}
      src/scim_query.cc
      src/audit_query.cc
      ${ENDORIUMFORT_ROUTES_SRCS}
      src/reporting.cc
      src/fileshare.cc
      src/app_access.cc
      src/app_access_admin.cc
      src/route_common.cc
      ${ENDORIUMFORT_SETTINGS_SRCS}
      src/iam_common.cc
      src/license.cc
      ${ENDORIUMFORT_PRO_ACME_SRCS}
    )
    target_include_directories(endoriumfort_backend_acme_tests
      PRIVATE
        ${crow_SOURCE_DIR}/include
        ${asio_SOURCE_DIR}/asio/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(endoriumfort_backend_acme_tests PRIVATE ASIO_STANDALONE)
    endoriumfort_enable_ssh(endoriumfort_backend_acme_tests)
    target_link_libraries(endoriumfort_backend_acme_tests
      PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads resolv)
    add_test(NAME backend_acme_test COMMAND endoriumfort_backend_acme_tests)
  endif()

  # Database proxy: wire protocol, SCRAM, relay state machine and SQL guard
  # (pure parts), plus an end-to-end run against a local PostgreSQL when its
  # binaries are installed (skipped otherwise).
  add_executable(endoriumfort_backend_db_proxy_tests
    tests/db_proxy_test.cc
    src/pro/db_guard_sql.cc
  )
  target_include_directories(endoriumfort_backend_db_proxy_tests
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(endoriumfort_backend_db_proxy_tests
    PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  add_test(NAME backend_db_proxy_test COMMAND endoriumfort_backend_db_proxy_tests)

  # Recording search: text extraction (pure) and the index on SQLite FTS5.
  add_executable(endoriumfort_backend_recording_search_tests
    tests/recording_search_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    src/pro/recording_search.cc
  )
  target_include_directories(endoriumfort_backend_recording_search_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_recording_search_tests PRIVATE ASIO_STANDALONE)
  target_link_libraries(endoriumfort_backend_recording_search_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  add_test(NAME backend_recording_search_test COMMAND endoriumfort_backend_recording_search_tests)

  # ITDR on the persisted journal (#203): resume without duplicate or gap,
  # multi-day windows, expired position, purge.
  add_executable(endoriumfort_backend_itdr_journal_tests
    tests/itdr_journal_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    src/pro/scheduler.cc
    ${ENDORIUMFORT_PRO_ITDR_SRCS}
  )
  target_include_directories(endoriumfort_backend_itdr_journal_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_itdr_journal_tests PRIVATE ASIO_STANDALONE)
  target_link_libraries(endoriumfort_backend_itdr_journal_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  add_test(NAME backend_itdr_journal_test COMMAND endoriumfort_backend_itdr_journal_tests)

  add_executable(endoriumfort_backend_db_proxy_e2e_tests
    tests/db_proxy_e2e_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
    src/pro/db_proxy.cc
    src/pro/db_dynamic.cc
    src/pro/db_guard.cc
    src/pro/db_guard_sql.cc
  )
  target_include_directories(endoriumfort_backend_db_proxy_e2e_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_db_proxy_e2e_tests PRIVATE ASIO_STANDALONE)
  target_link_libraries(endoriumfort_backend_db_proxy_e2e_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  add_test(NAME backend_db_proxy_e2e_test COMMAND endoriumfort_backend_db_proxy_e2e_tests)
  endif()

  # Refactor safety net: pins the HTTP status of every src/routes/ route per
  # identity (see tests/route_characterization_test.cc). Both editions.
  add_executable(endoriumfort_backend_route_characterization_tests
    tests/route_characterization_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    ${ENDORIUMFORT_ROUTES_SRCS}
    src/reporting.cc
    src/fileshare.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )
  target_include_directories(endoriumfort_backend_route_characterization_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
      ${CMAKE_CURRENT_SOURCE_DIR}/tests
  )
  target_compile_definitions(endoriumfort_backend_route_characterization_tests PRIVATE ASIO_STANDALONE)
  endoriumfort_enable_ssh(endoriumfort_backend_route_characterization_tests)
  target_link_libraries(endoriumfort_backend_route_characterization_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_route_characterization_tests PRIVATE ws2_32 mswsock)
  endif()
  add_test(NAME backend_route_characterization_test COMMAND endoriumfort_backend_route_characterization_tests)

  # Known devices (#122): office resources and the device MFA check.
  add_executable(endoriumfort_backend_known_devices_tests
    tests/known_devices_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    ${ENDORIUMFORT_ROUTES_SRCS}
    src/reporting.cc
    src/fileshare.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )
  target_include_directories(endoriumfort_backend_known_devices_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_known_devices_tests PRIVATE ASIO_STANDALONE)
  endoriumfort_enable_ssh(endoriumfort_backend_known_devices_tests)
  target_link_libraries(endoriumfort_backend_known_devices_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_known_devices_tests PRIVATE ws2_32 mswsock)
  endif()
  add_test(NAME backend_known_devices_test COMMAND endoriumfort_backend_known_devices_tests)

  # Direct web access (#132): resource fields, app tickets, gate session check.
  add_executable(endoriumfort_backend_app_access_tests
    tests/app_access_test.cc
    ${ENDORIUMFORT_CONTEXT_SRCS}
    ${ENDORIUMFORT_HTTP_PROXY_SRCS}
    src/scim_query.cc
    src/audit_query.cc
    ${ENDORIUMFORT_ROUTES_SRCS}
    src/reporting.cc
    src/fileshare.cc
    src/app_access.cc
    src/app_access_admin.cc
    src/route_common.cc
    ${ENDORIUMFORT_SETTINGS_SRCS}
    src/iam_common.cc
    src/license.cc
  )
  target_include_directories(endoriumfort_backend_app_access_tests
    PRIVATE
      ${crow_SOURCE_DIR}/include
      ${asio_SOURCE_DIR}/asio/include
      ${CMAKE_CURRENT_SOURCE_DIR}/src
  )
  target_compile_definitions(endoriumfort_backend_app_access_tests PRIVATE ASIO_STANDALONE)
  endoriumfort_enable_ssh(endoriumfort_backend_app_access_tests)
  target_link_libraries(endoriumfort_backend_app_access_tests
    PRIVATE endoriumfort_db OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
  if (WIN32)
    target_link_libraries(endoriumfort_backend_app_access_tests PRIVATE ws2_32 mswsock)
  endif()
  add_test(NAME backend_app_access_test COMMAND endoriumfort_backend_app_access_tests)

  add_test(NAME backend_license_test COMMAND endoriumfort_backend_license_tests)
endif()
