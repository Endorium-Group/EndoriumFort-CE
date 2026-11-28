// ─── EndoriumFort — HTTP reverse-proxy: raw HTTP/TLS client ───
// Outbound connection used by the proxy routes and the integrations. Split out
// of http_proxy.cc without any logic change; the request handling and the
// routes stay there.

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <climits>
#include <cstring>
#include <optional>
#include <sstream>

#include "app_context.h"
#include "http_proxy.h"
#include "utils.h"

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

// ═══════════════════════════════════════════════════════════════════════
// Low-level raw HTTP client
// ═══════════════════════════════════════════════════════════════════════

HttpProxyResponse http_proxy_request(
    const std::string &method, const std::string &host, int port,
    const std::string &path, const std::string &request_body,
    const std::unordered_map<std::string, std::string> &request_headers,
    std::string &error, bool use_tls, bool block_internal_targets) {
  HttpProxyResponse response;

  int sock = socket(AF_INET, SOCK_STREAM, 0);
  if (sock < 0) {
    error = "Failed to create socket";
    return response;
  }

  struct addrinfo hints{}, *result = nullptr;
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  std::string port_str = std::to_string(port);
  int gai_err = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &result);
  if (gai_err != 0 || !result) {
    error = "Failed to resolve hostname";
    close(sock);
    if (result) freeaddrinfo(result);
    return response;
  }

  // Checked on the address actually dialled, so a DNS name pointing at
  // loopback (or rebinding after the resource was saved) is refused too.
  if (block_internal_targets && result->ai_family == AF_INET) {
    const auto *in = reinterpret_cast<const sockaddr_in *>(result->ai_addr);
    if (is_blocked_ipv4_target(ntohl(in->sin_addr.s_addr), false)) {
      error = "Target address is not allowed";
      close(sock);
      freeaddrinfo(result);
      return response;
    }
  }

  int conn_err = connect(sock, result->ai_addr, result->ai_addrlen);
  freeaddrinfo(result);
  if (conn_err < 0) {
    error = "Failed to connect to server";
    close(sock);
    return response;
  }

  struct timeval recv_tv;
  recv_tv.tv_sec = 30;
  recv_tv.tv_usec = 0;
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &recv_tv, sizeof(recv_tv));

  SSL_CTX *ssl_ctx = nullptr;
  SSL *ssl = nullptr;
  auto close_connection = [&]() {
    if (ssl) {
      SSL_shutdown(ssl);
      SSL_free(ssl);
      ssl = nullptr;
    }
    if (ssl_ctx) {
      SSL_CTX_free(ssl_ctx);
      ssl_ctx = nullptr;
    }
    close(sock);
  };

  if (use_tls) {
    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
      error = "Failed to initialize TLS context";
      close_connection();
      return response;
    }
    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_default_verify_paths(ssl_ctx);

    ssl = SSL_new(ssl_ctx);
    if (!ssl) {
      error = "Failed to allocate TLS session";
      close_connection();
      return response;
    }
    // The chain alone proves nothing about who answered: the certificate must
    // also name the host we dialled (an IP literal is matched against the
    // certificate's IP addresses).
    in_addr v4{};
    in6_addr v6{};
    const bool ip_literal = inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
                            inet_pton(AF_INET6, host.c_str(), &v6) == 1;
    const int host_ok = ip_literal ? X509_VERIFY_PARAM_set1_ip_asc(
                                         SSL_get0_param(ssl), host.c_str())
                                   : SSL_set1_host(ssl, host.c_str());
    if (host_ok != 1) {
      error = "Failed to set the TLS host name";
      close_connection();
      return response;
    }
    if (!ip_literal) SSL_set_tlsext_host_name(ssl, host.c_str());
    if (SSL_set_fd(ssl, sock) != 1) {
      error = "Failed to bind TLS session to socket";
      close_connection();
      return response;
    }
    if (SSL_connect(ssl) != 1) {
      error = "TLS handshake failed";
      close_connection();
      return response;
    }
    const long verify_result = SSL_get_verify_result(ssl);
    if (verify_result != X509_V_OK) {
      error = "TLS certificate validation failed: " +
              std::string(X509_verify_cert_error_string(verify_result));
      close_connection();
      return response;
    }
  }

  // Build HTTP request
  std::ostringstream request;
  request << method << " " << path << " HTTP/1.1\r\n";
  if ((port == 80) || (port == 443)) {
    request << "Host: " << host << "\r\n";
  } else {
    request << "Host: " << host << ":" << port << "\r\n";
  }
  request << "Connection: close\r\n";

  for (const auto &kv : request_headers) {
    if (kv.first != "Host" && kv.first != "Connection") {
      request << kv.first << ": " << kv.second << "\r\n";
    }
  }

  if (!request_body.empty()) {
    request << "Content-Length: " << request_body.length() << "\r\n";
  }

  request << "\r\n";
  if (!request_body.empty()) {
    request << request_body;
  }

  std::string request_str = request.str();

  auto write_all = [&](const char *data, size_t length) {
    size_t sent_total = 0;
    while (sent_total < length) {
      const size_t remaining = length - sent_total;
      if (use_tls) {
        const int chunk = static_cast<int>(
            std::min<size_t>(remaining, static_cast<size_t>(INT_MAX)));
        const int written = SSL_write(ssl, data + sent_total, chunk);
        if (written <= 0) {
          error = "Failed to send TLS request";
          return false;
        }
        sent_total += static_cast<size_t>(written);
      } else {
        const ssize_t written = send(sock, data + sent_total, remaining, 0);
        if (written <= 0) {
          error = "Failed to send request";
          return false;
        }
        sent_total += static_cast<size_t>(written);
      }
    }
    return true;
  };

  auto read_chunk = [&](char *data, size_t length) -> ssize_t {
    if (use_tls) {
      const int chunk = static_cast<int>(
          std::min<size_t>(length, static_cast<size_t>(INT_MAX)));
      const int rc = SSL_read(ssl, data, chunk);
      if (rc > 0) return static_cast<ssize_t>(rc);
      if (rc == 0) return 0;
      const int ssl_error = SSL_get_error(ssl, rc);
      if (ssl_error == SSL_ERROR_ZERO_RETURN) return 0;
      error = "Failed to read TLS response";
      return -1;
    }
    return recv(sock, data, length, 0);
  };

  if (!write_all(request_str.c_str(), request_str.length())) {
    close_connection();
    return response;
  }

  // ── Receive response ──
  std::string full_response;
  char buffer[8192];
  ssize_t received;

  // Phase 1: Read until headers complete
  bool headers_complete = false;
  size_t header_end_pos = std::string::npos;
  while (!headers_complete) {
    received = read_chunk(buffer, sizeof(buffer));
    if (received < 0) {
      close_connection();
      return response;
    }
    if (received == 0) break;
    full_response.append(buffer, received);
    header_end_pos = full_response.find("\r\n\r\n");
    if (header_end_pos != std::string::npos) {
      headers_complete = true;
    }
  }

  if (!headers_complete) {
    close_connection();
    if (full_response.empty()) {
      error = "No response from upstream";
    } else if (error.empty()) {
      error = "Incomplete HTTP response headers";
    }
    return response;
  }

  size_t body_start = header_end_pos + 4;
  std::string header_block = full_response.substr(0, header_end_pos);
  std::string header_block_lower = to_lower(header_block);

  long expected_content_length = -1;
  bool is_chunked = false;
  {
    size_t cl_pos = header_block_lower.find("content-length:");
    if (cl_pos != std::string::npos) {
      size_t val_start = cl_pos + 15;
      while (val_start < header_block_lower.size() &&
             header_block_lower[val_start] == ' ') {
        val_start++;
      }
      size_t val_end = header_block_lower.find("\r\n", val_start);
      if (val_end == std::string::npos) val_end = header_block_lower.size();
      try {
        expected_content_length = std::stol(
            header_block_lower.substr(val_start, val_end - val_start));
      } catch (...) {
      }
    }
    if (header_block_lower.find("transfer-encoding: chunked") !=
            std::string::npos ||
        header_block_lower.find("transfer-encoding:chunked") !=
            std::string::npos) {
      is_chunked = true;
    }
  }

  // Phase 2: Read body
  if (expected_content_length >= 0) {
    size_t body_so_far = full_response.size() - body_start;
    while ((long)body_so_far < expected_content_length) {
      received = read_chunk(buffer, sizeof(buffer));
      if (received < 0) {
        close_connection();
        return response;
      }
      if (received == 0) break;
      full_response.append(buffer, received);
      body_so_far = full_response.size() - body_start;
    }
  } else if (is_chunked) {
    auto has_final_chunk = [&]() -> bool {
      if (full_response.size() < body_start + 5) return false;
      if (full_response.size() >= body_start + 3 &&
          full_response[body_start] == '0' &&
          full_response[body_start + 1] == '\r' &&
          full_response[body_start + 2] == '\n') {
        return true;
      }
      return full_response.find("\r\n0\r\n", body_start) != std::string::npos;
    };
    while (!has_final_chunk()) {
      received = read_chunk(buffer, sizeof(buffer));
      if (received < 0) {
        close_connection();
        return response;
      }
      if (received == 0) break;
      full_response.append(buffer, received);
    }
  } else {
    while ((received = read_chunk(buffer, sizeof(buffer))) > 0) {
      full_response.append(buffer, received);
    }
    if (received < 0) {
      close_connection();
      return response;
    }
  }
  close_connection();

  // ── Parse HTTP response ──
  size_t header_end = full_response.find("\r\n\r\n");
  if (header_end == std::string::npos) {
    header_end = full_response.find("\n\n");
    if (header_end == std::string::npos) {
      error = "Invalid HTTP response";
      return response;
    }
    response.body = full_response.substr(header_end + 2);
  } else {
    response.body = full_response.substr(header_end + 4);
  }

  // Parse status line
  size_t status_line_end = full_response.find("\r\n");
  if (status_line_end == std::string::npos) {
    status_line_end = full_response.find("\n");
  }
  std::string status_line = full_response.substr(0, status_line_end);
  size_t code_start = status_line.find(" ") + 1;
  size_t code_end = status_line.find(" ", code_start);
  try {
    response.status_code =
        std::stoi(status_line.substr(code_start, code_end - code_start));
  } catch (const std::exception &) {
    error = "Failed to parse status code";
    return response;
  }

  // Parse response headers
  size_t header_start = status_line_end + 2;
  if (full_response[header_start] == '\r') header_start += 2;

  while (header_start < header_end) {
    size_t header_line_end = full_response.find("\r\n", header_start);
    if (header_line_end == std::string::npos) {
      header_line_end = full_response.find("\n", header_start);
    }

    std::string header_line =
        full_response.substr(header_start, header_line_end - header_start);
    size_t colon_pos = header_line.find(": ");
    if (colon_pos != std::string::npos) {
      std::string header_name = header_line.substr(0, colon_pos);
      std::string header_value = header_line.substr(colon_pos + 2);
      std::string header_name_lower = to_lower(header_name);
      if (header_name_lower == "set-cookie") {
        response.set_cookie_headers.push_back(header_value);
      } else {
        response.headers[header_name_lower] = header_value;
      }
    }
    header_start = header_line_end + 2;
  }

  // De-chunk if needed
  auto encoding_it = response.headers.find("transfer-encoding");
  if (encoding_it != response.headers.end() &&
      encoding_it->second.find("chunked") != std::string::npos) {
    std::string dechunked;
    size_t pos = 0;
    bool dechunk_success = true;

    while (pos < response.body.size() && dechunk_success) {
      size_t line_end = response.body.find("\r\n", pos);
      size_t line_len = 2;
      if (line_end == std::string::npos) {
        line_end = response.body.find('\n', pos);
        line_len = 1;
      }
      if (line_end == std::string::npos) {
        dechunk_success = false;
        break;
      }
      std::string len_text = response.body.substr(pos, line_end - pos);
      size_t ext_pos = len_text.find(';');
      if (ext_pos != std::string::npos) {
        len_text = len_text.substr(0, ext_pos);
      }

      size_t chunk_len = 0;
      try {
        chunk_len = std::stoul(len_text, nullptr, 16);
      } catch (...) {
        dechunk_success = false;
        break;
      }

      pos = line_end + line_len;
      if (chunk_len == 0) break;
      if (pos + chunk_len > response.body.size()) {
        dechunk_success = false;
        break;
      }
      dechunked.append(response.body.substr(pos, chunk_len));
      pos += chunk_len;
      if (pos + 1 < response.body.size() && response.body[pos] == '\r' &&
          response.body[pos + 1] == '\n') {
        pos += 2;
      } else if (pos < response.body.size() && response.body[pos] == '\n') {
        pos += 1;
      }
    }

    if (dechunk_success) {
      response.body = dechunked;
      response.headers.erase("transfer-encoding");
      response.headers["content-length"] = std::to_string(response.body.size());
    }
  }

  return response;
}
