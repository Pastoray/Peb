#include "peb/tls_context.hpp"
#include "peb/logger.hpp"
#include <cstring>
#include <iostream>
#include <openssl/err.h>

namespace
{

  // Prints the OpenSSL error queue in human-readable form. OpenSSL keeps
  // a thread-local queue of error codes; when something fails you have
  // to drain this queue to get an actual message.
  void print_openssl_errors()
  {
    unsigned long err_code;
    while ((err_code = ERR_get_error()) != 0)
    {
      char buf[256];
      ERR_error_string_n(err_code, buf, sizeof(buf));
      Logger::error("tls_context", "OpenSSL error: " + std::string(buf));
    }
  }

  // ALPN wire format is a series of length-prefixed strings, e.g.
  // \x02h2\x08http/1.1 -- this is what the client sends as its offered
  // list, and what our callback below picks from.
  const unsigned char kAlpnProtos[] = {
    2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'
  };
  const unsigned char kAlpnProtosHttp1Only[] = {
    8, 'h', 't', 't', 'p', '/', '1', '.', '1'
  };

  // SSL_CTX_set_alpn_select_cb's contract: given the client's offered
  // protocol list (also wire-format length-prefixed), pick one and point
  // *out/*outlen at it (must remain valid for the connection's lifetime --
  // pointing into the client's own `in` buffer works fine since OpenSSL
  // keeps that alive for the callback's duration and copies what it needs).
  int alpn_select_callback(SSL*, const unsigned char** out,
    unsigned char* outlen, const unsigned char* in, unsigned int inlen,
    void* arg)
  {
    bool enable_http2 = *static_cast<bool*>(arg);

    const unsigned char* preferred =
      enable_http2 ? kAlpnProtos : kAlpnProtosHttp1Only;
    unsigned int preferred_len =
      enable_http2 ? sizeof(kAlpnProtos) : sizeof(kAlpnProtosHttp1Only);

    // Walk our preference list in order, and for each, check if the
    // client offered it -- this gives US priority order (h2 over
    // http/1.1) rather than the client's.
    unsigned int pref_pos = 0;
    while (pref_pos < preferred_len)
    {
      unsigned char pref_entry_len = preferred[pref_pos];
      const unsigned char* pref_entry = preferred + pref_pos + 1;

      unsigned int client_pos = 0;
      while (client_pos < inlen)
      {
        unsigned char client_entry_len = in[client_pos];
        const unsigned char* client_entry = in + client_pos + 1;
        if (client_entry_len == pref_entry_len &&
            std::memcmp(client_entry, pref_entry, client_entry_len) == 0)
        {
          *out = client_entry;
          *outlen = client_entry_len;
          return SSL_TLSEXT_ERR_OK;
        }
        client_pos += 1 + client_entry_len;
      }
      pref_pos += 1 + pref_entry_len;
    }
    return SSL_TLSEXT_ERR_NOACK; // no mutually-acceptable protocol -- fall back
                                 // to no ALPN result
  }

} // namespace

TlsContext::TlsContext(const std::string& cert_path,
  const std::string& key_path, const std::string& client_ca_path,
  bool require_client_cert, bool enable_http2)
    : enable_http2_(enable_http2)
{
  // OpenSSL 3.x auto-initializes on first use (no more SSL_library_init()
  // dance required like OpenSSL 1.0.x), but we still want TLS-method
  // context creation and explicit protocol version pinning.

  // TLS_server_method() picks the best protocol automatically via
  // version negotiation -- we then clamp the acceptable range below.
  const SSL_METHOD* method = TLS_server_method();
  ctx_ = SSL_CTX_new(method);
  if (!ctx_)
  {
    Logger::error("tls_context", "Failed to create SSL_CTX");
    print_openssl_errors();
    return;
  }

  // --- Protocol version hardening ---
  // Refuse SSLv3/TLS1.0/TLS1.1 entirely. These are broken (POODLE,
  // BEAST, etc.) and no modern client needs them. Floor is TLS 1.2,
  // ceiling is whatever OpenSSL supports (TLS 1.3 here).
  SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx_, TLS1_3_VERSION);

  // --- Cipher suite hardening (applies to TLS 1.2 only; TLS 1.3
  // cipher suites are configured separately below since 1.3 uses a
  // completely different, non-negotiable-in-the-old-sense suite set) ---
  // HIGH:!aNULL:!MD5 = strong ciphers, no anonymous auth, no MD5.
  SSL_CTX_set_cipher_list(ctx_, "HIGH:!aNULL:!MD5:!3DES");

  // TLS 1.3 ciphersuites (AEAD-only by design, but you can still pick
  // which of the 5 standard ones to allow).
  SSL_CTX_set_ciphersuites(ctx_,
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_"
    "SHA256:TLS_AES_128_GCM_SHA256");

  // Automatically retry reads/writes internally on renegotiation --
  // simplifies our read()/write() wrappers.
  SSL_CTX_set_mode(ctx_, SSL_MODE_AUTO_RETRY);

  // Disable session tickets for simplicity in this project (server
  // stays "stateless" per-connection). A production server would
  // tune session resumption for performance instead of disabling it.
  SSL_CTX_set_options(ctx_, SSL_OP_NO_TICKET);

  // --- Load certificate chain ---
  if (SSL_CTX_use_certificate_chain_file(ctx_, cert_path.c_str()) <= 0)
  {
    Logger::error("tls_context", "Failed to load certificate: " + cert_path);
    print_openssl_errors();
    SSL_CTX_free(ctx_);
    ctx_ = nullptr;
    return;
  }

  // --- Load private key ---
  if (SSL_CTX_use_PrivateKey_file(ctx_, key_path.c_str(), SSL_FILETYPE_PEM) <=
      0)
  {
    Logger::error("tls_context", "Failed to load private key: " + key_path);
    print_openssl_errors();
    SSL_CTX_free(ctx_);
    ctx_ = nullptr;
    return;
  }

  // --- Sanity check: does the private key actually match the cert? ---
  // This catches the classic "wrong key for this cert" deployment mistake
  // at startup instead of failing mysteriously on the first handshake.
  if (!SSL_CTX_check_private_key(ctx_))
  {
    Logger::error("tls_context", "Private key does not match certificate");
    SSL_CTX_free(ctx_);
    ctx_ = nullptr;
    return;
  }

  // --- Optional: client certificate verification (mutual TLS) ---
  // This is what turns on the CertificateRequest message during the
  // handshake: after the server sends its own cert, it asks the client
  // to send one back, then verifies it against client_ca_path before
  // the handshake is allowed to complete.
  if (!client_ca_path.empty())
  {
    if (SSL_CTX_load_verify_locations(ctx_, client_ca_path.c_str(), nullptr) <=
        0)
    {
      Logger::error(
        "tls_context", "Failed to load client CA: " + client_ca_path);
      print_openssl_errors();
      SSL_CTX_free(ctx_);
      ctx_ = nullptr;
      return;
    }

    // SSL_VERIFY_PEER: if a client cert IS presented, it must verify
    // against the loaded CA or the handshake fails outright.
    // SSL_VERIFY_FAIL_IF_NO_PEER_CERT: additionally, refuse to proceed
    // if the client doesn't present a cert at all. Without this flag,
    // clients with no cert are still let through (useful for a mixed
    // deployment where only some routes require mTLS at the app layer).
    int verify_mode = SSL_VERIFY_PEER;
    if (require_client_cert)
    {
      verify_mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    }
    SSL_CTX_set_verify(ctx_, verify_mode, nullptr);
    SSL_CTX_set_verify_depth(ctx_, 2);

    // Tell the client (via the CertificateRequest's list of acceptable
    // issuer names) which CA we trust, so a well-behaved TLS client
    // library can pick the right certificate to present automatically.
    STACK_OF(X509_NAME)* ca_names =
      SSL_load_client_CA_file(client_ca_path.c_str());
    if (ca_names)
    {
      SSL_CTX_set_client_CA_list(ctx_, ca_names); // ctx_ takes ownership
    }

    Logger::info("tls_context",
      std::string("Client cert verification: ENABLED (") +
        (require_client_cert ? "required" : "optional") + ")");
    Logger::info("tls_context", "Trusted client CA: " + client_ca_path);
  }

  // --- ALPN: negotiate h2 vs http/1.1 during the TLS handshake itself ---
  // This is how a browser or curl decides to speak HTTP/2 to us at all --
  // without ALPN, there's no reliable way to know before the first bytes
  // arrive whether they'll be an HTTP/1.1 request line or an HTTP/2
  // binary frame.
  SSL_CTX_set_alpn_select_cb(ctx_, alpn_select_callback, &enable_http2_);

  Logger::info("tls_context",
    "Initialized (min TLS1.2, max TLS1.3), ALPN: " +
      std::string(enable_http2 ? "h2, http/1.1" : "http/1.1 only"));
  Logger::info(
    "tls_context", "Certificate: " + cert_path + ", key: " + key_path);
}

TlsContext::~TlsContext()
{
  if (ctx_)
  {
    SSL_CTX_free(ctx_);
  }
}
