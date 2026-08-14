#pragma once
#include <openssl/ssl.h>
#include <string>

// TlsContext owns a single SSL_CTX for the lifetime of the server.
// One SSL_CTX is shared across all connections (that's how OpenSSL is
// meant to be used -- it holds the loaded certificate, private key,
// and negotiation policy; each individual connection gets its own SSL*
// created from this context).
class TlsContext
{
public:
  // cert_path:          PEM certificate chain (server cert [+ intermediates])
  // key_path:           PEM private key matching the certificate
  // client_ca_path:     PEM file of CA(s) trusted to sign CLIENT certificates
  //                     for mTLS. Empty string = client certs not requested
  //                     at all (the common case: only the server
  //                     authenticates).
  // require_client_cert: if client_ca_path is set, whether a client MUST
  //                     present a valid cert (true) or it's merely requested
  //                     and verified-if-present (false).
  // enable_http2:       if true, ALPN advertises "h2" (in addition to
  //                     "http/1.1") and will select it when the client
  //                     offers it too. If false, ALPN only ever selects
  //                     http/1.1 -- useful for comparing behavior or if
  //                     the HTTP/2 layer isn't wanted on a given port.
  TlsContext(const std::string& cert_path, const std::string& key_path,
    const std::string& client_ca_path = "", bool require_client_cert = false,
    bool enable_http2 = true);
  ~TlsContext();

  // Non-copyable: an SSL_CTX* should have exactly one owner.
  TlsContext(const TlsContext&) = delete;
  TlsContext& operator=(const TlsContext&) = delete;

  SSL_CTX* raw_ctx() const { return ctx_; }
  bool is_valid() const { return ctx_ != nullptr; }

private:
  SSL_CTX* ctx_ = nullptr;
  bool enable_http2_ =
    true; // address passed to the ALPN callback; must outlive ctx_
};
