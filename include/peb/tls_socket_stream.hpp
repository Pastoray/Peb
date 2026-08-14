#pragma once
#include "socket_stream.hpp"
#include "tls_context.hpp"
#include <iostream>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <string>
#include <unistd.h>

class TlsSocketStream : public SocketStream
{
public:
  TlsSocketStream(int client_fd, SSL_CTX* ctx) : client_fd_(client_fd)
  {
    ssl_ = SSL_new(ctx);
    SSL_set_fd(ssl_, client_fd_);
  }

  ~TlsSocketStream() override { close_stream(); }

  // Runs the actual TLS handshake:
  //   1. Client sends ClientHello (supported versions, ciphers, SNI, key share)
  //   2. Server responds with ServerHello + certificate + key exchange data
  //   3. Both sides derive session keys (via (EC)DHE key exchange)
  //   4. Both sides send Finished messages authenticating the whole handshake
  // SSL_accept() drives this entire state machine for us.
  bool handshake() override
  {
    int result = SSL_accept(ssl_);
    if (result <= 0)
    {
      int err = SSL_get_error(ssl_, result);
      // WANT_READ/WANT_WRITE would matter for non-blocking sockets;
      // on our blocking sockets a <=0 here means real failure
      // (bad cert, client aborted, protocol mismatch, etc.)
      if (err != SSL_ERROR_ZERO_RETURN)
      {
        std::cerr << "TLS handshake failed: " << ssl_error_string(err) << "\n";
      }
      return false;
    }

    // Cache the negotiated protocol version + cipher for logging,
    // since SSL_get_version()/SSL_get_cipher_name() are only valid
    // once handshake is complete.
    negotiated_info_ =
      std::string(SSL_get_version(ssl_)) + " / " + SSL_get_cipher_name(ssl_);

    // If the server's TlsContext requested client certificates
    // (mTLS), SSL_accept() already ran the full verification against
    // the trusted client CA as part of the handshake above -- if
    // verification had failed and the mode requires it, SSL_accept()
    // itself would have returned <=0 and we'd never reach this line.
    // So getting here means: no client cert was presented, or one was
    // presented AND verified successfully. We just extract identity.
    X509* peer_cert = SSL_get_peer_certificate(ssl_);
    if (peer_cert)
    {
      char subject_buf[256];
      X509_NAME_oneline(
        X509_get_subject_name(peer_cert), subject_buf, sizeof(subject_buf));
      client_cert_subject_ = subject_buf;
      X509_free(peer_cert);
    }
    return true;
  }

  int read(char* buffer, std::size_t buffer_size) override
  {
    return SSL_read(ssl_, buffer, static_cast<int>(buffer_size));
  }

  bool write(const char* data, std::size_t data_size) override
  {
    std::size_t total_sent = 0;
    while (total_sent < data_size)
    {
      int sent = SSL_write(
        ssl_, data + total_sent, static_cast<int>(data_size - total_sent));
      if (sent <= 0)
        return false;
      total_sent += static_cast<std::size_t>(sent);
    }
    return true;
  }

  void close_stream() override
  {
    if (ssl_)
    {
      // SSL_shutdown sends a close_notify alert so the client knows
      // this is a clean shutdown, not a truncation/attack.
      SSL_shutdown(ssl_);
      SSL_free(ssl_);
      ssl_ = nullptr;
    }
    if (client_fd_ != -1)
    {
      close(client_fd_);
      client_fd_ = -1;
    }
  }

  const char* security_info() const override
  {
    return negotiated_info_.c_str();
  }

  std::string client_cert_subject() const override
  {
    return client_cert_subject_;
  }

private:
  static std::string ssl_error_string(int err)
  {
    switch (err)
    {
      case SSL_ERROR_SSL:
        return "protocol error (bad cert/handshake)";
      case SSL_ERROR_SYSCALL:
        return "syscall error (client likely disconnected)";
      case SSL_ERROR_ZERO_RETURN:
        return "connection closed cleanly";
      default:
        return "error code " + std::to_string(err);
    }
  }

  int client_fd_;
  SSL* ssl_ = nullptr;
  std::string negotiated_info_ = "unknown";
  std::string client_cert_subject_; // empty if no client cert presented
};
