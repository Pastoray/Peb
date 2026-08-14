#pragma once
#include <cstddef>
#include <string>

// SocketStream is the abstraction that lets the rest of the server (request
// parsing, routing, response writing) stay completely unaware of whether
// bytes are going over a plain TCP socket or an encrypted TLS connection.
//
// PlainSocketStream and TlsSocketStream both implement this interface.
// The accept loop decides which one to construct based on whether TLS
// is enabled; everything downstream just calls read()/write().
class SocketStream
{
public:
  virtual ~SocketStream() = default;

  // Performs any handshake needed before application data can flow.
  // For plain TCP this is a no-op. For TLS this runs the full
  // TLS handshake (ClientHello/ServerHello/key exchange/Finished).
  // Returns false on handshake failure.
  virtual bool handshake() = 0;

  // Reads up to buffer_size bytes. Returns number of bytes read,
  // 0 on clean shutdown, or -1 on error.
  virtual int read(char* buffer, std::size_t buffer_size) = 0;

  // Writes exactly data_size bytes (loops internally as needed).
  // Returns true on success, false on error/partial failure.
  virtual bool write(const char* data, std::size_t data_size) = 0;

  virtual void close_stream() = 0;

  // Human-readable description of the connection security, for logging,
  // e.g. "TLSv1.3 / TLS_AES_256_GCM_SHA384" or "plaintext".
  virtual const char* security_info() const = 0;

  // Subject line of the client's certificate, if one was presented and
  // verified during the TLS handshake (mTLS). Empty string if no client
  // certificate was presented, or for plaintext connections.
  virtual std::string client_cert_subject() const { return ""; }
};
