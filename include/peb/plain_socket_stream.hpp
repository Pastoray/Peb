#pragma once
#include "socket_stream.hpp"
#include <sys/socket.h>
#include <unistd.h>

class PlainSocketStream : public SocketStream
{
public:
  explicit PlainSocketStream(int client_fd) : client_fd_(client_fd) {}

  ~PlainSocketStream() override { close_stream(); }

  bool handshake() override
  {
    return true; // nothing to do for plaintext
  }

  int read(char* buffer, std::size_t buffer_size) override
  {
    return static_cast<int>(recv(client_fd_, buffer, buffer_size, 0));
  }

  bool write(const char* data, std::size_t data_size) override
  {
    std::size_t total_sent = 0;
    while (total_sent < data_size)
    {
      ssize_t sent = send(
        client_fd_, data + total_sent, data_size - total_sent, MSG_NOSIGNAL);
      if (sent <= 0)
        return false;
      total_sent += static_cast<std::size_t>(sent);
    }
    return true;
  }

  void close_stream() override
  {
    if (client_fd_ != -1)
    {
      close(client_fd_);
      client_fd_ = -1;
    }
  }

  int release_socket()
  {
    int fd = client_fd_;
    client_fd_ = -1;
    return fd;
  }

  const char* security_info() const override { return "plaintext"; }

private:
  int client_fd_;
};
