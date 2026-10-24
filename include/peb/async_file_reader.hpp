#pragma once
#include "buffer_budget.hpp"
#include <cstdint>
#include <functional>
#include <liburing.h>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

// Wraps one io_uring instance for asynchronous file reads. Used by the
// epoll reactor's static file serving so a disk read never blocks the
// reactor thread -- and therefore every OTHER connection that thread
// owns -- the way Router's plain std::ifstream-based read_file() would.
//
// One instance belongs to exactly one Reactor (one per thread): io_uring
// rings aren't designed for concurrent submission from multiple threads
// without extra locking, so each reactor thread just gets its own ring
// instead, matching the same "no shared state between reactors" design
// already used for SO_REUSEPORT.
class AsyncFileReader
{
public:
  AsyncFileReader();
  ~AsyncFileReader();

  bool is_valid() const { return valid_; }

  // The ring's own fd -- register this with the reactor's epoll set.
  // It becomes readable (EPOLLIN) whenever at least one completion is
  // ready to be reaped via process_completions().
  int ring_fd() const;

  // Opens full_path (synchronously -- open()/fstat() are cheap metadata
  // operations; the actual file content read is what goes through
  // io_uring) and submits an async read for its entire contents.
  // callback is invoked later, from process_completions(), with the
  // file's contents, or std::nullopt if the file couldn't be opened or
  // read. Returns false if the file couldn't even be opened (callers
  // should treat that as "not found," e.g. respond 404, rather than as
  // an io_uring-specific failure).
  bool submit_read(const std::string& full_path,
    std::function<void(std::optional<std::string>)> callback);

  // Call when ring_fd() reports EPOLLIN: drains every completion
  // currently available and invokes each one's callback.
  void process_completions();

private:
  struct PendingRead
  {
    int fd = -1;
    std::string buffer;
    BufferReservation reservation;
    std::function<void(std::optional<std::string>)> callback;
  };

  struct io_uring ring_;
  bool valid_ = false;
  std::unordered_map<uint64_t, std::unique_ptr<PendingRead>> pending_;
  uint64_t next_request_id_ = 1;
};
