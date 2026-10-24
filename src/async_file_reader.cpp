#include "peb/async_file_reader.hpp"
#include "peb/logger.hpp"
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

AsyncFileReader::AsyncFileReader()
{
  // A modest queue depth -- this reactor thread only submits one read
  // per in-flight static-file request, and a handful of those in
  // flight at once is the realistic ceiling for a single thread's share
  // of connections.
  int ret = io_uring_queue_init(64, &ring_, 0);
  if (ret < 0)
  {
    Logger::error("async_file_reader",
      "io_uring_queue_init failed: " + std::string(strerror(-ret)));
    valid_ = false;
    return;
  }
  valid_ = true;
}

AsyncFileReader::~AsyncFileReader()
{
  if (valid_)
  {
    io_uring_queue_exit(&ring_);
  }
  for (auto& [id, pending] : pending_)
  {
    if (pending->fd != -1)
      close(pending->fd);
  }
}

int AsyncFileReader::ring_fd() const { return ring_.ring_fd; }

bool AsyncFileReader::submit_read(const std::string& full_path,
  std::function<void(std::optional<std::string>)> callback)
{
  if (!valid_)
    return false;

  // open()/fstat() are cheap metadata syscalls -- the expensive part
  // (actually transferring file content from disk into memory) is what
  // we hand off to io_uring below. A fully async open would need
  // io_uring's IORING_OP_OPENAT instead; kept synchronous here since
  // metadata lookups are typically fast even under load (usually
  // served from the dentry/inode cache) and this keeps the request
  // bookkeeping considerably simpler.
  int fd = open(full_path.c_str(), O_RDONLY);
  if (fd < 0)
    return false;

  struct stat file_stat{};
  if (fstat(fd, &file_stat) != 0 || !S_ISREG(file_stat.st_mode))
  {
    close(fd);
    return false;
  }

  auto pending = std::make_unique<PendingRead>();
  if (file_stat.st_size < 0 ||
      !pending->reservation.grow(static_cast<std::size_t>(file_stat.st_size))) {
    close(fd);
    return false;
  }
  pending->fd = fd;
  pending->buffer.resize(static_cast<std::size_t>(file_stat.st_size));
  pending->callback = std::move(callback);

  struct io_uring_sqe* sqe = io_uring_get_sqe(&ring_);
  if (!sqe)
  {
    close(fd);
    return false; // submission queue full -- caller can retry the request later
                  // if needed
  }

  uint64_t request_id = next_request_id_++;
  io_uring_prep_read(
    sqe, fd, pending->buffer.data(), pending->buffer.size(), 0);
  io_uring_sqe_set_data64(sqe, request_id);

  pending_[request_id] = std::move(pending);

  int submitted = io_uring_submit(&ring_);
  if (submitted < 0)
  {
    Logger::error("async_file_reader",
      "io_uring_submit failed: " + std::string(strerror(-submitted)));
    pending_.erase(request_id);
    close(fd);
    return false;
  }

  return true;
}

void AsyncFileReader::process_completions()
{
  struct io_uring_cqe* cqe;
  unsigned head;
  unsigned count = 0;

  io_uring_for_each_cqe(&ring_, head, cqe)
  {
    count++;
    uint64_t request_id = io_uring_cqe_get_data64(cqe);

    auto it = pending_.find(request_id);
    if (it == pending_.end())
      continue; // shouldn't happen, but don't crash if it does

    std::unique_ptr<PendingRead> pending = std::move(it->second);
    pending_.erase(it);

    int result = cqe->res;
    close(pending->fd);

    if (result < 0)
    {
      pending->callback(std::nullopt); // read failed
    }
    else if (static_cast<std::size_t>(result) < pending->buffer.size())
    {
      // Short read: got fewer bytes than the file's reported size.
      // Rare for a regular local file, but a fully robust
      // implementation would resubmit a follow-up read for the
      // remainder rather than treat this as fatal -- noted here as
      // a scope simplification.
      pending->callback(std::nullopt);
    }
    else
    {
      pending->callback(std::move(pending->buffer));
    }
  }

  if (count > 0)
  {
    io_uring_cq_advance(&ring_, count);
  }
}
