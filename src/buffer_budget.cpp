#include "peb/buffer_budget.hpp"
#include "peb/metrics.hpp"

#include <atomic>
#include <cstdlib>
#include <limits>

namespace {
std::atomic<std::size_t> buffered_bytes{0};

std::size_t configured_limit()
{
  constexpr std::size_t default_limit = 256ULL * 1024 * 1024;
  const char* value = std::getenv("PEB_MAX_BUFFERED_BYTES");
  if (!value || *value == '\0') return default_limit;
  char* end = nullptr;
  unsigned long long parsed = std::strtoull(value, &end, 10);
  if (!end || *end != '\0' || parsed == 0 ||
      parsed > std::numeric_limits<std::size_t>::max())
    return default_limit;
  return static_cast<std::size_t>(parsed);
}
}

std::size_t BufferBudget::limit()
{
  static const std::size_t value = configured_limit();
  return value;
}

std::size_t BufferBudget::used()
{
  return buffered_bytes.load(std::memory_order_relaxed);
}

bool BufferBudget::reserve(std::size_t bytes)
{
  if (bytes == 0) return true;
  std::size_t current = buffered_bytes.load(std::memory_order_relaxed);
  while (true) {
    if (bytes > limit() - (current > limit() ? limit() : current)) {
      ServerMetrics::instance().buffer_budget_rejected();
      return false;
    }
    if (buffered_bytes.compare_exchange_weak(current, current + bytes,
          std::memory_order_relaxed, std::memory_order_relaxed))
      return true;
  }
}

void BufferBudget::release(std::size_t bytes)
{
  if (bytes != 0) buffered_bytes.fetch_sub(bytes, std::memory_order_relaxed);
}

BufferReservation::~BufferReservation() { BufferBudget::release(bytes_); }

BufferReservation::BufferReservation(BufferReservation&& other) noexcept
  : bytes_(other.bytes_)
{
  other.bytes_ = 0;
}

BufferReservation& BufferReservation::operator=(BufferReservation&& other) noexcept
{
  if (this == &other) return *this;
  BufferBudget::release(bytes_);
  bytes_ = other.bytes_;
  other.bytes_ = 0;
  return *this;
}

bool BufferReservation::grow(std::size_t bytes)
{
  if (!BufferBudget::reserve(bytes)) return false;
  bytes_ += bytes;
  return true;
}

void BufferReservation::shrink(std::size_t bytes)
{
  if (bytes > bytes_) bytes = bytes_;
  bytes_ -= bytes;
  BufferBudget::release(bytes);
}

BufferReservation BufferReservation::split(std::size_t bytes)
{
  if (bytes > bytes_) return {};
  bytes_ -= bytes;
  return BufferReservation(bytes, AdoptTag{});
}
