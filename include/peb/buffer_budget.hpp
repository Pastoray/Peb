#pragma once

#include <cstddef>

class BufferBudget
{
public:
  static bool reserve(std::size_t bytes);
  static void release(std::size_t bytes);
  static std::size_t used();
  static std::size_t limit();
};

// Move-only accounting token for bytes retained in a server-side buffer.
class BufferReservation
{
public:
  BufferReservation() = default;
  ~BufferReservation();
  BufferReservation(const BufferReservation&) = delete;
  BufferReservation& operator=(const BufferReservation&) = delete;
  BufferReservation(BufferReservation&& other) noexcept;
  BufferReservation& operator=(BufferReservation&& other) noexcept;

  bool grow(std::size_t bytes);
  void shrink(std::size_t bytes);
  std::size_t bytes() const { return bytes_; }
  BufferReservation split(std::size_t bytes);

private:
  struct AdoptTag {};
  BufferReservation(std::size_t bytes, AdoptTag) : bytes_(bytes) {}
  std::size_t bytes_ = 0;
};
