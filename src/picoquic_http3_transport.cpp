#include "peb/picoquic_http3_transport.hpp"
#include "peb/buffer_budget.hpp"
#include "peb/metrics.hpp"
#include <picoquic.h>
#include <algorithm>
#include <cstring>

PicoquicHttp3Transport::PicoquicHttp3Transport(const Router& router,
                                               picoquic_quic_t* quic_ctx,
                                               picoquic_cnx_t*  cnx)
  : quic_ctx_(quic_ctx),
    cnx_(cnx),
    h3_(router, *this)   // h3_ holds a QuicTransport& back to *this
{
  // Note: the Http3Connection constructor opens the control stream and
  // sends our SETTINGS frame, which calls back into open_uni_stream()
  // and stream_send() below. By the time this constructor returns, the
  // control stream is already queued with picoquic.
}

PicoquicHttp3Transport::~PicoquicHttp3Transport()
{
  if (reserved_bytes_ != 0) {
    BufferBudget::release(reserved_bytes_);
  }
  if (queued_bytes_ != 0) {
    ServerMetrics::instance().send_queue_bytes_removed(queued_bytes_);
  }
}

bool PicoquicHttp3Transport::stream_send(uint64_t stream_id,
                                         const uint8_t* data,
                                         std::size_t len,
                                         bool fin)
{
  if (len > kMaxQueuedBytes - std::min(queued_bytes_, kMaxQueuedBytes))
    return false;
  if (!BufferBudget::reserve(len)) return false;
  PendingSegment segment;
  if (len != 0)
    segment.bytes.assign(reinterpret_cast<const char*>(data), len);
  segment.fin = fin;
  auto& queue = send_queues_[stream_id];
  queue.push_back(std::move(segment));
  queued_bytes_ += len;
  reserved_bytes_ += len;
  ServerMetrics::instance().send_queue_bytes_added(len);
  if (picoquic_mark_active_stream(cnx_, stream_id, 1, this) != 0) {
    queued_bytes_ -= len;
    reserved_bytes_ -= len;
    BufferBudget::release(len);
    ServerMetrics::instance().send_queue_bytes_removed(len);
    queue.pop_back();
    if (queue.empty()) send_queues_.erase(stream_id);
    return false;
  }
  return true;
}

void PicoquicHttp3Transport::stream_reset(uint64_t stream_id,
                                          uint64_t app_error)
{
  auto it = send_queues_.find(stream_id);
  if (it != send_queues_.end()) {
    for (const auto& segment : it->second)
    {
      std::size_t remaining = segment.bytes.size() - segment.offset;
      queued_bytes_ -= remaining;
      reserved_bytes_ -= segment.bytes.size();
      BufferBudget::release(segment.bytes.size());
      ServerMetrics::instance().send_queue_bytes_removed(remaining);
    }
    send_queues_.erase(it);
  }
  picoquic_reset_stream(cnx_, stream_id, app_error);
}

void PicoquicHttp3Transport::stream_stop(uint64_t stream_id,
                                         uint64_t app_error)
{
  picoquic_stop_sending(cnx_, stream_id, app_error);
}

void PicoquicHttp3Transport::connection_close(uint64_t app_error)
{
  picoquic_close(cnx_, app_error);
}

uint64_t PicoquicHttp3Transport::open_uni_stream()
{
  // is_unidir = 1 → next unidirectional stream ID in our local space
  return picoquic_get_next_local_stream_id(cnx_, 1);
}

uint64_t PicoquicHttp3Transport::open_bidi_stream()
{
  return picoquic_get_next_local_stream_id(cnx_, 0);
}

int PicoquicHttp3Transport::prepare_to_send(uint64_t stream_id, void* context,
                                            std::size_t allowed)
{
  auto it = send_queues_.find(stream_id);
  if (it == send_queues_.end() || it->second.empty()) {
    return picoquic_provide_stream_data_buffer(context, 0, 0, 0) == nullptr ? -1 : 0;
  }
  auto& queue = it->second;
  auto& segment = queue.front();
  std::size_t remaining = segment.bytes.size() - segment.offset;
  std::size_t take = std::min(allowed, remaining);
  bool fin = segment.fin && take == remaining;
  bool still_active = take < remaining || queue.size() > 1;
  uint8_t* output = picoquic_provide_stream_data_buffer(
    context, take, fin ? 1 : 0, still_active ? 1 : 0);
  if (output == nullptr) return -1;
  if (take != 0) {
    std::memcpy(output, segment.bytes.data() + segment.offset, take);
    segment.offset += take;
    queued_bytes_ -= take;
    ServerMetrics::instance().send_queue_bytes_removed(take);
  }
  if (segment.offset == segment.bytes.size()) {
    reserved_bytes_ -= segment.bytes.size();
    BufferBudget::release(segment.bytes.size());
    queue.pop_front();
  }
  if (queue.empty()) send_queues_.erase(it);
  return 0;
}

void PicoquicHttp3Transport::on_stream_data(uint64_t stream_id,
                                            const uint8_t* data,
                                            std::size_t len,
                                            bool fin)
{
  h3_.on_stream_data(stream_id, data, len, fin);
}

void PicoquicHttp3Transport::on_stream_closed(uint64_t stream_id,
                                              uint64_t app_error)
{
  auto it = send_queues_.find(stream_id);
  if (it != send_queues_.end()) {
    for (const auto& segment : it->second)
    {
      std::size_t remaining = segment.bytes.size() - segment.offset;
      queued_bytes_ -= remaining;
      reserved_bytes_ -= segment.bytes.size();
      BufferBudget::release(segment.bytes.size());
      ServerMetrics::instance().send_queue_bytes_removed(remaining);
    }
    send_queues_.erase(it);
  }
  h3_.on_stream_closed(stream_id, app_error);
}
