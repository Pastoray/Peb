#pragma once

#include "backend_pool.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include <chrono>

// Buffered protocol adapter used by the HTTP/2 and HTTP/3 reactors. The
// classic HTTP/1 proxy retains its end-to-end streaming relay.
HttpResponse proxy_buffered_request(const HttpRequest& request,
  BackendPool& backend_pool, std::chrono::seconds connect_timeout,
  std::chrono::seconds io_timeout, std::chrono::seconds request_deadline);
