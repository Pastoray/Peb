#include "peb/http_response.hpp"
#include <gtest/gtest.h>

TEST(HttpResponseTest, EnableChunkedEncodingModifiesHeaders)
{
  HttpResponse res;
  res.set_body("temporary body", "text/plain");

  // Define a dummy chunk generator lambda
  int counter = 0;
  auto generator = [&counter]() -> std::optional<std::string>
  {
    if (counter++ < 2)
      return "chunk_data";
    return std::nullopt;
  };

  // Switch to chunked mode
  res.enable_chunked_encoding("application/json", generator);

  EXPECT_TRUE(res.use_chunked_encoding);
  EXPECT_EQ(res.headers["Content-Type"], "application/json");
  EXPECT_EQ(res.headers["Transfer-Encoding"], "chunked");

  // Content-Length must be erased as it's mutually exclusive with chunked
  EXPECT_EQ(res.headers.count("Content-Length"), 0);

  // Verify headers-only serialization doesn't contain the body string
  std::string headers_str = res.headers_only_to_string();
  EXPECT_TRUE(
    headers_str.find("Transfer-Encoding: chunked") != std::string::npos);
  EXPECT_TRUE(headers_str.find("Content-Length") == std::string::npos);
}
