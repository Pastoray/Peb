#include "peb/http_request.hpp"
#include "peb/http_response.hpp"
#include "peb/router.hpp"
#include <gtest/gtest.h>

inline const std::string static_root = "./public";
TEST(RouterTest, RegistersAndMatchesValidRoutes)
{
  Router router(static_root);
  bool handler_executed = false;

  router.get("/api/v1/status",
    [&](const HttpRequest& req)
    {
      handler_executed = true;
      HttpResponse res;
      res.status_code = 200;
      return res;
    });

  // Create a mock incoming request matching our configuration
  HttpRequest mock_request;
  mock_request.method = "GET";
  mock_request.path = "/api/v1/status";

  // Trigger the router process
  HttpResponse matched_response = router.route(mock_request);

  EXPECT_TRUE(handler_executed);
  EXPECT_EQ(matched_response.status_code, 200);
}

// Test Case 2: Ensure the router throws or drops cleanly on unregistered
// endpoints (404 verification)
TEST(RouterTest, ReturnsErrorOnMissingPath)
{
  Router router(static_root);

  HttpRequest bad_request;
  bad_request.method = "GET";
  bad_request.path = "/this/does/not/exist";

  // Your routing framework should gracefully manage this, either throwing or
  // returning a 404 Adjust this assertion to match whether your codebase throws
  // an exception or populates a 404 response
  HttpResponse matched_response = router.route(bad_request);
  EXPECT_EQ(matched_response.status_code, 404);
}

// Test Case 3: Match a valid path but pass an unsupported HTTP method (405
// Method Not Allowed validation)
TEST(RouterTest, RejectsInvalidHttpMethodForExistingPath)
{
  Router router(static_root);
  router.get(
    "/dashboard", [](const HttpRequest& req) { return HttpResponse(); });

  HttpRequest wrong_method_request;
  wrong_method_request.method = "POST"; // Route only supports GET
  wrong_method_request.path = "/dashboard";

  HttpResponse response = router.route(wrong_method_request);
  EXPECT_EQ(response.status_code, 405);
}

TEST(RouterTest, HandlesOverlappingAndDeepPaths)
{
  Router router(static_root);

  router.get("/api/v1/users",
    [](const HttpRequest& req)
    {
      HttpResponse res;
      res.set_body("generic", "text/plain");
      return res;
    });

  router.get("/api/v1/users/static",
    [](const HttpRequest& req)
    {
      HttpResponse res;
      res.set_body("deep_static", "text/plain");
      return res;
    });

  auto response = router.route(HttpRequest{ "GET", "/api/v1/users/static" });
  EXPECT_EQ(response.body, "deep_static");
}

TEST(RouterTest, RejectsEmptyOrMalformedPaths)
{
  Router router(static_root);
  router.get("/index", [](const HttpRequest& req) { return HttpResponse(); });

  // Send malformed or empty paths straight through the routing logic
  auto response_empty = router.route(HttpRequest{ "GET", "" });
  auto response_no_slash = router.route(HttpRequest{ "GET", "index" });

  // Assert that the router drops these or resolves them to a 404
  EXPECT_EQ(response_empty.status_code, 404);
  EXPECT_EQ(response_no_slash.status_code, 404);
}

TEST(RouterTest, AdaptsStreamingPostRouteForBufferedTransports)
{
  Router router(static_root);
  std::string consumed;
  router.post_streaming("/upload", [&consumed](const HttpRequest&) {
    StreamingRequestSession session;
    session.on_body = [&consumed](std::string_view chunk) { consumed += chunk; };
    session.on_complete = [](const HttpRequest& request) {
      HttpResponse response;
      response.set_body(request.body, "text/plain");
      return response;
    };
    return session;
  });

  HttpRequest request;
  request.method = "POST";
  request.path = "/upload";
  request.body = "buffered payload";
  auto response = router.route(request);
  EXPECT_EQ(consumed, request.body);
  EXPECT_EQ(response.body, request.body);
}
