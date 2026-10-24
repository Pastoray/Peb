#include "peb/backend_pool.hpp"
#include "peb/hpack.hpp"
#include "peb/qpack.hpp"
#include "peb/router.hpp"
#include <benchmark/benchmark.h>
#include <string>
#include <vector>

inline const std::string static_root = "./public";
static void BM_BackendPool_Pick(benchmark::State& state)
{
  static std::vector<std::string> specs = {
    "127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003", "127.0.0.1:9004"
  };
  static BackendPool pool(specs, "/health", std::chrono::hours(1));

  for (auto _ : state)
  {
    Backend* b = pool.pick_backend();
    benchmark::DoNotOptimize(b);
  }
}
BENCHMARK(BM_BackendPool_Pick);
BENCHMARK(BM_BackendPool_Pick)->Threads(4);
BENCHMARK(BM_BackendPool_Pick)->Threads(8);

static void BM_Hpack_HuffmanDecode(benchmark::State& state)
{
  // Valid Huffman-encoded string representing a browser request header segment
  std::vector<uint8_t> compressed_input = { 0xa8,
    0xeb,
    0x10,
    0x64,
    0x9c,
    0xbf,
    0x25,
    0x5f,
    0x24,
    0x1d,
    0x7f,
    0x42,
    0xaa,
    0x9f,
    0xff,
    0x07 };

  for (auto _ : state)
  {
    auto result =
      hpack::huffman_decode(compressed_input.data(), compressed_input.size());
    benchmark::DoNotOptimize(result);
  }
  state.SetBytesProcessed(state.iterations() * compressed_input.size());
}
BENCHMARK(BM_Hpack_HuffmanDecode);

static void BM_QpackEncodeHeaders(benchmark::State& state)
{
  qpack::Encoder encoder;
  const std::vector<qpack::HeaderField> fields = {
    {":status", "200"}, {"content-type", "application/json"},
    {"cache-control", "no-cache"}, {"x-request-id", "0123456789abcdef"}
  };
  const auto encoded_size = encoder.encode(fields).size();
  for (auto _ : state) {
    auto encoded = encoder.encode(fields);
    benchmark::DoNotOptimize(encoded);
  }
  state.SetBytesProcessed(state.iterations() * encoded_size);
}
BENCHMARK(BM_QpackEncodeHeaders);

static void BM_QpackDecodeHeaders(benchmark::State& state)
{
  qpack::Encoder encoder;
  qpack::Decoder decoder;
  const std::vector<qpack::HeaderField> fields = {
    {":status", "200"}, {"content-type", "application/json"},
    {"cache-control", "no-cache"}, {"x-request-id", "0123456789abcdef"}
  };
  const auto encoded = encoder.encode(fields);
  for (auto _ : state) {
    auto decoded = decoder.decode(encoded.data(), encoded.size());
    benchmark::DoNotOptimize(decoded);
  }
  state.SetBytesProcessed(state.iterations() * encoded.size());
}
BENCHMARK(BM_QpackDecodeHeaders);

static void BM_Router_DeepMatch(benchmark::State& state)
{
  Router router(static_root);
  router.get(
    "/api/v1/users", [](const HttpRequest&) { return HttpResponse(); });
  router.get(
    "/api/v1/users/static", [](const HttpRequest&) { return HttpResponse(); });
  router.get("/api/v1/users/static/profile/settings",
    [](const HttpRequest&) { return HttpResponse(); });

  HttpRequest request{ "GET", "/api/v1/users/static/profile/settings" };

  for (auto _ : state)
  {
    auto response = router.route(request);
    benchmark::DoNotOptimize(response);
  }
}
BENCHMARK(BM_Router_DeepMatch);

BENCHMARK_MAIN();
