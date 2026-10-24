#!/usr/bin/env python3
"""Small dependency-free HTTP load sweep for a running Peb instance."""

import argparse
import concurrent.futures
import http.client
import math
import ssl
import threading
import time
from urllib.parse import urlsplit


def metric_value(body, name):
    for line in body.splitlines():
        if line.startswith(name + " "):
            try:
                return int(float(line.split(None, 1)[1]))
            except (ValueError, IndexError):
                return 0
    return 0


def percentile(values, percentile_value):
    if not values:
        return 0.0
    values.sort()
    return values[min(len(values) - 1,
                      math.ceil(percentile_value * len(values)) - 1)]


def run_level(url, path, concurrency, duration, timeout):
    parsed = urlsplit(url)
    secure = parsed.scheme == "https"
    port = parsed.port or (443 if secure else 80)
    host = parsed.hostname
    request_path = path
    latencies = []
    latencies_lock = threading.Lock()
    counts = [0, 0]
    counts_lock = threading.Lock()
    barrier = threading.Barrier(concurrency + 1)
    deadline = time.monotonic() + duration

    def worker():
        ok = errors = 0
        samples = []
        barrier.wait()
        while time.monotonic() < deadline:
            connection = (http.client.HTTPSConnection(
                host, port, timeout=timeout,
                context=ssl._create_unverified_context()) if secure
                else http.client.HTTPConnection(host, port, timeout=timeout))
            started = time.perf_counter()
            try:
                connection.request("GET", request_path,
                                   headers={"Connection": "close"})
                response = connection.getresponse()
                response.read()
                elapsed = (time.perf_counter() - started) * 1000.0
                samples.append(elapsed)
                if 200 <= response.status < 400:
                    ok += 1
                else:
                    errors += 1
            except (OSError, http.client.HTTPException, TimeoutError):
                errors += 1
                time.sleep(0.01)
            finally:
                connection.close()
        with latencies_lock:
            latencies.extend(samples)
        with counts_lock:
            counts[0] += ok
            counts[1] += errors

    started = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(worker) for _ in range(concurrency)]
        barrier.wait()
        for future in futures:
            future.result()
    elapsed = time.perf_counter() - started

    metrics = ""
    try:
        metric_connection = (http.client.HTTPSConnection(
            host, port, timeout=timeout,
            context=ssl._create_unverified_context()) if secure
            else http.client.HTTPConnection(host, port, timeout=timeout))
        metric_connection.request("GET", "/metrics")
        metrics_response = metric_connection.getresponse()
        metrics = metrics_response.read().decode("utf-8", "replace")
        metric_connection.close()
    except (OSError, http.client.HTTPException, TimeoutError):
        pass

    total = counts[0] + counts[1]
    print(
        f"{concurrency},{elapsed:.2f},{counts[0] / elapsed:.2f},{total},"
        f"{counts[1]},{percentile(latencies, .50):.2f},"
        f"{percentile(latencies, .95):.2f},{percentile(latencies, .99):.2f},"
        f"{metric_value(metrics, 'peb_process_resident_memory_bytes')},"
        f"{metric_value(metrics, 'peb_buffered_bytes')},"
        f"{metric_value(metrics, 'peb_buffered_bytes_limit')},"
        f"{metric_value(metrics, 'peb_buffer_budget_rejections_total')},"
        f"{metric_value(metrics, 'peb_active_connections')},"
        f"{metric_value(metrics, 'peb_rejected_connections_total')},"
        f"{metric_value(metrics, 'peb_worker_queue_depth')},"
        f"{metric_value(metrics, 'peb_application_send_queue_bytes')},"
        f"{metric_value(metrics, 'peb_requests_total')},"
        f"{metric_value(metrics, 'peb_request_errors_total')},"
        f"{metric_value(metrics, 'peb_errors_total')}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--path", default="/api/health")
    parser.add_argument("--concurrency", default="1,8,32,64,128")
    parser.add_argument("--duration", type=float, default=10.0,
                        help="seconds per concurrency level")
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    levels = [int(value) for value in args.concurrency.split(",")]
    print("concurrency,seconds,requests_per_second,requests,errors,"
          "p50_ms,p95_ms,p99_ms,rss_bytes,buffered_bytes,"
          "buffered_bytes_limit,buffer_budget_rejections,active_connections,"
          "rejected_connections,worker_queue_depth,app_send_queue_bytes,server_requests,"
          "server_request_errors,server_errors")
    for concurrency in levels:
        if concurrency < 1:
            parser.error("concurrency levels must be positive")
        run_level(args.url, args.path, concurrency, args.duration, args.timeout)


if __name__ == "__main__":
    main()
