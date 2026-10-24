#!/usr/bin/env python3
"""End-to-end slow-client, protocol, overload, and shutdown checks for Peb."""

import concurrent.futures
import http.client
import os
import signal
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CERT = ROOT / "certs/server.crt"
KEY = ROOT / "certs/server.key"


def free_port(sock_type=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, sock_type) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port, process, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"server exited during startup ({process.returncode})")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"server did not listen on port {port}")


def curl_version(url, option):
    result = subprocess.run(
        ["curl", "--silent", "--show-error", "--insecure", option,
         "--max-time", "8", "--output", os.devnull,
         "--write-out", "%{http_version}", url],
        text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"curl {option} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def http_get(port, path="/api/health", timeout=2):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("GET", path, headers={"Connection": "close"})
    response = conn.getresponse()
    body = response.read()
    status = response.status
    conn.close()
    return status, body


def slow_upload(port):
    payload = b"upload-flow-" * 24000
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    sock.settimeout(5)
    sock.sendall(
        f"POST /api/echo HTTP/1.1\r\nHost: localhost\r\n"
        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode())
    for offset in range(0, len(payload), 16 * 1024):
        sock.sendall(payload[offset:offset + 16 * 1024])
        time.sleep(0.01)
    response = bytearray()
    while True:
        part = sock.recv(65536)
        if not part:
            break
        response.extend(part)
    sock.close()
    header_end = response.find(b"\r\n\r\n")
    if header_end < 0 or response[header_end + 4:] != payload:
        raise AssertionError("slow upload echo did not match the original payload")


def slow_reader_and_health(port):
    payload = b"slow-reader-response-" * 380000  # about 8 MiB
    sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.settimeout(3)
    sock.sendall(
        f"POST /api/echo HTTP/1.1\r\nHost: localhost\r\n"
        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode())
    sock.sendall(payload)
    time.sleep(0.25)  # leave the large response unread so TCP send flow-control stalls
    started = time.monotonic()
    status, body = http_get(port, timeout=2)
    elapsed = time.monotonic() - started
    sock.close()
    if status != 200 or b"ok" not in body:
        raise AssertionError(f"health check failed while another client was slow: {status}")
    if elapsed >= 2:
        raise AssertionError(f"slow reader stalled unrelated request for {elapsed:.2f}s")


def metrics_value(port, name):
    status, body = http_get(port, "/metrics")
    if status != 200:
        raise AssertionError(f"metrics endpoint returned HTTP {status}")
    prefix = (name + " ").encode()
    for line in body.splitlines():
        if line.startswith(prefix):
            return int(float(line[len(prefix):]))
    raise AssertionError(f"metric {name} missing")


def overload_check(port):
    baseline = metrics_value(port, "peb_rejected_connections_total")
    held = [socket.create_connection(("127.0.0.1", port), timeout=2)
            for _ in range(8)]
    time.sleep(0.2)
    extras = []
    for _ in range(20):
        try:
            extras.append(socket.create_connection(("127.0.0.1", port), timeout=1))
        except OSError:
            pass
    time.sleep(0.2)
    for sock in held[:2]:
        sock.close()
    time.sleep(0.2)
    rejected = metrics_value(port, "peb_rejected_connections_total")
    for sock in held[2:] + extras:
        sock.close()
    if rejected <= baseline:
        raise AssertionError("connection cap did not increment rejected-connection metrics")


def sustained_load_shutdown(process, port):
    stop = threading.Event()
    successes = 0
    successes_lock = threading.Lock()

    def worker():
        nonlocal successes
        while not stop.is_set():
            try:
                status, _ = http_get(port, timeout=1)
                if status == 200:
                    with successes_lock:
                        successes += 1
            except (OSError, http.client.HTTPException, TimeoutError):
                if stop.is_set():
                    return
                time.sleep(0.01)

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futures = [pool.submit(worker) for _ in range(8)]
    time.sleep(0.5)
    os.kill(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=12)
    finally:
        stop.set()
        for future in futures:
            future.result(timeout=3)
        pool.shutdown(wait=True)
    if process.returncode != 0:
        raise AssertionError(f"server exited with status {process.returncode} on SIGTERM")
    if successes == 0:
        raise AssertionError("sustained-load phase completed no requests before shutdown")
    return successes


def launch(args, logfile):
    return subprocess.Popen(args, cwd=ROOT, stdout=logfile, stderr=subprocess.STDOUT)


def main():
    if not (ROOT / "build/peb_epoll").exists() or not (ROOT / "build/peb").exists():
        raise SystemExit("build/peb_epoll and build/peb must exist; build the project first")

    with tempfile.TemporaryDirectory(prefix="peb-protocol-load-") as temporary:
        log_dir = Path(temporary)
        epoll_http, epoll_https = free_port(), free_port()
        epoll_log = (log_dir / "epoll.log").open("w")
        epoll = launch([
            str(ROOT / "build/peb_epoll"), str(epoll_http), str(epoll_https),
            str(ROOT / "public"), str(CERT), str(KEY), "", "false", "1", "8"
        ], epoll_log)
        try:
            wait_port(epoll_http, epoll)
            wait_port(epoll_https, epoll)
            if http_get(epoll_http)[0] != 200:
                raise AssertionError("plain HTTP/1.1 health check failed")

            h1_tls = curl_version(f"https://127.0.0.1:{epoll_https}/api/health", "--http1.1")
            if h1_tls != "1.1":
                raise AssertionError(f"TLS HTTP/1 negotiated HTTP/{h1_tls}")
            h2 = curl_version(f"https://127.0.0.1:{epoll_https}/api/health", "--http2")
            if h2 != "2":
                raise AssertionError(f"HTTP/2 ALPN was not negotiated (got {h2})")
            print("PASS TLS HTTP/1.1 and HTTP/2")

            slow_upload(epoll_http)
            slow_reader_and_health(epoll_http)
            print("PASS paced upload and slow-reader isolation")

            overload_check(epoll_http)
            print("PASS connection-cap overload accounting")

            completed = sustained_load_shutdown(epoll, epoll_http)
            epoll = None
            epoll_log.close()
            print(f"PASS graceful shutdown under sustained load ({completed} requests)")
        finally:
            if epoll is not None and epoll.poll() is None:
                epoll.send_signal(signal.SIGTERM)
                try:
                    epoll.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    epoll.kill()
                    epoll.wait()
            if not epoll_log.closed:
                epoll_log.close()

        http_port, https_port, quic_port = free_port(), free_port(), free_port(socket.SOCK_DGRAM)
        quic_log = (log_dir / "quic.log").open("w")
        quic_server = launch([
            str(ROOT / "build/peb"), str(http_port), str(https_port),
            str(ROOT / "public"), str(CERT), str(KEY), "", "false", str(quic_port)
        ], quic_log)
        try:
            wait_port(http_port, quic_server)
            quic_url = f"https://127.0.0.1:{quic_port}/api/health"
            h3 = curl_version(quic_url, "--http3-only")
            if h3 != "3":
                raise AssertionError(f"HTTP/3 was not negotiated (got {h3})")
            print("PASS HTTP/3 over QUIC")
        finally:
            if quic_server.poll() is None:
                quic_server.send_signal(signal.SIGTERM)
                try:
                    quic_server.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    quic_server.kill()
                    quic_server.wait()
            quic_log.close()


if __name__ == "__main__":
    main()
