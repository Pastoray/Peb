#!/bin/bash
# Exit immediately if any command fails
set -e

echo "=== STAGE 1: Compiling High-Performance Targets ==="
cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j$(nproc) peb_epoll

echo -e "\n=== STAGE 2: Launching Asynchronous Epoll Reactor ==="
# Run your epoll server on port 8080 in the background
cd ..
./build/peb_epoll 8080 &
SERVER_PID=$!
cd build

# Give the kernel a brief moment to bind the listening socket
sleep 1

echo -e "\n=== STAGE 3: Saturating Server with High-Concurrency Load ==="
# Check if wrk is installed, fallback if missing
if ! command -v wrk &> /dev/null; then
    echo "Error: 'wrk' load testing tool is not installed."
    echo "Install via package manager (e.g., sudo apt install wrk / pacman -S wrk)"
    kill $SERVER_PID
    exit 1
fi

# Fire a high-density 10-second traffic blast with 100 concurrent connections
wrk -t4 -c100 -d10s https://127.0.0.1:8443/index

echo -e "\n=== STAGE 4: Cleaning Up Background Server Process ==="
# Gracefully kill the background server process using its PID
kill $SERVER_PID
wait $SERVER_PID 2>/dev/null || true

echo "Macro-benchmark complete!"

