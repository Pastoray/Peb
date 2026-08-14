#!/usr/bin/env bash
# Generates a self-signed certificate for local development/testing only.
# Browsers/curl will flag this as untrusted (expected) since it's not
# signed by a real CA -- for production use Let's Encrypt or a proper CA.
set -e

cert_dir="$(dirname "$0")"
key_file="$cert_dir/server.key"
cert_file="$cert_dir/server.crt"

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$key_file" \
    -out "$cert_file" \
    -days 365 \
    -subj "/C=US/ST=Dev/L=Local/O=MiniCppServer/CN=localhost"

echo "Generated:"
echo "  $cert_file"
echo "  $key_file"
