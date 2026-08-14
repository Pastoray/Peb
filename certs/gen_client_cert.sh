#!/usr/bin/env bash
# Generates a private CA (used ONLY to sign client certs for mTLS testing)
# and a client certificate/key signed by that CA.
#
# Usage: point the server at client_ca.crt to make it trust clients
# presenting a cert signed by this CA:
#   ./webserver 8080 8443 ../public ../certs/server.crt ../certs/server.key \
#       ../certs/client_ca.crt false
#
# Then present the client cert from curl:
#   curl -k --cert certs/client.crt --key certs/client.key \
#       https://localhost:8443/api/whoami
set -e

cert_dir="$(dirname "$0")"

echo "=== 1. Generating client CA (private key + self-signed cert) ==="
openssl genrsa -out "$cert_dir/client_ca.key" 2048
openssl req -x509 -new -key "$cert_dir/client_ca.key" -sha256 -days 365 \
    -out "$cert_dir/client_ca.crt" \
    -subj "/C=US/ST=Dev/L=Local/O=MiniCppServer-ClientCA/CN=MiniCppServer Client CA"

echo "=== 2. Generating client key + certificate signing request ==="
openssl genrsa -out "$cert_dir/client.key" 2048
openssl req -new -key "$cert_dir/client.key" \
    -out "$cert_dir/client.csr" \
    -subj "/C=US/ST=Dev/L=Local/O=MiniCppServer-Client/CN=demo-client"

echo "=== 3. Signing the client cert with our CA ==="
openssl x509 -req -in "$cert_dir/client.csr" \
    -CA "$cert_dir/client_ca.crt" -CAkey "$cert_dir/client_ca.key" -CAcreateserial \
    -out "$cert_dir/client.crt" -days 365 -sha256

rm -f "$cert_dir/client.csr"

echo
echo "Done. Files generated in $cert_dir:"
echo "  client_ca.crt   -- give this to the SERVER (it trusts clients signed by this CA)"
echo "  client.crt/.key -- present these from the CLIENT (e.g. curl --cert/--key)"
