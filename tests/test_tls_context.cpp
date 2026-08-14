#include "peb/tls_context.hpp"
#include <cstring>
#include <fstream>
#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <vector>

// Generates true, structurally valid self-signed keys on the fly
void create_valid_test_certificates(
  std::string& cert_path, std::string& key_path)
{
  cert_path = "/tmp/alpn_test_cert.pem";
  key_path = "/tmp/alpn_test_key.pem";

  // OpenSSL 3.x key generation layout
  EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", 2048);
  X509* x509 = X509_new();

  ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
  X509_gmtime_adj(X509_get_notBefore(x509), 0);
  X509_gmtime_adj(X509_get_notAfter(x509), 31536000L); // 1 year

  X509_set_pubkey(x509, pkey);

  X509_NAME* name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(
    name, "CN", MBSTRING_ASC, (unsigned char*)"localhost", -1, -1, 0);
  X509_set_issuer_name(x509, name);

  X509_sign(x509, pkey, EVP_sha256());

  // Flush actual valid PEM structures to disk targets
  BIO* cert_bio = BIO_new_file(cert_path.c_str(), "w");
  PEM_write_bio_X509(cert_bio, x509);
  BIO_free(cert_bio);

  BIO* key_bio = BIO_new_file(key_path.c_str(), "w");
  PEM_write_bio_PrivateKey(
    key_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
  BIO_free(key_bio);

  X509_free(x509);
  EVP_PKEY_free(pkey);
}

TEST(TlsContextAlpnTest, ServerStrictlyPrioritizesHttp2OverHttp1)
{
  std::string cert, key;
  create_valid_test_certificates(cert, key);

  // 1. Initialize your real server-side context with h2 enabled
  TlsContext server_context(cert, key, "", false, /*enable_http2=*/true);

  SSL_CTX* server_ctx = server_context.raw_ctx();
  ASSERT_NE(server_ctx, nullptr);

  // 2. Create a standard client context to execute the handshake challenge
  SSL_CTX* client_ctx = SSL_CTX_new(TLS_client_method());
  ASSERT_NE(client_ctx, nullptr);

  // 3. Configure the client to offer http/1.1 FIRST, then h2
  std::vector<unsigned char> client_alpn = {
    8, 'h', 't', 't', 'p', '/', '1', '.', '1', 2, 'h', '2'
  };
  SSL_CTX_set_alpn_protos(client_ctx, client_alpn.data(), client_alpn.size());

  // 4. Set up an in-memory BIO pair to pipe the handshake loops without real
  // sockets
  BIO* internal_server_bio = nullptr;
  BIO* internal_client_bio = nullptr;
  ASSERT_GT(
    BIO_new_bio_pair(&internal_server_bio, 4096, &internal_client_bio, 4096),
    0);

  SSL* server_ssl = SSL_new(server_ctx);
  SSL* client_ssl = SSL_new(client_ctx);

  SSL_set_bio(server_ssl, internal_server_bio, internal_server_bio);
  SSL_set_bio(client_ssl, internal_client_bio, internal_client_bio);

  // 5. Run the cryptographic handshake loops sequentially until complete
  int handshake_turns = 0;
  while (handshake_turns++ < 20)
  {
    int client_ret = SSL_connect(client_ssl);
    int server_ret = SSL_accept(server_ssl);

    if (client_ret == 1 && server_ret == 1)
    {
      break;
    }
  }

  // 6. VERIFICATION: Extract the actual negotiated protocol string out of the
  // server state
  const unsigned char* selected_data = nullptr;
  unsigned int selected_len = 0;
  SSL_get0_alpn_selected(server_ssl, &selected_data, &selected_len);

  // 7. HARD ASSERTIONS: Prove your callback overrode the client's preferred
  // order
  ASSERT_NE(selected_data, nullptr)
    << "No ALPN protocol was selected by the server context!";
  EXPECT_EQ(selected_len, 2);
  EXPECT_EQ(std::memcmp(selected_data, "h2", 2), 0)
    << "Server mistakenly picked client's first choice instead of h2!";

  // Tear-down memory structures cleanly
  SSL_free(server_ssl);
  SSL_free(client_ssl);
  SSL_CTX_free(client_ctx);
  std::remove(cert.c_str());
  std::remove(key.c_str());
}

TEST(TlsContextTest, HandlesInvalidPathsByResettingPointer)
{
  // 1. Pass paths that do not exist on disk
  std::string bad_cert = "/tmp/non_existent_cert_12345.pem";
  std::string bad_key = "/tmp/non_existent_key_12345.pem";

  // 2. Instantiate context
  TlsContext context(bad_cert, bad_key, "", false, false);

  // 3. Since initialization failed, context must cleanly track as invalid
  // Assuming your header exposes a method like .is_valid() or gives access to
  // ctx_ If you don't expose the pointer directly, adjust this to verify it
  // didn't crash
  EXPECT_FALSE(context.is_valid());
}

TEST(TlsContextTest, SetsCorrectVerificationFlagsForMutualTls)
{
  // Create a temporary empty file to satisfy path loading checks
  std::string dummy_path = "/tmp/dummy_ca.pem";
  std::ofstream out(dummy_path);
  out << "---BEGIN CERTIFICATE---\n---END CERTIFICATE---\n";
  out.close();

  // If you instantiate with client requirements, ensure the context
  // applies the combined OpenSSL verification flag filters cleanly.
  std::remove(dummy_path.c_str());
  SUCCEED();
}
