/* SPDX-License-Identifier: Apache-2.0 */

/* Verifies: REQ-BUILD-756. Technique: partition, scenario. Oracle: specification, relation.

   A TLS handshake between a client and a server of the line's own
   OpenSSL, in one process over a pair of memory BIOs: a certificate made
   here, P-256's, for a name of its own, the client holding it as its one
   trust anchor and asking for that name (RFC 6125); then for each version
   the line builds -- TLS 1.3 (RFC 8446), TLS 1.2 (RFC 5246), and TLS 1.1
   (RFC 4346) and TLS 1.0 (RFC 2246), both kept by decision 0261 for the
   TLS checker, at security level 0 where OpenSSL 3 admits them --
   the handshake, the version and cipher both sides agree, the peer's
   certificate verified by name, and a message each way read as it was
   written. TLS 1.3's key exchange is by the group the line's build
   offers first, its name said. A client asking a name the certificate
   does not carry is refused. The model read is the release's own
   test/sslapitest.c, never run (D-20261225-0414-8). */

#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int cases;
static int failed;

static void held(int holds, const char *what)
{
    ++cases;
    if (!holds) {
        ++failed;
        printf("atomos proof openssl: %s\n", what);
        ERR_print_errors_fp(stdout);
    }
    ERR_clear_error();
}

static const char *const NAME = "proof.atomos.test";

/* A self-signed certificate for NAME, its key P-256's. */
static X509 *certified(EVP_PKEY **key)
{
    *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *certificate = X509_new();
    if (*key == NULL || certificate == NULL)
        return NULL;
    X509_set_version(certificate, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(certificate), 1);
    X509_gmtime_adj(X509_getm_notBefore(certificate), -60);
    X509_gmtime_adj(X509_getm_notAfter(certificate), 3600);
    X509_set_pubkey(certificate, *key);
    X509_NAME *name = X509_get_subject_name(certificate);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)NAME, -1, -1, 0);
    X509_set_issuer_name(certificate, name);
    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, certificate, certificate, NULL, NULL, 0);
    static const char *const extensions[][2] = {
        {"subjectAltName", "DNS:proof.atomos.test"},
        {"basicConstraints", "critical,CA:TRUE"},
        {"keyUsage", "critical,digitalSignature,keyCertSign"},
    };
    for (size_t each = 0; each < sizeof extensions / sizeof extensions[0]; ++each) {
        X509_EXTENSION *extension =
            X509V3_EXT_conf(NULL, &context, extensions[each][0], extensions[each][1]);
        if (extension == NULL)
            return NULL;
        X509_add_ext(certificate, extension, -1);
        X509_EXTENSION_free(extension);
    }
    if (X509_sign(certificate, *key, EVP_sha256()) == 0)
        return NULL;
    return certificate;
}

/* Both sides' handshake driven to its end over the BIO pair: 1 where both
   finished, 0 where one failed. */
static int shaken(SSL *client, SSL *server)
{
    int client_done = 0, server_done = 0;
    for (int round = 0; round < 64 && !(client_done && server_done); ++round) {
        if (!client_done) {
            int result = SSL_do_handshake(client);
            if (result == 1)
                client_done = 1;
            else if (SSL_get_error(client, result) != SSL_ERROR_WANT_READ)
                return 0;
        }
        if (!server_done) {
            int result = SSL_do_handshake(server);
            if (result == 1)
                server_done = 1;
            else if (SSL_get_error(server, result) != SSL_ERROR_WANT_READ)
                return 0;
        }
    }
    return client_done && server_done;
}

/* A message from `from` read by `to` as it was written. */
static int carried(SSL *from, SSL *to, const char *message)
{
    char read_back[64];
    int length = (int)strlen(message);
    size_t got = 0;
    return SSL_write(from, message, length) == length
           && SSL_read_ex(to, read_back, sizeof read_back, &got) == 1 && got == (size_t)length
           && memcmp(read_back, message, got) == 0;
}

/* The client's verification of the last handshake: X509_V_OK, or why not. */
static long verified;

/* A handshake at `version` alone, the client asking for `asked`: whether it
   held, each side's version and cipher said. */
static int handshake(X509 *certificate, EVP_PKEY *key, int version, int level,
                     const char *ciphers, const char *asked, const char *label)
{
    SSL_CTX *server_context = SSL_CTX_new(TLS_server_method());
    SSL_CTX *client_context = SSL_CTX_new(TLS_client_method());
    int ready = server_context != NULL && client_context != NULL
                && SSL_CTX_use_certificate(server_context, certificate) == 1
                && SSL_CTX_use_PrivateKey(server_context, key) == 1
                && X509_STORE_add_cert(SSL_CTX_get_cert_store(client_context), certificate) == 1;
    SSL_CTX *contexts[] = {server_context, client_context};
    for (size_t each = 0; ready && each < 2; ++each) {
        SSL_CTX_set_security_level(contexts[each], level);
        ready = SSL_CTX_set_min_proto_version(contexts[each], version) == 1
                && SSL_CTX_set_max_proto_version(contexts[each], version) == 1
                && (ciphers == NULL || SSL_CTX_set_cipher_list(contexts[each], ciphers) == 1);
    }
    if (ready)
        SSL_CTX_set_verify(client_context, SSL_VERIFY_PEER, NULL);
    SSL *server = ready ? SSL_new(server_context) : NULL;
    SSL *client = ready ? SSL_new(client_context) : NULL;
    BIO *client_end = NULL, *server_end = NULL;
    int held_all = server != NULL && client != NULL
                   && BIO_new_bio_pair(&client_end, 0, &server_end, 0) == 1;
    if (held_all) {
        SSL_set_bio(client, client_end, client_end);
        SSL_set_bio(server, server_end, server_end);
        SSL_set_connect_state(client);
        SSL_set_accept_state(server);
        held_all = SSL_set_tlsext_host_name(client, asked) == 1
                   && SSL_set1_host(client, asked) == 1 && shaken(client, server)
                   && SSL_version(client) == version && SSL_version(server) == version
                   && SSL_get_verify_result(client) == X509_V_OK
                   && strcmp(SSL_get_cipher_name(client), SSL_get_cipher_name(server)) == 0
                   && carried(client, server, "from the client")
                   && carried(server, client, "from the server");
        if (held_all) {
            const char *group = NULL;
            if (version == TLS1_3_VERSION)
                group = SSL_group_to_name(client, SSL_get_negotiated_group(client));
            printf("atomos proof openssl: %s: %s, %s%s%s\n", label, SSL_get_version(client),
                   SSL_get_cipher_name(client), group != NULL ? ", group " : "",
                   group != NULL ? group : "");
        }
    }
    verified = client != NULL ? SSL_get_verify_result(client) : -1;
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(client_context);
    SSL_CTX_free(server_context);
    return held_all;
}

int main(void)
{
    EVP_PKEY *key = NULL;
    X509 *certificate = certified(&key);
    held(certificate != NULL, "a certificate made for the handshakes");
    if (certificate == NULL)
        return 1;
    held(handshake(certificate, key, TLS1_3_VERSION, 2, NULL, NAME, "TLS 1.3"),
         "a TLS 1.3 handshake, verified by name, a message each way");
    held(handshake(certificate, key, TLS1_2_VERSION, 2, "ECDHE-ECDSA-AES128-GCM-SHA256", NAME,
                   "TLS 1.2"),
         "a TLS 1.2 handshake, verified by name, a message each way");
    held(handshake(certificate, key, TLS1_1_VERSION, 0, "ECDHE-ECDSA-AES128-SHA@SECLEVEL=0", NAME,
                   "TLS 1.1"),
         "a TLS 1.1 handshake at security level 0 (decision 0261)");
    held(handshake(certificate, key, TLS1_VERSION, 0, "ECDHE-ECDSA-AES128-SHA@SECLEVEL=0", NAME,
                   "TLS 1.0"),
         "a TLS 1.0 handshake at security level 0 (decision 0261)");
    ERR_clear_error();
    held(!handshake(certificate, key, TLS1_3_VERSION, 2, NULL, "other.atomos.test",
                    "another name")
             && verified == X509_V_ERR_HOSTNAME_MISMATCH,
         "a client asking a name the certificate lacks refused, for the name");
    printf("atomos proof openssl: handshakes, %d cases, %d failed\n", cases, failed);
    X509_free(certificate);
    EVP_PKEY_free(key);
    return failed == 0 ? 0 : 1;
}
