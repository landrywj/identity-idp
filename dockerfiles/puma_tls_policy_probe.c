/* Prove Puma's context is TLS 1.3 + X25519MLKEM768 only, and that a
 * context created outside puma_http11 still completes TLS 1.2 ECDHE.
 * CERT and KEY are the ML-DSA-65 listener leaf. TLS 1.2 cannot
 * authenticate that leaf, so the non-Puma check uses a throwaway
 * RSA-3072 certificate from OpenSSL, freed before exit.
 * Run with LD_PRELOAD pointing at puma_tls_policy.so.
 *
 *   puma-tls-policy-probe CERT KEY STUB_SO
 */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void die(const char *msg)
{
    fprintf(stderr, "puma tls policy probe: %s\n", msg);
    ERR_print_errors_fp(stderr);
}

static SSL_CTX *load_server(const char *cert, const char *key, SSL_CTX *ctx)
{
    if (ctx == NULL)
        return NULL;
    if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
        die("could not load the server certificate");
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

static int handshake(SSL_CTX *server_ctx, int min_version, int max_version,
                     const char *groups, const char *ciphers, const char **group_out)
{
    SSL_CTX *client_ctx = NULL;
    SSL *client = NULL;
    SSL *server = NULL;
    BIO *client_wbio = NULL;
    BIO *server_rbio = NULL;
    BIO *server_wbio = NULL;
    BIO *client_rbio = NULL;
    int ok = 0;
    int steps = 0;
    int client_done = 0;
    int server_done = 0;

    if (group_out != NULL)
        *group_out = NULL;

    client_ctx = SSL_CTX_new(TLS_method());
    if (client_ctx == NULL)
        return 0;
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_min_proto_version(client_ctx, min_version);
    SSL_CTX_set_max_proto_version(client_ctx, max_version);
    if (groups != NULL && SSL_CTX_set1_groups_list(client_ctx, groups) != 1)
        goto done;
    if (ciphers != NULL && SSL_CTX_set_cipher_list(client_ctx, ciphers) != 1)
        goto done;

    if (BIO_new_bio_pair(&client_wbio, 0, &server_rbio, 0) != 1 ||
        BIO_new_bio_pair(&server_wbio, 0, &client_rbio, 0) != 1)
        goto done;

    client = SSL_new(client_ctx);
    server = SSL_new(server_ctx);
    if (client == NULL || server == NULL)
        goto done;
    SSL_set_bio(client, client_rbio, client_wbio);
    SSL_set_bio(server, server_rbio, server_wbio);
    client_rbio = client_wbio = server_rbio = server_wbio = NULL;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    while (steps++ < 32 && (!client_done || !server_done)) {
        if (!client_done) {
            int r = SSL_connect(client);
            if (r == 1) {
                client_done = 1;
            } else {
                int err = SSL_get_error(client, r);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
                    goto done;
            }
        }
        if (!server_done) {
            int r = SSL_accept(server);
            if (r == 1) {
                server_done = 1;
            } else {
                int err = SSL_get_error(server, r);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
                    goto done;
            }
        }
    }

    ok = client_done && server_done;
    if (ok && group_out != NULL) {
        int nid = SSL_get_negotiated_group(server);
        *group_out = SSL_group_to_name(server, nid);
    }

done:
    SSL_free(client);
    SSL_free(server);
    BIO_free(client_wbio);
    BIO_free(server_rbio);
    BIO_free(server_wbio);
    BIO_free(client_rbio);
    SSL_CTX_free(client_ctx);
    ERR_clear_error();
    return ok;
}

static int expect_ok(const char *label, int got)
{
    if (got)
        return 1;
    fprintf(stderr, "puma tls policy probe: expected success: %s\n", label);
    return 0;
}

static int expect_fail(const char *label, int got)
{
    if (!got)
        return 1;
    fprintf(stderr, "puma tls policy probe: expected failure: %s\n", label);
    return 0;
}

static int file_is_mldsa65(const char *path, int private_key)
{
    BIO *bio = BIO_new_file(path, "r");
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int ok;

    if (bio == NULL)
        return 0;
    if (private_key) {
        pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    } else {
        cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        if (cert != NULL)
            pkey = X509_get_pubkey(cert);
    }
    ok = pkey != NULL && EVP_PKEY_is_a(pkey, "ML-DSA-65") == 1;
    EVP_PKEY_free(pkey);
    X509_free(cert);
    BIO_free(bio);
    return ok;
}

/* In-memory certificate so the TLS 1.2 proof does not depend on the
 * listener leaf. Not written to disk.
 */
static SSL_CTX *classical_tls12_ctx(void)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    X509_NAME *name;
    SSL_CTX *ctx = NULL;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);
    cert = X509_new();
    if (pkey == NULL || cert == NULL)
        goto done;
    if (ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) != 1)
        goto done;
    if (X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), 3600) == NULL)
        goto done;
    if (X509_set_pubkey(cert, pkey) != 1)
        goto done;
    name = X509_get_subject_name(cert);
    if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"tls12-probe",
                                   -1, -1, 0) != 1)
        goto done;
    if (X509_set_issuer_name(cert, name) != 1)
        goto done;
    if (X509_sign(cert, pkey, EVP_sha256()) == 0)
        goto done;

    ctx = SSL_CTX_new(TLS_method());
    if (ctx == NULL)
        goto done;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION) != 1 ||
        SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL@STRENGTH") != 1 ||
        SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, pkey) != 1) {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }

done:
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (ctx == NULL)
        die("could not build the TLS 1.2 probe certificate");
    return ctx;
}

int main(int argc, char **argv)
{
    const char *cert;
    const char *key;
    const char *stub_path;
    void *stub;
    SSL_CTX *(*puma_new)(void);
    SSL_CTX *puma = NULL;
    SSL_CTX *plain = NULL;
    const char *group = NULL;
    int ok = 1;

    if (argc != 4) {
        fprintf(stderr, "usage: %s CERT KEY STUB_SO\n", argv[0]);
        return 2;
    }
    cert = argv[1];
    key = argv[2];
    stub_path = argv[3];
    if (strstr(stub_path, "puma_http11") == NULL) {
        die("stub path must contain puma_http11");
        return 1;
    }

    stub = dlopen(stub_path, RTLD_NOW);
    if (stub == NULL) {
        fprintf(stderr, "puma tls policy probe: dlopen: %s\n", dlerror());
        return 1;
    }
    puma_new = dlsym(stub, "puma_http11_new_ctx");
    if (puma_new == NULL) {
        die("stub is missing puma_http11_new_ctx");
        return 1;
    }

    if (!file_is_mldsa65(cert, 0) || !file_is_mldsa65(key, 1)) {
        die("listener certificate is not ML-DSA-65");
        return 1;
    }

    puma = load_server(cert, key, puma_new());
    if (puma == NULL)
        return 1;
    if (SSL_CTX_get_min_proto_version(puma) != TLS1_3_VERSION) {
        fprintf(stderr, "puma tls policy probe: minimum protocol is %ld, want TLS 1.3\n",
                (long)SSL_CTX_get_min_proto_version(puma));
        return 1;
    }

    ok &= expect_ok("hybrid",
                    handshake(puma, TLS1_3_VERSION, TLS1_3_VERSION,
                              "X25519MLKEM768", NULL, &group) &&
                        group != NULL && strcmp(group, "X25519MLKEM768") == 0);
    if (group != NULL && strcmp(group, "X25519MLKEM768") != 0)
        fprintf(stderr, "puma tls policy probe: negotiated %s\n", group);

    ok &= expect_fail("TLS 1.2 ECDHE",
                      handshake(puma, TLS1_2_VERSION, TLS1_2_VERSION,
                                "X25519:secp256r1",
                                "ECDHE-RSA-AES128-GCM-SHA256", NULL));
    ok &= expect_fail("TLS 1.2 DHE",
                      handshake(puma, TLS1_2_VERSION, TLS1_2_VERSION,
                                NULL, "DHE-RSA-AES128-GCM-SHA256", NULL));
    ok &= expect_fail("TLS 1.3 X25519",
                      handshake(puma, TLS1_3_VERSION, TLS1_3_VERSION,
                                "X25519", NULL, NULL));

    plain = classical_tls12_ctx();
    if (plain == NULL)
        return 1;
    ok &= expect_ok("non-puma TLS 1.2 ECDHE",
                    handshake(plain, TLS1_2_VERSION, TLS1_2_VERSION,
                              "X25519:secp256r1",
                              "ECDHE-RSA-AES128-GCM-SHA256", NULL));

    SSL_CTX_free(puma);
    SSL_CTX_free(plain);
    if (!ok)
        return 1;
    printf("puma tls policy probe ok\n");
    return 0;
}
