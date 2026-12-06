/* Test stand-in for Puma's puma_http11 extension.
 * The policy library keys off this filename, then sees the same
 * SSL_CTX_set_min_proto_version(TLS1_VERSION) call Puma makes after
 * SSL_CTX_new.
 */
#include <openssl/ssl.h>

SSL_CTX *puma_http11_new_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());

    if (ctx == NULL)
        return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    /* Puma's default TLS 1.2 cipher list includes finite-field DHE. */
    if (SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL@STRENGTH") != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}
