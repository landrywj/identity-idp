/* Apply the puma_server OpenSSL config only to Puma.
 *
 * Puma 7.2 MiniSSL has no group list and no TLS 1.3 minimum. SSL_CTX_new
 * does apply system_default, and Puma then calls
 * SSL_CTX_set_min_proto_version(TLS1_VERSION), which undoes MinProtocol.
 * system_default is also libpq's policy. Narrowing that section to the
 * hybrid would make sslmode=prefer fall back to cleartext when RDS does
 * not offer ML-KEM. This file is loaded with LD_PRELOAD and only changes
 * contexts whose caller is the puma_http11 extension.
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static SSL_CTX *(*real_SSL_CTX_new)(const SSL_METHOD *);
static long (*real_SSL_CTX_ctrl)(SSL_CTX *, int, long, void *);
static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;
static pthread_once_t index_once = PTHREAD_ONCE_INIT;
static int ex_idx = -1;

static void resolve_syms(void)
{
    real_SSL_CTX_new = dlsym(RTLD_NEXT, "SSL_CTX_new");
    real_SSL_CTX_ctrl = dlsym(RTLD_NEXT, "SSL_CTX_ctrl");
}

static void make_index(void)
{
    ex_idx = SSL_CTX_get_ex_new_index(0, "puma-tls-policy", NULL, NULL, NULL);
}

static int caller_is_puma(void *caller)
{
    Dl_info info;

    if (caller == NULL || dladdr(caller, &info) == 0 || info.dli_fname == NULL)
        return 0;
    return strstr(info.dli_fname, "puma_http11") != NULL;
}

static int is_puma_ctx(const SSL_CTX *ctx)
{
    if (ex_idx < 0 || ctx == NULL)
        return 0;
    return SSL_CTX_get_ex_data(ctx, ex_idx) != NULL;
}

SSL_CTX *SSL_CTX_new(const SSL_METHOD *method)
{
    void *caller = __builtin_return_address(0);
    SSL_CTX *ctx;
    int puma = caller_is_puma(caller);

    pthread_once(&resolve_once, resolve_syms);
    if (real_SSL_CTX_new == NULL)
        return NULL;

    ctx = real_SSL_CTX_new(method);
    if (ctx == NULL || !puma)
        return ctx;

    pthread_once(&index_once, make_index);
    if (ex_idx < 0 || SSL_CTX_set_ex_data(ctx, ex_idx, (void *)1) != 1 ||
        SSL_CTX_config(ctx, "puma_server") != 1) {
        fprintf(stderr, "puma tls policy: puma_server config was not applied\n");
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* OpenSSL 3 implements SSL_CTX_set_min_proto_version as a macro around
 * SSL_CTX_ctrl, so Puma's call is this symbol, not a separate function.
 */
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg)
{
    pthread_once(&resolve_once, resolve_syms);
    pthread_once(&index_once, make_index);
    if (real_SSL_CTX_ctrl == NULL)
        return 0;
    if (cmd == SSL_CTRL_SET_MIN_PROTO_VERSION && is_puma_ctx(ctx) &&
        (larg == 0 || larg < TLS1_3_VERSION))
        larg = TLS1_3_VERSION;
    return real_SSL_CTX_ctrl(ctx, cmd, larg, parg);
}
