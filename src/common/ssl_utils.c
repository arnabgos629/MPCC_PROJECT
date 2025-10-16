#include "../../include/ssl_utils.h"
#include <stdio.h>
#include <stdlib.h>

void init_openssl() {
    // load human readable messages for OpenSSL
    SSL_load_error_strings();
    // initialize the ssl algos
    OpenSSL_add_ssl_algorithms();
}

void cleanup_openssl() {
    // frees memory used by algorithm tables
    EVP_cleanup();
}

void report_and_exit(const char *msg) {
    perror(msg);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

SSL_CTX *create_ssl_context(int is_server) {
    // define protocol version and behaviour
    const SSL_METHOD *method;
    // ssl context to store configs
    SSL_CTX *ctx;

    // choose method based on if server or client is using it
    method = is_server ? TLS_server_method() : TLS_client_method();

    // allocate and initialize the context
    ctx = SSL_CTX_new(method);
    if (!ctx) {
        report_and_exit("Unable to create SSL context");
    }
    return ctx;
}
