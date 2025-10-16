#ifndef SSL_UTILS_H
#define SSL_UTILS_H

#include <openssl/err.h>
#include <openssl/ssl.h>

void init_openssl();
void cleanup_openssl();
SSL_CTX *create_ssl_context(int is_server);
void report_and_exit(const char *msg);

#endif
