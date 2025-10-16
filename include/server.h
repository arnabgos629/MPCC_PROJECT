#ifndef SERVER_H
#define SERVER_H
#define MAX_CLIENTS 1024

#include <unistd.h>
#include <pthread.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include "protocol.h"


#define SINGAL_CLOSING_MESSAGE "\nGot close signal. Cleaning up...\n"
#define SERVER_CERTIFICATE "server.crt"
#define SERVER_KEY "server.key"
#define CERTIFICATE_OR_KEY_LOADING_ERROR_MESSAGE "Error loading server certificate/key"
#define SOCKET_FAILURE_MESSAGE "Socket creation failed"
#define BIND_FAILURE_MESSAGE "Bind failed"
#define LISTEN_FAILURE_MESSAGE "Listen failed"
#define UNABLE_TO_ACCEPT "Accept failed"
#define MEMORY_ALLOCATION_FAILED "Memory allocation failed"
#define THREAD_FAILURE "Thread creation failed"
#define MAX_PENDING_CONNECTIONS 16

typedef struct {
    SSL *ssl;
    int socket;
    char ip_addr[INET_ADDRSTRLEN];
    char userid[256];
    int authenticated;
    time_t time;
} client_t;

int add_client(client_t *cli);
void remove_client(client_t *cli);
void broadcast_message(const char *userid, const char *msg, client_t *sender);
int send_response(client_t *cli, mpcc_msg_type type, const char *message);
void *handle_client(void *arg);
void handle_sigint(int sig);

#endif
