#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "../../include/protocol.h"
#include "../../include/auth_utils.h"
#include "../../include/logger.h"
#include "../../include/ssl_utils.h"
#include "../../include/server.h"



// array for storing all clients
client_t *clients[MAX_CLIENTS];
// mutex to handle the above clients array
pthread_mutex_t clients_mutex = PTHREAD_MUTEX_INITIALIZER;
// server file descriptor
int server_fd;


int add_client(client_t *cli) {
    int i;
    pthread_mutex_lock(&clients_mutex);
    for (i = 0; i < MAX_CLIENTS; i++) {
        if (!clients[i]) {
            clients[i] = cli;
            pthread_mutex_unlock(&clients_mutex);
            return 0;
        }
    }
    pthread_mutex_unlock(&clients_mutex);
    return -1;
}

void remove_client(client_t *cli) {
    int i;
    pthread_mutex_lock(&clients_mutex);
    for (i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i] == cli) {
            close(clients[i]->socket);
            free(clients[i]);
            clients[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&clients_mutex);
}

void broadcast_message(const char *userid, const char *msg, client_t *sender) {
    int i;
    pthread_mutex_lock(&clients_mutex);
    // send message to every user
    for (i = 0; i < MAX_CLIENTS; i++) {

        // if client is authenticated and not the sender
        if (clients[i] && clients[i]->authenticated && clients[i] != sender  ) {
            // create message
            mpcc_header header;
            header.type = MPCC_MSG;
            header.userid_len = strlen(userid);
            header.msg_len = strlen(msg);

            // send head userid and message
            if(SSL_write(clients[i]->ssl, &header, sizeof(header))<=0 ||
                    SSL_write(clients[i]->ssl, userid, header.userid_len) <=0 ||
                    SSL_write(clients[i]->ssl, msg, header.msg_len)<=0){
                LOG(LOG_DEBUG, "Error when broadcasting message from '%s' to '%s'", userid,
                        clients[i]->userid);
            }else{
                LOG(LOG_DEBUG, "Broadcasted message from '%s' to '%s'", userid,
                        clients[i]->userid);
            }
            fflush(stdin);
        }
    }
    pthread_mutex_unlock(&clients_mutex);
}

int send_response(client_t *cli, mpcc_msg_type type, const char *message)   {
    // create message
    mpcc_header header;
    header.type = type;
    header.userid_len = 0;
    header.msg_len = strlen(message);
    // send a response to a client
    if( SSL_write(cli->ssl, &header, sizeof(header))<=0 || SSL_write(cli->ssl, message, header.msg_len)<=0){
        return -1;
    }
    return 0;
}
void *handle_client(void *arg) {
    client_t  *client= (client_t *)arg;
    int result,bytes;
    char userid[256] ={0},msg[BUF_SIZE] ={0} ;
    // add the new client in clients array
    if(add_client(client)==-1){
        LOG(LOG_WARNING, "Maximum number of users reached");
        goto breakwhile;
    }


    while(1){
        mpcc_header header;
        //read headers for client request
        bytes = SSL_read(client->ssl,&header,sizeof(header));
        // if connection got closed and didn't read any bytes
        if(bytes<=0){
            break;
        }

        memset(userid,0,sizeof(userid));
        memset(msg,0,BUF_SIZE);

        // read userid
        if (header.userid_len > 0 && header.userid_len < sizeof(userid)){
            if(SSL_read(client->ssl, userid, header.userid_len)!=header.userid_len){
                break;
            }
        }
        // read message
        if (header.msg_len > 0 && header.msg_len < sizeof(msg)){
            if(SSL_read(client->ssl, msg, header.msg_len)!=header.msg_len){
                break;
            }
        }

        // LOG(LOG_DEBUG,"Type: %d, useridlen:%d, msglen:%d ,userid:%s, msg:%s\n",header.type,header.userid_len,header.msg_len,userid,msg);
        switch(header.type){
            case MPCC_REG:

                // register user
                result = register_user(userid, msg);
                if (result == 1) {
                    // successfull registered
                    send_response(client, MPCC_ACK, SUCCESSFULL_REG_MSG);
                    goto breakwhile;
                } else if (result == 0) {
                    // user already exists
                    send_response(client, MPCC_ERR, USER_EXISTS_MSG);
                    goto breakwhile;
                } else {
                    // error
                    if(send_response(client, MPCC_ERR, SERVER_ERR_REG_MSG)==-1){
                        goto breakwhile;
                    }
                }
                break;

            case MPCC_AUTH:
                // authenticate client
                if (authenticate_user(userid, msg)) {
                    client->authenticated = 1;
                    strncpy(client->userid, userid, sizeof(client->userid) - 1);
                    // send acknowlegement to client
                    if(send_response(client, MPCC_ACK, AUTH_SUCCESS_MSG)==-1){
                        goto breakwhile;
                    }
                    LOG(LOG_INFO, "Client at %s authenticated as user '%s'",
                            client->ip_addr, client->userid);
                } else {
                    // errror
                    send_response(client, MPCC_ERR, AUTH_FAIL_MSG);
                    goto breakwhile;
                }
                break;

            case MPCC_MSG:
                // client clients message if it was autenticated
                if (client->authenticated) {
                    LOG(LOG_INFO, "[%s]: %s", client->userid, msg);
                    // send message to every user
                    broadcast_message(client->userid, msg, client);
                } else {
                    LOG(LOG_WARNING,
                            "Unauthenticated client at %s tried to send a message."  ,
                            client->ip_addr);
                    if(send_response(client, MPCC_ERR, NOT_AUTH_MSG)==-1){
                        goto breakwhile;
                    }
                }
                break;

            case MPCC_DISCONNECT:
                goto breakwhile;

            default:{
                        LOG(LOG_DEBUG,"Type: %d, useridlen:%d, msglen:%d ,userid:%s, msg:%s\n",header.type,header.userid_len,header.msg_len,userid,msg);
                        break;
                    }
        }
        fflush(stdout);
    }

breakwhile:
    // clear all resources
    LOG(LOG_INFO,"Cleaning client %s's resourses.",client->userid);
    fflush(stdout);
    remove_client(client);
    return NULL;
}


void handle_sigint(int sig) {
    int i;
    // intercpet ctrl+C
    LOG(LOG_INFO, SINGAL_CLOSING_MESSAGE );

    for (i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i]) {
            send_response(clients[i], MPCC_DISCONNECT,"");
        }
        free(clients[i]);
    }

    close(server_fd);
    cleanup_openssl();
    exit(0);
}
int main() {
    SSL_CTX *ctx;
    pthread_t tid;
    int opt;
    struct sockaddr_in address = {0};
    socklen_t addrlen = sizeof(address);
    int new_socket;
    client_t *client;

    // add signle handler
    signal(SIGINT, handle_sigint);


    // load messages and algos
    init_openssl();

    // file mutext for database
    auth_init();
    // create context 1 for server 0 for client
    ctx = create_ssl_context(1);

    // set certificate and private key
    if (!SSL_CTX_use_certificate_file(ctx, SERVER_CERTIFICATE , SSL_FILETYPE_PEM)   ||
            !SSL_CTX_use_PrivateKey_file(ctx, SERVER_KEY, SSL_FILETYPE_PEM))   {
        LOG(LOG_FATAL, CERTIFICATE_OR_KEY_LOADING_ERROR_MESSAGE );
    }


    opt = 1;


    // Create socket
    // AF_INET: IPv4
    // SOCK_STREAM: TCP
    // 0: Default protocol (TCP)
    // Returns a file descriptor (server_fd) for the socket.
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == -1) {
        LOG(LOG_FATAL,SOCKET_FAILURE_MESSAGE);
        exit(EXIT_FAILURE);
    }

    // SO_REUSEADDR: Allows reuse of the address if the server restarts.
    // Prevents "Address already in use" errors.
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        LOG(LOG_FATAL,"setsockopt failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }


    // INADDR_ANY: Accept connections on any local IP.
    // htons(PORT): Converts port to network byte order.
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT); // system stores in little endian, convert that to big endian for network

    // Bind address and port to socket
    // bind(): Associates the socket with the specified IP and port.
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        close(server_fd);
        LOG(LOG_FATAL,BIND_FAILURE_MESSAGE);
        exit(EXIT_FAILURE);
    }

    // start listening for connnections
    if (listen(server_fd, MAX_PENDING_CONNECTIONS) < 0) {
        close(server_fd);
        LOG(LOG_FATAL,BIND_FAILURE_MESSAGE);
        exit(EXIT_FAILURE);
    }

    LOG(LOG_INFO,"Server listening on port %d...\n", PORT);


    while (1) {
        // accept new incoming connections
        new_socket = accept(server_fd, (struct sockaddr *)&address, &addrlen);
        if (new_socket < 0) {
            LOG(LOG_WARNING,UNABLE_TO_ACCEPT);
            continue;
        }

        // Allocate and initialize client structure
        client = malloc(sizeof(client_t));
        if (!client) {
            LOG(LOG_WARNING,MEMORY_ALLOCATION_FAILED);
            close(new_socket);
            continue;
        }

        client->socket = new_socket;
        // convert an IP address from its binary form to a human-readable
        inet_ntop(AF_INET, &address.sin_addr, client->ip_addr, INET_ADDRSTRLEN);
        client->authenticated = 0;
        // client->time = time(NULL);
        memset(client->userid, 0, sizeof(client->userid));

        // create new SSL connection object
        client->ssl = SSL_new(ctx);
        if(!client->ssl){
            LOG(LOG_WARNING,"Unable to initialize SSL connection");
            free(client);
            continue;
        }
        // bind a file descriptor (socket) to an SSL object
        if (SSL_set_fd(client->ssl, new_socket) != 1) {
            ERR_print_errors_fp(stderr);
            LOG(LOG_WARNING,"Failed to bind SSL to socket");
            free(client);
            continue;
        }
        // SSL handshake
        if(SSL_accept(client->ssl)<=0){
            ERR_print_errors_fp(stderr);
            free(client);
            continue;
        }

        // Create thread
        if (pthread_create(&tid, NULL, handle_client, client) != 0) {
            LOG(LOG_WARNING,THREAD_FAILURE);
            close(new_socket);
            free(client);
            continue;
        }

        // Detach thread to auto-cleanup
        pthread_detach(tid);
    }

    close(server_fd);
    return 0;
}
