#include "../../include/logger.h"
#include "../../include/protocol.h"
#include "../../include/ssl_utils.h"
#include "../../include/client.h"
#include "../../include/server.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>


// authentication status
auth_status_t g_auth_status = AUTH_PENDING;

int sock = -1;

// storing user's params
char server_ip[64], username[256], password[256], command[16];

// client ssl connection
SSL *ssl = NULL;

// client thread for reciving data from server
pthread_t tid;




int send_packet(mpcc_msg_type type, const char *userid, const char *msg) {
    // initalize data to be sent
    mpcc_header header;
    header.type = type;
    header.userid_len = strlen(userid);
    header.msg_len = strlen(msg);

    // send data
    if(SSL_write(ssl, &header, sizeof(header))<=0 ||
            SSL_write(ssl, userid, header.userid_len)<=0 ||
            SSL_write(ssl, msg, header.msg_len)<=0){
        return -1;
    }
    return 0;
}


void *receive_thread(void *arg) {
    while (1) {
        mpcc_header header;
        // read header
        int bytes = SSL_read(ssl, &header, sizeof(header));
        if (bytes <= 0) {
            // if connection with server is lost, try to reconnect again
            if(strcmp(command,REISTER)!=0){
                LOG(LOG_INFO,RECONNECT_ATTEMPT_MESSAGE);
            }
            connect_to_server();
            send_packet(MPCC_AUTH, username, password);
            printf(PROMPT);
            continue;
        }

        char rcv_userid[256] = {0}, rcv_msg[BUF_SIZE] = {0};
        // read userid
        if (header.userid_len > 0) {
            SSL_read(ssl, rcv_userid, header.userid_len);
        }
        // read message
        if (header.msg_len > 0) {
            SSL_read(ssl, rcv_msg, header.msg_len);
        }

        switch (header.type) {
            // print message
            case MPCC_MSG:
                printf("\r[%s]: %s\n> ", rcv_userid, rcv_msg);
                break;
                // auth successful
            case MPCC_ACK:
                LOG(LOG_DEBUG,  "\r[SERVER ACK]: %s", rcv_msg );
                if (g_auth_status == AUTH_PENDING) {
                    g_auth_status = AUTH_SUCCESS;
                }
                break;
                // auth fail
            case MPCC_ERR:
                LOG(LOG_WARNING,"\r[SERVER ERR]: %s\n", rcv_msg);
                if (!strcmp(rcv_msg, USER_EXISTS_MSG) ||
                        !strcmp(rcv_msg, AUTH_FAIL_MSG)) {
                    g_auth_status = AUTH_FAILED;
                    return NULL;
                }
                break;
                // server request to clsoe connection
            case MPCC_DISCONNECT:
                close(sock);
                cleanup_openssl();

                break;
            default:
                LOG(LOG_WARNING, "Unknown packet type: %d", header.type);
                break;
        }
        fflush(stdout);
    }
    return NULL;
}

int connect_to_server() {
    // create context 1 for server 0 for client
    SSL_CTX *ctx = create_ssl_context(0);
    struct sockaddr_in serv_addr;

    //    LOG(LOG_INFO,INSIDE_MESSAGE);
    while (1) {

        // create socket
        // AF_INET: IPv4
        // SOCK_STREAM: TCP
        // 0: Default protocol (TCP)
        // Returns a file descriptor for the socket.
        sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock== -1) {
            LOG(LOG_FATAL,SOCKET_FAILURE_MESSAGE);
            exit(EXIT_FAILURE);
        }


        memset(&serv_addr,0,sizeof(serv_addr));
        // INADDR_ANY: Accept connections on any local IP.
        // htons(PORT): Converts port to network byte order.
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(PORT);
        // convert an IP address from its binary form to a human-readable
        inet_pton(AF_INET, server_ip, &serv_addr.sin_addr);

        // connect to socket
        if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == 0) {
            LOG(LOG_INFO, CONNECTION_MESSAGE);
        }else{
            LOG(LOG_WARNING, "Connection failed. Retrying in %d seconds...", RECONNECT_INTERVAL);
            close(sock);
            sleep(RECONNECT_INTERVAL);
            continue;
        }

        // create new SSL connection object
        ssl = SSL_new(ctx);
        if(!ssl){
            LOG(LOG_WARNING,"Unable to initialize SSL connection");
            continue;
        }
        // bind a file descriptor (socket) to an SSL object
        if(SSL_set_fd(ssl,sock) != 1) {
            ERR_print_errors_fp(stderr);
            LOG(LOG_WARNING,"Failed to bind SSL to socket");
            continue;
        }

        // ssl handshake
        if(SSL_connect(ssl)<=0){
            LOG(LOG_FATAL,SSL_ERROR_MESSAGE);
            return 0;
        }
        LOG(LOG_INFO, SSL_SUCEESSFULL_MESSAGE);
        return 0;
    }
}

int main(int argc, char **argv) {
    int input_size;
    // user params validation
    if (argc < 5) {
        fprintf(stderr, "Usage:\n");
        fprintf(stderr, "  %s register <server_ip> <username> <password>\n", argv[0]);
        fprintf(stderr, "  %s login    <server_ip> <username> <password>\n", argv[0]);
        return 1;
    }

    // store user params
    strncpy(command, argv[1], sizeof(command));
    strncpy(server_ip, argv[2], sizeof(server_ip));
    strncpy(username, argv[3], sizeof(username));
    strncpy(password, argv[4], sizeof(password));


    // load messages and algos
    init_openssl();

    // try to connect to server
    connect_to_server();

    pthread_create(&tid, NULL, receive_thread, NULL);

    if (strcmp(command,REISTER) == 0) {
        LOG(LOG_INFO, "Sending registration request for user '%s'.", username);
        send_packet(MPCC_REG, username, password);
        while (g_auth_status == AUTH_PENDING) {
            usleep(100);
        }
    } else if (strcmp(command,LOGIN) == 0) {
        send_packet(MPCC_AUTH, username, password);
        LOG(LOG_INFO, "Sent authentication request for user '%s'.", username);

        // wait until authenticated or failed
        while (g_auth_status == AUTH_PENDING) {
            usleep(100);
        }

        // AUTH FAILED
        if (g_auth_status == AUTH_FAILED) {
            LOG(LOG_FATAL,AUTH_FAILED_MESSAGE);
        } else {
            // auth success
            LOG(LOG_INFO,AUTH_SUCCESSFULL_MESSAGE) ;
            char line[BUF_SIZE];
            // acitvely listen for user input
            while (1) {
                printf(PROMPT);
                fflush(stdout);
                // exit on /quit
                if (fgets(line, sizeof(line), stdin) == NULL || strcmp(line,EXIT) == 0) {
                    send_packet(MPCC_DISCONNECT, username, "");
                    break;
                }
                // ignore empty message
                input_size = strlen(line);
                if(line[0]=='\n'){
                    continue;
                }
                // reamove newline character
                if(line[input_size-1]=='\n'){
                    line[input_size-1]='\0';
                }
                // send message to everyone
                send_packet(MPCC_MSG, username, line);
            }
        }
    } else {
        LOG(LOG_FATAL, "Invalid command: %s. Use 'register' or 'login'.", command);

    }


    pthread_cancel(tid);
    pthread_join(tid, NULL);
    close(sock);
    return 0;
}
