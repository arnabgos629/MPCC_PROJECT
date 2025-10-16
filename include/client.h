
#ifndef CLIENT_H
#define CLIENT_H
#include "protocol.h"

#define RECONNECT_ATTEMPT_MESSAGE "Server disconnected. Attempting to reconnect..."
#define EXIT_CODE "Previous cerds didn't work. Exiting...'"
#define INSIDE_MESSAGE "inside connection"
#define CONNECTION_MESSAGE  "Connected to server."
#define SSL_ERROR_MESSAGE "SSL_connect error"
#define SSL_SUCEESSFULL_MESSAGE "SSL connection successful."
#define AUTH_FAILED_MESSAGE "Authentication failed. Exiting."
#define AUTH_SUCCESSFULL_MESSAGE  "Authentication successful."
#define REG_FINISH_MESSAGE  "Registration process finished. Exiting."
#define SEC10_MS 100000
#define EXIT "/quit\n"
#define LOGIN "login"
#define REISTER "register"



#define PROMPT "> "
#define RECONNECT_INTERVAL 5

typedef enum { AUTH_PENDING, AUTH_SUCCESS, AUTH_FAILED } auth_status_t;
int send_packet(mpcc_msg_type type, const char *userid, const char *msg);
void *receive_thread(void *arg);
int connect_to_server();

#endif
