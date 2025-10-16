#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

#define PORT 4684
#define MAX_CLIENTS 1024
#define BUF_SIZE 4096

#define SUCCESSFULL_REG_MSG "Registration successful."
#define USER_EXISTS_MSG "Registration failed: User exists."
#define SERVER_ERR_REG_MSG "Registration failed: Server error."
#define AUTH_SUCCESS_MSG "Authentication successful."
#define AUTH_FAIL_MSG "Authentication failed."
#define NOT_AUTH_MSG "Error: Not authenticated."

typedef enum {
    MPCC_MSG = 1,
    MPCC_AUTH = 2,
    MPCC_REG = 3,
    MPCC_ACK = 4,
    MPCC_ERR = 5,
    MPCC_DISCONNECT = 6,
} mpcc_msg_type;

#pragma pack(push, 1)
typedef struct {
    uint8_t type;        // message type
    uint16_t userid_len; // length of userid string
    uint16_t msg_len;    // length of message string
} mpcc_header;
#pragma pack(pop)

#endif // PROTOCOL_H
