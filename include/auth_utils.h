#ifndef AUTH_UTILS_H
#define AUTH_UTILS_H

#include <pthread.h>


#define USER_FILE "users.txt"
#define HASH_SIZE 32 // SHA-256
// Initialize the mutex for file access
void auth_init();

// Returns 1 on success, 0 if user exists, -1 on error
int register_user(const char *username, const char *password);

// Returns 1 on success, 0 on failure, -1 on error
int authenticate_user(const char *username, const char *password);

#endif // AUTH_UTILS_H
