#include "../../include/auth_utils.h"
#include "../../include/logger.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>


static pthread_mutex_t file_mutex;

void auth_init() { pthread_mutex_init(&file_mutex, NULL); }

// Hashes a password using SHA-256 and stores it in hex format
static void hash_password(const char *password, char *hex_hash) {
    unsigned char hash[HASH_SIZE];
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(mdctx, password, strlen(password));
    EVP_DigestFinal_ex(mdctx, hash, NULL);
    EVP_MD_CTX_free(mdctx);

    for (int i = 0; i < HASH_SIZE; i++) {
        sprintf(hex_hash + (i * 2), "%02x", hash[i]);
    }
    hex_hash[HASH_SIZE * 2] = '\0';
}

int register_user(const char *username, const char *password) {
    char line[512];
    char existing_user[256];
    char hex_hash[HASH_SIZE * 2 + 1];

    pthread_mutex_lock(&file_mutex);

    FILE *fp = fopen(USER_FILE, "a+");
    if (!fp) {
        LOG(LOG_WARNING, "Could not open user file: %s", USER_FILE);
        pthread_mutex_unlock(&file_mutex);
        return -1;
    }
    // Check if user exists
    fseek(fp, 0, SEEK_SET);
    while (fgets(line, sizeof(line), fp)) {
        sscanf(line, "%[^:]", existing_user);
        if (strcmp(existing_user, username) == 0) {
            LOG(LOG_INFO, "Registration failed: User '%s' already exists.",
                    username);
            fclose(fp);
            pthread_mutex_unlock(&file_mutex);
            return 0; // User exists
        }
    }

    // Add new user
    hash_password(password, hex_hash);
    fprintf(fp, "%s:%s\n", username, hex_hash);
    fclose(fp);

    pthread_mutex_unlock(&file_mutex);
    LOG(LOG_INFO, "User '%s' registered successfully.", username);
    return 1; // Success
}

int authenticate_user(const char *username, const char *password) {
    char line[512];
    char file_user[256], file_hash[HASH_SIZE * 2 + 1];
    char provided_hash[HASH_SIZE * 2 + 1];
    int authenticated = 0;

    pthread_mutex_lock(&file_mutex);

    FILE *fp = fopen(USER_FILE, "r");
    if (!fp) {
        LOG(LOG_WARNING, "Could not open user file for authentication: %s",
                USER_FILE);
        pthread_mutex_unlock(&file_mutex);
        return -1;
    }

    hash_password(password, provided_hash);

    while (fgets(line, sizeof(line), fp)) {
        if (sscanf(line, "%[^:]:%s", file_user, file_hash) == 2) {
            if (strcmp(file_user, username) == 0) {
                if (strcmp(file_hash, provided_hash) == 0) {
                    authenticated = 1; // Success
                }
                break; // User found, stop searching
            }
        }
    }

    fclose(fp);
    pthread_mutex_unlock(&file_mutex);

    if (authenticated) {
        LOG(LOG_INFO, "User '%s' authenticated successfully.", username);
    } else {
        LOG(LOG_WARNING, "Authentication failed for user '%s'.", username);
    }

    return authenticated;
}
