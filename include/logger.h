#ifndef LOGGER_H
#define LOGGER_H

#include <stdio.h>
#include <time.h>

// 4 = DEBUG, 3 = INFO, 2 = WARNING, 1 = FATAL
// Set the log level. Messages with lower severity will be ignored.
#define LOG_LEVEL 4

#define FATAL "FATAL"
#define WARNING "WARNING"
#define INFO "INFO"
#define DEBUG "DEBUG"
#define UNKNOWN "UNKNOWN"

typedef enum {
    LOG_FATAL = 1,
    LOG_WARNING = 2,
    LOG_INFO = 3,
    LOG_DEBUG = 4
} log_level_t;

// The main log macro
#define LOG(level, fmt, ...)                                                   \
    do {                                                                       \
        if (level <= LOG_LEVEL) {                                              \
            log_message(level, __FILE__, __LINE__, fmt, ##__VA_ARGS__);        \
        }                                                                      \
    } while (0)

void log_message(log_level_t level, const char *file, int line, const char *fmt,
        ...);

#endif // LOGGER_H
