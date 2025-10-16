#include "../../include/logger.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

void log_message(log_level_t level, const char *file, int line, const char *fmt,
        ...) {
    time_t now;
    time(&now);
    char time_buf[20];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&now));


    const char *level_str;
    switch (level) {
        case LOG_FATAL:
            level_str = FATAL;
            break;
        case LOG_WARNING:
            level_str = WARNING;
            break;
        case LOG_INFO:
            level_str = INFO;
            break;
        case LOG_DEBUG:
            level_str = DEBUG;
            break;
        default:
            level_str = UNKNOWN;
            break;
    }

    // Truncate file path
    const char *base_file = strrchr(file, '/');
    base_file = base_file ? base_file + 1 : file;

    fprintf(stderr, "[%s] [%s] [%s:%d] ", time_buf, level_str, base_file, line);

    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fprintf(stderr, "\n");
    fflush(stderr);

    if (level == LOG_FATAL) {
        exit(EXIT_FAILURE);
    }
}
