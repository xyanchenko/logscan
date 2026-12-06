#ifndef PARSER_H
#define PARSER_H

#include <stdbool.h>
#include <time.h>

typedef struct {
    time_t timestamp;
    char ip[16];
    bool is_failed_login;
} LogEvent;

bool parse_auth_line(const char* line, LogEvent* out_event);

#endif