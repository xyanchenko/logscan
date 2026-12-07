#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "parser.h"

#define DEFAULT_LOG_YEAR 2024

bool parse_auth_line(const char* line, LogEvent* out_event) {

    if (line == NULL || out_event == NULL || strstr(line, "Failed") == NULL) {
        return false;
    }

    (void)line;
    (void)out_event;
    return false;
}

static int parse_month(const char* mon_str) {

    static const char* months[12] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    if (mon_str == NULL) {
        return -1;
    }

    for (int i = 0; i < 12; i++) {
        if (strcmp(mon_str, months[i]) == 0) {
            return i;
        }
    }

    return -1;
}

static bool parse_syslog_timestamp(const char* line, time_t* out_ts) {
    if (line == NULL || out_ts == NULL) {
        return false;
    }

    char mon_str[4] = { 0 };
    int day, hour, min, sec;
    if (sscanf(line, "%3s %d %d:%d:%d", mon_str, &day, &hour, &min, &sec) != 5) {
        return false;
    }

    if (day < 1 || day > 31 || hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 59) {
        return false;
    }

    int month = parse_month(mon_str);
    if (month == -1) {
        return false;
    }

    struct tm tm_info = { 0 };
    tm_info.tm_year = DEFAULT_LOG_YEAR - 1900;
    tm_info.tm_mon = month;
    tm_info.tm_mday = day;
    tm_info.tm_hour = hour;
    tm_info.tm_min = min;
    tm_info.tm_sec = sec;
    tm_info.tm_isdst = -1;

    time_t ts = mktime(&tm_info);
    if (ts == (time_t)(-1)) {
        return false;
    }

    *out_ts = ts;
    return true;
}

static bool extract_ip(const char* line, char* out_ip, size_t max_len) {
    if (line == NULL || out_ip == NULL) {
        return false;
    }

    const char* port = strstr(line, " port ");
    const char* ip = strstr(line, "from ");
    const char* next = NULL;

    if (port == NULL || ip == NULL) {
        return false;
    }

    while (true) {
        next = strstr(ip+5, "from ");
        if (next == NULL || next < port) {
            break;
        }
        else {
            ip = next;
        }
    }



    return true;
}