#ifndef DETECTOR_H
#define DETECTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "parser.h"

typedef struct IpRecord {
    char ip[16];
    uint64_t total_failed;
    time_t* window_buf;
    size_t head;
    size_t count;
    bool is_flagged;
    time_t first_alert_ts;
    struct IpRecord* next;
} IpRecord;

typedef struct {
    IpRecord** buckets;
    size_t bucket_count;
    size_t unique_ips;
    uint64_t total_events;
    size_t threshold;
    time_t window_sec;
} Detector;

Detector* detector_create(size_t threshold, time_t window_sec);
void detector_process_event(Detector* det, const LogEvent* ev);
void detector_destroy(Detector* det);

#endif