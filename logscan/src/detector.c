#include <stdlib.h>
#include "detector.h"

Detector* detector_create(size_t threshold, time_t window_sec) {
    Detector* det = calloc(1, sizeof(Detector));
    if (!det) return NULL;
    det->threshold = threshold;
    det->window_sec = window_sec;
    return det;
}

void detector_process_event(Detector* det, const LogEvent* ev) {
    (void)det;
    (void)ev;
}

void detector_destroy(Detector* det) {
    free(det);
}