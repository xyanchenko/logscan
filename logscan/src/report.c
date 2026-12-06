#include <stdio.h>
#include "report.h"

void report_generate(const Detector* det, OutputFormat format) {
    (void)format;
    printf("Analyzed events: %lu (threshold=%zu, window=%lds)\n",
        (unsigned long)det->total_events, det->threshold, (long)det->window_sec);
}