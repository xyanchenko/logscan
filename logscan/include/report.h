#ifndef REPORT_H
#define REPORT_H

#include "detector.h"

typedef enum {
    FORMAT_TEXT,
    FORMAT_JSON,
    FORMAT_CSV
} OutputFormat;

void report_generate(const Detector* det, OutputFormat format);

#endif