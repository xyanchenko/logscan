#define _CRT_SECURE_NO_WARNINGS
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "detector.h"
#include "parser.h"
#include "report.h"

#define MAX_LINE_LEN 4096

typedef struct {
    const char* file_path;
    size_t threshold;
    time_t window_sec;
    OutputFormat format;
} Config;

typedef enum {
    ARGS_OK,
    ARGS_HELP,
    ARGS_ERROR
} ArgStatus;

static void print_usage(const char* prog_name) {
    fprintf(stderr,
        "Usage: %s [OPTIONS]\n\n"
        "Options:\n"
        "  -f, --file <path>            Path to auth.log (reads from stdin if omitted)\n"
        "  -t, --threshold <num>        Failed attempts threshold (default: 10)\n"
        "  -w, --window <sec>           Sliding window size in seconds (default: 60)\n"
        "  -o, --format <text|json|csv> Output format (default: text)\n"
        "  -h, --help                   Show this help message\n",
        prog_name);
}

static bool parse_positive_size(const char* str, size_t* out) {
    if (!str || str[0] == '\0' || str[0] == '-') {
        return false;
    }
    char* endptr = NULL;
    unsigned long val = strtoul(str, &endptr, 10);
    if (*endptr != '\0' || val == 0) {
        return false;
    }
    *out = (size_t)val;
    return true;
}

static ArgStatus parse_args(int argc, char** argv, Config* cfg) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return ARGS_HELP;
        }
        else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "Error: missing argument for %s\n", argv[i - 1]);
                return ARGS_ERROR;
            }
            cfg->file_path = argv[i];
        }
        else if (strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--threshold") == 0) {
            if (++i >= argc || !parse_positive_size(argv[i], &cfg->threshold)) {
                fprintf(stderr, "Error: invalid threshold\n");
                return ARGS_ERROR;
            }
        }
        else if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--window") == 0) {
            size_t win = 0;
            if (++i >= argc || !parse_positive_size(argv[i], &win)) {
                fprintf(stderr, "Error: invalid window\n");
                return ARGS_ERROR;
            }
            cfg->window_sec = (time_t)win;
        }
        else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--format") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "Error: missing argument for %s\n", argv[i - 1]);
                return ARGS_ERROR;
            }
            if (strcmp(argv[i], "text") == 0) {
                cfg->format = FORMAT_TEXT;
            }
            else if (strcmp(argv[i], "json") == 0) {
                cfg->format = FORMAT_JSON;
            }
            else if (strcmp(argv[i], "csv") == 0) {
                cfg->format = FORMAT_CSV;
            }
            else {
                fprintf(stderr, "Error: unknown format '%s'\n", argv[i]);
                return ARGS_ERROR;
            }
        }
        else {
            fprintf(stderr, "Error: unknown option '%s'\n", argv[i]);
            print_usage(argv[0]);
            return ARGS_ERROR;
        }
    }
    return ARGS_OK;
}

int main(int argc, char** argv) {
    Config cfg = {
        .file_path = NULL,
        .threshold = 10,
        .window_sec = 60,
        .format = FORMAT_TEXT
    };

    ArgStatus status = parse_args(argc, argv, &cfg);
    if (status == ARGS_HELP) {
        return EXIT_SUCCESS;
    }
    if (status == ARGS_ERROR) {
        return EXIT_FAILURE;
    }

    FILE* fp = stdin;
    if (cfg.file_path != NULL) {
        fp = fopen(cfg.file_path, "r");
        if (!fp) {
            perror("Failed to open log file");
            return EXIT_FAILURE;
        }
    }

    Detector* det = detector_create(cfg.threshold, cfg.window_sec);
    if (!det) {
        fprintf(stderr, "Error: failed to initialize detector\n");
        if (cfg.file_path != NULL) {
            fclose(fp);
        }
        return EXIT_FAILURE;
    }

    char line[MAX_LINE_LEN];
    LogEvent ev;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (parse_auth_line(line, &ev) && ev.is_failed_login) {
            detector_process_event(det, &ev);
        }
    }

    report_generate(det, cfg.format);

    detector_destroy(det);
    if (cfg.file_path != NULL) {
        fclose(fp);
    }

    return EXIT_SUCCESS;
}