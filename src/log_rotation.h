#ifndef FASTP2P_LOG_ROTATION_H
#define FASTP2P_LOG_ROTATION_H
#include <stdint.h>
#ifdef _WIN32
#include <wchar.h>
#endif

int fp_log_trim(const char *path, uint64_t rotate_at, uint64_t keep);
#ifdef _WIN32
int fp_log_trim_wide(const wchar_t *path, uint64_t rotate_at, uint64_t keep);
#endif
#endif
