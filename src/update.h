#ifndef FASTP2P_UPDATE_H
#define FASTP2P_UPDATE_H
#include <stddef.h>
#include <stdint.h>
#include <curl/curl.h>

CURLcode fp_tls_set_ca(CURL *curl, const char *file, const char *pem);
int fp_update_download_ex(const char *url, const char *ca, const char *ca_pem,
                          const struct curl_slist *resolve, const char *dest,
                          const char *expect_sha, uint64_t expect_size,
                          long connect_timeout_ms, long low_speed_time_sec,
                          char *error, size_t error_length);
int fp_update_download(const char *url, const char *ca, const char *ca_pem,
                       const struct curl_slist *resolve, const char *dest,
                       const char *expect_sha, uint64_t expect_size,
                       char *error, size_t error_length);

int fp_update_own_path(char *out, size_t length);

void fp_update_set_dir(const char *dir);

int fp_update_stage_path(char *out, size_t length);
void fp_update_discard(const char *path);

int fp_update_apply(const char *staged, char *error, size_t error_length);

int fp_update_run_pending(char *const argv[]);

void fp_update_cleanup(void);

int fp_update_swap(const char *staged, const char *target, const char *service);

#ifdef _WIN32
#include <wchar.h>
int fp_update_replace_file(const wchar_t *source, const wchar_t *target);
#else
int fp_update_swap_files(const char *own, const char *staged, const char *previous,
                         char *rollback, size_t rollback_length, char *error,
                         size_t error_length);
#endif

#endif
