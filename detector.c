#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_SAMPLE_BYTES (1024 * 1024) /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }

    double entropy = 0.0;
    double total = (double)len;

    for (size_t i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / total;
            entropy -= p * log2(p);
        }
    }

    return (entropy <= 0.0) ? 0.0 : entropy;
}

/* Internal helper: reads up to 1 MiB from a regular file (without following
 * symlinks) and computes its entropy. Sets *is_empty = 1 if size is 0.
 * Returns entropy >= 0.0 on success, or -1.0 on error. */
static double read_file_entropy(const char *path, int *is_empty)
{
    if (is_empty != NULL) {
        *is_empty = 0;
    }
    if (path == NULL) {
        return -1.0;
    }

    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -1.0;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1.0;
    }

    /* Re-verify via fstat to prevent TOCTOU symlink races */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1.0;
    }

    uint8_t *buf = malloc(MAX_SAMPLE_BYTES);
    if (buf == NULL) {
        close(fd);
        return -1.0;
    }

    size_t total_read = 0;
    while (total_read < MAX_SAMPLE_BYTES) {
        ssize_t n = read(fd, buf + total_read, MAX_SAMPLE_BYTES - total_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1.0;
        }
        if (n == 0) {
            break; /* EOF */
        }
        total_read += (size_t)n;
    }

    close(fd);

    if (total_read == 0) {
        free(buf);
        if (is_empty != NULL) {
            *is_empty = 1;
        }
        return 0.0;
    }

    double h = shannon_entropy(buf, total_read);
    free(buf);
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    int is_empty = 0;
    double h = read_file_entropy(path, &is_empty);
    if (h < 0.0) {
        return -1;
    }
    if (is_empty) {
        return 0;
    }
    return (h >= threshold) ? 1 : 0;
}

static char *join_path(const char *dir, const char *name)
{
    size_t dir_len = strlen(dir);
    size_t name_len = strlen(name);
    int need_slash = (dir_len > 0 && dir[dir_len - 1] != '/');
    size_t total = dir_len + (need_slash ? 1 : 0) + name_len + 1;

    char *out = malloc(total);
    if (out == NULL) {
        return NULL;
    }

    memcpy(out, dir, dir_len);
    size_t pos = dir_len;
    if (need_slash) {
        out[pos++] = '/';
    }
    memcpy(out + pos, name, name_len);
    out[pos + name_len] = '\0';
    return out;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    size_t count = 0;
    struct dirent *entry;

    while (count < max && (entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char *full_path = join_path(dir, entry->d_name);
        if (full_path == NULL) {
            break;
        }

        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(d);
    return count;
}

/* =========================================================================
 * BONUS TASK: Flag a directory where multiple files jump from low to high
 * entropy within a short time window.
 * ========================================================================= */

typedef struct {
    char *name;
    double entropy;
} file_snapshot_t;

static void free_snapshots(file_snapshot_t *list, size_t n)
{
    if (list == NULL) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        free(list[i].name);
    }
    free(list);
}

static size_t take_snapshot(const char *dir, file_snapshot_t **out_list)
{
    *out_list = NULL;
    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    size_t cap = 16;
    size_t n = 0;
    file_snapshot_t *list = malloc(cap * sizeof(*list));
    if (list == NULL) {
        closedir(d);
        return 0;
    }

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char *full = join_path(dir, entry->d_name);
        if (full == NULL) {
            break;
        }

        double h = read_file_entropy(full, NULL);
        free(full);

        /* Skip non-regular files, symlinks, and unreadable entries */
        if (h < 0.0) {
            continue;
        }

        if (n == cap) {
            size_t new_cap = cap * 2;
            file_snapshot_t *tmp = realloc(list, new_cap * sizeof(*list));
            if (tmp == NULL) {
                break;
            }
            list = tmp;
            cap = new_cap;
        }

        size_t len = strlen(entry->d_name) + 1;
        list[n].name = malloc(len);
        if (list[n].name == NULL) {
            break;
        }
        memcpy(list[n].name, entry->d_name, len);
        list[n].entropy = h;
        n++;
    }

    closedir(d);
    *out_list = list;
    return n;
}

/* Monitors `dir` across `window_ms` milliseconds.
 * Returns 1 if at least `min_spikes` regular files jump from entropy <= low_thresh
 * to entropy >= high_thresh within that window; 0 otherwise; -1 on invalid args. */
int detect_ransomware_burst(const char *dir, double low_thresh,
                            double high_thresh, unsigned int window_ms,
                            size_t min_spikes)
{
    if (dir == NULL || min_spikes == 0 || low_thresh >= high_thresh) {
        return -1;
    }

    file_snapshot_t *before = NULL;
    size_t n_before = take_snapshot(dir, &before);
    if (before == NULL) {
        return -1;
    }

    struct timespec ts;
    ts.tv_sec = window_ms / 1000;
    ts.tv_nsec = (long)(window_ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);

    file_snapshot_t *after = NULL;
    size_t n_after = take_snapshot(dir, &after);
    if (after == NULL) {
        free_snapshots(before, n_before);
        return -1;
    }

    size_t spikes = 0;
    for (size_t i = 0; i < n_after; i++) {
        if (after[i].entropy < high_thresh) {
            continue;
        }
        for (size_t j = 0; j < n_before; j++) {
            if (strcmp(after[i].name, before[j].name) == 0) {
                if (before[j].entropy <= low_thresh) {
                    spikes++;
                }
                break;
            }
        }
    }

    free_snapshots(before, n_before);
    free_snapshots(after, n_after);

    return (spikes >= min_spikes) ? 1 : 0;
}

#ifdef BONUS_DEMO
int main(void)
{
    char tmp[] = "/tmp/ransom_demoXXXXXX";
    if (!mkdtemp(tmp)) {
        perror("mkdtemp");
        return 1;
    }

    /* Create 4 plain-text files */
    for (int i = 0; i < 4; i++) {
        char p[256];
        snprintf(p, sizeof(p), "%s/doc_%d.txt", tmp, i);
        FILE *f = fopen(p, "wb");
        if (f != NULL) {
            for (int k = 0; k < 512; k++) {
                fputs("Confidential quarterly report plain text.\n", f);
            }
            fclose(f);
        }
    }

    /* Fork a child to simulate ransomware encrypting 3 files after 100ms */
    pid_t pid = fork();
    if (pid == 0) {
        struct timespec delay = {0, 100000000L}; /* 100 ms */
        nanosleep(&delay, NULL);
        FILE *rnd = fopen("/dev/urandom", "rb");
        if (rnd != NULL) {
            uint8_t buf[4096];
            for (int i = 0; i < 3; i++) {
                char p[256];
                snprintf(p, sizeof(p), "%s/doc_%d.txt", tmp, i);
                size_t r = fread(buf, 1, sizeof(buf), rnd);
                FILE *f = fopen(p, "wb");
                if (f != NULL) {
                    fwrite(buf, 1, r, f);
                    fclose(f);
                }
            }
            fclose(rnd);
        }
        _exit(0);
    }

    int alert = detect_ransomware_burst(tmp, 5.5, 7.0, 400, 3);
    printf("Ransomware burst detected: %s (code=%d)\n",
           alert == 1 ? "YES [ALERT]" : "NO", alert);

    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp);
    int rc = system(cmd);
    (void)rc;
    return alert == 1 ? 0 : 1;
}
#endif
