#include "detector.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

/* ---------- 1) shannon_entropy ---------- */
double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double H = 0.0;
    for (int b = 0; b < 256; b++) {
        if (freq[b] > 0) {
            double p = (double)freq[b] / (double)len;
            H -= p * log2(p);
        }
    }

    
    if (H < 0.0) H = 0.0;
    if (H > 8.0) H = 8.0;
    return H;
}

/* ---------- 2) looks_encrypted ---------- */
int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    /* lstat -> we see the link itself, never follow it */
    struct stat st;
    if (lstat(path, &st) != 0)
        return -1;
    if (!S_ISREG(st.st_mode))   
        return -1;

    /* O_NOFOLLOW: refuse to open a symlink even if race */
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;

    const size_t CAP = 1024u * 1024u;   /* first 1 MiB */
    uint8_t *buf = malloc(CAP);
    if (buf == NULL) { close(fd); return -1; }

    size_t total = 0;
    ssize_t r;
    while (total < CAP &&
           (r = read(fd, buf + total, CAP - total)) > 0) {
        total += (size_t)r;
    }
    close(fd);

    if (r < 0) { free(buf); return -1; }   /* read error */

    if (total == 0) { free(buf); return 0; } /* empty file = 0 */

    double H = shannon_entropy(buf, total);
    free(buf);

    return (H >= threshold) ? 1 : 0;
}

/* ---------- 3) scan_dir ---------- */
size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *ent;

    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 ||
            strcmp(ent->d_name, "..") == 0)
            continue;

        if (count >= max)        /* never write past max */
            break;

        size_t dl = strlen(dir);
        size_t nl = strlen(ent->d_name);
        char *full = malloc(dl + 1 + nl + 1);
        if (full == NULL)
            continue;

        memcpy(full, dir, dl);
        full[dl] = '/';
        memcpy(full + dl + 1, ent->d_name, nl + 1);

        if (looks_encrypted(full, threshold) == 1) {
            flagged[count++] = full;   /* caller frees */
        } else {
            free(full);
        }
    }

    closedir(d);
    return count;
}
/* ============ BONUS IMPLEMENTATION ============ */

static void free_snapshot(file_entropy_t *snap, size_t n)
{
    if (!snap) return;
    for (size_t i = 0; i < n; i++)
        free(snap[i].path);
    free(snap);
}

size_t snapshot_dir(const char *dir, file_entropy_t **out)
{
    if (!dir || !out) return 0;
    *out = NULL;

    DIR *d = opendir(dir);
    if (!d) return 0;

    
    size_t cap = 64;
    size_t n = 0;
    file_entropy_t *snap = malloc(cap * sizeof(*snap));
    if (!snap) { closedir(d); return 0; }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.' &&
            (ent->d_name[1] == '\0' ||
             (ent->d_name[1] == '.' && ent->d_name[2] == '\0')))
            continue;

        
        size_t dl = strlen(dir);
        size_t nl = strlen(ent->d_name);
        char *full = malloc(dl + 1 + nl + 1);
        if (!full) continue;
        memcpy(full, dir, dl);
        full[dl] = '/';
        memcpy(full + dl + 1, ent->d_name, nl + 1);

        
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(full);
            continue;
        }

        
        int fd = open(full, O_RDONLY | O_NOFOLLOW);
        if (fd < 0) { free(full); continue; }

        const size_t CAP = 1024u * 1024u;
        uint8_t *buf = malloc(CAP);
        if (!buf) { close(fd); free(full); continue; }

        size_t total = 0;
        ssize_t r;
        while (total < CAP &&
               (r = read(fd, buf + total, CAP - total)) > 0)
            total += (size_t)r;
        close(fd);

        double H = (total == 0) ? 0.0 : shannon_entropy(buf, total);
        free(buf);

        
        if (n >= cap) {
            cap *= 2;
            file_entropy_t *tmp = realloc(snap, cap * sizeof(*snap));
            if (!tmp) { free(full); break; }
            snap = tmp;
        }

        snap[n].path = full;   
        snap[n].entropy = H;
        n++;
    }

    closedir(d);

    if (n == 0) { free(snap); return 0; }

    
    file_entropy_t *final = realloc(snap, n * sizeof(*snap));
    *out = final ? final : snap;
    return n;
}

size_t count_entropy_jumps(const file_entropy_t *before, size_t n_before,
                           const file_entropy_t *after,  size_t n_after,
                           double low_thresh, double high_thresh)
{
    size_t jumps = 0;

    for (size_t i = 0; i < n_after; i++) {
        for (size_t j = 0; j < n_before; j++) {
            if (strcmp(before[j].path, after[i].path) == 0) {
                if (before[j].entropy < low_thresh &&
                    after[i].entropy  >= high_thresh)
                    jumps++;
                break;
            }
        }
    }
    return jumps;
}

int detect_ransomware(const char *dir,
                      double low_thresh, double high_thresh,
                      size_t min_files)
{
    if (!dir) return -1;


    file_entropy_t *snap1 = NULL;
    size_t n1 = snapshot_dir(dir, &snap1);
    if (n1 == 0) { free_snapshot(snap1, n1); return -1; }

    
    sleep(5);

    
    file_entropy_t *snap2 = NULL;
    size_t n2 = snapshot_dir(dir, &snap2);
    if (n2 == 0) { free_snapshot(snap1, n1); free_snapshot(snap2, n2); return -1; }

    size_t jumps = count_entropy_jumps(snap1, n1, snap2, n2,
                                       low_thresh, high_thresh);

    free_snapshot(snap1, n1);
    free_snapshot(snap2, n2);

    return (jumps >= min_files) ? 1 : 0;
}
