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

    /* clamp tiny negative from floating-point rounding */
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
    if (!S_ISREG(st.st_mode))   /* symlink / dir / fifo / ... */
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
