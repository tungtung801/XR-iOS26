#include <copyfile.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static unsigned long long g_dirs = 0;
static unsigned long long g_source_dir_stat_reused = 0;
static unsigned long long g_copied = 0;
static unsigned long long g_skipped = 0;
static unsigned long long g_symlinks = 0;
static unsigned long long g_errors = 0;
static unsigned long long g_seen = 0;
static unsigned long long g_bytes_copied = 0;
static unsigned long long g_bytes_skipped = 0;
static double g_started = 0;
static double g_last_progress = 0;

static double monotonic_seconds(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) return 0;
    return (double)value.tv_sec + (double)value.tv_nsec / 1000000000.0;
}

static void maybe_progress(void) {
    g_seen++;
    double now = monotonic_seconds();
    if (now - g_last_progress >= 2.0 || (g_seen % 25000ULL) == 0) {
        double elapsed = now - g_started;
        fprintf(stderr, "FASTCOPY_PROG seen=%llu dirs=%llu copied=%llu skipped=%llu symlinks=%llu errors=%llu "
                "copied_MiB=%.1f skipped_MiB=%.1f rate_MiB_s=%.1f elapsed_s=%.1f\n",
                g_seen, g_dirs, g_copied, g_skipped, g_symlinks, g_errors,
                g_bytes_copied / 1048576.0, g_bytes_skipped / 1048576.0,
                elapsed > 0 ? g_bytes_copied / 1048576.0 / elapsed : 0, elapsed);
        g_last_progress = now;
        fflush(stderr);
    }
}

/* The parent has already obtained the child directory's metadata.
 * Reuse it instead of performing a second source lstat for every child.
 * The source tree must remain stable while this tool runs. */
static void sync_dir(const char *src_dir, const char *dst_dir,
                     const struct stat *source_stat) {
    struct stat sd;
    if (source_stat != NULL) {
        sd = *source_stat;
        g_source_dir_stat_reused++;
    } else if (lstat(src_dir, &sd) != 0) {
        fprintf(stderr, "ERR lstat dir %s: %s\n", src_dir, strerror(errno));
        g_errors++;
        return;
    }
    if (!S_ISDIR(sd.st_mode)) {
        fprintf(stderr, "ERR source is not a directory: %s\n", src_dir);
        g_errors++;
        return;
    }
    if (mkdir(dst_dir, 0755) != 0) {
        if (errno != EEXIST) {
            fprintf(stderr, "ERR mkdir %s: %s\n", dst_dir, strerror(errno));
            g_errors++;
            return;
        }
        /* Never traverse a pre-existing destination symlink as a directory. */
        struct stat dd;
        if (lstat(dst_dir, &dd) != 0 || !S_ISDIR(dd.st_mode)) {
            fprintf(stderr, "ERR destination is not a physical directory: %s\n", dst_dir);
            g_errors++;
            return;
        }
    }
    g_dirs++;
    maybe_progress();

    DIR *dp = opendir(src_dir);
    if (!dp) {
        fprintf(stderr, "ERR opendir %s: %s\n", src_dir, strerror(errno));
        g_errors++;
        return;
    }

    struct dirent *de;
    for (;;) {
        errno = 0;
        de = readdir(dp);
        if (de == NULL) {
            if (errno != 0) {
                fprintf(stderr, "ERR readdir %s: %s\n", src_dir, strerror(errno));
                g_errors++;
            }
            break;
        }
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
            continue;
        }
        char sp[PATH_MAX];
        char dpth[PATH_MAX];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        int dn = snprintf(dpth, sizeof(dpth), "%s/%s", dst_dir, de->d_name);
        if (sn < 0 || sn >= (int)sizeof(sp) || dn < 0 || dn >= (int)sizeof(dpth)) {
            fprintf(stderr, "ERR path too long: %s/%s\n", src_dir, de->d_name);
            g_errors++;
            continue;
        }

        struct stat st;
        if (lstat(sp, &st) != 0) {
            fprintf(stderr, "ERR lstat %s: %s\n", sp, strerror(errno));
            g_errors++;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            sync_dir(sp, dpth, &st);
        } else if (S_ISLNK(st.st_mode)) {
            char target[PATH_MAX];
            ssize_t tl = readlink(sp, target, sizeof(target) - 1);
            if (tl < 0) {
                fprintf(stderr, "ERR readlink %s: %s\n", sp, strerror(errno));
                g_errors++;
                continue;
            }
            target[tl] = '\0';

            struct stat dst_st;
            int need_link = 1;
            if (lstat(dpth, &dst_st) == 0) {
                if (S_ISLNK(dst_st.st_mode)) {
                    char cur[PATH_MAX];
                    ssize_t cl = readlink(dpth, cur, sizeof(cur) - 1);
                    if (cl == tl && memcmp(cur, target, (size_t)tl) == 0) {
                        need_link = 0;
                    }
                }
                if (need_link) {
                    (void)unlink(dpth);
                }
            }
            if (need_link) {
                if (symlink(target, dpth) != 0) {
                    fprintf(stderr, "ERR symlink %s -> %s: %s\n", dpth, target, strerror(errno));
                    g_errors++;
                    continue;
                }
            }
            (void)lchown(dpth, st.st_uid, st.st_gid);
            g_symlinks++;
            maybe_progress();
        } else if (S_ISREG(st.st_mode)) {
            struct stat dst_st;
            int need_copy = 1;
            if (lstat(dpth, &dst_st) == 0) {
                if (S_ISREG(dst_st.st_mode) &&
                    dst_st.st_size == st.st_size &&
                    dst_st.st_mtimespec.tv_sec == st.st_mtimespec.tv_sec &&
                    dst_st.st_uid == st.st_uid &&
                    dst_st.st_gid == st.st_gid &&
                    (dst_st.st_mode & 07777) == (st.st_mode & 07777)) {
                    need_copy = 0;
                } else {
                    (void)unlink(dpth);
                }
            }
            if (!need_copy) {
                g_skipped++;
                g_bytes_skipped += (unsigned long long)st.st_size;
                maybe_progress();
                continue;
            }
            int rc = copyfile(sp, dpth, NULL,
                              COPYFILE_ALL | COPYFILE_NOFOLLOW | COPYFILE_UNLINK);
            if (rc != 0) {
                fprintf(stderr, "ERR copyfile %s -> %s: %s\n", sp, dpth, strerror(errno));
                g_errors++;
                continue;
            }
            /* COPYFILE_ALL normally copies metadata already. Only repair values
             * that differ, including setuid bits masked by a nosuid mount. */
            struct stat copied_st;
            if (lstat(dpth, &copied_st) != 0) {
                fprintf(stderr, "ERR lstat copied file %s: %s\n", dpth, strerror(errno));
                g_errors++;
                continue;
            }
            int owner_changed = copied_st.st_uid != st.st_uid || copied_st.st_gid != st.st_gid;
            if (owner_changed && chown(dpth, st.st_uid, st.st_gid) != 0) {
                fprintf(stderr, "ERR chown %s: %s\n", dpth, strerror(errno));
                g_errors++;
            }
            if ((owner_changed || (copied_st.st_mode & 07777) != (st.st_mode & 07777)) &&
                    chmod(dpth, st.st_mode & 07777) != 0) {
                fprintf(stderr, "ERR chmod %s: %s\n", dpth, strerror(errno));
                g_errors++;
            }
            if (copied_st.st_mtimespec.tv_sec != st.st_mtimespec.tv_sec ||
                    copied_st.st_mtimespec.tv_nsec != st.st_mtimespec.tv_nsec ||
                    copied_st.st_atimespec.tv_sec != st.st_atimespec.tv_sec ||
                    copied_st.st_atimespec.tv_nsec != st.st_atimespec.tv_nsec) {
                struct timespec ts[2] = { st.st_atimespec, st.st_mtimespec };
                if (utimensat(AT_FDCWD, dpth, ts, AT_SYMLINK_NOFOLLOW) != 0) {
                    fprintf(stderr, "ERR utimensat %s: %s\n", dpth, strerror(errno));
                    g_errors++;
                }
            }
            g_copied++;
            g_bytes_copied += (unsigned long long)st.st_size;
            maybe_progress();
        } else {
            fprintf(stderr, "WARN unsupported type 0%o at %s\n", st.st_mode & S_IFMT, sp);
        }
    }
    closedir(dp);

    /* Apply exact directory ownership, mode, and times after children are populated */
    (void)chown(dst_dir, sd.st_uid, sd.st_gid);
    (void)chmod(dst_dir, sd.st_mode & 07777);
    struct timespec ts[2] = { sd.st_atimespec, sd.st_mtimespec };
    (void)utimensat(AT_FDCWD, dst_dir, ts, AT_SYMLINK_NOFOLLOW);
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--umount") == 0) {
        int flags = 0;
        const char *mp = argv[2];
        if (argc >= 4 && strcmp(argv[2], "-f") == 0) {
            flags = MNT_FORCE;
            mp = argv[3];
        }
        if (unmount(mp, flags) != 0) {
            fprintf(stderr, "UMOUNT_FAIL %s flags=0x%x errno=%d (%s)\n", mp, flags, errno, strerror(errno));
            return 1;
        }
        printf("UMOUNT_OK %s\n", mp);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "--sync-tree") == 0) {
        g_started = monotonic_seconds();
        fprintf(stderr, "FASTCOPY_START source=%s destination=%s\n", argv[2], argv[3]);
        fflush(stderr);
        sync_dir(argv[2], argv[3], NULL);
        printf("FASTCOPY_DONE dirs=%llu copied=%llu skipped=%llu symlinks=%llu errors=%llu "
               "copied_bytes=%llu skipped_bytes=%llu elapsed_s=%.1f source_dir_stat_reused=%llu\n",
               g_dirs, g_copied, g_skipped, g_symlinks, g_errors,
               g_bytes_copied, g_bytes_skipped, monotonic_seconds() - g_started,
               g_source_dir_stat_reused);
        return g_errors == 0 ? 0 : 1;
    }
    fprintf(stderr, "Usage:\n  %s --sync-tree <src_dir> <dst_dir>\n  %s --umount [-f] <mountpoint>\n", argv[0], argv[0]);
    return 2;
}
