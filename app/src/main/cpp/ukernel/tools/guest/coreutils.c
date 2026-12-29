/* coreutils — ukernel guest 多调用二进制 (argv0 分派):
 * echo cat ls pwd true false sleep kill id uname env head wc mkdir
 * rm touch stat hello ukpkg seq basename dirname test
 * ukpkg: 读 dpkg status / apk installed 数据库做包查询 (发行版
 * rootfs overlay 场景的包管理器核心查询路径)。 */
#include "uklibc.h"

static const char *base_name(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}
static int cmd_echo(int argc, char **argv) {
    int i, nl = 1, start = 1;
    if (argc > 1 && !strcmp(argv[1], "-n")) { nl = 0; start = 2; }
    for (i = start; i < argc; i++)
        printf("%s%s", argv[i], i + 1 < argc ? " " : "");
    if (nl) printf("\n");
    return 0;
}
static int cat_fd(int fd) {
    char buf[512]; ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) write(1, buf, (size_t)r);
    return r < 0 ? 1 : 0;
}
static int cmd_cat(int argc, char **argv) {
    int i, rc = 0;
    if (argc < 2) return cat_fd(0);
    for (i = 1; i < argc; i++) {
        int fd;
        if (!strcmp(argv[i], "-")) { rc |= cat_fd(0); continue; }
        fd = open(argv[i], O_RDONLY);
        if (fd < 0) { fprintf(stderr, "cat: %s: %s\n", argv[i], strerror(errno)); rc = 1; continue; }
        rc |= cat_fd(fd);
        close(fd);
    }
    return rc;
}
static int cmd_ls(int argc, char **argv) {
    const char *path = ".";
    int all = 0, lng = 0, i, n = 0;
    DIR *d; struct dirent64 *e;
    char **names = malloc(sizeof(char *) * 256);
    for (i = 1; i < argc; i++) {
        if (argv[i][0] == '-' && argv[i][1]) {
            if (strchr(argv[i], 'a')) all = 1;
            if (strchr(argv[i], 'l')) lng = 1;
        } else path = argv[i];
    }
    d = opendir(path);
    if (!d) { fprintf(stderr, "ls: %s: %s\n", path, strerror(errno)); return 1; }
    while ((e = readdir(d)) && n < 256) {
        if (!all && e->d_name[0] == '.') continue;
        names[n++] = strdup(e->d_name);
    }
    closedir(d);
    for (i = 0; i < n; i++) {
        int j;
        for (j = i + 1; j < n; j++)
            if (strcmp(names[i], names[j]) > 0) {
                char *t = names[i]; names[i] = names[j]; names[j] = t;
            }
    }
    for (i = 0; i < n; i++) {
        if (lng) {
            char full[512]; struct stat st;
            snprintf(full, sizeof(full), "%s/%s", path, names[i]);
            if (!lstat(full, &st))
                printf("%c%c%c%c%c%c%c%c%c%c %u %u %ld %s\n",
                       S_ISDIR(st.st_mode) ? 'd' : S_ISLNK(st.st_mode) ? 'l' : '-',
                       st.st_mode & 0400 ? 'r' : '-', st.st_mode & 0200 ? 'w' : '-',
                       st.st_mode & 0100 ? 'x' : '-', st.st_mode & 040 ? 'r' : '-',
                       st.st_mode & 020 ? 'w' : '-', st.st_mode & 010 ? 'x' : '-',
                       st.st_mode & 04 ? 'r' : '-', st.st_mode & 02 ? 'w' : '-',
                       st.st_mode & 01 ? 'x' : '-',
                       st.st_uid, st.st_gid, st.st_size, names[i]);
            else printf("%s\n", names[i]);
        } else printf("%s\n", names[i]);
    }
    return 0;
}
static int cmd_head(int argc, char **argv) {
    int lines = 10, i = 1, fd = 0, seen = 0;
    char buf[512]; ssize_t r;
    if (argc > 2 && !strcmp(argv[1], "-n")) { lines = atoi(argv[2]); i = 3; }
    if (i < argc) {
        fd = open(argv[i], O_RDONLY);
        if (fd < 0) { perror(argv[i]); return 1; }
    }
    while (seen < lines && (r = read(fd, buf, sizeof(buf))) > 0) {
        ssize_t j;
        for (j = 0; j < r; j++) {
            write(1, buf + j, 1);
            if (buf[j] == '\n' && ++seen >= lines) break;
        }
    }
    if (fd) close(fd);
    return 0;
}
static int cmd_wc(int argc, char **argv) {
    int i, rc = 0;
    for (i = 1; i < argc || i == 1; i++) {
        int fd = 0; long lines = 0, words = 0, bytes = 0; int inword = 0;
        char buf[512]; ssize_t r, j;
        if (i < argc) {
            fd = open(argv[i], O_RDONLY);
            if (fd < 0) { perror(argv[i]); rc = 1; continue; }
        }
        while ((r = read(fd, buf, sizeof(buf))) > 0) {
            bytes += r;
            for (j = 0; j < r; j++) {
                if (buf[j] == '\n') lines++;
                if (isspace((unsigned char)buf[j])) inword = 0;
                else if (!inword) { inword = 1; words++; }
            }
        }
        if (i < argc) { printf("%ld %ld %ld %s\n", lines, words, bytes, argv[i]); close(fd); }
        else printf("%ld %ld %ld\n", lines, words, bytes);
        if (argc < 2) break;
    }
    return rc;
}
static int sig_by_name(const char *s) {
    static const struct { const char *n; int v; } tab[] = {
        {"HUP",1},{"INT",2},{"QUIT",3},{"KILL",9},{"USR1",10},
        {"USR2",12},{"PIPE",13},{"TERM",15},{"CHLD",17},{"CONT",18},
        {"STOP",19},{"TSTP",20},{"WINCH",28},{NULL,0}
    };
    int i;
    if (isdigit((unsigned char)*s)) return atoi(s);
    if (!strncmp(s, "SIG", 3)) s += 3;
    for (i = 0; tab[i].n; i++) if (!strcmp(s, tab[i].n)) return tab[i].v;
    return -1;
}
static int cmd_kill(int argc, char **argv) {
    int sig = SIGTERM, i = 1, rc = 0;
    if (argc > 1 && argv[1][0] == '-') { sig = sig_by_name(argv[1] + 1); i = 2; }
    for (; i < argc; i++)
        if (kill(atoi(argv[i]), sig)) { perror("kill"); rc = 1; }
    return rc;
}
/* ukpkg [query]: dpkg status + apk installed 查询。
 * 流式逐行解析: 真实发行版数据库远大于 guest 内存
 * (Ubuntu status ~87KiB > 64KiB 地址空间), 不能整文件读入。 */
static int ukpkg_scan(const char *path, const char *query, int apk) {
    int fd = open(path, O_RDONLY), found = 0;
    char chunk[512], line[256], pkg[128] = "", ver[128] = "";
    int llen = 0;
    ssize_t r;
    if (fd < 0) return 0;
    while ((r = read(fd, chunk, sizeof(chunk))) > 0) {
        ssize_t i;
        for (i = 0; i < r; i++) {
            char c = chunk[i];
            if (c != '\n') {
                if (llen < (int)sizeof(line) - 1) line[llen++] = c;
                continue;
            }
            line[llen] = 0; llen = 0;
            if (apk) {
                if (line[0] == 'P' && line[1] == ':') {
                    if (pkg[0] && (!query || !strcmp(query, pkg))) {
                        printf("%s %s\n", pkg, ver); found++;
                    }
                    pkg[0] = ver[0] = 0;
                    strncpy(pkg, line + 2, sizeof(pkg) - 1);
                }
                else if (line[0] == 'V' && line[1] == ':')
                    strncpy(ver, line + 2, sizeof(ver) - 1);
            } else {
                if (!strncmp(line, "Package: ", 9)) {
                    if (pkg[0] && (!query || !strcmp(query, pkg))) {
                        printf("%s %s\n", pkg, ver); found++;
                    }
                    pkg[0] = ver[0] = 0;
                    strncpy(pkg, line + 9, sizeof(pkg) - 1);
                }
                else if (!strncmp(line, "Version: ", 9))
                    strncpy(ver, line + 9, sizeof(ver) - 1);
            }
            if (!line[0] && pkg[0]) {
                if (!query || !strcmp(query, pkg)) {
                    printf("%s %s\n", pkg, ver); found++;
                }
                pkg[0] = ver[0] = 0;
            }
        }
    }
    close(fd);
    if (pkg[0] && (!query || !strcmp(query, pkg))) {
        printf("%s %s\n", pkg, ver); found++;
    }
    return found;
}
static int cmd_ukpkg(int argc, char **argv) {
    const char *query = argc > 1 ? argv[1] : NULL;
    int found = ukpkg_scan("/var/lib/dpkg/status", query, 0);
    found += ukpkg_scan("/lib/apk/db/installed", query, 1);
    if (query && !found) {
        fprintf(stderr, "ukpkg: %s not found\n", query);
        return 1;
    }
    return found ? 0 : 1;
}
static int cmd_stat(int argc, char **argv) {
    int i, rc = 0;
    for (i = 1; i < argc; i++) {
        struct stat st;
        if (lstat(argv[i], &st)) { perror(argv[i]); rc = 1; continue; }
        printf("File: %s\nSize: %ld Blocks: %ld IO Block: %d %s\n"
               "Inode: %lu Links: %u Mode: %04o Uid: %u Gid: %u\n",
               argv[i], st.st_size, st.st_blocks, st.st_blksize,
               S_ISDIR(st.st_mode) ? "directory" :
               S_ISLNK(st.st_mode) ? "symbolic link" : "regular file",
               st.st_ino, st.st_nlink, st.st_mode & 07777,
               st.st_uid, st.st_gid);
    }
    return rc;
}
static int cmd_test(int argc, char **argv) {
    int i = 1, neg = 0;
    if (argc > 1 && !strcmp(argv[argc - 1], "]")) argc--;
    if (i < argc && !strcmp(argv[i], "!")) { neg = 1; i++; }
    if (argc - i == 1) return (argv[i][0] != 0) ^ neg ? 0 : 1;
    if (argc - i == 2) {
        struct stat st;
        int r = 0;
        if (!strcmp(argv[i], "-e")) r = !stat(argv[i + 1], &st);
        else if (!strcmp(argv[i], "-f")) r = !stat(argv[i + 1], &st) && S_ISREG(st.st_mode);
        else if (!strcmp(argv[i], "-d")) r = !stat(argv[i + 1], &st) && S_ISDIR(st.st_mode);
        else if (!strcmp(argv[i], "-z")) r = !argv[i + 1][0];
        else if (!strcmp(argv[i], "-n")) r = argv[i + 1][0] != 0;
        return r ^ neg ? 0 : 1;
    }
    if (argc - i == 3) {
        int r = 0;
        if (!strcmp(argv[i + 1], "=")) r = !strcmp(argv[i], argv[i + 2]);
        else if (!strcmp(argv[i + 1], "!=")) r = strcmp(argv[i], argv[i + 2]) != 0;
        else if (!strcmp(argv[i + 1], "-eq")) r = atoi(argv[i]) == atoi(argv[i + 2]);
        else if (!strcmp(argv[i + 1], "-ne")) r = atoi(argv[i]) != atoi(argv[i + 2]);
        else if (!strcmp(argv[i + 1], "-lt")) r = atoi(argv[i]) < atoi(argv[i + 2]);
        else if (!strcmp(argv[i + 1], "-gt")) r = atoi(argv[i]) > atoi(argv[i + 2]);
        return r ^ neg ? 0 : 1;
    }
    return 2;
}
int main(int argc, char **argv) {
    const char *cmd = base_name(argv[0]);
    int i;
    if (!strcmp(cmd, "coreutils") && argc > 1) {
        cmd = argv[1]; argv++; argc--;
    }
    if (!strcmp(cmd, "echo")) return cmd_echo(argc, argv);
    if (!strcmp(cmd, "cat")) return cmd_cat(argc, argv);
    if (!strcmp(cmd, "ls")) return cmd_ls(argc, argv);
    if (!strcmp(cmd, "pwd")) {
        char buf[256];
        if (getcwd(buf, sizeof(buf))) printf("%s\n", buf);
        return 0;
    }
    if (!strcmp(cmd, "true")) return 0;
    if (!strcmp(cmd, "false")) return 1;
    if (!strcmp(cmd, "sleep")) {
        if (argc > 1) {
            const char *s = argv[1];
            long whole = atol(s);
            const char *dot = strchr(s, '.');
            if (whole > 0) sleep((unsigned)whole);
            if (dot) usleep((unsigned)(atoi(dot + 1) * 100000));
        }
        return 0;
    }
    if (!strcmp(cmd, "kill")) return cmd_kill(argc, argv);
    if (!strcmp(cmd, "id")) {
        printf("uid=%u gid=%u euid=%u egid=%u\n",
               getuid(), getgid(), geteuid(), getegid());
        return 0;
    }
    if (!strcmp(cmd, "uname")) {
        struct utsname u;
        if (uname(&u)) { perror("uname"); return 1; }
        if (argc > 1 && !strcmp(argv[1], "-m")) printf("%s\n", u.machine);
        else if (argc > 1 && !strcmp(argv[1], "-r")) printf("%s\n", u.release);
        else if (argc > 1 && !strcmp(argv[1], "-s")) printf("%s\n", u.sysname);
        else printf("%s %s %s %s %s\n", u.sysname, u.nodename,
                    u.release, u.version, u.machine);
        return 0;
    }
    if (!strcmp(cmd, "env")) {
        for (i = 0; environ[i]; i++) printf("%s\n", environ[i]);
        return 0;
    }
    if (!strcmp(cmd, "head")) return cmd_head(argc, argv);
    if (!strcmp(cmd, "wc")) return cmd_wc(argc, argv);
    if (!strcmp(cmd, "mkdir")) {
        int rc = 0;
        for (i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "-p")) continue;
            if (mkdir(argv[i], 0777) && errno != EEXIST) { perror(argv[i]); rc = 1; }
        }
        return rc;
    }
    if (!strcmp(cmd, "rm")) {
        int rc = 0;
        for (i = 1; i < argc; i++) {
            if (argv[i][0] == '-') continue;
            if (unlink(argv[i]) && rmdir(argv[i])) { perror(argv[i]); rc = 1; }
        }
        return rc;
    }
    if (!strcmp(cmd, "touch")) {
        int rc = 0;
        for (i = 1; i < argc; i++) {
            int fd = open(argv[i], O_WRONLY | O_CREAT | O_APPEND, 0666);
            if (fd < 0) { perror(argv[i]); rc = 1; } else close(fd);
        }
        return rc;
    }
    if (!strcmp(cmd, "stat")) return cmd_stat(argc, argv);
    if (!strcmp(cmd, "ukpkg")) return cmd_ukpkg(argc, argv);
    if (!strcmp(cmd, "seq")) {
        long a = 1, b = argc > 1 ? atol(argv[argc - 1]) : 0, v;
        if (argc > 2) a = atol(argv[1]);
        for (v = a; v <= b; v++) printf("%ld\n", v);
        return 0;
    }
    if (!strcmp(cmd, "basename")) {
        if (argc > 1) printf("%s\n", base_name(argv[1]));
        return 0;
    }
    if (!strcmp(cmd, "dirname")) {
        char buf[256]; char *s;
        if (argc < 2) return 1;
        snprintf(buf, sizeof(buf), "%s", argv[1]);
        s = strrchr(buf, '/');
        if (s) { if (s == buf) s[1] = 0; else *s = 0; }
        else snprintf(buf, sizeof(buf), ".");
        printf("%s\n", buf);
        return 0;
    }
    if (!strcmp(cmd, "test") || !strcmp(cmd, "[")) return cmd_test(argc, argv);
    if (!strncmp(cmd, "hello", 5)) {
        struct utsname u;
        uname(&u);
        printf("hello from ukernel guest: argc=%d argv0=%s pid=%d machine=%s\n",
               argc, argv[0], (int)getpid(), u.machine);
        for (i = 1; i < argc; i++) printf("arg%d=%s\n", i, argv[i]);
        return argc > 1 && !strcmp(argv[1], "fail") ? 3 : 0;
    }
    fprintf(stderr, "coreutils: unknown command %s\n", cmd);
    return 127;
}
