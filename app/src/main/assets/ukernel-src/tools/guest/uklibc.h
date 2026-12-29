/* uklibc.h — ukernel guest userland 最小 libc 头 (arm64-v8a/AArch64).
 * 目标: 同一份 guest 二进制在 ukernel 与 QEMU linux-user 下都能跑。
 * 只声明实际实现的子集; errno 为普通全局 (无 TLS), 登记。 */
#ifndef UKLIBC_H
#define UKLIBC_H
typedef unsigned long size_t;
typedef long ssize_t;
typedef long off_t;
typedef int pid_t;
typedef unsigned int uid_t, gid_t, mode_t;
#define NULL ((void *)0)
#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_EXCL 0200
#define O_NOCTTY 0400
#define O_TRUNC 01000
#define O_APPEND 02000
#define O_NONBLOCK 04000
#define O_DIRECTORY 0200000
#define O_CLOEXEC 02000000
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define ENOENT 2
#define EIO 5
#define EBADF 9
#define ECHILD 10
#define EAGAIN 11
#define ENOMEM 12
#define EACCES 13
#define EEXIST 17
#define ENOTDIR 20
#define EISDIR 21
#define EINVAL 22
#define ENOSPC 28
#define EPIPE 32
#define ENAMETOOLONG 36
#define ENOSYS 38
#define ENOTEMPTY 39
#define ELOOP 40
#define EINTR 4
extern int errno;
char *strerror(int e);
void perror(const char *s);

/* string/memory */
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
char *strcpy(char *d, const char *s);
char *strncpy(char *d, const char *s, size_t n);
char *strcat(char *d, const char *s);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *h, const char *n);
char *strdup(const char *s);
void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
int atoi(const char *s);
long atol(const char *s);
long strtol(const char *s, char **end, int base);
int isdigit(int c); int isspace(int c); int isalpha(int c);

/* stdio 子集 */
typedef struct { int fd; } FILE;
extern FILE *stdin, *stdout, *stderr;
typedef __builtin_va_list va_list;
#define va_start __builtin_va_start
#define va_end __builtin_va_end
#define va_arg __builtin_va_arg
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
int snprintf(char *buf, size_t cap, const char *fmt, ...);
int sprintf(char *buf, const char *fmt, ...);
int printf(const char *fmt, ...);
int fprintf(FILE *f, const char *fmt, ...);
int puts(const char *s);
int putchar(int c);
int fputs(const char *s, FILE *f);
size_t fwrite(const void *p, size_t sz, size_t n, FILE *f);
int fflush(FILE *f);

/* 内存 */
void *malloc(size_t n);
void *calloc(size_t a, size_t b);
void *realloc(void *p, size_t n);
void free(void *p);

/* fd/文件 */
long syscall6(long nr, long a, long b, long c, long d, long e, long f);
int open(const char *path, int flags, ...);
int close(int fd);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
off_t lseek(int fd, off_t off, int whence);
int dup(int fd); int dup2(int a, int b);
int pipe(int fds[2]);
int access(const char *path, int mode);
int unlink(const char *path);
int mkdir(const char *path, mode_t mode);
int rmdir(const char *path);
int rename(const char *a, const char *b);
int symlink(const char *a, const char *b);
ssize_t readlink(const char *path, char *buf, size_t n);
int chdir(const char *path);
char *getcwd(char *buf, size_t n);
int fcntl(int fd, int cmd, ...);
int ioctl(int fd, unsigned long req, ...);
struct stat {
    unsigned long st_dev; unsigned long st_ino; unsigned int st_mode;
    unsigned int st_nlink; unsigned int st_uid; unsigned int st_gid;
    unsigned long st_rdev; unsigned long __pad1;
    long st_size; int st_blksize; int __pad2; long st_blocks;
    long st_atime; unsigned long st_atime_nsec;
    long st_mtime; unsigned long st_mtime_nsec;
    long st_ctime; unsigned long st_ctime_nsec;
    unsigned int __unused[2];
};
int stat(const char *path, struct stat *st);
int lstat(const char *path, struct stat *st);
int fstat(int fd, struct stat *st);
#define S_ISDIR(m) (((m) & 0170000) == 0040000)
#define S_ISREG(m) (((m) & 0170000) == 0100000)
#define S_ISLNK(m) (((m) & 0170000) == 0120000)
#define S_ISCHR(m) (((m) & 0170000) == 0020000)
struct dirent64 {
    unsigned long d_ino; long d_off; unsigned short d_reclen;
    unsigned char d_type; char d_name[256];
};
typedef struct { int fd; char buf[1024]; int pos, len; struct dirent64 ent; } DIR;
DIR *opendir(const char *path);
struct dirent64 *readdir(DIR *d);
int closedir(DIR *d);

/* 进程/信号 */
pid_t getpid(void); pid_t getppid(void);
uid_t getuid(void); uid_t geteuid(void); gid_t getgid(void); gid_t getegid(void);
pid_t fork(void);
int execve(const char *path, char *const argv[], char *const envp[]);
int execv(const char *path, char *const argv[]);
int execvp(const char *file, char *const argv[]);
void _exit(int code);
void exit(int code);
pid_t waitpid(pid_t pid, int *status, int options);
#define WNOHANG 1
#define WUNTRACED 2
#define WCONTINUED 8
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define WIFSIGNALED(s) (((s) & 0x7f) != 0 && ((s) & 0x7f) != 0x7f)
#define WTERMSIG(s) ((s) & 0x7f)
#define WIFSTOPPED(s) (((s) & 0xff) == 0x7f)
#define WSTOPSIG(s) (((s) >> 8) & 0xff)
int kill(pid_t pid, int sig);
int setpgid(pid_t pid, pid_t pgid);
pid_t getpgid(pid_t pid);
pid_t setsid(void); pid_t getsid(pid_t pid);
pid_t tcgetpgrp(int fd); int tcsetpgrp(int fd, pid_t pgrp);
#define SIGHUP 1
#define SIGINT 2
#define SIGQUIT 3
#define SIGILL 4
#define SIGTRAP 5
#define SIGABRT 6
#define SIGBUS 7
#define SIGFPE 8
#define SIGKILL 9
#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGTERM 15
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define SIGTTIN 21
#define SIGTTOU 22
#define SIGWINCH 28
typedef void (*sighandler_t)(int);
#define SIG_DFL ((sighandler_t)0)
#define SIG_IGN ((sighandler_t)1)
struct sigaction {
    sighandler_t sa_handler;
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    unsigned long sa_mask;
};
#define SA_NOCLDSTOP 1
#define SA_RESTART 0x10000000ul
int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
sighandler_t signal(int sig, sighandler_t h);
int sigprocmask(int how, const unsigned long *set, unsigned long *old);
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
int pause(void);

/* 环境 */
extern char **environ;
char *getenv(const char *name);
int setenv(const char *name, const char *value, int overwrite);
int unsetenv(const char *name);

/* 时间 */
struct timespec { long tv_sec; long tv_nsec; };
int clock_gettime(int clk, struct timespec *ts);
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
unsigned int sleep(unsigned int sec);
int usleep(unsigned int usec);
int sched_yield(void);

/* tty */
struct termios {
    unsigned int c_iflag, c_oflag, c_cflag, c_lflag;
    unsigned char c_line; unsigned char c_cc[19];
};
#define TCGETS 0x5401
#define TCSETS 0x5402
#define TIOCGWINSZ 0x5413
#define TIOCSWINSZ 0x5414
#define TIOCGPGRP 0x540f
#define TIOCSPGRP 0x5410
#define TIOCGPTN 0x80045430ul
#define TIOCSPTLCK 0x40045431ul
#define FIONREAD 0x541b
struct winsize { unsigned short ws_row, ws_col, ws_xpixel, ws_ypixel; };
int isatty(int fd);
int tcgetattr(int fd, struct termios *t);
int tcsetattr(int fd, int act, const struct termios *t);
#define TCSANOW 0
char *ttyname(int fd);
int grantpt(int fd); int unlockpt(int fd); char *ptsname(int fd);
int posix_openpt(int flags);
struct pollfd { int fd; short events; short revents; };
#define POLLIN 1
#define POLLOUT 4
#define POLLERR 8
#define POLLHUP 16
int poll(struct pollfd *fds, unsigned long nfds, int timeout_ms);
struct utsname { char sysname[65], nodename[65], release[65],
                      version[65], machine[65], domainname[65]; };
int uname(struct utsname *u);
int mount(const char *src, const char *tgt, const char *type,
          unsigned long flags, const void *data);
int umount(const char *tgt);
int chroot(const char *path);
int pivot_root(const char *new_root, const char *put_old);
#endif
