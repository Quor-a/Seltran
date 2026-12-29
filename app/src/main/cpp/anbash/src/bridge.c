/* Anbash → SeltranShell 引擎桥客户端。
 *
 * 目的：anbash 是独立 ELF 进程，拿不到 App 的 JNI 环境；SeltranShell 的 100+
 * 命令在 App 进程内。此模块通过 127.0.0.1 的 token 校验 socket，把命令行交给
 * SeltranShellEngine 执行，输出写回调用方 fd —— 于是 anbash 的管道、命令替换、
 * 重定向都能作用于引擎命令，跟本地命令没有区别（不分彼此）。
 *
 * 非兼容层反证不受影响：这里连的是自己的引擎桥，不是 bash/sh/mksh；
 * host 测试环境没有 SELTRAN_ENGINE_* 环境变量，bridge_configured() 为 0，
 * 所有桥逻辑短路，64 项测试行为不变。
 */
#include "bridge.h"
#include "anbash.h"          /* xmalloc / xstrdup */
#include <errno.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define BRIDGE_MAX_OUT (1024 * 1024)

/* 环境变量名大小写敏感，必须与 AnbashRunner 注入的完全一致。 */
static const char *env_port(void)  { return getenv("SELTRAN_ENGINE_PORT"); }
static const char *env_token(void) { return getenv("SELTRAN_ENGINE_TOKEN"); }

int bridge_configured(void) {
    const char *p = env_port();
    if (!p || !*p) return 0;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end == p || v < 1 || v > 65535) return 0;
    const char *t = env_token();
    return (t && *t) ? 1 : 0;
}

/* 大端 32 位：协议与 Java DataInputStream.readInt / DataOutputStream.writeInt 对齐。 */
static void put_be32(unsigned char *b, uint32_t v) {
    b[0] = (unsigned char)(v >> 24);
    b[1] = (unsigned char)(v >> 16);
    b[2] = (unsigned char)(v >> 8);
    b[3] = (unsigned char)v;
}
static uint32_t get_be32(const unsigned char *b) {
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static int send_all(int fd, const void *buf, size_t n) {
    const char *p = (const char *)buf;
    while (n) {
        ssize_t w = send(fd, p, n, 0);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return -1;
        }
        p += w; n -= (size_t)w;
    }
    return 0;
}
static int recv_all(int fd, void *buf, size_t n) {
    char *p = (char *)buf;
    while (n) {
        ssize_t r = recv(fd, p, n, 0);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return -1;
        }
        p += r; n -= (size_t)r;
    }
    return 0;
}

int bridge_exec(const char *command_line, int out_fd) {
    if (!command_line || !bridge_configured()) return -1;

    int port = (int)strtol(env_port(), NULL, 10);
    const char *token = env_token();
    size_t tlen = strlen(token);
    size_t clen = strlen(command_line);
    if (clen == 0 || clen > 1024 * 1024) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv; tv.tv_sec = 120; tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd); return -1;
    }

    unsigned char hdr[4];
    put_be32(hdr, (uint32_t)tlen);
    int bad = send_all(fd, hdr, 4) || send_all(fd, token, tlen);
    put_be32(hdr, (uint32_t)clen);
    bad = bad || send_all(fd, hdr, 4) || send_all(fd, command_line, clen);
    if (bad) { close(fd); return -1; }

    unsigned char cb[4];  /* v2: int32 exitCode (大端), 替代旧的 byte ok */
    if (recv_all(fd, cb, 4) != 0) { close(fd); return -1; }
    uint32_t code = get_be32(cb);
    unsigned char lb[4];
    if (recv_all(fd, lb, 4) != 0) { close(fd); return -1; }
    uint32_t outlen = get_be32(lb);
    if (outlen > BRIDGE_MAX_OUT) {
        /* 响应被截断到上限也照读，避免协议错位污染下一次调用 */
        outlen = BRIDGE_MAX_OUT;
    }
    char *out = (char *)xmalloc((size_t)outlen + 1);
    if (outlen && recv_all(fd, out, outlen) != 0) { free(out); close(fd); return -1; }
    out[outlen] = 0;
    close(fd);

    if (outlen) {
        ssize_t w = write(out_fd, out, outlen);
        (void)w;   /* 短写（管道满/下游关闭）由调用方SIGPIPE处理，这里不重试 */
    }
    free(out);
    return (int)(code & 0xff);  /* 真实退出码透传：ukernel 42 -> $?=42 */
}
