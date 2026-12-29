/* uk_sock.inc — 第十五阶段 C: AF_UNIX socket / epoll / eventfd。
 * 由 ukernel.c 在 uk_f_slice.inc 之后 #include (同一翻译单元)。
 *
 * 动机: Debian13/Ubuntu/Alpine 真 tmux 二进制在 rootfs 内经解释
 * 通道真执行 (new-session/list-sessions/send-keys/capture-pane)。
 * tmux client<->server 为 AF_UNIX stream + imsg (sendmsg/recvmsg,
 * SCM_RIGHTS 传 stdin/stdout fd), server 事件循环为 libevent
 * (epoll_create1/ctl/pwait + eventfd 唤醒 + evsignal socketpair)。
 * 此前 socket/epoll/eventfd 全 ENOSYS (H11 登记面), 本切片补齐。
 *
 * 诚实边界:
 * - AF_UNIX (stream/dgram, pathname + abstract) guest 内部通信模拟;
 *   AF_INET/AF_INET6 转发宿主真实 socket (专职发行版线 2026-12-29,
 *   岡田 P0 网络缺口): guest fd 映射宿主 fd, sockaddr 原样转换
 *   (arm64/x86_64 同布局), errno 同号映射, 宿主 socket 恒非阻塞 +
 *   block_req 重放模拟阻塞; 网络权限走宿主 App 权限不绕过。
 *   其余地址族 EAFNOSUPPORT。
 * - 接收队列以 sendmsg 段为单位: 段边界即 SCM_RIGHTS 附着边界
 *   (Linux ancillary barrier 语义), recvmsg 至多消费一段;
 *   普通 read/writev 按段短读短写, 流语义不变。
 * - 阻塞 recv/send/accept/epoll_pwait 经 block_req + 宿主线程
 *   载体 50ms 重放 (同 pipe/ppoll 既有模型), 信号在重放入口投递。
 * - SELinux allow-only: socket create/bind/connect/accept 经
 *   uk_hook_named 登记审计, 永不因策略拒绝 (岡田纠正口径)。
 * - dgram connect 后不做源过滤; MSG_OOB/MSG_ERRQUEUE 等未建模
 *   标志明确 EINVAL, 不静默忽略。
 *
 * 第十九阶段线C (NETLINK_ROUTE + epoll 宿主映射):
 * - AF_NETLINK/NETLINK_ROUTE 进程内模拟回答 (batch-088/089/090/093
 *   架构, 自研不抄): bind/getsockname/connect/sendmsg/recvmsg,
 *   RTM_GETLINK/GETADDR/GETROUTE dump 与单查、GETNEIGH 空表、
 *   GETRULE 标准规则、NLMSG_DONE/ERROR 形态、NLM_F_MULTI 分段
 *   (每段 <=1024 字节整 nlmsg, 适配 glibc check_pf 小缓冲)。
 *   接口/地址/路由数据从宿主 getifaddrs + /proc/net/route 真读
 *   (复用 uk_netview 采集, 与 /proc/net、/sys/class/net 同源),
 *   不假造 wlan0; 枚举失败只给 lo 并与 netview fallback 一致。
 *   写操作 (NEW/DEL LINK/ADDR/ROUTE) 明确 NLMSG_ERROR -EPERM
 *   (只读视图, 不能改宿主网络; 非 SELinux 拒绝, 策略仍只放行)。
 *   其余 netlink protocol (SOCK_DIAG/AUDIT/GENERIC 等) 确定性
 *   EPROTONOSUPPORT, 不冒充 ss/bpf 面。
 * - epoll 宿主映射: guest epoll fd 对应宿主 epoll 实例
 *   (epoll_create1 真建), socket 类 (hostfd>=0) 直接注册宿主
 *   epoll (events 含 EPOLLET/EPOLLONESHOT/EPOLLRDHUP 原样透传,
 *   data 以 token=(gen<<32)|fd 映射回 guest data), 模拟类
 *   (AF_UNIX/pipe/pty/eventfd/memfs 等) 经 eventfd 桥注入:
 *   桥注册宿主 epoll, wait 入口按 uk_poll_rev 刷新桥计数
 *   (LT 保持/ET 边沿生成/ONESHOT 靠宿主禁用+MOD 重武装)。
 *   阻塞仍走 block_req 50ms 重放切片: 内核锁串行化 syscall,
 *   宿主 epoll_wait 只作 timeout=0 就绪预言机, 不能持锁真阻塞
 *   (模拟生产者与信号需锁); 就绪判定/边沿/oneshot 语义由
 *   宿主 epoll 决定, 延迟上限与既有重放模型一致。
 *   宿主 epoll 不可用时回退既有 poll 重放扫描 (同 ET/ONESHOT
 *   过滤), 不假成功。DNS stub 队列对宿主不可见, socket 类
 *   另做 stub 就绪合成并与宿主事件合并。
 */
#include <sys/epoll.h>
#include <sys/eventfd.h>

#define UK_ENOTSOCK 88
#define UK_EDESTADDRREQ 89
#define UK_EMSGSIZE 90
#define UK_EPROTOTYPE 91
#define UK_ENOPROTOOPT 92
#define UK_EPROTONOSUPPORT 93
#define UK_EAFNOSUPPORT 97
#define UK_EADDRINUSE 98
#define UK_EADDRNOTAVAIL 99
#define UK_ECONNRESET 104
#define UK_ENOBUFS 105
#define UK_EISCONN 106
#define UK_ENOTCONN 107
#define UK_ESHUTDOWN 108
#define UK_ECONNREFUSED 111
#define UK_EALREADY 114
#define UK_EINPROGRESS 115

/* ---- 对象查找 / 引用 ---- */
static uk_sock *uk_sock_of(uk_kernel *k, uk_fd *f) {
    if (f->kind != UK_FD_SOCK || f->obj < 0 || f->obj >= UK_NSOCK)
        return NULL;
    return k->socks[f->obj].used ? &k->socks[f->obj] : NULL;
}
static uk_sock *uk_sock_peer(uk_kernel *k, uk_sock *s) {
    uk_sock *p;
    if (s->peer < 0 || s->peer >= UK_NSOCK) return NULL;
    p = &k->socks[s->peer];
    return (p->used && p->gen == s->peer_gen) ? p : NULL;
}
static void uk_sock_seg_free(uk_kernel *k, uk_sockseg *seg) {
    int i;
    for (i = 0; i < seg->nfds; i++) {
        uk_fd_obj_ref(k, &seg->fds[i], -1);
        uk_ofd_unref(k, seg->fds[i].ofd);
    }
    free(seg->data);
    free(seg);
}
static void uk_sock_obj_free(uk_kernel *k, int idx) {
    uk_sock *s = &k->socks[idx];
    uk_sock *peer = uk_sock_peer(k, s);
    int i;
    if (peer) peer->peer_closed = 1;
    while (s->head) {
        uk_sockseg *seg = s->head;
        s->head = seg->next;
        uk_sock_seg_free(k, seg);
    }
    /* listen 队列中未 accept 的连接随 listen socket 关闭而断开 */
    for (i = 0; i < s->npending; i++) {
        int pi = s->pending[i];
        if (pi >= 0 && pi < UK_NSOCK && k->socks[pi].used &&
            k->socks[pi].gen == s->pending_gen[i] &&
            --k->socks[pi].ref <= 0)
            uk_sock_obj_free(k, pi);
    }
    if (s->hostfd >= 0) close(s->hostfd);
    memset(s, 0, sizeof(*s));
    s->peer = -1; s->hostfd = -1;
    uk_service_waiters(k);
}
/* epoll 对象释放: 关宿主 epoll 实例与全部 eventfd 桥 (socket 类
 * 注册随宿主 epoll 关闭自动摘除, 不关 socket 本身的 hostfd)。 */
static void uk_epoll_obj_free(uk_epoll *e) {
    int i;
    for (i = 0; i < e->n; i++)
        if (e->ent[i].bridge && e->ent[i].hostfd >= 0)
            close(e->ent[i].hostfd);
    if (e->hostfd >= 0) close(e->hostfd);
    memset(e, 0, sizeof(*e));
    e->hostfd = -1;
}
static void uk_sock_fd_ref(uk_kernel *k, uk_fd *f, int delta) {
    if (f->kind == UK_FD_SOCK && f->obj >= 0 && f->obj < UK_NSOCK) {
        uk_sock *s = &k->socks[f->obj];
        if (!s->used) return;
        s->ref += delta;
        if (s->ref <= 0) uk_sock_obj_free(k, f->obj);
    } else if (f->kind == UK_FD_EPOLL && f->obj >= 0 &&
               f->obj < UK_NEPOLL) {
        uk_epoll *e = &k->epolls[f->obj];
        if (e->used && (e->ref += delta) <= 0)
            uk_epoll_obj_free(e);
    } else if (f->kind == UK_FD_EVENTFD && f->obj >= 0 &&
               f->obj < UK_NEVENTFD) {
        uk_eventfd *e = &k->eventfds[f->obj];
        if (e->used && (e->ref += delta) <= 0)
            memset(e, 0, sizeof(*e));
    }
}
static void uk_sock_cleanup_all(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NSOCK; i++)
        if (k->socks[i].used) {
            k->socks[i].ref = 0;
            uk_sock_obj_free(k, i);
        }
    for (i = 0; i < UK_NEPOLL; i++)
        if (k->epolls[i].used) uk_epoll_obj_free(&k->epolls[i]);
        else k->epolls[i].hostfd = -1;
    memset(k->eventfds, 0, sizeof(k->eventfds));
}
static int uk_sock_alloc_obj(uk_kernel *k, int type) {
    int i;
    uk_proc *p = uk_cur_proc(k);
    for (i = 0; i < UK_NSOCK; i++) if (!k->socks[i].used) {
        uk_sock *s = &k->socks[i];
        memset(s, 0, sizeof(*s));
        s->used = 1; s->ref = 1; s->type = type; s->peer = -1;
        s->family = 1; s->hostfd = -1;
        s->gen = ++k->sock_gen_ctr;
        s->owner_pid = p->pid; s->owner_uid = p->euid;
        s->owner_gid = p->egid;
        s->rcvbuf = s->sndbuf = UK_SOCK_QCAP;
        s->rcvtimeo_ms = s->sndtimeo_ms = -1;
        return i;
    }
    return -1;
}
static int uk_sock_new_fd(uk_kernel *k, int obj, uint32_t flags) {
    int fd = uk_alloc_fd(k);
    uk_fd *f;
    if (fd < 0) return -1;
    f = &k->fds[fd];
    memset(f, 0, sizeof(*f));
    f->used = 1; f->kind = UK_FD_SOCK; f->obj = obj;
    f->flags = 2u | (flags & (0x800u | 0x80000u));   /* RDWR|NONBLOCK|CLOEXEC */
    f->ofd = -1;
    f->ctx = uk_label_for_path(k->pol, "/dev/socket");
    f->gen = ++k->fd_gen_ctr;
    return fd;
}
static void uk_sock_hook(uk_kernel *k, int type, const char *perm,
                         const char *comm) {
    const char *pn[1];
    pn[0] = perm;
    uk_surface_decision("net_host", perm, comm);
    /* 网络面: 宿主 socket 透传允许则首选 HOST_DIRECT, 否则虚拟网络兜底 */
    uk_channel_arbitrate(UK_CD_NET,
                         UK_CH_BIT(UK_CH_HOST_DIRECT) |
                         UK_CH_BIT(UK_CH_VIRTUAL), "sock", perm);
    /* phase23: socket 对象 guest 标签=创建者域, 不落默认客体误报 */
    /* phase29: connectto 自域 guest 面抑制, 对端标签由
     * uk_guest_hook_sock_path 按 well-known 路径精确评估 */
    k->guest_hook_skip = !strcmp(perm, "connectto");
    k->guest_tctx_override = k->guest_curctx + 1;
    uk_hook_named(k, k->curctx,
                  type == 2 ? "unix_dgram_socket" : "unix_stream_socket",
                  pn, 1, comm);
    k->guest_tctx_override = 0;
    k->guest_hook_skip = 0;
}

/* ---- 地址 (sockaddr_un) ---- */
/* 解析 guest sockaddr_un。成功 0: path_out 为 guest 绝对路径
 * (pathname) 或 abstract 名字 (abstract=1, 不含前导 NUL);
 * 空地址 (addrlen==sizeof(sa_family)) abstract=2 path=""。
 * 负 errno: EINVAL/EFAULT/ENAMETOOLONG。 */
static int uk_sock_addr_parse(uk_kernel *k, uint32_t addr, uint32_t addrlen,
                              char *path_out, size_t cap, int *abstract) {
    uint16_t fam;
    char raw[112];
    uint32_t n;
    *abstract = 0;
    path_out[0] = 0;
    if (!addr || addrlen < 2) return -UK_EINVAL;
    if (addrlen > 110) return -UK_EINVAL;
    if (uk_mem_check(k, addr, addrlen, 1)) return -UK_EFAULT;
    memcpy(&fam, k->mem + addr, 2);
    if (fam == 0 && addrlen == 2) { *abstract = 2; return 0; }
    if (fam != 1) return -UK_EAFNOSUPPORT;          /* AF_UNIX=1 */
    n = addrlen - 2;
    if (n > sizeof(raw) - 1) n = sizeof(raw) - 1;
    memcpy(raw, k->mem + addr + 2, n);
    raw[n] = 0;
    if (n && raw[0] == 0) {                          /* abstract */
        uint32_t len = n - 1;
        if (len >= cap) return -UK_ENAMETOOLONG;
        memcpy(path_out, raw + 1, len);
        path_out[len] = 0;
        if (memchr(path_out, 0, len)) return -UK_EINVAL;
        *abstract = 1;
        return 0;
    }
    if (!raw[0]) { *abstract = 2; return 0; }        /* 未命名 */
    return uk_resolve_path(k, (uint32_t)-100, raw, path_out, cap);
}
/* 写回 sockaddr_un, 返回实际长度 (截断到 cap 由调用方处理)。 */
static uint32_t uk_sock_addr_write(uk_kernel *k, uint32_t addr,
                                   uint32_t cap, const char *path,
                                   int abstract) {
    uint8_t buf[112];
    uint32_t len;
    memset(buf, 0, sizeof(buf));
    buf[0] = 1;                                      /* AF_UNIX */
    if (abstract == 1) {
        len = 2 + 1 + (uint32_t)strlen(path);
        memcpy(buf + 3, path, strlen(path));
    } else if (abstract == 2 || !path[0]) {
        len = 2;
    } else {
        len = 2 + (uint32_t)strlen(path) + 1;
        memcpy(buf + 2, path, strlen(path) + 1);
    }
    if (cap && vm_write(k, addr, buf, cap < len ? cap : len))
        return 0;
    return len;
}
static uk_sock *uk_sock_find_bound(uk_kernel *k, const char *path,
                                   int abstract) {
    int i;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        if (s->used && s->bound && s->abstract == abstract &&
            !strcmp(s->path, path))
            return s;
    }
    return NULL;
}

/* ---- 段队列 ---- */
/* 入队一段到 dst。passed fds 已由调用方 +ref, 成功后所有权转移。
 * 返回 0 / -ENOBUFS (队列满) / -ENOMEM。 */
static int uk_sock_enqueue(uk_kernel *k, uk_sock *dst,
                           const uint8_t *data, uint32_t len,
                           uk_fd *pass, int npass,
                           const char *src_path, int src_abstract) {
    uk_sockseg *seg;
    uk_proc *p = uk_cur_proc(k);
    if (dst->qbytes + len > dst->rcvbuf && len) return -UK_ENOBUFS;
    seg = (uk_sockseg *)calloc(1, sizeof(*seg));
    if (!seg) return -UK_ENOMEM;
    seg->data = (uint8_t *)malloc(len ? len : 1);
    if (!seg->data) { free(seg); return -UK_ENOMEM; }
    if (len) memcpy(seg->data, data, len);
    seg->len = len;
    if (npass) memcpy(seg->fds, pass, sizeof(uk_fd) * (size_t)npass);
    seg->nfds = npass;
    seg->src_pid = p->pid; seg->src_uid = p->euid; seg->src_gid = p->egid;
    snprintf(seg->src_path, sizeof(seg->src_path), "%s",
             src_path ? src_path : "");
    seg->src_abstract = src_abstract;
    if (dst->tail) dst->tail->next = seg;
    else dst->head = seg;
    dst->tail = seg;
    dst->qbytes += len;
    dst->qgen++;                       /* epoll ET: drain+refill 边沿 */
    uk_service_waiters(k);
    return 0;
}

/* DNS stub (batch-093 Appine 架构借鉴, 自研实现不抄 AGPL 代码):
 * guest resolv.conf 指向 127.0.0.53, 发往 127.0.0.53:53 的 UDP
 * 不走宿主网络, 转宿主 resolver (getaddrinfo; 安卓侧即 App 进程
 * resolver, 私有 DNS/VPN 天然跟随), 答案入队伪装来自 stub。
 * 仅 A/AAAA; 其余 qtype 答 NOERROR 空答案不挂死。 */
static int uk_dns_is_stub(const struct sockaddr_storage *sa) {
    const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
    return sa->ss_family == 2 && in->sin_port == htons(53) &&
           in->sin_addr.s_addr == htonl(0x7f000035u); /* 127.0.0.53 */
}
static int32_t uk_dns_stub_query(uk_kernel *k, uk_sock *s,
                                 const uint8_t *q, uint32_t qlen) {
    char name[256]; uint32_t pos = 12, nl = 0;
    uint16_t qtype, qclass;
    uint8_t resp[1024]; uint32_t rlen;
    struct addrinfo hints, *res = NULL, *ai;
    int nans = 0;
    if (qlen < 17) return -UK_EINVAL;
    while (pos < qlen && q[pos]) {
        uint32_t lab = q[pos++];
        if (lab > 63 || pos + lab > qlen || nl + lab + 1 >= sizeof(name))
            return -UK_EINVAL;
        if (nl) name[nl++] = '.';
        memcpy(name + nl, q + pos, lab); nl += lab; pos += lab;
    }
    name[nl] = 0; pos++;
    if (pos + 4 > qlen) return -UK_EINVAL;
    qtype = (uint16_t)((q[pos] << 8) | q[pos + 1]);
    qclass = (uint16_t)((q[pos + 2] << 8) | q[pos + 3]);
    (void)qclass;
    if (pos + 4 > sizeof(resp) - 64) return -UK_EMSGSIZE;
    memcpy(resp, q, pos + 4); rlen = pos + 4;
    resp[2] = 0x81; resp[3] = 0x80;            /* QR RD RA, NOERROR */
    resp[6] = resp[7] = 0;                     /* ANCOUNT 后填 */
    resp[8] = resp[9] = resp[10] = resp[11] = 0;
    if (qtype == 1 || qtype == 28) {
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = qtype == 1 ? AF_INET : AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        if (!strcmp(name, "localhost")) {
            /* 本地名不问宿主 resolver */
            resp[rlen++] = 0xc0; resp[rlen++] = 0x0c;
            resp[rlen++] = 0; resp[rlen++] = (uint8_t)qtype;
            resp[rlen++] = 0; resp[rlen++] = 1;
            resp[rlen++] = 0; resp[rlen++] = 0;
            resp[rlen++] = 0; resp[rlen++] = 60;
            if (qtype == 1) {
                resp[rlen++] = 0; resp[rlen++] = 4;
                resp[rlen++] = 127; resp[rlen++] = 0;
                resp[rlen++] = 0; resp[rlen++] = 1;
            } else {
                int j; resp[rlen++] = 0; resp[rlen++] = 16;
                for (j = 0; j < 15; j++) resp[rlen++] = 0;
                resp[rlen++] = 1;
            }
            nans = 1;
        } else if (getaddrinfo(name, NULL, &hints, &res) == 0) {
            for (ai = res; ai && nans < 8; ai = ai->ai_next) {
                const uint8_t *addr; uint32_t alen;
                if (qtype == 1 && ai->ai_family == AF_INET) {
                    addr = (const uint8_t *)
                        &((struct sockaddr_in *)ai->ai_addr)->sin_addr;
                    alen = 4;
                } else if (qtype == 28 && ai->ai_family == AF_INET6) {
                    addr = (const uint8_t *)
                        &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
                    alen = 16;
                } else continue;
                if (rlen + 12 + alen > sizeof(resp)) break;
                resp[rlen++] = 0xc0; resp[rlen++] = 0x0c;
                resp[rlen++] = 0; resp[rlen++] = (uint8_t)qtype;
                resp[rlen++] = 0; resp[rlen++] = 1;
                resp[rlen++] = 0; resp[rlen++] = 0;
                resp[rlen++] = 0; resp[rlen++] = 60;
                resp[rlen++] = 0; resp[rlen++] = (uint8_t)alen;
                memcpy(resp + rlen, addr, alen); rlen += alen;
                nans++;
            }
            freeaddrinfo(res);
        } else {
            /* 该族无结果: 名字在其它族存在则 NOERROR 空答案
             * (NODATA), 否则 NXDOMAIN。musl 双栈查询收到
             * AAAA NXDOMAIN 会整体失败, NODATA 才正确降级。 */
            struct addrinfo h2, *r2 = NULL;
            memset(&h2, 0, sizeof(h2));
            h2.ai_family = AF_UNSPEC;
            h2.ai_socktype = SOCK_STREAM;
            if (getaddrinfo(name, NULL, &h2, &r2) == 0)
                freeaddrinfo(r2);              /* NOERROR, 0 答案 */
            else
                resp[3] = 0x83;                /* NXDOMAIN */
        }
    }
    resp[6] = (uint8_t)(nans >> 8); resp[7] = (uint8_t)nans;
    /* 源标记: recvmsg/recvfrom 据此写回 stub 源地址
     * 127.0.0.53:53 (musl res_msend 校验回复源, 写 AF_UNIX
     * 形态会被丢弃重试至超时) */
    if (uk_sock_enqueue(k, s, resp, rlen, NULL, 0, "uk-dns-stub", 3))
        return -UK_ENOBUFS;
    return (int32_t)qlen;
}
/* DNS stub 回复源地址写回 (sockaddr_in 127.0.0.53:53)。 */
static uint32_t uk_dns_addr_write(uk_kernel *k, uint32_t addr,
                                  uint32_t cap) {
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    buf[0] = 2;                                /* AF_INET */
    buf[2] = 0; buf[3] = 53;                   /* port 网络序 */
    buf[4] = 127; buf[7] = 53;
    if (cap && vm_write(k, addr, buf, cap < 16 ? cap : 16))
        return 0;
    return 16;
}

/* AK5: guest UDP loopback 进程内投递。宿主沙箱/App 网络策略可能
 * 禁止宿主 UDP loopback sendto (EPERM), 但 guest 内 127.0.0.1
 * 互通是自造 Linux 系统语义, 不应依赖宿主。dst 为 loopback 且
 * 有 guest sock bound 同端口时入队该 sock; 源地址以
 * src_abstract=4 + src_path="a.b.c.d:port" 登记, recv 侧写回
 * sockaddr_in。无 bound 对端回 -ECONNREFUSED (Linux UDP 口径
 * 近似: ICMP port unreachable)。返回 >=0 已投递字节, <0 errno,
 * 特殊值 -9999 表示非 loopback 走宿主。 */
static int32_t uk_udp_loopback_deliver(uk_kernel *k, uk_sock *from,
                                       const uint8_t *data, uint32_t len,
                                       const struct sockaddr_storage *dst) {
    const uint8_t *d = (const uint8_t *)dst;
    uint16_t dport; int i;
    if (dst->ss_family != 2) return -9999;
    if (d[4] != 127) return -9999;
    dport = (uint16_t)((d[2] << 8) | d[3]);
    if (!dport) return -UK_EINVAL;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *t = &k->socks[i];
        struct sockaddr_storage la; socklen_t ll = sizeof(la);
        uint16_t lport;
        if (!t->used || t->family != 2 || t->type != 2 || t->hostfd < 0)
            continue;
        if (getsockname(t->hostfd, (struct sockaddr *)&la, &ll) != 0)
            continue;
        lport = (uint16_t)(((uint8_t *)&la)[2] << 8 | ((uint8_t *)&la)[3]);
        if (lport != dport) continue;
        { char src[64]; struct sockaddr_storage fa; socklen_t fl = sizeof(fa);
          const uint8_t *fb = (const uint8_t *)&fa;
          if (from->hostfd >= 0 &&
              getsockname(from->hostfd, (struct sockaddr *)&fa, &fl) == 0 &&
              ((fb[2] << 8) | fb[3]))
              snprintf(src, sizeof(src), "%u.%u.%u.%u:%u",
                       fb[4] ? fb[4] : 127, fb[5], fb[6], fb[7],
                       (fb[2] << 8) | fb[3]);
          else
              snprintf(src, sizeof(src), "127.0.0.1:0");
          if (uk_sock_enqueue(k, t, data, len, NULL, 0, src, 4))
              return -UK_ENOBUFS;
          return (int32_t)len; }
    }
    return -UK_ECONNREFUSED;
}
static uint32_t uk_inet_src_write(uk_kernel *k, uint32_t addr, uint32_t cap,
                                  const char *src) {
    uint8_t buf[16]; unsigned a=127,b=0,c=0,d=1,port=0;
    memset(buf, 0, sizeof(buf));
    sscanf(src, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &port);
    buf[0] = 2; buf[2] = (uint8_t)(port >> 8); buf[3] = (uint8_t)port;
    buf[4] = (uint8_t)a; buf[5] = (uint8_t)b;
    buf[6] = (uint8_t)c; buf[7] = (uint8_t)d;
    if (cap && vm_write(k, addr, buf, cap < 16 ? cap : 16)) return 0;
    return 16;
}
static int uk_sock_peer_gone(uk_kernel *k, uk_sock *s) {
    uk_sock *peer = uk_sock_peer(k, s);
    return s->peer_closed || !peer || peer->shutdown_wr;
}


/* ---- AF_INET/INET6 宿主转发 (专职发行版线) ---- */
static int32_t uk_host_err(void) {
    int e = errno;
    if (e == EAGAIN || e == EWOULDBLOCK) return -UK_EAGAIN;
    return -(e ? e : UK_EINVAL);
}
/* guest sockaddr -> 宿主 sockaddr_storage。family 须与 socket 一致
 * (AF_UNSPEC 断开 dgram 除外由调用方处理)。 */
static int uk_host_addr_read(uk_kernel *k, uk_sock *s, uint32_t addr,
                             uint32_t addrlen,
                             struct sockaddr_storage *out,
                             socklen_t *outlen) {
    uint16_t fam;
    if (!addr || addrlen < 2) return -UK_EINVAL;
    if (addrlen > sizeof(*out)) return -UK_EINVAL;
    if (uk_mem_check(k, addr, addrlen, 1)) return -UK_EFAULT;
    memcpy(&fam, k->mem + addr, 2);
    if (fam != s->family) return -UK_EAFNOSUPPORT;
    if (fam == 2 && addrlen < 16) return -UK_EINVAL;
    if (fam == 10 && addrlen < 28) return -UK_EINVAL;
    memset(out, 0, sizeof(*out));
    memcpy(out, k->mem + addr, addrlen);
    *outlen = addrlen;
    return 0;
}
static uint32_t uk_host_addr_write(uk_kernel *k, uint32_t addr,
                                   uint32_t cap,
                                   const struct sockaddr_storage *sa,
                                   socklen_t len) {
    if (cap && vm_write(k, addr, (const uint8_t *)sa,
                        cap < len ? cap : len))
        return 0;
    return len;
}
/* 阻塞模拟: 宿主 EAGAIN 且 guest 阻塞 -> block_req 重放 */
static int32_t uk_host_block(uk_kernel *k, uk_fd *f, uk_sock *s,
                             int32_t r, int64_t timeo_ms) {
    if (r == -UK_EAGAIN && !(f->flags & 0x800u)) {
        k->block_req.kind = 9; k->block_req.obj = f->obj;
        k->block_req.timeout_ms = timeo_ms;
    }
    (void)s;
    return r;
}

/* ---- AF_NETLINK/NETLINK_ROUTE 进程内回答 (phase19 线C) ----
 * 数据真源与 uk_netview 同源: uk_nv_collect (宿主 getifaddrs +
 * sysfs/ioctl + /proc/net/dev 计数) + 本节 getifaddrs 全地址 +
 * /proc/net/route、/proc/net/ipv6_route。枚举失败只给 lo,
 * 不假造 wlan0/默认网关。邻居表恒空 (batch-093 形态)。
 * nlmsg 布局为 Linux UAPI (arm64/x86_64 同布局, 小端)。 */
#define UK_AF_NETLINK 16
#define UK_ENODEV 19
#define UK_ENETUNREACH 101
#define UK_NLMSG_ERROR 2
#define UK_NLMSG_DONE 3
#define UK_NLM_F_REQUEST 0x01u
#define UK_NLM_F_MULTI 0x02u
#define UK_NLM_F_ACK 0x04u
#define UK_NLM_F_DUMP 0x300u    /* ROOT|MATCH */
#define UK_RTM_NEWLINK 16
#define UK_RTM_GETLINK 18
#define UK_RTM_NEWADDR 20
#define UK_RTM_GETADDR 22
#define UK_RTM_NEWROUTE 24
#define UK_RTM_GETROUTE 26
#define UK_RTM_GETNEIGH 30
#define UK_RTM_GETRULE 34
#define UK_RTM_GETQDISC 38
#define UK_RTM_GETTCLASS 42
#define UK_RTM_GETTFILTER 46
#define UK_RTM_GETMULTICAST 58
#define UK_RTM_GETANYCAST 62
#define UK_RTM_GETNEIGHTBL 66
#define UK_RTM_GETADDRLABEL 73
#define UK_RTM_GETNETCONF 82
#define UK_RTM_GETMDB 84
#define UK_RTM_GETNSID 88
#define UK_RTM_GETSTATS 92
#define UK_RTM_GETCACHEREPORT 96
#define UK_RTM_GETCHAIN 100
#define UK_RTM_GETNEXTHOP 104
#define UK_RTM_GETLINKPROP 108
#define UK_RTM_GETVLAN 112

typedef struct { uint8_t *buf; uint32_t len, cap; int oom; } uk_nl_buf;
static void uk_nl_put(uk_nl_buf *b, const void *data, uint32_t n) {
    if (b->oom) return;
    if (b->len + n > b->cap) {
        uint32_t nc = b->cap ? b->cap : 1024;
        uint8_t *nb;
        while (nc < b->len + n) nc *= 2;
        nb = (uint8_t *)realloc(b->buf, nc);
        if (!nb) { b->oom = 1; return; }
        b->buf = nb; b->cap = nc;
    }
    if (n) memcpy(b->buf + b->len, data, n);
    b->len += n;
}
static void uk_nl_pad4(uk_nl_buf *b) {
    static const uint8_t z[3] = { 0, 0, 0 };
    uint32_t pad = (4u - (b->len & 3u)) & 3u;
    if (pad) uk_nl_put(b, z, pad);
}
/* 开始一条 nlmsg: 写头占位 + 定长 payload, 返回起始偏移;
 * 随后 uk_nl_attr 追加属性, uk_nl_msg_end 收尾填 nlmsg_len。 */
static uint32_t uk_nl_msg_begin(uk_nl_buf *b, uint16_t type,
                                uint16_t flags, uint32_t seq, uint32_t pid,
                                const void *payload, uint32_t plen) {
    uint32_t off = b->len;
    uint8_t hdr[16];
    memset(hdr, 0, sizeof(hdr));
    uk_put32(hdr, 4, ((uint32_t)flags << 16) | type);
    uk_put32(hdr, 8, seq);
    uk_put32(hdr, 12, pid);
    uk_nl_put(b, hdr, 16);
    if (plen) uk_nl_put(b, payload, plen);
    uk_nl_pad4(b);
    return off;
}
static void uk_nl_msg_end(uk_nl_buf *b, uint32_t off) {
    uk_nl_pad4(b);
    if (!b->oom) uk_put32(b->buf, off, b->len - off);
}
static void uk_nl_attr(uk_nl_buf *b, uint16_t type,
                       const void *data, uint32_t n) {
    uint8_t hdr[4];
    uk_put32(hdr, 0, ((uint32_t)type << 16) | (n + 4u));
    uk_nl_put(b, hdr, 4);
    if (n) uk_nl_put(b, data, n);
    uk_nl_pad4(b);
}
static void uk_nl_attr_u32(uk_nl_buf *b, uint16_t type, uint32_t v) {
    uk_nl_attr(b, type, &v, 4);
}
static void uk_nl_attr_u8(uk_nl_buf *b, uint16_t type, uint8_t v) {
    uk_nl_attr(b, type, &v, 1);
}
/* NLMSG_ERROR: error<0 为 -errno, =0 为 ACK; 附原请求整包
 * (截 512 字节防回显放大, glibc/iproute2 只读 error 与原头)。 */
static void uk_nl_error(uk_nl_buf *b, const uint8_t *req, uint32_t reqlen,
                        int error, uint32_t pid) {
    uint32_t seq = 0, off;
    int32_t e = error;
    if (reqlen >= 12) memcpy(&seq, req + 8, 4);
    off = uk_nl_msg_begin(b, UK_NLMSG_ERROR, 0, seq, pid, &e, 4);
    uk_nl_put(b, req, reqlen > 512 ? 512 : reqlen);
    uk_nl_msg_end(b, off);
}
static void uk_nl_done(uk_nl_buf *b, uint32_t seq, uint32_t pid) {
    int32_t e = 0;
    uint32_t off = uk_nl_msg_begin(b, UK_NLMSG_DONE, 0, seq, pid, &e, 4);
    uk_nl_msg_end(b, off);
}
static void uk_nl_hook(uk_kernel *k, const char *perm) {
    const char *pn[1];
    pn[0] = perm;
    k->guest_tctx_override = k->guest_curctx + 1;
    uk_hook_named(k, k->curctx, "netlink_route_socket", pn, 1, perm);
    k->guest_tctx_override = 0;
}
/* sockaddr_nl 解析/写回 (12 字节)。 */
static int uk_nl_addr_parse(uk_kernel *k, uint32_t addr, uint32_t addrlen,
                            uint32_t *pid, uint32_t *groups) {
    uint16_t fam;
    if (!addr || addrlen < 12) return -UK_EINVAL;
    if (uk_mem_check(k, addr, 12, 1)) return -UK_EFAULT;
    memcpy(&fam, k->mem + addr, 2);
    if (fam != UK_AF_NETLINK) return -UK_EINVAL;
    memcpy(pid, k->mem + addr + 4, 4);
    memcpy(groups, k->mem + addr + 8, 4);
    return 0;
}
static uint32_t uk_nl_addr_write(uk_kernel *k, uint32_t addr, uint32_t cap,
                                 uint32_t pid, uint32_t groups) {
    uint8_t buf[12];
    memset(buf, 0, sizeof(buf));
    buf[0] = UK_AF_NETLINK;
    uk_put32(buf, 4, pid);
    uk_put32(buf, 8, groups);
    if (cap && vm_write(k, addr, buf, cap < 12 ? cap : 12))
        return 0;
    return 12;
}
/* 自动 bind: port id 取 owner pid, 冲突则递增找空位 (Linux 形态)。 */
static void uk_nl_autobind(uk_kernel *k, uk_sock *s) {
    uint32_t pid;
    int i, clash;
    if (s->bound) return;
    pid = s->owner_pid ? s->owner_pid : 1;
    do {
        clash = 0;
        for (i = 0; i < UK_NSOCK; i++) {
            uk_sock *o = &k->socks[i];
            if (o != s && o->used && o->family == UK_AF_NETLINK &&
                o->bound && o->nl_pid == pid) { clash = 1; break; }
        }
        if (clash) pid++;
    } while (clash);
    s->nl_pid = pid;
    s->bound = 1;
}
static int uk_nv_ifindex(const uk_nv_if *ifs, int pos) {
    return ifs[pos].ifindex ? ifs[pos].ifindex : pos + 1;
}
static int uk_nv_find_pos(const uk_nv_if *ifs, int n, const char *name) {
    int i;
    for (i = 0; i < n; i++)
        if (!strcmp(ifs[i].name, name)) return i;
    return -1;
}
static uint8_t uk_nl_operstate(const uk_nv_if *v) {
    if (!strcmp(v->oper, "up")) return 6;          /* IF_OPER_UP */
    if (!strcmp(v->oper, "down")) return 2;
    if (!strcmp(v->oper, "dormant")) return 5;
    if (!strcmp(v->oper, "lowerlayerdown")) return 3;
    if (!strcmp(v->oper, "notpresent")) return 1;
    if (!strcmp(v->oper, "testing")) return 4;
    return 0;                                      /* unknown (lo) */
}
/* RTM_NEWLINK 形态一条 (dump 时 flags 含 NLM_F_MULTI)。 */
static void uk_nl_link_msg(uk_nl_buf *b, const uk_nv_if *ifs, int pos,
                           uint16_t flags, uint32_t seq, uint32_t pid) {
    const uk_nv_if *v = &ifs[pos];
    uint8_t ifi[16];
    uint32_t off, iflags = v->flags;
    int loop = !strcmp(v->name, "lo") || (v->flags & IFF_LOOPBACK);
    if (iflags & IFF_RUNNING) iflags |= 0x10000u;  /* IFF_LOWER_UP 派生 */
    memset(ifi, 0, sizeof(ifi));
    /* ifinfomsg: family u8, pad u8, type u16, index i32, flags, change */
    { uint16_t t = (uint16_t)(loop ? 772 : 1);    /* ARPHRD_LOOPBACK/ETHER */
      memcpy(ifi + 2, &t, 2); }
    uk_put32(ifi, 4, (uint32_t)uk_nv_ifindex(ifs, pos));
    uk_put32(ifi, 8, iflags);
    off = uk_nl_msg_begin(b, 16 /* RTM_NEWLINK */, flags, seq, pid,
                          ifi, sizeof(ifi));
    uk_nl_attr(b, 3 /* IFLA_IFNAME */, v->name,
               (uint32_t)strlen(v->name) + 1);
    uk_nl_attr_u32(b, 4 /* IFLA_MTU */, (uint32_t)v->mtu);
    if (v->mac_known || loop)
        uk_nl_attr(b, 1 /* IFLA_ADDRESS */, v->mac, 6);
    if (!loop) {
        static const uint8_t bcast[6] =
            { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
        uk_nl_attr(b, 2 /* IFLA_BROADCAST */, bcast, 6);
    }
    uk_nl_attr_u8(b, 16 /* IFLA_OPERSTATE */, uk_nl_operstate(v));
    uk_nl_attr_u8(b, 17 /* IFLA_LINKMODE */, 0);
    uk_nl_attr_u32(b, 13 /* IFLA_TXQLEN */, loop ? 0 : 1000);
    uk_nl_attr_u32(b, 27 /* IFLA_GROUP */, 0);
    uk_nl_attr_u8(b, 33 /* IFLA_CARRIER */,
                  (v->flags & IFF_RUNNING) ? 1 : 0);
    if (v->ctr_known) {
        /* rtnl_link_stats64 前 16 项由 /proc/net/dev 16 列映射 */
        uint64_t st[24];
        int i;
        static const int map[16] =
            { 1, 0, 2, 3, 4, 5, 6, 7, 9, 8, 10, 11, 12, 13, 14, 15 };
        memset(st, 0, sizeof(st));
        for (i = 0; i < 16; i++) st[i] = v->ctr[map[i]];
        uk_nl_attr(b, 23 /* IFLA_STATS64 */, st, sizeof(st));
    }
    uk_nl_msg_end(b, off);
}

/* ---- netlink 地址/路由采集 (宿主真读) ---- */
typedef struct {
    int pos;                     /* uk_nv_if 下标 */
    int family;                  /* 2 / 10 */
    uint8_t addr[16], mask[16];
    int prefixlen;
} uk_nl_addr_ent;
static int uk_nl_prefixlen(const uint8_t *mask, int n) {
    int i, bits = 0;
    for (i = 0; i < n; i++) {
        uint8_t m = mask[i];
        while (m) { bits += m & 1; m >>= 1; }
    }
    return bits;
}
/* 全地址枚举: getifaddrs 全部 AF_INET/6 条目 (netview 只存每接口
 * 首地址, netlink dump 须全量); 接口集以 uk_nv_collect 为准
 * (lo 恒在, 不假造)。枚举为空时从 netview 首地址降级。 */
static int uk_nl_collect_addrs(const uk_nv_if *ifs, int nif,
                               uk_nl_addr_ent *out, int cap) {
    int n = 0, i, j;
    struct ifaddrs *ifa = NULL, *p;
    if (getifaddrs(&ifa) == 0 && ifa) {
        for (p = ifa; p && n < cap; p = p->ifa_next) {
            char nm[16];
            char *colon;
            int pos, fam;
            uk_nl_addr_ent *e;
            if (!p->ifa_name || !p->ifa_addr) continue;
            fam = p->ifa_addr->sa_family;
            if (fam != AF_INET && fam != AF_INET6) continue;
            snprintf(nm, sizeof(nm), "%s", p->ifa_name);
            colon = strchr(nm, ':');
            if (colon) *colon = 0;
            pos = uk_nv_find_pos(ifs, nif, nm);
            if (pos < 0) continue;
            e = &out[n];
            memset(e, 0, sizeof(*e));
            e->pos = pos; e->family = fam;
            if (fam == AF_INET) {
                memcpy(e->addr,
                       &((struct sockaddr_in *)p->ifa_addr)->sin_addr, 4);
                if (p->ifa_netmask)
                    memcpy(e->mask,
                           &((struct sockaddr_in *)p->ifa_netmask)->sin_addr,
                           4);
                else memset(e->mask, 0xff, 4);
                e->prefixlen = uk_nl_prefixlen(e->mask, 4);
            } else {
                memcpy(e->addr,
                       &((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr, 16);
                if (p->ifa_netmask)
                    memcpy(e->mask,
                           &((struct sockaddr_in6 *)p->ifa_netmask)->sin6_addr,
                           16);
                else memset(e->mask, 0xff, 16);
                e->prefixlen = uk_nl_prefixlen(e->mask, 16);
            }
            for (j = 0; j < n; j++)        /* 去重 (别名/重复条目) */
                if (out[j].pos == pos && out[j].family == fam &&
                    !memcmp(out[j].addr, e->addr, fam == 2 ? 4 : 16))
                    break;
            if (j == n) n++;
        }
        freeifaddrs(ifa);
    }
    if (!n) {
        for (i = 0; i < nif && n < cap; i++) {
            if (ifs[i].has4) {
                uk_nl_addr_ent *e = &out[n++];
                memset(e, 0, sizeof(*e));
                e->pos = i; e->family = 2;
                memcpy(e->addr, &ifs[i].addr4, 4);
                memcpy(e->mask, &ifs[i].mask4, 4);
                e->prefixlen = uk_nl_prefixlen(e->mask, 4);
            }
            if (ifs[i].has6 && n < cap) {
                uk_nl_addr_ent *e = &out[n];
                memset(e, 0, sizeof(*e));
                e->pos = i; e->family = 10;
                if (inet_pton(AF_INET6, ifs[i].addr6, e->addr) == 1) {
                    /* netview 未存 v6 前缀: 链路本地按 /64, 其余 /64
                     * 亦为 SLAAC 常态; 来源等级同 netview 降级登记 */
                    memset(e->mask, 0xff, 8);
                    e->prefixlen = 64;
                    n++;
                }
            }
        }
    }
    return n;
}
static void uk_nl_addr_msg(uk_nl_buf *b, const uk_nv_if *ifs,
                           const uk_nl_addr_ent *e, uint16_t flags,
                           uint32_t seq, uint32_t pid) {
    uint8_t ifa[8];
    uint32_t off;
    int alen = e->family == 2 ? 4 : 16;
    int loop_addr = (e->family == 2 && e->addr[0] == 127) ||
                    (e->family == 10 && e->addr[15] == 1 &&
                     !memcmp(e->addr, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 15));
    int link_local = e->family == 10 && e->addr[0] == 0xfe &&
                     (e->addr[1] & 0xc0) == 0x80;
    memset(ifa, 0, sizeof(ifa));
    ifa[0] = (uint8_t)e->family;
    ifa[1] = (uint8_t)e->prefixlen;
    ifa[2] = 0;                              /* IFA_F_* 未知不编造 */
    ifa[3] = (uint8_t)(loop_addr ? 254 : link_local ? 253 : 0);
    uk_put32(ifa, 4, (uint32_t)uk_nv_ifindex(ifs, e->pos));
    off = uk_nl_msg_begin(b, 20 /* RTM_NEWADDR */, flags, seq, pid,
                          ifa, sizeof(ifa));
    uk_nl_attr(b, 1 /* IFA_ADDRESS */, e->addr, (uint32_t)alen);
    if (e->family == 2) {
        uint8_t bcast[4];
        int i;
        uk_nl_attr(b, 2 /* IFA_LOCAL */, e->addr, 4);
        uk_nl_attr(b, 3 /* IFA_LABEL */, ifs[e->pos].name,
                   (uint32_t)strlen(ifs[e->pos].name) + 1);
        for (i = 0; i < 4; i++)
            bcast[i] = (uint8_t)(e->addr[i] | ~e->mask[i]);
        if (e->prefixlen < 31 && !loop_addr)
            uk_nl_attr(b, 4 /* IFA_BROADCAST */, bcast, 4);
    }
    uk_nl_msg_end(b, off);
}

typedef struct {
    int pos, family, prefixlen, table, scope, type, proto;
    uint8_t dst[16], gw[16], prefsrc[16];
    int has_gw, has_prefsrc;
    uint32_t metric;
} uk_nl_route_ent;
static int uk_nl_route_add(uk_nl_route_ent *out, int cap, int n,
                           const uk_nl_route_ent *r) {
    if (n < cap) out[n++] = *r;
    return n;
}
/* v4 路由: 优先宿主 /proc/net/route 本机接口行 (含默认网关);
 * 不可读时只给直连网段 + lo, 默认网关未知不编造 (同 netview)。 */
static int uk_nl_collect_routes4(const uk_nv_if *ifs, int nif,
                                 const uk_nl_addr_ent *addrs, int naddr,
                                 uk_nl_route_ent *out, int cap, int n) {
    static char buf[8192];
    int copied = 0, i;
    if (uk_nv_read_host("/proc/net/route", buf, sizeof(buf)) > 0) {
        char *line = buf;
        int first = 1;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            char nm[16];
            unsigned dest, gw, flags, metric, mask;
            if (nl) *nl = 0;
            if (first) first = 0;
            else if (line[0] &&
                     sscanf(line, "%15s %x %x %x %*u %*u %u %x",
                            nm, &dest, &gw, &flags, &metric, &mask) == 6) {
                int pos = uk_nv_find_pos(ifs, nif, nm);
                if (pos >= 0) {
                    uk_nl_route_ent r;
                    int j;
                    memset(&r, 0, sizeof(r));
                    r.pos = pos; r.family = 2;
                    for (j = 0; j < 4; j++) {
                        r.dst[j] = (uint8_t)(dest >> (j * 8));
                        r.gw[j] = (uint8_t)(gw >> (j * 8));
                    }
                    { uint8_t m[4];
                      for (j = 0; j < 4; j++)
                          m[j] = (uint8_t)(mask >> (j * 8));
                      r.prefixlen = uk_nl_prefixlen(m, 4); }
                    r.has_gw = gw != 0;
                    r.table = 254;           /* RT_TABLE_MAIN */
                    r.type = 1;              /* RTN_UNICAST */
                    r.scope = r.has_gw ? 0 : 253;
                    r.proto = r.has_gw ? 0 : 2; /* gw 协议未知不编造 */
                    r.metric = metric;
                    for (j = 0; j < naddr; j++)
                        if (addrs[j].pos == pos && addrs[j].family == 2) {
                            memcpy(r.prefsrc, addrs[j].addr, 4);
                            r.has_prefsrc = 1;
                            break;
                        }
                    n = uk_nl_route_add(out, cap, n, &r);
                    copied++;
                }
            }
            line = nl ? nl + 1 : NULL;
        }
    }
    if (!copied) {
        for (i = 0; i < naddr; i++) {
            uk_nl_route_ent r;
            int j;
            if (addrs[i].family != 2) continue;
            memset(&r, 0, sizeof(r));
            r.pos = addrs[i].pos; r.family = 2;
            for (j = 0; j < 4; j++)
                r.dst[j] = (uint8_t)(addrs[i].addr[j] & addrs[i].mask[j]);
            r.prefixlen = addrs[i].prefixlen;
            r.table = 254; r.type = 1;
            r.scope = addrs[i].addr[0] == 127 ? 253 : 253;
            r.proto = 2;
            memcpy(r.prefsrc, addrs[i].addr, 4);
            r.has_prefsrc = 1;
            n = uk_nl_route_add(out, cap, n, &r);
        }
    }
    return n;
}
/* v6 路由: 宿主 /proc/net/ipv6_route 本机接口行; 不可读则无
 * (不编造 v6 默认路由)。 */
static int uk_nl_collect_routes6(const uk_nv_if *ifs, int nif,
                                 uk_nl_route_ent *out, int cap, int n) {
    static char buf[16384];
    if (uk_nv_read_host("/proc/net/ipv6_route", buf, sizeof(buf)) <= 0)
        return n;
    { char *line = buf;
      while (line && *line) {
          char *nl = strchr(line, '\n');
          char dest[33], src[33], nexthop[33], nm[16];
          unsigned plen, slen, metric, flags;
          if (nl) *nl = 0;
          if (line[0] &&
              sscanf(line, "%32s %x %32s %x %32s %x %*x %*x %x %15s",
                     dest, &plen, src, &slen, nexthop, &metric,
                     &flags, nm) == 8) {
              int pos = uk_nv_find_pos(ifs, nif, nm);
              if (pos >= 0 && strlen(dest) == 32 &&
                  strlen(nexthop) == 32) {
                  uk_nl_route_ent r;
                  int j, ok = 1;
                  memset(&r, 0, sizeof(r));
                  r.pos = pos; r.family = 10;
                  r.prefixlen = (int)plen;
                  for (j = 0; j < 16; j++) {
                      unsigned db, gb;
                      if (sscanf(dest + j * 2, "%2x", &db) != 1 ||
                          sscanf(nexthop + j * 2, "%2x", &gb) != 1)
                          ok = 0;
                      r.dst[j] = (uint8_t)db;
                      r.gw[j] = (uint8_t)gb;
                      if (r.gw[j]) r.has_gw = 1;
                  }
                  if (ok) {
                      int local = !!(flags & 0x80000000u); /* RTF_LOCAL */
                      r.table = local ? 255 : 254;
                      r.type = local ? 2 : 1;
                      r.scope = local ? 254 : r.has_gw ? 0 : 253;
                      r.proto = local || !r.has_gw ? 2 : 0;
                      r.metric = metric;
                      n = uk_nl_route_add(out, cap, n, &r);
                  }
              }
          }
          line = nl ? nl + 1 : NULL;
      } }
    return n;
}
static void uk_nl_route_msg(uk_nl_buf *b, const uk_nv_if *ifs,
                            const uk_nl_route_ent *r, uint16_t flags,
                            uint32_t seq, uint32_t pid,
                            const uint8_t *get_dst) {
    uint8_t rtm[12];
    uint32_t off;
    int alen = r->family == 2 ? 4 : 16;
    memset(rtm, 0, sizeof(rtm));
    rtm[0] = (uint8_t)r->family;
    rtm[1] = (uint8_t)(get_dst ? alen * 8 : r->prefixlen);
    rtm[4] = (uint8_t)(r->table > 255 ? 0 : r->table);
    rtm[5] = (uint8_t)r->proto;
    rtm[6] = (uint8_t)r->scope;
    rtm[7] = (uint8_t)r->type;
    off = uk_nl_msg_begin(b, 24 /* RTM_NEWROUTE */, flags, seq, pid,
                          rtm, sizeof(rtm));
    if (get_dst)
        uk_nl_attr(b, 1 /* RTA_DST */, get_dst, (uint32_t)alen);
    else if (r->prefixlen > 0)
        uk_nl_attr(b, 1 /* RTA_DST */, r->dst, (uint32_t)alen);
    if (r->has_gw)
        uk_nl_attr(b, 5 /* RTA_GATEWAY */, r->gw, (uint32_t)alen);
    uk_nl_attr_u32(b, 4 /* RTA_OIF */,
                   (uint32_t)uk_nv_ifindex(ifs, r->pos));
    if (r->has_prefsrc)
        uk_nl_attr(b, 7 /* RTA_PREFSRC */, r->prefsrc, (uint32_t)alen);
    if (r->metric)
        uk_nl_attr_u32(b, 6 /* RTA_PRIORITY */, r->metric);
    uk_nl_attr_u32(b, 15 /* RTA_TABLE */, (uint32_t)r->table);
    uk_nl_msg_end(b, off);
}
/* RTM_GETRULE: 内核标准三规则 (local/main/default) 为不变量,
 * 非宿主状态编造; family 过滤同 dump 语义。 */
static void uk_nl_rule_msgs(uk_nl_buf *b, int family, uint32_t seq,
                            uint32_t pid, int have6) {
    static const struct { uint32_t prio; int table; } rules[3] =
        { { 0, 255 }, { 32766, 254 }, { 32767, 253 } };
    int fams[2], nf = 0, fi, i;
    if (family == 0 || family == 2) fams[nf++] = 2;
    if ((family == 0 && have6) || family == 10) fams[nf++] = 10;
    for (fi = 0; fi < nf; fi++)
        for (i = 0; i < 3; i++) {
            uint8_t frh[12];
            uint32_t off;
            memset(frh, 0, sizeof(frh));
            frh[0] = (uint8_t)fams[fi];
            frh[4] = (uint8_t)rules[i].table;
            frh[7] = 1;                      /* FR_ACT_TO_TBL */
            off = uk_nl_msg_begin(b, 32 /* RTM_NEWRULE */,
                                  UK_NLM_F_MULTI, seq, pid,
                                  frh, sizeof(frh));
            uk_nl_attr_u32(b, 6 /* FRA_PRIORITY */, rules[i].prio);
            uk_nl_attr_u32(b, 15 /* FRA_TABLE */,
                           (uint32_t)rules[i].table);
            uk_nl_msg_end(b, off);
        }
}

/* ---- netlink 请求处理 ---- */
typedef struct {
    uk_nv_if ifs[UK_NV_MAXIF];
    int nif, have6, collected;
    uk_nl_addr_ent addrs[64];
    int naddr;
    uk_nl_route_ent routes[96];
    int nroute;
} uk_nl_ctx;
static void uk_nl_collect(uk_nl_ctx *c) {
    int src, i;
    if (c->collected) return;
    c->collected = 1;
    c->nif = uk_nv_collect(c->ifs, &src);
    c->naddr = uk_nl_collect_addrs(c->ifs, c->nif, c->addrs, 64);
    c->nroute = uk_nl_collect_routes4(c->ifs, c->nif, c->addrs,
                                      c->naddr, c->routes, 96, 0);
    c->nroute = uk_nl_collect_routes6(c->ifs, c->nif, c->routes, 96,
                                      c->nroute);
    /* lo 本地路由为内核不变量 (127.0.0.1 地址存在时 local 表
     * 必有 127.0.0.1/32, main 表有 127.0.0.0/8); 宿主
     * /proc/net/route 在部分 netns 不列 lo 行, 缺失时补齐,
     * 否则 route get 127.0.0.1 会误走默认路由。 */
    { int i, lo_pos = uk_nv_find_pos(c->ifs, c->nif, "lo");
      int has127 = 0, has_lo_route = 0, has_lo6 = 0, has_lo6_route = 0;
      for (i = 0; i < c->naddr; i++) {
          if (c->addrs[i].pos != lo_pos) continue;
          if (c->addrs[i].family == 2 && c->addrs[i].addr[0] == 127)
              has127 = 1;
          if (c->addrs[i].family == 10 && c->addrs[i].addr[15] == 1 &&
              !memcmp(c->addrs[i].addr,
                      "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 15))
              has_lo6 = 1;
      }
      for (i = 0; i < c->nroute; i++) {
          if (c->routes[i].pos == lo_pos && c->routes[i].family == 2 &&
              c->routes[i].dst[0] == 127)
              has_lo_route = 1;
          if (c->routes[i].pos == lo_pos && c->routes[i].family == 10 &&
              c->routes[i].dst[15] == 1)
              has_lo6_route = 1;
      }
      if (lo_pos >= 0 && has127 && !has_lo_route) {
          uk_nl_route_ent r;
          memset(&r, 0, sizeof(r));
          r.pos = lo_pos; r.family = 2; r.dst[0] = 127;
          r.prefixlen = 8; r.table = 254; r.type = 1; r.scope = 253;
          r.proto = 2; r.prefsrc[0] = 127; r.prefsrc[3] = 1;
          r.has_prefsrc = 1;
          c->nroute = uk_nl_route_add(c->routes, 96, c->nroute, &r);
          r.dst[3] = 1; r.prefixlen = 32; r.table = 255; r.type = 2;
          r.scope = 254;
          c->nroute = uk_nl_route_add(c->routes, 96, c->nroute, &r);
      }
      if (lo_pos >= 0 && has_lo6 && !has_lo6_route) {
          uk_nl_route_ent r;
          memset(&r, 0, sizeof(r));
          r.pos = lo_pos; r.family = 10; r.dst[15] = 1;
          r.prefixlen = 128; r.table = 255; r.type = 2; r.scope = 254;
          r.proto = 2;
          c->nroute = uk_nl_route_add(c->routes, 96, c->nroute, &r);
      } }
    for (i = 0; i < c->naddr; i++)
        if (c->addrs[i].family == 10) c->have6 = 1;
}
/* 请求属性查找 (payload 定长头之后)。成功 1。 */
static int uk_nl_req_attr(const uint8_t *req, uint32_t reqlen,
                          uint32_t hdrlen, uint16_t type,
                          const uint8_t **data, uint32_t *dlen) {
    uint32_t off = 16 + ((hdrlen + 3u) & ~3u);
    while (off + 4 <= reqlen) {
        uint16_t alen, atype;
        memcpy(&alen, req + off, 2);
        memcpy(&atype, req + off + 2, 2);
        if (alen < 4 || off + alen > reqlen) return 0;
        if (atype == type) {
            *data = req + off + 4;
            *dlen = alen - 4;
            return 1;
        }
        off += (alen + 3u) & ~3u;
    }
    return 0;
}
static void uk_nl_handle(uk_nl_ctx *c, uk_nl_buf *b, uk_sock *s,
                         const uint8_t *req, uint32_t reqlen) {
    uint32_t type_flags, seq, flags;
    uint16_t type;
    const uint8_t *pl = req + 16;
    uint32_t plen = reqlen - 16;
    int dump;
    memcpy(&type_flags, req + 4, 4);
    type = (uint16_t)type_flags;
    flags = type_flags >> 16;
    memcpy(&seq, req + 8, 4);
    dump = !!(flags & UK_NLM_F_DUMP);
    switch (type) {
    case 1:                                    /* NLMSG_NOOP */
        if (flags & UK_NLM_F_ACK)
            uk_nl_error(b, req, reqlen, 0, s->nl_pid);
        return;
    case UK_RTM_GETLINK: {
        int i;
        uk_nl_collect(c);
        if (dump) {
            for (i = 0; i < c->nif; i++)
                uk_nl_link_msg(b, c->ifs, i, UK_NLM_F_MULTI,
                               seq, s->nl_pid);
            uk_nl_done(b, seq, s->nl_pid);
            return;
        }
        { int32_t index = 0, pos = -1;
          const uint8_t *nm;
          uint32_t nmlen;
          if (plen >= 8) memcpy(&index, pl + 4, 4);
          if (index > 0) {
              for (i = 0; i < c->nif; i++)
                  if (uk_nv_ifindex(c->ifs, i) == index) pos = i;
          } else if (uk_nl_req_attr(req, reqlen, 16, 3, &nm, &nmlen) &&
                     nmlen > 0) {
              char name[16];
              uint32_t nn = nmlen - 1 < 15 ? nmlen - 1 : 15;
              memcpy(name, nm, nn);
              name[nn] = 0;
              pos = uk_nv_find_pos(c->ifs, c->nif, name);
          }
          if (pos < 0) {
              uk_nl_error(b, req, reqlen, -UK_ENODEV, s->nl_pid);
              return;
          }
          uk_nl_link_msg(b, c->ifs, pos, 0, seq, s->nl_pid);
          return; }
    }
    case UK_RTM_GETADDR: {
        int family = plen >= 1 ? pl[0] : 0, i, sent = 0;
        int32_t index = 0;
        if (plen >= 8) memcpy(&index, pl + 4, 4);
        uk_nl_collect(c);
        for (i = 0; i < c->naddr; i++) {
            uk_nl_addr_ent *e = &c->addrs[i];
            if (family && e->family != family) continue;
            if (index > 0 && uk_nv_ifindex(c->ifs, e->pos) != index)
                continue;
            uk_nl_addr_msg(b, c->ifs, e,
                           dump ? UK_NLM_F_MULTI : 0, seq, s->nl_pid);
            sent++;
            if (!dump) break;
        }
        if (dump) uk_nl_done(b, seq, s->nl_pid);
        else if (!sent)
            uk_nl_error(b, req, reqlen, -UK_EADDRNOTAVAIL, s->nl_pid);
        return;
    }
    case UK_RTM_GETROUTE: {
        int family = plen >= 1 ? pl[0] : 0, i;
        uk_nl_collect(c);
        if (dump) {
            for (i = 0; i < c->nroute; i++) {
                if (family && c->routes[i].family != family) continue;
                uk_nl_route_msg(b, c->ifs, &c->routes[i],
                                UK_NLM_F_MULTI, seq, s->nl_pid, NULL);
            }
            uk_nl_done(b, seq, s->nl_pid);
            return;
        }
        /* route get: RTA_DST 最长前缀匹配 */
        { const uint8_t *dst;
          uint32_t dlen;
          int best = -1;
          if (!uk_nl_req_attr(req, reqlen, 12, 1, &dst, &dlen) ||
              (family != 2 && family != 10) ||
              dlen < (uint32_t)(family == 2 ? 4 : 16)) {
              uk_nl_error(b, req, reqlen, -UK_EINVAL, s->nl_pid);
              return;
          }
          for (i = 0; i < c->nroute; i++) {
              uk_nl_route_ent *r = &c->routes[i];
              int bits, j, match = 1;
              if (r->family != family) continue;
              for (bits = 0; bits < r->prefixlen; bits++) {
                  int byte = bits / 8, bit = 7 - bits % 8;
                  if (((r->dst[byte] >> bit) & 1) !=
                      ((dst[byte] >> bit) & 1)) { match = 0; break; }
              }
              (void)j;
              if (!match) continue;
              if (best < 0 ||
                  r->prefixlen > c->routes[best].prefixlen ||
                  (r->prefixlen == c->routes[best].prefixlen &&
                   r->metric < c->routes[best].metric))
                  best = i;
          }
          if (best < 0) {
              uk_nl_error(b, req, reqlen, -UK_ENETUNREACH, s->nl_pid);
              return;
          }
          uk_nl_route_msg(b, c->ifs, &c->routes[best], 0, seq,
                          s->nl_pid, dst);
          return; }
    }
    case UK_RTM_GETNEIGH:                      /* 邻居表恒空 */
        if (dump) uk_nl_done(b, seq, s->nl_pid);
        else uk_nl_error(b, req, reqlen, -UK_ENOENT, s->nl_pid);
        return;
    case UK_RTM_GETRULE: {
        int family = plen >= 1 ? pl[0] : 0;
        if (!dump) {
            uk_nl_error(b, req, reqlen, -UK_ENOTSUP, s->nl_pid);
            return;
        }
        uk_nl_collect(c);
        uk_nl_rule_msgs(b, family, seq, s->nl_pid, c->have6);
        uk_nl_done(b, seq, s->nl_pid);
        return;
    }
    case UK_RTM_GETQDISC: case UK_RTM_GETTCLASS:
    case UK_RTM_GETTFILTER: case UK_RTM_GETMULTICAST:
    case UK_RTM_GETANYCAST: case UK_RTM_GETNEIGHTBL:
    case UK_RTM_GETADDRLABEL: case UK_RTM_GETNETCONF:
    case UK_RTM_GETMDB: case UK_RTM_GETNSID: case UK_RTM_GETSTATS:
    case UK_RTM_GETCACHEREPORT: case UK_RTM_GETCHAIN:
    case UK_RTM_GETNEXTHOP: case UK_RTM_GETLINKPROP:
    case UK_RTM_GETVLAN:
        /* 未建模对象表: dump 空表 DONE (不编造条目), 单查明确不支持 */
        if (dump) uk_nl_done(b, seq, s->nl_pid);
        else uk_nl_error(b, req, reqlen, -UK_ENOTSUP, s->nl_pid);
        return;
    default:
        if (type >= 16 && type <= 46)
            /* NEW/DEL/SET 写操作: 只读视图明确 EPERM (非 SELinux) */
            uk_nl_error(b, req, reqlen, -UK_EPERM, s->nl_pid);
        else
            uk_nl_error(b, req, reqlen, -UK_ENOTSUP, s->nl_pid);
        return;
    }
}
/* netlink 发送: 解析一条或多条 nlmsg, 回复按 <=1024 字节整
 * nlmsg 分段入队 (每段一 recvmsg 数据报, 适配 glibc 小缓冲;
 * dump 段含 NLM_F_MULTI, 末段 NLMSG_DONE)。 */
static int32_t uk_nl_send(uk_kernel *k, uk_sock *s,
                          const uint8_t *data, uint32_t len) {
    uk_nl_buf b;
    uk_nl_ctx *c;
    uint32_t off = 0;
    if (!len) return 0;
    while (off + 16 <= len) {                  /* 先校验全部头 */
        uint32_t mlen;
        memcpy(&mlen, data + off, 4);
        if (mlen < 16 || mlen > len - off) return -UK_EINVAL;
        off += (mlen + 3u) & ~3u;
    }
    if (off < len && len - off >= 16) return -UK_EINVAL;
    uk_nl_autobind(k, s);
    memset(&b, 0, sizeof(b));
    c = (uk_nl_ctx *)calloc(1, sizeof(*c));
    if (!c) return -UK_ENOMEM;
    off = 0;
    while (off + 16 <= len) {
        uint32_t mlen;
        memcpy(&mlen, data + off, 4);
        uk_nl_handle(c, &b, s, data + off, mlen);
        off += (mlen + 3u) & ~3u;
    }
    free(c);
    if (b.oom) { free(b.buf); return -UK_ENOMEM; }
    off = 0;
    while (off < b.len) {
        uint32_t chunk = 0;
        while (off + chunk < b.len) {
            uint32_t mlen;
            memcpy(&mlen, b.buf + off + chunk, 4);
            mlen = (mlen + 3u) & ~3u;
            if (chunk && chunk + mlen > 1024) break;
            chunk += mlen;
            if (chunk >= 1024) break;
        }
        if (uk_sock_enqueue(k, s, b.buf + off, chunk, NULL, 0, "", 2)) {
            s->so_error = UK_ENOBUFS;          /* 队列满: POLLERR 形态 */
            break;
        }
        off += chunk;
    }
    free(b.buf);
    return (int32_t)len;
}

/* ---- 发送 ---- */
/* stream/dgram 发送核心。dst_path 非空为 dgram 显式目标。
 * pass/npass: 已 +ref 的传递 fd (成功转移, 失败调用方回收)。 */
static int32_t uk_sock_send_core(uk_kernel *k, uint32_t fd,
                                 const uint8_t *data, uint32_t len,
                                 uint32_t flags, uk_fd *pass, int npass,
                                 const char *dst_path, int dst_abstract,
                                 int has_dst) {
    uk_fd *f = &k->fds[fd];
    uk_sock *s = uk_sock_of(k, f), *dst = NULL;
    int nonblock = (f->flags & 0x800u) || (flags & 0x40u); /* MSG_DONTWAIT */
    if (!s) return -UK_ENOTSOCK;
    if (s->family == UK_AF_NETLINK) {          /* 进程内回答 */
        if (npass) return -UK_EINVAL;
        if (flags & ~0x8040u) return -UK_EINVAL;
        if (s->shutdown_wr) return -UK_EPIPE;
        (void)dst_path; (void)dst_abstract; (void)has_dst;
        return uk_nl_send(k, s, data, len);
    }
    if (s->hostfd >= 0) {                      /* AF_INET 转发 */
        ssize_t r;
        if (npass) return -UK_EINVAL;          /* SCM_RIGHTS 不转发 */
        if (has_dst) return -UK_EISCONN;       /* 显式目标走 sendto case */
        if (s->peer_addrlen &&
            uk_dns_is_stub((struct sockaddr_storage *)s->peer_addr))
            return uk_dns_stub_query(k, s, data, len);
        r = send(s->hostfd, data, len,
                 (flags & 0x4000u ? MSG_NOSIGNAL : 0) |
                 ((f->flags & 0x800u) || (flags & 0x40u) ? MSG_DONTWAIT : 0));
        if (r < 0) {
            int32_t e = uk_host_err();
            if (e == -UK_EPIPE && !(flags & 0x4000u))
                uk_sig_send(k, uk_cur_proc(k), 13);
            return uk_host_block(k, f, s, e, s->sndtimeo_ms);
        }
        return (int32_t)r;
    }
    if (flags & ~0x8040u) return -UK_EINVAL;   /* NOSIGNAL|DONTWAIT */
    if (s->listening) return -UK_EINVAL;
    if (s->shutdown_wr) return -UK_EPIPE;
    if (s->type == 1) {                        /* stream */
        if (has_dst) return -UK_EISCONN;
        if (!s->connected) return -UK_ENOTCONN;
        dst = uk_sock_peer(k, s);
        if (!dst || s->peer_closed || dst->shutdown_rd) {
            if (!(flags & 0x4000u))          /* MSG_NOSIGNAL */
                uk_sig_send(k, uk_cur_proc(k), 13);
            return -UK_EPIPE;
        }
        if (len > dst->rcvbuf) len = dst->rcvbuf;
        if (dst->qbytes + len > dst->rcvbuf) {
            uint32_t space = dst->rcvbuf > dst->qbytes
                                 ? dst->rcvbuf - dst->qbytes : 0;
            if (!space) {
                if (nonblock) return -UK_EAGAIN;
                k->block_req.kind = 9; k->block_req.obj = f->obj;
                k->block_req.timeout_ms = s->sndtimeo_ms;
                return -UK_EAGAIN;
            }
            len = space;                       /* 短写 */
        }
    } else {                                   /* dgram */
        if (has_dst) {
            if (dst_abstract == 2) return -UK_EDESTADDRREQ;
            dst = uk_sock_find_bound(k, dst_path, dst_abstract);
            if (!dst) return -UK_ECONNREFUSED;
        } else if (s->connected) {
            dst = uk_sock_peer(k, s);
            if (!dst) return -UK_ECONNREFUSED;
        } else return -UK_EDESTADDRREQ;
        if (len > UK_SOCK_QCAP) return -UK_EMSGSIZE;
    }
    { int rc = uk_sock_enqueue(k, dst, data, len, pass, npass,
                               s->bound ? s->path : "",
                               s->bound ? s->abstract : 2);
      if (rc == -UK_ENOBUFS && !nonblock && s->type == 1) {
          k->block_req.kind = 9; k->block_req.obj = f->obj;
          k->block_req.timeout_ms = s->sndtimeo_ms;
          return -UK_EAGAIN;
      }
      return rc ? rc : (int32_t)len; }
}

/* ---- 接收 ---- */
/* 接收核心: 至多消费一段。iov 为 guest 地址/长度表 (已快照)。
 * ctrl_addr/ctrl_cap: guest 控制缓冲 (0=不收 fd, 传递 fd 丢弃);
 * *ctrl_len_out / *msg_flags_out 写回。src_out 非空时填源地址。 */
static int32_t uk_sock_recv_core(uk_kernel *k, uint32_t fd,
                                 const uint64_t *iov, int iovcnt,
                                 uint32_t flags,
                                 uint32_t ctrl_addr, uint32_t ctrl_cap,
                                 uint32_t *ctrl_len_out, int *msg_flags_out,
                                 char *src_out, int *src_abstract_out,
                                 uint32_t *src_pid, uint32_t *src_uid,
                                 uint32_t *src_gid) {
    uk_fd *f = &k->fds[fd];
    uk_sock *s = uk_sock_of(k, f);
    uk_sockseg *seg;
    uint32_t cap = 0, got, pos;
    int i, nonblock = (f->flags & 0x800u) || (flags & 0x40u);
    if (ctrl_len_out) *ctrl_len_out = 0;
    if (msg_flags_out) *msg_flags_out = 0;
    if (!s) return -UK_ENOTSOCK;
    if (flags & ~0x40000042u) return -UK_EINVAL; /* PEEK|DONTWAIT|CMSG_CLOEXEC */
    if (s->listening) return -UK_EINVAL;
    for (i = 0; i < iovcnt; i++) cap += (uint32_t)iov[i * 2 + 1];
    if (!cap) return 0;
    if (s->hostfd >= 0 && !s->head) {          /* AF_INET 转发 */
        struct iovec hiov[16]; struct msghdr hm;
        ssize_t r; int hi = iovcnt > 16 ? 16 : iovcnt;
        if (flags & ~0x40000042u) return -UK_EINVAL;
        for (i = 0; i < hi; i++) {
            hiov[i].iov_base = k->mem + (uint32_t)iov[i * 2];
            hiov[i].iov_len = (size_t)iov[i * 2 + 1];
        }
        memset(&hm, 0, sizeof(hm));
        hm.msg_iov = hiov; hm.msg_iovlen = hi;
        r = recvmsg(s->hostfd, &hm,
                    (flags & 2u ? MSG_PEEK : 0) |
                    (nonblock ? MSG_DONTWAIT : 0));
        if (r < 0)
            return uk_host_block(k, f, s, uk_host_err(), s->rcvtimeo_ms);
        if (msg_flags_out && (hm.msg_flags & MSG_TRUNC))
            *msg_flags_out |= 0x20;
        return (int32_t)r;
    }
    while (s->head && !s->head->len && !s->head->nfds) {
        uk_sockseg *z = s->head;      /* 空段不冒充 EOF */
        s->head = z->next;
        if (!s->head) s->tail = NULL;
        free(z->data); free(z);
    }
    seg = s->head;
    if (!seg) {
        if (s->shutdown_rd) return 0;
        if (s->type == 1 && s->connected && uk_sock_peer_gone(k, s))
            return 0;                          /* EOF */
        if (!s->connected && s->type == 1) return -UK_ENOTCONN;
        if (nonblock) return -UK_EAGAIN;
        k->block_req.kind = 9; k->block_req.obj = f->obj;
        k->block_req.timeout_ms = s->rcvtimeo_ms;
        return -UK_EAGAIN;
    }
    got = seg->len - seg->off;
    if (got > cap) got = cap;
    pos = 0;
    for (i = 0; i < iovcnt && pos < got; i++) {
        uint32_t base = (uint32_t)iov[i * 2];
        uint32_t n = (uint32_t)iov[i * 2 + 1];
        if (n > got - pos) n = got - pos;
        if (n && vm_write(k, base, seg->data + seg->off + pos, n))
            return -UK_EFAULT;
        pos += n;
    }
    if (src_out) {
        snprintf(src_out, 128, "%s", seg->src_path);
        *src_abstract_out = seg->src_abstract;
    }
    if (src_pid) *src_pid = seg->src_pid;
    if (src_uid) *src_uid = seg->src_uid;
    if (src_gid) *src_gid = seg->src_gid;
    if (flags & 2u) return (int32_t)got;       /* MSG_PEEK: 不消费 */
    /* 传递 fd 投递/丢弃 (段首次被消费时) */
    if (seg->nfds) {
        int delivered = 0;
        if (ctrl_addr && ctrl_cap >= 16) {
            uint32_t space_fds = (ctrl_cap - 16) / 4;
            uint32_t nf = (uint32_t)seg->nfds;
            uint8_t hdr[16];
            int j;
            if (nf > space_fds) {
                nf = space_fds;
                if (msg_flags_out) *msg_flags_out |= 8;  /* MSG_CTRUNC */
            }
            memset(hdr, 0, sizeof(hdr));
            uk_put64(hdr, 0, 16 + nf * 4);
            uk_put32(hdr, 8, 1);               /* SOL_SOCKET */
            uk_put32(hdr, 12, 1);              /* SCM_RIGHTS */
            if (vm_write(k, ctrl_addr, hdr, 16)) return -UK_EFAULT;
            for (j = 0; j < (int)nf; j++) {
                int nfd = uk_alloc_fd(k);
                if (nfd < 0) {
                    if (msg_flags_out) *msg_flags_out |= 8;
                    break;
                }
                k->fds[nfd] = seg->fds[j];
                if (flags & 0x40000000u)       /* MSG_CMSG_CLOEXEC */
                    k->fds[nfd].flags |= 0x80000u;
                else
                    k->fds[nfd].flags &= ~0x80000u;
                k->fds[nfd].gen = ++k->fd_gen_ctr;
                { uint32_t v = (uint32_t)nfd;
                  if (vm_write(k, ctrl_addr + 16 + (uint32_t)j * 4,
                               (const uint8_t *)&v, 4))
                      return -UK_EFAULT; }
                delivered++;
            }
            if (ctrl_len_out)
                *ctrl_len_out = 16 + ((nf * 4 + 7) & ~7u);
            /* 未投递的传递 fd 关闭 (Linux CTRUNC 语义) */
            for (j = delivered; j < seg->nfds; j++) {
                uk_fd_obj_ref(k, &seg->fds[j], -1);
                uk_ofd_unref(k, seg->fds[j].ofd);
            }
        } else {
            if (msg_flags_out && seg->nfds) *msg_flags_out |= 8;
            for (i = 0; i < seg->nfds; i++) {
                uk_fd_obj_ref(k, &seg->fds[i], -1);
                uk_ofd_unref(k, seg->fds[i].ofd);
            }
        }
        seg->nfds = 0;
    }
    seg->off += got;
    s->qbytes -= got;
    if (seg->off >= seg->len) {
        s->head = seg->next;
        if (!s->head) s->tail = NULL;
        free(seg->data);
        free(seg);
    } else if (s->type == 2 || s->family == UK_AF_NETLINK) {
        /* dgram/netlink 截断: 剩余丢弃 (数据报语义) */
        if (msg_flags_out) *msg_flags_out |= 0x20;   /* MSG_TRUNC */
        s->qbytes -= seg->len - seg->off;
        s->head = seg->next;
        if (!s->head) s->tail = NULL;
        free(seg->data);
        free(seg);
    }
    uk_service_waiters(k);
    return (int32_t)got;
}

/* read/write 分派 (uk_f_read/uk_f_write 调用) */
static int32_t uk_sock_read(uk_kernel *k, uint32_t fd, uint32_t buf,
                            uint32_t n) {
    uk_fd *f = &k->fds[fd];
    if (f->kind == UK_FD_EVENTFD) {
        uk_eventfd *e = (f->obj >= 0 && f->obj < UK_NEVENTFD)
                            ? &k->eventfds[f->obj] : NULL;
        uint64_t v;
        if (!e || !e->used) return -UK_EBADF;
        if (n < 8) return -UK_EINVAL;
        if (!e->counter) {
            if (f->flags & 0x800u) return -UK_EAGAIN;
            k->block_req.kind = 9; k->block_req.obj = f->obj;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        v = e->semaphore ? 1 : e->counter;
        e->counter -= v;
        return vm_write(k, buf, (const uint8_t *)&v, 8) ? -UK_EFAULT : 8;
    }
    { uint64_t iov[2] = { buf, n };
      return uk_sock_recv_core(k, fd, iov, 1, 0, 0, 0, NULL, NULL,
                               NULL, NULL, NULL, NULL, NULL); }
}
static int32_t uk_sock_write(uk_kernel *k, uint32_t fd, uint32_t buf,
                             uint32_t n) {
    uk_fd *f = &k->fds[fd];
    if (f->kind == UK_FD_EVENTFD) {
        uk_eventfd *e = (f->obj >= 0 && f->obj < UK_NEVENTFD)
                            ? &k->eventfds[f->obj] : NULL;
        uint64_t v;
        if (!e || !e->used) return -UK_EBADF;
        if (n < 8) return -UK_EINVAL;
        if (uk_mem_check(k, buf, 8, 1)) return -UK_EFAULT;
        memcpy(&v, k->mem + buf, 8);
        if (v == 0xffffffffffffffffull) return -UK_EINVAL;
        if (e->counter + v >= 0xfffffffffffffffeull) {
            if (f->flags & 0x800u) return -UK_EAGAIN;
            k->block_req.kind = 9; k->block_req.obj = f->obj;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        e->counter += v;
        e->gen++;                      /* epoll ET: drain+refill 边沿 */
        uk_service_waiters(k);
        return 8;
    }
    if (uk_mem_check(k, buf, n, 1)) return -UK_EFAULT;
    return uk_sock_send_core(k, fd, k->mem + buf, n, 0, NULL, 0,
                             NULL, 0, 0);
}
static int32_t uk_sock_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                             uint32_t arg) {
    uk_fd *f = &k->fds[fd];
    uk_sock *s = uk_sock_of(k, f);
    uint8_t v[4];
    if (cmd == 0x541bu) {                      /* FIONREAD */
        uint32_t n = 0;
        if (s && s->hostfd >= 0) {
            int hn = 0;
            if (ioctl(s->hostfd, FIONREAD, &hn)) return uk_host_err();
            n = hn < 0 ? 0 : (uint32_t)hn;
        }
        else if (s) n = s->qbytes;
        else if (f->kind == UK_FD_EVENTFD && f->obj >= 0 &&
                 f->obj < UK_NEVENTFD && k->eventfds[f->obj].used)
            n = k->eventfds[f->obj].counter ? 8 : 0;
        else return -UK_ENOTTY;
        uk_put32(v, 0, n);
        return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
    }
    if (cmd == 0x5411u && s) {                 /* SIOCOUTQ */
        uk_sock *peer = uk_sock_peer(k, s);
        uk_put32(v, 0, peer ? peer->qbytes : 0);
        return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
    }
    if (cmd == 0x5421u) {                      /* FIONBIO */
        uint32_t on;
        if (uk_mem_check(k, arg, 4, 1)) return -UK_EFAULT;
        memcpy(&on, k->mem + arg, 4);
        if (on) f->flags |= 0x800u;
        else f->flags &= ~0x800u;
        return 0;
    }
    return -UK_ENOTTY;
}

/* ---- poll 就绪 (ppoll/pselect/epoll/waiter 共用) ---- */
static uint16_t uk_extra_poll_rev(uk_kernel *k, uk_fd *f,
                                  uint32_t *len_hint);
static uint16_t uk_poll_rev(uk_kernel *k, uk_fd *f, uint32_t *len_hint) {
    uint16_t rev = 0;
    if (len_hint) *len_hint = 0;
    switch (f->kind) {
    case UK_FD_PIPE: {
        uk_pipe *pp = &k->pipes[f->obj];
        if (len_hint) *len_hint = pp->len;
        if ((f->flags & 3) == 1)
            rev = pp->readers <= 0 ? 0x08 :
                  (pp->len < UK_PIPE_CAP ? 4 : 0);
        else
            rev = pp->len ? 1 : (pp->writers <= 0 ? 0x11 : 0);
        break; }
    case UK_FD_PTY_SLAVE: {
        uk_tty *t = &k->ttys[f->obj];
        if (t->console) uk_console_feed(k);
        if (len_hint) *len_hint = t->in_len;
        rev = (uint16_t)((t->in_len ? 1 : 0) | 4 |
                         (t->master_open <= 0 ? 0x11 : 0));
        break; }
    case UK_FD_PTY_MASTER: {
        uk_tty *t = &k->ttys[f->obj];
        if (len_hint) *len_hint = t->out_len;
        rev = (uint16_t)((t->out_len ? 1 : 0) | 4 |
                         (t->slave_open <= 0 ? 0x11 : 0));
        break; }
    case UK_FD_SOCK: {
        uk_sock *s = uk_sock_of(k, f);
        if (!s) { rev = 0x20; break; }
        if (s->family == UK_AF_NETLINK) {
            if (len_hint) *len_hint = s->qbytes;
            if (s->so_error) rev |= 0x08;
            if (s->qbytes) rev |= 1;
            if (s->shutdown_rd) rev |= 1;
            if (!s->shutdown_wr) rev |= 4;
            break;
        }
        if (s->hostfd >= 0) {
            struct pollfd hp;
            if (s->head) rev |= 1;             /* DNS stub 队列 */
            if (len_hint) {                    /* ET 边沿: 可读字节数 */
                int hn = 0;
                *len_hint = s->qbytes;
                if (ioctl(s->hostfd, FIONREAD, &hn) == 0 && hn > 0)
                    *len_hint += (uint32_t)hn;
            }
            hp.fd = s->hostfd;
            hp.events = POLLIN | POLLOUT | POLLRDHUP;
            hp.revents = 0;
            if (poll(&hp, 1, 0) > 0) {
                if (hp.revents & POLLIN) rev |= 1;
                if (hp.revents & POLLOUT) rev |= 4;
                if (hp.revents & POLLERR) rev |= 0x08;
                if (hp.revents & POLLHUP) rev |= 0x10 | 1;
                if (hp.revents & POLLRDHUP) rev |= 0x2000 | 1;
            }
            if (s->listening && !(rev & 4)) rev &= ~4u;
            break;
        }
        if (len_hint) *len_hint = s->qbytes;
        if (s->so_error) rev |= 0x08;          /* POLLERR */
        if (s->listening) {
            if (s->npending) rev |= 1;
        } else {
            uk_sock *peer = uk_sock_peer(k, s);
            if (s->qbytes) rev |= 1;
            if (s->type == 1 && s->connected &&
                (s->peer_closed || !peer || peer->shutdown_wr)) {
                rev |= 1 | 0x2000;             /* POLLIN|POLLRDHUP */
                if (!s->qbytes) rev |= 0x10;   /* POLLHUP */
            }
            if (s->shutdown_rd) rev |= 1;
            if (!s->shutdown_wr && peer && !s->peer_closed &&
                !peer->shutdown_rd && peer->qbytes < peer->rcvbuf)
                rev |= 4;                      /* POLLOUT */
            if (s->type == 2 && !s->connected) rev |= 4;
        }
        break; }
    case UK_FD_EVENTFD: {
        uk_eventfd *e = (f->obj >= 0 && f->obj < UK_NEVENTFD)
                            ? &k->eventfds[f->obj] : NULL;
        if (!e || !e->used) { rev = 0x20; break; }
        if (len_hint) *len_hint = (uint32_t)e->counter;
        rev = (uint16_t)((e->counter ? 1 : 0) |
                         (e->counter < 0xfffffffffffffffeull ? 4 : 0));
        break; }
    case UK_FD_EPOLL: {
        uk_epoll *e = (f->obj >= 0 && f->obj < UK_NEPOLL)
                          ? &k->epolls[f->obj] : NULL;
        int i;
        if (!e || !e->used) { rev = 0x20; break; }
        for (i = 0; i < e->n; i++) {
            int tfd = e->ent[i].fd;
            if (tfd >= 0 && tfd < UK_NFD && k->fds[tfd].used &&
                k->fds[tfd].gen == e->ent[i].gen &&
                k->fds[tfd].kind != UK_FD_EPOLL &&
                (uk_poll_rev(k, &k->fds[tfd], NULL) &
                 (e->ent[i].events | 0x18u))) { rev = 1; break; }
        }
        break; }
    case UK_FD_INPUT:
        rev = k->input_len ? 1 : 0;
        break;
    case UK_FD_PERIPH:
        rev = k->periph_len ? 1 : 0;
        break;
    case UK_FD_BINDER: {
        int j;
        for (j = 0; j < UK_NBTXN; j++) {
            uk_btxn *t = &k->btxns[j];
            if (!t->used || t->domain != f->dev) continue;
            /* fd 号以当前进程表为准: binder 节点 owner/caller 以
             * (fd,gen) 绑定, 此处 f 为目标 fd 副本, gen 即身份 */
            if ((t->state == 0 && t->owner_gen == f->gen) ||
                ((t->state == 2 || t->state == 3 || t->state == 5) &&
                 t->caller_gen == f->gen))
                rev = 1;
        }
        break; }
    case 15: case 16: case 17: case 18: case 19: case 20:
        rev = uk_extra_poll_rev(k, f, len_hint);
        break;
    default:
        rev = 1 | 4;                           /* 普通文件/hostfile/dir */
        break;
    }
    return rev;
}

/* ---- epoll 宿主映射 (phase19 线C) ----
 * guest epoll -> 宿主 epoll 实例; socket 类直注册, 模拟类
 * eventfd 桥注入 (桥带 guest ET/ONESHOT 注册宿主, 边沿/禁用
 * 语义由宿主 epoll 执行, 桥计数由 wait 入口按 uk_poll_rev
 * 刷新)。阻塞仍 block_req 重放切片 (内核锁串行化, 不能持锁
 * 真阻塞宿主 epoll_wait), 宿主 wait 只作 timeout=0 预言机。
 * 宿主 epoll 不可用/注册失败的条目回退扫描合成 (同过滤)。 */
#define UK_EPOLLIN 0x001u
#define UK_EPOLLPRI 0x002u
#define UK_EPOLLOUT 0x004u
#define UK_EPOLLERR 0x008u
#define UK_EPOLLHUP 0x010u
#define UK_EPOLLRDHUP 0x2000u
#define UK_EPOLLONESHOT 0x40000000u
#define UK_EPOLLET 0x80000000u
static uint64_t uk_epoll_token(const uk_epoll_ent *e) {
    return ((uint64_t)e->gen << 32) | (uint32_t)e->fd;
}
static int uk_epoll_find_ent(uk_epoll *ep, int fd, uint32_t gen) {
    int i;
    for (i = 0; i < ep->n; i++)
        if (ep->ent[i].fd == fd && ep->ent[i].gen == gen) return i;
    return -1;
}
/* 摘除条目: 桥关闭; socket 类在对象仍活且 hostfd 未被其它条目
 * 共享时宿主 DEL (对象已死时 hostfd 已关, 宿主自动摘除, 再 DEL
 * 可能误摘复用号)。 */
static void uk_epoll_ent_remove(uk_kernel *k, uk_epoll *ep, int idx) {
    uk_epoll_ent *e = &ep->ent[idx];
    if (e->bridge && e->hostfd >= 0) {
        close(e->hostfd);
    } else if (!e->bridge && e->hostfd >= 0 && ep->hostfd >= 0) {
        int i, shared = 0, alive = 0;
        for (i = 0; i < ep->n; i++)
            if (i != idx && !ep->ent[i].bridge &&
                ep->ent[i].hostfd == e->hostfd) shared = 1;
        if (e->obj >= 0 && e->obj < UK_NSOCK && k->socks[e->obj].used &&
            k->socks[e->obj].gen == e->obj_gen &&
            k->socks[e->obj].hostfd == e->hostfd) alive = 1;
        if (alive && !shared)
            epoll_ctl(ep->hostfd, EPOLL_CTL_DEL, e->hostfd, NULL);
    }
    memmove(&ep->ent[idx], &ep->ent[idx + 1],
            sizeof(ep->ent[0]) * (size_t)(ep->n - idx - 1));
    ep->n--;
}
static uint32_t uk_epoll_host_events(uint32_t guest_events, int bridge) {
    uint32_t ev;
    if (bridge) ev = UK_EPOLLIN;
    else ev = guest_events &
              (UK_EPOLLIN | UK_EPOLLPRI | UK_EPOLLOUT | UK_EPOLLRDHUP);
    if (guest_events & UK_EPOLLET) ev |= UK_EPOLLET;
    if (guest_events & UK_EPOLLONESHOT) ev |= UK_EPOLLONESHOT;
    return ev;
}
/* 条目注册宿主 epoll (ADD/MOD 共用)。失败降级扫描不假成功:
 * ent.hostfd=-1 扫描, -2 同 hostfd 已注册 (dup) 扫描。 */
static void uk_epoll_ent_register(uk_kernel *k, uk_epoll *ep, int idx,
                                  int is_mod) {
    uk_epoll_ent *e = &ep->ent[idx];
    uk_fd *f = &k->fds[e->fd];
    struct epoll_event hev;
    if (ep->hostfd < 0) { e->hostfd = -1; e->bridge = 0; return; }
    memset(&hev, 0, sizeof(hev));
    hev.data.u64 = uk_epoll_token(e);
    if (f->kind == UK_FD_SOCK) {
        uk_sock *s = uk_sock_of(k, f);
        if (s && s->hostfd >= 0) {
            int r;
            e->bridge = 0;
            e->obj = f->obj; e->obj_gen = s->gen;
            hev.events = uk_epoll_host_events(e->events, 0);
            r = epoll_ctl(ep->hostfd,
                          is_mod && e->hostfd == s->hostfd
                              ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                          s->hostfd, &hev);
            if (r == 0) e->hostfd = s->hostfd;
            else if (errno == EEXIST) {
                if (is_mod && epoll_ctl(ep->hostfd, EPOLL_CTL_MOD,
                                        s->hostfd, &hev) == 0)
                    e->hostfd = s->hostfd;
                else e->hostfd = -2;   /* dup 共享注册, 本条目扫描 */
            } else e->hostfd = -1;
            return;
        }
    }
    /* 模拟类: eventfd 桥 */
    if (!e->bridge || e->hostfd < 0) {
        int bfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (bfd < 0) { e->hostfd = -1; e->bridge = 0; return; }
        e->hostfd = bfd; e->bridge = 1; e->reported = 0;
        hev.events = uk_epoll_host_events(e->events, 1);
        if (epoll_ctl(ep->hostfd, EPOLL_CTL_ADD, bfd, &hev)) {
            close(bfd);
            e->hostfd = -1; e->bridge = 0;
        }
        return;
    }
    hev.events = uk_epoll_host_events(e->events, 1);
    if (epoll_ctl(ep->hostfd, EPOLL_CTL_MOD, e->hostfd, &hev) &&
        epoll_ctl(ep->hostfd, EPOLL_CTL_ADD, e->hostfd, &hev)) {
        close(e->hostfd);
        e->hostfd = -1; e->bridge = 0;
    }
}
/* 模拟对象生产代际 (epoll ET drain+refill 边沿判定): socket
 * 队列/eventfd 写路径在本文件递增; pipe/pty 写代际在
 * uk_f_slice.inc/ukernel.c 写点递增 (phase19 线C 补齐)。 */
static uint32_t uk_poll_gen(uk_kernel *k, uk_fd *f) {
    if (f->kind == UK_FD_SOCK) {
        uk_sock *s = uk_sock_of(k, f);
        return s ? s->qgen : 0;
    }
    if (f->kind == UK_FD_EVENTFD && f->obj >= 0 &&
        f->obj < UK_NEVENTFD && k->eventfds[f->obj].used)
        return k->eventfds[f->obj].gen;
    if (f->kind == UK_FD_PIPE && f->obj >= 0 && f->obj < UK_NPIPE &&
        k->pipes[f->obj].used)
        return k->pipes[f->obj].gen;
    if ((f->kind == UK_FD_PTY_MASTER || f->kind == UK_FD_PTY_SLAVE) &&
        f->obj >= 0 && f->obj < UK_NTTY && k->ttys[f->obj].used)
        return f->kind == UK_FD_PTY_MASTER ? k->ttys[f->obj].out_gen
                                           : k->ttys[f->obj].in_gen;
    return 0;
}
/* wait 入口刷新全部桥计数: LT 保持可读/不可读, ET 只在新就绪
 * 或数据增长/新 rev 位时生成边沿 (drain+write), ONESHOT 禁用
 * 由宿主注册执行 (计数仍反映就绪, MOD 重武装即重查)。 */
static void uk_epoll_refresh_bridges(uk_kernel *k, uk_epoll *ep) {
    int i;
    for (i = 0; i < ep->n; i++) {
        uk_epoll_ent *e = &ep->ent[i];
        uint32_t len_hint = 0, rev;
        int want;
        if (!e->bridge || e->hostfd < 0) continue;
        rev = uk_poll_rev(k, &k->fds[e->fd], &len_hint) &
              (e->events | UK_EPOLLERR | UK_EPOLLHUP);
        want = rev != 0;
        { uint32_t gen = uk_poll_gen(k, &k->fds[e->fd]);
          if (want && (e->events & UK_EPOLLET) && e->reported &&
              gen != e->last_gen) {
              /* drain+refill 同长: 代际变化即新边沿 */
              uint64_t one = 1, v;
              ssize_t r = read(e->hostfd, &v, 8);
              (void)r;
              r = write(e->hostfd, &one, 8);
              (void)r;
          }
          e->last_gen = gen; }
        if (!want) {
            if (e->reported) {
                uint64_t v;
                ssize_t r = read(e->hostfd, &v, 8);
                (void)r;
                e->reported = 0;
            }
        } else if (e->events & UK_EPOLLET) {
            int edge = !e->reported || len_hint > e->last_len ||
                       (rev & ~e->last_rev) != 0;
            if (edge) {
                uint64_t one = 1, v;
                ssize_t r;
                if (e->reported) { r = read(e->hostfd, &v, 8); (void)r; }
                r = write(e->hostfd, &one, 8);
                (void)r;
                e->reported = 1;
            }
        } else if (!e->reported) {
            uint64_t one = 1;
            ssize_t r = write(e->hostfd, &one, 8);
            (void)r;
            e->reported = 1;
        }
        e->last_len = len_hint;
        e->last_rev = rev;
    }
}
/* 扫描合成一条 (未注册条目 / DNS stub 队列): ET 抑制与
 * ONESHOT 禁用在此执行。返回 1 已投递。 */
static int uk_epoll_scan_deliver(uk_kernel *k, uk_epoll *ep, int idx,
                                 uint32_t events_addr, int ready) {
    uk_epoll_ent *e = &ep->ent[idx];
    uint32_t len_hint = 0, rev;
    uk_fd *f = &k->fds[e->fd];
    uk_sock *s = f->kind == UK_FD_SOCK ? uk_sock_of(k, f) : NULL;
    if (e->disabled) return 0;
    if (s && s->hostfd >= 0 && e->hostfd >= 0 && !e->bridge) {
        /* 已注册 socket: 仅 DNS stub 队列对宿主不可见需合成 */
        if (!s->head) { e->reported = 0; e->last_rev = 0; return 0; }
        rev = UK_EPOLLIN & (e->events | UK_EPOLLERR | UK_EPOLLHUP);
        len_hint = s->qbytes;
        if (!rev) return 0;
    } else {
        rev = uk_poll_rev(k, f, &len_hint) &
              (e->events | UK_EPOLLERR | UK_EPOLLHUP);
        if (!rev) { e->reported = 0; e->last_rev = 0; return 0; }
    }
    if ((e->events & UK_EPOLLET) && e->reported &&
        len_hint <= e->last_len && !(rev & ~e->last_rev) &&
        uk_poll_gen(k, f) == e->last_gen)
        return 0;
    e->last_gen = uk_poll_gen(k, f);
    { uint8_t b[16];
      memset(b, 0, sizeof(b));
      uk_put32(b, 0, rev);
      uk_put64(b, 8, e->data);
      memcpy(k->mem + events_addr + (uint32_t)ready * 16, b, 16); }
    e->reported = 1;
    e->last_len = len_hint;
    e->last_rev = rev;
    if (e->events & UK_EPOLLONESHOT) e->disabled = 1;
    return 1;
}

/* ---- msghdr (arm64 glibc/musl 布局) ----
 * { void *msg_name; int msg_namelen; int __pad; iovec *msg_iov;
 *   size_t msg_iovlen; void *msg_control; size_t msg_controllen;
 *   int msg_flags; } 共 56 字节。iovec { void *base; size_t len }。 */
typedef struct {
    uint64_t name; uint32_t namelen;
    uint64_t iov; uint64_t iovlen;
    uint64_t control; uint64_t controllen;
    uint32_t flags;
} uk_msghdr;
static int uk_msghdr_read(uk_kernel *k, uint32_t addr, uk_msghdr *m) {
    uint8_t b[56];
    if (uk_mem_check(k, addr, 56, 1)) return -UK_EFAULT;
    memcpy(b, k->mem + addr, 56);
    memcpy(&m->name, b, 8);
    memcpy(&m->namelen, b + 8, 4);
    memcpy(&m->iov, b + 16, 8);
    memcpy(&m->iovlen, b + 24, 8);
    memcpy(&m->control, b + 32, 8);
    memcpy(&m->controllen, b + 40, 8);
    memcpy(&m->flags, b + 48, 4);
    return 0;
}
static int uk_iov_snapshot(uk_kernel *k, uint64_t iov, uint64_t iovlen,
                           uint64_t *snap, int write_side) {
    uint64_t i, total = 0;
    if (iovlen > 1024) return -UK_EINVAL; /* IOV_MAX; Ubuntu tmux imsg iovlen=84 实测 */
    if (iovlen && (iov > UK_MEM || iovlen * 16 > UK_MEM - iov ||
                   uk_mem_check(k, (uint32_t)iov, (uint32_t)(iovlen * 16), 1)))
        return -UK_EFAULT;
    if (iovlen) memcpy(snap, k->mem + iov, (size_t)(iovlen * 16));
    for (i = 0; i < iovlen; i++) {
        uint64_t base = snap[i * 2], len = snap[i * 2 + 1];
        if (!len) continue;
        if (base > UK_MEM || len > UK_MEM || base + len > UK_MEM ||
            uk_mem_check(k, (uint32_t)base, (uint32_t)len,
                         write_side ? 1 : 2))
            return -UK_EFAULT;
        total += len;
        if (total > (1u << 20)) return -UK_EMSGSIZE;
    }
    return (int)iovlen;
}
/* 解析 sendmsg 控制消息中的 SCM_RIGHTS。成功填 pass[] (已 +ref,
 * 调用方在发送失败时回收) 返回个数; 负 errno。 */
static int uk_cmsg_parse_rights(uk_kernel *k, uint64_t ctrl,
                                uint64_t ctrllen, uk_fd *pass) {
    uint32_t off = 0;
    int npass = 0;
    if (!ctrl || !ctrllen) return 0;
    if (ctrl > UK_MEM || ctrllen > UK_MEM - ctrl ||
        uk_mem_check(k, (uint32_t)ctrl, (uint32_t)ctrllen, 1))
        return -UK_EFAULT;
    while (off + 16 <= ctrllen) {
        uint64_t clen; uint32_t level, type;
        memcpy(&clen, k->mem + ctrl + off, 8);
        memcpy(&level, k->mem + ctrl + off + 8, 4);
        memcpy(&type, k->mem + ctrl + off + 12, 4);
        if (getenv("UK_TRACE_SVC"))
            fprintf(stderr, "cmsg ctrl=%llx ctrllen=%llu off=%u clen=%llu level=%u type=%u\n",
                    (unsigned long long)ctrl, (unsigned long long)ctrllen,
                    off, (unsigned long long)clen, level, type);
        if (clen < 16 || off + clen > ctrllen) return -UK_EINVAL;
        if (level == 1 && type == 1) {         /* SCM_RIGHTS */
            uint32_t nf = (uint32_t)((clen - 16) / 4), j;
            if (nf > 8 || npass + (int)nf > 8) return -UK_EINVAL;
            for (j = 0; j < nf; j++) {
                uint32_t sfd;
                memcpy(&sfd, k->mem + ctrl + off + 16 + j * 4, 4);
                if (sfd >= UK_NFD || !k->fds[sfd].used) {
                    int t;
                    for (t = 0; t < npass; t++) {
                        uk_fd_obj_ref(k, &pass[t], -1);
                        uk_ofd_unref(k, pass[t].ofd);
                    }
                    return -UK_EBADF;
                }
                pass[npass] = k->fds[sfd];
                uk_fd_obj_ref(k, &pass[npass], 1);
                if (pass[npass].ofd >= 0)
                    k->ofds[pass[npass].ofd].ref++;
                npass++;
            }
        } else if (level == 1 && type == 2) {
            /* SCM_CREDENTIALS: 发送方自报, 内核以真实凭据盖章
             * (段 src_*), 此处忽略 guest 自报值不采信。 */
        } else {
            return -UK_EINVAL;                 /* 未建模 cmsg 不静默 */
        }
        off += (uint32_t)((clen + 7) & ~7ull);
    }
    return npass;
}
static void uk_pass_release(uk_kernel *k, uk_fd *pass, int npass) {
    int i;
    for (i = 0; i < npass; i++) {
        uk_fd_obj_ref(k, &pass[i], -1);
        uk_ofd_unref(k, pass[i].ofd);
    }
}

/* ---- socket 系统调用 ---- */
static int uk_sock_handles(uint32_t nr) {
    switch (nr) {
    case 19: case 20: case 21: case 22: case 441:
    case 198: case 199: case 200: case 201: case 202: case 203:
    case 204: case 205: case 206: case 207: case 208: case 209:
    case 210: case 211: case 212: case 242: case 243: case 269:
        return 1;
    default:
        return 0;
    }
}
static int32_t uk_sock_sys(uk_kernel *k, uint32_t nr) {
    uint32_t a0 = k->reg[0], a1 = k->reg[1], a2 = k->reg[2],
             a3 = k->reg[3], a4 = k->reg[4], a5 = k->reg[5];
    uk_proc *p = uk_cur_proc(k);
    char path[160];
    int abstract = 0, e;
    switch (nr) {
    case 198: { /* socket(domain, type, protocol) */
        int type = (int)(a1 & 0xffu), obj, fd;
        if (a0 != 1 && a0 != 2 && a0 != 10 && a0 != UK_AF_NETLINK)
            return -UK_EAFNOSUPPORT;
        if (type != 1 && type != 2 && type != 3) return -UK_EPROTOTYPE;
        if (a1 & ~0x80803u) return -UK_EINVAL; /* NONBLOCK|CLOEXEC|type */
        if (a0 == 1 && a2) return -UK_EPROTONOSUPPORT;
        if (a0 == UK_AF_NETLINK) {
            /* 仅 NETLINK_ROUTE(0) 进程内回答; SOCK_DIAG/AUDIT/
             * GENERIC 等确定性不支持, 不冒充 ss/bpf 面 */
            if (a2 != 0) return -UK_EPROTONOSUPPORT;
            if (type == 1) return -UK_EPROTOTYPE;
        }
        obj = uk_sock_alloc_obj(k, type);
        if (obj < 0) return -UK_ENOSPC;
        k->socks[obj].protocol = (int)a2;
        if (a0 == UK_AF_NETLINK) {
            k->socks[obj].family = UK_AF_NETLINK;
        } else if (a0 != 1) {                  /* AF_INET/6 宿主转发 */
            int hfd = socket((int)a0, type | SOCK_NONBLOCK | SOCK_CLOEXEC,
                             (int)a2);
            if (hfd < 0) {
                int32_t e = uk_host_err();
                uk_sock_obj_free(k, obj);
                return e;
            }
            k->socks[obj].family = (int)a0;
            k->socks[obj].hostfd = hfd;
        }
        fd = uk_sock_new_fd(k, obj, a1);
        if (fd < 0) { uk_sock_obj_free(k, obj); return -UK_ENOSPC; }
        if (a0 == UK_AF_NETLINK) uk_nl_hook(k, "create");
        else uk_sock_hook(k, type, "create", "socket");
        return fd;
    }
    case 199: { /* socketpair(domain, type, protocol, sv[2]) */
        int type = (int)(a1 & 0xffu), o1, o2, f1, f2;
        uint32_t v[2];
        if (a0 != 1) return -UK_EAFNOSUPPORT;
        if (type != 1 && type != 2) return -UK_EPROTOTYPE;
        if (a1 & ~0x80803u) return -UK_EINVAL;
        if (a2) return -UK_EPROTONOSUPPORT;
        if (uk_mem_check(k, a3, 8, 2)) return -UK_EFAULT;
        o1 = uk_sock_alloc_obj(k, type);
        if (o1 < 0) return -UK_ENOSPC;
        o2 = uk_sock_alloc_obj(k, type);
        if (o2 < 0) { uk_sock_obj_free(k, o1); return -UK_ENOSPC; }
        k->socks[o1].peer = o2; k->socks[o1].peer_gen = k->socks[o2].gen;
        k->socks[o2].peer = o1; k->socks[o2].peer_gen = k->socks[o1].gen;
        k->socks[o1].connected = k->socks[o2].connected = 1;
        k->socks[o1].peer_pid = k->socks[o2].peer_pid = p->pid;
        k->socks[o1].peer_uid = k->socks[o2].peer_uid = p->euid;
        k->socks[o1].peer_gid = k->socks[o2].peer_gid = p->egid;
        f1 = uk_sock_new_fd(k, o1, a1);
        f2 = f1 < 0 ? -1 : uk_sock_new_fd(k, o2, a1);
        if (f1 < 0 || f2 < 0) {
            if (f1 >= 0) uk_close_fd_at(k, f1);
            else uk_sock_obj_free(k, o1);
            uk_sock_obj_free(k, o2);
            return -UK_ENOSPC;
        }
        v[0] = (uint32_t)f1; v[1] = (uint32_t)f2;
        memcpy(k->mem + a3, v, 8);
        uk_sock_hook(k, type, "create", "socketpair");
        return 0;
    }
    case 200: { /* bind(fd, addr, addrlen) */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (s->bound) return -UK_EINVAL;
        if (s->family == UK_AF_NETLINK) {
            uint32_t pid, groups;
            int i;
            e = uk_nl_addr_parse(k, a1, a2, &pid, &groups);
            if (e) return e;
            if (pid) {
                for (i = 0; i < UK_NSOCK; i++) {
                    uk_sock *o = &k->socks[i];
                    if (o != s && o->used &&
                        o->family == UK_AF_NETLINK && o->bound &&
                        o->nl_pid == pid)
                        return -UK_EADDRINUSE;
                }
                s->nl_pid = pid;
                s->bound = 1;
            } else {
                uk_nl_autobind(k, s);
            }
            s->nl_groups = groups;
            uk_nl_hook(k, "bind");
            return 0;
        }
        if (s->hostfd >= 0) {
            struct sockaddr_storage sa; socklen_t sl;
            e = uk_host_addr_read(k, s, a1, a2, &sa, &sl);
            if (e) return e;
            if (bind(s->hostfd, (struct sockaddr *)&sa, sl))
                return uk_host_err();
            s->bound = 1;
            uk_sock_hook(k, s->type, "bind", "bind");
            return 0;
        }
        e = uk_sock_addr_parse(k, a1, a2, path, sizeof(path), &abstract);
        if (e) return e;
        if (abstract == 2) return -UK_EINVAL;
        if (strlen(path) >= sizeof(s->path)) return -UK_ENAMETOOLONG;
        if (uk_sock_find_bound(k, path, abstract))
            return -UK_EADDRINUSE;
        if (!abstract) {
            char mpath[192], parent[160];
            char *sl;
            int32_t fi;
            /* 父目录须存在 (memfs 目录或 rootfs 目录) */
            snprintf(parent, sizeof(parent), "%s", path);
            sl = strrchr(parent, '/');
            if (sl && sl != parent) *sl = 0;
            else snprintf(parent, sizeof(parent), "/");
            if (!uk_is_dir_guest(k, parent)) return -UK_ENOENT;
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            if (uk_file_find(k, mpath) >= 0) return -UK_EADDRINUSE;
            { char host[512]; struct stat hst;
              if (uk_host_resolve(k, path, host, sizeof(host), 0) == 0 &&
                  lstat(host, &hst) == 0)
                  return -UK_EADDRINUSE; }
            fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
            if (fi < 0) return -UK_ENOSPC;
            k->files[fi].mode = 0140000u | (0777u & ~k->umask_val);
            k->files[fi].uid = p->euid; k->files[fi].gid = p->egid;
        }
        snprintf(s->path, sizeof(s->path), "%s", path);
        s->abstract = abstract;
        s->bound = 1;
        if (!abstract) {
            static const char *cp[] = { "create" };
            uk_guest_hook_named_path(k, path, "sock_file", cp, 1, "bind");
        }
        uk_sock_hook(k, s->type, "bind", "bind");
        return 0;
    }
    case 201: { /* listen(fd, backlog) */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (s->type != 1) return -UK_ENOTSUP;
        if (!s->bound) return -UK_EINVAL;
        if (s->hostfd >= 0 && listen(s->hostfd, (int)a1))
            return uk_host_err();
        s->listening = 1;
        s->backlog = (int)a1 < 0 ? 0 : ((int)a1 > 16 ? 16 : (int)a1);
        uk_sock_hook(k, s->type, "listen", "listen");
        return 0;
    }
    case 203: { /* connect(fd, addr, addrlen) */
        uk_sock *s, *srv;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (s->family == UK_AF_NETLINK) {
            uint32_t pid, groups;
            uint16_t fam = 0;
            if (a1 && a2 >= 2 && !uk_mem_check(k, a1, 2, 1))
                memcpy(&fam, k->mem + a1, 2);
            if (fam == 0) {                    /* AF_UNSPEC 断开 */
                s->connected = 0;
                return 0;
            }
            e = uk_nl_addr_parse(k, a1, a2, &pid, &groups);
            if (e) return e;
            (void)groups;
            if (pid != 0) return -UK_ECONNREFUSED; /* 无 guest 间投递 */
            uk_nl_autobind(k, s);
            s->connected = 1;
            uk_nl_hook(k, "connectto");
            return 0;
        }
        if (s->hostfd >= 0) {
            struct sockaddr_storage sa; socklen_t sl;
            int nonblock = !!(k->fds[a0].flags & 0x800u);
            if (s->conn_pending) {             /* 重放: 查完成态 */
                struct pollfd hp; int soerr = 0; socklen_t el = 4;
                hp.fd = s->hostfd; hp.events = POLLOUT; hp.revents = 0;
                if (poll(&hp, 1, 0) <= 0 || !(hp.revents & (POLLOUT|POLLERR|POLLHUP))) {
                    if (nonblock) return -UK_EALREADY;
                    k->block_req.kind = 9; k->block_req.obj = k->fds[a0].obj;
                    k->block_req.timeout_ms = -1;
                    return -UK_EAGAIN;
                }
                getsockopt(s->hostfd, SOL_SOCKET, SO_ERROR, &soerr, &el);
                s->conn_pending = 0;
                if (soerr) return -soerr;
                s->connected = 1;
                return 0;
            }
            if (s->connected && s->type == 1) return -UK_EISCONN;
            { uint16_t fam = 0xffff;
              if (a1 && a2 >= 2 && !uk_mem_check(k, a1, 2, 1))
                  memcpy(&fam, k->mem + a1, 2);
              if (fam == 0) { /* BH3: AF_UNSPEC 断开 dgram */
                  struct sockaddr uns;
                  if (s->type == 1) return -UK_EINVAL;
                  memset(&uns, 0, sizeof(uns));
                  uns.sa_family = AF_UNSPEC;
                  if (connect(s->hostfd, &uns, sizeof(uns)) &&
                      errno != EAFNOSUPPORT)
                      return uk_host_err();
                  s->connected = 0; s->peer_addrlen = 0;
                  return 0;
              } }
            e = uk_host_addr_read(k, s, a1, a2, &sa, &sl);
            if (e) return e;
            memcpy(s->peer_addr, &sa, sl < 28 ? sl : 28);
            s->peer_addrlen = sl;
            if (uk_dns_is_stub(&sa)) {         /* stub 不真连 */
                s->connected = 1;
                return 0;
            }
            if (connect(s->hostfd, (struct sockaddr *)&sa, sl) == 0) {
                s->connected = 1;
                uk_sock_hook(k, s->type, "connectto", "connect");
                return 0;
            }
            if (errno == EINPROGRESS) {
                s->conn_pending = 1;
                if (nonblock) return -UK_EINPROGRESS;
                k->block_req.kind = 9; k->block_req.obj = k->fds[a0].obj;
                k->block_req.timeout_ms = -1;
                return -UK_EAGAIN;             /* 重放进 conn_pending */
            }
            return uk_host_err();
        }
        e = uk_sock_addr_parse(k, a1, a2, path, sizeof(path), &abstract);
        if (e) return e;
        if (!abstract) uk_guest_hook_sock_path(k, path, "connect");
        if (strlen(path) >= 128) return -UK_ENAMETOOLONG;
        if (abstract == 2) {                  /* dgram 断开 */
            if (s->type == 1) return -UK_EINVAL;
            s->connected = 0; s->peer = -1;
            return 0;
        }
        if (s->type == 1 && s->connected) return -UK_EISCONN;
        if (!abstract) {
            /* pathname: socket 文件不存在 ENOENT; 存在无监听
             * ECONNREFUSED (tmux 据此 unlink 后自启 server) */
            char mpath[192];
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            if (uk_file_find(k, mpath) < 0) {
                char host[512]; struct stat hst;
                if (!(uk_host_resolve(k, path, host, sizeof(host), 0) == 0 &&
                      lstat(host, &hst) == 0))
                    return -UK_ENOENT;
            }
        }
        srv = uk_sock_find_bound(k, path, abstract);
        if (!srv) return -UK_ECONNREFUSED;
        if (s->type == 2) {                   /* dgram connect */
            s->peer = (int)(srv - k->socks);
            s->peer_gen = srv->gen;
            s->connected = 1;
            s->peer_pid = srv->owner_pid;
            s->peer_uid = srv->owner_uid;
            s->peer_gid = srv->owner_gid;
            uk_sock_hook(k, s->type, "connectto", "connect");
            return 0;
        }
        if (!srv->listening) return -UK_ECONNREFUSED;
        if (srv->npending >= (srv->backlog ? srv->backlog : 16)) {
            if (k->fds[a0].flags & 0x800u) return -UK_EAGAIN;
            k->block_req.kind = 9; k->block_req.obj = (int32_t)a0;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        { int ao = uk_sock_alloc_obj(k, 1);   /* accept 侧对象 */
          uk_sock *acc;
          if (ao < 0) return -UK_ENOSPC;
          acc = &k->socks[ao];
          acc->connected = 1;
          acc->peer = (int32_t)a0 >= 0 ? k->fds[a0].obj : -1;
          acc->peer_gen = s->gen;
          acc->peer_pid = p->pid; acc->peer_uid = p->euid;
          acc->peer_gid = p->egid;
          acc->owner_pid = srv->owner_pid;
          acc->owner_uid = srv->owner_uid;
          acc->owner_gid = srv->owner_gid;
          snprintf(acc->path, sizeof(acc->path), "%s", srv->path);
          acc->abstract = srv->abstract; acc->bound = 1;
          s->peer = ao; s->peer_gen = acc->gen;
          s->connected = 1; s->peer_closed = 0;
          s->peer_pid = srv->owner_pid;
          s->peer_uid = srv->owner_uid;
          s->peer_gid = srv->owner_gid;
          srv->pending[srv->npending] = ao;
          srv->pending_gen[srv->npending] = acc->gen;
          srv->npending++;
        }
        uk_service_waiters(k);
        uk_sock_hook(k, s->type, "connectto", "connect");
        return 0;
    }
    case 202: case 242: { /* accept / accept4(fd, addr, addrlen*, flags) */
        uk_sock *s;
        uint32_t flags = nr == 242 ? a3 : 0;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (flags & ~0x80800u) return -UK_EINVAL;
        if (!s->listening) return -UK_EINVAL;
        if (s->hostfd >= 0) {
            struct sockaddr_storage sa; socklen_t sl = sizeof(sa);
            int hfd = accept4(s->hostfd, (struct sockaddr *)&sa, &sl,
                              SOCK_NONBLOCK | SOCK_CLOEXEC);
            int ao, fd;
            if (hfd < 0)
                return uk_host_block(k, &k->fds[a0], s, uk_host_err(),
                                     s->rcvtimeo_ms);
            ao = uk_sock_alloc_obj(k, 1);
            if (ao < 0) { close(hfd); return -UK_ENOSPC; }
            k->socks[ao].family = s->family;
            k->socks[ao].hostfd = hfd;
            k->socks[ao].connected = 1;
            fd = uk_sock_new_fd(k, ao, flags);
            if (fd < 0) { uk_sock_obj_free(k, ao); return -UK_ENOSPC; }
            if (a1 && a2) {
                uint32_t cap;
                if (uk_mem_check(k, a2, 4, 3)) return -UK_EFAULT;
                memcpy(&cap, k->mem + a2, 4);
                { uint32_t len = uk_host_addr_write(k, a1, cap, &sa, sl);
                  memcpy(k->mem + a2, &len, 4); }
            }
            uk_sock_hook(k, s->type, "accept", "accept");
            return fd;
        }
        while (s->npending > 0) {
            int ao = s->pending[0];
            uint32_t agen = s->pending_gen[0];
            int fd, i;
            memmove(s->pending, s->pending + 1,
                    sizeof(int) * (size_t)(s->npending - 1));
            memmove(s->pending_gen, s->pending_gen + 1,
                    sizeof(uint32_t) * (size_t)(s->npending - 1));
            s->npending--;
            if (ao < 0 || ao >= UK_NSOCK || !k->socks[ao].used ||
                k->socks[ao].gen != agen)
                continue;                      /* 已断开的待 accept */
            fd = uk_sock_new_fd(k, ao, flags);
            if (fd < 0) return -UK_ENOSPC;
            if (a1 && a2) {
                uint32_t cap;
                if (uk_mem_check(k, a2, 4, 3)) return -UK_EFAULT;
                memcpy(&cap, k->mem + a2, 4);
                { uk_sock *acc = &k->socks[ao];
                  uk_sock *peer = uk_sock_peer(k, acc);
                  uint32_t len = uk_sock_addr_write(
                      k, a1, cap, peer && peer->bound ? peer->path : "",
                      peer && peer->bound ? peer->abstract : 2);
                  memcpy(k->mem + a2, &len, 4); }
            }
            (void)i;
            uk_sock_hook(k, s->type, "accept", "accept");
            return fd;
        }
        if (k->fds[a0].flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 9; k->block_req.obj = k->fds[a0].obj;
        k->block_req.timeout_ms = s->rcvtimeo_ms;
        return -UK_EAGAIN;
    }
    case 204: case 205: { /* getsockname / getpeername */
        uk_sock *s;
        uint32_t cap, len;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (uk_mem_check(k, a2, 4, 3)) return -UK_EFAULT;
        memcpy(&cap, k->mem + a2, 4);
        if (s->family == UK_AF_NETLINK) {
            if (nr == 204)
                len = uk_nl_addr_write(k, a1, cap,
                                       s->bound ? s->nl_pid : 0,
                                       s->nl_groups);
            else {
                if (!s->connected) return -UK_ENOTCONN;
                len = uk_nl_addr_write(k, a1, cap, 0, 0); /* 内核端 */
            }
            memcpy(k->mem + a2, &len, 4);
            return 0;
        }
        if (s->hostfd >= 0) {
            struct sockaddr_storage sa; socklen_t sl = sizeof(sa);
            int r = nr == 204
                ? getsockname(s->hostfd, (struct sockaddr *)&sa, &sl)
                : getpeername(s->hostfd, (struct sockaddr *)&sa, &sl);
            if (r) return uk_host_err();
            len = uk_host_addr_write(k, a1, cap, &sa, sl);
            memcpy(k->mem + a2, &len, 4);
            return 0;
        }
        if (nr == 204)
            len = uk_sock_addr_write(k, a1, cap,
                                     s->bound ? s->path : "",
                                     s->bound ? s->abstract : 2);
        else {
            uk_sock *peer = uk_sock_peer(k, s);
            if (!s->connected) return -UK_ENOTCONN;
            len = uk_sock_addr_write(
                k, a1, cap, peer && peer->bound ? peer->path : "",
                peer && peer->bound ? peer->abstract : 2);
        }
        memcpy(k->mem + a2, &len, 4);
        return 0;
    }
    case 206: { /* sendto(fd, buf, len, flags, addr, addrlen) */
        int has_dst = a4 != 0;
        uk_sock *hs;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (uk_mem_check(k, a1, a2, 1)) return -UK_EFAULT;
        hs = uk_sock_of(k, &k->fds[a0]);
        if (hs && hs->family == UK_AF_NETLINK) {
            if (has_dst) {
                uint32_t pid, groups;
                e = uk_nl_addr_parse(k, a4, a5, &pid, &groups);
                if (e) return e;
                if (pid != 0) return -UK_ECONNREFUSED;
            }
            return uk_sock_send_core(k, a0, k->mem + a1, a2, a3,
                                     NULL, 0, NULL, 0, 0);
        }
        if (hs && hs->hostfd >= 0) {
            struct sockaddr_storage sa; socklen_t sl = 0;
            ssize_t r;
            if (has_dst) {
                e = uk_host_addr_read(k, hs, a4, a5, &sa, &sl);
                if (e) return e;
                if (uk_dns_is_stub(&sa))
                    return uk_dns_stub_query(k, hs, k->mem + a1, a2);
            } else if (hs->peer_addrlen &&
                       uk_dns_is_stub((struct sockaddr_storage *)
                                      hs->peer_addr)) {
                return uk_dns_stub_query(k, hs, k->mem + a1, a2);
            }
            if (has_dst && hs->type == 2) {
                int32_t lr = uk_udp_loopback_deliver(k, hs, k->mem + a1,
                                                     a2, &sa);
                if (lr != -9999) return lr;
            }
            r = sendto(hs->hostfd, k->mem + a1, a2,
                       (a3 & 0x4000u ? MSG_NOSIGNAL : 0) |
                       ((k->fds[a0].flags & 0x800u) || (a3 & 0x40u)
                            ? MSG_DONTWAIT : 0),
                       has_dst ? (struct sockaddr *)&sa : NULL, sl);
            if (r < 0) {
                int32_t e2 = uk_host_err();
                /* BI1/BD1: shutdown 后/未连接 send 的 EPIPE 须投递
                 * guest SIGPIPE (MSG_NOSIGNAL 除外), 宿主已忽略
                 * SIGPIPE 不死亡, guest 按自身处置存活或退出。 */
                if (e2 == -UK_EPIPE && !(a3 & 0x4000u))
                    uk_sig_send(k, uk_cur_proc(k), 13);
                return uk_host_block(k, &k->fds[a0], hs, e2,
                                     hs->sndtimeo_ms);
            }
            return (int32_t)r;
        }
        if (has_dst) {
            e = uk_sock_addr_parse(k, a4, a5, path, sizeof(path),
                                   &abstract);
            if (e) return e;
            if (!abstract) uk_guest_hook_sock_path(k, path, "sendto");
        }
        return uk_sock_send_core(k, a0, k->mem + a1, a2, a3, NULL, 0,
                                 path, abstract, has_dst);
    }
    case 207: { /* recvfrom(fd, buf, len, flags, addr, addrlen*) */
        uint64_t iov[2] = { a1, a2 };
        char src[128]; int src_abs = 2;
        int32_t r;
        uk_sock *hs;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        hs = uk_sock_of(k, &k->fds[a0]);
        if (hs && hs->hostfd >= 0 && !hs->head) {
            struct sockaddr_storage sa; socklen_t sl = sizeof(sa);
            ssize_t hr;
            if (uk_mem_check(k, a1, a2, 2)) return -UK_EFAULT;
            hr = recvfrom(hs->hostfd, k->mem + a1, a2,
                          (a3 & 2u ? MSG_PEEK : 0) |
                          ((k->fds[a0].flags & 0x800u) || (a3 & 0x40u)
                               ? MSG_DONTWAIT : 0),
                          (struct sockaddr *)&sa, &sl);
            if (hr < 0)
                return uk_host_block(k, &k->fds[a0], hs, uk_host_err(),
                                     hs->rcvtimeo_ms);
            if (a4 && a5) {
                uint32_t cap, len;
                if (uk_mem_check(k, a5, 4, 3)) return -UK_EFAULT;
                memcpy(&cap, k->mem + a5, 4);
                len = uk_host_addr_write(k, a4, cap, &sa, sl);
                memcpy(k->mem + a5, &len, 4);
            }
            return (int32_t)hr;
        }
        r = uk_sock_recv_core(k, a0, iov, 1, a3, 0, 0, NULL, NULL,
                              src, &src_abs, NULL, NULL, NULL);
        if (r >= 0 && a4 && a5) {
            uint32_t cap, len;
            if (uk_mem_check(k, a5, 4, 3)) return -UK_EFAULT;
            memcpy(&cap, k->mem + a5, 4);
            if (hs && hs->family == UK_AF_NETLINK)
                len = uk_nl_addr_write(k, a4, cap, 0, 0); /* 内核源 */
            else if (src_abs == 3)
                len = uk_dns_addr_write(k, a4, cap);      /* stub 源 */
            else if (src_abs == 4)
                len = uk_inet_src_write(k, a4, cap, src); /* UDP loopback 源 */
            else
                len = uk_sock_addr_write(k, a4, cap, src, src_abs);
            memcpy(k->mem + a5, &len, 4);
        }
        return r;
    }
    case 211: { /* sendmsg(fd, msg, flags) */
        uk_msghdr m;
        uint64_t snap[2048]; /* IOV_MAX 1024 */
        uk_fd pass[8];
        int iovcnt, npass, has_dst = 0;
        uint8_t *data = NULL;
        uint32_t total = 0, pos = 0;
        int32_t r;
        int i;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        e = uk_msghdr_read(k, a1, &m);
        if (e) return e;
        if (getenv("UK_TRACE_SVC"))
            fprintf(stderr, "sendmsg fd=%u name=%llx namelen=%u iov=%llx iovlen=%llu ctrl=%llx ctrllen=%llu flags=%u\n",
                    a0, (unsigned long long)m.name, m.namelen,
                    (unsigned long long)m.iov, (unsigned long long)m.iovlen,
                    (unsigned long long)m.control,
                    (unsigned long long)m.controllen, a2);
        iovcnt = uk_iov_snapshot(k, m.iov, m.iovlen, snap, 1);
        if (iovcnt < 0) return iovcnt;
        if (m.name) {
            uk_sock *hs = uk_sock_of(k, &k->fds[a0]);
            if (hs && hs->family == UK_AF_NETLINK) {
                uint32_t pid, groups;
                e = uk_nl_addr_parse(k, (uint32_t)m.name, m.namelen,
                                     &pid, &groups);
                if (e) return e;
                if (pid != 0) return -UK_ECONNREFUSED;
                has_dst = 0;
                goto sendmsg_data;
            } else if (hs && hs->hostfd >= 0) {
                /* 显式目标 sendmsg: 拼数据后走 sendto 宿主路径 */
                struct sockaddr_storage sa; socklen_t sl;
                uint8_t *data2; uint32_t tot2 = 0, pos2 = 0; ssize_t hr;
                int j;
                e = uk_host_addr_read(k, hs, (uint32_t)m.name,
                                      m.namelen, &sa, &sl);
                if (e) return e;
                for (j = 0; j < iovcnt; j++) tot2 += (uint32_t)snap[j*2+1];
                data2 = (uint8_t *)malloc(tot2 ? tot2 : 1);
                if (!data2) return -UK_ENOMEM;
                for (j = 0; j < iovcnt; j++) {
                    uint32_t n2 = (uint32_t)snap[j*2+1];
                    if (n2) memcpy(data2 + pos2, k->mem + snap[j*2], n2);
                    pos2 += n2;
                }
                if (uk_dns_is_stub(&sa)) {     /* DNS stub 截获 */
                    int32_t qr = uk_dns_stub_query(k, hs, data2, tot2);
                    free(data2);
                    return qr;
                }
                if (hs->type == 2) { /* BI1: UDP sendmsg 显式目标
                                        同 sendto 走 guest loopback
                                        投递, 不落宿主 EPERM(-1) */
                    int32_t lr = uk_udp_loopback_deliver(
                        k, hs, data2, tot2, &sa);
                    if (lr != -9999) { free(data2); return lr; }
                }
                hr = sendto(hs->hostfd, data2, tot2,
                            (a2 & 0x4000u ? MSG_NOSIGNAL : 0) |
                            ((k->fds[a0].flags & 0x800u) || (a2 & 0x40u)
                                 ? MSG_DONTWAIT : 0),
                            (struct sockaddr *)&sa, sl);
                free(data2);
                if (hr < 0) {
                    int32_t e2 = uk_host_err();
                    if (e2 == -UK_EPIPE && !(a2 & 0x4000u))
                        uk_sig_send(k, uk_cur_proc(k), 13);
                    return uk_host_block(k, &k->fds[a0], hs,
                                         e2, hs->sndtimeo_ms);
                }
                return (int32_t)hr;
            }
            e = uk_sock_addr_parse(k, (uint32_t)m.name, m.namelen,
                                   path, sizeof(path), &abstract);
            if (e) return e;
            if (!abstract) uk_guest_hook_sock_path(k, path, "sendmsg");
            has_dst = 1;
        }
    sendmsg_data:
        npass = uk_cmsg_parse_rights(k, m.control, m.controllen, pass);
        if (npass < 0) return npass;
        for (i = 0; i < iovcnt; i++) total += (uint32_t)snap[i * 2 + 1];
        data = (uint8_t *)malloc(total ? total : 1);
        if (!data) { uk_pass_release(k, pass, npass); return -UK_ENOMEM; }
        for (i = 0; i < iovcnt; i++) {
            uint32_t n = (uint32_t)snap[i * 2 + 1];
            if (n) memcpy(data + pos, k->mem + snap[i * 2], n);
            pos += n;
        }
        r = uk_sock_send_core(k, a0, data, total, a2, pass, npass,
                              path, abstract, has_dst);
        free(data);
        if (r < 0) uk_pass_release(k, pass, npass);
        return r;
    }
    case 212: { /* recvmsg(fd, msg, flags) */
        uk_msghdr m;
        uint64_t snap[2048]; /* IOV_MAX 1024 */
        int iovcnt, msg_flags = 0;
        uint32_t ctrl_len = 0;
        char src[128]; int src_abs = 2;
        uint32_t spid = 0, suid = 0, sgid = 0;
        int32_t r;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        e = uk_msghdr_read(k, a1, &m);
        if (e) return e;
        iovcnt = uk_iov_snapshot(k, m.iov, m.iovlen, snap, 0);
        if (iovcnt < 0) return iovcnt;
        if (m.control && m.controllen &&
            (m.control > UK_MEM || m.controllen > UK_MEM - m.control ||
             uk_mem_check(k, (uint32_t)m.control,
                          (uint32_t)m.controllen, 2)))
            return -UK_EFAULT;
        r = uk_sock_recv_core(k, a0, snap, iovcnt, a2,
                              (uint32_t)m.control,
                              (uint32_t)m.controllen,
                              &ctrl_len, &msg_flags,
                              src, &src_abs, &spid, &suid, &sgid);
        if (r < 0) return r;
        /* SO_PASSCRED: 无 SCM_RIGHTS 时附 SCM_CREDENTIALS */
        { uk_sock *s = uk_sock_of(k, &k->fds[a0]);
          if (s && s->passcred && !ctrl_len && m.control &&
              m.controllen >= 16 + 12) {
              uint8_t cbuf[28];
              memset(cbuf, 0, sizeof(cbuf));
              uk_put64(cbuf, 0, 28);
              uk_put32(cbuf, 8, 1);
              uk_put32(cbuf, 12, 2);           /* SCM_CREDENTIALS */
              uk_put32(cbuf, 16, spid);
              uk_put32(cbuf, 20, suid);
              uk_put32(cbuf, 24, sgid);
              if (vm_write(k, (uint32_t)m.control, cbuf, 28))
                  return -UK_EFAULT;
              ctrl_len = 32;
          } }
        /* 写回 msghdr: namelen/controllen/flags */
        { uint8_t b[56];
          if (uk_mem_check(k, a1, 56, 3)) return -UK_EFAULT;
          memcpy(b, k->mem + a1, 56);
          if (m.name) {
              uk_sock *s2 = uk_sock_of(k, &k->fds[a0]);
              uint32_t len = s2 && s2->family == UK_AF_NETLINK
                  ? uk_nl_addr_write(k, (uint32_t)m.name, m.namelen, 0, 0)
                  : src_abs == 3
                  ? uk_dns_addr_write(k, (uint32_t)m.name, m.namelen)
                  : src_abs == 4
                  ? uk_inet_src_write(k, (uint32_t)m.name, m.namelen, src)
                  : uk_sock_addr_write(k, (uint32_t)m.name,
                                       m.namelen, src, src_abs);
              uk_put32(b, 8, len);
          }
          uk_put64(b, 40, ctrl_len);
          uk_put32(b, 48, (uint32_t)msg_flags);
          memcpy(k->mem + a1, b, 56); }
        return r;
    }
    case 269: case 243: { /* sendmmsg / recvmmsg(fd, mmsg, vlen, flags[,timeout]) */
        uint32_t done = 0, i;
        if (a2 > 64) return -UK_EINVAL;
        for (i = 0; i < a2; i++) {
            uint32_t maddr = a1 + i * 64;      /* mmsghdr 64 字节 */
            uint32_t save8 = k->reg[8], save1 = k->reg[1],
                     save2 = k->reg[2];
            int32_t r;
            k->reg[1] = maddr;
            k->reg[2] = a3 & ~0x100u;  /* MSG_WAITFORONE 不下传 */
            k->reg[8] = nr == 269 ? 211 : 212;
            r = uk_sock_sys(k, k->reg[8]);
            k->reg[8] = save8; k->reg[1] = save1; k->reg[2] = save2;
            if (r < 0) return done ? (int32_t)done : r;
            if (uk_mem_check(k, maddr + 56, 4, 2)) return -UK_EFAULT;
            { uint32_t v = (uint32_t)r;
              memcpy(k->mem + maddr + 56, &v, 4); }
            done++;
            if (nr == 243 && (a3 & 0x100u)) break; /* MSG_WAITFORONE 近似 */
        }
        return (int32_t)done;
    }
    case 210: { /* shutdown(fd, how) */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (a1 > 2) return -UK_EINVAL;
        if (s->hostfd >= 0) {
            if (shutdown(s->hostfd, (int)a1)) return uk_host_err();
            if (a1 == 0 || a1 == 2) s->shutdown_rd = 1;
            if (a1 == 1 || a1 == 2) s->shutdown_wr = 1;
            uk_service_waiters(k);
            return 0;
        }
        if (s->type == 1 && !s->connected && !s->listening)
            return -UK_ENOTCONN;
        if (a1 == 0 || a1 == 2) s->shutdown_rd = 1;
        if (a1 == 1 || a1 == 2) s->shutdown_wr = 1;
        uk_service_waiters(k);
        return 0;
    }
    case 208: case 209: { /* setsockopt / getsockopt */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (s->hostfd >= 0) {                  /* 全 level 透传宿主 */
            if (nr == 208) {
                if (a4 && uk_mem_check(k, a3, a4, 1)) return -UK_EFAULT;
                if (setsockopt(s->hostfd, (int)a1, (int)a2,
                               k->mem + a3, a4))
                    return uk_host_err();
                if (a1 == 1 && a2 == 20 && a4 >= 16) {
                    int64_t sec, usec;
                    memcpy(&sec, k->mem + a3, 8);
                    memcpy(&usec, k->mem + a3 + 8, 8);
                    s->rcvtimeo_ms = sec || usec
                        ? sec * 1000 + usec / 1000 : -1;
                }
                return 0;
            }
            { uint32_t cap; socklen_t sl;
              if (uk_mem_check(k, a4, 4, 3)) return -UK_EFAULT;
              memcpy(&cap, k->mem + a4, 4);
              if (cap && uk_mem_check(k, a3, cap, 2)) return -UK_EFAULT;
              sl = cap;
              if (getsockopt(s->hostfd, (int)a1, (int)a2,
                             k->mem + a3, &sl))
                  return uk_host_err();
              memcpy(k->mem + a4, &sl, 4);
              return 0; }
        }
        if (a1 == 270 && s->family == UK_AF_NETLINK) {
            /* SOL_NETLINK: 组播成员登记 (无通知投递, 只记组掩码),
             * 其余已知开关接受登记不假装生效面 */
            uint32_t v = 0, cap;
            if (nr == 208) {
                if (a4 >= 4) {
                    if (uk_mem_check(k, a3, 4, 1)) return -UK_EFAULT;
                    memcpy(&v, k->mem + a3, 4);
                }
                switch (a2) {
                case 1:                        /* ADD_MEMBERSHIP */
                    if (!v || v > 32) return -UK_EINVAL;
                    s->nl_groups |= 1u << (v - 1);
                    return 0;
                case 2:                        /* DROP_MEMBERSHIP */
                    if (!v || v > 32) return -UK_EINVAL;
                    s->nl_groups &= ~(1u << (v - 1));
                    return 0;
                case 3: case 4: case 5: case 8: case 10: case 11:
                case 12:                       /* PKTINFO/BCAST_ERR/
                                                * NO_ENOBUFS/NSID/CAP_ACK/
                                                * EXT_ACK/STRICT_CHK */
                    return 0;
                default: return -UK_ENOPROTOOPT;
                }
            }
            if (uk_mem_check(k, a4, 4, 3)) return -UK_EFAULT;
            memcpy(&cap, k->mem + a4, 4);
            switch (a2) {
            case 9: v = s->nl_groups; break;  /* LIST_MEMBERSHIPS 近似 */
            case 3: case 4: case 5: case 8: case 10: case 11: case 12:
                v = 0; break;
            default: return -UK_ENOPROTOOPT;
            }
            if (cap && vm_write(k, a3, (const uint8_t *)&v,
                                cap < 4 ? cap : 4))
                return -UK_EFAULT;
            { uint32_t outlen = 4; memcpy(k->mem + a4, &outlen, 4); }
            return 0;
        }
        if (a1 != 1) return -UK_ENOPROTOOPT;   /* 仅 SOL_SOCKET */
        if (nr == 208) {
            uint32_t v = 0;
            if (a4 >= 4) {
                if (uk_mem_check(k, a3, 4, 1)) return -UK_EFAULT;
                memcpy(&v, k->mem + a3, 4);
            }
            switch (a2) {
            case 2: s->reuseaddr = v != 0; return 0;      /* REUSEADDR */
            case 7: s->sndbuf = v < 4096 ? 4096 : v; return 0;
            case 8: s->rcvbuf = v < 4096 ? 4096 : v; return 0;
            case 9: case 10: case 12: return 0;  /* KEEPALIVE/DONTROUTE/BROADCAST 接受登记 */
            case 13: return 0;                    /* LINGER 接受登记 */
            case 16: s->passcred = v != 0; return 0;
            case 20: case 21: {                   /* RCVTIMEO/SNDTIMEO */
                int64_t sec, usec;
                if (a4 < 16 || uk_mem_check(k, a3, 16, 1))
                    return -UK_EFAULT;
                memcpy(&sec, k->mem + a3, 8);
                memcpy(&usec, k->mem + a3 + 8, 8);
                if (sec < 0 || usec < 0) return -UK_EINVAL;
                if (a2 == 20)
                    s->rcvtimeo_ms = sec || usec
                        ? sec * 1000 + usec / 1000 : -1;
                else
                    s->sndtimeo_ms = sec || usec
                        ? sec * 1000 + usec / 1000 : -1;
                return 0; }
            default: return -UK_ENOPROTOOPT;
            }
        } else {
            uint32_t cap, v = 0, outlen = 4;
            uint8_t buf[16];
            if (uk_mem_check(k, a4, 4, 3)) return -UK_EFAULT;
            memcpy(&cap, k->mem + a4, 4);
            memset(buf, 0, sizeof(buf));
            switch (a2) {
            case 2: v = (uint32_t)s->reuseaddr; break;
            case 3: v = (uint32_t)s->type; break;         /* SO_TYPE */
            case 4: v = (uint32_t)s->so_error;            /* SO_ERROR 取清 */
                    s->so_error = 0; break;
            case 7: v = s->sndbuf; break;
            case 8: v = s->rcvbuf; break;
            case 9: case 10: case 12: v = 0; break;
            case 16: v = (uint32_t)s->passcred; break;
            case 30: v = (uint32_t)s->listening; break;   /* SO_ACCEPTCONN */
            case 38: v = (uint32_t)s->protocol; break;    /* SO_PROTOCOL */
            case 39: v = (uint32_t)s->family; break;      /* SO_DOMAIN */
            case 17:                                      /* SO_PEERCRED */
                if (s->family == UK_AF_NETLINK) {
                    uk_put32(buf, 0, 0);                  /* 内核端 */
                    uk_put32(buf, 4, 0);
                    uk_put32(buf, 8, 0);
                } else {
                    uk_put32(buf, 0, s->peer_pid);
                    uk_put32(buf, 4, s->peer_uid);
                    uk_put32(buf, 8, s->peer_gid);
                }
                outlen = 12;
                goto write_opt;
            case 20: case 21: {
                int64_t ms = a2 == 20 ? s->rcvtimeo_ms : s->sndtimeo_ms;
                if (ms > 0) {
                    uk_put64(buf, 0, (uint64_t)(ms / 1000));
                    uk_put64(buf, 8, (uint64_t)((ms % 1000) * 1000));
                }
                outlen = 16;
                goto write_opt; }
            default: return -UK_ENOPROTOOPT;
            }
            uk_put32(buf, 0, v);
        write_opt:
            if (cap && vm_write(k, a3, buf, cap < outlen ? cap : outlen))
                return -UK_EFAULT;
            memcpy(k->mem + a4, &outlen, 4);
            return 0;
        }
    }
    case 19: { /* eventfd2(initval, flags) */
        int i, fd;
        if (a1 & ~0x80801u) return -UK_EINVAL; /* SEMAPHORE|NONBLOCK|CLOEXEC */
        for (i = 0; i < UK_NEVENTFD; i++)
            if (!k->eventfds[i].used) break;
        if (i == UK_NEVENTFD) return -UK_ENOSPC;
        fd = uk_alloc_fd(k);
        if (fd < 0) return -UK_ENOSPC;
        memset(&k->eventfds[i], 0, sizeof(uk_eventfd));
        k->eventfds[i].used = 1; k->eventfds[i].ref = 1;
        k->eventfds[i].counter = a0;
        k->eventfds[i].semaphore = !!(a1 & 1u);
        memset(&k->fds[fd], 0, sizeof(uk_fd));
        k->fds[fd].used = 1; k->fds[fd].kind = UK_FD_EVENTFD;
        k->fds[fd].obj = i;
        k->fds[fd].flags = 2u | (a1 & (0x800u | 0x80000u));
        k->fds[fd].ofd = -1;
        k->fds[fd].ctx = uk_label_for_path(k->pol, "/dev/eventfd");
        k->fds[fd].gen = ++k->fd_gen_ctr;
        return fd;
    }
    case 20: { /* epoll_create1(flags): guest fd 对应宿主 epoll 实例 */
        int i, fd;
        if (a0 & ~0x80000u) return -UK_EINVAL;
        for (i = 0; i < UK_NEPOLL; i++)
            if (!k->epolls[i].used) break;
        if (i == UK_NEPOLL) return -UK_ENOSPC;
        fd = uk_alloc_fd(k);
        if (fd < 0) return -UK_ENOSPC;
        memset(&k->epolls[i], 0, sizeof(uk_epoll));
        k->epolls[i].used = 1; k->epolls[i].ref = 1;
        k->epolls[i].hostfd = epoll_create1(EPOLL_CLOEXEC);
        /* 宿主 epoll 不可用时 hostfd=-1 回退扫描, guest 仍成功 */
        memset(&k->fds[fd], 0, sizeof(uk_fd));
        k->fds[fd].used = 1; k->fds[fd].kind = UK_FD_EPOLL;
        k->fds[fd].obj = i;
        k->fds[fd].flags = 2u | (a0 & 0x80000u);
        k->fds[fd].ofd = -1;
        k->fds[fd].ctx = uk_label_for_path(k->pol, "/dev/epoll");
        k->fds[fd].gen = ++k->fd_gen_ctr;
        return fd;
    }
    case 21: { /* epoll_ctl(epfd, op, fd, event*) */
        uk_epoll *ep;
        uint32_t events = 0;
        uint64_t data = 0;
        int found = -1;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_EPOLL) return -UK_EBADF;
        ep = &k->epolls[k->fds[a0].obj];
        if (!ep->used) return -UK_EBADF;
        if (a2 >= UK_NFD || !k->fds[a2].used) return -UK_EBADF;
        if (a2 == a0) return -UK_EINVAL;
        if (k->fds[a2].kind == UK_FD_EPOLL) return -UK_EINVAL;
        if (a1 != 2) {                         /* ADD/MOD 读 event */
            uint8_t b[16];
            if (uk_mem_check(k, a3, 16, 1)) return -UK_EFAULT;
            memcpy(b, k->mem + a3, 16);
            memcpy(&events, b, 4);
            memcpy(&data, b + 8, 8);          /* arm64 epoll_event 16B:
                                         events@0 data@8; packed12
                                         仅 __x86_64__ (linux/
                                         eventpoll.h EPOLL_PACKED),
                                         phase66 BH1 误套 x86 布局 */
        }
        found = uk_epoll_find_ent(ep, (int)a2, k->fds[a2].gen);
        if (a1 == 1) {                         /* EPOLL_CTL_ADD */
            uk_epoll_ent *en;
            if (found >= 0) return -UK_EEXIST;
            if (k->fds[a2].kind == UK_FD_FILE ||
                k->fds[a2].kind == UK_FD_HOSTFILE ||
                k->fds[a2].kind == UK_FD_DIR)
                return -UK_EPERM;              /* 普通文件不可 epoll */
            if (ep->n >= 64) return -UK_ENOSPC;
            en = &ep->ent[ep->n];
            memset(en, 0, sizeof(*en));
            en->fd = (int)a2;
            en->gen = k->fds[a2].gen;
            en->events = events;
            en->data = data;
            en->hostfd = -1; en->obj = -1;
            ep->n++;
            uk_epoll_ent_register(k, ep, ep->n - 1, 0);
            return 0;
        }
        if (a1 == 3) {                         /* EPOLL_CTL_MOD */
            if (found < 0) return -UK_ENOENT;
            ep->ent[found].events = events;
            ep->ent[found].data = data;
            ep->ent[found].disabled = 0;       /* ONESHOT 重武装 */
            if (!ep->ent[found].bridge)
                ep->ent[found].reported = 0;
            ep->ent[found].last_len = 0;
            ep->ent[found].last_rev = 0;
            ep->ent[found].last_gen = 0;
            uk_epoll_ent_register(k, ep, found, 1);
            return 0;
        }
        if (a1 == 2) {                         /* EPOLL_CTL_DEL */
            if (found < 0) return -UK_ENOENT;
            uk_epoll_ent_remove(k, ep, found);
            return 0;
        }
        return -UK_EINVAL;
    }
    case 22: case 441: { /* epoll_pwait / epoll_pwait2 */
        uk_epoll *ep;
        int64_t tmo_ms;
        int i, ready = 0;
        uint64_t saved_mask = 0;
        int have_mask = 0;
        int delivered_fd[64];
        uint32_t delivered_gen[64];
        int ndelivered = 0;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_EPOLL) return -UK_EBADF;
        ep = &k->epolls[k->fds[a0].obj];
        if (!ep->used) return -UK_EBADF;
        if ((int32_t)a2 <= 0 || a2 > 1024) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2 * 16u, 2)) return -UK_EFAULT;
        if (nr == 22) {
            tmo_ms = (int32_t)a3;
            if (a4) {                          /* sigmask */
                if (a5 != 8 || uk_mem_check(k, a4, 8, 1))
                    return -UK_EFAULT;
                memcpy(&saved_mask, k->mem + a4, 8);
                have_mask = 1;
            }
        } else {
            if (a3) {
                int64_t sec, nsec;
                if (uk_mem_check(k, a3, 16, 1)) return -UK_EFAULT;
                memcpy(&sec, k->mem + a3, 8);
                memcpy(&nsec, k->mem + a3 + 8, 8);
                if (sec < 0 || nsec < 0 || nsec >= 1000000000ll)
                    return -UK_EINVAL;
                tmo_ms = sec * 1000 + nsec / 1000000;
            } else tmo_ms = -1;
            if (a4) {
                if (a5 != 8 || uk_mem_check(k, a4, 8, 1))
                    return -UK_EFAULT;
                memcpy(&saved_mask, k->mem + a4, 8);
                have_mask = 1;
            }
        }
        /* sigmask 原子替换: 阻塞重放期间保持, 就绪/超时返回前恢复。
         * 进程级保存位防重放重复保存 (同 sigsuspend 模型)。 */
        if (have_mask && !p->poll_mask_active) {
            p->poll_saved_mask = p->blocked;
            p->poll_mask_active = 1;
            p->blocked = saved_mask & ~((1ull << 8) | (1ull << 18));
        }
        /* fd 已关条目摘除 (含宿主 DEL/桥关闭) */
        for (i = 0; i < ep->n; i++) {
            int tfd = ep->ent[i].fd;
            if (tfd < 0 || tfd >= UK_NFD || !k->fds[tfd].used ||
                k->fds[tfd].gen != ep->ent[i].gen) {
                uk_epoll_ent_remove(k, ep, i);
                i--;
            }
        }
        uk_epoll_refresh_bridges(k, ep);
        if (ep->hostfd >= 0) {
            /* 宿主 epoll 就绪预言机: maxevents 与 guest 一致,
             * ET/ONESHOT 未投递条目由宿主保留/禁用语义决定 */
            struct epoll_event hev[64];
            int hn = epoll_wait(ep->hostfd, hev,
                                (int)a2 > 64 ? 64 : (int)a2, 0);
            int j;
            if (hn < 0) hn = 0;                /* EINTR 等: 重放再查 */
            for (j = 0; j < hn && ready < (int)a2; j++) {
                int tfd = (int)(hev[j].data.u64 & 0xffffffffu);
                uint32_t tgen = (uint32_t)(hev[j].data.u64 >> 32);
                int idx = uk_epoll_find_ent(ep, tfd, tgen);
                uk_epoll_ent *en;
                uint32_t rev;
                if (idx < 0) continue;         /* 已摘除的宿主事件 */
                en = &ep->ent[idx];
                if (en->disabled) continue;    /* ONESHOT 已禁用 */
                if (en->bridge) {
                    rev = uk_poll_rev(k, &k->fds[tfd], NULL) &
                          (en->events | UK_EPOLLERR | UK_EPOLLHUP);
                } else {
                    uk_sock *s = uk_sock_of(k, &k->fds[tfd]);
                    rev = hev[j].events &
                          (en->events | UK_EPOLLERR | UK_EPOLLHUP);
                    if (s && s->head && (en->events & UK_EPOLLIN))
                        rev |= UK_EPOLLIN;     /* DNS stub 队列 */
                }
                if (!rev) continue;
                { uint8_t b[16];
                  memset(b, 0, sizeof(b));
                  uk_put32(b, 0, rev);
                  uk_put64(b, 8, en->data);
                  memcpy(k->mem + a1 + (uint32_t)ready * 16, b, 16); }
                if (en->events & UK_EPOLLONESHOT) en->disabled = 1;
                if (ndelivered < 64) {
                    delivered_fd[ndelivered] = tfd;
                    delivered_gen[ndelivered] = tgen;
                    ndelivered++;
                }
                ready++;
            }
        }
        /* 扫描合成: 未注册条目 + 已注册 socket 的 DNS stub 队列;
         * 宿主 epoll 不可用时全部条目走此路 (既有 poll 重放) */
        for (i = 0; i < ep->n && ready < (int)a2; i++) {
            uk_epoll_ent *en = &ep->ent[i];
            int j, dup = 0;
            if (en->bridge && ep->hostfd >= 0) continue;
            for (j = 0; j < ndelivered; j++)
                if (delivered_fd[j] == en->fd &&
                    delivered_gen[j] == en->gen) dup = 1;
            if (dup) continue;
            if (uk_epoll_scan_deliver(k, ep, i, a1, ready))
                ready++;
        }
        if (ready || tmo_ms == 0) {
            if (p->poll_mask_active) {
                p->blocked = p->poll_saved_mask;
                p->poll_mask_active = 0;
            }
            return ready;
        }
        k->block_req.kind = 5; k->block_req.obj = k->fds[a0].obj;
        k->block_req.poll_addr = 0; k->block_req.poll_nfds = 0;
        k->block_req.timeout_ms = tmo_ms;
        return -UK_EAGAIN;
    }
    default:
        return -UK_ENOSYS;
    }
}
