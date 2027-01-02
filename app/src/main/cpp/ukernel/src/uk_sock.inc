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
 * - dgram connect 后不做源过滤; MSG_ERRQUEUE/TRUNC 输入面
 *   phase47 建模 (见 recv 核心)。MSG_OOB mark 分离 phase21。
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
#ifndef UK_EOPNOTSUPP
#define UK_EOPNOTSUPP 95
#endif
#define UK_EPROTONOSUPPORT 93
#define UK_ESOCKTNOSUPPORT 94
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

/* phase28: NOTIFY_SOCKET 通知面 (init 线)。/run/systemd/notify
 * pathname 与 abstract @/run/systemd/notify 均为 init 拥有的
 * dgram 端点: sendto/sendmsg/write(connect 后) 数据报按
 * sd_notify 赋值行投递 uk_init.inc 的 uk_notify_socket_send
 * (归属/NotifyAccess 口径同 systemd-notify 命令面); guest
 * bind 该地址 EADDRINUSE, stream connect ECONNREFUSED。 */
static int32_t uk_notify_socket_send(uk_kernel *k,
                                     const uint8_t *data,
                                     uint32_t len,
                                     uk_fd *pass, int npass);
/* lk24: socket FASYNC 写就绪/对端关/listen 到达 (定义在后) */
static void uk_sock_owner_notify(uk_kernel *k, uk_sock *dst, int oob);
static void uk_hostfd_fasync_baseline(uk_kernel *k, uk_fd *f); /* lk41 */
static void uk_sock_drained(uk_kernel *k, uk_sock *s);
static uk_sock *uk_hostfd_peer(uk_kernel *k, uk_sock *s); /* lk25 */
static uk_sock *uk_hostfd_listener(uk_kernel *k,
    const struct sockaddr_storage *dst); /* lk25 */
static int uk_is_notify_addr(const char *path, int abstract) {
    if (!path) return 0;
    if (abstract == 0)
        return !strcmp(path, "/run/systemd/notify");
    if (abstract == 1)
        return !strcmp(path, "/run/systemd/notify") ||
               !strcmp(path, "run/systemd/notify");
    return 0;
}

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
        uk_binder_discard97(k, &seg->fds[i]); /* CVE phase97 */
        /* CVE phase104: 在途副本丢弃为隐藏条目末持有
         * 时同末关口径回收; 逐个清 used 防同段多副本
         * 互认持有漏回收。 */
        uk_tmpfile_reclaim103(k, &seg->fds[i]);
        uk_fd_obj_ref(k, &seg->fds[i], -1);
        uk_ofd_unref(k, seg->fds[i].ofd);
        seg->fds[i].used = 0;
    }
    free(seg->data);
    free(seg);
}
static void uk_sock_obj_free(uk_kernel *k, int idx) {
    uk_sock *s = &k->socks[idx];
    uk_sock *peer = uk_sock_peer(k, s);
    int i;
    if (peer) { peer->peer_closed = 1;
        /* lk24: 对端关发 FASYNC 给本端 owner (宿主实测) */
        uk_sock_owner_notify(k, peer, 0); }
    else if (s->hostfd >= 0) {
        /* lk25: hostfd 对端关同口径 (关 hostfd 前查对端) */
        uk_sock *hp = uk_hostfd_peer(k, s);
        if (hp) uk_sock_owner_notify(k, hp, 0);
    }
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
        /* SELinux 本体 phase3: sockcreate 落标 (未设=创建者域);
         * accept 侧对象在 accept/connect 点覆盖为监听标。 */
        uk_secore_create_label(k, p->se_sockcreate,
                               s->se_label, sizeof(s->se_label));
        s->rcvbuf = s->sndbuf = UK_SOCK_QCAP;
        s->rcvtimeo_ms = s->sndtimeo_ms = -1;
        return i;
    }
    return -1;
}
/* syscall_fail phase35: sibling 线程阻塞 unix connect 满队列
 * waiter 完成面。srv 已关/不再监听回 ECONNREFUSED (宿主实测
 * 监听关闭唤醒 111); 容量未释放继续等; 释放后在此完成
 * accept 侧对象分配+pending 入队并唤醒 connect 回 0。
 * connectto 钩子不补评 (服务上下文为 accept/relisten 调用
 * 者, 归属会误记; 只放行不变, 登记)。phase36: waiter
 * 持 client 引用, sibling 关 fd 不取消 connect。 */
/* syscall_fail phase36: 放 waiter 持的 client 引用 (入队面
 * uk_waiter_add 持); fd 已关时归零释放对象、对端置
 * peer_closed (accept 得 EOF)。非 203 waiter 无操作。 */
static void uk_sock_connect_waiter_ref_drop(uk_kernel *k, uk_waiter *w) {
    uk_sock *s;
    if (w->kind != 9 || w->options != 203) return;
    w->options = 0; /* 防完成/信号/重放摘除多面重复放 */
    if (w->obj < 0 || w->obj >= UK_NSOCK) return;
    s = &k->socks[w->obj];
    if (!s->used || s->gen != (uint32_t)w->iov[1][0]) return;
    if (--s->ref <= 0) uk_sock_obj_free(k, w->obj);
}
static void uk_sock_connect_waiter_service(uk_kernel *k, uk_waiter *w) {
    int si = (int)w->iov[0][0];
    uk_sock *srv, *s, *acc;
    uk_proc *wp;
    int ao, cap;
    if (w->obj < 0 || w->obj >= UK_NSOCK) return;
    s = &k->socks[w->obj];
    if (!s->used || s->gen != (uint32_t)w->iov[1][0] || s->connected)
        return;
    if (si < 0 || si >= UK_NSOCK || !k->socks[si].used ||
        k->socks[si].gen != (uint32_t)w->iov[0][1] ||
        !k->socks[si].listening) {
        w->used = 0;
        uk_wake_tid(k, w->tid, -UK_ECONNREFUSED, w->depth, w->pid);
        uk_sock_connect_waiter_ref_drop(k, w); /* phase36 */
        return;
    }
    srv = &k->socks[si];
    cap = srv->backlog + 1 > 16 ? 16 : srv->backlog + 1;
    if (srv->npending >= cap) return;
    if (srv->shutdown_rd) {
        /* syscall_fail phase39: shutdown(SHUT_RD/RDWR) 监听
         * 不唤醒阻塞 connect (宿主实测仍挂起), accept
         * 释放一格后回 ECONNREFUSED 不入队。 */
        w->used = 0;
        uk_wake_tid(k, w->tid, -UK_ECONNREFUSED, w->depth, w->pid);
        uk_sock_connect_waiter_ref_drop(k, w);
        return;
    }
    ao = uk_sock_alloc_obj(k, 1);
    if (ao < 0) return;               /* 对象表满继续等 */
    acc = &k->socks[ao];
    wp = uk_proc_find(k, w->pid);
    acc->connected = 1;
    acc->peer = w->obj; acc->peer_gen = s->gen;
    acc->peer_pid = w->pid;
    acc->peer_uid = wp ? wp->euid : 0;
    acc->peer_gid = wp ? wp->egid : 0;
    acc->owner_pid = srv->owner_pid;
    acc->owner_uid = srv->owner_uid;
    acc->owner_gid = srv->owner_gid;
    snprintf(acc->se_label, sizeof(acc->se_label), "%s", srv->se_label);
    snprintf(acc->path, sizeof(acc->path), "%s", srv->path);
    acc->abstract = srv->abstract; acc->bound = 1;
    acc->nll = srv->nll;
    memcpy(acc->ll_dom, srv->ll_dom, sizeof(acc->ll_dom));
    s->peer = ao; s->peer_gen = acc->gen;
    s->connected = 1; s->peer_closed = 0;
    s->peer_pid = srv->owner_pid;
    s->peer_uid = srv->owner_uid;
    s->peer_gid = srv->owner_gid;
    srv->pending[srv->npending] = ao;
    srv->pending_gen[srv->npending] = acc->gen;
    srv->npending++;
    uk_sock_owner_notify(k, srv, 0);
    w->used = 0;
    uk_wake_tid(k, w->tid, 0, w->depth, w->pid);
    uk_sock_connect_waiter_ref_drop(k, w); /* phase36 */
}

/* syscall_fail phase50: sibling kind9 服务面。旧面无分支:
 * 数据到达不唤醒 (join 死锁实测), RCVTIMEO/SNDTIMEO 交
 * 调度器虚拟 deadline 回 -ETIMEDOUT 且 WAITALL 部分数据
 * 不消费, 与主线程宿主重放末轮口径 (phase48/49) 分叉。
 * 现 waiter 快照 syscall (x0..x8/pc/sp/tpidr), poll 就绪
 * 或墙钟 deadline 到期时以 uk_sock_final_timeout 末轮
 * 口径重派发 inner (proc/mm/fd 上下文切换后恢复调用方),
 * 结果经 pend_wake 唤醒 sibling; 未就绪不派发防 FINDING
 * 重复与双消费。主线程 waiter 不入此面 (宿主重放自完成)。
 * 只放行不变。 */
static int uk_svc_thread_inner(void *opaque, uk_arm64_thread_ctx *ctx);
static __thread int uk_sock_waiter_servicing;
static void uk_sock_waiter_service(uk_kernel *k, uk_waiter *w) {
    uint32_t nr = (uint32_t)w->sx[8];
    int expired, ready = 0, final, still;
    uk_arm64_thread_ctx ev;
    uint32_t saved_pid, saved_tls_pid, saved_tls_tid;
    int saved_final, i;
    char saved_block[sizeof(k->block_req)];
    if (uk_sock_waiter_servicing) return; /* 重派发内服务防递归 */
    /* syscall_fail phase51: sibling flock(32)/F_SETLKW 与
     * F_OFD_SETLKW(25 cmd7/38) 同 kind9 阻塞, 旧白名单外
     * 无服务分支, 锁释放永不唤醒 (join 死锁实测)。锁面
     * 无 poll 就绪形: 直接重派发由冲突检查裁定, 仍冲突
     * 回 -EAGAIN+kind9 继续等 (still 面), 释放后真获取
     * 回 0 唤醒; 重派发无钩子副作用, POSIX 等待边登记
     * 按 waiter pid 幂等。只放行不变。 */
    { int lock_face = nr == 32 ||
          (nr == 25 && (w->sx[1] == 7 || w->sx[1] == 38));
      /* syscall_fail phase52: sibling io_uring_enter(426)
       * GETEVENTS 同 kind9 阻塞 (timeout=-1), 旧白名单外
       * CQE 到达永不唤醒 (join 死锁实测)。就绪面走
       * uk_poll_rev: uring fd CQ 非空报 POLLIN (phase52
       * 分发补 kind21-26 后), 重派发由 min_complete
       * 裁定: 不足回 -EAGAIN+kind9 继续等 (still 面),
       * 足够回 submitted 唤醒。重派发钩子抑制见
       * ukx_uring_enter。只放行不变。 */
      if (!lock_face &&
          !(nr == 63 || nr == 64 || nr == 65 || nr == 66 ||
            nr == 202 || nr == 203 || nr == 206 || nr == 207 ||
            nr == 211 || nr == 212 || nr == 426)) return;
      if (lock_face) ready = 1;
      /* syscall_fail phase56: REGISTERED_RING(16) 的
       * GETEVENTS waiter, sx[0] 为注册 offset 非 fd,
       * poll 就绪面按 fd 查会误判; 同锁面直重派发由
       * min_complete 裁定 still/唤醒 (钩子已抑制)。 */
      if (nr == 426 && (w->sx[3] & 16)) ready = 1; }
    expired = w->deadline_ms >= 0 && uk_wall_ms() >= w->deadline_ms;
    if (!expired && !ready) {
        uk_proc *p = uk_proc_find(k, w->pid);
        uk_fd *tab = k->fds_owner == w->pid ? k->fds
                                            : (p ? p->fds : NULL);
        uint32_t fd = (uint32_t)w->sx[0];
        if (tab && fd < UK_NFD && tab[fd].used) {
            uint16_t rev = uk_poll_rev(k, &tab[fd], NULL);
            if (nr == 64 || nr == 66 || nr == 203 || nr == 206 ||
                nr == 211)
                ready = !!(rev & (4u | 0x08u | 0x10u));
            else
                ready = !!(rev & (1u | 0x02u | 0x08u | 0x10u |
                                  0x2000u));
        }
        if (!ready) return;
    }
    final = expired;
    memset(&ev, 0, sizeof(ev));
    memcpy(ev.x, w->sx, sizeof(w->sx));
    ev.pc = w->spc; ev.sp = w->ssp; ev.tpidr = w->stpidr;
    ev.tid = w->tid; ev.is_main = 0;
    ev.set_clear_child_tid = -1; ev.timeout_ns = -1;
    ev.nwake = 1; /* drain 跳过: pend_wake 不被伪 ctx 吞 */
    saved_pid = k->cur_pid;
    saved_tls_pid = uk_tls_pid; saved_tls_tid = uk_tls_tid;
    saved_final = uk_sock_final_timeout;
    memcpy(saved_block, &k->block_req, sizeof(saved_block));
    uk_sock_waiter_servicing = 1;
    uk_sock_final_timeout = final;
    uk_svc_thread_inner(k, &ev);
    uk_sock_final_timeout = saved_final;
    uk_sock_waiter_servicing = 0;
    still = !final && ev.result == -UK_EAGAIN &&
            k->block_req.kind == 9;
    /* syscall_fail phase53: GETEVENTS 原 submitted 存
     * waiter options (重派发 SQ 已消费 submitted=0):
     * still 面累加本轮提交, 唤醒面回值累加原提交数,
     * 不吞 enter(to_submit>0) 的提交计数。只放行。 */
    if (nr == 426 && still) w->options += k->block_req.options;
    else if (nr == 426 && ev.result >= 0)
        ev.result += (int32_t)w->options;
    /* 摘重派发新登记的同 tid kind9 waiter (原 waiter 保留
     * 或下方唤醒摘除), 防重复 waiter 双唤醒 */
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *d = &k->waiters[i];
        if (d != w && d->used && d->kind == 9 && d->tid == w->tid) {
            uk_sock_connect_waiter_ref_drop(k, d);
            d->used = 0;
        }
    }
    memcpy(&k->block_req, saved_block, sizeof(saved_block));
    uk_mm_switch(k, saved_pid);
    uk_proc_switch(k, saved_pid);
    uk_tls_pid = saved_tls_pid; uk_tls_tid = saved_tls_tid;
    if (still) return; /* 未就绪/ WAITALL 不足: 继续等 */
    /* phase55: io_uring EXT_ARG 临时 mask 唤醒前恢复;
     * EINTR 保留临时面至 handler 投递 (同 svc_thread) */
    if (nr == 426 && ev.result != -UK_EINTR) {
        uk_proc *p55 = uk_proc_find(k, w->pid);
        if (p55) uk_poll_mask_restore_tid(k, p55, w->tid); }
    w->used = 0;
    uk_wake_tid(k, w->tid, ev.result, w->depth, w->pid);
}
static int uk_sock_new_fd(uk_kernel *k, int obj, uint32_t flags) {
    /* phase7 file-max: socket 新建 fd 面同受系统级上限,
     * 且分配 OFD 计入计数 (真内核 struct file 计数);
     * -2 = ENFILE 与 -1 = fd 表满区分, 调用方映射。 */
    int fd;
    if (uk_file_max_reached(k)) return -2;
    fd = uk_alloc_fd(k);
    uk_fd *f;
    if (fd < 0) return -1;
    f = &k->fds[fd];
    memset(f, 0, sizeof(*f));
    f->used = 1; f->kind = UK_FD_SOCK; f->obj = obj;
    f->flags = 2u | (flags & (0x800u | 0x80000u));   /* RDWR|NONBLOCK|CLOEXEC */
    f->ofd = uk_ofd_new_host(k); /* phase7 file-max 计数 */
    f->ctx = uk_label_for_path(k->pol, "/dev/socket");
    f->gen = ++k->fd_gen_ctr;
    return fd;
}
static void uk_sock_hook_addr(uk_kernel *k, int family, int type,
                         const char *perm, const char *comm,
                         const char *label,
                         const struct sockaddr_storage *sa) {
    const char *pn[1], *cls;
    int inet = family == 2 || family == 10;
    uk_surface_decision("net_host", perm, comm);
    /* 网络面: 宿主 socket 透传允许则首选 HOST_DIRECT, 否则虚拟网络兜底 */
    uk_channel_arbitrate(UK_CD_NET,
                         UK_CH_BIT(UK_CH_HOST_DIRECT) |
                         UK_CH_BIT(UK_CH_VIRTUAL), "sock", perm);
    /* 本体 phase7: 类名按 family 分 (真内核 LSM 口径):
     * INET/6 stream=tcp_socket, dgram=udp_socket,
     * raw=rawip_socket; 此前恒 unix 类名, guest tcp/udp
     * 规则永不命中。INET connect 权限名 connect
     * (tcp/udp 类无 connectto)。本体 phase16: INET
     * stream connect 另评 name_connect (真内核
     * inet_stream_connect 目标端口类型; 本策略无
     * portcon, 目标同 socket 标签), UDP sendto/
     * recvfrom 对端面同接此钩子。只放行不变。 */
    cls = inet ? (type == 2 ? "udp_socket" :
                  type == 3 ? "rawip_socket" : "tcp_socket")
               : (type == 2 ? "unix_dgram_socket"
                            : "unix_stream_socket");
    if (inet && !strcmp(perm, "connectto")) perm = "connect";
    pn[0] = perm;
    /* 本体 phase6: 评估目标 = socket 对象标签 (sockcreate
     * 落标/创建者域/accept 继承监听标), 不再恒当前域。
     * phase29: connectto guest 面抑制维持 (对端 well-known
     * 路径面 uk_guest_hook_sock_path 已评估, 防双记;
     * android 面目标为对端 srv 标签)。INET connect 无
     * well-known 路径面, guest 面不抑制。 */
    k->guest_hook_skip = !inet && !strcmp(perm, "connectto");
    uk_secore_obj_hook(k, label, cls, pn, 1, comm);
    k->guest_hook_skip = 0;
    /* 本体 phase18: portcon/nodecon 目标类型面。sa 为
     * INET bind/connect 地址时: stream connect
     * name_connect 命中 portcon 目标 = 端口类型上下文
     * (未命中维持 socket 标签回落 phase16 口径);
     * bind 命中评 name_bind/node_bind; sendto/recvfrom
     * (含 sendmsg 显式目标) 命中 nodecon 评 node 类
     * sendto/recvfrom (真内核 selinux_socket_sendmsg/
     * recvmsg 节点面; tcp/udp 类无 node_connect 权限,
     * 不虚构)。未命中不评估不伪造。
     * 只放行: 结果不变, would-deny 只记 FINDING。 */
    if (inet && sa && (type == 1 || type == 2) &&
        (!strcmp(perm, "connect") || !strcmp(perm, "bind") ||
         !strcmp(perm, "sendto") || !strcmp(perm, "recvfrom"))) {
        const uint8_t *sb = (const uint8_t *)sa;
        uint32_t port = ((uint32_t)sb[2] << 8) | sb[3];
        const char *pl = uk_secore_portcon_label(
            k, type == 1 ? 6 : 17, port);
        const char *nl = uk_secore_nodecon_label(
            k, family, sb + (family == 2 ? 4 : 8));
        if (!strcmp(perm, "connect")) {
            if (type == 1) {
                pn[0] = "name_connect";
                uk_secore_obj_hook(k, pl ? pl : label, cls,
                                   pn, 1, comm);
            }
        } else if (!strcmp(perm, "sendto") ||
                   !strcmp(perm, "recvfrom")) {
            if (nl) {
                pn[0] = perm;
                uk_secore_obj_hook(k, nl, "node", pn, 1, comm);
            }
        } else {
            if (pl) {
                pn[0] = "name_bind";
                uk_secore_obj_hook(k, pl, cls, pn, 1, comm);
            }
            if (nl) {
                pn[0] = "node_bind";
                uk_secore_obj_hook(k, nl, cls, pn, 1, comm);
            }
        }
    } else if (inet && type == 1 && !strcmp(perm, "connect")) {
        pn[0] = "name_connect";
        uk_secore_obj_hook(k, label, cls, pn, 1, comm);
    }
}
static void uk_sock_hook(uk_kernel *k, int family, int type,
                         const char *perm, const char *comm,
                         const char *label) {
    uk_sock_hook_addr(k, family, type, perm, comm, label, NULL);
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
    if (!addr) return -UK_EINVAL;
    /* phase20 宿主逐形: 坏指针先 EFAULT (namelen=1 亦然),
     * 长度/家族后 EINVAL (bind/connect/sendto/sendmsg 同)。 */
    if (addrlen && uk_mem_check(k, addr,
                                 addrlen > 110 ? 110 : addrlen, 1))
        return -UK_EFAULT;
    if (addrlen < 2 || addrlen > 110) return -UK_EINVAL;
    memcpy(&fam, k->mem + addr, 2);
    if (fam != 1) return -UK_EINVAL;                /* AF_UNIX=1 */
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
/* 组 sockaddr_un 到 buf (>=112), 返回实际长度。 */
static uint32_t uk_sock_addr_buf(uint8_t *buf, const char *path,
                                 int abstract) {
    uint32_t len;
    memset(buf, 0, 112);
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
    return len;
}
static uk_sock *uk_sock_find_bound(uk_kernel *k, const char *path,
                                   int abstract) {
    int i;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        if (s->used && s->bound && !s->detached &&
            s->abstract == abstract &&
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

/* linux_kernel phase21: OOB mark 辅助。urgent 字节以 oob 段
 * 入队, mark_off 为其前普通字节数; 旧 urgent 转普通即清段
 * oob 标志 (字节留在原位)。 */
static uk_sockseg *uk_sock_oob_seg(uk_sock *s) {
    uk_sockseg *g;
    for (g = s->head; g; g = g->next) if (g->oob) return g;
    return NULL;
}
static void uk_sock_seg_unlink(uk_kernel *k, uk_sock *s,
                               uk_sockseg *seg) {
    uk_sockseg **pp = &s->head;
    while (*pp && *pp != seg) pp = &(*pp)->next;
    if (!*pp) return;
    *pp = seg->next;
    if (s->tail == seg) {
        s->tail = NULL;
        for (seg = s->head; seg; seg = seg->next) s->tail = seg;
    }
    (void)k;
}
static void uk_sock_oob_discard(uk_kernel *k, uk_sock *s) {
    uk_sockseg *g = uk_sock_oob_seg(s);
    if (!g) return;
    uk_sock_seg_unlink(k, s, g);
    s->qbytes -= g->len - g->off;
    uk_sock_seg_free(k, g);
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
static uint32_t uk_dns_addr_buf(uint8_t *buf) {
    memset(buf, 0, 16);
    buf[0] = 2;                                /* AF_INET */
    buf[2] = 0; buf[3] = 53;                   /* port 网络序 */
    buf[4] = 127; buf[7] = 53;
    return 16;
}

/* 本体 phase21: IPv6 源地址编码 src_abstract=5,
 * src_path="<32 hex addr>:<port>:<flowinfo>:<scope>"
 * (sockaddr_in6 全字段无损, 队列段/宿主捕获共用)。
 * 此前 IPv6 源无格式: 宿主 recvmsg 写回空名、node
 * recvfrom 无源评估, UDP ::1 无队列投递。只放行。 */
static void uk_inet6_src_encode(char *out, size_t cap,
                                const uint8_t *sb) {
    int i; char *w = out;
    for (i = 0; i < 16 && (size_t)(w - out) + 3 < cap; i++)
        w += snprintf(w, cap - (size_t)(w - out), "%02x", sb[8 + i]);
    snprintf(w, cap - (size_t)(w - out), ":%u:%u:%u",
             ((unsigned)sb[2] << 8) | sb[3],
             ((unsigned)sb[4] << 24) | ((unsigned)sb[5] << 16) |
             ((unsigned)sb[6] << 8) | sb[7],
             ((unsigned)sb[27] << 24) | ((unsigned)sb[26] << 16) |
             ((unsigned)sb[25] << 8) | sb[24]);
}
static int uk_inet6_src_parse(const char *src, uint8_t *sb) {
    unsigned port, flow, scope; int i, n = 0;
    if (!src || strlen(src) < 35) return -1;
    for (i = 0; i < 16; i++) {
        unsigned v;
        if (sscanf(src + i * 2, "%2x", &v) != 1) return -1;
        sb[8 + i] = (uint8_t)v;
    }
    if (sscanf(src + 32, ":%u:%u:%u%n", &port, &flow, &scope,
               &n) != 3 || src[32 + n] || port >= 65536)
        return -1;
    sb[0] = 10; sb[1] = 0;
    sb[2] = (uint8_t)(port >> 8); sb[3] = (uint8_t)port;
    sb[4] = (uint8_t)(flow >> 24); sb[5] = (uint8_t)(flow >> 16);
    sb[6] = (uint8_t)(flow >> 8); sb[7] = (uint8_t)flow;
    sb[24] = (uint8_t)scope; sb[25] = (uint8_t)(scope >> 8);
    sb[26] = (uint8_t)(scope >> 16); sb[27] = (uint8_t)(scope >> 24);
    return 0;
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
    uint16_t dport; int i, v6 = dst->ss_family == 10;
    if (dst->ss_family != 2 && !v6) return -9999;
    if (!v6 && d[4] != 127) return -9999;
    if (v6) {   /* phase21: ::1 队列投递同 v4 口径 */
        int j, loop = d[23] == 1;
        for (j = 8; j < 23; j++) if (d[j]) loop = 0;
        /* 本体 phase22: v4-mapped loopback
         * ::ffff:127.0.0.0/8 同为 guest 本机投递
         * (双栈程序常用形), 此前落宿主 sendto 在
         * 沙箱/App 策略下 EPERM, guest 内互通被宿主
         * 策略截断。bound 对端仍按 family10 同端口
         * 匹配。只放行。 */
        if (!loop && d[18] == 0xff && d[19] == 0xff &&
            d[20] == 127) {
            loop = 1;
            for (j = 8; j < 18; j++) if (d[j]) loop = 0;
        }
        if (!loop) return -9999;
    }
    dport = (uint16_t)((d[2] << 8) | d[3]);
    if (!dport) return -UK_EINVAL;
    /* 本体 phase23: 跨族 loopback 投递。同族优先一趟,
     * 跨族第二趟: mapped 目标可达 v4 bound 对端 (通配
     * 或嵌入地址精确), v4 目标可达双栈 v6 bound 对端
     * (通配 :: 或 ::ffff:目标精确; ::1 专绑不收 v4,
     * 同 Linux mapped 语义)。此前只同族匹配, 双栈
     * 程序一端 v4 一端 mapped 时 guest 内互通假
     * ECONNREFUSED。源地址按接收端族编码 (abs 4/5),
     * node recvfrom 评估随之同族。只放行。 */
    { int pass, mapped = v6 && d[18] == 0xff && d[19] == 0xff &&
          d[20] == 127;
      for (pass = 0; pass < 2; pass++)
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *t = &k->socks[i];
        struct sockaddr_storage la; socklen_t ll = sizeof(la);
        const uint8_t *lb = (const uint8_t *)&la;
        uint16_t lport; int cross;
        if (!t->used || t->type != 2 || t->hostfd < 0)
            continue;
        cross = t->family != dst->ss_family;
        if (cross != pass) continue;
        if (cross && !(mapped && t->family == 2) &&
            !(!v6 && t->family == 10)) continue;
        if (getsockname(t->hostfd, (struct sockaddr *)&la, &ll) != 0)
            continue;
        lport = (uint16_t)(lb[2] << 8 | lb[3]);
        if (lport != dport) continue;
        if (cross && mapped) {   /* v4 对端通配或精确 */
            if (!((!lb[4] && !lb[5] && !lb[6] && !lb[7]) ||
                  !memcmp(lb + 4, d + 20, 4))) continue;
        }
        if (cross && !v6) {      /* v6 对端 :: 或 mapped 精确 */
            int j, wild = 1, exact = lb[18] == 0xff &&
                lb[19] == 0xff && !memcmp(lb + 20, d + 4, 4);
            for (j = 8; j < 24; j++) if (lb[j]) wild = 0;
            if (exact) for (j = 8; j < 18; j++)
                if (lb[j]) exact = 0;
            if (!wild && !exact) continue;
        }
        { char src[96]; struct sockaddr_storage fa; socklen_t fl = sizeof(fa);
          const uint8_t *fb = (const uint8_t *)&fa;
          int have = from->hostfd >= 0 &&
              getsockname(from->hostfd, (struct sockaddr *)&fa, &fl) == 0 &&
              (fa.ss_family == 2 || fa.ss_family == 10) &&
              ((fb[2] << 8) | fb[3]);
          unsigned sport = have ? ((fb[2] << 8) | fb[3]) : 0;
          if (t->family == 10) {
              if (have && fa.ss_family == 10)
                  uk_inet6_src_encode(src, sizeof(src), fb);
              else if (have)   /* v4 源映射形 */
                  snprintf(src, sizeof(src),
                      "00000000000000000000ffff%02x%02x%02x%02x:%u:0:0",
                      fb[4] ? fb[4] : 127, fb[5], fb[6], fb[7], sport);
              else snprintf(src, sizeof(src), "%s",
                      mapped || !v6 ?
                      "00000000000000000000ffff7f000001:0:0:0" :
                      "00000000000000000000000000000001:0:0:0");
              if (uk_sock_enqueue(k, t, data, len, NULL, 0, src, 5))
                  return -UK_ENOBUFS;
          } else {
              if (have && fa.ss_family == 2)
                  snprintf(src, sizeof(src), "%u.%u.%u.%u:%u",
                           fb[4] ? fb[4] : 127, fb[5], fb[6], fb[7], sport);
              else if (have && fb[18] == 0xff && fb[19] == 0xff)
                  snprintf(src, sizeof(src), "%u.%u.%u.%u:%u",
                           fb[20] ? fb[20] : 127, fb[21], fb[22],
                           fb[23], sport);
              else
                  snprintf(src, sizeof(src), "127.0.0.1:%u", sport);
              if (uk_sock_enqueue(k, t, data, len, NULL, 0, src, 4))
                  return -UK_ENOBUFS;
          }
          /* lk25: UDP loopback 投递发 FASYNC 给接收 owner */
          if (len) uk_sock_owner_notify(k, t, 0);
          return (int32_t)len; }
    } }
    return -UK_ECONNREFUSED;
}
static uint32_t uk_inet_src_buf(uint8_t *buf, const char *src) {
    unsigned a=127,b=0,c=0,d=1,port=0;
    memset(buf, 0, 16);
    sscanf(src, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &port);
    buf[0] = 2; buf[2] = (uint8_t)(port >> 8); buf[3] = (uint8_t)port;
    buf[4] = (uint8_t)a; buf[5] = (uint8_t)b;
    buf[6] = (uint8_t)c; buf[7] = (uint8_t)d;
    return 16;
}
static uint32_t uk_inet6_src_buf(uint8_t *buf, const char *src) {
    memset(buf, 0, 28);
    buf[0] = 10;
    if (uk_inet6_src_parse(src, buf) != 0) {
        memset(buf, 0, 28); buf[0] = 10; buf[23] = 1;
    }
    return 28;
}
/* 本体 phase19: loopback 队列面 node recvfrom 源地址。
 * 队列段源以 src_abstract=4 + "a.b.c.d:port" 登记
 * (uk_udp_loopback_deliver), 此前 recvfrom/recvmsg
 * 队列面只评 udp_socket recvfrom, nodecon 节点类型
 * 未评估 (宿主 recvfrom 面 phase18 已带地址)。现源
 * 转 sockaddr_in 同 uk_sock_hook_addr 评估 node 类
 * recvfrom; 非 loopback 源/解析失败维持无地址评估,
 * 不伪造目标。只放行: 结果不变, would-deny 只记
 * FINDING granted=1, 有 allow 记录直通不记。 */
static void uk_sock_hook_recv_src(uk_kernel *k, uk_sock *hs,
                                  const char *comm,
                                  const char *src, int src_abs) {
    unsigned a, b, c, d, port;
    if (src_abs == 4 &&
        sscanf(src, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &port) == 5 &&
        a < 256 && b < 256 && c < 256 && d < 256 && port < 65536) {
        struct sockaddr_storage sa;
        uint8_t *sb = (uint8_t *)&sa;
        memset(&sa, 0, sizeof(sa));
        sb[0] = 2; sb[2] = (uint8_t)(port >> 8);
        sb[3] = (uint8_t)port;
        sb[4] = (uint8_t)a; sb[5] = (uint8_t)b;
        sb[6] = (uint8_t)c; sb[7] = (uint8_t)d;
        uk_sock_hook_addr(k, hs->family, hs->type, "recvfrom",
                          comm, hs->se_label, &sa);
    } else if (src_abs == 5) {   /* phase21: IPv6 源同评 */
        struct sockaddr_storage sa;
        memset(&sa, 0, sizeof(sa));
        if (uk_inet6_src_parse(src, (uint8_t *)&sa) == 0)
            uk_sock_hook_addr(k, hs->family, hs->type, "recvfrom",
                              comm, hs->se_label, &sa);
        else
            uk_sock_hook(k, hs->family, hs->type, "recvfrom",
                         comm, hs->se_label);
    } else {
        uk_sock_hook(k, hs->family, hs->type, "recvfrom",
                     comm, hs->se_label);
    }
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
/* linux_kernel phase16/17: move_addr_to_user 本体语义
 * (宿主实测钉版)。真内核先完成本体操作 (accept/recv/
 * getsockname 取址) 再 move_addr_to_user: addr 错误回
 * EFAULT/EINVAL 且本体结果已被消费 (accept 连接被吞、
 * recv 数据已入用户缓冲)。addrlen 为空/坏指针 EFAULT;
 * *addrlen<0 EINVAL (不动); cap==0 成功写回实际长度;
 * 本体坏指针 EFAULT 但实际长度仍写回。null_ok 面
 * (accept/recvfrom) addr==NULL 成功且 *addrlen 不动;
 * getsockname/getpeername addr==NULL 按坏本体判
 * (cap>0 EFAULT 写回长度, cap==0 成功)。返回 0/-errno。 */
static int uk_move_addr(uk_kernel *k, uint32_t a1, uint32_t a2,
                        const uint8_t *buf, uint32_t len, int null_ok) {
    int32_t cap;
    if (!a1 && null_ok) return 0;
    if (!a2 || uk_mem_check(k, a2, 4, 3)) return -UK_EFAULT;
    memcpy(&cap, k->mem + a2, 4);
    if (cap < 0) return -UK_EINVAL;
    if (cap && uk_copy_to_user_partial(k, a1, buf, /* CVE phase52 */
                        (uint32_t)cap < len ? (uint32_t)cap : len)) {
        uk_mem_direct_write70(k, a2, &len, 4); /* phase72 */
        return -UK_EFAULT;
    }
    uk_mem_direct_write70(k, a2, &len, 4); /* phase72 */
    return 0;
}
static int uk_accept_addr(uk_kernel *k, uint32_t a1, uint32_t a2,
                          const uint8_t *buf, uint32_t len) {
    return uk_move_addr(k, a1, a2, buf, len, 1);
}
/* 阻塞模拟: 宿主 EAGAIN 且 guest 阻塞 -> block_req 重放 */
static int32_t uk_host_block(uk_kernel *k, uk_fd *f, uk_sock *s,
                             int32_t r, int64_t timeo_ms) {
    if (r == -UK_EAGAIN && !(f->flags & 0x800u) &&
        !uk_sock_final_timeout) { /* phase48 超时末轮不重登记 */
        k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = f->obj;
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
static uint32_t uk_nl_addr_buf(uint8_t *buf, uint32_t pid,
                               uint32_t groups) {
    memset(buf, 0, 12);
    buf[0] = UK_AF_NETLINK;
    uk_put32(buf, 4, pid);
    uk_put32(buf, 8, groups);
    return 12;
}
/* recv 源地址组 buf (>=112): netlink 内核源 / DNS stub /
 * UDP loopback 源 / unix 源, 返回实际长度。 */
static uint32_t uk_src_addr_buf(uk_sock *hs, const char *src,
                                int src_abs, uint8_t *buf) {
    if (hs && hs->family == UK_AF_NETLINK)
        return uk_nl_addr_buf(buf, 0, 0);
    if (src_abs == 3) return uk_dns_addr_buf(buf);
    if (src_abs == 4) return uk_inet_src_buf(buf, src);
    if (src_abs == 5) return uk_inet6_src_buf(buf, src);
    return uk_sock_addr_buf(buf, src, src_abs);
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


/* lk22: F_SETOWN/F_GETOWN/F_SETSIG/F_GETSIG/F_SETOWN_EX/
 * F_GETOWN_EX + SIGURG/FASYNC 投递。宿主逐形: owner 归
 * open file description (dup 共享); F_SETOWN 正=pid 负=-pgrp
 * 0=清, 不存在 ESRCH; EX type 0=TID 1=PID 2=PGRP, 坏 type
 * EINVAL, pid0 清; F_SETSIG 0..64 (32/33 亦收), 越界 EINVAL,
 * 0=默认 SIGIO; OOB 到达恒 SIGURG (不随 F_SETSIG 变,
 * SO_OOBINLINE 开亦然, 无须 FASYNC); 普通数据仅 FASYNC
 * 开时发 F_SETSIG 或默认 SIGIO。只放行不变。 */
static int uk_owner_exists(uk_kernel *k, int type, int pid) {
    int i;
    if (!pid) return 1;
    for (i = 0; i < UK_NPROC; i++) {
        if (!k->procs[i].used || k->procs[i].state == 3) continue;
        if (type == 2) { if ((int)k->procs[i].pgid == pid) return 1; }
        else if ((int)k->procs[i].pid == pid) return 1;
    }
    { uk_proc *c = uk_cur_proc(k);
      if (c && ((type == 2 && (int)c->pgid == pid) ||
                (type != 2 && (int)c->pid == pid))) return 1; }
    return 0;
}
static int32_t uk_fcntl_owner(uk_kernel *k, uk_fd *f, int cmd,
                              uint32_t arg) {
    uk_ofd *o;
    if (f->ofd < 0 || f->ofd >= UK_NFD || !k->ofds[f->ofd].used)
        return -UK_EINVAL;      /* 无 OFD 面不冒充 owner */
    o = &k->ofds[f->ofd];
    switch (cmd) {
    case 9:                     /* F_GETOWN */
        if (!o->own_pid) return 0;
        return o->own_type == 2 ? -o->own_pid : o->own_pid;
    case 8: {                   /* F_SETOWN */
        int v = (int32_t)arg, type = v < 0 ? 2 : 1, pid = v < 0 ? -v : v;
        if (!uk_owner_exists(k, type, pid)) return -UK_ESRCH;
        o->own_type = type; o->own_pid = pid;
        if (pid) { uk_proc *cp = uk_cur_proc(k); /* lk23 设定者 cred */
            if (cp) { o->own_uid = cp->uid; o->own_euid = cp->euid; } }
        if (o->fasync) uk_hostfd_fasync_baseline(k, f); /* lk41 */
        return 0; }
    case 11: return o->own_sig; /* F_GETSIG */
    case 10:                    /* F_SETSIG */
        if ((int32_t)arg < 0 || (int32_t)arg > 64) return -UK_EINVAL;
        o->own_sig = (int32_t)arg; return 0;
    case 16: {                  /* F_GETOWN_EX */
        int32_t ex[2];
        if (uk_mem_check(k, arg, 8, 2)) return -UK_EFAULT;
        ex[0] = o->own_pid ? o->own_type : 0;
        ex[1] = o->own_pid;
        /* phase71: 直写回写零触标记 */
        uk_mem_direct_write70(k, arg, ex, 8); return 0; }
    case 15: {                  /* F_SETOWN_EX */
        int32_t ex[2];
        if (uk_mem_check(k, arg, 8, 1)) return -UK_EFAULT;
        memcpy(ex, k->mem + arg, 8);
        if (ex[0] < 0 || ex[0] > 2 || ex[1] < 0) return -UK_EINVAL;
        if (!uk_owner_exists(k, ex[0], ex[1])) return -UK_ESRCH;
        o->own_type = ex[0]; o->own_pid = ex[1];
        if (ex[1]) { uk_proc *cp = uk_cur_proc(k);
            if (cp) { o->own_uid = cp->uid; o->own_euid = cp->euid; } }
        if (o->fasync) uk_hostfd_fasync_baseline(k, f); /* lk41 */
        return 0; }
    case 17: {                  /* lk23 F_GETOWNER_UIDS */
        uint32_t u[2];
        if (!arg) return -UK_EINVAL;   /* 宿主: NULL EINVAL */
        if (uk_mem_check(k, arg, 8, 2)) return -UK_EFAULT;
        u[0] = o->own_uid; u[1] = o->own_euid;
        uk_mem_direct_write70(k, arg, u, 8); return 0; } /* phase71 */
    }
    return -UK_EINVAL;
}
/* lk41: hostfd 外部异步到达扫描面 (phase25 边界销账)。
 * 无宿主线程: 外部对端数据/connect 完成/对端关/写就绪
 * 排空在 poll 汇合点 (ppoll/pselect/epoll_pwait 入口 +
 * waiter 服务) 扫描全部 hostfd sock 就绪位上升沿发
 * FASYNC。基线在同步通知 (guest 发起事件已发, 防扫描
 * 重复)、FASYNC 开启/owner 设定 (宿主实测已可读开启
 * 不发, 防假发) 时刷新; 首次扫描只建基线。两次扫描间
 * 到达又排空回基线者漏发 (汇合点口径登记)。OUT 上升
 * 仅 conn_pending 完成/已连接写就绪排空发, 未连接不冒充。
 * PRI 上升发 SIGURG (oob 面不看 FASYNC)。只放行不变。 */
static int uk_hostfd_rev(uk_sock *s) {
    struct pollfd hp;
    int rev = 0;
    hp.fd = s->hostfd;
    hp.events = POLLIN | POLLOUT | POLLPRI | POLLRDHUP;
    hp.revents = 0;
    if (poll(&hp, 1, 0) > 0) {
        if (hp.revents & POLLIN) rev |= 1;
        if (hp.revents & POLLPRI) rev |= 2;
        if (hp.revents & POLLOUT) rev |= 4;
        if (hp.revents & POLLERR) rev |= 8;
        if (hp.revents & POLLHUP) rev |= 0x10;
        if (hp.revents & POLLRDHUP) rev |= 0x2000;
    }
    return rev;
}
static void uk_hostfd_baseline(uk_sock *s) {
    if (s && s->hostfd >= 0) {
        s->host_rev = uk_hostfd_rev(s);
        s->host_rev_init = 1;
    }
}
static void uk_hostfd_fasync_baseline(uk_kernel *k, uk_fd *f) {
    if (f && f->kind == UK_FD_SOCK)
        uk_hostfd_baseline(uk_sock_of(k, f));
}
static void uk_sock_owner_notify(uk_kernel *k, uk_sock *dst, int oob) {
    /* lk25: 独立 OFD 各发 (此前只取首个 OFD, 其余 owner
     * 静默漏发); dup/fork/SCM 共享同一 OFD 去重只发一次,
     * 同 pipe/pty 面 uk_fd_owner_notify 口径。oob=SIGURG
     * 不看 FASYNC (lk22), 其余须 FASYNC 开。只放行不变。 */
    int di = (int)(dst - k->socks), i, j, nseen = 0;
    int seen[64];
    uk_hostfd_baseline(dst); /* lk41: 同步已发, 扫描不重复 */
    for (i = -1; i < UK_NPROC; i++) {
        uk_fd *tab = i < 0 ? k->fds : k->procs[i].fds;
        if (i >= 0 && !k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++) {
            uk_fd *f = &tab[j];
            uk_ofd *o;
            int t, dup = 0, sig;
            if (!f->used || f->kind != UK_FD_SOCK || f->obj != di ||
                f->ofd < 0 || f->ofd >= UK_NFD ||
                !k->ofds[f->ofd].used) continue;
            for (t = 0; t < nseen; t++)
                if (seen[t] == f->ofd) dup = 1;
            if (dup) continue;
            if (nseen < 64) seen[nseen++] = f->ofd;
            o = &k->ofds[f->ofd];
            if (!o->own_pid) continue;
            if (!oob && !o->fasync) continue;
            sig = oob ? 23 : (o->own_sig ? o->own_sig : 29);
            if (o->own_type == 2)
                uk_sig_send_pgrp(k, (uint32_t)o->own_pid, sig);
            else { uk_proc *p = uk_proc_by_pid(k,
                                               (uint32_t)o->own_pid);
                   if (p) uk_sig_send(k, p, sig); }
        }
    }
}
static void uk_hostfd_async_scan(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        int rev, rising, fire = 0;
        if (!s->used || s->hostfd < 0) continue;
        rev = uk_hostfd_rev(s);
        if (!s->host_rev_init) {
            s->host_rev = rev; s->host_rev_init = 1;
            continue;
        }
        rising = rev & ~s->host_rev;
        s->host_rev = rev;
        if (!rising) continue;
        if (rising & (1 | 8 | 0x10 | 0x2000)) fire = 1;
        if ((rising & 4) && (s->conn_pending || s->connected))
            fire = 1;   /* connect 完成 / 写就绪排空 */
        if (rising & 2) uk_sock_owner_notify(k, s, 1);
        if (fire) uk_sock_owner_notify(k, s, 0);
    }
}
/* lk25: hostfd (AF_INET 转发) 对端 guest sock 查找。已连接
 * 双端同在 guest 时 local/peer 地址互换相等; 外部对端无
 * guest 对象回 NULL (异步到达 lk41 扫描面投递)。
 * 地址比较只比 family/port/addr 本体 (v4 8B/v6 28B)。 */
static int uk_hostfd_addr_eq(const struct sockaddr_storage *a,
                             const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family) return 0;
    if (a->ss_family == 2) return !memcmp(a, b, 8);
    if (a->ss_family == 10) return !memcmp(a, b, 28);
    return 0;
}
static uk_sock *uk_hostfd_peer(uk_kernel *k, uk_sock *s) {
    struct sockaddr_storage la, pa;
    socklen_t ll = sizeof(la), pl = sizeof(pa);
    int i;
    if (s->hostfd < 0) return NULL;
    if (getsockname(s->hostfd, (struct sockaddr *)&la, &ll) ||
        getpeername(s->hostfd, (struct sockaddr *)&pa, &pl))
        return NULL;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *t = &k->socks[i];
        struct sockaddr_storage tla, tpa;
        socklen_t tll = sizeof(tla), tpl = sizeof(tpa);
        if (!t->used || t == s || t->hostfd < 0) continue;
        if (getsockname(t->hostfd, (struct sockaddr *)&tla, &tll) ||
            getpeername(t->hostfd, (struct sockaddr *)&tpa, &tpl))
            continue;
        if (uk_hostfd_addr_eq(&tla, &pa) &&
            uk_hostfd_addr_eq(&tpa, &la)) return t;
    }
    return NULL;
}
/* lk25: connect 目标对应的 guest listening sock (同 family/
 * port, 本地通配或精确地址); 无回 NULL。 */
static uk_sock *uk_hostfd_listener(uk_kernel *k,
                                   const struct sockaddr_storage *dst) {
    const uint8_t *d = (const uint8_t *)dst;
    int i;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *t = &k->socks[i];
        struct sockaddr_storage la;
        socklen_t ll = sizeof(la);
        const uint8_t *lb = (const uint8_t *)&la;
        int wild = 1, j, alen;
        if (!t->used || !t->listening || t->hostfd < 0) continue;
        if (getsockname(t->hostfd, (struct sockaddr *)&la, &ll))
            continue;
        if (la.ss_family != dst->ss_family) continue;
        if (lb[2] != d[2] || lb[3] != d[3]) continue;
        alen = la.ss_family == 10 ? 16 : 4;
        for (j = 0; j < alen; j++)
            if (lb[4 + j]) wild = 0;
        if (wild || !memcmp(lb + 4, d + 4, (size_t)alen))
            return t;
    }
    return NULL;
}
/* lk24: 接收队列排空至空。宿主逐形: 仅写端曾写满尝试
 * (EAGAIN/短写/ENOBUFS 置 wr_full) 才发写就绪 FASYNC;
 * 小数据排空、精确填满无写满尝试排空、部分排空均不发;
 * 开启 FASYNC 不补发。只放行不变。 */
static void uk_sock_drained(uk_kernel *k, uk_sock *s) {
    uk_sock *peer;
    if (s->qbytes) return;
    peer = uk_sock_peer(k, s);
    if (peer && peer->wr_full) {
        peer->wr_full = 0;
        uk_sock_owner_notify(k, peer, 0);
    }
    if (s->wr_full && !peer) s->wr_full = 0;
}

/* ---- 发送 ---- */
/* stream/dgram 发送核心。dst_path 非空为 dgram 显式目标。
 * pass/npass: 已 +ref 的传递 fd (成功转移, 失败调用方回收)。 */
/* distro phase91: fd 指针面供 waiter 服务以等待进程 fd 表
 * 发送 (k->fds 为当前进程活表, sibling 目标 fd 不在其内)。 */
static int32_t uk_sock_send_core_fd(uk_kernel *k, uk_fd *f,
                                 const uint8_t *data, uint32_t len,
                                 uint32_t flags, uk_fd *pass, int npass,
                                 const char *dst_path, int dst_abstract,
                                 int has_dst) {
    uk_sock *s = uk_sock_of(k, f), *dst = NULL;
    int nonblock = (f->flags & 0x800u) || (flags & 0x40u); /* MSG_DONTWAIT */
    if (!s) return -UK_ENOTSOCK;
    if (s->family == UK_AF_NETLINK) {          /* 进程内回答 */
        if (npass) return -UK_EINVAL;
        if (flags & ~0xc040u) return -UK_EINVAL; /* MORE|NOSIGNAL|DONTWAIT (BQ1) */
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
                 (flags & 1u ? MSG_OOB : 0) | /* phase45 TCP OOB */
                 (flags & 0x4000u ? MSG_NOSIGNAL : 0) |
                 ((f->flags & 0x800u) || (flags & 0x40u) ? MSG_DONTWAIT : 0));
        if (r < 0) {
            int32_t e = uk_host_err();
            if (e == -UK_EPIPE && !(flags & 0x4000u))
                uk_sig_send(k, uk_cur_proc(k), 13);
            return uk_host_block(k, f, s, e, s->sndtimeo_ms);
        }
        if (r > 0) { /* lk25: hostfd 数据到达发对端 owner */
            uk_sock *hp = uk_hostfd_peer(k, s);
            if (hp) uk_sock_owner_notify(k, hp, !!(flags & 1u));
        }
        return (int32_t)r;
    }
    /* phase20 宿主逐形: flags 余位忽略成功 (此前 BQ1 白名单
     * EINVAL), 仅 MSG_OOB 非 stream EOPNOTSUPP。phase21:
     * stream OOB mark 分离 (见入队尾)。 */
    if ((flags & 1u) && s->type != 1) return -UK_EOPNOTSUPP;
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
        if (len > dst->rcvbuf) { len = dst->rcvbuf;
            s->wr_full = 1; }          /* lk24 写满尝试 */
        if (dst->qbytes + len > dst->rcvbuf) {
            uint32_t space = dst->rcvbuf > dst->qbytes
                                 ? dst->rcvbuf - dst->qbytes : 0;
            s->wr_full = 1;            /* lk24 写满尝试 */
            if (!space) {
                if (nonblock || uk_sock_final_timeout) /* phase49 SNDTIMEO 末轮不重登记 */
                    return -UK_EAGAIN;
                k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = f->obj;
                k->block_req.timeout_ms = s->sndtimeo_ms;
                return -UK_EAGAIN;
            }
            len = space;                       /* 短写 */
        }
    } else {                                   /* dgram */
        if (len > UK_SOCK_QCAP) return -UK_EMSGSIZE;
        if ((has_dst && uk_is_notify_addr(dst_path, dst_abstract)) ||
            (!has_dst && s->connected && s->notify_peer)) {
            /* syscall FAIL phase31: 已连接 abstract notify
             * 端点发送豁免 scoped 判 (真内核已连接 dgram
             * 同 stream 口径); 未连接显式投递仍判。 */
            if (has_dst && dst_abstract == 1 &&
                !(s->connected && s->notify_peer == 2)) {
                int le = uk_landlock_abstract_check(k, NULL);
                if (le) return le; /* phase28 scoped abstract */
            }
            /* phase28 NOTIFY_SOCKET: 数据报投递 init 通知面。
             * phase34: SCM_RIGHTS ancillary 所有权转 handler
             * (FDSTORE=1 真存/余者释放), 本层不再预释放。 */
            return uk_notify_socket_send(k, data, len,
                                         pass, npass);
        }
        if (s->type == 5) {
            /* phase43 seqpacket: 连接导向同 stream, 记录
             * 边界同 dgram; 已连接 sendto 忽略地址投对端,
             * 未连接 sendto/send ENOTCONN (宿主实测)。 */
            if (!s->connected) return -UK_ENOTCONN;
            dst = uk_sock_peer(k, s);
            if (!dst || s->peer_closed || dst->shutdown_rd) {
                if (!(flags & 0x4000u))
                    uk_sig_send(k, uk_cur_proc(k), 13);
                return -UK_EPIPE;
            }
        } else if (has_dst) {
            if (dst_abstract == 2) return -UK_EDESTADDRREQ;
            dst = uk_sock_find_bound(k, dst_path, dst_abstract);
            if (!dst) return -UK_ECONNREFUSED;
        } else if (s->connected) {
            dst = uk_sock_peer(k, s);
            if (!dst) return -UK_ECONNREFUSED;
        } else return -UK_EDESTADDRREQ;
        /* syscall FAIL phase31: 已连接 dgram 向同 peer
         * 发送 (无址或显式同址) 豁免 scoped 判, 真内核
         * hook_unix_may_send 已连接同 stream 口径;
         * 未连接显式 sendto 为隐式 connect 仍判, 已
         * 连接改投另一址仍判, 断开后恢复判。 */
        if (!(s->connected && dst == uk_sock_peer(k, s))) {
            int le = uk_landlock_abstract_check(k, dst);
            if (le) return le; /* phase28 scoped abstract */
        }
        /* syscall_fail phase40: dgram 目标 shutdown_rd 后
         * connect 仍成功 (connect 面不挡), 但 send/sendto
         * (含空报文) 回 EPIPE+SIGPIPE (宿主 AF_UNIX 实测,
         * 同 stream 对端 shutdown_rd 口径); 已排队报文
         * 不受影响照常 recv。 */
        if (dst->shutdown_rd) {
            if (!(flags & 0x4000u))          /* MSG_NOSIGNAL */
                uk_sig_send(k, uk_cur_proc(k), 13);
            return -UK_EPIPE;
        }
    }
    if ((flags & 1u) && s->type == 1 && !dst->oob_inline) {
        /* phase21 宿主逐形: 仅末字节 urgent, 前部普通 (SCM
         * rights 附普通部, 宿主实测); 旧 urgent 转普通;
         * len0 EOPNOTSUPP。队列空间已由 stream 分支截断
         * 保证两段均可入队。 */
        uk_sockseg *old, *g;
        uint32_t pre = 0;
        int rc;
        if (!len) return -UK_EOPNOTSUPP;
        old = uk_sock_oob_seg(dst);
        if (old) old->oob = 0;
        for (g = dst->head; g; g = g->next) pre += g->len - g->off;
        if (len > 1) {
            rc = uk_sock_enqueue(k, dst, data, len - 1, pass, npass,
                                 s->bound ? s->path : "",
                                 s->bound ? s->abstract : 2);
            if (rc) return rc;
            pass = NULL; npass = 0;
        }
        dst->mark_valid = 1;
        dst->mark_off = pre + (len - 1);
        rc = uk_sock_enqueue(k, dst, data + len - 1, 1, pass, npass,
                             s->bound ? s->path : "",
                             s->bound ? s->abstract : 2);
        if (rc) return rc;
        dst->tail->oob = 1;
        uk_sock_owner_notify(k, dst, 1);   /* lk22 SIGURG */
        return (int32_t)len;
    }
    if ((flags & 1u) && s->type == 1 && !len)
        return -UK_EOPNOTSUPP;   /* inline 面 len0 同宿主 */
    { int rc = uk_sock_enqueue(k, dst, data, len, pass, npass,
                               s->bound ? s->path : "",
                               s->bound ? s->abstract : 2);
      if (rc == -UK_ENOBUFS) {
          /* lk24: dgram 队列满宿主回 EAGAIN (非阻塞) /
           * 阻塞等待, 不回 ENOBUFS; 置写满待排空发 FASYNC */
          s->wr_full = 1;
          if (nonblock || uk_sock_final_timeout) /* phase49 */
              return -UK_EAGAIN;
          k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = f->obj;
          k->block_req.timeout_ms = s->sndtimeo_ms;
          return -UK_EAGAIN;
      }
      /* distro phase99: dgram 空报文是真报文, 到达通知
       * 同非空; stream len0 无字节不通知。 */
      if (!rc && (len || s->type == 2 || s->type == 5))
          uk_sock_owner_notify(k, dst, !!(flags & 1u));
      return rc ? rc : (int32_t)len; }
}

static int32_t uk_sock_send_core(uk_kernel *k, uint32_t fd,
                                 const uint8_t *data, uint32_t len,
                                 uint32_t flags, uk_fd *pass, int npass,
                                 const char *dst_path, int dst_abstract,
                                 int has_dst) {
    return uk_sock_send_core_fd(k, &k->fds[fd], data, len, flags,
                                pass, npass, dst_path, dst_abstract,
                                has_dst);
}

/* ---- 接收 ---- */
/* CVE phase56: SCM_RIGHTS control 跨页投递数按连续可写
 * 前缀计 (宿主实测: 前缀<20 全丢 controllen=0+CTRUNC
 * 前缀不动; 前缀 20/24 对 2/3 fd 投 1/2 个 cmsg_len
 * 随投递数、controllen 对齐、余 fd CTRUNC 丢弃);
 * 此前整段预检全有全无。只放行。 */
static uint32_t uk_rights_ctrl_fds(uk_kernel *k, uint32_t ctrl_addr,
                                   uint32_t nf) {
    uint32_t wr = 0, need = 16 + nf * 4;
    while (wr < need && !uk_mem_check(k, ctrl_addr + wr, 1, 2))
        wr++;
    return wr >= 20 ? (wr - 16) / 4 : 0;
}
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
    uk_sockseg *seg = NULL;
    int oob_recv = 0;                  /* phase21 */
    int seg_had_nfds = 0;              /* phase48 */
    uint32_t cap = 0, got, pos, rec_full = 0; /* phase47 */
    int i, nonblock = (f->flags & 0x800u) || (flags & 0x40u);
    if (ctrl_len_out) *ctrl_len_out = 0;
    if (msg_flags_out) *msg_flags_out = 0;
    if (!s) return -UK_ENOTSOCK;
    if (flags & ~0x40002163u /* phase47 +TRUNC|ERRQUEUE */) return -UK_EINVAL; /* phase46 +WAITALL */
    if (s->listening) return -UK_EINVAL;
    for (i = 0; i < iovcnt; i++) cap += (uint32_t)iov[i * 2 + 1];
    if (!cap) return 0;
    if ((flags & 1u) && s->type != 1)
        return -UK_EOPNOTSUPP;         /* phase21 dgram recv OOB */
    if (s->hostfd >= 0 && !s->head) {          /* AF_INET 转发 */
        struct iovec hiov[16]; struct msghdr hm;
        ssize_t r; int hi = iovcnt > 16 ? 16 : iovcnt;
        if (flags & ~0x40002163u /* phase47 +TRUNC|ERRQUEUE */) return -UK_EINVAL; /* phase46 */
        for (i = 0; i < hi; i++) {
            hiov[i].iov_base = k->mem + (uint32_t)iov[i * 2];
            hiov[i].iov_len = (size_t)iov[i * 2 + 1];
        }
        struct sockaddr_storage hsa;
        uint8_t ecbuf[2048];           /* phase47 ERRQUEUE cmsg */
        memset(&hm, 0, sizeof(hm));
        memset(&hsa, 0, sizeof(hsa));
        hm.msg_name = &hsa; hm.msg_namelen = sizeof(hsa);
        hm.msg_iov = hiov; hm.msg_iovlen = hi;
        if ((flags & 0x2000u) && ctrl_addr && ctrl_cap) {
            /* phase47: 仅 ERRQUEUE 带 control (sock_extended_err
             * 回传); 普通面不带, 防宿主 SCM_RIGHTS fd 号冒充
             * guest fd。无错误宿主回 EAGAIN 不消费数据。 */
            hm.msg_control = ecbuf;
            hm.msg_controllen = ctrl_cap < sizeof(ecbuf)
                                ? ctrl_cap : sizeof(ecbuf);
        }
        r = recvmsg(s->hostfd, &hm,
                    (flags & 1u ? MSG_OOB : 0) |
                    (flags & 2u ? MSG_PEEK : 0) |
                    (flags & 0x20u ? MSG_TRUNC : 0) | /* phase47 */
                    (flags & 0x100u ? MSG_WAITALL : 0) | /* phase46 */
                    (flags & 0x2000u ? MSG_ERRQUEUE : 0) | /* phase47 */
                    (nonblock ? MSG_DONTWAIT : 0));
        if (r < 0)
            return uk_host_block(k, f, s, uk_host_err(), s->rcvtimeo_ms);
        if (msg_flags_out && (hm.msg_flags & MSG_TRUNC))
            *msg_flags_out |= 0x20;
        if (msg_flags_out && (hm.msg_flags & MSG_OOB))
            *msg_flags_out |= 1;       /* phase21 */
        if (msg_flags_out && (hm.msg_flags & MSG_CTRUNC))
            *msg_flags_out |= 8;       /* phase47 */
        if (msg_flags_out && (hm.msg_flags & MSG_ERRQUEUE))
            *msg_flags_out |= 0x2000;  /* phase48 真错误面 */
        if ((flags & 0x2000u) && ctrl_addr && hm.msg_controllen) {
            /* CVE phase57: ERRQUEUE control 跨页按连续可写
             * 前缀部分写 (宿主实测: 前缀<48 controllen=0、
             * flags 只有 MSG_ERRQUEUE 无 MSG_CTRUNC、前缀
             * 字节逐段落入; 前缀>=48 controllen=48 全写)。
             * 旧面 vm_write 全有全无 + 额外 MSG_CTRUNC。
             * 只放行。 */
            uint32_t cl = hm.msg_controllen < ctrl_cap
                          ? (uint32_t)hm.msg_controllen : ctrl_cap;
            uint32_t wr = 0;
            while (wr < cl && !uk_mem_check(k, ctrl_addr + wr, 1, 2))
                wr++;
            if (wr && !vm_write(k, ctrl_addr, ecbuf, wr)
                && wr >= cl && ctrl_len_out)
                *ctrl_len_out = cl;
        }
        /* 本体 phase20: 宿主转发源地址捕获。此前
         * hm.msg_name 未填, recvmsg 对端 node recvfrom
         * 无源评估、msg_name 写回空名 (宿主 recvfrom
         * 面 phase18 已带地址)。现 IPv4 源以
         * src_abstract=4 + "a.b.c.d:port" 同 loopback
         * 队列口径回传, recvmsg 同 uk_sock_hook_recv_src
         * 评 node 类且 uk_inet_src_buf 写回真名;
         * phase21: IPv6 源 src_abstract=5 同口径。只放行。 */
        /* stream 面宿主 recvmsg 不填 msg_name
         * (namelen 回 0, 实测), 源 = 连接对端
         * peer_addr (connect 登记) 兜底。 */
        if (hm.msg_namelen < 8 && s->peer_addrlen >= 8) {
            memcpy(&hsa, s->peer_addr,
                   s->peer_addrlen < (int)sizeof(hsa) ?
                   (size_t)s->peer_addrlen : sizeof(hsa));
            hm.msg_namelen = (socklen_t)s->peer_addrlen;
        }
        if (src_out && hm.msg_namelen >= 8 &&
            ((uint8_t *)&hsa)[0] == 2) {
            const uint8_t *sb = (const uint8_t *)&hsa;
            snprintf(src_out, 128, "%u.%u.%u.%u:%u",
                     sb[4], sb[5], sb[6], sb[7],
                     ((unsigned)sb[2] << 8) | sb[3]);
            *src_abstract_out = 4;
        } else if (src_out && hm.msg_namelen >= 28 &&
                   ((uint8_t *)&hsa)[0] == 10) {
            uk_inet6_src_encode(src_out, 128,
                                (const uint8_t *)&hsa);
            *src_abstract_out = 5;
        }
        return (int32_t)r;
    }
    if (flags & 1u) {
        /* phase21: recv MSG_OOB 取 urgent 段 (任意位置),
         * 无 urgent EINVAL (宿主实测, 阻塞面同); 数据/
         * fd 投递/peek 共用下方段路径, mark 不随取走消失。 */
        seg = uk_sock_oob_seg(s);
        if (!seg) return -UK_EINVAL;
        oob_recv = 1;
        if (msg_flags_out) *msg_flags_out |= 1;
    }
    /* distro phase99: 空段丢弃仅 stream (不冒充 EOF);
     * dgram 空报文是真报文, recv 回 0 并消费该段 (宿主
     * 实测 write/send 0 字节均投递空报文), 旧面一律
     * 丢弃致空报文消失、后续 recv 误等下一报文。 */
    while (!oob_recv && s->type == 1 && s->head &&
           !s->head->len) {
        /* phase48: 空段带 fd 亦丢弃 (宿主实测 ancillary
         * 不投递、不唤醒; 此前保留致 recv 回 0+fd)。 */
        uk_sockseg *z = s->head; int j;
        for (j = 0; j < z->nfds; j++) {
            uk_binder_discard97(k, &z->fds[j]); /* CVE phase97 */
            uk_fd_obj_ref(k, &z->fds[j], -1);
            uk_ofd_unref(k, z->fds[j].ofd);
        }
        s->head = z->next;
        if (!s->head) s->tail = NULL;
        free(z->data); free(z);
    }
    if (!oob_recv && !(flags & 2u) && s->head && s->head->oob) {
        /* 普通 recv 跨 mark: urgent 丢弃后读 mark 后数据
         * (无数据则按空队列 EAGAIN/EOF, 宿主实测)。 */
        uk_sock_oob_discard(k, s);
        s->mark_valid = 0; s->mark_off = 0;
    }
    if (!oob_recv) seg = s->head;
    if (!oob_recv && (flags & 2u) && seg && seg->oob)
        seg = seg->next;               /* peek 跳过 urgent */
    if (!seg) {
        /* syscall_fail phase40: dgram shutdown_rd 空队列
         * recv 阻塞/EAGAIN 非 EOF (宿主实测超时); stream
         * 与 netlink 维持回 0。 */
        if (s->shutdown_rd &&
            (s->type == 1 || s->type == 5 ||
             s->family == UK_AF_NETLINK)) return 0;
        if ((s->type == 1 || s->type == 5) && s->connected &&
            uk_sock_peer_gone(k, s))
            return 0;                          /* EOF */
        if (!s->connected && (s->type == 1 || s->type == 5))
            return -UK_ENOTCONN;
        if (nonblock || uk_sock_final_timeout) /* phase48 */
            return -UK_EAGAIN;
        k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = f->obj;
        k->block_req.timeout_ms = s->rcvtimeo_ms;
        return -UK_EAGAIN;
    }
    if ((flags & 0x2000u) && (s->family == 2 || s->family == 10)) {
        /* phase47: inet 队列面无错误队列模型, ERRQUEUE 不
         * 消费数据回 EAGAIN (宿主无错误同形); unix 面宿主
         * 忽略该位按普通 recv (实测), 不在此拦。阻塞面
         * 登记 block_req 重放 (错误到达无模型, 超时口径
         * 同空队列)。 */
        if (!nonblock && !uk_sock_final_timeout) { /* phase48 */
            k->block_req.kind = 9; k->block_req.options = 0;
            k->block_req.obj = f->obj;
            k->block_req.timeout_ms = s->rcvtimeo_ms;
        }
        return -UK_EAGAIN;
    }
    {   /* phase47: 阻塞 WAITALL stream 预检总量: 不足 cap 且
         * 非 EOF/屏障时不消费登记重放 (宿主等满/EOF 才回);
         * 此前只消费一段部分回。fd 段/mark/oob 屏障短回。 */
        int waitall = (flags & 0x100u) && s->type == 1 && !oob_recv;
        if (waitall && !(flags & 2u) && !nonblock &&
            !uk_sock_final_timeout && /* phase48 到期部分回 */
            !s->shutdown_rd && !uk_sock_peer_gone(k, s)) {
            uk_sockseg *q; uint32_t avail = 0; int barrier = 0;
            for (q = seg; q; q = q->next) {
                if (q != seg && q->oob) {
                    barrier = 1; break;
                }
                avail += q->len - q->off;
                if (avail >= cap) break;
                /* phase48: fd 段非屏障入口而是累积终点
                 * (宿主实测 ab+cd(fd) cap4/10 回 abcd+fd,
                 * 其后 ef 不并入); 此前 fd 段前短回。 */
                if (q->nfds && q->len > q->off) {
                    barrier = 1; break;
                }
            }
            if (s->mark_valid && s->mark_off &&
                avail > s->mark_off) {
                avail = s->mark_off; barrier = 1;
            }
            if (avail < cap && !barrier) {
                k->block_req.kind = 9; k->block_req.options = 0;
                k->block_req.obj = f->obj;
                k->block_req.timeout_ms = s->rcvtimeo_ms;
                return -UK_EAGAIN;
            }
        }
    }
    got = seg->len - seg->off;
    seg_had_nfds = seg->nfds;          /* phase48 投递清零前捕获 */
    rec_full = got;                    /* phase47 TRUNC 全长 */
    if (got > cap) got = cap;
    if (!oob_recv && s->mark_valid && s->mark_off &&
        got > s->mark_off)
        got = s->mark_off;             /* phase21 停在 mark 前 */
    pos = 0;
    for (i = 0; i < iovcnt && pos < got; i++) {
        uint32_t base = (uint32_t)iov[i * 2];
        uint32_t n = (uint32_t)iov[i * 2 + 1];
        if (n > got - pos) n = got - pos;
        if (n && vm_write(k, base, seg->data + seg->off + pos, n)) {
            /* linux_kernel phase19: 坏 iov 时序宿主实测:
             * dgram/netlink 段消费、传递 fd 丢弃不投递
             * (ctrl 不动) 回 EFAULT; stream/PEEK 段保留
             * 重试完整。此前一律保留, dgram 可重读。 */
            if (!(flags & 2u) &&
                (s->type == 2 || s->type == 5 ||
                 s->family == UK_AF_NETLINK)) {
                int j;
                for (j = 0; j < seg->nfds; j++) {
                    uk_binder_discard97(k, &seg->fds[j]); /* CVE phase97 */
                    uk_tmpfile_reclaim103(k, &seg->fds[j]); /* CVE phase104 */
                    uk_fd_obj_ref(k, &seg->fds[j], -1);
                    uk_ofd_unref(k, seg->fds[j].ofd);
                    seg->fds[j].used = 0;
                }
                s->qbytes -= seg->len - seg->off;
                s->head = seg->next;
                if (!s->head) s->tail = NULL;
                free(seg->data);
                free(seg);
                uk_sock_drained(k, s); /* lk24 */
                uk_service_waiters(k);
            }
            return -UK_EFAULT;
        }
        pos += n;
    }
    if (src_out) {
        snprintf(src_out, 128, "%s", seg->src_path);
        *src_abstract_out = seg->src_abstract;
    }
    if (src_pid) *src_pid = seg->src_pid;
    if (src_uid) *src_uid = seg->src_uid;
    if (src_gid) *src_gid = seg->src_gid;
    /* 传递 fd 投递/丢弃。linux_kernel phase19 宿主逐形:
     * 坏 control 不 EFAULT: CTRUNC+controllen=0 成功消费
     * 丢弃; cap<20 (装不下 1 fd) 不写 hdr controllen=0;
     * controllen=min(cap,16+align(nf*4)) (cap20..23 回 cap);
     * MSG_PEEK 投递副本 (新 fd+ref, 段 fd 保留, 真 recv
     * 再投递), 此前 peek 不投递、坏 ctrl 前查 EFAULT。 */
    if (seg->nfds) {
        int delivered = 0, peek = !!(flags & 2u), j;
        uint32_t space_fds = (ctrl_addr && ctrl_cap >= 20)
                                 ? (ctrl_cap - 16) / 4 : 0;
        uint32_t nf = (uint32_t)seg->nfds;
        if (nf > space_fds) nf = space_fds;
        if (nf) nf = uk_rights_ctrl_fds(k, ctrl_addr, nf); /* CVE phase56 */
        if (nf) {
            uint8_t hdr[16];
            memset(hdr, 0, sizeof(hdr));
            uk_put64(hdr, 0, 16 + nf * 4);
            uk_put32(hdr, 8, 1);               /* SOL_SOCKET */
            uk_put32(hdr, 12, 1);              /* SCM_RIGHTS */
            vm_write(k, ctrl_addr, hdr, 16);
            for (j = 0; j < (int)nf; j++) {
                int nfd = uk_alloc_fd(k);
                uint32_t v;
                if (nfd < 0) break;
                k->fds[nfd] = seg->fds[j];
                uk_fd_link_times_clear(&k->fds[nfd]); /* rwd phase21 SCM 接收新条目 */
                if (peek) {                    /* 副本加引用 */
                    uk_fd_obj_ref(k, &k->fds[nfd], 1);
                    if (k->fds[nfd].ofd >= 0)
                        k->ofds[k->fds[nfd].ofd].ref++;
                }
                if (flags & 0x40000000u)       /* MSG_CMSG_CLOEXEC */
                    k->fds[nfd].flags |= 0x80000u;
                else
                    k->fds[nfd].flags &= ~0x80000u;
                /* CVE phase96: SCM 接收保留 description
                 * gen (同 open file description, 同 dup/
                 * fork 口径); 旧面盖新鲜 gen, gen 键登记
                 * (binder 条目/epoll 条目/fanotify evfd)
                 * 与接收号脱钩, 末关清理不命中、保活扫描
                 * 不认。段副本 gen=0 无身份才盖新。binder
                 * 条目按 gen 重绑到接收号。 */
                if (!k->fds[nfd].gen) {
                    k->fds[nfd].gen = ++k->fd_gen_ctr;
                    if (!k->fds[nfd].gen)
                        k->fds[nfd].gen = ++k->fd_gen_ctr;
                } else if (k->fds[nfd].kind == UK_FD_BINDER)
                    uk_binder_rebind_gen96(k, k->fds[nfd].dev,
                                           k->fds[nfd].gen, nfd);
                v = (uint32_t)nfd;
                vm_write(k, ctrl_addr + 16 + (uint32_t)j * 4,
                         (const uint8_t *)&v, 4);
                delivered++;
            }
            if (ctrl_len_out && delivered) {
                uint32_t cl = 16 + (((uint32_t)delivered * 4 + 7)
                                    & ~7u);
                *ctrl_len_out = ctrl_cap < cl ? ctrl_cap : cl;
            }
        }
        if (delivered < seg->nfds && msg_flags_out)
            *msg_flags_out |= 8;               /* MSG_CTRUNC */
        if (!peek) {
            /* 未投递的传递 fd 关闭 (Linux CTRUNC 语义) */
            for (j = delivered; j < seg->nfds; j++) {
                uk_binder_discard97(k, &seg->fds[j]); /* CVE phase97 */
                uk_tmpfile_reclaim103(k, &seg->fds[j]); /* CVE phase104 */
                uk_fd_obj_ref(k, &seg->fds[j], -1);
                uk_ofd_unref(k, seg->fds[j].ofd);
                seg->fds[j].used = 0;
            }
            seg->nfds = 0;
        }
    }
    if (flags & 2u) {                          /* MSG_PEEK: 不消费 */
        uint32_t full = seg->len - seg->off;
        if ((flags & 0x20u) && full > cap &&
            (s->type == 2 || s->type == 5 ||
             s->family == UK_AF_NETLINK)) {
            /* phase47: MSG_TRUNC 输入 dgram/seqpacket 回全长
             * +msg_flags TRUNC (宿主实测 peek 同形); stream
             * 忽略该位回 cap。 */
            if (msg_flags_out) *msg_flags_out |= 0x20;
            return (int32_t)full;
        }
        if ((flags & 0x100u) && s->type == 1 && !oob_recv &&
            got < cap && !seg->nfds &&
            !(s->mark_valid && s->mark_off)) {
            /* phase47: PEEK|WAITALL 跨段窥满 cap (宿主实测);
             * phase48 fd 段为累积终点: 窥入其字节并投递
             * fd 副本 (宿主实测), 其后段不并入; oob 停。 */
            uk_sockseg *q; uint32_t pos2 = got;
            int ii = 0; uint32_t ioff = 0;
            while (ii < iovcnt && ioff + (uint32_t)iov[ii * 2 + 1] <= pos2) {
                ioff += (uint32_t)iov[ii * 2 + 1]; ii++;
            }
            for (q = seg->next; q && pos2 < cap; q = q->next) {
                uint32_t qo = q->off; int qfds = q->nfds;
                if (q->oob) break;
                if (!q->len) continue; /* phase48 空段 fd 丢弃面同消费 */
                while (qo < q->len && pos2 < cap && ii < iovcnt) {
                    uint32_t base = (uint32_t)iov[ii * 2];
                    uint32_t room = (uint32_t)iov[ii * 2 + 1]
                                    - (pos2 - ioff);
                    uint32_t n = q->len - qo;
                    if (n > cap - pos2) n = cap - pos2;
                    if (n > room) n = room;
                    if (n && vm_write(k, base + (pos2 - ioff),
                                      q->data + qo, n))
                        return -UK_EFAULT;
                    qo += n; pos2 += n;
                    if (pos2 - ioff >= (uint32_t)iov[ii * 2 + 1]) {
                        ioff += (uint32_t)iov[ii * 2 + 1]; ii++;
                    }
                }
                if (qfds) { /* phase48 peek fd 副本投递 */
                    int delivered = 0, j;
                    uint32_t space_fds = (ctrl_addr && ctrl_cap >= 20)
                                             ? (ctrl_cap - 16) / 4 : 0;
                    uint32_t nf = (uint32_t)qfds;
                    if (nf > space_fds) nf = space_fds;
                    if (nf) nf = uk_rights_ctrl_fds(k, ctrl_addr, nf); /* CVE phase56 */
                    if (nf) {
                        uint8_t hdr[16];
                        memset(hdr, 0, sizeof(hdr));
                        uk_put64(hdr, 0, 16 + nf * 4);
                        uk_put32(hdr, 8, 1);
                        uk_put32(hdr, 12, 1);
                        vm_write(k, ctrl_addr, hdr, 16);
                        for (j = 0; j < (int)nf; j++) {
                            int nfd = uk_alloc_fd(k); uint32_t v;
                            if (nfd < 0) break;
                            k->fds[nfd] = q->fds[j];
                            uk_fd_obj_ref(k, &k->fds[nfd], 1);
                            if (k->fds[nfd].ofd >= 0)
                                k->ofds[k->fds[nfd].ofd].ref++;
                            if (flags & 0x40000000u)
                                k->fds[nfd].flags |= 0x80000u;
                            else
                                k->fds[nfd].flags &= ~0x80000u;
                            /* CVE phase96: peek 副本同保留
                             * description gen + binder 重绑。 */
                            if (!k->fds[nfd].gen) {
                                k->fds[nfd].gen = ++k->fd_gen_ctr;
                                if (!k->fds[nfd].gen)
                                    k->fds[nfd].gen = ++k->fd_gen_ctr;
                            } else if (k->fds[nfd].kind == UK_FD_BINDER)
                                uk_binder_rebind_gen96(
                                    k, k->fds[nfd].dev,
                                    k->fds[nfd].gen, nfd);
                            v = (uint32_t)nfd;
                            vm_write(k, ctrl_addr + 16 +
                                     (uint32_t)j * 4,
                                     (const uint8_t *)&v, 4);
                            delivered++;
                        }
                        if (ctrl_len_out && delivered) {
                            uint32_t cl = 16 + (((uint32_t)delivered
                                                 * 4 + 7) & ~7u);
                            *ctrl_len_out = ctrl_cap < cl ? ctrl_cap : cl;
                        }
                    }
                    if (delivered < qfds && msg_flags_out)
                        *msg_flags_out |= 8; /* MSG_CTRUNC */
                    break; /* fd 段尾为累积终点 */
                }
            }
            return (int32_t)pos2;
        }
        return (int32_t)got;
    }
    seg->off += got;
    s->qbytes -= got;
    if (!oob_recv && s->mark_valid) {
        /* phase21 mark 推进: 读到 mark 保持 atmark, 跨过
         * (mark 后数据) 清 mark 并丢弃未取 urgent。 */
        if (got < s->mark_off) s->mark_off -= got;
        else if (got == s->mark_off) s->mark_off = 0;
        else {
            s->mark_valid = 0; s->mark_off = 0;
            uk_sock_oob_discard(k, s);
        }
    }
    if (seg->off >= seg->len) {
        uk_sock_seg_unlink(k, s, seg);
        free(seg->data);
        free(seg);
    } else if (s->type == 2 || s->type == 5 ||
               s->family == UK_AF_NETLINK) {
        /* dgram/seqpacket/netlink 截断: 剩余丢弃 (记录语义) */
        if (msg_flags_out) *msg_flags_out |= 0x20;   /* MSG_TRUNC */
        s->qbytes -= seg->len - seg->off;
        s->head = seg->next;
        if (!s->head) s->tail = NULL;
        free(seg->data);
        free(seg);
    }
    uk_sock_drained(k, s);             /* lk24 写就绪 FASYNC */
    uk_service_waiters(k);
    if ((flags & 0x20u) && rec_full > cap &&
        (s->type == 2 || s->type == 5 ||
         s->family == UK_AF_NETLINK))
        return (int32_t)rec_full;      /* phase47 TRUNC 回全长 */
    if ((flags & 0x100u) && s->type == 1 && !oob_recv &&
        got < cap && s->head && !s->head->oob && !seg_had_nfds &&
        !(s->mark_valid && !s->mark_off)) {
        /* phase47: WAITALL 跨段累积 (预检已保证阻塞面总量
         * 足/EOF, 非阻塞部分回); 调整 iov 递归消费后续段。
         * phase48: 可递归入 fd 段 (ctrl 透传合并, fd 投递),
         * 消费 fd 段后停 (seg_had_nfds); oob/mark 停。 */
        uint64_t *adj = malloc(sizeof(uint64_t) * 2 *
                               (size_t)(iovcnt > 0 ? iovcnt : 1));
        if (adj) {
            int ai = 0, j; uint32_t skip = got; int32_t r2;
            for (j = 0; j < iovcnt; j++) {
                uint32_t ln = (uint32_t)iov[j * 2 + 1];
                if (skip >= ln) { skip -= ln; continue; }
                adj[ai * 2] = iov[j * 2] + skip;
                adj[ai * 2 + 1] = ln - skip;
                ai++; skip = 0;
            }
            { uint32_t cl2 = 0; int mf2 = 0;
              r2 = ai ? uk_sock_recv_core(k, fd, adj, ai, flags,
                                          ctrl_addr, ctrl_cap,
                                          &cl2, &mf2,
                                          NULL, NULL, NULL, NULL,
                                          NULL) : 0;
              if (r2 > 0) {
                  got += (uint32_t)r2;
                  if (cl2 && ctrl_len_out) *ctrl_len_out = cl2;
                  if (mf2 && msg_flags_out) *msg_flags_out |= mf2;
              } }
            free(adj);
        }
    }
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
            k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = f->obj;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        v = e->semaphore ? 1 : e->counter;
        /* SELinux phase90: 坏目标 EFAULT 不扣计数
         * (旧面先扣后写, 数据丢失)。只放行。 */
        if (vm_write(k, buf, (const uint8_t *)&v, 8))
            return -UK_EFAULT;
        e->counter -= v;
        return 8;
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
        if (v > 0xfffffffffffffffeull - e->counter) { /* syscall_fail phase118: 达上限 fe 成功同真内核, 旧 >=fe 阻塞/EAGAIN */
            if (f->flags & 0x800u) return -UK_EAGAIN;
            k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = f->obj;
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
    if (cmd == 0x8905u && s) {                 /* SIOCATMARK phase21 */
        if (s->type != 1) return -UK_EOPNOTSUPP;
        if (s->hostfd >= 0) {                  /* phase45 TCP mark */
            int hm = 0;
            if (ioctl(s->hostfd, SIOCATMARK, &hm))
                return uk_host_err();
            uk_put32(v, 0, hm ? 1u : 0u);
        } else
        uk_put32(v, 0, (s->mark_valid && !s->mark_off) ? 1u : 0u);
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
/* phase70: 合成 DRM fd 就绪 (epoll 条目面): 同 ppoll 口径
 * fence/syncobj signaled/lease 待投事件 POLLIN, lease 撤销/
 * syncobj 对象回收 POLLERR; 未知/已关回 -1 (条目摘除)。
 * events 只取 EPOLLIN 位参与判定, ERR/HUP 恒报。 */
static int uk_vgpu_epoll_rev(uk_kernel *k, int fd, uint32_t events) {
    int r;
    if (!k->vgpu || fd < 0) return -1;
    r = uk_vgpu_guest_fd_poll(k->vgpu, fd, events | 0x8u);
    return r < 0 ? -1 : r;
}
/* CVE phase91: epoll 条目保活解析。Linux interest 挂在
 * open file description 上, dup/fork 复制 fd 仍持同一
 * description, 条目须待全部 fd 关闭才摘除; 本模型 gen
 * 即 description 身份 (dup 整表复制 gen), 原 ADD 号已关
 * 时同 gen 存活 fd (dup 号) 即保活面。条目身份 fd 号不
 * 变 (MOD/DEL 仍按 ADD 号对账, dup 号 DEL 回 ENOENT 同
 * 内核 (fd,file) 键)。gen=0 条目无身份可扫, 只认原号
 * 存活, 防 gen0 误保活无关 fd。 */
static int uk_epoll_live_fd91(uk_kernel *k, const uk_epoll_ent *e) {
    int i;
    if (e->vgpu) return -1;
    if (e->fd >= 0 && e->fd < UK_NFD && k->fds[e->fd].used &&
        k->fds[e->fd].gen == e->gen) return e->fd;
    if (!e->gen) return -1;
    for (i = 0; i < UK_NFD; i++)
        if (k->fds[i].used && k->fds[i].gen == e->gen &&
            k->fds[i].kind != UK_FD_EPOLL) return i;
    return -1;
}
/* CVE phase95: epoll 跨进程持有者保活。fork 子继承目标
 * fd 同 gen 持同一 description 在其 proc fd 表内, 父关
 * ADD 号后父 wait 清理扫描旧面只扫当前表即摘条目, 子
 * 后续 wait 同样落空。解析扩到其他 proc fd 表 (跳僵尸
 * state=3 与当前 owner, 其活表即 k->fds 已由 phase91
 * 扫, 同 binder phase94 口径), 回持有者 fd 结构供就绪
 * 解析 (kind/obj/flags 随 description, 对象全局); 末一
 * 持有者关闭后无同 gen 存活, wait 清理照常摘除。条目
 * 身份 fd 号不变。gen=0 无身份不跨表认, 防误保活。 */
static uk_fd *uk_epoll_live_fd95(uk_kernel *k,
                                 const uk_epoll_ent *e) {
    int i, pi, lfd91 = uk_epoll_live_fd91(k, e);
    if (lfd91 >= 0) return &k->fds[lfd91];
    if (e->vgpu || !e->gen) return NULL;
    for (pi = 0; pi < UK_NPROC; pi++) {
        uk_proc *p = &k->procs[pi];
        if (!p->used || p->state == 3 ||
            p->pid == k->fds_owner) continue;
        for (i = 0; i < UK_NFD; i++)
            if (p->fds[i].used && p->fds[i].gen == e->gen &&
                p->fds[i].kind != UK_FD_EPOLL)
                return &p->fds[i];
    }
    /* CVE phase96: SCM 在途持有者。目标 fd 经 SCM_RIGHTS
     * 传递未接收时只在 socket 段队列内持有副本 (同
     * gen), 不在任何 proc 表内, 发送方关原号后 wait
     * 清理旧面摘条目。扫段队列回在途副本供就绪解析;
     * 接收安装后同 gen 入表, 末关照常摘除。 */
    { int si, j;
      for (si = 0; si < UK_NSOCK; si++) {
          uk_sockseg *seg;
          if (!k->socks[si].used) continue;
          for (seg = k->socks[si].head; seg; seg = seg->next)
              for (j = 0; j < seg->nfds; j++)
                  if (seg->fds[j].used &&
                      seg->fds[j].gen == e->gen &&
                      seg->fds[j].kind != UK_FD_EPOLL)
                      return &seg->fds[j];
      } }
    /* CVE phase98: fdstore 存活持有者。目标 fd 经
     * FDSTORE=1 存入服务 fdstore 后只在 store 内持有
     * 副本 (同 gen), 不在任何 proc 表/段队列内, 原号
     * 关闭后 wait 清理旧面摘条目。扫 store 回存副本
     * 供就绪解析; FDSTOREREMOVE 后无同 gen 存活,
     * 下一 wait 照常摘除。 */
    { uk_fd *h98 = uk_fdstore_holder98(k, e->gen, NULL, -1);
      if (h98) return h98; }
    /* CVE phase99: io_uring 注册槽存活持有者。目标 fd
     * 注册入槽后只在槽内持有副本 (同 gen), 不在任何
     * proc 表/段队列/fdstore 内, 原号关闭后 wait 清理
     * 旧面摘条目。扫注册槽回副本供就绪解析; 注销后
     * 无同 gen 存活, 下一 wait 照常摘除。 */
    { uk_fd *h99 = uk_uring_reg_holder99(k, e->gen, NULL, -1);
      if (h99) return h99; }
    /* CVE phase100: io_uring 武装槽存活持有者。目标
     * fd 武装入槽后只在槽内持有副本 (同 gen), 不在
     * 任何 proc 表/段队列/fdstore/注册槽内, 原号
     * 关闭后 wait 清理旧面摘条目。扫武装槽回副本
     * 供就绪解析; 解武装后无同 gen 存活, 下一
     * wait 照常摘除。 */
    return uk_uring_armed_holder100(k, e->gen, NULL, -1);
}
static uint16_t uk_poll_rev(uk_kernel *k, uk_fd *f, uint32_t *len_hint) {
    uint16_t rev = 0;
    if (len_hint) *len_hint = 0;
    switch (f->kind) {
    case UK_FD_PIPE: {
        uk_pipe *pp = &k->pipes[f->obj];
        if (len_hint) *len_hint = pp->len;
        if ((f->flags & 3) == 1)
            rev = pp->readers <= 0 ? 0x08 :
                  (pp->len < uk_pipe_cap(pp) ? 4 : 0); /* init-boot phase32 */
        else
            rev = pp->len ? 1 : (pp->writers <= 0 ? 0x11 : 0);
        break; }
    case UK_FD_PTY_SLAVE: {
        uk_tty *t = &k->ttys[f->obj];
        if (t->console) uk_console_feed(k);
        if (len_hint) *len_hint = t->in_len;
        /* distro phase112: out_stopped 期间 slave 不报
         * POLLOUT (宿主实测), 写零接受同源。phase114:
         * console 同口径去豁免。 */
        /* DIRECT-EXEC-INIT66: hungup slave 读 EOF/写 EIO,
         * poll=POLLIN|POLLHUP 无 POLLOUT (旧面只 POLLOUT)。 */
        rev = t->hungup65 ? 0x11 :
              (uint16_t)((t->in_len ? 1 : 0) |
                         (t->out_stopped ? 0 : 4) |
                         (t->master_open <= 0 ? 0x11 : 0));
        break; }
    case UK_FD_PTY_MASTER: {
        uk_tty *t = &k->ttys[f->obj];
        /* distro phase112: 已排队输出暂停期照常报
         * POLLIN (宿主实测), 暂停只挡 slave 新写。 */
        if (len_hint) *len_hint = t->out_len;
        /* DIRECT-EXEC-INIT66: packet 状态待投递报 POLLIN
         * (旧面只看 out_len); hungup 加 POLLHUP 且输入
         * 丢弃面去 POLLOUT。 */
        rev = (uint16_t)(((t->out_len ||
                           (t->packet && t->pkt_q66_len)) ? 1 : 0) |
                         (t->hungup65 ? 0x10 : 4) |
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
            hp.events = POLLIN | POLLOUT | POLLRDHUP | POLLPRI;
            hp.revents = 0;
            if (poll(&hp, 1, 0) > 0) {
                if (hp.revents & POLLIN) rev |= 1;
                if (hp.revents & POLLPRI) rev |= 0x02;
                if (hp.revents & POLLOUT) rev |= 4;
                if (hp.revents & POLLERR) rev |= 0x08;
                /* syscall_fail phase44: hostfd HUP 不加 POLLIN
                 * (TCP 监听 shutdown RD/未连接宿主 poll=20,
                 * 旧面误加 IN 回 21; 对端关闭宿主自带 IN) */
                if (hp.revents & POLLHUP) rev |= 0x10;
                if (hp.revents & POLLRDHUP) rev |= 0x2000 | 1;
            }
            if (s->listening && !(rev & 4)) rev &= ~4u;
            break;
        }
        if (len_hint) *len_hint = s->qbytes;
        if (s->so_error) rev |= 0x08;          /* POLLERR */
        if (s->listening) {
            /* phase39: shutdown_rd 监听 poll 回 POLLIN (宿主实测);
             * phase41: RD 另加 RDHUP, RDWR 另加 HUP
             * (events=IN|OUT|RDHUP 时 8193/8209, WR 单独 0)。 */
            if (s->npending || s->shutdown_rd) rev |= 1;
            if (s->shutdown_rd) rev |= 0x2000;
            if (s->shutdown_rd && s->shutdown_wr) rev |= 0x10;
        } else {
            uk_sock *peer = uk_sock_peer(k, s);
            /* phase43: dgram/seqpacket 空记录 qbytes=0 仍
             * POLLIN (宿主实测), 段存在即报 */
            if (s->qbytes || ((s->type == 2 || s->type == 5) &&
                              s->head)) rev |= 1;
            if (uk_sock_oob_seg(s)) rev |= 0x02;  /* POLLPRI phase21 */
            if ((s->type == 1 || s->type == 5) && s->connected &&
                (s->peer_closed || !peer || peer->shutdown_wr)) {
                rev |= 1 | 0x2000;             /* POLLIN|POLLRDHUP */
                /* phase41: HUP 只在对端关闭/RDWR 时 (排队
                 * 数据在亦然, 宿主 8213); 对端仅 WR 为
                 * 8197 无 HUP, 旧面空队列误加 HUP。 */
                if (s->peer_closed || !peer || peer->shutdown_rd)
                    rev |= 0x10;               /* POLLHUP */
            }
            /* phase41: 本端 shutdown_rd 回 IN|RDHUP
             * (stream/dgram 同, 宿主 8197), RDWR 另加
             * HUP (8213); 旧面只回 IN 且 HUP 只限 dgram。 */
            if (s->shutdown_rd) rev |= 1 | 0x2000;
            if (s->shutdown_rd && s->shutdown_wr) rev |= 0x10;
            /* syscall_fail phase40/41: dgram/stream poll
             * 宿主实测 POLLOUT 不因本端/对端 shutdown
             * 或对端关闭消失 (对端队列满才消失);
             * 未连接 stream 另加 HUP (20, RD 后 8213)。 */
            if (s->type == 1 || s->type == 5) {
                if (!peer || s->peer_closed ||
                    peer->qbytes < peer->rcvbuf) rev |= 4;
                if (!s->connected) rev |= 0x10;
            } else if (s->type == 2) {
                if (!s->connected || !peer ||
                    peer->qbytes < peer->rcvbuf) rev |= 4;
            } else if (!s->shutdown_wr && peer && !s->peer_closed &&
                !peer->shutdown_rd && peer->qbytes < peer->rcvbuf)
                rev |= 4;                      /* POLLOUT */
            if (s->notify_peer && !s->shutdown_wr) rev |= 4;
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
            if (e->ent[i].vgpu) {   /* phase70 合成 DRM fd 条目 */
                int vr = uk_vgpu_epoll_rev(k, tfd, e->ent[i].events);
                if (vr > 0 && (vr & (int)(e->ent[i].events | 0x18u))) {
                    rev = 1; break;
                }
                continue;
            }
            { uk_fd *lfd95 = uk_epoll_live_fd95(k, &e->ent[i]);
              if (lfd95 && lfd95->kind != UK_FD_EPOLL &&
                  (uk_poll_rev(k, lfd95, NULL) &
                   (e->ent[i].events | 0x18u))) { rev = 1; break; } }
        }
        break; }
    case UK_FD_GPU: {
        /* gpu phase132: 内核 drm_poll EPOLLIN|
         * EPOLLRDNORM iff 本 open client 有待读 DRM
         * 事件; 此前落 default 恒 POLLIN|POLLOUT。 */
        int idx = f->obj - 1;
        uint32_t n = 0;
        if (k->vgpu && idx >= 0 && idx < 256 &&
            k->vgpu_opens[idx].used &&
            k->vgpu_opens[idx].client_open)
            n = uk_vgpu_drm_event_pending(
                k->vgpu, k->vgpu_opens[idx].client);
        if (len_hint) *len_hint = n * 32;
        rev = n ? 0x41 : 0;
        break; }
    case UK_FD_HOSTFILE:
        /* ark phase7: PSI 文件无压力不假就绪 (旧落 default
         * 恒 POLLIN|POLLOUT, lmkd poll 会空转); 其余生成
         * 文件维持可读可写就绪。 */
        if (f->obj >= 0 && f->obj < UK_NHOSTF &&
            k->hostfiles[f->obj].used &&
            (!strncmp(k->hostfiles[f->obj].guest,
                      "/proc/pressure/", 15) ||
             /* ark phase8: cgroup2 *.pressure 同不假就绪 */
             !strncmp(k->hostfiles[f->obj].guest,
                      "/sys/fs/cgroup/", 15)))
            rev = 0;
        else rev = 1 | 4;
        break;
    case UK_FD_SYNCFILE:
        /* ark phase2: sync_file poll 可读 iff signaled */
        rev = uk_syncfile_signaled_obj(f->obj) ? 1 : 0;
        if (len_hint) *len_hint = rev ? 1 : 0;
        break;
    case UK_FD_SWSYNC:
        rev = 0; /* 时间线本身无就绪面 */
        break;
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
    case 21: case 22: case 23: case 24: case 25: case 26:
        /* syscall_fail phase52: kind21-26 (iouring/fanotify/
         * perf/bpf/uffd/landlock) 此前未分发, 落 default
         * 恒 POLLIN|POLLOUT 假就绪, uk_extra_poll_rev 的
         * uring CQ/fanotify 队列/uffd 无事件判定不可达。
         * 现同 extra 面: 空 CQ 只 POLLOUT, uffd 无事件
         * 0, fanotify 队列空 0。只放行不变。 */
        rev = uk_extra_poll_rev(k, f, len_hint);
        break;
    case UK_FD_STDIO: {
        /* DIRECT-EXEC-INIT4: 直通标准通道就绪按宿主真类型。
         * 旧面落 default 恒 POLLIN|POLLOUT: 空管道 stdin
         * ppoll/epoll/pselect 假就绪立即回 (apt method 协议
         * 判读后 read 宿主阻塞挂死), EOF 无 POLLHUP, 满
         * stdout 管道假 POLLOUT。宿主背书通道 (stdin 须
         * stdin_host, stdout/stderr 须 stdio_host) 真 poll
         * 宿主 fd; 裸载体/EOF 源精确回: stdin 可读 (EOF),
         * stdout/stderr 可写, 不交叉冒充。 */
        int host_backed = f->obj == 0 ? k->stdin_host
                                      : k->stdio_host;
        if (!host_backed) { rev = f->obj == 0 ? 1 : 4; break; }
        { struct pollfd hp;
          hp.fd = f->obj;
          hp.events = POLLIN | POLLOUT | POLLPRI | POLLRDHUP;
          hp.revents = 0;
          if (len_hint && f->obj == 0) {
              int hn = 0;
              if (ioctl(0, FIONREAD, &hn) == 0 && hn > 0)
                  *len_hint = (uint32_t)hn;
          }
          if (poll(&hp, 1, 0) > 0) {
              if (hp.revents & POLLIN) rev |= 1;
              if (hp.revents & POLLPRI) rev |= 0x02;
              if (hp.revents & POLLOUT) rev |= 4;
              if (hp.revents & POLLERR) rev |= 0x08;
              if (hp.revents & POLLHUP) rev |= 0x10;
              if (hp.revents & POLLRDHUP) rev |= 0x2000;
              if (hp.revents & POLLNVAL) rev |= 0x20;
          } }
        break; }
    default: {
        /* ark phase4: dmabuf poll 按 reservation fence
         * 就绪 (POLLIN 等 writers/POLLOUT 等全部) */
        int drv = uk_dmabuf_poll_rev(k, f);
        rev = drv >= 0 ? (uint16_t)drv : (1 | 4);
        break; }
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
static int uk_epoll_find_ent(uk_epoll *ep, int fd, uint32_t gen,
                             int vgpu) {
    int i;
    for (i = 0; i < ep->n; i++)
        if (ep->ent[i].fd == fd && ep->ent[i].gen == gen &&
            ep->ent[i].vgpu == vgpu) return i;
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
/* CVE phase102: epoll 在途丢弃/末关后陈旧条目清理。
 * 目标 fd 经 SCM 在途传递后未投递丢弃 (接收 socket
 * 关闭段队列等), 或末一持有者关闭时, 条目此前只在
 * 下一次 epoll_pwait 懒摘除: fdinfo 仍列死 tfd, 陈旧
 * 条目占 UK_EPOLL_ENT 容量致 epoll_ctl ADD 假
 * -ENOSPC (真内核末关即摘 interest)。epoll_ctl
 * ADD/MOD/DEL 前同 wait 口径扫存活 (dup/跨进程/SCM
 * 在途/fdstore/注册槽/武装槽持有者保活不摘), 死条目
 * 先摘再查 found/容量。vgpu/gen=0 条目无身份不扫,
 * 同 wait 面口径。只放行、写/读/删保留。 */
static void uk_epoll_prune_dead102(uk_kernel *k, uk_epoll *ep) {
    int i;
    for (i = 0; i < ep->n; i++) {
        if (ep->ent[i].vgpu || !ep->ent[i].gen) continue;
        if (!uk_epoll_live_fd95(k, &ep->ent[i])) {
            uk_epoll_ent_remove(k, ep, i);
            i--;
        }
    }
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
    uk_fd *f;
    struct epoll_event hev;
    /* phase70: 合成 DRM fd 无宿主 fd 可注册, 恒扫描投递 */
    if (e->vgpu) { e->hostfd = -1; e->bridge = 0; return; }
    f = &k->fds[e->fd];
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
    if (f->kind == UK_FD_GPU && k->vgpu) /* gpu phase132 */
        return uk_vgpu_event_gen(k->vgpu);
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
        { uk_fd *lfd95 = uk_epoll_live_fd95(k, e);
          if (!lfd95) continue; /* CVE phase91/95 全关才摘 */
          rev = uk_poll_rev(k, lfd95, &len_hint) &
                (e->events | UK_EPOLLERR | UK_EPOLLHUP);
          want = rev != 0;
          { uint32_t gen = uk_poll_gen(k, lfd95);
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
        } /* CVE phase95 lfd95 块 */
    }
}
/* 扫描合成一条 (未注册条目 / DNS stub 队列): ET 抑制与
 * ONESHOT 禁用在此执行。返回 1 已投递。 */
/* CVE phase52: epoll 事件逐字段 put_user (宿主实测 events
 * 落地、data u64 整写失败前缀不动; 旧面整缓冲预检
 * EFAULT 前缀不动)。回 0/-1。 */
static int uk_epoll_event_write(uk_kernel *k, uint32_t addr,
                                uint32_t rev, uint64_t data) {
    uint8_t b[8];
    uk_put32(b, 0, rev); uk_put32(b, 4, 0);
    if (vm_write(k, addr, b, 4)) return -1;
    if (vm_write(k, addr + 4, b + 4, 4)) return -1;
    uk_put64(b, 0, data);
    if (vm_write(k, addr + 8, b, 8)) return -1;
    return 0;
}
static int uk_epoll_scan_deliver(uk_kernel *k, uk_epoll *ep, int idx,
                                 uint32_t events_addr, int ready) {
    uk_epoll_ent *e = &ep->ent[idx];
    uint32_t len_hint = 0, rev;
    uk_fd *f = e->vgpu ? NULL : uk_epoll_live_fd95(k, e);
    if (!e->vgpu && !f) return 0; /* CVE phase91/95 全关不投 */
    uk_sock *s = f && f->kind == UK_FD_SOCK ? uk_sock_of(k, f) : NULL;
    if (e->disabled) return 0;
    if (e->vgpu) {
        /* phase70: 合成 DRM fd 扫描投递; len_hint 以就绪
         * 位作 ET 边沿量 (signal 后恒就绪, ET 只报一次,
         * rev 变化/先回未就绪再就绪才再报) */
        int vr = uk_vgpu_epoll_rev(k, e->fd, e->events);
        if (vr < 0) return 0;      /* 已关: wait 清理摘除 */
        rev = (uint32_t)vr & (e->events | UK_EPOLLERR | UK_EPOLLHUP);
        if (!rev) { e->reported = 0; e->last_rev = 0; return 0; }
        len_hint = 1;
        if ((e->events & UK_EPOLLET) && e->reported &&
            !(rev & ~e->last_rev))
            return 0;
        if (uk_epoll_event_write(k, events_addr +
                                 (uint32_t)ready * 16, rev, e->data))
            return -1; /* CVE phase52 */
        e->reported = 1;
        e->last_len = len_hint;
        e->last_rev = rev;
        if (e->events & UK_EPOLLONESHOT) e->disabled = 1;
        return 1;
    }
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
    if (uk_epoll_event_write(k, events_addr +
                             (uint32_t)ready * 16, rev, e->data))
        return -1; /* CVE phase52 */
    e->reported = 1;
    e->last_len = len_hint;
    e->last_rev = rev;
    if (e->events & UK_EPOLLONESHOT) e->disabled = 1;
    return 1;
}

/* epoll 就绪收集并写入 guest events (上限 maxev), 返回事件数; 中途
 * 事件写回故障时已有事件返回已集数, 否则 -UK_EFAULT。ONESHOT 命中
 * 即禁用。epoll_pwait 本体与 kind5 阻塞 waiter 服务面共用 (旧 waiter
 * 只靠超时回 0 重入, timeout=-1 永不醒)。sigmask/poll_mask 由调用方
 * 管理。 */
static int uk_epoll_collect(uk_kernel *k, uk_epoll *ep,
                            uint32_t evaddr, int maxev) {
    int i, ready = 0;
    int delivered_fd[UK_EPOLL_ENT];
    uint32_t delivered_gen[UK_EPOLL_ENT];
    int ndelivered = 0;
    if (maxev <= 0) return 0;
    if (maxev > UK_EPOLL_ENT) maxev = UK_EPOLL_ENT;
    /* fd 已关条目摘除 (含宿主 DEL/桥关闭); phase70
     * 合成 DRM fd 以 poll 未知判定已关摘除, 未关保留 */
    for (i = 0; i < ep->n; i++) {
        int tfd = ep->ent[i].fd;
        if (ep->ent[i].vgpu) {
            if (uk_vgpu_epoll_rev(k, tfd, 1) < 0) {
                uk_epoll_ent_remove(k, ep, i);
                i--;
            }
            continue;
        }
        if (tfd < 0 || tfd >= UK_NFD || !k->fds[tfd].used ||
            k->fds[tfd].gen != ep->ent[i].gen) {
            uk_epoll_ent_remove(k, ep, i);
            i--;
        }
    }
    uk_hostfd_async_scan(k); /* lk41: epoll 汇合点 */
    uk_epoll_refresh_bridges(k, ep);
    if (ep->hostfd >= 0) {
        /* 宿主 epoll 就绪预言机: maxevents 与 guest 一致,
         * ET/ONESHOT 未投递条目由宿主保留/禁用语义决定 */
        struct epoll_event hev[UK_EPOLL_ENT];
        int hn = epoll_wait(ep->hostfd, hev, maxev, 0);
        int j;
        if (hn < 0) hn = 0;                /* EINTR 等: 重放再查 */
        for (j = 0; j < hn && ready < maxev; j++) {
            int tfd = (int)(hev[j].data.u64 & 0xffffffffu);
            uint32_t tgen = (uint32_t)(hev[j].data.u64 >> 32);
            int idx = uk_epoll_find_ent(ep, tfd, tgen, 0);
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
            if (uk_epoll_event_write(k, evaddr + (uint32_t)ready * 16,
                                     rev, en->data))
                return ready ? ready : -UK_EFAULT;
            if (en->events & UK_EPOLLONESHOT) en->disabled = 1;
            if (ndelivered < UK_EPOLL_ENT) {
                delivered_fd[ndelivered] = tfd;
                delivered_gen[ndelivered] = tgen;
                ndelivered++;
            }
            ready++;
        }
    }
    /* 扫描合成: 未注册条目 + 已注册 socket 的 DNS stub 队列;
     * 宿主 epoll 不可用时全部条目走此路 (既有 poll 重放) */
    for (i = 0; i < ep->n && ready < maxev; i++) {
        uk_epoll_ent *en = &ep->ent[i];
        int j, dup = 0;
        if (en->bridge && ep->hostfd >= 0) continue;
        for (j = 0; j < ndelivered; j++)
            if (delivered_fd[j] == en->fd &&
                delivered_gen[j] == en->gen) dup = 1;
        if (dup) continue;
        { int dr = uk_epoll_scan_deliver(k, ep, i, evaddr, ready);
          if (dr < 0) return ready ? ready : -UK_EFAULT;
          if (dr) ready++; }
    }
    return ready;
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
    if (iovlen > 1024) return -UK_EMSGSIZE; /* IOV_MAX; phase20 宿主 send/recv 均 EMSGSIZE */
    if (iovlen && (iov > UK_MEM || iovlen * 16 > UK_MEM - iov ||
                   uk_mem_check(k, (uint32_t)iov, (uint32_t)(iovlen * 16), 1)))
        return -UK_EFAULT;
    if (iovlen) memcpy(snap, k->mem + iov, (size_t)(iovlen * 16));
    for (i = 0; i < iovlen; i++) {
        uint64_t base = snap[i * 2], len = snap[i * 2 + 1];
        if (!len) continue;
        /* linux_kernel phase19: write_side=2 (队列面 recvmsg)
         * 不前查缓冲: 宿主坏 iov 在 copy 时 EFAULT 且按
         * dgram/stream 消费口径, 无数据先 EAGAIN; 前查会
         * 误报且不消费。宿主转发面仍前查防野指针入宿主。 */
        if (write_side != 2 &&
            (base > UK_MEM || len > UK_MEM || base + len > UK_MEM ||
             uk_mem_check(k, (uint32_t)base, (uint32_t)len,
                          write_side ? 1 : 2)))
            return -UK_EFAULT;
        if (len > (1u << 20) || total > (1u << 20) - len)
            return -UK_EMSGSIZE;
        total += len;
    }
    return (int)iovlen;
}
static void uk_pass_release(uk_kernel *k, uk_fd *pass, int npass);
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
             * (段 src_*), 不采信自报值。phase20 宿主逐形:
             * cmsg_len!=28 EINVAL; pid 不存在 (0/无此进程)
             * ESRCH; 此前任意尺寸静默成功。 */
            uint32_t cpid; int t, found = 0;
            uk_proc *cur = uk_cur_proc(k);
            if (clen != 28) { uk_pass_release(k, pass, npass);
                              return -UK_EINVAL; }
            memcpy(&cpid, k->mem + ctrl + off + 16, 4);
            for (t = 0; t < UK_NPROC; t++)
                if (k->procs[t].used &&
                    uk_pid_for_viewer(k, cur, k->procs[t].pid) == cpid)
                    found = 1;
            if (!cpid || !found) { uk_pass_release(k, pass, npass);
                                   return -UK_ESRCH; }
        } else {
            /* phase20 宿主实测: 未知 level/type cmsg 跳过
             * 成功 (clen 形态仍校验), 此前 EINVAL。 */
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
        if (a1 & ~0x80807u) return -UK_EINVAL; /* NONBLOCK|CLOEXEC|type */
        if (type != 1 && type != 2 && type != 3 && type != 5)
            return -UK_EPROTOTYPE;
        /* syscall_fail phase43: SOCK_SEQPACKET 仅 AF_UNIX
         * (宿主 AF_INET/netlink type5 均 ESOCKTNOSUPPORT) */
        if (type == 5 && a0 != 1) return -UK_ESOCKTNOSUPPORT;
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
        if (fd < 0) { uk_sock_obj_free(k, obj);
                      /* linux_kernel phase14: fd 表满 EMFILE
                       * (此前误报 ENOSPC, obj 表满才 ENOSPC) */
                      return fd == -2 ? -UK_ENFILE : -UK_EMFILE; }
        if (a0 == UK_AF_NETLINK) uk_nl_hook(k, "create");
        else uk_sock_hook(k, (int)a0, type, "create", "socket",
                          k->socks[obj].se_label);
        return fd;
    }
    case 199: { /* socketpair(domain, type, protocol, sv[2]) */
        int type = (int)(a1 & 0xffu), o1, o2, f1, f2;
        uint32_t v[2];
        if (a0 != 1) return -UK_EAFNOSUPPORT;
        if (a1 & ~0x80807u) return -UK_EINVAL;
        if (type != 1 && type != 2 && type != 5) return -UK_EPROTOTYPE;
        if (a2) return -UK_EPROTONOSUPPORT;
        /* CVE phase52: sv 跨页部分写 (宿主实测首 fd 落地
         * EFAULT 且两端已分配不回收, 同 pipe2 phase51);
         * 旧面整段预检不分配。 */
        /* linux_kernel phase14: 两 fd/两 OFD 余量前查整拒,
         * 不先占一端再回滚 (errno 同 socket: EMFILE/ENFILE) */
        if (!uk_file_max_room(k, 2)) return -UK_ENFILE;
        if (!uk_fd_room(k, 2)) return -UK_EMFILE;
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
            int enfile = (f1 == -2 || f2 == -2); /* phase7 */
            if (f1 >= 0) uk_close_fd_at(k, f1);
            else uk_sock_obj_free(k, o1);
            uk_sock_obj_free(k, o2);
            return enfile ? -UK_ENFILE : -UK_EMFILE; /* phase14 */
        }
        v[0] = (uint32_t)f1; v[1] = (uint32_t)f2;
        if (uk_copy_to_user_partial(k, a3, (const uint8_t *)v, 8))
            return -UK_EFAULT; /* CVE phase52 两端保留 */
        uk_sock_hook(k, (int)a0, type, "create", "socketpair",
                     k->socks[o1].se_label);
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
            if (s->type == 1) { /* phase23 landlock BIND_TCP */
                const uint8_t *sb = (const uint8_t *)&sa;
                int le = uk_landlock_net_check(
                    k, 1ull << 0, ((uint32_t)sb[2] << 8) | sb[3]);
                if (le) return le;
            }
            if (bind(s->hostfd, (struct sockaddr *)&sa, sl))
                return uk_host_err();
            s->bound = 1;
            uk_sock_hook_addr(k, s->family, s->type, "bind",
                              "bind", s->se_label, &sa);
            return 0;
        }
        e = uk_sock_addr_parse(k, a1, a2, path, sizeof(path), &abstract);
        if (e) return e;
        if (abstract == 2) return -UK_EINVAL;
        if (strlen(path) >= sizeof(s->path)) return -UK_ENAMETOOLONG;
        if (uk_is_notify_addr(path, abstract))
            return -UK_EADDRINUSE;   /* phase28: init 通知端点占用 */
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
        if (abstract == 1) { /* phase28: abstract 域归属按 bind 者 */
            int li;
            s->owner_pid = p->pid; s->owner_uid = p->euid;
            s->owner_gid = p->egid;
            /* phase29: landlock 层快照随 socket (bind 者退出后
             * 域归属仍判, 同真内核 sock 域登记口径) */
            s->nll = p->nlandlock < 8 ? p->nlandlock : 8;
            for (li = 0; li < s->nll; li++)
                s->ll_dom[li] = p->landlock_dom[li];
        }
        if (!abstract) {
            static const char *cp[] = { "create" };
            uk_guest_hook_named_path(k, path, "sock_file", cp, 1, "bind");
        }
        uk_sock_hook(k, s->family, s->type, "bind", "bind", s->se_label);
        return 0;
    }
    case 201: { /* listen(fd, backlog) */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (s->type != 1 && s->type != 5) return -UK_ENOTSUP;
        /* syscall_fail phase33: 已连接 stream listen EINVAL
         * (宿主口径; unix accept 侧 bound=1 此前误成功并置
         * listening, TCP 此前靠宿主 errno 透传)。监听中
         * socket connected=0, 再 listen 改 backlog 不受影响。 */
        if (s->connected) return -UK_EINVAL;
        /* phase32: TCP (hostfd) listen 未 bind 自动分配临时
         * 端口 (宿主 Linux 口径), 隐式自动 bind 不查
         * landlock BIND_TCP (hook 只在显式 bind 路径);
         * unix stream 未 bind 维持 EINVAL。 */
        if (!s->bound && s->hostfd < 0) return -UK_EINVAL;
        if (s->hostfd >= 0 && listen(s->hostfd, (int)a1))
            return uk_host_err();
        if (s->hostfd >= 0) s->bound = 1;
        s->listening = 1;
        s->backlog = (int)a1 < 0 ? 0 : ((int)a1 > 16 ? 16 : (int)a1);
        uk_sock_hook(k, s->family, s->type, "listen", "listen", s->se_label);
        uk_service_waiters(k); /* phase35: relisten 扩容释放阻塞 connect */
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
                    k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = k->fds[a0].obj;
                    k->block_req.timeout_ms = -1;
                    return -UK_EAGAIN;
                }
                getsockopt(s->hostfd, SOL_SOCKET, SO_ERROR, &soerr, &el);
                s->conn_pending = 0;
                if (soerr) return -soerr;
                s->connected = 1;
                /* lk25: connect 完成发 FASYNC 给本端 owner
                 * (宿主实测阻塞/非阻塞完成均发; UDP connect
                 * 面宿主沙箱未探, 只 stream) */
                if (s->type == 1) uk_sock_owner_notify(k, s, 0);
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
            if (s->type == 1) { /* phase23 landlock CONNECT_TCP */
                const uint8_t *sb = (const uint8_t *)&sa;
                int le = uk_landlock_net_check(
                    k, 1ull << 1, ((uint32_t)sb[2] << 8) | sb[3]);
                if (le) return le;
            }
            memcpy(s->peer_addr, &sa, sl < 28 ? sl : 28);
            s->peer_addrlen = sl;
            /* 本体 phase16: 发起点评估 connect+name_connect
             * (真内核连接前检查; 此前仅即时成功评估,
             * EINPROGRESS 完成面漏评)。只放行不变。 */
            uk_sock_hook_addr(k, s->family, s->type, "connectto",
                              "connect", s->se_label, &sa);
            if (uk_dns_is_stub(&sa)) {         /* stub 不真连 */
                s->connected = 1;
                return 0;
            }
            if (connect(s->hostfd, (struct sockaddr *)&sa, sl) == 0) {
                uk_sock *ls;
                s->connected = 1;
                /* lk25: 监听到达 + connect 完成双发 owner */
                ls = uk_hostfd_listener(k, &sa);
                if (ls) uk_sock_owner_notify(k, ls, 0);
                if (s->type == 1) uk_sock_owner_notify(k, s, 0);
                return 0;
            }
            if (errno == EINPROGRESS) {
                uk_sock *ls = uk_hostfd_listener(k, &sa);
                if (ls) uk_sock_owner_notify(k, ls, 0);
                s->conn_pending = 1;
                /* lk41: 未连接基线含 OUT (宿主 poll 20), 清 OUT
                 * 位使完成 OUT 成上升沿供扫描发 FASYNC */
                s->host_rev = uk_hostfd_rev(s) & ~4;
                s->host_rev_init = 1;
                if (nonblock) return -UK_EINPROGRESS;
                k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = k->fds[a0].obj;
                k->block_req.timeout_ms = -1;
                return -UK_EAGAIN;             /* 重放进 conn_pending */
            }
            return uk_host_err();
        }
        { uint16_t fam = 0xffff;      /* phase32: AF_UNSPEC 断开
                                       * unix dgram (宿主实测 rc=0;
                                       * parse fam!=1 EINVAL 曾误拒,
                                       * phase31 回归红), stream EINVAL */
          if (a1 && a2 >= 2 && !uk_mem_check(k, a1, 2, 1))
              memcpy(&fam, k->mem + a1, 2);
          if (fam == 0) {
              if (s->type == 1 || s->type == 5) return -UK_EINVAL;
              s->connected = 0; s->peer = -1; s->notify_peer = 0;
              return 0;
          } }
        e = uk_sock_addr_parse(k, a1, a2, path, sizeof(path), &abstract);
        if (e) return e;
        if (!abstract) uk_guest_hook_sock_path(k, path, "connect");
        if (strlen(path) >= 128) return -UK_ENAMETOOLONG;
        if (abstract == 2) {                  /* dgram 断开 */
            if (s->type == 1 || s->type == 5) return -UK_EINVAL;
            s->connected = 0; s->peer = -1; s->notify_peer = 0;
            return 0;
        }
        if (uk_is_notify_addr(path, abstract)) {
            /* phase28 NOTIFY_SOCKET: dgram connect 到 init
             * 通知端点 (无 socket 文件/监听对象); stream 无
             * 监听确定性拒绝。 */
            if (s->type != 2) return -UK_ECONNREFUSED;
            if (abstract == 1) { /* phase28 scoped abstract */
                int le = uk_landlock_abstract_check(k, NULL);
                if (le) return le;
            }
            s->connected = 1; s->peer = -1;
            s->notify_peer = abstract == 1 ? 2 : 1; /* phase28 */
            s->peer_pid = 1; s->peer_uid = 0; s->peer_gid = 0;
            uk_sock_hook(k, s->family, s->type, "connectto", "connect", s->se_label);
            return 0;
        }
        if ((s->type == 1 || s->type == 5) && s->connected)
            return -UK_EISCONN;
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
        /* phase43: unix 类型不匹配 connect ECONNREFUSED
         * (宿主 stream/dgram/seqpacket 互连均 111) */
        if (srv->type != s->type) return -UK_ECONNREFUSED;
        { int le = uk_landlock_abstract_check(k, srv);
          if (le) return le; } /* phase28 scoped abstract */
        if (s->type == 2) {                   /* dgram connect */
            s->peer = (int)(srv - k->socks);
            s->peer_gen = srv->gen;
            s->connected = 1; s->notify_peer = 0;
            s->peer_pid = srv->owner_pid;
            s->peer_uid = srv->owner_uid;
            s->peer_gid = srv->owner_gid;
            uk_sock_hook(k, s->family, s->type, "connectto", "connect", srv->se_label);
            return 0;
        }
        if (!srv->listening) return -UK_ECONNREFUSED;
        /* syscall_fail phase39: shutdown(SHUT_RD/RDWR) 后新
         * connect 回 ECONNREFUSED, relisten 不恢复; SHUT_WR
         * 不挡; 已 pending 仍可 accept (宿主 AF_UNIX 实测)。 */
        if (srv->shutdown_rd) return -UK_ECONNREFUSED;
        /* syscall_fail phase34: 待 accept 容量 = backlog+1
         * (宿主 AF_UNIX 实测; backlog<=0 已钳 0 故容量 1,
         * relisten 缩容后 pending 超容量新 connect 仍拒)。
         * pending 数组 16 格, 容量钳 16 防溢出 (宿主
         * somaxconn 更大, 模型上限登记)。旧面
         * backlog?backlog:16 使 backlog<=0 误容量 16、
         * backlog>=1 少一格。 */
        if (srv->npending >= (srv->backlog + 1 > 16 ? 16
                              : srv->backlog + 1)) {
            if (k->fds[a0].flags & 0x800u) return -UK_EAGAIN;
            /* syscall_fail phase35: 阻塞 connect waiter 快照
             * (options=203; obj=client 对象号, 旧面误传 fd 号;
             * iov[0]=srv 索引/gen, iov[1][0]=client gen)。
             * sibling 线程面由 uk_service_waiters 完成入队
             * 唤醒, 无 sibling 面宿主重放同口径。 */
            k->block_req.kind = 9; k->block_req.options = 203;
            k->block_req.obj = k->fds[a0].obj;
            k->block_req.iov[0][0] = (uint64_t)(srv - k->socks);
            k->block_req.iov[0][1] = srv->gen;
            k->block_req.iov[1][0] = s->gen; k->block_req.iov[1][1] = 0;
            k->block_req.iovcnt = 2;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        { int ao = uk_sock_alloc_obj(k, s->type); /* accept 侧对象 */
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
          snprintf(acc->se_label, sizeof(acc->se_label), "%s",
                   srv->se_label); /* 本体 phase3: accept 继承监听标 */
          snprintf(acc->path, sizeof(acc->path), "%s", srv->path);
          acc->abstract = srv->abstract; acc->bound = 1;
          acc->passcred = srv->passcred; /* init-boot phase30 继承 */
          acc->passsec = srv->passsec;
          acc->timestamping = srv->timestamping;
          acc->pass_pktinfo = srv->pass_pktinfo; /* phase31 */
          acc->se_from_net = srv->se_from_net;
          snprintf(acc->smack_label, 64, "%s",
                   srv->smack_label);
          snprintf(acc->smack_ip_in, 64, "%s",
                   srv->smack_ip_in);
          snprintf(acc->smack_ip_out, 64, "%s",
                   srv->smack_ip_out);
          acc->nll = srv->nll; /* phase29: accept 侧继承域快照 */
          memcpy(acc->ll_dom, srv->ll_dom, sizeof(acc->ll_dom));
          s->peer = ao; s->peer_gen = acc->gen;
          s->connected = 1; s->peer_closed = 0;
          s->peer_pid = srv->owner_pid;
          s->peer_uid = srv->owner_uid;
          s->peer_gid = srv->owner_gid;
          srv->pending[srv->npending] = ao;
          srv->pending_gen[srv->npending] = acc->gen;
          srv->npending++;
          /* lk24: 连接到达发 FASYNC 给监听 owner */
          uk_sock_owner_notify(k, srv, 0);
        }
        uk_service_waiters(k);
        uk_sock_hook(k, s->family, s->type, "connectto", "connect", srv->se_label);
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
            int hfd;
            /* linux_kernel phase14/16: accept4 前查 ENFILE/EMFILE
             * 不吞宿主待 accept 连接; addr 本体不前查 (phase16
             * 宿主语义: accept 后查, 出错连接被吞) */
            if (uk_file_max_reached(k)) return -UK_ENFILE;
            if (!uk_fd_room(k, 1)) return -UK_EMFILE;
            hfd = accept4(s->hostfd, (struct sockaddr *)&sa, &sl,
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
            k->socks[ao].protocol = s->protocol; /* init-boot phase30 */
            k->socks[ao].timestamping = s->timestamping;
            k->socks[ao].pass_pktinfo = s->pass_pktinfo;
            k->socks[ao].se_from_net = s->se_from_net;
            snprintf(k->socks[ao].smack_label, 64, "%s",
                     s->smack_label); /* init-boot phase31 */
            snprintf(k->socks[ao].smack_ip_in, 64, "%s",
                     s->smack_ip_in);
            snprintf(k->socks[ao].smack_ip_out, 64, "%s",
                     s->smack_ip_out);
            snprintf(k->socks[ao].se_label,
                     sizeof(k->socks[ao].se_label), "%s", s->se_label);
            fd = uk_sock_new_fd(k, ao, flags);
            if (fd < 0) { uk_sock_obj_free(k, ao);
                          return fd == -2 ? -UK_ENFILE : -UK_EMFILE; }
            { int ae = uk_accept_addr(k, a1, a2,
                                      (const uint8_t *)&sa, sl);
              if (ae) { /* phase16: 关新 fd, 连接按宿主语义被吞 */
                  uk_ofd_unref(k, k->fds[fd].ofd);
                  k->fds[fd].used = 0; uk_sock_obj_free(k, ao);
                  return ae; } }
            uk_sock_hook(k, s->family, s->type, "accept", "accept", s->se_label);
            uk_service_waiters(k); /* phase35: accept 释放阻塞 connect */
            return fd;
        }
        if (s->npending > 0 && uk_file_max_reached(k))
            return -UK_ENFILE; /* phase7: 不吞待 accept 连接 */
        /* linux_kernel phase14/16: EMFILE 前查不吞连接;
         * addr 本体不前查 (phase16 宿主语义, 出错连接被吞) */
        if (s->npending > 0 && !uk_fd_room(k, 1))
            return -UK_EMFILE;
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
            if (fd < 0) {
                /* phase14 安全网: 前查后仍失败则连接回队首 */
                memmove(s->pending + 1, s->pending,
                        sizeof(int) * (size_t)s->npending);
                memmove(s->pending_gen + 1, s->pending_gen,
                        sizeof(uint32_t) * (size_t)s->npending);
                s->pending[0] = ao; s->pending_gen[0] = agen;
                s->npending++;
                return fd == -2 ? -UK_ENFILE : -UK_EMFILE;
            }
            { uk_sock *acc = &k->socks[ao];
              uk_sock *peer = uk_sock_peer(k, acc);
              uint8_t abuf[112];
              uint32_t alen = uk_sock_addr_buf(
                  abuf, peer && peer->bound ? peer->path : "",
                  peer && peer->bound ? peer->abstract : 2);
              int ae = uk_accept_addr(k, a1, a2, abuf, alen);
              if (ae) { /* phase16: 关新 fd, 连接按宿主语义被吞 */
                  uk_ofd_unref(k, k->fds[fd].ofd);
                  k->fds[fd].used = 0; uk_sock_obj_free(k, ao);
                  return ae; } }
            (void)i;
            uk_sock_hook(k, s->family, s->type, "accept", "accept", s->se_label);
            uk_service_waiters(k); /* phase35: unix accept 释放阻塞 connect */
            return fd;
        }
        if (k->fds[a0].flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 9; k->block_req.options = 0; k->block_req.obj = k->fds[a0].obj;
        k->block_req.timeout_ms = s->rcvtimeo_ms;
        return -UK_EAGAIN;
    }
    case 204: case 205: { /* getsockname / getpeername */
        /* linux_kernel phase17: 先取址 (ENOTCONN 等本体错误
         * 先于 addr 检查, 宿主实测), 再 uk_move_addr
         * (null_ok=0): 坏本体 EFAULT 写回实际长度、cap<0
         * EINVAL、addrlen 空/坏 EFAULT、cap0 成功。此前
         * 前查 addr 且不写回长度、cap<0 当大 cap、未连接
         * 时坏 addr 误报 EFAULT 盖 ENOTCONN。 */
        uk_sock *s;
        uint8_t abuf[128];
        uint32_t len;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (s->family == UK_AF_NETLINK) {
            if (nr == 205 && !s->connected) return -UK_ENOTCONN;
            len = uk_nl_addr_buf(abuf,
                                 nr == 204 && s->bound ? s->nl_pid : 0,
                                 nr == 204 ? s->nl_groups : 0);
        } else if (s->hostfd >= 0) {
            struct sockaddr_storage sa; socklen_t sl = sizeof(sa);
            int r = nr == 204
                ? getsockname(s->hostfd, (struct sockaddr *)&sa, &sl)
                : getpeername(s->hostfd, (struct sockaddr *)&sa, &sl);
            if (r) return uk_host_err();
            len = sl < sizeof(abuf) ? sl : (uint32_t)sizeof(abuf);
            memcpy(abuf, &sa, len);
            len = sl;
        } else if (nr == 204) {
            len = uk_sock_addr_buf(abuf, s->bound ? s->path : "",
                                   s->bound ? s->abstract : 2);
        } else {
            uk_sock *peer = uk_sock_peer(k, s);
            if (!s->connected) return -UK_ENOTCONN;
            if (s->notify_peer)
                len = uk_sock_addr_buf(abuf, "/run/systemd/notify", 0);
            else
                len = uk_sock_addr_buf(
                    abuf, peer && peer->bound ? peer->path : "",
                    peer && peer->bound ? peer->abstract : 2);
        }
        return uk_move_addr(k, a1, a2, abuf, len, 0);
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
            }
            /* 本体 phase16: INET sendto 对端面评估
             * (stub/loopback/宿主三路同评, 只放行)。 */
            if (hs->family == 2 || hs->family == 10)
                uk_sock_hook_addr(k, hs->family, hs->type, "sendto",
                             "sendto", hs->se_label,
                             has_dst ? &sa : NULL);
            if (has_dst) {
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
                       (a3 & 1u ? MSG_OOB : 0) | /* phase45 */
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
            if (r > 0) { /* lk25: 已连接 hostfd 到达发对端 */
                uk_sock *hp = uk_hostfd_peer(k, hs);
                if (hp) uk_sock_owner_notify(k, hp, !!(a3 & 1u));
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
                          (a3 & 1u ? MSG_OOB : 0) | /* phase45 */
                          (a3 & 2u ? MSG_PEEK : 0) |
                          (a3 & 0x20u ? MSG_TRUNC : 0) | /* phase47 */
                          (a3 & 0x100u ? MSG_WAITALL : 0) | /* phase46 */
                          (a3 & 0x2000u ? MSG_ERRQUEUE : 0) | /* phase47 */
                          ((k->fds[a0].flags & 0x800u) || (a3 & 0x40u)
                               ? MSG_DONTWAIT : 0),
                          (struct sockaddr *)&sa, &sl);
            if (hr < 0)
                return uk_host_block(k, &k->fds[a0], hs, uk_host_err(),
                                     hs->rcvtimeo_ms);
            /* 本体 phase16: INET recvfrom 对端面评估。 */
            if (hs->family == 2 || hs->family == 10)
                uk_sock_hook_addr(k, hs->family, hs->type, "recvfrom",
                             "recvfrom", hs->se_label, &sa);
            /* phase17: 数据已消费后 move_addr (null_ok=1):
             * addr 非空 addrlen 空 EFAULT、cap<0 EINVAL、
             * 坏本体 EFAULT 写回实际长度; 此前 a4&&a5 才查
             * 且坏本体假成功回 0 长度。 */
            { int ae = uk_move_addr(k, a4, a5,
                                    (const uint8_t *)&sa, sl, 1);
              if (ae) return ae; }
            return (int32_t)hr;
        }
        r = uk_sock_recv_core(k, a0, iov, 1, a3, 0, 0, NULL, NULL,
                              src, &src_abs, NULL, NULL, NULL);
        /* 本体 phase16/19: loopback 队列面 recvfrom 同评,
         * 带源地址评 node 类 (phase19)。 */
        if (r >= 0 && hs && (hs->family == 2 || hs->family == 10))
            uk_sock_hook_recv_src(k, hs, "recvfrom", src, src_abs);
        if (r >= 0) {
            uint8_t abuf[112];
            uint32_t len = uk_src_addr_buf(hs, src, src_abs, abuf);
            int ae = uk_move_addr(k, a4, a5, abuf, len, 1);
            if (ae) return ae;      /* phase17: 数据已消费 */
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
        /* phase20 宿主时序: iov 数组快照 (坏指针 EFAULT) ->
         * name (namelen=0 忽略成功, <0 EINVAL, 坏指针
         * EFAULT, 错家族 EINVAL) -> control 解析 (坏 fd
         * EBADF 先于 iov 缓冲) -> MSG_OOB 非 stream
         * EOPNOTSUPP -> iov 缓冲 EFAULT。此前缓冲前查、
         * namelen=0 EINVAL、OOB 静默。 */
        iovcnt = uk_iov_snapshot(k, m.iov, m.iovlen, snap, 2);
        if (iovcnt < 0) return iovcnt;
        if (m.name && (int32_t)m.namelen < 0) return -UK_EINVAL;
        if (m.name && m.namelen) {
            uk_sock *hs0 = uk_sock_of(k, &k->fds[a0]);
            if (hs0 && hs0->family == UK_AF_NETLINK) {
                uint32_t pid, groups;
                e = uk_nl_addr_parse(k, (uint32_t)m.name, m.namelen,
                                     &pid, &groups);
                if (e) return e;
            } else if (hs0 && hs0->hostfd >= 0) {
                struct sockaddr_storage sa; socklen_t sl;
                e = uk_host_addr_read(k, hs0, (uint32_t)m.name,
                                      m.namelen, &sa, &sl);
                if (e) return e;
            } else {
                e = uk_sock_addr_parse(k, (uint32_t)m.name,
                                       m.namelen, path,
                                       sizeof(path), &abstract);
                if (e) return e;
            }
        }
        npass = uk_cmsg_parse_rights(k, m.control, m.controllen, pass);
        if (npass < 0) return npass;
        { uk_sock *hs0 = uk_sock_of(k, &k->fds[a0]);
          if (hs0 && hs0->hostfd >= 0 && npass > 0) {
              uk_pass_release(k, pass, npass);
              return -UK_EPERM;   /* INET SCM_RIGHTS 宿主 EPERM */
          }
          if (hs0 && (a2 & 1u) && hs0->type != 1) {
              uk_pass_release(k, pass, npass);
              return -UK_EOPNOTSUPP;      /* MSG_OOB 非 stream */
          } }
        for (i = 0; i < iovcnt; i++) {
            uint64_t base = snap[i * 2], len = snap[i * 2 + 1];
            if (len && (base > UK_MEM || len > UK_MEM ||
                        base + len > UK_MEM ||
                        uk_mem_check(k, (uint32_t)base,
                                     (uint32_t)len, 1))) {
                uk_pass_release(k, pass, npass);
                return -UK_EFAULT;
            }
        }
        if (m.name && m.namelen) {
            uk_sock *hs = uk_sock_of(k, &k->fds[a0]);
            if (hs && hs->family == UK_AF_NETLINK) {
                uint32_t pid, groups;
                e = uk_nl_addr_parse(k, (uint32_t)m.name, m.namelen,
                                     &pid, &groups);
                if (e) { uk_pass_release(k, pass, npass); return e; }
                if (pid != 0) { uk_pass_release(k, pass, npass);
                                return -UK_ECONNREFUSED; }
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
                /* 本体 phase17: INET sendmsg 显式目标对端面
                 * 评估 (stub/loopback/宿主三路同评, 只放行)。 */
                if (hs->family == 2 || hs->family == 10)
                    uk_sock_hook_addr(k, hs->family, hs->type, "sendto",
                                 "sendmsg", hs->se_label, &sa);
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
                            (a2 & 1u ? MSG_OOB : 0) | /* phase45 */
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
                if (hr > 0) { /* lk25: 同 sendto 到达面 */
                    uk_sock *hp = uk_hostfd_peer(k, hs);
                    if (hp) uk_sock_owner_notify(k, hp, !!(a2 & 1u));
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
        /* 本体 phase17: INET sendmsg 无名 (已连接) 对端面
         * 同评; 显式目标宿主面已在上方评估返回不双记,
         * netlink/unix 面 family 不命中。只放行。 */
        { uk_sock *hs = uk_sock_of(k, &k->fds[a0]);
          if (hs && hs->hostfd >= 0 &&
              (hs->family == 2 || hs->family == 10))
              uk_sock_hook(k, hs->family, hs->type, "sendto",
                           "sendmsg", hs->se_label); }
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
        /* linux_kernel phase17: msg_name 非空 namelen<0
         * EINVAL 前查, 数据不消费 (宿主实测); name 空
         * namelen 任意值不动。 */
        if (m.name && (int32_t)m.namelen < 0) return -UK_EINVAL;
        { uk_sock *hs = uk_sock_of(k, &k->fds[a0]);
          /* phase19: 队列面 iov 不前查 (copy 时序), 宿主
           * 转发面 (hostfd 且无队列段) 仍前查。 */
          iovcnt = uk_iov_snapshot(k, m.iov, m.iovlen, snap,
                      hs && hs->hostfd >= 0 && !hs->head ? 0 : 2); }
        if (iovcnt < 0) return iovcnt;
        /* phase19: 坏 control 不前查 EFAULT, 核心按 CTRUNC
         * 口径处理 (宿主实测成功消费 controllen=0)。 */
        r = uk_sock_recv_core(k, a0, snap, iovcnt, a2,
                              (uint32_t)m.control,
                              m.controllen > (1u << 20)
                                  ? (1u << 20)
                                  : (uint32_t)m.controllen,
                              &ctrl_len, &msg_flags,
                              src, &src_abs, &spid, &suid, &sgid);
        if (r < 0) return r;
        /* 本体 phase17/19: INET recvmsg 对端面评估 (宿主转发
         * 与 loopback 队列两面同评, 队列面带源地址评
         * node 类 phase19, 只放行)。 */
        { uk_sock *hs = uk_sock_of(k, &k->fds[a0]);
          if (hs && (hs->family == 2 || hs->family == 10))
              uk_sock_hook_recv_src(k, hs, "recvmsg", src, src_abs); }
        /* linux_kernel phase17: 源地址 move 先于 msghdr
         * 写回: 坏 msg_name (namelen>0) EFAULT、namelen
         * 写回实际长度、controllen/flags 不动、数据已
         * 消费 (宿主实测); 此前假成功 namelen=0。 */
        { uint32_t alen = 0;
          if (m.name) {
              uint8_t abuf[112];
              alen = uk_src_addr_buf(uk_sock_of(k, &k->fds[a0]),
                                     src, src_abs, abuf);
              if (m.namelen &&
                  uk_copy_to_user_partial(k, (uint32_t)m.name, abuf, /* CVE phase54 */
                           m.namelen < alen ? m.namelen : alen)) {
                  if (!uk_mem_check(k, a1 + 8, 4, 2))
                      uk_mem_direct_write70(k, a1 + 8, &alen, 4); /* phase72 */
                  return -UK_EFAULT;
              }
          }
          m.namelen = alen; }
        /* SO_PASSCRED: 无 SCM_RIGHTS 时附 SCM_CREDENTIALS。
         * linux_kernel phase19 宿主逐形: cap<16 controllen=0
         * +CTRUNC 不写; cap16..27 截断 cmsg (cmsg_len=cap)
         * controllen=cap+CTRUNC; cap28..32 controllen=cap;
         * cap>=33 controllen=32; 坏 control 成功
         * controllen=0 flags 不加 CTRUNC。此前 cap<28 不附、
         * ctrl_len 恒 32、坏 control EFAULT。 */
        { uk_sock *s = uk_sock_of(k, &k->fds[a0]);
          /* init-boot phase31: SO_PASSSEC 附 SCM_SECURITY
           * (type 3) 对端标, 与 SCM_CREDENTIALS 可同附
           * (credentials 在前); 截断口径同 credentials
           * 面推广: cap<16 只 CTRUNC, 坏 control 成功
           * controllen=0 不加 CTRUNC, 只放行。 */
          if (s && (s->passcred || s->passsec) && !ctrl_len &&
              !(msg_flags & 8)) {
              uint32_t cap = !m.control ? 0
                             : m.controllen > 256 ? 256
                                                 : (uint32_t)m.controllen;
              const char *lab = s->se_label;
              uint32_t ll, sec_len, sec_tot, cred_tot, total,
                       need, wlen;
              uint8_t cbuf[256];
              if (s->peer >= 0 && s->peer < UK_NSOCK &&
                  k->socks[s->peer].used &&
                  k->socks[s->peer].gen == s->peer_gen &&
                  k->socks[s->peer].se_label[0])
                  lab = k->socks[s->peer].se_label;
              if (!lab[0]) lab = "u:object_r:unlabeled:s0";
              ll = (uint32_t)strlen(lab) + 1;
              sec_len = 16 + ll;
              sec_tot = (sec_len + 7) & ~7u;
              cred_tot = s->passcred ? 32 : 0;
              total = cred_tot + (s->passsec ? sec_tot : 0);
              need = (s->passcred ? 28 : 0) +
                     (s->passsec ? cred_tot + sec_len : 0);
              if (cap < 16) {
                  msg_flags |= 8;
              } else {
                  memset(cbuf, 0, sizeof(cbuf));
                  if (s->passcred) {
                      uk_put64(cbuf, 0,
                               cap < 28 && !s->passsec
                                   ? cap : 28);
                      uk_put32(cbuf, 8, 1);
                      uk_put32(cbuf, 12, 2); /* SCM_CREDENTIALS */
                      uk_put32(cbuf, 16,
                               uk_pid_for_viewer(k, p, spid));
                      uk_put32(cbuf, 20, suid);
                      uk_put32(cbuf, 24, sgid);
                  }
                  if (s->passsec) {
                      uint8_t *sp = cbuf + cred_tot;
                      uint32_t avail = cap > cred_tot
                                           ? cap - cred_tot : 0;
                      uk_put64(sp, 0,
                               avail < sec_len ? avail
                                               : sec_len);
                      uk_put32(sp, 8, 1);
                      uk_put32(sp, 12, 3); /* SCM_SECURITY */
                      memcpy(sp + 16, lab, ll);
                  }
                  wlen = cap < total ? cap : total;
                  /* CVE phase54: control 跨页部分写前缀落地,
                   * 成功回 controllen=0 flags 不加 CTRUNC
                   * (宿主实测); 全坏同旧面不写。 */
                  if (!uk_copy_to_user_partial(k, (uint32_t)m.control,
                                               cbuf, wlen)) {
                      ctrl_len = cap < total ? cap : total;
                      if (cap < need) msg_flags |= 8;
                  }
              }
          } }
        /* 写回 msghdr: namelen/controllen/flags */
        { uint8_t b[56];
          if (uk_mem_check(k, a1, 56, 3)) return -UK_EFAULT;
          memcpy(b, k->mem + a1, 56);
          if (m.name) uk_put32(b, 8, m.namelen); /* phase17 已 move */
          uk_put64(b, 40, ctrl_len);
          uk_put32(b, 48, (uint32_t)msg_flags);
          uk_mem_direct_write70(k, a1, b, 56); } /* phase72 */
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
            k->reg[2] = nr == 243 ? a3 & ~0x10000u : a3; /* phase46 WAITFORONE=0x10000, WAITALL=0x100 下传 */
            k->reg[8] = nr == 269 ? 211 : 212;
            r = uk_sock_sys(k, k->reg[8]);
            k->reg[8] = save8; k->reg[1] = save1; k->reg[2] = save2;
            if (r < 0) return done ? (int32_t)done : r;
            if (uk_mem_check(k, maddr + 56, 4, 2)) return -UK_EFAULT;
            { uint32_t v = (uint32_t)r;
              uk_mem_direct_write70(k, maddr + 56, &v, 4); } /* phase72 */
            done++;
            if (nr == 243 && (a3 & 0x10000u)) break; /* phase46 MSG_WAITFORONE */
        }
        return (int32_t)done;
    }
    case 210: { /* shutdown(fd, how) */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        if (a1 > 2) return -UK_EINVAL;
        /* phase42: AF_NETLINK shutdown 三形宿主实测均
         * EOPNOTSUPP, poll 恒 OUT 不变面; 旧面假成功
         * 落 shutdown_rd/wr 改 poll/recv 面。 */
        if (s->family == UK_AF_NETLINK) return -UK_EOPNOTSUPP;
        if (s->hostfd >= 0) {
            int first_wr = (a1 == 1 || a1 == 2) && !s->shutdown_wr;
            if (shutdown(s->hostfd, (int)a1)) return uk_host_err();
            if (a1 == 0 || a1 == 2) s->shutdown_rd = 1;
            if (a1 == 1 || a1 == 2) s->shutdown_wr = 1;
            /* lk25: hostfd 对端 shutdown_wr 发 FASYNC,
             * SHUT_RD 不发 (宿主实测, 同 unix lk24) */
            if (first_wr) {
                uk_sock *hp = uk_hostfd_peer(k, s);
                if (hp) uk_sock_owner_notify(k, hp, 0);
            }
            uk_service_waiters(k);
            return 0;
        }
        /* phase41: AF_UNIX 未连接 stream shutdown 成功
         * (宿主实测, poll 随之变面); AF_INET 未连接
         * ENOTCONN (宿主实测, 多走 hostfd 面)。 */
        if ((s->type == 1 || s->type == 5) && !s->connected &&
            !s->listening && s->family != 1)
            return -UK_ENOTCONN;
        if (a1 == 0 || a1 == 2) s->shutdown_rd = 1;
        if ((a1 == 1 || a1 == 2) && !s->shutdown_wr) {
            uk_sock *peer;
            s->shutdown_wr = 1;
            /* lk24: 对端 shutdown_wr 发 FASYNC (SHUT_RD
             * 不发, 宿主实测) */
            peer = uk_sock_peer(k, s);
            if (peer) uk_sock_owner_notify(k, peer, 0);
        }
        uk_service_waiters(k);
        return 0;
    }
    case 208: case 209: { /* setsockopt / getsockopt */
        uk_sock *s;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        s = uk_sock_of(k, &k->fds[a0]);
        if (!s) return -UK_ENOTSOCK;
        /* phase18: setsockopt optlen<0 入口 EINVAL (先于 level/
         * opt/本体, 宿主逐形); getsockopt cap<0 在 level 分发
         * 后判 (坏 level 先回家族码)。 */
        if (nr == 208 && (int32_t)a4 < 0) return -UK_EINVAL;
        if (nr == 209 && a1 == 1 && a2 == 31) {
            /* SO_PEERSEC (本体 phase3): 对端标, 无对端回本端标
             * (sockcreate 落标/创建者域); 不透传宿主。 */
            const char *lab = s->se_label;
            uint32_t cap, ll;
            if (s->peer >= 0 && s->peer < UK_NSOCK &&
                k->socks[s->peer].used &&
                k->socks[s->peer].gen == s->peer_gen &&
                k->socks[s->peer].se_label[0])
                lab = k->socks[s->peer].se_label;
            if (!lab[0]) lab = "u:object_r:unlabeled:s0";
            if (uk_mem_check(k, a4, 4, 3)) return -UK_EFAULT;
            memcpy(&cap, k->mem + a4, 4);
            if ((int32_t)cap < 0) return -UK_EINVAL; /* phase18 */
            ll = (uint32_t)strlen(lab) + 1;
            if (cap && uk_copy_to_user_partial(k, a3,
                                (const uint8_t *)lab,
                                cap < ll ? cap : ll)) /* CVE phase53 */
                return -UK_EFAULT;
            uk_mem_direct_write70(k, a4, &ll, 4); /* phase72 */
            return 0;
        }
        if (s->hostfd >= 0) {                  /* 全 level 透传宿主 */
            if (nr == 208) {
                if (a4 && uk_mem_check(k, a3, a4, 1)) {
                    /* phase18: 本体坏时 level 分发先于 copy 的
                     * 家族 (inet/netlink 坏 level 92, unix 95)
                     * 不误报 EFAULT; 合理 level 维持 copy 先
                     * EFAULT (SOL/TCP 宿主逐形)。 */
                    int plausible = a1 == 1 ||
                        ((s->family == 2 || s->family == 10) &&
                         (a1 == 0 || a1 == 6 || a1 == 17 ||
                          a1 == 41 || a1 == 132)) ||
                        (s->family == UK_AF_NETLINK && a1 == 270);
                    if (!plausible)
                        return -(s->family == 1 ? UK_EOPNOTSUPP
                                                : UK_ENOPROTOOPT);
                    return -UK_EFAULT;
                }
                if (setsockopt(s->hostfd, (int)a1, (int)a2,
                               a4 ? k->mem + a3 : NULL, a4))
                    return uk_host_err();
                if (a1 == 1 && (a2 == 20 || a2 == 21) && a4 >= 16) {
                    /* phase49: SNDTIMEO 同登记 (此前只记
                     * RCVTIMEO, hostfd 满缓冲阻塞 send 重放
                     * 超时 -1 永等, 宿主 send 自身超时回
                     * EAGAIN 后仍被登记重放)。 */
                    int64_t sec, usec;
                    memcpy(&sec, k->mem + a3, 8);
                    memcpy(&usec, k->mem + a3 + 8, 8);
                    if (a2 == 20)
                        s->rcvtimeo_ms = sec || usec
                            ? sec * 1000 + usec / 1000 : -1;
                    else
                        s->sndtimeo_ms = sec || usec
                            ? sec * 1000 + usec / 1000 : -1;
                }
                return 0;
            }
            { uint32_t cap; socklen_t sl;
              if (uk_mem_check(k, a4, 4, 3)) return -UK_EFAULT;
              memcpy(&cap, k->mem + a4, 4);
              if ((int32_t)cap < 0) {
                  /* phase18: level 分发先判, 宿主临时缓冲取
                   * 真 errno (坏 level 95/92, SOL EINVAL),
                   * 长度不动。 */
                  uint8_t tmp[4];
                  sl = (socklen_t)-1;
                  if (getsockopt(s->hostfd, (int)a1, (int)a2,
                                 tmp, &sl))
                      return uk_host_err();
                  return -UK_EINVAL;
              }
              if (!cap) {                      /* cap0 宿主语义 */
                  sl = 0;
                  if (getsockopt(s->hostfd, (int)a1, (int)a2,
                                 NULL, &sl))
                      return uk_host_err();
                  uk_mem_direct_write70(k, a4, &sl, 4); /* phase72 */
                  return 0;
              }
              if (cap <= 8192 || uk_mem_check(k, a3, cap, 2)) {
                  /* phase18: 临时缓冲先取宿主结果, 未知 opt/
                   * 坏 level 先于本体 copy 回 92/95 且长度
                   * 不动; 本体坏成功面回 EFAULT 长度不动
                   * (SO_ERROR 清除副作用同宿主)。 */
                  uint8_t tmp[8192];
                  sl = cap < 8192 ? (socklen_t)cap : 8192;
                  if (getsockopt(s->hostfd, (int)a1, (int)a2,
                                 tmp, &sl))
                      return uk_host_err();
                  if (uk_copy_to_user_partial(k, a3, tmp,
                                              (uint32_t)sl)) /* CVE phase53 */
                      return -UK_EFAULT;
                  uk_mem_direct_write70(k, a4, &sl, 4); /* phase72 */
                  return 0;
              }
              sl = cap;
              if (getsockopt(s->hostfd, (int)a1, (int)a2,
                             k->mem + a3, &sl))
                  return uk_host_err();
              uk_mem_direct_write70(k, a4, &sl, 4); /* phase72 */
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
            /* phase18: netlink 已知 opt cap<4 EINVAL (未知 opt
             * 先 92, 宿主逐形), 长度不动。 */
            if ((int32_t)cap < 4) return -UK_EINVAL;
            if (cap && uk_copy_to_user_partial(k, a3,
                                (const uint8_t *)&v,
                                cap < 4 ? cap : 4)) /* CVE phase53 */
                return -UK_EFAULT;
            { uint32_t outlen = 4; uk_mem_direct_write70(k, a4, &outlen, 4); } /* phase72 */
            return 0;
        }
        /* phase18: 坏 level 家族码 (unix 95, netlink 92),
         * 先于 optlen<4 与本体 copy, 宿主逐形。 */
        if (a1 != 1)
            return -(s->family == UK_AF_NETLINK ? UK_ENOPROTOOPT
                                                : UK_EOPNOTSUPP);
        if (nr == 208) {
            uint32_t v = 0;
            /* phase18: SOL_SOCKET optlen<4 EINVAL 不生效
             * (未知 opt 同), 此前当 v=0 假成功。 */
            if (a4 < 4) return -UK_EINVAL;
            if (uk_mem_check(k, a3, 4, 1)) return -UK_EFAULT;
            memcpy(&v, k->mem + a3, 4);
            switch (a2) {
            case 2: s->reuseaddr = v != 0; return 0;      /* REUSEADDR */
            case 7: s->sndbuf = v < 4096 ? 4096 : v; return 0;
            case 8: s->rcvbuf = v < 4096 ? 4096 : v; return 0;
            case 9: case 12: return 0;  /* KEEPALIVE/PRIORITY 接受登记 */
            case 10: {                 /* SO_OOBINLINE phase21 真开关 */
                s->oob_inline = v != 0;
                if (s->hostfd >= 0) {  /* phase45 同步宿主 TCP */
                    int hv = s->oob_inline;
                    setsockopt(s->hostfd, SOL_SOCKET, SO_OOBINLINE,
                               &hv, sizeof(hv));
                }
                if (s->oob_inline) {
                    /* 排队 urgent 转普通 (宿主实测) */
                    uk_sockseg *g = uk_sock_oob_seg(s);
                    if (g) g->oob = 0;
                    s->mark_valid = 0; s->mark_off = 0;
                }
                return 0; }
            case 13:                              /* LINGER 接受登记 */
                if (a4 < 8) return -UK_EINVAL;    /* phase18 */
                return 0;
            case 16: s->passcred = v != 0; return 0;
            case 34: s->passsec = v != 0; return 0; /* init-boot phase30 SO_PASSSEC */
            case 29: case 35: /* init-boot phase30 SO_TIMESTAMP/NS 互斥末设胜 */
                s->timestamping = v ? (a2 == 29 ? 1 : 2) : 0;
                if (s->hostfd >= 0) {
                    int hv = v != 0;
                    setsockopt(s->hostfd, SOL_SOCKET, (int)a2,
                               &hv, sizeof(hv));
                }
                return 0;
            case 20: case 21: {                   /* RCVTIMEO/SNDTIMEO */
                int64_t sec, usec;
                if (a4 < 16) return -UK_EINVAL;   /* phase18 */
                if (uk_mem_check(k, a3, 16, 1))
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
            /* phase18: SOL 内 cap<0 EINVAL 先于 opt 分发
             * (未知 opt 同), 长度不动。 */
            if ((int32_t)cap < 0) return -UK_EINVAL;
            memset(buf, 0, sizeof(buf));
            switch (a2) {
            case 2: v = (uint32_t)s->reuseaddr; break;
            case 3: v = (uint32_t)s->type; break;         /* SO_TYPE */
            case 4: v = (uint32_t)s->so_error;            /* SO_ERROR 取清 */
                    s->so_error = 0; break;
            case 7: v = s->sndbuf; break;
            case 8: v = s->rcvbuf; break;
            case 9: case 12: v = 0; break;
            case 10: v = (uint32_t)s->oob_inline; break;
            case 16: v = (uint32_t)s->passcred; break;
            case 34: v = (uint32_t)s->passsec; break; /* init-boot phase30 */
            case 29: v = s->timestamping == 1; break; /* init-boot phase30 */
            case 35: v = s->timestamping == 2; break;
            case 30: v = (uint32_t)s->listening; break;   /* SO_ACCEPTCONN */
            case 38: v = (uint32_t)s->protocol; break;    /* SO_PROTOCOL */
            case 39: v = (uint32_t)s->family; break;      /* SO_DOMAIN */
            case 17:                                      /* SO_PEERCRED */
                if (s->family == UK_AF_NETLINK) {
                    uk_put32(buf, 0, 0);                  /* 内核端 */
                    uk_put32(buf, 4, 0);
                    uk_put32(buf, 8, 0);
                } else {
                    /* phase13 peer pid 观察者视图 */
                    uk_put32(buf, 0, uk_pid_for_viewer(k, p, s->peer_pid));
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
            /* phase18: 写回长度 min(cap,outlen) (cap0 成功
             * 长度 0、cap2 部分写长度 2), 本体坏 EFAULT
             * 长度不动; SO_ERROR 取清副作用同宿主。 */
            { uint32_t n = cap < outlen ? cap : outlen;
              if (n && uk_copy_to_user_partial(k, a3, buf, n)) /* CVE phase53 */
                  return -UK_EFAULT;
              uk_mem_direct_write70(k, a4, &n, 4); } /* phase72 */
            return 0;
        }
    }
    case 19: { /* eventfd2(initval, flags) */
        int i, fd;
        if (a1 & ~0x80801u) return -UK_EINVAL; /* SEMAPHORE|NONBLOCK|CLOEXEC */
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        for (i = 0; i < UK_NEVENTFD; i++)
            if (!k->eventfds[i].used) break;
        if (i == UK_NEVENTFD) return -UK_ENOSPC;
        fd = uk_alloc_fd(k);
        if (fd < 0) return -UK_EMFILE;
        memset(&k->eventfds[i], 0, sizeof(uk_eventfd));
        k->eventfds[i].used = 1; k->eventfds[i].ref = 1;
        k->eventfds[i].counter = a0;
        k->eventfds[i].semaphore = !!(a1 & 1u);
        memset(&k->fds[fd], 0, sizeof(uk_fd));
        k->fds[fd].used = 1; k->fds[fd].kind = UK_FD_EVENTFD;
        k->fds[fd].obj = i;
        k->fds[fd].flags = 2u | (a1 & (0x800u | 0x80000u));
        k->fds[fd].ofd = uk_ofd_new_host(k); /* phase7 计数 */
        k->fds[fd].ctx = uk_label_for_path(k->pol, "/dev/eventfd");
        k->fds[fd].gen = ++k->fd_gen_ctr;
        return fd;
    }
    case 20: { /* epoll_create1(flags): guest fd 对应宿主 epoll 实例 */
        int i, fd;
        if (a0 & ~0x80000u) return -UK_EINVAL;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        for (i = 0; i < UK_NEPOLL; i++)
            if (!k->epolls[i].used) break;
        if (i == UK_NEPOLL) return -UK_ENOSPC;
        fd = uk_alloc_fd(k);
        if (fd < 0) return -UK_EMFILE;
        memset(&k->epolls[i], 0, sizeof(uk_epoll));
        k->epolls[i].used = 1; k->epolls[i].ref = 1;
        k->epolls[i].hostfd = epoll_create1(EPOLL_CLOEXEC);
        /* 宿主 epoll 不可用时 hostfd=-1 回退扫描, guest 仍成功 */
        memset(&k->fds[fd], 0, sizeof(uk_fd));
        k->fds[fd].used = 1; k->fds[fd].kind = UK_FD_EPOLL;
        k->fds[fd].obj = i;
        k->fds[fd].flags = 2u | (a0 & 0x80000u);
        k->fds[fd].ofd = uk_ofd_new_host(k); /* phase7 计数 */
        k->fds[fd].ctx = uk_label_for_path(k->pol, "/dev/epoll");
        k->fds[fd].gen = ++k->fd_gen_ctr;
        return fd;
    }
    case 21: { /* epoll_ctl(epfd, op, fd, event*) */
        uk_epoll *ep;
        uint32_t events = 0;
        uint64_t data = 0;
        int found = -1, is_vgpu = 0;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind != UK_FD_EPOLL) return -UK_EINVAL; /* fuzz phase3 */
        ep = &k->epolls[k->fds[a0].obj];
        if (!ep->used) return -UK_EBADF;
        if (a2 >= UK_NFD || !k->fds[a2].used) {
            /* phase70: 合成 DRM fd (fence/syncobj/lease/
             * alias) 可 epoll, 同真 sync_file; 未知号
             * 仍 -EBADF 零副作用 */
            if (!k->vgpu || (int32_t)a2 < 0 ||
                uk_vgpu_guest_fd_get_cloexec(k->vgpu,
                                             (int32_t)a2) == -2)
                return -UK_EBADF;
            is_vgpu = 1;
        }
        if (a2 == a0) return -UK_EINVAL;
        if (!is_vgpu && k->fds[a2].kind == UK_FD_EPOLL)
            return -UK_EINVAL;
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
        /* CVE phase102: 合法 op 先摘死条目 (在途丢弃/
         * 末关陈旧面), 坏 op/坏 event 已在上方拒零副作用。 */
        if (a1 == 1 || a1 == 2 || a1 == 3)
            uk_epoll_prune_dead102(k, ep);
        found = uk_epoll_find_ent(ep, (int)a2,
                                  is_vgpu ? 0 : k->fds[a2].gen,
                                  is_vgpu);
        if (a1 == 1) {                         /* EPOLL_CTL_ADD */
            uk_epoll_ent *en;
            if (found >= 0) return -UK_EEXIST;
            if (!is_vgpu &&
                (k->fds[a2].kind == UK_FD_FILE ||
                 k->fds[a2].kind == UK_FD_HOSTFILE ||
                 k->fds[a2].kind == UK_FD_DIR))
                return -UK_EPERM;              /* 普通文件不可 epoll */
            if (!is_vgpu && k->fds[a2].kind == UK_FD_STDIO &&
                k->stdio_host) {
                /* DIRECT-EXEC-INIT4: 直通普通文件标准通道
                 * 同普通文件不可 epoll (旧面桥扫描假成功+
                 * 恒就绪); 管道/套接字通道可 epoll, 就绪
                 * 经 uk_poll_rev 宿主真 poll。 */
                struct stat hs;
                if (fstat(k->fds[a2].obj, &hs) == 0 &&
                    S_ISREG(hs.st_mode))
                    return -UK_EPERM;
            }
            if (ep->n >= UK_EPOLL_ENT) return -UK_ENOSPC;
            en = &ep->ent[ep->n];
            memset(en, 0, sizeof(*en));
            en->fd = (int)a2;
            en->gen = is_vgpu ? 0 : k->fds[a2].gen;
            en->vgpu = is_vgpu;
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
        int i;
        int64_t tmo_ms;
        int ready = 0;
        uint64_t saved_mask = 0;
        int have_mask = 0;
        int delivered_fd[UK_EPOLL_ENT];
        uint32_t delivered_gen[UK_EPOLL_ENT];
        int ndelivered = 0;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind != UK_FD_EPOLL) return -UK_EINVAL; /* fuzz phase3 */
        ep = &k->epolls[k->fds[a0].obj];
        if (!ep->used) return -UK_EBADF;
        if ((int32_t)a2 <= 0 || a2 > 1024) return -UK_EINVAL;
        /* CVE phase52: events 不整段预检, 逐事件 put_user;
         * 无就绪坏缓冲回 0/阻塞同宿主, 中途故障回已集数。 */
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
         * lk47: per-thread 保存防重放重复保存/并发互踩。 */
        if (have_mask) uk_poll_mask_install(k, p, saved_mask);
        /* fd 已关条目摘除 (含宿主 DEL/桥关闭); phase70
         * 合成 DRM fd 以 poll 未知判定已关摘除, 未关保留 */
        for (i = 0; i < ep->n; i++) {
            int tfd = ep->ent[i].fd;
            if (ep->ent[i].vgpu) {
                if (uk_vgpu_epoll_rev(k, tfd, 1) < 0) {
                    uk_epoll_ent_remove(k, ep, i);
                    i--;
                }
                continue;
            }
            /* CVE phase91/95: 原号已关但 dup/跨进程同 gen
             * 持有者保活不摘, 全部 fd 关闭才摘除。 */
            if (!uk_epoll_live_fd95(k, &ep->ent[i])) {
                uk_epoll_ent_remove(k, ep, i);
                i--;
            }
        }
        uk_hostfd_async_scan(k); /* lk41: epoll 汇合点 */
        uk_epoll_refresh_bridges(k, ep);
        if (ep->hostfd >= 0) {
            /* 宿主 epoll 就绪预言机: maxevents 与 guest 一致,
             * ET/ONESHOT 未投递条目由宿主保留/禁用语义决定 */
            struct epoll_event hev[UK_EPOLL_ENT];
            int hn = epoll_wait(ep->hostfd, hev,
                                (int)a2 > UK_EPOLL_ENT ? UK_EPOLL_ENT : (int)a2, 0);
            int j;
            if (hn < 0) hn = 0;                /* EINTR 等: 重放再查 */
            for (j = 0; j < hn && ready < (int)a2; j++) {
                int tfd = (int)(hev[j].data.u64 & 0xffffffffu);
                uint32_t tgen = (uint32_t)(hev[j].data.u64 >> 32);
                int idx = uk_epoll_find_ent(ep, tfd, tgen, 0);
                uk_epoll_ent *en;
                uint32_t rev;
                if (idx < 0) continue;         /* 已摘除的宿主事件 */
                en = &ep->ent[idx];
                if (en->disabled) continue;    /* ONESHOT 已禁用 */
                { uk_fd *lfd95 = uk_epoll_live_fd95(k, en);
                  if (!lfd95) continue; /* CVE phase91/95 全关 */
                if (en->bridge) {
                    rev = uk_poll_rev(k, lfd95, NULL) &
                          (en->events | UK_EPOLLERR | UK_EPOLLHUP);
                } else {
                    uk_sock *s = uk_sock_of(k, lfd95);
                    rev = hev[j].events &
                          (en->events | UK_EPOLLERR | UK_EPOLLHUP);
                    if (s && s->head && (en->events & UK_EPOLLIN))
                        rev |= UK_EPOLLIN;     /* DNS stub 队列 */
                }
                if (!rev) continue;
                if (uk_epoll_event_write(k, a1 +
                                         (uint32_t)ready * 16,
                                         rev, en->data)) {
                    uk_poll_mask_restore_cur(k, p); /* CVE phase52 */
                    return ready ? ready : -UK_EFAULT;
                }
                if (en->events & UK_EPOLLONESHOT) en->disabled = 1;
                if (ndelivered < UK_EPOLL_ENT) {
                    delivered_fd[ndelivered] = tfd;
                    delivered_gen[ndelivered] = tgen;
                    ndelivered++;
                }
                ready++;
                } /* CVE phase95 lfd95 块 */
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
            { int dr = uk_epoll_scan_deliver(k, ep, i, a1, ready);
              if (dr < 0) { /* CVE phase52 中途故障回已集数 */
                  uk_poll_mask_restore_cur(k, p);
                  return ready ? ready : -UK_EFAULT;
              }
              if (dr) ready++; }
        }
        if (ready || tmo_ms == 0) {
            uk_poll_mask_restore_cur(k, p); /* lk47 */
            return ready;
        }
        if (ep->n == 0) { /* MODULE-EMBED-API phase22: epoll
            空集 (无注册条目) 纯睡面, 同 ppoll nfds=0/pselect6
            空集 5ms 切片真睡至超时 (预算内), embed cancel/
            deadline 切片内打断回 -EINTR, 直睡四账同入账点
            口径; 旧面走 kind5 阻塞重放计 idle 不计直睡。
            超时回 0 (Linux 语义)。有条目 (含 ONESHOT 禁用)
            不入此面, 仍走阻塞重放。 */
            uint64_t want = tmo_ms < 0 ? 10000000000ull
                                       : (uint64_t)tmo_ms * 1000000ull;
            struct timespec req;
            if (want > k->sleep_budget_ns - k->sleep_used_ns)
                want = k->sleep_budget_ns > k->sleep_used_ns
                     ? k->sleep_budget_ns - k->sleep_used_ns : 0;
            uk_sleep_install();
            { uint64_t slept = 0; int se = 0;
              struct timespec dt0, dt1; /* phase22 直睡实测 */
              if (k->embed_cancel)
                  clock_gettime(CLOCK_MONOTONIC, &dt0);
              while (slept < want) {
                  uint64_t chunk = want - slept;
                  if (chunk > 5000000ull) chunk = 5000000ull;
                  req.tv_sec = (time_t)(chunk / 1000000000ull);
                  req.tv_nsec = (long)(chunk % 1000000000ull);
                  { uint32_t mpid = k->mm_owner;
                    int depth = uk_kern_drop_all();
                    se = nanosleep(&req, NULL);
                    uk_kern_resume_all(k, depth, mpid); }
                  if (se) break;
                  slept += chunk;
                  if (slept < want && uk_embed_stop(k)) { se = 1; break; }
              }
              k->sleep_used_ns += slept;
              if (k->embed_cancel) { /* phase22 直睡四账 */
                  int64_t dms22;
                  clock_gettime(CLOCK_MONOTONIC, &dt1);
                  dms22 = (int64_t)(dt1.tv_sec - dt0.tv_sec) * 1000 +
                      (dt1.tv_nsec - dt0.tv_nsec) / 1000000;
                  k->embed_direct_sleep_calls++;
                  k->embed_direct_sleep_ms += dms22;
                  if (dms22 > k->embed_direct_sleep_max_ms)
                      k->embed_direct_sleep_max_ms = dms22;
                  if (k->embed_direct_sleep_calls == 1 ||
                      dms22 < k->embed_direct_sleep_min_ms)
                      k->embed_direct_sleep_min_ms = dms22;
              }
              uk_poll_mask_restore_cur(k, p); /* lk47 */
              if (se) return -UK_EINTR;
              return 0; }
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
