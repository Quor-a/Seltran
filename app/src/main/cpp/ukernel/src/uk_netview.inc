/* uk_netview.inc — guest 网络视图与 DNS 文件面 (岡田 P0 网络缺口)。
 * 由 uk_f_slice.inc 在 uk_dir_add 之后 #include (同一翻译单元, 复用
 * uk_host_resolve/uk_memfs_path/uk_dir_add/uk_persist_whiteouted)。
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * 形态: 与 /proc/version 同一生成文件机制 (uk_procfs_gen 入口委托
 * uk_netview_gen, open 时快照进 hostfiles[].gen)。覆盖:
 *   /proc/net/{dev,tcp,udp,tcp6,udp6,route,uk_source}
 *   /proc/self/net/ 与 /proc/<pid>/net/ 别名 (glibc/工具真路径)
 *   /sys/class/net/<iface>/{address,operstate,mtu,ifindex,flags,
 *                           carrier,type}
 *   /etc/{resolv.conf,hosts,nsswitch.conf} 模拟维护 (见下)
 *
 * 真读原则 (不假造):
 * - 接口名/地址/flags 从宿主 getifaddrs 真读; MAC/mtu/operstate 先
 *   读宿主 /sys/class/net/<iface>/, 读不到再 ioctl
 *   SIOCGIFHWADDR/SIOCGIFMTU/SIOCGIFFLAGS; 计数器读宿主
 *   /proc/net/dev; 路由优先抄宿主 /proc/net/route 中本机接口行。
 * - getifaddrs 失败/为空时只给 lo (loopback 标准值) 并在
 *   /proc/net/uk_source 注明 fallback, 绝不编造 wlan0/eth0 状态。
 * - /proc/net/tcp|udp 从 guest socket 表 (k->socks, AF_INET 转发
 *   宿主 fd) 真读 getsockname/getpeername, 无 guest 连接即只有表头。
 * - resolv.conf: rootfs/memfs 已有非空真实文件绝不覆盖; 缺失或
 *   0 字节才生成, 且恒指向 DNS stub 127.0.0.53 (batch-093 架构,
 *   只借架构不抄 AGPL 代码): 专职线在 uk_sock.inc 拦截发往
 *   127.0.0.53:53 的 UDP 转宿主 resolver 并伪装源地址回包,
 *   私有 DNS/VPN 天然跟随宿主, guest 不直连公共 DNS。
 * - 网络权限走宿主 App 权限不绕过; 本文件只生成视图, 不开 socket
 *   数据面 (AF_INET 转发在 uk_sock.inc)。SELinux 只放行不拒绝,
 *   本面不新增拒绝点 (open 仍走既有 uk_hook_named 放行链)。
 *
 * 已知边界 (登记, 不冒充):
 * - Android 宿主无 /etc/resolv.conf 且 getifaddrs 可能受限: DNS
 *   走 127.0.0.53 stub 转宿主 resolver (uk_sock.inc 专职线),
 *   本面只负责把 resolv.conf 指过去; stub 未落地前 guest 解析
 *   仍会失败, 不以公共 DNS 冒充已通。
 * - ip/ss 的 netlink (AF_NETLINK) 不在本面, 仍由 socket 线决定;
 *   本面只保证文件视图 (cat/ifconfig 读 proc/sys 路径)。
 * - 计数器/默认网关在宿主 /proc/net 不可读时降级: 计数 0、路由
 *   只给直连网段, uk_source 逐项注明来源等级。
 */
#include <ifaddrs.h>
#include <net/if.h>
#include <stdarg.h>

#define UK_NV_MAXIF 16
/* 来源位 (uk_source 报告) */
#define UK_NV_SRC_IFADDRS  0x01  /* getifaddrs 成功且非空 */
#define UK_NV_SRC_LO_SYNTH 0x02  /* lo 为合成 (枚举无 lo/失败) */
#define UK_NV_SRC_COUNTERS 0x04  /* 计数器来自宿主 /proc/net/dev */
#define UK_NV_SRC_ROUTE    0x08  /* 路由抄宿主 /proc/net/route */

typedef struct {
    char name[16];
    unsigned flags;              /* IFF_* (getifaddrs/ioctl) */
    int has4;
    struct in_addr addr4, mask4;
    int has6;
    char addr6[48];
    unsigned char mac[6];
    int mac_known;
    int mtu, mtu_known;
    char oper[16];
    int oper_known;
    int ifindex;
    unsigned long long ctr[16];  /* /proc/net/dev 16 列 */
    int ctr_known;
} uk_nv_if;

/* ---- 小工具 ---- */
static int uk_nv_name_ok(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n >= 16) return 0;
    if (!strcmp(s, ".") || !strcmp(s, "..")) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.' || c == ':'))
            return 0;
    }
    return 1;
}
static int uk_nv_read_host(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "r");
    size_t n;
    if (!f) return -1;
    n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = 0;
    return (int)n;
}
/* 追加格式化文本, 截断安全; n 恒为已写长度 (< cap)。 */
static void uk_nv_app(char *out, size_t cap, int *n, const char *fmt, ...) {
    va_list ap;
    int r;
    if (!cap || *n < 0 || (size_t)*n >= cap - 1) return;
    va_start(ap, fmt);
    r = vsnprintf(out + *n, cap - (size_t)*n, fmt, ap);
    va_end(ap);
    if (r < 0) return;
    if ((size_t)r >= cap - (size_t)*n) *n = (int)cap - 1;
    else *n += r;
}
static void uk_nv_trim(char *s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                 s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = 0;
}

/* ---- 接口采集 (宿主真读) ---- */
static uk_nv_if *uk_nv_find(uk_nv_if *ifs, int *n, const char *name) {
    int i;
    for (i = 0; i < *n; i++)
        if (!strcmp(ifs[i].name, name)) return &ifs[i];
    if (*n >= UK_NV_MAXIF) return NULL;
    memset(&ifs[*n], 0, sizeof(ifs[*n]));
    snprintf(ifs[*n].name, sizeof(ifs[*n].name), "%s", name);
    return &ifs[(*n)++];
}
static void uk_nv_fill_sysfs(uk_nv_if *v) {
    char path[96], buf[128];
    int sfd;
    snprintf(path, sizeof(path), "/sys/class/net/%s/address", v->name);
    if (uk_nv_read_host(path, buf, sizeof(buf)) > 0) {
        unsigned int m[6];
        uk_nv_trim(buf);
        if (sscanf(buf, "%x:%x:%x:%x:%x:%x",
                   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
            int i;
            for (i = 0; i < 6; i++) v->mac[i] = (unsigned char)m[i];
            v->mac_known = 1;
        }
    }
    snprintf(path, sizeof(path), "/sys/class/net/%s/mtu", v->name);
    if (uk_nv_read_host(path, buf, sizeof(buf)) > 0 && atoi(buf) > 0) {
        v->mtu = atoi(buf);
        v->mtu_known = 1;
    }
    snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", v->name);
    if (uk_nv_read_host(path, buf, sizeof(buf)) > 0) {
        uk_nv_trim(buf);
        if (buf[0]) {
            snprintf(v->oper, sizeof(v->oper), "%.15s", buf);
            v->oper_known = 1;
        }
    }
    /* ioctl 兜底 (sysfs 受限时; Android wlan MAC 可能被系统掩码,
     * 读到什么报什么, 不还原不编造) */
    sfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sfd >= 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", v->name);
        if (!v->mac_known &&
            ioctl(sfd, SIOCGIFHWADDR, &ifr) == 0) {
            memcpy(v->mac, ifr.ifr_hwaddr.sa_data, 6);
            v->mac_known = 1;
        }
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", v->name);
        if (!v->mtu_known && ioctl(sfd, SIOCGIFMTU, &ifr) == 0 &&
            ifr.ifr_mtu > 0) {
            v->mtu = ifr.ifr_mtu;
            v->mtu_known = 1;
        }
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", v->name);
        if (!v->flags && ioctl(sfd, SIOCGIFFLAGS, &ifr) == 0)
            v->flags = (unsigned)ifr.ifr_flags;
        close(sfd);
    }
    if (!v->oper_known) {
        /* 按 IFF 位派生 (Linux 语义): lo 恒 unknown */
        if (!strcmp(v->name, "lo"))
            snprintf(v->oper, sizeof(v->oper), "unknown");
        else if (!(v->flags & IFF_UP))
            snprintf(v->oper, sizeof(v->oper), "down");
        else if (v->flags & IFF_RUNNING)
            snprintf(v->oper, sizeof(v->oper), "up");
        else
            snprintf(v->oper, sizeof(v->oper), "dormant");
    }
    if (!v->mtu_known)
        v->mtu = !strcmp(v->name, "lo") ? 65536 : 1500; /* 标注见 uk_source */
    v->ifindex = (int)if_nametoindex(v->name);
}
static int uk_nv_collect(uk_nv_if *ifs, int *src) {
    int n = 0, i, j;
    struct ifaddrs *ifa = NULL, *p;
    *src = 0;
    memset(ifs, 0, sizeof(uk_nv_if) * UK_NV_MAXIF);
    if (getifaddrs(&ifa) == 0 && ifa) {
        for (p = ifa; p; p = p->ifa_next) {
            uk_nv_if *v;
            if (!p->ifa_name || !uk_nv_name_ok(p->ifa_name)) continue;
            /* 别名 eth0:1 归并到主接口 */
            { char nm[16]; char *colon;
              snprintf(nm, sizeof(nm), "%s", p->ifa_name);
              colon = strchr(nm, ':');
              if (colon) *colon = 0;
              v = uk_nv_find(ifs, &n, nm); }
            if (!v) continue;
            v->flags |= p->ifa_flags;
            if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET &&
                !v->has4) {
                v->addr4 = ((struct sockaddr_in *)p->ifa_addr)->sin_addr;
                if (p->ifa_netmask)
                    v->mask4 =
                        ((struct sockaddr_in *)p->ifa_netmask)->sin_addr;
                v->has4 = 1;
            } else if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET6 &&
                       !v->has6) {
                inet_ntop(AF_INET6,
                          &((struct sockaddr_in6 *)p->ifa_addr)->sin6_addr,
                          v->addr6, sizeof(v->addr6));
                v->has6 = 1;
            }
        }
        freeifaddrs(ifa);
        if (n) *src |= UK_NV_SRC_IFADDRS;
    }
    /* lo 恒在 (Linux 语义; 枚举失败时只给 lo 并注明) */
    { int have_lo = 0;
      for (i = 0; i < n; i++) if (!strcmp(ifs[i].name, "lo")) have_lo = 1;
      if (!have_lo) {
          uk_nv_if *v = uk_nv_find(ifs, &n, "lo");
          if (v) {
              v->flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
              v->addr4.s_addr = htonl(0x7f000001u);
              v->mask4.s_addr = htonl(0xff000000u);
              v->has4 = 1;
              *src |= UK_NV_SRC_LO_SYNTH;
          }
      } }
    /* lo 第一, 其余按名排序 (确定性输出) */
    for (i = 0; i < n; i++)
        for (j = i + 1; j < n; j++) {
            int swap = 0;
            if (!strcmp(ifs[j].name, "lo") && strcmp(ifs[i].name, "lo"))
                swap = 1;
            else if (strcmp(ifs[i].name, "lo") &&
                     strcmp(ifs[j].name, "lo") &&
                     strcmp(ifs[i].name, ifs[j].name) > 0)
                swap = 1;
            if (swap) {
                uk_nv_if t = ifs[i]; ifs[i] = ifs[j]; ifs[j] = t;
            }
        }
    for (i = 0; i < n; i++) uk_nv_fill_sysfs(&ifs[i]);
    /* 计数器: 宿主 /proc/net/dev 真读 */
    { static char buf[8192];
      if (uk_nv_read_host("/proc/net/dev", buf, sizeof(buf)) > 0) {
          char *line = buf;
          while (line && *line) {
              char *nl = strchr(line, '\n');
              char *colon;
              if (nl) *nl = 0;
              colon = strchr(line, ':');
              if (colon) {
                  char nm[16];
                  const char *s = line;
                  size_t ln;
                  while (*s == ' ' || *s == '\t') s++;
                  ln = (size_t)(colon - s);
                  if (ln < sizeof(nm)) {
                      memcpy(nm, s, ln); nm[ln] = 0;
                      for (i = 0; i < n; i++)
                          if (!strcmp(ifs[i].name, nm)) {
                              char *q = colon + 1;
                              int c;
                              for (c = 0; c < 16; c++) {
                                  char *end = NULL;
                                  ifs[i].ctr[c] = strtoull(q, &end, 10);
                                  if (end == q) break;
                                  q = end;
                              }
                              ifs[i].ctr_known = 1;
                              *src |= UK_NV_SRC_COUNTERS;
                          }
                  }
              }
              line = nl ? nl + 1 : NULL;
          }
      } }
    return n;
}

/* ---- /proc/net/ ---- */
static int uk_nv_gen_dev(char *out, size_t cap) {
    uk_nv_if ifs[UK_NV_MAXIF];
    int src, n = uk_nv_collect(ifs, &src), i, len = 0;
    uk_nv_app(out, cap, &len,
        "Inter-|   Receive                                                "
        "|  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast"
        "|bytes    packets errs drop fifo colls carrier compressed\n");
    for (i = 0; i < n; i++)
        uk_nv_app(out, cap, &len,
            "%6s: %7llu %7llu %4llu %4llu %4llu %5llu %10llu %9llu "
            "%7llu %7llu %4llu %4llu %4llu %5llu %7llu %10llu\n",
            ifs[i].name,
            ifs[i].ctr[0], ifs[i].ctr[1], ifs[i].ctr[2], ifs[i].ctr[3],
            ifs[i].ctr[4], ifs[i].ctr[5], ifs[i].ctr[6], ifs[i].ctr[7],
            ifs[i].ctr[8], ifs[i].ctr[9], ifs[i].ctr[10], ifs[i].ctr[11],
            ifs[i].ctr[12], ifs[i].ctr[13], ifs[i].ctr[14], ifs[i].ctr[15]);
    return len;
}
static unsigned uk_nv_route_hex(struct in_addr a) {
    const unsigned char *b = (const unsigned char *)&a.s_addr;
    return ((unsigned)b[3] << 24) | ((unsigned)b[2] << 16) |
           ((unsigned)b[1] << 8) | b[0];
}
static int uk_nv_gen_route(char *out, size_t cap) {
    uk_nv_if ifs[UK_NV_MAXIF];
    int src, n = uk_nv_collect(ifs, &src), i, len = 0, copied = 0;
    static char buf[8192];
    uk_nv_app(out, cap, &len,
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask"
        "\t\tMTU\tWindow\tIRTT\n");
    /* 优先: 宿主 /proc/net/route 中本机接口行原样抄 (含默认网关) */
    if (uk_nv_read_host("/proc/net/route", buf, sizeof(buf)) > 0) {
        char *line = buf;
        int first = 1;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = 0;
            if (first) first = 0;      /* 跳宿主表头 */
            else if (line[0]) {
                char nm[16];
                if (sscanf(line, "%15s", nm) == 1)
                    for (i = 0; i < n; i++)
                        if (!strcmp(ifs[i].name, nm)) {
                            uk_nv_app(out, cap, &len, "%s\n", line);
                            copied++;
                        }
            }
            line = nl ? nl + 1 : NULL;
        }
    }
    if (!copied) {
        /* 降级: 只给 getifaddrs 直连网段, 默认网关未知不编造 */
        for (i = 0; i < n; i++) {
            struct in_addr net;
            if (!ifs[i].has4 || !strcmp(ifs[i].name, "lo")) continue;
            net.s_addr = ifs[i].addr4.s_addr & ifs[i].mask4.s_addr;
            uk_nv_app(out, cap, &len,
                "%s\t%08X\t00000000\t0001\t0\t0\t0\t%08X\t0\t0\t0\n",
                ifs[i].name, uk_nv_route_hex(net),
                uk_nv_route_hex(ifs[i].mask4));
        }
    }
    return len;
}
/* guest socket 表真读: family 2/10, type 1=tcp 2=udp */
static void uk_nv_addr_hex(const struct sockaddr *sa, char *dst, size_t cap,
                           unsigned *port) {
    *port = 0;
    if (sa && sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        snprintf(dst, cap, "%08X", uk_nv_route_hex(in->sin_addr));
        *port = ntohs(in->sin_port);
    } else if (sa && sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        const unsigned char *b = in6->sin6_addr.s6_addr;
        int w;
        dst[0] = 0;
        for (w = 0; w < 4; w++) {
            char word[16];
            snprintf(word, sizeof(word), "%02X%02X%02X%02X",
                     b[w * 4 + 3], b[w * 4 + 2], b[w * 4 + 1], b[w * 4]);
            strncat(dst, word, cap - strlen(dst) - 1);
        }
        *port = ntohs(in6->sin6_port);
    } else {
        snprintf(dst, cap, "%s", "00000000");
    }
}
static int uk_nv_gen_tcpudp(uk_kernel *k, int family, int type,
                            char *out, size_t cap) {
    int i, len = 0, sl = 0;
    uk_nv_app(out, cap, &len,
        "  sl  local_address rem_address   st tx_queue rx_queue tr "
        "tm->when retrnsmt   uid  timeout inode\n");
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        struct sockaddr_storage la, ra;
        socklen_t ll = sizeof(la), rl = sizeof(ra);
        char lh[40], rh[40];
        unsigned lp, rp;
        int st;
        if (!s->used || s->family != family || s->type != type ||
            s->hostfd < 0)
            continue;
        memset(&la, 0, sizeof(la));
        memset(&ra, 0, sizeof(ra));
        if (getsockname(s->hostfd, (struct sockaddr *)&la, &ll) != 0)
            la.ss_family = 0;
        if (getpeername(s->hostfd, (struct sockaddr *)&ra, &rl) != 0)
            ra.ss_family = 0;
        uk_nv_addr_hex((struct sockaddr *)&la, lh, sizeof(lh), &lp);
        uk_nv_addr_hex((struct sockaddr *)&ra, rh, sizeof(rh), &rp);
        if (type == 1)
            st = s->listening ? 0x0A : s->connected ? 0x01 :
                 s->conn_pending ? 0x02 : 0x07;
        else
            st = s->connected ? 0x01 : 0x07;
        uk_nv_app(out, cap, &len,
            "%4d: %s:%04X %s:%04X %02X 00000000:00000000 00:00000000 "
            "00000000 %5u        0 %lu 1 0000000000000000 100 0 0 10 0\n",
            sl++, lh, lp, rh, rp, st, s->owner_uid,
            (unsigned long)(2000 + i));
    }
    return len;
}
static int uk_nv_gen_source(char *out, size_t cap) {
    uk_nv_if ifs[UK_NV_MAXIF];
    int src, n = uk_nv_collect(ifs, &src), i, len = 0;
    static char rbuf[256];
    int route_host = uk_nv_read_host("/proc/net/route", rbuf,
                                     sizeof(rbuf)) > 0;
    uk_nv_app(out, cap, &len,
        "# ukernel netview source (honest provenance, not a kernel file)\n"
        "interfaces=%d source=%s\n",
        n, (src & UK_NV_SRC_IFADDRS) ? "host-getifaddrs" :
           "fallback-lo-only (host getifaddrs unavailable/empty)");
    if (src & UK_NV_SRC_LO_SYNTH)
        uk_nv_app(out, cap, &len,
                  "lo=synthesized (not in host enumeration)\n");
    uk_nv_app(out, cap, &len, "counters=%s route=%s\n",
              (src & UK_NV_SRC_COUNTERS) ? "host-/proc/net/dev" :
                  "unavailable-zero",
              route_host ? "host-/proc/net/route" :
                  "connected-only (default gateway unknown)");
    for (i = 0; i < n; i++)
        uk_nv_app(out, cap, &len,
                  "iface %s addr4=%s addr6=%s mac=%s mtu=%d%s oper=%s%s\n",
                  ifs[i].name,
                  ifs[i].has4 ? inet_ntoa(ifs[i].addr4) : "-",
                  ifs[i].has6 ? ifs[i].addr6 : "-",
                  ifs[i].mac_known ? "host" : "unavailable-zero",
                  ifs[i].mtu, ifs[i].mtu_known ? "" : "(assumed)",
                  ifs[i].oper, ifs[i].oper_known ? "" : "(derived)");
    return len;
}

/* ---- /etc 三件套模拟维护 ---- */
/* 1 = 已有真实内容/遮蔽, 生成面不接管 (rootfs 真文件不覆盖)。 */
static int uk_nv_etc_shadowed(uk_kernel *k, const char *guest) {
    char mpath[192], host[512];
    int32_t fi;
    int rc;
    struct stat st;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0) {
        uint32_t mt = k->files[fi].mode & 0170000u;
        /* 上层普通文件为空 -> 按"为空则生成"; 非空/链接/其它不接管 */
        if ((mt == 0 || mt == 0100000u) && k->files[fi].len == 0)
            return 0;
        return 1;
    }
    if (uk_persist_whiteouted(k, guest)) return 1;
    rc = uk_host_resolve(k, guest, host, sizeof(host), 1);
    if (rc == 0 && stat(host, &st) == 0) {
        if (S_ISREG(st.st_mode) && st.st_size == 0) return 0;
        return 1;              /* 非空真文件/目录/其它: 不覆盖 */
    }
    if (rc == -3) return 1;    /* 符号链接环: 交正常路径报错 */
    return 0;                  /* 缺失/无 rootfs/断链: 生成 */
}
static int uk_nv_gen_resolv(char *out, size_t cap) {
    int len = 0;
    /* DNS stub 形态 (batch-093): 恒指 127.0.0.53, 由 uk_sock.inc
     * 拦截 UDP/53 转宿主 resolver 并伪装源地址回包; 私有 DNS/VPN
     * 跟随宿主, 不写宿主 nameserver 也不写公共 DNS。 */
    uk_nv_app(out, cap, &len,
        "# generated by ukernel netview: ukernel DNS stub "
        "(127.0.0.53:53 -> host resolver, follows private DNS/VPN)\n"
        "nameserver 127.0.0.53\n");
    return len;
}
static int uk_nv_gen_etc(uk_kernel *k, const char *guest,
                         char *out, size_t cap) {
    int len = 0;
    if (uk_nv_etc_shadowed(k, guest)) return -1;
    if (!strcmp(guest, "/etc/resolv.conf"))
        return uk_nv_gen_resolv(out, cap);
    if (!strcmp(guest, "/etc/hosts")) {
        uk_nv_app(out, cap, &len,
            "# generated by ukernel netview (rootfs hosts missing/empty)\n"
            "127.0.0.1\tlocalhost\n"
            "127.0.1.1\tukernel\n"
            "::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            "ff02::1\t\tip6-allnodes\n"
            "ff02::2\t\tip6-allrouters\n");
        return len;
    }
    if (!strcmp(guest, "/etc/nsswitch.conf")) {
        uk_nv_app(out, cap, &len,
            "# generated by ukernel netview "
            "(rootfs nsswitch.conf missing/empty)\n"
            "passwd:         files\n"
            "group:          files\n"
            "shadow:         files\n"
            "hosts:          files dns\n"
            "networks:       files\n"
            "protocols:      db files\n"
            "services:       db files\n"
            "ethers:         db files\n"
            "rpc:            db files\n");
        return len;
    }
    return -1;
}

/* ---- sysfs 接口文件 ---- */
static int uk_nv_gen_sys(uk_kernel *k, const char *guest,
                         char *out, size_t cap) {
    const char *rest = guest + 15;   /* strlen("/sys/class/net/") */
    const char *slash = strchr(rest, '/');
    char name[16];
    const char *leaf;
    uk_nv_if ifs[UK_NV_MAXIF];
    int src, n, i, len = 0;
    (void)k;
    if (!slash || slash == rest || (size_t)(slash - rest) >= sizeof(name))
        return -1;
    memcpy(name, rest, (size_t)(slash - rest));
    name[slash - rest] = 0;
    leaf = slash + 1;
    if (strchr(leaf, '/')) return -1;
    n = uk_nv_collect(ifs, &src);
    for (i = 0; i < n; i++) {
        uk_nv_if *v = &ifs[i];
        if (strcmp(v->name, name)) continue;
        if (!strcmp(leaf, "address"))
            uk_nv_app(out, cap, &len, "%02x:%02x:%02x:%02x:%02x:%02x\n",
                      v->mac[0], v->mac[1], v->mac[2],
                      v->mac[3], v->mac[4], v->mac[5]);
        else if (!strcmp(leaf, "operstate"))
            uk_nv_app(out, cap, &len, "%s\n", v->oper);
        else if (!strcmp(leaf, "mtu"))
            uk_nv_app(out, cap, &len, "%d\n", v->mtu);
        else if (!strcmp(leaf, "ifindex"))
            uk_nv_app(out, cap, &len, "%d\n",
                      v->ifindex ? v->ifindex : i + 1);
        else if (!strcmp(leaf, "flags"))
            uk_nv_app(out, cap, &len, "0x%x\n", v->flags);
        else if (!strcmp(leaf, "carrier"))
            uk_nv_app(out, cap, &len, "%d\n",
                      (v->flags & IFF_RUNNING) ? 1 : 0);
        else if (!strcmp(leaf, "type"))
            uk_nv_app(out, cap, &len, "%d\n",
                      (v->flags & IFF_LOOPBACK) ? 772 : 1);
        else
            return -1;
        return len;
    }
    return -1;   /* 宿主无此接口: 不假造 (如无 wlan0 时 ENOENT) */
}

/* ---- 总入口 (uk_procfs_gen 委托) ---- */
static int uk_netview_gen(uk_kernel *k, const char *guest,
                          char *out, size_t cap) {
    char path[192];
    const char *g = guest;
    if (!cap) return -1;
    out[0] = 0;
    /* /proc/self/net/ 与 /proc/<pid>/net/ 别名到 /proc/net/ */
    if (!strncmp(guest, "/proc/self/net/", 15)) {
        snprintf(path, sizeof(path), "/proc/net/%s", guest + 15);
        g = path;
    } else if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *p = guest + 6;
        while (*p >= '0' && *p <= '9') p++;
        if (!strncmp(p, "/net/", 5)) {
            snprintf(path, sizeof(path), "/proc/net/%s", p + 5);
            g = path;
        }
    }
    if (!strcmp(g, "/proc/net/dev")) return uk_nv_gen_dev(out, cap);
    if (!strcmp(g, "/proc/net/route")) return uk_nv_gen_route(out, cap);
    if (!strcmp(g, "/proc/net/tcp"))
        return uk_nv_gen_tcpudp(k, 2, 1, out, cap);
    if (!strcmp(g, "/proc/net/udp"))
        return uk_nv_gen_tcpudp(k, 2, 2, out, cap);
    if (!strcmp(g, "/proc/net/tcp6"))
        return uk_nv_gen_tcpudp(k, 10, 1, out, cap);
    if (!strcmp(g, "/proc/net/udp6"))
        return uk_nv_gen_tcpudp(k, 10, 2, out, cap);
    if (!strcmp(g, "/proc/net/uk_source"))
        return uk_nv_gen_source(out, cap);
    if (!strncmp(g, "/sys/class/net/", 15))
        return uk_nv_gen_sys(k, g, out, cap);
    if (!strcmp(g, "/etc/resolv.conf") || !strcmp(g, "/etc/hosts") ||
        !strcmp(g, "/etc/nsswitch.conf"))
        return uk_nv_gen_etc(k, g, out, cap);
    return -1;
}
static int uk_netview_is_dir(uk_kernel *k, const char *guest) {
    (void)k;
    if (!strcmp(guest, "/proc/net") || !strcmp(guest, "/sys/class") ||
        !strcmp(guest, "/sys/class/net") || !strcmp(guest, "/etc") ||
        !strcmp(guest, "/proc/self/net"))
        return 1;
    if (!strncmp(guest, "/sys/class/net/", 15) &&
        !strchr(guest + 15, '/') && uk_nv_name_ok(guest + 15)) {
        uk_nv_if ifs[UK_NV_MAXIF];
        int src, n = uk_nv_collect(ifs, &src), i;
        for (i = 0; i < n; i++)
            if (!strcmp(ifs[i].name, guest + 15)) return 1;
    }
    if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *p = guest + 6;
        while (*p >= '0' && *p <= '9') p++;
        if (!strcmp(p, "/net")) return 1;
    }
    return 0;
}
/* 目录条目合成 (uk_dir_snapshot 尾部调用; uk_dir_add 自动去重,
 * host/memfs 已有同名条目不重复)。 */
static void uk_netview_dir_add(uk_kernel *k, uk_hostfile *h,
                               const char *guest) {
    if (!strcmp(guest, "/proc")) {
        uk_dir_add(h, "net", 4, 210);
    } else if (!strcmp(guest, "/proc/net") ||
               !strcmp(guest, "/proc/self/net")) {
        uk_dir_add(h, "dev", 8, 211);
        uk_dir_add(h, "tcp", 8, 212);
        uk_dir_add(h, "udp", 8, 213);
        uk_dir_add(h, "tcp6", 8, 214);
        uk_dir_add(h, "udp6", 8, 215);
        uk_dir_add(h, "route", 8, 216);
        uk_dir_add(h, "uk_source", 8, 217);
    } else if (!strcmp(guest, "/sys")) {
        uk_dir_add(h, "class", 4, 220);
    } else if (!strcmp(guest, "/sys/class")) {
        uk_dir_add(h, "net", 4, 221);
    } else if (!strcmp(guest, "/sys/class/net")) {
        uk_nv_if ifs[UK_NV_MAXIF];
        int src, n = uk_nv_collect(ifs, &src), i;
        for (i = 0; i < n; i++)
            uk_dir_add(h, ifs[i].name, 4, 230 + (uint64_t)i);
    } else if (!strncmp(guest, "/sys/class/net/", 15) &&
               !strchr(guest + 15, '/')) {
        static const char *leafs[] = { "address", "operstate", "mtu",
                                       "ifindex", "flags", "carrier",
                                       "type" };
        size_t i;
        for (i = 0; i < sizeof(leafs) / sizeof(leafs[0]); i++)
            uk_dir_add(h, leafs[i], 8, 250 + (uint64_t)i);
    } else if (!strcmp(guest, "/etc")) {
        /* 三件套: 真文件已由 host/memfs 快照加入 (去重); 缺失/空时
         * 生成面条目补齐; whiteout 遮蔽时不复活。 */
        static const char *trio[] = { "/etc/resolv.conf", "/etc/hosts",
                                      "/etc/nsswitch.conf" };
        size_t i;
        for (i = 0; i < 3; i++)
            if (!uk_persist_whiteouted(k, trio[i]))
                uk_dir_add(h, trio[i] + 5, 8, 260 + (uint64_t)i);
    }
}
