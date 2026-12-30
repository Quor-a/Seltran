/* uk_selinux_api.inc - SELinux 可执行机制/API (phase1, 岡田 2026-12-30)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * 覆盖删/读/写/门/执行/身份/请求/证明: libselinux 形 API
 * (getcon/getpidcon/getfilecon/setfilecon/delfilecon/
 *  security_check_context/selinux_check_access) + access
 * request 结构 + audit 请求 + execute/transition 请求 +
 * uid/AID/domain 身份 + identity attestation 对接。
 * 只放行: would-deny 记 FINDING granted=1, 永不拒绝操作;
 * 写入/读取/删除真跑保留。资料 research/selinux-api/ 只读
 * clean-room。证明 SOFTWARE 级测试根, 不伪造 TEE/真机。
 * 退出码 0 ok/2 参数格式/3 校验不符/4 缺失。 */
#ifndef UK_SELINUX_API_INC
#define UK_SELINUX_API_INC
#include <sys/xattr.h>
#include <fnmatch.h>
/* phase14: 长 MLS level (多类别 MCS) 全面同界: level 上限
 * 1023 字节 (旧 64 字节使合法多类别 context 在 parse 面被拒,
 * 与模型面/level_ok 512 段界分歧); 超限响亮拒不截断,
 * 模型面 _ctx_level_ok 同界。
 * phase15: 长 context 组件全面同界: user/role 上限 127 字节、
 * type 上限 255 字节 (旧 32/32/64 使长名 context 在 parse 面
 * 被拒, 模型面无长度界却放行; seapp dom/typ 静默截断、
 * seusers seuser 计 bad); ctx 载体 1536 (=127+127+255+1023
 * +3 冒号+NUL), 超限响亮拒不截断, 模型面同界。
 * phase16: file_contexts 长 pattern 全面同界: pattern 上限
 * 4095 字节 (旧 pat[512]/%511s 静默截断使长路径条目计 bad
 * 错配回落短 stem, bin regex[512] 整文件 rc2, 模型面无界
 * 却正确命中); 文本/bin 同界, 超限计 bad 跳过不截断,
 * 模型面 _PAT_CAP 同界。
 * phase17: property/seapp/seusers/default_contexts 长行
 * 全面同界: 统一行界 8192 (旧四面 line[4096] fgets 无超长
 * 消费, 长行分片误解析/假条目, 模型面无界却正确); 界内
 * 长行真解析 (property enum/default token 表同步扩), 超界
 * 整行消费计 bad 一次不分片, 模型面 _LINE_CAP 同界。
 * phase18: restorecon exclude 长行/长前缀同界 (旧
 * exclude-file line[512] 分片成假 exclude 误排除子树、
 * 692 字节合法深路径前缀分片失效不排除, --exclude/环境
 * 展开结果 >511 rc2 bad-env, 模型面无界却正确); exclude
 * 存储扩 UK_SE_LINE_CAP, exclude-file 行界同 phase17
 * (超界整行消费响亮 rc2 不分片), 展开结果上限 8191,
 * 模型面 _EXCL_CAP/load_exclude_file 同界。
 * phase19: restorecon 深路径 dirfd 相对遍历 (旧
 * child[8192] + 全路径 lstat/opendir/xattr, 逻辑路径超
 * PATH_MAX 即 errors 截断子树、depth>32 亦 errors, 模型
 * 面全路径 lstat 抛 ENAMETOOLONG); 现 openat/fstatat/
 * fdopendir 相对遍历 + 动态逻辑路径同源 match/exclude/
 * 打印, 非链接 xattr 走 fd 面, depth 界 256, 模型面
 * dir_fd 同口径错误入条目不抛。根参数本身与深处链接
 * l*xattr 仍全路径界, exclude 前缀界 phase18 不变。
 * phase20: 深路径参数 (>=4096) 分量解析 (旧 restorecon
 * 根/单目标、get/set/delfilecon、l/fget/l/fsetfilecon、
 * read/write/delete 路径参数全路径 syscall 超 PATH_MAX
 * 即 ENAMETOOLONG errors/rc4, 模型面 restorecon_plan 深
 * 根 error 条目); 现 uk_se_open_parent 逐分量 openat 到
 * 父 dirfd + 基名, restorecon 根走 walk_at 同 phase19
 * 子级面, filecon 走 fd 面 (链接面走 /proc/self/fd 父
 * dirfd 短路径 l*xattr, 深处链接同口径), 读写删走
 * openat/unlinkat, 模型面同分量解析。短路径旧口径
 * 不变; contexts 文件参数本身仍全路径界。
 * phase21: contexts/exclude 文件参数深路径分量解析
 * (旧 file/property/seapp/seusers/default contexts 与
 * --exclude-file 参数 >=4096 全路径 fopen/stat 超
 * PATH_MAX 即 absent rc4, restorecon 深 contexts 同,
 * *-policy read/write/delete 深路径亦全路径面); 现
 * uk_se_fopen/uk_se_stat_path 同 uk_se_open_parent 分量
 * 解析, 模型面 _deep_open 同口径。短路径旧口径不变。
 * phase22: 策略文件参数深路径分量解析 (旧 uk_policy_load
 * 全路径 fopen 超 PATH_MAX 即 load failed rc4, *-policy
 * 全家同界); 现 uk_policy_load 走 uk_se_fopen, 模型面
 * _policy 深路径 _deep_open 读入。短路径旧口径不变。
 * phase23: exclude 深前缀 (旧存储/展开/文件行界 8192,
 * 深根逻辑路径 >8191 子树无法以全前缀排除, CLI/env
 * rc2 bad-env、exclude-file 整行超界 rc2, 模型同界);
 * 现 UK_SE_EXCL_CAP 65536 (展开 <=65535, 文件行含换行
 * 内容 <=65534/末行 <=65535 同 phase18 形), 模型面
 * _EXCL_CAP/load_exclude_file 同界。
 * phase24: file_contexts 深 pattern (旧 pattern 界 4095 +
 * 文本行界 8192, 深根逻辑路径 >8191 子树无法以字面
 * pattern 专属打标, 文本/bin 同计 bad 回落 /.* 短 stem,
 * 模型同界); 现 UK_SE_PAT_CAP 65536 (pattern <=65535),
 * 文本行界 UK_SE_FC_LINE_CAP 容 pattern+mode+ctx 全界,
 * bin regex 同界, 超界仍计 bad 跳过不截断, 模型面
 * _PAT_CAP/_FC_LINE_CAP 同界。
 * phase25: bin PCRE 降级展开界 (旧 ere 缓冲 3x pattern,
 * \s/\S/\w/\W 类展开 11-13 字节/2 字节, 深 pattern
 * 如 \s x18000/\W x32767 展开超界计 bad 回落短 stem,
 * 模型面无界却正确命中); 现 UK_SE_ERE_CAP 按最坏
 * 展开定容 (每 2 字节至多 13 字节), 界内 pattern
 * 展开恒容纳, 模型面 _ERE_CAP 同界。
 * phase26: bin PCRE 等价构造降级扩面 (旧懒惰量词/命名组/
 * 类内 \d\w\s/控制与十六进制转义/\Q 引用全计 bad 回落
 * 短 stem, 占有量词反放行 ERE 假绿); 现等价构造真翻译
 * (懒惰去 ? 布尔等价、命名组 -> (、类内正类展开、字面
 * 转义、\Q..\E), 占有/断言/\b/类内补类/范围端点仍计
 * bad, 模型面 file_contexts_bin.pcre_to_ere 同口径。 */
#define UK_SE_LEVEL_CAP 1024
#define UK_SE_USER_CAP 128
#define UK_SE_ROLE_CAP 128
#define UK_SE_TYPE_CAP 256
#define UK_SE_CTX_CAP 1536
#define UK_SE_PAT_CAP 65536 /* phase24 */
#define UK_SE_LINE_CAP 8192
/* phase24: file_contexts 文本行界容 pattern 全界 + mode +
 * ctx 全界 (65535+1+2+1+1535=67074 内容 + 换行/NUL) */
#define UK_SE_FC_LINE_CAP (UK_SE_PAT_CAP + UK_SE_CTX_CAP * 2 + 64)
#define UK_SE_EXCL_CAP 65536 /* phase23 */
/* phase25: PCRE 降级最坏展开 \W/\S 13 字节/2 字节输入,
 * pattern <=65535 时展开 <=32767*13+1, 此界恒容纳 +NUL;
 * phase28: \pP/\PP 属性类展开 29/30 字节/3 字节成新最坏,
 * 界抬至 32 字节/3 字节, 模型面 _ERE_CAP 同界。 */
#define UK_SE_ERE_CAP ((UK_SE_PAT_CAP / 3) * 32 + 16)
typedef struct { char user[UK_SE_USER_CAP], role[UK_SE_ROLE_CAP],
                 type[UK_SE_TYPE_CAP];
                 char level[UK_SE_LEVEL_CAP]; } uk_se_ctx;
typedef struct {
    char scon[UK_SE_CTX_CAP], tcon[UK_SE_CTX_CAP], tclass[32], perm[32];
    char comm[64]; long pid; long uid;
    int granted, would_deny, audit;
} uk_se_request;
static int uk_se_parse_ctx(const char *s, uk_se_ctx *c) {
    const char *p1, *p2, *p3; size_t n;
    if (!s || !*s) return -1;
    p1 = strchr(s, ':'); if (!p1) return -1;
    p2 = strchr(p1 + 1, ':'); if (!p2) return -1;
    p3 = strchr(p2 + 1, ':');
    memset(c, 0, sizeof(*c));
    n = (size_t)(p1 - s); if (!n || n >= sizeof(c->user)) return -1;
    memcpy(c->user, s, n);
    n = (size_t)(p2 - p1 - 1); if (!n || n >= sizeof(c->role)) return -1;
    memcpy(c->role, p1 + 1, n);
    if (p3) { n = (size_t)(p3 - p2 - 1);
        if (!n || n >= sizeof(c->type)) return -1;
        memcpy(c->type, p2 + 1, n);
        if (strlen(p3 + 1) >= sizeof(c->level) || !p3[1]) return -1;
        strcpy(c->level, p3 + 1);
    } else { if (strlen(p2 + 1) >= sizeof(c->type) || !p2[1]) return -1;
        strcpy(c->type, p2 + 1); strcpy(c->level, "s0"); }
    return 0;
}
/* phase9: context 组件/MLS level 形态校验 (context_* set 与
 * set*con 写前校验同口径, 模型面 context_set 同形)。只形态,
 * 不冒充策略校验。level: sN[:cN[.cN][,cN...]][-sN[:...]]。 */
static int uk_se_component_ok_cap(const char *v, size_t cap) {
    size_t i;
    if (!v || !*v || strlen(v) >= cap) return 0;
    for (i = 0; v[i]; i++) {
        char c = v[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '_') continue;
        if (i && (c == '.' || c == '-')) continue;
        return 0;
    }
    return 1;
}
/* phase15: 无显式 cap 面 (seuser/组名/default 首列) 按
 * user 界 127 字节同口径。 */
static int uk_se_component_ok(const char *v) {
    return uk_se_component_ok_cap(v, UK_SE_USER_CAP);
}
/* phase12: MLS 严格形态销 phase11 边界: 类别反转区间
 * c10.c0、反转 range s5-s0 / s0:c5-s1:c0 (高端不支配
 * 低端) 一律拒; 数值上限 1000000 防 atol 溢出假支配;
 * 每侧类别段上限 512 与 uk_se_side 同界, 超限响亮拒
 * 不静默截断 (旧 64 段截断曾假 dominates=1)。 */
static int uk_se_level_num(const char **pp, long *out) {
    const char *p = *pp; long v = 0;
    if (!(*p >= '0' && *p <= '9')) return 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        if (v > 1000000L) return 0;
        p++;
    }
    *pp = p; *out = v; return 1;
}
/* phase13: MLS 类别并集覆盖 (销 phase12 单区间覆盖误判:
 * c0,c1 并集本覆盖 c0.c1、c0.c3,c4.c7 覆盖 c1.c6,
 * 旧面只认单区间全含而误判 dominates=0/合法 range 拒)。
 * 区间 [x,y] 须被 lo/hi 区间并集无缝覆盖 (相邻/重叠/
 * 乱序/重复同面, 有缝即不覆盖); 游标推进 O(n^2), n<=512。 */
static int uk_se_cat_union_covers(const long *lo, const long *hi,
                                  int n, long x, long y) {
    long cur = x;
    while (cur <= y) {
        long nxt = cur;
        int i;
        for (i = 0; i < n; i++)
            if (lo[i] <= cur && cur <= hi[i] && hi[i] + 1 > nxt)
                nxt = hi[i] + 1;
        if (nxt == cur) return 0;
        cur = nxt;
    }
    return 1;
}
static int uk_se_level_ok(const char *v) {
    const char *p = v; int side, nsides = 1;
    long sens[2] = {0, 0}, lo[2][512], hi[2][512];
    int nseg[2] = {0, 0}, i;
    if (!v || !*v || strlen(v) >= UK_SE_LEVEL_CAP) return 0;
    for (side = 0; side < 2; side++) {
        if (*p != 's') return 0;
        p++;
        if (!uk_se_level_num(&p, &sens[side])) return 0;
        if (*p == ':') {
            p++;
            for (;;) {
                long a, b;
                if (*p != 'c') return 0;
                p++;
                if (!uk_se_level_num(&p, &a)) return 0;
                b = a;
                if (*p == '.') {
                    p++;
                    if (*p != 'c') return 0;
                    p++;
                    if (!uk_se_level_num(&p, &b)) return 0;
                }
                if (a > b || nseg[side] >= 512) return 0;
                lo[side][nseg[side]] = a;
                hi[side][nseg[side]] = b;
                nseg[side]++;
                if (*p != ',') break;
                p++;
            }
        }
        if (side == 0 && *p == '-') { p++; nsides = 2; continue; }
        break;
    }
    if (*p != 0) return 0;
    if (nsides == 2) { /* range 高端须支配低端 (并集覆盖) */
        if (sens[1] < sens[0]) return 0;
        for (i = 0; i < nseg[0]; i++)
            if (!uk_se_cat_union_covers(lo[1], hi[1], nseg[1],
                                        lo[0][i], hi[0][i]))
                return 0;
    }
    return 1;
}
static int uk_se_ctx_strict_ok(const char *s) {
    uk_se_ctx c;
    return !uk_se_parse_ctx(s, &c) &&
           uk_se_component_ok_cap(c.user, UK_SE_USER_CAP) &&
           uk_se_component_ok_cap(c.role, UK_SE_ROLE_CAP) &&
           uk_se_component_ok_cap(c.type, UK_SE_TYPE_CAP) &&
           uk_se_level_ok(c.level);
}
static const char *uk_se_classes[] = {"file","dir","process","fd","socket",
    "tcp_socket","udp_socket","unix_stream_socket","binder","service",
    "property_service","key","capability","security",NULL};
static const char *uk_se_perms[] = {"read","write","execute","unlink",
    "create","open","getattr","setattr","append","rename","rmdir",
    "add_name","remove_name","search","transition","entrypoint",
    "signal","ptrace","connect","bind","listen","accept","send","recv",
    "call","transfer","set","get","load_policy","setenforce",NULL};
static int uk_se_in(const char **tab, const char *s) {
    int i; for (i = 0; tab[i]; i++) if (!strcmp(tab[i], s)) return 1;
    return 0;
}
/* phase17: fgets 读满 UK_SE_LINE_CAP-1 且无换行非 EOF =
 * 超界行, 整行消费余下字节返 1 (调用方计 bad 一次),
 * 不分片误解析。含换行内容上限 UK_SE_LINE_CAP-2。 */
static int uk_se_line_overlong(FILE *f, const char *line) {
    size_t n = strlen(line); int ch;
    if (!n || line[n - 1] == '\n' || feof(f)) return 0;
    while ((ch = fgetc(f)) != EOF && ch != '\n') {}
    return 1;
}
/* 内置 allow 子集 (模型面): 命中 would_deny=0, 未命中 FINDING */
static const char *uk_se_allow[][4] = {
    {"su","*","file","*"},{"su","*","dir","*"},{"su","*","process","*"},
    {"init","*","file","*"},{"init","*","dir","*"},
    {"system_server","app_data_file","file","read"},
    {"system_server","app_data_file","file","write"},
    {"untrusted_app","app_data_file","file","read"},
    {"untrusted_app","app_data_file","file","write"},
    {"untrusted_app","app_data_file","file","unlink"},
    {"untrusted_app","app_data_file","dir","search"},
    {"shell","shell_data_file","file","read"},
    {"shell","shell_data_file","file","write"},
    {"shell","shell_data_file","file","execute"},
    {NULL,NULL,NULL,NULL}};
static int uk_se_check_access(const char *scon, const char *tcon,
                              const char *tclass, const char *perm,
                              uk_se_request *req) {
    uk_se_ctx sc, tc; int i, hit = 0;
    if (uk_se_parse_ctx(scon, &sc) || uk_se_parse_ctx(tcon, &tc)) return 2;
    if (!uk_se_in(uk_se_classes, tclass) || !uk_se_in(uk_se_perms, perm))
        return 2;
    for (i = 0; uk_se_allow[i][0]; i++)
        if (!strcmp(uk_se_allow[i][0], sc.type) &&
            (!strcmp(uk_se_allow[i][1], "*") ||
             !strcmp(uk_se_allow[i][1], tc.type)) &&
            !strcmp(uk_se_allow[i][2], tclass) &&
            (!strcmp(uk_se_allow[i][3], "*") ||
             !strcmp(uk_se_allow[i][3], perm))) hit = 1;
    if (req) { memset(req, 0, sizeof(*req));
        snprintf(req->scon, sizeof(req->scon), "%s", scon);
        snprintf(req->tcon, sizeof(req->tcon), "%s", tcon);
        snprintf(req->tclass, sizeof(req->tclass), "%s", tclass);
        snprintf(req->perm, sizeof(req->perm), "%s", perm);
        strcpy(req->comm, "selinux_api"); req->pid = (long)getpid();
        req->uid = (long)getuid();
        req->granted = 1; req->would_deny = !hit; req->audit = 1; }
    return 0; /* 只放行 */
}
/* 身份: uid -> AID 名/domain (安卓12-17 口径, guest 自有 root) */
static int uk_se_identity(long uid, char *aid, size_t acap,
                          char *con, size_t ccap) {
    const char *a, *d;
    if (uid < 0) return 2;
    if (uid == 0) { a = "root"; d = "u:r:su:s0"; }
    else if (uid == 1000) { a = "system"; d = "u:r:system_server:s0"; }
    else if (uid == 2000) { a = "shell"; d = "u:r:shell:s0"; }
    else if (uid == 1) { a = "init"; d = "u:r:init:s0"; }
    else if (uid >= 10000 && uid < 20000) { a = "app"; d = "u:r:untrusted_app:s0:c512,c768"; }
    else if (uid >= 99000) { a = "isolated"; d = "u:r:isolated_app:s0"; }
    else { a = "other"; d = "u:r:untrusted_app:s0"; }
    snprintf(aid, acap, "%s", a); snprintf(con, ccap, "%s", d);
    return 0;
}
/* phase20: 深路径参数分量解析: 逐分量 openat 到父 dirfd
 * (中间链接跟随同内核路径解析, 末分量不跟随), 基名
 * malloc 回出。短路径不走此面, 旧口径不变。 */
#define UK_SE_DEEP_PATH 4096
static int uk_se_open_parent(const char *path, char **base_out) {
    size_t len = strlen(path); char *copy, *save = NULL, *tok, *next;
    int fd;
    *base_out = NULL;
    if (!len) { errno = ENOENT; return -1; }
    copy = malloc(len + 1);
    if (!copy) return -1;
    strcpy(copy, path);
    while (len > 1 && copy[len - 1] == '/') copy[--len] = 0;
    fd = open(copy[0] == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY);
    if (fd < 0) { int e = errno; free(copy); errno = e; return -1; }
    tok = strtok_r(copy, "/", &save);
    if (!tok) tok = (char *)"."; /* "/" 本身 */
    while ((next = strtok_r(NULL, "/", &save)) != NULL) {
        int nfd = openat(fd, tok, O_RDONLY | O_DIRECTORY);
        if (nfd < 0) { int e = errno; close(fd); free(copy);
                       errno = e; return -1; }
        close(fd); fd = nfd; tok = next;
    }
    *base_out = malloc(strlen(tok) + 1);
    if (!*base_out) { close(fd); free(copy); return -1; }
    strcpy(*base_out, tok);
    free(copy);
    return fd;
}
/* phase21: contexts/exclude 文件参数深路径打开/存在核:
 * >=4096 逐分量 openat 父 dirfd + 基名 fdopen/fstatat,
 * 短路径 fopen/stat 旧口径。mode 仅 r/rb (contexts 只读)。 */
static FILE *uk_se_fopen(const char *path, const char *mode) {
    char *base = NULL; int pfd, fd; FILE *f;
    if (strlen(path) < UK_SE_DEEP_PATH) return fopen(path, mode);
    pfd = uk_se_open_parent(path, &base);
    if (pfd < 0) return NULL;
    fd = openat(pfd, base, O_RDONLY);
    close(pfd); free(base);
    if (fd < 0) return NULL;
    f = fdopen(fd, mode);
    if (!f) close(fd);
    return f;
}
static int uk_se_stat_path(const char *path, struct stat *sb) {
    char *base = NULL; int pfd, r;
    if (strlen(path) < UK_SE_DEEP_PATH) return stat(path, sb);
    pfd = uk_se_open_parent(path, &base);
    if (pfd < 0) return -1;
    r = fstatat(pfd, base, sb, 0);
    close(pfd); free(base);
    return r;
}
static const char *uk_se_xnames[2] = {"security.selinux",
                                      "user.uk_selinux"};
/* phase20: 深路径 xattr 面: 非链接 openat 跟随 fd 面
 * (打开失败 socket/设备回退 /proc/self/fd 父 dirfd 短
 * 路径), 链接面短路径 l*xattr (末分量不跟随)。 */
static int uk_se_deep_xget(const char *path, int use_link,
                           char *out, size_t cap,
                           const char **backend) {
    char *base = NULL, proc[512]; int pfd, fd = -1, i;
    pfd = uk_se_open_parent(path, &base);
    if (pfd < 0) return 4;
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s", pfd, base);
    if (!use_link)
        fd = openat(pfd, base, O_RDONLY | O_NONBLOCK);
    for (i = 0; i < 2; i++) {
        ssize_t n = fd >= 0 ? fgetxattr(fd, uk_se_xnames[i],
                                        out, cap - 1) :
                    use_link ? lgetxattr(proc, uk_se_xnames[i],
                                         out, cap - 1) :
                               getxattr(proc, uk_se_xnames[i],
                                        out, cap - 1);
        if (n >= 0) { out[n] = 0; *backend = uk_se_xnames[i];
                      if (fd >= 0) close(fd);
                      close(pfd); free(base); return 0; }
    }
    if (fd >= 0) close(fd);
    close(pfd); free(base);
    return 4;
}
static int uk_se_deep_xset(const char *path, const char *ctx,
                           int use_link, const char **backend) {
    char *base = NULL, proc[512]; int pfd, fd = -1, i, e = 0;
    pfd = uk_se_open_parent(path, &base);
    if (pfd < 0) return errno == ENOENT ? 4 : 3;
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s", pfd, base);
    if (!use_link) {
        fd = openat(pfd, base, O_RDWR | O_NONBLOCK);
        if (fd < 0) fd = openat(pfd, base, O_RDONLY | O_NONBLOCK);
    }
    for (i = 0; i < 2; i++) {
        int r = fd >= 0 ? fsetxattr(fd, uk_se_xnames[i], ctx,
                                    strlen(ctx), 0) :
                use_link ? lsetxattr(proc, uk_se_xnames[i], ctx,
                                     strlen(ctx), 0) :
                           setxattr(proc, uk_se_xnames[i], ctx,
                                    strlen(ctx), 0);
        if (r == 0) { *backend = uk_se_xnames[i];
                      if (fd >= 0) close(fd);
                      close(pfd); free(base); return 0; }
        e = errno;
    }
    if (fd >= 0) close(fd);
    close(pfd); free(base);
    errno = e;
    return e == ENOENT ? 4 : 3;
}
static int uk_se_getfilecon(const char *path, char *out, size_t cap,
                            const char **backend) {
    ssize_t n;
    if (strlen(path) >= UK_SE_DEEP_PATH)
        return uk_se_deep_xget(path, 0, out, cap, backend);
    n = getxattr(path, "security.selinux", out, cap - 1);
    if (n >= 0) { out[n] = 0; *backend = "security.selinux"; return 0; }
    n = getxattr(path, "user.uk_selinux", out, cap - 1);
    if (n >= 0) { out[n] = 0; *backend = "user.uk_selinux"; return 0; }
    return errno == ENOENT ? 4 : 4;
}
static int uk_se_setfilecon(const char *path, const char *ctx,
                            const char **backend) {
    uk_se_ctx c; if (uk_se_parse_ctx(ctx, &c)) return 2;
    if (strlen(path) >= UK_SE_DEEP_PATH)
        return uk_se_deep_xset(path, ctx, 0, backend);
    if (setxattr(path, "security.selinux", ctx, strlen(ctx), 0) == 0) {
        *backend = "security.selinux"; return 0; }
    if (setxattr(path, "user.uk_selinux", ctx, strlen(ctx), 0) == 0) {
        *backend = "user.uk_selinux"; return 0; }
    return errno == ENOENT ? 4 : 3;
}
static int uk_se_delfilecon(const char *path) {
    int a, b;
    if (strlen(path) >= UK_SE_DEEP_PATH) {
        char *base = NULL, proc[512]; int pfd, fd;
        pfd = uk_se_open_parent(path, &base);
        if (pfd < 0) return 4;
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s",
                 pfd, base);
        fd = openat(pfd, base, O_RDONLY | O_NONBLOCK);
        a = fd >= 0 ? fremovexattr(fd, "security.selinux") :
                      removexattr(proc, "security.selinux");
        b = fd >= 0 ? fremovexattr(fd, "user.uk_selinux") :
                      removexattr(proc, "user.uk_selinux");
        if (fd >= 0) close(fd);
        close(pfd); free(base);
        return (a == 0 || b == 0) ? 0 : 4;
    }
    a = removexattr(path, "security.selinux");
    b = removexattr(path, "user.uk_selinux");
    if (a == 0 || b == 0) return 0;
    return errno == ENOENT ? 4 : 4;
}
static void uk_se_print_req(const uk_se_request *r, const char *op) {
    printf("selinux_api op=%s scon=%s tcon=%s tclass=%s perm=%s "
           "granted=%d would_deny=%d finding=%d audit=%d "
           "deviation=D-selinux-allow-only\n", op, r->scon, r->tcon,
           r->tclass, r->perm, r->granted, r->would_deny,
           r->would_deny, r->audit);
    printf("type=1400 audit(uk): avc: granted { %s } for pid=%ld "
           "comm=%s scontext=%s tcontext=%s tclass=%s allow_only=1 "
           "policy_would_deny=%d\n", r->perm, r->pid, r->comm,
           r->scon, r->tcon, r->tclass, r->would_deny);
}
/* phase4: matchpathcon/restorecon (file_contexts 文本真解析:
 * pattern [mode] context, mode -d/-l/-s/-p/-c/-b/--(普通文件),
 * <<none>> 明示无标签; ERE 锚定全匹配, 最长 literal stem 优先,
 * 同 stem 后条目胜, 与 libselinux matchpathcon 口径同源自写) +
 * fget/fset/lget/lsetfilecon fd/链接面 + status/getenforce
 * 真 selinuxfs 读面 (缺失如实 absent, 不伪造宿主状态)。 */
static size_t uk_se_stem_len(const char *pat) {
    size_t i = 0, stem = 0;
    for (; pat[i]; i++) {
        if (pat[i] == '\\' && pat[i + 1]) { stem++; i++; continue; }
        if (strchr(".^$?*+|[({", pat[i])) break;
        stem++;
    }
    return stem;
}
/* phase8: file_contexts.bin (libselinux sefcontext_compile 二进制,
 * 格式与 tools/file_contexts_bin.py 同源: magic 0xf97cff8a,
 * version 1..5, stems, specs{ctx,regex,mode,stem_id,has_meta,
 * [prefix_len],pcre blob,study blob}) 自动识别接入
 * matchpathcon/restorecon。PCRE 降级翻译同 python 工具口径:
 * (?:/命名组 -> (, \d\D\w\W\s\S -> POSIX 类 (类内正类展开,
 * 含否定类内), \A\z\Z 去掉 (外层锚定, 类内字面字母),
 * 懒惰量词去 ? (全串布尔匹配等价), \n\r\t\f\a\e/\xHH/
 * \x{..}/\0NN 字面, \Q..\E 字面引用; 类内量词/组字符字面,
 * 首 ] 字面, [[:alpha:]] 嵌套整段保留 (phase26);
 * \h/\v/\H/\V ASCII 空白类, \N 非换行, \cX 控制字面,
 * (?#注释) -> () (phase27); \p/\P Unicode 属性 ASCII 面
 * 类展开 (通用类别 + Alpha/Alphabetic/Upper/Lower/Space/
 * ASCII/Any, 类内正属性同形), \R -> (\r\n|[\n\v\f\r])
 * (phase28, 非 ASCII 成员/85 字节与 \x>127 同口径不覆盖);
 * (?i) 内联大小写不敏感 ASCII 面展开 (类内字母双写/
 * 同案范围双范围, \p 不受影响, 组内作用至组尾含后续
 * 分支), 类内 \b 退格字面, 类内 \A/\z/\Z PCRE 畸形
 * 修正旧面字面字母假绿 (phase29, grep -P 钉版);
 * (?x) 扩展模式类外空白/#注释忽略 (类内/\Q 内字面,
 * 量词与懒惰/占有标记间空白同忽略, {n,m} 内空白使
 * { 字面化一面计 bad 不冒充), (?ix) 组合/开关同栈
 * (phase30, grep -P 钉版); (?s) dotall dot 匹配换行,
 * 默认 dot -> [^\n] (phase31); (?U) ungreedy 只交换
 * 量词贪/懒, 全串锚定布尔匹配语言不变 (反向引用/
 * 原子组本就计 bad 无交互), 量词/? 标记同懒惰面,
 * 占有量词改变语言仍计 bad (phase32, grep -P 钉版);
 * (?J) dupnames 只许命名组重名 (命名组译普通组,
 * 布尔语言不变), 无 J 重名畸形计 bad 修正旧面
 * 静默放行, 判定看重名组出现时 J 是否开, 作用域
 * 组尾恢复 (phase33, grep -P 钉版); (?|...) 分支
 * 重置组译普通组 (编号重置只影响捕获编号, 反向
 * 引用本就计 bad, 布尔语言不变): 组编号真建模
 * (重置组本身占号, 顶层 | 回到重置组号, 组尾取
 * 各分支最大), 同号异名畸形计 bad (含 (?J) 下),
 * 无 J 重名仅当两组有共同重置祖先且分处其不同
 * 分支才合法 (嵌套重置同口径), 其余重名计 bad
 * (phase34, grep -P 钉版); (?m) multiline 只影响
 * ^/$ 行锚: 无锚作用域等价降级 (类内/字面/注释锚
 * 不计), 锚在保证位置亦等价 (^m 于串首/换行后,
 * $m 于串尾余面/换行前/前 $ 后, 译 ()), 其余行锚
 * 无零宽 ERE 等价计 bad (phase35, grep -P 钉版);
 * \o{八进制}/\N{U+十六进制} 字面 1..127 + \K
 * keep-out 全串布尔语言不变译 () (phase47);
 * 反向引用 \1-\9/\g/\k/(?P=名) PCRE 号 -> ERE 号
 * 真映射 (插入组移位), 前向/不存在/同号歧义/重名/
 * caseless 面/ERE 号 >9/类内计 bad (phase50)。
 * \b/\B 前后词性确定且冗余译 () 其余计 bad (phase37);
 * 类内补类 (\D\W\S\H\V/\P/\p{^}/[[:^name:]]) 整类
 * 字节集发射显式 ERE 类, 空集 [^\x01-\xff] (phase42);
 * 前后向断言/子例程/条件组/占有量词/类转义作
 * 范围端点/ASCII 面为空的属性类别与脚本名等无 POSIX
 * 等价构造明确跳过计 bad, 不冒充命中
 * (占有量词旧面放行 ERE 假绿, phase26 明确拒绝)。
 * 畸形 bin 响亮 rc2。 */
static int uk_se_ere_put(char *out, size_t cap, size_t *w, char c) {
    if (*w + 1 >= cap) return -1;
    out[(*w)++] = c; return 0;
}
static int uk_se_ere_puts(char *out, size_t cap, size_t *w,
                          const char *s) {
    while (*s) if (uk_se_ere_put(out, cap, w, *s++)) return -1;
    return 0;
}
static int uk_se_ere_literal(char *out, size_t cap, size_t *w,
                             char ch, int in_class) {
    const char *meta = in_class ? "]\\^-" : ".*+?()|[]{}^$\\";
    if (strchr(meta, ch) && uk_se_ere_put(out, cap, w, '\\'))
        return -1;
    return uk_se_ere_put(out, cap, w, ch);
}
/* phase29: (?i) 下 ASCII 字母字面展开双案, 模型面同口径 */
static int uk_se_ere_caseless_literal(char *out, size_t cap,
                                      size_t *w, char ch,
                                      int in_class, int caseless) {
    if (caseless && ((ch >= 'A' && ch <= 'Z') ||
                     (ch >= 'a' && ch <= 'z'))) {
        char swap = (ch >= 'A' && ch <= 'Z') ? ch + 32 : ch - 32;
        if (!in_class && uk_se_ere_put(out, cap, w, '['))
            return -1;
        if (uk_se_ere_put(out, cap, w, ch) ||
            uk_se_ere_put(out, cap, w, swap)) return -1;
        if (!in_class && uk_se_ere_put(out, cap, w, ']'))
            return -1;
        return 0;
    }
    return uk_se_ere_literal(out, cap, w, ch, in_class);
}
/* phase29: 类内字面转义作范围端点 (caseless 闭包非流式可表) */
static int uk_se_ere_range_adjacent(const char *in, size_t start,
                                    size_t end, int in_class,
                                    int caseless, int class_elems) {
    return in_class && caseless &&
        ((start > 0 && in[start - 1] == '-' && class_elems >= 2) ||
         (in[end] == '-' && in[end + 1] && in[end + 1] != ']'));
}
/* phase28: \p/\P 属性 ASCII 面类体, 模型面 EProp 同表
 * (unicodedata 全 ASCII 对拍; phase43 空 ASCII 类别空体
 * 入表, 脚本名不在表内仍计 bad)。 */
static const struct { const char *name, *body; } uk_se_prop[] = {
    { "L", "A-Za-z" }, { "Lu", "A-Z" }, { "Ll", "a-z" },
    { "LC", "A-Za-z" }, { "L&", "A-Za-z" }, /* phase43 */
    { "N", "0-9" }, { "Nd", "0-9" },
    /* P/Pe/Po 类体 POSIX 安全形: ] 首位字面、- 末位、
     * \\ 双写 (单 \ 在 POSIX 类内字面但 \] 提前闭类
     * 致 regcomp 失败, 首版门禁 63/5 红揪出)。 */
    { "P", "]!\"#%&'()*,-./:;?@[\\\\_{}" },
    { "Pc", "_" }, { "Pd", "\\-" }, { "Pe", "])}" },
    { "Po", "\\\\!\"#%&'*,./:;?@" }, { "Ps", "([{" },
    { "S", "$+<=>\\^`|~" }, { "Sc", "$" }, { "Sk", "\\^`" },
    { "Sm", "+<=>|~" },
    { "Z", " " }, { "Zs", " " },
    { "C", "\x01-\x1f\x7f" }, { "Cc", "\x01-\x1f\x7f" },
    { "Alpha", "A-Za-z" }, { "Alphabetic", "A-Za-z" },
    { "Upper", "A-Z" }, { "Lower", "a-z" },
    { "Space", " \t\n\x0b\f\r" },
    { "ASCII", "\x01-\x7f" }, { "Any", "\x01-\x7f" },
    /* phase43: ASCII 面为空类别空体 (永不匹配/补集任意
     * 字节, 类内整类字节集; 脚本名不在表仍计 bad) */
    { "M", "" }, { "Mn", "" }, { "Mc", "" }, { "Me", "" },
    { "Lt", "" }, { "Lm", "" }, { "Lo", "" }, { "Nl", "" },
    { "No", "" }, { "Pi", "" }, { "Pf", "" }, { "So", "" },
    { "Zl", "" }, { "Zp", "" }, { "Cf", "" }, { "Cs", "" },
    { "Co", "" }, { "Cn", "" },
    /* phase44: 脚本 Latin/Common + 二元属性 ASCII 面
     * (模型面 EProp 同表, grep -P 逐字节钉版) */
    { "Latin", "A-Za-z" }, { "Latn", "A-Za-z" },
    { "Common", "\x01-@[-`{-\x7f" },
    { "Zyyy", "\x01-@[-`{-\x7f" },
    { "Uppercase", "A-Z" }, { "Lowercase", "a-z" },
    { "Cased", "A-Za-z" },
    { "Changes_When_Lowercased", "A-Z" }, { "CWL", "A-Z" },
    { "Changes_When_Casefolded", "A-Z" }, { "CWCF", "A-Z" },
    { "Changes_When_Uppercased", "a-z" }, { "CWU", "a-z" },
    { "Changes_When_Titlecased", "a-z" }, { "CWT", "a-z" },
    { "Changes_When_Casemapped", "A-Za-z" },
    { "CWCM", "A-Za-z" },
    { "ASCII_Hex_Digit", "0-9A-Fa-f" },
    { "AHex", "0-9A-Fa-f" },
    { "Hex_Digit", "0-9A-Fa-f" }, { "Hex", "0-9A-Fa-f" },
    { "ID_Start", "A-Za-z" }, { "IDS", "A-Za-z" },
    { "XID_Start", "A-Za-z" }, { "XIDS", "A-Za-z" },
    { "ID_Continue", "0-9A-Za-z_" }, { "IDC", "0-9A-Za-z_" },
    { "XID_Continue", "0-9A-Za-z_" },
    { "XIDC", "0-9A-Za-z_" },
    { "White_Space", " \t\n\x0b\f\r" },
    { "WSpace", " \t\n\x0b\f\r" },
    { "Pattern_White_Space", " \t\n\x0b\f\r" },
    { "Pat_WS", " \t\n\x0b\f\r" },
    { "Grapheme_Base", " -~" }, { "Gr_Base", " -~" },
    { "Pattern_Syntax", "]!\"#$%&'()*+,-./:;<=>?@[\\^`{|}~" },
    { "Pat_Syn", "]!\"#$%&'()*+,-./:;<=>?@[\\^`{|}~" },
    { "Math", "+<=>\\^|~" },
    { "Case_Ignorable", "'.:\\^`" }, { "CI", "'.:\\^`" },
    { "Quotation_Mark", "\"'" }, { "QMark", "\"'" },
    { "Terminal_Punctuation", "!,.:;?" },
    { "Term", "!,.:;?" },
    { "STerm", "!.?" }, { "Sentence_Terminal", "!.?" },
    { "Diacritic", "\\^`" }, { "Dia", "\\^`" },
    { "Soft_Dotted", "ij" }, { "SD", "ij" },
    { "Dash", "\\-" },
    { "Emoji", "#*0-9" }, { "Emoji_Component", "#*0-9" },
    /* phase44: ASCII 面为空二元属性 + 其余 163 脚本
     * 名/代码空体 (PropertyValueAliases sc 全表) */
    { "Bidi_Control", "" }, { "Bidi_C", "" },
    { "Default_Ignorable_Code_Point", "" }, { "DI", "" },
    { "Deprecated", "" }, { "Dep", "" },
    { "Extender", "" }, { "Ext", "" },
    { "Grapheme_Extend", "" }, { "Gr_Ext", "" },
    { "Grapheme_Link", "" }, { "Gr_Link", "" },
    { "Ideographic", "" }, { "Ideo", "" },
    { "IDS_Binary_Operator", "" }, { "IDSB", "" },
    { "IDS_Trinary_Operator", "" }, { "IDST", "" },
    { "Join_Control", "" }, { "Join_C", "" },
    { "Logical_Order_Exception", "" }, { "LOE", "" },
    { "Noncharacter_Code_Point", "" }, { "NChar", "" },
    { "Radical", "" }, { "Unified_Ideograph", "" },
    { "UIdeo", "" }, { "Variation_Selector", "" },
    { "VS", "" }, { "Emoji_Presentation", "" },
    { "Emoji_Modifier", "" }, { "Emoji_Modifier_Base", "" },
    { "Extended_Pictographic", "" },
    { "Regional_Indicator", "" }, { "RI", "" },
    { "Prepended_Concatenation_Mark", "" }, { "PCM", "" },
    { "Adlam", "" }, { "Adlm", "" }, { "Caucasian_Albanian", "" }, { "Aghb", "" }, { "Ahom", "" }, { "Arabic", "" },
    { "Arab", "" }, { "Imperial_Aramaic", "" }, { "Armi", "" }, { "Armenian", "" }, { "Armn", "" }, { "Avestan", "" },
    { "Avst", "" }, { "Balinese", "" }, { "Bali", "" }, { "Bamum", "" }, { "Bamu", "" }, { "Bassa_Vah", "" },
    { "Bass", "" }, { "Batak", "" }, { "Batk", "" }, { "Bengali", "" }, { "Beng", "" }, { "Bhaiksuki", "" },
    { "Bhks", "" }, { "Bopomofo", "" }, { "Bopo", "" }, { "Brahmi", "" }, { "Brah", "" }, { "Braille", "" },
    { "Brai", "" }, { "Buginese", "" }, { "Bugi", "" }, { "Buhid", "" }, { "Buhd", "" }, { "Chakma", "" },
    { "Cakm", "" }, { "Canadian_Aboriginal", "" }, { "Cans", "" }, { "Carian", "" }, { "Cari", "" }, { "Cham", "" },
    { "Cherokee", "" }, { "Cher", "" }, { "Chorasmian", "" }, { "Chrs", "" }, { "Coptic", "" }, { "Copt", "" },
    { "Cypro_Minoan", "" }, { "Cpmn", "" }, { "Cypriot", "" }, { "Cprt", "" }, { "Cyrillic", "" }, { "Cyrl", "" },
    { "Devanagari", "" }, { "Deva", "" }, { "Dives_Akuru", "" }, { "Diak", "" }, { "Dogra", "" }, { "Dogr", "" },
    { "Deseret", "" }, { "Dsrt", "" }, { "Duployan", "" }, { "Dupl", "" }, { "Egyptian_Hieroglyphs", "" }, { "Egyp", "" },
    { "Elbasan", "" }, { "Elba", "" }, { "Elymaic", "" }, { "Elym", "" }, { "Ethiopic", "" }, { "Ethi", "" },
    { "Georgian", "" }, { "Geor", "" }, { "Glagolitic", "" }, { "Glag", "" }, { "Gunjala_Gondi", "" }, { "Gong", "" },
    { "Masaram_Gondi", "" }, { "Gonm", "" }, { "Gothic", "" }, { "Goth", "" }, { "Grantha", "" }, { "Gran", "" },
    { "Greek", "" }, { "Grek", "" }, { "Gujarati", "" }, { "Gujr", "" }, { "Gurmukhi", "" }, { "Guru", "" },
    { "Hangul", "" }, { "Hang", "" }, { "Han", "" }, { "Hani", "" }, { "Hanunoo", "" }, { "Hano", "" },
    { "Hatran", "" }, { "Hatr", "" }, { "Hebrew", "" }, { "Hebr", "" }, { "Hiragana", "" }, { "Hira", "" },
    { "Anatolian_Hieroglyphs", "" }, { "Hluw", "" }, { "Pahawh_Hmong", "" }, { "Hmng", "" }, { "Nyiakeng_Puachue_Hmong", "" }, { "Hmnp", "" },
    { "Katakana_Or_Hiragana", "" }, { "Hrkt", "" }, { "Old_Hungarian", "" }, { "Hung", "" }, { "Old_Italic", "" }, { "Ital", "" },
    { "Javanese", "" }, { "Java", "" }, { "Kayah_Li", "" }, { "Kali", "" }, { "Katakana", "" }, { "Kana", "" },
    { "Kawi", "" }, { "Kharoshthi", "" }, { "Khar", "" }, { "Khmer", "" }, { "Khmr", "" }, { "Khojki", "" },
    { "Khoj", "" }, { "Khitan_Small_Script", "" }, { "Kits", "" }, { "Kannada", "" }, { "Knda", "" }, { "Kaithi", "" },
    { "Kthi", "" }, { "Tai_Tham", "" }, { "Lana", "" }, { "Lao", "" }, { "Laoo", "" }, { "Lepcha", "" },
    { "Lepc", "" }, { "Limbu", "" }, { "Limb", "" }, { "Linear_A", "" }, { "Lina", "" }, { "Linear_B", "" },
    { "Linb", "" }, { "Lisu", "" }, { "Lycian", "" }, { "Lyci", "" }, { "Lydian", "" }, { "Lydi", "" },
    { "Mahajani", "" }, { "Mahj", "" }, { "Makasar", "" }, { "Maka", "" }, { "Mandaic", "" }, { "Mand", "" },
    { "Manichaean", "" }, { "Mani", "" }, { "Marchen", "" }, { "Marc", "" }, { "Medefaidrin", "" }, { "Medf", "" },
    { "Mende_Kikakui", "" }, { "Mend", "" }, { "Meroitic_Cursive", "" }, { "Merc", "" }, { "Meroitic_Hieroglyphs", "" }, { "Mero", "" },
    { "Malayalam", "" }, { "Mlym", "" }, { "Modi", "" }, { "Mongolian", "" }, { "Mong", "" }, { "Mro", "" },
    { "Mroo", "" }, { "Meetei_Mayek", "" }, { "Mtei", "" }, { "Multani", "" }, { "Mult", "" }, { "Myanmar", "" },
    { "Mymr", "" }, { "Nag_Mundari", "" }, { "Nagm", "" }, { "Nandinagari", "" }, { "Nand", "" }, { "Old_North_Arabian", "" },
    { "Narb", "" }, { "Nabataean", "" }, { "Nbat", "" }, { "Newa", "" }, { "Nko", "" }, { "Nkoo", "" },
    { "Nushu", "" }, { "Nshu", "" }, { "Ogham", "" }, { "Ogam", "" }, { "Ol_Chiki", "" }, { "Olck", "" },
    { "Old_Turkic", "" }, { "Orkh", "" }, { "Oriya", "" }, { "Orya", "" }, { "Osage", "" }, { "Osge", "" },
    { "Osmanya", "" }, { "Osma", "" }, { "Old_Uyghur", "" }, { "Ougr", "" }, { "Palmyrene", "" }, { "Palm", "" },
    { "Pau_Cin_Hau", "" }, { "Pauc", "" }, { "Old_Permic", "" }, { "Perm", "" }, { "Phags_Pa", "" }, { "Phag", "" },
    { "Inscriptional_Pahlavi", "" }, { "Phli", "" }, { "Psalter_Pahlavi", "" }, { "Phlp", "" }, { "Phoenician", "" }, { "Phnx", "" },
    { "Miao", "" }, { "Plrd", "" }, { "Inscriptional_Parthian", "" }, { "Prti", "" }, { "Rejang", "" }, { "Rjng", "" },
    { "Hanifi_Rohingya", "" }, { "Rohg", "" }, { "Runic", "" }, { "Runr", "" }, { "Samaritan", "" }, { "Samr", "" },
    { "Old_South_Arabian", "" }, { "Sarb", "" }, { "Saurashtra", "" }, { "Saur", "" }, { "SignWriting", "" }, { "Sgnw", "" },
    { "Shavian", "" }, { "Shaw", "" }, { "Sharada", "" }, { "Shrd", "" }, { "Siddham", "" }, { "Sidd", "" },
    { "Khudawadi", "" }, { "Sind", "" }, { "Sinhala", "" }, { "Sinh", "" }, { "Sogdian", "" }, { "Sogd", "" },
    { "Old_Sogdian", "" }, { "Sogo", "" }, { "Sora_Sompeng", "" }, { "Sora", "" }, { "Soyombo", "" }, { "Soyo", "" },
    { "Sundanese", "" }, { "Sund", "" }, { "Syloti_Nagri", "" }, { "Sylo", "" }, { "Syriac", "" }, { "Syrc", "" },
    { "Tagbanwa", "" }, { "Tagb", "" }, { "Takri", "" }, { "Takr", "" }, { "Tai_Le", "" }, { "Tale", "" },
    { "New_Tai_Lue", "" }, { "Talu", "" }, { "Tamil", "" }, { "Taml", "" }, { "Tangut", "" }, { "Tang", "" },
    { "Tai_Viet", "" }, { "Tavt", "" }, { "Telugu", "" }, { "Telu", "" }, { "Tifinagh", "" }, { "Tfng", "" },
    { "Tagalog", "" }, { "Tglg", "" }, { "Thaana", "" }, { "Thaa", "" }, { "Thai", "" }, { "Tibetan", "" },
    { "Tibt", "" }, { "Tirhuta", "" }, { "Tirh", "" }, { "Tangsa", "" }, { "Tnsa", "" }, { "Toto", "" },
    { "Ugaritic", "" }, { "Ugar", "" }, { "Vai", "" }, { "Vaii", "" }, { "Vithkuqi", "" }, { "Vith", "" },
    { "Warang_Citi", "" }, { "Wara", "" }, { "Wancho", "" }, { "Wcho", "" }, { "Old_Persian", "" }, { "Xpeo", "" },
    { "Cuneiform", "" }, { "Xsux", "" }, { "Yezidi", "" }, { "Yezi", "" }, { "Yi", "" }, { "Yiii", "" },
    { "Zanabazar_Square", "" }, { "Zanb", "" }, { "Inherited", "" }, { "Zinh", "" }, { "Unknown", "" }, { "Zzzz", "" },
    /* phase45: Bidi_Class (bc=) ASCII 面 (unicodedata
     * bidirectional 全 ASCII 对拍 + grep -P 逐字节钉版;
     * 值仅短码, 长名 grep -P 拒; R/AL/AN/LRE/LRO/RLE/
     * RLO/PDF/NSM/LRI/RLI/FSI/PDI ASCII 面为空) */
    { "bc=L", "A-Za-z" }, { "bc=EN", "0-9" },
    { "bc=ES", "+\\-" }, { "bc=ET", "#$%" },
    { "bc=CS", ",./:" },
    { "bc=ON", "]!\"&'()*;<=>?@[\\\\^_`{|}~" },
    { "bc=B", "\n\r\x1c-\x1e" },
    { "bc=S", "\t\x0b\x1f" }, { "bc=WS", "\f " },
    { "bc=BN", "\x01-\x08\x0e-\x1b\x7f" },
    { "bc=R", "" }, { "bc=AL", "" }, { "bc=AN", "" },
    { "bc=LRE", "" }, { "bc=LRO", "" }, { "bc=RLE", "" },
    { "bc=RLO", "" }, { "bc=PDF", "" }, { "bc=NSM", "" },
    { "bc=LRI", "" }, { "bc=RLI", "" }, { "bc=FSI", "" },
    { "bc=PDI", "" },
    { NULL, NULL }
};

/* phase44: 属性名 loose 等价 (PCRE2 口径: 大小写/
 * 空格/下划线/连字符不敏感, 模型面 _prop_loose 同) */
static int uk_se_prop_loose_eq(const char *tab,
                               const char *name, size_t nlen) {
    size_t i = 0, j = 0;
    for (;;) {
        while (tab[i] == ' ' || tab[i] == '_' ||
               tab[i] == '-' || tab[i] == '\t') i++;
        while (j < nlen && (name[j] == ' ' || name[j] == '_' ||
               name[j] == '-' || name[j] == '\t')) j++;
        if (!tab[i] || j >= nlen) return !tab[i] && j >= nlen;
        if (tolower((unsigned char)tab[i]) !=
            tolower((unsigned char)name[j])) return 0;
        i++; j++;
    }
}
/* phase44: 属性查表 (loose + sc/scx/Script 前缀 =/:,
 * 模型面 _prop_canon 同口径); 回表下标或 -1
 * phase45: Script_Extensions 同 scx, bc/Bidi_Class 值
 * 查 bc= 表项 (PCRE2 property=value 仅此二族, gc/blk/
 * ea/lb 等 grep -P 均拒仍计 bad) */
static int uk_se_prop_lookup(const char *name, size_t nlen) {
    size_t sep;
    int k;
    for (sep = 0; sep < nlen; sep++)
        if (name[sep] == '=' || name[sep] == ':') break;
    if (sep < nlen) {
        if (uk_se_prop_loose_eq("bc", name, sep) ||
            uk_se_prop_loose_eq("bidiclass", name, sep)) {
            for (k = 0; uk_se_prop[k].name; k++)
                if (!strncmp(uk_se_prop[k].name, "bc=", 3) &&
                    uk_se_prop_loose_eq(uk_se_prop[k].name + 3,
                                        name + sep + 1,
                                        nlen - sep - 1))
                    return k;
            return -1;
        }
        if (!uk_se_prop_loose_eq("sc", name, sep) &&
            !uk_se_prop_loose_eq("scx", name, sep) &&
            !uk_se_prop_loose_eq("script", name, sep) &&
            !uk_se_prop_loose_eq("scriptextensions",
                                 name, sep))
            return -1;
        name += sep + 1; nlen -= sep + 1;
    }
    for (k = 0; uk_se_prop[k].name; k++)
        if (uk_se_prop_loose_eq(uk_se_prop[k].name, name, nlen))
            return k;
    return -1;
}
/* phase43: 属性名是否空 ASCII 类别 (表中空体);
 * phase44: 空脚本/二元属性同判, loose 归一 */
static int uk_se_prop_empty(const char *name, size_t nlen) {
    int k = uk_se_prop_lookup(name, nlen);
    return k >= 0 && !uk_se_prop[k].body[0];
}
/* phase35: (?m) 行锚冗余判定助手 (模型面同口径) */
static int uk_se_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
/* phase47: \o{八进制}/\N{U+十六进制} 字面解析:
 * 1 合法 (*val 1..127, *end 末位), 0 非此形,
 * -1 畸形/越界 (\o 无括号畸形, grep -P 钉版) */
static int uk_se_brace_char(const char *in, size_t i,
                            int *val, size_t *end) {
    long v = 0; size_t j; int any = 0;
    if (in[i] != '\\') return 0;
    if (in[i + 1] == 'o') {
        if (in[i + 2] != '{') return -1;
        for (j = i + 3; in[j] >= '0' && in[j] <= '7'; j++) {
            v = v * 8 + (in[j] - '0'); any = 1;
            if (v > 127) return -1;
        }
    } else if (in[i + 1] == 'N' && in[i + 2] == '{' &&
               in[i + 3] == 'U' && in[i + 4] == '+') {
        for (j = i + 5; uk_se_hexval(in[j]) >= 0; j++) {
            v = v * 16 + uk_se_hexval(in[j]); any = 1;
            if (v > 127) return -1;
        }
    } else return 0;
    if (!any || in[j] != '}' || v == 0) return -1;
    *val = (int)v; *end = j + 1; return 1;
}
/* 转义恰为换行字面 (\n/\x0a/\x{a}/\012/\cJ) 回结束位 */
static size_t uk_se_nl_escape_end(const char *in, size_t i) {
    char e = in[i + 1];
    int bv; size_t bend;    /* phase47 \o{12}/\N{U+A} */
    if (uk_se_brace_char(in, i, &bv, &bend) == 1)
        return bv == 10 ? bend : 0;
    if (e == 'n') return i + 2;
    if (e == 'c' && (in[i + 2] == 'J' || in[i + 2] == 'j'))
        return i + 3;
    if (e == 'x') {
        long v = 0; size_t j; int any = 0;
        if (in[i + 2] == '{') {
            j = i + 3;
            while (in[j] && in[j] != '}') {
                int d = uk_se_hexval(in[j]);
                if (d < 0) return 0;
                v = v * 16 + d; any = 1; j++;
                if (v > 127) return 0;
            }
            return any && in[j] == '}' && v == 10 ? j + 1 : 0;
        }
        j = i + 2;
        while (j < i + 4 && uk_se_hexval(in[j]) >= 0) {
            v = v * 16 + uk_se_hexval(in[j]); any = 1; j++;
        }
        return any && v == 10 ? j : 0;
    }
    if (e == '0') {
        long v = 0; size_t j = i + 2;
        while (j < i + 4 && in[j] >= '0' && in[j] <= '7')
            v = v * 8 + (in[j++] - '0');
        return v == 10 ? j : 0;
    }
    if (e >= '1' && e <= '7') { /* phase51: \12 八进制换行 */
        long v = 0; size_t j = i + 1;
        while (j < i + 4 && in[j] >= '0' && in[j] <= '7')
            v = v * 8 + (in[j++] - '0');
        return v == 10 ? j : 0;
    }
    return 0;
}
/* 类恰为单换行 ([\n]/[\\n] 等) 回结束位 */
static size_t uk_se_nl_class_end(const char *in, size_t i) {
    size_t e;
    if (in[i] != '[') return 0;
    if (in[i + 1] == '\n' && in[i + 2] == ']') return i + 3;
    if (in[i + 1] == '\\' &&
        (e = uk_se_nl_escape_end(in, i + 1)) && in[e] == ']')
        return e + 1;
    return 0;
}
/* 元素恰以换行起头且必消费之 (\Q 首字换行含) 回结束位 */
static size_t uk_se_nl_elem_end(const char *in, size_t i,
                               int extended) {
    size_t e;
    if (!extended && in[i] == '\n') return i + 1;
    if (in[i] == '[') return uk_se_nl_class_end(in, i);
    if (in[i] == '\\') {
        if ((e = uk_se_nl_escape_end(in, i))) return e;
        if (in[i + 1] == 'Q' && in[i + 2] == '\n') {
            size_t k = i + 2;
            while (in[k] && !(in[k] == '\\' && in[k + 1] == 'E'))
                k++;
            return in[k] ? k + 2 : k;
        }
    }
    return 0;
}
static size_t uk_se_skip_ws(const char *in, size_t j,
                            int extended) {
    if (!extended) return j;
    for (;;) {
        while (in[j] == ' ' || in[j] == '\t' || in[j] == '\n' ||
               in[j] == '\r' || in[j] == '\x0b' || in[j] == '\f')
            j++;
        if (in[j] != '#') return j;
        while (in[j] && in[j] != '\n') j++;
    }
}
/* 跳 (?flags)/(?#注释) 组, (?x)/(?i) 开关同步
 * extended/caseless (phase41) */
static int uk_se_skip_flag_group(const char *in, size_t i,
                                 size_t *end, int *extended,
                                 int *caseless) {
    size_t j; int neg = 0;
    if (!strncmp(in + i, "(?#", 3)) {
        const char *c = strchr(in + i + 3, ')');
        if (!c) return 0;
        *end = (size_t)(c + 1 - in); return 1;
    }
    if (strncmp(in + i, "(?", 2)) return 0;
    j = i + 2;
    /* phase46: (?^...) 重置 ext/caseless 后置位, ^ 后
     * 不许 '-'; n 本面无效 */
    if (in[j] == '^') {
        if (extended) *extended = 0;
        if (caseless) *caseless = 0;
        j++;
        while (in[j] && strchr("ixsUJmn", in[j])) {
            if (in[j] == 'x' && extended) *extended = 1;
            else if (in[j] == 'i' && caseless) *caseless = 1;
            j++;
        }
    } else while (in[j] && strchr("ixsUJmn-", in[j])) {
        if (in[j] == '-') {
            if (neg) return 0;
            neg = 1;
        } else if (in[j] == 'x' && extended) *extended = !neg;
        else if (in[j] == 'i' && caseless) *caseless = !neg;
        j++;
    }
    if (in[j] != ')') return 0;
    *end = j + 1; return 1;
}
/* $m 冗余: 余面仅闭组/标志组 (位置必串尾, 外层锚定),
 * 或下一元素必消费换行 (量词下限 >=1) */
static int uk_se_dollar_m_redundant(const char *in, size_t i,
                                    int extended) {
    size_t j = i, e, k, q;
    int ext = extended, dc = 0;
    for (;;) {
        j = uk_se_skip_ws(in, j, ext);
        if (!in[j]) return 1;
        if (in[j] == ')') { j++; continue; }
        if (!strncmp(in + j, "()", 2)) { j += 2; continue; }
        if (!strncmp(in + j, "(?:)", 4)) { j += 4; continue; }
        if (uk_se_skip_flag_group(in, j, &e, &ext, &dc)) {
            j = e; continue;
        }
        break;
    }
    j = i; ext = extended;
    for (;;) {
        j = uk_se_skip_ws(in, j, ext);
        if (in[j] == ')') { j++; continue; }
        if (!strncmp(in + j, "()", 2)) { j += 2; continue; }
        if (!strncmp(in + j, "(?:)", 4)) { j += 4; continue; }
        if (uk_se_skip_flag_group(in, j, &e, &ext, &dc)) {
            j = e; continue;
        }
        break;
    }
    e = uk_se_nl_elem_end(in, j, ext);
    if (!e) return 0;
    k = uk_se_skip_ws(in, e, ext);
    if (in[k] == '*' || in[k] == '?') return 0;
    if (in[k] == '{') {
        long mn = 0; int dig = 0;
        q = k + 1;
        while (in[q] >= '0' && in[q] <= '9') {
            mn = mn * 10 + (in[q++] - '0'); dig = 1;
        }
        if (dig && in[q] == ',') {
            q++;
            while (in[q] >= '0' && in[q] <= '9') q++;
        }
        if (dig && in[q] == '}' && mn == 0) return 0;
    }
    return 1;
}
/* phase37/38/39: \b/\B 冗余判定助手 (模型面同口径):
 * 词性掩码 1=非词 2=词 3=未知; phase38 组首分支并集 +
 * 多字类逐元素判定; phase39 组内 (?x)/(?-x) ext 栈 */
static int uk_se_word_mask(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' ? 2 : 1;
}
static int uk_se_prop_word(const char *name, size_t nlen, int neg) {
    static const char *word[] = { "L", "Lu", "Ll", "LC", "L&",
        "N", "Nd",
        "Pc", "Alpha", "Alphabetic", "Upper", "Lower",
        /* phase44: 全词字脚本/二元属性 */
        "Latin", "Latn", "Uppercase", "Lowercase", "Cased",
        "Changes_When_Casemapped", "CWCM",
        "Changes_When_Lowercased", "CWL",
        "Changes_When_Casefolded", "CWCF",
        "Changes_When_Uppercased", "CWU",
        "Changes_When_Titlecased", "CWT",
        "ASCII_Hex_Digit", "AHex", "Hex_Digit", "Hex",
        "ID_Start", "IDS", "XID_Start", "XIDS",
        "ID_Continue", "IDC", "XID_Continue", "XIDC",
        "bc=L", "bc=EN", NULL }; /* phase45 */
    static const char *mixed[] = { "ASCII", "Any", "P",
        /* phase44: 词性混杂脚本/二元属性 */
        "Common", "Zyyy", "Grapheme_Base", "Gr_Base",
        "Emoji", "Emoji_Component", "bc=ON", NULL };
    int k, idx;
    if (neg) return 3;
    idx = uk_se_prop_lookup(name, nlen);  /* phase44 loose */
    if (idx < 0) return 1;
    name = uk_se_prop[idx].name; nlen = strlen(name);
    for (k = 0; word[k]; k++)
        if (!strcmp(word[k], name)) return 2;
    /* phase38: P 含 Pc 下划线 (词字), 词性混杂未知 */
    for (k = 0; mixed[k]; k++)
        if (!strcmp(mixed[k], name)) return 3;
    return 1;
}
static int uk_se_range_word_mask(int lo, int hi) {
    int v, word = 1, non = 1;
    if (lo > hi || hi > 127) return 3;
    for (v = lo; v <= hi; v++) {
        if (uk_se_word_mask((char)v) == 2) non = 0;
        else word = 0;
    }
    return word ? 2 : non ? 1 : 3;
}
/* 类内一元素: 回词性, *val 字面值或 -1, *end 末位 */
static int uk_se_class_atom(const char *in, size_t j,
                            int *val, size_t *end) {
    char c = in[j], e;
    *val = -1;
    if (c == '[' && (in[j + 1] == ':' || in[j + 1] == '.' ||
                     in[j + 1] == '=')) {
        char close[3] = { in[j + 1], ']', 0 };
        const char *f = strstr(in + j + 2, close);
        if (f) {
            size_t nlen = (size_t)(f - (in + j + 2));
            const char *name = in + j + 2;
            *end = (size_t)(f + 2 - in);
            if (in[j + 1] == ':') {
                static const char *w[] = { "alpha", "alnum",
                    "digit", "upper", "lower", "xdigit",
                    "word", NULL };
                static const char *nw[] = { "blank", "space",
                    "cntrl", NULL };
                int k;
                for (k = 0; w[k]; k++)
                    if (strlen(w[k]) == nlen &&
                        !strncmp(w[k], name, nlen)) return 2;
                for (k = 0; nw[k]; k++)
                    if (strlen(nw[k]) == nlen &&
                        !strncmp(nw[k], name, nlen)) return 1;
                return 3;
            }
            if (nlen == 1) {
                *val = (unsigned char)name[0];
                return uk_se_word_mask(name[0]);
            }
            return 3;
        }
        *val = '['; *end = j + 1; return 1;
    }
    if (c != '\\') {
        *val = (unsigned char)c; *end = j + 1;
        return uk_se_word_mask(c);
    }
    e = in[j + 1];
    if (!e) { *end = j + 1; return 3; }
    *end = j + 2;
    if (e == 'd' || e == 'w') return 2;
    if (e == 's' || e == 'h' || e == 'v') return 1;
    if (e == 'b') { *val = 8; return 1; }
    if (e == 'n' || e == 'r' || e == 't' || e == 'f' ||
        e == 'a' || e == 'e') {
        *val = e == 'n' ? 10 : e == 'r' ? 13 : e == 't' ? 9 :
               e == 'f' ? 12 : e == 'a' ? 7 : 27;
        return 1;
    }
    if (e == 'Q') {
        size_t k = j + 2; int uni = 0;
        while (in[k] && !(in[k] == '\\' && in[k + 1] == 'E')) {
            uni |= uk_se_word_mask(in[k]); k++;
        }
        *end = in[k] ? k + 2 : k;
        return uni;   /* 0 = 空引用无元素 */
    }
    if (e == 'c') {
        int v;
        if (!in[j + 2]) { *end = j + 2; return 3; }
        v = toupper((unsigned char)in[j + 2]) ^ 64;
        *end = j + 3;
        if (v == 0 || v > 127) return 3;
        *val = v; return uk_se_word_mask((char)v);
    }
    if (e == 'p' || e == 'P') {
        int neg = e == 'P', found = 0, q;
        const char *name; size_t nlen;
        if (in[j + 2] == '{') {
            const char *close = strchr(in + j + 3, '}');
            if (!close) { *end = strlen(in); return 3; }
            name = in + j + 3;
            nlen = (size_t)(close - name);
            if (nlen && name[0] == '^') {
                neg = !neg; name++; nlen--;
            }
            *end = (size_t)(close + 1 - in);
        } else if (in[j + 2]) {
            name = in + j + 2; nlen = 1; *end = j + 3;
        } else return 3;
        found = uk_se_prop_lookup(name, nlen) >= 0;
        if (!found) return 3;
        return uk_se_prop_word(name, nlen, neg);
    }
    {   /* phase47: \o{..}/\N{U+..} 类内字面值 */
        int bv; size_t bend;
        int br = uk_se_brace_char(in, j, &bv, &bend);
        if (br > 0) {
            *val = bv; *end = bend;
            return uk_se_word_mask((char)bv);
        }
        if (br < 0) return 3;
    }
    if (e == 'x' || e == '0') {
        long v = 0; size_t k;
        if (e == 'x' && in[j + 2] == '{') {
            k = j + 3;
            while (in[k] && in[k] != '}') {
                int d = uk_se_hexval(in[k]);
                if (d < 0) { *end = k; return 3; }
                v = v * 16 + d; k++;
                if (v > 127) { *end = k; return 3; }
            }
            if (in[k] != '}' || k == j + 3) {
                *end = k; return 3;
            }
            *end = k + 1;
        } else if (e == 'x') {
            k = j + 2;
            while (k < j + 4 && uk_se_hexval(in[k]) >= 0) {
                v = v * 16 + uk_se_hexval(in[k]); k++;
            }
            if (k == j + 2) { *end = k; return 3; }
            *end = k;
        } else {
            k = j + 2;
            while (k < j + 4 && in[k] >= '0' && in[k] <= '7')
                v = v * 8 + (in[k++] - '0');
            *end = k;
        }
        if (v == 0 || v > 127) return 3;
        *val = (int)v; return uk_se_word_mask((char)v);
    }
    if (e >= '1' && e <= '9') { /* phase51: 类内八进制字面 */
        long v = 0; size_t k;
        if (e == '8' || e == '9') {
            *val = e; return uk_se_word_mask(e);
        }
        k = j + 1;
        while (k < j + 4 && in[k] >= '0' && in[k] <= '7')
            v = v * 8 + (in[k++] - '0');
        *end = k;
        if (v > 127) return 3;
        *val = (int)v; return uk_se_word_mask((char)v);
    }
    if ((e >= 'A' && e <= 'Z') || (e >= 'a' && e <= 'z') ||
        (e >= '0' && e <= '9')) return 3;
    *val = (unsigned char)e;
    return uk_se_word_mask(e);
}
/* phase40: 否定类集合判定 (模型面同口径): 逐元素收集
 * 字节集 (1..255), 并集覆盖全部词字则补集全非词 (1),
 * 覆盖全部非词则补集全词 (2), 否则混杂/空补集未知 (3);
 * 未知元素不推翻已覆盖面 (并集只增、补集只缩) */
static int uk_se_is_word_byte(int v) {
    return (v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') ||
           (v >= '0' && v <= '9') || v == '_';
}
static void uk_se_set_range(unsigned char *set, int lo, int hi) {
    int v;
    for (v = lo; v <= hi; v++)
        if (v >= 1 && v <= 255) set[v] = 1;
}
static void uk_se_prop_body_set(const char *body,
                                unsigned char *set) {
    size_t i = 0;
    memset(set, 0, 256);
    while (body[i]) {
        int lo, hi; size_t e;
        if (body[i] == '\\' && body[i + 1]) {
            lo = (unsigned char)body[i + 1]; e = i + 2;
        } else { lo = (unsigned char)body[i]; e = i + 1; }
        if (body[e] == '-' && body[e + 1]) {
            if (body[e + 1] == '\\' && body[e + 2]) {
                hi = (unsigned char)body[e + 2]; i = e + 3;
            } else { hi = (unsigned char)body[e + 1]; i = e + 2; }
            uk_se_set_range(set, lo, hi);
        } else {
            if (lo >= 1) set[lo] = 1;
            i = e;
        }
    }
}
/* phase41: caseless 双案闭包 (与翻译面同口径: 字面/
 * 范围/\Q/POSIX 正形闭包; \p 属性与补类形不闭包) */
static void uk_se_set_close_case(unsigned char *set) {
    int v;
    for (v = 'A'; v <= 'Z'; v++) if (set[v]) set[v + 32] = 1;
    for (v = 'a'; v <= 'z'; v++) if (set[v]) set[v - 32] = 1;
}
/* 类内一元素字节集: 已知回 1, *val 字面值或 -1, *end 末位 */
static int uk_se_atom_set(const char *in, size_t j, int caseless,
                          unsigned char *set, int *val,
                          size_t *end) {
    int v;
    (void)uk_se_class_atom(in, j, val, end);
    memset(set, 0, 256);
    if (in[j] == '[' && in[j + 1] == ':') {
        const char *f = strstr(in + j + 2, ":]");
        if (f) {
            const char *name = in + j + 2;
            size_t nlen = (size_t)(f - name);
            int neg = 0;
            unsigned char base[256];
            memset(base, 0, 256);
            if (nlen && name[0] == '^') { neg = 1; name++; nlen--; }
#define UK_SE_POSIX(nm) (strlen(nm) == nlen && \
                         !strncmp(name, nm, nlen))
            if (UK_SE_POSIX("alpha") || UK_SE_POSIX("alnum") ||
                UK_SE_POSIX("word")) {
                uk_se_set_range(base, 'A', 'Z');
                uk_se_set_range(base, 'a', 'z');
            }
            if (UK_SE_POSIX("digit") || UK_SE_POSIX("alnum") ||
                UK_SE_POSIX("word") || UK_SE_POSIX("xdigit"))
                uk_se_set_range(base, '0', '9');
            if (UK_SE_POSIX("upper")) uk_se_set_range(base, 'A', 'Z');
            if (UK_SE_POSIX("lower")) uk_se_set_range(base, 'a', 'z');
            if (UK_SE_POSIX("xdigit")) {
                uk_se_set_range(base, 'A', 'F');
                uk_se_set_range(base, 'a', 'f');
            }
            if (UK_SE_POSIX("word")) base['_'] = 1;
            if (UK_SE_POSIX("blank")) { base[9] = 1; base[32] = 1; }
            if (UK_SE_POSIX("space"))
                for (v = 9; v <= 13; v++) base[v] = 1, base[32] = 1;
            if (UK_SE_POSIX("cntrl")) {
                uk_se_set_range(base, 1, 31); base[127] = 1;
            }
            if (UK_SE_POSIX("punct")) {
                uk_se_set_range(base, 33, 47);
                uk_se_set_range(base, 58, 64);
                uk_se_set_range(base, 91, 96);
                uk_se_set_range(base, 123, 126);
            }
            if (UK_SE_POSIX("graph")) uk_se_set_range(base, 33, 126);
            if (UK_SE_POSIX("print")) uk_se_set_range(base, 32, 126);
            if (UK_SE_POSIX("ascii")) uk_se_set_range(base, 1, 127);
            if (!(UK_SE_POSIX("alpha") || UK_SE_POSIX("alnum") ||
                  UK_SE_POSIX("digit") || UK_SE_POSIX("upper") ||
                  UK_SE_POSIX("lower") || UK_SE_POSIX("xdigit") ||
                  UK_SE_POSIX("word") || UK_SE_POSIX("blank") ||
                  UK_SE_POSIX("space") || UK_SE_POSIX("cntrl") ||
                  UK_SE_POSIX("punct") || UK_SE_POSIX("graph") ||
                  UK_SE_POSIX("print") || UK_SE_POSIX("ascii")))
                return 0;
#undef UK_SE_POSIX
            /* phase42: POSIX 补类 caseless 亦闭包双案
             * (grep -P (?i)[[:^upper:]] 两案均不匹配) */
            if (caseless) uk_se_set_close_case(base);
            for (v = 1; v <= 255; v++)
                set[v] = neg ? !base[v] : base[v];
            return 1;
        }
    }
    if (in[j] == '\\' && in[j + 1]) {
        char e = in[j + 1];
        unsigned char base[256];
        int have = 0, neg = 0;
        memset(base, 0, 256);
        if (e == 'd' || e == 'D') {
            uk_se_set_range(base, '0', '9'); have = 1; neg = e == 'D';
        } else if (e == 'w' || e == 'W') {
            for (v = 1; v <= 255; v++)
                if (uk_se_is_word_byte(v)) base[v] = 1;
            have = 1; neg = e == 'W';
        } else if (e == 's' || e == 'S') {
            for (v = 9; v <= 13; v++) base[v] = 1;
            base[32] = 1; have = 1; neg = e == 'S';
        } else if (e == 'h' || e == 'H') {
            base[9] = 1; base[32] = 1; have = 1; neg = e == 'H';
        } else if (e == 'v' || e == 'V') {
            for (v = 10; v <= 13; v++) base[v] = 1;
            have = 1; neg = e == 'V';
        }
        if (have) {
            for (v = 1; v <= 255; v++)
                set[v] = neg ? !base[v] : base[v];
            return 1;
        }
        if (e == 'Q') {
            size_t k = j + 2;
            while (in[k] && !(in[k] == '\\' && in[k + 1] == 'E')) {
                set[(unsigned char)in[k]] = 1; k++;
            }
            if (caseless) uk_se_set_close_case(set);
            return 1;
        }
        if (e == 'p' || e == 'P') {
            int pneg = e == 'P', q;
            const char *name; size_t nlen;
            unsigned char base2[256];
            if (in[j + 2] == '{') {
                const char *close = strchr(in + j + 3, '}');
                if (!close) return 0;
                name = in + j + 3; nlen = (size_t)(close - name);
                if (nlen && name[0] == '^') {
                    pneg = !pneg; name++; nlen--;
                }
            } else if (in[j + 2]) {
                name = in + j + 2; nlen = 1;
            } else return 0;
            q = uk_se_prop_lookup(name, nlen);
            if (q >= 0) {
                uk_se_prop_body_set(uk_se_prop[q].body, base2);
                for (v = 1; v <= 255; v++)
                    set[v] = pneg ? !base2[v] : base2[v];
                return 1;
            }
            return 0;
        }
    }
    if (*val >= 0) {
        set[*val] = 1;
        if (caseless) uk_se_set_close_case(set);
        return 1;
    }
    return 0;
}
static int uk_se_neg_class_word_mask(const char *in, size_t k,
                                     int caseless) {
    /* k 在 '^' 后; 首 ']' 字面, 空 \Q\E 不占首位 */
    unsigned char uni[256];
    int first = 1;
    memset(uni, 0, 256);
    while (in[k]) {
        unsigned char set[256];
        int val, known, empty = 1, v;
        size_t end;
        if (in[k] == ']' && !first) {
            int cw = 1, cn = 1;
            for (v = 1; v <= 255; v++) {
                if (uk_se_is_word_byte(v)) { if (!uni[v]) cw = 0; }
                else if (!uni[v]) cn = 0;
            }
            if (cw && !cn) return 1;
            if (cn && !cw) return 2;
            return 3;
        }
        known = uk_se_atom_set(in, k, caseless, set, &val, &end);
        if (known) {
            for (v = 1; v <= 255; v++) if (set[v]) empty = 0;
            if (empty) {
                /* phase43: 空属性真元素清 first */
                if (in[k] == '\\' &&
                    (in[k + 1] == 'p' || in[k + 1] == 'P'))
                    first = 0;
                k = end; continue;
            }
        }
        if (in[end] == '-' && in[end + 1] && in[end + 1] != ']') {
            unsigned char s2[256];
            int v2; size_t e2;
            (void)uk_se_atom_set(in, end + 1, caseless, s2,
                                 &v2, &e2);
            if (val >= 0 && v2 >= val) {
                uk_se_set_range(uni, val, v2);
                if (caseless) {
                    unsigned char rs[256];
                    memset(rs, 0, 256);
                    uk_se_set_range(rs, val, v2);
                    uk_se_set_close_case(rs);
                    for (v = 1; v <= 255; v++)
                        if (rs[v]) uni[v] = 1;
                }
            }
            first = 0; k = e2; continue;
        }
        if (known)
            for (v = 1; v <= 255; v++) if (set[v]) uni[v] = 1;
        first = 0; k = end;
    }
    return 3;
}
/* phase42: 类内补类元素判定 (\D\W\S\H\V/\P/\p{^}/
 * [[:^name:]]), 整类字节集翻译触发面 */
static int uk_se_elem_complement(const char *in, size_t k) {
    if (in[k] == '\\') {
        char e = in[k + 1];
        if (e == 'D' || e == 'W' || e == 'S' || e == 'H' ||
            e == 'V' || e == 'P') return 1;
        if (e == 'p' && in[k + 2] == '{' && in[k + 3] == '^')
            return 1;
        /* phase43: 空类别属性亦整类字节集 */
        if (e == 'p' && in[k + 2] == '{') {
            const char *close = strchr(in + k + 3, '}');
            if (close)
                return uk_se_prop_empty(in + k + 3,
                    (size_t)(close - (in + k + 3)));
            return 0;
        }
        if (e == 'p' && in[k + 2])
            return uk_se_prop_empty(in + k + 2, 1);
        return 0;
    }
    return in[k] == '[' && in[k + 1] == ':' && in[k + 2] == '^';
}
/* phase42: 整类字节集 (1..255): 逐元素并集 (范围/
 * 字面/\Q/POSIX/属性/补类, caseless 闭包与翻译面同
 * 口径), 否定类取补集。回 1 集已知且类闭合 (*end 末
 * 位后, *has_comp 是否含补类元素); 未知元素/畸形范围/
 * 未闭合回 0 (has_comp/end 在类闭合时仍有效)。 */
static int uk_se_class_set(const char *in, size_t j, int caseless,
                           unsigned char *set, size_t *end_out,
                           int *has_comp) {
    size_t k = j + 1;
    int neg = 0, first = 1, unknown = 0, v;
    unsigned char uni[256];
    memset(uni, 0, 256);
    *has_comp = 0; *end_out = 0;
    if (in[k] == '^') { neg = 1; k++; }
    while (in[k]) {
        unsigned char es[256];
        int val, known, empty = 1;
        size_t end;
        if (in[k] == ']' && !first) {
            for (v = 1; v <= 255; v++)
                set[v] = neg ? !uni[v] : uni[v];
            set[0] = 0;
            *end_out = k + 1;
            return !unknown;
        }
        if (uk_se_elem_complement(in, k)) *has_comp = 1;
        known = uk_se_atom_set(in, k, caseless, es, &val, &end);
        if (caseless && val > 127) unknown = 1;
        if (caseless && in[k] == '\\' && in[k + 1] == 'Q')
            for (v = 128; v <= 255; v++)
                if (es[v]) unknown = 1;
        if (known) {
            for (v = 1; v <= 255; v++) if (es[v]) empty = 0;
            if (empty) {
                /* phase43: 空属性真元素清 first, 作范围
                 * 端点畸形 (空 \Q\E 后 - 字面) */
                if (in[k] == '\\' &&
                    (in[k + 1] == 'p' || in[k + 1] == 'P')) {
                    first = 0;
                    if (in[end] == '-' && in[end + 1] &&
                        in[end + 1] != ']') unknown = 1;
                }
                k = end; continue;
            }
        }
        if (in[end] == '-' && in[end + 1] && in[end + 1] != ']') {
            unsigned char s2[256];
            int v2, known2; size_t e2;
            if (uk_se_elem_complement(in, end + 1))
                *has_comp = 1;
            known2 = uk_se_atom_set(in, end + 1, caseless, s2,
                                    &v2, &e2);
            if (!known || !known2 || val < 0 || v2 < val ||
                (caseless && v2 > 127))
                unknown = 1;    /* 补类/类转义作范围端点畸形 */
            else {
                unsigned char rs[256];
                memset(rs, 0, 256);
                uk_se_set_range(rs, val, v2);
                if (caseless) uk_se_set_close_case(rs);
                for (v = 1; v <= 255; v++)
                    if (rs[v]) uni[v] = 1;
            }
            first = 0; k = e2; continue;
        }
        if (!known) unknown = 1;
        else for (v = 1; v <= 255; v++) if (es[v]) uni[v] = 1;
        first = 0; k = end;
    }
    return 0;
}
/* phase42: 字节集 ERE 类体发射形 (] 首位/\\ 双写/- 末
 * 位, 其余连续段范围; 体首 ^ 由调用方改否定补集形) */
static int uk_se_class_body(const unsigned char *set, char *body) {
    int w = 0, v = 1;
    if (set[']']) body[w++] = ']';
    if (set['\\']) { body[w++] = '\\'; body[w++] = '\\'; }
    while (v <= 255) {
        int lo, hi;
        if (!set[v] || v == '-' || v == '\\' || v == ']') {
            v++; continue;
        }
        lo = v;
        while (v + 1 <= 255 && set[v + 1] && v + 1 != '-' &&
               v + 1 != '\\' && v + 1 != ']') v++;
        hi = v;
        if (hi - lo >= 2) {
            body[w++] = (char)lo; body[w++] = '-';
            body[w++] = (char)hi;
        } else {
            body[w++] = (char)lo;
            if (hi > lo) body[w++] = (char)hi;
        }
        v++;
    }
    if (set['-']) body[w++] = '-';
    body[w] = 0;
    return w;
}
static int uk_se_ere_put_class_set(char *out, size_t cap,
                                   size_t *w,
                                   const unsigned char *set) {
    char body[1024];
    int v, any = 0;
    for (v = 1; v <= 255; v++) if (set[v]) any++;
    if (!any)     /* 空集永不匹配 (路径串无 NUL 字节) */
        return uk_se_ere_puts(out, cap, w, "[^\x01-\xff]");
    if (any == 255)   /* phase43 全集 */
        return uk_se_ere_puts(out, cap, w, "[\x01-\xff]");
    uk_se_class_body(set, body);
    if (body[0] == '^') {
        unsigned char comp[256];
        for (v = 0; v <= 255; v++) comp[v] = v && !set[v];
        uk_se_class_body(comp, body);
        return uk_se_ere_puts(out, cap, w, "[^") ||
               uk_se_ere_puts(out, cap, w, body) ||
               uk_se_ere_put(out, cap, w, ']');
    }
    return uk_se_ere_put(out, cap, w, '[') ||
           uk_se_ere_puts(out, cap, w, body) ||
           uk_se_ere_put(out, cap, w, ']');
}
static int uk_se_class_word_mask(const char *in, size_t j,
                                 int caseless) {
    /* phase38: 多字类逐元素并集, 全词 2/全非词 1/混杂 3;
     * phase40: 否定类集合判定; phase41: caseless 闭包;
     * phase42: 整类字节集判定 (补类词性确定, 空集真空
     * 非词), 未知否定类回落 phase40 覆盖面判定 */
    unsigned char set[256];
    size_t end; int has_comp, v, word = 0, non = 0;
    if (uk_se_nl_class_end(in, j)) return 1;
    if (uk_se_class_set(in, j, caseless, set, &end, &has_comp)) {
        for (v = 1; v <= 255; v++) if (set[v]) {
            if (uk_se_is_word_byte(v)) word = 1;
            else non = 1;
        }
        if (word && non) return 3;
        return word ? 2 : 1;
    }
    if (in[j + 1] == '^')
        return uk_se_neg_class_word_mask(in, j + 2, caseless);
    return 3;
}
static int uk_se_quant_min0(const char *in, size_t end, int ext) {
    size_t k = uk_se_skip_ws(in, end, ext);
    if (in[k] == '*' || in[k] == '?') return 1;
    if (in[k] == '{') {
        long mn = 0; int dig = 0;
        k++;
        while (in[k] >= '0' && in[k] <= '9') {
            mn = mn * 10 + (in[k++] - '0'); dig = 1;
        }
        if (dig && in[k] == ',') {
            k++;
            while (in[k] >= '0' && in[k] <= '9') k++;
        }
        if (dig && in[k] == '}' && mn == 0) return 1;
    }
    return 0;
}
/* 组开解析: 回内容首位 (0 不支持形), *cext/*ccase 内容
 * extended/caseless (phase41) */
static size_t uk_se_group_open(const char *in, size_t j, int ext,
                              int caseless, int *cext,
                              int *ccase) {
    size_t k; int neg = 0;
    *cext = ext; *ccase = caseless;
    if (!strncmp(in + j, "(?:", 3) || !strncmp(in + j, "(?|", 3))
        return j + 3;
    if (!strncmp(in + j, "(?P<", 4) || !strncmp(in + j, "(?<", 3) ||
        !strncmp(in + j, "(?'", 3)) {
        size_t pre = !strncmp(in + j, "(?P<", 4) ? 4 : 3;
        char close = pre == 3 && in[j + 2] == '\'' ? '\'' : '>';
        const char *f = strchr(in + j + pre, close);
        size_t q;
        if (!f || f == in + j + pre) return 0;
        if (!((in[j + pre] >= 'A' && in[j + pre] <= 'Z') ||
              (in[j + pre] >= 'a' && in[j + pre] <= 'z') ||
              in[j + pre] == '_')) return 0;
        for (q = j + pre; in + q < f; q++)
            if (!((in[q] >= 'A' && in[q] <= 'Z') ||
                  (in[q] >= 'a' && in[q] <= 'z') ||
                  (in[q] >= '0' && in[q] <= '9') || in[q] == '_'))
                return 0;
        return (size_t)(f + 1 - in);
    }
    if (!strncmp(in + j, "(?", 2)) {
        k = j + 2;
        /* phase46: (?^flags: 重置后置位, ^ 后不许 '-' */
        if (in[k] == '^') {
            *cext = 0; *ccase = 0; k++;
            while (in[k] && strchr("ixsUJmn", in[k])) {
                if (in[k] == 'x') *cext = 1;
                else if (in[k] == 'i') *ccase = 1;
                k++;
            }
        } else while (in[k] && strchr("ixsUJmn-", in[k])) {
            if (in[k] == '-') {
                if (neg) return 0;
                neg = 1;
            } else if (in[k] == 'x') *cext = !neg;
            else if (in[k] == 'i') *ccase = !neg;
            k++;
        }
        if (in[k] == ':' && k > j + 2) return k + 1;
        return 0;
    }
    return j + 1;
}
/* 组内容分支首位表 + 各分支 extended + 组末位; 失败回 -1
 * (phase39: 嵌套 (?x)/(?-x) 裸开关与 (?flags: 作用域按
 * ext 栈跟踪, 组内裸开关作用到后续分支文本, 组尾恢复,
 * 与翻译面同口径; phase41: caseless 同栈跟踪) */
static int uk_se_group_branches(const char *in, size_t j, int ext,
                                int caseless, size_t *starts,
                                unsigned char *starts_ext,
                                unsigned char *starts_case,
                                int max_starts, size_t *gend) {
    int nstarts = 1, depth = 1, in_class = 0, class_first = 0;
    size_t k = j;
    unsigned char *stack = malloc(strlen(in) + 2);
    if (!stack) return -1;
    starts[0] = j; starts_ext[0] = (unsigned char)ext;
    starts_case[0] = (unsigned char)caseless;
    while (in[k]) {
        char c = in[k];
        if (in_class) {
            if (c == '\\') {
                if (in[k + 1] == 'Q') {
                    k += 2;
                    while (in[k] &&
                           !(in[k] == '\\' && in[k + 1] == 'E'))
                        k++;
                    if (in[k]) k += 2;
                } else k += 2;
                class_first = 0; continue;
            }
            if (c == '[' && (in[k + 1] == ':' ||
                             in[k + 1] == '.' ||
                             in[k + 1] == '=')) {
                char close[3] = { in[k + 1], ']', 0 };
                const char *f = strstr(in + k + 2, close);
                if (f) {
                    k = (size_t)(f + 2 - in);
                    class_first = 0; continue;
                }
            }
            if (c == ']' && !class_first) in_class = 0;
            class_first = 0; k++; continue;
        }
        if (ext && strchr(" \t\n\r\x0b\f", c)) { k++; continue; }
        if (ext && c == '#') {
            while (in[k] && in[k] != '\n') k++;
            continue;
        }
        if (c == '\\') {
            if (in[k + 1] == 'Q') {
                k += 2;
                while (in[k] && !(in[k] == '\\' && in[k + 1] == 'E'))
                    k++;
                if (in[k]) k += 2;
            } else k += 2;
            continue;
        }
        if (c == '[') {
            in_class = 1; class_first = 1; k++;
            if (in[k] == '^') k++;
            continue;
        }
        if (c == '(') {
            if (!strncmp(in + k, "(?#", 3)) {
                const char *f = strchr(in + k + 3, ')');
                if (!f) goto fail;
                k = (size_t)(f + 1 - in); continue;
            }
            {
                size_t e, content;
                int ext2 = ext, case2 = caseless, cext, ccase;
                if (uk_se_skip_flag_group(in, k, &e, &ext2,
                                          &case2)) {
                    ext = ext2; caseless = case2;
                    k = e; continue;
                }
                content = uk_se_group_open(in, k, ext, caseless,
                                           &cext, &ccase);
                stack[depth - 1] =
                    (unsigned char)(ext | (caseless << 1));
                depth++;
                if (content) {
                    ext = cext; caseless = ccase; k = content;
                }
                else k++;   /* 不支持形普通组扫描, 首字未知 */
                continue;
            }
        }
        if (c == ')') {
            depth--; k++;
            if (depth == 0) {
                *gend = k; free(stack); return nstarts;
            }
            ext = stack[depth - 1] & 1;
            caseless = stack[depth - 1] >> 1; continue;
        }
        if (c == '|' && depth == 1) {
            if (nstarts >= max_starts) goto fail;
            starts[nstarts] = k + 1;
            starts_ext[nstarts] = (unsigned char)ext;
            starts_case[nstarts++] = (unsigned char)caseless;
            k++; continue;
        }
        k++;
    }
fail:
    free(stack); return -1;
}
static int uk_se_seq_first(const char *in, size_t j0, int ext,
                           int caseless, int bounded,
                           int gdepth, int depth);
/* 一元素首字: 回词性 (0 零宽续扫), *end 末位 ((size_t)-1
 * 终局), *opt 可零次 */
static int uk_se_first_elem_raw(const char *in, size_t j0, int ext,
                                int caseless, int bounded,
                                int gdepth, int depth,
                                size_t *end, int *opt,
                                int *case_out) {
    size_t j = j0, e, k;
    char c;
    *opt = 0;
    for (;;) {
        j = uk_se_skip_ws(in, j, ext);
        if (!in[j]) {
            *end = (size_t)-1; return bounded ? 3 : 1;
        }
        if (!strncmp(in + j, "()", 2)) { j += 2; continue; }
        if (!strncmp(in + j, "(?:)", 4)) { j += 4; continue; }
        if (uk_se_skip_flag_group(in, j, &e, &ext, &caseless)) {
            j = e; continue;
        }
        break;
    }
    *case_out = caseless;
    c = in[j];
    if (c == ')') {
        int ext2 = ext;
        if (bounded) { *end = (size_t)-1; return 3; }
        k = j;
        for (;;) {
            k = uk_se_skip_ws(in, k, ext2);
            if (!in[k]) { *end = (size_t)-1; return 1; }
            if (in[k] == ')') { k++; continue; }
            if (!strncmp(in + k, "()", 2)) { k += 2; continue; }
            if (!strncmp(in + k, "(?:)", 4)) { k += 4; continue; }
            if (uk_se_skip_flag_group(in, k, &e, &ext2,
                                      &caseless)) {
                k = e; continue;
            }
            *end = (size_t)-1; return 3;
        }
    }
    if (c == '|') {
        *end = (size_t)-1;
        return bounded ? 3 : depth == 0 ? 1 : 3;
    }
    if (c == '$') { *end = (size_t)-1; return 1; }
    if (c == '^') { *end = j + 1; *opt = 1; return 0; }
    if (c == '.') {
        *end = j + 1; *opt = uk_se_quant_min0(in, j + 1, ext);
        return 3;
    }
    if (c == '(') {
        size_t *starts = malloc(32768 * sizeof(size_t));
        unsigned char *starts_ext = malloc(32768);
        unsigned char *starts_case = malloc(32768);
        size_t content, gend; int cext, ccase, ns, s, uni = 0;
        if (gdepth >= 64 || !starts || !starts_ext ||
            !starts_case) {
            free(starts); free(starts_ext); free(starts_case);
            *end = (size_t)-1; return 3;
        }
        content = uk_se_group_open(in, j, ext, caseless,
                                   &cext, &ccase);
        if (!content) {
            free(starts); free(starts_ext); free(starts_case);
            *end = (size_t)-1; return 3;
        }
        ns = uk_se_group_branches(in, content, cext, ccase,
                                  starts, starts_ext,
                                  starts_case, 32768, &gend);
        if (ns < 0) {
            free(starts); free(starts_ext); free(starts_case);
            *end = (size_t)-1; return 3;
        }
        for (s = 0; s < ns; s++) {
            uni |= uk_se_seq_first(in, starts[s], starts_ext[s],
                                   starts_case[s], 1,
                                   gdepth + 1, depth);
            if (uni == 3) break;
        }
        free(starts); free(starts_ext); free(starts_case);
        *end = gend; *opt = uk_se_quant_min0(in, gend, ext);
        return uni;
    }
    if (c == '[') {
        int mask = uk_se_class_word_mask(in, j, caseless);
        k = j + 1;
        if (in[k] == '^') k++;
        if (in[k] == ']') k++;
        while (in[k] && in[k] != ']') {
            if (in[k] == '[' && (in[k + 1] == ':' ||
                                 in[k + 1] == '.' ||
                                 in[k + 1] == '=')) {
                char close[3] = { in[k + 1], ']', 0 };
                const char *f = strstr(in + k + 2, close);
                if (f) { k = (size_t)(f + 2 - in); continue; }
            }
            if (in[k] == '\\') {
                if (in[k + 1] == 'Q') {
                    k += 2;
                    while (in[k] &&
                           !(in[k] == '\\' && in[k + 1] == 'E'))
                        k++;
                    if (in[k]) k += 2;
                    continue;
                }
                k++;
            }
            k++;
        }
        *end = in[k] ? k + 1 : k;
        *opt = uk_se_quant_min0(in, *end, ext);
        return mask;
    }
    if (c == '\\') {
        char x = in[j + 1];
        int mask;
        size_t e2 = j + 2;
        if (!x) { *end = (size_t)-1; return 3; }
        if (x == 'A' || x == 'b' || x == 'B' || x == 'K') {
            *end = e2; *opt = 1; return 0;  /* phase47 \K */
        }
        {   /* phase47: \o{..}/\N{U+..} 首字词性 */
            int bv; size_t bend;
            int br = uk_se_brace_char(in, j, &bv, &bend);
            if (br > 0) {
                *end = bend;
                *opt = uk_se_quant_min0(in, bend, ext);
                return uk_se_word_mask((char)bv);
            }
            if (br < 0) { *end = (size_t)-1; return 3; }
        }
        if (x == 'z' || x == 'Z') { *end = (size_t)-1; return 1; }
        if (x == 'd' || x == 'w') mask = 2;
        else if (x == 's' || x == 'h' || x == 'v' || x == 'R' ||
                 x == 'n' || x == 'r' || x == 't' || x == 'f' ||
                 x == 'a' || x == 'e') mask = 1;
        else if (x == 'D' || x == 'W' || x == 'S' || x == 'H' ||
                 x == 'V' || x == 'N') {
            *end = e2; *opt = uk_se_quant_min0(in, e2, ext);
            return 3;
        } else if (x == 'Q') {
            k = j + 2;
            while (in[k] && !(in[k] == '\\' && in[k + 1] == 'E'))
                k++;
            if (k == j + 2) {
                *end = in[k] ? k + 2 : k; *opt = 1; return 0;
            }
            mask = uk_se_word_mask(in[j + 2]);
            e2 = in[k] ? k + 2 : k;
            *end = e2;
            /* 量词只作用末字, 引用长 >1 首字必在 */
            *opt = k - (j + 2) == 1 ?
                   uk_se_quant_min0(in, e2, ext) : 0;
            return mask;
        } else if (x == 'c') {
            int v;
            if (!in[j + 2]) { *end = (size_t)-1; return 3; }
            v = toupper((unsigned char)in[j + 2]) ^ 64;
            mask = uk_se_word_mask((char)v); e2 = j + 3;
        } else if (x == 'p' || x == 'P') {
            int neg = x == 'P', found = 0, q;
            const char *name; size_t nlen;
            if (in[j + 2] == '{') {
                const char *close = strchr(in + j + 3, '}');
                if (!close) { *end = (size_t)-1; return 3; }
                name = in + j + 3;
                nlen = (size_t)(close - name);
                if (nlen && name[0] == '^') {
                    neg = !neg; name++; nlen--;
                }
                e2 = (size_t)(close + 1 - in);
            } else if (in[j + 2]) {
                name = in + j + 2; nlen = 1; e2 = j + 3;
            } else { *end = (size_t)-1; return 3; }
            found = uk_se_prop_lookup(name, nlen) >= 0;
            if (!found) { *end = (size_t)-1; return 3; }
            mask = uk_se_prop_word(name, nlen, neg);
        } else if (x == 'x' || x == '0') {
            long v = 0;
            if (x == 'x' && in[j + 2] == '{') {
                k = j + 3;
                while (in[k] && in[k] != '}') {
                    int d = uk_se_hexval(in[k]);
                    if (d < 0) { *end = (size_t)-1; return 3; }
                    v = v * 16 + d; k++;
                    if (v > 127) { *end = (size_t)-1; return 3; }
                }
                if (in[k] != '}' || k == j + 3) {
                    *end = (size_t)-1; return 3;
                }
                e2 = k + 1;
            } else if (x == 'x') {
                k = j + 2;
                while (k < j + 4 && uk_se_hexval(in[k]) >= 0) {
                    v = v * 16 + uk_se_hexval(in[k]); k++;
                }
                if (k == j + 2) { *end = (size_t)-1; return 3; }
                e2 = k;
            } else {
                k = j + 2;
                while (k < j + 4 && in[k] >= '0' && in[k] <= '7')
                    v = v * 8 + (in[k++] - '0');
                e2 = k;
            }
            if (v == 0 || v > 127) { *end = (size_t)-1; return 3; }
            mask = uk_se_word_mask((char)v);
        } else if (x >= '1' && x <= '7' &&
                   (in[j + 2] == '8' || in[j + 2] == '9')) {
            /* phase51: 一位八进制 + 8/9 字面首字 */
            mask = uk_se_word_mask((char)(x - '0'));
        } else if (x >= '1' && x <= '7' &&
                   in[j + 2] >= '0' && in[j + 2] <= '7' &&
                   in[j + 3] >= '0' && in[j + 3] <= '7') {
            /* phase51: 三位八进制字面首字 (两位形与反向
             * 引用歧义, 保守未知) */
            long v = (x - '0') * 64 + (in[j + 2] - '0') * 8 +
                     (in[j + 3] - '0');
            if (v > 127) { *end = (size_t)-1; return 3; }
            mask = uk_se_word_mask((char)v); e2 = j + 4;
        } else if ((x >= 'A' && x <= 'Z') ||
                   (x >= 'a' && x <= 'z') ||
                   (x >= '0' && x <= '9')) {
            *end = e2; *opt = uk_se_quant_min0(in, e2, ext);
            return 3;
        } else mask = uk_se_word_mask(x);
        *end = e2; *opt = uk_se_quant_min0(in, e2, ext);
        return mask;
    }
    if (c == '*' || c == '+' || c == '?') {
        *end = (size_t)-1; return 3;
    }
    *end = j + 1; *opt = uk_se_quant_min0(in, j + 1, ext);
    return uk_se_word_mask(c);
}
static int uk_se_first_elem(const char *in, size_t j0, int ext,
                            int caseless, int bounded,
                            int gdepth, int depth,
                            size_t *end, int *opt, int *ext_out,
                            int *case_out) {
    /* phase38: 元素末位推进过量词 (含懒惰/占有后缀),
     * 供下限 0 元素续扫下一元素并集; phase39: 前导裸
     * (?x)/(?-x) 开关改 ext 随元素回传, 量词面空白按
     * 元素后 ext 跳 */
    int mask = uk_se_first_elem_raw(in, j0, ext, caseless,
                                    bounded, gdepth, depth,
                                    end, opt, case_out);
    size_t k, j = j0, e; int ext2 = ext, case2 = caseless;
    for (;;) {
        j = uk_se_skip_ws(in, j, ext2);
        if (!strncmp(in + j, "()", 2)) { j += 2; continue; }
        if (!strncmp(in + j, "(?:)", 4)) { j += 4; continue; }
        if (uk_se_skip_flag_group(in, j, &e, &ext2, &case2)) {
            j = e; continue;
        }
        break;
    }
    *ext_out = ext2; *case_out = case2;
    if (*end == (size_t)-1 || mask == 0) return mask;
    k = uk_se_skip_ws(in, *end, ext2);
    if (in[k] == '*' || in[k] == '+' || in[k] == '?') {
        k++;
        if (in[k] == '?' || in[k] == '+') k++;
        *end = k; return mask;
    }
    if (in[k] == '{') {
        size_t q = k + 1; int dig = 0;
        while (in[q] >= '0' && in[q] <= '9') { q++; dig = 1; }
        if (in[q] == ',') {
            q++;
            while (in[q] >= '0' && in[q] <= '9') q++;
        }
        if (dig && in[q] == '}') {
            q++;
            if (in[q] == '?' || in[q] == '+') q++;
            *end = q;
        }
    }
    return mask;
}
static int uk_se_seq_first(const char *in, size_t j0, int ext,
                           int caseless, int bounded,
                           int gdepth, int depth) {
    /* 序列首字并集: 下限 0 元素与续面并, 空续面未知;
     * phase39: ext 随元素推进; phase41: caseless 同推进 */
    int uni = 0;
    size_t j = j0;
    for (;;) {
        size_t end; int opt, ext2, case2;
        int mask = uk_se_first_elem(in, j, ext, caseless,
                                    bounded, gdepth, depth,
                                    &end, &opt, &ext2, &case2);
        ext = ext2; caseless = case2;
        if (end == (size_t)-1) return uni ? uni | mask : mask;
        if (mask == 0) { j = end; continue; }
        uni |= mask;
        if (uni == 3 || !opt) return uni;
        j = end;
    }
}
static int uk_se_next_word_mask(const char *in, size_t j0,
                                int extended, int caseless,
                                int depth) {
    return uk_se_seq_first(in, j0, extended, caseless, 0, 0,
                           depth);
}
/* phase50: 已发射 ERE 串中组数 (类内/转义 ( 不计),
 * PCRE 捕获号 -> ERE 组号映射用 (插入组移位) */
static int uk_se_ere_group_count(const char *out, size_t w) {
    size_t k = 0; int cnt = 0;
    while (k < w) {
        char ch = out[k];
        if (ch == '\\') { k += 2; continue; }
        if (ch == '[') {
            k++;
            if (k < w && out[k] == '^') k++;
            if (k < w && out[k] == ']') k++;
            while (k < w && out[k] != ']') {
                if (out[k] == '\\') k++;
                k++;
            }
            if (k < w) k++;
            continue;
        }
        if (ch == '(') cnt++;
        k++;
    }
    return cnt;
}
static int uk_se_pcre_to_ere(const char *in, char *out, size_t cap) {
    size_t w = 0, i = 0;
    int in_class = 0, class_first = 0, class_elems = 0;
    int prev_quant = 1; /* phase48: 串首无可重复项 */
    /* phase29-33: (?i)/(?x)/(?s)/(?U)/(?J) 状态 +
     * (depth, saved 位) 栈 (组尾恢复; 栈界 4096);
     * phase33 已见命名组表 (指针入输入串, pattern
     * <=65535 且命名组最短 6 字节, 16384 界不可达) */
    int caseless = 0, extended = 0, dotall = 0, ungreedy = 0;
    int dupnames = 0, multiline = 0, name_n = 0;
    int noauto = 0;   /* phase46 (?n) 普通组不占号 */
    /* phase35: 位置保证状态 (串首/换行后/前 $) + 组入口
     * 状态栈 (分支 | 恢复入口), class_nl 单换行类,
     * interval_pending {n,m} 内不作元素清状态 */
    int at_start = 1, after_nl = 0, prev_dollar = 0;
    int class_nl = 0, interval_pending = 0;
    /* phase37: 前一元素末字词性掩码 1=非词 2=词 3=未知 */
    int prev_word = 1, class_word = 3;
    static int entry_at_start[32768], entry_after_nl[32768];
    static int entry_prev_dollar[32768], entry_prev_word[32768];
    /* phase36: 组各分支末保证状态全一致累积 (组尾保留);
     * phase37: 分支末词性并集 */
    static int grp_end_start[32768], grp_end_nl[32768];
    static int grp_end_dollar[32768], grp_end_word[32768];
    static const char *name_ptr[16384];
    static size_t name_len[16384];
    /* phase34: (?|...) 组编号/重置分支签名 (组栈与
     * depth 同步; 签名池溢出计 bad 不冒充) */
    static int name_num[16384], name_sig_off[16384];
    static int name_sig_len[16384];
    static int sig_pool[1 << 20];
    int sig_n = 0, grp_counter = 0, reset_serial = 0;
    /* phase50: PCRE 捕获号 -> ERE 组号 (同号二次定义
     * (分支重置复用) 标歧义, 反向引用计 bad 不猜) */
    static int cap_ere[32768], cap_ambig[32768];
    memset(cap_ere, 0, sizeof cap_ere);
    memset(cap_ambig, 0, sizeof cap_ambig);
    static int grp_reset[32768], grp_base[32768];
    static int grp_max[32768], grp_serial[32768];
    static int grp_branch[32768];
    int depth = 0;
    int flag_n = 0;
    int flag_depth[4096], flag_saved[4096];
    while (in[i]) {
        char c = in[i];
        if (extended && !in_class &&
            (c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
             c == '\x0b' || c == '\f' || c == '#')) {
            /* phase30: (?x) 类外空白忽略, # 注释至行尾;
             * prev_quant 保留 (量词面跨空白) */
            if (c == '#')
                while (in[i] && in[i] != '\n') i++;
            else i++;
            continue;
        }
        if (extended && !in_class && c == '{') {
            /* phase30: {n,m} 内空白/# 使 { 字面化 (grep -P
             * 钉版), 流式翻译会误作量词, 计 bad 不冒充 */
            size_t j = i + 1; int digits = 0, valid = 0;
            while (in[j] >= '0' && in[j] <= '9') { j++; digits = 1; }
            if (digits && in[j] == ',') {
                j++;
                while (in[j] >= '0' && in[j] <= '9') j++;
            }
            if (digits && in[j] == '}') valid = 1;
            if (!valid) {
                for (j = i + 1; in[j] && in[j] != '}'; j++)
                    if (in[j] == ' ' || in[j] == '\t' ||
                        in[j] == '\n' || in[j] == '\r' ||
                        in[j] == '\x0b' || in[j] == '\f' ||
                        in[j] == '#') return -1;
            }
        }
        if (c == '\\') {
            char e = in[i + 1];
            if (!e) return -1;
            if (!in_class) {    /* phase35: 位置状态 */
                if (e == 'A' || e == 'z' || e == 'Z') {
                    prev_dollar = e != 'A'; prev_word = 1;
                } else if (e == 'b' || e == 'B' || e == 'K') {
                    /* phase37 零宽, 词性不变; phase47 \K */
                }
                else if (e == 'Q') {
                    size_t k = i + 2;
                    while (in[k] &&
                           !(in[k] == '\\' && in[k + 1] == 'E'))
                        k++;
                    if (k > i + 2) {
                        at_start = 0;
                        after_nl = in[k - 1] == '\n';
                        prev_dollar = 0;
                        prev_word = uk_se_word_mask(in[k - 1]);
                    }
                } else {
                    at_start = 0;
                    after_nl = uk_se_nl_escape_end(in, i) != 0;
                    prev_dollar = 0;
                    /* phase37 末字词性 (p/c/x 分支再精确) */
                    if (e == 'd' || e == 'w') prev_word = 2;
                    else if (e == 's' || e == 'h' || e == 'v' ||
                             e == 'R' || e == 'n' || e == 'r' ||
                             e == 't' || e == 'f' || e == 'a' ||
                             e == 'e') prev_word = 1;
                    else if ((e >= 'A' && e <= 'Z') ||
                             (e >= 'a' && e <= 'z') ||
                             (e >= '0' && e <= '9')) prev_word = 3;
                    else prev_word = uk_se_word_mask(e);
                }
            }
            if (e == 'Q') {             /* \Q..\E 字面引用 */
                size_t start = i;
                i += 2;
                while (in[i] && !(in[i] == '\\' && in[i + 1] == 'E')) {
                    if (caseless && (unsigned char)in[i] > 127)
                        return -1;      /* caseless 非 ASCII */
                    if (uk_se_ere_caseless_literal(out, cap, &w,
                            in[i], in_class, caseless)) return -1;
                    i++;
                    if (in_class) { class_elems++; class_first = 0; }
                }
                { int qempty = i == start + 2;
                if (in[i]) i += 2;
                if (uk_se_ere_range_adjacent(in, start, i, in_class,
                        caseless, class_elems)) return -1;
                /* phase48: 空 \Q\E 零宽不可重复 */
                prev_quant = !in_class && qempty; }
                continue;
            }
            if (e == 'K') {             /* phase47: \K keep-out */
                if (in_class) return -1; /* 类内畸形 */
                if (uk_se_ere_puts(out, cap, &w, "()")) return -1;
                i += 2; prev_quant = 1; continue;
            }
            {   /* phase47: \o{..}/\N{U+..} 字面; \N{名} 畸形 */
                int bv; size_t bend;
                int br = uk_se_brace_char(in, i, &bv, &bend);
                if (br < 0) return -1;
                if (br > 0) {
                    if (!in_class)
                        prev_word = uk_se_word_mask((char)bv);
                    if (uk_se_ere_range_adjacent(in, i, bend,
                            in_class, caseless, class_elems))
                        return -1;
                    if (uk_se_ere_caseless_literal(out, cap, &w,
                            (char)bv, in_class, caseless))
                        return -1;
                    if (in_class) {
                        class_elems++; class_first = 0;
                    }
                    i = bend; prev_quant = 0; continue;
                }
                if (e == 'N' && in[i + 2] == '{' &&
                    !(in[i + 3] >= '0' && in[i + 3] <= '9'))
                    return -1;          /* \N{...} 具名字符 */
            }
            if (e == 'c') {             /* phase27: \cX 控制字面 */
                unsigned char x = (unsigned char)in[i + 2];
                int v;
                if (!x || x > 127) return -1;
                v = (toupper(x) ^ 64);
                if (v == 0 || v > 127) return -1;
                if (!in_class)
                    prev_word = uk_se_word_mask((char)v);
                if (uk_se_ere_range_adjacent(in, i, i + 3, in_class,
                        caseless, class_elems)) return -1;
                if (uk_se_ere_caseless_literal(out, cap, &w, (char)v,
                        in_class, caseless)) return -1;
                if (in_class) { class_elems++; class_first = 0; }
                i += 3; prev_quant = 0; continue;
            }
            if (e == 'p' || e == 'P') { /* phase28: \p/\P 属性 */
                int neg = e == 'P', k;
                const char *name, *body = NULL;
                size_t nlen, end;
                if (in[i + 2] == '{') {
                    const char *close = strchr(in + i + 3, '}');
                    if (!close) return -1;
                    name = in + i + 3;
                    nlen = (size_t)(close - name);
                    if (nlen && name[0] == '^') {
                        neg = !neg; name++; nlen--;
                    }
                    end = (size_t)(close + 1 - in);
                } else if (in[i + 2]) {
                    name = in + i + 2; nlen = 1; end = i + 3;
                } else return -1;
                k = uk_se_prop_lookup(name, nlen);
                if (k >= 0) body = uk_se_prop[k].body;
                if (!body) return -1;   /* 未知/脚本 */
                if (!body[0]) {  /* phase43 空 ASCII 类别 */
                    if (in_class) return -1; /* 类内已整类 */
                    prev_word = uk_se_prop_word(name, nlen, neg);
                    if (uk_se_ere_puts(out, cap, &w,
                            neg ? "[\x01-\xff]"
                                : "[^\x01-\xff]")) return -1;
                    i = end; prev_quant = 0; continue;
                }
                if (!in_class)
                    prev_word = uk_se_prop_word(name, nlen, neg);
                if (in_class) {
                    if (neg) return -1; /* 类内补集无等价 */
                    /* P/Pe 类体以 ] 开头, 非类首提前闭类 */
                    if (body[0] == ']' && class_elems > 0)
                        return -1;
                    if (i > 0 && in[i - 1] == '-' && class_elems >= 2)
                        return -1;      /* 范围端点假范围 */
                    if (in[end] == '-' && in[end + 1] &&
                        in[end + 1] != ']') return -1;
                    if (uk_se_ere_puts(out, cap, &w, body))
                        return -1;
                    class_elems++; class_first = 0;
                } else {
                    if (uk_se_ere_puts(out, cap, &w,
                                       neg ? "[^" : "[") ||
                        uk_se_ere_puts(out, cap, &w, body) ||
                        uk_se_ere_put(out, cap, &w, ']'))
                        return -1;
                }
                i = end; prev_quant = 0; continue;
            }
            if (e == 'R') {             /* phase28: \R 换行序列 */
                if (in_class) return -1; /* PCRE 类内畸形 */
                if (uk_se_ere_puts(out, cap, &w,
                                   "(\r\n|[\n\x0b\f\r])"))
                    return -1;
                i += 2; prev_quant = 0; continue;
            }
            if (e == 'C' || e == 'X') {
                /* phase49: \C 单字节 (含换行, NUL 不入路径);
                 * \X 图形簇 ASCII/CRLF 面 (非 ASCII 簇与
                 * \x>127 同口径不覆盖, CRLF 回溯可拆登记) */
                if (in_class) return -1; /* PCRE 类内畸形 */
                if (uk_se_ere_puts(out, cap, &w,
                        e == 'C' ? "[\x01-\xff]"
                                 : "(\r\n|[\x01-\x7f])"))
                    return -1;
                i += 2; prev_quant = 0; continue;
            }
            if (e == 'd' || e == 'D' || e == 'w' || e == 'W' ||
                e == 's' || e == 'S' || e == 'h' || e == 'H' ||
                e == 'v' || e == 'V' || e == 'N') {
                const char *rep;
                if (in_class) {
                    if (e == 'D' || e == 'W' || e == 'S' ||
                        e == 'H' || e == 'V' || e == 'N')
                        return -1;      /* 类内补类/\N 无等价 */
                    if (i > 0 && in[i - 1] == '-' && class_elems >= 2)
                        return -1;      /* 范围端点假范围 */
                    if (in[i + 2] == '-' && in[i + 3] &&
                        in[i + 3] != ']') return -1;
                    rep = e == 'd' ? "0-9" :
                          e == 'w' ? "A-Za-z0-9_" :
                          e == 's' ? "[:space:]" :
                          e == 'h' ? " \t" : "\n\x0b\f\r";
                    class_elems++; class_first = 0;
                } else {
                    /* phase27: \h/\v ASCII 空白面 (A0/85 字节面
                     * 与 \x>127 同口径不覆盖); \N 非换行 */
                    rep = e == 'd' ? "[0-9]" :
                          e == 'D' ? "[^0-9]" :
                          e == 'w' ? "[A-Za-z0-9_]" :
                          e == 'W' ? "[^A-Za-z0-9_]" :
                          e == 's' ? "[[:space:]]" :
                          e == 'S' ? "[^[:space:]]" :
                          e == 'h' ? "[ \t]" :
                          e == 'H' ? "[^ \t]" :
                          e == 'v' ? "[\n\x0b\f\r]" :
                          e == 'V' ? "[^\n\x0b\f\r]" : "[^\n]";
                }
                if (uk_se_ere_puts(out, cap, &w, rep)) return -1;
                i += 2; prev_quant = 0; continue;
            }
            if (e == 'A' || e == 'z' || e == 'Z') {
                if (in_class) return -1; /* phase29: PCRE 类内畸形 */
                i += 2; prev_quant = 1; /* phase48 锚零宽 */
                continue;
            }
            if (e == 'b' || e == 'B') {
                if (in_class) {
                    if (e == 'B') return -1; /* 类内畸形 */
                    if (uk_se_ere_range_adjacent(in, i, i + 2,
                            in_class, caseless, class_elems))
                        return -1;
                    if (uk_se_ere_put(out, cap, &w, '\x08'))
                        return -1;
                    class_elems++; class_first = 0;
                    i += 2; prev_quant = 0; continue;
                }
                /* phase37: 前后词性确定且冗余才译 () */
                {
                    int nxt = uk_se_next_word_mask(in, i + 2,
                                                   extended,
                                                   caseless,
                                                   depth);
                    if (prev_word == 3 || nxt == 3) return -1;
                    if ((e == 'b') != (prev_word != nxt))
                        return -1;
                }
                if (uk_se_ere_puts(out, cap, &w, "()")) return -1;
                i += 2; prev_quant = 1; continue;
            }
            if (e == 'n' || e == 'r' || e == 't' || e == 'f' ||
                e == 'a' || e == 'e') {
                char ch = e == 'n' ? '\n' : e == 'r' ? '\r' :
                          e == 't' ? '\t' : e == 'f' ? '\f' :
                          e == 'a' ? '\a' : '\x1b';
                if (uk_se_ere_range_adjacent(in, i, i + 2, in_class,
                        caseless, class_elems)) return -1;
                if (uk_se_ere_put(out, cap, &w, ch)) return -1;
                if (in_class) { class_elems++; class_first = 0; }
                i += 2; prev_quant = 0; continue;
            }
            if (e == 'x' || e == '0') {
                long v = 0; size_t j, start = i;
                if (e == 'x' && in[i + 2] == '{') {
                    int any = 0;
                    j = i + 3;
                    while (in[j] && in[j] != '}') {
                        int dgt;
                        if (in[j] >= '0' && in[j] <= '9')
                            dgt = in[j] - '0';
                        else if (in[j] >= 'a' && in[j] <= 'f')
                            dgt = in[j] - 'a' + 10;
                        else if (in[j] >= 'A' && in[j] <= 'F')
                            dgt = in[j] - 'A' + 10;
                        else return -1;
                        v = v * 16 + dgt; any = 1; j++;
                        if (v > 127) return -1;
                    }
                    if (!any || in[j] != '}') return -1;
                    i = j + 1;
                } else if (e == 'x') {
                    int any = 0;
                    j = i + 2;
                    while (j < i + 4 && in[j]) {
                        int dgt;
                        if (in[j] >= '0' && in[j] <= '9')
                            dgt = in[j] - '0';
                        else if (in[j] >= 'a' && in[j] <= 'f')
                            dgt = in[j] - 'a' + 10;
                        else if (in[j] >= 'A' && in[j] <= 'F')
                            dgt = in[j] - 'A' + 10;
                        else break;
                        v = v * 16 + dgt; any = 1; j++;
                    }
                    if (!any) return -1;
                    i = j;
                } else {                /* \0 + 至多两位八进制 */
                    j = i + 2; v = 0;
                    while (j < i + 4 && in[j] >= '0' && in[j] <= '7')
                        v = v * 8 + (in[j++] - '0');
                    i = j;
                }
                if (v == 0 || v > 127) return -1;
                if (!in_class)
                    prev_word = uk_se_word_mask((char)v);
                if (uk_se_ere_range_adjacent(in, start, i, in_class,
                        caseless, class_elems)) return -1;
                if (uk_se_ere_caseless_literal(out, cap, &w, (char)v,
                        in_class, caseless)) return -1;
                if (in_class) { class_elems++; class_first = 0; }
                prev_quant = 0; continue;
            }
            if (e >= '1' && e <= '9') {
                /* phase51: 八进制字面 (grep -P 钉版, 模型面
                 * 同口径): 类内至多三位八进制/\8\9 字面
                 * 数字; 类外三位八进制字面、两位组号未
                 * 定义时字面、一位后跟 8/9 字面; 值
                 * 1..127 同 \x 界, \400 起畸形计 bad */
                long lit = -1; size_t end = i + 2;
                if (in_class) {
                    if (e == '8' || e == '9') lit = e;
                    else {
                        size_t k = i + 1; lit = 0;
                        while (k < i + 4 && in[k] >= '0' &&
                               in[k] <= '7')
                            lit = lit * 8 + (in[k++] - '0');
                        end = k;
                    }
                } else if (e <= '7') {
                    char nxt = in[i + 2];
                    char nxt2 = nxt ? in[i + 3] : 0;
                    if (nxt == '8' || nxt == '9') lit = e - '0';
                    else if (nxt >= '0' && nxt <= '7' &&
                             nxt2 >= '0' && nxt2 <= '7') {
                        lit = (e - '0') * 64 + (nxt - '0') * 8 +
                              (nxt2 - '0');
                        end = i + 4;
                    } else if (nxt >= '0' && nxt <= '7' &&
                               (nxt2 == '8' || nxt2 == '9' ||
                                !cap_ere[(e - '0') * 10 +
                                         (nxt - '0')])) {
                        lit = (e - '0') * 8 + (nxt - '0');
                        end = i + 3;
                    }
                }
                if (lit >= 0) {
                    if (lit == 0 || lit > 127) return -1;
                    if (uk_se_ere_range_adjacent(in, i, end,
                            in_class, caseless, class_elems))
                        return -1;
                    if (!in_class)
                        prev_word = uk_se_word_mask((char)lit);
                    if (uk_se_ere_caseless_literal(out, cap, &w,
                            (char)lit, in_class, caseless))
                        return -1;
                    if (in_class) {
                        class_elems++; class_first = 0;
                    }
                    i = end; prev_quant = 0; continue;
                }
            }
            if ((e >= '1' && e <= '9') || e == 'g' || e == 'k') {
                /* phase50: 反向引用 \1-\9/\g/\k, PCRE 号 ->
                 * ERE 号映射; 前向/不存在/同号歧义/重名/
                 * caseless 面 (ERE 精确无等价)/ERE 号 >9
                 * 计 bad (phase51 类内八进制字面已上行) */
                int target = -1; size_t end = i + 2;
                if (in_class || caseless) return -1;
                if (e >= '1' && e <= '9') {
                    if (in[i + 2] >= '0' && in[i + 2] <= '9') {
                        /* phase51: 两位号组已定义为反向引用
                         * (ERE 号 >9 下方计 bad), 其余畸形 */
                        if (in[i + 2] < '0' || in[i + 2] > '7' ||
                            (in[i + 3] >= '0' &&
                             in[i + 3] <= '9'))
                            return -1;
                        target = (e - '0') * 10 +
                                 (in[i + 2] - '0');
                        end = i + 3;
                    } else target = e - '0';
                } else if (e == 'g' && in[i + 2] >= '1' &&
                           in[i + 2] <= '9') {
                    if (in[i + 3] >= '0' && in[i + 3] <= '9')
                        return -1;
                    target = in[i + 2] - '0'; end = i + 3;
                } else if (in[i + 2] == '{' || in[i + 2] == '<' ||
                           in[i + 2] == '\'') {
                    char close = in[i + 2] == '{' ? '}' :
                                 in[i + 2] == '<' ? '>' : '\'';
                    size_t j = i + 3, k;
                    while (in[j] && in[j] != close) j++;
                    if (in[j] != close || j == i + 3) return -1;
                    if (in[i + 3] >= '0' && in[i + 3] <= '9') {
                        long v = 0;
                        if (e != 'g' || close != '}') return -1;
                        for (k = i + 3; k < j; k++) {
                            if (in[k] < '0' || in[k] > '9')
                                return -1;
                            v = v * 10 + (in[k] - '0');
                            if (v > 9999) return -1;
                        }
                        target = (int)v;
                    } else if (in[i + 3] == '-' && e == 'g' &&
                               close == '}') {
                        long v = 0;
                        if (j == i + 4) return -1;
                        for (k = i + 4; k < j; k++) {
                            if (in[k] < '0' || in[k] > '9')
                                return -1;
                            v = v * 10 + (in[k] - '0');
                            if (v > 9999) return -1;
                        }
                        if (!v) return -1;
                        target = grp_counter - (int)v + 1;
                    } else {
                        int q, hits = 0;
                        for (k = i + 3; k < j; k++)
                            if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                                  (in[k] >= 'a' && in[k] <= 'z') ||
                                  (in[k] >= '0' && in[k] <= '9') ||
                                  in[k] == '_')) return -1;
                        for (q = 0; q < name_n; q++)
                            if (name_len[q] == j - (i + 3) &&
                                !memcmp(name_ptr[q], in + i + 3,
                                        j - (i + 3))) {
                                hits++; target = name_num[q];
                            }
                        if (hits != 1) return -1;
                    }
                    end = j + 1;
                } else return -1;
                if (target <= 0 || target >= 32768 ||
                    !cap_ere[target] || cap_ambig[target] ||
                    cap_ere[target] > 9) return -1;
                if (uk_se_ere_put(out, cap, &w, '\\') ||
                    uk_se_ere_put(out, cap, &w,
                                  (char)('0' + cap_ere[target])))
                    return -1;
                i = end; prev_quant = 0; continue;
            }
            if ((e >= 'A' && e <= 'Z') || (e >= 'a' && e <= 'z'))
                return -1;
            if (uk_se_ere_range_adjacent(in, i, i + 2, in_class,
                    caseless, class_elems)) return -1;
            if (uk_se_ere_put(out, cap, &w, '\\') ||
                uk_se_ere_put(out, cap, &w, e)) return -1;
            if (in_class) { class_elems++; class_first = 0; }
            i += 2; prev_quant = 0; continue;
        }
        if (in_class) {
            if (c == ']' && !class_first) {
                in_class = 0;
                at_start = 0; after_nl = class_nl;
                prev_dollar = 0;        /* phase35 */
                prev_word = class_word; /* phase37 */
                if (uk_se_ere_put(out, cap, &w, c)) return -1;
                i++; prev_quant = 0; continue;
            }
            if (c == '[' && (in[i + 1] == ':' || in[i + 1] == '.' ||
                             in[i + 1] == '=')) {
                const char *end = strstr(in + i + 2,
                    in[i + 1] == ':' ? ":]" :
                    in[i + 1] == '.' ? ".]" : "=]");
                if (end) {              /* [[:alpha:]] 整段保留 */
                    size_t k, len = (size_t)(end + 2 - (in + i));
                    size_t nlen = (size_t)(end - (in + i + 2));
                    const char *name = in + i + 2;
                    if (caseless && in[i + 1] == ':' &&
                        ((nlen == 5 && !strncmp(name, "upper", 5)) ||
                         (nlen == 5 && !strncmp(name, "lower", 5)) ||
                         (nlen == 5 && !strncmp(name, "alpha", 5)))) {
                        if (uk_se_ere_puts(out, cap, &w, "A-Za-z"))
                            return -1;  /* phase29 双案展开 */
                    } else if (caseless && in[i + 1] == ':' &&
                        nlen == 6 && name[0] == '^' &&
                        (!strncmp(name + 1, "upper", 5) ||
                         !strncmp(name + 1, "lower", 5) ||
                         !strncmp(name + 1, "alpha", 5))) {
                        return -1;      /* 补集闭包非流式可表 */
                    } else if (caseless && in[i + 1] != ':') {
                        for (k = 0; k < nlen; k++)
                            if ((name[k] >= 'A' && name[k] <= 'Z') ||
                                (name[k] >= 'a' && name[k] <= 'z'))
                                return -1; /* 排序/等价类字母 */
                        for (k = 0; k < len; k++)
                            if (uk_se_ere_put(out, cap, &w, in[i + k]))
                                return -1;
                    } else {
                        for (k = 0; k < len; k++)
                            if (uk_se_ere_put(out, cap, &w, in[i + k]))
                                return -1;
                    }
                    i += len; class_elems++; class_first = 0;
                    continue;
                }
            }
            if (caseless) {
                if ((unsigned char)c > 127) return -1;
                /* phase29: 范围闭包流式可表判定 */
                if (in[i + 1] == '-' && in[i + 2] &&
                    in[i + 2] != ']') {
                    char lo = c, hi = in[i + 2];
                    int lo_alpha = (lo >= 'A' && lo <= 'Z') ||
                                   (lo >= 'a' && lo <= 'z');
                    int hi_alpha = (hi >= 'A' && hi <= 'Z') ||
                                   (hi >= 'a' && hi <= 'z');
                    if (lo_alpha && hi_alpha &&
                        ((lo >= 'a') == (hi >= 'a'))) {
                        char buf[8];
                        buf[0] = lo; buf[1] = '-'; buf[2] = hi;
                        buf[3] = lo >= 'A' && lo <= 'Z' ? lo + 32
                                                        : lo - 32;
                        buf[4] = '-';
                        buf[5] = hi >= 'A' && hi <= 'Z' ? hi + 32
                                                        : hi - 32;
                        buf[6] = 0;
                        if (uk_se_ere_puts(out, cap, &w, buf))
                            return -1;
                        i += 3; class_elems += 3;
                        class_first = 0; continue;
                    }
                    if (lo <= hi &&
                        !(hi < 'A' || (lo > 'Z' && hi < 'a') ||
                          lo > 'z') &&
                        !(lo <= 'A' && hi >= 'Z' && lo <= 'a' &&
                          hi >= 'z'))
                        return -1;      /* 部分字母范围 */
                    if (lo <= 'A' && hi >= 'Z' && lo <= 'a' &&
                        hi >= 'z') {
                        if (uk_se_ere_put(out, cap, &w, lo) ||
                            uk_se_ere_put(out, cap, &w, '-') ||
                            uk_se_ere_put(out, cap, &w, hi))
                            return -1;
                        i += 3; class_elems += 3;
                        class_first = 0; continue;
                    }
                }
                if ((c >= 'A' && c <= 'Z') ||
                    (c >= 'a' && c <= 'z')) {
                    char swap = c >= 'A' && c <= 'Z' ? c + 32
                                                      : c - 32;
                    if (i > 0 && in[i - 1] == '-' &&
                        class_elems >= 2)
                        return -1;      /* 范围端点闭包缺失 */
                    if (uk_se_ere_put(out, cap, &w, c) ||
                        uk_se_ere_put(out, cap, &w, swap))
                        return -1;
                    i++; class_elems++; class_first = 0; continue;
                }
            }
            if (uk_se_ere_put(out, cap, &w, c)) return -1;
            i++; class_elems++; class_first = 0; continue;
        }
        if (c == '(') {
            if (!strncmp(in + i, "(?#", 3)) {   /* phase27 注释组 */
                const char *end = strchr(in + i + 3, ')');
                if (!end) return -1;
                if (uk_se_ere_puts(out, cap, &w, "()")) return -1;
                i = (size_t)(end + 1 - in);
                prev_quant = 1; /* phase48 注释零宽 */
                continue;
            }
            if (!strncmp(in + i, "(?:", 3)) {
                if (depth >= 32768) return -1;
                grp_reset[depth] = 0;
                entry_at_start[depth] = at_start;
                entry_after_nl[depth] = after_nl;
                entry_prev_dollar[depth] = prev_dollar;
                entry_prev_word[depth] = prev_word;
                grp_end_start[depth] = 1;
                grp_end_nl[depth] = 1;
                grp_end_dollar[depth] = 1; /* phase36 */
                grp_end_word[depth] = 0; /* phase37 */
                depth++;
                if (uk_se_ere_put(out, cap, &w, '(')) return -1;
                i += 3; prev_quant = 1; /* phase48 组首 */
                continue;
            }
            if (!strncmp(in + i, "(?|", 3)) {
                /* phase34: 分支重置组 -> ( (占号, 顶层 |
                 * 编号回到本组号, 组尾取分支最大) */
                if (depth >= 32768) return -1;
                if (!noauto) { grp_counter++; { if (grp_counter > 0 && grp_counter < 32768) { if (cap_ere[grp_counter]) cap_ambig[grp_counter] = 1; else cap_ere[grp_counter] = uk_se_ere_group_count(out, w) + 1; } } /* phase50 */ }
                grp_reset[depth] = 1;
                grp_base[depth] = grp_counter;
                grp_max[depth] = grp_counter;
                grp_serial[depth] = ++reset_serial;
                grp_branch[depth] = 0;
                entry_at_start[depth] = at_start;
                entry_after_nl[depth] = after_nl;
                entry_prev_dollar[depth] = prev_dollar;
                entry_prev_word[depth] = prev_word;
                grp_end_start[depth] = 1;
                grp_end_nl[depth] = 1;
                grp_end_dollar[depth] = 1; /* phase36 */
                grp_end_word[depth] = 0; /* phase37 */
                depth++;
                if (uk_se_ere_put(out, cap, &w, '(')) return -1;
                i += 3; prev_quant = 1; /* phase48 组首 */
                continue;
            }
            {
                const char *pre = NULL; char close = 0; size_t plen = 0;
                if (!strncmp(in + i, "(?P<", 4)) {
                    pre = in + i; plen = 4; close = '>';
                } else if (!strncmp(in + i, "(?<", 3)) {
                    pre = in + i; plen = 3; close = '>';
                } else if (!strncmp(in + i, "(?'", 3)) {
                    pre = in + i; plen = 3; close = '\'';
                }
                if (pre) {              /* 命名组 -> ( */
                    size_t j = i + plen, k;
                    if (!((in[j] >= 'A' && in[j] <= 'Z') ||
                          (in[j] >= 'a' && in[j] <= 'z') ||
                          in[j] == '_')) return -1;
                    for (k = j; in[k] && in[k] != close; k++)
                        if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                              (in[k] >= 'a' && in[k] <= 'z') ||
                              (in[k] >= '0' && in[k] <= '9') ||
                              in[k] == '_')) return -1;
                    if (in[k] != close) return -1;
                    {   /* phase33/34: 无 (?J) 重名畸形计
                         * bad, (?|...) 异分支重名合法;
                         * 同号异名畸形计 bad (含 (?J)) */
                        int q, num = ++grp_counter;
                        if (num > 0 && num < 32768) {
                            if (cap_ere[num])
                                cap_ambig[num] = 1;
                            else cap_ere[num] =
                                uk_se_ere_group_count(out, w)
                                + 1; /* phase50 */
                        }
                        int sig_off = sig_n, sig_len = 0, dd;
                        for (dd = 0; dd < depth; dd++)
                            if (grp_reset[dd]) {
                                if (sig_n + 2 > (1 << 20))
                                    return -1;
                                sig_pool[sig_n++] =
                                    grp_serial[dd];
                                sig_pool[sig_n++] =
                                    grp_branch[dd];
                                sig_len += 2;
                            }
                        for (q = 0; q < name_n; q++) {
                            int same = name_len[q] == k - j &&
                                !memcmp(name_ptr[q], in + j,
                                        k - j);
                            if (name_num[q] == num && !same)
                                return -1;  /* 同号异名 */
                            if (same && !dupnames) {
                                int a, b, ok = 0;
                                for (a = 0; a < sig_len && !ok;
                                     a += 2)
                                    for (b = 0;
                                         b < name_sig_len[q];
                                         b += 2)
                                        if (sig_pool[sig_off + a] ==
                                            sig_pool[
                                                name_sig_off[q] + b] &&
                                            sig_pool[sig_off + a + 1] !=
                                            sig_pool[
                                                name_sig_off[q] + b + 1])
                                            ok = 1;
                                if (!ok) return -1;
                            }
                        }
                        if (name_n >= 16384) return -1;
                        name_ptr[name_n] = in + j;
                        name_len[name_n] = k - j;
                        name_num[name_n] = num;
                        name_sig_off[name_n] = sig_off;
                        name_sig_len[name_n++] = sig_len;
                    }
                    if (depth >= 32768) return -1;
                    grp_reset[depth] = 0;
                entry_at_start[depth] = at_start;
                entry_after_nl[depth] = after_nl;
                entry_prev_dollar[depth] = prev_dollar;
                entry_prev_word[depth] = prev_word;
                grp_end_start[depth] = 1;
                grp_end_nl[depth] = 1;
                grp_end_dollar[depth] = 1; /* phase36 */
                grp_end_word[depth] = 0; /* phase37 */
                depth++;
                    if (uk_se_ere_put(out, cap, &w, '(')) return -1;
                    i = k + 1; prev_quant = 1; /* phase48 组首 */
                    continue;
                }
            }
            if (!strncmp(in + i, "(?P=", 4)) {
                /* phase50: (?P=名) 反向引用, 同 \k 口径 */
                size_t j = i + 4, k; int q, hits = 0, target = -1;
                if (caseless) return -1;
                while (in[j] && in[j] != ')') j++;
                if (in[j] != ')' || j == i + 4) return -1;
                for (k = i + 4; k < j; k++)
                    if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                          (in[k] >= 'a' && in[k] <= 'z') ||
                          (in[k] >= '0' && in[k] <= '9') ||
                          in[k] == '_')) return -1;
                for (q = 0; q < name_n; q++)
                    if (name_len[q] == j - (i + 4) &&
                        !memcmp(name_ptr[q], in + i + 4,
                                j - (i + 4))) {
                        hits++; target = name_num[q];
                    }
                if (hits != 1 || target <= 0 || target >= 32768 ||
                    !cap_ere[target] || cap_ambig[target] ||
                    cap_ere[target] > 9) return -1;
                at_start = 0; after_nl = 0; prev_dollar = 0;
                prev_word = 3;
                if (uk_se_ere_put(out, cap, &w, '\\') ||
                    uk_se_ere_put(out, cap, &w,
                                  (char)('0' + cap_ere[target])))
                    return -1;
                i = j + 1; prev_quant = 0; continue;
            }
            if (!strncmp(in + i, "(?", 2) &&
                (in[i + 2] == 'i' || in[i + 2] == 'x' ||
                 in[i + 2] == 's' || in[i + 2] == 'U' ||
                 in[i + 2] == 'J' || in[i + 2] == 'm' ||
                 in[i + 2] == 'n' || in[i + 2] == '^' ||
                 in[i + 2] == '-' ||
                 in[i + 2] == ')' || in[i + 2] == ':')) {
                /* phase29-33: (?i)/(?x)/(?s)/(?U)/(?J) 组合/
                 * 开关/作用域; 布尔语言不变; phase46: (?n)
                 * 普通组不占号 (命名组仍占), (?^...) 重置
                 * i/x/s/U/m/n 后置位, J 编译面不重置
                 * (grep -P 钉版), ^ 后 '-' 畸形计 bad */
                size_t j = i + 2;
                int new_case = caseless, new_ext = extended;
                int new_dot = dotall, new_ung = ungreedy;
                int new_dup = dupnames, new_ml = multiline;
                int new_noauto = noauto, neg = 0;
                if (in[j] == '^') {
                    new_case = new_ext = new_dot = new_ung = 0;
                    new_ml = new_noauto = 0; j++;
                    while (in[j] == 'i' || in[j] == 'x' ||
                           in[j] == 's' || in[j] == 'U' ||
                           in[j] == 'J' || in[j] == 'm' ||
                           in[j] == 'n') {
                        if (in[j] == 'i') new_case = 1;
                        else if (in[j] == 'x') new_ext = 1;
                        else if (in[j] == 's') new_dot = 1;
                        else if (in[j] == 'U') new_ung = 1;
                        else if (in[j] == 'J') new_dup = 1;
                        else if (in[j] == 'n') new_noauto = 1;
                        else new_ml = 1;
                        j++;
                    }
                } else while (in[j] == 'i' || in[j] == 'x' ||
                       in[j] == 's' || in[j] == 'U' ||
                       in[j] == 'J' || in[j] == 'm' ||
                       in[j] == 'n' || in[j] == '-') {
                    if (in[j] == '-') {
                        if (neg) return -1;
                        neg = 1;
                    } else if (in[j] == 'i') new_case = !neg;
                    else if (in[j] == 'x') new_ext = !neg;
                    else if (in[j] == 's') new_dot = !neg;
                    else if (in[j] == 'U') new_ung = !neg;
                    else if (in[j] == 'J') new_dup = !neg;
                    else if (in[j] == 'n') new_noauto = !neg;
                    else new_ml = !neg;   /* phase35 (?m) */
                    j++;
                }
                if (in[j] != ')' && in[j] != ':') return -1;
                if (in[j] == ':') {
                    if (depth >= 32768) return -1;
                    grp_reset[depth] = 0;
                entry_at_start[depth] = at_start;
                entry_after_nl[depth] = after_nl;
                entry_prev_dollar[depth] = prev_dollar;
                entry_prev_word[depth] = prev_word;
                grp_end_start[depth] = 1;
                grp_end_nl[depth] = 1;
                grp_end_dollar[depth] = 1; /* phase36 */
                grp_end_word[depth] = 0; /* phase37 */
                depth++;
                    if (flag_n >= 4096) return -1;
                    flag_depth[flag_n] = depth;
                    flag_saved[flag_n++] =
                        caseless | (extended << 1) | (dotall << 2) |
                        (ungreedy << 3) | (dupnames << 4) |
                        (multiline << 5) | (noauto << 6);
                    caseless = new_case; extended = new_ext;
                    dotall = new_dot; ungreedy = new_ung;
                    dupnames = new_dup; multiline = new_ml;
                    noauto = new_noauto;
                    if (uk_se_ere_put(out, cap, &w, '('))
                        return -1;
                } else {
                    if (new_case != caseless ||
                        new_ext != extended ||
                        new_dot != dotall ||
                        new_ung != ungreedy ||
                        new_dup != dupnames ||
                        new_ml != multiline ||
                        new_noauto != noauto) {
                        if (!flag_n ||
                            flag_depth[flag_n - 1] != depth) {
                            if (flag_n >= 4096) return -1;
                            flag_depth[flag_n] = depth;
                            flag_saved[flag_n++] =
                                caseless | (extended << 1) | (dotall << 2) |
                        (ungreedy << 3) | (dupnames << 4) |
                        (multiline << 5) | (noauto << 6);
                        }
                        caseless = new_case; extended = new_ext;
                        dotall = new_dot; ungreedy = new_ung;
                        dupnames = new_dup; multiline = new_ml;
                    noauto = new_noauto;
                    }
                    if (uk_se_ere_puts(out, cap, &w, "()"))
                        return -1;
                }
                i = j + 1; prev_quant = 1; /* phase48 组首/标志零宽 */
                continue;
            }
            if (!strncmp(in + i, "(?", 2) ||
                !strncmp(in + i, "(*", 2)) return -1;
            if (depth >= 32768) return -1;
            if (!noauto) { grp_counter++; { if (grp_counter > 0 && grp_counter < 32768) { if (cap_ere[grp_counter]) cap_ambig[grp_counter] = 1; else cap_ere[grp_counter] = uk_se_ere_group_count(out, w) + 1; } } /* phase50 */ }
            grp_reset[depth] = 0;
                entry_at_start[depth] = at_start;
                entry_after_nl[depth] = after_nl;
                entry_prev_dollar[depth] = prev_dollar;
                entry_prev_word[depth] = prev_word;
                grp_end_start[depth] = 1;
                grp_end_nl[depth] = 1;
                grp_end_dollar[depth] = 1; /* phase36 */
                grp_end_word[depth] = 0; /* phase37 */
                depth++;
            if (uk_se_ere_put(out, cap, &w, '(')) return -1;
            i++; prev_quant = 1; /* phase48 组首 */
            continue;
        }
        if (c == '[') {
            /* phase42: 含补类元素的类整类字节集发射显式
             * ERE 类; 集未知 (畸形范围/未知元素) 计 bad */
            unsigned char cset[256];
            size_t cend; int has_comp;
            int cknown = uk_se_class_set(in, i, caseless, cset,
                                         &cend, &has_comp);
            if (has_comp) {
                int v, cnt = 0;
                if (!cknown) return -1;
                class_word = uk_se_class_word_mask(in, i,
                                                   caseless);
                if (uk_se_ere_put_class_set(out, cap, &w, cset))
                    return -1;
                for (v = 1; v <= 255; v++) if (cset[v]) cnt++;
                at_start = 0;
                after_nl = cnt == 1 && cset['\n'];
                prev_dollar = 0; prev_word = class_word;
                i = cend; prev_quant = 0; continue;
            }
            in_class = 1; class_first = 1; class_elems = 0;
            class_nl = uk_se_nl_class_end(in, i) != 0;
            class_word = uk_se_class_word_mask(in, i, caseless);
            if (uk_se_ere_put(out, cap, &w, c)) return -1;
            i++;
            if (in[i] == '^') {
                if (uk_se_ere_put(out, cap, &w, '^')) return -1;
                i++;
            }
            prev_quant = 0; continue;
        }
        if (c == '*' || c == '+' || c == '?') {
            if (prev_quant) return -1;  /* 多重/占有量词 */
            if (c != '+') {
                after_nl = 0; at_start = 0; prev_word = 3;
            }
            /* phase35/36 下限 0 清保证 */
            prev_dollar = 0;
            if (uk_se_ere_put(out, cap, &w, c)) return -1;
            i++;
            {   /* phase30: (?x) 量词与懒惰/占有标记间空白忽略 */
                size_t j = i;
                if (extended)
                    for (;;) {
                        while (in[j] == ' ' || in[j] == '\t' ||
                               in[j] == '\n' || in[j] == '\r' ||
                               in[j] == '\x0b' || in[j] == '\f')
                            j++;
                        if (in[j] != '#') break;
                        while (in[j] && in[j] != '\n') j++;
                    }
                if (in[j] == '?') i = j + 1;    /* 懒惰等价 */
                else if (in[j] == '+') return -1;       /* 占有 */
            }
            prev_quant = 1; continue;
        }
        if (c == '}') {
            size_t j = i;
            int interval = 0;
            while (j > 0 && ((in[j - 1] >= '0' && in[j - 1] <= '9') ||
                             in[j - 1] == ',')) j--;
            if (j > 0 && in[j - 1] == '{' && j < i) interval = 1;
            if (uk_se_ere_put(out, cap, &w, c)) return -1;
            i++;
            if (interval) {
                size_t j = i;   /* phase30: (?x) 同量词面 */
                long mn = 0; size_t q = i - 1;
                interval_pending = 0;   /* phase35 */
                while (q > 0 && in[q - 1] >= '0' &&
                       in[q - 1] <= '9') q--;
                if (q > 0 && in[q - 1] == ',') {
                    q--;
                    while (q > 0 && in[q - 1] >= '0' &&
                           in[q - 1] <= '9') q--;
                }
                if (q > 0 && in[q - 1] == '{')
                    while (q < i - 1 && in[q] >= '0' &&
                           in[q] <= '9')
                        mn = mn * 10 + (in[q++] - '0');
                if (mn == 0) {
                    after_nl = 0; at_start = 0; prev_word = 3;
                }
                /* phase36 下限 0 清保证 */
                prev_dollar = 0;
                if (extended)
                    for (;;) {
                        while (in[j] == ' ' || in[j] == '\t' ||
                               in[j] == '\n' || in[j] == '\r' ||
                               in[j] == '\x0b' || in[j] == '\f')
                            j++;
                        if (in[j] != '#') break;
                        while (in[j] && in[j] != '\n') j++;
                    }
                if (in[j] == '?') i = j + 1;            /* 懒惰 */
                else if (in[j] == '+') return -1;       /* 占有 */
                prev_quant = 1;
            } else {
                prev_quant = 0;
                at_start = 0; after_nl = 0; prev_dollar = 0;
                prev_word = 1;
            }
            continue;
        }
        if (c == '|') {
            if (depth > 0) {    /* phase36 分支末累积 */
                grp_end_start[depth - 1] &= at_start;
                grp_end_nl[depth - 1] &= after_nl;
                grp_end_dollar[depth - 1] &= prev_dollar;
                grp_end_word[depth - 1] |= prev_word;
            }
            /* phase35: 分支位置回到组入口保证状态 */
            if (depth > 0) {
                at_start = entry_at_start[depth - 1];
                after_nl = entry_after_nl[depth - 1];
                prev_dollar = entry_prev_dollar[depth - 1];
                prev_word = entry_prev_word[depth - 1];
            } else {
                at_start = 1; after_nl = 0; prev_dollar = 0;
                prev_word = 1;
            }
            interval_pending = 0;
            /* phase34: 重置组顶层 | 编号回到本组号 */
            if (depth > 0 && grp_reset[depth - 1]) {
                if (grp_counter > grp_max[depth - 1])
                    grp_max[depth - 1] = grp_counter;
                grp_counter = grp_base[depth - 1];
                grp_branch[depth - 1]++;
            }
            if (uk_se_ere_put(out, cap, &w, c)) return -1;
            i++; prev_quant = 1; continue;
        }
        if (c == ')') {
            if (depth > 0) {
                if (flag_n && flag_depth[flag_n - 1] == depth) {
                    int saved = flag_saved[--flag_n];
                    caseless = saved & 1;
                    extended = (saved >> 1) & 1;
                    dotall = (saved >> 2) & 1;
                    ungreedy = (saved >> 3) & 1;
                    dupnames = (saved >> 4) & 1;
                    multiline = (saved >> 5) & 1;
                    noauto = (saved >> 6) & 1;
                }
                depth--;
                if (grp_reset[depth] &&
                    grp_max[depth] > grp_counter)
                    grp_counter = grp_max[depth];
                /* phase36: 全分支末保证一致才组尾保留 */
                at_start = grp_end_start[depth] & at_start;
                after_nl = grp_end_nl[depth] & after_nl;
                prev_dollar = grp_end_dollar[depth] &
                              prev_dollar;
                prev_word = grp_end_word[depth] | prev_word;
            } else {
                at_start = 0; after_nl = 0; prev_dollar = 0;
            }
            interval_pending = 0;       /* phase35 */
            if (uk_se_ere_put(out, cap, &w, c)) return -1;
            i++; prev_quant = 0; continue;
        }
        if (c == '.') {
            /* phase31: (?s) dot 匹配换行; 默认不匹配
             * (ERE dot 无 REG_NEWLINE 原吞 \n, 同修正) */
            if (uk_se_ere_puts(out, cap, &w,
                               dotall ? "." : "[^\n]"))
                return -1;
            at_start = 0; after_nl = 0; prev_dollar = 0;
            prev_word = 3;      /* phase37 */
            i++; prev_quant = 0; continue;
        }
        if (c == '^' || c == '$') {
            /* phase35: (?m) 行锚仅保证位置等价降级译 ();
             * 无 m 锚原样 ERE (串首/串尾面) */
            if (multiline) {
                int ok = c == '^' ? (at_start || after_nl)
                    : (prev_dollar ||
                       uk_se_dollar_m_redundant(in, i + 1,
                                                extended));
                if (!ok) return -1;
                if (uk_se_ere_puts(out, cap, &w, "()"))
                    return -1;
                prev_dollar = c == '$';
            } else {
                if (uk_se_ere_put(out, cap, &w, c)) return -1;
                if (c == '^') {
                    at_start = 1; after_nl = 0;
                    prev_dollar = 0;
                } else prev_dollar = 1;
            }
            prev_word = 1;      /* phase37 锚后非词侧 */
            i++; prev_quant = 1; continue;
        }
        if (caseless && (unsigned char)c > 127) return -1;
        if (caseless && ((c >= 'A' && c <= 'Z') ||
                         (c >= 'a' && c <= 'z'))) {
            char swap = c >= 'A' && c <= 'Z' ? c + 32 : c - 32;
            if (uk_se_ere_put(out, cap, &w, '[') ||
                uk_se_ere_put(out, cap, &w, c) ||
                uk_se_ere_put(out, cap, &w, swap) ||
                uk_se_ere_put(out, cap, &w, ']')) return -1;
            at_start = 0; after_nl = 0; prev_dollar = 0;
            prev_word = 2;      /* phase37 */
            i++; prev_quant = 0; continue;
        }
        if (c == '{') {
            /* phase47/48: 区间量词须跟可重复项 (串首/组首/
             * 分支首/量词/零宽后 \K{2} 畸形, grep -P 钉版);
             * 非区间形 { 为字面, 发射 [{] 防 ERE 误读 */
            size_t j = i + 1; int dig = 0;
            while (in[j] >= '0' && in[j] <= '9') { j++; dig = 1; }
            if (dig && in[j] == ',') {
                j++;
                while (in[j] >= '0' && in[j] <= '9') j++;
            }
            if (dig && in[j] == '}') {
                if (prev_quant) return -1;
            } else if (uk_se_ere_puts(out, cap, &w, "[{]"))
                return -1;
            else {
                i++; prev_quant = 0;
                at_start = 0; after_nl = 0; prev_dollar = 0;
                prev_word = 1;
                continue;
            }
        }
        if (uk_se_ere_put(out, cap, &w, c)) return -1;
        i++;
        prev_quant = 0;
        if (c == '{' && !interval_pending) {
            /* phase35: 合法 {n,m} 起头不作元素清状态 */
            size_t j = i; int dig = 0;
            while (in[j] >= '0' && in[j] <= '9') {
                j++; dig = 1;
            }
            if (dig && in[j] == ',') {
                j++;
                while (in[j] >= '0' && in[j] <= '9') j++;
            }
            if (dig && in[j] == '}') interval_pending = 1;
        }
        if (!interval_pending) {
            at_start = 0;
            after_nl = c == '\n';
            prev_dollar = 0;
            prev_word = uk_se_word_mask(c);
        }
    }
    if (in_class) return -1;
    out[w] = 0;
    return 0;
}
typedef struct { const unsigned char *d; size_t n, o; } uk_se_rd;
static int uk_se_rd_take(uk_se_rd *r, size_t k,
                         const unsigned char **p) {
    if (k > r->n - r->o) return -1;
    *p = r->d + r->o; r->o += k; return 0;
}
static int uk_se_rd_u32(uk_se_rd *r, unsigned long *v) {
    const unsigned char *p;
    if (uk_se_rd_take(r, 4, &p)) return -1;
    *v = (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
         ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
    return 0;
}
static int uk_se_rd_str(uk_se_rd *r, char *out, size_t cap) {
    unsigned long len; const unsigned char *p; size_t n;
    if (uk_se_rd_u32(r, &len) || uk_se_rd_take(r, len, &p)) return -1;
    n = 0; while (n < len && p[n]) n++;
    if (n >= cap) return -1;
    memcpy(out, p, n); out[n] = 0;
    return 0;
}
/* phase16: 超长字符串仍消费字节并回 1 (调用方计 bad 跳过
 * 该条目), 畸形回 -1; 不再整文件 rc2/静默截断。 */
static int uk_se_rd_str_flag(uk_se_rd *r, char *out, size_t cap) {
    unsigned long len; const unsigned char *p; size_t n;
    if (uk_se_rd_u32(r, &len) || uk_se_rd_take(r, len, &p)) return -1;
    n = 0; while (n < len && p[n]) n++;
    if (n >= cap) { out[0] = 0; return 1; }
    memcpy(out, p, n); out[n] = 0;
    return 0;
}
static int uk_se_rd_blob(uk_se_rd *r) {
    unsigned long len; const unsigned char *p;
    if (uk_se_rd_u32(r, &len) || uk_se_rd_take(r, len, &p)) return -1;
    return 0;
}
static char uk_se_bin_mode_char(unsigned long mode) {
    switch (mode & 0xf000UL) {
    case 0x1000: return 'p'; case 0x2000: return 'c';
    case 0x4000: return 'd'; case 0x6000: return 'b';
    case 0x8000: return '-'; case 0xa000: return 'l';
    case 0xc000: return 's'; default: return 0;
    }
}
static int uk_se_matchpathcon_bin(const unsigned char *data, size_t size,
                                  const char *path, char mode,
                                  char *out, size_t cap,
                                  long *stem_out, long *entries_out,
                                  long *bad_out) {
    uk_se_rd r; unsigned long magic, version, count, i, nstems;
    char best[UK_SE_CTX_CAP] = "", scratch[UK_SE_PAT_CAP];
    long entries = 0, bad = 0, best_stem = -1;
    r.d = data; r.n = size; r.o = 0;
    if (uk_se_rd_u32(&r, &magic) || magic != 0xf97cff8aUL ||
        uk_se_rd_u32(&r, &version) || version < 1 || version > 5)
        return 2;
    if (version >= 2 && uk_se_rd_str(&r, scratch, sizeof(scratch)))
        return 2;
    if (version >= 5 && uk_se_rd_str(&r, scratch, sizeof(scratch)))
        return 2;
    if (uk_se_rd_u32(&r, &count) || count > 1048576UL) return 2;
    nstems = count;
    for (i = 0; i < count; i++) {
        unsigned long slen; const unsigned char *p;
        if (uk_se_rd_u32(&r, &slen) || !slen || slen > 1048576UL ||
            uk_se_rd_take(&r, slen + 1, &p)) return 2;
    }
    if (uk_se_rd_u32(&r, &count) || count > 1048576UL) return 2;
    for (i = 0; i < count; i++) {
        char ctx[UK_SE_CTX_CAP], regex[UK_SE_PAT_CAP];
        /* phase24/25: 深 pattern 展开缓冲 static 防栈溢出,
         * UK_SE_ERE_CAP 容最坏展开 (旧 3x 界高展开计 bad) */
        static char ere[UK_SE_ERE_CAP];
        static char anch[UK_SE_ERE_CAP + 8];
        unsigned long fmode, has_meta, prefix_len = 0, stem_id_raw;
        long stem; regex_t rx; uk_se_ctx c; char emode;
        int ctx_long, pat_long;
        ctx_long = uk_se_rd_str_flag(&r, ctx, sizeof(ctx));
        pat_long = ctx_long < 0 ? -1 :
            uk_se_rd_str_flag(&r, regex, sizeof(regex));
        if (ctx_long < 0 || pat_long < 0 ||
            uk_se_rd_u32(&r, &fmode) ||
            uk_se_rd_u32(&r, &stem_id_raw) ||
            uk_se_rd_u32(&r, &has_meta) ||
            (version >= 4 && uk_se_rd_u32(&r, &prefix_len)) ||
            uk_se_rd_blob(&r) || uk_se_rd_blob(&r))
            return 2;
        (void)has_meta;
        if (stem_id_raw != 0xffffffffUL && stem_id_raw >= nstems)
            return 2;
        entries++;
        if (ctx_long || pat_long) { bad++; continue; }
        if (strcmp(ctx, "<<none>>") && uk_se_parse_ctx(ctx, &c)) {
            bad++; continue;
        }
        emode = uk_se_bin_mode_char(fmode);
        if (mode && emode && emode != mode) continue;
        if (uk_se_pcre_to_ere(regex, ere, sizeof(ere))) {
            bad++; continue;
        }
        snprintf(anch, sizeof(anch), "^%s$", ere);
        if (regcomp(&rx, anch, REG_EXTENDED | REG_NOSUB)) {
            bad++; continue;
        }
        if (regexec(&rx, path, 0, NULL, 0) == 0) {
            stem = version >= 4 ? (long)prefix_len
                                : (long)uk_se_stem_len(regex);
            if (stem >= best_stem) {
                best_stem = stem;
                snprintf(best, sizeof(best), "%s", ctx);
            }
        }
        regfree(&rx);
    }
    if (r.o != r.n) return 2; /* trailing bytes 畸形 */
    if (entries_out) *entries_out = entries;
    if (bad_out) *bad_out = bad;
    if (best_stem < 0) return 4;
    snprintf(out, cap, "%s", best);
    if (stem_out) *stem_out = best_stem;
    return 0;
}
static int uk_se_matchpathcon(const char *contexts, const char *path,
                              char mode, char *out, size_t cap,
                              long *stem_out, long *entries_out,
                              long *bad_out) {
    FILE *f = uk_se_fopen(contexts, "rb");
    unsigned char head[4];
    if (!f) { if (entries_out) *entries_out = -1; return 4; }
    if (fread(head, 1, 4, f) == 4 &&
        head[0] == 0x8a && head[1] == 0xff && head[2] == 0x7c &&
        head[3] == 0xf9) {
        long size; unsigned char *data; int rc;
        fseek(f, 0, SEEK_END); size = ftell(f);
        if (size < 8 || size > 64L * 1024 * 1024) {
            fclose(f); return 2;
        }
        data = malloc((size_t)size);
        if (!data) { fclose(f); return 2; }
        fseek(f, 0, SEEK_SET);
        if (fread(data, 1, (size_t)size, f) != (size_t)size) {
            free(data); fclose(f); return 2;
        }
        fclose(f);
        rc = uk_se_matchpathcon_bin(data, (size_t)size, path, mode,
                                    out, cap, stem_out, entries_out,
                                    bad_out);
        free(data);
        return rc;
    }
    fclose(f);
    f = uk_se_fopen(contexts, "r");
    static char line[UK_SE_FC_LINE_CAP]; /* phase24 深行 */
    char best[UK_SE_CTX_CAP] = "";
    long entries = 0, bad = 0, best_stem = -1;
    if (!f) { if (entries_out) *entries_out = -1; return 4; }
    while (fgets(line, sizeof(line), f)) {
        char pat[UK_SE_PAT_CAP], f2[UK_SE_CTX_CAP];
        char f3[UK_SE_CTX_CAP], anch[UK_SE_PAT_CAP + 8];
        if (uk_se_line_overlong(f, line)) { bad++; continue; }
        const char *ctx; char emode = 0; int nf; regex_t rx; long stem;
        char *hash = line;
        while (*hash == ' ' || *hash == '\t') hash++;
        if (!*hash || *hash == '#' || *hash == '\n') continue;
        { /* phase16: token 超界计 bad, sscanf 不静默截断分片 */
            const char *q = line; int ti, toolong = 0;
            size_t caps[3] = {UK_SE_PAT_CAP, UK_SE_CTX_CAP,
                              UK_SE_CTX_CAP};
            for (ti = 0; ti < 3; ti++) {
                size_t tl = 0;
                while (*q == ' ' || *q == '\t') q++;
                while (q[tl] && q[tl] != ' ' && q[tl] != '\t' &&
                       q[tl] != '\n' && q[tl] != '\r') tl++;
                if (tl >= caps[ti]) toolong = 1;
                q += tl;
            }
            if (toolong) { bad++; continue; }
        }
        nf = sscanf(line, "%65535s %1535s %1535s", pat, f2, f3);
        if (nf == 2) ctx = f2;
        else if (nf == 3 && f2[0] == '-' && f2[1] && !f2[2]) {
            emode = f2[1]; ctx = f3;
        } else { bad++; continue; }
        if (strcmp(ctx, "<<none>>")) {
            uk_se_ctx c;
            if (uk_se_parse_ctx(ctx, &c)) { bad++; continue; }
        }
        entries++;
        if (mode && emode && emode != mode) continue;
        snprintf(anch, sizeof(anch), "^%s$", pat);
        if (regcomp(&rx, anch, REG_EXTENDED | REG_NOSUB)) {
            bad++; continue; }
        if (regexec(&rx, path, 0, NULL, 0) == 0) {
            stem = (long)uk_se_stem_len(pat);
            if (stem >= best_stem) {
                best_stem = stem;
                snprintf(best, sizeof(best), "%s", ctx);
            }
        }
        regfree(&rx);
    }
    fclose(f);
    if (entries_out) *entries_out = entries;
    if (bad_out) *bad_out = bad;
    if (best_stem < 0) return 4;
    snprintf(out, cap, "%s", best);
    if (stem_out) *stem_out = best_stem;
    return 0;
}
static int uk_se_xget(const char *path, int use_link, int use_fd,
                      char *out, size_t cap, const char **backend) {
    static const char *names[2] = {"security.selinux", "user.uk_selinux"};
    int i, fd = -1;
    if (strlen(path) >= UK_SE_DEEP_PATH) /* phase20 */
        return uk_se_deep_xget(path, use_link, out, cap, backend);
    if (use_fd) {
        fd = open(path, O_RDONLY);
        if (fd < 0) return 4;
    }
    for (i = 0; i < 2; i++) {
        ssize_t n = use_fd ? fgetxattr(fd, names[i], out, cap - 1) :
                    use_link ? lgetxattr(path, names[i], out, cap - 1) :
                               getxattr(path, names[i], out, cap - 1);
        if (n >= 0) { out[n] = 0; *backend = names[i];
                      if (fd >= 0) close(fd); return 0; }
    }
    if (fd >= 0) close(fd);
    return 4;
}
static int uk_se_xset(const char *path, const char *ctx, int use_link,
                      int use_fd, const char **backend) {
    static const char *names[2] = {"security.selinux", "user.uk_selinux"};
    uk_se_ctx c; int i, fd = -1;
    if (uk_se_parse_ctx(ctx, &c)) return 2;
    if (strlen(path) >= UK_SE_DEEP_PATH) /* phase20 */
        return uk_se_deep_xset(path, ctx, use_link, backend);
    if (use_fd) {
        fd = open(path, O_RDWR);
        if (fd < 0) fd = open(path, O_RDONLY);
        if (fd < 0) return 4;
    }
    for (i = 0; i < 2; i++) {
        int r = use_fd ? fsetxattr(fd, names[i], ctx, strlen(ctx), 0) :
                use_link ? lsetxattr(path, names[i], ctx,
                                     strlen(ctx), 0) :
                           setxattr(path, names[i], ctx,
                                    strlen(ctx), 0);
        if (r == 0) { *backend = names[i];
                      if (fd >= 0) close(fd); return 0; }
    }
    if (fd >= 0) close(fd);
    return errno == ENOENT ? 4 : 3;
}
typedef struct { long changed, unchanged, nomatch, none, errors;
                 long would_change, excluded; }
    uk_se_restore_stats;
/* phase5: restorecon --dry-run/--force/--exclude PREFIX */
static int uk_se_rc_dry, uk_se_rc_force, uk_se_rc_nexcl;
static const char *uk_se_rc_excl[32];
static char uk_se_rc_excl_store[32][UK_SE_EXCL_CAP]; /* phase23 */
/* phase6: exclude 前缀子树 + 通配 fnmatch 全路径 */
static int uk_se_rc_excluded(const char *path) {
    int i; size_t n;
    for (i = 0; i < uk_se_rc_nexcl; i++) {
        n = strlen(uk_se_rc_excl[i]);
        if (!strncmp(path, uk_se_rc_excl[i], n) &&
            (path[n] == 0 || path[n] == '/')) return 1;
        if (strpbrk(uk_se_rc_excl[i], "*?[") &&
            !fnmatch(uk_se_rc_excl[i], path, 0)) return 1;
    }
    return 0;
}
/* phase7: exclude 环境展开 $VAR/${VAR}/ leading ~/,
 * 未定义变量响亮 rc2 不静默按字面打标; 字面 $ 后非名字符
 * 保持原样。--exclude 与 --exclude-file 同口径。 */
static int uk_se_expand_exclude(const char *in, char *out, size_t cap) {
    size_t w = 0; const char *p = in;
    if (p[0] == '~' && (p[1] == '/' || !p[1])) {
        const char *home = getenv("HOME");
        size_t n;
        if (!home || !*home) return 2;
        n = strlen(home);
        if (w + n >= cap) return 2;
        memcpy(out + w, home, n); w += n; p++;
    }
    for (; *p; p++) {
        if (*p == '$' && (p[1] == '{' ||
            (p[1] >= 'A' && p[1] <= 'Z') ||
            (p[1] >= 'a' && p[1] <= 'z') || p[1] == '_')) {
            char name[128]; size_t n = 0; const char *val;
            p++;
            if (*p == '{') {
                p++;
                while (*p && *p != '}' && n < sizeof(name) - 1)
                    name[n++] = *p++;
                if (*p != '}' || !n) return 2;
            } else {
                while ((*p >= 'A' && *p <= 'Z') ||
                       (*p >= 'a' && *p <= 'z') ||
                       (*p >= '0' && *p <= '9') || *p == '_') {
                    if (n >= sizeof(name) - 1) return 2;
                    name[n++] = *p++;
                }
                p--;
            }
            name[n] = 0;
            val = getenv(name);
            if (!val) return 2;
            n = strlen(val);
            if (w + n >= cap) return 2;
            memcpy(out + w, val, n); w += n;
        } else {
            if (w + 1 >= cap) return 2;
            out[w++] = *p;
        }
    }
    out[w] = 0;
    return 0;
}
/* phase6: --exclude-file 逐行前缀/通配, # 注释空行跳过,
 * 缺文件响亮 rc4 不静默全打标。 */
static int uk_se_rc_load_exclude_file(const char *path) {
    FILE *f = uk_se_fopen(path, "r");
    static char line[UK_SE_EXCL_CAP]; /* phase23 深行 */
    if (!f) return 4;
    while (fgets(line, sizeof(line), f)) {
        /* phase18/23: 超界整行消费响亮 rc2, 不分片 */
        if (uk_se_line_overlong(f, line)) { fclose(f); return 2; }
        char *h = line, *e;
        while (*h == ' ' || *h == '\t') h++;
        e = h + strlen(h);
        while (e > h && (e[-1] == '\n' || e[-1] == '\r' ||
                         e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
        if (!*h || *h == '#') continue;
        if (uk_se_rc_nexcl >= 32) { fclose(f); return 2; }
        if (uk_se_expand_exclude(h,
                uk_se_rc_excl_store[uk_se_rc_nexcl],
                sizeof(uk_se_rc_excl_store[0]))) {
            fclose(f); return 2; }
        uk_se_rc_excl[uk_se_rc_nexcl] =
            uk_se_rc_excl_store[uk_se_rc_nexcl];
        uk_se_rc_nexcl++;
    }
    fclose(f);
    return 0;
}
/* phase19: 非链接 xattr fd 面 (dirfd 相对打开, 深路径
 * 全路径 get/setxattr 超 PATH_MAX 必 ENAMETOOLONG);
 * 打开失败 (socket/设备) 回退全路径面保旧口径。 */
static int uk_se_rc_xget(int dirfd, const char *name,
                         const char *path, int is_link,
                         char *out, size_t cap, const char **be) {
    static const char *names[2] = {"security.selinux",
                                   "user.uk_selinux"};
    int fd, i;
    if (is_link) { /* phase20: 父 dirfd 短路径 l*xattr */
        char proc[512];
        if (dirfd >= 0 && name &&
            snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s",
                     dirfd, name) < (int)sizeof(proc))
            return uk_se_xget(proc, 1, 0, out, cap, be);
        return uk_se_xget(path, 1, 0, out, cap, be);
    }
    fd = dirfd >= 0 ? openat(dirfd, name,
                             O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
                    : open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return uk_se_xget(path, 0, 0, out, cap, be);
    for (i = 0; i < 2; i++) {
        ssize_t n = fgetxattr(fd, names[i], out, cap - 1);
        if (n >= 0) { out[n] = 0; *be = names[i];
                      close(fd); return 0; }
    }
    close(fd);
    return 4;
}
static int uk_se_rc_xset(int dirfd, const char *name,
                         const char *path, int is_link,
                         const char *ctx, const char **be) {
    static const char *names[2] = {"security.selinux",
                                   "user.uk_selinux"};
    int fd, i, e = 0;
    if (is_link) { /* phase20: 父 dirfd 短路径 l*xattr */
        char proc[512];
        if (dirfd >= 0 && name &&
            snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s",
                     dirfd, name) < (int)sizeof(proc))
            return uk_se_xset(proc, ctx, 1, 0, be);
        return uk_se_xset(path, ctx, 1, 0, be);
    }
    fd = dirfd >= 0 ? openat(dirfd, name,
                             O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
                    : open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return uk_se_xset(path, ctx, 0, 0, be);
    for (i = 0; i < 2; i++) {
        if (!fsetxattr(fd, names[i], ctx, strlen(ctx), 0)) {
            *be = names[i]; close(fd); return 0;
        }
        e = errno;
    }
    close(fd);
    errno = e;
    return e == ENOENT ? 4 : 3;
}
/* phase19: dirfd 相对遍历, path 为动态逻辑路径 (match/
 * exclude/打印同源, 无 8192/PATH_MAX 界); dirfd<0 为根
 * 全路径面, 子级以父 dirfd + d_name 相对打开。depth 界
 * 256 (旧 32), 每层持一 dirfd, 打开失败计 errors。 */
static void uk_se_restorecon_walk_at(const char *contexts,
                                     const char *path, int dirfd,
                                     const char *name,
                                     int recursive, int depth,
                                     uk_se_restore_stats *st) {
    struct stat sb; char mode, want[UK_SE_CTX_CAP], cur[UK_SE_CTX_CAP];
    const char *be = "-"; long stem = -1, entries = 0, bad = 0;
    if (uk_se_rc_excluded(path)) { st->excluded++; return; }
    if (depth > 256 ||
        (dirfd >= 0 ? fstatat(dirfd, name, &sb, AT_SYMLINK_NOFOLLOW)
                    : lstat(path, &sb))) { st->errors++; return; }
    mode = S_ISDIR(sb.st_mode) ? 'd' : S_ISLNK(sb.st_mode) ? 'l' :
           S_ISFIFO(sb.st_mode) ? 'p' : S_ISSOCK(sb.st_mode) ? 's' :
           S_ISCHR(sb.st_mode) ? 'c' : S_ISBLK(sb.st_mode) ? 'b' : '-';
    if (uk_se_matchpathcon(contexts, path, mode, want, sizeof(want),
                           &stem, &entries, &bad)) {
        st->nomatch++;
    } else if (!strcmp(want, "<<none>>")) {
        st->none++;
    } else if (!uk_se_rc_force &&
               !uk_se_rc_xget(dirfd, name, path, S_ISLNK(sb.st_mode),
                              cur, sizeof(cur), &be) &&
               !strcmp(cur, want)) {
        st->unchanged++;
    } else if (uk_se_rc_dry) {
        st->would_change++;
        printf("selinux_api op=restorecon path=%s context=%s "
               "dry_run=1 stem=%ld\n", path, want, stem);
    } else if (!uk_se_rc_xset(dirfd, name, path,
                              S_ISLNK(sb.st_mode), want, &be)) {
        st->changed++;
        printf("selinux_api op=restorecon path=%s context=%s "
               "backend=%s stem=%ld\n", path, want, be, stem);
    } else {
        st->errors++;
        printf("selinux_api op=restorecon path=%s context=%s "
               "error=label-failed errno=%d\n", path, want, errno);
    }
    if (recursive && S_ISDIR(sb.st_mode)) {
        int fd = dirfd >= 0 ? openat(dirfd, name,
                                     O_RDONLY | O_DIRECTORY |
                                     O_NOFOLLOW)
                            : open(path, O_RDONLY | O_DIRECTORY |
                                   O_NOFOLLOW);
        DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
        struct dirent *e;
        if (!d) { if (fd >= 0) close(fd); st->errors++; return; }
        while ((e = readdir(d))) {
            char *child; size_t plen, nlen;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                continue;
            plen = strlen(path); nlen = strlen(e->d_name);
            child = malloc(plen + 1 + nlen + 1);
            if (!child) { st->errors++; continue; }
            memcpy(child, path, plen);
            child[plen] = '/';
            memcpy(child + plen + 1, e->d_name, nlen + 1);
            uk_se_restorecon_walk_at(contexts, child, fd,
                                     e->d_name, recursive,
                                     depth + 1, st);
            free(child);
        }
        closedir(d);
    }
}
static void uk_se_restorecon_walk(const char *contexts, const char *path,
                                  int recursive, int depth,
                                  uk_se_restore_stats *st) {
    if (strlen(path) >= UK_SE_DEEP_PATH) { /* phase20 深根 */
        char *base = NULL; int pfd = uk_se_open_parent(path, &base);
        if (pfd < 0) { st->errors++; return; }
        uk_se_restorecon_walk_at(contexts, path, pfd, base,
                                 recursive, depth, st);
        close(pfd); free(base);
        return;
    }
    uk_se_restorecon_walk_at(contexts, path, -1, NULL,
                             recursive, depth, st);
}
/* phase5: property_contexts (prefix context [exact string|prefix],
 * 最长前缀胜, exact 只等值胜同长) + seapp_contexts (selector
 * 全中, 布尔缺省 false, minTargetSdkVersion 对 targetSdkVersion,
 * 多 selector 胜同数后胜, 模型口径非 AOSP 全序)。 */
static const char *uk_se_prop_types[] = {"string", "bool", "int",
    "uint", "double", "enum", NULL};
static int uk_se_matchpropertycon(const char *contexts, const char *prop,
                                  char *out, size_t cap, int *exact_out,
                                  char *type_out, size_t tcap,
                                  char *enum_out, size_t ecap,
                                  long *entries_out, long *bad_out) {
    FILE *f = uk_se_fopen(contexts, "r");
    char line[UK_SE_LINE_CAP], best[UK_SE_CTX_CAP] = "",
        best_type[16] = "string";
    char best_enum[UK_SE_LINE_CAP] = "";
    long entries = 0, bad = 0, best_score = -1; int best_exact = 0;
    if (!f) { if (entries_out) *entries_out = -1; return 4; }
    while (fgets(line, sizeof(line), f)) {
        if (uk_se_line_overlong(f, line)) { bad++; continue; }
        /* phase7: 逐 token 解析, enum 值表
         * exact enum v1 v2... / enum v1 v2... */
        char *tok[4096], *save = NULL, *t, *h = line;
        const char *prefix, *ctx, *ptype = "string";
        char enum_csv[UK_SE_LINE_CAP] = "";
        int nt = 0, exact = 0, hit, i; long score; uk_se_ctx c;
        while (*h == ' ' || *h == '\t') h++;
        if (!*h || *h == '#' || *h == '\n') continue;
        for (t = strtok_r(line, " \t\r\n", &save); t && nt < 4096;
             t = strtok_r(NULL, " \t\r\n", &save))
            tok[nt++] = t;
        if (t) { bad++; continue; }
        if (nt < 2) { bad++; continue; }
        prefix = tok[0]; ctx = tok[1];
        if (nt == 2) { }
        else if (nt == 3 && !strcmp(tok[2], "prefix")) { }
        else if (nt == 3 && uk_se_in(uk_se_prop_types, tok[2]))
            ptype = tok[2];
        else if (nt >= 4 && !strcmp(tok[2], "exact") &&
                 uk_se_in(uk_se_prop_types, tok[3])) {
            exact = 1; ptype = tok[3];
            if (strcmp(ptype, "enum") && nt != 4) {
                bad++; continue; }
            for (i = 4; i < nt; i++) {
                size_t cur = strlen(enum_csv);
                if (cur + strlen(tok[i]) + 2 > sizeof(enum_csv)) {
                    bad++; enum_csv[0] = 0; break; }
                snprintf(enum_csv + cur, sizeof(enum_csv) - cur,
                         "%s%s", cur ? "," : "", tok[i]);
            }
            if (nt > 4 && !enum_csv[0]) continue;
        }
        else if (nt >= 4 && !strcmp(tok[2], "enum")) {
            ptype = "enum";
            for (i = 3; i < nt; i++) {
                size_t cur = strlen(enum_csv);
                if (cur + strlen(tok[i]) + 2 > sizeof(enum_csv)) {
                    bad++; enum_csv[0] = 0; break; }
                snprintf(enum_csv + cur, sizeof(enum_csv) - cur,
                         "%s%s", cur ? "," : "", tok[i]);
            }
            if (!enum_csv[0]) continue;
        }
        else { bad++; continue; }
        if (uk_se_parse_ctx(ctx, &c)) { bad++; continue; }
        entries++;
        hit = exact ? !strcmp(prop, prefix)
                    : !strncmp(prop, prefix, strlen(prefix));
        score = (long)strlen(prefix) + (exact ? 10000 : 0);
        if (hit && score >= best_score) {
            best_score = score; best_exact = exact;
            snprintf(best, sizeof(best), "%s", ctx);
            snprintf(best_type, sizeof(best_type), "%s", ptype);
            snprintf(best_enum, sizeof(best_enum), "%s", enum_csv);
        }
    }
    fclose(f);
    if (entries_out) *entries_out = entries;
    if (bad_out) *bad_out = bad;
    if (best_score < 0) return 4;
    snprintf(out, cap, "%s", best);
    if (exact_out) *exact_out = best_exact;
    if (type_out) snprintf(type_out, tcap, "%s", best_type);
    if (enum_out) snprintf(enum_out, ecap, "%s", best_enum);
    return 0;
}
/* phase7: property 值按声明类型校验 (property service 口径
 * 模型: bool 接受集同 init ParseBool, int/uint 64 位 base0
 * 全串, double 有限全串, string <=92, enum 须在值表内,
 * enum 无值表不冒充通过)。只校验不拒绝打标/放行面。 */
static int uk_se_validate_property_value(const char *ptype,
                                         const char *value,
                                         const char *enum_csv) {
    char *end = NULL;
    if (!value) return 0;
    if (!strcmp(ptype, "string"))
        return strlen(value) <= 92;
    if (!strcmp(ptype, "bool")) {
        static const char *yes[] = {"1", "y", "yes", "on", "true",
                                    NULL};
        static const char *no[] = {"0", "n", "no", "off", "false",
                                   NULL};
        int i;
        for (i = 0; yes[i]; i++)
            if (!strcasecmp(value, yes[i])) return 1;
        for (i = 0; no[i]; i++)
            if (!strcasecmp(value, no[i])) return 1;
        return 0;
    }
    if (!strcmp(ptype, "int")) {
        if (!*value || *value == ' ' || *value == '\t') return 0;
        errno = 0;
        (void)strtoll(value, &end, 0);
        return errno != ERANGE && end && !*end && end != value;
    }
    if (!strcmp(ptype, "uint")) {
        if (!*value || *value == '-' || *value == ' ' ||
            *value == '\t') return 0;
        errno = 0;
        (void)strtoull(value, &end, 0);
        return errno != ERANGE && end && !*end && end != value;
    }
    if (!strcmp(ptype, "double")) {
        double v;
        if (!*value || *value == ' ' || *value == '\t') return 0;
        errno = 0;
        v = strtod(value, &end);
        return errno != ERANGE && end && !*end && end != value &&
               v - v == 0; /* nan/inf 拒 */
    }
    if (!strcmp(ptype, "enum")) {
        char buf[UK_SE_LINE_CAP], *save = NULL, *t;
        if (!enum_csv || !*enum_csv) return 0;
        snprintf(buf, sizeof(buf), "%s", enum_csv);
        for (t = strtok_r(buf, ",", &save); t;
             t = strtok_r(NULL, ",", &save))
            if (!strcmp(value, t)) return 1;
        return 0;
    }
    return 0;
}
/* phase6: seapp 官方优先级序 (与自有 root 模型
 * _seapp_precedence 同序, 小者先) + user/seinfo/name 尾 *
 * 通配大小写不敏感 + neverallow 跳过 + levelFrom 类别计算
 * (mcs_level 同口径, 无 uid 不编造)。 */
typedef struct {
    int sys_server, has_ephemeral, has_seinfo, has_priv;
    int from_runas, isolated_compute, sdk_next, sdk_audit;
    long user_spec, name_spec, min_sdk;
} uk_se_seapp_key;
static long uk_se_spec_len(const char *v) {
    long n = (long)strlen(v);
    if (n && v[n - 1] == '*') n--;
    return -n;
}
static int uk_se_seapp_key_cmp(const uk_se_seapp_key *a,
                               const uk_se_seapp_key *b) {
    /* 逐字段小者胜; user/name spec 缺省以大值占位 */
    long av[11], bv[11]; int i;
    av[0] = !a->sys_server;      bv[0] = !b->sys_server;
    av[1] = !a->has_ephemeral;   bv[1] = !b->has_ephemeral;
    av[2] = a->user_spec;        bv[2] = b->user_spec;
    av[3] = !a->has_seinfo;      bv[3] = !b->has_seinfo;
    av[4] = a->name_spec;        bv[4] = b->name_spec;
    av[5] = !a->has_priv;        bv[5] = !b->has_priv;
    av[6] = -a->min_sdk;         bv[6] = -b->min_sdk;
    av[7] = !a->from_runas;      bv[7] = !b->from_runas;
    av[8] = !a->isolated_compute; bv[8] = !b->isolated_compute;
    av[9] = !a->sdk_next;        bv[9] = !b->sdk_next;
    av[10] = !a->sdk_audit;      bv[10] = !b->sdk_audit;
    for (i = 0; i < 11; i++)
        if (av[i] != bv[i]) return av[i] < bv[i] ? -1 : 1;
    return 0;
}
static int uk_se_str_match(const char *pat, const char *val) {
    size_t n = strlen(pat);
    if (n && pat[n - 1] == '*')
        return !strncasecmp(pat, val, n - 1);
    return !strcasecmp(pat, val);
}
static const char *uk_se_query_get(int nq, char **query,
                                   const char *k) {
    int i;
    for (i = 0; i < nq; i++) {
        const char *eq = strchr(query[i], '=');
        if (eq && (size_t)(eq - query[i]) == strlen(k) &&
            !strncmp(query[i], k, strlen(k))) return eq + 1;
    }
    return NULL;
}
static void uk_se_mcs_level(long uid, const char *level_from,
                            char *out, size_t cap) {
    long user = uid / 100000, appid = uid % 100000, off;
    int cats[4], nc = 0, i; char *w = out;
    if (!level_from || !strcmp(level_from, "-") ||
        !strcmp(level_from, "none")) {
        snprintf(out, cap, "s0"); return; }
    if (!strcmp(level_from, "app") || !strcmp(level_from, "all")) {
        off = appid - 10000; if (off < 0) off = appid;
        cats[nc++] = (int)(off % 256);
        cats[nc++] = (int)(256 + (off / 256) % 256);
    }
    if (!strcmp(level_from, "user") || !strcmp(level_from, "all")) {
        cats[nc++] = (int)(512 + user % 256);
        cats[nc++] = (int)(768 + (user / 256) % 256);
    }
    w += snprintf(w, cap - (size_t)(w - out), "s0:");
    for (i = 0; i < nc; i++)
        w += snprintf(w, cap - (size_t)(w - out), "%sc%d",
                      i ? "," : "", cats[i]);
}
static int uk_se_matchseappcon(const char *contexts, int nq, char **query,
                               char *domain, size_t dcap,
                               char *type, size_t tcap,
                               char *level_from, size_t lcap,
                               char *level, size_t levcap,
                               long *sel_out, long *entries_out,
                               long *bad_out) {
    static const char *def_false[] = {"isSystemServer", "fromRunAs",
        "isIsolatedComputeApp", "isSdkSandboxNext",
        "isSdkSandboxAudit", NULL};
    FILE *f = uk_se_fopen(contexts, "r");
    char line[UK_SE_LINE_CAP];
    long entries = 0, bad = 0, best_sels = -1;
    uk_se_seapp_key best_key; int have_best = 0;
    if (!f) { if (entries_out) *entries_out = -1; return 4; }
    domain[0] = type[0] = level_from[0] = level[0] = 0;
    memset(&best_key, 0, sizeof(best_key));
    while (fgets(line, sizeof(line), f)) {
        char *save = NULL, *tok, *h = line;
        char *seen[2048]; int nseen = 0;
        if (uk_se_line_overlong(f, line)) { bad++; continue; }
        char dom[UK_SE_TYPE_CAP] = "", typ[UK_SE_TYPE_CAP] = "", lf[64] = "", lev[UK_SE_LEVEL_CAP] = "";
        long sels = 0; int ok = 1, hit = 1, i;
        uk_se_seapp_key key;
        memset(&key, 0, sizeof(key));
        key.user_spec = key.name_spec = 1000000;
        while (*h == ' ' || *h == '\t') h++;
        if (!*h || *h == '#' || *h == '\n' ||
            !strncasecmp(h, "neverallow", 10)) continue;
        for (tok = strtok_r(line, " \t\r\n", &save); tok;
             tok = strtok_r(NULL, " \t\r\n", &save)) {
            char *eq = strchr(tok, '=');
            const char *k, *v, *qv;
            if (!eq || eq == tok || !eq[1]) { ok = 0; break; }
            *eq = 0; k = tok; v = eq + 1;
            /* phase17: 重复 key 计 bad 同模型 (旧面静默覆盖) */
            for (i = 0; i < nseen; i++)
                if (!strcmp(seen[i], k)) { ok = 0; break; }
            if (!ok || nseen >= 2048) { ok = 0; break; }
            seen[nseen++] = (char *)k;
            if (!strcmp(k, "domain")) {
                if (strlen(v) >= sizeof(dom)) { ok = 0; break; }
                snprintf(dom, sizeof(dom), "%s", v);
            } else if (!strcmp(k, "type")) {
                if (strlen(v) >= sizeof(typ)) { ok = 0; break; }
                snprintf(typ, sizeof(typ), "%s", v);
            }
            else if (!strcmp(k, "levelFrom")) {
                /* phase17: 超 63 计 bad 不静默截断同模型 */
                if (strlen(v) >= sizeof(lf)) { ok = 0; break; }
                snprintf(lf, sizeof(lf), "%s", v);
            }
            else if (!strcmp(k, "level")) {
                if (strlen(v) >= sizeof(lev)) { ok = 0; break; }
                snprintf(lev, sizeof(lev), "%s", v);
            }
            else {
                sels++;
                qv = uk_se_query_get(nq, query, k);
                if (!strcmp(k, "isSystemServer"))
                    key.sys_server = !strcmp(v, "true");
                else if (!strcmp(k, "isEphemeralApp"))
                    key.has_ephemeral = 1;
                else if (!strcmp(k, "user"))
                    key.user_spec = uk_se_spec_len(v);
                else if (!strcmp(k, "seinfo")) key.has_seinfo = 1;
                else if (!strcmp(k, "name"))
                    key.name_spec = uk_se_spec_len(v);
                else if (!strcmp(k, "isPrivApp")) key.has_priv = 1;
                else if (!strcmp(k, "minTargetSdkVersion"))
                    key.min_sdk = atol(v);
                else if (!strcmp(k, "fromRunAs"))
                    key.from_runas = !strcmp(v, "true");
                else if (!strcmp(k, "isIsolatedComputeApp"))
                    key.isolated_compute = !strcmp(v, "true");
                else if (!strcmp(k, "isSdkSandboxNext"))
                    key.sdk_next = !strcmp(v, "true");
                else if (!strcmp(k, "isSdkSandboxAudit"))
                    key.sdk_audit = !strcmp(v, "true");
                if (!strcmp(k, "minTargetSdkVersion")) {
                    const char *sdk =
                        uk_se_query_get(nq, query, "targetSdkVersion");
                    if ((sdk ? atol(sdk) : 0) < atol(v)) hit = 0;
                } else if (!strcmp(v, "true") || !strcmp(v, "false")) {
                    if (strcmp(qv ? qv : "false", v)) hit = 0;
                } else if (!strcmp(k, "user") ||
                           !strcmp(k, "seinfo") ||
                           !strcmp(k, "name")) {
                    if (!uk_se_str_match(v, qv ? qv : "")) hit = 0;
                } else if (!qv || strcmp(qv, v)) hit = 0;
            }
        }
        if (!ok || !dom[0]) { bad++; continue; }
        entries++;
        /* 有默认 false 的布尔未指定只匹 false (root 同口径) */
        for (i = 0; def_false[i]; i++) {
            const char *qv = uk_se_query_get(nq, query, def_false[i]);
            int specified =
                !strcmp(def_false[i], "isSystemServer") ? key.sys_server :
                !strcmp(def_false[i], "fromRunAs") ? key.from_runas :
                !strcmp(def_false[i], "isIsolatedComputeApp")
                    ? key.isolated_compute :
                !strcmp(def_false[i], "isSdkSandboxNext")
                    ? key.sdk_next : key.sdk_audit;
            /* 指定 false 与未指定同形: 仅 query true 时须真指定,
             * 上面 selector 匹配已核指定值, 此处补未指定面 */
            if (qv && !strcmp(qv, "true") && !specified) hit = 0;
        }
        if (hit && (!have_best ||
                    uk_se_seapp_key_cmp(&key, &best_key) < 0)) {
            have_best = 1; best_key = key; best_sels = sels;
            snprintf(domain, dcap, "%s", dom);
            snprintf(type, tcap, "%s", typ[0] ? typ : "-");
            snprintf(level_from, lcap, "%s", lf[0] ? lf : "-");
            snprintf(level, levcap, "%s", lev[0] ? lev : "-");
        }
    }
    fclose(f);
    if (entries_out) *entries_out = entries;
    if (bad_out) *bad_out = bad;
    if (sel_out) *sel_out = have_best ? best_sels : -1;
    if (!have_best) return 4;
    if (!strcmp(level, "-")) {
        const char *uid = uk_se_query_get(nq, query, "uid");
        if (uid) uk_se_mcs_level(atol(uid), level_from, level, levcap);
    }
    return 0;
}
/* phase10: default_contexts 有序列表/缺省 context
 * (libselinux get_default_context/get_ordered_context_list 形,
 * 模型口径): 行形 SEUSER RANGE ROLE:TYPE[:LEVEL]..., 首个为
 * 缺省; LEVEL 入参严格形态且须在行 RANGE 内 (phase11 起
 * MLS 类别支配全核), 替换返回 level。坏行
 * 计 bad 跳过, 缺文件/无此 seuser rc4, level 越界 rc3。 */
/* phase11: MLS 类别支配 (销 phase10 类别支配不核边界):
 * 单侧 level 解析 sens + 类别区间表 (cN/cN.cM), 支配 =
 * sens 不低于且类别集包含。入参须先过 uk_se_level_ok。 */
typedef struct { long sens, lo[512], hi[512]; int n; } uk_se_side;
static void uk_se_level_side(const char *v, int high, uk_se_side *s) {
    const char *p = v, *dash = strchr(v, '-');
    memset(s, 0, sizeof(*s));
    if (high && dash) p = dash + 1;
    s->sens = atol(p + 1);
    p = strchr(p, ':');
    if (!p || (dash && !high && p > dash)) return;
    if (dash && high && p < dash) return;
    p++;
    while (*p == 'c' && s->n < 512) {
        char *end;
        s->lo[s->n] = strtol(p + 1, &end, 10);
        s->hi[s->n] = s->lo[s->n];
        p = end;
        if (*p == '.' && p[1] == 'c') {
            s->hi[s->n] = strtol(p + 2, &end, 10);
            p = end;
        }
        s->n++;
        if (*p != ',') break;
        p++;
    }
}
static int uk_se_side_dominates(const uk_se_side *a,
                                const uk_se_side *b) {
    int i;
    if (a->sens < b->sens) return 0;
    for (i = 0; i < b->n; i++)
        if (!uk_se_cat_union_covers(a->lo, a->hi, a->n,
                                    b->lo[i], b->hi[i]))
            return 0;
    return 1;
}
static int uk_se_level_in_range(const char *level, const char *rng) {
    uk_se_side ll, lh, rl, rh;
    uk_se_level_side(level, 0, &ll);
    uk_se_level_side(level, 1, &lh);
    uk_se_level_side(rng, 0, &rl);
    uk_se_level_side(rng, 1, &rh);
    return uk_se_side_dominates(&ll, &rl) &&
           uk_se_side_dominates(&rh, &lh);
}
/* phase11: seusers 登录映射 (libselinux getseuserbyname 形,
 * 模型口径): 行形 linux_user:seuser:range (range 类别冒号
 * 归 range 段), 精确用户首命中优先, 否则 __default__;
 * LEVEL 入参须在命中 range 内 (MLS 类别支配) 否则 rc3;
 * 缺文件/无命中 rc4, 坏 LEVEL rc2。坏行计 bad 跳过。
 * phase12: %group 成员面销 phase11 边界: 成员来源显式
 * --groups g1,g2 (调用方组表, 不读宿主 /etc/group 不虚构),
 * 优先级 精确用户 > 组 (按 --groups 序, 同组首行) >
 * __default__; 无 --groups 时 %group 仍只计 entries。
 * 坏组名/空表/超 64 组 rc2。matched=group 带 group 名。 */
static int uk_se_seusers(const char *path, const char *user,
                         const char *level, const char *groups_csv,
                         char *seuser_out, size_t scap,
                         char *range_out, size_t rcap,
                         char *matched_out, size_t mcap,
                         char *group_out, size_t gcap,
                         long *entries_out, long *bad_out) {
    FILE *f;
    char line[UK_SE_LINE_CAP], exact_s[UK_SE_USER_CAP] = "",
        exact_r[UK_SE_LEVEL_CAP] = "";
    char def_s[UK_SE_USER_CAP] = "", def_r[UK_SE_LEVEL_CAP] = "";
    char groups[64][UK_SE_USER_CAP], grp_s[64][UK_SE_USER_CAP],
        grp_r[64][UK_SE_LEVEL_CAP];
    int ngroups = 0, i;
    long entries = 0, bad = 0;
    memset(grp_s, 0, sizeof(grp_s));
    if (group_out && gcap) snprintf(group_out, gcap, "-");
    if (groups_csv) {
        const char *p = groups_csv;
        if (!*p) return 2;
        for (;;) {
            const char *comma = strchr(p, ',');
            size_t n = comma ? (size_t)(comma - p) : strlen(p);
            if (!n || n >= sizeof(groups[0]) || ngroups >= 64)
                return 2;
            memcpy(groups[ngroups], p, n);
            groups[ngroups][n] = 0;
            if (!uk_se_component_ok(groups[ngroups])) return 2;
            ngroups++;
            if (!comma) break;
            p = comma + 1;
        }
    }
    f = uk_se_fopen(path, "r");
    if (!f) { if (entries_out) *entries_out = -1; return 4; }
    if (level && !uk_se_level_ok(level)) { fclose(f); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *h = line, *c1, *c2, *name, *seuser, *rng;
        if (uk_se_line_overlong(f, line)) { bad++; continue; }
        size_t n;
        while (*h == ' ' || *h == '\t') h++;
        if (!*h || *h == '#' || *h == '\n') continue;
        n = strlen(h);
        while (n && (h[n-1] == '\n' || h[n-1] == '\r' ||
                     h[n-1] == ' ' || h[n-1] == '\t'))
            h[--n] = 0;
        c1 = strchr(h, ':');
        c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        if (!c1 || !c2) { bad++; continue; }
        *c1 = 0; *c2 = 0;
        name = h; seuser = c1 + 1; rng = c2 + 1;
        if (!uk_se_component_ok(seuser) ||
            !uk_se_level_ok(rng) ||
            strlen(seuser) >= sizeof(exact_s) ||
            strlen(rng) >= sizeof(exact_r) ||
            !(uk_se_component_ok(name) ||
              (name[0] == '%' && uk_se_component_ok(name + 1)))) {
            bad++; continue;
        }
        entries++;
        if (!strcmp(name, user) && !exact_s[0]) {
            strcpy(exact_s, seuser); strcpy(exact_r, rng);
        } else if (name[0] == '%') {
            for (i = 0; i < ngroups; i++)
                if (!strcmp(name + 1, groups[i]) && !grp_s[i][0]) {
                    strcpy(grp_s[i], seuser);
                    strcpy(grp_r[i], rng);
                }
        } else if (!strcmp(name, "__default__") && !def_s[0]) {
            strcpy(def_s, seuser); strcpy(def_r, rng);
        }
    }
    fclose(f);
    if (entries_out) *entries_out = entries;
    if (bad_out) *bad_out = bad;
    if (exact_s[0]) {
        snprintf(seuser_out, scap, "%s", exact_s);
        snprintf(range_out, rcap, "%s", exact_r);
        snprintf(matched_out, mcap, "user");
    } else {
        int hit = -1;
        for (i = 0; i < ngroups; i++)
            if (grp_s[i][0]) { hit = i; break; }
        if (hit >= 0) {
            snprintf(seuser_out, scap, "%s", grp_s[hit]);
            snprintf(range_out, rcap, "%s", grp_r[hit]);
            snprintf(matched_out, mcap, "group");
            if (group_out && gcap)
                snprintf(group_out, gcap, "%s", groups[hit]);
        } else if (def_s[0]) {
            snprintf(seuser_out, scap, "%s", def_s);
            snprintf(range_out, rcap, "%s", def_r);
            snprintf(matched_out, mcap, "default");
        } else return 4;
    }
    if (level && !uk_se_level_in_range(level, range_out)) return 3;
    return 0;
}
static int uk_se_default_contexts(const char *path, const char *seuser,
                                  const char *level,
                                  char *out, size_t cap, long *count_out,
                                  long *entries_out, long *bad_out) {
    FILE *f = uk_se_fopen(path, "r");
    char line[UK_SE_LINE_CAP];
    static char list[524288]; list[0] = 0;
    long entries = 0, bad = 0, count = 0;
    int found = 0, level_bad = 0;
    if (!f) { if (entries_out) *entries_out = -1; return 4; }
    if (level && !uk_se_level_ok(level)) { fclose(f); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *tok[4096], *save = NULL, *t, *h = line;
        int nt = 0, i, line_bad = 0;
        if (uk_se_line_overlong(f, line)) { bad++; continue; }
        while (*h == ' ' || *h == '\t') h++;
        if (!*h || *h == '#' || *h == '\n') continue;
        for (t = strtok_r(line, " \t\r\n", &save); t && nt < 4096;
             t = strtok_r(NULL, " \t\r\n", &save))
            tok[nt++] = t;
        if (t || nt < 3 || !uk_se_component_ok(tok[0]) ||
            !uk_se_level_ok(tok[1])) { bad++; continue; }
        for (i = 2; i < nt; i++) {
            char full[UK_SE_CTX_CAP]; uk_se_ctx c;
            snprintf(full, sizeof(full), "%s:%s", tok[0], tok[i]);
            if (!uk_se_ctx_strict_ok(full) ||
                uk_se_parse_ctx(full, &c)) line_bad = 1;
        }
        if (line_bad) { bad++; continue; }
        entries++;
        if (found || strcmp(tok[0], seuser)) continue;
        if (level && !uk_se_level_in_range(level, tok[1])) {
            level_bad = 1; continue;
        }
        found = 1;
        for (i = 2; i < nt; i++) {
            char full[UK_SE_CTX_CAP], with_level[UK_SE_CTX_CAP]; uk_se_ctx c;
            size_t cur;
            snprintf(full, sizeof(full), "%s:%s", tok[0], tok[i]);
            uk_se_parse_ctx(full, &c);
            snprintf(with_level, sizeof(with_level), "%s:%s:%s:%s",
                     c.user, c.role, c.type, level ? level : c.level);
            cur = strlen(list);
            snprintf(list + cur, sizeof(list) - cur, "%s%s",
                     cur ? ";" : "", with_level);
            count++;
        }
        /* 首个命中行即有序列表 (libselinux 同形), 余行只计数 */
    }
    fclose(f);
    if (entries_out) *entries_out = entries;
    if (bad_out) *bad_out = bad;
    if (count_out) *count_out = count;
    if (!found) return level_bad ? 3 : 4;
    snprintf(out, cap, "%s", list);
    return 0;
}
/* phase2: 真 UKP 策略同源面 (uk_selinux_api_policy.inc, 策略
 * 机制定义后 include) 前置声明。 */
static int uk_selinux_api_policy_cli(int argc, char **argv);
static int uk_selinux_api_cli(int argc, char **argv) {
    const char *op = argc > 0 ? argv[0] : "";
    if (!strcmp(op, "policy-info") || !strcmp(op, "check-policy") ||
        !strcmp(op, "request-policy") || !strcmp(op, "execute-policy") ||
        !strcmp(op, "read-policy") || !strcmp(op, "write-policy") ||
        !strcmp(op, "delete-policy") ||
        !strcmp(op, "check-access-policy") ||
        !strcmp(op, "check-context-policy") ||
        !strcmp(op, "compute-create-policy") ||
        !strcmp(op, "compute-member-policy") ||
        !strcmp(op, "compute-relabel-policy"))
        return uk_selinux_api_policy_cli(argc, argv);
    char aid[32], con[UK_SE_CTX_CAP], buf[8192]; const char *be = "-";
    uk_se_request req; int rc;
    if (!strcmp(op, "getcon") || !strcmp(op, "identity")) {
        long uid = argc > 1 ? atol(argv[1]) : 0;
        if (uk_se_identity(uid, aid, sizeof(aid), con, sizeof(con)))
            return 2;
        printf("selinux_api op=%s uid=%ld aid=%s context=%s "
               "host_root=no\n", op, uid, aid, con); return 0; }
    if (!strcmp(op, "getpidcon")) {
        /* phase3: 真 /proc 面销 uid 入参模型。pid 须真存在
         * (rc4), uid 缺省取 /proc/<pid>/status 真 Uid,
         * attr/current 为 SELinux 形才作 context 来源;
         * AppArmor 等非 SELinux 形 (如 unconfined) 如实
         * 标注 source 并回落 uid 身份, 不伪造。显式 UID
         * 入参保留兼容 (source=uid-arg)。 */
        long pid = argc > 1 ? atol(argv[1]) : 1;
        long uid = -1; char path[128], attr[256] = "";
        const char *source = "uid-identity-fallback";
        FILE *f;
        if (pid <= 0) return 2;
        snprintf(path, sizeof(path), "/proc/%ld/status", pid);
        f = fopen(path, "r");
        if (!f) { printf("selinux_api op=getpidcon pid=%ld "
                         "context=absent\n", pid); return 4; }
        while (fgets(buf, sizeof(buf), f))
            if (!strncmp(buf, "Uid:", 4)) {
                uid = atol(buf + 4); break; }
        fclose(f);
        if (argc > 2) { uid = atol(argv[2]); source = "uid-arg"; }
        if (uid < 0 || uk_se_identity(uid, aid, sizeof(aid), con,
                                       sizeof(con))) return 2;
        snprintf(path, sizeof(path), "/proc/%ld/attr/current", pid);
        f = fopen(path, "r");
        if (f) { size_t n = fread(attr, 1, sizeof(attr) - 1, f);
            fclose(f); attr[n] = 0;
            while (n && (attr[n-1] == '\n' || attr[n-1] == '\0'))
                attr[--n] = 0; }
        { uk_se_ctx ac;
          if (attr[0] && !uk_se_parse_ctx(attr, &ac)) {
              snprintf(con, sizeof(con), "%s", attr);
              source = "proc-attr-current";
          } else if (attr[0] && argc <= 2)
              source = "proc-attr-non-selinux+uid-identity"; }
        printf("selinux_api op=getpidcon pid=%ld uid=%ld aid=%s "
               "context=%s source=%s host_attr=%s\n", pid, uid, aid,
               con, source, attr[0] ? attr : "absent");
        return 0; }
    if (!strcmp(op, "check-context")) {
        /* security_check_context 模型形: phase10 严格形态
         * (组件+MLS level, 与 context-set/set*con 同口径),
         * 坏组件/坏 level 不再松解析假 valid。策略内校验
         * 走 check-context-policy 面。 */
        if (argc < 2 || !uk_se_ctx_strict_ok(argv[1])) return 2;
        printf("selinux_api op=check-context context=%s valid=1 "
               "source=model-shape-strict\n", argv[1]); return 0; }
    if (!strcmp(op, "getattrcon")) {
        /* getexeccon/getfscreatecon 等真 /proc/self/attr 读面 */
        static const char *leaves[] = {"current", "exec", "fscreate",
            "sockcreate", "keycreate", "prev", NULL};
        char path[128]; FILE *f; size_t n; int i, ok = 0;
        if (argc < 2) return 2;
        for (i = 0; leaves[i]; i++)
            if (!strcmp(argv[1], leaves[i])) ok = 1;
        if (!ok) return 2;
        snprintf(path, sizeof(path), "/proc/self/attr/%s", argv[1]);
        f = fopen(path, "r"); if (!f) return 4;
        n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f);
        buf[n] = 0;
        while (n && (buf[n-1] == '\n' || buf[n-1] == '\0'))
            buf[--n] = 0;
        printf("selinux_api op=getattrcon leaf=%s context=%s "
               "source=proc-self-attr\n", argv[1],
               buf[0] ? buf : "absent");
        return 0; }
    if (!strcmp(op, "check") || !strcmp(op, "request")) {
        if (argc < 5) return 2;
        rc = uk_se_check_access(argv[1], argv[2], argv[3], argv[4], &req);
        if (rc) { fprintf(stderr, "ukernel: selinux_api bad "
                          "context/class/perm\n"); return rc; }
        uk_se_print_req(&req, op); return 0; }
    if (!strcmp(op, "execute")) { /* 执行/transition 请求 */
        if (argc < 3) return 2;
        rc = uk_se_check_access(argv[1], argv[2], "file", "execute", &req);
        if (rc) return rc;
        uk_se_print_req(&req, "execute");
        rc = uk_se_check_access(argv[1], argv[2], "process",
                                "transition", &req);
        uk_se_print_req(&req, "transition"); return 0; }
    if (!strcmp(op, "getfilecon")) {
        if (argc < 2) return 2;
        rc = uk_se_getfilecon(argv[1], buf, sizeof(buf), &be);
        if (rc) { printf("selinux_api op=getfilecon path=%s "
                         "context=absent\n", argv[1]); return rc; }
        printf("selinux_api op=getfilecon path=%s context=%s "
               "backend=%s\n", argv[1], buf, be); return 0; }
    if (!strcmp(op, "setfilecon")) {
        if (argc < 3) return 2;
        rc = uk_se_setfilecon(argv[1], argv[2], &be);
        printf("selinux_api op=setfilecon path=%s context=%s "
               "backend=%s rc=%d\n", argv[1], argv[2], be, rc);
        return rc; }
    if (!strcmp(op, "delfilecon")) {
        if (argc < 2) return 2;
        rc = uk_se_delfilecon(argv[1]);
        printf("selinux_api op=delfilecon path=%s rc=%d\n", argv[1], rc);
        return rc; }
    if (!strcmp(op, "read") || !strcmp(op, "write") ||
        !strcmp(op, "delete")) { /* 删/读/写真跑, 门只放行 */
        const char *scon, *path, *perm; FILE *f; size_t n;
        if (argc < 3) return 2;
        scon = argv[1]; path = argv[2];
        perm = !strcmp(op, "read") ? "read" :
               !strcmp(op, "write") ? "write" : "unlink";
        if (uk_se_getfilecon(path, buf, sizeof(buf), &be))
            strcpy(buf, "u:object_r:app_data_file:s0");
        rc = uk_se_check_access(scon, buf, "file", perm, &req);
        if (rc) return rc;
        uk_se_print_req(&req, op);
        if (strlen(path) >= UK_SE_DEEP_PATH) { /* phase20 */
            char *base = NULL; int pfd, fd;
            pfd = uk_se_open_parent(path, &base);
            if (pfd < 0) return 4;
            if (!strcmp(op, "delete")) {
                int r = unlinkat(pfd, base, 0);
                close(pfd); free(base);
                if (r) return 4;
                printf("selinux_api op=delete path=%s deleted=1\n",
                       path);
                return 0; }
            fd = openat(pfd, base,
                        !strcmp(op, "write") ?
                        O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY,
                        0666);
            close(pfd); free(base);
            if (fd < 0) return 4;
            f = fdopen(fd, !strcmp(op, "write") ? "w" : "r");
            if (!f) { close(fd); return 4; }
            if (!strcmp(op, "write")) {
                fputs(argc > 3 ? argv[3] : "", f); fclose(f);
                printf("selinux_api op=write path=%s bytes=%zu\n",
                       path, strlen(argc > 3 ? argv[3] : ""));
                return 0; }
            n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f);
            buf[n] = 0;
            printf("selinux_api op=read path=%s data=%s\n", path, buf);
            return 0; }
        if (!strcmp(op, "write")) {
            f = fopen(path, "w"); if (!f) return 4;
            fputs(argc > 3 ? argv[3] : "", f); fclose(f);
            printf("selinux_api op=write path=%s bytes=%zu\n", path,
                   strlen(argc > 3 ? argv[3] : "")); return 0; }
        if (!strcmp(op, "read")) {
            f = fopen(path, "r"); if (!f) return 4;
            n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f);
            buf[n] = 0;
            printf("selinux_api op=read path=%s data=%s\n", path, buf);
            return 0; }
        if (unlink(path)) return 4;
        printf("selinux_api op=delete path=%s deleted=1\n", path);
        return 0; }
    if (!strcmp(op, "matchpathcon")) {
        /* matchpathcon CONTEXTS PATH [MODE d|l|p|s|c|b|-] */
        long stem = -1, entries = 0, bad = 0;
        if (argc < 3) return 2;
        rc = uk_se_matchpathcon(argv[1], argv[2],
                                argc > 3 ? argv[3][0] : 0,
                                buf, sizeof(buf), &stem, &entries, &bad);
        if (rc) { printf("selinux_api op=matchpathcon path=%s "
                         "context=absent entries=%ld bad=%ld\n",
                         argv[2], entries, bad); return rc; }
        printf("selinux_api op=matchpathcon path=%s context=%s "
               "stem=%ld entries=%ld bad=%ld\n",
               argv[2], buf, stem, entries, bad);
        return 0; }
    if (!strcmp(op, "restorecon") ||
        !strcmp(op, "restorecon-recursive")) {
        /* restorecon[-recursive] CONTEXTS PATH [--dry-run]
         * [--force] [--exclude PREFIX]...: 真打标, 内容不动 */
        uk_se_restore_stats st; struct stat sb; int i;
        if (argc < 3) return 2;
        uk_se_rc_dry = uk_se_rc_force = uk_se_rc_nexcl = 0;
        for (i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--dry-run")) uk_se_rc_dry = 1;
            else if (!strcmp(argv[i], "--force")) uk_se_rc_force = 1;
            else if (!strcmp(argv[i], "--exclude") && i + 1 < argc &&
                     uk_se_rc_nexcl < 32) {
                if (uk_se_expand_exclude(argv[++i],
                        uk_se_rc_excl_store[uk_se_rc_nexcl],
                        sizeof(uk_se_rc_excl_store[0]))) {
                    printf("selinux_api op=restorecon "
                           "exclude=bad-env\n");
                    return 2; }
                uk_se_rc_excl[uk_se_rc_nexcl] =
                    uk_se_rc_excl_store[uk_se_rc_nexcl];
                uk_se_rc_nexcl++;
            }
            else if (!strcmp(argv[i], "--exclude-file") &&
                     i + 1 < argc) {
                rc = uk_se_rc_load_exclude_file(argv[++i]);
                if (rc) { printf("selinux_api op=restorecon "
                                 "exclude_file=%s\n",
                                 rc == 2 ? "bad-env" : "absent");
                          return rc; }
            }
            else return 2;
        }
        if (uk_se_stat_path(argv[1], &sb)) {
            printf("selinux_api op=restorecon contexts=absent\n");
            return 4; }
        memset(&st, 0, sizeof(st));
        uk_se_restorecon_walk(argv[1], argv[2],
                              !strcmp(op, "restorecon-recursive"),
                              0, &st);
        printf("selinux_api op=restorecon path=%s changed=%ld "
               "unchanged=%ld nomatch=%ld none=%ld errors=%ld "
               "would_change=%ld excluded=%ld dry_run=%d force=%d\n",
               argv[2], st.changed, st.unchanged, st.nomatch,
               st.none, st.errors, st.would_change, st.excluded,
               uk_se_rc_dry, uk_se_rc_force);
        return st.errors ? 3 : 0; }
    if (!strcmp(op, "matchpropertycon")) {
        /* matchpropertycon CONTEXTS PROP [VALUE]: 带 VALUE 时
         * 按声明类型校验, 不符 rc3 (context 照报)。 */
        long entries = 0, bad = 0; int exact = 0, valid = -1;
        char ptype[16], enum_csv[UK_SE_LINE_CAP];
        if (argc < 3) return 2;
        rc = uk_se_matchpropertycon(argv[1], argv[2], buf, sizeof(buf),
                                    &exact, ptype, sizeof(ptype),
                                    enum_csv, sizeof(enum_csv),
                                    &entries, &bad);
        if (rc) { printf("selinux_api op=matchpropertycon prop=%s "
                         "context=absent entries=%ld bad=%ld\n",
                         argv[2], entries, bad); return rc; }
        if (argc > 3)
            valid = uk_se_validate_property_value(ptype, argv[3],
                                                  enum_csv);
        printf("selinux_api op=matchpropertycon prop=%s context=%s "
               "exact=%d type=%s entries=%ld bad=%ld "
               "enum_values=%s value_valid=%d\n",
               argv[2], buf, exact, ptype, entries, bad,
               enum_csv[0] ? enum_csv : "-", valid);
        return valid == 0 ? 3 : 0; }
    if (!strcmp(op, "matchseappcon")) {
        char dom[UK_SE_TYPE_CAP], typ[UK_SE_TYPE_CAP], lf[64], lev[UK_SE_LEVEL_CAP];
        long sels = -1, entries = 0, bad = 0;
        if (argc < 2) return 2;
        rc = uk_se_matchseappcon(argv[1], argc - 2, argv + 2,
                                 dom, sizeof(dom), typ, sizeof(typ),
                                 lf, sizeof(lf), lev, sizeof(lev),
                                 &sels, &entries, &bad);
        if (rc) { printf("selinux_api op=matchseappcon "
                         "domain=absent entries=%ld bad=%ld\n",
                         entries, bad); return rc; }
        printf("selinux_api op=matchseappcon domain=%s type=%s "
               "levelFrom=%s level=%s selectors=%ld entries=%ld "
               "bad=%ld\n",
               dom, typ, lf, lev, sels, entries, bad);
        return 0; }
    if (!strcmp(op, "fgetfilecon") || !strcmp(op, "lgetfilecon")) {
        if (argc < 2) return 2;
        rc = uk_se_xget(argv[1], op[0] == 'l', op[0] == 'f',
                        buf, sizeof(buf), &be);
        if (rc) { printf("selinux_api op=%s path=%s context=absent\n",
                         op, argv[1]); return rc; }
        printf("selinux_api op=%s path=%s context=%s backend=%s\n",
               op, argv[1], buf, be); return 0; }
    if (!strcmp(op, "fsetfilecon") || !strcmp(op, "lsetfilecon")) {
        if (argc < 3) return 2;
        rc = uk_se_xset(argv[1], argv[2], op[0] == 'l', op[0] == 'f',
                        &be);
        printf("selinux_api op=%s path=%s context=%s backend=%s "
               "rc=%d errno=%d\n", op, argv[1], argv[2], be, rc,
               rc ? errno : 0);
        return rc; }
    if (!strcmp(op, "context-set")) {
        /* phase9: context_* 组件 set 形: context-set CTX
         * user|role|type|level|range VALUE, 形态校验 rc2。 */
        uk_se_ctx c; const char *field;
        if (argc < 4 || uk_se_parse_ctx(argv[1], &c)) return 2;
        field = !strcmp(argv[2], "range") ? "level" : argv[2];
        if (!strcmp(field, "level")) {
            if (!uk_se_level_ok(argv[3]) ||
                strlen(argv[3]) >= sizeof(c.level)) return 2;
            strcpy(c.level, argv[3]);
        } else if (!strcmp(field, "user") ||
                   !strcmp(field, "role") ||
                   !strcmp(field, "type")) {
            char *dst = !strcmp(field, "user") ? c.user :
                        !strcmp(field, "role") ? c.role : c.type;
            size_t cap = !strcmp(field, "type") ? sizeof(c.type) :
                         !strcmp(field, "role") ? sizeof(c.role)
                                                : sizeof(c.user);
            if (!uk_se_component_ok_cap(argv[3], cap)) return 2;
            strcpy(dst, argv[3]);
        } else return 2;
        printf("selinux_api op=context-set context=%s:%s:%s:%s "
               "field=%s value=%s source=context-component\n",
               c.user, c.role, c.type, c.level, argv[2], argv[3]);
        return 0; }
    if (!strcmp(op, "context-get")) {
        /* phase10: context_user/role/type/level/range get 形,
         * 严格形态校验同 context-set。 */
        uk_se_ctx c; const char *val;
        if (argc < 3 || !uk_se_ctx_strict_ok(argv[1]) ||
            uk_se_parse_ctx(argv[1], &c)) return 2;
        val = !strcmp(argv[2], "user") ? c.user :
              !strcmp(argv[2], "role") ? c.role :
              !strcmp(argv[2], "type") ? c.type :
              (!strcmp(argv[2], "level") ||
               !strcmp(argv[2], "range")) ? c.level : NULL;
        if (!val) return 2;
        printf("selinux_api op=context-get context=%s field=%s "
               "value=%s source=context-component\n",
               argv[1], argv[2], val);
        return 0; }
    if (!strcmp(op, "get-default-context") ||
        !strcmp(op, "get-ordered-contexts")) {
        /* phase10: default_contexts 面 (见 uk_se_default_contexts) */
        static char list[524288]; long count = 0, entries = 0, bad = 0;
        char *comma;
        if (argc < 3) return 2;
        rc = uk_se_default_contexts(argv[1], argv[2],
                                    argc > 3 ? argv[3] : NULL,
                                    list, sizeof(list), &count,
                                    &entries, &bad);
        if (rc) { printf("selinux_api op=%s seuser=%s "
                         "context=absent entries=%ld bad=%ld\n",
                         op, argv[2], entries, bad); return rc; }
        if (!strcmp(op, "get-ordered-contexts")) {
            printf("selinux_api op=%s seuser=%s count=%ld "
                   "contexts=%s entries=%ld bad=%ld\n",
                   op, argv[2], count, list, entries, bad);
        } else {
            comma = strchr(list, ';');
            if (comma) *comma = 0;
            printf("selinux_api op=%s seuser=%s context=%s "
                   "count=%ld entries=%ld bad=%ld\n",
                   op, argv[2], list, count, entries, bad);
        }
        return 0; }
    if (!strcmp(op, "mls-dominates")) {
        /* phase11: MLS 支配面 (单 level 形, range rc2) */
        uk_se_side a, b;
        if (argc < 3 || !uk_se_level_ok(argv[1]) ||
            !uk_se_level_ok(argv[2]) || strchr(argv[1], '-') ||
            strchr(argv[2], '-')) return 2;
        uk_se_level_side(argv[1], 0, &a);
        uk_se_level_side(argv[2], 0, &b);
        printf("selinux_api op=mls-dominates a=%s b=%s "
               "dominates=%d source=mls-dominance\n",
               argv[1], argv[2], uk_se_side_dominates(&a, &b));
        return 0; }
    if (!strcmp(op, "get-seuser")) {
        /* phase11/12: get-seuser SEUSERS USER [LEVEL]
         * [--groups g1,g2] (见 uk_se_seusers) */
        char seuser[UK_SE_USER_CAP] = "", range[UK_SE_LEVEL_CAP] = "", matched[16] = "";
        char group[UK_SE_USER_CAP] = "-";
        const char *level = NULL, *groups = NULL;
        long entries = 0, bad = 0; int i;
        if (argc < 3) return 2;
        for (i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--groups") && i + 1 < argc &&
                !groups)
                groups = argv[++i];
            else if (!level && argv[i][0] != '-')
                level = argv[i];
            else return 2;
        }
        rc = uk_se_seusers(argv[1], argv[2], level, groups,
                           seuser, sizeof(seuser),
                           range, sizeof(range),
                           matched, sizeof(matched),
                           group, sizeof(group),
                           &entries, &bad);
        if (rc) { printf("selinux_api op=get-seuser user=%s "
                         "seuser=%s matched=%s group=%s "
                         "entries=%ld bad=%ld\n",
                         argv[2], seuser[0] ? seuser : "absent",
                         matched[0] ? matched : "absent", group,
                         entries, bad); return rc; }
        printf("selinux_api op=get-seuser user=%s seuser=%s "
               "range=%s level=%s matched=%s group=%s "
               "entries=%ld bad=%ld\n", argv[2], seuser, range,
               level ? level : range, matched, group,
               entries, bad);
        return 0; }
    if (!strcmp(op, "setattrcon") || !strcmp(op, "setcon") ||
        !strcmp(op, "setexeccon") || !strcmp(op, "setfscreatecon") ||
        !strcmp(op, "setsockcreatecon") ||
        !strcmp(op, "setkeycreatecon")) {
        /* phase9: set*con 写面真跑: 写 /proc/self/attr/<leaf>
         * 后同进程读回。prev 只读/坏 leaf/坏 context/current
         * 清除写前 rc2; 宿主 LSM 拒绝 (如 AppArmor unconfined
         * EINVAL) 如实 rc3 written=0 带 errno, 不冒充成功,
         * guest 只放行口径 allow_only=1 明示。'-' 清除
         * (libselinux NULL 形, 写空串)。 */
        static const char *leaves[] = {"current", "exec",
            "fscreate", "sockcreate", "keycreate", NULL};
        const char *leaf, *ctx; char path[128], rb[UK_SE_CTX_CAP] = "";
        int i, ok = 0, clear, fd, e = 0; ssize_t wn;
        if (!strcmp(op, "setattrcon")) {
            if (argc < 3) return 2;
            leaf = argv[1]; ctx = argv[2];
        } else {
            if (argc < 2) return 2;
            leaf = !strcmp(op, "setcon") ? "current" :
                   !strcmp(op, "setexeccon") ? "exec" :
                   !strcmp(op, "setfscreatecon") ? "fscreate" :
                   !strcmp(op, "setsockcreatecon") ? "sockcreate"
                                                    : "keycreate";
            ctx = argv[1];
        }
        for (i = 0; leaves[i]; i++)
            if (!strcmp(leaf, leaves[i])) ok = 1;
        clear = !strcmp(ctx, "-");
        if (!ok || (clear && !strcmp(leaf, "current")) ||
            (!clear && !uk_se_ctx_strict_ok(ctx))) return 2;
        snprintf(path, sizeof(path), "/proc/self/attr/%s", leaf);
        fd = open(path, O_WRONLY);
        if (fd < 0) e = errno;
        else {
            wn = write(fd, clear ? "" : ctx,
                       clear ? 0 : strlen(ctx));
            if (wn < 0) e = errno;
            else if (!clear && (size_t)wn != strlen(ctx)) e = EIO;
            if (close(fd) && !e) e = errno;
        }
        if (!e) { /* 同进程读回核对 */
            FILE *f = fopen(path, "r"); size_t n = 0;
            if (f) { n = fread(rb, 1, sizeof(rb) - 1, f); fclose(f);
                     rb[n] = 0;
                     while (n && (rb[n-1] == '\n' || rb[n-1] == '\0'))
                         rb[--n] = 0; }
        }
        printf("selinux_api op=%s leaf=%s context=%s clear=%d "
               "written=%d backend=proc-self-attr errno=%d "
               "readback=%s allow_only=1\n", op, leaf, ctx, clear,
               e ? 0 : 1, e, rb[0] ? rb : "absent");
        return e ? 3 : 0; }
    if (!strcmp(op, "status") || !strcmp(op, "getenforce")) {
        /* is_selinux_enabled/selinux_getenforcemode 真读面:
         * selinuxfs 缺失如实 enabled=0, guest 模型只放行另行明示 */
        char enf[64] = "", pv[64] = ""; FILE *f; size_t n;
        unsigned int sbuf[6]; int have_status = 0;
        f = fopen("/sys/fs/selinux/enforce", "r");
        if (f) { n = fread(enf, 1, sizeof(enf) - 1, f); fclose(f);
                 enf[n] = 0; }
        f = fopen("/sys/fs/selinux/policyvers", "r");
        if (f) { n = fread(pv, 1, sizeof(pv) - 1, f); fclose(f);
                 pv[n] = 0;
                 while (n && pv[n-1] == '\n') pv[--n] = 0; }
        f = fopen("/sys/fs/selinux/status", "rb");
        if (f) { have_status = fread(sbuf, 4, 6, f) == 6; fclose(f); }
        if (!strcmp(op, "getenforce") && !enf[0]) {
            printf("selinux_api op=getenforce enforcing=absent "
                   "enabled=0 guest_model=allow-only\n");
            return 4; }
        printf("selinux_api op=%s enabled=%d enforcing=%s "
               "policyvers=%s sequence=%u policyload=%u "
               "deny_unknown=%u guest_model=allow-only\n", op,
               enf[0] ? 1 : 0, enf[0] ? enf : "absent",
               pv[0] ? pv : "absent",
               have_status ? sbuf[1] : 0, have_status ? sbuf[3] : 0,
               have_status ? sbuf[4] : 0);
        return 0; }
    if (!strcmp(op, "attest")) { /* 身份请求证明对接 */
        long uid = argc > 1 ? atol(argv[1]) : 0;
        const char *chal = argc > 2 ? argv[2] :
            "00112233445566778899aabbccddeeff";
        if (uk_se_identity(uid, aid, sizeof(aid), con, sizeof(con)))
            return 2;
        printf("selinux_api op=attest uid=%ld aid=%s context=%s "
               "security_level=software(0) test_root=1\n", uid, aid, con);
        return uk_identity_attestation_selftest(chal); }
    fprintf(stderr, "ukernel: --selinux-api op 须为 getcon|identity|"
            "getpidcon|check|request|execute|getfilecon|setfilecon|"
            "delfilecon|read|write|delete|attest|check-context|"
            "getattrcon|policy-info|"
            "check-policy|request-policy|execute-policy|read-policy|"
            "write-policy|delete-policy|check-access-policy|"
            "check-context-policy|compute-create-policy|"
            "compute-member-policy|compute-relabel-policy|"
            "matchpathcon|restorecon|restorecon-recursive|"
            "fgetfilecon|fsetfilecon|lgetfilecon|lsetfilecon|"
            "matchpropertycon|matchseappcon|context-set|context-get|"
            "get-default-context|get-ordered-contexts|"
            "mls-dominates|get-seuser|"
            "setattrcon|setcon|setexeccon|setfscreatecon|"
            "setsockcreatecon|setkeycreatecon|status|getenforce\n");
    return 2;
}
#endif
