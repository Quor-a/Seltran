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
 * caseless 面/ERE 号 >9 计 bad (phase50); 八进制
 * 字面类内至多三位/\8\9 数字, 类外三位/两位未定义
 * 组号/一位后跟 8/9, 值 1..127 (phase51); 类内
 * ]-^[\ 元字面 collating [.X.] 发射任意位置
 * (phase52); 条件组冗余面 DEFINE/确定已设/确定未设/
 * 双分支相同, 未走分支永不命中前缀保留校验与组编号
 * (phase53)。
 * \b/\B 前后词性确定且冗余译 () 其余计 bad (phase37);
 * 类内补类 (\D\W\S\H\V/\P/\p{^}/[[:^name:]]) 整类
 * 字节集发射显式 ERE 类, 空集 [^\x01-\xff] (phase42);
 * 断言冗余面空/字面保证恒真译 ()/恒假译永不匹配组,
 * 占有后继跳 DEFINE/恒真断言 (phase60), 体单字类/
 * 转义原子集逐位子集/不交同判定 (phase61), 前置
 * 单字原子后向保证同判定 (phase62);
 * 前后向断言余面/子例程/非冗余条件组/占有量词/类转义作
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
    /* phase52: 类内 ]-^[\ 字面以 collating symbol
     * [.X.] 发射 (POSIX 类内 \] \- \^ 非转义: 假
     * 范围/提前闭类/多出反斜杠成员), 任意位置与范围
     * 端点同形, 不再因位置计 bad, 模型面同口径 */
    if (in_class && ch && strchr("]-^[\\", ch))
        return uk_se_ere_puts(out, cap, w, "[.") ||
               uk_se_ere_put(out, cap, w, ch) ||
               uk_se_ere_puts(out, cap, w, ".]");
    if (!in_class && ch && strchr(".*+?()|[]{}^$\\", ch) &&
        uk_se_ere_put(out, cap, w, '\\'))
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
                /* phase52: [.X.]/[:..:]/[=..=] 段内 ]
                 * 不闭类, 段后 ( 仍类内字面不计组 */
                if (out[k] == '[' && k + 1 < w &&
                    (out[k + 1] == '.' || out[k + 1] == ':' ||
                     out[k + 1] == '=')) {
                    char mark = out[k + 1];
                    k += 2;
                    while (k + 1 < w &&
                           !(out[k] == mark && out[k + 1] == ']'))
                        k++;
                    if (k + 1 < w) k += 2;
                    continue;
                }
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
/* phase53: 条件组冗余面预扫描 (组总数/命名表/条件组体
 * 分支切分与内捕获计数), 模型面 _pcre_scan 同口径。
 * body 时 start 为条件组体首, 扫至配对 ) 止。 */
typedef struct {
    int total, reliable, captures, x_toggle, name_n;
    long close, split;
} uk_se_cond_scan_t;
static void uk_se_cond_scan(const char *s, size_t start, int body,
                            int noauto, int extended, int counter,
                            const char **name_ptr, size_t *name_len,
                            uk_se_cond_scan_t *r) {
    static int fr_base[32768], fr_max[32768];
    static int fr_noauto[32768], fr_ext[32768];
    size_t i = start;
    int frames = 1, in_class = 0, class_first = 0;
    memset(r, 0, sizeof *r);
    r->total = counter; r->reliable = 1;
    r->close = -1; r->split = -1;
    fr_base[0] = -1; fr_max[0] = -1;
    fr_noauto[0] = noauto; fr_ext[0] = extended;
    while (s[i]) {
        char c = s[i];
        if (in_class) {
            if (c == '\\') {
                if (!strncmp(s + i, "\\Q", 2)) {
                    const char *e = strstr(s + i + 2, "\\E");
                    i = e ? (size_t)(e - s) + 2 : strlen(s);
                } else i += s[i + 1] ? 2 : 1;
                class_first = 0; continue;
            }
            if (c == '[' && (s[i + 1] == '.' || s[i + 1] == ':' ||
                             s[i + 1] == '=')) {
                char mark = s[i + 1]; size_t j = i + 2;
                while (s[j] && s[j + 1] &&
                       !(s[j] == mark && s[j + 1] == ']')) j++;
                i = (s[j] && s[j + 1]) ? j + 2 : strlen(s);
                class_first = 0; continue;
            }
            if (c == ']' && !class_first) {
                in_class = 0; i++; continue;
            }
            class_first = 0; i++; continue;
        }
        if (extended && (c == ' ' || c == '\t' || c == '\n' ||
                         c == '\r' || c == '\x0b' || c == '\f' ||
                         c == '#')) {
            if (c == '#')
                while (s[i] && s[i] != '\n') i++;
            else i++;
            continue;
        }
        if (c == '\\') {
            if (!strncmp(s + i, "\\Q", 2)) {
                const char *e = strstr(s + i + 2, "\\E");
                i = e ? (size_t)(e - s) + 2 : strlen(s);
            } else i += s[i + 1] ? 2 : 1;
            continue;
        }
        if (c == '[') {
            in_class = 1; class_first = 1; i++;
            if (s[i] == '^') i++;
            continue;
        }
        if (c == '|') {
            if (body && frames == 1) {
                if (r->split >= 0) r->reliable = 0;
                else r->split = (long)i;
            }
            if (fr_base[frames - 1] >= 0) {
                if (counter > fr_max[frames - 1])
                    fr_max[frames - 1] = counter;
                counter = fr_base[frames - 1];
            }
            i++; continue;
        }
        if (c == ')') {
            if (body && frames == 1) { r->close = (long)i; break; }
            if (frames > 1) {
                frames--;
                if (fr_base[frames] >= 0 &&
                    fr_max[frames] > counter)
                    counter = fr_max[frames];
                noauto = fr_noauto[frames];
                extended = fr_ext[frames];
            }
            i++; continue;
        }
        if (c != '(') { i++; continue; }
        if (!strncmp(s + i, "(?#", 3)) {
            const char *e = strchr(s + i + 3, ')');
            i = e ? (size_t)(e - s) + 1 : strlen(s);
            continue;
        }
        if (!strncmp(s + i, "(?(DEFINE)", 10)) {
            if (frames >= 32768) { r->reliable = 0; return; }
            fr_base[frames] = -1; fr_max[frames] = -1;
            fr_noauto[frames] = noauto; fr_ext[frames] = extended;
            frames++; i += 10; continue;
        }
        if (!strncmp(s + i, "(?(", 3)) {
            size_t j = i + 3;
            if (frames >= 32768) { r->reliable = 0; return; }
            fr_base[frames] = -1; fr_max[frames] = -1;
            fr_noauto[frames] = noauto; fr_ext[frames] = extended;
            frames++;
            /* phase74: 断言条件体内捕获真编号 (断言帧续扫) */
            if (!strncmp(s + j, "?=", 2) ||
                !strncmp(s + j, "?!", 2) ||
                !strncmp(s + j, "?<=", 3) ||
                !strncmp(s + j, "?<!", 3)) {
                if (frames >= 32768) {
                    r->reliable = 0; return;
                }
                fr_base[frames] = -1; fr_max[frames] = -1;
                fr_noauto[frames] = noauto;
                fr_ext[frames] = extended;
                frames++;
                i = j + (s[j + 1] == '<' ? 3 : 2);
                continue;
            }
            { const char *e = strchr(s + j, ')');
              i = e ? (size_t)(e - s) + 1 : strlen(s); }
            continue;
        }
        {   /* 命名组 */
            const char *pre = NULL; char cl = 0; size_t plen = 0;
            if (!strncmp(s + i, "(?P<", 4)) {
                pre = s + i; plen = 4; cl = '>';
            } else if (!strncmp(s + i, "(?<", 3) &&
                       s[i + 3] != '=' && s[i + 3] != '!') {
                pre = s + i; plen = 3; cl = '>';
            } else if (!strncmp(s + i, "(?'", 3)) {
                pre = s + i; plen = 3; cl = '\'';
            }
            if (pre) {
                size_t j = i + plen, k;
                int ok = (s[j] >= 'A' && s[j] <= 'Z') ||
                         (s[j] >= 'a' && s[j] <= 'z') || s[j] == '_';
                for (k = j; s[k] && s[k] != cl; k++)
                    if (!((s[k] >= 'A' && s[k] <= 'Z') ||
                          (s[k] >= 'a' && s[k] <= 'z') ||
                          (s[k] >= '0' && s[k] <= '9') ||
                          s[k] == '_')) ok = 0;
                if (ok && s[k] == cl && k > j) {
                    counter++; r->captures++;
                    if (counter > r->total) r->total = counter;
                    if (r->name_n < 16384) {
                        name_ptr[r->name_n] = s + j;
                        name_len[r->name_n++] = k - j;
                    }
                    if (frames >= 32768) {
                        r->reliable = 0; return;
                    }
                    fr_base[frames] = -1; fr_max[frames] = -1;
                    fr_noauto[frames] = noauto;
                    fr_ext[frames] = extended;
                    frames++; i = k + 1; continue;
                }
            }
        }
        if (!strncmp(s + i, "(?|", 3)) {
            int base = counter;
            if (!noauto) {
                counter++; r->captures++;
                if (counter > r->total) r->total = counter;
                base = counter;
            }
            if (frames >= 32768) { r->reliable = 0; return; }
            fr_base[frames] = base; fr_max[frames] = base;
            fr_noauto[frames] = noauto; fr_ext[frames] = extended;
            frames++; i += 3; continue;
        }
        if (!strncmp(s + i, "(?:", 3) ||
            !strncmp(s + i, "(?=", 3) ||
            !strncmp(s + i, "(?!", 3) ||
            !strncmp(s + i, "(?<=", 4) ||
            !strncmp(s + i, "(?<!", 4) ||
            !strncmp(s + i, "(?>", 3)) {
            if (frames >= 32768) { r->reliable = 0; return; }
            fr_base[frames] = -1; fr_max[frames] = -1;
            fr_noauto[frames] = noauto; fr_ext[frames] = extended;
            frames++;
            i += (!strncmp(s + i, "(?<=", 4) ||
                  !strncmp(s + i, "(?<!", 4)) ? 4 : 3;
            continue;
        }
        if (!strncmp(s + i, "(?&", 3) ||
            !strncmp(s + i, "(?P>", 4) ||
            !strncmp(s + i, "(?P=", 4) ||
            (s[i + 2] >= '0' && s[i + 2] <= '9' &&
             !strncmp(s + i, "(?", 2)) ||
            (!strncmp(s + i, "(?", 2) &&
             (s[i + 2] == '+' || s[i + 2] == 'R' ||
              (s[i + 2] == '-' && s[i + 3] >= '0' &&
               s[i + 3] <= '9')))) { /* phase67 (?-n) 标志非子例程 */
            const char *e = strchr(s + i, ')');
            i = e ? (size_t)(e - s) + 1 : strlen(s);
            continue;
        }
        if (!strncmp(s + i, "(?", 2) && s[i + 2] &&
            strchr("ixsUJmn^-):", s[i + 2])) /* phase67 */ {
            size_t j = i + 2; int neg = 0;
            int new_noauto = noauto, new_ext = extended;
            if (s[j] == '^') {
                new_noauto = new_ext = 0; j++;
                while (s[j] && strchr("ixsUJmn", s[j])) {
                    if (s[j] == 'n') new_noauto = 1;
                    else if (s[j] == 'x') new_ext = 1;
                    j++;
                }
            } else while (s[j] && strchr("ixsUJmn-", s[j])) {
                if (s[j] == '-') neg = 1;
                else if (s[j] == 'n') new_noauto = !neg;
                else if (s[j] == 'x') new_ext = !neg;
                j++;
            }
            if (new_ext != extended) r->x_toggle = 1;
            if (s[j] == ':') {
                if (frames >= 32768) { r->reliable = 0; return; }
                fr_base[frames] = -1; fr_max[frames] = -1;
                fr_noauto[frames] = noauto;
                fr_ext[frames] = extended;
                frames++;
                noauto = new_noauto; extended = new_ext;
                i = j + 1; continue;
            }
            if (s[j] == ')') {
                noauto = new_noauto; extended = new_ext;
                i = j + 1; continue;
            }
            r->reliable = 0; i += 2; continue;
        }
        if (!strncmp(s + i, "(?", 2) ||
            !strncmp(s + i, "(*", 2)) {
            r->reliable = 0;
            if (frames >= 32768) return;
            fr_base[frames] = -1; fr_max[frames] = -1;
            fr_noauto[frames] = noauto; fr_ext[frames] = extended;
            frames++; i += 2; continue;
        }
        if (!noauto) {
            counter++; r->captures++;
            if (counter > r->total) r->total = counter;
        }
        if (frames >= 32768) { r->reliable = 0; return; }
        fr_base[frames] = -1; fr_max[frames] = -1;
        fr_noauto[frames] = noauto; fr_ext[frames] = extended;
        frames++; i++;
    }
    if (in_class) r->reliable = 0;
    if (body) { if (r->close < 0) r->reliable = 0; }
    else if (frames != 1) r->reliable = 0;
}
/* phase81: DEFINE 恒空跳过辅助 (原子/占有组体面):
 * DEFINE 永不执行, 体内选择点/标志不泄漏, 平衡跳过
 * (类/\Q..\E/(?#/(?x) 注释同 skip_balanced58 口径)
 * 后量词后缀同为恒空一并消费。模型面
 * _skip_balanced81/_define_quant81 同口径。 */
static size_t uk_se_skip_balanced58(const char *in, size_t j,
                                    int extended);
static size_t uk_se_define_quant81(const char *s, size_t i,
                                   int ext) {
    size_t j = i;
    if (ext) {
        for (;;) {
            while (s[j] && strchr(" \t\n\r\x0b\x0c", s[j]))
                j++;
            if (s[j] != '#') break;
            while (s[j] && s[j] != '\n') j++;
        }
    }
    if (s[j] == '*' || s[j] == '+' || s[j] == '?') {
        j++;
        if (s[j] == '?' || s[j] == '+') j++;
        return j;
    }
    if (s[j] == '{') {
        size_t k = j + 1;
        int dig = 0;
        while (s[k] >= '0' && s[k] <= '9') { k++; dig = 1; }
        if (dig && s[k] == ',') {
            k++;
            while (s[k] >= '0' && s[k] <= '9') k++;
        }
        if (dig && s[k] == '}') {
            k++;
            if (s[k] == '?' || s[k] == '+') k++;
            return k;
        }
    }
    return i;
}
/* phase54: 原子组体无选择点判定 (start 为 (?> 之后)。
 * 体内无分支/可变量词/条件组/分支重置/断言/子例程/递归/
 * 可变长转义 \R\X 时原子性无回溯点可丢弃, 与非捕获组
 * 等价; DEFINE 恒空跳过 (phase81); 其余保守 0 计 bad。
 * 模型面 _atomic_choice_free 同口径。 */
static int uk_se_atomic_choice_free(const char *s, size_t start,
                                    int extended) {
    static int ext_stack[32768];
    size_t i = start;
    int depth = 1, in_class = 0, class_first = 0, ext = extended;
    ext_stack[0] = extended;
    while (s[i]) {
        char c = s[i];
        if (in_class) {
            if (c == '\\') {
                if (!strncmp(s + i, "\\Q", 2)) {
                    const char *e = strstr(s + i + 2, "\\E");
                    i = e ? (size_t)(e - s) + 2 : strlen(s);
                } else i += s[i + 1] ? 2 : 1;
                class_first = 0; continue;
            }
            if (c == '[' && (s[i + 1] == '.' || s[i + 1] == ':' ||
                             s[i + 1] == '=')) {
                char mark = s[i + 1]; size_t j = i + 2;
                while (s[j] && s[j + 1] &&
                       !(s[j] == mark && s[j + 1] == ']')) j++;
                i = (s[j] && s[j + 1]) ? j + 2 : strlen(s);
                class_first = 0; continue;
            }
            if (c == ']' && !class_first) {
                in_class = 0; i++; continue;
            }
            class_first = 0; i++; continue;
        }
        if (ext && (c == ' ' || c == '\t' || c == '\n' ||
                    c == '\r' || c == '\x0b' || c == '\f' ||
                    c == '#')) {
            if (c == '#')
                while (s[i] && s[i] != '\n') i++;
            else i++;
            continue;
        }
        if (c == '\\') {
            if (!strncmp(s + i, "\\Q", 2)) {
                const char *e = strstr(s + i + 2, "\\E");
                i = e ? (size_t)(e - s) + 2 : strlen(s);
                continue;
            }
            if (!s[i + 1]) return 0;
            if (s[i + 1] == 'R' || s[i + 1] == 'X') return 0;
            if (strchr("xpPkKgNo", s[i + 1]) &&
                (s[i + 2] == '{' || s[i + 2] == '<' ||
                 s[i + 2] == '\'')) {
                char close = s[i + 2] == '{' ? '}' :
                             s[i + 2] == '<' ? '>' : '\'';
                const char *e = strchr(s + i + 3, close);
                if (!e) return 0;
                i = (size_t)(e - s) + 1; continue;
            }
            i += 2; continue;
        }
        if (c == '[') {
            in_class = 1; class_first = 1; i++;
            if (s[i] == '^') i++;
            continue;
        }
        if (c == '|' || c == '*' || c == '+' || c == '?')
            return 0;
        if (c == '{') {
            size_t j = i + 1, st = j;
            long mn = 0;
            while (s[j] >= '0' && s[j] <= '9') {
                if (mn < 100000000L) mn = mn * 10 + (s[j] - '0');
                j++;
            }
            if (j > st && s[j] == '}') { i = j + 1; continue; }
            if (j > st && s[j] == ',') {
                size_t k = j + 1, st2 = k; long mx = 0;
                while (s[k] >= '0' && s[k] <= '9') {
                    if (mx < 100000000L)
                        mx = mx * 10 + (s[k] - '0');
                    k++;
                }
                if (s[k] == '}') {
                    if (k == st2 || mx != mn) return 0;
                    i = k + 1; continue;
                }
            }
            i++; continue;
        }
        if (c == ')') {
            depth--;
            if (depth == 0) return 1;
            ext = ext_stack[depth]; i++; continue;
        }
        if (c != '(') { i++; continue; }
        if (!strncmp(s + i, "(?#", 3)) {
            const char *e = strchr(s + i + 3, ')');
            if (!e) return 0;
            i = (size_t)(e - s) + 1; continue;
        }
        if (!strncmp(s + i, "(?(DEFINE)", 10)) {
            /* phase81: DEFINE 恒空, 体内选择点不计 */
            size_t e = uk_se_skip_balanced58(s, i, ext);
            if (!e) return 0;
            i = uk_se_define_quant81(s, e, ext);
            continue;
        }
        if (!strncmp(s + i, "(?(", 3) ||
            !strncmp(s + i, "(?|", 3) ||
            !strncmp(s + i, "(*", 2) ||
            !strncmp(s + i, "(?=", 3) ||
            !strncmp(s + i, "(?!", 3) ||
            !strncmp(s + i, "(?<=", 4) ||
            !strncmp(s + i, "(?<!", 4) ||
            !strncmp(s + i, "(?&", 3) ||
            !strncmp(s + i, "(?P>", 4)) return 0;
        if (!strncmp(s + i, "(?P=", 4)) {
            const char *e = strchr(s + i + 4, ')');
            if (!e) return 0;
            i = (size_t)(e - s) + 1; continue;
        }
        {   /* 命名组 */
            size_t plen = 0; char cl = 0;
            if (!strncmp(s + i, "(?P<", 4)) { plen = 4; cl = '>'; }
            else if (!strncmp(s + i, "(?<", 3)) {
                plen = 3; cl = '>';
            } else if (!strncmp(s + i, "(?'", 3)) {
                plen = 3; cl = '\'';
            }
            if (plen) {
                size_t j = i + plen, k;
                int ok = (s[j] >= 'A' && s[j] <= 'Z') ||
                         (s[j] >= 'a' && s[j] <= 'z') ||
                         s[j] == '_';
                for (k = j; s[k] && s[k] != cl; k++)
                    if (!((s[k] >= 'A' && s[k] <= 'Z') ||
                          (s[k] >= 'a' && s[k] <= 'z') ||
                          (s[k] >= '0' && s[k] <= '9') ||
                          s[k] == '_')) ok = 0;
                if (ok && s[k] == cl && k > j) {
                    if (depth >= 32768) return 0;
                    ext_stack[depth] = ext; depth++;
                    i = k + 1; continue;
                }
                return 0;
            }
        }
        if (!strncmp(s + i, "(?:", 3) ||
            !strncmp(s + i, "(?>", 3)) {
            if (depth >= 32768) return 0;
            ext_stack[depth] = ext; depth++; i += 3; continue;
        }
        if (!strncmp(s + i, "(?", 2) && s[i + 2] &&
            strchr("ixsUJmn^-", s[i + 2])) /* phase67 */ {
            size_t j = i + 2; int neg = 0, new_ext = ext;
            if (s[j] == '^') {
                new_ext = 0; j++;
                while (s[j] && strchr("ixsUJmn", s[j])) {
                    if (s[j] == 'x') new_ext = 1;
                    j++;
                }
            } else while (s[j] && strchr("ixsUJmn-", s[j])) {
                if (s[j] == '-') neg = 1;
                else if (s[j] == 'x') new_ext = !neg;
                j++;
            }
            if (s[j] == ':') {
                if (depth >= 32768) return 0;
                ext_stack[depth] = ext; depth++;
                ext = new_ext; i = j + 1; continue;
            }
            if (s[j] == ')') {
                ext = new_ext; i = j + 1; continue;
            }
            return 0;
        }
        if (!strncmp(s + i, "(?", 2)) return 0;
        if (depth >= 32768) return 0;
        ext_stack[depth] = ext; depth++; i++;
    }
    return 0;
}

/* phase56: (?flags)/(?flags: 解析 (i/x/s 面), 回 1 时
 * *end 末位后, *kind ':' 或 ')', n* 为新标志。模型面
 * _flag_parse56 同口径。 */
static int uk_se_flag_parse56(const char *in, size_t i,
                              int caseless, int extended,
                              int dotall, size_t *end,
                              int *kind, int *ncase,
                              int *next, int *ndot) {
    size_t k; int neg = 0, seen = 0;
    if (strncmp(in + i, "(?", 2)) return 0;
    k = i + 2;
    *ncase = caseless; *next = extended; *ndot = dotall;
    if (in[k] == '^') {
        *ncase = *next = *ndot = 0; k++;
        while (in[k] && strchr("ixsUJmn", in[k])) {
            if (in[k] == 'i') *ncase = 1;
            else if (in[k] == 'x') *next = 1;
            else if (in[k] == 's') *ndot = 1;
            k++;
        }
    } else {
        while (in[k] && strchr("ixsUJmn-", in[k])) {
            seen = 1;
            if (in[k] == '-') {
                if (neg) return 0;
                neg = 1;
            } else if (in[k] == 'i') *ncase = !neg;
            else if (in[k] == 'x') *next = !neg;
            else if (in[k] == 's') *ndot = !neg;
            k++;
        }
        if (!seen) return 0;
    }
    if (in[k] != ')' && in[k] != ':') return 0;
    *end = k + 1; *kind = in[k]; return 1;
}
static size_t uk_se_named_open56(const char *in, size_t i) {
    size_t plen = 0, j, k; char cl = 0;
    if (!strncmp(in + i, "(?P<", 4)) { plen = 4; cl = '>'; }
    else if (!strncmp(in + i, "(?<", 3)) { plen = 3; cl = '>'; }
    else if (!strncmp(in + i, "(?'", 3)) { plen = 3; cl = '\''; }
    else return 0;
    j = i + plen;
    if (!((in[j] >= 'A' && in[j] <= 'Z') ||
          (in[j] >= 'a' && in[j] <= 'z') || in[j] == '_'))
        return 0;
    for (k = j; in[k] && in[k] != cl; k++)
        if (!((in[k] >= 'A' && in[k] <= 'Z') ||
              (in[k] >= 'a' && in[k] <= 'z') ||
              (in[k] >= '0' && in[k] <= '9') || in[k] == '_'))
            return 0;
    return (in[k] == cl && k > j) ? k + 1 : 0;
}
/* phase56: 扫描至 close_pos 的 ')', 回体首位与体内
 * case/ext/dot; 仅普通/非捕获/原子/命名/标志作用域
 * 组, 条件/重置/断言/子例程/反向引用/标志组/注释
 * 闭合回 0。模型面 _group_span56 同口径。 */
static int uk_se_group_span56(const char *in, size_t close_pos,
                              size_t *body_out, int *bcase,
                              int *bext, int *bdot) {
    static size_t st_body[32768];
    static int st_ok[32768], st_scase[32768], st_sext[32768];
    static int st_sdot[32768], st_bcase[32768];
    static int st_bext[32768], st_bdot[32768];
    int depth = 0, caseless = 0, extended = 0, dotall = 0;
    int in_class = 0, class_first = 0;
    size_t i = 0;
    while (i <= close_pos) {
        char c = in[i];
        if (in_class) {
            if (c == '\\') {
                if (!strncmp(in + i, "\\Q", 2)) {
                    const char *e = strstr(in + i + 2, "\\E");
                    i = e ? (size_t)(e - in) + 2 : strlen(in);
                } else i += in[i + 1] ? 2 : 1;
                class_first = 0; continue;
            }
            if (c == '[' && (in[i + 1] == '.' ||
                             in[i + 1] == ':' ||
                             in[i + 1] == '=')) {
                char mark = in[i + 1]; size_t j = i + 2;
                while (in[j] && in[j + 1] &&
                       !(in[j] == mark && in[j + 1] == ']'))
                    j++;
                i = (in[j] && in[j + 1]) ? j + 2 : strlen(in);
                class_first = 0; continue;
            }
            if (c == ']' && !class_first) in_class = 0;
            class_first = 0; i++; continue;
        }
        if (extended && (c == ' ' || c == '\t' || c == '\n' ||
                         c == '\r' || c == '\x0b' ||
                         c == '\f')) { i++; continue; }
        if (extended && c == '#') {
            while (in[i] && in[i] != '\n') i++;
            continue;
        }
        if (c == '\\') {
            if (!strncmp(in + i, "\\Q", 2)) {
                const char *e = strstr(in + i + 2, "\\E");
                i = e ? (size_t)(e - in) + 2 : strlen(in);
                continue;
            }
            if (in[i + 1] && strchr("xpPkKgNo", in[i + 1]) &&
                (in[i + 2] == '{' || in[i + 2] == '<' ||
                 in[i + 2] == '\'')) {
                char close = in[i + 2] == '{' ? '}' :
                             in[i + 2] == '<' ? '>' : '\'';
                const char *e = strchr(in + i + 3, close);
                if (!e) return 0;
                i = (size_t)(e - in) + 1; continue;
            }
            i += 2; continue;
        }
        if (c == '[') {
            in_class = 1; class_first = 1; i++;
            if (in[i] == '^') i++;
            continue;
        }
        if (c == '(') {
            size_t named, end; int kind, nc, nx, nd;
            if (!strncmp(in + i, "(?#", 3)) {
                const char *e = strchr(in + i + 3, ')');
                if (!e || (size_t)(e - in) == close_pos)
                    return 0;
                i = (size_t)(e - in) + 1; continue;
            }
            if (!strncmp(in + i, "(?P=", 4) ||
                !strncmp(in + i, "(?&", 3) ||
                !strncmp(in + i, "(?P>", 4) ||
                !strncmp(in + i, "(*", 2)) {
                const char *e = strchr(in + i + 2, ')');
                if (!e || (size_t)(e - in) == close_pos)
                    return 0;
                i = (size_t)(e - in) + 1; continue;
            }
            if (depth >= 32768) return 0;
            if (!strncmp(in + i, "(?:", 3) ||
                !strncmp(in + i, "(?>", 3)) {
                st_body[depth] = i + 3; st_ok[depth] = 1;
                st_scase[depth] = caseless;
                st_sext[depth] = extended;
                st_sdot[depth] = dotall;
                st_bcase[depth] = caseless;
                st_bext[depth] = extended;
                st_bdot[depth] = dotall;
                depth++; i += 3; continue;
            }
            if (!strncmp(in + i, "(?(", 3)) {
                /* phase64: 条件面跳过入分支 (断言条件
                 * 本身按组扫描), 条件闭合不误弹帧 */
                st_body[depth] = i + 3; st_ok[depth] = 0;
                st_scase[depth] = caseless;
                st_sext[depth] = extended;
                st_sdot[depth] = dotall;
                st_bcase[depth] = caseless;
                st_bext[depth] = extended;
                st_bdot[depth] = dotall;
                depth++;
                if (!strncmp(in + i + 3, "(?=", 3) ||
                    !strncmp(in + i + 3, "(?!", 3) ||
                    !strncmp(in + i + 3, "(?<=", 4) ||
                    !strncmp(in + i + 3, "(?<!", 4))
                    i += 3;
                else {
                    const char *e = strchr(in + i + 3, ')');
                    if (!e) return 0;
                    i = (size_t)(e - in) + 1;
                }
                continue;
            }
            if (!strncmp(in + i, "(?|", 3) ||
                !strncmp(in + i, "(?=", 3) ||
                !strncmp(in + i, "(?!", 3) ||
                !strncmp(in + i, "(?<=", 4) ||
                !strncmp(in + i, "(?<!", 4)) {
                st_body[depth] = i + 3; st_ok[depth] = 0;
                st_scase[depth] = caseless;
                st_sext[depth] = extended;
                st_sdot[depth] = dotall;
                st_bcase[depth] = caseless;
                st_bext[depth] = extended;
                st_bdot[depth] = dotall;
                depth++; i += 3; continue;
            }
            named = uk_se_named_open56(in, i);
            if (named) {
                st_body[depth] = named; st_ok[depth] = 1;
                st_scase[depth] = caseless;
                st_sext[depth] = extended;
                st_sdot[depth] = dotall;
                st_bcase[depth] = caseless;
                st_bext[depth] = extended;
                st_bdot[depth] = dotall;
                depth++; i = named; continue;
            }
            if (uk_se_flag_parse56(in, i, caseless, extended,
                                   dotall, &end, &kind,
                                   &nc, &nx, &nd)) {
                if (kind == ')') {
                    if (end - 1 == close_pos) return 0;
                    caseless = nc; extended = nx;
                    dotall = nd; i = end; continue;
                }
                st_body[depth] = end; st_ok[depth] = 1;
                st_scase[depth] = caseless;
                st_sext[depth] = extended;
                st_sdot[depth] = dotall;
                st_bcase[depth] = nc; st_bext[depth] = nx;
                st_bdot[depth] = nd;
                depth++; caseless = nc; extended = nx;
                dotall = nd; i = end; continue;
            }
            st_body[depth] = i + (strncmp(in + i, "(?", 2)
                                  ? 1 : 2);
            st_ok[depth] = strncmp(in + i, "(?", 2) != 0;
            st_scase[depth] = caseless;
            st_sext[depth] = extended;
            st_sdot[depth] = dotall;
            st_bcase[depth] = caseless;
            st_bext[depth] = extended;
            st_bdot[depth] = dotall;
            depth++; i = st_body[depth - 1]; continue;
        }
        if (c == ')') {
            if (!depth) return 0;
            depth--;
            if (i == close_pos) {
                if (!st_ok[depth]) return 0;
                *body_out = st_body[depth];
                *bcase = st_bcase[depth];
                *bext = st_bext[depth];
                *bdot = st_bdot[depth];
                return 1;
            }
            caseless = st_scase[depth];
            extended = st_sext[depth];
            dotall = st_sdot[depth];
            i++; continue;
        }
        i++;
    }
    return 0;
}
/* phase56: 组体合资格判定, 回全位字节集 (known=0
 * 未知) 或 0 不合资格: 无分支/可变量词/断言/条件/
 * 反向引用/可变长转义/锚, 每元素定长且总长 >=1。
 * 模型面 _group_body56 同口径。 */
static int uk_se_group_body56(const char *in, size_t start,
                              size_t close_pos, int caseless,
                              int extended, int dotall,
                              unsigned char *set,
                              int *known_out) {
    static int st_case[32768], st_ext[32768], st_dot[32768];
    static long st_len[32768];
    int depth = 0, known = 1, v;
    long length = 0, last = -1;
    size_t i = start;
    memset(set, 0, 256);
    while (i < close_pos) {
        char c = in[i];
        if (extended && (c == ' ' || c == '\t' || c == '\n' ||
                         c == '\r' || c == '\x0b' ||
                         c == '\f')) { i++; continue; }
        if (extended && c == '#') {
            while (i < close_pos && in[i] != '\n') i++;
            continue;
        }
        if (c == '|' || c == '*' || c == '+' || c == '?')
            return 0;
        if (c == '{') {
            size_t j = i + 1, lo_s, lo_e, end;
            long mn = 0;
            int dig = 0;
            while (j < close_pos && in[j] >= '0' &&
                   in[j] <= '9') { j++; dig = 1; }
            if (dig && j < close_pos &&
                (in[j] == '}' || in[j] == ',')) {
                lo_s = i + 1; lo_e = j;
                while (lo_s + 1 < lo_e && in[lo_s] == '0')
                    lo_s++;
                if (lo_e - lo_s > 6) mn = 1000000;
                else {
                    size_t t;
                    for (t = lo_s; t < lo_e; t++)
                        mn = mn * 10 + (in[t] - '0');
                }
                if (in[j] == '}') end = j + 1;
                else {
                    size_t k = j + 1, hi_s, hi_e;
                    int d2 = 0;
                    while (k < close_pos && in[k] >= '0' &&
                           in[k] <= '9') { k++; d2 = 1; }
                    if (!d2 || k >= close_pos || in[k] != '}')
                        return 0;
                    hi_s = j + 1; hi_e = k;
                    while (hi_s + 1 < hi_e && in[hi_s] == '0')
                        hi_s++;
                    if (hi_e - hi_s != lo_e - lo_s ||
                        strncmp(in + hi_s, in + lo_s,
                                lo_e - lo_s))
                        return 0;
                    end = k + 1;
                }
                if (last < 0) return 0;
                if (mn == 0) length -= last;
                else {
                    length += last * (mn - 1);
                    if (length > 1000000) length = 1000000;
                }
                last *= mn;
                if (last > 1000000) last = 1000000;
                i = end; continue;
            }
            set['{'] = 1; length++; last = 1; i++; continue;
        }
        if (c == '(') {
            size_t named, end; int kind, nc, nx, nd;
            if (!strncmp(in + i, "(?#", 3)) {
                const char *e = strchr(in + i + 3, ')');
                if (!e || (size_t)(e - in) >= close_pos)
                    return 0;
                i = (size_t)(e - in) + 1; last = -1; continue;
            }
            if (!strncmp(in + i, "(?(DEFINE)", 10)) {
                /* phase81: DEFINE 恒空零长元素, 体内
                 * 选择点/标志不入组体判定 */
                size_t e = uk_se_skip_balanced58(in, i,
                                                 extended);
                if (!e || e > close_pos) return 0;
                i = uk_se_define_quant81(in, e, extended);
                if (i > close_pos) return 0;
                last = 0; continue;
            }
            if (!strncmp(in + i, "(?|", 3) ||
                !strncmp(in + i, "(?(", 3) ||
                !strncmp(in + i, "(?=", 3) ||
                !strncmp(in + i, "(?!", 3) ||
                !strncmp(in + i, "(?<=", 4) ||
                !strncmp(in + i, "(?<!", 4) ||
                !strncmp(in + i, "(?&", 3) ||
                !strncmp(in + i, "(?P>", 4) ||
                !strncmp(in + i, "(?P=", 4) ||
                !strncmp(in + i, "(*", 2)) return 0;
            if (depth >= 32768) return 0;
            if (!strncmp(in + i, "(?:", 3) ||
                !strncmp(in + i, "(?>", 3)) {
                st_case[depth] = caseless;
                st_ext[depth] = extended;
                st_dot[depth] = dotall;
                st_len[depth] = length;
                depth++; length = 0; last = -1; i += 3;
                continue;
            }
            named = uk_se_named_open56(in, i);
            if (named) {
                st_case[depth] = caseless;
                st_ext[depth] = extended;
                st_dot[depth] = dotall;
                st_len[depth] = length;
                depth++; length = 0; last = -1; i = named;
                continue;
            }
            if (uk_se_flag_parse56(in, i, caseless, extended,
                                   dotall, &end, &kind,
                                   &nc, &nx, &nd)) {
                if (kind == ')') {
                    caseless = nc; extended = nx;
                    dotall = nd; i = end; last = -1;
                    continue;
                }
                st_case[depth] = caseless;
                st_ext[depth] = extended;
                st_dot[depth] = dotall;
                st_len[depth] = length;
                depth++; caseless = nc; extended = nx;
                dotall = nd; length = 0; last = -1;
                i = end; continue;
            }
            if (!strncmp(in + i, "(?", 2)) return 0;
            st_case[depth] = caseless;
            st_ext[depth] = extended;
            st_dot[depth] = dotall;
            st_len[depth] = length;
            depth++; length = 0; last = -1; i++; continue;
        }
        if (c == ')') {
            long glen;
            if (!depth) return 0;
            depth--;
            caseless = st_case[depth];
            extended = st_ext[depth];
            dotall = st_dot[depth];
            glen = length;
            length = st_len[depth] + glen;
            if (length > 1000000) length = 1000000;
            last = glen; i++; continue;
        }
        if (c == '[') {
            unsigned char cs[256]; size_t end; int hc, kn;
            kn = uk_se_class_set(in, i, caseless, cs, &end,
                                 &hc);
            if (!end || end > close_pos) return 0;
            if (kn) { for (v = 1; v <= 255; v++)
                          if (cs[v]) set[v] = 1; }
            else known = 0;
            length++; last = 1; i = end; continue;
        }
        if (c == '.') {
            for (v = 1; v <= 255; v++) set[v] = 1;
            if (!dotall) set['\n'] = 0;
            length++; last = 1; i++; continue;
        }
        if (c == '^' || c == '$') return 0;
        if (c == '\\') {
            char e;
            if (i + 1 >= close_pos) return 0;
            e = in[i + 1];
            if (strchr("bBAzZKRXgk", e) ||
                (e >= '1' && e <= '9')) return 0;
            if (e == 'Q') {
                size_t k = i + 2;
                unsigned char qs[256];
                memset(qs, 0, 256);
                while (k < close_pos &&
                       !(in[k] == '\\' && in[k + 1] == 'E')) {
                    qs[(unsigned char)in[k]] = 1; k++;
                }
                if (k > i + 2) {
                    if (caseless) uk_se_set_close_case(qs);
                    for (v = 1; v <= 255; v++)
                        if (qs[v]) set[v] = 1;
                    length += (long)(k - (i + 2)); last = 1;
                } else last = -1;
                i = k < close_pos ? k + 2 : k; continue;
            }
            if (e == 'C') {
                for (v = 1; v <= 255; v++) set[v] = 1;
                length++; last = 1; i += 2; continue;
            }
            if (e == 'N' && in[i + 2] != '{') {
                for (v = 1; v <= 255; v++) set[v] = 1;
                set['\n'] = 0;
                length++; last = 1; i += 2; continue;
            }
            {   unsigned char es[256]; int val, kn;
                size_t end;
                kn = uk_se_atom_set(in, i, caseless, es,
                                    &val, &end);
                if (end <= i || end > close_pos) return 0;
                if (kn) { for (v = 1; v <= 255; v++)
                              if (es[v]) set[v] = 1; }
                else known = 0;
                length++; last = 1; i = end; continue;
            }
        }
        {   unsigned char ls[256];
            memset(ls, 0, 256);
            ls[(unsigned char)c] = 1;
            if (caseless) uk_se_set_close_case(ls);
            for (v = 1; v <= 255; v++)
                if (ls[v]) set[v] = 1;
        }
        length++; last = 1; i++;
    }
    if (depth || length < 1) return 0;
    *known_out = known;
    return 1;
}
/* phase58: 不透明组平衡跳过, 回末位后或 0: 类/
 * \Q..\E/(?#注释/括号转义不计深度, (?x) 注释与标志
 * 切换/作用域 ext 栈同口径。模型面 _skip_balanced58
 * 同口径。 */
static size_t uk_se_skip_balanced58(const char *in, size_t j,
                                    int extended) {
    static int st_ext[32768];
    int depth = 0, ext = extended;
    size_t i = j;
    while (in[i]) {
        char c = in[i];
        if (ext && c == '#') {
            while (in[i] && in[i] != '\n') i++;
            continue;
        }
        if (c == '\\') {
            if (!strncmp(in + i, "\\Q", 2)) {
                const char *e = strstr(in + i + 2, "\\E");
                i = e ? (size_t)(e - in) + 2 : strlen(in);
                continue;
            }
            if (in[i + 1] && strchr("xpPkKgNo", in[i + 1]) &&
                (in[i + 2] == '{' || in[i + 2] == '<' ||
                 in[i + 2] == '\'')) {
                char close = in[i + 2] == '{' ? '}' :
                             in[i + 2] == '<' ? '>' : '\'';
                const char *e = strchr(in + i + 3, close);
                if (!e) return 0;
                i = (size_t)(e - in) + 1; continue;
            }
            i += in[i + 1] ? 2 : 1; continue;
        }
        if (c == '[') {
            int first = 1;
            i++;
            if (in[i] == '^') i++;
            while (in[i]) {
                if (in[i] == ']' && !first) { i++; break; }
                if (!strncmp(in + i, "\\Q", 2)) {
                    const char *e = strstr(in + i + 2, "\\E");
                    i = e ? (size_t)(e - in) + 2 : strlen(in);
                    first = 0; continue;
                }
                if (in[i] == '[' && (in[i + 1] == '.' ||
                                     in[i + 1] == ':' ||
                                     in[i + 1] == '=')) {
                    char mark = in[i + 1]; size_t k = i + 2;
                    while (in[k] && in[k + 1] &&
                           !(in[k] == mark && in[k + 1] == ']'))
                        k++;
                    if (!in[k] || !in[k + 1]) return 0;
                    i = k + 2; first = 0; continue;
                }
                i += in[i] == '\\' && in[i + 1] ? 2 : 1;
                first = 0;
            }
            if (!in[i - 1] || in[i - 1] != ']') return 0;
            continue;
        }
        if (c == '(') {
            size_t fend; int fkind, nc, nx, nd;
            if (!strncmp(in + i, "(?#", 3)) {
                const char *e = strchr(in + i + 3, ')');
                if (!e) return 0;
                i = (size_t)(e - in) + 1; continue;
            }
            if (uk_se_flag_parse56(in, i, 0, ext, 0, &fend,
                                   &fkind, &nc, &nx, &nd) &&
                fkind == ')') {
                ext = nx; i = fend; continue;
            }
            if (depth >= 32768) return 0;
            st_ext[depth++] = ext;
            if (uk_se_flag_parse56(in, i, 0, ext, 0, &fend,
                                   &fkind, &nc, &nx, &nd) &&
                fkind == ':')
                ext = nx;
            i++; continue;
        }
        if (c == ')') {
            if (!depth) return 0;
            ext = st_ext[--depth]; i++;
            if (!depth) return i;
            continue;
        }
        i++;
    }
    return 0;
}
/* phase68: 条件组外层组无重入判定, 模型面
 * _no_reentry68 同口径: 外层闭合后量词上限 <=1,
 * (?x) 切换/不平衡保守回 0。 */
static int uk_se_flag_noauto66(const char *in, size_t j,
                               size_t e, int cur);
static int uk_se_no_reentry68(const char *in, size_t pos,
                              int enclosing, int ext) {
    int level = enclosing, min_level = enclosing;
    size_t i = pos;
    if (enclosing <= 0) return 1;
    while (in[i] && level > 0) {
        char c = in[i];
        if (ext && strchr(" \t\n\r\x0b\x0c#", c)) {
            i = uk_se_skip_ws(in, i, ext); continue;
        }
        if (c == '\\') {
            if (!strncmp(in + i, "\\Q", 2)) {
                const char *e = strstr(in + i + 2, "\\E");
                i = e ? (size_t)(e - in) + 2 : strlen(in);
            } else i += in[i + 1] ? 2 : 1;
            continue;
        }
        if (c == '[') {
            i++;
            if (in[i] == '^') i++;
            if (in[i] == ']') i++;
            while (in[i] && in[i] != ']') {
                if (in[i] == '\\') {
                    if (!strncmp(in + i, "\\Q", 2)) {
                        const char *e =
                            strstr(in + i + 2, "\\E");
                        i = e ? (size_t)(e - in) + 2
                              : strlen(in);
                    } else i += in[i + 1] ? 2 : 1;
                    continue;
                }
                if (in[i] == '[' && (in[i + 1] == '.' ||
                                     in[i + 1] == ':' ||
                                     in[i + 1] == '=')) {
                    char mark = in[i + 1]; i += 2;
                    while (in[i] && in[i + 1] &&
                           !(in[i] == mark &&
                             in[i + 1] == ']')) i++;
                    i = in[i] && in[i + 1] ? i + 2
                                           : strlen(in);
                    continue;
                }
                i++;
            }
            if (!in[i]) return 0;
            i++; continue;
        }
        if (!strncmp(in + i, "(?#", 3)) {
            const char *e = strchr(in + i + 3, ')');
            if (!e) return 0;
            i = (size_t)(e - in) + 1; continue;
        }
        if (!strncmp(in + i, "(?", 2) && in[i + 2] &&
            strchr("ixsUJmn^-):", in[i + 2])) {
            size_t k = i + 2;
            while (in[k] && strchr("ixsUJmn^-", in[k])) {
                if (in[k] == 'x') return 0;
                k++;
            }
            i++; level++; continue;
        }
        if (c == '(') { level++; i++; continue; }
        if (c == ')') {
            level--; i++;
            if (level < min_level) {
                size_t k;
                min_level = level;
                k = uk_se_skip_ws(in, i, ext);
                if (in[k] == '*' || in[k] == '+')
                    return 0;
                if (in[k] == '{') {
                    size_t q = k + 1;
                    int dig = 0, hi = 0, hi_empty = 0;
                    while (in[q] >= '0' && in[q] <= '9') {
                        if (hi < 99)
                            hi = hi * 10 + (in[q] - '0');
                        q++; dig = 1;
                    }
                    if (dig && in[q] == ',') {
                        q++; hi = 0; hi_empty = 1;
                        while (in[q] >= '0' &&
                               in[q] <= '9') {
                            if (hi < 99)
                                hi = hi * 10 +
                                     (in[q] - '0');
                            hi_empty = 0; q++;
                        }
                    }
                    if (dig && in[q] == '}' &&
                        (hi_empty || hi > 1))
                        return 0;
                }
            }
            continue;
        }
        i++;
    }
    return level == 0;
}
/* phase73: 命名 definite 异名槽拓宽 64->256 (四字掩码),
 * 与模型 frozenset 对齐至 256 异名; 超限保守不跟踪 */
/* phase75: 异名槽 256->512 (八字掩码), 模型面 definite
 * 按名判定同上限 512 收口分叉; 超限双面同计 bad */
typedef struct { unsigned long long w[8]; } uk_se_name73_t;
static uk_se_name73_t uk_se_name73_and(uk_se_name73_t a,
                                       uk_se_name73_t b)
{
    uk_se_name73_t r; int q;
    for (q = 0; q < 8; q++) r.w[q] = a.w[q] & b.w[q];
    return r;
}
static int uk_se_name73_test(uk_se_name73_t a, int bit)
{
    return bit >= 0 && bit < 512 &&
        (int)((a.w[bit >> 6] >> (bit & 63)) & 1ULL);
}
static void uk_se_name73_set(uk_se_name73_t *a, int bit)
{
    if (bit >= 0 && bit < 512)
        a->w[bit >> 6] |= 1ULL << (bit & 63);
}

/* phase69: 分支兄弟组判定, 模型面 _sibling69 同
 * 口径: 组在某祖先帧前分支定义且当前分支未重
 * 定义 (祖先帧当前分支含本帧不排除)。 */
static int uk_se_sibling69(const unsigned long long *sib,
                           const unsigned long long *branch,
                           int depth,
                           unsigned long long top_sib,
                           unsigned long long top_branch,
                           long num) {
    unsigned long long bit;
    int dd;
    if (num < 1 || num > 64) return 0;
    bit = 1ULL << (num - 1);
    if ((top_sib & bit) && !(top_branch & bit)) return 1;
    for (dd = 0; dd < depth; dd++)
        if ((sib[dd] & bit) && !(branch[dd] & bit))
            return 1;
    return 0;
}
/* phase68: 后继组内嵌套条件计数跟踪状态 */
typedef struct {
    long cnt;              /* 更新后组计数, -1 未知 */
    int open[64]; int open_n;      /* 祖先组号 */
    const char *aname[64]; size_t aname_len[64];
    int aname_n;                   /* 祖先命名组 */
    const char *iname[512]; size_t iname_len[512]; /* phase76 与主面异名槽 512 对齐 */
    int iname_n; int iname_unknown; /* 前置/组内定义名 */
    int noauto; int reset; int rel_ok;
    /* phase69: 分支兄弟/当前分支定义掩码与命名表 */
    unsigned long long sib69, cur69;
    const char *sib_names69[512] /* phase77 */;
    size_t sib_names_len69[512] /* phase77 */;
    int sib_names_n69; int sib_names_unk69;
    const char *cur_names69[512] /* phase77 */;
    size_t cur_names_len69[512] /* phase77 */;
    int cur_names_n69; int cur_names_unk69;
    /* phase70: 后继组内 definite 掩码/命名表 (入
     * 口为组前 definite 增量, out 回组后) */
    unsigned long long def70;
    const char *def_names70[512] /* phase77 */;
    size_t def_names_len70[512] /* phase77 */;
    int def_names_num70[512] /* phase77 */; int def_names_n70;
} uk_se_first68_t;
/* phase57: 后继组首集判定, 回首集/可空/末位后/可重复:
 * 普通/非捕获/原子/命名/标志作用域组递归全解析, 首集
 * =各分支首元素集并集 (可空前缀续并, 量词下限0元素
 * 可空), 可空=任一分支全可空。phase58: 首集闭合后
 * 构造不透明跳过 (反向引用/条件/重置/嵌套组/未知类
 * 等不影响首集, 本身由主翻译面判定); 首元素前零宽
 * 锚/断言作可空元素, 标志切换更新 i/x/s 跨分支携
 * 带; 首集未闭合时反向引用/子例程保守拒。phase59:
 * 条件/重置组首集=各分支首集并集 (单分支条件隐含
 * 空 else 保守可空, DEFINE 空可空, 断言条件本身主
 * 面计 bad)。phase63: 条件为绝对组号/命名组且占有
 * 量词处确定已设时单分支不隐含空 else、双分支 else
 * 死支不入首集/可空 (R/VERSION/断言条件保守)。
 * phase65: 相对条件 (?(-n))/(?(+n)) 后继组本身
 * (depth0) 且占有处至条件间组计数不变 (fwd_counter
 * >=0 为占有处组计数) 时按计数解析目标组同判定,
 * 前向相对未设另须 fwd_ok (顶层无捕获风险跳过)。
 * phase68: 后继组内嵌套条件计数跟踪 (st68 更新
 * 后计数/祖先组号与命名组/前置定义名/noauto/
 * 重置祖先保守), 祖先/前向确定未设 (无重入且
 * fwd_ok, 体内定义除外), 相对按更新后计数解析;
 * out68 回组内最大计数与定义命名组。phase70:
 * 后继组内 definite 掩码/命名表跟踪 (元素量词
 * 下限>=1 才入账, 分支交集, 条件死支不入,
 * out68 回组后 definite), 组内已闭合必现组后
 * 条件按确定已设判定。模型面 _group_first58
 * 同口径。 */
/* phase78: 后继组首集递归大局部量深度索引静态帧池:
 * 每层 cur/child/ein/eout 四份 uk_se_first68_t 与五组
 * 512 名表原在栈上 (~167KB/层), 深度 40 起 8MB 栈
 * 溢出 SIGSEGV, 深度 64 界到不了。帧池按 depth
 * 0..64 分槽, 递归层互不覆盖 (本函数仅自递归与
 * possessive_ok 单入口, 与既有 static ere/bnp 同
 * 非线程安全口径); 祖先 open/aname 64 表与深度界
 * 同源不另拓。 */
typedef struct {
    uk_se_first68_t cur68, child68, ein68, eout68;
    const char *sib_nm69[512]; size_t sib_nm_len69[512];
    const char *branch_def_names69[512];
    size_t branch_def_names_len69[512];
    const char *live_names70[512];
    size_t live_names_len70[512]; int live_names_num70[512];
    const char *seq_names70[512];
    size_t seq_names_len70[512]; int seq_names_num70[512];
    const char *elem_names70[512];
    size_t elem_names_len70[512]; int elem_names_num70[512];
} uk_se_first_frame78_t;
static uk_se_first_frame78_t uk_se_first_pool78[65];
#define cur68 (fr78->cur68)
#define child68 (fr78->child68)
#define ein68 (fr78->ein68)
#define eout68 (fr78->eout68)
#define sib_nm69 (fr78->sib_nm69)
#define sib_nm_len69 (fr78->sib_nm_len69)
#define branch_def_names69 (fr78->branch_def_names69)
#define branch_def_names_len69 (fr78->branch_def_names_len69)
#define live_names70 (fr78->live_names70)
#define live_names_len70 (fr78->live_names_len70)
#define live_names_num70 (fr78->live_names_num70)
#define seq_names70 (fr78->seq_names70)
#define seq_names_len70 (fr78->seq_names_len70)
#define seq_names_num70 (fr78->seq_names_num70)
#define elem_names70 (fr78->elem_names70)
#define elem_names_len70 (fr78->elem_names_len70)
#define elem_names_num70 (fr78->elem_names_num70)
static int uk_se_group_first58(const char *in, size_t j,
                               int caseless, int extended,
                               int dotall, int depth,
                               unsigned long long definite_mask,
                               unsigned long long define_mask,
                               long fwd_counter, int fwd_ok,
                               const char **name_ptr,
                               const size_t *name_len,
                               const int *name_num, int name_n,
                               unsigned char *set_out,
                               int *nullable_out,
                               size_t *end_out, int *rep_out,
                               const uk_se_first68_t *st68,
                               uk_se_first68_t *out68) {
    size_t i, named, fend;
    int fkind, ncase, next, ndot, v;
    int cond = 0, branches = 0, cond_definite = 0;
    int cond_false = 0;  /* phase64 确定未设 */
    uk_se_first_frame78_t *fr78;
    long own68 = 0, max_cnt68, reset_base68;
    const char *own_name68 = NULL;
    size_t own_name_len68 = 0;
    int is_reset68 = 0;
    if (depth < 0 || depth > 64 || in[j] != '(')
        return 0;  /* phase78 帧池槽界 */
    fr78 = &uk_se_first_pool78[depth];
    cur68 = *st68;
    memset(set_out, 0, 256);
    memset(out68, 0, sizeof *out68);
    out68->cnt = cur68.cnt;
    *nullable_out = 0; *rep_out = 1;
    if (!strncmp(in + j, "(?#", 3)) {
        const char *c = strchr(in + j + 3, ')');
        if (!c) return 0;
        *nullable_out = 1; *rep_out = 0;
        *end_out = (size_t)(c + 1 - in);
        out68->def70 = cur68.def70;  /* phase70 */
        out68->def_names_n70 = cur68.def_names_n70;
        { int q70; for (q70 = 0;
              q70 < cur68.def_names_n70; q70++) {
            out68->def_names70[q70] =
                cur68.def_names70[q70];
            out68->def_names_len70[q70] =
                cur68.def_names_len70[q70];
            out68->def_names_num70[q70] =
                cur68.def_names_num70[q70];
        } }
        return 1;
    }
    if (!strncmp(in + j, "(?:", 3) ||
        !strncmp(in + j, "(?>", 3)) {
        i = j + 3;
    } else if (!strncmp(in + j, "(?|", 3)) {
        /* phase68: 重置组占号同主面, 祖先含重置保守 */
        is_reset68 = 1; cur68.reset = 1;
        if (!cur68.noauto && cur68.cnt >= 0)
            own68 = ++cur68.cnt;
        i = j + 3;
    } else if (!strncmp(in + j, "(?(", 3)) {
        /* phase59: 条件组跳条件面入分支解析 */
        if (!strncmp(in + j, "(?(DEFINE)", 10)) {
            uk_se_cond_scan_t bs;
            static const char *bnp[16384];
            static size_t bnl[16384];
            int q;
            i = uk_se_skip_balanced58(in, j, extended);
            if (!i) return 0;
            uk_se_cond_scan(in, j + 10, 1, cur68.noauto,
                            extended,
                            cur68.cnt >= 0 ? (int)cur68.cnt
                                           : 0,
                            bnp, bnl, &bs);
            if (bs.reliable && !bs.x_toggle &&
                cur68.cnt >= 0) {
                out68->cnt = bs.total;
                for (q = 0; q < bs.name_n; q++) {
                    if (out68->iname_n < 512) {
                        out68->iname[out68->iname_n] =
                            bnp[q];
                        out68->iname_len[out68->iname_n++] =
                            bnl[q];
                    } else out68->iname_unknown = 1;
                }
            } else {
                out68->cnt = -1;
                out68->iname_unknown = 1;
            }
            *nullable_out = 1; *end_out = i;
            out68->def70 = cur68.def70;  /* phase70 */
            out68->def_names_n70 = cur68.def_names_n70;
            { int q70; for (q70 = 0;
                  q70 < cur68.def_names_n70; q70++) {
                out68->def_names70[q70] =
                    cur68.def_names70[q70];
                out68->def_names_len70[q70] =
                    cur68.def_names_len70[q70];
                out68->def_names_num70[q70] =
                    cur68.def_names_num70[q70];
            } }
            return 1;
        }
        cond = 1;
        if (!strncmp(in + j + 3, "(?=", 3) ||
            !strncmp(in + j + 3, "(?!", 3) ||
            !strncmp(in + j + 3, "(?<=", 4) ||
            !strncmp(in + j + 3, "(?<!", 4)) {
            i = uk_se_skip_balanced58(in, j + 3, extended);
            if (!i) return 0;
        } else {
            const char *c = strchr(in + j + 3, ')');
            if (!c) return 0;
            i = (size_t)(c + 1 - in);
            /* phase63: 绝对组号/命名组确定已设判定
             * (命名同 phase53 任一同名组确定已设);
             * phase64: 确定未设判定 (DEFINE 内定义组/
             * 顶层前向组) */
            /* phase68: 嵌套条件祖先/前向确定未设 */
            int nested68 = depth > 0 && cur68.cnt >= 0 &&
                fwd_ok && !cur68.reset &&
                uk_se_no_reentry68(in, j, depth, extended);
            uk_se_cond_scan_t bs68;
            static const char *bnp68[16384];
            static size_t bnl68[16384];
            int bs68_ok = 0;
            if (nested68) {
                uk_se_cond_scan(in, i, 1, cur68.noauto,
                                extended, (int)cur68.cnt,
                                bnp68, bnl68, &bs68);
                bs68_ok = bs68.reliable && !bs68.x_toggle;
            }
            if (in[j + 3] >= '0' && in[j + 3] <= '9') {
                size_t k = j + 3; long tv = 0; int dig = 0, q;
                while (in[k] >= '0' && in[k] <= '9') {
                    if (tv < 1000000)
                        tv = tv * 10 + (in[k] - '0');
                    k++; dig = 1;
                }
                if (dig && in[k] == ')' && tv >= 1 && tv <= 64 &&
                    ((definite_mask | cur68.def70) >>
                     (tv - 1)) & 1ULL)  /* phase70 */
                    cond_definite = 1;
                else if (dig && in[k] == ')' && tv >= 1 &&
                         tv <= 64 &&
                         (define_mask >> (tv - 1)) & 1ULL)
                    cond_false = 1;
                else if (dig && in[k] == ')' && nested68 &&
                         tv >= 1 && tv <= 64 &&
                         (cur68.sib69 >> (tv - 1)) & 1ULL &&
                         !((cur68.cur69 >> (tv - 1)) &
                           1ULL))
                    cond_false = 1;  /* phase69 兄弟组 */
                else if (dig && in[k] == ')' && depth == 0 &&
                         fwd_ok && fwd_counter >= 0 &&
                         tv > fwd_counter)
                    cond_false = 1;
                else if (dig && in[k] == ')' && nested68) {
                    for (q = 0; q < cur68.open_n; q++)
                        if (cur68.open[q] == tv)
                            cond_false = 1;
                    if (bs68_ok && tv > bs68.total)
                        cond_false = 1;
                }
            } else if ((in[j + 3] == '+' || in[j + 3] == '-') &&
                       in[j + 4] >= '0' && in[j + 4] <= '9') {
                /* phase65: 相对条件按占有处组计数解析 */
                size_t k = j + 4; long rv = 0, target;
                while (in[k] >= '0' && in[k] <= '9') {
                    if (rv < 1000000)
                        rv = rv * 10 + (in[k] - '0');
                    k++;
                }
                {
                    long base68 = depth == 0 ? fwd_counter
                                             : cur68.cnt;
                    target = in[j + 3] == '+'
                        ? base68 + rv : base68 - rv + 1;
                    if (in[k] == ')' && rv >= 1 &&
                        cur68.rel_ok && base68 >= 0 &&
                        (depth == 0 || nested68)) {
                        int q, is_open68 = 0;
                        for (q = 0; q < cur68.open_n; q++)
                            if (cur68.open[q] == target)
                                is_open68 = 1;
                        if (nested68 && is_open68)
                            cond_false = 1;
                        else if (target >= 1 &&
                                 target <= 64 &&
                                 ((definite_mask |
                                   cur68.def70) >>
                                  (target - 1)) & 1ULL)
                            cond_definite = 1;
                        else if (target >= 1 &&
                                 target <= 64 &&
                                 (define_mask >>
                                  (target - 1)) & 1ULL)
                            cond_false = 1;
                        else if (nested68 && target >= 1 &&
                                 target <= 64 &&
                                 (cur68.sib69 >>
                                  (target - 1)) & 1ULL &&
                                 !((cur68.cur69 >>
                                    (target - 1)) & 1ULL))
                            cond_false = 1;  /* phase69 */
                        else if (fwd_ok && target > base68 &&
                                 (depth == 0 ||
                                  (bs68_ok &&
                                   target > bs68.total)))
                            cond_false = 1;
                    }
                }
            } else if (in[j + 3] == '<' || in[j + 3] == '\'') {
                char cl = in[j + 3] == '<' ? '>' : '\'';
                const char *e = strchr(in + j + 4, cl);
                if (e && e > in + j + 4 && e[1] == ')') {
                    int q, hits = 0, alldef = 1;
                    for (q = 0; q < name_n; q++) {
                        int h = name_num[q];
                        if (name_len[q] !=
                                (size_t)(e - (in + j + 4)) ||
                            memcmp(name_ptr[q], in + j + 4,
                                    name_len[q]))
                            continue;
                        hits++;
                        if (h >= 1 && h <= 64 &&
                            ((definite_mask | cur68.def70) >>
                             (h - 1)) & 1ULL)
                            cond_definite = 1;
                    }
                    for (q = 0; q < cur68.def_names_n70;
                         q++)  /* phase70 组内命名 definite */
                        if (cur68.def_names_len70[q] ==
                                (size_t)(e - (in + j + 4)) &&
                            !memcmp(cur68.def_names70[q],
                                    in + j + 4,
                                    cur68.def_names_len70[q]))
                            cond_definite = 1;
                    for (q = 0; q < name_n; q++) {
                        int h = name_num[q];
                        if (name_len[q] !=
                                (size_t)(e - (in + j + 4)) ||
                            memcmp(name_ptr[q], in + j + 4,
                                    name_len[q]))
                            continue;
                        if (!(h >= 1 && h <= 64 &&
                              (define_mask >> (h - 1)) & 1ULL))
                            alldef = 0;
                    }
                    if (!cond_definite && hits && alldef)
                        cond_false = 1;
                    else if (!cond_definite && !hits &&
                             depth == 0 && fwd_ok &&
                             fwd_counter >= 0)
                        cond_false = 1;
                    else if (!cond_definite && !hits &&
                             nested68 &&
                             !cur68.iname_unknown) {
                        size_t tl = (size_t)(e -
                                             (in + j + 4));
                        int q, blocked68 = 0, anc68 = 0;
                        int body68 = 0;
                        for (q = 0; q < cur68.iname_n; q++)
                            if (cur68.iname_len[q] == tl &&
                                !memcmp(cur68.iname[q],
                                        in + j + 4, tl))
                                blocked68 = 1;
                        for (q = 0; q < cur68.aname_n; q++)
                            if (cur68.aname_len[q] == tl &&
                                !memcmp(cur68.aname[q],
                                        in + j + 4, tl))
                                anc68 = 1;
                        if (bs68_ok)
                            for (q = 0; q < bs68.name_n;
                                 q++)
                                if (bnl68[q] == tl &&
                                    !memcmp(bnp68[q],
                                            in + j + 4, tl))
                                    body68 = 1;
                        /* phase69: 兄弟名确定未设 */
                        {
                            int in_sib69 = 0, in_cur69 = 0;
                            if (!cur68.sib_names_unk69 &&
                                !cur68.cur_names_unk69) {
                                for (q = 0;
                                     q < cur68.sib_names_n69;
                                     q++)
                                    if (cur68.sib_names_len69[q] == tl &&
                                        !memcmp(cur68.sib_names69[q],
                                                in + j + 4, tl))
                                        in_sib69 = 1;
                                for (q = 0;
                                     q < cur68.cur_names_n69;
                                     q++)
                                    if (cur68.cur_names_len69[q] == tl &&
                                        !memcmp(cur68.cur_names69[q],
                                                in + j + 4, tl))
                                        in_cur69 = 1;
                            }
                            if ((in_sib69 && !in_cur69) ||
                                (!blocked68 &&
                                 (anc68 ||
                                  (bs68_ok && !body68))))
                                cond_false = 1;
                        }
                    }
                }
            }
        }
    } else if (!strncmp(in + j, "(?=", 3) ||
               !strncmp(in + j, "(?!", 3) ||
               !strncmp(in + j, "(?<=", 4) ||
               !strncmp(in + j, "(?<!", 4) ||
               !strncmp(in + j, "(?&", 3) ||
               !strncmp(in + j, "(?P>", 4) ||
               !strncmp(in + j, "(?P=", 4) ||
               !strncmp(in + j, "(*", 2)) {
        return 0;
    } else if ((named = uk_se_named_open56(in, j)) != 0) {
        i = named;
        /* phase68: 命名组占号入祖先表 */
        if (!strncmp(in + j, "(?P<", 4))
            own_name68 = in + j + 4;
        else if (!strncmp(in + j, "(?<", 3))
            own_name68 = in + j + 3;
        else own_name68 = in + j + 3;
        own_name_len68 = (size_t)(in + named - 1 -
                                  own_name68);
        if (cur68.cnt >= 0) own68 = ++cur68.cnt;
    } else if (uk_se_flag_parse56(in, j, caseless, extended,
                                  dotall, &fend, &fkind,
                                  &ncase, &next, &ndot)) {
        if (fkind != ':') return 0;
        caseless = ncase; extended = next; dotall = ndot;
        i = fend;
        cur68.noauto = uk_se_flag_noauto66(in, j, fend - 1,
                                           cur68.noauto);
    } else if (!strncmp(in + j, "(?", 2)) {
        return 0;
    } else {
        i = j + 1;
        if (!cur68.noauto && cur68.cnt >= 0)
            own68 = ++cur68.cnt;
    }
    /* phase68: 子元素祖先表/计数状态 */
    child68 = cur68;
    if (own68 && child68.open_n < 64)
        child68.open[child68.open_n++] = (int)own68;
    if (own_name68 && child68.aname_n < 64) {
        child68.aname[child68.aname_n] = own_name68;
        child68.aname_len[child68.aname_n++] =
            own_name_len68;
    }
    max_cnt68 = cur68.cnt;
    reset_base68 = cur68.cnt;
    /* phase69: 本组兄弟面/当前分支定义面 */
    unsigned long long sib_mask69 = cur68.sib69;
    int sib_nm_n69 = 0;  /* phase78 表在帧池 */
    int sib_nm_unk69 = cur68.sib_names_unk69;
    unsigned long long branch_def69 = 0;
    int branch_def_names_n69 = 0;  /* phase78 */
    int branch_def_names_unk69 = 0;
    /* phase70: 活分支 definite 交集状态 */
    unsigned long long live_def70 = 0;
    int live_names_n70 = 0;  /* phase78 表在帧池 */
    int live_seen70 = 0;
    {
        int q69;
        for (q69 = 0; q69 < cur68.sib_names_n69; q69++) {
            sib_nm69[sib_nm_n69] =
                cur68.sib_names69[q69];
            sib_nm_len69[sib_nm_n69++] =
                cur68.sib_names_len69[q69];
        }
    }
    if (own_name68) {
        out68->iname[0] = own_name68;
        out68->iname_len[0] = own_name_len68;
        out68->iname_n = 1;
    }
    for (;;) {  /* 分支 */
        if (is_reset68 && branches > 0)
            cur68.cnt = reset_base68;
        unsigned char seq_first[256];
        int seq_nullable = 1, seq_open = 1;
        branch_def69 = 0; branch_def_names_n69 = 0;
        branch_def_names_unk69 = 0; /* phase69 */
        /* phase70: 本分支 definite 起入口面 */
        unsigned long long seq_def70 = cur68.def70;
        int seq_names_n70 = cur68.def_names_n70;
        /* phase78 seq 表在帧池 */
        { int q70; for (q70 = 0;
              q70 < cur68.def_names_n70; q70++) {
            seq_names70[q70] = cur68.def_names70[q70];
            seq_names_len70[q70] =
                cur68.def_names_len70[q70];
            seq_names_num70[q70] =
                cur68.def_names_num70[q70];
        } }
        memset(seq_first, 0, 256);
        for (;;) {  /* 序列 */
            unsigned char eset[256];
            int enull, erep;
            size_t k;
            long qmin = -1;
            /* phase70: 元素组后 definite 暂存 */
            unsigned long long elem_def70 = 0;
            int elem_names_n70 = 0, elem_has70 = 0;
            /* phase78 elem 表在帧池 */
            i = uk_se_skip_ws(in, i, extended);
            if (!in[i]) return 0;
            if (in[i] == '|' || in[i] == ')') break;
            memset(eset, 0, 256);
            if (in[i] == '(' && !strncmp(in + i, "(?#", 3)) {
                const char *e = strchr(in + i + 3, ')');
                if (!e) return 0;
                i = (size_t)(e - in) + 1;
                enull = 1; erep = 0;
            } else if (in[i] == '(') {
                size_t eend, fend2;
                int fkind2, nc2, nx2, nd2;
                if (uk_se_flag_parse56(in, i, caseless,
                                       extended, dotall,
                                       &fend2, &fkind2,
                                       &nc2, &nx2, &nd2) &&
                    fkind2 == ')') {
                    /* phase58: 标志切换更新 i/x/s */
                    cur68.noauto = uk_se_flag_noauto66(
                        in, i, fend2 - 1, cur68.noauto);
                    caseless = nc2; extended = nx2;
                    dotall = nd2; i = fend2;
                    enull = 1; erep = 0;
                } else if (!seq_open) {
                    /* phase58: 首集闭合后不透明跳过 */
                    i = uk_se_skip_balanced58(in, i, extended);
                    if (!i) return 0;
                    enull = 1; erep = 1;
                    cur68.cnt = -1; max_cnt68 = -1;
                    cur68.iname_unknown = 1;
                } else if (!strncmp(in + i, "(?=", 3) ||
                           !strncmp(in + i, "(?!", 3) ||
                           !strncmp(in + i, "(?<=", 4) ||
                           !strncmp(in + i, "(?<!", 4)) {
                    /* phase58: 断言零宽, 本身主面判定 */
                    i = uk_se_skip_balanced58(in, i, extended);
                    if (!i) return 0;
                    enull = 1; erep = 0;
                    cur68.cnt = -1; max_cnt68 = -1;
                    cur68.iname_unknown = 1;
                } else {
                    ein68 = child68;  /* phase78 帧池 */
                    int q;
                    long cnt_before69 = cur68.cnt;
                    ein68.cnt = cur68.cnt;
                    /* phase69: 子元素兄弟/当前面 */
                    ein68.sib69 = sib_mask69;
                    ein68.sib_names_n69 = sib_nm_n69;
                    ein68.sib_names_unk69 = sib_nm_unk69;
                    for (q = 0; q < sib_nm_n69; q++) {
                        ein68.sib_names69[q] = sib_nm69[q];
                        ein68.sib_names_len69[q] =
                            sib_nm_len69[q];
                    }
                    ein68.cur69 = cur68.cur69 | branch_def69;
                    ein68.cur_names_n69 = 0;
                    ein68.cur_names_unk69 =
                        cur68.cur_names_unk69 ||
                        branch_def_names_unk69;
                    for (q = 0; q < cur68.cur_names_n69; q++)
                        if (ein68.cur_names_n69 < 512) /* phase77 */ {
                            ein68.cur_names69[
                                ein68.cur_names_n69] =
                                cur68.cur_names69[q];
                            ein68.cur_names_len69[
                                ein68.cur_names_n69++] =
                                cur68.cur_names_len69[q];
                        } else ein68.cur_names_unk69 = 1;
                    for (q = 0;
                         q < branch_def_names_n69; q++)
                        if (ein68.cur_names_n69 < 512) /* phase77 */ {
                            ein68.cur_names69[
                                ein68.cur_names_n69] =
                                branch_def_names69[q];
                            ein68.cur_names_len69[
                                ein68.cur_names_n69++] =
                                branch_def_names_len69[q];
                        } else ein68.cur_names_unk69 = 1;
                    ein68.noauto = cur68.noauto;
                    ein68.def70 = seq_def70;  /* phase70 */
                    ein68.def_names_n70 = seq_names_n70;
                    for (q = 0; q < seq_names_n70; q++) {
                        ein68.def_names70[q] =
                            seq_names70[q];
                        ein68.def_names_len70[q] =
                            seq_names_len70[q];
                        ein68.def_names_num70[q] =
                            seq_names_num70[q];
                    }
                    ein68.iname_n = cur68.iname_n;
                    ein68.iname_unknown =
                        cur68.iname_unknown;
                    for (q = 0; q < cur68.iname_n; q++) {
                        ein68.iname[q] = cur68.iname[q];
                        ein68.iname_len[q] =
                            cur68.iname_len[q];
                    }
                    if (!uk_se_group_first58(in, i, caseless,
                                             extended, dotall,
                                             depth + 1,
                                             definite_mask,
                                             define_mask,
                                             fwd_counter, fwd_ok,
                                             name_ptr, name_len,
                                             name_num, name_n,
                                             eset,
                                             &enull, &eend,
                                             &erep,
                                             &ein68, &eout68))
                        return 0;
                    i = eend;
                    /* phase68: 元素组计数/内名更新续用 */
                    cur68.cnt = eout68.cnt;
                    if (cur68.cnt < 0) max_cnt68 = -1;
                    else if (max_cnt68 >= 0 &&
                             cur68.cnt > max_cnt68)
                        max_cnt68 = cur68.cnt;
                    if (eout68.iname_unknown)
                        cur68.iname_unknown = 1;
                    for (q = 0; q < eout68.iname_n; q++) {
                        if (cur68.iname_n < 512) {
                            cur68.iname[cur68.iname_n] =
                                eout68.iname[q];
                            cur68.iname_len[
                                cur68.iname_n++] =
                                eout68.iname_len[q];
                        } else cur68.iname_unknown = 1;
                        if (out68->iname_n < 512) {
                            out68->iname[out68->iname_n] =
                                eout68.iname[q];
                            out68->iname_len[
                                out68->iname_n++] =
                                eout68.iname_len[q];
                        } else out68->iname_unknown = 1;
                    }
                    if (eout68.iname_unknown)
                        out68->iname_unknown = 1;
                    /* phase69: 本分支定义组号段/命名入账 */
                    if (cnt_before69 >= 0 &&
                        eout68.cnt >= 0) {
                        long num69;
                        for (num69 = cnt_before69 + 1;
                             num69 <= eout68.cnt; num69++)
                            if (num69 <= 64)
                                branch_def69 |=
                                    1ULL << (num69 - 1);
                    }
                    for (q = 0; q < eout68.iname_n; q++)
                        if (branch_def_names_n69 < 512) /* phase77 */ {
                            branch_def_names69[
                                branch_def_names_n69] =
                                eout68.iname[q];
                            branch_def_names_len69[
                                branch_def_names_n69++] =
                                eout68.iname_len[q];
                        } else
                            branch_def_names_unk69 = 1;
                    if (eout68.iname_unknown)
                        branch_def_names_unk69 = 1;
                    elem_has70 = 1;  /* phase70 */
                    elem_def70 = eout68.def70;
                    elem_names_n70 =
                        eout68.def_names_n70;
                    for (q = 0; q < elem_names_n70; q++) {
                        elem_names70[q] =
                            eout68.def_names70[q];
                        elem_names_len70[q] =
                            eout68.def_names_len70[q];
                        elem_names_num70[q] =
                            eout68.def_names_num70[q];
                    }
                }
            } else if (in[i] == '[') {
                int has_comp, known;
                size_t eend;
                known = uk_se_class_set(in, i, caseless, eset,
                                        &eend, &has_comp);
                if (!eend || (!known && seq_open))
                    return 0;
                if (!known) memset(eset, 0, 256);
                i = eend; enull = 0; erep = 1;
            } else if (in[i] == '.') {
                for (v = 1; v <= 255; v++) eset[v] = 1;
                if (!dotall) eset['\n'] = 0;
                i++; enull = 0; erep = 1;
            } else if (in[i] == '^' || in[i] == '$') {
                i++; enull = 1; erep = 0;
            } else if (strchr("*+?", in[i])) {
                return 0;
            } else if (in[i] == '\\') {
                char ec = in[i + 1];
                int val;
                size_t eend;
                if (!ec) return 0;
                if (strchr("bBAzZKG", ec)) {
                    /* phase58: 零宽锚可空元素 */
                    i += 2; enull = 1; erep = 0;
                } else if ((ec >= '1' && ec <= '9') ||
                           ec == 'g' || ec == 'k') {
                    /* phase58: 反向引用仅首集闭合后 */
                    if (seq_open) return 0;
                    if ((ec == 'g' || ec == 'k') &&
                        (in[i + 2] == '{' || in[i + 2] == '<' ||
                         in[i + 2] == '\'')) {
                        char close = in[i + 2] == '{' ? '}' :
                                     in[i + 2] == '<' ? '>' :
                                     '\'';
                        const char *e = strchr(in + i + 3,
                                               close);
                        if (!e) return 0;
                        i = (size_t)(e - in) + 1;
                    } else i += 2;
                    enull = 1; erep = 1;
                } else if (ec == 'X') {
                    for (v = 1; v <= 255; v++) eset[v] = 1;
                    i += 2; enull = 0; erep = 1;
                } else if (ec == 'Q') {
                    const char *c = strstr(in + i + 2, "\\E");
                    size_t qend = c ? (size_t)(c - in)
                                    : strlen(in);
                    if (qend == i + 2) {
                        enull = 1; erep = 0;
                    } else {
                        eset[(unsigned char)in[i + 2]] = 1;
                        if (caseless)
                            uk_se_set_close_case(eset);
                        enull = 0; erep = 1;
                    }
                    i = c ? qend + 2 : qend;
                } else if (ec == 'C') {
                    for (v = 1; v <= 255; v++) eset[v] = 1;
                    i += 2; enull = 0; erep = 1;
                } else if (ec == 'N' && in[i + 2] != '{') {
                    for (v = 1; v <= 255; v++) eset[v] = 1;
                    eset['\n'] = 0;
                    i += 2; enull = 0; erep = 1;
                } else if (ec == 'R') {
                    eset['\n'] = eset['\x0b'] = eset['\f'] =
                        eset['\r'] = 1;
                    i += 2; enull = 0; erep = 1;
                } else {
                    int known = uk_se_atom_set(in, i, caseless,
                                               eset, &val,
                                               &eend);
                    if (!eend || eend <= i ||
                        (!known && seq_open))
                        return 0;
                    if (!known) memset(eset, 0, 256);
                    i = eend; enull = 0; erep = 1;
                }
            } else {
                eset[(unsigned char)in[i]] = 1;
                if (caseless) uk_se_set_close_case(eset);
                i++; enull = 0; erep = 1;
            }
            /* 量词 (含懒惰/占有后缀), 畸形 { 作字面 */
            k = uk_se_skip_ws(in, i, extended);
            if (in[k] == '*' || in[k] == '+' ||
                in[k] == '?') {
                qmin = in[k] == '+' ? 1 : 0;
                k++;
            } else if (in[k] == '{') {
                size_t q = k + 1;
                int dig = 0;
                long mn = 0;
                while (in[q] >= '0' && in[q] <= '9') {
                    if (mn < 1000000)
                        mn = mn * 10 + (in[q] - '0');
                    q++; dig = 1;
                }
                if (in[q] == ',') {
                    q++;
                    while (in[q] >= '0' && in[q] <= '9') q++;
                }
                if (dig && in[q] == '}') {
                    qmin = mn; k = q + 1;
                }
            }
            if (qmin >= 0) {
                if (!erep) return 0;
                if (in[k] == '?' || in[k] == '+') k++;
                i = k;
                if (qmin == 0) enull = 1;
            }
            if (elem_has70 && qmin != 0) {
                /* phase70: 下限>=1 元素 definite 入账 */
                int q70, r70;
                seq_def70 |= elem_def70;
                for (q70 = 0; q70 < elem_names_n70;
                     q70++) {
                    int dup70 = 0;
                    for (r70 = 0; r70 < seq_names_n70;
                         r70++)
                        if (seq_names_len70[r70] ==
                                elem_names_len70[q70] &&
                            seq_names_num70[r70] ==
                                elem_names_num70[q70] &&
                            !memcmp(seq_names70[r70],
                                    elem_names70[q70],
                                    elem_names_len70[q70]))
                            dup70 = 1;
                    if (!dup70 && seq_names_n70 < 512) /* phase77 */ {
                        seq_names70[seq_names_n70] =
                            elem_names70[q70];
                        seq_names_len70[seq_names_n70] =
                            elem_names_len70[q70];
                        seq_names_num70[seq_names_n70++] =
                            elem_names_num70[q70];
                    }
                }
            }
            if (seq_open) {
                for (v = 1; v <= 255; v++)
                    if (eset[v]) seq_first[v] = 1;
                if (!enull) seq_open = 0;
            }
            if (!enull) seq_nullable = 0;
        }
        if (!(cond_definite && branches >= 1) &&
            !(cond_false && branches == 0)) {
            /* phase63: 确定已设 else 死支不入首集/可空 ;
             * phase64: 确定未设 yes 死支同理 */
            for (v = 1; v <= 255; v++)
                if (seq_first[v]) set_out[v] = 1;
            if (seq_nullable) *nullable_out = 1;
            /* phase70: 活分支 definite 交集 (命名按名) */
            if (!live_seen70) {
                int q70;
                live_seen70 = 1;
                live_def70 = seq_def70;
                live_names_n70 = seq_names_n70;
                for (q70 = 0; q70 < seq_names_n70; q70++) {
                    live_names70[q70] = seq_names70[q70];
                    live_names_len70[q70] =
                        seq_names_len70[q70];
                    live_names_num70[q70] =
                        seq_names_num70[q70];
                }
            } else {
                int q70, r70, w70 = 0;
                live_def70 &= seq_def70;
                for (q70 = 0; q70 < live_names_n70;
                     q70++) {
                    int found70 = 0;
                    for (r70 = 0; r70 < seq_names_n70;
                         r70++)
                        if (seq_names_len70[r70] ==
                                live_names_len70[q70] &&
                            !memcmp(seq_names70[r70],
                                    live_names70[q70],
                                    live_names_len70[q70]))
                            found70 = 1;
                    if (found70) {
                        live_names70[w70] =
                            live_names70[q70];
                        live_names_len70[w70] =
                            live_names_len70[q70];
                        live_names_num70[w70++] =
                            live_names_num70[q70];
                    }
                }
                live_names_n70 = w70;
            }
        }
        branches++;
        if (cur68.cnt < 0) max_cnt68 = -1;
        else if (max_cnt68 >= 0 && cur68.cnt > max_cnt68)
            max_cnt68 = cur68.cnt;
        if (in[i] == '|') {
            /* phase69: 本分支定义转兄弟面 */
            int q69;
            sib_mask69 |= branch_def69;
            for (q69 = 0; q69 < branch_def_names_n69;
                 q69++)
                if (sib_nm_n69 < 512) /* phase77 */ {
                    sib_nm69[sib_nm_n69] =
                        branch_def_names69[q69];
                    sib_nm_len69[sib_nm_n69++] =
                        branch_def_names_len69[q69];
                } else sib_nm_unk69 = 1;
            if (branch_def_names_unk69)
                sib_nm_unk69 = 1;
            i++; continue;
        }
        if (cond && branches == 1 && !cond_definite)
            *nullable_out = 1;  /* phase59: 隐含空 else */
        *end_out = i + 1;
        out68->cnt = max_cnt68;
        /* phase70: 单分支未决定/确定未设回入口,
         * 本组占号闭合即确定已设 */
        if ((cond && branches == 1 && !cond_definite) ||
            !live_seen70) {
            int q70;
            out68->def70 = cur68.def70;
            out68->def_names_n70 = cur68.def_names_n70;
            for (q70 = 0; q70 < cur68.def_names_n70;
                 q70++) {
                out68->def_names70[q70] =
                    cur68.def_names70[q70];
                out68->def_names_len70[q70] =
                    cur68.def_names_len70[q70];
                out68->def_names_num70[q70] =
                    cur68.def_names_num70[q70];
            }
        } else {
            int q70;
            out68->def70 = live_def70;
            out68->def_names_n70 = live_names_n70;
            for (q70 = 0; q70 < live_names_n70; q70++) {
                out68->def_names70[q70] =
                    live_names70[q70];
                out68->def_names_len70[q70] =
                    live_names_len70[q70];
                out68->def_names_num70[q70] =
                    live_names_num70[q70];
            }
        }
        if (own68 >= 1 && own68 <= 64)
            out68->def70 |= 1ULL << (own68 - 1);
        /* phase77: definite 命名入账不绑组号掩码界,
         * 表 512 与异名槽对齐 (组号 >64 同入账) */
        if (own68 >= 1) {
            if (own_name68 &&
                out68->def_names_n70 < 512) {
                int q70, dup70 = 0;
                for (q70 = 0;
                     q70 < out68->def_names_n70; q70++)
                    if (out68->def_names_len70[q70] ==
                            own_name_len68 &&
                        out68->def_names_num70[q70] ==
                            (int)own68 &&
                        !memcmp(out68->def_names70[q70],
                                own_name68,
                                own_name_len68))
                        dup70 = 1;
                if (!dup70) {
                    out68->def_names70[
                        out68->def_names_n70] = own_name68;
                    out68->def_names_len70[
                        out68->def_names_n70] =
                        own_name_len68;
                    out68->def_names_num70[
                        out68->def_names_n70++] =
                        (int)own68;
                }
            }
        }
        return 1;
    }
}
#undef cur68
#undef child68
#undef ein68
#undef eout68
#undef sib_nm69
#undef sib_nm_len69
#undef branch_def_names69
#undef branch_def_names_len69
#undef live_names70
#undef live_names_len70
#undef live_names_num70
#undef seq_names70
#undef seq_names_len70
#undef seq_names_num70
#undef elem_names70
#undef elem_names_len70
#undef elem_names_num70
/* phase60: 断言冗余判定, 回决定/恒真恒假/末位后: 空断言
 * (?=)/(?<=) 恒真、(?!) /(?<!) 恒假 ((?x) 空白体同空);
 * 纯字面体前向断言后继必现字面串前缀覆盖体恒真 (否定
 * 恒假), 后继首字必现且与体首字异恒假 (否定恒真);
 * 后向断言紧邻前置必现字面串后缀覆盖体/末字异同理
 * (前置串首字若为转义字母面丢弃, 量词/组界自然截断)。
 * phase62: 后向前置必现单字原子序列同判 (前置量词
 * 精确展开/下限截断, 可空/组/点前置不保证)。
 * phase61: 体扩单字原子序列 (字面/类/类转义/转义字面/
 * 属性), 前向后继必现单字原子集逐位子集恒真/任一位
 * 不交恒假 (后继量词精确计数展开, 下限计数后截断),
 * 后向紧邻字面串逐位同判 (串短于体后缀对齐不交亦
 * 恒假); 体量词/组/点/反向引用、后继组/可空、(?x)
 * 非空体、caseless 属性不决定, 主面计 bad。
 * 模型面 _assert_redundant 同口径。 */
static int uk_se_assert_plain(char c) {
    return c && !strchr(".*+?()|[]{}^$\\", c);
}
/* phase61: 单字原子字节集 (4x64 位集), 已知回 1 */
static int uk_se_assert_atom(const char *in, size_t p,
                             int caseless,
                             unsigned long long set[4],
                             size_t *end_out) {
    unsigned char buf[256];
    int v;
    memset(buf, 0, 256);
    memset(set, 0, 4 * sizeof(unsigned long long));
    if (!in[p]) return 0;
    if (uk_se_assert_plain(in[p])) {
        buf[(unsigned char)in[p]] = 1;
        if (caseless) uk_se_set_close_case(buf);
        *end_out = p + 1;
    } else if (in[p] == '[') {
        int has_comp;
        if (!uk_se_class_set(in, p, caseless, buf, end_out,
                             &has_comp) || *end_out <= p)
            return 0;
    } else if (in[p] == '\\' && in[p + 1]) {
        char e = in[p + 1];
        int val;
        if (strchr("dDwWsShHvVnrtfaecx", e) ||
            (e == 'o' && in[p + 2] == '{') ||
            (e == 'N' && !strncmp(in + p + 2, "{U+", 3)) ||
            ((e == 'p' || e == 'P') && !caseless)) {
            if (!uk_se_atom_set(in, p, caseless, buf, &val,
                                end_out) || *end_out <= p)
                return 0;
        } else if (e == 'N') {
            for (v = 1; v <= 255; v++) buf[v] = v != '\n';
            *end_out = p + 2;
        } else if (e == 'C') {
            for (v = 1; v <= 255; v++) buf[v] = 1;
            *end_out = p + 2;
        } else if (!((e >= 'A' && e <= 'Z') ||
                     (e >= 'a' && e <= 'z') ||
                     (e >= '0' && e <= '9'))) {
            buf[(unsigned char)e] = 1;
            if (caseless) uk_se_set_close_case(buf);
            *end_out = p + 2;
        } else return 0;
    } else return 0;
    for (v = 1; v <= 255; v++)
        if (buf[v]) set[v >> 6] |= 1ULL << (v & 63);
    return 1;
}
static int uk_se_assert_subset(const unsigned long long *a,
                               const unsigned long long *b) {
    int w;
    for (w = 0; w < 4; w++) if (a[w] & ~b[w]) return 0;
    return 1;
}
static int uk_se_assert_disjoint(const unsigned long long *a,
                                 const unsigned long long *b) {
    int w;
    for (w = 0; w < 4; w++) if (a[w] & b[w]) return 0;
    return 1;
}
/* phase88: 断言体内 DEFINE 元素子集校验 (销 phase87
 * 候选 2): DEFINE 恒空, 体内捕获/命名/原子/类/转义/
 * 量词/分支 (嵌套组内)/标志 imsU/注释/嵌套 DEFINE/
 * 子例程调用 (目标存在校验同 phase87) 允许; DEFINE
 * 顶层分支/条件组/分支重置/断言/反向引用/坏构造
 * 保守未决定计 bad。捕获增量与命名 (号=基+序) 入账,
 * 模型面 _define_subset88 同口径。 */
static const char *uk_se_assert_name88_ptr[16384];
static size_t uk_se_assert_name88_len[16384];
static int uk_se_assert_name88_num[16384];
static int uk_se_assert_name88_n;
static int uk_se_call88_ok(long base88, long v88, int rel88,
                           int total88) {
    long tgt88 = rel88 > 0 ? base88 + v88 :
                 rel88 < 0 ? base88 - v88 + 1 : v88;
    if (v88 > 99999) return 0;
    return rel88 ? (v88 >= 1 && tgt88 >= 1 &&
                    tgt88 <= total88)
                 : tgt88 <= total88;
}
/* phase90: (?x) 空白/注释跳过 (类/\Q/转义面由调用方
 * 原子处理, 不在此跳), 模型面 _x_skip90 同口径 */
static size_t uk_se_x_skip90(const char *in, size_t p) {
    for (;;) {
        while (in[p] && strchr(" \t\n\r\x0b\f", in[p])) p++;
        if (in[p] != '#') break;
        while (in[p] && in[p] != '\n') p++;
    }
    return p;
}
/* phase91: (?x) 后向断言前置空白/注释面: 空白/# 注释
 * 与 (?#...) 注释组同为零宽忽略 (注释组首个 ) 闭合);
 * 前置候选原子须不在 # 注释内 (候选前同行未转义 #
 * 保守拒, (?#...) 内 # 除外), 且候选前无未转义 |
 * (交替分支前置不保证, 类/\Q/DEFINE 内 | 同保守拒)。
 * 模型面 _x_skip91/_x_pred_guard91 同口径。 */
static size_t uk_se_x_skip91(const char *in, size_t p) {
    for (;;) {
        p = uk_se_x_skip90(in, p);
        if (strncmp(in + p, "(?#", 3)) break;
        {   const char *q = strchr(in + p + 3, ')');
            if (!q) break;
            p = (size_t)(q - in) + 1;
        }
    }
    return p;
}
static int uk_se_x_pred_guard91(const char *in, size_t p0) {
    size_t k = 0;
    while (k < p0) {
        size_t bs = 0;
        if (!strncmp(in + k, "(?#", 3)) {
            const char *q = strchr(in + k + 3, ')');
            if (!q || (size_t)(q - in) >= p0) return 0;
            k = (size_t)(q - in) + 1;
            continue;
        }
        while (k > bs && in[k - bs - 1] == '\\') bs++;
        if (!(bs & 1) && in[k] == '#') {
            const char *q = strchr(in + k, '\n');
            if (!q || (size_t)(q - in) >= p0) return 0;
            k = (size_t)(q - in) + 1;
            continue;
        }
        if (!(bs & 1) && in[k] == '|') return 0;
        k++;
    }
    return 1;
}
/* phase92: 后向断言组/旗组前置面 (销 phase91 候选
 * 3): 组体必现单字原子序列 (捕获/非捕获/原子/命名/
 * 作用域旗组/嵌套组) 逆序后缀对齐; 组内可空/变量
 * 量词元素截断其前序列 (后缀仍必现), 交替/反向引用/
 * 断言/DEFINE 等保守未决定。旗组/注释组/空组零宽
 * 透明: 旗组含 x 切换或 -i 时前置状态未知保守拒
 * (a(?x) 空格字面、(?i)A(?-i) 集下近似均不冒充),
 * 其余 imsU 开旗前置集以断言处 caseless 上近似安全。
 * phase93: 组内交替共同后缀 (销 phase92 候选 3):
 * 各分支必现序列逆序对齐逐位并集, 保证长度取分支
 * 最短; exact_out 定长面 (序列长恒等于组消费长)
 * 才许调用方向前续找/多拷贝展开, 非定长 (不等长
 * 交替/嵌套截断/变量量词) 只认后缀且截断其前,
 * 空序列非定长不作零宽透明。分支间 x 切换或 -i
 * 保守拒 (旗状态跨分支口径不冒充), 开 i 上近似
 * 安全。模型面 _pred_group92 同口径。
 * phase94: 空分支/可空分支并集后缀 (销 phase93
 * 候选 3): 分支末字可能集 poss94 与必非空
 * min1/可非空 could 同账 (元素可空时末字并入
 * 前缀末字, 分支合并逐位并集/min1 全支/could
 * 任支); 必现序列空但必非空时 poss 合成末字
 * 保证集且非定长不续找。空序列/可空元素由
 * 调用方与组前末字并集对齐一拷贝。 */
static void uk_se_pred_merge93(unsigned long long seq[][4],
                               int *cn, int *all_exact,
                               int *equal_len, int *first_len,
                               int branches,
                               unsigned long long bseq[][4],
                               int bn, int bexact) {
    int k, w, nl;
    if (!branches) {
        memcpy(seq, bseq, (size_t)bn * sizeof(seq[0]));
        *cn = bn; *all_exact = bexact;
        *equal_len = 1; *first_len = bn;
        return;
    }
    if (bn != *first_len) *equal_len = 0;
    if (!bexact) *all_exact = 0;
    nl = *cn < bn ? *cn : bn;
    for (k = 0; k < nl; k++)
        for (w = 0; w < 4; w++)
            seq[k][w] = seq[*cn - nl + k][w] |
                        bseq[bn - nl + k][w];
    *cn = nl;
}
/* phase94: 分支末字可能集并入合并账 */
static void uk_se_pred_poss_merge94(
        unsigned long long mposs[4], int *mknown,
        int *mmin1, int *mcould, int branches,
        const unsigned long long bposs[4], int bknown,
        int bmin1, int bcould) {
    int w;
    if (!branches) {
        for (w = 0; w < 4; w++) mposs[w] = bposs[w];
        *mknown = bknown; *mmin1 = bmin1;
        *mcould = bcould;
        return;
    }
    for (w = 0; w < 4; w++) mposs[w] |= bposs[w];
    *mknown = *mknown && bknown;
    *mmin1 = *mmin1 && bmin1;
    *mcould = *mcould || bcould;
}
static int uk_se_pred_group92(const char *in, size_t p,
                              int caseless, int extended,
                              unsigned long long seq[][4],
                              int *nseq_out, size_t *end_out,
                              int *exact_out, int depth,
                              unsigned long long poss94[4],
                              int *poss_known94, int *min1_94,
                              int *could94) {
    size_t i;
    int lcase = caseless, lext = extended, n = 0;
    int bn93 = 0, bexact93 = 1, branches93 = 0;
    int all_exact93 = 1, equal_len93 = 1, first_len93 = 0;
    int base_case93, base_ext93;
    /* phase94: 分支/合并末字可能集账 */
    unsigned long long bposs94[4] = {0, 0, 0, 0};
    unsigned long long mposs94[4] = {0, 0, 0, 0};
    int bknown94 = 1, bmin1_94 = 0, bcould94 = 0;
    int mknown94 = 1, mmin1_94 = 0, mcould94 = 0;
    static unsigned long long bseq93[17][1024][4];
    *nseq_out = 0; *exact_out = 1;
    poss94[0] = poss94[1] = poss94[2] = poss94[3] = 0;
    *poss_known94 = 1; *min1_94 = 0; *could94 = 0;
    if (depth > 16 || in[p] != '(') return 0;
    if (!strncmp(in + p, "(?#", 3)) {
        const char *q = strchr(in + p + 3, ')');
        if (!q) return 0;
        *end_out = (size_t)(q - in) + 1;
        return 1;
    }
    if (in[p + 1] != '?') {
        i = p + 1;
    } else if (!strncmp(in + p, "(?:", 3) ||
               !strncmp(in + p, "(?>", 3)) {
        i = p + 3;
    } else if (!strncmp(in + p, "(?P<", 4) ||
               !strncmp(in + p, "(?<", 3) ||
               !strncmp(in + p, "(?'", 3)) {
        size_t j = p + (in[p + 2] == 'P' ? 4 : 3);
        char close92 = in[p + 2] == '\'' ? '\'' : '>';
        if (close92 == '>' && (in[j] == '=' || in[j] == '!'))
            return 0;
        if (!((in[j] >= 'A' && in[j] <= 'Z') ||
              (in[j] >= 'a' && in[j] <= 'z') ||
              in[j] == '_'))
            return 0;
        while (in[j] && in[j] != close92) {
            if (!((in[j] >= 'A' && in[j] <= 'Z') ||
                  (in[j] >= 'a' && in[j] <= 'z') ||
                  (in[j] >= '0' && in[j] <= '9') ||
                  in[j] == '_'))
                return 0;
            j++;
        }
        if (in[j] != close92) return 0;
        i = j + 1;
    } else {
        /* 作用域/旗组 imsxU */
        size_t j = p + 2;
        int neg = 0, letters = 0, has_x = 0, neg_i = 0;
        int ncase = caseless, next = extended;
        while (in[j] && strchr("imsUx-", in[j])) {
            if (in[j] == '-') {
                if (neg) return 0;
                neg = 1;
            } else {
                letters++;
                if (in[j] == 'x') {
                    has_x = 1; next = !neg;
                }
                if (in[j] == 'i') {
                    if (neg) neg_i = 1;
                    ncase = !neg;
                }
            }
            j++;
        }
        if (!letters || in[j - 1] == '-' ||
            (in[j] != ':' && in[j] != ')'))
            return 0;
        if (in[j] == ')') {
            if (has_x || neg_i) return 0;
            *end_out = j + 1;
            return 1;
        }
        lcase = ncase; lext = next;
        i = j + 1;
    }
    base_case93 = lcase; base_ext93 = lext;
    for (;;) {
        static unsigned long long sub92[17][1024][4];
        int nsub = 0, truncate = 0, subexact93 = 1;
        unsigned long long subposs94[4] = {0, 0, 0, 0};
        int subknown94 = 1, submin1_94 = 0, subcould94 = 0;
        long copies = 1;
        size_t e, adv;
        if (lext) i = uk_se_x_skip91(in, i);
        if (!in[i]) return 0;
        if (in[i] == ')') {
            uk_se_pred_merge93(seq, &n, &all_exact93,
                               &equal_len93, &first_len93,
                               branches93, bseq93[depth],
                               bn93, bexact93);
            uk_se_pred_poss_merge94(
                mposs94, &mknown94, &mmin1_94, &mcould94,
                branches93, bposs94, bknown94,
                bmin1_94, bcould94);
            *exact_out = all_exact93 && equal_len93;
            /* phase94: 序列空但必非空, 末字并集合成
             * 保证集, 非定长不向前续找 */
            if (!n && mmin1_94 && mknown94 && mcould94) {
                memcpy(seq[0], mposs94, sizeof(seq[0]));
                n = 1; *exact_out = 0;
            }
            *nseq_out = n;
            memcpy(poss94, mposs94, sizeof(mposs94));
            *poss_known94 = mknown94;
            *min1_94 = mmin1_94; *could94 = mcould94;
            *end_out = i + 1;
            return 1;
        }
        if (in[i] == '|') {
            /* phase93: 分支间旗状态: x 切换/-i 保守拒 */
            if (lext != base_ext93 ||
                (base_case93 && !lcase))
                return 0;
            uk_se_pred_merge93(seq, &n, &all_exact93,
                               &equal_len93, &first_len93,
                               branches93, bseq93[depth],
                               bn93, bexact93);
            uk_se_pred_poss_merge94(
                mposs94, &mknown94, &mmin1_94, &mcould94,
                branches93, bposs94, bknown94,
                bmin1_94, bcould94);
            branches93++; bn93 = 0; bexact93 = 1;
            bposs94[0] = bposs94[1] = bposs94[2] =
                bposs94[3] = 0;
            bknown94 = 1; bmin1_94 = 0; bcould94 = 0;
            i++;
            continue;
        }
        if (in[i] == '(') {
            if (!uk_se_pred_group92(in, i, lcase, lext,
                                    sub92[depth], &nsub, &e,
                                    &subexact93, depth + 1,
                                    subposs94, &subknown94,
                                    &submin1_94, &subcould94))
                return 0;
            /* 组内旗组/注释/空组: 旗状态精确跟踪
             * (phase93: 空序列非定长不作零宽透明) */
            if (!nsub && subexact93) {
                if (!strncmp(in + i, "(?", 2) &&
                    strncmp(in + i, "(?#", 3) &&
                    in[e - 1] == ')' &&
                    !memchr(in + i, ':', e - i)) {
                    size_t j = i + 2;
                    int neg = 0;
                    while (in[j] && strchr("imsUx-", in[j])) {
                        if (in[j] == '-') neg = 1;
                        else if (in[j] == 'i') lcase = !neg;
                        else if (in[j] == 'x') lext = !neg;
                        j++;
                    }
                }
                i = e;
                continue;
            }
        } else {
            if (!uk_se_assert_atom(in, i, lcase,
                                   sub92[depth][0], &e))
                return 0;
            nsub = 1;
            memcpy(subposs94, sub92[depth][0],
                   sizeof(subposs94));
            subknown94 = 1; submin1_94 = 1; subcould94 = 1;
        }
        adv = e;
        if (lext) adv = uk_se_x_skip91(in, adv);
        if (in[adv] == '*' || in[adv] == '?') {
            truncate = 1; copies = 0; adv++;
            if (lext) adv = uk_se_x_skip91(in, adv);
            if (in[adv] == '?' || in[adv] == '+') adv++;
        } else if (in[adv] == '+') {
            truncate = 1; copies = 1; adv++;
            if (lext) adv = uk_se_x_skip91(in, adv);
            if (in[adv] == '?' || in[adv] == '+') adv++;
        } else if (in[adv] == '{') {
            size_t r = adv + 1;
            long mn = 0, mx = -1;
            int dig = 0;
            if (lext) r = uk_se_x_skip91(in, r);
            while (in[r] >= '0' && in[r] <= '9') {
                if (mn < 1000000)
                    mn = mn * 10 + (in[r] - '0');
                r++; dig = 1;
            }
            if (lext) r = uk_se_x_skip91(in, r);
            if (dig && in[r] == ',') {
                int d2 = 0;
                r++; mx = 0;
                if (lext) r = uk_se_x_skip91(in, r);
                while (in[r] >= '0' && in[r] <= '9') {
                    if (mx < 1000000)
                        mx = mx * 10 + (in[r] - '0');
                    r++; d2 = 1;
                }
                if (!d2) mx = -1;
                if (lext) r = uk_se_x_skip91(in, r);
            } else if (dig) mx = mn;
            if (dig && in[r] == '}') {
                if (mx >= 0 && mx < mn) return 0;
                copies = mn;
                truncate = mn == 0 || mx < 0 || mx > mn;
                adv = r + 1;
                if (lext) adv = uk_se_x_skip91(in, adv);
                if (in[adv] == '?' || in[adv] == '+') adv++;
            }
        }
        /* phase94: 末字可能集随元素/量词更新: 可空
         * 元素末字并入前缀末字, 必非空元素末字单认 */
        {
            unsigned long long nposs94[4] = {0, 0, 0, 0};
            int w94;
            if (copies == 0 || !submin1_94) {
                if (bcould94)
                    for (w94 = 0; w94 < 4; w94++)
                        nposs94[w94] |= bposs94[w94];
                if (subcould94)
                    for (w94 = 0; w94 < 4; w94++)
                        nposs94[w94] |= subposs94[w94];
                bknown94 = bknown94 && subknown94;
            } else {
                for (w94 = 0; w94 < 4; w94++)
                    nposs94[w94] = subposs94[w94];
                bknown94 = subknown94;
            }
            memcpy(bposs94, nposs94, sizeof(bposs94));
            if (copies > 0)
                bmin1_94 = bmin1_94 || submin1_94;
            bcould94 = bcould94 || subcould94;
        }
        /* phase93: 非定长元素只认一拷贝后缀并截断其前 */
        if (!subexact93) {
            truncate = 1;
            if (copies > 1) copies = 1;
        }
        if (truncate) { bn93 = 0; bexact93 = 0; }
        if (copies > 1025) copies = 1025;
        while (copies-- > 0) {
            int k;
            for (k = 0; k < nsub; k++) {
                if (bn93 >= 1024) {
                    memmove(bseq93[depth],
                            bseq93[depth] + 1,
                            1023 * sizeof(seq[0]));
                    bn93 = 1023; bexact93 = 0;
                }
                memcpy(bseq93[depth][bn93++],
                       sub92[depth][k], sizeof(seq[0]));
            }
        }
        i = adv;
    }
}
static int uk_se_define_subset88(const char *in, size_t start,
                                 size_t end, long base88,
                                 int noauto88, int total88,
                                 const char **pname88,
                                 const size_t *plen88,
                                 int pname_n88,
                                 int *delta_out, int ext90) {
    size_t i = start;
    int depth = 0, delta = 0, repeatable = 0;
    while (i < end) {
        char c;
        /* phase90: (?x) DEFINE/死分支体内空白/注释忽略
         * (量词前空白同忽略, repeatable 保留); 注释
         * 吞过 end (闭合在注释内) 保守未决定 */
        if (ext90) {
            i = uk_se_x_skip90(in, i);
            if (i > end) return 0;
            if (i == end) break;
        }
        c = in[i];
        if (c == '|') {
            if (!depth) return 0;   /* DEFINE 顶层分支畸形 */
            i++; repeatable = 0; continue;
        }
        if (c == '*' || c == '+' || c == '?') {
            if (!repeatable) return 0;
            i++;
            if (i < end && (in[i] == '?' || in[i] == '+')) i++;
            repeatable = 0; continue;
        }
        if (c == '{') {
            size_t j = i + 1; long mn = 0, mx = -1; int dig = 0;
            while (j < end && in[j] >= '0' && in[j] <= '9') {
                if (mn < 1000000) mn = mn * 10 + (in[j] - '0');
                j++; dig = 1;
            }
            if (dig && j < end && in[j] == ',') {
                int d2 = 0; j++; mx = 0;
                while (j < end && in[j] >= '0' &&
                       in[j] <= '9') {
                    if (mx < 1000000)
                        mx = mx * 10 + (in[j] - '0');
                    j++; d2 = 1;
                }
                if (!d2) mx = -1;
            } else if (dig) mx = mn;
            if (dig && j < end && in[j] == '}') {
                if (!repeatable || (mx >= 0 && mx < mn))
                    return 0;
                i = j + 1;
                if (i < end && (in[i] == '?' ||
                                in[i] == '+')) i++;
                repeatable = 0; continue;
            }
            i++; repeatable = 1; continue;   /* 字面 { */
        }
        if (c == '[') {
            unsigned char buf[256]; size_t e; int has_comp;
            if (!uk_se_class_set(in, i, 0, buf, &e,
                                 &has_comp) ||
                e <= i || e > end) return 0;
            i = e; repeatable = 1; continue;
        }
        if (c == '\\') {
            char e;
            if (i + 1 >= end) return 0;
            e = in[i + 1];
            if (e == 'Q') {
                const char *q = strstr(in + i + 2, "\\E");
                if (!q || (size_t)(q - in) + 2 > end)
                    return 0;
                i = (size_t)(q - in) + 2;
                repeatable = 1; continue;
            }
            if (e == 'g' && i + 2 < end &&
                (in[i + 2] == '<' || in[i + 2] == '\'')) {
                char close88 = in[i + 2] == '<' ? '>' : '\'';
                size_t j = i + 3, k;
                while (j < end && in[j] != close88) j++;
                if (j >= end || j == i + 3) return 0;
                if ((in[i + 3] >= '0' && in[i + 3] <= '9') ||
                    in[i + 3] == '+' || in[i + 3] == '-') {
                    int rel88 = 0; long v88 = 0;
                    k = i + 3;
                    if (in[k] == '+' || in[k] == '-') {
                        rel88 = in[k] == '+' ? 1 : -1; k++;
                    }
                    if (k >= j) return 0;
                    for (; k < j; k++) {
                        if (in[k] < '0' || in[k] > '9')
                            return 0;
                        v88 = v88 * 10 + (in[k] - '0');
                        if (v88 > 99999) return 0;
                    }
                    if (!uk_se_call88_ok(base88 + delta, v88,
                                         rel88, total88))
                        return 0;
                } else {
                    int found = 0;
                    for (k = i + 3; k < j; k++)
                        if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                              (in[k] >= 'a' && in[k] <= 'z') ||
                              (in[k] >= '0' && in[k] <= '9') ||
                              in[k] == '_')) return 0;
                    for (k = 0; k < (size_t)pname_n88; k++)
                        if (plen88[k] == j - (i + 3) &&
                            !memcmp(pname88[k], in + i + 3,
                                    plen88[k])) found = 1;
                    if (!found) return 0;
                }
                i = j + 1; repeatable = 1; continue;
            }
            if (strchr("bBAzZGKRX", e)) {
                i += 2; repeatable = 0; continue;
            }
            {   unsigned long long set[4]; size_t ae;
                if (uk_se_assert_atom(in, i, 0, set, &ae) &&
                    ae <= end) {
                    i = ae; repeatable = 1; continue;
                }
            }
            return 0;
        }
        if (c == '(') {
            if (!strncmp(in + i, "(?#", 3)) {
                const char *q = strchr(in + i + 3, ')');
                if (!q || (size_t)(q - in) >= end) return 0;
                i = (size_t)(q - in) + 1;
                repeatable = 0; continue;
            }
            if (!strncmp(in + i, "(?(DEFINE)", 10)) {
                size_t e = uk_se_skip_balanced58(in, i, 0);
                int sub = 0;
                if (!e || e > end) return 0;
                if (!uk_se_define_subset88(
                        in, i + 10, e - 1, base88 + delta,
                        noauto88, total88, pname88, plen88,
                        pname_n88, &sub, ext90)) return 0;
                delta += sub; i = e; repeatable = 1;
                continue;
            }
            if (!strncmp(in + i, "(?&", 3) ||
                !strncmp(in + i, "(?P>", 4)) {
                size_t q = i + (in[i + 2] == '&' ? 3 : 4), k;
                const char *e = strchr(in + q, ')');
                int found = 0;
                if (!e || (size_t)(e - in) >= end ||
                    e == in + q) return 0;
                for (k = q; in + k < e; k++)
                    if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                          (in[k] >= 'a' && in[k] <= 'z') ||
                          (in[k] >= '0' && in[k] <= '9') ||
                          in[k] == '_')) return 0;
                for (k = 0; k < (size_t)pname_n88; k++)
                    if (plen88[k] == (size_t)(e - (in + q)) &&
                        !memcmp(pname88[k], in + q, plen88[k]))
                        found = 1;
                if (!found) return 0;
                i = (size_t)(e - in) + 1;
                repeatable = 1; continue;
            }
            if (!strncmp(in + i, "(?", 2) && i + 2 < end &&
                ((in[i + 2] >= '0' && in[i + 2] <= '9') ||
                 in[i + 2] == 'R' ||
                 ((in[i + 2] == '+' || in[i + 2] == '-') &&
                  i + 3 < end && in[i + 3] >= '0' &&
                  in[i + 3] <= '9'))) {
                size_t j = i + 2;
                if (in[j] == 'R') {
                    if (in[j + 1] != ')') return 0;
                    i = j + 2; repeatable = 1; continue;
                }
                {   int rel88 = 0; long v88 = 0;
                    if (in[j] == '+' || in[j] == '-') {
                        rel88 = in[j] == '+' ? 1 : -1; j++;
                    }
                    while (j < end && in[j] >= '0' &&
                           in[j] <= '9') {
                        v88 = v88 * 10 + (in[j++] - '0');
                        if (v88 > 99999) return 0;
                    }
                    if (j >= end || in[j] != ')' ||
                        !uk_se_call88_ok(base88 + delta, v88,
                                         rel88, total88))
                        return 0;
                    i = j + 1; repeatable = 1; continue;
                }
            }
            {   /* 命名捕获 */
                size_t plen = 0; char cl = 0;
                if (!strncmp(in + i, "(?P<", 4)) {
                    plen = 4; cl = '>';
                } else if (!strncmp(in + i, "(?<", 3) &&
                           in[i + 3] != '=' &&
                           in[i + 3] != '!') {
                    plen = 3; cl = '>';
                } else if (!strncmp(in + i, "(?'", 3)) {
                    plen = 3; cl = '\'';
                }
                if (plen) {
                    size_t j = i + plen, k;
                    if (!((in[j] >= 'A' && in[j] <= 'Z') ||
                          (in[j] >= 'a' && in[j] <= 'z') ||
                          in[j] == '_')) return 0;
                    for (k = j; k < end && in[k] != cl; k++)
                        if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                              (in[k] >= 'a' && in[k] <= 'z') ||
                              (in[k] >= '0' && in[k] <= '9') ||
                              in[k] == '_')) return 0;
                    if (k >= end || in[k] != cl || k == j)
                        return 0;
                    delta++;
                    if (uk_se_assert_name88_n >= 16384)
                        return 0;
                    uk_se_assert_name88_ptr[
                        uk_se_assert_name88_n] = in + j;
                    uk_se_assert_name88_len[
                        uk_se_assert_name88_n] = k - j;
                    uk_se_assert_name88_num[
                        uk_se_assert_name88_n++] =
                        (int)(base88 + delta);
                    depth++; i = k + 1; repeatable = 0;
                    continue;
                }
            }
            if (!strncmp(in + i, "(?:", 3) ||
                !strncmp(in + i, "(?>", 3)) {
                depth++; i += 3; repeatable = 0; continue;
            }
            if (!strncmp(in + i, "(?", 2)) {
                /* 标志组 imsU 子集 (n/J 切换未建保守);
                 * phase90: x 与当前 ext90 同值无切换放行,
                 * 切换保守未决定 */
                size_t j = i + 2; int neg = 0, xnew90 = ext90;
                while (j < end &&
                       strchr("imsUx-", in[j])) {
                    if (in[j] == '-') {
                        if (neg) return 0;
                        neg = 1;
                    } else if (in[j] == 'x')
                        xnew90 = !neg;
                    j++;
                }
                if (j >= end || xnew90 != ext90 ||
                    (in[j] != ')' && in[j] != ':'))
                    return 0;
                if (in[j] == ':') depth++;
                i = j + 1; repeatable = 0; continue;
            }
            if (!noauto88) delta++;
            depth++; i++; repeatable = 0; continue;
        }
        if (c == ')') {
            if (!depth) return 0;
            depth--; i++; repeatable = 1; continue;
        }
        i++; repeatable = !(c == '^' || c == '$');
    }
    if (depth) return 0;
    *delta_out = delta;
    return 1;
}
static int uk_se_assert_redundant(const char *in, size_t i,
                                  int caseless, int extended,
                                  size_t *end_out,
                                  int *truth_out,
                                  long grp_counter88,
                                  int noauto88,
                                  int *cap_delta_out) {
    /* phase61: 体/后继原子集 (静态同 pcre_to_ere 口径) */
    static unsigned long long body[1024][4], succ[1024][4];
    int neg, behind, nbody = 0, nsucc = 0, undecided, t;
    size_t b, p;
    if (!strncmp(in + i, "(?=", 3)) { neg = 0; behind = 0; b = i + 3; }
    else if (!strncmp(in + i, "(?!", 3)) { neg = 1; behind = 0; b = i + 3; }
    else if (!strncmp(in + i, "(?<=", 4)) { neg = 0; behind = 1; b = i + 4; }
    else if (!strncmp(in + i, "(?<!", 4)) { neg = 1; behind = 1; b = i + 4; }
    else return 0;
    /* phase90: (?x) 非空断言体同判 (空白/注释忽略,
     * DEFINE/死条件/原子面同 phase88/89; 后向非空
     * 体前置面保守未决定, 见后) */
    p = b;
    {   /* phase88: 体内 DEFINE 恒空元素子集校验跳过,
         * 捕获增量/命名入账 (grp_counter88 基), 其余
         * 单字原子同 phase61。phase89: 体内死条件组
         * (条件为断言内 DEFINE/死分支捕获, 确定未设,
         * 重入亦未设) 死分支同 DEFINE 子集校验跳过,
         * 活分支单字原子/DEFINE/嵌套死条件入体; 外部/
         * 前向条件重入面保守未决定。模型面同口径。 */
        int cap88 = 0, prescan88_done = 0, seg89 = 0;
        size_t seg_end89 = 0, seg_stack89[64], ret_stack89[64];
        uk_se_cond_scan_t prescan88;
        static const char *prescan88_name_ptr[16384];
        static size_t prescan88_name_len[16384];
        uk_se_assert_name88_n = 0;
        *cap_delta_out = 0;
        while (in[p] && (seg89 ? p <= seg_end89
                               : in[p] != ')')) {
            size_t e;
            if (extended) p = uk_se_x_skip90(in, p);
            if (!in[p] || (!seg89 && in[p] == ')')) break;
            if (seg89 && p == seg_end89) {
                p = ret_stack89[--seg89];
                seg_end89 = seg_stack89[seg89];
                continue;
            }
            if (!strncmp(in + p, "(?(DEFINE)", 10)) {
                int sub88 = 0;
                e = uk_se_skip_balanced58(in, p, extended);
                if (!e || (seg89 && e > seg_end89))
                    return 0;
                if (!prescan88_done) {
                    uk_se_cond_scan(in, 0, 0, 0, 0, 0,
                                    prescan88_name_ptr,
                                    prescan88_name_len,
                                    &prescan88);
                    prescan88_done = 1;
                }
                if (!prescan88.reliable ||
                    !uk_se_define_subset88(
                        in, p + 10, e - 1,
                        grp_counter88 + cap88, noauto88,
                        prescan88.total, prescan88_name_ptr,
                        prescan88_name_len, prescan88.name_n,
                        &sub88, extended))
                    return 0;
                cap88 += sub88;
                p = uk_se_define_quant81(in, e, extended);
                if (seg89 && p > seg_end89) return 0;
                continue;
            }
            if (!strncmp(in + p, "(?(", 3)) {
                /* phase89: 死条件组元素 */
                size_t q89 = p + 3, cond_end89, dead_end89;
                long tv89 = 0; int rel89 = 0, named89 = 0;
                const char *nm89 = NULL; size_t nm_len89 = 0;
                uk_se_cond_scan_t bs89;
                static const char *bnp89[16384];
                static size_t bnl89[16384];
                int sub89 = 0, ok89 = 0, k89;
                if (in[q89] >= '0' && in[q89] <= '9') {
                    while (in[q89] >= '0' &&
                           in[q89] <= '9') {
                        if (tv89 < 1000000)
                            tv89 = tv89 * 10 +
                                   (in[q89] - '0');
                        q89++;
                    }
                } else if ((in[q89] == '+' ||
                            in[q89] == '-') &&
                           in[q89 + 1] >= '0' &&
                           in[q89 + 1] <= '9') {
                    rel89 = in[q89] == '+' ? 1 : -1;
                    q89++;
                    while (in[q89] >= '0' &&
                           in[q89] <= '9') {
                        if (tv89 < 1000000)
                            tv89 = tv89 * 10 +
                                   (in[q89] - '0');
                        q89++;
                    }
                } else if (in[q89] == '<' ||
                           in[q89] == '\'') {
                    char cl89 = in[q89] == '<' ? '>' : '\'';
                    const char *e89 = strchr(in + q89 + 1,
                                             cl89);
                    if (!e89 || e89 == in + q89 + 1)
                        return 0;
                    named89 = 1; nm89 = in + q89 + 1;
                    nm_len89 = (size_t)(e89 - nm89);
                    q89 = (size_t)(e89 - in) + 1;
                } else return 0;
                if (in[q89] != ')') return 0;
                cond_end89 = q89 + 1;
                if (!prescan88_done) {
                    uk_se_cond_scan(in, 0, 0, 0, 0, 0,
                                    prescan88_name_ptr,
                                    prescan88_name_len,
                                    &prescan88);
                    prescan88_done = 1;
                }
                if (!prescan88.reliable) return 0;
                uk_se_cond_scan(in, cond_end89, 1, noauto88,
                                extended,
                                (int)(grp_counter88 +
                                         cap88),
                                bnp89, bnl89, &bs89);
                if (!bs89.reliable || bs89.x_toggle ||
                    bs89.close < 0 ||
                    (seg89 &&
                     (size_t)bs89.close >= seg_end89))
                    return 0;
                dead_end89 = bs89.split >= 0
                    ? (size_t)bs89.split
                    : (size_t)bs89.close;
                if (!uk_se_define_subset88(
                        in, cond_end89, dead_end89,
                        grp_counter88 + cap88, noauto88,
                        prescan88.total, prescan88_name_ptr,
                        prescan88_name_len, prescan88.name_n,
                        &sub89, extended))
                    return 0;
                if (named89) {
                    int local89 = 0, all89 = 0;
                    for (k89 = 0;
                         k89 < uk_se_assert_name88_n; k89++)
                        if (uk_se_assert_name88_len[k89] ==
                                nm_len89 &&
                            !memcmp(
                                uk_se_assert_name88_ptr[k89],
                                nm89, nm_len89))
                            local89++;
                    for (k89 = 0;
                         k89 < prescan88.name_n; k89++)
                        if (prescan88_name_len[k89] ==
                                nm_len89 &&
                            !memcmp(prescan88_name_ptr[k89],
                                    nm89, nm_len89))
                            all89++;
                    /* 断言外同名定义重入可设, 保守 */
                    ok89 = local89 && local89 == all89;
                } else {
                    long tgt89 = rel89 > 0
                        ? grp_counter88 + cap88 + tv89
                        : rel89 < 0
                        ? grp_counter88 + cap88 - tv89 + 1
                        : tv89;
                    ok89 = tv89 >= 1 &&
                        tgt89 > grp_counter88 &&
                        tgt89 <= grp_counter88 + cap88 +
                                     sub89;
                }
                if (!ok89 || seg89 >= 64) return 0;
                cap88 += sub89;
                seg_stack89[seg89] = seg_end89;
                ret_stack89[seg89] = (size_t)bs89.close + 1;
                seg89++;
                seg_end89 = (size_t)bs89.close;
                p = bs89.split >= 0
                    ? (size_t)bs89.split + 1
                    : (size_t)bs89.close;
                continue;
            }
            if (!strncmp(in + p, "(?#", 3)) {
                /* phase90: 断言体内 (?#...) 注释恒空跳过 */
                const char *q90 = strchr(in + p + 3, ')');
                if (!q90) return 0;
                e = (size_t)(q90 - in) + 1;
                if (seg89 && e > seg_end89) return 0;
                p = e; continue;
            }
            if (nbody >= 1024 ||
                !uk_se_assert_atom(in, p, caseless,
                                   body[nbody], &e) ||
                (seg89 && e > seg_end89))
                return 0;
            nbody++; p = e;
        }
        if (seg89) return 0;
        *cap_delta_out = cap88;
    }
    if (!in[p]) return 0;
    *end_out = p + 1;
    if (!nbody) { *truth_out = !neg; return 1; }
    {   /* phase60: 量化断言 min0 可零次跳过恒真, min>=1
         * 前向保证看量词后必现原子序列 (follow) */
        size_t q = *end_out, follow = *end_out;
        long qmin = -1;
        if (extended) q = uk_se_x_skip90(in, q);
        if (in[q] == '*' || in[q] == '?') { qmin = 0; q++; }
        else if (in[q] == '+') { qmin = 1; q++; }
        else if (in[q] == '{') {
            size_t r = q + 1; long mn = 0; int dig = 0;
            if (extended) r = uk_se_x_skip90(in, r);
            while (in[r] >= '0' && in[r] <= '9') {
                if (mn < 1000000) mn = mn * 10 + (in[r] - '0');
                r++; dig = 1;
            }
            if (extended) r = uk_se_x_skip90(in, r);
            if (in[r] == ',') {
                r++;
                if (extended) r = uk_se_x_skip90(in, r);
                while (in[r] >= '0' && in[r] <= '9') r++;
                if (extended) r = uk_se_x_skip90(in, r);
            }
            if (dig && in[r] == '}') { qmin = mn; q = r + 1; }
        }
        if (qmin == 0) { *truth_out = 1; return 1; }
        if (qmin >= 1) {
            if (extended) q = uk_se_x_skip90(in, q);
            if (in[q] == '?' || in[q] == '+') q++;
            follow = q;
        } else if (extended)
            follow = uk_se_x_skip90(in, *end_out);
        if (!behind) {
            /* phase61: 后继必现单字原子集序列 */
            p = follow;
            while (nsucc < nbody) {
                unsigned long long set[4];
                size_t e, adv;
                long copies = 1;
                int stop = 0;
                if (extended) p = uk_se_x_skip90(in, p);
                if (!uk_se_assert_atom(in, p, caseless, set, &e))
                    break;
                if (extended) e = uk_se_x_skip90(in, e);
                adv = e;
                if (in[e] == '*' || in[e] == '?')
                    break;      /* 可空后继不保证 */
                if (in[e] == '+') {
                    stop = 1; adv = e + 1;
                    if (extended)
                        adv = uk_se_x_skip90(in, adv);
                    if (in[adv] == '?' || in[adv] == '+') adv++;
                } else if (in[e] == '{') {
                    size_t r = e + 1;
                    long mn = 0, mx = -1;
                    int dig = 0;
                    if (extended) r = uk_se_x_skip90(in, r);
                    while (in[r] >= '0' && in[r] <= '9') {
                        if (mn < 1000000)
                            mn = mn * 10 + (in[r] - '0');
                        r++; dig = 1;
                    }
                    if (extended) r = uk_se_x_skip90(in, r);
                    if (dig && in[r] == ',') {
                        int d2 = 0;
                        r++; mx = 0;
                        if (extended)
                            r = uk_se_x_skip90(in, r);
                        while (in[r] >= '0' && in[r] <= '9') {
                            if (mx < 1000000)
                                mx = mx * 10 + (in[r] - '0');
                            r++; d2 = 1;
                        }
                        if (!d2) mx = -1;
                        if (extended)
                            r = uk_se_x_skip90(in, r);
                    } else if (dig) mx = mn;
                    if (dig && in[r] == '}') {
                        if (mn == 0 || (mx >= 0 && mx < mn))
                            break;
                        copies = mn;
                        stop = mx < 0 || mx > mn;
                        adv = r + 1;
                        if (extended)
                            adv = uk_se_x_skip90(in, adv);
                        if (in[adv] == '?' || in[adv] == '+')
                            adv++;
                    }
                }
                while (copies-- > 0 && nsucc < nbody) {
                    memcpy(succ[nsucc], set, sizeof(set));
                    nsucc++;
                }
                p = adv;
                if (stop) break;
            }
            undecided = nsucc < nbody;
            for (t = 0; t < nsucc; t++) {
                if (uk_se_assert_disjoint(succ[t], body[t])) {
                    *truth_out = neg; return 1;
                }
                if (!uk_se_assert_subset(succ[t], body[t]))
                    undecided = 1;
            }
            if (!undecided) { *truth_out = !neg; return 1; }
            return 0;
        }
    }
    {
        /* phase62: 前置必现单字原子序列 (逆序收集入
         * succ 数组): 逐个找恰结束于 cur 的原子+可选
         * 量词 (最小起点优先, 起点被奇数反斜杠转义者
         * 跳过, 搜索窗 8192); 量词精确计数展开, 下限
         * 计数后截断, 可空量词/组/点/反向引用不保证
         * 且不再向前。后缀对齐逐位子集/不交同
         * phase61 (短于体不交亦恒假)。
         * phase91: (?x) 前置原子间/量词前/懒惰后缀前
         * 空白、# 注释与 (?#...) 注释组忽略, 候选经
         * uk_se_x_pred_guard91 护栏 (注释内原子/交替
         * 前置保守未决定)。
         * phase92: 组/旗组前置候选经 uk_se_pred_group92
         * 回必现序列逆序展开, 空序列零宽透明续找。
         * phase93: 交替共同后缀同面; 非定长候选只认
         * 一拷贝后缀且不向前续找, 空序列非定长不透明。
         * phase94: 空序列非定长/可空候选末字可能集
         * 入 pending 并集, 与组前末字并集对齐一拷贝
         * 后止 (第二位长度歧义不冒充)。 */
        size_t cur = i;
        int npred = 0;
        unsigned long long pend94[4] = {0, 0, 0, 0};
        int pend_active94 = 0;
        while (npred < nbody && cur > 0) {
            size_t lo = cur > 8192 ? cur - 8192 : 0, p0;
            size_t found_p = 0;
            static unsigned long long fseq92[1024][4];
            int fnseq92 = 1, fexact93 = 1;
            unsigned long long fposs94[4] = {0, 0, 0, 0};
            int fknown94 = 1, fmin1_94 = 0, fcould94 = 0;
            long copies = 1;
            int found = 0, stop = 0, nullable = 0;
            for (p0 = lo; p0 < cur && !found; p0++) {
                unsigned long long set[4];
                static unsigned long long cand92[1024][4];
                int cn92 = 1, cexact93 = 1;
                unsigned long long cposs94[4] = {0, 0, 0, 0};
                int cknown94 = 1, cmin1_94 = 0, ccould94 = 0;
                size_t e, adv, bs = 0;
                long cp = 1;
                int st = 0, nu = 0;
                while (p0 > bs && in[p0 - bs - 1] == '\\') bs++;
                if (bs & 1) continue;
                /* phase91: (?x) 未转义空白/# 非字面原子 */
                if (extended &&
                    (strchr(" \t\n\r\x0b\f", in[p0]) ||
                     in[p0] == '#'))
                    continue;
                /* phase92: 组/旗组候选回必现序列 */
                if (in[p0] == '(') {
                    if (!uk_se_pred_group92(
                            in, p0, caseless, extended,
                            cand92, &cn92, &e, &cexact93, 0,
                            cposs94, &cknown94,
                            &cmin1_94, &ccould94))
                        continue;
                } else {
                    if (!uk_se_assert_atom(in, p0, caseless,
                                           set, &e))
                        continue;
                    memcpy(cand92[0], set, sizeof(set));
                    memcpy(cposs94, set, sizeof(cposs94));
                    cknown94 = 1; cmin1_94 = 1; ccould94 = 1;
                    cn92 = 1;
                }
                /* phase91: (?x) 原子与量词间忽略跨度 */
                if (extended) e = uk_se_x_skip91(in, e);
                adv = e;
                if ((cn92 || !cexact93) &&
                    (in[e] == '*' || in[e] == '?')) {
                    nu = 1; adv = e + 1;
                    if (extended)
                        adv = uk_se_x_skip91(in, adv);
                    if (in[adv] == '?' || in[adv] == '+')
                        adv++;
                } else if ((cn92 || !cexact93) && in[e] == '+') {
                    st = 1; adv = e + 1;
                    if (extended)
                        adv = uk_se_x_skip91(in, adv);
                    if (in[adv] == '?' || in[adv] == '+')
                        adv++;
                } else if ((cn92 || !cexact93) && in[e] == '{') {
                    size_t r = e + 1;
                    long mn = 0, mx = -1;
                    int dig = 0;
                    if (extended) r = uk_se_x_skip91(in, r);
                    while (in[r] >= '0' && in[r] <= '9') {
                        if (mn < 1000000)
                            mn = mn * 10 + (in[r] - '0');
                        r++; dig = 1;
                    }
                    if (extended) r = uk_se_x_skip91(in, r);
                    if (dig && in[r] == ',') {
                        int d2 = 0;
                        r++; mx = 0;
                        if (extended)
                            r = uk_se_x_skip91(in, r);
                        while (in[r] >= '0' && in[r] <= '9') {
                            if (mx < 1000000)
                                mx = mx * 10 + (in[r] - '0');
                            r++; d2 = 1;
                        }
                        if (!d2) mx = -1;
                        if (extended)
                            r = uk_se_x_skip91(in, r);
                    } else if (dig) mx = mn;
                    if (dig && in[r] == '}') {
                        if (mn == 0 || (mx >= 0 && mx < mn))
                            nu = 1;
                        cp = mn;
                        st = mx < 0 || mx > mn;
                        adv = r + 1;
                        if (extended)
                            adv = uk_se_x_skip91(in, adv);
                        if (in[adv] == '?' || in[adv] == '+')
                            adv++;
                    }
                }
                /* phase91: (?x) 量词后忽略跨度恰达 cur
                 * 且候选过护栏才认前置原子 */
                if ((extended ? uk_se_x_skip91(in, adv)
                              : adv) == cur &&
                    (!extended ||
                     uk_se_x_pred_guard91(in, p0))) {
                    found = 1; found_p = p0;
                    fnseq92 = cn92; fexact93 = cexact93;
                    if (!cexact93) {
                        if (cp > 1) cp = 1;
                        st = 1;
                    }
                    memcpy(fseq92, cand92,
                           (size_t)cn92 * sizeof(cand92[0]));
                    memcpy(fposs94, cposs94,
                           sizeof(fposs94));
                    fknown94 = cknown94;
                    fmin1_94 = cmin1_94; fcould94 = ccould94;
                    copies = cp; stop = st; nullable = nu;
                }
            }
            if (!found) break;
            /* phase94: 可空候选末字可能集入 pending
             * 并集续找组前末字; 可能集未知未决定 */
            if (nullable) {
                int w94;
                if (!fknown94 || !fcould94) break;
                for (w94 = 0; w94 < 4; w94++)
                    pend94[w94] |= fposs94[w94];
                pend_active94 = 1;
                cur = found_p; continue;
            }
            /* phase92: 空组/旗组/注释组零宽透明续找;
             * phase94: 空序列非定长末字可能集入
             * pending 并集续找, 未知未决定 */
            if (!fnseq92) {
                int w94;
                if (fexact93) { cur = found_p; continue; }
                if (!fknown94 || !fcould94) break;
                for (w94 = 0; w94 < 4; w94++)
                    pend94[w94] |= fposs94[w94];
                pend_active94 = 1;
                cur = found_p; continue;
            }
            /* phase94: pending 并集与本末字并集对齐
             * 一拷贝后止 */
            if (pend_active94) {
                int w94;
                for (w94 = 0; w94 < 4; w94++)
                    succ[npred][w94] = pend94[w94] |
                        fseq92[fnseq92 - 1][w94];
                npred++;
                break;
            }
            while (copies-- > 0 && npred < nbody) {
                int k92;
                for (k92 = fnseq92 - 1;
                     k92 >= 0 && npred < nbody; k92--) {
                    memcpy(succ[npred], fseq92[k92],
                           sizeof(succ[0]));
                    npred++;
                }
            }
            cur = found_p;
            if (stop) break;
        }
        if (!npred) return 0;
        undecided = npred < nbody;
        for (t = 0; t < npred; t++) {
            int bt = nbody - 1 - t;
            if (uk_se_assert_disjoint(succ[t], body[bt])) {
                *truth_out = neg; return 1;
            }
            if (!uk_se_assert_subset(succ[t], body[bt]))
                undecided = 1;
        }
        if (!undecided) { *truth_out = !neg; return 1; }
        return 0;
    }
}
/* phase55: 占有量词冗余判定 (j0 为占有 + 之后, atom 为
 * 前一单字面原子字节集, known=0 未知保守): 定长区间
 * 无计数选择点; 或后继必现单字面元素集与原子集不交
 * (占有吞满原子串后后继首字必非原子字, 普通量词亦
 * 须吞满); 或串尾/尾锚后仅组闭合/标志/注释/空组。
 * phase56: 组原子同三形 (qstart 量词首位, 组体无
 * 选择点定长, 全位集不交)。phase57: 后继组首集不交
 * 同判定。与模型面同口径。 */
/* phase64: 确定未设单分支条件恒空判定, 回组末位后或
 * 0: DEFINE 内定义组任意深度 / 顶层前向组 (fwd_ok
 * 占有处 depth0 且无捕获风险跳过); R/VERSION/断言/
 * 未确定不决定。phase65: 相对条件组计数不变
 * (rel_ok) 时按占有处组计数解析, 前向相对另须
 * fwd_ok; cap_out 回条件体捕获计数增量 (phase66:
 * cond_scan total-计数, 分支重置取 max, 体捕获记
 * unset 后相对/前向续用)。模型面
 * _cond_unset_single64 同口径。 */
static size_t uk_se_cond_unset_single64(
        const char *in, size_t j, int extended, int fwd_ok,
        int rel_ok, int *cap_out,
        unsigned long long definite_mask,
        unsigned long long define_mask, long grp_counter,
        const char **name_ptr, const size_t *name_len,
        const int *name_num, int name_n) {
    const char *c;
    uk_se_cond_scan_t bs;
    static const char *bnp[16384];
    static size_t bnl[16384];
    if (strncmp(in + j, "(?(", 3) ||
        !strncmp(in + j, "(?(DEFINE)", 10))
        return 0;
    c = strchr(in + j + 3, ')');
    if (!c) return 0;
    if (in[j + 3] >= '0' && in[j + 3] <= '9') {
        size_t k = j + 3; long tv = 0; int dig = 0;
        while (in[k] >= '0' && in[k] <= '9') {
            if (tv < 1000000) tv = tv * 10 + (in[k] - '0');
            k++; dig = 1;
        }
        if (!dig || in[k] != ')') return 0;
        if (tv >= 1 && tv <= 64 &&
            (definite_mask >> (tv - 1)) & 1ULL)
            return 0;
        if (!(tv >= 1 && tv <= 64 &&
              (define_mask >> (tv - 1)) & 1ULL) &&
            !(fwd_ok && tv > grp_counter))
            return 0;
    } else if ((in[j + 3] == '+' || in[j + 3] == '-') &&
               in[j + 4] >= '0' && in[j + 4] <= '9') {
        /* phase65: 相对条件按占有处组计数解析 */
        size_t k = j + 4; long rv = 0, target;
        while (in[k] >= '0' && in[k] <= '9') {
            if (rv < 1000000) rv = rv * 10 + (in[k] - '0');
            k++;
        }
        if (!rel_ok || rv < 1 || in[k] != ')') return 0;
        target = in[j + 3] == '+' ? grp_counter + rv
                                  : grp_counter - rv + 1;
        if (target >= 1 && target <= 64 &&
            (definite_mask >> (target - 1)) & 1ULL)
            return 0;
        if (!(target >= 1 && target <= 64 &&
              (define_mask >> (target - 1)) & 1ULL) &&
            !(fwd_ok && target > grp_counter))
            return 0;
    } else if (in[j + 3] == '<' || in[j + 3] == '\'') {
        char cl = in[j + 3] == '<' ? '>' : '\'';
        const char *e = strchr(in + j + 4, cl);
        int q, hits = 0, alldef = 1;
        if (!e || e <= in + j + 4 || e[1] != ')') return 0;
        for (q = 0; q < name_n; q++) {
            int h = name_num[q];
            if (name_len[q] != (size_t)(e - (in + j + 4)) ||
                memcmp(name_ptr[q], in + j + 4, name_len[q]))
                continue;
            hits++;
            if (h >= 1 && h <= 64 &&
                (definite_mask >> (h - 1)) & 1ULL)
                return 0;
            if (!(h >= 1 && h <= 64 &&
                  (define_mask >> (h - 1)) & 1ULL))
                alldef = 0;
        }
        if (!(hits && alldef) && !(fwd_ok && !hits))
            return 0;
    } else return 0;
    uk_se_cond_scan(in, (size_t)(c + 1 - in), 1, 0, extended,
                    (int)grp_counter, bnp, bnl, &bs);
    if (!bs.reliable || bs.x_toggle || bs.close < 0 ||
        bs.split >= 0)
        return 0;
    *cap_out = bs.total > (int)grp_counter
        ? bs.total - (int)grp_counter : 0;  /* phase66 */
    return (size_t)bs.close + 1;
}
/* phase64: 恒空条件后量词同跳 (含懒惰/占有后缀, 畸形
 * { 作字面不跳) */
static size_t uk_se_skip_quant64(const char *in, size_t j,
                                 int extended) {
    j = uk_se_skip_ws(in, j, extended);
    if (in[j] == '*' || in[j] == '+' || in[j] == '?') {
        j++;
        if (in[j] == '?' || in[j] == '+') j++;
    } else if (in[j] == '{') {
        size_t q = j + 1; int dig = 0;
        while (in[q] >= '0' && in[q] <= '9') { q++; dig = 1; }
        if (dig && in[q] == ',') {
            q++;
            while (in[q] >= '0' && in[q] <= '9') q++;
        }
        if (dig && in[q] == '}') {
            j = q + 1;
            if (in[j] == '?' || in[j] == '+') j++;
        }
    }
    return j;
}
/* phase66: DEFINE 跳过捕获计数增量 (cond_scan total
 * -计数, 分支重置取 max); x 切换/不可靠/闭合不符
 * 回 0 保守停用相对/前向。模型面同口径。 */
static int uk_se_define_delta66(const char *in, size_t j,
                                size_t e2, int extended,
                                int noauto, long cnt,
                                int *delta_out) {
    uk_se_cond_scan_t bs;
    static const char *bnp[16384];
    static size_t bnl[16384];
    uk_se_cond_scan(in, j + 10, 1, noauto, extended,
                    (int)cnt, bnp, bnl, &bs);
    if (!bs.reliable || bs.x_toggle || bs.close < 0 ||
        (size_t)bs.close + 1 != e2)
        return 0;
    *delta_out = bs.total > (int)cnt
        ? bs.total - (int)cnt : 0;
    return 1;
}
/* phase66: 跳过环标志组 (?n)/(?-n)/(?^..n) 同步
 * noauto (skip_flag_group 成功后调用)。 */
static int uk_se_flag_noauto66(const char *in, size_t j,
                               size_t e, int cur) {
    size_t k = j + 2;
    int neg = 0;
    if (strncmp(in + j, "(?", 2)) return cur;
    if (in[k] == '^') {
        cur = 0; k++;
        for (; k < e; k++) if (in[k] == 'n') cur = 1;
        return cur;
    }
    for (; k < e; k++) {
        if (in[k] == '-') neg = 1;
        else if (in[k] == 'n') cur = !neg;
    }
    return cur;
}
/* phase66: 跳过增量组号段入 unset 掩码并清 definite */
static void uk_se_skip_unset66(unsigned long long *defm,
                               unsigned long long *unsetm,
                               long cnt, int delta) {
    int t;
    for (t = 1; t <= delta; t++) {
        long num = cnt + t;
        if (num >= 1 && num <= 64) {
            *unsetm |= 1ULL << (num - 1);
            *defm &= ~(1ULL << (num - 1));
        }
    }
}
static int uk_se_possessive_ok(const char *in, size_t j0,
                               int extended, int caseless,
                               int dotall,
                               const unsigned char *atom,
                               int known, int fixed,
                               long qstart,
                               unsigned long long definite_mask,
                               unsigned long long define_mask,
                               long grp_counter, int depth_at,
                               int noauto_at,
                               const char **name_ptr,
                               const size_t *name_len,
                               const int *name_num, int name_n) {
    size_t j = j0, e, end = 0, k, q;
    int ext = extended, cs = caseless, s_flag = 0, v;
    int fwd_ok = depth_at == 0;  /* phase64 前向可用面 */
    int rel_ok = 1;  /* phase65 组计数不变面 */
    /* phase66: 跳过环计数/掩码/noauto 本地更新续用 */
    long cnt66 = grp_counter;
    unsigned long long def66 = definite_mask;
    unsigned long long unset66 = define_mask;
    int noauto66 = noauto_at;
    unsigned char nset[256], gset[256];
    const unsigned char *atomp = atom;
    int atom_known = known;
    if (!atom_known) {
        long close_pos = qstart - 1;
        size_t body; int bcase, bext, bdot, bknown;
        if (qstart < 0) return 0;
        if (extended)
            while (close_pos >= 0 &&
                   strchr(" \t\n\r\x0b\f", in[close_pos]))
                close_pos--;
        if (close_pos < 0 || in[close_pos] != ')') return 0;
        if (!uk_se_group_span56(in, (size_t)close_pos, &body,
                                &bcase, &bext, &bdot))
            return 0;
        if (!uk_se_group_body56(in, body, (size_t)close_pos,
                                bcase, bext, bdot, gset,
                                &bknown))
            return 0;
        atomp = gset; atom_known = bknown;
    }
    if (fixed) return 1;
    for (;;) {
        j = uk_se_skip_ws(in, j, ext);
        if (!in[j]) return 1;
        if (in[j] == ')') { j++; continue; }
        if (!strncmp(in + j, "()", 2)) {
            /* phase66: 空组记 definite 并更新计数
             * ((?n) 下不占号) */
            if (!noauto66) {
                cnt66++;
                if (cnt66 >= 1 && cnt66 <= 64) {
                    def66 |= 1ULL << (cnt66 - 1);
                    unset66 &= ~(1ULL << (cnt66 - 1));
                }
            }
            j += 2; continue;
        }
        if (!strncmp(in + j, "(?:)", 4)) { j += 4; continue; }
        if (!strncmp(in + j, "(?#", 3)) {
            const char *c = strchr(in + j + 3, ')');
            if (!c) return 0;
            j = (size_t)(c + 1 - in); continue;
        }
        if (!strncmp(in + j, "(?(DEFINE)", 10)) {
            /* phase60: DEFINE 后继恒空跳过; phase66:
             * 定义组记 unset 并更新计数续用 */
            size_t e2 = uk_se_skip_balanced58(in, j, ext);
            int delta66 = 0;
            if (!e2) return 0;
            if (uk_se_define_delta66(in, j, e2, ext,
                                     noauto66, cnt66,
                                     &delta66)) {
                uk_se_skip_unset66(&def66, &unset66,
                                   cnt66, delta66);
                cnt66 += delta66;
            } else { fwd_ok = 0; rel_ok = 0; }
            j = e2; continue;
        }
        {   /* phase60: 恒真断言后继跳过, 恒假真空冗余 */
            size_t e2; int truth; int cap88 = 0;
            if (uk_se_assert_redundant(in, j, cs, ext,
                                       &e2, &truth, cnt66,
                                       noauto66, &cap88)) {
                if (!truth) return 1;
                /* phase88: 断言内 DEFINE 捕获记 unset */
                uk_se_skip_unset66(&def66, &unset66,
                                   cnt66, cap88);
                cnt66 += cap88;
                j = e2;
                if (in[j] == '*' || in[j] == '+' ||
                    in[j] == '?') {
                    j++;
                    if (in[j] == '?' || in[j] == '+') j++;
                }
                continue;
            }
        }
        if (uk_se_skip_flag_group(in, j, &e, &ext, &cs)) {
            size_t t;
            for (t = j; t < e; t++) if (in[t] == 's') s_flag = 1;
            noauto66 = uk_se_flag_noauto66(in, j, e,
                                           noauto66);
            j = e; continue;
        }
        {   /* phase64: 确定未设单分支恒空跳过 */
            int cap65 = 0;
            size_t e2 = uk_se_cond_unset_single64(
                in, j, ext, fwd_ok, rel_ok, &cap65,
                def66, unset66, cnt66, name_ptr,
                name_len, name_num, name_n);
            if (e2) {
                /* phase66: 体捕获记 unset 更新计数 */
                uk_se_skip_unset66(&def66, &unset66,
                                   cnt66, cap65);
                cnt66 += cap65;
                j = uk_se_skip_quant64(in, e2, ext);
                continue;
            }
        }
        break;
    }
    if (in[j] == '$' || !strncmp(in + j, "\\z", 2) ||
        !strncmp(in + j, "\\Z", 2)) {
        j += in[j] == '$' ? 1 : 2;
        for (;;) {
            j = uk_se_skip_ws(in, j, ext);
            if (!in[j]) return 1;
            if (in[j] == ')') { j++; continue; }
            if (!strncmp(in + j, "()", 2)) {
                if (!noauto66) {  /* phase66 同主环 */
                    cnt66++;
                    if (cnt66 >= 1 && cnt66 <= 64) {
                        def66 |= 1ULL << (cnt66 - 1);
                        unset66 &= ~(1ULL << (cnt66 - 1));
                    }
                }
                j += 2; continue;
            }
            if (!strncmp(in + j, "(?:)", 4)) { j += 4; continue; }
            if (!strncmp(in + j, "(?#", 3)) {
                const char *c = strchr(in + j + 3, ')');
                if (!c) return 0;
                j = (size_t)(c + 1 - in); continue;
            }
            if (!strncmp(in + j, "(?(DEFINE)", 10)) {
                size_t e2 = uk_se_skip_balanced58(in, j, ext);
                int delta66 = 0;
                if (!e2) return 0;
                if (uk_se_define_delta66(in, j, e2, ext,
                                         noauto66, cnt66,
                                         &delta66)) {
                    uk_se_skip_unset66(&def66, &unset66,
                                       cnt66, delta66);
                    cnt66 += delta66;
                } else { fwd_ok = 0; rel_ok = 0; }
                j = e2; continue;
            }
            {   /* phase60: 尾锚后恒真断言跳过/恒假冗余 */
                size_t e2; int truth; int cap88 = 0;
                if (uk_se_assert_redundant(in, j, cs, ext,
                                           &e2, &truth, cnt66,
                                           noauto66, &cap88)) {
                    if (!truth) return 1;
                    /* phase88: DEFINE 捕获记 unset */
                    uk_se_skip_unset66(&def66, &unset66,
                                       cnt66, cap88);
                    cnt66 += cap88;
                    j = e2; continue;
                }
            }
            if (uk_se_skip_flag_group(in, j, &e, &ext, &cs)) {
                noauto66 = uk_se_flag_noauto66(in, j, e,
                                               noauto66);
                j = e; continue;
            }
            {   /* phase64: 尾锚后恒空条件同跳 */
                int cap65 = 0;
                size_t e2 = uk_se_cond_unset_single64(
                    in, j, ext, fwd_ok, rel_ok, &cap65,
                    def66, unset66, cnt66, name_ptr,
                    name_len, name_num, name_n);
                if (e2) {
                    uk_se_skip_unset66(&def66, &unset66,
                                       cnt66, cap65);
                    cnt66 += cap65;  /* phase66 */
                    j = uk_se_skip_quant64(in, e2, ext);
                    continue;
                }
            }
            return 0;
        }
    }
    memset(nset, 0, 256);
    if (in[j] == '(') {
        /* phase57: 后继组首集 (组非可空且首集不交,
         * 组量词下限同下); phase58 组内首元素后构造
         * 不透明跳过同判定 */
        int gnull, grep_;
        uk_se_first68_t st68, out68;
        memset(&st68, 0, sizeof st68);
        st68.cnt = rel_ok ? cnt66 : -1;
        st68.noauto = noauto66;
        st68.rel_ok = rel_ok;
        if (!uk_se_group_first58(in, j, cs, ext,
                                 dotall || s_flag, 0,
                                 def66, unset66,
                                 rel_ok ? cnt66 : -1,
                                 fwd_ok,
                                 name_ptr,
                                 name_len, name_num, name_n,
                                 nset,
                                 &gnull, &end, &grep_,
                                 &st68, &out68) ||
            gnull)
            return 0;
        for (v = 1; v <= 255; v++) if (nset[v]) break;
        if (v > 255) return 0;
    } else if (in[j] == '[') {
        int has_comp;
        if (!uk_se_class_set(in, j, cs, nset, &end, &has_comp))
            return 0;
    } else if (in[j] == '.') {
        for (v = 1; v <= 255; v++) nset[v] = 1;
        if (!s_flag && !dotall) nset['\n'] = 0;
        end = j + 1;
    } else if (in[j] == '\\') {
        char ec = in[j + 1];
        int val;
        if (!ec || strchr("bBAKX", ec) ||
            (ec >= '1' && ec <= '9') || ec == 'g' || ec == 'k')
            return 0;
        if (ec == 'Q') {
            const char *c;
            if (!strncmp(in + j + 2, "\\E", 2)) return 0;
            if (!in[j + 2]) return 0;
            nset[(unsigned char)in[j + 2]] = 1;
            if (cs) uk_se_set_close_case(nset);
            c = strstr(in + j + 2, "\\E");
            end = c ? (size_t)(c + 2 - in) : strlen(in);
        } else if (ec == 'C') {
            for (v = 1; v <= 255; v++) nset[v] = 1;
            end = j + 2;
        } else if (ec == 'N' && in[j + 2] != '{') {
            for (v = 1; v <= 255; v++) nset[v] = 1;
            nset['\n'] = 0; end = j + 2;
        } else if (ec == 'R') {
            nset['\n'] = nset['\x0b'] = nset['\f'] =
                nset['\r'] = 1;
            end = j + 2;
        } else if (!uk_se_atom_set(in, j, cs, nset, &val, &end))
            return 0;
    } else if (strchr("()|*+?{^$", in[j])) return 0;
    else {
        nset[(unsigned char)in[j]] = 1;
        if (cs) uk_se_set_close_case(nset);
        end = j + 1;
    }
    if (!atom_known) return 0;  /* phase56 集未知 */
    for (v = 1; v <= 255; v++)
        if (atomp[v] && nset[v]) return 0;
    /* 后继量词下限须 >=1 (可空后继可让位重叠面) */
    k = uk_se_skip_ws(in, end, ext);
    if (in[k] == '*' || in[k] == '?') return 0;
    if (in[k] == '{') {
        long mn = 0; int dig = 0;
        q = k + 1;
        while (in[q] >= '0' && in[q] <= '9') {
            mn = mn * 10 + (in[q++] - '0'); dig = 1;
        }
        if (in[q] == ',') {
            q++;
            while (in[q] >= '0' && in[q] <= '9') q++;
        }
        if (dig && in[q] == '}' && mn == 0) return 0;
    }
    return 1;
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
    /* phase55: 前一单字面原子字节集 (占有冗余判定);
     * 组/反向引用/零宽/多字面 known=0 保守计 bad */
    unsigned char prev_atom[256], pend_class[256];
    int prev_atom_known = 0, pend_class_known = 0;
    memset(prev_atom, 0, 256);
    memset(pend_class, 0, 256);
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
    /* phase53: 条件组冗余面定版掩码 (组号<=64 确定已设),
     * pending 组尾待量词下限决议, define_mask DEFINE 内组
     * (确定未设); cond_mode 0普通 1DEFINE 2真 3假 4相同 */
    static unsigned long long grp_entry_def[32768];
    static unsigned long long grp_branch_def[32768];
    static unsigned long long grp_first_def[32768];
    static int grp_cond_mode[32768], grp_cond_branch[32768];
    static int grp_own_num[32768];
    /* phase69: 帧前分支/当前分支定义组掩码 */
    static unsigned long long grp_sib69[32768];
    static unsigned long long grp_branch_grp69[32768];
    /* phase71/73/75: 主面命名 definite 按名交集 (异名
     * 槽 <=512 八字掩码, 超限保守不跟踪; 与
     * definite_mask 并行) */
    static uk_se_name73_t grp_entry_name71[32768];
    static uk_se_name73_t grp_branch_name71[32768];
    static uk_se_name73_t grp_first_name71[32768];
    static int grp_own_name71[32768];
    static const char *dname71_ptr[512];
    static size_t dname71_len[512];
    int dname71_n = 0;
    uk_se_name73_t definite_name71 = {{0}};
    uk_se_name73_t pending_name71 = {{0}};
    uk_se_name73_t pending_entry_name71 = {{0}};
    unsigned long long top_sib69 = 0, top_branch69 = 0;
    unsigned long long definite_mask = 0, define_mask = 0;
    unsigned long long pending_mask = 0, pending_entry = 0;
    int pending_valid = 0, define_depth = 0;
    int dead_depth67 = 0; /* phase67 死分支组确定未设 */
    int prescan_done = 0;
    uk_se_cond_scan_t prescan;
    static const char *prescan_name_ptr[16384];
    static size_t prescan_name_len[16384];
    int depth = 0;
    int flag_n = 0;
    int flag_depth[4096], flag_saved[4096];
    while (in[i]) {
        char c = in[i];
        /* phase79: 组深度界 4096 (与标志栈同界): 更深
         * 嵌套在翻译/regcomp 递归面 8MB 栈约 12000 层
         * 起 SIGSEGV (plain/nc/DEFINE 双倍发射面实证,
         * 大栈同面绿), 界外保守计 bad 不崩溃; 模型面
         * pcre_to_ere 同界。 */
        if (depth > 4096) return -1;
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
        if (pending_valid && !in_class) {
            /* phase53: 组尾定版待量词下限决议 (下限0 回入口) */
            pending_valid = 0;
            if (c == '*' || c == '?') {
                definite_mask = pending_entry;
                definite_name71 = pending_entry_name71;
            } /* phase71 */
            else if (c == '{') {
                size_t j = i + 1; long mn = 0; int dig = 0;
                while (in[j] >= '0' && in[j] <= '9') {
                    mn = mn * 10 + (in[j++] - '0'); dig = 1;
                }
                if (dig && in[j] == ',') {
                    j++;
                    while (in[j] >= '0' && in[j] <= '9') j++;
                }
                if (dig && in[j] == '}' && mn == 0) {
                    definite_mask = pending_entry;
                    definite_name71 = pending_entry_name71;
                } else {
                    definite_mask = pending_mask;
                    definite_name71 = pending_name71;
                } /* phase71 */
            } else {
                definite_mask = pending_mask;
                definite_name71 = pending_name71;
            } /* phase71 */
        }
        if (c == '\\') {
            char e = in[i + 1];
            if (!e) return -1;
            if (!in_class) {
                /* phase55: 单字面原子集 (零宽/反向引用/
                 * 可变长 \R\X 未知保守) */
                int av; size_t ae;
                memset(prev_atom, 0, 256);
                prev_atom_known = 0;
                if (strchr("bBAzZK", e) ||
                    (e >= '1' && e <= '9') || e == 'g' ||
                    e == 'k' || e == 'R' || e == 'X') {
                } else if (e == 'Q') {
                    size_t k = i + 2;
                    while (in[k] &&
                           !(in[k] == '\\' && in[k + 1] == 'E'))
                        k++;
                    if (k > i + 2) {
                        prev_atom[(unsigned char)in[k - 1]] = 1;
                        if (caseless)
                            uk_se_set_close_case(prev_atom);
                        prev_atom_known = 1;
                    }
                } else if (e == 'C') {
                    int v;
                    for (v = 1; v <= 255; v++) prev_atom[v] = 1;
                    prev_atom_known = 1;
                } else if (e == 'N' && in[i + 2] != '{') {
                    int v;
                    for (v = 1; v <= 255; v++) prev_atom[v] = 1;
                    prev_atom['\n'] = 0;
                    prev_atom_known = 1;
                } else
                    prev_atom_known = uk_se_atom_set(
                        in, i, caseless, prev_atom, &av, &ae);
            }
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
                    /* phase52: 元字面 collating 发射,
                     * 非安全位置不再计 bad 同模型面 */
                    if (uk_se_ere_caseless_literal(out,
                            cap, &w, (char)lit, in_class,
                            caseless))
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
                if (dead_depth67 > 0 && !in_class && e == 'g' &&
                    (in[i + 2] == '<' || in[i + 2] == '\'')) {
                    /* phase87: 死面 \g<名/号>/\g'名' 子例程
                     * 形永不执行, 目标校验后占位 (); caseless
                     * 调用点标志不泄漏, 模型面同口径 */
                    char close87 = in[i + 2] == '<' ? '>' : '\'';
                    size_t j = i + 3, k;
                    long tgt87 = -1; int ok87 = 0;
                    while (in[j] && in[j] != close87) j++;
                    if (in[j] != close87 || j == i + 3)
                        return -1;
                    if (!prescan_done) {
                        uk_se_cond_scan(in, 0, 0, 0, 0, 0,
                                        prescan_name_ptr,
                                        prescan_name_len, &prescan);
                        prescan_done = 1;
                    }
                    if (!prescan.reliable) return -1;
                    if ((in[i + 3] >= '0' && in[i + 3] <= '9') ||
                        in[i + 3] == '+' || in[i + 3] == '-') {
                        int rel87 = 0; long v87 = 0;
                        k = i + 3;
                        if (in[k] == '+' || in[k] == '-') {
                            rel87 = in[k] == '+' ? 1 : -1; k++;
                        }
                        if (k >= j) return -1;
                        for (; k < j; k++) {
                            if (in[k] < '0' || in[k] > '9')
                                return -1;
                            v87 = v87 * 10 + (in[k] - '0');
                            if (v87 > 99999) return -1;
                        }
                        tgt87 = rel87 > 0 ? grp_counter + v87 :
                                rel87 < 0 ? grp_counter - v87 + 1 :
                                v87;
                        ok87 = rel87 ? (v87 >= 1 && tgt87 >= 1 &&
                                        tgt87 <= prescan.total) :
                               (tgt87 <= prescan.total);
                    } else {
                        ok87 = 0;
                        for (k = i + 3; k < j; k++)
                            if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                                  (in[k] >= 'a' && in[k] <= 'z') ||
                                  (in[k] >= '0' && in[k] <= '9') ||
                                  in[k] == '_')) return -1;
                        for (k = 0; k < (size_t)prescan.name_n; k++)
                            if (prescan_name_len[k] == j - (i + 3) &&
                                !memcmp(prescan_name_ptr[k], in + i + 3,
                                        prescan_name_len[k]))
                                ok87 = 1;
                    }
                    if (!ok87) return -1;
                    if (uk_se_ere_puts(out, cap, &w, "()"))
                        return -1;
                    at_start = 0; after_nl = 0; prev_dollar = 0;
                    prev_word = 3; prev_atom_known = 0;
                    i = j + 1; prev_quant = 0; continue;
                }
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
            /* phase52: 类内转义标点为字面标点, 元字面
             * collating/普通标点原字, 不带反斜杠成员 */
            if (in_class) {
                if (uk_se_ere_literal(out, cap, &w, e, 1))
                    return -1;
            } else if (uk_se_ere_put(out, cap, &w, '\\') ||
                       uk_se_ere_put(out, cap, &w, e))
                return -1;
            if (in_class) { class_elems++; class_first = 0; }
            i += 2; prev_quant = 0; continue;
        }
        if (in_class) {
            if (c == ']' && !class_first) {
                in_class = 0;
                memcpy(prev_atom, pend_class, 256); /* phase55 */
                prev_atom_known = pend_class_known;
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
                prev_atom_known = 0;
                continue;
            }
            if (!strncmp(in + i, "(?=", 3) ||
                !strncmp(in + i, "(?!", 3) ||
                !strncmp(in + i, "(?<=", 4) ||
                !strncmp(in + i, "(?<!", 4)) {
                /* phase60/61: 断言冗余面恒真译 ()/恒假译永不
                 * 匹配组, 未决定计 bad; 零宽位置状态不变,
                 * 原子集空 (占有重复真空冗余) */
                size_t e2; int truth; int cap88 = 0;
                if (!uk_se_assert_redundant(in, i, caseless,
                                            extended, &e2,
                                            &truth, grp_counter,
                                            noauto, &cap88))
                    return -1;
                if (cap88) {
                    /* phase88: 断言内 DEFINE 捕获未设占位
                     * (永不分支内空组, 反向引用未设不命中
                     * 同顶层 DEFINE), 编号/命名/未设入账 */
                    int t88, q88;
                    int sig_off88 = sig_n, sig_len88 = 0, dd88;
                    for (dd88 = 0; dd88 < depth; dd88++)
                        if (grp_reset[dd88]) {
                            if (sig_n + 2 > (1 << 20))
                                return -1;
                            sig_pool[sig_n++] =
                                grp_serial[dd88];
                            sig_pool[sig_n++] =
                                grp_branch[dd88];
                            sig_len88 += 2;
                        }
                    for (q88 = 0;
                         q88 < uk_se_assert_name88_n; q88++) {
                        int r88;
                        for (r88 = 0; r88 < name_n; r88++) {
                            int same88 =
                                name_len[r88] ==
                                    uk_se_assert_name88_len[q88] &&
                                !memcmp(name_ptr[r88],
                                        uk_se_assert_name88_ptr[q88],
                                        name_len[r88]);
                            if (name_num[r88] ==
                                    uk_se_assert_name88_num[q88] &&
                                !same88) return -1;
                            if (same88 && !dupnames) {
                                int a88, b88, ok88 = 0;
                                for (a88 = 0;
                                     a88 < sig_len88 && !ok88;
                                     a88 += 2)
                                    for (b88 = 0;
                                         b88 <
                                             name_sig_len[r88];
                                         b88 += 2)
                                        if (sig_pool[sig_off88 +
                                                     a88] ==
                                                sig_pool[
                                                    name_sig_off[r88] +
                                                    b88] &&
                                            sig_pool[sig_off88 +
                                                     a88 + 1] !=
                                                sig_pool[
                                                    name_sig_off[r88] +
                                                    b88 + 1])
                                            ok88 = 1;
                                if (!ok88) return -1;
                            }
                        }
                        if (name_n >= 16384) return -1;
                        name_ptr[name_n] =
                            uk_se_assert_name88_ptr[q88];
                        name_len[name_n] =
                            uk_se_assert_name88_len[q88];
                        name_num[name_n] =
                            uk_se_assert_name88_num[q88];
                        name_sig_off[name_n] = sig_off88;
                        name_sig_len[name_n++] = sig_len88;
                    }
                    if (uk_se_ere_puts(out, cap, &w,
                                       "(([^\x01-\xff])"))
                        return -1;
                    for (t88 = 1; t88 <= cap88; t88++) {
                        int num88 = grp_counter + t88;
                        if (num88 > 0 && num88 < 32768) {
                            if (cap_ere[num88])
                                cap_ambig[num88] = 1;
                            else cap_ere[num88] =
                                uk_se_ere_group_count(out, w)
                                + 1;
                        }
                        if (uk_se_ere_puts(out, cap, &w, "()"))
                            return -1;
                        if (num88 >= 1 && num88 <= 64) {
                            top_branch69 |=
                                1ULL << (num88 - 1);
                            for (dd88 = 0; dd88 < depth;
                                 dd88++)
                                grp_branch_grp69[dd88] |=
                                    1ULL << (num88 - 1);
                            define_mask |=
                                1ULL << (num88 - 1);
                        }
                    }
                    if (uk_se_ere_puts(out, cap, &w, "|)"))
                        return -1;
                    grp_counter += cap88;
                }
                if (uk_se_ere_puts(out, cap, &w, truth
                        ? "()" : "([^\x01-\xff])"))
                    return -1;
                memset(prev_atom, 0, 256);
                prev_atom_known = 1;
                i = e2; prev_quant = 0;
                continue;
            }
            if (!strncmp(in + i, "(?:", 3) ||
                !strncmp(in + i, "(?>", 3)) {
                /* phase54: 原子组仅无选择点体等价非捕获组 */
                if (!strncmp(in + i, "(?>", 3) &&
                    !uk_se_atomic_choice_free(in, i + 3, extended))
                    return -1;
                if (depth >= 32768) return -1;
                grp_reset[depth] = 0;
                grp_entry_def[depth] = definite_mask; grp_entry_name71[depth] = definite_name71; grp_branch_name71[depth] = (uk_se_name73_t){{0}}; grp_first_name71[depth] = (uk_se_name73_t){{0}}; grp_own_name71[depth] = 0; /* phase71 */ grp_branch_def[depth] = 0; grp_first_def[depth] = 0; grp_cond_mode[depth] = 0; grp_cond_branch[depth] = 0; grp_own_num[depth] = 0; /* phase53 */ grp_sib69[depth] = 0; grp_branch_grp69[depth] = 0; /* phase69 */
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
                if (!noauto && grp_counter >= 1 &&
                    grp_counter <= 64) {
                    int dd69; /* phase69 当前分支入账 */
                    top_branch69 |= 1ULL << (grp_counter - 1);
                    for (dd69 = 0; dd69 < depth; dd69++)
                        grp_branch_grp69[dd69] |=
                            1ULL << (grp_counter - 1);
                    if (define_depth > 0 || dead_depth67 > 0) /* phase67 */
                        define_mask |= 1ULL << (grp_counter - 1);
                    else
                        define_mask &= ~(1ULL << (grp_counter - 1));
                } /* phase53 */
                grp_reset[depth] = 1;
                grp_entry_def[depth] = definite_mask; grp_entry_name71[depth] = definite_name71; grp_branch_name71[depth] = (uk_se_name73_t){{0}}; grp_first_name71[depth] = (uk_se_name73_t){{0}}; grp_own_name71[depth] = 0; /* phase71 */ grp_branch_def[depth] = 0; grp_first_def[depth] = 0; grp_cond_mode[depth] = 0; grp_cond_branch[depth] = 0; grp_own_num[depth] = noauto ? 0 : grp_counter; /* phase53 */ grp_sib69[depth] = 0; grp_branch_grp69[depth] = 0; /* phase69 */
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
                    int own_name71 = 0; /* phase71 */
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
                        if (num >= 1 && num <= 64) {
                            int dd69; /* phase69 */
                            top_branch69 |= 1ULL << (num - 1);
                            for (dd69 = 0; dd69 < depth;
                                 dd69++)
                                grp_branch_grp69[dd69] |=
                                    1ULL << (num - 1);
                            if (define_depth > 0 || dead_depth67 > 0) /* phase67 */
                                define_mask |= 1ULL << (num - 1);
                            else
                                define_mask &= ~(1ULL << (num - 1));
                        } /* phase53 */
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
                        {   /* phase71 异名槽分配 */
                            int dq;
                            own_name71 = 0;
                            for (dq = 0; dq < dname71_n; dq++)
                                if (dname71_len[dq] == k - j &&
                                    !memcmp(dname71_ptr[dq],
                                            in + j, k - j))
                                    own_name71 = dq + 1;
                            if (!own_name71 && dname71_n < 512) { /* phase75 */
                                dname71_ptr[dname71_n] = in + j;
                                dname71_len[dname71_n] = k - j;
                                own_name71 = ++dname71_n;
                            }
                        }
                    }
                    if (depth >= 32768) return -1;
                    grp_reset[depth] = 0;
                    grp_entry_def[depth] = definite_mask; grp_entry_name71[depth] = definite_name71; grp_branch_name71[depth] = (uk_se_name73_t){{0}}; grp_first_name71[depth] = (uk_se_name73_t){{0}}; grp_own_name71[depth] = 0; /* phase71 */ grp_branch_def[depth] = 0; grp_first_def[depth] = 0; grp_cond_mode[depth] = 0; grp_cond_branch[depth] = 0; grp_own_num[depth] = grp_counter; /* phase53 */ grp_sib69[depth] = 0; grp_branch_grp69[depth] = 0; /* phase69 */ grp_own_name71[depth] = own_name71; /* phase71 */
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
                i = j + 1; prev_quant = 0;
                prev_atom_known = 0; continue;
            }
            if (!strncmp(in + i, "(?(", 3)) {
                /* phase53: 条件组冗余面 (DEFINE/确定已设/确定
                 * 未设/双分支相同), 其余计 bad, 模型面同口径 */
                size_t j = i + 3, cond_end = 0;
                int kind = 0, target = 0, mode = 0, q;
                /* kind 1define 2r 3rnum 4rname 5num 6rel
                 * 7name 8version */
                const char *tname = NULL; size_t tname_len = 0;
                if (!prescan_done) {
                    uk_se_cond_scan(in, 0, 0, 0, 0, 0,
                                    prescan_name_ptr,
                                    prescan_name_len, &prescan);
                    prescan_done = 1;
                }
                if (!strncmp(in + j, "DEFINE)", 7)) {
                    kind = 1; cond_end = j + 7;
                } else if (!strncmp(in + j, "R)", 2)) {
                    kind = 2; cond_end = j + 2;
                } else if (!strncmp(in + j, "R&", 2)) {
                    const char *e = strchr(in + j + 2, ')');
                    if (e && e > in + j + 2) {
                        kind = 4; tname = in + j + 2;
                        tname_len = (size_t)(e - tname);
                        cond_end = (size_t)(e - in) + 1;
                    }
                } else if (in[j] == 'R' && in[j + 1] >= '0' &&
                           in[j + 1] <= '9') {
                    size_t k = j + 1; long v = 0;
                    while (in[k] >= '0' && in[k] <= '9')
                        v = v * 10 + (in[k++] - '0');
                    if (in[k] == ')') {
                        kind = 3; target = (int)v;
                        cond_end = k + 1;
                    }
                } else if (in[j] >= '0' && in[j] <= '9') {
                    size_t k = j; long v = 0;
                    while (in[k] >= '0' && in[k] <= '9')
                        v = v * 10 + (in[k++] - '0');
                    if (in[k] == ')') {
                        kind = 5; target = (int)v;
                        cond_end = k + 1;
                    }
                } else if ((in[j] == '+' || in[j] == '-') &&
                           in[j + 1] >= '0' && in[j + 1] <= '9') {
                    size_t k = j + 1; long v = 0;
                    while (in[k] >= '0' && in[k] <= '9')
                        v = v * 10 + (in[k++] - '0');
                    if (in[k] == ')') {
                        kind = 6;
                        target = in[j] == '+'
                            ? grp_counter + (int)v
                            : grp_counter - (int)v + 1;
                        cond_end = k + 1;
                    }
                } else if (in[j] == '<' || in[j] == '\'') {
                    char cl = in[j] == '<' ? '>' : '\'';
                    const char *e = strchr(in + j + 1, cl);
                    if (e && e > in + j + 1 && e[1] == ')') {
                        kind = 7; tname = in + j + 1;
                        tname_len = (size_t)(e - tname);
                        cond_end = (size_t)(e - in) + 2;
                    }
                } else if (!strncmp(in + j, "VERSION", 7)) {
                    size_t k = j + 7, st;
                    if (!strncmp(in + k, ">=", 2) ||
                        !strncmp(in + k, "<=", 2)) k += 2;
                    else if (in[k] == '>' || in[k] == '<' ||
                             in[k] == '=') k++;
                    else k = 0;
                    if (k) {
                        int dots = 0, digs = 0;
                        st = k;
                        while ((in[k] >= '0' && in[k] <= '9') ||
                               in[k] == '.') {
                            if (in[k] == '.') dots++;
                            else digs++;
                            k++;
                        }
                        if (k > st && in[k] == ')' && digs &&
                            dots <= 1) {
                            kind = 8; cond_end = k + 1;
                        }
                    }
                }
                if (!kind && dead_depth67 > 0 &&
                    (!strncmp(in + j, "?=", 2) ||
                     !strncmp(in + j, "?!", 2) ||
                     !strncmp(in + j, "?<=", 3) ||
                     !strncmp(in + j, "?<!", 3))) {
                    /* phase74: 死支断言永不执行, 体内捕获
                     * 组真编号登记 (普通/命名/重置/嵌套
                     * 条件与断言/标志/noauto/J 同模型面),
                     * define 未设入账, ERE 占位空组保反向
                     * 引用映射; 畸形/重名计 bad */
                    static int fr74_na[32768], fr74_ext[32768];
                    static int fr74_dup[32768], fr74_base[32768];
                    static int fr74_max[32768];
                    static int fr74_serial[32768], fr74_br[32768];
                    size_t k = i + 2;
                    int fr74_n = 0, na74 = noauto;
                    int ext74 = extended, dup74 = dupnames;
                    while (1) {
                        char ch74;
                        const char *nm74 = NULL;
                        size_t nml74 = 0, adv74 = 0;
                        int cap74 = 0, reset74 = 0;
                        if (!in[k]) return -1;
                        ch74 = in[k];
                        if (ext74 && (ch74 == ' ' ||
                            ch74 == '\t' || ch74 == '\n' ||
                            ch74 == '\r' || ch74 == '\x0b' ||
                            ch74 == '\f' || ch74 == '#')) {
                            if (ch74 == '#')
                                while (in[k] && in[k] != '\n')
                                    k++;
                            else k++;
                            continue;
                        }
                        if (ch74 == '\\') {
                            if (!strncmp(in + k, "\\Q", 2)) {
                                const char *e74 =
                                    strstr(in + k + 2, "\\E");
                                k = e74 ? (size_t)(e74 - in) + 2
                                        : strlen(in);
                            } else {
                                if (!in[k + 1]) return -1;
                                k += 2;
                            }
                            continue;
                        }
                        if (ch74 == '[') {
                            k++;
                            if (in[k] == '^') k++;
                            if (in[k] == ']') k++;
                            while (in[k] && in[k] != ']') {
                                if (!strncmp(in + k, "\\Q", 2)) {
                                    const char *e74 = strstr(
                                        in + k + 2, "\\E");
                                    k = e74 ?
                                        (size_t)(e74 - in) + 2
                                        : strlen(in);
                                    continue;
                                }
                                if (in[k] == '[' &&
                                    (in[k + 1] == '.' ||
                                     in[k + 1] == ':' ||
                                     in[k + 1] == '=')) {
                                    char mk74 = in[k + 1];
                                    k += 2;
                                    while (in[k] && in[k + 1] &&
                                           !(in[k] == mk74 &&
                                             in[k + 1] == ']'))
                                        k++;
                                    k = (in[k] && in[k + 1]) ?
                                        k + 2 : strlen(in);
                                    continue;
                                }
                                if (in[k] == '\\') k++;
                                k++;
                            }
                            if (!in[k]) return -1;
                            k++; continue;
                        }
                        if (ch74 == '|') {
                            if (fr74_n &&
                                fr74_serial[fr74_n - 1] >= 0) {
                                if (grp_counter >
                                    fr74_max[fr74_n - 1])
                                    fr74_max[fr74_n - 1] =
                                        grp_counter;
                                grp_counter =
                                    fr74_base[fr74_n - 1];
                                fr74_br[fr74_n - 1]++;
                            }
                            k++; continue;
                        }
                        if (ch74 == ')') {
                            if (!fr74_n) return -1;
                            fr74_n--;
                            if (fr74_serial[fr74_n] >= 0 &&
                                fr74_max[fr74_n] > grp_counter)
                                grp_counter = fr74_max[fr74_n];
                            na74 = fr74_na[fr74_n];
                            ext74 = fr74_ext[fr74_n];
                            dup74 = fr74_dup[fr74_n];
                            k++;
                            if (!fr74_n) {
                                kind = 9; cond_end = k; break;
                            }
                            continue;
                        }
                        if (ch74 != '(') { k++; continue; }
                        if (!strncmp(in + k, "(?#", 3)) {
                            const char *e74 =
                                strchr(in + k + 3, ')');
                            if (!e74) return -1;
                            k = (size_t)(e74 - in) + 1;
                            continue;
                        }
                        if (!strncmp(in + k, "(?(DEFINE)", 10) ||
                            !strncmp(in + k, "(?:", 3) ||
                            !strncmp(in + k, "(?=", 3) ||
                            !strncmp(in + k, "(?!", 3) ||
                            !strncmp(in + k, "(?>", 3) ||
                            !strncmp(in + k, "(?<=", 4) ||
                            !strncmp(in + k, "(?<!", 4)) {
                            if (fr74_n >= 32768) return -1;
                            fr74_na[fr74_n] = na74;
                            fr74_ext[fr74_n] = ext74;
                            fr74_dup[fr74_n] = dup74;
                            fr74_base[fr74_n] = -1;
                            fr74_max[fr74_n] = -1;
                            fr74_serial[fr74_n] = -1;
                            fr74_br[fr74_n] = 0; fr74_n++;
                            k += !strncmp(in + k, "(?(DEFINE)",
                                          10) ? 10 :
                                 (!strncmp(in + k, "(?<=", 4) ||
                                  !strncmp(in + k, "(?<!", 4))
                                 ? 4 : 3;
                            continue;
                        }
                        if (!strncmp(in + k, "(?(", 3)) {
                            if (fr74_n >= 32766) return -1;
                            fr74_na[fr74_n] = na74;
                            fr74_ext[fr74_n] = ext74;
                            fr74_dup[fr74_n] = dup74;
                            fr74_base[fr74_n] = -1;
                            fr74_max[fr74_n] = -1;
                            fr74_serial[fr74_n] = -1;
                            fr74_br[fr74_n] = 0; fr74_n++;
                            if (!strncmp(in + k + 3, "?=", 2) ||
                                !strncmp(in + k + 3, "?!", 2) ||
                                !strncmp(in + k + 3, "?<=", 3) ||
                                !strncmp(in + k + 3, "?<!", 3)) {
                                fr74_na[fr74_n] = na74;
                                fr74_ext[fr74_n] = ext74;
                                fr74_dup[fr74_n] = dup74;
                                fr74_base[fr74_n] = -1;
                                fr74_max[fr74_n] = -1;
                                fr74_serial[fr74_n] = -1;
                                fr74_br[fr74_n] = 0; fr74_n++;
                                k += in[k + 4] == '<' ? 6 : 5;
                            } else {
                                const char *e74 =
                                    strchr(in + k + 3, ')');
                                if (!e74) return -1;
                                k = (size_t)(e74 - in) + 1;
                            }
                            continue;
                        }
                        {   const char *pre74 = NULL;
                            char cl74 = 0; size_t plen74 = 0;
                            if (!strncmp(in + k, "(?P<", 4)) {
                                pre74 = in + k; plen74 = 4;
                                cl74 = '>';
                            } else if (!strncmp(in + k, "(?<", 3)) {
                                pre74 = in + k; plen74 = 3;
                                cl74 = '>';
                            } else if (!strncmp(in + k, "(?'", 3)) {
                                pre74 = in + k; plen74 = 3;
                                cl74 = '\'';
                            }
                            if (pre74) {
                                size_t q74 = k + plen74, e74;
                                if (!((in[q74] >= 'A' &&
                                       in[q74] <= 'Z') ||
                                      (in[q74] >= 'a' &&
                                       in[q74] <= 'z') ||
                                      in[q74] == '_'))
                                    return -1;
                                for (e74 = q74; in[e74] &&
                                     in[e74] != cl74; e74++)
                                    if (!((in[e74] >= 'A' &&
                                           in[e74] <= 'Z') ||
                                          (in[e74] >= 'a' &&
                                           in[e74] <= 'z') ||
                                          (in[e74] >= '0' &&
                                           in[e74] <= '9') ||
                                          in[e74] == '_'))
                                        return -1;
                                if (in[e74] != cl74 ||
                                    e74 == q74) return -1;
                                nm74 = in + q74;
                                nml74 = e74 - q74;
                                adv74 = e74 + 1 - k; cap74 = 1;
                            }
                        }
                        if (!cap74 &&
                            !strncmp(in + k, "(?|", 3)) {
                            cap74 = !na74; reset74 = 1; adv74 = 3;
                        } else if (!cap74 && (
                            !strncmp(in + k, "(?&", 3) ||
                            !strncmp(in + k, "(?P>", 4) ||
                            !strncmp(in + k, "(?P=", 4) ||
                            (in[k + 1] == '?' &&
                             ((in[k + 2] >= '0' &&
                               in[k + 2] <= '9') ||
                              in[k + 2] == '+' ||
                              in[k + 2] == 'R' ||
                              (in[k + 2] == '-' &&
                               in[k + 3] >= '0' &&
                               in[k + 3] <= '9'))))) {
                            const char *e74 = strchr(in + k, ')');
                            if (!e74) return -1;
                            k = (size_t)(e74 - in) + 1;
                            continue;
                        } else if (!cap74 && in[k + 1] == '?' &&
                            in[k + 2] &&
                            strchr("ixsUJmn^-):", in[k + 2])) {
                            size_t q74 = k + 2;
                            int neg74 = 0, nna74 = na74;
                            int nxt74 = ext74, ndup74 = dup74;
                            if (in[q74] == '^') {
                                nna74 = nxt74 = ndup74 = 0;
                                q74++;
                                while (in[q74] &&
                                       strchr("ixsUJmn", in[q74])) {
                                    if (in[q74] == 'n')
                                        nna74 = 1;
                                    else if (in[q74] == 'x')
                                        nxt74 = 1;
                                    else if (in[q74] == 'J')
                                        ndup74 = 1;
                                    q74++;
                                }
                            } else while (in[q74] &&
                                strchr("ixsUJmn-", in[q74])) {
                                if (in[q74] == '-') {
                                    if (neg74) return -1;
                                    neg74 = 1;
                                } else if (in[q74] == 'n')
                                    nna74 = !neg74;
                                else if (in[q74] == 'x')
                                    nxt74 = !neg74;
                                else if (in[q74] == 'J')
                                    ndup74 = !neg74;
                                q74++;
                            }
                            if (in[q74] != ')' && in[q74] != ':')
                                return -1;
                            if (in[q74] == ':') {
                                if (fr74_n >= 32768) return -1;
                                fr74_na[fr74_n] = na74;
                                fr74_ext[fr74_n] = ext74;
                                fr74_dup[fr74_n] = dup74;
                                fr74_base[fr74_n] = -1;
                                fr74_max[fr74_n] = -1;
                                fr74_serial[fr74_n] = -1;
                                fr74_br[fr74_n] = 0; fr74_n++;
                            }
                            na74 = nna74; ext74 = nxt74;
                            dup74 = ndup74;
                            k = q74 + 1; continue;
                        } else if (!cap74 &&
                                   (in[k + 1] == '?' ||
                                    !strncmp(in + k, "(*", 2)))
                            return -1;
                        else if (!cap74) {
                            cap74 = !na74; adv74 = 1;
                        }
                        if (cap74) {
                            int num74 = ++grp_counter, dd74;
                            if (num74 > 0 && num74 < 32768) {
                                if (cap_ere[num74])
                                    cap_ambig[num74] = 1;
                                else cap_ere[num74] =
                                    uk_se_ere_group_count(out, w)
                                    + 1;
                            }
                            if (uk_se_ere_puts(out, cap, &w,
                                               "()"))
                                return -1;
                            if (num74 >= 1 && num74 <= 64) {
                                top_branch69 |=
                                    1ULL << (num74 - 1);
                                for (dd74 = 0; dd74 < depth;
                                     dd74++)
                                    grp_branch_grp69[dd74] |=
                                        1ULL << (num74 - 1);
                                define_mask |=
                                    1ULL << (num74 - 1);
                            }
                            if (nm74) {
                                int sig_off74 = sig_n;
                                int sig_len74 = 0, q74;
                                for (dd74 = 0; dd74 < depth;
                                     dd74++)
                                    if (grp_reset[dd74]) {
                                        if (sig_n + 2 >
                                            (1 << 20))
                                            return -1;
                                        sig_pool[sig_n++] =
                                            grp_serial[dd74];
                                        sig_pool[sig_n++] =
                                            grp_branch[dd74];
                                        sig_len74 += 2;
                                    }
                                for (dd74 = 0; dd74 < fr74_n;
                                     dd74++)
                                    if (fr74_serial[dd74] >= 0) {
                                        if (sig_n + 2 >
                                            (1 << 20))
                                            return -1;
                                        sig_pool[sig_n++] =
                                            fr74_serial[dd74];
                                        sig_pool[sig_n++] =
                                            fr74_br[dd74];
                                        sig_len74 += 2;
                                    }
                                for (q74 = 0; q74 < name_n;
                                     q74++) {
                                    int same74 =
                                        name_len[q74] == nml74 &&
                                        !memcmp(name_ptr[q74],
                                                nm74, nml74);
                                    if (name_num[q74] == num74 &&
                                        !same74) return -1;
                                    if (same74 && !dup74) {
                                        int a74, b74, ok74 = 0;
                                        for (a74 = 0;
                                             a74 < sig_len74 &&
                                             !ok74; a74 += 2)
                                            for (b74 = 0;
                                                 b74 <
                                                 name_sig_len[q74];
                                                 b74 += 2)
                                                if (sig_pool[
                                                    sig_off74 + a74]
                                                    == sig_pool[
                                                    name_sig_off[q74]
                                                    + b74] &&
                                                    sig_pool[
                                                    sig_off74 + a74
                                                    + 1] != sig_pool[
                                                    name_sig_off[q74]
                                                    + b74 + 1])
                                                    ok74 = 1;
                                        if (!ok74) return -1;
                                    }
                                }
                                if (name_n >= 16384) return -1;
                                name_ptr[name_n] = nm74;
                                name_len[name_n] = nml74;
                                name_num[name_n] = num74;
                                name_sig_off[name_n] = sig_off74;
                                name_sig_len[name_n++] = sig_len74;
                                {   int dq74, found74 = 0;
                                    for (dq74 = 0;
                                         dq74 < dname71_n; dq74++)
                                        if (dname71_len[dq74] ==
                                                nml74 &&
                                            !memcmp(dname71_ptr[dq74],
                                                    nm74, nml74))
                                            found74 = 1;
                                    if (!found74 &&
                                        dname71_n < 512) { /* phase75 */
                                        dname71_ptr[dname71_n] =
                                            nm74;
                                        dname71_len[dname71_n] =
                                            nml74;
                                        dname71_n++;
                                    }
                                }
                            }
                        }
                        if (fr74_n >= 32768) return -1;
                        fr74_na[fr74_n] = na74;
                        fr74_ext[fr74_n] = ext74;
                        fr74_dup[fr74_n] = dup74;
                        fr74_base[fr74_n] = reset74 ?
                            grp_counter : -1;
                        fr74_max[fr74_n] = reset74 ?
                            grp_counter : -1;
                        fr74_serial[fr74_n] = reset74 ?
                            ++reset_serial : -1;
                        fr74_br[fr74_n] = 0; fr74_n++;
                        k += adv74;
                    }
                }
                if (!kind || !cond_end) return -1;
                if (tname) {
                    size_t k;
                    if (!((tname[0] >= 'A' && tname[0] <= 'Z') ||
                          (tname[0] >= 'a' && tname[0] <= 'z') ||
                          tname[0] == '_')) return -1;
                    for (k = 0; k < tname_len; k++)
                        if (!((tname[k] >= 'A' &&
                               tname[k] <= 'Z') ||
                              (tname[k] >= 'a' &&
                               tname[k] <= 'z') ||
                              (tname[k] >= '0' &&
                               tname[k] <= '9') ||
                              tname[k] == '_')) return -1;
                }
                if (kind == 3 || kind == 5 || kind == 6) {
                    if (!prescan.reliable || target < 1 ||
                        target > prescan.total) return -1;
                }
                if (kind == 4 || kind == 7) {
                    int found = 0;
                    if (!prescan.reliable) return -1;
                    for (q = 0; q < prescan.name_n; q++)
                        if (prescan_name_len[q] == tname_len &&
                            !memcmp(prescan_name_ptr[q], tname,
                                    tname_len)) found = 1;
                    if (!found) return -1;
                }
                if (dead_depth67 > 0 && kind != 1)
                    mode = 3; /* phase72 死支条件不执行 */
                else if (kind == 1) mode = 1;
                else if (kind >= 2 && kind <= 4) mode = 3;
                else if (kind != 8) {
                    if (kind == 7) {
                        int hits = 0, alldef = 1, dq71;
                        for (dq71 = 0; dq71 < dname71_n; dq71++)
                            if (dname71_len[dq71] == tname_len &&
                                !memcmp(dname71_ptr[dq71], tname,
                                        tname_len) &&
                                uk_se_name73_test(
                                    definite_name71, dq71))
                                mode = 2; /* phase71 按名 */
                        for (q = 0; q < name_n; q++) {
                            int h;
                            if (name_len[q] != tname_len ||
                                memcmp(name_ptr[q], tname,
                                       tname_len)) continue;
                            hits++; h = name_num[q];
                            if (h >= 1 && h <= 64 &&
                                (definite_mask >> (h - 1)) & 1ULL)
                                mode = 2;
                            if (!(h >= 1 && h <= 64 &&
                                  (define_mask >> (h - 1)) &
                                  1ULL)) alldef = 0;
                        }
                        if (!mode && hits && alldef) mode = 3;
                    } else {
                        if (target >= 1 && target <= 64 &&
                            (definite_mask >> (target - 1)) &
                            1ULL) mode = 2;
                        else if (target >= 1 && target <= 64 &&
                                 (define_mask >> (target - 1)) &
                                 1ULL) mode = 3;
                    }
                    if (!mode) {
                        /* phase68: 前向/祖先组确定未设
                         * (体内定义除外; 组内须外层无
                         * 重入且无重置祖先) */
                        int fwd = 0, ancestor68 = 0;
                        int reset_anc68 = 0, dd;
                        for (dd = 0; dd < depth; dd++)
                            if (grp_reset[dd])
                                reset_anc68 = 1;
                        if (kind == 7) {
                            int hits68 = 0, all_anc68 = 1;
                            fwd = 1;
                            for (q = 0; q < name_n; q++) {
                                int h, is_open68 = 0;
                                if (name_len[q] != tname_len ||
                                    memcmp(name_ptr[q], tname,
                                           tname_len))
                                    continue;
                                fwd = 0; hits68++;
                                h = name_num[q];
                                for (dd = 0; dd < depth; dd++)
                                    if (grp_own_num[dd] == h)
                                        is_open68 = 1;
                                if (!is_open68 &&
                                    !(h >= 1 && h <= 64 &&
                                      (define_mask >>
                                       (h - 1)) & 1ULL))
                                    all_anc68 = 0;
                            }
                            ancestor68 = hits68 && all_anc68;
                        } else {
                            if (target > grp_counter) fwd = 1;
                            for (dd = 0; dd < depth; dd++)
                                if (grp_own_num[dd] == target)
                                    ancestor68 = 1;
                        }
                        if (!reset_anc68 &&
                            uk_se_no_reentry68(in, i, depth,
                                               extended)) {
                            /* phase69: 分支兄弟组确定未设 */
                            if (kind == 7) {
                                int hits69 = 0, all_sib69 = 1;
                                for (q = 0; q < name_n; q++) {
                                    if (name_len[q] !=
                                            tname_len ||
                                        memcmp(name_ptr[q],
                                               tname,
                                               tname_len))
                                        continue;
                                    hits69++;
                                    if (!uk_se_sibling69(
                                            grp_sib69,
                                            grp_branch_grp69,
                                            depth, top_sib69,
                                            top_branch69,
                                            name_num[q]))
                                        all_sib69 = 0;
                                }
                                if (hits69 && all_sib69)
                                    mode = 3;
                            } else if (uk_se_sibling69(
                                           grp_sib69,
                                           grp_branch_grp69,
                                           depth, top_sib69,
                                           top_branch69,
                                           target))
                                mode = 3;
                        }
                        if (!mode && (fwd || ancestor68) &&
                            !reset_anc68 &&
                            uk_se_no_reentry68(in, i, depth,
                                               extended)) {
                            if (ancestor68 && !fwd) {
                                mode = 3;
                            } else {
                                uk_se_cond_scan_t bs;
                                static const char *bnp[16384];
                                static size_t bnl[16384];
                                int inner = 0;
                                uk_se_cond_scan(
                                    in, cond_end, 1, noauto,
                                    extended, grp_counter,
                                    bnp, bnl, &bs);
                                if (kind == 7) {
                                    for (q = 0;
                                         q < bs.name_n; q++)
                                        if (bnl[q] ==
                                                tname_len &&
                                            !memcmp(bnp[q],
                                                    tname,
                                                    tname_len))
                                            inner = 1;
                                } else if (target <= bs.total)
                                    inner = 1;
                                if (bs.reliable &&
                                    !bs.x_toggle && !inner)
                                    mode = 3;
                            }
                        }
                    }
                }
                if (!mode) {
                    uk_se_cond_scan_t bs;
                    static const char *bnp[16384];
                    static size_t bnl[16384];
                    uk_se_cond_scan(in, cond_end, 1, noauto,
                                    extended, grp_counter, bnp,
                                    bnl, &bs);
                    if (bs.reliable && !bs.x_toggle &&
                        bs.captures == 0 && bs.close >= 0) {
                        if (bs.split >= 0) {
                            size_t yl = (size_t)bs.split -
                                        cond_end;
                            size_t nl = (size_t)bs.close -
                                        (size_t)bs.split - 1;
                            if (yl == nl &&
                                !memcmp(in + cond_end,
                                        in + bs.split + 1, yl))
                                mode = 4;
                        } else if ((size_t)bs.close == cond_end)
                            mode = 4;
                    }
                    if (!mode) return -1;
                }
                if (depth >= 32768) return -1;
                grp_reset[depth] = 0;
                grp_entry_def[depth] = definite_mask; grp_entry_name71[depth] = definite_name71; grp_branch_name71[depth] = (uk_se_name73_t){{0}}; grp_first_name71[depth] = (uk_se_name73_t){{0}}; grp_own_name71[depth] = 0; /* phase71 */
                grp_branch_def[depth] = 0;
                grp_first_def[depth] = 0;
                grp_cond_mode[depth] = mode;
                grp_cond_branch[depth] = 0;
                grp_own_num[depth] = 0;
                grp_sib69[depth] = 0; /* phase69 */
                grp_branch_grp69[depth] = 0;
                entry_at_start[depth] = at_start;
                entry_after_nl[depth] = after_nl;
                entry_prev_dollar[depth] = prev_dollar;
                entry_prev_word[depth] = prev_word;
                grp_end_start[depth] = 1;
                grp_end_nl[depth] = 1;
                grp_end_dollar[depth] = 1;
                grp_end_word[depth] = 0;
                depth++;
                if (mode == 1 || mode == 3)
                    dead_depth67++; /* phase67 */
                if (mode == 1) {
                    define_depth++;
                    if (uk_se_ere_puts(out, cap, &w,
                                       "(([^\x01-\xff])("))
                        return -1;
                } else if (mode == 3) {
                    if (uk_se_ere_puts(out, cap, &w,
                                       "(([^\x01-\xff])("))
                        return -1;
                } else if (uk_se_ere_put(out, cap, &w, '('))
                    return -1;
                i = cond_end; prev_quant = 1;
                continue;
            }
            if (!strncmp(in + i, "(?", 2) &&
                (in[i + 2] == 'i' || in[i + 2] == 'x' ||
                 in[i + 2] == 's' || in[i + 2] == 'U' ||
                 in[i + 2] == 'J' || in[i + 2] == 'm' ||
                 in[i + 2] == 'n' || in[i + 2] == '^' ||
                 (in[i + 2] == '-' &&
                  !(in[i + 3] >= '0' && in[i + 3] <= '9')) ||
                 in[i + 2] == ')' || in[i + 2] == ':')) {
                /* phase87: (?-数字) 子例程非标志 */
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
                    grp_entry_def[depth] = definite_mask; grp_entry_name71[depth] = definite_name71; grp_branch_name71[depth] = (uk_se_name73_t){{0}}; grp_first_name71[depth] = (uk_se_name73_t){{0}}; grp_own_name71[depth] = 0; /* phase71 */ grp_branch_def[depth] = 0; grp_first_def[depth] = 0; grp_cond_mode[depth] = 0; grp_cond_branch[depth] = 0; grp_own_num[depth] = 0; /* phase53 */ grp_sib69[depth] = 0; grp_branch_grp69[depth] = 0; /* phase69 */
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
            if (dead_depth67 > 0 &&
                (!strncmp(in + i, "(?&", 3) ||
                 !strncmp(in + i, "(?P>", 4) ||
                 (!strncmp(in + i, "(?", 2) &&
                  ((in[i + 2] >= '0' && in[i + 2] <= '9') ||
                   in[i + 2] == 'R' ||
                   ((in[i + 2] == '+' || in[i + 2] == '-') &&
                    in[i + 3] >= '0' && in[i + 3] <= '9'))))) {
                /* phase87: DEFINE 体/确定死分支内子例程调用
                 * 永不执行 (含调用点标志作用域内), 目标存在
                 * 校验后占位 (); 活面调用仍计 bad, 不存在
                 * 目标畸形计 bad (grep -P 钉版), 模型同口径 */
                size_t j = i + 2, e87 = 0;
                long tgt87 = -1; int ok87 = 0;
                if (!prescan_done) {
                    uk_se_cond_scan(in, 0, 0, 0, 0, 0,
                                    prescan_name_ptr,
                                    prescan_name_len, &prescan);
                    prescan_done = 1;
                }
                if (!strncmp(in + i, "(?&", 3) ||
                    !strncmp(in + i, "(?P>", 4)) {
                    size_t q = i + (in[i + 2] == '&' ? 3 : 4), k;
                    const char *e = strchr(in + q, ')');
                    if (e && e > in + q && prescan.reliable) {
                        ok87 = 1;
                        for (k = q; in + k < e; k++)
                            if (!((in[k] >= 'A' && in[k] <= 'Z') ||
                                  (in[k] >= 'a' && in[k] <= 'z') ||
                                  (in[k] >= '0' && in[k] <= '9') ||
                                  in[k] == '_')) ok87 = 0;
                        if (ok87) {
                            ok87 = 0;
                            for (k = 0; k < (size_t)prescan.name_n;
                                 k++)
                                if (prescan_name_len[k] ==
                                        (size_t)(e - (in + q)) &&
                                    !memcmp(prescan_name_ptr[k],
                                            in + q,
                                            prescan_name_len[k]))
                                    ok87 = 1;
                        }
                        e87 = (size_t)(e - in) + 1;
                    }
                } else if (in[j] == 'R' && in[j + 1] == ')') {
                    ok87 = prescan.reliable; e87 = j + 2;
                } else {
                    int rel87 = 0; long v87 = 0;
                    if (in[j] == '+' || in[j] == '-') {
                        rel87 = in[j] == '+' ? 1 : -1; j++;
                    }
                    while (in[j] >= '0' && in[j] <= '9') {
                        v87 = v87 * 10 + (in[j++] - '0');
                        if (v87 > 99999) return -1;
                    }
                    if (in[j] == ')' && prescan.reliable) {
                        tgt87 = rel87 > 0 ? grp_counter + v87 :
                                rel87 < 0 ? grp_counter - v87 + 1 :
                                v87;
                        ok87 = rel87 ? (v87 >= 1 && tgt87 >= 1 &&
                                        tgt87 <= prescan.total) :
                               (tgt87 <= prescan.total);
                        e87 = j + 1;
                    }
                }
                if (!ok87) return -1;
                if (uk_se_ere_puts(out, cap, &w, "()"))
                    return -1;
                at_start = 0; after_nl = 0; prev_dollar = 0;
                prev_word = 3; prev_atom_known = 0;
                i = e87; prev_quant = 0; continue;
            }
            if (!strncmp(in + i, "(?", 2) ||
                !strncmp(in + i, "(*", 2)) return -1;
            if (depth >= 32768) return -1;
            if (!noauto) { grp_counter++; { if (grp_counter > 0 && grp_counter < 32768) { if (cap_ere[grp_counter]) cap_ambig[grp_counter] = 1; else cap_ere[grp_counter] = uk_se_ere_group_count(out, w) + 1; } } /* phase50 */ }
            if (!noauto && grp_counter >= 1 &&
                grp_counter <= 64) {
                int dd69; /* phase69 当前分支入账 */
                top_branch69 |= 1ULL << (grp_counter - 1);
                for (dd69 = 0; dd69 < depth; dd69++)
                    grp_branch_grp69[dd69] |=
                        1ULL << (grp_counter - 1);
                if (define_depth > 0 || dead_depth67 > 0) /* phase67 */
                    define_mask |= 1ULL << (grp_counter - 1);
                else
                    define_mask &= ~(1ULL << (grp_counter - 1));
            } /* phase53 */
            grp_reset[depth] = 0;
            grp_entry_def[depth] = definite_mask; grp_entry_name71[depth] = definite_name71; grp_branch_name71[depth] = (uk_se_name73_t){{0}}; grp_first_name71[depth] = (uk_se_name73_t){{0}}; grp_own_name71[depth] = 0; /* phase71 */ grp_branch_def[depth] = 0; grp_first_def[depth] = 0; grp_cond_mode[depth] = 0; grp_cond_branch[depth] = 0; grp_own_num[depth] = noauto ? 0 : grp_counter; /* phase53 */ grp_sib69[depth] = 0; grp_branch_grp69[depth] = 0; /* phase69 */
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
                memcpy(prev_atom, cset, 256);   /* phase55 */
                prev_atom_known = 1;
                i = cend; prev_quant = 0; continue;
            }
            memcpy(pend_class, cset, 256);      /* phase55 */
            pend_class_known = cknown;
            prev_atom_known = 0;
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
                else if (in[j] == '+') {
                    /* phase55: 冗余占有去 + 等价普通量词 */
                    if (!uk_se_possessive_ok(in, j + 1,
                            extended, caseless, dotall,
                            prev_atom, prev_atom_known, 0,
                            (long)(i - 1), definite_mask,
                            define_mask, grp_counter, depth, noauto,
                            name_ptr, name_len, name_num,
                            name_n))
                        return -1;
                    i = j + 1;
                }
            }
            prev_atom_known = 0;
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
                else if (in[j] == '+') {
                    /* phase55: 定长/后继不交/串尾冗余占有 */
                    size_t b = i - 1; long lo = 0, hi = -1;
                    int fixed; long qstart56;
                    while (b > 0 && in[b - 1] != '{') b--;
                    qstart56 = b ? (long)(b - 1) : -1;
                    while (in[b] >= '0' && in[b] <= '9')
                        lo = lo * 10 + (in[b++] - '0');
                    if (in[b] == ',') {
                        b++; hi = 0;
                        if (!(in[b] >= '0' && in[b] <= '9'))
                            hi = -1;
                        while (in[b] >= '0' && in[b] <= '9')
                            hi = hi * 10 + (in[b++] - '0');
                    } else hi = lo;
                    fixed = hi == lo;
                    if (!uk_se_possessive_ok(in, j + 1,
                            extended, caseless, dotall,
                            prev_atom, prev_atom_known, fixed,
                            qstart56, definite_mask,
                            define_mask, grp_counter, depth, noauto,
                            name_ptr, name_len, name_num,
                            name_n))
                        return -1;
                    i = j + 1;
                }
                prev_atom_known = 0;
                prev_quant = 1;
            } else {
                prev_quant = 0;
                memset(prev_atom, 0, 256);      /* phase55 */
                prev_atom['}'] = 1; prev_atom_known = 1;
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
            /* phase53: 条件组分支面 (DEFINE 单分支, 其余至多
             * 两分支; 未走分支永不命中前缀保留校验/编号) */
            { int cmode = depth > 0
                  ? grp_cond_mode[depth - 1] : 0;
              if (cmode == 1) return -1;
              if (cmode >= 2) {
                  if (grp_cond_branch[depth - 1]) return -1;
                  grp_cond_branch[depth - 1] = 1;
                  if (cmode == 3) dead_depth67--; /* phase67 else 活 */
                  else if (cmode == 2) dead_depth67++; /* else 死 */
                  grp_first_def[depth - 1] = definite_mask;
                  grp_first_name71[depth - 1] =
                      definite_name71; /* phase71 */
              }
              if (depth > 0) {
                  if (!grp_cond_branch[depth - 1] && cmode == 0) {
                      grp_branch_def[depth - 1] = definite_mask;
                      grp_branch_name71[depth - 1] =
                          definite_name71; /* phase71 */
                  } else if (cmode == 0) {
                      grp_branch_def[depth - 1] &= definite_mask;
                      grp_branch_name71[depth - 1] =
                          uk_se_name73_and(
                              grp_branch_name71[depth - 1],
                              definite_name71); /* phase71/73 交集 */
                  } else {
                      grp_branch_def[depth - 1] = definite_mask;
                      grp_branch_name71[depth - 1] =
                          definite_name71; /* phase71 */
                  }
                  if (cmode == 0)
                      grp_cond_branch[depth - 1] = 1;
                  definite_mask = grp_entry_def[depth - 1];
                  definite_name71 =
                      grp_entry_name71[depth - 1]; /* phase71 */
                  grp_sib69[depth - 1] |= /* phase69 */
                      grp_branch_grp69[depth - 1];
                  grp_branch_grp69[depth - 1] = 0;
              } else {
                  definite_mask = 0;
                  definite_name71 = (uk_se_name73_t){{0}}; /* phase71/73 */
                  top_sib69 |= top_branch69; /* phase69 */
                  top_branch69 = 0;
              }
              /* phase34: 重置组顶层 | 编号回到本组号 */
              if (depth > 0 && grp_reset[depth - 1]) {
                  if (grp_counter > grp_max[depth - 1])
                      grp_max[depth - 1] = grp_counter;
                  grp_counter = grp_base[depth - 1];
                  grp_branch[depth - 1]++;
              }
              if (cmode == 2 || cmode == 4) {
                  if (uk_se_ere_puts(out, cap, &w,
                                     "|([^\x01-\xff])("))
                      return -1;
              } else if (cmode == 3) {
                  if (uk_se_ere_puts(out, cap, &w, ")|"))
                      return -1;
              } else if (uk_se_ere_put(out, cap, &w, c))
                  return -1;
            }
            i++; prev_quant = 1;
            prev_atom_known = 0; continue;
        }
        if (c == ')') {
            int matched_grp = depth > 0; /* phase53 */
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
            /* phase53: 组尾定版 pending + 条件组发射收尾 */
            { const char *emit = ")";
              if (matched_grp) {
                  int cmode = grp_cond_mode[depth];
                  unsigned long long band =
                      grp_cond_branch[depth]
                      ? (grp_branch_def[depth] & definite_mask)
                      : definite_mask;
                  uk_se_name73_t band71 = /* phase71/73 */
                      grp_cond_branch[depth]
                      ? uk_se_name73_and(
                            grp_branch_name71[depth],
                            definite_name71)
                      : definite_name71;
                  unsigned long long pmask;
                  uk_se_name73_t pname71;
                  if (cmode == 1) {
                      pmask = grp_entry_def[depth];
                      pname71 = grp_entry_name71[depth];
                      define_depth--; dead_depth67--;
                      emit = ")|)";
                  } else if (cmode == 2) {
                      if (grp_cond_branch[depth])
                          dead_depth67--; /* phase67 */
                      pmask = grp_cond_branch[depth]
                          ? grp_first_def[depth] : definite_mask;
                      pname71 = grp_cond_branch[depth]
                          ? grp_first_name71[depth]
                          : definite_name71; /* phase71 死支不入 */
                      emit = grp_cond_branch[depth] ? "))" : ")";
                  } else if (cmode == 4) {
                      pmask = band; pname71 = band71;
                      emit = grp_cond_branch[depth] ? "))" : ")";
                  } else if (cmode == 3) {
                      if (!grp_cond_branch[depth])
                          dead_depth67--; /* phase67 */
                      pmask = grp_cond_branch[depth]
                          ? definite_mask
                          : grp_entry_def[depth];
                      pname71 = grp_cond_branch[depth]
                          ? definite_name71
                          : grp_entry_name71[depth]; /* phase71 */
                      emit = grp_cond_branch[depth] ? ")" : ")|)";
                  } else {
                      pmask = band; pname71 = band71;
                      if (grp_own_num[depth] >= 1 &&
                          grp_own_num[depth] <= 64)
                          pmask |= 1ULL <<
                              (grp_own_num[depth] - 1);
                      if (grp_own_name71[depth] >= 1 &&
                          grp_own_name71[depth] <= 512)
                          uk_se_name73_set(
                              &pname71,
                              grp_own_name71[depth] - 1);
                  } /* phase71 */
                  pending_mask = pmask;
                  pending_entry = grp_entry_def[depth];
                  pending_name71 = pname71; /* phase71 */
                  pending_entry_name71 =
                      grp_entry_name71[depth];
                  pending_valid = 1;
                  definite_mask = pmask;
                  definite_name71 = pname71; /* phase71 */
                  grp_cond_mode[depth] = 0;
                  grp_cond_branch[depth] = 0;
                  grp_own_num[depth] = 0;
                  grp_own_name71[depth] = 0; /* phase71 */
              }
              if (uk_se_ere_puts(out, cap, &w, emit))
                  return -1;
            }
            i++; prev_quant = 0;
            prev_atom_known = 0; continue;  /* phase55 组原子 */
        }
        if (c == '.') {
            /* phase31: (?s) dot 匹配换行; 默认不匹配
             * (ERE dot 无 REG_NEWLINE 原吞 \n, 同修正) */
            if (uk_se_ere_puts(out, cap, &w,
                               dotall ? "." : "[^\n]"))
                return -1;
            at_start = 0; after_nl = 0; prev_dollar = 0;
            prev_word = 3;      /* phase37 */
            { int v;                    /* phase55 */
              memset(prev_atom, 0, 256);
              for (v = 1; v <= 255; v++) prev_atom[v] = 1;
              if (!dotall) prev_atom['\n'] = 0;
              prev_atom_known = 1; }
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
            i++; prev_quant = 1;
            prev_atom_known = 0; continue;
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
            memset(prev_atom, 0, 256);  /* phase55 */
            prev_atom[(unsigned char)c] = 1;
            uk_se_set_close_case(prev_atom);
            prev_atom_known = 1;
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
                memset(prev_atom, 0, 256);      /* phase55 */
                prev_atom['{'] = 1; prev_atom_known = 1;
                at_start = 0; after_nl = 0; prev_dollar = 0;
                prev_word = 1;
                continue;
            }
        }
        if (uk_se_ere_put(out, cap, &w, c)) return -1;
        i++;
        prev_quant = 0;
        if (!interval_pending && c != '{') {
            /* phase55: 字面原子集 (区间内数字/逗号不更新) */
            memset(prev_atom, 0, 256);
            prev_atom[(unsigned char)c] = 1;
            if (caseless) uk_se_set_close_case(prev_atom);
            prev_atom_known = 1;
        }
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
/* phase79: ERE/文本 pattern 组深度扫描 (类内/转义
 * 括号不计, POSIX 类段同跳): regcomp 递归面深度
 * 界, 超界计 bad 不进 regcomp 崩溃。模型面
 * _pat_depth79 同口径。 */
static int uk_se_pat_depth79(const char *s) {
    int depth = 0, maxd = 0, in_class = 0, class_first = 0;
    size_t i = 0;
    while (s[i]) {
        char c = s[i];
        if (in_class) {
            if (c == '\\') { i += s[i + 1] ? 2 : 1;
                class_first = 0; continue; }
            if (c == '[' && (s[i + 1] == ':' ||
                             s[i + 1] == '.' ||
                             s[i + 1] == '=')) {
                char mark = s[i + 1]; size_t j = i + 2;
                while (s[j] && s[j + 1] &&
                       !(s[j] == mark && s[j + 1] == ']'))
                    j++;
                i = (s[j] && s[j + 1]) ? j + 2 : j;
                class_first = 0; continue;
            }
            if (c == ']' && !class_first) in_class = 0;
            class_first = 0; i++; continue;
        }
        if (c == '\\') { i += s[i + 1] ? 2 : 1; continue; }
        if (c == '[') {
            in_class = 1; class_first = 1; i++;
            if (s[i] == '^') i++;
            continue;
        }
        if (c == '(') { depth++; if (depth > maxd)
            maxd = depth; }
        else if (c == ')' && depth > 0) depth--;
        i++;
    }
    return maxd;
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
        /* phase79: ERE 深度界 8192 (翻译深度 4096 的
         * DEFINE/假支双倍发射上限) */
        if (uk_se_pat_depth79(ere) > 8192) {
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
        /* phase79: 文本面直 regcomp 深度界 4096 */
        if (uk_se_pat_depth79(pat) > 4096) {
            bad++; continue;
        }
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
 * 打开失败 (socket/设备) 回退全路径面保旧口径。
 * phase83: 非目录条目打标身份校验。fstatat 后按名
 * 打开打标前条目被替换时旧面给替换文件打标冒充
 * changed; 替换为符号链接时 open NOFOLLOW 失败回退
 * 按名 setxattr 跟随链接给树外目标打标。fd 打开面
 * fstat 身份同 stat 才 f*xattr (打开后身份钉住);
 * 链接面与打开失败回退面无 fd xattr API (O_PATH fd
 * f*xattr EBADF), 打标前 fstatat/lstat 身份预检,
 * 异身份/已消失回 5 identity 不打标 (预检与 l*xattr
 * 间残余窗口登记 phase83 边界)。
 * phase84: 打开失败回退面残余窗口收口。socket/无
 * 权限文件预检后按名 get/setxattr 前被换符号链接时
 * 跟随给树外 victim 打标/读 victim 标签冒充
 * unchanged。现 O_PATH|O_NOFOLLOW 钉住身份 (fstat
 * 同 stat), 经 /proc/self/fd/<fd> get/setxattr
 * (普通文件实证打标钉住原 inode, 条目被换不影响);
 * 钉住面 xattr 失败 (socket user.* EPERM 等) 不回退
 * 按名面, 计 label-failed/无标签。O_PATH 打开本身
 * 失败 (深路径等) 才旧预检按名回退; /proc 不可用
 * (proc 面 ENOENT/ENOTDIR) 同旧回退。链接面维持
 * phase83 预检 (l*xattr 不跟随, victim 安全, 换链
 * 本身打标残余窗口登记)。
 * phase85: 上两条按名回退残余窗口收口 (探针: pin
 * 打开 EMFILE 注入 / proc 面 ENOENT 注入后预检与
 * 按名 xattr 间换符号链接, 旧面跟随 victim 打标/
 * 读 victim 标签冒充 unchanged)。打开失败面永不
 * 按名回退: pin 失败身份异回 identity、身份同回
 * 无标签/label-failed; proc 面 xattr 全失败同回
 * 无标签/label-failed (ENOENT/ENOTDIR 不再回退)。
 * pin/ident 深路径面 (dirfd<0 且 >=4096) 逐分量
 * open_parent + 基名 openat/fstatat 同 phase20 口径,
 * 深树子条目本就 dirfd 相对 pin。链接面维持
 * phase83 预检。
 * phase86: 链接面身份复检时点收窄 (销 phase85
 * 候选 2)。O_PATH 钉住 + /proc/self/fd l*xattr
 * 实证不可用 (security.selinux lsetxattr proc 面
 * EOPNOTSUPP, magic link 本体非钉住链接), 无 fd
 * xattr API 下预检与 l*xattr 间换链仍可能给换入
 * 新链接打标 (l*xattr 不跟随, 树外 victim 安全),
 * 但旧面读换入链接标签冒充 unchanged、打标换入
 * 链接冒充 changed。现 l*xattr 后身份复检
 * (dirfd 相对/深路径分量同 ident83 口径), 异
 * 身份回 5 identity 计 errors, 不 unchanged/
 * changed 冒充; 打标副作用残余窗口登记边界。 */
#ifndef O_PATH
#define O_PATH 010000000
#endif
static int uk_se_rc_ident83(int dirfd, const char *name,
                            const char *path,
                            dev_t dev, ino_t ino) {
    struct stat sb;
    if (dirfd >= 0 && name) {
        if (fstatat(dirfd, name, &sb, AT_SYMLINK_NOFOLLOW))
            return 0;
    } else if (strlen(path) >= UK_SE_DEEP_PATH) {
        /* phase85: 深路径逐分量父 dirfd + 基名 */
        char *base = NULL; int pfd = uk_se_open_parent(path, &base);
        int r;
        if (pfd < 0) return 0;
        r = fstatat(pfd, base, &sb, AT_SYMLINK_NOFOLLOW);
        close(pfd); free(base);
        if (r) return 0;
    } else if (lstat(path, &sb))
        return 0;
    return sb.st_dev == dev && sb.st_ino == ino;
}
static int uk_se_rc_fd_ident83(int fd, dev_t dev, ino_t ino) {
    struct stat sb;
    return fd >= 0 && !fstat(fd, &sb) &&
           sb.st_dev == dev && sb.st_ino == ino;
}
/* phase84: O_PATH 钉住打开失败条目, 身份同 stat 才
 * 回 fd; 打开失败回 -1 (phase85 不按名回退), 身份异
 * 回 -2。phase85: dirfd<0 深路径逐分量父 dirfd +
 * 基名 openat 同 phase20 口径。 */
static int uk_se_rc_pin84(int dirfd, const char *name,
                          const char *path,
                          dev_t dev, ino_t ino) {
    int fd;
    if (dirfd >= 0)
        fd = openat(dirfd, name, O_PATH | O_NOFOLLOW);
    else if (strlen(path) >= UK_SE_DEEP_PATH) {
        char *base = NULL; int pfd = uk_se_open_parent(path, &base);
        if (pfd < 0) return -1;
        fd = openat(pfd, base, O_PATH | O_NOFOLLOW);
        { int e = errno; close(pfd); free(base); errno = e; }
    } else
        fd = open(path, O_PATH | O_NOFOLLOW);
    if (fd < 0) return -1;
    if (!uk_se_rc_fd_ident83(fd, dev, ino)) {
        close(fd); return -2;
    }
    return fd;
}
static int uk_se_rc_xget(int dirfd, const char *name,
                         const char *path, int is_link,
                         dev_t dev, ino_t ino,
                         char *out, size_t cap, const char **be) {
    static const char *names[2] = {"security.selinux",
                                   "user.uk_selinux"};
    int fd, i;
    if (is_link) { /* phase20: 父 dirfd 短路径 l*xattr */
        char proc[512]; int rc86;
        if (!uk_se_rc_ident83(dirfd, name, path, dev, ino))
            return 5; /* phase83 */
        if (dirfd >= 0 && name &&
            snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s",
                     dirfd, name) < (int)sizeof(proc))
            rc86 = uk_se_xget(proc, 1, 0, out, cap, be);
        else
            rc86 = uk_se_xget(path, 1, 0, out, cap, be);
        /* phase86: lget 后身份复检, 换链读数不冒充 */
        if (!uk_se_rc_ident83(dirfd, name, path, dev, ino))
            return 5;
        return rc86;
    }
    fd = dirfd >= 0 ? openat(dirfd, name,
                             O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
                    : open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) { /* phase84 O_PATH 钉住面 */
        char proc[64];
        fd = uk_se_rc_pin84(dirfd, name, path, dev, ino);
        if (fd == -2) return 5;
        if (fd < 0) /* phase85: pin 失败不按名回退 */
            return uk_se_rc_ident83(dirfd, name, path, dev, ino)
                   ? 4 : 5;
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        for (i = 0; i < 2; i++) {
            ssize_t n = getxattr(proc, names[i], out, cap - 1);
            if (n >= 0) { out[n] = 0; *be = names[i];
                          close(fd); return 0; }
        }
        close(fd);
        return 4; /* phase85: proc 面失败不按名回退 */
    }
    if (!uk_se_rc_fd_ident83(fd, dev, ino)) {
        close(fd); return 5; /* phase83 */
    }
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
                         dev_t dev, ino_t ino,
                         const char *ctx, const char **be) {
    static const char *names[2] = {"security.selinux",
                                   "user.uk_selinux"};
    int fd, i, e = 0;
    if (is_link) { /* phase20: 父 dirfd 短路径 l*xattr */
        char proc[512]; int rc86;
        if (!uk_se_rc_ident83(dirfd, name, path, dev, ino))
            return 5; /* phase83 */
        if (dirfd >= 0 && name &&
            snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s",
                     dirfd, name) < (int)sizeof(proc))
            rc86 = uk_se_xset(proc, ctx, 1, 0, be);
        else
            rc86 = uk_se_xset(path, ctx, 1, 0, be);
        e = errno;
        /* phase86: lset 后身份复检, 换链打标不冒充
         * changed (副作用残余窗口登记边界) */
        if (!uk_se_rc_ident83(dirfd, name, path, dev, ino))
            return 5;
        errno = e;
        return rc86;
    }
    fd = dirfd >= 0 ? openat(dirfd, name,
                             O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
                    : open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) { /* phase84 O_PATH 钉住面 */
        char proc[64];
        fd = uk_se_rc_pin84(dirfd, name, path, dev, ino);
        if (fd == -2) return 5;
        if (fd < 0) { /* phase85: pin 失败不按名回退 */
            e = errno;
            if (!uk_se_rc_ident83(dirfd, name, path, dev, ino))
                return 5;
            errno = e;
            return 3;
        }
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        for (i = 0; i < 2; i++) {
            if (!setxattr(proc, names[i], ctx,
                          strlen(ctx), 0)) {
                *be = names[i]; close(fd); return 0;
            }
            e = errno;
        }
        close(fd);
        errno = e;
        return 3; /* phase85: proc 面失败不按名回退 */
    }
    if (!uk_se_rc_fd_ident83(fd, dev, ino)) {
        close(fd); return 5; /* phase83 */
    }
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
 * 256 (旧 32), 打开失败计 errors。
 * phase80: dirfd 持有 O(1) (旧每层持一 dirfd 递归,
 * depth256 界内 RLIMIT_NOFILE=64 时约 61 层即 EMFILE:
 * 子树截断 errors + matchpathcon fopen 失败 nomatch
 * 静默降级; 模型面 listdir EMFILE 未捕获崩溃)。现
 * 显式栈帧 (堆) + 只持当前目录 fd: 子目录打开后关
 * 父 fd 下钻, 回升以 openat(cur,"..") 重开父 (身份
 * 面), 失败回退逻辑路径分量重开, 再失败 errors 停。
 * depth 界 256 维持 (phase19 口径), 帧数 <=257。 */
typedef struct {
    char *path; char **names; size_t n, idx; int depth;
    dev_t dev; ino_t ino; /* phase82 帧目录身份 */
} uk_se_rc_frame80;
/* phase82: 回升身份校验。子目录遍历中被移走时
 * openat(cur,"..") 落新父目录, 旧面剩余兄弟按旧逻辑
 * 路径在新父目录解析误打标 (探针: other/b 被标、
 * root/b 未标、errors=0)。帧记 dev/ino, 回升两路
 * (".." 与逻辑路径重开) 均须身份同帧才用; ".." 异
 * 身份回退逻辑重开, 逻辑重开异身份 (父已被替换)
 * errors 停, 不打标替换树。根/子目录打开亦校验
 * 身份同 stat, 异则不打标不下钻。 */
static int uk_se_rc_same82(int fd, dev_t dev, ino_t ino) {
    struct stat sb;
    return fd >= 0 && !fstat(fd, &sb) &&
           sb.st_dev == dev && sb.st_ino == ino;
}
static void uk_se_rc_label80(const char *contexts,
                             const char *path, int dirfd,
                             const char *name,
                             const struct stat *sb,
                             uk_se_restore_stats *st) {
    char mode, want[UK_SE_CTX_CAP], cur[UK_SE_CTX_CAP];
    const char *be = "-"; long stem = -1, entries = 0, bad = 0;
    mode = S_ISDIR(sb->st_mode) ? 'd' : S_ISLNK(sb->st_mode) ? 'l' :
           S_ISFIFO(sb->st_mode) ? 'p' : S_ISSOCK(sb->st_mode) ? 's' :
           S_ISCHR(sb->st_mode) ? 'c' : S_ISBLK(sb->st_mode) ? 'b' : '-';
    if (uk_se_matchpathcon(contexts, path, mode, want, sizeof(want),
                           &stem, &entries, &bad)) {
        st->nomatch++;
    } else if (!strcmp(want, "<<none>>")) {
        st->none++;
    } else {
        /* phase83: xget/xset 身份异 (回 5) 计 errors
         * error=identity, 不 unchanged/would_change/
         * changed 冒充, 不打标替换条目 */
        int grc = uk_se_rc_force ? 4 :
            uk_se_rc_xget(dirfd, name, path, S_ISLNK(sb->st_mode),
                          sb->st_dev, sb->st_ino,
                          cur, sizeof(cur), &be);
        if (grc == 5) {
            st->errors++;
            printf("selinux_api op=restorecon path=%s context=%s "
                   "error=identity stem=%ld\n", path, want, stem);
        } else if (!grc && !strcmp(cur, want)) {
            st->unchanged++;
        } else if (uk_se_rc_dry) {
            st->would_change++;
            printf("selinux_api op=restorecon path=%s context=%s "
                   "dry_run=1 stem=%ld\n", path, want, stem);
        } else {
            int src83 = uk_se_rc_xset(dirfd, name, path,
                                      S_ISLNK(sb->st_mode),
                                      sb->st_dev, sb->st_ino,
                                      want, &be);
            if (!src83) {
                st->changed++;
                printf("selinux_api op=restorecon path=%s "
                       "context=%s backend=%s stem=%ld\n",
                       path, want, be, stem);
            } else if (src83 == 5) {
                st->errors++;
                printf("selinux_api op=restorecon path=%s "
                       "context=%s error=identity stem=%ld\n",
                       path, want, stem);
            } else {
                st->errors++;
                printf("selinux_api op=restorecon path=%s "
                       "context=%s error=label-failed "
                       "errno=%d\n", path, want, errno);
            }
        }
    }
}
static int uk_se_rc_collect80(int fd, char ***names_out,
                              size_t *n_out) {
    int dfd = dup(fd); DIR *d; struct dirent *e;
    char **names = NULL; size_t n = 0, cap = 0;
    *names_out = NULL; *n_out = 0;
    if (dfd < 0) return -1;
    d = fdopendir(dfd);
    if (!d) { close(dfd); return -1; }
    while ((e = readdir(d))) {
        char **nn, *copy;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            nn = realloc(names, cap * sizeof(*names));
            if (!nn) goto fail;
            names = nn;
        }
        copy = strdup(e->d_name);
        if (!copy) goto fail;
        names[n++] = copy;
    }
    closedir(d);
    *names_out = names; *n_out = n;
    return 0;
fail:
    closedir(d);
    while (n) free(names[--n]);
    free(names);
    return -1;
}
static void uk_se_rc_frame_free80(uk_se_rc_frame80 *f) {
    size_t i;
    free(f->path);
    for (i = 0; i < f->n; i++) free(f->names[i]);
    free(f->names);
    f->path = NULL; f->names = NULL; f->n = f->idx = 0;
}
static int uk_se_rc_reopen80(const char *path) {
    if (strlen(path) < UK_SE_DEEP_PATH)
        return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    {   char *base = NULL; int pfd = uk_se_open_parent(path, &base);
        int fd;
        if (pfd < 0) return -1;
        fd = openat(pfd, base, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        close(pfd); free(base);
        return fd;
    }
}
static void uk_se_restorecon_walk_at(const char *contexts,
                                     const char *path, int dirfd,
                                     const char *name,
                                     int recursive, int depth,
                                     uk_se_restore_stats *st) {
    struct stat sb;
    uk_se_rc_frame80 *stack = NULL; size_t sp = 0, cap = 0;
    int cur_fd = -1;
    if (uk_se_rc_excluded(path)) { st->excluded++; return; }
    if (depth > 256 ||
        (dirfd >= 0 ? fstatat(dirfd, name, &sb, AT_SYMLINK_NOFOLLOW)
                    : lstat(path, &sb))) { st->errors++; return; }
    if (!recursive || !S_ISDIR(sb.st_mode)) {
        uk_se_rc_label80(contexts, path, dirfd, name, &sb, st);
        return;
    }
    cur_fd = dirfd >= 0 ? openat(dirfd, name,
                                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
                        : open(path, O_RDONLY | O_DIRECTORY |
                               O_NOFOLLOW);
    if (cur_fd < 0) { st->errors++; return; }
    if (!uk_se_rc_same82(cur_fd, sb.st_dev, sb.st_ino)) {
        close(cur_fd); st->errors++; return;
    }
    uk_se_rc_label80(contexts, path, cur_fd, ".", &sb, st);
    {
        uk_se_rc_frame80 f;
        memset(&f, 0, sizeof(f));
        f.path = strdup(path); f.depth = depth;
        f.dev = sb.st_dev; f.ino = sb.st_ino;
        if (!f.path || uk_se_rc_collect80(cur_fd, &f.names, &f.n)) {
            uk_se_rc_frame_free80(&f); close(cur_fd);
            st->errors++; return;
        }
        cap = 16;
        stack = malloc(cap * sizeof(*stack));
        if (!stack) {
            uk_se_rc_frame_free80(&f); close(cur_fd);
            st->errors++; return;
        }
        stack[sp++] = f;
    }
    while (sp) {
        uk_se_rc_frame80 *top = &stack[sp - 1];
        const char *child_name; char *child; size_t plen, nlen;
        int child_depth;
        if (top->idx >= top->n) {
            uk_se_rc_frame_free80(top); sp--;
            if (!sp) break;
            {   int pfd = openat(cur_fd, "..",
                                 O_RDONLY | O_DIRECTORY);
                if (pfd >= 0 && !uk_se_rc_same82(
                        pfd, stack[sp - 1].dev,
                        stack[sp - 1].ino)) {
                    close(pfd); pfd = -1;
                }
                if (pfd < 0) {
                    pfd = uk_se_rc_reopen80(stack[sp - 1].path);
                    if (pfd >= 0 && !uk_se_rc_same82(
                            pfd, stack[sp - 1].dev,
                            stack[sp - 1].ino)) {
                        close(pfd); pfd = -1;
                    }
                }
                close(cur_fd); cur_fd = pfd;
                if (cur_fd < 0) { st->errors++; break; }
            }
            continue;
        }
        child_name = top->names[top->idx++];
        child_depth = top->depth + 1;
        plen = strlen(top->path); nlen = strlen(child_name);
        child = malloc(plen + 1 + nlen + 1);
        if (!child) { st->errors++; continue; }
        memcpy(child, top->path, plen);
        child[plen] = '/';
        memcpy(child + plen + 1, child_name, nlen + 1);
        if (uk_se_rc_excluded(child)) {
            st->excluded++; free(child); continue;
        }
        if (child_depth > 256 ||
            fstatat(cur_fd, child_name, &sb, AT_SYMLINK_NOFOLLOW)) {
            st->errors++; free(child); continue;
        }
        if (!S_ISDIR(sb.st_mode)) {
            uk_se_rc_label80(contexts, child, cur_fd, child_name,
                             &sb, st);
            free(child); continue;
        }
        {   int child_fd = openat(cur_fd, child_name,
                                  O_RDONLY | O_DIRECTORY |
                                  O_NOFOLLOW);
            uk_se_rc_frame80 f;
            if (child_fd < 0) {
                st->errors++; free(child); continue;
            }
            if (!uk_se_rc_same82(child_fd, sb.st_dev,
                                 sb.st_ino)) {
                close(child_fd);
                st->errors++; free(child); continue;
            }
            uk_se_rc_label80(contexts, child, child_fd, ".",
                             &sb, st);
            memset(&f, 0, sizeof(f));
            f.path = child; f.depth = child_depth;
            f.dev = sb.st_dev; f.ino = sb.st_ino;
            if (uk_se_rc_collect80(child_fd, &f.names, &f.n)) {
                uk_se_rc_frame_free80(&f); close(child_fd);
                st->errors++; continue;
            }
            if (sp == cap) {
                uk_se_rc_frame80 *ns;
                cap *= 2;
                ns = realloc(stack, cap * sizeof(*stack));
                if (!ns) {
                    uk_se_rc_frame_free80(&f); close(child_fd);
                    st->errors++; continue;
                }
                stack = ns;
            }
            stack[sp++] = f;
            close(cur_fd); cur_fd = child_fd;
        }
    }
    while (sp) uk_se_rc_frame_free80(&stack[--sp]);
    free(stack);
    if (cur_fd >= 0) close(cur_fd);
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
