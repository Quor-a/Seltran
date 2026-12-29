/* uk_khash.inc - Linux 内核哈希值面 (phase19, 岡田 2026-12-29)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * guest Linux 内核镜像/模块/文件哈希校验与完整性登记:
 *  - SHA-256 / SHA-512 按 FIPS 180-4 clean-room 实现 (无第三方依赖,
 *    与 tools/kernel_hash.py hashlib 同源对拍, 标准向量自检)。
 *  - 清单格式 ukernel-kernel-hash/1: 每行 kind<TAB>size<TAB>sha256<TAB>path,
 *    path 为 guest 绝对路径 (相对 root 解析); 头行登记 entries 与
 *    chain_sha256 (条目按 path 排序后 kind\0path\0size\0sha256\n 串联
 *    再 SHA-256, 与 release_manifest tree_hash / 发行版闭包哈希链同口径:
 *    逐文件全长 sha256 + 规范串联链哈希)。
 *  - 篡改确定性报错: 哈希/大小不一致 exit 3, 缺失 exit 4, 格式/路径
 *    非法 exit 2, 无内核产物 exit 4; 绝不静默通过、不冒充。
 *  - 诚实边界: 哈希登记只证明"与登记时字节一致", 不是签名、不证明
 *    来源/真实性 (signature=absent); SELinux 只放行不受影响。
 */
#ifndef UK_KHASH_INC
#define UK_KHASH_INC

/* ---------- SHA-256 (FIPS 180-4) ---------- */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; }
    uk_sha256_ctx;
static const uint32_t uk_sha256_k[64] = {
 0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
 0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
 0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
 0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
 0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
 0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
 0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
 0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
 0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
 0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
 0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u };
#define UK_ROR32(x,n) (((x) >> (n)) | ((x) << (32 - (n))))
static void uk_sha256_block(uk_sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64], a,b,cc,d,e,f,g,h; int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = UK_ROR32(w[i-15],7) ^ UK_ROR32(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = UK_ROR32(w[i-2],17) ^ UK_ROR32(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = UK_ROR32(e,6) ^ UK_ROR32(e,11) ^ UK_ROR32(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + uk_sha256_k[i] + w[i];
        uint32_t S0 = UK_ROR32(a,2) ^ UK_ROR32(a,13) ^ UK_ROR32(a,22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;
    c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void uk_sha256_init(uk_sha256_ctx *c) {
    static const uint32_t h0[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,
        0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    memcpy(c->h, h0, sizeof(h0)); c->len = 0; c->n = 0;
}
static void uk_sha256_update(uk_sha256_ctx *c, const uint8_t *p, size_t n) {
    c->len += n;
    while (n) {
        size_t take = 64 - c->n; if (take > n) take = n;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; n -= take;
        if (c->n == 64) { uk_sha256_block(c, c->buf); c->n = 0; }
    }
}
static void uk_sha256_final(uk_sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8; uint8_t pad = 0x80, zero = 0, lb[8]; int i;
    uk_sha256_update(c, &pad, 1);
    while (c->n != 56) uk_sha256_update(c, &zero, 1);
    for (i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8*i));
    /* 直接喂长度块 (不经 update 以免 len 计数干扰, n 必为 56) */
    memcpy(c->buf + 56, lb, 8); uk_sha256_block(c, c->buf);
    for (i = 0; i < 8; i++) {
        out[i*4] = (uint8_t)(c->h[i] >> 24); out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8); out[i*4+3] = (uint8_t)c->h[i];
    }
}
/* ---------- SHA-512 (FIPS 180-4) ---------- */
typedef struct { uint64_t h[8]; uint64_t len; uint8_t buf[128]; size_t n; }
    uk_sha512_ctx;
static const uint64_t uk_sha512_k[80] = {
 0x428a2f98d728ae22ull,0x7137449123ef65cdull,0xb5c0fbcfec4d3b2full,
 0xe9b5dba58189dbbcull,0x3956c25bf348b538ull,0x59f111f1b605d019ull,
 0x923f82a4af194f9bull,0xab1c5ed5da6d8118ull,0xd807aa98a3030242ull,
 0x12835b0145706fbeull,0x243185be4ee4b28cull,0x550c7dc3d5ffb4e2ull,
 0x72be5d74f27b896full,0x80deb1fe3b1696b1ull,0x9bdc06a725c71235ull,
 0xc19bf174cf692694ull,0xe49b69c19ef14ad2ull,0xefbe4786384f25e3ull,
 0x0fc19dc68b8cd5b5ull,0x240ca1cc77ac9c65ull,0x2de92c6f592b0275ull,
 0x4a7484aa6ea6e483ull,0x5cb0a9dcbd41fbd4ull,0x76f988da831153b5ull,
 0x983e5152ee66dfabull,0xa831c66d2db43210ull,0xb00327c898fb213full,
 0xbf597fc7beef0ee4ull,0xc6e00bf33da88fc2ull,0xd5a79147930aa725ull,
 0x06ca6351e003826full,0x142929670a0e6e70ull,0x27b70a8546d22ffcull,
 0x2e1b21385c26c926ull,0x4d2c6dfc5ac42aedull,0x53380d139d95b3dfull,
 0x650a73548baf63deull,0x766a0abb3c77b2a8ull,0x81c2c92e47edaee6ull,
 0x92722c851482353bull,0xa2bfe8a14cf10364ull,0xa81a664bbc423001ull,
 0xc24b8b70d0f89791ull,0xc76c51a30654be30ull,0xd192e819d6ef5218ull,
 0xd69906245565a910ull,0xf40e35855771202aull,0x106aa07032bbd1b8ull,
 0x19a4c116b8d2d0c8ull,0x1e376c085141ab53ull,0x2748774cdf8eeb99ull,
 0x34b0bcb5e19b48a8ull,0x391c0cb3c5c95a63ull,0x4ed8aa4ae3418acbull,
 0x5b9cca4f7763e373ull,0x682e6ff3d6b2b8a3ull,0x748f82ee5defb2fcull,
 0x78a5636f43172f60ull,0x84c87814a1f0ab72ull,0x8cc702081a6439ecull,
 0x90befffa23631e28ull,0xa4506cebde82bde9ull,0xbef9a3f7b2c67915ull,
 0xc67178f2e372532bull,0xca273eceea26619cull,0xd186b8c721c0c207ull,
 0xeada7dd6cde0eb1eull,0xf57d4f7fee6ed178ull,0x06f067aa72176fbaull,
 0x0a637dc5a2c898a6ull,0x113f9804bef90daeull,0x1b710b35131c471bull,
 0x28db77f523047d84ull,0x32caab7b40c72493ull,0x3c9ebe0a15c9bebcull,
 0x431d67c49c100d4cull,0x4cc5d4becb3e42b6ull,0x597f299cfc657e2aull,
 0x5fcb6fab3ad6faecull,0x6c44198c4a475817ull };
#define UK_ROR64(x,n) (((x) >> (n)) | ((x) << (64 - (n))))
static void uk_sha512_block(uk_sha512_ctx *c, const uint8_t *p) {
    uint64_t w[80], a,b,cc,d,e,f,g,h; int i, j;
    for (i = 0; i < 16; i++) { w[i] = 0;
        for (j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[i*8+j]; }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = UK_ROR64(w[i-15],1) ^ UK_ROR64(w[i-15],8) ^ (w[i-15] >> 7);
        uint64_t s1 = UK_ROR64(w[i-2],19) ^ UK_ROR64(w[i-2],61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for (i = 0; i < 80; i++) {
        uint64_t S1 = UK_ROR64(e,14) ^ UK_ROR64(e,18) ^ UK_ROR64(e,41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + uk_sha512_k[i] + w[i];
        uint64_t S0 = UK_ROR64(a,28) ^ UK_ROR64(a,34) ^ UK_ROR64(a,39);
        uint64_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + mj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;
    c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void uk_sha512_init(uk_sha512_ctx *c) {
    static const uint64_t h0[8] = {0x6a09e667f3bcc908ull,0xbb67ae8584caa73bull,
        0x3c6ef372fe94f82bull,0xa54ff53a5f1d36f1ull,0x510e527fade682d1ull,
        0x9b05688c2b3e6c1full,0x1f83d9abfb41bd6bull,0x5be0cd19137e2179ull};
    memcpy(c->h, h0, sizeof(h0)); c->len = 0; c->n = 0;
}
static void uk_sha512_update(uk_sha512_ctx *c, const uint8_t *p, size_t n) {
    c->len += n;
    while (n) {
        size_t take = 128 - c->n; if (take > n) take = n;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; n -= take;
        if (c->n == 128) { uk_sha512_block(c, c->buf); c->n = 0; }
    }
}
static void uk_sha512_final(uk_sha512_ctx *c, uint8_t out[64]) {
    uint64_t bits = c->len * 8; uint8_t pad = 0x80, zero = 0; int i, j;
    uk_sha512_update(c, &pad, 1);
    while (c->n != 112) uk_sha512_update(c, &zero, 1);
    memset(c->buf + 112, 0, 8);
    for (i = 0; i < 8; i++) c->buf[120+i] = (uint8_t)(bits >> (56 - 8*i));
    uk_sha512_block(c, c->buf);
    for (i = 0; i < 8; i++)
        for (j = 0; j < 8; j++) out[i*8+j] = (uint8_t)(c->h[i] >> (56 - 8*j));
}
static void uk_hex(const uint8_t *in, size_t n, char *out) {
    static const char *H = "0123456789abcdef"; size_t i;
    for (i = 0; i < n; i++) { out[i*2] = H[in[i] >> 4]; out[i*2+1] = H[in[i] & 15]; }
    out[n*2] = 0;
}
/* 文件双哈希: 流式读, 不整载入; 符号链接/非普通文件拒绝 (防逃逸 root)。
 * 返回 0 成功; 1 缺失; 2 非普通/链接; 3 读错误。 */
static int uk_khash_file(const char *path, char sha256[65], char sha512[129],
                         uint64_t *size_out) {
    struct stat st; FILE *f; uk_sha256_ctx a; uk_sha512_ctx b;
    uint8_t buf[65536], d256[32], d512[64]; size_t n; uint64_t total = 0;
    if (lstat(path, &st) != 0) return 1;
    if (!S_ISREG(st.st_mode)) return 2;
    f = fopen(path, "rb"); if (!f) return 1;
    uk_sha256_init(&a); uk_sha512_init(&b);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        uk_sha256_update(&a, buf, n); uk_sha512_update(&b, buf, n);
        total += n;
    }
    if (ferror(f)) { fclose(f); return 3; }
    fclose(f);
    uk_sha256_final(&a, d256); uk_sha512_final(&b, d512);
    uk_hex(d256, 32, sha256); uk_hex(d512, 64, sha512);
    if (size_out) *size_out = total;
    return 0;
}
/* kind 推断: 内核镜像/模块/initramfs/dtb/config/System.map/策略/包/文件 */
static const char *uk_khash_kind(const char *guest_path) {
    const char *base = strrchr(guest_path, '/');
    base = base ? base + 1 : guest_path;
    if (strstr(base, ".ko")) return "module"; /* modules.dep 等非模块不冒充 */
    if (!strncmp(base, "vmlinuz", 7) || !strcmp(base, "Image") ||
        !strncmp(base, "Image.", 6) || !strncmp(base, "kernel", 6) ||
        !strcmp(base, "zImage") || !strcmp(base, "bzImage")) return "kernel";
    if (!strncmp(base, "initramfs", 9) || !strncmp(base, "initrd", 6))
        return "initramfs";
    if (strstr(base, ".dtb") || strstr(base, ".dtbo")) return "dtb";
    if (!strncmp(base, "config-", 7) || !strcmp(base, ".config"))
        return "config";
    if (!strncmp(base, "System.map", 10)) return "system-map";
    if (strstr(base, ".ukp") || strstr(base, ".cil")) return "policy";
    if (strstr(base, ".deb") || strstr(base, ".apk") ||
        strstr(base, ".rpm")) return "package";
    return "file";
}
static int uk_khash_kind_ok(const char *k) {
    static const char *ks[] = {"kernel","module","initramfs","dtb","config",
        "system-map","policy","package","distro-index","file",0};
    int i; for (i = 0; ks[i]; i++) if (!strcmp(k, ks[i])) return 1;
    return 0;
}
/* guest 路径合法性: 绝对、无 .. 段、无 TAB/换行 (清单注入防线) */
static int uk_khash_path_ok(const char *p) {
    size_t i, n = strlen(p);
    if (n < 2 || n > 512 || p[0] != '/') return 0;
    for (i = 0; i < n; i++)
        if (p[i] == '\t' || p[i] == '\n' || p[i] == '\r') return 0;
    if (strstr(p, "/../") || !strcmp(p + n - 3, "/..") ||
        strstr(p, "//")) return 0;
    return 1;
}
#define UK_KHASH_MAX 8192
typedef struct { char kind[16]; uint64_t size; char sha256[65]; char path[513]; }
    uk_khash_entry;
static int uk_khash_cmp(const void *a, const void *b) {
    return strcmp(((const uk_khash_entry *)a)->path,
                  ((const uk_khash_entry *)b)->path);
}
/* 链哈希: 排序后 kind\0path\0size\0sha256\n 串联 SHA-256 (同源口径) */
static void uk_khash_chain(uk_khash_entry *e, int n, char out[65]) {
    uk_sha256_ctx c; uint8_t d[32]; int i; char tmp[600];
    qsort(e, (size_t)n, sizeof(*e), uk_khash_cmp);
    uk_sha256_init(&c);
    for (i = 0; i < n; i++) {
        int m = snprintf(tmp, sizeof(tmp), "%s", e[i].kind);
        uk_sha256_update(&c, (const uint8_t *)tmp, (size_t)m + 1);
        m = snprintf(tmp, sizeof(tmp), "%s", e[i].path);
        uk_sha256_update(&c, (const uint8_t *)tmp, (size_t)m + 1);
        m = snprintf(tmp, sizeof(tmp), "%llu",
                     (unsigned long long)e[i].size);
        uk_sha256_update(&c, (const uint8_t *)tmp, (size_t)m + 1);
        m = snprintf(tmp, sizeof(tmp), "%s\n", e[i].sha256);
        uk_sha256_update(&c, (const uint8_t *)tmp, (size_t)m);
    }
    uk_sha256_final(&c, d); uk_hex(d, 32, out);
}
/* 扫描 root 下已知内核产物位置登记; 返回条目数, -1 root 不可用 */
static int uk_khash_scan_dir(const char *root, const char *guest_dir,
                             uk_khash_entry *e, int n, int depth);
static int uk_khash_scan_dir(const char *root, const char *guest_dir,
                             uk_khash_entry *e, int n, int depth) {
    char host[1024]; DIR *d; struct dirent *de;
    snprintf(host, sizeof(host), "%s%s", root, guest_dir);
    d = opendir(host); if (!d) return n;
    while ((de = readdir(d)) != NULL) {
        char gp[513], hp[1024]; struct stat st;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (snprintf(gp, sizeof(gp), "%s/%s", guest_dir, de->d_name) >=
            (int)sizeof(gp)) continue;
        snprintf(hp, sizeof(hp), "%s%s", root, gp);
        if (lstat(hp, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth < 6) n = uk_khash_scan_dir(root, gp, e, n, depth + 1);
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue; /* 链接不登记, 不冒充 */
        if (!uk_khash_path_ok(gp) || n >= UK_KHASH_MAX) continue;
        {
            char s512[129]; uint64_t sz = 0;
            const char *kind = uk_khash_kind(gp);
            /* /boot 全收; /lib/modules 只收 .ko*; 其余目录只收已知 kind */
            if (strncmp(guest_dir, "/boot", 5) &&
                !strcmp(kind, "file")) continue;
            if (uk_khash_file(hp, e[n].sha256, s512, &sz) != 0) continue;
            snprintf(e[n].kind, sizeof(e[n].kind), "%s", kind);
            snprintf(e[n].path, sizeof(e[n].path), "%s", gp);
            e[n].size = sz; n++;
        }
    }
    closedir(d); return n;
}
static int uk_khash_register(const char *root, const char *manifest) {
    static uk_khash_entry e[UK_KHASH_MAX];
    char chain[65]; int n = 0, i; FILE *out = stdout;
    struct stat st;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        printf("kernel_hash=FAIL reason=root-not-dir root=%s\n", root);
        return 2;
    }
    n = uk_khash_scan_dir(root, "/boot", e, n, 0);
    n = uk_khash_scan_dir(root, "/lib/modules", e, n, 0);
    n = uk_khash_scan_dir(root, "/usr/lib/modules", e, n, 0);
    if (n == 0) {
        printf("kernel_hash=FAIL reason=no-kernel-artifacts root=%s "
               "signature=absent\n", root);
        return 4;
    }
    uk_khash_chain(e, n, chain);
    if (manifest && strcmp(manifest, "-")) {
        out = fopen(manifest, "w");
        if (!out) { printf("kernel_hash=FAIL reason=manifest-unwritable "
                           "path=%s\n", manifest); return 2; }
    }
    fprintf(out, "# ukernel-kernel-hash/1\n");
    fprintf(out, "# entries=%d\n", n);
    fprintf(out, "# chain_sha256=%s\n", chain);
    fprintf(out, "# signature=absent claim=hash-registered-not-signed\n");
    for (i = 0; i < n; i++)
        fprintf(out, "%s\t%llu\t%s\t%s\n", e[i].kind,
                (unsigned long long)e[i].size, e[i].sha256, e[i].path);
    if (out != stdout) fclose(out);
    fprintf(stderr, "kernel_hash=OK mode=register entries=%d "
            "chain_sha256=%s signature=absent\n", n, chain);
    return 0;
}
static int uk_khash_verify(const char *root, const char *manifest) {
    static uk_khash_entry e[UK_KHASH_MAX];
    char line[1200], chain_want[65] = "", chain[65];
    int n = 0, entries_want = -1, i; FILE *f = fopen(manifest, "r");
    if (!f) { printf("kernel_hash=FAIL reason=manifest-missing path=%s\n",
                     manifest); return 4; }
    while (fgets(line, sizeof(line), f)) {
        char *save = NULL, *kind, *szs, *sha, *path;
        size_t L = strlen(line);
        while (L && (line[L-1] == '\n' || line[L-1] == '\r')) line[--L] = 0;
        if (!L) continue;
        if (line[0] == '#') {
            if (!strncmp(line, "# chain_sha256=", 15)) {
                if (strlen(line + 15) != 64) {
                    printf("kernel_hash=FAIL reason=bad-header\n");
                    fclose(f); return 2;
                }
                memcpy(chain_want, line + 15, 65);
            }
            else if (!strncmp(line, "# entries=", 10))
                entries_want = atoi(line + 10);
            else if (!strcmp(line, "# ukernel-kernel-hash/1")) { }
            else if (!strncmp(line, "# signature=", 12)) { }
            else { printf("kernel_hash=FAIL reason=bad-header line=%s\n",
                          line); fclose(f); return 2; }
            continue;
        }
        kind = strtok_r(line, "\t", &save); szs = strtok_r(NULL, "\t", &save);
        sha = strtok_r(NULL, "\t", &save); path = strtok_r(NULL, "\t", &save);
        if (!kind || !szs || !sha || !path || strtok_r(NULL, "\t", &save) ||
            n >= UK_KHASH_MAX || !uk_khash_kind_ok(kind) ||
            !uk_khash_path_ok(path) || strlen(sha) != 64) {
            printf("kernel_hash=FAIL reason=bad-entry\n"); fclose(f); return 2;
        }
        for (i = 0; i < 64; i++)
            if (!((sha[i] >= '0' && sha[i] <= '9') ||
                  (sha[i] >= 'a' && sha[i] <= 'f'))) {
                printf("kernel_hash=FAIL reason=bad-sha256 path=%s\n", path);
                fclose(f); return 2;
            }
        for (i = 0; i < n; i++)
            if (!strcmp(e[i].path, path)) {
                printf("kernel_hash=FAIL reason=duplicate-path path=%s\n",
                       path); fclose(f); return 2;
            }
        snprintf(e[n].kind, sizeof(e[n].kind), "%s", kind);
        snprintf(e[n].path, sizeof(e[n].path), "%s", path);
        snprintf(e[n].sha256, sizeof(e[n].sha256), "%s", sha);
        e[n].size = strtoull(szs, NULL, 10); n++;
    }
    fclose(f);
    if (n == 0 || entries_want != n || strlen(chain_want) != 64) {
        printf("kernel_hash=FAIL reason=manifest-incomplete entries=%d "
               "declared=%d\n", n, entries_want); return 2;
    }
    uk_khash_chain(e, n, chain);
    if (strcmp(chain, chain_want)) {
        printf("kernel_hash=FAIL reason=chain-mismatch expected=%s "
               "actual=%s\n", chain_want, chain); return 3;
    }
    for (i = 0; i < n; i++) {
        char hp[1024], s256[65], s512[129]; uint64_t sz = 0; int rc;
        snprintf(hp, sizeof(hp), "%s%s", root, e[i].path);
        rc = uk_khash_file(hp, s256, s512, &sz);
        if (rc == 1) { printf("kernel_hash=FAIL reason=missing path=%s\n",
                              e[i].path); return 4; }
        if (rc != 0) { printf("kernel_hash=FAIL reason=not-regular "
                              "path=%s\n", e[i].path); return 3; }
        if (sz != e[i].size || strcmp(s256, e[i].sha256)) {
            printf("kernel_hash=FAIL reason=hash-mismatch path=%s "
                   "expected=%s actual=%s expected_size=%llu "
                   "actual_size=%llu\n", e[i].path, e[i].sha256, s256,
                   (unsigned long long)e[i].size,
                   (unsigned long long)sz);
            return 3;
        }
    }
    printf("kernel_hash=OK mode=verify entries=%d chain_sha256=%s "
           "signature=absent\n", n, chain);
    return 0;
}
static int uk_khash_one(const char *path) {
    char s256[65], s512[129]; uint64_t sz = 0; int rc =
        uk_khash_file(path, s256, s512, &sz);
    if (rc == 1) { printf("kernel_hash=FAIL reason=missing path=%s\n", path);
                   return 4; }
    if (rc != 0) { printf("kernel_hash=FAIL reason=not-regular path=%s\n",
                          path); return 3; }
    printf("kernel_hash=OK kind=%s size=%llu sha256=%s sha512=%s path=%s "
           "signature=absent\n", uk_khash_kind(path),
           (unsigned long long)sz, s256, s512, path);
    return 0;
}
static int uk_khash_selftest(void) {
    /* FIPS 180-4 标准向量: "" / "abc" / 56 字节边界 */
    static const struct { const char *msg, *s256, *s512; } v[] = {
      {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
       "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
       "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"},
      {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
       "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
      {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
       "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
       "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335"
       "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"},
    };
    int i, fails = 0;
    for (i = 0; i < 3; i++) {
        uk_sha256_ctx a; uk_sha512_ctx b; uint8_t d256[32], d512[64];
        char h256[65], h512[129];
        uk_sha256_init(&a); uk_sha512_init(&b);
        uk_sha256_update(&a, (const uint8_t *)v[i].msg, strlen(v[i].msg));
        uk_sha512_update(&b, (const uint8_t *)v[i].msg, strlen(v[i].msg));
        uk_sha256_final(&a, d256); uk_sha512_final(&b, d512);
        uk_hex(d256, 32, h256); uk_hex(d512, 64, h512);
        if (strcmp(h256, v[i].s256) || strcmp(h512, v[i].s512)) fails++;
    }
    printf("kernel_hash_selftest=%s vectors=3 sha256=1 sha512=1 "
           "signature=absent\n", fails ? "FAIL" : "OK");
    return fails ? 1 : 0;
}
#endif /* UK_KHASH_INC */
