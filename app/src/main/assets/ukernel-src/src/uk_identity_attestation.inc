/* uk_identity_attestation.inc - 身份请求证明 phase1 (岡田 2026-12-30)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Android 12-17 身份/证明请求面扩张: 此前本树只有 keystore2 SELinux
 * 标签决策 (密钥操作未实现)。本文件落地最缺的一块自有实现:
 *   证明请求 (challenge + 应用身份哈希 + OS 版本/补丁 + verified-boot
 *   输入) -> 响应 (X.509 DER 三级证书链: 自有测试根 -> 中间证明 CA ->
 *   叶证明密钥, 叶带 Android attestation 扩展
 *   OID 1.3.6.1.4.1.11129.2.1.17, KeyDescription 结构) -> 验证
 *   (DER 解析 + ECDSA P-256/SHA-256 链签名 + issuer/subject 链接 +
 *   challenge/RootOfTrust 对账)。
 * 密码学 clean-room 自有实现: P-256 域运算 (Jacobian 坐标)、ECDSA
 * 签名 (RFC 6979 确定性 k, low-s) / 验证、HMAC-SHA256 (复用
 * uk_khash.inc 的 SHA-256)、DER 编解码。无第三方依赖。
 *
 * 诚实边界 (不冒充):
 *  - securityLevel 恒 SOFTWARE(0): 无 TEE/StrongBox, 永不发
 *    TrustedEnvironment/StrongBox 值; RootOfTrust 放 softwareEnforced,
 *    hardwareEnforced 为空。
 *  - verifiedBootState 默认 Unverified(2)、deviceLocked=false; 只有
 *    AVB/bootloader 线提供真实测量值时才可改请求输入, 本文件不编造。
 *  - 根是带标签种子派生的确定性 TEST 根 (门禁可复现), 不是设备身份、
 *    未预置, 不得冒充 Google/OEM 证明; 不做伪造设备证明、不碰
 *    Play Integrity。生产熵源/密钥存储/keyblob/RKP/Identity
 *    Credential (mdoc/sd-jwt) 仍是缺口, 见报告。
 *  - attestationVersion/keyMintVersion=100 (KeyMint v1 形, Android 12);
 *    版本参数化登记下一轮。SELinux 只放行不受影响。
 * 资料: research/android-identity-attestation-phase1/ (官方 AOSP/
 * Android Developers 页面浏览器查阅摘要, Apache-2.0/CC-BY 署名保留,
 * 无外部代码下载/编译/运行)。
 */
#ifndef UK_IDENTITY_ATTESTATION_INC
#define UK_IDENTITY_ATTESTATION_INC

/* ---------- 256 位大数 (小端 8x32) 与 P-256 域运算 ---------- */
typedef struct { uint32_t v[8]; } uk_bn;
static const uk_bn uk_p256_p = {{0xffffffffu,0xffffffffu,0xffffffffu,
    0x00000000u,0x00000000u,0x00000000u,0x00000001u,0xffffffffu}};
static const uk_bn uk_p256_n = {{0xfc632551u,0xf3b9cac2u,0xa7179e84u,
    0xbce6faadu,0xffffffffu,0xffffffffu,0x00000000u,0xffffffffu}};
static const uk_bn uk_p256_b = {{0x27d2604bu,0x3bce3c3eu,0xcc53b0f6u,
    0x651d06b0u,0x769886bcu,0xb3ebbd55u,0xaa3a93e7u,0x5ac635d8u}};
static const uk_bn uk_p256_gx = {{0xd898c296u,0xf4a13945u,0x2deb33a0u,
    0x77037d81u,0x63a440f2u,0xf8bce6e5u,0xe12c4247u,0x6b17d1f2u}};
static const uk_bn uk_p256_gy = {{0x37bf51f5u,0xcbb64068u,0x6b315eceu,
    0x2bce3357u,0x7c0f9e16u,0x8ee7eb4au,0xfe1a7f9bu,0x4fe342e2u}};

static int uk_bn_iszero(const uk_bn *a) {
    uint32_t x = 0; int i; for (i = 0; i < 8; i++) x |= a->v[i]; return x == 0;
}
static int uk_bn_cmp(const uk_bn *a, const uk_bn *b) {
    int i; for (i = 7; i >= 0; i--)
        if (a->v[i] != b->v[i]) return a->v[i] > b->v[i] ? 1 : -1;
    return 0;
}
static void uk_bn_from_bytes(uk_bn *a, const uint8_t in[32]) {
    int i; for (i = 0; i < 8; i++)
        a->v[i] = ((uint32_t)in[28-4*i] << 24) | ((uint32_t)in[29-4*i] << 16) |
                  ((uint32_t)in[30-4*i] << 8) | (uint32_t)in[31-4*i];
}
static void uk_bn_to_bytes(const uk_bn *a, uint8_t out[32]) {
    int i; for (i = 0; i < 8; i++) {
        out[28-4*i] = (uint8_t)(a->v[i] >> 24);
        out[29-4*i] = (uint8_t)(a->v[i] >> 16);
        out[30-4*i] = (uint8_t)(a->v[i] >> 8);
        out[31-4*i] = (uint8_t)a->v[i];
    }
}
static void uk_bn_addmod(uk_bn *r, const uk_bn *a, const uk_bn *b,
                         const uk_bn *m) {
    uint64_t c = 0; int i; uk_bn t;
    for (i = 0; i < 8; i++) {
        c += (uint64_t)a->v[i] + b->v[i]; t.v[i] = (uint32_t)c; c >>= 32;
    }
    if (c || uk_bn_cmp(&t, m) >= 0) {
        uint64_t bor = 0;
        for (i = 0; i < 8; i++) {
            uint64_t d = (uint64_t)t.v[i] - m->v[i] - bor;
            t.v[i] = (uint32_t)d; bor = (d >> 63) & 1;
        }
    }
    *r = t;
}
static void uk_bn_submod(uk_bn *r, const uk_bn *a, const uk_bn *b,
                         const uk_bn *m) {
    uint64_t bor = 0; int i; uk_bn t;
    for (i = 0; i < 8; i++) {
        uint64_t d = (uint64_t)a->v[i] - b->v[i] - bor;
        t.v[i] = (uint32_t)d; bor = (d >> 63) & 1;
    }
    if (bor) {
        uint64_t c = 0;
        for (i = 0; i < 8; i++) {
            c += (uint64_t)t.v[i] + m->v[i]; t.v[i] = (uint32_t)c; c >>= 32;
        }
    }
    *r = t;
}
/* 通用模乘: 512 位乘积逐位约减 (常数时间不保证, 测试根/模型面登记) */
static void uk_bn_mulmod(uk_bn *r, const uk_bn *a, const uk_bn *b,
                         const uk_bn *m) {
    uint32_t t[16]; uint32_t rem[9]; int i, j;
    memset(t, 0, sizeof(t)); memset(rem, 0, sizeof(rem));
    for (i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (j = 0; j < 8; j++) {
            c += (uint64_t)a->v[i] * b->v[j] + t[i+j];
            t[i+j] = (uint32_t)c; c >>= 32;
        }
        t[i+8] = (uint32_t)c;
    }
    for (i = 511; i >= 0; i--) {
        uint32_t carry = (t[i >> 5] >> (i & 31)) & 1u; int ge = 1;
        for (j = 0; j < 9; j++) {
            uint32_t nc = rem[j] >> 31;
            rem[j] = (rem[j] << 1) | carry; carry = nc;
        }
        for (j = 8; j >= 0; j--) {
            uint32_t mv = j < 8 ? m->v[j] : 0;
            if (rem[j] != mv) { ge = rem[j] > mv; break; }
        }
        if (ge) {
            uint64_t bor = 0;
            for (j = 0; j < 9; j++) {
                uint64_t d = (uint64_t)rem[j] - (j < 8 ? m->v[j] : 0) - bor;
                rem[j] = (uint32_t)d; bor = (d >> 63) & 1;
            }
        }
    }
    memcpy(r->v, rem, sizeof(r->v));
}
static void uk_bn_powmod(uk_bn *r, const uk_bn *a, const uk_bn *e,
                         const uk_bn *m) {
    uk_bn acc; int i;
    memset(&acc, 0, sizeof(acc)); acc.v[0] = 1;
    for (i = 255; i >= 0; i--) {
        uk_bn_mulmod(&acc, &acc, &acc, m);
        if ((e->v[i >> 5] >> (i & 31)) & 1u) uk_bn_mulmod(&acc, &acc, a, m);
    }
    *r = acc;
}
static void uk_bn_invmod(uk_bn *r, const uk_bn *a, const uk_bn *m) {
    uk_bn e = *m; /* e = m - 2 (m 为素数 p 或 n) */
    e.v[0] -= 2;
    uk_bn_powmod(r, a, &e, m);
}
static void uk_fp_add(uk_bn *r, const uk_bn *a, const uk_bn *b) {
    uk_bn_addmod(r, a, b, &uk_p256_p);
}
static void uk_fp_sub(uk_bn *r, const uk_bn *a, const uk_bn *b) {
    uk_bn_submod(r, a, b, &uk_p256_p);
}
static void uk_fp_mul(uk_bn *r, const uk_bn *a, const uk_bn *b) {
    uk_bn_mulmod(r, a, b, &uk_p256_p);
}
static void uk_fp_small(uk_bn *r, const uk_bn *a, uint32_t s) {
    uk_bn t; memset(&t, 0, sizeof(t)); t.v[0] = s; uk_fp_mul(r, a, &t);
}

typedef struct { uk_bn x, y, z; int inf; } uk_ec_pt;
static void uk_ec_double(uk_ec_pt *r, const uk_ec_pt *p) {
    uk_bn a, b, c, d, e, f, t;
    if (p->inf || uk_bn_iszero(&p->y)) { r->inf = 1; return; }
    /* a=-3 Jacobian 倍点 (dbl-2001-b) */
    uk_fp_mul(&a, &p->z, &p->z);                 /* Z^2 */
    uk_fp_sub(&b, &p->x, &a); uk_fp_add(&c, &p->x, &a);
    uk_fp_mul(&d, &b, &c); uk_fp_small(&d, &d, 3); /* alpha=3(X-Z^2)(X+Z^2) */
    uk_fp_mul(&b, &p->y, &p->y);                 /* Y^2 */
    uk_fp_mul(&c, &p->x, &b); uk_fp_small(&c, &c, 4); /* beta=4XY^2 */
    uk_fp_mul(&e, &d, &d);
    uk_fp_small(&t, &c, 2); uk_fp_sub(&e, &e, &t);   /* X' */
    uk_fp_sub(&f, &c, &e); uk_fp_mul(&f, &d, &f);
    uk_fp_mul(&b, &b, &b); uk_fp_small(&b, &b, 8);
    uk_fp_sub(&f, &f, &b);                       /* Y' */
    uk_fp_mul(&t, &p->y, &p->z); uk_fp_small(&t, &t, 2); /* Z' */
    r->x = e; r->y = f; r->z = t; r->inf = 0;
}
static void uk_ec_add(uk_ec_pt *r, const uk_ec_pt *p, const uk_ec_pt *q) {
    uk_bn z1z1, z2z2, u1, u2, s1, s2, h, i2, j, rr, v, t;
    if (p->inf) { *r = *q; return; }
    if (q->inf) { *r = *p; return; }
    uk_fp_mul(&z1z1, &p->z, &p->z); uk_fp_mul(&z2z2, &q->z, &q->z);
    uk_fp_mul(&u1, &p->x, &z2z2); uk_fp_mul(&u2, &q->x, &z1z1);
    uk_fp_mul(&t, &q->z, &z2z2); uk_fp_mul(&s1, &p->y, &t);
    uk_fp_mul(&t, &p->z, &z1z1); uk_fp_mul(&s2, &q->y, &t);
    if (uk_bn_cmp(&u1, &u2) == 0) {
        if (uk_bn_cmp(&s1, &s2) != 0) { r->inf = 1; return; }
        uk_ec_double(r, p); return;
    }
    uk_fp_sub(&h, &u2, &u1);
    uk_fp_small(&t, &h, 2); uk_fp_mul(&i2, &t, &t);  /* I=(2H)^2 */
    uk_fp_mul(&j, &h, &i2);
    uk_fp_sub(&rr, &s2, &s1); uk_fp_small(&rr, &rr, 2);
    uk_fp_mul(&v, &u1, &i2);
    uk_fp_mul(&t, &rr, &rr); uk_fp_sub(&t, &t, &j);
    uk_fp_small(&r->x, &v, 2); uk_fp_sub(&r->x, &t, &r->x);
    uk_fp_sub(&t, &v, &r->x); uk_fp_mul(&t, &rr, &t);
    uk_fp_mul(&s1, &s1, &j); uk_fp_small(&s1, &s1, 2);
    uk_fp_sub(&r->y, &t, &s1);
    uk_fp_add(&t, &p->z, &q->z); uk_fp_mul(&t, &t, &t);
    uk_fp_sub(&t, &t, &z1z1); uk_fp_sub(&t, &t, &z2z2);
    uk_fp_mul(&r->z, &t, &h);
    r->inf = 0;
}
static void uk_ec_mul(uk_ec_pt *r, const uk_bn *k, const uk_bn *px,
                      const uk_bn *py) {
    uk_ec_pt acc, base; int i;
    memset(&acc, 0, sizeof(acc)); acc.inf = 1;
    base.x = *px; base.y = *py;
    memset(&base.z, 0, sizeof(base.z)); base.z.v[0] = 1; base.inf = 0;
    for (i = 255; i >= 0; i--) {
        uk_ec_double(&acc, &acc);
        if ((k->v[i >> 5] >> (i & 31)) & 1u) uk_ec_add(&acc, &acc, &base);
    }
    *r = acc;
}
static int uk_ec_affine(const uk_ec_pt *p, uk_bn *x, uk_bn *y) {
    uk_bn zi, zi2, zi3;
    if (p->inf) return -1;
    uk_bn_invmod(&zi, &p->z, &uk_p256_p);
    uk_fp_mul(&zi2, &zi, &zi); uk_fp_mul(&zi3, &zi2, &zi);
    uk_fp_mul(x, &p->x, &zi2); uk_fp_mul(y, &p->y, &zi3);
    return 0;
}
static int uk_ec_on_curve(const uk_bn *x, const uk_bn *y) {
    uk_bn l, r, t;
    if (uk_bn_cmp(x, &uk_p256_p) >= 0 || uk_bn_cmp(y, &uk_p256_p) >= 0)
        return 0;
    uk_fp_mul(&l, y, y);
    uk_fp_mul(&r, x, x); uk_fp_mul(&r, &r, x);
    uk_fp_small(&t, x, 3); uk_fp_sub(&r, &r, &t);
    uk_fp_add(&r, &r, &uk_p256_b);
    return uk_bn_cmp(&l, &r) == 0;
}

/* ---------- HMAC-SHA256 / RFC 6979 / ECDSA ---------- */
static void uk_hmac_sha256(const uint8_t *key, size_t klen,
                           const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k[64], pad[64]; uk_sha256_ctx c; int i;
    memset(k, 0, sizeof(k));
    if (klen > 64) {
        uk_sha256_init(&c); uk_sha256_update(&c, key, klen);
        uk_sha256_final(&c, k);
    } else memcpy(k, key, klen);
    for (i = 0; i < 64; i++) pad[i] = (uint8_t)(k[i] ^ 0x36);
    uk_sha256_init(&c); uk_sha256_update(&c, pad, 64);
    uk_sha256_update(&c, msg, mlen); uk_sha256_final(&c, out);
    for (i = 0; i < 64; i++) pad[i] = (uint8_t)(k[i] ^ 0x5c);
    uk_sha256_init(&c); uk_sha256_update(&c, pad, 64);
    uk_sha256_update(&c, out, 32); uk_sha256_final(&c, out);
}
static void uk_sha256_once(const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uk_sha256_ctx c; uk_sha256_init(&c);
    uk_sha256_update(&c, msg, mlen); uk_sha256_final(&c, out);
}
/* RFC 6979 HMAC_DRBG (qlen=256, rolen=32), 返回 [1,n-1] 的 k */
static void uk_rfc6979_k(uk_bn *k, const uk_bn *d, const uint8_t h1[32]) {
    uint8_t bx[64], v[32], kk[32], buf[97]; uk_bn z;
    uk_bn_from_bytes(&z, h1);
    if (uk_bn_cmp(&z, &uk_p256_n) >= 0)
        uk_bn_submod(&z, &z, &uk_p256_n, &uk_p256_n);
    uk_bn_to_bytes(d, bx); uk_bn_to_bytes(&z, bx + 32);
    memset(v, 0x01, 32); memset(kk, 0x00, 32);
    memcpy(buf, v, 32); buf[32] = 0x00; memcpy(buf + 33, bx, 64);
    uk_hmac_sha256(kk, 32, buf, 97, kk); uk_hmac_sha256(kk, 32, v, 32, v);
    memcpy(buf, v, 32); buf[32] = 0x01; memcpy(buf + 33, bx, 64);
    uk_hmac_sha256(kk, 32, buf, 97, kk); uk_hmac_sha256(kk, 32, v, 32, v);
    for (;;) {
        uk_hmac_sha256(kk, 32, v, 32, v);
        uk_bn_from_bytes(k, v);
        if (!uk_bn_iszero(k) && uk_bn_cmp(k, &uk_p256_n) < 0) return;
        memcpy(buf, v, 32); buf[32] = 0x00;
        uk_hmac_sha256(kk, 32, buf, 33, kk); uk_hmac_sha256(kk, 32, v, 32, v);
    }
}
static int uk_ecdsa_sign(const uk_bn *d, const uint8_t *msg, size_t mlen,
                         uk_bn *r, uk_bn *s) {
    uint8_t h[32]; uk_bn k, z, x, y, t; uk_ec_pt p;
    uk_sha256_once(msg, mlen, h);
    uk_rfc6979_k(&k, d, h);
    uk_ec_mul(&p, &k, &uk_p256_gx, &uk_p256_gy);
    if (uk_ec_affine(&p, &x, &y) != 0) return -1;
    *r = x;
    if (uk_bn_cmp(r, &uk_p256_n) >= 0)
        uk_bn_submod(r, r, &uk_p256_n, &uk_p256_n);
    if (uk_bn_iszero(r)) return -1;
    uk_bn_from_bytes(&z, h);
    if (uk_bn_cmp(&z, &uk_p256_n) >= 0)
        uk_bn_submod(&z, &z, &uk_p256_n, &uk_p256_n);
    uk_bn_mulmod(&t, r, d, &uk_p256_n);
    uk_bn_addmod(&t, &z, &t, &uk_p256_n);
    uk_bn_invmod(&k, &k, &uk_p256_n);
    uk_bn_mulmod(s, &k, &t, &uk_p256_n);
    if (uk_bn_iszero(s)) return -1;
    {   /* low-s */
        uk_bn half = uk_p256_n; int i;
        for (i = 0; i < 7; i++)
            half.v[i] = (half.v[i] >> 1) | (half.v[i+1] << 31);
        half.v[7] >>= 1;
        if (uk_bn_cmp(s, &half) > 0)
            uk_bn_submod(s, &uk_p256_n, s, &uk_p256_n);
    }
    return 0;
}
static int uk_ecdsa_verify(const uk_bn *qx, const uk_bn *qy,
                           const uint8_t *msg, size_t mlen,
                           const uk_bn *r, const uk_bn *s) {
    uint8_t h[32]; uk_bn z, w, u1, u2, x, y; uk_ec_pt p1, p2;
    if (uk_bn_iszero(r) || uk_bn_iszero(s)) return 0;
    if (uk_bn_cmp(r, &uk_p256_n) >= 0 || uk_bn_cmp(s, &uk_p256_n) >= 0)
        return 0;
    if (!uk_ec_on_curve(qx, qy)) return 0;
    uk_sha256_once(msg, mlen, h);
    uk_bn_from_bytes(&z, h);
    if (uk_bn_cmp(&z, &uk_p256_n) >= 0)
        uk_bn_submod(&z, &z, &uk_p256_n, &uk_p256_n);
    uk_bn_invmod(&w, s, &uk_p256_n);
    uk_bn_mulmod(&u1, &z, &w, &uk_p256_n);
    uk_bn_mulmod(&u2, r, &w, &uk_p256_n);
    uk_ec_mul(&p1, &u1, &uk_p256_gx, &uk_p256_gy);
    uk_ec_mul(&p2, &u2, qx, qy);
    uk_ec_add(&p1, &p1, &p2);
    if (uk_ec_affine(&p1, &x, &y) != 0) return 0;
    if (uk_bn_cmp(&x, &uk_p256_n) >= 0)
        uk_bn_submod(&x, &x, &uk_p256_n, &uk_p256_n);
    return uk_bn_cmp(&x, r) == 0;
}
/* 确定性 TEST 密钥: 标签种子 SHA-256 -> [1,n-1]; 非生产熵, 见头注 */
static void uk_attest_test_key(const char *label, uk_bn *d,
                               uk_bn *qx, uk_bn *qy) {
    uint8_t h[32]; uk_ec_pt p;
    uk_sha256_ctx c; uk_sha256_init(&c);
    uk_sha256_update(&c, (const uint8_t *)
        "ukernel-identity-attestation-test-key-v1\0", 41);
    uk_sha256_update(&c, (const uint8_t *)label, strlen(label));
    uk_sha256_final(&c, h);
    uk_bn_from_bytes(d, h);
    if (uk_bn_cmp(d, &uk_p256_n) >= 0)
        uk_bn_submod(d, d, &uk_p256_n, &uk_p256_n);
    if (uk_bn_iszero(d)) d->v[0] = 1;
    uk_ec_mul(&p, d, &uk_p256_gx, &uk_p256_gy);
    uk_ec_affine(&p, qx, qy);
}

/* ---------- DER 编码 ---------- */
typedef struct { uint8_t buf[4096]; size_t n; int err; } uk_der;
static void uk_der_put(uk_der *d, const void *p, size_t n) {
    if (d->err || d->n + n > sizeof(d->buf)) { d->err = 1; return; }
    if (n) memcpy(d->buf + d->n, p, n); d->n += n;
}
static void uk_der_byte(uk_der *d, uint8_t b) { uk_der_put(d, &b, 1); }
static void uk_der_len(uk_der *d, size_t n) {
    if (n < 128) { uk_der_byte(d, (uint8_t)n); return; }
    if (n < 256) { uk_der_byte(d, 0x81); uk_der_byte(d, (uint8_t)n); return; }
    uk_der_byte(d, 0x82); uk_der_byte(d, (uint8_t)(n >> 8));
    uk_der_byte(d, (uint8_t)n);
}
static void uk_der_tlv(uk_der *d, uint8_t tag, const void *p, size_t n) {
    uk_der_byte(d, tag); uk_der_len(d, n); uk_der_put(d, p, n);
}
static void uk_der_wrap(uk_der *d, uint8_t tag, const uk_der *in) {
    uk_der_tlv(d, tag, in->buf, in->n); if (in->err) d->err = 1;
}
/* [tag] EXPLICIT constructed context-specific */
static void uk_der_ctx(uk_der *d, uint32_t tag, const uk_der *in) {
    uint8_t tb[6]; int tn = 0, i; uint32_t t = tag;
    if (tag < 31) { tb[tn++] = (uint8_t)(0xa0 | tag); }
    else {
        uint8_t rev[5]; int rn = 0;
        tb[tn++] = 0xbf;
        while (t) { rev[rn++] = (uint8_t)(t & 0x7f); t >>= 7; }
        for (i = rn - 1; i >= 0; i--)
            tb[tn++] = (uint8_t)(rev[i] | (i ? 0x80 : 0));
    }
    uk_der_put(d, tb, (size_t)tn); uk_der_len(d, in->n);
    uk_der_put(d, in->buf, in->n); if (in->err) d->err = 1;
}
static void uk_der_int_u32(uk_der *d, uint32_t v) {
    uint8_t b[5]; int n = 0, i;
    if (!v) { uk_der_tlv(d, 0x02, "\0", 1); return; }
    for (i = 3; i >= 0; i--)
        if (v >> (8*i)) b[n++] = (uint8_t)(v >> (8*i));
    if (b[0] & 0x80) { memmove(b + 1, b, (size_t)n); b[0] = 0; n++; }
    uk_der_tlv(d, 0x02, b, (size_t)n);
}
/* phase11: 非负 int64 INTEGER (datetime ms 可达 253402300799000) */
static void uk_der_int_i64(uk_der *d, long long v) {
    uint8_t b[9]; int n = 0, i;
    unsigned long long u = (unsigned long long)v;
    if (!u) { uk_der_tlv(d, 0x02, "\0", 1); return; }
    for (i = 7; i >= 0; i--)
        if (u >> (8*i)) b[n++] = (uint8_t)(u >> (8*i));
    if (b[0] & 0x80) { memmove(b + 1, b, (size_t)n); b[0] = 0; n++; }
    uk_der_tlv(d, 0x02, b, (size_t)n);
}
static void uk_der_int_bn(uk_der *d, const uk_bn *v) {
    uint8_t b[33]; int off = 0;
    uk_bn_to_bytes(v, b + 1); b[0] = 0;
    while (off < 32 && b[off] == 0 && !(b[off+1] & 0x80)) off++;
    uk_der_tlv(d, 0x02, b + off, (size_t)(33 - off));
}
static void uk_der_enum(uk_der *d, uint32_t v) {
    uk_der t; memset(&t, 0, sizeof(t)); uk_der_int_u32(&t, v);
    t.buf[0] = 0x0a; uk_der_put(d, t.buf, t.n); if (t.err) d->err = 1;
}
static const uint8_t uk_oid_ec_pubkey[] = {0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
static const uint8_t uk_oid_prime256v1[] = {0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const uint8_t uk_oid_ecdsa_sha256[] = {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
static const uint8_t uk_oid_cn[] = {0x55,0x04,0x03};
static const uint8_t uk_oid_basic_constraints[] = {0x55,0x1d,0x13};
static const uint8_t uk_oid_key_usage[] = {0x55,0x1d,0x0f};
/* 1.3.6.1.4.1.11129.2.1.17 */
static const uint8_t uk_oid_attestation[] =
    {0x2b,0x06,0x01,0x04,0x01,0xd6,0x79,0x02,0x01,0x11};

/* ---------- 证明请求 / 响应结构 ---------- */
#define UK_ATTEST_CHALLENGE_MAX 64
#define UK_APP_MAX 4 /* phase19: 多包 [709] 上限 */
typedef struct {
    uint8_t challenge[UK_ATTEST_CHALLENGE_MAX]; size_t challenge_len;
    /* phase16: attestationApplicationId [709] 真值面; has_app_id=0
     * 不发标签 (旧形钥不编造应用身份) */
    int has_app_id;
    char app_package[97];
    long long app_version;
    uint8_t app_sig_digest[32];
    /* phase19: 多包 attestationApplicationId (共享 UID/多签名):
     * packageInfos 多项 + signatureDigests 去重多项; 上面三字段
     * 为首包镜像 (旧回报面兼容), app_count=0 即无绑定 */
    int app_count;
    char app_packages[UK_APP_MAX][97];
    long long app_versions[UK_APP_MAX];
    uint8_t app_sig_digests[UK_APP_MAX][32];
    uint32_t os_version;            /* 如 160000 = Android 16.0.0 */
    uint32_t os_patch_level;        /* YYYYMM */
    /* phase17/18: vendorPatchLevel [718] / bootPatchLevel [719]
     * EXPLICIT INTEGER YYYYMMDD (AOSP attestation schema;
     * phase18 修正 phase17 误用 [707]/[708] 编号);
     * 0 = 无此标签; invalid = 环境声明坏形, 不发标签不编造 */
    uint32_t boot_patch_level;
    uint32_t vendor_patch_level;
    int boot_patch_invalid;
    int vendor_patch_invalid;
    /* phase18: attestationIdBrand/Device/Product/Serial/Imei/
     * Meid/Manufacturer/Model [710]..[717] EXPLICIT OCTET
     * STRING; 空 = 无此标签 (设备身份不设模型缺省, 不编造
     * 序列号/IMEI), invalid = 环境声明坏形不发标签 */
    char id_value[8][65];
    int id_invalid[8];
    /* phase20: deviceUniqueAttestation [720] EXPLICIT NULL +
     * attestationIdSecondImei [723] EXPLICIT OCTET STRING
     * (AOSP schema/KeyMint Tag 核对: SecondImei=723 非 721,
     * moduleHash=724 留后续); 环境声明面, 缺省不发不编造,
     * 声明 [720] 不冒充 StrongBox 个体证明 (仍 SOFTWARE(0)) */
    int device_unique;              /* -1 未声明 0 显式关 1 声明 */
    int device_unique_invalid;
    char id_second_imei[65];
    int id_second_imei_invalid;
    /* phase21: moduleHash [724] EXPLICIT OCTET STRING 32B
     * (KeyMint 4.0/Android 16, APEX/Mainline 模块 SHA-256,
     * keystore 写 softwareEnforced 面); 环境声明 64 hex,
     * 缺省不发不编造, 不宣称真 APEX 测量/supplementary
     * attestation 执法 (仍 SOFTWARE(0) 测试根) */
    int has_module_hash;
    uint8_t module_hash[32];
    int module_hash_invalid;
    uint8_t verified_boot_key[32];  /* AVB 线测量值; 无测量时为模型哈希 */
    uint8_t verified_boot_hash[32];
    int device_locked;              /* 默认 0, 不编造 */
    int verified_boot_state;        /* 0 Verified 1 SelfSigned 2 Unverified 3 Failed */
    uint32_t attestation_version;   /* phase2/22: 100/200/300/400
                                     * (400=KeyMint 4.0/Android 16,
                                     * 与 moduleHash [724] 同代), 0=100 */
    int attestation_version_invalid; /* phase22: 环境声明坏形 */
    /* phase11: 绑定参数入 softwareEnforced AuthorizationList;
     * <=0 = 无此标签 (不限期/不限次旧形) */
    long long active_datetime_ms;   /* [400] activeDateTime, epoch ms */
    long long origination_expire_ms; /* phase15: [401] ms, <=0 无 */
    long long usage_expire_ms;      /* [402] usageExpireDateTime, ms */
    long long usage_count_limit;    /* [405] usageCountLimit, 上限值 */
    /* phase12: 绑定用途入 purpose [1] SET OF INTEGER (KeyMint
     * Purpose SIGN=2 / ATTEST_KEY=7); 0 = 双用途旧形缺省 */
    int purpose_mask;               /* bit0=sign bit1=attest */
    /* phase13: 认证要求入 userAuthType [504] / authTimeout
     * [505]; auth_required=0 时发 noAuthRequired [503], 两面
     * 互斥 (此前 [503] 硬编码, auth 绑定钥证书面与门不一致) */
    int auth_required;
    uint32_t user_auth_type;        /* HardwareAuthenticatorType 位 */
    long long auth_timeout;         /* 秒; -1=每操作认证 (不发
                                     * [505], KeyMint 语义), >=0 发 */
    /* phase14: 建钥时刻入 creationDateTime [701]; <=0 = 无此
     * 标签 (旧形钥无 created sidecar / selftest 无存钥, 不编造) */
    long long creation_datetime_ms; /* [701], epoch 毫秒 */
} uk_attest_request;
#define UK_PURPOSE_SIGN 1
#define UK_PURPOSE_ATTEST 2
#define UK_PURPOSE_BOTH (UK_PURPOSE_SIGN | UK_PURPOSE_ATTEST)
typedef struct {
    uint8_t root_der[4096]; size_t root_len;
    uint8_t intermediate_der[4096]; size_t intermediate_len;
    uint8_t leaf_der[4096]; size_t leaf_len;
} uk_attest_response;

static void uk_der_name(uk_der *d, const char *cn) {
    uk_der atv, set;
    memset(&atv, 0, sizeof(atv)); memset(&set, 0, sizeof(set));
    uk_der_tlv(&atv, 0x06, uk_oid_cn, sizeof(uk_oid_cn));
    uk_der_tlv(&atv, 0x0c, cn, strlen(cn));
    { uk_der seq; memset(&seq, 0, sizeof(seq));
      uk_der_wrap(&seq, 0x30, &atv); uk_der_wrap(&set, 0x31, &seq); }
    uk_der_wrap(d, 0x30, &set);
}
static void uk_der_alg_ecdsa_sha256(uk_der *d) {
    uk_der t; memset(&t, 0, sizeof(t));
    uk_der_tlv(&t, 0x06, uk_oid_ecdsa_sha256, sizeof(uk_oid_ecdsa_sha256));
    uk_der_wrap(d, 0x30, &t);
}
static void uk_der_spki(uk_der *d, const uk_bn *qx, const uk_bn *qy) {
    uk_der alg, body; uint8_t pt[66];
    memset(&alg, 0, sizeof(alg)); memset(&body, 0, sizeof(body));
    uk_der_tlv(&alg, 0x06, uk_oid_ec_pubkey, sizeof(uk_oid_ec_pubkey));
    uk_der_tlv(&alg, 0x06, uk_oid_prime256v1, sizeof(uk_oid_prime256v1));
    uk_der_wrap(&body, 0x30, &alg);
    pt[0] = 0; pt[1] = 0x04;
    uk_bn_to_bytes(qx, pt + 2); uk_bn_to_bytes(qy, pt + 34);
    uk_der_tlv(&body, 0x03, pt, sizeof(pt));
    uk_der_wrap(d, 0x30, &body);
}
static void uk_der_ext(uk_der *exts, const uint8_t *oid, size_t oidlen,
                       int critical, const uk_der *value) {
    uk_der e; memset(&e, 0, sizeof(e));
    uk_der_tlv(&e, 0x06, oid, oidlen);
    if (critical) uk_der_tlv(&e, 0x01, "\xff", 1);
    uk_der_tlv(&e, 0x04, value->buf, value->n);
    if (value->err) e.err = 1;
    uk_der_wrap(exts, 0x30, &e);
}
/* KeyDescription: 字段序按 AOSP attestation schema (见 research 笔记) */
static void uk_der_key_description(uk_der *out, const uk_attest_request *req) {
    uk_der sw, hw, rot, body, set;
    memset(&sw, 0, sizeof(sw)); memset(&hw, 0, sizeof(hw));
    memset(&rot, 0, sizeof(rot)); memset(&body, 0, sizeof(body));
    /* softwareEnforced AuthorizationList */
    /* phase12: purpose [1] EXPLICIT SET OF INTEGER 按绑定用途真值
     * 编码 (SIGN=2 / ATTEST_KEY=7, 升序); 此前硬编码 SIGN 且误用
     * ENUM, 与绑定参数不符。mask=0 为双用途旧形缺省。 */
    memset(&set, 0, sizeof(set));
    if (!req->purpose_mask || (req->purpose_mask & UK_PURPOSE_SIGN))
        uk_der_int_u32(&set, 2);
    if (!req->purpose_mask || (req->purpose_mask & UK_PURPOSE_ATTEST))
        uk_der_int_u32(&set, 7);
    { uk_der s; memset(&s,0,sizeof(s)); uk_der_wrap(&s,0x31,&set);
      uk_der_ctx(&sw, 1, &s); }
    memset(&set, 0, sizeof(set)); uk_der_enum(&set, 3); /* EC */
    { uk_der s; memset(&s,0,sizeof(s)); uk_der_wrap(&s,0x31,&set);
      uk_der_ctx(&sw, 2, &s); }
    memset(&set, 0, sizeof(set)); uk_der_int_u32(&set, 256);
    { uk_der s; memset(&s,0,sizeof(s)); uk_der_wrap(&s,0x31,&set);
      uk_der_ctx(&sw, 3, &s); }
    memset(&set, 0, sizeof(set)); uk_der_enum(&set, 4); /* SHA-256 */
    { uk_der s; memset(&s,0,sizeof(s)); uk_der_wrap(&s,0x31,&set);
      uk_der_ctx(&sw, 5, &s); }
    memset(&set, 0, sizeof(set)); uk_der_enum(&set, 1); /* P-256 */
    { uk_der s; memset(&s,0,sizeof(s)); uk_der_wrap(&s,0x31,&set);
      uk_der_ctx(&sw, 10, &s); }
    /* phase11: 绑定窗口/次数标签 (AOSP attestation schema:
     * activeDateTime [400] / usageExpireDateTime [402] /
     * usageCountLimit [405], 均 EXPLICIT INTEGER, datetime 为
     * epoch 毫秒); 不限侧/不限次不发标签, 序在 [10] 后 [503] 前。
     * phase15: originationExpireDateTime [401] 已拆 (双窗口)。 */
    if (req->active_datetime_ms > 0) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_i64(&e, req->active_datetime_ms);
        uk_der_ctx(&sw, 400, &e);
    }
    if (req->origination_expire_ms > 0) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_i64(&e, req->origination_expire_ms);
        uk_der_ctx(&sw, 401, &e);
    }
    if (req->usage_expire_ms > 0) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_i64(&e, req->usage_expire_ms);
        uk_der_ctx(&sw, 402, &e);
    }
    if (req->usage_count_limit > 0) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_i64(&e, req->usage_count_limit);
        uk_der_ctx(&sw, 405, &e);
    }
    /* phase13: 无认证要求发 noAuthRequired [503] EXPLICIT NULL;
     * 有要求发 userAuthType [504] EXPLICIT INTEGER
     * (HardwareAuthenticatorType 位: PASSWORD=1 /
     * FINGERPRINT=2 / ANY 见 uk_ks_auth_type_bits) 与
     * authTimeout [505] EXPLICIT INTEGER 秒 (每操作认证
     * auth_timeout=-1 不发 [505]: KeyMint 语义无 AUTH_TIMEOUT
     * 标签即 auth-per-operation)。序在 [405] 后 [702] 前。
     * secure user ID 不入证明 (schema 无 [501]/[502])。 */
    if (!req->auth_required) {
        uk_der nul; memset(&nul,0,sizeof(nul));
        uk_der_tlv(&nul, 0x05, NULL, 0); uk_der_ctx(&sw, 503, &nul);
    } else {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_u32(&e, req->user_auth_type);
        uk_der_ctx(&sw, 504, &e);
        if (req->auth_timeout >= 0) {
            memset(&e,0,sizeof(e));
            uk_der_int_i64(&e, req->auth_timeout);
            uk_der_ctx(&sw, 505, &e);
        }
    }
    /* phase14: creationDateTime [701] EXPLICIT INTEGER (epoch
     * 毫秒) 在 origin [702] 前; <=0 不发 (旧形/selftest 不编造
     * 建钥时刻)。 */
    if (req->creation_datetime_ms > 0) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_i64(&e, req->creation_datetime_ms);
        uk_der_ctx(&sw, 701, &e);
    }
    { uk_der e; memset(&e,0,sizeof(e)); uk_der_enum(&e, 0); /* GENERATED */
      uk_der_ctx(&sw, 702, &e); }
    uk_der_tlv(&rot, 0x04, req->verified_boot_key, 32);
    uk_der_tlv(&rot, 0x01, req->device_locked ? "\xff" : "\0", 1);
    uk_der_enum(&rot, (uint32_t)req->verified_boot_state);
    uk_der_tlv(&rot, 0x04, req->verified_boot_hash, 32);
    { uk_der rs; memset(&rs,0,sizeof(rs)); uk_der_wrap(&rs,0x30,&rot);
      uk_der_ctx(&sw, 704, &rs); }
    { uk_der e; memset(&e,0,sizeof(e));
      uk_der_int_u32(&e, req->os_version); uk_der_ctx(&sw, 705, &e); }
    { uk_der e; memset(&e,0,sizeof(e));
      uk_der_int_u32(&e, req->os_patch_level); uk_der_ctx(&sw, 706, &e); }
    /* phase16: attestationApplicationId [709] EXPLICIT OCTET
     * STRING, 内容为 DER AttestationApplicationId SEQUENCE
     * { packageInfos SET OF SEQUENCE { packageName OCTET STRING,
     * version INTEGER }, signatureDigests SET OF OCTET STRING }
     * (AOSP attestation schema); 此前裸 32 字节模型哈希不符
     * schema。无绑定不发。 */
    if (req->has_app_id && req->app_count > 0) {
        /* phase19: packageInfos SET OF 多包 + signatureDigests
         * SET OF 去重多摘要; DER SET OF 按编码字节序排序
         * (短者补零比较), 同摘要多包只发一份 */
        uk_der seq, e;
        uint8_t pblob[UK_APP_MAX][160]; size_t plen[UK_APP_MAX];
        uint8_t dblob[UK_APP_MAX][40]; size_t dlen[UK_APP_MAX];
        int i, j, nd = 0;
        memset(&seq,0,sizeof(seq)); memset(&e,0,sizeof(e));
        for (i = 0; i < req->app_count; i++) {
            uk_der pi, w;
            memset(&pi,0,sizeof(pi)); memset(&w,0,sizeof(w));
            uk_der_tlv(&pi, 0x04, req->app_packages[i],
                       strlen(req->app_packages[i]));
            uk_der_int_i64(&pi, req->app_versions[i]);
            uk_der_wrap(&w, 0x30, &pi);
            if (w.err || w.n > sizeof(pblob[i])) { seq.err = 1; break; }
            memcpy(pblob[i], w.buf, w.n); plen[i] = w.n;
        }
        for (i = 0; i < req->app_count && !seq.err; i++) {
            int dup = 0;
            for (j = 0; j < nd; j++)
                if (!memcmp(dblob[j] + 2, req->app_sig_digests[i], 32))
                    dup = 1;
            if (dup) continue;
            { uk_der d; memset(&d,0,sizeof(d));
              uk_der_tlv(&d, 0x04, req->app_sig_digests[i], 32);
              if (d.err || d.n > sizeof(dblob[nd])) { seq.err = 1; break; }
              memcpy(dblob[nd], d.buf, d.n); dlen[nd] = d.n; nd++; }
        }
        /* DER SET OF 排序: 逐字节比较, 短编码补零 */
        for (i = 0; i < req->app_count; i++)
            for (j = i + 1; j < req->app_count; j++) {
                size_t k, m = plen[i] < plen[j] ? plen[i] : plen[j];
                int c = 0;
                for (k = 0; k < m && !c; k++)
                    c = (int)pblob[i][k] - (int)pblob[j][k];
                if (!c && plen[i] != plen[j])
                    c = plen[i] < plen[j] ? -1 : 1;
                if (c > 0) {
                    uint8_t tb[160]; size_t tl = plen[i];
                    memcpy(tb, pblob[i], tl);
                    memcpy(pblob[i], pblob[j], plen[j]);
                    memcpy(pblob[j], tb, tl);
                    plen[i] = plen[j]; plen[j] = tl;
                }
            }
        for (i = 0; i < nd; i++)
            for (j = i + 1; j < nd; j++)
                if (memcmp(dblob[i], dblob[j],
                           dlen[i] < dlen[j] ? dlen[i] : dlen[j]) > 0) {
                    uint8_t tb[40]; size_t tl = dlen[i];
                    memcpy(tb, dblob[i], tl);
                    memcpy(dblob[i], dblob[j], dlen[j]);
                    memcpy(dblob[j], tb, tl);
                    dlen[i] = dlen[j]; dlen[j] = tl;
                }
        { uk_der pset, dset;
          memset(&pset,0,sizeof(pset)); memset(&dset,0,sizeof(dset));
          for (i = 0; i < req->app_count; i++)
              uk_der_put(&pset, pblob[i], plen[i]);
          for (i = 0; i < nd; i++)
              uk_der_put(&dset, dblob[i], dlen[i]);
          { uk_der w1, w2;
            memset(&w1,0,sizeof(w1)); memset(&w2,0,sizeof(w2));
            uk_der_wrap(&w1, 0x31, &pset);
            uk_der_wrap(&w2, 0x31, &dset);
            uk_der_put(&seq, w1.buf, w1.n);
            uk_der_put(&seq, w2.buf, w2.n);
            if (w1.err || w2.err) seq.err = 1; } }
        { uk_der w; memset(&w,0,sizeof(w));
          uk_der_wrap(&w, 0x30, &seq);
          uk_der_tlv(&e, 0x04, w.buf, w.n);
          if (w.err) e.err = 1; }
        uk_der_ctx(&sw, 709, &e);
    }
    /* phase18: attestationId* [710]..[717] EXPLICIT OCTET
     * STRING (brand/device/product/serial/imei/meid/
     * manufacturer/model), 序在 [709] 后; 空/坏形不发 */
    { int i;
      for (i = 0; i < 8; i++) {
          uk_der e;
          if (!req->id_value[i][0]) continue;
          memset(&e,0,sizeof(e));
          uk_der_tlv(&e, 0x04, req->id_value[i],
                     strlen(req->id_value[i]));
          uk_der_ctx(&sw, 710u + (uint32_t)i, &e);
      } }
    /* phase18: vendorPatchLevel [718] / bootPatchLevel [719]
     * EXPLICIT INTEGER YYYYMMDD, 序在 [717] 后 (修正 phase17
     * [707]/[708] 误号); 0/坏形不发 */
    if (req->vendor_patch_level) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_u32(&e, req->vendor_patch_level);
        uk_der_ctx(&sw, 718, &e);
    }
    if (req->boot_patch_level) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_int_u32(&e, req->boot_patch_level);
        uk_der_ctx(&sw, 719, &e);
    }
    /* phase20: deviceUniqueAttestation [720] EXPLICIT NULL +
     * attestationIdSecondImei [723] EXPLICIT OCTET STRING,
     * 序在 [719] 后; 未声明/显式关/坏形不发, 721/722 不发 */
    if (req->device_unique == 1) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_tlv(&e, 0x05, NULL, 0);
        uk_der_ctx(&sw, 720, &e);
    }
    if (req->id_second_imei[0]) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_tlv(&e, 0x04, req->id_second_imei,
                   strlen(req->id_second_imei));
        uk_der_ctx(&sw, 723, &e);
    }
    /* phase21: moduleHash [724] EXPLICIT OCTET STRING 32B,
     * 序在 [723] 后; 未声明/坏形不发 */
    if (req->has_module_hash) {
        uk_der e; memset(&e,0,sizeof(e));
        uk_der_tlv(&e, 0x04, req->module_hash, 32);
        uk_der_ctx(&sw, 724, &e);
    }
    uk_der_int_u32(&body, req->attestation_version ?
                   req->attestation_version : 100);
    uk_der_enum(&body, 0);               /* attestationSecurityLevel SOFTWARE */
    uk_der_int_u32(&body, req->attestation_version ?
                   req->attestation_version : 100); /* keyMintVersion */
    uk_der_enum(&body, 0);               /* keyMintSecurityLevel SOFTWARE */
    uk_der_tlv(&body, 0x04, req->challenge, req->challenge_len);
    uk_der_tlv(&body, 0x04, NULL, 0);    /* uniqueId 空 */
    { uk_der s; memset(&s,0,sizeof(s)); uk_der_wrap(&s,0x30,&sw);
      uk_der_put(&body, s.buf, s.n); if (s.err) body.err = 1; }
    uk_der_wrap(&body, 0x30, &hw);       /* hardwareEnforced 空 */
    uk_der_wrap(out, 0x30, &body);
}
static int uk_attest_build_cert(uint8_t *out, size_t *outlen, uint32_t serial,
                                const char *issuer_cn, const char *subject_cn,
                                const uk_bn *subj_qx, const uk_bn *subj_qy,
                                const uk_bn *issuer_d, int is_ca,
                                int pathlen, const uk_attest_request *req) {
    uk_der tbs, exts, cert; uk_bn r, s;
    memset(&tbs, 0, sizeof(tbs)); memset(&exts, 0, sizeof(exts));
    memset(&cert, 0, sizeof(cert));
    { uk_der v; memset(&v,0,sizeof(v)); uk_der_int_u32(&v, 2);
      uk_der_ctx(&tbs, 0, &v); }
    uk_der_int_u32(&tbs, serial);
    uk_der_alg_ecdsa_sha256(&tbs);
    uk_der_name(&tbs, issuer_cn);
    { uk_der val; memset(&val,0,sizeof(val));
      uk_der_tlv(&val, 0x17, "260101000000Z", 13);
      uk_der_tlv(&val, 0x17, "360101000000Z", 13);
      uk_der_wrap(&tbs, 0x30, &val); }
    uk_der_name(&tbs, subject_cn);
    uk_der_spki(&tbs, subj_qx, subj_qy);
    {   /* extensions */
        uk_der bc, bcv, ku;
        memset(&bc, 0, sizeof(bc)); memset(&bcv, 0, sizeof(bcv));
        memset(&ku, 0, sizeof(ku));
        if (is_ca) {
            uk_der_tlv(&bcv, 0x01, "\xff", 1);
            uk_der_int_u32(&bcv, (uint32_t)pathlen);
        }
        uk_der_wrap(&bc, 0x30, &bcv);
        uk_der_ext(&exts, uk_oid_basic_constraints,
                   sizeof(uk_oid_basic_constraints), 1, &bc);
        if (is_ca) { const uint8_t b[2] = {1, 0x06};
            uk_der_tlv(&ku, 0x03, b, 2); }
        else { const uint8_t b[2] = {7, 0x80};
            uk_der_tlv(&ku, 0x03, b, 2); }
        { uk_der kuv; memset(&kuv,0,sizeof(kuv));
          uk_der_put(&kuv, ku.buf, ku.n);
          /* keyUsage 扩展值是 BIT STRING 本身的 DER */
          uk_der_ext(&exts, uk_oid_key_usage, sizeof(uk_oid_key_usage),
                     1, &kuv); }
        if (req) {
            uk_der kd; memset(&kd, 0, sizeof(kd));
            uk_der_key_description(&kd, req);
            uk_der_ext(&exts, uk_oid_attestation,
                       sizeof(uk_oid_attestation), 0, &kd);
        }
        { uk_der es; memset(&es,0,sizeof(es)); uk_der_wrap(&es,0x30,&exts);
          uk_der_ctx(&tbs, 3, &es); }
    }
    { uk_der t; memset(&t,0,sizeof(t)); uk_der_wrap(&t,0x30,&tbs); tbs = t; }
    if (tbs.err) return -1;
    if (uk_ecdsa_sign(issuer_d, tbs.buf, tbs.n, &r, &s) != 0) return -1;
    uk_der_put(&cert, tbs.buf, tbs.n);
    uk_der_alg_ecdsa_sha256(&cert);
    { uk_der sig, bits; memset(&sig,0,sizeof(sig));
      memset(&bits,0,sizeof(bits));
      uk_der_int_bn(&sig, &r); uk_der_int_bn(&sig, &s);
      uk_der_byte(&bits, 0);
      { uk_der ss; memset(&ss,0,sizeof(ss)); uk_der_wrap(&ss,0x30,&sig);
        uk_der_put(&bits, ss.buf, ss.n); if (ss.err) bits.err = 1; }
      uk_der_tlv(&cert, 0x03, bits.buf, bits.n); }
    { uk_der fin; memset(&fin,0,sizeof(fin)); uk_der_wrap(&fin,0x30,&cert);
      if (fin.err || fin.n > 4096) return -1;
      memcpy(out, fin.buf, fin.n); *outlen = fin.n; }
    return 0;
}
static int uk_attest_version_ok(uint32_t v) {
    /* phase22: 400 = KeyMint 4.0 (Android 16), 与 [724] 同代 */
    return v == 0 || v == 100 || v == 200 || v == 300 || v == 400;
}
static int uk_attest_generate_leaf(const uk_attest_request *req,
                              uk_attest_response *resp,
                              const uk_bn *leaf_qx, const uk_bn *leaf_qy) {
    uk_bn rd, rx, ry, id, ix, iy, ld, lx, ly;
    if (!req || !resp || req->challenge_len == 0 ||
        req->challenge_len > UK_ATTEST_CHALLENGE_MAX) return -1;
    if (req->verified_boot_state < 0 || req->verified_boot_state > 3)
        return -1;
    if (!uk_attest_version_ok(req->attestation_version)) return -1;
    /* phase22: moduleHash [724] 是 KeyMint 4.0 标签; 版本 <400
     * 声明它属跨代声明, 响亮失败不发旧 schema 未定义标签的
     * 证书 (不静默升版、不静默丢标签) */
    if (req->has_module_hash &&
        (req->attestation_version ? req->attestation_version : 100) < 400)
        return -1;
    uk_attest_test_key("root", &rd, &rx, &ry);
    uk_attest_test_key("intermediate", &id, &ix, &iy);
    if (leaf_qx && leaf_qy) { lx = *leaf_qx; ly = *leaf_qy; }
    else uk_attest_test_key("leaf", &ld, &lx, &ly);
    if (uk_attest_build_cert(resp->root_der, &resp->root_len, 1,
            "ukernel-test-attestation-root",
            "ukernel-test-attestation-root", &rx, &ry, &rd, 1, 1, NULL))
        return -1;
    if (uk_attest_build_cert(resp->intermediate_der,
            &resp->intermediate_len, 2,
            "ukernel-test-attestation-root",
            "ukernel-test-attestation-intermediate", &ix, &iy, &rd, 1, 0,
            NULL)) return -1;
    if (uk_attest_build_cert(resp->leaf_der, &resp->leaf_len, 3,
            "ukernel-test-attestation-intermediate",
            "ukernel-test-attestation-leaf", &lx, &ly, &id, 0, 0, req))
        return -1;
    return 0;
}
static int uk_attest_generate(const uk_attest_request *req,
                              uk_attest_response *resp) {
    return uk_attest_generate_leaf(req, resp, NULL, NULL);
}

/* ---------- DER 解析与链验证 ---------- */
typedef struct {
    uint32_t tag; int constructed;
    const uint8_t *content; size_t clen;
    const uint8_t *raw; size_t rawlen;
} uk_tlv;
static int uk_der_read(const uint8_t *p, size_t n, uk_tlv *out) {
    size_t i = 0, len; int lb;
    if (n < 2) return -1;
    out->raw = p;
    out->constructed = (p[0] & 0x20) != 0;
    if ((p[0] & 0x1f) == 0x1f) {
        uint32_t tag = 0; i = 1;
        do {
            if (i >= n || tag > (1u << 24)) return -1;
            tag = (tag << 7) | (p[i] & 0x7f);
        } while (p[i++] & 0x80);
        out->tag = tag | ((uint32_t)(p[0] & 0xe0) << 24);
    } else { out->tag = p[0]; i = 1; }
    if (i >= n) return -1;
    lb = p[i++];
    if (lb < 128) len = (size_t)lb;
    else {
        int nb = lb & 0x7f, j;
        if (nb == 0 || nb > 3 || i + (size_t)nb > n) return -1;
        len = 0;
        for (j = 0; j < nb; j++) len = (len << 8) | p[i++];
        if (len < 128) return -1; /* 非最短长形拒绝 */
    }
    if (i + len > n) return -1;
    out->content = p + i; out->clen = len; out->rawlen = i + len;
    return 0;
}
static int uk_tlv_children(const uk_tlv *seq, uk_tlv *kids, int maxkids) {
    size_t off = 0; int n = 0;
    while (off < seq->clen) {
        if (n >= maxkids) return -1;
        if (uk_der_read(seq->content + off, seq->clen - off, &kids[n]))
            return -1;
        off += kids[n].rawlen; n++;
    }
    return off == seq->clen ? n : -1;
}
typedef struct {
    uk_tlv tbs, issuer, subject, spki;
    uk_bn qx, qy, sig_r, sig_s;
    const uint8_t *attest_ext; size_t attest_ext_len;
} uk_cert_parsed;
static int uk_bn_from_der_int(const uk_tlv *t, uk_bn *out) {
    uint8_t b[32]; size_t off = 0;
    if (t->tag != 0x02 || t->clen == 0 || t->clen > 33) return -1;
    if (t->content[0] & 0x80) return -1;
    if (t->clen == 33) {
        if (t->content[0] != 0) return -1;
        off = 1;
    }
    memset(b, 0, sizeof(b));
    memcpy(b + 32 - (t->clen - off), t->content + off, t->clen - off);
    uk_bn_from_bytes(out, b);
    return 0;
}
static int uk_cert_parse(const uint8_t *der, size_t len,
                         uk_cert_parsed *out) {
    uk_tlv cert, top[3], tbs_k[12], spki_k[2], alg_k[2], sig_k[2];
    int nt, i;
    memset(out, 0, sizeof(*out));
    if (uk_der_read(der, len, &cert) || cert.tag != 0x30 ||
        cert.rawlen != len) return -1;
    if (uk_tlv_children(&cert, top, 3) != 3) return -1;
    out->tbs = top[0];
    if (top[0].tag != 0x30 || top[1].tag != 0x30 || top[2].tag != 0x03)
        return -1;
    if (top[2].clen < 1 || top[2].content[0] != 0) return -1;
    { uk_tlv sig;
      if (uk_der_read(top[2].content + 1, top[2].clen - 1, &sig) ||
          sig.tag != 0x30 || sig.rawlen != top[2].clen - 1) return -1;
      if (uk_tlv_children(&sig, sig_k, 2) != 2) return -1;
      if (uk_bn_from_der_int(&sig_k[0], &out->sig_r) ||
          uk_bn_from_der_int(&sig_k[1], &out->sig_s)) return -1; }
    nt = uk_tlv_children(&top[0], tbs_k, 12);
    if (nt < 7) return -1;
    i = 0;
    if (tbs_k[0].tag == (0xa0u | (0u << 24))) i = 1; /* [0] version */
    if (nt < i + 6) return -1;
    out->issuer = tbs_k[i + 2];
    out->subject = tbs_k[i + 4];
    out->spki = tbs_k[i + 5];
    if (uk_tlv_children(&out->spki, spki_k, 2) != 2) return -1;
    if (uk_tlv_children(&spki_k[0], alg_k, 2) != 2) return -1;
    if (alg_k[0].tag != 0x06 || alg_k[0].clen != sizeof(uk_oid_ec_pubkey) ||
        memcmp(alg_k[0].content, uk_oid_ec_pubkey,
               sizeof(uk_oid_ec_pubkey))) return -1;
    if (alg_k[1].tag != 0x06 || alg_k[1].clen != sizeof(uk_oid_prime256v1) ||
        memcmp(alg_k[1].content, uk_oid_prime256v1,
               sizeof(uk_oid_prime256v1))) return -1;
    if (spki_k[1].tag != 0x03 || spki_k[1].clen != 66 ||
        spki_k[1].content[0] != 0 || spki_k[1].content[1] != 0x04)
        return -1;
    uk_bn_from_bytes(&out->qx, spki_k[1].content + 2);
    uk_bn_from_bytes(&out->qy, spki_k[1].content + 34);
    if (!uk_ec_on_curve(&out->qx, &out->qy)) return -1;
    for (; i + 6 < nt; i++) {
        if (tbs_k[i + 6].tag == 0xa3u) { /* [3] extensions */
            uk_tlv exts, ext[8]; int ne, j;
            if (uk_der_read(tbs_k[i + 6].content, tbs_k[i + 6].clen,
                            &exts) || exts.tag != 0x30) return -1;
            ne = uk_tlv_children(&exts, ext, 8);
            if (ne < 0) return -1;
            for (j = 0; j < ne; j++) {
                uk_tlv parts[3]; int np = uk_tlv_children(&ext[j], parts, 3);
                if (np < 2 || parts[0].tag != 0x06) return -1;
                if (parts[0].clen == sizeof(uk_oid_attestation) &&
                    !memcmp(parts[0].content, uk_oid_attestation,
                            sizeof(uk_oid_attestation))) {
                    const uk_tlv *val = &parts[np - 1];
                    if (val->tag != 0x04) return -1;
                    out->attest_ext = val->content;
                    out->attest_ext_len = val->clen;
                }
            }
        }
    }
    return 0;
}
static int uk_cert_signed_by(const uk_cert_parsed *cert,
                             const uk_cert_parsed *issuer) {
    if (cert->issuer.rawlen != issuer->subject.rawlen ||
        memcmp(cert->issuer.raw, issuer->subject.raw,
               cert->issuer.rawlen)) return 0;
    return uk_ecdsa_verify(&issuer->qx, &issuer->qy, cert->tbs.raw,
                           cert->tbs.rawlen, &cert->sig_r, &cert->sig_s);
}
/* 验证三级链 + challenge/RootOfTrust 对账; 返回 0 OK, 负数分因 */
static int uk_attest_verify(const uk_attest_response *resp,
                            const uint8_t *challenge, size_t challenge_len,
                            int expect_state, int expect_locked) {
    uk_cert_parsed root, inter, leaf;
    uk_tlv kd, kd_k[8], sw_k[32];   /* phase21: [724] 后至多 31 项 */
    int nsw, i, found_rot = 0;
    uint32_t attest_av = 0;         /* phase22 */
    if (uk_cert_parse(resp->root_der, resp->root_len, &root)) return -2;
    if (uk_cert_parse(resp->intermediate_der, resp->intermediate_len,
                      &inter)) return -2;
    if (uk_cert_parse(resp->leaf_der, resp->leaf_len, &leaf)) return -2;
    if (!uk_cert_signed_by(&root, &root)) return -3;
    if (!uk_cert_signed_by(&inter, &root)) return -3;
    if (!uk_cert_signed_by(&leaf, &inter)) return -3;
    if (!leaf.attest_ext) return -4;
    if (uk_der_read(leaf.attest_ext, leaf.attest_ext_len, &kd) ||
        kd.tag != 0x30 || kd.rawlen != leaf.attest_ext_len) return -4;
    if (uk_tlv_children(&kd, kd_k, 8) != 8) return -4;
    /* phase22: attestationVersion 100/200/300/400,
     * securityLevel=SOFTWARE(0) 双面; keyMintVersion 须与
     * attestationVersion 同值 (此前未核 kd_k[2]) */
    { uint32_t kv = 0; size_t ai;
      if (kd_k[0].tag != 0x02 || kd_k[0].clen == 0 || kd_k[0].clen > 3)
          return -4;
      for (ai = 0; ai < kd_k[0].clen; ai++)
          attest_av = (attest_av << 8) | kd_k[0].content[ai];
      if (!uk_attest_version_ok(attest_av) || attest_av == 0) return -4;
      if (kd_k[2].tag != 0x02 || kd_k[2].clen == 0 || kd_k[2].clen > 3)
          return -4;
      for (ai = 0; ai < kd_k[2].clen; ai++)
          kv = (kv << 8) | kd_k[2].content[ai];
      if (kv != attest_av) return -4; }
    if (kd_k[1].tag != 0x0a || kd_k[1].clen != 1 ||
        kd_k[1].content[0] != 0) return -5; /* 非 SOFTWARE 拒绝冒充 */
    if (kd_k[3].tag != 0x0a || kd_k[3].clen != 1 ||
        kd_k[3].content[0] != 0) return -5;
    if (kd_k[4].tag != 0x04 || kd_k[4].clen != challenge_len ||
        memcmp(kd_k[4].content, challenge, challenge_len)) return -6;
    if (kd_k[7].tag != 0x30 || kd_k[7].clen != 0) return -5;
    nsw = uk_tlv_children(&kd_k[6], sw_k, 32);
    if (nsw < 0) return -4;
    for (i = 0; i < nsw; i++) {
        if (sw_k[i].tag == (704u | (0xa0u << 24))) {
            uk_tlv rot, rot_k[4];
            if (uk_der_read(sw_k[i].content, sw_k[i].clen, &rot) ||
                rot.tag != 0x30) return -4;
            if (uk_tlv_children(&rot, rot_k, 4) != 4) return -4;
            if (rot_k[0].tag != 0x04 || rot_k[0].clen != 32) return -4;
            if (rot_k[1].tag != 0x01 || rot_k[1].clen != 1 ||
                (rot_k[1].content[0] != 0) != (expect_locked != 0))
                return -7;
            if (rot_k[2].tag != 0x0a || rot_k[2].clen != 1 ||
                rot_k[2].content[0] != (uint8_t)expect_state) return -7;
            if (rot_k[3].tag != 0x04 || rot_k[3].clen != 32) return -4;
            found_rot = 1;
        }
        /* phase22: [724] 只在 KeyMint 4.0 (400) schema 定义;
         * 旧版本证书带 [724] 为跨代形, 验证拒绝 */
        if (sw_k[i].tag == (724u | (0xa0u << 24)) && attest_av < 400)
            return -4;
    }
    return found_rot ? 0 : -4;
}

/* ---------- CLI ---------- */
static int uk_hex_decode(const char *hex, uint8_t *out, size_t cap,
                         size_t *outlen) {
    size_t n = strlen(hex), i;
    if (n == 0 || n % 2 || n / 2 > cap) return -1;
    for (i = 0; i < n / 2; i++) {
        int hi, lo; char a = hex[2*i], b = hex[2*i+1];
        hi = a >= '0' && a <= '9' ? a - '0' :
             a >= 'a' && a <= 'f' ? a - 'a' + 10 :
             a >= 'A' && a <= 'F' ? a - 'A' + 10 : -1;
        lo = b >= '0' && b <= '9' ? b - '0' :
             b >= 'a' && b <= 'f' ? b - 'a' + 10 :
             b >= 'A' && b <= 'F' ? b - 'A' + 10 : -1;
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *outlen = n / 2;
    return 0;
}
static void uk_hex_print(const char *name, const uint8_t *p, size_t n) {
    size_t i; printf("%s=", name);
    for (i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}
/* phase17: 设备补丁级别声明面。环境变量
 * UK_IDENTITY_BOOT_PATCH_LEVEL / UK_IDENTITY_VENDOR_PATCH_LEVEL:
 * 未设 = 模型缺省 20251201 (与 os_patch_level 202512 同源,
 * 如实登记非真机读数); "none"/"0" = 不发标签; 8 位
 * YYYYMMDD 真日期 (2000..2099, 含闰年) = 该值; 其余坏形
 * invalid=1 且不发标签, 回报面显 invalid 不冒充。 */
static uint32_t uk_patch_level_env(const char *name, int *invalid) {
    const char *v = getenv(name);
    static const int mdays[12] =
        {31,28,31,30,31,30,31,31,30,31,30,31};
    int i, y, m, d, dim;
    uint32_t val = 0;
    *invalid = 0;
    if (!v) return 20251201u;
    if (!strcmp(v, "none") || !strcmp(v, "0")) return 0;
    if (strlen(v) != 8) { *invalid = 1; return 0; }
    for (i = 0; i < 8; i++) {
        if (v[i] < '0' || v[i] > '9') { *invalid = 1; return 0; }
        val = val * 10u + (uint32_t)(v[i] - '0');
    }
    y = (int)(val / 10000u); m = (int)(val / 100u % 100u);
    d = (int)(val % 100u);
    if (y < 2000 || y > 2099 || m < 1 || m > 12) {
        *invalid = 1; return 0;
    }
    dim = mdays[m - 1];
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0))
        dim = 29;
    if (d < 1 || d > dim) { *invalid = 1; return 0; }
    return val;
}
static void uk_patch_level_str(char *buf, size_t cap, uint32_t val,
                               int invalid) {
    if (invalid) snprintf(buf, cap, "invalid");
    else if (val) snprintf(buf, cap, "%u", val);
    else snprintf(buf, cap, "none");
}
/* phase18: 设备 ID 声明面。环境变量 UK_IDENTITY_ID_BRAND /
 * DEVICE / PRODUCT / SERIAL / IMEI / MEID / MANUFACTURER /
 * MODEL: 未设或 "none" = 不发标签 (不编造设备身份, 无模型
 * 缺省); 合法声明 = 该值入 [710]..[717]; 其余坏形
 * invalid=1 不发标签。通用形为 1..64 位 [A-Za-z0-9._+-]
 * (回报面空格分隔故不收空格); IMEI 须 14..16 位数字,
 * MEID 须 14 位十六进制。 */
static void uk_identity_id_env(uk_attest_request *req) {
    static const char *names[8] = {
        "UK_IDENTITY_ID_BRAND", "UK_IDENTITY_ID_DEVICE",
        "UK_IDENTITY_ID_PRODUCT", "UK_IDENTITY_ID_SERIAL",
        "UK_IDENTITY_ID_IMEI", "UK_IDENTITY_ID_MEID",
        "UK_IDENTITY_ID_MANUFACTURER", "UK_IDENTITY_ID_MODEL"};
    int i;
    for (i = 0; i < 8; i++) {
        const char *v = getenv(names[i]);
        size_t n, j; int ok = 1;
        req->id_value[i][0] = 0; req->id_invalid[i] = 0;
        if (!v || !strcmp(v, "none")) continue;
        n = strlen(v);
        if (n == 0 || n > 64) ok = 0;
        else if (i == 4) { /* imei */
            if (n < 14 || n > 16) ok = 0;
            for (j = 0; ok && j < n; j++)
                if (v[j] < '0' || v[j] > '9') ok = 0;
        } else if (i == 5) { /* meid */
            if (n != 14) ok = 0;
            for (j = 0; ok && j < n; j++) {
                char c = v[j];
                if (!((c >= '0' && c <= '9') ||
                      (c >= 'a' && c <= 'f') ||
                      (c >= 'A' && c <= 'F'))) ok = 0;
            }
        } else {
            for (j = 0; ok && j < n; j++) {
                char c = v[j];
                if (!((c >= 'a' && c <= 'z') ||
                      (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '.' ||
                      c == '_' || c == '+' || c == '-')) ok = 0;
            }
        }
        if (!ok) { req->id_invalid[i] = 1; continue; }
        snprintf(req->id_value[i], sizeof(req->id_value[i]),
                 "%s", v);
    }
    /* phase20: [720]/[723] 声明面。UK_IDENTITY_ID_SECOND_IMEI
     * 同 IMEI 形 (14..16 位数字) 入 [723];
     * UK_IDENTITY_DEVICE_UNIQUE_ATTESTATION 未设/none 不发
     * [720], 1/true/yes 发 EXPLICIT NULL, 0/false/no 显式关
     * 不发, 其余坏形 invalid 不发。 */
    { const char *v = getenv("UK_IDENTITY_ID_SECOND_IMEI");
      size_t n, j; int ok = 1;
      req->id_second_imei[0] = 0; req->id_second_imei_invalid = 0;
      if (v && strcmp(v, "none")) {
          n = strlen(v);
          if (n < 14 || n > 16) ok = 0;
          for (j = 0; ok && j < n; j++)
              if (v[j] < '0' || v[j] > '9') ok = 0;
          if (!ok) req->id_second_imei_invalid = 1;
          else snprintf(req->id_second_imei,
                        sizeof(req->id_second_imei), "%s", v);
      } }
    { const char *v = getenv("UK_IDENTITY_DEVICE_UNIQUE_ATTESTATION");
      req->device_unique = -1; req->device_unique_invalid = 0;
      if (v && strcmp(v, "none")) {
          if (!strcmp(v, "1") || !strcmp(v, "true") ||
              !strcmp(v, "yes")) req->device_unique = 1;
          else if (!strcmp(v, "0") || !strcmp(v, "false") ||
                   !strcmp(v, "no")) req->device_unique = 0;
          else req->device_unique_invalid = 1;
      } }
    /* phase21: [724] 声明面。UK_IDENTITY_MODULE_HASH 恰 64
     * hex (32B SHA-256 形, 大小写均收) 入 [724]; 未设/none
     * 不发, 其余坏形 invalid 不发不编造。 */
    { const char *v = getenv("UK_IDENTITY_MODULE_HASH");
      size_t hl = 0;
      req->has_module_hash = 0; req->module_hash_invalid = 0;
      memset(req->module_hash, 0, sizeof(req->module_hash));
      if (v && strcmp(v, "none")) {
          if (strlen(v) != 64 ||
              uk_hex_decode(v, req->module_hash, 32, &hl) ||
              hl != 32) {
              req->module_hash_invalid = 1;
              memset(req->module_hash, 0, sizeof(req->module_hash));
          } else req->has_module_hash = 1;
      } }
    /* phase22: attestationVersion 声明面。
     * UK_IDENTITY_ATTESTATION_VERSION 未设 = 100 模型缺省;
     * 100/200/300/400 = 该值; 其余坏形 invalid 且生成响亮
     * 失败 (版本哨兵 999 过不了 version_ok), 不静默回落。
     * keystore attest 以 blob 版本覆盖本面 (建钥时定版) */
    { const char *v = getenv("UK_IDENTITY_ATTESTATION_VERSION");
      req->attestation_version = 100;
      req->attestation_version_invalid = 0;
      if (v) {
          if (!strcmp(v, "100")) req->attestation_version = 100;
          else if (!strcmp(v, "200")) req->attestation_version = 200;
          else if (!strcmp(v, "300")) req->attestation_version = 300;
          else if (!strcmp(v, "400")) req->attestation_version = 400;
          else {
              req->attestation_version = 999;
              req->attestation_version_invalid = 1;
          }
      } }
}
/* phase20: [720]/[723] 回报串 (与证书同源) */
static void uk_identity_phase20_strs(const uk_attest_request *req,
                                     char *dub, char *sib) {
    if (req->device_unique_invalid) snprintf(dub, 16, "invalid");
    else if (req->device_unique == 1) snprintf(dub, 16, "1");
    else if (req->device_unique == 0) snprintf(dub, 16, "0");
    else snprintf(dub, 16, "none");
    if (req->id_second_imei_invalid) snprintf(sib, 65, "invalid");
    else if (req->id_second_imei[0])
        snprintf(sib, 65, "%s", req->id_second_imei);
    else snprintf(sib, 65, "none");
}
/* phase21: [724] 回报串 (与证书同源, 小写 hex) */
static void uk_identity_phase21_str(const uk_attest_request *req,
                                    char *mhb) {
    int i;
    if (req->module_hash_invalid) snprintf(mhb, 65, "invalid");
    else if (req->has_module_hash) {
        for (i = 0; i < 32; i++)
            snprintf(mhb + 2 * i, 3, "%02x", req->module_hash[i]);
    } else snprintf(mhb, 65, "none");
}
static void uk_identity_id_strs(const uk_attest_request *req,
                                char bufs[8][65]) {
    int i;
    for (i = 0; i < 8; i++) {
        if (req->id_invalid[i])
            snprintf(bufs[i], 65, "invalid");
        else if (req->id_value[i][0])
            snprintf(bufs[i], 65, "%s", req->id_value[i]);
        else snprintf(bufs[i], 65, "none");
    }
}
static void uk_attest_default_request(uk_attest_request *req,
                                      const uint8_t *challenge,
                                      size_t challenge_len) {
    memset(req, 0, sizeof(*req));
    memcpy(req->challenge, challenge, challenge_len);
    req->challenge_len = challenge_len;
    /* phase16: selftest 缺省应用身份 (模型包名/版本, 签名摘要为
     * 模型哈希, 不冒充真应用签名) */
    req->has_app_id = 1;
    req->app_count = 1; /* phase19 */
    snprintf(req->app_package, sizeof(req->app_package), "%s",
             "com.ukernel.identity");
    snprintf(req->app_packages[0], sizeof(req->app_packages[0]),
             "%s", "com.ukernel.identity");
    req->app_version = 1;
    req->app_versions[0] = 1;
    uk_sha256_once((const uint8_t *)"com.ukernel.identity:signing", 28,
                   req->app_sig_digest);
    memcpy(req->app_sig_digests[0], req->app_sig_digest, 32);
    req->os_version = 160000;
    req->os_patch_level = 202512;
    /* phase17/18: [718]/[719] 设备补丁级别 (模型缺省/环境声明) */
    req->boot_patch_level = uk_patch_level_env(
        "UK_IDENTITY_BOOT_PATCH_LEVEL", &req->boot_patch_invalid);
    req->vendor_patch_level = uk_patch_level_env(
        "UK_IDENTITY_VENDOR_PATCH_LEVEL", &req->vendor_patch_invalid);
    uk_identity_id_env(req); /* phase18: [710]..[717] 声明面 */
    uk_sha256_once((const uint8_t *)"ukernel-unverified-boot-key", 27,
                   req->verified_boot_key);
    uk_sha256_once((const uint8_t *)"ukernel-unverified-boot-state", 29,
                   req->verified_boot_hash);
    req->device_locked = 0;
    req->verified_boot_state = 2; /* Unverified, 如实 */
    req->active_datetime_ms = -1;   /* phase11: 缺省无绑定标签 */
    req->usage_expire_ms = -1;
    req->usage_count_limit = -1;
    req->purpose_mask = UK_PURPOSE_BOTH; /* phase12: 缺省双用途 */
    req->auth_required = 0;         /* phase13: 缺省无认证要求 */
    req->user_auth_type = 0;
    req->auth_timeout = -1;
    req->creation_datetime_ms = -1; /* phase14: 缺省无建钥时刻 */
}
static int uk_identity_attestation_selftest(const char *challenge_hex) {
    uk_attest_request req; uk_attest_response resp;
    uint8_t challenge[UK_ATTEST_CHALLENGE_MAX]; size_t clen = 0;
    int v, vt, vs;
    char bpb[16], vpb[16], idb[8][65], dub[16], sib[65], mhb[65]; /* phase17/18/20/21 */
    if (!challenge_hex) challenge_hex = "00112233445566778899aabbccddeeff";
    if (uk_hex_decode(challenge_hex, challenge, sizeof(challenge), &clen)) {
        fprintf(stderr, "ukernel: --identity-attestation-selftest "
                        "challenge 须为 1..64 字节 hex\n");
        return 2;
    }
    uk_attest_default_request(&req, challenge, clen);
    if (uk_attest_generate(&req, &resp)) {
        /* phase22: 失败面带版本回报 (invalid/跨代声明可判读) */
        if (req.attestation_version_invalid)
            printf("identity_attestation=FAIL reason=generate "
                   "attestation_version=invalid\n");
        else
            printf("identity_attestation=FAIL reason=generate "
                   "attestation_version=%u\n", req.attestation_version);
        return 1;
    }
    v = uk_attest_verify(&resp, challenge, clen, 2, 0);
    { uint8_t wrong[UK_ATTEST_CHALLENGE_MAX];
      memcpy(wrong, challenge, clen); wrong[0] ^= 0xff;
      vt = uk_attest_verify(&resp, wrong, clen, 2, 0); }
    resp.leaf_der[resp.leaf_len - 1] ^= 0x01;
    vs = uk_attest_verify(&resp, challenge, clen, 2, 0);
    resp.leaf_der[resp.leaf_len - 1] ^= 0x01;
    uk_identity_id_strs(&req, idb); /* phase18 */
    uk_identity_phase20_strs(&req, dub, sib); /* phase20 */
    uk_identity_phase21_str(&req, mhb); /* phase21 */
    printf("identity_attestation=%s version=1 "
           "security_level=software(0) verified_boot_state=unverified(2) "
           "device_locked=0 test_root=1 chain=3 "
           "attestation_version=%u boot_patch_level=%s "
           "vendor_patch_level=%s attestation_id_brand=%s "
           "attestation_id_device=%s attestation_id_product=%s "
           "attestation_id_serial=%s attestation_id_imei=%s "
           "attestation_id_meid=%s attestation_id_manufacturer=%s "
           "attestation_id_model=%s app_package_count=%d "
           "attestation_id_second_imei=%s "
           "device_unique_attestation=%s module_hash=%s\n",
           v == 0 ? "OK" : "FAIL", req.attestation_version,
           (uk_patch_level_str(bpb, sizeof(bpb), req.boot_patch_level,
                               req.boot_patch_invalid), bpb),
           (uk_patch_level_str(vpb, sizeof(vpb),
                               req.vendor_patch_level,
                               req.vendor_patch_invalid), vpb),
           idb[0], idb[1], idb[2], idb[3], idb[4], idb[5],
           idb[6], idb[7], req.app_count, sib, dub, mhb);
    uk_hex_print("challenge_hex", challenge, clen);
    uk_hex_print("root_der_hex", resp.root_der, resp.root_len);
    uk_hex_print("intermediate_der_hex", resp.intermediate_der,
                 resp.intermediate_len);
    uk_hex_print("leaf_der_hex", resp.leaf_der, resp.leaf_len);
    printf("verify=%s tamper_challenge=%s tamper_signature=%s\n",
           v == 0 ? "OK" : "FAIL", vt != 0 ? "REJECT" : "ACCEPT",
           vs != 0 ? "REJECT" : "ACCEPT");
    return (v == 0 && vt != 0 && vs != 0) ? 0 : 1;
}
static int uk_identity_attestation_verify_cli(const char *challenge_hex,
                                              const char *leaf_hex,
                                              const char *inter_hex,
                                              const char *root_hex) {
    uk_attest_response resp; uint8_t challenge[UK_ATTEST_CHALLENGE_MAX];
    size_t clen = 0; int v;
    if (uk_hex_decode(challenge_hex, challenge, sizeof(challenge), &clen) ||
        uk_hex_decode(leaf_hex, resp.leaf_der, sizeof(resp.leaf_der),
                      &resp.leaf_len) ||
        uk_hex_decode(inter_hex, resp.intermediate_der,
                      sizeof(resp.intermediate_der),
                      &resp.intermediate_len) ||
        uk_hex_decode(root_hex, resp.root_der, sizeof(resp.root_der),
                      &resp.root_len)) {
        fprintf(stderr, "ukernel: --identity-attestation-verify 参数须为 "
                        "hex (challenge 1..64 字节, 证书各 <=4096 字节)\n");
        return 2;
    }
    v = uk_attest_verify(&resp, challenge, clen, 2, 0);
    printf("identity_attestation_verify=%s code=%d "
           "security_level=software(0) test_root=1\n",
           v == 0 ? "OK" : "FAIL", v);
    return v == 0 ? 0 : 3;
}

/* ---------- phase2: keyblob 存储面 (KeyMint/Keystore2 模型) ----------
 * alias 命名空间文件存储: generate 写 blob (包裹+MAC, 0600, 拒绝覆盖),
 * info/attest/sign 读 blob 验 MAC 后用, delete 真删 (删后可重建),
 * list 列 alias。写入/读取/删除保留; 只读校验不削弱该面。
 * 密钥为确定性 TEST 密钥 (alias 标签种子), 主包裹键同为测试标签;
 * SOFTWARE 级, 非 TEE/StrongBox, 不冒充硬件 keyblob。 */
#define UK_KS_ALIAS_MAX 64
static int uk_ks_alias_ok(const char *a) {
    size_t i, n = a ? strlen(a) : 0;
    if (n == 0 || n > UK_KS_ALIAS_MAX) return 0;
    if (!strcmp(a, ".") || !strcmp(a, "..")) return 0;
    for (i = 0; i < n; i++) {
        char c = a[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}
static int uk_ks_path(char *out, size_t cap, const char *dir,
                      const char *alias) {
    int r = snprintf(out, cap, "%s/%s.ukkb", dir, alias);
    return (r < 0 || (size_t)r >= cap) ? -1 : 0;
}
static void uk_ks_master(uint8_t out[32]) {
    uk_sha256_once((const uint8_t *)
        "ukernel-identity-keystore-test-master-v1", 40, out);
}
/* blob: magic8 alias_len1 version4be alias wrapped32 pubx32 puby32 mac32 */
static int uk_ks_write_blob(const char *path, const char *alias,
                            uint32_t version, const uk_bn *d,
                            const uk_bn *qx, const uk_bn *qy) {
    uint8_t buf[8 + 1 + 4 + UK_KS_ALIAS_MAX + 32 * 4];
    uint8_t master[32], stream[32], db[32], mac[32];
    size_t n = 0, alen = strlen(alias); int fd, i;
    memcpy(buf + n, "UKKB1\0\0\0", 8); n += 8;
    buf[n++] = (uint8_t)alen;
    buf[n++] = (uint8_t)(version >> 24); buf[n++] = (uint8_t)(version >> 16);
    buf[n++] = (uint8_t)(version >> 8); buf[n++] = (uint8_t)version;
    memcpy(buf + n, alias, alen); n += alen;
    uk_ks_master(master);
    { uint8_t msg[16 + UK_KS_ALIAS_MAX];
      memcpy(msg, "wrap\0", 5); memcpy(msg + 5, alias, alen);
      uk_hmac_sha256(master, 32, msg, 5 + alen, stream); }
    uk_bn_to_bytes(d, db);
    for (i = 0; i < 32; i++) buf[n + i] = (uint8_t)(db[i] ^ stream[i]);
    n += 32;
    uk_bn_to_bytes(qx, buf + n); n += 32;
    uk_bn_to_bytes(qy, buf + n); n += 32;
    uk_hmac_sha256(master, 32, buf, n, mac);
    memcpy(buf + n, mac, 32); n += 32;
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return errno == EEXIST ? 4 : -1;
    if (write(fd, buf, n) != (ssize_t)n || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
static int uk_ks_read_blob(const char *path, const char *alias,
                           uint32_t *version, uk_bn *d,
                           uk_bn *qx, uk_bn *qy) {
    uint8_t buf[8 + 1 + 4 + UK_KS_ALIAS_MAX + 32 * 4 + 1];
    uint8_t master[32], stream[32], mac[32], db[32];
    size_t alen = strlen(alias), want, got = 0; int fd, i;
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : -1;
    while (got < sizeof(buf)) {
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) { close(fd); return -1; }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    want = 8 + 1 + 4 + alen + 32 * 4;
    if (got != want || memcmp(buf, "UKKB1\0\0\0", 8) ||
        buf[8] != alen || memcmp(buf + 13, alias, alen)) return 3;
    *version = ((uint32_t)buf[9] << 24) | ((uint32_t)buf[10] << 16) |
               ((uint32_t)buf[11] << 8) | buf[12];
    if (!uk_attest_version_ok(*version) || *version == 0) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, buf, want - 32, mac);
    if (memcmp(mac, buf + want - 32, 32)) return 3;
    { uint8_t msg[16 + UK_KS_ALIAS_MAX];
      memcpy(msg, "wrap\0", 5); memcpy(msg + 5, alias, alen);
      uk_hmac_sha256(master, 32, msg, 5 + alen, stream); }
    for (i = 0; i < 32; i++) db[i] = (uint8_t)(buf[13 + alen + i] ^ stream[i]);
    uk_bn_from_bytes(d, db);
    uk_bn_from_bytes(qx, buf + 13 + alen + 32);
    uk_bn_from_bytes(qy, buf + 13 + alen + 64);
    if (uk_bn_iszero(d) || uk_bn_cmp(d, &uk_p256_n) >= 0 ||
        !uk_ec_on_curve(qx, qy)) return 3;
    return 0;
}
/* phase3: grant 共享域 + 锁屏绑定模型。sidecar 文件 MAC 绑定
 * alias(+grantee), 0600; grant 后 grantee 可 sign-as/attest-as,
 * revoke 真删即失效; lock 写锁定标记后 sign/attest/sign-as 响亮拒
 * (super-encryption 模型面, 非真 LSKF 派生包裹), unlock 真删标记
 * 恢复; delete 密钥连带真删全部 sidecar。写入/读取/删除保留。 */
static int uk_ks_side_path(char *out, size_t cap, const char *dir,
                           const char *alias, const char *kind,
                           const char *grantee) {
    int r = grantee ? snprintf(out, cap, "%s/%s.%s-%s", dir, alias,
                               kind, grantee)
                    : snprintf(out, cap, "%s/%s.%s", dir, alias, kind);
    return (r < 0 || (size_t)r >= cap) ? -1 : 0;
}
static int uk_ks_side_write(const char *path, const char *alias,
                            const char *kind, const char *grantee) {
    uint8_t master[32], mac[32]; char msg[256]; int fd, ml;
    ml = snprintf(msg, sizeof(msg), "%s:%s:%s", kind, alias,
                  grantee ? grantee : "");
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return errno == EEXIST ? 4 : -1;
    if (write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
static int uk_ks_side_check(const char *path, const char *alias,
                            const char *kind, const char *grantee) {
    uint8_t master[32], mac[32], got[33]; char msg[256]; int fd, ml;
    ssize_t n;
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : -1;
    n = read(fd, got, sizeof(got)); close(fd);
    ml = snprintf(msg, sizeof(msg), "%s:%s:%s", kind, alias,
                  grantee ? grantee : "");
    if (n != 32 || ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    return memcmp(mac, got, 32) ? 3 : 0;
}
static int uk_ks_locked(const char *dir, const char *alias) {
    char p[1024];
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "lock", NULL)) return 0;
    return uk_ks_side_check(p, alias, "lock", NULL) == 0;
}

/* phase9: 密钥使用次数上限 (KeyMint MAX_USES_PER_BOOT 模型面)。
 * generate 形 VERSION+uses<N> 在建钥时绑定上限 (密钥参数不可变
 * 形, 无事后改限面), sidecar alpha.usage 存 count/limit + MAC
 * 绑定 alias, 0600; sign/sign-as/op-finish 成功各计一次,
 * attest 不计 (证书生成非密钥使用面); 耗尽在 auth 门之前响亮
 * 拒 usage_exhausted, 不消费 per-use token、不删 operation
 * 句柄; sidecar 篡改响亮拒 bad_usage。无 sidecar = 旧形不限
 * 次。计数为本机 sidecar 模型, 非真 KeyMint TA 计数器, 不跨
 * 真机重启语义对拍。写入/读取/删除保留 (delete 连带真删)。 */
#define UK_KS_USAGE_MAX 1000000LL
static int uk_ks_usage_write(const char *path, const char *alias,
                             long long count, long long limit,
                             int excl) {
    uint8_t master[32], mac[32]; char msg[256], body[64];
    int fd, ml, bl;
    ml = snprintf(msg, sizeof(msg), "usage:%s:%lld:%lld",
                  alias, count, limit);
    bl = snprintf(body, sizeof(body), "%lld\n%lld\n", count, limit);
    if (ml < 0 || (size_t)ml >= sizeof(msg) ||
        bl < 0 || (size_t)bl >= sizeof(body)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | (excl ? O_EXCL : O_TRUNC),
              0600);
    if (fd < 0) return errno == EEXIST ? 4 : -1;
    if (write(fd, body, (size_t)bl) != bl ||
        write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
/* 0=有限额 (count/limit 回填), 4=无 sidecar 不限次, 3=坏形/篡改 */
static int uk_ks_usage_read(const char *dir, const char *alias,
                            long long *count, long long *limit) {
    char p[1024], buf[128], msg[256];
    uint8_t master[32], mac[32];
    int fd, ml; ssize_t got = 0, n;
    char *nl1, *nl2, *end;
    long long c, l;
    *count = -1; *limit = -1;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "usage", NULL))
        return 3;
    fd = open(p, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : 3;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return 3; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 36) return 3;
    buf[got] = 0;
    nl1 = strchr(buf, '\n');
    if (!nl1) return 3;
    nl2 = strchr(nl1 + 1, '\n');
    if (!nl2 || (nl2 + 1 - buf) + 32 != got) return 3;
    c = strtoll(buf, &end, 10);
    if (end != nl1 || c < 0 || c > UK_KS_USAGE_MAX) return 3;
    l = strtoll(nl1 + 1, &end, 10);
    if (end != nl2 || l < 1 || l > UK_KS_USAGE_MAX || c > l) return 3;
    ml = snprintf(msg, sizeof(msg), "usage:%s:%lld:%lld",
                  alias, c, l);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, nl2 + 1, 32)) return 3;
    *count = c; *limit = l;
    return 0;
}
/* 0=放行 (不限次时 count/limit=-1), 3=拒 (reason 回填) */
static int uk_ks_usage_gate(const char *dir, const char *alias,
                            long long *count, long long *limit,
                            const char **reason) {
    int r = uk_ks_usage_read(dir, alias, count, limit);
    *reason = "";
    if (r == 4) return 0;
    if (r) { *reason = "bad_usage"; return 3; }
    if (*count >= *limit) { *reason = "usage_exhausted"; return 3; }
    return 0;
}
/* 成功使用后计数 +1; 不限次不写 sidecar, count 保持 -1 */
static int uk_ks_usage_bump(const char *dir, const char *alias,
                            long long *count, long long *limit) {
    char p[1024]; int r;
    r = uk_ks_usage_read(dir, alias, count, limit);
    if (r == 4) return 0;
    if (r) return 3;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "usage", NULL))
        return 3;
    if (uk_ks_usage_write(p, alias, *count + 1, *limit, 0)) return 3;
    (*count)++;
    return 0;
}

/* phase10: 密钥有效期窗口 (KeyMint ACTIVE_DATETIME /
 * USAGE_EXPIRE_DATETIME 模型面)。generate 形
 * VERSION[+uses<N>][+valid<START>-<END>] (两后缀任意序, 各至多
 * 一次) 在建钥时绑定窗口 (密钥参数不可变形, 无事后改期面);
 * START/END 为 epoch 秒, 0 = 该侧不限, 两侧皆 0/START>=END 坏形
 * rc2 不建 blob; END 为排他界 (now>=END 即过期)。sidecar
 * alpha.validity 存 start/end + MAC 绑定 alias, 0600。
 * sign/sign-as/op-finish 窗外在 usage/auth 门之前响亮拒
 * key_not_yet_valid/key_expired, 不计次、不消费 per-use token、
 * 不删 operation 句柄; attest 不过此门 (证书生成非密钥使用面,
 * 同 phase9 计次裁定)。sidecar 篡改响亮拒 bad_validity。无
 * sidecar = 旧形不限期。窗口为本机 sidecar 模型, 非真
 * KeyMint TA 时钟/参数执法; phase11 起窗口/次数编码进证明
 * KeyDescription softwareEnforced 授权列表 [400]/[402]/[405]。
 * 写入/读取/删除保留 (delete 连带真删)。 */
#define UK_KS_VALIDITY_MAX 253402300799LL  /* 9999-12-31T23:59:59Z */
static int uk_ks_validity_write(const char *path, const char *alias,
                                long long start, long long end,
                                int excl) {
    uint8_t master[32], mac[32]; char msg[256], body[64];
    int fd, ml, bl;
    ml = snprintf(msg, sizeof(msg), "validity:%s:%lld:%lld",
                  alias, start, end);
    bl = snprintf(body, sizeof(body), "%lld\n%lld\n", start, end);
    if (ml < 0 || (size_t)ml >= sizeof(msg) ||
        bl < 0 || (size_t)bl >= sizeof(body)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | (excl ? O_EXCL : O_TRUNC),
              0600);
    if (fd < 0) return errno == EEXIST ? 4 : -1;
    if (write(fd, body, (size_t)bl) != bl ||
        write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
/* 0=有窗口 (start/end 回填), 4=无 sidecar 不限期, 3=坏形/篡改 */
static int uk_ks_validity_read(const char *dir, const char *alias,
                               long long *start, long long *end) {
    char p[1024], buf[128], msg[256];
    uint8_t master[32], mac[32];
    int fd, ml; ssize_t got = 0, n;
    char *nl1, *nl2, *e1;
    long long s, e;
    *start = -1; *end = -1;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "validity", NULL))
        return 3;
    fd = open(p, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : 3;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return 3; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 36) return 3;
    buf[got] = 0;
    nl1 = strchr(buf, '\n');
    if (!nl1) return 3;
    nl2 = strchr(nl1 + 1, '\n');
    if (!nl2 || (nl2 + 1 - buf) + 32 != got) return 3;
    s = strtoll(buf, &e1, 10);
    if (e1 != nl1 || s < 0 || s > UK_KS_VALIDITY_MAX) return 3;
    e = strtoll(nl1 + 1, &e1, 10);
    if (e1 != nl2 || e < 0 || e > UK_KS_VALIDITY_MAX) return 3;
    if (!s && !e) return 3;
    if (s && e && s >= e) return 3;
    ml = snprintf(msg, sizeof(msg), "validity:%s:%lld:%lld",
                  alias, s, e);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, nl2 + 1, 32)) return 3;
    *start = s; *end = e;
    return 0;
}
/* 0=放行 (不限期时 start/end=-1), 3=拒 (reason 回填) */
static int uk_ks_validity_gate(const char *dir, const char *alias,
                               long long *start, long long *end,
                               const char **reason) {
    int r = uk_ks_validity_read(dir, alias, start, end);
    long long now;
    *reason = "";
    if (r == 4) return 0;
    if (r) { *reason = "bad_validity"; return 3; }
    now = (long long)time(NULL);
    if (*start > 0 && now < *start) {
        *reason = "key_not_yet_valid"; return 3;
    }
    if (*end > 0 && now >= *end) {
        *reason = "key_expired"; return 3;
    }
    return 0;
}

/* phase15: origination 窗口拆分 (KeyMint
 * ORIGINATION_EXPIRE_DATETIME 模型面)。generate 后缀
 * +origin<END> (epoch 秒, 排他界) 绑定新操作发起界: sign
 * (发起+消费一体) 与 op-begin 在界后响亮拒
 * key_origination_expired, 不建句柄/不计次/不消费 token;
 * op-finish 只过消费窗 (+valid 界, phase10 口径不变), 界前
 * 发起的操作界后可完成。无后缀 = 旧形单窗口, op-begin 不
 * 过消费窗 (phase10 既有口径)。origin 须 >0、>valid 起点
 * (若有)、<=valid 终点 (若有), 坏形 rc2 不建 blob。sidecar
 * alpha.origin 存 END + MAC 绑定 alias, 0600; 篡改
 * sign/op-begin/attest 响亮拒 bad_origin (attest 在 auth 门
 * 之前, 不发缺 [401] 证书)。证明编码 [401] 毫秒在 [400]
 * 后 [402] 前。写入/读取/删除保留 (delete 连带真删)。 */
static int uk_ks_origin_write(const char *path, const char *alias,
                              long long end) {
    uint8_t master[32], mac[32]; char msg[256], body[32];
    int fd, ml, bl;
    ml = snprintf(msg, sizeof(msg), "origin:%s:%lld", alias, end);
    bl = snprintf(body, sizeof(body), "%lld\n", end);
    if (ml < 0 || (size_t)ml >= sizeof(msg) ||
        bl < 0 || (size_t)bl >= sizeof(body)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (write(fd, body, (size_t)bl) != bl ||
        write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
/* 0=有界 (end 回填), 4=无 sidecar 旧形, 3=坏形/篡改 */
static int uk_ks_origin_read(const char *dir, const char *alias,
                             long long *end) {
    char p[1024], buf[96], msg[256];
    uint8_t master[32], mac[32];
    int fd, ml; ssize_t got = 0, n;
    char *nl, *e1; long long v;
    *end = -1;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "origin", NULL))
        return 3;
    fd = open(p, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : 3;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return 3; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 35) return 3;
    buf[got] = 0;
    nl = strchr(buf, '\n');
    if (!nl || nl == buf || (nl + 1 - buf) + 32 != got) return 3;
    v = strtoll(buf, &e1, 10);
    if (e1 != nl || v < 1 || v > UK_KS_VALIDITY_MAX) return 3;
    ml = snprintf(msg, sizeof(msg), "origin:%s:%lld", alias, v);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, nl + 1, 32)) return 3;
    *end = v;
    return 0;
}
/* 0=放行 (旧形 end=-1), 3=拒 (reason 回填) */
static int uk_ks_origin_gate(const char *dir, const char *alias,
                             long long *end, const char **reason) {
    int r = uk_ks_origin_read(dir, alias, end);
    *reason = "";
    if (r == 4) return 0;
    if (r) { *reason = "bad_origin"; return 3; }
    if ((long long)time(NULL) >= *end) {
        *reason = "key_origination_expired"; return 3;
    }
    return 0;
}

/* phase12: 密钥用途绑定 (KeyMint Purpose SIGN/ATTEST_KEY 模型面)。
 * generate 形 VERSION[+purposesign|purposeattest|purposeboth] 在
 * 建钥时绑定用途 (密钥参数不可变形, 无事后改用途面), sidecar
 * alpha.purpose 存 sign/attest/both + MAC 绑定 alias, 0600;
 * 无 sidecar = 旧形双用途。sign/sign-as/op-begin/op-finish 须
 * sign 用途, attest/attest-as 须 attest 用途, 不符在 lock/
 * validity/usage/auth 门之前响亮拒 purpose_mismatch (不计次、
 * 不消费 token、不建/不删 operation 句柄); sidecar 篡改响亮拒
 * bad_purpose, 不静默放宽回双用途。证书 purpose [1] 按绑定
 * 真值编码。attest 面为本机证书生成用途映射, 非真 ATTEST_KEY
 * 为他钥证明的 TA 执法。写入/读取/删除保留 (delete 连带真删)。 */
static const char *uk_ks_purpose_name(int mask) {
    return mask == UK_PURPOSE_SIGN ? "sign" :
           mask == UK_PURPOSE_ATTEST ? "attest" : "sign+attest";
}
static int uk_ks_purpose_write(const char *path, const char *alias,
                               int mask) {
    uint8_t master[32], mac[32]; char msg[256], body[16];
    const char *name = mask == UK_PURPOSE_SIGN ? "sign" :
                       mask == UK_PURPOSE_ATTEST ? "attest" : "both";
    int fd, ml, bl;
    ml = snprintf(msg, sizeof(msg), "purpose:%s:%s", alias, name);
    bl = snprintf(body, sizeof(body), "%s\n", name);
    if (ml < 0 || (size_t)ml >= sizeof(msg) ||
        bl < 0 || (size_t)bl >= sizeof(body)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (write(fd, body, (size_t)bl) != bl ||
        write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
/* 0=有绑定 (mask 回填), 4=无 sidecar 双用途, 3=坏形/篡改 */
static int uk_ks_purpose_read(const char *dir, const char *alias,
                              int *mask) {
    char p[1024], buf[64], msg[256], name[16];
    uint8_t master[32], mac[32];
    int fd, ml; ssize_t got = 0, n;
    char *nl;
    *mask = UK_PURPOSE_BOTH;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "purpose", NULL))
        return 3;
    fd = open(p, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : 3;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return 3; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 37) return 3;
    buf[got] = 0;
    nl = strchr(buf, '\n');
    if (!nl || nl == buf || (size_t)(nl - buf) >= sizeof(name) ||
        (nl + 1 - buf) + 32 != got) return 3;
    memcpy(name, buf, (size_t)(nl - buf)); name[nl - buf] = 0;
    if (!strcmp(name, "sign")) *mask = UK_PURPOSE_SIGN;
    else if (!strcmp(name, "attest")) *mask = UK_PURPOSE_ATTEST;
    else if (!strcmp(name, "both")) *mask = UK_PURPOSE_BOTH;
    else return 3;
    ml = snprintf(msg, sizeof(msg), "purpose:%s:%s", alias, name);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, nl + 1, 32)) return 3;
    return 0;
}
/* 0=放行 (mask 回填), 3=拒 (reason 回填) */
static int uk_ks_purpose_gate(const char *dir, const char *alias,
                              int need, int *mask,
                              const char **reason) {
    int r = uk_ks_purpose_read(dir, alias, mask);
    *reason = "";
    if (r == 4) return 0;              /* 旧形双用途 */
    if (r) { *reason = "bad_purpose"; return 3; }
    if (!(*mask & need)) { *reason = "purpose_mismatch"; return 3; }
    return 0;
}

/* phase14: 建钥时刻 (KeyMint CREATION_DATETIME 模型面)。
 * generate 给每把新钥写 sidecar alpha.created 存 epoch 毫秒 +
 * MAC 绑定 alias, 0600; generate/info 回报真值, attest 编码进
 * 证明 softwareEnforced creationDateTime [701]。无 sidecar =
 * phase14 前旧形钥, 证书不发 [701]、回报 none, 不编造时刻;
 * sidecar 篡改 attest 在 auth 门之前响亮拒 bad_created (不消费
 * per-use token、不发缺标签证书), info 回报 bad。时刻为本机
 * CLOCK_REALTIME 墙钟模型, 非真 KeyMint TA 时钟。写入/读取/
 * 删除保留 (delete 连带真删, 重建新记)。 */
static long long uk_ks_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts)) return -1;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int uk_ks_created_write(const char *path, const char *alias,
                               long long ms) {
    uint8_t master[32], mac[32]; char msg[256], body[32];
    int fd, ml, bl;
    ml = snprintf(msg, sizeof(msg), "created:%s:%lld", alias, ms);
    bl = snprintf(body, sizeof(body), "%lld\n", ms);
    if (ml < 0 || (size_t)ml >= sizeof(msg) ||
        bl < 0 || (size_t)bl >= sizeof(body)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (write(fd, body, (size_t)bl) != bl ||
        write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
/* 0=有记录 (ms 回填), 4=无 sidecar 旧形, 3=坏形/篡改 */
static int uk_ks_created_read(const char *dir, const char *alias,
                              long long *ms) {
    char p[1024], buf[96], msg[256];
    uint8_t master[32], mac[32];
    int fd, ml; ssize_t got = 0, n;
    char *nl, *end; long long v;
    *ms = -1;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "created", NULL))
        return 3;
    fd = open(p, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : 3;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return 3; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 35) return 3;
    buf[got] = 0;
    nl = strchr(buf, '\n');
    if (!nl || nl == buf || (nl + 1 - buf) + 32 != got) return 3;
    v = strtoll(buf, &end, 10);
    if (end != nl || v < 1 || v > UK_KS_VALIDITY_MAX * 1000LL)
        return 3;
    ml = snprintf(msg, sizeof(msg), "created:%s:%lld", alias, v);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, nl + 1, 32)) return 3;
    *ms = v;
    return 0;
}

/* phase16: 应用身份绑定 (attestationApplicationId [709] 模型面)。
 * generate 后缀 +app<package>:<version>:<sigdigest-hex64> 在建钥
 * 时绑定所属应用 (包名/版本码/签名证书 SHA-256 摘要, 密钥参数
 * 不可变形), sidecar alpha.appid 存三字段 + MAC 绑定 alias,
 * 0600; generate/info 回报真值, attest 编码进证明 [709] 真结构。
 * 无后缀 = 旧形钥, 证书不发 [709]、回报 none, 不编造应用身份;
 * sidecar 篡改 attest 在 auth 门之前响亮拒 bad_appid (不消费
 * per-use token、不发模型哈希冒充), info 回报 bad。包名/摘要为
 * 调用方声明值, 本机不验真 APK 签名, 非真 KeyMint TA 执法。
 * 写入/读取/删除保留 (delete 连带真删, 重建可再绑)。 */
static int uk_ks_app_package_ok(const char *pkg) {
    size_t n = strlen(pkg), i; int seg_start = 1, dots = 0;
    if (n < 3 || n > 96) return 0;
    for (i = 0; i < n; i++) {
        char c = pkg[i];
        if (c == '.') {
            if (seg_start) return 0;
            seg_start = 1; dots++;
        } else if (seg_start) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  c == '_')) return 0;
            seg_start = 0;
        } else if (!((c >= 'a' && c <= 'z') ||
                     (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '_')) return 0;
    }
    return !seg_start && dots >= 1;
}
/* phase19: 多包 appid sidecar。单包保持 phase16 旧形
 * (pkg/ver/dhex 三行 + 旧 MAC, 旧钥可读); 多包 v2 形
 * "v2\n<count>\n" + 每包三行, MAC 绑定 alias+全部字段。
 * 重复包名坏形; 同摘要多包合法 (共享签名), DER 去重。 */
static int uk_ks_appid_write_multi(const char *path, const char *alias,
        int count, char pkgs[][97], long long vers[],
        char dhexs[][65]) {
    uint8_t master[32], mac[32];
    char msg[2048], body[1600];
    int fd, ml, bl, i;
    if (count < 1 || count > UK_APP_MAX) return -1;
    if (count == 1) {
        ml = snprintf(msg, sizeof(msg), "appid:%s:%s:%lld:%s",
                      alias, pkgs[0], vers[0], dhexs[0]);
        bl = snprintf(body, sizeof(body), "%s\n%lld\n%s\n",
                      pkgs[0], vers[0], dhexs[0]);
    } else {
        ml = snprintf(msg, sizeof(msg), "appid2:%s:%d",
                      alias, count);
        bl = snprintf(body, sizeof(body), "v2\n%d\n", count);
        for (i = 0; i < count; i++) {
            int a = snprintf(msg + ml, sizeof(msg) - (size_t)ml,
                             ":%s:%lld:%s", pkgs[i], vers[i],
                             dhexs[i]);
            int b = snprintf(body + bl, sizeof(body) - (size_t)bl,
                             "%s\n%lld\n%s\n", pkgs[i], vers[i],
                             dhexs[i]);
            if (a < 0 || b < 0) return -1;
            ml += a; bl += b;
            if ((size_t)ml >= sizeof(msg) ||
                (size_t)bl >= sizeof(body)) return -1;
        }
    }
    if (ml < 0 || bl < 0 || (size_t)ml >= sizeof(msg) ||
        (size_t)bl >= sizeof(body)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (write(fd, body, (size_t)bl) != bl ||
        write(fd, mac, 32) != 32 || close(fd) != 0) {
        unlink(path); return -1;
    }
    return 0;
}
/* 0=有绑定 (count/数组回填), 4=无 sidecar 旧形, 3=坏形/篡改 */
static int uk_ks_appid_read_multi(const char *dir, const char *alias,
        int *count, char pkgs[][97], long long vers[],
        uint8_t digests[][32]) {
    char p[1024], buf[1664], msg[2048];
    uint8_t master[32], mac[32];
    int fd, ml, i, cnt;
    ssize_t got = 0, n;
    char *lines[3 * UK_APP_MAX + 2], *cur;
    int nlines = 0;
    *count = 0;
    if (uk_ks_side_path(p, sizeof(p), dir, alias, "appid", NULL))
        return 3;
    fd = open(p, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : 3;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return 3; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 40) return 3;
    /* 末 32 字节 MAC, 前为换行结尾文本行 */
    if (buf[got - 33] != '\n') return 3;
    memcpy(mac, buf + got - 32, 32); /* phase19: 先存 MAC 再截断文本 */
    buf[got - 32] = 0;
    cur = buf;
    while (*cur) {
        char *nl = strchr(cur, '\n');
        if (!nl || nl == cur ||
            nlines >= (int)(sizeof(lines) / sizeof(lines[0])))
            return 3;
        *nl = 0;
        lines[nlines++] = cur;
        cur = nl + 1;
    }
    if (nlines == 3 && strcmp(lines[0], "v2")) {
        cnt = 1; /* phase16 旧形 */
        ml = snprintf(msg, sizeof(msg), "appid:%s:%s:%s:%s",
                      alias, lines[0], lines[1], lines[2]);
    } else {
        char *e1;
        if (nlines < 2 || strcmp(lines[0], "v2")) return 3;
        cnt = (int)strtol(lines[1], &e1, 10);
        if (e1 == lines[1] || *e1 || cnt < 2 ||
            cnt > UK_APP_MAX || nlines != 2 + 3 * cnt) return 3;
        ml = snprintf(msg, sizeof(msg), "appid2:%s:%d", alias, cnt);
        for (i = 0; i < cnt; i++) {
            int a = snprintf(msg + ml, sizeof(msg) - (size_t)ml,
                             ":%s:%s:%s", lines[2 + 3 * i],
                             lines[3 + 3 * i], lines[4 + 3 * i]);
            if (a < 0) return 3;
            ml += a;
            if ((size_t)ml >= sizeof(msg)) return 3;
        }
    }
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    { uint8_t want[32];
      uk_hmac_sha256(master, 32, (const uint8_t *)msg,
                     (size_t)ml, want);
      if (memcmp(want, mac, 32)) return 3; }
    for (i = 0; i < cnt; i++) {
        const char *pkg = lines[cnt == 1 ? 0 : 2 + 3 * i];
        const char *vs = lines[cnt == 1 ? 1 : 3 + 3 * i];
        const char *dh = lines[cnt == 1 ? 2 : 4 + 3 * i];
        char *e1; long long v; size_t dl = 0; int j;
        if (!uk_ks_app_package_ok(pkg)) return 3;
        for (j = 0; j < i; j++)
            if (!strcmp(pkgs[j], pkg)) return 3; /* 重复包名 */
        v = strtoll(vs, &e1, 10);
        if (e1 == vs || *e1 || v < 0 || v > 9999999999LL) return 3;
        if (strlen(dh) != 64 ||
            uk_hex_decode(dh, digests[i], 32, &dl) || dl != 32)
            return 3;
        snprintf(pkgs[i], 97, "%s", pkg);
        vers[i] = v;
    }
    *count = cnt;
    return 0;
}
/* phase19: 回报面多包串 pkg:ver,pkg:ver 与去重摘要 hex 串 */
static void uk_app_packages_str(int count, char pkgs[][97],
        long long vers[], char *out, size_t cap) {
    int i, n = 0;
    if (count <= 0) { snprintf(out, cap, "none"); return; }
    out[0] = 0;
    for (i = 0; i < count; i++) {
        int a = snprintf(out + n, cap - (size_t)n, "%s%s:%lld",
                         i ? "," : "", pkgs[i], vers[i]);
        if (a < 0) break;
        n += a;
        if ((size_t)n >= cap) break;
    }
}
static void uk_app_digests_str(int count, uint8_t digests[][32],
        char *out, size_t cap) {
    int i, j, k, n = 0, first = 1;
    if (count <= 0) { snprintf(out, cap, "none"); return; }
    out[0] = 0;
    for (i = 0; i < count; i++) {
        int dup = 0;
        for (j = 0; j < i; j++)
            if (!memcmp(digests[j], digests[i], 32)) dup = 1;
        if (dup) continue;
        if (!first && (size_t)n + 1 < cap) out[n++] = ',';
        first = 0;
        for (k = 0; k < 32 && (size_t)n + 2 < cap; k++)
            n += snprintf(out + n, cap - (size_t)n, "%02x",
                          digests[i][k]);
    }
}

/* phase4: auth token 绑定模型 (Gatekeeper 语义面)。require-auth 给
 * 密钥绑认证要求: validity=-1 每操作认证 (token 单次消费),
 * 0 窗口为零 (签发即过期), >0 秒窗口。auth-issue 签发 token
 * sidecar (issued_at + MAC 绑定 alias), sign/attest/sign-as/
 * attest-as 过门才执行, 无/过期/篡改 token rc3 响亮拒;
 * auth-revoke 真删 token, auth-clear 真删要求+token。
 * 非真 Gatekeeper/KeyMint TA, 不伪造硬件认证。 */
/* phase6: auth token 绑定 secure user ID + 认证类型 (KeyMint
 * Tag::USER_SECURE_ID / AUTHENTICATOR_TYPE 语义面)。require-auth
 * 形 per-use|秒[+sid<N>][+password|fingerprint|face|any],
 * auth-issue 形 [challenge_hex|none][+sid<N>][+类型]; token v3 与
 * authreq v2 头带 sid/type 且 MAC 全绑定, 旧形可读视为 sid=0/
 * type=any。门: 要求 sid 非零须 token sid 逐字等, 要求类型非 any
 * 须 token 类型等, 不符 rc3 auth_sid_mismatch/auth_type_mismatch
 * 且不消费。非真 Gatekeeper/Biometric HAL, sid/type 为模型登记值,
 * 不伪造硬件认证。 */
/* phase7: 认证类型强弱序 (BiometricManager AUTH_BIOMETRIC_STRONG/
 * WEAK 与 device credential 语义面)。要求形可为类别 strong/weak
 * 或具体 fingerprint-strong 等; token 形须为具体认证器
 * (fingerprint/face 及其 -weak/-strong, password, any), 类别
 * strong/weak 不是认证器、签发面响亮拒。序: strong 生物满足
 * weak/具体-weak 要求; weak/未标强度生物不满足 strong (未标
 * 强度不能证明 strong); password 为设备凭据, 不满足生物要求,
 * 生物亦不满足 password 要求。非真 Biometric HAL 强度分级,
 * 强度为模型登记值, 不伪造硬件认证。 */
static int uk_ks_auth_type_ok(const char *t) {
    return t && (!strcmp(t, "any") || !strcmp(t, "password") ||
                 !strcmp(t, "fingerprint") || !strcmp(t, "face") ||
                 !strcmp(t, "strong") || !strcmp(t, "weak") ||
                 !strcmp(t, "fingerprint-strong") ||
                 !strcmp(t, "fingerprint-weak") ||
                 !strcmp(t, "face-strong") ||
                 !strcmp(t, "face-weak"));
}
static int uk_ks_auth_type_concrete(const char *t) {
    return uk_ks_auth_type_ok(t) && strcmp(t, "strong") &&
           strcmp(t, "weak");
}
static int uk_ks_auth_type_satisfies(const char *req, const char *tok) {
    if (!strcmp(req, "any")) return 1;
    if (!strcmp(tok, "any")) return 0;
    if (!strcmp(req, "password")) return !strcmp(tok, "password");
    if (!strcmp(tok, "password")) return 0;
    if (!strcmp(req, "strong"))
        return !strcmp(tok, "fingerprint-strong") ||
               !strcmp(tok, "face-strong");
    if (!strcmp(req, "weak")) return 1;  /* 余下皆生物 token */
    if (!strcmp(req, "fingerprint"))
        return !strncmp(tok, "fingerprint", 11);
    if (!strcmp(req, "face")) return !strncmp(tok, "face", 4);
    if (!strcmp(req, "fingerprint-strong"))
        return !strcmp(tok, "fingerprint-strong");
    if (!strcmp(req, "face-strong")) return !strcmp(tok, "face-strong");
    if (!strcmp(req, "fingerprint-weak"))
        return !strncmp(tok, "fingerprint", 11);
    if (!strcmp(req, "face-weak")) return !strncmp(tok, "face", 4);
    return 0;
}
/* phase13: 认证要求类型 -> userAuthType [504] 位
 * (HardwareAuthenticatorType: PASSWORD=1<<0 /
 * FINGERPRINT=1<<1 / ANY=0xFFFFFFFF)。模型 any 认密码与生物
 * 两面, 编码 1|2=3 不用 ANY 全位 (不宣称未来认证器类型);
 * fingerprint/face/strong/weak 族在本模型皆生物面, 编码
 * FINGERPRINT 位 (KeyMint 无 face/强度位, 强弱区分不入
 * [504], 证书面粗于门面如实登记)。 */
static uint32_t uk_ks_auth_type_bits(const char *t) {
    if (!strcmp(t, "password")) return 1;
    if (!strcmp(t, "any")) return 3;
    return 2;
}
/* 解析 '+' 后缀段 (可变串, 段间 '+'); sid/type 回填缺省 0/any;
 * issue_mode=1 时类型须为具体认证器 (类别 strong/weak 拒) */
static int uk_ks_parse_auth_suffix(char *suf, long long *sid,
                                   char *type, size_t tcap,
                                   int issue_mode) {
    char *seg, *save = NULL; int seen_type = 0;
    *sid = 0;
    if (snprintf(type, tcap, "any") >= (int)tcap) return -1;
    if (!suf) return 0;
    if (!*suf || suf[0] == '+' || suf[strlen(suf) - 1] == '+' ||
        strstr(suf, "++")) return -1;   /* 空段响亮拒 */
    for (seg = strtok_r(suf, "+", &save); seg;
         seg = strtok_r(NULL, "+", &save)) {
        if (!strncmp(seg, "sid", 3)) {
            char *end = NULL; long long v;
            if (*sid != 0 || !seg[3] || strlen(seg + 3) > 18) return -1;
            v = strtoll(seg + 3, &end, 10);
            if (!end || *end || v <= 0) return -1;
            *sid = v;
        } else if (issue_mode ? uk_ks_auth_type_concrete(seg)
                              : uk_ks_auth_type_ok(seg)) {
            if (seen_type) return -1;   /* 类型重复 (含 any 后再给) */
            seen_type = 1;
            if (snprintf(type, tcap, "%s", seg) >= (int)tcap) return -1;
        } else return -1;
    }
    return 0;
}
static int uk_ks_authreq_write(const char *path, const char *alias,
                               long long val, long long sid,
                               const char *type) {
    uint8_t master[32], mac[32]; char head[128], msg[256];
    int fd, hl, ml;
    hl = snprintf(head, sizeof(head), "%lld %lld %s\n", val, sid, type);
    ml = snprintf(msg, sizeof(msg), "authreq:%s:%lld:%lld:%s",
                  alias, val, sid, type);
    if (hl < 0 || ml < 0 || (size_t)ml >= sizeof(msg)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    if (write(fd, head, (size_t)hl) != hl || write(fd, mac, 32) != 32 ||
        close(fd) != 0) { unlink(path); return -1; }
    return 0;
}
static int uk_ks_authreq_read(const char *path, const char *alias,
                              long long *val, long long *sid,
                              char *type, size_t tcap) {
    uint8_t master[32], mac[32], buf[256]; char msg[256], *end;
    int fd, ml; ssize_t n; long long v, sv = 0;
    *sid = 0;
    if (snprintf(type, tcap, "any") >= (int)tcap) return 3;
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : -1;
    n = read(fd, buf, sizeof(buf) - 1); close(fd);
    if (n < 34) return 3;
    buf[n] = 0;
    v = strtoll((const char *)buf, &end, 10);
    if (end == (const char *)buf) return 3;
    if (*end == '\n') {                /* phase4/5 旧形 */
        if ((size_t)(end + 1 - (const char *)buf) + 32 != (size_t)n)
            return 3;
        ml = snprintf(msg, sizeof(msg), "authreq:%s:%lld", alias, v);
    } else if (*end == ' ') {
        char *sp2, *nl;
        sv = strtoll(end + 1, &sp2, 10);
        if (sp2 == end + 1 || *sp2 != ' ' || sv < 0) return 3;
        nl = strchr(sp2 + 1, '\n');
        if (!nl || nl == sp2 + 1 ||
            (size_t)(nl - sp2 - 1) >= tcap ||
            (size_t)(nl + 1 - (const char *)buf) + 32 != (size_t)n)
            return 3;
        memcpy(type, sp2 + 1, (size_t)(nl - sp2 - 1));
        type[nl - sp2 - 1] = 0;
        if (!uk_ks_auth_type_ok(type)) return 3;
        ml = snprintf(msg, sizeof(msg), "authreq:%s:%lld:%lld:%s",
                      alias, v, sv, type);
        end = nl;
    } else return 3;
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, end + 1, 32)) return 3;
    *val = v; *sid = sv;
    return 0;
}
/* phase5: auth token 绑定 operation challenge (KeyMint 语义面)。
 * token v2 头 "%lld %s\n" (issued + challenge_hex 或 "-" 未绑定),
 * MAC 绑定 alias/issued/challenge; phase4 旧形 "%lld\n" 仍可读
 * (视为未绑定)。每操作认证 (validity=-1) 经 operation finish 时
 * token 必须绑定当前 operation challenge; 绑定 token 用于直签/
 * 异 challenge 一律 auth_challenge_mismatch 响亮拒且不消费。 */
static int uk_ks_hex_ok(const char *s, size_t maxlen) {
    size_t i, n = s ? strlen(s) : 0;
    if (n == 0 || n % 2 || n > maxlen) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) return 0;
    }
    return 1;
}
static int uk_ks_token_write(const char *path, const char *alias,
                             long long issued, const char *challenge,
                             long long sid, const char *type) {
    uint8_t master[32], mac[32]; char head[256], msg[448];
    int fd, hl, ml;
    const char *chal = challenge ? challenge : "-";
    hl = snprintf(head, sizeof(head), "%lld %s %lld %s\n",
                  issued, chal, sid, type);
    ml = snprintf(msg, sizeof(msg), "authtoken:%s:%lld:%s:%lld:%s",
                  alias, issued, chal, sid, type);
    if (hl < 0 || ml < 0 || (size_t)ml >= sizeof(msg)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    if (write(fd, head, (size_t)hl) != hl || write(fd, mac, 32) != 32 ||
        close(fd) != 0) { unlink(path); return -1; }
    return 0;
}
static int uk_ks_token_read(const char *path, const char *alias,
                            long long *issued, char *chal, size_t chalcap,
                            long long *sid, char *type, size_t tcap) {
    uint8_t master[32], mac[32], buf[320]; char msg[448], *end, *sp;
    int fd, ml; ssize_t n; long long v, sv = 0;
    *sid = 0;
    if (snprintf(type, tcap, "any") >= (int)tcap) return 3;
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : -1;
    n = read(fd, buf, sizeof(buf) - 1); close(fd);
    if (n < 34) return 3;
    buf[n] = 0;
    v = strtoll((const char *)buf, &end, 10);
    if (end == (const char *)buf) return 3;
    if (*end == '\n') {                /* phase4 旧形: 未绑定 */
        if ((size_t)(end + 1 - (const char *)buf) + 32 != (size_t)n)
            return 3;
        ml = snprintf(msg, sizeof(msg), "authtoken:%s:%lld", alias, v);
        if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
        uk_ks_master(master);
        uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
        if (memcmp(mac, end + 1, 32)) return 3;
        *issued = v;
        if (chalcap > 1) { chal[0] = '-'; chal[1] = 0; }
        return 0;
    }
    if (*end != ' ') return 3;
    sp = end + 1;
    end = strpbrk(sp, " \n");
    if (!end || end == sp || (size_t)(end - sp) >= chalcap) return 3;
    memcpy(chal, sp, (size_t)(end - sp)); chal[end - sp] = 0;
    if (strcmp(chal, "-") && !uk_ks_hex_ok(chal, 128)) return 3;
    if (*end == ' ') {                 /* v3: sid + type */
        char *sp2, *nl;
        sv = strtoll(end + 1, &sp2, 10);
        if (sp2 == end + 1 || *sp2 != ' ' || sv < 0) return 3;
        nl = strchr(sp2 + 1, '\n');
        if (!nl || nl == sp2 + 1 ||
            (size_t)(nl - sp2 - 1) >= tcap ||
            (size_t)(nl + 1 - (const char *)buf) + 32 != (size_t)n)
            return 3;
        memcpy(type, sp2 + 1, (size_t)(nl - sp2 - 1));
        type[nl - sp2 - 1] = 0;
        if (!uk_ks_auth_type_ok(type)) return 3;
        ml = snprintf(msg, sizeof(msg), "authtoken:%s:%lld:%s:%lld:%s",
                      alias, v, chal, sv, type);
        end = nl;
    } else {                           /* v2 旧形 */
        if ((size_t)(end + 1 - (const char *)buf) + 32 != (size_t)n)
            return 3;
        ml = snprintf(msg, sizeof(msg), "authtoken:%s:%lld:%s",
                      alias, v, chal);
    }
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    if (memcmp(mac, end + 1, 32)) return 3;
    *issued = v; *sid = sv;
    return 0;
}
/* 0=放行 (required/consumed 回填), 3=拒 (reason 回填);
 * expect_chal 非 NULL = operation finish 面 */
static int uk_ks_auth_gate_ex(const char *dir, const char *alias,
                              const char *expect_chal,
                              int *required, long long *validity,
                              int *consumed, const char **reason) {
    char rp[1024], tp[1024], chal[132], rtype[24], ttype[24];
    long long val = 0, issued = 0, rsid = 0, tsid = 0; int r;
    *required = 0; *validity = 0; *consumed = 0; *reason = "";
    if (uk_ks_side_path(rp, sizeof(rp), dir, alias, "authreq", NULL) ||
        uk_ks_side_path(tp, sizeof(tp), dir, alias, "authtoken", NULL))
        return 3;
    r = uk_ks_authreq_read(rp, alias, &val, &rsid, rtype, sizeof(rtype));
    if (r == 4) return 0;              /* 无认证要求 */
    if (r) { *reason = "auth_bad_requirement"; return 3; }
    *required = 1; *validity = val;
    r = uk_ks_token_read(tp, alias, &issued, chal, sizeof(chal),
                         &tsid, ttype, sizeof(ttype));
    if (r == 4) { *reason = "auth_required"; return 3; }
    if (r) { *reason = "auth_bad_token"; return 3; }
    if (val == 0) { *reason = "auth_expired"; return 3; }
    if (val > 0) {
        long long now = (long long)time(NULL);
        if (now < issued || now - issued >= val) {
            *reason = "auth_expired"; return 3;
        }
    }
    if (strcmp(chal, "-")) {           /* token 已绑定 challenge */
        if (!expect_chal || strcmp(chal, expect_chal)) {
            *reason = "auth_challenge_mismatch"; return 3;
        }
    } else if (expect_chal && val == -1) {
        *reason = "auth_challenge_required"; return 3;
    }
    if (rsid != 0 && tsid != rsid) {
        *reason = "auth_sid_mismatch"; return 3;
    }
    if (!uk_ks_auth_type_satisfies(rtype, ttype)) {
        *reason = "auth_type_mismatch"; return 3;
    }
    if (val == -1) { unlink(tp); *consumed = 1; }  /* 每操作认证单次消费 */
    return 0;
}
static int uk_ks_auth_gate(const char *dir, const char *alias,
                           int *required, long long *validity,
                           int *consumed, const char **reason) {
    return uk_ks_auth_gate_ex(dir, alias, NULL, required, validity,
                              consumed, reason);
}
/* phase5: KeyMint operation 句柄模型 (begin/update/finish/abort)。
 * operation sidecar: challenge_hex \n data_hex \n MAC, 0600;
 * update 累积数据 (单次 <=512B, 总 <=4096B), finish 过
 * lock+auth(challenge 绑定) 门后签名并真删句柄, abort 真删;
 * 门拒时句柄保留可重试。非真 IKeyMintOperation Binder 对象。
 * phase8: 多句柄并发。旧形无句柄 = alpha.operation (list 面
 * 名 default, MAC 形不变兼容 phase5-7 文件); 命名句柄
 * alpha.operation-<handle>, MAC 绑 handle 名防 sidecar 互换;
 * handle=default 保留给旧槽、命名面响亮拒; 每 alias 并发
 * 上限 UK_KS_OP_MAX (旧槽计入), 超限响亮拒不静默顶替。 */
#define UK_KS_OP_DATA_MAX 4096
#define UK_KS_OP_MAX 8
static int uk_ks_op_write(const char *path, const char *alias,
                          const char *handle, const char *challenge,
                          const char *data_hex, int excl) {
    static char msg[UK_KS_OP_DATA_MAX * 2 + 256];
    uint8_t master[32], mac[32]; int fd, ml;
    ml = handle ? snprintf(msg, sizeof(msg), "operation:%s:%s:%s:%s",
                           alias, handle, challenge, data_hex)
                : snprintf(msg, sizeof(msg), "operation:%s:%s:%s",
                           alias, challenge, data_hex);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return -1;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    fd = open(path, O_WRONLY | O_CREAT | (excl ? O_EXCL : O_TRUNC), 0600);
    if (fd < 0) return errno == EEXIST ? 4 : -1;
    if (write(fd, challenge, strlen(challenge)) !=
            (ssize_t)strlen(challenge) ||
        write(fd, "\n", 1) != 1 ||
        write(fd, data_hex, strlen(data_hex)) !=
            (ssize_t)strlen(data_hex) ||
        write(fd, "\n", 1) != 1 || write(fd, mac, 32) != 32 ||
        close(fd) != 0) { unlink(path); return -1; }
    return 0;
}
static int uk_ks_op_read(const char *path, const char *alias,
                         const char *handle, char *challenge,
                         size_t chalcap, char *data_hex,
                         size_t datacap) {
    static uint8_t buf[UK_KS_OP_DATA_MAX * 2 + 512];
    static char msg[UK_KS_OP_DATA_MAX * 2 + 256];
    uint8_t master[32], mac[32]; char *nl1, *nl2;
    int fd, ml; ssize_t n, got = 0;
    fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT ? 4 : -1;
    while (got < (ssize_t)sizeof(buf) - 1) {
        n = read(fd, buf + got, sizeof(buf) - 1 - (size_t)got);
        if (n < 0) { close(fd); return -1; }
        if (n == 0) break;
        got += n;
    }
    close(fd);
    if (got < 34) return 3;
    buf[got] = 0;
    nl1 = strchr((const char *)buf, '\n');
    if (!nl1) return 3;
    nl2 = strchr(nl1 + 1, '\n');
    if (!nl2 || (size_t)(nl2 + 1 - (const char *)buf) + 32 != (size_t)got)
        return 3;
    if ((size_t)(nl1 - (const char *)buf) >= chalcap ||
        (size_t)(nl2 - nl1 - 1) >= datacap) return 3;
    memcpy(challenge, buf, (size_t)(nl1 - (const char *)buf));
    challenge[nl1 - (const char *)buf] = 0;
    memcpy(data_hex, nl1 + 1, (size_t)(nl2 - nl1 - 1));
    data_hex[nl2 - nl1 - 1] = 0;
    if (!uk_ks_hex_ok(challenge, 128)) return 3;
    if (data_hex[0] && !uk_ks_hex_ok(data_hex, UK_KS_OP_DATA_MAX * 2))
        return 3;
    ml = handle ? snprintf(msg, sizeof(msg), "operation:%s:%s:%s:%s",
                           alias, handle, challenge, data_hex)
                : snprintf(msg, sizeof(msg), "operation:%s:%s:%s",
                           alias, challenge, data_hex);
    if (ml < 0 || (size_t)ml >= sizeof(msg)) return 3;
    uk_ks_master(master);
    uk_hmac_sha256(master, 32, (const uint8_t *)msg, (size_t)ml, mac);
    return memcmp(mac, nl2 + 1, 32) ? 3 : 0;
}
/* phase8 句柄名: alias 同字符集, default 保留旧槽 */
static int uk_ks_op_handle_ok(const char *h) {
    return uk_ks_alias_ok(h) && strcmp(h, "default") != 0;
}
/* 解析 arg 的 +handle 后缀 (原地截断 arg 主部); 无后缀
 * handle[0]=0 (旧槽); 坏形 (空/保留/非法/多 +) 回 -1 */
static int uk_ks_op_split_handle(char *arg, char *handle,
                                 size_t hcap) {
    char *plus = arg ? strchr(arg, '+') : NULL;
    handle[0] = 0;
    if (!plus) return 0;
    *plus++ = 0;
    if (strchr(plus, '+') || !uk_ks_op_handle_ok(plus) ||
        strlen(plus) >= hcap) return -1;
    snprintf(handle, hcap, "%s", plus);
    return 0;
}
static int uk_ks_op_path(char *out, size_t cap, const char *dir,
                         const char *alias, const char *handle) {
    return uk_ks_side_path(out, cap, dir, alias, "operation",
                           handle && handle[0] ? handle : NULL);
}
/* 数 alias 存活句柄 (旧槽 + 命名); names 非空时收集句柄名
 * (旧槽记 default) 至多 maxn 个, 回总数 */
static int uk_ks_op_scan(const char *dir, const char *alias,
                         char (*names)[UK_KS_ALIAS_MAX + 1], int maxn) {
    DIR *dp = opendir(dir); struct dirent *e; int cnt = 0;
    size_t alen = strlen(alias);
    if (!dp) return 0;
    while ((e = readdir(dp)) != NULL) {
        const char *suf;
        if (strncmp(e->d_name, alias, alen) ||
            e->d_name[alen] != '.') continue;
        suf = e->d_name + alen + 1;
        if (!strcmp(suf, "operation")) {
            if (names && cnt < maxn)
                snprintf(names[cnt], UK_KS_ALIAS_MAX + 1, "default");
            cnt++;
        } else if (!strncmp(suf, "operation-", 10) &&
                   uk_ks_op_handle_ok(suf + 10)) {
            if (names && cnt < maxn)
                snprintf(names[cnt], UK_KS_ALIAS_MAX + 1, "%s",
                         suf + 10);
            cnt++;
        }
    }
    closedir(dp);
    return cnt;
}
static void uk_ks_new_challenge(const char *alias, char out[33]) {
    uint8_t b[16]; int fd, i; ssize_t got = 0;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        while (got < 16) {
            ssize_t n = read(fd, b + got, (size_t)(16 - got));
            if (n <= 0) break;
            got += n;
        }
        close(fd);
    }
    if (got != 16) {                   /* 熵源缺失回落, 如实登记边界 */
        char seed[128]; uint8_t h[32];
        snprintf(seed, sizeof(seed), "op-challenge:%s:%lld:%ld",
                 alias, (long long)time(NULL), (long)getpid());
        uk_sha256_once((const uint8_t *)seed, strlen(seed), h);
        memcpy(b, h, 16);
    }
    for (i = 0; i < 16; i++)
        snprintf(out + 2 * i, 3, "%02x", b[i]);
}
static int uk_ks_clean_sidecars(const char *dir, const char *alias) {
    DIR *dp = opendir(dir); struct dirent *e; int cnt = 0;
    size_t alen = strlen(alias);
    if (!dp) return 0;
    while ((e = readdir(dp)) != NULL) {
        if (!strncmp(e->d_name, alias, alen) &&
            e->d_name[alen] == '.' &&
            strcmp(e->d_name + alen, ".ukkb")) {
            char p[1024];
            if (snprintf(p, sizeof(p), "%s/%s", dir, e->d_name) <
                (int)sizeof(p) && unlink(p) == 0) cnt++;
        }
    }
    closedir(dp);
    return cnt;
}
static int uk_identity_keystore_cli(const char *dir, const char *op,
                                    const char *alias,
                                    const char *arg) {
    char path[1024];
    if (!dir || !op) return 2;
    if (!strcmp(op, "list")) {
        DIR *dp = opendir(dir); struct dirent *e; int cnt = 0;
        if (!dp) { printf("identity_keystore=FAIL reason=no_dir\n");
                   return 4; }
        while ((e = readdir(dp)) != NULL) {
            size_t ln = strlen(e->d_name);
            if (ln > 5 && !strcmp(e->d_name + ln - 5, ".ukkb")) {
                printf("alias=%.*s\n", (int)(ln - 5), e->d_name); cnt++;
            }
        }
        closedir(dp);
        printf("identity_keystore=OK op=list count=%d "
               "security_level=software(0) test_root=1\n", cnt);
        return 0;
    }
    if (!uk_ks_alias_ok(alias)) {
        fprintf(stderr, "ukernel: --identity-keystore alias 须为 "
                        "[A-Za-z0-9._-]{1,64}\n");
        return 2;
    }
    if (uk_ks_path(path, sizeof(path), dir, alias)) return 2;
    if (!strcmp(op, "grant") || !strcmp(op, "revoke") ||
        !strcmp(op, "grants") || !strcmp(op, "lock") ||
        !strcmp(op, "unlock") || !strcmp(op, "require-auth") ||
        !strcmp(op, "auth-clear") || !strcmp(op, "auth-issue") ||
        !strcmp(op, "auth-revoke") || !strcmp(op, "op-begin") ||
        !strcmp(op, "op-update") || !strcmp(op, "op-abort") ||
        !strcmp(op, "op-list")) {
        char sp[1024]; int r;
        if (!strcmp(op, "grants")) {
            DIR *dp = opendir(dir); struct dirent *e; int cnt = 0;
            size_t alen = strlen(alias);
            if (!dp) return 4;
            while ((e = readdir(dp)) != NULL)
                if (!strncmp(e->d_name, alias, alen) &&
                    !strncmp(e->d_name + alen, ".grant-", 7)) {
                    printf("grantee=%s\n", e->d_name + alen + 7); cnt++;
                }
            closedir(dp);
            printf("identity_keystore=OK op=grants alias=%s count=%d\n",
                   alias, cnt);
            return 0;
        }
        if (!strcmp(op, "grant") || !strcmp(op, "revoke")) {
            if (!uk_ks_alias_ok(arg)) return 2;
            if (uk_ks_side_path(sp, sizeof(sp), dir, alias, "grant", arg))
                return 2;
            if (!strcmp(op, "grant")) {
                if (access(path, F_OK) != 0) {
                    printf("identity_keystore=FAIL op=grant "
                           "reason=not_found alias=%s\n", alias);
                    return 4;
                }
                r = uk_ks_side_write(sp, alias, "grant", arg);
                if (r == 4) { printf("identity_keystore=FAIL op=grant "
                                      "reason=exists alias=%s grantee=%s\n",
                                      alias, arg); return 4; }
                if (r) return 1;
                printf("identity_keystore=OK op=grant alias=%s "
                       "grantee=%s domain=grant\n", alias, arg);
                return 0;
            }
            if (unlink(sp) != 0) {
                printf("identity_keystore=FAIL op=revoke reason=%s "
                       "alias=%s grantee=%s\n",
                       errno == ENOENT ? "not_found" : "io", alias, arg);
                return errno == ENOENT ? 4 : 1;
            }
            printf("identity_keystore=OK op=revoke alias=%s grantee=%s "
                   "deleted=1\n", alias, arg);
            return 0;
        }
        if (!strcmp(op, "require-auth") || !strcmp(op, "auth-clear") ||
            !strcmp(op, "auth-issue") || !strcmp(op, "auth-revoke")) {
            char tp[1024]; long long val;
            if (uk_ks_side_path(sp, sizeof(sp), dir, alias, "authreq",
                                NULL) ||
                uk_ks_side_path(tp, sizeof(tp), dir, alias, "authtoken",
                                NULL)) return 2;
            if (!strcmp(op, "require-auth")) {
                char *end = NULL, buf[256], *plus;
                long long sid = 0; char type[24];
                if (access(path, F_OK) != 0) return 4;
                /* 主解析不传 '-' 开头参数, 每操作认证用 per-use 形;
                 * phase6 后缀 +sid<N> +password|fingerprint|face|any */
                if (!arg) arg = "per-use";
                if (strlen(arg) >= sizeof(buf)) return 2;
                snprintf(buf, sizeof(buf), "%s", arg);
                plus = strchr(buf, '+');
                if (plus) *plus++ = 0;
                if (uk_ks_parse_auth_suffix(plus, &sid, type,
                                            sizeof(type), 0)) return 2;
                if (!strcmp(buf, "per-use")) val = -1;
                else {
                    val = strtoll(buf, &end, 10);
                    if (!end || *end || val < 0 || val > 86400) return 2;
                }
                if (uk_ks_authreq_write(sp, alias, val, sid, type))
                    return 1;
                printf("identity_keystore=OK op=require-auth alias=%s "
                       "auth_required=1 validity=%lld auth_sid=%lld "
                       "auth_type=%s model=gatekeeper-state\n",
                       alias, val, sid, type);
                return 0;
            }
            if (!strcmp(op, "auth-issue")) {
                char buf[256], *plus, type[24], rtype[24];
                const char *chal = NULL;
                long long sid = 0, rsid = 0;
                if (access(path, F_OK) != 0) return 4;
                /* phase6 形 [challenge_hex|none][+sid<N>][+类型] */
                if (arg) {
                    if (strlen(arg) >= sizeof(buf)) return 2;
                    snprintf(buf, sizeof(buf), "%s", arg);
                    plus = strchr(buf, '+');
                    if (plus) *plus++ = 0;
                    if (uk_ks_parse_auth_suffix(plus, &sid, type,
                                                sizeof(type), 1)) return 2;
                    if (strcmp(buf, "none")) {
                        if (!uk_ks_hex_ok(buf, 128)) return 2;
                        chal = buf;
                    }
                } else snprintf(type, sizeof(type), "any");
                if (uk_ks_authreq_read(sp, alias, &val, &rsid, rtype,
                                       sizeof(rtype))) {
                    printf("identity_keystore=FAIL op=auth-issue "
                           "reason=no_auth_requirement alias=%s\n", alias);
                    return 4;
                }
                if (uk_ks_token_write(tp, alias,
                                      (long long)time(NULL), chal,
                                      sid, type))
                    return 1;
                printf("identity_keystore=OK op=auth-issue alias=%s "
                       "validity=%lld challenge_bound=%d auth_sid=%lld "
                       "auth_type=%s model=gatekeeper-state\n",
                       alias, val, chal ? 1 : 0, sid, type);
                if (chal) printf("challenge_hex=%s\n", chal);
                return 0;
            }
            if (!strcmp(op, "auth-revoke")) {
                if (unlink(tp) != 0) {
                    printf("identity_keystore=FAIL op=auth-revoke "
                           "reason=%s alias=%s\n",
                           errno == ENOENT ? "no_token" : "io", alias);
                    return errno == ENOENT ? 4 : 1;
                }
                printf("identity_keystore=OK op=auth-revoke alias=%s "
                       "deleted=1\n", alias);
                return 0;
            }
            /* auth-clear */
            if (unlink(sp) != 0) {
                printf("identity_keystore=FAIL op=auth-clear reason=%s "
                       "alias=%s\n",
                       errno == ENOENT ? "no_auth_requirement" : "io",
                       alias);
                return errno == ENOENT ? 4 : 1;
            }
            unlink(tp);
            printf("identity_keystore=OK op=auth-clear alias=%s "
                   "auth_required=0 deleted=1\n", alias);
            return 0;
        }
        if (!strcmp(op, "op-begin") || !strcmp(op, "op-update") ||
            !strcmp(op, "op-abort") || !strcmp(op, "op-list")) {
            static char chal[132], data[UK_KS_OP_DATA_MAX * 2 + 1];
            char buf[1200], handle[UK_KS_ALIAS_MAX + 1];
            const char *hname;
            int r;
            if (!strcmp(op, "op-list")) {
                static char names[64][UK_KS_ALIAS_MAX + 1];
                int cnt, i, j;
                if (arg) return 2;
                if (access(path, F_OK) != 0) return 4;
                cnt = uk_ks_op_scan(dir, alias, names, 64);
                for (i = 0; i < cnt && i < 64; i++)
                    for (j = i + 1; j < cnt && j < 64; j++)
                        if (strcmp(names[i], names[j]) > 0) {
                            char tmp[UK_KS_ALIAS_MAX + 1];
                            snprintf(tmp, sizeof(tmp), "%s", names[i]);
                            snprintf(names[i], sizeof(names[i]), "%s",
                                     names[j]);
                            snprintf(names[j], sizeof(names[j]), "%s",
                                     tmp);
                        }
                for (i = 0; i < cnt && i < 64; i++)
                    printf("handle=%s\n", names[i]);
                printf("identity_keystore=OK op=op-list alias=%s "
                       "count=%d model=keymint-operation\n",
                       alias, cnt);
                return 0;
            }
            /* phase8 形: 主部[+handle]; abort 主部须空 */
            handle[0] = 0; buf[0] = 0;
            if (arg) {
                if (strlen(arg) >= sizeof(buf)) return 2;
                snprintf(buf, sizeof(buf), "%s", arg);
                if (uk_ks_op_split_handle(buf, handle,
                                          sizeof(handle))) return 2;
            }
            hname = handle[0] ? handle : "default";
            if (uk_ks_op_path(sp, sizeof(sp), dir, alias, handle))
                return 2;
            if (!strcmp(op, "op-abort")) {
                if (buf[0]) return 2;
                if (unlink(sp) != 0) {
                    printf("identity_keystore=FAIL op=op-abort "
                           "reason=%s alias=%s handle=%s\n",
                           errno == ENOENT ? "no_operation" : "io",
                           alias, hname);
                    return errno == ENOENT ? 4 : 1;
                }
                printf("identity_keystore=OK op=op-abort alias=%s "
                       "handle=%s deleted=1 "
                       "model=keymint-operation\n", alias, hname);
                return 0;
            }
            if (!strcmp(op, "op-begin")) {
                char gen[33];
                const char *chalarg = buf;
                if (buf[0] && strcmp(buf, "auto") &&
                    !uk_ks_hex_ok(buf, 128)) return 2;
                if (access(path, F_OK) != 0) return 4;
                /* phase12: operation 为 sign 用途, attest-only
                 * 钥不建句柄 */
                { int pmask = UK_PURPOSE_BOTH;
                  const char *preason = "";
                  if (uk_ks_purpose_gate(dir, alias,
                                         UK_PURPOSE_SIGN,
                                         &pmask, &preason)) {
                      printf("identity_keystore=FAIL op=op-begin "
                             "reason=%s alias=%s handle=%s "
                             "purpose=%s\n",
                             preason, alias, hname,
                             uk_ks_purpose_name(pmask));
                      return 3;
                  } }
                /* phase15: 新操作发起过 origination 界 (旧形
                 * 无界放行, 消费窗不拦 begin, phase10 口径) */
                { long long oend = -1; const char *oreason = "";
                  if (uk_ks_origin_gate(dir, alias, &oend,
                                        &oreason)) {
                      printf("identity_keystore=FAIL op=op-begin "
                             "reason=%s alias=%s handle=%s "
                             "origination_end=%lld\n",
                             oreason, alias, hname, oend);
                      return 3;
                  } }
                if (access(sp, F_OK) != 0 &&
                    uk_ks_op_scan(dir, alias, NULL, 0) >=
                        UK_KS_OP_MAX) {
                    printf("identity_keystore=FAIL op=op-begin "
                           "reason=operation_limit alias=%s "
                           "handle=%s limit=%d\n",
                           alias, hname, UK_KS_OP_MAX);
                    return 4;
                }
                if (!buf[0] || !strcmp(buf, "auto")) {
                    uk_ks_new_challenge(alias, gen); chalarg = gen;
                }
                r = uk_ks_op_write(sp, alias,
                                   handle[0] ? handle : NULL,
                                   chalarg, "", 1);
                if (r == 4) { printf("identity_keystore=FAIL "
                                      "op=op-begin reason=exists "
                                      "alias=%s handle=%s\n",
                                      alias, hname); return 4; }
                if (r) return 1;
                printf("identity_keystore=OK op=op-begin alias=%s "
                       "handle=%s operation=%d purpose=sign "
                       "model=keymint-operation\n", alias, hname,
                       uk_ks_op_scan(dir, alias, NULL, 0));
                printf("challenge_hex=%s\n", chalarg);
                return 0;
            }
            /* op-update */
            if (!buf[0] || !uk_ks_hex_ok(buf, 1024)) return 2;
            r = uk_ks_op_read(sp, alias, handle[0] ? handle : NULL,
                              chal, sizeof(chal), data, sizeof(data));
            if (r) { printf("identity_keystore=FAIL op=op-update "
                             "reason=%s alias=%s handle=%s\n",
                             r == 4 ? "no_operation" : "bad_operation",
                             alias, hname); return r; }
            if (strlen(data) + strlen(buf) >
                (size_t)UK_KS_OP_DATA_MAX * 2) {
                printf("identity_keystore=FAIL op=op-update "
                       "reason=data_too_large alias=%s handle=%s\n",
                       alias, hname);
                return 2;
            }
            strcat(data, buf);
            if (uk_ks_op_write(sp, alias, handle[0] ? handle : NULL,
                               chal, data, 0)) return 1;
            printf("identity_keystore=OK op=op-update alias=%s "
                   "handle=%s data_len=%zu "
                   "model=keymint-operation\n",
                   alias, hname, strlen(data) / 2);
            return 0;
        }
        if (uk_ks_side_path(sp, sizeof(sp), dir, alias, "lock", NULL))
            return 2;
        if (!strcmp(op, "lock")) {
            if (access(path, F_OK) != 0) return 4;
            r = uk_ks_side_write(sp, alias, "lock", NULL);
            if (r == 4) { printf("identity_keystore=FAIL op=lock "
                                  "reason=already_locked alias=%s\n",
                                  alias); return 4; }
            if (r) return 1;
            printf("identity_keystore=OK op=lock alias=%s locked=1 "
                   "model=super-encryption-state\n", alias);
            return 0;
        }
        if (unlink(sp) != 0) {
            printf("identity_keystore=FAIL op=unlock reason=%s alias=%s\n",
                   errno == ENOENT ? "not_locked" : "io", alias);
            return errno == ENOENT ? 4 : 1;
        }
        printf("identity_keystore=OK op=unlock alias=%s locked=0 "
               "deleted=1\n", alias);
        return 0;
    }
    if (!strcmp(op, "generate")) {
        uint32_t version = 100; long long uses = -1;
        long long vstart = -1, vend = -1;
        int purpose = 0;               /* phase12: 0=未给双用途 */
        long long origin_end = -1;     /* phase15: origination 界 */
        char app_pkgs[UK_APP_MAX][97]; long long app_vers[UK_APP_MAX];
        char app_dhexs[UK_APP_MAX][65]; int app_count = 0;
        /* phase16/19: 应用身份绑定 (多包) */
        long long created_ms = -1;     /* phase14: 建钥时刻 */
        uk_bn d, qx, qy; char label[16 + UK_KS_ALIAS_MAX]; int r;
        /* phase9/10/12 形 VERSION[+uses<N>][+valid<START>-<END>]
         * [+purposesign|purposeattest|purposeboth]: 后缀任意序各
         * 至多一次, 严格解析, 坏形 rc2 不建 blob */
        if (arg && strchr(arg, '+')) {
            char buf[2048], *plus, *end, *seg, *save = NULL;
            long long v;
            if (strlen(arg) >= sizeof(buf)) return 2;
            snprintf(buf, sizeof(buf), "%s", arg);
            plus = strchr(buf, '+'); *plus++ = 0;
            v = strtoll(buf, &end, 10);
            if (!buf[0] || !end || *end || v < 0 || v > 100000)
                return 2;
            version = (uint32_t)v;
            if (!*plus || plus[0] == '+' ||
                plus[strlen(plus) - 1] == '+' || strstr(plus, "++"))
                return 2;       /* 空段响亮拒 */
            for (seg = strtok_r(plus, "+", &save); seg;
                 seg = strtok_r(NULL, "+", &save)) {
                if (!strncmp(seg, "uses", 4)) {
                    if (uses > 0 || !seg[4]) return 2;
                    uses = strtoll(seg + 4, &end, 10);
                    if (!end || *end || uses < 1 ||
                        uses > UK_KS_USAGE_MAX) return 2;
                } else if (!strncmp(seg, "valid", 5)) {
                    char *dash = strchr(seg + 5, '-');
                    if (vstart >= 0 || !dash || dash == seg + 5 ||
                        !dash[1] || strchr(dash + 1, '-')) return 2;
                    *dash = 0;
                    vstart = strtoll(seg + 5, &end, 10);
                    if (!end || *end || vstart < 0 ||
                        vstart > UK_KS_VALIDITY_MAX) return 2;
                    vend = strtoll(dash + 1, &end, 10);
                    if (!end || *end || vend < 0 ||
                        vend > UK_KS_VALIDITY_MAX) return 2;
                    if (!vstart && !vend) return 2;
                    if (vstart && vend && vstart >= vend) return 2;
                } else if (!strncmp(seg, "origin", 6)) {
                    if (origin_end >= 0 || !seg[6]) return 2;
                    origin_end = strtoll(seg + 6, &end, 10);
                    if (!end || *end || origin_end < 1 ||
                        origin_end > UK_KS_VALIDITY_MAX) return 2;
                } else if (!strncmp(seg, "app", 3)) {
                    /* phase16/19: app<package>:<version>:<digest64>
                     * 可重复至多 UK_APP_MAX 包, 包名不得重复 */
                    char *c1, *c2; uint8_t db[32]; size_t dl = 0;
                    long long av; int ai2;
                    if (app_count >= UK_APP_MAX) return 2;
                    c1 = strchr(seg + 3, ':');
                    if (!c1 || c1 == seg + 3) return 2;
                    c2 = strchr(c1 + 1, ':');
                    if (!c2 || c2 == c1 + 1 || !c2[1] ||
                        strchr(c2 + 1, ':')) return 2;
                    *c1 = 0; *c2 = 0;
                    if (!uk_ks_app_package_ok(seg + 3)) return 2;
                    for (ai2 = 0; ai2 < app_count; ai2++)
                        if (!strcmp(app_pkgs[ai2], seg + 3))
                            return 2; /* 重复包名响亮拒 */
                    av = strtoll(c1 + 1, &end, 10);
                    if (!end || *end || av < 0 ||
                        av > 9999999999LL) return 2;
                    if (strlen(c2 + 1) != 64 ||
                        uk_hex_decode(c2 + 1, db, 32, &dl) || dl != 32)
                        return 2;
                    snprintf(app_pkgs[app_count], 97, "%s", seg + 3);
                    app_vers[app_count] = av;
                    snprintf(app_dhexs[app_count], 65, "%s", c2 + 1);
                    app_count++;
                } else if (!strncmp(seg, "purpose", 7)) {
                    if (purpose) return 2;
                    if (!strcmp(seg + 7, "sign"))
                        purpose = UK_PURPOSE_SIGN;
                    else if (!strcmp(seg + 7, "attest"))
                        purpose = UK_PURPOSE_ATTEST;
                    else if (!strcmp(seg + 7, "both"))
                        purpose = UK_PURPOSE_BOTH;
                    else return 2;
                } else return 2;
            }
        } else if (arg) {
            version = (uint32_t)strtoul(arg, NULL, 10);
        }
        /* phase15: origination 界须在消费窗内 (起点后/终点前含界) */
        if (origin_end > 0 && vstart > 0 && origin_end <= vstart)
            return 2;
        if (origin_end > 0 && vend > 0 && origin_end > vend)
            return 2;
        if (!uk_attest_version_ok(version) || version == 0) return 2;
        mkdir(dir, 0700);
        snprintf(label, sizeof(label), "keystore:%s", alias);
        uk_attest_test_key(label, &d, &qx, &qy);
        r = uk_ks_write_blob(path, alias, version, &d, &qx, &qy);
        if (r == 4) { printf("identity_keystore=FAIL op=generate "
                              "reason=exists alias=%s\n", alias); return 4; }
        if (r) { printf("identity_keystore=FAIL op=generate\n"); return 1; }
        if (uses > 0) {
            char up[1024];
            if (uk_ks_side_path(up, sizeof(up), dir, alias, "usage",
                                NULL) ||
                uk_ks_usage_write(up, alias, 0, uses, 1)) {
                unlink(path);   /* 限额面建不成不留半成品密钥 */
                printf("identity_keystore=FAIL op=generate "
                       "reason=usage_sidecar alias=%s\n", alias);
                return 1;
            }
        }
        if (vstart >= 0) {
            char vp[1024], up[1024];
            if (uk_ks_side_path(vp, sizeof(vp), dir, alias,
                                "validity", NULL) ||
                uk_ks_validity_write(vp, alias, vstart, vend, 1)) {
                unlink(path);   /* 窗口面建不成不留半成品密钥 */
                if (uses > 0 &&
                    !uk_ks_side_path(up, sizeof(up), dir, alias,
                                     "usage", NULL))
                    unlink(up);
                printf("identity_keystore=FAIL op=generate "
                       "reason=validity_sidecar alias=%s\n", alias);
                return 1;
            }
        }
        if (purpose) {
            char pp[1024], xp[1024];
            if (uk_ks_side_path(pp, sizeof(pp), dir, alias, "purpose",
                                NULL) ||
                uk_ks_purpose_write(pp, alias, purpose)) {
                unlink(path);   /* 用途面建不成不留半成品密钥 */
                if (uses > 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "usage", NULL))
                    unlink(xp);
                if (vstart >= 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "validity", NULL))
                    unlink(xp);
                printf("identity_keystore=FAIL op=generate "
                       "reason=purpose_sidecar alias=%s\n", alias);
                return 1;
            }
        }
        if (origin_end > 0) {
            char op2[1024], xp[1024];
            if (uk_ks_side_path(op2, sizeof(op2), dir, alias,
                                "origin", NULL) ||
                uk_ks_origin_write(op2, alias, origin_end)) {
                unlink(path);
                if (uses > 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "usage", NULL))
                    unlink(xp);
                if (vstart >= 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "validity", NULL))
                    unlink(xp);
                if (purpose &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "purpose", NULL))
                    unlink(xp);
                printf("identity_keystore=FAIL op=generate "
                       "reason=origin_sidecar alias=%s\n", alias);
                return 1;
            }
        }
        if (app_count > 0) {
            char ap2[1024], xp[1024];
            if (uk_ks_side_path(ap2, sizeof(ap2), dir, alias,
                                "appid", NULL) ||
                uk_ks_appid_write_multi(ap2, alias, app_count,
                                        app_pkgs, app_vers,
                                        app_dhexs)) {
                unlink(path);
                if (uses > 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "usage", NULL))
                    unlink(xp);
                if (vstart >= 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "validity", NULL))
                    unlink(xp);
                if (purpose &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "purpose", NULL))
                    unlink(xp);
                if (origin_end > 0 &&
                    !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                     "origin", NULL))
                    unlink(xp);
                printf("identity_keystore=FAIL op=generate "
                       "reason=appid_sidecar alias=%s\n", alias);
                return 1;
            }
        }
        /* phase14: 每把新钥记建钥时刻 sidecar, 建不成不留半成品 */
        created_ms = uk_ks_now_ms();
        { char cp[1024], xp[1024];
          if (created_ms < 1 ||
              uk_ks_side_path(cp, sizeof(cp), dir, alias, "created",
                              NULL) ||
              uk_ks_created_write(cp, alias, created_ms)) {
              unlink(path);
              if (uses > 0 &&
                  !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                   "usage", NULL))
                  unlink(xp);
              if (vstart >= 0 &&
                  !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                   "validity", NULL))
                  unlink(xp);
              if (purpose &&
                  !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                   "purpose", NULL))
                  unlink(xp);
              if (origin_end > 0 &&
                  !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                   "origin", NULL))
                  unlink(xp);
              if (app_count > 0 &&
                  !uk_ks_side_path(xp, sizeof(xp), dir, alias,
                                   "appid", NULL))
                  unlink(xp);
              printf("identity_keystore=FAIL op=generate "
                     "reason=created_sidecar alias=%s\n", alias);
              return 1;
          } }
        { char ub[32], vsb[32], veb[32], ob2[32], avb[32];
          char apsb[512], adsb[280]; uint8_t adigs[UK_APP_MAX][32];
          int ai3; size_t adl = 0;
          for (ai3 = 0; ai3 < app_count; ai3++)
              uk_hex_decode(app_dhexs[ai3], adigs[ai3], 32, &adl);
          uk_app_packages_str(app_count, app_pkgs, app_vers,
                              apsb, sizeof(apsb));
          uk_app_digests_str(app_count, adigs, adsb, sizeof(adsb));
          if (app_count > 0)
              snprintf(avb, sizeof(avb), "%lld", app_vers[0]);
          else snprintf(avb, sizeof(avb), "none");
          if (uses > 0) snprintf(ub, sizeof(ub), "%lld", uses);
          else snprintf(ub, sizeof(ub), "none");
          if (vstart >= 0) {
              snprintf(vsb, sizeof(vsb), "%lld", vstart);
              snprintf(veb, sizeof(veb), "%lld", vend);
          } else {
              snprintf(vsb, sizeof(vsb), "none");
              snprintf(veb, sizeof(veb), "none");
          }
          if (origin_end > 0)
              snprintf(ob2, sizeof(ob2), "%lld", origin_end);
          else snprintf(ob2, sizeof(ob2), "none");
          printf("identity_keystore=OK op=generate alias=%s "
                 "attestation_version=%u purpose=%s "
                 "security_level=software(0) "
                 "test_root=1 usage_limit=%s validity_start=%s "
                 "validity_end=%s origination_end=%s "
                 "creation_datetime_ms=%lld app_package=%s "
                 "app_version=%s app_signature_digest=%s "
                 "app_package_count=%d app_packages=%s "
                 "app_signature_digests=%s\n",
                 alias, version,
                 uk_ks_purpose_name(purpose ? purpose
                                            : UK_PURPOSE_BOTH),
                 ub, vsb, veb, ob2, created_ms,
                 app_count > 0 ? app_pkgs[0] : "none",
                 avb,
                 app_count > 0 ? app_dhexs[0] : "none",
                 app_count, apsb, adsb); }
        { uint8_t xb[32], yb[32];
          uk_bn_to_bytes(&qx, xb); uk_bn_to_bytes(&qy, yb);
          uk_hex_print("public_x_hex", xb, 32);
          uk_hex_print("public_y_hex", yb, 32); }
        return 0;
    }
    if (!strcmp(op, "delete")) {
        if (unlink(path) != 0) {
            printf("identity_keystore=FAIL op=delete reason=%s alias=%s\n",
                   errno == ENOENT ? "not_found" : "io", alias);
            return errno == ENOENT ? 4 : 1;
        }
        { int sc = uk_ks_clean_sidecars(dir, alias);
          printf("identity_keystore=OK op=delete alias=%s deleted=1 "
                 "sidecars_deleted=%d\n", alias, sc); }
        return 0;
    }
    {   uk_bn d, qx, qy; uint32_t version = 0; int r;
        long long ucount = -1, ulimit = -1; const char *ureason = "";
        long long kvstart = -1, kvend = -1; const char *vreason = "";
        /* phase13: attest 证书 auth 标签真值 (预检面读回填) */
        int kauthreq = 0; long long kauthval = 0;
        long long kcreated = -1;       /* phase14: [701] 真值 */
        char kapp_pkgs[UK_APP_MAX][97]; long long kapp_vers[UK_APP_MAX];
        uint8_t kapp_digs[UK_APP_MAX][32]; int kapp_count = 0;
        /* phase16/19: [709] 多包真值 */
        char ktype[24] = "any";
        r = uk_ks_read_blob(path, alias, &version, &d, &qx, &qy);
        if (r) { printf("identity_keystore=FAIL op=%s reason=%s alias=%s\n",
                        op, r == 4 ? "not_found" : "bad_blob", alias);
                 return r; }
        if (!strcmp(op, "info")) {
            uint8_t xb[32], yb[32];
            { char rp[1024], atype[24]; long long aval = 0, asid = 0;
              int areq = 0, oper = 0;
              snprintf(atype, sizeof(atype), "any");
              if (!uk_ks_side_path(rp, sizeof(rp), dir, alias,
                                   "authreq", NULL) &&
                  !uk_ks_authreq_read(rp, alias, &aval, &asid, atype,
                                      sizeof(atype)))
                  areq = 1;
              oper = uk_ks_op_scan(dir, alias, NULL, 0);
              { long long uc = -1, ul = -1; int ur;
                char ucb[32], ulb[32];
                ur = uk_ks_usage_read(dir, alias, &uc, &ul);
                if (ur == 0) {
                    snprintf(ucb, sizeof(ucb), "%lld", uc);
                    snprintf(ulb, sizeof(ulb), "%lld", ul);
                } else if (ur == 4) {
                    snprintf(ucb, sizeof(ucb), "none");
                    snprintf(ulb, sizeof(ulb), "none");
                } else {
                    snprintf(ucb, sizeof(ucb), "bad");
                    snprintf(ulb, sizeof(ulb), "bad");
                }
                { long long vs = -1, ve = -1; int vr;
                  char vsb[32], veb[32];
                  vr = uk_ks_validity_read(dir, alias, &vs, &ve);
                  if (vr == 0) {
                      snprintf(vsb, sizeof(vsb), "%lld", vs);
                      snprintf(veb, sizeof(veb), "%lld", ve);
                  } else if (vr == 4) {
                      snprintf(vsb, sizeof(vsb), "none");
                      snprintf(veb, sizeof(veb), "none");
                  } else {
                      snprintf(vsb, sizeof(vsb), "bad");
                      snprintf(veb, sizeof(veb), "bad");
                  }
                { int pmask = UK_PURPOSE_BOTH, pr;
                  const char *pname;
                  long long cms = -1; int cr; char cb[32];
                  pr = uk_ks_purpose_read(dir, alias, &pmask);
                  pname = (pr == 0 || pr == 4)
                      ? uk_ks_purpose_name(pmask) : "bad";
                  /* phase14: 建钥时刻真值/none(旧形)/bad(篡改) */
                  cr = uk_ks_created_read(dir, alias, &cms);
                  if (cr == 0) snprintf(cb, sizeof(cb), "%lld", cms);
                  else snprintf(cb, sizeof(cb), "%s",
                                cr == 4 ? "none" : "bad");
                  { long long oe = -1; int orr; char ob2[32];
                    char apkg[97], avb[32], adb[65], acb[16];
                    char apsb[512], adsb[280];
                    char apkgs[UK_APP_MAX][97];
                    long long avers[UK_APP_MAX];
                    uint8_t adigs[UK_APP_MAX][32];
                    int ar2, ai, acount = 0;
                    orr = uk_ks_origin_read(dir, alias, &oe);
                    if (orr == 0)
                        snprintf(ob2, sizeof(ob2), "%lld", oe);
                    else snprintf(ob2, sizeof(ob2), "%s",
                                  orr == 4 ? "none" : "bad");
                    /* phase16/19: 应用身份真值/none(旧形)/bad */
                    ar2 = uk_ks_appid_read_multi(dir, alias, &acount,
                                                 apkgs, avers, adigs);
                    if (ar2 == 0) {
                        snprintf(apkg, sizeof(apkg), "%s", apkgs[0]);
                        snprintf(avb, sizeof(avb), "%lld", avers[0]);
                        for (ai = 0; ai < 32; ai++)
                            snprintf(adb + 2 * ai, 3, "%02x",
                                     adigs[0][ai]);
                        snprintf(acb, sizeof(acb), "%d", acount);
                        uk_app_packages_str(acount, apkgs, avers,
                                            apsb, sizeof(apsb));
                        uk_app_digests_str(acount, adigs,
                                           adsb, sizeof(adsb));
                    } else {
                        const char *w = ar2 == 4 ? "none" : "bad";
                        snprintf(apkg, sizeof(apkg), "%s", w);
                        snprintf(avb, sizeof(avb), "%s", w);
                        snprintf(adb, sizeof(adb), "%s", w);
                        snprintf(acb, sizeof(acb), "%s",
                                 ar2 == 4 ? "0" : "bad");
                        snprintf(apsb, sizeof(apsb), "%s", w);
                        snprintf(adsb, sizeof(adsb), "%s", w);
                    }
                printf("identity_keystore=OK op=info alias=%s "
                       "attestation_version=%u purpose=%s algorithm=ec "
                       "key_size=256 digest=sha256 "
                       "security_level=software(0) test_root=1 "
                       "auth_required=%d validity=%lld operation=%d "
                       "auth_sid=%lld auth_type=%s "
                       "usage_count=%s usage_limit=%s "
                       "validity_start=%s validity_end=%s "
                       "origination_end=%s "
                       "creation_datetime_ms=%s app_package=%s "
                       "app_version=%s app_signature_digest=%s "
                       "app_package_count=%s app_packages=%s "
                       "app_signature_digests=%s\n",
                       alias, version, pname, areq,
                       areq ? aval : 0LL, oper,
                       areq ? asid : 0LL, areq ? atype : "any",
                       ucb, ulb, vsb, veb, ob2, cb, apkg, avb,
                       adb, acb, apsb, adsb); } } } } }
            uk_bn_to_bytes(&qx, xb); uk_bn_to_bytes(&qy, yb);
            uk_hex_print("public_x_hex", xb, 32);
            uk_hex_print("public_y_hex", yb, 32);
            return 0;
        }
        if (!strcmp(op, "sign-as") || !strcmp(op, "attest-as")) {
            /* ARG = GRANTEE:HEX, grant MAC 验过才转 sign/attest */
            char grantee[UK_KS_ALIAS_MAX + 1], sp[1024];
            const char *colon = arg ? strchr(arg, ':') : NULL;
            size_t gl = colon ? (size_t)(colon - arg) : 0; int gr;
            if (!colon || gl == 0 || gl > UK_KS_ALIAS_MAX) return 2;
            memcpy(grantee, arg, gl); grantee[gl] = 0;
            if (!uk_ks_alias_ok(grantee)) return 2;
            if (uk_ks_side_path(sp, sizeof(sp), dir, alias, "grant",
                                grantee)) return 2;
            gr = uk_ks_side_check(sp, alias, "grant", grantee);
            if (gr) { printf("identity_keystore=FAIL op=%s "
                             "reason=no_grant alias=%s grantee=%s\n",
                             op, alias, grantee); return 3; }
            printf("grant_verified=1 grantee=%s domain=grant\n", grantee);
            op = !strcmp(op, "sign-as") ? "sign" : "attest";
            arg = colon + 1;
        }
        /* phase12: 用途门在 lock/validity/usage/auth 之前, 不符
         * 不计次不消费 token; pmask 供 attest 证书编码真值 */
        { int pmask = UK_PURPOSE_BOTH; const char *preason = "";
          if ((!strcmp(op, "sign") || !strcmp(op, "attest")) &&
              uk_ks_purpose_gate(dir, alias,
                                 !strcmp(op, "sign")
                                     ? UK_PURPOSE_SIGN
                                     : UK_PURPOSE_ATTEST,
                                 &pmask, &preason)) {
              printf("identity_keystore=FAIL op=%s reason=%s "
                     "alias=%s purpose=%s\n",
                     op, preason, alias,
                     uk_ks_purpose_name(pmask));
              return 3;
          } }
        if ((!strcmp(op, "sign") || !strcmp(op, "attest")) &&
            uk_ks_locked(dir, alias)) {
            printf("identity_keystore=FAIL op=%s reason=locked "
                   "alias=%s locked=1\n", op, alias);
            return 3;
        }
        /* phase10: sign 窗外在 usage/auth 门之前拒, 不计次不消费
         * token; attest 不过此门 */
        if (!strcmp(op, "sign") &&
            uk_ks_validity_gate(dir, alias, &kvstart, &kvend,
                                &vreason)) {
            printf("identity_keystore=FAIL op=sign reason=%s "
                   "alias=%s validity_start=%lld validity_end=%lld\n",
                   vreason, alias, kvstart, kvend);
            return 3;
        }
        /* phase15: sign 为发起+消费一体, origination 界后拒
         * (usage/auth 门之前, 不计次不消费 token) */
        if (!strcmp(op, "sign")) {
            long long oend = -1; const char *oreason = "";
            if (uk_ks_origin_gate(dir, alias, &oend, &oreason)) {
                printf("identity_keystore=FAIL op=sign reason=%s "
                       "alias=%s origination_end=%lld\n",
                       oreason, alias, oend);
                return 3;
            }
        }
        /* phase9: sign 耗尽在 auth 门之前拒, 不消费 token;
         * attest 不计次不过此门 */
        if (!strcmp(op, "sign") &&
            uk_ks_usage_gate(dir, alias, &ucount, &ulimit, &ureason)) {
            printf("identity_keystore=FAIL op=sign reason=%s "
                   "alias=%s usage_count=%lld usage_limit=%lld\n",
                   ureason, alias, ucount, ulimit);
            return 3;
        }
        /* phase11: attest 编码绑定标签前先验 sidecar 完整性,
         * 篡改在 auth 门之前响亮拒 (不消费 token、不发缺标签
         * 证书冒充不限期/不限次) */
        if (!strcmp(op, "attest")) {
            long long vs = -1, ve = -1, uc = -1, ul = -1; int vr, ur;
            vr = uk_ks_validity_read(dir, alias, &vs, &ve);
            if (vr != 0 && vr != 4) {
                printf("identity_keystore=FAIL op=attest "
                       "reason=bad_validity alias=%s\n", alias);
                return 3;
            }
            ur = uk_ks_usage_read(dir, alias, &uc, &ul);
            if (ur != 0 && ur != 4) {
                printf("identity_keystore=FAIL op=attest "
                       "reason=bad_usage alias=%s\n", alias);
                return 3;
            }
            /* phase13: authreq 同预检, 篡改在 auth 门之前拒
             * (不消费 per-use token、不发 [503] 冒充无认证);
             * 真值回填供证书 [504]/[505] 编码, sid 不入证明 */
            { char rp[1024]; long long asid = 0; int ar;
              if (uk_ks_side_path(rp, sizeof(rp), dir, alias,
                                  "authreq", NULL)) return 2;
              ar = uk_ks_authreq_read(rp, alias, &kauthval, &asid,
                                      ktype, sizeof(ktype));
              if (ar == 0) kauthreq = 1;
              else if (ar != 4) {
                  printf("identity_keystore=FAIL op=attest "
                         "reason=auth_bad_requirement alias=%s\n",
                         alias);
                  return 3;
              } }
            /* phase14: created 同预检, 篡改在 auth 门之前拒
             * (不消费 per-use token、不发缺 [701] 证书冒充旧形);
             * 无 sidecar 为旧形钥, kcreated=-1 不发标签不编造 */
            /* phase15: origin 同预检, 篡改在 auth 门之前拒 */
            { long long oe = -1; int orr =
                  uk_ks_origin_read(dir, alias, &oe);
              if (orr != 0 && orr != 4) {
                  printf("identity_keystore=FAIL op=attest "
                         "reason=bad_origin alias=%s\n", alias);
                  return 3;
              } }
            { int cr = uk_ks_created_read(dir, alias, &kcreated);
              if (cr != 0 && cr != 4) {
                  printf("identity_keystore=FAIL op=attest "
                         "reason=bad_created alias=%s\n", alias);
                  return 3;
              } }
            /* phase16: appid 同预检, 篡改在 auth 门之前拒
             * (不消费 per-use token、不发模型哈希冒充 [709]);
             * 无 sidecar 为旧形钥, 不发 [709] 不编造 */
            { int ar2 = uk_ks_appid_read_multi(dir, alias,
                                               &kapp_count,
                                               kapp_pkgs, kapp_vers,
                                               kapp_digs);
              if (ar2 != 0 && ar2 != 4) {
                  printf("identity_keystore=FAIL op=attest "
                         "reason=bad_appid alias=%s\n", alias);
                  return 3;
              }
              if (ar2 == 4) kapp_count = 0; }
        }
        if (!strcmp(op, "sign") || !strcmp(op, "attest")) {
            int areq = 0, consumed = 0; long long aval = 0;
            const char *areason = "";
            if (uk_ks_auth_gate(dir, alias, &areq, &aval, &consumed,
                                &areason)) {
                printf("identity_keystore=FAIL op=%s reason=%s "
                       "alias=%s auth_required=1 validity=%lld\n",
                       op, areason, alias, aval);
                return 3;
            }
            if (areq)
                printf("auth_verified=1 validity=%lld consumed=%d "
                       "model=gatekeeper-state\n", aval, consumed);
        }
        if (!strcmp(op, "op-finish")) {
            static char chal[132], data[UK_KS_OP_DATA_MAX * 2 + 1];
            static uint8_t msg[UK_KS_OP_DATA_MAX];
            char sp[1024], buf[256], handle[UK_KS_ALIAS_MAX + 1];
            const char *hname;
            size_t mlen = 0;
            uk_bn sr, ss; uint8_t rb[32], sb[32];
            int areq = 0, consumed = 0; long long aval = 0;
            const char *areason = "";
            handle[0] = 0; buf[0] = 0;
            if (arg) {
                if (strlen(arg) >= sizeof(buf)) return 2;
                snprintf(buf, sizeof(buf), "%s", arg);
                if (uk_ks_op_split_handle(buf, handle,
                                          sizeof(handle)) ||
                    buf[0]) return 2;
            }
            hname = handle[0] ? handle : "default";
            if (uk_ks_op_path(sp, sizeof(sp), dir, alias, handle))
                return 2;
            r = uk_ks_op_read(sp, alias, handle[0] ? handle : NULL,
                              chal, sizeof(chal), data, sizeof(data));
            if (r) { printf("identity_keystore=FAIL op=op-finish "
                             "reason=%s alias=%s handle=%s\n",
                             r == 4 ? "no_operation" : "bad_operation",
                             alias, hname); return r; }
            /* phase12: 用途门在 lock/validity/usage/auth 之前,
             * 拒时句柄/token 保留 */
            { int pmask = UK_PURPOSE_BOTH;
              const char *preason = "";
              if (uk_ks_purpose_gate(dir, alias, UK_PURPOSE_SIGN,
                                     &pmask, &preason)) {
                  printf("identity_keystore=FAIL op=op-finish "
                         "reason=%s alias=%s handle=%s purpose=%s "
                         "operation=%d\n",
                         preason, alias, hname,
                         uk_ks_purpose_name(pmask),
                         uk_ks_op_scan(dir, alias, NULL, 0));
                  return 3;
              } }
            if (uk_ks_locked(dir, alias)) {
                printf("identity_keystore=FAIL op=op-finish "
                       "reason=locked alias=%s handle=%s locked=1 "
                       "operation=%d\n", alias, hname,
                       uk_ks_op_scan(dir, alias, NULL, 0));
                return 3;
            }
            /* phase10: 窗外在 usage/auth 门之前拒, 句柄/token 保留 */
            if (uk_ks_validity_gate(dir, alias, &kvstart, &kvend,
                                    &vreason)) {
                printf("identity_keystore=FAIL op=op-finish "
                       "reason=%s alias=%s handle=%s "
                       "validity_start=%lld validity_end=%lld "
                       "operation=%d\n",
                       vreason, alias, hname, kvstart, kvend,
                       uk_ks_op_scan(dir, alias, NULL, 0));
                return 3;
            }
            /* phase9: 耗尽在 auth 门之前拒, 句柄/token 均保留 */
            if (uk_ks_usage_gate(dir, alias, &ucount, &ulimit,
                                 &ureason)) {
                printf("identity_keystore=FAIL op=op-finish "
                       "reason=%s alias=%s handle=%s "
                       "usage_count=%lld usage_limit=%lld "
                       "operation=%d\n",
                       ureason, alias, hname, ucount, ulimit,
                       uk_ks_op_scan(dir, alias, NULL, 0));
                return 3;
            }
            if (uk_ks_auth_gate_ex(dir, alias, chal, &areq, &aval,
                                   &consumed, &areason)) {
                printf("identity_keystore=FAIL op=op-finish reason=%s "
                       "alias=%s handle=%s auth_required=1 "
                       "validity=%lld operation=%d\n",
                       areason, alias, hname, aval,
                       uk_ks_op_scan(dir, alias, NULL, 0));
                return 3;
            }
            if (areq)
                printf("auth_verified=1 validity=%lld consumed=%d "
                       "challenge_bound=1 model=gatekeeper-state\n",
                       aval, consumed);
            if (data[0] &&
                uk_hex_decode(data, msg, sizeof(msg), &mlen)) return 3;
            if (uk_ecdsa_sign(&d, msg, mlen, &sr, &ss)) return 1;
            if (!uk_ecdsa_verify(&qx, &qy, msg, mlen, &sr, &ss))
                return 1;
            if (uk_ks_usage_bump(dir, alias, &ucount, &ulimit))
                return 1;
            unlink(sp);                /* finish 真删本句柄 */
            { char ucb[32];
              if (ucount >= 0) snprintf(ucb, sizeof(ucb), "%lld",
                                        ucount);
              else snprintf(ucb, sizeof(ucb), "none");
              printf("identity_keystore=OK op=op-finish alias=%s "
                     "handle=%s verify=OK data_len=%zu operation=%d "
                     "usage_count=%s deleted=1 "
                     "model=keymint-operation\n",
                     alias, hname, mlen,
                     uk_ks_op_scan(dir, alias, NULL, 0), ucb); }
            printf("challenge_hex=%s\n", chal);
            uk_bn_to_bytes(&sr, rb); uk_bn_to_bytes(&ss, sb);
            uk_hex_print("signature_r_hex", rb, 32);
            uk_hex_print("signature_s_hex", sb, 32);
            return 0;
        }
        if (!strcmp(op, "attest")) {
            uint8_t challenge[UK_ATTEST_CHALLENGE_MAX]; size_t clen = 0;
            uk_attest_request req; uk_attest_response resp; int v;
            if (!arg || uk_hex_decode(arg, challenge,
                                      sizeof(challenge), &clen)) {
                fprintf(stderr, "ukernel: attest 须给 challenge hex\n");
                return 2;
            }
            uk_attest_default_request(&req, challenge, clen);
            req.attestation_version = version;
            /* phase11: 绑定窗口 (秒) x1000 入 [400]/[402] 毫秒标签,
             * 次数上限入 [405]; 不限侧 (0) 与无 sidecar 不发标签。
             * sidecar 完整性已在 auth 门之前验过, 此处只读回填。 */
            { long long vs = -1, ve = -1, uc = -1, ul = -1;
              if (!uk_ks_validity_read(dir, alias, &vs, &ve)) {
                  if (vs > 0) req.active_datetime_ms = vs * 1000;
                  if (ve > 0) req.usage_expire_ms = ve * 1000;
              }
              if (!uk_ks_usage_read(dir, alias, &uc, &ul))
                  req.usage_count_limit = ul;
              { long long oe = -1;
                if (!uk_ks_origin_read(dir, alias, &oe) && oe > 0)
                    req.origination_expire_ms = oe * 1000; } }
            /* phase12: 证书 purpose 按绑定真值 (用途门已验完整性) */
            { int pmask = UK_PURPOSE_BOTH;
              if (!uk_ks_purpose_read(dir, alias, &pmask))
                  req.purpose_mask = pmask; }
            /* phase13: 证书 auth 标签按预检真值 (kauthval=-1
             * 每操作认证不发 [505], >=0 发秒数) */
            if (kauthreq) {
                req.auth_required = 1;
                req.user_auth_type = uk_ks_auth_type_bits(ktype);
                req.auth_timeout = kauthval;
            }
            /* phase14: 证书 [701] 按预检真值 (旧形 -1 不发) */
            if (kcreated > 0) req.creation_datetime_ms = kcreated;
            /* phase16: 证书 [709] 按预检真值; 旧形清缺省不发 */
            if (kapp_count > 0) {
                int ai4;
                req.has_app_id = 1;
                req.app_count = kapp_count;
                for (ai4 = 0; ai4 < kapp_count; ai4++) {
                    snprintf(req.app_packages[ai4], 97, "%s",
                             kapp_pkgs[ai4]);
                    req.app_versions[ai4] = kapp_vers[ai4];
                    memcpy(req.app_sig_digests[ai4],
                           kapp_digs[ai4], 32);
                }
                snprintf(req.app_package, sizeof(req.app_package),
                         "%s", kapp_pkgs[0]);
                req.app_version = kapp_vers[0];
                memcpy(req.app_sig_digest, kapp_digs[0], 32);
            } else { req.has_app_id = 0; req.app_count = 0; }
            if (uk_attest_generate_leaf(&req, &resp, &qx, &qy)) return 1;
            v = uk_attest_verify(&resp, challenge, clen, 2, 0);
            { char ab[32], eb[32], lb[32], tb[32], ob[32], cb[32],
                   gb[32], avb[32], adb[65], bpb[16], vpb[16],
                   idb[8][65], apsb[512], adsb[280], dub[16], sib[65],
                   mhb[65]; /* phase21 */
              int ai; /* phase17/18 bpb/vpb/idb */
              if (req.active_datetime_ms > 0)
                  snprintf(ab, sizeof(ab), "%lld",
                           req.active_datetime_ms);
              else snprintf(ab, sizeof(ab), "none");
              if (req.usage_expire_ms > 0)
                  snprintf(eb, sizeof(eb), "%lld", req.usage_expire_ms);
              else snprintf(eb, sizeof(eb), "none");
              if (req.usage_count_limit > 0)
                  snprintf(lb, sizeof(lb), "%lld",
                           req.usage_count_limit);
              else snprintf(lb, sizeof(lb), "none");
              if (req.auth_required)
                  snprintf(tb, sizeof(tb), "%u", req.user_auth_type);
              else snprintf(tb, sizeof(tb), "none");
              if (req.auth_required && req.auth_timeout >= 0)
                  snprintf(ob, sizeof(ob), "%lld", req.auth_timeout);
              else snprintf(ob, sizeof(ob), "none");
              if (req.origination_expire_ms > 0)
                  snprintf(gb, sizeof(gb), "%lld",
                           req.origination_expire_ms);
              else snprintf(gb, sizeof(gb), "none");
              if (req.creation_datetime_ms > 0)
                  snprintf(cb, sizeof(cb), "%lld",
                           req.creation_datetime_ms);
              else snprintf(cb, sizeof(cb), "none");
              if (req.has_app_id) {
                  snprintf(avb, sizeof(avb), "%lld", req.app_version);
                  for (ai = 0; ai < 32; ai++)
                      snprintf(adb + 2 * ai, 3, "%02x",
                               req.app_sig_digest[ai]);
              } else {
                  snprintf(avb, sizeof(avb), "none");
                  snprintf(adb, sizeof(adb), "none");
              }
              uk_identity_id_strs(&req, idb); /* phase18 */
              uk_identity_phase20_strs(&req, dub, sib); /* phase20 */
              uk_identity_phase21_str(&req, mhb); /* phase21 */
              uk_app_packages_str(req.app_count, req.app_packages,
                                  req.app_versions,
                                  apsb, sizeof(apsb));
              uk_app_digests_str(req.app_count, req.app_sig_digests,
                                 adsb, sizeof(adsb));
              printf("identity_keystore=%s op=attest alias=%s "
                     "attestation_version=%u security_level=software(0) "
                     "verified_boot_state=unverified(2) device_locked=0 "
                     "test_root=1 chain=3 "
                     "auth_active_datetime_ms=%s "
                     "auth_origination_expire_datetime_ms=%s "
                     "auth_usage_expire_datetime_ms=%s "
                     "auth_usage_count_limit=%s "
                     "auth_required=%d auth_user_auth_type=%s "
                     "auth_timeout=%s creation_datetime_ms=%s "
                     "app_package=%s app_version=%s "
                     "app_signature_digest=%s app_package_count=%d "
                     "app_packages=%s app_signature_digests=%s "
                     "boot_patch_level=%s "
                     "vendor_patch_level=%s attestation_id_brand=%s "
                     "attestation_id_device=%s "
                     "attestation_id_product=%s "
                     "attestation_id_serial=%s attestation_id_imei=%s "
                     "attestation_id_meid=%s "
                     "attestation_id_manufacturer=%s "
                     "attestation_id_model=%s "
                     "attestation_id_second_imei=%s "
                     "device_unique_attestation=%s module_hash=%s\n",
                     v == 0 ? "OK" : "FAIL", alias, version,
                     ab, gb, eb, lb, req.auth_required, tb, ob, cb,
                     req.has_app_id ? req.app_package : "none",
                     avb, adb, req.app_count, apsb, adsb,
                     (uk_patch_level_str(bpb, sizeof(bpb),
                                         req.boot_patch_level,
                                         req.boot_patch_invalid), bpb),
                     (uk_patch_level_str(vpb, sizeof(vpb),
                                         req.vendor_patch_level,
                                         req.vendor_patch_invalid),
                      vpb),
                     idb[0], idb[1], idb[2], idb[3], idb[4], idb[5],
                     idb[6], idb[7], sib, dub, mhb); }
            uk_hex_print("challenge_hex", challenge, clen);
            uk_hex_print("root_der_hex", resp.root_der, resp.root_len);
            uk_hex_print("intermediate_der_hex", resp.intermediate_der,
                         resp.intermediate_len);
            uk_hex_print("leaf_der_hex", resp.leaf_der, resp.leaf_len);
            return v == 0 ? 0 : 1;
        }
        if (!strcmp(op, "sign")) {
            uint8_t msg[512]; size_t mlen = 0; uk_bn sr, ss;
            uint8_t rb[32], sb[32];
            if (!arg || uk_hex_decode(arg, msg, sizeof(msg), &mlen))
                return 2;
            if (uk_ecdsa_sign(&d, msg, mlen, &sr, &ss)) return 1;
            if (!uk_ecdsa_verify(&qx, &qy, msg, mlen, &sr, &ss)) return 1;
            if (uk_ks_usage_bump(dir, alias, &ucount, &ulimit))
                return 1;
            { char ucb[32];
              if (ucount >= 0) snprintf(ucb, sizeof(ucb), "%lld",
                                        ucount);
              else snprintf(ucb, sizeof(ucb), "none");
              printf("identity_keystore=OK op=sign alias=%s "
                     "verify=OK usage_count=%s\n", alias, ucb); }
            uk_bn_to_bytes(&sr, rb); uk_bn_to_bytes(&ss, sb);
            uk_hex_print("signature_r_hex", rb, 32);
            uk_hex_print("signature_s_hex", sb, 32);
            return 0;
        }
    }
    fprintf(stderr, "ukernel: --identity-keystore OP 须为 "
                    "generate|info|attest|sign|delete|list|grant|revoke|grants|sign-as|attest-as|lock|unlock|require-auth|auth-clear|auth-issue|auth-revoke|op-begin|op-update|op-finish|op-abort|op-list\n");
    return 2;
}

#endif /* UK_IDENTITY_ATTESTATION_INC */
