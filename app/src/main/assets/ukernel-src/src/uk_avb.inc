/* uk_avb.inc - Android Verified Boot (AVB) vbmeta 面
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * 完整安卓系统对齐 phase1 (岡田 2026-12-30): 此前本树 avb/vbmeta/
 * hashtree/dm-verity 零命中, 是安卓12-17 系统面最缺且可落地的一块。
 * clean-room 按 AVB 2.0 公开格式实现 (字段布局为互操作事实, 不抄
 * AOSP 代码; 官方资料分离存 research/, 只读):
 *  - vbmeta 头 (256B, 大端): magic AVB0, 版本, auth/aux 块大小,
 *    algorithm, hash/signature/public_key/descriptors 的 offset+size
 *    (相对各自块), rollback_index(+location), flags, release string。
 *  - 分区 footer (64B, magic AVBf): original_image_size /
 *    vbmeta_offset / vbmeta_size, 支持在分区镜像尾部定位 vbmeta。
 *  - 描述符: property(0)/hashtree(1)/hash(2)/kernel_cmdline(3)/
 *    chain_partition(4), 未知 tag 响亮登记不静默跳过计数。
 *  - 签名校验: auth 块 hash = SHA256/512(header||auxiliary) 与
 *    存储 hash 对拍; RSA PKCS#1 v1.5 (e=65537, AVB 公钥形
 *    key_num_bits/n0inv/modulus/rr 大端) 验签 DigestInfo+hash。
 *    algorithm NONE 明确报 signature=absent, 不冒充已验。
 *  - hash 描述符分区校验: digest = H(salt||image[0..image_size))。
 * phase2: hashtree/dm-verity v1 逐块校验 (重算整树与存储树+
 * root_digest 对拍); trust-anchor=FILE 信任锚注入对拍内嵌公钥。
 * phase3: chain_partition 递归验签 (描述符公钥对拍下级内嵌公钥+
 * 下级签名+rollback 位置一致+递归描述符, 限深 4 防环)。
 * phase4: 模块 PKCS#7/CMS 验签 (detached+SKID/issuer-serial 对拍
 * 注入证书, signedAttrs messageDigest+SET OF 签名, RSA 任意小指数)。
 * phase5: rollback 持久存储 (rollback-store=FILE 校验和条目文件,
 * 顶层+链式 location 全收集, current<stored 拒绝; 默认只查不写,
 * rollback-commit=1 须信任锚验过才原子只增落盘)。
 * phase6: hashtree FEC 校验 (RS(255,255-roots) 交织 parity 重算
 * 与存储区逐字节对拍, 消息=fec_offset 前全部字节) + ZeRoHaSH
 * 清零 hashtree/FEC 识别 (响亮报待重算, 不冒充已验)。
 * phase7: ECDSA 模块签名 (CMS ecdsa-with-SHA256/512, X.509 EC
 * SPKI P-256/P-384 未压缩点, Jacobian 坐标自有验签; 其它曲线
 * 响亮不支持)。
 * phase8: SHA-384 模块签名摘要 (CMS digest sha384 + RSA
 * sha384WithRSAEncryption / ECDSA ecdsa-with-SHA384, 摘要与
 * 签名算法一致性核; SHA-384 为 SHA-512 压缩函数换 IV 截断)。
 * phase9: ECDSA P-521 模块签名 (secp521r1 SPKI 未压缩点 66B
 * 坐标, 17 limb Jacobian 验签泛化; 其它曲线仍响亮不支持)。
 * phase10: Ed25519 模块签名 (RFC 8419 CMS 形: digestAlgorithm
 * 须 id-sha512, signatureAlgorithm id-Ed25519 参数须缺席,
 * 签名对 DER SET OF signedAttrs 纯 EdDSA 不预哈希; SPKI
 * 1.3.101.112 参数缺席+32B 公钥; 扩展坐标验签, S<L 与
 * 小阶点拒绝)。
 * phase11: 证书有效期与自签核对 (validity UTCTime/
 * GeneralizedTime 真解析为 epoch, cert-time=EPOCH 可注入
 * 确定性时刻缺省宿主时间, 过期/未生效响亮拒绝; issuer=
 * subject 时以自身 SPKI 验 TBS 签名, 篡改 TBS 拒绝,
 * CA 签发形标注 not-self-signed 不冒充链已验)。
 * phase12: 中间 CA 证书链递归验签 (chain=FILE PEM 包或 DER
 * 拼接, 任意序 DFS 寻路至自签根, 限深 8 防环; 逐级 TBS
 * 签名+有效期+basicConstraints CA+keyUsage keyCertSign+
 * pathLen+AKID/SKID 对拍, 任一不符响亮拒绝; 未给 chain 时
 * phase11 口径不变, 不冒充链已验)。
 * phase13: EKU + nameConstraints (extKeyUsage 真解析, leaf
 * 与链上 CA present 时须含 codeSigning/any 否则响亮拒绝;
 * SAN 真解析, CA nameConstraints permitted/excluded 按
 * directoryName RDN 前缀/DNS/email/URI host/IP 掩码施加于
 * 其下中间 CA 与 leaf, 不支持的名称类型 fail-closed)。
 * phase14: CRL 吊销 (crl=FILE PEM X509 CRL 包或 DER 拼接,
 * 逐 CRL 核 issuer 为链上 CA + TBS 签名 + keyUsage cRLSign
 * + AKID/SKID + thisUpdate/nextUpdate 对 cert-time; delta
 * 指示/issuingDistributionPoint/未知 critical 扩展
 * fail-closed; leaf 与链上每证须有覆盖 CRL, 吊销序列号
 * 响亮拒绝; 未给 crl 时口径不变, 不冒充已查吊销)。
 * phase15: certificatePolicies (CP/qualifier 真解析,
 * policyMappings/policyConstraints/inhibitAnyPolicy 真解析;
 * policy=OID[,OID...] 显式要求时按根下至 leaf 逐证求有效
 * 策略集: anyPolicy/映射翻译/inhibitAny 生效, 缺 CP 响亮
 * 拒绝; 未给 policy 时仍执法 requireExplicitPolicy 与
 * anyPolicy 映射 fail-closed, 不冒充已查策略)。
 * phase16: OCSP 响应校验 (ocsp=FILE PEM OCSP RESPONSE 包或
 * DER 拼接, BasicOCSPResponse 真解析: status/type、
 * responderID byName/byKey、producedAt、SingleResponse
 * CertID 序列号+issuerNameHash+issuerKeyHash 对拍含 SHA-1;
 * 签名者须链上 CA 直签或内嵌委托证 (EKU OCSP Signing +
 * 链上 CA 签发 + 有效期), tbsResponseData 签名真验;
 * leaf 与链上每证须授权 SingleResponse 覆盖, good 才过,
 * revoked/unknown/过期/未生效响亮拒绝; 未给 ocsp 时口径
 * 不变, 不冒充已查 OCSP)。
 * phase17: OCSP nonce 请求对拍 (ocsp-request=FILE PEM OCSP
 * REQUEST 包或 DER 拼接, TBSRequest requestList/request-
 * Extensions 真解析; 每请求须带 nonce 扩展 (内层 OCTET
 * STRING 8..64B, 未知 critical 请求扩展 fail-closed),
 * 每响应须带与某一请求 nonce 逐字节相等的 response nonce,
 * 签名验过后才判; 缺失/不符/请求无 nonce/畸形响亮拒绝;
 * 未给 ocsp-request 时口径不变, 输出 nonce=absent 不冒充)。
 * phase18: OCSP 请求 CertID 逐项对拍 (请求 requestList 每项
 * CertID 哈希算法/issuerNameHash/issuerKeyHash/序列号须在
 * nonce 与该请求相等的已验签响应里有 distinct SingleResponse
 * 逐项对应, 多重集消费防重复冒充; 响应多出未请求单项亦拒;
 * 未给 ocsp-request 时输出 certid=absent 不冒充已对拍)。
 * phase19: OCSP 请求 optionalSignature 验签 (签名请求须以
 * 内嵌签名者证公钥验 tbsRequest 签名 RSA/ECDSA/Ed25519,
 * requestorName 目录名须等签名者 subject, keyUsage 在场
 * 须含 digitalSignature, 签名者证须在 cert-time 有效;
 * 篡改/换证/无证/未知算法/未授权/过期响亮拒绝; 未签名
 * 请求口径不变, 输出 req_sig=absent 不冒充已签名)。
 * phase20: OCSP 请求签名者信任锚链 (签名者须链至 leaf 本身
 * 或已验 leaf 链路径上的证书, chain 池中不在路径上的证书
 * 不作锚; 内嵌中间 CA 可桥接, 逐级核 CA/keyCertSign/
 * 有效期/AKID-SKID/pathLen/nameConstraints/TBS 签名, 限深
 * 8; 自签陌生签名者/中间缺失篡改未授权过期/pathLen/AKID
 * 不符响亮拒绝 signer-untrusted; 锚定输出 req_trust=
 * anchored, 未签名 absent 不冒充)。
 * phase21: OCSP 请求签名者链吊销覆盖 (给 crl= 时签名者与
 * 锚定路径上内嵌中间 CA 逐证须有其签发者 CRL 覆盖: CRL
 * 签名以路径上实际签发者证验 (锚证/内嵌中间 CA), keyUsage
 * cRLSign/AKID-SKID/时效同 phase14; 吊销序列号响亮拒绝
 * signer-revoked, 无覆盖 signer-crl-missing; issuer 为内嵌
 * 证的 CRL 在 phase14 面暂缓 (deferred) 不计 leaf/链覆盖,
 * 至签名者吊销面验签收口, 未收口的暂缓 CRL 响亮拒绝;
 * 未给 crl 或未签名请求输出 req_rev=absent 不冒充已查)。
 * phase22: 委托 OCSP 响应签名者吊销覆盖 (给 crl= 时内嵌
 * 委托证无 id-pkix-ocsp-nocheck 扩展须有其实际签发 CA 证
 * 的真实 CRL 覆盖, 签名以该签发者证验同 phase21; 吊销
 * 序列号响亮拒绝 responder-revoked, 无覆盖 (含同名 rekey
 * 签发者 CRL 缺席) responder-crl-missing; nocheck 扩展真
 * 解析 (值须 NULL, 重复/畸形拒) 在场时按 RFC 6960 跳过
 * 吊销查并输出 resp_rev=nocheck, 查/跳混合 =mixed, 直签
 * 或未给 crl =absent 不冒充已查)。
 * phase23: Ed448 模块签名 (销 phase10 登记的 Ed448
 * cert-unusable: SPKI/签名 OID 1.3.101.113 参数缺席+57B
 * 公钥, 扩展坐标 a=1 验签 + SHAKE256 自写, S<L 与小阶
 * 点拒绝; CMS 按 RFC 8419: 有 signedAttrs 须
 * id-shake256-len 参数 512 + message-digest=
 * SHAKE256(content,64B), 无 attrs 须 id-shake256 参数
 * 缺席; 证书链/CRL/OCSP 签名面同走 Ed448)。
 * phase24: 委托证 OCSP 自查 (销 phase22 登记缺口: 无
 * nocheck 的委托证状态可由其实际签发 CA 证直签的另一
 * OCSP 响应 SingleResponse 覆盖, CertID 序列号+签发者
 * 名/钥哈希对拍; 委托证自签自证、同名 rekey CA 直签
 * 均不构成覆盖; good 输出 resp_rev=ocsp, 与 CRL 覆盖
 * 并存 =verified+ocsp, revoked/unknown 响亮拒绝
 * responder-revoked/responder-unknown, 与 CRL 面并行
 * 执法任一吊销即拒; nocheck 仍按 RFC 6960 全跳查;
 * 无 CRL 亦无 OCSP 覆盖维持 absent 不冒充, 给 crl 且
 * 两面皆无覆盖维持 responder-crl-missing)。
 * 诚实边界: 这是用户态校验器, 不是 bootloader; 未注入信任锚时
 * 公钥取自 vbmeta 自身, 只证明自洽签名, 不证明 OEM 来源;
 * 存储为宿主普通文件非防篡改 NVRAM/RPMB; FEC 只验 parity
 * 一致不做纠错恢复 (恢复须 hash 定位擦除, 属 dm-verity 面)。
 * SELinux 只放行不受影响, 写入/读取/删除能力未动。
 * 退出码: 0 全过 / 2 格式非法 / 3 校验不一致 / 4 文件缺失。
 */
#ifndef UK_AVB_INC
#define UK_AVB_INC

static uint32_t uk_avb_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t uk_avb_be64(const uint8_t *p) {
    return ((uint64_t)uk_avb_be32(p) << 32) | uk_avb_be32(p + 4);
}
static int uk_avb_read_all(const char *path, uint8_t **out, size_t *out_n) {
    FILE *f = fopen(path, "rb"); long n; uint8_t *buf;
    if (!f) return 4;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 2; }
    buf = (uint8_t *)malloc(n ? (size_t)n : 1);
    if (!buf) { fclose(f); return 2; }
    if (n && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f); return 2;
    }
    fclose(f); *out = buf; *out_n = (size_t)n; return 0;
}
static void uk_avb_hex(const uint8_t *p, size_t n) {
    size_t i; for (i = 0; i < n; i++) printf("%02x", p[i]);
}
static void uk_avb_print_sanitized(const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        uint8_t c = p[i];
        putchar((c >= 0x20 && c < 0x7f && c != '=') ? c : '.');
    }
}

/* ---- RSA 验签 (小端 limb, double-and-add mulmod; e=65537) ---- */
#define UK_AVB_MAX_LIMBS 256 /* 8192 bit */
static int uk_avb_bn_cmp(const uint32_t *a, const uint32_t *b, int n) {
    int i; for (i = n - 1; i >= 0; i--) {
        if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
    } return 0;
}
static void uk_avb_bn_sub(uint32_t *a, const uint32_t *b, int n) {
    uint64_t borrow = 0; int i;
    for (i = 0; i < n; i++) {
        uint64_t v = (uint64_t)a[i] - b[i] - borrow;
        a[i] = (uint32_t)v; borrow = (v >> 63) & 1;
    }
}
/* r = (a + b) mod m, a,b < m */
static void uk_avb_bn_addmod(uint32_t *r, const uint32_t *a,
                             const uint32_t *b, const uint32_t *m, int n) {
    uint64_t carry = 0; int i;
    for (i = 0; i < n; i++) {
        uint64_t v = (uint64_t)a[i] + b[i] + carry;
        r[i] = (uint32_t)v; carry = v >> 32;
    }
    if (carry || uk_avb_bn_cmp(r, m, n) >= 0) uk_avb_bn_sub(r, m, n);
}
static void uk_avb_bn_mulmod(uint32_t *r, const uint32_t *a,
                             const uint32_t *b, const uint32_t *m, int n) {
    uint32_t acc[UK_AVB_MAX_LIMBS], cur[UK_AVB_MAX_LIMBS];
    int i, bit;
    memset(acc, 0, sizeof(uint32_t) * (size_t)n);
    memcpy(cur, a, sizeof(uint32_t) * (size_t)n);
    for (i = 0; i < n; i++) {
        for (bit = 0; bit < 32; bit++) {
            if ((b[i] >> bit) & 1u) {
                uint32_t t[UK_AVB_MAX_LIMBS];
                uk_avb_bn_addmod(t, acc, cur, m, n);
                memcpy(acc, t, sizeof(uint32_t) * (size_t)n);
            }
            if (i == n - 1 && bit == 31) break;
            { uint32_t t[UK_AVB_MAX_LIMBS];
              uk_avb_bn_addmod(t, cur, cur, m, n);
              memcpy(cur, t, sizeof(uint32_t) * (size_t)n); }
        }
    }
    memcpy(r, acc, sizeof(uint32_t) * (size_t)n);
}
/* sig^65537 mod modulus -> out (big-endian, kbytes). 0 ok. */
static int uk_avb_rsa_pub(const uint8_t *sig, const uint8_t *mod_be,
                          size_t kbytes, uint8_t *out) {
    uint32_t m[UK_AVB_MAX_LIMBS], x[UK_AVB_MAX_LIMBS], r[UK_AVB_MAX_LIMBS];
    int n, i, e;
    if (!kbytes || kbytes % 4 || kbytes / 4 > UK_AVB_MAX_LIMBS) return -1;
    n = (int)(kbytes / 4);
    for (i = 0; i < n; i++) {
        const uint8_t *p = mod_be + kbytes - 4 - (size_t)i * 4;
        m[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
        p = sig + kbytes - 4 - (size_t)i * 4;
        x[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
    }
    if (uk_avb_bn_cmp(x, m, n) >= 0) return -1; /* sig >= modulus */
    memset(r, 0, sizeof(uint32_t) * (size_t)n); r[0] = 1;
    for (e = 16; e >= 0; e--) { /* 65537 = 2^16 + 1 */
        uint32_t t[UK_AVB_MAX_LIMBS];
        uk_avb_bn_mulmod(t, r, r, m, n);
        memcpy(r, t, sizeof(uint32_t) * (size_t)n);
        if ((65537u >> e) & 1u) {
            uk_avb_bn_mulmod(t, r, x, m, n);
            memcpy(r, t, sizeof(uint32_t) * (size_t)n);
        }
    }
    for (i = 0; i < n; i++) {
        uint8_t *p = out + kbytes - 4 - (size_t)i * 4;
        p[0] = (uint8_t)(r[i] >> 24); p[1] = (uint8_t)(r[i] >> 16);
        p[2] = (uint8_t)(r[i] >> 8); p[3] = (uint8_t)r[i];
    }
    return 0;
}

typedef struct {
    const uint8_t *img; size_t img_n;
    const uint8_t *hdr;         /* 256B */
    const uint8_t *auth; uint64_t auth_n;
    const uint8_t *aux; uint64_t aux_n;
    uint32_t algo;
    uint64_t rollback, flags;
    uint32_t rollback_loc;
} uk_avb_vbmeta;

static const char *uk_avb_algo_name(uint32_t a) {
    switch (a) {
    case 0: return "NONE";
    case 1: return "SHA256_RSA2048";
    case 2: return "SHA256_RSA4096";
    case 3: return "SHA256_RSA8192";
    case 4: return "SHA512_RSA2048";
    case 5: return "SHA512_RSA4096";
    case 6: return "SHA512_RSA8192";
    default: return "UNKNOWN";
    }
}
static int uk_avb_algo_hash_len(uint32_t a) { /* 0 = 无签名 */
    switch (a) {
    case 1: case 2: case 3: return 32;
    case 4: case 5: case 6: return 64;
    default: return 0;
    }
}
static size_t uk_avb_algo_key_bytes(uint32_t a) {
    switch (a) {
    case 1: case 4: return 256;
    case 2: case 5: return 512;
    case 3: case 6: return 1024;
    default: return 0;
    }
}
/* 定位并校验 vbmeta 结构边界。0 ok / 2 格式非法。 */
static int uk_avb_parse(const uint8_t *img, size_t img_n,
                        uk_avb_vbmeta *v, int *via_footer) {
    const uint8_t *vb = img; size_t vb_n = img_n;
    *via_footer = 0;
    if (img_n < 256 || memcmp(img, "AVB0", 4) != 0) {
        uint64_t off, size;
        if (img_n < 64 || memcmp(img + img_n - 64, "AVBf", 4) != 0)
            return 2;
        off = uk_avb_be64(img + img_n - 64 + 20);
        size = uk_avb_be64(img + img_n - 64 + 28);
        if (off > img_n || size > img_n - off || size < 256) return 2;
        vb = img + off; vb_n = (size_t)size; *via_footer = 1;
        if (memcmp(vb, "AVB0", 4) != 0) return 2;
    }
    memset(v, 0, sizeof(*v));
    v->img = img; v->img_n = img_n; v->hdr = vb;
    v->auth_n = uk_avb_be64(vb + 12);
    v->aux_n = uk_avb_be64(vb + 20);
    v->algo = uk_avb_be32(vb + 28);
    if (v->auth_n % 64 || v->aux_n % 64) return 2;
    if (256 + v->auth_n + v->aux_n > vb_n) return 2;
    v->auth = vb + 256;
    v->aux = vb + 256 + v->auth_n;
    v->rollback = uk_avb_be64(vb + 112);
    v->flags = uk_avb_be32(vb + 120);
    v->rollback_loc = uk_avb_be32(vb + 124);
    return 0;
}
static int uk_avb_range_ok(uint64_t off, uint64_t size, uint64_t total) {
    return off <= total && size <= total - off;
}

/* 签名面: 返回 0 验签过 / 1 无签名(NONE) / 3 不一致 / 2 格式非法 */
static int uk_avb_verify_signature(const uk_avb_vbmeta *v) {
    int hlen = uk_avb_algo_hash_len(v->algo);
    size_t kbytes = uk_avb_algo_key_bytes(v->algo);
    uint64_t hash_off, hash_size, sig_off, sig_size, pk_off, pk_size;
    uint8_t digest[64], em[1024];
    static const uint8_t di256[] = {0x30,0x31,0x30,0x0d,0x06,0x09,0x60,
        0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20};
    static const uint8_t di512[] = {0x30,0x51,0x30,0x0d,0x06,0x09,0x60,
        0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40};
    const uint8_t *di = hlen == 32 ? di256 : di512;
    size_t di_n = hlen == 32 ? sizeof(di256) : sizeof(di512), i, ps;
    if (v->algo == 0) return 1;
    if (!hlen) return 2;
    hash_off = uk_avb_be64(v->hdr + 32); hash_size = uk_avb_be64(v->hdr + 40);
    sig_off = uk_avb_be64(v->hdr + 48); sig_size = uk_avb_be64(v->hdr + 56);
    pk_off = uk_avb_be64(v->hdr + 64); pk_size = uk_avb_be64(v->hdr + 72);
    if (!uk_avb_range_ok(hash_off, hash_size, v->auth_n) ||
        !uk_avb_range_ok(sig_off, sig_size, v->auth_n) ||
        !uk_avb_range_ok(pk_off, pk_size, v->aux_n)) return 2;
    if ((int)hash_size != hlen || sig_size != kbytes) return 2;
    /* 公钥形: bits u32 + n0inv u32 + modulus + rr */
    if (pk_size != 8 + 2 * (uint64_t)kbytes) return 2;
    if (uk_avb_be32(v->aux + pk_off) != kbytes * 8) return 2;
    if (hlen == 32) {
        uk_sha256_ctx c; uk_sha256_init(&c);
        uk_sha256_update(&c, v->hdr, 256);
        uk_sha256_update(&c, v->aux, (size_t)v->aux_n);
        uk_sha256_final(&c, digest);
    } else {
        uk_sha512_ctx c; uk_sha512_init(&c);
        uk_sha512_update(&c, v->hdr, 256);
        uk_sha512_update(&c, v->aux, (size_t)v->aux_n);
        uk_sha512_final(&c, digest);
    }
    if (memcmp(digest, v->auth + hash_off, (size_t)hlen) != 0) return 3;
    if (uk_avb_rsa_pub(v->auth + sig_off, v->aux + pk_off + 8,
                       kbytes, em) != 0) return 3;
    /* EM = 00 01 FF..FF 00 DigestInfo||H */
    if (em[0] != 0x00 || em[1] != 0x01) return 3;
    ps = kbytes - di_n - (size_t)hlen - 3;
    for (i = 0; i < ps; i++) if (em[2 + i] != 0xff) return 3;
    if (em[2 + ps] != 0x00) return 3;
    if (memcmp(em + 3 + ps, di, di_n) != 0) return 3;
    if (memcmp(em + 3 + ps + di_n, digest, (size_t)hlen) != 0) return 3;
    return 0;
}

/* ---- hashtree / dm-verity v1 逐块校验 (phase2) ----
 * 格式事实 (kernel dm-verity 文档 + AVB hashtree 描述符, 资料分离
 * research/avb-signing/): salt 前置 H(salt||block); 每 hash 块容
 * hash_block_size/摘要长 个摘要 (sha256/512 已 2 的幂对齐); 树按
 * 层存储、顶层先行; root_digest = H(salt||顶层块)。重算整棵树与
 * 分区内存储树逐字节对拍 + root 对拍, 任一数据块/树块篡改即 FAIL。
 * 只验证不修复 (FEC 未做), 不写分区, 读写删能力不受影响。 */
static void uk_avb_hash_salted(int hlen, const uint8_t *salt,
                               uint32_t salt_len, const uint8_t *data,
                               size_t data_n, uint8_t *out) {
    if (hlen == 32) {
        uk_sha256_ctx c; uk_sha256_init(&c);
        uk_sha256_update(&c, salt, salt_len);
        uk_sha256_update(&c, data, data_n);
        uk_sha256_final(&c, out);
    } else {
        uk_sha512_ctx c; uk_sha512_init(&c);
        uk_sha512_update(&c, salt, salt_len);
        uk_sha512_update(&c, data, data_n);
        uk_sha512_final(&c, out);
    }
}
/* 返回 0 OK / 3 不一致 / 2 格式非法 / 4 树已清零 (ZeRoHaSH,
 * 数据 root 仍对拍过, 但存储树待重算, 不冒充已验) */
static int uk_avb_verify_hashtree(const uint8_t *img, size_t img_n,
                                  uint32_t verity_version,
                                  uint64_t image_size,
                                  uint64_t tree_offset, uint64_t tree_size,
                                  uint32_t data_bs, uint32_t hash_bs,
                                  const char *algo,
                                  const uint8_t *salt, uint32_t salt_len,
                                  const uint8_t *root_digest,
                                  uint32_t root_len) {
    int hlen; uint64_t data_blocks, entries, level_blocks, total_tree = 0;
    uint8_t *level = NULL, *next = NULL, root[64];
    uint64_t i; int rc = 3, zeroed = 0;
    if (verity_version != 1) return 2;
    if (!strcmp(algo, "sha256")) hlen = 32;
    else if (!strcmp(algo, "sha512")) hlen = 64;
    else return 2;
    if ((int)root_len != hlen) return 2;
    if (!data_bs || !hash_bs || hash_bs % (uint32_t)hlen) return 2;
    if (data_bs > (1u << 24) || hash_bs > (1u << 24)) return 2;
    if (!image_size || image_size > img_n) return 2;
    if (tree_offset > img_n || tree_size > img_n - tree_offset) return 2;
    if (tree_offset < image_size) return 2; /* 树不得与数据重叠 */
    entries = hash_bs / (uint32_t)hlen;
    if (entries < 2) return 2;
    data_blocks = (image_size + data_bs - 1) / data_bs;
    /* 先算期望树大小 (各层块数之和), 与描述符 tree_size 对拍 */
    level_blocks = (data_blocks + entries - 1) / entries;
    for (;;) {
        total_tree += level_blocks * hash_bs;
        if (level_blocks == 1) break;
        level_blocks = (level_blocks + entries - 1) / entries;
        if (total_tree > (uint64_t)img_n + hash_bs) return 2;
    }
    if (total_tree != tree_size) return 3;
    /* avbtool zero_hashtree: 树区清零仅首 8 字节 ZeRoHaSH,
     * 供运行时重算; 存储树对拍跳过, 数据 root 仍须对拍。 */
    if (tree_size >= 8 &&
        memcmp(img + tree_offset, "ZeRoHaSH", 8) == 0) zeroed = 1;
    /* level0: 每数据块 (尾块零填充) H(salt||block) */
    level_blocks = (data_blocks + entries - 1) / entries;
    level = (uint8_t *)calloc((size_t)level_blocks, hash_bs);
    if (!level) return 2;
    for (i = 0; i < data_blocks; i++) {
        uint64_t off = i * data_bs;
        size_t avail = off < image_size
            ? (size_t)((image_size - off < data_bs) ? image_size - off
                                                    : data_bs) : 0;
        if (avail == data_bs) {
            uk_avb_hash_salted(hlen, salt, salt_len, img + off, data_bs,
                               level + (i / entries) * hash_bs +
                                   (i % entries) * (uint64_t)hlen);
        } else {
            uint8_t *tmp = (uint8_t *)calloc(1, data_bs);
            if (!tmp) { free(level); return 2; }
            memcpy(tmp, img + off, avail);
            uk_avb_hash_salted(hlen, salt, salt_len, tmp, data_bs,
                               level + (i / entries) * hash_bs +
                                   (i % entries) * (uint64_t)hlen);
            free(tmp);
        }
    }
    /* 逐层上卷, 同时与存储树对拍: 存储为顶层先行, 故先收集各层
     * 块数, 对拍时按层逆序定位。简化: 上卷时把每层与存储对应段
     * 比较 (段偏移 = 更高层总大小)。 */
    {
        uint64_t counts[64]; int n_levels = 0, li;
        uint64_t lb = level_blocks;
        while (n_levels < 64) {
            counts[n_levels++] = lb;
            if (lb == 1) break;
            lb = (lb + entries - 1) / entries;
        }
        if (lb != 1) { free(level); return 2; }
        for (li = 0; li < n_levels; li++) {
            uint64_t seg_off = 0; int lj;
            for (lj = li + 1; lj < n_levels; lj++)
                seg_off += counts[lj] * hash_bs;
            if (!zeroed &&
                memcmp(level, img + tree_offset + seg_off,
                       (size_t)(counts[li] * hash_bs)) != 0) {
                free(level); return 3;
            }
            if (counts[li] == 1) break;
            next = (uint8_t *)calloc((size_t)counts[li + 1], hash_bs);
            if (!next) { free(level); return 2; }
            for (i = 0; i < counts[li]; i++)
                uk_avb_hash_salted(hlen, salt, salt_len,
                                   level + i * hash_bs, hash_bs,
                                   next + (i / entries) * hash_bs +
                                       (i % entries) * (uint64_t)hlen);
            free(level); level = next; next = NULL;
        }
    }
    uk_avb_hash_salted(hlen, salt, salt_len, level, hash_bs, root);
    rc = memcmp(root, root_digest, (size_t)hlen) == 0
             ? (zeroed ? 4 : 0) : 3;
    free(level);
    return rc;
}

/* ---- hashtree FEC parity 校验 (phase6) ----
 * 格式事实 (avbtool 语义 + kernel dm-verity FEC 节, 资料分离
 * research/avb-signing/fec-notes-phase6.md): fec_blocks=
 * fec_offset/data_block_size, fec_start 同值, 即消息为 FEC 区
 * 之前全部字节 (数据+填充+hashtree); RS(255,k) k=255-roots
 * (roots 2..24), GF(256) 生成多项式 0x11d, alpha=x, 首根
 * x^0, 系统 BCH 形; 消息零垫到 k 块整数倍 (msglen), 码字 i
 * 的 k 个消息字节取 msg[i+j*msglen/k] 最大交织, parity 按
 * 码字序拼接。重算 parity 与存储区逐字节对拍; 只验一致,
 * 不做擦除纠错恢复。hash_block_size 须等于 data_block_size
 * (kernel FEC 前提)。返回 0 OK / 1 无 FEC / 2 格式非法 /
 * 3 parity 不一致 / 4 FEC 区已清零 (ZeRoHaSH 待重算)。 */
static int uk_avb_verify_fec(const uint8_t *img, size_t img_n,
                             uint32_t roots, uint64_t fec_offset,
                             uint64_t fec_size, uint32_t data_bs,
                             uint32_t hash_bs) {
    uint8_t exp_t[512], log_t[256], gen[25];
    uint64_t fec_blocks, rounds, ncw, i;
    uint32_t k, x = 1, j, t;
    if (!roots) return (fec_offset || fec_size) ? 2 : 1;
    if (roots < 2 || roots > 24) return 2;
    if (!data_bs || data_bs != hash_bs || data_bs > (1u << 24))
        return 2;
    if (!fec_offset || fec_offset % data_bs) return 2;
    if (fec_offset > img_n || fec_size > img_n - fec_offset) return 2;
    fec_blocks = fec_offset / data_bs;
    k = 255 - roots;
    rounds = (fec_blocks + k - 1) / k;
    ncw = rounds * data_bs; /* 码字数 = msglen/k */
    if (fec_size != ncw * roots) return 2;
    if (fec_size >= 8 && memcmp(img + fec_offset, "ZeRoHaSH", 8) == 0)
        return 4;
    for (i = 0; i < 255; i++) {
        exp_t[i] = (uint8_t)x; log_t[x] = (uint8_t)i;
        x <<= 1; if (x & 0x100) x ^= 0x11d;
    }
    for (i = 255; i < 512; i++) exp_t[i] = exp_t[i - 255];
    /* g(x) = prod_{r<roots} (x - alpha^r), 系数高->低 */
    memset(gen, 0, sizeof(gen)); gen[0] = 1;
    for (j = 0; j < roots; j++) {
        uint8_t ng[25]; uint8_t root = exp_t[j];
        memset(ng, 0, sizeof(ng));
        for (t = 0; t <= j; t++) {
            ng[t] ^= gen[t];
            if (gen[t] && root)
                ng[t + 1] ^= exp_t[log_t[gen[t]] + log_t[root]];
        }
        memcpy(gen, ng, sizeof(gen));
    }
    for (i = 0; i < ncw; i++) {
        uint8_t rem[24];
        memset(rem, 0, sizeof(rem));
        /* 消息多项式除 g(x): 余式即 parity (系统形), 交织取字节,
         * 超出 fec_offset 的垫零字节不贡献。 */
        for (j = 0; j < k; j++) {
            uint64_t pos = i + (uint64_t)j * ncw;
            uint8_t coef = (pos < fec_offset ? img[pos] : 0) ^ rem[0];
            memmove(rem, rem + 1, roots - 1);
            rem[roots - 1] = 0;
            if (coef)
                for (t = 1; t <= roots; t++)
                    if (gen[t])
                        rem[t - 1] ^= exp_t[log_t[gen[t]] +
                                             log_t[coef]];
        }
        if (memcmp(rem, img + fec_offset + i * roots, roots) != 0)
            return 3;
    }
    return 0;
}


/* ---- rollback 收集 (phase5) ----
 * 顶层与链式 vbmeta 的 (location, rollback_index) 全收集;
 * 同 location 取最大值。expected/matched 记 chain 描述符是否
 * 全部供给下级文件, 缺供给时 rollback 面不完整不许 commit。 */
#define UK_AVB_RB_MAX 64
static uint32_t uk_avb_rb_loc[UK_AVB_RB_MAX];
static uint64_t uk_avb_rb_val[UK_AVB_RB_MAX];
static int uk_avb_rb_n, uk_avb_rb_overflow;
static int uk_avb_rb_expected, uk_avb_rb_matched;
static void uk_avb_rb_reset(void) {
    uk_avb_rb_n = 0; uk_avb_rb_overflow = 0;
    uk_avb_rb_expected = 0; uk_avb_rb_matched = 0;
}
static void uk_avb_rb_add(uint32_t loc, uint64_t val) {
    int i;
    for (i = 0; i < uk_avb_rb_n; i++)
        if (uk_avb_rb_loc[i] == loc) {
            if (val > uk_avb_rb_val[i]) uk_avb_rb_val[i] = val;
            return;
        }
    if (uk_avb_rb_n >= UK_AVB_RB_MAX) { uk_avb_rb_overflow = 1; return; }
    uk_avb_rb_loc[uk_avb_rb_n] = loc;
    uk_avb_rb_val[uk_avb_rb_n] = val;
    uk_avb_rb_n++;
}

/* ---- chain_partition 递归验签 (phase3) ----
 * 顶层描述符携带下级 vbmeta 公钥与 rollback 位置: 下级内嵌公钥
 * 须与描述符逐字节一致、签名须验过 (NONE/disabled 响亮拒)、
 * rollback_index_location 须一致, 再递归校验下级描述符覆盖的
 * 分区。限深 4 防环。只验证不修复, 不写分区。 */
static int uk_avb_descriptors_depth(const uk_avb_vbmeta *v, int print,
                                    char **parts, int n_parts,
                                    int *n_desc, int *n_unknown,
                                    int depth);
static int uk_avb_verify_chained(const uint8_t *name, uint32_t name_len,
                                 const char *path,
                                 const uint8_t *expect_pk,
                                 uint32_t expect_pk_len, uint32_t loc,
                                 char **parts, int n_parts, int depth) {
    uint8_t *img = NULL; size_t img_n = 0;
    uk_avb_vbmeta v; int via_footer = 0, r, n_desc = 0, n_unknown = 0, s;
    uint64_t pk_off, pk_size;
    if (depth > 4) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=chain-too-deep\n");
        return 2;
    }
    r = uk_avb_read_all(path, &img, &img_n);
    if (r) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=cannot-read\n");
        return r;
    }
    r = uk_avb_parse(img, img_n, &v, &via_footer);
    if (r) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=not-vbmeta\n");
        free(img); return 2;
    }
    if (v.flags & 2) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=verification-disabled claim=not-verified\n");
        free(img); return 4;
    }
    if (v.rollback_loc != loc) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=rollback-location-mismatch "
               "descriptor=%u vbmeta=%u\n", loc, v.rollback_loc);
        free(img); return 3;
    }
    pk_off = uk_avb_be64(v.hdr + 64); pk_size = uk_avb_be64(v.hdr + 72);
    if (!uk_avb_range_ok(pk_off, pk_size, v.aux_n) ||
        pk_size != expect_pk_len ||
        memcmp(v.aux + pk_off, expect_pk, pk_size) != 0) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=chain-public-key-mismatch "
               "claim=not-trusted\n");
        free(img); return 4;
    }
    s = uk_avb_verify_signature(&v);
    if (s != 0) {
        printf("chain partition "); uk_avb_print_sanitized(name, name_len);
        printf(" FAIL reason=chain-signature-%s\n",
               s == 1 ? "absent" : s == 3 ? "mismatch" : "malformed");
        free(img);
        return s == 1 ? 4 : s;
    }
    printf("chain partition "); uk_avb_print_sanitized(name, name_len);
    printf(" OK signature=verified rollback_index=%llu "
           "rollback_index_location=%u via_footer=%d depth=%d\n",
           (unsigned long long)v.rollback, v.rollback_loc,
           via_footer, depth);
    uk_avb_rb_add(v.rollback_loc, v.rollback);
    r = uk_avb_descriptors_depth(&v, 1, parts, n_parts,
                                 &n_desc, &n_unknown, depth);
    printf("chain descriptors=%d unknown=%d\n", n_desc, n_unknown);
    free(img);
    return r;
}

/* 描述符遍历: print=1 打印; parts 为 name=path 数组 (可空) 做
 * hash 描述符分区校验。返回 0/2/3/4, *n_desc/*n_unknown 计数。 */
static int uk_avb_descriptors_depth(const uk_avb_vbmeta *v, int print,
                              char **parts, int n_parts,
                              int *n_desc, int *n_unknown, int depth) {
    uint64_t off = uk_avb_be64(v->hdr + 96);
    uint64_t size = uk_avb_be64(v->hdr + 104);
    const uint8_t *p, *end;
    int rc = 0;
    *n_desc = 0; *n_unknown = 0;
    if (!uk_avb_range_ok(off, size, v->aux_n)) return 2;
    p = v->aux + off; end = p + size;
    while (p < end) {
        uint64_t tag, following;
        const uint8_t *body, *next;
        if ((uint64_t)(end - p) < 16) return 2;
        tag = uk_avb_be64(p); following = uk_avb_be64(p + 8);
        body = p + 16;
        if (following > (uint64_t)(end - body)) return 2;
        next = body + following; /* num_bytes_following 为 8 的倍数 (含填充) */
        if (next > end) next = end;
        (*n_desc)++;
        if (tag == 0) { /* property */
            uint64_t kn, vn;
            if (following < 16) return 2;
            kn = uk_avb_be64(body); vn = uk_avb_be64(body + 8);
            if (kn > following || vn > following - 16 - kn - 1) return 2;
            if (print) {
                printf("descriptor property ");
                uk_avb_print_sanitized(body + 16, (size_t)kn);
                putchar('=');
                uk_avb_print_sanitized(body + 16 + kn + 1, (size_t)vn);
                putchar('\n');
            }
        } else if (tag == 2 || tag == 1) { /* hash / hashtree */
            int is_tree = tag == 1;
            size_t fixed = is_tree ? 164 : 116;
            uint64_t image_size; char algo[33];
            uint32_t name_len, salt_len, digest_len;
            const uint8_t *name, *salt, *digest;
            if (following < fixed) return 2;
            image_size = uk_avb_be64(body + (is_tree ? 4 : 0));
            memcpy(algo, body + (is_tree ? 56 : 8), 32); algo[32] = 0;
            name_len = uk_avb_be32(body + (is_tree ? 88 : 40));
            salt_len = uk_avb_be32(body + (is_tree ? 92 : 44));
            digest_len = uk_avb_be32(body + (is_tree ? 96 : 48));
            if ((uint64_t)name_len + salt_len + digest_len >
                following - fixed) return 2;
            name = body + fixed;
            salt = name + name_len;
            digest = salt + salt_len;
            if (print) {
                printf("descriptor %s partition=", is_tree ? "hashtree"
                                                           : "hash");
                uk_avb_print_sanitized(name, name_len);
                printf(" image_size=%llu hash_algorithm=%s",
                       (unsigned long long)image_size, algo);
                if (is_tree)
                    printf(" fec_num_roots=%u fec_offset=%llu "
                           "fec_size=%llu",
                           uk_avb_be32(body + 36),
                           (unsigned long long)uk_avb_be64(body + 40),
                           (unsigned long long)uk_avb_be64(body + 48));
                printf(" digest=");
                uk_avb_hex(digest, digest_len);
                putchar('\n');
            }
            if (parts) {
                int i;
                for (i = 0; i < n_parts; i++) {
                    char *eq = strchr(parts[i], '=');
                    uint8_t *data = NULL; size_t data_n = 0;
                    uint8_t got[64]; int hlen, r;
                    if (!eq || (size_t)(eq - parts[i]) != name_len ||
                        memcmp(parts[i], name, name_len) != 0) continue;
                    r = uk_avb_read_all(eq + 1, &data, &data_n);
                    if (r) { if (!rc) rc = r; continue; }
                    if (is_tree) {
                        int tr = uk_avb_verify_hashtree(
                            data, data_n, uk_avb_be32(body), image_size,
                            uk_avb_be64(body + 12), uk_avb_be64(body + 20),
                            uk_avb_be32(body + 28), uk_avb_be32(body + 32),
                            algo, salt, salt_len, digest, digest_len);
                        int fr = uk_avb_verify_fec(
                            data, data_n, uk_avb_be32(body + 36),
                            uk_avb_be64(body + 40), uk_avb_be64(body + 48),
                            uk_avb_be32(body + 28), uk_avb_be32(body + 32));
                        printf("partition ");
                        uk_avb_print_sanitized(name, name_len);
                        if (tr == 0 || tr == 4)
                            printf(" %s hashtree=%s tree_size=%llu "
                                   "fec=%s fec_num_roots=%u "
                                   "fec_size=%llu%s\n",
                                   (tr == 0 && (fr == 0 || fr == 1))
                                       ? "OK" : "FAIL",
                                   tr == 0 ? "verified"
                                           : "zeroed-recalc-needed",
                                   (unsigned long long)
                                       uk_avb_be64(body + 20),
                                   fr == 0 ? "verified"
                                   : fr == 1 ? "absent"
                                   : fr == 4 ? "zeroed-recalc-needed"
                                   : fr == 3 ? "mismatch" : "malformed",
                                   uk_avb_be32(body + 36),
                                   (unsigned long long)
                                       uk_avb_be64(body + 48),
                                   (tr == 4 || fr == 4)
                                       ? " claim=not-verified" : "");
                        else
                            printf(" FAIL hashtree_mismatch rc=%d "
                                   "fec_rc=%d\n", tr, fr);
                        free(data);
                        if (tr) rc = tr;
                        else if (fr != 0 && fr != 1) rc = fr;
                        continue;
                    }
                    if (image_size > data_n) {
                        printf("partition %s FAIL image_size=%llu "
                               "file_size=%zu\n", eq + 1,
                               (unsigned long long)image_size, data_n);
                        free(data); rc = 3; continue;
                    }
                    if (!strcmp(algo, "sha256")) hlen = 32;
                    else if (!strcmp(algo, "sha512")) hlen = 64;
                    else { free(data); return 2; }
                    if ((int)digest_len != hlen) { free(data); return 2; }
                    if (hlen == 32) {
                        uk_sha256_ctx c; uk_sha256_init(&c);
                        uk_sha256_update(&c, salt, salt_len);
                        uk_sha256_update(&c, data, (size_t)image_size);
                        uk_sha256_final(&c, got);
                    } else {
                        uk_sha512_ctx c; uk_sha512_init(&c);
                        uk_sha512_update(&c, salt, salt_len);
                        uk_sha512_update(&c, data, (size_t)image_size);
                        uk_sha512_final(&c, got);
                    }
                    free(data);
                    if (memcmp(got, digest, (size_t)hlen) != 0) {
                        printf("partition ");
                        uk_avb_print_sanitized(name, name_len);
                        printf(" FAIL digest_mismatch\n");
                        rc = 3;
                    } else {
                        printf("partition ");
                        uk_avb_print_sanitized(name, name_len);
                        printf(" OK\n");
                    }
                }
            }
        } else if (tag == 3) { /* kernel_cmdline */
            uint32_t flags, len;
            if (following < 8) return 2;
            flags = uk_avb_be32(body); len = uk_avb_be32(body + 4);
            if (len > following - 8) return 2;
            if (print) {
                printf("descriptor kernel_cmdline flags=%u cmdline=",
                       flags);
                uk_avb_print_sanitized(body + 8, len);
                putchar('\n');
            }
        } else if (tag == 4) { /* chain_partition */
            uint32_t loc, name_len, pk_len, cflags;
            if (following < 76) return 2;
            loc = uk_avb_be32(body);
            name_len = uk_avb_be32(body + 4);
            pk_len = uk_avb_be32(body + 8);
            cflags = uk_avb_be32(body + 12);
            if ((uint64_t)name_len + pk_len > following - 76) return 2;
            if (print) {
                printf("descriptor chain_partition partition=");
                uk_avb_print_sanitized(body + 76, name_len);
                printf(" rollback_index_location=%u public_key_size=%u "
                       "flags=%u do_not_use_ab=%d\n",
                       loc, pk_len, cflags, !!(cflags & 1));
            }
            if (parts) {
                int i;
                uk_avb_rb_expected++;
                for (i = 0; i < n_parts; i++) {
                    char *eq = strchr(parts[i], '=');
                    int cr;
                    if (!eq || (size_t)(eq - parts[i]) != name_len ||
                        memcmp(parts[i], body + 76, name_len) != 0)
                        continue;
                    uk_avb_rb_matched++;
                    cr = uk_avb_verify_chained(
                        body + 76, name_len, eq + 1,
                        body + 76 + name_len, pk_len, loc,
                        parts, n_parts, depth + 1);
                    if (cr && !rc) rc = cr;
                }
            }
        } else {
            (*n_unknown)++;
            if (print)
                printf("descriptor unknown tag=%llu size=%llu\n",
                       (unsigned long long)tag,
                       (unsigned long long)following);
        }
        p = next;
    }
    return rc;
}

static int uk_avb_descriptors(const uk_avb_vbmeta *v, int print,
                              char **parts, int n_parts,
                              int *n_desc, int *n_unknown) {
    return uk_avb_descriptors_depth(v, print, parts, n_parts,
                                    n_desc, n_unknown, 0);
}

/* ---- rollback 持久存储 (phase5) ----
 * 自有格式 (非 AOSP): "UKRBST01" + u32be count +
 * count*(u32be location + u64be value) 严格升序 value>0 +
 * sha256(此前全部) 32B 尾。缺失=初始全零 (absent 如实标注);
 * 损坏/篡改响亮拒且不覆盖 (防篡改面失败关闭, 不当 0 放行)。
 * commit 原子落盘: 同目录 tmp(0600)+fsync+rename+fsync 目录,
 * 只增不减。宿主普通文件非真 NVRAM/RPMB, 删文件可重置是
 * 模型边界。资料 research/avb-signing/rollback-store-notes-phase5.md。 */
#define UK_AVB_RB_STORE_MAX 256
static void uk_avb_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void uk_avb_put_be64(uint8_t *p, uint64_t v) {
    uk_avb_put_be32(p, (uint32_t)(v >> 32));
    uk_avb_put_be32(p + 4, (uint32_t)v);
}
/* 0 ok (absent 时 *absent=1,count=0) / 2 损坏 / 4 读失败 */
static int uk_avb_rb_store_load(const char *path, uint32_t *locs,
                                uint64_t *vals, int *count, int *absent) {
    FILE *f; long n; uint8_t *buf, digest[32]; uint32_t cnt, i;
    *count = 0; *absent = 0;
    f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT) { *absent = 1; return 0; }
        return 4;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 2; }
    if (n < 8 + 4 + 32 || n > 8 + 4 + UK_AVB_RB_STORE_MAX * 12 + 32) {
        fclose(f); return 2;
    }
    buf = (uint8_t *)malloc((size_t)n);
    if (!buf) { fclose(f); return 2; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf); fclose(f); return 2;
    }
    fclose(f);
    if (memcmp(buf, "UKRBST01", 8) != 0) { free(buf); return 2; }
    cnt = uk_avb_be32(buf + 8);
    if (cnt > UK_AVB_RB_STORE_MAX ||
        n != (long)(8 + 4 + cnt * 12 + 32)) { free(buf); return 2; }
    { uk_sha256_ctx c; uk_sha256_init(&c);
      uk_sha256_update(&c, buf, (size_t)n - 32);
      uk_sha256_final(&c, digest); }
    if (memcmp(digest, buf + n - 32, 32) != 0) { free(buf); return 2; }
    for (i = 0; i < cnt; i++) {
        locs[i] = uk_avb_be32(buf + 12 + i * 12);
        vals[i] = uk_avb_be64(buf + 16 + i * 12);
        if (!vals[i] || (i && locs[i] <= locs[i - 1])) {
            free(buf); return 2;
        }
    }
    *count = (int)cnt;
    free(buf);
    return 0;
}
static int uk_avb_rb_store_save(const char *path, uint32_t *locs,
                                uint64_t *vals, int count) {
    size_t total = 8 + 4 + (size_t)count * 12 + 32, plen = strlen(path);
    uint8_t *buf; char *tmp, *dir; int fd, i, rc = -1;
    if (plen > 4000) return -1;
    buf = (uint8_t *)malloc(total);
    tmp = (char *)malloc(plen + 16);
    if (!buf || !tmp) { free(buf); free(tmp); return -1; }
    memcpy(buf, "UKRBST01", 8);
    uk_avb_put_be32(buf + 8, (uint32_t)count);
    for (i = 0; i < count; i++) {
        uk_avb_put_be32(buf + 12 + i * 12, locs[i]);
        uk_avb_put_be64(buf + 16 + i * 12, vals[i]);
    }
    { uk_sha256_ctx c; uk_sha256_init(&c);
      uk_sha256_update(&c, buf, total - 32);
      uk_sha256_final(&c, buf + total - 32); }
    memcpy(tmp, path, plen);
    memcpy(tmp + plen, ".tmp.XXXXXX", 12);
    fd = mkstemp(tmp);
    if (fd < 0) goto out;
    if (fchmod(fd, 0600) != 0) goto out_close;
    { size_t off = 0;
      while (off < total) {
          ssize_t w = write(fd, buf + off, total - off);
          if (w <= 0) goto out_close;
          off += (size_t)w;
      } }
    if (fsync(fd) != 0) goto out_close;
    if (close(fd) != 0) { fd = -1; goto out_unlink; }
    fd = -1;
    if (rename(tmp, path) != 0) goto out_unlink;
    dir = strdup(path);
    if (dir) {
        char *slash = strrchr(dir, '/');
        int dfd;
        if (slash == dir) slash[1] = 0;
        else if (slash) *slash = 0;
        else strcpy(dir, ".");
        dfd = open(dir, O_RDONLY);
        if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
        free(dir);
    }
    rc = 0;
    goto out;
out_close:
    close(fd);
out_unlink:
    unlink(tmp);
out:
    free(buf); free(tmp);
    return rc;
}
/* 全验通过后调用: 对照 stored, commit 时只增落盘。
 * 返回 0 / 2 损坏或溢出 / 4 降级·不完整·无锚 commit。 */
static int uk_avb_rb_store_check_commit(const char *path, int commit,
                                        int anchor_ok) {
    uint32_t locs[UK_AVB_RB_STORE_MAX];
    uint64_t vals[UK_AVB_RB_STORE_MAX];
    int count = 0, absent = 0, i, j, r, downgrade = 0;
    r = uk_avb_rb_store_load(path, locs, vals, &count, &absent);
    if (r == 2) {
        printf("avb=FAIL reason=rollback-store-corrupt "
               "claim=not-verified store_not_overwritten=1\n");
        return 2;
    }
    if (r) {
        printf("avb=FAIL reason=rollback-store-unreadable\n");
        return 4;
    }
    if (uk_avb_rb_overflow) {
        printf("avb=FAIL reason=rollback-locations-overflow\n");
        return 2;
    }
    if (uk_avb_rb_expected > uk_avb_rb_matched) {
        printf("avb=FAIL reason=rollback-chain-incomplete "
               "expected=%d matched=%d claim=not-committed\n",
               uk_avb_rb_expected, uk_avb_rb_matched);
        return 4;
    }
    for (i = 0; i < uk_avb_rb_n; i++) {
        uint64_t stored = 0;
        for (j = 0; j < count; j++)
            if (locs[j] == uk_avb_rb_loc[i]) stored = vals[j];
        printf("rollback_store location=%u stored=%llu current=%llu "
               "store=%s action=%s\n", uk_avb_rb_loc[i],
               (unsigned long long)stored,
               (unsigned long long)uk_avb_rb_val[i],
               absent ? "absent-initial" : "present",
               commit ? "commit" : "check");
        if (uk_avb_rb_val[i] < stored) downgrade = 1;
    }
    if (downgrade) {
        printf("avb=FAIL reason=stored-rollback claim=not-committed\n");
        return 4;
    }
    if (!commit) return 0;
    if (!anchor_ok) {
        printf("avb=FAIL reason=rollback-commit-requires-trust-anchor "
               "claim=not-committed\n");
        return 4;
    }
    /* 合并只增: stored 条目保留, current>0 取 max (README 口径) */
    for (i = 0; i < uk_avb_rb_n; i++) {
        if (!uk_avb_rb_val[i]) continue;
        for (j = 0; j < count; j++)
            if (locs[j] == uk_avb_rb_loc[i]) break;
        if (j < count) {
            if (uk_avb_rb_val[i] > vals[j]) vals[j] = uk_avb_rb_val[i];
        } else {
            if (count >= UK_AVB_RB_STORE_MAX) {
                printf("avb=FAIL reason=rollback-store-full\n");
                return 2;
            }
            locs[count] = uk_avb_rb_loc[i];
            vals[count] = uk_avb_rb_val[i];
            count++;
        }
    }
    for (i = 1; i < count; i++) { /* 插入排序按 location */
        uint32_t l = locs[i]; uint64_t v = vals[i];
        for (j = i - 1; j >= 0 && locs[j] > l; j--) {
            locs[j + 1] = locs[j]; vals[j + 1] = vals[j];
        }
        locs[j + 1] = l; vals[j + 1] = v;
    }
    if (uk_avb_rb_store_save(path, locs, vals, count) != 0) {
        printf("avb=FAIL reason=rollback-store-write-failed\n");
        return 4;
    }
    printf("rollback_store committed entries=%d atomic=tmp-fsync-rename\n",
           count);
    return 0;
}

static int uk_avb_cmd(const char *path, int verify, char **parts,
                      int n_parts) {
    uint8_t *img = NULL; size_t img_n = 0;
    uk_avb_vbmeta v; int via_footer = 0, r, n_desc = 0, n_unknown = 0;
    const char *rb_store = NULL; int rb_commit = 0;
    uk_avb_rb_reset();
    if (verify && parts) {
        int i;
        for (i = 0; i < n_parts; i++) {
            if (!strncmp(parts[i], "rollback-store=", 15))
                rb_store = parts[i] + 15;
            else if (!strcmp(parts[i], "rollback-commit") ||
                     !strcmp(parts[i], "rollback-commit=1"))
                rb_commit = 1;
            else if (!strcmp(parts[i], "rollback-commit=0"))
                rb_commit = 0;
            else if (!strncmp(parts[i], "rollback-commit=", 16)) {
                printf("avb=FAIL reason=rollback-commit-value-invalid\n");
                return 2;
            }
        }
        if (rb_store && !*rb_store) {
            printf("avb=FAIL reason=rollback-store-path-empty\n");
            return 2;
        }
        if (rb_commit && !rb_store) {
            printf("avb=FAIL reason=rollback-commit-without-store\n");
            return 2;
        }
    }
    r = uk_avb_read_all(path, &img, &img_n);
    if (r) {
        fprintf(stderr, "ukernel: --avb-%s %s 读取失败\n",
                verify ? "verify" : "info", path);
        return r;
    }
    r = uk_avb_parse(img, img_n, &v, &via_footer);
    if (r) {
        fprintf(stderr, "ukernel: %s 不是合法 vbmeta (magic/边界)\n",
                path);
        free(img); return 2;
    }
    printf("vbmeta version=%u.%u algorithm=%s rollback_index=%llu "
           "rollback_index_location=%u flags=%llu via_footer=%d "
           "auth_size=%llu aux_size=%llu release=",
           uk_avb_be32(v.hdr + 4), uk_avb_be32(v.hdr + 8),
           uk_avb_algo_name(v.algo),
           (unsigned long long)v.rollback, v.rollback_loc,
           (unsigned long long)v.flags, via_footer,
           (unsigned long long)v.auth_n, (unsigned long long)v.aux_n);
    uk_avb_print_sanitized(v.hdr + 128, 48);
    putchar('\n');
    if (verify) uk_avb_rb_add(v.rollback_loc, v.rollback);
    if (verify && (v.flags & 2)) {
        printf("avb=DISABLED reason=verification-disabled-flag claim=not-verified\n");
        free(img); return 4;
    }
    if (verify && parts) {
        int i;
        for (i = 0; i < n_parts; i++) {
            if (!strncmp(parts[i], "min-rollback=", 13)) {
                uint64_t min_rb = strtoull(parts[i] + 13, NULL, 10);
                if (v.rollback < min_rb) {
                    printf("avb=FAIL reason=rollback rollback_index=%llu min=%llu\n",
                           (unsigned long long)v.rollback,
                           (unsigned long long)min_rb);
                    free(img); return 4;
                }
            }
        }
    }
    r = uk_avb_descriptors(&v, 1, verify ? parts : NULL, n_parts,
                           &n_desc, &n_unknown);
    printf("descriptors=%d unknown=%d\n", n_desc, n_unknown);
    if (r) { free(img); return r; }
    if (verify) {
        int s = uk_avb_verify_signature(&v);
        /* 信任锚注入 (phase2): trust-anchor=FILE 为 AVB 序列化公钥
         * (调用方从熔丝/受信存储取得); 与 vbmeta 内嵌公钥逐字节
         * 对拍, 不符响亮拒绝。未注入维持 absent 如实标注。 */
        const char *anchor_path = NULL; int anchor_ok = 0, i;
        if (parts) for (i = 0; i < n_parts; i++)
            if (!strncmp(parts[i], "trust-anchor=", 13))
                anchor_path = parts[i] + 13;
        if (anchor_path && s == 0) {
            uint8_t *anchor = NULL; size_t anchor_n = 0;
            uint64_t pk_off = uk_avb_be64(v.hdr + 64);
            uint64_t pk_size = uk_avb_be64(v.hdr + 72);
            int ar = uk_avb_read_all(anchor_path, &anchor, &anchor_n);
            if (ar || anchor_n != pk_size ||
                !uk_avb_range_ok(pk_off, pk_size, v.aux_n) ||
                memcmp(anchor, v.aux + pk_off, anchor_n) != 0) {
                printf("avb=FAIL reason=trust-anchor-mismatch "
                       "claim=not-trusted\n");
                free(anchor); free(img); return 4;
            }
            free(anchor); anchor_ok = 1;
        } else if (anchor_path && s != 0) {
            printf("avb=FAIL reason=trust-anchor-unusable "
                   "signature-not-ok\n");
            free(img); return 4;
        }
        if (s == 0 && anchor_ok)
            printf("signature=OK trust_anchor=OK "
                   "(内嵌公钥与调用方信任锚一致)\n");
        else if (s == 0) printf("signature=OK trust_anchor=absent "
                           "(vbmeta 自带公钥自洽, 非 OEM 来源证明)\n");
        else if (s == 1) printf("signature=absent algorithm=NONE "
                                "(未验签, 不冒充)\n");
        else if (s == 3) printf("signature=FAIL\n");
        else printf("signature=malformed\n");
        if (s == 3) { free(img); return 3; }
        if (s == 2) { free(img); return 2; }
        if (s == 1) { free(img); return 4; } /* NONE 不冒充通过 */
        /* 描述符/分区/签名/信任锚全过后才查 stored 并按需 commit;
         * 任一失败在上方已返回, 不落盘 (phase5)。 */
        r = rb_store ? uk_avb_rb_store_check_commit(rb_store, rb_commit,
                                                    anchor_ok) : 0;
        free(img);
        return r;
    }
    free(img);
    return 0;
}

/* ---- 内核模块 appended signature: PKCS#7/CMS 验签 (phase4) ----
 * 尾部: 内容 || signer 名 || key id || CMS blob || 12B
 * module_signature || magic。内核 sign-file 产 detached CMS 且
 * 不内嵌证书, 以 SKID/issuer+serial 引用证书, 故验签须调用方
 * 注入信任锚证书 cert=FILE (DER 或 PEM); blob 内嵌证书时可自洽
 * 验签但 trust_anchor=absent 不冒充可信; 无证书 verify=unproven。
 * 自写 DER 解析 (格式事实见 research/avb-signing/
 * pkcs7-module-notes-phase4.md), 只验证不绕过, 不写文件,
 * 写入/读取/删除能力未动。 */
typedef struct {
    uint8_t tag; const uint8_t *val; size_t val_n;
    const uint8_t *tlv; size_t tlv_n;
} uk_avb_der;
static int uk_avb_der_read(const uint8_t **pp, const uint8_t *end, uk_avb_der *o) {
    const uint8_t *p = *pp; uint32_t len; int i, nb;
    if (end - p < 2) return -1;
    o->tlv = p; o->tag = *p++;
    if ((o->tag & 0x1f) == 0x1f) return -1; /* 多字节 tag 不支持 */
    if (*p < 0x80) { len = *p++; }
    else {
        nb = *p++ & 0x7f;
        if (!nb || nb > 4 || end - p < nb) return -1; /* 不定长拒绝 */
        len = 0;
        for (i = 0; i < nb; i++) len = (len << 8) | *p++;
    }
    if ((uint64_t)len > (uint64_t)(end - p)) return -1;
    o->val = p; o->val_n = len; o->tlv_n = (size_t)(p - o->tlv) + len;
    *pp = p + len;
    return 0;
}
static int uk_avb_der_oid_eq(const uk_avb_der *o, const uint8_t *oid, size_t n) {
    return o->tag == 0x06 && o->val_n == n && memcmp(o->val, oid, n) == 0;
}
static const uint8_t UK_OID_SIGNED_DATA[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02};
static const uint8_t UK_OID_DATA[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01};
static const uint8_t UK_OID_SHA256[] =
    {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01};
static const uint8_t UK_OID_SHA384[] =
    {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02};
static const uint8_t UK_OID_SHA512[] =
    {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03};
static const uint8_t UK_OID_RSA[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
static const uint8_t UK_OID_SHA256_RSA[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b};
static const uint8_t UK_OID_SHA384_RSA[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0c};
static const uint8_t UK_OID_SHA512_RSA[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0d};
static const uint8_t UK_OID_CONTENT_TYPE[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x03};
static const uint8_t UK_OID_MESSAGE_DIGEST[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x04};
static const uint8_t UK_OID_SKID[] = {0x55,0x1d,0x0e};
static const uint8_t UK_OID_BASIC_CONSTRAINTS[] = {0x55,0x1d,0x13};
static const uint8_t UK_OID_KEY_USAGE[] = {0x55,0x1d,0x0f};
static const uint8_t UK_OID_AKID[] = {0x55,0x1d,0x23};
static const uint8_t UK_OID_SAN[] = {0x55,0x1d,0x11};
static const uint8_t UK_OID_NAME_CONSTRAINTS[] = {0x55,0x1d,0x1e};
static const uint8_t UK_OID_EKU[] = {0x55,0x1d,0x25};
static const uint8_t UK_OID_EKU_ANY[] = {0x55,0x1d,0x25,0x00};
static const uint8_t UK_OID_EKU_CODE_SIGNING[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x03};
static const uint8_t UK_OID_EMAIL_ADDRESS[] =
    {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x09,0x01};
static const uint8_t UK_OID_EC_PUBKEY[] =
    {0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
static const uint8_t UK_OID_P256[] =
    {0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const uint8_t UK_OID_P384[] = {0x2b,0x81,0x04,0x00,0x22};
static const uint8_t UK_OID_P521[] = {0x2b,0x81,0x04,0x00,0x23};
static const uint8_t UK_OID_ECDSA_SHA256[] =
    {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
static const uint8_t UK_OID_ECDSA_SHA384[] =
    {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x03};
static const uint8_t UK_OID_ECDSA_SHA512[] =
    {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x04};
static const uint8_t UK_OID_ED25519[] = {0x2b,0x65,0x70};
static const uint8_t UK_OID_ED448[] = {0x2b,0x65,0x71}; /* phase23 */
static const uint8_t UK_OID_SHAKE256[] =
    {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x0c};
static const uint8_t UK_OID_SHAKE256_LEN[] =
    {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x12};
static const uint8_t UK_OID_CERT_POLICIES[] = {0x55,0x1d,0x20};
static const uint8_t UK_OID_POLICY_MAPPINGS[] = {0x55,0x1d,0x21};
static const uint8_t UK_OID_POLICY_CONSTRAINTS[] = {0x55,0x1d,0x24};
static const uint8_t UK_OID_INHIBIT_ANY_POLICY[] = {0x55,0x1d,0x36};
static const uint8_t UK_OID_ANY_POLICY[] = {0x55,0x1d,0x20,0x00};
static const uint8_t UK_OID_CPS_QUALIFIER[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x02,0x01};
static const uint8_t UK_OID_USER_NOTICE_QUALIFIER[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x02,0x02};
static const uint8_t UK_OID_CRL_NUMBER[] = {0x55,0x1d,0x14};
static const uint8_t UK_OID_DELTA_CRL[] = {0x55,0x1d,0x1b};
static const uint8_t UK_OID_IDP[] = {0x55,0x1d,0x1c};
static const uint8_t UK_OID_ISSUER_ALT_NAME[] = {0x55,0x1d,0x12};
static const uint8_t UK_OID_FRESHEST_CRL[] = {0x55,0x1d,0x2e};
static const uint8_t UK_OID_SHA1[] = {0x2b,0x0e,0x03,0x02,0x1a};
static const uint8_t UK_OID_OCSP_BASIC[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x01};
static const uint8_t UK_OID_EKU_OCSP_SIGNING[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x09};
static const uint8_t UK_OID_OCSP_NONCE[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x02};
static const uint8_t UK_OID_OCSP_CRL_REFS[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x03};
static const uint8_t UK_OID_OCSP_ACCEPTABLE[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x04};
static const uint8_t UK_OID_OCSP_NOCHECK[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x05};
static const uint8_t UK_OID_OCSP_ARCHIVE_CUTOFF[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x06};
static const uint8_t UK_OID_OCSP_SERVICE_LOCATOR[] =
    {0x2b,0x06,0x01,0x05,0x05,0x07,0x30,0x01,0x07};
static const uint8_t UK_OID_INVALIDITY_DATE[] = {0x55,0x1d,0x18};
static const uint8_t UK_OID_CERT_ISSUER[] = {0x55,0x1d,0x1d};

#define UK_X509_MAX_EKU 16
#define UK_X509_MAX_NAMES 32
#define UK_X509_MAX_POLICIES 16
typedef struct { /* GeneralName: tag 含构造位, val 为内容字节;
                  * directoryName(0xa4) val 为 Name TLV 全文 */
    uint8_t tag; const uint8_t *val; size_t val_n;
} uk_x509_gname;
typedef struct {
    int key_kind; /* 0=RSA 1=P-256 2=P-384 3=P-521 4=Ed25519 5=Ed448 */
    const uint8_t *mod; size_t mod_n;
    const uint8_t *exp; size_t exp_n;
    const uint8_t *qx; const uint8_t *qy; /* EC 未压缩点坐标 */
    const uint8_t *spki_key; size_t spki_key_n; /* SPKI BIT STRING
        内容字节 (不含 unused-bits 字节, phase16 OCSP key hash) */
    const uint8_t *issuer_tlv; size_t issuer_n;
    const uint8_t *subject_tlv; size_t subject_n;
    const uint8_t *serial; size_t serial_n;
    const uint8_t *skid; size_t skid_n; /* NULL = 无 SKID 扩展 */
    int64_t not_before, not_after; /* validity epoch (phase11) */
    const uint8_t *tbs_tlv; size_t tbs_n;
    const uint8_t *cert_sig; size_t cert_sig_n;
    int cert_sig_kind; /* 0=RSA 1=ECDSA 2=Ed25519 3=Ed448 -1=未知 */
    int cert_sig_hlen; /* 32/48/64, 未知为 0 */
    int ca; /* basicConstraints cA: -1=无扩展 0=FALSE 1=TRUE */
    int path_len; /* pathLenConstraint, -1=无约束/无扩展 */
    int ku_present; uint8_t ku_first; /* keyUsage 首字节 */
    const uint8_t *akid; size_t akid_n; /* NULL = 无 AKID keyId */
    int eku_present; int eku_n; /* extKeyUsage OID 列表 (phase13) */
    const uint8_t *eku[UK_X509_MAX_EKU]; size_t eku_len[UK_X509_MAX_EKU];
    int san_present; int san_n; /* subjectAltName (phase13) */
    uk_x509_gname san[UK_X509_MAX_NAMES];
    int nc_present; int nc_perm_n, nc_excl_n; /* nameConstraints */
    uk_x509_gname nc_perm[UK_X509_MAX_NAMES];
    uk_x509_gname nc_excl[UK_X509_MAX_NAMES];
    int cp_present; int cp_n; /* certificatePolicies (phase15) */
    const uint8_t *cp[UK_X509_MAX_POLICIES];
    size_t cp_len[UK_X509_MAX_POLICIES];
    int pm_present; int pm_n; /* policyMappings */
    const uint8_t *pm_issuer[UK_X509_MAX_POLICIES];
    size_t pm_issuer_len[UK_X509_MAX_POLICIES];
    const uint8_t *pm_subject[UK_X509_MAX_POLICIES];
    size_t pm_subject_len[UK_X509_MAX_POLICIES];
    int pc_present; int pc_require; int pc_inhibit_map;
    int iap_present; int iap_skip; /* inhibitAnyPolicy */
    int ocsp_nocheck; /* id-pkix-ocsp-nocheck (phase22) */
} uk_x509_rsa;
/* X.509 Time (UTCTime 0x17 / GeneralizedTime 0x18) -> epoch。
 * 形: [YY]YYMMDDHHMM[SS][.frac](Z|+HHMM|-HHMM), UTCTime
 * YY<50 为 20YY 否则 19YY。0 ok / -1 畸形。 */
static int uk_x509_time_parse(const uk_avb_der *o, int64_t *out) {
    const uint8_t *v = o->val; size_t n = o->val_n, i = 0;
    int year, mon, day, hh, mm, ss = 0, ndig, k;
    int64_t epoch, days;
    static const int mdays[12] =
        {31,28,31,30,31,30,31,31,30,31,30,31};
    if (o->tag != 0x17 && o->tag != 0x18) return -1;
    ndig = o->tag == 0x17 ? 10 : 12; /* 至 HHMM 的位数 */
    if (n < (size_t)ndig + 1) return -1;
    for (k = 0; k < ndig; k++)
        if (v[k] < '0' || v[k] > '9') return -1;
    #define UK_TD(a,b) ((v[a]-'0')*10 + (v[b]-'0'))
    if (o->tag == 0x17) {
        int yy = UK_TD(0,1);
        year = yy < 50 ? 2000 + yy : 1900 + yy;
        mon = UK_TD(2,3); day = UK_TD(4,5);
        hh = UK_TD(6,7); mm = UK_TD(8,9); i = 10;
    } else {
        year = UK_TD(0,1) * 100 + UK_TD(2,3);
        mon = UK_TD(4,5); day = UK_TD(6,7);
        hh = UK_TD(8,9); mm = UK_TD(10,11); i = 12;
    }
    #undef UK_TD
    if (i + 1 < n && v[i] >= '0' && v[i] <= '9' &&
        v[i+1] >= '0' && v[i+1] <= '9') {
        ss = (v[i]-'0')*10 + (v[i+1]-'0'); i += 2;
    }
    if (i < n && v[i] == '.') { /* GeneralizedTime 小数秒 */
        if (o->tag != 0x18) return -1;
        i++;
        if (i >= n || v[i] < '0' || v[i] > '9') return -1;
        while (i < n && v[i] >= '0' && v[i] <= '9') i++;
    }
    if (mon < 1 || mon > 12 || hh > 23 || mm > 59 || ss > 60)
        return -1;
    { int dim = mdays[mon-1] +
          (mon == 2 && (year % 4 == 0) &&
           (year % 100 != 0 || year % 400 == 0) ? 1 : 0);
      if (day < 1 || day > dim) return -1; }
    /* days_from_civil (公历日数算法) */
    { int64_t y = year - (mon <= 2), era, yoe, doy, doe;
      era = (y >= 0 ? y : y - 399) / 400;
      yoe = y - era * 400;
      doy = (153 * (mon + (mon > 2 ? -3 : 9)) + 2) / 5 + day - 1;
      doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
      days = era * 146097 + doe - 719468; }
    epoch = days * 86400 + hh * 3600 + mm * 60 + (ss == 60 ? 59 : ss);
    if (i < n && v[i] == 'Z') {
        i++;
    } else if (i + 5 == n && (v[i] == '+' || v[i] == '-')) {
        int oh, om, j;
        for (j = 1; j <= 4; j++)
            if (v[i+j] < '0' || v[i+j] > '9') return -1;
        oh = (v[i+1]-'0')*10 + (v[i+2]-'0');
        om = (v[i+3]-'0')*10 + (v[i+4]-'0');
        if (oh > 23 || om > 59) return -1;
        epoch += (v[i] == '+' ? -1 : 1) * (oh * 3600 + om * 60);
        i += 5;
    } else return -1;
    if (i != n) return -1;
    *out = epoch;
    return 0;
}
/* 证书 signatureAlgorithm 分类。alg 为 AlgorithmIdentifier TLV。 */
static void uk_x509_sig_alg_classify(const uk_avb_der *alg,
                                     int *kind, int *hlen) {
    const uint8_t *a = alg->val, *ae = alg->val + alg->val_n;
    uk_avb_der oid, param;
    int have_param;
    *kind = -1; *hlen = 0;
    if (alg->tag != 0x30 || uk_avb_der_read(&a, ae, &oid)) return;
    have_param = a < ae;
    if (have_param && uk_avb_der_read(&a, ae, &param)) return;
    if (a != ae) return;
    if (uk_avb_der_oid_eq(&oid, UK_OID_ED25519, sizeof(UK_OID_ED25519))) {
        if (have_param) return; /* 参数须缺席 */
        *kind = 2; *hlen = 64; return;
    }
    if (uk_avb_der_oid_eq(&oid, UK_OID_ED448, sizeof(UK_OID_ED448))) {
        if (have_param) return; /* 参数须缺席 (phase23) */
        *kind = 3; *hlen = 64; return;
    }
    if (uk_avb_der_oid_eq(&oid, UK_OID_ECDSA_SHA256,
                          sizeof(UK_OID_ECDSA_SHA256)) ||
        uk_avb_der_oid_eq(&oid, UK_OID_ECDSA_SHA384,
                          sizeof(UK_OID_ECDSA_SHA384)) ||
        uk_avb_der_oid_eq(&oid, UK_OID_ECDSA_SHA512,
                          sizeof(UK_OID_ECDSA_SHA512))) {
        if (have_param) return; /* RFC 5758 参数须缺席 */
        *kind = 1;
        *hlen = oid.val[oid.val_n-1] == 2 ? 32
              : oid.val[oid.val_n-1] == 3 ? 48 : 64;
        return;
    }
    if (uk_avb_der_oid_eq(&oid, UK_OID_SHA256_RSA,
                          sizeof(UK_OID_SHA256_RSA)) ||
        uk_avb_der_oid_eq(&oid, UK_OID_SHA384_RSA,
                          sizeof(UK_OID_SHA384_RSA)) ||
        uk_avb_der_oid_eq(&oid, UK_OID_SHA512_RSA,
                          sizeof(UK_OID_SHA512_RSA))) {
        if (have_param && !(param.tag == 0x05 && param.val_n == 0))
            return; /* RSA 参数须 NULL 或缺席 */
        *kind = 0;
        *hlen = oid.val[oid.val_n-1] == 0x0b ? 32
              : oid.val[oid.val_n-1] == 0x0c ? 48 : 64;
    }
}
/* GeneralName 形校验 (phase13): subtree=1 为 nameConstraints
 * 子树基 (IP 为地址+掩码 8B/32B), 否则 SAN 名称 (IP 4B/16B)。
 * 0 ok / -1 畸形。 */
static int uk_x509_gname_check(const uk_avb_der *g, int subtree) {
    size_t i;
    switch (g->tag) {
    case 0xa4: { /* directoryName: 内含单个 Name SEQUENCE */
        const uint8_t *v = g->val, *ve = g->val + g->val_n;
        uk_avb_der name;
        return uk_avb_der_read(&v, ve, &name) || name.tag != 0x30 ||
               v != ve ? -1 : 0; }
    case 0x87: /* iPAddress */
        return subtree ? (g->val_n == 8 || g->val_n == 32 ? 0 : -1)
                       : (g->val_n == 4 || g->val_n == 16 ? 0 : -1);
    case 0x81: case 0x82: case 0x86: /* rfc822 / dNS / URI IA5 */
        if (!g->val_n) return -1;
        for (i = 0; i < g->val_n; i++)
            if (g->val[i] < 0x21 || g->val[i] > 0x7e) return -1;
        return 0;
    case 0xa0: case 0xa3: case 0xa5: case 0x88:
        return g->val_n ? 0 : -1; /* other/x400/edi/registeredID */
    default:
        return -1;
    }
}
/* 非负小整数内容字节 (phase15 skip-certs 计数, 上限 1000000)。 */
static int uk_x509_small_int(const uint8_t *v, size_t n, int *out) {
    size_t i; long x = 0;
    if (!n || n > 3 || (v[0] & 0x80)) return -1;
    if (n > 1 && v[0] == 0 && !(v[1] & 0x80)) return -1; /* 非最短 */
    for (i = 0; i < n; i++) x = (x << 8) | v[i];
    if (x > 1000000) return -1;
    *out = (int)x; return 0;
}
/* 解析 X.509 证书 (RSA/EC P-256/P-384/P-521/Ed25519/Ed448 SPKI)。 */
static int uk_x509_parse_key(const uint8_t *d, size_t n, uk_x509_rsa *c) {
    const uint8_t *p = d, *end = d + n, *q, *qe;
    uk_avb_der cert, tbs, x;
    memset(c, 0, sizeof(*c));
    c->ca = -1; c->path_len = -1;
    c->pc_require = -1; c->pc_inhibit_map = -1; c->iap_skip = -1;
    if (uk_avb_der_read(&p, end, &cert) || cert.tag != 0x30) return -1;
    p = cert.val; end = cert.val + cert.val_n;
    if (uk_avb_der_read(&p, end, &tbs) || tbs.tag != 0x30) return -1;
    c->tbs_tlv = tbs.tlv; c->tbs_n = tbs.tlv_n;
    q = tbs.val; qe = tbs.val + tbs.val_n;
    if (uk_avb_der_read(&q, qe, &x)) return -1;
    if (x.tag == 0xa0) { if (uk_avb_der_read(&q, qe, &x)) return -1; }
    if (x.tag != 0x02) return -1; /* serial */
    c->serial = x.val; c->serial_n = x.val_n;
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1; /* sig alg */
    { uk_avb_der tbs_alg = x, outer_alg, sigbits;
      /* 外层 signatureAlgorithm + signatureValue (phase11) */
      const uint8_t *op = p;
      if (uk_avb_der_read(&op, end, &outer_alg) ||
          outer_alg.tag != 0x30) return -1;
      if (outer_alg.tlv_n != tbs_alg.tlv_n ||
          memcmp(outer_alg.tlv, tbs_alg.tlv, tbs_alg.tlv_n) != 0)
          return -1; /* RFC 5280 内外算法须一致 */
      if (uk_avb_der_read(&op, end, &sigbits) || sigbits.tag != 0x03 ||
          !sigbits.val_n || sigbits.val[0] != 0) return -1;
      c->cert_sig = sigbits.val + 1;
      c->cert_sig_n = sigbits.val_n - 1;
      uk_x509_sig_alg_classify(&outer_alg, &c->cert_sig_kind,
                               &c->cert_sig_hlen); }
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1; /* issuer */
    c->issuer_tlv = x.tlv; c->issuer_n = x.tlv_n;
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1; /* validity */
    { const uint8_t *s = x.val, *se = x.val + x.val_n;
      uk_avb_der nb, na;
      if (uk_avb_der_read(&s, se, &nb) ||
          uk_x509_time_parse(&nb, &c->not_before)) return -1;
      if (uk_avb_der_read(&s, se, &na) ||
          uk_x509_time_parse(&na, &c->not_after)) return -1;
      if (s != se || c->not_after < c->not_before) return -1; }
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1; /* subject */
    c->subject_tlv = x.tlv; c->subject_n = x.tlv_n;
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1; /* spki */
    {
        const uint8_t *s = x.val, *se = x.val + x.val_n;
        uk_avb_der alg, oid, bits;
        int is_ec = 0, is_ed = 0;
        if (uk_avb_der_read(&s, se, &alg) || alg.tag != 0x30) return -1;
        { const uint8_t *a = alg.val, *ae = alg.val + alg.val_n;
          if (uk_avb_der_read(&a, ae, &oid)) return -1;
          if (uk_avb_der_oid_eq(&oid, UK_OID_EC_PUBKEY,
                                sizeof(UK_OID_EC_PUBKEY))) {
              uk_avb_der curve;
              is_ec = 1;
              if (uk_avb_der_read(&a, ae, &curve)) return -1;
              if (uk_avb_der_oid_eq(&curve, UK_OID_P256,
                                    sizeof(UK_OID_P256)))
                  c->key_kind = 1;
              else if (uk_avb_der_oid_eq(&curve, UK_OID_P384,
                                         sizeof(UK_OID_P384)))
                  c->key_kind = 2;
              else if (uk_avb_der_oid_eq(&curve, UK_OID_P521,
                                         sizeof(UK_OID_P521)))
                  c->key_kind = 3;
              else return -1; /* 其它曲线响亮不支持 */
          } else if (uk_avb_der_oid_eq(&oid, UK_OID_ED25519,
                                       sizeof(UK_OID_ED25519))) {
              is_ed = 1; c->key_kind = 4;
              if (a != ae) return -1; /* 参数须缺席 (RFC 8410) */
          } else if (uk_avb_der_oid_eq(&oid, UK_OID_ED448,
                                       sizeof(UK_OID_ED448))) {
              is_ed = 2; c->key_kind = 5; /* phase23 */
              if (a != ae) return -1; /* 参数须缺席 (RFC 8410) */
          } else if (!uk_avb_der_oid_eq(&oid, UK_OID_RSA,
                                        sizeof(UK_OID_RSA)))
              return -1; }
        if (uk_avb_der_read(&s, se, &bits) || bits.tag != 0x03 ||
            !bits.val_n || bits.val[0] != 0) return -1;
        c->spki_key = bits.val + 1; c->spki_key_n = bits.val_n - 1;
        if (is_ed) {
            if (bits.val_n != (is_ed == 2 ? 58u : 33u))
                return -1; /* 57B/32B 公钥 (phase23) */
            c->qx = bits.val + 1; c->qy = NULL;
        } else if (is_ec) {
            size_t coord = c->key_kind == 1 ? 32
                         : c->key_kind == 2 ? 48 : 66;
            if (bits.val_n != 2 + 2 * coord || bits.val[1] != 0x04)
                return -1; /* 只收未压缩点 */
            c->qx = bits.val + 2; c->qy = bits.val + 2 + coord;
        } else {
            uk_avb_der key, mod, exp;
            s = bits.val + 1; se = bits.val + bits.val_n;
            if (uk_avb_der_read(&s, se, &key) || key.tag != 0x30) return -1;
            s = key.val; se = key.val + key.val_n;
            if (uk_avb_der_read(&s, se, &mod) || mod.tag != 0x02) return -1;
            if (uk_avb_der_read(&s, se, &exp) || exp.tag != 0x02) return -1;
            c->mod = mod.val; c->mod_n = mod.val_n;
            while (c->mod_n > 1 && c->mod[0] == 0) { c->mod++; c->mod_n--; }
            c->exp = exp.val; c->exp_n = exp.val_n;
            while (c->exp_n > 1 && c->exp[0] == 0) { c->exp++; c->exp_n--; }
        }
    }
    while (q < qe) { /* 可选 [1]/[2]/[3] extensions */
        if (uk_avb_der_read(&q, qe, &x)) return -1;
        if (x.tag != 0xa3) continue;
        { const uint8_t *s = x.val, *se = x.val + x.val_n;
          uk_avb_der seq;
          if (uk_avb_der_read(&s, se, &seq) || seq.tag != 0x30) return -1;
          s = seq.val; se = seq.val + seq.val_n;
          while (s < se) {
              uk_avb_der ext, oid, val;
              const uint8_t *e, *ee;
              if (uk_avb_der_read(&s, se, &ext) || ext.tag != 0x30) return -1;
              e = ext.val; ee = ext.val + ext.val_n;
              if (uk_avb_der_read(&e, ee, &oid)) return -1;
              if (uk_avb_der_read(&e, ee, &val)) return -1;
              if (val.tag == 0x01) /* critical BOOLEAN */
                  if (uk_avb_der_read(&e, ee, &val)) return -1;
              if (uk_avb_der_oid_eq(&oid, UK_OID_SKID, sizeof(UK_OID_SKID))) {
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der inner;
                  if (val.tag != 0x04 || c->skid ||
                      uk_avb_der_read(&v, ve, &inner) || inner.tag != 0x04 ||
                      v != ve) return -1;
                  c->skid = inner.val; c->skid_n = inner.val_n;
              } else if (uk_avb_der_oid_eq(&oid, UK_OID_BASIC_CONSTRAINTS,
                         sizeof(UK_OID_BASIC_CONSTRAINTS))) {
                  /* SEQUENCE { BOOLEAN cA DEFAULT FALSE,
                   * INTEGER pathLenConstraint OPTIONAL } (phase12) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, f;
                  if (val.tag != 0x04 || c->ca >= 0 ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  c->ca = 0;
                  v = seq.val; ve = seq.val + seq.val_n;
                  if (v < ve) {
                      if (uk_avb_der_read(&v, ve, &f)) return -1;
                      if (f.tag == 0x01) { /* BOOLEAN */
                          if (f.val_n != 1) return -1;
                          c->ca = f.val[0] != 0;
                          if (v < ve) {
                              if (uk_avb_der_read(&v, ve, &f))
                                  return -1;
                          } else f.tag = 0;
                      }
                      if (f.tag == 0x02) { /* pathLen INTEGER >= 0 */
                          size_t k; long pl = 0;
                          if (!f.val_n || (f.val[0] & 0x80)) return -1;
                          for (k = 0; k < f.val_n; k++) {
                              pl = (pl << 8) | f.val[k];
                              if (pl > 255) return -1;
                          }
                          c->path_len = (int)pl;
                      } else if (f.tag != 0) return -1;
                  }
                  if (v != ve) return -1;
                  if (!c->ca && c->path_len >= 0) return -1;
              } else if (uk_avb_der_oid_eq(&oid, UK_OID_KEY_USAGE,
                         sizeof(UK_OID_KEY_USAGE))) {
                  /* BIT STRING: keyCertSign 为 bit5 (首字节 0x04) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der bits;
                  if (val.tag != 0x04 || c->ku_present ||
                      uk_avb_der_read(&v, ve, &bits) || bits.tag != 0x03 ||
                      v != ve || bits.val_n < 2 || bits.val[0] > 7)
                      return -1;
                  c->ku_present = 1; c->ku_first = bits.val[1];
              } else if (uk_avb_der_oid_eq(&oid, UK_OID_AKID,
                         sizeof(UK_OID_AKID))) {
                  /* SEQUENCE { [0] keyIdentifier IMPLICIT OPTIONAL, ... } */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, f;
                  if (val.tag != 0x04 || c->akid ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      if (uk_avb_der_read(&v, ve, &f)) return -1;
                      if (f.tag == 0x80) {
                          if (c->akid) return -1;
                          c->akid = f.val; c->akid_n = f.val_n;
                      }
                  }
              } else if (uk_avb_der_oid_eq(&oid, UK_OID_EKU,
                         sizeof(UK_OID_EKU))) {
                  /* SEQUENCE OF OID (phase13) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, f;
                  if (val.tag != 0x04 || c->eku_present ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  c->eku_present = 1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      if (uk_avb_der_read(&v, ve, &f) || f.tag != 0x06 ||
                          !f.val_n || c->eku_n >= UK_X509_MAX_EKU)
                          return -1;
                      c->eku[c->eku_n] = f.val;
                      c->eku_len[c->eku_n] = f.val_n;
                      c->eku_n++;
                  }
                  if (!c->eku_n) return -1;
              } else if (uk_avb_der_oid_eq(&oid, UK_OID_SAN,
                         sizeof(UK_OID_SAN))) {
                  /* SEQUENCE OF GeneralName (phase13) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, f;
                  if (val.tag != 0x04 || c->san_present ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  c->san_present = 1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      if (uk_avb_der_read(&v, ve, &f) ||
                          uk_x509_gname_check(&f, 0) ||
                          c->san_n >= UK_X509_MAX_NAMES) return -1;
                      c->san[c->san_n].tag = f.tag;
                      c->san[c->san_n].val = f.val;
                      c->san[c->san_n].val_n = f.val_n;
                      c->san_n++;
                  }
                  if (!c->san_n) return -1;
              } else if (uk_avb_der_oid_eq(&oid,
                         UK_OID_NAME_CONSTRAINTS,
                         sizeof(UK_OID_NAME_CONSTRAINTS))) {
                  /* SEQUENCE { [0] permitted, [1] excluded } (phase13);
                   * GeneralSubtree { base, [0] min=0, [1] max 缺席 } */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, part;
                  int seen_perm = 0, seen_excl = 0;
                  if (val.tag != 0x04 || c->nc_present ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  c->nc_present = 1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      const uint8_t *s, *se;
                      uk_x509_gname *dst; int *dst_n;
                      if (uk_avb_der_read(&v, ve, &part)) return -1;
                      if (part.tag == 0xa0 && !seen_perm) {
                          seen_perm = 1;
                          dst = c->nc_perm; dst_n = &c->nc_perm_n;
                      } else if (part.tag == 0xa1 && !seen_excl) {
                          seen_excl = 1;
                          dst = c->nc_excl; dst_n = &c->nc_excl_n;
                      } else return -1;
                      s = part.val; se = part.val + part.val_n;
                      if (s == se) return -1; /* 空子树表 */
                      while (s < se) {
                          uk_avb_der sub, base, f;
                          const uint8_t *t, *te;
                          if (uk_avb_der_read(&s, se, &sub) ||
                              sub.tag != 0x30) return -1;
                          t = sub.val; te = sub.val + sub.val_n;
                          if (uk_avb_der_read(&t, te, &base) ||
                              uk_x509_gname_check(&base, 1) ||
                              *dst_n >= UK_X509_MAX_NAMES) return -1;
                          while (t < te) {
                              if (uk_avb_der_read(&t, te, &f))
                                  return -1;
                              /* [0] minimum 须 0; [1] maximum 须缺席 */
                              if (f.tag != 0x80 || f.val_n != 1 ||
                                  f.val[0] != 0) return -1;
                          }
                          dst[*dst_n].tag = base.tag;
                          dst[*dst_n].val = base.val;
                          dst[*dst_n].val_n = base.val_n;
                          (*dst_n)++;
                      }
                  }
                  if (!seen_perm && !seen_excl) return -1;
              } else if (uk_avb_der_oid_eq(&oid,
                         UK_OID_CERT_POLICIES,
                         sizeof(UK_OID_CERT_POLICIES))) {
                  /* SEQUENCE OF PolicyInformation { OID,
                   * SEQUENCE OF PolicyQualifierInfo OPTIONAL }
                   * (phase15); qualifier { OID, ANY }, CPS 值
                   * 须 IA5String, userNotice 值须 SEQUENCE。 */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, pi;
                  if (val.tag != 0x04 || c->cp_present ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  c->cp_present = 1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      uk_avb_der pid, quals;
                      const uint8_t *t, *te; int k;
                      if (uk_avb_der_read(&v, ve, &pi) || pi.tag != 0x30 ||
                          c->cp_n >= UK_X509_MAX_POLICIES) return -1;
                      t = pi.val; te = pi.val + pi.val_n;
                      if (uk_avb_der_read(&t, te, &pid) ||
                          pid.tag != 0x06 || !pid.val_n) return -1;
                      for (k = 0; k < c->cp_n; k++)
                          if (c->cp_len[k] == pid.val_n &&
                              memcmp(c->cp[k], pid.val, pid.val_n) == 0)
                              return -1; /* 重复 policyIdentifier */
                      if (t < te) {
                          const uint8_t *s, *se;
                          if (uk_avb_der_read(&t, te, &quals) ||
                              quals.tag != 0x30 || t != te ||
                              quals.val_n == 0) return -1;
                          s = quals.val; se = quals.val + quals.val_n;
                          while (s < se) {
                              uk_avb_der q, qoid, qval;
                              const uint8_t *u, *ue;
                              if (uk_avb_der_read(&s, se, &q) ||
                                  q.tag != 0x30) return -1;
                              u = q.val; ue = q.val + q.val_n;
                              if (uk_avb_der_read(&u, ue, &qoid) ||
                                  qoid.tag != 0x06 || !qoid.val_n ||
                                  uk_avb_der_read(&u, ue, &qval) ||
                                  u != ue) return -1;
                              if (uk_avb_der_oid_eq(&qoid,
                                      UK_OID_CPS_QUALIFIER,
                                      sizeof(UK_OID_CPS_QUALIFIER)) &&
                                  qval.tag != 0x16) return -1;
                              if (uk_avb_der_oid_eq(&qoid,
                                      UK_OID_USER_NOTICE_QUALIFIER,
                                      sizeof(UK_OID_USER_NOTICE_QUALIFIER)) &&
                                  qval.tag != 0x30) return -1;
                          }
                      }
                      c->cp[c->cp_n] = pid.val;
                      c->cp_len[c->cp_n] = pid.val_n;
                      c->cp_n++;
                  }
                  if (!c->cp_n) return -1;
              } else if (uk_avb_der_oid_eq(&oid,
                         UK_OID_POLICY_MAPPINGS,
                         sizeof(UK_OID_POLICY_MAPPINGS))) {
                  /* SEQUENCE OF SEQUENCE { issuerDomainPolicy OID,
                   * subjectDomainPolicy OID } (phase15) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, pair;
                  if (val.tag != 0x04 || c->pm_present ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve) return -1;
                  c->pm_present = 1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      uk_avb_der iss, sub;
                      const uint8_t *t, *te; int k;
                      if (uk_avb_der_read(&v, ve, &pair) ||
                          pair.tag != 0x30 ||
                          c->pm_n >= UK_X509_MAX_POLICIES) return -1;
                      t = pair.val; te = pair.val + pair.val_n;
                      if (uk_avb_der_read(&t, te, &iss) ||
                          iss.tag != 0x06 || !iss.val_n ||
                          uk_avb_der_read(&t, te, &sub) ||
                          sub.tag != 0x06 || !sub.val_n || t != te)
                          return -1;
                      for (k = 0; k < c->pm_n; k++)
                          if (c->pm_issuer_len[k] == iss.val_n &&
                              memcmp(c->pm_issuer[k], iss.val,
                                     iss.val_n) == 0)
                              return -1; /* 重复 issuerDomainPolicy */
                      c->pm_issuer[c->pm_n] = iss.val;
                      c->pm_issuer_len[c->pm_n] = iss.val_n;
                      c->pm_subject[c->pm_n] = sub.val;
                      c->pm_subject_len[c->pm_n] = sub.val_n;
                      c->pm_n++;
                  }
                  if (!c->pm_n) return -1;
              } else if (uk_avb_der_oid_eq(&oid,
                         UK_OID_POLICY_CONSTRAINTS,
                         sizeof(UK_OID_POLICY_CONSTRAINTS))) {
                  /* SEQUENCE { [0] requireExplicitPolicy INTEGER
                   * OPTIONAL, [1] inhibitPolicyMapping INTEGER
                   * OPTIONAL }, 至少一 (phase15) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der seq, f;
                  if (val.tag != 0x04 || c->pc_present ||
                      uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                      v != ve || seq.val_n == 0) return -1;
                  c->pc_present = 1;
                  v = seq.val; ve = seq.val + seq.val_n;
                  while (v < ve) {
                      if (uk_avb_der_read(&v, ve, &f)) return -1;
                      if (f.tag == 0x80 && c->pc_require < 0 &&
                          c->pc_inhibit_map < 0) {
                          if (uk_x509_small_int(f.val, f.val_n,
                                                &c->pc_require))
                              return -1;
                      } else if (f.tag == 0x81 &&
                                 c->pc_inhibit_map < 0) {
                          if (uk_x509_small_int(f.val, f.val_n,
                                                &c->pc_inhibit_map))
                              return -1;
                      } else return -1;
                  }
              } else if (uk_avb_der_oid_eq(&oid,
                         UK_OID_INHIBIT_ANY_POLICY,
                         sizeof(UK_OID_INHIBIT_ANY_POLICY))) {
                  /* INTEGER skip-certs (phase15) */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der inner;
                  if (val.tag != 0x04 || c->iap_present ||
                      uk_avb_der_read(&v, ve, &inner) ||
                      inner.tag != 0x02 || v != ve ||
                      uk_x509_small_int(inner.val, inner.val_n,
                                        &c->iap_skip)) return -1;
                  c->iap_present = 1;
              } else if (uk_avb_der_oid_eq(&oid,
                         UK_OID_OCSP_NOCHECK,
                         sizeof(UK_OID_OCSP_NOCHECK))) {
                  /* NULL 值 (phase22, RFC 6960 nocheck);
                   * 重复/非 NULL 畸形响亮拒绝不静默跳查 */
                  const uint8_t *v = val.val, *ve = val.val + val.val_n;
                  uk_avb_der inner;
                  if (val.tag != 0x04 || c->ocsp_nocheck ||
                      uk_avb_der_read(&v, ve, &inner) ||
                      inner.tag != 0x05 || inner.val_n != 0 ||
                      v != ve) return -1;
                  c->ocsp_nocheck = 1;
              }
          } }
    }
    if (c->key_kind == 0 &&
        (!c->mod_n || c->mod_n > 1024 || !c->exp_n || c->exp_n > 8))
        return -1;
    return 0;
}
/* RSA 公钥运算 (任意小指数): sig^exp mod mod -> em。0 ok。 */
static int uk_rsa_pub_exp(const uint8_t *sig, size_t sig_n,
                          const uk_x509_rsa *c, uint8_t *em) {
    uint8_t mod_pad[1028], sig_pad[1028];
    uint32_t m[UK_AVB_MAX_LIMBS + 1], x[UK_AVB_MAX_LIMBS + 1],
             r[UK_AVB_MAX_LIMBS + 1];
    size_t kbytes = c->mod_n, padded;
    int n, i, bit, started = 0;
    if (sig_n != kbytes || !kbytes) return -1;
    padded = (kbytes + 3) & ~(size_t)3;
    if (padded / 4 > UK_AVB_MAX_LIMBS + 1) return -1;
    memset(mod_pad, 0, padded); memset(sig_pad, 0, padded);
    memcpy(mod_pad + (padded - kbytes), c->mod, kbytes);
    memcpy(sig_pad + (padded - kbytes), sig, kbytes);
    n = (int)(padded / 4);
    for (i = 0; i < n; i++) {
        const uint8_t *p = mod_pad + padded - 4 - (size_t)i * 4;
        m[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
        p = sig_pad + padded - 4 - (size_t)i * 4;
        x[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | p[3];
    }
    if (uk_avb_bn_cmp(x, m, n) >= 0) return -1;
    memset(r, 0, sizeof(uint32_t) * (size_t)n); r[0] = 1;
    for (i = 0; i < (int)c->exp_n; i++) {
        for (bit = 7; bit >= 0; bit--) {
            uint32_t t[UK_AVB_MAX_LIMBS + 1];
            if (!started && !((c->exp[i] >> bit) & 1)) continue;
            if (started) {
                uk_avb_bn_mulmod(t, r, r, m, n);
                memcpy(r, t, sizeof(uint32_t) * (size_t)n);
            }
            started = 1;
            if ((c->exp[i] >> bit) & 1) {
                uk_avb_bn_mulmod(t, r, x, m, n);
                memcpy(r, t, sizeof(uint32_t) * (size_t)n);
            }
        }
    }
    if (!started) return -1; /* exp=0 */
    memset(em, 0, kbytes);
    for (i = 0; i < n; i++) {
        size_t off = padded - 4 - (size_t)i * 4;
        uint8_t b[4];
        b[0] = (uint8_t)(r[i] >> 24); b[1] = (uint8_t)(r[i] >> 16);
        b[2] = (uint8_t)(r[i] >> 8); b[3] = (uint8_t)r[i];
        if (off + 4 > padded - kbytes)
            memcpy(em + (off - (padded - kbytes) < kbytes
                             ? off - (padded - kbytes) : 0),
                   b + (padded - kbytes > off ? padded - kbytes - off : 0),
                   4 - (padded - kbytes > off ? padded - kbytes - off : 0));
    }
    return 0;
}
static int uk_avb_em_check(const uint8_t *em, size_t kbytes,
                           const uint8_t *digest, int hlen) {
    static const uint8_t di256[] = {0x30,0x31,0x30,0x0d,0x06,0x09,0x60,
        0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20};
    static const uint8_t di384[] = {0x30,0x41,0x30,0x0d,0x06,0x09,0x60,
        0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30};
    static const uint8_t di512[] = {0x30,0x51,0x30,0x0d,0x06,0x09,0x60,
        0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40};
    const uint8_t *di = hlen == 32 ? di256 : hlen == 48 ? di384 : di512;
    size_t di_n = hlen == 32 ? sizeof(di256)
                : hlen == 48 ? sizeof(di384) : sizeof(di512), i, ps;
    if (kbytes < di_n + (size_t)hlen + 11) return -1;
    if (em[0] != 0x00 || em[1] != 0x01) return -1;
    ps = kbytes - di_n - (size_t)hlen - 3;
    for (i = 0; i < ps; i++) if (em[2 + i] != 0xff) return -1;
    if (em[2 + ps] != 0x00) return -1;
    if (memcmp(em + 3 + ps, di, di_n) != 0) return -1;
    if (memcmp(em + 3 + ps + di_n, digest, (size_t)hlen) != 0) return -1;
    return 0;
}
/* SHA-1 (FIPS 180-4, phase16 OCSP CertID/responderID byKey
 * 缺省哈希; 只作标识对拍, 不作签名摘要信任面)。 */
static void uk_avb_sha1(const uint8_t *d, size_t n, uint8_t *out) {
    uint32_t h[5] = {0x67452301u,0xefcdab89u,0x98badcfeu,
                     0x10325476u,0xc3d2e1f0u};
    uint64_t bits = (uint64_t)n * 8;
    size_t total = ((n + 9 + 63) / 64) * 64, off;
    int i;
    for (off = 0; off < total; off += 64) {
        uint32_t w[80], a, b, c, dd, e;
        int t;
        for (t = 0; t < 16; t++) {
            uint32_t x = 0; int k;
            for (k = 0; k < 4; k++) {
                size_t pos = off + (size_t)t * 4 + (size_t)k;
                uint8_t byte = pos < n ? d[pos]
                    : pos == n ? 0x80
                    : pos >= total - 8
                        ? (uint8_t)(bits >> (56 - 8 * (pos - (total - 8))))
                        : 0;
                x = (x << 8) | byte;
            }
            w[t] = x;
        }
        for (t = 16; t < 80; t++) {
            uint32_t x = w[t-3] ^ w[t-8] ^ w[t-14] ^ w[t-16];
            w[t] = (x << 1) | (x >> 31);
        }
        a = h[0]; b = h[1]; c = h[2]; dd = h[3]; e = h[4];
        for (t = 0; t < 80; t++) {
            uint32_t f, k, tmp;
            if (t < 20)      { f = (b & c) | (~b & dd); k = 0x5a827999u; }
            else if (t < 40) { f = b ^ c ^ dd;          k = 0x6ed9eba1u; }
            else if (t < 60) { f = (b & c) | (b & dd) | (c & dd);
                               k = 0x8f1bbcdcu; }
            else             { f = b ^ c ^ dd;          k = 0xca62c1d6u; }
            tmp = ((a << 5) | (a >> 27)) + f + e + k + w[t];
            e = dd; dd = c; c = (b << 30) | (b >> 2); b = a; a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += dd; h[4] += e;
    }
    for (i = 0; i < 5; i++) {
        out[i*4] = (uint8_t)(h[i] >> 24);
        out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);
        out[i*4+3] = (uint8_t)h[i];
    }
}
static void uk_avb_hash_buf(int hlen, const uint8_t *d, size_t n,
                            uint8_t *out) {
    if (hlen == 20) {
        uk_avb_sha1(d, n, out);
    } else if (hlen == 32) {
        uk_sha256_ctx c; uk_sha256_init(&c);
        uk_sha256_update(&c, d, n); uk_sha256_final(&c, out);
    } else if (hlen == 48) {
        /* SHA-384 (FIPS 180-4): SHA-512 压缩函数, 专用 IV, 截 48B */
        static const uint64_t h384[8] = {
            0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull,
            0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
            0x67332667ffc00b31ull, 0x8eb44a8768581511ull,
            0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull};
        uk_sha512_ctx c; uint8_t full[64];
        uk_sha512_init(&c); memcpy(c.h, h384, sizeof(h384));
        uk_sha512_update(&c, d, n); uk_sha512_final(&c, full);
        memcpy(out, full, 48);
    } else {
        uk_sha512_ctx c; uk_sha512_init(&c);
        uk_sha512_update(&c, d, n); uk_sha512_final(&c, out);
    }
}

/* ---- ECDSA P-256/P-384/P-521 验签 (phase7/9, Jacobian, a=-3) ---- */
typedef struct {
    int limbs;
    const uint32_t *p, *n, *b, *gx, *gy;
} uk_avb_ec_curve;
static const uint32_t UK_P256_P[] = {0xffffffffu,0xffffffffu,0xffffffffu,
    0x00000000u,0x00000000u,0x00000000u,0x00000001u,0xffffffffu};
static const uint32_t UK_P256_N[] = {0xfc632551u,0xf3b9cac2u,0xa7179e84u,
    0xbce6faadu,0xffffffffu,0xffffffffu,0x00000000u,0xffffffffu};
static const uint32_t UK_P256_B[] = {0x27d2604bu,0x3bce3c3eu,0xcc53b0f6u,
    0x651d06b0u,0x769886bcu,0xb3ebbd55u,0xaa3a93e7u,0x5ac635d8u};
static const uint32_t UK_P256_GX[] = {0xd898c296u,0xf4a13945u,0x2deb33a0u,
    0x77037d81u,0x63a440f2u,0xf8bce6e5u,0xe12c4247u,0x6b17d1f2u};
static const uint32_t UK_P256_GY[] = {0x37bf51f5u,0xcbb64068u,0x6b315eceu,
    0x2bce3357u,0x7c0f9e16u,0x8ee7eb4au,0xfe1a7f9bu,0x4fe342e2u};
static const uint32_t UK_P384_P[] = {0xffffffffu,0x00000000u,0x00000000u,
    0xffffffffu,0xfffffffeu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu};
static const uint32_t UK_P384_N[] = {0xccc52973u,0xecec196au,0x48b0a77au,
    0x581a0db2u,0xf4372ddfu,0xc7634d81u,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu};
static const uint32_t UK_P384_B[] = {0xd3ec2aefu,0x2a85c8edu,0x8a2ed19du,
    0xc656398du,0x5013875au,0x0314088fu,0xfe814112u,0x181d9c6eu,
    0xe3f82d19u,0x988e056bu,0xe23ee7e4u,0xb3312fa7u};
static const uint32_t UK_P384_GX[] = {0x72760ab7u,0x3a545e38u,0xbf55296cu,
    0x5502f25du,0x82542a38u,0x59f741e0u,0x8ba79b98u,0x6e1d3b62u,
    0xf320ad74u,0x8eb1c71eu,0xbe8b0537u,0xaa87ca22u};
static const uint32_t UK_P384_GY[] = {0x90ea0e5fu,0x7a431d7cu,0x1d7e819du,
    0x0a60b1ceu,0xb5f0b8c0u,0xe9da3113u,0x289a147cu,0xf8f41dbdu,
    0x9292dc29u,0x5d9e98bfu,0x96262c6fu,0x3617de4au};
static const uk_avb_ec_curve UK_EC_P256 = {8, UK_P256_P, UK_P256_N,
    UK_P256_B, UK_P256_GX, UK_P256_GY};
static const uk_avb_ec_curve UK_EC_P384 = {12, UK_P384_P, UK_P384_N,
    UK_P384_B, UK_P384_GX, UK_P384_GY};
/* P-521: p=2^521-1, 17 limb (顶 limb 9 bit), 坐标 66B */
static const uint32_t UK_P521_P[] = {0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0x000001ffu};
static const uint32_t UK_P521_N[] = {0x91386409u,0xbb6fb71eu,0x899c47aeu,
    0x3bb5c9b8u,0xf709a5d0u,0x7fcc0148u,0xbf2f966bu,0x51868783u,
    0xfffffffau,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0x000001ffu};
static const uint32_t UK_P521_B[] = {0x6b503f00u,0xef451fd4u,0x3d2c34f1u,
    0x3573df88u,0x3bb1bf07u,0x1652c0bdu,0xec7e937bu,0x56193951u,
    0x8ef109e1u,0xb8b48991u,0x99b315f3u,0xa2da725bu,0xb68540eeu,
    0x929a21a0u,0x8e1c9a1fu,0x953eb961u,0x00000051u};
static const uint32_t UK_P521_GX[] = {0xc2e5bd66u,0xf97e7e31u,0x856a429bu,
    0x3348b3c1u,0xa2ffa8deu,0xfe1dc127u,0xefe75928u,0xa14b5e77u,
    0x6b4d3dbau,0xf828af60u,0x053fb521u,0x9c648139u,0x2395b442u,
    0x9e3ecb66u,0x0404e9cdu,0x858e06b7u,0x000000c6u};
static const uint32_t UK_P521_GY[] = {0x9fd16650u,0x88be9476u,0xa272c240u,
    0x353c7086u,0x3fad0761u,0xc550b901u,0x5ef42640u,0x97ee7299u,
    0x273e662cu,0x17afbd17u,0x579b4468u,0x98f54449u,0x2c7d1bd9u,
    0x5c8a5fb4u,0x9a3bc004u,0x39296a78u,0x00000118u};
static const uk_avb_ec_curve UK_EC_P521 = {17, UK_P521_P, UK_P521_N,
    UK_P521_B, UK_P521_GX, UK_P521_GY};
#define UK_EC_MAX_LIMBS 17
static int uk_avb_ec_iszero(const uint32_t *a, int n) {
    uint32_t x = 0; int i;
    for (i = 0; i < n; i++) x |= a[i];
    return x == 0;
}
static void uk_avb_ec_from_be(uint32_t *r, const uint8_t *be, size_t be_n,
                          int n) {
    int i;
    memset(r, 0, sizeof(uint32_t) * (size_t)n);
    for (i = 0; i < n; i++) {
        size_t off = be_n >= (size_t)(4 * i + 4)
                         ? be_n - (size_t)(4 * i + 4) : 0;
        size_t take = be_n > (size_t)(4 * i)
                          ? be_n - (size_t)(4 * i) : 0;
        uint32_t v = 0; size_t j;
        if (take > 4) take = 4;
        for (j = 0; j < take; j++)
            v = (v << 8) | be[off + j];
        r[i] = v;
    }
}
/* r = (a - b) mod m, a,b < m */
static void uk_avb_ec_submod(uint32_t *r, const uint32_t *a,
                         const uint32_t *b, const uint32_t *m, int n) {
    uint32_t t[UK_EC_MAX_LIMBS];
    memcpy(t, a, sizeof(uint32_t) * (size_t)n);
    if (uk_avb_bn_cmp(a, b, n) < 0) {
        uint64_t carry = 0; int i;
        for (i = 0; i < n; i++) {
            uint64_t v = (uint64_t)t[i] + m[i] + carry;
            t[i] = (uint32_t)v; carry = v >> 32;
        }
    }
    uk_avb_bn_sub(t, b, n);
    memcpy(r, t, sizeof(uint32_t) * (size_t)n);
}
static void uk_avb_ec_invmod(uint32_t *r, const uint32_t *a,
                         const uint32_t *m, int n) {
    /* Fermat: a^(m-2) mod m (m 为素数 p 或阶 n) */
    uint32_t e[UK_EC_MAX_LIMBS], acc[UK_EC_MAX_LIMBS];
    int i, bit;
    memcpy(e, m, sizeof(uint32_t) * (size_t)n);
    { uint32_t two[UK_EC_MAX_LIMBS]; memset(two, 0, sizeof(two));
      two[0] = 2; uk_avb_bn_sub(e, two, n); }
    memset(acc, 0, sizeof(uint32_t) * (size_t)n); acc[0] = 1;
    for (i = n - 1; i >= 0; i--)
        for (bit = 31; bit >= 0; bit--) {
            uint32_t t[UK_EC_MAX_LIMBS];
            uk_avb_bn_mulmod(t, acc, acc, m, n);
            memcpy(acc, t, sizeof(uint32_t) * (size_t)n);
            if ((e[i] >> bit) & 1u) {
                uk_avb_bn_mulmod(t, acc, a, m, n);
                memcpy(acc, t, sizeof(uint32_t) * (size_t)n);
            }
        }
    memcpy(r, acc, sizeof(uint32_t) * (size_t)n);
}
typedef struct {
    uint32_t x[UK_EC_MAX_LIMBS], y[UK_EC_MAX_LIMBS], z[UK_EC_MAX_LIMBS];
    int inf;
} uk_avb_ec_point;
static void uk_avb_ec_fadd(const uk_avb_ec_curve *c, uint32_t *r,
                       const uint32_t *a, const uint32_t *b) {
    uk_avb_bn_addmod(r, a, b, c->p, c->limbs);
}
static void uk_avb_ec_fsub(const uk_avb_ec_curve *c, uint32_t *r,
                       const uint32_t *a, const uint32_t *b) {
    uk_avb_ec_submod(r, a, b, c->p, c->limbs);
}
static void uk_avb_ec_fmul(const uk_avb_ec_curve *c, uint32_t *r,
                       const uint32_t *a, const uint32_t *b) {
    uk_avb_bn_mulmod(r, a, b, c->p, c->limbs);
}
static void uk_avb_ec_double(const uk_avb_ec_curve *c, uk_avb_ec_point *r,
                         const uk_avb_ec_point *a) {
    uk_avb_ec_point t; int n = c->limbs;
    uint32_t s[UK_EC_MAX_LIMBS], m[UK_EC_MAX_LIMBS],
             u[UK_EC_MAX_LIMBS], v[UK_EC_MAX_LIMBS];
    if (a->inf || uk_avb_ec_iszero(a->y, n)) { r->inf = 1; return; }
    uk_avb_ec_fmul(c, u, a->y, a->y);              /* Y^2 */
    uk_avb_ec_fmul(c, s, a->x, u);
    uk_avb_ec_fadd(c, s, s, s); uk_avb_ec_fadd(c, s, s, s);   /* S=4XY^2 */
    uk_avb_ec_fmul(c, v, a->z, a->z);              /* Z^2 */
    uk_avb_ec_fsub(c, m, a->x, v);
    uk_avb_ec_fadd(c, u, a->x, v);
    uk_avb_ec_fmul(c, m, m, u);
    uk_avb_ec_fadd(c, u, m, m); uk_avb_ec_fadd(c, m, u, m);   /* M=3(X-Z^2)(X+Z^2) */
    uk_avb_ec_fmul(c, t.x, m, m);
    uk_avb_ec_fadd(c, u, s, s);
    uk_avb_ec_fsub(c, t.x, t.x, u);                /* X'=M^2-2S */
    uk_avb_ec_fsub(c, u, s, t.x);
    uk_avb_ec_fmul(c, t.y, m, u);
    uk_avb_ec_fmul(c, v, a->y, a->y);
    uk_avb_ec_fmul(c, v, v, v);
    uk_avb_ec_fadd(c, v, v, v); uk_avb_ec_fadd(c, v, v, v);
    uk_avb_ec_fadd(c, v, v, v);                    /* 8Y^4 */
    uk_avb_ec_fsub(c, t.y, t.y, v);
    uk_avb_ec_fmul(c, t.z, a->y, a->z);
    uk_avb_ec_fadd(c, t.z, t.z, t.z);
    t.inf = 0; *r = t;
}
static void uk_avb_ec_add(const uk_avb_ec_curve *c, uk_avb_ec_point *r,
                      const uk_avb_ec_point *a, const uk_avb_ec_point *b) {
    uk_avb_ec_point t; int n = c->limbs;
    uint32_t z1z1[UK_EC_MAX_LIMBS], z2z2[UK_EC_MAX_LIMBS],
             u1[UK_EC_MAX_LIMBS], u2[UK_EC_MAX_LIMBS],
             s1[UK_EC_MAX_LIMBS], s2[UK_EC_MAX_LIMBS],
             h[UK_EC_MAX_LIMBS], rr[UK_EC_MAX_LIMBS],
             u[UK_EC_MAX_LIMBS], v[UK_EC_MAX_LIMBS];
    if (a->inf) { *r = *b; return; }
    if (b->inf) { *r = *a; return; }
    uk_avb_ec_fmul(c, z1z1, a->z, a->z);
    uk_avb_ec_fmul(c, z2z2, b->z, b->z);
    uk_avb_ec_fmul(c, u1, a->x, z2z2);
    uk_avb_ec_fmul(c, u2, b->x, z1z1);
    uk_avb_ec_fmul(c, s1, b->z, z2z2); uk_avb_ec_fmul(c, s1, a->y, s1);
    uk_avb_ec_fmul(c, s2, a->z, z1z1); uk_avb_ec_fmul(c, s2, b->y, s2);
    if (uk_avb_bn_cmp(u1, u2, n) == 0) {
        if (uk_avb_bn_cmp(s1, s2, n) != 0) { r->inf = 1; return; }
        uk_avb_ec_double(c, r, a); return;
    }
    uk_avb_ec_fsub(c, h, u2, u1);
    uk_avb_ec_fsub(c, rr, s2, s1);
    uk_avb_ec_fmul(c, u, h, h);                    /* H^2 */
    uk_avb_ec_fmul(c, v, u1, u);                   /* U1H^2 */
    uk_avb_ec_fmul(c, t.x, rr, rr);
    uk_avb_ec_fmul(c, u, u, h);                    /* H^3 */
    uk_avb_ec_fsub(c, t.x, t.x, u);
    uk_avb_ec_fadd(c, u, v, v);
    uk_avb_ec_fsub(c, t.x, t.x, u);                /* X3=R^2-H^3-2U1H^2 */
    uk_avb_ec_fsub(c, u, v, t.x);
    uk_avb_ec_fmul(c, t.y, rr, u);
    uk_avb_ec_fmul(c, u, s1, h); uk_avb_ec_fmul(c, u, u, h);
    uk_avb_ec_fmul(c, u, u, h);                    /* S1H^3 */
    uk_avb_ec_fsub(c, t.y, t.y, u);
    uk_avb_ec_fmul(c, t.z, h, a->z);
    uk_avb_ec_fmul(c, t.z, t.z, b->z);
    t.inf = 0; *r = t;
}
static void uk_avb_ec_mul(const uk_avb_ec_curve *c, uk_avb_ec_point *r,
                      const uint32_t *k, const uint32_t *qx,
                      const uint32_t *qy) {
    uk_avb_ec_point acc, base; int i, bit, n = c->limbs;
    memset(&acc, 0, sizeof(acc)); acc.inf = 1;
    memset(&base, 0, sizeof(base));
    memcpy(base.x, qx, sizeof(uint32_t) * (size_t)n);
    memcpy(base.y, qy, sizeof(uint32_t) * (size_t)n);
    base.z[0] = 1; base.inf = 0;
    for (i = n - 1; i >= 0; i--)
        for (bit = 31; bit >= 0; bit--) {
            uk_avb_ec_double(c, &acc, &acc);
            if ((k[i] >> bit) & 1u) uk_avb_ec_add(c, &acc, &acc, &base);
        }
    *r = acc;
}
/* DER INTEGER -> limbs, 须正且 < n。0 ok。 */
static int uk_avb_ec_der_int(const uk_avb_der *o, uint32_t *r,
                         const uk_avb_ec_curve *c) {
    const uint8_t *v = o->val; size_t vn = o->val_n;
    if (o->tag != 0x02 || !vn) return -1;
    if (v[0] & 0x80) return -1;                /* 负数拒绝 */
    if (vn > 1 && v[0] == 0 && !(v[1] & 0x80)) return -1; /* 非最简 */
    while (vn > 1 && v[0] == 0) { v++; vn--; }
    if (vn > (size_t)c->limbs * 4) return -1;
    uk_avb_ec_from_be(r, v, vn, c->limbs);
    if (uk_avb_ec_iszero(r, c->limbs) ||
        uk_avb_bn_cmp(r, c->n, c->limbs) >= 0) return -1;
    return 0;
}
/* ECDSA 验签: digest 为消息摘要 (hlen 32/48/64, 按曲线位宽截断)。
 * 0 ok / -1 不符或格式非法。 */
static int uk_avb_ecdsa_verify(int key_kind, const uint8_t *qx_be,
                           const uint8_t *qy_be, const uint8_t *digest,
                           int hlen, const uint8_t *sig, size_t sig_n) {
    const uk_avb_ec_curve *c = key_kind == 1 ? &UK_EC_P256
                             : key_kind == 2 ? &UK_EC_P384 : &UK_EC_P521;
    int n = c->limbs;
    uint32_t qx[UK_EC_MAX_LIMBS], qy[UK_EC_MAX_LIMBS],
             r[UK_EC_MAX_LIMBS], s[UK_EC_MAX_LIMBS],
             z[UK_EC_MAX_LIMBS], w[UK_EC_MAX_LIMBS],
             u1[UK_EC_MAX_LIMBS], u2[UK_EC_MAX_LIMBS],
             lhs[UK_EC_MAX_LIMBS], rhs[UK_EC_MAX_LIMBS],
             t[UK_EC_MAX_LIMBS];
    uk_avb_ec_point p1, p2, sum;
    const uint8_t *p = sig, *end = sig + sig_n;
    uk_avb_der seq, ri, si;
    /* 坐标字节宽: P-521 为 66 (非 17*4=68), z 取摘要左端
     * min(hlen, coord) 字节 (521 bit 曲线摘要最宽 512 全取) */
    size_t coord = key_kind == 1 ? 32 : key_kind == 2 ? 48 : 66;
    if (uk_avb_der_read(&p, end, &seq) || seq.tag != 0x30 ||
        p != end) return -1;
    p = seq.val; end = seq.val + seq.val_n;
    if (uk_avb_der_read(&p, end, &ri) ||
        uk_avb_ec_der_int(&ri, r, c)) return -1;
    if (uk_avb_der_read(&p, end, &si) ||
        uk_avb_ec_der_int(&si, s, c)) return -1;
    if (p != end) return -1;
    uk_avb_ec_from_be(qx, qx_be, coord, n);
    uk_avb_ec_from_be(qy, qy_be, coord, n);
    if (uk_avb_bn_cmp(qx, c->p, n) >= 0 ||
        uk_avb_bn_cmp(qy, c->p, n) >= 0) return -1;
    uk_avb_ec_fmul(c, lhs, qy, qy);                /* y^2 = x^3-3x+b ? */
    uk_avb_ec_fmul(c, rhs, qx, qx);
    uk_avb_ec_fmul(c, rhs, rhs, qx);
    uk_avb_ec_fadd(c, t, qx, qx); uk_avb_ec_fadd(c, t, t, qx);
    uk_avb_ec_fsub(c, rhs, rhs, t);
    uk_avb_ec_fadd(c, rhs, rhs, c->b);
    if (uk_avb_bn_cmp(lhs, rhs, n) != 0) return -1; /* 公钥不在曲线上 */
    uk_avb_ec_from_be(z, digest,
                  (size_t)hlen < coord ? (size_t)hlen : coord, n);
    while (uk_avb_bn_cmp(z, c->n, n) >= 0)
        uk_avb_bn_sub(z, c->n, n);
    uk_avb_ec_invmod(w, s, c->n, n);
    uk_avb_bn_mulmod(u1, z, w, c->n, n);
    uk_avb_bn_mulmod(u2, r, w, c->n, n);
    uk_avb_ec_mul(c, &p1, u1, c->gx, c->gy);
    uk_avb_ec_mul(c, &p2, u2, qx, qy);
    uk_avb_ec_add(c, &sum, &p1, &p2);
    if (sum.inf) return -1;
    uk_avb_ec_invmod(t, sum.z, c->p, n);
    uk_avb_ec_fmul(c, t, t, t);
    uk_avb_ec_fmul(c, lhs, sum.x, t);              /* 仿射 x */
    while (uk_avb_bn_cmp(lhs, c->n, n) >= 0)
        uk_avb_bn_sub(lhs, c->n, n);
    return uk_avb_bn_cmp(lhs, r, n) == 0 ? 0 : -1;
}


/* ---- Ed25519 验签 (phase10, RFC 8032, 扩展坐标 a=-1) ---- */
#define UK_ED_LIMBS 8
static const uint32_t UK_ED_P[UK_ED_LIMBS] = {0xffffffedu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0x7fffffffu};
static const uint32_t UK_ED_D[UK_ED_LIMBS] = {0x135978a3u,0x75eb4dcau,
    0x4141d8abu,0x00700a4du,0x7779e898u,0x8cc74079u,0x2b6ffe73u,
    0x52036ceeu};
static const uint32_t UK_ED_I[UK_ED_LIMBS] = {0x4a0ea0b0u,0xc4ee1b27u,
    0xad2fe478u,0x2f431806u,0x3dfbd7a7u,0x2b4d0099u,0x4fc1df0bu,
    0x2b832480u};
static const uint32_t UK_ED_L[UK_ED_LIMBS] = {0x5cf5d3edu,0x5812631au,
    0xa2f79cd6u,0x14def9deu,0,0,0,0x10000000u};
typedef struct {
    uint32_t x[UK_ED_LIMBS], y[UK_ED_LIMBS], z[UK_ED_LIMBS],
             t[UK_ED_LIMBS];
} uk_ed_point;
static void uk_ed_fadd(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uk_avb_bn_addmod(r, a, b, UK_ED_P, UK_ED_LIMBS);
}
static void uk_ed_fsub(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uk_avb_ec_submod(r, a, b, UK_ED_P, UK_ED_LIMBS);
}
static void uk_ed_fmul(uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uk_avb_bn_mulmod(r, a, b, UK_ED_P, UK_ED_LIMBS);
}
static void uk_ed_pow(uint32_t *r, const uint32_t *a, const uint32_t *e) {
    uint32_t acc[UK_ED_LIMBS], t[UK_ED_LIMBS];
    int i, bit;
    memset(acc, 0, sizeof(acc)); acc[0] = 1;
    for (i = UK_ED_LIMBS - 1; i >= 0; i--)
        for (bit = 31; bit >= 0; bit--) {
            uk_ed_fmul(t, acc, acc);
            memcpy(acc, t, sizeof(acc));
            if ((e[i] >> bit) & 1u) {
                uk_ed_fmul(t, acc, a);
                memcpy(acc, t, sizeof(acc));
            }
        }
    memcpy(r, acc, sizeof(acc));
}
static void uk_ed_from_le(uint32_t *r, const uint8_t *le) {
    int i;
    for (i = 0; i < UK_ED_LIMBS; i++)
        r[i] = (uint32_t)le[4 * i] | ((uint32_t)le[4 * i + 1] << 8) |
               ((uint32_t)le[4 * i + 2] << 16) |
               ((uint32_t)le[4 * i + 3] << 24);
}
/* 解码压缩点 (y 小端 + x 符号位)。0 ok / -1 非法或非正典。 */
static int uk_ed_decode(uk_ed_point *pt, const uint8_t *enc) {
    static const uint32_t exp_sqrt[UK_ED_LIMBS] = {0xfffffffdU,
        0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
        0xffffffffu,0x0fffffffu}; /* (p-5)/8 = 2^252-3 */
    uint32_t y[UK_ED_LIMBS], u[UK_ED_LIMBS], v[UK_ED_LIMBS],
             x[UK_ED_LIMBS], t[UK_ED_LIMBS], t2[UK_ED_LIMBS];
    uint32_t one[UK_ED_LIMBS];
    int sign = (enc[31] >> 7) & 1;
    memset(one, 0, sizeof(one)); one[0] = 1;
    uk_ed_from_le(y, enc);
    y[UK_ED_LIMBS - 1] &= 0x7fffffffu;
    if (uk_avb_bn_cmp(y, UK_ED_P, UK_ED_LIMBS) >= 0) return -1;
    uk_ed_fmul(t, y, y);
    uk_ed_fsub(u, t, one);                 /* u = y^2-1 */
    uk_ed_fmul(v, UK_ED_D, t);
    uk_ed_fadd(v, v, one);                 /* v = d y^2+1 */
    uk_ed_fmul(t, v, v);
    uk_ed_fmul(t, t, v);                   /* v^3 */
    uk_ed_fmul(x, u, t);
    uk_ed_fmul(t2, t, t);
    uk_ed_fmul(t2, t2, v);                 /* v^7 */
    uk_ed_fmul(t2, u, t2);
    uk_ed_pow(t2, t2, exp_sqrt);
    uk_ed_fmul(x, x, t2);                  /* x = u v^3 (u v^7)^((p-5)/8) */
    uk_ed_fmul(t, x, x);
    uk_ed_fmul(t, t, v);                   /* v x^2 */
    if (uk_avb_bn_cmp(t, u, UK_ED_LIMBS) != 0) {
        uk_ed_fsub(t2, UK_ED_P, u);        /* -u (u=0 时为 p, 不等) */
        if (uk_avb_bn_cmp(t, t2, UK_ED_LIMBS) != 0) return -1;
        uk_ed_fmul(x, x, UK_ED_I);
    }
    if (uk_avb_ec_iszero(x, UK_ED_LIMBS) && sign) return -1;
    if ((int)(x[0] & 1u) != sign) uk_ed_fsub(x, UK_ED_P, x);
    memcpy(pt->x, x, sizeof(x));
    memcpy(pt->y, y, sizeof(y));
    memset(pt->z, 0, sizeof(pt->z)); pt->z[0] = 1;
    uk_ed_fmul(pt->t, x, y);
    return 0;
}
static void uk_ed_add(uk_ed_point *r, const uk_ed_point *a,
                      const uk_ed_point *b) {
    uk_ed_point t;
    uint32_t A[UK_ED_LIMBS], B[UK_ED_LIMBS], C[UK_ED_LIMBS],
             D[UK_ED_LIMBS], E[UK_ED_LIMBS], F[UK_ED_LIMBS],
             G[UK_ED_LIMBS], H[UK_ED_LIMBS], u[UK_ED_LIMBS],
             v[UK_ED_LIMBS];
    uk_ed_fsub(u, a->y, a->x); uk_ed_fsub(v, b->y, b->x);
    uk_ed_fmul(A, u, v);
    uk_ed_fadd(u, a->y, a->x); uk_ed_fadd(v, b->y, b->x);
    uk_ed_fmul(B, u, v);
    uk_ed_fmul(C, a->t, b->t);
    uk_ed_fmul(C, C, UK_ED_D);
    uk_ed_fadd(C, C, C);                   /* C = 2 d T1 T2 */
    uk_ed_fmul(D, a->z, b->z);
    uk_ed_fadd(D, D, D);                   /* D = 2 Z1 Z2 */
    uk_ed_fsub(E, B, A);
    uk_ed_fsub(F, D, C);
    uk_ed_fadd(G, D, C);
    uk_ed_fadd(H, B, A);
    uk_ed_fmul(t.x, E, F);
    uk_ed_fmul(t.y, G, H);
    uk_ed_fmul(t.t, E, H);
    uk_ed_fmul(t.z, F, G);
    *r = t;
}
static void uk_ed_double(uk_ed_point *r, const uk_ed_point *a) {
    uk_ed_point t;
    uint32_t A[UK_ED_LIMBS], B[UK_ED_LIMBS], C[UK_ED_LIMBS],
             D[UK_ED_LIMBS], E[UK_ED_LIMBS], F[UK_ED_LIMBS],
             G[UK_ED_LIMBS], H[UK_ED_LIMBS], u[UK_ED_LIMBS];
    uk_ed_fmul(A, a->x, a->x);
    uk_ed_fmul(B, a->y, a->y);
    uk_ed_fmul(C, a->z, a->z);
    uk_ed_fadd(C, C, C);
    uk_ed_fsub(D, UK_ED_P, A);             /* D = -A (A=0 时为 p) */
    if (uk_avb_ec_iszero(A, UK_ED_LIMBS)) memset(D, 0, sizeof(D));
    uk_ed_fadd(u, a->x, a->y);
    uk_ed_fmul(E, u, u);
    uk_ed_fsub(E, E, A);
    uk_ed_fsub(E, E, B);
    uk_ed_fadd(G, D, B);
    uk_ed_fsub(F, G, C);
    uk_ed_fsub(H, D, B);
    uk_ed_fmul(t.x, E, F);
    uk_ed_fmul(t.y, G, H);
    uk_ed_fmul(t.t, E, H);
    uk_ed_fmul(t.z, F, G);
    *r = t;
}
static void uk_ed_mul(uk_ed_point *r, const uk_ed_point *base,
                      const uint32_t *k) {
    uk_ed_point acc, cur = *base;
    int i, bit;
    memset(&acc, 0, sizeof(acc));
    acc.y[0] = 1; acc.z[0] = 1;            /* 单位元 */
    for (i = 0; i < UK_ED_LIMBS; i++)
        for (bit = 0; bit < 32; bit++) {
            if ((k[i] >> bit) & 1u) uk_ed_add(&acc, &acc, &cur);
            uk_ed_double(&cur, &cur);
        }
    *r = acc;
}
static int uk_ed_small_order(const uk_ed_point *a) {
    uk_ed_point t = *a;
    uk_ed_double(&t, &t);
    uk_ed_double(&t, &t);
    uk_ed_double(&t, &t);                  /* [8]P */
    return uk_avb_ec_iszero(t.x, UK_ED_LIMBS) &&
           uk_avb_bn_cmp(t.y, t.z, UK_ED_LIMBS) == 0;
}
/* Ed25519 验签: [S]B = R + [SHA512(R||A||M) mod L]A, S<L,
 * A/R 非小阶。0 ok / -1 不符或格式非法。非常数时间。 */
static int uk_avb_ed25519_verify(const uint8_t *pub, const uint8_t *msg,
                                 size_t msg_n, const uint8_t *sig,
                                 size_t sig_n) {
    static const uint8_t base_enc[32] = {0x58,0x66,0x66,0x66,0x66,0x66,
        0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
        0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
        0x66,0x66};
    uk_ed_point A, R, B, lhs, rhs, ka;
    uint32_t S[UK_ED_LIMBS], k[UK_ED_LIMBS], one[UK_ED_LIMBS];
    uint32_t t1[UK_ED_LIMBS], t2[UK_ED_LIMBS];
    uint8_t hash[64];
    uk_sha512_ctx c;
    int i, bit;
    if (sig_n != 64) return -1;
    uk_ed_from_le(S, sig + 32);
    if (uk_avb_bn_cmp(S, UK_ED_L, UK_ED_LIMBS) >= 0) return -1;
    if (uk_ed_decode(&A, pub) || uk_ed_decode(&R, sig) ||
        uk_ed_decode(&B, base_enc)) return -1;
    if (uk_ed_small_order(&A) || uk_ed_small_order(&R)) return -1;
    uk_sha512_init(&c);
    uk_sha512_update(&c, sig, 32);
    uk_sha512_update(&c, pub, 32);
    uk_sha512_update(&c, msg, msg_n);
    uk_sha512_final(&c, hash);
    memset(k, 0, sizeof(k));
    memset(one, 0, sizeof(one)); one[0] = 1;
    for (i = 63; i >= 0; i--)
        for (bit = 7; bit >= 0; bit--) {
            uk_avb_bn_addmod(k, k, k, UK_ED_L, UK_ED_LIMBS);
            if ((hash[i] >> bit) & 1)
                uk_avb_bn_addmod(k, k, one, UK_ED_L, UK_ED_LIMBS);
        }
    uk_ed_mul(&lhs, &B, S);
    uk_ed_mul(&ka, &A, k);
    uk_ed_add(&rhs, &R, &ka);
    uk_ed_fmul(t1, lhs.x, rhs.z);
    uk_ed_fmul(t2, rhs.x, lhs.z);
    if (uk_avb_bn_cmp(t1, t2, UK_ED_LIMBS) != 0) return -1;
    uk_ed_fmul(t1, lhs.y, rhs.z);
    uk_ed_fmul(t2, rhs.y, lhs.z);
    return uk_avb_bn_cmp(t1, t2, UK_ED_LIMBS) == 0 ? 0 : -1;
}

/* ---- SHAKE256 (phase23, FIPS 202 Keccak-f[1600], rate 136B) ---- */
typedef struct { uint64_t st[25]; size_t pos; int squeezing; }
    uk_shake256_ctx;
static uint64_t uk_keccak_rotl(uint64_t x, int n) {
    return n ? (x << n) | (x >> (64 - n)) : x;
}
static void uk_keccak_f1600(uint64_t st[25]) {
    static const uint64_t RC[24] = {
        0x0000000000000001ULL,0x0000000000008082ULL,
        0x800000000000808aULL,0x8000000080008000ULL,
        0x000000000000808bULL,0x0000000080000001ULL,
        0x8000000080008081ULL,0x8000000000008009ULL,
        0x000000000000008aULL,0x0000000000000088ULL,
        0x0000000080008009ULL,0x000000008000000aULL,
        0x000000008000808bULL,0x800000000000008bULL,
        0x8000000000008089ULL,0x8000000000008003ULL,
        0x8000000000008002ULL,0x8000000000000080ULL,
        0x000000000000800aULL,0x800000008000000aULL,
        0x8000000080008081ULL,0x8000000000008080ULL,
        0x0000000080000001ULL,0x8000000080008008ULL};
    static const int RHO[25] = {0,1,62,28,27,36,44,6,55,20,3,10,43,
        25,39,41,45,15,21,8,18,2,61,56,14};
    static const int PI[25] = {0,10,20,5,15,16,1,11,21,6,7,17,2,12,
        22,23,8,18,3,13,14,24,9,19,4};
    int round, x, y;
    for (round = 0; round < 24; round++) {
        uint64_t c[5], d[5], b[25];
        for (x = 0; x < 5; x++)
            c[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20];
        for (x = 0; x < 5; x++)
            d[x] = c[(x+4)%5] ^ uk_keccak_rotl(c[(x+1)%5], 1);
        for (x = 0; x < 5; x++)
            for (y = 0; y < 5; y++) st[x+5*y] ^= d[x];
        for (x = 0; x < 25; x++)
            b[PI[x]] = uk_keccak_rotl(st[x], RHO[x]);
        for (x = 0; x < 5; x++)
            for (y = 0; y < 5; y++)
                st[x+5*y] = b[x+5*y] ^
                    ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]);
        st[0] ^= RC[round];
    }
}
static void uk_shake256_init(uk_shake256_ctx *c) {
    memset(c, 0, sizeof(*c));
}
static void uk_shake256_absorb_byte(uk_shake256_ctx *c, uint8_t v) {
    c->st[c->pos / 8] ^= (uint64_t)v << (8 * (c->pos % 8));
    if (++c->pos == 136) { uk_keccak_f1600(c->st); c->pos = 0; }
}
static void uk_shake256_update(uk_shake256_ctx *c, const uint8_t *d,
                               size_t n) {
    size_t i;
    for (i = 0; i < n; i++) uk_shake256_absorb_byte(c, d[i]);
}
static void uk_shake256_final(uk_shake256_ctx *c, uint8_t *out,
                              size_t out_n) {
    size_t i;
    /* 后缀 0x1F + pad10*1 (末字节最高位) */
    c->st[c->pos / 8] ^= (uint64_t)0x1f << (8 * (c->pos % 8));
    c->st[135 / 8] ^= (uint64_t)0x80 << (8 * (135 % 8));
    uk_keccak_f1600(c->st);
    c->pos = 0; c->squeezing = 1;
    for (i = 0; i < out_n; i++) {
        if (c->pos == 136) { uk_keccak_f1600(c->st); c->pos = 0; }
        out[i] = (uint8_t)(c->st[c->pos / 8] >> (8 * (c->pos % 8)));
        c->pos++;
    }
}
static void uk_shake256_buf(const uint8_t *d, size_t n, uint8_t *out,
                            size_t out_n) {
    uk_shake256_ctx c;
    uk_shake256_init(&c);
    uk_shake256_update(&c, d, n);
    uk_shake256_final(&c, out, out_n);
}

/* ---- Ed448 验签 (phase23, RFC 8032, 扩展坐标 a=1) ---- */
#define UK_ED448_LIMBS 14
static const uint32_t UK_ED448_P[UK_ED448_LIMBS] = {0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xfffffffeu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu};
static const uint32_t UK_ED448_D[UK_ED448_LIMBS] = {0xffff6756u,
    0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xfffffffeu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0xffffffffu}; /* d = -39081 mod p */
static const uint32_t UK_ED448_L[UK_ED448_LIMBS] = {0xab5844f3u,
    0x2378c292u,0x8dc58f55u,0x216cc272u,0xaed63690u,0xc44edb49u,
    0x7cca23e9u,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
    0xffffffffu,0xffffffffu,0x3fffffffu};
typedef struct {
    uint32_t x[UK_ED448_LIMBS], y[UK_ED448_LIMBS],
             z[UK_ED448_LIMBS], t[UK_ED448_LIMBS];
} uk_ed448_point;
/* p 顶 limb 全 1, 通用 addmod 的 448 bit 进位会溢出,
 * 故自写: 进位时 r += 2^448-p = 2^224+1 (phase23)。 */
static void uk_ed448_fadd(uint32_t *r, const uint32_t *a,
                          const uint32_t *b) {
    uint64_t carry = 0; int i;
    for (i = 0; i < UK_ED448_LIMBS; i++) {
        uint64_t v = (uint64_t)a[i] + b[i] + carry;
        r[i] = (uint32_t)v; carry = v >> 32;
    }
    if (carry) {
        uint64_t v = (uint64_t)r[0] + 1;
        r[0] = (uint32_t)v; carry = v >> 32;
        for (i = 1; i < 7 && carry; i++) {
            v = (uint64_t)r[i] + carry;
            r[i] = (uint32_t)v; carry = v >> 32;
        }
        v = (uint64_t)r[7] + 1 + carry;
        r[7] = (uint32_t)v; carry = v >> 32;
        for (i = 8; i < UK_ED448_LIMBS && carry; i++) {
            v = (uint64_t)r[i] + carry;
            r[i] = (uint32_t)v; carry = v >> 32;
        }
    } else if (uk_avb_bn_cmp(r, UK_ED448_P, UK_ED448_LIMBS) >= 0)
        uk_avb_bn_sub(r, UK_ED448_P, UK_ED448_LIMBS);
}
static void uk_ed448_fsub(uint32_t *r, const uint32_t *a,
                          const uint32_t *b) {
    uk_avb_ec_submod(r, a, b, UK_ED448_P, UK_ED448_LIMBS);
}
static void uk_ed448_fmul(uint32_t *r, const uint32_t *a,
                          const uint32_t *b) {
    uint32_t acc[UK_ED448_LIMBS], cur[UK_ED448_LIMBS];
    int i, bit;
    memset(acc, 0, sizeof(acc));
    memcpy(cur, a, sizeof(cur));
    for (i = 0; i < UK_ED448_LIMBS; i++)
        for (bit = 0; bit < 32; bit++) {
            if ((b[i] >> bit) & 1u) uk_ed448_fadd(acc, acc, cur);
            if (i == UK_ED448_LIMBS - 1 && bit == 31) break;
            uk_ed448_fadd(cur, cur, cur);
        }
    memcpy(r, acc, sizeof(acc));
}
static void uk_ed448_pow(uint32_t *r, const uint32_t *a,
                         const uint32_t *e) {
    uint32_t acc[UK_ED448_LIMBS], t[UK_ED448_LIMBS];
    int i, bit;
    memset(acc, 0, sizeof(acc)); acc[0] = 1;
    for (i = UK_ED448_LIMBS - 1; i >= 0; i--)
        for (bit = 31; bit >= 0; bit--) {
            uk_ed448_fmul(t, acc, acc);
            memcpy(acc, t, sizeof(acc));
            if ((e[i] >> bit) & 1u) {
                uk_ed448_fmul(t, acc, a);
                memcpy(acc, t, sizeof(acc));
            }
        }
    memcpy(r, acc, sizeof(acc));
}
static void uk_ed448_from_le(uint32_t *r, const uint8_t *le) {
    int i;
    for (i = 0; i < UK_ED448_LIMBS; i++)
        r[i] = (uint32_t)le[4 * i] | ((uint32_t)le[4 * i + 1] << 8) |
               ((uint32_t)le[4 * i + 2] << 16) |
               ((uint32_t)le[4 * i + 3] << 24);
}
/* 解码压缩点 (y 小端 448 bit + x 符号位)。0 ok / -1 非法。 */
static int uk_ed448_decode(uk_ed448_point *pt, const uint8_t *enc) {
    static const uint32_t exp_sqrt[UK_ED448_LIMBS] = {0,0,0,0,0,0,
        0xc0000000u,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
        0xffffffffu,0xffffffffu,0x3fffffffu}; /* (p+1)/4 */
    static const uint32_t exp_inv[UK_ED448_LIMBS] = {0xfffffffdu,
        0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,0xffffffffu,
        0xffffffffu,0xfffffffeu,0xffffffffu,0xffffffffu,0xffffffffu,
        0xffffffffu,0xffffffffu,0xffffffffu}; /* p-2 */
    uint32_t y[UK_ED448_LIMBS], u[UK_ED448_LIMBS], v[UK_ED448_LIMBS],
             x[UK_ED448_LIMBS], t[UK_ED448_LIMBS];
    uint32_t one[UK_ED448_LIMBS];
    int sign = (enc[56] >> 7) & 1;
    if (enc[56] & 0x7f) return -1; /* y 须 < 2^448 正典 */
    memset(one, 0, sizeof(one)); one[0] = 1;
    uk_ed448_from_le(y, enc);
    if (uk_avb_bn_cmp(y, UK_ED448_P, UK_ED448_LIMBS) >= 0) return -1;
    uk_ed448_fmul(t, y, y);
    uk_ed448_fsub(u, t, one);              /* u = y^2-1 */
    uk_ed448_fmul(v, UK_ED448_D, t);
    uk_ed448_fsub(v, v, one);              /* v = d y^2-1 */
    uk_ed448_pow(t, v, exp_inv);           /* v^-1 (v=0 时为 0) */
    uk_ed448_fmul(x, u, t);                /* x^2 = u/v */
    uk_ed448_pow(x, x, exp_sqrt);
    uk_ed448_fmul(t, x, x);
    uk_ed448_fmul(t, t, v);                /* v x^2 须 = u */
    if (uk_avb_bn_cmp(t, u, UK_ED448_LIMBS) != 0) return -1;
    if (uk_avb_ec_iszero(x, UK_ED448_LIMBS) && sign) return -1;
    if ((int)(x[0] & 1u) != sign) uk_ed448_fsub(x, UK_ED448_P, x);
    memcpy(pt->x, x, sizeof(x));
    memcpy(pt->y, y, sizeof(y));
    memset(pt->z, 0, sizeof(pt->z)); pt->z[0] = 1;
    uk_ed448_fmul(pt->t, x, y);
    return 0;
}
static void uk_ed448_add(uk_ed448_point *r, const uk_ed448_point *a,
                         const uk_ed448_point *b) {
    uk_ed448_point t;
    uint32_t A[UK_ED448_LIMBS], B[UK_ED448_LIMBS], C[UK_ED448_LIMBS],
             D[UK_ED448_LIMBS], E[UK_ED448_LIMBS], F[UK_ED448_LIMBS],
             G[UK_ED448_LIMBS], H[UK_ED448_LIMBS], u[UK_ED448_LIMBS],
             v[UK_ED448_LIMBS];
    uk_ed448_fmul(A, a->x, b->x);
    uk_ed448_fmul(B, a->y, b->y);
    uk_ed448_fmul(C, a->t, b->t);
    uk_ed448_fmul(C, C, UK_ED448_D);       /* C = d T1 T2 */
    uk_ed448_fmul(D, a->z, b->z);
    uk_ed448_fadd(u, a->x, a->y);
    uk_ed448_fadd(v, b->x, b->y);
    uk_ed448_fmul(E, u, v);
    uk_ed448_fsub(E, E, A);
    uk_ed448_fsub(E, E, B);                /* E = (X1+Y1)(X2+Y2)-A-B */
    uk_ed448_fsub(F, D, C);
    uk_ed448_fadd(G, D, C);
    uk_ed448_fsub(H, B, A);                /* H = B - aA, a=1 */
    uk_ed448_fmul(t.x, E, F);
    uk_ed448_fmul(t.y, G, H);
    uk_ed448_fmul(t.t, E, H);
    uk_ed448_fmul(t.z, F, G);
    *r = t;
}
static void uk_ed448_double(uk_ed448_point *r,
                            const uk_ed448_point *a) {
    uk_ed448_point t;
    uint32_t A[UK_ED448_LIMBS], B[UK_ED448_LIMBS], C[UK_ED448_LIMBS],
             E[UK_ED448_LIMBS], F[UK_ED448_LIMBS], G[UK_ED448_LIMBS],
             H[UK_ED448_LIMBS], u[UK_ED448_LIMBS];
    uk_ed448_fmul(A, a->x, a->x);
    uk_ed448_fmul(B, a->y, a->y);
    uk_ed448_fmul(C, a->z, a->z);
    uk_ed448_fadd(C, C, C);                /* C = 2 Z^2 */
    uk_ed448_fadd(u, a->x, a->y);
    uk_ed448_fmul(E, u, u);
    uk_ed448_fsub(E, E, A);
    uk_ed448_fsub(E, E, B);                /* E = (X+Y)^2-A-B */
    uk_ed448_fadd(G, A, B);                /* G = aA+B, a=1 */
    uk_ed448_fsub(F, G, C);
    uk_ed448_fsub(H, A, B);                /* H = aA-B */
    uk_ed448_fmul(t.x, E, F);
    uk_ed448_fmul(t.y, G, H);
    uk_ed448_fmul(t.t, E, H);
    uk_ed448_fmul(t.z, F, G);
    *r = t;
}
static void uk_ed448_mul(uk_ed448_point *r, const uk_ed448_point *base,
                         const uint32_t *k) {
    uk_ed448_point acc, cur = *base;
    int i, bit;
    memset(&acc, 0, sizeof(acc));
    acc.y[0] = 1; acc.z[0] = 1;            /* 单位元 */
    for (i = 0; i < UK_ED448_LIMBS; i++)
        for (bit = 0; bit < 32; bit++) {
            if ((k[i] >> bit) & 1u) uk_ed448_add(&acc, &acc, &cur);
            uk_ed448_double(&cur, &cur);
        }
    *r = acc;
}
static int uk_ed448_small_order(const uk_ed448_point *a) {
    uk_ed448_point t = *a;
    uk_ed448_double(&t, &t);
    uk_ed448_double(&t, &t);               /* [4]P, 余因子 4 */
    return uk_avb_ec_iszero(t.x, UK_ED448_LIMBS) &&
           uk_avb_bn_cmp(t.y, t.z, UK_ED448_LIMBS) == 0;
}
/* Ed448 验签: [S]B = R + [SHAKE256(dom4||R||A||M,114) mod L]A,
 * 空上下文, S<L, A/R 非小阶。0 ok / -1 不符或格式非法。 */
static int uk_avb_ed448_verify(const uint8_t *pub, const uint8_t *msg,
                               size_t msg_n, const uint8_t *sig,
                               size_t sig_n) {
    static const uint8_t base_enc[57] = {0x14,0xfa,0x30,0xf2,0x5b,
        0x79,0x08,0x98,0xad,0xc8,0xd7,0x4e,0x2c,0x13,0xbd,0xfd,0xc4,
        0x39,0x7c,0xe6,0x1c,0xff,0xd3,0x3a,0xd7,0xc2,0xa0,0x05,0x1e,
        0x9c,0x78,0x87,0x40,0x98,0xa3,0x6c,0x73,0x73,0xea,0x4b,0x62,
        0xc7,0xc9,0x56,0x37,0x20,0x76,0x88,0x24,0xbc,0xb6,0x6e,0x71,
        0x46,0x3f,0x69,0x00};
    static const uint8_t dom4[10] = {'S','i','g','E','d','4','4','8',
        0, 0}; /* phflag=0, ctx 空 */
    uk_ed448_point A, R, B, lhs, rhs, ka;
    uint32_t S[UK_ED448_LIMBS], k[UK_ED448_LIMBS], one[UK_ED448_LIMBS];
    uint32_t t1[UK_ED448_LIMBS], t2[UK_ED448_LIMBS];
    uint8_t hash[114];
    uk_shake256_ctx c;
    int i, bit;
    if (sig_n != 114) return -1;
    uk_ed448_from_le(S, sig + 57);
    if (sig[113] != 0 ||
        uk_avb_bn_cmp(S, UK_ED448_L, UK_ED448_LIMBS) >= 0) return -1;
    if (uk_ed448_decode(&A, pub) || uk_ed448_decode(&R, sig) ||
        uk_ed448_decode(&B, base_enc)) return -1;
    if (uk_ed448_small_order(&A) || uk_ed448_small_order(&R))
        return -1;
    uk_shake256_init(&c);
    uk_shake256_update(&c, dom4, sizeof(dom4));
    uk_shake256_update(&c, sig, 57);
    uk_shake256_update(&c, pub, 57);
    uk_shake256_update(&c, msg, msg_n);
    uk_shake256_final(&c, hash, sizeof(hash));
    memset(k, 0, sizeof(k));
    memset(one, 0, sizeof(one)); one[0] = 1;
    for (i = 113; i >= 0; i--)
        for (bit = 7; bit >= 0; bit--) {
            uk_avb_bn_addmod(k, k, k, UK_ED448_L, UK_ED448_LIMBS);
            if ((hash[i] >> bit) & 1)
                uk_avb_bn_addmod(k, k, one, UK_ED448_L,
                                 UK_ED448_LIMBS);
        }
    uk_ed448_mul(&lhs, &B, S);
    uk_ed448_mul(&ka, &A, k);
    uk_ed448_add(&rhs, &R, &ka);
    uk_ed448_fmul(t1, lhs.x, rhs.z);
    uk_ed448_fmul(t2, rhs.x, lhs.z);
    if (uk_avb_bn_cmp(t1, t2, UK_ED448_LIMBS) != 0) return -1;
    uk_ed448_fmul(t1, lhs.y, rhs.z);
    uk_ed448_fmul(t2, rhs.y, lhs.z);
    return uk_avb_bn_cmp(t1, t2, UK_ED448_LIMBS) == 0 ? 0 : -1;
}

/* TBS 签名核对 (phase11 自签 / phase12 链逐级共用):
 * child 的 signatureValue 以 issuer 证书 SPKI 验。
 * 0=verified -1=不符 -2=算法/密钥形不支持无法核。 */
static int uk_x509_verify_sig(const uk_x509_rsa *issuer,
                              const uint8_t *tbs, size_t tbs_n,
                              const uint8_t *sig, size_t sig_n,
                              int sig_kind, int sig_hlen) {
    uint8_t digest[64], em[1024];
    if (sig_kind < 0) return -2;
    if (sig_kind == 2) {
        if (issuer->key_kind != 4) return -2;
        return uk_avb_ed25519_verify(issuer->qx, tbs, tbs_n, sig, sig_n)
               ? -1 : 0;
    }
    if (sig_kind == 3) { /* phase23 Ed448 */
        if (issuer->key_kind != 5) return -2;
        return uk_avb_ed448_verify(issuer->qx, tbs, tbs_n, sig, sig_n)
               ? -1 : 0;
    }
    uk_avb_hash_buf(sig_hlen, tbs, tbs_n, digest);
    if (sig_kind == 1) {
        if (issuer->key_kind < 1 || issuer->key_kind > 3) return -2;
        return uk_avb_ecdsa_verify(issuer->key_kind, issuer->qx,
                                   issuer->qy, digest, sig_hlen,
                                   sig, sig_n) ? -1 : 0;
    }
    if (issuer->key_kind != 0) return -2;
    if (uk_rsa_pub_exp(sig, sig_n, issuer, em) ||
        uk_avb_em_check(em, issuer->mod_n, digest, sig_hlen))
        return -1;
    return 0;
}
static int uk_x509_signed_by(const uk_x509_rsa *c,
                             const uk_x509_rsa *issuer) {
    return uk_x509_verify_sig(issuer, c->tbs_tlv, c->tbs_n,
                              c->cert_sig, c->cert_sig_n,
                              c->cert_sig_kind, c->cert_sig_hlen);
}
/* 自签核对 (phase11): 0=verified 1=not-self-signed (CA 签发形,
 * 未给 chain 时链未验如实标注) -1=自签不符 -2=无法核。 */
static int uk_x509_self_signed_status(const uk_x509_rsa *c) {
    if (c->issuer_n != c->subject_n ||
        memcmp(c->issuer_tlv, c->subject_tlv, c->issuer_n) != 0)
        return 1;
    return uk_x509_signed_by(c, c);
}

/* ---- EKU / nameConstraints (phase13) ----
 * EKU present 时须含 codeSigning 或 anyExtendedKeyUsage。
 * nameConstraints 由 CA 施加于其下证书, 按名称类型判
 * permitted (须落入至少一子树) / excluded (命中即拒);
 * 不支持的名称类型 (otherName/x400/edi/registeredID 子树)
 * fail-closed。只验证不绕过。 */
static int uk_x509_eku_allows_code_signing(const uk_x509_rsa *c) {
    int i;
    if (!c->eku_present) return 1;
    for (i = 0; i < c->eku_n; i++)
        if ((c->eku_len[i] == sizeof(UK_OID_EKU_ANY) &&
             memcmp(c->eku[i], UK_OID_EKU_ANY,
                    sizeof(UK_OID_EKU_ANY)) == 0) ||
            (c->eku_len[i] == sizeof(UK_OID_EKU_CODE_SIGNING) &&
             memcmp(c->eku[i], UK_OID_EKU_CODE_SIGNING,
                    sizeof(UK_OID_EKU_CODE_SIGNING)) == 0))
            return 1;
    return 0;
}
static int uk_nc_ci_eq(const uint8_t *a, size_t an,
                       const uint8_t *b, size_t bn) {
    size_t i;
    if (an != bn) return 0;
    for (i = 0; i < an; i++) {
        int x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
    }
    return 1;
}
/* host 是否等于 domain 或其子域 (大小写不敏感) */
static int uk_nc_host_in_domain(const uint8_t *host, size_t hn,
                               const uint8_t *dom, size_t dn) {
    if (uk_nc_ci_eq(host, hn, dom, dn)) return 1;
    return hn > dn + 1 && host[hn - dn - 1] == '.' &&
           uk_nc_ci_eq(host + hn - dn, dn, dom, dn);
}
/* 名称是否落入子树: 1 落入 0 不落入 -1 类型不支持 */
static int uk_nc_name_in_subtree(const uk_x509_gname *sub,
                                 const uk_x509_gname *name) {
    if (sub->tag != name->tag) return 0;
    switch (sub->tag) {
    case 0xa4: { /* directoryName: 约束 RDN 为 DER 序前缀 */
        const uint8_t *sp = sub->val, *se = sub->val + sub->val_n;
        const uint8_t *np = name->val, *ne = name->val + name->val_n;
        uk_avb_der sname, nname;
        if (uk_avb_der_read(&sp, se, &sname) || sname.tag != 0x30 ||
            uk_avb_der_read(&np, ne, &nname) || nname.tag != 0x30)
            return -1;
        sp = sname.val; se = sname.val + sname.val_n;
        np = nname.val; ne = nname.val + nname.val_n;
        while (sp < se) {
            uk_avb_der srdn, nrdn;
            if (uk_avb_der_read(&sp, se, &srdn) ||
                uk_avb_der_read(&np, ne, &nrdn) ||
                srdn.tlv_n != nrdn.tlv_n ||
                memcmp(srdn.tlv, nrdn.tlv, srdn.tlv_n) != 0)
                return 0;
        }
        return 1; }
    case 0x82: { /* dNSName */
        const uint8_t *dom = sub->val; size_t dn = sub->val_n;
        if (dn && dom[0] == '.') { /* .example.com 只子域 */
            dom++; dn--;
            return name->val_n > dn &&
                   uk_nc_host_in_domain(name->val, name->val_n, dom, dn) &&
                   !uk_nc_ci_eq(name->val, name->val_n, dom, dn);
        }
        return uk_nc_host_in_domain(name->val, name->val_n, dom, dn); }
    case 0x81: { /* rfc822Name */
        const uint8_t *at = memchr(name->val, '@', name->val_n);
        const uint8_t *host; size_t hn;
        if (memchr(sub->val, '@', sub->val_n))
            return uk_nc_ci_eq(name->val, name->val_n,
                               sub->val, sub->val_n);
        if (!at || at == name->val) return 0;
        host = at + 1; hn = name->val_n - (size_t)(host - name->val);
        if (sub->val_n && sub->val[0] == '.') /* .example.com 子域 */
            return hn > sub->val_n - 1 &&
                   uk_nc_host_in_domain(host, hn, sub->val + 1,
                                        sub->val_n - 1) &&
                   !uk_nc_ci_eq(host, hn, sub->val + 1, sub->val_n - 1);
        return uk_nc_ci_eq(host, hn, sub->val, sub->val_n); }
    case 0x86: { /* URI: 比对 host 部 */
        const uint8_t *p = name->val, *e = name->val + name->val_n;
        const uint8_t *auth, *ae, *host; size_t hn;
        while (p + 2 < e && !(p[0] == ':' && p[1] == '/' && p[2] == '/'))
            p++;
        if (p + 2 >= e) return 0;
        auth = p + 3; ae = auth;
        while (ae < e && *ae != '/' && *ae != '?' && *ae != '#') ae++;
        host = auth;
        { const uint8_t *q;
          for (q = auth; q < ae; q++) if (*q == '@') host = q + 1; }
        if (host < ae && *host == '[') { /* IPv6 字面 */
            const uint8_t *rb = memchr(host, ']', (size_t)(ae - host));
            if (!rb) return 0;
            hn = (size_t)(rb - host - 1); host++;
        } else {
            const uint8_t *colon = memchr(host, ':', (size_t)(ae - host));
            hn = (size_t)((colon ? colon : ae) - host);
        }
        if (!hn) return 0;
        if (sub->val_n && sub->val[0] == '.')
            return hn > sub->val_n - 1 &&
                   uk_nc_host_in_domain(host, hn, sub->val + 1,
                                        sub->val_n - 1) &&
                   !uk_nc_ci_eq(host, hn, sub->val + 1, sub->val_n - 1);
        return uk_nc_ci_eq(host, hn, sub->val, sub->val_n); }
    case 0x87: { /* iPAddress: 子树地址+掩码 */
        size_t half = sub->val_n / 2, i;
        if (name->val_n != half) return 0;
        for (i = 0; i < half; i++)
            if ((name->val[i] & sub->val[half + i]) !=
                (sub->val[i] & sub->val[half + i])) return 0;
        return 1; }
    default:
        return -1; /* otherName/x400/edi/registeredID 不支持 */
    }
}
/* issuer 的 nameConstraints 施加于 c: 0 过 / -1 拒 (*fail 置因) */
static int uk_x509_nc_check(const uk_x509_rsa *issuer,
                            const uk_x509_rsa *c, const char **fail) {
    uk_x509_gname names[UK_X509_MAX_NAMES + 8];
    int n_names = 0, i, j;
    if (!issuer->nc_present) return 0;
    /* subject directoryName (空 Name 不计) */
    { const uint8_t *p = c->subject_tlv;
      uk_avb_der subj;
      if (!uk_avb_der_read(&p, c->subject_tlv + c->subject_n, &subj) &&
          subj.val_n) {
          names[n_names].tag = 0xa4;
          names[n_names].val = c->subject_tlv;
          names[n_names].val_n = c->subject_n;
          n_names++;
          /* subject emailAddress 属性受 rfc822Name 约束 */
          p = subj.val;
          while (p < subj.val + subj.val_n &&
                 n_names < UK_X509_MAX_NAMES + 8) {
              uk_avb_der rdn;
              const uint8_t *r, *re;
              if (uk_avb_der_read(&p, subj.val + subj.val_n, &rdn))
                  break;
              r = rdn.val; re = rdn.val + rdn.val_n;
              while (r < re && n_names < UK_X509_MAX_NAMES + 8) {
                  uk_avb_der atv, oid, v;
                  const uint8_t *a, *ae;
                  if (uk_avb_der_read(&r, re, &atv) || atv.tag != 0x30)
                      break;
                  a = atv.val; ae = atv.val + atv.val_n;
                  if (uk_avb_der_read(&a, ae, &oid) ||
                      uk_avb_der_read(&a, ae, &v)) break;
                  if (uk_avb_der_oid_eq(&oid, UK_OID_EMAIL_ADDRESS,
                                        sizeof(UK_OID_EMAIL_ADDRESS)) &&
                      v.val_n) {
                      names[n_names].tag = 0x81;
                      names[n_names].val = v.val;
                      names[n_names].val_n = v.val_n;
                      n_names++;
                  }
              }
          }
      } }
    for (i = 0; i < c->san_n && n_names < UK_X509_MAX_NAMES + 8; i++)
        names[n_names++] = c->san[i];
    for (i = 0; i < n_names; i++) {
        int has_perm = 0, in_perm = 0;
        for (j = 0; j < issuer->nc_perm_n; j++) {
            int m;
            if (issuer->nc_perm[j].tag != names[i].tag) continue;
            has_perm = 1;
            m = uk_nc_name_in_subtree(&issuer->nc_perm[j], &names[i]);
            if (m < 0) {
                *fail = "cert-chain-name-constraints-unsupported";
                return -1;
            }
            if (m) in_perm = 1;
        }
        if (has_perm && !in_perm) {
            *fail = "cert-chain-name-constraints";
            return -1;
        }
        for (j = 0; j < issuer->nc_excl_n; j++) {
            int m;
            if (issuer->nc_excl[j].tag != names[i].tag) continue;
            m = uk_nc_name_in_subtree(&issuer->nc_excl[j], &names[i]);
            if (m < 0) {
                *fail = "cert-chain-name-constraints-unsupported";
                return -1;
            }
            if (m) {
                *fail = "cert-chain-name-constraints";
                return -1;
            }
        }
    }
    return 0;
}

/* ---- 中间 CA 证书链 (phase12) ----
 * chain=FILE: PEM 包 (多 CERTIFICATE 块) 或 DER 拼接, 任意序。
 * DFS 寻路 leaf -> ... -> 自签根 (限深 8, visited 防环, 同名
 * 交叉签多候选逐一试), 逐级核: issuer 名对拍、AKID/SKID
 * (双 present 时)、签发者有效期、basicConstraints CA=TRUE、
 * keyUsage keyCertSign (扩展 present 时)、pathLen (其下非
 * 自签发中间 CA 数)、TBS 签名。任一不符响亮拒绝, 首个具体
 * 失败原因为 reason; 无同名签发者为 cert-chain-incomplete。
 * 只验证不绕过; 吊销见 phase14 CRL / phase16 OCSP。 */
#define UK_CHAIN_MAX_CERTS 16
#define UK_CHAIN_MAX_DEPTH 8
static uint8_t *uk_chain_load(const char *path, uk_x509_rsa *certs,
                              int *n_out) {
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t *d = NULL, *out; size_t n = 0, o = 0, offs[UK_CHAIN_MAX_CERTS];
    size_t lens[UK_CHAIN_MAX_CERTS];
    int cnt = 0, i;
    *n_out = 0;
    if (uk_avb_read_all(path, &d, &n) || !n) { free(d); return NULL; }
    out = (uint8_t *)malloc(n);
    if (!out) { free(d); return NULL; }
    if (n >= 11 && memmem(d, n, "-----BEGIN CERTIFICATE-----", 27)) {
        size_t pos = 0;
        while (pos < n) {
            const uint8_t *hit = (const uint8_t *)memmem(
                d + pos, n - pos, "-----BEGIN CERTIFICATE-----", 27);
            size_t start, j; int acc = 0, acc_bits = 0, done = 0;
            if (!hit) break;
            if (cnt >= UK_CHAIN_MAX_CERTS) goto bad;
            j = (size_t)(hit - d) + 27;
            while (j < n && d[j] != '\n') j++; /* 跳过 BEGIN 行尾 */
            start = o;
            for (; j < n; j++) {
                const char *h;
                if (d[j] == '-') { done = 1; break; }
                if (d[j] == '=') continue;
                h = strchr(b64, d[j]);
                if (!h) continue;
                acc = (acc << 6) | (int)(h - b64); acc_bits += 6;
                if (acc_bits >= 8) {
                    acc_bits -= 8;
                    out[o++] = (uint8_t)(acc >> acc_bits);
                }
            }
            if (!done || o == start) goto bad;
            offs[cnt] = start; lens[cnt] = o - start; cnt++;
            pos = j;
        }
        if (!cnt) goto bad;
    } else { /* DER 拼接 */
        const uint8_t *p = d, *end = d + n;
        memcpy(out, d, n); o = n;
        while (p < end) {
            uk_avb_der x; const uint8_t *save = p;
            while (p < end && (*p == '\n' || *p == '\r' ||
                               *p == ' ' || *p == '\t')) p++;
            if (p >= end) break;
            save = p;
            if (cnt >= UK_CHAIN_MAX_CERTS ||
                uk_avb_der_read(&p, end, &x) || x.tag != 0x30) goto bad;
            offs[cnt] = (size_t)(save - d); lens[cnt] = x.tlv_n; cnt++;
        }
        if (!cnt) goto bad;
    }
    for (i = 0; i < cnt; i++)
        if (uk_x509_parse_key(out + offs[i], lens[i], &certs[i]))
            goto bad;
    free(d);
    *n_out = cnt;
    return out;
bad:
    free(out); free(d); return NULL;
}
static int uk_chain_dfs(const uk_x509_rsa *cur, const uk_x509_rsa *leaf,
                        uk_x509_rsa *pool,
                        int pool_n, uint32_t visited,
                        const int *path, int path_n, int64_t now,
                        const char **fail, int *depth_out, int *path_out) {
    int i, named = 0;
    /* 自签根终止: issuer==subject 且自签验过 (自签发换钥形
     * 自签不过则继续寻同名旧 CA, visited 防自环)。 */
    if (cur->issuer_n == cur->subject_n &&
        memcmp(cur->issuer_tlv, cur->subject_tlv, cur->issuer_n) == 0 &&
        uk_x509_signed_by(cur, cur) == 0) {
        *depth_out = path_n;
        if (path_out && path_n)
            memcpy(path_out, path, sizeof(int) * (size_t)path_n);
        return 0;
    }
    if (path_n >= UK_CHAIN_MAX_DEPTH) {
        if (!*fail) *fail = "cert-chain-too-deep";
        return -1;
    }
    for (i = 0; i < pool_n; i++) {
        uk_x509_rsa *cand = &pool[i];
        int below = 0, k, sv;
        if (visited & (1u << i)) continue;
        if (cand->subject_n != cur->issuer_n ||
            memcmp(cand->subject_tlv, cur->issuer_tlv,
                   cur->issuer_n) != 0) continue;
        named = 1;
        if (cur->akid && cand->skid &&
            (cur->akid_n != cand->skid_n ||
             memcmp(cur->akid, cand->skid, cur->akid_n) != 0)) {
            if (!*fail) *fail = "cert-chain-akid-mismatch";
            continue;
        }
        if (now < cand->not_before || now > cand->not_after) {
            if (!*fail) *fail = now < cand->not_before
                ? "cert-chain-not-yet-valid" : "cert-chain-expired";
            continue;
        }
        if (cand->ca != 1) {
            if (!*fail) *fail = "cert-chain-not-ca";
            continue;
        }
        if (cand->ku_present && !(cand->ku_first & 0x04)) {
            if (!*fail) *fail = "cert-chain-key-usage";
            continue;
        }
        if (!uk_x509_eku_allows_code_signing(cand)) {
            if (!*fail) *fail = "cert-chain-eku-mismatch";
            continue;
        }
        { /* cand 的 nameConstraints 施加于其下 leaf+中间 CA */
          const char *ncfail = NULL;
          int nc_bad = uk_x509_nc_check(cand, leaf, &ncfail) != 0;
          for (k = 0; !nc_bad && k < path_n; k++)
              nc_bad = uk_x509_nc_check(cand, &pool[path[k]],
                                        &ncfail) != 0;
          if (nc_bad) {
              if (!*fail) *fail = ncfail;
              continue;
          } }
        for (k = 0; k < path_n; k++) { /* 其下非自签发中间 CA 数 */
            const uk_x509_rsa *below_c = &pool[path[k]];
            if (below_c->issuer_n != below_c->subject_n ||
                memcmp(below_c->issuer_tlv, below_c->subject_tlv,
                       below_c->issuer_n) != 0) below++;
        }
        if (cand->path_len >= 0 && below > cand->path_len) {
            if (!*fail) *fail = "cert-chain-pathlen-exceeded";
            continue;
        }
        sv = uk_x509_signed_by(cur, cand);
        if (sv != 0) {
            if (!*fail) *fail = sv == -2
                ? "cert-chain-signature-unverified"
                : "cert-chain-signature-mismatch";
            continue;
        }
        { int npath[UK_CHAIN_MAX_DEPTH];
          memcpy(npath, path, sizeof(int) * (size_t)path_n);
          npath[path_n] = i;
          if (uk_chain_dfs(cand, leaf, pool, pool_n, visited | (1u << i),
                           npath, path_n + 1, now, fail,
                           depth_out, path_out) == 0)
              return 0; }
    }
    if (!named && !*fail) *fail = "cert-chain-incomplete";
    return -1;
}

/* ---- CRL 吊销 (phase14) ----
 * crl=FILE: PEM X509 CRL 包或 DER 拼接 (≤16)。逐 CRL 核:
 * issuer 须为 leaf(自签形)/链池中 CA 证书, TBS 签名以该
 * CA 公钥验, keyUsage present 时须含 cRLSign (bit6=0x02),
 * AKID keyId 与 SKID 双 present 时对拍, thisUpdate/
 * nextUpdate 对 cert-time (过期/未生效响亮拒绝)。
 * deltaCRLIndicator / issuingDistributionPoint / 未知
 * critical 扩展 fail-closed (cert-crl-unsupported), 不把
 * delta/分区 CRL 当全量。覆盖: leaf 与链上每证 (含根,
 * 由其 issuer 的 CRL 覆盖) 须至少一份 issuer 相符 CRL,
 * 缺失 cert-crl-missing; 序列号命中且吊销日期已到 ->
 * leaf cert-revoked / 链证 cert-chain-revoked。未给 crl
 * 时口径不变, 不冒充已查吊销。
 * 只验证不绕过, 不写文件, 写/读/删能力未动。 */
#define UK_CRL_MAX 16
#define UK_CRL_MAX_REVOKED 256
typedef struct {
    const uint8_t *issuer_tlv; size_t issuer_n;
    const uint8_t *tbs_tlv; size_t tbs_n;
    const uint8_t *sig; size_t sig_n;
    int sig_kind; int sig_hlen;
    int64_t this_update, next_update; int has_next;
    const uint8_t *akid; size_t akid_n;
    int rev_n;
    const uint8_t *rev_serial[UK_CRL_MAX_REVOKED];
    size_t rev_serial_n[UK_CRL_MAX_REVOKED];
    int64_t rev_date[UK_CRL_MAX_REVOKED];
    int validated; /* phase21: issuer 为 leaf/链池且已验签 */
    int deferred; /* phase21: issuer 为内嵌请求证, 暂缓收口 */
} uk_crl;
/* 扩展表校验 (CRL [0] 显式 / 条目 SEQUENCE): 0 ok /
 * -1 畸形 / -2 不支持 (delta/IDP/未知 critical)。
 * akid_out 非 NULL 时收 AKID keyId (重复即畸形)。 */
static int uk_crl_ext_check(const uint8_t *s, const uint8_t *se,
                            const uint8_t **akid_out, size_t *akid_n_out) {
    int seen_akid = 0, seen_number = 0;
    if (s == se) return -1; /* 空扩展表 */
    while (s < se) {
        uk_avb_der ext, oid, val;
        const uint8_t *e, *ee;
        int critical = 0;
        if (uk_avb_der_read(&s, se, &ext) || ext.tag != 0x30) return -1;
        e = ext.val; ee = ext.val + ext.val_n;
        if (uk_avb_der_read(&e, ee, &oid) || oid.tag != 0x06 ||
            !oid.val_n) return -1;
        if (uk_avb_der_read(&e, ee, &val)) return -1;
        if (val.tag == 0x01) { /* critical BOOLEAN */
            if (val.val_n != 1) return -1;
            critical = val.val[0] != 0;
            if (uk_avb_der_read(&e, ee, &val)) return -1;
        }
        if (e != ee || val.tag != 0x04) return -1;
        if (uk_avb_der_oid_eq(&oid, UK_OID_DELTA_CRL,
                              sizeof(UK_OID_DELTA_CRL)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_IDP, sizeof(UK_OID_IDP)))
            return -2; /* delta/分区 CRL 不是全量, 不冒充 */
        if (uk_avb_der_oid_eq(&oid, UK_OID_AKID, sizeof(UK_OID_AKID))) {
            const uint8_t *v = val.val, *ve = val.val + val.val_n;
            uk_avb_der seq, f;
            if (seen_akid) return -1;
            seen_akid = 1;
            if (uk_avb_der_read(&v, ve, &seq) || seq.tag != 0x30 ||
                v != ve) return -1;
            v = seq.val; ve = seq.val + seq.val_n;
            while (v < ve) {
                if (uk_avb_der_read(&v, ve, &f)) return -1;
                if (f.tag == 0x80 && akid_out) {
                    if (*akid_out) return -1;
                    *akid_out = f.val; *akid_n_out = f.val_n;
                }
            }
        } else if (uk_avb_der_oid_eq(&oid, UK_OID_CRL_NUMBER,
                                     sizeof(UK_OID_CRL_NUMBER))) {
            const uint8_t *v = val.val, *ve = val.val + val.val_n;
            uk_avb_der num;
            if (seen_number) return -1;
            seen_number = 1;
            if (uk_avb_der_read(&v, ve, &num) || num.tag != 0x02 ||
                !num.val_n || v != ve) return -1;
        } else if (uk_avb_der_oid_eq(&oid, UK_OID_ISSUER_ALT_NAME,
                                     sizeof(UK_OID_ISSUER_ALT_NAME)) ||
                   uk_avb_der_oid_eq(&oid, UK_OID_FRESHEST_CRL,
                                     sizeof(UK_OID_FRESHEST_CRL))) {
            if (critical) return -2;
        } else if (critical) return -2; /* 未知 critical 不静默忽略 */
    }
    return 0;
}
/* 解析一份 CRL。0 ok / -1 畸形 / -2 不支持形。 */
static int uk_crl_parse(const uint8_t *d, size_t n, uk_crl *c) {
    const uint8_t *p = d, *end = d + n, *q, *qe;
    uk_avb_der outer, tbs, x;
    memset(c, 0, sizeof(*c));
    if (uk_avb_der_read(&p, end, &outer) || outer.tag != 0x30 ||
        p != end) return -1;
    p = outer.val; end = outer.val + outer.val_n;
    if (uk_avb_der_read(&p, end, &tbs) || tbs.tag != 0x30) return -1;
    c->tbs_tlv = tbs.tlv; c->tbs_n = tbs.tlv_n;
    { uk_avb_der outer_alg, sigbits, tbs_alg;
      const uint8_t *op = p;
      if (uk_avb_der_read(&op, end, &outer_alg) ||
          outer_alg.tag != 0x30) return -1;
      if (uk_avb_der_read(&op, end, &sigbits) || sigbits.tag != 0x03 ||
          !sigbits.val_n || sigbits.val[0] != 0 || op != end) return -1;
      c->sig = sigbits.val + 1; c->sig_n = sigbits.val_n - 1;
      uk_x509_sig_alg_classify(&outer_alg, &c->sig_kind, &c->sig_hlen);
      /* tbs 内 signature 算法 OID 须与外层一致 (参数形可异) */
      q = tbs.val; qe = tbs.val + tbs.val_n;
      if (uk_avb_der_read(&q, qe, &x)) return -1;
      if (x.tag == 0x02) { /* version: v2=1, 其它响亮拒绝 */
          if (x.val_n != 1 || x.val[0] != 1) return -1;
          if (uk_avb_der_read(&q, qe, &x)) return -1;
      }
      if (x.tag != 0x30) return -1;
      tbs_alg = x;
      { const uint8_t *a = tbs_alg.val, *ae = a + tbs_alg.val_n;
        const uint8_t *b = outer_alg.val, *be = b + outer_alg.val_n;
        uk_avb_der oid_a, oid_b;
        if (uk_avb_der_read(&a, ae, &oid_a) ||
            uk_avb_der_read(&b, be, &oid_b) ||
            oid_a.tlv_n != oid_b.tlv_n ||
            memcmp(oid_a.tlv, oid_b.tlv, oid_a.tlv_n) != 0)
            return -1; } }
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1;
    c->issuer_tlv = x.tlv; c->issuer_n = x.tlv_n; /* issuer Name */
    if (uk_avb_der_read(&q, qe, &x) ||
        uk_x509_time_parse(&x, &c->this_update)) return -1;
    if (q < qe) { /* nextUpdate OPTIONAL */
        const uint8_t *save = q;
        uk_avb_der t;
        if (!uk_avb_der_read(&q, qe, &t) &&
            (t.tag == 0x17 || t.tag == 0x18)) {
            if (uk_x509_time_parse(&t, &c->next_update) ||
                c->next_update < c->this_update) return -1;
            c->has_next = 1;
        } else q = save;
    }
    if (q < qe) { /* revokedCertificates OPTIONAL */
        const uint8_t *save = q;
        uk_avb_der rev;
        if (!uk_avb_der_read(&q, qe, &rev) && rev.tag == 0x30) {
            const uint8_t *r = rev.val, *re = rev.val + rev.val_n;
            if (r == re) return -1; /* 空表须缺席 */
            while (r < re) {
                uk_avb_der entry, serial, date;
                const uint8_t *e, *ee;
                if (uk_avb_der_read(&r, re, &entry) ||
                    entry.tag != 0x30) return -1;
                e = entry.val; ee = entry.val + entry.val_n;
                if (uk_avb_der_read(&e, ee, &serial) ||
                    serial.tag != 0x02 || !serial.val_n) return -1;
                if (uk_avb_der_read(&e, ee, &date) ||
                    uk_x509_time_parse(&date,
                        &c->rev_date[c->rev_n < UK_CRL_MAX_REVOKED
                                     ? c->rev_n : 0])) return -1;
                if (e < ee) { /* 条目扩展 */
                    uk_avb_der exts;
                    int er;
                    if (uk_avb_der_read(&e, ee, &exts) ||
                        exts.tag != 0x30 || e != ee) return -1;
                    er = uk_crl_ext_check(exts.val,
                                          exts.val + exts.val_n,
                                          NULL, NULL);
                    if (er) return er;
                }
                if (c->rev_n >= UK_CRL_MAX_REVOKED) return -1;
                c->rev_serial[c->rev_n] = serial.val;
                c->rev_serial_n[c->rev_n] = serial.val_n;
                c->rev_n++;
            }
        } else q = save;
    }
    if (q < qe) { /* crlExtensions [0] EXPLICIT OPTIONAL */
        uk_avb_der expl, seq;
        int er;
        if (uk_avb_der_read(&q, qe, &expl) || expl.tag != 0xa0)
            return -1;
        { const uint8_t *s = expl.val, *se = expl.val + expl.val_n;
          if (uk_avb_der_read(&s, se, &seq) || seq.tag != 0x30 ||
              s != se) return -1; }
        er = uk_crl_ext_check(seq.val, seq.val + seq.val_n,
                              &c->akid, &c->akid_n);
        if (er) return er;
    }
    return q == qe ? 0 : -1;
}
/* 装载 CRL 包。成功返回 malloc 缓冲 (crls 指针指向其中),
 * *fail 置具体原因; 失败返回 NULL。 */
static uint8_t *uk_crl_load(const char *path, uk_crl *crls, int *n_out,
                            const char **fail) {
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t *d = NULL, *out; size_t n = 0, o = 0;
    size_t offs[UK_CRL_MAX], lens[UK_CRL_MAX];
    int cnt = 0, i;
    *n_out = 0; *fail = "cert-crl-unusable";
    if (uk_avb_read_all(path, &d, &n) || !n) { free(d); return NULL; }
    out = (uint8_t *)malloc(n);
    if (!out) { free(d); return NULL; }
    if (n >= 11 && memmem(d, n, "-----BEGIN X509 CRL-----", 24)) {
        size_t pos = 0;
        while (pos < n) {
            const uint8_t *hit = (const uint8_t *)memmem(
                d + pos, n - pos, "-----BEGIN X509 CRL-----", 24);
            size_t start, j; int acc = 0, acc_bits = 0, done = 0;
            if (!hit) break;
            if (cnt >= UK_CRL_MAX) goto bad;
            j = (size_t)(hit - d) + 24;
            while (j < n && d[j] != '\n') j++;
            start = o;
            for (; j < n; j++) {
                const char *h;
                if (d[j] == '-') { done = 1; break; }
                if (d[j] == '=') continue;
                h = strchr(b64, d[j]);
                if (!h) continue;
                acc = (acc << 6) | (int)(h - b64); acc_bits += 6;
                if (acc_bits >= 8) {
                    acc_bits -= 8;
                    out[o++] = (uint8_t)(acc >> acc_bits);
                }
            }
            if (!done || o == start) goto bad;
            offs[cnt] = start; lens[cnt] = o - start; cnt++;
            pos = j;
        }
        if (!cnt) goto bad;
    } else { /* DER 拼接 */
        const uint8_t *p = d, *end = d + n;
        memcpy(out, d, n); o = n;
        while (p < end) {
            uk_avb_der x; const uint8_t *save;
            while (p < end && (*p == '\n' || *p == '\r' ||
                               *p == ' ' || *p == '\t')) p++;
            if (p >= end) break;
            save = p;
            if (cnt >= UK_CRL_MAX ||
                uk_avb_der_read(&p, end, &x) || x.tag != 0x30) goto bad;
            offs[cnt] = (size_t)(save - d); lens[cnt] = x.tlv_n; cnt++;
        }
        if (!cnt) goto bad;
    }
    for (i = 0; i < cnt; i++) {
        int pr = uk_crl_parse(out + offs[i], lens[i], &crls[i]);
        if (pr) {
            if (pr == -2) *fail = "cert-crl-unsupported";
            goto bad;
        }
    }
    free(d);
    *n_out = cnt;
    return out;
bad:
    free(out); free(d); return NULL;
}
static int uk_crl_serial_eq(const uint8_t *a, size_t an,
                            const uint8_t *b, size_t bn) {
    while (an > 1 && a[0] == 0) { a++; an--; }
    while (bn > 1 && b[0] == 0) { b++; bn--; }
    return an == bn && memcmp(a, b, an) == 0;
}
/* CRL 全核: 逐 CRL 验 issuer/签名/时效, 再判覆盖与吊销。
 * path/path_n 为链路径池下标 (无 chain 时 0, 只判 leaf)。
 * 0 过 / -1 拒 (*fail 置因, *revoked_out 吊销条目总数)。 */
static int uk_crl_check(uk_crl *crls, int crl_n,
                        const uk_x509_rsa *leaf,
                        const uk_x509_rsa *pool, int pool_n,
                        const int *path, int path_n, int64_t now,
                        const uk_x509_rsa *const *extra, int extra_n,
                        const char **fail, int *revoked_out) {
    int i, j, k;
    *revoked_out = 0;
    for (i = 0; i < crl_n; i++) {
        uk_crl *crl = &crls[i];
        int named = 0, ku_bad = 0, akid_bad = 0, sig_bad = 0, unv = 0;
        int ok = 0;
        *revoked_out += crl->rev_n;
        if (now < crl->this_update) {
            *fail = "cert-crl-not-yet-valid"; return -1;
        }
        if (crl->has_next && now > crl->next_update) {
            *fail = "cert-crl-expired"; return -1;
        }
        for (j = -1; j < pool_n && !ok; j++) {
            const uk_x509_rsa *cand = j < 0 ? leaf : &pool[j];
            int sv;
            if (cand->subject_n != crl->issuer_n ||
                memcmp(cand->subject_tlv, crl->issuer_tlv,
                       crl->issuer_n) != 0) continue;
            named = 1;
            if (crl->akid && cand->skid &&
                (crl->akid_n != cand->skid_n ||
                 memcmp(crl->akid, cand->skid, crl->akid_n) != 0)) {
                akid_bad = 1; continue;
            }
            if (cand->ku_present && !(cand->ku_first & 0x02)) {
                ku_bad = 1; continue; /* keyUsage 无 cRLSign */
            }
            sv = uk_x509_verify_sig(cand, crl->tbs_tlv, crl->tbs_n,
                                    crl->sig, crl->sig_n,
                                    crl->sig_kind, crl->sig_hlen);
            if (sv == 0) ok = 1;
            else if (sv == -2) unv = 1;
            else sig_bad = 1;
        }
        if (ok) crl->validated = 1;
        if (!ok) {
            int e;
            for (e = 0; e < extra_n; e++)
                if (extra[e]->subject_n == crl->issuer_n &&
                    memcmp(extra[e]->subject_tlv, crl->issuer_tlv,
                           crl->issuer_n) == 0) {
                    /* phase21: issuer 为内嵌请求证, 暂缓至
                     * 签名者吊销面以路径实际签发者验签收口;
                     * 不计 leaf/链覆盖 (validated=0)。 */
                    crl->deferred = 1;
                    break;
                }
            if (crl->deferred) continue;
            *fail = !named ? "cert-crl-issuer-unknown"
                  : ku_bad && !sig_bad && !unv ? "cert-crl-key-usage"
                  : akid_bad && !sig_bad && !unv && !ku_bad
                      ? "cert-crl-akid-mismatch"
                  : unv && !sig_bad ? "cert-crl-signature-unverified"
                  : "cert-crl-signature-mismatch";
            return -1;
        }
    }
    /* 覆盖 + 吊销: leaf 与链上每证 */
    for (k = -1; k < path_n; k++) {
        const uk_x509_rsa *cert = k < 0 ? leaf : &pool[path[k]];
        int covered = 0;
        for (i = 0; i < crl_n; i++) {
            const uk_crl *crl = &crls[i];
            if (!crl->validated) continue; /* phase21 暂缓不计覆盖 */
            if (crl->issuer_n != cert->issuer_n ||
                memcmp(crl->issuer_tlv, cert->issuer_tlv,
                       cert->issuer_n) != 0) continue;
            covered = 1;
            for (j = 0; j < crl->rev_n; j++)
                if (crl->rev_date[j] <= now &&
                    uk_crl_serial_eq(crl->rev_serial[j],
                                     crl->rev_serial_n[j],
                                     cert->serial, cert->serial_n)) {
                    *fail = k < 0 ? "cert-revoked"
                                  : "cert-chain-revoked";
                    return -1;
                }
        }
        if (!covered) { *fail = "cert-crl-missing"; return -1; }
    }
    return 0;
}

/* ---- OCSP 响应校验 (phase16) ----
 * ocsp=FILE: PEM "OCSP RESPONSE" 包或 DER 拼接 (≤16)。
 * 逐响应核: responseStatus=successful、responseType=
 * id-pkix-ocsp-basic、responderID byName/byKey 与签名者
 * 对拍、tbsResponseData 签名以签名者公钥验。签名者须
 * 链上 CA (leaf/链池) 直签, 或内嵌委托证 (EKU 含 OCSP
 * Signing、keyUsage present 时含 digitalSignature、有效期
 * 内、由链上 CA 签发且 AKID/SKID 双 present 时对拍)。
 * 覆盖: leaf 与链上每证须至少一份授权签名者 (直签者
 * subject / 委托证 issuer == 目标证 issuer) 的
 * SingleResponse, CertID 序列号 + issuerNameHash +
 * issuerKeyHash 全对拍 (sha1/256/384/512); good 才过,
 * revoked (revocationTime 已到) leaf cert-revoked / 链证
 * cert-chain-revoked, unknown cert-ocsp-unknown,
 * thisUpdate/nextUpdate 对 cert-time。未知 critical 扩展
 * fail-closed (cert-ocsp-unsupported), nonce 等已知扩展
 * 接受 (无请求 nonce 可对拍, 登记边界)。未给 ocsp 时
 * 口径不变, 不冒充已查 OCSP。只验证不绕过, 不写文件,
 * 写/读/删能力未动。 */
#define UK_OCSP_MAX 16
#define UK_OCSP_MAX_SINGLES 16
#define UK_OCSP_MAX_CERTS 4
typedef struct {
    int hlen;
    const uint8_t *name_hash; size_t name_hash_n;
    const uint8_t *key_hash; size_t key_hash_n;
    const uint8_t *serial; size_t serial_n;
    int status; /* 0=good 1=revoked 2=unknown */
    int64_t rev_time, this_update, next_update; int has_next;
} uk_ocsp_single;
typedef struct {
    const uint8_t *tbs; size_t tbs_n;
    const uint8_t *sig; size_t sig_n;
    int sig_kind; int sig_hlen;
    int rid_by_key;
    const uint8_t *rid; size_t rid_n; /* byName=Name TLV,
                                          byKey=SHA-1 哈希字节 */
    int64_t produced_at;
    int single_n; uk_ocsp_single singles[UK_OCSP_MAX_SINGLES];
    int cert_n; uk_x509_rsa certs[UK_OCSP_MAX_CERTS];
    const uint8_t *auth_issuer; size_t auth_issuer_n;
    int delegated;
    const uk_x509_rsa *delegated_cert; /* phase22 委托证 */
    const uk_x509_rsa *delegated_issuer; /* 其实际签发 CA 证 */
    const uk_x509_rsa *signer_cert; /* phase24 实际验签通过的
        签名者证 (直签=leaf/池 CA, 委托=内嵌证), 供委托证
        OCSP 自查判直签者须为实际签发 CA 本人 */
    const uint8_t *nonce; size_t nonce_n; /* phase17 response
        nonce 内层字节, NULL = 无 nonce 扩展 */
} uk_ocsp_resp;
/* OCSP 扩展表校验: 0 ok / -1 畸形 / -2 未知 critical。
 * nonce_out 非 NULL 时捕获 nonce 扩展内层字节 (phase17:
 * extnValue 须为 OCTET STRING 包 OCTET STRING, 内层
 * 8..64B, 否则畸形); 重复扩展已在表内拒绝。 */
static int uk_ocsp_ext_check(const uint8_t *s, const uint8_t *se,
                             const uint8_t **nonce_out,
                             size_t *nonce_n_out) {
    const uint8_t *seen[16]; size_t seen_n[16]; int n_seen = 0;
    if (s == se) return -1; /* 空扩展表 */
    while (s < se) {
        uk_avb_der ext, oid, val;
        const uint8_t *e, *ee;
        int critical = 0, i;
        if (uk_avb_der_read(&s, se, &ext) || ext.tag != 0x30)
            return -1;
        e = ext.val; ee = ext.val + ext.val_n;
        if (uk_avb_der_read(&e, ee, &oid) || oid.tag != 0x06 ||
            !oid.val_n) return -1;
        if (uk_avb_der_read(&e, ee, &val)) return -1;
        if (val.tag == 0x01) { /* critical BOOLEAN */
            if (val.val_n != 1) return -1;
            critical = val.val[0] != 0;
            if (uk_avb_der_read(&e, ee, &val)) return -1;
        }
        if (e != ee || val.tag != 0x04) return -1;
        for (i = 0; i < n_seen; i++)
            if (seen_n[i] == oid.val_n &&
                memcmp(seen[i], oid.val, oid.val_n) == 0)
                return -1; /* 重复扩展 */
        if (n_seen >= 16) return -1;
        seen[n_seen] = oid.val; seen_n[n_seen] = oid.val_n; n_seen++;
        if (uk_avb_der_oid_eq(&oid, UK_OID_OCSP_NONCE,
                              sizeof(UK_OID_OCSP_NONCE))) {
            /* nonce 值形: extnValue 内含 OCTET STRING TLV
             * (openssl 探针钉版), 内层 8..64B (phase17) */
            const uint8_t *q = val.val, *qe = val.val + val.val_n;
            uk_avb_der inner;
            if (uk_avb_der_read(&q, qe, &inner) ||
                inner.tag != 0x04 || q != qe ||
                inner.val_n < 8 || inner.val_n > 64)
                return -1;
            if (nonce_out) {
                *nonce_out = inner.val;
                *nonce_n_out = inner.val_n;
            }
            continue;
        }
        if (uk_avb_der_oid_eq(&oid, UK_OID_OCSP_CRL_REFS,
                              sizeof(UK_OID_OCSP_CRL_REFS)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_OCSP_ACCEPTABLE,
                              sizeof(UK_OID_OCSP_ACCEPTABLE)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_OCSP_ARCHIVE_CUTOFF,
                              sizeof(UK_OID_OCSP_ARCHIVE_CUTOFF)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_OCSP_SERVICE_LOCATOR,
                              sizeof(UK_OID_OCSP_SERVICE_LOCATOR)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_INVALIDITY_DATE,
                              sizeof(UK_OID_INVALIDITY_DATE)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_CERT_ISSUER,
                              sizeof(UK_OID_CERT_ISSUER)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_AKID,
                              sizeof(UK_OID_AKID)) ||
            uk_avb_der_oid_eq(&oid, UK_OID_ISSUER_ALT_NAME,
                              sizeof(UK_OID_ISSUER_ALT_NAME)))
            continue;
        if (critical) return -2; /* 未知 critical 不静默忽略 */
    }
    return 0;
}
/* OCSP GeneralizedTime (tag 须 0x18)。 */
static int uk_ocsp_time(const uk_avb_der *o, int64_t *out) {
    if (o->tag != 0x18) return -1;
    return uk_x509_time_parse(o, out);
}
static int uk_ocsp_parse_single(const uint8_t *d, size_t n,
                                uk_ocsp_single *sg) {
    const uint8_t *p = d, *end = d + n;
    uk_avb_der seq, cid, x;
    memset(sg, 0, sizeof(*sg));
    if (uk_avb_der_read(&p, end, &seq) || seq.tag != 0x30 ||
        p != end) return -1;
    p = seq.val; end = seq.val + seq.val_n;
    if (uk_avb_der_read(&p, end, &cid) || cid.tag != 0x30)
        return -1;
    { const uint8_t *q = cid.val, *qe = cid.val + cid.val_n;
      uk_avb_der alg, oid, param, nh, kh, serial;
      if (uk_avb_der_read(&q, qe, &alg) || alg.tag != 0x30)
          return -1;
      { const uint8_t *a = alg.val, *ae = alg.val + alg.val_n;
        if (uk_avb_der_read(&a, ae, &oid) || oid.tag != 0x06)
            return -1;
        if (a < ae) { /* 参数须 NULL 或缺席 */
            if (uk_avb_der_read(&a, ae, &param) ||
                param.tag != 0x05 || param.val_n || a != ae)
                return -1;
        } }
      if (uk_avb_der_oid_eq(&oid, UK_OID_SHA1, sizeof(UK_OID_SHA1)))
          sg->hlen = 20;
      else if (uk_avb_der_oid_eq(&oid, UK_OID_SHA256,
                                 sizeof(UK_OID_SHA256)))
          sg->hlen = 32;
      else if (uk_avb_der_oid_eq(&oid, UK_OID_SHA384,
                                 sizeof(UK_OID_SHA384)))
          sg->hlen = 48;
      else if (uk_avb_der_oid_eq(&oid, UK_OID_SHA512,
                                 sizeof(UK_OID_SHA512)))
          sg->hlen = 64;
      else return -2; /* 未知 CertID 哈希算法不冒充 */
      if (uk_avb_der_read(&q, qe, &nh) || nh.tag != 0x04 ||
          nh.val_n != (size_t)sg->hlen) return -1;
      if (uk_avb_der_read(&q, qe, &kh) || kh.tag != 0x04 ||
          kh.val_n != (size_t)sg->hlen) return -1;
      if (uk_avb_der_read(&q, qe, &serial) || serial.tag != 0x02 ||
          !serial.val_n || q != qe) return -1;
      sg->name_hash = nh.val; sg->name_hash_n = nh.val_n;
      sg->key_hash = kh.val; sg->key_hash_n = kh.val_n;
      sg->serial = serial.val; sg->serial_n = serial.val_n; }
    if (uk_avb_der_read(&p, end, &x)) return -1; /* certStatus */
    if (x.tag == 0x80 && !x.val_n) sg->status = 0;
    else if (x.tag == 0x82 && !x.val_n) sg->status = 2;
    else if (x.tag == 0xa1) { /* revoked IMPLICIT RevokedInfo */
        const uint8_t *q = x.val, *qe = x.val + x.val_n;
        uk_avb_der t;
        sg->status = 1;
        if (uk_avb_der_read(&q, qe, &t) ||
            uk_ocsp_time(&t, &sg->rev_time)) return -1;
        if (q < qe) { /* [0] EXPLICIT revocationReason */
            uk_avb_der expl, reason;
            const uint8_t *r, *re;
            if (uk_avb_der_read(&q, qe, &expl) || expl.tag != 0xa0 ||
                q != qe) return -1;
            r = expl.val; re = expl.val + expl.val_n;
            if (uk_avb_der_read(&r, re, &reason) ||
                reason.tag != 0x0a || reason.val_n != 1 || r != re)
                return -1;
        }
    } else return -1;
    if (uk_avb_der_read(&p, end, &x) ||
        uk_ocsp_time(&x, &sg->this_update)) return -1;
    while (p < end) {
        uk_avb_der f, inner;
        const uint8_t *q, *qe;
        int er;
        if (uk_avb_der_read(&p, end, &f)) return -1;
        q = f.val; qe = f.val + f.val_n;
        if (f.tag == 0xa0 && !sg->has_next) { /* nextUpdate */
            if (uk_avb_der_read(&q, qe, &inner) || q != qe ||
                uk_ocsp_time(&inner, &sg->next_update) ||
                sg->next_update < sg->this_update) return -1;
            sg->has_next = 1;
        } else if (f.tag == 0xa1) { /* singleExtensions */
            if (uk_avb_der_read(&q, qe, &inner) ||
                inner.tag != 0x30 || q != qe) return -1;
            er = uk_ocsp_ext_check(inner.val,
                                   inner.val + inner.val_n,
                                   NULL, NULL);
            if (er) return er;
        } else return -1;
    }
    return p == end ? 0 : -1;
}
/* 解析一份 OCSPResponse。0 ok / -1 畸形 / -2 不支持形 /
 * -3 responseStatus 非 successful。 */
static int uk_ocsp_parse(const uint8_t *d, size_t n, uk_ocsp_resp *r) {
    const uint8_t *p = d, *end = d + n;
    uk_avb_der outer, x;
    memset(r, 0, sizeof(*r));
    if (uk_avb_der_read(&p, end, &outer) || outer.tag != 0x30 ||
        p != end) return -1;
    p = outer.val; end = outer.val + outer.val_n;
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0x0a ||
        !x.val_n || x.val_n > 2 || (x.val[0] & 0x80)) return -1;
    if (x.val_n > 1 || x.val[0] != 0) /* 非 successful */
        return p == end ? -3 : -1;
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0xa0 || p != end)
        return -1;
    { const uint8_t *q = x.val, *qe = x.val + x.val_n;
      uk_avb_der rb, oid, oct;
      if (uk_avb_der_read(&q, qe, &rb) || rb.tag != 0x30 ||
          q != qe) return -1;
      q = rb.val; qe = rb.val + rb.val_n;
      if (uk_avb_der_read(&q, qe, &oid) || oid.tag != 0x06)
          return -1;
      if (!uk_avb_der_oid_eq(&oid, UK_OID_OCSP_BASIC,
                             sizeof(UK_OID_OCSP_BASIC)))
          return -2; /* 非 Basic 响应不冒充 */
      if (uk_avb_der_read(&q, qe, &oct) || oct.tag != 0x04 ||
          q != qe) return -1;
      p = oct.val; end = oct.val + oct.val_n; }
    { uk_avb_der basic, tbs, alg, sigbits;
      if (uk_avb_der_read(&p, end, &basic) || basic.tag != 0x30 ||
          p != end) return -1;
      p = basic.val; end = basic.val + basic.val_n;
      if (uk_avb_der_read(&p, end, &tbs) || tbs.tag != 0x30)
          return -1;
      r->tbs = tbs.tlv; r->tbs_n = tbs.tlv_n;
      if (uk_avb_der_read(&p, end, &alg) || alg.tag != 0x30)
          return -1;
      uk_x509_sig_alg_classify(&alg, &r->sig_kind, &r->sig_hlen);
      if (uk_avb_der_read(&p, end, &sigbits) ||
          sigbits.tag != 0x03 || !sigbits.val_n ||
          sigbits.val[0] != 0) return -1;
      r->sig = sigbits.val + 1; r->sig_n = sigbits.val_n - 1;
      if (p < end) { /* certs [0] EXPLICIT SEQUENCE OF */
          uk_avb_der expl, seq, cert;
          const uint8_t *q, *qe;
          if (uk_avb_der_read(&p, end, &expl) || expl.tag != 0xa0 ||
              p != end) return -1;
          q = expl.val; qe = expl.val + expl.val_n;
          if (uk_avb_der_read(&q, qe, &seq) || seq.tag != 0x30 ||
              q != qe) return -1;
          q = seq.val; qe = seq.val + seq.val_n;
          if (q == qe) return -1; /* 空 certs 须缺席 */
          while (q < qe) {
              if (uk_avb_der_read(&q, qe, &cert) ||
                  cert.tag != 0x30 ||
                  r->cert_n >= UK_OCSP_MAX_CERTS) return -1;
              if (uk_x509_parse_key(cert.tlv, cert.tlv_n,
                                    &r->certs[r->cert_n]))
                  return -1;
              r->cert_n++;
          }
      }
      p = tbs.val; end = tbs.val + tbs.val_n; }
    if (p < end) { /* version [0] EXPLICIT INTEGER v1=0 */
        const uint8_t *save = p;
        uk_avb_der f;
        if (!uk_avb_der_read(&p, end, &f) && f.tag == 0xa0) {
            const uint8_t *q = f.val, *qe = f.val + f.val_n;
            uk_avb_der v;
            if (uk_avb_der_read(&q, qe, &v) || v.tag != 0x02 ||
                v.val_n != 1 || v.val[0] != 0 || q != qe)
                return -1;
        } else p = save;
    }
    if (uk_avb_der_read(&p, end, &x)) return -1; /* responderID */
    if (x.tag == 0xa1) { /* byName: 内含 Name SEQUENCE */
        const uint8_t *q = x.val, *qe = x.val + x.val_n;
        uk_avb_der name;
        if (uk_avb_der_read(&q, qe, &name) || name.tag != 0x30 ||
            q != qe) return -1;
        r->rid = name.tlv; r->rid_n = name.tlv_n;
    } else if (x.tag == 0xa2) { /* byKey [2] EXPLICIT OCTET
                                   STRING: SHA-1 公钥哈希 */
        const uint8_t *q = x.val, *qe = x.val + x.val_n;
        uk_avb_der oct;
        if (uk_avb_der_read(&q, qe, &oct) || oct.tag != 0x04 ||
            oct.val_n != 20 || q != qe) return -1;
        r->rid_by_key = 1; r->rid = oct.val; r->rid_n = oct.val_n;
    } else return -1;
    if (uk_avb_der_read(&p, end, &x) ||
        uk_ocsp_time(&x, &r->produced_at)) return -1;
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0x30)
        return -1; /* responses */
    { const uint8_t *q = x.val, *qe = x.val + x.val_n;
      if (q == qe) return -1; /* 空 responses */
      while (q < qe) {
          uk_avb_der single;
          int pr;
          if (uk_avb_der_read(&q, qe, &single) ||
              single.tag != 0x30 ||
              r->single_n >= UK_OCSP_MAX_SINGLES) return -1;
          pr = uk_ocsp_parse_single(single.tlv, single.tlv_n,
                                    &r->singles[r->single_n]);
          if (pr) return pr;
          r->single_n++;
      } }
    if (p < end) { /* responseExtensions [1] EXPLICIT */
        uk_avb_der expl, seq;
        const uint8_t *q, *qe;
        int er;
        if (uk_avb_der_read(&p, end, &expl) || expl.tag != 0xa1 ||
            p != end) return -1;
        q = expl.val; qe = expl.val + expl.val_n;
        if (uk_avb_der_read(&q, qe, &seq) || seq.tag != 0x30 ||
            q != qe) return -1;
        er = uk_ocsp_ext_check(seq.val, seq.val + seq.val_n,
                               &r->nonce, &r->nonce_n);
        if (er) return er;
    }
    return p == end ? 0 : -1;
}
/* 装载 OCSP 包。成功返回 malloc 缓冲 (resps 指针指向其中),
 * *fail 置具体原因; 失败返回 NULL。 */
static uint8_t *uk_ocsp_load(const char *path, uk_ocsp_resp *resps,
                             int *n_out, const char **fail) {
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char begin[] = "-----BEGIN OCSP RESPONSE-----";
    uint8_t *d = NULL, *out; size_t n = 0, o = 0;
    size_t offs[UK_OCSP_MAX], lens[UK_OCSP_MAX];
    int cnt = 0, i;
    *n_out = 0; *fail = "cert-ocsp-unusable";
    if (uk_avb_read_all(path, &d, &n) || !n) { free(d); return NULL; }
    out = (uint8_t *)malloc(n);
    if (!out) { free(d); return NULL; }
    if (n >= sizeof(begin) - 1 &&
        memmem(d, n, begin, sizeof(begin) - 1)) {
        size_t pos = 0;
        while (pos < n) {
            const uint8_t *hit = (const uint8_t *)memmem(
                d + pos, n - pos, begin, sizeof(begin) - 1);
            size_t start, j; int acc = 0, acc_bits = 0, done = 0;
            if (!hit) break;
            if (cnt >= UK_OCSP_MAX) goto bad;
            j = (size_t)(hit - d) + sizeof(begin) - 1;
            while (j < n && d[j] != '\n') j++; /* 跳过 BEGIN 行尾 */
            start = o;
            for (; j < n; j++) {
                const char *h;
                if (d[j] == '-') { done = 1; break; }
                if (d[j] == '=') continue;
                h = strchr(b64, d[j]);
                if (!h) continue;
                acc = (acc << 6) | (int)(h - b64); acc_bits += 6;
                if (acc_bits >= 8) {
                    acc_bits -= 8;
                    out[o++] = (uint8_t)(acc >> acc_bits);
                }
            }
            if (!done || o == start) goto bad;
            offs[cnt] = start; lens[cnt] = o - start; cnt++;
            pos = j;
        }
        if (!cnt) goto bad;
    } else { /* DER 拼接 */
        const uint8_t *p = d, *end = d + n;
        memcpy(out, d, n); o = n;
        while (p < end) {
            uk_avb_der x; const uint8_t *save;
            while (p < end && (*p == '\n' || *p == '\r' ||
                               *p == ' ' || *p == '\t')) p++;
            if (p >= end) break;
            save = p;
            if (cnt >= UK_OCSP_MAX ||
                uk_avb_der_read(&p, end, &x) || x.tag != 0x30)
                goto bad;
            offs[cnt] = (size_t)(save - d); lens[cnt] = x.tlv_n;
            cnt++;
        }
        if (!cnt) goto bad;
    }
    for (i = 0; i < cnt; i++) {
        int pr = uk_ocsp_parse(out + offs[i], lens[i], &resps[i]);
        if (pr) {
            if (pr == -2) *fail = "cert-ocsp-unsupported";
            else if (pr == -3) *fail = "cert-ocsp-status";
            goto bad;
        }
    }
    free(d);
    *n_out = cnt;
    return out;
bad:
    free(out); free(d); return NULL;
}
/* ---- OCSP 请求 nonce 对拍 (phase17) ----
 * ocsp-request=FILE: PEM "OCSP REQUEST" 包或 DER 拼接
 * (≤16)。逐请求核 TBSRequest: version/requestorName 形、
 * requestList 每项 CertID 形 (哈希算法同响应面)、
 * requestExtensions [2] 扩展表 (未知 critical fail-closed);
 * 每请求须带 nonce 扩展。phase19: optionalSignature 真验
 * 签 (内嵌签名者证公钥验 tbsRequest, requestorName 目录
 * 名对签名者 subject, keyUsage 在场须 digitalSignature;
 * 签名者证有效期在 uk_ocsp_check 对 cert-time 判)。
 * 0 ok / -1 畸形 / -2 不支持形 / -3 请求无 nonce /
 * -4 签名不符 / -5 签名算法不支持 / -6 无签名者证无法验 /
 * -7 签名者 keyUsage 未授权 / -8 requestorName 不符。 */
typedef struct {
    int hlen;
    const uint8_t *name_hash; size_t name_hash_n;
    const uint8_t *key_hash; size_t key_hash_n;
    const uint8_t *serial; size_t serial_n;
} uk_ocsp_certid;
typedef struct {
    const uint8_t *nonce; size_t nonce_n;
    int certid_n; uk_ocsp_certid certids[UK_OCSP_MAX_SINGLES];
    int signed_req; /* phase19: optionalSignature 在场且已验 */
    int signer; /* 内嵌签名者证下标, 未签名为 -1 */
    int cert_n; uk_x509_rsa certs[UK_OCSP_MAX_CERTS];
    const uint8_t *requestor; size_t requestor_n; /* DirName
        Name TLV, NULL = 无 requestorName 目录名 */
    int requestor_other; /* requestorName 在场但非目录名 */
} uk_ocsp_request;
static int uk_ocsp_parse_request(const uint8_t *d, size_t n,
                                 uk_ocsp_request *rq) {
    const uint8_t *p = d, *end = d + n;
    const uint8_t *req_sig = NULL; size_t req_sig_n = 0;
    int req_sig_kind = -1, req_sig_hlen = 0;
    uk_avb_der outer, tbs, x;
    memset(rq, 0, sizeof(*rq));
    rq->signer = -1;
    if (uk_avb_der_read(&p, end, &outer) || outer.tag != 0x30 ||
        p != end) return -1;
    p = outer.val; end = outer.val + outer.val_n;
    if (uk_avb_der_read(&p, end, &tbs) || tbs.tag != 0x30)
        return -1;
    if (p < end) { /* optionalSignature [0] EXPLICIT (phase19
                      真验签, 此处先捕获算法/签名/内嵌证) */
        const uint8_t *q, *qe;
        uk_avb_der expl, seq, alg, sig;
        if (uk_avb_der_read(&p, end, &expl) || expl.tag != 0xa0 ||
            p != end) return -1;
        rq->signed_req = 1;
        q = expl.val; qe = expl.val + expl.val_n;
        if (uk_avb_der_read(&q, qe, &seq) || seq.tag != 0x30 ||
            q != qe) return -1;
        q = seq.val; qe = seq.val + seq.val_n;
        if (uk_avb_der_read(&q, qe, &alg) || alg.tag != 0x30)
            return -1;
        uk_x509_sig_alg_classify(&alg, &req_sig_kind,
                                 &req_sig_hlen);
        if (req_sig_kind < 0) return -5; /* 未知签名算法不冒充 */
        if (uk_avb_der_read(&q, qe, &sig) || sig.tag != 0x03 ||
            !sig.val_n || sig.val[0] != 0) return -1;
        req_sig = sig.val + 1; req_sig_n = sig.val_n - 1;
        if (q < qe) { /* certs [0] EXPLICIT SEQUENCE OF */
            uk_avb_der certs, cseq, cert;
            const uint8_t *r, *re;
            if (uk_avb_der_read(&q, qe, &certs) ||
                certs.tag != 0xa0 || q != qe) return -1;
            r = certs.val; re = certs.val + certs.val_n;
            if (uk_avb_der_read(&r, re, &cseq) ||
                cseq.tag != 0x30 || r != re) return -1;
            r = cseq.val; re = cseq.val + cseq.val_n;
            if (r == re) return -1; /* 空 certs 须缺席 */
            while (r < re) {
                if (uk_avb_der_read(&r, re, &cert) ||
                    cert.tag != 0x30 ||
                    rq->cert_n >= UK_OCSP_MAX_CERTS) return -1;
                if (uk_x509_parse_key(cert.tlv, cert.tlv_n,
                                      &rq->certs[rq->cert_n]))
                    return -1;
                rq->cert_n++;
            }
        }
        if (!rq->cert_n) return -6; /* 无签名者证无法验签 */
    }
    p = tbs.val; end = tbs.val + tbs.val_n;
    if (p < end) { /* version [0] EXPLICIT INTEGER v1=0 */
        const uint8_t *save = p;
        uk_avb_der f;
        if (!uk_avb_der_read(&p, end, &f) && f.tag == 0xa0) {
            const uint8_t *q = f.val, *qe = f.val + f.val_n;
            uk_avb_der v;
            if (uk_avb_der_read(&q, qe, &v) || v.tag != 0x02 ||
                v.val_n != 1 || v.val[0] != 0 || q != qe)
                return -1;
        } else p = save;
    }
    if (p < end) { /* requestorName [1] EXPLICIT GeneralName */
        const uint8_t *save = p;
        uk_avb_der f;
        if (!uk_avb_der_read(&p, end, &f) && f.tag == 0xa1) {
            const uint8_t *q = f.val, *qe = f.val + f.val_n;
            uk_avb_der gn;
            if (uk_avb_der_read(&q, qe, &gn) || q != qe)
                return -1;
            if (gn.tag == 0xa4) { /* directoryName: 内含 Name */
                const uint8_t *r = gn.val, *re = gn.val + gn.val_n;
                uk_avb_der name;
                if (uk_avb_der_read(&r, re, &name) ||
                    name.tag != 0x30 || r != re) return -1;
                rq->requestor = name.tlv;
                rq->requestor_n = name.tlv_n;
            } else rq->requestor_other = 1;
        } else p = save;
    }
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0x30)
        return -1; /* requestList */
    { const uint8_t *q = x.val, *qe = x.val + x.val_n;
      if (q == qe) return -1; /* 空 requestList */
      while (q < qe) {
          uk_avb_der req, cid;
          const uint8_t *r, *re;
          if (uk_avb_der_read(&q, qe, &req) || req.tag != 0x30)
              return -1;
          r = req.val; re = req.val + req.val_n;
          if (uk_avb_der_read(&r, re, &cid) || cid.tag != 0x30)
              return -1;
          { const uint8_t *c = cid.val, *ce = cid.val + cid.val_n;
            uk_avb_der alg, oid, param, nh, kh, serial;
            int hlen;
            if (uk_avb_der_read(&c, ce, &alg) || alg.tag != 0x30)
                return -1;
            { const uint8_t *a = alg.val, *ae = alg.val + alg.val_n;
              if (uk_avb_der_read(&a, ae, &oid) || oid.tag != 0x06)
                  return -1;
              if (a < ae) {
                  if (uk_avb_der_read(&a, ae, &param) ||
                      param.tag != 0x05 || param.val_n || a != ae)
                      return -1;
              } }
            if (uk_avb_der_oid_eq(&oid, UK_OID_SHA1,
                                  sizeof(UK_OID_SHA1))) hlen = 20;
            else if (uk_avb_der_oid_eq(&oid, UK_OID_SHA256,
                                       sizeof(UK_OID_SHA256)))
                hlen = 32;
            else if (uk_avb_der_oid_eq(&oid, UK_OID_SHA384,
                                       sizeof(UK_OID_SHA384)))
                hlen = 48;
            else if (uk_avb_der_oid_eq(&oid, UK_OID_SHA512,
                                       sizeof(UK_OID_SHA512)))
                hlen = 64;
            else return -2; /* 未知 CertID 哈希不冒充 */
            if (uk_avb_der_read(&c, ce, &nh) || nh.tag != 0x04 ||
                nh.val_n != (size_t)hlen) return -1;
            if (uk_avb_der_read(&c, ce, &kh) || kh.tag != 0x04 ||
                kh.val_n != (size_t)hlen) return -1;
            if (uk_avb_der_read(&c, ce, &serial) ||
                serial.tag != 0x02 || !serial.val_n || c != ce)
                return -1;
            if (rq->certid_n >= UK_OCSP_MAX_SINGLES)
                return -1; /* phase18: 单请求 CertID 上限 */
            { uk_ocsp_certid *ci =
                  &rq->certids[rq->certid_n++];
              ci->hlen = hlen;
              ci->name_hash = nh.val; ci->name_hash_n = nh.val_n;
              ci->key_hash = kh.val; ci->key_hash_n = kh.val_n;
              ci->serial = serial.val;
              ci->serial_n = serial.val_n; } }
          if (r < re) { /* singleRequestExtensions [0] EXPLICIT */
              uk_avb_der expl, seq;
              const uint8_t *s, *se;
              int er;
              if (uk_avb_der_read(&r, re, &expl) ||
                  expl.tag != 0xa0 || r != re) return -1;
              s = expl.val; se = expl.val + expl.val_n;
              if (uk_avb_der_read(&s, se, &seq) ||
                  seq.tag != 0x30 || s != se) return -1;
              er = uk_ocsp_ext_check(seq.val, seq.val + seq.val_n,
                                     NULL, NULL);
              if (er) return er;
          }
      } }
    if (p < end) { /* requestExtensions [2] EXPLICIT */
        uk_avb_der expl, seq;
        const uint8_t *q, *qe;
        int er;
        if (uk_avb_der_read(&p, end, &expl) || expl.tag != 0xa2 ||
            p != end) return -1;
        q = expl.val; qe = expl.val + expl.val_n;
        if (uk_avb_der_read(&q, qe, &seq) || seq.tag != 0x30 ||
            q != qe) return -1;
        er = uk_ocsp_ext_check(seq.val, seq.val + seq.val_n,
                               &rq->nonce, &rq->nonce_n);
        if (er) return er;
    }
    if (p != end) return -1;
    if (rq->signed_req) { /* phase19: tbsRequest 签名真验 */
        int i;
        for (i = 0; i < rq->cert_n; i++) {
            /* 算法已分类支持, 密钥形与算法不配 (-2) 同属
             * 签名者证不符, 不冒充算法不支持 */
            if (uk_x509_verify_sig(&rq->certs[i],
                                   tbs.tlv, tbs.tlv_n,
                                   req_sig, req_sig_n,
                                   req_sig_kind,
                                   req_sig_hlen) == 0) {
                rq->signer = i; break;
            }
        }
        if (rq->signer < 0) return -4;
        if (rq->certs[rq->signer].ku_present &&
            !(rq->certs[rq->signer].ku_first & 0x80))
            return -7; /* keyUsage 无 digitalSignature */
        if (rq->requestor_other ||
            (rq->requestor &&
             (rq->requestor_n !=
                  rq->certs[rq->signer].subject_n ||
              memcmp(rq->requestor,
                     rq->certs[rq->signer].subject_tlv,
                     rq->requestor_n) != 0)))
            return -8; /* requestorName 不绑签名者 */
    }
    if (!rq->nonce) return -3; /* 请求无 nonce 不冒充已绑定 */
    return 0;
}
/* 装载 OCSP 请求包。成功返回 malloc 缓冲 (reqs 指针指向
 * 其中), *fail 置具体原因; 失败返回 NULL。 */
static uint8_t *uk_ocsp_request_load(const char *path,
                                     uk_ocsp_request *reqs,
                                     int *n_out,
                                     const char **fail) {
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char begin[] = "-----BEGIN OCSP REQUEST-----";
    uint8_t *d = NULL, *out; size_t n = 0, o = 0;
    size_t offs[UK_OCSP_MAX], lens[UK_OCSP_MAX];
    int cnt = 0, i;
    *n_out = 0; *fail = "cert-ocsp-request-unusable";
    if (uk_avb_read_all(path, &d, &n) || !n) { free(d); return NULL; }
    out = (uint8_t *)malloc(n);
    if (!out) { free(d); return NULL; }
    if (n >= sizeof(begin) - 1 &&
        memmem(d, n, begin, sizeof(begin) - 1)) {
        size_t pos = 0;
        while (pos < n) {
            const uint8_t *hit = (const uint8_t *)memmem(
                d + pos, n - pos, begin, sizeof(begin) - 1);
            size_t start, j; int acc = 0, acc_bits = 0, done = 0;
            if (!hit) break;
            if (cnt >= UK_OCSP_MAX) goto bad;
            j = (size_t)(hit - d) + sizeof(begin) - 1;
            while (j < n && d[j] != '\n') j++;
            start = o;
            for (; j < n; j++) {
                const char *h;
                if (d[j] == '-') { done = 1; break; }
                if (d[j] == '=') continue;
                h = strchr(b64, d[j]);
                if (!h) continue;
                acc = (acc << 6) | (int)(h - b64); acc_bits += 6;
                if (acc_bits >= 8) {
                    acc_bits -= 8;
                    out[o++] = (uint8_t)(acc >> acc_bits);
                }
            }
            if (!done || o == start) goto bad;
            offs[cnt] = start; lens[cnt] = o - start; cnt++;
            pos = j;
        }
        if (!cnt) goto bad;
    } else { /* DER 拼接 */
        const uint8_t *p = d, *end = d + n;
        memcpy(out, d, n); o = n;
        while (p < end) {
            uk_avb_der x; const uint8_t *save;
            while (p < end && (*p == '\n' || *p == '\r' ||
                               *p == ' ' || *p == '\t')) p++;
            if (p >= end) break;
            save = p;
            if (cnt >= UK_OCSP_MAX ||
                uk_avb_der_read(&p, end, &x) || x.tag != 0x30)
                goto bad;
            offs[cnt] = (size_t)(save - d); lens[cnt] = x.tlv_n;
            cnt++;
        }
        if (!cnt) goto bad;
    }
    for (i = 0; i < cnt; i++) {
        int pr = uk_ocsp_parse_request(out + offs[i], lens[i],
                                       &reqs[i]);
        if (pr) {
            if (pr == -2) *fail = "cert-ocsp-request-unsupported";
            else if (pr == -3)
                *fail = "cert-ocsp-request-nonce-missing";
            else if (pr == -4)
                *fail = "cert-ocsp-request-signature-mismatch";
            else if (pr == -5)
                *fail = "cert-ocsp-request-signature-unsupported";
            else if (pr == -6)
                *fail = "cert-ocsp-request-signature-unverified";
            else if (pr == -7)
                *fail = "cert-ocsp-request-signer-unauthorized";
            else if (pr == -8)
                *fail = "cert-ocsp-request-requestor-mismatch";
            goto bad;
        }
    }
    free(d);
    *n_out = cnt;
    return out;
bad:
    free(out); free(d); return NULL;
}
static int uk_ocsp_rid_matches(const uk_ocsp_resp *r,
                               const uk_x509_rsa *cand) {
    uint8_t digest[20];
    if (!r->rid_by_key)
        return cand->subject_n == r->rid_n &&
               memcmp(cand->subject_tlv, r->rid, r->rid_n) == 0;
    uk_avb_sha1(cand->spki_key, cand->spki_key_n, digest);
    return memcmp(digest, r->rid, 20) == 0;
}
static int uk_ocsp_eku_allows(const uk_x509_rsa *c) {
    int i;
    for (i = 0; i < c->eku_n; i++)
        if (c->eku_len[i] == sizeof(UK_OID_EKU_OCSP_SIGNING) &&
            memcmp(c->eku[i], UK_OID_EKU_OCSP_SIGNING,
                   sizeof(UK_OID_EKU_OCSP_SIGNING)) == 0)
            return 1;
    return 0;
}
/* phase20: 请求签名者信任锚链。锚 = leaf 本身或已验 leaf
 * 链路径 (path 池下标) 上的证书; chain 池中不在路径上的
 * 证书不作锚 (未随 leaf 链验过)。内嵌证可作中间 CA 桥接,
 * 逐级核 issuer 名/AKID-SKID/CA/keyUsage keyCertSign/有效期/
 * pathLen (其下非自签发中间 CA 数)/nameConstraints (施加于
 * 其下签名者与中间 CA)/TBS 签名, 限深 8, visited 防环。
 * 锚作签发者时其 CA/keyCertSign/有效期仍核 (leaf 非 CA 不
 * 能签发签名者, leaf 本身作签名者走身份锚)。EKU/策略不
 * 施加于请求签名链 (用途非 codeSigning, 登记边界)。 */
static const uk_x509_rsa *uk_ocsp_req_anchor_is(
                                 const uk_x509_rsa *cur,
                                 const uk_x509_rsa *leaf,
                                 const uk_x509_rsa *pool,
                                 const int *path, int path_n) {
    int k;
    for (k = -1; k < path_n; k++) {
        const uk_x509_rsa *a = k < 0 ? leaf : &pool[path[k]];
        if (a->subject_n == cur->subject_n &&
            memcmp(a->subject_tlv, cur->subject_tlv,
                   cur->subject_n) == 0 &&
            a->serial_n == cur->serial_n &&
            memcmp(a->serial, cur->serial, cur->serial_n) == 0 &&
            a->spki_key_n == cur->spki_key_n &&
            memcmp(a->spki_key, cur->spki_key,
                   cur->spki_key_n) == 0)
            return a; /* 同 subject+serial+公钥 = 同一锚证 */
    }
    return NULL;
}
static int uk_ocsp_req_signer_dfs(const uk_x509_rsa *cur,
                                  const uk_ocsp_request *rq,
                                  const uk_x509_rsa *leaf,
                                  const uk_x509_rsa *pool,
                                  const int *path, int path_n,
                                  int64_t now, int depth,
                                  uint32_t visited,
                                  const uk_x509_rsa **below,
                                  int below_n,
                                  const uk_x509_rsa **rev_certs,
                                  int *rev_n,
                                  const uk_x509_rsa **anchor_out) {
    int i, k;
    const uk_x509_rsa *anchor =
        uk_ocsp_req_anchor_is(cur, leaf, pool, path, path_n);
    if (anchor) { /* phase21: 吊销面 = below (锚证本身已随
                   * leaf/链 CRL 覆盖, 不重复判) */
        for (k = 0; k < below_n; k++) rev_certs[k] = below[k];
        *rev_n = below_n;
        *anchor_out = anchor;
        return 1;
    }
    if (depth >= 8) return 0;
    /* 候选签发者: 内嵌证 (中间 CA) + leaf/路径锚证。 */
    for (i = -1 - path_n; i < rq->cert_n; i++) {
        const uk_x509_rsa *cand;
        int is_anchor = i < 0, bad = 0;
        if (is_anchor) {
            int idx = -1 - i; /* -1=leaf, 其余 path 下标 */
            cand = idx < 0 ? leaf : &pool[path[idx]];
        } else {
            if (visited & (1u << i)) continue;
            cand = &rq->certs[i];
        }
        if (cand->subject_n != cur->issuer_n ||
            memcmp(cand->subject_tlv, cur->issuer_tlv,
                   cur->issuer_n) != 0) continue;
        if (cur->akid && cand->skid &&
            (cur->akid_n != cand->skid_n ||
             memcmp(cur->akid, cand->skid, cur->akid_n) != 0))
            continue;
        if (cand->ca != 1) continue;
        if (cand->ku_present && !(cand->ku_first & 0x04))
            continue; /* keyUsage 无 keyCertSign */
        if (now < cand->not_before || now > cand->not_after)
            continue;
        if (cand->path_len >= 0) {
            /* 其下非自签发中间 CA: cur 本身 (若为 CA) + below */
            int below_ca = (cur->ca == 1 &&
                (cur->issuer_n != cur->subject_n ||
                 memcmp(cur->issuer_tlv, cur->subject_tlv,
                        cur->issuer_n) != 0)) ? 1 : 0;
            for (k = 0; k < below_n; k++)
                if (below[k]->ca == 1 &&
                    (below[k]->issuer_n != below[k]->subject_n ||
                     memcmp(below[k]->issuer_tlv,
                            below[k]->subject_tlv,
                            below[k]->issuer_n) != 0))
                    below_ca++;
            if (below_ca > cand->path_len) continue;
        }
        { const char *ncfail = NULL;
          if (uk_x509_nc_check(cand, cur, &ncfail) != 0)
              bad = 1;
          for (k = 0; !bad && k < below_n; k++)
              if (uk_x509_nc_check(cand, below[k], &ncfail) != 0)
                  bad = 1;
          if (bad) continue; }
        if (uk_x509_signed_by(cur, cand) != 0) continue;
        if (is_anchor) { /* phase21: 吊销面 below + cur */
            for (k = 0; k < below_n; k++) rev_certs[k] = below[k];
            rev_certs[below_n] = cur;
            *rev_n = below_n + 1;
            *anchor_out = cand;
            return 1;
        }
        { const uk_x509_rsa *nbelow[9];
          for (k = 0; k < below_n; k++) nbelow[k] = below[k];
          nbelow[below_n] = cur;
          if (uk_ocsp_req_signer_dfs(cand, rq, leaf, pool, path,
                                     path_n, now, depth + 1,
                                     visited | (1u << i),
                                     nbelow, below_n + 1,
                                     rev_certs, rev_n,
                                     anchor_out))
              return 1; }
    }
    return 0;
}
/* phase21: CRL 对路径实际签发者证的真实性 (subject 对拍 +
 * AKID/SKID 双 present 对拍 + keyUsage cRLSign + 时效 +
 * TBS 签名真验), 同 phase14 口径。 */
static int uk_ocsp_req_crl_authentic(const uk_crl *crl,
                                     const uk_x509_rsa *issuer,
                                     int64_t now) {
    if (issuer->subject_n != crl->issuer_n ||
        memcmp(issuer->subject_tlv, crl->issuer_tlv,
               crl->issuer_n) != 0) return 0;
    if (now < crl->this_update) return 0;
    if (crl->has_next && now > crl->next_update) return 0;
    if (crl->akid && issuer->skid &&
        (crl->akid_n != issuer->skid_n ||
         memcmp(crl->akid, issuer->skid, crl->akid_n) != 0))
        return 0;
    if (issuer->ku_present && !(issuer->ku_first & 0x02))
        return 0; /* keyUsage 无 cRLSign */
    return uk_x509_verify_sig(issuer, crl->tbs_tlv, crl->tbs_n,
                              crl->sig, crl->sig_n,
                              crl->sig_kind, crl->sig_hlen) == 0;
}
/* phase21: 签名者链吊销覆盖。rev_certs 为锚定路径上非锚
 * 证 (签名者 + 内嵌中间 CA, 自下而上), 逐证须有其实际
 * 签发者 (上一证或锚证) 真实 CRL 覆盖, 吊销序列号拒绝;
 * 暂缓 CRL (issuer 为内嵌证) 须能以任一内嵌证验签收口,
 * 否则响亮拒绝, 不把未验 CRL 静默放过。 */
static int uk_ocsp_req_signer_rev_check(
        const uk_x509_rsa **rev_certs, int rev_n,
        const uk_x509_rsa *anchor,
        uk_crl *crls, int crl_n,
        const uk_ocsp_request *reqs, int req_n,
        int64_t now, const char **fail) {
    int i, j, k;
    for (i = 0; i < rev_n; i++) {
        const uk_x509_rsa *cert = rev_certs[i];
        const uk_x509_rsa *issuer =
            i + 1 < rev_n ? rev_certs[i + 1] : anchor;
        int covered = 0;
        for (j = 0; j < crl_n; j++) {
            uk_crl *crl = &crls[j];
            if (!uk_ocsp_req_crl_authentic(crl, issuer, now))
                continue;
            crl->validated = 1; /* 已以实际签发者收口 */
            covered = 1;
            for (k = 0; k < crl->rev_n; k++)
                if (crl->rev_date[k] <= now &&
                    uk_crl_serial_eq(crl->rev_serial[k],
                                     crl->rev_serial_n[k],
                                     cert->serial,
                                     cert->serial_n)) {
                    *fail =
                        "cert-ocsp-request-signer-revoked";
                    return -1;
                }
        }
        if (!covered) {
            *fail = "cert-ocsp-request-signer-crl-missing";
            return -1;
        }
    }
    for (j = 0; j < crl_n; j++) { /* 暂缓 CRL 收口扫 */
        uk_crl *crl = &crls[j];
        int ok = 0;
        if (!crl->deferred || crl->validated) continue;
        for (i = 0; i < req_n && !ok; i++)
            for (k = 0; k < reqs[i].cert_n && !ok; k++)
                if (uk_ocsp_req_crl_authentic(
                        crl, &reqs[i].certs[k], now))
                    ok = 1;
        if (!ok) {
            *fail = "cert-crl-signature-mismatch";
            return -1;
        }
        crl->validated = 1;
    }
    return 0;
}
/* OCSP 全核: 逐响应验签名者/签名/时效, 再判覆盖与状态。
 * path/path_n 为链路径池下标 (无 chain 时 0, 只判 leaf)。
 * reqs/req_n 非空时 (phase17) 每响应签名验过后须带与某一
 * 请求 nonce 逐字节相等的 response nonce, 缺失/不符拒;
 * phase18 再逐项对拍请求 CertID 与 nonce 相等响应内的
 * SingleResponse (多重集消费, 未答/未请求单项均拒);
 * phase19 签名请求签名者证有效期对 cert-time 判 (签名
 * 数学/requestorName/keyUsage 已在请求解析时验);
 * phase20 签名者须锚定 leaf/已验链路径, 否则
 * cert-ocsp-request-signer-untrusted 响亮拒绝;
 * phase21 给 crl= 时签名者链逐证吊销覆盖 (signer-revoked /
 * signer-crl-missing), crls 为 NULL 时不判不冒充;
 * phase22 给 crl= 时委托响应签名者吊销覆盖 (无 nocheck
 * 须签发 CA 真实 CRL 覆盖, responder-revoked /
 * responder-crl-missing; nocheck 跳查);
 * phase24 委托证 OCSP 自查 (实际签发 CA 直签的另一响应
 * SingleResponse 覆盖委托证, 自证/rekey 直签不算,
 * revoked/unknown 拒), *resp_rev_out 0=absent
 * 1=verified 2=nocheck 3=mixed 4=ocsp 5=verified+ocsp。
 * 0 过 / -1 拒 (*fail 置因, *singles_out SingleResponse 总数)。 */
static int uk_ocsp_check(uk_ocsp_resp *resps, int resp_n,
                         const uk_ocsp_request *reqs, int req_n,
                         const uk_x509_rsa *leaf,
                         const uk_x509_rsa *pool, int pool_n,
                         const int *path, int path_n, int64_t now,
                         uk_crl *crls, int crl_n,
                         const char **fail, int *singles_out,
                         int *resp_rev_out) {
    int i, j, k;
    int resp_rev_checked = 0, resp_rev_skipped = 0;
    int resp_rev_ocsp = 0; /* phase24 OCSP 自查覆盖数 */
    *singles_out = 0;
    *resp_rev_out = 0;
    for (i = 0; i < req_n; i++) { /* phase19 签名者证有效期 */
        const uk_x509_rsa *signer;
        if (!reqs[i].signed_req) continue;
        signer = &reqs[i].certs[reqs[i].signer];
        if (now < signer->not_before) {
            *fail = "cert-ocsp-request-signer-not-yet-valid";
            return -1;
        }
        if (now > signer->not_after) {
            *fail = "cert-ocsp-request-signer-expired";
            return -1;
        }
        { const uk_x509_rsa *below[9];
          const uk_x509_rsa *rev_certs[16];
          const uk_x509_rsa *anchor = NULL;
          int rev_n = 0;
          if (!uk_ocsp_req_signer_dfs(signer, &reqs[i], leaf,
                                      pool, path, path_n, now,
                                      0, 1u << reqs[i].signer,
                                      below, 0, rev_certs,
                                      &rev_n, &anchor)) {
              *fail = "cert-ocsp-request-signer-untrusted";
              return -1;
          }
          if (crls && uk_ocsp_req_signer_rev_check(
                  rev_certs, rev_n, anchor, crls, crl_n,
                  reqs, req_n, now, fail) != 0)
              return -1; }
    }
    for (i = 0; i < resp_n; i++) {
        uk_ocsp_resp *r = &resps[i];
        int named = 0, unauth = 0, sig_bad = 0, unv = 0, ok = 0;
        *singles_out += r->single_n;
        if (now < r->produced_at) {
            *fail = "cert-ocsp-not-yet-valid"; return -1;
        }
        for (j = 0; j < r->single_n; j++) {
            const uk_ocsp_single *sg = &r->singles[j];
            if (now < sg->this_update) {
                *fail = "cert-ocsp-not-yet-valid"; return -1;
            }
            if (sg->has_next && now > sg->next_update) {
                *fail = "cert-ocsp-expired"; return -1;
            }
        }
        /* 直签: leaf/链池 CA 证书 */
        for (j = -1; j < pool_n && !ok; j++) {
            const uk_x509_rsa *cand = j < 0 ? leaf : &pool[j];
            int sv;
            if (!uk_ocsp_rid_matches(r, cand)) continue;
            named = 1;
            sv = uk_x509_verify_sig(cand, r->tbs, r->tbs_n,
                                    r->sig, r->sig_n,
                                    r->sig_kind, r->sig_hlen);
            if (sv == 0) {
                ok = 1; r->delegated = 0;
                r->auth_issuer = cand->subject_tlv;
                r->auth_issuer_n = cand->subject_n;
                r->signer_cert = cand; /* phase24 */
            } else if (sv == -2) unv = 1;
            else sig_bad = 1;
        }
        /* 委托: 内嵌证 + EKU OCSP Signing + 链上 CA 签发 */
        for (j = 0; j < r->cert_n && !ok; j++) {
            const uk_x509_rsa *emb = &r->certs[j];
            const uk_x509_rsa *issuer_ca = NULL;
            int ca_ok = 0, m, sv;
            if (!uk_ocsp_rid_matches(r, emb)) continue;
            named = 1;
            if (!uk_ocsp_eku_allows(emb) ||
                (emb->ku_present && !(emb->ku_first & 0x80)) ||
                now < emb->not_before || now > emb->not_after) {
                unauth = 1; continue;
            }
            for (m = -1; m < pool_n && !ca_ok; m++) {
                const uk_x509_rsa *ca = m < 0 ? leaf : &pool[m];
                if (ca->subject_n != emb->issuer_n ||
                    memcmp(ca->subject_tlv, emb->issuer_tlv,
                           emb->issuer_n) != 0) continue;
                if (emb->akid && ca->skid &&
                    (emb->akid_n != ca->skid_n ||
                     memcmp(emb->akid, ca->skid, emb->akid_n) != 0))
                    continue;
                if (uk_x509_signed_by(emb, ca) == 0) {
                    ca_ok = 1; issuer_ca = ca;
                }
            }
            if (!ca_ok) { unauth = 1; continue; }
            sv = uk_x509_verify_sig(emb, r->tbs, r->tbs_n,
                                    r->sig, r->sig_n,
                                    r->sig_kind, r->sig_hlen);
            if (sv == 0) {
                ok = 1; r->delegated = 1;
                r->auth_issuer = emb->issuer_tlv;
                r->auth_issuer_n = emb->issuer_n;
                /* phase22: 记实际签发 CA 证供吊销覆盖判
                 * (同名 rekey 不以路径证冒充签发者) */
                r->delegated_cert = emb;
                r->delegated_issuer = issuer_ca;
                r->signer_cert = emb; /* phase24 */
            } else if (sv == -2) unv = 1;
            else sig_bad = 1;
        }
        if (!ok) {
            *fail = !named ? "cert-ocsp-signer-unknown"
                  : unauth && !sig_bad && !unv
                      ? "cert-ocsp-responder-unauthorized"
                  : unv && !sig_bad
                      ? "cert-ocsp-signature-unverified"
                      : "cert-ocsp-signature-mismatch";
            return -1;
        }
        if (req_n > 0) { /* nonce 对拍 (phase17, 签名验过后) */
            int matched = 0, m;
            if (!r->nonce) {
                *fail = "cert-ocsp-nonce-missing"; return -1;
            }
            for (m = 0; m < req_n && !matched; m++)
                if (reqs[m].nonce_n == r->nonce_n &&
                    memcmp(reqs[m].nonce, r->nonce,
                           r->nonce_n) == 0)
                    matched = 1;
            if (!matched) {
                *fail = "cert-ocsp-nonce-mismatch"; return -1;
            }
        }
    }
    /* phase22+24: 委托证吊销覆盖 (全部响应验签后判, 自查
     * 响应可排在委托响应之后)。nocheck 全跳查; CRL 面同
     * phase22; OCSP 自查面须另一响应由实际签发 CA 证本人
     * 直签 (signer_cert 指针同源, 同名 rekey 不算) 且
     * SingleResponse CertID 对拍委托证序列号+签发者名/钥
     * 哈希, 委托证自签自证不算。两面并行执法: 任一面
     * revoked/unknown 即拒。无 crl 且无 OCSP 覆盖维持
     * absent; 给 crl 且两面皆无覆盖 responder-crl-missing。 */
    for (i = 0; i < resp_n; i++) {
        uk_ocsp_resp *r = &resps[i];
        int crl_covered = 0, ocsp_covered = 0, cj, ck, m;
        if (!r->delegated) continue;
        if (r->delegated_cert->ocsp_nocheck) {
            resp_rev_skipped++; /* RFC 6960 nocheck 跳查 */
            continue;
        }
        if (crls) {
            for (cj = 0; cj < crl_n; cj++) {
                uk_crl *crl = &crls[cj];
                if (!uk_ocsp_req_crl_authentic(
                        crl, r->delegated_issuer, now))
                    continue;
                crl->validated = 1;
                crl_covered = 1;
                for (ck = 0; ck < crl->rev_n; ck++)
                    if (crl->rev_date[ck] <= now &&
                        uk_crl_serial_eq(
                            crl->rev_serial[ck],
                            crl->rev_serial_n[ck],
                            r->delegated_cert->serial,
                            r->delegated_cert->serial_n)) {
                        *fail = "cert-ocsp-responder-revoked";
                        return -1;
                    }
            }
        }
        for (m = 0; m < resp_n; m++) {
            uk_ocsp_resp *r2 = &resps[m];
            if (m == i || r2->delegated ||
                r2->signer_cert != r->delegated_issuer)
                continue; /* 只认签发 CA 本人直签 */
            for (j = 0; j < r2->single_n; j++) {
                const uk_ocsp_single *sg = &r2->singles[j];
                uint8_t digest[64];
                if (!uk_crl_serial_eq(
                        sg->serial, sg->serial_n,
                        r->delegated_cert->serial,
                        r->delegated_cert->serial_n))
                    continue;
                uk_avb_hash_buf(sg->hlen,
                                r->delegated_cert->issuer_tlv,
                                r->delegated_cert->issuer_n,
                                digest);
                if (memcmp(digest, sg->name_hash,
                           (size_t)sg->hlen) != 0) continue;
                uk_avb_hash_buf(sg->hlen,
                                r->delegated_issuer->spki_key,
                                r->delegated_issuer->spki_key_n,
                                digest);
                if (memcmp(digest, sg->key_hash,
                           (size_t)sg->hlen) != 0) continue;
                ocsp_covered = 1;
                if (sg->status == 2) {
                    *fail = "cert-ocsp-responder-unknown";
                    return -1;
                }
                if (sg->status == 1 && sg->rev_time <= now) {
                    *fail = "cert-ocsp-responder-revoked";
                    return -1;
                }
            }
        }
        if (!crl_covered && !ocsp_covered) {
            if (crls) {
                *fail = "cert-ocsp-responder-crl-missing";
                return -1;
            }
            continue; /* absent 不冒充已查 */
        }
        if (crl_covered) resp_rev_checked++;
        if (ocsp_covered) resp_rev_ocsp++;
    }
    if (req_n > 0) { /* CertID 逐项对拍 (phase18) */
        int consumed[UK_OCSP_MAX][UK_OCSP_MAX_SINGLES];
        int m, c;
        memset(consumed, 0, sizeof(consumed));
        for (m = 0; m < req_n; m++) {
            for (c = 0; c < reqs[m].certid_n; c++) {
                const uk_ocsp_certid *ci = &reqs[m].certids[c];
                int matched = 0;
                for (i = 0; i < resp_n && !matched; i++) {
                    uk_ocsp_resp *r = &resps[i];
                    if (!r->nonce ||
                        r->nonce_n != reqs[m].nonce_n ||
                        memcmp(r->nonce, reqs[m].nonce,
                               r->nonce_n) != 0)
                        continue; /* 只认 nonce 配对响应 */
                    for (j = 0; j < r->single_n; j++) {
                        const uk_ocsp_single *sg =
                            &r->singles[j];
                        if (consumed[i][j]) continue;
                        if (sg->hlen != ci->hlen ||
                            sg->name_hash_n != ci->name_hash_n ||
                            memcmp(sg->name_hash, ci->name_hash,
                                   ci->name_hash_n) != 0 ||
                            sg->key_hash_n != ci->key_hash_n ||
                            memcmp(sg->key_hash, ci->key_hash,
                                   ci->key_hash_n) != 0 ||
                            !uk_crl_serial_eq(
                                sg->serial, sg->serial_n,
                                ci->serial, ci->serial_n))
                            continue;
                        consumed[i][j] = 1; matched = 1; break;
                    }
                }
                if (!matched) {
                    *fail = "cert-ocsp-request-certid-unanswered";
                    return -1;
                }
            }
        }
        for (i = 0; i < resp_n; i++)
            for (j = 0; j < resps[i].single_n; j++)
                if (!consumed[i][j]) {
                    *fail =
                        "cert-ocsp-response-certid-unrequested";
                    return -1;
                }
    }
    /* 覆盖 + 状态: leaf 与链上每证 */
    for (k = -1; k < path_n; k++) {
        const uk_x509_rsa *cert = k < 0 ? leaf : &pool[path[k]];
        const uk_x509_rsa *issuer = NULL;
        int covered = 0;
        for (j = -1; j < pool_n && !issuer; j++) {
            const uk_x509_rsa *cand = j < 0 ? leaf : &pool[j];
            if (cand->subject_n == cert->issuer_n &&
                memcmp(cand->subject_tlv, cert->issuer_tlv,
                       cert->issuer_n) == 0)
                issuer = cand;
        }
        if (issuer) {
            for (i = 0; i < resp_n; i++) {
                uk_ocsp_resp *r = &resps[i];
                if (r->auth_issuer_n != cert->issuer_n ||
                    memcmp(r->auth_issuer, cert->issuer_tlv,
                           cert->issuer_n) != 0) continue;
                for (j = 0; j < r->single_n; j++) {
                    const uk_ocsp_single *sg = &r->singles[j];
                    uint8_t digest[64];
                    if (!uk_crl_serial_eq(sg->serial, sg->serial_n,
                                          cert->serial,
                                          cert->serial_n))
                        continue;
                    uk_avb_hash_buf(sg->hlen, cert->issuer_tlv,
                                    cert->issuer_n, digest);
                    if (memcmp(digest, sg->name_hash,
                               (size_t)sg->hlen) != 0) continue;
                    uk_avb_hash_buf(sg->hlen, issuer->spki_key,
                                    issuer->spki_key_n, digest);
                    if (memcmp(digest, sg->key_hash,
                               (size_t)sg->hlen) != 0) continue;
                    covered = 1;
                    if (sg->status == 2) {
                        *fail = "cert-ocsp-unknown"; return -1;
                    }
                    if (sg->status == 1 && sg->rev_time <= now) {
                        *fail = k < 0 ? "cert-revoked"
                                      : "cert-chain-revoked";
                        return -1;
                    }
                }
            }
        }
        if (!covered) { *fail = "cert-ocsp-missing"; return -1; }
    }
    /* phase22+24: 委托证吊销面汇总 (无覆盖为 absent) */
    *resp_rev_out =
        resp_rev_skipped && (resp_rev_checked || resp_rev_ocsp) ? 3
        : resp_rev_checked && resp_rev_ocsp ? 5
        : resp_rev_checked ? 1
        : resp_rev_ocsp ? 4
        : resp_rev_skipped ? 2 : 0;
    return 0;
}

/* ---- certificatePolicies 策略处理 (phase15) ----
 * policy=OID[,OID...] 显式要求 (至多 8 个): 自根下首证至
 * leaf 逐证求有效策略集 (根为调用方注入信任锚, 其扩展不
 * 处理; 无 chain 时只处理 leaf)。初始集 anyPolicy; 上一证
 * policyMappings 先翻译有效集 (issuerDomain->subjectDomain);
 * 本证 CP 与有效集求交, CP 含 anyPolicy 且未被上层
 * inhibitAnyPolicy 禁止时有效集整保留; 缺 CP 有效集清空。
 * policyConstraints requireExplicitPolicy/inhibitPolicyMapping
 * 与 inhibitAnyPolicy 的 skip-certs 计数按"其后 s 证可豁免、
 * 第 s+1 证起生效"执法。未给 policy= 时仍执法
 * requireExplicitPolicy (缺 CP 响亮拒绝) 与 anyPolicy 映射
 * fail-closed (cert-policy-mapping-any), 但不冒充已查策略
 * 要求。只验证不绕过, 不写文件。 */
#define UK_POLICY_MAX_REQUIRED 8
typedef struct {
    uint8_t bytes[UK_POLICY_MAX_REQUIRED][64];
    size_t len[UK_POLICY_MAX_REQUIRED];
    int n;
} uk_policy_required;
/* 点分 OID -> DER 内容字节。0 ok / -1 畸形。 */
static int uk_policy_oid_encode(const char *s, size_t n,
                                uint8_t *out, size_t *out_n) {
    unsigned long arc[32]; int na = 0; size_t i = 0, o = 0;
    if (!n) return -1;
    while (i < n) {
        unsigned long v = 0; int digits = 0;
        if (na >= 32) return -1;
        while (i < n && s[i] >= '0' && s[i] <= '9') {
            if (digits && v == 0) return -1; /* 前导零 */
            v = v * 10 + (unsigned long)(s[i] - '0');
            if (v > 0x7fffffffUL) return -1;
            digits++; i++;
        }
        if (!digits) return -1;
        arc[na++] = v;
        if (i < n) {
            if (s[i] != '.') return -1;
            i++;
            if (i >= n) return -1;
        }
    }
    if (na < 2 || arc[0] > 2 || (arc[0] < 2 && arc[1] > 39))
        return -1;
    { unsigned long first = arc[0] * 40 + arc[1]; int k;
      uint8_t tmp[8]; int tn = 0;
      do { tmp[tn++] = (uint8_t)(first & 0x7f); first >>= 7; }
      while (first);
      while (tn) {
          if (o >= 64) return -1;
          out[o++] = (uint8_t)(tmp[--tn] | (tn ? 0x80 : 0));
      }
      for (k = 2; k < na; k++) {
          unsigned long v = arc[k]; tn = 0;
          do { tmp[tn++] = (uint8_t)(v & 0x7f); v >>= 7; } while (v);
          while (tn) {
              if (o >= 64) return -1;
              out[o++] = (uint8_t)(tmp[--tn] | (tn ? 0x80 : 0));
          }
      } }
    *out_n = o; return 0;
}
static int uk_policy_parse_required(const char *s,
                                    uk_policy_required *req) {
    const char *p = s;
    req->n = 0;
    if (!s || !*s) return -1;
    while (1) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        int k;
        if (req->n >= UK_POLICY_MAX_REQUIRED) return -1;
        if (uk_policy_oid_encode(p, n, req->bytes[req->n],
                                 &req->len[req->n])) return -1;
        for (k = 0; k < req->n; k++)
            if (req->len[k] == req->len[req->n] &&
                memcmp(req->bytes[k], req->bytes[req->n],
                       req->len[k]) == 0) return -1; /* 重复要求 */
        req->n++;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}
typedef struct { const uint8_t *p; size_t n; int any; } uk_policy_node;
static int uk_policy_node_add(uk_policy_node *set, int *set_n,
                              const uint8_t *p, size_t n, int any) {
    int i;
    for (i = 0; i < *set_n; i++)
        if (set[i].any == any && (any || (set[i].n == n &&
            memcmp(set[i].p, p, n) == 0))) return 0;
    if (*set_n >= 32) return -1;
    set[*set_n].p = p; set[*set_n].n = n; set[*set_n].any = any;
    (*set_n)++;
    return 0;
}
static int uk_policy_is_any(const uint8_t *p, size_t n) {
    return n == sizeof(UK_OID_ANY_POLICY) &&
           memcmp(p, UK_OID_ANY_POLICY, n) == 0;
}
static int uk_policy_check(const uk_x509_rsa *leaf,
                           const uk_x509_rsa *pool,
                           const int *path, int depth, int have_chain,
                           const uk_policy_required *req,
                           const char **fail) {
    const uk_x509_rsa *certs[UK_CHAIN_MAX_DEPTH + 1];
    const uk_x509_rsa *prev = NULL;
    uk_policy_node valid[32], next[32];
    int cn = 0, valid_n = 0, idx, k, pruned_missing = 0;
    int explicit_from = 1000000, inhibit_map_from = 1000000;
    int inhibit_any_from = 1000000;
    *fail = NULL;
    if (have_chain && depth >= 1) {
        for (k = depth - 2; k >= 0; k--) certs[cn++] = &pool[path[k]];
    }
    certs[cn++] = leaf;
    uk_policy_node_add(valid, &valid_n, NULL, 0, 1);
    for (idx = 0; idx < cn; idx++) {
        const uk_x509_rsa *c = certs[idx];
        int next_n = 0, has_any = 0, any_ok, valid_has_any = 0;
        if (prev && prev->pm_n) { /* 上一证映射翻译有效集 */
            uk_policy_node mapped[32]; int mapped_n = 0, i, j;
            for (i = 0; i < valid_n; i++) {
                int done = 0;
                if (!valid[i].any)
                    for (j = 0; j < prev->pm_n; j++)
                        if (prev->pm_issuer_len[j] == valid[i].n &&
                            memcmp(prev->pm_issuer[j], valid[i].p,
                                   valid[i].n) == 0) {
                            uk_policy_node_add(mapped, &mapped_n,
                                prev->pm_subject[j],
                                prev->pm_subject_len[j], 0);
                            done = 1; break;
                        }
                if (!done)
                    uk_policy_node_add(mapped, &mapped_n, valid[i].p,
                                       valid[i].n, valid[i].any);
            }
            memcpy(valid, mapped, sizeof(uk_policy_node) *
                   (size_t)mapped_n);
            valid_n = mapped_n;
        }
        if (c->pm_present) {
            for (k = 0; k < c->pm_n; k++)
                if (uk_policy_is_any(c->pm_issuer[k],
                                     c->pm_issuer_len[k]) ||
                    uk_policy_is_any(c->pm_subject[k],
                                     c->pm_subject_len[k])) {
                    *fail = "cert-policy-mapping-any"; return -1;
                }
            if (idx >= inhibit_map_from) {
                *fail = "cert-policy-mapping-inhibited"; return -1;
            }
        }
        if (!c->cp_present) {
            if (idx >= explicit_from) {
                *fail = "cert-policy-explicit-required"; return -1;
            }
            valid_n = 0; pruned_missing = 1;
        } else {
            int i, j;
            for (k = 0; k < c->cp_n; k++)
                if (uk_policy_is_any(c->cp[k], c->cp_len[k]))
                    has_any = 1;
            any_ok = has_any && idx < inhibit_any_from;
            for (i = 0; i < valid_n; i++)
                if (valid[i].any) valid_has_any = 1;
            if (valid_has_any) {
                for (k = 0; k < c->cp_n; k++)
                    if (!uk_policy_is_any(c->cp[k], c->cp_len[k]))
                        uk_policy_node_add(next, &next_n, c->cp[k],
                                           c->cp_len[k], 0);
                if (any_ok)
                    uk_policy_node_add(next, &next_n, NULL, 0, 1);
            } else {
                for (i = 0; i < valid_n; i++) {
                    int in_cp = 0;
                    for (j = 0; j < c->cp_n; j++)
                        if (c->cp_len[j] == valid[i].n &&
                            memcmp(c->cp[j], valid[i].p,
                                   valid[i].n) == 0) in_cp = 1;
                    if (in_cp || any_ok)
                        uk_policy_node_add(next, &next_n, valid[i].p,
                                           valid[i].n, 0);
                }
            }
            memcpy(valid, next, sizeof(uk_policy_node) *
                   (size_t)next_n);
            valid_n = next_n;
        }
        if (c->pc_present) {
            if (c->pc_require >= 0 &&
                idx + c->pc_require + 1 < explicit_from)
                explicit_from = idx + c->pc_require + 1;
            if (c->pc_inhibit_map >= 0 &&
                idx + c->pc_inhibit_map + 1 < inhibit_map_from)
                inhibit_map_from = idx + c->pc_inhibit_map + 1;
        }
        if (c->iap_present &&
            idx + c->iap_skip + 1 < inhibit_any_from)
            inhibit_any_from = idx + c->iap_skip + 1;
        prev = c;
    }
    if (req) {
        int i, j;
        if (!valid_n) {
            *fail = pruned_missing ? "cert-policy-missing"
                                   : "cert-policy-mismatch";
            return -1;
        }
        for (j = 0; j < req->n; j++)
            if (uk_policy_is_any(req->bytes[j], req->len[j]))
                return 0; /* 要求 anyPolicy: 有效集非空即过 */
        for (i = 0; i < valid_n; i++) {
            if (valid[i].any) return 0;
            for (j = 0; j < req->n; j++)
                if (req->len[j] == valid[i].n &&
                    memcmp(req->bytes[j], valid[i].p,
                           valid[i].n) == 0) return 0;
        }
        *fail = "cert-policy-mismatch"; return -1;
    }
    return 0;
}

/* PEM 证书解码 (DER 原样返回)。返回 malloc 缓冲或 NULL。 */
static uint8_t *uk_cert_load(const char *path, size_t *out_n) {
    uint8_t *d = NULL; size_t n = 0;
    static const char b64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (uk_avb_read_all(path, &d, &n)) return NULL;
    if (n < 11 || memcmp(d, "-----BEGIN ", 11) != 0) { *out_n = n; return d; }
    { uint8_t *out = (uint8_t *)malloc(n ? n : 1); size_t o = 0, i;
      int acc = 0, acc_bits = 0;
      if (!out) { free(d); return NULL; }
      i = 0;
      while (i < n && d[i] != '\n') i++; /* 跳过 BEGIN 行 */
      for (; i < n; i++) {
          const char *hit;
          if (d[i] == '-' && i + 4 < n && !memcmp(d + i, "-----", 5) &&
              o) break;
          hit = strchr(b64, d[i]);
          if (!hit && d[i] != '=') continue;
          if (d[i] == '=') break;
          acc = (acc << 6) | (int)(hit - b64); acc_bits += 6;
          if (acc_bits >= 8) {
              acc_bits -= 8;
              out[o++] = (uint8_t)(acc >> acc_bits);
          }
      }
      free(d);
      if (!o) { free(out); return NULL; }
      *out_n = o; return out; }
}

typedef struct {
    int hlen; /* 32/48/64 */
    int digest_shake; /* phase23: 0=SHA 1=id-shake256 2=-len/512 */
    int sig_kind; /* 0=RSA 1=ECDSA 2=Ed25519 3=Ed448 */
    int sid_is_skid;
    const uint8_t *sid; size_t sid_n;         /* SKID 值 */
    const uint8_t *issuer_tlv; size_t issuer_n;
    const uint8_t *serial; size_t serial_n;
    const uint8_t *attrs_tlv; size_t attrs_n; /* [0] signedAttrs */
    const uint8_t *msg_digest; size_t msg_digest_n;
    int content_type_ok;
    const uint8_t *sig; size_t sig_n;
} uk_cms_signer;
/* 解析 CMS SignedData。0 ok / -1 不支持或格式非法。
 * embedded_cert 返回内嵌首证书 TLV (可 NULL)。 */
static int uk_cms_parse(const uint8_t *d, size_t n,
                        uk_cms_signer *signers, int max_signers,
                        int *n_signers,
                        const uint8_t **embedded_cert,
                        size_t *embedded_cert_n,
                        const uint8_t **econtent, size_t *econtent_n) {
    const uint8_t *p = d, *end = d + n;
    uk_avb_der ci, oid, expl, sd, x;
    *n_signers = 0; *embedded_cert = NULL; *embedded_cert_n = 0;
    *econtent = NULL; *econtent_n = 0;
    if (uk_avb_der_read(&p, end, &ci) || ci.tag != 0x30) return -1;
    p = ci.val; end = ci.val + ci.val_n;
    if (uk_avb_der_read(&p, end, &oid) ||
        !uk_avb_der_oid_eq(&oid, UK_OID_SIGNED_DATA,
                       sizeof(UK_OID_SIGNED_DATA))) return -1;
    if (uk_avb_der_read(&p, end, &expl) || expl.tag != 0xa0) return -1;
    p = expl.val; end = expl.val + expl.val_n;
    if (uk_avb_der_read(&p, end, &sd) || sd.tag != 0x30) return -1;
    p = sd.val; end = sd.val + sd.val_n;
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0x02) return -1; /* version */
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0x31) return -1; /* digestAlgs */
    if (uk_avb_der_read(&p, end, &x) || x.tag != 0x30) return -1; /* encap */
    { const uint8_t *q = x.val, *qe = x.val + x.val_n; uk_avb_der ct, ec;
      if (uk_avb_der_read(&q, qe, &ct) ||
          !uk_avb_der_oid_eq(&ct, UK_OID_DATA, sizeof(UK_OID_DATA)))
          return -1;
      if (q < qe) {
          if (uk_avb_der_read(&q, qe, &ec) || ec.tag != 0xa0) return -1;
          { const uint8_t *r = ec.val, *re = ec.val + ec.val_n; uk_avb_der oct;
            if (uk_avb_der_read(&r, re, &oct) || oct.tag != 0x04) return -1;
            *econtent = oct.val; *econtent_n = oct.val_n; }
      } }
    while (p < end) {
        uk_avb_der item;
        const uint8_t *save = p;
        if (uk_avb_der_read(&p, end, &item)) return -1;
        if (item.tag == 0xa0) { /* certificates [0] */
            const uint8_t *q = item.val, *qe = item.val + item.val_n;
            uk_avb_der cert;
            if (q < qe && !uk_avb_der_read(&q, qe, &cert) && cert.tag == 0x30) {
                *embedded_cert = cert.tlv;
                *embedded_cert_n = cert.tlv_n;
            }
            continue;
        }
        if (item.tag == 0xa1) continue; /* crls */
        if (item.tag != 0x31) return -1; /* signerInfos SET */
        { const uint8_t *q = item.val, *qe = item.val + item.val_n;
          while (q < qe) {
              uk_avb_der si, f;
              uk_cms_signer *sg;
              if (*n_signers >= max_signers) return -1;
              sg = &signers[*n_signers];
              memset(sg, 0, sizeof(*sg));
              if (uk_avb_der_read(&q, qe, &si) || si.tag != 0x30) return -1;
              { const uint8_t *r = si.val, *re = si.val + si.val_n;
                if (uk_avb_der_read(&r, re, &f) || f.tag != 0x02) return -1;
                if (uk_avb_der_read(&r, re, &f)) return -1; /* sid */
                if (f.tag == 0x80) {
                    sg->sid_is_skid = 1;
                    sg->sid = f.val; sg->sid_n = f.val_n;
                } else if (f.tag == 0x30) {
                    const uint8_t *s2 = f.val, *s2e = f.val + f.val_n;
                    uk_avb_der iss, ser;
                    if (uk_avb_der_read(&s2, s2e, &iss) || iss.tag != 0x30)
                        return -1;
                    if (uk_avb_der_read(&s2, s2e, &ser) || ser.tag != 0x02)
                        return -1;
                    sg->issuer_tlv = iss.tlv; sg->issuer_n = iss.tlv_n;
                    sg->serial = ser.val; sg->serial_n = ser.val_n;
                } else return -1;
                if (uk_avb_der_read(&r, re, &f) || f.tag != 0x30) return -1;
                { const uint8_t *s2 = f.val, *s2e = f.val + f.val_n;
                  uk_avb_der doid, dparam;
                  int have_dparam;
                  if (uk_avb_der_read(&s2, s2e, &doid)) return -1;
                  have_dparam = s2 < s2e;
                  if (have_dparam &&
                      uk_avb_der_read(&s2, s2e, &dparam)) return -1;
                  if (s2 != s2e) return -1;
                  if (uk_avb_der_oid_eq(&doid, UK_OID_SHA256,
                                    sizeof(UK_OID_SHA256))) sg->hlen = 32;
                  else if (uk_avb_der_oid_eq(&doid, UK_OID_SHA384,
                                         sizeof(UK_OID_SHA384)))
                      sg->hlen = 48;
                  else if (uk_avb_der_oid_eq(&doid, UK_OID_SHA512,
                                         sizeof(UK_OID_SHA512)))
                      sg->hlen = 64;
                  else if (uk_avb_der_oid_eq(&doid, UK_OID_SHAKE256,
                                         sizeof(UK_OID_SHAKE256))) {
                      if (have_dparam) return -1; /* 参数须缺席 */
                      sg->hlen = 64; sg->digest_shake = 1;
                  } else if (uk_avb_der_oid_eq(&doid,
                                         UK_OID_SHAKE256_LEN,
                                         sizeof(UK_OID_SHAKE256_LEN))) {
                      /* 参数须 INTEGER 512 (phase23 RFC 8419) */
                      if (!have_dparam || dparam.tag != 0x02 ||
                          dparam.val_n != 2 || dparam.val[0] != 0x02 ||
                          dparam.val[1] != 0x00) return -1;
                      sg->hlen = 64; sg->digest_shake = 2;
                  } else return -1; /* sha1 等响亮不支持 */ }
                if (uk_avb_der_read(&r, re, &f)) return -1;
                if (f.tag == 0xa0) { /* signedAttrs */
                    const uint8_t *s2 = f.val, *s2e = f.val + f.val_n;
                    sg->attrs_tlv = f.tlv; sg->attrs_n = f.tlv_n;
                    while (s2 < s2e) {
                        uk_avb_der attr, aoid, vals, v1;
                        const uint8_t *s3, *s3e;
                        if (uk_avb_der_read(&s2, s2e, &attr) ||
                            attr.tag != 0x30) return -1;
                        s3 = attr.val; s3e = attr.val + attr.val_n;
                        if (uk_avb_der_read(&s3, s3e, &aoid)) return -1;
                        if (uk_avb_der_read(&s3, s3e, &vals) ||
                            vals.tag != 0x31) return -1;
                        { const uint8_t *s4 = vals.val,
                                        *s4e = vals.val + vals.val_n;
                          if (uk_avb_der_read(&s4, s4e, &v1)) return -1; }
                        if (uk_avb_der_oid_eq(&aoid, UK_OID_CONTENT_TYPE,
                                          sizeof(UK_OID_CONTENT_TYPE)))
                            sg->content_type_ok =
                                uk_avb_der_oid_eq(&v1, UK_OID_DATA,
                                              sizeof(UK_OID_DATA));
                        else if (uk_avb_der_oid_eq(&aoid,
                                               UK_OID_MESSAGE_DIGEST,
                                               sizeof(UK_OID_MESSAGE_DIGEST))
                                 && v1.tag == 0x04) {
                            sg->msg_digest = v1.val;
                            sg->msg_digest_n = v1.val_n;
                        }
                    }
                    if (uk_avb_der_read(&r, re, &f)) return -1;
                }
                if (f.tag != 0x30) return -1; /* signatureAlgorithm */
                { const uint8_t *s2 = f.val, *s2e = f.val + f.val_n;
                  uk_avb_der soid;
                  if (uk_avb_der_read(&s2, s2e, &soid)) return -1;
                  if (uk_avb_der_oid_eq(&soid, UK_OID_ECDSA_SHA256,
                                        sizeof(UK_OID_ECDSA_SHA256))) {
                      if (sg->hlen != 32) return -1;
                      sg->sig_kind = 1;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_ECDSA_SHA384,
                                               sizeof(UK_OID_ECDSA_SHA384))) {
                      if (sg->hlen != 48) return -1;
                      sg->sig_kind = 1;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_ECDSA_SHA512,
                                               sizeof(UK_OID_ECDSA_SHA512))) {
                      if (sg->hlen != 64) return -1;
                      sg->sig_kind = 1;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_ED25519,
                                               sizeof(UK_OID_ED25519))) {
                      if (sg->hlen != 64 || sg->digest_shake)
                          return -1; /* RFC 8419 须 id-sha512 */
                      if (s2 != s2e) return -1; /* 参数须缺席 */
                      sg->sig_kind = 2;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_ED448,
                                               sizeof(UK_OID_ED448))) {
                      /* phase23 RFC 8419: 有 attrs 须 shake256-len,
                       * 无 attrs 须 id-shake256 */
                      if (sg->digest_shake != (sg->attrs_tlv ? 2 : 1))
                          return -1;
                      if (s2 != s2e) return -1; /* 参数须缺席 */
                      sg->sig_kind = 3;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_SHA256_RSA,
                                               sizeof(UK_OID_SHA256_RSA))) {
                      if (sg->hlen != 32) return -1;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_SHA384_RSA,
                                               sizeof(UK_OID_SHA384_RSA))) {
                      if (sg->hlen != 48) return -1;
                  } else if (uk_avb_der_oid_eq(&soid, UK_OID_SHA512_RSA,
                                               sizeof(UK_OID_SHA512_RSA))) {
                      if (sg->hlen != 64) return -1;
                  } else if (!uk_avb_der_oid_eq(&soid, UK_OID_RSA,
                                                sizeof(UK_OID_RSA)))
                      return -1;
                  if (sg->digest_shake && sg->sig_kind != 3)
                      return -1; /* shake 摘要仅 Ed448 (phase23) */ }
                if (uk_avb_der_read(&r, re, &f) || f.tag != 0x04) return -1;
                sg->sig = f.val; sg->sig_n = f.val_n;
              }
              (*n_signers)++;
          } }
        (void)save;
    }
    return *n_signers ? 0 : -1;
}

static int uk_module_signature_cmd(const char *path, const char *cert_path,
                                   const char *chain_path,
                                   const char *crl_path,
                                   const char *ocsp_path,
                                   const char *ocsp_request_path,
                                   const char *policy_str,
                                   int64_t cert_time, int have_cert_time) {
    static const char magic[] = "~Module signature appended~\n";
    uint8_t *d = NULL; size_t n = 0; const uint8_t *ms;
    uint32_t sig_len; size_t trailer, content_n;
    const uint8_t *blob;
    uk_cms_signer signers[4]; int n_signers = 0, i;
    const uint8_t *embedded = NULL, *econtent = NULL;
    size_t embedded_n = 0, econtent_n = 0;
    uint8_t *cert_buf = NULL; size_t cert_buf_n = 0;
    uint8_t *chain_buf = NULL;
    uint8_t *crl_buf = NULL;
    uint8_t *ocsp_buf = NULL;
    uint8_t *ocsp_req_buf = NULL;
    uk_x509_rsa cert; int have_cert = 0, anchor = 0;
    int r = uk_avb_read_all(path, &d, &n);
    if (r) { printf("module_signature=FAIL reason=cannot-read\n"); return r; }
    if (n < sizeof(magic) - 1 + 12 ||
        memcmp(d + n - (sizeof(magic) - 1), magic, sizeof(magic) - 1)) {
        printf("module_signature=ABSENT claim=unsigned-or-unknown\n");
        free(d); return 4;
    }
    ms = d + n - (sizeof(magic) - 1) - 12;
    sig_len = uk_avb_be32(ms + 8);
    trailer = (size_t)ms[3] + ms[4] + sig_len + 12 + sizeof(magic) - 1;
    if (!sig_len || trailer > n) {
        printf("module_signature=FAIL reason=bad-sig-len=%u\n", sig_len);
        free(d); return 2;
    }
    content_n = n - trailer;
    blob = d + content_n + ms[3] + ms[4];
    printf("module_signature=PRESENT algo=%u hash=%u id_type=%u "
           "signer_len=%u key_id_len=%u sig_len=%u content_size=%zu ",
           ms[0], ms[1], ms[2], ms[3], ms[4], sig_len, content_n);
    if (ms[2] != 2) { /* 非 PKEY_ID_PKCS7 */
        printf("verify=unproven reason=id-type-not-pkcs7 "
               "claim=structure-only\n");
        free(d); return cert_path ? 2 : 0;
    }
    if (uk_cms_parse(blob, sig_len, signers, 4, &n_signers,
                     &embedded, &embedded_n, &econtent, &econtent_n)) {
        printf("verify=unproven reason=cms-parse-failed "
               "claim=structure-only\n");
        free(d); return cert_path ? 2 : 0;
    }
    printf("cms=SignedData signers=%d digest=%s sig_algo=%s sid=%s "
           "embedded_cert=%d ",
           n_signers, signers[0].digest_shake ? "shake256"
           : signers[0].hlen == 32 ? "sha256"
           : signers[0].hlen == 48 ? "sha384" : "sha512",
           signers[0].sig_kind == 1 ? "ecdsa"
           : signers[0].sig_kind == 2 ? "ed25519"
           : signers[0].sig_kind == 3 ? "ed448" : "rsa",
           signers[0].sid_is_skid ? "skid" : "issuer-serial",
           embedded ? 1 : 0);
    if (cert_path) {
        cert_buf = uk_cert_load(cert_path, &cert_buf_n);
        if (!cert_buf ||
            uk_x509_parse_key(cert_buf, cert_buf_n, &cert)) {
            printf("verify=FAIL reason=cert-unusable claim=not-trusted\n");
            free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
        }
        have_cert = 1; anchor = 1;
    } else if (embedded) {
        if (uk_x509_parse_key(embedded, embedded_n, &cert)) {
            printf("verify=FAIL reason=embedded-cert-unusable\n");
            free(d); return 2;
        }
        have_cert = 1;
    }
    if (!have_cert && chain_path) {
        printf("cert_chain=failed verify=FAIL "
               "reason=cert-chain-no-leaf claim=not-trusted\n");
        free(d); return 4;
    }
    if (!have_cert && crl_path) {
        printf("cert_crl=failed verify=FAIL "
               "reason=cert-crl-no-leaf claim=not-trusted\n");
        free(d); return 4;
    }
    if (!have_cert && (ocsp_path || ocsp_request_path)) {
        printf("cert_ocsp=failed verify=FAIL "
               "reason=cert-ocsp-no-leaf claim=not-trusted\n");
        free(d); return 4;
    }
    if (!have_cert && policy_str) {
        printf("cert_policy_check=failed verify=FAIL "
               "reason=cert-policy-no-leaf claim=not-trusted\n");
        free(d); return 4;
    }
    if (!have_cert) {
        printf("verify=unproven reason=no-certificate "
               "trust_anchor=absent claim=structure-only "
               "(内核形 detached CMS 无内嵌证书, 注入 cert=FILE 验签)\n");
        free(d); return 0;
    }
    { /* 有效期 + 自签核对 (phase11), 验签前先判信任面 */
      int64_t now = have_cert_time ? cert_time : (int64_t)time(NULL);
      const char *validity = now < cert.not_before ? "not-yet-valid"
                           : now > cert.not_after ? "expired" : "valid";
      int self = uk_x509_self_signed_status(&cert);
      printf("cert_not_before=%lld cert_not_after=%lld cert_time=%lld "
             "cert_validity=%s cert_self_signed=%s ",
             (long long)cert.not_before, (long long)cert.not_after,
             (long long)now, validity,
             self == 0 ? "verified" : self == 1 ? "not-self-signed"
             : self == -1 ? "mismatch" : "unverified");
      if (now < cert.not_before || now > cert.not_after) {
          printf("verify=FAIL reason=cert-%s claim=not-trusted\n",
                 validity);
          free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
      }
      if (self == -1) {
          printf("verify=FAIL reason=cert-self-signature-mismatch "
                 "claim=not-trusted\n");
          free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
      }
      if (self == -2) {
          printf("verify=FAIL reason=cert-self-signature-unverified "
                 "claim=not-trusted\n");
          free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
      }
      { /* leaf EKU (phase13): present 须含 codeSigning/any */
        int i, has_cs = 0, has_any = 0;
        for (i = 0; i < cert.eku_n; i++) {
            if (cert.eku_len[i] == sizeof(UK_OID_EKU_CODE_SIGNING) &&
                memcmp(cert.eku[i], UK_OID_EKU_CODE_SIGNING,
                       sizeof(UK_OID_EKU_CODE_SIGNING)) == 0) has_cs = 1;
            if (cert.eku_len[i] == sizeof(UK_OID_EKU_ANY) &&
                memcmp(cert.eku[i], UK_OID_EKU_ANY,
                       sizeof(UK_OID_EKU_ANY)) == 0) has_any = 1;
        }
        printf("cert_eku=%s ", !cert.eku_present ? "absent"
               : has_cs ? "code-signing" : has_any ? "any" : "other");
        if (!uk_x509_eku_allows_code_signing(&cert)) {
            printf("verify=FAIL reason=cert-eku-mismatch "
                   "claim=not-trusted\n");
            free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
        } }
      uk_policy_required policy_req; int have_policy = 0;
      if (policy_str) {
          if (uk_policy_parse_required(policy_str, &policy_req)) {
              printf("cert_policy_check=invalid verify=FAIL "
                     "reason=cert-policy-unusable "
                     "claim=not-trusted\n");
              free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf);
              free(d); return 4;
          }
          have_policy = 1;
      }
      printf("cert_policy=%s ", !cert.cp_present ? "absent"
             : "present");
      if (cert.cp_present)
          printf("cert_policy_count=%d ", cert.cp_n);
      { /* 中间 CA 链 (phase12) + CRL 吊销 (phase14) */
          uk_x509_rsa pool[UK_CHAIN_MAX_CERTS];
          int pool_n = 0, depth = 0, path0[UK_CHAIN_MAX_DEPTH];
          const char *fail = NULL;
          /* phase21: 请求先装载 (内嵌证作 CRL 暂缓 issuer
           * 候选), CRL 保留至 OCSP 签名者吊销面收口。 */
          uk_ocsp_request *reqs = NULL;
          int req_n = 0;
          uk_crl *crls = NULL;
          int crl_n = 0;
          const uk_x509_rsa *extra[UK_OCSP_MAX *
                                   UK_OCSP_MAX_CERTS];
          int extra_n = 0;
          if (chain_path) {
              chain_buf = uk_chain_load(chain_path, pool, &pool_n);
              if (!chain_buf) {
                  printf("cert_chain=invalid verify=FAIL "
                         "reason=cert-chain-unusable claim=not-trusted\n");
                  free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf);
                  free(d); return 4;
              }
              if (uk_chain_dfs(&cert, &cert, pool, pool_n, 0, path0, 0,
                               now, &fail, &depth, path0) != 0) {
                  printf("cert_chain=failed cert_chain_certs=%d "
                         "verify=FAIL reason=%s claim=not-trusted\n",
                         pool_n, fail ? fail : "cert-chain-incomplete");
                  free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf);
                  free(d); return 4;
              }
              printf("cert_chain=verified cert_chain_depth=%d "
                     "cert_chain_certs=%d ", depth, pool_n);
          } else printf("cert_chain=absent ");
          if (ocsp_request_path && ocsp_path) {
              const char *ofail = NULL;
              int qi, qk;
              reqs = (uk_ocsp_request *)calloc(
                  UK_OCSP_MAX, sizeof(uk_ocsp_request));
              if (!reqs) {
                  free(ocsp_req_buf); free(ocsp_buf);
                  free(crl_buf); free(chain_buf);
                  free(cert_buf); free(d); return 2;
              }
              ocsp_req_buf = uk_ocsp_request_load(
                  ocsp_request_path, reqs, &req_n, &ofail);
              if (!ocsp_req_buf) {
                  printf("cert_ocsp=invalid verify=FAIL "
                         "reason=%s claim=not-trusted\n",
                         ofail ? ofail
                               : "cert-ocsp-request-unusable");
                  free(reqs);
                  free(ocsp_req_buf); free(ocsp_buf);
                  free(crl_buf); free(chain_buf);
                  free(cert_buf); free(d);
                  return 4;
              }
              for (qi = 0; qi < req_n; qi++)
                  for (qk = 0; qk < reqs[qi].cert_n; qk++)
                      extra[extra_n++] = &reqs[qi].certs[qk];
          }
          if (crl_path) {
              int revoked = 0;
              const char *cfail = NULL;
              crls = (uk_crl *)calloc(UK_CRL_MAX, sizeof(uk_crl));
              if (!crls) {
                  free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf);
                  free(d); return 2;
              }
              crl_buf = uk_crl_load(crl_path, crls, &crl_n, &cfail);
              if (!crl_buf) {
                  printf("cert_crl=invalid verify=FAIL reason=%s "
                         "claim=not-trusted\n",
                         cfail ? cfail : "cert-crl-unusable");
                  free(crls); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf);
                  free(cert_buf); free(d); return 4;
              }
              if (uk_crl_check(crls, crl_n, &cert, pool, pool_n,
                               path0, depth, now, extra, extra_n,
                               &cfail, &revoked) != 0) {
                  printf("cert_crl=failed cert_crl_count=%d "
                         "verify=FAIL reason=%s claim=not-trusted\n",
                         crl_n, cfail ? cfail : "cert-crl-unusable");
                  free(crls); free(reqs); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf);
                  free(cert_buf); free(d); return 4;
              }
              printf("cert_crl=verified cert_crl_count=%d "
                     "cert_crl_revoked_entries=%d ", crl_n, revoked);
              /* phase21: crls 保留至 OCSP 面收口后释放 */
          } else printf("cert_crl=absent ");
          if (ocsp_request_path && !ocsp_path) {
              printf("cert_ocsp=failed verify=FAIL "
                     "reason=cert-ocsp-request-no-response "
                     "claim=not-trusted\n");
              free(reqs); free(crls);
              free(ocsp_req_buf); free(ocsp_buf); free(crl_buf);
              free(chain_buf); free(cert_buf); free(d);
              return 4;
          }
          if (ocsp_path) { /* OCSP 校验 (phase16-22) */
              uk_ocsp_resp *resps = (uk_ocsp_resp *)calloc(
                  UK_OCSP_MAX, sizeof(uk_ocsp_resp));
              int resp_n = 0, singles = 0, resp_rev = 0;
              const char *ofail = NULL;
              if (!resps) {
                  free(reqs); free(crls);
                  free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf);
                  free(cert_buf); free(d); return 2;
              }
              ocsp_buf = uk_ocsp_load(ocsp_path, resps, &resp_n,
                                      &ofail);
              if (!ocsp_buf) {
                  printf("cert_ocsp=invalid verify=FAIL reason=%s "
                         "claim=not-trusted\n",
                         ofail ? ofail : "cert-ocsp-unusable");
                  free(resps); free(reqs); free(crls); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf);
                  free(chain_buf); free(cert_buf); free(d);
                  return 4;
              }
              if (uk_ocsp_check(resps, resp_n, reqs, req_n,
                                &cert, pool, pool_n,
                                path0, depth, now,
                                crl_path ? crls : NULL, crl_n,
                                &ofail, &singles, &resp_rev) != 0) {
                  printf("cert_ocsp=failed cert_ocsp_count=%d "
                         "verify=FAIL reason=%s claim=not-trusted\n",
                         resp_n,
                         ofail ? ofail : "cert-ocsp-unusable");
                  free(resps); free(reqs); free(crls); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf);
                  free(chain_buf); free(cert_buf); free(d);
                  return 4;
              }
              printf("cert_ocsp=verified cert_ocsp_count=%d "
                     "cert_ocsp_singles=%d "
                     "cert_ocsp_resp_rev=%s ", resp_n, singles,
                     resp_rev == 1 ? "verified"
                     : resp_rev == 2 ? "nocheck"
                     : resp_rev == 3 ? "mixed"
                     : resp_rev == 4 ? "ocsp"
                     : resp_rev == 5 ? "verified+ocsp"
                                     : "absent");
              if (ocsp_request_path) {
                  int certids = 0, signed_reqs = 0, qi;
                  for (qi = 0; qi < req_n; qi++) {
                      certids += reqs[qi].certid_n;
                      signed_reqs += reqs[qi].signed_req;
                  }
                  printf("cert_ocsp_nonce=verified "
                         "cert_ocsp_nonce_count=%d "
                         "cert_ocsp_certid=verified "
                         "cert_ocsp_certid_count=%d ",
                         req_n, certids);
                  if (signed_reqs)
                      printf("cert_ocsp_req_sig=verified "
                             "cert_ocsp_req_sig_count=%d "
                             "cert_ocsp_req_trust=anchored "
                             "cert_ocsp_req_rev=%s ",
                             signed_reqs,
                             crl_path ? "verified" : "absent");
                  else printf("cert_ocsp_req_sig=absent "
                              "cert_ocsp_req_trust=absent "
                              "cert_ocsp_req_rev=absent ");
              } else printf("cert_ocsp_nonce=absent "
                            "cert_ocsp_certid=absent "
                            "cert_ocsp_req_sig=absent "
                            "cert_ocsp_req_trust=absent "
                            "cert_ocsp_req_rev=absent ");
              free(resps);
          } else printf("cert_ocsp=absent cert_ocsp_nonce=absent "
                        "cert_ocsp_certid=absent "
                        "cert_ocsp_req_sig=absent "
                        "cert_ocsp_req_trust=absent "
                        "cert_ocsp_req_rev=absent "
                        "cert_ocsp_resp_rev=absent ");
          free(reqs); free(crls);
          { /* 策略处理 (phase15): 显式要求/requireExplicit/
             * anyPolicy 映射执法, 根扩展不处理 */
            const char *pfail = NULL;
            if (uk_policy_check(&cert, pool, path0, depth,
                                chain_path != NULL,
                                have_policy ? &policy_req : NULL,
                                &pfail) != 0) {
                printf("cert_policy_check=failed verify=FAIL "
                       "reason=%s claim=not-trusted\n",
                       pfail ? pfail : "cert-policy-mismatch");
                free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf);
                free(d); return 4;
            }
            printf("cert_policy_check=%s ",
                   have_policy ? "verified" : "not-required");
          }
      }
    }
    if (econtent && (econtent_n != content_n ||
                     memcmp(econtent, d, content_n) != 0)) {
        printf("verify=FAIL reason=econtent-mismatch\n");
        free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 3;
    }
    for (i = 0; i < n_signers; i++) {
        uk_cms_signer *sg = &signers[i];
        uint8_t digest[64], em[1024];
        if (sg->sid_is_skid) {
            if (!cert.skid || cert.skid_n != sg->sid_n ||
                memcmp(cert.skid, sg->sid, sg->sid_n) != 0) {
                printf("verify=FAIL reason=skid-mismatch "
                       "claim=not-trusted\n");
                free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
            }
        } else if (cert.issuer_n != sg->issuer_n ||
                   memcmp(cert.issuer_tlv, sg->issuer_tlv,
                          sg->issuer_n) != 0 ||
                   cert.serial_n != sg->serial_n ||
                   memcmp(cert.serial, sg->serial, sg->serial_n) != 0) {
            printf("verify=FAIL reason=issuer-serial-mismatch "
                   "claim=not-trusted\n");
            free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
        }
        if (sg->digest_shake) /* phase23 SHAKE256(content,64B) */
            uk_shake256_buf(d, content_n, digest, 64);
        else
            uk_avb_hash_buf(sg->hlen, d, content_n, digest);
        { uint8_t *set_copy = NULL;
          const uint8_t *ed_msg = d;
          size_t ed_msg_n = content_n;
        if (sg->attrs_tlv) {
            if (!sg->content_type_ok || !sg->msg_digest ||
                (int)sg->msg_digest_n != sg->hlen ||
                memcmp(sg->msg_digest, digest, (size_t)sg->hlen) != 0) {
                printf("verify=FAIL reason=message-digest-mismatch\n");
                free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 3;
            }
            set_copy = (uint8_t *)malloc(sg->attrs_n);
            if (!set_copy) { free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 2; }
            memcpy(set_copy, sg->attrs_tlv, sg->attrs_n);
            set_copy[0] = 0x31; /* [0] IMPLICIT -> SET OF DER */
            if (sg->sig_kind == 2 || sg->sig_kind == 3) {
                /* PureEdDSA: 签名对象为 SET OF 原文, 不预哈希 */
                ed_msg = set_copy; ed_msg_n = sg->attrs_n;
            } else
                uk_avb_hash_buf(sg->hlen, set_copy, sg->attrs_n, digest);
        }
        if (sg->sig_kind == 1) {
            if (cert.key_kind == 0 || cert.key_kind >= 4) {
                printf("verify=FAIL reason=key-kind-mismatch "
                       "claim=not-trusted\n");
                free(set_copy); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
            }
            if (uk_avb_ecdsa_verify(cert.key_kind, cert.qx, cert.qy,
                                digest, sg->hlen, sg->sig, sg->sig_n)) {
                printf("verify=FAIL reason=signature-mismatch\n");
                free(set_copy); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 3;
            }
        } else if (sg->sig_kind == 2 || sg->sig_kind == 3) {
            if (cert.key_kind != (sg->sig_kind == 3 ? 5 : 4)) {
                printf("verify=FAIL reason=key-kind-mismatch "
                       "claim=not-trusted\n");
                free(set_copy); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
            }
            if ((sg->sig_kind == 3
                     ? uk_avb_ed448_verify(cert.qx, ed_msg, ed_msg_n,
                                           sg->sig, sg->sig_n)
                     : uk_avb_ed25519_verify(cert.qx, ed_msg, ed_msg_n,
                                             sg->sig, sg->sig_n))) {
                printf("verify=FAIL reason=signature-mismatch\n");
                free(set_copy); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 3;
            }
        } else if (cert.key_kind != 0) {
            printf("verify=FAIL reason=key-kind-mismatch "
                   "claim=not-trusted\n");
            free(set_copy); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 4;
        } else if (uk_rsa_pub_exp(sg->sig, sg->sig_n, &cert, em) ||
                   uk_avb_em_check(em, cert.mod_n, digest, sg->hlen)) {
            printf("verify=FAIL reason=signature-mismatch\n");
            free(set_copy); free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 3;
        }
        free(set_copy);
        }
    }
    if (anchor)
        printf("verify=OK trust_anchor=OK "
               "(调用方注入证书, sid 对拍一致)\n");
    else
        printf("verify=OK trust_anchor=absent "
               "claim=self-consistent-not-trusted\n");
    free(ocsp_req_buf); free(ocsp_buf); free(crl_buf); free(chain_buf); free(cert_buf); free(d); return 0;
}
#endif /* UK_AVB_INC */
