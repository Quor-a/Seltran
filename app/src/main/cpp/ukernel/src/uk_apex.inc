/* uk_apex.inc - APEX 模块包面 (完整安卓对齐 phase2, P0)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * clean-room 按公开格式: .apex 为 zip (stored, 4K 对齐), 四件
 * apex_manifest.json / AndroidManifest.xml / apex_payload.img /
 * apex_pubkey; payload 为 AVB 签名镜像 (dm-verity hashtree 或
 * hash 描述符), apex_pubkey 为 AVB 公钥形, 须与 payload vbmeta
 * 内公钥逐字一致且 vbmeta 签名真验。资料分离 research/ 只读。
 * 边界: 无内置分区同名 APEX 对照 (trust_anchor=absent, 只证自洽
 * 与 pubkey 绑定, 不证 OEM 来源), 不挂载 payload、不解析 ext4/
 * erofs, 不是 apexd。只读校验不削弱
 * rootfs/guest 写入/读取/删除。退出码 0/2 格式/3 不一致/4 缺失。
 * phase29 (AVB 签名线 APEX 深化): verify 模式在签名+pubkey
 * 绑定之外, 对 payload 镜像自身重算 vbmeta 内 hashtree/FEC
 * 或 hash 描述符对拍 (描述符覆盖的正是 payload 字节, 签名只
 * 证描述符未改, 数据块篡改旧面漏报); 无内容描述符/chain/
 * 未知描述符/清零树响亮 FAIL 不冒充。笔记 research/avb-signing/
 * apex-payload-content-notes-phase29.md。
 * phase30 (AVB 签名线 APEX 深化): zip 结构全校验——本地头
 * 顺序遍历 (stored/无加密/无 data-descriptor)、重名条目拒
 * (首匹配遮蔽歧义)、central directory 与本地头 1:1 对账
 * (名/method/尺寸/本地偏移)、EOCD 计数/偏移/尺寸/注释与
 * 文件尾一致; payload 数据 4K 对齐只报告不执法 (旧包未
 * 对齐, 登记边界)。
 * phase32 (AVB 签名线 APEX 深化): manifest/payload 名称版本
 * 交叉——apex_manifest.json 顶层 name/version 真解析为值
 * (重复异值键/坏名形/version<1 非法), AndroidManifest.xml
 * 文本形 package/versionCode 属性与二进制 AXML 形 (string
 * pool UTF-8/UTF-16 + start element 属性) 须与 manifest
 * name/version 一致 (不一致 rc3, 畸形/缺失 rc2), 签名内容
 * 描述符 partition_name 须为 apex_payload。笔记
 * research/avb-signing/apex-manifest-cross-notes-phase32.md。
 * phase33 (AVB 签名线 APEX 深化): payload 数据 4K 对齐执法
 * (phase30 只报告)——apex_payload.img 条目在场时数据偏移须
 * 4096 对齐 (stored + 本地头 extra 填充形), 未对齐
 * payload_alignment=FAIL rc2, info/verify 同执法; 条目缺失
 * 仍 rc4 missing 不冒充对齐失败。本地/central extra 字段须
 * 为良构 TLV (id+size 不越界), 未知 id 尺寸合理放行。笔记
 * research/avb-signing/apex-payload-alignment-notes-phase33.md。
 * phase34 (AVB 签名线 APEX 深化): zip64 容器面——饱和字段
 * (尺寸/偏移 0xFFFFFFFF、计数/盘号 0xFFFF) 经 zip64 extra
 * 0x0001 按序 (usize,csize,local_off,disk) 解析, zip64 EOCD
 * 记录 PK0606 + locator PK0607 与实际 central directory
 * 对账 (计数/CD 尺寸/偏移), 饱和 EOCD 无 zip64 记录、
 * locator 指错、计数/几何不一致、extra 截断、多盘字段、
 * zip64 字段 version-needed<45 均响亮 rc2; 单盘容器口径,
 * payload 对齐/内容校验在 zip64 包上不变。笔记
 * research/avb-signing/apex-zip64-notes-phase34.md。
 * phase35 (AVB 签名线 APEX 深化): rollback 防篡改存储面——
 * --apex-verify 接受与 --avb-verify 同形的 rollback-store=FILE
 * [rollback-commit=1] 与 trust-anchor=FILE, 复用 phase5 store
 * (UKRBST01+sha256 尾、原子 tmp+fsync+rename、只增不减):
 * check 对照 stored 拒绝降级不落盘; commit 须 trust-anchor
 * 与 apex_pubkey 条目逐字节一致 (无锚不 commit、异锚
 * not-trusted), 签名/内容失败不触 store, 损坏 store 失败
 * 关闭不覆盖。无选项旧口径不变 trust_anchor=absent。宿主
 * 普通文件非 NVRAM/RPMB, 删文件可重置为模型边界。笔记
 * research/avb-signing/apex-rollback-store-notes-phase35.md。
 * phase36 (AVB 签名线 APEX 深化): 容器签名块面——条目与
 * central directory 之间的 APK 形 signing block
 * ("APK Sig Block 42") 此前使整包 zip 校验误拒。现结构解析:
 * 头尾 size 一致、magic、ID-value 对恰填满块、v2/v3/v3.1
 * 签名 ID 与 verity padding 对报告、重复 ID/非零 padding/
 * 空签名值响亮 rc2, CD/EOCD 偏移须指向块后。容器签名本身
 * 未做密码学验证 (claim=container-signature-not-verified),
 * payload AVB 签名/绑定/内容校验不变。笔记
 * research/avb-signing/apex-signing-block-notes-phase36.md。
 * phase37 (AVB 签名线 APEX 深化): 容器签名 v2 真验——verify
 * 模式下 v2 对 (0x7109871a) 在场必须真验, 不再只报结构:
 * 逐 signer 解析 signed-data/digests/certificates/attributes/
 * signatures/public-key, 内容摘要按三段 (条目区/central
 * directory/EOCD 且 CD 偏移改指签名块) 1MiB 分块
 * 0xa5/0x5a 前缀重算对拍, 签名对 signed-data 验
 * (RSA PSS/PKCS1 SHA256/512、ECDSA P-256/SHA256、
 * P-521/SHA512), public-key 须与首证书 SPKI 逐字节一致,
 * digests 与 signatures 算法集须全等; 畸形 rc2、摘要/签名/
 * SPKI 不符或不支持算法 (DSA 等) rc3 响亮拒, 伪造 v2 值
 * 不再放行。证书链信任未验 (signer 自洽不证来源), v3/
 * v3.1 仍只结构报告未真验, v2+zip64 组合响亮拒登记。
 * 笔记 research/avb-signing/apex-v2-verify-notes-phase37.md。
 * phase38 (AVB 签名线 APEX 深化): 容器签名 v3 真验——verify
 * 模式下 v3 对 (0xf05368c0) 在场必须真验, 与 v2 共用内容
 * 摘要/签名/SPKI/算法集面, 另执法 signer 与 signed-data 的
 * min/max SDK 一致、min<=max、多 signer SDK 区间不重叠;
 * additional attributes 中 proof-of-rotation lineage
 * (0x3ba06f8c) 链验: 首节点自签、后续节点由前一节点密钥
 * 签 signed-data、末节点 SPKI 须等于 signer public-key,
 * capability flags 只收已知位。伪造 v3 值不再放行; v3.1
 * 仍只结构报告未真验, 证书链信任未验口径不变。笔记
 * research/avb-signing/apex-v3-verify-notes-phase38.md。
 * phase39 (AVB 签名线 APEX 深化): 容器签名 v3.1 真验——
 * verify 模式下 v3.1 对 (0x1b93ad61) 在场必须真验, signer
 * 内容与 v3 同形共用摘要/签名/SPKI/算法集/SDK 区间/
 * lineage 面; v3 signer 的 rotation-min-SDK 属性
 * (0x559f8b02, u32) 真解析: 值>=33 而无 v3.1 块 (剥离)
 * rc3、值与 v3.1 signer 最小 SDK 不符 rc3、值<33 无
 * v3.1 合法, v3.1 在场而无该属性只警告不拒; v3.1 signer
 * 的 dev-release 属性 (0xc2a6b3ba, 无值) 回报, 带值形
 * 畸形 rc2。伪造 v3.1 值不再放行; 证书链信任未验口径
 * 不变。笔记 research/avb-signing/
 * apex-v31-verify-notes-phase39.md。
 * phase40 (AVB 签名线 APEX 深化): v3.2 剥离保护面——
 * 古典 v3/v3.1 signer 的 v3.2 区间属性 (0xbf940529 最小
 * SDK / 0x9f06b79c 最大 SDK, 各 u32) 真解析: 成对在场、
 * 跨 signer 一致、区间不倒置, 声明区间而无 v3.2 块
 * (0x70e1c89f) 按剥离 rc3; v3.2 块在场须恰两 signer
 * (一古典一 ML-DSA 算法 0x0501)、同 SDK 区间、与剥离
 * 区间一致、古典 v3/v3.1 fallback 在场、两 signer 显式
 * lineage 在场, 古典半与两内容摘要真验, ML-DSA 证书
 * SPKI 变体/公钥绑定/签名长执法; ML-DSA 签名本体未验,
 * v3.2 容器失败关闭 rc3 不凭古典半放行、不落 rollback。
 * 笔记 research/avb-signing/
 * apex-v32-stripping-notes-phase40.md。
 * phase41: ML-DSA-65/87 签名本体真验 (见下方实现)。
 * phase42 (AVB 签名线 APEX 深化): ML-DSA lineage 链真验
 * ——proof-of-rotation 节点密钥可为古典或 ML-DSA-65/87,
 * 节点签名按前一节点 (首节点为自身) 密钥种类执法
 * (古典算法集或 0x0501 + 变体签名长 + FIPS 204 本验),
 * 混合轮换链 (古典<->ML-DSA) 同链真验, 末节点 SPKI 须
 * 等于 signer public-key; v3.2 的 ML-DSA signer lineage
 * 不再只结构计数, 本体/剥离检查后链验, 失败 rc3 不落
 * rollback。笔记 research/avb-signing/
 * apex-mldsa-lineage-notes-phase42.md。
 * phase43 (AVB 签名线 APEX 深化): 容器签名证书链信任锚
 * (opt-in)——平台口径 signer 证书即身份, 不要求链到根/
 * 不因过期拒绝, 故无选项时旧口径不变 (额外证书只解析,
 * claim=signer-self-consistent-only)。显式给
 * container-trust-anchor=FILE [cert-time=EPOCH] 时, 每
 * 古典 signer (v2/v3/v3.1/v3.2 古典半) 首证须在
 * cert-time 有效、EKU 在场须含 codeSigning/any, 且经
 * signer 证书序列其余证书寻路到锚集证书 (逐级 CA/
 * keyUsage/EKU/nameConstraints/pathLen/AKID-SKID/TBS
 * 签名, 复用 phase12 链 DFS 锚终止面); 失败 rc3 不落
 * rollback, 锚不可用 rc4, 选项畸形 rc2。ML-DSA signer
 * 证书链未建登记。笔记 research/avb-signing/
 * apex-container-chain-anchor-notes-phase43.md。
 * phase44 (AVB 签名线 APEX 深化): rollback × manifest
 * version 交叉——rollback-store 同文件扩 UKRBST02 记录
 * 同名 APEX 的 manifest version/rollback/location 地板
 * (v1 仍可读、APEX commit 升级、AVB commit 保留记录):
 * 同名 version 降级即使 rollback 更高也 rc4, 同名换
 * rollback location 逃逸地板 rc4, version 升/rollback
 * 不变与同 version/rollback 升均可 commit 抬地板, 异名
 * 分账。笔记 research/avb-signing/
 * apex-rollback-manifest-cross-notes-phase44.md。
 * phase45 (AVB 签名线 APEX 深化): lineage capability
 * flags 逐位语义——节点 flags 为该证书轮换后保留能力
 * (installed-data/shared-uid/permission/rollback/auth),
 * 逐节点单调不减 (旧为新子集), 末节点现行 signer 须
 * 全权 0x1f, 成功回报逐节点 flags 与最旧保留能力名;
 * 失败 rc3 不落 rollback。笔记 research/avb-signing/
 * apex-lineage-capabilities-notes-phase45.md。
 * phase46 (AVB 签名线 APEX 深化): 容器面 CRL 吊销接入
 * (opt-in, 承 phase43 锚)——container-crl=FILE (PEM X509
 * CRL 包或 DER 拼接, 复用 phase14 CRL 验器: issuer 须为
 * leaf/链池证书、TBS 验签、cRLSign、AKID/SKID、this/
 * nextUpdate 对 cert-time、delta/IDP fail-closed) 须与
 * container-trust-anchor 同给; 覆盖 leaf 与链上非锚证书
 * (锚本身为信任根豁免覆盖), 吊销/缺覆盖/过期/篡改/
 * 未知 issuer rc3, CRL 文件不可用 rc4, 选项畸形 rc2,
 * 失败不落 rollback; 无 container-crl 时 phase43 口径
 * 不变、不冒充已查吊销。笔记
 * research/avb-signing/apex-container-crl-notes-phase46.md。
 * phase47 (AVB 签名线 APEX 深化): 容器面 OCSP 吊销接入
 * (opt-in, 承 phase43 锚)——container-ocsp=FILE (PEM OCSP
 * RESPONSE 包或 DER 拼接, 复用 phase16 OCSP 验器: 直签须
 * 链上 CA、委托须内嵌 EKU OCSP Signing 证由链上 CA 签发,
 * CertID 序列号+签发者名/钥哈希对拍, this/nextUpdate 对
 * cert-time) 须与 container-trust-anchor 同给; 覆盖 leaf
 * 与链上非锚证书 (锚豁免覆盖), revoked/unknown/缺覆盖/
 * 过期/篡改/未知签名者/无 EKU 委托 rc3, OCSP 文件不可用
 * rc4, 选项畸形 rc2, 失败不落 rollback; 与 container-crl
 * 同给时委托响应者 (无 nocheck) 另须 CRL 覆盖 (phase22
 * 面), claim 双记; 无 container-ocsp 时 phase43/46 口径
 * 不变、不冒充已查 OCSP。笔记
 * research/avb-signing/apex-container-ocsp-notes-phase47.md。
 * phase48 (AVB 签名线 APEX 深化): 容器面 OCSP 请求/
 * nonce 对拍 (opt-in, 承 phase47)——container-ocsp-
 * request=FILE (PEM OCSP REQUEST 包或 DER 拼接, 复用
 * phase17-21 请求面: 每请求须带 nonce、响应 nonce 逐
 * 字节对拍、请求 CertID 与响应 SingleResponse 多重集
 * 对拍、签名请求验签+签名者锚定链上证书+给 CRL 时
 * 签名者链吊销覆盖) 须与 container-ocsp 同给; 请求
 * 文件不可用 rc4, nonce/CertID/签名不符 rc3, 选项
 * 畸形 rc2, 失败不落 rollback; 无请求时 phase47 口径
 * 不变、不冒充已对拍。笔记 research/avb-signing/
 * apex-container-ocsp-request-notes-phase48.md。
 * phase50 (AVB 签名线 APEX 深化): ML-DSA signer 证书链
 * 信任锚——X.509 面收 ML-DSA-65/87 SPKI 与签名算法
 * (参数须缺席、裸公钥长执法), TBS 签名走 FIPS 204
 * 本验 (phase41); 给 container-trust-anchor 时 v3.2
 * PQ 半与古典半同口径执法 (leaf 有效期/EKU、extras
 * 寻路到锚集、逐级 CA/KU/EKU/NC/pathLen/AKID-SKID/
 * TBS 签名, CRL/OCSP 覆盖同面), 锚可为 ML-DSA 或
 * 古典 CA、混合链同验; 无锚旧口径不变。笔记
 * research/avb-signing/apex-mldsa-chain-anchor-notes-
 * phase50.md。
 * phase51 (AVB 签名线 APEX 深化): lineage 与 rollback-
 * store 交叉——首条验过 lineage 的最旧/头 SPKI 哈希与
 * 最旧 flags、无 lineage 时 v3 signer 头哈希入 UKRBST03
 * 记录; 已存最旧缺 rollback 位时旧 signer 同名包
 * check/commit 响亮 rc4 不落盘, 保留位则可回。笔记
 * research/avb-signing/apex-lineage-rollback-store-
 * notes-phase51.md。
 * phase49 (AVB 签名线 APEX 深化): 容器面请求签名者锚集
 * 扩锚本身——签名者为锚本身 (须 DS KU) 或由终止锚/锚束
 * 其余配置锚签发均锚定, 锚集与 CRL/OCSP 覆盖分离
 * (锚仍豁免覆盖), 签名者 KU/有效期/给 CRL 时锚 CRL
 * 吊销覆盖仍执法, 锚上签发者不锚定。笔记
 * research/avb-signing/
 * apex-container-ocsp-request-anchor-notes-phase49.md。
 */
#ifndef UK_APEX_INC
#define UK_APEX_INC

static uint16_t uk_apex_le16(const uint8_t *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}
static uint32_t uk_apex_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t uk_apex_le64(const uint8_t *p) {
    return (uint64_t)uk_apex_le32(p) |
           ((uint64_t)uk_apex_le32(p + 4) << 32);
}
/* phase34: zip64 extra (0x0001) 解析。字段按 APPNOTE 顺序
 * usize/csize/local_off (各 u64) / disk (u32), 只出现对应
 * 饱和字段的项; need_* 标明本头哪些字段饱和。present 回
 * extra 中是否有 0x0001 项。1 OK / 0 缺失或截断。 */
static int uk_apex_zip64_extra(const uint8_t *ex, size_t ex_n,
                               int need_usize, int need_csize,
                               int need_off, int need_disk,
                               uint64_t *usize, uint64_t *csize,
                               uint64_t *off, uint32_t *disk,
                               int *present) {
    size_t i = 0;
    *present = 0;
    while (i + 4 <= ex_n) {
        uint16_t id = uk_apex_le16(ex + i);
        uint16_t sz = uk_apex_le16(ex + i + 2);
        const uint8_t *v = ex + i + 4;
        size_t left = sz;
        if ((size_t)sz > ex_n - i - 4) return 0;
        if (id != 0x0001) { i += 4 + (size_t)sz; continue; }
        *present = 1;
        if (need_usize) {
            if (left < 8) return 0;
            *usize = uk_apex_le64(v); v += 8; left -= 8;
        }
        if (need_csize) {
            if (left < 8) return 0;
            *csize = uk_apex_le64(v); v += 8; left -= 8;
        }
        if (need_off) {
            if (left < 8) return 0;
            *off = uk_apex_le64(v); v += 8; left -= 8;
        }
        if (need_disk) {
            if (left < 4) return 0;
            *disk = uk_apex_le32(v);
        }
        return 1;
    }
    return !(need_usize || need_csize || need_off || need_disk);
}
typedef struct { const uint8_t *data; size_t n; } uk_apex_entry;
/* zip local header 遍历 (stored only); 找到填 e 并返回 1 */
static int uk_apex_find(const uint8_t *img, size_t img_n,
                        const char *name, uk_apex_entry *e) {
    size_t off = 0, name_n = strlen(name);
    while (off + 30 <= img_n && memcmp(img + off, "PK\x03\x04", 4) == 0) {
        uint16_t method = uk_apex_le16(img + off + 8);
        uint64_t csize = uk_apex_le32(img + off + 18);
        uint64_t usize = uk_apex_le32(img + off + 22);
        uint16_t fn_n = uk_apex_le16(img + off + 26);
        uint16_t ex_n = uk_apex_le16(img + off + 28);
        size_t data_off = off + 30 + fn_n + ex_n;
        int present = 0;
        uint64_t zoff = 0; uint32_t zdisk = 0;
        if (data_off > img_n) return -1;
        /* phase34: 饱和尺寸经 zip64 extra 解析 */
        if (!uk_apex_zip64_extra(img + off + 30 + fn_n, ex_n,
                                 usize == 0xffffffffULL,
                                 csize == 0xffffffffULL, 0, 0,
                                 &usize, &csize, &zoff, &zdisk,
                                 &present))
            return -1;
        if (csize > img_n - data_off) return -1;
        if (fn_n == name_n && memcmp(img + off + 30, name, name_n) == 0) {
            if (method != 0 || csize != usize) return -1;
            e->data = img + data_off; e->n = (size_t)csize; return 1;
        }
        off = data_off + (size_t)csize;
    }
    return 0;
}
/* phase33: extra 字段良构 TLV (id u16 + size u16 + 数据),
 * size 不得越出 extra 区; 未知 id 放行。1 良构 / 0 畸形。 */
static int uk_apex_extra_ok(const uint8_t *ex, size_t ex_n) {
    size_t i = 0;
    while (i < ex_n) {
        uint16_t sz;
        if (ex_n - i < 4) return 0;
        sz = uk_apex_le16(ex + i + 2);
        if ((size_t)sz > ex_n - i - 4) return 0;
        i += 4 + (size_t)sz;
    }
    return 1;
}
/* phase30: zip 结构全校验。返回 0 OK / 2 格式非法。
 * payload_aligned 经指针回 apex_payload.img 数据偏移
 * 4096 对齐与否; phase33 起条目在场未对齐执法 rc2。 */
#define UK_APEX_MAX_ENTRIES 64
/* phase37: zip_check 捕获的容器签名面, 供 verify 模式真验 */
static const uint8_t *uk_apex_v2_val;
static const uint8_t *uk_apex_v3_val; /* phase38 */
static const uint8_t *uk_apex_v31_val; /* phase39 */
static const uint8_t *uk_apex_v32_val; /* phase40 */
static size_t uk_apex_v2_n, uk_apex_v3_n, uk_apex_v31_n;
static size_t uk_apex_v32_n; /* phase40 */
/* phase40: v3.2 剥离保护区间属性交叉面 */
static int uk_apex_strip_min_present, uk_apex_strip_max_present;
static uint32_t uk_apex_strip_min_sdk, uk_apex_strip_max_sdk;
/* phase39: v3 rotation-min-SDK 属性与 v3.1 最小 SDK 交叉面 */
static int uk_apex_rot_min_present;
static uint32_t uk_apex_rot_min_sdk, uk_apex_v31_agg_min;
static size_t uk_apex_sb_off_g, uk_apex_cd_off_g;
static size_t uk_apex_eocd_off_g;
static int uk_apex_sb_v3_g, uk_apex_sb_v31_g, uk_apex_zip64_g;
/* phase43: 容器证书链信任锚 opt-in 面 (cmd 选项设置,
 * zip_check 不重置)。 */
static const char *uk_apex_cta_path;
static const char *uk_apex_ccrl_path; /* phase46 */
static const char *uk_apex_cocsp_path; /* phase47 */
static const char *uk_apex_cocsp_req_path; /* phase48 */
static int64_t uk_apex_cta_time;
static int uk_apex_cta_have_time;
static int uk_apex_zip_check(const uint8_t *img, size_t img_n,
                             int *payload_aligned, int verify_mode) {
    const uint8_t *names[UK_APEX_MAX_ENTRIES];
    uint16_t name_ns[UK_APEX_MAX_ENTRIES];
    uint16_t methods[UK_APEX_MAX_ENTRIES];
    uint64_t csizes[UK_APEX_MAX_ENTRIES];
    uint64_t usizes[UK_APEX_MAX_ENTRIES];
    size_t offs[UK_APEX_MAX_ENTRIES];
    int matched[UK_APEX_MAX_ENTRIES];
    int n = 0, i, j, have_payload = 0, is_zip64 = 0;
    /* phase36: 容器 signing block 结构面 */
    int sb_present = 0, sb_v2 = 0, sb_v3 = 0, sb_v31 = 0;
    int sb_v32 = 0; /* phase40 */
    uint64_t sb_pad = 0;
    size_t off = 0, cd_off, eocd, payload_data_off = 0;
    *payload_aligned = 0;
    uk_apex_v2_val = NULL; uk_apex_v2_n = 0;
    uk_apex_v3_val = NULL; uk_apex_v3_n = 0; /* phase38 */
    uk_apex_v31_val = NULL; uk_apex_v31_n = 0; /* phase39 */
    uk_apex_v32_val = NULL; uk_apex_v32_n = 0; /* phase40 */
    uk_apex_strip_min_present = uk_apex_strip_max_present = 0;
    uk_apex_strip_min_sdk = uk_apex_strip_max_sdk = 0;
    uk_apex_rot_min_present = 0; uk_apex_rot_min_sdk = 0;
    uk_apex_v31_agg_min = 0;
    uk_apex_sb_off_g = uk_apex_cd_off_g = uk_apex_eocd_off_g = 0;
    uk_apex_sb_v3_g = uk_apex_sb_v31_g = uk_apex_zip64_g = 0;
    while (off + 4 <= img_n &&
           memcmp(img + off, "PK\x03\x04", 4) == 0) {
        uint16_t flags, method, fn_n, ex_n;
        uint64_t csize, usize, zoff = 0;
        uint32_t zdisk = 0;
        int present = 0, need_u, need_c;
        size_t data_off;
        if (n >= UK_APEX_MAX_ENTRIES || off + 30 > img_n) goto bad;
        flags = uk_apex_le16(img + off + 6);
        method = uk_apex_le16(img + off + 8);
        csize = uk_apex_le32(img + off + 18);
        usize = uk_apex_le32(img + off + 22);
        fn_n = uk_apex_le16(img + off + 26);
        ex_n = uk_apex_le16(img + off + 28);
        data_off = off + 30 + fn_n + ex_n;
        if (fn_n == 0 || data_off > img_n) goto bad;
        if (!uk_apex_extra_ok(img + off + 30 + fn_n, ex_n))
            goto bad; /* phase33: 本地 extra 良构 TLV */
        /* phase34: 饱和尺寸经 zip64 extra 解析, version>=45 */
        need_u = usize == 0xffffffffULL;
        need_c = csize == 0xffffffffULL;
        if (!uk_apex_zip64_extra(img + off + 30 + fn_n, ex_n,
                                 need_u, need_c, 0, 0,
                                 &usize, &csize, &zoff, &zdisk,
                                 &present))
            goto bad;
        if (present) is_zip64 = 1;
        if ((need_u || need_c) && uk_apex_le16(img + off + 4) < 45)
            goto bad;
        if (csize > img_n - data_off) goto bad;
        if (method != 0 || csize != usize || (flags & 0x0009))
            goto bad; /* stored only, no encryption/data-descriptor */
        for (i = 0; i < n; i++)
            if (name_ns[i] == fn_n &&
                memcmp(names[i], img + off + 30, fn_n) == 0) {
                printf("apex zip duplicate_entry=%.*s\n",
                       (int)fn_n, img + off + 30);
                return 2;
            }
        names[n] = img + off + 30; name_ns[n] = fn_n;
        methods[n] = method; csizes[n] = csize; usizes[n] = usize;
        offs[n] = off; matched[n] = 0; n++;
        if (fn_n == 16 &&
            memcmp(img + off + 30, "apex_payload.img", 16) == 0) {
            have_payload = 1;
            payload_data_off = data_off;
            *payload_aligned = (data_off % 4096) == 0;
        }
        off = data_off + csize;
    }
    /* phase36: 条目后可选 APK 形 signing block, 结构解析后
     * central directory 在块后; 无块时 CD 紧随条目 (旧口径)。 */
    if (!(off + 4 <= img_n &&
          memcmp(img + off, "PK\x01\x02", 4) == 0)) {
        uint64_t sb_size, sb_total;
        size_t footer, p, pairs_end;
        uint32_t seen[64];
        int n_seen = 0;
        if (off + 32 > img_n) goto bad_sb;
        sb_size = uk_apex_le64(img + off);
        if (sb_size < 24 || sb_size > img_n - off - 8)
            goto bad_sb;
        sb_total = sb_size + 8;
        footer = off + (size_t)sb_total - 24;
        if (uk_apex_le64(img + footer) != sb_size ||
            memcmp(img + footer + 8, "APK Sig Block 42", 16) != 0)
            goto bad_sb;
        p = off + 8; pairs_end = footer;
        while (p < pairs_end) {
            uint64_t plen, vlen, k;
            uint32_t id;
            if (pairs_end - p < 12) goto bad_sb;
            plen = uk_apex_le64(img + p);
            if (plen < 4 || plen > pairs_end - p - 8) goto bad_sb;
            id = uk_apex_le32(img + p + 8);
            vlen = plen - 4;
            if (n_seen >= 64) goto bad_sb;
            for (i = 0; i < n_seen; i++)
                if (seen[i] == id) goto bad_sb; /* 重复 ID */
            seen[n_seen++] = id;
            if (id == 0x7109871au) { /* v2 */
                if (!vlen) goto bad_sb;
                sb_v2 = 1;
                uk_apex_v2_val = img + p + 12; /* phase37 真验面 */
                uk_apex_v2_n = (size_t)vlen;
            } else if (id == 0xf05368c0u) { /* v3 */
                if (!vlen) goto bad_sb;
                sb_v3 = 1;
                uk_apex_v3_val = img + p + 12; /* phase38 真验面 */
                uk_apex_v3_n = (size_t)vlen;
            } else if (id == 0x1b93ad61u) { /* v3.1 */
                if (!vlen) goto bad_sb;
                sb_v31 = 1;
                uk_apex_v31_val = img + p + 12; /* phase39 真验面 */
                uk_apex_v31_n = (size_t)vlen;
            } else if (id == 0x70e1c89fu) { /* v3.2 phase40 */
                if (!vlen) goto bad_sb;
                sb_v32 = 1;
                uk_apex_v32_val = img + p + 12;
                uk_apex_v32_n = (size_t)vlen;
            } else if (id == 0x42726577u) { /* verity padding */
                for (k = 0; k < vlen; k++)
                    if (img[p + 12 + k]) goto bad_sb;
                sb_pad = vlen;
            }
            p += 8 + (size_t)plen;
        }
        if (p != pairs_end || n_seen == 0) goto bad_sb;
        sb_present = 1;
        uk_apex_sb_off_g = off; /* phase37 */
        off += (size_t)sb_total;
    }
    cd_off = off;
    uk_apex_cd_off_g = cd_off; /* phase37 */
    /* central directory 1:1 对账本地头 */
    for (i = 0; i < n; i++) {
        uint16_t fn_n, ex_n, cm_n, disk_start;
        uint64_t local_off, csize, usize;
        uint32_t disk;
        int present = 0, need_u, need_c, need_o, need_d;
        if (off + 46 > img_n ||
            memcmp(img + off, "PK\x01\x02", 4) != 0) goto bad_cd;
        fn_n = uk_apex_le16(img + off + 28);
        ex_n = uk_apex_le16(img + off + 30);
        cm_n = uk_apex_le16(img + off + 32);
        disk_start = uk_apex_le16(img + off + 34);
        csize = uk_apex_le32(img + off + 20);
        usize = uk_apex_le32(img + off + 24);
        local_off = uk_apex_le32(img + off + 42);
        disk = disk_start;
        if (off + 46 + fn_n + ex_n + cm_n > img_n) goto bad_cd;
        if (!uk_apex_extra_ok(img + off + 46 + fn_n, ex_n))
            goto bad_cd; /* phase33: central extra 良构 TLV */
        /* phase34: 饱和尺寸/偏移/盘号经 zip64 extra 解析 */
        need_u = usize == 0xffffffffULL;
        need_c = csize == 0xffffffffULL;
        need_o = local_off == 0xffffffffULL;
        need_d = disk_start == 0xffff;
        if (!uk_apex_zip64_extra(img + off + 46 + fn_n, ex_n,
                                 need_u, need_c, need_o, need_d,
                                 &usize, &csize, &local_off, &disk,
                                 &present))
            goto bad_cd;
        if (present) is_zip64 = 1;
        if ((need_u || need_c || need_o || need_d) &&
            uk_apex_le16(img + off + 6) < 45)
            goto bad_cd;
        if (disk != 0) goto bad_cd; /* phase34: 多盘响亮拒 */
        for (j = 0; j < n; j++)
            if (!matched[j] && (uint64_t)offs[j] == local_off &&
                name_ns[j] == fn_n &&
                memcmp(names[j], img + off + 46, fn_n) == 0 &&
                methods[j] == uk_apex_le16(img + off + 10) &&
                csizes[j] == csize &&
                usizes[j] == usize)
                break;
        if (j == n) goto bad_cd;
        matched[j] = 1;
        off += 46 + fn_n + ex_n + cm_n;
    }
    /* phase34: zip64 EOCD 记录 + locator (在 EOCD 之前) 与
     * 实际 central directory 对账; 无记录时饱和 EOCD 字段
     * 响亮拒, 不按 32 位截断误读。 */
    {
        size_t cd_end = off;
        int have_z64 = 0;
        uint64_t z_count = 0, z_cd_size = 0, z_cd_off = 0;
        uint16_t e_disk, e_cd_disk, e_count_disk, e_count;
        uint32_t e_cd_size, e_cd_off;
        if (off + 4 <= img_n &&
            memcmp(img + off, "PK\x06\x06", 4) == 0) {
            uint64_t rec_size, loc;
            if (off + 56 > img_n) goto bad_zip64;
            rec_size = uk_apex_le64(img + off + 4);
            if (rec_size < 44 || rec_size > img_n - off - 12)
                goto bad_zip64;
            if (uk_apex_le32(img + off + 16) != 0 ||
                uk_apex_le32(img + off + 20) != 0)
                goto bad_zip64; /* 多盘 */
            if (uk_apex_le64(img + off + 24) != (uint64_t)n ||
                uk_apex_le64(img + off + 32) != (uint64_t)n)
                goto bad_zip64;
            z_count = (uint64_t)n;
            z_cd_size = uk_apex_le64(img + off + 40);
            z_cd_off = uk_apex_le64(img + off + 48);
            if (z_cd_size != cd_end - cd_off || z_cd_off != cd_off)
                goto bad_zip64;
            loc = off + 12 + (size_t)rec_size;
            if (loc + 20 > img_n ||
                memcmp(img + loc, "PK\x06\x07", 4) != 0 ||
                uk_apex_le32(img + loc + 4) != 0 ||
                uk_apex_le64(img + loc + 8) != off ||
                uk_apex_le32(img + loc + 16) != 1)
                goto bad_zip64;
            eocd = (size_t)loc + 20;
            have_z64 = 1;
            is_zip64 = 1;
        } else if (off + 4 <= img_n &&
                   memcmp(img + off, "PK\x06\x07", 4) == 0) {
            goto bad_zip64; /* locator 无记录 */
        } else {
            eocd = off;
        }
        (void)z_count;
        if (eocd + 22 > img_n ||
            memcmp(img + eocd, "PK\x05\x06", 4) != 0) goto bad_cd;
        e_disk = uk_apex_le16(img + eocd + 4);
        e_cd_disk = uk_apex_le16(img + eocd + 6);
        e_count_disk = uk_apex_le16(img + eocd + 8);
        e_count = uk_apex_le16(img + eocd + 10);
        e_cd_size = uk_apex_le32(img + eocd + 12);
        e_cd_off = uk_apex_le32(img + eocd + 16);
        if (e_disk != 0 || e_cd_disk != 0) goto bad_cd; /* 多盘 */
        if (have_z64) {
            if (!((e_count_disk == 0xffff || e_count_disk == n) &&
                  (e_count == 0xffff || e_count == n) &&
                  (e_cd_size == 0xffffffffu ||
                   e_cd_size == cd_end - cd_off) &&
                  (e_cd_off == 0xffffffffu || e_cd_off == cd_off)))
                goto bad_zip64;
        } else {
            if (e_count_disk == 0xffff || e_count == 0xffff ||
                e_cd_size == 0xffffffffu || e_cd_off == 0xffffffffu)
                goto bad_zip64; /* 饱和无 zip64 记录 */
            if (e_count_disk != n || e_count != n ||
                e_cd_size != cd_end - cd_off || e_cd_off != cd_off)
                goto bad_cd;
        }
        if (eocd + 22 + uk_apex_le16(img + eocd + 20) != img_n)
            goto bad_cd;
    }
    /* phase33: payload 在场须 4K 对齐; 缺失走 rc4 missing。 */
    if (have_payload && !*payload_aligned) {
        printf("apex payload_alignment=FAIL data_offset=%zu "
               "required=4096\n", payload_data_off);
        return 2;
    }
    uk_apex_eocd_off_g = eocd; /* phase37 */
    uk_apex_sb_v3_g = sb_v3; uk_apex_sb_v31_g = sb_v31;
    uk_apex_zip64_g = is_zip64;
    printf("apex_zip entries=%d central_directory=ok "
           "payload_aligned4096=%d zip64=%d signing_block=%s "
           "sig_v2=%d sig_v3=%d sig_v3_1=%d sig_v3_2=%d "
           "verity_padding=%llu "
           "claim=%s\n", n,
           *payload_aligned, is_zip64,
           sb_present ? "present" : "absent",
           sb_v2, sb_v3, sb_v31, sb_v32,
           (unsigned long long)sb_pad,
           !sb_present ? "none"
           : (verify_mode && (sb_v2 || sb_v3 || sb_v31 || sb_v32))
               ? "container-signature-pending-verify"
               : "container-signature-not-verified");
    return 0;
bad_sb:
    printf("apex zip signing_block=FAIL\n");
    return 2;
bad_zip64:
    printf("apex zip zip64=FAIL\n");
    return 2;
bad_cd:
    printf("apex zip central_directory=FAIL\n");
    return 2;
bad:
    printf("apex zip format=invalid\n");
    return 2;
}
/* phase32: apex_manifest.json 顶层 name/version 真解析。
 * 只认最外层对象键 (嵌套对象/数组内的同名键不算), 重复键
 * 异值非法; name 须点分标识符形, version 须 >=1 整数。
 * 返回 0 OK / 2 非法。 */
typedef struct { char name[256]; uint32_t version; } uk_apex_manifest;
/* JSON 字符串 token: m[i]=='"', 内容解转义写入 out (可为 NULL
 * 只跳过), 返回 token 后下标, 畸形回 0。 */
static size_t uk_apex_json_string(const uint8_t *m, size_t n, size_t i,
                                  char *out, size_t out_cap) {
    size_t o = 0;
    if (i >= n || m[i] != '"') return 0;
    for (i++; i < n; i++) {
        uint8_t c = m[i];
        if (c == '"') {
            if (out) {
                if (o >= out_cap) return 0;
                out[o] = 0;
            }
            return i + 1;
        }
        if (c < 0x20) return 0;
        if (c == '\\') {
            if (++i >= n) return 0;
            switch (m[i]) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                unsigned v = 0; int k;
                if (i + 4 >= n) return 0;
                for (k = 1; k <= 4; k++) {
                    uint8_t h = m[i + k];
                    v <<= 4;
                    if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
                    else return 0;
                }
                i += 4;
                c = v < 0x80 ? (uint8_t)v : (uint8_t)'?';
                break;
            }
            default: return 0;
            }
        }
        if (out) {
            if (o + 1 >= out_cap) return 0;
            out[o++] = (char)c;
        }
    }
    return 0;
}
static int uk_apex_name_ok(const char *s) {
    size_t i, n = strlen(s);
    if (n == 0 || s[0] == '.' || s[n - 1] == '.') return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.'))
            return 0;
        if (c == '.' && s[i + 1] == '.') return 0;
    }
    return 1;
}
static int uk_apex_manifest_parse(const uint8_t *m, size_t n,
                                  uk_apex_manifest *out) {
    size_t i = 0;
    int depth = 0, have_name = 0, have_version = 0;
    memset(out, 0, sizeof(*out));
    while (i < n && (m[i] == ' ' || m[i] == '\t' ||
                     m[i] == '\r' || m[i] == '\n')) i++;
    if (i >= n || m[i] != '{') return 2;
    for (; i < n; i++) {
        uint8_t c = m[i];
        if (c == '"') {
            char key[64];
            size_t j = uk_apex_json_string(m, n, i, key, sizeof(key));
            size_t k;
            if (!j) return 2;
            k = j;
            while (k < n && (m[k] == ' ' || m[k] == '\t' ||
                             m[k] == '\r' || m[k] == '\n')) k++;
            if (depth == 1 && k < n && m[k] == ':') {
                int is_name = strcmp(key, "name") == 0;
                int is_version = strcmp(key, "version") == 0;
                k++;
                while (k < n && (m[k] == ' ' || m[k] == '\t' ||
                                 m[k] == '\r' || m[k] == '\n')) k++;
                if (is_name) {
                    char val[256];
                    size_t e = uk_apex_json_string(m, n, k, val,
                                                   sizeof(val));
                    if (!e) return 2;
                    if (have_name && strcmp(out->name, val) != 0)
                        return 2;
                    strcpy(out->name, val);
                    have_name = 1;
                    i = e - 1;
                    continue;
                }
                if (is_version) {
                    uint64_t v = 0;
                    if (k >= n || m[k] < '0' || m[k] > '9') return 2;
                    while (k < n && m[k] >= '0' && m[k] <= '9') {
                        v = v * 10 + (uint64_t)(m[k] - '0');
                        if (v > 0xffffffffULL) return 2;
                        k++;
                    }
                    if (k < n && (m[k] == '.' || m[k] == 'e' ||
                                  m[k] == 'E'))
                        return 2;
                    if (have_version && out->version != (uint32_t)v)
                        return 2;
                    out->version = (uint32_t)v;
                    have_version = 1;
                    i = k - 1;
                    continue;
                }
            }
            i = j - 1;
            continue;
        }
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') {
            if (--depth == 0) break;
            if (depth < 0) return 2;
        }
    }
    if (depth != 0 || !have_name || !have_version) return 2;
    if (!uk_apex_name_ok(out->name) || out->version < 1) return 2;
    return 0;
}
/* 文本 AndroidManifest.xml 属性提取: attr 前须空白或 ':' 前缀
 * (android:versionCode), 值须引号包裹。1 找到 / 0 缺失 /
 * -1 畸形。 */
static int uk_apex_text_attr(const uint8_t *x, size_t n,
                             const char *attr, char *out,
                             size_t out_cap) {
    size_t an = strlen(attr), i;
    for (i = 0; i + an <= n; i++) {
        size_t j, o = 0;
        uint8_t q;
        if (memcmp(x + i, attr, an) != 0) continue;
        if (i == 0 || !(x[i - 1] == ' ' || x[i - 1] == '\t' ||
                        x[i - 1] == '\r' || x[i - 1] == '\n' ||
                        x[i - 1] == ':'))
            continue;
        j = i + an;
        while (j < n && (x[j] == ' ' || x[j] == '\t')) j++;
        if (j >= n || x[j] != '=') continue;
        j++;
        while (j < n && (x[j] == ' ' || x[j] == '\t')) j++;
        if (j >= n || (x[j] != '"' && x[j] != '\'')) return -1;
        q = x[j++];
        while (j < n && x[j] != q) {
            if (o + 1 >= out_cap) return -1;
            out[o++] = (char)x[j++];
        }
        if (j >= n) return -1;
        out[o] = 0;
        return 1;
    }
    return 0;
}
static int uk_apex_parse_u32(const char *s, uint32_t *out) {
    uint64_t v = 0;
    if (!*s) return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return 0;
        v = v * 10 + (uint64_t)(*s - '0');
        if (v > 0xffffffffULL) return 0;
    }
    *out = (uint32_t)v;
    return 1;
}
/* 二进制 AXML string pool 取串 (UTF-8/UTF-16), 非 ASCII 记
 * '?' (package/属性名本为 ASCII, 不一致自然判 FAIL)。
 * 返回 1 OK / 0 畸形。 */
typedef struct {
    const uint8_t *chunk; size_t chunk_n;
    uint32_t count, flags, strings_start;
} uk_apex_pool;
static int uk_apex_pool_string(const uk_apex_pool *p, uint32_t idx,
                               char *out, size_t out_cap) {
    uint32_t off;
    const uint8_t *s, *end;
    size_t o = 0;
    if (idx >= p->count) return 0;
    if (28 + (size_t)idx * 4 + 4 > p->chunk_n) return 0;
    off = uk_apex_le32(p->chunk + 28 + (size_t)idx * 4);
    if (p->strings_start + off >= p->chunk_n) return 0;
    s = p->chunk + p->strings_start + off;
    end = p->chunk + p->chunk_n;
    if (p->flags & 0x100) { /* UTF-8: u16len u8len bytes NUL */
        uint32_t blen;
        int k;
        for (k = 0; k < 2; k++) {
            if (s >= end) return 0;
            if (*s & 0x80) s += 2; else s += 1;
            if (s > end) return 0;
        }
        /* 回退取第二段长度 (字节数) */
        s = p->chunk + p->strings_start + off;
        if (*s & 0x80) s += 2; else s += 1;
        if (s >= end) return 0;
        blen = *s & 0x7f;
        if (*s & 0x80) {
            if (s + 1 >= end) return 0;
            blen = ((uint32_t)(*s & 0x7f) << 8) | s[1];
            s += 2;
        } else s += 1;
        if ((uint64_t)(end - s) < (uint64_t)blen + 1) return 0;
        if (blen + 1 > out_cap) return 0;
        memcpy(out, s, blen);
        out[blen] = 0;
        return 1;
    }
    /* UTF-16: u16len (高位续一 u16) chars NUL */
    {
        uint32_t len;
        if (end - s < 2) return 0;
        len = uk_apex_le16(s); s += 2;
        if (len & 0x8000) {
            if (end - s < 2) return 0;
            len = ((len & 0x7fff) << 16) | uk_apex_le16(s);
            s += 2;
        }
        if ((uint64_t)(end - s) < ((uint64_t)len + 1) * 2) return 0;
        if (len + 1 > out_cap) return 0;
        for (o = 0; o < len; o++) {
            uint16_t ch = uk_apex_le16(s + o * 2);
            out[o] = ch < 0x80 ? (char)ch : '?';
        }
        out[len] = 0;
        return 1;
    }
}
/* AndroidManifest.xml 与 apex_manifest 交叉。form 回
 * "text"/"axml"。返回 0 一致 / 2 畸形或缺失 / 3 不一致。 */
static int uk_apex_manifest_cross(const uint8_t *x, size_t n,
                                  const uk_apex_manifest *mf,
                                  const char **form) {
    char pkg[256], ver_s[32];
    uint32_t ver = 0;
    int have_pkg = 0, have_ver = 0;
    if (n >= 8 && uk_apex_le16(x) == 0x0003 &&
        uk_apex_le16(x + 2) == 8) {
        uk_apex_pool pool;
        size_t off = 8;
        int have_pool = 0, seen_root = 0;
        *form = "axml";
        if (uk_apex_le32(x + 4) != n) return 2;
        memset(&pool, 0, sizeof(pool));
        while (off + 8 <= n) {
            uint16_t type = uk_apex_le16(x + off);
            uint16_t hdr = uk_apex_le16(x + off + 2);
            uint32_t size = uk_apex_le32(x + off + 4);
            if (hdr < 8 || size < hdr || off + size > n) return 2;
            if (type == 0x0001) { /* string pool */
                if (hdr < 28 || size < 28) return 2;
                pool.chunk = x + off;
                pool.chunk_n = size;
                pool.count = uk_apex_le32(x + off + 8);
                pool.flags = uk_apex_le32(x + off + 16);
                pool.strings_start = uk_apex_le32(x + off + 20);
                if (pool.strings_start > size) return 2;
                have_pool = 1;
            } else if (type == 0x0102) { /* start element */
                char el[64];
                uint32_t name_idx, attr_start, attr_size, attr_count, a;
                if (!have_pool || hdr < 16 || size < 36) return 2;
                name_idx = uk_apex_le32(x + off + 20);
                attr_start = uk_apex_le16(x + off + 24);
                attr_size = uk_apex_le16(x + off + 26);
                attr_count = uk_apex_le16(x + off + 28);
                if (!uk_apex_pool_string(&pool, name_idx, el,
                                         sizeof(el)))
                    return 2;
                if (!seen_root) {
                    if (strcmp(el, "manifest") != 0) return 2;
                    seen_root = 1;
                    if (attr_size < 20) return 2;
                    for (a = 0; a < attr_count; a++) {
                        size_t ao = off + 16 + attr_start +
                                    (size_t)a * attr_size;
                        char an[64];
                        uint32_t raw, dtype, data;
                        if (ao + 20 > off + size) return 2;
                        if (!uk_apex_pool_string(
                                &pool, uk_apex_le32(x + ao + 4), an,
                                sizeof(an)))
                            return 2;
                        raw = uk_apex_le32(x + ao + 8);
                        dtype = x[ao + 15];
                        data = uk_apex_le32(x + ao + 16);
                        if (strcmp(an, "package") == 0) {
                            uint32_t idx = raw != 0xffffffffu ? raw
                                           : (dtype == 0x03 ? data
                                              : 0xffffffffu);
                            if (idx == 0xffffffffu ||
                                !uk_apex_pool_string(&pool, idx, pkg,
                                                     sizeof(pkg)))
                                return 2;
                            have_pkg = 1;
                        } else if (strcmp(an, "versionCode") == 0) {
                            if (dtype == 0x10 || dtype == 0x11) {
                                ver = data;
                            } else if (raw != 0xffffffffu) {
                                if (!uk_apex_pool_string(
                                        &pool, raw, ver_s,
                                        sizeof(ver_s)) ||
                                    !uk_apex_parse_u32(ver_s, &ver))
                                    return 2;
                            } else return 2;
                            have_ver = 1;
                        }
                    }
                    break;
                }
            }
            off += size;
        }
        if (!seen_root || !have_pkg || !have_ver) return 2;
    } else {
        int r;
        *form = "text";
        r = uk_apex_text_attr(x, n, "package", pkg, sizeof(pkg));
        if (r <= 0) return 2;
        have_pkg = 1;
        r = uk_apex_text_attr(x, n, "versionCode", ver_s,
                              sizeof(ver_s));
        if (r <= 0 || !uk_apex_parse_u32(ver_s, &ver)) return 2;
        have_ver = 1;
    }
    if (!have_pkg || !have_ver) return 2;
    if (strcmp(pkg, mf->name) != 0 || ver != mf->version) {
        printf("apex manifest_cross=FAIL package=%s versionCode=%u "
               "manifest_name=%s manifest_version=%u\n",
               pkg, ver, mf->name, mf->version);
        return 3;
    }
    return 0;
}

/* phase29: payload 内容对拍。遍历 vbmeta 描述符, hash/hashtree
 * 对 payload 镜像字节重算; property/kernel_cmdline 跳过;
 * chain/未知描述符覆盖内容未校验 -> 3; 无内容描述符 -> 3。
 * 返回 0 OK / 2 格式非法 / 3 内容不一致或未覆盖。 */
static int uk_apex_verify_payload(const uk_avb_vbmeta *v,
                                  const uint8_t *data, size_t data_n,
                                  int *checked) {
    uint64_t off = uk_avb_be64(v->hdr + 96);
    uint64_t size = uk_avb_be64(v->hdr + 104);
    const uint8_t *p, *end;
    *checked = 0;
    if (!uk_avb_range_ok(off, size, v->aux_n)) return 2;
    p = v->aux + off; end = p + size;
    while (p < end) {
        uint64_t tag, following;
        const uint8_t *body, *next;
        if ((uint64_t)(end - p) < 16) return 2;
        tag = uk_avb_be64(p); following = uk_avb_be64(p + 8);
        body = p + 16;
        if (following > (uint64_t)(end - body)) return 2;
        next = body + following;
        if (tag == 0 || tag == 3) { p = next; continue; }
        if (tag != 1 && tag != 2) {
            printf("apex payload_descriptor tag=%llu unsupported\n",
                   (unsigned long long)tag);
            return 3;
        }
        {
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
            /* phase32: 内容描述符须命名 apex_payload, 异名描述符
             * 覆盖的不是本 payload 分区, 不冒充已验。 */
            if (name_len != 12 ||
                memcmp(name, "apex_payload", 12) != 0) {
                printf("apex payload_content=FAIL "
                       "descriptor_name=%.*s\n",
                       (int)(name_len > 64 ? 64 : name_len), name);
                return 3;
            }
            if (is_tree) {
                int tr = uk_avb_verify_hashtree(
                    data, data_n, uk_avb_be32(body), image_size,
                    uk_avb_be64(body + 12), uk_avb_be64(body + 20),
                    uk_avb_be32(body + 28), uk_avb_be32(body + 32),
                    algo, salt, salt_len, digest, digest_len);
                int fr = uk_avb_verify_fec(
                    data, data_n, uk_avb_be32(body + 36),
                    uk_avb_be64(body + 40), uk_avb_be64(body + 48),
                    uk_avb_be32(body + 28), uk_avb_be32(body + 32),
                    uk_avb_be64(body + 12) + uk_avb_be64(body + 20));
                if (tr == 4 || fr == 4) {
                    /* phase31: 清零树/FEC 待运行时重算, 与分区面
                     * 同口径 claim=not-verified rc4, 不冒充 FAIL
                     * 也不冒充 verified。 */
                    printf("apex payload_content="
                           "zeroed-recalc-needed claim=not-verified "
                           "hashtree_rc=%d fec_rc=%d\n", tr, fr);
                    return 4;
                }
                if (tr != 0 || (fr != 0 && fr != 1)) {
                    printf("apex payload_content=FAIL hashtree_rc=%d "
                           "fec_rc=%d\n", tr, fr);
                    return 3;
                }
            } else {
                uint8_t got[64]; int hlen;
                if (image_size > data_n) return 3;
                if (!strcmp(algo, "sha1")) hlen = 20;
                else if (!strcmp(algo, "sha256")) hlen = 32;
                else if (!strcmp(algo, "sha512")) hlen = 64;
                else return 2;
                if ((int)digest_len != hlen) return 2;
                if (hlen == 20) {
                    uk_avb_sha1_ctx c; uk_avb_sha1_init(&c);
                    uk_avb_sha1_update(&c, salt, salt_len);
                    uk_avb_sha1_update(&c, data, (size_t)image_size);
                    uk_avb_sha1_final(&c, got);
                } else if (hlen == 32) {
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
                if (memcmp(got, digest, (size_t)hlen) != 0) {
                    printf("apex payload_content=FAIL digest_mismatch\n");
                    return 3;
                }
            }
            (*checked)++;
        }
        p = next;
    }
    if (!*checked) {
        printf("apex payload_content=FAIL no_content_descriptor\n");
        return 3;
    }
    return 0;
}

/* phase37: 容器签名 v2 真验 (clean-room 按公开 APK Signature
 * Scheme v2 格式事实, 笔记 research/avb-signing/
 * apex-v2-verify-notes-phase37.md)。长度前缀均为 u32le。 */
typedef struct { int hlen; uk_sha256_ctx c256; uk_sha512_ctx c512; }
    uk_apex_hash;
static void uk_apex_hash_init(uk_apex_hash *h, int hlen) {
    h->hlen = hlen;
    if (hlen == 32) uk_sha256_init(&h->c256);
    else uk_sha512_init(&h->c512);
}
static void uk_apex_hash_update(uk_apex_hash *h, const uint8_t *d,
                                size_t n) {
    if (h->hlen == 32) uk_sha256_update(&h->c256, d, n);
    else uk_sha512_update(&h->c512, d, n);
}
static void uk_apex_hash_final(uk_apex_hash *h, uint8_t *out) {
    if (h->hlen == 32) uk_sha256_final(&h->c256, out);
    else uk_sha512_final(&h->c512, out);
}
/* 内容摘要: 三段 (条目区/central directory/EOCD 且 CD 偏移
 * 改指签名块起始) 各自 1MiB 分块, 块摘要
 * H(0xa5||u32le 块长||块), 顶层 H(0x5a||u32le 块数||块摘要*)。
 * 0 ok / -1 分配失败。 */
static int uk_apex_v2_content_digest(const uint8_t *img, size_t img_n,
                                     int hlen, uint8_t *out) {
    const uint8_t *sec[3]; size_t sec_n[3];
    uint8_t *eocd_copy;
    uk_apex_hash top;
    uint32_t chunks = 0;
    int s;
    sec[0] = img; sec_n[0] = uk_apex_sb_off_g;
    sec[1] = img + uk_apex_cd_off_g;
    sec_n[1] = uk_apex_eocd_off_g - uk_apex_cd_off_g;
    sec_n[2] = img_n - uk_apex_eocd_off_g;
    eocd_copy = malloc(sec_n[2] ? sec_n[2] : 1);
    if (!eocd_copy) return -1;
    memcpy(eocd_copy, img + uk_apex_eocd_off_g, sec_n[2]);
    if (sec_n[2] >= 20) { /* CD 偏移改指签名块 */
        uint32_t v = (uint32_t)uk_apex_sb_off_g;
        eocd_copy[16] = (uint8_t)v; eocd_copy[17] = (uint8_t)(v >> 8);
        eocd_copy[18] = (uint8_t)(v >> 16);
        eocd_copy[19] = (uint8_t)(v >> 24);
    }
    sec[2] = eocd_copy;
    for (s = 0; s < 3; s++)
        chunks += (uint32_t)((sec_n[s] + 1048575) / 1048576);
    uk_apex_hash_init(&top, hlen);
    { uint8_t pre[5]; pre[0] = 0x5a;
      pre[1] = (uint8_t)chunks; pre[2] = (uint8_t)(chunks >> 8);
      pre[3] = (uint8_t)(chunks >> 16);
      pre[4] = (uint8_t)(chunks >> 24);
      uk_apex_hash_update(&top, pre, 5); }
    for (s = 0; s < 3; s++) {
        size_t done = 0;
        while (done < sec_n[s]) {
            size_t clen = sec_n[s] - done;
            uk_apex_hash ch; uint8_t pre[5], dig[64];
            if (clen > 1048576) clen = 1048576;
            uk_apex_hash_init(&ch, hlen);
            pre[0] = 0xa5;
            pre[1] = (uint8_t)clen; pre[2] = (uint8_t)(clen >> 8);
            pre[3] = (uint8_t)(clen >> 16);
            pre[4] = (uint8_t)(clen >> 24);
            uk_apex_hash_update(&ch, pre, 5);
            uk_apex_hash_update(&ch, sec[s] + done, clen);
            uk_apex_hash_final(&ch, dig);
            uk_apex_hash_update(&top, dig, (size_t)hlen);
            done += clen;
        }
    }
    uk_apex_hash_final(&top, out);
    free(eocd_copy);
    return 0;
}
/* 长度前缀字段: *pp 处 u32le 长 + 内容, 成功推进 *pp。 */
static int uk_apex_lp(const uint8_t **pp, const uint8_t *end,
                      const uint8_t **val, size_t *val_n) {
    uint32_t n;
    if ((size_t)(end - *pp) < 4) return -1;
    n = uk_apex_le32(*pp);
    if ((uint64_t)n > (uint64_t)(end - *pp - 4)) return -1;
    *val = *pp + 4; *val_n = n;
    *pp += 4 + n;
    return 0;
}
static int uk_apex_v2_algo_hlen(uint32_t algo) {
    switch (algo) {
    case 0x0101: case 0x0103: case 0x0201: case 0x0301: return 32;
    case 0x0102: case 0x0104: case 0x0202: return 64;
    default: return 0;
    }
}
/* RSA PSS 验 (MGF1 同哈希, salt 长 = 摘要长, v2 规范口径)。 */
static int uk_apex_pss_verify(const uk_x509_rsa *cert,
                              const uint8_t *digest, int hlen,
                              const uint8_t *sig, size_t sig_n) {
    uint8_t em[1024], db[1024], mgf[1024];
    size_t k = cert->mod_n, db_n, i;
    int mod_bits = 0, top_bits;
    const uint8_t *mod = cert->mod;
    size_t mod_n = cert->mod_n;
    while (mod_n && !mod[0]) { mod++; mod_n--; }
    if (!mod_n || k > sizeof(em)) return -1;
    mod_bits = (int)(mod_n - 1) * 8;
    { uint8_t b = mod[0]; while (b) { mod_bits++; b >>= 1; } }
    if (uk_rsa_pub_exp(sig, sig_n, cert, em)) return -1;
    if (k < (size_t)hlen * 2 + 2 || em[k - 1] != 0xbc) return -1;
    db_n = k - (size_t)hlen - 1;
    memcpy(db, em, db_n);
    top_bits = (int)(8 * k) - (mod_bits - 1);
    if (top_bits < 0 || top_bits > 7) return -1;
    if (top_bits && (db[0] >> (8 - top_bits))) return -1;
    { size_t done = 0; uint32_t ctr = 0;
      while (done < db_n) {
          uk_apex_hash h; uint8_t cb[4], dig[64]; size_t take;
          uk_apex_hash_init(&h, hlen);
          uk_apex_hash_update(&h, em + db_n, (size_t)hlen);
          cb[0] = (uint8_t)(ctr >> 24); cb[1] = (uint8_t)(ctr >> 16);
          cb[2] = (uint8_t)(ctr >> 8); cb[3] = (uint8_t)ctr;
          uk_apex_hash_update(&h, cb, 4);
          uk_apex_hash_final(&h, dig);
          take = db_n - done < (size_t)hlen ? db_n - done
                                            : (size_t)hlen;
          memcpy(mgf + done, dig, take);
          done += take; ctr++;
      } }
    for (i = 0; i < db_n; i++) db[i] ^= mgf[i];
    if (top_bits) db[0] &= (uint8_t)(0xff >> top_bits);
    /* DB = PS(0*) || 0x01 || salt(hlen) */
    for (i = 0; i + (size_t)hlen + 1 < db_n; i++)
        if (db[i]) return -1;
    if (db[db_n - (size_t)hlen - 1] != 0x01) return -1;
    { uk_apex_hash h; uint8_t zeros[8] = {0}, dig[64];
      uk_apex_hash_init(&h, hlen);
      uk_apex_hash_update(&h, zeros, 8);
      uk_apex_hash_update(&h, digest, (size_t)hlen);
      uk_apex_hash_update(&h, db + db_n - (size_t)hlen,
                          (size_t)hlen);
      uk_apex_hash_final(&h, dig);
      return memcmp(dig, em + db_n, (size_t)hlen) ? -1 : 0; }
}
/* 证书 SPKI TLV 提取 (与 v2 public-key 字段逐字节对拍)。 */
static int uk_apex_cert_spki(const uint8_t *d, size_t n,
                             const uint8_t **spki, size_t *spki_n) {
    const uint8_t *p = d, *end = d + n, *q, *qe;
    uk_avb_der cert, tbs, x;
    int i;
    if (uk_avb_der_read(&p, end, &cert) || cert.tag != 0x30 ||
        p != end) return -1;
    p = cert.val; end = cert.val + cert.val_n;
    if (uk_avb_der_read(&p, end, &tbs) || tbs.tag != 0x30) return -1;
    q = tbs.val; qe = tbs.val + tbs.val_n;
    if (uk_avb_der_read(&q, qe, &x)) return -1;
    if (x.tag == 0xa0 && uk_avb_der_read(&q, qe, &x)) return -1;
    /* serial 已读, 再跳 sig-alg/issuer/validity/subject */
    for (i = 0; i < 4; i++)
        if (uk_avb_der_read(&q, qe, &x)) return -1;
    if (uk_avb_der_read(&q, qe, &x) || x.tag != 0x30) return -1;
    *spki = x.tlv; *spki_n = x.tlv_n;
    return 0;
}
/* phase38: SPKI DER 单独解析 (lineage 节点密钥面, RSA/EC)。
 * 0 ok / -1 畸形或不支持。 */
static int uk_apex_spki_parse(const uint8_t *d, size_t n,
                              uk_x509_rsa *c) {
    const uint8_t *p = d, *end = d + n, *s, *se;
    uk_avb_der spki, alg, oid, bits;
    int is_ec = 0;
    memset(c, 0, sizeof(*c));
    c->ca = -1; c->path_len = -1;
    if (uk_avb_der_read(&p, end, &spki) || spki.tag != 0x30 ||
        p != end) return -1;
    s = spki.val; se = spki.val + spki.val_n;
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
          else return -1;
      } else if (!uk_avb_der_oid_eq(&oid, UK_OID_RSA,
                                    sizeof(UK_OID_RSA)))
          return -1; }
    if (uk_avb_der_read(&s, se, &bits) || bits.tag != 0x03 ||
        !bits.val_n || bits.val[0] != 0 || s != se) return -1;
    c->spki_key = bits.val + 1; c->spki_key_n = bits.val_n - 1;
    if (is_ec) {
        size_t coord = c->key_kind == 1 ? 32
                     : c->key_kind == 2 ? 48 : 66;
        if (bits.val_n != 2 + 2 * coord || bits.val[1] != 0x04)
            return -1;
        c->qx = bits.val + 2; c->qy = bits.val + 2 + coord;
    } else {
        uk_avb_der key, mod, exp;
        s = bits.val + 1; se = bits.val + bits.val_n;
        if (uk_avb_der_read(&s, se, &key) || key.tag != 0x30 ||
            s != se) return -1;
        s = key.val; se = key.val + key.val_n;
        if (uk_avb_der_read(&s, se, &mod) || mod.tag != 0x02)
            return -1;
        if (uk_avb_der_read(&s, se, &exp) || exp.tag != 0x02 ||
            s != se) return -1;
        c->mod = mod.val; c->mod_n = mod.val_n;
        while (c->mod_n > 1 && c->mod[0] == 0) {
            c->mod++; c->mod_n--;
        }
        c->exp = exp.val; c->exp_n = exp.val_n;
        while (c->exp_n > 1 && c->exp[0] == 0) {
            c->exp++; c->exp_n--;
        }
    }
    return 0;
}
/* phase38: 按 v2/v3 算法 ID 对 data 验签 (algo 已知口径)。
 * 0 ok / -1 不符或密钥种类不配。 */
static int uk_apex_algo_sig_verify(const uk_x509_rsa *cert,
                                   uint32_t algo,
                                   const uint8_t *data, size_t data_n,
                                   const uint8_t *sig, size_t sig_n) {
    int hlen = uk_apex_v2_algo_hlen(algo);
    uint8_t digest[64];
    if (!hlen) return -1;
    uk_avb_hash_buf(hlen, data, data_n, digest);
    if (algo == 0x0101 || algo == 0x0102) { /* RSA PSS */
        if (cert->key_kind == 0)
            return uk_apex_pss_verify(cert, digest, hlen, sig, sig_n);
    } else if (algo == 0x0103 || algo == 0x0104) {
        if (cert->key_kind == 0) {
            uint8_t em[1024];
            return cert->mod_n <= sizeof(em) &&
                   !uk_rsa_pub_exp(sig, sig_n, cert, em) &&
                   !uk_avb_em_check(em, cert->mod_n, digest, hlen)
                       ? 0 : -1;
        }
    } else if (algo == 0x0201 || algo == 0x0202) {
        int want_kind = algo == 0x0201 ? 1 : 3;
        if (cert->key_kind == want_kind)
            return uk_avb_ecdsa_verify(cert->key_kind, cert->qx,
                                       cert->qy, digest, hlen,
                                       sig, sig_n);
    }
    return -1;
}
/* phase42: ML-DSA 本验/SPKI 面前向声明 (实现见 phase41 段)。 */
static int uk_mldsa_verify(int variant, const uint8_t *pk,
                           const uint8_t *sig, size_t sig_n,
                           const uint8_t *msg, size_t msg_n);
static int uk_apex_mldsa_spki_variant(const uint8_t *d, size_t n);
static const uint8_t *uk_apex_mldsa_spki_raw(const uint8_t *d,
                                             size_t n);
/* phase38: proof-of-rotation lineage 链验。节点序列 (旧到新):
 * lp 节点 = lp signed-data(lp SPKI + u32 flags) + lp signatures
 * (lp 条目 = u32 algo + lp 签名); 首节点自签, 后续由前一节点
 * 密钥签本节点 signed-data; 末节点 SPKI 须等于 signer
 * public-key; flags 只收已知 capability 位 (0x1f)。
 * phase42: 节点密钥可为古典 (RSA/EC) 或 ML-DSA-65/87,
 * 签名 algo 须与签发节点密钥种类相配 (ML-DSA 为 0x0501,
 * 签名长按变体执法并走 FIPS 204 本验), 混合轮换同链。
 * phase45: capability flags 逐位语义——flags 为该节点
 * 证书轮换后保留能力 (installed-data/shared-uid/
 * permission/rollback/auth); 越旧保留越少, 逐节点须
 * 单调不减 (旧节点位集为新节点子集), 末节点为现行
 * signer 须全权 0x1f; 成功回报逐节点 flags 与最旧节点
 * 保留能力名。返回 0 OK / 2 畸形 / 3 不符。 */
static int uk_apex_lineage_verify(const uint8_t *val, size_t val_n,
                                  const uint8_t *pubkey,
                                  size_t pubkey_n, int *nodes_out) {
    const uint8_t *p = val, *end = val + val_n;
    const uint8_t *last_spki = NULL;
    size_t last_spki_n = 0;
    const uint8_t *first_spki51 = NULL; /* phase51 */
    size_t first_spki51_n = 0;
    uk_x509_rsa prev_key;
    int nodes = 0, have_prev = 0;
    uint32_t prev_flags45 = 0, first_flags45 = 0, last_flags45 = 0;
    uint32_t all_flags45[16]; /* phase45 */
    const uint8_t *all_spki57[16]; /* phase57 节点链捕获 */
    size_t all_spki57_n[16]; /* phase57 */
    int prev_variant = 0; /* phase42: 0 古典 / 65 / 87 */
    const uint8_t *prev_raw = NULL;
    while (p < end) {
        const uint8_t *node, *np, *nend, *nsd, *nsigs, *spki;
        size_t node_n, nsd_n, nsigs_n, spki_n;
        const uint8_t *q, *qe;
        uint32_t flags, seen_algos[8];
        int n_s = 0;
        uk_x509_rsa node_key;
        int node_variant = 0; /* phase42 */
        const uint8_t *node_raw = NULL;
        if (++nodes > 16) goto malformed;
        if (uk_apex_lp(&p, end, &node, &node_n)) goto malformed;
        np = node; nend = node + node_n;
        if (uk_apex_lp(&np, nend, &nsd, &nsd_n) ||
            uk_apex_lp(&np, nend, &nsigs, &nsigs_n) || np != nend)
            goto malformed;
        q = nsd; qe = nsd + nsd_n;
        if (uk_apex_lp(&q, qe, &spki, &spki_n) || qe - q != 4)
            goto malformed;
        flags = uk_apex_le32(q);
        if (flags & ~0x1fu) {
            printf("apex container_sig=FAIL "
                   "reason=lineage-flags-invalid flags=0x%x\n",
                   flags);
            return 3;
        }
        /* phase45: 保留能力单调收窄——旧节点位集须为
         * 新节点子集, 轮换不得让更旧证书比中间证书
         * 保留更多能力。 */
        if (have_prev && (prev_flags45 & ~flags)) {
            printf("apex container_sig=FAIL "
                   "reason=lineage-capability-not-monotonic "
                   "node=%d prev_flags=0x%x flags=0x%x\n",
                   nodes, prev_flags45, flags);
            return 3;
        }
        if (nodes == 1) {
            first_flags45 = flags;
            first_spki51 = spki; first_spki51_n = spki_n;
        }
        prev_flags45 = last_flags45 = flags;
        all_flags45[nodes - 1] = flags;
        all_spki57[nodes - 1] = spki; /* phase57 */
        all_spki57_n[nodes - 1] = spki_n; /* phase57 */
        /* phase42: ML-DSA SPKI 先识别, 否则古典解析。 */
        node_variant = uk_apex_mldsa_spki_variant(spki, spki_n);
        if (node_variant) {
            node_raw = uk_apex_mldsa_spki_raw(spki, spki_n);
            if (!node_raw) goto malformed;
            memset(&node_key, 0, sizeof(node_key));
        } else if (uk_apex_spki_parse(spki, spki_n, &node_key))
            goto malformed;
        q = nsigs; qe = nsigs + nsigs_n;
        while (q < qe) {
            const uint8_t *sg, *sig; size_t sg_n, sig_n;
            uint32_t algo; int i;
            if (n_s >= 8) goto malformed;
            if (uk_apex_lp(&q, qe, &sg, &sg_n) || sg_n < 4)
                goto malformed;
            algo = uk_apex_le32(sg);
            { const uint8_t *dp = sg + 4;
              if (uk_apex_lp(&dp, sg + sg_n, &sig, &sig_n) ||
                  dp != sg + sg_n || !sig_n) goto malformed; }
            for (i = 0; i < n_s; i++)
                if (seen_algos[i] == algo) goto malformed;
            seen_algos[n_s++] = algo;
            /* phase42: 签发密钥 = 前一节点 (首节点自身);
             * algo 须与其种类相配, 不配按签名不符拒。 */
            { int issuer_variant = have_prev ? prev_variant
                                             : node_variant;
              const uint8_t *issuer_raw = have_prev ? prev_raw
                                                    : node_raw;
              int bad;
              if (issuer_variant) {
                  size_t want_n = issuer_variant == 65
                                ? 3309 : 4627;
                  bad = algo != 0x0501u || sig_n != want_n ||
                        uk_mldsa_verify(issuer_variant,
                                        issuer_raw, sig, sig_n,
                                        nsd, nsd_n);
              } else if (!uk_apex_v2_algo_hlen(algo)) {
                  printf("apex container_sig=FAIL "
                         "reason=unsupported-sig-algo "
                         "algo=0x%x\n", algo);
                  return 3;
              } else
                  bad = uk_apex_algo_sig_verify(
                      have_prev ? &prev_key : &node_key,
                      algo, nsd, nsd_n, sig, sig_n);
              if (bad) {
                  printf("apex container_sig=FAIL "
                         "reason=lineage-signature-mismatch "
                         "algo=0x%x\n", algo);
                  return 3;
              } }
        }
        if (!n_s) goto malformed;
        prev_key = node_key; have_prev = 1;
        prev_variant = node_variant; prev_raw = node_raw;
        last_spki = spki; last_spki_n = spki_n;
    }
    if (!nodes) goto malformed;
    if (last_spki_n != pubkey_n ||
        memcmp(last_spki, pubkey, pubkey_n) != 0) {
        printf("apex container_sig=FAIL "
               "reason=lineage-last-spki-mismatch\n");
        return 3;
    }
    /* phase45: 末节点即现行 signer, 保留能力须全权;
     * 收窄的末节点与 signer 身份自相矛盾。 */
    if (last_flags45 != 0x1fu) {
        printf("apex container_sig=FAIL "
               "reason=lineage-last-capabilities-narrowed "
               "flags=0x%x\n", last_flags45);
        return 3;
    }
    { int i; /* phase45: 逐节点 flags + 最旧保留能力名 */
      static const char *cap_names45[5] = {
          "installed-data", "shared-uid", "permission",
          "rollback", "auth" };
      printf("apex lineage_capabilities nodes=%d flags=",
             nodes);
      for (i = 0; i < nodes; i++)
          printf("%s0x%02x", i ? "," : "", all_flags45[i]);
      printf(" oldest_retained=");
      if (!first_flags45) printf("none");
      for (i = 0; i < 5; i++)
          if (first_flags45 & (1u << i))
              printf("%s%s",
                     (first_flags45 & ((1u << i) - 1u))
                         ? "+" : "", cap_names45[i]);
      printf("\n"); }
    /* phase51: 验过才捕获供 rollback-store 交叉 (首条胜) */
    uk_avb_rb_capture_lineage(first_spki51, first_spki51_n,
                              first_flags45, pubkey, pubkey_n,
                              all_spki57, all_spki57_n,
                              nodes); /* phase57 */
    *nodes_out = nodes;
    return 0;
malformed:
    printf("apex container_sig=FAIL reason=malformed-lineage\n");
    return 2;
}
/* phase46: 容器 CRL 吊销执法 (opt-in)。path/path_n 为
 * 链上非锚证书池下标 (锚豁免覆盖); 复用 phase14
 * uk_crl_check 全核 (issuer/验签/cRLSign/AKID/时效/
 * 覆盖/吊销)。返回 0 OK / 3 不符 / 4 CRL 不可用。 */
static int uk_apex_container_crl_check(const uk_x509_rsa *leaf,
                                       const uk_x509_rsa *pool,
                                       int pool_n,
                                       const int *path, int path_n,
                                       int64_t now) {
    uk_crl *crls;
    uint8_t *cbuf;
    int crl_n = 0, revoked = 0;
    const char *cfail = NULL;
    if (!uk_apex_ccrl_path) return 0;
    crls = (uk_crl *)calloc(UK_CRL_MAX, sizeof(uk_crl));
    if (!crls) return 4;
    cbuf = uk_crl_load(uk_apex_ccrl_path, crls, &crl_n, &cfail);
    if (!cbuf) {
        printf("apex container_sig=FAIL reason=%s "
               "claim=not-trusted\n",
               cfail && strstr(cfail, "unsupported")
                   ? "container-crl-unsupported"
                   : "container-crl-unusable");
        free(crls);
        return 4;
    }
    if (uk_crl_check(crls, crl_n, leaf, pool, pool_n, path,
                     path_n, now, NULL, 0, &cfail,
                     &revoked) != 0) {
        printf("apex container_sig=FAIL reason=container-%s "
               "claim=not-trusted\n",
               cfail ? cfail : "cert-crl-unusable");
        free(cbuf); free(crls);
        return 3;
    }
    printf("apex container_crl=verified "
           "container_crl_count=%d "
           "container_crl_revoked_entries=%d\n",
           crl_n, revoked);
    free(cbuf); free(crls);
    return 0;
}
/* phase47: 容器 OCSP 吊销执法 (opt-in)。path/path_n 为
 * 链上非锚证书池下标 (锚豁免覆盖); phase49 signer_path/
 * signer_path_n 为请求签名者锚集 (含终止锚与锚束其余
 * 配置锚, 与覆盖分离); 复用 phase16
 * uk_ocsp_check 全核 (签名者授权/CertID/时效/覆盖/状态)。
 * 同给 container-crl 时载 CRL 供委托响应者吊销覆盖
 * (phase22 面; CRL 本体执法仍由 phase46 面单独判)。
 * 返回 0 OK / 3 不符 / 4 OCSP 不可用。 */
static int uk_apex_container_ocsp_check(const uk_x509_rsa *leaf,
                                        const uk_x509_rsa *pool,
                                        int pool_n,
                                        const int *path, int path_n,
                                        const int *signer_path,
                                        int signer_path_n,
                                        int64_t now) { /*49*/
    uk_ocsp_resp *resps;
    uk_crl *crls = NULL;
    uk_ocsp_request *reqs = NULL; /* phase48 */
    uint8_t *obuf, *cbuf = NULL, *qbuf = NULL;
    int resp_n = 0, crl_n = 0, singles = 0, resp_rev = 0;
    int req_n = 0, certids = 0, signed_reqs = 0, qi;
    const char *ofail = NULL;
    if (!uk_apex_cocsp_path) return 0;
    resps = (uk_ocsp_resp *)calloc(UK_OCSP_MAX,
                                   sizeof(uk_ocsp_resp));
    if (!resps) return 4;
    /* phase48: 请求包先装载 (nonce/CertID/签名请求面),
     * 不可用 rc4 不进响应判。 */
    if (uk_apex_cocsp_req_path) {
        reqs = (uk_ocsp_request *)calloc(
            UK_OCSP_MAX, sizeof(uk_ocsp_request));
        if (!reqs) { free(resps); return 4; }
        qbuf = uk_ocsp_request_load(uk_apex_cocsp_req_path,
                                    reqs, &req_n, &ofail);
        if (!qbuf) {
            printf("apex container_sig=FAIL reason=container-%s "
                   "claim=not-trusted\n",
                   ofail ? ofail
                         : "cert-ocsp-request-unusable");
            free(reqs); free(resps);
            return 4;
        }
    }
    obuf = uk_ocsp_load(uk_apex_cocsp_path, resps, &resp_n,
                        &ofail);
    if (!obuf) {
        printf("apex container_sig=FAIL reason=%s "
               "claim=not-trusted\n",
               ofail && strstr(ofail, "unsupported")
                   ? "container-ocsp-unsupported"
               : ofail && strstr(ofail, "status")
                   ? "container-ocsp-status"
                   : "container-ocsp-unusable");
        free(qbuf); free(reqs); free(resps);
        return 4;
    }
    if (uk_apex_ccrl_path) {
        const char *cfail = NULL;
        crls = (uk_crl *)calloc(UK_CRL_MAX, sizeof(uk_crl));
        if (crls)
            cbuf = uk_crl_load(uk_apex_ccrl_path, crls, &crl_n,
                               &cfail);
        if (!cbuf) { /* phase46 面已先判, 此为防御 */
            printf("apex container_sig=FAIL "
                   "reason=container-crl-unusable "
                   "claim=not-trusted\n");
            free(crls); free(obuf); free(qbuf); free(reqs);
            free(resps);
            return 4;
        }
    }
    if (uk_ocsp_check(resps, resp_n, reqs, req_n, leaf, pool,
                      pool_n, path, path_n, signer_path,
                      signer_path_n, now, /* phase49 */
                      crls, crl_n, &ofail, &singles,
                      &resp_rev) != 0) {
        printf("apex container_sig=FAIL reason=container-%s "
               "claim=not-trusted\n",
               ofail ? ofail : "cert-ocsp-unusable");
        free(cbuf); free(crls); free(obuf); free(qbuf);
        free(reqs); free(resps);
        return 3;
    }
    for (qi = 0; qi < req_n; qi++) {
        certids += reqs[qi].certid_n;
        signed_reqs += reqs[qi].signed_req;
    }
    printf("apex container_ocsp=verified "
           "container_ocsp_count=%d "
           "container_ocsp_singles=%d "
           "container_ocsp_resp_rev=%s\n",
           resp_n, singles,
           resp_rev == 1 ? "verified"
           : resp_rev == 2 ? "nocheck"
           : resp_rev == 3 ? "mixed"
           : resp_rev == 4 ? "ocsp"
           : resp_rev == 5 ? "verified+ocsp" : "absent");
    /* phase48: 请求对拍回报 (无请求不冒充已对拍)。 */
    if (uk_apex_cocsp_req_path)
        printf("apex container_ocsp_nonce=verified "
               "container_ocsp_nonce_count=%d "
               "container_ocsp_certid=verified "
               "container_ocsp_certid_count=%d "
               "container_ocsp_req_sig=%s "
               "container_ocsp_req_sig_count=%d\n",
               req_n, certids,
               signed_reqs ? "verified" : "absent",
               signed_reqs);
    free(cbuf); free(crls); free(obuf); free(qbuf);
    free(reqs); free(resps);
    return 0;
}
/* phase47: 容器吊销双面 (CRL phase46 先行, OCSP phase47
 * 续判; 任一失败即回, 不落 rollback)。 */
static int uk_apex_container_rev_check(const uk_x509_rsa *leaf,
                                       const uk_x509_rsa *pool,
                                       int pool_n,
                                       const int *path, int path_n,
                                       const int *signer_path,
                                       int signer_path_n,
                                       int64_t now) { /*49*/
    int cr = uk_apex_container_crl_check(leaf, pool, pool_n,
                                         path, path_n, now);
    if (cr) return cr;
    return uk_apex_container_ocsp_check(leaf, pool, pool_n,
                                        path, path_n,
                                        signer_path,
                                        signer_path_n, now);
}
/* phase43: 容器 signer 证书链信任锚执法 (opt-in, 无锚
 * 直接放行保平台口径)。leaf 为首证, extras 为 signer
 * 证书序列其余证书。返回 0 OK / 3 不符 / 4 锚不可用。
 * phase46/47: 锚定成功后接 CRL/OCSP 吊销执法 (opt-in)。 */
static int uk_apex_container_chain_check(const uk_x509_rsa *leaf,
                                         uk_x509_rsa *extras,
                                         int n_extras) {
    uk_x509_rsa anchors[UK_CHAIN_MAX_CERTS];
    uk_x509_rsa pool[UK_CHAIN_MAX_CERTS + 15];
    uint8_t *buf;
    int n_anchors = 0, i, depth = 0, path0[UK_CHAIN_MAX_DEPTH];
    const char *fail = NULL;
    int64_t now;
    if (!uk_apex_cta_path) return 0;
    buf = uk_chain_load(uk_apex_cta_path, anchors, &n_anchors);
    if (!buf) {
        printf("apex container_sig=FAIL "
               "reason=container-trust-anchor-unusable "
               "claim=not-trusted\n");
        return 4;
    }
    now = uk_apex_cta_have_time ? uk_apex_cta_time
                                : (int64_t)time(NULL);
    if (now < leaf->not_before || now > leaf->not_after) {
        printf("apex container_sig=FAIL reason=container-chain-%s "
               "claim=not-trusted\n",
               now < leaf->not_before ? "not-yet-valid"
                                      : "expired");
        free(buf);
        return 3;
    }
    if (!uk_x509_eku_allows_code_signing(leaf)) {
        printf("apex container_sig=FAIL "
               "reason=container-chain-eku-mismatch "
               "claim=not-trusted\n");
        free(buf);
        return 3;
    }
    for (i = 0; i < n_extras; i++) pool[i] = extras[i];
    for (i = 0; i < n_anchors; i++)
        pool[n_extras + i] = anchors[i];
    /* leaf 本身即锚集证书 (同主体/签发者/序列号/公钥且
     * 自签验过) 视为已锚定。phase46/47: 此形 leaf 仍须
     * CRL/OCSP 覆盖 (issuer 为自身), 不豁免。 */
    for (i = 0; i < n_anchors; i++) {
        const uk_x509_rsa *a = &anchors[i];
        if (a->subject_n == leaf->subject_n &&
            memcmp(a->subject_tlv, leaf->subject_tlv,
                   a->subject_n) == 0 &&
            a->issuer_n == leaf->issuer_n &&
            memcmp(a->issuer_tlv, leaf->issuer_tlv,
                   a->issuer_n) == 0 &&
            a->serial_n == leaf->serial_n &&
            memcmp(a->serial, leaf->serial, a->serial_n) == 0 &&
            a->spki_key_n == leaf->spki_key_n &&
            memcmp(a->spki_key, leaf->spki_key,
                   a->spki_key_n) == 0 &&
            uk_x509_signed_by(leaf, leaf) == 0) {
            /* phase49: 锚集 = 锚束全部配置锚。 */
            int signer_path[UK_CHAIN_MAX_CERTS], sn = 0, j, cr;
            for (j = 0; j < n_anchors; j++)
                signer_path[sn++] = n_extras + j;
            cr = uk_apex_container_rev_check(
                leaf, pool, n_extras + n_anchors, path0, 0,
                signer_path, sn, now);
            free(buf);
            return cr;
        }
    }
    if (uk_chain_dfs(leaf, leaf, pool, n_extras + n_anchors, 0,
                     path0, 0, now, &fail, &depth, path0, -1,
                     n_extras) != 0) {
        printf("apex container_sig=FAIL reason=container-%s "
               "claim=not-trusted\n",
               fail ? fail + 5 : "chain-anchor-not-reached");
        free(buf);
        return 3;
    }
    /* phase46/47: 路径末证为锚, 豁免覆盖; 其余链证与
     * leaf 须 CRL/OCSP 覆盖。phase49: 签名者锚集 = 已验
     * 路径全程 (含终止锚) + 锚束其余配置锚。 */
    { int signer_path[UK_CHAIN_MAX_DEPTH +
                      UK_CHAIN_MAX_CERTS], sn = 0, j, k, cr;
      for (j = 0; j < depth; j++) signer_path[sn++] = path0[j];
      for (j = 0; j < n_anchors; j++) {
          int idx = n_extras + j, seen = 0;
          for (k = 0; k < depth; k++)
              if (path0[k] == idx) seen = 1;
          if (!seen) signer_path[sn++] = idx;
      }
      cr = uk_apex_container_rev_check(
          leaf, pool, n_extras + n_anchors, path0,
          depth > 0 ? depth - 1 : 0, signer_path, sn, now);
      free(buf);
      return cr; }
}
/* phase47: 锚定/吊销回报面单源 (v2/v3/v3.1 与 v3.2 古典
 * 半同口径, 不冒充未查面)。 */
static const char *uk_apex_chain_field47(void) {
    if (!uk_apex_cta_path) return "";
    if (uk_apex_ccrl_path && uk_apex_cocsp_path &&
        uk_apex_cocsp_req_path) /* phase48 */
        return "container_chain=verified-anchor "
               "container_crl=verified "
               "container_ocsp=verified "
               "container_ocsp_nonce=verified ";
    if (uk_apex_ccrl_path && uk_apex_cocsp_path)
        return "container_chain=verified-anchor "
               "container_crl=verified "
               "container_ocsp=verified ";
    if (uk_apex_ccrl_path)
        return "container_chain=verified-anchor "
               "container_crl=verified ";
    if (uk_apex_cocsp_path && uk_apex_cocsp_req_path)
        return "container_chain=verified-anchor "
               "container_ocsp=verified "
               "container_ocsp_nonce=verified ";
    if (uk_apex_cocsp_path)
        return "container_chain=verified-anchor "
               "container_ocsp=verified ";
    return "container_chain=verified-anchor ";
}
static const char *uk_apex_claim47(void) {
    if (!uk_apex_cta_path)
        return "signer-self-consistent-only";
    if (uk_apex_ccrl_path && uk_apex_cocsp_path &&
        uk_apex_cocsp_req_path) /* phase48 */
        return "signer-chain-anchored+crl-checked+"
               "ocsp-checked+nonce-checked";
    if (uk_apex_ccrl_path && uk_apex_cocsp_path)
        return "signer-chain-anchored+crl-checked+ocsp-checked";
    if (uk_apex_ccrl_path)
        return "signer-chain-anchored+crl-checked";
    if (uk_apex_cocsp_path && uk_apex_cocsp_req_path)
        return "signer-chain-anchored+ocsp-checked+"
               "nonce-checked";
    if (uk_apex_cocsp_path)
        return "signer-chain-anchored+ocsp-checked";
    return "signer-chain-anchored";
}
/* v2/v3/v3.1 真验 (phase38/39 泛化, version 2/3/31)。
 * 返回 0 OK / 2 畸形 / 3 不符。 */
static int uk_apex_verify_v23(const uint8_t *img, size_t img_n,
                              int version) {
    const char *vlabel = version == 31 ? "3_1"
                       : version == 3 ? "3" : "2";
    const uint8_t *p = version == 31 ? uk_apex_v31_val
                     : version == 3 ? uk_apex_v3_val
                                    : uk_apex_v2_val;
    const uint8_t *end = p + (version == 31 ? uk_apex_v31_n
                            : version == 3 ? uk_apex_v3_n
                                           : uk_apex_v2_n);
    uint8_t content32[32], content64[64];
    int have32 = 0, have64 = 0, signers = 0, lineage_nodes = 0;
    int dev_release = 0; /* phase39 */
    uint32_t sdk_mins[16], sdk_maxs[16];
    uint32_t agg_min = 0xffffffffu, agg_max = 0;
    if (uk_apex_zip64_g) {
        printf("apex container_sig=FAIL "
               "reason=v%s-zip64-unsupported\n", vlabel);
        return 3;
    }
    while (p < end) {
        const uint8_t *signer, *sp, *send;
        const uint8_t *sd, *sigs, *pubkey;
        size_t signer_n, sd_n, sigs_n, pubkey_n;
        const uint8_t *digests, *certs, *attrs, *q, *qe;
        size_t digests_n, certs_n, attrs_n;
        uint32_t d_algos[8], s_algos[8];
        int n_d = 0, n_s = 0, n_certs = 0, i, j;
        uk_x509_rsa cert;
        uk_x509_rsa extras[15]; /* phase43: 链验额外证书 */
        int n_extras = 0;
        const uint8_t *spki; size_t spki_n;
        uint32_t signer_min = 0, signer_max = 0;
        int signer_por58 = 0; /* phase58 本 signer 有 lineage */
        if (++signers > 16) goto malformed;
        if (uk_apex_lp(&p, end, &signer, &signer_n)) goto malformed;
        sp = signer; send = signer + signer_n;
        if (uk_apex_lp(&sp, send, &sd, &sd_n)) goto malformed;
        if (version >= 3) { /* phase38/39: signer min/max SDK */
            if ((size_t)(send - sp) < 8) goto malformed;
            signer_min = uk_apex_le32(sp);
            signer_max = uk_apex_le32(sp + 4);
            sp += 8;
        }
        if (uk_apex_lp(&sp, send, &sigs, &sigs_n) ||
            uk_apex_lp(&sp, send, &pubkey, &pubkey_n) || sp != send)
            goto malformed;
        /* phase51: 无 lineage 时 signer 头供 store 交叉;
         * lineage 验过后捕获覆盖同头。 */
        if (version >= 3 && signers == 1)
            uk_avb_rb_capture_head(pubkey, pubkey_n);
        q = sd; qe = sd + sd_n;
        if (uk_apex_lp(&q, qe, &digests, &digests_n) ||
            uk_apex_lp(&q, qe, &certs, &certs_n))
            goto malformed;
        if (version >= 3) { /* phase38/39: signed-data SDK */
            uint32_t sd_min, sd_max;
            if ((size_t)(qe - q) < 8) goto malformed;
            sd_min = uk_apex_le32(q); sd_max = uk_apex_le32(q + 4);
            q += 8;
            if (sd_min != signer_min || sd_max != signer_max) {
                printf("apex container_sig=FAIL "
                       "reason=v%s-sdk-range-mismatch\n", vlabel);
                return 3;
            }
            if (signer_min > signer_max) {
                printf("apex container_sig=FAIL "
                       "reason=v%s-sdk-range-invalid "
                       "sdk_min=%u sdk_max=%u\n", vlabel,
                       signer_min, signer_max);
                return 3;
            }
            for (i = 0; i < signers - 1; i++)
                if (signer_min <= sdk_maxs[i] &&
                    sdk_mins[i] <= signer_max) {
                    printf("apex container_sig=FAIL "
                           "reason=v%s-sdk-range-overlap\n",
                           vlabel);
                    return 3;
                }
            sdk_mins[signers - 1] = signer_min;
            sdk_maxs[signers - 1] = signer_max;
            if (signer_min < agg_min) agg_min = signer_min;
            if (signer_max > agg_max) agg_max = signer_max;
        }
        if (uk_apex_lp(&q, qe, &attrs, &attrs_n) || q != qe)
            goto malformed;
        /* certificates: 至少一, 逐个可解析; 首证 SPKI 对拍 */
        q = certs; qe = certs + certs_n;
        while (q < qe) {
            const uint8_t *c; size_t c_n;
            uk_x509_rsa parsed;
            if (++n_certs > 16) goto malformed;
            if (uk_apex_lp(&q, qe, &c, &c_n) || !c_n) goto malformed;
            if (uk_x509_parse_key(c, c_n, &parsed)) goto malformed;
            if (n_certs == 1) {
                cert = parsed;
                if (uk_apex_cert_spki(c, c_n, &spki, &spki_n))
                    goto malformed;
                if (spki_n != pubkey_n ||
                    memcmp(spki, pubkey, spki_n) != 0) {
                    printf("apex container_sig=FAIL "
                           "reason=public-key-spki-mismatch\n");
                    return 3;
                }
            } else
                extras[n_extras++] = parsed; /* phase43 */
        }
        if (!n_certs) goto malformed;
        /* phase43: opt-in 证书链信任锚执法 */
        { int cr = uk_apex_container_chain_check(
              &cert, extras, n_extras);
          if (cr) return cr; }
        /* additional attributes: 结构良构, 未知 ID 不冒充已知面;
         * phase38/39: v3/v3.1 proof-of-rotation lineage 链验;
         * phase39: v3 rotation-min-SDK 属性真解析 (u32 值,
         * 重复/坏长畸形, 多 signer 异值冲突), v3.1
         * dev-release 属性无值形执法并回报。 */
        q = attrs; qe = attrs + attrs_n;
        { int seen_por = 0, seen_rot = 0, seen_dev = 0;
          int seen_smin = 0, seen_smax = 0; /* phase40 */
          while (q < qe) {
            const uint8_t *a; size_t a_n;
            uint32_t aid;
            if (uk_apex_lp(&q, qe, &a, &a_n) || a_n < 4)
                goto malformed;
            aid = uk_apex_le32(a);
            if (version >= 3 && aid == 0x3ba06f8cu) {
                int nodes = 0, lr;
                if (seen_por) goto malformed;
                seen_por = 1;
                signer_por58 = 1; /* phase58 */
                lr = uk_apex_lineage_verify(a + 4, a_n - 4,
                                            pubkey, pubkey_n,
                                            &nodes);
                if (lr) return lr;
                lineage_nodes += nodes;
            } else if (version == 3 && aid == 0x559f8b02u) {
                uint32_t rv;
                if (seen_rot || a_n != 8) goto malformed;
                seen_rot = 1;
                rv = uk_apex_le32(a + 4);
                if (uk_apex_rot_min_present &&
                    uk_apex_rot_min_sdk != rv) {
                    printf("apex container_sig=FAIL "
                           "reason=rotation-min-sdk-attr-"
                           "conflict\n");
                    return 3;
                }
                uk_apex_rot_min_present = 1;
                uk_apex_rot_min_sdk = rv;
            } else if (version >= 3 &&
                       (aid == 0xbf940529u ||
                        aid == 0x9f06b79cu)) {
                /* phase40: v3.2 剥离保护区间属性 (u32) */
                uint32_t sv;
                int is_min = aid == 0xbf940529u;
                if ((is_min ? seen_smin : seen_smax) || a_n != 8)
                    goto malformed;
                if (is_min) seen_smin = 1; else seen_smax = 1;
                sv = uk_apex_le32(a + 4);
                if ((is_min ? uk_apex_strip_min_present
                            : uk_apex_strip_max_present) &&
                    (is_min ? uk_apex_strip_min_sdk
                            : uk_apex_strip_max_sdk) != sv) {
                    printf("apex container_sig=FAIL "
                           "reason=v3_2-strip-attr-conflict\n");
                    return 3;
                }
                if (is_min) {
                    uk_apex_strip_min_present = 1;
                    uk_apex_strip_min_sdk = sv;
                } else {
                    uk_apex_strip_max_present = 1;
                    uk_apex_strip_max_sdk = sv;
                }
            } else if (version == 31 && aid == 0xc2a6b3bau) {
                if (seen_dev || a_n != 4) goto malformed;
                seen_dev = 1;
                dev_release++;
            }
          } }
        /* digests: 逐个与内容摘要对拍 */
        q = digests; qe = digests + digests_n;
        while (q < qe) {
            const uint8_t *d, *dig; size_t d_n, dig_n;
            uint32_t algo; int hlen;
            const uint8_t *want;
            if (n_d >= 8) goto malformed;
            if (uk_apex_lp(&q, qe, &d, &d_n) || d_n < 4)
                goto malformed;
            algo = uk_apex_le32(d);
            { const uint8_t *dp = d + 4;
              if (uk_apex_lp(&dp, d + d_n, &dig, &dig_n) ||
                  dp != d + d_n) goto malformed; }
            hlen = uk_apex_v2_algo_hlen(algo);
            if (!hlen || dig_n != (size_t)hlen) {
                printf("apex container_sig=FAIL "
                       "reason=unsupported-digest-algo algo=0x%x\n",
                       algo);
                return 3;
            }
            for (i = 0; i < n_d; i++)
                if (d_algos[i] == algo) goto malformed;
            d_algos[n_d++] = algo;
            if (hlen == 32 && !have32) {
                if (uk_apex_v2_content_digest(img, img_n, 32,
                                              content32))
                    goto malformed;
                have32 = 1;
            }
            if (hlen == 64 && !have64) {
                if (uk_apex_v2_content_digest(img, img_n, 64,
                                              content64))
                    goto malformed;
                have64 = 1;
            }
            want = hlen == 32 ? content32 : content64;
            if (memcmp(dig, want, (size_t)hlen) != 0) {
                printf("apex container_sig=FAIL "
                       "reason=content-digest-mismatch algo=0x%x\n",
                       algo);
                return 3;
            }
        }
        if (!n_d) goto malformed;
        /* signatures: 逐个对 signed-data 验 */
        q = sigs; qe = sigs + sigs_n;
        while (q < qe) {
            const uint8_t *sg, *sig; size_t sg_n, sig_n;
            uint32_t algo; int hlen, ok;
            if (n_s >= 8) goto malformed;
            if (uk_apex_lp(&q, qe, &sg, &sg_n) || sg_n < 4)
                goto malformed;
            algo = uk_apex_le32(sg);
            { const uint8_t *dp = sg + 4;
              if (uk_apex_lp(&dp, sg + sg_n, &sig, &sig_n) ||
                  dp != sg + sg_n || !sig_n) goto malformed; }
            hlen = uk_apex_v2_algo_hlen(algo);
            if (!hlen) {
                printf("apex container_sig=FAIL "
                       "reason=unsupported-sig-algo algo=0x%x\n",
                       algo);
                return 3;
            }
            for (i = 0; i < n_s; i++)
                if (s_algos[i] == algo) goto malformed;
            s_algos[n_s++] = algo;
            ok = uk_apex_algo_sig_verify(&cert, algo, sd, sd_n,
                                         sig, sig_n);
            if (ok) {
                printf("apex container_sig=FAIL "
                       "reason=signature-mismatch algo=0x%x\n",
                       algo);
                return 3;
            }
        }
        /* digests 与 signatures 算法集须全等 */
        if (n_s != n_d) goto mismatch_algos;
        for (i = 0; i < n_d; i++) {
            for (j = 0; j < n_s; j++)
                if (s_algos[j] == d_algos[i]) break;
            if (j == n_s) goto mismatch_algos;
        }
        /* phase58: 无 lineage signer 头全登记供次 signer
         * 执法 (链外头换根); 有 lineage 者已入捕获表。 */
        if (version >= 3 && !signer_por58)
            uk_avb_rb_capture_extra_head58(pubkey, pubkey_n);
        continue;
    mismatch_algos:
        printf("apex container_sig=FAIL "
               "reason=digest-signature-algo-set-mismatch\n");
        return 3;
    }
    if (!signers) goto malformed;
    { /* phase43: 锚定面回报与自洽面分开, 不冒充 */
      const char *chain_field = uk_apex_chain_field47();
      const char *claim = uk_apex_claim47();
    if (version == 31) { /* phase39 */
        uk_apex_v31_agg_min = agg_min;
        printf("apex container_sig_v3_1=verified signers=%d "
               "sdk_min=%u sdk_max=%u lineage_nodes=%d "
               "dev_release=%d %s"
               "claim=%s\n", signers,
               agg_min, agg_max, lineage_nodes, dev_release,
               chain_field, claim);
    } else if (version == 3) {
        printf("apex container_sig_v3=verified signers=%d "
               "sdk_min=%u sdk_max=%u lineage_nodes=%d "
               "rotation_min_sdk=", signers,
               agg_min, agg_max, lineage_nodes);
        if (uk_apex_rot_min_present)
            printf("%u", uk_apex_rot_min_sdk);
        else
            printf("absent");
        printf(" %sclaim=%s\n", chain_field, claim);
    } else
        printf("apex container_sig_v2=verified signers=%d "
               "%sclaim=%s\n", signers, chain_field, claim);
    }
    return 0;
malformed:
    printf("apex container_sig=FAIL reason=malformed-v%s\n",
           vlabel);
    return 2;
}

/* phase41: ML-DSA-65/87 签名本体真验 (FIPS 204 verify,
 * clean-room 按公开参数/算法自写)。消息面口径: 纯
 * ML-DSA、空 context, M' = 0x00||0x00||signed-data;
 * q=8380417 n=256 zeta=1753 d=13。65: k6 l5 tau49
 * beta196 omega55 ctilde48; 87: k8 l7 tau60 beta120
 * omega75 ctilde64; 两者 gamma1=2^19 gamma2=(q-1)/32。
 * SHAKE128/256 复用 uk_avb.inc Keccak-f[1600]。 */
#define UK_MLDSA_Q 8380417
typedef struct { uint64_t st[25]; size_t pos; int rate;
                 int squeezing; } uk_apex_shake;
static void uk_apex_shake_init(uk_apex_shake *c, int rate) {
    memset(c, 0, sizeof(*c)); c->rate = rate;
}
static void uk_apex_shake_update(uk_apex_shake *c,
                                 const uint8_t *d, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        c->st[c->pos / 8] ^= (uint64_t)d[i] << (8 * (c->pos % 8));
        if (++c->pos == (size_t)c->rate) {
            uk_keccak_f1600(c->st); c->pos = 0;
        }
    }
}
static void uk_apex_shake_squeeze(uk_apex_shake *c, uint8_t *out,
                                  size_t n) {
    size_t i;
    if (!c->squeezing) {
        c->st[c->pos / 8] ^= (uint64_t)0x1f << (8 * (c->pos % 8));
        c->st[(c->rate - 1) / 8] ^=
            (uint64_t)0x80 << (8 * ((c->rate - 1) % 8));
        uk_keccak_f1600(c->st); c->pos = 0; c->squeezing = 1;
    }
    for (i = 0; i < n; i++) {
        if (c->pos == (size_t)c->rate) {
            uk_keccak_f1600(c->st); c->pos = 0;
        }
        out[i] = (uint8_t)(c->st[c->pos / 8] >>
                           (8 * (c->pos % 8)));
        c->pos++;
    }
}
static int32_t uk_mldsa_mod(int64_t v) {
    int64_t r = v % UK_MLDSA_Q;
    return (int32_t)(r < 0 ? r + UK_MLDSA_Q : r);
}
static int uk_mldsa_brv8(int x) {
    int r = 0, i;
    for (i = 0; i < 8; i++) { r = (r << 1) | (x & 1); x >>= 1; }
    return r;
}
static int32_t uk_mldsa_zeta_pow(int e) {
    int64_t r = 1, b = 1753;
    while (e) {
        if (e & 1) r = r * b % UK_MLDSA_Q;
        b = b * b % UK_MLDSA_Q; e >>= 1;
    }
    return (int32_t)r;
}
static void uk_mldsa_ntt(int32_t f[256]) {
    int len, start, j, m = 0;
    for (j = 0; j < 256; j++) f[j] = uk_mldsa_mod(f[j]);
    for (len = 128; len >= 1; len >>= 1)
        for (start = 0; start < 256; start += 2 * len) {
            int32_t z = uk_mldsa_zeta_pow(uk_mldsa_brv8(++m));
            for (j = start; j < start + len; j++) {
                int32_t t = uk_mldsa_mod((int64_t)z * f[j + len]);
                f[j + len] = uk_mldsa_mod(f[j] - t);
                f[j] = uk_mldsa_mod(f[j] + t);
            }
        }
}
static void uk_mldsa_intt(int32_t f[256]) {
    int len, start, j, m = 256;
    for (j = 0; j < 256; j++) f[j] = uk_mldsa_mod(f[j]);
    for (len = 1; len < 256; len <<= 1)
        for (start = 0; start < 256; start += 2 * len) {
            int32_t z = uk_mldsa_mod(
                -uk_mldsa_zeta_pow(uk_mldsa_brv8(--m)));
            for (j = start; j < start + len; j++) {
                int32_t t = f[j];
                f[j] = uk_mldsa_mod(t + f[j + len]);
                f[j + len] = uk_mldsa_mod(
                    (int64_t)z * (t - f[j + len]));
            }
        }
    for (j = 0; j < 256; j++)
        f[j] = uk_mldsa_mod((int64_t)f[j] * 8347681);
}
static void uk_mldsa_rej_ntt(const uint8_t rho[32], int i, int j,
                             int32_t out[256]) {
    uk_apex_shake c; uint8_t nonce[2]; int n = 0;
    nonce[0] = (uint8_t)j; nonce[1] = (uint8_t)i;
    uk_apex_shake_init(&c, 168);
    uk_apex_shake_update(&c, rho, 32);
    uk_apex_shake_update(&c, nonce, 2);
    while (n < 256) {
        uint8_t b[3]; uint32_t v;
        uk_apex_shake_squeeze(&c, b, 3);
        v = ((uint32_t)b[0] | ((uint32_t)b[1] << 8) |
             ((uint32_t)b[2] << 16)) & 0x7fffffu;
        if (v < UK_MLDSA_Q) out[n++] = (int32_t)v;
    }
}
static void uk_mldsa_sample_ball(const uint8_t *ct, size_t ct_n,
                                 int tau, int32_t out[256]) {
    uk_apex_shake c; uint8_t sb[8]; uint64_t signs = 0;
    int i, t;
    for (i = 0; i < 256; i++) out[i] = 0;
    uk_apex_shake_init(&c, 136);
    uk_apex_shake_update(&c, ct, ct_n);
    uk_apex_shake_squeeze(&c, sb, 8);
    for (i = 0; i < 8; i++) signs |= (uint64_t)sb[i] << (8 * i);
    for (i = 256 - tau; i < 256; i++) {
        uint8_t b;
        do { uk_apex_shake_squeeze(&c, &b, 1); } while (b > i);
        out[i] = out[b];
        t = i - (256 - tau);
        out[b] = (signs >> t) & 1 ? -1 : 1;
    }
}
static int uk_mldsa_use_hint(int h, int32_t r) {
    const int32_t g2 = (UK_MLDSA_Q - 1) / 32;
    int32_t r0 = uk_mldsa_mod(r) % (2 * g2), r1;
    if (r0 > g2) r0 -= 2 * g2;
    if (uk_mldsa_mod(r) - r0 == UK_MLDSA_Q - 1) {
        r1 = 0; r0 -= 1;
    } else
        r1 = (uk_mldsa_mod(r) - r0) / (2 * g2);
    if (h && r0 > 0) return (r1 + 1) % 16;
    if (h && r0 <= 0) return (r1 + 15) % 16;
    return r1;
}
static uint32_t uk_mldsa_unpack(const uint8_t *d, int idx,
                                int bits) {
    size_t bitpos = (size_t)idx * (size_t)bits;
    uint32_t v = 0; int got = 0;
    while (got < bits) {
        size_t byte = bitpos / 8; int off = (int)(bitpos % 8);
        int take = bits - got < 8 - off ? bits - got : 8 - off;
        v |= (uint32_t)((d[byte] >> off) &
                        ((1u << take) - 1u)) << got;
        got += take; bitpos += (size_t)take;
    }
    return v;
}
/* 回 0 验过, -1 不过 (含 z 范数/h 编码非法)。 */
static int uk_mldsa_verify(int variant, const uint8_t *pk,
                           const uint8_t *sig, size_t sig_n,
                           const uint8_t *msg, size_t msg_n) {
    static int32_t A[8][7][256], zh[7][256], acc[256];
    static int32_t t1s[256], ch[256], cpoly[256];
    static uint8_t w1enc[8 * 128];
    int k = variant == 65 ? 6 : 8, l = variant == 65 ? 5 : 7;
    int tau = variant == 65 ? 49 : 60;
    int beta = variant == 65 ? 196 : 120;
    int omega = variant == 65 ? 55 : 75;
    int ct_n = variant == 65 ? 48 : 64;
    const int32_t g1 = 1 << 19;
    uint8_t tr[64], mu[64], ct2[64];
    const uint8_t *ct = sig, *zp, *henc;
    int i, j, t, idx;
    uk_apex_shake c;
    if (sig_n != (size_t)(ct_n + l * 640 + omega + k))
        return -1;
    zp = sig + ct_n; henc = zp + l * 640;
    /* z 解码 + 范数 ||z||inf < gamma1-beta, 存 NTT */
    for (j = 0; j < l; j++) {
        for (t = 0; t < 256; t++) {
            int32_t v = g1 - (int32_t)uk_mldsa_unpack(
                zp + j * 640, t, 20);
            if (v >= g1 - beta || v <= -(g1 - beta)) return -1;
            zh[j][t] = v;
        }
        uk_mldsa_ntt(zh[j]);
    }
    /* h 编码合法性: 逐多项式指标严格递增, 计数单调,
     * omega 尾部须零。先验后用, 存入 w1enc 暂作 h 表
     * (k*128B 中每字节一提示位展开在下方逐行重建)。 */
    idx = 0;
    for (i = 0; i < k; i++) {
        int end = henc[omega + i], prev = -1;
        if (end < idx || end > omega) return -1;
        for (t = idx; t < end; t++) {
            if (henc[t] <= prev) return -1;
            prev = henc[t];
        }
        idx = end;
    }
    for (t = idx; t < omega; t++) if (henc[t]) return -1;
    for (i = 0; i < k; i++)
        for (j = 0; j < l; j++)
            uk_mldsa_rej_ntt(pk, i, j, A[i][j]);
    uk_shake256_buf(pk, variant == 65 ? 1952 : 2592, tr, 64);
    uk_apex_shake_init(&c, 136);
    uk_apex_shake_update(&c, tr, 64);
    { uint8_t dom[2] = {0, 0};
      uk_apex_shake_update(&c, dom, 2); }
    uk_apex_shake_update(&c, msg, msg_n);
    uk_apex_shake_squeeze(&c, mu, 64);
    uk_mldsa_sample_ball(ct, (size_t)ct_n, tau, cpoly);
    memcpy(ch, cpoly, sizeof(ch));
    uk_mldsa_ntt(ch);
    memset(w1enc, 0, sizeof(w1enc));
    idx = 0;
    for (i = 0; i < k; i++) {
        int hend = henc[omega + i];
        uint8_t htab[256];
        memset(htab, 0, sizeof(htab));
        for (t = idx; t < hend; t++) htab[henc[t]] = 1;
        idx = hend;
        for (t = 0; t < 256; t++) {
            int32_t t1v = (int32_t)uk_mldsa_unpack(
                pk + 32 + i * 320, t, 10);
            t1s[t] = uk_mldsa_mod((int64_t)t1v << 13);
            acc[t] = 0;
        }
        uk_mldsa_ntt(t1s);
        for (j = 0; j < l; j++)
            for (t = 0; t < 256; t++)
                acc[t] = uk_mldsa_mod(acc[t] +
                    (int64_t)A[i][j][t] * zh[j][t]);
        for (t = 0; t < 256; t++)
            acc[t] = uk_mldsa_mod(acc[t] -
                                  (int64_t)ch[t] * t1s[t]);
        uk_mldsa_intt(acc);
        for (t = 0; t < 256; t++) {
            int w1 = uk_mldsa_use_hint(htab[t], acc[t]);
            w1enc[i * 128 + t / 2] |=
                (uint8_t)(w1 << (4 * (t % 2)));
        }
    }
    uk_apex_shake_init(&c, 136);
    uk_apex_shake_update(&c, mu, 64);
    uk_apex_shake_update(&c, w1enc, (size_t)k * 128);
    uk_apex_shake_squeeze(&c, ct2, (size_t)ct_n);
    return memcmp(ct, ct2, (size_t)ct_n) == 0 ? 0 : -1;
}
/* phase40: ML-DSA SPKI 变体识别。OID id-ml-dsa-65
 * 2.16.840.1.101.3.4.3.18 / id-ml-dsa-87 ...3.19, 无参数,
 * BIT STRING 内裸公钥 (1952/2592B)。回 65/87, 0 不识。 */
static int uk_apex_mldsa_spki_variant(const uint8_t *d, size_t n) {
    static const uint8_t oid65[] =
        {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x12};
    static const uint8_t oid87[] =
        {0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x13};
    const uint8_t *p = d, *end = d + n, *s, *se;
    uk_avb_der spki, alg, oid, bits;
    int variant;
    if (uk_avb_der_read(&p, end, &spki) || spki.tag != 0x30 ||
        p != end) return 0;
    s = spki.val; se = spki.val + spki.val_n;
    if (uk_avb_der_read(&s, se, &alg) || alg.tag != 0x30)
        return 0;
    { const uint8_t *a = alg.val, *ae = alg.val + alg.val_n;
      if (uk_avb_der_read(&a, ae, &oid) || a != ae) return 0; }
    if (uk_avb_der_oid_eq(&oid, oid65, sizeof(oid65)))
        variant = 65;
    else if (uk_avb_der_oid_eq(&oid, oid87, sizeof(oid87)))
        variant = 87;
    else return 0;
    if (uk_avb_der_read(&s, se, &bits) || bits.tag != 0x03 ||
        s != se || !bits.val_n || bits.val[0] != 0) return 0;
    if (bits.val_n - 1 != (size_t)(variant == 65 ? 1952 : 2592))
        return 0;
    return variant;
}
/* phase41: SPKI 内裸 ML-DSA 公钥定位 (变体已由上函数执法)。 */
static const uint8_t *uk_apex_mldsa_spki_raw(const uint8_t *d,
                                             size_t n) {
    const uint8_t *p = d, *end = d + n, *s, *se;
    uk_avb_der spki, alg, bits;
    if (uk_avb_der_read(&p, end, &spki) || spki.tag != 0x30)
        return NULL;
    s = spki.val; se = spki.val + spki.val_n;
    if (uk_avb_der_read(&s, se, &alg)) return NULL;
    if (uk_avb_der_read(&s, se, &bits) || bits.tag != 0x03 ||
        bits.val_n < 1 || bits.val[0] != 0) return NULL;
    return bits.val + 1;
}
/* phase40: v3.2 混合块执法。恰两 signer (一古典一 ML-DSA
 * 0x0501), 同 SDK 区间, 与剥离区间一致, 显式 lineage,
 * 古典半真验 + 两内容摘要真验 + ML-DSA 证书/SPKI/签名长
 * 执法 + phase41 ML-DSA 签名本体真验 (FIPS 204)。
 * 返回 0 全过 / 2 畸形 / 3 不符。 */
static int uk_apex_verify_v32(const uint8_t *img, size_t img_n) {
    const uint8_t *p = uk_apex_v32_val;
    const uint8_t *end = p + uk_apex_v32_n;
    uint8_t content32[32], content64[64];
    int have32 = 0, have64 = 0, signers = 0;
    int n_classical = 0, n_pq = 0, pq_variant = 0;
    const uint8_t *pq_sig = NULL, *pq_sd = NULL, *pq_pub = NULL;
    size_t pq_sig_n = 0, pq_sd_n = 0, pq_pub_n = 0;
    /* phase42: ML-DSA lineage 延后到本体/剥离检查后链验,
     * 保 phase40/41 本体不符的报错先后。 */
    const uint8_t *pq_por = NULL; size_t pq_por_n = 0;
    int classical_nodes = 0, pq_nodes = 0;
    uint32_t range_min = 0, range_max = 0;
    if (uk_apex_zip64_g) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-zip64-unsupported\n");
        return 3;
    }
    while (p < end) {
        const uint8_t *signer, *sp, *send;
        const uint8_t *sd, *sigs, *pubkey;
        size_t signer_n, sd_n, sigs_n, pubkey_n;
        const uint8_t *digests, *certs, *attrs, *q, *qe;
        size_t digests_n, certs_n, attrs_n;
        uint32_t d_algos[8], s_algos[8];
        int n_d = 0, n_s = 0, n_certs = 0, i, j;
        int is_pq = 0, variant = 0, seen_por = 0, seen_dev = 0;
        uint32_t signer_min, signer_max;
        uk_x509_rsa cert;
        uk_x509_rsa extras[15]; /* phase43: 古典半链验 */
        int n_extras = 0;
        const uint8_t *spki; size_t spki_n;
        const uint8_t *por_val = NULL; size_t por_n = 0;
        if (++signers > 16) goto malformed;
        if (uk_apex_lp(&p, end, &signer, &signer_n))
            goto malformed;
        sp = signer; send = signer + signer_n;
        if (uk_apex_lp(&sp, send, &sd, &sd_n)) goto malformed;
        if ((size_t)(send - sp) < 8) goto malformed;
        signer_min = uk_apex_le32(sp);
        signer_max = uk_apex_le32(sp + 4);
        sp += 8;
        if (uk_apex_lp(&sp, send, &sigs, &sigs_n) ||
            uk_apex_lp(&sp, send, &pubkey, &pubkey_n) ||
            sp != send)
            goto malformed;
        if (signer_min > signer_max) {
            printf("apex container_sig=FAIL "
                   "reason=v3_2-sdk-range-invalid\n");
            return 3;
        }
        if (signers == 1) {
            range_min = signer_min; range_max = signer_max;
        } else if (signer_min != range_min ||
                   signer_max != range_max) {
            printf("apex container_sig=FAIL "
                   "reason=v3_2-signer-range-mismatch\n");
            return 3;
        }
        q = sd; qe = sd + sd_n;
        if (uk_apex_lp(&q, qe, &digests, &digests_n) ||
            uk_apex_lp(&q, qe, &certs, &certs_n))
            goto malformed;
        if ((size_t)(qe - q) < 8) goto malformed;
        if (uk_apex_le32(q) != signer_min ||
            uk_apex_le32(q + 4) != signer_max) {
            printf("apex container_sig=FAIL "
                   "reason=v3_2-sdk-range-mismatch\n");
            return 3;
        }
        q += 8;
        if (uk_apex_lp(&q, qe, &attrs, &attrs_n) || q != qe)
            goto malformed;
        /* digests 先行: 定性古典/ML-DSA 并对拍内容摘要 */
        q = digests; qe = digests + digests_n;
        while (q < qe) {
            const uint8_t *d, *dig; size_t d_n, dig_n;
            uint32_t algo; int hlen;
            const uint8_t *want;
            if (n_d >= 8) goto malformed;
            if (uk_apex_lp(&q, qe, &d, &d_n) || d_n < 4)
                goto malformed;
            algo = uk_apex_le32(d);
            { const uint8_t *dp = d + 4;
              if (uk_apex_lp(&dp, d + d_n, &dig, &dig_n) ||
                  dp != d + d_n) goto malformed; }
            hlen = algo == 0x0501u ? 64
                 : uk_apex_v2_algo_hlen(algo);
            if (!hlen || dig_n != (size_t)hlen) {
                printf("apex container_sig=FAIL "
                       "reason=unsupported-digest-algo "
                       "algo=0x%x\n", algo);
                return 3;
            }
            for (i = 0; i < n_d; i++)
                if (d_algos[i] == algo) goto malformed;
            d_algos[n_d++] = algo;
            if (algo == 0x0501u) is_pq = 1;
            if (hlen == 32 && !have32) {
                if (uk_apex_v2_content_digest(img, img_n, 32,
                                              content32))
                    goto malformed;
                have32 = 1;
            }
            if (hlen == 64 && !have64) {
                if (uk_apex_v2_content_digest(img, img_n, 64,
                                              content64))
                    goto malformed;
                have64 = 1;
            }
            want = hlen == 32 ? content32 : content64;
            if (memcmp(dig, want, (size_t)hlen) != 0) {
                printf("apex container_sig=FAIL "
                       "reason=content-digest-mismatch "
                       "algo=0x%x\n", algo);
                return 3;
            }
        }
        if (!n_d) goto malformed;
        if (is_pq && n_d != 1) {
            printf("apex container_sig=FAIL "
                   "reason=v3_2-pq-algo-set-invalid\n");
            return 3;
        }
        /* certificates: 首证 SPKI 须等于 signer public-key */
        q = certs; qe = certs + certs_n;
        while (q < qe) {
            const uint8_t *c; size_t c_n;
            if (++n_certs > 16) goto malformed;
            if (uk_apex_lp(&q, qe, &c, &c_n) || !c_n)
                goto malformed;
            if (n_certs == 1) {
                if (uk_apex_cert_spki(c, c_n, &spki, &spki_n))
                    goto malformed;
                if (spki_n != pubkey_n ||
                    memcmp(spki, pubkey, spki_n) != 0) {
                    printf("apex container_sig=FAIL "
                           "reason=public-key-spki-mismatch\n");
                    return 3;
                }
                if (is_pq) {
                    variant = uk_apex_mldsa_spki_variant(
                        pubkey, pubkey_n);
                    if (!variant) {
                        printf("apex container_sig=FAIL "
                               "reason=v3_2-ml-dsa-key-invalid\n");
                        return 3;
                    }
                    /* phase50: 给锚时 PQ leaf 证书须可解析
                     * (链执法面), 无锚旧口径不解析。 */
                    if (uk_apex_cta_path &&
                        uk_x509_parse_key(c, c_n, &cert))
                        goto malformed;
                } else if (uk_x509_parse_key(c, c_n, &cert))
                    goto malformed;
            } else if (!is_pq || uk_apex_cta_path) {
                uk_x509_rsa parsed;
                if (uk_x509_parse_key(c, c_n, &parsed))
                    goto malformed;
                extras[n_extras++] = parsed; /* phase43 */
            }
        }
        if (!n_certs) goto malformed;
        /* phase43/50: 两半 opt-in 证书链信任锚执法
         * (无锚时 chain_check 直接放行)。 */
        { int cr = uk_apex_container_chain_check(
              &cert, extras, n_extras);
          if (cr) return cr; }
        /* attributes: 显式 lineage 必须在场; dev-release 无值 */
        q = attrs; qe = attrs + attrs_n;
        while (q < qe) {
            const uint8_t *a; size_t a_n;
            uint32_t aid;
            if (uk_apex_lp(&q, qe, &a, &a_n) || a_n < 4)
                goto malformed;
            aid = uk_apex_le32(a);
            if (aid == 0x3ba06f8cu) {
                if (seen_por) goto malformed;
                seen_por = 1; por_val = a + 4; por_n = a_n - 4;
            } else if (aid == 0xc2a6b3bau) {
                if (seen_dev || a_n != 4) goto malformed;
                seen_dev = 1;
            }
        }
        if (!seen_por) {
            printf("apex container_sig=FAIL "
                   "reason=v3_2-lineage-missing\n");
            return 3;
        }
        if (!is_pq) { /* 古典 lineage 链真验 */
            int lr;
            uk_avb_rb_capture_v32_58 = 1; /* phase58 配对打标 */
            lr = uk_apex_lineage_verify(
                por_val, por_n, pubkey, pubkey_n,
                &classical_nodes);
            uk_avb_rb_capture_v32_58 = 0; /* phase58 */
            if (lr) return lr;
        } else { /* phase42: 存 ML-DSA lineage, 延后链验 */
            pq_por = por_val; pq_por_n = por_n;
        }
        /* signatures: 古典逐个真验; ML-DSA 执法签名长 */
        q = sigs; qe = sigs + sigs_n;
        while (q < qe) {
            const uint8_t *sg, *sig; size_t sg_n, sig_n;
            uint32_t algo;
            if (n_s >= 8) goto malformed;
            if (uk_apex_lp(&q, qe, &sg, &sg_n) || sg_n < 4)
                goto malformed;
            algo = uk_apex_le32(sg);
            { const uint8_t *dp = sg + 4;
              if (uk_apex_lp(&dp, sg + sg_n, &sig, &sig_n) ||
                  dp != sg + sg_n || !sig_n) goto malformed; }
            for (i = 0; i < n_s; i++)
                if (s_algos[i] == algo) goto malformed;
            s_algos[n_s++] = algo;
            if (is_pq) {
                size_t want_n = variant == 65 ? 3309 : 4627;
                if (algo != 0x0501u) {
                    printf("apex container_sig=FAIL "
                           "reason=v3_2-pq-algo-set-invalid\n");
                    return 3;
                }
                if (sig_n != want_n) {
                    printf("apex container_sig=FAIL "
                           "reason=v3_2-ml-dsa-sig-length "
                           "variant=%d sig_len=%zu\n",
                           variant, sig_n);
                    return 3;
                }
                /* phase41: 本体验延后到结构检查 (signer 数/
                 * 剥离区间) 之后, 先存签名面。 */
                pq_sig = sig; pq_sig_n = sig_n;
                pq_sd = sd; pq_sd_n = sd_n;
                pq_pub = pubkey; pq_pub_n = pubkey_n;
            } else {
                if (!uk_apex_v2_algo_hlen(algo)) {
                    printf("apex container_sig=FAIL "
                           "reason=unsupported-sig-algo "
                           "algo=0x%x\n", algo);
                    return 3;
                }
                if (uk_apex_algo_sig_verify(&cert, algo, sd,
                                            sd_n, sig, sig_n)) {
                    printf("apex container_sig=FAIL "
                           "reason=signature-mismatch "
                           "algo=0x%x\n", algo);
                    return 3;
                }
            }
        }
        if (n_s != n_d) goto mismatch_algos;
        for (i = 0; i < n_d; i++) {
            for (j = 0; j < n_s; j++)
                if (s_algos[j] == d_algos[i]) break;
            if (j == n_s) goto mismatch_algos;
        }
        if (is_pq) { n_pq++; pq_variant = variant; }
        else n_classical++;
        continue;
    mismatch_algos:
        printf("apex container_sig=FAIL "
               "reason=digest-signature-algo-set-mismatch\n");
        return 3;
    }
    if (signers != 2) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-signer-count signers=%d\n", signers);
        return 3;
    }
    if (!n_pq) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-pq-signer-missing\n");
        return 3;
    }
    if (!n_classical) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-classical-signer-missing\n");
        return 3;
    }
    if (uk_apex_strip_min_present &&
        (range_min != uk_apex_strip_min_sdk ||
         range_max != uk_apex_strip_max_sdk)) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-strip-range-mismatch "
               "v3_2_sdk_min=%u v3_2_sdk_max=%u "
               "strip_sdk_min=%u strip_sdk_max=%u\n",
               range_min, range_max, uk_apex_strip_min_sdk,
               uk_apex_strip_max_sdk);
        return 3;
    }
    { const uint8_t *raw_pk =
          uk_apex_mldsa_spki_raw(pq_pub, pq_pub_n);
      if (!raw_pk || uk_mldsa_verify(pq_variant, raw_pk,
              pq_sig, pq_sig_n, pq_sd, pq_sd_n)) {
          printf("apex container_sig=FAIL "
                 "reason=v3_2-ml-dsa-signature-mismatch "
                 "variant=%d\n", pq_variant);
          return 3;
      } }
    /* phase42: ML-DSA lineage 链真验 (混合轮换同链)。 */
    { int lr;
      uk_avb_rb_capture_v32_58 = 1; /* phase58 配对打标 */
      uk_avb_rb_capture_pq59 = 1; /* phase59 ML-DSA 半打标 */
      lr = uk_apex_lineage_verify(pq_por, pq_por_n,
                                  pq_pub, pq_pub_n,
                                  &pq_nodes);
      uk_avb_rb_capture_v32_58 = 0; /* phase58 */
      uk_avb_rb_capture_pq59 = 0; /* phase59 */
      if (lr) return lr; }
    printf("apex container_sig_v3_2=verified signers=2 "
           "sdk_min=%u sdk_max=%u pq=ml-dsa-%d "
           "classical_lineage_nodes=%d pq_lineage_nodes=%d "
           "%sclaim=%s\n",
           range_min, range_max, pq_variant,
           classical_nodes, pq_nodes,
           uk_apex_chain_field47(), uk_apex_claim47());
    return 0;
malformed:
    printf("apex container_sig=FAIL reason=malformed-v3_2\n");
    return 2;
}

static int uk_apex_cmd(const char *path, int verify, char **parts,
                       int n_parts) {
    static const char *names[4] = { "apex_manifest.json",
        "AndroidManifest.xml", "apex_payload.img", "apex_pubkey" };
    uk_apex_entry e[4]; uint8_t *img = NULL; size_t img_n = 0;
    uk_avb_vbmeta v; int via_footer = 0, r, i, n_desc = 0, n_unknown = 0;
    uint64_t pk_off, pk_size;
    /* phase35: rollback-store/trust-anchor 选项 (verify 面),
     * 形与 --avb-verify 同口径, 未知选项响亮拒不静默忽略。 */
    const char *rb_store = NULL, *anchor_path = NULL;
    int rb_commit = 0, anchor_ok = 0;
    uk_apex_manifest mf; /* phase44: manifest 供 rollback 交叉 */
    uk_avb_rb_reset();
    uk_apex_cta_path = NULL; /* phase43 */
    uk_apex_ccrl_path = NULL; /* phase46 */
    uk_apex_cocsp_path = NULL; /* phase47 */
    uk_apex_cocsp_req_path = NULL; /* phase48 */
    uk_apex_cta_have_time = 0; uk_apex_cta_time = 0;
    if (verify && parts) {
        for (i = 0; i < n_parts; i++) {
            if (!strncmp(parts[i], "rollback-store=", 15))
                rb_store = parts[i] + 15;
            else if (!strcmp(parts[i], "rollback-commit") ||
                     !strcmp(parts[i], "rollback-commit=1"))
                rb_commit = 1;
            else if (!strcmp(parts[i], "rollback-commit=0"))
                rb_commit = 0;
            else if (!strncmp(parts[i], "rollback-commit=", 16)) {
                printf("apex=FAIL reason=rollback-commit-value-invalid\n");
                return 2;
            } else if (!strncmp(parts[i], "trust-anchor=", 13))
                anchor_path = parts[i] + 13;
            else if (!strncmp(parts[i],
                              "container-trust-anchor=", 23)) {
                if (uk_apex_cta_path) {
                    printf("apex=FAIL reason=container-trust-"
                           "anchor-duplicate\n");
                    return 2;
                }
                uk_apex_cta_path = parts[i] + 23;
            } else if (!strncmp(parts[i],
                              "container-crl=", 14)) {
                if (uk_apex_ccrl_path) {
                    printf("apex=FAIL reason=container-crl-"
                           "duplicate\n");
                    return 2;
                }
                uk_apex_ccrl_path = parts[i] + 14;
            } else if (!strncmp(parts[i],
                              "container-ocsp=", 15)) {
                if (uk_apex_cocsp_path) {
                    printf("apex=FAIL reason=container-ocsp-"
                           "duplicate\n");
                    return 2;
                }
                uk_apex_cocsp_path = parts[i] + 15;
            } else if (!strncmp(parts[i],
                              "container-ocsp-request=", 23)) {
                /* phase48 */
                if (uk_apex_cocsp_req_path) {
                    printf("apex=FAIL reason=container-ocsp-"
                           "request-duplicate\n");
                    return 2;
                }
                uk_apex_cocsp_req_path = parts[i] + 23;
            } else if (!strncmp(parts[i], "cert-time=", 10)) {
                /* phase43: 严格 epoch 解析, 坏值响亮拒。 */
                const char *s = parts[i] + 10;
                int neg = 0, digits = 0;
                int64_t val = 0;
                if (uk_apex_cta_have_time) {
                    printf("apex=FAIL reason=cert-time-"
                           "duplicate\n");
                    return 2;
                }
                if (*s == '-') { neg = 1; s++; }
                for (; *s; s++) {
                    if (*s < '0' || *s > '9' ||
                        val > (253402300799LL - (*s - '0')) / 10) {
                        printf("apex=FAIL reason=cert-time-"
                               "invalid\n");
                        return 2;
                    }
                    val = val * 10 + (*s - '0');
                    digits++;
                }
                if (!digits) {
                    printf("apex=FAIL reason=cert-time-invalid\n");
                    return 2;
                }
                uk_apex_cta_have_time = 1;
                uk_apex_cta_time = neg ? -val : val;
            } else {
                printf("apex=FAIL reason=unknown-option option=%s\n",
                       parts[i]);
                return 2;
            }
        }
        if (rb_store && !*rb_store) {
            printf("apex=FAIL reason=rollback-store-path-empty\n");
            return 2;
        }
        if (anchor_path && !*anchor_path) {
            printf("apex=FAIL reason=trust-anchor-path-empty\n");
            return 2;
        }
        if (rb_commit && !rb_store) {
            printf("apex=FAIL reason=rollback-commit-without-store\n");
            return 2;
        }
        if (uk_apex_cta_path && !*uk_apex_cta_path) {
            printf("apex=FAIL reason=container-trust-anchor-"
                   "path-empty\n");
            return 2;
        }
        if (uk_apex_cta_have_time && !uk_apex_cta_path) {
            printf("apex=FAIL reason=cert-time-without-"
                   "container-trust-anchor\n");
            return 2;
        }
        if (uk_apex_ccrl_path && !*uk_apex_ccrl_path) {
            printf("apex=FAIL reason=container-crl-path-"
                   "empty\n");
            return 2;
        }
        if (uk_apex_ccrl_path && !uk_apex_cta_path) {
            printf("apex=FAIL reason=container-crl-without-"
                   "container-trust-anchor\n");
            return 2;
        }
        if (uk_apex_cocsp_path && !*uk_apex_cocsp_path) {
            printf("apex=FAIL reason=container-ocsp-path-"
                   "empty\n");
            return 2;
        }
        if (uk_apex_cocsp_path && !uk_apex_cta_path) {
            printf("apex=FAIL reason=container-ocsp-without-"
                   "container-trust-anchor\n");
            return 2;
        }
        if (uk_apex_cocsp_req_path &&
            !*uk_apex_cocsp_req_path) { /* phase48 */
            printf("apex=FAIL reason=container-ocsp-request-"
                   "path-empty\n");
            return 2;
        }
        if (uk_apex_cocsp_req_path && !uk_apex_cocsp_path) {
            printf("apex=FAIL reason=container-ocsp-request-"
                   "without-container-ocsp\n");
            return 2;
        }
    }
    r = uk_avb_read_all(path, &img, &img_n);
    if (r) { printf("apex file=%s missing\n", path); return r; }
    if (img_n < 4 || memcmp(img, "PK\x03\x04", 4) != 0) {
        printf("apex format=invalid not_zip\n"); free(img); return 2;
    }
    { /* phase30: zip 结构先于条目查找全校验 */
        int payload_aligned = 0;
        r = uk_apex_zip_check(img, img_n, &payload_aligned, verify);
        if (r) { free(img); return r; }
    }
    for (i = 0; i < 4; i++) {
        r = uk_apex_find(img, img_n, names[i], &e[i]);
        if (r == 0) {
            printf("apex entry=%s missing\n", names[i]);
            free(img); return 4;
        }
        if (r < 0) {
            printf("apex entry=%s format=invalid\n", names[i]);
            free(img); return 2;
        }
        printf("apex_entry %s size=%zu\n", names[i], e[i].n);
    }
    { /* phase32: manifest 真解析 + AndroidManifest 交叉 */
        const char *form = "?";
        if (uk_apex_manifest_parse(e[0].data, e[0].n, &mf)) {
            printf("apex manifest=invalid\n"); free(img); return 2;
        }
        printf("apex_name=%s\napex_version=%u\n", mf.name, mf.version);
        r = uk_apex_manifest_cross(e[1].data, e[1].n, &mf, &form);
        if (r == 2) {
            printf("apex manifest_cross=invalid form=%s\n", form);
            free(img); return 2;
        }
        if (r) { free(img); return r; }
        printf("apex manifest_cross=ok form=%s\n", form);
    }
    r = uk_avb_parse(e[2].data, e[2].n, &v, &via_footer);
    if (r) { printf("apex payload_avb=invalid\n"); free(img); return 2; }
    printf("apex payload_vbmeta via_footer=%d algorithm=%s rollback=%llu\n",
           via_footer, uk_avb_algo_name(v.algo),
           (unsigned long long)v.rollback);
    r = uk_avb_descriptors(&v, 1, NULL, 0, &n_desc, &n_unknown);
    if (r) { free(img); return r; }
    printf("apex descriptors=%d unknown=%d\n", n_desc, n_unknown);
    if (!verify) { printf("apex info=ok trust_anchor=absent\n"); free(img); return 0; }
    r = uk_avb_verify_signature(&v);
    if (r == 1) { printf("apex signature=absent FAIL\n"); free(img); return 3; }
    if (r) { printf("apex signature=FAIL\n"); free(img); return r; }
    pk_off = uk_avb_be64(v.hdr + 64); pk_size = uk_avb_be64(v.hdr + 72);
    if (!uk_avb_range_ok(pk_off, pk_size, v.aux_n) ||
        pk_size != e[3].n ||
        memcmp(v.aux + pk_off, e[3].data, e[3].n) != 0) {
        printf("apex pubkey_binding=FAIL\n"); free(img); return 3;
    }
    /* phase35: trust-anchor=FILE 须与 apex_pubkey 条目逐字节
     * 一致才算锚在场; 异锚/读失败 not-trusted rc4, 不降级
     * 成 absent 放行。 */
    if (anchor_path) {
        uint8_t *anchor = NULL; size_t anchor_n = 0;
        int ar = uk_avb_read_all(anchor_path, &anchor, &anchor_n);
        if (ar || anchor_n != e[3].n ||
            memcmp(anchor, e[3].data, anchor_n) != 0) {
            printf("apex=FAIL reason=trust-anchor-mismatch "
                   "claim=not-trusted\n");
            free(anchor); free(img); return 4;
        }
        free(anchor); anchor_ok = 1;
    }
    printf("apex signature=OK pubkey_binding=OK trust_anchor=%s\n",
           anchor_ok ? "OK" : "absent");
    { /* phase29: payload 内容对拍, 签名 OK 不代替内容已验 */
        int checked = 0;
        r = uk_apex_verify_payload(&v, e[2].data, e[2].n, &checked);
        if (r) { free(img); return r; }
        printf("apex payload_content=verified descriptors_checked=%d\n",
               checked);
    }
    /* phase37/38/39: v2/v3/v3.1 容器签名在场必须真验
     * (伪造值不再放行), 在 rollback commit 之前, 失败
     * 不落盘。phase39 交叉: rotation-min>=33 无 v3.1
     * 块为剥离拒, 与 v3.1 最小 SDK 不符拒, v3.1 在场
     * 而无该属性只警告。 */
    if (uk_apex_v2_val) {
        r = uk_apex_verify_v23(img, img_n, 2);
        if (r) { free(img); return r; }
    }
    if (uk_apex_v3_val) {
        r = uk_apex_verify_v23(img, img_n, 3);
        if (r) { free(img); return r; }
    }
    if (uk_apex_v31_val) {
        r = uk_apex_verify_v23(img, img_n, 31);
        if (r) { free(img); return r; }
    }
    if (uk_apex_rot_min_present) {
        if (uk_apex_rot_min_sdk >= 33 && !uk_apex_v31_val) {
            printf("apex container_sig=FAIL "
                   "reason=rotation-min-sdk-v3_1-missing "
                   "rotation_min_sdk=%u\n",
                   uk_apex_rot_min_sdk);
            free(img); return 3;
        }
        if (uk_apex_v31_val &&
            uk_apex_rot_min_sdk != uk_apex_v31_agg_min) {
            printf("apex container_sig=FAIL "
                   "reason=rotation-min-sdk-mismatch "
                   "rotation_min_sdk=%u v3_1_sdk_min=%u\n",
                   uk_apex_rot_min_sdk, uk_apex_v31_agg_min);
            free(img); return 3;
        }
    } else if (uk_apex_v31_val) {
        printf("apex container_sig_v3_1 "
               "rotation_min_sdk_attr=absent-warning\n");
    }
    /* phase40: v3.2 剥离保护交叉。声明区间而成对缺失/
     * 倒置拒; 声明区间无 v3.2 块按剥离拒; v3.2 在场须
     * 古典 fallback 并走混合执法 (phase41 ML-DSA 本体真验),
     * 在 rollback commit 之前, 失败不落盘。 */
    if (uk_apex_strip_min_present !=
        uk_apex_strip_max_present) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-strip-attr-incomplete\n");
        free(img); return 3;
    }
    if (uk_apex_strip_min_present &&
        uk_apex_strip_min_sdk > uk_apex_strip_max_sdk) {
        printf("apex container_sig=FAIL "
               "reason=v3_2-strip-range-invalid "
               "strip_sdk_min=%u strip_sdk_max=%u\n",
               uk_apex_strip_min_sdk, uk_apex_strip_max_sdk);
        free(img); return 3;
    }
    if (uk_apex_strip_min_present && !uk_apex_v32_val) {
        printf("apex container_sig=FAIL reason=v3_2-missing "
               "strip_sdk_min=%u strip_sdk_max=%u\n",
               uk_apex_strip_min_sdk, uk_apex_strip_max_sdk);
        free(img); return 3;
    }
    if (uk_apex_v32_val) {
        if (!uk_apex_v3_val && !uk_apex_v31_val) {
            printf("apex container_sig=FAIL "
                   "reason=v3_2-classical-fallback-missing\n");
            free(img); return 3;
        }
        if (!uk_apex_strip_min_present)
            printf("apex container_sig_v3_2 "
                   "strip_range_attr=absent-warning\n");
        r = uk_apex_verify_v32(img, img_n);
        if (r) { free(img); return r; }
    }
    /* phase43: 显式锚定而无容器 signer 时不静默放行。 */
    if (uk_apex_cta_path && !uk_apex_v2_val && !uk_apex_v3_val &&
        !uk_apex_v31_val && !uk_apex_v32_val) {
        printf("apex container_sig=FAIL "
               "reason=container-chain-signer-absent "
               "claim=not-trusted\n");
        free(img); return 3;
    }
    /* phase35: 签名+绑定+锚+内容全过后才对照 stored 并按需
     * commit; 任一失败上方已返回, 不落盘。 */
    if (rb_store) {
        uk_avb_rb_add(v.rollback_loc, v.rollback);
        /* phase44: manifest name/version 与 rollback 交叉对照 */
        uk_avb_rb_set_apex(mf.name, mf.version, v.rollback,
                           v.rollback_loc);
        r = uk_avb_rb_store_check_commit(rb_store, rb_commit,
                                         anchor_ok);
        free(img); return r;
    }
    free(img); return 0;
}
#endif
