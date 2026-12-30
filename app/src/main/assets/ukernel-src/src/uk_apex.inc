/* uk_apex.inc - APEX 模块包面 (完整安卓对齐 phase2, P0)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * clean-room 按公开格式: .apex 为 zip (stored, 4K 对齐), 四件
 * apex_manifest.json / AndroidManifest.xml / apex_payload.img /
 * apex_pubkey; payload 为 AVB 签名镜像 (dm-verity hashtree 或
 * hash 描述符), apex_pubkey 为 AVB 公钥形, 须与 payload vbmeta
 * 内公钥逐字一致且 vbmeta 签名真验。资料分离 research/ 只读。
 * 边界: 无内置分区同名 APEX 对照 (trust_anchor=absent, 只证自洽
 * 与 pubkey 绑定, 不证 OEM 来源), 不挂载 payload、不解析 ext4/
 * erofs, 不做 dm-verity 逐块, 不是 apexd。只读校验不削弱
 * rootfs/guest 写入/读取/删除。退出码 0/2 格式/3 不一致/4 缺失。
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
typedef struct { const uint8_t *data; size_t n; } uk_apex_entry;
/* zip local header 遍历 (stored only); 找到填 e 并返回 1 */
static int uk_apex_find(const uint8_t *img, size_t img_n,
                        const char *name, uk_apex_entry *e) {
    size_t off = 0, name_n = strlen(name);
    while (off + 30 <= img_n && memcmp(img + off, "PK\x03\x04", 4) == 0) {
        uint16_t method = uk_apex_le16(img + off + 8);
        uint32_t csize = uk_apex_le32(img + off + 18);
        uint32_t usize = uk_apex_le32(img + off + 22);
        uint16_t fn_n = uk_apex_le16(img + off + 26);
        uint16_t ex_n = uk_apex_le16(img + off + 28);
        size_t data_off = off + 30 + fn_n + ex_n;
        if (data_off > img_n || csize > img_n - data_off) return -1;
        if (fn_n == name_n && memcmp(img + off + 30, name, name_n) == 0) {
            if (method != 0 || csize != usize) return -1;
            e->data = img + data_off; e->n = csize; return 1;
        }
        off = data_off + csize;
    }
    return 0;
}
/* manifest.json 取 "key": "str" / "key": num, 打印; 找不到回 0 */
static int uk_apex_manifest_field(const uint8_t *m, size_t n,
                                  const char *key, int numeric) {
    char pat[64]; size_t i, pn;
    snprintf(pat, sizeof(pat), "\"%s\"", key); pn = strlen(pat);
    for (i = 0; i + pn <= n; i++) {
        size_t j;
        if (memcmp(m + i, pat, pn) != 0) continue;
        j = i + pn;
        while (j < n && (m[j] == ' ' || m[j] == ':' || m[j] == '\t')) j++;
        printf("apex_%s=", key);
        if (numeric) {
            if (j >= n || m[j] < '0' || m[j] > '9') { printf("?\n"); return 0; }
            while (j < n && m[j] >= '0' && m[j] <= '9') putchar(m[j++]);
        } else {
            if (j >= n || m[j] != '"') { printf("?\n"); return 0; }
            j++;
            while (j < n && m[j] != '"') {
                putchar((m[j] >= 0x20 && m[j] < 0x7f && m[j] != '=') ? m[j] : '.');
                j++;
            }
        }
        putchar('\n'); return 1;
    }
    return 0;
}

static int uk_apex_cmd(const char *path, int verify) {
    static const char *names[4] = { "apex_manifest.json",
        "AndroidManifest.xml", "apex_payload.img", "apex_pubkey" };
    uk_apex_entry e[4]; uint8_t *img = NULL; size_t img_n = 0;
    uk_avb_vbmeta v; int via_footer = 0, r, i, n_desc = 0, n_unknown = 0;
    uint64_t pk_off, pk_size;
    r = uk_avb_read_all(path, &img, &img_n);
    if (r) { printf("apex file=%s missing\n", path); return r; }
    if (img_n < 4 || memcmp(img, "PK\x03\x04", 4) != 0) {
        printf("apex format=invalid not_zip\n"); free(img); return 2;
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
    if (!uk_apex_manifest_field(e[0].data, e[0].n, "name", 0) ||
        !uk_apex_manifest_field(e[0].data, e[0].n, "version", 1)) {
        printf("apex manifest=invalid\n"); free(img); return 2;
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
    printf("apex signature=OK pubkey_binding=OK trust_anchor=absent\n");
    free(img); return 0;
}
#endif
