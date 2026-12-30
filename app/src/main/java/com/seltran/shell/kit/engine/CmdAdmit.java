package com.seltran.shell.kit.engine;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Process;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * {@code admit} —— SeltranShell 的「身份请求令牌 + 握手协议 + 拒绝诊断 + 放行执行」
 * （Android 12–17 身份命牌本土化，一等公民）。
 *
 * <p>解决的核心问题：以前遇到「被拒绝的任务」，SeltranShell 只会说一句「✘ 权限不足」，
 * 既不讲清**为什么被拒**（是哪一层、哪一枚权限、哪条 SELinux 规则），也不讲清
 * **怎么才能被放行继续执行**、**如何获得握手协议**、**没有身份怎么证明身份**。
 * 本命令把这条链路做成一个可执行的闭环：
 *
 * <pre>
 *   ① why        为什么被拒（按 AOSP 真实拒绝层归因）
 *   ② handshake  获得握手协议（生成一次性 challenge，对应 TAG_ATTESTATION_CHALLENGE）
 *   ③ token prove 用「身份命牌」证明身份 → 签发自己的身份请求令牌（IRT）
 *   ④ token verify 校验令牌（challenge / 签名摘要 / uid / 包名 / 有效期）
 *   ⑤ grant      令牌通过后放行（落调用方 uid 白名单 / 走合法通道执行）
 *   ⑥ run        用已证明身份按正确通道执行被拒任务，回显真实身份
 * </pre>
 *
 * <p><b>身份命牌的 AOSP 12–17 真实锚点</b>（随包 {@code assets/aosp/31..37/} 钉版真源码，
 * commit + sha256 来源证明见 {@code provenance.csv}）：
 * <ul>
 *   <li>{@code identity/keystore_attestation_id.cpp}：{@code sec_key_att_app_id_provider}
 *       服务 → {@code KM_ATTESTATION_APPLICATION_ID} ASN.1（{@code SEQUENCE{ SET OF
 *       {package_name OCTET STRING, version INTEGER}, SET OF signature_digest OCTET STRING }}），
 *       签名摘要 = {@code signature2SHA256()} 的 SHA-256；API 34 切 AIDL，API 35 允许
 *       {@code AID_SYSTEM || AID_ROOT} + 3 次 500ms 重试。</li>
 *   <li>{@code identity/android_keymaster.cpp} / {@code keymaster_enforcement.cpp}：
 *       {@code AttestKey()} / {@code TAG_ATTESTATION_CHALLENGE} / {@code kMaxChallengeSizeV2=64} /
 *       {@code KM_ERROR_KEY_USER_NOT_AUTHENTICATED} 等拒绝码；API 33+ RootOfTrust 带
 *       {@code verified_boot_state} / {@code vbmeta_digest}。</li>
 *   <li>标准 X.509 Key Attestation 扩展 OID {@code 1.3.6.1.4.1.11129.2.1.17}
 *       （AOSP 头文件 {@code attestation_utils.h} 常量，KeyDescription ASN.1），
 *       本命令用 AndroidKeyStore {@code setAttestationChallenge()} 真生成并解析。</li>
 *   <li>{@code identity/Credential.cpp}：{@code ensureChallenge()} / {@code getAuthChallenge} /
 *       {@code getAuthTokensForCredStore(challenge, ...)} —— challenge-response 握手原型。</li>
 *   <li>{@code binder/IPCThreadState.cpp}：{@code getCallingUid()}（{@code tr.sender_euid}
 *       由内核 binder 驱动填，调用方不可伪造）——身份来源。</li>
 *   <li>{@code selinux/kernel_common__security__selinux__selinuxfs.c}：
 *       {@code /sys/fs/selinux/access} 写 {@code "<sctx> <tctx> <tclass>"}、读
 *       {@code "allowed auditallow auditdeny seqno flags"}，{@code denied = requested & ~allowed}。</li>
 *   <li>{@code initboot/property_service.cpp}：{@code CheckMacPerms} →
 *       {@code selinux_check_access(..., "property_service","set",...)}，
 *       {@code PROP_ERROR_PERMISSION_DENIED / INVALID_NAME / HANDLE_CONTROL_MESSAGE / INVALID_VALUE}。</li>
 *   <li>{@code root/su.cpp}：真机 uid 放行白名单只有 {@code AID_ROOT(0)} / {@code AID_SHELL(2000)}；
 *       {@code root/commoncap.c}：{@code cap_capable()} 返回 0 / {@code -EPERM}。</li>
 * </ul>
 *
 * <p><b>边界（不谎报、不伪造）</b>：本命令实现的是 SeltranShell 自己的准入 / 令牌 / 白名单协议，
 * 与系统签名权限是两回事。令牌证明的是「调用方是本机这一个已签名 App 的这一个 uid」，
 * 不会凭空赐予 signature 级权限；要执行 signature 级动作仍须走公开的合法通道
 * （用户授权 / AppOps / Shizuku·ADB 的 shell(2000) / root）。无硬件 Key Attestation 的
 * 设备会如实标注 {@code attest.level=NONE（软件签名，无硬件验证）}，绝不把软件签名说成硬件命牌。
 */
public final class CmdAdmit {

    private CmdAdmit() { }

    public static void register(Shell sh) {
        sh.register(new CmdAdmitImpl());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "admit —— 身份请求令牌 + 握手协议 + 拒绝诊断 + 放行执行（Android 12–17 身份命牌本土化）\n"
      + "\n"
      + "  把「被拒绝的任务」做成可闭环：为什么被拒 → 如何握手 → 证明身份 → 放行 → 正确执行。\n"
      + "  身份命牌锚定 AOSP 12–17 真机制：Key Attestation 扩展 1.3.6.1.4.1.11129.2.1.17、\n"
      + "  KM_ATTESTATION_APPLICATION_ID（SHA-256 签名摘要）、sec_key_att_app_id_provider、\n"
      + "  Binder getCallingUid、/sys/fs/selinux/access、property SELinux 门、su.cpp uid 白名单。\n"
      + "\n"
      + "子命令:\n"
      + "  admit                                  总览 + 身份/握手/通道现状\n"
      + "  admit status                           身份现状（uid / 签名摘要 / 通道 / 权限 / 令牌）\n"
      + "  admit why <命令或权限>                  为什么被拒（按 AOSP 真实拒绝层归因 + 放行路径）\n"
      + "  admit handshake [new]                  获得握手协议：生成/查看一次性 challenge（带 TTL）\n"
      + "  admit token prove                      用身份命牌证明身份 → 签发自己的身份请求令牌（IRT）\n"
      + "  admit token show                       查看当前令牌的命牌字段（不回显私钥）\n"
      + "  admit token verify [令牌]              校验令牌（challenge / 签名摘要 / uid / 包名 / 有效期）\n"
      + "  admit grant <令牌>                     令牌通过后放行：落调用方 uid 白名单（Shizuku 式）\n"
      + "  admit run <命令...>                    用已证明身份按正确通道执行被拒任务，回显真实身份\n"
      + "  admit allow <包名> [--exec]            按包名反查 uid 落放行白名单（--exec 含执行权）\n"
      + "  admit revoke [包名]                    撤销放行（不带参数清全部）\n"
      + "  admit list                             查看已放行白名单\n"
      + "  admit policy                           完整协议：六段 + 握手状态机 + AOSP 拒绝码对照\n"
      + "  admit aosp [API] [关键词]              回显随包真 AOSP 身份/握手源码与 commit+sha256\n"
      + "  admit help                             本帮助\n";

    static class CmdAdmitImpl implements Shell.Command {
        public String name() { return "admit"; }
        public String desc() {
            return "身份请求令牌 + 握手协议 + 拒绝诊断 + 放行执行（Android 12–17 身份命牌本土化）";
        }
        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return status(sh);
            String first = argv[0];
            if (first.equals("help") || first.equals("--help") || first.equals("-h")) return USAGE;
            switch (first) {
                case "status": return status(sh);
                case "why": return why(sh, argv);
                case "handshake": return handshake(sh, argv);
                case "token": return token(sh, argv);
                case "grant": return grant(sh, argv);
                case "run": return runCmd(sh, argv);
                case "allow": return allow(sh, argv);
                case "revoke": return revoke(sh, argv);
                case "list": return list(sh);
                case "policy": return policy(sh);
                case "aosp": return aosp(sh, argv);
                default:
                    return "✘ 未知子命令：" + first + "\n" + USAGE;
            }
        }
    }

    // ==================================================================
    //  常量与持久化
    // ==================================================================

    private static final String PREFS = "seltran_admit_irt";
    private static final String K_CHALLENGE = "challenge";
    private static final String K_NONCE = "nonce";
    private static final String K_ISSUED_AT = "issued_at";
    private static final String K_TOKEN = "token";
    private static final String K_TOKEN_AT = "token_at";
    private static final String KEY_ALIAS_PREFIX = "seltran_irt_";
    private static final String ATTEST_OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final long CHALLENGE_TTL_MS = 10 * 60 * 1000L;
    private static final int CHALLENGE_BYTES = 32;   // ≤ kMaxChallengeSizeV2=64
    private static final int SIG_BYTES = 32;

    private static android.content.SharedPreferences sp(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(Locale.ROOT, "%02x", x & 0xff));
        return sb.toString();
    }

    private static byte[] unhex(String s) {
        if (s == null || (s.length() & 1) != 0) return new byte[0];
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            try {
                out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
            } catch (NumberFormatException e) {
                return new byte[0];
            }
        }
        return out;
    }

    private static String b64u(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static byte[] unb64u(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    // ==================================================================
    //  身份命牌：本 App 签名证书 SHA-256（对应 signature2SHA256）
    // ==================================================================

    /** 本 App 签名证书的 SHA-256 摘要集合（hex），对齐 keystore_attestation_id.cpp 的 signature2SHA256。 */
    @SuppressWarnings("deprecation")
    static List<String> appSignatureSha256(Context ctx) {
        List<String> out = new ArrayList<>();
        try {
            android.content.pm.Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = ctx.getPackageManager().getPackageInfo(
                        ctx.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
                SigningInfo si = pi.signingInfo;
                if (si != null && si.hasMultipleSigners()) {
                    sigs = si.getApkContentsSigners();
                } else if (si != null) {
                    sigs = si.getSigningCertificateHistory();
                } else {
                    sigs = null;
                }
            } else {
                sigs = null;
            }
            if (sigs == null) {
                PackageInfo pi = ctx.getPackageManager().getPackageInfo(
                        ctx.getPackageName(), PackageManager.GET_SIGNATURES);
                sigs = pi.signatures;
            }
            if (sigs == null) return out;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (android.content.pm.Signature s : sigs) {
                if (s == null) continue;
                String h = hex(md.digest(s.toByteArray()));
                if (!out.contains(h)) out.add(h);
            }
        } catch (Throwable ignored) { }
        return out;
    }

    /** 最小 JSON 串转义（只处理令牌字段，避免引入第三方库）。 */
    private static String jstr(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    /** 极简 JSON 键值提取（只取顶层字符串字段，够令牌自解析用）。 */
    private static String jget(String json, String key) {
        if (json == null) return null;
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return null;
        int c = json.indexOf(':', i + needle.length());
        if (c < 0) return null;
        int q = json.indexOf('"', c + 1);
        if (q < 0) return null;
        StringBuilder sb = new StringBuilder();
        for (int k = q + 1; k < json.length(); k++) {
            char ch = json.charAt(k);
            if (ch == '"') break;
            if (ch == '\\' && k + 1 < json.length()) {
                char nx = json.charAt(++k);
                if (nx == 'n') sb.append('\n');
                else if (nx == 'r') sb.append('\r');
                else if (nx == 't') sb.append('\t');
                else sb.append(nx);
            } else sb.append(ch);
        }
        return sb.toString();
    }

    /** 极简 JSON 数值字段提取（裸数字，如 "uid":10506 / "exp":1798627850）。 */
    private static String jnum(String json, String key) {
        if (json == null) return null;
        String needle = "\"" + key + "\"";
        int i = json.indexOf(needle);
        if (i < 0) return null;
        int c = json.indexOf(':', i + needle.length());
        if (c < 0) return null;
        int p = c + 1;
        while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
        int s = p;
        if (p < json.length() && (json.charAt(p) == '-' || json.charAt(p) == '+')) p++;
        while (p < json.length() && json.charAt(p) >= '0' && json.charAt(p) <= '9') p++;
        return p > s ? json.substring(s, p) : null;
    }

    // ==================================================================
    //  最小 DER / ASN.1 解析器（解析 Key Attestation 扩展 + AAID）
    // ==================================================================

    static final class Der {
        final int tag;          // 首字节 tag（含构造位）
        final byte[] value;     // 内容字节
        Der(int tag, byte[] value) { this.tag = tag; this.value = value; }
        boolean is(int t) { return (tag & 0xff) == t; }
    }

    /** 读一个 DER TLV，返回解析后的节点与消耗总长；失败返回 null。 */
    private static Der readTlv(byte[] d, int off) {
        if (off >= d.length) return null;
        int tag = d[off] & 0xff;
        int p = off + 1;
        // 高 tag 号形式（0x1f）：本命令只关心低 tag 号，跳过扩展字节
        if ((tag & 0x1f) == 0x1f) {
            while (p < d.length && (d[p] & 0x80) != 0) p++;
            if (p >= d.length) return null;
            p++;
        }
        if (p >= d.length) return null;
        int len = d[p++] & 0xff;
        if ((len & 0x80) != 0) {
            int n = len & 0x7f;
            if (n == 0 || n > 4 || p + n > d.length) return null;
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | (d[p++] & 0xff);
        }
        if (p + len > d.length) return null;
        return new Der(tag, Arrays.copyOfRange(d, p, p + len));
    }

    private static List<Der> children(byte[] seq) {
        List<Der> out = new ArrayList<>();
        int p = 0;
        while (p < seq.length) {
            Der d = readTlv(seq, p);
            if (d == null) break;
            out.add(d);
            p += d.value.length + tlvHeaderLen(seq, p);
        }
        return out;
    }

    private static int tlvHeaderLen(byte[] d, int off) {
        if (off >= d.length) return 0;
        int p = off + 1;
        if ((d[off] & 0x1f) == 0x1f) {
            while (p < d.length && (d[p] & 0x80) != 0) p++;
            p++;
        }
        if (p >= d.length) return 0;
        int len = d[p++] & 0xff;
        if ((len & 0x80) != 0) p += (len & 0x7f);
        return p - off;
    }

    /** 解析 KM_ATTESTATION_APPLICATION_ID：SEQUENCE{ SET OF {pkg OCTET STRING, ver INTEGER}, SET OF digest OCTET STRING }。 */
    static String parseAaid(byte[] der) {
        Der root = readTlv(der, 0);
        if (root == null || !root.is(0x30)) return "（非 AAID SEQUENCE）";
        List<Der> top = children(root.value);
        if (top.size() < 2) return "（AAID 字段不足）";
        StringBuilder sb = new StringBuilder();
        sb.append("packages=[");
        if (top.get(0).is(0x31)) {
            for (Der pkg : children(top.get(0).value)) {
                if (!pkg.is(0x30)) continue;
                List<Der> f = children(pkg.value);
                String name = f.size() > 0 ? new String(f.get(0).value, StandardCharsets.UTF_8) : "?";
                long ver = 0;
                if (f.size() > 1) for (byte b : f.get(1).value) ver = (ver << 8) | (b & 0xff);
                if (sb.length() > 10) sb.append(", ");
                sb.append(name).append("@").append(ver);
            }
        }
        sb.append("] sigDigests=[");
        if (top.get(1).is(0x31)) {
            for (Der dg : children(top.get(1).value)) {
                if (dg.is(0x04)) {
                    if (sb.charAt(sb.length() - 1) != '[') sb.append(", ");
                    sb.append(hex(dg.value));
                }
            }
        }
        return sb.append(']').toString();
    }

    /** 解析 X.509 Key Attestation 扩展 1.3.6.1.4.1.11129.2.1.17 的 KeyDescription。 */
    static Map<String, String> parseKeyDescription(byte[] extOctetString) {
        Map<String, String> m = new LinkedHashMap<>();
        // 扩展值本身是 DER OCTET STRING，内含 KeyDescription SEQUENCE
        Der outer = readTlv(extOctetString, 0);
        if (outer == null || !outer.is(0x04)) {
            m.put("error", "KeyDescription 外层不是 OCTET STRING");
            return m;
        }
        Der kd = readTlv(outer.value, 0);
        if (kd == null || !kd.is(0x30)) {
            m.put("error", "KeyDescription 不是 SEQUENCE");
            return m;
        }
        List<Der> f = children(kd.value);
        if (f.size() < 6) {
            m.put("error", "KeyDescription 字段不足 " + f.size());
            return m;
        }
        m.put("attestationVersion", decInt(f.get(0).value));
        m.put("attestationSecurityLevel", secLevel(decInt(f.get(1).value)));
        m.put("keymasterVersion", decInt(f.get(2).value));
        m.put("keymasterSecurityLevel", secLevel(decInt(f.get(3).value)));
        m.put("attestationChallenge", hex(f.get(4).value));
        m.put("uniqueId", hex(f.get(5).value));
        // softwareEnforced / hardwareEnforced 两个 AuthorizationList
        for (int i = 6; i < f.size() && i <= 7; i++) {
            String which = i == 6 ? "softwareEnforced" : "hardwareEnforced";
            StringBuilder tags = new StringBuilder();
            for (Der a : children(f.get(i).value)) {
                int num = a.tag & 0x1f;   // 低 tag 号；0x1f 表示高 tag 号（如 [601] AAID）
                // [601] EXPLICIT OCTET STRING(AAID)：解包内层 KM_ATTESTATION_APPLICATION_ID
                Der inner = readTlv(a.value, 0);
                if (inner != null && inner.is(0x04)) {
                    Der aaid = readTlv(inner.value, 0);
                    if (aaid != null && aaid.is(0x30)) {
                        tags.append("AAID=").append(parseAaid(inner.value)).append("; ");
                        continue;
                    }
                }
                if (num == 0x1f) {
                    tags.append("tag[high](").append(a.value.length).append("B); ");
                } else {
                    tags.append("tag[").append(num).append("](")
                         .append(a.value.length).append("B); ");
                }
            }
            m.put(which, tags.length() > 0 ? tags.toString() : "（空）");
        }
        return m;
    }

    private static String decInt(byte[] b) {
        if (b.length == 0) return "0";
        long v = (b[0] & 0x80) != 0 ? -1 : 0;
        for (byte x : b) v = (v << 8) | (x & 0xff);
        return String.valueOf(v);
    }

    private static String secLevel(String s) {
        switch (s) {
            case "0": return "SOFTWARE(0)";
            case "1": return "TRUSTED_ENVIRONMENT(1)";
            case "2": return "STRONGBOX(2)";
            default: return s;
        }
    }

    // ==================================================================
    //  身份请求令牌（IRT）：AndroidKeyStore EC P-256 自签
    // ==================================================================

    /**
     * 取（或按 challenge 生成）一枚 AndroidKeyStore EC P-256 签名密钥。
     * 带 attestationChallenge 时若设备支持硬件 Key Attestation，证书链带 1.3.6.1.4.1.11129.2.1.17 扩展。
     */
    private static KeyPair keyPair(String alias, byte[] challenge, boolean attest) {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            KeyStore.Entry e = ks.getEntry(alias, null);
            if (e instanceof KeyStore.PrivateKeyEntry) {
                KeyStore.PrivateKeyEntry pe = (KeyStore.PrivateKeyEntry) e;
                return new KeyPair(pe.getCertificate().getPublicKey(), pe.getPrivateKey());
            }
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setKeySize(256);
            if (attest && challenge != null && challenge.length > 0) {
                b.setAttestationChallenge(challenge);
            }
            kpg.initialize(b.build());
            return kpg.generateKeyPair();
        } catch (Throwable t) {
            return null;
        }
    }

    /** 读取该密钥的 Key Attestation 证书链信息（含命牌解析）。 */
    private static Map<String, String> attestationInfo(String alias) {
        Map<String, String> m = new LinkedHashMap<>();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            KeyStore.Entry e = ks.getEntry(alias, null);
            if (!(e instanceof KeyStore.PrivateKeyEntry)) {
                m.put("level", "NONE");
                return m;
            }
            Certificate[] chain = ((KeyStore.PrivateKeyEntry) e).getCertificateChain();
            m.put("chainLength", String.valueOf(chain == null ? 0 : chain.length));
            if (chain == null || chain.length == 0) {
                m.put("level", "NONE");
                return m;
            }
            X509Certificate leaf = (X509Certificate) chain[0];
            byte[] ext = leaf.getExtensionValue(ATTEST_OID);
            if (ext == null) {
                m.put("level", "NONE（软件签名，无硬件 Key Attestation 扩展）");
                return m;
            }
            Map<String, String> kd = parseKeyDescription(ext);
            m.putAll(kd);
            String sl = kd.get("attestationSecurityLevel");
            m.put("level", sl == null ? "SOFTWARE" : sl);
        } catch (Throwable t) {
            m.put("level", "NONE（" + t.getClass().getSimpleName() + "）");
        }
        return m;
    }

    private static String signEs256( java.security.PrivateKey pk, String data) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(pk);
        sig.update(data.getBytes(StandardCharsets.US_ASCII));
        return b64u(sig.sign());
    }

    private static boolean verifyEs256(java.security.PublicKey pub, String data, String sigB64) {
        try {
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(pub);
            sig.update(data.getBytes(StandardCharsets.US_ASCII));
            return sig.verify(unb64u(sigB64));
        } catch (Throwable t) {
            return false;
        }
    }

    // ==================================================================
    //  status / why —— 现状与拒绝归因
    // ==================================================================

    private static String status(Shell sh) {
        Context ctx = sh.context();
        StringBuilder sb = new StringBuilder("admit · 身份与准入现状\n" + "═".repeat(62) + "\n");
        sb.append("① 本进程身份（Binder getCallingUid 同源）\n");
        sb.append("   uid=").append(Process.myUid())
          .append("  pid=").append(Process.myPid())
          .append("  pkg=").append(ctx.getPackageName())
          .append("  API=").append(Build.VERSION.SDK_INT).append('\n');
        List<String> sigs = appSignatureSha256(ctx);
        sb.append("   签名证书 SHA-256（signature2SHA256）：")
          .append(sigs.isEmpty() ? "（读不到）" : sigs.get(0)).append('\n');
        if (sigs.size() > 1) sb.append("   （共 ").append(sigs.size()).append(" 枚签名摘要）\n");
        sb.append("\n② 握手状态（一次一密 challenge）\n");
        String chal = sp(ctx).getString(K_CHALLENGE, null);
        long issued = sp(ctx).getLong(K_ISSUED_AT, 0L);
        boolean fresh = chal != null && System.currentTimeMillis() - issued < CHALLENGE_TTL_MS;
        sb.append("   challenge=").append(chal == null ? "（无，跑 admit handshake new）" : chal.substring(0, 16) + "…")
          .append("  ").append(fresh ? "有效" : "无/已过期").append('\n');
        String token = sp(ctx).getString(K_TOKEN, null);
        sb.append("   身份请求令牌=").append(token == null ? "（未签发，跑 admit token prove）" : "已签发").append('\n');

        sb.append("\n③ 放行 / 通道\n");
        sb.append("   白名单：").append(com.seltran.permission.SeltranApiPermission.INSTANCE.list(ctx).size()).append(" 项")
          .append("（admit list）\n");
        sb.append("   特权通道：").append(com.seltran.shell.ShellPrivilege.INSTANCE.describe()).append('\n');
        sb.append("   宿主权限：").append(CmdSelinux.permStatusLine(ctx)).append('\n');
        sb.append('\n').append(USAGE);
        return sb.toString();
    }

    /** 按 AOSP 真实拒绝层归因，给出「为什么 + 怎么放行」。 */
    private static String why(Shell sh, String[] argv) {
        if (argv.length < 2) {
            return "✘ 用法：admit why <命令或权限名>\n"
                 + "  例：admit why WRITE_SECURE_SETTINGS / admit why settings put global ... / admit why su";
        }
        String target = joinFrom(argv, 1).trim();
        String lower = target.toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder("admit why · 为什么被拒 + 怎么放行\n" + "═".repeat(62) + "\n");
        sb.append("目标：").append(target).append("\n\n");

        // 分层归因（顺序：先判最具体的系统拒绝层，再判通用权限）
        List<String> layers = new ArrayList<>();
        List<String> fixes = new ArrayList<>();

        boolean aospPerm = lower.startsWith("android.permission.")
                || lower.startsWith("com.seltran.permission.")
                || lower.matches("[A-Z_]{5,}");
        if (aospPerm) {
            String perm = lower.startsWith("android.permission.") || lower.startsWith("com.seltran.permission.")
                    ? target : "android.permission." + target.toUpperCase(Locale.ROOT);
            int prot = -1;
            try {
                PackageInfo pi = sh.context().getPackageManager().getPackageInfo(
                        sh.context().getPackageName(), PackageManager.GET_PERMISSIONS);
                if (pi.requestedPermissions != null) {
                    for (int i = 0; i < pi.requestedPermissions.length; i++) {
                        if (pi.requestedPermissions[i].equalsIgnoreCase(perm)) {
                            android.content.pm.PermissionInfo info = sh.context().getPackageManager()
                                    .getPermissionInfo(perm, 0);
                            prot = info.protectionLevel;
                            break;
                        }
                    }
                }
            } catch (Throwable ignored) { }
            boolean granted = false;
            try {
                granted = sh.context().checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
            } catch (Throwable ignored) { }
            String level = prot < 0 ? "manifest 未声明"
                    : (prot == android.content.pm.PermissionInfo.PROTECTION_SIGNATURE ? "signature"
                    : prot == android.content.pm.PermissionInfo.PROTECTION_DANGEROUS ? "dangerous"
                    : prot == android.content.pm.PermissionInfo.PROTECTION_NORMAL ? "normal" : "0x" + Integer.toHexString(prot));
            boolean sig = prot == android.content.pm.PermissionInfo.PROTECTION_SIGNATURE
                    || (prot & android.content.pm.PermissionInfo.PROTECTION_FLAG_PRIVILEGED) != 0;
            sb.append("【权限层】").append(perm).append("\n")
              .append("   protectionLevel=").append(level)
              .append("  已授予=").append(granted ? "✔" : "✘").append('\n');
            if (sig) {
                sb.append("   为什么被拒：signature|privileged 档，普通 App（uid=")
                  .append(Process.myUid()).append("）签名不匹配系统证书，\n")
                  .append("     就算写进 manifest 也永远拿不到 —— 对应 root/capability.c 的 cap_capable 返回 -EPERM。\n");
                fixes.add("走公开合法通道：exec <等效 shell 命令>（Shizuku/ADB 的 shell(2000)）或 priv grant 补可补项");
                fixes.add("admit handshake new → admit token prove → admit token verify → admit grant（证明身份后放行）");
            } else if (prot == android.content.pm.PermissionInfo.PROTECTION_DANGEROUS) {
                sb.append("   为什么被拒：dangerous 档须用户运行时授权；这是「没给」，不是「系统不给」。\n");
                fixes.add("capability open <项> 跳设置页，或 shelluid grant " + perm.replace("android.permission.", ""));
            } else if (prot < 0) {
                sb.append("   为什么被拒：manifest 未声明 → checkSelfPermission 必然 DENIED。\n");
                fixes.add("改代码补 <uses-permission>，或走 exec 以 shell 身份执行等效命令");
            } else {
                sb.append("   为什么被拒：normal 级声明即授予；若仍失败，多半是目标 API 另有 AppOps / signature 前置。\n");
                fixes.add("capability 查特殊授权项；perm faces 查该能力面");
            }
        }

        // 命令层：匹配已知拒绝场景
        if (lower.contains("selinux") || lower.contains("setenforce") || lower.contains("restorecon")
                || lower.contains("chcon") || lower.contains("/sys/fs/selinux")) {
            layers.add("SELinux 强制门：/sys/fs/selinux/access 由内核安全服务器算 denied = requested & ~allowed；enforcing=1 时返回 EACCES");
            fixes.add("selinux status / selinux gate 看 enforcing 与 AVC；selinux request <sctx> <tctx> <tclass> <perm> 真机算访问向量");
        }
        if (lower.contains("setprop") || lower.contains("settings put") || lower.contains("ctl.")) {
            layers.add("property 门：init/property_service.cpp 的 CheckMacPerms → selinux_check_access(source,target,\"property_service\",\"set\")，返回 PROP_ERROR_PERMISSION_DENIED");
            fixes.add("shelluid put <表> <键> <值> 或 exec settings put ...（shell(2000) 属性上下文不同）");
        }
        if (lower.equals("su") || lower.startsWith("su ") || lower.contains("uid 0") || lower.contains("root")) {
            layers.add("uid 白名单：root/su.cpp 只放行 AID_ROOT(0) / AID_SHELL(2000)；普通 App uid 直接 error(1,\"not allowed\")");
            fixes.add("uid0 status 看四层真值（真机 root / shell(2000) / proot -0 / ukernel guest），无 root 拿不到 L0");
        }
        if (lower.contains("dumpsys") || lower.contains("logcat") || lower.contains("WRITE_SECURE_SETTINGS")
                || lower.contains("READ_LOGS") || lower.contains("pm ")) {
            layers.add("signature|privileged 系统调用：App 进程 uid 无系统签名，AMS/PackageManager 在 Binder 入口抛 SecurityException");
            fixes.add("exec <同一件事的 shell 命令>（shell(2000)）；或 priv grant 补宿主权限");
        }
        if (lower.contains("hidden") || lower.contains("reflect")) {
            layers.add("隐藏 API 限制：ReflectionGuard / hidden API greylist-blacklist，Android 14+ 更严");
            fixes.add("shelluid hidden / shelluid reflect（app_process 起的服务端不在 zygote 沙箱）");
        }

        sb.append("【拒绝层归因】\n");
        if (layers.isEmpty()) {
            sb.append("   （未匹配到特定系统层；按下面通用流程逐步排查）\n");
        } else {
            for (String l : layers) sb.append("   · ").append(l).append('\n');
        }
        sb.append("\n【怎么才能被放行继续执行】\n");
        int i = 1;
        for (String f : fixes) sb.append("   ").append(i++).append(". ").append(f).append('\n');
        sb.append("   ").append(i++).append(". 若是对外调用方被 gateway 拦：admit handshake new → ")
          .append("admit token prove → admit token verify → admit grant <令牌>\n");
        sb.append("   ").append(i++).append(". 真实执行：admit run <命令>（回显实际身份与通道，不谎报）\n");
        sb.append("\n【边界】令牌证明的是「本机这一个已签名 App 的这一个 uid」，不会凭空赐予\n")
          .append("  signature 级系统权限；要跨过系统签名门仍须走用户授权或 shell/root 公开通道。\n");
        return sb.toString();
    }

    // ==================================================================
    //  handshake —— 获得握手协议（一次性 challenge）
    // ==================================================================

    private static String handshake(Shell sh, String[] argv) {
        boolean fresh = argv.length > 1 && argv[1].equalsIgnoreCase("new");
        android.content.SharedPreferences p = sp(sh.context());
        long now = System.currentTimeMillis();
        String chal = p.getString(K_CHALLENGE, null);
        long issued = p.getLong(K_ISSUED_AT, 0L);
        if (fresh || chal == null || now - issued >= CHALLENGE_TTL_MS) {
            byte[] c = new byte[CHALLENGE_BYTES];
            byte[] n = new byte[SIG_BYTES];
            new SecureRandom().nextBytes(c);
            new SecureRandom().nextBytes(n);
            chal = hex(c);
            p.edit().putString(K_CHALLENGE, chal)
                    .putString(K_NONCE, hex(n))
                    .putLong(K_ISSUED_AT, now)
                    .remove(K_TOKEN).remove(K_TOKEN_AT).apply();
        }
        long left = (CHALLENGE_TTL_MS - (now - issued)) / 1000;
        StringBuilder sb = new StringBuilder("admit handshake · 握手协议（challenge-response）\n" + "═".repeat(62) + "\n");
        sb.append("challenge=").append(chal).append('\n');
        sb.append("nonce    =").append(p.getString(K_NONCE, "")).append('\n');
        sb.append("有效期   =").append(fresh || p.getLong(K_ISSUED_AT, 0) == now ? "10 分钟（新签发）" : "剩余 " + Math.max(0, left) + " 秒").append('\n');
        sb.append("\n── 协议状态机（锚定 AOSP Credential::ensureChallenge / TAG_ATTESTATION_CHALLENGE）──\n")
          .append("  ①  challenger 发一次性 challenge（≤ kMaxChallengeSizeV2=64B，本实现 32B）\n")
          .append("  ②  prover 用 AndroidKeyStore EC P-256 + setAttestationChallenge(challenge) 生成\n")
          .append("     身份命牌（Key Attestation 扩展 1.3.6.1.4.1.11129.2.1.17 + KM_ATTESTATION_APPLICATION_ID）\n")
          .append("  ③  prover 把 challenge + 签名证书 SHA-256 + uid + 包名 + 命牌字段签成身份请求令牌（IRT）\n")
          .append("  ④  verifier 验签 + 校验 challenge 与命牌 challenge 一致 + 签名摘要与本机一致 + 未过期\n")
          .append("  ⑤  grant 把通过的身份落到放行白名单，run 按合法通道执行\n")
          .append("\n下一步：admit token prove\n");
        return sb.toString();
    }

    private static String ensureChallenge(Context ctx) {
        android.content.SharedPreferences p = sp(ctx);
        String chal = p.getString(K_CHALLENGE, null);
        long issued = p.getLong(K_ISSUED_AT, 0L);
        if (chal == null || System.currentTimeMillis() - issued >= CHALLENGE_TTL_MS) {
            byte[] c = new byte[CHALLENGE_BYTES];
            byte[] n = new byte[SIG_BYTES];
            new SecureRandom().nextBytes(c);
            new SecureRandom().nextBytes(n);
            chal = hex(c);
            p.edit().putString(K_CHALLENGE, chal).putString(K_NONCE, hex(n))
                    .putLong(K_ISSUED_AT, System.currentTimeMillis())
                    .remove(K_TOKEN).remove(K_TOKEN_AT).apply();
        }
        return chal;
    }

    // ==================================================================
    //  token —— prove / show / verify
    // ==================================================================

    private static String token(Shell sh, String[] argv) {
        String sub = argv.length > 1 ? argv[1] : "show";
        if (sub.equals("prove")) return tokenProve(sh);
        if (sub.equals("show")) return tokenShow(sh);
        if (sub.equals("verify")) return tokenVerify(sh, argv.length > 2 ? argv[2] : null);
        return "✘ 未知 token 子命令：" + sub + "\n  admit token prove|show|verify [令牌]";
    }

    private static String tokenProve(Shell sh) {
        Context ctx = sh.context();
        String chal = ensureChallenge(ctx);
        String alias = KEY_ALIAS_PREFIX + chal.substring(0, 16);
        byte[] cb = unhex(chal);
        // 先带 attestationChallenge 真生成（支持硬件 Key Attestation 的设备会得到命牌扩展）
        KeyPair kp = keyPair(alias, cb, true);
        if (kp == null) {
            // 再退到纯软件签名密钥，绝不谎报硬件命牌
            kp = keyPair(alias, null, false);
        }
        if (kp == null) {
            return "✘ AndroidKeyStore EC P-256 密钥生成失败，无法签发身份请求令牌。";
        }
        Map<String, String> att = attestationInfo(alias);
        List<String> sigs = appSignatureSha256(ctx);
        String sigDigest = sigs.isEmpty() ? "" : sigs.get(0);
        long nowSec = System.currentTimeMillis() / 1000;
        long expSec = nowSec + CHALLENGE_TTL_MS / 1000;

        String header = "{\"alg\":\"ES256\",\"typ\":\"IRT1\",\"kid\":\"" + jstr(alias) + "\"}";
        StringBuilder pay = new StringBuilder();
        pay.append("{\"v\":1,\"typ\":\"seltran-identity-request-token\"")
           .append(",\"iss\":\"com.seltran.shell.kit.engine.CmdAdmit\"")
           .append(",\"chal\":\"").append(jstr(chal)).append('"')
           .append(",\"uid\":").append(Process.myUid())
           .append(",\"pkg\":\"").append(jstr(ctx.getPackageName())).append('"')
           .append(",\"vc\":").append(appVersionCode(ctx))
           .append(",\"sig_sha256\":\"").append(jstr(sigDigest)).append('"')
           .append(",\"attest_level\":\"").append(jstr(att.get("level"))).append('"')
           .append(",\"km_ver\":\"").append(jstr(att.get("keymasterVersion"))).append('"')
           .append(",\"att_ver\":\"").append(jstr(att.get("attestationVersion"))).append('"')
           .append(",\"att_chal\":\"").append(jstr(att.get("attestationChallenge"))).append('"')
           .append(",\"iat\":").append(nowSec)
           .append(",\"exp\":").append(expSec)
           .append('}');
        String body = b64u(header.getBytes(StandardCharsets.UTF_8)) + "."
                    + b64u(pay.toString().getBytes(StandardCharsets.UTF_8));
        String sig;
        try {
            sig = signEs256(kp.getPrivate(), body);
        } catch (Throwable t) {
            return "✘ 令牌签名失败：" + t;
        }
        String token = body + "." + sig;
        sp(ctx).edit().putString(K_TOKEN, token).putLong(K_TOKEN_AT, System.currentTimeMillis()).apply();

        StringBuilder sb = new StringBuilder("admit token prove · 身份命牌 → 身份请求令牌（IRT）\n" + "═".repeat(62) + "\n");
        sb.append("① 命牌（Key Attestation 扩展 ").append(ATTEST_OID).append("）\n");
        for (Map.Entry<String, String> e : att.entrySet()) {
            sb.append("   ").append(Shell.padW(e.getKey(), 26)).append(e.getValue()).append('\n');
        }
        sb.append("\n② 本机签名摘要（signature2SHA256）\n   ").append(sigDigest).append('\n');
        sb.append("\n③ 身份请求令牌（ES256 自签，TTL 10 分钟）\n   ").append(token).append('\n');
        sb.append("\n下一步：admit token verify（校验）→ admit grant <令牌>（放行）\n");
        return sb.toString();
    }

    private static int appVersionCode(Context ctx) {
        try {
            return ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0).versionCode;
        } catch (Throwable t) {
            return -1;
        }
    }

    private static String tokenShow(Shell sh) {
        String token = sp(sh.context()).getString(K_TOKEN, null);
        if (token == null) return "✘ 当前没有身份请求令牌。跑 admit handshake new → admit token prove。";
        return tokenVerify(sh, token);
    }

    /** 校验：ES256 验签 + challenge 与当前握手一致 + 命牌 challenge 一致 + 签名摘要/uid/包名与本机一致 + 未过期。 */
    private static String tokenVerify(Shell sh, String tokenArg) {
        Context ctx = sh.context();
        String token = tokenArg != null ? tokenArg.trim() : sp(ctx).getString(K_TOKEN, null);
        if (token == null) return "✘ 没有可校验的令牌（传令牌参数或先跑 admit token prove）。";
        String[] parts = token.split("\\.");
        if (parts.length != 3) return "✘ 令牌格式不对（应为 header.payload.signature 三段）。";
        StringBuilder sb = new StringBuilder("admit token verify · 身份请求令牌校验\n" + "═".repeat(62) + "\n");
        int pass = 0, total = 0;
        String header, payload;
        try {
            header = new String(unb64u(parts[0]), StandardCharsets.UTF_8);
            payload = new String(unb64u(parts[1]), StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "✘ 令牌 base64url 解码失败：" + t;
        }
        String kid = jget(header, "kid");
        KeyPair kp = kid != null ? keyPair(kid, null, false) : null;
        boolean sigOk = kp != null && verifyEs256(kp.getPublic(), parts[0] + "." + parts[1], parts[2]);
        total++; if (sigOk) pass++;
        sb.append("   ").append(sigOk ? "✔" : "✘").append(" ES256 签名（kid=").append(kid).append("）\n");

        String chal = jget(payload, "chal");
        String curChal = sp(ctx).getString(K_CHALLENGE, null);
        long issued = sp(ctx).getLong(K_ISSUED_AT, 0L);
        boolean chalOk = chal != null && chal.equals(curChal)
                && System.currentTimeMillis() - issued < CHALLENGE_TTL_MS;
        total++; if (chalOk) pass++;
        sb.append("   ").append(chalOk ? "✔" : "✘").append(" challenge 与当前握手一致且未过期\n");

        String attChal = jget(payload, "att_chal");
        if (attChal != null && !attChal.isEmpty()) {
            boolean attOk = chal != null && chal.equalsIgnoreCase(attChal);
            total++; if (attOk) pass++;
            sb.append("   ").append(attOk ? "✔" : "✘").append(" 命牌 attestationChallenge 与握手 challenge 一致（硬件命牌）\n");
        } else {
            sb.append("   · 无硬件命牌 challenge 可比对（软件签名，等级如实标 NONE）\n");
        }

        String sigDigest = jget(payload, "sig_sha256");
        List<String> mine = appSignatureSha256(ctx);
        boolean sigMatch = sigDigest != null && !sigDigest.isEmpty() && mine.contains(sigDigest);
        total++; if (sigMatch) pass++;
        sb.append("   ").append(sigMatch ? "✔" : "✘").append(" 签名证书 SHA-256 与本机一致（signature2SHA256）\n");

        String uid = jnum(payload, "uid");
        boolean uidOk = uid != null && String.valueOf(Process.myUid()).equals(uid);
        total++; if (uidOk) pass++;
        sb.append("   ").append(uidOk ? "✔" : "✘").append(" uid 与本机进程一致（令牌 uid=")
          .append(uid == null ? "(缺失)" : uid).append("，本机=").append(Process.myUid()).append("）\n");

        String pkg = jget(payload, "pkg");
        boolean pkgOk = ctx.getPackageName().equals(pkg);
        total++; if (pkgOk) pass++;
        sb.append("   ").append(pkgOk ? "✔" : "✘").append(" 包名与本机一致（").append(pkg).append("）\n");

        long now = System.currentTimeMillis() / 1000;
        long exp = 0;
        String expStr = jnum(payload, "exp");
        if (expStr != null) { try { exp = Long.parseLong(expStr); } catch (Throwable ignored) { } }
        boolean timeOk = exp > now;
        total++; if (timeOk) pass++;
        sb.append("   ").append(timeOk ? "✔" : "✘").append(" 令牌未过期（exp=").append(exp)
          .append("，剩余 ").append(Math.max(0, exp - now)).append("s）\n");

        String level = jget(payload, "attest_level");
        boolean hw = level != null && (level.contains("TRUSTED_ENVIRONMENT") || level.contains("STRONGBOX"));
        sb.append("\n命牌等级：").append(level).append(hw ? "（硬件验证）" : "（软件签名，无硬件命牌）").append('\n');
        sb.append("放行判定：").append(pass == total ? "✔ 通过（可 admit grant）" : "✘ 未通过 " + (total - pass) + " 项").append('\n');
        return sb.toString();
    }

    // ==================================================================
    //  grant / run / allow / revoke / list —— 放行与执行
    // ==================================================================

    /** 令牌校验通过后，把放行落到 SeltranApiPermission 的 uid 白名单（Shizuku 式），并可选执行。 */
    private static String grant(Shell sh, String[] argv) {
        if (argv.length < 2) return "✘ 用法：admit grant <令牌>\n  先 admit handshake new → admit token prove";
        Context ctx = sh.context();
        String token = argv[1].trim();
        // 先严格校验
        String verdict = tokenVerify(sh, token);
        if (!verdict.contains("✔ 通过")) {
            return "✘ 令牌未通过校验，拒绝放行：\n" + verdict;
        }
        // 令牌通过后：把本 uid 记入放行白名单（幂等），并回显可执行的合法通道
        String pkg = ctx.getPackageName();
        boolean recorded = com.seltran.permission.SeltranApiPermission.INSTANCE.grant(ctx, pkg, true);
        StringBuilder sb = new StringBuilder("admit grant · 放行结果\n" + "═".repeat(62) + "\n");
        sb.append("校验：✔ 通过（身份请求令牌有效）\n");
        sb.append("放行落库：").append(recorded ? "✔ 已登记 uid=" + Process.myUid() + " 到 SeltranApiPermission 白名单"
                : "✘ 白名单写入失败").append('\n');
        sb.append("\n可用合法通道（按最小权限选）：\n")
          .append("  ① 进程内 uid 直调：admit run <命令>（admit why 先看拒绝层）\n")
          .append("  ② 宿主权限补授：priv grant\n")
          .append("  ③ shell(2000) 通道：exec <命令> / shelluid exec <命令>\n")
          .append("  ④ 对外网关：content://").append(ctx.getPackageName()).append(".shell.gateway（version 2）\n");
        sb.append("\n边界：放行的是 SeltranShell 自己的准入闸；signature 级系统权限仍需\n")
          .append("  shell/root 公开通道，令牌不会伪造系统签名。\n");
        return sb.toString();
    }

    /** 用已证明身份按正确通道执行被拒任务，回显实际身份与通道。 */
    private static String runCmd(Shell sh, String[] argv) {
        if (argv.length < 2) return "✘ 用法：admit run <命令...>\n  例：admit run settings get global airplane_mode_on";
        String cmd = joinFrom(argv, 1).trim();
        StringBuilder sb = new StringBuilder("admit run · 按身份与正确通道执行\n" + "═".repeat(62) + "\n");
        // 先按 AOSP 拒绝层给出归因（让用户知道这一步为什么可能失败）
        sb.append("拒绝层预判：").append(why(sh, new String[]{"why", cmd}).contains("signature|privileged")
                ? "含 signature 门 → 需 exec / shelluid 通道" : "进程内 uid 直调或 AppOps 授权").append('\n');
        // ① 先走进程内引擎（身份 = 本 App uid，权限边界是真的）
        String out = sh.exec(cmd);
        boolean ok = out != null && !out.trim().startsWith("✘") && !out.trim().startsWith("未知命令");
        if (ok) {
            sb.append("通道：进程内 SeltranShell（uid=").append(Process.myUid()).append("）✔\n")
              .append("── 输出 ──\n").append(out.trim()).append('\n');
            return sb.toString();
        }
        sb.append("通道：进程内 uid=").append(Process.myUid()).append(" 被拒 → 尝试合法提权通道\n");
        sb.append("── 进程内原始输出 ──\n").append(out == null ? "（null）" : out.trim()).append('\n');
        // ② 被拒时尝试 exec 特权通道（shell(2000)/root），回显真实通道
        com.seltran.shell.ShellPrivilege.Exec r =
                com.seltran.shell.ShellPrivilege.INSTANCE.exec(cmd, 30_000L);
        if (r != null && r.getOk()) {
            sb.append("\n通道：").append(r.getVia()).append(" ✔（shell/root 身份）\n")
              .append("── 输出 ──\n").append(r.getOutput()).append('\n');
        } else {
            sb.append("\n✘ 特权通道也未执行：").append(r == null ? "无结果" : r.getOutput()).append('\n')
              .append("  下一步：admit why \"").append(cmd).append("\" 看精确拒绝层与放行路径；\n")
              .append("  或 priv status 看通道状态、shellperm open 开 exec 身份闸。\n");
        }
        return sb.toString();
    }

    private static String allow(Shell sh, String[] argv) {
        if (argv.length < 2) return "✘ 用法：admit allow <包名> [--exec]";
        String pkg = argv[1].trim();
        boolean exec = false;
        for (int i = 2; i < argv.length; i++) if (argv[i].equals("--exec")) exec = true;
        boolean ok = com.seltran.permission.SeltranApiPermission.INSTANCE.grant(sh.context(), pkg, exec);
        return (ok ? "✔ 已放行 " : "✘ 放行失败（包名不存在？）") + pkg + (exec ? "（含执行权）" : "（只读）");
    }

    private static String revoke(Shell sh, String[] argv) {
        Context ctx = sh.context();
        if (argv.length < 2) {
            com.seltran.permission.SeltranApiPermission.INSTANCE.revokeAll(ctx);
            return "✔ 已清空全部放行白名单";
        }
        String pkg = argv[1].trim();
        com.seltran.permission.SeltranApiPermission.INSTANCE.revoke(ctx, pkg);
        return "✔ 已撤销 " + pkg;
    }

    private static String list(Shell sh) {
        List<com.seltran.permission.SeltranApiPermission.Grant> gs =
                com.seltran.permission.SeltranApiPermission.INSTANCE.list(sh.context());
        StringBuilder sb = new StringBuilder("admit 放行白名单（").append(gs.size()).append(" 项）\n");
        if (gs.isEmpty()) return sb.append("  （无）").toString();
        for (com.seltran.permission.SeltranApiPermission.Grant g : gs) {
            sb.append("  · ").append(Shell.padW(g.getPkg(), 36))
              .append(" uid=").append(g.getUid())
              .append(g.getExec() ? " [可执行]" : " [只读]").append('\n');
        }
        return sb.toString();
    }

    // ==================================================================
    //  policy / aosp —— 协议全文与随包真源码锚点
    // ==================================================================

    private static String policy(Shell sh) {
        StringBuilder sb = new StringBuilder("admit policy · SeltranShell 身份请求令牌协议（IRT v1）\n" + "═".repeat(66) + "\n");
        sb.append("把 Android 12–17 的身份命牌机制本土化为 SeltranShell 自己的准入协议。\n\n")
          .append("【六段能力】\n")
          .append("  身份：本进程 uid + 包名 + versionCode + 签名证书 SHA-256（signature2SHA256）\n")
          .append("        + Key Attestation 命牌（X.509 扩展 1.3.6.1.4.1.11129.2.1.17）\n")
          .append("  请求：admit handshake 生成一次性 challenge（≤ kMaxChallengeSizeV2=64B）\n")
          .append("  证明：admit token prove 用 AndroidKeyStore EC P-256 签身份请求令牌（IRT）\n")
          .append("  执行：admit run 按进程内 uid → 特权通道的顺序执行，回显真实身份\n")
          .append("  权限：admit grant/allow 落 uid 白名单；signature 门仍走公开合法通道\n")
          .append("  写读删：admit why 精确归因 + admit run 真机执行\n\n")
          .append("【握手状态机】\n")
          .append("  challenger ──challenge(32B)──▶ prover\n")
          .append("  prover     ──IRT(chal+sig_sha256+uid+命牌, ES256)──▶ verifier\n")
          .append("  verifier   验签 ∧ chal一致 ∧ 命牌chal一致 ∧ 签名摘要一致 ∧ uid一致 ∧ 未过期\n")
          .append("            ──✔ grant(uid白名单)──▶ run(合法通道)\n\n")
          .append("【AOSP 12–17 拒绝码对照（随包真源码）】\n")
          .append("  · root/commoncap.c  cap_capable()            → 0 放行 / -EPERM 拒\n")
          .append("  · root/su.cpp        getuid()                → 仅 AID_ROOT(0)/AID_SHELL(2000)\n")
          .append("  · selinux/…/selinuxfs.c /sys/fs/selinux/access → denied = requested & ~allowed；EACCES\n")
          .append("  · initboot/property_service.cpp CheckMacPerms → PROP_ERROR_PERMISSION_DENIED 等 4 类\n")
          .append("  · identity/keymaster_enforcement.cpp          → KM_ERROR_KEY_USER_NOT_AUTHENTICATED 等\n")
          .append("  · identity/Credential.cpp                     → STATUS_USER_AUTHENTICATION_FAILED 等\n")
          .append("  · binder/IPCThreadState.cpp getCallingUid()   → tr.sender_euid（内核填，不可伪造）\n")
          .append("  · identity/keystore_attestation_id.cpp        → sec_key_att_app_id_provider / AAID / SHA-256\n\n")
          .append("【边界】IRT 证明的是「本机这一个已签名 App 的这一个 uid」，不是系统签名，\n")
          .append("  不会绕过 SELinux enforcing 门，也不会伪造 root；无硬件命牌时如实标 NONE。\n");
        return sb.toString();
    }

    /** 回显随包真 AOSP 身份/握手/拒绝源码原文（commit+sha256 身份来源证明）。 */
    private static String aosp(Shell sh, String[] argv) {
        String api = "37";
        String kw = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].matches("\\d{2}")) api = argv[i];
            else kw = argv[i];
        }
        String manifest = CmdBootChain.readAssetText(sh.context(), CmdBootChain.ASSET_ROOT + "/manifest.json");
        if (manifest == null) return "✘ 随包无 assets/aosp/manifest.json";
        List<String> hits = new ArrayList<>();
        for (String ln : manifest.split("\n")) {
            String t = ln.trim();
            if (t.startsWith("\"asset\":")) {
                String a = t.replaceFirst(".*\"asset\":\\s*\"", "").replaceAll("\".*", "");
                if (a.startsWith(api + "/") && (a.contains("/identity/") || a.contains("/root/")
                        || a.contains("/binder/") || a.contains("/selinux/") || a.contains("/initboot/"))) {
                    if (kw == null || a.toLowerCase(Locale.ROOT).contains(kw.toLowerCase(Locale.ROOT))) {
                        hits.add(a);
                    }
                }
            }
        }
        if (hits.isEmpty()) {
            return "✘ API " + api + " 无匹配身份/握手源码" + (kw == null ? "" : "：" + kw)
                 + "\n  例：admit aosp 37 keystore_attestation_id / admit aosp 31 su.cpp";
        }
        StringBuilder sb = new StringBuilder("随包真 AOSP 身份/握手源码（API " + api + "，命中 " + hits.size() + " 项）\n" + "═".repeat(66) + "\n");
        int limit = Math.min(hits.size(), 2);
        for (int i = 0; i < limit; i++) {
            String a = hits.get(i);
            String text = CmdBootChain.readAssetText(sh.context(), CmdBootChain.ASSET_ROOT + "/" + a);
            String head = text == null ? "" : text.substring(0, Math.min(text.length(), 2600));
            sb.append("═══ ").append(a).append(" ═══\n").append(head)
              .append(text != null && text.length() > 2600 ? "\n  …（截断，完整见随包源码）" : "")
              .append("\n\n");
        }
        if (hits.size() > limit) sb.append("… 还有 ").append(hits.size() - limit).append(" 项，加关键词缩小范围\n");
        return sb.toString();
    }

    private static String joinFrom(String[] argv, int from) {
        if (argv.length <= from) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < argv.length; i++) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(argv[i]);
        }
        return sb.toString();
    }
}
