package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.shell.kit.HiddenApi;
import com.seltran.shell.kit.PackageControl;
import com.seltran.shell.kit.SysSettings;
import com.seltran.shell.kit.TelephonyControl;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Shell 引擎：命令接口 + 注册表 + 解析器 + 执行器。
 *
 * 设计目标是把 adb shell 那套命令体验搬进 App 进程里，
 * 但底层不走 Runtime.exec("...")，而是直接调 AIDL 接口——
 * 这样能绕过 su / shell 权限，直接看到服务端对普通 App UID 的真实响应。
 *
 * 用法：
 *     Shell sh = new Shell(context);
 *     String out = sh.run("sysprop get ro.build.fingerprint");
 */
public class Shell {

    // ==================================================================
    //  命令接口
    // ==================================================================

    public interface Command {
        /** 命令名，如 "sysprop" */
        String name();

        /** 用法说明，help 时展示 */
        String usage();

        /** 一句话描述 */
        String desc();

        /**
         * 执行命令。
         * @param argv 已解析好的参数，argv[0] 是子命令（如 "get"）
         * @param sh   shell 上下文，可拿到 context 和各 control 对象
         * @return 要显示到终端的输出
         */
        String exec(String[] argv, Shell sh);
    }

    /** 命令异常，引擎会捕获并格式化输出 */
    public static class CmdException extends RuntimeException {
        public CmdException(String msg) {
            super(msg);
        }
    }

    // ==================================================================
    //  上下文
    // ==================================================================

    private final Context mCtx;

    /**
     * 是否引擎桥（anbash）专用的独立 Shell 实例。
     * 独立实例不碰主终端的状态：不关主终端正在跑的 watch（见 [exec]）。
     */
    private final boolean mInternal;

    private final SysSettings mSettings;
    private final PackageControl mPkg;
    private final TelephonyControl mTel;
    private final com.seltran.shell.kit.SysControl mSys;

    /** 命令表，按插入顺序输出 help 更可读 */
    private final Map<String, Command> mCmds = new LinkedHashMap<>();

    /** 命令历史 */
    private final List<String> mHistory = new ArrayList<>();

    /** 简单环境变量，供命令之间传值（如 binder 记住上次的服务名） */
    private final Map<String, String> mVars = new LinkedHashMap<>();

    /** 命令别名，alias 命令维护 */
    private final Map<String, String> mAlias = new LinkedHashMap<>();

    /** 持久化层：历史 / 别名 / 变量 / 脚本 */
    private final Prefs mPrefs;

    /** 启动时是否自动跑过 init 脚本 */
    private boolean mInitRan;

    /** 上一条命令的输出，save 命令要用 */
    private String mLastOutput = "";

    /** 上一条命令的进程退出码（供引擎桥透传给 anbash 的 $?，默认 0）。 */
    private int mLastExitCode = 0;

    public int getLastExitCode() { return mLastExitCode; }
    public void setLastExitCode(int code) { mLastExitCode = code; }

    public Shell(Context ctx) {
        this(ctx, false);
    }

    /**
     * @param internal true = 引擎桥专用实例（独立于主终端的锁与状态，见
     *                 [com.seltran.shell.kit.SeltranShellEngine.runBridgeLine]）
     */
    public Shell(Context ctx, boolean internal) {
        mInternal = internal;
        mCtx = ctx.getApplicationContext();
        HiddenApi.bypass();
        mSettings = new SysSettings(mCtx);
        mPkg = new PackageControl(mCtx);
        mTel = new TelephonyControl(mCtx);
        mSys = new com.seltran.shell.kit.SysControl(mCtx);

        mPrefs = new Prefs(mCtx);
        mHistory.addAll(mPrefs.loadHistory());
        mAlias.putAll(mPrefs.loadAliases());
        mVars.putAll(mPrefs.loadVars());

        CmdsCore.register(this);
        CmdsControl.register(this);
        CmdsApps.register(this);
        CmdsDevice.register(this);
        CmdsSystem.register(this);
        CmdsAccess.register(this);
        CmdsLink.register(this);
        CmdsCapability.register(this);
        CmdsApi.register(this);
        CmdsPlugin.register(this);
        CmdsScreen.register(this);
        CmdsApp.register(this);
        CmdsHub.register(this);
        CmdsWeb.register(this);
        CmdsBash.register(this);
        // ukernel（用户态内核 + AArch64/字节码解释器 + SELinux 策略）：与 bash 并列的原生引擎，
        // 终端里也装同一份（见 UkernelRunner.installIntoGuest）。
        CmdsUkernel.register(this);
        CmdsProbe.register(this);
        // CmdsSig 提供 sign（ APK 签名指纹）与 pkginfo extract（拷 base.apk）——
        // 此前只写了类、没进注册链，命令表里一直看不到。API 面核对脚本抓到的真缺口。
        CmdsSig.register(this);
        CmdsMeta.register(this);
        CmdsRga.register(this);
        CmdsUtil.register(this);
        CmdsStore.register(this);
        // 完整 CLI 基础命令：env / export / unset / which / man / jobs。
        CmdsCli.register(this);
        // 提权接线（本项目自加，非上游移植）：exec / priv。
        // 放在最后注册 —— 名字与上游命令表不冲突，但保持"先上游、后本项目"的顺序，
        // 便于日后与上游逐条比对时一眼看出多了哪两条。
        CmdPriv.register(this);
        // uid0（无 root 真机以 UID0 执行的分层方法矩阵）：一等公民，与 exec/priv 同属提权接线，
        // 把「真机 root / shell(2000) / proot -0 / ukernel guest」四层讲清，避免 AI 探索一半。
        CmdUid0.register(this);
        // ubuntu（Ubuntu 24.04 LTS 用户空间真执行，含真实 apt/dpkg/python3）：一等公民，走 ukernel 用户态内核 +
        // AArch64 解释器真跑 Ubuntu 官方 glibc ELF（assets/ukernel/userspace/ubuntu2404.pkg，112 官方包 + --persist-dir 持久层），
        // 无 rootfs / 无 proot，与终端 Alpine 和 --distro 画像严格区分。
        CmdUbuntu.register(this);
        // secpatch（安卓 8–17 公开安全修复对照，275 CVE / 275 份去重原始补丁 / 五方向）：
        // 与 ukernel 五能力面一一对应的只读补丁对照，AI 经 SeltranShell API `run` 可直接
        // 查询/检索/阅读原始 diff/SHA-256 校验，与 ubuntu / ukernel 同属一等公民。
        CmdSecPatch.register(this);
        // bootchain（Android 12–17 真内核 / bootloader / AVB·模块签名 / AIDL Binder / 完整 root /
        // init-boot 引导 / 分区 / 模块加载 / 构建系统）：与 ukernel/secpatch 并列的一等公民，
        // 经特权通道真机执行、原样回显，执行+权限+身份/请求/证明+读写删+随包真 AOSP 源码。
        CmdBootChain.register(this);
        // selinux（Android 12–17 SELinux 可执行机制）：门+执行+身份+请求+证明+读写删+随包真源码，
        // 经特权通道真机执行，与 bootchain 共用同一通道与随包真 AOSP 资产。
        CmdSelinux.register(this);
        // admit（Android 12–17 身份命牌本土化 → 身份请求令牌 + 握手协议 + 拒绝诊断 + 放行执行）：
        // 把「被拒任务」做成 why→handshake→token prove/verify→grant→run 闭环，锚定 Key Attestation /
        // KM_ATTESTATION_APPLICATION_ID / callingUid / selinuxfs access / su.cpp uid 白名单等真机制。
        CmdAdmit.register(this);
        // rompatch（Android 12–17 真机 factory / boot / init_boot / vendor_boot / vbmeta 完整修补引擎）：
        // 与 bootchain/secpatch/admit 并列的一等公民，探测→备份→解析→修补→写回→校验→还原完整闭环，
        // 锚定随包真 bootimg.h v0–v4 + avbtool.py + avb_vbmeta_image.h，通用适配国内/国际全安卓系统。
        CmdRomPatch.register(this);
    }

    /**
     * 跑一次启动脚本。由 UI 在首帧后调用，避免阻塞 onCreate。
     * 只跑一次，重进界面不会重复执行。
     */
    public String runInitIfNeeded() {
        if (mInitRan) return null;
        mInitRan = true;
        String init = mPrefs.loadInit();
        if (init == null || init.trim().isEmpty()) return null;
        return exec(init);
    }

    // ---- 访问器 ----

    public Context context() {
        return mCtx;
    }

    /** 持久化层，命令可直接使用 */
    public Prefs prefs() {
        return mPrefs;
    }

    public SysSettings settings() {
        return mSettings;
    }

    public PackageControl packages() {
        return mPkg;
    }

    public TelephonyControl telephony() {
        return mTel;
    }

    public com.seltran.shell.kit.SysControl control() {
        return mSys;
    }

    public List<String> history() {
        return mHistory;
    }

    public String var(String key) {
        return mVars.get(key);
    }

    public void setVar(String key, String value) {
        mVars.put(key, value);
        mPrefs.saveVar(key, value);   // 重启后还在
    }

    /** 删除环境变量（unset 命令用） */
    public String removeVar(String key) {
        String prev = mVars.remove(key);
        mPrefs.removeVar(key);
        return prev;
    }

    public Map<String, String> vars() {
        return java.util.Collections.unmodifiableMap(mVars);
    }

    /** CLI 补全：命令名、子命令、管道过滤器、别名、help 参数上下文感知。 */
    public CliComplete.Result complete(String line) {
        return CliComplete.complete(this, line);
    }

    // ==================================================================
    //  别名
    // ==================================================================

    public Map<String, String> aliases() {
        return mAlias;
    }

    public void setAlias(String name, String expansion) {
        mAlias.put(name, expansion);
        mPrefs.saveAlias(name, expansion);   // 重启后还在
    }

    public void removeAlias(String name) {
        mAlias.remove(name);
        mPrefs.removeAlias(name);
    }

    /**
     * 把命令行开头的别名展开成真实命令。
     * 只展开第一个 token，最多展开 5 层（防自己指向自己死循环）。
     */
    public String expandAlias(String line) {
        String cur = line;
        for (int depth = 0; depth < 5; depth++) {
            String[] tok = tokenize(cur);
            if (tok.length == 0) return cur;
            String exp = mAlias.get(tok[0]);
            if (exp == null) return cur;
            // 把别名后面的原参数接在展开结果后面
            StringBuilder sb = new StringBuilder(exp);
            for (int i = 1; i < tok.length; i++) sb.append(" ").append(tok[i]);
            String next = sb.toString();
            if (next.equals(cur)) return cur;
            cur = next;
        }
        return cur;
    }

    // ==================================================================
    //  上一条输出
    // ==================================================================

    public String lastOutput() {
        return mLastOutput == null ? "" : mLastOutput;
    }

    public void setLastOutput(String out) {
        mLastOutput = out == null ? "" : out;
    }

    // ==================================================================
    //  注册
    // ==================================================================

    public void register(Command cmd) {
        mCmds.put(cmd.name(), cmd);
    }

    public Map<String, Command> commands() {
        return mCmds;
    }

    /**
     * 命令总数的**唯一口径**。
     *
     * 以前 `app info` 和 `priv check` 各自数一遍（一个读 commands().size，
     * 一个读注册日志），报出 115 / 109 两个数，看起来像有一半命令没生效。
     * 凡是需要报"有多少条命令"的地方一律调这里，别再各数一遍。
     */
    public int commandCount() {
        return mCmds.size();
    }

    public Command find(String name) {
        return mCmds.get(name);
    }

    // ==================================================================
    //  语料源（rga 用）
    // ==================================================================

    /** 逐条回调：no 从 1 起（行号 / 序号），text 是整条可检索文本。 */
    public interface RowFn {
        void on(int no, String text);
    }

    /**
     * 可被 {@code rga} 检索的文本语料源。
     *
     * <h3>为什么是注册制，而不是 rga 自己去 new 各语料</h3>
     * 语料的事实源分散在不同层：命令表在 {@link Shell} 自己、系统提示词在
     * kit 包的 SeltranShellEngine、索引在 data/engine 的 SelapiAssets / SelapiIndex。
     * 如果 rga 逐个反向 import 去抓，一是 engine 包会反过来依赖 kit 包，
     * 二是每份语料会被 rga 再抄一遍 —— 抄的那一刻就埋下了漂移。
     * 注册制让**事实的持有者**自己交出视图，rga 只负责打分、排序、排版。
     *
     * <h3>each 为什么要收关键词</h3>
     * API 索引有 13 万行。不预筛就得把 13 万行物化成字符串交给 rga 打分，
     * 光分配就够卡一次终端。所以允许源用主关键词做**无损失**预筛 ——
     * AND 语义下，第一个词都不出现的行绝不可能命中。小语料直接忽略这个参数。
     */
    public interface DocSource {
        /** 源 id，用于 --src（cmd / prompt / limits …）。 */
        String id();

        /** 中文名，--src list 与分组标题用。 */
        String label();

        /** 人读规模，如 "108 条"。每次 --src list 现算，不写死。 */
        String size();

        /** 命中后建议的下一步命令；没有就返回 null。 */
        String hint();

        void each(String kw, RowFn fn);
    }

    /** 注册顺序即 rga 的默认分组顺序。 */
    private final Map<String, DocSource> mDocs = new LinkedHashMap<>();

    public void registerDocSource(DocSource src) {
        if (src != null) mDocs.put(src.id(), src);
    }

    public Map<String, DocSource> docSources() {
        return mDocs;
    }

    // ==================================================================
    //  清屏回调
    // ==================================================================

    public interface ClearListener {
        void onClear();
    }

    private ClearListener mClear;

    /** 终端 UI 注册进来，clear 命令才能真正擦掉屏幕 */
    public void setClearListener(ClearListener l) {
        mClear = l;
    }

    public void clear() {
        if (mClear != null) mClear.onClear();
    }

    // ==================================================================
    //  异步输出（watch 等后台任务用）
    // ==================================================================

    public interface OutputListener {
        void onOutput(String text);
    }

    private volatile OutputListener mOut;

    /**
     * 主线程 Handler。
     *
     * emit() 会被三类后台线程调用：
     *   · watch 的循环线程
     *   · propwatch 的属性轮询线程
     *   · death 的 Binder 死亡回调（跑在 Binder 线程上）
     *
     * 而 onOutput 最终是改 TextView、滚到底部 —— 这些只能在主线程做。
     * 所以这里统一切回主线程，调用方就不必各自操心了。
     */
    private static final android.os.Handler sMain =
            new android.os.Handler(android.os.Looper.getMainLooper());

    /** 终端 UI 注册进来，后台任务的输出才能实时刷到屏幕上 */
    public void setOutputListener(OutputListener l) {
        mOut = l;
    }

    /**
     * 异步输出一段文本。线程安全：任何线程都可以直接调。
     */
    public void emit(String text) {
        if (mOut == null || text == null) return;
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            // 已在主线程，直接回调，省一次 post 的延迟
            mOut.onOutput(text);
        } else {
            sMain.post(() -> {
                OutputListener l = mOut;
                if (l != null) l.onOutput(text);
            });
        }
    }

    // ==================================================================
    //  解析与执行
    // ==================================================================

    /**
     * 执行一行（可含管道、可含分号）。终端入口调这个。
     *
     * 支持两种组合：
     *   |  管道，把输出交给过滤器     service list | grep wifi | wc -l
     *   ;  顺序执行多条命令          sysinfo; ps; mem sys
     *
     * 例：settings list global | grep adb ; pm list | wc -l
     */
    public String exec(String line) {
        if (line == null) return "";
        String trimmed = line.trim();
        if (trimmed.isEmpty()) return "";
        mLastExitCode = 0;

        // 执行新命令前，先把可能正在跑的 watch 停掉。
        // 但 watch 自身会回调 exec，所以要排除掉，否则会把自己停掉。
        String firstTok = trimmed.split("\\s+")[0].toLowerCase();
        if (!mInternal && !firstTok.equals("watch")) {
            CmdsMeta.CmdWatch.stopIfRunning();
        }

        // 先按分号 / 换行切（引号内的分号与换行不切）：多行粘贴的命令清单逐条执行
        List<String> stmts = splitStatements(trimmed);
        String result;
        if (stmts.size() == 1) {
            String s = stmts.get(0).trim();
            result = (s.isEmpty() || s.startsWith("#")) ? "" : execOne(s);
        } else {
            StringBuilder sb = new StringBuilder();
            boolean first = true;
            for (int i = 0; i < stmts.size(); i++) {
                String s = stmts.get(i).trim();
                if (s.isEmpty() || s.startsWith("#")) continue;
                if (!first) sb.append("\n");
                sb.append(execOne(s));
                first = false;
            }
            result = sb.toString();
        }
        setLastOutput(result);
        return result;
    }

    /** 单条语句：含 | 走管道，否则直接执行 */
    private String execOne(String stmt) {
        if (stmt.indexOf('|') < 0) return run(stmt);
        return Pipeline.run(this, stmt);
    }

    /** 按 ; 或换行切分，引号内的 ; / 换行不切（多行粘贴 + bash heredoc 都成立） */
    private static List<String> splitStatements(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        char quote = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (c == quote) quote = 0;
                cur.append(c);
            } else if (c == '"' || c == '\'') {
                quote = c;
                cur.append(c);
            } else if (c == ';' || c == '\n') {
                out.add(cur.toString());
                cur.setLength(0);
            } else if (c == '\r') {
                // CRLF 的 \r 直接丢掉，避免粘进命令尾
            } else {
                cur.append(c);
            }
        }
        out.add(cur.toString());
        return out;
    }

    /**
     * 执行单条命令（不含管道）。
     * 支持引号包裹的参数：  settings put global my.key "a b c"
     */
    public String run(String line) {
        if (line == null) return "";
        String trimmed = line.trim();
        if (trimmed.isEmpty()) return "";

        mHistory.add(trimmed);
        if (mHistory.size() > 200) mHistory.remove(0);
        mPrefs.saveHistory(mHistory);

        // 别名展开（只对第一个 token，且不与内置命令重名时生效）
        String[] firstTok = tokenize(trimmed);
        if (firstTok.length > 0 && !mCmds.containsKey(firstTok[0].toLowerCase())
                && mAlias.containsKey(firstTok[0])) {
            trimmed = expandAlias(trimmed);
        }

        CmdLog.add("shell", trimmed);

        String[] tokens = tokenize(trimmed);
        String name = tokens[0].toLowerCase();

        String[] argv = new String[tokens.length - 1];
        System.arraycopy(tokens, 1, argv, 0, argv.length);
        // 环境变量插值：仅整 token 为 $VAR / ${VAR} 时展开（不碰 bash -c 脚本里的 $），
        // 让 export 设置的变量能被 sysprop get $KEY 这类命令真正用上。
        if (!name.equals("bash") && !name.equals("export") && !name.equals("unset")) {
            for (int i = 0; i < argv.length; i++) argv[i] = expandVar(argv[i]);
        }

        Command cmd = mCmds.get(name);
        if (cmd == null) {
            // 模糊提示：找名字相近的命令
            StringBuilder sb = new StringBuilder();
            sb.append("未知命令: ").append(name).append("\n");
            String guess = nearest(name, mCmds.keySet());
            if (guess != null) sb.append("你是不是想输入: ").append(guess).append("\n");
            // 拼错和「不知道叫什么」是两件事。前者靠编辑距离，后者只能按功能找 ——
            // 这里直接把按功能找的入口给出来，省掉一轮「输入 help 翻全表」。
            sb.append("按功能找命令: rga <关键词>（如 rga 截屏 / rga 短信）\n");
            sb.append("输入 help 查看全部命令");
            return sb.toString();
        }

        try {
            String out = cmd.exec(argv, this);
            return out == null ? "(无输出)" : out;
        } catch (CmdException e) {
            return "✘ " + e.getMessage();
        } catch (Throwable t) {
            Throwable root = t;
            while (root.getCause() != null) root = root.getCause();
            StringBuilder sb = new StringBuilder();
            sb.append("✘ ").append(root.getClass().getSimpleName());
            if (root.getMessage() != null) sb.append(": ").append(root.getMessage());
            sb.append("\n");
            // 权限被拒给一句明确解释，避免误以为是代码 bug
            if (root instanceof SecurityException) {
                sb.append("  → 这是服务端按 UID 拒绝的，属 signature/privileged 权限，")
                  .append("普通 App 拿不到。\n")
                  .append("  → 参考 README「想真正拿到 signature 权限」一节。");
            }
            return sb.toString();
        }
    }

    /** 按空白切分，双引号/单引号内的空白不切 */
    public static String[] tokenize(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        char quote = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else {
                    cur.append(c);
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (Character.isWhitespace(c)) {
                if (cur.length() > 0) {
                    out.add(cur.toString());
                    cur.setLength(0);
                }
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out.toArray(new String[0]);
    }

    /** 仅当整 token 是 $VAR 或 ${VAR} 时展开成环境变量值，其余原样返回。 */
    private String expandVar(String tok) {
        if (tok == null || tok.length() < 2 || tok.charAt(0) != '$') return tok;
        String key;
        if (tok.startsWith("${") && tok.endsWith("}")) {
            key = tok.substring(2, tok.length() - 1);
        } else {
            key = tok.substring(1);
        }
        if (!key.matches("[A-Za-z_][A-Za-z0-9_]*")) return tok;
        String v = mVars.get(key);
        return v == null ? "" : v;
    }

    /** 简单的编辑距离，用于未知命令时的纠错提示 */
    private static String nearest(String input, java.util.Set<String> candidates) {
        String best = null;
        int bestDist = Integer.MAX_VALUE;
        for (String c : candidates) {
            int d = distance(input.toLowerCase(), c);
            if (d < bestDist) {
                bestDist = d;
                best = c;
            }
        }
        return bestDist <= Math.max(2, input.length() / 3) ? best : null;
    }

    private static int distance(String a, String b) {
        int[][] dp = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) dp[i][0] = i;
        for (int j = 0; j <= b.length(); j++) dp[0][j] = j;
        for (int i = 1; i <= a.length(); i++) {
            for (int j = 1; j <= b.length(); j++) {
                dp[i][j] = Math.min(dp[i - 1][j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1),
                        Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1));
            }
        }
        return dp[a.length()][b.length()];
    }

    // ==================================================================
    //  参数校验小工具
    // ==================================================================

    /** 缺少参数时抛出带用法的错误 */
    public static String need(String[] argv, int index, String usage) {
        if (argv.length <= index) {
            throw new CmdException("缺少参数\n用法: " + usage);
        }
        return argv[index];
    }

    public static int needInt(String[] argv, int index, String usage) {
        String s = need(argv, index, usage);
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            throw new CmdException("参数必须是整数，收到: " + s);
        }
    }

    /** 支持 0x 前缀的十六进制 */
    public static int needIntHex(String[] argv, int index, String usage) {
        String s = need(argv, index, usage).trim();
        try {
            return s.toLowerCase().startsWith("0x")
                    ? Integer.parseInt(s.substring(2), 16)
                    : Integer.parseInt(s);
        } catch (NumberFormatException e) {
            throw new CmdException("参数必须是整数（支持 0x 前缀），收到: " + s);
        }
    }

    public static boolean needBool(String[] argv, int index, String usage) {
        String s = need(argv, index, usage).toLowerCase();
        if (s.equals("1") || s.equals("on") || s.equals("true") || s.equals("yes")) return true;
        if (s.equals("0") || s.equals("off") || s.equals("false") || s.equals("no")) return false;
        throw new CmdException("参数必须是 on/off/1/0/true/false，收到: " + s);
    }

    // ==================================================================
    //  输出格式化
    // ==================================================================

    /** 两列对齐输出 */
    public static String kv(String key, Object value) {
        return String.format("%-26s %s%n", key, String.valueOf(value));
    }

    /**
     * 按**显示宽度**补齐：汉字/全角标点占两格，ASCII 占一格。
     *
     * 为什么不直接 String.format("%-16s")：那按 char 数补，中文列会整体左偏，
     * 手机上看着像没对齐的表。超宽不截断（宁可错位也不丢信息）。
     *
     * 🔴 这是全引擎唯一的实现。以前 `perm faces` 里另抄了一份私有的，两份已经
     * 各改各的（一份加了超宽判断、另一份没有）—— 同一份事实写两遍必漂移。
     * 谁要对齐列都走这里，别再复制。
     */
    public static String padW(String s, int width) {
        int w = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            w += (c >= 0x1100 && c <= 0xFF60) ? 2 : 1;
        }
        StringBuilder sb = new StringBuilder(s);
        for (int i = w; i < width; i++) sb.append(' ');
        return sb.toString();
    }

    /** 生成 help 文本 */
    public String helpText() {
        StringBuilder sb = new StringBuilder();
        sb.append("可用命令（输入 help <命令> 看详细用法）\n");
        sb.append("─".repeat(60)).append("\n");
        for (Command c : mCmds.values()) {
            sb.append(String.format("  %-12s %s%n", c.name(), c.desc()));
        }
        sb.append("─".repeat(60)).append("\n");
        sb.append("元命令: help / clear / history\n");
        sb.append("提示: 长按输入框可粘贴；音量键上下翻历史\n");
        return sb.toString();
    }

    public String helpFor(String name) {
        Command c = mCmds.get(name.toLowerCase());
        if (c == null) return "没有这个命令: " + name;
        StringBuilder sb = new StringBuilder();
        sb.append(c.name()).append(" — ").append(c.desc()).append("\n");
        sb.append("用法:\n");
        for (String line : c.usage().split("\n")) {
            sb.append("  ").append(line).append("\n");
        }
        return sb.toString();
    }
}
