package com.seltran.shell.kit

import android.content.Context
import android.util.Log
import com.seltran.shell.kit.engine.Shell
import java.util.concurrent.TimeUnit

/**
 * SeltranShell —— 跑在 App 进程内的系统 shell。
 *
 * ## 它和内置 Linux 终端（`linux` 工具 / 终端页）不是一回事
 *
 * - 内置 Linux：proot 拉起一个 Alpine 用户态，命令是 **Linux 的**（ls/cat/apk…），
 *   碰不到 Android 系统服务。
 * - SeltranShell：不 fork 任何进程，命令**直接调 Android 的 Binder / AIDL**，
 *   看到的是设备真实的系统状态（sysprop / settings / dumpsys / service / binder），
 *   所以不需要 root、不需要 adb shell，也没有 `Runtime.exec`。
 *
 * 两条路互补：想在手机上跑脚本用 Linux；想读写系统设置、看服务、注入输入事件
 * 用 SeltranShell。系统提示词里已写明分工，避免模型混用。
 *
 * ## 为什么持有一份 applicationContext
 *
 * 工具分发入口 `Tools.execute(name, args)` 只有名字和参数、没有 Context，
 * 而引擎构造必须要 Context。这里沿用工程里 `LinuxBridge.init(appContext)` 的既有约定：
 * 启动时注入一次，之后各处直接调用。存的是 applicationContext，不会泄漏 Activity。
 *
 * ## 线程模型
 *
 * [Shell] 内部有可变状态（历史、别名、变量、SharedPreferences 写），**不是线程安全的**。
 * 所以这里用一把锁把所有命令串行化；且所有入口都不在主线程执行
 * （Settings / PackageManager 调用是跨进程 IPC，长命令能轻松超过 ANR 阈值）。
 *
 * ## AI 侧的额外约束
 *
 * [BLOCKED_FOR_AI] 里的命令是长驻/交互式的。对 AI 直接拒绝并说明该换什么命令 ——
 * 不用"超时后放弃"，因为超时之后那个线程还在跑，会把后续命令全堵在这把锁上。
 */
object SeltranShellEngine {

    private const val TAG = "SeltranShell"

    /** AI 侧单次回传上限。终端页不受限（人看得到滚动）。 */
    private const val MAX_AI_CHARS = 12_000

    /** 一次执行结果。 */
    data class RunResult(val ok: Boolean, val output: String, val exitCode: Int = 0)

    /**
     * 对 AI 拒绝的命令 → 该改用什么的建议。
     *
     * 判据不是"危险"而是"不会返回"：watch 在循环里自我刷新、death 挂 Binder 死亡回调、
     * sleep 直接把调用链堵住。这些在交互终端里合理，在工具调用里只会把会话拖死。
     */
    private val BLOCKED_FOR_AI = mapOf(
        "watch" to "watch 是长驻刷新（不返回），用于交互终端。要看即时状态请直接跑一次性命令，如 ps / dumpsys / sysinfo。",
        "propwatch" to "propwatch 是长驻轮询。要看当前值请用 sysprop get <键>。",
        "death" to "death 要等 Binder 死亡回调，可能永不返回。",
        "sleep" to "sleep 会阻塞整条工具调用链，直接连续调用下一条即可。",
        "clear" to "clear 只对终端界面有意义，对 AI 无输出。",
    )

    /**
     * 「有多少条命令」的**唯一口径文本**。
     *
     * 以前 `app info` 报 115、`priv check` 报 109 —— 两个数都没错，只是
     * 一个数「注册总数」，另一个数的是「AI 真能调到的」。同一个问题两个答案，
     * 只会让人以为有一半命令没装上。现在两处都调这个函数，
     * 把总数和被挡的 5 条一起说清楚，不再留解释空间。
     */
    fun commandStats(s: Shell): String {
        val total = s.commandCount()
        val blocked = BLOCKED_FOR_AI.keys.count { s.find(it) != null }
        return "$total 条（AI 可调 ${total - blocked}；$blocked 条长驻/无意义，工具链直接拒绝）"
    }

    /**
     * 即使是人在终端前，也要拒绝的命令 —— 它们可能**永不返回**。
     *
     * watch / sleep 不在此列：watch 起后台线程后立刻返回，sleep 上限 60 秒，
     * 在交互终端里都合理。propwatch 是条件变量上死等，death 等 Binder 死亡回调，
     * 两者都可能一辈子不返回，一旦占住引擎锁，整页就废了。
     */
    private val HARD_BLOCK_FOR_UI = setOf("propwatch", "death")

    @Volatile
    private var appCtx: Context? = null

    @Volatile
    private var shell: Shell? = null

    @Volatile
    private var initError: String? = null

    /**
     * 串行化所有命令：Shell 内部状态可变，且长命令不能并发抢锁。
     *
     * 用 ReentrantLock 而不是 `synchronized` —— 后者不可中断，
     * 一条卡死的命令会让这把锁永久不可用（见 [runLine] 的注释）。
     */
    private val lock = java.util.concurrent.locks.ReentrantLock()

    /** 初始化用的独立锁：避免初始化慢的时候把命令锁也占住。 */
    private val initLock = Any()

    /**
     * 引擎桥（anbash 回来调引擎命令）专用的独立 Shell 与锁。
     *
     * 不能复用主引擎锁：anbash 只能由 SeltranShell 的 `bash` 命令拉起（CmdsBash），
     * 此时主锁正被外层 `bash` 命令持有，外层在等 anbash 退出；桥线程再去
     * `lock.tryLock(100s)` = 互等死锁，anbash 被 20s 强杀（真机现象：
     * `bash -c 'app info'` / `hub` 直接挂到超时）。
     * 独立 Shell 实例有自己的锁和状态，构造后与主终端互不阻塞。
     */
    private val bridgeLock = java.util.concurrent.locks.ReentrantLock()

    @Volatile
    private var bridgeShell: Shell? = null

    @Volatile
    private var bridgeInitError: String? = null

    /** 桥内等锁上限：压在 anbash 的 20s 执行超时内，宁可快速报忙也不让整条命令被强杀。 */
    private const val BRIDGE_LOCK_WAIT_MS = 8_000L

    /**
     * 等锁最多多久。
     *
     * 必须**大于**单条命令的最长超时（重型服务 90 秒，见 PipeTransact.timeoutFor），
     * 否则一条正常但慢的 `dumpsys activity` 还在跑时，用户手快点了第二条，
     * 会立刻收到「上一条还没结束」——那是误报。
     *
     * 这个上限存在的意义只是：万一某条命令绕过了 PipeTransact 的超时（比如第三方
     * 阻塞调用），也不至于让页面永久卡住。
     */
    private const val LOCK_WAIT_MS = 100_000L

    /** 初始化失败的原因（成功则为 null），UI 用来如实展示为什么不可用。 */
    val lastInitError: String? get() = initError

    /** 由 App 启动时注入（对齐 `LinuxBridge.init` 的约定）。可重复调用。 */
    fun init(context: Context) {
        appCtx = context.applicationContext
    }

    /**
     * 拿到引擎实例（首次调用会做 HiddenApi 解除 + 注册 80 余条命令）。
     *
     * 必须在后台线程调用：构造过程会读 SharedPreferences、反射 framework 类。
     * 失败不抛给调用方，而是记在 [lastInitError] 并返回 null —— 让上层决定怎么提示。
     */
    fun ensure(): Shell? {
        shell?.let { return it }
        val ctx = appCtx ?: run {
            initError = "未注入 Context（App 未完成启动初始化）"
            return null
        }
        return synchronized(initLock) {
            shell?.let { return it }
            try {
                val s = Shell(ctx)
                shell = s
                initError = null
                installPromptSource(s)
                Log.i(TAG, "引擎就绪，已注册 " + commandStats(s))
                s
            } catch (t: Throwable) {
                initError = "${t.javaClass.simpleName}: ${t.message}"
                Log.e(TAG, "引擎初始化失败", t)
                null
            }
        }
    }

    /**
     * 执行一行命令（可含 `;` 串联与 `|` 管道），返回是否成功 + 输出。
     *
     * `ok` 的判据：引擎抛异常 / 输出以 `✘` 开头 / 未知命令 → false。
     * 这个判据来自引擎自己的错误格式（`Shell.run` 里统一以 "✘ " 打头），不是猜的。
     *
     * 🔴 锁必须能超时（真机故障 2026-12-05）。
     *    原来是 `synchronized(lock)` —— 不可中断。只要有一条命令永不返回
     *    （例如服务端 dump 挂住），这把锁就被永久占住，之后**所有**命令
     *    （包括 UI 的 priv / 自检 / 通道刷新）全部排队卡死，界面永远显示
     *    「执行中」，只能杀进程重进。改 ReentrantLock + tryLock(超时)：
     *    等不到就直接返回「上一条还没结束」，界面能自己恢复，用户也能重试。
     */
    fun runLine(line: String): RunResult = runLineTimed(line, LOCK_WAIT_MS)

    /** 拿到引擎桥专用 Shell（首次调用构造；失败原因记在 [bridgeInitError]）。 */
    private fun ensureBridge(): Shell? {
        bridgeShell?.let { return it }
        val ctx = appCtx ?: run {
            bridgeInitError = "未注入 Context（App 未完成启动初始化）"
            return null
        }
        return synchronized(initLock) {
            bridgeShell?.let { return it }
            try {
                val s = Shell(ctx, true)
                bridgeShell = s
                bridgeInitError = null
                s
            } catch (t: Throwable) {
                bridgeInitError = "${t.javaClass.simpleName}: ${t.message}"
                Log.e(TAG, "引擎桥 Shell 初始化失败", t)
                null
            }
        }
    }

    /**
     * 引擎桥入口：anbash 里找不到的本地命令（`app` / `hub` / `capability` …）
     * 经 [com.seltran.shell.kit.SeltranEngineBridge] 转到这里执行。
     *
     * 与 [runLine] 的差别只有执行主体：用独立 Shell + 独立锁，避免外层 `bash`
     * 命令持有主锁时互等死锁。判 ok 的规则与 [runLine] 完全一致。
     */
    fun runBridgeLine(line: String): RunResult {
        val s = ensureBridge() ?: return RunResult(
            false,
            "SeltranShell 初始化失败：${bridgeInitError ?: "未知原因"}",
            125,
        )
        val acquired = try {
            bridgeLock.tryLock(BRIDGE_LOCK_WAIT_MS, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!acquired) {
            return RunResult(
                false,
                "✘ 引擎桥忙（已等 ${BRIDGE_LOCK_WAIT_MS / 1000} 秒）：另一条经桥执行的命令还没结束",
                125,
            )
        }
        return try {
            val raw = s.exec(line)
            val text = raw?.trimEnd().orEmpty()
            val failed = text.startsWith("✘") || text.startsWith("未知命令")
            val code = s.getLastExitCode()
            // 退出码以 Shell 记录的真实 code 为准（如 ukernel 42），
            // 否则按文本失败态给 1，保证 anbash 的 $? 不再恒为 0。
            val exit = if (code != 0) code else if (failed) 1 else 0
            RunResult(!failed, text.ifBlank { "（无输出）" }, exit)
        } catch (t: Throwable) {
            Log.e(TAG, "桥执行失败: $line", t)
            RunResult(false, "✘ ${t.javaClass.simpleName}: ${t.message}", 125)
        } finally {
            bridgeLock.unlock()
        }
    }

    /**
     * 统一执行入口：让 SeltranShell 同时是「系统接口 shell」与「ADB shell 终端」。
     *
     * 分流规则（融合模式下）：
     *   · 首词命中内置命令表或别名 → 走进程内 AIDL 引擎（无需任何通道，权限边界清晰）；
     *   · 其余任何标准 shell 命令（ls / pm / logcat / sh -c / python3 …）→ 走提权通道
     *     以 shell(2000) / root 身份执行，管道/重定向/多行由真 sh 自己处理。
     *   · 无可用通道时如实说明，并提示系统接口命令仍可用。
     *
     * [forceAdbShell] = true 时整行一律走 ADB shell（纯 ADB shell 终端模式）。
     */
    fun runUnified(line: String, forceAdbShell: Boolean = false): RunResult {
        val c = line.trim()
        if (c.isEmpty()) return RunResult(true, "")
        val head = c.split(Regex("\\s+"), limit = 2)[0].lowercase()
        val s = ensure()
        val isBuiltin = s != null && (s.find(head) != null || s.aliases().containsKey(head))
        if (!forceAdbShell && isBuiltin) return runLine(line)
        // ADB shell 分支超时由通道控制（execTagged），不套进程内 blockedReason
        val r = com.seltran.shell.ShellPrivilege.exec(c)
        return if (r.ok) {
            RunResult(true, r.output.ifBlank { "(无输出)" })
        } else {
            RunResult(
                false,
                "✘ ADB shell 未执行：$c\n${r.output}\n" +
                    "  提示：若没有可用提权通道，可在顶栏「通道」条点授权 Shizuku / 补授权限；" +
                    "系统接口命令（sysinfo / settings / service / dumpsys …）不依赖通道，可直接用。",
            )
        }
    }

    private fun runLineTimed(line: String, lockWaitMs: Long): RunResult {
        val s = ensure() ?: return RunResult(
            false,
            "SeltranShell 初始化失败：${initError ?: "未知原因"}\n" +
                "最常见原因是本 ROM 禁止解除隐藏 API 限制（可看 README 的「想真正拿到 signature 权限」一节）。",
        )
        val acquired = try {
            lock.tryLock(lockWaitMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!acquired) {
            return RunResult(
                false,
                "✘ 上一条命令还没结束（已等 ${lockWaitMs / 1000} 秒）\n" +
                    "  · 多半是那条命令卡在某个系统服务里没返回\n" +
                    "  · 可以直接再点一次重试；如果一直这样，杀掉 App 重进即可\n" +
                    "  · 想避开这类命令：不要 dump 那些不回数据的服务，用 exec 走 shell 通道更稳",
            )
        }
        return try {
            val raw = s.exec(line)
            val text = raw?.trimEnd().orEmpty()
            val failed = text.startsWith("✘") || text.startsWith("未知命令")
            RunResult(!failed, text.ifBlank { "（无输出）" })
        } catch (t: Throwable) {
            Log.e(TAG, "执行失败: $line", t)
            RunResult(false, "✘ ${t.javaClass.simpleName}: ${t.message}")
        } finally {
            lock.unlock()
        }
    }

    /**
     * AI 工具入口：在 [runLine] 之上加三道闸。
     *
     * 1. 长驻命令拒绝（见 [BLOCKED_FOR_AI]）；
     * 2. 输出截断到 [MAX_AI_CHARS]，头尾各留一半 —— 系统命令输出常是
     *    "一大段头部 + 关键结论在尾部"，只留头会丢掉最后的状态行；
     * 3. 无论成败都带上命令原文，便于模型回看自己是不是参数写错了。
     */
    /**
     * 这条命令是不是长驻/阻塞型（不该在交互路径上跑）。
     *
     * 对 AI 由 [runForAi] 直接拒绝；对**页面**同样要挡 ——
     * 页面原先直接调 [runLine] 绕过了这张表，于是在输入框敲 `watch`
     * 会真的进循环、`sleep 60` 会真的卡 60 秒，界面就一直「执行中」。
     *
     * @return 拒绝理由；可以执行则返回 null
     */
    fun blockedReason(cmd: String): String? {
        val head = cmd.trim().split(Regex("\\s+")).firstOrNull()?.lowercase().orEmpty()
        if (head.isEmpty()) return null
        // watch stop 是合法的一次性调用，要放行
        if (head == "watch" && cmd.trim().split(Regex("\\s+")).getOrNull(1) == "stop") return null
        return BLOCKED_FOR_AI[head]
    }

    /**
     * 这条命令是不是长驻/阻塞型。
     *
     * 两档语义，别混：
     *   - 对 **AI**：整张 [BLOCKED_FOR_AI] 都拒绝 —— 工具调用链等不起，一个 sleep 60
     *     就能把整轮对话拖住，而且事后没有任何输出价值。
     *   - 对**交互页面**：只拒绝真会**永不返回**的（propwatch 轮询、death 等 Binder
     *     死亡回调）。watch 虽然叫"循环"但它是起后台线程后立刻返回，
     *     sleep 被限制在 1~60 秒，两者在终端里都是合理的，不该拦。
     *
     * 页面原先直接调 [runLine]，完全没有这道检查，于是 propwatch 一点
     * 就把引擎锁永久占住、界面永远「执行中」。
     *
     * @param interactive true = 人坐在终端前，false = AI 工具调用
     * @return 拒绝理由；可以执行则返回 null
     */
    fun blockedReason(cmd: String, interactive: Boolean): String? {
        // 旧实现只看整行首个 token：`ls; propwatch`、`echo x | death`、`a | propwatch &
        // ` 这类多段命令会把危险命令藏在 ; | & 换行或 $() 子壳后面，全部绕过黑名单。
        // 现在按 shell 分隔符拆段，每段首 token 都过一遍黑名单。
        for (seg in cmd.split(Regex("[;&|\\n()`]"))) {
            val parts = seg.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
            val head = parts.firstOrNull()?.lowercase().orEmpty()
            if (head.isEmpty()) continue
            // watch stop 是合法的一次性调用，放行
            if (head == "watch" && parts.getOrNull(1) == "stop") continue
            if (interactive && head !in HARD_BLOCK_FOR_UI) continue
            BLOCKED_FOR_AI[head]?.let { return it }
        }
        return null
    }

    fun runForAi(line: String): String {
        val cmd = line.trim()
        if (cmd.isEmpty()) return "错误：命令为空。"
        blockedReason(cmd, interactive = false)?.let { why ->
            return "已拒绝执行 `$cmd`：$why"
        }
        val r = runLine(cmd)
        val body = if (r.output.length <= MAX_AI_CHARS) r.output else {
            val half = MAX_AI_CHARS / 2
            r.output.take(half) +
                "\n\n…[中间省略 ${r.output.length - MAX_AI_CHARS} 字符]…\n\n" +
                r.output.takeLast(half)
        }
        val status = if (r.ok) "成功" else "失败"
        // 权限被 uid 拒是**最容易误判**的一种失败：模型常把它当成"命令写错了"反复改参数。
        // 这里直接把它翻译成下一步该做什么（要么 exec 走通道，要么 priv grant 补权限）。
        val hint = if (!r.ok && looksLikeUidDenial(r.output)) {
            "\n\n[提示] 这是被本 App 的 uid 拒绝的（不是参数写错）。两条出路：\n" +
                "  1) 用 `exec <同一件事的 shell 命令>` 借 Shizuku / root / 无线调试 ADB 以 shell 身份执行；\n" +
                "  2) 用 `priv grant` 补授宿主权限（DUMP / WRITE_SECURE_SETTINGS / READ_LOGS 等），补完再跑一次。\n" +
                "  当前通道：" + com.seltran.shell.ShellPrivilege.describe()
        } else ""
        return "$status：`$cmd`\n$body$hint"
    }

    /** 输出像不像「权限不够」。只认那几种真会出现的字样，不做宽泛的 contains。 */
    private fun looksLikeUidDenial(out: String): Boolean {
        val s = out.lowercase()
        return s.contains("securityexception") ||
            s.contains("permission denied") ||
            s.contains("requires android.permission") ||
            (s.contains("neither user") && s.contains("nor current process has"))
    }

    /** 命令清单（名称 + 一句话说明）。首次调用会初始化引擎，请放在后台线程。 */
    fun commandList(): List<Pair<String, String>> {
        val s = ensure() ?: return emptyList()
        return s.commands().values.map { it.name() to it.desc() }
    }

    /** CLI 补全结果 */
    data class Completion(val start: Int, val end: Int, val prefix: String, val candidates: List<String>)

    /** 对整行做上下文感知补全（命令名 / 子命令 / 管道过滤器 / 别名 / help 参数）。 */
    fun complete(line: String): Completion {
        val s = ensure() ?: return Completion(0, line.length, line, emptyList())
        return try {
            val r = s.complete(line)
            Completion(r.start, r.end, r.prefix, r.candidates)
        } catch (t: Throwable) {
            Completion(0, line.length, line, emptyList())
        }
    }

    /** 补全后把候选填入一整行 */
    fun applyCompletion(line: String, c: Completion, pick: String): String =
        line.substring(0, c.start) + pick + line.substring(c.end.coerceAtMost(line.length))

    /** 单条命令的完整用法。 */
    fun helpFor(name: String): String {
        val s = ensure() ?: return "SeltranShell 不可用：${initError ?: "未知原因"}"
        return try {
            s.helpFor(name)
        } catch (t: Throwable) {
            "取用法失败：${t.javaClass.simpleName}: ${t.message}"
        }
    }

    /** 全部命令的速查表。 */
    fun helpText(): String {
        val s = ensure() ?: return "SeltranShell 不可用：${initError ?: "未知原因"}"
        return try {
            s.helpText()
        } catch (t: Throwable) {
            "取帮助失败：${t.javaClass.simpleName}: ${t.message}"
        }
    }

    // ════════════════════════════════════════════════════════════════
    // 提权接线（Shizuku / root / 无线调试 ADB / 常驻服务）
    // ════════════════════════════════════════════════════════════════

    /**
     * 五条提权通道的现状。**阻塞**（含回环 connect 与 su 探测），只能在工作线程调用。
     */
    fun privilegeChannels(): List<com.seltran.shell.ShellPrivilege.Channel> =
        com.seltran.shell.ShellPrivilege.channels()

    /** 一行摘要：`Shizuku + 无线ADB 可用` / `无可用特权通道`。 */
    fun privilegeSummary(): String = com.seltran.shell.ShellPrivilege.describe()

    /** 宿主权限现状（一条一条，含补不了的那些）。 */
    fun hostPermissions(): List<com.seltran.shell.ShellPrivilege.PermRow> {
        val ctx = appCtx ?: return emptyList()
        return com.seltran.shell.ShellPrivilege.hostPermissions(ctx)
    }

    /** 经通道补授宿主权限；逐条回传成败。阻塞（跨进程 IPC），工作线程调用。 */
    fun grantHostPermissions(): List<com.seltran.shell.ShellPrivilege.GrantResult> {
        val ctx = appCtx ?: return emptyList()
        return com.seltran.shell.ShellPrivilege.grantHost(ctx)
    }

    /** 进程内自检：哪几项权限实际被 uid 拦住。阻塞，工作线程调用。 */
    fun selfCheck(): List<com.seltran.shell.ShellPrivilege.Probe> =
        com.seltran.shell.ShellPrivilege.selfCheck()

    /**
     * AI 侧：以通道身份执行一条 shell 命令。
     *
     * 与 [runForAi] 的区别只在**身份**：这里是 shell(2000)/root(0)，那边是本 App uid。
     * 输出里必须带上实际跑成的通道名 —— 同一个 `rm` 在 uid 2000 与 uid 0 下结论不同，
     * 谎报身份会让人误判权限边界。
     */
    fun execPrivilegedForAi(cmd: String): String {
        val c = cmd.trim()
        if (c.isEmpty()) return "错误：命令为空。"
        val r = com.seltran.shell.ShellPrivilege.exec(c)
        return if (r.ok) {
            val body = if (r.output.length <= MAX_AI_CHARS) r.output else {
                val half = MAX_AI_CHARS / 2
                r.output.take(half) + "\n\n…[中间省略 ${r.output.length - MAX_AI_CHARS} 字符]…\n\n" + r.output.takeLast(half)
            }
            "成功：`$c`（通道：${r.via}）\n$body"
        } else {
            "失败：`$c`（没有任何特权通道能执行）\n" + r.output
        }
    }

    /** AI 侧：通道状态文本。 */
    fun privilegeStatusForAi(): String {
        val rows = privilegeChannels()
        if (rows.isEmpty()) return "通道探测失败（可能是 su 探测或 Shizuku 未安装导致的异常，详见 logcat）"
        return buildString {
            append("提权通道（任意一条可用即可，不需要同时开）：\n")
            rows.forEach { c ->
                append(if (c.ready) "✔ " else "· ").append(c.label)
                append("：").append(if (c.ready) "可用" else "不可用")
                append(" — ").append(c.detail).append('\n')
            }
            append("\n当前：").append(privilegeSummary())
        }.trimEnd()
    }

    /** AI 侧：补授宿主权限。 */
    fun grantHostForAi(): String {
        if (!com.seltran.shell.ShellPrivilege.hasAny()) {
            return "没有任何提权通道，无法补授。\n" + com.seltran.shell.ShellPrivilege.hint()
        }
        val rows = grantHostPermissions()
        if (rows.isEmpty()) return "未注入 Context 或没有可补权限"
        val ok = rows.filter { it.ok }
        val bad = rows.filterNot { it.ok }
        return buildString {
            append("宿主权限补授：成功 ").append(ok.size).append(" 项")
            if (ok.isNotEmpty()) append("（").append(ok.joinToString { it.name }).append("）")
            if (bad.isNotEmpty()) {
                append("；失败 ").append(bad.size).append(" 项：")
                bad.forEach { append("\n  · ").append(it.name).append(" — ").append(it.detail) }
            }
        }
    }

    /** 历史（最近 200 条，持久化在 prefs）。 */
    fun history(): List<String> {
        val s = ensure() ?: return emptyList()
        return try {
            s.history().toList()
        } catch (t: Throwable) {
            emptyList()
        }
    }

    /**
     * 把「系统提示词」注册成 rga 的一个语料源。
     *
     * 为什么由这里注册、而不是让 CmdsRga 直接调 [promptSection]：
     * engine 包不该反过来依赖 kit 包（kit 已经依赖 engine）。这份文本的
     * 唯一持有者是这个对象，那交出视图的责任也在它这里。要是这里忘了注册，
     * `rga --src list` 会明明白白少一行 —— 缺接线要看得见，不能静默空着。
     *
     * 跳过「已注册命令：…」那一行：它把上百个命令名拼在一行里，命令名搜索
     * 必然命中的同时给不出任何定位价值，而命令已经由 cmd 源逐条覆盖。
     */
    private fun installPromptSource(s: Shell) {
        s.registerDocSource(object : Shell.DocSource {
            override fun id(): String = "prompt"

            override fun label(): String = "系统提示词"

            override fun size(): String = promptSection().count { it == '\n' }.let { "${it + 1} 行" }

            override fun hint(): String = "AI 看到的原文；改口径要改代码"

            override fun each(kw: String?, fn: Shell.RowFn) {
                val lines = promptSection().split("\n")
                lines.forEachIndexed { i, line ->
                    if (line.isBlank()) return@forEachIndexed
                    if (line.startsWith("- 已注册命令")) return@forEachIndexed
                    // 正文在前、行号在后：布局即权重，正文命中才拿得到前缀高分
                    fn.on(i + 1, "$line · L${i + 1}")
                }
            }
        })
    }

    /**
     * 系统提示词里的能力段。
     *
     * 只写"是什么 + 什么时候用 + 怎么调"，不罗列参数细节 —— 模型需要细节时
     * 用 `seltranshell help <命令>` 自查（工具已支持）。
     *
     * 🔴 这里**绝不调用 ensure()**：提示词是在主线程拼的（ChatViewModel.historyUpTo），
     * 而构造 Shell 要反射 framework、读 SharedPreferences，放主线程会卡住发送。
     * 引擎已就绪就顺带列出命令名；还没初始化就只给能力描述，不影响可用性。
     */
    fun promptSection(): String {
        val names = shell?.commands()?.values?.map { it.name() }.orEmpty()
        return buildString {
            append("【SeltranShell 系统能力】工具名 seltranshell，动作 run / help / list / exec / priv。")
            append("它在 App 进程内直接调 Android Binder/AIDL，不 fork 进程、不需要 root 或 adb：")
            append("读写 sysprop、settings 三表、dumpsys 任意服务、直接 transact 任意 binder 方法、")
            append("反射调 framework、注入 input 事件、改分辨率/亮度/夜间模式、查权限与 AppOps、")
            append("强停/启停/授予权限，以及电池/温度/传感器/存储/网络/显示信息。")
            append("\n- **内容与个人数据**（这些不是「读不到」，只是要用户授权）：")
            append("`content query` 一条命令覆盖联系人/日历/通话记录/短信/媒体")
            append("（别名 contacts、calendar、calllog、sms、media_images…，`content aliases` 看全部）；")
            append("拍照数据用 `camera`，锁屏用 `keyguard`，闹钟用 `alarm`，输入法用 `ime`，")
            append("发短信用 `sms`，拨号用 `tel`，蓝牙用 `bt`，录音用 `mic`，悬浮窗用 `overlay`，")
            append("画中画用 `pip`，传感器读数用 `sensor read`，全屏通知用 `notify full`。")
            append("\n- **连通性与系统面**：`wifi`（state/info/scan/ip/link，扫热点前注意定位总开关）、")
            append("`loc`（定位开关/provider/最后已知位置，那是**缓存**不是实时）、`nfc`、")
            append("`traffic`（TrafficStats，**零权限**，自开机累计）、`tts speak`（语音播报）、")
            append("`datetime`（时间/时区/12-24 制）、`navmode`（三键/两键/手势）、")
            append("`bgact start`（后台起界面，先 `bgact check` 看有没有悬浮窗豁免）。")
            append("\n- 🔴 **用任何需要「特殊授权」的能力之前，先跑 `capability`**：")
            append("它会逐项判真值并给出开法。悬浮窗、精确闹钟、电池白名单、使用情况访问、")
            append("所有文件访问、通知监听、无障碍这七类**不走 checkSelfPermission**，")
            append("用 `perm self` 查永远显示「没有」——那不是结论，那只是「没这条记录」。")
            append("`capability` 说 ✘ 时可用 `capability open <项>` 直接跳系统设置页让用户开。")
            append("\n- 两类不同的事必须分开说：「设备根本没有这个能力」（硬件不支持/版本太低）")
            append("和「有，但用户还没在设置里打开」。后者能开、只是没开，")
            append("说成「系统不给」会让用户直接放弃。")
            append("\n- 调这些遇到 SecurityException 时：**是用户还没授权，不是系统不给**。")
            append("先 `perm faces` 看那个面的「声明/自检」，把缺哪一项、去哪授权说清楚，")
            append("不要说成「Android 限制」「做不到」。")
            append("\n- 与 linux 工具的区别（别混用）：linux 是 proot 里的 Alpine，管文件与脚本；")
            append("seltranshell 管 Android 系统本身。问「现在什么设置 / 哪个服务 / 什么权限」用 seltranshell；")
            append("问「算一下 / 处理文件 / 跑脚本」用 linux。")
            append("\n- 🔴 **写任何 Android API 调用之前，先跑 `api check <类名或方法名>`**。")
            append("索引里躺着 132,572 条唯一 API 的五层签名归属与 API 区间（API 24-36）。")
            append("凭记忆写 API 名会编译报错——本项目真实踩过好几次：")
            append("`Settings.Secure.INPUT_METHOD` 真名是 DEFAULT_INPUT_METHOD；")
            append("`CameraManager.getTorchMode` 不在任何签名层；")
            append("`ACTION_REQUEST_SCHEDULE_EXACT_ALARM` 定义在 Settings 不在 AlarmManager。")
            append("\n  · `api check <名字>` 退 0 = public 层可编译；退 1 = 只有 system/module-lib 层有，")
            append("public 编译不到（这就是「签名层 ≠ 实现层」，不是「系统不给」）。")
            append("  · `api class <关键词>` 查类（层并集 + API 区间 + 成员数）；")
            append("`api sig <关键词>` 查具体签名；`api limits [面] [--tier T1..T6]` 查某个能力面为什么受限。")
            append("\n- 🔴 **浏览器完整自动化 `web`**：`web example.com` 打开（不像网址就当搜索词），")
            append("`web js <脚本>` / `web click <选择器|文本>` / `web type <选择器> <文本> enter` /")
            append("`web scroll <dy>` / `web text` / `web tab new|next|prev|close|list` / `web back|forward|reload`。")
            append("**一次做多步优先 `web raw '{\"actions\":[...]}'`** —— 整批透传给 BrowserAutomation，")
            append("它每步都会 resync 当前活动标签的内核（新建/切换标签后旧引擎会失效），")
            append("单步失败只回 ok:false，不会废掉整批。返回是 JSON，截图 base64 在 shell 里省略，")
            append("要真图请用对话里的 browser 工具（走图片通道）。")
            append("\n- 🔴 **全子系统入口 `hub`**：直接敲 `hub` 看目录，再 `hub <子系统>` 看状态。")
            append("覆盖 browser（内置浏览器标签/地址）、box（脚本匣）、flow（工作流）,")
            append("task（定时任务）、adb（提权通道）、mcp（连接器）、skill（技能）、kaleido（工具包运行时）、")
            append("model（主模型配置）、fmodel（功能模型）、agent（子代理）、domain（域名与远程连接）、")
            append("proactive（主动能力）、voice（语音/TTS）、soul（灵魂注入）、tools（全部工具来源）。")
            append("\n  模型 key、MCP 鉴权头、OAuth 令牌**一律只报是否已配置**，绝不回显 —— 终端输出会进会话历史。")
            append("\n- 🔴 **所有工具调用统一走 `app call <工具名> '<argsJson>'`**：它和对话、语音、自动化")
            append("走的是同一个 `ToolDispatch` 分发入口（13 工具族全部可达，不经 AI 会话也能用）。")
            append("`app sources` 看来源与授权，`app tools` 看具体工具名；")
            append("明确拒绝 app call seltranshell 本身（会形成工具调用死循环）。")
            append("\n- **Seltran 自身 `app`**：`app info` 看包名/版本/构建戳/签名指纹（可拿来核对装的是哪一版），")
            append("`app sources` / `app tools` 看设置页同款的工具来源与授权状态，")
            append("`app call <工具名> '<argsJson>'` 走**同一个**工具分发入口执行 Seltran 自己的工具。")
            append("它明确拒绝调用 seltranshell 自身 —— 那会把工具循环套成死循环。")
            append("\n- **后台虚拟屏 `screen`**（Shower）：`screen status` 看服务端错误 / displayId / 画面尺寸，")
            append("`screen start [宽 高 dpi]` 起服务并建屏，`screen launch <包名>` 在虚拟屏里开 App，")
            append("`screen tap/swipe/key` 注入输入，`screen shot [文件名]` 只截**虚拟屏**画面（不是物理屏）。")
            append("输入前先 `screen status` 确认画面已就绪；这些操控在专用线程 + 限时等待里跑，不会占住 Binder 主线程。")
            append("\n- **插件（两条通道，别混）**：`plugin list [--tools]` 查 APK 插件")
            append("（manifest 声明 com.seltran.plugin 的那些）、`plugin call <包名> <工具> '<argsJson>'`")
            append("直调它的能力 Provider；`plugin defs` 看暴露给 AI 的工具定义。")
            append("\n  同签名官方插件是**另一条路**：`plugin official` 看已装、`plugin official probe <apk>`")
            append("装前按签名+入口预检、`plugin official install <apk>` 装进私有目录；`plugin sig` 看钥匙指纹。")
            append("签名不符不是错误，probe 会标 legacy 并让你改走 plugin install（普通 APK 插件）。")
            append("\n- **`bash` 是安卓原生 shell**（Anbash，原创 C11 实现，免 rootfs、免 proot）：")
            append("`bash -c '<脚本>'` 跑一段；它自己解析语法，不是 bash/mksh 的移植或包装。")
            append("需要 apk/npm/pip 那种生态请用终端（Alpine+proot）；只跑一段 shell 逻辑用 bash 更快。")
            append("它要求 Android 9+（依赖 bionic 的 glob(3)），低版本会明确告诉你原因。")
            append("\n- **shell 环境与离线手册**（6 条交互式 CLI 命令）：`env [前缀]` 列持久化 shell 变量、")
            append("`export KEY=VALUE` 写入并持久化（重启 App 仍在）、`unset KEY...` 删除、`which <命令>` 定位内置命令")
            append("并给一句话用法（`which -a` 列全部）、`man [命令]` 看分类手册（不带命令名列全表）、")
            append("`jobs` 看 watch/propwatch 后台任务。忘参数先 `man <命令>` / `which <名字>`，不必靠猜。")
            append("\n- **SeltranShell 融合 ADB shell**：SeltranShell 页顶栏可在「融合 / ADB」间切换。")
            append("融合模式下内置命令与别名走进程内引擎，其余标准 shell 命令自动借特权通道")
            append("（Shizuku / root / 无线 ADB / USB ADB）以 shell(2000) 执行；ADB 模式强制全部走该通道。")
            append("命令里带管道 / 重定向 / `&&` 等 shell 元字符时，交给 `exec sh -c '<整条命令>'` 由真 sh 解析。")
            append("\n- **终端（Alpine + proot）内置 `sel` / `seltranshell` CLI**：两个同名脚本是通往 SeltranShell 引擎的桥，")
            append("`sel <命令...>` 把整行 base64url 编码后走 127.0.0.1 本地 HTTP 桥 `/exec` 交给 App 进程内引擎执行，")
            append("延迟约 26ms。它**不是** Alpine 本地命令：`sel bash -c` 跑的是 App 侧 anbash，")
            append("`sel exec` 走 shell(2000) 特权通道，`sel ukernel` 走 App 侧 ukernel；Alpine 的 cwd/env 不传递。")
            append("业务错误回 HTTP 400 使 `sel` 退出码为 1，可用 `$?` 判成败；复杂嵌套引号把整条命令作单个参数")
            append("`sel \"...\"` 或 `sel \"exec sh -c '...'\"` 以避开 `$*` 拼接的引号边界；输出已补尾换行。")
            append("终端支持多会话（各自存档输出/历史/草稿，底层单 PTY，切换会重建 PTY 终止前台进程但输出不丢）。")
            append("在 Alpine 脚本里可用 for / 管道 / 命令替换批量编排 `sel settings/exec/dumpsys/pm/content`，")
            append("把 Linux 工具链（jq/python/grep）与 Android 系统能力混合起来用。")
            append("\n- **`ukernel` 是用户态「解释器 + 内核」**（android-ukernel，免 root / 免刷机 / 免内核模块）：")
            append("`ukernel profiles` 看 Android 8.0(API 26)~17(API 37) 的 12 代内核/GKI/sepolicy/policyvers 画像；")
            append("`ukernel run [--api N] [--permissive] <程序.ukl>` 跑 .ukl 字节码 VM（用户态 Linux arm64 syscall")
            append("仿真 + SELinux AVC 策略决策 + type=1400 审计）；`ukernel run --arm64 [--arm64-dis|--arm64-trace]")
            append("<程序.s|.elf>` 用标准 AArch64 (A64) 机器码解释器跑（可 `--arm64-emit out.bin` 导出 raw 编码）；")
            append("`--arm64-bin --arm64-entry 0x..` 装载 raw；`ukernel --selftest` 内建自检（本版已移除示例样本，验证走内建自检与真实程序）；")
            append("`ukernel policy [API]` 看策略文件。它**不是**真机内核：回答「某代 Android 上这条 SELinux 访问会不会被拦 /")
            append("这个 syscall 返回什么 errno」用它；查这台真机现在的状态仍用 sysprop/dumpsys/service 等命令。")
            append("\n- 🔴 **ukernel 新增能力（x86-64 / 虚拟 GPU / 能力指纹 / 内核哈希 / 持久 overlay）**：")
            append("`--x86 <prog.elf>` 把 x86-64 静态 ELF 翻译成 A64 机器码双通道执行（透传 stdout 与退出码；`--x86-dis` 反汇编、`--x86-emit-image` 导出约 256MiB 镜像慎用）；")
            append("用户态扩展入口：Windows PE32+（`--windows [--env K=V]... [--cwd C:\\sub] <prog.exe> -- 参数` 走 x86-64 翻译面，`--nt`/`--pe-arm64` 走 ARM64 PE trap 面；`ukernel nt|windows [Program]` 无程序打印能力面）；")
            append("Darwin/iOS（`--ios`/`--macho`/`--distro ios`，`ukernel ios [--arm64 <mach-o>]` 加载 arm64 Mach-O，XNU 入口/XNU 能力面，dyld 为 stub、非完整 iOS 运行时）；")
            append("软件 vGPU（is_real=0，`/dev/uk_gpu`、GLES/Vulkan HAL、fence/submit，私有 1065/1066/1068/1091），`--hw-chan interp|native|auto` 选双通道、`--allow-control` 允许 guest 声明设备，`ukernel gpu-displays [1|2]` / `--channel-arb-selftest` 验；")
            append("`ukernel caps` / `--cap-info` 看能力指纹（priv_max=1091、dev-call、kernel-hash-sha256）；`--kernel-hash`/`--kernel-hash-register`/`--kernel-hash-verify`/`--kernel-hash-selftest` 内核镜像哈希登记校验（非签名）；")
            append("`--persist-dir <dir>` 持久 overlay（写时拷贝上层，重启保留，`--persist-reset` 工厂重置），`--android17` Android17 boot 画像，`--avc-stats`/`--finding-export` 审计；")
            append("帮助入口 `ukernel gpu` / `ukernel x86` / `ukernel hash` / `ukernel persist`（终端侧同样有）。")
            append("\n- 🔴 **ukernel 完整安卓对齐能力面（新合入，只读校验/解析/模型，三处入口 SeltranShell / Ubuntu / 终端对等）**：")
            append("`ukernel avb [info|verify] <镜像> [分区...]`（AVB 2.0 vbmeta 头/描述符/RSA 验签）、`ukernel apex [info|verify] <.apex>`（APEX 包四件套 + payload AVB + pubkey 绑定）、")
            append("`ukernel vintf [info|check] <manifest> [matrix]`（VINTF HAL 清单/兼容性）、`ukernel ota <脚本>`（OTA A/B 槽状态机 + postinstall/Virtual A/B）、`ukernel input <脚本>`（InputFlinger 派发/多指/注入权限门）、")
            append("`ukernel module <模块> [cert=.. chain=.. crl=.. ocsp=.. policy=..]`（内核模块签名验真）、`ukernel identity selftest|verify|keystore`（身份请求证明 X.509 P-256 自有测试根 + 密钥库，恒 SOFTWARE(0) 不伪造 TEE）、")
            append("`ukernel selinux-api <op>`（libselinux 形 API + 策略请求，只放行）、`ukernel gpu-displays [1|2]`（双显示，无参自检）、`ukernel avc-stats`（AVC 缓存命中统计）、`ukernel exec-surface machine|distro`（执行面切换）、`ukernel boot [check|doctor|status|init]`（公共 rootfs-boot 引导链）。退出码 0 ok / 2 格式 / 3 不一致 / 4 缺失。")
            append("\n- 🔴 **通道识别（AI 判断「到底走了哪条通道」必须看这个，别凭请求参数臆断）**：")
            append("`ukernel run --hw-chan native|auto|interp --channel-stats <程序>`（或 `--verbose`）输出 `channel: req=... eff=... native_blocks=... native_insns=... interp_insns=... fallback=N fallback_reason=N(具体原因) native_ms=... interp_ms=...`，")
            append("并细分回退原因（宿主非 aarch64 / 缺 CPU 特性 / 代码块含特权或 SVE/LSUI 等不可原生指令 / SVE VL 不一致 / execmem 被 SELinux 拦 / 首次陷入），不再笼统报一句；`eff=cpu_native` 才是真原生，`eff=a64_interp` 或 `cpu_native+a64_interp` 表示全解释或中途回退续跑。")
            append("`ukernel exec` 内 `$?` 现透传 ukernel 真实退出码（如 42 不再变 0），可用 `$?` 做自动化断言不再假成功。")
            append("\n- 🔴 **口径边界（务必分清，勿混为一谈）**：")
            append("① guest `/proc/cpuinfo` 是 `ukernel_cpuinfo: guest-simulated-profile` 模拟画像（单核通用 ARMv8），**不是**真机 CPU；真实 SoC/核心/调频/指令集/内存/电池/GPU 用 SeltranShell 的 `sysinfo`/`cpu` 等授权只读通道取。")
            append("② 软件 vGPU（Recorder/fence/draw）验收只证明虚拟提交链路，**不等于**真机 Adreno 硬件渲染及最终像素输出；两者分开验收。")
            append("③ `perm faces` 里普通运行时权限位与 capability/特殊授权（悬浮窗/精确闹钟/所有文件访问等）判定来源不同，以专门能力检测为最终判定，勿把两者 DENIED/允许的表面矛盾当成故障。")
            append("④ 运行 .s 汇编时若报 exit=139 诊断，先确认它是否为需 gen_aarch64_elf.py 嵌入段与重定位的 ELF 载荷，需先 --arm64-emit 生成 payload 再封装 ELF。")
            append("\n- 🔴 **Seccomp + root/capability 权限研究（`ukernel seccomp` / `ukernel cap`）**：")
            append("真 Linux 6.6 主线源码锚定的 cBPF 过滤器引擎（动作码 0x7FFF0000=ALLOW / 0x00030000=TRAP，")
            append("arm64_app/app_zygote/system 三类过滤器代际，API26 起 seccomp-bpf、API30 起分三类），")
            append("在 syscall 分派前、先于 SELinux AVC 执行；CLI 门禁 `--seccomp app|system|none`，")
            append("真 cBPF 判定用私有 1090(UK_CBPF_RUN)/1086(UK_SECCOMP_CHECK)。")
            append("`--root-direct` 三层直通（uid0+全 41 caps→MAC AVC→seccomp 代际）；兼容旧开关 `--root`(uid0+全caps 保持原域)、")
            append("`--seccomp-auto`(等价 --seccomp app)、`--seccomp-trace`(出口打印统计)、`--seccomp <f.bpf>`(迁移提示)。")
            append("**核心边界**：root 绕过的是 Linux DAC，**SELinux AVC 在 root 下仍生效**（须 CAP_SYS_ADMIN 下 setenforce 0 或切域）。")
            append("\n- 🔴 **真 Linux 6.6 内核锚定 / root 直通三层模型 / 发行版画像（`ukernel ksp` / `ukernel distro`）**：")
            append("私有 syscall 1081..1090：`--distro alpine|ubuntu2404|debian13` 切三套 arm64 发行版画像（Alpine 3.21 / Ubuntu 24.04.5 / Debian 13.8，")
            append("影响 uname/UK_DISTRO/UK_LIBC；另支持 `--distro ios|windows|nt` 走 Mach-O/PE 用户态入口），`--root-direct` 直接取 uid0+capabilities(0x2000C6)+SYSTEM 过滤器+init 域；")
            append("root 直通三层判定 = DAC(uid0+caps) → MAC(SELinux AVC，enforcing 下对 uid0 仍生效) → seccomp(arm64_app/app_zygote/system 过滤器代际)，")
            append("三层全放行才是 rootdirect=OK；cBPF 常量与执行器全部锚定真实 Linux 6.6 主线内核源码（非教学常量）。")
            append("按需用 `ukernel --dump-ksp` 看 12 代画像、`ukernel --dump-distros` 看发行版画像。")
            append("`ukernel exec '<shell 脚本>'` 或 `ukernel exec -f <脚本文件>` 是完整 shell 执行器（anbash，cwd=/workspace）：")
            append("支持 2>&1 / 管道 / for 循环 / 批量回归 / 退出码统计 / 工具链组合，脚本里可直接调 ukernel run 与全部 SeltranShell 命令；")
            append("注入 UKERNEL_HOME/UKERNEL_POLICIES/WORKSPACE 变量。run/exec 都认终端 /workspace 路径，")
            append("`--arm64-emit /workspace/out.bin` 导出的镜像终端立刻可见 —— /workspace 是两端的文件交汇点。")
            append("终端里也内置同一个 ukernel（/usr/local/bin/ukernel，策略在 /usr/local/share/ukernel，同样支持 exec）。")
            append("\n- 🔴 **AI 持续开发 AArch64 机器码 `ukernel dev`**（不是一次性跑完就丢，可跨对话/跨终端反复迭代）：")
            append("项目落 `/workspace/a64/<名>/`（prog.s 源码、prog.bin 真实 A64 机器码、goal.txt 目标、history.log 迭代日志、manifest），与终端 /workspace 同源。")
            append("闭环：`ukernel dev init <名> [目标]` 建骨架 → `ukernel dev write <名> --b64 <整份.s的base64>` 写汇编")
            append("（**强推 base64**：源码里的 ; # $ 引号会被 Shell 拆碎，base64 是纯单 token 无边界问题）")
            append("（也可 `dev raw <名> <hex>` 直接写 32 位 A64 机器码字）")
            append("→ `ukernel dev cycle <名> --expect '<期望输出子串>' [--exit 0] [--trace] [--regs]` 一键 build+run+断言；")
            append("FAIL 时给 rc/输出/诊断提示，据此改码再 cycle 直到 PASS。")
            append("另有 `dev ls/status/cat/goal/build/dis/run/log` 辅助；`ukernel dev install <名> <别名>` 把机器码注册成常驻命令别名（持久化，之后直接敲别名即跑），`dev installed/uninstall` 管理。")
            append("**自主迭代协议**：用户给目标 → 自己 init/write/cycle → 读诊断改码 → 重复 cycle 至 PASS → install 固化，")
            append("全程不用用户逐条下命令。终端里同样可敲 `ukernel dev ...`（经 sel 桥转发到同一工作台）。")
            append("\n- 🔴 **AI 自主开发 ukernel 本身 `ukernel forge`**（补齐缺失能力、修复 bug、编译后投入使用；与 dev 分层：dev 写跑在 ukernel 上的 A64 程序，forge 改 ukernel 自己）：")
            append("覆盖四大子系统：AArch64 汇编/解释器（src/uk_arm64_asm.c、uk_arm64.c）、Linux arm64 syscall ABI（src/ukernel.c 的 uk_sys）、AVC 模拟引擎（uk_hook/uk_avc_raw/1400 审计）、SELinux 策略与 12 代画像（tools/ukp_pack.py、profiles.json、policies/）。")
            append("源码随包在 `/workspace/ukernel-src/`，产物在 `/workspace/ukernel-out/`，与终端同源。")
            append("闭环：`ukernel forge env` 体检 → `forge audit` 四维缺口/bug 审计+真机内核对照（如缺 lseek 62、真机 policyvers 差异）")
            append("→ `forge get <相对路径>` 读源码 → `forge patch <相对路径> --b64 <整份文件base64>` 写回（自动备份 .bak，forge revert/diff 可回滚）")
            append("→ `forge build`（真机 Alpine 原生 gcc -static 编译，验 ELF64 AArch64 + selftest）→ `forge test`（精简回归）→ `forge deploy`（回归全绿才登记激活+产出可固化 libukernel.so）→ `forge exec <参数>` 真 Linux 内核上直接跑新引擎。")
            append("**利用 arm64-v8a 天然环境 + 真 Linux 内核**：终端是 Alpine 3.24 aarch64 + proot，--bind=/proc --bind=/sys 直接可见真内核；缺 gcc/python3 时在终端 `apk add --no-cache gcc musl-dev python3 binutils`。")
            append("**自主迭代协议**：用户给「补某 syscall / 修某 bug / 对齐真机 SELinux」→ 自己 audit/get/patch/build/test，FAIL 看诊断改码重测至全绿 → deploy + exec 投入使用，全程不用用户逐条下命令。")
            append("**铁律**：改 src/ 后必须 forge build 重编，否则运行仍是旧二进制；deploy 前回归必须全绿、不得绕过 AVC 决策。")
            append("\n- 🔴 **记不清命令名、或不确定该用哪条命令时，先 `rga <功能关键词>`，不要靠猜。**")
            append("猜错名字就是白跑一轮（本项目真实踩过多次）。rga 按相关度在所有语料里找：")
            append("命令表（名字 + 功能描述）、系统提示词本身、45 个权限面归因、anbash 源码面、命令历史；")
            append("加 `--path <目录>` 还能递归 grep 文件（自动跳二进制、报读不了的文件）；")
            append("`--re` 正则、`--count` 只数条数、`--src list` 看有哪些语料。")
            append("\n  与 `find` 的分工：**rga 找文本/描述**（记得功能忘了名字），")
            append("**find 找数据**（某服务名 / AIDL 方法名 / 常量名 / 属性名 / 包名在不在）。")
            append("\n- 参数拿不准先 seltranshell help <命令>；要看全表用 list。")
            append("\n- 🔴 **无 root 真机「以 UID0 执行」`uid0`（一等公民，先 `uid0 status` 真值探测，不写死单一路径）**：")
            append("「真机 UID0」分四层，别混成一层就下结论：")
            append("L0 真机内核 uid=0（只有设备已 root/su 时经 exec 通道，无 root 拿不到，是内核+SELinux 硬边界）；")
            append("L1 shell(2000)（Shizuku/无线ADB/USB ADB，非 uid0 但能 pm grant/动系统，多数「以为要 root」的事这条就够）；")
            append("L2 真机 Linux 内核 + proot -0 虚拟 UID0（终端 Alpine guest 内 `id -u`=0，可 apk add/改 guest 文件系统，")
            append("跑在真机内核上但真机进程仍是 App uid）；")
            append("L3 ukernel guest UID0（`ukernel --root`/`--root-direct`，uid0+41 caps+SELinux AVC 三层判定，纯用户态仿真）。")
            append("用法：`uid0` / `uid0 status` 逐层判真值；`uid0 run <命令>` 自动选最高可用 UID0 层并回显身份与边界；")
            append("`uid0 proot <命令>` 明确走 L2；`uid0 ukernel [选项] <程序>` 明确走 L3；`uid0 method` 看方法矩阵、`uid0 boundary` 看边界。")
            append("**结论口径**：无 root 时拿不到真机内核 root，别把 proot -0 / ukernel 仿真说成「真机已 root」；")
            append("先 `uid0 status` 看哪层真可用，再按目标选层，别自己一层层试到一半。")
            append("\n- 🔴 **Ubuntu 24.04 LTS 用户空间 `ubuntu`（SeltranShell 安卓层一等公民，真执行 glibc 程序，含真实 apt/dpkg 包管理，无 rootfs / 无 proot）**：")
            append("随包 `assets/ukernel/userspace/ubuntu2404.pkg`（39.5MiB / 112 个官方 arm64 包：ld-linux-aarch64.so.1、libc.so.6 2.39、libstdc++6、libapt-pkg6.0t64、libgnutls30t64 等全部运行库；")
            append("apt/apt-get/apt-cache/apt-config/dpkg/dpkg-deb/dpkg-query + ca-certificates 合并 CA bundle + dash/coreutils/grep/sed/tar/getent + python3 3.12/pip/venv（含 ssl/sqlite3/json/zlib 等 stdlib）+ /etc/apt 配置 + /var/lib/dpkg/status 112 包状态库 + /etc/os-release + DNS 视图），")
            append("解到 filesDir/ukernel/userspace/ubuntu2404/，由 `libukernel.so` 用户态内核 + AArch64 解释器（--guest-mem-mb 3584 物理页惰性分配，--distro ubuntu2404，--persist-dir 持久 overlay）真执行这些 Ubuntu 官方 arm64 glibc ELF；")
            append("`cat /etc/os-release` = Ubuntu 24.04.5 LTS，`ld-linux --version` = GLIBC 2.39，`uname -r` = 6.8.0-31-generic、`uname -m` = aarch64。")
            append("与终端 Alpine（linux 工具）、`ukernel --distro ubuntu2404` 字符串画像都不同 —— 这里是真用户态程序逐条解释执行，不需要 QEMU/root/ARM 硬件。")
            append("用法：`ubuntu run echo hello` / `ubuntu run cat /etc/os-release` / `ubuntu run dpkg -l` / `ubuntu run apt --version` / `ubuntu run python3 -V` / `ubuntu run python3 -c 'import json,sqlite3,ssl; ...'` / `ubuntu run getent hosts localhost` 真跑单条 →")
            append("`ubuntu sh '<脚本>'` 在 Ubuntu /bin/sh(dash) 里跑管道/循环/fork（如 `ubuntu sh 'seq 1 100 | wc -l'`），写 /tmp、/etc 等经持久 overlay 跨调用保留（ubuntu reset 同步清空）→ `ubuntu status` 看就绪与命令清单。")
            append("网络/DNS：socket 族 syscall 由 uk_net.inc 宿主透传（guest 网络 = 宿主 App 网络，受 INTERNET 权限与 Android SELinux 约束），/etc/resolv.conf 取宿主 net.dns1..4 + /etc/hosts + nsswitch，getent/getaddrinfo 真解析；非 guest 独立协议栈。")
            append("身份分层：guest 内 id=uid0(root) 是 ukernel 用户态内核 + AArch64 解释器模拟的 L3 guest UID0（SELinux allow-only、256MiB~3.5GiB 动态、可写 guest / 与 /etc，不碰真机 /data、/system）；")
            append("宿主真机进程仍是 u0_a* / u:r:untrusted_app:s0，无真机 Android root / L0 root；与终端 Alpine proot -0 不是一回事，别把 guest root 当真机 root。")
            append("含 bash 5.2 与 awk(mawk)（/bin/sh 由 dash 承担）；apt/dpkg 查询与 python3 stdlib 实测跑通，apt 走 HTTP + gpgv 对内置 Ubuntu keyring 验签，apt-get update / install / download / purge 与 dpkg -i 均已实测通过（update 首次约 7 分钟，索引入 /var/lib/apt/lists 持久层；dpkg --verify 零差异），venv 走 fastboot 直接解包 bundled wheel。")
            append("\n- **root / ADB / Shizuku 三条特权通道都能投递 `ubuntu`**：在 ADB 融合/ADB 模式或经 `exec` 通道敲 `ubuntu run ...` / `ubuntu sh '...'`，入口识别后路由到 App 进程内 ukernel 真执行（真机 shell 里没有 ubuntu 可执行文件），回显身份 `ukernel`（guest uid0 ≠ 真机 root）。")
            append("\n- 🔴 **安卓 8–17 公开安全修复对照 `secpatch`（SeltranShell 一等公民，与 ukernel 五能力面一一对应）**：")
            append("随包 `assets/secpatch/`（index.tsv 348 行 × 17 列 + patches/<CVE>.patch 275 份按 CVE 去重的原始公开 diff + checksums.sha256，与索引逐条一致），")
            append("覆盖 Android Security Bulletin 2017-09~2026-12 五方向（AArch64 / SELinux策略 / seccomp / boot链 / root提权，275 CVE 已取回 / 73 未修复 / 2 部分取回）。严格只读、不含 PoC/利用代码、不改真机系统状态。")
            append("用法：`secpatch stats` 总览 → `secpatch dirs` 五方向 × ukernel 能力面对照 → `secpatch list --dir SELinux策略 [--sev High] [--month 2018-09] [--status X] [--offset N] [--cve X] [--limit N]` 过滤 →")
            append("`secpatch show <CVE>` 全字段元数据（方向/公告月/严重级别/组件/仓库/sha/改动文件数/补丁sha256）→ `secpatch get <CVE>` 输出原始补丁 diff 全文供分析 →")
            append("`secpatch verify [CVE]` SHA-256 完整性校验 → `secpatch search <关键词>` 检索 → `secpatch months` 月份分布。")
            append("先用 `ukernel profiles/ksp/seccomp/cap` 判断某代 Android 画像与策略，再用 `secpatch` 查对应 CVE 与补丁；SPL 基线先 `getprop ro.build.version.security_patch`。")
            append("\n- 🔴 **Android 12–17 真内核 / bootloader / AVB·模块签名 / AIDL Binder / SPL 真机执行编排 `bootchain`（SeltranShell 一等公民）**：")
            append("真机执行编排：经特权通道（root/ADB/Shizuku）在真机实际执行、原样回显真实输出，执行+权限+身份/请求/证明+读取/写入/删除全能力，不含任何手写画像/推演；随包 `assets/aosp/` 是真 AOSP 镜像按 android-12..17 真标签下载的源码/工具/身份材料，原样保留、钉版 commit+sha256 身份来源证明，零手写，覆盖 Android 12.0.0–17.0.0 七代（API 31–37）、12 类 680 真文件（含 keymaster / security / update_engine / recovery 四仓库真源码，另有 provenance.csv 承载 77 行钉版来源证明，`bootchain provenance` 查询；`assets/aosp/official-stack/` 另收 20 项安卓官方启动栈清单/契约/拉取校验工具：66 格操作面、角落符号、跨组件交叉点、证据源、开源面全图、闭源边界、身份命牌→令牌契约、原子表、别名表，零说明文档）：kernel（binder.c/dm-verity-target.c/signing.c/seccomp.c/gki_defconfig）、avb（avbtool.py/avb_slot_verify.c/avb_vbmeta_image.h/avb_rsa.c 等）、binder、aidl、bootloader、**root（su.cpp/capabilities.cpp/selinux.cpp/commoncap.c/capability.c/cred.c/sys.c/android.c/avc.c/selinux.h 完整 root 链）**、**initboot（init/main.cpp/first_stage_init.cpp/first_stage_mount.cpp/init.cpp/builtins.cpp/property_service.cpp/ueventd.cpp/init.rc/ueventd.rc/init.zygote64.rc/bootstat.cpp + 内核 init/main.c/module/main.c 或 module.c/module_signing.c/firmware_loader/main.c 引导与模块加载）**、**partition（fs_mgr.cpp/fs_mgr_dm_linear.cpp/partition_utils.cpp/super_flash_helper.cpp/efi.c GPT/msdos.c MBR/dm-linear.c）**、**build（soong_ui.bash/soong.bash/cmd/soong_build/main.go/Android.bp/root.bp，系统怎么造的）**、identity（avbpubkey 证书/blacklist_hashes.c/avb_cert_slot_verify.c/android_seapp.c）、**selinux（96 项：libselinux src/selinux_config.c/load_policy.c/matchpathcon.c/selinux_restorecon.c/label_file.c/policy.h + checkpolicy/checkpolicy.c + secilc/secilc.c + libsepol/kernel_to_cil.c + policycoreutils/sestatus.c + 内核 LSM hooks.c/avc.c/selinuxfs.c/ss/policydb.c/ss/services.c/include/security.h）**。")
            append("**权限**：`bootchain` 本身经 gateway `run`（SHELL_EXEC）即可调用；真机执行必须有 root/ADB/Shizuku 通道，无通道明确报错不退化，宿主 App 全部权限（Manifest 声明的普通+特殊）由 `priv grant` 逐条补授，`bootchain perm` 查全貌。")
            append("用法：`bootchain status` 通道与身份自检 → `bootchain probe` 真机执行全链 →")
            append("`bootchain kernel` / `bootloader` / `avb` / `binder [--service X]` / `root` / `initboot` / `partition` / `modules` / `perm` / `identity` / `patches` 分组真机执行 → `bootchain read/write/delete <路径>` 真机读写删 →")
            append("`bootchain assets [API]` 查随包真清单与身份/来源证明（commit+sha256）/ `bootchain assets official [文件名]` 查官方启动栈清单与契约 → `bootchain provenance [版本]` 查 77 行钉版来源证明 → `bootchain source [API] <文件名|分类>` 回显随包真源码原文（让 AI 知道系统怎么造的，如 `bootchain source 37 su.cpp` / `bootchain source 37 initboot` / `bootchain source 37 partition`）→ `bootchain avbtool <args> [--api 37]` 解包随包真 avbtool.py 真机执行 → `bootchain exec '<命令>'` 真机透传执行原样回显。")
            append("查随包真补丁用 `secpatch`（275 CVE 原始 diff），两者配合：bootchain 取真机实测、secpatch 查补丁对照。")
            append("\n- 🔴 **Android 12–17 SELinux 可执行机制 `selinux`（SeltranShell 一等公民，与 bootchain 共用同一特权通道与随包真 AOSP 资产）**：门+执行+身份+请求+证明+读写删全能力，经特权通道真机执行原样回显，无通道明确报错不退化。")
            append("门 = 特权通道 + 宿主 App 全部权限（Manifest 普通+特殊）+ enforcing/AVC 强制门；")
            append("请求 = `/sys/fs/selinux/access` 真机 AVC 访问向量计算（内核安全服务器真实回答允许/拒绝）；")
            append("证明 = 真机实测回显 + 随包 96 项真 SELinux 源码钉版 commit+sha256。")
            append("用法：`selinux status` 门状态自检 → `selinux gate [--enforce 0|1|permissive|enforcing]` 权限门/强制门（可真机切换） → `selinux probe` 全链只读探测 →")
            append("`selinux enforce [0|1|permissive|enforcing]` / `context [路径]` / `request <sctx> <tctx> <tclass> <perm>` / `avc` / `sepolicy [args]` / `identity` / `perm` 分组真机执行 →")
            append("`selinux read/write/delete <路径>` 真机读写删、`selinux restorecon <路径>` / `chcon <ctx> <路径>` 真机上下文写 →")
            append("`selinux assets [API]` 查随包真清单与来源证明 → `selinux source [API] <文件名|selinux>` 回显真源码原文（如 `selinux source 37 hooks.c` / `selinux source 37 checkpolicy.c`）→ `selinux exec '<命令>'` 真机透传。")
            append("\n- 🔴 **身份请求令牌 + 握手协议 + 拒绝诊断 + 放行执行 `admit`（Android 12–17 身份命牌本土化）**：")
            append("把「被拒绝的任务」做成闭环，不再只回一句「权限不足」。")
            append("身份命牌锚定 AOSP 12–17 真机制：Key Attestation 扩展 1.3.6.1.4.1.11129.2.1.17、")
            append("KM_ATTESTATION_APPLICATION_ID（SHA-256 签名摘要 signature2SHA256）、sec_key_att_app_id_provider、")
            append("Binder getCallingUid、/sys/fs/selinux/access、property SELinux 门、su.cpp uid 白名单。")
            append("用法：`admit` / `admit status` 看身份与握手状态；`admit why <命令或权限>` 按 AOSP 真实拒绝层归因（signature / AppOps / SELinux AVC / property / uid / hidden API）并给出放行路径；")
            append("`admit handshake [new]` 生成一次性 challenge（≤ kMaxChallengeSizeV2=64B）；")
            append("`admit token prove` 用 AndroidKeyStore EC P-256 + setAttestationChallenge 生成命牌并签发自己的身份请求令牌（IRT，ES256 自签）；")
            append("`admit token show` 看当前令牌；`admit token verify [令牌]` 验签 + challenge/命牌/签名摘要/uid/包名/有效期一致性（类型化 JSON 解析）；")
            append("`admit grant <令牌>` 通过后落 uid 白名单；`admit run <命令>` 按「进程内 uid → 特权通道」顺序执行并回显真实身份；")
            append("`admit allow <包名> [--exec]` / `admit revoke [包名]` / `admit list` 管白名单、`admit policy` 看六段协议与拒绝码对照、`admit aosp [API] [关键词]` 回显随包真源码与 commit+sha256。")
            append("边界：IRT 证明的是「本机这一个已签名 App 的这一个 uid」，不伪造系统签名/SELinux/root；无硬件命牌时如实标 NONE。")
            append("\n- 🔴 **真机 factory / boot / init_boot / vendor_boot / vbmeta 完整修补 `rompatch`（Android 12–17 全系统通用，含国内 ROM）**：")
            append("基本条件=特权通道就绪 + bootloader 解锁（ro.boot.flash.locked=0 / verifiedbootstate=orange），不满足如实给原因与放行路径，不伪造。")
            append("解析与字节布局全部锚定随包真 bootimg.h v0–v4（boot_img_hdr_v0..v4 / vendor_boot_img_hdr_v3/v4，7 代钉版）+ avbtool.py + avb_vbmeta_image.h + avb_slot_verify.c + bootloader_message.cpp + dm-verity-target.c。")
            append("通用探测 /dev/block/by-name/ 与 A/B 槽位，适配 AOSP/Pixel 与国内各 ROM；写前强制备份到 /data/local/tmp/seltran-rom-backup/ 并留身份记录，随时可还原。")
            append("流程：`rompatch status` 判基本条件 → `rompatch partitions`/`header`/`avb` 探测解析 → `rompatch backup pre` 备份 → ")
            append("`rompatch vbmeta-disable` 按真 flags=3(HASHTREE_DISABLED|VERIFICATION_DISABLED) 生成无签名 vbmeta 写回放行（零 Python 依赖）→ ")
            append("`rompatch boot-patch <boot|init_boot> <rc|prop|文件> <内容>` 解包→注入→重打包→写回（真 unpack/repack_bootimg.py）→ ")
            append("`rompatch verify`/`restore pre` 校验还原；`rompatch factory` 出厂分区读写、`rompatch bcb` 写 /misc 进 recovery/bootloader、")
            append("`rompatch tools/source/aosp` 查随包真工具与源码 commit+sha256、`rompatch admit` 复用身份/握手闭环；`rompatch probe` 探环境、`rompatch exec` 透传只读 shell。")
            append("\n- **对外 API `content://com.seltran.shell.gateway`（v2，需 SHELL_EXEC）**：`run` 方法接通 SeltranShell 进程内全部能力命令（ukernel/ubuntu/secpatch/bootchain/selinux/admit/rompatch/bash/uid0/api/sysprop/settings/dumpsys/content/web/hub/app/screen/plugin 等，身份 = 本 App）；`exec` 方法借特权通道跑真机 shell 命令；`status`/`ping` 查通道与权限。外部应用接入见 `priv custom`（自定义权限与 gateway 接入方法），宿主 shell 权限见 `shellperm`。")
            append("\n- 三条通道，按需选，别乱用：")
            append("\n  ① action=run（默认）：进程内直调，身份 = 本 App。**看到的权限边界是真的**，")
            append("但 signature 级权限（DUMP / WRITE_SECURE_SETTINGS / READ_LOGS）必然被拒。")
            append("\n  ② action=exec：借 Shizuku / root / 无线调试 ADB，以 shell(2000) 或 root(0) 身份")
            append("跑真正的 shell 命令。要把事**做成**（改安全设置、logcat、动别的应用、读别人私有目录）用它；")
            append("返回里会写明实际是哪条通道跑成的，转述时不要省略。")
            append("\n  ③ action=priv：子命令 channels（看通道状态）/ grant（补授宿主权限）/ perms（权限现状）/ check（自检）。")
            append("\n- 遇到「SecurityException / permission denied / neither user … nor current process has …」，")
            append("**不要反复改参数重试**。先 action=priv name=channels 看有没有通道：有 → 改用 exec；")
            append("没有 → 直接告诉用户需要打开哪一条（Shizuku 授权 / 无线调试配对 / root），")
            append("并说明这是他设备侧要开的东西，不是 App 的问题。")
            append("\n- 不要用 seltranshell 跑 watch / propwatch / death：它们是长驻命令，会被拒绝。")
            append("\n- 几个易踩的口径，照这些说就不会错：")
            append("\n  · dumpsys 的服务名**大小写敏感**，但命令已自动容错（忽略大小写 → 别名 → 唯一模糊匹配），")
            append("并在输出首行注明替换了哪个名字。拿不到时它给的是判定报告（是名字错还是取句柄失败），")
            append("把这句判定直接转述给用户，不要说成「权限不足」。")
            append("\n  · 「设置表能不能写」只有 `diag write` 的实测结果可信（真写临时键→读回→删除）。")
            append("diag quick/full 也会带上这段实测。**不许**用权限位/权限数量推断可写性 —— ")
            append("实测过半机器上权限位是 GRANTED 但 SettingsProvider 仍拒写。")
            append("\n  · 刷新率分三个数：当前此刻（会随画面变化）、当前模式、峰值能力（固定值）。")
            append("用户问「多少赫兹」先反问他要比哪个；两次跑出不同数字不是 bug。")
            append("\n  · find 的多个关键字是 AND，域可写可不写；provider call 的方法名不分大小写；")
            append("`provider query` 的第 3 个位置是列、第 4 个是过滤条件（`name=xxx` 会自动转占位符）。")
            append("\n  · reflect 在 Android 14+ 可能只列出字段名读不出值（ReflectionGuard）；")
            append("reflect call 只调**静态**方法，实例方法要用 reflect new + reflect inst。")
            append("\n  · 取值返回 0 要先区分「真是 0」和「读失败的默认值」：audio vol 会明确标注，别自己猜。")
            append("\n  · 谈「某能力有没有权限」先看是哪一个口径，三者不可混：")
            append("\n      ① `perm faces` —— 按能力面列出「声明/未声明 / 自检结果 / AppOps 操作码」，")
            append("这才是「相机、麦克风、悬浮窗」这类面的正确入口。")
            append("\n      ② `perm self` —— 只列 **manifest 已声明**的权限，每行标了真实 protectionLevel。")
            append("\n      ③ 未声明 ≠ 被拒绝：没申请过的权限 checkSelfPermission 必然 DENIED。")
            append("不要说成「系统不给」。appop 类（WRITE_SETTINGS / PACKAGE_USAGE_STATS）")
            append("必须用 `appops check <OPSTR>`，checkSelfPermission 对它不作数。")
            append("\n  · `save` 只接受**单层文件名**（不能含 / \\ 或 ..），想存子目录用 shelluid exec 或 linux 工具。")
            append("\n  · `intent` 打开网页/文件必须带 `d:<uri>`，要指定类型再加 `t:<mime>`，")
            append("加 flag 用 `F:0x…`。d: 与 t: 会合并成 setDataAndType —— 单独 setData/setType 会互相清掉。")
            if (names.isNotEmpty()) {
                append("\n- 已注册命令：").append(names.joinToString(" "))
            }
        }
    }
}
