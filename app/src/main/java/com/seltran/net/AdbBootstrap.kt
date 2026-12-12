package com.seltran.net

import android.content.Context
import com.seltran.SeltranApp
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom

/**
 * 特权的「starter」—— 把 adb/root 的一次性授权固化成常驻能力。
 *
 * <h3>解决的真实问题</h3>
 * 无线调试的 shell 权限原先是「借来的」：只活在 `AdbManager` 那条 socket 上。
 * 于是出现两个用户天天遇到的坑：
 * <ul>
 *   <li>关掉 Wi-Fi（或无线调试自动关闭）→ socket 断 → 权限立刻没了；</li>
 *   <li>连接端口每次开关都会变 → 下次开 App 全部失效，还得手抄端口重连。</li>
 * </ul>
 * 这里按 Shizuku 的 starter 思路做：**借一次** adb shell，用它拉起
 * {@code shell/ShellServer}（uid=2000 常驻进程），之后所有特权命令走
 * 127.0.0.1 的回环 socket。adb 断掉、Wi-Fi 关掉都不影响；只有手机重启才需要重来一次。
 *
 * <h3>2026-12-12 用户反馈「固化只有几分钟，没有 Shizuku 那种长时间」—— 三层根因</h3>
 * 逐条对照 Shizuku 的 {@code ServiceStarter.USER_SERVICE_CMD_FORMAT}
 * （{@code (CLASSPATH='%s' %s%s /system/bin --nice-name='%s' ...)&}）后修的三处：
 * <ol>
 *   <li>**没脱离会话**：旧命令是 {@code ( ... & )}，后台作业换了进程组但**仍在 adbd 的会话里**。
 *       无线调试自己关掉 / adb 会话结束时的会话级清理会把它一起带走。
 *       现在外面套 {@code setsid}（toybox 自 Android 8 起自带，缺失则退回旧写法）。</li>
 *   <li>**没有守护**：Shizuku 的服务被 binder 挂在 App 的常驻前台服务上，死了 App 立刻知道并提示；
 *       我们只有回环 socket，{@code ShellServer} 被 lmkd 回收后**没人拉它**。
 *       现在同时拉起 {@code ShellKeeper}（每 20s 带 token 握手，死则重启）。</li>
 *   <li>**端口不固化**：无线调试的连接端口每次开关都变，端口一变 App 就再也连不上——
 *       即使 shell 权限其实还在。现在固化时会顺手 {@code tcpip:5555}
 *       （等价桌面 {@code adb tcpip 5555}），之后 {@code 127.0.0.1:5555} 明文 + 同一把 key 直接可用。</li>
 * </ol>
 *
 * <h3>通道优先级</h3>
 * 已被 [PrivilegedShell] 排在最前：它一旦就绪，比 Shizuku 的 newProcess 更快，也不弹授权框。
 */
object AdbBootstrap {

    private const val PREF = "seltran_bootstrap"
    private const val KEY_TOKEN = "token"
    private const val KEY_PORT = "port"
    private const val KEY_AT = "started_at"
    private const val KEY_TCPIP = "tcpip_port"

    /** 固定回环端口（仅 127.0.0.1，不对外暴露）。 */
    const val PORT = 38271

    /** 固化时切到的经典 TCP adb 端口（等价 `adb tcpip 5555`）。 */
    const val TCPIP_PORT = 5555

    private const val LOG = "/data/local/tmp/seltran_starter.log"
    private const val KEEPER_LOG = "/data/local/tmp/seltran_keeper.log"

    @Volatile private var sock: Socket? = null
    @Volatile private var din: DataInputStream? = null
    @Volatile private var dout: DataOutputStream? = null

    /** 最近一次启动失败原因（UI 直接显示）。 */
    @Volatile var lastError: String = ""
        private set

    private fun token(ctx: Context): String {
        val sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)
        val old = sp.getString(KEY_TOKEN, null)
        if (!old.isNullOrBlank()) return old
        val bytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val t = bytes.joinToString("") { "%02x".format(it) }
        sp.edit().putString(KEY_TOKEN, t).apply()
        return t
    }

    /** 服务是否存活（握手成功才算真的能用，不信缓存）。 */
    fun alive(): Boolean = runCatching {
        val ctx = SeltranApp.instance
        ensureConn(ctx).isConnected && din != null
    }.getOrDefault(false)

    fun startedAt(ctx: Context): Long =
        ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getLong(KEY_AT, 0L)

    /** 固化时是否成功把 adb 切到了 [TCPIP_PORT]（切成功后即使 starter 挂了也能秒重连）。 */
    fun tcpipPort(ctx: Context): Int =
        ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).getInt(KEY_TCPIP, 0)

    fun markTcpip(ctx: Context, port: Int) {
        ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit().putInt(KEY_TCPIP, port).apply()
    }

    fun clear(ctx: Context) {
        runCatching { sock?.close() }
        sock = null; din = null; dout = null
        ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit().remove(KEY_AT).apply()
    }

    private fun ensureConn(ctx: Context): Socket {
        sock?.let { if (it.isConnected && !it.isClosed) return it }
        val s = Socket()
        s.connect(InetSocketAddress("127.0.0.1", PORT), 800)
        s.tcpNoDelay = true
        // 🔴 读超时必须给：ShellServer 单条命令自身上限 60s，这里留 70s。
        //    旧版没设 soTimeout（默认 0 = 永不超时），一旦服务半死（进程在但不再回包），
        //    调用线程会**永久**挂住 —— 表现出来就是「点了一下没反应，然后 App 卡死」。
        s.soTimeout = 70_000
        val o = DataOutputStream(BufferedOutputStream(s.getOutputStream()))
        val i = DataInputStream(BufferedInputStream(s.getInputStream()))
        o.writeUTF(token(ctx)); o.flush()
        val ack = i.readUTF()
        if (ack != "OK") { runCatching { s.close() }; throw IllegalStateException("starter 拒绝握手：$ack") }
        sock = s; din = i; dout = o
        return s
    }

    /**
     * 主服务 + 守护进程的启动命令。
     *
     * 🔴 `setsid` 是本轮最关键的一行。`( ... & )` 只是把作业切到新的**进程组**，
     *    **会话**依然是 adbd 的；无线调试自己关掉、或 adb 会话被清理时，
     *    会话级清理照样把它带走。`setsid` 让进程成为新会话的首进程，从根上断开关联。
     *    toybox 自 Android 8 起提供 setsid；万一某个精简 ROM 没有，`command -v` 那次
     *    判断会失败并退回旧的 `( ... & )` —— 功能不丢，只是保活弱一档。
     *
     * 🔴 `--nice-name` 必须在 `/system/bin` **之后**：放在之前会被 app_process 当成
     *    无法识别的 VM 选项直接退出（旧 VdHelper 命令就是这个错，一句日志都没有）。
     * 🔴 `exec` 让 sh 直接被 app_process 替换，setsid 拿到的 pid 就是服务 pid，
     *    `seltran_starter.pid` 与 `ps` 里看到的才是同一个。
     */
    private fun launchShellCmd(apk: String, tk: String): String {
        val inner = "CLASSPATH='$apk' exec app_process /system/bin" +
            " --nice-name='seltran_sh' com.seltran.shell.ShellServer $PORT '$tk'"
        return "if command -v setsid >/dev/null 2>&1; then " +
            "setsid sh -c \"$inner\" >>$LOG 2>&1 </dev/null & " +
            "else ( $inner >>$LOG 2>&1 </dev/null & ); fi"
    }

    private fun launchKeeperCmd(apk: String, tk: String): String {
        val inner = "CLASSPATH='$apk' exec app_process /system/bin" +
            " --nice-name='seltran_keeper' com.seltran.shell.ShellKeeper" +
            " $PORT '$tk' '$apk' '$LOG'"
        return "if command -v setsid >/dev/null 2>&1; then " +
            "setsid sh -c \"$inner\" >>$KEEPER_LOG 2>&1 </dev/null & " +
            "else ( $inner >>$KEEPER_LOG 2>&1 </dev/null & ); fi"
    }

    /**
     * 通过已就绪的 adb / root 通道把常驻服务拉起来（幂等：已在跑直接返回）。
     * @return 空串=成功，否则失败原因。
     */
    fun ensureStarted(ctx: Context, force: Boolean = false): String {
        if (!force && alive()) return ""
        return runCatching {
            val apk = ctx.applicationInfo.sourceDir
            val tk = token(ctx)

            val launch = listOf(
                "rm -f $LOG $KEEPER_LOG",
                launchShellCmd(apk, tk),
                "sleep 1",
                "grep -c . $LOG >/dev/null 2>&1 && cat $LOG",
                // 守护进程紧随其后起来；两个都套了 setsid，互不为父子会话
                launchKeeperCmd(apk, tk),
                "echo __CY_STARTED__",
            ).joinToString("; ")

            fun viaRoot(): Boolean {
                if (!RootBridge.available()) return false
                runCatching { RootBridge.exec(launch, 20_000) }.getOrNull() ?: return false
                return waitAlive(3)
            }

            fun viaWireless(): Boolean {
                if (!runCatching { AdbManager.connected() }.getOrDefault(false)) return false
                kotlinx.coroutines.runBlocking { AdbManager.shell(ctx, launch) }
                return waitAlive(4)
            }

            fun viaUsb(): Boolean {
                if (!UsbAdbManager.connected) return false
                runCatching { UsbAdbManager.shell(launch, 25_000) }.getOrNull() ?: return false
                return waitAlive(4)
            }

            val ok = viaRoot() || viaWireless() || viaUsb()
            if (ok) {
                lastError = ""
                ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE).edit()
                    .putLong(KEY_AT, System.currentTimeMillis()).putInt(KEY_PORT, PORT).apply()
                ""
            } else {
                lastError = "没能拉起常驻特权服务：需要先用「ADB 调试」连上（或本机已 root）。" +
                    "连上之后这里会自动固化，之后关 Wi-Fi 也不影响。"
                lastError
            }
        }.getOrElse {
            lastError = "拉取常驻服务异常：${it.javaClass.simpleName}: ${it.message ?: ""}"
            lastError
        }
    }

    /** 启动后轮询握手，给 app_process 一点冷启动时间。 */
    private fun waitAlive(tries: Int): Boolean {
        repeat(tries) {
            Thread.sleep(700)
            // 每次都要新建连接，旧的半开 socket 不能复用
            runCatching { sock?.close() }; sock = null; din = null; dout = null
            if (alive()) return true
        }
        return false
    }

    /**
     * 在常驻服务上执行命令（阻塞，需后台线程）。
     * 返回值与 adb shell 一致：命令输出 + 末尾 `[__CY_EXIT__]n`。
     *
     * ⚠️ 会抛异常 —— 只能在确定调用方有 try/catch 的地方用。UI 一律用 [execSafe]。
     */
    fun exec(cmd: String, @Suppress("UNUSED_PARAMETER") timeoutMs: Long = 30_000): String {
        val ctx = SeltranApp.instance
        var attempt = 0
        var last: Throwable? = null
        while (attempt++ < 2) {
            try {
                ensureConn(ctx)
                val o = dout ?: throw IllegalStateException("未连接 starter")
                val i = din ?: throw IllegalStateException("未连接 starter")
                val body = cmd.toByteArray(Charsets.UTF_8)
                synchronized(this) {
                    o.writeInt(body.size)
                    o.write(body)
                    o.flush()
                    val len = i.readInt()
                    if (len < 0 || len > 600 * 1024) throw IllegalStateException("starter 响应异常（len=$len）")
                    val buf = ByteArray(len)
                    i.readFully(buf)
                    return String(buf, Charsets.UTF_8)
                }
            } catch (t: Throwable) {
                last = t
                runCatching { sock?.close() }
                sock = null; din = null; dout = null
                // 第二次前尝试重连（服务可能被系统回收，重启一次）
                if (attempt == 1) ensureStarted(ctx, force = true)
            }
        }
        throw IllegalStateException("常驻特权服务不可用：${last?.message ?: "未知"}", last)
    }

    /**
     * UI 安全执行：任何异常都转成人话返回，**绝不抛出**。
     *
     * 用户实测的崩溃点就在这：点「测试命令」时 starter 没起来（ECONNREFUSED），
     * [exec] 抛 IllegalStateException，而 Compose 的 launch 协程里没人接住 →
     * FATAL EXCEPTION，整个 App 直接闪退。提示「常驻特权服务不可用」是信息，崩溃不是。
     */
    fun execSafe(cmd: String, timeoutMs: Long = 30_000): String =
        runCatching { exec(cmd, timeoutMs) }.getOrElse {
            "命令失败：${it.message ?: it.javaClass.simpleName}"
        }

    /** 从 starter 的返回值里取退出码（没有标记时按 0 处理）。 */
    fun exitCodeOf(out: String): Int =
        Regex("\\[__CY_EXIT__](-?\\d+)").find(out)?.groupValues?.get(1)?.toIntOrNull() ?: 0

    /** 去掉退出码标记，得到干净输出。 */
    fun stripExit(out: String): String = out.replace(Regex("\\n?\\[__CY_EXIT__]-?\\d+"), "").trimEnd()

    /**
     * 守护进程自报的状态（诊断用）：重启次数 / keeper 存活时长 / 最后一次错误。
     *
     * 没有它就没法回答用户最常问的「到底是权限没了，还是服务偷偷死了」——
     * `restarts` 增长就说明服务死过并被拉回来了，`last_err` 直接给出死因。
     */
    fun keeperStatus(): String {
        if (!alive()) return "（主服务未连上，无法读取守护状态）"
        val raw = execSafe("cat /data/local/tmp/seltran_keeper.status 2>/dev/null")
        return stripExit(raw).ifBlank { "（守护进程尚未写出状态——可能还没到第一个巡检周期）" }
    }

    /**
     * 一次问清「到底是权限没了，还是服务偷偷死了」。
     *
     * 输出四段，缺哪段就直接指向病因：
     *  · `sh=`/`keeper=` —— pid 文件里的两个进程号（不在 = 从来没起来过）
     *  · `ps` 行        —— 进程**现在**是否真的在（pid 文件可能是上一代残留）
     *  · `restarts`     —— 守护进程把主服务拉回过几次（>0 说明死过）
     *  · `uid`/`rel`    —— 权限是否真的是 shell（2000）以及系统版本
     */
    fun diagnose(): String {
        if (!alive()) {
            return "主服务未连上。\n" +
                (lastError.ifBlank { "→ 先在下面「扫描并连接」一次，再点「固化权限」。" })
        }
        val raw = execSafe(
            "echo sh=\$(cat /data/local/tmp/seltran_starter.pid 2>/dev/null)" +
                "; echo keeper=\$(cat /data/local/tmp/seltran_keeper.pid 2>/dev/null)" +
                "; ps -A -o PID,ARGS 2>/dev/null | grep -E 'seltran_sh|seltran_keeper' | grep -v grep" +
                "; echo ---keeper---" +
                "; cat /data/local/tmp/seltran_keeper.status 2>/dev/null" +
                "; echo ---who---" +
                "; echo uid=\$(id -u) rel=\$(getprop ro.build.version.release)",
        )
        return stripExit(raw).ifBlank { "自检没有输出（服务在，但 shell 没能执行命令）" }
    }

    /** UI 摘要。 */
    fun describe(ctx: Context): String {
        if (alive()) {
            val at = startedAt(ctx)
            val mins = if (at > 0) (System.currentTimeMillis() - at) / 60_000 else 0
            val tcp = tcpipPort(ctx)
            return "常驻特权已生效（uid 2000 · 已 ${mins} 分钟 · 守护在跑" +
                (if (tcp > 0) " · 端口已固化 $tcp" else "") + "）——关 Wi-Fi / 断 adb 都还有权限"
        }
        return lastError.ifBlank { "未启动：先在「ADB 调试」里连上，再点「固化权限」" }
    }
}
