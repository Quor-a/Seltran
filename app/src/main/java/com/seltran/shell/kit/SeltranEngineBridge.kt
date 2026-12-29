package com.seltran.shell.kit

import android.content.Context
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Anbash ↔ SeltranShell 引擎桥（让「安卓的 bash」和「SeltranShell」不分彼此）。
 *
 * ## 为什么需要进程间桥
 * anbash 是独立 ELF 进程（PIE，fork/exec 模型，见 AnbashRunner），拿不到 App 进程的
 * JNI 环境，没法直接调 [SeltranShellEngine]。而 SeltranShell 的 100+ 条命令
 * （sysprop / settings / dumpsys / binder / screen / app call …）全在 App 进程内，
 * 不 fork、直调 Binder。要让 anbash 里敲这些命令就能用，只能走 IPC。
 *
 * ## 协议（故意做得极简，C 侧好实现）
 * 请求：`[int32 token 长度][token UTF-8][int32 命令长度][命令 UTF-8]`
 * 响应：`[int32 exitCode][int32 输出长度][输出 UTF-8]`（v2：携带真实退出码，
 *        如 ukernel 42，让 anbash 的 `$?` 不再恒为 0；C 侧 bridge.c 同步）
 * 全部大端，长度上限收紧，防止畸形包把 App 内存打爆。token 由本进程随机生成，
 * 通过环境变量只传给 AnbashRunner 拉起的子进程 —— 同 UID、不落盘、不广播端口。
 *
 * ## 与 ShellServer(38271) 的区别
 * 那个是 uid=2000 的 app_process，跑 `/system/bin/sh -c`，是「特权真 shell」；
 * 这个是 App 进程内，跑 SeltranShell 的**命令表/工具分发**，两者不是一回事，
 * 端口也不同（38272）。
 */
object SeltranEngineBridge {

    private const val PORT = 38272
    private const val MAX_CMD = 1024 * 1024
    private const val MAX_OUT = 1024 * 1024
    private const val CONNECT_TIMEOUT_MS = 120_000

    private val started = AtomicBoolean(false)
    @Volatile private var token: String = ""
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "seltran-engine-bridge").apply { isDaemon = true }
    }

    /** App 侧只需保证调用过一次；重复调用无副作用。 */
    @JvmStatic
    fun ensureStarted(ctx: Context) {
        if (!started.compareAndSet(false, true)) return
        token = newToken()
        pool.execute { acceptLoop() }
    }

    @JvmStatic fun port(): Int = PORT

    /** 只给 AnbashRunner 注入子进程环境用，不对外暴露。 */
    @JvmStatic fun token(): String = token

    private fun newToken(): String {
        val b = ByteArray(24)
        SecureRandom().nextBytes(b)
        return b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    }

    private fun acceptLoop() {
        var server: ServerSocket? = null
        for (i in 0 until 20) {
            try {
                val s = ServerSocket()
                s.reuseAddress = true
                s.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), PORT), 16)
                server = s
                break
            } catch (t: Throwable) {
                try { Thread.sleep(200) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return }
            }
        }
        val srv = server ?: return
        while (true) {
            try {
                val c = srv.accept()
                pool.execute { serve(c) }
            } catch (t: Throwable) {
                // 单个连接失败绝不让 accept 循环退出（同 ShellServer 的纪律）
            }
        }
    }

    private fun serve(c: Socket) {
        try {
            c.soTimeout = CONNECT_TIMEOUT_MS
            val din = DataInputStream(c.getInputStream())
            val dout = DataOutputStream(c.getOutputStream())
            val tl = din.readInt()
            if (tl <= 0 || tl > 4096) return
            val tb = ByteArray(tl); din.readFully(tb)
            if (!String(tb, Charsets.UTF_8).contentEquals(token)) return
            val cl = din.readInt()
            if (cl <= 0 || cl > MAX_CMD) return
            val cb = ByteArray(cl); din.readFully(cb)
            val cmd = String(cb, Charsets.UTF_8)

            /* 不走 runLine：外层 `bash` 命令正持着主引擎锁等 anbash 退出，桥线程
             * 去抢同一把锁会互等到超时（app/hub 挂死）。用独立桥 Shell 执行。 */
            val r = SeltranShellEngine.runBridgeLine(cmd)
            val full = r.output.toByteArray(Charsets.UTF_8)
            val body = if (full.size > MAX_OUT) full.copyOfRange(0, MAX_OUT) else full
            dout.writeInt(r.exitCode and 0xff)
            dout.writeInt(body.size)
            dout.write(body)
            dout.flush()
        } catch (t: Throwable) {
            // 桥调用失败不回半截包：C 侧读到 EOF 会如实报「引擎桥无响应」
        } finally {
            try { c.close() } catch (_: Throwable) {}
        }
    }
}
