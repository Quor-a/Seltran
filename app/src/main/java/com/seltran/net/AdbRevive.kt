package com.seltran.net

import android.content.Context
import com.seltran.net.adb.AdbClient
import com.seltran.net.adb.AdbKeys

/**
 * 固定 ADB 端口（默认 5555）唤醒器 —— 解决「Wi-Fi 关了 Seltran 的 ADB 掉了，
 * 真机 5555 端口又没激活」的恢复问题。
 *
 * ## 背景（现状）
 * - 无线调试的连接端口是随机的 TLS 端口，Wi-Fi 一关 / 无线调试一停连接就断；
 * - 想让它「一直在」只能把 adbd 切到固定明文端口 5555（`tcpip:5555`），但：
 *   · 走 adb 协议发 `tcpip:5555` 需要**现存**的 adb 连接（Wi-Fi 一关就没了）；
 *   · 走 `setprop service.adb.tcp.port 5555; setprop ctl.restart adbd` 需要 root / init 域
 *     （AOSP 的 `shell` 域在 Android 11+ 被 SELinux 禁写这两个属性）。
 *
 * ## 唤醒顺序（任一成功即止，每一步都如实记录在 detail 里）
 * 1. **探测**：`127.0.0.1:5555` 明文 + 同一把 key 能否 shell（真 adbd 或内置 adbd 都算通）；
 * 2. **无线调试连接**：还连得上旧 TLS 端口时直接发 `tcpip:5555`（真 adbd 自己切端口）；
 * 3. **常驻特权服务 setprop**：starter（shell uid）试一次 `setprop service.adb.tcp.port 5555;
 *    setprop ctl.restart adbd`——多数 ROM 会被 SELinux 拒（如实记下拒绝原因），少数可放行；
 * 4. **内置 adbd**：在常驻 starter（shell uid）进程里启动协议兼容的最小 adbd，
 *    监听 `127.0.0.1:5555`（见 `com.seltran.shell.MiniAdbd`）——
 *    **不需要 root、不需要无线调试还开着**，只要 starter 活着，5555 就能重新被点亮，
 *    Seltran 的 `AdbClient` / `AdbManager` 用同一把 key 直接连回来；
 * 5. **root**：`su -c setprop ...`（真 adbd 切 tcpip，0.0.0.0:5555）；
 * 6. **Shizuku**：授权且有 shell/root 执行通道时再试一次 setprop。
 *
 * 成功后会写 `AdbBootstrap.markTcpip(ctx, port)`，后续 `AdbManager.autoConnect` 优先走这条固定端口。
 */
object AdbRevive {

    data class Result(
        val ok: Boolean,
        val port: Int,
        val via: String,
        val detail: String,
    ) {
        /** 给 UI / 工具直接展示的多行文案。 */
        fun line(): String {
            val head = if (ok) "✔ 固定端口 $port 已唤醒（通道：$via）" else "✘ 固定端口 $port 未能唤醒"
            return head + "\n" + detail.trim().lines().joinToString("\n") { "  $it" }
        }
    }

    /**
     * 探测 `127.0.0.1:port` 是不是一个**能通过 AUTH 并且能执行 shell** 的明文 adb 端点。
     * 只看 TCP 通不算数（半死监听 / 别的服务占端口都会误判）。
     */
    fun probe(ctx: Context, port: Int): Boolean = runCatching {
        val key = AdbKeys.privateKey(ctx) ?: return@runCatching false
        val c = AdbClient()
        c.tls = false
        c.connect("127.0.0.1", port, key)
        val out = runCatching { c.shell("echo __SELTRAN_ADB_OK__") }.getOrDefault("")
        runCatching { c.close() }
        out.contains("__SELTRAN_ADB_OK__")
    }.getOrDefault(false)

    /**
     * 尝试把固定端口唤醒（阻塞，必须放工作线程）。
     *
     * @param probeRoot 是否允许在需要时触发一次 `su` 探测（自动流程传 false，避免弹 root 授权框；
     *                  设置页手动点「唤醒 5555」传 true）
     */
    fun revive(
        ctx: Context,
        port: Int = AdbBootstrap.TCPIP_PORT,
        probeRoot: Boolean = false,
    ): Result {
        if (port <= 0 || port > 65535) return Result(false, port, "", "非法端口 $port")
        if (probe(ctx, port)) {
            AdbBootstrap.markTcpip(ctx, port)
            return Result(true, port, "已就绪", "127.0.0.1:$port 已在监听且通过 ADB AUTH 与 shell 校验，无需唤醒。")
        }
        val log = StringBuilder()
        log.appendLine("127.0.0.1:$port 当前未通过探测，开始逐通道唤醒：")

        fun finish(via: String): Result {
            AdbBootstrap.markTcpip(ctx, port)
            log.appendLine("验证通过：127.0.0.1:$port 明文 + 本机 adb key 可直接 shell。")
            return Result(true, port, via, log.toString())
        }

        // ① 无线调试旧连接发 tcpip:<port>（真 adbd 自己切端口，最正统）
        if (routeWirelessTcpip(ctx, port, log)) return finish("无线调试 tcpip")

        // ② 常驻特权服务（shell uid）直接 setprop：多数 ROM 会被 SELinux 拒，但少数 ROM 放行
        if (routeStarterSetprop(ctx, port, log)) return finish("常驻服务 setprop")

        // ③ 内置 adbd：不需要 root / 不需要无线调试，只要常驻服务还活着
        if (routeEmbedded(ctx, port, log)) return finish("内置 adbd")

        // ④ root：真 adbd 切 tcpip（0.0.0.0:5555）
        if (routeRoot(ctx, port, log, probeRoot)) return finish("root setprop")

        // ⑤ Shizuku：已授权时才试
        if (routeShizuku(ctx, port, log)) return finish("Shizuku setprop")

        log.appendLine("所有可用通道都未能点亮 $port。")
        log.appendLine("→ 需要以下任意一条：常驻特权服务在跑（设置 › ADB 调试 › 固化权限）、")
        log.appendLine("  或设备已 root、或 Shizuku 已授权（root 启动的 Shizuku 才能写系统属性）。")
        return Result(false, port, "", log.toString())
    }

    /** 协程便利入口。 */
    suspend fun reviveAsync(
        ctx: Context,
        port: Int = AdbBootstrap.TCPIP_PORT,
        probeRoot: Boolean = false,
    ): Result = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
        revive(ctx, port, probeRoot)
    }

    /** 一行状态（UI 显示用）：5555 通不通 + 内置 adbd 是否在跑。 */
    fun status(ctx: Context): String = runCatching {
        val port = AdbBootstrap.TCPIP_PORT
        val up = probe(ctx, port)
        val embedded = if (AdbBootstrap.alive()) {
            AdbBootstrap.stripExit(AdbBootstrap.execSafe("__seltran_adbd__ status", 5000)).trim()
        } else "STOPPED（常驻特权服务未运行）"
        "固定端口 $port 探测：${if (up) "通" else "不通"} · 内置 adbd：$embedded"
    }.getOrDefault("固定端口状态未知")

    // ───────────────────────── 各通道实现 ─────────────────────────

    private fun routeWirelessTcpip(ctx: Context, port: Int, log: StringBuilder): Boolean {
        val st = AdbManager.state(ctx)
        if (st.port <= 0) {
            log.appendLine("· 无线调试 tcpip：没有记录过连接端口，跳过")
            return false
        }
        return runCatching {
            val key = AdbKeys.privateKey(ctx)
            val c = AdbClient()
            c.tls = true
            c.setClientCert(key, AdbKeys.certPem(ctx))
            c.connect("127.0.0.1", st.port, key)
            val reply = runCatching { c.tcpip(port) }.getOrDefault("")
            runCatching { c.close() }
            Thread.sleep(900)
            val ok = probe(ctx, port)
            log.appendLine("· 无线调试 tcpip：旧端口 ${st.port} 下达指令" +
                (if (reply.isNotBlank()) "（${reply.trim().take(40)}）" else "") +
                (if (ok) "，端口已通" else "，端口仍不通（adbd 可能拒绝或该 ROM 重置了端口）"))
            ok
        }.getOrElse {
            log.appendLine("· 无线调试 tcpip：旧无线连接已失效（${(it.message ?: "").take(60)}）")
            false
        }
    }

    private fun routeStarterSetprop(ctx: Context, port: Int, log: StringBuilder): Boolean {
        if (!AdbBootstrap.alive()) {
            log.appendLine("· 常驻服务 setprop：常驻特权服务未运行，跳过")
            return false
        }
        val raw = AdbBootstrap.execSafe(
            "setprop service.adb.tcp.port $port 2>&1; setprop ctl.restart adbd 2>&1; sleep 1; getprop service.adb.tcp.port",
            12_000,
        )
        val out = AdbBootstrap.stripExit(raw)
        Thread.sleep(600)
        val ok = probe(ctx, port)
        log.appendLine("· 常驻服务(setprop)：" + out.lineSequence().filter { it.isNotBlank() }
            .joinToString(" / ").take(140).ifBlank { "（无输出）" } + (if (ok) " → 端口已通" else ""))
        return ok
    }

    private fun routeEmbedded(ctx: Context, port: Int, log: StringBuilder): Boolean {
        if (!AdbBootstrap.alive()) {
            log.appendLine("· 内置 adbd：常驻特权服务未运行，无法启动内置 adbd（先点「固化权限」）")
            return false
        }
        val pub = runCatching { AdbKeys.publicKeyB64(ctx) }.getOrNull()
        if (pub.isNullOrBlank()) {
            log.appendLine("· 内置 adbd：本机 adb 公钥导出失败")
            return false
        }
        val out = AdbBootstrap.stripExit(
            AdbBootstrap.execSafe("__seltran_adbd__ start $port $pub", 10_000),
        ).trim()
        if (!out.contains("RUNNING")) {
            log.appendLine("· 内置 adbd 启动失败：${out.lineSequence().firstOrNull() ?: "（无输出）"}")
            return false
        }
        Thread.sleep(150)
        val ok = probe(ctx, port)
        log.appendLine("· 内置 adbd：$out" + (if (ok) " → 端口已通" else " → 进程回了 RUNNING 但 AUTH/连通校验失败"))
        return ok
    }

    private fun routeRoot(ctx: Context, port: Int, log: StringBuilder, probeRoot: Boolean): Boolean {
        val has = if (probeRoot) RootBridge.available() else RootBridge.cachedAvailable()
        if (!has) {
            log.appendLine("· root setprop：无可用 root 通道，跳过")
            return false
        }
        val out = runCatching {
            RootBridge.exec(
                "setprop service.adb.tcp.port $port; setprop ctl.restart adbd; sleep 1; getprop service.adb.tcp.port",
                15_000,
            )
        }.getOrNull()
        Thread.sleep(800)
        val ok = probe(ctx, port)
        log.appendLine("· root setprop：${(out ?: "执行失败").trim().replace('\n', ' ').take(80)}" +
            (if (ok) " → 端口已通" else " → 端口仍不通"))
        return ok
    }

    private fun routeShizuku(ctx: Context, port: Int, log: StringBuilder): Boolean {
        if (!runCatching { ShizukuBridge.granted() }.getOrDefault(false)) {
            log.appendLine("· Shizuku setprop：未安装/未运行/未授权，跳过")
            return false
        }
        val out = ShizukuBridge.exec(
            "setprop service.adb.tcp.port $port 2>&1; setprop ctl.restart adbd 2>&1",
            12_000,
        )
        Thread.sleep(800)
        val ok = probe(ctx, port)
        log.appendLine("· Shizuku setprop：" + (out ?: "执行失败").replace('\n', ' ').take(100) +
            (if (ok) " → 端口已通" else " → 端口仍不通（Shizuku 以 shell 域启动时受 SELinux 限制，root 启动才可写）"))
        return ok
    }
}
