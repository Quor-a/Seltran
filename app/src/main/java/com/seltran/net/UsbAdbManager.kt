package com.seltran.net

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.usb.UsbConfiguration
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import com.seltran.net.adb.AdbAuthException
import com.seltran.net.adb.AdbConnection
import com.seltran.net.adb.AdbConnectException
import com.seltran.net.adb.AdbKeyPair
import com.seltran.net.adb.UsbAdbTransport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File

/**
 * USB 直连（Android 官方 ADB over USB 的**主机侧**实现）——
 * 本机当 USB Host，用数据线（OTG / C2C）连另一台开了「USB 调试」的设备，
 * 完成 RSA 授权后即可在那台设备上执行 shell。
 *
 * <h3>v1.9.66 重做（用户实测「已连接但 Seltran 检测不出来」）</h3>
 *
 * 旧实现有两个层面的问题，且都不是「调参能好」的：
 *
 * **1. 检测层（本文件）**——旧 [devices] 只做两件事：遍历 `deviceList`、
 * 要求接口**恰好**是 `class 0xFF / subclass 0x42 / protocol 0x01`，不匹配就整个设备消失。
 * 于是任何一点偏差都表现为「页面上什么都没有」，用户完全无法判断是哪一环坏了：
 * <ul>
 *   <li>真机 `deviceList` 为空（本机没进**主机角色**、充电线没有数据线、OTG 没供电）；</li>
 *   <li>设备枚举到了，但对方是「仅充电 / MTP」模式，压根没有 adb 接口；</li>
 *   <li>adb 接口在**第 2 个 configuration** 里（Android 的 `getInterface()` 只看 config 0，这是平台限制）；</li>
 *   <li>有 adb 接口但没给 USB 权限，旧代码也照样把它藏起来。</li>
 * </ul>
 * 现在 [scan] 把**所有** USB 设备都返回，逐台给出 `match`（命中的是哪一级规则）
 * 与一句人话 `note`；[diagnose] 再补上「本机有没有 Host 能力」「kernel 层枚举到几个」
 * 这类系统级证据。默认不再有「静默空列表」。
 *
 * **2. 协议层**——旧的 frame/readFrame/shell 是第二套 ADB 协议栈（banner 没 NUL 结尾、
 * OPEN 没有 NUL、没有多流分发、10s 读超时连授权弹窗都等不完）。
 * 现在物理层换成 [UsbAdbTransport]（bulk → InputStream/OutputStream），
 * 握手 / RSA 认证 / 多流 / OKAY 节流全部复用无线调试跑通的 [AdbConnection]。
 *
 * <h3>两种链路的关系</h3>
 * 无线调试与 USB 直连是同一套 ADB 协议的不同传输层，上层能力完全一致。
 * 用法：`adb_shell` 工具的 `devices` / `usb_connect` / `usb_shell`，或在「设置 › ADB 调试 › USB 直连」。
 */
object UsbAdbManager {

    private const val ACTION_USB_PERMISSION = "com.seltran.USB_PERMISSION"

    /** adb 接口的官方标识：vendor-specific / subclass 0x42 / protocol 0x01。 */
    private const val ADB_CLASS = 0xFF
    private const val ADB_SUBCLASS = 0x42
    private const val ADB_PROTOCOL = 0x01

    // ───────────────────────── 数据结构 ─────────────────────────

    /** 命中的匹配等级，用来告诉用户「凭什么认为这台是 adb 设备」。 */
    enum class Match {
        /** 0xFF/0x42/0x01：官方 adb 复合接口。 */
        EXACT,

        /** 0xFF/0x42/任意 protocol：个别 OEM 改了 protocol。 */
        LOOSE,

        /** 任意 vendor-specific 接口且带 bulk IN+OUT：最后兜底，可能是私有协议。 */
        HEURISTIC,

        /** 枚举到了，但不是 adb 设备。 */
        NONE,
    }

    /** 一台 USB 设备（**不论像不像 adb**都会出现在 [scan] 结果里）。 */
    data class Target(
        val deviceId: Int,
        val vendorId: Int,
        val productId: Int,
        val label: String,
        val hasPermission: Boolean,
        val match: Match,
        /** 人话诊断：为什么不能连 / 现在能不能连。 */
        val note: String,
        /** 所有 configuration 的接口摘要，便于贴给开发者定位。 */
        val interfaceSummary: String,
        internal val device: UsbDevice,
        internal val iface: UsbInterface?,
        internal val configIndex: Int,
    ) {
        /** 是否具备连接条件（有 adb 接口 + 已授权）。 */
        val readyToConnect: Boolean get() = match != Match.NONE && hasPermission
    }

    /** 系统级自检：判断问题出在「本机不像主机」「kernel 没枚举」还是「对方不是 adb」。 */
    data class Diagnosis(
        val hostSupported: Boolean,
        val deviceCount: Int,
        val adbCount: Int,
        /** 内核 sysfs 里看到的 USB 设备（与 UsbManager 对不上时非常有价值）。 */
        val kernelDevices: List<String>,
        val tips: List<String>,
    )

    // ───────────────────────── 状态 ─────────────────────────

    private var connection: AdbConnection? = null
    private var transport: UsbAdbTransport? = null

    @Volatile
    var targetLabel: String = ""
        private set

    @Volatile
    var connected: Boolean = false
        // 读的时候实时核对底层连接活着没有：读线程因拔线/致命错误退出时，
        // AdbConnection 已 closed，但旧实现的 connected 永远是 true ——
        // UI 一直显示「已连接」，重连又被「已经连上了」挡回，只能杀进程。
        get() = field && connection?.isClosed == false
        private set

    /** 已连接设备的 deviceId（-1 = 未连接）。 */
    @Volatile
    var connectedDeviceId: Int = -1
        private set

    private val _events = MutableStateFlow(0L)

    /** USB 插拔 / 权限变化事件流：UI 收集后自动重扫，不必手动点「重新扫描」。 */
    val events: StateFlow<Long> = _events

    @Volatile
    private var permReceiver: BroadcastReceiver? = null

    /** 最近一次 USB 操作的结果（UI 可只读展示）。 */
    @Volatile
    var lastMessage: String = ""
        private set

    // ───────────────────────── 设备枚举 ─────────────────────────

    /** 列出所有 USB 设备（含不像 adb 的），用于 UI 与诊断。 */
    fun scan(ctx: Context): List<Target> {
        appCtx = ctx.applicationContext
        ensureReceiver(ctx)
        val um = ctx.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return emptyList()
        return runCatching {
            um.deviceList.values.sortedWith(
                compareByDescending<UsbDevice> { findAdb(um, it)?.first != null }
                    .thenBy { it.deviceId },
            ).map { toTarget(um, it) }
        }.getOrElse { emptyList() }
    }

    /** 兼容旧调用（PhoneTools 的 `devices` 分支）：只给一行行文字。 */
    fun devices(ctx: Context): List<String> = scan(ctx)
        .filter { it.match != Match.NONE }
        .map { "id=${it.deviceId} · ${it.vendorId}:${it.productId} · ${it.label} · ${if (it.hasPermission) "已授权" else "待授权"}" }

    private fun toTarget(um: UsbManager, d: UsbDevice): Target {
        val hit = findAdb(um, d)
        val name = buildString {
            append(d.productName?.takeIf { it.isNotBlank() } ?: "USB 设备")
            append(" ")
            append(String.format("%04x:%04x", d.vendorId, d.productId))
        }
        val summary = interfaceDigest(d)
        return when {
            hit == null -> Target(
                deviceId = d.deviceId, vendorId = d.vendorId, productId = d.productId,
                label = name, hasPermission = um.hasPermission(d),
                match = Match.NONE,
                note = "不是 adb 设备（接口 $summary）。对方需要在「开发者选项」里打开 USB 调试，" +
                    "并把 USB 用途从「仅充电 / MTP」切到「传输文件」。",
                interfaceSummary = summary, device = d, iface = null, configIndex = 0,
            )

            else -> {
                val (itf, cfgIndex, level) = hit
                val perm = um.hasPermission(d)
                Target(
                    deviceId = d.deviceId, vendorId = d.vendorId, productId = d.productId,
                    label = name, hasPermission = perm, match = level,
                    note = when {
                        level == Match.HEURISTIC ->
                            "推测为 adb 接口（接口不是标准 0xFF/0x42/0x01，$summary）：若连接失败，请对方重开 USB 调试。"
                        !perm -> "已识别 adb 接口，待系统授权：先点「授权」并在弹窗点允许。"
                        else -> "可连接（adb 接口在第 ${cfgIndex + 1} 个 configuration）。"
                    },
                    interfaceSummary = summary, device = d, iface = itf, configIndex = cfgIndex,
                )
            }
        }
    }

    /**
     * 在**所有 configuration** 里找 adb 接口。
     *
     * Android 的 `UsbDevice.getInterface(i)` 只看第一个 configuration（平台限制），
     * 有些设备把 adb 放在第二个 configuration，旧代码因此完全看不到。
     */
    private fun findAdb(
        um: UsbManager,
        d: UsbDevice,
    ): Triple<UsbInterface, Int, Match>? {
        var loose: Triple<UsbInterface, Int, Match>? = null
        var heuristic: Triple<UsbInterface, Int, Match>? = null
        val cfgCount = runCatching { d.configurationCount }.getOrDefault(1).coerceAtLeast(1)
        for (ci in 0 until cfgCount) {
            val cfg: UsbConfiguration = runCatching { d.getConfiguration(ci) }.getOrNull() ?: continue
            for (ii in 0 until runCatching { cfg.interfaceCount }.getOrDefault(0)) {
                val itf = runCatching { cfg.getInterface(ii) }.getOrNull() ?: continue
                if (itf.interfaceClass == ADB_CLASS && itf.interfaceSubclass == ADB_SUBCLASS &&
                    itf.interfaceProtocol == ADB_PROTOCOL
                ) {
                    return Triple(itf, ci, Match.EXACT)
                }
                if (loose == null && itf.interfaceClass == ADB_CLASS && itf.interfaceSubclass == ADB_SUBCLASS) {
                    loose = Triple(itf, ci, Match.LOOSE)
                }
                if (heuristic == null && itf.interfaceClass == ADB_CLASS &&
                    hasBulkPair(itf)
                ) {
                    heuristic = Triple(itf, ci, Match.HEURISTIC)
                }
            }
        }
        return loose ?: heuristic
    }

    private fun hasBulkPair(itf: UsbInterface): Boolean {
        var hasIn = false
        var hasOut = false
        for (i in 0 until runCatching { itf.endpointCount }.getOrDefault(0)) {
            val e = runCatching { itf.getEndpoint(i) }.getOrNull() ?: continue
            if (e.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (e.direction == UsbConstants.USB_DIR_IN) hasIn = true else hasOut = true
            }
        }
        return hasIn && hasOut
    }

    private fun interfaceDigest(d: UsbDevice): String {
        val parts = mutableListOf<String>()
        val cfgCount = runCatching { d.configurationCount }.getOrDefault(1).coerceAtLeast(1)
        for (ci in 0 until cfgCount) {
            val cfg = runCatching { d.getConfiguration(ci) }.getOrNull() ?: continue
            for (ii in 0 until runCatching { cfg.interfaceCount }.getOrDefault(0)) {
                val itf = runCatching { cfg.getInterface(ii) }.getOrNull() ?: continue
                parts += "cfg${ci + 1}/if${ii}[%02x/%02x/%02x,%dep]".format(
                    itf.interfaceClass, itf.interfaceSubclass, itf.interfaceProtocol,
                    runCatching { itf.endpointCount }.getOrDefault(0),
                )
            }
        }
        return if (parts.isEmpty()) "无接口信息" else parts.joinToString(" ")
    }

    // ───────────────────────── 系统级自检 ─────────────────────────

    /**
     * 判断「为什么看不到设备」。分三层取证：
     * 1. 本机有没有 USB Host（OTG）能力 —— 没有就永远不可能当主机；
     * 2. UsbManager 枚举到几台（Android 框架层）；
     * 3. kernel sysfs 枚举到几台（硬件/供电层，能区分「压根没插上」与「框架没暴露」）。
     */
    fun diagnose(ctx: Context): Diagnosis {
        val hostSupported = runCatching {
            ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)
        }.getOrDefault(false)
        val targets = scan(ctx)
        val adbCount = targets.count { it.match != Match.NONE }
        val kernel = kernelDevices(ctx)
        val tips = mutableListOf<String>()
        if (!hostSupported) {
            tips += "本机没有声明 USB Host（OTG）能力，无法作为主机控制外设 —— 这条链路在这台设备上不可用。"
        }
        if (targets.isEmpty() && kernel.isEmpty()) {
            tips += "系统完全没枚举到 USB 设备：① 换一条**能传数据**的线（多数附赠线只有电源）；" +
                "② 用 OTG 转接头，并确认本机是**主机角色**（USB-C 双头线换个方向插，谁供电谁当主机）；" +
                "③ 对方设备需要在解锁状态下重新插一次。"
        } else if (targets.isEmpty() && kernel.isNotEmpty()) {
            tips += "内核枚举到了 ${kernel.size} 个 USB 设备，但 Android 框架没暴露给应用（${kernel.joinToString("; ")}）。" +
                "这通常是内核对复合设备的支持问题，或本机不支持 USB Host。"
        }
        if (targets.isNotEmpty() && adbCount == 0) {
            tips += "枚举到 ${targets.size} 个 USB 设备，但没有一个有 adb 接口：" +
                "到**对方设备**上打开「开发者选项 › USB 调试」，并把 USB 用途切到「传输文件」。"
        }
        if (adbCount > 0 && targets.none { it.hasPermission }) {
            tips += "已识别到 adb 设备但还没授权：点设备行里的「授权」，在系统弹窗点「允许」。"
        }
        if (kernel.isNotEmpty() && targets.any { it.match == Match.NONE }) {
            tips += "注意：被电脑上的 adb server 占用的设备无法同时被本机使用，先在电脑上 `adb kill-server` 再插。"
        }
        return Diagnosis(hostSupported, targets.size, adbCount, kernel, tips)
    }

    /** 直接读 kernel 的 USB 设备列表（与 UsbManager 属于不同层，能对账）。 */
    private fun kernelDevices(ctx: Context): List<String> {
        val dir = File("/sys/bus/usb/devices")
        val files = runCatching { dir.listFiles() }.getOrNull() ?: return emptyList()
        return files.mapNotNull { d ->
            val vid = runCatching { File(d, "idVendor").readText().trim() }.getOrNull()
            val pid = runCatching { File(d, "idProduct").readText().trim() }.getOrNull()
            if (vid.isNullOrBlank() || pid.isNullOrBlank()) return@mapNotNull null
            val product = runCatching { File(d, "product").readText().trim() }.getOrNull()
            "$vid:$pid" + (product?.let { " $it" } ?: "")
        }.distinct()
    }

    // ───────────────────────── USB 权限 ─────────────────────────

    /**
     * 请求 USB 权限（系统会弹「允许访问该 USB 设备」）。
     * 结果异步到达；点允许后会通过 [events] 通知 UI，届时再连接。
     */
    @Suppress("UnspecifiedRegisterReceiverFlag", "DEPRECATION")
    fun requestPermission(ctx: Context, deviceId: Int) {
        val um = ctx.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return
        val dev = um.deviceList.values.find { it.deviceId == deviceId } ?: return
        if (um.hasPermission(dev)) {
            _events.value = System.currentTimeMillis()
            return
        }
        ensureReceiver(ctx)
        val pi = PendingIntent.getBroadcast(
            ctx, deviceId,
            Intent(ACTION_USB_PERMISSION).setPackage(ctx.packageName),
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        runCatching { um.requestPermission(dev, pi) }
            .onFailure { lastMessage = "发起 USB 授权失败：${it.message}" }
    }

    /** 注册插拔 + 授权广播（幂等）。用 applicationContext，进程内长期有效。 */
    @Synchronized
    fun ensureReceiver(ctx: Context) {
        if (permReceiver != null) return
        val app = ctx.applicationContext
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                val action = intent?.action ?: return
                if (action == ACTION_USB_PERMISSION) {
                    val granted = runCatching {
                        intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                    }.getOrDefault(false)
                    val dev = if (Build.VERSION.SDK_INT >= 33) {
                        intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        intent.getParcelableExtra(UsbManager.EXTRA_DEVICE) as? UsbDevice
                    }
                    if (granted) {
                        lastMessage = "USB 权限已授予：${dev?.productName ?: "设备"}"
                        // 授权后自动连一次，省掉用户再点一步。
                        // 🔴 必须离开主线程：握手要等对方点「允许」，最长 180s，广播回调在主线程会 ANR。
                        val id = dev?.deviceId
                        if (id != null && id >= 0) {
                            Thread({ runCatching { connect(app, id) } }, "usb-adb-autoconnect").apply {
                                isDaemon = true
                            }.start()
                        }
                    } else {
                        lastMessage = "USB 权限被拒绝。可在「设置 › 应用 › 特殊权限」里重新授权，或拔插数据线重试。"
                    }
                } else {
                    // ATTACHED / DETACHED
                    lastMessage = when (action) {
                        UsbManager.ACTION_USB_DEVICE_ATTACHED -> "检测到 USB 设备接入，正在重新识别…"
                        UsbManager.ACTION_USB_DEVICE_DETACHED -> "USB 设备已断开"
                        else -> lastMessage
                    }
                    if (action == UsbManager.ACTION_USB_DEVICE_DETACHED && connected) {
                        close()
                    }
                }
                _events.value = System.currentTimeMillis()
            }
        }
        val filter = IntentFilter().apply {
            addAction(ACTION_USB_PERMISSION)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        val flags = if (Build.VERSION.SDK_INT >= 33) Context.RECEIVER_NOT_EXPORTED else 0
        runCatching { app.registerReceiver(r, filter, flags) }
            .onSuccess { permReceiver = r }
    }

    // ───────────────────────── 连接 / 认证 ─────────────────────────

    /**
     * 连接并认证（阻塞，IO 线程调用）。
     * 首次连接会在**对方设备**上弹「允许 USB 调试吗」，需在对方设备点「允许」——
     * 读超时给到 180s，不会像旧版那样 10s 就判死。
     */
    fun connect(ctx: Context, deviceId: Int): String {
        val um = ctx.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return "USB 服务不可用"
        val target = scan(ctx).find { it.deviceId == deviceId }
            ?: return "未找到该 USB 设备（拔插一下重新扫描）"
        if (target.match == Match.NONE || target.iface == null) return target.note
        if (!target.hasPermission) {
            requestPermission(ctx, deviceId)
            return "已弹出系统授权框：点「允许」后会自动连接（没弹窗就去系统设置 › 应用 › 特殊权限检查 USB）。"
        }
        if (connected && connectedDeviceId == deviceId) return "已经连上 ${targetLabel} 了"

        close()
        val dev = target.device
        log("开始连接 dev=${dev.deviceId} %04x:%04x match=${target.match} cfg=${target.configIndex} if=${target.interfaceSummary}"
            .format(dev.vendorId, dev.productId))

        // openDevice / claimInterface 在设备刚接入的几百毫秒内经常失败（系统还在收尾），重试两次
        var opened: UsbDeviceConnection? = null
        var lastErr = "打开 USB 设备失败：可能被其他 adb 程序占用（先在电脑上 `adb kill-server`），或对方已拔出。"
        for (attempt in 0..1) {
            val cc = um.openDevice(dev)
            if (cc == null) {
                log("openDevice 返回 null（第 ${attempt + 1} 次）")
                runCatching { Thread.sleep(250) }
                continue
            }
            // 非首个 configuration：adb 接口在第 2+ 个配置里，需先激活（隐藏 API）
            if (target.configIndex > 0) {
                val ok = runCatching {
                    UsbDeviceConnection::class.java
                        .getMethod("setConfiguration", UsbConfiguration::class.java)
                        .invoke(cc, dev.getConfiguration(target.configIndex)) as? Boolean ?: false
                }.getOrDefault(false)
                if (!ok) {
                    cc.close()
                    log("setConfiguration 失败 cfg=${target.configIndex}")
                    return "该设备的 adb 接口在第 ${target.configIndex + 1} 个 configuration 里，系统不允许应用切换配置。" +
                        "请在对方设备把 USB 用途改成「传输文件」后重试。"
                }
            }
            if (!cc.claimInterface(target.iface, true)) {
                cc.close()
                log("claimInterface 失败（第 ${attempt + 1} 次）")
                lastErr = "占用 adb 接口失败：别的进程（电脑上的 adb server / 另一个 USB 应用）正占着。" +
                    "电脑上执行 `adb kill-server`，或拔线重插后再试。"
                runCatching { Thread.sleep(300) }
                continue
            }
            opened = cc
            break
        }
        val c = opened ?: return lastErr
        runCatching { c.setInterface(target.iface) }

        val inEp = epOf(target.iface, UsbConstants.USB_DIR_IN)
        val outEp = epOf(target.iface, UsbConstants.USB_DIR_OUT)
        if (inEp == null || outEp == null) {
            c.close()
            return "adb 接口端点异常（缺少 bulk IN/OUT，设备固件非标准）：${target.interfaceSummary}"
        }
        // 上一次异常中断会留下 halted 端点，不清掉第一个 bulk 就会失败。
        // clearHalt 是隐藏 API（@UnsupportedAppUsage），只能反射；失败不致命。
        runCatching {
            val m = UsbDeviceConnection::class.java.getMethod("clearHalt", UsbEndpoint::class.java)
            m.invoke(c, inEp)
            m.invoke(c, outEp)
        }

        val tp = UsbAdbTransport(
            connection = c,
            iface = target.iface,
            inEp = inEp,
            outEp = outEp,
            name = "usb:${dev.deviceId}",
        )
        val conn = AdbConnection(tp, AdbKeyPair.loadOrCreate(ctx))
        val err = runCatching { conn.connect() }.exceptionOrNull()
        if (err != null) {
            runCatching { conn.close() }
            runCatching { tp.close() }
            log("握手失败：${err.javaClass.simpleName} ${err.message}")
            val msg = when (err) {
                is AdbAuthException -> "认证未通过：请在**对方设备**上点「允许 USB 调试」（建议勾选「一律允许」）。"
                is AdbConnectException -> "握手失败：${err.message}"
                else -> "连接失败：${err.message ?: err.javaClass.simpleName}"
            }
            lastMessage = msg
            return msg
        }
        // 握手完成后进入执行阶段，缩短读超时
        tp.setReadTimeout(UsbAdbTransport.SHELL_READ_TIMEOUT_MS)
        connection = conn
        transport = tp
        connected = true
        connectedDeviceId = deviceId
        targetLabel = target.label
        val feat = conn.deviceFeatures.joinToString(",").ifBlank { "无（老设备）" }
        log("已连接 maxPayload=${conn.maxPayload} features=$feat")
        val msg = "USB ADB 已连接：$targetLabel。现在可以在这台设备上执行 shell（对端 uid 2000，features=$feat）。"
        lastMessage = msg
        return msg
    }

    private fun epOf(itf: UsbInterface, dir: Int): UsbEndpoint? {
        for (i in 0 until runCatching { itf.endpointCount }.getOrDefault(0)) {
            val e = runCatching { itf.getEndpoint(i) }.getOrNull() ?: continue
            if (e.type == UsbConstants.USB_ENDPOINT_XFER_BULK && e.direction == dir) return e
        }
        return null
    }

    // ───────────────────────── 执行 ─────────────────────────

    /**
     * 在被连接的设备上执行 shell（阻塞）。
     * 走 [AdbConnection.exec]：open `shell:cmd` → 收 WRTE（自动回 OKAY）→ CLSE 收尾。
     */
    fun shell(cmd: String, timeoutMs: Long = 30_000): String {
        val conn = connection
        if (!connected || conn == null) return "ERR: USB ADB 未连接（先在「USB 直连」页连接设备）"
        return runCatching { conn.exec(cmd, timeoutMs.coerceAtLeast(2_000)) }
            .getOrElse { "ERR: 执行失败：${it.message}" }
    }

    /** 设备侧一次性执行多条（`;` 连接），语义等同电脑 `adb -s <usb> shell`。 */
    fun shellAll(cmds: List<String>, timeoutMs: Long = 60_000): String =
        shell(cmds.joinToString("; "), timeoutMs)

    // ───────────────────── 诊断日志 ─────────────────────

    private val logLock = Any()

    /**
     * USB 链路操作日志（落 filesDir/usb_adb.log，超过 64KB 截半）。
     *
     * 为什么值得写文件：USB 链路没设备就没法真机调试，用户能贴回来的
     * 只有「页面上写了什么」。把 openDevice / claimInterface / 握手结果落盘，
     * 用户下次反馈「检测不到 / 连不上」时能直接看出卡在哪一步。
     */
    private fun log(line: String) {
        runCatching {
            val f = File(appCtx?.filesDir ?: return, "usb_adb.log")
            synchronized(logLock) {
                if (f.exists() && f.length() > 64 * 1024) {
                    val keep = runCatching { f.readLines().takeLast(200).joinToString("\n") }.getOrDefault("")
                    f.writeText(keep + "\n")
                }
                f.appendText(java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.US)
                    .format(java.util.Date()) + " " + line + "\n")
            }
        }
    }

    /** 最近的日志行（供 UI「复制诊断」带出）。 */
    fun logTail(n: Int = 60): String = runCatching {
        val f = File(appCtx?.filesDir ?: return "", "usb_adb.log")
        if (!f.exists()) "" else f.readLines().takeLast(n).joinToString("\n")
    }.getOrDefault("")

    /** 由 [scan] / [connect] 顺手记下来的 application context（仅为写日志）。 */
    @Volatile
    private var appCtx: Context? = null

    fun close() {
        runCatching { connection?.close() }
        runCatching { transport?.close() }
        connection = null
        transport = null
        connected = false
        connectedDeviceId = -1
        targetLabel = ""
    }
}
