package com.seltran.net.adb

import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * USB Host 侧的 ADB 传输层：把 adb 的 bulk 端点包成 [AdbTransport]。
 *
 * <h3>为什么要有这一层（v1.9.66 重做 USB 直连）</h3>
 * 旧实现（[com.seltran.net.UsbAdbManager] 内自带的 frame/readFrame/shell）是**另一套独立协议栈**，
 * 和无线侧已经跑通的 [AdbConnection] 完全重复，且有几处硬伤：
 * <ul>
 *   <li>CNXN banner 没有 NUL 结尾（adb 的 banner 是 C 字符串，必须 `host::features=…\0`）；</li>
 *   <li>OPEN 的 `shell:xxx` 也没有 NUL 结尾；</li>
 *   <li>自己写的 shell 循环**没有多流分发**，OKAY/WRTE 的 local/remote id 靠猜；</li>
 *   <li>读超时写死 10s —— 对方弹「允许 USB 调试吗」根本来不及点，直接判超时。</li>
 * </ul>
 * 现在只保留「物理层」：bulk 读写 → [InputStream]/[OutputStream]，
 * 上面的握手、RSA 认证、多流、OKAY 节流全部复用无线调试同一份 [AdbConnection]，
 * 两条链路从此是同一套代码，不再各自长 bug。
 *
 * <h3>超时语义（关键）</h3>
 * bulkTransfer 返回 -1 同时代表「超时」和「真错」，adb 协议里两者后果完全不同
 * （超时可以继续等，错必须断开）。这里用 [readTimeoutMs] 给足时间：
 * 握手阶段 180s（等用户在对方设备上点「允许」），进入执行阶段后调回 60s。
 * 详见 [setReadTimeout]。
 */
class UsbAdbTransport(
    private val connection: UsbDeviceConnection,
    private val iface: UsbInterface,
    private val inEp: UsbEndpoint,
    private val outEp: UsbEndpoint,
    override val name: String,
    readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
) : AdbTransport {

    private val ioLock = Any()

    @Volatile
    private var readTimeout: Int = readTimeoutMs

    @Volatile
    private var closed = false

    /** 握手后面的执行阶段把等待调短，免得一条命令挂 3 分钟。 */
    fun setReadTimeout(ms: Int) {
        readTimeout = ms.coerceIn(1_000, 600_000)
    }

    override val input: InputStream = object : InputStream() {
        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n <= 0) -1 else one[0].toInt() and 0xff
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            // bulkTransfer 的 -1 同时代表「超时（这段时间没有数据）」和「真错误」。
            // 旧实现一律抛 IOException —— 而 adb 空闲等 OKAY / 等命令输出是常态，
            // 于是 USB 链路空闲 60s（TLS 30s）就被自己的读线程拆掉。
            // 现在按「超时即继续等」处理，只有显式 close 或设备 fd 失效才结束。
            val deadline = System.currentTimeMillis() + MAX_IDLE_MS
            while (true) {
                if (closed) return -1
                val t0 = System.currentTimeMillis()
                val n = synchronized(ioLock) {
                    // bulkTransfer 直接写进调用方的数组，不做任何中间拷贝
                    connection.bulkTransfer(inEp, b, off, len, readTimeout)
                }
                if (closed) return -1
                if (n > 0) return n
                // n <= 0：本读窗口没数据，或设备已拔。先看 fd —— 拔线后 fd 立即失效，
                // 不会像旧实现那样拖着假「已连接」状态直到下次读超时。
                val fd = runCatching { connection.fileDescriptor }.getOrDefault(-1)
                if (fd < 0) throw IOException("USB 设备已断开（文件描述符失效）")
                // 拔线/异常时 bulkTransfer 会立刻返回 -1，不睡就是空转烤 CPU
                if (System.currentTimeMillis() - t0 < 20) {
                    runCatching { Thread.sleep(50) }
                }
                if (System.currentTimeMillis() >= deadline) {
                    throw IOException("USB 设备 ${MAX_IDLE_MS / 60_000} 分钟无任何数据，判定链路已死")
                }
            }
        }

        override fun available(): Int = 0
    }

    override val output: OutputStream = object : OutputStream() {
        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len == 0) return
            if (closed) throw IOException("USB 已断开")
            var sent = 0
            synchronized(ioLock) {
                while (sent < len) {
                    // 单次 bulkTransfer 不能超过端点能力，按 16KB 切片（adb 报文最大 1MB）
                    val size = minOf(MAX_BULK_CHUNK, len - sent)
                    val n = connection.bulkTransfer(outEp, b, off + sent, size, WRITE_TIMEOUT_MS)
                    if (n <= 0) throw IOException("USB 写入失败（bulkTransfer=$n）")
                    sent += n
                }
            }
        }

        override fun flush() { /* bulk 无缓冲，写即发出 */ }
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching { connection.releaseInterface(iface) }
        runCatching { connection.close() }
    }

    companion object {
        /** 握手阶段：等对方点「允许 USB 调试吗」的人工操作。 */
        const val DEFAULT_READ_TIMEOUT_MS = 180_000

        /** 执行阶段：单条命令多久没回包算超时。 */
        const val SHELL_READ_TIMEOUT_MS = 60_000

        private const val WRITE_TIMEOUT_MS = 30_000

        /** 读线程允许的最长完全空闲时间（超过视为链路已死；正常空闲等输出远低于此）。 */
        private const val MAX_IDLE_MS = 15 * 60_000L

        /** USB 单次 bulk 传输上限（高速端点 maxPacket ≤1024，16KB 足够且通用）。 */
        private const val MAX_BULK_CHUNK = 16 * 1024
    }
}
