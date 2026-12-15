package com.seltran.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import com.seltran.SeltranApp
import com.seltran.net.DomainManager
import com.seltran.net.ToolCatalog
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.concurrent.Executors

/**
 * 对外可连的 MCP HTTP 服务端（Streamable HTTP / JSON-RPC 2025-03-26）。
 *
 * 把Seltran自身的工具表以标准 MCP tools/list + tools/call 暴露出去，
 * 外部客户端（其它 App / 电脑 / 服务器）连 http://<域名>:<端口>/mcp 即可调用。
 * 只监听用户配置的端口；allowExternal=false 时绑定 127.0.0.1，绝不误暴露到公网。
 */
class McpHttpServerService : Service() {

    companion object {
        const val ACTION_START = "com.seltran.mcp.START"
        const val ACTION_STOP = "com.seltran.mcp.STOP"
        private const val CHANNEL = "seltran_mcp_server"
        @Volatile var running: Boolean = false
        @Volatile var lastError: String = ""

        /** 分发链真实产出的错误文本前缀（isError 判据，见 looksLikeError）。 */
        private val ERROR_PREFIXES = listOf(
            "工具执行失败", "工具执行出错", "工具执行异常",
            "未知工具", "执行失败", "命令执行失败", "工具包运行器执行失败",
            "ADB 执行失败", "Root 执行失败", "ERR:",
            "✘",
        )
    }

    private var server: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    @Volatile private var stopped = false
    private val starting = java.util.concurrent.atomic.AtomicBoolean(false)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopSelf(); return START_NOT_STICKY }
        if (running) return START_STICKY
        // 双重启动竞态防护：并发两次 onStartCommand 时，第二个 bind 必撞 EADDRINUSE，
        // 走 catch 后 stopSelf() 会把健康的第一个服务一起带下线。CAS 占位，同一时刻只留一条启动路径。
        if (!starting.compareAndSet(false, true)) return START_STICKY
        startForeground(8712, notification())
        val cfg = DomainManager.load(this)
        pool.execute {
            try {
                val ss = ServerSocket()
                ss.reuseAddress = true
                // 外绑前置条件：allowExternal 且已设访问令牌。未设令牌时安全回退仅本机，
                // 绝不裸绑 0.0.0.0 把零鉴权的 seltranshell/root_shell 暴露到局域网/公网。
                val external = cfg.allowExternal && cfg.mcpToken.isNotBlank()
                ss.bind(
                    InetSocketAddress(
                        if (external) "0.0.0.0" else "127.0.0.1",
                        cfg.port,
                    ),
                )
                server = ss
                running = true
                starting.set(false)
                lastError = ""
                if (cfg.allowExternal && cfg.mcpToken.isBlank()) {
                    // 提醒放这里：上面 lastError="" 是启动成功清旧错，警告要在其后写
                    lastError = "已开启局域网访问但未设置访问令牌，已回退仅本机监听（域名设置里生成令牌后重启服务）"
                }
                while (!stopped && !ss.isClosed) {
                    val socket = runCatching { ss.accept() }.getOrNull() ?: break
                    pool.execute { runCatching { handle(socket) } }
                }
            } catch (e: Exception) {
                lastError = "MCP 服务启动失败：${e.message}"
                running = false
                starting.set(false)
                stopSelf()
            }
        }
        return START_STICKY
    }

    private fun handle(socket: java.net.Socket) {
        socket.soTimeout = 15_000
        val input = socket.getInputStream()
        // 请求头按字节读到 \r\n\r\n（头部只有几百字节）。请求体必须按 Content-Length 精确读
        // 【字节】再整体 UTF-8 解码——旧实现用 InputStreamReader 按【字符】凑长度：Content-Length
        // 是字节数，中文一字 3 字节，多字节请求体永远凑不齐字符数 → 读到 soTimeout 抛异常 →
        // 既不回包也不关连接，客户端挂死 + socket 泄漏（真机实证：2.4KB 中文体 25s 无响应）。
        val headBuf = ByteArrayOutputStream(1024)
        var window = 0
        while (true) {
            val b = input.read()
            if (b < 0) return
            headBuf.write(b)
            window = (window shl 8) or (b and 0xFF)
            if (window == 0x0D0A0D0A) break // \r\n\r\n
            if (headBuf.size() > 32 * 1024) return // 请求头异常超长，直接断开
        }
        val head = headBuf.toString("ISO-8859-1")
        val requestLine = head.substringBefore("\r\n")
        var length = 0
        for (line in head.substringAfter("\r\n").split("\r\n")) {
            if (line.startsWith("Content-Length:", true)) {
                length = line.substringAfter(':').trim().toIntOrNull() ?: 0
            }
        }
        if (length < 0 || length > 8 * 1024 * 1024) {
            socket.getOutputStream().use {
                it.write("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                it.flush()
            }
            socket.close()
            return
        }
        val body = if (length > 0) {
            val buf = ByteArray(length)
            var n = 0
            while (n < length) {
                val r = input.read(buf, n, length - n)
                if (r <= 0) break
                n += r
            }
            String(buf, 0, n, Charsets.UTF_8)
        } else ""

        val path = requestLine.split(' ').getOrNull(1)?.substringBefore('?') ?: ""
        val response = when {
            requestLine.startsWith("GET") && path == "/health" ->
                jsonResponse("""{"status":"ok","tools":${ToolCatalog.defs(this).size}}""")
            requestLine.startsWith("POST") && path == "/mcp" -> {
                if (!authOk(socket, head)) {
                    jsonResponse(
                        rpcError(null, -32001, "未授权：外网访问需携带 Authorization: Bearer <访问令牌> 或 X-Seltran-Token 头"),
                        "401 Unauthorized",
                    )
                } else when (val reply = dispatch(body)) {
                    // JSON-RPC 通知（无 id）：按规范不回响应体。旧实现回 result(id:null)，
                    // 属非法响应，标准客户端会困惑或挂起等真正的方法响应。
                    null -> "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    else -> jsonResponse(reply)
                }
            }
            else -> "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
        socket.getOutputStream().use { out ->
            out.write(response.toByteArray(Charsets.UTF_8))
            out.flush()
        }
        socket.close()
    }

    private fun jsonResponse(body: String, status: String = "200 OK"): String =
        "HTTP/1.1 $status\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Mcp-Session-Id: seltran-${java.util.UUID.randomUUID()}\r\n" +
            "Cache-Control: no-cache\r\n" +
            "Content-Length: ${body.toByteArray(Charsets.UTF_8).size}\r\n" +
            "Connection: close\r\n\r\n$body"

    /** 外网调用必须携带访问令牌；本机回环（含 adb forward 进来的流量）免令牌。 */
    private fun authOk(socket: java.net.Socket, head: String): Boolean {
        if (socket.inetAddress?.isLoopbackAddress == true) return true
        val token = DomainManager.load(this).mcpToken.trim()
        if (token.isEmpty()) return false
        for (line in head.split("\r\n")) {
            val l = line.trim()
            if (l.startsWith("Authorization:", true)) {
                if (l.substringAfter(':').trim().removePrefix("Bearer").trim() == token) return true
            } else if (l.startsWith("X-Seltran-Token:", true)) {
                if (l.substringAfter(':').trim() == token) return true
            }
        }
        return false
    }

    /**
     * JSON-RPC 分发。支持单条与批量数组（JSON-RPC 2.0 批量）。
     * 返回 null = 这是通知（无 id），调用方回 HTTP 202 不带响应体。
     */
    private fun dispatch(body: String): String? {
        val t = body.trim()
        if (t.startsWith("[")) {
            // 批量请求：JSONObject(body) 直接解析数组必失败（旧实现对批量一律回 -32700）。
            val arr = runCatching { JSONArray(t) }.getOrNull()
                ?: return rpcError(null, -32700, "JSON 解析失败")
            if (arr.length() == 0) return rpcError(null, -32600, "批量请求不能是空数组")
            val out = JSONArray()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i)
                if (item == null) {
                    out.put(JSONObject(rpcError(null, -32600, "批量条目必须是 JSON 对象")))
                    continue
                }
                dispatchOne(item)?.let { out.put(JSONObject(it)) }
            }
            return if (out.length() == 0) null else out.toString()
        }
        val req = runCatching { JSONObject(t) }.getOrNull()
            ?: return rpcError(null, -32700, "JSON 解析失败")
        return dispatchOne(req)
    }

    private fun dispatchOne(req: JSONObject): String? {
        val id = req.opt("id")
        val isNotification = !req.has("id") || req.isNull("id")
        val resp = when (req.optString("method")) {
            "initialize" -> result(id, JSONObject().apply {
                put("protocolVersion", "2025-03-26")
                put("capabilities", JSONObject().put("tools", JSONObject().put("listChanged", false)))
                put("serverInfo", JSONObject().put("name", "seltran-mcp").put("version", "1.0"))
            })
            "notifications/initialized" -> result(id, JSONObject())
            "ping" -> result(id, JSONObject())
            "tools/list" -> result(id, JSONObject().put("tools", toolsList()))
            "tools/call" -> {
                val params = req.optJSONObject("params")
                val name = params?.optString("name").orEmpty()
                val args = params?.optJSONObject("arguments")?.toString() ?: "{}"
                val text = runCatching { callTool(name, args) }
                    .getOrElse { "工具执行失败：${it.message}" }
                val content = JSONArray().put(JSONObject().put("type", "text").put("text", text))
                result(id, JSONObject().put("content", content).put("isError", looksLikeError(text)))
            }
            else -> rpcError(id, -32601, "未知方法：${req.optString("method")}")
        }
        return if (isNotification) null else resp
    }

    /**
     * isError 判据：认分发链真实产出的错误前缀。旧实现只认 startsWith("工具执行失败")，
     * 而真实错误前缀是「工具执行出错 / 工具执行异常 / 未知工具 / ✘ / 执行失败 / ERR:」，
     * 于是真错误（如 random_number 空区间崩溃）全被判 isError:false，客户端当成成功。
     */
    private fun looksLikeError(text: String): Boolean {
        val first = text.trimStart()
        return ERROR_PREFIXES.any { first.startsWith(it) }
    }

    /** OpenAI function 定义 → MCP tools/list 条目。 */
    private fun toolsList(): JSONArray {
        val out = JSONArray()
        ToolCatalog.defs(SeltranApp.instance).forEach { def ->
            val fn = runCatching { JSONObject(def.json.toString()).getJSONObject("function") }.getOrNull() ?: return@forEach
            val item = JSONObject().apply {
                put("name", fn.optString("name"))
                put("description", fn.optString("description"))
                put("inputSchema", fn.optJSONObject("parameters") ?: JSONObject().put("type", "object"))
            }
            out.put(item)
        }
        return out
    }

    private fun callTool(name: String, args: String): String {
        // 统一走 ToolDispatch —— 与对话/语音/shell 同一份分发，tools/list 列得出的
        // 工具这里就调得动。旧的手写 if-链漏了 voice/notify/document/auto/kaleido/
        // seltranbox/connector/delegate_task 等，且 MediaTools 传 null config 会直接
        // requireNotNull 抛错（列得出却调不动）。executeForShell 会读真实模型配置。
        // 这里不再递归排除 seltranshell：MCP 端点是独立进程边界，不构成 shell 套娃。
        return com.seltran.net.ToolDispatch.executeForShell(SeltranApp.instance, name, args)
    }

    private fun result(id: Any?, value: JSONObject): String =
        JSONObject().put("jsonrpc", "2.0").put("id", id ?: JSONObject.NULL).put("result", value).toString()

    private fun rpcError(id: Any?, code: Int, message: String): String =
        JSONObject().put("jsonrpc", "2.0").put("id", id ?: JSONObject.NULL)
            .put("error", JSONObject().put("code", code).put("message", message)).toString()

    private fun notification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL, "MCP 服务", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL)
        } else @Suppress("DEPRECATION") Notification.Builder(this)
        return b.setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("Seltran MCP 服务运行中")
            .setContentText("对外工具接口已就绪")
            .setOngoing(true).build()
    }

    override fun onDestroy() {
        stopped = true
        runCatching { server?.close() }
        pool.shutdownNow()
        running = false
        super.onDestroy()
    }
}
