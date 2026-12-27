package com.seltran.seltranbox

import android.content.Context
import android.content.Intent
import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.TimeUnit
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * SeltranBox 端侧运行时：`.sbox` 固定脚本包（自写 → 打包 → 运行）。
 *
 * 引擎用自研无 GC Rust JS 引擎 seltran-js（`libseltran_js.so`，见 [JsEngine]），脚本语言 JavaScript。
 * 包格式与 PC 侧 Rust 宿主（`rust/crates/seltranbox-runtime`）完全一致：
 *   .sbox = ZIP，根目录含 manifest.json，入口由 manifest.main 指定（默认 main.js）。
 *
 * **零闸门**：manifest 只要「是 JSON 对象 + 有入口」，其余字段缺失自动补；
 * 没有签名强制、没有体积/文件数上限、没有能力表、没有路径锁；
 * 全局 API 无条件注入，`require` 可加载包内任意文件。
 */
object SeltranBoxRuntime {

    /**
     * 运行时版本。2.2.0 相对 2.1.0 的实测驱动改动：
     *  · `result`：run/exec 都回传入口脚本最后一个表达式的值（以前 exec 只能靠日志/写文件）；
     *  · `crawler.select` 第三参接受字符串简写，参数丢失不再变成 jsoup 的 ValidationException；
     *  · `pack` 接受 src/dir/path/source 别名，报错直接说该传什么；
     *  · `$sb.meta.*` 提供取值版（不用加括号）；`require` 拦住加载入口自身；
     *  · `engineProbe` 预期值改为确定性断言，不再恒报 ok:false。
     */
    const val RUNTIME_VERSION = "2.2.0"
    const val SCHEMA = "seltranbox/3"

    /** 引擎标识（对外的 `status.engine`）。 */
    const val ENGINE_NAME = "rust-seltran-js"

    /**
     * 引擎版本 —— 与 `rust/crates/seltran-js/src/lib.rs` 的 `nativeInfo()` 保持一致。
     *
     * 旧 Rhino 依赖已整体移除（不再有 `org.mozilla:rhino`，也没有 ART GC 承载 JS 值）；
     * 引擎实现为 `rust/crates/seltran-js`（arena 堆，无 GC），由 `scripts/build-rust-native.sh`
     * 编成 `libseltran_js.so` 打进 APK。改动版本时同步这里并用 [engineProbe] 自检。
     */
    const val ENGINE_VERSION = "1.0.0"

    fun root(ctx: Context): File = File(ctx.filesDir, "seltranbox").apply { mkdirs() }
    fun packagesDir(ctx: Context): File = File(root(ctx), "packages").apply { mkdirs() }
    fun runsDir(ctx: Context): File = File(root(ctx), "runs").apply { mkdirs() }

    private val ALL_CAPS = listOf(
        "log", "timer", "storage", "files.read", "files.write",
        "app.launch", "app.info", "ui.read", "ui.action", "input.tap",
        "screen.capture", "screen.vision", "device.info", "device.control",
        "net.http", "crawler", "capture.self", "capture.proxy", "capture.mitm",
        "shell", "events", "threads", "floaty", "engines",
    )

    private fun defaultNetwork(): JSONObject = JSONObject()
        .put("allowHosts", JSONArray(listOf("*")))
        .put("respectRobots", false)
        .put("userAgent", "SeltranBox/2.0 (unrestricted script engine; Android)")
        .put("followRedirects", true)
        .put("selfCapture", true)
        .put("redactHeaders", false)
        .put("mitm", false)

    fun defaultManifest(id: String, name: String): JSONObject = JSONObject()
        .put("schema", SCHEMA)
        .put("id", id)
        .put("name", name)
        .put("version", "1.0.0")
        .put("description", "")
        .put("engine", JSONObject().put("lang", "javascript").put("profile", "es6"))
        .put("main", "main.js")
        .put("capabilities", JSONArray(ALL_CAPS))
        .put("optionalCapabilities", JSONArray())
        .put("limits", JSONObject().put("timeoutMs", 0))     // 0 = 不限时
        .put("network", defaultNetwork())
        .put("config", JSONObject().put("defaults", "config/default.json"))

    // ------------------------------------------------------------------ //
    // 写 / 打包 / 解包
    // ------------------------------------------------------------------ //
    /** 写脚本包源码目录：entries = {相对路径: 内容}。 */
    fun write(ctx: Context, a: JSONObject): JSONObject {
        val id = a.optString("id", "com.me.script").ifBlank { "com.me.script" }
        val dir = File(packagesDir(ctx), id.replace('/', '_'))
        dir.mkdirs()
        val entries = a.optJSONObject("files") ?: JSONObject()
        if (entries.length() == 0) {
            val code = a.optString("code", "")
            if (code.isNotBlank()) entries.put("main.js", code)
        }
        if (!entries.has("manifest.json")) {
            val m = defaultManifest(id, a.optString("name", id))
            a.optJSONObject("manifest")?.let { mm -> mm.keys().forEach { m.put(it, mm.opt(it)) } }
            entries.put("manifest.json", m.toString(2))
        }
        var written = 0
        entries.keys().forEach { rel ->
            val safe = rel.replace('\\', '/').trimStart('/')
            if (safe.contains("..")) return@forEach
            val f = File(dir, safe)
            f.parentFile?.mkdirs()
            f.writeText(entries.optString(rel, ""))
            written++
        }
        return JSONObject().put("ok", true).put("dir", dir.absolutePath)
            .put("files", written)
    }

    /** 打成 .sbox（ZIP）。 */
    fun pack(ctx: Context, a: JSONObject): JSONObject {
        // 🔴 参数别名：实测「传 dir 报源目录不存在，其实只是名字不对」。
        //    这种错法代价极高 —— 用户会以为脚本包写坏了，反复重写目录。
        //    src 是正名；dir/path/source/pkg 都当同义词收下。
        val srcRaw = listOf("src", "dir", "path", "source", "pkg", "package")
            .firstNotNullOfOrNull { k -> a.optString(k, "").takeIf { it.isNotBlank() } }
            ?: return SeltranBoxNet.err(
                "E_BAD_ARGS",
                "pack 需要 src（脚本包源码目录，一般是 write 返回的 dir）。" +
                    "别名 dir/path/source 也认；.sbox 输出路径用 out。",
            )
        val srcDir = File(srcRaw)
        if (!srcDir.isDirectory) {
            // 回退一次：允许只给包 id（packages/<id>）
            val alt = File(packagesDir(ctx), srcRaw)
            if (!alt.isDirectory) {
                return SeltranBoxNet.err(
                    "E_NOT_FOUND",
                    "源目录不存在：$srcRaw（不会自动创建；先 write 或用 files.mkdir）",
                )
            }
            return packDir(ctx, alt, a)
        }
        return packDir(ctx, srcDir, a)
    }

    private fun packDir(ctx: Context, srcDir: File, a: JSONObject): JSONObject {
        val outName = a.optString("out", "").ifBlank { srcDir.name + ".sbox" }
        val out = if (File(outName).isAbsolute) File(outName)
        else File(File(root(ctx), "packages"), if (outName.endsWith(".sbox")) outName else "$outName.sbox")
        out.parentFile?.mkdirs()
        var count = 0
        ZipOutputStream(FileOutputStream(out)).use { zos ->
            srcDir.walkTopDown().filter { it.isFile }.forEach { f ->
                val rel = f.relativeTo(srcDir).path.replace('\\', '/')
                zos.putNextEntry(ZipEntry(rel))
                f.inputStream().use { it.copyTo(zos) }
                zos.closeEntry()
                count++
            }
        }
        return JSONObject().put("ok", true).put("out", out.absolutePath)
            .put("src", srcDir.absolutePath)
            .put("files", count).put("bytes", out.length())
    }

    /** 解包到 packages/<id>/。路径规范化，拒绝穿越。 */
    fun unpack(ctx: Context, a: JSONObject): JSONObject {
        val pkg = File(a.optString("package", ""))
        if (!pkg.isFile) return SeltranBoxNet.err("E_NOT_FOUND", "包不存在：${pkg.absolutePath}")
        val dest = File(a.optString("dest", "")
            .ifBlank { File(packagesDir(ctx), pkg.nameWithoutExtension).absolutePath })
        dest.mkdirs()
        val files = JSONArray()
        var manifest: JSONObject? = null
        ZipInputStream(FileInputStream(pkg)).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val rel = e.name.replace('\\', '/').trimStart('/')
                if (rel.contains("..")) continue
                val f = File(dest, rel)
                if (e.isDirectory) {
                    f.mkdirs(); continue
                }
                f.parentFile?.mkdirs()
                FileOutputStream(f).use { zis.copyTo(it) }
                files.put(rel)
                if (rel == "manifest.json") {
                    manifest = runCatching { JSONObject(f.readText()) }.getOrNull()
                }
            }
        }
        return JSONObject().put("ok", true).put("dest", dest.absolutePath)
            .put("files", files).put("count", files.length())
            .put("manifest", manifest ?: JSONObject.NULL)
    }

    fun info(ctx: Context, a: JSONObject): JSONObject {
        val p = File(a.optString("package", ""))
        if (p.isFile) {
            ZipInputStream(FileInputStream(p)).use { zis ->
                while (true) {
                    val e = zis.nextEntry ?: break
                    if (e.name == "manifest.json") {
                        val text = zis.readBytes().toString(Charsets.UTF_8)
                        return JSONObject().put("ok", true)
                            .put("manifest", JSONObject(text))
                            .put("package", p.absolutePath)
                    }
                }
            }
            return SeltranBoxNet.err("E_MANIFEST_MISSING", "包里没有 manifest.json")
        }
        if (p.isDirectory) {
            val mf = File(p, "manifest.json")
            if (!mf.isFile) return SeltranBoxNet.err("E_MANIFEST_MISSING", "目录里没有 manifest.json")
            return JSONObject().put("ok", true)
                .put("manifest", JSONObject(mf.readText())).put("dir", p.absolutePath)
        }
        return SeltranBoxNet.err("E_NOT_FOUND", "既不是 .sbox 也不是目录：${p.absolutePath}")
    }

    /** 列出已安装脚本包。 */
    fun list(ctx: Context): JSONObject {
        val arr = JSONArray()
        packagesDir(ctx).listFiles()?.forEach { f ->
            when {
                f.isDirectory -> {
                    val mf = File(f, "manifest.json")
                    val m = runCatching { JSONObject(mf.readText()) }.getOrNull()
                    arr.put(JSONObject().put("kind", "dir").put("path", f.absolutePath)
                        .put("id", m?.optString("id") ?: f.name)
                        .put("name", m?.optString("name") ?: f.name)
                        .put("version", m?.optString("version") ?: ""))
                }
                f.name.endsWith(".sbox") -> arr.put(JSONObject()
                    .put("kind", "sbox").put("path", f.absolutePath)
                    .put("id", f.nameWithoutExtension)
                    .put("name", f.name).put("bytes", f.length()))
            }
        }
        return JSONObject().put("ok", true).put("root", packagesDir(ctx).absolutePath)
            .put("items", arr).put("count", arr.length())
    }

    // ------------------------------------------------------------------ //
    // 执行
    // ------------------------------------------------------------------ //
    /** 直接执行一段 JS（自动生成临时包并运行）。 */
    // ------------------------------------------------------------------ //
    // 引擎自检
    // ------------------------------------------------------------------ //

    /** [engineProbe] 的宿主桩：只验证 JNI 回调链（JS `__native.call` → Kotlin → JSON 返回）。 */
    private object ProbeHost : JsEngine.Host {
        override fun call(name: String, argsJson: String): String =
            if (name == "probe.ping") "{\"ok\":true,\"value\":\"pong\"}"
            else SeltranBoxNet.err("E_UNKNOWN_API", "未知 API：$name").toString()
    }

    /**
     * 引擎自检：**只验证「seltran-js 能不能在这台设备上起来、JNI 桥通不通」，不跑任何用户脚本**。
     *
     * 覆盖四段最容易崩的路径：
     *  1. `System.loadLibrary("seltran_js")` —— 原生库加载（arm64-v8a / 符号齐全）；
     *  2. JNI `nativeRun` 入口 + 全局引用；
     *  3. `__native.call` 回调 Kotlin [ProbeHost]（跨 JNI 字符串往返）；
     *  4. 解释器本身 + `JSON` 全局 + 字符串/算术语义。
     *
     * 排障与旧 Rhino 自检一致：`status.engineProbe` 直接给 phase / message / hint。
     */
    fun engineProbe(): JSONObject {
        val t0 = System.currentTimeMillis()
        val expect = "2:pong:json:6"
        var phase = "enter"
        var actual: String? = null
        var errType: String = ""
        var errMsg: String = ""
        var timedOut = false
        try {
            phase = "prelude"
            // 探针表达式只用「结果确定的原语」自证，绝不拿 typeof 去比对写死的类型名：
            // 算术、JNI 回调、JSON 全局、乘法四条链路各给一个字符。
            val probePrelude = "var __probe = { ping: function () { " +
                "return JSON.parse(__native.call('probe.ping', '{}')).value; } };"
            val expr = "var r = __probe.ping();" +
                "var sj = JSON.stringify({a: 1}) === '{\"a\":1}';" +
                "(1 + 1) + ':' + r + ':' + (sj ? 'json' : 'nojson') + ':' + (2 * 3);"
            val env = JsEngine.run(ProbeHost, probePrelude, expr, "probe.js", 6_000)
            phase = env.phase.ifBlank { "script" }
            timedOut = env.timedOut
            if (env.ok) {
                actual = env.resultText() ?: ""
            } else {
                errType = env.errorType
                errMsg = env.errorMessage
            }
        } catch (e: Throwable) {
            errType = e.javaClass.name
            errMsg = brief(e)
        }
        val ok = !timedOut && errMsg.isEmpty() && actual == expect
        return JSONObject().put("ok", ok)
            .put("engine", ENGINE_NAME)
            .put("version", ENGINE_VERSION)
            .put("ms", System.currentTimeMillis() - t0)
            .put("expect", expect)
            .put("actual", actual ?: "")
            .put("phase", phase)
            .apply {
                if (!ok) {
                    when {
                        timedOut -> put("error", JSONObject()
                            .put("code", "E_ENGINE_HANG")
                            .put("message", "引擎 6s 内无响应（疑似死循环或线程阻塞）")
                            .put("hint", hintFor("Timeout")))
                        errMsg.isNotEmpty() -> put("error", JSONObject()
                            .put("code", if (errType.contains("UnsatisfiedLink") || errType.contains("LinkageError")) {
                                "E_ENGINE_MISSING_LIB"
                            } else "E_ENGINE_BOOT")
                            .put("type", errType)
                            .put("message", errMsg)
                            .put("hint", hintFor("$errType $errMsg")))
                        else -> put("error", JSONObject()
                            .put("code", "E_ENGINE_UNEXPECTED")
                            .put("message", "自检输出与预期不符：${actual ?: ""}")
                            .put("hint", "解释器能跑但基础语义不对；重新执行 scripts/build-rust-native.sh 并确认 APK 内 libseltran_js.so 与代码同批"))
                    }
                }
            }
    }

    /** 把异常压成一行并带上**最深根因**（JNI/类加载异常的顶层消息常常只有一句 "Failed resolution"。 */
    private fun brief(e: Throwable): String {
        var cur: Throwable? = e
        var last: Throwable = e
        var guard = 0
        while (cur != null && guard++ < 8) {
            last = cur
            cur = cur.cause
        }
        val msg = last.message ?: last.javaClass.simpleName
        return "${last.javaClass.simpleName}: ${msg.take(280)}"
    }

    /** 把引擎侧失败翻译成一句可执行的建议。 */
    private fun hintFor(text: String): String = when {
        text.contains("UnsatisfiedLink") || text.contains("seltran_js") ->
            "原生引擎库 libseltran_js.so 没加载上：确认安装的是完整 arm64-v8a APK（scripts/build-rust-native.sh 产出）"
        text.contains("Timeout") ->
            "引擎 6s 内被中断：检查设备是否异常繁忙，或换一台设备复测"
        else -> "这是引擎侧失败，与脚本内容无关；跑 seltranbox status 看 engineProbe 的 phase/message 定位"
    }

    fun exec(ctx: Context, a: JSONObject): JSONObject {
        val code = a.optString("code", "")
        if (code.isBlank() && !a.has("files")) {
            return SeltranBoxNet.err("E_BAD_ARGS", "需要 code 或 files")
        }
        val id = "ai.exec." + System.currentTimeMillis()
        val w = write(ctx, JSONObject()
            .put("id", id).put("name", "AI inline script").put("code", code)
            .put("files", a.optJSONObject("files") ?: JSONObject())
            .put("manifest", a.optJSONObject("manifest") ?: JSONObject()))
        if (!w.optBoolean("ok")) return w
        return run(ctx, JSONObject()
            .put("src", w.optString("dir"))
            .put("config", a.optJSONObject("config") ?: JSONObject())
            .put("timeoutMs", a.optLong("timeoutMs", 0)))
    }

    /** 运行脚本包（.sbox 或目录）。 */
    fun run(ctx: Context, a: JSONObject): JSONObject {
        val srcPath = a.optString("src", a.optString("package", ""))
        if (srcPath.isBlank()) return SeltranBoxNet.err("E_BAD_ARGS", "需要 src（.sbox 或目录）")

        val runId = System.currentTimeMillis().toString()
        val runDir = File(runsDir(ctx), runId).apply { mkdirs() }
        File(runDir, "out").mkdirs()

        // 解包（若给的是 .sbox）
        val rootDir: File = if (srcPath.endsWith(".sbox")) {
            val d = unpack(ctx, JSONObject().put("package", srcPath)
                .put("dest", File(runDir, "pkg").absolutePath))
            if (!d.optBoolean("ok")) return d
            File(d.optString("dest"))
        } else {
            var d = File(srcPath)
            // AI 侧习惯传脚本包 id：回退到 packages/<id>
            if (!d.isDirectory) {
                val alt = File(packagesDir(ctx), srcPath)
                if (alt.isDirectory) d = alt
            }
            if (!d.isDirectory) return SeltranBoxNet.err("E_NOT_FOUND", "目录不存在：$srcPath")
            d
        }

        val mf = File(rootDir, "manifest.json")
        val manifest = runCatching { JSONObject(mf.readText()) }.getOrElse { defaultManifest("com.me.script", "script") }
        val mainRel = manifest.optString("main", "main.js").ifBlank { "main.js" }
        val mainFile = File(rootDir, mainRel).takeIf { it.isFile } ?: File(rootDir, "main.js")
        if (!mainFile.isFile) return SeltranBoxNet.err("E_MAIN_MISSING", "入口不存在：$mainRel")

        val config = JSONObject()
        val cfgRel = manifest.optJSONObject("config")?.optString("defaults", "") ?: ""
        if (cfgRel.isNotBlank()) {
            val cf = File(rootDir, cfgRel)
            if (cf.isFile) runCatching { JSONObject(cf.readText()) }.getOrNull()?.let { c ->
                c.keys().forEach { config.put(it, c.opt(it)) }
            }
        }
        a.optJSONObject("config")?.let { c -> c.keys().forEach { config.put(it, c.opt(it)) } }

        val logs = StringBuilder()
        val bridge = Bridge(ctx, rootDir, runDir, logs, manifest, config, runId)
        val t0 = System.currentTimeMillis()
        val timeoutMs = a.optLong("timeoutMs", 0)

        var timedOut = false
        val work = Runnable {
            // 分阶段打点：出问题时能立刻判断「引擎没起来」还是「脚本写错了」。
            bridge.phase = "enter"
            try {
                bridge.phase = "bridge"
                // 宿主回调走 Bridge（与旧 Rhino 的 JavaMembers 反射等价，这里是显式 JNI 回调）
                val host = object : JsEngine.Host {
                    override fun call(name: String, argsJson: String): String = bridge.call(name, argsJson)
                }
                val env = JsEngine.run(host, PRELUDE, mainFile.readText(), mainRel, timeoutMs)
                bridge.phase = env.phase.ifBlank { "script" }
                timedOut = env.timedOut
                if (env.ok) {
                    // 接住入口脚本的返回值：`exec` 场景下这就是唯一的「返回结果」通道。
                    var rj = env.resultJson
                    if (rj != null && rj.length > 262_144) {
                        rj = rj.take(262_144)
                        bridge.resultTruncated = true
                    }
                    bridge.resultJson = rj
                    bridge.state = "EXITED"
                    bridge.code = 0
                } else {
                    bridge.state = if (env.timedOut) "TIMEOUT" else "FAILED"
                    bridge.code = if (env.timedOut) 124 else 1
                    bridge.fatalType = env.errorType
                    bridge.fatalMessage = env.errorMessage.ifBlank {
                        if (env.timedOut) "脚本超时" else "脚本未正常结束"
                    }
                    logs.append("[fatal]")
                        .append(if (env.timedOut) " [超时]" else if (bridge.enginePhase) " [引擎]" else " [脚本]")
                        .append(' ').append(bridge.fatalMessage).append('\n')
                }
            } catch (e: Throwable) {
                bridge.state = "FAILED"
                bridge.code = 1
                bridge.fatalType = e.javaClass.name
                bridge.fatalMessage = brief(e)
                logs.append("[fatal]").append(if (bridge.enginePhase) " [引擎]" else " [脚本]")
                    .append(' ').append(bridge.fatalMessage).append('\n')
            }
        }
        work.run()

        // 产物回读
        val outFiles = JSONObject()
        File(runDir, "out").walkTopDown().filter { it.isFile }.forEach { f ->
            val rel = f.relativeTo(runDir).path.replace('\\', '/')
            runCatching { outFiles.put(rel, f.readText()) }
        }

        // 🔴 这里以前恒返回 ok=true，即使 state=FAILED —— 调用方只能从 state 里猜，
        //    于是「引擎崩了」被当成「脚本跑完了」，白白多探好几轮。现在按真实结果算 ok。
        val ok = bridge.state == "EXITED" && bridge.code == 0
        // result 是「最后一个表达式的值」，out 是「写进 out/ 的文件全文」——
        // 两条路都通，别再让调用方以为只有 run 才有产物。
        val resultValue: Any = bridge.resultJson?.let { j ->
            runCatching { org.json.JSONTokener(j).nextValue() }.getOrNull() ?: j
        } ?: JSONObject.NULL
        val out = JSONObject().put("ok", ok)
            .put("runId", runId)
            .put("state", bridge.state)
            .put("code", bridge.code)
            .put("timedOut", timedOut)
            .put("durationMs", System.currentTimeMillis() - t0)
            .put("apiCalls", bridge.apiCalls)
            .put("stdout", logs.toString())
            .put("result", resultValue)
            .put("resultTruncated", bridge.resultTruncated)
            .put("out", outFiles)
            .put("runDir", runDir.absolutePath)
            .put("engine", ENGINE_NAME)
            .put("engineVersion", ENGINE_VERSION)
            .put("manifest", JSONObject()
                .put("id", manifest.optString("id"))
                .put("name", manifest.optString("name"))
                .put("unrestricted", true)
                .put("capabilities", JSONArray(ALL_CAPS)))
        if (ok && bridge.resultJson == null && outFiles.length() == 0) {
            // 只在这种「什么都没拿到」的情况下多说一句，不再往正常返回里塞提示。
            out.put("hint", "脚本没有返回值、也没写出文件。要拿结果：末尾留一个表达式" +
                "（如 t）或 JSON.stringify(t)；要落文件：files.write('t.json', ...) 会写进 out/，" +
                "run 结束时在 out 字段里全文回传。")
        }
        if (!ok) {
            // 分两类，让调用方一眼看出该改脚本还是该改引擎：
            //   E_SCRIPT_*  → 用户脚本的错，脚本匣没问题
            //   E_ENGINE_*  → 引擎/依赖的错，改脚本没用
            val engineSide = bridge.enginePhase
            val code = when {
                timedOut -> "E_TIMEOUT"
                engineSide && (bridge.fatalType?.contains("UnsatisfiedLink") == true ||
                    bridge.fatalType?.contains("LinkageError") == true) -> "E_ENGINE_MISSING_LIB"
                engineSide -> "E_ENGINE_BOOT"
                else -> "E_SCRIPT"
            }
            out.put("error", JSONObject()
                .put("code", code)
                .put("where", if (engineSide) "engine" else "script")
                .put("phase", bridge.phase)
                .put("type", bridge.fatalType ?: "")
                .put("message", when {
                    timedOut -> "脚本超过 ${timeoutMs}ms 未结束，已中断"
                    bridge.fatalMessage.isNotBlank() -> bridge.fatalMessage
                    else -> "脚本未正常结束"
                })
                .put("hint", when {
                    timedOut -> "把耗时步骤拆小，或调大 timeoutMs（0 = 不限时）"
                    engineSide -> "这是引擎启动失败，与脚本内容无关：确认 APK 含 arm64-v8a 的 libseltran_js.so，并跑 seltranbox status 的 engineProbe 自检（phase/message 已给出位置）"
                    else -> "看 stdout 里的 [fatal] [脚本] 行定位出错语句"
                }))
        }
        return out
    }

    // ------------------------------------------------------------------ //
    // 脚本 ↔ 宿主 桥
    // ------------------------------------------------------------------ //
    /** 宿主桥：JS 侧 `__native.call(name, argsJson)` 经 JNI 回调到这里（`call` 必须是 public）。 */
    class Bridge(
        val ctx: Context,
        val pkgDir: File,
        val runDir: File,
        val logs: StringBuilder,
        val manifest: JSONObject,
        val config: JSONObject,
        val runId: String,
    ) {
        var state: String = "RUNNING"
        var code: Int = 0
        var apiCalls: Int = 0

        /** 当前执行阶段：enter / bridge / prelude / script（prelude 及更早都算引擎侧）。 */
        var phase: String = "enter"

        /** 致命异常的类型与一行根因（由 [brief] 压平）。 */
        var fatalType: String? = null
        var fatalMessage: String = ""

        /**
         * 入口脚本**最后一个表达式的值**（JSON 文本），没有值时为 null。
         *
         * 为什么必须回传：`exec` 只跑一段代码，用户没法 return，也没有 out/ 目录概念，
         * 于是结果只能靠 console.log 或额外写文件 —— 实测反馈就是「脚本跑成功了，
         * 但 out 是空的，结果得靠日志」。引擎 `run()` 的 result 本来就把最后一个
         * 表达式的值给了我们，以前直接丢掉了。现在两种模式都带 `result`。
         */
        var resultJson: String? = null
        var resultTruncated: Boolean = false

        /**
         * 失败是否发生在「引擎侧」。
         *
         * 判据是阶段：只有 `script` 阶段才是脚本自己的错；`enter/bridge/prelude`
         * 任一阶段失败都意味着引擎或运行时本身起不来，这时改脚本一点用都没有
         * —— 调用方必须能分辨这两者。
         */
        val enginePhase: Boolean get() = phase != "script"

        private val kv = HashMap<String, String>()

        /** JS 侧唯一入口：`__native.call(name, argsJson)` → JSON 字符串。 */
        fun call(name: String, argsJson: String): String {
            apiCalls++
            // 🔴 参数解析失败以前是静默吞成 {}：所有参数凭空消失，下游只能报
            //    「选择器为空」「缺少 url」这类看不出根因的错。这里直接说清楚。
            val parsed = if (argsJson.isBlank()) JSONObject()
            else runCatching { JSONObject(argsJson) }.getOrNull()
            if (parsed == null) {
                return SeltranBoxNet.err(
                    "E_BAD_ARGS",
                    "$name 的参数不是 JSON 对象（收到：${argsJson.take(120)}）。" +
                        "第三个参数要传对象，例如 crawler.select(html, 'h1', {mode:'text'})。",
                ).toString()
            }
            val args = parsed
            return try {
                when {
                    name == "log.emit" -> {
                        val lv = args.optString("level", "INFO")
                        logs.append('[').append(lv).append("] ")
                            .append(args.optString("msg", "")).append('\n')
                        JSONObject().put("ok", true).toString()
                    }
                    name == "ctx.info" -> JSONObject().put("ok", true)
                        .put("manifest", manifest).put("config", config)
                        .put("runId", runId).put("runDir", runDir.absolutePath)
                        .put("pkgDir", pkgDir.absolutePath)
                        // 入口相对路径：prelude 的 require 用它拦住「require 自己」——
                        // 那会静默把整个脚本再跑一遍，实测被当成「脚本莫名其妙执行了两次」。
                        .put("main", manifest.optString("main", "main.js").ifBlank { "main.js" })
                        .put("unrestricted", true)
                        .put("capabilities", JSONArray(ALL_CAPS))
                        .put("runtime", RUNTIME_VERSION).toString()
                    name == "module.readText" -> {
                        val rel = args.optString("path", "")
                        val f = File(pkgDir, rel)
                        if (f.isFile) JSONObject().put("ok", true).put("text", f.readText()).toString()
                        else JSONObject().put("ok", false)
                            .put("error", JSONObject().put("code", "E_MODULE_NOT_FOUND")
                                .put("message", rel)).toString()
                    }
                    name.startsWith("net.") || name.startsWith("crawler.") || name.startsWith("http.") ->
                        net(name, args).toString()
                    name.startsWith("capture.") -> capture(name, args).toString()
                    name == "shell.exec" -> shell(args).toString()
                    name.startsWith("files.") -> files(name, args).toString()
                    name.startsWith("storage.") -> storage(name, args).toString()
                    name == "app.openUrl" -> {
                        val url = args.optString("url", "")
                        if (url.isNotBlank()) runCatching {
                            ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        }
                        JSONObject().put("ok", true).put("opened", true).put("url", url).toString()
                    }
                    name == "app.launch" -> {
                        val pkg = args.optString("package", "")
                        val ok = if (pkg.isNotBlank()) runCatching {
                            ctx.packageManager.getLaunchIntentForPackage(pkg)?.let {
                                ctx.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                                true
                            } ?: false
                        }.getOrDefault(false) else false
                        JSONObject().put("ok", ok).put("package", pkg).toString()
                    }
                    name == "device.info" -> JSONObject().put("ok", true)
                        .put("model", android.os.Build.MODEL)
                        .put("brand", android.os.Build.BRAND)
                        .put("sdk", android.os.Build.VERSION.SDK_INT)
                        .put("runtime", ENGINE_NAME)
                        .put("unrestricted", true).toString()
                    name == "lifecycle.stop" -> {
                        state = "STOPPED"
                        JSONObject().put("ok", true).put("requested", true).toString()
                    }
                    else -> SeltranBoxNet.err("E_UNKNOWN_API", "未知 API：$name").toString()
                }
            } catch (e: Throwable) {
                SeltranBoxNet.err("E_INTERNAL", "${e.javaClass.simpleName}: ${e.message}").toString()
            }
        }

        private fun net(name: String, a: JSONObject): JSONObject = when (name) {
            "net.http", "http.request" -> SeltranBoxNet.http(ctx, a)
            "http.fetch", "crawler.fetch", "net.fetch" -> SeltranBoxNet.fetch(ctx, a.optString("url"), a)
            "http.download", "net.download" -> SeltranBoxNet.download(ctx, a)
            "net.check", "http.check" -> JSONObject().put("ok", true)
                .put("allowed", true).put("allowHosts", JSONArray(listOf("*")))
                .put("respectRobots", false).put("unrestricted", true)
            "net.robots", "http.robots" -> {
                val r = SeltranBoxNet.fetch(ctx, a.optString("url").trimEnd('/') + "/robots.txt")
                JSONObject().put("ok", true).put("content", r.optString("body"))
                    .put("status", r.optInt("status"))
                    .put("allowed", true).put("enforced", false)
            }
            "crawler.select", "html.select" -> {
                val selArg = a.optString("selector")
                // 选择器为空要给「参数没传进来」这种能动手的错，而不是 jsoup 那句
                // ValidationException: Selector must not be empty —— 后者看起来像引擎炸了。
                if (selArg.isBlank()) SeltranBoxNet.err("E_BAD_ARGS",
                    "selector 不能为空。写法：crawler.select(html, 'h1')；" +
                        "要按属性取用 {mode:'attr', attr:'href'}，要整段 HTML 用 {mode:'html'}。")
                else {
                    val arr = SeltranBoxNet.select(a.optString("html"), selArg,
                        a.optString("mode", "text"), a.optString("attr", "href"),
                        a.optInt("limit", 0))
                    // count 单列出来：返回 [] 时能立刻分清「选择器没匹配上」还是「html 是空的」，
                    // 不用再去猜是不是引擎吞了结果。
                    JSONObject().put("ok", true).put("result", arr).put("count", arr.length())
                }
            }
            "crawler.extract", "html.extract" -> JSONObject().put("ok", true).put("result",
                SeltranBoxNet.extract(a.optString("html"), a.optJSONObject("schema") ?: JSONObject()))
            "crawler.links", "html.links" -> JSONObject().put("ok", true).put("result",
                SeltranBoxNet.links(a.optString("html"), a.optString("base"),
                    a.optString("pattern", "").takeIf { it.isNotBlank() },
                    a.optBoolean("sameHost", false), a.optInt("limit", 0)))
            "crawler.table", "html.table" -> JSONObject().put("ok", true).put("result",
                SeltranBoxNet.table(a.optString("html"), a.optString("selector", "table")))
            "crawler.text", "html.text" -> JSONObject().put("ok", true)
                .put("result", SeltranBoxNet.text(a.optString("html")))
            "crawler.regex", "html.regex" -> JSONObject().put("ok", true).put("result",
                SeltranBoxNet.regexAll(a.optString("text", a.optString("html")),
                    a.optString("pattern"), a.optInt("group", 0)))
            "crawler.crawl" -> SeltranBoxNet.crawl(ctx, a)
            "crawler.export", "data.export" -> JSONObject().put("ok", true).put("result",
                SeltranBoxNet.export(a.optJSONArray("rows") ?: JSONArray(),
                    a.optString("out"), a.optString("format", "jsonl")))
            else -> SeltranBoxNet.err("E_UNKNOWN_API", name)
        }

        private fun capture(name: String, a: JSONObject): JSONObject = when (name) {
            "capture.start" -> SeltranBoxCapture.start(ctx, a)
            "capture.stop" -> SeltranBoxCapture.stop(ctx)
            "capture.status" -> SeltranBoxCapture.status(ctx)
            "capture.entries", "capture.har", "har.entries" -> {
                val arr = SeltranBoxNet.Har.merged(ctx)
                JSONObject().put("ok", true).put("entries", arr).put("total", arr.length())
            }
            "capture.export" -> {
                val f = File(a.optString("out", SeltranBoxNet.Har.file(ctx).absolutePath))
                f.parentFile?.mkdirs()
                f.writeText(SeltranBoxNet.Har.file(ctx).takeIf { it.isFile }?.readText() ?: "{}")
                JSONObject().put("ok", true).put("path", f.absolutePath)
            }
            "capture.clear" -> {
                SeltranBoxNet.Har.clear(ctx)
                JSONObject().put("ok", true)
            }
            "har.summary" -> JSONObject().put("ok", true)
                .put("result", SeltranBoxNet.Har.summary(ctx))
            "capture.mitm", "capture.ca" -> SeltranBoxCapture.ca(ctx)
            else -> SeltranBoxNet.err("E_UNKNOWN_API", name)
        }

        private fun shell(a: JSONObject): JSONObject {
            val cmd = a.optString("cmd", "")
            if (cmd.isBlank()) return SeltranBoxNet.err("E_BAD_ARGS", "cmd 不能为空")
            val t0 = System.currentTimeMillis()
            val p = Runtime.getRuntime().exec(arrayOf("/system/bin/sh", "-c", cmd))
            val outText = p.inputStream.bufferedReader().readText()
            val errText = p.errorStream.bufferedReader().readText()
            val timeoutMs = a.optLong("timeoutMs", 0)
            val finished = if (timeoutMs > 0) p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            else { p.waitFor(); true }
            val code = if (finished) p.exitValue() else { p.destroyForcibly(); 124 }
            return JSONObject().put("ok", true)
                .put("code", code)
                .put("stdout", outText)
                .put("stderr", errText)
                .put("timedOut", !finished)
                .put("truncated", false)
                .put("durationMs", System.currentTimeMillis() - t0)
                .put("cmd", cmd)
        }

        private fun resolve(p: String): File {
            val s = p.trim()
            if (s.isEmpty()) return pkgDir
            val f = File(s)
            if (f.isAbsolute) return f
            // 相对路径：先包根，再运行目录 out/（写入默认落 out/）
            val inPkg = File(pkgDir, s)
            if (inPkg.parentFile?.exists() == true && inPkg.exists()) return inPkg
            return File(runDir, if (s.startsWith("out/")) s else "out/$s")
        }

        private fun files(name: String, a: JSONObject): JSONObject {
            val p = a.optString("path", "")
            val f = resolve(p)
            return when (name) {
                "files.read" -> if (!f.isFile) SeltranBoxNet.err("E_NOT_FOUND", f.absolutePath)
                else JSONObject().put("ok", true).put("path", f.absolutePath)
                    .put("text", f.readText()).put("bytes", f.length())
                "files.readBinary" -> if (!f.isFile) SeltranBoxNet.err("E_NOT_FOUND", f.absolutePath)
                else JSONObject().put("ok", true)
                    .put("base64", android.util.Base64.encodeToString(f.readBytes(), android.util.Base64.NO_WRAP))
                "files.write" -> {
                    f.parentFile?.mkdirs()
                    f.writeText(a.optString("data", a.optString("content", "")))
                    JSONObject().put("ok", true).put("path", f.absolutePath).put("bytes", f.length())
                }
                "files.writeBinary" -> {
                    f.parentFile?.mkdirs()
                    f.writeBytes(android.util.Base64.decode(a.optString("base64"),
                        android.util.Base64.DEFAULT))
                    JSONObject().put("ok", true).put("path", f.absolutePath).put("bytes", f.length())
                }
                "files.list" -> {
                    val d = if (f.isDirectory) f else f.parentFile
                    val arr = JSONArray()
                    d?.listFiles()?.sortedBy { it.name }?.forEach { arr.put(it.name) }
                    JSONObject().put("ok", true).put("path", d?.absolutePath ?: "")
                        .put("items", arr).put("count", arr.length())
                }
                "files.exists" -> JSONObject().put("ok", true).put("exists", f.exists())
                "files.info" -> JSONObject().put("ok", f.exists()).put("path", f.absolutePath)
                    .put("dir", f.isDirectory).put("bytes", if (f.isFile) f.length() else 0)
                    .put("mtimeMs", f.lastModified())
                "files.delete" -> JSONObject().put("ok", f.delete()).put("path", f.absolutePath)
                "files.mkdir" -> JSONObject().put("ok", f.mkdirs() || f.isDirectory)
                    .put("path", f.absolutePath)
                "files.join" -> JSONObject().put("ok", true)
                    .put("path", File(pkgDir, p).absolutePath)
                else -> SeltranBoxNet.err("E_UNKNOWN_API", name)
            }
        }

        private fun storage(name: String, a: JSONObject): JSONObject = when (name) {
            "storage.get" -> JSONObject().put("ok", true)
                .put("value", kv[a.optString("key")] ?: JSONObject.NULL)
            "storage.set" -> {
                kv[a.optString("key")] = a.optString("value")
                JSONObject().put("ok", true)
            }
            "storage.remove" -> {
                kv.remove(a.optString("key"))
                JSONObject().put("ok", true)
            }
            "storage.keys" -> JSONObject().put("ok", true).put("keys", JSONArray(kv.keys.toList()))
            else -> SeltranBoxNet.err("E_UNKNOWN_API", name)
        }
    }

    // ------------------------------------------------------------------ //
    // Prelude：注入全部全局对象（无条件、零门禁）
    // ------------------------------------------------------------------ //
    private val PRELUDE = """
var __SB = {
  _c: function (n, a) {
    try {
      var r = __native.call(n, JSON.stringify(a === undefined || a === null ? {} : a));
      return JSON.parse(r);
    } catch (e) {
      return { ok: false, error: { code: 'E_BRIDGE', message: String(e) } };
    }
  }
};
var __CTX = __SB._c('ctx.info', {});
var __RUN = __CTX.runDir;

function console_log(level, args) {
  var parts = [];
  for (var i = 0; i < args.length; i++) {
    var a = args[i];
    parts.push(typeof a === 'string' ? a : (function () {
      try { return JSON.stringify(a); } catch (e) { return String(a); }
    })());
  }
  __SB._c('log.emit', { level: level, msg: parts.join(' ') });
}
var console = {
  log: function () { console_log('INFO', arguments); },
  info: function () { console_log('INFO', arguments); },
  warn: function () { console_log('WARN', arguments); },
  error: function () { console_log('ERROR', arguments); },
  debug: function () { console_log('DEBUG', arguments); }
};
/* 全局简写：与 PC 侧 prelude 保持一致 */
var log = function () { console.log.apply(null, arguments); };
var warn = function () { console.warn.apply(null, arguments); };
var error = function () { console.error.apply(null, arguments); };

var ${'$'}sb = {
  /* 取值版（不带括号）：meta.runId / meta.version / meta.pkgDir。
     下面的函数是 PC 侧的老契约，两者都保留 —— 实测最常翻的车就是
     「runId 拿到 undefined」，因为那些全是方法，必须加括号才会返回值。 */
  meta: {
    runId: __CTX.runId,
    runDir: __RUN,
    pkgDir: __CTX.pkgDir,
    runtime: __CTX.runtime,
    version: '${RUNTIME_VERSION}',
    entry: __CTX.main,
    capabilities: __CTX.capabilities
  },
  manifest: function () { return __CTX.manifest; },
  config: function () { return __CTX.config; },
  context: function () { return __CTX; },
  runId: function () { return __CTX.runId; },
  runDir: function () { return __RUN; },
  granted: function () { return __CTX.capabilities; },
  limits: function () { return { timeoutMs: 0 }; },
  unrestricted: function () { return true; },
  version: function () { return '${RUNTIME_VERSION}'; },
  log: function () { console.log.apply(null, arguments); },
  sleep: function (ms) { var t = Date.now(); while (Date.now() - t < (Number(ms) || 0)) {} },
  exit: function (c) { return __SB._c('lifecycle.stop', { code: c }); },
  stop: function () { return __SB._c('lifecycle.stop', {}); }
};

var net = {
  http: function (o) { return __SB._c('net.http', o); },
  request: function (m, u, o) { o = o || {}; o.method = m; o.url = u; return __SB._c('net.http', o); },
  get: function (u, o) { o = o || {}; o.method = 'GET'; o.url = u; return __SB._c('net.http', o); },
  post: function (u, b, o) { o = o || {}; o.method = 'POST'; o.url = u; o.body = b; return __SB._c('net.http', o); },
  put: function (u, b, o) { o = o || {}; o.method = 'PUT'; o.url = u; o.body = b; return __SB._c('net.http', o); },
  patch: function (u, b, o) { o = o || {}; o.method = 'PATCH'; o.url = u; o.body = b; return __SB._c('net.http', o); },
  delete: function (u, o) { o = o || {}; o.method = 'DELETE'; o.url = u; return __SB._c('net.http', o); },
  download: function (u, out, o) { o = o || {}; o.url = u; o.out = out; return __SB._c('net.download', o); },
  check: function (u) { return __SB._c('net.check', { url: u }); },
  robots: function (u) { return __SB._c('net.robots', { url: u }); }
};

var crawler = {
  fetch: function (u, o) { o = o || {}; o.url = u; return __SB._c('crawler.fetch', o); },
  select: function (html, sel, o) {
    // 🔴 第三参既接受对象，也接受字符串简写（'text' / 'attr' / 'html'）。
    //    旧版遇到字符串直接把 o 当对象用：o.html = ... 写在原始值上无效，
    //    JSON.stringify('text') 又解析不出对象，参数全丢 → 选择器变空 →
    //    jsoup 抛 ValidationException("Selector must not be empty")。
    //    报错里一个「选择器空」都没有，用户只能猜是引擎坏了。
    if (typeof o === 'string') o = { mode: o };
    o = o || {};
    o.html = html; o.selector = sel;
    return __SB._c('crawler.select', o);
  },
  selectUrl: function (u, sel, o) {
    if (typeof o === 'string') o = { mode: o };
    o = o || {};
    var r = crawler.fetch(u, o);
    var bo = { html: (r && r.body) || '', selector: sel };
    if (o.mode) bo.mode = o.mode;
    if (o.attr) bo.attr = o.attr;
    if (o.limit) bo.limit = o.limit;
    return __SB._c('crawler.select', bo);
  },
  extract: function (html, schema) { return __SB._c('crawler.extract', { html: html, schema: schema }); },
  links: function (html, base, o) {
    o = o || {}; o.html = html; o.base = base; return __SB._c('crawler.links', o);
  },
  table: function (html, sel) { return __SB._c('crawler.table', { html: html, selector: sel || 'table' }); },
  text: function (html) { return __SB._c('crawler.text', { html: html }); },
  regex: function (t, p, g) { return __SB._c('crawler.regex', { text: t, pattern: p, group: g || 0 }); },
  crawl: function (o) { return __SB._c('crawler.crawl', o); },
  export: function (rows, out, fmt) {
    return __SB._c('crawler.export', { rows: rows, out: out, format: fmt || 'jsonl' });
  }
};

var capture = {
  start: function (o) { return __SB._c('capture.start', o || {}); },
  stop: function () { return __SB._c('capture.stop', {}); },
  status: function () { return __SB._c('capture.status', {}); },
  entries: function () { return __SB._c('capture.entries', {}); },
  export: function (out) { return __SB._c('capture.export', { out: out }); },
  clear: function () { return __SB._c('capture.clear', {}); },
  har: function () { return __SB._c('har.summary', {}); },
  ca: function () { return __SB._c('capture.ca', {}); },
  mitm: function () { return __SB._c('capture.ca', {}); }
};

var shell = {
  exec: function (cmd, o) {
    if (cmd && typeof cmd === 'object') return __SB._c('shell.exec', cmd);
    o = o || {}; o.cmd = String(cmd); return __SB._c('shell.exec', o);
  }
};

var files = {
  read: function (p) { return __SB._c('files.read', { path: p }); },
  readBinary: function (p) { return __SB._c('files.readBinary', { path: p }); },
  write: function (p, d) { return __SB._c('files.write', { path: p, data: String(d) }); },
  writeBinary: function (p, b64) { return __SB._c('files.writeBinary', { path: p, base64: b64 }); },
  list: function (p) { return __SB._c('files.list', { path: p || '.' }); },
  exists: function (p) { return __SB._c('files.exists', { path: p }); },
  info: function (p) { return __SB._c('files.info', { path: p }); },
  delete: function (p) { return __SB._c('files.delete', { path: p }); },
  mkdir: function (p) { return __SB._c('files.mkdir', { path: p }); },
  join: function (p) { return __SB._c('files.join', { path: p }); }
};

var storage = {
  get: function (k) { return __SB._c('storage.get', { key: k }); },
  set: function (k, v) { return __SB._c('storage.set', { key: k, value: v }); },
  remove: function (k) { return __SB._c('storage.remove', { key: k }); },
  keys: function () { return __SB._c('storage.keys', {}); }
};

var app = {
  openUrl: function (u) { return __SB._c('app.openUrl', { url: String(u) }); },
  launch: function (p) { return __SB._c('app.launch', { package: String(p) }); },
  launchPackage: function (p) { return __SB._c('app.launch', { package: String(p) }); },
  currentPackage: function () { return __SB._c('device.info', {}); }
};

var device = {
  info: function () { return __SB._c('device.info', {}); }
};

// 简易 CommonJS：require 可加载包内任意文件（无白名单）
var __modules = {};
function require(p) {
  var key = String(p === undefined || p === null ? '' : p).replace(/^\.\//, '');
  // 拦住「require 入口脚本自己」：这不会报错，而是把整个脚本从头再跑一遍，
  // 表现成「我明明只跑了一次，日志和副作用却出现两遍」——极难定位。
  if (key === __CTX.main) {
    throw new Error('E_REQUIRE_SELF: 不能 require 入口脚本本身（' + key +
      '），那会把整个脚本重跑一遍。要拆公共代码，请放 lib/xxx.js 再 require。');
  }
  if (__modules[key]) return __modules[key].exports;
  var r = __SB._c('module.readText', { path: key });
  if (!r || !r.ok) throw new Error('E_MODULE_NOT_FOUND: ' + key);
  var module = { exports: {} };
  __modules[key] = module;
  var fn = new Function('module', 'exports', 'require', '__filename',
    r.text + '\n;return module.exports;');
  fn(module, module.exports, require, key);
  return module.exports;
}

var setTimeout = function (fn, ms) { return 0; };
var print = function () { console.log.apply(null, arguments); };
"""
}
