package com.seltran.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.storage.StorageManager
import androidx.documentfile.provider.DocumentFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 终端存储挂载（TermStorage）—— 把 Android 侧的各种存储接进 Alpine/proot 终端。
 *
 * ## 旧版缺什么
 * 终端 rootfs 只 bind 了 `/seltran`（应用私有目录）、`/mnt/shared`（proot_home）、`/tmp`、`/dev`、`/proc`、`/sys`：
 * - **共享存储**：`/sdcard` 是 rootfs 里一个空目录，`ls /sdcard` 什么也没有；明明有「所有文件访问」权限却用不上；
 * - **DocumentsProvider（SAF）**：用户在工作区里授权过的 SAF 目录，终端里完全看不到；
 * - **文件挂载**：想把 `/sdcard/Download/xxx`、U 盘/SD 卡目录挂进 `/mnt/host/...` 只能改源码；
 * - **对象存储**：S3 兼容对象存储（AWS S3 / Cloudflare R2 / MinIO / OSS 的 S3 端点）没有任何入口。
 *
 * ## 这一版的模型
 * 终端里的「挂载」全部落成 **proot `--bind=<宿主目录>:<guest 路径>`**：
 * - `shared`  / `appext` / `vol`：直接把宿主路径 bind 进 guest，真文件、零拷贝、实时一致；
 * - `saf`     DocumentsProvider 目录（tree URI）→ 宿主侧镜像目录（双向增量同步）→ bind 进 guest；
 * - `s3`      S3 兼容桶 + 前缀 → 宿主侧镜像目录（双向增量同步）→ bind 进 guest；
 * - `bind`    任意宿主目录（app 可读）→ 直接 bind。
 *
 * ## 为什么 SAF / S3 是镜像而不是 FUSE
 * 无 root 的 App 进程拿不到 /dev/fuse，proot 也不提供内核文件系统接口；Android 上能做到
 * 「终端里按路径读写」的现实方案就是镜像挂载：
 * - 宿主侧（Kotlin）负责和 DocumentsProvider / S3 通信，把文件拉到 `filesDir/mounts/<id>/`；
 * - guest 侧直接读写这个普通目录，无感知；
 * - 终端内 `selmount sync [名称]`（走 127.0.0.1 上的宿主桥）或终端页「存储」面板的「同步」
 *   做双向增量：远端改了下拉、本地改/新增了上传、冲突时本地先备份成 `*.local-<时间戳>` 再拉远端；
 *   不传播删除（保守，避免误删云端/手机文件）。
 *
 * ## 与终端的关系
 * - [TtyBridge.buildProotLaunch] 启动前调 [prootBinds] 生成全部 `--bind`，并在 rootfs 里建好挂载点；
 * - 写入 `/usr/local/bin/selmount` 与 `/etc/seltran/mounts.tsv`，终端里可查挂载表；
 * - 通过环境变量 `SELTRAN_STORAGE_PORT/TOKEN` 暴露宿主桥，`selmount sync` 可实时触发同步；
 * - 挂载证书/配置变更后需要重建终端（`LinuxBridge.restart()`）才生效（proot 的 bind 在启动时固定）。
 */
object TermStorage {

    private const val PREF = "term_storage"
    private const val KEY_MOUNTS = "mounts"
    private const val SAF_MAX_BYTES = 256L * 1024 * 1024
    private const val S3_MAX_BYTES = 512L * 1024 * 1024
    private const val WORKSPACE_ID = "__workspace"
    private const val MIME_FALLBACK = "application/octet-stream"

    /** 一条用户配置的挂载。saf: source=tree URI；bind: source=宿主绝对路径；s3: source=S3Mirror.Config JSON。 */
    data class Mount(
        val id: String,
        val type: String,
        var name: String,
        var guest: String,
        var source: String,
        var enabled: Boolean = true,
        var autoSync: Boolean = true,
        var lastSync: Long = 0L,
        var lastReport: String = "",
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("id", id).put("type", type).put("name", name).put("guest", guest)
            .put("source", source).put("enabled", enabled).put("autoSync", autoSync)
            .put("lastSync", lastSync).put("lastReport", lastReport)

        companion object {
            fun fromJson(o: JSONObject): Mount = Mount(
                id = o.optString("id"),
                type = o.optString("type"),
                name = o.optString("name"),
                guest = o.optString("guest"),
                source = o.optString("source"),
                enabled = o.optBoolean("enabled", true),
                autoSync = o.optBoolean("autoSync", true),
                lastSync = o.optLong("lastSync", 0L),
                lastReport = o.optString("lastReport", ""),
            )
        }
    }

    /** 启动 proot 时的一条 bind。 */
    data class Bind(val host: String, val guest: String, val kind: String, val name: String)

    /** 终端页展示的内置挂载状态（只读）。 */
    data class InfoRow(val title: String, val path: String, val detail: String, val ok: Boolean)

    private val ctxRef = Any()
    @Volatile private var appCtx: Context? = null
    private val syncLock = Any()

    // ---------------- 注册表 ----------------

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    fun userMounts(ctx: Context): List<Mount> {
        val raw = prefs(ctx).getString(KEY_MOUNTS, null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i -> arr.optJSONObject(i)?.let { Mount.fromJson(it) } }
        }.getOrDefault(emptyList())
    }

    private fun saveMounts(ctx: Context, list: List<Mount>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        prefs(ctx).edit().putString(KEY_MOUNTS, arr.toString()).apply()
    }

    private fun updateMount(ctx: Context, m: Mount) {
        val list = userMounts(ctx).map { if (it.id == m.id) m else it }
        saveMounts(ctx, list)
    }

    /** 第一个 SAF 工作区（用户在设置里授权的目录）也当成一个 SAF 挂载，在终端里叫 /workspace。 */
    fun workspaceMount(ctx: Context): Mount? {
        val uri = WorkspaceManager.treeUri(ctx) ?: return null
        return Mount(
            id = WORKSPACE_ID, type = "saf", name = "workspace", guest = "/workspace",
            source = uri.toString(), enabled = true, autoSync = true,
        )
    }

    fun mirrorDir(ctx: Context, id: String): File {
        val d = File(File(ctx.filesDir, "mounts"), id)
        if (!d.isDirectory) d.mkdirs()
        return d
    }

    /**
     * 终端 guest `/workspace` 对应的**宿主真实目录**（唯一事实源）。
     *
     * SAF 授权工作区走镜像 filesDir/mounts/__workspace；否则用应用内 filesDir/workspace。
     * prootBinds 用它 bind 到 guest，SeltranShell 侧 `ukernel exec` 用它做相对路径与
     * 产物落点 —— 两端因此指向同一块存储，终端放的程序 SeltranShell 能直接跑。
     */
    fun workspaceHostDir(ctx: Context): File =
        if (workspaceMount(ctx) != null) mirrorDir(ctx, WORKSPACE_ID)
        else File(ctx.filesDir, "workspace").apply { mkdirs() }

    private fun stateFile(ctx: Context, id: String): File =
        File(File(ctx.filesDir, "mounts/.state"), "$id.json").apply { parentFile?.mkdirs() }

    // ---------------- 添加 / 删除 ----------------

    private fun newId(): String {
        val b = ByteArray(6)
        SecureRandom().nextBytes(b)
        return "m" + b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    }

    private fun sanitize(s: String): String {
        val t = s.trim().replace(Regex("[^A-Za-z0-9._-]+"), "-").trim('-', '.')
        return t.ifBlank { "mnt" }.take(40)
    }

    private fun uniqueName(ctx: Context, base: String, exceptId: String? = null): String {
        val used = userMounts(ctx).filter { it.id != exceptId }.map { it.name }.toMutableSet()
        used += listOf("sdcard", "storage", "workspace", "ext")
        val b = sanitize(base)
        if (b !in used) return b
        for (i in 2..99) {
            val n = "$b-$i"
            if (n !in used) return n
        }
        return "$b-${System.currentTimeMillis() % 1000}"
    }

    private fun uniqueGuest(ctx: Context, wanted: String, exceptId: String? = null): String {
        val used = prootBinds(ctx, includeDisabled = true).filter { it.kind == "user" || it.kind == "saf" || it.kind == "s3" }
            .map { it.guest }.toMutableSet()
        // 注册表里（含禁用的）也一起避让
        userMounts(ctx).filter { it.id != exceptId }.forEach { used += it.guest }
        val clean = normalizeGuest(wanted, "/mnt/host/mnt")
        if (clean !in used) return clean
        for (i in 2..99) {
            val g = "$clean-$i"
            if (g !in used) return g
        }
        return "$clean-${System.currentTimeMillis() % 1000}"
    }

    private fun normalizeGuest(p: String, fallback: String): String {
        val t = p.trim().trimEnd('/')
        if (!t.startsWith("/")) return fallback
        val segs = t.split('/').filter { it.isNotEmpty() && it != "." && it != ".." }
        if (segs.isEmpty()) return fallback
        return "/" + segs.joinToString("/")
    }

    /** 添加一个 DocumentsProvider（SAF）目录挂载。返回添加后的挂载。 */
    fun addSaf(ctx: Context, uri: Uri, displayName: String? = null): Mount {
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
            )
        }
        val docName = displayName?.takeIf { it.isNotBlank() }
            ?: DocumentFile.fromTreeUri(ctx, uri)?.name
            ?: uri.lastPathSegment?.substringAfterLast('/')
            ?: "docs"
        val name = uniqueName(ctx, docName)
        val m = Mount(
            id = newId(), type = "saf", name = name,
            guest = uniqueGuest(ctx, "/mnt/doc/$name"),
            source = uri.toString(), enabled = true, autoSync = true,
        )
        saveMounts(ctx, userMounts(ctx) + m)
        return m
    }

    /** 添加一个宿主目录 bind 挂载（app 能读的绝对路径）。 */
    fun addBind(ctx: Context, hostPath: String, name: String? = null): Mount {
        val src = File(hostPath.trim())
        require(hostPath.isNotBlank() && src.isAbsolute) { "需要绝对路径，例如 /sdcard/Download" }
        require(src.exists()) { "宿主路径不存在：${src.absolutePath}" }
        require(src.isDirectory) { "只支持挂载目录：${src.absolutePath}" }
        require(runCatching { src.listFiles() != null }.getOrDefault(false)) {
            "没有权限读取该目录：${src.absolutePath}（需要「所有文件访问」权限）"
        }
        val base = name?.takeIf { it.isNotBlank() }
            ?: src.name.takeIf { it.isNotBlank() && it != "/" } ?: "dir"
        val uname = uniqueName(ctx, base)
        val m = Mount(
            id = newId(), type = "bind", name = uname,
            guest = uniqueGuest(ctx, "/mnt/host/$uname"),
            source = src.absolutePath, enabled = true, autoSync = false,
        )
        saveMounts(ctx, userMounts(ctx) + m)
        return m
    }

    /** 添加一个 S3 兼容对象存储挂载（桶/前缀镜像到 /mnt/s3/<name>）。 */
    fun addS3(ctx: Context, cfg: S3Mirror.Config, name: String? = null): Mount {
        val err = cfg.validate()
        require(err == null) { err ?: "" }
        val base = name?.takeIf { it.isNotBlank() } ?: cfg.bucket
        val uname = uniqueName(ctx, base)
        val m = Mount(
            id = newId(), type = "s3", name = uname,
            guest = uniqueGuest(ctx, "/mnt/s3/$uname"),
            source = cfg.toJson().toString(), enabled = true, autoSync = true,
        )
        saveMounts(ctx, userMounts(ctx) + m)
        return m
    }

    fun removeMount(ctx: Context, id: String) {
        // 镜像目录保留为缓存（不删用户数据）；状态文件清掉，重新添加时重新建立基线。
        runCatching { stateFile(ctx, id).delete() }
        saveMounts(ctx, userMounts(ctx).filter { it.id != id })
    }

    fun setEnabled(ctx: Context, id: String, enabled: Boolean) {
        val m = userMounts(ctx).firstOrNull { it.id == id } ?: return
        updateMount(ctx, m.copy(enabled = enabled))
    }

    fun setAutoSync(ctx: Context, id: String, auto: Boolean) {
        val m = userMounts(ctx).firstOrNull { it.id == id } ?: return
        updateMount(ctx, m.copy(autoSync = auto))
    }

    fun rename(ctx: Context, id: String, name: String): Boolean {
        val m = userMounts(ctx).firstOrNull { it.id == id } ?: return false
        val uname = uniqueName(ctx, name, exceptId = id)
        if (uname == m.name) return false
        updateMount(ctx, m.copy(name = uname))
        return true
    }

    // ---------------- 共享存储 / 内置路径 ----------------

    private fun externalRoot(): File = Environment.getExternalStorageDirectory() ?: File("/storage/emulated/0")

    /** 共享存储是否真的可读（有「所有文件访问」或旧版存储权限，且能 list 出目录）。 */
    fun sharedReady(ctx: Context): Boolean {
        val dir = externalRoot()
        val granted = if (Build.VERSION.SDK_INT >= 30) {
            Environment.isExternalStorageManager()
        } else {
            ctx.checkSelfPermission(android.Manifest.permission.READ_EXTERNAL_STORAGE) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED
        }
        return granted && runCatching { dir.isDirectory && dir.listFiles() != null }.getOrDefault(false)
    }

    private fun appExtDir(ctx: Context): File? = ctx.getExternalFilesDir(null)

    /** 可读的可移动卷（SD 卡 / U 盘）根目录。 */
    private fun removableVolumes(ctx: Context): List<Pair<String, File>> {
        val out = ArrayList<Pair<String, File>>(2)
        val emulated = externalRoot().absolutePath
        runCatching {
            val sm = ctx.getSystemService(Context.STORAGE_SERVICE) as? StorageManager ?: return@runCatching
            if (Build.VERSION.SDK_INT >= 30) {
                for (v in sm.storageVolumes) {
                    val dir = v.directory ?: continue
                    val path = dir.absolutePath
                    if (path == emulated || !dir.isDirectory) continue
                    if (runCatching { dir.listFiles() != null }.getOrDefault(false)) {
                        val label = sanitize(v.getDescription(ctx).ifBlank { dir.name })
                        out += label to dir
                    }
                }
            }
        }
        if (out.isEmpty()) {
            runCatching {
                File("/storage").listFiles()?.forEach { d ->
                    val n = d.name
                    if (n == "emulated" || n == "self") return@forEach
                    if (d.isDirectory && runCatching { d.listFiles() != null }.getOrDefault(false)) {
                        out += sanitize(n) to d
                    }
                }
            }
        }
        return out.distinctBy { it.second.absolutePath }
    }

    /**
     * 全部需要 bind 进 guest 的路径（含内置共享存储/工作区/外置目录/可移动卷 + 用户挂载）。
     * guest 路径唯一；同一 guest 只保留最后一条（用户配置优先）。
     */
    fun prootBinds(ctx: Context, includeDisabled: Boolean = false): List<Bind> {
        val map = LinkedHashMap<String, Bind>()
        fun put(b: Bind) {
            val g = normalizeGuest(b.guest, "/mnt/host/mnt")
            if (map.containsKey(g) && map[g]?.kind == "user") return
            map[g] = b.copy(guest = g)
        }
        // 1) 共享存储：全部文件访问已授权才 bind（否则 guest 里看到的只是空目录，徒增困惑）
        val ext = externalRoot()
        if (sharedReady(ctx)) {
            put(Bind(ext.absolutePath, "/sdcard", "shared", "sdcard"))
            put(Bind(ext.absolutePath, "/storage/emulated/0", "shared", "internal"))
        }
        // 2) 应用外置目录（永远可读写，无需权限）
        appExtDir(ctx)?.takeIf { it.isDirectory }?.let {
            put(Bind(it.absolutePath, "/mnt/ext", "appext", "ext"))
        }
        // 3) 可移动卷
        removableVolumes(ctx).forEach { (label, dir) ->
            put(Bind(dir.absolutePath, "/mnt/vol/$label", "vol", label))
        }
        // 4) 工作区：SAF 授权目录走镜像；否则应用内 workspace 直接 bind
        //    与 workspaceHostDir() 同一事实源：SeltranShell 侧 ukernel exec 也认这个宿主目录，
        //    这样终端 /workspace 放的程序，SeltranShell 侧能直接跑、产物也落回同一处。
        val wsDir = workspaceHostDir(ctx)
        put(Bind(wsDir.absolutePath, "/workspace", if (workspaceMount(ctx) != null) "saf" else "internal", "workspace"))
        put(Bind(wsDir.absolutePath, "/mnt/doc/workspace", "saf", "workspace"))
        // 5) 用户挂载
        for (m in userMounts(ctx)) {
            if (!m.enabled && !includeDisabled) continue
            when (m.type) {
                "saf", "s3" -> put(Bind(mirrorDir(ctx, m.id).absolutePath, m.guest, m.type, m.name))
                "bind" -> {
                    val src = File(m.source)
                    if (src.isDirectory) put(Bind(src.absolutePath, m.guest, "user", m.name))
                }
            }
        }
        return map.values.toList()
    }

    /** 终端页展示的内置挂载状态。 */
    fun builtinInfo(ctx: Context): List<InfoRow> {
        val rows = ArrayList<InfoRow>(6)
        val ext = externalRoot()
        val shared = sharedReady(ctx)
        rows += InfoRow(
            "共享存储", "/sdcard",
            if (shared) "已挂载（读写）→ ${ext.absolutePath}（同时挂到 /storage/emulated/0）"
            else "未授权：需要「所有文件访问」权限；当前只能访问 /mnt/ext",
            shared,
        )
        appExtDir(ctx)?.let {
            rows += InfoRow("应用外置目录", "/mnt/ext", "已挂载 → ${it.absolutePath}", true)
        }
        val ws = workspaceMount(ctx)
        if (ws != null) {
            rows += InfoRow(
                "工作区（DocumentsProvider / SAF）", "/workspace",
                "SAF 目录「${WorkspaceManager.displayName(ctx)}」→ 镜像同步到 /workspace、/mnt/doc/workspace",
                true,
            )
        } else {
            rows += InfoRow("工作区（应用内）", "/workspace", "应用私有目录 workspace/（未选 SAF 目录）", true)
        }
        removableVolumes(ctx).forEach { (label, dir) ->
            rows += InfoRow("可移动卷 $label", "/mnt/vol/$label", "已挂载 → ${dir.absolutePath}", true)
        }
        return rows
    }

    /** 共享存储未授权时，跳到系统「所有文件访问」授权页。 */
    fun openAllFilesSettings(ctx: Context) {
        runCatching {
            val i = if (Build.VERSION.SDK_INT >= 30) {
                Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:${ctx.packageName}"))
            } else {
                Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}"))
            }.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            ctx.startActivity(i)
        }
    }

    // ---------------- 同步 ----------------

    private fun nowText(): String = SimpleDateFormat("MM-dd HH:mm", Locale.CHINA).format(Date())

    fun parseCfg(m: Mount): S3Mirror.Config? = runCatching { S3Mirror.Config.fromJson(JSONObject(m.source)) }.getOrNull()

    private fun loadState(f: File): JSONObject =
        runCatching { if (f.isFile) JSONObject(f.readText()) else JSONObject() }.getOrDefault(JSONObject())

    private fun saveState(f: File, o: JSONObject) {
        runCatching {
            f.parentFile?.mkdirs()
            val tmp = File(f.parentFile, f.name + ".tmp")
            tmp.writeText(o.toString())
            if (!tmp.renameTo(f)) { f.writeText(o.toString()); tmp.delete() }
        }
    }

    /** 同步一条挂载。返回可读报告；异常也折成报告文本（不向外抛）。 */
    fun sync(ctx: Context, m: Mount): String {
        val report = synchronized(syncLock) {
            try {
                when (m.type) {
                    "saf" -> syncSaf(ctx, m)
                    "s3" -> {
                        val cfg = parseCfg(m) ?: throw IllegalStateException("S3 配置无法解析（请删除后重新添加）")
                        S3Mirror.sync(cfg, mirrorDir(ctx, m.id), stateFile(ctx, m.id)) { msg -> println("[TermStorage] $msg") }
                    }
                    "bind" -> {
                        val s = File(m.source)
                        if (!s.isDirectory) "✘ 宿主路径不存在：${m.source}" else "bind 挂载无需同步，文件实时一致：${s.absolutePath} → ${m.guest}"
                    }
                    else -> "未知挂载类型：${m.type}"
                }
            } catch (t: Throwable) {
                "✘ ${m.name} 同步失败：${t.javaClass.simpleName} ${t.message ?: ""}".take(400)
            }
        }
        val updated = m.copy(lastSync = System.currentTimeMillis(), lastReport = report.take(1200))
        if (m.id != WORKSPACE_ID) {
            runCatching { updateMount(ctx, updated) }
        }
        return report
    }

    /** 同步全部启用的挂载（含 SAF 工作区）。 */
    fun syncAll(ctx: Context): String {
        val sb = StringBuilder()
        workspaceMount(ctx)?.let { w ->
            sb.append("[").append(w.name).append("] ").append(sync(ctx, w)).append('\n')
        }
        for (m in userMounts(ctx)) {
            if (!m.enabled) continue
            if (m.type == "bind") continue
            sb.append("[").append(m.name).append("] ").append(sync(ctx, m)).append('\n')
        }
        if (sb.isEmpty()) sb.append("没有可同步的挂载（SAF / S3）。")
        return sb.toString().trimEnd()
    }

    /** 终端启动后的自动同步（后台线程；不阻塞终端）。 */
    fun autoSync(ctx: Context) {
        runCatching {
            workspaceMount(ctx)?.let { sync(ctx, it) }
            for (m in userMounts(ctx)) {
                if (m.enabled && m.autoSync && (m.type == "saf" || m.type == "s3")) sync(ctx, m)
            }
        }
    }

    /** SAF 写入：优先 "wt"（截断写），个别 Provider 不认 "t" 时退回 "w"。 */
    private fun safOut(ctx: Context, uri: android.net.Uri): OutputStream? =
        try { ctx.contentResolver.openOutputStream(uri, "wt") }
        catch (_: Throwable) { runCatching { ctx.contentResolver.openOutputStream(uri, "w") }.getOrNull() }

    private fun syncSaf(ctx: Context, m: Mount): String {
        val root = DocumentFile.fromTreeUri(ctx, android.net.Uri.parse(m.source))
            ?: throw IllegalStateException("DocumentsProvider 授权已失效（请重新选择目录）")
        val dir = mirrorDir(ctx, m.id)
        val sf = stateFile(ctx, m.id)
        val state = loadState(sf)
        var dl = 0; var up = 0; var skip = 0; var conflict = 0; var big = 0; var err = 0

        // 1) 遍历远端树
        val remote = LinkedHashMap<String, DocumentFile>()
        fun walk(d: DocumentFile, prefix: String) {
            for (c in d.listFiles()) {
                val n = c.name ?: continue
                if (n == "." || n == "..") continue
                val rel = if (prefix.isEmpty()) n else "$prefix/$n"
                if (c.isDirectory) {
                    remote[rel] = c
                    File(dir, rel).mkdirs()
                    walk(c, rel)
                } else if (c.isFile) {
                    remote[rel] = c
                }
            }
        }
        walk(root, "")

        fun backupLocal(local: File, rel: String) {
            runCatching {
                val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
                local.copyTo(File(local.parentFile, local.name + ".local-$ts"), overwrite = true)
            }
            conflict++
            println("[TermStorage] SAF 冲突备份：$rel")
        }

        // 2) 下拉：远端新增 / 远端更新 / 本地缺失（恢复）
        for ((rel, doc) in remote) {
            if (doc.isDirectory) continue
            val local = File(dir, rel)
            val st = state.optJSONObject(rel)
            val lm = if (local.exists()) local.lastModified() else 0L
            val rmt = doc.lastModified()
            val rsize = doc.length()
            val remoteChanged = st == null || st.optLong("mtime") != rmt || st.optLong("size") != rsize
            val localChanged = local.exists() && (st == null || lm > st.optLong("localMtime") + 2000L ||
                local.length() != st.optLong("localSize", local.length()))
            if (!remoteChanged && local.exists()) { skip++; continue }
            if (remoteChanged && local.exists() && localChanged) backupLocal(local, rel)
            if (rsize > SAF_MAX_BYTES) { big++; continue }
            try {
                local.parentFile?.mkdirs()
                val tmp = File(local.parentFile, local.name + ".saf-tmp")
                ctx.contentResolver.openInputStream(doc.uri)?.use { ins ->
                    tmp.outputStream().use { outs -> ins.copyTo(outs, 64 * 1024) }
                } ?: throw IllegalStateException("openInputStream 返回空")
                if (local.exists()) local.delete()
                if (!tmp.renameTo(local)) { tmp.copyTo(local, overwrite = true); tmp.delete() }
                // 同步落盘后的 mtime 记入状态：本地后续改动 > localMtime 即视为本地改
                state.put(rel, JSONObject()
                    .put("mtime", rmt).put("size", rsize).put("localMtime", local.lastModified())
                    .put("localSize", local.length()).put("uri", doc.uri.toString()))
                dl++
            } catch (_: Throwable) { err++ }
        }

        // 3) 上传：本地新增 / 本地改动；删除不传播
        val dirCache = HashMap<String, DocumentFile>()
        fun remoteDir(relDir: String): DocumentFile? {
            if (dirCache.containsKey(relDir)) return dirCache[relDir]
            var cur = root
            if (relDir.isNotEmpty()) {
                for (seg in relDir.split('/')) {
                    val found = cur.findFile(seg)?.takeIf { it.isDirectory } ?: cur.createDirectory(seg)
                    if (found == null) return null
                    cur = found
                }
            }
            dirCache[relDir] = cur
            return cur
        }
        fun mimeOf(name: String): String =
            android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase())
                ?: MIME_FALLBACK

        fun walkLocal(d: File, prefix: String) {
            val kids = d.listFiles() ?: return
            for (f in kids) {
                val n = f.name
                if (n.endsWith(".saf-tmp") || n.contains(".local-")) continue
                val rel = if (prefix.isEmpty()) n else "$prefix/$n"
                if (f.isDirectory) { walkLocal(f, rel); continue }
                if (!f.isFile) continue
                val rdoc = remote[rel]
                val st = state.optJSONObject(rel)
                if (rdoc != null && rdoc.isDirectory) continue
                try {
                    if (rdoc == null) {
                        if (f.length() > SAF_MAX_BYTES) { big++; continue }
                        val parent = remoteDir(rel.substringBeforeLast('/', "")) ?: throw IllegalStateException("无法创建远端目录")
                        val created = parent.createFile(mimeOf(n), n) ?: throw IllegalStateException("createFile 失败（磁盘只读或权限不足）")
                        safOut(ctx, created.uri)?.use { outs ->
                            f.inputStream().use { ins -> ins.copyTo(outs, 64 * 1024) }
                        } ?: throw IllegalStateException("openOutputStream 为空")
                        state.put(rel, JSONObject()
                            .put("mtime", created.lastModified()).put("size", f.length())
                            .put("localMtime", f.lastModified()).put("localSize", f.length())
                            .put("uri", created.uri.toString()))
                        up++
                    } else {
                        val lm = f.lastModified()
                        val changed = st != null && (lm > st.optLong("localMtime") + 2000L || f.length() != st.optLong("localSize", f.length()))
                        if (st != null && changed) {
                            if (f.length() > SAF_MAX_BYTES) { big++; continue }
                            safOut(ctx, rdoc.uri)?.use { outs ->
                                f.inputStream().use { ins -> ins.copyTo(outs, 64 * 1024) }
                            } ?: throw IllegalStateException("openOutputStream 为空")
                            state.put(rel, JSONObject()
                                .put("mtime", rdoc.lastModified()).put("size", f.length())
                                .put("localMtime", lm).put("localSize", f.length())
                                .put("uri", rdoc.uri.toString()))
                            up++
                        }
                    }
                } catch (_: Throwable) { err++ }
            }
        }
        walkLocal(dir, "")

        saveState(sf, state)
        return buildString {
            append("SAF「${m.name}」同步完成：拉取 $dl，上传 $up，未变 $skip")
            if (conflict > 0) append("，冲突备份 $conflict")
            if (big > 0) append("，跳过过大 $big")
            if (err > 0) append("，失败 $err")
            append(" · ${nowText()}")
        }
    }

    // ---------------- guest 侧文件 / 宿主桥 ----------------

    private fun rootfs(ctx: Context): File =
        File(ctx.filesDir, "usr/var/lib/proot-distro/installed-rootfs/alpine")

    private fun tsvText(ctx: Context): String {
        val sb = StringBuilder("guest\tkind\tstatus\tsource\n")
        fun row(path: String, kind: String, name: String, source: String) {
            sb.append(path).append('\t').append(kind).append('\t').append(name).append('\t').append(source).append('\n')
        }
        if (sharedReady(ctx)) {
            row("/sdcard", "shared", "sdcard", externalRoot().absolutePath)
            row("/storage/emulated/0", "shared", "internal", externalRoot().absolutePath)
        } else {
            row("(未挂载)", "shared", "sdcard", "需要「所有文件访问」权限")
        }
        if (workspaceMount(ctx) != null) {
            row("/workspace", "saf", "workspace", "DocumentsProvider:${WorkspaceManager.displayName(ctx)}")
            row("/mnt/doc/workspace", "saf", "workspace", "DocumentsProvider:${WorkspaceManager.displayName(ctx)}")
        } else {
            row("/workspace", "internal", "workspace", File(ctx.filesDir, "workspace").absolutePath)
        }
        appExtDir(ctx)?.let { row("/mnt/ext", "appext", "ext", it.absolutePath) }
        for (m in userMounts(ctx)) {
            if (!m.enabled) { row(m.guest, m.type, m.name + "(已停用)", sourceSummary(m)); continue }
            row(m.guest, m.type, m.name, sourceSummary(m))
        }
        return sb.toString()
    }

    fun sourceSummary(m: Mount): String = when (m.type) {
        "saf" -> "DocumentsProvider:" + runCatching {
            DocumentFile.fromTreeUri(appCtx ?: return@runCatching m.source, android.net.Uri.parse(m.source))?.name
        }.getOrNull().orEmpty().ifBlank { m.source.take(40) }
        "s3" -> parseCfg(m)?.summary() ?: "S3 (配置损坏)"
        "bind" -> m.source
        else -> m.source
    }

    /** 写入 guest 的 selmount 脚本、内置 Alpine CLI 与挂载表（每次启动 proot 前调用，幂等）。 */
    fun writeGuestFiles(ctx: Context) {
        val root = rootfs(ctx)
        if (!root.isDirectory) return
        runCatching {
            val etc = File(root, "etc/seltran").apply { mkdirs() }
            File(etc, "mounts.tsv").writeText(tsvText(ctx))
            val bin = File(root, "usr/local/bin").apply { mkdirs() }
            val sh = File(bin, "selmount")
            sh.writeText(GUEST_SCRIPT)
            sh.setExecutable(true, false)
            // 内置 Alpine 版 CLI：把 SeltranShell 的全部系统命令接进终端（sel / seltranshell）
            for (name in listOf("sel", "seltranshell")) {
                val cli = File(bin, name)
                cli.writeText(GUEST_CLI_SCRIPT)
                cli.setExecutable(true, false)
            }
        }
    }

    private const val GUEST_SCRIPT = """#!/bin/sh
# Seltran 终端存储挂载（宿主 TermStorage 生成，请勿手改）
PORT="${'$'}{SELTRAN_STORAGE_PORT:-}"
TOKEN="${'$'}{SELTRAN_STORAGE_TOKEN:-}"
TSV=/etc/seltran/mounts.tsv
_http() {
  [ -n "${'$'}PORT" ] && [ -n "${'$'}TOKEN" ] || return 1
  url="http://127.0.0.1:${'$'}PORT${'$'}1"
  case "${'$'}url" in
    *\?*) url="${'$'}url&token=${'$'}TOKEN" ;;
    *) url="${'$'}url?token=${'$'}TOKEN" ;;
  esac
  if command -v curl >/dev/null 2>&1; then curl -fsS "${'$'}url"; else busybox wget -qO- "${'$'}url"; fi
}
cmd="${'$'}{1:-ls}"
case "${'$'}cmd" in
  ls|list|mounts)
    _http "/ls" 2>/dev/null || { echo "宿主桥不可用，读取 /etc/seltran/mounts.tsv："; cat "${'$'}TSV" 2>/dev/null; } ;;
  sync)
    if ! _http "/sync?name=${'$'}{2:-all}" 2>/dev/null; then
      echo "宿主桥不可用（请在 Seltran 终端页「存储」面板点同步）" >&2; exit 1
    fi ;;
  path|where)
    awk -F'\t' -v n="${'$'}{2:-}" 'NR>1 && (${'$'}3==n || ${'$'}1==n || ${'$'}3==n"(已停用)") {print ${'$'}1; exit}' "${'$'}TSV" ;;
  tsv) cat "${'$'}TSV" ;;
  *) echo "用法: selmount [ls | sync [名称|all] | path <名称> | tsv]"; exit 2 ;;
esac
"""

    /**
     * 内置 Alpine 版 CLI（guest 的 /usr/local/bin/sel，别名 seltranshell）。
     *
     * 打通「两套 shell 隔离」：Alpine 终端里直接敲 `sel <命令>`，把整行经宿主 127.0.0.1 桥
     * 转发给 App 进程内的 SeltranShell 引擎（119 条系统命令 + ADB shell 融合），命令用
     * URL-safe base64 编码，多行 / 引号 / 管道 / 中文 / 特殊符号一律无损。
     */
    private const val GUEST_CLI_SCRIPT = """#!/bin/sh
# Seltran 内置 Alpine CLI（宿主 TermStorage 生成，请勿手改）
# 用法: sel <SeltranShell 命令...>  别名 seltranshell
PORT="${'$'}{SELTRAN_STORAGE_PORT:-}"
TOKEN="${'$'}{SELTRAN_STORAGE_TOKEN:-}"
if [ -z "${'$'}PORT" ] || [ -z "${'$'}TOKEN" ]; then
  echo "sel: 宿主桥不可用（缺 SELTRAN_STORAGE_PORT/TOKEN），请重建终端" >&2
  exit 127
fi
if [ "${'$'}#" -eq 0 ]; then
  echo "Seltran Alpine CLI — 在 Alpine 终端里调用 SeltranShell 的全部系统命令"
  echo "用法: sel '<命令>' [参数...]   （复杂命令推荐整条作为单个参数，用单引号保护）"
  echo "  sel list                    列出全部命令"
  echo "  sel help [命令]             命令手册"
  echo "  sel sysinfo                 设备系统信息"
  echo "  sel dumpsys battery         读系统服务"
  echo "  sel settings get global adb_enabled"
  echo "  sel exec 'pm list packages' 经特权通道跑 shell 命令"
  echo "  sel \"exec sh -c 'id && echo X'\"  复合命令用 sh -c 包裹"
  echo "  sel bash -c 'echo hi'       在 App 侧跑 anbash"
  echo "  退出码：命令成功 0，业务错误非 0（可直接用 && / \$? 判断）"
  exit 0
fi
cmd="${'$'}*"
b64=$(printf '%s' "${'$'}cmd" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')
url="http://127.0.0.1:${'$'}{PORT}/exec?b64=${'$'}{b64}&token=${'$'}{TOKEN}"
tmp="${'$'}{TMPDIR:-/tmp}/.sel-out.$$"
trap 'rm -f "${'$'}tmp"' EXIT HUP INT TERM
# 宿主桥对 /exec 统一回 200，成败由 body 首行标记（1=成功 0=业务失败）给出，
# curl 与 busybox wget 都能完整拿到错误正文；用 tail 去掉首行标记后原样输出。
if command -v curl >/dev/null 2>&1; then
  curl -fsS -o "${'$'}tmp" "${'$'}url" 2>/dev/null
  crc=${'$'}?
else
  busybox wget -qO "${'$'}tmp" "${'$'}url" 2>/dev/null
  crc=${'$'}?
fi
if [ "${'$'}crc" -ne 0 ] || [ ! -s "${'$'}tmp" ]; then
  echo "sel: 宿主桥不可用（网络/端口错误）" >&2
  exit 1
fi
flag=$(head -n 1 "${'$'}tmp" 2>/dev/null)
tail -n +2 "${'$'}tmp" 2>/dev/null
[ "${'$'}flag" = "1" ] || exit 1
exit 0
"""

    // ---- 宿主桥（只绑 127.0.0.1，随机端口 + 随机 token，仅经环境变量传给终端内进程） ----

    private val bridgeStarted = AtomicBoolean(false)
    @Volatile private var bridgePort = 0
    @Volatile private var bridgeToken = ""
    private val bridgePool = Executors.newCachedThreadPool { r ->
        Thread(r, "seltran-term-storage").apply { isDaemon = true }
    }

    fun ensureBridge(ctx: Context) {
        synchronized(ctxRef) { if (appCtx == null) appCtx = ctx.applicationContext }
        if (bridgePort > 0) return
        if (!bridgeStarted.compareAndSet(false, true)) return
        val b = ByteArray(16)
        SecureRandom().nextBytes(b)
        bridgeToken = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        // 🔴 端口必须在返回前绑好：prootEnv() 紧接着读 bridgePort() 写环境变量，
        //    放到后台线程再 bind 会有竞态（终端起来时 selmount 拿不到端口 → 宿主桥不可用）。
        var server: ServerSocket? = null
        for (i in 0 until 10) {
            try {
                val s = ServerSocket()
                s.reuseAddress = true
                s.bind(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 16)
                server = s
                break
            } catch (_: Throwable) { Thread.sleep(100) }
        }
        val srv = server
        if (srv == null) { bridgeStarted.set(false); return }
        bridgePort = srv.localPort
        bridgePool.execute {
            while (true) {
                try {
                    val c = srv.accept()
                    bridgePool.execute { serveBridge(c) }
                } catch (_: Throwable) { /* accept 失败不退出 */ }
            }
        }
    }

    fun bridgePort(): Int = bridgePort
    fun bridgeToken(): String = bridgeToken
    fun bridgeReady(): Boolean = bridgePort > 0 && bridgeToken.isNotEmpty()

    private fun serveBridge(c: Socket) {
        try {
            c.soTimeout = 300_000
            val reader = c.getInputStream().bufferedReader(Charsets.UTF_8)
            val first = reader.readLine() ?: return
            var guard = 0
            while (guard++ < 64) {
                val l = reader.readLine() ?: break
                if (l.isEmpty()) break
            }
            val target = first.split(' ').getOrNull(1) ?: "/"
            val path = target.substringBefore('?')
            val query = parseQuery(target.substringAfter('?', ""))
            val ctx = appCtx
            // 业务成败经 HTTP 状态行透传给 guest 的 sel 脚本：成功 200，业务错误 400，
            // body 始终是引擎输出文本（含错误说明），这样 sel 既能显示错误、又能用 $? 判成败。
            val result: Pair<Boolean, String> = when {
                ctx == null -> false to "TermStorage 未初始化"
                query["token"] != bridgeToken -> false to "forbidden"
                path == "/ls" -> true to listText(ctx)
                path == "/sync" -> true to syncByName(ctx, query["name"])
                path == "/exec" -> execCli(query["b64"])
                else -> false to "unknown endpoint: $path"
            }
            val ok = result.first
            val body = result.second
            // /exec 统一返回 200，成败放 body 首行标记（1=成功 0=业务失败），
            // 避免 busybox wget 遇到 HTTP 400 时丢弃 body（导致业务错误正文只剩一个换行）。
            // 其余 endpoint（selmount 的 /ls、/sync）仍按 200/400 判成败，协议不变。
            val payload = if (path == "/exec") (if (ok) "1\n" else "0\n") + body else body
            val bytes = payload.toByteArray(Charsets.UTF_8)
            val status = if (path == "/exec" || ok) "200 OK" else "400 Bad Request"
            val head = "HTTP/1.1 $status\r\nContent-Type: text/plain; charset=utf-8\r\n" +
                "Content-Length: ${bytes.size}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            val out = c.getOutputStream()
            out.write(head.toByteArray(Charsets.US_ASCII))
            out.write(bytes)
            out.flush()
        } catch (_: Throwable) {
            // 桥调用失败直接断开；guest 侧 curl/wget 会返回非零
        } finally {
            runCatching { c.close() }
        }
    }

    private fun parseQuery(q: String): Map<String, String> {
        val out = HashMap<String, String>()
        if (q.isEmpty()) return out
        for (pair in q.split('&')) {
            val k = pair.substringBefore('=', "")
            if (k.isEmpty()) continue
            val v = runCatching { URLDecoder.decode(pair.substringAfter('=', ""), "UTF-8") }.getOrDefault("")
            out[k] = v
        }
        return out
    }

    /**
     * 内置 Alpine CLI（guest 的 `sel` / `seltranshell`）经宿主桥执行一条 SeltranShell 命令。
     *
     * 走 [com.seltran.shell.kit.SeltranShellEngine.runBridgeLine]（独立 Shell + 独立锁），
     * 不碰主终端引擎的锁与 watch 状态，避免和 SeltranShell 页面互等死锁。
     * 命令用 URL-safe base64 传参，解码后原样交给引擎，多行/引号/特殊符号全保真。
     */
    private fun execCli(b64: String?): Pair<Boolean, String> {
        if (b64.isNullOrEmpty()) return false to "✘ sel: 缺少命令参数（b64）"
        val cmd = runCatching {
            val std = b64.replace('-', '+').replace('_', '/')
            val pad = std + "=".repeat((4 - std.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(pad), Charsets.UTF_8)
        }.getOrElse { return false to "✘ sel: 命令解码失败：${it.message}" }
        if (cmd.isBlank()) return false to "✘ sel: 空命令"
        // SeltranShellEngine.init 在 App 启动时已注入 Context；这里兜底再确保一次
        appCtx?.let { com.seltran.shell.kit.SeltranShellEngine.init(it) }
        val r = com.seltran.shell.kit.SeltranShellEngine.runBridgeLine(cmd)
        return r.ok to r.output
    }

    /** 终端里 selmount 看到的挂载表。 */
    private fun listText(ctx: Context): String = buildString {
        append("Seltran 终端存储挂载\n")
        append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "guest 路径", "类型", "名称", "来源"))
        sharedReady(ctx).let {
            if (it) {
                append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "/sdcard", "共享存储", "sdcard", "${externalRoot().absolutePath} (可读写)"))
                append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "/storage/emulated/0", "共享存储", "internal", externalRoot().absolutePath))
            } else {
                append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "/sdcard", "共享存储", "-", "未授权（需要「所有文件访问」权限）"))
            }
        }
        val ws = workspaceMount(ctx)
        if (ws != null) {
            append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "/workspace", "DocumentsProvider", "workspace", WorkspaceManager.displayName(ctx)))
        } else {
            append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "/workspace", "应用工作区", "workspace", File(ctx.filesDir, "workspace").absolutePath))
        }
        appExtDir(ctx)?.let {
            append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s\n", "/mnt/ext", "外置目录", "ext", it.absolutePath))
        }
        for (m in userMounts(ctx)) {
            val kind = when (m.type) { "saf" -> "SAF"; "s3" -> "对象存储"; else -> "bind" }
            append(String.format(Locale.ROOT, "%-22s %-8s %-14s %s%s\n",
                m.guest, kind, m.name, sourceSummary(m), if (m.enabled) "" else "（已停用）"))
        }
        append("\n提示：selmount sync [名称|all] 立即同步 SAF / 对象存储镜像；selmount path <名称> 打印 guest 路径。\n")
        append("注意：新增/删除/停用挂载后，需要在终端页「存储」里点「重建终端」才会重新 bind。\n")
    }

    private fun syncByName(ctx: Context, name: String?): String {
        val n = name?.trim().orEmpty()
        if (n.isEmpty() || n.equals("all", ignoreCase = true) || n == "*") {
            val text = syncAll(ctx)
            return (if (text.isBlank()) "没有可同步的挂载。" else text) + "\n（同步完成，文件已落在 guest 对应目录）"
        }
        workspaceMount(ctx)?.let { w ->
            if (w.id == n || w.name == n || w.guest == n) return sync(ctx, w)
        }
        val m = userMounts(ctx).firstOrNull {
            it.id == n || it.name == n || it.guest == n || it.guest == "/mnt/$n" ||
                it.guest.endsWith("/$n") || it.name == n.removePrefix("saf:").removePrefix("s3:")
        }
        return if (m == null) "找不到挂载：$n（可用名称：/workspace、${userMounts(ctx).joinToString("、") { it.name }}）"
        else "[" + m.name + "] " + sync(ctx, m)
    }

    /** 供诊断/自检用的一行摘要。 */
    fun diag(ctx: Context): String = buildString {
        append("shared=${if (sharedReady(ctx)) "mounted" else "no-permission"} ")
        append("binds=${prootBinds(ctx).joinToString(",") { it.guest + "<-" + it.host }} ")
        append("user=${userMounts(ctx).joinToString(",") { "${it.name}(${it.type})" }} ")
        append("bridge=${if (bridgeReady()) bridgePort else 0}")
    }
}
