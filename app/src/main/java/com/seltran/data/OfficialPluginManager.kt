package com.seltran.data

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * 插件（装进 Seltran 自己家里那种）—— 第二种 APK 插件模式。
 *
 * 它是**完整软件**：APK 自带图标与 Activity/界面，只是不装进手机系统，而装进 Seltran 的私有
 * 目录、由 Seltran 的宿主 Activity 把它的视图整块呈现出来。不是「无 UI 的工具插件」。
 *
 * 与第一种模式（[PluginManager]：系统里另装一个 APK，靠 ContentProvider 给 AI 加工具）并存，
 * 两者互不干扰第一种已经完善，这里一行都不动它。
 *
 * 插件的契约（对齐 ZorvAI 的 apk-plugin-arch，但**不认任何内置签名**）：
 *  1. APK 必须与 **Seltran 自身**同签名（用 release keystore 签出来），否则一律拒装；
 *  2. `<application>` 里声明 `com.seltran.official.entry` = 入口类全限定名；
 *     也可以在 APK 的 `assets/seltran_entry.txt` 里写类名（对齐 zorv_entry.txt 的动态发现）；
 *  3. 入口类公开无参构造 + `android.view.View createView(android.content.Context)`，
 *     或实现 [OfficialPluginEntry]；宿主提供 Activity 舞台，插件只交出一棵 View。
 *
 * APK 只存 App 私有目录（`filesDir/official_plugins/<pkg>/active/base.apk`），
 * 绝不放外置存储（可被别的 App 换掉）。替换走 tmp → backup → rename，失败回滚。
 */
object OfficialPluginManager {

    const val META_ENTRY = "com.seltran.official.entry"
    const val META_NAME = "com.seltran.official.name"
    const val META_DESC = "com.seltran.official.desc"
    const val META_ICON = "com.seltran.official.icon"
    const val ENTRY_ASSET = "assets/seltran_entry.txt"

    private const val PREF = "seltran_official_plugins"
    private const val KEY = "plugins"

    data class Plugin(
        val pkg: String,
        val name: String,
        val version: String,
        val desc: String,
        val entry: String,
        val apkPath: String,
        val libDir: String,
        val installedAt: Long,
        val apkSha256: String,
    ) {
        val exists: Boolean get() = File(apkPath).isFile
    }

    /** 安装预检结果：给界面显示"为什么装不了"，而不是只丢一句失败。 */
    data class Probe(
        val ok: Boolean,
        val pkg: String = "",
        val name: String = "",
        val version: String = "",
        val entry: String = "",
        val reason: String = "",
        /**
         * 这不是「装进 Seltran 的插件」，但也不是错误 —— 它是**另一种插件模式**。
         *
         * 用户 2026-12-13 裁定：「官方插件是一种，没有 Seltran 签名是另外一种，都说了两种模式」。
         * 所以签名不符 / 没有进 Seltran 的入口时，**不许拒装**，只在这里标一下「该转到另一条通道」：
         * 普通 APK 插件 = 系统安装器装进手机，由 [PluginManager] 扫 `com.seltran.plugin`
         * 把它的能力注册成 `plugin_` 开头的 AI 工具。两条通道并行，互不替代。
         */
        val legacy: Boolean = false,
    )

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    fun list(ctx: Context): List<Plugin> = runCatching {
        val arr = JSONArray(prefs(ctx).getString(KEY, "[]") ?: "[]")
        (0 until arr.length()).mapNotNull { i ->
            val o = arr.optJSONObject(i) ?: return@mapNotNull null
            Plugin(
                pkg = o.optString("pkg"), name = o.optString("name"),
                version = o.optString("version"), desc = o.optString("desc"),
                entry = o.optString("entry"), apkPath = o.optString("apkPath"),
                libDir = o.optString("libDir"), installedAt = o.optLong("installedAt"),
                apkSha256 = o.optString("sha256"),
            ).takeIf { it.pkg.isNotBlank() }
        }
    }.getOrDefault(emptyList())

    private fun save(ctx: Context, all: List<Plugin>) {
        val arr = JSONArray()
        all.forEach { p ->
            arr.put(JSONObject().apply {
                put("pkg", p.pkg); put("name", p.name); put("version", p.version)
                put("desc", p.desc); put("entry", p.entry); put("apkPath", p.apkPath)
                put("libDir", p.libDir); put("installedAt", p.installedAt); put("sha256", p.apkSha256)
            })
        }
        prefs(ctx).edit().putString(KEY, arr.toString()).apply()
    }

    /** 本机全部签名指纹（SHA-256 of 证书字节）。装进 Seltran 的插件只认这一把钥匙。 */
    fun hostSignatures(ctx: Context): Set<String> = runCatching {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            PackageManager.GET_SIGNING_CERTIFICATES
        else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
        val info = ctx.packageManager.getPackageInfo(ctx.packageName, flags)
        certificatesOf(info.signingInfo, info.signatures).map(::sha256).toSet()
    }.getOrDefault(emptySet())

    private fun apkSignatures(ctx: Context, path: String): Set<String> = runCatching {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
            PackageManager.GET_SIGNING_CERTIFICATES else 0
        @Suppress("DEPRECATION")
        val info = ctx.packageManager.getPackageArchiveInfo(path, flags) ?: return@runCatching emptySet()
        certificatesOf(info.signingInfo, info.signatures).map(::sha256).toSet()
    }.getOrDefault(emptySet())

    /** 必须**整组**相等：只比第一个会放过"混入第二把钥匙"的 APK。 */
    private fun certificatesOf(
        si: android.content.pm.SigningInfo?,
        legacy: Array<android.content.pm.Signature>?,
    ): List<ByteArray> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && si != null) {
            val signers = si.apkContentsSigners?.map { it.toByteArray() }
            if (!signers.isNullOrEmpty()) return signers
            return si.signingCertificateHistory?.map { it.toByteArray() }.orEmpty()
        }
        @Suppress("DEPRECATION")
        return legacy?.map { it.toByteArray() }.orEmpty()
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /** 从 APK 里直接读 `assets/seltran_entry.txt`（纯 ZipFile，不走隐藏 API）。 */
    private fun entryFromAsset(path: String): String? = runCatching {
        ZipFile(path).use { zf ->
            val e = zf.getEntry(ENTRY_ASSET) ?: return@use null
            zf.getInputStream(e).bufferedReader(Charsets.UTF_8).use { it.readText() }
                .lineSequence().map { it.trim() }.firstOrNull { it.isNotBlank() && !it.startsWith("#") }
        }
    }.getOrNull()

    /** 安装前预检：签名 → 入口 → 元数据，失败原因直接给人看。 */
    fun probe(ctx: Context, path: String): Probe {
        val f = File(path)
        if (!f.isFile || f.length() == 0L) return Probe(false, reason = "文件不存在或是空的")
        @Suppress("DEPRECATION")
        val info = ctx.packageManager.getPackageArchiveInfo(
            path, PackageManager.GET_META_DATA,
        ) ?: return Probe(false, reason = "不是合法 APK")
        val pkg = info.packageName.orEmpty()
        if (pkg.isBlank()) return Probe(false, reason = "APK 没有包名")
        val host = hostSignatures(ctx)
        if (host.isEmpty()) return Probe(false, pkg, reason = "读不到 Seltran 自身签名")
        val apk = apkSignatures(ctx, path)
        if (apk.isEmpty()) return Probe(false, pkg, reason = "APK 没有签名")
        if (host != apk) {
            // 签名不同 = 普通 APK 插件，不是"非法包"。交给系统安装器那条通道。
            return Probe(
                false, pkg,
                reason = "没有 Seltran 签名：按「普通 APK 插件」安装（系统安装器，装完回设置 › 插件）",
                legacy = true,
            )
        }
        val meta = info.applicationInfo?.metaData
        val entry = meta?.getString(META_ENTRY)?.takeIf { it.isNotBlank() }
            ?: entryFromAsset(path)?.takeIf { it.isNotBlank() }
            ?: return Probe(
                false, pkg,
                reason = "没有插件入口声明（$META_ENTRY / assets/$ENTRY_ASSET）：按「普通插件」安装",
                legacy = true,
            )
        val name = meta?.getString(META_NAME)?.takeIf { it.isNotBlank() }
            ?: info.applicationInfo?.loadLabel(ctx.packageManager)?.toString()?.takeIf { it.isNotBlank() }
            ?: pkg
        return Probe(
            ok = true, pkg = pkg, name = name,
            version = info.versionName ?: "1.0.0", entry = entry,
        )
    }

    /** 安装/升级：预检 → 原子落盘 → 抽 so → 写记录。 */
    fun install(ctx: Context, path: String): Probe {
        val p = probe(ctx, path)
        if (!p.ok) return p
        val root = File(ctx.filesDir, "official_plugins").apply { mkdirs() }
        val appDir = File(root, p.pkg).apply { mkdirs() }
        val active = File(appDir, "active")
        val backup = File(appDir, ".bak")
        val tmp = File(appDir, ".tmp")
        runCatching {
            if (tmp.exists()) tmp.deleteRecursively()
            tmp.mkdirs()
            val target = File(tmp, "base.apk")
            File(path).copyTo(target, overwrite = true)
            target.setReadOnly()
            extractLibs(target, File(tmp, "lib"))
            if (backup.exists()) backup.deleteRecursively()
            if (active.exists()) active.renameTo(backup)
            if (!tmp.renameTo(active)) {
                if (backup.exists()) backup.renameTo(active)
                throw IllegalStateException("写入安装目录失败")
            }
            if (backup.exists()) backup.deleteRecursively()
        }.onFailure {
            if (tmp.exists()) tmp.deleteRecursively()
            return p.copy(ok = false, reason = "安装失败：${it.message ?: it.javaClass.simpleName}")
        }

        @Suppress("DEPRECATION")
        val info = ctx.packageManager.getPackageArchiveInfo(path, PackageManager.GET_META_DATA)
        val rec = Plugin(
            pkg = p.pkg, name = p.name, version = p.version,
            desc = info?.applicationInfo?.metaData?.getString(META_DESC).orEmpty(),
            entry = p.entry,
            apkPath = File(active, "base.apk").absolutePath,
            libDir = File(active, "lib").absolutePath,
            installedAt = System.currentTimeMillis(),
            apkSha256 = sha256(File(path).readBytes()),
        )
        save(ctx, list(ctx).filterNot { it.pkg == p.pkg } + rec)
        OfficialPluginLoader.evict(p.pkg)
        return p
    }

    fun uninstall(ctx: Context, pkg: String) {
        OfficialPluginLoader.evict(pkg)
        save(ctx, list(ctx).filterNot { it.pkg == pkg })
        runCatching { File(ctx.filesDir, "official_plugins/$pkg").deleteRecursively() }
    }

    /** 从 APK 里抽当前设备 ABI 的 so —— DexClassLoader 要能找到它。 */
    private fun extractLibs(apk: File, out: File) {
        out.mkdirs()
        val abis = Build.SUPPORTED_ABIS.toSet()
        ZipFile(apk).use { zf ->
            zf.entries().asSequence().forEach { e ->
                val parts = e.name.split('/')
                if (parts.size == 3 && parts[0] == "lib" && parts[1] in abis && !e.isDirectory) {
                    val dst = File(out, parts[2])
                    zf.getInputStream(e).use { ins -> dst.outputStream().use { os -> ins.copyTo(os) } }
                }
            }
        }
    }
}

/** 插件入口的可选接口（不想依赖本接口时，用无参构造 + `createView(Context)` 反射即可）。 */
interface OfficialPluginEntry {
    fun createView(context: Context): android.view.View
    fun onDestroy() {}
}
