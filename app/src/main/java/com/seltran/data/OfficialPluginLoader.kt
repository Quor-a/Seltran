package com.seltran.data

import android.content.Context
import android.content.ContextWrapper
import android.content.res.AssetManager
import android.content.res.Resources
import android.view.View
import dalvik.system.DexClassLoader
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * 插件运行时（装进 Seltran 的那种）：把同签名的 APK 用 DexClassLoader 装进**当前进程**，
 * 让入口类交出一棵 View，由宿主 Activity 当舞台画出来。
 *
 * 对齐 ZorvAI apk-plugin-arch 的两处关键做法：
 *  · 插件不是系统安装应用，自己的 Activity 起不来 → 宿主提供 [OfficialPluginActivity]；
 *  · 资源必须用插件 APK 的 AssetManager 构建，同时挂上宿主资源路径，
 *    否则插件里引用主题/系统属性会解析失败。
 *
 * 不内置任何签名兜底：能不能装由 [OfficialPluginManager.probe] 的签名门禁决定。
 */
object OfficialPluginLoader {

    private class Loaded(
        val classLoader: DexClassLoader,
        val resources: Resources,
        val pluginContext: Context,
    )

    private val cache = ConcurrentHashMap<String, Loaded>()

    fun evict(pkg: String) { cache.remove(pkg) }

    fun clear() = cache.clear()

    /** 宿主 Activity 调：拿到插件 View；失败会抛带原因的异常，界面负责显示人话。 */
    fun createView(ctx: Context, plugin: OfficialPluginManager.Plugin): View {
        val loaded = cache.getOrPut(plugin.pkg) {
            val odex = File(ctx.cacheDir, "official_plugins/.odex/${plugin.pkg}").apply { mkdirs() }
            val cl = DexClassLoader(
                plugin.apkPath, odex.absolutePath,
                plugin.libDir.takeIf { File(it).isDirectory }, ctx.classLoader,
            )
            val res = createResources(ctx, plugin.apkPath)
            val fileRoot = File(ctx.filesDir, "official_plugin_data/${plugin.pkg}").apply { mkdirs() }
            Loaded(
                classLoader = cl,
                resources = res,
                pluginContext = PluginContext(ctx, cl, res, plugin.pkg, fileRoot),
            )
        }
        val obj = runCatching {
            loaded.classLoader.loadClass(plugin.entry).getDeclaredConstructor().newInstance()
        }.getOrElse {
            throw IllegalStateException("入口类无法加载：${plugin.entry}（${it.message ?: it.javaClass.simpleName}）")
        }
        return when (obj) {
            is OfficialPluginEntry -> obj.createView(loaded.pluginContext)
            else -> {
                val m = runCatching {
                    obj.javaClass.getMethod("createView", Context::class.java)
                }.getOrElse {
                    throw IllegalStateException(
                        "入口类 ${plugin.entry} 既没实现 OfficialPluginEntry，" +
                            "也没有 public View createView(Context) 方法",
                    )
                }
                val v = runCatching { m.invoke(obj, loaded.pluginContext) }
                    .getOrElse { throw IllegalStateException("插件 createView 执行失败：${it.message}") }
                v as? View
                    ?: throw IllegalStateException("插件 createView 返回的不是 View")
            }
        }
    }

    /**
     * 插件自己的资源：宿主路径 + 插件 APK 路径。
     * addAssetPath 是隐藏 API，反射失败就退回宿主资源（插件至少还能用纯代码画界面）。
     */
    private fun createResources(ctx: Context, apkPath: String): Resources {
        val host = ctx.resources
        return runCatching {
            val am = AssetManager::class.java.newInstance()
            val add = AssetManager::class.java.getDeclaredMethod("addAssetPath", String::class.java)
            add.isAccessible = true
            add.invoke(am, ctx.packageResourcePath)
            add.invoke(am, apkPath)
            Resources(am, host.displayMetrics, host.configuration)
        }.getOrDefault(host)
    }

    private class PluginContext(
        host: Context,
        private val cl: ClassLoader,
        private val res: Resources,
        private val pkg: String,
        private val root: File,
    ) : ContextWrapper(host) {

        override fun getAssets(): AssetManager = res.assets
        override fun getResources(): Resources = res
        override fun getClassLoader(): ClassLoader = cl
        override fun getPackageName(): String = pkg
        override fun getCacheDir(): File = File(root, "cache").apply { mkdirs() }
        override fun getFilesDir(): File = File(root, "files").apply { mkdirs() }
        override fun getDir(name: String?, mode: Int): File =
            File(root, name ?: "data").apply { mkdirs() }
        override fun getExternalFilesDir(type: String?): File? = File(root, "external").apply { mkdirs() }
    }
}
