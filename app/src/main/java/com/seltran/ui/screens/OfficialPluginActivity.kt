package com.seltran.ui.screens

import android.os.Bundle
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import com.seltran.data.OfficialPluginLoader
import com.seltran.data.OfficialPluginManager

/**
 * 插件（装进 Seltran 的那种）的宿主舞台 —— 插件的界面就跑在这里，全屏、整块。
 *
 * 插件 APK 没被系统安装，它自己的 Activity 起不来；这里由 Seltran 提供 Activity，
 * 插件只交出一棵 View（同 ZorvAI 的 PluginSurfaceActivity / Kaleido 的宿主页思路）。
 * 插件签名在安装前已被 [OfficialPluginManager] 校验，这里只负责画和收尾。
 */
class OfficialPluginActivity : ComponentActivity() {

    companion object {
        const val EXTRA_PKG = "official_plugin_pkg"

        fun intent(context: android.content.Context, pkg: String) =
            android.content.Intent(context, OfficialPluginActivity::class.java).apply {
                putExtra(EXTRA_PKG, pkg)
                if (context !is android.app.Activity) addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
            }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pkg = intent?.getStringExtra(EXTRA_PKG).orEmpty()
        val plugin = OfficialPluginManager.list(this).firstOrNull { it.pkg == pkg }
        if (plugin == null) {
            setContentView(message("插件不存在：$pkg（可能已卸载）"))
            return
        }
        title = plugin.name
        val content = try {
            OfficialPluginLoader.createView(this, plugin)
        } catch (t: Throwable) {
            setContentView(message("插件界面加载失败：${t.message ?: t.javaClass.simpleName}"))
            return
        }
        setContentView(FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
            )
            addView(content, ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
            ))
        })
    }

    private fun message(text: String): TextView = TextView(this).apply {
        this.text = text
        textSize = 14f
        setTextColor(0xFF33383D.toInt())
        setPadding(48, 80, 48, 48)
    }
}
