package com.seltran.ui.components

import android.content.ContentValues
import android.os.Environment
import android.provider.MediaStore
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.webkit.WebViewAssetLoader
import com.seltran.ui.theme.AccentInk
import com.seltran.ui.theme.CodeFg
import com.seltran.ui.theme.CodeHead
import com.seltran.ui.theme.DialogWindowTheme
import com.seltran.ui.theme.Err
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Line
import com.seltran.ui.theme.Ok
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.liquidWallpaper
import org.json.JSONObject

/**
 * Seltran 图表渲染（思维导图 / 流程图 / 时序图 / 状态机 / 类图 …）。
 *
 * 完全离线：从 assets/mermaid.min.js（Mermaid 10.9.1, MIT）经 WebViewAssetLoader 同源加载，
 * 走 https://appassets.androidplatform.net/assets/ —— 与 SeltranDocumentViewer 同一套底座，
 * 不碰 CDN、不写缓存文件、不依赖网络，弱网/飞行模式照样出图。
 *
 * 源码通过 `evaluateJavascript("window.renderSeltran(" + JSONObject.quote(code) + ")")` 注入，
 * 不经 HTML 实体转义链，中文/引号/换行/箭头逐字节原样到达 mermaid。
 * 高度与错误由 `document.title` 回报（H<px> / ERR<urlencoded>），不用 addJavascriptInterface
 * （release 混淆会改方法名导致回调静默失效）。
 */

/** 按 Mermaid 首行图型识别中文名，给卡头一个准确的标签。 */
fun detectDiagramKind(code: String): String {
    val head = code.lineSequence().map { it.trim() }
        .firstOrNull { it.isNotBlank() }.orEmpty()
    return when {
        head.startsWith("mindmap", ignoreCase = true) -> "思维导图"
        head.startsWith("flowchart", ignoreCase = true) || head.startsWith("graph", ignoreCase = true) -> "流程图"
        head.startsWith("sequenceDiagram", ignoreCase = true) -> "时序图"
        head.startsWith("stateDiagram", ignoreCase = true) -> "状态图"
        head.startsWith("classDiagram", ignoreCase = true) -> "类图"
        head.startsWith("erDiagram", ignoreCase = true) -> "ER 图"
        head.startsWith("gantt", ignoreCase = true) -> "甘特图"
        head.startsWith("pie", ignoreCase = true) -> "饼图"
        head.startsWith("journey", ignoreCase = true) -> "旅程图"
        head.startsWith("gitGraph", ignoreCase = true) -> "Git 图"
        head.startsWith("timeline", ignoreCase = true) -> "时间线"
        head.startsWith("C4Context", ignoreCase = true) || head.startsWith("C4Container", ignoreCase = true) -> "架构图"
        else -> "图表"
    }
}

private const val MERMAID_BASE = "https://appassets.androidplatform.net/assets/"
private const val MERMAID_PAGE = MERMAID_BASE + "mermaid_view.html"

/**
 * 离线 Mermaid 画布：只负责把一段源码渲染成 SVG，高度自适应。
 * [exportTick] 变化时把当前 SVG 通过 [onSvg] 回传（供导出）。
 */
@Composable
fun MermaidCanvas(
    code: String,
    modifier: Modifier = Modifier,
    maxHeightDp: Int = 640,
    exportTick: Int = 0,
    onSvg: ((String) -> Unit)? = null,
) {
    val density = LocalDensity.current
    var hPx by remember(code) { mutableIntStateOf(180) }
    var err by remember(code) { mutableStateOf<String?>(null) }
    var reload by remember(code) { mutableIntStateOf(0) }
    var lastExport by remember { mutableIntStateOf(0) }

    if (err != null) {
        Column(modifier.fillMaxWidth().padding(10.dp)) {
            Text("图表没渲染出来：${err}", fontSize = 11.sp, color = Err)
            Spacer(Modifier.height(4.dp))
            Text(
                "重试", fontSize = 12.sp, color = Ok,
                modifier = Modifier.pressableOn { err = null; reload++ },
            )
            Spacer(Modifier.height(6.dp))
            Text(
                code, fontFamily = monoSafe(code), fontSize = 10.5.sp, color = CodeFg,
                modifier = Modifier.fillMaxWidth().heightIn(max = 160.dp).verticalScroll(rememberScrollState()),
            )
        }
        return
    }

    AndroidView(
        factory = { c ->
            val loader = WebViewAssetLoader.Builder()
                .setDomain("appassets.androidplatform.net")
                .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(c))
                .build()
            fun renderInto(wv: WebView, src: String) {
                wv.tag = src
                wv.evaluateJavascript("window.renderSeltran(" + JSONObject.quote(src) + ")", null)
            }
            WebView(c).apply {
                settings.javaScriptEnabled = true
                settings.domStorageEnabled = true
                setBackgroundColor(android.graphics.Color.TRANSPARENT)
                isVerticalScrollBarEnabled = false
                isHorizontalScrollBarEnabled = false
                webViewClient = object : WebViewClient() {
                    override fun shouldInterceptRequest(
                        view: WebView?, request: android.webkit.WebResourceRequest?
                    ): android.webkit.WebResourceResponse? {
                        val url = request?.url ?: return null
                        return loader.shouldInterceptRequest(url)
                    }
                    override fun onPageFinished(view: WebView?, url: String?) {
                        // 页面与本地 mermaid.min.js 都就绪后才注入源码，避免 renderSeltran 未定义
                        (view as? WebView)?.let { renderInto(it, code) }
                    }
                }
                webChromeClient = object : WebChromeClient() {
                    override fun onReceivedTitle(view: WebView?, title: String?) {
                        val t = title?.trim().orEmpty()
                        if (t.startsWith("ERR")) {
                            val msg = runCatching {
                                java.net.URLDecoder.decode(t.removePrefix("ERR"), "UTF-8")
                            }.getOrDefault(t.removePrefix("ERR"))
                            view?.post { err = msg.ifBlank { "语法错误" } }
                        } else if (t.startsWith("H")) {
                            t.removePrefix("H").toIntOrNull()?.let { px ->
                                view?.post { if (px > hPx) hPx = px }
                            }
                        }
                    }
                }
                loadUrl(MERMAID_PAGE + "?r=$reload")
            }
        },
        update = { wv ->
            if (wv.tag as? String != code) {
                wv.evaluateJavascript("window.renderSeltran(" + JSONObject.quote(code) + ")", null)
                wv.tag = code
            }
            if (exportTick > lastExport && onSvg != null) {
                lastExport = exportTick
                wv.evaluateJavascript("window.exportSeltranSvg()") { raw ->
                    val svg = runCatching {
                        JSONObject("{\"v\":$raw}").getString("v")
                    }.getOrDefault("")
                    if (svg.startsWith("<svg")) onSvg(svg)
                }
            }
        },
        modifier = modifier
            .fillMaxWidth()
            .height(with(density) { hPx.coerceIn(80, maxHeightDp).toDp() }),
    )
}

/** 保存导出的 SVG 到 Downloads，返回提示文案。 */
private fun saveSvg(ctx: android.content.Context, svg: String, kind: String): String = runCatching {
    val name = "Seltran-$kind-${System.currentTimeMillis()}.svg"
    val values = ContentValues().apply {
        put(MediaStore.Downloads.DISPLAY_NAME, name)
        put(MediaStore.Downloads.MIME_TYPE, "image/svg+xml")
        put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
    }
    val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        ?: return "导出失败：无法创建文件"
    ctx.contentResolver.openOutputStream(uri)?.use { it.write(svg.toByteArray(Charsets.UTF_8)) }
        ?: return "导出失败：无法写入"
    "已导出到下载：$name"
}.getOrDefault("导出失败")

/**
 * 对话框里的完整图表卡：卡头（图型 + 源码/全屏/导出切换）+ 离线渲染图体。
 * Markdown 的 ```mermaid 围栏与写图编辑器都复用这一个组件。
 */
@Composable
fun MermaidCard(
    code: String,
    modifier: Modifier = Modifier,
    title: String = "",
) {
    val ctx = LocalContext.current
    var asCode by remember(code) { mutableStateOf(false) }
    var fullscreen by remember(code) { mutableStateOf(false) }
    var exportTick by remember(code) { mutableIntStateOf(0) }
    var fsExportTick by remember(code) { mutableIntStateOf(0) }
    var toast by remember(code) { mutableStateOf<String?>(null) }
    val kind = detectDiagramKind(code)

    Column(
        modifier.padding(vertical = 6.dp).clip(RoundedCornerShape(12.dp))
            .frost(GlassLevel.Sunken, 12.dp)
    ) {
        Row(
            Modifier.fillMaxWidth().background(CodeHead, RoundedCornerShape(topStart = 12.dp, topEnd = 12.dp))
                .padding(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(title.ifBlank { kind }, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, color = Ink2)
            Spacer(Modifier.weight(1f))
            Text(
                if (asCode) "图表" else "源码", fontSize = 11.sp, color = Ok,
                modifier = Modifier.chip().pressableOn { asCode = !asCode },
            )
            Text(
                "导出", fontSize = 11.sp, color = Ink3,
                modifier = Modifier.chip().pressableOn { exportTick++ },
            )
            Text(
                "全屏", fontSize = 11.sp, color = Ink3,
                modifier = Modifier.chip().pressableOn { fullscreen = true },
            )
        }
        if (asCode) {
            Text(
                code.trim(), fontFamily = monoSafe(code), fontSize = 12.sp, lineHeight = 19.sp, color = CodeFg,
                modifier = Modifier.fillMaxWidth().heightIn(max = 360.dp).verticalScroll(rememberScrollState())
                    .horizontalScroll(rememberScrollState()).padding(14.dp),
            )
        } else {
            MermaidCanvas(
                code,
                modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 480.dp),
                maxHeightDp = 480,
                exportTick = exportTick,
                onSvg = { svg -> toast = saveSvg(ctx, svg, kind) },
            )
        }
        toast?.let { t ->
            Text(t, fontSize = 10.sp, color = if (t.startsWith("已导出")) Ok else Err,
                modifier = Modifier.padding(horizontal = 12.dp).padding(bottom = 6.dp))
        }
    }
    if (fullscreen) {
        Dialog(
            onDismissRequest = { fullscreen = false },
            properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false),
        ) {
            DialogWindowTheme()
            Column(Modifier.fillMaxSize().liquidWallpaper().padding(vertical = 36.dp, horizontal = 8.dp)) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(kind, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.weight(1f))
                    if (!asCode) {
                        Text("导出 SVG", fontSize = 12.sp, color = Ink3,
                            modifier = Modifier.chip().pressableOn { fsExportTick++ })
                    }
                    Text("关闭 ✕", fontSize = 12.sp, color = Ink2,
                        modifier = Modifier.chip().pressableOn { fullscreen = false })
                }
                Box(
                    Modifier.weight(1f).fillMaxWidth().clip(RoundedCornerShape(14.dp))
                        .frost(GlassLevel.Raised, 14.dp).padding(8.dp)
                ) {
                    if (asCode) {
                        Text(
                            code.trim(), fontFamily = monoSafe(code), fontSize = 12.5.sp,
                            color = CodeFg, lineHeight = 20.sp,
                            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                                .horizontalScroll(rememberScrollState()).padding(12.dp),
                        )
                    } else {
                        MermaidCanvas(
                            code, modifier = Modifier.fillMaxSize(),
                            maxHeightDp = 2400, exportTick = fsExportTick,
                            onSvg = { svg -> toast = saveSvg(ctx, svg, kind) },
                        )
                    }
                }
                toast?.let { t ->
                    Text(t, fontSize = 10.sp, color = if (t.startsWith("已导出")) Ok else Err,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp))
                }
            }
        }
    }
}
