package com.seltran.ui.screens

import com.seltran.ui.theme.frost

import com.seltran.ui.theme.GlassLevel

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.seltranbox.SeltranBoxRuntime
import com.seltran.ui.theme.FrostCard
import com.seltran.ui.components.SettingsCard
import com.seltran.ui.components.SettingsGroupTitle
import com.seltran.ui.components.SettingsHint
import com.seltran.ui.components.SettingsPrimaryButton
import com.seltran.ui.components.SettingsSecondaryButton
import com.seltran.ui.components.SettingActionRow
import com.seltran.ui.components.SettingDivider
import com.seltran.ui.components.SettingNavRow
import com.seltran.ui.components.composerLens
import com.seltran.ui.components.dropletPress
import com.seltran.ui.components.pressableOn
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentInk
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.DialogWindowTheme
import com.seltran.ui.theme.Err
import com.seltran.ui.theme.Haptic
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Line2
import com.seltran.ui.theme.Paper
import com.seltran.ui.theme.Paper2
import com.seltran.ui.theme.Paper3
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.frostGrain
import com.seltran.ui.theme.liquidWallpaper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

/**
 * 脚本匣（SeltranBox）管理面板。
 *
 * ## 为什么必须有这一页
 * v1.9.72 起脚本匣引擎对 AI 是**通的**（`seltranbox` 工具一个 action 全走完），
 * 但对**人**是完全不可见的：脚本包被写到 `filesDir/seltranbox/packages/<id>/`，
 * 既没有列表、也不能导入、不能手写、不能点一下跑、更不能删。
 * 用户能在对话里看到「脚本匣写了 X」的卡片（其实能跑），却没有任何地方能管理它。
 *
 * ## 这一页做什么
 * 1. **管理面板**：列全 `packages/` 下的一切（目录 + .sbox 包），AI 写的脚本同列可见 —— 引擎
 *    `write()` 就是往 `packages/<id>` 写，所以「AI 写的」和「你导入的」天然在同一张表里。
 * 2. **导入脚本**：从系统文件选择器拿 `.sbox`（ZIP）拷进 packages，落地即可运行。
 * 3. **运行脚本**：就地跑，回显 state / code / 耗时 / stdout / 返回值 / 产物文件。
 * 4. **脚本包管理**：打包成 `.sbox`、复制路径、删除、查看 manifest 与文件清单。
 * 5. **新建脚本**：手写 id + 名字 + main.js，写到 packages，无需连接 AI。
 *
 * 所有磁盘/引擎调用都在 IO 线程：`run()` 会真的执行 JS（可能几秒），主线程调用必 ANR。
 */
@Composable
fun SeltranBoxSheet(onClose: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current

    // ── 页面栈：list → detail(id) / new ──
    var detail by remember { mutableStateOf<String?>(null) }
    var creating by remember { mutableStateOf(false) }
    DisposableEffect(detail, creating) {
        onDispose { }
    }
    androidx.activity.compose.BackHandler {
        when {
            detail != null -> detail = null
            creating -> creating = false
            else -> onClose()
        }
    }

    // ── 状态 ──
    var tick by remember { mutableStateOf(0) }
    var items by remember { mutableStateOf(emptyList<SbItem>()) }
    var engineNote by remember { mutableStateOf("") }
    var probing by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }

    suspend fun reload() {
        val list = withContext(Dispatchers.IO) {
            runCatching {
                val o = SeltranBoxRuntime.list(ctx)
                val arr = o.optJSONArray("items") ?: org.json.JSONArray()
                (0 until arr.length()).map { i ->
                    val it = arr.getJSONObject(i)
                    SbItem(
                        path = it.optString("path"),
                        id = it.optString("id"),
                        name = it.optString("name"),
                        version = it.optString("version"),
                        kind = it.optString("kind"),
                        bytes = it.optLong("bytes"),
                    )
                }
            }.getOrElse { emptyList() }
        }
        items = list
    }

    LaunchedEffect(tick) { reload() }

    // 进入即报引擎版本（本地常量，不跑 JS，零成本）
    val rootPath = remember { runCatching { SeltranBoxRuntime.packagesDir(ctx).absolutePath }.getOrDefault("") }

    // ── 导入 .sbox ──
    val importer = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            status = "正在导入…"
            val msg = withContext(Dispatchers.IO) {
                runCatching {
                    val name = ctx.contentResolver.query(uri, null, null, null, null)?.use { c ->
                        val i = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                        if (i >= 0 && c.moveToFirst()) c.getString(i) else null
                    } ?: "imported.sbox"
                    val safe = name.substringAfterLast('/').ifBlank { "imported.sbox" }
                    val dst = File(SeltranBoxRuntime.packagesDir(ctx), if (safe.endsWith(".sbox")) safe else "$safe.sbox")
                    ctx.contentResolver.openInputStream(uri)?.use { ins ->
                        dst.outputStream().use { outs -> ins.copyTo(outs) }
                    } ?: error("无法读取所选文件")
                    // 导入即校验：manifest 缺失就地报出来，别等点了运行才发现
                    val info = SeltranBoxRuntime.info(ctx, JSONObject().put("package", dst.absolutePath))
                    if (info.optBoolean("ok")) "已导入 ${dst.name}" else "已拷入 ${dst.name}，但包内缺少 manifest.json"
                }.getOrElse { "导入失败：${it.message ?: it.javaClass.simpleName}" }
            }
            status = msg
            if (msg.startsWith("已")) tick++
        }
    }

    DialogWindowTheme()
    androidx.compose.ui.window.Dialog(
        onDismissRequest = onClose,
        properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false),
    ) {
        androidx.compose.material3.Surface(
            Modifier.fillMaxSize().liquidWallpaper(),
            color = Color.Transparent,
        ) {
            Column(Modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 8.dp)) {
                // ── 顶栏 ──
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    val backTo: () -> Unit = when {
                        detail != null -> ({ detail = null })
                        creating -> ({ creating = false })
                        else -> ({ onClose() })
                    }
                    Box(
                        Modifier.size(36.dp)
                            .clip(RoundedCornerShape(Radius.row))
                            .dropletPress({ backTo() }),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, "返回", Modifier.size(20.dp), tint = Ink2)
                    }
                    Spacer(Modifier.width(4.dp))
                    Text(
                        when {
                            detail != null -> "脚本包"
                            creating -> "新建脚本"
                            else -> "脚本匣"
                        },
                        fontWeight = FontWeight.SemiBold, fontSize = 18.sp, color = Ink,
                        modifier = Modifier.weight(1f),
                    )
                    if (detail == null && !creating) {
                        Box(
                            Modifier.size(36.dp)
                                .clip(RoundedCornerShape(Radius.row))
                                .dropletPress({ tick++ }),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Rounded.Refresh, "刷新", Modifier.size(18.dp), tint = Ink3)
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))

                when {
                    creating -> NewScriptPage(
                        ctx = ctx,
                        onDone = { msg -> status = msg; creating = false; tick++ },
                    )

                    detail != null -> DetailPage(
                        ctx = ctx,
                        path = detail!!,
                        scope = scope,
                        clipboard = clipboard,
                        onDeleted = { status = "已删除"; detail = null; tick++ },
                        onPacked = { out -> status = "已打包：$out" },
                        onRun = { res -> status = res },
                    )

                    else -> ListPage(
                        items = items,
                        rootPath = rootPath,
                        engineNote = engineNote,
                        probing = probing,
                        status = status,
                        onOpen = { detail = it.path },
                        onImport = { importer.launch("*/*") },
                        onNew = { creating = true },
                        onProbe = {
                            probing = true
                            scope.launch {
                                val note = withContext(Dispatchers.IO) {
                                    runCatching {
                                        val p = SeltranBoxRuntime.engineProbe()
                                        val ok = p.optBoolean("ok")
                                        (if (ok) "引擎自检通过" else "引擎自检异常") +
                                            " · " + p.optString("engine", SeltranBoxRuntime.ENGINE_NAME) +
                                            " " + p.optString("engineVersion", SeltranBoxRuntime.ENGINE_VERSION)
                                    }.getOrElse { "自检失败：${it.message}" }
                                }
                                engineNote = note
                                probing = false
                            }
                        },
                    )
                }
            }
        }
    }
}

/* ============================ 列表页 ============================ */

private data class SbItem(
    val path: String,
    val id: String,
    val name: String,
    val version: String,
    val kind: String,
    val bytes: Long,
)

@Composable
private fun ListPage(
    items: List<SbItem>,
    rootPath: String,
    engineNote: String,
    probing: Boolean,
    status: String,
    onOpen: (SbItem) -> Unit,
    onImport: () -> Unit,
    onNew: () -> Unit,
    onProbe: () -> Unit,
) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        // ── 引擎状态卡 ──
        FrostCard(Modifier.fillMaxWidth(), radius = Radius.card) {
            Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier.size(38.dp)
                        .clip(RoundedCornerShape(Radius.row))
                        .frost(GlassLevel.Standard, Radius.row, base = AccentSoft, baseAlpha = 0.9f),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Rounded.Code, null, Modifier.size(19.dp), tint = Accent)
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text("SeltranBox 脚本匣", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                    Text(
                        "JS 引擎 " + SeltranBoxRuntime.ENGINE_NAME + " " +
                            SeltranBoxRuntime.ENGINE_VERSION + " · 运行时 " +
                            SeltranBoxRuntime.RUNTIME_VERSION,
                        fontSize = 11.sp, color = Ink3, modifier = Modifier.padding(top = 1.dp),
                    )
                }
                Box(
                    Modifier.height(28.dp)
                        .composerLens(active = engineNote.startsWith("引擎自检通过"))
                        .padding(horizontal = 10.dp)
                        .dropletPress({ if (!probing) onProbe() }),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        when {
                            probing -> "检测中…"
                            engineNote.isBlank() -> "自检"
                            else -> "已自检"
                        },
                        fontSize = 11.sp,
                        color = if (engineNote.startsWith("引擎自检通过")) AccentInk else Ink2,
                    )
                }
            }
            if (engineNote.isNotBlank()) {
                Text(
                    engineNote, fontSize = 11.sp, color = Ink3, lineHeight = 15.sp,
                    modifier = Modifier.padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                )
            }
        }

        SettingsHint("脚本包存放在应用私有目录，AI 用 seltranbox 工具写的脚本也会出现在下面这张表里。")

        // ── 动作 ──
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SettingsSecondaryButton("导入 .sbox", Modifier.weight(1f), onImport)
            SettingsSecondaryButton("新建脚本", Modifier.weight(1f), onNew)
        }
        if (status.isNotBlank()) {
            Text(
                status, fontSize = 11.sp, color = Ink3, maxLines = 3,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 4.dp, top = 8.dp),
            )
        }

        SettingsGroupTitle("已安装（${items.size}）")
        if (items.isEmpty()) {
            FrostCard(Modifier.fillMaxWidth(), radius = Radius.card) {
                Column(Modifier.padding(16.dp)) {
                    Text("还没有脚本包", fontSize = 14.sp, color = Ink, fontWeight = FontWeight.Medium)
                    Text(
                        "两种来源：① 让 AI 写（「用脚本匣写一个…」）；② 点上面的「导入 .sbox」或「新建脚本」自己写。",
                        fontSize = 11.sp, color = Ink3, lineHeight = 16.sp,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
            }
        } else {
            SettingsCard {
                items.forEachIndexed { i, it ->
                    if (i > 0) SettingDivider()
                    SettingNavRow(
                        title = it.name.ifBlank { it.id },
                        subtitle = buildString {
                            append(it.id)
                            if (it.kind == "sbox") append(" · 压缩包")
                            if (it.bytes > 0) append(" · ").append(fmtBytes(it.bytes))
                        },
                        value = it.version.takeIf { v -> v.isNotBlank() },
                        onClick = { onOpen(it) },
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))
        Text(
            "包目录：" + rootPath,
            fontSize = 10.sp, color = Ink4, lineHeight = 14.sp,
            modifier = Modifier.padding(start = 4.dp, bottom = 24.dp),
        )
    }
}

/* ============================ 详情页 ============================ */

@Composable
private fun DetailPage(
    ctx: android.content.Context,
    path: String,
    scope: kotlinx.coroutines.CoroutineScope,
    clipboard: androidx.compose.ui.platform.ClipboardManager,
    onDeleted: () -> Unit,
    onPacked: (String) -> Unit,
    onRun: (String) -> Unit,
) {
    var manifest by remember(path) { mutableStateOf<JSONObject?>(null) }
    var files by remember(path) { mutableStateOf(emptyList<String>()) }
    var entry by remember(path) { mutableStateOf("") }
    var running by remember { mutableStateOf(false) }
    var runText by remember(path) { mutableStateOf("") }
    var runOk by remember(path) { mutableStateOf<Boolean?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }

    LaunchedEffect(path) {
        val (m, fs, code) = withContext(Dispatchers.IO) {
            val f = File(path)
            val mf = runCatching {
                if (f.isFile) {
                    // .sbox：从 zip 里读 manifest.json
                    java.util.zip.ZipInputStream(f.inputStream()).use { zis ->
                        var out: JSONObject? = null
                        while (true) {
                            val e = zis.nextEntry ?: break
                            if (e.name == "manifest.json") {
                                out = runCatching { JSONObject(zis.readBytes().toString(Charsets.UTF_8)) }.getOrNull()
                                break
                            }
                        }
                        out
                    }
                } else {
                    val mfFile = File(f, "manifest.json")
                    if (mfFile.isFile) runCatching { JSONObject(mfFile.readText()) }.getOrNull() else null
                }
            }.getOrNull()
            val list = runCatching {
                if (f.isFile) {
                    java.util.zip.ZipInputStream(f.inputStream()).use { zis ->
                        val acc = mutableListOf<String>()
                        while (true) {
                            val e = zis.nextEntry ?: break
                            if (!e.isDirectory) acc.add(e.name)
                        }
                        acc
                    }
                } else {
                    val base = f.toPath()
                    f.walkTopDown().filter { it.isFile }
                        .map { base.relativize(it.toPath()).toString().replace('\\', '/') }
                        .sorted().toList()
                }
            }.getOrDefault(emptyList())
            val main = mf?.optString("main", "main.js")?.ifBlank { "main.js" } ?: "main.js"
            val code = runCatching {
                if (f.isFile) {
                    java.util.zip.ZipInputStream(f.inputStream()).use { zis ->
                        var t = ""
                        while (true) {
                            val e = zis.nextEntry ?: break
                            if (e.name == main) { t = zis.readBytes().toString(Charsets.UTF_8); break }
                        }
                        t
                    }
                } else File(f, main).takeIf { it.isFile }?.readText().orEmpty()
            }.getOrDefault("")
            Triple(mf, list, code)
        }
        manifest = m
        files = fs
        entry = code
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        // ── 概要 ──
        FrostCard(Modifier.fillMaxWidth(), radius = Radius.card) {
            Column(Modifier.padding(14.dp)) {
                Text(
                    manifest?.optString("name")?.ifBlank { File(path).name } ?: File(path).name,
                    fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = Ink,
                )
                Text(
                    manifest?.optString("id") ?: File(path).name,
                    fontSize = 11.sp, color = Ink3, modifier = Modifier.padding(top = 2.dp),
                )
                val desc = manifest?.optString("description").orEmpty()
                if (desc.isNotBlank()) {
                    Text(
                        desc, fontSize = 12.sp, color = Ink2, lineHeight = 17.sp,
                        modifier = Modifier.padding(top = 6.dp),
                    )
                }
                Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SmallChip("v" + (manifest?.optString("version").orEmpty().ifBlank { "—" }))
                    SmallChip(if (File(path).isFile) ".sbox" else "目录")
                    SmallChip(manifest?.optString("main").orEmpty().ifBlank { "main.js" })
                    val caps = manifest?.optJSONArray("capabilities")?.length() ?: 0
                    if (caps > 0) SmallChip("$caps 项能力")
                }
            }
        }

        // ── 运行 ──
        SettingsGroupTitle("运行")
        SettingsCard {
            SettingActionRow(
                title = if (running) "正在运行…" else "立即运行",
                subtitle = "在设备上执行入口脚本；结果与日志会显示在下面",
                onClick = {
                    if (running) return@SettingActionRow
                    running = true
                    runText = ""
                    runOk = null
                    scope.launch {
                        val r = withContext(Dispatchers.IO) {
                            runCatching {
                                SeltranBoxRuntime.run(ctx, JSONObject().put("src", path))
                            }.getOrElse {
                                JSONObject().put("ok", false).put("state", "ERROR")
                                    .put("code", -1).put("stdout", it.message ?: it.javaClass.simpleName)
                            }
                        }
                        val ok = r.optBoolean("ok")
                        runOk = ok
                        runText = buildString {
                            append("state=").append(r.optString("state"))
                            append("  code=").append(r.optInt("code"))
                            if (r.has("durationMs")) append("  ").append(r.optLong("durationMs")).append("ms")
                            append('\n')
                            val so = r.optString("stdout")
                            if (so.isNotBlank()) append(so.trimEnd()).append('\n')
                            if (r.has("result") && !r.isNull("result")) {
                                append("result: ").append(r.opt("result").toString()).append('\n')
                            }
                            val out = r.optJSONObject("out")
                            if (out != null && out.length() > 0) {
                                append("产物 ").append(out.length()).append(" 个：\n")
                                out.keys().forEach { k ->
                                    append(" · ").append(k).append('\n')
                                }
                            }
                            val hint = r.optString("hint")
                            if (hint.isNotBlank()) append("提示：").append(hint)
                        }.trim()
                        onRun(if (ok) "运行完成" else "运行失败（见下方日志）")
                        if (ok) Haptic.success(ctx) else Haptic.error(ctx)
                        running = false
                    }
                },
            )
            AnimatedVisibility(runText.isNotBlank()) {
                Column {
                    SettingDivider()
                    ConsoleBlock(
                        text = runText,
                        tone = when (runOk) {
                            true -> AccentInk
                            false -> Err
                            else -> Ink2
                        },
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        // ── 文件清单 ──
        SettingsGroupTitle("文件（${files.size}）")
        SettingsCard {
            if (files.isEmpty()) {
                Text(
                    "读不到文件清单", fontSize = 12.sp, color = Ink3,
                    modifier = Modifier.padding(14.dp),
                )
            } else {
                files.take(30).forEachIndexed { i, f ->
                    if (i > 0) SettingDivider()
                    Text(
                        f, fontSize = 12.sp, color = Ink2, fontFamily = FontFamily.Monospace,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 9.dp),
                    )
                }
                if (files.size > 30) {
                    Text(
                        "…另有 ${files.size - 30} 个文件", fontSize = 11.sp, color = Ink4,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    )
                }
            }
        }

        // ── 入口源码 ──
        if (entry.isNotBlank()) {
            SettingsGroupTitle("入口源码")
            ConsoleBlock(
                text = entry,
                tone = Ink2,
                modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
                maxHeight = 260.dp,
            )
        }

        // ── 管理 ──
        SettingsGroupTitle("管理")
        SettingsCard {
            SettingActionRow("打包成 .sbox", "输出到 packages/<id>.sbox，可直接分发") {
                scope.launch {
                    val out = withContext(Dispatchers.IO) {
                        runCatching {
                            val r = SeltranBoxRuntime.pack(ctx, JSONObject().put("src", path))
                            if (r.optBoolean("ok")) r.optString("out")
                            else "打包失败：" + r.optString("error")
                        }.getOrElse { "打包失败：" + (it.message ?: "") }
                    }
                    onPacked(out)
                }
            }
            SettingDivider()
            SettingActionRow("复制路径", path) { clipboard.setText(AnnotatedString(path)) }
            SettingDivider()
            SettingActionRow(
                title = if (confirmDelete) "再点一次删除（不可恢复）" else "删除这个脚本包",
                subtitle = if (confirmDelete) null else "删掉目录或 .sbox，AI 也就跑不了了",
                destructive = true,
            ) {
                if (!confirmDelete) {
                    confirmDelete = true
                } else {
                    runCatching { File(path).deleteRecursively() }
                    onDeleted()
                }
            }
        }
        Spacer(Modifier.height(28.dp))
    }
}

/* ============================ 新建脚本 ============================ */

/** 单独拎出来，避免在字符串模板里写 $ 时和 Kotlin 的模板语法打架。 */
private const val DOLLAR = "$"

private val TEMPLATE: String = listOf(
    "// SeltranBox 脚本：入口是最后一行表达式的值（会回传给运行结果）",
    "// 可用 API（全部同步）：" + DOLLAR + "sb.net / " + DOLLAR + "sb.files / " + DOLLAR + "sb.crawl / " + DOLLAR + "sb.shell",
    "var t = " + DOLLAR + "sb.net.get(\"https://example.com\", { timeoutMs: 10000 });",
    DOLLAR + "sb.log(\"HTTP \" + t.status + \" · \" + t.body.length + \" 字节\");",
    "JSON.stringify({ status: t.status, head: t.body.substring(0, 200) });",
).joinToString("\n")

@Composable
private fun NewScriptPage(
    ctx: android.content.Context,
    onDone: (String) -> Unit,
) {
    var id by remember { mutableStateOf("com.me.myscript") }
    var name by remember { mutableStateOf("我的脚本") }
    var code by remember { mutableStateOf(TEMPLATE) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        SettingsGroupTitle("基本信息")
        SettingsCard {
            LabeledField("包 id", id, "小写字母/数字/点，例如 com.me.myscript") { id = it }
            SettingDivider()
            LabeledField("显示名", name, null) { name = it }
        }

        SettingsGroupTitle("入口 main.js")
        FrostCard(Modifier.fillMaxWidth(), radius = Radius.card) {
            BasicTextField(
                value = code,
                onValueChange = { code = it },
                textStyle = TextStyle(
                    fontSize = 12.sp, lineHeight = 18.sp,
                    fontFamily = FontFamily.Monospace, color = Ink2,
                ),
                cursorBrush = androidx.compose.ui.graphics.SolidColor(Accent),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 220.dp, max = 420.dp)
                    .padding(12.dp)
                    .verticalScroll(rememberScrollState()),
            )
        }
        SettingsHint("脚本由内置 Rust JS 引擎直接执行，无沙箱限制：网络 / 文件 / shell 全通。只写你信任的代码。")

        Spacer(Modifier.height(10.dp))
        SettingsPrimaryButton(if (busy) "保存中…" else "保存到脚本匣") {
            if (busy) return@SettingsPrimaryButton
            busy = true
            scope.launch {
                val msg = withContext(Dispatchers.IO) {
                    runCatching {
                        val r = SeltranBoxRuntime.write(
                            ctx,
                            JSONObject().put("id", id.trim())
                                .put("name", name.trim())
                                .put("code", code),
                        )
                        if (r.optBoolean("ok")) "已保存到 " + r.optString("dir") else "保存失败"
                    }.getOrElse { "保存失败：" + (it.message ?: it.javaClass.simpleName) }
                }
                busy = false
                onDone(msg)
            }
        }
        Spacer(Modifier.height(28.dp))
    }
}

/* ============================ 小件 ============================ */

@Composable
private fun LabeledField(label: String, value: String, hint: String?, onChange: (String) -> Unit) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp)) {
        Text(label, fontSize = 11.sp, color = Ink3)
        BasicTextField(
            value = value,
            onValueChange = onChange,
            singleLine = true,
            textStyle = TextStyle(fontSize = 14.sp, color = Ink),
            cursorBrush = androidx.compose.ui.graphics.SolidColor(Accent),
            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
        )
        if (!hint.isNullOrBlank()) {
            Text(hint, fontSize = 10.sp, color = Ink4, modifier = Modifier.padding(top = 2.dp))
        }
    }
}

@Composable
private fun SmallChip(text: String) {
    Box(
        Modifier.height(22.dp)
            .composerLens()
            .padding(horizontal = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, fontSize = 10.sp, color = Ink3, maxLines = 1)
    }
}

/** 等宽结果块：运行日志 / 源码。深一档的凹槽面，可横向滚动看长行。 */
@Composable
private fun ConsoleBlock(
    text: String,
    tone: Color,
    modifier: Modifier = Modifier,
    maxHeight: androidx.compose.ui.unit.Dp = 240.dp,
) {
    Box(
        modifier
            .clip(RoundedCornerShape(Radius.card))
            .frost(GlassLevel.Sunken, Radius.card)
            .border(0.5.dp, Line2, RoundedCornerShape(Radius.card))
            .heightIn(max = maxHeight)
            .verticalScroll(rememberScrollState()),
    ) {
        Text(
            text,
            fontSize = 11.sp, lineHeight = 16.sp,
            fontFamily = FontFamily.Monospace, color = tone,
            modifier = Modifier.padding(12.dp),
        )
    }
}

private fun fmtBytes(b: Long): String = when {
    b >= 1024 * 1024 -> "%.1f MB".format(b / 1048576.0)
    b >= 1024 -> "%.1f KB".format(b / 1024.0)
    else -> "$b B"
}
