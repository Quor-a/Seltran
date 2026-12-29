package com.seltran.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.net.ToolCatalog
import com.seltran.ui.components.SettingsCard
import com.seltran.ui.components.SettingsHint
import com.seltran.ui.components.SettingDivider
import com.seltran.ui.components.SettingNavRow
import com.seltran.ui.components.tapSurface
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * 工具调用管理面板（设置 › 工具调用）。
 *
 * ## 为什么要有这一页
 * 用户的问题：「我不知道它到底能用什么工具」。工具表本身是给模型看的 JSON，
 * 用户在别处只能看到一堆英文函数名（`browser` / `phone_sms` / `linux`），
 * 既不知道归哪个能力、也不知道每个工具能干什么、有什么参数。
 *
 * ## 结构与命名（用户裁定）
 * - **分组一律用能力中文名**：浏览器 / 终端与命令行 / 手机数据 / 视觉与生成 …
 *   不出现 `browser`、`linux` 这种调用名当标题；
 * - 点进去才看到该组的**每个工具 + 简介**，工具名只作为次要信息（等宽小字），
 *   简介取工具定义里的 description，参数按名 + 说明列出；
 * - 数据来自 [`ToolCatalog.defs`]，与真正下发给模型的工具表是同一份真相 ——
 *   MCP / 连接器连上就出现在这里，断开就消失，不存在"面板说有、模型调不到"。
 */
@Composable
fun ToolCatalogContent(innerBack: androidx.compose.runtime.MutableState<(() -> Boolean)?>) {
    var loading by remember { mutableStateOf(true) }
    var groups by remember { mutableStateOf<List<ToolGroupUi>>(emptyList()) }
    var total by remember { mutableStateOf(0) }
    var open by remember { mutableStateOf<String?>(null) }

    // 返回键：先退出组详情，退不动再交给设置外层栈。
    LaunchedEffect(open) {
        innerBack.value = {
            if (open != null) { open = null; true } else false
        }
    }

    val appCtx = androidx.compose.ui.platform.LocalContext.current.applicationContext
    LaunchedEffect(Unit) {
        val (g, n) = withContext(Dispatchers.IO) { loadGroups(appCtx) }
        groups = g
        total = n
        loading = false
    }

    val cur = open?.let { id -> groups.firstOrNull { it.id == id } }
    if (cur != null) {
        GroupDetail(group = cur)
        return
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        SettingsHint(
            if (loading) "正在读取工具表…"
            else "AI 当前可调用 $total 个工具，按能力分成 ${groups.size} 组。点进去看每个工具的用途与参数。"
        )
        if (groups.isNotEmpty()) {
            // 一整块磨砂玻璃里排所有组：每组一行 + 组间暗刻痕。
            // 一组一张卡会让 18 个组变成 18 张浮片，翻起来像卡片墙，不像设置列表。
            SettingsCard { GroupsInner(groups) { open = it } }
        }
        if (!loading && groups.isEmpty()) {
            SettingsHint("没有读到任何工具。若刚连过 MCP / 连接器，回上一页点一次刷新再看。")
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun GroupsInner(groups: List<ToolGroupUi>, onOpen: (String) -> Unit) {
    groups.forEachIndexed { i, g ->
        if (i > 0) SettingDivider()
        SettingNavRow(
            title = g.label,
            subtitle = g.subtitle,
            value = "${g.tools.size} 个",
        ) { onOpen(g.id) }
    }
}

/** 一组的详情：逐个工具列简介，点开看完整说明与参数。 */
@Composable
private fun GroupDetail(group: ToolGroupUi) {
    var expanded by remember { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        // 不再自己画一个返回箭头：设置外壳的顶栏 ← 已经会经由 innerBack 先退出这一层，
        // 页内再放一个箭头会出现两个 ← 并排。
        Text(
            group.label,
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            color = Ink,
            modifier = Modifier.padding(top = 4.dp),
        )
        SettingsHint("${group.tools.size} 个工具 · ${group.subtitle}")
        SettingsCard {
            group.tools.forEachIndexed { i, t ->
                if (i > 0) SettingDivider()
                SettingToolRow(
                    tool = t,
                    open = expanded == t.name,
                    onClick = { expanded = if (expanded == t.name) null else t.name },
                )
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun SettingToolRow(tool: ToolItemUi, open: Boolean, onClick: () -> Unit) {
    Column(Modifier.fillMaxWidth().tapSurface(onClick, scale = 0.985f).padding(horizontal = 14.dp, vertical = 11.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    tool.title,
                    fontSize = 14.5.sp,
                    color = Ink,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                if (tool.summary.isNotBlank()) {
                    Text(
                        tool.summary,
                        fontSize = 11.sp,
                        color = Ink3,
                        modifier = Modifier.padding(top = 2.dp),
                        maxLines = if (open) 12 else 2,
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            Text(
                tool.name,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                color = Ink4,
            )
        }
        if (open) {
            if (tool.full.isNotBlank() && tool.full != tool.summary) {
                SelectionContainer {
                    Text(
                        tool.full,
                        fontSize = 11.5.sp,
                        color = Ink2,
                        lineHeight = 16.sp,
                        modifier = Modifier.padding(top = 8.dp),
                    )
                }
            }
            if (tool.params.isNotEmpty()) {
                Text(
                    "参数",
                    fontSize = 11.sp,
                    color = Ink3,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.padding(top = 10.dp, bottom = 2.dp),
                )
                tool.params.forEach { (k, d) ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                        Box(
                            Modifier
                                .clip(CircleShape)
                                .background(Ink4.copy(alpha = 0.10f))
                                .padding(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            Text(k, fontSize = 10.sp, fontFamily = FontFamily.Monospace, color = Ink2)
                        }
                        Spacer(Modifier.width(6.dp))
                        Text(d, fontSize = 11.sp, color = Ink3, modifier = Modifier.weight(1f), lineHeight = 15.sp)
                    }
                }
            } else if (tool.params.isEmpty()) {
                Text("不需要参数", fontSize = 11.sp, color = Ink4, modifier = Modifier.padding(top = 8.dp))
            }
        }
    }
}

/* ───────────────────────── 数据 ───────────────────────── */

private data class ToolItemUi(
    val name: String,
    val title: String,
    val summary: String,
    val full: String,
    val params: List<Pair<String, String>>,
)

private data class ToolGroupUi(
    val id: String,
    val label: String,
    val subtitle: String,
    val tools: List<ToolItemUi>,
)

/** 组的固定展示顺序：先日常能力，再调试，最后外部接入。 */
private val GROUP_ORDER = listOf(
    "浏览器", "终端与命令行", "手机数据", "看屏与截图", "虚拟屏", "文件与工作区",
    "视觉与生成", "模型能力", "语音", "提醒", "主动能力", "自动化", "脚本匣", "工具包",
    "技能", "用户与记忆", "基础能力", "插件", "外部连接",
)

/**
 * 工具 → 能力分组的唯一口径。
 *
 * 只认 `source`（注册来源）+ 少量名字，**不按名字猜语义**：MCP / 连接器的工具名
 * 千奇百怪，按名字归类必然归错。新增工具时只要 source 对，这里自动进对组。
 *
 * 判断顺序是有讲究的：先按 source 分（来源是硬事实），再按名字修正个别工具 ——
 * 比如 `screenshot` 属于内置来源却该进「看屏与截图」，`notify` 属于手机来源却该进
 * 「提醒」。名字判断必须放在 source 判断**之后、media 之前**，否则媒体组会把
 * 看屏这类工具全吞进去。
 */
private fun groupLabelOf(name: String, source: String): String = when {
    source == "browser" -> "浏览器"
    source == "scriptbox" -> "脚本匣"
    source == "kaleido" -> "工具包"
    source == "auto" -> "自动化"
    source == "voice" -> "语音"
    source == "plugin" -> "插件"
    // ── 名字修正（source 已知，但归属更贴切的能力组）──
    name == "linux" || name == "seltranshell" || name == "adb_shell" || name == "root_shell" -> "终端与命令行"
    name.startsWith("virtual_screen") -> "虚拟屏"
    name == "screenshot" || name == "vision" ||
        name == "enable_screen_capture" || name == "screen_capture_status" -> "看屏与截图"
    name == "seltran_video_stream" -> "Seltran视频流看屏"
    name == "my_models" || name == "model_call" -> "模型能力"
    name == "workspace" -> "文件与工作区"
    name == "user_profile" || name == "memory" -> "用户与记忆"
    name == "notify" -> "提醒"
    name == "hooks" || name == "background_task" -> "主动能力"
    name == "skill" || name.startsWith("skill_") -> "技能"
    // ── 剩下的按来源归组 ──
    source == "media" -> "视觉与生成"
    source.startsWith("mcp_") || source.startsWith("conn_") -> "外部连接"
    name.startsWith("phone_") -> "手机数据"
    else -> "基础能力"
}

/** 组标题下的一句话说明（告诉用户「这组是干什么的 / 要不要额外开」）。 */
private fun groupSubtitle(label: String): String = when (label) {
    "浏览器" -> "内置浏览器：页面操作、证书、抓包、控制台、网页截图"
    "终端与命令行" -> "Linux 环境、特权 Shell（含 SeltranShell 124 条：bootchain / selinux / ukernel / ubuntu / secpatch 等真机执行）、连别的设备的 ADB"
    "手机数据" -> "通讯录、短信、通话、日历、相册、定位、应用"
    "看屏与截图" -> "看主屏、截图、让 AI 看图回答"
    "虚拟屏" -> "在独立后台上操作真实应用"
    "文件与工作区" -> "读写设备上的文件与工作区"
    "视觉与生成" -> "看图、生图、生成视频、写文档"
    "模型能力" -> "盘点自己已配的全部模型、用自定义端点与参数调任意模型"
    "语音" -> "朗读与音色"
    "提醒" -> "系统提醒、锁屏全屏提醒"
    "主动能力" -> "事件钩子、后台长任务"
    "自动化" -> "定时任务与工作流"
    "脚本匣" -> "自写脚本包 .sbox 的打包与运行"
    "工具包" -> "装上来的工具包运行器"
    "技能" -> "导入的技能与方法论"
    "用户与记忆" -> "记住用户说过的事、读写资料"
    "基础能力" -> "时间、计算、搜索、提问等常驻能力"
    "插件" -> "你自己装的 Seltran 插件 APK 暴露的工具"
    "外部连接" -> "MCP 服务器与连接器，连上才出现"
    else -> ""
}

/**
 * 从工具定义里取简介：description 首段当标题摘要，全文展开时再看。
 *
 * 必须传 ctx：MCP 服务器 / 连接器 / 插件 APK 的工具只有带 Context 才拉得出来
 * （要读存储、走 ContentProvider）。传 null 会得到一个"只有内置工具"的残缺面板 ——
 * 用户连上的连接器在这里看不到，就会以为又没连上。
 */
private fun loadGroups(ctx: android.content.Context): Pair<List<ToolGroupUi>, Int> {
    val defs = runCatching { ToolCatalog.defs(ctx) }.getOrDefault(emptyList())
    if (defs.isEmpty()) return emptyList<ToolGroupUi>() to 0
    val byLabel = LinkedHashMap<String, MutableList<ToolItemUi>>()
    for (d in defs) {
        val fn = runCatching { JSONObject(d.json.toString()).optJSONObject("function") }.getOrNull()
        val desc = fn?.optString("description").orEmpty().trim()
        val label = groupLabelOf(d.name, d.source)
        val summary = firstSentence(desc)
        val params = runCatching {
            val props = fn?.optJSONObject("parameters")?.optJSONObject("properties") ?: return@runCatching emptyList()
            props.keys().asSequence().take(24).map { k ->
                k to props.optJSONObject(k)?.optString("description").orEmpty().ifBlank { "（无说明）" }
            }.toList()
        }.getOrDefault(emptyList())
        val titleText = summary.ifBlank { d.name }.take(60)
        byLabel.getOrPut(label) { mutableListOf() } += ToolItemUi(
            name = d.name,
            title = titleText,
            summary = if (desc.length > summary.length) desc.substring(summary.length).trim() else "",
            full = desc,
            params = params,
        )
    }
    val groups = byLabel.entries
        .sortedBy { (label, _) -> GROUP_ORDER.indexOf(label).let { if (it < 0) GROUP_ORDER.size else it } }
        .map { (label, tools) ->
            ToolGroupUi(
                id = label,
                label = label,
                subtitle = if (label == "外部连接") externalDetail(ctx, groupSubtitle(label)) else groupSubtitle(label),
                tools = tools.sortedBy { it.name },
            )
        }
    return groups to defs.size
}

/** 外部连接组额外列出「谁连上了、暴露几个工具」——只说一句"MCP 与连接器"等于什么都没说。 */
private fun externalDetail(ctx: android.content.Context, base: String): String {
    val sources = runCatching { ToolCatalog.sources(ctx) }.getOrDefault(emptyList())
        .filter { it.id.startsWith("mcp_") || it.id.startsWith("conn_") }
    if (sources.isEmpty()) return "$base（当前没有已连接的 MCP 服务器或连接器）"
    return base + "：" + sources.take(8).joinToString("；") { s ->
        "${s.name} ${s.count} 个" + if (s.ready) "" else "（不可用）"
    }
}

/** 取描述的第一句（中文句号 / 英文句号 / 换行都断）。 */
private fun firstSentence(s: String): String {
    if (s.isBlank()) return ""
    var cut = s.length
    for ((i, c) in s.withIndex()) {
        if (c == '。' || c == '\n') { cut = i + 1; break }
    }
    val head = s.substring(0, cut).trim()
    return if (head.length > 80) head.take(80) else head
}
