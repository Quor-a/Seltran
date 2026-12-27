package com.seltran.ui.screens

import com.seltran.ui.components.pressableOn
import com.seltran.ui.components.pressable
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.data.LinuxBridge
import com.seltran.ui.theme.FontCJK
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.ambientLightField
import com.seltran.ui.theme.glassSheen

/**
 * 终端视觉（v1.9.21 重设计，参考真实终端模拟器形态）：
 * 全屏平铺、无卡片/无圆角浮块/无彩色胶囊——只有背景、文字、发丝分隔线。
 * 一切元素等宽字体；唯一的强调色是陶土橙（提示符与路径）。
 * 无障碍：所有可点区域 ≥48dp、带 contentDescription、文字随系统 fontScale。
 */
private object TermTheme {
    val Bg = Color(0xFFEFEFEF)            // 输出区：与 Paper 同值
    val BgAlt = Color(0xFFE4E6E9)         // 功能行/输入行：下沉一档
    val Line = Color(0x1F000000)          // 发丝分隔线（深墨 12%）
    val Fg = Color(0xFF17191C)            // 输出主文字
    val FgDim = Color(0xFF71767E)         // 次文字
    val Prompt = Color(0xFF17191C)        // 提示符：深墨（不再用陶土橙）
    val Ok = Color(0xFF1F7A4D)
    val Err = Color(0xFFB0332A)
    val KeyFg = Color(0xFF3C3F45)
    // ANSI 8+8 色（浅底版：压暗去饱和，保证 12sp 等宽字仍可读）
    val Ansi = listOf(
        Color(0xFF3A3E45), Color(0xFFA62D24), Color(0xFF1F7A4D), Color(0xFF7A5C00),
        Color(0xFF2B5A94), Color(0xFF8B3A6E), Color(0xFF1C6A6A), Color(0xFF5F646B),
    )
    val AnsiBright = listOf(
        Color(0xFF17191C), Color(0xFFC0392B), Color(0xFF227A4A), Color(0xFF8A6A12),
        Color(0xFF34689F), Color(0xFF9B4A7A), Color(0xFF20757A), Color(0xFF45484E),
    )
}

private val Mono = FontFamily.Monospace

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun TerminalScreen(onBack: () -> Unit) {
    var input by remember { mutableStateOf("") }
    var history by remember { mutableStateOf(listOf<String>()) }
    var histIdx by remember { mutableStateOf(-1) }
    var draft by remember { mutableStateOf("") }
    var compCandidates by remember { mutableStateOf(listOf<String>()) }
    var error by remember { mutableStateOf<String?>(null) }
    var follow by remember { mutableStateOf(true) }
    var clearAt by remember { mutableStateOf(0) }
    var showStorage by remember { mutableStateOf(false) }
    var showHelp by remember { mutableStateOf(false) }
    // 多会话：会话列表来自持久对象（导航不丢），archived 是当前会话切走时存档的输出前缀
    var sessions by remember { mutableStateOf(com.seltran.data.TermSessions.list.toList()) }
    var activeId by remember { mutableStateOf(com.seltran.data.TermSessions.activeId) }
    var archived by remember { mutableStateOf("") }
    val outScroll = rememberScrollState()
    val scope = rememberCoroutineScope()

    // ensure 有解压 rootfs(最长 600s)+forkpty，阻塞 → IO 线程。
    LaunchedEffect(Unit) {
        val r = withContext(Dispatchers.IO) {
            runCatching { LinuxBridge.ensure() }.getOrElse {
                error = "会话启动失败：${it.javaClass.simpleName} ${it.message}"
                return@withContext -10L
            }
        }
        if (r <= 0) error = LinuxBridge.lastError.ifBlank { "会话启动失败（$r）" }
    }
    // 150ms 轮询读 PTY，切 IO。
    LaunchedEffect(Unit) {
        while (true) {
            delay(150)
            withContext(Dispatchers.IO) {
                runCatching { LinuxBridge.poll() }.onFailure { error = it.message }
            }
        }
    }
    val st by LinuxBridge.stateFlow.collectAsState()
    LaunchedEffect(outScroll) {
        var prev = 0
        snapshotFlow { outScroll.value }.collect { v ->
            if (v < prev) follow = false
            if (v >= outScroll.maxValue) follow = true
            prev = v
        }
    }
    LaunchedEffect(st.output.length, follow) {
        // scrollTo（非 animate）：动画会连续重组抢主线程。
        if (follow) outScroll.scrollTo(outScroll.maxValue)
    }

    fun send(cmd: String) {
        if (cmd.isBlank()) return
        history = (history + cmd).takeLast(200)
        // 同步到会话对象（切会话后 ↑↓ 历史各自独立）
        val curHistory = history
        val activeSession = com.seltran.data.TermSessions.active()
        activeSession.history.clear()
        activeSession.history.addAll(curHistory)
        histIdx = -1
        compCandidates = emptyList()
        scope.launch(Dispatchers.IO) {
            val r = LinuxBridge.run(cmd)
            error = if (r < 0) {
                when {
                    r == -3L -> "会话忙：上一条命令还在运行（等退出或点「重建」）"
                    else -> LinuxBridge.lastError.ifBlank { "启动失败（$r）" }
                }
            } else null
        }
    }

    /** 切走前把当前会话的输出/历史/草稿存档。 */
    fun archiveActive() {
        val cur = com.seltran.data.TermSessions.active()
        cur.draft = input
        cur.history.clear(); cur.history.addAll(history)
        val latest = LinuxBridge.current().output
        val visible = latest.drop(clearAt.coerceAtMost(latest.length))
        if (visible.isNotEmpty()) cur.output = (cur.output + visible).takeLast(120_000)
    }

    /** 载入目标会话的存档与历史，并重建干净 PTY。 */
    fun activateSession() {
        val s = com.seltran.data.TermSessions.active()
        activeId = s.id
        archived = s.output
        history = s.history.toList()
        input = s.draft
        histIdx = -1
        clearAt = 0
        compCandidates = emptyList()
        follow = true
        scope.launch(Dispatchers.IO) { LinuxBridge.restart() }
    }

    fun switchSession(id: Long) {
        if (id == activeId) return
        archiveActive()
        if (!com.seltran.data.TermSessions.switchTo(id)) return
        sessions = com.seltran.data.TermSessions.list.toList()
        activateSession()
    }

    fun createSession() {
        archiveActive()
        com.seltran.data.TermSessions.create()
        sessions = com.seltran.data.TermSessions.list.toList()
        activateSession()
    }

    fun closeSession(id: Long) {
        if (com.seltran.data.TermSessions.list.size <= 1) return
        if (id == activeId) archiveActive()
        com.seltran.data.TermSessions.close(id)
        sessions = com.seltran.data.TermSessions.list.toList()
        if (id == activeId) activateSession()
    }

    /** Tab 补全：命令名（busybox/bash 内建 + 历史首词）+ 常见目录路径。 */
    fun tabComplete() {
        val lastSpace = input.trimEnd().lastIndexOf(' ')
        val prefixStart = if (lastSpace < 0) 0 else lastSpace + 1
        val prefix = input.substring(prefixStart)
        val head = input.substring(0, prefixStart).trim()
        val pool: List<String> = if (head.isEmpty()) {
            (TERM_COMMANDS + history.mapNotNull { it.trim().split(Regex("\\s+")).firstOrNull() }).distinct()
        } else if (prefix.startsWith("/") || prefix.startsWith("./") || prefix.startsWith("~/")) {
            TERM_PATHS
        } else {
            emptyList()
        }
        val hits = pool.filter { it.startsWith(prefix) && it != prefix }.distinct().sorted()
        if (hits.isEmpty()) { compCandidates = emptyList(); return }
        if (hits.size == 1) {
            input = input.substring(0, prefixStart) + hits[0] + (if (head.isEmpty()) " " else "")
            compCandidates = emptyList()
            return
        }
        var common = hits[0]
        for (h in hits) while (!h.startsWith(common)) common = common.dropLast(1)
        if (common.length > prefix.length) input = input.substring(0, prefixStart) + common
        compCandidates = hits
    }
    fun histPrev() {
        if (history.isEmpty()) return
        if (histIdx == -1) draft = input
        histIdx = if (histIdx == -1) history.size - 1 else (histIdx - 1).coerceAtLeast(0)
        input = history.getOrNull(histIdx) ?: input
        compCandidates = emptyList()
    }
    fun histNext() {
        if (histIdx == -1) return
        histIdx++
        if (histIdx >= history.size) { histIdx = -1; input = draft }
        else input = history.getOrNull(histIdx) ?: ""
        compCandidates = emptyList()
    }

    Column(
        Modifier
            .fillMaxSize()
            .background(TermTheme.Bg)
            .ambientLightField()
            .glassSheen()
            // 🔴 用 safeDrawing 一次吃掉「状态栏 + 导航栏 + 输入法」三边，逐边取最大值。
            //    原来是 statusBarsPadding() + navigationBarsPadding() 两条拼着写：
            //    屏是 edge-to-edge 的（MainActivity setDecorFitsSystemWindows(false)），
            //    窗口不会为输入法缩小，所以键盘一起来就把下面这行命令输入框整个盖住。
            //    再叠一个 imePadding() 也不行：那会和 navigationBarsPadding 相加，
            //    键盘上方多出一条按钮栏高度的空白。
            .windowInsetsPadding(WindowInsets.safeDrawing)
    ) {
        // ---------- 标题行：真实终端标签页形态 ----------
        Row(
            Modifier
                .fillMaxWidth()
                .height(48.dp)
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "‹", color = TermTheme.FgDim, fontSize = 20.sp, fontFamily = Mono,
                modifier = Modifier
                    .size(48.dp)
                    .pressableOn { onBack() }
                    .wrapContentHeight(Alignment.CenterVertically)
                    .semantics { contentDescription = "返回上一页" }
            )
            Column(Modifier.weight(1f).padding(start = 2.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("seltran", color = TermTheme.Fg, fontSize = 13.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold)
                    Text("@localhost", color = TermTheme.FgDim, fontSize = 13.sp, fontFamily = Mono)
                    Text(" ~", color = TermTheme.Prompt, fontSize = 13.sp, fontFamily = Mono)
                }
                Text(
                    com.seltran.BuildConfig.BUILD_STAMP,
                    color = TermTheme.FgDim, fontSize = 9.sp, fontFamily = Mono, lineHeight = 11.sp
                )
            }
            // 状态：终端模拟器的纯文本指示灯
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.padding(end = 10.dp)
            ) {
                Box(
                    Modifier.size(8.dp).background(
                        if (st.busy) TermTheme.Ok else TermTheme.Prompt,
                        androidx.compose.foundation.shape.CircleShape
                    )
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    if (st.busy) "RUN" else "RDY",
                    color = if (st.busy) TermTheme.Ok else TermTheme.FgDim,
                    fontSize = 11.sp, fontFamily = Mono, letterSpacing = 1.sp
                )
            }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(TermTheme.Line))

        // ---------- 会话标签条（多会话，各存输出/历史/草稿） ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 2.dp)
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            sessions.forEach { s ->
                val active = s.id == activeId
                Row(
                    Modifier
                        .frost(if (active) GlassLevel.Raised else GlassLevel.Standard, 8.dp)
                        .pressableOn(enabled = !st.busy) { switchSession(s.id) }
                        .padding(horizontal = 8.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("会话 ${s.label}", fontSize = 10.5.sp, fontFamily = FontCJK,
                        color = if (active) TermTheme.Fg else TermTheme.FgDim,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal)
                    if (sessions.size > 1) {
                        Spacer(Modifier.width(4.dp))
                        Text("×", fontSize = 11.sp, fontFamily = Mono, color = TermTheme.Err,
                            modifier = Modifier.pressableOn(enabled = !st.busy, onClick = { closeSession(s.id) }))
                    }
                }
                Spacer(Modifier.width(4.dp))
            }
            Text("+ 新会话", fontSize = 10.5.sp, fontFamily = FontCJK, color = TermTheme.Ok,
                modifier = Modifier.pressableOn(enabled = !st.busy, onClick = { createSession() })
                    .padding(horizontal = 8.dp, vertical = 5.dp))
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(TermTheme.Line))

        // ---------- 输出：全屏平铺文本，无容器 ----------
        Box(Modifier.weight(1f).fillMaxWidth()) {
            val from = clearAt.coerceAtMost(st.output.length)
            val live = st.output.drop(from)
            val window = (archived + live).let { if (it.length > 12_000) it.takeLast(12_000) else it }
            val rendered = remember(window) { renderAnsi(window) }
            Text(
                rendered.ifBlank { motd() },
                fontSize = 12.sp,
                lineHeight = 17.sp,
                color = TermTheme.Fg,
                fontFamily = Mono,
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(outScroll)
                    .padding(horizontal = 10.dp, vertical = 10.dp)
                    .semantics { contentDescription = "终端输出区" }
            )
            if (!follow) {
                Text(
                    "⤓ 最新",
                    color = com.seltran.ui.theme.AccentInk,
                    fontSize = 12.sp,
                    fontFamily = Mono,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(bottom = 10.dp)
                        .frost(GlassLevel.Raised, 999.dp, base = com.seltran.ui.theme.AccentSoft, baseAlpha = 0.9f)
                        .pressableOn { follow = true }
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                        .semantics { contentDescription = "滚动到最新输出" }
                )
            }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(TermTheme.Line))

        // ---------- 错误条（平铺一行，不是浮卡） ----------
        error?.let {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 4.dp)
                    .frost(GlassLevel.Standard, 10.dp, base = TermTheme.Err, baseAlpha = 0.08f)
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("! ", color = TermTheme.Err, fontSize = 12.sp, fontFamily = Mono, fontWeight = FontWeight.Bold)
                Text(it, color = TermTheme.Err, fontSize = 11.sp, fontFamily = FontCJK)
            }
        }

        // ---------- 快捷键：终端附件条（紧凑方块，等宽字体） ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 3.dp)
                .horizontalScroll(rememberScrollState())
                .frost(GlassLevel.Standard, 12.dp)
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            TermKey("Tab", fg = TermTheme.KeyFg) { tabComplete() }
            TermKey("↵", fg = TermTheme.KeyFg) { input += "\n" }        // 换行（多行命令/脚本）
            TermKey("↑", fg = TermTheme.KeyFg) { histPrev() }
            TermKey("↓", fg = TermTheme.KeyFg) { histNext() }
            TermKey("^U", fg = TermTheme.KeyFg) { input = ""; compCandidates = emptyList() }
            TermKey("^L", fg = TermTheme.KeyFg) { clearAt = st.output.length }
            TermKey("^C", fg = TermTheme.Err) { LinuxBridge.interrupt() }
            // 特殊符号：粘贴/手写命令清单时常用的管道、重定向、引号、注释、变量、通配符
            TermKey("|", fg = TermTheme.KeyFg) { input += " | " }
            TermKey("&&", fg = TermTheme.KeyFg) { input += " && " }
            TermKey(">", fg = TermTheme.KeyFg) { input += " > " }
            TermKey(">>", fg = TermTheme.KeyFg) { input += " >> " }
            TermKey("\"", fg = TermTheme.KeyFg) { input += "\"\"" }
            TermKey("'", fg = TermTheme.KeyFg) { input += "''" }
            TermKey("#", fg = TermTheme.KeyFg) { input += " # " }
            TermKey("$", fg = TermTheme.KeyFg) { input += "$" }
            TermKey("*", fg = TermTheme.KeyFg) { input += "*" }
            TermKey("~", fg = TermTheme.KeyFg) { input += "~" }
            TermKey(";", fg = TermTheme.KeyFg) { input += " ; " }
            TermKey("\\", fg = TermTheme.KeyFg) { input += "\\" }
            TermKey("手册", fg = TermTheme.KeyFg) { showHelp = true }
            // 终端存储：共享存储 / DocumentsProvider(SAF) / 本机目录 bind / S3 对象存储 的挂载管理
            TermKey("存储", fg = TermTheme.KeyFg) { showStorage = true }
            TermKey("自检", fg = TermTheme.KeyFg) { error = LinuxBridge.diag() }
            TermKey("重建", fg = TermTheme.Err) {
                scope.launch(Dispatchers.IO) {
                    LinuxBridge.restart()
                    clearAt = 0
                }
            }
        }

        // ---------- Tab 补全候选条 ----------
        if (compCandidates.isNotEmpty()) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 2.dp)
                    .horizontalScroll(rememberScrollState())
                    .frost(GlassLevel.Raised, 10.dp)
                    .padding(horizontal = 4.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("补全 ${compCandidates.size}: ", fontSize = 10.sp, fontFamily = FontCJK, color = TermTheme.FgDim,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 8.dp))
                compCandidates.take(24).forEach { cand ->
                    Text(
                        cand, fontSize = 11.sp, fontFamily = Mono, color = TermTheme.Fg,
                        modifier = Modifier
                            .pressable(onClick = {
                                val lastSpace = input.trimEnd().lastIndexOf(' ')
                                val ps = if (lastSpace < 0) 0 else lastSpace + 1
                                input = input.substring(0, ps) + cand + " "
                                compCandidates = emptyList()
                            })
                            .padding(horizontal = 8.dp, vertical = 8.dp)
                            .semantics { contentDescription = "补全为 $cand" },
                    )
                }
            }
        }

        // ---------- 输入行：与输出同构的终端行（提示符 + 输入） ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 3.dp)
                .frost(GlassLevel.Standard, 12.dp)
                .heightIn(min = 52.dp)
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "#", color = TermTheme.Prompt, fontSize = 14.sp, fontFamily = Mono,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(start = 8.dp)
            )
            Text(
                " ", fontSize = 14.sp, fontFamily = Mono
            )
            BasicTextField(
                value = input,
                onValueChange = { input = it; compCandidates = emptyList() },
                // 多行粘贴（命令清单/引号/管道/注释）必须完整保留：singleLine=true 会截断到首个换行
                maxLines = 12,
                textStyle = TextStyle(color = TermTheme.Fg, fontFamily = Mono, fontSize = 14.sp, lineHeight = 18.sp),
                cursorBrush = SolidColor(TermTheme.Prompt),
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp, max = 220.dp)
                    .wrapContentHeight(Alignment.CenterVertically)
                    .semantics { contentDescription = "命令输入框" },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                keyboardActions = KeyboardActions(onSend = { send(input); input = "" }),
                decorationBox = { inner ->
                    Box(Modifier.wrapContentHeight(Alignment.CenterVertically)) {
                        if (input.isEmpty()) Text(
                            "type a command…", color = TermTheme.FgDim, fontSize = 13.sp, fontFamily = Mono
                        )
                        inner()
                    }
                }
            )
            Text(
                "⏎", color = TermTheme.KeyFg, fontSize = 18.sp, fontFamily = Mono,
                modifier = Modifier
                    .size(48.dp)
                    .pressableOn { send(input); input = "" }
                    .wrapContentHeight(Alignment.CenterVertically)
                    .semantics { contentDescription = "执行命令" }
            )
        }
    }

    // 终端存储面板（GlassSheet，独立窗口）：挂载变更后重建终端让 proot 重新 --bind
    if (showStorage) {
        TermStorageSheet(
            onDismiss = { showStorage = false },
            onApply = {
                scope.launch(Dispatchers.IO) {
                    LinuxBridge.restart()
                    clearAt = 0
                }
            },
        )
    }

    // CLI 速查手册：POSIX 常用命令分类 + 一键填入
    if (showHelp) {
        com.seltran.ui.theme.GlassSheet(onDismissRequest = { showHelp = false }) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("终端 CLI 速查", fontSize = 15.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold, color = TermTheme.Fg)
                    Spacer(Modifier.weight(1f))
                    Text("Alpine 3.24 · bash / ash", fontSize = 10.sp, fontFamily = FontCJK, color = TermTheme.FgDim)
                    Spacer(Modifier.width(8.dp))
                    Text("✕", fontSize = 16.sp, fontFamily = Mono, color = TermTheme.FgDim,
                        modifier = Modifier.pressableOn { showHelp = false }.padding(6.dp))
                }
                Spacer(Modifier.height(8.dp))
                Column(Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                    TERM_HELP_GROUPS.forEach { (group, rows) ->
                        Text(group, fontSize = 11.sp, fontFamily = FontCJK, fontWeight = FontWeight.SemiBold,
                            color = TermTheme.Prompt, modifier = Modifier.padding(top = 10.dp, bottom = 4.dp))
                        rows.forEach { (cmd, note) ->
                            Row(
                                Modifier.fillMaxWidth()
                                    .pressableOn { showHelp = false; input = cmd }
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(cmd, fontSize = 11.5.sp, fontFamily = Mono, color = TermTheme.Fg, modifier = Modifier.width(150.dp))
                                Text(note, fontSize = 10.5.sp, fontFamily = FontCJK, color = TermTheme.FgDim, modifier = Modifier.weight(1f))
                            }
                        }
                    }
                }
            }
        }
    }
}

/** Tab 补全候选：busybox applet + bash 内建 + 常用工具（与 TtyBridge 软链表对齐）。 */
private val TERM_COMMANDS = listOf(
    "ls", "cd", "pwd", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "ln", "chmod", "chown", "chgrp",
    "find", "grep", "egrep", "fgrep", "sed", "awk", "cut", "tr", "sort", "uniq", "wc", "head", "tail", "tee",
    "less", "more", "vi", "echo", "printf", "test", "true", "false", "yes", "env", "printenv", "export", "unset",
    "alias", "unalias", "history", "which", "type", "whereis", "whoami", "id", "uname", "hostname", "date", "cal",
    "sleep", "timeout", "time", "watch", "ps", "top", "free", "df", "du", "kill", "killall", "pgrep", "pkill",
    "jobs", "fg", "bg", "wait", "nohup", "setsid", "nice", "renice", "tar", "gzip", "gunzip", "bzip2", "bunzip2",
    "xz", "unxz", "unzip", "zip", "zcat", "curl", "wget", "nc", "ssh", "scp", "rsync", "telnet", "tftp", "ftp",
    "ping", "traceroute", "nslookup", "host", "whois", "ip", "ifconfig", "route", "netstat", "ss", "arp",
    "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum", "xxd", "hexdump", "od", "strings", "file",
    "diff", "cmp", "patch", "stat", "readlink", "realpath", "dirname", "basename", "install", "mktemp", "sync",
    "dd", "mount", "umount", "sysctl", "dmesg", "crontab", "bc", "dc", "expr", "seq", "shuf", "factor", "bc",
    "ash", "sh", "bash", "apk", "busybox", "clear", "exit", "source", ".", "selmount", "ukernel",
    "sel", "seltranshell",
).distinct()

private val TERM_PATHS = listOf(
    "/workspace/", "/sdcard/", "/seltran/", "/root/", "/tmp/", "/mnt/shared/", "/mnt/ext/", "/mnt/doc/", "/mnt/host/", "/etc/", "/usr/bin/", "/bin/",
)

private val TERM_HELP_GROUPS = listOf(
    "文件与目录" to listOf(
        "ls -la" to "列目录（含隐藏/权限）", "cd /workspace" to "切到共享工作区", "pwd" to "当前路径",
        "find . -name '*.txt'" to "按名递归查找", "cp -r a b" to "递归复制", "chmod +x x.sh" to "加执行位",
    ),
    "文本处理" to listOf(
        "grep -rn 'key' ." to "递归搜内容", "sed -i 's/a/b/g' f" to "原地替换", "awk '{print $1}'" to "按列取字段",
        "cat f | sort | uniq -c" to "统计去重", "head -20 f" to "前 20 行", "tail -f f" to "跟随末尾",
    ),
    "系统与进程" to listOf(
        "ps aux" to "进程列表", "top" to "实时负载", "free -h" to "内存", "df -h" to "磁盘",
        "env" to "环境变量", "export K=V" to "设变量", "history" to "命令历史", "jobs" to "后台作业",
    ),
    "网络与下载" to listOf(
        "curl -s URL" to "请求网页", "wget -O f URL" to "下载文件", "ping -c 3 1.1.1.1" to "连通性",
        "ip addr" to "网卡地址", "nc -l 8080" to "监听端口",
    ),
    "Seltran 专属" to listOf(
        "sel list" to "内置 Alpine CLI：列全部系统命令",
        "sel sysinfo" to "设备系统信息", "sel dumpsys battery" to "读系统服务",
        "sel exec 'pm list packages'" to "经特权通道跑 shell",
        "bash --version" to "anbash 版本", "ukernel help" to "用户态内核", "selmount" to "存储挂载帮助",
        "apk add python3" to "装 Alpine 包", "clear" to "清屏", "Tab" to "命令补全",
    ),
)

/** 空态 motd：真实登录横幅形态。 */
private fun motd(): AnnotatedString = buildAnnotatedString {
    withStyle(SpanStyle(color = TermTheme.FgDim, fontSize = 12.sp, fontFamily = Mono)) {
        append("Welcome to Seltran terminal (Alpine 3.24, aarch64)\n")
        append("Kernel-type musl · shell bash/ash · real PTY via proot\n\n")
    }
    withStyle(SpanStyle(color = TermTheme.Fg, fontSize = 12.sp, fontFamily = Mono)) {
        append("* 文档: ")
    }
    withStyle(SpanStyle(color = TermTheme.Prompt, fontSize = 12.sp, fontFamily = Mono)) {
        append("ls / · bash --version · apk --version\n")
    }
    withStyle(SpanStyle(color = TermTheme.FgDim, fontSize = 12.sp, fontFamily = Mono)) {
        append("* 内置 CLI: sel <命令>（sel list 看全部）· 首次联网自动装 bash\n")
        append("* python3 用 apk add")
    }
}

/** 快捷键方块：46-48dp 触控目标，等宽字，无圆角浮块。 */
@Composable
private fun RowScope.TermKey(label: String, fg: Color, onClick: () -> Unit) {
    Text(
        label,
        color = fg,
        fontSize = 12.sp,
        fontFamily = Mono,
        fontWeight = FontWeight.Medium,
        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        modifier = Modifier
            .size(width = 52.dp, height = 48.dp)
            .pressable(onClick)
            .wrapContentHeight(Alignment.CenterVertically)
            .semantics { contentDescription = "快捷键 $label" }
    )
}

/**
 * 输出渲染：完整 SGR（前景/背景 16 色 + 加粗/暗淡/斜体/下划线/删除线）→ AnnotatedString；
 * 其余转义序列剥除。协议噪音行（LOGIN_SUCCESSFUL/TERMINAL_READY）不进入显示层。
 */
private fun renderAnsi(out: String): AnnotatedString {
    // 先滤掉协议标记行
    val cleaned = out.replace(Regex("(?m)^(LOGIN_SUCCESSFUL|TERMINAL_READY|PREPARE_DONE)\\s*$"), "")
    return buildAnnotatedString {
        var color: Color? = null
        var bg: Color? = null
        var bold = false
        var dim = false
        var italic = false
        var underline = false
        var strike = false
        var i = 0
        val plain = StringBuilder()
        fun flush() {
            if (plain.isEmpty()) return
            withStyle(SpanStyle(
                color = when {
                    dim -> (color ?: TermTheme.Fg).copy(alpha = 0.6f)
                    else -> color ?: TermTheme.Fg
                },
                background = bg ?: Color.Transparent,
                fontWeight = if (bold) FontWeight.SemiBold else null,
                fontStyle = if (italic) androidx.compose.ui.text.font.FontStyle.Italic else null,
                textDecoration = when {
                    underline && strike -> androidx.compose.ui.text.style.TextDecoration.Underline +
                        androidx.compose.ui.text.style.TextDecoration.LineThrough
                    underline -> androidx.compose.ui.text.style.TextDecoration.Underline
                    strike -> androidx.compose.ui.text.style.TextDecoration.LineThrough
                    else -> null
                },
            )) { append(plain.toString()) }
            plain.setLength(0)
        }
        while (i < cleaned.length) {
            val c = cleaned[i]
            if (c == '\u001B') {
                flush()
                i++
                when {
                    i < cleaned.length && cleaned[i] == '[' -> {
                        i++
                        val params = StringBuilder()
                        while (i < cleaned.length && cleaned[i].code in 0x20..0x3F) { params.append(cleaned[i]); i++ }
                        val final = if (i < cleaned.length) cleaned[i] else ' '
                        if (i < cleaned.length) i++
                        if (final == 'm') {
                            val ps = params.toString().ifBlank { "0" }
                            for (seg in ps.split(';')) {
                                val code = seg.trim().toIntOrNull() ?: continue
                                when (code) {
                                    0 -> { color = null; bg = null; bold = false; dim = false; italic = false; underline = false; strike = false }
                                    1 -> bold = true
                                    2 -> dim = true
                                    3 -> italic = true
                                    4 -> underline = true
                                    9 -> strike = true
                                    22 -> { bold = false; dim = false }
                                    23 -> italic = false
                                    24 -> underline = false
                                    29 -> strike = false
                                    39 -> color = null
                                    49 -> bg = null
                                    in 30..37 -> color = TermTheme.Ansi[code - 30]
                                    in 90..97 -> color = TermTheme.AnsiBright[code - 90]
                                    in 40..47 -> bg = TermTheme.Ansi[code - 40].copy(alpha = 0.18f)
                                    in 100..107 -> bg = TermTheme.AnsiBright[code - 100].copy(alpha = 0.24f)
                                    else -> {}
                                }
                            }
                        }
                    }
                    i < cleaned.length && cleaned[i] == ']' -> {
                        i++
                        while (i < cleaned.length) {
                            if (cleaned[i] == '\u0007') { i++; break }
                            if (cleaned[i] == '\u001B' && i + 1 < cleaned.length && cleaned[i + 1] == '\\') { i += 2; break }
                            i++
                        }
                    }
                    i < cleaned.length && cleaned[i].code in 0x40..0x5F -> i++
                }
            } else {
                plain.append(c)
                i++
            }
        }
        flush()
    }
}
