package com.seltran.ui.screens

import com.seltran.ui.components.pressableOn
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.shell.kit.SeltranShellEngine
import com.seltran.ui.theme.FontCJK
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.ambientLightField
import com.seltran.ui.theme.glassSheen

/**
 * SeltranShell —— App 进程内的系统 shell 界面。
 *
 * 与「终端」页的区别必须让用户一眼看出来：
 *  - 终端 = 内置 Linux（proot/Alpine），管的是文件和脚本；
 *  - 这一页 = 直接调 Android Binder/AIDL，管的是系统本身（属性、设置、服务、权限、输入）。
 *
 * 所以这里不做 ANSI 渲染、也不做 PTY：每条命令是「一次请求 → 一段结构化输出」，
 * 按条目累积显示。视觉上沿用终端的等宽平铺语言（同一套色阶），但结构上更接近
 * 「命令历史」而不是「字符流」。
 */
private object ShTheme {
    val Bg = Color(0xFFEFEFEF)
    val Bar = Color(0xFFE4E6E9)
    val Line = Color(0x1F000000)
    val Fg = Color(0xFF17191C)
    val Dim = Color(0xFF71767E)
    val Ok = Color(0xFF1F7A4D)
    val Err = Color(0xFFB0332A)
    val KeyFg = Color(0xFF3C3F45)
}

private val Mono = FontFamily.Monospace

/** 一条执行记录。 */
private data class ShEntry(val cmd: String, val out: String, val ok: Boolean)

/** 一个会话标签（保存输出记录与输入草稿，切换时无损）。 */
private data class ShSession(val label: String, val entries: List<ShEntry>, val draft: String)

/** 首屏速查：覆盖面最大、最不容易踩权限坑的几条。 */
private val QUICK = listOf(
    "sysinfo",
    "service list",
    "settings list global",
    "ps",
    "mem",
    "battery",
    "display",
    "binder ifaces",
    "perm faces",
    "exec id",
    "priv",
    "help",
)

@Composable
fun SeltranShellScreen(onBack: () -> Unit) {
    var input by remember { mutableStateOf("") }
    var entries by remember { mutableStateOf(listOf<ShEntry>()) }
    // 多会话标签：当前活跃会话的 entries/input 由上面两个 state 持有；
    // 切换前把当前写入 sessions[active]，再恢复目标会话，其余代码零改动。
    var sessions by remember { mutableStateOf(listOf(ShSession("1", emptyList(), ""))) }
    var activeSession by remember { mutableStateOf(0) }
    // 融合模式（默认）：内置命令走系统接口引擎、其余走 ADB shell；
    // 强制 ADB shell 模式：整行一律交给真 sh（shell 2000 / root）执行。
    var forceAdbShell by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    /** 当前命令已跑了几秒。慢命令（dumpsys activity 等）要给用户一个进度感。 */
    var elapsedSec by remember { mutableStateOf(0) }
    var cmdCount by remember { mutableStateOf(0) }
    var initErr by remember { mutableStateOf<String?>(null) }
    // 环境状态条：把「现在是什么环境、是不是 root、各子系统就绪没」一眼摆出来，
    // 不让用户靠猜 RDY 或翻一堆命令去拼。全部是真实探测，不是写死文案。
    val ctx = LocalContext.current
    // null = 探测中；否则是当前真机身份：ROOT(uid0) / SHELL(2000) / APP(仅应用 uid)
    var envIdentity by remember { mutableStateOf<String?>(null) }
    var ubuntuReady by remember { mutableStateOf(false) }   // Ubuntu 24.04 最小用户态已解包
    var ukernelReady by remember { mutableStateOf(false) }  // libukernel.so 在不在
    var alpineReady by remember { mutableStateOf(false) }   // 终端 Alpine rootfs 已就位
    // 提权通道状态：这一页必须让用户一眼看到"现在是以什么身份在跑"。
    // null = 还在探测；否则是五条通道各自的结果。
    var channels by remember { mutableStateOf<List<com.seltran.shell.ShellPrivilege.Channel>?>(null) }
    var granting by remember { mutableStateOf(false) }
    var grantMsg by remember { mutableStateOf<String?>(null) }
    // Shizuku 是最常用的那条通道（装了就能用，不用配对）。这里单独取一次「在跑 / 已授权」，
    // 是为了在没有通道时能**就地**发起授权 —— 否则用户要退出这一页、进设置、找 Shizuku 卡片，
    // 中途就放弃了，最后以为是 shell 坏了。
    var shizukuState by remember { mutableStateOf(0) }   // 0=未知 1=未运行 2=已运行未授权 3=已授权
    // 完整 CLI 交互：↑↓ 历史、Tab 补全候选、命令手册浏览
    var history by remember { mutableStateOf(listOf<String>()) }
    var histIdx by remember { mutableStateOf(-1) }
    var draft by remember { mutableStateOf("") }          // 翻历史前的当前输入，↓ 到底后恢复
    var completion by remember { mutableStateOf<com.seltran.shell.kit.SeltranShellEngine.Completion?>(null) }
    var manualOpen by remember { mutableStateOf(false) }
    val scroll = rememberScrollState()
    val scope = rememberCoroutineScope()

    // 引擎初始化要反射 framework 类、读 prefs → 必须下后台线程
    LaunchedEffect(Unit) {
        val n = withContext(Dispatchers.IO) {
            SeltranShellEngine.commandList()
        }
        cmdCount = n.size
        history = withContext(Dispatchers.IO) { SeltranShellEngine.history() }
        initErr = SeltranShellEngine.lastInitError
        channels = withContext(Dispatchers.IO) { SeltranShellEngine.privilegeChannels() }
        shizukuState = withContext(Dispatchers.IO) {
            when {
                !com.seltran.net.ShizukuBridge.available() -> 1
                !com.seltran.net.ShizukuBridge.granted() -> 2
                else -> 3
            }
        }
        val ch = channels
        envIdentity = when {
            ch == null -> "探测中"
            ch.any { it.ready && it.short == "Root" } -> "ROOT"
            ch.any { it.ready } -> "SHELL 2000"
            else -> "APP uid"
        }
        ubuntuReady = withContext(Dispatchers.IO) {
            runCatching { com.seltran.data.UbuntuUserspace.ready(ctx) }.getOrDefault(false)
        }
        ukernelReady = withContext(Dispatchers.IO) {
            runCatching { com.seltran.data.UkernelRunner.available(ctx) }.getOrDefault(false)
        }
        alpineReady = withContext(Dispatchers.IO) {
            runCatching { java.io.File(ctx.filesDir, "alpine-minirootfs-3.24.0-aarch64.tar.gz").isFile }
                .getOrDefault(false)
        }
    }
    LaunchedEffect(entries.size) {
        // scrollTo 而非 animate：动画会连续重组抢主线程（终端页踩过这个坑）
        scroll.scrollTo(scroll.maxValue)
    }
    // 执行计时：busy 期间每秒 +1，结束即归零。
    // 只用于显示，不参与任何判定 —— 真正的超时在引擎层。
    LaunchedEffect(busy) {
        if (!busy) {
            elapsedSec = 0
            return@LaunchedEffect
        }
        while (true) {
            kotlinx.coroutines.delay(1000)
            elapsedSec++
        }
    }

    fun refreshChannels() {
        scope.launch {
            channels = withContext(Dispatchers.IO) { SeltranShellEngine.privilegeChannels() }
            shizukuState = withContext(Dispatchers.IO) {
                when {
                    !com.seltran.net.ShizukuBridge.available() -> 1
                    !com.seltran.net.ShizukuBridge.granted() -> 2
                    else -> 3
                }
            }
            val ch = channels
            envIdentity = when {
                ch == null -> "探测中"
                ch.any { it.ready && it.short == "Root" } -> "ROOT"
                ch.any { it.ready } -> "SHELL 2000"
                else -> "APP uid"
            }
            ubuntuReady = withContext(Dispatchers.IO) {
                runCatching { com.seltran.data.UbuntuUserspace.ready(ctx) }.getOrDefault(false)
            }
            ukernelReady = withContext(Dispatchers.IO) {
                runCatching { com.seltran.data.UkernelRunner.available(ctx) }.getOrDefault(false)
            }
            alpineReady = withContext(Dispatchers.IO) {
                runCatching { java.io.File(ctx.filesDir, "alpine-minirootfs-3.24.0-aarch64.tar.gz").isFile }
                    .getOrDefault(false)
            }
        }
    }

    /** 就地发起 Shizuku 授权（弹 Shizuku 自己的确认框），结果回来后刷新通道。 */
    fun requestShizuku() {
        // 统一走 authorize：按真实状态分流，绝不跳应用商店。
        com.seltran.net.ShizukuBridge.authorize { st ->
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                grantMsg = when (st) {
                    com.seltran.net.ShizukuBridge.GrantState.GRANTED -> "Shizuku 已授权"
                    com.seltran.net.ShizukuBridge.GrantState.DENIED -> "Shizuku 授权被拒绝（可再点一次）"
                    com.seltran.net.ShizukuBridge.GrantState.NEED_START ->
                        "已打开 Shizuku —— 先在里面启动服务（无线调试 / root），再回来点「授权 Shizuku」"
                    com.seltran.net.ShizukuBridge.GrantState.NOT_INSTALLED ->
                        "没检测到 Shizuku 应用，请先安装"
                }
                refreshChannels()
            }
        }
    }

    fun run(cmd: String) {
        val c = cmd.trim()
        if (c.isEmpty() || busy) return
        busy = true
        if (input == cmd) input = ""
        scope.launch {
            // 🔴 busy 必须在 finally 里复位（真机故障 2026-12-05）。
            //    旧写法是「await 结果 → 写 entries → busy=false」的直线代码，
            //    只要中间任何一步抛异常（引擎抛、序列化抛、协程被取消），
            //    busy 就永远停在 true，按钮一直显示「执行中」，整页点不动，
            //    只能退出去重进。执行态的复位不能依赖成功路径。
            var result: com.seltran.shell.kit.SeltranShellEngine.RunResult? = null
            try {
                result = withContext(Dispatchers.IO) {
                    // 纯系统接口模式（非强制 ADB shell）才挡进程内长驻命令；
                    // ADB shell 分支交给真 sh，超时由通道控制。
                    if (!forceAdbShell) {
                        com.seltran.shell.kit.SeltranShellEngine.blockedReason(c, interactive = true)
                            ?.let { return@withContext com.seltran.shell.kit.SeltranShellEngine.RunResult(false, "已拒绝：$it") }
                    }
                    com.seltran.shell.kit.SeltranShellEngine.runUnified(c, forceAdbShell)
                }
            } catch (t: kotlinx.coroutines.CancellationException) {
                throw t
            } catch (t: Throwable) {
                result = com.seltran.shell.kit.SeltranShellEngine.RunResult(
                    false, "✘ 执行异常：${t.javaClass.simpleName}: ${t.message}",
                )
            } finally {
                // 只留最近 40 条：系统命令输出可能很长，全留会把内存顶爆
                result?.let { r -> entries = (entries + ShEntry(c, r.output, r.ok)).takeLast(40) }
                busy = false
                initErr = com.seltran.shell.kit.SeltranShellEngine.lastInitError
            }
        }
    }

    /** Tab 补全：单候选直接填入；多候选取最长公共前缀并显示候选条。 */
    fun tabComplete() {
        val c = SeltranShellEngine.complete(input)
        if (c.candidates.isEmpty()) { completion = null; return }
        if (c.candidates.size == 1) {
            input = SeltranShellEngine.applyCompletion(input, c, c.candidates[0])
            completion = null
            return
        }
        // 最长公共前缀
        var common = c.candidates[0]
        for (s in c.candidates) {
            while (!s.startsWith(common)) common = common.dropLast(1)
            if (common.isEmpty()) break
        }
        if (common.length > c.prefix.length) {
            input = SeltranShellEngine.applyCompletion(input, c, common)
        }
        completion = c
    }

    /** ↑↓ 历史：↑ 往旧方向，↓ 往新方向，到底恢复翻历史前的草稿。 */
    fun histPrev() {
        if (history.isEmpty()) return
        if (histIdx == -1) draft = input
        histIdx = if (histIdx == -1) history.size - 1 else (histIdx - 1).coerceAtLeast(0)
        input = history.getOrNull(histIdx) ?: input
        completion = null
    }
    fun histNext() {
        if (histIdx == -1) return
        histIdx++
        if (histIdx >= history.size) { histIdx = -1; input = draft }
        else input = history.getOrNull(histIdx) ?: ""
        completion = null
    }

    /** 执行后同步本地历史（引擎侧也会持久化，这里即时追加避免协程异步时序差）。 */
    fun runWithHistory(cmd: String) {
        val c = cmd.trim()
        if (c.isNotEmpty()) history = (history + c).takeLast(200)
        run(cmd)
        histIdx = -1
        completion = null
    }

    fun saveActive() {
        sessions = sessions.toMutableList().also {
            it[activeSession] = ShSession("${activeSession + 1}", entries, input)
        }
    }
    fun switchSession(idx: Int) {
        if (idx == activeSession || idx !in sessions.indices) return
        saveActive()
        activeSession = idx
        entries = sessions[idx].entries
        input = sessions[idx].draft
        completion = null
        histIdx = -1
    }
    fun newSession() {
        saveActive()
        val idx = sessions.size
        sessions = sessions + ShSession("${idx + 1}", emptyList(), "")
        activeSession = idx
        entries = emptyList()
        input = ""
        completion = null
        histIdx = -1
    }
    fun closeSession(idx: Int) {
        if (sessions.size <= 1) return
        val kept = sessions.toMutableList()
        if (idx == activeSession) {
            // 关当前：切到相邻会话，恢复其输出与草稿
            val nextIdx = (idx - 1).coerceAtLeast(0)
            entries = kept[nextIdx].entries
            input = kept[nextIdx].draft
            activeSession = nextIdx
        } else if (idx < activeSession) {
            activeSession--
        }
        kept.removeAt(idx)
        sessions = kept
        completion = null
        histIdx = -1
    }

    /** 一键补授宿主权限（DUMP / WRITE_SECURE_SETTINGS / READ_LOGS + 两个 appops）。 */
    fun grantHost() {
        if (granting) return
        granting = true
        grantMsg = null
        scope.launch {
            // 同 run()：补授态必须靠 finally 复位，异常路径不能把它留在「补授中…」
            try {
                val rows = withContext(Dispatchers.IO) { SeltranShellEngine.grantHostPermissions() }
                grantMsg = if (rows.isEmpty()) "没有可补授的权限（或缺 Context）"
                else {
                    val ok = rows.count { it.ok }
                    val bad = rows.filterNot { it.ok }
                    if (bad.isEmpty()) "宿主权限已补齐（$ok 项）"
                    else "补齐 $ok 项；${bad.size} 项失败：" + bad.joinToString("、") { it.name }
                }
            } catch (t: kotlinx.coroutines.CancellationException) {
                throw t
            } catch (t: Throwable) {
                grantMsg = "补授异常：${t.javaClass.simpleName}: ${t.message}"
            } finally {
                granting = false
            }
            refreshChannels()
        }
    }

    BackHandler { onBack() }

    // 🔴 这一页由 MainActivity 直接挂在路由栈上，外面**没有** Scaffold 帮忙吃 inset：
    //    之前只写了 fillMaxSize()，顶栏被状态栏压住、命令输入行被导航栏/输入法盖住。
    //    safeDrawing = 状态栏 ∪ 导航栏 ∪ 刘海 ∪ 输入法，逐边取最大值，
    //    既能露出顶栏，也能让输入行随着键盘一起抬起来（看到自己在打什么）。
    Column(Modifier.fillMaxSize().background(ShTheme.Bg).ambientLightField().glassSheen().windowInsetsPadding(WindowInsets.safeDrawing)) {

        // ---------- 顶栏 ----------
        Row(
            Modifier.fillMaxWidth().height(52.dp).padding(start = 6.dp, end = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                "‹",
                fontSize = 22.sp, color = ShTheme.Fg, fontFamily = Mono,
                modifier = Modifier
                    .pressableOn { onBack() }
                    .padding(horizontal = 10.dp, vertical = 4.dp)
                    .semantics { contentDescription = "返回" },
            )
            Column(Modifier.weight(1f)) {
                Text(
                    if (forceAdbShell) "SeltranShell · ADB shell" else "SeltranShell",
                    fontSize = 14.sp, color = ShTheme.Fg, fontFamily = Mono, fontWeight = FontWeight.SemiBold,
                )
                Text(
                    when {
                        forceAdbShell -> "纯 ADB shell 模式 · 整行走真 sh（shell 2000 / root）"
                        cmdCount > 0 -> {
                            val n = channels?.count { it.ready } ?: 0
                            "$cmdCount 条系统命令 + ADB shell · " + if (n > 0) "提权通道 $n 条" else "仅本 App 身份"
                        }
                        else -> "系统接口 shell · 无需 root / adb"
                    },
                    fontSize = 10.sp, color = ShTheme.Dim, fontFamily = FontCJK,
                )
            }
            // 融合 / 纯 ADB shell 模式切换：既能用系统接口命令，也能直接敲标准 shell 命令
            Text(
                if (forceAdbShell) "ADB" else "融合",
                fontSize = 10.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold,
                color = if (forceAdbShell) ShTheme.Ok else ShTheme.KeyFg,
                modifier = Modifier
                    .frost(GlassLevel.Standard, 8.dp)
                    .pressableOn { forceAdbShell = !forceAdbShell }
                    .padding(horizontal = 8.dp, vertical = 6.dp)
                    .semantics { contentDescription = "切换 ADB shell 模式" },
            )
            Spacer(Modifier.width(6.dp))
            Box(
                Modifier.size(8.dp).background(
                    when {
                        initErr != null -> ShTheme.Err
                        busy -> ShTheme.Ok
                        else -> ShTheme.Dim
                    },
                    CircleShape,
                ),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                when {
                    initErr != null -> "ERR"
                    // 带上已跑秒数：有些命令（dumpsys activity / diag full）本来就要
                    // 几十秒，只显示「执行中」用户分不清是慢还是死了。
                    busy -> if (elapsedSec > 0) "RUN ${elapsedSec}s" else "RUN"
                    else -> "RDY"
                },
                fontSize = 10.sp, fontFamily = Mono, letterSpacing = 1.sp,
                color = when {
                    initErr != null -> ShTheme.Err
                    busy -> ShTheme.Ok
                    else -> ShTheme.Dim
                },
            )
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(ShTheme.Line))

        // ---------- 环境状态条（身份 + 就绪，一眼看清"是不是 root"）----------
        EnvStrip(
            identity = envIdentity,
            engineReady = initErr == null && cmdCount > 0,
            cmdCount = cmdCount,
            ubuntuReady = ubuntuReady,
            ukernelReady = ukernelReady,
            alpineReady = alpineReady,
            busy = busy,
            onIdentity = { run("uid0 status") },
            onEngine = { run("help") },
            onUbuntu = { run("ubuntu status") },
            onUkernel = { run("ukernel status") },
            onAlpine = { run("uid0 status") },
        )
        Box(Modifier.fillMaxWidth().height(1.dp).background(ShTheme.Line))

        // ---------- 提权通道条 ----------
        // 这一条是「SeltranShell 到底以什么身份在跑」的唯一可视答案。
        // 没有它，用户看到 `dumpsys` 报 SecurityException 只会以为功能是坏的 ——
        // 实际是缺一条通道或一项权限，而这里能直接点着修。
        PrivStrip(
            channels = channels,
            granting = granting,
            grantMsg = grantMsg,
            busy = busy,
            shizukuState = shizukuState,
            onRefresh = { refreshChannels() },
            onGrant = { grantHost() },
            onShowPriv = { run("priv") },
            onShowChannels = { run("priv status") },
            onSelfCheck = { run("priv check") },
            onRequestShizuku = { requestShizuku() },
        )
        Box(Modifier.fillMaxWidth().height(1.dp).background(ShTheme.Line))

        // ---------- 会话标签条（多会话，各存输出与草稿） ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 2.dp)
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            sessions.forEachIndexed { idx, s ->
                val active = idx == activeSession
                Row(
                    Modifier
                        .frost(if (active) GlassLevel.Raised else GlassLevel.Standard, 8.dp)
                        .pressableOn(enabled = !busy) { switchSession(idx) }
                        .padding(horizontal = 8.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("会话 ${s.label}", fontSize = 10.5.sp, fontFamily = FontCJK,
                        color = if (active) ShTheme.Fg else ShTheme.Dim,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal)
                    if (s.entries.isNotEmpty() || (active && entries.isNotEmpty())) {
                        Spacer(Modifier.width(4.dp))
                        Text("·", fontSize = 10.sp, color = ShTheme.Dim)
                    }
                    if (sessions.size > 1) {
                        Spacer(Modifier.width(4.dp))
                        Text("×", fontSize = 11.sp, fontFamily = Mono, color = ShTheme.Err,
                            modifier = Modifier.pressableOn(enabled = !busy, onClick = { closeSession(idx) }))
                    }
                }
                Spacer(Modifier.width(4.dp))
            }
            Text("+ 新会话", fontSize = 10.5.sp, fontFamily = FontCJK, color = ShTheme.Ok,
                modifier = Modifier.pressableOn(enabled = !busy, onClick = { newSession() })
                    .padding(horizontal = 8.dp, vertical = 5.dp))
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(ShTheme.Line))

        // ---------- 输出区 ----------
        Column(
            Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(scroll)
                .padding(horizontal = 10.dp, vertical = 10.dp)
                .semantics { contentDescription = "命令输出区" },
        ) {
            initErr?.let {
                Text(
                    "SeltranShell 不可用：$it\n本 ROM 可能禁止解除隐藏 API 限制。",
                    fontSize = 12.sp, color = ShTheme.Err, fontFamily = FontCJK, lineHeight = 18.sp,
                )
                Spacer(Modifier.height(8.dp))
            }
            // 🔴 2026-12-06 用户裁定「删除截图上的文字让会话干净」：
            //    首屏不再铺 motd 大段说明（几十行命令清单）。会话区从第一条命令开始就是干净的。
            //    help 命令仍可随时调出全部用法，能力说明一条都不会丢。
            entries.forEach { e ->
                Row(verticalAlignment = Alignment.Top) {
                    Text("# ", fontSize = 12.sp, color = ShTheme.Ok, fontFamily = Mono, fontWeight = FontWeight.Bold)
                    Text(e.cmd, fontSize = 12.sp, color = ShTheme.Fg, fontFamily = Mono, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    e.out,
                    fontSize = 11.5.sp,
                    lineHeight = 17.sp,
                    color = if (e.ok) ShTheme.Fg else ShTheme.Err,
                    fontFamily = Mono,
                    modifier = Modifier.padding(start = 12.dp, top = 3.dp),
                )
                Spacer(Modifier.height(12.dp))
            }
            if (busy) {
                Text("执行中…", fontSize = 11.sp, color = ShTheme.Dim, fontFamily = FontCJK)
            }
        }
        Box(Modifier.fillMaxWidth().height(1.dp).background(ShTheme.Line))

        // ---------- 速查条 ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 3.dp)
                .horizontalScroll(rememberScrollState())
                .frost(GlassLevel.Standard, 12.dp)
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            QUICK.forEach { q ->
                Text(
                    q,
                    fontSize = 11.sp, fontFamily = Mono, color = ShTheme.KeyFg,
                    modifier = Modifier
                        .pressableOn(enabled = !busy) { runWithHistory(q) }
                        .padding(horizontal = 8.dp, vertical = 12.dp)
                        .semantics { contentDescription = "运行 $q" },
                )
            }
            Text(
                "清空",
                fontSize = 11.sp, fontFamily = FontCJK, color = ShTheme.Err,
                modifier = Modifier
                    .pressableOn { entries = emptyList() }
                    .padding(horizontal = 8.dp, vertical = 12.dp),
            )
        }

        // ---------- CLI 快捷键条（Tab 补全 / 历史 / 编辑 / 管道 / 手册） ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 2.dp)
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            @Composable
            fun key(label: String, desc: String, enabled: Boolean = true, act: () -> Unit) {
                Text(
                    label, fontSize = 11.sp, fontFamily = Mono, color = if (enabled) ShTheme.KeyFg else ShTheme.Dim,
                    modifier = Modifier
                        .pressableOn(enabled = enabled, onClick = act)
                        .padding(horizontal = 8.dp, vertical = 6.dp)
                        .semantics { contentDescription = desc },
                )
            }
            key("Tab", "补全命令") { tabComplete() }
            key("↵", "换行") { input += "\n" }
            key("↑", "上一条历史") { histPrev() }
            key("↓", "下一条历史") { histNext() }
            key("^U", "清空输入", input.isNotEmpty()) { input = ""; completion = null }
            key("^L", "清屏", entries.isNotEmpty()) { entries = emptyList() }
            // 特殊符号
            key("|", "插入管道") { input += " | " }
            key("&&", "插入与") { input += " && " }
            key(";", "插入分号") { input += " ; " }
            key(">", "重定向") { input += " > " }
            key("\"", "双引号") { input += "\"\"" }
            key("'", "单引号") { input += "''" }
            key("#", "注释") { input += " # " }
            key("$", "变量") { input += "$" }
            key("*", "通配符") { input += "*" }
            key("~", "家目录") { input += "~" }
            key("手册", "浏览命令手册") { manualOpen = true }
            Spacer(Modifier.width(4.dp))
        }

        // ---------- Tab 补全候选条 ----------
        completion?.let { c ->
            if (c.candidates.isNotEmpty()) {
                Row(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 6.dp, vertical = 2.dp)
                        .horizontalScroll(rememberScrollState())
                        .frost(GlassLevel.Raised, 10.dp)
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("补全 ${c.candidates.size}: ", fontSize = 10.sp, fontFamily = FontCJK, color = ShTheme.Dim,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 8.dp))
                    c.candidates.take(24).forEach { cand ->
                        Text(
                            cand, fontSize = 11.sp, fontFamily = Mono, color = ShTheme.Fg,
                            modifier = Modifier
                                .pressableOn {
                                    input = SeltranShellEngine.applyCompletion(input, c, cand)
                                    completion = null
                                }
                                .padding(horizontal = 8.dp, vertical = 8.dp)
                                .semantics { contentDescription = "补全为 $cand" },
                        )
                    }
                }
            }
        }

        // ---------- 输入行 ----------
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 3.dp)
                .frost(GlassLevel.Standard, 12.dp)
                .heightIn(min = 52.dp)
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                "#", fontSize = 14.sp, fontFamily = Mono, fontWeight = FontWeight.Bold,
                color = ShTheme.Ok, modifier = Modifier.padding(start = 8.dp),
            )
            Box(Modifier.weight(1f).padding(horizontal = 8.dp, vertical = 10.dp)) {
                if (input.isEmpty()) {
                    Text("输入命令，Tab 补全 · ↑↓ 历史 · man 手册", fontSize = 12.sp, color = ShTheme.Dim, fontFamily = FontCJK)
                }
                BasicTextField(
                    value = input,
                    onValueChange = { input = it; completion = null },
                    textStyle = TextStyle(fontSize = 12.sp, color = ShTheme.Fg, fontFamily = Mono, lineHeight = 17.sp),
                    cursorBrush = SolidColor(ShTheme.Fg),
                    // 多行粘贴（命令清单/注释/heredoc）必须完整保留：singleLine=true 会截断到首个换行
                    maxLines = 12,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { runWithHistory(input) }),
                    modifier = Modifier.fillMaxWidth()
                        .onKeyEvent { ev ->
                            if (ev.type != KeyEventType.KeyDown) return@onKeyEvent false
                            when (ev.key) {
                                Key.Tab -> { tabComplete(); true }
                                // 多行时 ↑↓ 不抢历史，交给文本框移动光标；单行才翻历史
                                Key.DirectionUp -> { if (!input.contains('\n')) histPrev(); false }
                                Key.DirectionDown -> { if (!input.contains('\n')) histNext(); false }
                                else -> false
                            }
                        }
                        .semantics { contentDescription = "命令输入框" },
                )
            }
            Text(
                if (busy) "…" else "运行",
                fontSize = 12.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold,
                color = if (busy) ShTheme.Dim else ShTheme.Fg,
                modifier = Modifier
                    .pressableOn(enabled = !busy && input.isNotBlank()) { runWithHistory(input) }
                    .padding(horizontal = 12.dp, vertical = 12.dp)
                    .semantics { contentDescription = "执行命令" },
            )
        }
    }

    if (manualOpen) {
        CliManualSheet(
            onDismiss = { manualOpen = false },
            onPick = { cmd -> manualOpen = false; input = cmd },
            onRun = { cmd -> manualOpen = false; runWithHistory(cmd) },
        )
    }
}

/**
 * 环境状态条 —— 把「现在是什么环境、是不是 root、各子系统就绪没」一眼摆出来。
 *
 * 用户不该靠顶栏那个只有 RDY/RUN 的灯去猜身份，也不该翻一堆命令才能拼出
 * 「到底有没有 root」。这里全部是真实探测（不写死文案）：
 *  - 身份：ROOT（真机 uid0，Root 通道就绪）/ SHELL 2000（有任一提权通道）/ APP uid（仅自身）；
 *    点它跑 `uid0 status`，看 L0/L1/L2/L3 分层真值（含 proot -0、ukernel guest 的边界）。
 *  - 引擎 / Ubuntu 24.04 最小用户态 / ukernel / 终端 Alpine：亮=已就绪，暗=未就绪；
 *    点对应项跑 `ubuntu status` / `ukernel status` 看详情。
 *    徽标直接标出「哪一层的 root」：Ubuntu·UID0 = ukernel 模拟 L3 guest UID0（allow-only），
 *    Alpine·proot0 = 终端 proot -0 虚拟 root；两者都不是真机 root。
 *
 * 注意身份说的是「这条 shell 能否借通道拿到该身份」，不是「App 进程本身是 root」——
 * 进程内直调命令仍是应用 uid，通道命令才是 2000/0。详情交给 `uid0 status` / `ubuntu status` 如实分层。
 */
@Composable
private fun EnvStrip(
    identity: String?,
    engineReady: Boolean,
    cmdCount: Int,
    ubuntuReady: Boolean,
    ukernelReady: Boolean,
    alpineReady: Boolean,
    busy: Boolean,
    onIdentity: () -> Unit,
    onEngine: () -> Unit,
    onUbuntu: () -> Unit,
    onUkernel: () -> Unit,
    onAlpine: () -> Unit,
) {
    val isRoot = identity == "ROOT"
    val isShell = identity == "SHELL 2000"
    val identityColor = when (identity) {
        "ROOT" -> ShTheme.Ok
        "SHELL 2000" -> ShTheme.KeyFg
        "APP uid" -> ShTheme.Dim
        else -> ShTheme.Dim
    }
    Row(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = 3.dp)
            .frost(GlassLevel.Standard, 12.dp)
            .padding(horizontal = 8.dp, vertical = 5.dp)
            .horizontalScroll(rememberScrollState()),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("环境", fontSize = 10.sp, color = ShTheme.Dim, fontFamily = FontCJK)
        Spacer(Modifier.width(6.dp))
        // 身份徽标：是不是 root 的唯一直观答案
        Row(
            Modifier
                .pressableOn(enabled = !busy) { onIdentity() }
                .padding(horizontal = 6.dp, vertical = 3.dp)
                .semantics { contentDescription = "当前身份 $identity，点开看 uid0 分层真值" },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier.size(6.dp).background(
                    if (isRoot) ShTheme.Ok else if (isShell) ShTheme.KeyFg else ShTheme.Dim,
                    CircleShape,
                )
            )
            Spacer(Modifier.width(5.dp))
            Text(
                when (identity) {
                    "ROOT" -> "ROOT · uid0"
                    "SHELL 2000" -> "shell 2000"
                    "APP uid" -> "非 root · App uid"
                    else -> "身份探测中…"
                },
                fontSize = 10.5.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold,
                color = identityColor,
            )
        }
        Spacer(Modifier.width(4.dp))
        @Composable
        fun chip(label: String, ready: Boolean, onClick: () -> Unit, desc: String = "") {
            Text(
                (if (ready) "✔ " else "· ") + label,
                fontSize = 10.sp, fontFamily = Mono,
                color = if (ready) ShTheme.Ok else ShTheme.Dim,
                modifier = Modifier
                    .pressableOn(enabled = !busy) { onClick() }
                    .padding(horizontal = 6.dp, vertical = 4.dp)
                    .semantics { contentDescription = "$label ${if (ready) "已就绪" else "未就绪"}$desc" },
            )
        }
        chip("引擎 ${cmdCount}", engineReady, onEngine)
        chip("Ubuntu·UID0", ubuntuReady, onUbuntu, "，guest UID0 非真机 root，点开看 ubuntu status")
        chip("ukernel", ukernelReady, onUkernel)
        chip("Alpine·proot0", alpineReady, onAlpine, "，proot -0 虚拟 root 非真机 root，点开看详情")
    }
}

/**
 * 提权通道条。
 *
 * 三条信息必须同时可见，否则用户/模型都没法判断"下一步该做什么"：
 *  ① **哪些通道活着**（Shizuku / root / 无线ADB / 常驻 / USB）—— 任一条就够，不用同时开；
 *  ② **哪些宿主权限还缺**（`priv perms` 里那几项 signature|development）—— 能一键补；
 *  ③ **补授结果**（逐条成败，绝不糊成"已完成"）。
 *
 * 通道这里只画名字 + 亮/暗，不画详细原因 —— 详细原因 `priv status` 会打在输出区，
 * 一屏里塞五行解释会把命令输出挤没。
 */
@Composable
private fun PrivStrip(
    channels: List<com.seltran.shell.ShellPrivilege.Channel>?,
    granting: Boolean,
    grantMsg: String?,
    busy: Boolean,
    /** 0=未知 1=未运行 2=已运行未授权 3=已授权 */
    shizukuState: Int,
    onRefresh: () -> Unit,
    onGrant: () -> Unit,
    onShowPriv: () -> Unit,
    onShowChannels: () -> Unit,
    onSelfCheck: () -> Unit,
    onRequestShizuku: () -> Unit,
) {
    val anyReady = channels?.any { it.ready } == true
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = 3.dp)
            .frost(GlassLevel.Standard, 12.dp)
            .padding(horizontal = 8.dp, vertical = 6.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                "通道",
                fontSize = 10.sp, color = ShTheme.Dim, fontFamily = FontCJK,
            )
            Spacer(Modifier.width(6.dp))
            Row(Modifier.weight(1f).horizontalScroll(rememberScrollState())) {
                if (channels == null) {
                    Text("探测中…", fontSize = 10.sp, color = ShTheme.Dim, fontFamily = Mono)
                } else {
                    channels.forEach { c ->
                        Text(
                            (if (c.ready) "✔ " else "· ") + c.short,
                            fontSize = 10.5.sp,
                            fontFamily = Mono,
                            color = if (c.ready) ShTheme.Ok else ShTheme.Dim,
                            modifier = Modifier
                                .pressableOn(enabled = !busy) { onShowChannels() }
                                .padding(horizontal = 5.dp, vertical = 6.dp)
                                .semantics { contentDescription = c.label + "：" + c.detail },
                        )
                    }
                }
            }
            Text(
                if (anyReady) "提权就绪" else "无通道",
                fontSize = 9.5.sp, fontFamily = Mono,
                color = if (anyReady) ShTheme.Ok else ShTheme.Err,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            // Shizuku 未就绪时把入口直接摆在这里 —— 它是最省事的一条通道
            // （不需要配对、不需要数据线、不需要 root），摆得越近越可能被真的用上。
            // state 1=服务没跑（点它只会把 Shizuku 打开，不乱跳商店）2=跑着但没授权（会弹授权框）
            if (shizukuState == 1 || shizukuState == 2) {
                Text(
                    if (shizukuState == 2) "授权 Shizuku" else "打开 Shizuku",
                    fontSize = 10.5.sp, fontFamily = FontCJK, fontWeight = FontWeight.SemiBold,
                    color = ShTheme.Ok,
                    modifier = Modifier
                        .pressableOn(enabled = !busy) { onRequestShizuku() }
                        .padding(horizontal = 6.dp, vertical = 6.dp)
                        .semantics { contentDescription = "发起 Shizuku 授权" },
                )
            }
            Text(
                when {
                    granting -> "补授中…"
                    busy -> "执行中"
                    else -> "补授权限"
                },
                fontSize = 10.5.sp, fontFamily = FontCJK, fontWeight = FontWeight.SemiBold,
                color = if (granting || !anyReady) ShTheme.Dim else ShTheme.KeyFg,
                modifier = Modifier
                    .pressableOn(enabled = !granting && !busy && anyReady) { onGrant() }
                    .padding(horizontal = 6.dp, vertical = 6.dp)
                    .semantics { contentDescription = "补授宿主权限" },
            )
            Text(
                "刷新",
                fontSize = 10.5.sp, fontFamily = FontCJK, color = ShTheme.KeyFg,
                modifier = Modifier
                    .pressableOn(enabled = !busy) { onRefresh() }
                    .padding(horizontal = 6.dp, vertical = 6.dp)
                    .semantics { contentDescription = "刷新通道状态" },
            )
            Text(
                "priv",
                fontSize = 10.5.sp, fontFamily = Mono, color = ShTheme.KeyFg,
                modifier = Modifier
                    .pressableOn(enabled = !busy) { onShowPriv() }
                    .padding(horizontal = 6.dp, vertical = 6.dp)
                    .semantics { contentDescription = "查看通道与权限" },
            )
            Text(
                "自检",
                fontSize = 10.5.sp, fontFamily = FontCJK, color = ShTheme.KeyFg,
                modifier = Modifier
                    .pressableOn(enabled = !busy) { onSelfCheck() }
                    .padding(horizontal = 6.dp, vertical = 6.dp)
                    .semantics { contentDescription = "权限自检" },
            )
            Spacer(Modifier.weight(1f))
        }
        grantMsg?.let {
            Text(
                it,
                fontSize = 10.sp, fontFamily = FontCJK, lineHeight = 14.sp,
                color = if (it.contains("失败")) ShTheme.Err else ShTheme.Ok,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
            )
        }
    }
}

/** 首屏说明：直接讲清"这一页不是 Linux 终端"，否则用户会拿两套命令互相试。 */
private fun motd(): String = """
    SeltranShell —— 直接调用 Android 系统接口，不 fork 进程、不需要 root 或 adb。
    与「终端」页不同：终端管文件与脚本（Alpine），这一页管系统本身。

    先试这几条（都只需普通权限）：
      sysinfo                 整机信息汇总
      service list            服务管理器里登记的全部服务
      settings list global    全局设置表的真实键值
      binder methods power    列出 IPowerManager 全部方法
      dumpsys power           直接 dump 服务
      hidden status           隐藏 API 解除状态
      perm faces              按能力面看权限（声明/未声明 + AppOps 操作码）

    需要更高身份时（看上面「通道」条，任一条亮着就可用）：
      exec id                 以 shell(2000) 或 root(0) 身份跑真正的命令
      exec ls -l /data/local/tmp
      priv                    通道状态 / 补授权限 / 权限自检
      priv grant              补授 DUMP、WRITE_SECURE_SETTINGS、READ_LOGS…
      priv perms              宿主权限现状（含"补不了"的那几项）

    help                    全部命令
    help <命令>              某条命令的完整用法
    <命令> | grep <关键字>    支持管道
    a ; b                   支持分号串联
""".trimIndent()

/**
 * 命令手册浏览面板：按名称/说明过滤，点条目填入输入框或直接运行，
 * 展开可看完整用法（man <命令>）。命令清单来自引擎注册表，零重复维护。
 */
@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun CliManualSheet(
    onDismiss: () -> Unit,
    onPick: (String) -> Unit,
    onRun: (String) -> Unit,
) {
    var catalog by remember { mutableStateOf(listOf<Pair<String, String>>()) }
    var filter by remember { mutableStateOf("") }
    var detail by remember { mutableStateOf<Pair<String, String>?>(null) }
    LaunchedEffect(Unit) {
        catalog = withContext(Dispatchers.IO) { SeltranShellEngine.commandList() }
    }
    com.seltran.ui.theme.GlassSheet(onDismissRequest = onDismiss) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("命令手册", fontSize = 15.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold, color = ShTheme.Fg)
                Spacer(Modifier.weight(1f))
                Text("${catalog.size} 条 · 点命令看用法", fontSize = 10.sp, fontFamily = FontCJK, color = ShTheme.Dim)
                Spacer(Modifier.width(8.dp))
                Text("✕", fontSize = 16.sp, fontFamily = Mono, color = ShTheme.Dim,
                    modifier = Modifier.pressableOn(onClick = onDismiss).padding(6.dp))
            }
            Spacer(Modifier.height(8.dp))
            BasicTextField(
                value = filter,
                onValueChange = { filter = it; detail = null },
                singleLine = true,
                textStyle = TextStyle(fontSize = 12.sp, color = ShTheme.Fg, fontFamily = Mono),
                cursorBrush = SolidColor(ShTheme.Fg),
                modifier = Modifier.fillMaxWidth()
                    .frost(GlassLevel.Standard, 10.dp)
                    .padding(horizontal = 10.dp, vertical = 10.dp)
                    .semantics { contentDescription = "搜索命令" },
                decorationBox = { inner ->
                    if (filter.isEmpty()) Text("搜命令名或说明…", fontSize = 12.sp, color = ShTheme.Dim, fontFamily = FontCJK)
                    inner()
                }
            )
            Spacer(Modifier.height(8.dp))
            val shown = catalog.filter { filter.isBlank() || it.first.contains(filter, true) || it.second.contains(filter, true) }
            if (detail != null) {
                // 单条用法详情
                Text("‹ 返回列表", fontSize = 11.sp, fontFamily = FontCJK, color = ShTheme.Ok,
                    modifier = Modifier.pressableOn { detail = null }.padding(vertical = 4.dp))
                Text(detail!!.first, fontSize = 14.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold, color = ShTheme.Fg)
                Text(detail!!.second, fontSize = 11.5.sp, fontFamily = Mono, lineHeight = 17.sp, color = ShTheme.Fg,
                    modifier = Modifier.verticalScroll(rememberScrollState()).weight(1f, fill = false).padding(vertical = 6.dp))
                Row {
                    Text("填入输入框", fontSize = 11.sp, fontFamily = FontCJK, color = ShTheme.KeyFg,
                        modifier = Modifier.pressableOn { onPick(detail!!.first + " ") }.padding(8.dp))
                    Text("运行", fontSize = 11.sp, fontFamily = FontCJK, color = ShTheme.Ok,
                        modifier = Modifier.pressableOn { onRun(detail!!.first) }.padding(8.dp))
                }
            } else {
                Column(Modifier.fillMaxWidth().heightIn(max = 380.dp).verticalScroll(rememberScrollState())) {
                    shown.forEach { (name, desc) ->
                        Row(
                            Modifier.fillMaxWidth()
                                .pressableOn {
                                    detail = name to SeltranShellEngine.helpFor(name)
                                }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(name, fontSize = 12.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold,
                                color = ShTheme.Fg, modifier = Modifier.width(92.dp))
                            Text(desc, fontSize = 11.sp, fontFamily = FontCJK, color = ShTheme.Dim,
                                maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f))
                        }
                        Box(Modifier.fillMaxWidth().height(1.dp).background(ShTheme.Line))
                    }
                    if (shown.isEmpty()) {
                        Text("没有匹配的命令", fontSize = 11.sp, fontFamily = FontCJK, color = ShTheme.Dim,
                            modifier = Modifier.padding(vertical = 16.dp))
                    }
                }
            }
        }
    }
}
