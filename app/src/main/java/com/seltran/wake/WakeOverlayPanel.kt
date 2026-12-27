package com.seltran.wake

import com.seltran.ui.theme.frost
import com.seltran.ui.theme.GlassLevel

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.keyframes
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.GraphicEq
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Refresh
import com.seltran.ui.components.GlassSpinner
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.components.tapSurface
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.Err
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.Ok
import com.seltran.ui.theme.OnAccent
import com.seltran.ui.theme.isReducedMotion
import kotlinx.coroutines.delay

/**
 * 唤醒助手悬浮面板（小布式底部浮层，不是全屏对话框页）。
 *
 * 形态：全屏透明，桌面背景完整可见；底部一条液态玻璃条：
 *  - **聆听态**：彩色光球 + 状态文字 + 右侧「键盘 / 主页」两个圆钮；
 *  - **输入态**：左主页键 +「发消息问 Seltran…」+ 右语音切换键（有字时变发送键）。
 * 上方是本轮流式字幕玻璃卡（带「对话框」展开和「新对话」），没内容时是三个白色建议气泡。
 *
 * 数据：本轮语音/文字已经写进共享 ChatViewModel 的当前对话 —— 这个面板只是它的语音前端。
 * 交互：所有可点元素走 [tapSurface]（按压缩放 + 变暗 + 镜面扫光 + 触感），
 * 面板进场/气泡/字幕卡/模式切换各有独立动效；活动态玻璃表面有周期扫光。
 */

private val OrbGradient = listOf(
    Color(0xFFF3E7FF),
    Color(0xFFC0A2FF),
    Color(0xFF86A8FF),
    Color(0xFF5AD4F7),
)

@Suppress("UNUSED_PARAMETER")
@Composable
fun WakeOverlayPanel(
    conv: WakeConversation,
    fromPkg: String?,
    onClose: () -> Unit,
    onOpenDialog: () -> Unit,
    /** 宿主是 Activity 时可直接弹录音权限；浮层里为 null → 点按钮跳系统应用详情页授权。 */
    onRequestMic: (() -> Unit)? = null,
) {
    val ctx = LocalContext.current
    val ui = conv.ui
    val phase = ui.phase
    val reduced = remember(ctx) { isReducedMotion(ctx) }

    // 稍等一拍再开听：给透明前台宿主 Activity 一点启动时间（Android 10+ 后台录音受限）。
    LaunchedEffect(Unit) {
        delay(200)
        conv.start()
    }

    // 浮层进场：从屏幕下沿弹入（欠阻尼，轻轻过冲一下再落位）
    var entered by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { entered = true }
    val rise by animateDpAsState(
        targetValue = if (entered || reduced) 0.dp else 56.dp,
        animationSpec = if (reduced) snap<Dp>() else spring(dampingRatio = 0.62f, stiffness = 360f),
        label = "wakeRise",
    )
    val fade by animateFloatAsState(
        targetValue = if (entered) 1f else 0f,
        animationSpec = tween(180),
        label = "wakeFade",
    )

    // 活动态的周期扫光（聆听/思考/说话时玻璃表面有一道很淡的高光慢慢爬过）
    val activePhase = phase == WakeConversation.Phase.LISTENING ||
        phase == WakeConversation.Phase.THINKING ||
        phase == WakeConversation.Phase.SPEAKING
    val sweep = rememberInfiniteTransition(label = "wakeSweep")
    val sweepPos by sweep.animateFloat(
        0f, 1f,
        infiniteRepeatable(tween(2600, delayMillis = 400, easing = LinearEasing)),
        label = "wakeSweepPos",
    )
    val sheen = if (activePhase && !reduced) sweepPos else -1f

    val grantMic: () -> Unit = {
        if (onRequestMic != null) {
            onRequestMic()
        } else {
            runCatching {
                ctx.startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.fromParts("package", ctx.packageName, null),
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }
        }
    }

    Box(Modifier.fillMaxSize()) {
        // 上半屏透明空白：点一下收起浮层（触摸被浮层接收，不会穿透到下面的应用）。
        Box(
            Modifier.fillMaxSize().clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
            ) { onClose() }
        )

        Column(
            Modifier.align(Alignment.BottomCenter)
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = 12.dp)
                .padding(bottom = 10.dp)
                .graphicsLayer {
                    translationY = rise.toPx()
                    alpha = fade
                }
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                ) { },
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            val hasContent = ui.heard.isNotBlank() || ui.reply.isNotBlank() ||
                phase == WakeConversation.Phase.THINKING ||
                phase == WakeConversation.Phase.SPEAKING ||
                ui.error != null

            AnimatedVisibility(
                visible = hasContent,
                enter = fadeIn(tween(200)) + slideInVertically(spring(dampingRatio = 0.72f, stiffness = 420f)) { it / 3 },
                exit = fadeOut(tween(120)) + slideOutVertically(tween<androidx.compose.ui.unit.IntOffset>(150)) { it / 4 },
            ) {
                Column {
                    WakeTranscriptCard(
                        ui = ui,
                        onNewConversation = { conv.newConversation() },
                        onOpenDialog = onOpenDialog,
                    )
                    Spacer(Modifier.height(8.dp))
                }
            }

            if (!hasContent && (phase == WakeConversation.Phase.LISTENING || phase == WakeConversation.Phase.IDLE)) {
                WakeSuggestionBubbles(onPick = { conv.sendText(it) })
                Spacer(Modifier.height(6.dp))
            }

            if (phase == WakeConversation.Phase.ERROR && ui.error?.contains("麦克风") == true) {
                WakeGrantMicButton(onClick = grantMic)
                Spacer(Modifier.height(8.dp))
            }

            WakeBottomBar(
                conv = conv,
                phase = phase,
                sheen = sheen,
                onClose = onClose,
            )
        }
    }
}

// ───────────────────────── 底部玻璃条（聆听态 ⇄ 输入态） ─────────────────────────

@Composable
private fun WakeBottomBar(
    conv: WakeConversation,
    phase: WakeConversation.Phase,
    sheen: Float,
    onClose: () -> Unit,
) {
    var inputMode by remember { mutableStateOf(false) }
    Crossfade(targetState = inputMode, animationSpec = tween(200)) { typing ->
        if (typing) {
            WakeInputBar(
                conv = conv,
                sheen = sheen,
                onHome = onClose,
                onVoice = { inputMode = false },
                onSent = { inputMode = false },
            )
        } else {
            WakeStatusBar(
                conv = conv,
                phase = phase,
                sheen = sheen,
                onKeyboard = { inputMode = true },
                onHome = onClose,
            )
        }
    }
}

@Composable
private fun WakeStatusBar(
    conv: WakeConversation,
    phase: WakeConversation.Phase,
    sheen: Float,
    onKeyboard: () -> Unit,
    onHome: () -> Unit,
) {
    val ui = conv.ui
    Row(
        Modifier.fillMaxWidth().height(60.dp)
            .wakeGlass(radius = 30.dp, tintAlpha = 0.70f, elevation = 22.dp, sheen = sheen)
            .padding(start = 5.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        WakeOrb(phase = phase, level = { conv.level }, onClick = { conv.tapMain() })
        Spacer(Modifier.width(6.dp))

        AnimatedContent(
            targetState = ui.status,
            modifier = Modifier.weight(1f),
            transitionSpec = {
                (fadeIn(tween(160)) + slideInVertically(tween<androidx.compose.ui.unit.IntOffset>(200)) { it / 2 }) togetherWith fadeOut(tween(120))
            },
            contentAlignment = Alignment.CenterStart,
        ) { status ->
            Text(
                status,
                fontSize = 15.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (phase == WakeConversation.Phase.ERROR) Err else Ink,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Spacer(Modifier.width(6.dp))
        CircleIconBtn(icon = Icons.Rounded.Keyboard, desc = "打字", onClick = onKeyboard)
        Spacer(Modifier.width(6.dp))
        CircleIconBtn(icon = Icons.Rounded.Home, desc = "收起", onClick = onHome)
    }
}

@Composable
private fun CircleIconBtn(
    icon: ImageVector,
    desc: String,
    onClick: () -> Unit,
    size: Dp = 40.dp,
    iconSize: Dp = 19.dp,
) {
    Box(
        Modifier.size(size)
            .tapSurface(onClick = onClick, scale = 0.88f, radius = size / 2, sweep = false)
            .clip(CircleShape)
            .background(Color(0x148A8A8A)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, desc, Modifier.size(iconSize), tint = Ink2)
    }
}

@Composable
private fun WakeInputBar(
    conv: WakeConversation,
    sheen: Float,
    onHome: () -> Unit,
    onVoice: () -> Unit,
    onSent: () -> Unit,
) {
    var input by remember { mutableStateOf("") }
    val kb = LocalSoftwareKeyboardController.current
    val focus = LocalFocusManager.current
    val focusRequester = remember { FocusRequester() }

    LaunchedEffect(Unit) {
        delay(70)
        runCatching { focusRequester.requestFocus() }
        runCatching { kb?.show() }
    }

    val sendNow: () -> Unit = {
        val t = input.trim()
        if (t.isNotEmpty()) {
            input = ""
            runCatching { kb?.hide() }
            focus.clearFocus()
            conv.sendText(t)
            // 发出去就收回到聆听/思考态的玻璃条（和对话气泡里出现回复同步）
            onSent()
        }
    }

    Row(
        Modifier.fillMaxWidth().height(60.dp)
            .wakeGlass(radius = 30.dp, tintAlpha = 0.86f, elevation = 22.dp, sheen = -1f)
            .padding(start = 6.dp, end = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        // 左：主页键（收起浮层，小布输入条同位置）
        Box(
            Modifier.size(44.dp)
                .tapSurface(onClick = onHome, scale = 0.88f, radius = 22.dp, sweep = false)
                .clip(CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(Icons.Rounded.Home, "收起", Modifier.size(23.dp), tint = Ink)
        }

        BasicTextField(
            value = input,
            onValueChange = { input = it },
            singleLine = true,
            textStyle = TextStyle(fontSize = 16.sp, color = Ink),
            cursorBrush = SolidColor(Ink),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
            keyboardActions = KeyboardActions(onSend = { sendNow() }),
            modifier = Modifier.weight(1f).focusRequester(focusRequester),
            decorationBox = { inner ->
                Box(contentAlignment = Alignment.CenterStart) {
                    if (input.isEmpty()) {
                        Text("发消息问 Seltran…", fontSize = 16.sp, color = Ink4)
                    }
                    inner()
                }
            },
        )
        Spacer(Modifier.width(6.dp))

        if (input.isNotBlank()) {
            // 有文字：发送键（弹出时轻微放大进场）
            var sendIn by remember { mutableStateOf(false) }
            LaunchedEffect(Unit) { sendIn = true }
            val sendScale by animateFloatAsState(
                targetValue = if (sendIn) 1f else 0.6f,
                animationSpec = Motion.droplet,
                label = "sendPop",
            )
            Box(
                Modifier.size(40.dp)
                    .graphicsLayer { scaleX = sendScale; scaleY = sendScale }
                    .tapSurface(onClick = { sendNow() }, scale = 0.86f, radius = 20.dp, sweep = false)
                    .clip(CircleShape)
                    .background(Ink),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.AutoMirrored.Rounded.Send, "发送", Modifier.size(18.dp), tint = OnAccent)
            }
        } else {
            // 空输入：圆形语音切换键（细圈里一道声波）
            Box(
                Modifier.size(40.dp)
                    .tapSurface(
                        onClick = {
                            runCatching { kb?.hide() }
                            focus.clearFocus()
                            onVoice()
                        },
                        scale = 0.86f,
                        radius = 20.dp,
                        sweep = false,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    Modifier.size(34.dp).border(1.6.dp, Ink, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Rounded.GraphicEq, "语音", Modifier.size(17.dp), tint = Ink)
                }
            }
        }
    }
}

// ───────────────────────── 字幕玻璃卡 ─────────────────────────

@Composable
private fun WakeTranscriptCard(
    ui: WakeConversation.UiState,
    onNewConversation: () -> Unit,
    onOpenDialog: () -> Unit,
) {
    val scroll = rememberScrollState()
    LaunchedEffect(ui.reply) {
        if (ui.reply.isNotEmpty()) runCatching { scroll.animateScrollTo(scroll.maxValue) }
    }
    Column(
        Modifier.fillMaxWidth()
            .wakeGlass(radius = 24.dp, tintAlpha = 0.80f, elevation = 22.dp)
            .padding(start = 16.dp, end = 10.dp, top = 10.dp, bottom = 14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(6.dp).clip(CircleShape).background(Ok))
            Spacer(Modifier.width(6.dp))
            Text(
                "对话 · " + ui.convTitle.ifBlank { "当前对话" },
                fontSize = 11.sp, color = Ink3, maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            // 展开到主对话框
            Row(
                Modifier.tapSurface(onClick = onOpenDialog, scale = 0.93f, radius = 14.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .frost(GlassLevel.Standard, 14.dp, base = AccentSoft, baseAlpha = 0.88f)
                    .padding(horizontal = 9.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Rounded.OpenInNew, null, Modifier.size(12.dp), tint = Ink2)
                Spacer(Modifier.width(3.dp))
                Text("对话框", fontSize = 11.sp, color = Ink2)
            }
            Spacer(Modifier.width(2.dp))
            Box(
                Modifier.size(28.dp)
                    .tapSurface(onClick = onNewConversation, scale = 0.86f, radius = 14.dp, sweep = false)
                    .clip(CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Rounded.Add, "新对话", Modifier.size(17.dp), tint = Ink3)
            }
        }
        if (ui.heard.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            Text("你", fontSize = 10.sp, color = Ink4, modifier = Modifier.padding(end = 6.dp))
            Spacer(Modifier.height(2.dp))
            Text(
                ui.heard,
                fontSize = 14.sp, color = Ink2, lineHeight = 20.sp,
                maxLines = 3, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(end = 6.dp),
            )
        }
        if (ui.reply.isNotBlank()) {
            Spacer(Modifier.height(10.dp))
            Text("Seltran", fontSize = 10.sp, color = Ink4, modifier = Modifier.padding(end = 6.dp))
            Spacer(Modifier.height(2.dp))
            Text(
                ui.reply,
                fontSize = 16.sp, color = Ink, lineHeight = 23.sp,
                modifier = Modifier.padding(end = 6.dp).heightIn(max = 200.dp).verticalScroll(scroll),
            )
        } else if (ui.phase == WakeConversation.Phase.THINKING) {
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(end = 6.dp)) {
                GlassSpinner(Modifier.size(13.dp), strokeWidth = 1.8.dp, color = Ink3)
                Spacer(Modifier.width(8.dp))
                AnimatedContent(
                    targetState = ui.tool?.let { "正在调用 $it" } ?: "思考中…",
                    transitionSpec = { fadeIn(tween(150)) togetherWith fadeOut(tween(100)) },
                ) { label ->
                    Text(label, fontSize = 13.sp, color = Ink3)
                }
            }
        }
        ui.error?.let { err ->
            Spacer(Modifier.height(10.dp))
            Text(err, fontSize = 12.sp, color = Err, lineHeight = 17.sp, modifier = Modifier.padding(end = 6.dp))
        }
    }
}

// ───────────────────────── 建议气泡 ─────────────────────────

@Composable
private fun WakeSuggestionBubbles(onPick: (String) -> Unit) {
    // 每次进入浮层（以及点「换一批」）都从池子里重新随机抽 3 条：不固定、不重复。
    var round by remember { mutableStateOf(0) }
    val picks = remember(round) { WakeSuggestionPool.pick() }
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.Start) {
        picks.forEachIndexed { i, text ->
            key(round, text) {
                var vis by remember { mutableStateOf(false) }
                LaunchedEffect(Unit) {
                    delay(70L + i * 70L)
                    vis = true
                }
                AnimatedVisibility(
                    visible = vis,
                    enter = fadeIn(tween(220)) +
                        slideInVertically(spring(dampingRatio = 0.70f, stiffness = 420f)) { it / 2 },
                ) {
                    Row(
                        Modifier.padding(vertical = 3.dp)
                            .tapSurface(onClick = { onPick(text) }, scale = 0.93f, radius = 24.dp)
                            .wakeGlass(radius = 24.dp, tintAlpha = 0.80f, elevation = 12.dp)
                            .padding(horizontal = 16.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.AutoAwesome, null, Modifier.size(13.dp), tint = Color(0xFF9B7BFF))
                        Spacer(Modifier.width(6.dp))
                        Text(text, fontSize = 14.sp, color = Ink)
                    }
                }
            }
        }
        // 换一批：再随机抽 3 条（小号玻璃药丸，低调一点）
        Row(
            Modifier.padding(top = 3.dp)
                .tapSurface(onClick = { round++ }, scale = 0.92f, radius = 24.dp)
                .clip(RoundedCornerShape(24.dp))
                .frost(GlassLevel.Raised, 24.dp, base = Color.White, baseAlpha = 0.55f)
                .padding(horizontal = 13.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Rounded.Refresh, null, Modifier.size(13.dp), tint = Ink3)
            Spacer(Modifier.width(5.dp))
            Text("换一批", fontSize = 12.5.sp, color = Ink3)
        }
    }
}

// ───────────────────────── 麦克风授权按钮 ─────────────────────────

@Composable
private fun WakeGrantMicButton(onClick: () -> Unit) {
    Row(
        Modifier.tapSurface(onClick = onClick, scale = 0.93f, radius = 24.dp)
            .clip(RoundedCornerShape(24.dp))
            .background(Ink)
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Rounded.Mic, null, Modifier.size(15.dp), tint = OnAccent)
        Spacer(Modifier.width(6.dp))
        Text("授予麦克风权限", fontSize = 13.sp, color = OnAccent)
    }
}

// ───────────────────────── 彩色光球（两只小眼睛） ─────────────────────────

@Composable
private fun WakeOrb(phase: WakeConversation.Phase, level: () -> Float, onClick: () -> Unit) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val listening = phase == WakeConversation.Phase.LISTENING
    val speaking = phase == WakeConversation.Phase.SPEAKING
    val talking = listening || speaking
    val thinking = phase == WakeConversation.Phase.THINKING
    val errored = phase == WakeConversation.Phase.ERROR

    val t = rememberInfiniteTransition(label = "wakeOrb")
    val glow by t.animateFloat(
        initialValue = 0.34f,
        targetValue = if (talking) 0.80f else 0.50f,
        animationSpec = infiniteRepeatable(
            animation = tween(880, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "orbGlow",
    )
    val bounce by t.animateFloat(
        initialValue = 0f,
        targetValue = if (talking) 1f else 0.35f,
        animationSpec = infiniteRepeatable(
            animation = tween(620, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "orbBounce",
    )
    // 眨眼：3.6s 一轮，末段极快收一下再张开
    val blink by t.animateFloat(
        initialValue = 1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = keyframes {
                durationMillis = 3600
                1f at 3200
                0.10f at 3330
                1f at 3480
            }
        ),
        label = "orbBlink",
    )

    val glowV = if (reduced) 0.5f else glow
    val bounceV = if (reduced) 0f else bounce
    val eyeOpen = when {
        errored -> 0.12f
        thinking -> 0.36f
        else -> if (reduced) 0.92f else 0.92f * blink
    }
    val eyeShift = if (thinking) -0.10f else 0f

    Box(
        Modifier.size(48.dp)
            .tapSurface(onClick = onClick, scale = 0.90f, radius = 24.dp, sweep = false),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.fillMaxSize()) {
            // 在绘制阶段读实时电平（0~1）：只有这层重绘，不带着整条玻璃条重组（互交感：说话时光球真的跟着起伏）。
            val lvl = if (listening || speaking) level().coerceIn(0f, 1f) else 0f
            val w = size.width
            val h = size.height
            val cx = w / 2f
            val cy = h / 2f - bounceV * h * 0.025f - lvl * h * 0.03f
            val r = w * 0.33f

            // 外圈光晕：随说话/聆听呼吸，也随音量微微放大
            val glowR = w * (0.50f + 0.07f * lvl)
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(
                        Color(0xFFB49CFF).copy(alpha = (0.20f + 0.36f * glowV + 0.14f * lvl).coerceAtMost(0.86f)),
                        Color(0xFF7FB4FF).copy(alpha = (0.10f + 0.20f * glowV + 0.08f * lvl).coerceAtMost(0.6f)),
                        Color.Transparent,
                    ),
                    center = Offset(cx, cy),
                    radius = glowR,
                ),
                radius = glowR,
                center = Offset(cx, cy),
            )
            // 音量环：听到声音时在球外画一圈很淡的声波环，安静时消失
            if (lvl > 0.05f) {
                drawCircle(
                    color = Color(0xFF9BB8FF).copy(alpha = 0.14f + 0.22f * lvl),
                    radius = r + w * 0.10f * (0.5f + 0.5f * lvl),
                    center = Offset(cx, cy),
                    style = Stroke(width = w * 0.024f),
                )
            }
            // 球体：左上一抹粉紫、右下青蓝的液态渐变
            drawCircle(
                brush = Brush.linearGradient(
                    colors = OrbGradient,
                    start = Offset(cx - r, cy - r),
                    end = Offset(cx + r, cy + r),
                ),
                radius = r,
                center = Offset(cx, cy),
            )
            // 玻璃球的边：内缘一圈白色回光
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color.Transparent, Color.Transparent, Color.White.copy(alpha = 0.44f)),
                    center = Offset(cx, cy),
                    radius = r,
                ),
                radius = r,
                center = Offset(cx, cy),
            )
            // 顶部镜面高光
            drawOval(
                color = Color.White.copy(alpha = 0.60f),
                topLeft = Offset(cx - r * 0.58f, cy - r * 0.76f),
                size = Size(r * 0.78f, r * 0.42f),
            )
            // 两只小眼睛
            val eyeW = r * 0.30f
            val eyeH = (r * 0.54f * eyeOpen).coerceAtLeast(r * 0.07f)
            val eyeY = cy + r * 0.10f + r * eyeShift
            for (side in listOf(-1f, 1f)) {
                val ex = cx + side * r * 0.34f
                drawOval(
                    color = Color(0xFF1E2433),
                    topLeft = Offset(ex - eyeW / 2f, eyeY - eyeH / 2f),
                    size = Size(eyeW, eyeH),
                )
                if (eyeOpen > 0.45f) {
                    drawCircle(
                        color = Color.White.copy(alpha = 0.92f),
                        radius = eyeW * 0.24f,
                        center = Offset(ex - eyeW * 0.16f, eyeY - eyeH * 0.24f),
                    )
                }
            }
        }
    }
}
