package com.seltran.wake

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.speech.SpeechRecognizer
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.seltran.ui.ChatViewModel
import com.seltran.voicepet.core.CloudTts
import com.seltran.voicepet.core.SttHolder
import com.seltran.voicepet.core.SttPrefs
import com.seltran.voicepet.core.SttRecorder
import com.seltran.voicepet.core.TtsHolder
import com.seltran.voicepet.core.TtsPrefs
import com.seltran.voicepet.core.TtsProviderPrefs
import com.seltran.voicepet.core.VoicePetCloudCfg
import com.seltran.voicepet.core.VoiceServiceCfg
import com.seltran.voicepet.core.VoiceStyle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/**
 * 唤醒助手的语音前端（v3：常开 VAD 聆听 + 全链路接语音服务 + 对接对话框）。
 *
 * 它不是另一套聊天引擎 —— 只负责「听」和「说」：
 *  - **听（常开不停止）**：不再是一次性识别循环。云端识别由 [WakeVoiceGate] 一直守着麦克风，
 *    听到声音自动开始、静音自动断句；系统识别则把它自带的「等待说话」当成常开循环，
 *    没听清 / 超时 / 网络抖动都只是静默续听，**永远不会自己停止**（只有浮层收起或用户点圆球暂停才停）。
 *  - **接语音服务**：识别源（系统 / 云端）、云端镜像配置（主模型地址密钥同步给语音服务）、
 *    合成源与音色、情绪/音色路由标签（朗读传原文、由 TtsHolder 自己剥）、朗读串行队列、
 *    「speak 工具本轮已播报」让位、语音系统提示词里的 VoiceStyle 提示——全部走语音服务那套，不另起炉灶。
 *  - **想**：识别到的文本交给 [ChatViewModel] 的当前对话（与主对话框同一个共享实例），
 *    用户消息、AI 回复、工具调用、人格提示词、记忆、落盘全部走对话框同一条链路；
 *  - **说 + 续听**：观察那一条 assistant 消息流式增长、等本轮收尾，交给 TtsHolder 朗读，
 *    播完自动回到常开聆听，形成首尾相接的语音对话。
 */
class WakeConversation(private val ctx: Context) {

    enum class Phase { IDLE, LISTENING, THINKING, SPEAKING, ERROR }

    data class UiState(
        val phase: Phase = Phase.IDLE,
        val status: String = "准备就绪",
        /** 用户这一句（识别中是局部结果，发送后是最终文本）。 */
        val heard: String = "",
        /** AI 这一轮的回复（生成中是流式增量，回答阶段是最终全文，已去除语音标签）。 */
        val reply: String = "",
        /** 当前正在执行的工具名，没有则为 null。 */
        val tool: String? = null,
        /** 当前接入的对话标题（来自对话框）。 */
        val convTitle: String = "",
        val error: String? = null,
    )

    var ui by mutableStateOf(UiState())
        private set

    /**
     * 实时麦克风电平（0~1）。刻意放在 [UiState] 外面：它大约 60ms 变一次，
     * 只给光球做声学反馈（在绘制阶段读），不会带着整块面板跟着重组。
     */
    var level by mutableStateOf(0f)
        private set

    private val appCtx = ctx.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** 与主对话框共享同一个对话引擎（同一个当前对话、同一份历史）。 */
    private val vm: ChatViewModel by lazy { ChatViewModel.shared(appCtx) }

    /** 会话代号：每次停止/重新开始/用户插话都会 +1，旧回调凭代号自动失效。 */
    private var session = 0
    private var active = false
    private var turnJob: Job? = null
    private var listenJob: Job? = null
    private var gate: WakeVoiceGate? = null
    private var released = false
    private var ttsEnsured = false
    private var errorStreak = 0

    fun hasMicPermission(): Boolean =
        ContextCompat.checkSelfPermission(appCtx, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED

    private fun currentConvTitle(): String =
        runCatching { vm.current?.title.orEmpty() }.getOrDefault("")

    /**
     * 把语音服务侧需要的运行时配置对齐到当前状态：
     *  ① 云端镜像——语音服务的云端转写/朗读在音频线程里同步读 [VoicePetCloudCfg]，
     *     这里用当前主模型的地址/密钥/模型和当前云端 TTS 音色把镜像刷新一遍（与桌宠语音服务同一套做法）；
     *  ② TtsHolder 绑定上下文并确保系统引擎初始化过一次。
     */
    private fun syncVoiceService() {
        runCatching {
            val c = vm.config
            if (c.url.isNotBlank() && c.key.isNotBlank()) {
                val voice = runCatching { TtsProviderPrefs.getActiveConfig(appCtx).voice }.getOrDefault("alloy")
                VoicePetCloudCfg.sync(appCtx, c.url, c.key, c.model, ttsVoice = voice)
            }
        }
        runCatching { TtsHolder.prepare(appCtx) }
        if (!ttsEnsured) {
            ttsEnsured = true
            runCatching { TtsHolder.ensure(appCtx) {} }
        }
    }

    /** 当前这句走云端转写还是系统识别。 */
    private fun useCloudStt(): Boolean {
        if (SttPrefs.getSource(appCtx) == SttPrefs.SOURCE_MODEL) return true
        // 少数机型没有系统识别服务：系统识别不可用而云端转写已配置时，自动走云端常开 VAD。
        return !runCatching { SpeechRecognizer.isRecognitionAvailable(appCtx) }.getOrDefault(false) &&
            VoiceServiceCfg.sttReady(appCtx)
    }

    private fun sttProblem(): String? {
        if (useCloudStt()) {
            return if (VoiceServiceCfg.sttReady(appCtx)) null
            else "云端转写还没配置端点：去 设置 › 语音服务 › 语音识别 里填好，或改回系统识别"
        }
        val sysOk = runCatching { SpeechRecognizer.isRecognitionAvailable(appCtx) }.getOrDefault(false)
        return if (sysOk) null
        else "本机没有可用的系统语音识别：去 设置 › 语音服务 › 语音识别 改用云端转写并填好端点"
    }

    /** 进入浮层后调用：开始一轮全新的语音聆听（对话内容继续接在当前对话上）。 */
    fun start() {
        if (released || active) return
        if (!hasMicPermission()) {
            WakeDiag.log("对话", "没有麦克风权限，语音聆听未开始")
            ui = ui.copy(
                phase = Phase.ERROR,
                status = "需要麦克风权限",
                error = "需要麦克风权限才能语音对话，也可以在下方直接打字，或展开到对话框",
                convTitle = currentConvTitle(),
            )
            return
        }
        syncVoiceService()
        active = true
        errorStreak = 0
        session++
        val s = session
        val problem = sttProblem()
        if (problem != null) {
            WakeDiag.log("对话", "语音识别未就绪：$problem")
            ui = UiState(
                phase = Phase.ERROR,
                status = "语音识别还没就绪",
                error = problem,
                convTitle = currentConvTitle(),
            )
            // 不终止：每隔几秒再看一眼，用户去设置里填好端点/切回系统识别就自动开始听
            scheduleArm(s, RETRY_LONG_MS)
            return
        }
        ui = UiState(phase = Phase.LISTENING, status = "聆听中…", convTitle = currentConvTitle())
        arm(s)
    }

    /** 浮层已经显示时再次被唤醒：停掉当前播报/聆听，重新开始听（不清对话历史——历史在对话框里）。 */
    fun restartFresh() {
        halt()
        ui = UiState(phase = Phase.IDLE, status = "聆听中…", convTitle = currentConvTitle())
        start()
    }

    /** 浮层收起时调用：只停语音侧（听/读/等待），对话框里的生成任务继续在后台跑完并落盘。 */
    fun stop() {
        halt()
        ui = UiState(phase = Phase.IDLE, status = "已停止", convTitle = currentConvTitle())
    }

    /** 权限回来后重试聆听。 */
    fun retryAfterPermission() {
        if (released) return
        if (active) return
        start()
    }

    /** 页面销毁时释放协程与音频。 */
    fun release() {
        released = true
        halt()
        scope.cancel()
    }

    private fun halt() {
        active = false
        session++
        listenJob?.cancel()
        listenJob = null
        turnJob?.cancel()
        turnJob = null
        stopGate()
        stopCapture()
        stopSpeech()
        publishLevel(0f)
    }

    private fun stopGate() {
        val g = gate
        gate = null
        runCatching { g?.stop() }
    }

    private fun stopCapture() {
        runCatching { SttHolder.stopListening() }
    }

    private fun stopSpeech() {
        runCatching { TtsHolder.stop() }
        runCatching { CloudTts.abortAll() }
    }

    private fun publishLevel(v: Float) {
        if (Looper.myLooper() == Looper.getMainLooper()) level = v
        else mainHandler.post { level = v }
    }

    /**
     * 点状态圆球：
     *  - 回答中 = 打断播报并立刻续听；
     *  - 思考中 = 停止生成并续听；
     *  - 聆听中 = 先暂停聆听（不结束会话），再点继续；
     *  - 暂停/出错 = 继续听（或重新开始）。
     */
    fun tapMain() {
        when (ui.phase) {
            Phase.SPEAKING -> {
                session++
                val s = session
                turnJob?.cancel()
                turnJob = null
                stopSpeech()
                publishLevel(0f)
                if (active) {
                    ui = ui.copy(phase = Phase.LISTENING, status = "聆听中…", tool = null, error = null)
                    arm(s)
                }
            }
            Phase.THINKING -> {
                runCatching { vm.stop() }
                session++
                val s = session
                turnJob?.cancel()
                turnJob = null
                stopSpeech()
                publishLevel(0f)
                if (active) {
                    ui = ui.copy(phase = Phase.LISTENING, status = "聆听中…", tool = null, error = null)
                    arm(s)
                }
            }
            Phase.LISTENING -> {
                // 常开聆听下不需要「手动结束这一句」；点圆球 = 先暂停（释放麦克风），再点继续
                session++
                listenJob?.cancel()
                listenJob = null
                stopGate()
                stopCapture()
                stopSpeech()
                publishLevel(0f)
                ui = ui.copy(phase = Phase.IDLE, status = "已暂停 · 点圆球继续听", tool = null)
            }
            Phase.IDLE, Phase.ERROR -> {
                if (!hasMicPermission()) {
                    ui = ui.copy(phase = Phase.ERROR, status = "需要麦克风权限", error = "需要麦克风权限才能语音对话")
                    return
                }
                if (!active) {
                    start()
                    return
                }
                syncVoiceService()
                errorStreak = 0
                session++
                val s = session
                val problem = sttProblem()
                if (problem != null) {
                    ui = ui.copy(phase = Phase.ERROR, status = "语音识别还没就绪", error = problem)
                    scheduleArm(s, RETRY_LONG_MS)
                    return
                }
                ui = UiState(phase = Phase.LISTENING, status = "聆听中…", convTitle = currentConvTitle())
                arm(s)
            }
        }
    }

    /** 文字输入（浮层输入条）：同样走主对话引擎，写进同一个当前对话。 */
    fun sendText(raw: String) {
        val text = raw.trim()
        if (text.isEmpty()) return
        listenJob?.cancel()
        listenJob = null
        turnJob?.cancel()
        turnJob = null
        session++
        val s = session
        active = true
        stopGate()
        stopCapture()
        stopSpeech()
        publishLevel(0f)
        process(text, s)
    }

    /** 新开一个对话（之后的语音/文字会写进这个新对话），并保留当前聆听状态。 */
    fun newConversation() {
        runCatching {
            if (vm.streaming || vm.busy) vm.stop()
            vm.newConversation()
        }
        ui = ui.copy(convTitle = currentConvTitle())
    }

    // ───────────────────────── 聆听（常开，不停止） ─────────────────────────

    private fun scheduleArm(s: Int, delayMs: Long) {
        listenJob?.cancel()
        listenJob = scope.launch {
            delay(delayMs)
            if (active && s == session) arm(s)
        }
    }

    /** 进入「等用户说话」状态：按语音服务当前配置选云端常开 VAD 或系统识别常开循环。 */
    private fun arm(s: Int) {
        if (!active || s != session) return
        if (!hasMicPermission()) {
            publishLevel(0f)
            ui = ui.copy(
                phase = Phase.ERROR,
                status = "需要麦克风权限",
                error = "需要麦克风权限才能语音对话，也可以在下方直接打字，或展开到对话框",
            )
            return
        }
        val problem = sttProblem()
        if (problem != null) {
            publishLevel(0f)
            ui = ui.copy(phase = Phase.ERROR, status = "语音识别还没就绪", error = problem)
            scheduleArm(s, RETRY_LONG_MS)
            return
        }
        if (useCloudStt()) armCloud(s) else armSystem(s)
    }

    /**
     * 云端路线：常开 VAD 守着麦克风 —— 听到声音自动开始记这一句，静音断句后写 WAV 送云端转写。
     * 转写空/失败都只是「回到等待」，永远不停止。
     */
    private fun armCloud(s: Int) {
        stopGate()
        stopCapture()
        ui = ui.copy(
            phase = Phase.LISTENING,
            status = "聆听中…",
            heard = "",
            tool = null,
            error = null,
            convTitle = currentConvTitle(),
        )
        publishLevel(0f)
        val g = WakeVoiceGate(
            onSpeechStart = {
                mainHandler.post {
                    if (active && s == session && ui.phase == Phase.LISTENING) {
                        ui = ui.copy(status = "听到了…")
                    }
                }
            },
            onLevel = { v ->
                mainHandler.post {
                    if (active && s == session && ui.phase == Phase.LISTENING) level = v
                }
            },
            onUtterance = { pcm ->
                mainHandler.post { if (active && s == session) onCloudUtterance(s, pcm) }
            },
            onError = { msg ->
                mainHandler.post {
                    if (active && s == session && ui.phase == Phase.LISTENING) {
                        WakeDiag.log("聆听", "麦克风门异常：$msg")
                        ui = ui.copy(status = "麦克风异常，正在重试…")
                    }
                }
            },
        )
        gate = g
        g.start()
    }

    /** 云端常开 VAD 听到完整一句：停麦 → 写 WAV → 语音服务的转写接口 → 有字就送进对话。 */
    private fun onCloudUtterance(s: Int, pcm: ByteArray) {
        stopGate()                      // 先放掉麦克风：转写/思考/朗读期间不再录
        publishLevel(0f)
        if (!active || s != session) return
        errorStreak = 0
        WakeDiag.log("聆听", "听到一句（约 ${pcm.size / 32}ms），云端转写中")
        ui = ui.copy(phase = Phase.LISTENING, status = "识别中…", heard = "", tool = null, error = null)
        scope.launch(Dispatchers.IO) {
            val (baseUrl, apiKey, model) = runCatching { VoiceServiceCfg.sttResolved(appCtx) }
                .getOrElse { Triple("", "", "") }
            if (baseUrl.isBlank() || apiKey.isBlank()) {
                mainHandler.post { if (active && s == session) onHeardFailed(s, "云端转写没配置端点") }
                return@launch
            }
            val wav = File(appCtx.cacheDir, "wake_stt_${System.currentTimeMillis()}.wav")
            val wrote = runCatching {
                SttRecorder.writeWav(pcm, wav)
                true
            }.getOrDefault(false)
            if (!wrote) {
                mainHandler.post { if (active && s == session) onHeardFailed(s, "写音频失败") }
                return@launch
            }
            SttHolder.transcribe(
                ctx = appCtx,
                audioFile = wav,
                baseUrl = baseUrl,
                apiKey = apiKey,
                model = model.ifBlank { "whisper-1" },
                language = "zh",
                onFinal = { text ->
                    runCatching { wav.delete() }
                    mainHandler.post {
                        if (!active || s != session) return@post
                        val t = text.trim()
                        if (t.isEmpty()) {
                            onHeardNothing(s)
                        } else {
                            errorStreak = 0
                            ui = ui.copy(heard = t)
                            process(t, s)
                        }
                    }
                },
                onError = { code, msg ->
                    runCatching { wav.delete() }
                    mainHandler.post {
                        if (!active || s != session) return@post
                        WakeDiag.log("聆听", "云端转写失败($code)：$msg")
                        if (code == -2) onHeardNothing(s) else onHeardFailed(s, msg.take(28))
                    }
                },
            )
        }
    }

    /**
     * 系统识别路线：把系统识别器自带的「等待说话」当成常开循环 —— 它自己会等声音、自动开始，
     * 超时/没匹配/服务抖动都只是静默续听，不计数、不停止。
     */
    private fun armSystem(s: Int) {
        stopGate()
        stopCapture()
        ui = ui.copy(
            phase = Phase.LISTENING,
            status = "聆听中…",
            heard = "",
            tool = null,
            error = null,
            convTitle = currentConvTitle(),
        )
        publishLevel(0f)
        SttHolder.startListening(
            context = appCtx,
            language = SttPrefs.getLanguage(appCtx),
            partialResults = SttPrefs.getPartial(appCtx),
            onPartial = { partial ->
                mainHandler.post {
                    if (active && s == session && ui.phase == Phase.LISTENING && partial.isNotBlank()) {
                        ui = ui.copy(heard = partial.take(80), status = "听着呢…")
                    }
                }
            },
            onSpeechStart = {
                mainHandler.post {
                    if (active && s == session && ui.phase == Phase.LISTENING) {
                        ui = ui.copy(status = "听着呢…")
                    }
                }
            },
            onFinal = { text ->
                mainHandler.post {
                    if (!active || s != session) return@post
                    val t = text.trim()
                    if (t.isEmpty()) {
                        onHeardNothing(s)
                    } else {
                        errorStreak = 0
                        ui = ui.copy(heard = t)
                        process(t, s)
                    }
                }
            },
            onError = { code, msg ->
                mainHandler.post {
                    if (!active || s != session) return@post
                    onSystemError(s, code, msg)
                }
            },
        )
    }

    /** 识别结果为空 / 只是没听清：不计数、不停止，回到常开等待。 */
    private fun onHeardNothing(s: Int) {
        if (!active || s != session) return
        publishLevel(0f)
        ui = ui.copy(
            phase = Phase.LISTENING,
            status = "没听清，继续说吧",
            heard = "",
            tool = null,
            error = null,
            convTitle = currentConvTitle(),
        )
        scheduleArm(s, REARM_QUIET_MS)
    }

    /** 识别链路暂时出错（网络/端点/转写失败）：提示一下，稍后自动续听——不终止会话。 */
    private fun onHeardFailed(s: Int, reason: String) {
        if (!active || s != session) return
        publishLevel(0f)
        errorStreak++
        val slow = errorStreak >= 3
        WakeDiag.log("聆听", "本轮没接上（$reason）· 第 ${errorStreak} 次，稍后自动续听")
        ui = ui.copy(
            phase = Phase.LISTENING,
            status = if (slow) "识别服务没响应，持续重试中…" else "没接上，继续听…",
            heard = "",
            tool = null,
            error = null,
            convTitle = currentConvTitle(),
        )
        scheduleArm(s, if (slow) RETRY_SLOW_MS else RETRY_DELAY_MS)
    }

    private fun onSystemError(s: Int, code: Int, msg: String) {
        if (!active || s != session) return
        publishLevel(0f)
        when (code) {
            SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> {
                ui = ui.copy(
                    phase = Phase.ERROR,
                    status = "需要录音权限",
                    error = "需要麦克风权限才能语音对话，也可以在下方直接打字，或展开到对话框",
                )
            }
            SpeechRecognizer.ERROR_NO_MATCH, SpeechRecognizer.ERROR_SPEECH_TIMEOUT -> {
                // 系统识别「没听到 / 没匹配」：常态，不计数不停止，静默续听
                onHeardNothing(s)
            }
            SpeechRecognizer.ERROR_RECOGNIZER_BUSY -> {
                ui = ui.copy(phase = Phase.LISTENING, status = "聆听中…", heard = "", tool = null, error = null)
                scheduleArm(s, REARM_BUSY_MS)
            }
            else -> onHeardFailed(s, msg)
        }
    }

    // ───────────────────────── 思考与回答（对接对话框 + 语音服务） ─────────────────────────

    private fun process(text: String, s: Int) {
        stopGate()
        stopCapture()
        publishLevel(0f)
        ui = ui.copy(
            phase = Phase.THINKING,
            status = "思考中…",
            heard = text,
            reply = "",
            tool = null,
            error = null,
            convTitle = currentConvTitle(),
        )
        turnJob?.cancel()
        turnJob = scope.launch {
            try {
                if (!active || s != session) return@launch
                if (!vm.config.configured) {
                    fail("先在设置 › 模型配置里填好服务商与密钥")
                    return@launch
                }
                // 语音服务对齐：云端镜像同步 + TtsHolder 绑定/初始化
                syncVoiceService()
                // 上一轮（可能在对话框里）还在生成：先停掉并等它真正收尾，保证这一句能发出去。
                if (vm.streaming || vm.busy) {
                    runCatching { vm.stop() }
                    val waitStart = SystemClock.uptimeMillis()
                    while ((vm.streaming || vm.busy) && SystemClock.uptimeMillis() - waitStart < 1500L && active && s == session) {
                        delay(50)
                    }
                }
                if (vm.current == null) vm.newConversation()
                val conv = vm.current ?: run {
                    fail("没有可用对话")
                    return@launch
                }
                val beforeIds = conv.messages.map { it.id }.toHashSet()
                ui = ui.copy(convTitle = conv.title, status = "思考中…")

                // 交给主对话引擎：写用户消息、建 assistant 消息、请求模型、跑工具循环、落盘。
                vm.send(text)
                if (!vm.streaming && !vm.busy) {
                    // 极少数边界（上一轮刚收尾的瞬间）send 会被拒：稍等再看一眼。
                    delay(120)
                }
                if (!vm.streaming && !vm.busy) {
                    fail("发送失败：上一轮还没结束，或当前对话不可用")
                    return@launch
                }

                // 观察这一轮流式结果直到回合收尾。
                val startAt = SystemClock.uptimeMillis()
                var streamed = ""
                var sawReply = false
                while (active && s == session) {
                    // 盯住本轮发起的那条对话对象（用户中途切去别的对话也不影响这一轮的观察）。
                    val asst = conv.messages.lastOrNull { it.role == "assistant" && it.id !in beforeIds }
                    if (asst != null) {
                        val live = if (vm.streaming && asst.id == vm.liveMsgId && vm.liveContent.isNotEmpty()) {
                            vm.liveContent
                        } else {
                            asst.content
                        }
                        val visible = live.ifBlank { asst.content }
                        if (visible.isNotBlank() && visible != streamed) {
                            streamed = visible
                            sawReply = true
                            ui = ui.copy(
                                reply = VoiceStyle.strip(visible).ifBlank { visible },
                                convTitle = conv.title,
                            )
                        }
                        if (vm.streaming) {
                            val runningTool = asst.toolCalls.lastOrNull { it.result.isBlank() }?.name
                            if (runningTool != ui.tool) {
                                ui = ui.copy(
                                    tool = runningTool,
                                    status = if (runningTool != null) "正在处理…" else "思考中…",
                                )
                            }
                        }
                    }
                    if (!vm.streaming && !vm.busy) break
                    if (SystemClock.uptimeMillis() - startAt > TURN_TIMEOUT_MS) {
                        runCatching { vm.stop() }
                        break
                    }
                    delay(90)
                }
                if (!active || s != session) return@launch

                // 以对话里落下的最终正文为准（停止/失败也取已有内容）。
                val finalMsg = conv.messages.lastOrNull { it.role == "assistant" && it.id !in beforeIds }
                val rawReply = (finalMsg?.content.orEmpty()).ifBlank { streamed }
                if (rawReply.isBlank()) {
                    fail(if (!sawReply) "没有收到回复：检查模型配置或当前对话是否可用" else "AI 没有回复")
                    return@launch
                }
                val display = VoiceStyle.strip(rawReply).ifBlank { rawReply }
                ui = ui.copy(
                    phase = Phase.SPEAKING,
                    status = "正在回答",
                    reply = display,
                    tool = null,
                    convTitle = conv.title.ifBlank { ui.convTitle },
                )

                // 朗读：模型本轮用 speak 工具自己播报过 → 等它播完；否则这里朗读。
                val viaTool = TtsHolder.consumeSpeakToolFired()
                if (viaTool) {
                    val idle = CompletableDeferred<Unit>()
                    TtsHolder.runWhenIdle { idle.complete(Unit) }
                    withTimeoutOrNull(TTS_WAIT_MS) { idle.await() }
                    if (active && s == session) afterSpeak(s)
                } else {
                    val voiceArg = if (TtsPrefs.getSource(appCtx) == TtsPrefs.SOURCE_LOCAL) {
                        TtsPrefs.getVoice(appCtx).ifBlank { null }
                    } else null
                    // 🔴 交给 TtsHolder 的必须是**原文**（只清理 Markdown 排版符号）：
                    //    情绪/音色路由标签（(语色:xxx) 等）由 TtsHolder 按引擎自己处理 ——
                    //    本地引擎会自己剥，云端引擎靠标签做逐段换声；提前 VoiceStyle.strip 会让音色路由失效。
                    //    界面显示用的 display 仍是剥过的干净正文。
                    val spoken = speakable(rawReply)
                    val done = CompletableDeferred<Unit>()
                    val rc = TtsHolder.speak(
                        text = spoken,
                        onDone = { done.complete(Unit) },
                        voice = voiceArg,
                    )
                    if (rc == 0) {
                        // 本地引擎 speak() 只是入队，必须等整段播完才能重新开麦；云端路径返回前已播完。
                        withTimeoutOrNull(TTS_WAIT_MS) { done.await() }
                    } else if (rc == -1) {
                        ui = ui.copy(status = "朗读引擎不可用，继续听")
                        mainHandler.postDelayed({ if (active && s == session) afterSpeak(s) }, 500L)
                        return@launch
                    }
                    if (active && s == session) afterSpeak(s)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (active && s == session) {
                    ui = ui.copy(
                        phase = Phase.ERROR,
                        status = "出错了",
                        tool = null,
                        error = e.message?.take(80) ?: e.javaClass.simpleName,
                    )
                }
            }
        }
    }

    private fun fail(message: String) {
        WakeDiag.log("对话", "失败：$message")
        ui = ui.copy(phase = Phase.ERROR, status = message, reply = ui.reply, tool = null, error = message)
    }

    /**
     * 朗读前的排版清理：只去掉 Markdown 的代码围栏/行内代码/图片链接/标题/列表符/强调符号，
     * **保留**（语色:xxx）这类语音服务用来换声的括号标签（交给 TtsHolder 处理）。
     */
    private fun speakable(text: String): String {
        val cleaned = text
            .replace(Regex("```[\\s\\S]*?```"), " ")
            .replace(Regex("`([^`]*)`"), "$1")
            .replace(Regex("!\\[[^\\]]*\\]\\([^)]*\\)"), " ")
            .replace(Regex("\\[([^\\]]*)\\]\\([^)]*\\)"), "$1")
            .replace(Regex("(?m)^\\s{0,3}#{1,6}\\s*"), "")
            .replace(Regex("(?m)^\\s*[-*+]\\s+"), "")
            .replace(Regex("[*_~>#|]+"), "")
            .replace(Regex("\\n{2,}"), "\n")
            .trim()
        return cleaned.ifBlank { text }
    }

    private fun afterSpeak(s: Int) {
        if (!active || s != session) return
        publishLevel(0f)
        if (!hasMicPermission()) {
            ui = ui.copy(phase = Phase.IDLE, status = "可以继续输入")
            return
        }
        // 播完自动回到常开聆听：继续等用户说话，直到浮层收起/暂停
        arm(s)
    }

    companion object {
        private const val REARM_QUIET_MS = 280L     // 没听清后立刻续听（不打扰，不刷屏）
        private const val REARM_BUSY_MS = 520L      // 识别器忙
        private const val RETRY_DELAY_MS = 900L     // 识别链路出错后的短退避
        private const val RETRY_SLOW_MS = 2600L     // 连续出错后的长退避（仍不停止）
        private const val RETRY_LONG_MS = 3000L     // 识别未配置时，每隔几秒重新检查一次
        private const val TURN_TIMEOUT_MS = 240_000L
        private const val TTS_WAIT_MS = 90_000L
    }
}
