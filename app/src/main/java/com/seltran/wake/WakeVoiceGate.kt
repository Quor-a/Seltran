package com.seltran.wake

import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.sqrt

/**
 * 唤醒浮层专用的「常开声音门」（VAD）。
 *
 * 解决的问题：之前是「录一段 → 没听清 → 再录」的一次性识别循环，用户一直不说话就会被
 * 系统识别超时/空转打回来，最后停在「连续没听清，已停止」。这里换成**一直守着麦克风**：
 *
 *  等声音 ──(电平持续超过自适应阈值)──▶ 听到声音 ──(静音断句 / 单句超长)──▶ 交出一整句 PCM ──▶ 回到等声音
 *
 *  - **一直等、不停止**：除了 [stop] 被调用（浮层收起/暂停/开始思考），循环永远不退出；
 *  - **听到声音自动开始**：算法自己判定起音，不需要用户点任何东西；
 *  - **自带前滚缓存**（约 260ms）：起音判定完成时把之前的帧一起写进这句，不会切掉首字；
 *  - **自适应底噪**：等待态持续跟踪环境底噪，阈值 = 底噪 × 系数（再夹在上下限里），
 *    安静房间更灵敏、嘈杂环境不误触；
 *  - 采样参数与语音服务的云端转写一致（16k / 单声道 / 16bit），吐出的 PCM 可直接写 WAV 送转写。
 *
 * 线程模型：单条后台线程 `seltran-wake-vad`，回调都在该线程触发，调用方自行切回主线程。
 */
class WakeVoiceGate(
    /** 判定「听到了」时回调一次（起音）。 */
    private val onSpeechStart: () -> Unit = {},
    /** 一句说完（静音断句或到达单句上限），给出这一句的 PCM 16bit LE 裸流。 */
    private val onUtterance: (ByteArray) -> Unit = {},
    /** 实时电平 0~1（约 60ms 一次），给光球做声学反馈。 */
    private val onLevel: (Float) -> Unit = {},
    /** 录音设备异常提示（内部会自动重开，不需要调用方做停止决策）。 */
    private val onError: (String) -> Unit = {},
) {
    @Volatile
    private var running = false
    private var thread: Thread? = null
    @Volatile
    private var activeRec: AudioRecord? = null

    @Synchronized
    fun start() {
        if (running) return
        running = true
        thread = Thread({ loop() }, "seltran-wake-vad").also {
            it.isDaemon = true
            it.start()
        }
    }

    /** 停止并立即释放麦克风（录一句之前/开始思考/朗读/收起浮层时调用）。 */
    @Synchronized
    fun stop() {
        if (!running && thread == null) return
        running = false
        runCatching { activeRec?.stop() }
        val t = thread
        thread = null
        if (t != null && t !== Thread.currentThread()) {
            runCatching { t.join(300) }
        }
        activeRec = null
    }

    private fun loop() {
        val minBuf = AudioRecord.getMinBufferSize(SAMPLE_RATE, CHANNEL_IN, ENCODING)
        if (minBuf <= 0) {
            onError("录音缓冲初始化失败")
            return
        }
        var rec: AudioRecord? = null
        var started = false
        try {
            while (running) {
                if (rec == null) {
                    rec = createRecord(minBuf)
                    if (rec == null) {
                        onError("无法打开麦克风（可能被其他应用占用）")
                        if (!sleepWhileRunning(500L)) break
                        continue
                    }
                    activeRec = rec
                }
                try {
                    if (!started) {
                        rec.startRecording()
                        started = true
                    }
                    readLoop(rec)
                } catch (e: Throwable) {
                    if (running) onError(e.message?.take(48) ?: "录音异常")
                } finally {
                    started = false
                    runCatching { rec?.stop() }
                    runCatching { rec?.release() }
                    rec = null
                    activeRec = null
                }
                if (running && !sleepWhileRunning(300L)) break
            }
        } finally {
            runCatching { rec?.stop() }
            runCatching { rec?.release() }
            activeRec = null
        }
    }

    private fun createRecord(minBuf: Int): AudioRecord? {
        // VOICE_RECOGNITION 由厂商做过语音场景降噪/AGC，比裸 MIC 稳；不支持的机型回退 MIC。
        return tryCreate(MediaRecorder.AudioSource.VOICE_RECOGNITION, minBuf)
            ?: tryCreate(MediaRecorder.AudioSource.MIC, minBuf)
    }

    private fun tryCreate(source: Int, minBuf: Int): AudioRecord? {
        val r = try {
            AudioRecord(
                source, SAMPLE_RATE, CHANNEL_IN, ENCODING, minBuf * 2,
            )
        } catch (_: Throwable) {
            return null
        }
        if (r.state != AudioRecord.STATE_INITIALIZED) {
            runCatching { r.release() }
            return null
        }
        return r
    }

    private fun readLoop(record: AudioRecord) {
        val frame = ShortArray(FRAME_SAMPLES)            // 20ms 一帧
        val preRoll = ArrayDeque<ShortArray>()
        val utterance = ByteArrayOutputStream(INITIAL_PCM_BYTES)

        // 初始底噪给一个很低的估计，阈值先取默认值；等待态会一边听一边学环境底噪。
        var noiseFloor = 0.006f
        var threshold = MIN_THRESHOLD
        var inSpeech = false
        var loudFrames = 0
        var speechStartAt = 0L
        var lastLoudAt = 0L
        var lastLevelAt = 0L
        var smoothLevel = 0f

        while (running) {
            val n = record.read(frame, 0, frame.size)
            if (n <= 0) {
                if (n < 0) break
                continue
            }
            var sum = 0.0
            for (i in 0 until n) {
                val v = frame[i].toDouble()
                sum += v * v
            }
            val rms = (sqrt(sum / n) / 32768.0).toFloat()
            val now = SystemClock.uptimeMillis()

            // 电平反馈（约 60ms 一次，带平滑衰减），安静时也会报 0 附近的值让光球平静下来
            if (now - lastLevelAt >= LEVEL_INTERVAL_MS) {
                lastLevelAt = now
                val raw = (rms / (threshold * 4f)).coerceIn(0f, 1f)
                smoothLevel = if (raw > smoothLevel) (smoothLevel * 0.35f + raw * 0.65f) else (smoothLevel * 0.65f + raw * 0.35f)
                onLevel(smoothLevel)
            }

            if (!inSpeech) {
                // 等待声音：低于阈值的帧拿来跟踪环境底噪，阈值跟着底噪缓慢浮动
                if (rms < threshold) {
                    noiseFloor = noiseFloor * 0.98f + rms * 0.02f
                    threshold = (noiseFloor * THRESHOLD_FACTOR).coerceIn(MIN_THRESHOLD, MAX_THRESHOLD)
                }
                val copy = ShortArray(n)
                System.arraycopy(frame, 0, copy, 0, n)
                preRoll.addLast(copy)
                while (preRoll.size > PRE_ROLL_FRAMES) preRoll.removeFirst()

                if (rms > threshold) loudFrames++ else loudFrames = 0
                if (loudFrames >= ONSET_FRAMES) {
                    // 起音确认：把前滚缓存 + 当前帧一起作为这一句的开头
                    inSpeech = true
                    speechStartAt = now - (loudFrames * FRAME_MS).coerceAtMost(PRE_ROLL_MS)
                    lastLoudAt = now
                    utterance.reset()
                    for (f in preRoll) writeFrame(utterance, f, f.size)
                    preRoll.clear()
                    runCatching { onSpeechStart() }
                }
            } else {
                writeFrame(utterance, frame, n)
                // 迟滞：已经进入说话态后，用更低的门限续命，尾音/轻声不会被当成静音
                if (rms > threshold * HYSTERESIS) lastLoudAt = now
                val dur = now - speechStartAt
                val silent = now - lastLoudAt
                val minSpeechReached = dur >= MIN_SPEECH_MS
                if ((minSpeechReached && silent >= END_SILENCE_MS) || dur >= MAX_UTTERANCE_MS) {
                    val pcm = utterance.toByteArray()
                    inSpeech = false
                    loudFrames = 0
                    utterance.reset()
                    preRoll.clear()
                    // 说完一句后重新开始跟踪底噪（免得刚才的人声把阈值抬高）
                    noiseFloor = (threshold / THRESHOLD_FACTOR).coerceAtMost(MAX_NOISE_FLOOR)
                    smoothLevel = 0f
                    onLevel(0f)
                    if (pcm.size >= MIN_SPEECH_BYTES) runCatching { onUtterance(pcm) }
                }
            }
        }
    }

    private fun writeFrame(out: ByteArrayOutputStream, frame: ShortArray, n: Int) {
        val buf = ByteBuffer.allocate(n * 2).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until n) buf.putShort(frame[i])
        out.write(buf.array(), 0, n * 2)
    }

    private fun sleepWhileRunning(ms: Long): Boolean {
        val end = SystemClock.uptimeMillis() + ms
        while (running && SystemClock.uptimeMillis() < end) {
            runCatching { Thread.sleep(20L) }
        }
        return running
    }

    companion object {
        const val SAMPLE_RATE = 16000
        private const val CHANNEL_IN = AudioFormat.CHANNEL_IN_MONO
        private const val ENCODING = AudioFormat.ENCODING_PCM_16BIT
        private const val FRAME_SAMPLES = 320           // 20ms @16k
        private const val FRAME_MS = 20L
        private const val FRAME_BYTES = FRAME_SAMPLES * 2

        /** 每帧 640 字节，按 20ms 一帧换算成毫秒：字节数 / 32 = 毫秒。 */
        private const val BYTES_PER_MS = SAMPLE_RATE * 2 / 1000

        private const val PRE_ROLL_FRAMES = 13          // ≈260ms 前滚
        private const val PRE_ROLL_MS = PRE_ROLL_FRAMES * FRAME_MS
        private const val ONSET_FRAMES = 5              // 连续 100ms 超过阈值才算「听到」
        private const val END_SILENCE_MS = 1150L        // 说完后静音多久断句
        private const val MIN_SPEECH_MS = 320L          // 至少说这么久才算一句（防咳嗽/碰撞误触）
        private const val MAX_UTTERANCE_MS = 30_000L    // 单句最长
        private const val MIN_SPEECH_BYTES = (MIN_SPEECH_MS * BYTES_PER_MS).toInt()
        private const val INITIAL_PCM_BYTES = FRAME_BYTES * 64

        /** 阈值 = 底噪 × 系数，再夹在 [MIN_THRESHOLD, MAX_THRESHOLD] 之间。 */
        private const val THRESHOLD_FACTOR = 3.2f
        private const val MIN_THRESHOLD = 0.014f
        private const val MAX_THRESHOLD = 0.085f
        private const val MAX_NOISE_FLOOR = 0.03f
        private const val HYSTERESIS = 0.55f            // 说话态续命门限 = 阈值 × 0.55
        private const val LEVEL_INTERVAL_MS = 60L
    }
}
