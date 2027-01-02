package com.seltran.vision.stream

import android.content.Context
import com.seltran.net.ToolOutcome
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * AI 工具：「Seltran视频流看屏工具」（`seltran_video_stream`）。
 *
 * 让模型自己就能把屏幕变成**连续 H.264 视频轨**并拿到可消费的地址，
 * 全程不截图、不抽帧。两条物理隔离的通道：
 *  - `source=virtual`：独立后台虚拟屏（FLAG_OWN_CONTENT_ONLY，绝不镜像主屏），
 *    AI 应用跑在这块屏上，模型实时看这块屏；
 *  - `source=main`：主屏（MediaProjection + MediaCodec 硬编）。
 *
 * 返回的 `h264Url` / `sdpUrl` 可直接交给 go2rtc / mediamtx / live-vlm-webui 等
 * 视频流消费端持续看屏；`rtp` 动作可主动把流推到媒体网关。
 */
object StreamTools {

    const val NAME = "seltran_video_stream"

    fun owns(name: String): Boolean = name == NAME

    private val json = Json { ignoreUnknownKeys = true }

    fun definitionsJson() = buildJsonArray {
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", NAME)
                put("description",
                    "「Seltran视频流看屏工具」：把屏幕当**连续 H.264 视频流**实时送出去给 AI 看，" +
                        "不是截图、不是抽帧。两条物理隔离通道：source=virtual 是独立后台虚拟屏" +
                        "（FLAG_OWN_CONTENT_ONLY，只显示虚拟屏自己的内容，绝不镜像主屏；AI 要操作的应用跑在这块屏上），" +
                        "source=main 是主屏（MediaProjection + MediaCodec 硬编）。" +
                        "与 virtual_screen 共用同一块后台虚拟屏，不会重复建屏、不会顶替屏里的应用。" +
                        "**App 内 AI 自己看屏直接用 action=frame**：一条工具即返回当前实时画面（以图片附上）+ 连续流健康状态" +
                        "（frames/hasCsd/帧龄），零终端、零下载、不需要装 ffmpeg、不需要 wget 拉流解码拼联系表。" +
                        "h264Url/sdpUrl 连续裸流与 90kHz RTP SDP 是给外部视频消费端（go2rtc / mediamtx / live-vlm-webui）用的，" +
                        "也可用 action=rtp 主动推流到网关。" +
                        "「视频流 VLM」消费端在 设置 › 功能模型配置 › 视频流 VLM 配置：action=feed 读取该 VLM 端点并把连续流对接过去，" +
                        "action=status/guide 会回显当前 VLM 配置。" +
                        "流规范化：每个 IDR 前自动补 SPS/PPS、等待关键帧期间丢弃前置增量帧、分辨率变化自动重建、" +
                        "静屏时编码器每 100ms 重复上一帧保活；新端点接入会自动要一个 IDR。action=bitrate 可运行中调主屏码率。" +
                        "action: start | frame | feed | stop | status | stats | rtp | keyframe | bitrate | guide。" +
                        "要实时看屏/盯着界面/连续操作：先 start(source=virtual)（若屏已存在会直接复用），需要看画面就调 frame。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("action", buildJsonObject {
                            put("type", "string")
                            put("description", "frame=直接返回当前实时画面图片+流状态（App 内看屏首选，零终端零下载）/ feed=读取「视频流 VLM」配置并把连续流对接到该 VLM 端点 / start=开启连续流（复用已有屏）/ stop=停止 / status=查询状态、地址与 VLM 配置 / stats=轻量健康指标（fps/kbps/关键帧/丢帧/关键帧年龄）/ rtp=推送到网关 / keyframe=请求关键帧 / bitrate=运行中调主屏码率（bps）/ guide=获取消费端对接命令，默认 status")
                        })
                        put("bitrate_bps", buildJsonObject {
                            put("type", "integer")
                            put("description", "action=bitrate 时的目标码率（300000–12000000），主屏硬编生效")
                        })
                        put("source", buildJsonObject {
                            put("type", "string")
                            put("description", "virtual=独立后台虚拟屏（默认，推荐）/ main=主屏 / all=两条")
                        })
                        put("agent_id", buildJsonObject {
                            put("type", "string")
                            put("description", "后台虚拟屏的 agentId，默认 default")
                        })
                        put("rtp_host", buildJsonObject {
                            put("type", "string")
                            put("description", "action=rtp 时的目标主机（如 127.0.0.1 或网关 IP）")
                        })
                        put("rtp_port", buildJsonObject {
                            put("type", "integer")
                            put("description", "action=rtp 时的目标 UDP 端口（偶数，如 5000）")
                        })
                    })
                })
            })
        })
    }

    fun execute(ctx: Context, argsJson: String): ToolOutcome {
        val args = runCatching {
            json.parseToJsonElement(argsJson.ifBlank { "{}" }) as? JsonObject ?: JsonObject(emptyMap())
        }.getOrDefault(JsonObject(emptyMap()))
        fun str(k: String, def: String): String = args[k]?.jsonPrimitive?.content?.takeIf { it.isNotBlank() } ?: def
        fun int(k: String, def: Int): Int = args[k]?.jsonPrimitive?.content?.toIntOrNull() ?: def

        val action = str("action", "status")
        val source = str("source", LiveScreenStream.SOURCE_VIRTUAL)
        val agentId = str("agent_id", "default")

        return when (action) {
            "start" -> when (source) {
                LiveScreenStream.SOURCE_MAIN -> {
                    if (LiveScreenStream.status(LiveScreenStream.SOURCE_MAIN).optBoolean("ready")) {
                        ToolOutcome("主屏连续视频流已在运行。\n" + LiveScreenStream.status(LiveScreenStream.SOURCE_MAIN).toString(2))
                    } else if (LiveScreenStream.requestMain()) {
                        ToolOutcome(
                            "已发起主屏屏幕捕获授权，请提示用户在系统弹窗点「立即开始 / 下一步」。\n" +
                                "授权成功后主屏连续 H.264 视频流会自动开启，地址见 action=status。\n" +
                                "若想让 AI 看独立后台虚拟屏（不镜像主屏），用 source=virtual。",
                        )
                    } else {
                        ToolOutcome("无法弹授权框：App 不在前台。请让用户打开 Seltran 主界面后重试；或改用 source=virtual（独立后台虚拟屏，无需主屏授权）。")
                    }
                }
                else -> {
                    val ok = LiveScreenStream.startVirtual(ctx, agentId)
                    if (!ok) {
                        ToolOutcome(
                            "独立后台虚拟屏连续流启动失败。请用 screen_capture_status / 特权通道状态排查；" +
                                "后台虚拟屏需要 Shizuku / 无线调试 / Root 之一来建独立 Display。",
                        )
                    } else {
                        val did = LiveScreenStream.virtualDisplayId(agentId)
                        ToolOutcome(
                            "「Seltran视频流看屏工具」已开启：独立后台虚拟屏（不镜像主屏）连续 H.264 视频流正在送出" +
                                (if (did != null) "（displayId=$did，与 virtual_screen 共用同一块屏）" else "") + "。\n" +
                                "**App 内 AI 要看当前画面直接调 action=frame**（返回实时图片+流状态，零终端、不装 ffmpeg、不 wget 拉流）；" +
                                "h264Url/sdpUrl 是给外部视频消费端（go2rtc/mediamtx/live-vlm-webui）用的；" +
                                "「视频流 VLM」端点见下方 vlmConfig，或调 action=feed 对接。\n" +
                                LiveScreenStream.status(LiveScreenStream.SOURCE_VIRTUAL, ctx).toString(2),
                        )
                    }
                }
            }

            "feed" -> {
                // 「视频流 VLM」配置的真实消费方：读取 设置 › 功能模型配置 › 视频流 VLM，
                // 把本机连续 H.264 轨与该 VLM 端点对接（给出 go2rtc/live-vlm-webui 对接参数）。
                val started = LiveScreenStream.startVirtual(ctx, agentId)
                val vlm = LiveScreenStream.vlmConfig(ctx)
                val st = LiveScreenStream.status(LiveScreenStream.SOURCE_VIRTUAL, ctx)
                val h264 = st.optString("h264Url")
                val sdp = st.optString("sdpUrl")
                if (!vlm.optBoolean("configured")) {
                    ToolOutcome(
                        "尚未配置「视频流 VLM」消费端：去 设置 › 功能模型配置 › 视频流 VLM，" +
                            "单独指定一个支持连续视频流的 VLM 端点（如 live-vlm-webui 后端：baseUrl / apiKey / 模型名）。" +
                            "主对话模型只吃 image_url 静态帧，不能当视频流 VLM。\n" +
                            "当前连续流已${if (started) "开启" else "未开启"}，h264Url=$h264，sdpUrl=$sdp。\n" +
                            vlm.toString(2),
                    )
                } else {
                    val base = vlm.optString("baseUrl").trimEnd('/')
                    val model = vlm.optString("model")
                    ToolOutcome(
                        buildString {
                            append("「Seltran视频流看屏工具」已读取「视频流 VLM」配置并就绪对接：\n")
                            append("连续流：streamRunning=$started，h264Url=$h264，sdpUrl=$sdp\n")
                            append("VLM 端点：baseUrl=$base，model=$model，apiKeySet=")
                            append(vlm.optBoolean("apiKeySet")).append("\n")
                            append("对接方式（把连续 H.264 轨直喂该 VLM，不截图不抽帧）：\n")
                            append("1) go2rtc：streams: { seltran: '$h264' } → 浏览器/WebRTC 实时看屏；\n")
                            append("2) live-vlm-webui：把 go2rtc 的 WebRTC 地址接进视频轨输入，后端模型=$model；\n")
                            append("3) 也可 action=rtp 把 90kHz RTP 推到该 VLM 网关，SDP 见上。\n")
                            append("App 内 AI 看当前画面仍用 action=frame（零终端零下载）；")
                            append("严禁终端 wget 8890/8891 或装 ffmpeg 拼联系表。")
                        },
                    )
                }
            }

            "frame", "view", "snapshot" -> {
                // 复用同一块虚拟屏，一条工具直接把实时画面（PNG）+ 连续流健康状态回传给模型。
                // 彻底替代「终端 wget 8891 → 装 ffmpeg → 解码抽帧 → 拼联系表」的绕路。
                val ok = LiveScreenStream.startVirtual(ctx, agentId)
                val st = kotlinx.coroutines.runBlocking {
                    com.seltran.shower.ShowerScreen.screenshotDetailed(ctx, agentId)
                }
                val bytes = st.bytes
                if (bytes == null) {
                    ToolOutcome(
                        "「Seltran视频流看屏工具」实时画面获取失败：" + st.detail +
                            "\n连续流状态：" + LiveScreenStream.status().toString(2),
                    )
                } else {
                    val b64 = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
                    val stStream = LiveScreenStream.status(LiveScreenStream.SOURCE_VIRTUAL)
                    val did = LiveScreenStream.virtualDisplayId(agentId)
                    ToolOutcome(
                        buildString {
                            append("「Seltran视频流看屏工具」实时画面（来自同一条连续视频流通道")
                            if (did != null) append("，displayId=$did")
                            append("，${st.width}x${st.height}，来源：${st.source}，PNG）\n")
                            append("连续流健康状态：frames=").append(stStream.optLong("frames"))
                            append(" / hasCsd=").append(stStream.optBoolean("hasCsd"))
                            append(" / lastFrameAgeMs=").append(stStream.optLong("lastFrameAgeMs"))
                            append(" / ").append(stStream.optString("h264Url"))
                            append(" / startVirtual=").append(ok)
                            append("\n画面已作为图片附在本条消息后面，请直接看图判断，不要说「一片黑」或「没有画面」。")
                            append("App 内自己看屏用本动作即可，严禁在终端 wget 拉流 / 安装 ffmpeg 解码 / 拼联系表；")
                            append("h264Url/sdpUrl 只在需要把连续视频轨交给外部视频消费端时才用。")
                        },
                        imageBase64 = b64,
                    )
                }
            }

            "stop" -> {
                LiveScreenStream.stop(source, releaseCapture = true)
                ToolOutcome("已停止「Seltran视频流看屏工具」的 $source 通道。\n" + LiveScreenStream.status().toString(2))
            }

            "rtp" -> {
                val host = str("rtp_host", "127.0.0.1")
                val port = int("rtp_port", 5000)
                val msg = LiveScreenStream.startRtp(source, host, port)
                ToolOutcome("$msg\nSDP：${LiveScreenStream.status(source).optString("sdpUrl")}\n" +
                    "把该 SDP 交给网关 / VLM 视频消费端即可 continuous 看屏。")
            }

            "keyframe" -> {
                val ok = LiveScreenStream.requestKeyFrame(source)
                ToolOutcome(if (ok) "已请求 $source 通道立刻输出 IDR 关键帧，新接入的 AI 端点可立即解码。"
                            else "$source 通道未就绪，无法请求关键帧。")
            }

            "stats" -> {
                val st = LiveScreenStream.status(source)
                ToolOutcome(
                    "「Seltran视频流看屏工具」$source 健康指标：\n" +
                        "ready=${st.optBoolean("ready")} fps=${st.optInt("fps")} kbps=${st.optInt("kbps")} " +
                        "frames=${st.optLong("frames")} keyFrames=${st.optLong("keyFrames")} " +
                        "droppedDelta=${st.optLong("droppedDelta")} clients=${st.optInt("clients")} " +
                        "lastFrameAgeMs=${st.optLong("lastFrameAgeMs")} lastKeyFrameAgeMs=${st.optLong("lastKeyFrameAgeMs")} " +
                        "awaitingKeyFrame=${st.optBoolean("awaitingKeyFrame")} " +
                        "${st.optInt("width")}x${st.optInt("height")}" +
                        (st.optString("stopReason").takeIf { it.isNotBlank() }?.let { " stopReason=$it" } ?: ""),
                )
            }

            "bitrate" -> {
                val bps = int("bitrate_bps", 3_000_000)
                val applied = LiveScreenStream.setBitrate(source, bps)
                ToolOutcome(
                    if (applied > 0) "主屏编码器码率已调整为 ${applied / 1000} kbps（请求 $bps bps，clamp 300k–12000k）。"
                    else "$source 通道没有可调码率的硬编器（仅 source=main 的主屏硬编生效）。",
                )
            }

            "guide" -> ToolOutcome(
                "「Seltran视频流看屏工具」正确入口：\n" +
                    "① App 内（本对话）AI 看当前画面：调 action=frame（一条工具返回实时画面图片+流状态），" +
                    "若当前会话工具表还没有 frame 动作，就用 virtual_screen_capture 直接看虚拟屏画面 —— 两者都是零终端、零下载。" +
                    "② 真正把连续视频轨「直喂 AI」：把下面的 h264Url / sdpUrl 交给外部视频 VLM 消费端" +
                    "（go2rtc / mediamtx → live-vlm-webui，接支持视频流输入的模型后端），本对话模型只接受 image_url 静态帧、不吃视频轨。" +
                    "③ 严禁为了看屏在终端 wget 8890/8891、安装 ffmpeg 解码、或抓帧拼时间序列联系表。\n" +
                    "④ 「视频流 VLM」消费端在 设置 › 功能模型配置 › 视频流 VLM 配置；action=feed 读取该端点并给出连续流对接参数，status/guide 回显 vlmConfig。\n" +
                    LiveScreenStream.aiFeedGuide(ctx = ctx).toString(2),
            )

            else -> ToolOutcome(
                "「Seltran视频流看屏工具」状态：\n" + LiveScreenStream.status(ctx = ctx).toString(2) +
                    "\n\n【App 内 AI 看当前画面的正确入口】调 action=frame（实时画面图片+流状态）；" +
                    "若本会话工具表还没有 frame 动作，就用 virtual_screen_capture 直接看虚拟屏画面（只截虚拟屏、绝不截主屏）。" +
                    "严禁 wget 8890/8891、装 ffmpeg 解码或抓帧拼联系表。" +
                    "下面的 h264Url/sdpUrl 是给外部视频 VLM 消费端（go2rtc/mediamtx→live-vlm-webui）直喂连续视频轨用的，本对话模型只吃 image_url 静态帧；" +
                    "该 VLM 端点在 设置 › 功能模型配置 › 视频流 VLM 配置，action=feed 读取并对接。\n" +
                    LiveScreenStream.aiFeedGuide(ctx = ctx).toString(2),
            )
        }
    }
}
