package com.seltran.net

import android.content.Context
import android.util.Base64
import com.seltran.core.model.FunctionModelRoute
import com.seltran.core.model.SeltranCustomProviderRepository
import com.seltran.core.model.SeltranFunctionModelConfigRepository
import com.seltran.core.model.SeltranFunctionType
import com.seltran.data.ModelConfig
import com.seltran.data.WorkspaceManager
import kotlinx.coroutines.flow.first
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * 模型能力自助 Broker —— 让 AI 像在「模型配置」里一样，拉取并使用**自己配过的全部模型**。
 *
 * ## 为什么需要这一层
 * 原先每个工具只读自己那一项写死的绑定：`image_gen` 只会读 IMAGE_GEN、`video_gen` 只会读
 * VIDEO_GEN、`speak` 只会读当前 TTS 源…… AI 在任务里需要某个能力、或需要非标准的参数/端点时，
 * 既**看不到自己到底配过哪些模型**，也**没有通道去调一个固定工具不支持的端点/参数**，
 * 只能退回「去设置里配」或干脆瞎试终端。
 *
 * 本模块给 AI 两个一等公民工具：
 *  - [MY_MODELS]：一次性盘点本机所有已配置模型（主模型 / 已保存档案 / 14 项功能绑定 /
 *    STT / TTS / 声音克隆 / 自定义服务商），API Key 一律脱敏，每条带一个可直接引用的 `target`；
 *  - [MODEL_CALL]：通用模型端点调用，可 `target` 选已配模型、也可完全自定义
 *    `base_url` / `path` / `api_key` / `model` / `method` / `headers` / `body`，
 *    返回文本 / 图片（直接附图给模型）/ 音频（存工作区）；可选 `save_as` 把自定义端点与参数
 *    持久化成某功能的绑定，供固定工具下次直接复用。
 *
 * 安全边界：绝不把完整 API Key 回显进对话上下文（只回 `keySet` + 脱敏片段）；
 * `save_as` 白名单只接受 [SeltranFunctionType]，不写任意 SharedPreferences 键。
 */
object ModelBrokerTools {

    const val MY_MODELS = "my_models"
    const val MODEL_CALL = "model_call"

    private val OWNED = setOf(MY_MODELS, MODEL_CALL)
    fun owns(name: String): Boolean = name in OWNED

    private val http = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(300, TimeUnit.SECONDS)
        .writeTimeout(120, TimeUnit.SECONDS)
        .build()

    fun definitionsJson(): List<kotlinx.serialization.json.JsonElement> = listOf(
        buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", MY_MODELS)
                put("description",
                    "盘点你自己（这台设备上）已经配置的**全部模型与端点**，别再瞎猜或去终端找。" +
                        "包括：主模型、已保存的模型档案、功能模型配置里的每一项（视觉/生图/生视频/翻译/视频流 VLM 等）、" +
                        "语音识别 STT、语音合成 TTS、声音克隆、以及用户自建的服务商。" +
                        "API Key 已脱敏，不会泄露。每条都带一个 `target` 标识，可直接传给 model_call 使用。" +
                        "【何时用】任务需要某个能力、但你不确定有没有配对应的模型/工具，或固定工具参数不够用时，" +
                        "先调 my_models(action=list) 看自己手上有哪些牌，再决定用哪个；" +
                        "action=list 盘点全部 / action=function 看某一功能详情（type=IMAGE_GEN 等） / action=wired 只看已接线的功能。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("action", buildJsonObject {
                            put("type", "string")
                            put("description", "list=盘点全部（默认）/ function=单个功能详情 / wired=只看已接线的功能")
                        })
                        put("type", buildJsonObject {
                            put("type", "string")
                            put("description", "action=function 时的功能枚举名，如 IMAGE_GEN / VIDEO_GEN / IMAGE_RECOGNITION / VIDEO_STREAM_VLM / TRANSLATION")
                        })
                    })
                })
            })
        },
        buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", MODEL_CALL)
                put("description",
                    "通用模型端点调用：用你自己配置的任意模型，或直接自定义端点与参数发起请求，不受固定工具参数限制。" +
                        "两种用法：① 传 `target`（取自 my_models 的标识，如 func:IMAGE_GEN / func:VIDEO_STREAM_VLM / voice:stt / profile:xxx / global），" +
                        "自动用该模型已配的 base_url/api_key/model；② 完全自定义 `base_url` + `path` + `body`（必要时给 api_key/model/headers），" +
                        "发任何 OpenAI 兼容端点（/chat/completions、/images/generations、/videos、/audio/speech、/audio/transcriptions …）或自定义路径。" +
                        "`body` 是任意 JSON 对象，可写该端点支持的**任何参数**（固定工具没暴露的也能写）；" +
                        "返回文本、图片（直接附图给你看）或音频（存工作区给路径）。" +
                        "可加 `save_as`（如 IMAGE_GEN）把这次自定义端点与参数保存成该功能的绑定，之后固定工具也能直接用。" +
                        "【何时用】固定工具（image_gen/video_gen/vision/translate/speak）不支持你要的端点或参数时，直接用本工具；" +
                        "不确定有哪些模型可先调 my_models。严禁为了调模型去终端 wget/curl 或装第三方 CLI。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("target", buildJsonObject {
                            put("type", "string")
                            put("description", "取自 my_models 的 target 标识；省略则用主模型。给定后自动解析其 base_url/api_key/model，仍可被下方字段覆盖")
                        })
                        put("base_url", buildJsonObject { put("type", "string"); put("description", "自定义 API 基址，覆盖 target 的基址；纯主机名会自动补 /v1，已带路径则直接拼") })
                        put("path", buildJsonObject {
                            put("type", "string")
                            put("description", "API 路径，如 /chat/completions、/images/generations、/videos、/audio/speech、/audio/transcriptions；也可给完整 http(s) URL；默认按 body 推断")
                        })
                        put("api_key", buildJsonObject { put("type", "string"); put("description", "自定义 API Key，覆盖 target；省略则用该 target 或主模型的密钥") })
                        put("model", buildJsonObject { put("type", "string"); put("description", "模型名，覆盖 target；省略则用该 target 或主模型的模型名") })
                        put("method", buildJsonObject { put("type", "string"); put("description", "POST（默认）或 GET") })
                        put("headers", buildJsonObject { put("type", "object"); put("description", "额外的 HTTP 请求头（JSON 对象，如 {\"X-Trace\":\"1\"}）") })
                        put("body", buildJsonObject {
                            put("type", "object")
                            put("description", "任意 JSON 请求体，可写该端点的全部参数（如 prompt/messages/size/n/seconds/voice/response_format/temperature 等）；省略时按 path 构造最小默认体")
                        })
                        put("prompt", buildJsonObject {
                            put("type", "string")
                            put("description", "body 省略时的默认提示词/输入文本（生图、生视频、朗读、聊天通用）")
                        })
                        put("save_as", buildJsonObject {
                            put("type", "string")
                            put("description", "可选：把本次解析出的 base_url/api_key/model 与 body 里的额外参数保存为指定功能绑定（如 IMAGE_GEN / VIDEO_GEN / IMAGE_RECOGNITION），供固定工具下次复用")
                        })
                    })
                })
            })
        },
    )

    suspend fun execute(
        context: Context,
        name: String,
        argsJson: String,
        global: ModelConfig?,
    ): ToolOutcome = when (name) {
        MY_MODELS -> inventory(context, global, argsJson)
        MODEL_CALL -> call(context, global, argsJson)
        else -> ToolOutcome("未知模型工具：$name")
    }

    // ==================== my_models ====================

    private fun inventory(context: Context, global: ModelConfig?, argsJson: String): ToolOutcome {
        val args = runCatching { JSONObject(argsJson.ifBlank { "{}" }) }.getOrDefault(JSONObject())
        val action = args.optString("action", "list").ifBlank { "list" }.lowercase()
        val typeArg = args.optString("type", "").trim()
        val root = JSONObject().put("ok", true)

        root.put("global", global?.let {
            JSONObject()
                .put("target", "global")
                .put("url", it.url)
                .put("model", it.model)
                .put("key", maskKey(it.key))
                .put("keySet", it.key.isNotBlank())
        } ?: JSONObject().put("target", "global").put("configured", false))

        // 已保存档案
        val profiles = runCatching {
            loadProfiles(context)?.let { list ->
                JSONArray().apply {
                    list.forEach { p ->
                        put(JSONObject()
                            .put("target", "profile:${p.id}")
                            .put("name", p.name)
                            .put("url", p.url)
                            .put("model", p.model)
                            .put("key", maskKey(p.key))
                            .put("keySet", p.key.isNotBlank()))
                    }
                }
            }
        }.getOrNull()
        if (profiles != null) root.put("profiles", profiles)

        // 14 项功能绑定（逐项给出「真实生效」的端点，而不是只给绑定原值）
        val repo = runCatching { SeltranFunctionModelConfigRepository(context) }.getOrNull()
        val funArr = JSONArray()
        SeltranFunctionType.values().forEach { t ->
            val b = repo?.getBinding(t)
            val resolved = runCatching { MediaApi.endpoint(context, t, global) }.getOrNull()
            funArr.put(JSONObject()
                .put("target", "func:${t.name}")
                .put("type", t.name)
                .put("label", t.label)
                .put("desc", t.desc)
                .put("independent", b != null && !b.useGlobal &&
                    (b.model.isNotBlank() || b.baseUrl.isNotBlank() || b.apiKey.isNotBlank()))
                .put("wired", FunctionModelRoute.isWired(t))
                .put("consumer", FunctionModelRoute.consumerOf(t) ?: JSONObject.NULL)
                .put("url", resolved?.baseUrl.orEmpty())
                .put("model", resolved?.model.orEmpty())
                .put("key", maskKey(resolved?.apiKey.orEmpty()))
                .put("keySet", !resolved?.apiKey.isNullOrBlank())
                .put("ready", resolved?.ready == true)
                .put("extraParams", b?.extraParams.orEmpty()))
        }

        val shown = when {
            action == "wired" -> JSONArray().apply {
                for (i in 0 until funArr.length()) {
                    val o = funArr.getJSONObject(i)
                    if (o.optBoolean("wired")) put(o)
                }
            }
            action == "function" && typeArg.isNotBlank() -> {
                val match = runCatching { SeltranFunctionType.valueOf(typeArg.uppercase()) }.getOrNull()
                if (match == null) {
                    return ToolOutcome("未知功能类型：$typeArg。可选：" +
                        SeltranFunctionType.values().joinToString(" / ") { it.name })
                }
                JSONArray().apply {
                    for (i in 0 until funArr.length()) {
                        val o = funArr.getJSONObject(i)
                        if (o.optString("type") == match.name) put(o)
                    }
                }
            }
            else -> funArr
        }
        root.put("functions", shown)

        // 语音：STT / TTS / 声音克隆
        val voice = JSONObject()
        runCatching {
            val (sttUrl, sttKey, sttModel) = com.seltran.voicepet.core.VoiceServiceCfg.sttResolved(context)
            voice.put("stt", JSONObject()
                .put("target", "voice:stt")
                .put("url", sttUrl)
                .put("model", sttModel)
                .put("key", maskKey(sttKey))
                .put("keySet", sttKey.isNotBlank())
                .put("ready", com.seltran.voicepet.core.VoiceServiceCfg.sttReady(context)))
        }.onFailure { voice.put("stt", JSONObject().put("error", it.message ?: "读取失败")) }

        runCatching {
            val src = com.seltran.voicepet.core.TtsPrefs.getSource(context)
            val pid = com.seltran.voicepet.core.TtsProviderPrefs.getProvider(context)
            val def = com.seltran.voicepet.core.TtsProviders.byId(pid)
            val cfg = com.seltran.voicepet.core.TtsProviderPrefs.getConfig(context, pid)
            val fields = JSONObject()
            cfg.fields.forEach { (k, v) ->
                val secret = def?.fields?.firstOrNull { it.key == k }?.secret == true ||
                    k.contains("key", true) || k.contains("secret", true) || k.contains("token", true)
                fields.put(k, if (secret) maskKey(v) else v)
            }
            voice.put("tts", JSONObject()
                .put("target", "voice:tts")
                .put("source", src)
                .put("provider", pid)
                .put("providerName", def?.name.orEmpty())
                .put("baseUrl", def?.defaultBaseUrl.orEmpty())
                .put("model", cfg.model)
                .put("voice", cfg.voice)
                .put("cloneEnabled", cfg.cloneEnabled)
                .put("customVoices", cfg.customVoices.size)
                .put("fields", fields))
            if (cfg.cloneEnabled || cfg.customVoices.isNotEmpty()) {
                voice.put("voiceClone", JSONObject()
                    .put("target", "voice:clone")
                    .put("provider", pid)
                    .put("enabled", cfg.cloneEnabled)
                    .put("registeredVoices", JSONArray().apply {
                        cfg.customVoices.forEach { cv ->
                            put(JSONObject()
                                .put("name", cv.name)
                                .put("registeredId", cv.registeredId)
                                .put("cloneText", cv.cloneText))
                        }
                    }))
            }
        }.onFailure { voice.put("tts", JSONObject().put("error", it.message ?: "读取失败")) }
        root.put("voice", voice)

        // 用户自建服务商
        val customArr = JSONArray()
        runCatching {
            SeltranCustomProviderRepository(context).loadAll().forEach { p ->
                customArr.put(JSONObject()
                    .put("target", "custom:${p.id}")
                    .put("name", p.name)
                    .put("baseUrl", p.baseUrl)
                    .put("defaultModel", p.defaultModel))
            }
        }
        if (customArr.length() > 0) root.put("customProviders", customArr)

        root.put("usage",
            "需要某能力却没有对应固定工具、或固定工具参数不够时：" +
                "先选上面一条 target，再调 model_call(target=..., path=..., body={...})；" +
                "也可完全自定义 base_url/path/api_key/model/headers/body 直连任意端点；" +
                "想让固定工具以后也用它，加 save_as=<功能枚举名> 保存绑定。API Key 一律脱敏，不会出现在对话里。")

        return ToolOutcome(root.toString(2))
    }

    // ==================== model_call ====================

    private data class Resolved(
        val url: String,
        val key: String,
        val model: String,
        val extraParams: String,
        val label: String,
        val defaultPath: String = "/chat/completions",
    )

    private fun call(context: Context, global: ModelConfig?, argsJson: String): ToolOutcome {
        val args = runCatching { JSONObject(argsJson.ifBlank { "{}" }) }.getOrElse {
            return ToolOutcome("model_call 参数不是合法 JSON：${it.message?.take(80)}")
        }
        fun s(k: String): String = args.optString(k, "").trim()
        val target = s("target")

        // 1) 解析 target → 三元组 + 自定义参数
        val resolved = resolveTarget(context, global, target)
        val baseUrl = s("base_url").ifBlank { resolved.url }
        val apiKey = s("api_key").ifBlank { resolved.key }
        val model = s("model").ifBlank { resolved.model }

        // 2) 请求体：显式 body 优先；否则按 path 构造最小默认体
        val bodyObj = runCatching {
            val raw = args.opt("body")
            when (raw) {
                is JSONObject -> raw
                is String -> JSONObject(raw)
                else -> null
            }
        }.getOrNull()
        val prompt = s("prompt")
        val path = s("path").ifBlank { resolved.defaultPath }
        val body = bodyObj ?: defaultBody(path, prompt, model)

        // 默认体也不会自动带 model 时（自定义 body）补一个，除非调用方故意不想要
        if (!body.has("model") && model.isNotBlank()) body.put("model", model)
        // 合并该 target 上持久化的自定义参数（body 显式字段优先于 extraParams）
        mergeJsonObjects(body, resolved.extraParams)

        // 3) URL：完整 URL 直接用；否则按 base_url + path 拼（与 MediaApi.Endpoint.url 同语义）
        val url = resolveUrl(baseUrl, path, body)
        if (url.isBlank()) return ToolOutcome(
            "缺少端点地址：请给 target（取自 my_models）、base_url，或先在设置 › 模型配置里配好主模型。")
        if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) {
            return ToolOutcome("端点地址必须以 http:// 或 https:// 开头：$url")
        }

        // 4) 请求头
        val method = s("method").uppercase().ifBlank { "POST" }
        val builder = Request.Builder().url(url)
        if (apiKey.isNotBlank()) builder.addHeader("Authorization", "Bearer $apiKey")
        runCatching {
            val h = args.opt("headers")
            val ho = when (h) {
                is JSONObject -> h
                is String -> JSONObject(h)
                else -> null
            }
            ho?.keys()?.forEach { k -> builder.addHeader(k, ho.optString(k, "")) }
        }
        val request = if (method == "GET") {
            builder.get().build()
        } else {
            builder.post(body.toString().toRequestBody("application/json; charset=utf-8".toMediaType())).build()
        }

        val resp = runCatching { http.newCall(request).execute() }.getOrElse {
            return ToolOutcome("调用模型端点失败（${url}）：${it.message ?: it.javaClass.simpleName}")
        }
        val contentType = resp.header("Content-Type").orEmpty()
        val bytes = resp.body?.bytes() ?: ByteArray(0)
        val ok = resp.isSuccessful
        resp.close()

        // 5) 可选 save_as：把本次端点与参数持久化为功能绑定
        val savedNote = s("save_as").let { saveAs ->
            if (saveAs.isBlank()) ""
            else {
                val type = runCatching { SeltranFunctionType.valueOf(saveAs.uppercase()) }.getOrNull()
                if (type == null) {
                    "\n⚠ save_as 功能名无效：$saveAs（可选：" +
                        SeltranFunctionType.values().joinToString(" / ") { it.name } + "）"
                } else if (baseUrl.isBlank() || model.isBlank()) {
                    "\n⚠ save_as 需要能解析出 base_url 与 model，未保存"
                } else {
                    // 保存 body 里除 model 外的字段作为 extraParams，供固定工具合并
                    val extra = JSONObject(body.toString())
                    extra.remove("model")
                    val extraStr = if (extra.length() == 0) "" else extra.toString()
                    runCatching {
                        SeltranFunctionModelConfigRepository(context).setBinding(
                            type,
                            com.seltran.core.model.SeltranFunctionModelBinding(
                                useGlobal = false,
                                model = model,
                                baseUrl = baseUrl,
                                apiKey = apiKey,
                                extraParams = extraStr,
                            ),
                        )
                        "\n✓ 已把本次端点与参数保存为「${type.label}」的独立绑定，固定工具下次直接生效"
                    }.getOrElse { "\n⚠ save_as 保存失败：${it.message}" }
                }
            }
        }

        val prefix = buildString {
            append("model_call（${resolved.label} · $model · HTTP ${resp.code}）\n")
            append("端点：$url")
            if (apiKey.isNotBlank()) append(" · 鉴权：Bearer ${maskKey(apiKey)}")
            append(savedNote)
            append("\n")
        }

        return interpretResponse(context, prefix, ok, contentType, bytes, resp.code)
    }

    /** 解析 target 到真实端点。target 为空时回落主模型。 */
    private fun resolveTarget(context: Context, global: ModelConfig?, target: String): Resolved {
        val gUrl = global?.url.orEmpty()
        val gKey = global?.key.orEmpty()
        val gModel = global?.model.orEmpty()
        if (target.isBlank()) return Resolved(gUrl, gKey, gModel, "", "主模型")
        val parts = target.split(":", limit = 2)
        return when (parts[0].lowercase()) {
            "global" -> Resolved(gUrl, gKey, gModel, "", "主模型")
            "func" -> {
                val t = runCatching { SeltranFunctionType.valueOf(parts[1].uppercase()) }.getOrNull()
                    ?: return Resolved(gUrl, gKey, gModel, "", "未知功能($target)")
                val b = runCatching { SeltranFunctionModelConfigRepository(context).getBinding(t) }.getOrNull()
                val ep = runCatching { MediaApi.endpoint(context, t, global) }.getOrNull()
                val defPath = defaultPathFor(t)
                Resolved(
                    ep?.baseUrl.orEmpty(), ep?.apiKey.orEmpty(), ep?.model.orEmpty(),
                    b?.extraParams.orEmpty(), "功能·${t.label}", defPath,
                )
            }
            "profile" -> {
                val id = parts.getOrNull(1).orEmpty().toLongOrNull() ?: -1L
                val p = runCatching {
                    loadProfiles(context)?.firstOrNull { it.id == id }
                }.getOrNull()
                Resolved(p?.url.orEmpty(), p?.key.orEmpty(), p?.model.orEmpty(), "",
                    p?.name?.ifBlank { "档案" } ?: "档案($target)")
            }
            "voice" -> when (parts.getOrNull(1)?.lowercase()) {
                "stt" -> {
                    val (u, k, m) = runCatching { com.seltran.voicepet.core.VoiceServiceCfg.sttResolved(context) }
                        .getOrDefault(Triple("", "", ""))
                    Resolved(u, k, m, "", "语音识别 STT", "/audio/transcriptions")
                }
                "tts", "clone" -> {
                    val pid = runCatching { com.seltran.voicepet.core.TtsProviderPrefs.getProvider(context) }
                        .getOrDefault("edge")
                    val def = com.seltran.voicepet.core.TtsProviders.byId(pid)
                    val cfg = runCatching { com.seltran.voicepet.core.TtsProviderPrefs.getConfig(context, pid) }
                        .getOrNull()
                    val key = cfg?.fields?.entries?.firstOrNull { (k, _) ->
                        k.contains("key", true) || k.contains("token", true) || k.contains("secret", true)
                    }?.value.orEmpty()
                    Resolved(def?.defaultBaseUrl.orEmpty(), key, cfg?.model.orEmpty(), "",
                        if (parts[1].equals("clone", true)) "声音克隆·${def?.name.orEmpty()}"
                        else "语音合成·${def?.name.orEmpty()}", "/audio/speech")
                }
                else -> Resolved(gUrl, gKey, gModel, "", "未知语音目标($target)")
            }
            "custom" -> {
                val id = parts.getOrNull(1).orEmpty()
                val p = runCatching {
                    SeltranCustomProviderRepository(context).loadAll().firstOrNull { it.id == id }
                }.getOrNull()
                Resolved(p?.baseUrl.orEmpty(), gKey, p?.defaultModel.orEmpty(), "",
                    p?.name?.ifBlank { "自建服务商" } ?: "自建服务商($target)")
            }
            else -> Resolved(gUrl, gKey, gModel, "", "未知目标($target)")
        }
    }

    /** 各功能的默认 OpenAI 兼容路径（AI 省略 path 时按 target 推断）。 */
    private fun defaultPathFor(t: SeltranFunctionType): String = when (t) {
        SeltranFunctionType.IMAGE_GEN -> "/images/generations"
        SeltranFunctionType.VIDEO_GEN -> "/videos"
        SeltranFunctionType.AUDIO_RECOGNITION -> "/audio/transcriptions"
        else -> "/chat/completions"
    }

    /** 与 MediaApi.Endpoint.url 同语义：基址已带路径就直接拼，纯主机名补 /v1。 */
    private fun resolveUrl(baseUrl: String, path: String, body: JSONObject): String {
        val p = path.trim()
        if (p.startsWith("http://", true) || p.startsWith("https://", true)) return p
        val b = baseUrl.trim().trimEnd('/')
        if (b.isBlank()) return ""
        val hasPath = runCatching { java.net.URI(b).path?.trim('/')?.isNotEmpty() == true }
            .getOrDefault(b.count { it == '/' } > 2)
        val suffix = if (p.isNotBlank()) {
            if (p.startsWith("/")) p else "/$p"
        } else inferPath(body)
        return if (hasPath) b + suffix else "$b/v1$suffix"
    }

    private fun inferPath(body: JSONObject): String = when {
        body.has("messages") || body.has("prompt") && !body.has("n") && !body.has("size") ->
            if (body.has("input") || body.has("voice")) "/audio/speech" else "/chat/completions"
        body.has("seconds") || body.has("duration") -> "/videos"
        body.has("input") && body.has("voice") -> "/audio/speech"
        body.has("file") || body.has("audio") -> "/audio/transcriptions"
        else -> "/chat/completions"
    }

    private fun defaultBody(path: String, prompt: String, model: String): JSONObject {
        val p = path.lowercase()
        val text = prompt.ifBlank { "ping" }
        return JSONObject().apply {
            if (model.isNotBlank()) put("model", model)
            when {
                "/images/generations" in p || "/images/" in p -> {
                    put("prompt", text); put("n", 1); put("size", "1024x1024"); put("response_format", "b64_json")
                }
                "/videos" in p -> {
                    put("prompt", text); put("seconds", "4"); put("size", "1280x720")
                }
                "/audio/speech" in p || "/speech" in p -> {
                    put("input", text); put("voice", "alloy"); put("response_format", "mp3")
                }
                "/audio/transcriptions" in p || "/transcriptions" in p -> {
                    put("file", text) // 需调用方在 body 里给真实音频，这里仅提示结构
                }
                else -> {
                    put("stream", false)
                    put("messages", JSONArray().put(JSONObject().put("role", "user").put("content", text)))
                }
            }
        }
    }

    /** 把 extraParams(JSON 对象字符串) 合进 body，body 已有字段优先。 */
    private fun mergeJsonObjects(body: JSONObject, extra: String) {
        if (extra.isBlank()) return
        runCatching {
            val eo = JSONObject(extra)
            eo.keys().forEach { k ->
                if (!body.has(k)) body.put(k, eo.opt(k))
            }
        }
    }

    /** 解析响应：文本 / 图片（直接附图）/ 音频（存工作区）。 */
    private fun interpretResponse(
        context: Context,
        prefix: String,
        ok: Boolean,
        contentType: String,
        bytes: ByteArray,
        code: Int,
    ): ToolOutcome {
        if (bytes.isEmpty()) return ToolOutcome(prefix + (if (ok) "（空响应）" else "（错误空响应）"))

        val mime = contentType.substringBefore(';').trim().lowercase()
        // 二进制图片：直接附图给模型
        if (mime.startsWith("image/") || looksLikeImage(bytes)) {
            val ext = if (mime == "image/png" || bytes.isPng()) "png" else "jpg"
            val name = "model_call-${System.currentTimeMillis()}.$ext"
            runCatching { WorkspaceManager.writeBytes(context, name, bytes) }
            val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
            return ToolOutcome(prefix + "已返回图片（${bytes.size / 1024} KB，存为 $name），画面见附图。", b64)
        }
        // 二进制音频：保存工作区，返回路径
        if (mime.startsWith("audio/") || looksLikeAudio(bytes)) {
            val ext = when {
                mime.contains("wav") -> "wav"
                mime.contains("ogg") -> "ogg"
                mime.contains("flac") -> "flac"
                else -> "mp3"
            }
            val name = "model_call-${System.currentTimeMillis()}.$ext"
            val path = runCatching { WorkspaceManager.writeBytes(context, name, bytes) }.getOrNull()
                ?: runCatching {
                    val dir = File(context.filesDir, "workspace"); if (!dir.isDirectory) dir.mkdirs()
                    val f = File(dir, name); f.writeBytes(bytes); f.absolutePath
                }.getOrDefault("（保存失败）")
            return ToolOutcome(prefix + "已返回音频（${bytes.size / 1024} KB），保存到：$path")
        }

        val text = runCatching { String(bytes, Charsets.UTF_8) }.getOrDefault("")
        // JSON：提取可读内容，或把 b64_json/url 里的图片解出来附图
        val parsed = runCatching { JSONObject(text) }.getOrNull()
        if (parsed != null) {
            if (parsed.has("error")) {
                return ToolOutcome(prefix + "端点返回错误：\n" + parsed.opt("error").toString().take(1200))
            }
            // 图片生成：data[0].b64_json 或 url
            val first = parsed.optJSONArray("data")?.optJSONObject(0)
            val b64 = first?.optString("b64_json", "").orEmpty()
            if (b64.isNotBlank()) {
                val img = runCatching { Base64.decode(b64, Base64.NO_WRAP) }.getOrNull()
                if (img != null) {
                    val name = "model_call-${System.currentTimeMillis()}.png"
                    runCatching { WorkspaceManager.writeBytes(context, name, img) }
                    return ToolOutcome(prefix + "已生成图片（存为 $name），画面见附图。",
                        Base64.encodeToString(img, Base64.NO_WRAP))
                }
            }
            val imgUrl = first?.optString("url", "").orEmpty()
            if (imgUrl.startsWith("http", true)) {
                val img = runCatching { downloadBinary(imgUrl) }.getOrNull()
                if (img != null && looksLikeImage(img)) {
                    val name = "model_call-${System.currentTimeMillis()}.png"
                    runCatching { WorkspaceManager.writeBytes(context, name, img) }
                    return ToolOutcome(prefix + "已生成图片（存为 $name），画面见附图。",
                        Base64.encodeToString(img, Base64.NO_WRAP))
                }
            }
            // 文本回复
            val content = parsed.optJSONArray("choices")?.optJSONObject(0)
                ?.optJSONObject("message")?.optString("content", "").orEmpty()
            val fallback = when {
                content.isNotBlank() -> content
                parsed.has("id") -> "已创建任务 id=${parsed.optString("id")}（若为视频生成，稍后用 GET 查询该 id 的状态）"
                parsed.has("output") -> parsed.opt("output").toString()
                else -> text
            }
            return ToolOutcome(prefix + fallback.take(6000))
        }
        return ToolOutcome(prefix + text.take(6000))
    }

    private fun downloadBinary(url: String): ByteArray {
        val req = Request.Builder().url(url).get().build()
        http.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) throw IllegalStateException("HTTP ${resp.code}")
            return resp.body?.bytes() ?: throw IllegalStateException("空响应")
        }
    }

    /** API Key 脱敏：只露头尾，绝不把完整密钥送进模型上下文。 */
    private fun maskKey(k: String): String = when {
        k.isBlank() -> ""
        k.length <= 8 -> "***"
        else -> k.take(4) + "…" + k.takeLast(4)
    }

    private fun ByteArray.isPng(): Boolean =
        size > 8 && this[0] == 0x89.toByte() && this[1] == 'P'.code.toByte() &&
            this[2] == 'N'.code.toByte() && this[3] == 'G'.code.toByte()

    private fun looksLikeImage(b: ByteArray): Boolean =
        b.isPng() || (b.size > 3 && b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte()) ||
            (b.size > 12 && b.copyOfRange(8, 12).toString(Charsets.US_ASCII) == "WEBP") ||
            (b.size > 6 && b.copyOfRange(0, 6).toString(Charsets.US_ASCII).startsWith("GIF8"))

    private fun looksLikeAudio(b: ByteArray): Boolean =
        b.size > 12 && b.copyOfRange(0, 4).toString(Charsets.US_ASCII) == "RIFF" &&
            b.copyOfRange(8, 12).toString(Charsets.US_ASCII) == "WAVE" ||
            (b.size > 3 && b[0] == 0x49.toByte() && b[1] == 0x44.toByte() && b[2] == 0x33.toByte()) ||
            (b.size > 2 && b[0] == 0xFF.toByte() && (b[1].toInt() and 0xE0) == 0xE0)

    /** 同步读取 SettingsStore.profiles（本函数已在 ToolDispatch 的后台线程执行）。 */
    private fun loadProfiles(context: Context): List<com.seltran.data.ApiProfile>? = runCatching {
        kotlinx.coroutines.runBlocking { com.seltran.data.SettingsStore(context).profiles.first() }
    }.getOrNull()
}
