package com.seltran.core.model

import android.content.Context
import com.seltran.data.ModelConfig

/**
 * 功能模型路由 —— 「功能模型配置」到底谁生效，这里是**唯一**的答案。
 *
 * 背景（2026-12-15 全量审计实证）：
 *  设置页把 13 个功能都画出来了，但运行时只有 3~4 个真的被读：
 *    image_gen / video_gen / vision 走 [com.seltran.net.MediaApi]、
 *    人格孵化直接读 getBinding —— 其余（主对话 / 总结 / 界面控制 / 记忆 / 翻译 /
 *    检索 / 视频通话 / 音视频识别）**一次都没被读过**，用户在设置里选了「独立模型」，
 *    实际仍用主模型，界面却不告诉他。这是「配置说谎」，比没有这个开关更糟。
 *
 * 本类的两条职责：
 *  1. [cfg]：把「某功能的绑定」合成为真正下发给 API 的 [ModelConfig]。
 *     全部调用点必须走它，不允许各自 `getBinding` 拼字段（旧实现散在 3 处，
 *     其中 MediaApi 那份与仓库的 resolveConfig 语义已经不一致了）。
 *  2. [consumerOf] / [isWired]：如实告诉界面「这个功能现在谁在读」，
 *     没接的就直说没接，不再让用户以为选了就生效。
 *
 * 语义（与 [SeltranFunctionModelConfigRepository] 一致，不含新发明）：
 *  - `useGlobal = true`，或三项全空 → 原样返回主配置；
 *  - 否则逐字段覆盖：绑了就用绑的，留空就沿用主配置。
 *    ——「只改模型名不改端点」是真实需求（同一家网关的另一个模型），必须支持。
 */
object FunctionModelRoute {

    /**
     * 每个功能当前**真实的**消费方（就是代码里读它的那条链路）。
     * `null` = 目前没有任何代码读它 —— 界面据此显示「未接入」，不许假装生效。
     *
     * 🔴 改这里之前先确认代码里真有调用点，否则又是新一轮说谎。
     */
    private val consumer: Map<SeltranFunctionType, String?> = mapOf(
        SeltranFunctionType.CHAT to "主对话 · 自主执行 · 子 Agent · 主动发言 · 桌宠语音",
        SeltranFunctionType.SUMMARY to "手动压缩 · 上下文自动压缩 · 自动标题",
        SeltranFunctionType.MEMORY to null,
        SeltranFunctionType.UI_CONTROL to "工作流引擎 · Kaleido 界面 AI",
        SeltranFunctionType.TRANSLATION to "translate 工具（独立翻译模型）",
        SeltranFunctionType.GREP to null,
        SeltranFunctionType.PERSONA_INCUBATE to "人格孵化 · 人格进化",
        SeltranFunctionType.IMAGE_RECOGNITION to "vision 工具（看图）",
        SeltranFunctionType.AUDIO_RECOGNITION to null,
        SeltranFunctionType.VIDEO_RECOGNITION to null,
        SeltranFunctionType.VIDEO_STREAM_VLM to "seltran_video_stream 连续视频流直喂（status/guide/feed 读取该端点）",
        SeltranFunctionType.VIDEO_CALL to null,
        SeltranFunctionType.IMAGE_GEN to "image_gen 工具",
        SeltranFunctionType.VIDEO_GEN to "video_gen 工具",
    )

    /**
     * 没接在本路由上的功能，说明它归哪管 —— 避免用户以为"填了没用"是 bug。
     */
    private val elsewhere: Map<SeltranFunctionType, String> = mapOf(
        SeltranFunctionType.AUDIO_RECOGNITION to
            "语音识别走「语音服务 › 语音识别」的独立端点（那里能选本地/云端/在端），本项不生效",
        SeltranFunctionType.MEMORY to
            "记忆由主对话模型经 memory 工具读写（提取/整理由主模型完成），本项不单独读取；" +
            "这里保存的配置已留档，待接入独立记忆整理模型后自动生效",
        SeltranFunctionType.GREP to
            "内容检索目前由主对话模型 + 联网搜索 / 记忆搜索完成，没有独立的语义检索模型消费方；" +
            "本项配置已留档，待接入向量检索后生效",
        SeltranFunctionType.VIDEO_RECOGNITION to
            "视频理解能力尚未内置（视觉工具当前只支持图片）；本项配置已留档，待接入视频帧理解后生效",
        SeltranFunctionType.VIDEO_CALL to
            "实时 AI 视频通话尚未实现；本项配置已留档，待接入后生效",
    )

    /** 该功能绑定的模型是否真的会被运行时读取。 */
    fun isWired(type: SeltranFunctionType): Boolean = consumer[type] != null

    /** 谁在读它；`null` 表示没人读。 */
    fun consumerOf(type: SeltranFunctionType): String? = consumer[type]

    /** 没接在这里时，它实际归哪个设置页管；`null` = 功能本身尚未实现。 */
    fun managedElsewhere(type: SeltranFunctionType): String? = elsewhere[type]

    /** 一行给用户看的真相文案（设置页直接显示）。 */
    fun statusText(type: SeltranFunctionType): String = when {
        consumer[type] != null -> "生效范围：${consumer[type]}"
        elsewhere[type] != null -> elsewhere[type]!!
        else -> "尚未接入运行时：这里的选择会保存，但目前没有任何功能读取它"
    }

    /**
     * 合成某功能最终使用的配置。
     *
     * @param base 全局主配置（页面当前值 / 本轮起始值）
     */
    fun cfg(context: Context, type: SeltranFunctionType, base: ModelConfig): ModelConfig {
        // 主配置本身是空的（没填地址/密钥/模型）—— 绑定无法"覆盖"出可用配置，
        // 让它原样返回，由各调用点给出"先去配主模型"的原始提示。
        if (base.url.isBlank() && base.key.isBlank() && base.model.isBlank()) return base
        // 功能根本没接 → 不读盘，省一次 SharedPreferences 往返（每个回合都会调）。
        if (!isWired(type)) return base
        val b = runCatching { SeltranFunctionModelConfigRepository(context).getBinding(type) }
            .getOrNull() ?: return base
        if (b.useGlobal) return base
        val model = b.model.trim()
        val url = b.baseUrl.trim()
        val key = b.apiKey.trim()
        if (model.isBlank() && url.isBlank() && key.isBlank()) return base
        return base.copy(
            url = url.ifBlank { base.url },
            key = key.ifBlank { base.key },
            model = model.ifBlank { base.model },
        )
    }

    /**
     * 无 Context 版本：给 `object` 单例（Autonomous / SubAgent / Proactive /
     * WorkflowEngine）用。进程起来就一定初始化过 [com.seltran.SeltranApp.instance]；
     * 万一是单测/工具进程，静默退回主配置，绝不因为取不到 Context 让主流程挂掉。
     */
    fun cfg(type: SeltranFunctionType, base: ModelConfig): ModelConfig = runCatching {
        cfg(com.seltran.SeltranApp.instance, type, base)
    }.getOrDefault(base)
}
