package com.seltran.ui.screens

import com.seltran.ui.theme.frost
import com.seltran.ui.theme.GlassLevel

import com.seltran.ui.components.GlassTextField

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.data.SubAgentManager
import com.seltran.data.SubAgentSoulStore
import com.seltran.ui.ChatViewModel
import com.seltran.ui.components.SettingsCard
import com.seltran.ui.components.SettingsGroupTitle
import com.seltran.ui.components.SettingsHint
import com.seltran.ui.components.pressableOn
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Line
import com.seltran.ui.theme.Paper3
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 设置 › 子代理管理。
 *
 * 两件事：
 *  1. 看/管所有子代理任务（状态、工具次数、进对话、停止、删除）；
 *  2. 维护**子代理专属**灵魂注入快照 —— 它绝不读取主对话当前人格，
 *     只有用户在这里点「复制主对话灵魂卡」才会生成一份新副本。
 */
@Composable
fun SubAgentAdminContent(
    vm: ChatViewModel,
    onOpenTask: (Long) -> Unit,
    onClose: () -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScopeCompat()
    var soulName by remember { mutableStateOf(SubAgentSoulStore.name()) }
    var soulText by remember { mutableStateOf(SubAgentSoulStore.prompt(ctx)) }
    var notice by remember { mutableStateOf("") }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        SettingsGroupTitle("子代理任务")
        SettingsHint("主对话派发出去的任务都在这里；交付后仍可进入对话框继续追问。")
        if (vm.subAgents.isEmpty()) {
            SettingsCard {
                Text(
                    "还没有子代理。让 AI 用 delegate_task 工具派活后，任务会出现在这里。",
                    fontSize = 12.sp, color = Ink3,
                    modifier = Modifier.padding(14.dp),
                )
            }
        } else {
            vm.subAgents.sortedByDescending { it.updated }.forEach { t ->
                SettingsCard {
                    Column(Modifier.padding(14.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                t.title.ifBlank { "未命名任务" },
                                fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = Ink,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(statusText(t.status), fontSize = 11.sp, color = statusColor(t.status))
                        }
                        Text(
                            t.goal.take(160) + if (t.goal.length > 160) "…" else "",
                            fontSize = 11.5.sp, color = Ink3, lineHeight = 16.sp,
                            modifier = Modifier.padding(top = 5.dp),
                        )
                        if (t.summary.isNotBlank()) {
                            Text(
                                "交付：" + t.summary.take(120),
                                fontSize = 11.sp, color = Ink2, lineHeight = 15.sp,
                                modifier = Modifier.padding(top = 4.dp),
                            )
                        }
                        Text(
                            "工具调用 ${t.toolCallCount} 次 · 消息 ${t.messages.size} 条",
                            fontSize = 10.5.sp, color = Ink3,
                            modifier = Modifier.padding(top = 5.dp),
                        )
                        Row(Modifier.padding(top = 9.dp)) {
                            MiniAction("进入对话") {
                                onClose()
                                onOpenTask(t.id)
                            }
                            Spacer(Modifier.width(8.dp))
                            if (t.running) {
                                MiniAction("停止") { SubAgentManager.stop(t.id) }
                                Spacer(Modifier.width(8.dp))
                            }
                            MiniAction("删除") {
                                SubAgentManager.delete(ctx, t.id)
                                notice = "已删除子代理：${t.title}"
                            }
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
            }
        }

        SettingsGroupTitle("子代理灵魂注入（独立副本）")
        SettingsHint("这是子代理专用身份。改主对话人格不会改它；只有点「复制一份」才会重新取快照。")
        SettingsCard {
            Column(Modifier.padding(14.dp)) {
                GlassTextField(
                    value = soulName, onValueChange = { soulName = it },
                    label = { Text("副本名称", fontSize = 12.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = Ink, unfocusedTextColor = Ink,
                        focusedBorderColor = Accent, unfocusedBorderColor = Line,
                    ),
                )
                GlassTextField(
                    value = soulText, onValueChange = { soulText = it },
                    label = { Text("灵魂注入正文", fontSize = 12.sp) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp, max = 320.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = Ink, unfocusedTextColor = Ink,
                        focusedBorderColor = Accent, unfocusedBorderColor = Line,
                    ),
                )
                Row(Modifier.padding(top = 10.dp)) {
                    MiniAction("复制主对话灵魂卡") {
                        val conv = vm.current
                        val soul = vm.souls.firstOrNull { it.id == conv?.soulId }
                            ?: vm.souls.firstOrNull()
                        if (soul == null) {
                            notice = "主对话没有可复制的灵魂卡"
                        } else {
                            val tags = vm.cachedTags.let { pool ->
                                if (pool.isNotEmpty()) {
                                    soul.tags.map { n -> pool.firstOrNull { it.name == n } ?: com.seltran.data.SoulTag(n) }
                                } else emptyList()
                            }
                            soulText = soul.toSystemPrompt(tags).trim()
                            soulName = "子代理 · ${soul.name}"
                            notice = "已复制「${soul.name}」为独立快照，记得点保存"
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    MiniAction("保存") {
                        scope.launch {
                            withContext(Dispatchers.IO) {
                                SubAgentSoulStore.save(ctx, soulName.trim(), soulText.trim())
                            }
                            SubAgentSoulStore.prime(soulName.trim(), soulText.trim())
                            notice = "已保存：新建的子代理会使用这份身份"
                        }
                    }
                    Spacer(Modifier.width(8.dp))
                    MiniAction("清空") {
                        scope.launch {
                            withContext(Dispatchers.IO) { SubAgentSoulStore.clear(ctx) }
                            soulName = ""; soulText = ""
                            notice = "已清空，子代理恢复默认身份"
                        }
                    }
                }
                if (notice.isNotBlank()) {
                    Text(notice, fontSize = 11.sp, color = Ink2, modifier = Modifier.padding(top = 8.dp))
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun rememberCoroutineScopeCompat() = androidx.compose.runtime.rememberCoroutineScope()

@Composable
private fun MiniAction(text: String, onClick: () -> Unit) {
    Box(
        Modifier.clip(RoundedCornerShape(9.dp))
            .frost(GlassLevel.Standard, 9.dp)
            .pressableOn(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 6.dp),
    ) { Text(text, fontSize = 11.5.sp, color = Ink2) }
}

private fun statusText(s: String) = when (s) {
    "running" -> "运行中"
    "done" -> "已交付"
    "failed" -> "失败"
    "stopped" -> "已停止"
    else -> s
}

private fun statusColor(s: String) = when (s) {
    "running" -> Accent
    "failed" -> com.seltran.ui.theme.Err
    "done" -> com.seltran.ui.theme.Ok
    else -> Ink3
}
