package com.seltran.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentInk
import com.seltran.ui.theme.DialogWindowTheme
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Ok
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.liquidWallpaper
import kotlinx.coroutines.delay

/**
 * 对话框里的「写图」编辑器：思维导图 / 流程图 / 时序图，边写边离线渲染。
 * 写完可以「填入输入框」继续补文字，或「发到对话」直接以 ```mermaid 消息发布，
 * 由消息气泡里的 [MermaidCard] 渲染成图，AI 也能接着改。
 */
enum class DiagramTemplate(val label: String, val source: String) {
    MINDMAP("思维导图", """mindmap
  root((项目复盘))
    目标
      用户增长
      留存提升
    成果
      DAU +30%
      崩溃率 <0.1%
    下一步
      灰度发布
      埋点补齐"""),
    FLOW("流程图", """flowchart TD
  A["开始"] --> B{"条件成立?"}
  B -->|"是"| C["执行方案"]
  B -->|"否"| D["回到调研"]
  C --> E["结束"]
  D --> A"""),
    SEQUENCE("时序图", """sequenceDiagram
  participant U as 用户
  participant S as Seltran
  participant M as 模型
  U->>S: 输入需求
  S->>M: 发送请求
  M-->>S: 返回图表
  S-->>U: 显示思维导图"""),
}

@Composable
fun DiagramEditorSheet(
    onDismiss: () -> Unit,
    onInsertToComposer: (String) -> Unit,
    onSend: (String) -> Unit,
) {
    var template by remember { mutableStateOf(DiagramTemplate.MINDMAP) }
    var field by remember { mutableStateOf(TextFieldValue(template.source)) }
    val code = field.text
    // 预览去抖：打字时不要每敲一个字符就重建 WebView
    var preview by remember { mutableStateOf(code) }
    LaunchedEffect(code) {
        delay(320)
        preview = code
    }
    val clipboard = LocalClipboardManager.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { delay(1500); copied = false } }

    fun fence(): String = "```mermaid\n${code.trim()}\n```"

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        DialogWindowTheme()
        Column(
            Modifier.fillMaxSize().liquidWallpaper().padding(vertical = 28.dp, horizontal = 10.dp)
                .clip(RoundedCornerShape(20.dp)).frost(GlassLevel.Raised, 20.dp)
        ) {
            // ── 顶栏 ──
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("写一张图", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                Spacer(Modifier.weight(1f))
                Text("关闭 ✕", fontSize = 12.sp, color = Ink3,
                    modifier = Modifier.chip().pressableOn { onDismiss() })
            }
            // ── 模板切换 ──
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                DiagramTemplate.entries.forEach { t ->
                    val active = template == t
                    Text(
                        t.label, fontSize = 12.sp,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (active) AccentInk else Ink3,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(if (active) Accent.copy(alpha = 0.12f) else androidx.compose.ui.graphics.Color.Transparent)
                            .pressableOn {
                                template = t
                                field = TextFieldValue(t.source)
                                preview = t.source
                            }
                            .padding(horizontal = 11.dp, vertical = 6.dp),
                    )
                }
                Spacer(Modifier.weight(1f))
                Text("重置模板", fontSize = 11.sp, color = Ink4,
                    modifier = Modifier.pressableOn {
                        field = TextFieldValue(template.source)
                        preview = template.source
                    }.padding(horizontal = 6.dp, vertical = 6.dp))
            }
            // ── 源码编辑（上）──
            Column(
                Modifier.fillMaxWidth().weight(0.42f).padding(horizontal = 12.dp, vertical = 8.dp)
                    .clip(RoundedCornerShape(12.dp)).frost(GlassLevel.Sunken, 12.dp)
            ) {
                Text("Mermaid 源码", fontSize = 10.5.sp, color = Ink3,
                    modifier = Modifier.padding(start = 12.dp, top = 8.dp, bottom = 2.dp))
                androidx.compose.foundation.text.BasicTextField(
                    value = field,
                    onValueChange = { field = it },
                    modifier = Modifier.fillMaxWidth().weight(1f)
                        .horizontalScroll(rememberScrollState())
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(
                        fontFamily = monoSafe(code), fontSize = 12.5.sp, lineHeight = 19.sp,
                        color = Ink,
                    ),
                    cursorBrush = androidx.compose.ui.graphics.SolidColor(Accent),
                )
            }
            // ── 实时预览（下，离线渲染）──
            Column(
                Modifier.fillMaxWidth().weight(0.58f).padding(horizontal = 12.dp, vertical = 4.dp)
                    .clip(RoundedCornerShape(12.dp)).frost(GlassLevel.Sunken, 12.dp)
            ) {
                Row(Modifier.fillMaxWidth().padding(start = 12.dp, top = 8.dp, bottom = 2.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("实时预览 · ${detectDiagramKind(preview)}", fontSize = 10.5.sp, color = Ink3)
                    Spacer(Modifier.weight(1f))
                    Text("本地离线渲染", fontSize = 9.5.sp, color = Ink4)
                }
                Box(
                    Modifier.fillMaxWidth().weight(1f).padding(horizontal = 6.dp, vertical = 4.dp)
                ) {
                    MermaidCanvas(
                        preview,
                        modifier = Modifier.fillMaxSize(),
                        maxHeightDp = 1600,
                    )
                }
            }
            // ── 底部动作 ──
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    if (copied) "已复制" else "复制源码",
                    fontSize = 12.sp, color = if (copied) Ok else Ink3,
                    modifier = Modifier.chip().pressableOn {
                        clipboard.setText(AnnotatedString(code.trim()))
                        copied = true
                    },
                )
                Spacer(Modifier.weight(1f))
                Text(
                    "填入输入框", fontSize = 12.sp, color = Ink2,
                    modifier = Modifier.chip().pressableOn {
                        onInsertToComposer(fence())
                        onDismiss()
                    },
                )
                Text(
                    "发到对话", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = AccentInk,
                    modifier = Modifier.chip().pressableOn {
                        if (code.trim().isNotBlank()) onSend(fence())
                        onDismiss()
                    },
                )
            }
        }
    }
}
