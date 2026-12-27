package com.seltran.ui.components

import com.seltran.ui.theme.GlassDivider

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.*
import com.seltran.ui.components.pressable
import com.seltran.ui.components.dropletPress

/**
 * 设置板块的统一视觉组件（Seltran自研）。
 *
 * 设计取向：**分组卡片 + 细线分隔**，标题一行、说明能省则省，
 * 不用药丸按钮、不用彩色图标块、不用大段解释文字 —— 那些是「AI 味」的主要来源。
 * 全部设置子页共用这一套，改样式只改这里。
 */

/** 分组标题：小字、留白多、不描边。 */
@Composable
fun SettingsGroupTitle(text: String) {
    Text(
        text,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        color = Ink3,
        letterSpacing = 0.4.sp,
        modifier = Modifier.padding(start = 14.dp, top = 18.dp, bottom = 6.dp),
    )
}

/**
 * 一个分组的容器：**同一块磨砂玻璃上磨亮 4 个明度的地方**（10dp 圆角 + 上沿细刻痕）。
 *
 * 🔴 不是"贴上来的玻璃片"：不填充半透明白、不画整圈亮边、不做竖向渐变。
 * 一旦加上那三件套，无论多淡都会被读成"底 + 一层透明玻璃"＝用户说的双层。
 * 层级感靠 4 个明度差 + 留白，不靠描边。
 */
@Composable
fun SettingsCard(content: @Composable ColumnScope.() -> Unit) {
    FrostCard(
        modifier = Modifier.fillMaxWidth(),
        level = GlassLevel.Standard,
        radius = Radius.row,
    ) {
        Column(Modifier.padding(vertical = 2.dp), content = content)
    }
}

/** 行与行之间的细线：磨砂面上的暗刻痕（亮线会被读成贴片边缘）。 */
@Composable
fun SettingDivider() {
    GlassDivider(startPadding = 14.dp)
}

/**
 * 可点击的导航行：标题 + 可选说明 + 右侧值 + ›。
 * 说明只在真有必要时传（一行为限），别写句子。
 */
@Composable
fun SettingNavRow(
    title: String,
    subtitle: String? = null,
    value: String? = null,
    onClick: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().dropletPress(onClick).padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 15.sp, color = Ink)
            if (!subtitle.isNullOrBlank()) {
                Text(
                    subtitle, fontSize = 11.sp, color = Ink3,
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 1.dp),
                )
            }
        }
        if (!value.isNullOrBlank()) {
            Text(value, fontSize = 12.sp, color = Ink3, maxLines = 1)
            Spacer(Modifier.width(4.dp))
        }
        // 箭头语义从属主标题：有副标题时光学上移 3dp，对齐主标题视觉中心而非两行几何中心
        Icon(
            Icons.Rounded.ChevronRight, null,
            Modifier.size(16.dp).then(
                if (!subtitle.isNullOrBlank()) Modifier.offset(y = (-3).dp) else Modifier
            ), tint = Ink4,
        )
    }
}

/** 开关行。 */
@Composable
fun SettingSwitchRow(
    title: String,
    subtitle: String? = null,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        Modifier.fillMaxWidth()
            .then(if (enabled) Modifier.dropletPress({ onCheckedChange(!checked) }) else Modifier)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, fontSize = 15.sp, color = if (enabled) Ink else Ink3)
            if (!subtitle.isNullOrBlank()) {
                Text(subtitle, fontSize = 11.sp, color = Ink3, maxLines = 2, modifier = Modifier.padding(top = 1.dp))
            }
        }
        GlassSwitch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
        )
    }
}

/** 触发动作的行（无右侧箭头），destructive 时标题用红。 */
@Composable
fun SettingActionRow(
    title: String,
    subtitle: String? = null,
    destructive: Boolean = false,
    onClick: () -> Unit,
) {
    Column(
        Modifier.fillMaxWidth().dropletPress(onClick).padding(horizontal = 14.dp, vertical = 12.dp),
    ) {
        Text(title, fontSize = 15.sp, color = if (destructive) Err else Ink)
        if (!subtitle.isNullOrBlank()) {
            Text(subtitle, fontSize = 11.sp, color = Ink3, modifier = Modifier.padding(top = 1.dp))
        }
    }
}

/**
 * 分段控件：直接委托给 [GlassSegTabs]。
 *
 * 保留这个壳是因为设置子页有十几处在用；真正的实现（滑动指示块 + 曲线）
 * 只有一份，改一次全 App 一致。
 */
@Composable
fun SettingsSegTabs(
    labels: List<String>,
    index: Int,
    modifier: Modifier = Modifier,
    onChange: (Int) -> Unit,
) {
    GlassSegTabs(labels = labels, index = index, modifier = modifier, onChange = onChange)
}

/** 页面顶部的一句说明：小字灰、最多两行。不要再写段落。 */
@Composable
fun SettingsHint(text: String) {
    Text(
        text,
        fontSize = 11.sp,
        color = Ink4,
        lineHeight = 15.sp,
        maxLines = 2,
        overflow = TextOverflow.Ellipsis,
        modifier = Modifier.padding(start = 14.dp, top = 2.dp, bottom = 8.dp),
    )
}

/**
 * 主要动作按钮（实心，单行文字），不再用 44dp 描边大按钮。
 *
 * 实心墨面上补两样细节：
 * - 顶部 55% 高度一道白 16%→0 的竖向受光（实心块也有"顶面受光"，不是一张死黑纸）；
 * - 按下 0.966 回弹 + 5% 压暗 + 镜面扫光（统一走 [tapSurface]），文字色用主题
 *   规定的 [OnAccent]，不再裸写 Paper。
 */
@Composable
fun SettingsPrimaryButton(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Box(
        modifier.fillMaxWidth().height(40.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(Accent)
            .drawBehind {
                drawRect(
                    Brush.verticalGradient(
                        colors = listOf(Color.White.copy(alpha = 0.16f), Color.Transparent),
                        startY = 0f,
                        endY = size.height * 0.55f,
                    ),
                )
            }
            .tapSurface(onClick, scale = 0.966f, layer = 0.05f),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, fontSize = 14.sp, fontWeight = FontWeight.Medium, color = OnAccent)
    }
}

/**
 * 次要动作按钮（细描边，单行文字）。与 [SettingsPrimaryButton] 等高，可并排成一对。
 * 旧版 `layer = 0f` 让按压只有 0.966 的缩放、完全没有明暗回应（浅灰上几乎看不出按了），
 * 现在补上 4% 压暗 + 扫光。
 */
@Composable
fun SettingsSecondaryButton(text: String, modifier: Modifier = Modifier, onClick: () -> Unit) {
    Box(
        modifier.fillMaxWidth().height(40.dp)
            .clip(RoundedCornerShape(12.dp))
            .border(0.8.dp, Line, RoundedCornerShape(12.dp))
            .tapSurface(onClick, scale = 0.966f, layer = 0.04f),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, fontSize = 14.sp, color = Ink, maxLines = 1)
    }
}
