package com.seltran.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.DisabledAlpha
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.OnAccent
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.isReducedMotion

/**
 * 液态玻璃表单件（2026-12-26）：把全 App 最后一层 Material3 原生控件换掉。
 *
 * 换掉的东西：56 处 `OutlinedTextField`、57 处 `IconButton`、129 处 `TextButton`、
 * 17 处 `Button/OutlinedButton`、21 处 `HorizontalDivider`。
 *
 * 为什么换：
 * - M3 `OutlinedTextField` 是「透明底 + 一圈 1dp 描边 + 浮动 label 压在描边上」，
 *   在浅雾灰磨砂面上那圈线就是一块贴上去的系统控件；聚焦时描边变主色也是 Material 语言。
 * - M3 `IconButton/TextButton` 的反馈是圆形 ripple，在磨砂面上会糊出一坨灰圈；
 *   而且它们自带 48/40dp 的固定高度与内距，和 11~14sp 的紧凑行不在一个重量级。
 * - 这里统一按这套玻璃语言重做：
 *   1. 输入框 = **凹槽**（[GlassLevel.Sunken]）+ 上沿内阴影（槽口挡光）+ 聚焦时内圈墨线；
 *      label 是槽内的小眉标，占位文字是槽底的浅字，聚焦过渡走 [Motion.color]。
 *   2. 图标键 = 44dp 圆形玻璃热区，[tapSurface]（按下 0.90、松手弹簧、扫光、轻震动）。
 *   3. 文字键 = 8dp 圆角玻璃胶囊，[tapSurface]（0.94）、无 ripple。
 *   4. 主按钮 = **深墨玻璃板**（[GlassLevel.Standard] 玻璃底 + 顶缘亮棱）；错误按钮用 Err 底。
 *   5. 次按钮 = 常规玻璃板（[GlassLevel.Standard]，12dp 圆角）+ [tapSurface]。
 *
 * 参数保留 M3 同名槽位（value/onValueChange/label/placeholder/leadingIcon/trailingIcon/
 * singleLine/maxLines/minLines/enabled/colors/shape/border/contentPadding…），
 * 调用点只改名、不改结构；`colors/shape/border` 仅为兼容旧调用而接收、不参与绘制。
 */

// ════════════════════════════════════════════════════════════════
// 1. 玻璃输入框（替代 M3 OutlinedTextField）
// ════════════════════════════════════════════════════════════════

@Composable
fun GlassTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    textStyle: TextStyle = TextStyle(fontSize = 14.sp, color = Ink),
    placeholder: @Composable (() -> Unit)? = null,
    leadingIcon: @Composable (() -> Unit)? = null,
    trailingIcon: @Composable (() -> Unit)? = null,
    label: @Composable (() -> Unit)? = null,
    singleLine: Boolean = false,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    minLines: Int = 1,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    shape: Any? = null,
    colors: Any? = null,
    interactionSource: MutableInteractionSource? = null,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val source = interactionSource ?: remember { MutableInteractionSource() }
    val focused by source.collectIsFocusedAsState()
    val ring by animateFloatAsState(
        targetValue = if (focused && enabled) 1f else 0f,
        animationSpec = Motion.respect(reduced, Motion.swap),
        label = "fieldRing",
    )
    val ink = if (enabled) {
        if (textStyle.color == Color.Unspecified) Ink else textStyle.color
    } else {
        Ink4
    }
    val resolvedStyle = textStyle.copy(color = ink)

    Box(
        modifier
            // 凹槽：比周围面低一档（Sunken 无投影、无亮棱），像玻璃上压出来的输入井
            .frost(GlassLevel.Sunken, Radius.row)
            .clip(RoundedCornerShape(Radius.row))
            .drawBehind {
                // 槽口上沿内阴影：光从斜上方来，上沿挡出一条由深到浅的暗带
                val h = (14.dp.toPx()).coerceAtMost(size.height * 0.45f)
                if (h > 0f) {
                    drawRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(Color(0xFF2A2E33).copy(alpha = 0.075f), Color.Transparent),
                            startY = 0f,
                            endY = h,
                        ),
                        size = Size(size.width, h),
                    )
                }
                // 底缘回折光：玻璃井底会把光反上来一点
                if (size.height > 4.dp.toPx()) {
                    val b = 5.dp.toPx()
                    drawRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(Color.Transparent, Color.White.copy(alpha = 0.30f)),
                            startY = size.height - b,
                            endY = size.height,
                        ),
                        topLeft = Offset(0f, size.height - b),
                        size = Size(size.width, b),
                    )
                }
                // 聚焦内圈墨线：不是 Material 的整圈描边，是极细的 1.2dp 内缘线
                if (ring > 0.001f) {
                    val w = 1.2.dp.toPx()
                    drawRoundRect(
                        color = Accent.copy(alpha = 0.58f * ring),
                        topLeft = Offset(w / 2f, w / 2f),
                        size = Size(size.width - w, size.height - w),
                        cornerRadius = CornerRadius((Radius.row.toPx() - w / 2f).coerceAtLeast(0f)),
                        style = Stroke(w),
                    )
                }
            },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = if (label != null) 7.dp else 10.dp),
        ) {
            if (label != null) {
                CompositionLocalProvider(LocalContentColor provides Ink3) {
                    ProvideTextStyle(
                        TextStyle(
                            fontSize = 11.sp,
                            lineHeight = 15.sp,
                            letterSpacing = 0.2.sp,
                            color = Ink3,
                        )
                    ) {
                        Box(Modifier.padding(start = 1.dp, bottom = 2.dp)) { label() }
                    }
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (leadingIcon != null) {
                    Box(Modifier.padding(end = 8.dp), contentAlignment = Alignment.Center) {
                        CompositionLocalProvider(LocalContentColor provides Ink3) { leadingIcon() }
                    }
                }
                Box(Modifier.weight(1f)) {
                    if (value.isEmpty() && placeholder != null) {
                        CompositionLocalProvider(LocalContentColor provides Ink4) {
                            ProvideTextStyle(TextStyle(fontSize = 14.sp, color = Ink4)) {
                                placeholder()
                            }
                        }
                    }
                    BasicTextField(
                        value = value,
                        onValueChange = onValueChange,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = enabled,
                        readOnly = readOnly,
                        textStyle = resolvedStyle,
                        keyboardOptions = keyboardOptions,
                        keyboardActions = keyboardActions,
                        singleLine = singleLine,
                        maxLines = maxLines,
                        minLines = minLines,
                        visualTransformation = visualTransformation,
                        interactionSource = source,
                        cursorBrush = SolidColor(Accent),
                    )
                }
                if (trailingIcon != null) {
                    Box(Modifier.padding(start = 8.dp), contentAlignment = Alignment.Center) {
                        CompositionLocalProvider(LocalContentColor provides Ink3) { trailingIcon() }
                    }
                }
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════
// 2. 玻璃图标键（替代 M3 IconButton）
// ════════════════════════════════════════════════════════════════

@Composable
fun GlassIconButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    colors: Any? = null,
    content: @Composable BoxScope.() -> Unit,
) {
    Box(
        modifier
            .size(44.dp)
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .clip(CircleShape)
            .tapSurface(
                onClick = onClick,
                enabled = enabled,
                scale = 0.90f,
                layer = 0.05f,
                radius = Radius.pill,
            )
            .semantics { role = Role.Button },
        contentAlignment = Alignment.Center,
        content = {
            CompositionLocalProvider(LocalContentColor provides Ink2) { content() }
        },
    )
}

// ════════════════════════════════════════════════════════════════
// 3. 玻璃文字键（替代 M3 TextButton）
// ════════════════════════════════════════════════════════════════

@Composable
fun GlassTextButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Any? = null,
    colors: Any? = null,
    contentPadding: PaddingValues = PaddingValues(horizontal = 10.dp, vertical = 5.dp),
    content: @Composable RowScope.() -> Unit,
) {
    Row(
        modifier
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .heightIn(min = 32.dp)
            .clip(RoundedCornerShape(Radius.inner))
            .tapSurface(
                onClick = onClick,
                enabled = enabled,
                scale = 0.94f,
                layer = 0.045f,
                radius = Radius.inner,
            )
            .padding(contentPadding)
            .semantics { role = Role.Button },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        CompositionLocalProvider(
            LocalContentColor provides (if (enabled) Ink2 else Ink4),
        ) {
            ProvideTextStyle(
                TextStyle(fontSize = 13.sp, letterSpacing = 0.1.sp, color = Ink2)
            ) {
                content()
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════
// 4. 玻璃主按钮（替代 M3 Button）
// ════════════════════════════════════════════════════════════════

@Composable
fun GlassButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Any? = null,
    colors: Any? = null,
    containerColor: Color = Accent,
    contentColor: Color = OnAccent,
    contentPadding: PaddingValues = PaddingValues(horizontal = 16.dp, vertical = 9.dp),
    content: @Composable RowScope.() -> Unit,
) {
    Box(
        modifier
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .heightIn(min = 40.dp)
            .clip(RoundedCornerShape(Radius.row))
            // 深墨玻璃板：base 用 Accent/Err，玻璃层仍叠上缘亮棱与内部折射带
            .frost(GlassLevel.Standard, Radius.row, base = containerColor, baseAlpha = 0.92f)
            .tapSurface(
                onClick = onClick,
                enabled = enabled,
                scale = 0.966f,
                layer = 0.05f,
                radius = Radius.row,
            )
            .padding(contentPadding)
            .semantics { role = Role.Button },
        contentAlignment = Alignment.Center,
    ) {
        CompositionLocalProvider(LocalContentColor provides contentColor) {
            ProvideTextStyle(
                TextStyle(fontSize = 14.sp, letterSpacing = 0.1.sp, color = contentColor)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                    content = content,
                )
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════
// 5. 玻璃次按钮（替代 M3 OutlinedButton）
// ════════════════════════════════════════════════════════════════

@Composable
fun GlassOutlinedButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Any? = null,
    border: Any? = null,
    colors: Any? = null,
    contentPadding: PaddingValues = PaddingValues(horizontal = 14.dp, vertical = 9.dp),
    content: @Composable RowScope.() -> Unit,
) {
    Box(
        modifier
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .heightIn(min = 40.dp)
            .clip(RoundedCornerShape(Radius.row))
            .frost(GlassLevel.Standard, Radius.row, baseAlpha = 0.10f)
            .tapSurface(
                onClick = onClick,
                enabled = enabled,
                scale = 0.966f,
                layer = 0.04f,
                radius = Radius.row,
            )
            .padding(contentPadding)
            .semantics { role = Role.Button },
        contentAlignment = Alignment.Center,
    ) {
        CompositionLocalProvider(
            LocalContentColor provides (if (enabled) Ink2 else Ink4),
        ) {
            ProvideTextStyle(
                TextStyle(fontSize = 13.5.sp, letterSpacing = 0.1.sp, color = Ink2)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                    content = content,
                )
            }
        }
    }
}
