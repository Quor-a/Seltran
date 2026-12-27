package com.seltran.ui.screens

/*
 * 用户资料编辑弹层 —— 从设置页或对话里点自己的头像进入。
 * 头像选择复制进应用私有目录（与灵魂卡头像同管线）；保存全局生效。
 */

import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.frost

import com.seltran.ui.components.GlassTextButton
import com.seltran.ui.components.GlassTextField

import com.seltran.ui.components.pressableOn
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.data.UserProfile
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink4
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import com.seltran.ui.theme.GlassAlertDialog

@Composable
fun UserProfileDialog(
    initial: UserProfile,
    // 🔴 2026-12-27（用户「用户资料删除截图这些然后改成完整Soul，不要删除用户名和头像」）：
    //    删掉称呼/城市/职业/生日/偏好五个零散字段，改成内嵌「完整 Soul」多行编辑区，
    //    直接编辑当前灵魂卡的人格内核（SoulCard.soul），保存时落盘到当前灵魂卡。
    soul: com.seltran.data.SoulCard? = null,
    onSaveSoul: (String) -> Unit = {},
    onSave: (UserProfile) -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(initial.name) }
    var soulText by remember { mutableStateOf(soul?.soul ?: "") }
    var avatarUri by remember { mutableStateOf(initial.avatarUri) }

    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) {
            scope.launch(Dispatchers.IO) {
                val path = runCatching {
                    val dir = File(ctx.filesDir, "seltran_avatars").apply { mkdirs() }
                    val dst = File(dir, "user_${System.currentTimeMillis()}.jpg")
                    ctx.contentResolver.openInputStream(uri)?.use { input ->
                        dst.outputStream().use { out -> input.copyTo(out) }
                    }
                    dst.absolutePath
                }.getOrNull()
                if (path != null) avatarUri = path
            }
        }
    }

    GlassAlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("用户资料", fontSize = 17.sp) },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                Box(
                    Modifier.size(72.dp).frost(GlassLevel.Standard, 999.dp, base = AccentSoft, baseAlpha = 0.9f).pressableOn { imagePicker.launch("image/*") },
                    contentAlignment = Alignment.Center
                ) {
                    val bmp = remember(avatarUri) {
                        if (avatarUri.isBlank()) null
                        else runCatching { android.graphics.BitmapFactory.decodeFile(avatarUri) }.getOrNull()
                    }
                    if (bmp != null) {
                        Image(bmp.asImageBitmap(), "用户头像",
                            Modifier.size(72.dp).clip(CircleShape), contentScale = ContentScale.Crop)
                    } else {
                        Text(name.ifBlank { "你" }.take(1), fontSize = 26.sp, color = Accent)
                    }
                    Text("更换", fontSize = 10.sp, color = Ink2,
                        modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = 4.dp))
                }
                Spacer(Modifier.height(14.dp))
                GlassTextField(
                    value = name,
                    onValueChange = { name = it.take(16) },
                    label = { Text("用户名称", fontSize = 13.sp, color = Ink4) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                // 🔴 2026-12-27（「改成完整Soul」）：内嵌完整人格内核多行编辑区，
                //    与 SoulSheet 的「查看完整 Soul」同源，直接改当前灵魂卡的 soul 字段。
                Text(
                    soul?.let { "完整 Soul · ${it.name.ifBlank { "当前灵魂" }}" } ?: "完整 Soul",
                    fontSize = 12.sp, color = Ink2, modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(4.dp))
                GlassTextField(
                    value = soulText,
                    onValueChange = { soulText = it },
                    placeholder = { Text("尚未形成 Soul。可在此编辑当前灵魂的完整人格内核，长期相处亦会自动沉淀", fontSize = 11.sp, color = Ink4) },
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 12.5.sp, color = Ink),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 260.dp),
                )
                Spacer(Modifier.height(4.dp))
                Text("Soul 是当前灵魂卡的人格内核，自动进化沉淀 + 手动编辑，保存后全局生效。",
                    fontSize = 10.sp, color = Ink4)
            }
        },
        confirmButton = {
            GlassTextButton(onClick = {
                // 用户资料只保留头像与用户名，其余字段沿旧值不丢；完整 Soul 单独落盘到当前灵魂卡。
                onSave(initial.copy(name = name.trim(), avatarUri = avatarUri))
                onSaveSoul(soulText)
                onDismiss()
            }) {
                Text("保存", color = Accent)
            }
        },
        dismissButton = {
            GlassTextButton(onClick = onDismiss) { Text("取消", color = Ink2) }
        },
    )
}
