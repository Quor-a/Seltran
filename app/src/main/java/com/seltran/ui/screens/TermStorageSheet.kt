package com.seltran.ui.screens

import com.seltran.ui.theme.frost
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.GlassDivider

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.seltran.data.S3Mirror
import com.seltran.data.TermStorage
import com.seltran.ui.components.GlassSwitch
import com.seltran.ui.components.pressableOn
import com.seltran.ui.components.SettingsSecondaryButton
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentInk
import com.seltran.ui.theme.FrostCard
import com.seltran.ui.theme.GlassSheet
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Paper2
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import com.seltran.ui.theme.AccentSoft

/**
 * 终端「存储」面板 —— 管理终端的挂载来源：
 * - 内置：共享存储 /sdcard、工作区 /workspace（SAF DocumentsProvider 或应用内）、应用外置 /mnt/ext、可移动卷；
 * - 自定义：DocumentsProvider 目录（SAF）、本机目录 bind、S3 兼容对象存储（镜像）。
 *
 * 所有变更保存后立即重建终端（[onApply]）让 proot 重新生成 --bind；SAF/S3 是镜像挂载，
 * 面板内「同步」或终端里 `selmount sync` 都会做双向增量同步。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TermStorageSheet(
    onDismiss: () -> Unit,
    onApply: () -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tick by remember { mutableIntStateOf(0) }
    // list = 主面板；bind / s3 = 添加表单
    var mode by remember { mutableStateOf("list") }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }

    val mounts = remember(tick) { TermStorage.userMounts(ctx) }
    val builtins = remember(tick) { TermStorage.builtinInfo(ctx) }
    val sharedReady = remember(tick) { TermStorage.sharedReady(ctx) }

    fun refresh() { tick++ }

    // SAF 目录选择器（DocumentsProvider）
    val safPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching { TermStorage.addSaf(ctx, uri) }
            .onSuccess { m ->
                notice = "已添加 DocumentsProvider 目录「${m.name}」→ ${m.guest}；开始首次同步…"
                refresh(); onApply()
                scope.launch(Dispatchers.IO) {
                    val r = runCatching { TermStorage.sync(ctx, m) }.getOrElse { "✘ ${it.message}" }
                    withContext(Dispatchers.Main) { notice = r; refresh() }
                }
            }
            .onFailure { notice = "添加失败：${it.message}" }
    }

    GlassSheet(onDismissRequest = onDismiss) {
        Column(
            Modifier
                .fillMaxWidth()
                .heightIn(max = 560.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 26.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (mode != "list") {
                    Text(
                        "‹ 返回", fontSize = 14.sp, color = AccentInk,
                        modifier = Modifier.pressableOn { mode = "list"; notice = null }.padding(end = 10.dp, top = 6.dp, bottom = 6.dp),
                    )
                }
                Text(
                    when (mode) {
                        "bind" -> "挂载本机目录"
                        "s3" -> "添加对象存储（S3）"
                        else -> "终端存储"
                    },
                    fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = Ink,
                )
                Spacer(Modifier.weight(1f))
                Text(
                    "完成", fontSize = 13.sp, color = AccentInk,
                    modifier = Modifier.pressableOn { onDismiss() }.padding(6.dp),
                )
            }
            Text(
                "终端里能看到的存储都在这里：共享存储、DocumentsProvider（SAF）、本机目录、对象存储。" +
                    "映射为 proot --bind；SAF / 对象存储是镜像挂载（双向增量同步，删除不传播）。",
                fontSize = 11.5.sp, color = Ink3, lineHeight = 16.sp, modifier = Modifier.padding(top = 6.dp),
            )

            if (busy) {
                Text("同步中…（拉取/上传期间可以留在本页）", fontSize = 12.sp, color = AccentInk, modifier = Modifier.padding(top = 8.dp))
            }
            notice?.let {
                Text(it, fontSize = 11.5.sp, color = Ink2, lineHeight = 15.sp, modifier = Modifier.padding(top = 8.dp))
            }

            if (mode == "bind") {
                BindForm(
                    onCancel = { mode = "list"; notice = null },
                    onSubmit = { path, name ->
                        runCatching { TermStorage.addBind(ctx, path, name.ifBlank { null }) }
                            .onSuccess { m ->
                                notice = "已添加挂载「${m.name}」：${m.source} → ${m.guest}（已重建终端生效）"
                                mode = "list"; refresh(); onApply()
                            }
                            .onFailure { notice = "添加失败：${it.message}" }
                    },
                )
            } else if (mode == "s3") {
                S3Form(
                    onCancel = { mode = "list"; notice = null },
                    onSubmit = { cfg, name ->
                        runCatching { TermStorage.addS3(ctx, cfg, name.ifBlank { null }) }
                            .onSuccess { m ->
                                notice = "已添加对象存储「${m.name}」→ ${m.guest}；开始首次同步…"
                                mode = "list"; refresh(); onApply()
                                scope.launch(Dispatchers.IO) {
                                    val r = runCatching { TermStorage.sync(ctx, m) }.getOrElse { "✘ ${it.message}" }
                                    withContext(Dispatchers.Main) { notice = r; refresh() }
                                }
                            }
                            .onFailure { notice = "添加失败：${it.message}" }
                    },
                )
            } else {
                // ── 内置挂载 ──
                SectionTitle("内置挂载（自动）")
                FrostCard(Modifier.fillMaxWidth(), radius = 12.dp) {
                    Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                        builtins.forEachIndexed { i, row ->
                            if (i > 0) GlassDivider()
                            Column(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(
                                        Modifier
                                            .width(7.dp)
                                            .height(7.dp)
                                            .background(if (row.ok) Accent else Ink4, RoundedCornerShape(4.dp))
                                    )
                                    Spacer(Modifier.width(8.dp))
                                    Text(row.title, fontSize = 13.5.sp, fontWeight = FontWeight.Medium, color = Ink, modifier = Modifier.weight(1f))
                                    Text(row.path, fontSize = 11.5.sp, color = AccentInk)
                                }
                                Text(row.detail, fontSize = 11.sp, color = Ink3, lineHeight = 15.sp, modifier = Modifier.padding(start = 15.dp, top = 3.dp))
                                if (row.title == "共享存储" && !sharedReady) {
                                    Text(
                                        "去授权「所有文件访问」→",
                                        fontSize = 11.5.sp, color = Accent, fontWeight = FontWeight.Medium,
                                        modifier = Modifier
                                            .padding(start = 15.dp, top = 5.dp)
                                            .pressableOn { TermStorage.openAllFilesSettings(ctx) }
                                            .padding(vertical = 3.dp),
                                    )
                                }
                            }
                        }
                    }
                }

                // ── 对外曝光（本 App 自己的 DocumentsProvider）──
                Text(
                    "对外可见：系统「文件」App 侧栏已有 Seltran 入口（SeltranDocumentsProvider），" +
                        "可直接浏览/复制/新建/重命名/删除 终端主目录、终端共享、工作区；其他 App 走系统文件选择器时也能看到。",
                    fontSize = 11.sp, color = Ink3, lineHeight = 16.sp,
                    modifier = Modifier.padding(top = 8.dp, bottom = 2.dp),
                )

                // ── 自定义挂载 ──
                SectionTitle("自定义挂载（DocumentsProvider / 本机目录 / 对象存储）")
                if (mounts.isEmpty()) {
                    Text(
                        "还没有自定义挂载。点下面的按钮添加：SAF 目录会在终端里出现为 /mnt/doc/<名字>，对象存储为 /mnt/s3/<名字>。",
                        fontSize = 11.5.sp, color = Ink3, lineHeight = 16.sp,
                        modifier = Modifier.padding(bottom = 8.dp),
                    )
                }
                mounts.forEach { m ->
                    FrostCard(Modifier.fillMaxWidth().padding(bottom = 8.dp), radius = 12.dp) {
                        Column(Modifier.padding(horizontal = 14.dp, vertical = 11.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    when (m.type) { "saf" -> "SAF"; "s3" -> "S3"; else -> "BIND" },
                                    fontSize = 10.sp, fontWeight = FontWeight.SemiBold, color = AccentInk,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(6.dp))
                                        .frost(GlassLevel.Standard, 6.dp, base = AccentSoft, baseAlpha = 0.88f)
                                        .padding(horizontal = 6.dp, vertical = 2.dp),
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(m.name, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = Ink, modifier = Modifier.weight(1f))
                                GlassSwitch(checked = m.enabled, onCheckedChange = {
                                    TermStorage.setEnabled(ctx, m.id, it); refresh(); onApply()
                                })
                            }
                            Text("${m.guest}  ←  ${TermStorage.sourceSummary(m)}", fontSize = 11.5.sp, color = Ink3, modifier = Modifier.padding(top = 4.dp))
                            val last = remember(m.lastSync, tick) {
                                if (m.lastSync > 0) SimpleDateFormat("MM-dd HH:mm", Locale.CHINA).format(Date(m.lastSync)) else "未同步"
                            }
                            Text(
                                "上次同步：$last" + (if (m.lastReport.isNotBlank()) " · ${m.lastReport.replace('\n', ' ')}" else ""),
                                fontSize = 10.5.sp, color = Ink4, lineHeight = 14.sp, maxLines = 2, overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(top = 3.dp),
                            )
                            Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                if (m.type != "bind") {
                                    Text(
                                        "立即同步",
                                        fontSize = 12.sp, color = AccentInk, fontWeight = FontWeight.Medium,
                                        modifier = Modifier
                                            .pressableOn {
                                                if (busy) return@pressableOn
                                                busy = true; notice = "正在同步「${m.name}」…"
                                                scope.launch(Dispatchers.IO) {
                                                    val r = runCatching { TermStorage.sync(ctx, m) }.getOrElse { "✘ ${it.message}" }
                                                    withContext(Dispatchers.Main) { busy = false; notice = r; refresh() }
                                                }
                                            }
                                            .padding(horizontal = 10.dp, vertical = 5.dp)
                                    )
                                }
                                Text(
                                    "移除",
                                    fontSize = 12.sp, color = Ink3,
                                    modifier = Modifier
                                        .pressableOn {
                                            TermStorage.removeMount(ctx, m.id)
                                            notice = "已移除「${m.name}」（镜像缓存保留在应用私有目录，不会删云端/手机文件）"
                                            refresh(); onApply()
                                        }
                                        .padding(horizontal = 10.dp, vertical = 5.dp)
                                )
                            }
                        }
                    }
                }

                Spacer(Modifier.height(4.dp))
                SettingsSecondaryButton(
                    text = "添加 DocumentsProvider 目录（SAF）…",
                    modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                    onClick = { safPicker.launch(null) },
                )
                SettingsSecondaryButton(
                    text = "挂载本机目录（bind）…",
                    modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                    onClick = { mode = "bind"; notice = null },
                )
                SettingsSecondaryButton(
                    text = "添加对象存储（S3 兼容）…",
                    modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                    onClick = { mode = "s3"; notice = null },
                )
                if (mounts.any { it.type != "bind" } || TermStorage.workspaceMount(ctx) != null) {
                    SettingsSecondaryButton(
                        text = "全部同步",
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                        onClick = {
                            if (busy) return@SettingsSecondaryButton
                            busy = true; notice = "正在同步全部挂载…"
                            scope.launch(Dispatchers.IO) {
                                val r = runCatching { TermStorage.syncAll(ctx) }.getOrElse { "✘ ${it.message}" }
                                withContext(Dispatchers.Main) { busy = false; notice = r; refresh() }
                            }
                        },
                    )
                }
                Text(
                    "终端内：`selmount ls` 看挂载表，`selmount sync [名字|all]` 立即同步，`selmount path <名字>` 打印路径。" +
                        "挂载变更会自动重建终端（运行中的命令会中断）。",
                    fontSize = 11.sp, color = Ink4, lineHeight = 15.sp, modifier = Modifier.padding(top = 2.dp),
                )
            }
        }
    }
}

@Composable
private fun SectionTitle(t: String) {
    Text(
        t, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = Ink2,
        modifier = Modifier.padding(top = 14.dp, bottom = 7.dp),
    )
}

@Composable
private fun FormField(label: String, value: String, onChange: (String) -> Unit, hint: String = "", password: Boolean = false) {
    Column(Modifier.fillMaxWidth().padding(top = 10.dp)) {
        Text(label, fontSize = 12.sp, color = Ink3)
        BasicTextField(
            value = value,
            onValueChange = onChange,
            singleLine = true,
            textStyle = TextStyle(color = Ink, fontSize = 14.sp),
            cursorBrush = SolidColor(Accent),
            visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 5.dp)
                .clip(RoundedCornerShape(10.dp))
                .frost(GlassLevel.Sunken, 10.dp)
                .padding(horizontal = 12.dp, vertical = 11.dp),
            decorationBox = { inner ->
                Box(Modifier.fillMaxWidth()) {
                    if (value.isEmpty() && hint.isNotEmpty()) {
                        Text(hint, color = Ink4, fontSize = 13.sp)
                    }
                    inner()
                }
            },
        )
    }
}

@Composable
private fun BindForm(onCancel: () -> Unit, onSubmit: (String, String) -> Unit) {
    var path by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    Text(
        "把宿主上 App 可读的目录 bind 进终端。例：/sdcard/Download → /mnt/host/Download。" +
            "需要「所有文件访问」权限才能读 /sdcard 下的非媒体目录。",
        fontSize = 11.5.sp, color = Ink3, lineHeight = 16.sp, modifier = Modifier.padding(top = 8.dp),
    )
    FormField("宿主目录（绝对路径）", path, { path = it }, hint = "/sdcard/Download")
    FormField("挂载名（可选，决定 guest 路径 /mnt/host/<名字>）", name, { name = it }, hint = "Download")
    Row(Modifier.fillMaxWidth().padding(top = 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Text("取消", fontSize = 13.sp, color = Ink3, modifier = Modifier.pressableOn { onCancel() }.padding(horizontal = 8.dp, vertical = 8.dp))
        Spacer(Modifier.weight(1f))
        SettingsSecondaryButton(text = "保存并挂载", modifier = Modifier.width(150.dp), onClick = { onSubmit(path.trim(), name.trim()) })
    }
}

@Composable
private fun S3Form(onCancel: () -> Unit, onSubmit: (S3Mirror.Config, String) -> Unit) {
    var name by remember { mutableStateOf("") }
    var endpoint by remember { mutableStateOf("") }
    var region by remember { mutableStateOf("auto") }
    var bucket by remember { mutableStateOf("") }
    var prefix by remember { mutableStateOf("") }
    var accessKey by remember { mutableStateOf("") }
    var secretKey by remember { mutableStateOf("") }
    var pathStyle by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }

    Text(
        "S3 兼容对象存储（AWS S3 / Cloudflare R2 / MinIO / OSS、COS 的 S3 端点）。" +
            "桶 + 前缀会镜像到 /mnt/s3/<名字>；Endpoint 只填协议+主机（可带端口），不要带桶名。",
        fontSize = 11.5.sp, color = Ink3, lineHeight = 16.sp, modifier = Modifier.padding(top = 8.dp),
    )
    FormField("挂载名（可选）", name, { name = it }, hint = "留空用桶名")
    FormField("Endpoint", endpoint, { endpoint = it }, hint = "https://<account>.r2.cloudflarestorage.com")
    FormField("Region", region, { region = it }, hint = "auto / us-east-1")
    FormField("Bucket", bucket, { bucket = it }, hint = "my-bucket")
    FormField("Prefix（可选，桶内子目录）", prefix, { prefix = it }, hint = "backup/phone")
    FormField("Access Key", accessKey, { accessKey = it }, hint = "AK...")
    FormField("Secret Key", secretKey, { secretKey = it }, hint = "••••••••", password = true)
    Row(Modifier.fillMaxWidth().padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("Path-style 访问", fontSize = 13.sp, color = Ink)
            Text("MinIO / R2 常用；关闭则用虚拟主机 bucket.<endpoint>（AWS S3 推荐）", fontSize = 10.5.sp, color = Ink4, lineHeight = 14.sp)
        }
        GlassSwitch(checked = pathStyle, onCheckedChange = { pathStyle = it })
    }
    error?.let { Text(it, fontSize = 11.5.sp, color = Accent, modifier = Modifier.padding(top = 8.dp)) }
    Text(
        "密钥只保存在本机应用私有目录（mounts 配置），不会写进终端 mounts.tsv，也不会在列表/日志里回显。",
        fontSize = 10.5.sp, color = Ink4, lineHeight = 14.sp, modifier = Modifier.padding(top = 6.dp),
    )
    Row(Modifier.fillMaxWidth().padding(top = 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Text("取消", fontSize = 13.sp, color = Ink3, modifier = Modifier.pressableOn { onCancel() }.padding(horizontal = 8.dp, vertical = 8.dp))
        Spacer(Modifier.weight(1f))
        SettingsSecondaryButton(text = "保存并同步", modifier = Modifier.width(150.dp), onClick = {
            val cfg = S3Mirror.Config(
                endpoint = endpoint.trim(), region = region.trim().ifBlank { "auto" },
                bucket = bucket.trim(), prefix = prefix.trim(),
                accessKey = accessKey.trim(), secretKey = secretKey.trim(),
                pathStyle = pathStyle,
            )
            val err = cfg.validate()
            if (err != null) { error = err } else { error = null; onSubmit(cfg, name.trim()) }
        })
    }
}
