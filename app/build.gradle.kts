plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.serialization")
}

android {
    namespace = "com.seltran"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.seltran"
        minSdk = 26
        targetSdk = 34
        versionCode = 88
        versionName = "1.0.4"
        // 构建指纹：终端/自检里直接可见，杜绝"装的到底是不是新包"的版本错位问题。
        // 优先取构建命令注入的 -PBUILD_COMMIT=<远端HEAD>（发布包必须带，与 GitHub main 一一对应）；
        // 没注入时退回本地 git（开发期）。
        val _gitShort = (project.findProperty("BUILD_COMMIT") as String?)
            ?.takeIf { it.isNotBlank() }
            ?: try {
                val p = Runtime.getRuntime().exec(arrayOf("git", "-C", rootDir.absolutePath, "rev-parse", "--short", "HEAD"))
                p.inputStream.bufferedReader().readText().trim().ifEmpty { "unknown" }
            } catch (_: Exception) { "unknown" }
        val _ts = System.currentTimeMillis()
        buildConfigField("String", "BUILD_STAMP", "\"build-$_ts commit-$_gitShort\"")
        // 真 PTY（forkpty）等 native 库全部由 Rust 工程预编译进 jniLibs：
        //   libpty.so / libseltran_pty.so ← rust/（scripts/build-rust-native.sh）
        // 不再走 CMake / externalNativeBuild；abiFilters 仍需保留 —— 它同时过滤
        // 依赖 AAR 自带的 x86/x86_64/armeabi-v7a .so，否则 APK 白胖 ~2.5MB。
        ndk { abiFilters += "arm64-v8a" }
    }

    signingConfigs {
        create("release") {
            storeFile = file("seltran-release.keystore")
            storePassword = "seltran2026"
            keyAlias = "seltran"
            keyPassword = "seltran2026"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true; buildConfig = true }
    composeOptions { kotlinCompilerExtensionVersion = "1.5.14" }
    // 调研/审计/鉴定类上游文档保留在源码层，仅不打包进 APK。
    // 许可证/声明（LICENSE* / NOTICE* / LICENSES.md / LICENSE-SCOPE.md）与
    // forge 运行时依赖 forge/PROTOCOL.md 不在排除之列。
    androidResources.ignoreAssetsPattern = (
        "!.svn:!.git:!.ds_store:!*.scc:.*:!CVS:!thumbs.db:!picasa.ini:!*~:" +
        "ukernel-src/README.md:" +
        "ukernel-src/android-app/README.md:" +
        "ukernel-src/upstream/*.md"
    )
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
        // 与 manifest 的 extractNativeLibs=true 配套：so 压缩进 APK、安装时解到 lib 目录。
        // 换来的是「任何设备/任何安装器都能 dlopen」——体积大 ~1MB，值得。
        jniLibs.useLegacyPackaging = true
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.05.00")
    implementation(composeBom)

    // 后台虚拟屏：Seltran 的 Shower 客户端（app_process 服务 + AIDL + H.264 视频流）
    implementation(project(":showerclient"))
    implementation(project(":kaleidobox"))

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.7.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.7.0")
    implementation("androidx.activity:activity-compose:1.9.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    // Seltran 虚拟屏悬浮窗原样引用了这套图标别名（TI），不加就整份编不过
    implementation("br.com.devsrsouza.compose.icons:tabler-icons-android:1.1.1")
    implementation("androidx.datastore:datastore-preferences:1.1.1")

    // Shizuku：真实集成（授权后用 shell 级 pm grant 授予被系统限制的权限）
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("dev.rikka.shizuku:aidl:13.1.5")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.6.3")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okhttp3:okhttp-sse:4.12.0")
    // SeltranBox 脚本匣引擎：JS 由自研无 GC Rust 引擎 seltran-js 执行
    // （rust/crates/seltran-js → scripts/build-rust-native.sh 产出 jniLibs/arm64-v8a/libseltran_js.so，
    //  JNI 入口 com.seltran.seltranbox.JsEngine；原 org.mozilla:rhino 与工作流 WebView 均已移除）。
    // Jsoup 仍负责 crawler 的 CSS 选择器与结构化抽取。
    implementation("org.jsoup:jsoup:1.17.2")
    // 无线调试 ADB（TLS 导出密钥）+ 密钥/证书生成 + SAF 工作区
    implementation("org.conscrypt:conscrypt-android:2.5.2")
    implementation("org.bouncycastle:bcprov-jdk15on:1.70")
    implementation("org.bouncycastle:bcpkix-jdk15on:1.70")
    implementation("androidx.documentfile:documentfile:1.0.1")
    // 真正的文档能力：WebViewAssetLoader 渲染 docx/xlsx/pptx/pdf（内置 mammoth/xlsx/pdf.js）
    implementation("androidx.webkit:webkit:1.9.0")
    // AI 生成真正的 Office 文档（docx/xlsx）
    implementation("org.apache.poi:poi:5.2.5")
    implementation("org.apache.poi:poi-ooxml:5.2.5")
    implementation("stax:stax-api:1.0.1")

    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
    // JVM 单测里 android.jar 的 org.json 是 stub（抛 "not mocked"），
    // UiCardParser 等用 org.json 的解析测试需要真实实现才能跑。
    testImplementation("org.json:json:20231013")
}

android {
    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

// ── Rust 原生库（libpty / libseltran_pty）───────────────────────────────
// 每次构建前调 scripts/build-rust-native.sh：Cargo 增量编译（Rust 2024 +
// rustc stable 1.101 + jni 0.22.5 + libc 0.2.192），产物直接落到
// app/src/main/jniLibs/arm64-v8a/，杜绝旧 .so 混进 APK。
val buildRustNative by tasks.registering(Exec::class) {
    group = "build"
    description = "Build Rust PTY libraries for arm64-v8a"
    workingDir = rootProject.projectDir
    val bash = listOf(
        System.getenv("GIT_BASH"),
        "C:/Program Files/Git/bin/bash.exe",
        "C:/Program Files/Git/usr/bin/bash.exe",
        "/bin/bash",
        "/usr/bin/bash",
    ).filterNotNull().firstOrNull { File(it).isFile } ?: "bash"
    commandLine(bash, "scripts/build-rust-native.sh")
    outputs.upToDateWhen { false }
}
tasks.named("preBuild") { dependsOn(buildRustNative) }
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("JniLibFolders") }
    .configureEach { dependsOn(buildRustNative) }
