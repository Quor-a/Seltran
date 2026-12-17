plugins {
    id("com.android.library")
}

android {
    namespace = "ai.seltran.vm"
    compileSdk = 34

    defaultConfig {
        minSdk = 26
        ndk { abiFilters += "arm64-v8a" }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
        disable += "ExpiredTargetSdkVersion"
    }

    // 与主 App 一致：so 压缩进 APK、安装时解到 lib 目录，保证 dlopen/execve 稳定。
    packaging {
        jniLibs.useLegacyPackaging = true
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
        // loader 是保留符号表的 PIE 可执行文件，strip 后行为未验证，保持原样。
        // library 阶段路径前缀是 jni/，用 ** 通配同时覆盖 jni/ 与 lib/。
        jniLibs.keepDebugSymbols += "**/libloader.so"
        jniLibs.keepDebugSymbols += "**/libseltran.so"
        jniLibs.keepDebugSymbols += "**/libselwrap.so"
        jniLibs.keepDebugSymbols += "**/libselshim.so"
        jniLibs.keepDebugSymbols += "**/libOpenglRender.so"
    }
}

dependencies {
    // VM 的 AboutActivity / SelectAppActivity 是 AppCompatActivity，SearchView 也来自 appcompat。
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.core:core:1.13.1")
    // rootfs_3rd.7z（ROM）解压：7z + xz/LZMA2。
    implementation("org.apache.commons:commons-compress:1.28.0")
    implementation("org.tukaani:xz:1.13")
}
