# 打包清单说明

本包 = 当前有效源码 + 最终交付产物 + 完整验证闭环资产（按显式白名单生成）。

## 包含
- 源码: src/ rust/src/ rust/include/ rust/c/ rust/Cargo.* rust/cbindgen.toml jni/ app/src/main/{java,res,assets,AndroidManifest.xml}
- 构建与部署脚本: 根级 *.sh / *.gradle / CMakeLists.txt / profiles.json / settings.gradle，tools/ 全部 56 个 Python 对拍工具与 shell 脚本、jni_stubs、三个 jni_*_diff_main.c 诊断入口
- 示例与策略: examples/ (49) policies/ (18) app/src/main/assets/ (23)
- 验证资产: tools/ (排除 __pycache__)、tests/ 夹具与 run_tests.sh、upstream/ 全部报告与快照
- 文档: README.md VERSIONS.md upstream/*.md
- 最终产物: app/src/main/jniLibs/arm64-v8a/libukernel_jni.so、build/android/ukernel-arm64-v8a、build/arm64-v8a/{ukernel-rs,jni_probe}、build/ukernel-rs、build/ukernel、build/ukernel-c-ref、build/jni/{libukernel_jni.so,jni_harness}、build/{android/,}policies/ 的 12 代 android*.ukp
- 构建脚本 tools/build_apk.sh 仍保留为源码的一部分（可自行复现 APK），但本包不含任何 APK 交付物

## 明确排除（旧/已放弃/可复现的中间物）
- 顶层 6 个历史「新增资产.zip」: Crypto扩展/ELF加载器/FP舍入校准与语义差分/JNI-UI/QEMU语义差分/SVE教学子集 —— 内容已全部并入当前目录树
- 工具链与下载缓存: build/rust-dl、build/rust-toolchain、build/crates-proxy-cache、build/rust-cargo-home、build/qemu-tools （约 1.8 GB，由 tools/deploy_rust.sh 与 deploy_ndk_arm64.sh 自行部署）
- Rust 编译中间物: rust/target/（cargo build 可复现）
- NDK 中间物: obj/、所有 *.o、build/arm64-v8a/*.o、build/jni/*.o
- 中间/诊断二进制: build/jni/jni_{json,capture,tail}_diff、*_asan 变体（源文件在 tools/，按需编译）
- **APK 交付物与整条 APK 构建产物目录**: 所有 *.apk、build/apk/ 全目录（app-arm64-v8a-debug.apk、aligned.apk、base.apk、verify.txt、extracted.so、classes/、dex/、gen/、res/、urandom_shim.so、debug.keystore、javac.log）
- 回归临时目录: build/testtmp/、build/sme_probe/、build/*.log、build/demo_output.txt、build/imp34_round.ukp
- Python 字节码缓存: tools/__pycache__/

## 复现
sh tools/deploy_rust.sh && sh tools/build_rust_ukp.sh && sh tools/deploy_ndk_arm64.sh
sh tests/run_tests.sh build/ukernel     # 972 passed / 0 failed
