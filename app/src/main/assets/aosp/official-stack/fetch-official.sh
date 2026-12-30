#!/usr/bin/env bash
# fetch-official.sh —— 只拉安卓官方（android.googlesource.com / kernel.org）资产
#
# 数据源: official-faces.tsv (6类×11面 66格) + official-hidden.tsv + official-adb-extra.tsv + official-opensource-surface.tsv (开源面全图)
# 不含任何 Seltran 侧命令/网关/权限映射; 生成 MANIFEST.txt 也只写官方字段。
#
# 用法:
#   ./fetch-official.sh --all --dry-run
#   ./fetch-official.sh --component init_boot --face 分区
#   ./fetch-official.sh --face 构建 --out ./official-out
#   ./fetch-official.sh --hidden-only --out ./official-out
#   ./fetch-official.sh --all --mode clone --out ./official-out
#   ./fetch-official.sh --all --ref android-14.0.0_r1
#
# mode=gitiles (默认): 逐文件 Gitiles ?format=TEXT (base64)，最轻，适合边角路径
# mode=clone         : 浅克隆 --filter=blob:none 后按目录切片，适合整棵子树
#
# 只做只读拉取、切片、算 SHA-256。不签名、不重打包、不刷入、不提权、不解锁。

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FACES="$HERE/official-faces.tsv"
HIDDEN="$HERE/official-hidden.tsv"
EXTRA="$HERE/official-adb-extra.tsv"
SURF="$HERE/official-opensource-surface.tsv"
OUT="$HERE/official-out"
COMP="all"; FACE="all"; MODE="gitiles"; REF=""; AOSP_REF=""; KERNEL_REF=""; HIDDEN_ONLY=0; ALL=0; DRY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --component) COMP="$2"; shift 2 ;;
    --face) FACE="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --aosp-ref) AOSP_REF="$2"; shift 2 ;;
    --kernel-ref) KERNEL_REF="$2"; shift 2 ;;
    --hidden-only) HIDDEN_ONLY=1; shift ;;
    --all) ALL=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[[ "$MODE" == "gitiles" || "$MODE" == "clone" ]] || { echo "✘ --mode 只能 gitiles|clone" >&2; exit 2; }
[[ -f "$FACES" && -f "$HIDDEN" && -f "$EXTRA" && -f "$SURF" ]] || { echo "✘ 缺官方表(faces/hidden/adb-extra/opensource-surface)" >&2; exit 1; }
mkdir -p "$OUT"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/seltran-official.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
: > "$OUT/missing.tsv"; : > "$OUT/fetch.log"
if command -v sha256sum >/dev/null 2>&1; then SHA_BIN="sha256sum"; else SHA_BIN="shasum -a 256"; fi

first_ref() { local r="${1%%..*}"; r="${r%%;*}"; [[ -n "$REF" ]] && r="$REF"; echo "$r"; }
first_repo() { echo "${1%%;*}"; }

# 一行含多个官方仓时，路径该归到哪个仓（否则会全部挂到第一个仓，产生假缺项）。
# 输出 "<repo>|<aosp|kernel>"，ref 由调用方按 kind 选。
pick_repo() {
  local p="$1"
  case "$p" in
    mkbootimg.py|unpack_bootimg.py|repack_bootimg.py|gki/*|gki/certify_bootimg.py|include/bootimg/*|bootimg.h|boot_img_hdr_v*|vendor_boot_img_hdr_v*|--output_pubkey|dtb_addr_field|recovery_dtbo) echo "platform/system/tools/mkbootimg|aosp" ;;
    system/core/mkbootimg/*|mkbootfs|ramdisk.img) echo "platform/system/core|aosp" ;;
    BOARD_MKBOOTIMG_ARGS|header_version|BOARD_BOOTIMG_HEADER_VERSION|BOARD_PREBUILT_DTBOIMAGE|dtb_offset|BOARD_RAMDISK_OFFSET|BOARD_KERNEL_TAGS_OFFSET|BOARD_INIT_BOOT_IMAGE_PARTITION_SIZE|baseline.prof|baseline-prof.txt|startup-prof.txt|assets/dexopt/*|CUJ|"dexopt 编译过滤器"|speed-profile|"kernel 虚拟分区"|"ramdisk 虚拟分区") echo "platform/build|aosp" ;;
    "VTS 检查 boot/recovery 映像格式"|gki_certify_bootimg_test) echo "platform/test/vts-testcase|aosp" ;;
    apex/*|apex/) echo "|aosp" ;;
    system/update_engine/*|update_engine/*|payload_consumer/*|payload_generator/*|update_verifier*|update_engine_client*) echo "platform/system/update_engine|aosp" ;;
    system/libsnapshot/*|libsnapshot/*|snapuserd*) echo "platform/system/libsnapshot|aosp" ;;
    boot_control.h|hardware/libhardware/*|bootctl*|system/extras/bootctl/*) echo "platform/hardware/libhardware|aosp" ;;
    AB_OTA_UPDATER*|AB_OTA_PARTITIONS*|TARGET_NO_RECOVERY*|BOARD_USES_RECOVERY_AS_BOOT*|payload.bin|payload_properties.txt|updater_sample/*|SystemUpdaterSample*) echo "platform/build|aosp" ;;
    cmds/app_process/*|app_main.cpp|ZygoteInit.java|ZygoteServer.java|com_android_internal_os_Zygote.cpp|core/java/com/android/internal/os/*|fd_utils.cpp|services/java/*) echo "platform/frameworks/base|aosp" ;;
    dalvik.vm.usap_pool_enabled|BOOTCLASSPATH|SYSTEMSERVERCLASSPATH|dalvik.vm.profilebootclasspath|local.prop|target/product/runtime_libart.mk) echo "platform/build|aosp" ;;
    staticlibs/netd/binder/*|INetd.aidl|INetdUnsolicitedEventListener|BpfCoordinator) echo "platform/packages/modules/Connectivity|aosp" ;;
    netd/*|server/TrafficController*|bpfloader/*|libbpf/*|BpfNetworkStatsTest.cpp|TrafficControllerTest.cpp|/system/etc/bpf/|sys/fs/bpf) echo "platform/system/netd|aosp" ;;
    kernel/bpf/*|net/netfilter/*|xt_bpf|xt_qtaguid|bpf\(2\)) echo "kernel/common|kernel" ;;
    system/binder/*|IBluetooth.aidl|IBluetoothMetadataListener|android/app/*|framework/java/android/bluetooth/*|system/bt/*|system/gd/*|build.py|btadapterd|libbluetooth.so|libbluetooth_jni.so) echo "platform/packages/modules/Bluetooth|aosp" ;;
    wpa_supplicant/*|hostapd/*|wpa_supplicant.conf|hostapd.conf) echo "platform/external/wpa_supplicant_8|aosp" ;;
    wifi/aidl/*|wifi/supplicant/aidl/*|wifi/hostapd/aidl/*|IWifi.aidl|IWifiChip.aidl|ISupplicant.aidl|IHostapd.aidl) echo "platform/hardware/interfaces/wifi|aosp" ;;
    services/core/java/com/android/server/power/*|services/core/java/com/android/server/thermal/*|core/java/android/os/PowerManager.java|power/aidl/*|thermal/aidl/*|IThermalService|IThermalEventListener|IThermalStatusListener) echo "platform/frameworks/base|aosp" ;;
    device/google/bluejay/powerhint.json|powerhint.json|thermal_info_config.json|POWER_HINT_SUSTAINED_PERFORMANCE) echo "platform/hardware/interfaces|aosp" ;;
    Android.bp|androidmk/*|bp2build/*|ui/build/*|bpfmt|srcs|":<module-name>"|tools/r8/*|java/*|genrule/*) echo "platform/build/soong|aosp" ;;
    arch/arm64/kvm/*|virt/kvm/*|drivers/android/binder/rust_*|rust_binder_main.rs|rust_binderfs.c|kernel/trace/*) echo "kernel/common|kernel" ;;
    pvmfw/*|microdroid/*|virtualizationmanager/*|dice/*|instance.img) echo "platform/packages/modules/Virtualization|aosp" ;;
    crosvm/*|src/|memslot) echo "platform/external/crosvm|aosp" ;;
    cmds/statsd/*|cmds/incidentd/*|cmds/atrace/*|logd/*|apex/*) echo "platform/frameworks/base|aosp" ;;
    src/traced/*|src/profiling/*|protos/perfetto/trace/*|tracing_service_state.proto|IncidentReportConfig|trace.proto|/data/misc/perfetto-traces) echo "platform/external/perfetto|aosp" ;;
    cmds/statsd/*|Atom) echo "platform/packages/modules/StatsD|aosp" ;;
    docs/*|compatibility/*|AndroidProducts.mk|target/product/gsi/*) echo "platform/build|aosp" ;;
    device/google/cuttlefish/*) echo "device/google/cuttlefish|aosp" ;;
    cmds/overlay/*|tools/aapt2/*|services/core/java/com/android/server/om/*|idmap|OverlayManagerService) echo "platform/frameworks/base|aosp" ;;
    libs/binder/ndk/*|libs/binder/rust/*|libbinder_ndk.so|libbinder_rs) echo "platform/frameworks/native|aosp" ;;
    runtime/*|compiler/*|dex2oat/*|libdexfile/*|libartbase/*|libart*|art_method*|boot.art|base.art|*.oat|*.vdex|*.art|dex2oat) echo "platform/art|aosp" ;;
    apexd/*|apexer/*|apex_manifest.json|apex_manifest.pb|apex_payload.img|apex_pubkey|system/apex/*) echo "platform/system/apex|aosp" ;;
    aidl_api/*|aidl_language_y.yy|aidl_language_l.ll|aidl_checkapi.cpp|generate_aidl_mappings.cpp|aidl_to_cpp.cpp|aidl_to_java.cpp|aidl_to_ndk.cpp|aidl_to_rust.cpp|aidl.cpp) echo "platform/system/tools/aidl|aosp" ;;
    VintfObject.cpp|AssembleVintf.cpp|parse_xml.cpp|CompatibilityMatrix.cpp|KernelConfigParser.cpp|xsd/*|analyze_matrix/*|include/vintf/*|lshal) echo "platform/system/libvintf|aosp" ;;
    libc/*|libm/*|libdl/*|linker/*|linker64|android_ids[]|config.fs) echo "platform/bionic|aosp" ;;
    ojluni/*|luni/*|core-for-system-modules.jar|android.jar) echo "platform/libcore|aosp" ;;
    vold/*|cryptfs.cpp|KeyStorage.cpp|fstab.hardware|init.hardware.rc|metadata_encryption) echo "platform/system/vold|aosp" ;;
    gatekeeper/aidl/*|weaver/aidl/*) echo "platform/hardware/interfaces/security|aosp" ;;
    media/*|camera/*|audio/*|libstagefright*|libmediaplayerservice*|libsurfaceflinger*|media_profiles.xml|audio_policy_configuration.xml|camera_profiles.xml) echo "platform/frameworks/av|aosp" ;;
    hostsidetests/*|cts/*|tools/tradefed/*|test/vts-testcase/*|atest|atesta/*) echo "platform/cts|aosp" ;;
    prebuilts/module_sdk/*|module_sdk/*|api-versions.xml|current/*|.sdk) echo "platform/prebuilts/module_sdk|aosp" ;;
    mm/*|fs/*|net/*|sched/*|block/*|arch/arm64/*) echo "kernel/common|kernel" ;;
    cmds/servicemanager*) echo "platform/frameworks/native|aosp" ;;
    security/selinux/*|security/security.c|include/linux/lsm_hook_defs.h|include/linux/security.h|include/linux/lsm_hooks.h|security/Kconfig) echo "kernel/common|kernel" ;;
    libselinux/*|libsepol/*|checkpolicy/*|checkmodule*|dispol|secilc/*|external/selinux/*|README.android|chkcon|policy_*.y|policy_*.l|cil_*|label_android_property.c|android_seapp.c) echo "platform/external/selinux|aosp" ;;
    tools/*|definitions.mk|build/soong|private/compat|private/mapping|prebuilts/api|SELinuxMMAC.java|tools/README|system/sepolicy/*) echo "platform/system/sepolicy|aosp" ;;
    services/core/java/*|com_android_internal_os_Zygote.cpp|android_os_SELinux.cpp|SELinux.java) echo "platform/frameworks/base|aosp" ;;
    make/*|core/Makefile|tools/releasetools*|target/product/*|Android.mk|BoardConfig.mk|development/tools/*|build/make/*) echo "platform/build|aosp" ;;
    libavb*|avbtool.py|test/data|test/data/*|test/data*|test/avbtool_unittest.cc|external/avb/*) echo "platform/external/avb|aosp" ;;
    drivers/android/*|include/uapi/linux/android/*|kernel/module*|kernel/configs|kernel/configs/*|scripts/*|crypto/*|certs/*|build.config*|abi_gki*|include/linux/*|include/generated/*|Kconfig|Makefile) echo "kernel/common|kernel" ;;
    init/main.c|init/do_mounts.c|init/initramfs.c|include/linux/start_kernel.h) echo "kernel/common|kernel" ;;
    init/*|rootdir/*|fs_mgr*|fastbootd*|libcutils/*|cmds/*|bootloader_message*|device/fastbootd*) echo "platform/system/core|aosp" ;;
    private/*|public/*|compat/*|mapping/*|prebuilts/*|security_classes|access_vectors|attributes|keys.conf|mac_permissions.xml|Android.mk) echo "platform/system/sepolicy|aosp" ;;
    libs/binder*|include/binder/*|cmds/servicemanager*|frameworks/native/*) echo "platform/frameworks/native|aosp" ;;
    aidl*|generate_*|system/tools/aidl/*) echo "platform/system/tools/aidl|aosp" ;;
    core/java/*|core/jni/*) echo "platform/frameworks/base|aosp" ;;
    include/bootimg/*|mkbootimg.py|unpack_bootimg.py|repack_bootimg.py|gki/*) echo "platform/system/tools/mkbootimg|aosp" ;;
    app/aboot*|platform/msm_shared/*|lib/ptable/*|lib/boot_verifier*|lib/openssl/*|dev/fbcon/*|arch/arm64/*|target/*|LK*|include/target.h) echo "platform/bootable/bootloader/lk|aosp" ;;
    edk2*|bootable/bootloader/edk2/*) echo "platform/bootable/bootloader/edk2|aosp" ;;
    include/hardware/*|hardware/libhardware/*) echo "platform/hardware/libhardware|aosp" ;;
    fastboot/*|hardware/interfaces/*|boot/*|manifest.xml) echo "platform/hardware/interfaces|aosp" ;;
    bootctl*|tests/bootloader*|system/extras/*|partition_tools/*) echo "platform/system/extras|aosp" ;;
    cmds/cmd/*|cmds/cmd.cpp|cmd.cpp|cmd.h|libs/binder/*|libs/binder/*|IShellCallback.h|IResultReceiver.h|Binder.cpp|IServiceManager.cpp) echo "platform/frameworks/native|aosp" ;;
    cmds/am/*|cmds/pm/*|cmds/wm/*|cmds/input/*|cmds/content/*|cmds/settings/*|cmds/svc/*|cmds/screencap/*|cmds/app_process/*|cmds/ime/*|cmds/media/*|cmds/bmgr/*|cmds/bu/*|cmds/requestsync/*|cmds/backup/*|core/java/*|services/core/java/*|data/etc/*|etc/permissions/*|core/res/*|am.jar|app_main.cpp|app_process) echo "platform/frameworks/base|aosp" ;;
    run-as/*|run-as.cpp|init/property_service.cpp|init/init.cpp|libcutils/include/private/*|android_filesystem_config.h) echo "platform/system/core|aosp" ;;
    hardware/interfaces/security/keymint/*|keymint/*|IRemotelyProvisionedComponent*|IKeyMintDevice*|KeyPermission.aidl|keymint/aidl/*) echo "platform/hardware/interfaces/security/keymint|aosp" ;;
    packages/modules/RemoteKeyProvisioning/*|system-server/*|com.android.rkpd*|RemoteProvisioner*|rkp/*) echo "platform/packages/modules/RemoteKeyProvisioning|aosp" ;;
    apksig/*|apksigner*|cts/hostsidetests/appsecurity/*|PkgInstallSignatureVerificationTest.java) echo "platform/build|aosp" ;;
    Settings.java|services/core/java/com/android/server/pm/permission/*|services/core/java/com/android/server/pm/SELinuxMMAC.java|core/java/android/provider/Settings*|core/java/android/app/AppOpsManager.java|core/java/android/security/keystore/*|AndroidKeyStore*) echo "platform/frameworks/base|aosp" ;;
    keystore2_key_contexts|seapp_contexts|mac_permissions.xml|keys.conf|security_classes|access_vectors) echo "platform/system/sepolicy|aosp" ;;
    keystore2/*) echo "platform/system/keystore2|aosp" ;;
    libvintf*|system/libvintf/*) echo "platform/system/libvintf|aosp" ;;
    libhidl*|system/libhidl/*) echo "platform/system/libhidl|aosp" ;;
    hwservicemanager*) echo "platform/system/hwservicemanager|aosp" ;;
    mkdtimg*|external/dtc/*|dtc) echo "platform/external/dtc|aosp" ;;
    recovery*|bootable/recovery/*) echo "platform/bootable/recovery|aosp" ;;
    toybox*|system/extras/*) echo "platform/system/extras|aosp" ;;
    adb.cpp|adb.h|adb_auth.h|adb_io.*|adb_listeners.*|adb_mdns.*|adb_trace.*|adb_unique_fd.*|adb_utils.*|adb_wifi.h|adb.bash|adb_integration_test_*|adbd_test.*|apacket_reader.*|benchmark_device.py|bugreport_test.cpp|compression_utils.h|file_sync_protocol.h|mdns_test.cpp|MODULE_LICENSE_APACHE2|NOTICE|OWNERS|PREUPLOAD.cfg|README.md|run-device-tests.sh|security_log_tags.h|services.cpp|services.h|shell_protocol.h|shell_service_protocol*|socket.h|socket_spec.*|socket_test.cpp|sockets.cpp|sockets.dia|sysdeps*|test_adb.py|test_device.py|TEST_MAPPING|trace.sh|transfer_id.h|transport.cpp|transport.h|transport_benchmark.cpp|transport_fd.cpp|transport_test.cpp|types.cpp|types.h|types_test.cpp|apex/*|client/*|coverage/*|crypto/*|daemon/*|docs/*|fastdeploy/*|fdevent/*|libs/*|pairing_auth/*|pairing_connection/*|proto/*|test_device_apks/*|test_utils/*|tls/*|tools/*|*.dia|*.py|*.sh|*.xml|*.map|*.cfg|protocol.txt|SERVICES.TXT|SYNC.TXT|OVERVIEW.TXT|SOCKET-ACTIVATION.txt) echo "platform/packages/modules/adb|aosp" ;;
    *) echo "|aosp" ;;
  esac
}

# 裸名/概念词/模块名 -> 官方精确路径（不猜，无法解析就登记）
declare -A ALIAS_C=() ALIAS_K=()
while IFS=$'\t' read -r a c k note; do
  [[ "$a" == \#* || -z "$a" ]] && continue
  ALIAS_C["$a"]="$c"; ALIAS_K["$a"]="$k"
done < <(grep -v '^#' "$HERE/official-alias.tsv" 2>/dev/null)

# 输出 "<repo>|<aosp|kernel>|<resolved_path>"
resolve_path() {
  local p="$1" repo_list="$2" c best="" cr
  if [[ -n "${ALIAS_C[$p]:-}" ]]; then
    local IFS=';'; local -a cs=(); read -ra cs <<< "${ALIAS_C[$p]}"
    for c in "${cs[@]}"; do
      cr="${c%%=*}"
      if [[ ";$repo_list;" == *";$cr;"* ]]; then best="$c"; break; fi
    done
    [[ -z "$best" ]] && {
      # 该行只有一个官方仓时，裸名归本行仓并保留原名，不跳到 alias 的第一候选仓
      if [[ "$repo_list" != *";"* ]]; then
        local k="aosp"; [[ "$repo_list" == "kernel/common" ]] && k="kernel"
        echo "$repo_list|$k|$p"
        return
      fi
      # 唯一候选是人工核过的精确映射，属权威归属，不算猜
      if [[ ${#cs[@]} -eq 1 ]]; then best="${cs[0]}"; fi
      # 多仓行、多候选且无行内匹配：不跳到第一候选仓，留空由调用方如实登记
      if [[ -z "$best" ]]; then echo "|${ALIAS_K[$p]}|${cs[0]#*=}"; return; fi
    }
    echo "${best%%=*}|${ALIAS_K[$p]}|${best#*=}"
  else
    local pr; pr="$(pick_repo "$p")"
    local r_repo="${pr%%|*}" r_kind="${pr##*|}"
    if [[ -z "$r_repo" ]]; then
      # 该行只有一个官方仓时，裸目录/裸文件名可安全归到它；多仓行不猜，留空由调用方登记
      [[ "$repo_list" != *";"* ]] && r_repo="$repo_list"
    fi
    echo "$r_repo|$r_kind|$p"
  fi
}

# 从 ref 列里挑 aosp tag / ACK 分支（ref 列可能是 "<aosp>..<aosp>" 或 "<ack>;<ack>,<ack>"）
ref_for() {
  local kind="$1" raw="$2" r=""
  [[ -n "$REF" ]] && { echo "$REF"; return; }
  if [[ "$kind" == "kernel" ]]; then
    [[ -n "$KERNEL_REF" ]] && { echo "$KERNEL_REF"; return; }
    r=$(echo "$raw" | grep -oE 'common-android[0-9]+-[0-9]+(\.[0-9]+)?' | head -1)
    [[ -z "$r" ]] && r="common-android14-6.1"
  else
    [[ -n "$AOSP_REF" ]] && { echo "$AOSP_REF"; return; }
    r=$(echo "$raw" | grep -oE 'android-[0-9]+\.[0-9]+\.[0-9]+_r[0-9]+' | head -1)
    [[ -z "$r" ]] && r="android-14.0.0_r1"
  fi
  echo "$r"
}

fetch_gitiles() {
  local repo="$1" ref="$2" path="$3" dst="$4"
  local url="https://android.googlesource.com/${repo}/+/${ref}/${path}?format=TEXT"
  mkdir -p "$(dirname "$dst")"
  if [[ $DRY -eq 1 ]]; then echo "    [dry] $url"; return 0; fi
  if curl -fsSL --max-time 60 "$url" | base64 -d > "$dst.part" 2>/dev/null && [[ -s "$dst.part" ]]; then
    mv "$dst.part" "$dst"; return 0
  fi
  rm -f "$dst.part"
  local hint="Gitiles 未取到(路径/分支差异)"
  [[ "$path" != *.* ]] && hint="Gitiles 未取到(可能是目录，改用 --mode clone 切片)"
  echo "$ref	$repo/$path	$hint" >> "$OUT/missing.tsv"
  return 1
}

clone_repo() {
  local repo="$1" ref="$2" cache="$3"
  local url="https://android.googlesource.com/${repo}"
  if [[ $DRY -eq 1 ]]; then echo "    [dry] git clone --depth 1 --filter=blob:none -b $ref $url"; return 0; fi
  [[ -d "$cache/.git" ]] && return 0
  git clone --depth 1 --filter=blob:none -b "$ref" "$url" "$cache" >>"$OUT/fetch.log" 2>&1 \
    || { echo "$ref	$repo	clone 失败" >> "$OUT/missing.tsv"; return 1; }
}

slice_from_clone() {
  local cache="$1" path="$2" dst="$3" ref="$4" repo="$5"
  path="${path#./}"
  if [[ -e "$cache/$path" ]]; then
    mkdir -p "$dst/$(dirname "$path")"
    cp -a "$cache/$path" "$dst/$path" 2>/dev/null || true
  else
    echo "$ref	$repo/$path	路径在参考 ref 下不存在" >> "$OUT/missing.tsv"
  fi
}

manifest() {
  # $1 dst, 其余为 "key: value" 行
  local dst="$1"; shift
  : > "$dst/MANIFEST.txt"
  for kv in "$@"; do printf '%-18s: %s\n' "${kv%%:*}" "${kv#*: }" >> "$dst/MANIFEST.txt"; done
}

process_row() {
  # 统一入口: comp face repo ref paths symbols artifacts license hidden_note authority source
  local comp="$1" face="$2" repo="$3" ref="$4" paths="$5" symbols="$6" artifacts="$7" license="$8" hidden="$9" authority="${10}" source="${11}"
  [[ "$COMP" != "all" && "$comp" != "$COMP" ]] && return
  [[ "$FACE" != "all" && "$face" != "$FACE" ]] && return
  local r; r="$(first_ref "$ref")"
  local rp; rp="$(first_repo "$repo")"
  local multi=0; [[ "$repo" == *";"* ]] && multi=1
  local tag="${source}__${comp}__${face}"
  local dst="$OUT/${tag//\//_}"
  mkdir -p "$dst"
  echo "→ [$source] $comp / $face  [$rp @ $r]$( [[ $multi -eq 1 ]] && echo ' (多仓，逐路径归属)' )"

  local IFS=';'; local -a ps=(); read -ra ps <<< "$paths"
  declare -A CACHE=()
  for p in "${ps[@]}"; do
    [[ -z "$p" ]] && continue
    local use_ref="$r" resolved="$p" r_kind="aosp" pr="" use_repo=""
    if [[ $multi -eq 1 || -n "${ALIAS_C[$p]:-}" ]]; then
      pr="$(resolve_path "$p" "$repo")"
      local r_repo="${pr%%|*}"; local rest="${pr#*|}"; r_kind="${rest%%|*}"; resolved="${rest#*|}"
      use_repo="$r_repo"
      use_ref="$(ref_for "$r_kind" "$ref")"
    else
      use_repo="$rp"
    fi
    if [[ -z "$use_repo" ]]; then
      echo "$use_ref	$repo/$p	多仓行无法归属到具体官方仓(不猜)" >> "$OUT/missing.tsv"
      continue
    fi
    if [[ "$MODE" == "gitiles" ]]; then
      fetch_gitiles "$use_repo" "$use_ref" "$resolved" "$dst/src/$(echo "$use_repo" | tr '/' '_')/$resolved"
    else
      local cache="$TMP/$(echo "$use_repo-$use_ref" | tr '/.' '__')"
      if [[ -z "${CACHE[$cache]:-}" ]]; then clone_repo "$use_repo" "$use_ref" "$cache" || continue; CACHE[$cache]=1; fi
      slice_from_clone "$cache" "$resolved" "$dst/src/$(echo "$use_repo" | tr '/' '_')" "$use_ref" "$use_repo"
    fi
  done

  [[ $DRY -eq 1 ]] && return
  manifest "$dst" \
    "component:$comp" "face:$face" "source:$source" "upstream_repo:$repo" \
    "ref:$ref" "resolved_ref:$r" "upstream_path:$paths" \
    "official_symbols:$symbols" "official_artifacts:$artifacts" \
    "license:$license" "hidden_reason:$hidden" "authority:$authority"
}

echo "== 官方资产拉取 (component=$COMP face=$FACE mode=$MODE hidden_only=$HIDDEN_ONLY) =="

while IFS=$'\t' read -r comp face repo ref paths symbols artifacts license why authority; do
  [[ "$comp" == \#* || -z "$comp" ]] && continue
  process_row "$comp" "$face" "$repo" "$ref" "$paths" "$symbols" "$artifacts" "$license" "$why" "$authority" "adb_extra" || true
done < <(grep -v '^#' "$EXTRA")

if [[ $HIDDEN_ONLY -eq 0 ]]; then
  while IFS=$'\t' read -r comp face range repo ref paths symbols artifacts license method contract authority; do
    [[ "$comp" == \#* || -z "$comp" ]] && continue
    process_row "$comp" "$face" "$repo" "$ref" "$paths" "$symbols" "$artifacts" "$license" "-" "$authority" "faces"
  done < <(grep -v '^#' "$FACES")
fi

while IFS=$'\t' read -r comp face repo ref paths symbols artifacts license why authority; do
  [[ "$comp" == \#* || -z "$comp" ]] && continue
  process_row "$comp" "$face" "$repo" "$ref" "$paths" "$symbols" "$artifacts" "$license" "$why" "$authority" "hidden" || true
done < <(grep -v '^#' "$HIDDEN")

while IFS=$'\t' read -r sid subs shape vis repo ref paths symbols artifacts authority; do
  [[ "$sid" == \#* || -z "$sid" ]] && continue
  process_row "$subs" "$shape" "$repo" "$ref" "$paths" "$symbols" "$artifacts" "-" "-" "$authority" "surface" || true
done < <(grep -v '^#' "$SURF")

if [[ $DRY -eq 1 ]]; then echo "== dry-run 结束 =="; exit 0; fi

( cd "$OUT" && find . -type f ! -name 'checksums.sha256' ! -name 'missing.tsv' ! -name 'fetch.log' \
    -print0 | sort -z | xargs -0 $SHA_BIN ) > "$OUT/checksums.sha256" 2>/dev/null || true

N=$(find "$OUT" -type f ! -name 'checksums.sha256' ! -name 'missing.tsv' ! -name 'fetch.log' | wc -l | tr -d ' ')
echo "== 完成: $N 个文件, $(wc -l < "$OUT/checksums.sha256" | tr -d ' ') 条 SHA-256 =="
echo "   缺项 $OUT/missing.tsv（如实登记，不算失败）；日志 $OUT/fetch.log"
