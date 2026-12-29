#!/bin/sh
# build_arm64_v8a_probe.sh — 产出真正的 arm64-v8a (ELF64 AArch64) 目标产物
#
# 只依赖 tools/setup_qemu_aarch64.sh 备好的 GNU as/ld 与 qemu-aarch64-static:
#   sh tools/setup_qemu_aarch64.sh && sh tools/build_arm64_v8a_probe.sh
# 产物: build/arm64-v8a/ukernel-aarch64-probe.elf
# 注意: as/ld 程序本身是 x86 主机上的交叉 binutils (宿主工具链), 但产出的 ELF
#       是 AArch64; 校验必须用 `file` 看 ELF 头, 而非看 as 的宿主架构。
set -e
cd "$(dirname "$0")/.."
T=build/qemu-tools/bin
LIB=build/qemu-tools/lib
export LD_LIBRARY_PATH="$LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
[ -x "$T/aarch64-linux-gnu-as" ] || { echo "先运行 tools/setup_qemu_aarch64.sh" >&2; exit 2; }
OUT=build/arm64-v8a
mkdir -p "$OUT"
"$T/aarch64-linux-gnu-as" -o "$OUT/probe.o" tools/arm64_v8a_probe.s
"$T/aarch64-linux-gnu-ld" -o "$OUT/ukernel-aarch64-probe.elf" "$OUT/probe.o"
echo "==> $(file -b "$OUT/ukernel-aarch64-probe.elf")"
"$T/qemu-aarch64-static" "$OUT/ukernel-aarch64-probe.elf"
