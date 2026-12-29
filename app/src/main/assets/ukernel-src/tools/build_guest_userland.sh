#!/bin/sh
# 构建 ukernel guest userland (arm64-v8a/AArch64) 到 build/guest/rootfs。
# 同一份动态二进制 (PT_INTERP=/lib/ld-uk.so.1 + libc-uk.so.6) 在
# ukernel 与 QEMU linux-user (-L build/guest/rootfs) 下差分对拍。
set -eu
cd "$(dirname "$0")/.."
# UK_GUEST_OUT/UK_GUEST_OBJ 可覆盖为私有目录 (phase10: 并发门禁隔离,
# 避免多进程原地重写同一 rootfs/obj 造成撕裂 ELF 与构建竞态); 默认不变。
OUT=${UK_GUEST_OUT:-build/guest/rootfs}
OBJ=${UK_GUEST_OBJ:-build/guest/obj}
CLANG=${CLANG:-clang}
command -v "$CLANG" >/dev/null || { echo "SKIP guest userland: no clang"; exit 3; }
command -v ld.lld >/dev/null || { echo "SKIP guest userland: no ld.lld"; exit 3; }
mkdir -p "$OUT/bin" "$OUT/lib" "$OUT/etc" "$OUT/proc" "$OUT/sys" \
         "$OUT/dev/pts" "$OUT/tmp" "$OUT/var/lib/dpkg" "$OUT/lib/apk/db" \
         "$OUT/usr/bin" "$OBJ"
CFLAGS="--target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -Oz -flto -fno-builtin -fno-stack-protector \
 -Wl,-z,max-page-size=4096 -Wl,-z,common-page-size=4096 -Wl,--build-id=none -Wl,-z,noseparate-code -Wl,-z,norelro -Wl,--no-rosegment \
 -fno-asynchronous-unwind-tables -mgeneral-regs-only -ffunction-sections -fdata-sections \
 -Wall -Wextra -Wno-unused-parameter"
# libc (版本化符号 UKLIBC_1.0, 触发 VERDEF/VERNEED)
$CLANG $CFLAGS -fPIC -shared -Wl,-soname,libc-uk.so.6 \
  -Wl,--version-script=tools/guest/libc.ver -Wl,--gc-sections \
  -o "$OUT/lib/libc-uk.so.6" tools/guest/libc.c
# PT_INTERP 解释器 (ukernel 直跳入口; QEMU 下做迷你 ld.so)
$CLANG $CFLAGS -fPIE -static-pie -fno-lto -fno-builtin -fvisibility=hidden -Wl,--gc-sections \
  -o "$OUT/lib/ld-uk.so.1" tools/guest/ld-uk.c
# 程序: crt0 + 主体, 动态链接 libc-uk, RUNPATH $ORIGIN/../lib
for prog in uksh coreutils; do
  $CLANG $CFLAGS -fPIE -c -o "$OBJ/crt0.o" tools/guest/crt0.S
  $CLANG $CFLAGS -fPIE -c -o "$OBJ/crt0c.o" tools/guest/crt0.c
  $CLANG $CFLAGS -fPIE -c -o "$OBJ/$prog.o" "tools/guest/$prog.c"
  $CLANG $CFLAGS -fPIE -pie -Wl,--dynamic-linker=/lib/ld-uk.so.1 \
    -Wl,-rpath,'$ORIGIN/../lib' -Wl,--gc-sections \
    -o "$OUT/bin/$prog" "$OBJ/crt0.o" "$OBJ/crt0c.o" "$OBJ/$prog.o" \
    -L"$OUT/lib" -l:libc-uk.so.6
done
# 静态 hello (无 interp 差分基线)
$CLANG $CFLAGS -fno-lto -fPIE -c -o "$OBJ/libc.o" tools/guest/libc.c
$CLANG $CFLAGS -fno-lto -fPIE -c -o "$OBJ/crt0c-nolto.o" tools/guest/crt0.c
$CLANG $CFLAGS -fno-lto -fPIE -c -o "$OBJ/coreutils-nolto.o" tools/guest/coreutils.c
$CLANG $CFLAGS -fno-lto -fPIE -static-pie -Wl,--gc-sections \
  -o "$OUT/bin/hello-static" "$OBJ/crt0.o" "$OBJ/crt0c-nolto.o" \
  "$OBJ/coreutils-nolto.o" "$OBJ/libc.o"
ln -sf uksh "$OUT/bin/sh"
for c in echo cat ls pwd true false sleep kill id uname env head wc \
         mkdir rm touch stat hello ukpkg seq basename dirname test; do
  ln -sf coreutils "$OUT/bin/$c"
done
ln -sf ../bin/uksh "$OUT/usr/bin/uksh"
cat > "$OUT/etc/os-release" <<'EOF'
NAME="ukernel guest"
ID=ukernel
PRETTY_NAME="ukernel guest userland (arm64-v8a)"
EOF
cat > "$OUT/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/uksh
EOF
mkdir -p "$OUT/root"
echo "guest userland -> $OUT"
ls -l "$OUT/bin/uksh" "$OUT/bin/coreutils" "$OUT/lib/libc-uk.so.6" \
      "$OUT/lib/ld-uk.so.1" "$OUT/bin/hello-static"
