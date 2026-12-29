#!/bin/sh
# proot-direct.sh -- canonical DIRECT proot launch (uid0 / shelluid / self-repair).
#
# Root cause this fixes (真机反馈 2026-12-28, see PROOT-DIRECT-phase18.md):
#   libproot.so DT_NEEDED is hard-coded "libtalloc.so.2" (SONAME of talloc),
#   but the APK jniLibs entry is named "liblibtalloc.so.2.so"
#   (lib + libtalloc.so.2 + .so, to satisfy the lib*.so packaging rule),
#   and libproot.so RUNPATH points at a foreign stale path
#   (/data/data/com.nightmare.code/files/usr/lib).  So a bare direct exec
#     $nativeLibraryDir/libproot.so -0 -r <rootfs> ...
#   dies in the dynamic linker before main(): libtalloc.so.2 not found.
#   The independent linux-tool/terminal path works only because TtyBridge
#   first symlinks bin/libtalloc.so.2 -> liblibtalloc.so.2.so and sets
#   LD_LIBRARY_PATH=<nativeLibDir>:<binDir>:... plus PROOT_LOADER.
#   proot -0 (fake uid0) itself is NOT the bug: the working path uses -0 too.
#   The difference is purely link-name + loader env setup, which the direct
#   uid0 path bypassed.  Never exec libproot.so bare; go through this script.
#
# Usage:
#   UK_PROOT_NATIVE_DIR=<nativeLibraryDir> tools/proot-direct.sh --check
#   UK_PROOT_NATIVE_DIR=<nativeLibraryDir> tools/proot-direct.sh --dry-run -- -0 -r ROOTFS /bin/sh
#   UK_PROOT_NATIVE_DIR=<nativeLibraryDir> tools/proot-direct.sh -- -0 -r ROOTFS /bin/sh -l
# Optional env:
#   UK_PROOT_LINK_DIR  writable dir for the libtalloc.so.2 symlink
#                      (default: ${TMPDIR:-/data/local/tmp}/uk-proot-links;
#                       uid0/shell can write /data/local/tmp, app uid should
#                       pass its private files/usr/bin like TtyBridge does)
#   UK_PROOT_TMP_DIR   PROOT_TMP_DIR (default: $UK_PROOT_LINK_DIR/tmp)
set -eu

MODE=exec
case "${1:-}" in
  --check)   MODE=check; shift ;;
  --dry-run) MODE=dry; shift ;;
esac
[ "${1:-}" = "--" ] && shift

NATIVE=${UK_PROOT_NATIVE_DIR:-}
if [ -z "$NATIVE" ]; then
  echo "proot-direct: UK_PROOT_NATIVE_DIR unset (need dir containing libproot.so)" >&2
  exit 2
fi
LINK=${UK_PROOT_LINK_DIR:-${TMPDIR:-/data/local/tmp}/uk-proot-links}
TMPD=${UK_PROOT_TMP_DIR:-$LINK/tmp}
PROOT=$NATIVE/libproot.so

fail() { echo "proot-direct: $1" >&2; exit 2; }

[ -e "$PROOT" ] || fail "libproot.so not found: $PROOT"

# talloc: DT_NEEDED/SONAME is libtalloc.so.2; packaged name is liblibtalloc.so.2.so.
if [ -e "$NATIVE/liblibtalloc.so.2.so" ]; then
  TALLOC_SRC=$NATIVE/liblibtalloc.so.2.so
elif [ -e "$NATIVE/libtalloc.so.2" ]; then
  TALLOC_SRC=$NATIVE/libtalloc.so.2
else
  fail "talloc missing: libproot.so DT_NEEDED=libtalloc.so.2 but neither liblibtalloc.so.2.so nor libtalloc.so.2 in $NATIVE"
fi

# loader (批次004 雷区B 连字符/下划线): packaged in jniLibs as libloader.so.
# libproot-loader.so is the assets/linux_env name and does NOT exist in
# nativeLibraryDir; other forks ship libproot_loader.so (underscore).
# Accept every known spelling, in this order, never guess a missing one.
LOADER=
for n in libloader.so libproot-loader.so libproot_loader.so; do
  if [ -e "$NATIVE/$n" ]; then LOADER=$NATIVE/$n; break; fi
done
[ -n "$LOADER" ] || fail "proot loader missing: none of libloader.so/libproot-loader.so/libproot_loader.so in $NATIVE"
# 32-bit loader (env 四件套之一): only export when actually packaged;
# pointing PROOT_LOADER_32 at a missing file breaks 32-bit guest exec.
LOADER32=
for n in libloader32.so libproot-loader32.so libproot_loader32.so; do
  if [ -e "$NATIVE/$n" ]; then LOADER32=$NATIVE/$n; break; fi
done

mkdir -p "$LINK" "$TMPD"
DST=$LINK/libtalloc.so.2
if [ -L "$DST" ]; then
  # Repair stale/wrong/dangling link (self-repair must be idempotent).
  if [ "$(readlink "$DST")" != "$TALLOC_SRC" ] || [ ! -e "$DST" ]; then
    rm -f "$DST"
    ln -s "$TALLOC_SRC" "$DST"
  fi
elif [ -e "$DST" ]; then
  fail "$DST exists and is not a symlink; refusing to overwrite a real file"
else
  ln -s "$TALLOC_SRC" "$DST"
fi
[ -e "$DST" ] || fail "libtalloc.so.2 symlink does not resolve: $DST -> $TALLOC_SRC"

# Host env 四件套 (批次004 矩阵步2): reconstruct unconditionally, so a
# caller that cleared the environment (env -i) cannot lose them.  This is
# the prime suspect for uid0-direct vs independent-path divergence.
# Link dir first so DT_NEEDED=libtalloc.so.2 resolves via the symlink;
# native dir second for any other packaged deps.  Preserve caller suffix.
LD_LIBRARY_PATH="$LINK:$NATIVE${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
PROOT_LOADER=$LOADER
PROOT_TMP_DIR=$TMPD
export LD_LIBRARY_PATH PROOT_LOADER PROOT_TMP_DIR
if [ -n "$LOADER32" ]; then
  PROOT_LOADER_32=$LOADER32
  export PROOT_LOADER_32
else
  unset PROOT_LOADER_32 || true
fi

# Guest env consistency for fake uid0 (批次004 矩阵步1/4): -0/--change-id=0:0
# only fakes identity; HOME/USER must agree or shell/apk misbehave.  Host
# HOME/USER leaking into the guest is exactly that inconsistency, so under
# -0 they are forced to the guest root identity (UK_PROOT_GUEST_HOME wins).
case " $* " in
  *" -0 "*|*" --change-id=0:0 "*|*" -i 0:0 "*)
    HOME=${UK_PROOT_GUEST_HOME:-/root}
    USER=root
    LOGNAME=root
    export HOME USER LOGNAME
    ;;
esac

case "$MODE" in
  check|dry)
    echo "proot=$PROOT"
    echo "talloc_src=$TALLOC_SRC"
    echo "talloc_link=$DST -> $(readlink "$DST")"
    echo "LD_LIBRARY_PATH=$LD_LIBRARY_PATH"
    echo "PROOT_LOADER=$PROOT_LOADER"
    echo "PROOT_LOADER_32=${PROOT_LOADER_32:-absent(aarch64-only)}"
    echo "PROOT_TMP_DIR=$PROOT_TMP_DIR"
    echo "HOME=${HOME:-} USER=${USER:-}"
    if [ "$MODE" = dry ]; then
      printf 'argv:'
      for a in "$PROOT" "$@"; do printf ' %s' "$a"; done
      echo
    fi
    echo "proot-direct: OK"
    ;;
  exec)
    [ $# -ge 1 ] || fail "no proot arguments (expected e.g. -- -0 -r ROOTFS /bin/sh -l)"
    exec "$PROOT" "$@"
    ;;
esac
