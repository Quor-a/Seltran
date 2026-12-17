# Rootfs binary rebuild (b102 -> com.seltran)

The old guest rootfs binaries were built with `SELTRAN_ROOTFS=/data/data/selt.vmx/rootfs`.
When rootft was integrated into `com.seltran`, the host-side JNI libraries were parameterized but the guest core binaries still looked for the old package path, so guest `init` could not open its property/device files and boot timed out after 300s.

Fixed by rebuilding the guest core binaries from the restored AOSP/Lineage sources with `SELTRAN_PACKAGE=com.seltran`:

- `init` (also used by `sbin/ueventd` and `sbin/watchdogd` symlinks)
- `sbin/charger`
- `system/bin/mdnsd`
- `system/bin/linker64` (and its `linker_asan64` symlink)
- `system/lib64/libc.so`

Source tree: `rootftvm/rootfs-src/` (gitignored due to size; restored in the workspace from upstream AOSP/Lineage sources).
The only path change is in `bionic/seltran_path.cpp` (copy in this directory):

```c
#ifndef SELTRAN_PACKAGE
#define SELTRAN_PACKAGE "com.seltran"
#endif
#define SELTRAN_ROOTFS  "/data/data/" SELTRAN_PACKAGE "/rootfs"
#define SELTRAN_ROOTFS2 "/data/user/0/" SELTRAN_PACKAGE "/rootfs"
```

Build flags/environment are the same used for b102 (NDK r23c, aarch64-linux-android27, static libc + libc++ for guest init/charger/mdnsd, static-pie linker64). `log_shim.cpp` is the b102 linker logging shim preserved here.

## linker64 RELATIVE relocations (1.0.45 fix)

Our linker64 link line did not enable `--apply-dynamic-relocs`, so all 1403
`R_AARCH64_RELATIVE` slots in the file were zero (`raw = 0`), while the
unmodified AOSP linker64 has `raw == r_addend` in every slot.

`__linker_init()` computes its load bias from the un-relocated value of
`linktime_addr` before self-relocation:

```c
static uintptr_t linktime_addr = reinterpret_cast<uintptr_t>(&linktime_addr);
ElfW(Addr) linker_addr = &linktime_addr - linktime_addr;
```

With a zero slot, `linker_addr` is wrong, self-relocation fails, and the
failure path `__linker_cannot_link()` calls `socket()` through a GOT slot that
has not been relocated yet (value 0), causing `SIGSEGV` at `pc=0` for every
dynamic guest process started by `libloader.so` (vold, servicemanager, zygote,
surfaceflinger, HALs, ...).

Either link with `-Wl,--apply-dynamic-relocs` or post-process the rebuilt
linker64 with `apply_linker_addends.py`, which writes each 64-bit addend into
its relocation slot and restores the load-bias invariant. Rebuilt rootfs
firmware 1.0.45 uses the post-processed linker64.
