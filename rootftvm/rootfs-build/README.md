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
