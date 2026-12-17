# rootft native build (SeltranVM integrated into com.seltran)

All host and guest native libraries are rebuilt from source in this directory.
No prebuilt upstream binaries are used.

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r23c
bash rootftvm/native/loader-shim/build.sh     # libloader/libselwrap/libselshim -> rootftvm/src/main/jniLibs/arm64-v8a
bash rootftvm/native/opengl-shim/build.sh     # libOpenglRender -> rootftvm/src/main/jniLibs/arm64-v8a
( export CARGO_HOME=/path/to/cargo; export RUSTUP_HOME=/path/to/rustup; cd rootftvm/native/rs && sh build_rs.sh )  # libseltran
bash rootftvm/native/guest-native/build.sh    # guest EGL/GL libs -> rootftvm/native/guest-native/out/lib (deploy into ROM system/vendor/lib64)
```

Runtime data dir resolution (`seltran_paths.h`): `SELTRAN_DATA_DIR` env -> package parsed from
`/proc/self/cmdline` (only if `/data/data/<pkg>` exists) -> compiled default package `com.seltran`.
This removes the old `selt.vmx` hardcoding so the integrated `com.seltran` app can find its
OPenGL sockets and guest EGL libraries.
