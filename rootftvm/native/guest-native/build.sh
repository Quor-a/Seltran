#!/bin/bash
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
NDK=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to NDK r23c}
TC=$NDK/toolchains/llvm/prebuilt/linux-x86_64
CXX=$TC/bin/aarch64-linux-android27-clang++
AR=$TC/bin/llvm-ar
OBJ=$HERE/out/obj
LIB=$HERE/out/lib
mkdir -p "$OBJ" "$LIB" "$HERE/out/syslibs"
INC="-I$HERE/platform-headers -I$HERE/host/include -I$HERE/host/include/libOpenglRender -I$HERE/system/include -I$HERE/shared/OpenglCodecCommon -I$HERE/system/GLESv1_enc -I$HERE/system/GLESv2_enc -I$HERE/system/renderControl_enc -I$HERE/system/OpenglSystemCommon -I$HERE/system/egl -I$HERE/system/gralloc -I$HERE/system/GLESv1 -I$HERE/system/GLESv2 -I$HERE/hwcomposer"
CFLAGS="-fno-rtti -O2 -fPIC -std=gnu++14 -DWITH_GLES2 -DPLATFORM_SDK_VERSION=27 -DSELTRAN_HIDL_GRALLOC -DEMULATOR_OPENGL_POST_O=1 -DANDROID -D__ANDROID__ -DEGL_EGLEXT_PROTOTYPES -DGL_GLEXT_PROTOTYPES -Wno-unused-parameter -Wno-unused-variable -Wno-unused-function -Wno-deprecated-declarations -Wno-format -Wno-macro-redefined -I$TC/sysroot/usr/include -I$TC/sysroot/usr/include/aarch64-linux-android"
compile_mod() {
  mod=$1; shift
  for f in "$@"; do
    o=$OBJ/${mod}_$(basename "$f" .cpp).o
    $CXX $INC $CFLAGS -c "$f" -o "$o"
  done
}
compile_mod codec "$HERE"/shared/OpenglCodecCommon/{GLClientState.cpp,GLESTextureUtils.cpp,ChecksumCalculator.cpp,GLSharedGroup.cpp,glUtils.cpp,IndexRangeCache.cpp,SocketStream.cpp}
compile_mod gl1enc "$HERE"/system/GLESv1_enc/{GLEncoder.cpp,GLEncoderUtils.cpp,gl_client_context.cpp,gl_enc.cpp,gl_entry.cpp}
compile_mod gl2enc "$HERE"/system/GLESv2_enc/{GL2EncoderUtils.cpp,GL2Encoder.cpp,GLESv2Validation.cpp,gl2_client_context.cpp,gl2_enc.cpp,gl2_entry.cpp}
compile_mod rcenc "$HERE"/system/renderControl_enc/{renderControl_client_context.cpp,renderControl_enc.cpp,renderControl_entry.cpp}
compile_mod common "$HERE"/system/OpenglSystemCommon/{seltran_dma.cpp,FormatConversions.cpp,ProcessPipe.cpp,QemuPipeStream.cpp,ThreadInfo.cpp,HostConnection.cpp,UnixStream.cpp}
compile_mod gles1 "$HERE"/system/GLESv1/gl.cpp
compile_mod gles2 "$HERE"/system/GLESv2/gl2.cpp
compile_mod egl "$HERE"/system/egl/{eglDisplay.cpp,egl.cpp,ClientAPIExts.cpp}
compile_mod gralloc "$HERE"/system/gralloc/gralloc.cpp
compile_mod hwc "$HERE"/hwcomposer/hwcomposer.cpp
for n in cutils utils ui sync; do
  echo '' | $CXX -shared -x c++ - -Wl,-soname,lib$n.so -o "$HERE/out/syslibs/lib$n.so"
done
COMMON_FLAGS="-shared -Wl,--allow-shlib-undefined -Wl,--no-as-needed -static-libstdc++ -L$LIB -L$HERE/out/syslibs"
SYS="-lcutils -lutils -lsync -llog -lc -lm -ldl"
link() { out=$1; shift; $CXX $COMMON_FLAGS -Wl,-soname,$out -o "$LIB/$out" "$@"; }
CODEC=$(ls "$OBJ"/codec_*.o)
link libSeltranGL2.so "$OBJ"/gl2enc_*.o $CODEC $SYS
link libSeltranGL1.so "$OBJ"/gl1enc_*.o $CODEC $SYS
link libSeltranControl.so "$OBJ"/rcenc_*.o $CODEC $SYS
link libSeltranLink.so "$OBJ"/common_*.o $CODEC -lSeltranGL2 -lSeltranGL1 -lSeltranControl $SYS
link libGLESv2_seltran.so "$OBJ"/gles2_*.o -lSeltranLink -lSeltranGL2 -lSeltranGL1 -lSeltranControl $SYS
link libGLESv1_CM_seltran.so "$OBJ"/gles1_*.o -lSeltranLink -lSeltranGL2 -lSeltranGL1 -lSeltranControl $SYS
link libEGL_seltran.so "$OBJ"/egl_*.o -lSeltranLink -lSeltranGL2 -lSeltranGL1 -lSeltranControl -lui $SYS
link gralloc.seltran.so "$OBJ"/gralloc_*.o -lSeltranLink -lSeltranGL2 -lSeltranControl -lSeltranGL1 $SYS
link hwcomposer.seltran.so "$OBJ"/hwc_*.o -lSeltranLink -lSeltranGL2 -lSeltranControl -lSeltranGL1 $SYS
echo "Built guest libraries in $LIB"
