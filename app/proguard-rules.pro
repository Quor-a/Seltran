# Keep kotlinx-serialization generated serializers
-keepclassmembers class com.seltran.mo.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.seltran.mo.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.seltran.mo.**$$serializer { *; }

# 后台虚拟屏 / Shizuku AIDL：类名由 app_process 命令行与 ComponentName 以字符串指定，
# 一旦被 R8 改名或移除，建屏与特权服务立刻失效。
# 常驻特权服务 / 守护进程：类名是通过 adb shell 命令行字符串交给 app_process 的
# （CLASSPATH=<apk> app_process /system/bin --nice-name=... com.seltran.shell.ShellServer），
# R8 一旦改名或裁掉，固化会**静默**失效：命令返回 0，但进程根本没起来。
# 当前 release 是 isMinifyEnabled=false，这四条是给将来开混淆时兜底。
-keep class com.seltran.shell.ShellServer { *; }
-keep class com.seltran.shell.ShellKeeper { *; }

-keep class com.seltran.mo.shell.** { *; }
-keep class com.seltran.mo.ISeltranShellService { *; }
-keep class com.seltran.mo.ISeltranShellService$* { *; }
-keep class rikka.shizuku.** { *; }
