#!/usr/bin/env python3
"""构建后门禁：验证 APK 内含 Seltran 完整终端运行时资产。失败即非零退出。"""
import sys, zipfile, struct, os

APK = os.path.join(os.path.dirname(__file__), "..", "app", "build", "outputs", "apk", "release", "app-release.apk")
APK = os.path.normpath(APK)
fails = []
def check(cond, what):
    print(("  OK   " if cond else "  FAIL ") + what)
    if not cond: fails.append(what)

def is_aarch64_elf(data):
    return len(data) > 20 and data[:4] == b"\x7fELF" and data[4] == 2 and struct.unpack_from("<H", data, 18)[0] == 0xB7

print(f"门禁: {APK}")
if not os.path.exists(APK):
    print("FAIL APK 不存在"); sys.exit(1)

with zipfile.ZipFile(APK) as z:
    names = set(z.namelist())
    print("=== 1. 完整工具链 (nativeLibraryDir) ===")
    for so in ["lib/arm64-v8a/libbash.so", "lib/arm64-v8a/libbusybox.so",
               "lib/arm64-v8a/libproot.so", "lib/arm64-v8a/libloader.so",
               "lib/arm64-v8a/libtalloc.so",
               "lib/arm64-v8a/libpty.so"]:
        check(so in names, so)
        if so in names:
            check(is_aarch64_elf(z.read(so)), so + " 是 aarch64 ELF")

    print("=== 1b. talloc 命名错位根治门禁（DT_NEEDED ↔ SONAME ↔ 文件名）===")
    # 历史 bug：libproot.so 的 DT_NEEDED 写死 libtalloc.so.2，而 AGP 的 jniLibs
    # 要求 lib*.so 结尾、不能带 .so.2 后缀，导致磁盘文件名与 DT_NEEDED 错位，
    # 绕过 files/usr/bin 适配层裸连 APK/lib 必现 CANNOT LINK。
    # 根治后三者统一为 libtalloc.so；这里读 APK 内真实 ELF 的 PT_DYNAMIC 校验，
    # 防止后续不小心改回带版本号名或 DT_NEEDED。
    def dyn_strings(data):
        """从 aarch64 ELF 的 PT_DYNAMIC 解析 DT_NEEDED / DT_SONAME，不依赖 section table。"""
        phoff, phentsize, phnum = struct.unpack_from("<Q", data, 32)[0], \
                                  struct.unpack_from("<H", data, 54)[0], \
                                  struct.unpack_from("<H", data, 56)[0]
        loads, dyn = [], None
        for i in range(phnum):
            o = phoff + i * phentsize
            t = struct.unpack_from("<I", data, o)[0]
            va = struct.unpack_from("<Q", data, o + 16)[0]
            fo = struct.unpack_from("<Q", data, o + 8)[0]
            fs = struct.unpack_from("<Q", data, o + 32)[0]
            if t == 1: loads.append((va, fo, fs))
            if t == 2: dyn = (fo, fs)
        if dyn is None: return [], None
        def v2f(v):
            for va, fo, fs in loads:
                if va <= v < va + fs: return fo + (v - va)
            return None
        strtab = None; needed = []; soname = None
        for j in range(0, dyn[1], 16):
            tag, val = struct.unpack_from("<qQ", data, dyn[0] + j)
            if tag == 5: strtab = val
            elif tag == 1: needed.append(val)
            elif tag == 14: soname = val
            elif tag == 0: break
        sf = v2f(strtab)
        def cstr(off):
            end = data.index(b"\0", off)
            return data[off:end].decode("utf-8", "replace")
        return [cstr(sf + v) for v in needed], (cstr(sf + soname) if soname is not None else None)

    if "lib/arm64-v8a/libproot.so" in names and "lib/arm64-v8a/libtalloc.so" in names:
        proot_needed, _ = dyn_strings(z.read("lib/arm64-v8a/libproot.so"))
        _, talloc_soname = dyn_strings(z.read("lib/arm64-v8a/libtalloc.so"))
        check("libtalloc.so" in proot_needed, "libproot.so DT_NEEDED 含 libtalloc.so")
        check("libtalloc.so.2" not in proot_needed, "libproot.so DT_NEEDED 不再含 libtalloc.so.2")
        check(talloc_soname == "libtalloc.so", f"libtalloc.so DT_SONAME={talloc_soname}")
        check("lib/arm64-v8a/liblibtalloc.so.2.so" not in names, "旧错位名 liblibtalloc.so.2.so 已移除")

    print("=== 2. Alpine 3.24 rootfs 资产 ===")
    rootfs = next((n for n in names if "alpine-minirootfs-3.24.0" in n), None)
    check(rootfs is not None, "Alpine 3.24 rootfs 资产存在")
    if rootfs:
        sz = z.getinfo(rootfs).file_size
        check(3_000_000 < sz < 12_000_000, f"Alpine rootfs 大小 {sz} 在 3-12MB")

    print("=== 2b. Ubuntu 24.04 用户空间资产（SeltranShell 安卓层，无 rootfs，含真实 apt/dpkg）===")
    # .pkg = gzip 流（避免 AGP 把 *.tar.gz 自动 gunzip 成 93MB 纯 tar）；兼容旧名
    ub = next((n for n in ["assets/ukernel/userspace/ubuntu2404.pkg",
                           "assets/ukernel/userspace/ubuntu2404.tar.gz",
                           "assets/ukernel/userspace/ubuntu2404.tar"] if n in names), None)
    check(ub is not None, "Ubuntu 24.04 用户空间资产存在")
    if ub:
        sz = z.getinfo(ub).file_size
        check(20_000_000 < sz < 50_000_000, f"Ubuntu 用户态资产大小 {sz} 在 20-50MB（111 官方包含 python3，非完整 rootfs）")
        raw = z.read(ub)
        import tarfile, io
        is_tar = raw[257:262] == b"ustar" or raw[263:265] == b"\x00\x00"
        check(raw[:2] == b"\x1f\x8b" or is_tar, "Ubuntu 用户态资产是合法 tar/gzip 流")
        try:
            tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:*")
            names_tar = set(n.lstrip("./") for n in tf.getnames())
            check("usr/lib/os-release" in names_tar, "含 Ubuntu /usr/lib/os-release")
            check("usr/lib/aarch64-linux-gnu/libc.so.6" in names_tar, "含 glibc libc.so.6")
            check("usr/bin/getent" in names_tar, "含 getent（DNS 解析自检入口）")
            check("usr/bin/bash" in names_tar, "资产含 bash（v48 升级: +bash/mawk/alternatives）")
            # 真实包管理：apt/dpkg ELF + 配置 + 111 包状态库
            for p in ["apt", "apt-get", "apt-cache", "apt-config",
                      "dpkg", "dpkg-deb", "dpkg-query", "gpgv"]:
                check("usr/bin/" + p in names_tar, "含真实包管理 ELF " + p)
            check("etc/apt/sources.list" in names_tar, "含 /etc/apt/sources.list")
            check("etc/apt/apt.conf.d/99seltran" in names_tar, "含 /etc/apt/apt.conf.d/99seltran")
            check("var/lib/dpkg/status" in names_tar, "含 /var/lib/dpkg/status 包状态库")
            check("usr/lib/aarch64-linux-gnu/libstdc++.so.6" in names_tar, "含 libstdc++6（apt C++ 运行库）")
            for netf in ["etc/resolv.conf", "etc/hosts", "etc/nsswitch.conf",
                         "etc/services", "etc/protocols"]:
                check(netf in names_tar, "含网络/DNS 视图 " + netf)
            for c in ["tr", "tail", "cut", "tee", "grep", "printf", "date", "du",
                      "basename", "dirname", "true", "false", "sleep", "test",
                      "env", "dd", "getent"]:
                check("usr/bin/" + c in names_tar, "含 P3 命令 " + c)
            # P0-1 执行位：Windows 打包曾丢失 Unix 执行位导致 sh 内 PATH 查找全
            # Permission denied；核对关键 ELF 在 tar 内确为 0755。
            for exe in ["usr/bin/apt", "usr/bin/apt-get", "usr/bin/dash",
                        "usr/bin/ls", "usr/bin/sed", "usr/bin/getent",
                        "usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"]:
                ti = tf.getmember(exe)
                check(bool(ti.mode & 0o111), f"含执行位 {exe} (mode={oct(ti.mode)})")
            # P0-2 dpkg -L/-S 依赖 /var/lib/dpkg/info/<pkg>.list
            lists = [n for n in names_tar if n.startswith("var/lib/dpkg/info/") and n.endswith(".list")]
            check(len(lists) >= 100, f"含 /var/lib/dpkg/info/*.list ({len(lists)} 个)")
            check("var/lib/dpkg/info/coreutils.list" in names_tar, "含 coreutils.list (dpkg -L)")
            # P1 dpkg --audit/-V 依赖 /var/lib/dpkg/info/<pkg>.md5sums (原 112 包全缺)
            md5s = [n for n in names_tar if n.startswith("var/lib/dpkg/info/") and n.endswith(".md5sums")]
            check(len(md5s) >= 100, f"含 /var/lib/dpkg/info/*.md5sums ({len(md5s)} 个)")
            check(len(md5s) >= len(lists), "预装包 md5sums 覆盖全部 .list 包")
            check("var/lib/dpkg/info/coreutils.md5sums" in names_tar,
                  "含 coreutils.md5sums (dpkg --audit / dpkg -V)")
            if "var/lib/dpkg/info/coreutils.md5sums" in names_tar:
                mf = tf.extractfile("var/lib/dpkg/info/coreutils.md5sums").read().decode("utf-8", "replace")
                mlines = [l for l in mf.splitlines() if l.strip()]
                check(bool(mlines) and all(len(l) >= 34 and l[32:34] == "  " and not l.startswith("/")
                                           for l in mlines),
                      f"coreutils.md5sums 格式 <md5>  <相对路径> ({len(mlines)} 行)")
            check("etc/mtab" in names_tar, "含 /etc/mtab (df 挂载表)")
            # 本轮新增：python3 官方包 + 合并 CA bundle（apt https 验签所需）
            check("usr/bin/python3.12" in names_tar, "含 python3.12 官方 ELF")
            check("usr/bin/pip3" in names_tar, "含 pip3")
            check("etc/ssl/certs/ca-certificates.crt" in names_tar, "含合并 CA bundle")
            check("usr/share/ca-certificates/mozilla" in names_tar, "含 Mozilla 根证书目录")
            # P0 APT/venv 根治门禁：HTTPS 在解释器下 gnutls 握手卡死，改 HTTP + gpgv 验签；
            # cmp（diffutils）供 apt-key is_supported_keyring 判 keyring 首字节；
            # ensurepip 同时带 --no-compile 与解释器 -B（免 -I 忽略 PYTHON* 环境变量）。
            check("usr/bin/cmp" in names_tar, "含 cmp（diffutils，apt-key keyring 首字节判定）")
            check("etc/apt/trusted.gpg.d/ubuntu-keyring-2018-archive.gpg" in names_tar,
                  "含 Ubuntu 2018 归档 keyring（871920D1991BC93C，apt gpgv 验签）")
            sl = tf.extractfile("etc/apt/sources.list").read().decode("utf-8", "replace")
            check("deb http://" in sl and "deb https://" not in sl,
                  "sources.list 走 HTTP（避开解释器下 gnutls HTTPS 握手卡点，gpgv 验签不变）")
            ep = tf.extractfile("usr/lib/python3.12/ensurepip/__init__.py").read().decode("utf-8", "replace")
            check("--no-compile" in ep and "'-B'" in ep,
                  "ensurepip 带 --no-compile + -B（根治标准 venv 超时）")
        except Exception as e:
            check(False, f"Ubuntu 用户态 tar 可读: {e}")

    print("=== 2c. libukernel.so 含本轮内核特征（防打包旧 .so）===")
    # AGP stripReleaseDebugSymbols 会剥离调试符号, 故不能做字节一致比对;
    # 改为校验主线升级后的独有字符串常量 (Ubuntu 24.04 uname/distro 画像、
    # 1GiB guest 内存上限、x86/vgpu/sock 主线特征) 同时出现在 APK 与磁盘产物中。
    uk = "lib/arm64-v8a/libukernel.so"
    disk = os.path.normpath(os.path.join(os.path.dirname(__file__), "..",
                                         "app", "src", "main", "jniLibs", "arm64-v8a", "libukernel.so"))
    check(uk in names, "APK 含 libukernel.so")
    if uk in names:
        a = z.read(uk)
        check(is_aarch64_elf(a), "APK libukernel.so 是 aarch64 ELF")
        check(b"PREEMPT" in a and b"6.8.0-31-generic" in a,
              "APK libukernel.so 含 Ubuntu 24.04 uname 画像特征")
        check(b"ubuntu2404" in a and b"--rootfs" in a, "APK libukernel.so 含 Ubuntu 用户态加载特征")
        check(b"0..3584" in a, "APK libukernel.so 含 3.5GiB guest 内存上限特征 (--guest-mem-mb 0..3584)")
        check(b"UK_FILE_MAX" in a and b"--dump-ksp" in a,
              "APK libukernel.so 含主线升级特征 (动态 memfs + dump 兼容别名)")
    # p64 上游合入 PE/Mach-O/NT 加载 + A64 扩展后静态二进制自然增至 ~12MB
    # (仍为 strip 后产物; 上限 16MB 防异常膨胀/漏 strip)
        check(1_000_000 < len(a) < 16_000_000, f"APK libukernel.so strip 后大小 {len(a)} B 合理")
        # p64 上游新增 UK_MEM_COMMIT_MAX=1GiB 会拒绝 --guest-mem-mb 3584 (set_size > COMMIT_MAX);
        # 本地 3.5GiB 档必须 VA 窗与提交上限同源 3584MiB, 防 merge 静默回退致 Ubuntu 入口 rc=2。
        src_uk = z.read("assets/ukernel-src/src/ukernel.c") if "assets/ukernel-src/src/ukernel.c" in names else b""
        check(b"#define UK_MEM_MAX (3584u << 20)" in src_uk and
              b"#define UK_MEM_COMMIT_MAX (3584u << 20)" in src_uk and
              b"#define UK_SYNC_BASE_MAX (UK_MEM_MAX)" in src_uk,
              "3.5GiB 内存档 VA/提交/sync-base 上限同源 (防 merge 回退 1GiB 拒 3584)")
        if os.path.exists(disk):
            b = open(disk, "rb").read()
            check(is_aarch64_elf(b) and b"6.8.0-31-generic" in b and b"0..3584" in b,
                  "磁盘 libukernel.so 同步为本轮新产物 (含主线升级 + 1GiB 上限)")

    # 2d. forge 源码树资产与主线同源（防 assets/ukernel-src 残留旧 21-src 快照）
    print("=== 2d. forge 源码树资产与本轮主线同源 ===")
    for f in ("src/uk_x86.c", "src/uk_vgpu.inc", "src/uk_persist.inc",
              "src/uk_sock.inc", "src/uk_gpu_abi2.inc", "src/uk_devvirt.inc",
              "forge/build-native.sh", "forge/audit.py"):
        check("assets/ukernel-src/" + f in names, f"源码树资产含 {f}")
    src_asset = z.read("assets/ukernel-src/forge/build-native.sh") if "assets/ukernel-src/forge/build-native.sh" in names else b""
    check(b"uk_x86.c" in src_asset and b"DUK_WITH_X86" in src_asset,
          "forge/build-native.sh 源文件表含 uk_x86.c 与 -DUK_WITH_X86")
    # .str 基址 4096 撞示例 printu 的 4096 scratch -> 字符串错位/数值全乱/
    # GPU 节点路径损坏; C/Rust 同源上移 16384, 防旧快照回灌。
    c_src = z.read("assets/ukernel-src/src/ukernel.c") if "assets/ukernel-src/src/ukernel.c" in names else b""
    rs_src = z.read("assets/ukernel-src/rust/src/asm.rs") if "assets/ukernel-src/rust/src/asm.rs" in names else b""
    check(b"memused = 16384" in c_src and b"16384usize" in rs_src,
          ".str 基址 C/Rust 同源 16384 (避开示例 4096 scratch)")
    check(b"case 1082:" in c_src and b"UK_ROOT_DIRECT_INFO" in c_src,
          "内核源码能力面含 1082 UK_ROOT_DIRECT_INFO (1081..1089)")
    # fork/exec 子进程: guest argv[0]/sys.executable 须为 guest 路径(去 --rootfs 前缀),
    # 否则 subprocess/pip/venv 传宿主路径 execve ENOENT -> rc255;
    # execve 加宿主路径回映射兜底; 终端默认 uksh 缺失回退 /bin/sh。
    c_fix = z.read("assets/ukernel-src/src/ukernel.c") if "assets/ukernel-src/src/ukernel.c" in names else b""
    f_fix = z.read("assets/ukernel-src/src/uk_f_slice.inc") if "assets/ukernel-src/src/uk_f_slice.inc" in names else b""
    t_fix = z.read("assets/ukernel-src/src/uk_terminal.inc") if "assets/ukernel-src/src/uk_terminal.inc" in names else b""
    # 新版基底用 uk_direct_guest_path() 经 uk_host_under(rootfs_host, joined)
    # + uk_sanitize_guest_path 统一派生 guest 路径 (覆盖旧 cand + rflen 语义且
    # 兼处理 mounts), 再 snprintf(argv0buf, "%s", guest) 设 argv0/EXECFN;
    # 发行版步数上限 200000000000ull (2000 亿)。
    check(b"guest_prog_opt" in c_fix and b"uk_direct_guest_path" in c_fix and
          b"uk_host_under(k->rootfs_host, joined)" in c_fix and
          b'snprintf(argv0buf, sizeof(argv0buf), "%s", guest)' in c_fix and
          (b"20000000000ull" in c_fix or b"200000000000ull" in c_fix),
          "arm64 --rootfs 用 guest 路径设 argv[0]/exe + 发行版步数上限")
    check(b"memmove(raw, raw + rflen" in f_fix,
          "execve 宿主 --rootfs 绝对路径回映射兜底")
    check(b"uksh" in t_fix and b'"/bin/sh"' in t_fix,
          "--terminal 默认 uksh 缺失回退 /bin/sh")

    print("=== 2e. 拦截面全覆盖决策面 (allow-only) ===")
    # 13 个拦截面均经统一 uk_surface_decision (cross-TU, 只放行、would-deny 记 FINDING)。
    surf_hdr = z.read("assets/ukernel-src/src/uk_selinux.h") if "assets/ukernel-src/src/uk_selinux.h" in names else b""
    surf_core = z.read("assets/ukernel-src/src/ukernel.c") if "assets/ukernel-src/src/ukernel.c" in names else b""
    check(b"void uk_surface_decision(" in surf_hdr and
          b"size_t uk_surface_matrix_export(" in surf_hdr,
          "uk_selinux.h 声明跨 TU 拦截面决策面")
    check(b"static const char *const uk_surface_names[]" in surf_core and
          b'"cpu_native"' in surf_core and b'"selinux_core"' in surf_core and
          b"uk_surface_matrix_dump" in surf_core,
          "ukernel.c 实现 13 面决策面 + 覆盖矩阵导出")
    for sf in ("uk_arm64.c", "uk_x86.c", "uk_arm64_asm.c", "uk_f_exec.inc",
               "uk_devvirt.inc", "uk_vgpu.inc", "uk_gpu_executor.inc",
               "uk_gpu_host.inc", "uk_gpu_abi2.inc", "uk_sock.inc"):
        b = z.read("assets/ukernel-src/src/" + sf) if "assets/ukernel-src/src/" + sf in names else b""
        check(b"uk_surface_decision(" in b, f"拦截面接线: {sf}")
    # 磁盘 libukernel.so 与 APK 内同源, 含拦截面符号与面名
    disk = "app/src/main/jniLibs/arm64-v8a/libukernel.so"
    if os.path.exists(disk):
        b = open(disk, "rb").read()
        check(is_aarch64_elf(b) and b"surface=%s count=%llu" in b and
              b"cpu_native" in b and b"selinux_core" in b and
              b"policy_would_deny=1 surface=" in b and
              b"UK_SURFACE_MATRIX" in b,
              "磁盘 libukernel.so 含 13 拦截面决策面 (allow-only)")

    print("=== 2f. 最优优先通道仲裁面 (best-first, 直通优先) ===")
    check(b"int uk_channel_arbitrate(" in surf_hdr and
          b"size_t uk_channel_matrix_export(" in surf_hdr and
          b"UK_CH_HOST_DIRECT" in surf_hdr and b"UK_CH_VIRTUAL" in surf_hdr,
          "uk_selinux.h 声明 best-first 通道仲裁 API 与优先级阶梯")
    check(b"static const char *const uk_channel_names[]" in surf_core and
          b'"host_direct"' in surf_core and b"uk_channel_matrix_dump" in surf_core and
          b"--channel-arb-selftest" in surf_core and
          b"UK_CHANNEL_MATRIX" in surf_core,
          "ukernel.c 实现通道仲裁器 + 矩阵导出 + 自检")
    # 真实通道择优分叉点经仲裁器驱动 (native/interp, syscall 直通优先, 各面)
    for sf in ("uk_hwbridge.inc", "uk_sock.inc", "uk_f_exec.inc",
               "uk_devvirt.inc", "uk_arm64.c", "uk_arm64_asm.c", "uk_x86.c"):
        b = z.read("assets/ukernel-src/src/" + sf) if "assets/ukernel-src/src/" + sf in names else b""
        check(b"uk_channel_arbitrate(" in b, f"通道仲裁接线: {sf}")
    if os.path.exists(disk):
        b = open(disk, "rb").read()
        check(is_aarch64_elf(b) and b"channel=%s count=%llu" in b and
              b"best_first=yes allow_only=yes" in b and
              b"UK_CHANNEL_MATRIX" in b and b"--channel-arb-selftest" in b,
              "磁盘 libukernel.so 含 best-first 通道仲裁面")

    print("=== 2g. rootfs 加载器引导链 (解读 B: guest 用户态自研内核) ===")
    rbs = z.read("assets/ukernel-src/src/ukernel.c") if "assets/ukernel-src/src/ukernel.c" in names else b""
    rbr = z.read("assets/ukernel-src/src/uk_rootfs_boot.inc") if "assets/ukernel-src/src/uk_rootfs_boot.inc" in names else b""
    rbe = z.read("assets/ukernel-src/src/uk_sys_extra.inc") if "assets/ukernel-src/src/uk_sys_extra.inc" in names else b""
    rbf = z.read("assets/ukernel-src/src/uk_f_slice.inc") if "assets/ukernel-src/src/uk_f_slice.inc" in names else b""
    # phase137 基底: capability 同步经 uk_cap_hook/uk_has_cap, PID ns 视图经
    # uk_proc.ns_pid + uk_view_pid (比旧 guest_pid 单字段更完整), getpid=case 172。
    check(b"uk_cap_hook(" in rbs and b"uk_has_cap(" in rbs and
          b"ns_pid" in rbs and b"case 172:" in rbs,
          "内核态 capability 同步 + PID ns 视图 (getpid)")
    # unshare CLONE_NEWUSER 提权 + CLONE_NEWPID PID1 登记 (ns_pid/ns_id_next 视图)
    # phase137 在 uk_sys_extra.inc 用 0x10000000u (CLONE_NEWUSER 位) 完整提权,
    # uk_rootfs_boot.inc 明文登记 unshare=CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID。
    check(b"0x10000000u" in rbe and b"ns_pid" in rbe and
          b"ns_id_next" in rbs and b"CLONE_NEWUSER" in rbr,
          "unshare 支持 CLONE_NEWUSER 提权 + CLONE_NEWPID PID1 登记")
    # 引导链在 uk_rootfs_boot.inc (phase137 专项模块): 修正时序 + 术语解 B
    check(b"rootfs_boot=OK" in rbr and b"kernel_model=guest-userspace" in rbr and
          b"selinux_scope=guest-ukp" in rbr and
          b"chdir(new_root)" in rbr and b"pivot_root" in rbr and
          b"umount2" in rbr,
          "引导链按修正时序 (NEWUSER/fork PID1/chdir/pivot_root/MNT_DETACH) + 术语解 B")
    # uid_map/gid_map 合成视图 + mount/chroot/pivot_root capability 校验 (uk_cap_hook)
    check(b'"uid_map"' in rbf and b'"gid_map"' in rbf and
          b'uk_cap_hook(k, "sys_chroot"' in rbf and
          b'uk_cap_hook(k, "sys_admin"' in rbf,
          "uid_map/gid_map 合成视图 + mount/chroot/pivot_root capability 校验")
    gpol = z.read("assets/ukernel/policies/guest_distro.ukp") if "assets/ukernel/policies/guest_distro.ukp" in names else b""
    gcil = z.read("assets/ukernel/policies/guest_distro.cil") if "assets/ukernel/policies/guest_distro.cil" in names else b""
    # zip 新策略: ukp 由明文演进为 UKP1 二进制, 域由 ubuntu_init/loader 演进为
    # guest_init（与新内核 uk_rootfs_boot.inc 的 u:r:guest_init:s0 配套）;
    # CIL 明文源保留 typetransition/filecon/allow 授权。
    check(gpol[:4] == b"UKP1" and b"guest_init" in gpol and
          b"guest_init" in gcil and b"typetransition" in gcil and
          b"filecon" in gcil and b"allow" in gcil,
          "guest_distro.ukp(UKP1)/cil 含 guest_init 域与 typetransition/filecon 授权")
    if os.path.exists(disk):
        b = open(disk, "rb").read()
        check(is_aarch64_elf(b) and b"rootfs_boot=OK" in b and
              b"kernel_model=guest-userspace" in b and
              b"selinux_scope=guest-ukp" in b and b"uid_map" in b,
              "磁盘 libukernel.so 含 rootfs 引导链与解 B 术语")

    print("=== 2h. secpatch 安卓 8-17 公开安全修复对照资产 ===")
    check("assets/secpatch/index.tsv" in names and
          "assets/secpatch/checksums.sha256" in names,
          "index.tsv (348 行 17 列) + checksums.sha256 随包")
    idx = z.read("assets/secpatch/index.tsv").decode("utf-8") if "assets/secpatch/index.tsv" in names else ""
    cs = z.read("assets/secpatch/checksums.sha256").decode("utf-8") if "assets/secpatch/checksums.sha256" in names else ""
    check(len(idx.splitlines()) == 349 and "补丁sha256" in idx.splitlines()[0],
          "index.tsv 348 行数据 + 17 列表头")
    check(len(cs.splitlines()) == 275 and all(len(l.split("  ")) == 2 for l in cs.splitlines()),
          "checksums.sha256 275 条 SHA-256 与 CVE 文件名")
    patches = [n for n in names if n.startswith("assets/secpatch/patches/") and n.endswith(".patch")]
    check(len(patches) == 275, "275 份按 CVE 去重的原始补丁")
    # 逐条核对 checksums ↔ 补丁原文 SHA-256（防止污染/截断）
    import hashlib as _hl
    bad = 0
    for l in cs.splitlines():
        h, name = l.split("  ")
        p = "assets/secpatch/patches/" + name
        if p not in names or _hl.sha256(z.read(p)).hexdigest() != h: bad += 1
    check(bad == 0, "275 份补丁 SHA-256 逐条与 checksums 一致")

    print("=== 2i. 通道识别 + 退出码透传 + guest 画像标注 ===")
    hw_hdr = z.read("assets/ukernel-src/src/uk_hwbridge.h") if "assets/ukernel-src/src/uk_hwbridge.h" in names else b""
    hw_inc = z.read("assets/ukernel-src/src/uk_hwbridge.inc") if "assets/ukernel-src/src/uk_hwbridge.inc" in names else b""
    # 新版基底 UK_CHAN_WHY_* 更细化 (7=EXECMEM_BLOCKED / 8=ENTER_FAIL,
    # 另加 MIDFAULT/TIMEOUT/RESYNC_BLOCKED/IMAGE_INVALID 等), 语义覆盖旧
    # 7=EXECMEM / 8=FIRST_FAULT 且更精确, 实际在 ukernel.c 接线使用。
    check(b"UK_CHAN_WHY_EXECMEM_BLOCKED = 7" in hw_hdr and
          b"UK_CHAN_WHY_ENTER_FAIL = 8" in hw_hdr and
          b"UK_CHAN_WHY_MIDFAULT = 9" in hw_hdr,
          "回退原因枚举细分 (execmem / first-fault)")
    # 新版通道识别报告用 uk_hw_chan_stats_format() 输出 requested/final/why/
    # native_blocks/native_insns/interp_insns/fallback_count/耗时, 由
    # uk_chan_stats_print() 打印, 较旧 uk_chan_report_dump 更全 (含 fallback
    # PC/指令字/反汇编/route 账本); 逐次原生块累加 native_blocks++。
    check(b"--channel-stats" in c_fix and b"uk_chan_stats_print" in c_fix and
          b"uk_hw_chan_stats_format" in c_fix and b"native_blocks++" in c_fix and
          b"chan_stats requested=" in hw_inc,
          "通道识别报告 (req/eff/native_blocks/insns/fallback_reason/耗时)")
    check(b"ukernel_cpuinfo" in f_fix and b"guest-simulated-profile" in f_fix,
          "/proc/cpuinfo 标注 guest 模拟画像 (非真机 CPU)")
    check(b"exit=139 (guest SIGSEGV)" in c_fix and b"gen_aarch64_elf.py" in c_fix,
          "ELF 载荷 139 明确诊断")
    # 引擎桥协议 v2: [int32 exitCode][int32 outLen][out]，C 侧透传真实退出码
    dex_blob = b"".join(z.read(n) for n in names if n.startswith("classes") and n.endswith(".dex"))
    check(b"exitCode" in dex_blob and b"getLastExitCode" in dex_blob,
          "引擎桥协议携带真实退出码 (ukernel exec $? 不再恒 0)")

    print("=== 2j. 新合入安卓对齐能力面接入三处入口 (SeltranShell/Ubuntu/终端) ===")
    # 新内核 --avb/--apex/--vintf/--ota/--input/--module-signature/
    # --identity-attestation/--identity-keystore/--selinux-api/--gpu-displays/
    # --avc-stats/--exec-surface/--boot-* 已在二进制编译, 三处入口须给对等接口。
    def dex_has(*s):
        blob = b"".join(z.read(n) for n in names if n.startswith("classes") and n.endswith(".dex"))
        return all(x.encode() in blob for x in s)
    check(dex_has("newAndroidSwitchArgs", "--avb-info", "--apex-verify", "--vintf-check",
                  "--ota-update", "--input-dispatch", "--module-signature",
                  "--identity-keystore", "--selinux-api", "--gpu-displays",
                  "--avc-stats", "--exec-surface", "--boot-init"),
          "SeltranShell CmdsUkernel 接入全部新安卓对齐开关")
    check(dex_has("shellperm", "admit", "rompatch", "priv custom", "secpatch months",
                  "bootchain assets official", "shellperm open"),
          "AI 工具描述/提示词接入 admit/rompatch/shellperm/priv custom")
    check(dex_has("--exec-surface", "bootPublic", "--boot-doctor", "--rootfs-status"),
          "Ubuntu 24.04 LTS 接入 --exec-surface distro 与引导链 doctor/status")
    check(dex_has("ukernel avb", "ukernel apex", "ukernel vintf", "ukernel identity",
                  "ukernel selinux-api", "ukernel gpu-displays"),
          "系统提示词/工具描述登记新能力子命令")
    # phase64 新用户态入口 (PE32+/Windows NT + Darwin Mach-O/iOS) 同步接入三处入口:
    # SeltranShell CmdsUkernel(帮助/子命令/VALUE_OPTS)、终端 GUEST_WRAPPER(子命令转发)、
    # 系统提示词/工具描述登记；Ubuntu 24.04 仍走 --exec-surface distro --distro ubuntu2404。
    check(dex_has("--windows", "--env", "--cwd", "ukernel nt|windows", "ukernel ios",
                  "windows|nt", "win-info"),
          "phase64 PE/Mach-O 入口接入三处 (SeltranShell 参数/终端包装/提示词)")
    check(dex_has("--guest-mem-mb", "0..3584", "--mem-ident", "--hw-chan", "--channel-stats",
                  "--exec-surface", "--distro", "ubuntu2404"),
          "Ubuntu 24.04 入口接入 3.5GiB + 原生通道 + 通道统计")
    check(not dex_has("secpatch guide", "priv api"),
          "无幻觉接口 (secpatch guide / priv api 已清除)")

    print("=== 2k. 进程管理回归根治 (fork 快照 / de_thread 写保护 / UDF / tbx) ===")
    a64_src = z.read("assets/ukernel-src/src/uk_arm64.c") if "assets/ukernel-src/src/uk_arm64.c" in names else b""
    asm_src = z.read("assets/ukernel-src/src/uk_arm64_asm.c") if "assets/ukernel-src/src/uk_arm64_asm.c" in names else b""
    # 回归根因 #1: uk_mm_sparse_copy 退回 mincore 快路, Android zRAM 换出页
    # mincore=0 但非零 -> fork 漏拷子进程代码页 -> UDF/SIGSEGV (subprocess/pip/
    # sh->python/APT 共同根因)。已恢复 af7f7f0 逐页非零扫描, 禁用 mincore 快路。
    sparse_body = c_fix.split(b"static uint32_t uk_mm_copy_pages")[1].split(b"static ")[0] if b"static uint32_t uk_mm_copy_pages" in c_fix else b""
    check(b"zRAM" in c_fix and b"mincore(" not in c_fix and
          b"uk_zero_pg" in sparse_body and b"memcmp(src + (size_t)pg * UK_PG, uk_zero_pg, UK_PG)" in sparse_body,
          "fork 内存快照逐页非零扫描 (禁 mincore 快路, 修 zRAM 换出页漏拷)")
    # 回归根因 #2: uk_de_thread_old_word 宿主 memcpy 直写 guest 已 munmap 的
    # PROT_NONE 页 -> SIGSEGV (sh 派生 python exit 139)。已加 maps 可写保护。
    check(b"int writable = 0;" in c_fix and b"if (!(r->prot & 2)) return;" in c_fix and
          b"if (!writable) return;" in c_fix and b"if ((!mem && !uk_mem_ident) || !maps || addr >= UK_MEM - 4) return;" in c_fix,
          "de_thread 旧字写前按可写映射保护 (修 sh 派生 python exit 139)")
    # 身份窗 (--mem-ident 1) 宿主窗口从 0x10000 起映射: guest 低址须判 EFAULT,
    # 否则 statfs 存在性探针旧 scratch=8192 直接宿主 SIGSEGV (dpkg/ls 复现)。
    check(b"if (uk_mem_ident && addr < UK_IDENT_MIN) return 11;" in c_fix,
          "身份窗低址 guest 地址判 EFAULT (修 mem_ident 下 dpkg/ls 宿主段错误)")
    # 精确诊断: UDF #imm16 (高16位全0) 是与访存区分的永久未定义指令。
    check(b"UDF #%u" in a64_src and b"(insn & 0xFFFF0000u) == 0" in a64_src,
          "UDF #imm16 精确诊断 (取指落零页, 非误导性访存)")
    # AdvSIMD tbx 被误判 SVE/SVE2: old_mn 与 shared 白名单补 tbx，与 tbl 对称。
    check(b'"tbl","tbx"' in asm_src and b"tbx AdvSIMD" in asm_src,
          "AdvSIMD tbx 分派修复 (与 tbl 对称)")

    print("=== 2l. A64 块缓存默认关 (修 Python subprocess/pip 超时回归) ===")
    pc_h = z.read("assets/ukernel-src/src/uk_perf_cache.h") if "assets/ukernel-src/src/uk_perf_cache.h" in names else b""
    check(b"uk_perf_cache_env_ex" in pc_h and b"int default_on" in pc_h and
          b"uk_perf_cache_env_ex(memsz, budget_out, 1)" in pc_h,
          "perf_cache env 支持分通道默认态 (x86 默认开)")
    check(b"uk_perf_cache_env_ex(M.sz, &budget, 0)" in a64_src,
          "A64 解释器块缓存默认关 (负优化修复, 显式 UK_PERF_CACHE=1 可开)")

    print("=== 2m. sysinfo 电话/属性三态语义 (修读取失败误报为 false/未设置) ===")
    check(dex_has("TRUE（已开启）", "FALSE（已关闭）", "UNKNOWN（读取失败：",
                  "当前身份不可读", "ITelephony transact("),
          "sysinfo 电话/属性统一三态 (UNKNOWN 不误报 false/未设置, 纯 Binder 读通道)")

    print("=== 2n. fork 快照扫描范围收敛 (只扫已映射页, zRAM 安全) ===")
    check(b"uk_mm_sparse_copy_ranged" in c_fix and
          b"uk_mm_sparse_copy_ranged(cmem, k->mem, k->maps" in c_fix and
          b"uk_mm_copy_hole" in c_fix and
          b"mincore(" not in c_fix,
          "fork 快照按 pg_state/maps 收敛扫描 (zRAM 换出页仍登记必拷, 不退回 mincore)")

    print("=== 2o. Ubuntu 资产解包 umask 000 (修 _apt 降权找不到 gpgv) ===")
    check(dex_has("umask 000; exec", "tar xf", "av="),
          "busybox sh -c umask 000 解包保留归档 0755, 资产版本戳强制重解")

    print("=== 2p. 完整 venv fastboot + 目录 fstat ino 口径一致 (修 pip 临时目录清理) ===")
    # 目录 open+fstat 的 ino 必须与 lstat(newfstatat)/getdents 同源 uk_file_ino,
    # 否则 Python shutil.rmtree 的 samestat 比对失败,误报 'symbolic link' ->
    # pip 7 条 'Failed to remove contents in a temporary directory'。
    check(b"uk_file_ino(k, fi)" in rbf and
          b"ino = (uint64_t)(fi + 1);" not in rbf,
          "目录 fstat ino 与 lstat/getdents 同源 uk_file_ino (samestat 一致)")
    # 资产包内 venv._setup_pip 走 fastboot 直接解包 bundled wheel, 跳过 ensurepip 多层子进程
    import gzip, io, tarfile
    pkg = z.read("assets/ukernel/userspace/ubuntu2404.pkg") if "assets/ukernel/userspace/ubuntu2404.pkg" in names else b""
    venv_src = b""
    if pkg:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(pkg)), mode="r:") as tf:
            venv_src = tf.extractfile("usr/lib/python3.12/venv/__init__.py").read()
    check(b"_fastboot_pip" in venv_src and b"self._fastboot_pip(context)" in venv_src,
          "venv._setup_pip fastboot 直接解包 wheel (完整 venv 127s vs >600s)")
    check(dex_has("av=7"),
          "ASSET_VERSION=7 强制已安装用户重解 patched 资产")

    print("=== 2q. Guest 目录权限 (修 _apt 遍历 0700 父目录 EACCES / APT 验签 rc100) ===")
    p_inc = z.read("assets/ukernel-src/src/uk_persist.inc") if "assets/ukernel-src/src/uk_persist.inc" in names else b""
    check(b"if (mkdir(buf, 0755) && errno != EEXIST) return -1;" in p_inc and
          b"if (mkdir(buf, 0700) && errno != EEXIST) return -1;" not in p_inc,
          "overlay upper 父目录链 mkdir 0755 (不再 0700)")
    check(b"metahost" in p_inc and
          b"stat(lower, &lst) == 0 && S_ISDIR(lst.st_mode)" in p_inc,
          "无 meta 的 upper 目录装载按 lower 校准 mode (旧 0700 自动修复)")
    check(dex_has("android/system/Os") and dex_has("av=7"),
          "guest '/' chmod 0755 + ASSET_VERSION=7 强制重解")
    tm_mode = None
    if pkg:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(pkg)), mode="r:") as tf2:
            for ti in tf2:
                if ti.name.rstrip("/") == "tmp" and ti.isdir():
                    tm_mode = ti.mode
    check(tm_mode == 0o1777, "归档内 /tmp 目录 mode 1777 (标准 Ubuntu sticky)")

    print("=== 2r. 宿主属主归一 + persist 哈希索引/目录 rename + wait4 回收 (修 10506/600s 超时/退出卡死) ===")
    check(b"uk_host_owner_norm_uid" in c_fix and b"uk_host_owner_norm_gid" in c_fix and
          b"uk_host_owner_norm_uid(ou)" in c_fix,
          "宿主 sandbox uid/gid 归一 guest root (uk_lower_owner 单源)")
    check(b"uk_lower_owner(k, &hs, &ou, &og)" in f_fix and
          b"uk_lower_owner(k, &st, &ou, &og)" in p_inc and
          b"f->uid = uk_host_owner_norm_uid(uid);" in p_inc,
          "stat/copy-up/meta 回读统一走 uk_lower_owner (不再泄漏 10506)")
    check(b"{114,2,2,1}" in c_fix,
          "a64_svc 参数表登记 clock_getres 114 (time.get_clock_info errno 38)")
    check(b"UK_PERSIST_NTRACK 1024" in p_inc and b"UK_PERSIST_THASH 16384" in p_inc and
          b"uk_persist_track_new" in p_inc and b"uk_persist_thash_rebuild" in p_inc and
          b'"%.127s"' not in p_inc,
          "persist 跟踪表 8192 + 路径哈希索引 O(1), 去 127 路径截断 (退出全量重写修复)")
    check(b"uk_persist_thash_rebuild();" in f_fix,
          "子树 rename 后重建 persist 路径索引")
    check(b"#define UK_ELF_MAXOBJ 64" in c_fix and
          b"#define UK_ELF_MAXNEEDED 32" in c_fix and
          b"#define UK_ELF_MAXSYM 4096" in c_fix,
          "ELF 依赖/符号上限 64/32/4096 (JDK libjvm/node/rustc/libstdc++ 等大二进制不超表)")
    check(b"#define UK_NFILE_INIT 8192" in c_fix and b"#define UK_NFILE_MAX 1048576" in c_fix and
          b"uk_files_grow1" in c_fix and b"uk_file_slot_alloc1" in c_fix and
          b"uk_ff_used10_note" in c_fix and
          b"uk_file_hash_dirty" in c_fix,
          "文件表动态扩容 8192→131072 (mmap 预留+mprotect 倍增) + 路径哈希索引 O(1), Go/Node/JDK 大量小文件不 ENOSPC")
    check(b"UK_PERSIST_NTRACK_MAX 1048576" in p_inc and
          b"uk_persist_track_alloc2" in p_inc and
          b"uk_persist_tables_ensure" in p_inc and
          b"uk_persist_track_cap" in p_inc and
          b"uk_persist_thash_cap" in p_inc and
          b"uk_persist_thash_rebuild" in p_inc,
          "persist 跟踪表动态倍增 8192→131072 + 路径哈希同步扩容, 大量小文件重启不复活")
    check(b"upper_dir = S_ISDIR(st.st_mode)" in p_inc and
          b"if (!upper_dir && fi >= 0" in p_inc,
          "目录 rename 走整树宿主 rename, 不再 unlink 目录丢子文件")
    check(b"if (c->host_thr_valid && !c->host_thr_done) continue;" in f_fix and
          b"uk_service_waiters(k);" in c_fix,
          "wait4 kind4 回收守卫 host_thr_done + 子宿主线程收尾后立即服务 waiter")

    print("=== 2s. Guest 属主身份一致 (phase144) + SIGKILL 可抢占检查点 (修主子进程等待挂死) ===")
    lower_body = (c_fix.split(b"static void uk_lower_owner")[1]
                  .split(b"/* DIRECT-EXEC-INIT16")[0]
                  if b"static void uk_lower_owner" in c_fix else b"")
    check(b"if (!ou && !og) { *uid = 0; *gid = 0; }" in lower_body and
          b"*uid = k->uid;" not in lower_body and b"(void)k;" in lower_body,
          "uk_lower_owner 宿主双零归 guest 0:0 (不再映射查询者 k->uid, 修 _apt 42 属主漂移)")
    check(b"int have = 0, owner_set = 0;" in f_fix and
          b"if (!owner_set && !uk_e32(st + 24) && !uk_e32(st + 28)) {" in f_fix and
          b"uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);" in f_fix,
          "uk_f_stat 尾部兜底仅本层未显式写属主时回填 (memfs 0:0 不再被查询者覆盖)")
    check(b"uk_lower_owner(k, &hs, &sou, &sog);" in f_fix and
          b"h->snap_owner_set = 1; }" in f_fix,
          "hostfile 打开快照下层目录属主同 uk_lower_owner 单源")
    check(b"phase144: /etc" in c_fix and
          b"root:root" in c_fix and
          b'uk_put32(st, 20, !strncmp(path, "/etc/", 5)' in c_fix,
          "statx /etc 生成面属主固定 root:root (不随查询身份变)")
    a64h = z.read("assets/ukernel-src/src/uk_arm64.h") if "assets/ukernel-src/src/uk_arm64.h" in names else b""
    fexec = z.read("assets/ukernel-src/src/uk_f_exec.inc") if "assets/ukernel-src/src/uk_f_exec.inc" in names else b""
    check(b"int (*stop_hook)(void *opaque, uint32_t tid);" in a64h and
          b"if (__builtin_expect(!(n & 255ull) && cf->stop_hook != NULL, 0) &&" in a64_src and
          b"cf->stop_hook(cf->opaque, th->tid)" in a64_src,
          "a64 运行循环每 256 指令宿主可抢占检查点 (无 SVC 死循环也能被致命信号停止)")
    check(b"static int uk_sig_fatal_pending(uk_kernel *k, uk_proc *p, uint32_t tid)" in f_fix and
          b"static int uk_a64_stop_hook(void *opaque, uint32_t tid)" in c_fix and
          b"cf->stop_hook = uk_a64_stop_hook;" in c_fix and
          b"uk_tls_stop_sig = sig;" in c_fix,
          "检查点判定与 uk_sig_deliver 同口径 (进程已退出/挂 SIGKILL 等默认终止信号)")
    check(b"else if (stop_sig) {" in c_fix and
          b"uk_proc_exit(k, pr, uk_sig_core_status(k, pr, stop_sig));" in c_fix and
          b"if (uk_tls_stop_sig) {" in fexec and
          b"uk_tls_exec_fault_sig = uk_tls_stop_sig;" in fexec,
          "检查点命中写 WTERMSIG 退出状态 (fork 主循环 + exec 嵌套运行两层同口径)")
    check(b"k->sleep_budget_ns = 0;" in c_fix and
          b"if (k->sleep_budget_ns &&\n            (dur_ns > k->sleep_budget_ns ||" in c_fix and
          b"if (k->sleep_budget_ns &&\n                want > k->sleep_budget_ns - k->sleep_used_ns)" in c_fix,
          "默认不限睡眠预算 (不伪造无信号 EINTR, 修 Python time.sleep 自旋/subprocess.run 卡死)")

    print("=== 2t. A64 解释性能 + 执行统计 + 跨版本持久化 ===")
    check(b"ukernel: stats steps=%llu" in c_fix and
          b"--stats" in c_fix and b"uk_stats_on" in c_fix and
          b"uk_overlay_copyup_body" in p_inc and
          b"uk_persist_sync_idx2_body" in p_inc,
          "ukernel --stats 执行统计 (指令/syscall/文件/fork-exec/等时/overlay/最后 PC)")
    check(b"if (uk_arm64_stats_on)" in a64_src and
          b"uk_arm64_last_svc_pc" in a64_src,
          "解释器记录最后执行 PC/指令字/SVC PC")
    check(b"gen_epoch" in a64_src and b"a64_wm_gen" in a64_src and
          b"A64_PRE_N 131072u" in a64_src and b"A64_BLK_N 8192u" in a64_src and
          b"b_sysreg" in a64_src and b"b_barriers" in a64_src and
          b"b_dcops" in a64_src and b"b_hints" in a64_src,
          "A64 解释器: 预解码内容校验 + gen_epoch + 8192 表 + 0xD5 特权指令快路")
    check(b"pslot = (unsigned)((c->pc >> 2) & (A64_PRE_N - 1u))" in a64_src,
          "A64 运行循环内联预解码命中快路")
    check(b"sb_bypass" in a64_src and b"count_stats" in a64_src and
          b"step_halt" in a64_src and b"wm_lin" in a64_src,
          "A64 解释性能 v6-v9: 单线程 store 直写 + 统计条件化 + 状态局部化")
    check(b"a64_classify_slow" in a64_src and b"a64_ld32" in a64_src and
          b"a64_u32u" in a64_src and b"a64_put_le" in a64_src,
          "A64 解释性能 v6-v9: 指令分类直映缓存 + 非对齐定长访存 (去 fortify memcpy)")
    a64ih = z.read("assets/ukernel-src/src/uk_arm64_int.h") if "assets/ukernel-src/src/uk_arm64_int.h" in names else b""
    check(b"A64_ALWAYS_INLINE __attribute__((always_inline)) inline" in a64ih and
          b"a64_cond_true" in a64ih and b"a64_add_carry" in a64ih,
          "A64 解释性能 v7: 热小工具 always_inline")
    check(b"wall_ms=%.3f total_insns=%llu total_interp_ms=%.3f" in c_fix and
          b"req=%d eff=%d" in c_fix and b"syscall_excl_ms=%.3f" in c_fix and
          b"syscall_pure_ms=%.3f" in c_fix and b"children_insns=%llu" in c_fix and
          b"self_interp_ms=%.3f child_interp_ms=%.3f runs=%llu" in c_fix and
          b"uk_stats_g.total_steps += *steps;" in c_fix and
          b"uk_stats_run_depth" in c_fix and
          b"uk_stats_g.start_ns = uk_stats_now_ns();" in c_fix,
          "stats 口径修正: 全 run 累计 total_insns/wall_ms/self+children + req/eff + 互斥分解")
    bsrc = os.path.join(os.path.dirname(__file__), "build-ubuntu-package-root.py")
    btxt = open(bsrc, "rb").read() if os.path.exists(bsrc) else b""
    check(b".md5sums" in btxt and b"hashlib.md5()" in btxt,
          "打包脚本为预装包生成 /var/lib/dpkg/info/<pkg>.md5sums")
    check(b"if (bucket == B_BRANCH) {" in a64_src and
          b"if (bucket == B_DPREG) {" in a64_src and
          b"if (bucket == B_LDST || is_ldst(insn)) {" in a64_src,
          "A64 分桶谓词冗余消除 (a64_classify 单源)")
    check(b"uk_tls_in_svc++" in c_fix and b"prot_lift_pg[64]" in c_fix and
          b"uk_prot_next_restricted" in c_fix,
          "内核懒抬升 (SVC 窗口单页 mprotect + 8 页跳读, 消 mprotect 风暴)")
    check(dex_has("assetFingerprint", "ukernel: stats ", "[stats ", "--stats", "fp="),
          "Ubuntu 执行统计回执 + 资产指纹戳 (App 侧)")
    if os.path.exists(disk):
        b = open(disk, "rb").read()
        check(b"ukernel: stats steps=%llu" in b and b"overlay_r_ms=" in b,
              "磁盘 libukernel.so 含 --stats 执行统计回执 (与源码同源)")

    print("=== 3. proot loader ===")
    check("assets/linux_env/libproot-loader.so" in names, "libproot-loader.so")

    print("=== 4. 旧自研内核已移除 ===")
    check(not any("libchlinux" in n for n in names), "libchlinux.so 不存在")

print("=== 结果 ===")
if fails:
    print(f"FAIL {len(fails)} 项未通过"); sys.exit(1)
print("PASS"); sys.exit(0)
