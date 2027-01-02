/* uk_pe_arm64.c — Windows NT ARM64 PE/COFF 加载器 phase1。
 * clean-room 按公开 PE/COFF 规范自研, 不抄微软/Wine/ReactOS 代码。
 * 见 uk_pe_arm64.h。
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <dirent.h>
#include <fnmatch.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/resource.h> /* phase31 时间面 rusage */
#include "uk_pe_arm64.h"
#include "uk_pe_nt_bridge.h" /* NT Object phase8 PE 消费接线 */

#define MACHINE_ARM64 0xAA64u
#define OPT_MAGIC_PE32PLUS 0x20bu
#define IMAGE_FILE_DLL 0x2000u
#define SEC_MEM_EXECUTE 0x20000000u
#define SEC_MEM_WRITE   0x80000000u
#define DIR_EXPORT 0
#define DIR_IMPORT 1
#define DIR_EXCEPTION 3 /* phase8 .pdata RUNTIME_FUNCTION 表 */
#define DIR_BASERELOC 5
#define DIR_TLS 9
#define DIR_DELAY_IMPORT 13
#define RELOC_ABSOLUTE 0
#define RELOC_HIGHLOW 3
#define RELOC_DIR64 10
#define UK_PE_MEM_CAP (256u << 20)
#define MAXSEC 32

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}
static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32));
}

/* 定位 PE 头: 返回 COFF 头偏移, 非 PE 回 -1。 */
static long pe_coff_off(const uint8_t *b, size_t n) {
    if (!b || n < 0x40 || b[0] != 'M' || b[1] != 'Z') return -1;
    uint32_t lfanew = rd32(b + 0x3c);
    if ((uint64_t)lfanew + 24 > n) return -1;
    if (memcmp(b + lfanew, "PE\0\0", 4)) return -1;
    return (long)lfanew + 4;
}

int uk_pe_is_arm64_pe(const void *buf, size_t n) {
    long coff = pe_coff_off((const uint8_t *)buf, n);
    if (coff < 0) return 0;
    return rd16((const uint8_t *)buf + coff) == MACHINE_ARM64;
}

typedef struct {
    char name[9];
    uint32_t vsize, va, raw_size, raw_ptr, chars;
} pe_sec;

/* Win32 子集真服务目录 (kernel32 为主; 名字大小写敏感同 PE 导入)。
 * 桩形: movz x16,#stub_id; svc #0x4e; ret; nop。trap 按 id 分发。 */
static const char *const k_known[] = {
    "ExitProcess", "ExitThread", "GetStdHandle", "WriteFile",
    "ReadFile", "WriteConsoleA", "WriteConsoleW",
    "GetLastError", "SetLastError",
    "GetCurrentProcessId", "GetCurrentThreadId",
    "GetCommandLineA", "GetCommandLineW",
    "GetModuleHandleA", "GetModuleHandleW", "GetProcAddress",
    "LoadLibraryA", "LoadLibraryW", "FreeLibrary",
    "VirtualAlloc", "VirtualFree", "HeapAlloc", "HeapFree",
    "GetProcessHeap", "Sleep", "GetTickCount", "GetTickCount64",
    "QueryPerformanceCounter", "QueryPerformanceFrequency",
    "lstrlenA", "lstrlenW", "IsDebuggerPresent",
    /* phase2 文件面 */
    "CreateFileA", "CreateFileW", "CloseHandle",
    "SetFilePointer", "SetFilePointerEx",
    "GetFileSize", "GetFileSizeEx", "DeleteFileA", "DeleteFileW",
    "FlushFileBuffers", "GetFileAttributesA", "GetFileAttributesW",
    "SetEndOfFile",
    /* phase3 目录面 + 文件映射面 */
    "CreateDirectoryA", "CreateDirectoryW",
    "RemoveDirectoryA", "RemoveDirectoryW",
    "FindFirstFileA", "FindFirstFileW",
    "FindNextFileA", "FindNextFileW", "FindClose",
    "GetCurrentDirectoryA", "GetCurrentDirectoryW",
    "SetCurrentDirectoryA", "SetCurrentDirectoryW",
    "CreateFileMappingA", "CreateFileMappingW",
    "MapViewOfFile", "UnmapViewOfFile", "FlushViewOfFile",
    /* phase4 环境面 (导出表消费见 GetProcAddress 扩面) */
    "GetEnvironmentVariableA", "GetEnvironmentVariableW",
    "SetEnvironmentVariableA", "SetEnvironmentVariableW",
    /* phase5 线程面 (同步执行口径见线程表注释) */
    "CreateThread", "WaitForSingleObject", "GetExitCodeThread",
    "ResumeThread", "SuspendThread", "TerminateThread",
    "GetCurrentThread",
    /* phase6 同步原语面 (同步模型口径见同步表注释) */
    "CreateEventA", "CreateEventW", "SetEvent", "ResetEvent",
    "PulseEvent", "OpenEventA", "OpenEventW",
    "CreateMutexA", "CreateMutexW", "ReleaseMutex",
    "OpenMutexA", "OpenMutexW",
    "CreateSemaphoreA", "CreateSemaphoreW", "ReleaseSemaphore",
    "OpenSemaphoreA", "OpenSemaphoreW",
    "WaitForMultipleObjects",
    "InitializeCriticalSection",
    "InitializeCriticalSectionAndSpinCount",
    "EnterCriticalSection", "TryEnterCriticalSection",
    "LeaveCriticalSection", "DeleteCriticalSection",
    /* phase7 SRWLock/ConditionVariable/DuplicateHandle 面 */
    "InitializeSRWLock", "AcquireSRWLockExclusive",
    "TryAcquireSRWLockExclusive", "ReleaseSRWLockExclusive",
    "AcquireSRWLockShared", "TryAcquireSRWLockShared",
    "ReleaseSRWLockShared", "InitializeConditionVariable",
    "WakeConditionVariable", "WakeAllConditionVariable",
    "SleepConditionVariableCS", "SleepConditionVariableSRW",
    "DuplicateHandle", "GetCurrentProcess",
    /* NT Object phase10 Move/Copy 路径面 (桥接见 uk_pe_nt_bridge) */
    "MoveFileA", "MoveFileW", "MoveFileExA", "MoveFileExW",
    "CopyFileA", "CopyFileW",
    /* phase8 SEH/.pdata 查找 + WaitOnAddress 面 */
    "RtlLookupFunctionEntry", "RtlPcToFileHeader",
    "WaitOnAddress", "WakeByAddressSingle", "WakeByAddressAll",
    /* phase9 SEH 展开最小面 + VEH/RaiseException + 线程池面 */
    "RtlVirtualUnwind",
    "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler",
    "RtlAddVectoredExceptionHandler",
    "RtlRemoveVectoredExceptionHandler",
    "RaiseException", "QueueUserWorkItem",
    /* phase10 SEH 分发/UEF/CaptureContext + 定时器队列面 */
    "SetUnhandledExceptionFilter", "RtlCaptureContext",
    "CreateTimerQueue", "DeleteTimerQueue",
    "CreateTimerQueueTimer", "DeleteTimerQueueTimer",
    /* phase11 APC 队列 + Alertable 等待面 */
    "QueueUserAPC", "SleepEx", "WaitForSingleObjectEx",
    /* phase12 多对象 Alertable 等待 + 信号并等待面 */
    "WaitForMultipleObjectsEx", "SignalObjectAndWait",
    /* phase14 多帧链式展开面 (scope 表解释在 RaiseException) */
    "RtlUnwindEx",
    /* phase16 CONTEXT 恢复续跑面 */
    "RtlRestoreContext",
    /* phase29 线程/进程身份面 (真/伪句柄同源) */
    "GetThreadId", "GetProcessId", "GetExitCodeProcess",
    /* phase30 按 id 开句柄面 (身份闭环) */
    "OpenThread", "OpenProcess", "GetProcessIdOfThread",
    /* phase31 线程/进程时间面 (FILETIME 账本) */
    "GetThreadTimes", "GetProcessTimes",
    /* phase32 系统时间/进程 I/O 计数面 (账本口径见分发) */
    "GetSystemTimes", "GetProcessIoCounters",
    /* phase33 进程内存/系统性能面 (psapi 形 + K32 别名) */
    "GetProcessMemoryInfo", "GetPerformanceInfo",
    "K32GetProcessMemoryInfo", "K32GetPerformanceInfo",
    /* phase34 全局内存状态/已装物理内存面 */
    "GlobalMemoryStatusEx",
    "GetPhysicallyInstalledSystemMemory",
    /* phase35 系统信息面 (原生/系统同源, 无 WOW64 层) */
    "GetSystemInfo", "GetNativeSystemInfo",
    /* phase36 版本账本面 (GetVersionEx/Verify 同源) */
    "GetVersionExA", "GetVersionExW",
    "VerifyVersionInfoA", "VerifyVersionInfoW",
    "VerSetConditionMask",
    /* phase37 特性位/版本旧形/产品类型账本面 */
    "GetVersion", "GetProductInfo",
    "IsProcessorFeaturePresent",
    /* phase38 NT 原生版本面 (ntdll 形, 与 phase36 同源) */
    "RtlGetVersion", "RtlGetNtVersionNumbers",
    NULL
};

typedef struct {
    const uint8_t *buf;
    size_t n;
    uk_arm64_image *img;
    uk_pe_arm64_info *info;
    pe_sec sec[MAXSEC];
    int nsec;
    uint32_t stub_base;
    int64_t delta;               /* guest_base - image_base */
} loader;

/* phase4 导出表自有模块面: 单 guest 串行静态表 (同句柄表口径,
 * 不扩 uk_pe_arm64_info ABI)。forwarder 形 (函数 RVA 落导出目录
 * 区间内指向 "DLL.Fn" 串) 只登记, GetProcAddress 响亮 err127
 * 不冒充已解析真 DLL。 */
#define MAX_EXPORT 256
static struct {
    uint32_t rva;
    char name[64];               /* 空=仅序号导出 */
    int forwarder;
} g_export[MAX_EXPORT];
static uint32_t g_export_base, g_nexport;   /* 序号基 + 函数数 */

/* phase8 SEH/.pdata 面 + phase13 真 ARM64 格式双读:
 * 真格式 8B/项 (BeginAddress + UnwindData 低 2 位 Flag:
 * 0=.xdata RVA, 1/2=packed unwind, 3=父记录 link; 公开
 * ARM64 exception handling 布局) 优先验界, 不过再读旧
 * 12B 模型表 (Begin/End/UnwindInfo, phase8-12 门禁面,
 * 保留不删)。歧义尺寸 (24 倍数) 两读皆合法时按真格式。
 * 单 guest 串行静态表同导出表口径, 不扩 info ABI。 */
#define MAX_RTF 1024
#define RTF_LEGACY 0
#define RTF_XDATA 1
#define RTF_PACKED 2
#define RTF_LINK 3
typedef struct {
    uint32_t begin, end, unwind;
    uint8_t form;
} rtf_ent;
static rtf_ent g_rtf[MAX_RTF];
static uint32_t g_nrtf, g_pdata_rva, g_pdata_stride;

/* phase4 环境面静态表 (PEB ProcessParameters Environment 块
 * 同源初值; SetEnvironmentVariable 改表, 块面为初值登记)。
 * NT 入口 phase3: 缺省 NT 环境形 (不透传宿主 env), 入口
 * --env 登记覆盖同名, 块面与 GetEnvironmentVariable 同源。 */
static struct { char name[64]; char value[512]; } g_env[32]; /* phase9 value cap511 */
static int g_nenv;
static struct { char name[64]; char value[512]; } g_launch_env[16]; /* phase9 value cap511 */
static int g_nlaunch_env;
static char g_launch_cmd[512];    /* 空=缺省 ukernel-pe.exe */
static char g_launch_image[128];  /* guest 形 C:\name */
static char g_cwd_rel[256];       /* guest cwd 相对 C:\ 的子路径, 空=根 */
static char g_nt_rootfs[512];     /* bridge rootfs 宿主路径, 空=无 */
static void env_put(const char *name, const char *value) {
    for (int i = 0; i < g_nenv; i++)
        if (!strcasecmp(g_env[i].name, name)) {
            snprintf(g_env[i].value, 512, "%s", value); return;
        }
    if (g_nenv >= 32) return;
    snprintf(g_env[g_nenv].name, 64, "%s", name);
    snprintf(g_env[g_nenv++].value, 512, "%s", value);
}
static void env_reset(void) {
    g_nenv = 0;
    env_put("UKERNEL_PE", "1");
    env_put("PATH", "C:\\Windows\\system32;C:\\Windows");
    env_put("SystemRoot", "C:\\Windows");
    env_put("COMSPEC", "C:\\Windows\\system32\\cmd.exe");
    env_put("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    env_put("USERPROFILE", "C:\\Users\\ukernel");
    env_put("TEMP", "C:\\Temp");
    env_put("TMP", "C:\\Temp");
    for (int i = 0; i < g_nlaunch_env; i++)
        env_put(g_launch_env[i].name, g_launch_env[i].value);
}
/* NT 入口 phase3: cwd 形解析为相对 C:\ 子路径 (正斜杠形)。
 * 收 C:\a\b / \a / a/b / . ; 异盘、.. 分量、控制字符拒绝。 */
static int cwd_parse(const char *cwd, char *rel, size_t cap) {
    const char *q = cwd;
    size_t o = 0;
    rel[0] = 0;
    if (!q || !*q || !strcmp(q, ".")) return 0;
    if (q[0] && q[1] == ':') {
        if (q[0] != 'C' && q[0] != 'c') return -1;
        q += 2;
    }
    while (*q == '\\' || *q == '/') q++;
    for (; *q; q++) {
        char ch = *q == '\\' ? '/' : *q;
        if ((unsigned char)ch < 0x20) return -1;
        if (o + 1 >= cap) return -1;
        rel[o++] = ch;
    }
    while (o && rel[o - 1] == '/') rel[--o] = 0;
    rel[o] = 0;
    if (!strcmp(rel, ".")) { rel[0] = 0; return 0; }
    for (size_t i = 0; i < o; i++)
        if ((i == 0 || rel[i - 1] == '/') && rel[i] == '.' &&
            rel[i + 1] == '.' &&
            (rel[i + 2] == '/' || rel[i + 2] == 0))
            return -1;
    return 0;
}
int uk_pe_arm64_set_launch(const char *cmdline, const char *image_path,
                           const char *cwd) {
    char rel[256];
    if (cmdline && strlen(cmdline) >= sizeof(g_launch_cmd)) return -1;
    if (image_path && strlen(image_path) >= sizeof(g_launch_image))
        return -1;
    if (cwd_parse(cwd, rel, sizeof(rel)) != 0) return -1;
    snprintf(g_launch_cmd, sizeof(g_launch_cmd), "%s",
             cmdline ? cmdline : "");
    snprintf(g_launch_image, sizeof(g_launch_image), "%s",
             image_path ? image_path : "");
    snprintf(g_cwd_rel, sizeof(g_cwd_rel), "%s", rel);
    return 0;
}
int uk_pe_arm64_add_env(const char *name, const char *value) {
    if (!name || !*name || strlen(name) >= 64 || strchr(name, '=') ||
        !value || strlen(value) >= 512) /* phase9 cap511 */
        return -1;
    for (const char *q = name; *q; q++)
        if ((unsigned char)*q <= 0x20) return -1;
    for (int i = 0; i < g_nlaunch_env; i++)
        if (!strcasecmp(g_launch_env[i].name, name)) {
            snprintf(g_launch_env[i].value, 512, "%s", value);
            return 0;
        }
    if (g_nlaunch_env >= 16) return -1;
    snprintf(g_launch_env[g_nlaunch_env].name, 64, "%s", name);
    snprintf(g_launch_env[g_nlaunch_env++].value, 512, "%s", value);
    return 0;
}

static int fail(uk_arm64_image *img, const char *msg) {
    snprintf(img->err, sizeof(img->err), "pe-arm64: %s", msg);
    return 1;
}

/* RVA -> 文件偏移 (节内); 头区 RVA<SizeOfHeaders 直映。-1 越界。 */
static long rva_to_off(loader *L, uint32_t rva, uint32_t len,
                       uint32_t size_headers) {
    if ((uint64_t)rva + len <= size_headers &&
        (uint64_t)rva + len <= L->n)
        return (long)rva;
    for (int i = 0; i < L->nsec; i++) {
        pe_sec *s = &L->sec[i];
        uint32_t span = s->vsize > s->raw_size ? s->vsize : s->raw_size;
        if (rva >= s->va && (uint64_t)(rva - s->va) + len <= span &&
            (uint64_t)(rva - s->va) + len <= s->raw_size) {
            uint64_t off = (uint64_t)s->raw_ptr + (rva - s->va);
            if (off + len <= L->n) return (long)off;
            return -1;
        }
    }
    return -1;
}

/* guest 镜像内 RVA 处指针 (已映射面); NULL 越界。 */
static uint8_t *guest_rva(loader *L, uint32_t rva, uint32_t len) {
    uint64_t ga = (uint64_t)UK_PE_ARM64_BASE + rva;
    if (ga + len > L->img->size) return NULL;
    return L->img->data + ga;
}


/* phase13 unwind 码字节长 (公开编码首字节定长); -1 保留码。 */
static int unwind_code_len(uint8_t b) {
    if (b < 0xc0) return 1;
    if (b < 0xe0) return 2;
    if (b == 0xe0) return 4;
    if (b == 0xe2) return 2;
    if (b == 0xe7) return 3;
    if (b == 0xe1 || b == 0xe3 || b == 0xe4 || b == 0xe5 ||
        b == 0xe6 || b == 0xfc) return 1;
    return -1;
}

/* phase13 .xdata 记录验界 (文件面): 头 FunctionLength/Vers=0/
 * X/E/EpilogCount/CodeWords, 双零扩展头, epilog scope
 * (offset 升序/Res=0/index 界内), 码区走长须含 end,
 * X 时 handler RVA 界内。成功回函数长。 */
static int xdata_parse_file(loader *L, uint32_t urva,
                            uint32_t size_headers,
                            uint32_t size_image,
                            uint32_t *funclen_out) {
    long off = rva_to_off(L, urva, 4, size_headers);
    if (off < 0) return -1;
    uint32_t hdr = rd32(L->buf + off);
    uint32_t funclen = (hdr & 0x3ffffu) * 4u;
    uint32_t vers = (hdr >> 18) & 3u;
    uint32_t xbit = (hdr >> 20) & 1u, ebit = (hdr >> 21) & 1u;
    uint32_t epicnt = (hdr >> 22) & 31u;
    uint32_t codewords = (hdr >> 27) & 31u;
    if (!funclen || vers) return -1;
    uint32_t hdr_words = 1;
    if (!epicnt && !codewords) {
        if (ebit) return -1;    /* E+扩展头口径未钉, 响亮拒 */
        off = rva_to_off(L, urva, 8, size_headers);
        if (off < 0) return -1;
        uint32_t ext = rd32(L->buf + off + 4);
        epicnt = ext & 0xffffu;
        codewords = (ext >> 16) & 0xffu;
        hdr_words = 2;
    }
    if (!codewords) return -1;
    uint32_t scopes = ebit ? 0 : epicnt;
    uint64_t total = (uint64_t)hdr_words * 4 + (uint64_t)scopes * 4 +
                     (uint64_t)codewords * 4 + (xbit ? 4 : 0);
    if (total > size_image || urva + total > size_image) return -1;
    off = rva_to_off(L, urva, (uint32_t)total, size_headers);
    if (off < 0) return -1;
    const uint8_t *xp = L->buf + off;
    if (ebit) {
        if (epicnt >= codewords * 4u) return -1;
    } else {
        uint32_t prev = 0;
        for (uint32_t i = 0; i < scopes; i++) {
            uint32_t w = rd32(xp + hdr_words * 4 + i * 4);
            uint32_t soff = (w & 0x3ffffu) * 4u;
            if (((w >> 18) & 15u) || soff >= funclen ||
                (w >> 22) >= codewords * 4u || soff < prev)
                return -1;
            prev = soff;
        }
    }
    const uint8_t *codes = xp + hdr_words * 4 + scopes * 4;
    uint32_t codebytes = codewords * 4u;
    int seen_end = 0;
    for (uint32_t i = 0; i < codebytes; ) {
        int len = unwind_code_len(codes[i]);
        if (len < 0 || i + (uint32_t)len > codebytes) return -1;
        if (codes[i] == 0xe4) seen_end = 1;
        i += (uint32_t)len;
    }
    if (!seen_end) return -1;
    if (xbit) {
        uint32_t hrva = rd32(codes + codebytes);
        if (!hrva || hrva >= size_image) return -1;
    }
    *funclen_out = funclen;
    return 0;
}

/* phase13 packed unwind 字段验界: RegI<=10, FrameSize 须
 * 容 canonical 保存区 (int+lr(CR=1)+FP+home64 对齐 16),
 * chained (CR>=2) loc 区须容 <x29,lr> 对。回函数长。 */
static int packed_validate(uint32_t w, uint32_t *funclen_out) {
    uint32_t funclen = ((w >> 2) & 0x7ffu) * 4u;
    uint32_t regf = (w >> 13) & 7u, regi = (w >> 16) & 15u;
    uint32_t h = (w >> 20) & 1u, cr = (w >> 21) & 3u;
    uint32_t framesz = ((w >> 23) & 0x1ffu) * 16u;
    if (!funclen || regi > 10) return -1;
    uint32_t intsz = regi * 8 + (cr == 1 ? 8 : 0);
    uint32_t fpsz = regf ? (regf + 1) * 8 : 0;
    uint32_t savsz = (intsz + fpsz + (h ? 64 : 0) + 15u) & ~15u;
    if (framesz < savsz) return -1;
    if (cr >= 2 && framesz - savsz < 16) return -1;
    *funclen_out = funclen;
    return 0;
}

/* phase13 真 8B .pdata 表验界登记 (升序不重叠; link 父
 * 记录须在本表内 8 对齐非自指且链无环, island 长未编码
 * end=begin+4 登记)。 */
static int pdata_parse_true(loader *L, uint32_t dir_rva,
                            uint32_t dir_sz, uint32_t size_headers,
                            uint32_t size_image, rtf_ent *out,
                            uint32_t *nout) {
    uint32_t nrtf = dir_sz / 8u;
    if (!nrtf || nrtf > MAX_RTF) return -1;
    long poff = rva_to_off(L, dir_rva, dir_sz, size_headers);
    if (poff < 0) return -1;
    uint32_t prev_end = 0;
    for (uint32_t i = 0; i < nrtf; i++) {
        uint32_t begin = rd32(L->buf + poff + i * 8u);
        uint32_t unwind = rd32(L->buf + poff + i * 8u + 4);
        uint32_t flag = unwind & 3u, funclen = 0;
        uint8_t form;
        if (begin >= size_image || begin < prev_end) return -1;
        if (flag == 0) {
            uint32_t urva = unwind & ~3u;
            if (!urva || xdata_parse_file(L, urva, size_headers,
                                          size_image, &funclen))
                return -1;
            form = RTF_XDATA;
        } else if (flag == 3) {
            uint32_t parent = unwind & ~3u;
            if (parent < dir_rva || parent >= dir_rva + dir_sz ||
                ((parent - dir_rva) & 7u) ||
                parent == dir_rva + i * 8u)
                return -1;
            funclen = 4;
            form = RTF_LINK;
        } else {
            if (packed_validate(unwind, &funclen)) return -1;
            form = RTF_PACKED;
        }
        uint32_t end = begin + funclen;
        if (end <= begin || end > size_image) return -1;
        out[i].begin = begin; out[i].end = end;
        out[i].unwind = unwind; out[i].form = form;
        prev_end = end;
    }
    for (uint32_t i = 0; i < nrtf; i++) {
        if (out[i].form != RTF_LINK) continue;
        uint32_t idx = i;
        for (uint32_t d = 0; d <= nrtf; d++) {
            if (out[idx].form != RTF_LINK) break;
            idx = ((out[idx].unwind & ~3u) - dir_rva) / 8u;
            if (d == nrtf) return -1;   /* link 环 */
        }
    }
    *nout = nrtf;
    return 0;
}

/* phase8-12 旧 12B 模型表验界登记 (双读回退面, 逻辑同
 * phase12: 升序不重叠, UNWIND_INFO Version1/Flags/码区/
 * handler/chained 跨度验界)。 */
static int pdata_parse_legacy(loader *L, uint32_t dir_rva,
                              uint32_t dir_sz, uint32_t size_headers,
                              uint32_t size_image, rtf_ent *out,
                              uint32_t *nout) {
    uint32_t nrtf = dir_sz / 12u;
    if (!nrtf || nrtf > MAX_RTF) return -1;
    long poff = rva_to_off(L, dir_rva, dir_sz, size_headers);
    if (poff < 0) return -1;
    uint32_t prev_end = 0;
    for (uint32_t i = 0; i < nrtf; i++) {
        uint32_t begin = rd32(L->buf + poff + i * 12u);
        uint32_t end = rd32(L->buf + poff + i * 12u + 4);
        uint32_t unwind = rd32(L->buf + poff + i * 12u + 8);
        if (begin >= end || end > size_image || begin < prev_end)
            return -1;
        uint32_t urva = unwind & ~1u;
        if (!urva || urva >= size_image) return -1;
        if (!(unwind & 1u)) {
            long uoff = rva_to_off(L, urva, 4, size_headers);
            if (uoff < 0 || (L->buf[uoff] & 7u) != 1u) return -1;
            uint32_t uflags = (L->buf[uoff] >> 3) & 31u;
            uint32_t ucnt = L->buf[uoff + 2];
            uint32_t codes_end = urva + 4u + ((ucnt + 3u) & ~3u);
            if (codes_end > size_image ||
                rva_to_off(L, urva, codes_end - urva,
                           size_headers) < 0)
                return -1;
            if (uflags & 3u) {
                long hoff = rva_to_off(L, codes_end, 4,
                                       size_headers);
                uint32_t hrva = hoff >= 0 ? rd32(L->buf + hoff) : 0;
                if (hoff < 0 || !hrva || hrva >= size_image)
                    return -1;
            }
        } else {
            long coff2 = rva_to_off(L, urva, 12, size_headers);
            if (coff2 < 0 ||
                rd32(L->buf + coff2) >= rd32(L->buf + coff2 + 4) ||
                rd32(L->buf + coff2 + 4) > size_image)
                return -1;
        }
        out[i].begin = begin; out[i].end = end;
        out[i].unwind = unwind; out[i].form = RTF_LEGACY;
        prev_end = end;
    }
    *nout = nrtf;
    return 0;
}

/* phase17 CONTEXT 全捕获跳板面: trap 接口只给 x0..x30/pc/nzcv,
 * Sp/V/Fpcr/Fpsr/真 X16 不可得。RtlCaptureContext/RaiseException
 * 桩改 b 至共享捕获跳板 (镜像尾 cap 区, 单 guest 串行口径同
 * 导出表): 跳板借 guest 栈 32B 存 X16/X17, 把 Sp/V0..V31/
 * Fpcr/Fpsr/真 X16 写 scratch (magic 最后落), 恢复 X17 后置
 * 桩 id svc; capture_context 验 magic 消费并清, 无 magic 回
 * 旧零口径不冒充。scratch 布局: +0 magic +8 Sp +16 X17 暂存
 * +24 Fpcr +28 Fpsr +32 V0..V31 +544 真 X16。同名异 DLL 双桩
 * 共跳板 id 以后登记者为准 (分发按名同面登记)。guest 栈不可
 * 写时捕获跳板故障停机登记 (旧 svc 面不借栈)。 */
#define CAP17_MAGIC 0x43415031u
static uint32_t g_cap_tramp17;   /* cap 区 VA (跳板A/B/scratch) */
static int g_cap_id17[2];        /* 0=CaptureContext 1=Raise */

static int stub_for(loader *L, const char *dll, const char *name) {
    uk_pe_arm64_info *in = L->info;
    for (int i = 0; i < in->nstub; i++)
        if (!strcmp(in->stub_name[i], name) &&
            !strcasecmp(in->stub_dll[i], dll))
            return i;
    if (in->nstub >= UK_PE_ARM64_MAX_STUB) return -1;
    int i = in->nstub++;
    snprintf(in->stub_dll[i], sizeof(in->stub_dll[i]), "%s", dll);
    snprintf(in->stub_name[i], sizeof(in->stub_name[i]), "%s", name);
    int known = 0;
    for (int k = 0; k_known[k]; k++)
        if (!strcmp(k_known[k], name)) known = 1;
    in->stub_known[i] = known;
    uint8_t *p = L->img->data + L->stub_base + (uint32_t)i * 16u;
    int cap17 = !strcmp(name, "RtlCaptureContext") ? 0 :
                !strcmp(name, "RaiseException") ? 1 : -1;
    if (cap17 >= 0) {
        /* phase17: b 捕获跳板 (真 X16 未被桩 id 覆盖前存) */
        uint32_t tramp = L->stub_base +
                         UK_PE_ARM64_MAX_STUB * 16u + 8192u +
                         (uint32_t)cap17 * 0x200u;
        int32_t off = (int32_t)(tramp -
                                (L->stub_base + (uint32_t)i * 16u));
        g_cap_id17[cap17] = i;
        wr32(p, 0x14000000u |
                (((uint32_t)(off >> 2)) & 0x3ffffffu)); /* b tramp */
    } else
        wr32(p, 0xd2800000u | ((uint32_t)i << 5) | 16u);
    wr32(p + 4, 0xd40009c1u);                        /* svc #0x4e */
    wr32(p + 8, 0xd65f03c0u);                        /* ret */
    wr32(p + 12, 0xd503201fu);                       /* nop */
    return i;
}

int uk_pe_arm64_load(const void *bufv, size_t n,
                     uk_arm64_image *img, uk_pe_arm64_info *info) {
    const uint8_t *b = (const uint8_t *)bufv;
    loader L;
    memset(&L, 0, sizeof(L));
    memset(info, 0, sizeof(*info));
    memset(img, 0, sizeof(*img));
    L.buf = b; L.n = n; L.img = img; L.info = info;

    long coff = pe_coff_off(b, n);
    if (coff < 0) return fail(img, "非 PE (MZ/PE 签名缺失)");
    info->machine = rd16(b + coff);
    if (info->machine != MACHINE_ARM64) {
        snprintf(img->err, sizeof(img->err),
                 "pe-arm64: machine=0x%x 不是 ARM64(0xaa64)"
                 " (x86-64 PE 走 uk_pe 翻译面)", info->machine);
        return 1;
    }
    int nsec = rd16(b + coff + 2);
    uint32_t optsz = rd16(b + coff + 16);
    info->characteristics = rd16(b + coff + 18);
    if (info->characteristics & IMAGE_FILE_DLL)
        return fail(img, "DLL 镜像本 phase 不跑 (只 EXE), 响亮拒绝");
    if (nsec <= 0 || nsec > MAXSEC) return fail(img, "节数非法");
    const uint8_t *opt = b + coff + 20;
    if ((uint64_t)(coff + 20) + optsz > n || optsz < 112)
        return fail(img, "可选头截断");
    if (rd16(opt) != OPT_MAGIC_PE32PLUS)
        return fail(img, "可选头不是 PE32+ (0x20b)");
    info->entry_rva = rd32(opt + 16);
    info->image_base = rd64(opt + 24);
    uint32_t sect_align = rd32(opt + 32);
    uint32_t size_image = rd32(opt + 56);
    uint32_t size_headers = rd32(opt + 60);
    uint32_t ndirs = optsz >= 112 ? rd32(opt + 108) : 0;
    info->size_of_image = size_image;
    if (!info->entry_rva) return fail(img, "AddressOfEntryPoint=0");
    if (!size_image || size_image > UK_PE_MEM_CAP)
        return fail(img, "SizeOfImage 非法/超 256MiB 上限");
    if (sect_align && (sect_align & (sect_align - 1)))
        return fail(img, "SectionAlignment 非 2 的幂");
    L.delta = (int64_t)UK_PE_ARM64_BASE - (int64_t)info->image_base;

    /* 数据目录 */
    uint32_t dir_rva[16] = {0}, dir_sz[16] = {0};
    for (uint32_t i = 0; i < ndirs && i < 16; i++) {
        if (112 + i * 8 + 8 > optsz) break;
        dir_rva[i] = rd32(opt + 112 + i * 8);
        dir_sz[i] = rd32(opt + 112 + i * 8 + 4);
    }
    /* phase2: 延迟导入加载时解析 (见导入表后), 首调用懒解析未做登记;
     * phase3: TLS 模板+回调真调用 (见延迟导入后, 重定位已应用面) */

    /* 节表 */
    const uint8_t *sectab = opt + optsz;
    if ((uint64_t)(sectab - b) + (uint64_t)nsec * 40 > n)
        return fail(img, "节表截断");
    L.nsec = nsec;
    info->nsec = nsec;
    for (int i = 0; i < nsec; i++) {
        const uint8_t *s = sectab + i * 40;
        pe_sec *d = &L.sec[i];
        memcpy(d->name, s, 8); d->name[8] = 0;
        d->vsize = rd32(s + 8);
        d->va = rd32(s + 12);
        d->raw_size = rd32(s + 16);
        d->raw_ptr = rd32(s + 20);
        d->chars = rd32(s + 36);
        if ((d->chars & SEC_MEM_EXECUTE) && (d->chars & SEC_MEM_WRITE)) {
            snprintf(img->err, sizeof(img->err),
                     "pe-arm64: 节 %s W+X, 拒绝", d->name);
            return 1;
        }
        uint32_t span = d->vsize > d->raw_size ? d->vsize : d->raw_size;
        if ((uint64_t)d->va + span > size_image)
            return fail(img, "节 VA 跨度超 SizeOfImage");
        if (d->raw_size &&
            (uint64_t)d->raw_ptr + d->raw_size > n)
            return fail(img, "节原始数据越文件界");
        for (int j = 0; j < i; j++) {
            pe_sec *o = &L.sec[j];
            uint32_t ospan = o->vsize > o->raw_size ? o->vsize
                                                    : o->raw_size;
            if (span && ospan && d->va < o->va + ospan &&
                o->va < d->va + span)
                return fail(img, "节 guest VA 重叠, 拒绝");
        }
    }

    /* 镜像: 头 + 节 + 桩页 + PEB/字符串尾 */
    uint32_t img_end = UK_PE_ARM64_BASE + size_image;
    L.stub_base = (img_end + 0x3fffu) & ~0x3fffu;
    info->stub_base = L.stub_base;
    uint32_t tail = L.stub_base + UK_PE_ARM64_MAX_STUB * 16u;
    info->peb_va = tail;                 /* PEB 256B */
    /* NT 入口 phase3 尾布局: PEB256 + cmdA512 + cmdW1024 +
     * envW512 + imageW256 + cwdW256 + params256 + TLS 回调
     * 跳板1024 + phase9 PEB Ldr 区1024 + TEB1024 + TLS
     * 槽表512 + TLS 模板块1536 */
    info->teb_va = tail + 5120u;
    info->tls_va = tail + 6656u;
    /* phase17: 尾 +8192 起 cap 区 4096 (捕获跳板 A/B 各 0x200
     * + scratch +0x400), 旧尾布局不变 */
    g_cap_tramp17 = tail + 8192u;
    g_cap_id17[0] = g_cap_id17[1] = -1;
    /* phase9: 尾 +12288 起 env 宽块扩展区 24576 (12288 宽字符,
     * 缺省 8 + 登记 16 项 name63+value511 全装得下; 旧 envW512
     * 区字节保留零删除, PEB 指针改指扩展区) */
    img->size = tail + 12288u + 24576u;
    img->data = calloc(1, img->size);
    if (!img->data) return fail(img, "镜像分配失败");
    img->data_end = img->size;

    uint32_t hdr_copy = size_headers < n ? size_headers : (uint32_t)n;
    if (hdr_copy > size_image) hdr_copy = size_image;
    memcpy(img->data + UK_PE_ARM64_BASE, b, hdr_copy);
    for (int i = 0; i < nsec; i++) {
        pe_sec *s = &L.sec[i];
        if (s->raw_size)
            memcpy(img->data + UK_PE_ARM64_BASE + s->va,
                   b + s->raw_ptr, s->raw_size);
        if ((s->chars & SEC_MEM_EXECUTE) &&
            UK_PE_ARM64_BASE + s->va +
                (s->vsize > s->raw_size ? s->vsize : s->raw_size) >
                img->exec_end)
            img->exec_end = UK_PE_ARM64_BASE + s->va +
                (s->vsize > s->raw_size ? s->vsize : s->raw_size);
    }
    if (img->exec_end < L.stub_base + UK_PE_ARM64_MAX_STUB * 16u)
        img->exec_end = L.stub_base + UK_PE_ARM64_MAX_STUB * 16u;

    /* 入口须落可执行节 */
    {
        int ok = 0;
        for (int i = 0; i < nsec; i++) {
            pe_sec *s = &L.sec[i];
            uint32_t span = s->vsize > s->raw_size ? s->vsize
                                                   : s->raw_size;
            if ((s->chars & SEC_MEM_EXECUTE) &&
                info->entry_rva >= s->va &&
                info->entry_rva + 4 <= s->va + span)
                ok = 1;
        }
        if (!ok || (info->entry_rva & 3)) {
            fail(img, "入口 RVA 不在可执行节/未对齐");
            goto bad;
        }
        img->entry = UK_PE_ARM64_BASE + info->entry_rva;
        info->entry = img->entry;
    }

    /* TLS 目录存在性先验 (phase3 真消费延至重定位/导入后) */
    if (dir_rva[DIR_TLS] && dir_sz[DIR_TLS] &&
        dir_sz[DIR_TLS] < 40) {
        fail(img, "TLS 目录尺寸非法 (<40)");
        goto bad;
    }

    /* 基址重定位 */
    if (dir_rva[DIR_BASERELOC] && dir_sz[DIR_BASERELOC]) {
        uint32_t pos = 0;
        while (pos + 8 <= dir_sz[DIR_BASERELOC]) {
            long off = rva_to_off(&L, dir_rva[DIR_BASERELOC] + pos, 8,
                                  size_headers);
            if (off < 0) { fail(img, "重定位块越界"); goto bad; }
            uint32_t page_rva = rd32(b + off);
            uint32_t block_sz = rd32(b + off + 4);
            if (block_sz < 8 || pos + block_sz > dir_sz[DIR_BASERELOC]) {
                fail(img, "重定位块大小非法"); goto bad;
            }
            uint32_t cnt = (block_sz - 8) / 2;
            long eoff = rva_to_off(&L, dir_rva[DIR_BASERELOC] + pos + 8,
                                   cnt * 2, size_headers);
            if (eoff < 0) { fail(img, "重定位条目越界"); goto bad; }
            for (uint32_t i = 0; i < cnt; i++) {
                uint16_t e = rd16(b + eoff + i * 2);
                uint32_t type = e >> 12, roff = e & 0xfff;
                if (type == RELOC_ABSOLUTE) continue;
                uint32_t rva = page_rva + roff;
                if (type == RELOC_DIR64) {
                    uint8_t *p = guest_rva(&L, rva, 8);
                    if (!p) { fail(img, "DIR64 重定位越界"); goto bad; }
                    wr64(p, rd64(p) + (uint64_t)L.delta);
                } else if (type == RELOC_HIGHLOW) {
                    uint8_t *p = guest_rva(&L, rva, 4);
                    if (!p) { fail(img, "HIGHLOW 重定位越界"); goto bad; }
                    wr32(p, rd32(p) + (uint32_t)L.delta);
                } else {
                    snprintf(img->err, sizeof(img->err),
                             "pe-arm64: 未知重定位类型 %u, 拒绝", type);
                    goto bad;
                }
                info->nreloc++;
            }
            pos += block_sz;
        }
    }

    /* 导入表: 描述符 -> ILT 名 -> IAT 填桩 VA */
    if (dir_rva[DIR_IMPORT] && dir_sz[DIR_IMPORT]) {
        for (int d = 0; ; d++) {
            if (d > 64) { fail(img, "导入描述符过多"); goto bad; }
            long off = rva_to_off(&L, dir_rva[DIR_IMPORT] + d * 20, 20,
                                  size_headers);
            if (off < 0) { fail(img, "导入描述符越界"); goto bad; }
            uint32_t ilt_rva = rd32(b + off);
            uint32_t name_rva = rd32(b + off + 12);
            uint32_t iat_rva = rd32(b + off + 16);
            if (!ilt_rva && !name_rva && !iat_rva) break;
            if (!iat_rva) { fail(img, "导入描述符无 IAT"); goto bad; }
            if (!ilt_rva) ilt_rva = iat_rva;
            long noff = rva_to_off(&L, name_rva, 1, size_headers);
            if (noff < 0) { fail(img, "DLL 名越界"); goto bad; }
            char dll[64];
            size_t dl = 0;
            while (noff + (long)dl < (long)n && b[noff + dl] &&
                   dl < sizeof(dll) - 1) {
                dll[dl] = (char)b[noff + dl]; dl++;
            }
            dll[dl] = 0;
            if (!dl || noff + (long)dl >= (long)n) {
                fail(img, "DLL 名非法"); goto bad;
            }
            if (info->ndll < UK_PE_ARM64_MAX_DLL)
                snprintf(info->dll[info->ndll++],
                         sizeof(info->dll[0]), "%s", dll);
            for (int j = 0; ; j++) {
                if (j > 4096) { fail(img, "导入函数过多"); goto bad; }
                long toff = rva_to_off(&L, ilt_rva + j * 8, 8,
                                       size_headers);
                if (toff < 0) { fail(img, "ILT 越界"); goto bad; }
                uint64_t thunk = rd64(b + toff);
                if (!thunk) break;
                char fn[96];
                if (thunk >> 63) {
                    snprintf(fn, sizeof(fn), "#%u",
                             (unsigned)(thunk & 0xffff));
                } else {
                    long foff = rva_to_off(&L, (uint32_t)thunk + 2, 1,
                                           size_headers);
                    if (foff < 0) { fail(img, "函数名越界"); goto bad; }
                    size_t fl = 0;
                    while (foff + (long)fl < (long)n && b[foff + fl] &&
                           fl < sizeof(fn) - 1) {
                        fn[fl] = (char)b[foff + fl]; fl++;
                    }
                    fn[fl] = 0;
                    if (!fl) { fail(img, "函数名非法"); goto bad; }
                }
                int sid = stub_for(&L, dll, fn);
                if (sid < 0) { fail(img, "导入桩超上限"); goto bad; }
                uint8_t *slot = guest_rva(&L, iat_rva + j * 8, 8);
                if (!slot) { fail(img, "IAT 槽越界"); goto bad; }
                wr64(slot, L.stub_base + (uint32_t)sid * 16u);
                info->nimport++;
            }
        }
    }

    /* phase2 延迟导入: ImgDelayDescr 32B/项, attrs bit0=RVA 形
     * 否则 VA 形 (减 image_base)。加载时解析填 IAT 桩 (同普通
     * 导入口径); 首调用懒解析/卸载未做, 未知函数调用仍响亮停机。 */
    if (dir_rva[DIR_DELAY_IMPORT] && dir_sz[DIR_DELAY_IMPORT]) {
        for (int d = 0; ; d++) {
            if (d > 64) { fail(img, "延迟导入描述符过多"); goto bad; }
            long off = rva_to_off(&L, dir_rva[DIR_DELAY_IMPORT] + d * 32,
                                  32, size_headers);
            if (off < 0) { fail(img, "延迟导入描述符越界"); goto bad; }
            uint32_t attrs = rd32(b + off);
            uint32_t name_v = rd32(b + off + 4);
            uint32_t iat_v = rd32(b + off + 12);
            uint32_t int_v = rd32(b + off + 16);
            if (!name_v && !iat_v && !int_v) break;
            if (!iat_v) { fail(img, "延迟导入无 IAT"); goto bad; }
            if (!int_v) int_v = iat_v;
            uint32_t name_rva, iat_rva, int_rva;
            if (attrs & 1u) {
                name_rva = name_v; iat_rva = iat_v; int_rva = int_v;
            } else {
                int64_t ib = (int64_t)info->image_base;
                name_rva = (uint32_t)((int64_t)name_v - ib);
                iat_rva = (uint32_t)((int64_t)iat_v - ib);
                int_rva = (uint32_t)((int64_t)int_v - ib);
                if ((int64_t)name_v < ib || (int64_t)iat_v < ib ||
                    (int64_t)int_v < ib) {
                    fail(img, "延迟导入 VA 形低于 image_base");
                    goto bad;
                }
            }
            if (name_rva >= size_image || iat_rva >= size_image ||
                int_rva >= size_image) {
                fail(img, "延迟导入 RVA 超 SizeOfImage, 拒绝");
                goto bad;
            }
            long noff = rva_to_off(&L, name_rva, 1, size_headers);
            if (noff < 0) { fail(img, "延迟导入 DLL 名越界"); goto bad; }
            char dll[64]; size_t dl = 0;
            while (noff + (long)dl < (long)n && b[noff + dl] &&
                   dl < sizeof(dll) - 1) {
                dll[dl] = (char)b[noff + dl]; dl++;
            }
            dll[dl] = 0;
            if (!dl) { fail(img, "延迟导入 DLL 名非法"); goto bad; }
            if (info->ndll < UK_PE_ARM64_MAX_DLL)
                snprintf(info->dll[info->ndll++],
                         sizeof(info->dll[0]), "%s", dll);
            for (int j = 0; ; j++) {
                if (j > 4096) { fail(img, "延迟导入函数过多"); goto bad; }
                long toff = rva_to_off(&L, int_rva + j * 8, 8,
                                       size_headers);
                if (toff < 0) { fail(img, "延迟导入 INT 越界"); goto bad; }
                uint64_t thunk = rd64(b + toff);
                if (!thunk) break;
                char fn[96];
                if (thunk >> 63) {
                    snprintf(fn, sizeof(fn), "#%u",
                             (unsigned)(thunk & 0xffff));
                } else {
                    long foff = rva_to_off(&L, (uint32_t)thunk + 2, 1,
                                           size_headers);
                    if (foff < 0) { fail(img, "延迟导入函数名越界");
                                    goto bad; }
                    size_t fl = 0;
                    while (foff + (long)fl < (long)n && b[foff + fl] &&
                           fl < sizeof(fn) - 1) {
                        fn[fl] = (char)b[foff + fl]; fl++;
                    }
                    fn[fl] = 0;
                    if (!fl) { fail(img, "延迟导入函数名非法"); goto bad; }
                }
                int sid = stub_for(&L, dll, fn);
                if (sid < 0) { fail(img, "延迟导入桩超上限"); goto bad; }
                uint8_t *slot = guest_rva(&L, iat_rva + j * 8, 8);
                if (!slot) { fail(img, "延迟导入 IAT 槽越界"); goto bad; }
                wr64(slot, L.stub_base + (uint32_t)sid * 16u);
                info->ndelay_import++;
            }
        }
    }

    /* phase4 导出目录解析 (IMAGE_EXPORT_DIRECTORY 40B 公开布局):
     * 函数表/名字表/序号表逐项验界, 名字挂函数槽, forwarder
     * 形登记。畸形 (名字数>函数数/表越界/序号越界/名越界)
     * 响亮拒绝不冒充。消费面 GetProcAddress(自有基址)。 */
    g_nexport = 0; g_export_base = 0;
    if (dir_rva[DIR_EXPORT] && dir_sz[DIR_EXPORT]) {
        if (dir_sz[DIR_EXPORT] < 40) {
            fail(img, "导出目录尺寸非法 (<40)"); goto bad;
        }
        long eoff = rva_to_off(&L, dir_rva[DIR_EXPORT], 40,
                               size_headers);
        if (eoff < 0) { fail(img, "导出目录越界"); goto bad; }
        uint32_t ebase = rd32(b + eoff + 16);
        uint32_t nfunc = rd32(b + eoff + 20);
        uint32_t nname = rd32(b + eoff + 24);
        uint32_t aof = rd32(b + eoff + 28);
        uint32_t aon = rd32(b + eoff + 32);
        uint32_t aono = rd32(b + eoff + 36);
        if (!nfunc || nfunc > MAX_EXPORT || nname > nfunc) {
            fail(img, "导出函数/名字数非法, 拒绝"); goto bad;
        }
        long foff = rva_to_off(&L, aof, nfunc * 4, size_headers);
        if (foff < 0) { fail(img, "导出函数表越界"); goto bad; }
        for (uint32_t i = 0; i < nfunc; i++) {
            g_export[i].rva = rd32(b + foff + i * 4);
            g_export[i].name[0] = 0;
            g_export[i].forwarder =
                g_export[i].rva >= dir_rva[DIR_EXPORT] &&
                g_export[i].rva <
                    dir_rva[DIR_EXPORT] + dir_sz[DIR_EXPORT];
        }
        if (nname) {
            long noff2 = rva_to_off(&L, aon, nname * 4,
                                    size_headers);
            long ooff = rva_to_off(&L, aono, nname * 2,
                                   size_headers);
            if (noff2 < 0 || ooff < 0) {
                fail(img, "导出名字/序号表越界"); goto bad;
            }
            for (uint32_t i = 0; i < nname; i++) {
                uint32_t nrva = rd32(b + noff2 + i * 4);
                uint32_t ord = rd16(b + ooff + i * 2);
                if (ord >= nfunc) {
                    fail(img, "导出名字序号越界, 拒绝"); goto bad;
                }
                long soff = rva_to_off(&L, nrva, 1, size_headers);
                if (soff < 0) {
                    fail(img, "导出名串越界"); goto bad;
                }
                size_t sl = 0;
                while (soff + (long)sl < (long)n && b[soff + sl] &&
                       sl < sizeof(g_export[0].name) - 1) {
                    g_export[ord].name[sl] = (char)b[soff + sl];
                    sl++;
                }
                g_export[ord].name[sl] = 0;
                if (!sl || soff + (long)sl >= (long)n) {
                    fail(img, "导出名串非法"); goto bad;
                }
            }
        }
        g_export_base = ebase;
        g_nexport = nfunc;
    }

    /* phase13 异常目录双读: 真 ARM64 8B 表优先验界,
     * 不过回退旧 12B 模型表; 皆非法响亮拒绝。无目录=无表。 */
    g_nrtf = 0; g_pdata_rva = 0; g_pdata_stride = 0;
    if (dir_rva[DIR_EXCEPTION] && dir_sz[DIR_EXCEPTION]) {
        static rtf_ent tmp_rtf[MAX_RTF];
        uint32_t nout = 0, stride = 0;
        int ok = -1;
        if (!(dir_sz[DIR_EXCEPTION] & 7u)) {
            ok = pdata_parse_true(&L, dir_rva[DIR_EXCEPTION],
                                  dir_sz[DIR_EXCEPTION],
                                  size_headers, size_image,
                                  tmp_rtf, &nout);
            if (!ok) stride = 8;
        }
        if (ok && !(dir_sz[DIR_EXCEPTION] % 12u)) {
            ok = pdata_parse_legacy(&L, dir_rva[DIR_EXCEPTION],
                                    dir_sz[DIR_EXCEPTION],
                                    size_headers, size_image,
                                    tmp_rtf, &nout);
            if (!ok) stride = 12;
        }
        if (ok) {
            fail(img, "异常目录 .pdata 真8B/旧12B 双读均非法, "
                      "拒绝");
            goto bad;
        }
        memcpy(g_rtf, tmp_rtf, nout * sizeof(g_rtf[0]));
        g_nrtf = nout;
        g_pdata_rva = dir_rva[DIR_EXCEPTION];
        g_pdata_stride = stride;
    }

    /* phase3 TLS 模板+回调真调用: 模板复制入 TLS 块 (零填充面
     * 同清零), AddressOfIndex 写索引 0, 回调数组逐个校验落可
     * 执行节后生成跳板 (x0=guest image base, x1=1
     * DLL_PROCESS_ATTACH, x2=0, blr 回调; 末 br 真入口),
     * img->entry 改指跳板。VA 形 (image_base+rva) 与已重定位
     * guest 形双收; 越界/非可执行响亮拒绝不冒充。TEB 最小面:
     * +0x58 TlsSlots, +0x60 PEB (x18/tpidr 接线未做登记)。 */
    if (dir_rva[DIR_TLS] && dir_sz[DIR_TLS] >= 40) {
        uint8_t *tls = guest_rva(&L, dir_rva[DIR_TLS], 40);
        if (!tls) { fail(img, "TLS 目录越界"); goto bad; }
        uint64_t raw_start = rd64(tls), raw_end = rd64(tls + 8);
        uint64_t addr_index = rd64(tls + 16);
        uint64_t addr_cb = rd64(tls + 24);
        uint32_t zero_fill = rd32(tls + 32);
        /* VA -> guest VA; 0=空, -1 越界 */
        #define TLS_GUEST(va) \
            ((va) >= info->image_base && \
             (va) - info->image_base < size_image \
                 ? (int64_t)(UK_PE_ARM64_BASE + \
                             ((va) - info->image_base)) : \
             (va) >= UK_PE_ARM64_BASE && \
             (va) < (uint64_t)UK_PE_ARM64_BASE + size_image \
                 ? (int64_t)(va) : -1)
        if (raw_start || raw_end) {
            int64_t gs = TLS_GUEST(raw_start), ge = TLS_GUEST(raw_end);
            if (gs < 0 || ge < gs || ge - gs > 1536 ||
                (uint64_t)(ge - gs) + zero_fill > 1536) {
                fail(img, "TLS 模板范围非法/超块上限, 拒绝");
                goto bad;
            }
            memcpy(img->data + info->tls_va, img->data + gs,
                   (size_t)(ge - gs));
        }
        if (addr_index) {
            int64_t gi = TLS_GUEST(addr_index);
            if (gi < 0) { fail(img, "TLS AddressOfIndex 越界");
                          goto bad; }
            wr32(img->data + gi, 0);
        }
        uint32_t cbs[16];
        int ncb = 0;
        if (addr_cb) {
            int64_t gcb = TLS_GUEST(addr_cb);
            if (gcb < 0) { fail(img, "TLS 回调数组越界"); goto bad; }
            for (;;) {
                if (ncb >= 16) {
                    fail(img, "TLS 回调过多 (>16), 拒绝"); goto bad;
                }
                if ((uint64_t)gcb + (uint64_t)ncb * 8 + 8 > img->size) {
                    fail(img, "TLS 回调数组越界"); goto bad;
                }
                uint64_t va = rd64(img->data + gcb + ncb * 8);
                if (!va) break;
                int64_t g = TLS_GUEST(va);
                int exec_ok = 0;
                if (g >= 0)
                    for (int i = 0; i < nsec; i++) {
                        pe_sec *s = &L.sec[i];
                        uint32_t span = s->vsize > s->raw_size
                                            ? s->vsize : s->raw_size;
                        if ((s->chars & SEC_MEM_EXECUTE) &&
                            (uint64_t)g >= UK_PE_ARM64_BASE + s->va &&
                            (uint64_t)g + 4 <=
                                (uint64_t)UK_PE_ARM64_BASE + s->va + span)
                            exec_ok = 1;
                    }
                if (!exec_ok) {
                    fail(img, "TLS 回调不在可执行节, 拒绝");
                    goto bad;
                }
                cbs[ncb++] = (uint32_t)g;
            }
        }
        #undef TLS_GUEST
        info->ntls_callback = (uint32_t)ncb;
        if (ncb) {
            uint32_t tramp = info->peb_va + 3072u;
            uint32_t *tp = (uint32_t *)(img->data + tramp);
            int t = 0;
            /* phase8: x18=TEB (Windows ARM64 平台寄存器) */
            tp[t++] = 0xd2800012u | ((info->teb_va & 0xffffu) << 5);
            tp[t++] = 0xf2a00012u |
                (((info->teb_va >> 16) & 0xffffu) << 5);
            for (int i = 0; i < ncb; i++) {
                tp[t++] = 0xd2800000u | ((UK_PE_ARM64_BASE & 0xffffu)
                                         << 5);            /* movz x0 */
                tp[t++] = 0xf2a00000u |
                    (((UK_PE_ARM64_BASE >> 16) & 0xffffu) << 5);
                tp[t++] = 0xd2800021u;                     /* mov x1,#1 */
                tp[t++] = 0xd2800002u;                     /* mov x2,#0 */
                tp[t++] = 0xd2800009u | ((cbs[i] & 0xffffu) << 5);
                tp[t++] = 0xf2a00009u | (((cbs[i] >> 16) & 0xffffu)
                                         << 5);            /* movk x9 */
                tp[t++] = 0xd63f0120u;                     /* blr x9 */
            }
            tp[t++] = 0xd2800009u | ((info->entry & 0xffffu) << 5);
            tp[t++] = 0xf2a00009u |
                (((info->entry >> 16) & 0xffffu) << 5);
            tp[t++] = 0xd61f0120u;                         /* br x9 */
            img->entry = tramp;
            if (img->exec_end < tramp + (uint32_t)t * 4u)
                img->exec_end = tramp + (uint32_t)t * 4u;
        }
    }
    /* phase8: 无 TLS 回调亦经入口跳板置 x18=TEB 再 br 真入口
     * (TPIDR_EL0 接线须 ukernel.c cf.tpidr_init 一行, 待统筹
     * 整编合并登记; Windows ARM64 TEB 面以 x18 为准)。 */
    if (!info->ntls_callback) {
        uint32_t tramp = info->peb_va + 3072u;
        uint32_t *tp = (uint32_t *)(img->data + tramp);
        int t = 0;
        tp[t++] = 0xd2800012u | ((info->teb_va & 0xffffu) << 5);
        tp[t++] = 0xf2a00012u |
            (((info->teb_va >> 16) & 0xffffu) << 5);
        tp[t++] = 0xd2800009u | ((info->entry & 0xffffu) << 5);
        tp[t++] = 0xf2a00009u |
            (((info->entry >> 16) & 0xffffu) << 5);
        tp[t++] = 0xd61f0120u;                     /* br x9 */
        img->entry = tramp;
        if (img->exec_end < tramp + (uint32_t)t * 4u)
            img->exec_end = tramp + (uint32_t)t * 4u;
    }
    /* phase17: 生成 CONTEXT 捕获跳板 A/B (导入已解析, id 已知;
     * 未导入面 id=-1 跳板仍生成但无桩到达)。scratch 在
     * cap+0x400, 跳板借 guest 栈 32B 存真 X16/X17。 */
    for (int e17 = 0; e17 < 2; e17++) {
        uint32_t tramp = g_cap_tramp17 + (uint32_t)e17 * 0x200u;
        uint32_t scratch = g_cap_tramp17 + 0x400u;
        uint32_t *tp = (uint32_t *)(img->data + tramp);
        int t = 0;
        tp[t++] = 0xf81e0ff0u;             /* str x16,[sp,#-32]! */
        tp[t++] = 0xf90007f1u;             /* str x17,[sp,#8] */
        tp[t++] = 0x910083f1u;             /* add x17,sp,#32 (原 Sp) */
        tp[t++] = 0xd2800010u | ((scratch & 0xffffu) << 5);
        tp[t++] = 0xf2a00010u | (((scratch >> 16) & 0xffffu) << 5);
        tp[t++] = 0xf9000611u;             /* str x17,[x16,#8] Sp */
        tp[t++] = 0xf94003f1u;             /* ldr x17,[sp,#0] 真 X16 */
        tp[t++] = 0xf9000000u | ((544u / 8u) << 10) |
                  (16u << 5) | 17u;        /* str x17,[x16,#544] */
        tp[t++] = 0xf94007f1u;             /* ldr x17,[sp,#8] 真 X17 */
        tp[t++] = 0xf9000a11u;             /* str x17,[x16,#16] */
        tp[t++] = 0x910083ffu;             /* add sp,sp,#32 */
        tp[t++] = 0xd53b4411u;             /* mrs x17,fpcr */
        tp[t++] = 0xb9001a11u;             /* str w17,[x16,#24] */
        tp[t++] = 0xd53b4431u;             /* mrs x17,fpsr */
        tp[t++] = 0xb9001e11u;             /* str w17,[x16,#28] */
        for (int n = 0; n < 32; n++)       /* str qn,[x16,#32+n*16] */
            tp[t++] = 0x3d800000u | ((uint32_t)(2 + n) << 10) |
                      (16u << 5) | (uint32_t)n;
        tp[t++] = 0xd2800011u | ((CAP17_MAGIC & 0xffffu) << 5);
        tp[t++] = 0xf2a00011u | (((CAP17_MAGIC >> 16) & 0xffffu) << 5);
        tp[t++] = 0xf9000211u;             /* str x17,[x16,#0] magic */
        tp[t++] = 0xf9400a11u;             /* ldr x17,[x16,#16] 恢复 */
        tp[t++] = 0xd2800010u |
                  ((uint32_t)(g_cap_id17[e17] < 0 ? 0
                              : g_cap_id17[e17]) << 5);
        tp[t++] = 0xd40009c1u;             /* svc #0x4e */
        tp[t++] = 0xd65f03c0u;             /* ret */
        if (img->exec_end < tramp + (uint32_t)t * 4u)
            img->exec_end = tramp + (uint32_t)t * 4u;
    }
    /* TEB 最小面 (无 TLS 目录亦置, 槽0 指 TLS 块) */
    wr64(img->data + info->teb_va + 0x58, info->teb_va + 1024u);
    wr64(img->data + info->teb_va + 0x60, info->peb_va);
    wr64(img->data + info->teb_va + 1024u, info->tls_va);

    /* 最小 PEB: +0x10 ImageBaseAddress (guest 形)。
     * NT 入口 phase3: 命令行/映像/工作目录/环境取入口登记
     * (缺省 ukernel-pe.exe / C:\\), 不泄宿主路径与宿主 env。 */
    wr64(img->data + info->peb_va + 0x10, UK_PE_ARM64_BASE);
    {
        const char *cmd = g_launch_cmd[0] ? g_launch_cmd
                                          : "ukernel-pe.exe";
        const char *image = g_launch_image[0] ? g_launch_image
                                              : "C:\\ukernel-pe.exe";
        char cwd_guest[280];
        if (g_cwd_rel[0]) {
            size_t o = 0;
            const char *pre = "C:\\";
            while (pre[o]) { cwd_guest[o] = pre[o]; o++; }
            for (const char *q = g_cwd_rel; *q && o + 1 < sizeof(cwd_guest); q++)
                cwd_guest[o++] = *q == '/' ? '\\' : *q;
            cwd_guest[o] = 0;
        } else {
            snprintf(cwd_guest, sizeof(cwd_guest), "C:\\");
        }
        memcpy(img->data + info->peb_va + 256, cmd, strlen(cmd) + 1);
        /* UTF-16LE 串区: cmdW+768 imageW+2304 cwdW+2560 */
        struct { const char *s; uint32_t off; } ws[3] = {
            { cmd, 768u }, { image, 2304u }, { cwd_guest, 2560u } };
        for (int k = 0; k < 3; k++) {
            uint8_t *w = img->data + info->peb_va + ws[k].off;
            for (int i = 0; ws[k].s[i]; i++) {
                w[i * 2] = (uint8_t)ws[k].s[i]; w[i * 2 + 1] = 0;
            }
        }
        /* PEB ProcessParameters (公开布局): PEB+0x20 指参数块
         * (peb+2816, 256B); +0x38 CurrentDirectory / +0x60
         * ImagePathName / +0x70 CommandLine 为 UNICODE_STRING,
         * +0x80 Environment 指宽环境块 (peb+12288 phase9 扩展区, 双 NUL 结尾,
         * 与 g_env 同源), 标准句柄伪形同 GetStdHandle。
         * TEB+0x40 ClientId 1000。PEB Ldr 见 phase9 段。 */
        env_reset();
        uint32_t params = info->peb_va + 2816u;
        uint8_t *pp = img->data + params;
        wr64(img->data + info->peb_va + 0x20, params);
        wr32(pp, 256);                 /* MaximumLength */
        wr32(pp + 4, 256);             /* Length */
        wr64(pp + 0x20, (uint64_t)-10);
        wr64(pp + 0x28, (uint64_t)-11);
        wr64(pp + 0x30, (uint64_t)-12);
        struct { uint32_t at, buf; const char *s; } us[3] = {
            { 0x38u, 2560u, cwd_guest },
            { 0x60u, 2304u, image },
            { 0x70u, 768u, cmd } };
        for (int k = 0; k < 3; k++) {
            uint32_t len = (uint32_t)strlen(us[k].s) * 2u;
            wr32(pp + us[k].at, len | ((len + 2u) << 16));
            wr64(pp + us[k].at + 8u, info->peb_va + us[k].buf);
        }
        /* 环境块宽串: g_env 逐条 NAME=VALUE, 双 NUL 结尾;
         * phase9 块落尾扩展区 (peb+12288, 容 12287 宽字符,
         * 16 项长值全装得下不跳过不截断), 超容条目跳过登记。 */
        uint8_t *ew = img->data + info->peb_va + 12288u;
        int ei = 0;
        for (int i = 0; i < g_nenv; i++) {
            char line[640];
            int ll = snprintf(line, sizeof(line), "%s=%s",
                              g_env[i].name, g_env[i].value);
            if (ll < 0 || ei + ll + 2 > 12287) continue;
            for (int j = 0; j < ll; j++, ei++) ew[ei * 2] = line[j];
            ei++;                      /* NUL 分隔 */
        }
        wr64(pp + 0x80, info->peb_va + 12288u); /* phase9 扩展区 */
        /* phase9 PEB Ldr 模块链表最小面 (公开布局): PEB+0x18
         * 指 PEB_LDR_DATA (peb+4096, Length 0x58/Initialized),
         * 自有模块单节点 LDR_DATA_TABLE_ENTRY (ldr+0x60)
         * 入 InLoad/InMemory/InInitialization 三序循环链
         * (链头 Flink/Blink 指节点对应链字段, 节点回指链
         * 头); DllBase/EntryPoint/SizeOfImage 真值,
         * FullDllName 同 image 宽串 (peb+2304), BaseDllName
         * 宽串落 ldr+0xe0。真 DLL 节点未做登记 (无真 DLL
         * 加载), 链内仅自有模块一节点不冒充系统模块表。 */
        {
            uint32_t ldr = info->peb_va + 4096u;
            uint32_t ent = ldr + 0x60u;
            uint8_t *lp = img->data + ldr;
            uint8_t *ep = img->data + ent;
            const char *bn = image;
            for (const char *q = image; *q; q++)
                if (*q == '\\' || *q == '/') bn = q + 1;
            wr64(img->data + info->peb_va + 0x18, ldr);
            wr32(lp, 0x58u);            /* Length */
            lp[4] = 1;                  /* Initialized */
            for (int k = 0; k < 3; k++) {
                uint32_t head = ldr + 0x10u + (uint32_t)k * 0x10u;
                uint32_t link = ent + (uint32_t)k * 0x10u;
                wr64(img->data + head, link);
                wr64(img->data + head + 8, link);
                wr64(img->data + link, head);
                wr64(img->data + link + 8, head);
            }
            wr64(ep + 0x30, UK_PE_ARM64_BASE);       /* DllBase */
            wr64(ep + 0x38, (uint64_t)UK_PE_ARM64_BASE +
                            info->entry_rva);        /* EntryPoint */
            wr32(ep + 0x40, size_image);             /* SizeOfImage */
            uint32_t flen = (uint32_t)strlen(image) * 2u;
            wr32(ep + 0x48, flen | ((flen + 2u) << 16));
            wr64(ep + 0x50, info->peb_va + 2304u);   /* FullDllName */
            uint8_t *bw = img->data + ldr + 0xe0u;
            uint32_t blen = (uint32_t)strlen(bn);
            if (blen > 120u) blen = 120u;
            for (uint32_t i = 0; i < blen; i++) {
                bw[i * 2] = (uint8_t)bn[i]; bw[i * 2 + 1] = 0;
            }
            wr32(ep + 0x58, blen * 2u | ((blen * 2u + 2u) << 16));
            wr64(ep + 0x60, ldr + 0xe0u);            /* BaseDllName */
            ep[0x6c] = 1;                            /* LoadCount */
        }
        wr64(img->data + info->teb_va + 0x40, 1000);
        wr64(img->data + info->teb_va + 0x48, 1000);
    }

    snprintf(info->summary, sizeof(info->summary),
             "pe-arm64 machine=0xaa64 base=0x%llx entry_rva=0x%x "
             "segs=%d dlls=%d imports=%u delay=%u stubs=%d relocs=%u "
             "tls_cb=%u exports=%u pdata=%u guest_entry=0x%x",
             (unsigned long long)info->image_base, info->entry_rva,
             info->nsec, info->ndll, info->nimport,
             info->ndelay_import, info->nstub,
             info->nreloc, info->ntls_callback, g_nexport, g_nrtf,
             img->entry);
    snprintf(img->info, sizeof(img->info), "%s", info->summary);
    return 0;
bad:
    free(img->data); img->data = NULL; img->size = 0;
    return 1;
}

/* ---- Win32 子集桩分发 (trap) ---- */
static uk_pe_arm64_ctx *g_ctx;
static int g_file_fd[64]; /* phase2 句柄表 0=空槽否则 fd+1 */
static uint64_t g_file_nt[64]; /* phase8 桥接 Native 句柄 0=无 */
int uk_pe_arm64_set_nt_rootfs(const char *rootfs) {
    snprintf(g_nt_rootfs, sizeof(g_nt_rootfs), "%s",
             rootfs ? rootfs : "");
    return uk_pe_nt_set_rootfs(rootfs);
}
/* phase3 目录查找/文件映射/视图表 (单 guest 串行) */
static struct { DIR *dir; char dirpath[512]; char pattern[128]; }
    g_find[16];
static struct { int used; int fd; uint64_t size; char name[64]; }
    g_map[16];
static struct { int used; uint64_t va; uint64_t size; int fd;
                uint64_t off; int writable; } g_view[16];
/* ---- phase5 线程面 ----
 * 同步执行口径 (登记不冒充真并发): 非挂起线程在 CreateThread
 * trap 内经嵌套 uk_arm64_run 真跑 guest 入口 (独立栈/跳板,
 * 参数 x0 真传, 返回值/ExitThread 为退出码), 跑完才返回句柄;
 * CREATE_SUSPENDED 线程 Resume 计数归零时同法真跑。故
 * WaitForSingleObject 对已跑完线程恒 WAIT_OBJECT_0, 对挂起
 * 线程 timeout=0 回 WAIT_TIMEOUT, INFINITE 等待挂起线程在
 * 同步模型下无他线程可 Resume, 响亮 WAIT_FAILED 不假死。
 * 真并发 (宿主 pthread + 解释器多实例)、TEB x18/tpidr 每线程
 * 面、TLS 每线程副本、同步原语 (mutex/event) 未做登记。
 * 线程内 ExitProcess/未知 Win32/ guest 故障传播为进程退出。 */
#define THREAD_HANDLE_BASE 0x74000000ull
#define THREAD_RET_SENTINEL 0xffffff01ull
static struct {
    int used, done, closed;
    uint32_t tid, exit_code;
    int suspend_count;
    int running27, entry_depth27; /* phase27 运行中祖先面 */
    /* phase31 时间账本: FILETIME 创建/退出 (100ns, 1601 纪元),
     * 内核/用户 CPU 累计 (宿主 rusage 差分, 同步模型登记);
     * run_*0 为本次 thread_run 起点 rusage 快照 */
    uint64_t create_ft31, exit_ft31, kern31, user31;
    uint64_t run_kern0_31, run_user0_31;
    uint64_t proc, param, stack_base, stack_size;
} g_thread[17]; /* phase28 [16]=主线程专用槽 */
static int g_thread_h[32];       /* phase7 线程句柄表 0=空否则槽+1 */
static int g_thread_ref[17];     /* phase7 线程对象句柄引用计数 */
static int g_thread_depth;       /* >0 在线程入口嵌套运行内 */
static uint32_t g_cur_tid;       /* 当前线程 tid (主线程 1000) */
static uint32_t g_next_tid = 1001;
static int g_proc_exit;          /* 线程内 ExitProcess 传播 */
static uint64_t g_proc_create_ft31; /* phase31 进程创建时间 */
/* phase32 进程 I/O 计数账本 (IO_COUNTERS 六字段序: 读/写/
 * 其它操作数, 读/写/其它传输字节)。只计 PE Win32 文件面
 * 成功操作 (ReadFile/WriteFile 含 Console 形, CreateFile/
 * 文件 CloseHandle/DeleteFile 计其它), 宿主自身 I/O 与
 * 映射/目录面不入账登记, 非 Windows 全进程 I/O 记账。 */
static uint64_t g_io32[6];
static uint32_t g_proc_exit_code;

/* ---- phase6 同步原语面 ----
 * 同步模型口径 (登记不冒充真并发): 无真等待队列。Wait 对已
 * 信号对象真消费 (自动复位事件清信号/mutex 递归获取/
 * semaphore 递减/线程已结束); 未信号时有限超时回
 * WAIT_TIMEOUT 不真等待 (无他线程可信号), INFINITE 未信号
 * 响亮 WAIT_FAILED+err87 不假死。mutex 属主线程已结束未释放
 * 回 WAIT_ABANDONED 并转属主。临界区字段落 guest 内存
 * (RTL_CRITICAL_SECTION 公开布局 40B), Enter 他属主响亮停机
 * 126 不假死。命名对象同命名空间跨类冲突 err6, 同名重开
 * err183 引用计数; 名字上限 63 字符, Global\ 前缀不拆会话
 * 命名空间登记。安全描述符/继承面未做登记。 */
#define SYNC_HANDLE_BASE 0x75000000ull
enum { SYNC_EVENT = 1, SYNC_MUTEX = 2, SYNC_SEM = 3 };
static struct {
    int used, kind, ref;
    int manual, signaled;        /* event */
    uint32_t owner_tid;          /* mutex, 0=无属主 */
    int rec;                     /* mutex 递归计数 */
    int count, max;              /* semaphore */
    char name[64];
} g_sync[32];
static int g_sync_h[64];         /* phase7 同步句柄表 0=空否则槽+1 */

static int g_nveh;               /* phase9 VEH 注册数 (表见回调段) */
static uint64_t g_uef;           /* phase10 未处理异常过滤器, 0=无 */
/* phase19 collided unwind 面 (公开异常标志语义 clean-room):
 * termination handler/finally 内 RaiseException 的新记录带
 * EXCEPTION_COLLIDED_UNWIND (0x40); VEH 继续执行则 finally
 * 续跑, 本地未处理则不先跑 UEF, 挂 pending 并停 finally
 * 嵌套运行 (抛后代码不跑), 由外层分发续搜剩余 scope /
 * UnwindEx 放弃展开后传播 UEF/未处理。同步模型登记。 */
static int g_term_depth19;       /* >0 在 termination/finally 内 */
/* phase20 分发深度面: filter/except jump/VEH/UEF/非 scope
 * handler 本体内再抛新异常, 未处理时同 pending 换新记录
 * 续搜剩余 scope (UEF 内抛按新 code 终止, UEF 不重跑);
 * COLLIDED_UNWIND 标志仍只属 termination/finally。 */
static struct {
    int active;
    uint32_t code;
    uint64_t rec, ptrs;
} g_collided19;
static int g_disp_depth20;       /* >0 在分发 handler 内 */
/* phase21 回调深度面: APC/定时器 due0/工作项回调内
 * RaiseException 未处理时同 pending 挂起停回调嵌套运行,
 * 不吞异常回 API 成功; 最外回调边界跑 UEF 一次 (继续则
 * 回调中止、API 回 0+last_error=异常码登记模型面, 执行/
 * 无 UEF 按 code 终止), 嵌套回调逐层传播。同步模型登记
 * 不冒充真线程池/APC 线程。 */
static int g_cb_depth21;         /* >0 在回调内 */
/* phase22 线程入口深度面: 线程入口 (含 Resume/嵌套线程)
 * RaiseException 未处理且 UEF 执行/无 UEF/UEF 内抛时, 终止
 * 只停线程嵌套运行不够, 须经 g_proc_exit 传播进程终止,
 * 不吞异常回 CreateThread/ResumeThread 成功主线继续;
 * UEF 继续/VEH 继续则线程续跑不变。回调/分发/termination
 * 内建线程抛 pending 时 CreateThread/ResumeThread 以 0x7e
 * 哨兵停外层嵌套运行, pending 保留待最外边界处置。
 * 同步模型登记不冒充真并发。 */
static int g_entry_depth22;      /* >0 在线程入口内 */
static uint32_t g_entry_unhandled22; /* 线程未处理异常码 */
/* phase24 ExitThread 传播面: 所属线程上回调 (APC/VEH/filter/
 * jump/finally/handler/UEF/termination) 内 ExitThread 只 halt
 * 回调嵌套运行会被吞回线程续跑/未处理终止进程, 须挂 pending
 * 逐层 halt 至所属 thread_run 消费 (退出码全宽入表, 嵌套只
 * 终内层, 主线程同面终进程); 工作项/定时器池回调内
 * ExitThread 只终池线程, 池边界消费 pending 排队方续跑
 * (同步模型登记, 不冒充真线程池)。ExitProcess 回调内经
 * g_proc_exit 传播不变。 */
static struct {
    int active;
    uint32_t code;
    int entry_depth;
    int pool_target25; /* phase25 池回调真句柄终止排队线程 */
} g_exit_thread24;
/* phase25 TerminateThread 自终止面: 伪句柄 -2 (GetCurrentThread)
 * 与真句柄自终止同 ExitThread pending 传播 (线程入口/APC/VEH/
 * filter/finally/UEF 回调终本线程全宽码, 主线程终进程); 工作项/
 * 定时器池回调伪句柄只终池线程池边界消费, 真句柄终止排队线程
 * 置 pool_target25 不在池边界消费, 传播至排队 thread_run 消费
 * 外层续。挂起他线程终止不变; 终止祖先运行中线程 (同步嵌套
 * 无续跑点) 未建模登记。GetExitCodeThread/Wait 伪句柄回
 * STILL_ACTIVE/timeout。同步模型不冒充真并发/真线程池。 */
static int g_pool_depth25; /* >0 在工作项/定时器池回调内 */
/* phase27 Suspend/Resume 伪句柄 + 祖先终止面: 伪句柄 -2 与
 * 运行中自/祖先真句柄同 suspend_count 账本 (prev 真回,
 * Resume 归零不重跑运行中入口; 自挂起同步模型不真停车,
 * 无他线程可恢复, 账本口径登记不冒充真并发)。嵌套线程/
 * 池回调以真句柄终止运行中祖先挂 pending: 终止方续跑完,
 * 嵌套边界 (CreateThread/ResumeThread/工作项/定时器 due0)
 * 回祖先上下文时转 ExitThread pending halt 祖先运行,
 * 祖先后续不跑, 退出码全宽入表, 外层续; 祖先入口自行
 * 返回时 thread_run 完成面同覆退出码。主线程真句柄无
 * 来源 (DuplicateHandle 伪句柄未做) 祖先主线程面不可达
 * 登记。同步模型不冒充真并发/真线程池。 */
static int g_main_suspend27;     /* 主线程挂起计数账本 */
static struct {
    int active, slot, depth;
    uint32_t tid, code;
} g_ancestor27;
/* phase28 DuplicateHandle 伪句柄面: -2 复制得真线程句柄
 * (主线程专用槽 16, running27=1/entry_depth27=0, 与伪句柄
 * 同挂起账本; 线程内复制同对象独立句柄值), 嵌套线程/池
 * 回调经主真句柄终止主线程走 phase27 ancestor pending
 * (depth0 边界转进程退出, 闭 phase27 主线程不可达登记)。
 * -1 复制得真进程句柄 (独立表, 真进程句柄可作源/目标
 * 进程再复制, Wait 未信号 timeout, 线程面拒绝);
 * DUPLICATE_CLOSE_SOURCE 伪源不关登记, 真源真关不变。
 * 同步模型不冒充真并发。 */
#define MAIN_SLOT28 16
#define PROC_HANDLE_BASE28 0x78000000ull
static int g_proc_h28[16];       /* 真进程句柄表 1=占用 */
static int proc_handle_ok28(uint64_t h) {
    if (h < PROC_HANDLE_BASE28 ||
        h >= PROC_HANDLE_BASE28 + 16ull * 4 || (h & 3))
        return 0;
    return g_proc_h28[(h - PROC_HANDLE_BASE28) / 4];
}
static uint64_t proc_handle_new28(void) {
    for (int i = 0; i < 16; i++) {
        if (g_proc_h28[i]) continue;
        g_proc_h28[i] = 1;
        return PROC_HANDLE_BASE28 + (uint64_t)i * 4;
    }
    return 0;
}
/* phase31 时间面助手: FILETIME 现时刻 (REALTIME 换算
 * 1601 纪元 100ns) 与宿主进程 rusage 内核/用户 CPU
 * (100ns)。同步模型口径登记: 线程 CPU 为 thread_run
 * 期间宿主 rusage 差分 (嵌套线程 CPU 同时计入外层,
 * 非 Windows 调度器逐线程记账), 主线程/进程为进程
 * rusage 总量; 未退出线程退出时间为 0 (公开 ABI 未定义
 * 面自有口径), 不伪造。 */
static uint64_t filetime_now31(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ((uint64_t)ts.tv_sec + 11644473600ull) * 10000000ull +
           (uint64_t)ts.tv_nsec / 100;
}
static void rusage_self31(uint64_t *kern, uint64_t *user) {
    struct rusage ru;
    *kern = *user = 0;
    if (getrusage(RUSAGE_SELF, &ru)) return;
    *user = (uint64_t)ru.ru_utime.tv_sec * 10000000ull +
            (uint64_t)ru.ru_utime.tv_usec * 10;
    *kern = (uint64_t)ru.ru_stime.tv_sec * 10000000ull +
            (uint64_t)ru.ru_stime.tv_usec * 10;
}
/* phase32 系统时间账本: 宿主 /proc/stat cpu 总行 tick 换算
 * 100ns (USER_HZ 经 sysconf, 缺省 100)。Windows 语义内核
 * 时间含空闲: kernel=system+idle+iowait+irq+softirq,
 * user=user+nice, idle=idle; steal/guest 不入账登记。
 * /proc 不可读时退化为进程 rusage (idle=0) 登记不伪造
 * 空闲。静态钳制保跨查询/跨 guest 单调不减。 */
static uint64_t g_sys_last32[3]; /* idle/kernel/user */
static void system_times32(uint64_t *idle, uint64_t *kern,
                           uint64_t *user) {
    uint64_t v[3] = {0, 0, 0};
    FILE *f = fopen("/proc/stat", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            unsigned long long t[10];
            if (strncmp(line, "cpu ", 4)) continue;
            if (sscanf(line + 4, "%llu %llu %llu %llu %llu %llu "
                       "%llu %llu %llu %llu",
                       &t[0], &t[1], &t[2], &t[3], &t[4],
                       &t[5], &t[6], &t[7], &t[8], &t[9]) >= 7) {
                long hz = sysconf(_SC_CLK_TCK);
                if (hz <= 0) hz = 100;
                uint64_t idle_t = t[3];
                uint64_t kern_t = t[2] + t[3] + t[4] + t[5] + t[6];
                uint64_t user_t = t[0] + t[1];
                v[0] = idle_t * 10000000ull / (uint64_t)hz;
                v[1] = kern_t * 10000000ull / (uint64_t)hz;
                v[2] = user_t * 10000000ull / (uint64_t)hz;
            }
            break;
        }
        fclose(f);
    }
    if (!v[1] && !v[2])
        rusage_self31(&v[1], &v[2]); /* idle 保持 0 登记 */
    for (int i = 0; i < 3; i++) {
        if (v[i] < g_sys_last32[i]) v[i] = g_sys_last32[i];
        g_sys_last32[i] = v[i];
    }
    *idle = v[0]; *kern = v[1]; *user = v[2];
}
/* phase33 进程内存/系统性能账本: 源宿主 /proc (self/status
 * VmRSS/VmHWM/VmData/RssAnon, meminfo 提交/物理/缓存/内核
 * 池, file-nr 句柄, /proc 数字项进程数, loadavg 线程总数),
 * 非 Windows 内存管理器记账。配额分页/非分页池无模型恒 0
 * 登记不伪造; PagefileUsage 以 VmData 私有提交近似、
 * PrivateUsage 以 RssAnon 近似, 峰值静态钳制单调。/proc
 * 不可读时退化 rusage ru_maxrss/sysconf 物理页登记。 */
static uint64_t g_peak_pagefile33; /* arm 复位 */
static uint64_t g_commit_peak33;   /* 跨 guest 单调不复位 */
static int proc_kb33(const char *path, const char *key,
                     uint64_t *kb) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[256];
    size_t klen = strlen(key);
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, klen) || line[klen] != ':')
            continue;
        unsigned long long v;
        if (sscanf(line + klen + 1, "%llu", &v) == 1) {
            *kb = (uint64_t)v;
            found = 1;
        }
        break;
    }
    fclose(f);
    return found;
}
static void process_memory33(uint64_t out[10]) {
    /* out: 页错误/峰值WS/WS/配额峰分页/配额分页/配额峰非
     * 分页/配额非分页/Pagefile/峰值Pagefile/Private */
    memset(out, 0, 10 * sizeof(uint64_t));
    struct rusage ru;
    if (!getrusage(RUSAGE_SELF, &ru))
        out[0] = (uint64_t)ru.ru_minflt + (uint64_t)ru.ru_majflt;
    uint64_t rss = 0, hwm = 0, data = 0, anon = 0;
    proc_kb33("/proc/self/status", "VmRSS", &rss);
    proc_kb33("/proc/self/status", "VmHWM", &hwm);
    proc_kb33("/proc/self/status", "VmData", &data);
    proc_kb33("/proc/self/status", "RssAnon", &anon);
    if (!rss && !getrusage(RUSAGE_SELF, &ru) && ru.ru_maxrss > 0)
        rss = hwm = (uint64_t)ru.ru_maxrss; /* kB, 退化登记 */
    if (hwm < rss) hwm = rss;
    out[1] = hwm * 1024;
    out[2] = rss * 1024;
    out[7] = (data ? data : rss) * 1024;
    if (out[7] > g_peak_pagefile33)
        g_peak_pagefile33 = out[7];
    out[8] = g_peak_pagefile33;
    out[9] = (anon ? anon : rss) * 1024;
}
static void performance33(uint64_t out[10], uint32_t cnt[3]) {
    /* out 页数: 提交总量/上限/峰值/物理总量/可用/系统缓存/
     * 内核总量/内核分页/内核非分页/页大小(字节) */
    memset(out, 0, 10 * sizeof(uint64_t));
    memset(cnt, 0, 3 * sizeof(uint32_t));
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    out[9] = (uint64_t)ps;
    uint64_t kb;
    struct { const char *key; int idx; } map33[] = {
        {"Committed_AS", 0}, {"CommitLimit", 1},
        {"MemTotal", 3}, {"MemAvailable", 4},
        {"Cached", 5}, {"SReclaimable", 7},
        {"SUnreclaim", 8},
    };
    for (size_t i = 0; i < sizeof(map33) / sizeof(map33[0]); i++)
        if (proc_kb33("/proc/meminfo", map33[i].key, &kb))
            out[map33[i].idx] = kb * 1024 / (uint64_t)ps;
    uint64_t buffers = 0;
    if (proc_kb33("/proc/meminfo", "Buffers", &kb))
        buffers = kb * 1024 / (uint64_t)ps;
    out[5] += buffers; /* 系统缓存 = Cached + Buffers */
    out[6] = out[7] + out[8]; /* 内核总量同源求和 */
    if (!out[3]) { /* /proc 不可读退化 sysconf 登记 */
        long tp = sysconf(_SC_PHYS_PAGES);
        long ap = sysconf(_SC_AVPHYS_PAGES);
        if (tp > 0) out[3] = (uint64_t)tp;
        if (ap > 0) out[4] = (uint64_t)ap;
    }
    if (out[0] > g_commit_peak33) g_commit_peak33 = out[0];
    out[2] = g_commit_peak33;
    FILE *f = fopen("/proc/sys/fs/file-nr", "r");
    if (f) {
        unsigned long long alloc;
        if (fscanf(f, "%llu", &alloc) == 1)
            cnt[0] = (uint32_t)alloc;
        fclose(f);
    }
    DIR *d = opendir("/proc");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            const char *p = e->d_name;
            if (!*p) continue;
            int numeric = 1;
            for (; *p; p++)
                if (*p < '0' || *p > '9') numeric = 0;
            if (numeric) cnt[1]++;
        }
        closedir(d);
    }
    f = fopen("/proc/loadavg", "r");
    if (f) {
        char buf[128];
        if (fgets(buf, sizeof(buf), f)) {
            char *slash = strchr(buf, '/');
            if (slash)
                cnt[2] = (uint32_t)strtoul(slash + 1, NULL, 10);
        }
        fclose(f);
    }
    if (cnt[2] < cnt[1]) cnt[2] = cnt[1];
}
/* phase34 全局内存状态账本: 物理/可用/提交上限/已提交源
 * 宿主 /proc/meminfo (MemTotal/MemAvailable, 缺 MemAvailable
 * 退 MemFree; CommitLimit 近似页面文件总量、差额近似可用
 * 页面文件), 非 Windows 内存管理器记账; /proc 不可读退化
 * sysconf 物理页登记。虚拟总量/可用为 guest 模型 VA 账本
 * (memsz 总量, bump 游标至栈顶预留 cap 为可用), 不冒充
 * Windows 128TB 用户 VA; 扩展虚拟保留恒 0。已装物理内存
 * KB 与 MemTotal 同源 (宿主账本, 非 DIMM 实测登记)。 */
static void global_memory34(uk_pe_arm64_ctx *c, uint64_t out[7],
                            uint32_t *load, uint64_t *inst_kb) {
    /* out: 总物理/可用物理/总页面文件/可用页面文件/
     * 总虚拟/可用虚拟/可用扩展虚拟 (字节) */
    memset(out, 0, 7 * sizeof(uint64_t));
    uint64_t total_kb = 0, avail_kb = 0, limit_kb = 0,
             committed_kb = 0;
    proc_kb33("/proc/meminfo", "MemTotal", &total_kb);
    if (!proc_kb33("/proc/meminfo", "MemAvailable", &avail_kb))
        proc_kb33("/proc/meminfo", "MemFree", &avail_kb);
    proc_kb33("/proc/meminfo", "CommitLimit", &limit_kb);
    proc_kb33("/proc/meminfo", "Committed_AS", &committed_kb);
    if (!total_kb) { /* /proc 不可读退化 sysconf 登记 */
        long ps = sysconf(_SC_PAGESIZE);
        long tp = sysconf(_SC_PHYS_PAGES);
        long ap = sysconf(_SC_AVPHYS_PAGES);
        if (ps <= 0) ps = 4096;
        if (tp > 0) total_kb = (uint64_t)tp * (uint64_t)ps / 1024;
        if (ap > 0) avail_kb = (uint64_t)ap * (uint64_t)ps / 1024;
    }
    if (avail_kb > total_kb) avail_kb = total_kb;
    out[0] = total_kb * 1024;
    out[1] = avail_kb * 1024;
    out[2] = (limit_kb ? limit_kb : total_kb) * 1024;
    out[3] = limit_kb
                 ? (limit_kb > committed_kb
                        ? (limit_kb - committed_kb) * 1024 : 0)
                 : out[1];
    if (out[3] > out[2]) out[3] = out[2];
    out[4] = c->memsz;
    uint64_t cap34 = c->memsz > 65536 ? c->memsz - 65536
                                      : c->memsz;
    uint64_t cur34 = c->heap_cur ? c->heap_cur : c->heap_base;
    out[5] = cur34 < cap34 ? cap34 - cur34 : 0;
    out[6] = 0; /* 保留面登记不伪造 */
    *load = total_kb
                ? (uint32_t)(100 - avail_kb * 100 / total_kb) : 0;
    if (*load > 100) *load = 100;
    *inst_kb = total_kb;
}
/* phase35 系统信息账本 (SYSTEM_INFO 48B 公开布局):
 * wProcessorArchitecture=12 (ARM64 公开值), wReserved=0;
 * dwPageSize 源宿主 sysconf (与 phase33 性能面同源);
 * lpMinimum/MaximumApplicationAddress 为 guest 模型 VA
 * 区间 [0x10000, memsz-1] (与 phase34 虚拟面同源, 不
 * 冒充 Windows 128TB 用户 VA); dwActiveProcessorMask/
 * dwNumberOfProcessors 源宿主在线处理器数 (钳制 1..64,
 * 掩码低 n 位, 宿主账本非 guest 独占登记);
 * dwProcessorType/wProcessorLevel/wProcessorRevision
 * 无 MIDR 模型恒 0 登记不伪造; dwAllocationGranularity
 * 65536 为模型 VA 粒度账本 (bump 实际 16 对齐更细,
 * 按 64K 取整的 guest 请求仍满足, 登记)。原生与系统
 * 两形同源 (无 WOW64 翻译层)。 */
static void system_info35(uk_pe_arm64_ctx *c, uint32_t out[6],
                          uint64_t ptr[3]) {
    /* out: 页大小/处理器数/处理器类型/分配粒度/
     * 级别|修订<<16/架构|保留<<16; ptr: 最小/最大 VA/掩码 */
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 1;
    if (ncpu > 64) ncpu = 64;
    out[0] = (uint32_t)ps;
    out[1] = (uint32_t)ncpu;
    out[2] = 0;                  /* 处理器类型登记不伪造 */
    out[3] = 65536;
    out[4] = 0;                  /* 级别/修订登记不伪造 */
    out[5] = 12;                 /* ARM64, 保留高半 0 */
    ptr[0] = 0x10000;
    ptr[1] = c->memsz > 0x10000 ? c->memsz - 1 : 0x10000;
    ptr[2] = ncpu >= 64 ? ~0ull : ((1ull << ncpu) - 1);
}
/* phase36 版本账本 (公开 OSVERSIONINFOEX 布局, clean-room):
 * 模型版本 10.0.19041 / 平台 NT(2) / 产品类型工作站(1) /
 * 套件 SINGLEUSERTS(0x100) / 服务包 0.0 / CSD 空串。
 * 账本口径登记: 非宿主真 Windows 版本探测, 与 phase35
 * 系统信息面同为 guest 模型账本, 不冒充真机系统版本。
 * A 形 EX=156B/非EX=148B, W 形 EX=284B/非EX=276B。 */
#define VER36_MAJOR 10u
#define VER36_MINOR 0u
#define VER36_BUILD 19041u
#define VER36_PLATFORM 2u
#define VER36_SUITE 0x100u
#define VER36_PRODUCT 1u
static int ver36_cmp(uint32_t have, uint32_t want, uint32_t cond) {
    switch (cond) {
    case 1: return have == want;          /* VER_EQUAL */
    case 2: return have > want;           /* VER_GREATER */
    case 3: return have >= want;          /* VER_GREATER_EQUAL */
    case 4: return have < want;           /* VER_LESS */
    case 5: return have <= want;          /* VER_LESS_EQUAL */
    case 6: return (have & want) == want; /* VER_AND */
    case 7: return (have & want) != 0;    /* VER_OR */
    default: return -1;
    }
}
/* phase37 特性位账本 (公开 PF_* 编号, clean-room):
 * guest ARM64 基线宣告面 NEON(19)/FASTFAIL(23)/
 * ARM_DIVIDE(24)/ARM_64BIT_LOADSTORE_ATOMIC(25)/
 * ARM_FMAC(27)/ARM_V8(29) 恒真; 其余恒假, 含
 * crypto(30)/crc32(31)/v8.1 原子(34) 等未宣告面与
 * 未知 id。账本口径登记: 无 MIDR 模型不伪造宿主
 * 处理器特性探测, 与 phase35 处理器类型/级别恒零
 * 同源, 少报不冒充全特性。产品类型账本
 * PRODUCT_PROFESSIONAL(0x30) 与 phase36 工作站(1)
 * 同源。 */
static int pf37_present(uint64_t feat) {
    switch (feat) {
    case 19: case 23: case 24:
    case 25: case 27: case 29:
        return 1;
    default:
        return 0;
    }
}
static int main_slot28(void) {
    if (!g_thread[MAIN_SLOT28].used) {
        memset(&g_thread[MAIN_SLOT28], 0,
               sizeof(g_thread[MAIN_SLOT28]));
        g_thread[MAIN_SLOT28].used = 1;
        g_thread[MAIN_SLOT28].tid = 1000;
        g_thread[MAIN_SLOT28].running27 = 1;
        g_thread[MAIN_SLOT28].suspend_count = g_main_suspend27;
        if (!g_proc_create_ft31)
            g_proc_create_ft31 = filetime_now31();
        g_thread[MAIN_SLOT28].create_ft31 = g_proc_create_ft31;
    }
    g_thread[MAIN_SLOT28].closed = 0;
    return MAIN_SLOT28;
}
static int *cur_suspend27(void) {
    if (!g_cur_tid || g_cur_tid == 1000)
        return g_thread[MAIN_SLOT28].used
                   ? &g_thread[MAIN_SLOT28].suspend_count
                   : &g_main_suspend27; /* phase28 同账本 */
    for (int i = 0; i < 16; i++)
        if (g_thread[i].used && g_thread[i].running27 &&
            g_thread[i].tid == g_cur_tid)
            return &g_thread[i].suspend_count;
    return NULL;
}
static int ancestor_fire27(int *halt, int *exitcode) {
    if (!g_ancestor27.active ||
        g_ancestor27.tid != g_cur_tid ||
        g_ancestor27.depth != g_entry_depth22)
        return 0;
    uint32_t code = g_ancestor27.code;
    int depth = g_ancestor27.depth;
    g_ancestor27.active = 0;
    if (depth > 0) {
        g_exit_thread24.active = 1;
        g_exit_thread24.code = code;
        g_exit_thread24.entry_depth = depth;
        /* 池回调内触发时不池边界消费, 传播至排队方 */
        g_exit_thread24.pool_target25 = g_pool_depth25 > 0;
    } else {
        g_proc_exit = 1;
        g_proc_exit_code = code & 0xff;
    }
    *halt = 1; *exitcode = (int)(code & 0xff);
    return 1;
}
static uint64_t g_sentinel_ret24; /* phase24 线程返回全宽 */
/* phase23 停机传播面: 线程入口/回调嵌套运行内响亮停机
 * (畸形 SEH scope/临界区/SRW/CV 非法面/非 Win32 svc/
 * 已登记未分发函数) 只 halt 嵌套运行会被吞回
 * CreateThread/ResumeThread/QueueUserWorkItem 成功主线,
 * 须同未知函数/ExitProcess 面经 g_proc_exit 传播进程
 * 终止 126; 主线程同面 halt 126 不变。同步模型登记。 */
static void halt126_23(int *halt, int *exitcode) {
    if (g_thread_depth > 0) {
        g_proc_exit = 1; g_proc_exit_code = 126;
    }
    *halt = 1; *exitcode = 126;
}
/* phase24: pending ExitThread/进程退出 halt 码单源 */
static int exit_code24(void) {
    return g_exit_thread24.active
               ? (int)(g_exit_thread24.code & 0xff)
               : (int)(g_proc_exit_code & 0xff);
}
/* phase10 定时器队列同步模型表: due=0 当场真跑一次, due>0
 * 只登记不跑, period 不重复 (无真线程池登记不冒充)。 */
#define TIMER_HANDLE_BASE 0x77000000ull
#define TIMER_QUEUE_PSEUDO 0x77800000ull
static struct { int used; uint64_t proc, param; } g_timer[16];
/* phase11 APC 队列表: 按目标 tid 入队 FIFO (seq 定序), 目标
 * 线程 alertable 等待 (SleepEx/WaitForSingleObjectEx) 时在
 * trap 内同步真跑回调回 WAIT_IO_COMPLETION; 非 alertable
 * 不碰。无真 APC 线程/真并发登记不冒充。 */
#define MAX_APC 32
static struct {
    int used; uint32_t tid; uint64_t proc, param, seq;
} g_apc[MAX_APC];
static uint64_t g_apc_seq;

void uk_pe_arm64_arm(uk_pe_arm64_ctx *ctx) {
    g_ctx = ctx;
    for (int i = 0; i < 64; i++) {
        if (g_file_fd[i]) { close(g_file_fd[i] - 1);
                                g_file_fd[i] = 0; }
        if (g_file_nt[i]) { uk_pe_nt_close(g_file_nt[i]);
                                g_file_nt[i] = 0; }
    }
    for (int i = 0; i < 16; i++) {
        if (g_find[i].dir) { closedir(g_find[i].dir);
                             g_find[i].dir = NULL; }
        if (g_map[i].used && g_map[i].fd >= 0) close(g_map[i].fd);
        g_map[i].used = 0; g_map[i].fd = -1; g_map[i].name[0] = 0;
        if (g_view[i].used && g_view[i].fd >= 0) close(g_view[i].fd);
        g_view[i].used = 0; g_view[i].fd = -1;
    }
    /* phase5 线程表复位 (栈经 bump 面不回收登记) */
    memset(g_thread, 0, sizeof(g_thread));
    memset(g_sync, 0, sizeof(g_sync));   /* phase6 同步表复位 */
    memset(g_sync_h, 0, sizeof(g_sync_h)); /* phase7 句柄表复位 */
    memset(g_thread_h, 0, sizeof(g_thread_h));
    memset(g_thread_ref, 0, sizeof(g_thread_ref));
    g_thread_depth = 0; g_cur_tid = 1000; g_next_tid = 1001;
    g_proc_exit = 0; g_proc_exit_code = 0;
    g_proc_create_ft31 = filetime_now31(); /* phase31 */
    memset(g_io32, 0, sizeof(g_io32));   /* phase32 I/O 账本复位 */
    g_peak_pagefile33 = 0;               /* phase33 峰值复位 */
    g_nveh = 0;                  /* phase9 VEH 注册表复位 */
    g_uef = 0;                   /* phase10 UEF 复位 */
    g_term_depth19 = 0;          /* phase19 collided 面复位 */
    g_disp_depth20 = 0;          /* phase20 分发深度复位 */
    g_cb_depth21 = 0;            /* phase21 回调深度复位 */
    g_entry_depth22 = 0;         /* phase22 线程入口深度复位 */
    g_entry_unhandled22 = 0;     /* phase22 线程未处理码复位 */
    memset(&g_exit_thread24, 0, sizeof(g_exit_thread24)); /* ph24 */
    g_sentinel_ret24 = 0;        /* phase24 返回全宽复位 */
    g_pool_depth25 = 0;          /* phase25 池深度复位 */
    g_main_suspend27 = 0;        /* phase27 挂起账本复位 */
    memset(&g_ancestor27, 0, sizeof(g_ancestor27)); /* ph27 */
    memset(g_proc_h28, 0, sizeof(g_proc_h28)); /* phase28 */
    memset(&g_collided19, 0, sizeof(g_collided19));
    memset(g_timer, 0, sizeof(g_timer)); /* phase10 定时器表复位 */
    memset(g_apc, 0, sizeof(g_apc)); g_apc_seq = 0; /* phase11 */
}

#define WIN_ERROR_INVALID_HANDLE 6u
#define WIN_ERROR_NOT_ENOUGH_MEMORY 8u
#define WIN_ERROR_MOD_NOT_FOUND 126u
#define WIN_ERROR_PROC_NOT_FOUND 127u
#define STD_INPUT_HANDLE  ((uint64_t)-10)
#define STD_OUTPUT_HANDLE ((uint64_t)-11)
#define STD_ERROR_HANDLE  ((uint64_t)-12)

static int guest_ok(uk_pe_arm64_ctx *c, uint64_t ga, uint64_t len) {
    return ga < c->memsz && len <= c->memsz - ga;
}
static int guest_str(uk_pe_arm64_ctx *c, uint64_t ga, char *out,
                     size_t cap, int wide) {
    size_t i = 0;
    if (!ga) return -1;
    while (i + 1 < cap) {
        uint64_t a = ga + (wide ? i * 2 : i);
        if (a >= c->memsz) return -1;
        uint8_t ch = c->mem[a];
        if (!ch) break;
        out[i++] = (char)ch;
    }
    out[i] = 0;
    return (int)i;
}
static const char *base_name(const char *p) {
    const char *s = p;
    for (const char *q = p; *q; q++)
        if (*q == '\\' || *q == '/') s = q + 1;
    return s;
}
static int dll_known(uk_pe_arm64_ctx *c, const char *name) {
    const char *bn = base_name(name);
    if (!strcasecmp(bn, "kernel32.dll") ||
        !strcasecmp(bn, "kernel32") ||
        !strcasecmp(bn, "ntdll.dll") || !strcasecmp(bn, "ntdll"))
        return 1;
    if (c->info)
        for (int i = 0; i < c->info->ndll; i++)
            if (!strcasecmp(bn, c->info->dll[i])) return 1;
    return 0;
}
#define PSEUDO_KERNEL32 0x70000000ull

static uint64_t bump_alloc(uk_pe_arm64_ctx *c, uint64_t size) {
    if (!size) size = 16;
    size = (size + 15) & ~15ull;
    if (!c->heap_cur) c->heap_cur = c->heap_base;
    uint64_t at = c->heap_cur;
    /* 栈顶预留 64KiB (sp_init=memsz-256 口径) */
    uint64_t cap = c->memsz > 65536 ? c->memsz - 65536 : c->memsz;
    if (at >= cap || size > cap - at) return 0;
    c->heap_cur = (uint32_t)(at + size);
    memset(c->mem + at, 0, (size_t)size);
    return at;
}

/* ---- phase2 文件面: 句柄表 + Windows 路径翻译 ----
 * 句柄形 0x71000000+槽*4, 与 std 伪句柄/模块伪句柄不撞。
 * 路径: 剥 \\?\ 前缀与盘符 X:, 反斜杠转 /, 前导 / 剥除,
 * 相对宿主 cwd; .. 分量响亮拒绝 (ERROR_ACCESS_DENIED) 不逃逸。 */
#define FILE_HANDLE_BASE 0x71000000ull
static int handle_fd(uk_pe_arm64_ctx *c, uint64_t h) {
    if (h < FILE_HANDLE_BASE ||
        h >= FILE_HANDLE_BASE + 64ull * 4 || (h & 3))
        return -1;
    int slot = (int)((h - FILE_HANDLE_BASE) / 4);
    return g_file_fd[slot] ? g_file_fd[slot] - 1 : -1;
}
static uint32_t win_errno(int e) {
    switch (e) {
    case ENOENT: return 2;    /* ERROR_FILE_NOT_FOUND */
    case EACCES: case EPERM: return 5;
    case EEXIST: return 80;   /* ERROR_FILE_EXISTS */
    case EISDIR: return 5;
    case ENOTDIR: return 267; /* ERROR_DIRECTORY */
    default: return e > 0 ? (uint32_t)e : 5;
    }
}
static int win_path(uk_pe_arm64_ctx *c, uint64_t ga, int wide,
                    char *out, size_t cap) {
    char raw[512];
    if (guest_str(c, ga, raw, sizeof(raw), wide) <= 0) return -1;
    const char *p = raw;
    int absolute = 0;
    if (!strncmp(p, "\\\\?\\", 4)) { p += 4; absolute = 1; }
    if (p[0] && p[1] == ':') {               /* 盘符剥除 */
        if (p[2] == '\\' || p[2] == '/') absolute = 1;
        p += 2;
    }
    if (*p == '\\' || *p == '/') absolute = 1;
    while (*p == '\\' || *p == '/') p++;
    size_t o = 0;
    /* NT 入口 phase3: 相对路径落 guest 工作目录下 (宿主 cwd
     * 或 rootfs 桥的相对基准不变, 不改宿主进程 cwd)。 */
    if (!absolute && g_cwd_rel[0]) {
        size_t cl = strlen(g_cwd_rel);
        if (cl + 1 >= cap) return -1;
        memcpy(out, g_cwd_rel, cl); o = cl;
        out[o++] = '/';
    }
    for (const char *q = p; *q; q++) {
        char ch = *q == '\\' ? '/' : *q;
        if (o + 1 >= cap) return -1;
        out[o++] = ch;
    }
    out[o] = 0;
    if (!o) return -1;
    /* .. 分量拒绝 */
    for (size_t i = 0; i < o; i++) {
        if ((i == 0 || out[i - 1] == '/') && out[i] == '.' &&
            out[i + 1] == '.' &&
            (out[i + 2] == '/' || out[i + 2] == 0))
            return -2;
    }
    return 0;
}

/* NT Object phase9: 相对 DOS 路径按 guest cwd 补全为绝对
 * C:\ 形供桥接命名空间校验 (同 phase8 Create/Delete 内联
 * 口径, 本 helper 供其余路径面共用)。回 dos 或 buf。 */
static const char *pe_dos_with_cwd(const char *dos, char *buf,
                                   size_t cap) {
    if (!g_cwd_rel[0] ||
        (dos[0] && dos[1] == ':' &&
         (dos[2] == '\\' || dos[2] == '/')) ||
        dos[0] == '\\' || dos[0] == '/')
        return dos;
    char cwdw[280]; size_t o = 0;
    for (const char *q = g_cwd_rel; *q && o + 1 < sizeof(cwdw); q++)
        cwdw[o++] = *q == '/' ? '\\' : *q;
    cwdw[o] = 0;
    snprintf(buf, cap, "C:\\%s\\%s", cwdw,
             dos[0] && dos[1] == ':' ? dos + 2 : dos);
    return buf;
}

/* phase3: WIN32_FIND_DATAA/W 填充 (公开布局: 属性@0 时间@4/12/20
 * 大小高@28 低@32 保留@36/40 名@44; A 名 260B 总 320, W 名
 * 260 UTF-16 总 592)。时间面 FILETIME 换算登记未做置 0。 */
#define FIND_HANDLE_BASE 0x72000000ull
#define MAP_HANDLE_BASE  0x73000000ull
static int fill_find_data(uk_pe_arm64_ctx *c, uint64_t ga, int wide,
                          const char *dirpath, const char *name) {
    uint64_t need = wide ? 592 : 320;
    if (!guest_ok(c, ga, need)) return -1;
    char full[768];
    snprintf(full, sizeof(full), "%s/%s", dirpath, name);
    struct stat st;
    memset(c->mem + ga, 0, (size_t)need);
    if (stat(full, &st) == 0) {
        wr32(c->mem + ga, S_ISDIR(st.st_mode) ? 0x10 : 0x80);
        wr32(c->mem + ga + 28, (uint32_t)((uint64_t)st.st_size >> 32));
        wr32(c->mem + ga + 32, (uint32_t)st.st_size);
    }
    if (wide) {
        for (size_t i = 0; name[i] && i < 259; i++) {
            c->mem[ga + 44 + i * 2] = (uint8_t)name[i];
            c->mem[ga + 44 + i * 2 + 1] = 0;
        }
    } else {
        snprintf((char *)c->mem + ga + 44, 260, "%s", name);
    }
    return 0;
}
static int find_next_match(int slot, char *name, size_t cap) {
    struct dirent *de;
    while ((de = readdir(g_find[slot].dir)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        if (fnmatch(g_find[slot].pattern, de->d_name, 0) == 0) {
            snprintf(name, cap, "%s", de->d_name);
            return 1;
        }
    }
    return 0;
}
static int view_writeback(uk_pe_arm64_ctx *c, int v) {
    if (!g_view[v].writable) return 0;
    int fd = g_view[v].fd;  /* 视图自有 dup, 映射关后仍回写 */
    if (fd < 0) return 0;             /* 匿名映射无回写面 */
    uint64_t done = 0;
    while (done < g_view[v].size) {
        ssize_t r = pwrite(fd, c->mem + g_view[v].va + done,
                           (size_t)(g_view[v].size - done),
                           (off_t)(g_view[v].off + done));
        if (r <= 0) return -1;
        done += (uint64_t)r;
    }
    return 0;
}

static int thread_slot(uint64_t h) {
    /* phase7: 句柄值经句柄表解引用, Duplicate 独立值同对象 */
    if (h < THREAD_HANDLE_BASE ||
        h >= THREAD_HANDLE_BASE + 32ull * 4 || (h & 3))
        return -1;
    int idx = (int)((h - THREAD_HANDLE_BASE) / 4);
    if (!g_thread_h[idx]) return -1;
    int slot = g_thread_h[idx] - 1;
    return g_thread[slot].used ? slot : -1;
}
static uint64_t thread_handle_new(int slot) {
    for (int i = 0; i < 32; i++) {
        if (g_thread_h[i]) continue;
        g_thread_h[i] = slot + 1;
        return THREAD_HANDLE_BASE + (uint64_t)i * 4;
    }
    return 0;
}
/* ---- phase6 同步原语助手 ---- */
static int sync_slot(uint64_t h) {
    /* phase7: 句柄值经句柄表解引用, Duplicate 独立值同对象 */
    if (h < SYNC_HANDLE_BASE ||
        h >= SYNC_HANDLE_BASE + 64ull * 4 || (h & 3))
        return -1;
    int idx = (int)((h - SYNC_HANDLE_BASE) / 4);
    if (!g_sync_h[idx]) return -1;
    int slot = g_sync_h[idx] - 1;
    return g_sync[slot].used ? slot : -1;
}
static uint64_t sync_handle_new(int slot) {
    for (int i = 0; i < 64; i++) {
        if (g_sync_h[i]) continue;
        g_sync_h[i] = slot + 1;
        return SYNC_HANDLE_BASE + (uint64_t)i * 4;
    }
    return 0;
}
static int sync_name(uk_pe_arm64_ctx *c, uint64_t ga, int wide,
                     char *out, size_t cap) {
    out[0] = 0;
    if (!ga) return 0;
    int r = guest_str(c, ga, out, cap, wide);
    if (r <= 0 || (size_t)r >= cap - 1) return -1;
    return r;
}
/* 建/开命名对象: 成功回槽, already 置同名已存; 失败回 -1 err 置码 */
static int sync_create(uk_pe_arm64_ctx *c, int kind, uint64_t name_ga,
                       int wide, int *already, uint32_t *err) {
    char name[64];
    *already = 0;
    if (sync_name(c, name_ga, wide, name, sizeof(name)) < 0) {
        *err = 87; return -1;
    }
    if (name[0]) {
        for (int i = 0; i < 32; i++) {
            if (!g_sync[i].used || strcmp(g_sync[i].name, name))
                continue;
            if (g_sync[i].kind != kind) { *err = 6; return -1; }
            g_sync[i].ref++;
            *already = 1;
            return i;
        }
    }
    for (int i = 0; i < 32; i++) {
        if (g_sync[i].used) continue;
        memset(&g_sync[i], 0, sizeof(g_sync[i]));
        g_sync[i].used = 1; g_sync[i].kind = kind; g_sync[i].ref = 1;
        snprintf(g_sync[i].name, sizeof(g_sync[i].name), "%s", name);
        return i;
    }
    *err = 4; return -1;
}
static int sync_open(uk_pe_arm64_ctx *c, int kind, uint64_t name_ga,
                     int wide, uint32_t *err) {
    char name[64];
    if (sync_name(c, name_ga, wide, name, sizeof(name)) <= 0) {
        *err = 87; return -1;
    }
    for (int i = 0; i < 32; i++) {
        if (!g_sync[i].used || strcmp(g_sync[i].name, name))
            continue;
        if (g_sync[i].kind != kind) { *err = 6; return -1; }
        g_sync[i].ref++;
        return i;
    }
    *err = 2; return -1;         /* ERROR_FILE_NOT_FOUND */
}
static int owner_dead(uint32_t tid) {
    if (tid == 1000) return 0;
    for (int i = 0; i < 16; i++)
        if (g_thread[i].used && g_thread[i].tid == tid &&
            !g_thread[i].done)
            return 0;
    return 1;
}
/* 等待谓词: 1 已信号 0 未信号 -1 坏句柄; abandoned 置 mutex 遗弃 */
static int wait_signaled(uint64_t h, int *abandoned) {
    *abandoned = 0;
    if (h == (uint64_t)-2 || h == (uint64_t)-1 ||
        proc_handle_ok28(h))
        return 0; /* phase25/28 伪/真进程句柄未信号 */
    int ts = thread_slot(h);
    if (ts >= 0) return g_thread[ts].done ? 1 : 0;
    int ss = sync_slot(h);
    if (ss < 0) return -1;
    switch (g_sync[ss].kind) {
    case SYNC_EVENT: return g_sync[ss].signaled ? 1 : 0;
    case SYNC_SEM: return g_sync[ss].count > 0 ? 1 : 0;
    default:                     /* SYNC_MUTEX */
        if (!g_sync[ss].owner_tid ||
            g_sync[ss].owner_tid == g_cur_tid)
            return 1;
        if (owner_dead(g_sync[ss].owner_tid)) {
            *abandoned = 1;
            return 1;
        }
        return 0;
    }
}
static void wait_consume(uint64_t h) {
    int ss = sync_slot(h);
    if (ss < 0) return;          /* 线程句柄无消费 */
    switch (g_sync[ss].kind) {
    case SYNC_EVENT:
        if (!g_sync[ss].manual) g_sync[ss].signaled = 0;
        break;
    case SYNC_SEM:
        if (g_sync[ss].count > 0) g_sync[ss].count--;
        break;
    default:                     /* SYNC_MUTEX */
        g_sync[ss].rec = g_sync[ss].owner_tid == g_cur_tid
                             ? g_sync[ss].rec + 1 : 1;
        g_sync[ss].owner_tid = g_cur_tid;
        break;
    }
}
static int32_t pe_svc_dummy(void *opaque, int *halt, int *exitcode) {
    (void)opaque;
    fprintf(stderr, "pe-arm64: 线程内非 Win32 svc, 响亮停机 "
                    "(exit 126)\n");
    halt126_23(halt, exitcode); /* phase23 */
    return 0;
}
/* 真跑线程入口至返回/ExitThread; 退出码入表。进程级退出
 * (ExitProcess/未知函数/guest 故障) 置 g_proc_exit 待传播。 */
static void thread_run(uk_pe_arm64_ctx *c, int slot) {
    uint64_t tramp = g_thread[slot].stack_base +
                     g_thread[slot].stack_size - 256;
    uint32_t *tp = (uint32_t *)(c->mem + tramp);
    uint64_t param = g_thread[slot].param;
    uint64_t proc = g_thread[slot].proc;
    /* phase8: 线程独立 TEB (bump 面 1536B: TEB1024+槽表512,
     * 槽0 指共享 TLS 模板块, 每线程 TLS 副本未做登记);
     * 分配失败回主 TEB 并响亮登记不静默。 */
    uint64_t teb = bump_alloc(c, 1536);
    if (teb) {
        wr64(c->mem + teb + 0x58, teb + 1024u);
        wr64(c->mem + teb + 0x60, c->info->peb_va);
        wr64(c->mem + teb + 1024u, c->info->tls_va);
        wr64(c->mem + teb + 0x40, g_thread[slot].tid);
        wr64(c->mem + teb + 0x48, 1000);
    } else {
        fprintf(stderr, "pe-arm64: 线程 TEB 分配失败, 回主 TEB"
                        " 登记\n");
        teb = c->info->teb_va;
    }
    int t = 0;
    /* phase8: x18=本线程 TEB */
    tp[t++] = 0xd2800012u | (((uint32_t)teb & 0xffffu) << 5);
    tp[t++] = 0xf2a00012u | ((((uint32_t)teb >> 16) & 0xffffu) << 5);
    for (int i = 0; i < 4; i++) {          /* mov x0,#param */
        uint32_t imm = (uint32_t)(param >> (i * 16)) & 0xffff;
        tp[t++] = (i == 0 ? 0xd2800000u : 0xf2a00000u) |
                  ((uint32_t)i << 21) | (imm << 5);
    }
    for (int i = 0; i < 4; i++) {          /* mov x9,#proc */
        uint32_t imm = (uint32_t)(proc >> (i * 16)) & 0xffff;
        tp[t++] = (i == 0 ? 0xd2800009u : 0xf2a00009u) |
                  ((uint32_t)i << 21) | (imm << 5);
    }
    tp[t++] = 0xd63f0120u;                 /* blr x9 */
    tp[t++] = 0xd2800010u | ((THREAD_RET_SENTINEL & 0xffffu) << 5);
    tp[t++] = 0xf2a00010u | (1u << 21) |
              (((THREAD_RET_SENTINEL >> 16) & 0xffffu) << 5);
    tp[t++] = 0xd40009c1u;                 /* svc #0x4e */
    tp[t++] = 0xd65f03c0u;                 /* ret (不可达) */
    uint32_t reg[9] = {0};
    uk_arm64_conf cf;
    memset(&cf, 0, sizeof(cf));
    cf.mem = c->mem; cf.memsz = c->memsz;
    cf.entry = (uint32_t)tramp;
    cf.sp_init = (uint32_t)(tramp - 256) & ~15u;
    cf.reg = reg;
    cf.svc = pe_svc_dummy;
    cf.trap = uk_pe_arm64_trap;
    cf.trap_ranges[0].lo = 0; cf.trap_ranges[0].hi = c->memsz;
    cf.trap_nranges = 1;
    cf.trap_imm_set = 1; cf.trap_imm = 0x4e;
    cf.maxsteps = 5000000;
    uint64_t steps = 0; int ec = 0; char err[256] = {0};
    uint32_t saved_tid = g_cur_tid;
    g_cur_tid = g_thread[slot].tid;
    g_thread_depth++;
    g_entry_depth22++;           /* phase22 线程入口再抛面 */
    g_thread[slot].running27 = 1;        /* phase27 */
    g_thread[slot].entry_depth27 = g_entry_depth22;
    rusage_self31(&g_thread[slot].run_kern0_31,   /* phase31 */
                  &g_thread[slot].run_user0_31);
    int rc = uk_arm64_run(&cf, &steps, &ec, err, sizeof(err));
    g_thread[slot].running27 = 0;        /* phase27 */
    g_entry_depth22--;
    g_thread_depth--;
    g_cur_tid = saved_tid;
    g_thread[slot].done = 1;
    g_thread[slot].suspend_count = 0;
    {   /* phase31: 退出时刻 + 本次运行 CPU 差分入账 */
        uint64_t k31, u31;
        rusage_self31(&k31, &u31);
        if (k31 > g_thread[slot].run_kern0_31)
            g_thread[slot].kern31 +=
                k31 - g_thread[slot].run_kern0_31;
        if (u31 > g_thread[slot].run_user0_31)
            g_thread[slot].user31 +=
                u31 - g_thread[slot].run_user0_31;
        g_thread[slot].exit_ft31 = filetime_now31();
    }
    if (g_exit_thread24.active &&
        g_exit_thread24.entry_depth == g_entry_depth22 + 1) {
        /* phase24: 所属线程回调 ExitThread 终本线程, 全宽码 */
        g_thread[slot].exit_code = g_exit_thread24.code;
        g_exit_thread24.active = 0;
        g_exit_thread24.pool_target25 = 0; /* phase25 */
    } else if (g_entry_unhandled22) {
        /* phase22: 线程未处理异常传播进程终止, 调用方
         * (CreateThread/ResumeThread) 经 g_proc_exit halt */
        uint32_t code22 = g_entry_unhandled22;
        g_entry_unhandled22 = 0;
        g_thread[slot].exit_code = code22;
        g_proc_exit = 1;
        g_proc_exit_code = (code22 & 0xff) ? (code22 & 0xff) : 126;
    } else if (rc != 0) {
        fprintf(stderr, "pe-arm64: 线程 tid=%u guest 故障 %s, "
                        "进程退出 126\n", g_thread[slot].tid, err);
        g_thread[slot].exit_code = 126;
        g_proc_exit = 1; g_proc_exit_code = 126;
    } else {
        /* phase24: 入口返回值全宽 (哨兵 x0), 不截低字节 */
        g_thread[slot].exit_code = (uint32_t)g_sentinel_ret24;
    }
    if (g_ancestor27.active && g_ancestor27.slot == slot) {
        /* phase27: 祖先入口自行返回/边界 halt 后完成面
         * 退出码以终止码为准 (进程退出面不覆) */
        if (!g_proc_exit)
            g_thread[slot].exit_code = g_ancestor27.code;
        g_ancestor27.active = 0;
    }
}

/* ---- phase9 VEH 注册表 + guest 回调同步真跑 ----
 * 同步执行口径 (登记不冒充真并发/真线程池): VEH 处理器与
 * QueueUserWorkItem 工作项在 trap 内经嵌套 uk_arm64_run
 * 真跑 guest 函数 (独立 bump 栈/跳板, x0 参数真传, 返回值
 * 经哨兵 svc 回收), 跑完才返回。处理器内 ExitProcess/未知
 * 函数/guest 故障经 g_proc_exit 传播进程退出。真线程池
 * (宿主 pthread + 解释器多实例) 未做。 */
#define MAX_VEH 16
static struct { uint64_t handler; uint64_t cookie; } g_veh[MAX_VEH];
static uint64_t g_veh_next_cookie = 0x76000000ull;
/* phase10 四参形: SEH handler (rec/estab/ctx/dispatcher) 真传;
 * 单参面 call_guest 为其包装, 旧调用点不变。phase26 扩至
 * 八参 (x0..x7), SEH 面第五参 x4=EXCEPTION_POINTERS*。 */
static int call_guest_args(uk_pe_arm64_ctx *c, uint64_t proc,
                           const uint64_t *args, int nargs,
                           uint64_t *ret) {
    uint64_t stack = bump_alloc(c, 65536);
    if (!stack) return -1;
    uint64_t tramp = stack + 65536 - 256;
    uint32_t *tp = (uint32_t *)(c->mem + tramp);
    int t = 0;
    /* x18=主 TEB (回调面同主线程口径登记) */
    tp[t++] = 0xd2800012u | ((c->info->teb_va & 0xffffu) << 5);
    tp[t++] = 0xf2a00012u | (((c->info->teb_va >> 16) & 0xffffu) << 5);
    for (int a = 0; a < nargs && a < 8; a++) /* phase26 */
        for (int i = 0; i < 4; i++) {      /* mov xa,#args[a] */
            uint32_t imm = (uint32_t)(args[a] >> (i * 16)) & 0xffff;
            tp[t++] = (i == 0 ? 0xd2800000u : 0xf2a00000u) |
                      ((uint32_t)i << 21) | (imm << 5) | (uint32_t)a;
        }
    for (int i = 0; i < 4; i++) {          /* mov x9,#proc */
        uint32_t imm = (uint32_t)(proc >> (i * 16)) & 0xffff;
        tp[t++] = (i == 0 ? 0xd2800009u : 0xf2a00009u) |
                  ((uint32_t)i << 21) | (imm << 5);
    }
    tp[t++] = 0xd63f0120u;                 /* blr x9 */
    tp[t++] = 0xd2800010u | ((THREAD_RET_SENTINEL & 0xffffu) << 5);
    tp[t++] = 0xf2a00010u | (1u << 21) |
              (((THREAD_RET_SENTINEL >> 16) & 0xffffu) << 5);
    tp[t++] = 0xd40009c1u;                 /* svc #0x4e */
    tp[t++] = 0xd65f03c0u;                 /* ret (不可达) */
    uint32_t reg[9] = {0};
    uk_arm64_conf cf;
    memset(&cf, 0, sizeof(cf));
    cf.mem = c->mem; cf.memsz = c->memsz;
    cf.entry = (uint32_t)tramp;
    cf.sp_init = (uint32_t)(tramp - 256) & ~15u;
    cf.reg = reg;
    cf.svc = pe_svc_dummy;
    cf.trap = uk_pe_arm64_trap;
    cf.trap_ranges[0].lo = 0; cf.trap_ranges[0].hi = c->memsz;
    cf.trap_nranges = 1;
    cf.trap_imm_set = 1; cf.trap_imm = 0x4e;
    cf.maxsteps = 5000000;
    uint64_t steps = 0; int ec = 0; char err[256] = {0};
    g_thread_depth++;
    int rc = uk_arm64_run(&cf, &steps, &ec, err, sizeof(err));
    g_thread_depth--;
    if (rc != 0 && !g_exit_thread24.active) { /* phase24 */
        fprintf(stderr, "pe-arm64: guest 回调故障 %s, "
                        "进程退出 126\n", err);
        g_proc_exit = 1; g_proc_exit_code = 126;
        return -1;
    }
    /* 哨兵面 exitcode 只回低字节; 回调返回值全宽经 reg 面
     * 不可得, VEH 继续/搜索判定只须 -1/0 区分: ec 低字节
     * 0xff = CONTINUE_EXECUTION (-1), 0 = CONTINUE_SEARCH,
     * 其余原样登记。 */
    if (ret) *ret = (uint64_t)(int64_t)(int8_t)ec;
    return 0;
}
static int call_guest(uk_pe_arm64_ctx *c, uint64_t proc,
                      uint64_t param, uint64_t *ret) {
    return call_guest_args(c, proc, &param, 1, ret);
}

/* phase21 回调 pending 处置 (回调深度已回退后调用):
 * 仍在外层回调/分发/termination 内回 2 逐层传播 (pending
 * 保留, 调用方以 0x7e 哨兵停外层嵌套运行); 最外边界跑
 * UEF 一次, 继续执行回 0 (回调中止, last_error=异常码),
 * UEF 内再抛按新 code 终止 UEF 不重跑, 其余/无 UEF 按
 * code 终止回 1 (g_proc_exit 置位待调用方 halt)。 */
static int cb_pending21(uk_pe_arm64_ctx *c) {
    if (g_term_depth19 > 0 || g_disp_depth20 > 0 ||
        g_cb_depth21 > 0)
        return 2;
    uint32_t code = g_collided19.code;
    uint64_t ptrs = g_collided19.ptrs;
    g_collided19.active = 0;
    if (g_uef) {
        uint64_t ret = 0;
        g_disp_depth20++;          /* phase21 UEF 内再抛面 */
        int urc21 = call_guest(c, g_uef, ptrs, &ret);
        g_disp_depth20--;
        if (urc21 != 0 || g_proc_exit ||
            g_exit_thread24.active) return 1; /* phase24 */
        if (g_collided19.active) {
            code = g_collided19.code;
            g_collided19.active = 0;
            fprintf(stderr, "pe-arm64: 未处理异常 "
                            "code=0x%08x, 进程终止\n", code);
            g_proc_exit = 1;
            g_proc_exit_code = (code & 0xff) ?
                               (code & 0xff) : 126;
            return 1;
        }
        if ((int64_t)ret == -1) {
            c->last_error = code;
            return 0;
        }
    }
    fprintf(stderr, "pe-arm64: 未处理异常 code=0x%08x, "
                    "进程终止\n", code);
    g_proc_exit = 1;
    g_proc_exit_code = (code & 0xff) ? (code & 0xff) : 126;
    return 1;
}

/* phase16 RtlRestoreContext 同步恢复续跑面: trap 接口不给
 * 改 pc/sp, 故同 call_guest 嵌套 uk_arm64_run: 跳板从
 * CONTEXT 载寄存器, Sp 经 sp_init (0 用跳板栈登记), 跳至
 * Context Pc 真续跑; Lr=0 时垫哨兵, 恢复帧返回按进程退出
 * (noreturn 面登记)。phase17 全恢复: V0..V31/Fpcr/Fpsr/
 * Cpsr(NZCV)/X16 亦载 (X9 草稿先载 FP 面后被 X9 载覆盖);
 * Pc 在 b 直达距 (±128MiB) 内以 b 跳使 X16 得恢复, 超距
 * 回 phase16 面 (Pc 经 X16 br, X16 不恢复登记)。
 * 回退出码低字节, -1 guest 故障。 */
static int restore_context16(uk_pe_arm64_ctx *c, uint64_t ctx) {
    uint64_t stack = bump_alloc(c, 65536);
    if (!stack) return -1;
    uint64_t tramp = stack + 65536 - 1024;
    uint32_t *tp = (uint32_t *)(c->mem + tramp);
    int t = 0;
    uint64_t pcv = rd64(c->mem + ctx + 0x108);
    int lr17 = rd64(c->mem + ctx + 0xf8) != 0;
    /* b 位置预估: mov4+V32+FP6+X28+Fp1+Lr(1|4)+X17 1 */
    int bpos17 = 4 + 32 + 6 + 28 + 1 + (lr17 ? 1 : 4) + 1;
    int64_t boff17 = (int64_t)pcv -
                     (int64_t)(tramp + (uint64_t)bpos17 * 4u);
    int direct17 = (boff17 & 3) == 0 &&
                   boff17 >= -(128ll << 20) && boff17 < (128ll << 20);
    for (int i = 0; i < 4; i++) {          /* mov x17,#ctx */
        uint32_t imm = (uint32_t)(ctx >> (i * 16)) & 0xffff;
        tp[t++] = (i == 0 ? 0xd2800011u : 0xf2a00011u) |
                  ((uint32_t)i << 21) | (imm << 5);
    }
    for (int n = 0; n < 32; n++)           /* ldr qn,[x17,#0x110+n*16] */
        tp[t++] = 0x3dc00000u | ((uint32_t)(17 + n) << 10) |
                  (17u << 5) | (uint32_t)n;
    tp[t++] = 0xb9400000u | ((0x310u / 4u) << 10) | (17u << 5) | 9u;
    tp[t++] = 0xd51b4409u;                 /* msr fpcr,x9 */
    tp[t++] = 0xb9400000u | ((0x314u / 4u) << 10) | (17u << 5) | 9u;
    tp[t++] = 0xd51b4429u;                 /* msr fpsr,x9 */
    tp[t++] = 0xb9400000u | (1u << 10) | (17u << 5) | 9u;
    tp[t++] = 0xd51b4209u;                 /* msr nzcv,x9 (Cpsr) */
    if (!direct17)
        tp[t++] = 0xf9400000u | (0x21u << 10) | (17u << 5) | 16u;
    for (int n = 0; n <= 28; n++) {        /* ldr xn,[x17,#8+n*8] */
        if (n == 17) continue;             /* x17 基址最后载 */
        if (n == 16 && !direct17) continue;
        tp[t++] = 0xf9400000u |
                  (((8u + (uint32_t)n * 8u) / 8u) << 10) |
                  (17u << 5) | (uint32_t)n;
    }
    tp[t++] = 0xf9400000u | (0x1eu << 10) | (17u << 5) | 29u;
    if (lr17)
        tp[t++] = 0xf9400000u | (0x1fu << 10) | (17u << 5) | 30u;
    else {                                 /* Lr 哨兵垫地址 */
        uint64_t pad = tramp + 512;
        for (int i = 0; i < 4; i++) {
            uint32_t imm = (uint32_t)(pad >> (i * 16)) & 0xffff;
            tp[t++] = (i == 0 ? 0xd280001eu : 0xf2a0001eu) |
                      ((uint32_t)i << 21) | (imm << 5);
        }
    }
    tp[t++] = 0xf9400000u | (0x12u << 10) | (17u << 5) | 17u;
    if (direct17)
        tp[t++] = 0x14000000u |
                  (((uint32_t)(boff17 >> 2)) & 0x3ffffffu); /* b Pc */
    else
        tp[t++] = 0xd61f0200u;             /* br x16 (Pc) */
    uint32_t *pp = (uint32_t *)(c->mem + tramp + 512);
    pp[0] = 0xd2800010u | ((THREAD_RET_SENTINEL & 0xffffu) << 5);
    pp[1] = 0xf2a00010u | (1u << 21) |
            (((THREAD_RET_SENTINEL >> 16) & 0xffffu) << 5);
    pp[2] = 0xd40009c1u;                   /* svc #0x4e */
    uint64_t sp = rd64(c->mem + ctx + 0x100);
    uint32_t reg[9] = {0};
    uk_arm64_conf cf;
    memset(&cf, 0, sizeof(cf));
    cf.mem = c->mem; cf.memsz = c->memsz;
    cf.entry = (uint32_t)tramp;
    cf.sp_init = sp ? (uint32_t)sp
                    : (uint32_t)(tramp - 256) & ~15u;
    cf.reg = reg;
    cf.svc = pe_svc_dummy;
    cf.trap = uk_pe_arm64_trap;
    cf.trap_ranges[0].lo = 0; cf.trap_ranges[0].hi = c->memsz;
    cf.trap_nranges = 1;
    cf.trap_imm_set = 1; cf.trap_imm = 0x4e;
    cf.maxsteps = 5000000;
    uint64_t steps = 0; int ec = 0; char err[256] = {0};
    g_thread_depth++;
    int rc = uk_arm64_run(&cf, &steps, &ec, err, sizeof(err));
    g_thread_depth--;
    if (rc != 0 && !g_exit_thread24.active) { /* phase24 */
        fprintf(stderr, "pe-arm64: RestoreContext 续跑故障 %s, "
                        "进程退出 126\n", err);
        g_proc_exit = 1; g_proc_exit_code = 126;
        return -1;
    }
    return ec & 0xff;
}

/* phase11: 排空当前线程 APC 队列快照 (FIFO 真跑回调)。
 * 回调内新入队 APC 不在本轮快照, 留下一 alertable 等待,
 * 防自入队死循环。返回真跑数, -1 进程退出传播,
 * -2 phase21 回调 pending 逐层传播。 */
static int apc_drain_current(uk_pe_arm64_ctx *c) {
    struct { uint64_t proc, param, seq; } snap[MAX_APC];
    int n = 0;
    for (int i = 0; i < MAX_APC; i++) {
        if (!g_apc[i].used || g_apc[i].tid != g_cur_tid) continue;
        snap[n].proc = g_apc[i].proc;
        snap[n].param = g_apc[i].param;
        snap[n].seq = g_apc[i].seq;
        n++;
        g_apc[i].used = 0;
    }
    for (int i = 1; i < n; i++) {          /* seq 升序插入排序 */
        __typeof__(snap[0]) t = snap[i];
        int j = i - 1;
        while (j >= 0 && snap[j].seq > t.seq) {
            snap[j + 1] = snap[j]; j--;
        }
        snap[j + 1] = t;
    }
    for (int i = 0; i < n; i++) {
        g_cb_depth21++;            /* phase21 APC 回调内再抛面 */
        int arc21 = call_guest(c, snap[i].proc, snap[i].param,
                               NULL);
        g_cb_depth21--;
        if (arc21 != 0 || g_proc_exit ||
            g_exit_thread24.active) return -1; /* phase24 */
        if (g_collided19.active) {
            int r21 = cb_pending21(c);
            if (r21 == 2) return -2;   /* 逐层传播哨兵 */
            if (r21 == 1) return -1;   /* 终止传播 */
            /* UEF 继续: 本回调中止, 余 APC 续跑 */
        }
    }
    return n;
}
static int apc_pending_current(void) {
    for (int i = 0; i < MAX_APC; i++)
        if (g_apc[i].used && g_apc[i].tid == g_cur_tid) return 1;
    return 0;
}

/* phase10 CONTEXT 捕获面 (公开 ARM64 CONTEXT 布局: Flags+0,
 * Cpsr+4, X0..X28 +8.., Fp +0xf0, Lr +0xf8, Sp +0x100,
 * Pc +0x108, V0..V31 +0x110, Fpcr +0x310, Fpsr +0x314)。
 * phase17: Cpsr 取 trap nzcv 低位 (N=8..V=1 同序 <<28);
 * Sp/V/Fpcr/Fpsr/真 X16 取捕获跳板 scratch (magic 验后消费
 * 并清, 防陈旧冒充), 无 magic 回旧零口径登记。 */
static void capture_context(uk_pe_arm64_ctx *c, uint64_t ctx,
                            const uint64_t *x, uint64_t pc,
                            uint32_t nzcv) {
    memset(c->mem + ctx, 0, 0x4d0);
    /* phase20: +DEBUG_REGISTERS(0x10), Bcr/Bvr/Wcr/Wvr
     * (+0x318..0x390) 经 memset 写 0 真值 (无硬件断点面) */
    wr32(c->mem + ctx, 0x40000017u);   /* ARM64|CTRL|INT|FP|DEBUG */
    wr32(c->mem + ctx + 4, (nzcv & 15u) << 28);   /* Cpsr NZCV */
    for (int i = 0; i <= 28; i++)
        wr64(c->mem + ctx + 8 + i * 8, x[i]);
    wr64(c->mem + ctx + 0xf0, x[29]);
    wr64(c->mem + ctx + 0xf8, x[30]);
    wr64(c->mem + ctx + 0x108, pc);
    uint32_t scratch = g_cap_tramp17 + 0x400u;
    if (g_cap_tramp17 && guest_ok(c, scratch, 552) &&
        rd64(c->mem + scratch) == CAP17_MAGIC) {
        wr64(c->mem + ctx + 0x88,
             rd64(c->mem + scratch + 544));       /* 真 X16 */
        wr64(c->mem + ctx + 0x100,
             rd64(c->mem + scratch + 8));         /* Sp */
        memcpy(c->mem + ctx + 0x110, c->mem + scratch + 32, 512);
        memcpy(c->mem + ctx + 0x310, c->mem + scratch + 24, 8);
        wr64(c->mem + scratch, 0);                /* 消费清 magic */
    }
}

/* phase10 unwind 码解释 (公开 ARM64 unwind 码编码, 顺序执行
 * epilog 仿真): 两遍制 — 先模拟校验全部栈读并收集寄存器
 * 写, 任一保留码/坏栈响亮失败不部分写; 后统一落 CONTEXT。
 * save_next 扩展下一对载入; save_any_reg x/d/q 形; pac_sign_lr
 * 无操作登记 (LR 认证不建模); end_c 后码不执行登记。
 * 返回 0 成功 (*sp_out=展开后 Sp), -1 失败。phase18:
 * d 形恢复 (save_fregp/freg/freg_x/save_any mm=1) 同
 * packed 面清 V 高半 (ldr d 语义), 不留陈旧高半;
 * q 形 lo/hi 双载。写表扩 128 容清零写。 */
#define MAX_UNWIND_WRITES 128
static int unwind_interpret(uk_pe_arm64_ctx *c, const uint8_t *codes,
                            uint32_t ucnt, uint64_t sp_in,
                            uint64_t ctx, uint64_t *sp_out) {
    struct { uint32_t off; uint64_t val; } wr[MAX_UNWIND_WRITES];
    int nwr = 0, next_ext = 0;
    uint64_t sp = sp_in;
    uint64_t fp = rd64(c->mem + ctx + 0xf0);
    #define UW_LOAD(addr, ctxoff) do { \
        if (!guest_ok(c, (addr), 8) || nwr >= MAX_UNWIND_WRITES) \
            return -1; \
        wr[nwr].off = (ctxoff); \
        wr[nwr].val = rd64(c->mem + (addr)); nwr++; \
    } while (0)
    #define UW_ZERO(ctxoff) do { \
        if (nwr >= MAX_UNWIND_WRITES) return -1; \
        wr[nwr].off = (ctxoff); wr[nwr].val = 0; nwr++; \
    } while (0)
    #define UW_XREG(n) (8u + (uint32_t)(n) * 8u)
    #define UW_DREG(n) (0x110u + (uint32_t)(n) * 16u)
    for (uint32_t i = 0; i < ucnt; ) {
        uint8_t b = codes[i];
        if (b < 0x20) {                     /* alloc_s */
            sp += (uint64_t)(b & 0x1f) * 16; i += 1;
        } else if (b < 0x40) {              /* save_r19r20_x */
            int cnt = 2 + next_ext * 2; next_ext = 0;
            if (19 + cnt - 1 > 28) return -1;
            for (int k = 0; k < cnt; k++)
                UW_LOAD(sp + (uint64_t)k * 8, UW_XREG(19 + k));
            sp += (uint64_t)(b & 0x1f) * 8; i += 1;
        } else if (b < 0x80) {              /* save_fplr */
            uint64_t at = sp + (uint64_t)(b & 0x3f) * 8;
            UW_LOAD(at, 0xf0); UW_LOAD(at + 8, 0xf8);
            fp = wr[nwr - 2].val; i += 1;
        } else if (b < 0xc0) {              /* save_fplr_x */
            UW_LOAD(sp, 0xf0); UW_LOAD(sp + 8, 0xf8);
            fp = wr[nwr - 2].val;
            sp += (uint64_t)((b & 0x3f) + 1) * 8; i += 1;
        } else if (b < 0xc8) {              /* alloc_m */
            if (i + 2 > ucnt) return -1;
            sp += (uint64_t)(((b & 7) << 8) | codes[i + 1]) * 16;
            i += 2;
        } else if (b < 0xd8) {              /* save_regp/_x/reg/_x/lrpair */
            if (i + 2 > ucnt) return -1;
            uint8_t b2 = codes[i + 1];
            if (b < 0xd0) {                 /* regp / regp_x */
                int n = ((b & 3) << 2) | (b2 >> 6);
                int cnt = 2 + next_ext * 2; next_ext = 0;
                if (19 + n + cnt - 1 > 28) return -1;
                uint64_t at = (b & 4) ? sp
                                      : sp + (uint64_t)(b2 & 0x3f) * 8;
                for (int k = 0; k < cnt; k++)
                    UW_LOAD(at + (uint64_t)k * 8, UW_XREG(19 + n + k));
                if (b & 4) sp += (uint64_t)((b2 & 0x3f) + 1) * 8;
            } else if (b < 0xd4) {          /* save_reg */
                int n = ((b & 3) << 2) | (b2 >> 6);
                if (19 + n > 28) return -1;
                UW_LOAD(sp + (uint64_t)(b2 & 0x3f) * 8, UW_XREG(19 + n));
            } else if (b < 0xd6) {          /* save_reg_x */
                int n = ((b & 1) << 3) | (b2 >> 5);
                if (19 + n > 28) return -1;
                UW_LOAD(sp, UW_XREG(19 + n));
                sp += (uint64_t)((b2 & 0x1f) + 1) * 8;
            } else {                        /* save_lrpair */
                int n = ((b & 1) << 2) | (b2 >> 6);
                if (19 + 2 * n > 28) return -1;
                uint64_t at = sp + (uint64_t)(b2 & 0x3f) * 8;
                UW_LOAD(at, UW_XREG(19 + 2 * n));
                UW_LOAD(at + 8, 0xf8);
            }
            i += 2;
        } else if (b < 0xe0) {              /* save_fregp/_x/freg/_x */
            if (i + 2 > ucnt) return -1;
            uint8_t b2 = codes[i + 1];
            if (b == 0xde) {                /* save_freg_x */
                int n = b2 >> 5;
                if (8 + n > 15) return -1;
                UW_LOAD(sp, UW_DREG(8 + n));
                UW_ZERO(UW_DREG(8 + n) + 8);   /* phase18 清高半 */
                sp += (uint64_t)((b2 & 0x1f) + 1) * 8;
            } else if (b < 0xdc) {          /* fregp / fregp_x */
                int n = ((b & 1) << 2) | (b2 >> 6);
                int cnt = 2 + next_ext * 2; next_ext = 0;
                if (8 + n + cnt - 1 > 15) return -1;
                uint64_t at = (b & 2) ? sp
                                      : sp + (uint64_t)(b2 & 0x3f) * 8;
                for (int k = 0; k < cnt; k++) {
                    UW_LOAD(at + (uint64_t)k * 8, UW_DREG(8 + n + k));
                    UW_ZERO(UW_DREG(8 + n + k) + 8);
                }
                if (b & 2) sp += (uint64_t)((b2 & 0x3f) + 1) * 8;
            } else {                        /* save_freg */
                int n = ((b & 1) << 2) | (b2 >> 6);
                if (8 + n > 15) return -1;
                UW_LOAD(sp + (uint64_t)(b2 & 0x3f) * 8, UW_DREG(8 + n));
                UW_ZERO(UW_DREG(8 + n) + 8);   /* phase18 清高半 */
            }
            i += 2;
        } else if (b == 0xe0) {             /* alloc_l */
            if (i + 4 > ucnt) return -1;
            sp += (uint64_t)((codes[i + 1] << 16) |
                             (codes[i + 2] << 8) | codes[i + 3]) * 16;
            i += 4;
        } else if (b == 0xe1) {             /* set_fp */
            sp = fp; i += 1;
        } else if (b == 0xe2) {             /* add_fp */
            if (i + 2 > ucnt) return -1;
            sp = fp - (uint64_t)codes[i + 1] * 8; i += 2;
        } else if (b == 0xe3) {             /* nop */
            i += 1;
        } else if (b == 0xe4) {             /* end */
            break;
        } else if (b == 0xe5) {            /* end_c: 续父区码 */
            i += 1;
        } else if (b == 0xe6) {             /* save_next */
            next_ext++; i += 1;
        } else if (b == 0xe7) {             /* save_any_reg */
            if (i + 3 > ucnt) return -1;
            uint8_t b2 = codes[i + 1], b3 = codes[i + 2];
            int pair = (b2 >> 6) & 1, post = (b2 >> 5) & 1;
            int n = b2 & 0x1f, mm = b3 >> 6, imm = b3 & 0x3f;
            if (b2 & 0x80) return -1;
            if (mm == 3) return -1;
            int cnt = pair ? 2 : 1;
            uint64_t unit = mm == 2 ? 16 : 8;
            uint64_t at = post ? sp
                               : sp + (uint64_t)imm * (mm == 2 ? 16 : 8);
            for (int k = 0; k < cnt; k++) {
                if (mm == 0) {
                    if (n + k > 28 && n + k != 29 && n + k != 30)
                        return -1;
                    uint32_t off = n + k == 29 ? 0xf0 :
                                   n + k == 30 ? 0xf8 : UW_XREG(n + k);
                    UW_LOAD(at + (uint64_t)k * 8, off);
                } else {
                    if (n + k > 31) return -1;
                    UW_LOAD(at + (uint64_t)k * unit, UW_DREG(n + k));
                    if (mm == 2)
                        UW_LOAD(at + (uint64_t)k * unit + 8,
                                UW_DREG(n + k) + 8);
                    else    /* phase18 mm=1 d 形清高半 */
                        UW_ZERO(UW_DREG(n + k) + 8);
                }
            }
            if (post) sp += (uint64_t)(imm + 1) * 16;
            i += 3;
        } else if (b == 0xfc) {             /* pac_sign_lr 登记无操作 */
            i += 1;
        } else {
            return -1;                      /* 保留/custom 响亮失败 */
        }
    }
    for (int k = 0; k < nwr; k++)
        wr64(c->mem + ctx + wr[k].off, wr[k].val);
    *sp_out = sp;
    return 0;
    #undef UW_LOAD
    #undef UW_ZERO
    #undef UW_XREG
    #undef UW_DREG
}


/* phase13 link 条目跟随父记录 (深度界内); -1 坏链。 */
static int rtf_resolve(int idx) {
    for (int d = 0; d < 8; d++) {
        if (idx < 0 || (uint32_t)idx >= g_nrtf) return -1;
        if (g_rtf[idx].form != RTF_LINK) return idx;
        uint32_t parent = g_rtf[idx].unwind & ~3u;
        if (parent < g_pdata_rva ||
            parent >= g_pdata_rva + g_nrtf * g_pdata_stride ||
            g_pdata_stride != 8)
            return -1;
        idx = (int)((parent - g_pdata_rva) / 8u);
    }
    return -1;
}

/* phase13 条目 handler 面 (legacy chained / xdata X 位;
 * packed 无 handler)。回 0 且 handler 可为 0, -1 坏表。
 * phase15 flags 面: legacy UNWIND_INFO Flags 低 2 位
 * EHANDLER=1/UHANDLER=2 原样回填 (UH-only 条目旧面误回
 * 无 handler, 本轮修); xdata X 位无 EH/UH 区分编码,
 * 记双面 3 登记。 */
static int rtf_handler15(uk_pe_arm64_ctx *c, int idx,
                         uint64_t *handler_va, uint64_t *hdata_va,
                         uint32_t *flags_out) {
    *handler_va = 0; *hdata_va = 0; *flags_out = 0;
    idx = rtf_resolve(idx);
    if (idx < 0) return -1;
    uint32_t unwind = g_rtf[idx].unwind;
    if (g_rtf[idx].form == RTF_PACKED) return 0;
    if (g_rtf[idx].form == RTF_XDATA) {
        uint32_t urva = unwind & ~3u;
        if (urva + 4u > c->info->size_of_image) return -1;
        uint8_t *xp = c->mem + UK_PE_ARM64_BASE + urva;
        uint32_t hdr = rd32(xp);
        if (!((hdr >> 20) & 1u)) return 0;
        uint32_t epicnt = (hdr >> 22) & 31u;
        uint32_t codewords = (hdr >> 27) & 31u;
        uint32_t hdr_words = 1;
        if (!epicnt && !codewords) {
            if (urva + 8u > c->info->size_of_image) return -1;
            uint32_t ext = rd32(xp + 4);
            epicnt = ext & 0xffffu;
            codewords = (ext >> 16) & 0xffu;
            hdr_words = 2;
        }
        uint32_t scopes = ((hdr >> 21) & 1u) ? 0 : epicnt;
        uint32_t hrva_off = urva + hdr_words * 4 + scopes * 4 +
                            codewords * 4;
        if (hrva_off + 4u > c->info->size_of_image) return -1;
        uint32_t hrva = rd32(c->mem + UK_PE_ARM64_BASE + hrva_off);
        if (!hrva || hrva >= c->info->size_of_image) return -1;
        *handler_va = (uint64_t)UK_PE_ARM64_BASE + hrva;
        *hdata_va = (uint64_t)UK_PE_ARM64_BASE + hrva_off + 4u;
        *flags_out = 3u;                /* phase15 xdata 双面登记 */
        return 0;
    }
    for (int depth = 0; depth < 4; depth++) {
        uint32_t urva = unwind & ~1u;
        if (urva >= c->info->size_of_image) return -1;
        uint8_t *up = c->mem + UK_PE_ARM64_BASE + urva;
        if (unwind & 1u) { unwind = rd32(up + 8); continue; }
        if ((up[0] & 7u) != 1u) return -1;
        uint32_t uflags15 = ((up[0] >> 3) & 31u) & 3u;
        if (!uflags15) return 0;
        uint32_t codes_end = urva + 4u +
            (((uint32_t)up[2] + 3u) & ~3u);
        if (codes_end + 4u > c->info->size_of_image) return -1;
        uint32_t hrva = rd32(c->mem + UK_PE_ARM64_BASE + codes_end);
        if (!hrva || hrva >= c->info->size_of_image) return -1;
        *handler_va = (uint64_t)UK_PE_ARM64_BASE + hrva;
        *hdata_va = (uint64_t)UK_PE_ARM64_BASE + codes_end + 4u;
        *flags_out = uflags15;
        return 0;
    }
    return -1;
}
static int rtf_handler(uk_pe_arm64_ctx *c, int idx,
                       uint64_t *handler_va, uint64_t *hdata_va) {
    uint32_t flags15;
    return rtf_handler15(c, idx, handler_va, hdata_va, &flags15);
}

/* phase13 packed canonical 展开: 保存区在帧顶
 * [sp+locsz, sp+framesz): int x19.. (+lr 若 CR=1) 后
 * FP d8.., home 区不恢复; chained <x29,lr> 在 [sp]。
 * 全槽验界后才写, 坏栈不部分写。 */
static int packed_unwind(uk_pe_arm64_ctx *c, uint32_t w,
                         uint64_t sp_in, uint64_t ctx,
                         uint64_t *sp_out) {
    uint32_t regf = (w >> 13) & 7u, regi = (w >> 16) & 15u;
    uint32_t h = (w >> 20) & 1u, cr = (w >> 21) & 3u;
    uint32_t framesz = ((w >> 23) & 0x1ffu) * 16u;
    uint32_t intsz = regi * 8 + (cr == 1 ? 8 : 0);
    uint32_t fpsz = regf ? (regf + 1) * 8 : 0;
    uint32_t savsz = (intsz + fpsz + (h ? 64 : 0) + 15u) & ~15u;
    if (regi > 10 || framesz < savsz) return -1;
    uint64_t save = sp_in + (framesz - savsz);
    if (savsz && !guest_ok(c, save, savsz)) return -1;
    if (cr >= 2 && !guest_ok(c, sp_in, 16)) return -1;
    for (uint32_t i = 0; i < regi; i++)
        wr64(c->mem + ctx + 8 + (19 + i) * 8u,
             rd64(c->mem + save + i * 8u));
    if (cr == 1)
        wr64(c->mem + ctx + 0xf8,
             rd64(c->mem + save + regi * 8u));
    for (uint32_t i = 0; regf && i < regf + 1; i++) {
        uint64_t off = 0x110u + (8 + i) * 16u;
        wr64(c->mem + ctx + off,
             rd64(c->mem + save + intsz + i * 8u));
        wr64(c->mem + ctx + off + 8, 0);
    }
    if (cr >= 2) {
        wr64(c->mem + ctx + 0xf0, rd64(c->mem + sp_in));
        wr64(c->mem + ctx + 0xf8, rd64(c->mem + sp_in + 8));
    }
    *sp_out = sp_in + framesz;
    return 0;
}

/* phase13 .xdata 展开: body 自码首; epilog scope 内按
 * 已执行指令数跳码; prolog 内按未执行数跳码 (码逆序)。
 * E=1 单 epilog 起点未编码, 按 body 登记。 */
static int xdata_unwind(uk_pe_arm64_ctx *c, int idx,
                        uint32_t control_rva, uint64_t sp_in,
                        uint64_t ctx, uint64_t *sp_out) {
    uint32_t urva = g_rtf[idx].unwind & ~3u;
    if (urva + 4u > c->info->size_of_image) return -1;
    uint8_t *xp = c->mem + UK_PE_ARM64_BASE + urva;
    uint32_t hdr = rd32(xp);
    uint32_t ebit = (hdr >> 21) & 1u;
    uint32_t epicnt = (hdr >> 22) & 31u;
    uint32_t codewords = (hdr >> 27) & 31u;
    uint32_t hdr_words = 1;
    if (!epicnt && !codewords) {
        if (urva + 8u > c->info->size_of_image) return -1;
        uint32_t ext = rd32(xp + 4);
        epicnt = ext & 0xffffu;
        codewords = (ext >> 16) & 0xffu;
        hdr_words = 2;
    }
    uint32_t scopes = ebit ? 0 : epicnt;
    uint32_t codebytes = codewords * 4u;
    uint32_t codes_off = hdr_words * 4 + scopes * 4;
    if (urva + codes_off + codebytes > c->info->size_of_image)
        return -1;
    const uint8_t *codes = xp + codes_off;
    uint32_t start = 0;
    if (control_rva >= g_rtf[idx].begin &&
        control_rva < g_rtf[idx].end) {
        uint32_t pc_off = control_rva - g_rtf[idx].begin;
        int in_epilog = 0;
        if (!ebit) {
            for (uint32_t i = 0; i < scopes; i++) {
                uint32_t w = rd32(xp + hdr_words * 4 + i * 4);
                uint32_t soff = (w & 0x3ffffu) * 4u;
                if (soff <= pc_off) {
                    start = w >> 22;
                    uint32_t skip = (pc_off - soff) / 4u;
                    in_epilog = 1;
                    for (uint32_t k = 0; k < skip; k++) {
                        if (start >= codebytes) return -1;
                        int len = unwind_code_len(codes[start]);
                        if (len < 0) return -1;
                        start += (uint32_t)len;
                    }
                }
            }
        }
        if (!in_epilog) {
            uint32_t prolog_codes = 0;
            for (uint32_t i = 0; i < codebytes; ) {
                int len = unwind_code_len(codes[i]);
                if (len < 0) return -1;
                if (codes[i] == 0xe4 || codes[i] == 0xe5) break;
                prolog_codes++;
                i += (uint32_t)len;
            }
            if (pc_off < prolog_codes * 4u) {
                uint32_t skip = prolog_codes - pc_off / 4u;
                for (uint32_t k = 0; k < skip; k++) {
                    if (start >= codebytes) return -1;
                    int len = unwind_code_len(codes[start]);
                    if (len < 0) return -1;
                    start += (uint32_t)len;
                }
            }
        }
    }
    if (start > codebytes) return -1;
    return unwind_interpret(c, codes + start, codebytes - start,
                            sp_in, ctx, sp_out);
}

/* phase14 pc RVA 落 .pdata 条目下标; -1 未命中。 */
static int rtf_lookup(uint32_t rva) {
    uint32_t lo = 0, hi = g_nrtf;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (rva < g_rtf[mid].begin) hi = mid;
        else if (rva >= g_rtf[mid].end) lo = mid + 1;
        else return (int)mid;
    }
    return -1;
}

/* phase14 单帧展开同源面 (VirtualUnwind/RtlUnwindEx 共用):
 * EstablisherFrame=展开前 Sp, 展开后 Sp/Pc=Lr 落 CONTEXT;
 * handler/hdata 回填 (无 handler 双 0)。-1 坏表/坏栈,
 * 不部分写 Sp/Pc (码解释面自身全槽验界后写)。 */
static int rtf_unwind_one(uk_pe_arm64_ctx *c, int idx,
                          uint32_t control_rva, uint64_t ctx,
                          uint64_t *handler_va, uint64_t *hdata_va,
                          uint64_t *estab_va) {
    *handler_va = 0; *hdata_va = 0;
    uint64_t sp_orig = rd64(c->mem + ctx + 0x100);
    uint64_t sp_cur = sp_orig;
    int ridx = rtf_resolve(idx);
    if (ridx < 0) return -1;
    if (g_rtf[ridx].form == RTF_PACKED) {
        if (packed_unwind(c, g_rtf[ridx].unwind, sp_cur, ctx,
                          &sp_cur))
            return -1;
    } else if (g_rtf[ridx].form == RTF_XDATA) {
        if (rtf_handler(c, ridx, handler_va, hdata_va) ||
            xdata_unwind(c, ridx, control_rva, sp_cur, ctx,
                         &sp_cur))
            return -1;
    } else {
        uint32_t unwind = g_rtf[ridx].unwind;
        int done = 0;
        for (int depth = 0; depth < 4 && !done; depth++) {
            uint32_t urva = unwind & ~1u;
            if (urva >= c->info->size_of_image) return -1;
            uint8_t *up = c->mem + UK_PE_ARM64_BASE + urva;
            if (unwind & 1u) {          /* chained 条目 */
                unwind = rd32(up + 8);
                continue;
            }
            if ((up[0] & 7u) != 1u) return -1;
            uint32_t uflags = (up[0] >> 3) & 31u;
            uint32_t ucnt = up[2];
            uint32_t codes_end = urva + 4u +
                (((uint32_t)ucnt + 3u) & ~3u);
            if (codes_end > c->info->size_of_image) return -1;
            if (uflags & 3u) {
                if (codes_end + 4u > c->info->size_of_image)
                    return -1;
                uint32_t hrva = rd32(c->mem +
                    UK_PE_ARM64_BASE + codes_end);
                if (!hrva || hrva >= c->info->size_of_image)
                    return -1;
                *handler_va = (uint64_t)UK_PE_ARM64_BASE + hrva;
                *hdata_va = (uint64_t)UK_PE_ARM64_BASE +
                            codes_end + 4u;
            }
            if (unwind_interpret(c, up + 4, ucnt, sp_cur, ctx,
                                 &sp_cur) != 0)
                return -1;
            done = 1;
        }
        if (!done) return -1;
    }
    *estab_va = sp_orig;
    wr64(c->mem + ctx + 0x100, sp_cur);
    wr64(c->mem + ctx + 0x108, rd64(c->mem + ctx + 0xf8));
    return 0;
}

/* phase14 SEH scope 表解释面 (__C_specific_handler 形,
 * 公开 scope 布局 clean-room): handler data 首 DWORD
 * count 1..64 认领 scope 形, 随后 count 条 16B 记录
 * {Begin,End,Handler,Jump} (RVA): 区间须落函数内
 * begin<end; Handler=1 执行 Jump, Handler>1 且 Jump=0
 * 为 finally, Handler>1 且 Jump!=0 为 filter+handler 块;
 * 地址 4 对齐落镜像内。回 1 合法 scope 表 (count/records
 * 回填), 0 非 scope 形 (count 0/>64, 旧任意 handler data
 * 面保留), -1 认领形畸形响亮拒。 */
static int seh_scope_parse(uk_pe_arm64_ctx *c, int idx,
                           uint64_t hdata_va, uint32_t *count_out,
                           const uint8_t **recs_out) {
    if (hdata_va < UK_PE_ARM64_BASE ||
        hdata_va + 4 > (uint64_t)UK_PE_ARM64_BASE +
                            c->info->size_of_image)
        return 0;
    const uint8_t *hp = c->mem + hdata_va;
    uint32_t count = rd32(hp);
    if (!count || count > 64) return 0;
    uint64_t bytes = 4ull + (uint64_t)count * 16u;
    if (hdata_va + bytes > (uint64_t)UK_PE_ARM64_BASE +
                               c->info->size_of_image)
        return -1;
    int ridx = rtf_resolve(idx);
    if (ridx < 0) return -1;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *r = hp + 4 + i * 16u;
        uint32_t begin = rd32(r), end = rd32(r + 4);
        uint32_t handler = rd32(r + 8), jump = rd32(r + 12);
        if (begin >= end || begin < g_rtf[ridx].begin ||
            end > g_rtf[ridx].end)
            return -1;
        if (handler == 1) {
            if (!jump) return -1;
        } else if (!handler || (handler & 3u) ||
                   handler >= c->info->size_of_image) {
            return -1;
        }
        if (jump && ((jump & 3u) ||
                     jump >= c->info->size_of_image))
            return -1;
    }
    *count_out = count;
    *recs_out = hp + 4;
    return 1;
}

/* phase15 scope 嵌套内层优先序: 区间宽升序, 同宽保表序
 * (稳定插入排序, count<=64)。RaiseException 分发与
 * UnwindEx finally 共用同源序。 */
static void seh_scope_order15(const uint8_t *recs, uint32_t count,
                              uint32_t *order) {
    for (uint32_t i = 0; i < count; i++) order[i] = i;
    for (uint32_t i = 1; i < count; i++) {
        uint32_t v = order[i];
        uint32_t vw = rd32(recs + v * 16u + 4) -
                      rd32(recs + v * 16u);
        uint32_t j = i;
        while (j > 0) {
            uint32_t u = order[j - 1];
            uint32_t uw = rd32(recs + u * 16u + 4) -
                          rd32(recs + u * 16u);
            if (uw <= vw) break;
            order[j] = u; j--;
        }
        order[j] = v;
    }
}

/* phase15 RtlUnwindEx 展开期 termination handler 面:
 * 帧 handler 带 UHANDLER 时, scope 形只跑覆盖 pc 的
 * finally (内层优先, except/filter/jump 展开期不跑),
 * 非 scope 形四参真跑 handler 本体; EHANDLER-only 不调。
 * rec 为带 EXCEPTION_UNWINDING 的记录副本, estab=展开前
 * Sp, dispatcher 同 RaiseException 形。回 0 正常 (含无
 * termination 面), 1 进程退出传播, -1 畸形 scope 响亮停,
 * 2 phase19 collided pending (finally 内抛新异常未处理,
 * 展开须放弃由调用方传播)。 */
static int unwind_termination15(uk_pe_arm64_ctx *c, int idx,
                                uint32_t pc_rva, uint64_t sp,
                                uint64_t ctx, uint64_t rec) {
    uint64_t handler_va = 0, hdata_va = 0;
    uint32_t flags15 = 0;
    if (rtf_handler15(c, idx, &handler_va, &hdata_va, &flags15))
        return 0;               /* 坏表由展开面响亮失败 */
    if (!handler_va || !(flags15 & 2u)) return 0;
    uint32_t scope_count = 0;
    const uint8_t *scope_recs = NULL;
    int scope = seh_scope_parse(c, idx, hdata_va, &scope_count,
                                &scope_recs);
    if (scope < 0) return -1;
    uint64_t disp = bump_alloc(c, 0x50 + 16);
    if (!disp) { g_proc_exit = 1; g_proc_exit_code = 126; return 1; }
    uint64_t estab = disp + 0x50;
    wr64(c->mem + estab, sp);   /* 帧标记槽记展开前 Sp */
    uint64_t fentry = (uint64_t)UK_PE_ARM64_BASE + g_pdata_rva +
                      (uint32_t)idx * g_pdata_stride;
    wr64(c->mem + disp, (uint64_t)UK_PE_ARM64_BASE + pc_rva);
    wr64(c->mem + disp + 8, UK_PE_ARM64_BASE);
    wr64(c->mem + disp + 0x10, fentry);
    wr64(c->mem + disp + 0x18, sp);
    wr64(c->mem + disp + 0x28, ctx);
    wr64(c->mem + disp + 0x30, handler_va);
    wr64(c->mem + disp + 0x38, hdata_va);
    /* phase26: termination finally 第五参 EXCEPTION_POINTERS*
     * (ptrs[0]=UNWINDING 记录副本, ptrs[1]=ctx 同源) */
    uint64_t ptrs26 = bump_alloc(c, 16);
    if (!ptrs26) { g_proc_exit = 1; g_proc_exit_code = 126; return 1; }
    wr64(c->mem + ptrs26, rec);
    wr64(c->mem + ptrs26 + 8, ctx);
    uint64_t args[5] = { rec, sp, ctx, disp, ptrs26 };
    uint64_t ret = 0;
    if (scope == 1) {
        uint32_t order[64];
        seh_scope_order15(scope_recs, scope_count, order);
        for (uint32_t oi = 0; oi < scope_count; oi++) {
            const uint8_t *r = scope_recs + order[oi] * 16u;
            if (pc_rva < rd32(r) || pc_rva >= rd32(r + 4))
                continue;
            if (rd32(r + 12)) continue;    /* except 展开期不跑 */
            g_term_depth19++;              /* phase19 collided 面 */
            int crc19 = call_guest_args(
                c, (uint64_t)UK_PE_ARM64_BASE + rd32(r + 8),
                args, 5, &ret); /* phase26 */
            g_term_depth19--;
            if (crc19 != 0 || g_proc_exit ||
                g_exit_thread24.active) return 1; /* ph24 */
            if (g_collided19.active) return 2;
        }
        return 0;
    }
    g_term_depth19++;                      /* phase19 同上 */
    int crc19 = call_guest_args(c, handler_va, args, 5, &ret); /* ph26 */
    g_term_depth19--;
    if (crc19 != 0 || g_proc_exit ||
                g_exit_thread24.active) return 1; /* ph24 */
    if (g_collided19.active) return 2;
    return 0;
}

int32_t uk_pe_arm64_trap(void *opaque, uint64_t *x, uint64_t pc,
                         uint32_t *nzcv, int *halt, int *exitcode) {
    (void)opaque; (void)pc;
    uk_pe_arm64_ctx *c = g_ctx;
    if (!c || !c->info) return 0;
    uint64_t id = x[16];
    /* phase5 线程跳板返回哨兵: 入口返回值 x0 为退出码 */
    if (id == THREAD_RET_SENTINEL && g_thread_depth > 0) {
        g_sentinel_ret24 = x[0];   /* phase24 返回全宽 */
        *halt = 1; *exitcode = (int)(x[0] & 0xff);
        return 1;
    }
    if (id >= (uint64_t)c->info->nstub) return 0;
    const char *fn = c->info->stub_name[id];
    c->stub_calls++;
    if (!c->info->stub_known[id]) {
        c->unknown_calls++;
        snprintf(c->last_unknown, sizeof(c->last_unknown), "%s!%s",
                 c->info->stub_dll[id], fn);
        fprintf(stderr, "pe-arm64: 未实现 Win32 函数 %s 被调用, "
                        "响亮停机 (exit 126)\n", c->last_unknown);
        if (g_thread_depth > 0) {
            g_proc_exit = 1; g_proc_exit_code = 126;
        }
        *halt = 1; *exitcode = 126;
        return 1;
    }
    if (!strcmp(fn, "ExitProcess")) {
        if (g_thread_depth > 0) {
            g_proc_exit = 1;
            g_proc_exit_code = (uint32_t)(x[0] & 0xff);
        }
        *halt = 1; *exitcode = (int)(x[0] & 0xff);
        return 1;
    }
    if (!strcmp(fn, "ExitThread")) {
        /* phase24: 嵌套运行内挂 pending 逐层传播至所属
         * thread_run/池边界消费 (见 g_exit_thread24 注释);
         * 主线程直调按进程退出面 (末线程语义登记) */
        if (g_thread_depth > 0) {
            g_exit_thread24.active = 1;
            g_exit_thread24.code = (uint32_t)x[0];
            g_exit_thread24.entry_depth = g_entry_depth22;
            g_exit_thread24.pool_target25 = 0; /* phase25 */
        }
        *halt = 1; *exitcode = (int)(x[0] & 0xff);
        return 1;
    }
    if (!strcmp(fn, "GetStdHandle")) {
        if (x[0] == STD_INPUT_HANDLE || x[0] == STD_OUTPUT_HANDLE ||
            x[0] == STD_ERROR_HANDLE)
            x[0] = x[0];               /* 伪句柄原样 */
        else { c->last_error = WIN_ERROR_INVALID_HANDLE;
               x[0] = (uint64_t)-1; }
        return 1;
    }
    if (!strcmp(fn, "WriteFile") || !strcmp(fn, "WriteConsoleA") ||
        !strcmp(fn, "WriteConsoleW") || !strcmp(fn, "ReadFile")) {
        int is_write = strcmp(fn, "ReadFile") != 0;
        int fd = x[0] == STD_ERROR_HANDLE ? 2 :
                 x[0] == STD_INPUT_HANDLE ? 0 :
                 x[0] == STD_OUTPUT_HANDLE ? 1 : handle_fd(c, x[0]);
        if (fd < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        uint64_t ga = x[1], len = x[2], done_va = x[3];
        if (strcmp(fn, "WriteConsoleW") == 0) len *= 2;
        if (!guest_ok(c, ga, len)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        ssize_t r = is_write ? write(fd, c->mem + ga, (size_t)len)
                             : read(fd, c->mem + ga, (size_t)len);
        if (r < 0) {
            c->last_error = errno > 0 ? (uint32_t)errno : 5;
            x[0] = 0; return 1;
        }
        if (done_va && guest_ok(c, done_va, 4))
            wr32(c->mem + done_va, (uint32_t)r);
        /* phase32 I/O 账本: 成功读/写操作与传输字节 */
        g_io32[is_write ? 1 : 0]++;
        g_io32[is_write ? 4 : 3] += (uint64_t)r;
        x[0] = 1;
        return 1;
    }
    if (!strcmp(fn, "GetLastError")) { x[0] = c->last_error; return 1; }
    if (!strcmp(fn, "SetLastError")) { c->last_error = (uint32_t)x[0];
                                       x[0] = 0; return 1; }
    if (!strcmp(fn, "GetCurrentProcessId")) { x[0] = 1000; return 1; }
    if (!strcmp(fn, "GetCurrentThreadId")) {
        x[0] = g_cur_tid ? g_cur_tid : 1000; return 1;
    }
    if (!strcmp(fn, "GetCurrentProcess")) {
        x[0] = (uint64_t)-1; return 1;   /* phase7 伪句柄 */
    }
    if (!strcmp(fn, "GetCurrentThread")) {
        x[0] = (uint64_t)-2; return 1;   /* 伪句柄 */
    }
    if (!strcmp(fn, "GetCommandLineA")) {
        x[0] = c->info->peb_va + 256; return 1;
    }
    if (!strcmp(fn, "GetCommandLineW")) {
        x[0] = c->info->peb_va + 768; return 1;
    }
    if (!strcmp(fn, "GetModuleHandleA") ||
        !strcmp(fn, "GetModuleHandleW") ||
        !strcmp(fn, "LoadLibraryA") || !strcmp(fn, "LoadLibraryW")) {
        int wide = fn[strlen(fn) - 1] == 'W';
        char name[128];
        if (!x[0]) { x[0] = UK_PE_ARM64_BASE; return 1; }
        if (guest_str(c, x[0], name, sizeof(name), wide) < 0 ||
            !dll_known(c, name)) {
            c->last_error = WIN_ERROR_MOD_NOT_FOUND; x[0] = 0;
            return 1;
        }
        x[0] = PSEUDO_KERNEL32;
        return 1;
    }
    if (!strcmp(fn, "FreeLibrary")) { x[0] = 1; return 1; }
    if (!strcmp(fn, "GetProcAddress")) {
        /* phase4: 自有模块 (x0=guest 基址) 走导出目录解析
         * (名/序号双形, forwarder 响亮 err127 不冒充真 DLL);
         * 伪 kernel32 句柄走导入桩目录; 未知模块 err126。 */
        if (x[0] == UK_PE_ARM64_BASE) {
            uint32_t idx;
            if (x[1] >> 16 == 0) {     /* 序号形 */
                if (x[1] < g_export_base ||
                    x[1] - g_export_base >= g_nexport) {
                    c->last_error = WIN_ERROR_PROC_NOT_FOUND;
                    x[0] = 0; return 1;
                }
                idx = (uint32_t)(x[1] - g_export_base);
            } else {
                char name[128];
                if (guest_str(c, x[1], name, sizeof(name), 0) < 0) {
                    c->last_error = WIN_ERROR_PROC_NOT_FOUND;
                    x[0] = 0; return 1;
                }
                idx = g_nexport;
                for (uint32_t i = 0; i < g_nexport; i++)
                    if (g_export[i].name[0] &&
                        !strcmp(g_export[i].name, name))
                        idx = i;
                if (idx >= g_nexport) {
                    c->last_error = WIN_ERROR_PROC_NOT_FOUND;
                    x[0] = 0; return 1;
                }
            }
            if (g_export[idx].forwarder || !g_export[idx].rva) {
                /* 转发导出需真 DLL 加载, 未做响亮登记 */
                c->last_error = WIN_ERROR_PROC_NOT_FOUND;
                x[0] = 0; return 1;
            }
            x[0] = UK_PE_ARM64_BASE + g_export[idx].rva;
            return 1;
        }
        /* 模块 0 为历史兼容面 (旧面忽略模块参) 走桩目录登记 */
        if (x[0] != PSEUDO_KERNEL32 && x[0] != 0) {
            c->last_error = WIN_ERROR_MOD_NOT_FOUND; x[0] = 0;
            return 1;
        }
        char name[128];
        if (x[1] >> 16 == 0) {         /* 桩面序号形: 不冒充 */
            c->last_error = WIN_ERROR_PROC_NOT_FOUND; x[0] = 0;
            return 1;
        }
        if (guest_str(c, x[1], name, sizeof(name), 0) < 0) {
            c->last_error = WIN_ERROR_PROC_NOT_FOUND; x[0] = 0;
            return 1;
        }
        for (int i = 0; i < c->info->nstub; i++)
            if (!strcmp(c->info->stub_name[i], name)) {
                x[0] = c->info->stub_base + (uint32_t)i * 16u;
                return 1;
            }
        c->last_error = WIN_ERROR_PROC_NOT_FOUND; x[0] = 0;
        return 1;
    }
    /* ---- phase4 环境面分发 ---- */
    if (!strcmp(fn, "GetEnvironmentVariableA") ||
        !strcmp(fn, "GetEnvironmentVariableW")) {
        int wide = fn[strlen(fn) - 1] == 'W';
        char name[64];
        if (guest_str(c, x[0], name, sizeof(name), wide) <= 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        for (int i = 0; i < g_nenv; i++)
            if (!strcasecmp(g_env[i].name, name)) {
                uint64_t need = strlen(g_env[i].value) + 1;
                if (x[2] < need) { x[0] = need; return 1; }
                if (!guest_ok(c, x[1], need * (wide ? 2 : 1))) {
                    c->last_error = 87; x[0] = 0; return 1;
                }
                if (wide) {
                    for (uint64_t j = 0; j < need; j++) {
                        c->mem[x[1] + j * 2] =
                            (uint8_t)g_env[i].value[j];
                        c->mem[x[1] + j * 2 + 1] = 0;
                    }
                } else {
                    memcpy(c->mem + x[1], g_env[i].value, need);
                }
                x[0] = need - 1; return 1;
            }
        c->last_error = 203;           /* ERROR_ENVVAR_NOT_FOUND */
        x[0] = 0; return 1;
    }
    if (!strcmp(fn, "SetEnvironmentVariableA") ||
        !strcmp(fn, "SetEnvironmentVariableW")) {
        int wide = fn[strlen(fn) - 1] == 'W';
        char name[64], value[512]; /* phase9 cap511 */
        if (guest_str(c, x[0], name, sizeof(name), wide) <= 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        if (!x[1]) {                   /* NULL 值删变量 */
            for (int i = 0; i < g_nenv; i++)
                if (!strcasecmp(g_env[i].name, name)) {
                    g_env[i] = g_env[--g_nenv];
                    break;
                }
            x[0] = 1; return 1;
        }
        if (guest_str(c, x[1], value, sizeof(value), wide) < 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        for (int i = 0; i < g_nenv; i++)
            if (!strcasecmp(g_env[i].name, name)) {
                snprintf(g_env[i].value, 512, "%s", value);
                x[0] = 1; return 1;
            }
        if (g_nenv >= 32) {
            c->last_error = WIN_ERROR_NOT_ENOUGH_MEMORY;
            x[0] = 0; return 1;
        }
        snprintf(g_env[g_nenv].name, 64, "%s", name);
        snprintf(g_env[g_nenv++].value, 512, "%s", value);
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "VirtualAlloc") || !strcmp(fn, "HeapAlloc")) {
        uint64_t size = fn[0] == 'V' ? x[1] : x[2];
        uint64_t at = bump_alloc(c, size);
        if (!at) c->last_error = WIN_ERROR_NOT_ENOUGH_MEMORY;
        x[0] = at;
        return 1;
    }
    if (!strcmp(fn, "VirtualFree") || !strcmp(fn, "HeapFree")) {
        x[0] = 1;      /* bump 面不回收, 登记 (phase1) */
        return 1;
    }
    if (!strcmp(fn, "GetProcessHeap")) { x[0] = 0x70001000ull; return 1; }
    if (!strcmp(fn, "Sleep")) { x[0] = 0; return 1; }
    if (!strcmp(fn, "GetTickCount") || !strcmp(fn, "GetTickCount64")) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        x[0] = (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        if (fn[12] == 0) x[0] &= 0xffffffffu;
        return 1;
    }
    if (!strcmp(fn, "QueryPerformanceFrequency")) {
        if (guest_ok(c, x[0], 8)) wr64(c->mem + x[0], 10000000ull);
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "QueryPerformanceCounter")) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (guest_ok(c, x[0], 8))
            wr64(c->mem + x[0],
                 ((uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec) / 100);
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "lstrlenA") || !strcmp(fn, "lstrlenW")) {
        char tmp[1024];
        int r = guest_str(c, x[0], tmp, sizeof(tmp), fn[7] == 'W');
        x[0] = r < 0 ? 0 : (uint64_t)r;
        return 1;
    }
    if (!strcmp(fn, "IsDebuggerPresent")) { x[0] = 0; return 1; }
    /* ---- phase5 线程面分发 ---- */
    if (!strcmp(fn, "CreateThread")) {
        /* x0=sec x1=stackSize x2=proc x3=param x4=flags x5=tidOut */
        uint64_t proc = x[2], flags = x[4];
        if (!proc || (proc & 3) || !guest_ok(c, proc, 4) ||
            proc < UK_PE_ARM64_BASE || proc >= c->info->peb_va ||
            (flags & ~0x10004ull)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t stack_size = x[1] ? x[1] : 262144;
        if (stack_size < 16384) stack_size = 16384;
        if (stack_size > 1048576) {
            c->last_error = WIN_ERROR_NOT_ENOUGH_MEMORY;
            x[0] = 0; return 1;
        }
        int slot = -1;
        for (int i = 0; i < 16; i++)
            if (!g_thread[i].used) { slot = i; break; }
        uint64_t stack = slot >= 0 ? bump_alloc(c, stack_size) : 0;
        if (slot < 0 || !stack) {
            c->last_error = slot < 0 ? 4
                                     : WIN_ERROR_NOT_ENOUGH_MEMORY;
            x[0] = 0; return 1;
        }
        memset(&g_thread[slot], 0, sizeof(g_thread[slot]));
        g_thread[slot].used = 1;
        g_thread[slot].tid = g_next_tid++;
        g_thread[slot].proc = proc;
        g_thread[slot].param = x[3];
        g_thread[slot].stack_base = stack;
        g_thread[slot].stack_size = stack_size;
        g_thread[slot].suspend_count = (flags & 4) ? 1 : 0;
        g_thread[slot].create_ft31 = filetime_now31(); /* ph31 */
        g_thread_ref[slot] = 1;        /* phase7 句柄引用计数 */
        if (x[5] && guest_ok(c, x[5], 4))
            wr32(c->mem + x[5], g_thread[slot].tid);
        uint64_t handle = thread_handle_new(slot);
        if (!handle) {
            g_thread[slot].used = 0; g_thread_ref[slot] = 0;
            c->last_error = 4; x[0] = 0; return 1;
        }
        if (!g_thread[slot].suspend_count)
            thread_run(c, slot);       /* 同步真跑登记 */
        if (g_proc_exit || g_exit_thread24.active) { /* ph24 */
            *halt = 1; *exitcode = exit_code24();
            return 1;
        }
        if (g_collided19.active) {
            /* phase22: 回调/分发/termination 内建线程抛
             * pending, 哨兵停外层嵌套运行待边界处置 */
            *halt = 1; *exitcode = 0x7e;
            return 1;
        }
        if (ancestor_fire27(halt, exitcode)) return 1; /* ph27 */
        c->last_error = 0;
        x[0] = handle;
        return 1;
    }
    if (!strcmp(fn, "WaitForSingleObject")) {
        /* phase6: 线程/事件/mutex/semaphore 统一等待面 */
        int abandoned = 0;
        int sig = wait_signaled(x[0], &abandoned);
        if (sig < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0xffffffffull; return 1;   /* WAIT_FAILED */
        }
        if (sig) {
            wait_consume(x[0]);
            x[0] = abandoned ? 0x80 : 0;      /* WAIT_ABANDONED */
            return 1;
        }
        if ((uint32_t)x[1] != 0xffffffffu) {
            x[0] = 258; return 1;   /* WAIT_TIMEOUT, 同步模型不真等 */
        }
        /* 同步模型: INFINITE 未信号无他线程可信号, 不假死响亮 */
        fprintf(stderr, "pe-arm64: WaitForSingleObject INFINITE "
                        "等待未信号对象 (同步模型无真并发), "
                        "WAIT_FAILED 登记\n");
        c->last_error = 87; x[0] = 0xffffffffull; return 1;
    }
    if (!strcmp(fn, "GetExitCodeThread")) {
        if (x[0] == (uint64_t)-2) { /* phase25 伪句柄 */
            if (!guest_ok(c, x[1], 4)) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            wr32(c->mem + x[1], 259); /* STILL_ACTIVE */
            x[0] = 1; return 1;
        }
        int slot = thread_slot(x[0]);
        if (slot < 0 || !guest_ok(c, x[1], 4)) {
            c->last_error = slot < 0 ? WIN_ERROR_INVALID_HANDLE : 87;
            x[0] = 0; return 1;
        }
        wr32(c->mem + x[1], g_thread[slot].done
                                ? g_thread[slot].exit_code : 259);
        x[0] = 1; return 1;
    }
    /* ---- phase29 线程/进程身份面分发 ----
     * GetThreadId: -2 回当前 tid, 真线程句柄 (含主线程
     * 复制句柄/已结束线程) 回槽 tid; 进程句柄/坏/已关
     * 回 0+err6。GetProcessId: -1/真进程句柄回 1000
     * (同 GetCurrentProcessId), 线程句柄/坏/已关回
     * 0+err6。GetExitCodeProcess: -1/真进程句柄回
     * STILL_ACTIVE 259 (调用方在进程内恒运行中), 坏
     * 出参 err87, 跨类/坏句柄 err6。同步模型登记。 */
    if (!strcmp(fn, "GetThreadId")) {
        if (x[0] == (uint64_t)-2) {
            x[0] = g_cur_tid ? g_cur_tid : 1000; return 1;
        }
        int slot = thread_slot(x[0]);
        if (slot < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        x[0] = g_thread[slot].tid; return 1;
    }
    if (!strcmp(fn, "GetProcessId")) {
        if (x[0] == (uint64_t)-1 || proc_handle_ok28(x[0])) {
            x[0] = 1000; return 1;
        }
        c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
        return 1;
    }
    if (!strcmp(fn, "GetExitCodeProcess")) {
        if (x[0] != (uint64_t)-1 && !proc_handle_ok28(x[0])) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        if (!x[1] || !guest_ok(c, x[1], 4)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        wr32(c->mem + x[1], 259); /* STILL_ACTIVE */
        x[0] = 1; return 1;
    }
    /* ---- phase30 按 id 开句柄面分发 ----
     * OpenThread(access, inherit, tid): tid1000 主线程槽,
     * 在册线程槽 (挂起关原句柄后仍可重开, 已结束句柄
     * 存活期可再开, 全关释放后) 回独立真句柄引用计数++;
     * 坏 tid 回 NULL+err87。OpenProcess(access, inherit,
     * pid): pid1000 回真进程句柄, 坏 pid NULL+err87。
     * GetProcessIdOfThread: -2/真线程句柄回 1000, 跨类/
     * 坏/已关回 0+err6。访问掩码/继承未建模登记 (同
     * DuplicateHandle 口径), 同步模型不冒充真并发。 */
    if (!strcmp(fn, "OpenThread")) {
        uint32_t tid = (uint32_t)x[2];
        int slot = -1;
        if (tid == 1000)
            slot = main_slot28();
        else
            for (int i = 0; i < 16; i++)
                if (g_thread[i].used && g_thread[i].tid == tid) {
                    slot = i; break;
                }
        if (slot < 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t handle = thread_handle_new(slot);
        if (!handle) {
            c->last_error = 4; x[0] = 0; return 1;
        }
        g_thread_ref[slot]++;
        g_thread[slot].closed = 0;
        c->last_error = 0; x[0] = handle; return 1;
    }
    if (!strcmp(fn, "OpenProcess")) {
        if ((uint32_t)x[2] != 1000) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t handle = proc_handle_new28();
        if (!handle) {
            c->last_error = 4; x[0] = 0; return 1;
        }
        c->last_error = 0; x[0] = handle; return 1;
    }
    if (!strcmp(fn, "GetProcessIdOfThread")) {
        if (x[0] == (uint64_t)-2 || thread_slot(x[0]) >= 0) {
            x[0] = 1000; return 1;
        }
        c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
        return 1;
    }
    /* ---- phase31 线程/进程时间面分发 ----
     * GetThreadTimes/GetProcessTimes(handle, creation, exit,
     * kernel, user) 四 FILETIME 出参。进程/主线程创建同源
     * (arm 时刻) 稳定, 退出恒 0 (调用方在进程内); 线程
     * 创建为 CreateThread 时刻, 挂起未跑退出/内核/用户
     * 恒 0, 跑完退出>=创建且 CPU 入账重复查询稳定;
     * 运行中自查退出 0、CPU 含本次运行已耗差分。跨类/
     * 坏/已关句柄 err6 先行, 空/越界出参 err87 全校验
     * 后才写不半写。CPU 为宿主 rusage 差分模型账本
     * (见 filetime_now31 注释), 同步模型不冒充真并发。 */
    if (!strcmp(fn, "GetThreadTimes") ||
        !strcmp(fn, "GetProcessTimes")) {
        int is_thread31 = fn[3] == 'T';
        int slot = -1;
        if (is_thread31) {
            if (x[0] == (uint64_t)-2) {
                if (!g_cur_tid || g_cur_tid == 1000)
                    slot = main_slot28();
                else
                    for (int i = 0; i < 16; i++)
                        if (g_thread[i].used &&
                            g_thread[i].running27 &&
                            g_thread[i].tid == g_cur_tid) {
                            slot = i; break;
                        }
            } else
                slot = thread_slot(x[0]);
            if (slot < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE;
                x[0] = 0; return 1;
            }
        } else if (x[0] != (uint64_t)-1 &&
                   !proc_handle_ok28(x[0])) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        for (int i = 1; i <= 4; i++)
            if (!x[i] || !guest_ok(c, x[i], 8)) {
                c->last_error = 87; x[0] = 0; return 1;
            }
        uint64_t create31, exit31, kern31, user31;
        if (!is_thread31 || slot == MAIN_SLOT28) {
            if (!g_proc_create_ft31)
                g_proc_create_ft31 = filetime_now31();
            create31 = g_proc_create_ft31;
            exit31 = 0;
            rusage_self31(&kern31, &user31);
        } else {
            create31 = g_thread[slot].create_ft31;
            exit31 = g_thread[slot].done
                         ? g_thread[slot].exit_ft31 : 0;
            kern31 = g_thread[slot].kern31;
            user31 = g_thread[slot].user31;
            if (g_thread[slot].running27) {
                uint64_t k31, u31;
                rusage_self31(&k31, &u31);
                if (k31 > g_thread[slot].run_kern0_31)
                    kern31 += k31 - g_thread[slot].run_kern0_31;
                if (u31 > g_thread[slot].run_user0_31)
                    user31 += u31 - g_thread[slot].run_user0_31;
            }
        }
        wr64(c->mem + x[1], create31);
        wr64(c->mem + x[2], exit31);
        wr64(c->mem + x[3], kern31);
        wr64(c->mem + x[4], user31);
        c->last_error = 0; x[0] = 1; return 1;
    }
    /* ---- phase32 系统时间/进程 I/O 计数面分发 ----
     * GetSystemTimes(idle, kernel, user) 三 FILETIME 出参,
     * NULL 跳过该面 (公开 ABI 形), 非空越界 err87 全校验
     * 后才写不半写; 内核含空闲、重复查询单调 (账本口径
     * 见 system_times32)。GetProcessIoCounters(handle,
     * IO_COUNTERS 48B 六字段): -1/真进程句柄同源, 跨类/
     * 坏/已关句柄 err6 先行, 空/越界出参 err87 不半写;
     * 计数只计 PE 文件面成功操作 (见 g_io32 注释登记)。 */
    if (!strcmp(fn, "GetSystemTimes")) {
        for (int i = 0; i < 3; i++)
            if (x[i] && !guest_ok(c, x[i], 8)) {
                c->last_error = 87; x[0] = 0; return 1;
            }
        uint64_t idle32, kern32, user32;
        system_times32(&idle32, &kern32, &user32);
        if (x[0]) wr64(c->mem + x[0], idle32);
        if (x[1]) wr64(c->mem + x[1], kern32);
        if (x[2]) wr64(c->mem + x[2], user32);
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "GetProcessIoCounters")) {
        if (x[0] != (uint64_t)-1 && !proc_handle_ok28(x[0])) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        if (!x[1] || !guest_ok(c, x[1], 48)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        for (int i = 0; i < 6; i++)
            wr64(c->mem + x[1] + (uint64_t)i * 8, g_io32[i]);
        c->last_error = 0; x[0] = 1; return 1;
    }
    /* ---- phase33 进程内存/系统性能面分发 ----
     * GetProcessMemoryInfo/K32 形 (handle, PMC, cb): cb>=72
     * 填 PROCESS_MEMORY_COUNTERS (cb 回填 72), cb>=80 填
     * EX 形 PrivateUsage (cb 回填 80); cb<72/空/越界出参
     * err87 全校验后才写不半写, 跨类/坏/已关句柄 err6
     * 先行。GetPerformanceInfo/K32 形 (PERF, cb): cb>=104
     * 填 PERFORMANCE_INFORMATION (页数口径, PageSize
     * 字节), cb 过小/空/越界 err87 不半写。账本源与
     * 近似口径见 process_memory33/performance33 登记,
     * 同步模型不冒充真并发。 */
    if (!strcmp(fn, "GetProcessMemoryInfo") ||
        !strcmp(fn, "K32GetProcessMemoryInfo")) {
        if (x[0] != (uint64_t)-1 && !proc_handle_ok28(x[0])) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        uint32_t cb33 = (uint32_t)x[2];
        uint32_t fill33 = cb33 >= 80 ? 80 : 72;
        if (cb33 < 72 || !x[1] || !guest_ok(c, x[1], fill33)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t mem33[10];
        process_memory33(mem33);
        wr32(c->mem + x[1], fill33);
        wr32(c->mem + x[1] + 4, (uint32_t)mem33[0]);
        for (int i = 1; i < 9; i++)
            wr64(c->mem + x[1] + 8 + (uint64_t)(i - 1) * 8,
                 mem33[i]);
        if (fill33 == 80)
            wr64(c->mem + x[1] + 72, mem33[9]);
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "GetPerformanceInfo") ||
        !strcmp(fn, "K32GetPerformanceInfo")) {
        if ((uint32_t)x[1] < 104 || !x[0] ||
            !guest_ok(c, x[0], 104)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t perf33[10];
        uint32_t cnt33[3];
        performance33(perf33, cnt33);
        wr32(c->mem + x[0], 104);
        wr32(c->mem + x[0] + 4, 0);
        for (int i = 0; i < 10; i++)
            wr64(c->mem + x[0] + 8 + (uint64_t)i * 8, perf33[i]);
        for (int i = 0; i < 3; i++)
            wr32(c->mem + x[0] + 88 + (uint64_t)i * 4, cnt33[i]);
        c->last_error = 0; x[0] = 1; return 1;
    }
    /* ---- phase34 全局内存状态面分发 ----
     * GlobalMemoryStatusEx(MEMORYSTATUSEX 64B): 调用方
     * dwLength 须精确 64 (公开 ABI 形), 不符/空/越界
     * err87 全校验后才写不半写; 负载百分比/物理/页面
     * 文件源宿主 meminfo, 虚拟面 guest VA 账本, 扩展
     * 虚拟保留 0 (见 global_memory34 登记)。
     * GetPhysicallyInstalledSystemMemory(&kb): 已装物理
     * 内存 KB 与 MemTotal 同源, 空/越界 err87 不半写。 */
    if (!strcmp(fn, "GlobalMemoryStatusEx")) {
        if (!x[0] || !guest_ok(c, x[0], 64) ||
            rd32(c->mem + x[0]) != 64) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t gm34[7], inst34;
        uint32_t load34;
        global_memory34(c, gm34, &load34, &inst34);
        wr32(c->mem + x[0], 64);
        wr32(c->mem + x[0] + 4, load34);
        for (int i = 0; i < 7; i++)
            wr64(c->mem + x[0] + 8 + (uint64_t)i * 8, gm34[i]);
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "GetPhysicallyInstalledSystemMemory")) {
        if (!x[0] || !guest_ok(c, x[0], 8)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t gm34[7], inst34;
        uint32_t load34;
        global_memory34(c, gm34, &load34, &inst34);
        wr64(c->mem + x[0], inst34);
        c->last_error = 0; x[0] = 1; return 1;
    }
    /* ---- phase35 系统信息面分发 ----
     * GetSystemInfo/GetNativeSystemInfo(SYSTEM_INFO 48B):
     * 公开形为 void 返回, 成功 x[0]=0/last_error=0;
     * 空/越界出参模型面 err87 全校验后才写不半写
     * (真 Windows 为访问违例, 模型偏差登记); 两形
     * 同源 (无 WOW64 层, 见 system_info35 登记)。 */
    if (!strcmp(fn, "GetSystemInfo") ||
        !strcmp(fn, "GetNativeSystemInfo")) {
        if (!x[0] || !guest_ok(c, x[0], 48)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint32_t si35[6];
        uint64_t sp35[3];
        system_info35(c, si35, sp35);
        wr32(c->mem + x[0], si35[5]);
        wr32(c->mem + x[0] + 4, si35[0]);
        wr64(c->mem + x[0] + 8, sp35[0]);
        wr64(c->mem + x[0] + 16, sp35[1]);
        wr64(c->mem + x[0] + 24, sp35[2]);
        wr32(c->mem + x[0] + 32, si35[1]);
        wr32(c->mem + x[0] + 36, si35[2]);
        wr32(c->mem + x[0] + 40, si35[3]);
        wr32(c->mem + x[0] + 44, si35[4]);
        c->last_error = 0; x[0] = 0; return 1;
    }
    /* ---- phase36 版本账本面分发 ----
     * GetVersionExA/W: dwOSVersionInfoSize 须精确为
     * 非EX/EX 公开尺寸, 不符/空/越界 err87 全校验后
     * 才写不半写; EX 尾字段仅 EX 形回填。
     * VerifyVersionInfoA/W(info, typeMask, condMask):
     * info 须 EX 尺寸; typeMask 未知位/选中字段条件
     * 为 0 err87; 不符回 0 err1150 (ERROR_OLD_WIN_
     * VERSION 公开值); 相符回 1。数值字段按
     * EQUAL/GREATER/GE/LESS/LE 比较, 套件按 AND/OR/
     * EQUAL 位面。VerSetConditionMask(mask,type,cond)
     * 按公开移位 (每字段 3 位) 纯函数回新掩码。 */
    if (!strcmp(fn, "GetVersionExA") ||
        !strcmp(fn, "GetVersionExW")) {
        int wide36 = fn[12] == 'W';
        uint32_t base36 = wide36 ? 276 : 148;
        uint32_t ex36 = wide36 ? 284 : 156;
        if (!x[0] || !guest_ok(c, x[0], 4)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint32_t sz36 = rd32(c->mem + x[0]);
        if ((sz36 != base36 && sz36 != ex36) ||
            !guest_ok(c, x[0], sz36)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        memset(c->mem + x[0], 0, sz36);
        wr32(c->mem + x[0], sz36);
        wr32(c->mem + x[0] + 4, VER36_MAJOR);
        wr32(c->mem + x[0] + 8, VER36_MINOR);
        wr32(c->mem + x[0] + 12, VER36_BUILD);
        wr32(c->mem + x[0] + 16, VER36_PLATFORM);
        /* CSD 空串已清零; EX 尾: SP 主/次 WORD, 套件
         * WORD, 产品/保留 BYTE (偏移 base36 起) */
        if (sz36 == ex36) {
            uint8_t *t36 = c->mem + x[0] + base36;
            t36[0] = 0; t36[1] = 0;       /* SP major */
            t36[2] = 0; t36[3] = 0;       /* SP minor */
            t36[4] = VER36_SUITE & 0xff;
            t36[5] = VER36_SUITE >> 8;
            t36[6] = VER36_PRODUCT;
            t36[7] = 0;
        }
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "VerifyVersionInfoA") ||
        !strcmp(fn, "VerifyVersionInfoW")) {
        int wide36 = fn[17] == 'W';
        uint32_t ex36 = wide36 ? 284 : 156;
        uint32_t base36 = wide36 ? 276 : 148;
        if (!x[0] || !guest_ok(c, x[0], ex36) ||
            rd32(c->mem + x[0]) != ex36 ||
            (x[1] & ~0xffull)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        const uint8_t *p36 = c->mem + x[0];
        /* 字段表: type 位 -> (账本值, 请求值, 移位) */
        uint32_t have36[8], want36[8];
        have36[0] = VER36_MINOR;
        want36[0] = rd32(p36 + 8);
        have36[1] = VER36_MAJOR;
        want36[1] = rd32(p36 + 4);
        have36[2] = VER36_BUILD;
        want36[2] = rd32(p36 + 12);
        have36[3] = VER36_PLATFORM;
        want36[3] = rd32(p36 + 16);
        have36[4] = 0;                    /* SP minor */
        want36[4] = rd16(p36 + base36 + 2);
        have36[5] = 0;                    /* SP major */
        want36[5] = rd16(p36 + base36);
        have36[6] = VER36_SUITE;
        want36[6] = rd16(p36 + base36 + 4);
        have36[7] = VER36_PRODUCT;
        want36[7] = p36[base36 + 6];
        for (int i = 0; i < 8; i++) {
            if (!(x[1] & (1ull << i))) continue;
            uint32_t cond36 =
                (uint32_t)((x[2] >> (i * 3)) & 7);
            int r36 = ver36_cmp(have36[i], want36[i], cond36);
            if (r36 < 0) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            if (!r36) {
                c->last_error = 1150; x[0] = 0; return 1;
            }
        }
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "VerSetConditionMask")) {
        uint64_t mask36 = x[0];
        for (int i = 0; i < 8; i++)
            if (x[1] & (1ull << i)) {
                mask36 &= ~(7ull << (i * 3));
                mask36 |= (x[2] & 7) << (i * 3);
            }
        x[0] = mask36; return 1;
    }
    /* ---- phase37 特性位/版本旧形/产品类型分发 ----
     * GetVersion(): NT 打包低字 minor<<8|major, 高字
     * build, 与 phase36 账本同源 (10.0.19041 ->
     * 0x4A61000A)。GetProductInfo(major,minor,spMaj,
     * spMin,pdwType): 仅模型版本 10.0 面相符回 1 写
     * PRODUCT_PROFESSIONAL(0x30), 非 10.0/空/越界
     * 出参回 0 err87 全校验后才写不半写 (账本口径:
     * 不冒充任意历史版本产品表)。IsProcessor-
     * FeaturePresent(feat): pf37 基线账本, 未宣告/
     * 未知恒 0 不伪造 MIDR 探测。 */
    if (!strcmp(fn, "GetVersion")) {
        x[0] = (VER36_BUILD << 16) | (VER36_MINOR << 8) |
               VER36_MAJOR;
        return 1;
    }
    if (!strcmp(fn, "GetProductInfo")) {
        if (x[0] != VER36_MAJOR || x[1] != VER36_MINOR ||
            !x[4] || !guest_ok(c, x[4], 4)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        wr32(c->mem + x[4], 0x30u);
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "IsProcessorFeaturePresent")) {
        x[0] = pf37_present(x[0]) ? 1 : 0;
        return 1;
    }
    /* ---- phase38 NT 原生版本面分发 ----
     * RtlGetVersion(info): RTL_OSVERSIONINFOW 276 /
     * EXW 284 尺寸精确校验, 相符回 STATUS_SUCCESS(0)
     * 按 phase36 账本回填 (EX 尾仅 EX 形), 错尺寸/
     * 空/越界回 STATUS_INVALID_PARAMETER(0xC000000D)
     * 全校验后才写不半写。RtlGetNtVersionNumbers
     * (pMajor,pMinor,pBuild): void, 三出参可空,
     * build 带公开 0xF0000000 标记形; 坏出参全校验
     * 后才写不半写 (模型口径登记, 真 NT 未定义)。 */
    if (!strcmp(fn, "RtlGetVersion")) {
        if (!x[0] || !guest_ok(c, x[0], 4)) {
            x[0] = 0xC000000Dull; return 1;
        }
        uint32_t sz38 = rd32(c->mem + x[0]);
        if ((sz38 != 276 && sz38 != 284) ||
            !guest_ok(c, x[0], sz38)) {
            x[0] = 0xC000000Dull; return 1;
        }
        memset(c->mem + x[0], 0, sz38);
        wr32(c->mem + x[0], sz38);
        wr32(c->mem + x[0] + 4, VER36_MAJOR);
        wr32(c->mem + x[0] + 8, VER36_MINOR);
        wr32(c->mem + x[0] + 12, VER36_BUILD);
        wr32(c->mem + x[0] + 16, VER36_PLATFORM);
        if (sz38 == 284) {
            uint8_t *t38 = c->mem + x[0] + 276;
            t38[4] = VER36_SUITE & 0xff;
            t38[5] = VER36_SUITE >> 8;
            t38[6] = VER36_PRODUCT;
        }
        x[0] = 0; return 1;
    }
    if (!strcmp(fn, "RtlGetNtVersionNumbers")) {
        for (int i = 0; i < 3; i++)
            if (x[i] && !guest_ok(c, x[i], 4))
                return 1;         /* 坏参不半写 */
        if (x[0]) wr32(c->mem + x[0], VER36_MAJOR);
        if (x[1]) wr32(c->mem + x[1], VER36_MINOR);
        if (x[2])
            wr32(c->mem + x[2], VER36_BUILD | 0xF0000000u);
        x[0] = 0; return 1;
    }
    if (!strcmp(fn, "ResumeThread") ||
        !strcmp(fn, "SuspendThread")) {
        if (x[0] == (uint64_t)-2) {    /* phase27 伪句柄账本 */
            int *cnt = cur_suspend27();
            if (!cnt) {
                c->last_error = 87;
                x[0] = 0xffffffffull; return 1;
            }
            int prev = *cnt;
            if (fn[0] == 'S') (*cnt)++;
            else if (prev > 0) (*cnt)--;
            x[0] = (uint32_t)prev; return 1;
        }
        int slot = thread_slot(x[0]);
        if (slot < 0 || g_thread[slot].done) {
            c->last_error = slot < 0 ? WIN_ERROR_INVALID_HANDLE : 5;
            x[0] = 0xffffffffull; return 1;
        }
        int prev = g_thread[slot].suspend_count;
        if (fn[0] == 'S') {
            g_thread[slot].suspend_count++;
        } else if (prev > 0 &&
                   --g_thread[slot].suspend_count == 0 &&
                   !g_thread[slot].running27) {
            /* phase27: 运行中自/祖先 Resume 归零只记账,
             * 不重跑入口; 未跑挂起线程归零真跑登记 */
            thread_run(c, slot);
            if (g_proc_exit || g_exit_thread24.active) { /* ph24 */
                *halt = 1; *exitcode = exit_code24();
                return 1;
            }
            if (g_collided19.active) {
                /* phase22: 同 CreateThread pending 哨兵面 */
                *halt = 1; *exitcode = 0x7e;
                return 1;
            }
            if (ancestor_fire27(halt, exitcode)) return 1;
        }
        x[0] = (uint32_t)prev; return 1;
    }
    if (!strcmp(fn, "TerminateThread")) {
        int slot = thread_slot(x[0]);
        int pseudo25 = x[0] == (uint64_t)-2;
        if (pseudo25 || (slot >= 0 && !g_thread[slot].done &&
                         g_thread[slot].tid == g_cur_tid)) {
            /* phase25 自终止同 ExitThread pending 传播;
             * 池回调真句柄终止排队线程不池边界消费 */
            if (g_thread_depth > 0) {
                g_exit_thread24.active = 1;
                g_exit_thread24.code = (uint32_t)x[1];
                g_exit_thread24.entry_depth = g_entry_depth22;
                g_exit_thread24.pool_target25 =
                    !pseudo25 && g_pool_depth25 > 0;
            }
            *halt = 1; *exitcode = (int)(x[1] & 0xff);
            return 1;
        }
        if (slot < 0 || g_thread[slot].done) {
            c->last_error = slot < 0 ? WIN_ERROR_INVALID_HANDLE : 5;
            x[0] = 0; return 1;
        }
        if (g_thread[slot].running27) {
            /* phase27: 终止运行中祖先挂 pending, 终止方
             * 续跑, 嵌套边界回祖先上下文时 halt 祖先;
             * 重复终止保首码登记 */
            if (!g_ancestor27.active) {
                g_ancestor27.active = 1;
                g_ancestor27.slot = slot;
                g_ancestor27.tid = g_thread[slot].tid;
                g_ancestor27.depth = g_thread[slot].entry_depth27;
                g_ancestor27.code = (uint32_t)x[1];
            }
            x[0] = 1; return 1;
        }
        /* 同步模型下未跑完线程必挂起: 标记终止不跑入口 */
        g_thread[slot].done = 1;
        g_thread[slot].suspend_count = 0;
        g_thread[slot].exit_ft31 = filetime_now31(); /* ph31 */
        g_thread[slot].exit_code = (uint32_t)x[1];
        x[0] = 1; return 1;
    }
    /* ---- phase6 同步原语分发 ---- */
    if (!strcmp(fn, "CreateEventA") || !strcmp(fn, "CreateEventW") ||
        !strcmp(fn, "CreateMutexA") || !strcmp(fn, "CreateMutexW") ||
        !strcmp(fn, "CreateSemaphoreA") ||
        !strcmp(fn, "CreateSemaphoreW")) {
        int kind = fn[6] == 'E' ? SYNC_EVENT :
                   fn[6] == 'M' ? SYNC_MUTEX : SYNC_SEM;
        int wide = fn[strlen(fn) - 1] == 'W';
        uint64_t name_ga = kind == SYNC_SEM ? x[3] :
                           kind == SYNC_EVENT ? x[3] : x[2];
        int already = 0; uint32_t err = 0;
        int slot = sync_create(c, kind, name_ga, wide, &already, &err);
        if (slot < 0) { c->last_error = err; x[0] = 0; return 1; }
        if (!already) {
            if (kind == SYNC_EVENT) {
                g_sync[slot].manual = x[1] != 0;
                g_sync[slot].signaled = x[2] != 0;
            } else if (kind == SYNC_MUTEX) {
                if (x[1]) {
                    g_sync[slot].owner_tid = g_cur_tid;
                    g_sync[slot].rec = 1;
                }
            } else {
                int32_t init = (int32_t)x[1], max = (int32_t)x[2];
                if (max < 1 || init < 0 || init > max) {
                    g_sync[slot].used = 0;
                    c->last_error = 87; x[0] = 0; return 1;
                }
                g_sync[slot].count = init;
                g_sync[slot].max = max;
            }
        }
        x[0] = sync_handle_new(slot);   /* phase7 独立句柄值 */
        if (!x[0]) {
            if (--g_sync[slot].ref == 0)
                memset(&g_sync[slot], 0, sizeof(g_sync[slot]));
            c->last_error = 4; return 1;
        }
        c->last_error = already ? 183 : 0;
        return 1;
    }
    if (!strcmp(fn, "OpenEventA") || !strcmp(fn, "OpenEventW") ||
        !strcmp(fn, "OpenMutexA") || !strcmp(fn, "OpenMutexW") ||
        !strcmp(fn, "OpenSemaphoreA") ||
        !strcmp(fn, "OpenSemaphoreW")) {
        int kind = fn[4] == 'E' ? SYNC_EVENT :
                   fn[4] == 'M' ? SYNC_MUTEX : SYNC_SEM;
        int wide = fn[strlen(fn) - 1] == 'W';
        if (!x[0]) { c->last_error = 87; x[0] = 0; return 1; }
        uint32_t err = 0;
        int slot = sync_open(c, kind, x[2], wide, &err);
        if (slot < 0) { c->last_error = err; x[0] = 0; return 1; }
        x[0] = sync_handle_new(slot);   /* phase7 独立句柄值 */
        if (!x[0]) {
            if (--g_sync[slot].ref == 0)
                memset(&g_sync[slot], 0, sizeof(g_sync[slot]));
            c->last_error = 4; return 1;
        }
        c->last_error = 0;
        return 1;
    }
    if (!strcmp(fn, "SetEvent") || !strcmp(fn, "ResetEvent") ||
        !strcmp(fn, "PulseEvent")) {
        int slot = sync_slot(x[0]);
        if (slot < 0 || g_sync[slot].kind != SYNC_EVENT) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        /* Pulse 同步模型无等待者: 置信号后立即复位, 净未信号 */
        g_sync[slot].signaled = fn[0] == 'S' ? 1 : 0;
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "ReleaseMutex")) {
        int slot = sync_slot(x[0]);
        if (slot < 0 || g_sync[slot].kind != SYNC_MUTEX) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        if (g_sync[slot].owner_tid != g_cur_tid) {
            c->last_error = 288;   /* ERROR_NOT_OWNER */
            x[0] = 0; return 1;
        }
        if (--g_sync[slot].rec == 0) g_sync[slot].owner_tid = 0;
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "ReleaseSemaphore")) {
        int slot = sync_slot(x[0]);
        if (slot < 0 || g_sync[slot].kind != SYNC_SEM) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        int32_t rel = (int32_t)x[1];
        if (rel <= 0) { c->last_error = 87; x[0] = 0; return 1; }
        if (g_sync[slot].count + rel > g_sync[slot].max) {
            c->last_error = 298;   /* ERROR_TOO_MANY_POSTS */
            x[0] = 0; return 1;
        }
        if (x[2] && guest_ok(c, x[2], 4))
            wr32(c->mem + x[2], (uint32_t)g_sync[slot].count);
        g_sync[slot].count += rel;
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "WaitForMultipleObjects")) {
        uint32_t n = (uint32_t)x[0];
        if (n < 1 || n > 64 || !guest_ok(c, x[1], (uint64_t)n * 8)) {
            c->last_error = 87;
            x[0] = 0xffffffffull; return 1;
        }
        uint64_t hs[64];
        for (uint32_t i = 0; i < n; i++)
            hs[i] = rd64(c->mem + x[1] + (uint64_t)i * 8);
        for (uint32_t i = 0; i < n; i++) {
            int ab = 0;
            if (wait_signaled(hs[i], &ab) < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE;
                x[0] = 0xffffffffull; return 1;
            }
        }
        if (x[2]) {                /* waitAll, 重复句柄按需计数 */
            int all = 1, ab_idx = -1;
            for (uint32_t i = 0; i < n && all; i++) {
                int ab = 0, occ = 1;
                for (uint32_t j = 0; j < i; j++)
                    if (hs[j] == hs[i]) occ++;
                int ss = sync_slot(hs[i]);
                if (ss >= 0 && g_sync[ss].kind == SYNC_SEM)
                    all = g_sync[ss].count >= occ;
                else if (ss >= 0 && g_sync[ss].kind == SYNC_EVENT &&
                         !g_sync[ss].manual)
                    all = g_sync[ss].signaled && occ == 1;
                else
                    all = wait_signaled(hs[i], &ab) == 1;
                if (ab && ab_idx < 0) ab_idx = (int)i;
            }
            if (all) {
                for (uint32_t i = 0; i < n; i++) wait_consume(hs[i]);
                x[0] = ab_idx >= 0 ? 0x80u + (uint32_t)ab_idx : 0;
                return 1;
            }
        } else {                   /* waitAny 取首个已信号 */
            for (uint32_t i = 0; i < n; i++) {
                int ab = 0;
                if (wait_signaled(hs[i], &ab) == 1) {
                    wait_consume(hs[i]);
                    x[0] = (ab ? 0x80u : 0) + i;
                    return 1;
                }
            }
        }
        if ((uint32_t)x[3] != 0xffffffffu) {
            x[0] = 258; return 1;  /* WAIT_TIMEOUT 同步模型不真等 */
        }
        fprintf(stderr, "pe-arm64: WaitForMultipleObjects INFINITE "
                        "未满足 (同步模型无真并发), "
                        "WAIT_FAILED 登记\n");
        c->last_error = 87; x[0] = 0xffffffffull; return 1;
    }
    if (!strcmp(fn, "InitializeCriticalSection") ||
        !strcmp(fn, "InitializeCriticalSectionAndSpinCount") ||
        !strcmp(fn, "EnterCriticalSection") ||
        !strcmp(fn, "TryEnterCriticalSection") ||
        !strcmp(fn, "LeaveCriticalSection") ||
        !strcmp(fn, "DeleteCriticalSection")) {
        /* RTL_CRITICAL_SECTION 40B: LockCount@8 Recursion@12
         * OwningThread@16 SpinCount@32 (公开布局) */
        if (!guest_ok(c, x[0], 40)) {
            if (fn[0] == 'T') {
                c->last_error = 87; x[0] = 0; return 1;
            }
            fprintf(stderr, "pe-arm64: 临界区指针无效, 响亮停机 "
                            "(exit 126)\n");
            halt126_23(halt, exitcode); return 1; /* phase23 */
        }
        uint8_t *cs = c->mem + x[0];
        uint32_t owner = (uint32_t)rd64(cs + 16);
        int32_t rec = (int32_t)rd32(cs + 12);
        if (fn[0] == 'I') {
            memset(cs, 0, 40);
            wr32(cs + 8, 0xffffffffu);       /* LockCount=-1 未锁 */
            if (strstr(fn, "SpinCount"))
                wr32(cs + 32, (uint32_t)x[1]);
            x[0] = 1; return 1;
        }
        if (fn[0] == 'D') {
            memset(cs, 0, 40);
            wr32(cs + 8, 0xffffffffu);
            x[0] = 0; return 1;
        }
        if (fn[0] == 'L') {                  /* Leave */
            if (owner != g_cur_tid || rec <= 0) {
                fprintf(stderr, "pe-arm64: LeaveCriticalSection "
                                "非属主 (同步模型), 响亮停机 "
                                "(exit 126)\n");
                halt126_23(halt, exitcode); return 1; /* phase23 */
            }
            rec--;
            wr32(cs + 12, (uint32_t)rec);
            wr32(cs + 8, rec ? (uint32_t)(rec - 1) : 0xffffffffu);
            if (!rec) wr64(cs + 16, 0);
            x[0] = 0; return 1;
        }
        /* Enter / TryEnter */
        if (!owner || owner == g_cur_tid) {
            rec = owner == g_cur_tid ? rec + 1 : 1;
            wr64(cs + 16, g_cur_tid);
            wr32(cs + 12, (uint32_t)rec);
            wr32(cs + 8, (uint32_t)(rec - 1));
            x[0] = 1; return 1;
        }
        if (fn[0] == 'T') { x[0] = 0; return 1; }
        fprintf(stderr, "pe-arm64: EnterCriticalSection 属主 "
                        "tid=%u (同步模型无真并发), 响亮停机 "
                        "(exit 126)\n", owner);
        halt126_23(halt, exitcode); return 1; /* phase23 */
    }
    /* ---- phase7 SRWLock/ConditionVariable/DuplicateHandle ----
     * 同步模型口径 (登记不冒充真并发): SRW 8B guest 内存自有
     * 编码 (0=空闲/SRWLOCK_INIT, bit0=独占+属主 tid<<8,
     * 偶数/2=共享计数), 独占非递归, Acquire 他属主/Release
     * 未持有响亮停机 126 不假死, Try 失败回 0。CV 8B 自有
     * 代龄编码 (低 32 Wake 计数/高 32 WakeAll 计数), Wake
     * 无等待者只记代龄; Sleep 有限超时真释放锁后同步模型
     * 不真等待、重获锁回 FALSE+err1460, INFINITE 回
     * FALSE+err87 响亮不假死 (锁保持/重获), 未持有锁
     * err288, 坏 flags err87 不释放。DuplicateHandle 仅同
     * 进程伪句柄 -1, 同步/线程独立句柄值+引用计数, 文件
     * dup 真 fd (共享偏移, NT 桥句柄不复制登记), 访问掩码/
     * 继承面未建模登记, DUPLICATE_CLOSE_SOURCE 真关源。 */
    if (!strcmp(fn, "InitializeSRWLock") ||
        !strcmp(fn, "AcquireSRWLockExclusive") ||
        !strcmp(fn, "TryAcquireSRWLockExclusive") ||
        !strcmp(fn, "ReleaseSRWLockExclusive") ||
        !strcmp(fn, "AcquireSRWLockShared") ||
        !strcmp(fn, "TryAcquireSRWLockShared") ||
        !strcmp(fn, "ReleaseSRWLockShared")) {
        int is_try = fn[0] == 'T';
        if (!guest_ok(c, x[0], 8)) {
            if (is_try) { c->last_error = 87; x[0] = 0; return 1; }
            fprintf(stderr, "pe-arm64: SRWLock 指针无效 (同步模型), "
                            "响亮停机 (exit 126)\n");
            halt126_23(halt, exitcode); return 1; /* phase23 */
        }
        uint8_t *lk = c->mem + x[0];
        uint64_t v = rd64(lk);
        int excl = (v & 1) != 0;
        uint32_t owner = (uint32_t)(v >> 8);
        if (fn[0] == 'I') { wr64(lk, 0); x[0] = 0; return 1; }
        if (strstr(fn, "Exclusive")) {
            if (fn[0] == 'R') {          /* ReleaseExclusive */
                if (!excl || owner != g_cur_tid) {
                    fprintf(stderr, "pe-arm64: ReleaseSRWLockExclusive "
                                    "非属主 (同步模型), 响亮停机 "
                                    "(exit 126)\n");
                    halt126_23(halt, exitcode); return 1; /* phase23 */
                }
                wr64(lk, 0); x[0] = 0; return 1;
            }
            if (!v) {
                wr64(lk, 1 | ((uint64_t)g_cur_tid << 8));
                x[0] = 1; return 1;
            }
            if (is_try) { x[0] = 0; return 1; }
            fprintf(stderr, "pe-arm64: AcquireSRWLockExclusive "
                            "已被持有 (同步模型无真并发), 响亮停机 "
                            "(exit 126)\n");
            halt126_23(halt, exitcode); return 1; /* phase23 */
        }
        /* Shared 面 */
        if (fn[0] == 'R') {              /* ReleaseShared */
            if (excl || !v) {
                fprintf(stderr, "pe-arm64: ReleaseSRWLockShared "
                                "未持有 (同步模型), 响亮停机 "
                                "(exit 126)\n");
                halt126_23(halt, exitcode); return 1; /* phase23 */
            }
            wr64(lk, v - 2); x[0] = 0; return 1;
        }
        if (excl) {
            if (is_try) { x[0] = 0; return 1; }
            fprintf(stderr, "pe-arm64: AcquireSRWLockShared "
                            "独占属主 tid=%u (同步模型无真并发), "
                            "响亮停机 (exit 126)\n", owner);
            halt126_23(halt, exitcode); return 1; /* phase23 */
        }
        wr64(lk, v + 2); x[0] = 1; return 1;
    }
    if (!strcmp(fn, "InitializeConditionVariable") ||
        !strcmp(fn, "WakeConditionVariable") ||
        !strcmp(fn, "WakeAllConditionVariable")) {
        if (!guest_ok(c, x[0], 8)) {
            fprintf(stderr, "pe-arm64: ConditionVariable 指针无效 "
                            "(同步模型), 响亮停机 (exit 126)\n");
            halt126_23(halt, exitcode); return 1; /* phase23 */
        }
        if (fn[0] == 'I') wr64(c->mem + x[0], 0);
        else if (strstr(fn, "WakeAll"))
            wr64(c->mem + x[0],
                 rd64(c->mem + x[0]) + (1ull << 32));
        else
            wr64(c->mem + x[0], rd64(c->mem + x[0]) + 1);
        x[0] = 0; return 1;
    }
    if (!strcmp(fn, "SleepConditionVariableCS")) {
        if (!guest_ok(c, x[0], 8) || !guest_ok(c, x[1], 40)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint8_t *cs = c->mem + x[1];
        uint32_t owner = (uint32_t)rd64(cs + 16);
        int32_t rec = (int32_t)rd32(cs + 12);
        if (owner != g_cur_tid || rec <= 0) {
            c->last_error = 288; x[0] = 0; return 1;
        }
        if ((uint32_t)x[2] == 0xffffffffu) {
            fprintf(stderr, "pe-arm64: SleepConditionVariableCS "
                            "INFINITE (同步模型无真并发), "
                            "FALSE+err87 登记\n");
            c->last_error = 87; x[0] = 0; return 1;
        }
        /* 真释放临界区后同步模型不真等待, 重获原递归计数 */
        wr64(cs + 16, 0); wr32(cs + 12, 0);
        wr32(cs + 8, 0xffffffffu);
        wr64(cs + 16, g_cur_tid); wr32(cs + 12, (uint32_t)rec);
        wr32(cs + 8, (uint32_t)(rec - 1));
        c->last_error = 1460;            /* ERROR_TIMEOUT */
        x[0] = 0; return 1;
    }
    if (!strcmp(fn, "SleepConditionVariableSRW")) {
        if (!guest_ok(c, x[0], 8) || !guest_ok(c, x[1], 8) ||
            x[3] > 1) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint8_t *lk = c->mem + x[1];
        uint64_t v = rd64(lk);
        int shared = x[3] == 1;
        if (shared ? ((v & 1) || !v)
                   : (!(v & 1) || (uint32_t)(v >> 8) != g_cur_tid)) {
            c->last_error = 288; x[0] = 0; return 1;
        }
        if ((uint32_t)x[2] == 0xffffffffu) {
            fprintf(stderr, "pe-arm64: SleepConditionVariableSRW "
                            "INFINITE (同步模型无真并发), "
                            "FALSE+err87 登记\n");
            c->last_error = 87; x[0] = 0; return 1;
        }
        /* 真释放一层 SRW 后同步模型不真等待, 原样重获 */
        wr64(lk, shared ? v - 2 : 0);
        wr64(lk, v);
        c->last_error = 1460;            /* ERROR_TIMEOUT */
        x[0] = 0; return 1;
    }
    if (!strcmp(fn, "DuplicateHandle")) {
        /* x0=源进程 x1=源句柄 x2=目标进程 x3=目标* x4=访问
         * x5=继承 x6=选项 (1=CLOSE_SOURCE 2=SAME_ACCESS) */
        if (!guest_ok(c, x[3], 8) || (x[6] & ~3ull)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        if ((x[0] != (uint64_t)-1 && !proc_handle_ok28(x[0])) ||
            (x[2] != (uint64_t)-1 && !proc_handle_ok28(x[2]))) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        uint64_t src = x[1], target = 0;
        int ss = sync_slot(src), ts = thread_slot(src);
        int fd = handle_fd(c, src);
        if (src == (uint64_t)-2) {   /* phase28 当前线程真句柄 */
            int slot = -1;
            if (!g_cur_tid || g_cur_tid == 1000)
                slot = main_slot28();
            else
                for (int i = 0; i < 16; i++)
                    if (g_thread[i].used &&
                        g_thread[i].tid == g_cur_tid &&
                        !g_thread[i].done) { slot = i; break; }
            if (slot < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE;
                x[0] = 0; return 1;
            }
            target = thread_handle_new(slot);
            if (!target) { c->last_error = 4; x[0] = 0; return 1; }
            g_thread_ref[slot]++;
            g_thread[slot].closed = 0;
        } else if (src == (uint64_t)-1 ||
                   proc_handle_ok28(src)) { /* ph28 真进程句柄 */
            target = proc_handle_new28();
            if (!target) { c->last_error = 4; x[0] = 0; return 1; }
        } else if (ss >= 0) {
            target = sync_handle_new(ss);
            if (!target) { c->last_error = 4; x[0] = 0; return 1; }
            g_sync[ss].ref++;
        } else if (ts >= 0) {
            target = thread_handle_new(ts);
            if (!target) { c->last_error = 4; x[0] = 0; return 1; }
            g_thread_ref[ts]++;
        } else if (fd >= 0) {
            int slot = -1;
            for (int i = 0; i < 64; i++)
                if (!g_file_fd[i]) { slot = i; break; }
            int nfd = slot >= 0 ? dup(fd) : -1;
            if (nfd < 0) {
                c->last_error = slot < 0 ? 4 : win_errno(errno);
                x[0] = 0; return 1;
            }
            g_file_fd[slot] = nfd + 1;
            g_file_nt[slot] = 0;   /* NT 桥句柄不复制登记 */
            target = FILE_HANDLE_BASE + (uint64_t)slot * 4;
        } else if (src == STD_INPUT_HANDLE ||
                   src == STD_OUTPUT_HANDLE ||
                   src == STD_ERROR_HANDLE) {
            target = src;          /* std 伪句柄原样登记 */
        } else {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0; return 1;
        }
        wr64(c->mem + x[3], target);
        if (x[6] & 1) {            /* DUPLICATE_CLOSE_SOURCE */
            if (proc_handle_ok28(src)) { /* phase28 真进程源真关,
                                            伪源 -1/-2 不关登记 */
                g_proc_h28[(src - PROC_HANDLE_BASE28) / 4] = 0;
            } else if (ss >= 0) {
                g_sync_h[(src - SYNC_HANDLE_BASE) / 4] = 0;
                if (--g_sync[ss].ref == 0)
                    memset(&g_sync[ss], 0, sizeof(g_sync[ss]));
            } else if (ts >= 0) {
                g_thread_h[(src - THREAD_HANDLE_BASE) / 4] = 0;
                if (--g_thread_ref[ts] == 0) {
                    if (g_thread[ts].done) g_thread[ts].used = 0;
                    else g_thread[ts].closed = 1;
                }
            } else if (fd >= 0) {
                int slot = (int)((src - FILE_HANDLE_BASE) / 4);
                close(fd); g_file_fd[slot] = 0;
                if (g_file_nt[slot]) {
                    uk_pe_nt_close(g_file_nt[slot]);
                    g_file_nt[slot] = 0;
                }
            }
        }
        c->last_error = 0; x[0] = 1; return 1;
    }
    /* ---- phase8 SEH/.pdata 查找 + WaitOnAddress ----
     * RtlLookupFunctionEntry: pc 落 [begin,end) 回 guest 镜像
     * 内条目 VA 并写 ImageBase=guest 基址; 未命中/镜像外回
     * NULL 且 ImageBase 写 0。HistoryTable 忽略登记。
     * RtlPcToFileHeader 同口径回基址/NULL。
     * WaitOnAddress 同步模型口径: 值与比较值不同立即 TRUE;
     * 相等有限超时 FALSE+err1460 不真等待 (无他线程可改值/
     * Wake), INFINITE 相等 FALSE+err87 响亮不假死; 坏
     * size (非 1/2/4/8)/坏地址 FALSE+err87。
     * WakeByAddressSingle/All: 无等待队列, 校验地址后真
     * no-op (无等待者可唤醒, 不冒充已唤醒)。 */
    if (!strcmp(fn, "RtlLookupFunctionEntry") ||
        !strcmp(fn, "RtlPcToFileHeader")) {
        uint64_t pc = x[0];
        int in_img = pc >= UK_PE_ARM64_BASE &&
            pc < (uint64_t)UK_PE_ARM64_BASE +
                     c->info->size_of_image;
        uint64_t found = 0;
        if (in_img && fn[3] == 'L') {   /* Lookup */
            uint32_t rva = (uint32_t)(pc - UK_PE_ARM64_BASE);
            uint32_t lo = 0, hi = g_nrtf;
            while (lo < hi) {
                uint32_t mid = lo + (hi - lo) / 2;
                if (rva < g_rtf[mid].begin) hi = mid;
                else if (rva >= g_rtf[mid].end) lo = mid + 1;
                else {
                    found = (uint64_t)UK_PE_ARM64_BASE +
                            g_pdata_rva + mid * g_pdata_stride;
                    break;
                }
            }
        } else if (in_img) {
            found = UK_PE_ARM64_BASE;
        }
        if (x[1] && guest_ok(c, x[1], 8))
            wr64(c->mem + x[1], found ? UK_PE_ARM64_BASE : 0);
        x[0] = found;
        return 1;
    }
    if (!strcmp(fn, "WaitOnAddress")) {
        uint64_t addr = x[0], cmpv = x[1], size = x[2];
        uint32_t timeout = (uint32_t)x[3];
        if ((size != 1 && size != 2 && size != 4 && size != 8) ||
            !addr || !cmpv ||
            !guest_ok(c, addr, size) || !guest_ok(c, cmpv, size)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t cur = 0, want = 0;
        for (uint64_t i = 0; i < size; i++) {
            cur |= (uint64_t)c->mem[addr + i] << (i * 8);
            want |= (uint64_t)c->mem[cmpv + i] << (i * 8);
        }
        if (cur != want) { x[0] = 1; return 1; }
        c->last_error = timeout == 0xffffffffu ? 87u : 1460u;
        x[0] = 0;
        return 1;
    }
    if (!strcmp(fn, "WakeByAddressSingle") ||
        !strcmp(fn, "WakeByAddressAll")) {
        return 1;               /* 无等待者, 真 no-op 登记 */
    }
    /* ---- phase9 SEH 展开 + phase13 真 .xdata/packed/link ----
     * RtlVirtualUnwind(Type, ImageBase, ControlPc,
     * FunctionEntry, ContextRecord, HandlerData,
     * EstablisherFrame, ContextPointers): FunctionEntry 须
     * 为已登记 .pdata 条目 VA (或字段与登记条目全同),
     * UNWIND_INFO 解析验界 (chained 跟随至多 4 层);
     * 带 EHANDLER/UHANDLER 形回 handler guest VA 并写
     * *HandlerData=异常数据 VA, 否则回 NULL 写 0;
     * *EstablisherFrame 写 Context Sp (非叶 unwind 码 SP
     * 调整不解释登记, 不冒充已展开); 叶函数 (码数 0)
     * Context Pc 更新为 Lr。坏参 NULL+err87 响亮。
     * VEH/RaiseException/QueueUserWorkItem 同步口径见
     * 回调段注释; 未处理异常响亮终止进程 (退出码为异常
     * 码低字节, 0 则 126), 不静默吞异常。 */
    if (!strcmp(fn, "RtlVirtualUnwind")) {
        uint64_t fentry = x[3], ctx = x[4];
        /* phase18 ctx 须全 0x318 (含 V/Fpcr/Fpsr 面, 展开
         * 可写至 V31 高半 0x310; 旧 0x118 验界不足) */
        int bad = !fentry || !ctx || !guest_ok(c, ctx, 0x318) ||
                  (x[5] && !guest_ok(c, x[5], 8)) ||
                  (x[6] && !guest_ok(c, x[6], 8));
        int idx = -1;
        if (!bad)
            for (uint32_t i = 0; i < g_nrtf; i++) {
                uint64_t va = (uint64_t)UK_PE_ARM64_BASE +
                              g_pdata_rva + i * g_pdata_stride;
                if (fentry == va) { idx = (int)i; break; }
            }
        if (bad || idx < 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t handler_va = 0, hdata_va = 0, estab_va = 0;
        /* phase10 码真解释 / phase13 真格式展开 /
         * phase14 单帧同源面 rtf_unwind_one:
         * EstablisherFrame=展开前 Sp, 展开后 Sp/Pc=Lr 落
         * CONTEXT; 保留码/坏栈响亮 NULL+err87 不部分写。 */
        uint32_t crva = x[2] >= UK_PE_ARM64_BASE &&
            x[2] < (uint64_t)UK_PE_ARM64_BASE +
                       c->info->size_of_image
            ? (uint32_t)(x[2] - UK_PE_ARM64_BASE) : 0;
        if (rtf_unwind_one(c, idx, crva, ctx, &handler_va,
                           &hdata_va, &estab_va)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        /* phase15 Type 面: NHANDLER=0 不回 handler;
         * EHANDLER=1/UHANDLER=2 须条目 flags 含对应位,
         * 否则回 NULL 且 HandlerData 写 0。 */
        {
            uint64_t hv15 = 0, hd15 = 0;
            uint32_t fl15 = 0, want15 = (uint32_t)x[0] & 3u;
            if (rtf_handler15(c, idx, &hv15, &hd15, &fl15) ||
                !want15 || !(fl15 & want15)) {
                handler_va = 0; hdata_va = 0;
            }
        }
        if (x[5]) wr64(c->mem + x[5], hdata_va);
        if (x[6]) wr64(c->mem + x[6], estab_va);
        x[0] = handler_va;
        return 1;
    }
    /* ---- phase14 RtlUnwindEx 多帧链式展开 ----
     * (TargetFrame, TargetIp, ExceptionRecord, ReturnValue,
     * ContextRecord, HistoryTable): 自 Context Pc 逐帧
     * Lookup+单帧展开 (Pc=Lr 续 caller), Sp 达 TargetFrame
     * (0=展开至叶/无条目帧) 停; TargetIp 非 0 落 Context
     * Pc, ReturnValue 落 Context X0。phase15 展开期
     * termination handler 真跑 (unwind_termination15:
     * UHANDLER scope finally/本体按帧序, EH-only 不调,
     * target 帧不展开故不跑; 异常记录副本带
     * EXCEPTION_UNWINDING 透传, 原件不改, NULL 记录
     * 合成 code=0 副本)。同步模型, HistoryTable 忽略;
     * 回 1 成功 / 0+err87 坏参坏帧无进展 (真 API void,
     * 状态回填为登记模型面)。帧数上限 64 响亮停。 */
    if (!strcmp(fn, "RtlUnwindEx")) {
        uint64_t target_frame = x[0], target_ip = x[1];
        uint64_t ctx = x[4];
        if (!ctx || !guest_ok(c, ctx, 0x318) ||  /* phase18 同上 */
            (x[2] && !guest_ok(c, x[2], 0x98))) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t rec15 = bump_alloc(c, 0x98);
        if (!rec15) { c->last_error = 8; x[0] = 0; return 1; }
        if (x[2]) memcpy(c->mem + rec15, c->mem + x[2], 0x98);
        wr32(c->mem + rec15 + 4,
             rd32(c->mem + rec15 + 4) | 2u);    /* UNWINDING */
        int bad = 0, frames = 0;
        for (int frame = 0; frame < 64; frame++) {
            uint64_t sp = rd64(c->mem + ctx + 0x100);
            uint64_t pcv = rd64(c->mem + ctx + 0x108);
            if (target_frame && sp >= target_frame) break;
            if (pcv < UK_PE_ARM64_BASE ||
                pcv >= (uint64_t)UK_PE_ARM64_BASE +
                           c->info->size_of_image)
                break;                  /* 叶帧停 */
            int idx = rtf_lookup((uint32_t)(pcv -
                                            UK_PE_ARM64_BASE));
            if (idx < 0) break;         /* 无条目叶帧停 */
            /* phase15 展开前 termination handler (帧尚完整) */
            int term15 = unwind_termination15(
                c, idx, (uint32_t)(pcv - UK_PE_ARM64_BASE),
                sp, ctx, rec15);
            if (term15 < 0) {
                fprintf(stderr, "pe-arm64: SEH scope 表"
                                "畸形, 进程终止 126\n");
                halt126_23(halt, exitcode); /* phase23 */
                return 1;
            }
            if (term15 == 2) {
                /* phase19 collided: 放弃后续展开, 新异常
                 * 传播 UEF/未处理 (UEF 继续执行则停展开
                 * 回 0+last_error=异常码, 登记模型面) */
                uint32_t ccode19 = g_collided19.code;
                uint64_t cptrs19 = g_collided19.ptrs;
                g_collided19.active = 0;
                if (g_uef) {
                    uint64_t uret19 = 0;
                    if (call_guest(c, g_uef, cptrs19, &uret19) != 0 ||
                        g_proc_exit || g_exit_thread24.active) { /* ph24 */
                        *halt = 1;
                        *exitcode = exit_code24();
                        return 1;
                    }
                    if ((int64_t)uret19 == -1) {
                        c->last_error = ccode19; x[0] = 0;
                        return 1;
                    }
                }
                fprintf(stderr, "pe-arm64: collided unwind "
                                "未处理异常 code=0x%08x, "
                                "进程终止\n", ccode19);
                if (g_thread_depth > 0) {  /* phase23 同源传播 */
                    g_proc_exit = 1;
                    g_proc_exit_code = (ccode19 & 0xff) ?
                                       (ccode19 & 0xff) : 126;
                }
                *halt = 1;
                *exitcode = (ccode19 & 0xff) ?
                            (int)(ccode19 & 0xff) : 126;
                return 1;
            }
            if (term15 > 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                *halt = 1;
                *exitcode = exit_code24();
                return 1;
            }
            uint64_t handler_va, hdata_va, estab_va;
            if (rtf_unwind_one(c, idx,
                               (uint32_t)(pcv - UK_PE_ARM64_BASE),
                               ctx, &handler_va, &hdata_va,
                               &estab_va)) {
                bad = 1; break;
            }
            uint64_t sp2 = rd64(c->mem + ctx + 0x100);
            uint64_t pc2 = rd64(c->mem + ctx + 0x108);
            if (sp2 <= sp && pc2 == pcv) { bad = 1; break; }
            frames++;
        }
        if (!bad && frames == 64) {     /* 上限未达目标响亮 */
            uint64_t sp = rd64(c->mem + ctx + 0x100);
            uint64_t pcv = rd64(c->mem + ctx + 0x108);
            if ((!target_frame || sp < target_frame) &&
                pcv >= UK_PE_ARM64_BASE &&
                pcv < (uint64_t)UK_PE_ARM64_BASE +
                          c->info->size_of_image &&
                rtf_lookup((uint32_t)(pcv - UK_PE_ARM64_BASE)) >= 0)
                bad = 1;
        }
        if (bad) { c->last_error = 87; x[0] = 0; return 1; }
        wr64(c->mem + ctx + 8, x[3]);           /* X0=ReturnValue */
        if (target_ip) wr64(c->mem + ctx + 0x108, target_ip);
        x[0] = 1;
        return 1;
    }
    if (!strcmp(fn, "AddVectoredExceptionHandler") ||
        !strcmp(fn, "RtlAddVectoredExceptionHandler")) {
        uint64_t handler = x[1];
        if (!handler || handler < UK_PE_ARM64_BASE ||
            handler >= (uint64_t)UK_PE_ARM64_BASE +
                           c->info->size_of_image ||
            g_nveh >= MAX_VEH) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t cookie = g_veh_next_cookie += 4;
        if (x[0]) {                     /* First: 插队首 */
            memmove(&g_veh[1], &g_veh[0],
                    (size_t)g_nveh * sizeof(g_veh[0]));
            g_veh[0].handler = handler;
            g_veh[0].cookie = cookie;
        } else {
            g_veh[g_nveh].handler = handler;
            g_veh[g_nveh].cookie = cookie;
        }
        g_nveh++;
        x[0] = cookie;
        return 1;
    }
    if (!strcmp(fn, "RemoveVectoredExceptionHandler") ||
        !strcmp(fn, "RtlRemoveVectoredExceptionHandler")) {
        for (int i = 0; i < g_nveh; i++)
            if (g_veh[i].cookie == x[0]) {
                memmove(&g_veh[i], &g_veh[i + 1],
                        (size_t)(g_nveh - i - 1) * sizeof(g_veh[0]));
                g_nveh--;
                x[0] = 1;
                return 1;
            }
        c->last_error = 87; x[0] = 0; return 1;
    }
    if (!strcmp(fn, "RaiseException")) {
        uint32_t code = (uint32_t)x[0], flags = (uint32_t)x[1];
        uint32_t nargs = (uint32_t)x[2];
        if (nargs > 15 || (nargs && !guest_ok(c, x[3],
                                              nargs * 8ull))) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        /* EXCEPTION_RECORD 0x98 + CONTEXT 0x4d0 +
         * EXCEPTION_POINTERS 16, bump 面同源构造 */
        uint64_t rec = bump_alloc(c, 0x98 + 0x4d0 + 16);
        if (!rec) { c->last_error = 8; x[0] = 0; return 1; }
        uint64_t ectx = rec + 0x98, ptrs = ectx + 0x4d0;
        /* phase10: trap pc 为导入桩地址, 调用者地址在 x30 */
        uint64_t control_pc =
            x[30] >= UK_PE_ARM64_BASE &&
            x[30] < (uint64_t)UK_PE_ARM64_BASE +
                        c->info->size_of_image ? x[30] : pc;
        wr32(c->mem + rec, code);
        /* phase19: termination/finally 内抛带 COLLIDED_UNWIND */
        if (g_term_depth19 > 0) flags |= 0x40u;
        wr32(c->mem + rec + 4, flags);
        wr64(c->mem + rec + 0x10, control_pc);  /* ExceptionAddress */
        wr32(c->mem + rec + 0x18, nargs);
        for (uint32_t i = 0; i < nargs; i++)
            wr64(c->mem + rec + 0x20 + i * 8u,
                 rd64(c->mem + x[3] + i * 8u));
        /* phase10 CONTEXT 真捕获 x0..x30/Pc (Sp/V 登记见
         * capture_context 注释) */
        capture_context(c, ectx, x, control_pc, *nzcv);
        wr64(c->mem + ptrs, rec);
        wr64(c->mem + ptrs + 8, ectx);
        for (int i = 0; i < g_nveh; i++) {
            uint64_t ret = 0;
            g_disp_depth20++;          /* phase20 VEH 内再抛面 */
            int vrc20 = call_guest(c, g_veh[i].handler, ptrs, &ret);
            g_disp_depth20--;
            if (vrc20 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                *halt = 1;
                *exitcode = exit_code24();
                return 1;
            }
            if (g_collided19.active) {
                /* phase20 VEH 内抛未处理: 换新记录走 scope
                 * 分发 (VEH 链已对新异常跑过, 不重跑余 VEH) */
                rec = g_collided19.rec;
                code = g_collided19.code;
                ptrs = g_collided19.ptrs;
                g_collided19.active = 0;
                break;
            }
            if ((int64_t)ret == -1) {           /* CONTINUE_EXECUTION */
                x[0] = 0;
                return 1;
            }
        }
        /* phase10 SEH handler 分发 + phase14 scope 表解释:
         * pc 落 .pdata 条目且带 EHANDLER 时, handler data
         * 认领 scope 形 (seh_scope_parse) 则按 pc 落 scope
         * 逐条分发 (finally 真跑后续搜; filter>0 执行 jump
         * 块, jump 回 0 继续执行否则续搜; filter<0 继续
         * 执行; filter=0 续搜; Handler=1 直接执行 jump;
         * pc 落 scope 外 handler 本体不跑续落 UEF), 畸形
         * scope 响亮停 126; 非 scope 形旧面四参真跑 handler
         * 本体 (rec/estab/ctx/dispatcher), 回 0 继续执行,
         * 其余续落 UEF/未处理。filter/jump/finally 同步五参
         * 真跑为登记模型形 (phase26 第五参 x4=
         * EXCEPTION_POINTERS*, ptrs[0]=rec ptrs[1]=ctx 与
         * x0/x2 同源, filter/jump 同指针; 不冒充 MSVC
         * funclet/_exception_info intrinsic 形), 不冒充
         * MSVC runtime 语义。
         * EstablisherFrame 为 bump 帧标记 (trap 无 Sp 登记)。 */
        if (control_pc >= UK_PE_ARM64_BASE &&
            control_pc < (uint64_t)UK_PE_ARM64_BASE +
                             c->info->size_of_image) {
            uint32_t prva = (uint32_t)(control_pc - UK_PE_ARM64_BASE);
            int idx = rtf_lookup(prva);
            if (idx >= 0) {
                uint64_t handler_va = 0, hdata_va = 0;
                uint32_t flags15 = 0;
                if (rtf_handler15(c, idx, &handler_va, &hdata_va,
                                  &flags15))
                    handler_va = 0;
                /* phase15 只分发 EHANDLER 面; UH-only 条目
                 * 异常期不调, 续落 UEF。 */
                if (handler_va && (flags15 & 1u)) {
                    uint64_t disp = bump_alloc(c, 0x50 + 16);
                    if (!disp) { c->last_error = 8; x[0] = 0; return 1; }
                    uint64_t estab = disp + 0x50;
                    uint64_t fentry = (uint64_t)UK_PE_ARM64_BASE +
                        g_pdata_rva + (uint32_t)idx * g_pdata_stride;
                    wr64(c->mem + disp, control_pc);    /* ControlPc */
                    wr64(c->mem + disp + 8, UK_PE_ARM64_BASE);
                    wr64(c->mem + disp + 0x10, fentry);
                    wr64(c->mem + disp + 0x18, estab);
                    wr64(c->mem + disp + 0x28, ectx);
                    wr64(c->mem + disp + 0x30, handler_va);
                    wr64(c->mem + disp + 0x38, hdata_va);
                    uint64_t args[5] = { rec, estab, ectx, disp, ptrs }; /* ph26 */
                    uint32_t scope_count = 0;
                    const uint8_t *scope_recs = NULL;
                    int scope = seh_scope_parse(c, idx, hdata_va,
                                                &scope_count,
                                                &scope_recs);
                    if (scope < 0) {
                        fprintf(stderr, "pe-arm64: SEH scope 表"
                                        "畸形, 进程终止 126\n");
                        halt126_23(halt, exitcode); /* phase23 */
                        return 1;
                    }
                    if (scope == 1) {
                        /* phase15 嵌套内层优先分发序;
                         * phase16 finally 已跑记账, 内 except
                         * 处理后外层 finally 补跑 (见下) */
                        uint32_t order15[64];
                        uint8_t ran16[64] = {0};
                        seh_scope_order15(scope_recs, scope_count,
                                          order15);
                        for (uint32_t oi = 0; oi < scope_count;
                             oi++) {
                            const uint8_t *r = scope_recs +
                                               order15[oi] * 16u;
                            uint32_t sbegin = rd32(r), send = rd32(r + 4);
                            uint32_t shandler = rd32(r + 8);
                            uint32_t sjump = rd32(r + 12);
                            if (prva < sbegin || prva >= send)
                                continue;
                            uint64_t ret = 0;
                            if (!sjump) {       /* finally */
                                ran16[order15[oi]] = 1;
                                g_term_depth19++;  /* phase19 */
                                int crc19 = call_guest_args(c,
                                        (uint64_t)UK_PE_ARM64_BASE +
                                            shandler,
                                        args, 5, &ret) /* phase26 */;
                                g_term_depth19--;
                                if (crc19 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                                    *halt = 1;
                                    *exitcode =
                                        exit_code24();
                                    return 1;
                                }
                                if (g_collided19.active) {
                                    /* phase19 collided: 换新
                                     * 记录续搜剩余外层 scope,
                                     * UEF 不先跑 */
                                    rec = g_collided19.rec;
                                    code = g_collided19.code;
                                    ptrs = g_collided19.ptrs;
                                    args[0] = rec;
                                    /* phase26 collided 换新记录:
                                     * ctx/ptrs 同步, 旧指针不残留 */
                                    ectx = rd64(c->mem + ptrs + 8);
                                    args[2] = ectx; args[4] = ptrs;
                                    g_collided19.active = 0;
                                }
                                continue;
                            }
                            int execute = shandler == 1;
                            if (!execute) {     /* filter */
                                g_disp_depth20++;   /* phase20 */
                                int frc20 = call_guest_args(c,
                                        (uint64_t)UK_PE_ARM64_BASE +
                                            shandler,
                                        args, 5, &ret) /* phase26 */;
                                g_disp_depth20--;
                                if (frc20 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                                    *halt = 1;
                                    *exitcode =
                                        exit_code24();
                                    return 1;
                                }
                                if (g_collided19.active) {
                                    /* phase20 filter 内抛未处理:
                                     * 换新记录续搜剩余 scope */
                                    rec = g_collided19.rec;
                                    code = g_collided19.code;
                                    ptrs = g_collided19.ptrs;
                                    args[0] = rec;
                                    /* phase26 collided 换新记录:
                                     * ctx/ptrs 同步, 旧指针不残留 */
                                    ectx = rd64(c->mem + ptrs + 8);
                                    args[2] = ectx; args[4] = ptrs;
                                    g_collided19.active = 0;
                                    continue;
                                }
                                if ((int64_t)ret < 0) {
                                    x[0] = 0;   /* 继续执行 */
                                    return 1;
                                }
                                execute = ret > 0;
                            }
                            if (execute) {
                                g_disp_depth20++;   /* phase20 */
                                int jrc20 = call_guest_args(c,
                                        (uint64_t)UK_PE_ARM64_BASE +
                                            sjump,
                                        args, 5, &ret) /* phase26 */;
                                g_disp_depth20--;
                                if (jrc20 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                                    *halt = 1;
                                    *exitcode =
                                        exit_code24();
                                    return 1;
                                }
                                if (g_collided19.active) {
                                    /* phase20 jump 内抛未处理:
                                     * 换新记录续搜剩余 scope */
                                    rec = g_collided19.rec;
                                    code = g_collided19.code;
                                    ptrs = g_collided19.ptrs;
                                    args[0] = rec;
                                    /* phase26 collided 换新记录:
                                     * ctx/ptrs 同步, 旧指针不残留 */
                                    ectx = rd64(c->mem + ptrs + 8);
                                    args[2] = ectx; args[4] = ptrs;
                                    g_collided19.active = 0;
                                    continue;
                                }
                                if (ret == 0) {
                                    /* phase16 内 except 处理后
                                     * 外层 finally 补跑: 覆盖 pc、
                                     * 区间宽于本 except、未跑过的
                                     * finally 按内层优先序真跑
                                     * (filter<0 继续执行不补跑,
                                     * 恢复原点仍在 try 内登记) */
                                    uint32_t ewidth16 = send - sbegin;
                                    for (uint32_t oj = 0;
                                         oj < scope_count; oj++) {
                                        const uint8_t *fr =
                                            scope_recs +
                                            order15[oj] * 16u;
                                        if (ran16[order15[oj]] ||
                                            rd32(fr + 12) ||
                                            prva < rd32(fr) ||
                                            prva >= rd32(fr + 4) ||
                                            rd32(fr + 4) - rd32(fr) <=
                                                ewidth16)
                                            continue;
                                        ran16[order15[oj]] = 1;
                                        uint64_t fret = 0;
                                        g_term_depth19++; /* ph19 */
                                        int crc19 = call_guest_args(c,
                                                (uint64_t)
                                                UK_PE_ARM64_BASE +
                                                    rd32(fr + 8),
                                                args, 5, &fret) /* phase26 */;
                                        g_term_depth19--;
                                        if (crc19 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                                            *halt = 1;
                                            *exitcode = (int)
                                                (g_proc_exit_code &
                                                 0xff);
                                            return 1;
                                        }
                                        if (g_collided19.active)
                                            break;  /* 见下传播 */
                                    }
                                    if (g_collided19.active) {
                                        /* phase19 补跑 finally 内
                                         * collided: 换新记录落
                                         * UEF/未处理面传播 */
                                        rec = g_collided19.rec;
                                        code = g_collided19.code;
                                        ptrs = g_collided19.ptrs;
                                        g_collided19.active = 0;
                                        goto collided_uef19;
                                    }
                                    x[0] = 0;   /* 继续执行 */
                                    return 1;
                                }
                            }
                        }
                    } else {
                        uint64_t ret = 0;
                        g_disp_depth20++;   /* phase20 本体内再抛 */
                        int hrc20 = call_guest_args(c, handler_va,
                                                    args, 5, &ret) /* phase26 */;
                        g_disp_depth20--;
                        if (hrc20 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                            *halt = 1;
                            *exitcode =
                                exit_code24();
                            return 1;
                        }
                        if (g_collided19.active) {
                            /* phase20 本体内抛未处理: 换新
                             * 记录落 UEF/未处理面传播 */
                            rec = g_collided19.rec;
                            code = g_collided19.code;
                            ptrs = g_collided19.ptrs;
                            g_collided19.active = 0;
                            goto collided_uef19;
                        }
                        if (ret == 0) { /* ContinueExecution */
                            x[0] = 0;
                            return 1;
                        }
                    }
                }
            }
        }
collided_uef19:
        /* phase19: finally/termination 内未处理不先跑 UEF,
         * 挂 pending 停 finally 嵌套运行, 外层续搜/传播 */
        if (g_term_depth19 > 0 || g_disp_depth20 > 0 ||
            g_cb_depth21 > 0) {
            g_collided19.active = 1;
            g_collided19.code = code;
            g_collided19.rec = rec;
            g_collided19.ptrs = ptrs;
            *halt = 1; *exitcode = 0x7e;   /* collided 哨兵 */
            return 1;
        }
        /* phase10 UEF: 返回 CONTINUE_EXECUTION(-1) 续跑,
         * 其余 (EXECUTE_HANDLER/CONTINUE_SEARCH) 终止。 */
        if (g_uef) {
            uint64_t ret = 0;
            g_disp_depth20++;          /* phase20 UEF 内再抛面 */
            int urc20 = call_guest(c, g_uef, ptrs, &ret);
            g_disp_depth20--;
            if (urc20 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                *halt = 1;
                *exitcode = exit_code24();
                return 1;
            }
            if (g_collided19.active) {
                /* phase20 UEF 内抛未处理: 换新记录按新 code
                 * 未处理终止, UEF 不重跑 (外层仍在分发/
                 * termination 内则再挂 pending 向外传) */
                rec = g_collided19.rec;
                code = g_collided19.code;
                ptrs = g_collided19.ptrs;
                g_collided19.active = 0;
                if (g_term_depth19 > 0 || g_disp_depth20 > 0 ||
                    g_cb_depth21 > 0)
                    goto collided_uef19;
                fprintf(stderr, "pe-arm64: 未处理异常 "
                                "code=0x%08x, 进程终止\n", code);
                if (g_entry_depth22 > 0)
                    g_entry_unhandled22 = code;  /* phase22 */
                *halt = 1;
                *exitcode = (code & 0xff) ? (int)(code & 0xff) : 126;
                return 1;
            }
            if ((int64_t)ret == -1) {
                x[0] = 0;
                return 1;
            }
        }
        fprintf(stderr, "pe-arm64: 未处理异常 code=0x%08x, "
                        "进程终止\n", code);
        if (g_entry_depth22 > 0)
            g_entry_unhandled22 = code;  /* phase22 线程面 */
        *halt = 1;
        *exitcode = (code & 0xff) ? (int)(code & 0xff) : 126;
        return 1;
    }
    if (!strcmp(fn, "QueueUserWorkItem")) {
        uint64_t proc = x[0];
        if (!proc || proc < UK_PE_ARM64_BASE ||
            proc >= (uint64_t)UK_PE_ARM64_BASE +
                        c->info->size_of_image) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        /* 同步模型: 工作项当场真跑 (Flags 接受不执法登记) */
        g_cb_depth21++;            /* phase21 工作项回调再抛面 */
        g_pool_depth25++;          /* phase25 池回调面 */
        int wrc21 = call_guest(c, proc, x[1], NULL);
        g_cb_depth21--;
        if (g_exit_thread24.active &&
            !g_exit_thread24.pool_target25) { /* ph24/25 池消费 */
            g_exit_thread24.active = 0;
            g_pool_depth25--; x[0] = 1;
            return 1;
        }
        if (wrc21 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
            g_pool_depth25--;
            *halt = 1;
            *exitcode = exit_code24();
            return 1;
        }
        if (g_collided19.active) {
            int r21 = cb_pending21(c);
            if (g_exit_thread24.active &&
                !g_exit_thread24.pool_target25) { /* ph24/25 */
                g_exit_thread24.active = 0;
                g_pool_depth25--; x[0] = 1;
                return 1;
            }
            if (r21 == 2) {
                g_pool_depth25--;
                *halt = 1; *exitcode = 0x7e;
                return 1;
            }
            if (r21 == 1) {
                g_pool_depth25--;
                *halt = 1;
                *exitcode = exit_code24();
                return 1;
            }
            g_pool_depth25--;
            x[0] = 0;              /* UEF 继续不冒充成功 */
            return 1;
        }
        g_pool_depth25--;
        if (ancestor_fire27(halt, exitcode)) return 1; /* ph27 */
        x[0] = 1;
        return 1;
    }
    /* ---- phase10 UEF / CaptureContext / 定时器队列面 ---- */
    if (!strcmp(fn, "SetUnhandledExceptionFilter")) {
        if (x[0] && (x[0] < UK_PE_ARM64_BASE ||
                     x[0] >= (uint64_t)UK_PE_ARM64_BASE +
                                 c->info->size_of_image)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t prev = g_uef;
        g_uef = x[0];
        x[0] = prev;
        return 1;
    }
    if (!strcmp(fn, "RtlCaptureContext")) {
        if (!x[0] || !guest_ok(c, x[0], 0x4d0)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint64_t control_pc =
            x[30] >= UK_PE_ARM64_BASE &&
            x[30] < (uint64_t)UK_PE_ARM64_BASE +
                        c->info->size_of_image ? x[30] : pc;
        capture_context(c, x[0], x, control_pc, *nzcv);
        x[0] = 0;
        return 1;
    }
    /* ---- phase16 RtlRestoreContext 恢复续跑 ----
     * (ContextRecord, ExceptionRecord): 同步嵌套续跑
     * (restore_context16), noreturn 面: 续跑内 ExitProcess/
     * 恢复帧返回/故障均进程退出; 坏参 (ctx/rec 越界、Pc
     * 不在映像、Sp 越界/未对齐) 响亮回 0+err87 不跳
     * (登记模型面)。ExceptionRecord 只校验不消费登记。
     * phase17: ctx 须全 0x318 (含 V/Fpcr/Fpsr 面) 才恢复。 */
    if (!strcmp(fn, "RtlRestoreContext")) {
        uint64_t ctx = x[0];
        uint64_t pcv = ctx && guest_ok(c, ctx, 0x318)
                           ? rd64(c->mem + ctx + 0x108) : 0;
        uint64_t spv = ctx && guest_ok(c, ctx, 0x318)
                           ? rd64(c->mem + ctx + 0x100) : 0;
        /* phase20 调试寄存器面: Flags 含 DEBUG(0x10) 时须
         * 全 Bcr..Wvr 区 (+0x318..0x390) 可读, Bcr/Wcr
         * 控制字非零响亮拒 err87 不跳 (无硬件断点面不
         * 静默丢弃); 无 DEBUG 位忽略该区 (公开口径);
         * Bvr/Wvr 值字控制为 0 时惰性接受登记。 */
        int dbg20 = ctx && guest_ok(c, ctx, 4) &&
                    (rd32(c->mem + ctx) & 0x10u);
        int dbg_bad20 = 0;
        if (dbg20) {
            if (!guest_ok(c, ctx, 0x390)) dbg_bad20 = 1;
            else {
                for (int i = 0; i < 8; i++)
                    if (rd32(c->mem + ctx + 0x318 + i * 4u))
                        dbg_bad20 = 1;
                for (int i = 0; i < 2; i++)
                    if (rd32(c->mem + ctx + 0x378 + i * 4u))
                        dbg_bad20 = 1;
            }
        }
        if (!ctx || !guest_ok(c, ctx, 0x318) || dbg_bad20 ||
            (x[1] && !guest_ok(c, x[1], 0x98)) ||
            pcv < UK_PE_ARM64_BASE ||
            pcv >= (uint64_t)UK_PE_ARM64_BASE +
                       c->info->size_of_image ||
            (spv && (!guest_ok(c, spv, 0) || (spv & 15)))) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        int ec16 = restore_context16(c, ctx);
        *halt = 1;
        *exitcode = g_proc_exit
                        ? exit_code24()
                        : ec16 < 0 ? 126 : ec16;
        return 1;
    }
    if (!strcmp(fn, "CreateTimerQueue")) {
        x[0] = TIMER_QUEUE_PSEUDO;
        return 1;
    }
    if (!strcmp(fn, "DeleteTimerQueue")) {
        if (x[0] && x[0] != TIMER_QUEUE_PSEUDO) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        x[0] = 1;
        return 1;
    }
    if (!strcmp(fn, "CreateTimerQueueTimer")) {
        /* (phTimer, queue, callback, param, due, period, flags)
         * 同步模型: due=0 当场真跑一次, due>0 只登记,
         * period 不重复登记不冒充真定时器线程。 */
        if (!x[0] || !guest_ok(c, x[0], 8) || !x[2] ||
            x[2] < UK_PE_ARM64_BASE ||
            x[2] >= (uint64_t)UK_PE_ARM64_BASE +
                         c->info->size_of_image ||
            (x[1] && x[1] != TIMER_QUEUE_PSEUDO)) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        int slot = -1;
        for (int i = 0; i < 16; i++)
            if (!g_timer[i].used) { slot = i; break; }
        if (slot < 0) { c->last_error = 8; x[0] = 0; return 1; }
        g_timer[slot].used = 1;
        g_timer[slot].proc = x[2];
        g_timer[slot].param = x[3];
        wr64(c->mem + x[0],
             TIMER_HANDLE_BASE + (uint64_t)slot * 4);
        if ((uint32_t)x[4] == 0) {
            g_cb_depth21++;        /* phase21 定时器回调再抛面 */
            g_pool_depth25++;      /* phase25 池回调面 */
            int trc21 = call_guest(c, x[2], x[3], NULL);
            g_cb_depth21--;
            if (g_exit_thread24.active &&
                !g_exit_thread24.pool_target25) { /* ph24/25 */
                g_exit_thread24.active = 0;
                g_pool_depth25--; x[0] = 1;
                return 1;
            }
            if (trc21 != 0 || g_proc_exit || g_exit_thread24.active) { /* ph24 */
                g_pool_depth25--;
                *halt = 1;
                *exitcode = exit_code24();
                return 1;
            }
            if (g_collided19.active) {
                int r21 = cb_pending21(c);
                if (g_exit_thread24.active &&
                    !g_exit_thread24.pool_target25) { /* ph24/25 */
                    g_exit_thread24.active = 0;
                    g_pool_depth25--; x[0] = 1;
                    return 1;
                }
                if (r21 == 2) {
                    g_pool_depth25--;
                    *halt = 1; *exitcode = 0x7e;
                    return 1;
                }
                if (r21 == 1) {
                    g_pool_depth25--;
                    *halt = 1;
                    *exitcode = exit_code24();
                    return 1;
                }
                g_pool_depth25--;
                x[0] = 0;          /* UEF 继续不冒充成功 */
                return 1;
            }
            g_pool_depth25--;
        }
        if (ancestor_fire27(halt, exitcode)) return 1; /* ph27 */
        x[0] = 1;
        return 1;
    }
    if (!strcmp(fn, "DeleteTimerQueueTimer")) {
        uint64_t h = x[1];
        if (h < TIMER_HANDLE_BASE ||
            h >= TIMER_HANDLE_BASE + 16ull * 4 || (h & 3) ||
            !g_timer[(h - TIMER_HANDLE_BASE) / 4].used) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        g_timer[(h - TIMER_HANDLE_BASE) / 4].used = 0;
        x[0] = 1;
        return 1;
    }
    /* ---- phase11 APC 队列 + Alertable 等待面 ----
     * 同步模型口径 (登记不冒充真并发): QueueUserAPC 按目标
     * tid 入队 (伪句柄 -2=当前线程; 已结束线程响亮 err87
     * 拒绝登记, 坏句柄 err6, 坏 proc err87, 队满 err8)。
     * SleepEx/WaitForSingleObjectEx alertable 且当前线程有
     * 待跑 APC 时 FIFO 真跑快照回 WAIT_IO_COMPLETION(0xc0);
     * WaitEx 对象已信号优先消费回 0/WAIT_ABANDONED, APC
     * 留待下一 alertable 等待。有限超时无 APC 同步模型不
     * 真等待回 0/WAIT_TIMEOUT; INFINITE 无 APC/未信号无他
     * 线程可入队信号, 响亮 WAIT_FAILED+err87 不假死。 */
    if (!strcmp(fn, "QueueUserAPC")) {
        if (!x[0] || (x[0] & 3) ||
            x[0] < UK_PE_ARM64_BASE ||
            x[0] >= (uint64_t)UK_PE_ARM64_BASE +
                        c->info->size_of_image) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        uint32_t tid;
        if (x[1] == (uint64_t)-2) {
            tid = g_cur_tid ? g_cur_tid : 1000;
        } else {
            int ts = thread_slot(x[1]);
            if (ts < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE;
                x[0] = 0; return 1;
            }
            if (g_thread[ts].done) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            tid = g_thread[ts].tid;
        }
        int slot = -1;
        for (int i = 0; i < MAX_APC; i++)
            if (!g_apc[i].used) { slot = i; break; }
        if (slot < 0) { c->last_error = 8; x[0] = 0; return 1; }
        g_apc[slot].used = 1;
        g_apc[slot].tid = tid;
        g_apc[slot].proc = x[0];
        g_apc[slot].param = x[2];
        g_apc[slot].seq = ++g_apc_seq;
        c->last_error = 0; x[0] = 1; return 1;
    }
    if (!strcmp(fn, "SleepEx")) {
        if (x[1] && apc_pending_current()) {
            int adr21 = apc_drain_current(c);
            if (adr21 < 0) {
                *halt = 1;
                *exitcode = adr21 == -2 ? 0x7e :
                    exit_code24();
                return 1;
            }
            x[0] = 0xc0;                 /* WAIT_IO_COMPLETION */
            return 1;
        }
        if ((uint32_t)x[0] == 0xffffffffu) {
            fprintf(stderr, "pe-arm64: SleepEx INFINITE 无 APC "
                            "(同步模型无真并发), WAIT_FAILED "
                            "登记\n");
            c->last_error = 87; x[0] = 0xffffffffull; return 1;
        }
        x[0] = 0;                        /* 有限不真睡登记 */
        return 1;
    }
    if (!strcmp(fn, "WaitForSingleObjectEx")) {
        int abandoned = 0;
        int sig = wait_signaled(x[0], &abandoned);
        if (sig < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0xffffffffull; return 1;
        }
        if (sig) {                       /* 已信号优先消费 */
            wait_consume(x[0]);
            x[0] = abandoned ? 0x80 : 0;
            return 1;
        }
        if (x[2] && apc_pending_current()) {
            int adr21 = apc_drain_current(c);
            if (adr21 < 0) {
                *halt = 1;
                *exitcode = adr21 == -2 ? 0x7e :
                    exit_code24();
                return 1;
            }
            x[0] = 0xc0;                 /* WAIT_IO_COMPLETION */
            return 1;
        }
        if ((uint32_t)x[1] != 0xffffffffu) {
            x[0] = 258; return 1;        /* WAIT_TIMEOUT 不真等 */
        }
        fprintf(stderr, "pe-arm64: WaitForSingleObjectEx "
                        "INFINITE 未信号无 APC (同步模型无真"
                        "并发), WAIT_FAILED 登记\\n");
        c->last_error = 87; x[0] = 0xffffffffull; return 1;
    }
    /* ---- phase12 多对象 Alertable + 信号并等待面 ----
     * 同步模型口径同 phase11 (登记不冒充真并发):
     * WaitForMultipleObjectsEx 满足面同 WaitForMultipleObjects
     * (waitAll 重复句柄按需计数/全消费, waitAny 首个已信号
     * 消费, abandoned 0x80+idx), 已满足优先消费 APC 留待;
     * 未满足 + alertable + 待跑 APC 时 FIFO 真跑快照回
     * WAIT_IO_COMPLETION(0xc0) 且不消费任一对象; 有限超时
     * WAIT_TIMEOUT 不真等; INFINITE 未满足无 APC 响亮
     * WAIT_FAILED+err87 不假死; n 越界/句柄阵列坏 err87,
     * 坏句柄 err6, 均 WAIT_FAILED 且不消费不跑 APC。
     * SignalObjectAndWait: 先校验信号/等待两句柄 (坏等待
     * 句柄不施加信号, 模型选择登记), 再原子施加信号
     * (event 置信号 / mutex 释放一层非属主 err288 /
     * semaphore +1 满 err298, 施加失败 WAIT_FAILED 不等待),
     * 后同 WaitForSingleObjectEx 等待面; 信号一经施加不
     * 因超时/APC/INFINITE 响亮失败回滚 (登记)。同对象
     * 信号并等待: 自动复位 event 置后自消费、semaphore
     * +1 后自消费净不变、mutex 释放后自重获递归层净不变。 */
    if (!strcmp(fn, "WaitForMultipleObjectsEx")) {
        uint32_t n = (uint32_t)x[0];
        if (n < 1 || n > 64 || !guest_ok(c, x[1], (uint64_t)n * 8)) {
            c->last_error = 87;
            x[0] = 0xffffffffull; return 1;
        }
        uint64_t hs[64];
        for (uint32_t i = 0; i < n; i++)
            hs[i] = rd64(c->mem + x[1] + (uint64_t)i * 8);
        for (uint32_t i = 0; i < n; i++) {
            int ab = 0;
            if (wait_signaled(hs[i], &ab) < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE;
                x[0] = 0xffffffffull; return 1;
            }
        }
        if (x[2]) {                /* waitAll, 重复句柄按需计数 */
            int all = 1, ab_idx = -1;
            for (uint32_t i = 0; i < n && all; i++) {
                int ab = 0, occ = 1;
                for (uint32_t j = 0; j < i; j++)
                    if (hs[j] == hs[i]) occ++;
                int ss = sync_slot(hs[i]);
                if (ss >= 0 && g_sync[ss].kind == SYNC_SEM)
                    all = g_sync[ss].count >= occ;
                else if (ss >= 0 && g_sync[ss].kind == SYNC_EVENT &&
                         !g_sync[ss].manual)
                    all = g_sync[ss].signaled && occ == 1;
                else
                    all = wait_signaled(hs[i], &ab) == 1;
                if (ab && ab_idx < 0) ab_idx = (int)i;
            }
            if (all) {
                for (uint32_t i = 0; i < n; i++) wait_consume(hs[i]);
                x[0] = ab_idx >= 0 ? 0x80u + (uint32_t)ab_idx : 0;
                return 1;
            }
        } else {                   /* waitAny 取首个已信号 */
            for (uint32_t i = 0; i < n; i++) {
                int ab = 0;
                if (wait_signaled(hs[i], &ab) == 1) {
                    wait_consume(hs[i]);
                    x[0] = (ab ? 0x80u : 0) + i;
                    return 1;
                }
            }
        }
        if (x[4] && apc_pending_current()) {
            int adr21 = apc_drain_current(c);
            if (adr21 < 0) {
                *halt = 1;
                *exitcode = adr21 == -2 ? 0x7e :
                    exit_code24();
                return 1;
            }
            x[0] = 0xc0;                 /* WAIT_IO_COMPLETION */
            return 1;
        }
        if ((uint32_t)x[3] != 0xffffffffu) {
            x[0] = 258; return 1;  /* WAIT_TIMEOUT 同步模型不真等 */
        }
        fprintf(stderr, "pe-arm64: WaitForMultipleObjectsEx "
                        "INFINITE 未满足无 APC (同步模型无真"
                        "并发), WAIT_FAILED 登记\n");
        c->last_error = 87; x[0] = 0xffffffffull; return 1;
    }
    if (!strcmp(fn, "SignalObjectAndWait")) {
        int ss = sync_slot(x[0]);
        if (ss < 0) {              /* 信号对象须 event/mutex/sem */
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0xffffffffull; return 1;
        }
        int abandoned = 0;
        if (wait_signaled(x[1], &abandoned) < 0) {
            /* 坏等待句柄不施加信号 (模型选择登记) */
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = 0xffffffffull; return 1;
        }
        switch (g_sync[ss].kind) { /* 原子施加信号面 */
        case SYNC_EVENT:
            g_sync[ss].signaled = 1;
            break;
        case SYNC_SEM:
            if (g_sync[ss].count >= g_sync[ss].max) {
                c->last_error = 298;   /* ERROR_TOO_MANY_POSTS */
                x[0] = 0xffffffffull; return 1;
            }
            g_sync[ss].count++;
            break;
        default:                   /* SYNC_MUTEX 释放一层 */
            if (g_sync[ss].owner_tid != g_cur_tid) {
                c->last_error = 288;   /* ERROR_NOT_OWNER */
                x[0] = 0xffffffffull; return 1;
            }
            if (--g_sync[ss].rec == 0) g_sync[ss].owner_tid = 0;
            break;
        }
        /* 信号已施加不回滚; 等待面同 WaitForSingleObjectEx */
        abandoned = 0;
        if (wait_signaled(x[1], &abandoned) == 1) {
            wait_consume(x[1]);
            x[0] = abandoned ? 0x80 : 0;
            return 1;
        }
        if (x[3] && apc_pending_current()) {
            int adr21 = apc_drain_current(c);
            if (adr21 < 0) {
                *halt = 1;
                *exitcode = adr21 == -2 ? 0x7e :
                    exit_code24();
                return 1;
            }
            x[0] = 0xc0;                 /* WAIT_IO_COMPLETION */
            return 1;
        }
        if ((uint32_t)x[2] != 0xffffffffu) {
            x[0] = 258; return 1;        /* WAIT_TIMEOUT 不真等 */
        }
        fprintf(stderr, "pe-arm64: SignalObjectAndWait "
                        "INFINITE 未信号无 APC (同步模型无真"
                        "并发), WAIT_FAILED 登记\n");
        c->last_error = 87; x[0] = 0xffffffffull; return 1;
    }
    /* ---- phase2 文件面分发 ---- */
    if (!strcmp(fn, "CreateFileA") || !strcmp(fn, "CreateFileW")) {
        if (uk_pe_nt_active()) {
            /* phase8: 经 Object 命名空间 + Native 服务, 不再
             * win_path 剥任意盘符; 异盘/越卷响亮拒绝。 */
            char dos[512];
            if (guest_str(c, x[0], dos, sizeof(dos),
                          fn[10] == 'W') <= 0) {
                c->last_error = 87; x[0] = (uint64_t)-1; return 1;
            }
            int slot = -1;
            for (int i = 0; i < 64; i++)
                if (!g_file_fd[i]) { slot = i; break; }
            if (slot < 0) {
                c->last_error = 4; x[0] = (uint64_t)-1; return 1;
            }
            char dosq[768];
            const char *dosp = dos;
            if (g_cwd_rel[0] && !(dos[0] && dos[1] == ':' &&
                (dos[2] == '\\' || dos[2] == '/')) &&
                dos[0] != '\\' && dos[0] != '/') {
                char cwdw[280]; size_t o = 0;
                for (const char *q = g_cwd_rel; *q; q++)
                    cwdw[o++] = *q == '/' ? '\\' : *q;
                cwdw[o] = 0;
                snprintf(dosq, sizeof(dosq), "C:\\%s\\%s", cwdw,
                         dos[0] && dos[1] == ':' ? dos + 2 : dos);
                dosp = dosq;
            }
            uint64_t nth = 0; uint32_t werr = 0;
            int fd = uk_pe_nt_create_file(dosp, (uint32_t)x[1],
                (uint32_t)x[2], (uint32_t)x[4], &nth, &werr);
            if (fd < 0) {
                c->last_error = werr; x[0] = (uint64_t)-1; return 1;
            }
            g_file_fd[slot] = fd + 1;
            g_file_nt[slot] = nth;
            g_io32[2]++;               /* phase32 其它操作 */
            c->last_error = 0;
            x[0] = FILE_HANDLE_BASE + (uint64_t)slot * 4;
            return 1;
        }
        char path[512];
        int pr = win_path(c, x[0], fn[10] == 'W', path, sizeof(path));
        if (pr != 0) {
            c->last_error = pr == -2 ? 5 : 87;
            x[0] = (uint64_t)-1; return 1;
        }
        int want_r = (x[1] & 0x80000000ull) != 0;
        int want_w = (x[1] & 0x40000000ull) != 0;
        int flags = want_r && want_w ? O_RDWR :
                    want_w ? O_WRONLY : O_RDONLY;
        switch ((uint32_t)x[4]) {      /* dwCreationDisposition */
        case 1: flags |= O_CREAT | O_EXCL; break;   /* CREATE_NEW */
        case 2: flags |= O_CREAT | O_TRUNC; break;  /* CREATE_ALWAYS */
        case 3: break;                              /* OPEN_EXISTING */
        case 4: flags |= O_CREAT; break;            /* OPEN_ALWAYS */
        case 5: flags |= O_TRUNC; break;            /* TRUNCATE_EXISTING */
        default:
            c->last_error = 87; x[0] = (uint64_t)-1; return 1;
        }
        int slot = -1;
        for (int i = 0; i < 64; i++)
            if (!g_file_fd[i]) { slot = i; break; }
        if (slot < 0) {
            c->last_error = 4; x[0] = (uint64_t)-1; return 1;
        }
        int fd = open(path, flags, 0644);
        if (fd < 0) {
            c->last_error = win_errno(errno);
            x[0] = (uint64_t)-1; return 1;
        }
        g_file_fd[slot] = fd + 1;
        g_io32[2]++;                   /* phase32 其它操作 */
        c->last_error = 0;
        x[0] = FILE_HANDLE_BASE + (uint64_t)slot * 4;
        return 1;
    }
    if (!strcmp(fn, "CloseHandle")) {
        if (x[0] >= PROC_HANDLE_BASE28 &&   /* phase28 真进程句柄 */
            x[0] < PROC_HANDLE_BASE28 + 16ull * 4 && !(x[0] & 3)) {
            if (!proc_handle_ok28(x[0])) {
                c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
                return 1;
            }
            g_proc_h28[(x[0] - PROC_HANDLE_BASE28) / 4] = 0;
            x[0] = 1; return 1;
        }
        /* phase5: 线程句柄关闭 (已跑完释放槽; 挂起线程关句柄
         * 后槽保留至进程结束登记, 句柄面失效) */
        if (x[0] >= THREAD_HANDLE_BASE &&
            x[0] < THREAD_HANDLE_BASE + 32ull * 4 && !(x[0] & 3)) {
            int slot = thread_slot(x[0]);
            if (slot < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
                return 1;
            }
            /* phase7: 只关本句柄值, 引用归零才释放/封槽 */
            g_thread_h[(x[0] - THREAD_HANDLE_BASE) / 4] = 0;
            if (--g_thread_ref[slot] == 0) {
                if (g_thread[slot].done)
                    g_thread[slot].used = 0;
                else
                    g_thread[slot].closed = 1;
            }
            x[0] = 1; return 1;
        }
        /* phase6: 同步句柄关闭 (引用计数归零释放槽) */
        if (x[0] >= SYNC_HANDLE_BASE &&
            x[0] < SYNC_HANDLE_BASE + 64ull * 4 && !(x[0] & 3)) {
            int slot = sync_slot(x[0]);
            if (slot < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
                return 1;
            }
            /* phase7: 只关本句柄值, 对象引用计数归零释放槽 */
            g_sync_h[(x[0] - SYNC_HANDLE_BASE) / 4] = 0;
            if (--g_sync[slot].ref == 0)
                memset(&g_sync[slot], 0, sizeof(g_sync[slot]));
            x[0] = 1; return 1;
        }
        /* phase3: 映射句柄亦可 CloseHandle (视图存活独立) */
        if (x[0] >= MAP_HANDLE_BASE &&
            x[0] < MAP_HANDLE_BASE + 16ull * 4 && !(x[0] & 3)) {
            int slot = (int)((x[0] - MAP_HANDLE_BASE) / 4);
            if (!g_map[slot].used) {
                c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
                return 1;
            }
            if (g_map[slot].fd >= 0) close(g_map[slot].fd);
            g_map[slot].used = 0; g_map[slot].fd = -1;
            g_map[slot].name[0] = 0;
            x[0] = 1; return 1;
        }
        int fd = handle_fd(c, x[0]);
        if (fd < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        int slot = (int)((x[0] - FILE_HANDLE_BASE) / 4);
        close(fd);
        g_io32[2]++;                   /* phase32 其它操作 */
        g_file_fd[slot] = 0;
        if (g_file_nt[slot]) { uk_pe_nt_close(g_file_nt[slot]);
                                g_file_nt[slot] = 0; }
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "SetFilePointer") ||
        !strcmp(fn, "SetFilePointerEx")) {
        int fd = handle_fd(c, x[0]);
        if (fd < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE;
            x[0] = (uint64_t)-1; return 1;
        }
        int64_t dist; int method; uint64_t newpos_va = 0;
        if (fn[14] == 'E') {           /* Ex: x1=dist64 x2=newpos* x3=method */
            dist = (int64_t)x[1]; newpos_va = x[2];
            method = (int)x[3];
        } else {                       /* x1=low x2=high* x3=method */
            int32_t hi = 0;
            if (x[2] && guest_ok(c, x[2], 4))
                hi = (int32_t)rd32(c->mem + x[2]);
            dist = (int64_t)(((uint64_t)(uint32_t)hi << 32) |
                             (uint32_t)x[1]);
            method = (int)x[3];
        }
        int whence = method == 0 ? SEEK_SET :
                     method == 1 ? SEEK_CUR :
                     method == 2 ? SEEK_END : -1;
        if (whence < 0) {
            c->last_error = 87; x[0] = (uint64_t)-1; return 1;
        }
        off_t r = lseek(fd, (off_t)dist, whence);
        if (r < 0) {
            c->last_error = win_errno(errno);
            x[0] = (uint64_t)-1; return 1;
        }
        if (fn[14] == 'E') {
            if (newpos_va && guest_ok(c, newpos_va, 8))
                wr64(c->mem + newpos_va, (uint64_t)r);
            x[0] = 1;
        } else {
            if (x[2] && guest_ok(c, x[2], 4))
                wr32(c->mem + x[2], (uint32_t)((uint64_t)r >> 32));
            x[0] = (uint32_t)r;
        }
        return 1;
    }
    if (!strcmp(fn, "GetFileSize") || !strcmp(fn, "GetFileSizeEx")) {
        int fd = handle_fd(c, x[0]);
        struct stat st;
        if (fd < 0 || fstat(fd, &st) < 0) {
            c->last_error = fd < 0 ? WIN_ERROR_INVALID_HANDLE
                                   : win_errno(errno);
            x[0] = fn[11] == 'E' ? 0 : (uint64_t)-1; return 1;
        }
        if (fn[11] == 'E') {
            if (x[1] && guest_ok(c, x[1], 8))
                wr64(c->mem + x[1], (uint64_t)st.st_size);
            x[0] = 1;
        } else {
            if (x[1] && guest_ok(c, x[1], 4))
                wr32(c->mem + x[1],
                     (uint32_t)((uint64_t)st.st_size >> 32));
            x[0] = (uint32_t)st.st_size;
        }
        return 1;
    }
    if (!strcmp(fn, "DeleteFileA") || !strcmp(fn, "DeleteFileW")) {
        if (uk_pe_nt_active()) {
            char dos[512];
            if (guest_str(c, x[0], dos, sizeof(dos),
                          fn[10] == 'W') <= 0) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            char dosq[768];
            const char *dosp = dos;
            if (g_cwd_rel[0] && !(dos[0] && dos[1] == ':' &&
                (dos[2] == '\\' || dos[2] == '/')) &&
                dos[0] != '\\' && dos[0] != '/') {
                char cwdw[280]; size_t o = 0;
                for (const char *q = g_cwd_rel; *q; q++)
                    cwdw[o++] = *q == '/' ? '\\' : *q;
                cwdw[o] = 0;
                snprintf(dosq, sizeof(dosq), "C:\\%s\\%s", cwdw,
                         dos[0] && dos[1] == ':' ? dos + 2 : dos);
                dosp = dosq;
            }
            uint32_t werr = 0;
            x[0] = uk_pe_nt_delete_file(dosp, &werr) ? 1 : 0;
            if (!x[0]) c->last_error = werr;
            else g_io32[2]++;          /* phase32 其它操作 */
            return 1;
        }
        char path[512];
        int pr = win_path(c, x[0], fn[10] == 'W', path, sizeof(path));
        if (pr != 0) { c->last_error = pr == -2 ? 5 : 87; x[0] = 0;
                       return 1; }
        if (unlink(path) < 0) {
            c->last_error = win_errno(errno); x[0] = 0; return 1;
        }
        g_io32[2]++;                   /* phase32 其它操作 */
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "MoveFileA") || !strcmp(fn, "MoveFileW") ||
        !strcmp(fn, "MoveFileExA") || !strcmp(fn, "MoveFileExW") ||
        !strcmp(fn, "CopyFileA") || !strcmp(fn, "CopyFileW")) {
        /* NT Object phase10: 双路径面。bridge active 时经
         * Object 命名空间校验落 rootfs (异盘/越卷响亮拒绝,
         * 打开中 move 共享冲突 32); inactive 保持宿主 cwd
         * 旧面同口径 (flags 校验/已存码一致)。 */
        int is_copy = fn[0] == 'C';
        int wide = fn[strlen(fn) - 1] == 'W';
        uint32_t flags = fn[8] == 'E' ? (uint32_t)x[2] : 0;
        if (uk_pe_nt_active()) {
            char dos1[512], dos2[512], dosq1[768], dosq2[768];
            if (guest_str(c, x[0], dos1, sizeof(dos1), wide) <= 0 ||
                guest_str(c, x[1], dos2, sizeof(dos2), wide) <= 0) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            uint32_t werr = 0;
            int ok = is_copy
                ? uk_pe_nt_copy_file(
                      pe_dos_with_cwd(dos1, dosq1, sizeof(dosq1)),
                      pe_dos_with_cwd(dos2, dosq2, sizeof(dosq2)),
                      x[2] != 0, &werr)
                : uk_pe_nt_move_file(
                      pe_dos_with_cwd(dos1, dosq1, sizeof(dosq1)),
                      pe_dos_with_cwd(dos2, dosq2, sizeof(dosq2)),
                      flags, &werr);
            x[0] = ok ? 1 : 0;
            if (!ok) c->last_error = werr;
            return 1;
        }
        char path1[512], path2[512];
        int pr1 = win_path(c, x[0], wide, path1, sizeof(path1));
        int pr2 = win_path(c, x[1], wide, path2, sizeof(path2));
        if (pr1 != 0 || pr2 != 0) {
            c->last_error = (pr1 == -2 || pr2 == -2) ? 5 : 87;
            x[0] = 0; return 1;
        }
        struct stat sst, dst_st;
        if (stat(path1, &sst) < 0) {
            c->last_error = 2; x[0] = 0; return 1;
        }
        int dst_existed = lstat(path2, &dst_st) == 0;
        if (is_copy) {
            if (S_ISDIR(sst.st_mode)) {
                c->last_error = 5; x[0] = 0; return 1;
            }
            if (dst_existed && x[2]) {
                c->last_error = 80; x[0] = 0; return 1;
            }
            if (dst_existed && S_ISDIR(dst_st.st_mode)) {
                c->last_error = 5; x[0] = 0; return 1;
            }
            int in = open(path1, O_RDONLY);
            int out = in >= 0 ? open(path2,
                O_WRONLY | O_CREAT | O_TRUNC,
                (mode_t)(sst.st_mode & 0777)) : -1;
            if (in < 0 || out < 0) {
                c->last_error = win_errno(errno);
                if (in >= 0) close(in);
                if (out >= 0) close(out);
                x[0] = 0; return 1;
            }
            char buf[8192]; ssize_t r; int bad = 0;
            while ((r = read(in, buf, sizeof(buf))) > 0) {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(out, buf + off,
                                      (size_t)(r - off));
                    if (w <= 0) { bad = 1; break; }
                    off += w;
                }
                if (bad) break;
            }
            if (r < 0) bad = 1;
            close(in);
            if (close(out) < 0) bad = 1;
            if (bad && !dst_existed) unlink(path2);
            c->last_error = bad ? 5 : 0;
            x[0] = bad ? 0 : 1; return 1;
        }
        if (flags & ~0xbu) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        if (dst_existed && !(flags & 0x1u)) {
            c->last_error = 183; x[0] = 0; return 1;
        }
        if (rename(path1, path2) < 0) {
            c->last_error = win_errno(errno); x[0] = 0; return 1;
        }
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "GetFileAttributesA") ||
        !strcmp(fn, "GetFileAttributesW")) {
        if (uk_pe_nt_active()) {
            /* phase9: 经桥接命名空间校验, 异盘/越卷响亮拒绝 */
            char dos[512], dosq[768];
            if (guest_str(c, x[0], dos, sizeof(dos),
                          fn[17] == 'W') <= 0) {
                c->last_error = 87; x[0] = (uint64_t)-1; return 1;
            }
            uint32_t attrs = 0, werr = 0;
            if (!uk_pe_nt_get_attributes(
                    pe_dos_with_cwd(dos, dosq, sizeof(dosq)),
                    &attrs, &werr)) {
                c->last_error = werr; x[0] = (uint64_t)-1; return 1;
            }
            x[0] = attrs; return 1;
        }
        char path[512];
        int pr = win_path(c, x[0], fn[17] == 'W', path, sizeof(path));
        struct stat st;
        if (pr != 0 || stat(path, &st) < 0) {
            c->last_error = pr == -2 ? 5 :
                            pr != 0 ? 87 : win_errno(errno);
            x[0] = (uint64_t)-1; return 1;
        }
        x[0] = S_ISDIR(st.st_mode) ? 0x10 : 0x80;
        return 1;
    }
    if (!strcmp(fn, "FlushFileBuffers")) {
        int fd = handle_fd(c, x[0]);
        if (fd < 0) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        x[0] = fsync(fd) == 0 ? 1 : 0;
        if (!x[0]) c->last_error = win_errno(errno);
        return 1;
    }
    if (!strcmp(fn, "SetEndOfFile")) {
        int fd = handle_fd(c, x[0]);
        off_t pos = fd >= 0 ? lseek(fd, 0, SEEK_CUR) : -1;
        if (fd < 0 || pos < 0 || ftruncate(fd, pos) < 0) {
            c->last_error = fd < 0 ? WIN_ERROR_INVALID_HANDLE
                                   : win_errno(errno);
            x[0] = 0; return 1;
        }
        x[0] = 1; return 1;
    }
    /* ---- phase3 目录面分发 ---- */
    if (!strcmp(fn, "CreateDirectoryA") ||
        !strcmp(fn, "CreateDirectoryW") ||
        !strcmp(fn, "RemoveDirectoryA") ||
        !strcmp(fn, "RemoveDirectoryW")) {
        if (uk_pe_nt_active()) {
            /* phase9: 目录建/删经桥接落 rootfs, 不落宿主 cwd */
            char dos[512], dosq[768];
            if (guest_str(c, x[0], dos, sizeof(dos),
                          fn[strlen(fn) - 1] == 'W') <= 0) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            uint32_t werr = 0;
            const char *dosp =
                pe_dos_with_cwd(dos, dosq, sizeof(dosq));
            int ok = fn[0] == 'C'
                ? uk_pe_nt_create_directory(dosp, &werr)
                : uk_pe_nt_remove_directory(dosp, &werr);
            if (!ok) c->last_error = werr;
            x[0] = ok ? 1 : 0; return 1;
        }
        char path[512];
        int pr = win_path(c, x[0], fn[strlen(fn) - 1] == 'W',
                          path, sizeof(path));
        if (pr != 0) { c->last_error = pr == -2 ? 5 : 87; x[0] = 0;
                       return 1; }
        int r = fn[0] == 'C' ? mkdir(path, 0755) : rmdir(path);
        if (r < 0) {
            c->last_error = errno == EEXIST ? 183 :
                            errno == ENOTEMPTY ? 145 : win_errno(errno);
            x[0] = 0; return 1;
        }
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "FindFirstFileA") ||
        !strcmp(fn, "FindFirstFileW")) {
        char path[512];
        int wide = fn[strlen(fn) - 1] == 'W';
        if (uk_pe_nt_active()) {
            /* phase9: 目录部经桥接翻译为 rootfs 宿主路径,
             * 通配 pattern 留本面匹配; 目录部含通配响亮拒绝 */
            char dos[512], dosq[768], dirpart[512], pat[128];
            if (guest_str(c, x[0], dos, sizeof(dos), wide) <= 0) {
                c->last_error = 87; x[0] = (uint64_t)-1; return 1;
            }
            const char *full =
                pe_dos_with_cwd(dos, dosq, sizeof(dosq));
            const char *sep = NULL;
            for (const char *q = full; *q; q++)
                if (*q == '\\' || *q == '/') sep = q;
            if (sep && sep != full) {
                size_t dl = (size_t)(sep - full);
                if (dl >= sizeof(dirpart)) {
                    c->last_error = 87; x[0] = (uint64_t)-1;
                    return 1;
                }
                memcpy(dirpart, full, dl); dirpart[dl] = 0;
                if (dl == 2 && dirpart[1] == ':')
                    snprintf(dirpart, sizeof(dirpart), "C:\\");
                snprintf(pat, sizeof(pat), "%s", sep + 1);
            } else {
                snprintf(dirpart, sizeof(dirpart), "C:\\");
                snprintf(pat, sizeof(pat), "%s", full);
            }
            if (!pat[0]) snprintf(pat, sizeof(pat), "*");
            if (strchr(dirpart, '*') || strchr(dirpart, '?')) {
                c->last_error = 87; x[0] = (uint64_t)-1; return 1;
            }
            char hostdir[768]; uint32_t werr = 0;
            if (!uk_pe_nt_translate_path(dirpart, hostdir,
                                         sizeof(hostdir), &werr)) {
                c->last_error = werr; x[0] = (uint64_t)-1; return 1;
            }
            int slot = -1;
            for (int i = 0; i < 16; i++)
                if (!g_find[i].dir) { slot = i; break; }
            DIR *dir = slot >= 0 ? opendir(hostdir) : NULL;
            if (!dir) {
                c->last_error = slot < 0 ? 4 : win_errno(errno);
                x[0] = (uint64_t)-1; return 1;
            }
            g_find[slot].dir = dir;
            snprintf(g_find[slot].dirpath,
                     sizeof(g_find[slot].dirpath), "%s", hostdir);
            snprintf(g_find[slot].pattern,
                     sizeof(g_find[slot].pattern), "%s", pat);
            char name[256];
            if (!find_next_match(slot, name, sizeof(name)) ||
                fill_find_data(c, x[1], wide, hostdir, name) < 0) {
                closedir(dir); g_find[slot].dir = NULL;
                c->last_error = 2; x[0] = (uint64_t)-1; return 1;
            }
            x[0] = FIND_HANDLE_BASE + (uint64_t)slot * 4;
            return 1;
        }
        int pr = win_path(c, x[0], wide, path, sizeof(path));
        if (pr != 0) { c->last_error = pr == -2 ? 5 : 87;
                       x[0] = (uint64_t)-1; return 1; }
        char *slash = strrchr(path, '/');
        char dirpath[512], pattern[128];
        if (slash) {
            size_t dl = (size_t)(slash - path);
            if (dl >= sizeof(dirpath)) dl = sizeof(dirpath) - 1;
            memcpy(dirpath, path, dl); dirpath[dl] = 0;
            snprintf(pattern, sizeof(pattern), "%s", slash + 1);
        } else {
            snprintf(dirpath, sizeof(dirpath), ".");
            snprintf(pattern, sizeof(pattern), "%s", path);
        }
        if (!pattern[0]) snprintf(pattern, sizeof(pattern), "*");
        int slot = -1;
        for (int i = 0; i < 16; i++)
            if (!g_find[i].dir) { slot = i; break; }
        DIR *dir = slot >= 0 ? opendir(dirpath) : NULL;
        if (!dir) {
            c->last_error = slot < 0 ? 4 : win_errno(errno);
            x[0] = (uint64_t)-1; return 1;
        }
        g_find[slot].dir = dir;
        snprintf(g_find[slot].dirpath,
                 sizeof(g_find[slot].dirpath), "%s", dirpath);
        snprintf(g_find[slot].pattern,
                 sizeof(g_find[slot].pattern), "%s", pattern);
        char name[256];
        if (!find_next_match(slot, name, sizeof(name)) ||
            fill_find_data(c, x[1], wide, dirpath, name) < 0) {
            closedir(dir); g_find[slot].dir = NULL;
            c->last_error = 2; x[0] = (uint64_t)-1; return 1;
        }
        x[0] = FIND_HANDLE_BASE + (uint64_t)slot * 4;
        return 1;
    }
    if (!strcmp(fn, "FindNextFileA") ||
        !strcmp(fn, "FindNextFileW")) {
        int wide = fn[strlen(fn) - 1] == 'W';
        if (x[0] < FIND_HANDLE_BASE ||
            x[0] >= FIND_HANDLE_BASE + 16ull * 4 || (x[0] & 3)) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        int slot = (int)((x[0] - FIND_HANDLE_BASE) / 4);
        char name[256];
        if (!g_find[slot].dir ||
            !find_next_match(slot, name, sizeof(name))) {
            c->last_error = 18;    /* ERROR_NO_MORE_FILES */
            x[0] = 0; return 1;
        }
        if (fill_find_data(c, x[1], wide, g_find[slot].dirpath,
                           name) < 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "FindClose")) {
        if (x[0] < FIND_HANDLE_BASE ||
            x[0] >= FIND_HANDLE_BASE + 16ull * 4 || (x[0] & 3)) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        int slot = (int)((x[0] - FIND_HANDLE_BASE) / 4);
        if (!g_find[slot].dir) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        closedir(g_find[slot].dir);
        g_find[slot].dir = NULL;
        x[0] = 1; return 1;
    }
    if (!strcmp(fn, "GetCurrentDirectoryA") ||
        !strcmp(fn, "GetCurrentDirectoryW")) {
        /* NT 入口 phase3: 回 guest 形 C:\\sub, 不泄宿主 cwd。 */
        int wide = fn[strlen(fn) - 1] == 'W';
        char cwd[300];
        if (g_cwd_rel[0]) {
            size_t o = 0;
            const char *pre = "C:\\";
            while (pre[o]) { cwd[o] = pre[o]; o++; }
            for (const char *q = g_cwd_rel; *q; q++)
                cwd[o++] = *q == '/' ? '\\' : *q;
            cwd[o] = 0;
        } else {
            snprintf(cwd, sizeof(cwd), "C:\\");
        }
        uint64_t need = strlen(cwd) + 1;
        if (x[0] < need || !guest_ok(c, x[1], need * (wide ? 2 : 1))) {
            x[0] = need; return 1;   /* 缓冲不足回所需长度 */
        }
        if (wide) {
            for (size_t i = 0; i < need; i++) {
                c->mem[x[1] + i * 2] = (uint8_t)cwd[i];
                c->mem[x[1] + i * 2 + 1] = 0;
            }
        } else {
            memcpy(c->mem + x[1], cwd, need);
        }
        x[0] = need - 1; return 1;
    }
    if (!strcmp(fn, "SetCurrentDirectoryA") ||
        !strcmp(fn, "SetCurrentDirectoryW")) {
        /* NT 入口 phase3: 只改 guest cwd 状态 (相对当前 guest
         * cwd 解析, .. 不越 C:\\ 根), 验目录存在后生效;
         * 不 chdir 宿主进程。 */
        char raw[512], rel[512];
        if (guest_str(c, x[0], raw, sizeof(raw),
                      fn[strlen(fn) - 1] == 'W') <= 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        const char *p = raw;
        int absolute = 0;
        if (!strncmp(p, "\\\\?\\", 4)) { p += 4; absolute = 1; }
        if (p[0] && p[1] == ':') {
            if (p[0] != 'C' && p[0] != 'c') {
                c->last_error = 5; x[0] = 0; return 1;
            }
            if (p[2] == '\\' || p[2] == '/') absolute = 1;
            p += 2;
        }
        if (*p == '\\' || *p == '/') absolute = 1;
        while (*p == '\\' || *p == '/') p++;
        if (absolute) rel[0] = 0;
        else snprintf(rel, sizeof(rel), "%s", g_cwd_rel);
        /* 逐分量拼入, . 跳过, .. 弹栈, 越根拒绝 */
        char work[512];
        snprintf(work, sizeof(work), "%s", p);
        for (char *tok = strtok(work, "\\/"); tok;
             tok = strtok(NULL, "\\/")) {
            if (!strcmp(tok, ".")) continue;
            if (!strcmp(tok, "..")) {
                char *sl = strrchr(rel, '/');
                if (!rel[0]) {
                    c->last_error = 5; x[0] = 0; return 1;
                }
                if (sl) *sl = 0; else rel[0] = 0;
                continue;
            }
            size_t cur = strlen(rel), tl = strlen(tok);
            if (cur + tl + 2 >= sizeof(rel)) {
                c->last_error = 87; x[0] = 0; return 1;
            }
            if (cur) rel[cur++] = '/';
            memcpy(rel + cur, tok, tl + 1);
        }
        char host[1024];
        if (uk_pe_nt_active()) {
            /* phase9: guest cwd 经桥接命名空间校验翻译后
             * 再验目录存在, 不直拼 rootfs 宿主路径 */
            char doscwd[600], relw[512]; size_t o = 0;
            for (const char *q = rel; *q && o + 1 < sizeof(relw); q++)
                relw[o++] = *q == '/' ? '\\' : *q;
            relw[o] = 0;
            snprintf(doscwd, sizeof(doscwd), "C:\\%s", relw);
            uint32_t werr = 0;
            if (!uk_pe_nt_translate_path(doscwd, host, sizeof(host),
                                         &werr)) {
                c->last_error = werr; x[0] = 0; return 1;
            }
        } else if (g_nt_rootfs[0])
            snprintf(host, sizeof(host), "%s/%s", g_nt_rootfs, rel);
        else
            snprintf(host, sizeof(host), "%s", rel[0] ? rel : ".");
        struct stat st;
        if (stat(host, &st) != 0 || !S_ISDIR(st.st_mode)) {
            c->last_error = 267;       /* ERROR_DIRECTORY */
            x[0] = 0; return 1;
        }
        snprintf(g_cwd_rel, sizeof(g_cwd_rel), "%s", rel);
        x[0] = 1; return 1;
    }
    /* ---- phase3 文件映射面分发 ---- */
    if (!strcmp(fn, "CreateFileMappingA") ||
        !strcmp(fn, "CreateFileMappingW")) {
        /* x0=hFile x1=sec x2=protect x3=sizeHigh x4=sizeLow x5=name */
        char name[64] = {0};
        if (x[5] && guest_str(c, x[5], name, sizeof(name),
                              fn[strlen(fn) - 1] == 'W') < 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        if (name[0])
            for (int i = 0; i < 16; i++)
                if (g_map[i].used && !strcmp(g_map[i].name, name)) {
                    c->last_error = 183;   /* ERROR_ALREADY_EXISTS */
                    x[0] = MAP_HANDLE_BASE + (uint64_t)i * 4;
                    return 1;
                }
        uint64_t size = (x[3] << 32) | (uint32_t)x[4];
        int fd = -1;
        if (x[0] != (uint64_t)-1) {
            int hfd = handle_fd(c, x[0]);
            if (hfd < 0) {
                c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
                return 1;
            }
            fd = dup(hfd);
            if (!size) {
                struct stat st;
                if (fstat(fd, &st) == 0) size = (uint64_t)st.st_size;
            }
        }
        if (!size) {
            if (fd >= 0) close(fd);
            c->last_error = 87; x[0] = 0; return 1;
        }
        int slot = -1;
        for (int i = 0; i < 16; i++)
            if (!g_map[i].used) { slot = i; break; }
        if (slot < 0) {
            if (fd >= 0) close(fd);
            c->last_error = 4; x[0] = 0; return 1;
        }
        g_map[slot].used = 1; g_map[slot].fd = fd;
        g_map[slot].size = size;
        snprintf(g_map[slot].name, sizeof(g_map[slot].name),
                 "%s", name);
        c->last_error = 0;
        x[0] = MAP_HANDLE_BASE + (uint64_t)slot * 4;
        return 1;
    }
    if (!strcmp(fn, "MapViewOfFile")) {
        /* x0=hMap x1=access x2=offHigh x3=offLow x4=bytes(0=余量) */
        if (x[0] < MAP_HANDLE_BASE ||
            x[0] >= MAP_HANDLE_BASE + 16ull * 4 || (x[0] & 3)) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        int slot = (int)((x[0] - MAP_HANDLE_BASE) / 4);
        if (!g_map[slot].used) {
            c->last_error = WIN_ERROR_INVALID_HANDLE; x[0] = 0;
            return 1;
        }
        uint64_t off = (x[2] << 32) | (uint32_t)x[3];
        uint64_t size = x[4] ? x[4] :
            (off < g_map[slot].size ? g_map[slot].size - off : 0);
        if (!size || off + size > g_map[slot].size) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        int v = -1;
        for (int i = 0; i < 16; i++)
            if (!g_view[i].used) { v = i; break; }
        uint64_t va = v >= 0 ? bump_alloc(c, size) : 0;
        if (!va) {
            c->last_error = WIN_ERROR_NOT_ENOUGH_MEMORY; x[0] = 0;
            return 1;
        }
        if (g_map[slot].fd >= 0) {
            uint64_t done = 0;
            while (done < size) {
                ssize_t r = pread(g_map[slot].fd,
                                  c->mem + va + done,
                                  (size_t)(size - done),
                                  (off_t)(off + done));
                if (r <= 0) break;
                done += (uint64_t)r;
            }
        }
        g_view[v].used = 1; g_view[v].va = va; g_view[v].size = size;
        g_view[v].off = off;
        g_view[v].fd = g_map[slot].fd >= 0 ? dup(g_map[slot].fd) : -1;
        /* FILE_MAP_WRITE=2 / ALL_ACCESS=0xf001f 含写位 */
        g_view[v].writable = (x[1] & 2) != 0;
        x[0] = va; return 1;
    }
    if (!strcmp(fn, "UnmapViewOfFile") ||
        !strcmp(fn, "FlushViewOfFile")) {
        int flush_only = fn[0] == 'F';
        int v = -1;
        for (int i = 0; i < 16; i++)
            if (g_view[i].used && x[0] >= g_view[i].va &&
                x[0] < g_view[i].va + g_view[i].size)
                v = i;
        if (v < 0) {
            c->last_error = 87; x[0] = 0; return 1;
        }
        if (view_writeback(c, v) < 0) {
            c->last_error = win_errno(errno); x[0] = 0; return 1;
        }
        if (!flush_only) {
            if (g_view[v].fd >= 0) close(g_view[v].fd);
            g_view[v].used = 0; g_view[v].fd = -1;
        }
        x[0] = 1; return 1;
    }
    /* 目录内但未分发: 不冒充, 同未知面响亮停机 */
    c->unknown_calls++;
    snprintf(c->last_unknown, sizeof(c->last_unknown), "%s!%s",
             c->info->stub_dll[id], fn);
    fprintf(stderr, "pe-arm64: Win32 函数 %s 已登记未分发, "
                    "响亮停机 (exit 126)\n", c->last_unknown);
    halt126_23(halt, exitcode); /* phase23 */
    return 1;
}
