#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "seltran_paths.h"

#ifndef PAGE_SIZE
#define PAGE_SIZE 4096ULL
#endif
#define MAX_PHDRS 64

struct elf_image {
    uint64_t base;
    uint64_t entry;
    uint64_t phdr;
    uint16_t phent;
    uint16_t phnum;
    uint64_t min_vaddr;
    uint64_t max_vaddr;
};

static uint64_t page_down(uint64_t v) { return v & ~(PAGE_SIZE - 1ULL); }
static uint64_t page_up(uint64_t v) { return (v + PAGE_SIZE - 1ULL) & ~(PAGE_SIZE - 1ULL); }

static int read_at(int fd, uint64_t off, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    if (lseek(fd, (off_t)off, SEEK_SET) != (off_t)off) return -1;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

// targetSdk 29+ runs the app under untrusted_app_29 seccomp, which kills the
// process on setuid/setgid family syscalls (SYS_SECCOMP). Guest binaries linked
// against the rebuilt libc.so already emulate credentials, but static binaries
// (mdnsd, etc.) carry their own libc wrappers. Patch those raw syscall pairs in
// the mapped image to "mov w0,#0; ret" so they behave like the virtual
// credential layer instead of dying.
static void patch_cred_syscalls(void *base, size_t size) {
    uint32_t *w = (uint32_t *)base;
    size_t n = size / sizeof(uint32_t);
    if (n < 2) return;
    for (size_t i = 0; i + 1 < n; ++i) {
        uint32_t a = w[i], b = w[i + 1];
        if (b != 0xD4000001u) continue; // svc #0
        int is_movz = ((a & 0xFFE0001Fu) == 0xD2800008u) || ((a & 0xFFE0001Fu) == 0x52800008u);
        if (!is_movz) continue;
        uint32_t imm = (a >> 5) & 0xFFFFu;
        switch (imm) {
            case 143: case 144: case 145: case 146: case 147: case 149:
            case 151: case 152: case 159: case 161: case 162:
                w[i] = 0x52800000u;     // mov w0, #0
                w[i + 1] = 0xD65F03C0u; // ret
                break;
            default: break;
        }
    }
}

static int seg_prot(uint32_t flags) {
    int prot = 0;
    if (flags & PF_R) prot |= PROT_READ;
    if (flags & PF_W) prot |= PROT_WRITE;
    if (flags & PF_X) prot |= PROT_EXEC;
    return prot;
}

static int load_image(const char *path, struct elf_image *img, char *interp, size_t interp_cap) {
    memset(img, 0, sizeof(*img));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    Elf64_Ehdr eh;
    if (read_at(fd, 0, &eh, sizeof(eh)) != 0) { close(fd); return -1; }
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        eh.e_machine != EM_AARCH64 ||
        eh.e_phentsize != sizeof(Elf64_Phdr) ||
        eh.e_phnum == 0 || eh.e_phnum > MAX_PHDRS) {
        close(fd); return -1;
    }
    Elf64_Phdr ph[MAX_PHDRS];
    if (read_at(fd, eh.e_phoff, ph, (size_t)eh.e_phnum * sizeof(Elf64_Phdr)) != 0) {
        close(fd); return -1;
    }
    uint64_t min_v = ~0ULL, max_v = 0, phdr_v = 0, interp_off = 0, interp_sz = 0;
    int have_phdr = 0, have_interp = 0;
    for (uint16_t i = 0; i < eh.e_phnum; ++i) {
        if (ph[i].p_type == PT_LOAD) {
            uint64_t a = page_down(ph[i].p_vaddr);
            uint64_t b = page_up(ph[i].p_vaddr + ph[i].p_memsz);
            if (a < min_v) min_v = a;
            if (b > max_v) max_v = b;
        } else if (ph[i].p_type == PT_PHDR) {
            phdr_v = ph[i].p_vaddr; have_phdr = 1;
        } else if (ph[i].p_type == PT_INTERP && ph[i].p_filesz > 0) {
            interp_off = ph[i].p_offset;
            interp_sz = ph[i].p_filesz;
            have_interp = 1;
        }
    }
    if (min_v == ~0ULL || max_v <= min_v) { close(fd); return -1; }
    if (eh.e_type == ET_DYN) {
        void *res = mmap(NULL, (size_t)(max_v - min_v), PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (res == MAP_FAILED) { close(fd); return -1; }
        img->base = (uint64_t)(uintptr_t)res - min_v;
    } else if (eh.e_type == ET_EXEC) {
        img->base = 0;
    } else {
        close(fd); return -1;
    }
    if (!have_phdr) {
        uint64_t phend = eh.e_phoff + (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr);
        for (uint16_t i = 0; i < eh.e_phnum; ++i) {
            if (ph[i].p_type == PT_LOAD &&
                ph[i].p_offset <= eh.e_phoff &&
                phend <= ph[i].p_offset + ph[i].p_filesz) {
                phdr_v = ph[i].p_vaddr + (eh.e_phoff - ph[i].p_offset);
                have_phdr = 1;
                break;
            }
        }
    }
    img->entry = eh.e_entry;
    img->phdr = have_phdr ? phdr_v : eh.e_phoff;
    img->phent = eh.e_phentsize;
    img->phnum = eh.e_phnum;
    img->min_vaddr = min_v;
    img->max_vaddr = max_v;
    for (uint16_t i = 0; i < eh.e_phnum; ++i) {
        if (ph[i].p_type != PT_LOAD) continue;
        uint64_t seg_start = page_down(img->base + ph[i].p_vaddr);
        uint64_t seg_end = page_up(img->base + ph[i].p_vaddr + ph[i].p_memsz);
        if (seg_end <= seg_start) continue;
        size_t len = (size_t)(seg_end - seg_start);
        void *m = mmap((void *)(uintptr_t)seg_start, len, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (m == MAP_FAILED) { close(fd); return -1; }
        if (ph[i].p_filesz) {
            if (read_at(fd, ph[i].p_offset, (void *)(uintptr_t)(img->base + ph[i].p_vaddr),
                        (size_t)ph[i].p_filesz) != 0) {
                close(fd); return -1;
            }
            if ((ph[i].p_flags & PF_X) && ph[i].p_filesz >= 8) {
                patch_cred_syscalls((void *)(uintptr_t)(img->base + ph[i].p_vaddr),
                                    (size_t)ph[i].p_filesz);
            }
        }
        if (mprotect((void *)(uintptr_t)seg_start, len, seg_prot(ph[i].p_flags)) != 0) {
            close(fd); return -1;
        }
    }
    __builtin___clear_cache((char *)(uintptr_t)(img->base + min_v),
                            (char *)(uintptr_t)(img->base + max_v));
    if (have_interp && interp && interp_cap) {
        if (interp_sz == 0 || interp_sz > interp_cap) { close(fd); return -1; }
        if (read_at(fd, interp_off, interp, (size_t)interp_sz) != 0) { close(fd); return -1; }
        interp[interp_cap - 1] = 0;
        if (memchr(interp, 0, (size_t)interp_sz) == NULL) { close(fd); return -1; }
    }
    close(fd);
    return 0;
}

static uint64_t find_env(const char *key) {
    extern char **environ;
    size_t n = strlen(key);
    for (char **e = environ; e && *e; ++e) {
        if (strncmp(*e, key, n) == 0 && (*e)[n] == '=') {
            return (uint64_t)(uintptr_t)(*e + n + 1);
        }
    }
    return 0;
}

extern char **environ;
static char g_root[512];
static char g_target[1024];
static char g_interp[1024];

__attribute__((noreturn)) static void enter_guest(uint64_t entry, uint64_t sp) {
    __asm__ volatile(
        "mov sp, %0\n"
        "br %1\n"
        :
        : "r"(sp), "r"(entry)
        : "memory");
    __builtin_unreachable();
}

static void update_auxv(char **argv, char **envp,
                        const struct elf_image *main_img,
                        const struct elf_image *interp_img) {
    uint64_t *p = (uint64_t *)(uintptr_t)(envp + 1);
    if (envp && *envp) {
        while (*envp) envp++;
        p = (uint64_t *)(uintptr_t)(envp + 1);
    }
    while (p && *p) {
        uint64_t type = p[0];
        if (type == AT_NULL) break;
        switch (type) {
            case AT_PHDR:
                p[1] = main_img->base + main_img->phdr;
                break;
            case AT_PHENT:
                p[1] = main_img->phent;
                break;
            case AT_PHNUM:
                p[1] = main_img->phnum;
                break;
            case AT_BASE:
                p[1] = interp_img ? interp_img->base : 0;
                break;
            case AT_ENTRY:
                p[1] = main_img->base + main_img->entry;
                break;
            case AT_EXECFN:
                p[1] = argv && argv[0] ? (uint64_t)(uintptr_t)argv[0] : 0;
                break;
            default:
                break;
        }
        p += 2;
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc;
    const char *data_dir = NULL;
    size_t klen = 17;
    for (char **e = envp; e && *e; ++e) {
        if (strncmp(*e, "SELTRAN_DATA_DIR=", klen) == 0) {
            data_dir = *e + klen;
            break;
        }
    }
    if (!data_dir || data_dir[0] != '/') data_dir = seltran_data_dir();
    size_t dl = strlen(data_dir);
    if (dl + 8 >= sizeof(g_root)) _exit(127);
    memcpy(g_root, data_dir, dl);
    memcpy(g_root + dl, "/rootfs", 8);

    if (!argv || !argv[0]) _exit(127);
    const char *a0 = argv[0];
    size_t rl = strlen(g_root), al = strlen(a0);
    if (rl + al + 2 >= sizeof(g_target)) _exit(127);
    memcpy(g_target, g_root, rl);
    if (a0[0] == '/') {
        memcpy(g_target + rl, a0, al + 1);
    } else {
        g_target[rl] = '/';
        memcpy(g_target + rl + 1, a0, al + 1);
    }

    struct elf_image main_img;
    char interp_path[256];
    interp_path[0] = 0;
    if (load_image(g_target, &main_img, interp_path, sizeof(interp_path)) != 0) _exit(127);
    uint64_t stack_sp = (uint64_t)(uintptr_t)(argv - 1);
    if (interp_path[0] == 0) {
        argv[0] = g_target;
        update_auxv(argv, envp, &main_img, NULL);
        enter_guest(main_img.base + main_img.entry, stack_sp);
    }
    size_t il = strlen(interp_path);
    if (rl + il + 2 >= sizeof(g_interp)) _exit(127);
    memcpy(g_interp, g_root, rl);
    if (interp_path[0] == '/') memcpy(g_interp + rl, interp_path, il + 1);
    else { g_interp[rl] = '/'; memcpy(g_interp + rl + 1, interp_path, il + 1); }

    struct elf_image interp_img;
    if (load_image(g_interp, &interp_img, NULL, 0) != 0) _exit(127);
    update_auxv(argv, envp, &main_img, &interp_img);
    enter_guest(interp_img.base + interp_img.entry, stack_sp);
}
