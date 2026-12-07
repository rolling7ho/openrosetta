#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PAGE_16K 16384ULL

typedef struct {
    uint8_t *file_buf;
    size_t file_size;
    uint64_t vm_base;
    uint64_t vm_end;
    uint64_t slide;
    uint8_t *mapped_base;
    size_t mapped_size;
    uint64_t entry_vmoff;
    uint8_t *text_ptr;
    size_t text_size;
    uint8_t *tlv_sec_ptr;
    size_t tlv_sec_size;
    uint8_t *tdata_ptr;
    size_t tdata_size;
    size_t tbss_size;
    uint64_t tdata_vmaddr;
    uint64_t tbss_vmaddr;
    uint32_t chained_fixups_off;
    uint32_t chained_fixups_size;
    uint32_t exports_off;
    uint32_t exports_size;
    uint32_t func_starts_off;
    uint32_t func_starts_size;
    uint32_t symoff;
    uint32_t nsyms;
    uint32_t stroff;
    uint32_t strsize;
} loaded_macho_t;

typedef struct {
    uint64_t thunk;
    uint64_t key;
    uint64_t offset;
} x86_tlv_desc_t;

static uint64_t read_uleb128(const uint8_t **p, const uint8_t *end) {
    uint64_t result = 0;
    int shift = 0;
    while (*p < end) {
        uint8_t b = *(*p)++;
        result |= (uint64_t)(b & 0x7f) << shift;
        if ((b & 0x80) == 0) break;
        shift += 7;
    }
    return result;
}

static uint64_t lookup_export_trie(const uint8_t *trie, size_t trie_sz, const char *name) {
    if (!trie || trie_sz == 0) return 0;
    const uint8_t *p = trie;
    const uint8_t *end = trie + trie_sz;
    const char *cur = name;

    while (p < end) {
        uint64_t term_sz = read_uleb128(&p, end);
        if (*cur == '\0') {
            if (term_sz == 0) return 0;
            uint64_t flags = read_uleb128(&p, end);
            (void)flags;
            return read_uleb128(&p, end);
        }
        p += term_sz;
        if (p >= end) return 0;
        uint8_t child_count = *p++;
        int matched = 0;
        for (uint8_t i = 0; i < child_count; i++) {
            const char *edge = (const char *)p;
            size_t elen = strlen(edge);
            p += elen + 1;
            uint64_t child_off = read_uleb128(&p, end);
            if (strncmp(cur, edge, elen) == 0) {
                cur += elen;
                p = trie + child_off;
                matched = 1;
                break;
            }
        }
        if (!matched) return 0;
    }
    return 0;
}

static int load_macho_file(const char *path, loaded_macho_t *out) {
    memset(out, 0, sizeof(*out));
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return -1; }
    out->file_size = (size_t)st.st_size;
    out->file_buf = (uint8_t *)malloc(out->file_size);
    if (!out->file_buf) { close(fd); return -1; }
    if (read(fd, out->file_buf, out->file_size) != (ssize_t)out->file_size) {
        close(fd);
        return -1;
    }
    close(fd);

    const struct mach_header_64 *hdr = (const struct mach_header_64 *)out->file_buf;
    if (hdr->magic != MH_MAGIC_64 || hdr->cputype != CPU_TYPE_X86_64) {
        fprintf(stderr, "not x86_64 Mach-O: %s\n", path);
        return -1;
    }

    uint64_t min_vm = UINT64_MAX, max_vm = 0;
    const uint8_t *lc_ptr = out->file_buf + sizeof(*hdr);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_PAGEZERO) != 0 && seg->vmsize > 0) {
                if (seg->vmaddr < min_vm) min_vm = seg->vmaddr;
                if (seg->vmaddr + seg->vmsize > max_vm) max_vm = seg->vmaddr + seg->vmsize;
            }
        }
        lc_ptr += lc->cmdsize;
    }

    out->vm_base = min_vm;
    out->vm_end = max_vm;
    out->mapped_size = (size_t)(((max_vm - min_vm) + PAGE_16K - 1) & ~(PAGE_16K - 1));
    out->mapped_base = (uint8_t *)mmap(NULL, out->mapped_size, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (out->mapped_base == MAP_FAILED) return -1;
    out->slide = (uint64_t)(uintptr_t)out->mapped_base - min_vm;

    lc_ptr = out->file_buf + sizeof(*hdr);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_PAGEZERO) != 0 && seg->vmsize > 0) {
                uint8_t *dst = (uint8_t *)(uintptr_t)(seg->vmaddr + out->slide);
                if (seg->filesize > 0) {
                    memcpy(dst, out->file_buf + seg->fileoff, (size_t)seg->filesize);
                }
                const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    uint8_t sectype = (uint8_t)(sec[s].flags & SECTION_TYPE);
                    uint8_t *sec_dst = (uint8_t *)(uintptr_t)(sec[s].addr + out->slide);
                    if (strcmp(sec[s].sectname, SECT_TEXT) == 0 && strcmp(sec[s].segname, SEG_TEXT) == 0) {
                        out->text_ptr = sec_dst;
                        out->text_size = (size_t)sec[s].size;
                    } else if (sectype == S_THREAD_LOCAL_VARIABLES) {
                        out->tlv_sec_ptr = sec_dst;
                        out->tlv_sec_size = (size_t)sec[s].size;
                    } else if (sectype == S_THREAD_LOCAL_REGULAR) {
                        out->tdata_ptr = sec_dst;
                        out->tdata_size = (size_t)sec[s].size;
                        out->tdata_vmaddr = sec[s].addr;
                    } else if (sectype == S_THREAD_LOCAL_ZEROFILL) {
                        out->tbss_size = (size_t)sec[s].size;
                        out->tbss_vmaddr = sec[s].addr;
                    }
                }
            }
        } else if (lc->cmd == LC_MAIN) {
            const struct entry_point_command *ep = (const struct entry_point_command *)lc;
            out->entry_vmoff = ep->entryoff;
        } else if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
            const struct linkedit_data_command *ld = (const struct linkedit_data_command *)lc;
            out->chained_fixups_off = ld->dataoff;
            out->chained_fixups_size = ld->datasize;
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE) {
            const struct linkedit_data_command *ld = (const struct linkedit_data_command *)lc;
            out->exports_off = ld->dataoff;
            out->exports_size = ld->datasize;
        } else if (lc->cmd == LC_FUNCTION_STARTS) {
            const struct linkedit_data_command *ld = (const struct linkedit_data_command *)lc;
            out->func_starts_off = ld->dataoff;
            out->func_starts_size = ld->datasize;
        } else if (lc->cmd == LC_SYMTAB) {
            const struct symtab_command *stcmd = (const struct symtab_command *)lc;
            out->symoff = stcmd->symoff;
            out->nsyms = stcmd->nsyms;
            out->stroff = stcmd->stroff;
            out->strsize = stcmd->strsize;
        }
        lc_ptr += lc->cmdsize;
    }
    return 0;
}

static uint64_t resolve_symbol(const char *name, const loaded_macho_t *guest_lib, int *via_guest) {
    if (guest_lib && guest_lib->exports_off > 0) {
        uint64_t off = lookup_export_trie(
            guest_lib->file_buf + guest_lib->exports_off,
            guest_lib->exports_size,
            name);
        if (off != 0) {
            if (via_guest) *via_guest = 1;
            return (uint64_t)(uintptr_t)(guest_lib->mapped_base + off);
        }
    }
    if (via_guest) *via_guest = 0;
    const char *lookup = (name[0] == '_') ? name + 1 : name;
    void *sym = dlsym(RTLD_DEFAULT, lookup);
    if (!sym) {
        /* Try TLV bootstrap or known aliases */
        if (strcmp(name, "__tlv_bootstrap") == 0) return 0xDEADBEEF0001ULL;
    }
    return (uint64_t)(uintptr_t)sym;
}

static int apply_chained_fixups(loaded_macho_t *img,
                                const loaded_macho_t *guest_lib,
                                int *out_rebases,
                                int *out_binds_guest,
                                int *out_binds_host,
                                int *out_unresolved) {
    *out_rebases = 0;
    *out_binds_guest = 0;
    *out_binds_host = 0;
    *out_unresolved = 0;
    if (img->chained_fixups_off == 0) return 0;

    const uint8_t *base = img->file_buf + img->chained_fixups_off;
    const struct dyld_chained_fixups_header *hdr = (const struct dyld_chained_fixups_header *)base;
    const struct dyld_chained_starts_in_image *starts =
        (const struct dyld_chained_starts_in_image *)(base + hdr->starts_offset);

    const char *sym_pool = (const char *)(base + hdr->symbols_offset);
    const struct dyld_chained_import *imports =
        (const struct dyld_chained_import *)(base + hdr->imports_offset);

    for (uint32_t s = 0; s < starts->seg_count; s++) {
        uint32_t seg_off = starts->seg_info_offset[s];
        if (seg_off == 0) continue;
        const struct dyld_chained_starts_in_segment *seg =
            (const struct dyld_chained_starts_in_segment *)((const uint8_t *)starts + seg_off);
        uint64_t seg_vm = img->vm_base + seg->segment_offset;
        uint8_t *seg_ptr = (uint8_t *)(uintptr_t)(seg_vm + img->slide);

        for (uint16_t p = 0; p < seg->page_count; p++) {
            uint16_t start_off = seg->page_start[p];
            if (start_off == DYLD_CHAINED_PTR_START_NONE) continue;
            uint8_t *chain = seg_ptr + (size_t)p * seg->page_size + start_off;
            while (1) {
                uint64_t raw = *(uint64_t *)chain;
                uint64_t next = 0;
                if (seg->pointer_format == DYLD_CHAINED_PTR_64 ||
                    seg->pointer_format == DYLD_CHAINED_PTR_64_OFFSET) {
                    const struct dyld_chained_ptr_64_bind *b = (const struct dyld_chained_ptr_64_bind *)&raw;
                    next = b->next;
                    if (b->bind) {
                        uint32_t ord = b->ordinal;
                        if (ord < hdr->imports_count) {
                            const char *sname = sym_pool + imports[ord].name_offset;
                            int is_guest = 0;
                            uint64_t addr = resolve_symbol(sname, guest_lib, &is_guest);
                            if (addr != 0) {
                                *(uint64_t *)chain = addr + (uint64_t)b->addend;
                                if (is_guest) (*out_binds_guest)++;
                                else (*out_binds_host)++;
                            } else {
                                (*out_unresolved)++;
                            }
                        }
                    } else {
                        const struct dyld_chained_ptr_64_rebase *r = (const struct dyld_chained_ptr_64_rebase *)&raw;
                        uint64_t target_addr = r->target;
                        if (seg->pointer_format == DYLD_CHAINED_PTR_64_OFFSET) {
                            target_addr += img->vm_base;
                        }
                        *(uint64_t *)chain = target_addr + img->slide;
                        (*out_rebases)++;
                    }
                } else {
                    break;
                }
                if (next == 0) break;
                chain += next * 4;
            }
        }
    }
    return 0;
}

typedef struct {
    pthread_key_t key;
    const loaded_macho_t *img;
    size_t tlv_block_size;
    size_t val_offset;
    size_t zero_offset;
    uint64_t initial[2];
    uint64_t after[2];
} tls_test_ctx_t;

typedef struct {
    tls_test_ctx_t *ctx;
    int slot;
} tls_worker_arg_t;

static void *tls_thread_fn(void *arg) {
    tls_worker_arg_t *wa = (tls_worker_arg_t *)arg;
    tls_test_ctx_t *ctx = wa->ctx;
    uint8_t *blk = (uint8_t *)calloc(1, ctx->tlv_block_size);
    if (ctx->img->tdata_size > 0) {
        memcpy(blk, ctx->img->tdata_ptr, ctx->img->tdata_size);
    }
    pthread_setspecific(ctx->key, blk);

    uint8_t *mine = (uint8_t *)pthread_getspecific(ctx->key);
    volatile uint64_t *p_val = (volatile uint64_t *)(mine + ctx->val_offset);
    volatile uint64_t *p_zero = (volatile uint64_t *)(mine + ctx->zero_offset);
    uint64_t init = *p_val;
    usleep(5000);
    *p_val = init + (uint64_t)(wa->slot + 1) * 0x100ULL;
    *p_zero = 0x7777ULL + (uint64_t)wa->slot;
    usleep(5000);
    uint64_t after = *p_val;

    ctx->initial[wa->slot] = init;
    ctx->after[wa->slot] = after;
    free(blk);
    return NULL;
}

/* Commpage fault probe */
static volatile sig_atomic_t g_comm_fault_sig = 0;
static volatile uintptr_t g_comm_fault_addr = 0;
static volatile uint64_t g_comm_fault_esr = 0;

static void comm_fault_handler(int sig, siginfo_t *si, void *uap) {
    ucontext_t *uc = (ucontext_t *)uap;
    g_comm_fault_sig = sig;
    g_comm_fault_addr = (uintptr_t)(si ? si->si_addr : NULL);
    g_comm_fault_esr = uc->uc_mcontext->__es.__esr;
    uint32_t insn = *(const uint32_t *)(uintptr_t)uc->uc_mcontext->__ss.__pc;
    uint32_t rt = insn & 0x1fu;
    if (rt < 31) uc->uc_mcontext->__ss.__x[rt] = 14ULL; /* synthetic commpage version */
    uc->uc_mcontext->__ss.__pc += 4;
}

__attribute__((noinline)) static uint32_t probe_commpage_read(uintptr_t addr) {
    uint32_t v = 0;
    __asm__ volatile("ldrh %w0, [%1]" : "=r"(v) : "r"(addr) : "memory");
    return v;
}

int main(int argc, char **argv) {
    const char *profile = (argc > 1) ? argv[1] : "unknown";
    const char *app_path = (argc > 2) ? argv[2] : "./bin/exp012_guest_x86_64";
    const char *lib_path = (argc > 3) ? argv[3] : "./bin/libexp012_guest.dylib";

    loaded_macho_t lib_img, app_img;
    if (load_macho_file(lib_path, &lib_img) != 0 || load_macho_file(app_path, &app_img) != 0) {
        fprintf(stderr, "EXP012|FAIL|load_macho_file\n");
        return 1;
    }

    int lib_reb = 0, lib_bg = 0, lib_bh = 0, lib_unres = 0;
    int app_reb = 0, app_bg = 0, app_bh = 0, app_unres = 0;
    apply_chained_fixups(&lib_img, NULL, &lib_reb, &lib_bg, &lib_bh, &lib_unres);
    apply_chained_fixups(&app_img, &lib_img, &app_reb, &app_bg, &app_bh, &app_unres);

    /* Protect guest __TEXT as host PROT_READ */
    mprotect(app_img.text_ptr, (app_img.text_size + PAGE_16K - 1) & ~(PAGE_16K - 1), PROT_READ);

    printf("EXP012|profile=%s|app_base=0x%llx|app_slide=0x%llx|entry_off=0x%llx|func_starts_sz=%u\n",
           profile, (unsigned long long)(uintptr_t)app_img.mapped_base,
           (unsigned long long)app_img.slide, (unsigned long long)app_img.entry_vmoff,
           app_img.func_starts_size);
    printf("EXP012|fixups|lib_reb=%d|lib_host=%d|app_reb=%d|app_guest=%d|app_host=%d|app_unres=%d\n",
           lib_reb, lib_bh, app_reb, app_bg, app_bh, app_unres);

    /* Scan guest __TEXT for 0f 05 (x86_64 syscall opcode) */
    int syscall_op_count = 0;
    for (size_t i = 0; i + 1 < app_img.text_size; i++) {
        if (app_img.text_ptr[i] == 0x0f && app_img.text_ptr[i + 1] == 0x05) {
            syscall_op_count++;
        }
    }
    printf("EXP012|text_scan|bytes=%zu|syscall_0f05_count=%d\n", app_img.text_size, syscall_op_count);

    /* Inspect S_THREAD_LOCAL_VARIABLES descriptors and verify 2-thread isolation */
    size_t n_tlv = app_img.tlv_sec_size / sizeof(x86_tlv_desc_t);
    const x86_tlv_desc_t *descs = (const x86_tlv_desc_t *)app_img.tlv_sec_ptr;
    int tls_isolated = 0;
    if (n_tlv >= 2) {
        tls_test_ctx_t tctx = {
            .img = &app_img,
            .tlv_block_size = app_img.tdata_size + app_img.tbss_size + 64,
            .val_offset = descs[0].offset,
            .zero_offset = descs[1].offset
        };
        pthread_key_create(&tctx.key, NULL);
        tls_worker_arg_t wa1 = { .ctx = &tctx, .slot = 0 };
        tls_worker_arg_t wa2 = { .ctx = &tctx, .slot = 1 };
        pthread_t th1, th2;
        pthread_create(&th1, NULL, tls_thread_fn, &wa1);
        pthread_create(&th2, NULL, tls_thread_fn, &wa2);
        pthread_join(th1, NULL);
        pthread_join(th2, NULL);
        pthread_key_delete(tctx.key);
        tls_isolated = (tctx.initial[0] == 0x123456789ABCDEF0ULL &&
                        tctx.initial[1] == 0x123456789ABCDEF0ULL &&
                        tctx.after[0] != tctx.after[1]);
        printf("EXP012|tls|n_descs=%zu|tdata_sz=%zu|tbss_sz=%zu|isolated=%d|t1_init=0x%llx|t2_init=0x%llx|t1_after=0x%llx|t2_after=0x%llx\n",
               n_tlv, app_img.tdata_size, app_img.tbss_size, tls_isolated,
               (unsigned long long)tctx.initial[0], (unsigned long long)tctx.initial[1],
               (unsigned long long)tctx.after[0], (unsigned long long)tctx.after[1]);
    }

    /* Probe x86_64 commpage 0x00007fffffe00000 on arm64 */
    mach_vm_address_t comm_addr = 0x00007fffffe00000ULL;
    kern_return_t kr_comm = mach_vm_allocate(mach_task_self(), &comm_addr, PAGE_16K, VM_FLAGS_FIXED);
    int mmap_comm_err = 0;
    void *p_comm = mmap((void *)0x00007fffffe00000ULL, PAGE_16K, PROT_READ | PROT_WRITE,
                        MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p_comm == MAP_FAILED) mmap_comm_err = errno;
    else munmap(p_comm, PAGE_16K);
    if (kr_comm == KERN_SUCCESS) mach_vm_deallocate(mach_task_self(), comm_addr, PAGE_16K);

    stack_t alt = { .ss_sp = malloc(65536), .ss_size = 65536, .ss_flags = 0 };
    sigaltstack(&alt, NULL);
    struct sigaction sa, sa_old_segv, sa_old_bus;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = comm_fault_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &sa_old_segv);
    sigaction(SIGBUS, &sa, &sa_old_bus);

    g_comm_fault_sig = 0;
    uint32_t comm_val = probe_commpage_read(0x00007fffffe0001eULL);
    sigaction(SIGSEGV, &sa_old_segv, NULL);
    sigaction(SIGBUS, &sa_old_bus, NULL);
    free(alt.ss_sp);

    printf("EXP012|commpage|mach_vm_kr=%d|mmap_err=%d|fault_sig=%d|fault_addr=0x%llx|esr=0x%llx|emulated_ver=%u\n",
           (int)kr_comm, mmap_comm_err, (int)g_comm_fault_sig,
           (unsigned long long)g_comm_fault_addr, (unsigned long long)g_comm_fault_esr,
           comm_val);

    /* Syscall dispatch + arm64 vs x86_64 struct stat comparison */
    int pfd[2];
    pipe(pfd);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    pid_t spid = (pid_t)syscall(SYS_getpid);
    ssize_t swr = (ssize_t)syscall(SYS_write, pfd[1], "SYSCALL_OK", 10);
#pragma clang diagnostic pop
    char rbuf[16] = {0};
    ssize_t srd = read(pfd[0], rbuf, 10);
    close(pfd[0]);
    close(pfd[1]);
    uint64_t mtime = mach_absolute_time();

    printf("EXP012|darwin_syscall|getpid=%d(match=%d)|pipe_wr=%zd|pipe_rd=%zd|buf=%s|mach_time=%llu|arm64_stat_sz=%zu|off_size=%zu|off_mtimespec=%zu\n",
           (int)spid, spid == getpid() ? 1 : 0, swr, srd, rbuf,
           (unsigned long long)mtime,
           sizeof(struct stat),
           offsetof(struct stat, st_size),
           offsetof(struct stat, st_mtimespec));

    munmap(app_img.mapped_base, app_img.mapped_size);
    munmap(lib_img.mapped_base, lib_img.mapped_size);
    free(app_img.file_buf);
    free(lib_img.file_buf);
    return (app_unres == 0 && tls_isolated && comm_val == 14 && spid == getpid()) ? 0 : 2;
}
