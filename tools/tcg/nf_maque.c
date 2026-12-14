/* NodeFusion MaQueOS / QEMU 11.0.3 TCG observer. GPL-3.0-or-later.
 * Read-only guest observation. Single-vCPU LoongArch64 teaching machine.
 * Tracks exact PLV0/PLV3 execution segments, per-syscall CPU & blocked
 * instruction costs, process tree, memory/page tables, buffer cache,
 * shared memory, software timers, xtfs files, and panic forensics.
 */
#include <glib.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define MAX_PIDS 1024
#define MAX_SEGMENTS 40000
#define GENERAL_USER_INSN_CAP 12000

static FILE *out;
static GKeyFile *config;
static GHashTable *watch;
static GPtrArray *sites;
static GByteArray *buf;
static struct qemu_plugin_register *regs[32];
static struct qemu_plugin_scoreboard *score;
static qemu_plugin_u64 counter;

static uint64_t seq = 0, sample = 2000000, next_sample = 1, next_snap = 1, snap_every = 1000000, last_snap = 0;
static uint64_t max_events = 1000000, start = 1, window = 100000;
static uint64_t current_addr, process_addr, mem_addr, mem_size, kernel_entry;
static uint64_t buffer_addr, buffer_bytes, disk_lock_addr, shmem_addr, shmem_bytes, timer_addr, timer_bytes, jiffies_addr;
static unsigned snap_count = 0, forced_snapshots = 0;
static gint64 last_snap_time = 0;

/* Modes */
static bool mode_instructions = false;
static bool mode_processes = false;
static bool mode_general = false;
static bool mode_targeted = false;

static bool panicked = false;
static bool kernel_started = false;
static bool memory_ready = false;
static bool filesystem_ready = false;
static int target_pid = -1;
static char *target_program = NULL;
static uint64_t scope_count = 0, scope_ordinal = 0;
static uint64_t user_insn_emitted[MAX_PIDS];

/* Exact execution segment & privilege mode accounting */
/* mode: 0 = firmware, 1 = kernel (PLV0), 2 = user (PLV3) */
struct exec_seg {
    bool active;
    uint64_t start_insn;
    uint64_t last_insn;
    int mode;
    int pid;
    char category[24];
    char label[64];
    uint64_t pc;
};
static struct exec_seg cur_seg;
static uint64_t total_mode_insns[3];
static uint64_t pid_mode_insns[MAX_PIDS][3];
static uint64_t segment_count = 0;
static bool segment_limit_reached = false;

/* Per-PID active syscall tracking for exact CPU vs blocked instruction cost */
struct pending_call {
    bool valid;
    int syscall_num;
    char name[48];
    uint64_t args[8];
    char text[97];
    unsigned valid_args;
    uint64_t enter_insn;
    uint64_t handler_insn;
    uint64_t cpu_insns;
    uint64_t irq_insns;
    uint64_t pc;
};
static struct pending_call pending[MAX_PIDS];

struct site {
    uint64_t pc;
    uint32_t opcode;
    char *name;
    char *disas;
    int kind; /* 1=normal insn, 2=watched symbol, 3=syscall insn, 4=ertn */
};

static uint64_t cfg_u64(const char *group, const char *key) {
    if (!g_key_file_has_key(config, group, key, NULL)) return 0;
    return g_key_file_get_uint64(config, group, key, NULL);
}
static bool cfg_has(const char *group, const char *key) {
    return g_key_file_has_key(config, group, key, NULL);
}
static uint64_t physical(uint64_t v) {
    return v & UINT64_C(0x0fffffffffffffff);
}
static bool read_bytes(uint64_t addr, void *dst, size_t size) {
    if (!addr) return false;
    g_byte_array_set_size(buf, 0);
    if (qemu_plugin_read_memory_hwaddr(physical(addr), buf, size) != QEMU_PLUGIN_HWADDR_OPERATION_OK || buf->len < size)
        return false;
    memcpy(dst, buf->data, size);
    return true;
}
static uint64_t read_reg(int r, bool *valid) {
    uint64_t v = 0;
    g_byte_array_set_size(buf, 0);
    *valid = regs[r] && qemu_plugin_read_register(regs[r], buf) && buf->len >= 8;
    if (*valid) memcpy(&v, buf->data, 8);
    return GUINT64_FROM_LE(v);
}
static void read_text(uint64_t address, char *text, size_t limit) {
    text[0] = 0;
    if (!address) return;
    for (size_t i = 0; i < limit - 1; i++) {
        g_byte_array_set_size(buf, 0);
        if (!qemu_plugin_read_memory_vaddr(address + i, buf, 1) || buf->len < 1) {
            text[i] = 0;
            return;
        }
        text[i] = (char)buf->data[0];
        text[i + 1] = 0;
        if (!text[i]) return;
    }
}
static int current_pid(void) {
    uint64_t p = 0;
    int32_t id = -1;
    if (!current_addr || !read_bytes(current_addr, &p, 8) || !p ||
        physical(p) >= 0x10000000 || !read_bytes(p + cfg_u64("layout", "pid"), &id, 4))
        return -1;
    return (id >= 0 && id < MAX_PIDS) ? id : -1;
}
static bool scope_matches(int p) {
    if (target_pid >= 0 && p != target_pid) return false;
    if (!target_program) return true;
    uint64_t process = 0, inode = 0;
    char name[10] = {0};
    if (!current_addr || !cfg_has("layout", "executable") ||
        !read_bytes(current_addr, &process, 8) || !process ||
        !read_bytes(process + cfg_u64("layout", "executable"), &inode, 8) || !inode ||
        !read_bytes(inode + cfg_u64("layout", "inode_filename"), name, 9))
        return false;
    return !strcmp(name, target_program);
}
static void json_str(const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\') { fputc('\\', out); fputc(*p, out); }
        else if (*p < 32 || *p >= 127) fprintf(out, "\\u%04x", *p);
        else fputc(*p, out);
    }
    fputc('"', out);
}
static void flush_check(void) {
    if (ferror(out)) {
        fprintf(stderr, "NodeFusion output write failed\n");
        exit(2);
    }
    if ((seq & 255) == 0) fflush(out);
}
static const char *mode_name(int m) {
    return m == 0 ? "firmware" : (m == 2 ? "user" : "kernel");
}
static int infer_mode(uint64_t pc) {
    if (!kernel_started) return 0;
    if (pc >= UINT64_C(0x8000000000000000)) return 1;
    if (process_addr && pc < UINT64_C(0x40000000)) return 2;
    return 1;
}

static void account_until(uint64_t count) {
    if (!cur_seg.active || count <= cur_seg.last_insn) return;
    uint64_t delta = count - cur_seg.last_insn;
    cur_seg.last_insn = count;
    total_mode_insns[cur_seg.mode] += delta;
    if (cur_seg.pid >= 0 && cur_seg.pid < MAX_PIDS) {
        pid_mode_insns[cur_seg.pid][cur_seg.mode] += delta;
        if (pending[cur_seg.pid].valid && cur_seg.mode == 1) {
            pending[cur_seg.pid].cpu_insns += delta;
            if (!strcmp(cur_seg.category, "interrupt")) {
                pending[cur_seg.pid].irq_insns += delta;
            }
        }
    }
}

static void flush_segment(uint64_t count) {
    account_until(count);
    if (!cur_seg.active) return;
    if (count > cur_seg.start_insn) {
        if (segment_count < MAX_SEGMENTS) {
            fprintf(out, "{\"type\":\"segment\",\"start\":%"PRIu64",\"end\":%"PRIu64",\"insns\":%"PRIu64",\"mode\":",
                    cur_seg.start_insn, count, count - cur_seg.start_insn);
            json_str(mode_name(cur_seg.mode));
            fputs(",\"pid\":", out);
            if (cur_seg.pid < 0) fputs("null", out); else fprintf(out, "%d", cur_seg.pid);
            fputs(",\"category\":", out);
            json_str(cur_seg.category);
            fputs(",\"label\":", out);
            json_str(cur_seg.label);
            fprintf(out, ",\"pc\":\"0x%"PRIx64"\"}\n", cur_seg.pc);
            segment_count++;
        } else {
            segment_limit_reached = true;
        }
    }
    cur_seg.active = false;
}

static void enter_segment(uint64_t count, int mode, int pid, const char *category, const char *label, uint64_t pc) {
    account_until(count);
    if (cur_seg.active &&
        cur_seg.mode == mode &&
        cur_seg.pid == pid &&
        !strcmp(cur_seg.category, category) &&
        !strcmp(cur_seg.label, label)) {
        return;
    }
    if (cur_seg.active) {
        flush_segment(count);
    }
    cur_seg.active = true;
    cur_seg.start_insn = count;
    cur_seg.last_insn = count;
    cur_seg.mode = mode;
    cur_seg.pid = pid;
    g_strlcpy(cur_seg.category, category ? category : "kernel", sizeof(cur_seg.category));
    g_strlcpy(cur_seg.label, label ? label : "", sizeof(cur_seg.label));
    cur_seg.pc = pc;
}

static void emit(const char *kind, uint64_t pc, struct site *s, bool registers, int override_pid) {
    if (panicked || (seq >= max_events && strcmp(kind, "kernel.panic"))) return;
    uint64_t count = qemu_plugin_u64_get(counter, 0);
    int p = (override_pid >= -1) ? override_pid : current_pid();
    int m = infer_mode(pc);
    fprintf(out, "{\"seq\":%"PRIu64",\"insn\":%"PRIu64",\"cpu\":0,\"mode\":", ++seq, count);
    json_str(mode_name(m));
    fputs(",\"pid\":", out);
    if (p < 0) fputs("null", out); else fprintf(out, "%d", p);
    fputs(",\"kind\":", out);
    json_str(kind);
    fprintf(out, ",\"pc\":\"0x%"PRIx64"\",\"symbol\":", pc);
    json_str(s ? s->name : "");
    fputs(",\"asm\":", out);
    json_str(s ? s->disas : "");
    if (s) fprintf(out, ",\"opcode\":\"%08x\"", s->opcode);
    if (s && scope_ordinal) fprintf(out, ",\"scope_insn\":%"PRIu64, scope_ordinal);
    if (registers) {
        fputs(",\"args\":[", out);
        for (int i = 0; i < 8; i++) {
            bool ok;
            uint64_t v = read_reg(i + 4, &ok);
            if (i) fputc(',', out);
            if (ok) fprintf(out, "\"0x%"PRIx64"\"", v); else fputs("null", out);
        }
        fputc(']', out);
        bool ok;
        uint64_t ra = read_reg(1, &ok);
        if (ok) fprintf(out, ",\"ra\":\"0x%"PRIx64"\"", ra);
        uint64_t sp = read_reg(3, &ok);
        if (ok) fprintf(out, ",\"sp\":\"0x%"PRIx64"\"", sp);
        if (p >= 0 && p < MAX_PIDS && pending[p].valid &&
            (!strcmp(kind, "syscall.handler") || !strcmp(kind, "syscall.return"))) {
            fputs(",\"call_name\":", out); json_str(pending[p].name);
            fputs(",\"call_text\":", out); json_str(pending[p].text);
            if (pending[p].syscall_num >= 0) fprintf(out, ",\"syscall_number\":%d", pending[p].syscall_num);
            fputs(",\"call_args\":[", out);
            for (int i = 0; i < 8; i++) {
                if (i) fputc(',', out);
                if (pending[p].valid_args & (1U << i))
                    fprintf(out, "\"0x%"PRIx64"\"", pending[p].args[i]);
                else
                    fputs("null", out);
            }
            fputc(']', out);
            if (!strcmp(kind, "syscall.return")) {
                uint64_t result = read_reg(4, &ok);
                if (ok) fprintf(out, ",\"result\":\"0x%"PRIx64"\"", result);
                uint64_t wall = (count >= pending[p].enter_insn) ? (count - pending[p].enter_insn) : 0;
                uint64_t cpu_used = pending[p].cpu_insns;
                if (cpu_used > wall) cpu_used = wall;
                uint64_t blocked = wall - cpu_used;
                fprintf(out, ",\"enter_insn\":%"PRIu64",\"cpu_insns\":%"PRIu64",\"wall_insns\":%"PRIu64",\"blocked_insns\":%"PRIu64",\"irq_insns\":%"PRIu64,
                        pending[p].enter_insn, cpu_used, wall, blocked, pending[p].irq_insns);
            }
        }
    }
    if (!strcmp(kind, "kernel.panic")) {
        bool ok;
        uint64_t address = read_reg(4, &ok);
        char reason[256] = {0};
        if (ok) {
            read_text(address, reason, sizeof(reason));
            fputs(",\"panic_message\":", out);
            json_str(reason);
        }
    }
    fputs("}\n", out);
    flush_check();
}

static void snapshot(bool force) {
    if (!panicked && seq >= max_events) return;
    uint64_t count = qemu_plugin_u64_get(counter, 0);
    gint64 now = g_get_monotonic_time();
    force = force && (panicked || forced_snapshots < 2000);
    if (!force && snap_count && (count - last_snap < 10000 || now - last_snap_time < 200000)) return;
    if (force) forced_snapshots++;
    last_snap_time = now;
    last_snap = count;

    fprintf(out, "{\"type\":\"snapshot\",\"insn\":%"PRIu64",\"anchor_seq\":%"PRIu64",\"boundary\":%s,\"memory_ready\":%s,\"filesystem_ready\":%s,\"current_pid\":%d",
            count, seq, force ? "true" : "false", memory_ready ? "true" : "false",
            filesystem_ready ? "true" : "false", current_pid());

    if (jiffies_addr) {
        uint64_t jf = 0;
        if (read_bytes(jiffies_addr, &jf, 8)) fprintf(out, ",\"jiffies\":%"PRIu64, jf);
    }
    if (disk_lock_addr) {
        int32_t dl = 0;
        if (read_bytes(disk_lock_addr, &dl, 4)) fprintf(out, ",\"disk_locked\":%s", dl ? "true" : "false");
    }

    fputs(",\"processes\":[", out);
    unsigned nr = (unsigned)cfg_u64("kernel", "process_count");
    unsigned size = (unsigned)cfg_u64("layout", "size");
    bool first = true;
    for (unsigned i = 0; process_addr && i < nr && i < MAX_PIDS; i++) {
        uint64_t p = 0;
        if (!read_bytes(process_addr + i * 8, &p, 8) || !p || physical(p) >= 0x10000000) continue;
        unsigned char raw[4096];
        if (!size || size > sizeof(raw) || !read_bytes(p, raw, size)) continue;
        if (!first) fputc(',', out);
        first = false;
        fprintf(out, "{\"slot\":%u,\"address\":\"0x%"PRIx64"\"", i, p);

        const char *int_fields[] = {"pid", "state", "counter", "signal_exit"};
        for (int j = 0; j < 4; j++) {
            if (!cfg_has("layout", int_fields[j])) continue;
            unsigned off = (unsigned)cfg_u64("layout", int_fields[j]);
            int32_t v;
            if (off + 4 > size) continue;
            memcpy(&v, raw + off, 4);
            fprintf(out, ",\"%s\":%d", int_fields[j], v);
        }

        const char *u64_fields[] = {"exe_end", "shmem_end"};
        for (int j = 0; j < 2; j++) {
            if (!cfg_has("layout", u64_fields[j])) continue;
            unsigned off = (unsigned)cfg_u64("layout", u64_fields[j]);
            uint64_t v;
            if (off + 8 > size) continue;
            memcpy(&v, raw + off, 8);
            fprintf(out, ",\"%s\":\"0x%"PRIx64"\"", u64_fields[j], v);
        }

        if (cfg_has("layout", "father") && cfg_has("layout", "pid")) {
            unsigned off = (unsigned)cfg_u64("layout", "father");
            uint64_t fp = 0;
            if (off + 8 <= size) {
                memcpy(&fp, raw + off, 8);
                int32_t fpid = -1;
                if (fp && physical(fp) < 0x10000000 && read_bytes(fp + cfg_u64("layout", "pid"), &fpid, 4) &&
                    fpid >= 0 && fpid < MAX_PIDS) {
                    fprintf(out, ",\"father_pid\":%d", fpid);
                } else {
                    fputs(",\"father_pid\":null", out);
                }
            }
        }

        const char *ptrs[] = {"page_directory", "executable"};
        for (int j = 0; j < 2; j++) {
            if (!cfg_has("layout", ptrs[j])) continue;
            unsigned off = (unsigned)cfg_u64("layout", ptrs[j]);
            uint64_t v;
            if (off + 8 <= size) {
                memcpy(&v, raw + off, 8);
                fprintf(out, ",\"%s\":\"0x%"PRIx64"\"", ptrs[j], v);
                if (v && !strcmp(ptrs[j], "executable") && cfg_has("layout", "inode_filename")) {
                    char name[10] = {0};
                    if (read_bytes(v + cfg_u64("layout", "inode_filename"), name, 9)) {
                        fputs(",\"program\":", out);
                        json_str(name);
                    }
                }
                if (v && !strcmp(ptrs[j], "page_directory") && physical(v) < 0x8000000) {
                    uint64_t pd[512], pt[512];
                    unsigned maps = 0;
                    bool cut = false;
                    fputs(",\"mappings\":[", out);
                    if (read_bytes(v, pd, sizeof(pd))) {
                        for (unsigned d = 0; d < 512; d++) {
                            if (!pd[d] || physical(pd[d]) >= 0x8000000 || !read_bytes(pd[d], pt, sizeof(pt)))
                                continue;
                            for (unsigned t = 0; t < 512; t++) {
                                if (pt[t] & 1) {
                                    if (maps == 256) { cut = true; break; }
                                    if (maps++) fputc(',', out);
                                    fprintf(out, "{\"va\":\"0x%x\",\"pa\":\"0x%"PRIx64"\",\"flags\":%u}",
                                            (d << 21) | (t << 12), pt[t] & ~UINT64_C(0xfff),
                                            (unsigned)(pt[t] & 0xfff));
                                }
                            }
                            if (cut) break;
                        }
                    }
                    fprintf(out, "],\"mappings_truncated\":%s", cut ? "true" : "false");
                }
            }
        }

        if (cfg_has("layout", "file_table")) {
            unsigned base = (unsigned)cfg_u64("layout", "file_table");
            unsigned stride = (unsigned)cfg_u64("layout", "file_size");
            unsigned nf = (unsigned)cfg_u64("layout", "file_count");
            unsigned emitted = 0;
            fputs(",\"fds\":[", out);
            for (unsigned fd = 0; fd < nf && fd < 1024; fd++) {
                unsigned off = base + fd * stride;
                uint64_t inode = 0;
                short pr = 0, pw = 0;
                if (!stride || off + stride > size) break;
                memcpy(&inode, raw + off + cfg_u64("layout", "file_inode"), 8);
                if (!inode) continue;
                memcpy(&pr, raw + off + cfg_u64("layout", "file_pos_r"), 2);
                memcpy(&pw, raw + off + cfg_u64("layout", "file_pos_w"), 2);
                if (emitted++) fputc(',', out);
                char name[10] = {0};
                read_bytes(inode + cfg_u64("layout", "inode_filename"), name, 9);
                fprintf(out, "{\"fd\":%u,\"read_block\":%d,\"write_block\":%d,\"name\":", fd, pr, pw);
                json_str(name);
                fputc('}', out);
            }
            fputc(']', out);
        }
        fputc('}', out);
    }
    fputc(']', out);

    if (mem_addr && mem_size && mem_size <= 131072) {
        g_byte_array_set_size(buf, 0);
        if (qemu_plugin_read_memory_hwaddr(physical(mem_addr), buf, mem_size) == QEMU_PLUGIN_HWADDR_OPERATION_OK) {
            char *encoded = g_base64_encode(buf->data, buf->len);
            fprintf(out, ",\"page_refs_b64\":\"%s\"", encoded);
            g_free(encoded);
        }
    }

    uint64_t bitmap = cfg_u64("kernel", "block_map"), bitmap_size = cfg_u64("kernel", "block_bytes");
    if (bitmap && bitmap_size && bitmap_size <= 65536) {
        g_byte_array_set_size(buf, 0);
        if (qemu_plugin_read_memory_hwaddr(physical(bitmap), buf, bitmap_size) == QEMU_PLUGIN_HWADDR_OPERATION_OK) {
            char *encoded = g_base64_encode(buf->data, buf->len);
            fprintf(out, ",\"block_map_b64\":\"%s\"", encoded);
            g_free(encoded);
        }
    }

    uint64_t inodes = cfg_u64("kernel", "inode_table"), inode_bytes = cfg_u64("kernel", "inode_bytes");
    unsigned isz = (unsigned)cfg_u64("layout", "inode_size");
    if (inodes && isz && isz <= 512) {
        fputs(",\"files\":[", out);
        unsigned emitted = 0;
        for (unsigned i = 0; i < inode_bytes / isz && i < 512; i++) {
            unsigned char raw[512];
            if (!read_bytes(inodes + i * isz, raw, isz)) continue;
            unsigned type = raw[cfg_u64("layout", "inode_type")];
            if (!type) continue;
            int length;
            short index;
            char name[10] = {0};
            memcpy(&length, raw + cfg_u64("layout", "inode_length"), 4);
            memcpy(&index, raw + cfg_u64("layout", "inode_index_table_blocknr"), 2);
            memcpy(name, raw + cfg_u64("layout", "inode_filename"), 9);
            if (emitted++) fputc(',', out);
            fprintf(out, "{\"slot\":%u,\"type\":%u,\"size\":%d,\"index_block\":%d,\"name\":", i, type, length, index);
            json_str(name);
            fputc('}', out);
        }
        fputc(']', out);
    }

    /* 16-slot AHCI Disk Buffer Cache */
    unsigned bsz = (unsigned)cfg_u64("layout", "buffer_size");
    if (buffer_addr && bsz && bsz <= 256 && buffer_bytes >= bsz) {
        fputs(",\"buffers\":[", out);
        unsigned nbuf = (unsigned)(buffer_bytes / bsz);
        if (nbuf > 64) nbuf = 64;
        for (unsigned i = 0; i < nbuf; i++) {
            unsigned char raw[256];
            if (!read_bytes(buffer_addr + i * bsz, raw, bsz)) break;
            uint64_t data_ptr = 0;
            int16_t bnr = -1;
            memcpy(&data_ptr, raw + cfg_u64("layout", "buffer_data"), 8);
            memcpy(&bnr, raw + cfg_u64("layout", "buffer_blocknr"), 2);
            if (i) fputc(',', out);
            fprintf(out, "{\"slot\":%u,\"blocknr\":%d,\"data\":\"0x%"PRIx64"\"}", i, (int)bnr, data_ptr);
        }
        fputc(']', out);
    }

    /* Shared Memory Table */
    unsigned ssz = (unsigned)cfg_u64("layout", "shmem_size");
    if (shmem_addr && ssz && ssz <= 256 && shmem_bytes >= ssz) {
        fputs(",\"shmems\":[", out);
        unsigned nshm = (unsigned)(shmem_bytes / ssz);
        if (nshm > 64) nshm = 64;
        unsigned emitted = 0;
        for (unsigned i = 0; i < nshm; i++) {
            unsigned char raw[256];
            if (!read_bytes(shmem_addr + i * ssz, raw, ssz)) break;
            int32_t cnt = 0;
            uint64_t mem_ptr = 0;
            char name[10] = {0};
            memcpy(&cnt, raw + cfg_u64("layout", "shmem_count"), 4);
            memcpy(&mem_ptr, raw + cfg_u64("layout", "shmem_mem"), 8);
            memcpy(name, raw + cfg_u64("layout", "shmem_name"), 9);
            if (cnt <= 0) continue;
            if (emitted++) fputc(',', out);
            fprintf(out, "{\"slot\":%u,\"count\":%d,\"mem\":\"0x%"PRIx64"\",\"name\":", i, cnt, mem_ptr);
            json_str(name);
            fputc('}', out);
        }
        fputc(']', out);
    }

    /* Software Timer Table */
    unsigned tsz = (unsigned)cfg_u64("layout", "timer_size");
    if (timer_addr && tsz && tsz <= 256 && timer_bytes >= tsz) {
        fputs(",\"timers\":[", out);
        unsigned ntmr = (unsigned)(timer_bytes / tsz);
        if (ntmr > 64) ntmr = 64;
        unsigned emitted = 0;
        for (unsigned i = 0; i < ntmr; i++) {
            unsigned char raw[256];
            if (!read_bytes(timer_addr + i * tsz, raw, tsz)) break;
            uint32_t alarm = 0;
            uint64_t wait_ptr = 0;
            memcpy(&alarm, raw + cfg_u64("layout", "timer_alarm"), 4);
            memcpy(&wait_ptr, raw + cfg_u64("layout", "timer_wait"), 8);
            if (alarm == 0) continue;
            int32_t wpid = -1;
            if (wait_ptr && physical(wait_ptr) < 0x10000000 && cfg_has("layout", "pid")) {
                read_bytes(wait_ptr + cfg_u64("layout", "pid"), &wpid, 4);
            }
            if (emitted++) fputc(',', out);
            fprintf(out, "{\"slot\":%u,\"alarm\":%u,\"wait_pid\":%d}", i, alarm, wpid);
        }
        fputc(']', out);
    }

    fputs("}\n", out);
    snap_count++;
    fflush(out);
}

static const char *event_kind(struct site *s) {
    if (s->kind == 3) return "syscall.enter";
    if (s->kind == 4) return "exception.return";
    if (!s->name) return "cpu.instruction";
    if (g_str_has_prefix(s->name, "sys_")) return "syscall.handler";
    if (!strcmp(s->name, "swtch")) return "schedule.switch";
    if (!strcmp(s->name, "schedule")) return "schedule.enter";
    if (!strcmp(s->name, "sleep_on") || !strcmp(s->name, "wake_up")) return "schedule.wait";
    if (strstr(s->name, "page") || !strcmp(s->name, "mem_init") || !strcmp(s->name, "tlb_handler") || !strcmp(s->name, "mm_stage_demo"))
        return "memory.function";
    if (strstr(s->name, "disk") || strstr(s->name, "block") || strstr(s->name, "buffer"))
        return "disk.function";
    if (strstr(s->name, "interrupt")) return "interrupt.handler";
    if (!strcmp(s->name, "panic")) return "kernel.panic";
    if (!strcmp(s->name, "_start") || !strcmp(s->name, "main") || !strcmp(s->name, "con_init") ||
        !strcmp(s->name, "excp_init") || !strcmp(s->name, "process_init") || !strcmp(s->name, "shmem_init") ||
        !strcmp(s->name, "int_on"))
        return "boot.phase";
    return "kernel.function";
}

static void finalize_exiting_syscall(int old_pid, uint64_t count) {
    if (old_pid >= 0 && old_pid < MAX_PIDS && pending[old_pid].valid && !strcmp(pending[old_pid].name, "sys_exit")) {
        account_until(count);
        struct site fake = { .pc = pending[old_pid].pc, .opcode = 0, .name = pending[old_pid].name, .disas = NULL, .kind = 2 };
        emit("syscall.return", pending[old_pid].pc, &fake, true, old_pid);
        pending[old_pid].valid = false;
    }
}

static void hit(unsigned cpu, void *data) {
    if (panicked) return;
    struct site *s = data;
    uint64_t count = qemu_plugin_u64_get(counter, 0);
    int p = current_pid();

    if (s->name && (!strcmp(s->name, "_start") || !strcmp(s->name, "main"))) {
        if (!kernel_started) {
            kernel_started = true;
            enter_segment(count, 1, p, "boot", s->name, s->pc);
        }
    }

    if (s->name && !strcmp(s->name, "panic")) {
        enter_segment(count, 1, p, "exception", "panic", s->pc);
        emit("kernel.panic", s->pc, s, true, p);
        panicked = true;
        snapshot(true);
        flush_segment(count);
        fflush(out);
        return;
    }

    /* Check instruction-level recording eligibility for kind == 1 */
    if (s->kind == 1) {
        scope_ordinal = 0;
        if (mode_targeted) {
            if (scope_count < window && scope_matches(p)) {
                scope_ordinal = ++scope_count;
            } else {
                return;
            }
        } else if (mode_instructions) {
            if (((target_pid >= 0 || target_program) && scope_count >= start + window - 1) ||
                (target_pid < 0 && !target_program && count >= start && count - start >= window)) {
                return;
            }
            if (target_pid >= 0 || target_program) {
                if (scope_count < start + window - 1 && scope_matches(p)) {
                    scope_count++;
                    if (scope_count >= start) scope_ordinal = scope_count;
                }
            } else if (count >= start && count - start < window) {
                scope_ordinal = count;
            }
            if (!scope_ordinal) return;
        } else if (mode_processes || mode_general) {
            if (s->pc < UINT64_C(0x8000000000000000) && memory_ready && p >= 0) {
                if (mode_general && user_insn_emitted[p] >= GENERAL_USER_INSN_CAP) return;
                user_insn_emitted[p]++;
                scope_ordinal = ++scope_count;
            } else {
                return;
            }
        } else {
            return;
        }
        emit("cpu.instruction", s->pc, s, true, p);
        return;
    }

    scope_ordinal = 0;

    /* Special post-call probes */
    if (s->name && !strcmp(s->name, "nf_mem_initialized")) {
        memory_ready = true;
        emit("boot.memory_ready", s->pc, s, true, p);
        snapshot(true);
        return;
    }
    if (s->name && g_str_has_prefix(s->name, "nf_after_")) {
        emit("resource.boundary", s->pc, s, true, p);
        snapshot(true);
        return;
    }

    /* Syscall entry instruction (PLV3 -> PLV0) */
    if (s->kind == 3) {
        account_until(count);
        if (p >= 0 && p < MAX_PIDS) {
            bool ok = false;
            uint64_t nr = read_reg(11, &ok); /* a7 = r11 */
            pending[p].valid = true;
            pending[p].syscall_num = ok ? (int)nr : -1;
            snprintf(pending[p].name, sizeof(pending[p].name), "syscall#%d", pending[p].syscall_num);
            pending[p].enter_insn = count;
            pending[p].handler_insn = count;
            pending[p].cpu_insns = 0;
            pending[p].irq_insns = 0;
            pending[p].valid_args = 0;
            pending[p].text[0] = 0;
            pending[p].pc = s->pc;
        }
        enter_segment(count, 1, p, "syscall", p >= 0 && p < MAX_PIDS ? pending[p].name : "syscall", s->pc);
        emit("syscall.enter", s->pc, s, true, p);
        return;
    }

    /* C Syscall handler start */
    if (s->name && g_str_has_prefix(s->name, "sys_") && p >= 0 && p < MAX_PIDS) {
        account_until(count);
        if (!pending[p].valid) {
            pending[p].valid = true;
            pending[p].syscall_num = -1;
            pending[p].enter_insn = count;
            pending[p].cpu_insns = 0;
            pending[p].irq_insns = 0;
        }
        g_strlcpy(pending[p].name, s->name, sizeof(pending[p].name));
        pending[p].handler_insn = count;
        pending[p].pc = s->pc;
        pending[p].text[0] = 0;
        pending[p].valid_args = 0;
        for (int i = 0; i < 8; i++) {
            bool ok;
            pending[p].args[i] = read_reg(i + 4, &ok);
            if (ok) pending[p].valid_args |= 1U << i;
        }
        if ((pending[p].valid_args & 1) &&
            (!strcmp(s->name, "sys_exe") || !strcmp(s->name, "sys_open") || !strcmp(s->name, "sys_create") ||
             !strcmp(s->name, "sys_destroy") || !strcmp(s->name, "sys_shmem") || !strcmp(s->name, "sys_output"))) {
            read_text(pending[p].args[0], pending[p].text, sizeof(pending[p].text));
        }
        if ((pending[p].valid_args & 2) && !strcmp(s->name, "sys_write")) {
            read_text(pending[p].args[1], pending[p].text, sizeof(pending[p].text));
        }
        enter_segment(count, 1, p, "syscall", s->name, s->pc);
    }

    /* Syscall return (right after dispatcher jirl) */
    if (s->name && !strcmp(s->name, "nf_syscall_return")) {
        account_until(count);
        if (p >= 0 && p < MAX_PIDS && pending[p].valid) {
            if ((pending[p].valid_args & 2) && !strcmp(pending[p].name, "sys_read")) {
                read_text(pending[p].args[1], pending[p].text, sizeof(pending[p].text));
            }
            if (!strcmp(pending[p].name, "sys_mount")) {
                bool ok;
                uint64_t result = read_reg(4, &ok);
                if (ok && result == 0) filesystem_ready = true;
            }
            struct site returned = *s;
            returned.name = pending[p].name;
            emit("syscall.return", s->pc, &returned, true, p);
            const char *name = pending[p].name;
            bool resource = strcmp(name, "sys_pause") && strcmp(name, "sys_output") &&
                            strcmp(name, "sys_input");
            if (resource) snapshot(true);
            pending[p].valid = false;
        }
        return;
    }

    /* Return from exception / interrupt / syscall (ertn) */
    if (s->kind == 4) {
        emit("exception.return", s->pc, s, true, p);
        account_until(count);
        if (cur_seg.active && (!strcmp(cur_seg.category, "interrupt") || !strcmp(cur_seg.category, "exception"))) {
            const char *cat = (p >= 0 && p < MAX_PIDS && pending[p].valid) ? "syscall" : "kernel";
            const char *lbl = (p >= 0 && p < MAX_PIDS && pending[p].valid) ? pending[p].name : "kernel";
            enter_segment(count, 1, p, cat, lbl, s->pc);
        }
        return;
    }

    /* Update execution segment for key kernel functions */
    if (s->name) {
        if (!strcmp(s->name, "swtch")) {
            int prev_pid = cur_seg.active ? cur_seg.pid : -1;
            finalize_exiting_syscall(prev_pid, count);
            enter_segment(count, 1, p, "schedule", "swtch", s->pc);
        } else if (!strcmp(s->name, "timer_interrupt") || !strcmp(s->name, "keyboard_interrupt") ||
                   !strcmp(s->name, "disk_interrupt")) {
            enter_segment(count, 1, p, "interrupt", s->name, s->pc);
        } else if (!strcmp(s->name, "do_no_page") || !strcmp(s->name, "do_wp_page") || !strcmp(s->name, "tlb_handler")) {
            enter_segment(count, 1, p, "exception", s->name, s->pc);
        } else if (!strcmp(s->name, "main") || !strcmp(s->name, "mem_init") || !strcmp(s->name, "con_init") ||
                   !strcmp(s->name, "disk_init") || !strcmp(s->name, "excp_init") || !strcmp(s->name, "process_init") ||
                   !strcmp(s->name, "shmem_init") || !strcmp(s->name, "mm_stage_demo") || !strcmp(s->name, "int_on")) {
            enter_segment(count, 1, p, "boot", s->name, s->pc);
        } else if (!strcmp(s->name, "fork_ret")) {
            enter_segment(count, 1, p, "schedule", "fork_ret", s->pc);
        }
    }

    emit(event_kind(s), s->pc, s, true, p);

    if (s->name && ((!strcmp(s->name, "do_wp_page") || !strcmp(s->name, "do_no_page")) ||
        (g_str_has_prefix(s->name, "sys_") && strcmp(s->name, "sys_pause") && strcmp(s->name, "sys_output") &&
         strcmp(s->name, "sys_input")))) {
        snapshot(true);
    } else if (s->name && (!strcmp(s->name, "main") || !strcmp(s->name, "con_init") || !strcmp(s->name, "mem_init") ||
               !strcmp(s->name, "process_init") || !strcmp(s->name, "disk_init") || !strcmp(s->name, "excp_init") ||
               !strcmp(s->name, "shmem_init") || !strcmp(s->name, "mm_stage_demo"))) {
        snapshot(true);
    } else if (s->name && (!strcmp(s->name, "swtch") || !strcmp(s->name, "sys_exe") || !strcmp(s->name, "rw_disk"))) {
        snapshot(false);
    }
}

static void block(unsigned cpu, void *data) {
    if (panicked) return;
    uint64_t count = qemu_plugin_u64_get(counter, 0);
    uint64_t pc = (uint64_t)(uintptr_t)data;
    int m = infer_mode(pc);
    int p = current_pid();

    if (!cur_seg.active) {
        enter_segment(count, m, p, m == 0 ? "boot" : (m == 2 ? "user" : "kernel"),
                      m == 0 ? "firmware" : (m == 2 ? "user" : "kernel"), pc);
    } else if (m != cur_seg.mode || p != cur_seg.pid) {
        if (m == 2) {
            enter_segment(count, 2, p, "user", "user", pc);
        } else if (m == 0) {
            enter_segment(count, 0, p, "boot", "firmware", pc);
        } else {
            /* Switched back to kernel or switched PID in kernel */
            const char *cat = (p >= 0 && p < MAX_PIDS && pending[p].valid) ? "syscall" : "kernel";
            const char *lbl = (p >= 0 && p < MAX_PIDS && pending[p].valid) ? pending[p].name : "kernel";
            enter_segment(count, 1, p, cat, lbl, pc);
        }
    } else {
        account_until(count);
    }

    if (!mode_instructions && !mode_targeted && count >= next_sample) {
        emit("cpu.sample", pc, NULL, false, p);
        next_sample = count + sample;
    }
    if (count >= next_snap) {
        snapshot(false);
        next_snap = count + snap_every;
    }
}

static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        uint32_t op = 0;
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(insn, QEMU_PLUGIN_INLINE_ADD_U64, counter, 1);
        size_t copied = qemu_plugin_insn_data(insn, &op, 4);
        op = GUINT32_FROM_LE(op);
        char *name = g_hash_table_lookup(watch, &pc);
        int kind = (copied == 4 && (op & 0xffff8000U) == 0x002b0000U) ? 3
                 : (op == 0x06483800U ? 4 : (name ? 2 : 1));
        bool need_cb = mode_instructions || mode_targeted ||
                       ((mode_processes || mode_general) && pc < UINT64_C(0x8000000000000000)) ||
                       kind != 1;
        if (need_cb) {
            struct site *s = g_new0(struct site, 1);
            s->pc = pc;
            s->opcode = op;
            s->kind = kind;
            s->name = name;
            s->disas = qemu_plugin_insn_disas(insn);
            g_ptr_array_add(sites, s);
            qemu_plugin_register_vcpu_insn_exec_cb(insn, hit, QEMU_PLUGIN_CB_R_REGS, s);
        }
    }
    qemu_plugin_register_vcpu_tb_exec_cb(tb, block, QEMU_PLUGIN_CB_R_REGS,
                                         (void *)(uintptr_t)qemu_plugin_tb_vaddr(tb));
}

static void init(qemu_plugin_id_t id, unsigned cpu) {
    GArray *list = qemu_plugin_get_registers();
    for (guint i = 0; list && i < list->len; i++) {
        qemu_plugin_reg_descriptor *r = &g_array_index(list, qemu_plugin_reg_descriptor, i);
        for (int n = 0; n < 32; n++) {
            char name[12];
            snprintf(name, sizeof(name), "r%d", n);
            if (!strcmp(name, r->name)) regs[n] = r->handle;
        }
        const char *aliases[] = {"zero", "ra", "tp", "sp", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"};
        for (int n = 0; n < 12; n++) {
            if (!strcmp(aliases[n], r->name)) regs[n] = r->handle;
        }
    }
    if (list) g_array_free(list, TRUE);
    fprintf(out, "{\"type\":\"capabilities\",\"registers\":%s,\"guest_memory\":true,\"segments\":true,\"syscall_costs\":true}\n",
            regs[4] ? "true" : "false");
    fflush(out);
}

static void discon(qemu_plugin_id_t id, unsigned cpu, enum qemu_plugin_discon_type type, uint64_t from, uint64_t to) {
    if (panicked) return;
    uint64_t count = qemu_plugin_u64_get(counter, 0);
    int p = current_pid();
    bool is_irq = (type == QEMU_PLUGIN_DISCON_INTERRUPT);
    if (kernel_started) {
        enter_segment(count, 1, p, is_irq ? "interrupt" : "exception",
                      is_irq ? "interrupt" : "exception", to);
    }
    emit(is_irq ? "interrupt.enter" : "exception.enter", from, NULL, true, p);
}

static void finish(qemu_plugin_id_t id, void *data) {
    uint64_t total = qemu_plugin_u64_get(counter, 0);
    flush_segment(total);
    fprintf(out,
            "{\"type\":\"end\",\"total_dispatches\":%"PRIu64",\"event_count\":%"PRIu64
            ",\"record_limit_reached\":%s,\"snapshots\":%u,\"boundary_limit_reached\":%s"
            ",\"segment_count\":%"PRIu64",\"segment_limit_reached\":%s"
            ",\"mode_insns\":{\"firmware\":%"PRIu64",\"kernel\":%"PRIu64",\"user\":%"PRIu64"},\"pid_mode_insns\":{",
            total, seq, seq >= max_events ? "true" : "false", snap_count,
            forced_snapshots >= 2000 ? "true" : "false",
            segment_count, segment_limit_reached ? "true" : "false",
            total_mode_insns[0], total_mode_insns[1], total_mode_insns[2]);
    bool first = true;
    for (int i = 0; i < MAX_PIDS; i++) {
        if (pid_mode_insns[i][1] || pid_mode_insns[i][2]) {
            if (!first) fputc(',', out);
            first = false;
            fprintf(out, "\"%d\":{\"kernel\":%"PRIu64",\"user\":%"PRIu64"}",
                    i, pid_mode_insns[i][1], pid_mode_insns[i][2]);
        }
    }
    fputs("}}\n", out);
    fclose(out);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
    if (!info->system_emulation || info->system.smp_vcpus != 1 || strcmp(info->target_name, "loongarch64"))
        return -1;
    const char *path = NULL, *cfg = NULL;
    for (int i = 0; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "out=")) path = argv[i] + 4;
        else if (g_str_has_prefix(argv[i], "config=")) cfg = argv[i] + 7;
        else if (!strcmp(argv[i], "mode=instructions")) mode_instructions = true;
        else if (!strcmp(argv[i], "mode=processes")) mode_processes = true;
        else if (!strcmp(argv[i], "mode=general")) mode_general = true;
        else if (!strcmp(argv[i], "mode=targeted")) mode_targeted = true;
        else if (!strcmp(argv[i], "mode=overview")) { mode_instructions = false; }
        else if (g_str_has_prefix(argv[i], "start=")) start = g_ascii_strtoull(argv[i] + 6, NULL, 0);
        else if (g_str_has_prefix(argv[i], "window=")) window = g_ascii_strtoull(argv[i] + 7, NULL, 0);
        else if (g_str_has_prefix(argv[i], "sample=")) sample = g_ascii_strtoull(argv[i] + 7, NULL, 0);
        else if (g_str_has_prefix(argv[i], "max=")) max_events = g_ascii_strtoull(argv[i] + 4, NULL, 0);
        else if (g_str_has_prefix(argv[i], "pid=")) target_pid = (int)g_ascii_strtoll(argv[i] + 4, NULL, 0);
        else if (g_str_has_prefix(argv[i], "program=")) target_program = g_strdup(argv[i] + 8);
        else return -1;
    }
    if (!path || !cfg || !sample || !window || !max_events) return -1;
    config = g_key_file_new();
    if (!g_key_file_load_from_file(config, cfg, 0, NULL)) return -1;

    current_addr = cfg_u64("kernel", "current");
    process_addr = cfg_u64("kernel", "process");
    mem_addr = cfg_u64("kernel", "mem_map");
    mem_size = cfg_u64("kernel", "mem_size");
    kernel_entry = cfg_u64("kernel", "kernel_entry");
    buffer_addr = cfg_u64("kernel", "buffer_table");
    buffer_bytes = cfg_u64("kernel", "buffer_bytes");
    disk_lock_addr = cfg_u64("kernel", "disk_lock");
    shmem_addr = cfg_u64("kernel", "shmem_table");
    shmem_bytes = cfg_u64("kernel", "shmem_bytes");
    timer_addr = cfg_u64("kernel", "timer_table");
    timer_bytes = cfg_u64("kernel", "timer_bytes");
    jiffies_addr = cfg_u64("kernel", "jiffies");

    watch = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, g_free);
    gsize n;
    gchar **keys = g_key_file_get_keys(config, "watch", &n, NULL);
    for (gsize i = 0; keys && i < n; i++) {
        uint64_t *pc = g_new(uint64_t, 1);
        *pc = g_ascii_strtoull(keys[i], NULL, 0);
        g_hash_table_insert(watch, pc, g_key_file_get_string(config, "watch", keys[i], NULL));
    }
    g_strfreev(keys);

    out = fopen(path, "w");
    if (!out) return -1;
    sites = g_ptr_array_new();
    buf = g_byte_array_new();
    score = qemu_plugin_scoreboard_new(sizeof(uint64_t));
    counter = qemu_plugin_scoreboard_u64(score);

    qemu_plugin_register_vcpu_init_cb(id, init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate);
    qemu_plugin_register_vcpu_discon_cb(id, QEMU_PLUGIN_DISCON_ALL, discon);
    qemu_plugin_register_atexit_cb(id, finish, NULL);
    return 0;
}
