/*
 * kwfix.c  --  ROL-W60 临时 root 之后, 让 sel_netport_hash 桶 255 不再被踩到
 *
 * 背景: 快速ROOT 那一刀(-7)踩坏了 sel_netport_hash[255].list.prev.
 *       之后任何进程 bind 到「端口号结尾 0xff」的端口, 内核都要往这个桶里插条目,
 *       __list_add_valid 一查对不上就 BUG -> MTK 的 die notifier -> panic 重启.
 *
 * 思路(2026-11-29 晚, 快照 30 节): 这个内核没有「BPF 写内核内存」的 helper
 *       (kallsyms 里根本没有 bpf_probe_write_kernel), 但 kprobe 上的 BPF 程序
 *       可以改被探测函数的入参寄存器. sel_netport_sid(protocol, pnum, sid)
 *       是唯一读这个哈希表的函数, 在它入口把 pnum 的低字节从 0xff 改成 0xfe,
 *       查询和插入就全落到桶 254. 桶 255 从此不再被任何代码访问, 坏着也无所谓.
 *       副作用只有: 0xff 结尾端口查到的端口标签其实是它减 1 那个端口的.
 *       (临时端口基本都没有 portcon 标签, 查不到就跳过检查, 等价于没差别)
 *
 * 用法(都要在 root 下):
 *   kwfix read <addr> [<addr> ...]    读若干个内核地址各 8 字节(用完即卸载)
 *   kwfix probe                       只让 verifier 审一遍补丁程序, 不挂载
 *   kwfix patch                       挂补丁 -> 自检 -> 验收 -> 留一个常驻进程
 *
 * 卸载: kill $(cat /data/local/tmp/work2/kwfix.pid)
 *       注意卸载后桶 255 又变回「一 bind 就崩」的状态.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>

#ifndef SYS_perf_event_open
#define SYS_perf_event_open __NR_perf_event_open
#endif
#ifndef SYS_bpf
#define SYS_bpf __NR_bpf
#endif

#define PIDF "/data/local/tmp/work2/kwfix.pid"
#define PROBE_FUNC "sel_netport_sid"
#define TRIG_FUNC "__arm64_sys_gettid"
#define GROUP "kwfix"
#define SENTINEL 0x5eadbeef5eadbeefULL

/* map 里放什么 (value 8 字节) */
enum { M_CALLS = 0, M_PATCHED, M_DST, M_OLD, M_ERR, M_HIT, M_MAX };

#define PERF_IOC_SET_BPF _IOW('$', 8, __u32)
#define PERF_IOC_ENABLE  _IO('$', 0)
#define PERF_IOC_DISABLE _IO('$', 1)

static void die(const char *fmt, ...)
{
    va_list ap;

    fprintf(stderr, "[X] ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, " (errno=%d %s)\n", errno, strerror(errno));
    exit(1);
}

/* ------------------------------------------------------------------ */
/* 指令构造                                                            */
/* ------------------------------------------------------------------ */
#define BPF_RAW(C, D, S, O, I) \
    ((struct bpf_insn){ .code = (C), .dst_reg = (D), .src_reg = (S), \
                         .off = (O), .imm = (I) })
#define MOV64_REG(D, S)      BPF_RAW(BPF_ALU64 | BPF_MOV | BPF_X, D, S, 0, 0)
#define MOV64_IMM(D, I)      BPF_RAW(BPF_ALU64 | BPF_MOV | BPF_K, D, 0, 0, I)
#define ALU64_IMM(OP, D, I)  BPF_RAW(BPF_ALU64 | (OP) | BPF_K, D, 0, 0, I)
#define LDX_MEM(SZ, D, S, O) BPF_RAW(BPF_LDX | BPF_MEM | (SZ), D, S, O, 0)
#define ST_MEM(SZ, D, O, I)  BPF_RAW(BPF_ST | BPF_MEM | (SZ), D, 0, O, I)
#define STX_MEM(SZ, D, S, O) BPF_RAW(BPF_STX | BPF_MEM | (SZ), D, S, O, 0)
#define JMP_IMM(OP, D, I, O) BPF_RAW(BPF_JMP | (OP) | BPF_K, D, 0, O, I)
#define CALL(F)              BPF_RAW(BPF_JMP | BPF_CALL, 0, 0, 0, F)
#define EXIT_INSN()          BPF_RAW(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

static struct bpf_insn ins[256];
static int nins;

static int emit(struct bpf_insn i)
{
    if (nins >= (int)(sizeof(ins) / sizeof(ins[0])))
        die("BPF program too long");
    ins[nins] = i;
    return nins++;
}

/* LD_IMM64: 两条, imm 低 32 位在前 */
static void emit_ld_imm64(int dst, int src, uint64_t imm)
{
    emit(BPF_RAW(BPF_LD | BPF_DW | BPF_IMM, dst, src, 0, (int32_t)imm));
    emit(BPF_RAW(0, 0, 0, 0, (int32_t)(imm >> 32)));
}

static void emit_ld_map_fd(int dst, int fd)
{
    emit_ld_imm64(dst, BPF_PSEUDO_MAP_FD, (uint64_t)fd);
}

static void emit_fixup(int at, int target)
{
    ins[at].off = (int16_t)(target - at - 1);
}

/* r0 = map_lookup(map, key 在栈 fp-4). r6-r9 保持 */
static void emit_lookup(int map_fd, int key)
{
    emit(ST_MEM(BPF_W, BPF_REG_10, -4, key));
    emit(MOV64_REG(BPF_REG_2, BPF_REG_10));
    emit(ALU64_IMM(BPF_ADD, BPF_REG_2, -4));
    emit_ld_map_fd(BPF_REG_1, map_fd);
    emit(CALL(BPF_FUNC_map_lookup_elem));
}

/* r0 = map 值指针, 非 0 时 *(u64*)r0 += 1 (r7 当临时) */
static void emit_incr(void)
{
    int j = emit(JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));

    emit(LDX_MEM(BPF_DW, BPF_REG_7, BPF_REG_0, 0));
    emit(ALU64_IMM(BPF_ADD, BPF_REG_7, 1));
    emit(STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_7, 0));
    emit_fixup(j, nins);
}

/* ------------------------------------------------------------------ */
/* 补丁程序: kprobe sel_netport_sid. ctx = pt_regs*, arm64 x1 在偏移 8 */
/* ------------------------------------------------------------------ */
static int build_patch(int map_fd)
{
    int j_notff;

    nins = 0;
    emit(LDX_MEM(BPF_DW, BPF_REG_6, BPF_REG_1, 8));      /* r6 = pnum */
    emit(MOV64_REG(BPF_REG_7, BPF_REG_6));
    emit(ALU64_IMM(BPF_AND, BPF_REG_7, 0xff));
    j_notff = emit(JMP_IMM(BPF_JNE, BPF_REG_7, 0xff, 0)); /* 不是 0xff 结尾 */
    emit(ALU64_IMM(BPF_XOR, BPF_REG_6, 1));               /* 0xff -> 0xfe */
    emit(STX_MEM(BPF_DW, BPF_REG_1, BPF_REG_6, 8));       /* 写回 ctx */
    emit_lookup(map_fd, M_PATCHED);
    emit_incr();
    emit_fixup(j_notff, nins);
    emit_lookup(map_fd, M_CALLS);
    emit_incr();
    emit(MOV64_IMM(BPF_REG_0, 0));
    emit(EXIT_INSN());
    return nins;
}

/* ------------------------------------------------------------------ */
/* 读程序: kprobe 一个好触发的函数. 把 [dst] 8 字节读进 map            */
/* ------------------------------------------------------------------ */
static int build_read(int map_fd)
{
    int j_null, j_ok, j_null2, j_null3, j_null4;

    nins = 0;
    emit_lookup(map_fd, M_DST);
    j_null = emit(JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));
    emit(LDX_MEM(BPF_DW, BPF_REG_6, BPF_REG_0, 0));       /* r6 = dst */
    emit(MOV64_REG(BPF_REG_1, BPF_REG_10));
    emit(ALU64_IMM(BPF_ADD, BPF_REG_1, -16));              /* dst buf @ fp-16 */
    emit(MOV64_IMM(BPF_REG_2, 8));
    emit(MOV64_REG(BPF_REG_3, BPF_REG_6));
    emit(CALL(BPF_FUNC_probe_read_kernel));
    emit(MOV64_REG(BPF_REG_8, BPF_REG_0));                /* r8 = rc */
    j_ok = emit(JMP_IMM(BPF_JEQ, BPF_REG_8, 0, 0));
    emit_lookup(map_fd, M_ERR);
    j_null2 = emit(JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));
    emit(STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_8, 0));
    emit_fixup(j_null2, nins);
    emit_fixup(j_ok, nins);
    /* 读成功: 旧值放进 map, 命中计数 +1 */
    emit_lookup(map_fd, M_OLD);
    j_null3 = emit(JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));
    emit(LDX_MEM(BPF_DW, BPF_REG_7, BPF_REG_10, -16));
    emit(STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_7, 0));
    emit_fixup(j_null3, nins);
    emit_lookup(map_fd, M_HIT);
    j_null4 = emit(JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));
    emit(LDX_MEM(BPF_DW, BPF_REG_7, BPF_REG_0, 0));
    emit(ALU64_IMM(BPF_ADD, BPF_REG_7, 1));
    emit(STX_MEM(BPF_DW, BPF_REG_0, BPF_REG_7, 0));
    emit_fixup(j_null4, nins);
    emit_fixup(j_null, nins);
    emit(MOV64_IMM(BPF_REG_0, 0));
    emit(EXIT_INSN());
    return nins;
}

/* ------------------------------------------------------------------ */
/* 用户态小工具                                                        */
/* ------------------------------------------------------------------ */
static int sys_bpf(int cmd, union bpf_attr *attr, unsigned int size)
{
    return (int)syscall(SYS_bpf, cmd, attr, size);
}

static int map_create(void)
{
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = 4;
    attr.value_size = 8;
    attr.max_entries = M_MAX;
    strncpy(attr.map_name, "kwfix_map", sizeof(attr.map_name) - 1);
    return sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
}

static int map_update(int fd, uint32_t key, uint64_t val)
{
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)&val;
    attr.flags = 0;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static int map_lookup(int fd, uint32_t key, uint64_t *val)
{
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    attr.key = (uint64_t)(uintptr_t)&key;
    attr.value = (uint64_t)(uintptr_t)val;
    return sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static char verifier_log[65536];

static int prog_load(const struct bpf_insn *prog, int cnt, const char *name)
{
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    memset(verifier_log, 0, sizeof(verifier_log));
    attr.prog_type = BPF_PROG_TYPE_KPROBE;
    attr.insn_cnt = cnt;
    attr.insns = (uint64_t)(uintptr_t)prog;
    attr.license = (uint64_t)(uintptr_t)"GPL";
    attr.log_level = 2;
    attr.log_size = sizeof(verifier_log);
    attr.log_buf = (uint64_t)(uintptr_t)verifier_log;
    strncpy(attr.prog_name, name, sizeof(attr.prog_name) - 1);
    return sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
}

static int pmu_type(const char *name)
{
    char path[256], buf[64];
    int fd;
    ssize_t n;

    snprintf(path, sizeof(path), "/sys/bus/event_source/devices/%s/type", name);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    return atoi(buf);
}

/* 解析 "0-7" 这样的 cpu 列表 */
static int parse_cpus(const char *list, int *cpus, int max)
{
    int n = 0;
    const char *p = list;

    while (*p && n < max)
    {
        int a, b;
        char *end;

        a = strtoul(p, &end, 10);
        b = a;
        if (*end == '-')
        {
            p = end + 1;
            b = strtoul(p, &end, 10);
        }
        for (; a <= b && n < max; a++)
            cpus[n++] = a;
        p = end;
        if (*p == ',')
            p++;
    }
    return n;
}

static int online_cpus(int *cpus, int max)
{
    char buf[512];
    int fd;
    ssize_t n;

    fd = open("/sys/devices/system/cpu/online", O_RDONLY);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    return parse_cpus(buf, cpus, max);
}

/* 往 tracefs 写一行 */
static int tracefs_write(const char *file, const char *text)
{
    char path[256];
    int fd;
    ssize_t n;

    snprintf(path, sizeof(path), "/sys/kernel/tracing/%s", file);
    fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

/* 清掉本组残留的 kprobe 事件 */
static void kprobe_cleanup(const char *ev)
{
    char buf[128];

    snprintf(buf, sizeof(buf), "-:%s/%s\n", GROUP, ev);
    (void)tracefs_write("kprobe_events", buf);
}

/*
 * 系统级 kprobe -> perf fd (已挂 BPF, 已 enable).
 * 走 tracefs 的 kprobe_events + tracepoint PMU: 本机上 kprobe PMU 那条路返回 ENOENT,
 * 而 echo 到 kprobe_events 是好的 (2026-11-29 实测).
 */
static int kprobe_open(const char *func, const char *ev, int cpu, int prog_fd,
                       int enable)
{
    struct perf_event_attr attr;
    char path[256], buf[64], text[128];
    int fd, id;
    ssize_t n;

    snprintf(path, sizeof(path), "/sys/kernel/tracing/events/%s/%s/id", GROUP, ev);
    fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        snprintf(text, sizeof(text), "p:%s/%s %s\n", GROUP, ev, func);
        if (tracefs_write("kprobe_events", text) < 0)
            return -1;
        fd = open(path, O_RDONLY);
        if (fd < 0)
            return -1;
    }
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    id = atoi(buf);

    memset(&attr, 0, sizeof(attr));
    attr.type = pmu_type("tracepoint");
    attr.size = sizeof(attr);
    attr.config = id;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    attr.disabled = 1;
    fd = (int)syscall(SYS_perf_event_open, &attr, -1, cpu, -1, 0);
    if (fd < 0)
        return -1;
    if (ioctl(fd, PERF_IOC_SET_BPF, (unsigned long)prog_fd) < 0)
    {
        int e = errno;

        close(fd);
        errno = e;
        return -1;
    }
    if (enable && ioctl(fd, PERF_IOC_ENABLE, 0) < 0)
    {
        int e = errno;

        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

/* 把自己钉在 cpu0, 这样触发系统调用时一定落在挂了事件的那个核上 */
static void pin_cpu0(void)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(0, &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
}

static int do_bind(int port)
{
    struct sockaddr_in sa;
    int s, rc;

    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rc = bind(s, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0)
        (void)listen(s, 1);
    close(s);
    return rc;
}

static int trigger_read(int map_fd, uint64_t dst, uint64_t *out)
{
    uint64_t hit = 0, v;

    if (map_update(map_fd, M_DST, dst) < 0)
        die("map_update dst");
    if (map_update(map_fd, M_HIT, 0) < 0)
        die("map_update hit");
    if (map_update(map_fd, M_ERR, 0) < 0)
        die("map_update err");
    *out = SENTINEL;
    if (map_update(map_fd, M_OLD, SENTINEL) < 0)
        die("map_update old");
    for (int i = 0; i < 200; i++)
    {
        (void)syscall(SYS_gettid);
        usleep(2000);
        if (map_lookup(map_fd, M_HIT, &v) < 0)
            die("map_lookup hit");
        hit = v;
        if (hit)
            break;
    }
    if (!hit)
        return -1;
    if (map_lookup(map_fd, M_ERR, &v) < 0)
        die("map_lookup err");
    if (v != 0)
    {
        errno = 0;
        fprintf(stderr, "    probe_read_kernel 失败 rc=%lld\n", (long long)(int64_t)v);
        return -2;
    }
    if (map_lookup(map_fd, M_OLD, &v) < 0)
        die("map_lookup old");
    *out = v;
    return 0;
}

/* ------------------------------------------------------------------ */
/* 命令                                                                */
/* ------------------------------------------------------------------ */
static int cmd_read(int argc, char **argv)
{
    int map_fd, prog_fd, ev_fd;

    if (argc < 3)
        die("用法: kwfix read <addr> ...");
    map_fd = map_create();
    if (map_fd < 0)
        die("map_create");
    nins = build_read(map_fd);
    prog_fd = prog_load(ins, nins, "kwfix_read");
    if (prog_fd < 0)
    {
        fprintf(stderr, "[X] 读程序加载失败:\n%s\n", verifier_log);
        return 1;
    }
    pin_cpu0();
    kprobe_cleanup("rd");
    ev_fd = kprobe_open(TRIG_FUNC, "rd", 0, prog_fd, 1);
    if (ev_fd < 0)
        die("挂 kprobe 到 %s 失败", TRIG_FUNC);
    printf("[+] 读程序已挂上 %s (cpu0)\n", TRIG_FUNC);
    for (int i = 2; i < argc; i++)
    {
        uint64_t addr = strtoull(argv[i], NULL, 0), val = 0;

        if (trigger_read(map_fd, addr, &val) < 0)
            printf("%#llx: 读取失败\n", (unsigned long long)addr);
        else
            printf("%#llx: %016llx\n", (unsigned long long)addr,
                   (unsigned long long)val);
    }
    (void)ioctl(ev_fd, PERF_IOC_DISABLE, 0);
    close(ev_fd);
    kprobe_cleanup("rd");
    close(prog_fd);
    close(map_fd);
    return 0;
}

static int cmd_probe(void)
{
    int map_fd, prog_fd, rc = 0;

    map_fd = map_create();
    if (map_fd < 0)
        die("map_create");
    nins = build_patch(map_fd);
    prog_fd = prog_load(ins, nins, "kwfix_patch");
    if (prog_fd < 0)
    {
        fprintf(stderr, "[X] 补丁程序没过 verifier:\n%s\n", verifier_log);
        rc = 1;
    }
    else
    {
        printf("[+] 补丁程序通过 verifier (%d 条指令), 没挂载\n", nins);
        close(prog_fd);
    }
    close(map_fd);
    return rc;
}

static int cmd_patch(void)
{
    int map_fd, prog_fd, pfd[2], cpus[64], ncpu, nopen = 0;
    pid_t pid;

    map_fd = map_create();
    if (map_fd < 0)
        die("map_create");
    nins = build_patch(map_fd);
    prog_fd = prog_load(ins, nins, "kwfix_patch");
    if (prog_fd < 0)
    {
        fprintf(stderr, "[X] 补丁程序没过 verifier:\n%s\n", verifier_log);
        return 1;
    }
    printf("[+] 补丁程序通过 verifier (%d 条指令)\n", nins);

    ncpu = online_cpus(cpus, 64);
    if (ncpu <= 0)
        die("读 cpu 列表失败");
    kprobe_cleanup("pk");
    for (int i = 0; i < ncpu; i++)
    {
        int fd = kprobe_open(PROBE_FUNC, "pk", cpus[i], prog_fd, 1);

        if (fd < 0)
            fprintf(stderr, "    cpu%d 挂载失败: %s\n", cpus[i], strerror(errno));
        else
        {
            nopen++;
            if (i == 0)
                printf("[+] kprobe %s 已挂上\n", PROBE_FUNC);
        }
    }
    if (!nopen)
        return 1;
    printf("[+] %d 个 cpu 挂上了 %d 个\n", ncpu, nopen);
    pin_cpu0();

    if (pipe(pfd) < 0)
        die("pipe");
    pid = fork();
    if (pid < 0)
        die("fork");
    if (pid == 0)
    {
        /* 常驻: 持有 perf fd, 补丁就一直在 */
        char buf[16];
        ssize_t n;
        FILE *f;

        (void)setsid();
        signal(SIGHUP, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        close(pfd[1]);
        n = read(pfd[0], buf, sizeof(buf));   /* 等父进程的裁决 */
        close(pfd[0]);
        if (n <= 0 || buf[0] != 'k')
            _exit(0);                          /* 没让留 -> fd 一关, 补丁卸载 */
        f = fopen(PIDF, "w");
        if (f)
        {
            fprintf(f, "%d\n", (int)getpid());
            fclose(f);
        }
        for (;;)
            sleep(3600);                      /* 被 kill 掉就等于卸载 */
    }
    close(pfd[0]);

    /* 父进程: 自检 + 验收 */
    {
        uint64_t calls = 0, patched = 0;

        /* A. 用一个普通端口碰一下 sel_netport_sid, 看 kprobe 到底有没有跑 */
        if (do_bind(35255) < 0)
            fprintf(stderr, "    测试端口 35255 bind 失败(无妨, 继续看计数)\n");
        usleep(200000);
        if (map_lookup(map_fd, M_CALLS, &calls) < 0)
            die("map_lookup calls");
        if (map_lookup(map_fd, M_PATCHED, &patched) < 0)
            die("map_lookup patched");
        printf("[自检] sel_netport_sid 被调用 %lld 次, 改写 %lld 次\n",
               (long long)calls, (long long)patched);
        if (calls == 0)
        {
            fprintf(stderr, "[X] kprobe 没有被触发, 补丁大概率没生效, 卸载\n");
            (void)!write(pfd[1], "q", 1);
            close(pfd[1]);
            return 1;
        }

        /* B. 真正的验收: root 主动 bind 三个 0xff 结尾的端口. 没补丁第一个就崩 */
        const int ports[3] = {1023, 511, 767};

        for (int i = 0; i < 3; i++)
        {
            int rc = do_bind(ports[i]);

            if (rc < 0)
                fprintf(stderr, "    bind %d 返回失败: %s\n", ports[i],
                        strerror(errno));
            usleep(200000);
            if (map_lookup(map_fd, M_PATCHED, &patched) < 0)
                die("map_lookup patched");
            printf("[验收] bind %d -> rc=%d, 改写计数 = %lld\n", ports[i], rc,
                   (long long)patched);
        }
        if (patched < 3)
        {
            fprintf(stderr, "[X] 改写次数不够, 补丁没按预期工作, 卸载\n");
            (void)!write(pfd[1], "q", 1);
            close(pfd[1]);
            return 1;
        }
    }
    (void)!write(pfd[1], "k", 1);
    close(pfd[1]);
    sleep(1);
    printf("[OK] 补丁常驻, pid=%d. 桶 255 不会再被踩到, 可以联网了\n", (int)pid);
    printf("     卸载: kill $(cat %s)\n", PIDF);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 模块: 把 bktfix.ko 里的 g_head 改成运行时地址, 然后 finit_module     */
/* ------------------------------------------------------------------ */
#ifndef MODULE_INIT_IGNORE_VERMAGIC
#define MODULE_INIT_IGNORE_VERMAGIC (1U << 1)
#endif
#ifndef MODULE_INIT_IGNORE_MODVERSIONS
#define MODULE_INIT_IGNORE_MODVERSIONS (1U << 2)
#endif
#ifndef SYS_finit_module
#define SYS_finit_module __NR_finit_module
#endif

/* 在 ET_REL 里找符号 sym 所在节的文件偏移; 找不到返回 -1 */
static long elf_symbol_file_offset(const uint8_t *b, size_t len, const char *sym)
{
    uint64_t shoff;
    uint16_t shentsize, shnum, shstrndx;
    const uint8_t *shstr, *strtab = NULL, *symtab = NULL;
    uint64_t strsz = 0, symsz = 0;

    if (len < 64 || memcmp(b, "\x7f" "ELF", 4))
        return -1;
    shoff = *(uint64_t *)(b + 0x28);
    shentsize = *(uint16_t *)(b + 0x3a);
    shnum = *(uint16_t *)(b + 0x3c);
    shstrndx = *(uint16_t *)(b + 0x3e);
    if (shoff + (uint64_t)shnum * shentsize > len)
        return -1;
    shstr = b + *(uint64_t *)(b + shoff + (uint64_t)shstrndx * shentsize + 0x18);
    for (uint16_t i = 0; i < shnum; i++)
    {
        const uint8_t *s = b + shoff + (uint64_t)i * shentsize;
        uint32_t name = *(uint32_t *)(s + 0);

        if (!strcmp((const char *)shstr + name, ".symtab"))
            symtab = b + *(uint64_t *)(s + 0x18), symsz = *(uint64_t *)(s + 0x20);
        else if (!strcmp((const char *)shstr + name, ".strtab"))
            strtab = b + *(uint64_t *)(s + 0x18), strsz = *(uint64_t *)(s + 0x20);
    }
    if (!symtab || !strtab || !symsz)
        return -1;
    for (uint64_t off = 0; off + 24 <= symsz; off += 24)
    {
        const uint8_t *e = symtab + off;
        uint32_t st_name = *(uint32_t *)(e + 0);
        uint16_t st_shndx = *(uint16_t *)(e + 6);
        uint64_t st_value = *(uint64_t *)(e + 8);

        if (!st_shndx || st_shndx >= shnum)
            continue;
        if (st_name >= strsz)
            continue;
        if (strcmp((const char *)strtab + st_name, sym))
            continue;
        {
            const uint8_t *s = b + shoff + (uint64_t)st_shndx * shentsize;

            return (long)(*(uint64_t *)(s + 0x18) + st_value);
        }
    }
    return -1;
}

static int cmd_insmod(const char *kopath, const char *head_hex)
{
    uint8_t *b;
    long foff;
    uint64_t head;
    size_t len = 0;
    int fd, rc, saved;

    head = strtoull(head_hex, NULL, 0);
    if (head >> 48 != 0xffff)
        die("head 地址不像内核地址: %s", head_hex);
    fd = open(kopath, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        die("open %s", kopath);
    {
        off_t end = lseek(fd, 0, SEEK_END);

        lseek(fd, 0, SEEK_SET);
        len = (size_t)end;
    }
    b = malloc(len);
    if (!b)
        die("malloc");
    if (read(fd, b, len) != (ssize_t)len)
        die("read %s", kopath);
    foff = elf_symbol_file_offset(b, len, "g_head");
    if (foff < 0)
        die("模块里找不到 g_head");
    memcpy(b + foff, &head, 8);
    if (lseek(fd, 0, SEEK_SET) < 0 || write(fd, b, len) != (ssize_t)len)
        die("写回模块");
    free(b);
    close(fd);
    /* finit_module 要求只读打开的 fd */
    fd = open(kopath, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        die("以只读重新打开 %s", kopath);
    printf("[+] g_head <- %#llx, 加载 %s (flags=0)\n",
           (unsigned long long)head, kopath);
    errno = 0;
    if (getenv("KWFIX_MEM"))
    {
        /* 换 init_module(从内存读)这条路试试 */
        uint8_t *m = malloc(len);
        ssize_t got;

        if (!m)
            die("malloc");
        got = read(fd, m, len);
        close(fd);
        if (got != (ssize_t)len)
            die("read %s", kopath);
        rc = (int)syscall(SYS_init_module, m, len, "");
        saved = errno;
        free(m);
    }
    else
    {
    /*
     * 这个内核把 finit_module 的两个忽略开关都封了: 带 IGNORE_VERMAGIC(bit1) 在
     * load_module 里直接 -ENOEXEC, 带 IGNORE_MODVERSIONS(bit2) 在系统调用里直接
     * -ENOTSUPP (2026-11-29 反汇编查清). 所以 flags = 0, vermagic 必须在模块文件里
     * 逐字写对; MODVERSIONS 靠模块没有 __versions 节绕过. 和 ksud 加载 ko61.ko 一致.
     */
    rc = (int)syscall(SYS_finit_module, fd, "", 0);
    saved = errno;
    close(fd);
    }
    if (rc != 0)
    {
        errno = saved;
        fprintf(stderr, "[X] finit_module 返回 %d: %s\n", rc, strerror(errno));
        return 1;
    }
    printf("[OK] finit_module 成功, init 已执行\n");
    return 0;
}

static int cmd_bind(int argc, char **argv)
{
    if (argc < 3)
        die("用法: kwfix bind <port> [<port> ...]");
    for (int i = 2; i < argc; i++)
    {
        int port = atoi(argv[i]), rc = do_bind(port);

        printf("%s bind %d -> rc=%d%s\n", rc ? "[-]" : "[+]", port, rc,
               rc ? strerror(errno) : "");
    }
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2)
    {
        fprintf(stderr,
                "kwfix read <addr>... | probe | insmod <ko> <head_hex> | bind <port>...\n");
        return 1;
    }
    if (!strcmp(argv[1], "read"))
        return cmd_read(argc, argv);
    if (!strcmp(argv[1], "probe"))
        return cmd_probe();
    if (!strcmp(argv[1], "patch"))
        return cmd_patch();
    if (!strcmp(argv[1], "insmod"))
    {
        if (argc < 4)
            die("用法: kwfix insmod <ko> <head_hex>");
        return cmd_insmod(argv[2], argv[3]);
    }
    if (!strcmp(argv[1], "bind"))
        return cmd_bind(argc, argv);
    fprintf(stderr, "未知命令 %s\n", argv[1]);
    return 1;
}
