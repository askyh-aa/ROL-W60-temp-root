# ROL-W60 临时 Root（HONOR 荣耀平板 GT）

> **HONOR ROL-W60 / MT8792 / Kernel 6.1.157** 的临时 root 完整方案。
> 零分区写入、Bootloader 保持锁定、不触发保修。

---

## 这是什么

一台锁定 Bootloader 的荣耀平板上，**不刷机、不改分区**，通过内核漏洞拿到临时 root 权限，
并解决由此引发的一系列问题（SELinux 链表损坏、模块无法加载、联网崩溃）。

**root 是临时的**：重启即失效，重跑脚本即可恢复。

---

## 设备与目标

| 项目 | 值 |
|---|---|
| 设备 | HONOR ROL-W60（荣耀平板 GT） |
| SoC | MediaTek MT8792 |
| 内核 | `6.1.157-android14-11-g8ed20bdebf81` |
| Android | 14 |
| Bootloader | **保持锁定** |
| 分区写入 | **零** |

> 内核是荣耀给 MTK 自编的 6.1.157，**不是 Google GKI 构建**，链接布局与公开 GKI 不同。
> 这一点是后面所有特殊性（尤其 sel_netport 问题）的根源。

---

## 核心问题与解法

### 1. 拿 root：CVE-2026-98260（posix_timer UAF）

用 `timerqueue` 的释放后使用漏洞，构造出「8 字节写」原语，向 `selinux_state - 7`
写入零，从而关掉 SELinux 的 `enforcing`。

**代价**：这个写是 8 字节的，`selinux_state - 7` 落在
`sel_netport_hash` 桶 255 的 `prev` 字段上，**连带把高 7 字节清零**。

### 2. 后果：桶 255 损坏 → 联网必崩

```
地址 ...cda0   桶255.lock
     ...cda8   桶255.next
     ...cdb0   桶255.prev        ← 被写成 0xa8（垃圾）
     ...cdb8   selinux_state 开头（enforcing 在这）
```

SELinux 用 `端口 & 0xff` 做哈希，端口 255/511/767/1023/33023… 全落桶 255。
任何进程 bind 到这类端口，内核往链表插入节点时读到 `prev = 0xa8` → `__list_add_valid` panic。

**临时端口段 32768-60999 里有 111 个命中，每次 bind 约 0.39% 概率崩。**

> ### ⚠️ 拿 root 时必须断网（2026-12-01 用户多次实测修正）
>
> **从 exploit 成功到修桶完成之间有一个窗口，桶 255 还是坏的。**
> 此时如果设备连着网，系统服务会在窗口内密集 bind 端口，
> 一旦撞上 `port & 0xff == 0xff` 就直接 panic 重启，root 也就没了。
>
> 用户连续试了好几次 `极简ROOT.bat`，**不断网就会重启，断网才能稳定拿到 root**。
>
> **所以：跑脚本前先开飞行模式。** 修桶完成后再联网是安全的。
> （本文档早期版本写过「不需要断网」——那是只看单次成功得出的错误结论。）
>
> `快速ROOT.bat` 里有自动的临时飞行模式保护（第 7 步读原状态→开→修桶→恢复）；
> **`极简ROOT.bat` 没有这个保护，必须你自己先断网。**

### 3. 修桶：手写内核模块

**为什么不能用 exploit 自己修**：那个写原语来自 `timerqueue_del` 的红黑树删除，
写入值同时会被当作父节点指针解引用（`tmp->__rb_parent_color = pc & ~3`）。
想写入的 `head` 地址会导致读取 `selinux_state` 前 8 字节（非规范地址）→ fault。

**解法**：拿到 root 后加载一个 20 条指令的内核模块，用普通 `str` 把 `prev` 写回。
内核态执行，没有附带效应。

```
bktfix.S   →  沿 next 走到尾，把尾节点地址写回 head->prev
```

**实测**：`prev: 0x00000000000000a8 → 0xffffffdee922cda8`，之后 9 个必崩端口 bind 全过。

### 4. 隐藏的坑：模块必须有 SHT_NOTE 节

模块逻辑一开始就对，但**一加载就崩**，而且崩在别处：

```
pc : load_ko_addr_list+0x14c [mrdump]     ← MTK 的模块，不是我们的代码
     ldr x20, [x26, #0x2f0]    ; x26 = struct module
     ldr w23, [x20, #8]        ; x20 = NULL → 崩
```

链条：缺 `SHT_NOTE` 节 → `mod_sysfs_setup()` 提前返回 → `notes_attrs` 为 NULL →
MTK `mrdump` 的模块通知链回调不判空 → 读 NULL+8 → panic。

**修法只有一个字符的差别**：

```asm
.section .note.gnu.property, "a", @progbits   ❌ SHT_PROGBITS
.section .note.gnu.property, "a", %note       ✅ SHT_NOTE
```

---

## 快速开始

> ### ⚠️ 本仓库不是开箱即用
>
> `bin/rol_timer_sig` 是唯一提供的预编译二进制。
> **脚本还需另外 10 个文件，它们不在仓库里**（体积 / 版权 / 不适合分发）。
> 缺一个，脚本第 1 步就会退出。

### 脚本需要的 11 个文件

| 文件 | 仓库里有没有 | 怎么获取 |
|---|---|---|
| `rol_timer_sig` | ✅ `bin/rol_timer_sig` | 直接用 |
| `launch_s12.sh` | ✅ `scripts/_s12_launch2.sh` | 改名 |
| `magiskpolicy`（wrapper） | ✅ `scripts/_routeB_min.sh` 或 `_routeB_plus.sh` | 改名 |
| `bktfix_go.sh` | ✅ `scripts/bktfix_go.sh` | 直接用 |
| `kwfix` | ⚠️ 仅源码 `src/kwfix.c` | 自行编译，见下 |
| `bktfix2.ko` | ⚠️ 仅源码 `src/bktfix.S` | 自行汇编，见下 |
| `ksu_run.sh` | ❌ | 已编进 exploit 二进制，需从上游血统获取 |
| `magiskpolicy.real` | ❌ | KernelSU / Magisk 官方 `magiskpolicy` |
| `ksud` | ❌ | 设备上已装的 KernelSU 管理器，或官方 release（**必须原版，不要 patched**） |
| `ksu_rules` | ❌ | 策略规则文本，按需自行编写 |
| `ko61.ko` | ❌ | KernelSU 官方 `android14-6.1` 内核模块 |

### 目录布局

脚本里的 `copy` 路径是写死的，必须这样放：

```
<工作目录>/
├─ 极简ROOT.bat 或 快速ROOT.bat
├─ kwfix
├─ bktfix2.ko
├─ _backup_success/
│   ├─ rol_timer_sig
│   ├─ ksu_run.sh
│   ├─ magiskpolicy
│   ├─ ksud
│   ├─ ksu_rules
│   └─ ko61.ko
├─ _oneclick/
│   └─ bktfix_go.sh
├─ _routeB_min.sh
└─ _s12_launch2.sh
```

### 构建 `kwfix` 与 `bktfix2.ko`

```bash
B=$ANDROID_NDK/toolchains/llvm/prebuilt/windows-x86_64/bin

# kwfix：aarch64 可执行文件
#   必须 -fno-pic -Wl,-z,norelro，否则 bionic 的 TLS 对齐检查会让它起不来
$B/clang --target=aarch64-linux-gnu -O2 -fno-pic -Wl,-s -Wl,-z,norelro \
    -o kwfix src/kwfix.c

# bktfix2.ko：ET_REL 直接就是 .ko，不用链接
$B/clang --target=aarch64-linux-gnu -c -o bktfix2.ko src/bktfix.S

# 验证 NOTE 节（缺了它加载必崩）
$B/llvm-readelf -S bktfix2.ko | grep -i note
# 期望：.note.Linux / .note.gnu.build-id / .note.gnu.property 都是 NOTE 类型
```

`bktfix2.ko` 的两个硬要求：

1. **必须有 `SHT_NOTE` 类型节**。缺了它 `mod_sysfs_setup()` 会提前返回，
   `notes_attrs` 保持 NULL，MTK `mrdump` 回调不判空 → panic。
   汇编里必须写 `%note`，不是 `@progbits`。
2. **`vermagic` 必须逐字等于** `uname -r` + ` SMP preempt mod_unload modversions aarch64`。
   源码里按 `6.1.157-android14-11-g8ed20bdebf81` 写死，换内核要改。

### 用法

```
极简ROOT.bat          拿 root + 修桶，模块不动
快速ROOT.bat          全链：root + 修桶 + 装模块 + 起 lspd + 软重启 + 验收
极简ROOT.bat check    只推送校验，不触发 exploit
```

**跑完自己软重启一次**，LSPosed 就生效（脚本会打印命令）。

### 两个入口的区别

| | 极简ROOT.bat | 快速ROOT.bat |
|---|---|---|
| 拿 root + 修桶 | ✅ | ✅ |
| 装 Zygisk Next / LSPosed | ❌ | ✅ |
| 软重启 | ❌ 手动 | ✅ 自动 |
| 碰飞行模式 | ❌ **需你自己先断网** | ✅ 临时自动开关 |
| **删已装模块** | **❌ 不删** | ✅ 会删 |

> 早期版本会 `rm -rf /data/adb/modules`（桶坏着时残留模块激活会崩）。
> 桶修好后不需要了，极简版改用 `_routeB_min.sh` 保留模块。

---

## 仓库结构

```
scripts/          可直接跑的脚本
  ├─ 极简ROOT.bat          root + 修桶
  ├─ 快速ROOT.bat          全链
  ├─ _routeB_min.sh        不删模块的 magiskpolicy 包装器
  ├─ _routeB_plus.sh       老版本（会删模块）
  ├─ _s12_launch2.sh       exploit 启动器
  ├─ bktfix_go.sh          修桶（自动算地址 + 交叉校验 + 幂等）
  └─ lsp_setup.sh          装模块 + 起 lspd

src/              源码
  ├─ bktfix.S         ★ 修桶内核模块（本项目原创，最有价值的部分）
  ├─ noop_mod.S       空模块诊断法（最小复现）
  ├─ kwfix.c          BPF 读内核内存 + finit_module 加载器
  └─ rol_timer.c      CVE-2026-98260 源码（MIT，衍生自 woshigenm）

bin/
  └─ rol_timer_sig    ★ 预编译 exploit（303,896 B，md5 8e4da2b5）
                       源码编译产物；实测唯一可用版本

docs/
  ├─ 会话状态快照.md    ★ 38 章完整记录，含判死清单与复盘
  ├─ ksud补丁说明.md    seccomp 补丁
  └─ THIRD_PARTY.md     第三方来源与许可证声明（★ 合规必读）

evidence/         关键证据
  ├─ noop_A/          完整 Oops（真因现场）
  ├─ v36/             管理器「未激活」vs「已激活」截图
  ├─ pstore_*/        崩溃现场
  └─ overnight12h/    12h24m 存活取证
```

---

## 第三方组件

`src/rol_timer.c` 与 `bin/rol_timer_sig` **衍生自 [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260)（MIT）**，
经 `cuteaplane/CVE-2026-98260-for-OPD2501` 移植到本内核。

- 上游目标是 OPPO Pad Air 5（MT6878），**与本机 ROL-W60（MT8792）不同**
- 本项目按 `cfg.bin` idx 69 重算了全部机型偏移，并新增修桶模块
- 完整来源、改动清单、MIT 全文见 **[docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)**

> `bktfix.S` / `noop_mod.S` 里的 `license=GPL` 是**内核模块元数据字段**，不是本仓库许可证。
> 详见 THIRD_PARTY.md 第 2 节。

---

## 判死清单（别再试）

以下方案**全部实测失败**，理由已查清：

| 方案 | 失败原因 |
|---|---|
| `+0` 写（保 policycap） | 清掉 policycap → `setenforce 1` 断网；且写入值被当指针解引用 |
| `NOSEL` 路线 | `fake_usage` 刀本身跑不通 |
| SELinux 清零三方案 | 同上 |
| exploit 原语修桶 | 写值同时是父节点指针，`head` 地址必然 fault（8 次全崩） |
| BPF 写内核内存 | 内核没有 `bpf_probe_write_kernel` 这个 helper |
| kprobe 改寄存器 | verifier 拒绝，`CONFIG_BPF_KPROBE_OVERRIDE` 未开 |
| 换 exploit payload（GhostLock / extract-kit） | 破坏方式与 `-7` 完全相同，桶一样坏 |
| 加载无 NOTE 节的模块 | MTK `mrdump` NULL 解引用必崩 |

**唯一可行的路：拿 root 后用内核模块写回 `prev`。**

---

## 关键教训

三天里真正解决问题只用 1 小时，其余时间败于**过早下结论**：

1. **假前提比失败更贵** —— 一次没有硬证的「打通」写进文档，后面五节都在错误地基上盖楼。
   每次宣称成功先问：证据是寄存器级/字节级的，还是只是「没立刻崩」？
2. **取证手段决定排查速度** —— 加载模块前挂 `nohup cat /dev/kmsg &`，
   比事后看 pstore 强得多（pstore 有选择保留策略，会漏 Oops）。一个命令省两天。
3. **崩溃先读栈，不要先猜机制** —— 猜 mkp、猜 SELinux 域，全是没栈时的产物。
4. **换方案前先确认是否解决同一个根因** —— 换 payload 前后各测一次就省两节。

---

## 免责声明

```
本仓库仅供安全研究与学习交流。

使用者应在自己拥有合法处置权的设备上操作。
因使用本工具造成的设备损坏、数据丢失、保修失效、违反当地法律法规等后果，
由使用者自行承担。作者不对任何直接或间接损失负责。

本仓库包含 CVE-2026-98260 的可运行 exploit 二进制（bin/rol_timer_sig），
其上游为 MIT 许可（见 docs/THIRD_PARTY.md）。请自行确认在你所在司法辖区
持有/使用此类工具是否合法。

本仓库不包含任何第三方商业软件、固件镜像或未授权分发物。
```

> **关于 `bin/rol_timer_sig`**：这是可运行的提权 exploit，不是普通工具。
> 如果你只是想知道原理，读 `src/` 和 `docs/` 就够了；
> 如果你要实际使用，请确认那是**你自己的设备**。

---

## 致谢

**这个项目不是从零开始的。** 下面每一个来源都直接决定了某一步能不能走通，
按「对我们的实际贡献」排序。

### 核心链路

- **[XiaoDao-Fish/GhostLock-HonorFne](https://github.com/XiaoDao-Fish/GhostLock-HonorFne)** ——
  **ExtractKit 血统 + `cfg.bin` 偏移数据**。本项目的 `cfg.bin`（`EXKCFG01`，77 × 336 B）
  来自这个仓库，**本机内核在 idx 69 就有满配 46 槽偏移**，与我们自己静态逆向的常量
  **逐字节一致**。没有这份偏移表，所有常量都得从零推。
  4.10 版新增的 `aap/preload_honor_vote6b_bootidfix.so` 与 `netfix_packet`
  模块也正好压在我们「软重启丢 root」「联网断」两个痛点上。
  > 注：作者算过本机内核（profiles idx 69 / `适配机型.txt` 第 51 行），
  > 但型号栏是空的，`known.tsv` 里也没有——所以一开始看起来像「没适配」。
- **[cuteaplane/CVE-2026-98260-for-OPD2501](https://github.com/cuteaplane/CVE-2026-98260-for-OPD2501)** ——
  **`rol_timer` 血统的来源**。原方案 ExtractKit 跑了 8 轮全失败，
  换这条 **zjns/OPD2501 血统**（MT6878，同内核家族）后**一次成功**。
  本项目的 `rol_timer_sig`（303,896 B，md5 `8e4da2b5`）就是这条血统的产物。
- **[Yunxi422/CVE-2026-98260-OPD2405](https://github.com/Yunxi422/CVE-2026-98260-OPD2405)** ——
  OPPO Pad3 / Air5，**同 KMI `6.1.157-android14-11`**，血统近亲。
  `fake` 实测 `KSU_LOADED` 模块 Live，是验证链路可行性的关键旁证。
- **[qq2770355800/ExtractKit](https://github.com/qq2770355800/ExtractKit)** ——
  面向 MagicOS 的 exploit 实验工具，`kallsyms` 与结构偏移的自动标定思路来自这里。
  （工作区 `_src/ek961/` 即此项目）

### 同厂商 / 同链路的先例

- **[vexpaer/honor-pad9-ghostlock](https://github.com/vexpaer/honor-pad9-ghostlock)** ——
  荣耀 Pad 9（HEY2-W09，5.10.252，锁 BL）。同厂商平板、同链路，
  `resolved 208/208` + `module loaded OK` + `su→u:r:ksu:s0`，说明这条路在荣耀平板上走得通。
- **[yakidango-official/GhostLock-H80GT](https://github.com/yakidango-official/GhostLock-H80GT)** ——
  Honor 80 GT，6 个 MagicOS 版本真机验证。**卡点与我们完全相同且写了 FAQ**，
  完整链 `cred→SELinux→sig_enforce→KernelSU加载→恢复enforcing`。
  早期排查「为什么 sig_enforce 改了却仍重启」时，这份 FAQ 省了很多时间。

### 基础组件

- **[KernelSU](https://github.com/tiann/KernelSU)** 及衍生（SukiSU / MilkSU / KernelSU-Next）——
  `ksud` 采用设备上已安装管理器的原版（**不用 patched 版**，这点很关键）。
- **[Zygisk Next](https://github.com/Dr-TSNG/ZygiskNext)** 与
  **[LSPosed](https://github.com/LSPosed/LSPosed)** —— 模块层，仓库不分发其二进制。
- **[AndroidLiquidGlass](https://github.com/Kyant0/AndroidLiquidGlass)**（`io.github.kyant0:backdrop`）——
  ExtractKit 的界面基础，间接影响本项目对上游产物的理解。

### 漏洞与研究

- **CVE-2026-98260**（POSIX CPU timer UAF）与 **CVE-2026-98937**
  （`perf_event_open` 的 callchain 绕过，仅用于 KASLR slide 标定）——
  公开原理是本项目所有工作的起点。特别感谢把**能力边界写清楚**的研究者：
  98937 只做信息泄漏、不是提权原语，这一点避免了走弯路。
- **`woshigenm`** —— 关于 `RB_EMPTY_NODE` 的笔记独立印证了写入原语的边界
  （payload 只用 `[target]=A(自指)` 或 `0`，设计目标是「`RB_EMPTY_NODE` 为真后
  `cleanup_timerqueue()` 只处理一个节点就结束」）。这直接帮助我们理解了
  为什么 `mode=3` 写不出任意值。

### 工具链

Android NDK (r27c) / LLVM / `llvm-objdump` / `llvm-objcopy` —— 手写内核模块的反汇编与构建。

---

> **如果上面漏了你的项目，非常抱歉，请提 issue 或 PR，一定补上。**
> 这个项目站在很多人的肩膀上，尤其是那些在自己设备上踩完坑、
> 还把 FAQ 和边界写清楚的人——那才是最省别人时间的东西。

---

## License

见 [LICENSE](LICENSE)。若未指定，默认 **MIT**（仅限本仓库自有代码）。
