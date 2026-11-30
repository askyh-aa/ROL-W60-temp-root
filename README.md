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
| 碰飞行模式 | ❌ | ✅ 临时开关 |
| **删已装模块** | **❌ 不删** | ✅ 会删 |

> 早期版本会 `rm -rf /data/adb/modules`（桶坏着时残留模块激活会崩）。
> 桶修好后不需要了，极简版改用 `_routeB_min.sh` 保留模块。
