# ksud 补丁说明（seccomp SIGSYS 修复）

生成时间：2026-11-27
来源依据：zhubaohe123/ghostlock-kit-v2（iQOO Neo9S Pro, MT6989, kernel 6.1.145, Android 16）

## 为什么补

Android 16 的 `/system/etc/seccomp_policy/app.policy` **对 app 域封锁了 syscall 142（reboot）**。
KernelSU 用 `reboot` 魔数握手把驱动 fd 装进调用进程（内核 hook `__NR_reboot`）。
在 app 域执行这个握手 → SIGSYS(31) → 进程被杀。

我们的 log.db 实测（13 次）：
```
[13 次] me.weishu.kernelsu:/data/app/.../me.weishu.kernelsu
   F1: libc.so (syscall+32)
   F2: /data/app/me.weishu.kernelsu/lib/arm64/libksud.so
   F3: signal 31:1:seccomp prevented call to disallowed arm* system cal
```

致死链（ghostlock-kit 实测）：
```
svc(142) → SIGSYS(31) → 进程被杀 → 内核侧 fd 随进程死亡
  → AMS/zygote 重启风暴 → 与 exploit 的 CPU 绑核争用叠加 → RCU stall
  → MTK aee_hangdet 判定 CPU 失联 → 硬件看门狗复位
```
注意最后一步的 `aee_hangdet` —— 对应我们 history.log 里的 `kernel_panic,_hung_daudit`。

## 补丁内容（12 字节）

| 偏移 | 原字节 | 补后 | 指令 | 作用 |
|---|---|---|---|---|
| `0x338be0` | `01 00 00 d4` | `1f 20 03 d5` | `svc #0` → `nop` | 不执行 svc，status 保持 -1，走失败分支 |
| `0x34c364` | `43 14 05 94` | `1f 20 03 d5` | `bl syscall@plt` → `nop` | 不调用 syscall |
| `0x34c370` | `00 7d 1f 53` | `20 00 80 52` | `lsr w0,w8,#31` → `mov w0,#1` | 明确返回"失败"，而非"成功但 fd=-1" |

**字节序注意**：`llvm-objdump` 显示指令字（如 `531f7d00`），文件里是小端（`00 7d 1f 53`）。

## 完整站点核查（已逐个反汇编确认）

### 全部 7 处 `svc #0`
| 地址 | syscall (x8) | 用途 | 需补丁？ |
|---|---|---|---|
| `0x338be0` | **142** | **reboot 握手** | ✅ **已补** |
| `0x338c04` | 29 | ioctl | ❌ |
| `0x338c2c` | 29 | ioctl | ❌ |
| `0x33a80c` | 57 | close | ❌ |
| `0x33a880` | 167 | release | ❌ |
| `0x3c3298` | 105 | setuid | ❌ |
| `0x3c397c` | 105 | setuid | ❌ |

### 全部 `bl syscall@plt` 调用点（18+ 处）
只有 **`0x34c364`** 的 `w0 = 142`（reboot 握手），✅ 已补。

其余 `mov w1, #0x8e` 出现在 `0x422e14` / `0x44df98`，其后是 `bl 0x3a1528`（字符串/断言函数），
**不是 syscall**，无需处理。

=> **ghostlock-kit 说的"两处"完全准确，补丁覆盖完整。**

## 产物

| 文件 | sha256 | md5 | 大小 |
|---|---|---|---|
| `_backup_success/libksud_from_manager.so` (原) | `99aaa607e9c9da6a…` | `de059ed8ffd896129a0a4bae338c946a` | 4,892,712 |
| `_backup_success/ksud_patched` (补) | `c39f66bd11b003ab…` | `dc4ae9282daaae4c57197968ec01c6e7` | 4,892,712 |

**差异字节数：12**（位置 `0x338be0-3` / `0x34c364-7` / `0x34c370-3`）

三个副本 md5 完全一致（都是原版）：
```
de059ed8...  _backup_success/libksud_from_manager.so
de059ed8...  _backup_success/ksud
de059ed8...  _hr/ksud
```

## 部署方法（晚上实机时）

```bash
export ADB_LIBUSB=1
ADB=/d/tools/platform-tools/adb.exe
S=-s YOUR_SERIAL

# 替换 worker 实际调用的那份
$ADB $S push _backup_success/ksud_patched /data/local/tmp/ksu_fne/ksud
$ADB $S shell "chmod 755 /data/local/tmp/ksu_fne/ksud; md5sum /data/local/tmp/ksu_fne/ksud"
# 期望 dc4ae9282daaae4c57197968ec01c6e7
```

worker 里的路径：`D=/data/local/tmp/ksu_fne`，脚本调用 `$D/ksud`。

## 注意：这个补丁只解决 app 域

hui191 仓库实测记录：
> `[+] no app seccomp filter (adb/shell flow); skipping W3` —— shell 没有该过滤器所以稳定

**shell / root 域跑 ksud 本来就不会触发 seccomp。**
所以补丁的价值是：**防止 KSU 加载成功后，管理器 App 一打开就自杀**（ghostlock-kit v1 的致命缺陷）。

我们 13 次 SIGSYS 全部来自 `me.weishu.kernelsu` 这个 app 进程，符合上述判断。

## 回滚

原文件仍在 `_backup_success/libksud_from_manager.so`，md5 `de059ed8ffd896129a0a4bae338c946a`。
