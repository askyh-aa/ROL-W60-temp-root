# 第三方组件与来源声明

本仓库包含或衍生了若干第三方组件。此文件记录来源、许可证与本项目的修改。

> **编写目的**：MIT 等宽松许可证的核心义务是「保留版权声明」。
> 二进制文件里没有注释可保留，所以必须在这个文件里补上。

---

## 1. `src/rol_timer.c` + `bin/rol_timer_sig`

### 上游

| 项目 | 值 |
|---|---|
| 上游仓库 | **[woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260)** |
| 许可证 | **MIT** |
| 来源声明 | 本仓库 `src/rol_timer.c` 第 11 行原文：<br>`Adapted from woshigenm/CVE-2026-98260 (MIT) and the other 98260 ports.` |
| 血统 | zjns / OPD2501 支系（经 `cuteaplane/CVE-2026-98260-for-OPD2501` 移植） |

### 上游原本的目标

```
Target : OPPO Pad Air 5 (OPD2501 / MT6878)
Kernel : 6.1.157-android14-11-o-gd9a844c1f21f  (16.0.5.1200, SPL 2026-08-01)
         6.1.157-android14-11-o-g7883232c9602  (11.A.39 OTA, built 2026-10-10)
```

**与本机（HONOR ROL-W60 / MT8792 / `6.1.157-android14-11-g8ed20bdebf81`）不是同一设备。**

### 本项目的修改（modified by ROL-W60 project）

| 修改 | 说明 |
|---|---|
| 机型偏移常量 | 按本机 `cfg.bin` idx 69（`EXKCFG01`，77×336B）重算 |
| `-7` 写入选址 | 改为 `selinux_state - 7`，适配本机链接布局 |
| routeB+ 编排 | 新增 `_routeB_plus.sh` / `_routeB_min.sh` 包装 `magiskpolicy` |
| 修桶 | 新增 `bktfix.S` 内核模块修复 `sel_netport_hash` 桶 255（**上游没有这个问题**） |
| 模块加载 | 手写模块补齐 `SHT_NOTE` 节，绕过 MTK `mrdump` 空指针 |

**改动规模**：`rol_timer.c` 相对上游 `opd_timer.c`（56,029 B）为 76,993 B，约 653 行差异。

### 二进制说明

```
bin/rol_timer_sig
  ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped
  md5 8e4da2b5c6cdfe4ed38daa3109566d1a
  大小 303,896 B
```

**这是 `src/rol_timer.c` 的编译产物**（`-7` 原版，唯一实测可用的二进制）。

> ⚠️ 本快照记录：源码 `rol_timer.c` 的 `fake` 主链含已知跑不通的 `fake_usage` 刀，
> **能用的只有这个预编译二进制**。若你从源码重新编译，结果可能不同。

### MIT 许可证全文

```
MIT License

Copyright (c) woshigenm/CVE-2026-98260 contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. `src/bktfix.S` / `src/noop_mod.S`（本项目原创）

**本项目原创，MIT 许可。** 但注意：

```asm
    .section .modinfo, "a", @progbits
    .asciz  "license=GPL"
```

这行 **`license=GPL`** 是 Linux 内核模块的**元数据字段**，不是本项目的许可证。
内核在加载模块时会读它做两件事：

1. `MODULE_LICENSE("GPL")` 的等价物，避免内核打 `Tainted` 标记
2. 决定是否允许模块访问 `EXPORT_SYMBOL_GPL` 符号

**本项目模块不引用任何内核符号**（纯叶函数），写 `GPL` 只是为了让 `load_module` 放行。
这与本仓库以 MIT 发布并不冲突 —— 就像用 GPL 编译器编译的代码可以 MIT 发布。

**若你要修改并再分发**，这行可以改成 `"license=Proprietary"`，但内核会拒绝加载
（本机 `MODULE_SIG_FORCE=y`，非 GPL 模块直接 `-ENOEXEC`）。

---

## 3. `src/kwfix.c`（本项目原创）

**本项目原创，MIT 许可。**

依赖：
- 内核 BPF 子系统（`bpf_probe_read_kernel` helper，编号 113）
- `finit_module` 系统调用

不含任何第三方代码。

---

## 4. 不分发的组件（仅提及）

以下组件**本仓库不包含**，仅在文档中提及：

| 组件 | 许可证 | 说明 |
|---|---|---|
| KernelSU / SukiSU / MilkSU | GPL-2.0 | `ksud` 取自设备上已安装管理器，仓库不打包 |
| Zygisk Next | GPL-3.0 | 模块 zip 走官方发布渠道 |
| LSPosed | GPL-3.0 | 同上 |
| Android NDK r27c | Apache-2.0 | 仅用于编译，不纳入仓库 |
| AndroidLiquidGlass | Apache-2.0 | 上游 ExtractKit 的 UI 依赖 |

---

## 5. 数据来源

| 数据 | 来源 |
|---|---|
| `cfg.bin` 偏移表（`EXKCFG01`） | **[XiaoDao-Fish/GhostLock-HonorFne](https://github.com/XiaoDao-Fish/GhostLock-HonorFne)** |
| 本机内核符号 | 设备 `/proc/kallsyms` 自行 dump |
| 结构体布局 | 本机 `_logs/vmlinux.btf`（BTF 解析） |

---

## 6. 若你是上游作者

如果你认为本仓库的某处使用超出了你的许可范围，请提 issue 或直接联系，
我会立即处理（补充声明 / 移除相关文件）。

**同样，如果你发现本文件漏了你的项目，非常抱歉 —— 请指出，一定补上。**
