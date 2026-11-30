#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mask.py -- 把 github/ 目录里的个人可识别信息替换成占位符

只改 github/ 下的副本, 不动原工作区。
替换项:
  YOUR_SERIAL  -> YOUR_SERIAL
  192.168.1.x     -> 192.168.1.x      (保留最后一段, 只换网段)
  MAC 地址 xx:xx:... -> xx:xx:xx:xx:xx:xx 形式保持, 但替换成 00:11:22:33:44:55
"""
import os, re, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)))

SERIAL = "ATXDUN5509H02676"
SERIAL_NEW = "YOUR_SERIAL"

# 只处理文本文件
TEXT_EXT = {".md", ".sh", ".bat", ".c", ".S", ".txt", ".log", ".py", ".json", ".yml", ".yaml"}

changed = []
for dirpath, dirnames, filenames in os.walk(ROOT):
    for fn in filenames:
        ext = os.path.splitext(fn)[1].lower()
        if ext not in TEXT_EXT:
            continue
        p = os.path.join(dirpath, fn)
        try:
            raw = open(p, "rb").read()
            txt = raw.decode("utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        orig = txt
        n_ser = txt.count(SERIAL)
        # 网段: 192.168.1.x -> 192.168.1.x
        n_ip = len(re.findall(r"192\.168\.137\.", txt))
        txt = re.sub(r"192\.168\.137\.", "192.168.1.", txt)
        # MAC: 保留格式但替换成固定值
        n_mac = len(re.findall(r"\b([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", txt))
        txt = re.sub(r"\b([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", "00:11:22:33:44:55", txt)
        txt = txt.replace(SERIAL, SERIAL_NEW)
        if txt != orig:
            open(p, "wb").write(txt.encode("utf-8"))
            rel = os.path.relpath(p, ROOT)
            changed.append((rel, n_ser, n_ip, n_mac))

print(f"{'file':<48}{'serial':>8}{'ip':>6}{'mac':>6}")
for rel, a, b, c in changed:
    print(f"{rel:<48}{a:>8}{b:>6}{c:>6}")
print(f"\n共 {len(changed)} 个文件被脱敏")
