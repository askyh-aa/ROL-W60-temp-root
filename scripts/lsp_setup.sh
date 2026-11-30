#!/system/bin/sh
# lsp_setup.sh -- 装 Zygisk Next + LSPosed 并启用 (34 节配方固化)
# 用法: su -c 'sh /data/local/tmp/work2/lsp_setup.sh'
# 末行必为 LSP_READY / LSP_PARTIAL:<原因> / LSP_FAIL:<原因>
#
# 关键(34.2): 装完必须删 update 标记, 否则 KernelSU 跳过加载, lspd 永远起不来.
# lspd 由 Zygisk 在 zygote 启动时注入拉起, 不能手动跑 service.sh(会 Segmentation fault).
# => 本脚本做到「就绪」, 最后一步软重启由调用方决定.
W=/data/local/tmp/work2
K=/data/adb/ksud
M=/data/adb/modules

[ -x "$K" ] || { echo "LSP_FAIL:no_ksud"; exit 1; }

# 桶必须先修好, 否则模块激活会 panic
if [ -f "$W/bktfix_go.sh" ]; then
  sh "$W/bktfix_go.sh" > "$W/bkt_pre.log" 2>&1
  if ! grep -qE 'BKT_OK|BKT_ALREADY' "$W/bkt_pre.log"; then
    echo "LSP_FAIL:bucket_not_fixed"
    cat "$W/bkt_pre.log"
    exit 1
  fi
  echo "bucket=ok"
fi

# 1. 装 (已装则跳过, ksud 重复装会重新落 update 标记)
for pair in "zygisksu:$W/zn.zip" "zygisk_lsposed:$W/lsp.zip"; do
  ID=${pair%%:*}
  ZIP=${pair#*:}
  if [ -d "$M/$ID" ]; then
    echo "installed=$ID (skip)"
  else
    [ -f "$ZIP" ] || { echo "LSP_FAIL:missing_zip=$ZIP"; exit 1; }
    echo "installing=$ID"
    "$K" module install "$ZIP" 2>&1 | tail -3
  fi
done

# 2. 启用: 走 post-fs-data 让 ksud 合并 modules_update 并应用 sepolicy
# ★ 坑(36 节): ksud post-fs-data 会拉起常驻守护(zn-daemon 等), 它们继承本进程的
#   stdout 管道 -> adb shell 永远等不到 EOF -> 电脑端脚本卡死(实测卡在 10:47).
#   同 19.22 记的 adb 句柄继承机制. 解: 整段重定向到文件 + 后台跑 + 轮询完成标记.
echo "post-fs-data ..."
rm -f "$W/lsp_pfd.done"
(
  "$K" post-fs-data > "$W/lsp_pfd.log" 2>&1
  echo "pfd_rc=$?" > "$W/lsp_pfd.done"
) >/dev/null 2>&1 </dev/null &
# 等它完成, 最多 300 秒; 守护进程已 detach, 不会拖住 adb
i=0
while [ "$i" -lt 150 ]; do
  [ -f "$W/lsp_pfd.done" ] && break
  sleep 2
  i=$((i+1))
done
if [ -f "$W/lsp_pfd.done" ]; then
  cat "$W/lsp_pfd.done"
else
  echo "pfd_timeout"
fi

# 3. ★ 删 update 标记 (34.2 的直接原因)
for ID in zygisksu zygisk_lsposed; do
  [ -d "$M/$ID" ] && rm -f "$M/$ID/update"
done
echo "update_flags_cleared"

# 4. 装管理器 (已装则跳过)
if pm list packages 2>/dev/null | grep -q org.lsposed.manager; then
  echo "manager=installed (skip)"
elif [ -f "$M/zygisk_lsposed/manager.apk" ]; then
  pm install -r "$M/zygisk_lsposed/manager.apk" 2>&1 | tail -2
else
  echo "manager_apk_missing"
fi

# 5. ★ 确保 lspd 在跑 (36 节实测的关键一步)
#   全新 boot 里 ksud 不会自动拉起 lspd; Zygisk 注入 zygote 时若 lspd 不在,
#   会报 "Failed with Connection refused(111): connect lspbridge-..." 且管理器显示「未安装」。
#   必须先把 lspd 跑起来, 再软重启让 zygote 重新注入, 才会「已激活」。
#   注意: 不能跑 service.sh/daemon (dexoptanalyzer 段错误), 直接跑 ./lspd。
if ! pidof lspd >/dev/null 2>&1; then
  if [ -x "$M/zygisk_lsposed/lspd" ]; then
    echo "starting lspd ..."
    ( cd "$M/zygisk_lsposed" && nohup ./lspd > "$W/lspd_manual.log" 2>&1 & ) >/dev/null 2>&1 </dev/null
    j=0
    while [ "$j" -lt 15 ]; do
      pidof lspd >/dev/null 2>&1 && break
      sleep 1
      j=$((j+1))
    done
  fi
fi

# 6. 汇总
echo "--- state ---"
ls "$M" 2>/dev/null
for ID in zygisksu zygisk_lsposed; do
  if [ -d "$M/$ID" ]; then
    U=no; [ -f "$M/$ID/update" ] && U=yes
    echo "$ID present update=$U"
  else
    echo "$ID MISSING"
  fi
done
if pidof lspd >/dev/null 2>&1; then
  echo "lspd=running"
  echo "LSP_READY"
else
  echo "lspd=not_yet (needs soft reboot)"
  echo "LSP_PARTIAL:need_soft_reboot"
fi
# ★ 必须彻底断开 stdout/stderr, 否则残留守护进程持有的管道会让 adb shell 不返回
exec >/dev/null 2>&1 </dev/null
exit 0