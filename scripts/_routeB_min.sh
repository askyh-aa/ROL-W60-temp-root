#!/system/bin/sh
# routeB_min.sh -- 极简版专用, 替代 routeB_plus.sh 当 magiskpolicy 包装器
#
# 与 routeB_plus.sh 的唯一实质差别: 不删 /data/adb/modules。
#   routeB_plus 当初删模块是因为「桶 255 坏着, 残留模块激活会 panic」(25/28 节)。
#   现在极简版拿到 root 后立刻修桶, 桶好了模块就不会 panic, 不需要删。
#   实测(36 节): 用户 11:32 那次跑, 两个模块被删掉后又得重装 —— 精简版要避免这个。
#
# 保留的必须动作(都不能省):
#   0. 存 pstore        上一次 panic 的 backtrace, 只有此刻有 root 能读
#   1. 清悬空软链       指向 modules 的 lspctl/znctl, 模块若在就保留
#   2. 预装 ksud        insmod 之后 worker 失去 exec(), 必须提前装
#   3. 删 pristine_policy  跨 boot 的策略快照无效
#   4. su_compat=1      让 su -c 行为正常
#
# 绝不能做: 真的 magiskpolicy --apply ksu_rules --live
#   那会往已被 -7 打断的桶 255 插节点 -> __list_add_valid -> panic。

LOG=/data/local/tmp/routeB.log
D=/data/local/tmp/ksu_fne
PS=/data/local/tmp/pstore_saved

echo "=== routeB_min start $(date) ===" >> $LOG 2>&1
echo "uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null)" >> $LOG 2>&1

echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null
echo 0 > /proc/sys/kernel/panic_on_warn 2>/dev/null

# ---- 0. 抢救上一次 panic 现场 ----
rm -rf $PS; mkdir -p $PS
if [ -d /sys/fs/pstore ]; then
  for f in /sys/fs/pstore/*; do
    [ -f "$f" ] || continue
    cp -f "$f" "$PS"/ 2>/dev/null
  done
fi
sync

# ---- 1. 模块: 保留! 只记录现状 ----
echo "--- modules kept ---" >> $LOG 2>&1
ls /data/adb/modules >> $LOG 2>&1

# ---- 2. 悬空软链: 只在模块真的不在时才删 ----
mkdir -p /data/adb/ksu/bin
[ -d /data/adb/modules/zygisk_lsposed ] || rm -f /data/adb/ksu/bin/lspctl
[ -d /data/adb/modules/zygisksu ]       || rm -f /data/adb/ksu/bin/znctl

# ---- 3. 预装 ksud (必须) ----
cp -f $D/ksud /data/adb/ksud >> $LOG 2>&1
chmod 755 /data/adb/ksud >> $LOG 2>&1
ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud >> $LOG 2>&1
ln -sf /data/adb/ksud /data/adb/ksu/bin/su >> $LOG 2>&1

# ---- 4. 跨 boot 策略快照作废 ----
rm -f $D/pristine_policy

/data/adb/ksud feature set su_compat 1 >> $LOG 2>&1
echo "su_compat rc=$?" >> $LOG 2>&1

echo "--- NOT running real magiskpolicy (route B min) ---" >> $LOG 2>&1
echo "=== routeB_min end ===" >> $LOG 2>&1
sync
exit 0