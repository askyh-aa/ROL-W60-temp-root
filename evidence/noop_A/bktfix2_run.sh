#!/system/bin/sh
# 30.7-A 空模块实验: 加载 bktfix2.ko (init 只 return 0)
# 用法: sh noop_run.sh <head_hex>
W=/data/local/tmp/work2
L=$W/bktfix2_run.log
HEAD="$1"

echo "=== start $(date) ===" > $L
echo "uptime: $(cat /proc/uptime)" >> $L
echo "enforce: $(getenforce)" >> $L
echo "self_pid: $$" >> $L
echo "--- pre modules ---" >> $L
grep -E "noop|bktfix|kernelsu|mkp" /proc/modules >> $L 2>&1
echo "--- pre selinux enforce ---" >> $L
getenforce >> $L 2>&1
echo "--- insmod bktfix2.ko (head=$HEAD) ---" >> $L
sync
$W/kwfix insmod $W/bktfix2.ko "$HEAD" >> $L 2>&1
echo "insmod_rc=$?" >> $L
echo "--- post modules ---" >> $L
grep -E "noop|bktfix|kernelsu|mkp" /proc/modules >> $L 2>&1
echo "--- post uptime ---" >> $L
cat /proc/uptime >> $L
echo "=== done $(date) ===" >> $L
sync