#!/system/bin/sh
# 软重启后密集采样: 抓「10 秒后重启」的现场
# 用法: nohup sh soft_watch.sh &   然后再触发软重启
W=/data/local/tmp/work2
L=$W/soft_watch.log
echo "=== watch start $(date) ===" > $L
cat /proc/uptime >> $L
cat /proc/sys/kernel/random/boot_id >> $L
i=0
while [ "$i" -lt 240 ]; do
  U=$(cat /proc/uptime | cut -d' ' -f1)
  B=$(cat /proc/sys/kernel/random/boot_id)
  Z=$(pidof zygote64 2>/dev/null)
  Z32=$(pidof zygote 2>/dev/null)
  N=$(grep -c . /proc/modules 2>/dev/null)
  K=$(grep -c kernelsu /proc/modules 2>/dev/null)
  P=$(ps -A -o NAME 2>/dev/null | grep -cE 'zn-daemon|lspd|zn-zygisk')
  echo "t=$i up=$U boot=${B%%-*} zyg64=$Z zyg32=$Z32 mods=$N ksu=$K modproc=$P" >> $L
  i=$((i+1))
  sleep 1
done
echo "=== watch end $(date) ===" >> $L
sync