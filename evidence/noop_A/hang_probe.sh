#!/system/bin/sh
# 卡死取证: 一旦 kwfix 进程还在, 就把它的内核栈 / 状态 / 全系统 R-D 态任务写下来
# 用法: sh hang_probe.sh <out_log>
W=/data/local/tmp/work2
O="${1:-$W/hang_probe.log}"
P=$(pidof kwfix)
{
  echo "=== probe $(date) uptime=$(cat /proc/uptime) ==="
  echo "kwfix_pid=$P"
  if [ -n "$P" ]; then
    for p in $P; do
      echo "--- /proc/$p/stat ---"; cat /proc/$p/stat 2>&1
      echo "--- /proc/$p/wchan ---"; cat /proc/$p/wchan 2>&1; echo
      echo "--- /proc/$p/stack ---"; cat /proc/$p/stack 2>&1
      echo "--- /proc/$p/status ---"; grep -E "State|Threads|voluntary" /proc/$p/status 2>&1
    done
  fi
  echo "--- modules(noop/bktfix) ---"
  grep -E "noop|bktfix" /proc/modules 2>&1
  echo "--- R/D tasks ---"
  ps -A -o PID,S,NAME 2>/dev/null | awk '$2=="R"||$2=="D"'
  echo "--- noop_run.log tail ---"
  tail -20 $W/noop_run.log 2>&1
} >> $O 2>&1
sync