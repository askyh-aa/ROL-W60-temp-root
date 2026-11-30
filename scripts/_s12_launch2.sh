#!/system/bin/sh
am force-stop me.weishu.kernelsu 2>/dev/null
pkill -f me.weishu.kernelsu 2>/dev/null
sleep 2
rm -f /data/local/tmp/work2/ksu_result.log /data/local/tmp/work2/worker_started /data/local/tmp/work2/fake.log
setsid /data/local/tmp/work2/rol_timer_sig fake < /dev/null > /data/local/tmp/work2/fake.log 2>&1 &
echo "launched pid=$!"
