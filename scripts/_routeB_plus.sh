#!/system/bin/sh
# Route B+  --  replaces /data/local/tmp/ksu_fne/magiskpolicy
#
# ksu_run.sh is compiled into the signed exploit binary, so it cannot be edited.
# It calls "$D/magiskpolicy --apply $D/ksu_rules --live" at line 24. Route B+
# takes over that exact filename and does the pre-insmod work instead.
#
# MUST NOT do: the real magiskpolicy --apply with ksu_rules --live.
# That inserts into sel_netport_hash bucket 255, which -7 already corrupted,
# giving __list_add_valid -> panic.
#
# We run as uid=0 ctx=u:r:kernel:s0 for a few hundred ms. Use that window for:
#   0. save /sys/fs/pstore      the previous panic backtrace, root-only
#   1. wipe /data/adb/modules   a leftover module panics on activation
#   2. purge dangling symlinks  they point into the wiped modules dir
#   3. pre-install /data/adb/ksud  after insmod the worker loses exec()
#   4. drop pristine_policy     a snapshot from another boot is invalid
#
# It CANNOT inject the module sepolicy here: magiskpolicy needs the
# policy to be live and stable, so mod_inject.sh runs from outside
# once root is up.

LOG=/data/local/tmp/routeB.log
D=/data/local/tmp/ksu_fne
PS=/data/local/tmp/pstore_saved

echo "=== routeB+ start $(date) ===" >> $LOG 2>&1
echo "uid=$(id -u) ctx=$(cat /proc/self/attr/current 2>/dev/null) args=$*" >> $LOG 2>&1

echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null
echo 0 > /proc/sys/kernel/panic_on_warn 2>/dev/null

# ---- 0. rescue the previous panic backtrace while we still have root ----
rm -rf $PS; mkdir -p $PS
if [ -d /sys/fs/pstore ]; then
  for f in /sys/fs/pstore/*; do
    [ -f "$f" ] || continue
    cp -f "$f" "$PS"/ 2>/dev/null
  done
fi
echo "--- pstore saved ---" >> $LOG 2>&1
ls -l $PS >> $LOG 2>&1
sync

# ---- 1. modules ----
echo "--- modules before ---" >> $LOG 2>&1
ls -la /data/adb/modules >> $LOG 2>&1
rm -rf /data/adb/modules /data/adb/modules_update
mkdir -p /data/adb/modules
echo "--- modules after ---" >> $LOG 2>&1
ls -la /data/adb/modules >> $LOG 2>&1

# ---- 2. dangling bin symlinks ----
echo "--- ksu bin ---" >> $LOG 2>&1
mkdir -p /data/adb/ksu/bin
rm -f /data/adb/ksu/bin/lspctl /data/adb/ksu/bin/znctl

# ---- 3. pre-install ksud ----
cp -f $D/ksud /data/adb/ksud >> $LOG 2>&1
chmod 755 /data/adb/ksud >> $LOG 2>&1
ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud >> $LOG 2>&1
ln -sf /data/adb/ksud /data/adb/ksu/bin/su >> $LOG 2>&1
ls -l /data/adb/ksud /data/adb/ksu/bin/ >> $LOG 2>&1

# ---- 4. stale policy snapshot ----
echo "pristine_before=$(wc -c < $D/pristine_policy 2>/dev/null)" >> $LOG 2>&1
rm -f $D/pristine_policy

echo "su_compat pre-try:" >> $LOG 2>&1
/data/adb/ksud feature set su_compat 1 >> $LOG 2>&1
echo "su_compat rc=$?" >> $LOG 2>&1

echo "--- NOT running real magiskpolicy (route B+) ---" >> $LOG 2>&1
echo "=== routeB+ end ===" >> $LOG 2>&1
sync
exit 0
