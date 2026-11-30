#!/system/bin/sh
# bktfix_go.sh -- 修 sel_netport_hash 桶 255 (33/34 节配方固化)
# 用法: su -c 'sh /data/local/tmp/work2/bktfix_go.sh'
# 输出最后一行必为 BKT_OK / BKT_ALREADY / BKT_FAIL:<原因>
#
# 为什么不用 $((0xADDR + 6128)):
#   toybox sh 的算术是 64 位有符号, 内核地址 0xffffff.. 会被当负数,
#   printf %x 再符号扩展成 0xffffffffe9... (实测踩过). 所以按 16 进制字符串分段加.
W=/data/local/tmp/work2
KO=$W/bktfix2.ko

[ -x "$W/kwfix" ] || { echo "BKT_FAIL:no_kwfix"; exit 1; }
[ -f "$KO" ]      || { echo "BKT_FAIL:no_ko";    exit 1; }

H=$(grep -E ' sel_netport_hash$' /proc/kallsyms | cut -d' ' -f1)
[ -n "$H" ] || { echo "BKT_FAIL:no_symbol"; exit 1; }
case "$H" in ffffff*) ;; *) echo "BKT_FAIL:bad_symbol=$H"; exit 1 ;; esac

# bucket255.list = hash + 255*24 + 8 = hash + 6128 = hash + 0x17f0
# 交叉校验: 也等于 selinux_state - 0x10 (两符号差恒为 0x1800)
# 低 5 位十六进制单独相加, 进位并入高位, 全程不碰 64 位算术
HI=${H%?????}
LO=${H#$HI}
SUM=$((0x$LO + 0x17f0))
CARRY=$((SUM / 0x100000))
REM=$((SUM % 0x100000))
if [ "$CARRY" -ne 0 ]; then
  HN=$((0x$HI + CARRY))
  HI=$(printf '%x' "$HN")
fi
LIST=$(printf '%s%05x' "$HI" "$REM")
PREV_ADDR=$(printf '%s%05x' "$HI" $((REM + 8)))

echo "hash=0x$H"
echo "list=0x$LIST"

# 自检: 用 selinux_state 独立算一遍, 两条路必须一致 (防止偏移常量写错)
ST=$(grep -E ' selinux_state$' /proc/kallsyms | cut -d' ' -f1)
if [ -n "$ST" ]; then
  SHI=${ST%?????}
  SLO=${ST#$SHI}
  SREM=$((0x$SLO - 0x10))
  WANT=$(printf '%s%05x' "$SHI" "$SREM")
  if [ "$WANT" != "$LIST" ]; then
    echo "BKT_FAIL:addr_crosscheck want=0x$WANT got=0x$LIST"
    exit 1
  fi
  echo "crosscheck=ok"
fi

# 读当前 next / prev
OUT=$("$W/kwfix" read "0x$LIST" "0x$PREV_ADDR" 2>&1)
NEXT=$(echo "$OUT" | grep -i "^0x$LIST:" | cut -d' ' -f2)
PREV=$(echo "$OUT" | grep -i "^0x$PREV_ADDR:" | cut -d' ' -f2)
echo "next=$NEXT prev=$PREV"
[ -n "$NEXT" ] || { echo "BKT_FAIL:read_failed"; echo "$OUT"; exit 1; }

# 健康判据: prev 必须是合法内核指针(ffffff.. 开头)。
# 坏掉的形态是 -7 把高 7 字节清零 -> prev=00000000000000a8 这类小值。
# 注意: 桶内有真实条目时 next != prev 是正常的(首尾不同节点), 不能拿相等当判据。
case "$PREV" in
  ffffff*)
    echo "BKT_ALREADY"
    exit 0
    ;;
esac

# 加载修桶模块 (permanent, 每次 boot 一次)
if grep -q '^bktfix ' /proc/modules; then
  echo "BKT_FAIL:already_loaded_but_broken"
  exit 1
fi
"$W/kwfix" insmod "$KO" "0x$LIST" 2>&1
sleep 1

OUT2=$("$W/kwfix" read "0x$LIST" "0x$PREV_ADDR" 2>&1)
N2=$(echo "$OUT2" | grep -i "^0x$LIST:" | cut -d' ' -f2)
P2=$(echo "$OUT2" | grep -i "^0x$PREV_ADDR:" | cut -d' ' -f2)
echo "after next=$N2 prev=$P2"
case "$P2" in
  ffffff*) echo "BKT_OK"; exit 0 ;;
esac
echo "BKT_FAIL:verify_mismatch"
exit 1