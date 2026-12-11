#!/system/bin/sh
# hide_memory_traces LKM：开机早段加载
MODDIR=${0%/*}
KO="$MODDIR/hmt.ko"

[ -f "$KO" ] || exit 0

# 已加载则跳过
if [ -d /sys/module/hmt ]; then
    exit 0
fi

if command -v ksud >/dev/null 2>&1; then
    ksud insmod "$KO" 2>/dev/null && exit 0
fi

insmod "$KO" 2>/dev/null && exit 0

# 退到 KSU 模块内部路径再试一次
for k in /data/adb/ksu/bin/ksud /data/adb/ksud /data/adb/ap/bin/ksud; do
    [ -x "$k" ] && "$k" insmod "$KO" 2>/dev/null && exit 0
done

echo "hmt: insmod failed" > /dev/kmsg 2>/dev/null
exit 0
