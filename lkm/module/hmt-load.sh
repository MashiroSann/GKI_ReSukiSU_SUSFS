#!/system/bin/sh
# hide_memory_traces LKM —— 在 SUSFS 之后加载。
#
# 顺序说明：
#   SUSFS 用 inline hook 改 show_map/show_smap 的函数入口，
#   HMT 替换的是 proc_pid_*_operations.open 并自带 seq_operations；
#   HMT 的 orig_show_map 取的是「当前入口地址」，SUSFS 的 inline hook
#   写在同一地址上，因此两个顺序都能链式生效。这里仍固定 SUSFS 先加载，
#   保证 orig_show_map 拿到的是已挂钩入口，行为稳定可预测。

MODDIR=${0%/*}
KO="$MODDIR/hmt.ko"

[ -f "$KO" ] || exit 0

# 已加载则跳过（/sys/module/hmt 在 module_init 成功后出现）
[ -d /sys/module/hmt ] && exit 0

try_insmod() {
    if command -v ksud >/dev/null 2>&1; then
        ksud insmod "$KO" >/dev/null 2>&1 && return 0
    fi
    insmod "$KO" >/dev/null 2>&1 && return 0
    for k in /data/adb/ksu/bin/ksud /data/adb/ksud /data/adb/ap/bin/ksud; do
        [ -x "$k" ] && "$k" insmod "$KO" >/dev/null 2>&1 && return 0
    done
    return 1
}

if ! try_insmod; then
    echo "hmt: insmod failed" > /dev/kmsg 2>/dev/null
fi

exit 0
