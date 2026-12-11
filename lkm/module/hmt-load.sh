#!/system/bin/sh
# hide_memory_traces LKM —— 在 SUSFS 之后加载。
#
# 两个要点：
#
# 1) 加载顺序。SUSFS 用 inline hook 改 show_map/show_smap 的函数入口，HMT 改的是
#    seq_operations->show 数据指针；HMT 的 orig_show_map 取「当前入口地址」，
#    留同一个地址上，两个顺序都能链式生效。这里固定 SUSFS 先、HMT 后。
#
# 2) 必须用 bin/susfs_insmod，不能用内核 insmod / ksud insmod。
#    DDK 镜像编出来的模块 vermagic 是 "6.12.76-4k"，而设备原厂内核是
#    "6.12.69-android16-6-g0d80ee00f747-ab15461283-4k"，精确匹配不通过；
#    目标内核 CONFIG_MODULE_FORCE_LOAD=n，insmod -f 也走不通。
#    susfs_insmod 会在 init_module 失败后从内核日志取内核要求的 vermagic 字符串，
#    原地改写 .ko 的 .modinfo 再重试——这是上行模块能在各版本 GKI 上通用的原因。

MODDIR=${0%/*}
KO="$MODDIR/lib/hmt.ko"
LOADER="$MODDIR/bin/susfs_insmod"

[ -f "$KO" ] || exit 0

# /sys/module/hmt 只在 module_init 成功后出现
[ -d /sys/module/hmt ] && exit 0

if [ ! -x "$LOADER" ]; then
    echo "hmt: loader missing, fallback to insmod" > /dev/kmsg 2>/dev/null
    if command -v ksud >/dev/null 2>&1; then
        ksud insmod "$KO" >/dev/null 2>&1 && exit 0
    fi
    insmod "$KO" >/dev/null 2>&1
    exit 0
fi

# init_module(2) 会在内核里跑完 module_init 才返回，给个上限避免卡住开机
TIMEOUT_BIN=""
for t in /system/bin/timeout /data/adb/ksu/bin/busybox; do
    [ -x "$t" ] && { TIMEOUT_BIN="$t"; break; }
done

if [ -n "$TIMEOUT_BIN" ]; then
    case "$TIMEOUT_BIN" in
        *busybox) "$TIMEOUT_BIN" timeout 60 "$LOADER" "$KO" ;;
        *)        "$TIMEOUT_BIN" 60 "$LOADER" "$KO" ;;
    esac
else
    "$LOADER" "$KO"
fi

exit 0
