#!/system/bin/sh
# hide_memory_traces LKM
#
# 【当前状态：默认不加载】
#
# 模块代码在 arm64 上还没有可用的实现方式。改 .rodata 来替换
# seq_operations->show 的三条路全部走不通（set_memory_rw 拒绝、vmap 拿到无效
# page、__pa_symbol 别名页在 STRICT_KERNEL_RWX 下只读），其中第三条会让设备
# 开不了机。正确路径是改 .text 函数入口 + trampoline，仍在实现中。
#
# 因此本脚本默认什么都不做。等 hmt.ko 换成能用 inline hook 的实现之后再启用。
#
# 如需强制测试（不建议），先创建下面这个开关文件并重启：
#   touch /data/adb/modules/susfs_guard_lkm/enable_hmt

MODDIR=${0%/*}
KO="$MODDIR/lib/hmt.ko"
LOADER="$MODDIR/bin/susfs_insmod"

[ -f "$KO" ] || exit 0
[ -f "$MODDIR/enable_hmt" ] || exit 0

# /sys/module/hmt 只在 module_init 成功后出现
[ -d /sys/module/hmt ] && exit 0

if [ ! -x "$LOADER" ]; then
    exit 0
fi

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
