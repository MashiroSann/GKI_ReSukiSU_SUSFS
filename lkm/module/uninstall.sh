#!/system/bin/sh
# 卸载时移除模块
[ -d /sys/module/hmt ] || exit 0
rmmod hmt 2>/dev/null
exit 0
