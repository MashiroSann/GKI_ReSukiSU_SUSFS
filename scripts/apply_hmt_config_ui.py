#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
给打包好的 KSU 模块补上 WebUI 与 HMT 开关持久化（幂等可重复执行）。

  1. 复制 webroot/index.html
  2. 在模块根写入默认 hmt_enabled=1（已存在则保留）
  3. 给 load.sh 打补丁：加载前从 $MODDIR/hmt_enabled 读 0/1，
     作为 hmt_enabled= 参数传给 susfs_insmod

用法:
    python3 apply_hmt_config_ui.py <module_out_dir> <webui_index_html>
"""
import os
import sys

HMT_BLOCK = """# HMT 开关: 持久化在模块目录（WebUI 读写），内容 0/1，缺省 1
HMT_ON=$(cat "$MODDIR/hmt_enabled" 2>/dev/null | tr -d ' \\t\\r\\n')
case "$HMT_ON" in
  0|1) ;;
  *) HMT_ON=1 ;;
esac
echo "hmt_enabled=$HMT_ON"
"""

INSMOD_OLD = '  "$TIMEOUT_BIN" "$LOAD_TIMEOUT" "$MODDIR/bin/susfs_insmod" -p "$KO" expose_proc=1\n'
INSMOD_NEW = '  "$TIMEOUT_BIN" "$LOAD_TIMEOUT" "$MODDIR/bin/susfs_insmod" -p "$KO" expose_proc=1 hmt_enabled="$HMT_ON"\n'

ANCHOR = 'if [ -n "$TIMEOUT_BIN" ]; then\n'


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    out_dir = sys.argv[1]
    html_src = sys.argv[2]

    # 1) webroot/index.html
    webroot = os.path.join(out_dir, "webroot")
    os.makedirs(webroot, exist_ok=True)
    html_dst = os.path.join(webroot, "index.html")
    with open(html_src, "rb") as f:
        data = f.read()
    with open(html_dst, "wb") as f:
        f.write(data)
    print("  [ok] webroot/index.html (%d bytes)" % len(data))

    # 2) 默认 hmt_enabled 文件
    cfg = os.path.join(out_dir, "hmt_enabled")
    if not os.path.exists(cfg):
        with open(cfg, "w", encoding="utf-8", newline="\n") as f:
            f.write("1\n")
        print("  [ok] hmt_enabled (default 1)")
    else:
        print("  [skip] hmt_enabled exists")

    # 3) load.sh 补丁
    load = os.path.join(out_dir, "load.sh")
    if not os.path.isfile(load):
        print("  [FAIL] load.sh not found")
        return 1
    with open(load, "r", encoding="utf-8", newline="") as f:
        s = f.read()

    if "hmt_enabled=$HMT_ON" not in s:
        if ANCHOR in s:
            s = s.replace(ANCHOR, HMT_BLOCK + ANCHOR, 1)
            print("  [ok] load.sh: HMT_ON 读取块已插入")
        else:
            print("  [FAIL] load.sh: 找不到 TIMEOUT_BIN 锚点")
            return 1
    else:
        print("  [skip] load.sh: HMT_ON 块已存在")

    if INSMOD_OLD in s:
        s = s.replace(INSMOD_OLD, INSMOD_NEW, 1)
        print("  [ok] load.sh: insmod 参数追加 hmt_enabled=$HMT_ON")
    elif 'hmt_enabled="$HMT_ON"' in s:
        print("  [skip] load.sh: insmod 参数已带 hmt_enabled")
    else:
        print("  [FAIL] load.sh: 找不到 susfs_insmod 调用行")
        return 1

    with open(load, "w", encoding="utf-8", newline="") as f:
        f.write(s)

    # 4) customize.sh: 升级模块时保留用户设置的 hmt_enabled
    cust = os.path.join(out_dir, "customize.sh")
    if os.path.isfile(cust):
        with open(cust, "r", encoding="utf-8", newline="") as f:
            c = f.read()
        if "hmt: preserve hmt_enabled" not in c:
            c += ('\n# hmt: preserve hmt_enabled across module updates\n'
                  'if [ -f "$INSTALLED/hmt_enabled" ]; then '
                  'cp -f "$INSTALLED/hmt_enabled" "$MODPATH/hmt_enabled"; fi\n')
            with open(cust, "w", encoding="utf-8", newline="") as f:
                f.write(c)
            print("  [ok] customize.sh: hmt_enabled 跨升级保留")
        else:
            print("  [skip] customize.sh: 已处理")

    # 自检
    ok = ('hmt_enabled="$HMT_ON"' in s) and ("HMT_ON=$(cat" in s) and \
         os.path.isfile(html_dst) and os.path.isfile(cfg)
    print("  [%s] verify webui + hmt_enabled + load.sh" % ("ok" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
