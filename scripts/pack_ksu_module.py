#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把目录打成 KSU/Magisk 能识别的模块 zip。

CI 镜像（ghcr.io/ylarod/ddk-min）是精简的，没有 zip/unzip，
所以用标准库 zipfile 完成，保证在任何只装了 python3 的环境都能跑。

用法:
    python3 pack_ksu_module.py <src_dir> <out_zip> [top_dir_name]

KSU/Magisk 要求 zip **根目录**直接是 module.prop / customize.sh / system/，
不能有外层目录，所以 top_dir_name 默认留空（平铺）。
只有确实需要一层前缀时才传它。
"""
import os
import sys
import zipfile


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2

    src = sys.argv[1]
    out = sys.argv[2]
    top = sys.argv[3] if len(sys.argv) > 3 else ""

    if not os.path.isdir(src):
        print(f"::error::源目录不存在: {src}")
        return 1

    if not os.path.isfile(os.path.join(src, "module.prop")):
        print(f"::error::{src} 下没有 module.prop，KSU 会拒绝安装")
        return 1

    if os.path.exists(out):
        os.remove(out)

    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for dirpath, _dirnames, filenames in os.walk(src):
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, src).replace(os.sep, "/")
                arc = f"{top}/{rel}" if top else rel
                # 保留可执行位（KSU 会执行 .sh）
                zi = zipfile.ZipInfo.from_file(full, arc)
                with open(full, "rb") as f:
                    z.writestr(zi, f.read(), zipfile.ZIP_DEFLATED)
                count += 1

    size = os.path.getsize(out)
    print(f"打包完成: {out}  ({count} 个文件, {size} 字节)")
    print("内容清单:")
    with zipfile.ZipFile(out) as z:
        for info in z.infolist():
            mode = info.external_attr >> 16
            print(f"  {mode:04o}  {info.file_size:>10}  {info.filename}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
