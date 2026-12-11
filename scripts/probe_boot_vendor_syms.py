#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从原厂 boot.img 提取 kernel 段，核对 vendor 模块依赖的符号是否内建。

判据：EXPORT_SYMBOL 的符号名以明文存于 Image 的 __ksymtab_strings 段。
      内建(=y) -> Image 中可搜到；模块(=m) -> Image 中搜不到。

用法: python extract_boot.py <boot.img> <outdir>
"""
import io
import os
import struct
import sys
import gzip


def parse_header(buf):
    if buf[:8] != b"ANDROID!":
        raise SystemExit("不是 Android boot image（magic 不匹配）")
    h = {}
    h["kernel_size"], h["kernel_addr"] = struct.unpack_from("<II", buf, 0x08)
    h["ramdisk_size"], h["ramdisk_addr"] = struct.unpack_from("<II", buf, 0x10)
    h["second_size"], h["second_addr"] = struct.unpack_from("<II", buf, 0x18)
    h["tags_addr"], h["page_size"] = struct.unpack_from("<II", buf, 0x20)
    h["header_version"], h["os_version"] = struct.unpack_from("<II", buf, 0x28)

    # v0/v1/v2: page_size 在 0x24，header 占 1 页
    # v3/v4  : 0x14 是 header_size，kernel 紧随 4096 对齐
    if h["header_version"] >= 3:
        h["header_size"] = struct.unpack_from("<I", buf, 0x14)[0]
        h["page_size"] = 4096
        h["kernel_offset"] = 4096
        h["cmdline"] = buf[0x2C:0x2C + 1536].split(b"\x00")[0].decode("utf-8", "replace")
    else:
        h["header_size"] = h["page_size"]
        h["kernel_offset"] = h["page_size"]
        cmd = buf[0x40:0x40 + 512].split(b"\x00")[0].decode("utf-8", "replace")
        extra = buf[0x248:0x248 + 1024].split(b"\x00")[0].decode("utf-8", "replace")
        h["cmdline"] = (cmd + " " + extra).strip()
    return h


def decompress(data):
    """识别并解压 kernel 载荷，返回 (payload, 类型)。"""
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data), "gzip"
    if data[:4] == b"\x02\x21\x4c\x18" or data[:4] == b"\x04\x22\x4d\x18":
        return data, "lz4"  # 需外部工具，原样返回
    if data[:6] == b"\xfd7zXZ\x00":
        return data, "xz"
    if data[:4] == b"\x89LZO":
        return data, "lzo"
    return data, "raw"


def find_all(hay, needle):
    out, i = [], hay.find(needle)
    while i != -1:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    src, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)

    buf = open(src, "rb").read()
    h = parse_header(buf)

    print("=== boot header ===")
    for k in ("header_version", "header_size", "page_size", "kernel_offset",
              "kernel_size", "ramdisk_size", "os_version", "kernel_addr"):
        print(f"  {k:16s} = {h[k]}")
    print(f"  cmdline          = {h['cmdline'][:160]}")

    off, size = h["kernel_offset"], h["kernel_size"]
    payload = buf[off:off + size]
    if len(payload) != size:
        print(f"  [warn] kernel 段长度不足: {len(payload)} != {size}")

    # 去掉尾部 0 padding（v4 的 kernel_size 已是精确值，这里只兜底）
    img, ctype = decompress(payload)
    print(f"\n=== kernel 载荷 ===\n  type = {ctype}, 提取长度 = {len(img)}")

    img_path = os.path.join(outdir, "stock_kernel.img")
    with open(img_path, "wb") as f:
        f.write(payload)
    print(f"  已写出包头载荷 -> {img_path}")

    if ctype not in ("raw", "gzip"):
        print(f"  [note] {ctype} 压缩载荷未解压，符号搜索将不可靠；需外部工具解压后重跑")
        return

    dec_path = os.path.join(outdir, "stock_kernel.dec.img")
    with open(dec_path, "wb") as f:
        f.write(img)
    print(f"  已写出解压镜像 -> {dec_path}")

    # EXPORT_SYMBOL 符号名明文位于 __ksymtab_strings
    probes = [
        "rfkill_register", "rfkill_unregister", "rfkill_alloc", "rfkill_free",
        "rfkill_resume_polling", "rfkill_pause_polling",
        "arc4_setkey", "arc4_crypt", "arc4_skcipher",
        "cfg80211_dev_rename", "ieee80211_alloc_hw_nm",
        "Linux version",
        "susfs", "KernelSU",
    ]
    print("\n=== 符号明文检索（__ksymtab_strings）===")
    rows = []
    for s in probes:
        n = len(find_all(img, s.encode()))
        rows.append((s, n))
        flag = "FOUND" if n else "MISS "
        print(f"  [{flag}] {s:24s} x{n}")
    # Linux version 若命中，打印版本串
    i = img.find(b"Linux version")
    if i != -1:
        ver = img[i:i + 160].split(b"\x00")[0].decode("utf-8", "replace")
        print(f"\n  version string: {ver}")

    print("\n=== 判定 ===")
    rf = any(n for s, n in rows if s.startswith("rfkill_"))
    arc = any(n for s, n in rows if s.startswith("arc4_"))
    print(f"  stock rfkill 内建: {'YES' if rf else 'NO'}")
    print(f"  stock arc4  内建: {'YES' if arc else 'NO'}")


if __name__ == "__main__":
    main()
