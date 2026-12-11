#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
补齐 SUSFS 6.12 在 show_smaps_rollup() 上的 SUS_MAP 过滤。

问题
----
susfs4ksu 分支 gki-android16-6.12 的补丁
  kernel_patches/50_add_susfs_in_gki-android16-6.12.patch
里 fs/proc/task_mmu.c 的 show_smaps_rollup() hunk 是按 6.6 的形态书写的：

      goto out_unlock;
    }
    if (vma->vm_start < last_vma_end) {          <<< 单分支
        ...
        smap_gather_stats(priv, vma, &mss);      <<< 三参数 (priv, vma, &mss)

而 android16-6.12（6.12.69）的同一函数已经变成 maple-tree 迭代：

    do {
        ...
    } for_each_vma(vmi, vma);

    /* Case 1 and 2 */ if (vma->vm_start >= last_vma_end) { ... }
    /* Case 4      */ if (vma->vm_end   >  last_vma_end) { ... }

    smap_gather_stats(vma, &mss, last_vma_end);  <<< 参数顺序完全不同

于是该 hunk 必然 reject（构建产物里残留 task_mmu.c.rej），
结果 show_smaps_rollup() 完全没有 SUS_MAP 过滤，而 show_map_vma() /
show_smap() / pagemap_read() 三处都过滤了。

后果
----
/proc/<pid>/smaps 逐条看不到被 SUS_MAP 隐藏的映射，但 /proc/<pid>/smaps_rollup
的 Rss/Pss 字节数里仍然包含它。检测器把逐条求和与 rollup 一比，就能反推出
"存在被隐藏的映射"。

做法
----
在 show_smaps_rollup() 内每个 smap_gather_stats() 调用前插入

    if (!hmt_sus_map_vma(vma))

被标记的 VMA 直接跳过累加；last_vma_end 仍照常推进，所以 [rollup] 的地址
区间与重试分支的 case 判定都不受影响。

幂等：文件里已存在 hmt_sus_map_vma 定义时整体跳过。
只在 6.12 上运行（更早 KMI 的 rollup 结构不同，且上游补丁能正常命中）。
"""
import argparse
import os
import re
import sys

HELPER_MARK_BEGIN = "/* --- hmt:susmap-rollup:begin --- */"
HELPER_MARK_END = "/* --- hmt:susmap-rollup:end --- */"
HELPER_NAME = "hmt_sus_map_vma"

HELPER_BODY = (
    HELPER_MARK_BEGIN + "\n"
    "/*\n"
    " * SUSFS 6.12 补丁在 show_smaps_rollup() 上的 hunk 上下文已过时（上游仍按\n"
    " * 6.6 的 `if (vma->vm_start < last_vma_end)` + smap_gather_stats(priv, vma, &mss)\n"
    " * 书写，而 android16-6.12 改成了 maple-tree 迭代 + case 1&2 / case 4 两个分支），\n"
    " * 该 hunk 必然 reject，被 SUS_MAP 标记的映射于是仍会被计入 rollup 汇总。\n"
    " * 这里在 gather 之前排除它，语义与 show_smap() 的 SUS_MAP 过滤对齐。\n"
    " */\n"
    "static bool __maybe_unused " + HELPER_NAME + "(const struct vm_area_struct *vma)\n"
    "{\n"
    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
    "\tif (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
    "\t\treturn true;\n"
    "#endif\n"
    "\treturn false;\n"
    "}\n"
    + HELPER_MARK_END + "\n"
)

FUNC_SIG = "static int show_smaps_rollup(struct seq_file *m, void *v)"
GATHER_RE = re.compile(r"^([ \t]*)smap_gather_stats\s*\(")


def find_func_body(src, sig):
    """返回 (body_start, body_end)，body_end 指向收尾 '}' 的下标。"""
    i = src.find(sig)
    if i < 0:
        return None
    brace = src.find("{", i)
    if brace < 0:
        return None
    depth = 0
    for j in range(brace, len(src)):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return brace, j
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("srcdir", help="内核源码根目录（含 fs/proc/task_mmu.c）")
    ap.add_argument("--kernel", default="6.12")
    args = ap.parse_args()

    if args.kernel != "6.12":
        print(f"跳过：仅 6.12 需要该修补（当前 --kernel {args.kernel}）")
        return 0

    path = os.path.join(args.srcdir, "fs", "proc", "task_mmu.c")
    if not os.path.isfile(path):
        print(f"::error::找不到 {path}")
        return 1

    # newline="" 保持原文件换行符不变，避免整文件被重写
    with open(path, encoding="utf-8", newline="") as f:
        src = f.read()

    if HELPER_NAME in src:
        print(f"已修补过（发现 {HELPER_NAME}），跳过")
        return 0

    body = find_func_body(src, FUNC_SIG)
    if not body:
        print(f"::error::未能在 {path} 中定位 show_smaps_rollup() 函数体")
        return 1
    bstart, bend = body

    chunk = src[bstart:bend]
    lines = chunk.split("\n")
    out = []
    patched = 0
    for line in lines:
        m = GATHER_RE.match(line)
        if m:
            indent = m.group(1)
            # 被保护的语句必须多缩进一级，否则内核的 -Wmisleading-indentation
            # 会把「if 与受控语句同缩进」判为误导性缩进（配合 -Werror 直接失败）。
            out.append(f"{indent}if (!{HELPER_NAME}(vma))")
            out.append(f"{indent}\t{line[len(indent):]}")
            patched += 1
        else:
            out.append(line)

    if patched == 0:
        print("::error::show_smaps_rollup() 内没有找到 smap_gather_stats() 调用，结构可能已变更")
        return 1

    src = src[:bstart] + "\n".join(out) + src[bend:]

    sig_at = src.find(FUNC_SIG)
    if sig_at < 0:
        print("::error::辅助函数插入点丢失")
        return 1
    src = src[:sig_at] + HELPER_BODY + "\n" + src[sig_at:]

    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(src)
    print(f"已在 show_smaps_rollup() 中为 {patched} 处 smap_gather_stats() 加上 SUS_MAP 过滤")
    print(f"已插入 {HELPER_NAME}() 辅助函数")
    return 0


if __name__ == "__main__":
    sys.exit(main())
