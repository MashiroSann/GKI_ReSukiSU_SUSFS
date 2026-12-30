#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 hide_memory_traces 的逻辑植入 susfs4ksu-for-lkm 源码树。

做法：复用 SUSFS 已有的 TABLE 后端（中心层用 ksu_patch_text 替换
proc_pid_maps_op->show / proc_pid_smaps_op->show），只在那两个 wrapper
里插一层判定，不自己碰 .rodata。

幂等：每处插入都带 HMT:BEGIN/END 标记，重复执行会跳过已注入的部分。

用法:
    python3 apply_hmt_to_susfs.py <susfs_repo_root> <hmt_glue_src_dir>
"""
import os
import re
import sys

MARK = "HMT"

# --- 1. Makefile：追加编译单元 -------------------------------------------
# 注意：必须插在 susfs_guard_lkm-objs := ... 那个多行赋值之后。
# 若插在 obj-m 之后、:= 之前，会被后面的 := 整体覆盖，hmt_glue.o 根本不参与编译
# （第一次构建就踩了这个坑：ko 里 hmt_* 全是 U）。
MK_ANCHOR = "HooKern/hk_inline.o"
MK_ADD = """
# hide_memory_traces glue (HMT) —— 必须在上面所有 objs 赋值之后
susfs_guard_lkm-objs += hmt_glue.o"""

# --- 2. sus_map.c：include -----------------------------------------------
INC_ANCHOR = '#include "susfs_fp_hook.h"'
INC_ADD = '\n#include "hmt_glue.h"\t/* hide_memory_traces glue */'

# --- 3. maps wrapper -----------------------------------------------------
MAPS_ANCHOR = """static int __nocfi sus_map_show_map_wrap(struct seq_file *m, void *v)
{
	if (!m || !sus_map_orig_show)
		return -EINVAL;
"""
MAPS_ADD = """	/* === HMT:BEGIN (maps) ===
	 * 匿名可执行段伪装成 ART jit-cache。放在 sus_map_hide_vma() 之前，
	 * 因为那条路径受 sus_map_gate_ok()（仅 umounted app）限制，而内存视图
	 * 伪装对任何进程都要生效。两者判定面互斥：SUS_MAP 要有 vm_file，
	 * hmt_fake_memfd 要求没有。 */
	if (hmt_fake_memfd((struct vm_area_struct *)v)) {
		hmt_show_fake_memfd(m, (struct vm_area_struct *)v);
		return 0;
	}
	/* === HMT:END (maps) === */
"""

# --- 4. smaps wrapper ----------------------------------------------------
SMAPS_ANCHOR = """static int __nocfi sus_map_show_smap_wrap(struct seq_file *m, void *v)
{
	if (!m || !sus_map_orig_smap)
		return -EINVAL;
"""
SMAPS_ADD = """	/* === HMT:BEGIN (smaps) ===
	 * 不能透传给原 show_smap：那条路会按真实 vm_flags 打出 rwxp header 和
	 * ex/me 的 VmFlags。这里自己 gather + 记账 + 完整打印。 */
	if (hmt_fake_memfd((struct vm_area_struct *)v) && hmt_smap_fake)
		return hmt_show_smap_full(m, (struct vm_area_struct *)v);
	/* === HMT:END (smaps) === */
"""

# --- 5. 初始化调用 -------------------------------------------------------
# sus_map.c 里这段是 4 空格缩进（不是 tab），带分号的形式只出现在调用处
INIT_ANCHOR = "    sus_map_arm_show_wrappers();"
INIT_ADD = """    /* === HMT:BEGIN (init) === */
    hmt_glue_init();
    /* === HMT:END (init) === */
    sus_map_arm_show_wrappers();"""

# --- 6. exit 调用 --------------------------------------------------------
# 卸载时先注销 write syscall hook，再由已有的 susfs_fp_drain() 等在途调用退出
EXIT_ANCHOR = """    /* A caller can still be inside a wrapper after its entry is restored: wait
     * for it before the module text may go away. */
    susfs_fp_drain();"""
EXIT_ADD = """    /* === HMT:BEGIN (exit) === */
    hmt_glue_exit();
    /* === HMT:END (exit) === */
"""


def read(p):
    with open(p, encoding="utf-8", newline="") as f:
        return f.read()


def write(p, s):
    with open(p, "w", encoding="utf-8", newline="") as f:
        f.write(s)


def patch_once(path, anchor, addition, label, after=True):
    """在 anchor 之前/之后插入 addition，带幂等保护。"""
    s = read(path)
    if f"HMT:{label}" in s or f"HMT:BEGIN ({label})" in s:
        print(f"  [skip] {label}: 已注入")
        return True
    if anchor not in s:
        print(f"  [FAIL] {label}: 锚点未找到 -> {anchor.splitlines()[0][:70]}")
        return False
    if after:
        s = s.replace(anchor, anchor + addition, 1)
    else:
        s = s.replace(anchor, addition + anchor, 1)
    write(path, s)
    print(f"  [ok]   {label}")
    return True


def disable_sus_map_hiding(sm):
    """把 sus_map_lookup() 钉死为 false：SUS_MAP 规则还能加、还能看，
    但 maps/smaps/pagemap/gup/map_files 所有路径都不再隐藏任何 VMA。

    xposed_susmap 模块给 Xposed 模块 APK 的 inode 打了 14 条 sus_map 规则；
    Duck 新版 maps gap scan（mincore + MAP_FIXED_NOREPLACE）能发现
    「内核里有 VMA、maps 里没有这一行」的缺口，判 VMA visibility mismatch（High）。
    实测清空规则后 Duck Memory 段 10 条 High 全部消失。"""
    s = read(sm)
    if "HMT:BEGIN (susmap off)" in s:
        print("  [skip] susmap off: 已注入")
        return True
    m = re.search(r"static bool sus_map_lookup\(unsigned long ino, dev_t dev\)\n\{\n.*?\n\}\n", s, re.S)
    if not m:
        print("  [FAIL] susmap off: 找不到 sus_map_lookup 函数体")
        return False
    stub = (
        "static bool sus_map_lookup(unsigned long ino, dev_t dev)\n"
        "{\n"
        "    /* === HMT:BEGIN (susmap off) ===\n"
        "     * 不隐藏任何 VMA。规则表和 /proc/susfs_map 接口保留，本函数查不到命中。 */\n"
        "    (void)ino;\n"
        "    (void)dev;\n"
        "    return false;\n"
        "    /* === HMT:END (susmap off) === */\n"
        "}\n"
    )
    s = s[:m.start()] + stub + s[m.end():]
    write(sm, s)
    print("  [ok]   susmap off (sus_map_lookup -> false)")
    return True


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2

    root = sys.argv[1]
    glue_src = sys.argv[2]
    kdir = os.path.join(root, "kernel")
    if not os.path.isdir(kdir):
        print(f"::error::找不到 {kdir}")
        return 1

    ok = True

    # 1) 拷 glue 源码
    for fn in ("hmt_glue.c", "hmt_glue.h"):
        src = os.path.join(glue_src, fn)
        dst = os.path.join(kdir, fn)
        if not os.path.isfile(src):
            print(f"::error::缺少 {src}")
            return 1
        write(dst, read(src))
        print(f"  [ok]   copy {fn}")

    # 2) Makefile
    mk = os.path.join(kdir, "Makefile")
    s = read(mk)
    if "hmt_glue.o" not in s:
        if MK_ANCHOR not in s:
            print("  [FAIL] Makefile: 锚点未找到")
            ok = False
        else:
            s = s.replace(MK_ANCHOR, MK_ANCHOR + MK_ADD, 1)
            write(mk, s)
            print("  [ok]   Makefile += hmt_glue.o")
    else:
        print("  [skip] Makefile: 已有 hmt_glue.o")

    # 3) sus_map.c
    sm = os.path.join(kdir, "sus_map.c")
    ok &= patch_once(sm, INC_ANCHOR, INC_ADD, "include")
    ok &= patch_once(sm, MAPS_ANCHOR, MAPS_ADD, "maps")
    ok &= patch_once(sm, SMAPS_ANCHOR, SMAPS_ADD, "smaps")
    ok &= disable_sus_map_hiding(sm)

    # 4) init 调用
    s = read(sm)
    if "HMT:BEGIN (init)" in s:
        print("  [skip] init: 已注入")
    elif INIT_ANCHOR not in s:
        print("  [FAIL] init: 锚点未找到")
        ok = False
    else:
        s = s.replace(INIT_ANCHOR, INIT_ADD, 1)
        write(sm, s)
        print("  [ok]   init")

    # 4b) exit 调用
    s = read(sm)
    if "HMT:BEGIN (exit)" in s:
        print("  [skip] exit: 已注入")
    elif EXIT_ANCHOR not in s:
        print("  [FAIL] exit: 锚点未找到")
        ok = False
    else:
        s = s.replace(EXIT_ANCHOR, EXIT_ADD + EXIT_ANCHOR, 1)
        write(sm, s)
        print("  [ok]   exit")

    # 5) 自检
    s = read(sm)
    checks = [
        ("include", '#include "hmt_glue.h"'),
        ("maps 分支", "HMT:BEGIN (maps)"),
        ("smaps 分支", "HMT:BEGIN (smaps)"),
        ("init 调用", "HMT:BEGIN (init)"),
        ("exit 调用", "HMT:BEGIN (exit)"),
        ("susmap off", "HMT:BEGIN (susmap off)"),
    ]
    for label, token in checks:
        found = token in s
        print(f"  [{'ok' if found else 'FAIL'}] verify {label}")
        ok &= found

    print("注入结果:", "成功" if ok else "失败")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
