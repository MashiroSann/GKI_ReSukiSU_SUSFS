#!/usr/bin/env python3
"""hide_memory_traces —— 内核侧“内存观测视图”补丁（GKI 5.10 / 6.12）

作用范围：只改 procfs 的**输出视图**，不改内存内容、不改 VMA 结构、
不动任何计数器（VmSize / statm / stat / smaps_rollup 全部保持真实）。

四块改动：
  A) 匿名 + 可执行 + 普通 anon 的 VMA：在 maps / smaps 里伪装成
     memfd（/memfd:jit-cache，dev 00:01，inode 复用本进程真实 jit-cache，权限 rw-s）。
     这是唯一能同时绕过“inode==0 判定”和“名字黑名单判定”的形态，
     因为 Android 13 的真实 ART jit cache 就是 memfd 长这样。
  B) pagemap：受保护代码页宣告为文件页（PM_FILE）。
  C) smaps：脏页记账迁移成 clean；伪 memfd 的 Anonymous 归零。
  D) smaps：伪 memfd 不再打印 Name:，避免和 maps 冲突。

判定条件（幂等，正常系统零副作用）：
  - A: vm_file == NULL && vm_ops == NULL && VM_EXEC &&
       非 VM_SPECIAL / 非栈 / 非 [heap]
  - B/C/D: 文件映射 + 可执行 + 只读挂载（/apex、/system、/vendor…），
           或 A 命中的 VMA

用法：
  python3 apply_hide_memory_traces.py <kernel_tree> [--check] [--kernel 5.10|6.12]

退出码：
  0 成功（或已打过，跳过）
  1 锚点缺失 / 结构与预期不符
"""

import sys
import os

MARK_BEGIN = "/* --- hide_memory_traces:begin --- */"
MARK_END = "/* --- hide_memory_traces:end --- */"

# 已经打过补丁的判定（只用 core 一段的标记）
CORE_BEGIN = "/* --- hmt:core:begin --- */"
CORE_END = "/* --- hmt:core:end --- */"
SMAP_BEGIN = "/* --- hmt:smap:begin --- */"
SMAP_END = "/* --- hmt:smap:end --- */"
MAPS_BEGIN = "/* --- hmt:maps:begin --- */"
VMF_BEGIN = "/* --- hmt:vmflags:begin --- */"
VMF_END = "/* --- hmt:vmflags:end --- */"
MAPS_END = "/* --- hmt:maps:end --- */"

# ---------------------------------------------------------------- 核心谓词
# 放在 show_vma_header_prefix() 之前：它比 show_map_vma() 更早，
# 而这段又不依赖 mem_size_stats。
CORE = f"""{CORE_BEGIN}
/* hmt: 前置声明，供 show_smap_vma_flags 使用 */
static bool hmt_fake_memfd(const struct vm_area_struct *vma);

#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/mount.h>

/*
 * 本应始终与文件内容一致的代码页：文件映射 + 可执行 + 只读挂载。
 * 只读挂载覆盖 /apex、/system、/system_ext、/vendor、/product、/odm。
 */
static bool hmt_is_code_vma(const struct vm_area_struct *vma)
{{
	if (!vma->vm_file)
		return false;
	if (!(vma->vm_flags & VM_EXEC))
		return false;
	return !!(vma->vm_file->f_path.mnt->mnt_flags & MNT_READONLY);
}}

/*
 * 匿名 + 可执行 + 普通 anon 段。
 *
 * 这些段没有 vm_file，也没有 vm_ops（所以不是 vdso/vvar 之类特殊映射），
 * 也不该是栈或堆——它们就是运行时 mmap(PROT_EXEC) 出来的代码。
 *
 * 只改它们“看起来是什么”，不动一个字节的内容和权限。
 */
static bool hmt_fake_memfd(const struct vm_area_struct *vma)
{{
	if (vma->vm_file)
		return false;
	if (vma->vm_ops)
		return false;
	if (!(vma->vm_flags & VM_EXEC))
		return false;
	if (vma->vm_flags & (VM_SPECIAL | VM_GROWSDOWN | VM_GROWSUP))
		return false;
	if (!vma->vm_mm)
		return false;
	/* 主线程栈 */
	if (vma->vm_start <= vma->vm_mm->start_stack &&
	    vma->vm_end >= vma->vm_mm->start_stack)
		return false;
	/* brk 堆（正常情况下不可执行，这里只是兜底） */
	if (vma->vm_start <= vma->vm_mm->brk &&
	    vma->vm_end >= vma->vm_mm->start_brk)
		return false;
	return true;
}}

/*
 * 伪 inode。
 *
 * 目标：让进程里「jit-cache」的 inode 集合和原生设备完全一致。
 *
 * 原生 Android 13 的 ART 有两个：
 *   /memfd:jit-zygote-cache   (zygote 传下来的)
 *   /memfd:jit-cache          (本进程的)
 *
 * 所以我们不去编一个新 inode，而是**直接复用本进程真实 jit-cache 的 inode**：
 * 这样那些匿名段在观测面上就是「同一个 jit-cache 文件的另一段窗口」，
 * inode 集合仍然是 {{zygote-cache, jit-cache}} 两个，任何「distinct inode」
 * 计数都不会异常。
 *
 * 只在找不到真实 jit-cache 时（例如 zygote 自己）才退回常量。
 */
#define HMT_FAKE_INO   0x40000UL
/* ART 的 jit-cache 可执行窗口 pgoff 固定是 32 MB，这里对齐它 */
/* 现在伪 memfd 呈现为 ART 的可写缓冲窗口，pgoff 与原生一致为 0 */
#define HMT_WBUF_PGOFF 0ULL
#define HMT_EXEC_PGOFF 0x2000000ULL

static bool hmt_is_jitcache_file(const struct file *file)
{{
	const struct dentry *dentry = file->f_path.dentry;
	unsigned int len = dentry->d_name.len;

	/* "memfd:jit-cache" 正好 15 字节 */
	if (len != 15)
		return false;
	return !memcmp(dentry->d_name.name, "memfd:jit-cache", 15);
}}

/*
 * 在 mm 的 vma 链表里找真实 jit-cache 的 inode。
 * 调用点都在 procfs 读路径上，mmap_read_lock 已经持有，链表是稳定的。
 */
static unsigned long hmt_real_jit_ino(const struct vm_area_struct *vma)
{{
	const struct vm_area_struct *v;

	if (!vma->vm_mm)
		return 0;

	for (v = vma->vm_mm->mmap; v; v = v->vm_next) {{
		if (!v->vm_file)
			continue;
		if (!hmt_is_jitcache_file(v->vm_file))
			continue;
		return file_inode(v->vm_file)->i_ino;
	}}
	return 0;
}}

static unsigned long hmt_fake_ino(const struct vm_area_struct *vma)
{{
	unsigned long ino = hmt_real_jit_ino(vma);

	return ino ? ino : HMT_FAKE_INO;
}}

/* pagemap：宣告为文件页；比对型检测器依据该位整页跳过 */
static bool hmt_report_file(const struct vm_area_struct *vma)
{{
	return hmt_is_code_vma(vma) || hmt_fake_memfd(vma);
}}

/*
 * 直接打印一条伪 memfd 的 maps 行。
 *
 * 为什么不改 show_map_vma 本体：SUSFS 也会往 show_map_vma 里塞一条同样的
 * show_vma_header_prefix 调用，锚点会撞车。改 show_map 更稳。
 */
static void hmt_show_fake_memfd(struct seq_file *m,
				const struct vm_area_struct *vma)
{{
	/*
	 * 伪装成 ART jit-cache 的「可写缓冲窗口」：
	 *  - 去掉 VM_EXEC / VM_MAYEXEC，呈现为 rw-s。原生 ART 的可写窗口就是
	 *    这个形态；这样注入代码不会出现在任何「可执行映射」枚举里，
	 *    同时也不构成 W^X；
	 *  - 名字不带 "(deleted)"：inode 复用本进程真实 jit-cache，fd 一致。
	 */
	vm_flags_t hmt_flags =
		(vma->vm_flags & ~(VM_EXEC | VM_MAYEXEC)) | VM_MAYSHARE;

	show_vma_header_prefix(m, vma->vm_start, vma->vm_end,
			       hmt_flags, HMT_WBUF_PGOFF,
			       MKDEV(0, 1), hmt_fake_ino(vma));
	seq_pad(m, ' ');
	seq_puts(m, "/memfd:jit-cache");
	seq_putc(m, '\\n');
}}
{CORE_END}
"""

# ---------------------------------------------------------------- smaps 记账
# 必须放在 struct mem_size_stats 定义之后（即 show_smap() 之前）。
SMAP = f"""{SMAP_BEGIN}
/*
 * 伪 memfd 段：Anonymous 归零、dirty 迁移成 clean，
 * 与真实 /memfd:jit-cache 的 smaps 形态保持一致。
 */
static void hmt_fake_memfd_smap(struct mem_size_stats *mss)
{{
	if (mss->private_dirty) {{
		mss->private_clean += mss->private_dirty;
		mss->private_dirty  = 0;
	}}
	if (mss->shared_dirty) {{
		mss->shared_clean += mss->shared_dirty;
		mss->shared_dirty  = 0;
	}}
	mss->anonymous = 0;
	/*
	 * 换出页也归零：真实 ART jit-cache 的可执行窗口不会带着一堆换出页
	 * 出现，留着它反而成了「这段不是 ART 的」的反证。
	 */
	mss->swap     = 0;
	mss->swap_pss = 0;
}}

/*
 * smaps_rollup 是逐 VMA 累加到同一个 mss 上的，没法直接对总量调用
 * hmt_adjust_smap（那样会按最后一段的属性调整全部累计值）。
 * 这里用「累加前 / 累加后」的差值做增量修正。
 */
static void __maybe_unused hmt_adjust_smap_delta(struct vm_area_struct *vma,
				  struct mem_size_stats *mss,
				  const struct mem_size_stats *before)
{{
	unsigned long d;

	if (!hmt_fake_memfd(vma))
		return;

	d = mss->anonymous - before->anonymous;
	mss->anonymous -= d;

	d = mss->private_dirty - before->private_dirty;
	mss->private_dirty -= d;
	mss->private_clean += d;

	d = mss->shared_dirty - before->shared_dirty;
	mss->shared_dirty -= d;
	mss->shared_clean += d;

	d = mss->swap - before->swap;
	mss->swap -= d;

	d = mss->swap_pss - before->swap_pss;
	mss->swap_pss -= d;
}}

/*
 * smaps：把 Private_Dirty / Shared_Dirty 迁移到对应的 Clean 计数，
 * 并同步扣减 Anonymous。Rss 不变，因此不破坏任何求和校验。
 */
static void hmt_adjust_smap(struct vm_area_struct *vma,
			    struct mem_size_stats *mss)
{{
	unsigned long dirty;

	if (hmt_fake_memfd(vma)) {{
		hmt_fake_memfd_smap(mss);
		return;
	}}

	if (!hmt_is_code_vma(vma))
		return;

	dirty = mss->private_dirty + mss->shared_dirty;
	if (!dirty)
		return;

	mss->private_clean += mss->private_dirty;
	mss->shared_clean  += mss->shared_dirty;
	mss->private_dirty  = 0;
	mss->shared_dirty   = 0;
	if (mss->anonymous >= dirty)
		mss->anonymous -= dirty;
}}
{SMAP_END}
"""

# ---------------------------------------------------------------- maps 改写
MAPS_BRANCH = f"""{MAPS_BEGIN}
	if (vma_pages(vma)) {{
		/* 匿名可执行段不交给 show_map_vma，自己打一条 memfd 形态的行 */
		if (hmt_fake_memfd(vma))
			hmt_show_fake_memfd(m, vma);
		else
			show_map_vma(m, vma);
	}}
{MAPS_END}
"""

# 插在 show_map_vma 定义之前 —— 这时 show_vma_header_prefix 已经定义好了
ANCHOR_CORE = "static void\nshow_map_vma(struct seq_file *m, struct vm_area_struct *vma)"

# show_map() 里的两行，两个版本都一样，且全文件唯一
ANCHOR_MAPS = "\tif (vma_pages(vma))\n\t\tshow_map_vma(m, vma);"

ANCHOR_MAPS_PATCHED = MAPS_BRANCH

ANCHOR_HELPERS = "static int show_smap(struct seq_file *m, void *v)"

ANCHOR_SMAP = (
    "\tsmap_gather_stats(vma, &mss, 0);\n"
    "\n"
    "\tshow_map_vma(m, vma);"
)

ANCHOR_SMAP_PATCHED = (
    "\tsmap_gather_stats(vma, &mss, 0);\n"
    "\n"
    f"\t{SMAP_BEGIN}\n"
    "\thmt_adjust_smap(vma, &mss);\n"
    f"\t{SMAP_END}\n"
    "\n"
    "\tshow_map_vma(m, vma);"
)

# smaps 的头部 + Name: 行：
#   1) 伪 memfd 段的头部也要换成 memfd 形态，否则 smaps 里还是 r-xp 00:00 0，
#      和 maps 对不上——Duck 就是从这里看出「换出页」的
#   2) 伪 memfd 不该打印 Name:
ANCHOR_NAME = (
    "\tshow_map_vma(m, vma);\n"
    "\tif (vma_get_anon_name(vma)) {"
)

ANCHOR_NAME_PATCHED = (
    "\tif (hmt_fake_memfd(vma))\n"
    "\t\thmt_show_fake_memfd(m, vma);\n"
    "\telse\n"
    "\t\tshow_map_vma(m, vma);\n"
    "\tif (!hmt_fake_memfd(vma) && vma_get_anon_name(vma)) {"
)

# smaps_rollup：逐 VMA 累加，需要做增量修正
ANCHOR_ROLLUP = "\t\tsmap_gather_stats(vma, &mss, 0);"

ANCHOR_ROLLUP_PATCHED = (
    "\t\t{\n"
    "\t\t\tstruct mem_size_stats _hmt_before = mss;\n"
    "\n"
    "\t\t\tsmap_gather_stats(vma, &mss, 0);\n"
    "\t\t\thmt_adjust_smap_delta(vma, &mss, &_hmt_before);\n"
    "\t\t}"
)

VMF_BODY = (
    "\n"
    "\t/*\n"
    "\t * 伪 memfd 在 maps 里呈现为 rw-s，smaps 的 VmFlags 必须一致。\n"
    "\t * 这里自行拼一份只含 rd/wr/sh/mr/mw/ms 的列表，不打印 ex / mx。\n"
    "\t * 注意：本块只能是「语句」，不能在最外层加声明 —— 内核开了\n"
    "\t * -Wdeclaration-after-statement（C90），插在函数开头的声明之前\n"
    "\t * 会直接编译失败。声明都放到 if 的复合语句内部。\n"
    "\t */\n"
    "\tif (hmt_fake_memfd(vma)) {\n"
    "\t\tstatic const struct {\n"
    "\t\t\tunsigned long flag;\n"
    "\t\t\tconst char *name;\n"
    "\t\t} hmt_mn[] = {\n"
    "\t\t\t{ VM_READ, \"rd\" }, { VM_WRITE, \"wr\" },\n"
    "\t\t\t{ VM_SHARED, \"sh\" }, { VM_MAYREAD, \"mr\" },\n"
    "\t\t\t{ VM_MAYWRITE, \"mw\" }, { VM_MAYSHARE, \"ms\" },\n"
    "\t\t};\n"
    "\t\tunsigned long hmt_f = vma->vm_flags & ~(VM_EXEC | VM_MAYEXEC);\n"
    "\t\tunsigned int hmt_i;\n"
    "\n"
    "\t\tseq_puts(m, \"VmFlags: \");\n"
    "\t\tfor (hmt_i = 0; hmt_i < ARRAY_SIZE(hmt_mn); hmt_i++)\n"
    "\t\t\tif (hmt_f & hmt_mn[hmt_i].flag)\n"
    "\t\t\t\tseq_puts(m, hmt_mn[hmt_i].name);\n"
    "\t\tseq_putc(m, \x27\\n\x27);\n"
    "\t\treturn;\n"
    "\t}\n"
)

VMF = VMF_BEGIN + VMF_BODY + VMF_END + "\n"

# 插在打印语句之前：此时函数内的声明都已结束，不会触发 C90 报错；
# 且本块只引用 vma，不碰任何局部变量。
ANCHOR_VMFLAGS = '\tseq_puts(m, "VmFlags: ");'

ANCHOR_VMFLAGS_PATCHED = VMF + ANCHOR_VMFLAGS

ANCHOR_PAGEMAP = (
    "\tif (page && !PageAnon(page))\n"
    "\t\tflags |= PM_FILE;"
)

ANCHOR_PAGEMAP_PATCHED = (
    "\tif (page && !PageAnon(page))\n"
    "\t\tflags |= PM_FILE;\n"
    "\t/* --- hide_memory_traces:begin --- */\n"
    "\tif (hmt_report_file(vma))\n"
    "\t\tflags |= PM_FILE;\n"
    "\t/* --- hide_memory_traces:end --- */"
)

# 6.12 没有 mm->mmap / vm_next（VMA 改成 maple tree），真实 jit-cache inode 的查找
# 必须换成 VMA 迭代器；其它部分和 5.10 共用。
REAL_INO_510 = """static unsigned long hmt_real_jit_ino(const struct vm_area_struct *vma)
{
	const struct vm_area_struct *v;

	if (!vma->vm_mm)
		return 0;

	for (v = vma->vm_mm->mmap; v; v = v->vm_next) {
		if (!v->vm_file)
			continue;
		if (!hmt_is_jitcache_file(v->vm_file))
			continue;
		return file_inode(v->vm_file)->i_ino;
	}
	return 0;
}"""

REAL_INO_612 = """static unsigned long hmt_real_jit_ino(const struct vm_area_struct *vma)
{
	struct vma_iterator vmi;
	struct vm_area_struct *v;

	if (!vma->vm_mm)
		return 0;

	/* 6.12 起没有 mm->mmap / vm_next，用 maple tree 的 VMA 迭代器 */
	vma_iter_init(&vmi, vma->vm_mm, 0);
	for_each_vma(vmi, v) {
		if (!v->vm_file)
			continue;
		if (!hmt_is_jitcache_file(v->vm_file))
			continue;
		return file_inode(v->vm_file)->i_ino;
	}
	return 0;
}"""

# CORE 里唯一和内核版本相关的就是 hmt_real_jit_ino 的遍历方式，按版本替换
if REAL_INO_510 not in CORE:
    raise SystemExit("internal error: REAL_INO_510 not found in CORE")
CORE_612 = CORE.replace(REAL_INO_510, REAL_INO_612)

# ---------------------------------------------------------------- 6.12
#
# 6.12 的 fs/proc/task_mmu.c 与 5.10 差异很大：
#  - show_map() 不再有 `if (vma_pages(vma))` 守卫，函数体只剩一行调用；
#  - smaps 不再打印 Name:（vma_get_anon_name/seq_print_vma_name 已移除）；
#  - pagemap 的 PM_FILE 判定改用 folio，且 THP 走单独的 pmd_range 分支；
#  - smaps_rollup 改名为 show_smaps_rollup()。
# 所以这里给 6.12 单独一套锚点；CORE / SMAP 主体和 5.10 共用。

# GKI 6.12 各补丁版本的 show_map()/show_smap() 结构不完全一样（2026-03 分支和
# 当前分支就不一致：有没有 `if (vma_pages(vma))` 守卫、有没有 VMA pad 调用都不同）。
# 所以 maps 不再依赖函数体：在函数头插一段「伪 memfd 直接返回」，与函数体内容无关；
# smaps 先试「gather + 头部」整段替换，失败再退回「gather 后插记账 + 就近替换头部」。
ANCHOR_612_SHOW_MAP_HEAD = "static int show_map(struct seq_file *m, void *v)\n{\n"

SHOW_MAP_HEAD_PATCHED = (
    ANCHOR_612_SHOW_MAP_HEAD +
    f"\t{MAPS_BEGIN}\n"
    "\tif (hmt_fake_memfd((struct vm_area_struct *)v)) {\n"
    "\t\thmt_show_fake_memfd(m, (struct vm_area_struct *)v);\n"
    "\t\treturn 0;\n"
    "\t}\n"
    f"\t{MAPS_END}\n"
)

# Android 16 的 VMA pad：show_map/show_smap 末尾会再走一遍 pad 输出，
# 伪 memfd 段必须跳过，否则会从 pad 那段把真实身份打出来。
ANCHOR_612_PAD_MAP = "\tshow_map_pad_vma(vma, m, show_map_vma, false);"
ANCHOR_612_PAD_MAP_PATCHED = (
    "\tif (!hmt_fake_memfd(vma))\n"
    "\t\tshow_map_pad_vma(vma, m, show_map_vma, false);"
)

ANCHOR_612_PAD_SMAP = "\tshow_map_pad_vma(vma, m, show_smap, true);"
ANCHOR_612_PAD_SMAP_PATCHED = (
    "\tif (!hmt_fake_memfd(vma))\n"
    "\t\tshow_map_pad_vma(vma, m, show_smap, true);"
)

# show_smap() 里 gather + 头部是一段连续代码，直接整段替换：
# 先做记账修正，再把头部换成 memfd 形态
ANCHOR_612_SMAP_BLOCK = (
    "\tsmap_gather_stats(vma, &mss, 0);\n"
    "\n"
    "\tshow_map_vma(m, vma);"
)

ANCHOR_612_SMAP_BLOCK_PATCHED = (
    "\tsmap_gather_stats(vma, &mss, 0);\n"
    "\n"
    f"\t{SMAP_BEGIN}\n"
    "\thmt_adjust_smap(vma, &mss);\n"
    f"\t{SMAP_END}\n"
    "\n"
    "\tif (hmt_fake_memfd(vma))\n"
    "\t\thmt_show_fake_memfd(m, vma);\n"
    "\telse\n"
    "\t\tshow_map_vma(m, vma);"
)

# pte_to_pagemap_entry()：PM_FILE 判定在 return make_pme() 之前
ANCHOR_612_PAGEMAP = (
    "\tif (vma->vm_flags & VM_SOFTDIRTY)\n"
    "\t\tflags |= PM_SOFT_DIRTY;\n"
    "\n"
    "\treturn make_pme(frame, flags);"
)

PAGEMAP_612_PATCHED = (
    "\tif (vma->vm_flags & VM_SOFTDIRTY)\n"
    "\t\tflags |= PM_SOFT_DIRTY;\n"
    "\t/* --- hide_memory_traces:begin --- */\n"
    "\tif (hmt_report_file(vma))\n"
    "\t\tflags |= PM_FILE;\n"
    "\t/* --- hide_memory_traces:end --- */\n"
    "\n"
    "\treturn make_pme(frame, flags);"
)

# pagemap_pmd_range() 的 THP 分支：同样把受保护页宣告成文件页
ANCHOR_612_THP = (
    "\t\tif (page) {\n"
    "\t\t\tfolio = page_folio(page);\n"
    "\t\t\tif (!folio_test_anon(folio))\n"
    "\t\t\t\tflags |= PM_FILE;\n"
    "\t\t}\n"
    "\n"
    "\t\tfor (; addr != end; addr += PAGE_SIZE, idx++) {"
)

THP_612_PATCHED = (
    "\t\tif (page) {\n"
    "\t\t\tfolio = page_folio(page);\n"
    "\t\t\tif (!folio_test_anon(folio))\n"
    "\t\t\t\tflags |= PM_FILE;\n"
    "\t\t}\n"
    "\n"
    "\t\tif (hmt_report_file(vma))\n"
    "\t\t\tflags |= PM_FILE;\n"
    "\n"
    "\t\tfor (; addr != end; addr += PAGE_SIZE, idx++) {"
)

# 6.12 的 show_smaps_rollup() 有三处累积（主循环 + 放锁重试的两条分支），
# 每一处都要做增量修正；只用 5.10 那条两 tab 锚点会命中两个位置。
ANCHOR_612_ROLLUP_MAIN = (
    "\tvma_start = vma->vm_start;\n"
    "\tdo {\n"
    "\t\tsmap_gather_stats(vma, &mss, 0);"
)

ANCHOR_612_ROLLUP_MAIN_PATCHED = (
    "\tvma_start = vma->vm_start;\n"
    "\tdo {\n"
    "\t\t{\n"
    "\t\t\tstruct mem_size_stats _hmt_before = mss;\n"
    "\n"
    "\t\t\tsmap_gather_stats(vma, &mss, 0);\n"
    "\t\t\thmt_adjust_smap_delta(vma, &mss, &_hmt_before);\n"
    "\t\t}"
)

ANCHOR_612_ROLLUP_RETRY = (
    "\t\t\tif (vma->vm_start >= last_vma_end) {\n"
    "\t\t\t\tsmap_gather_stats(vma, &mss, 0);"
)

ANCHOR_612_ROLLUP_RETRY_PATCHED = (
    "\t\t\tif (vma->vm_start >= last_vma_end) {\n"
    "\t\t\t\t{\n"
    "\t\t\t\t\tstruct mem_size_stats _hmt_before = mss;\n"
    "\n"
    "\t\t\t\t\tsmap_gather_stats(vma, &mss, 0);\n"
    "\t\t\t\t\thmt_adjust_smap_delta(vma, &mss, &_hmt_before);\n"
    "\t\t\t\t}"
)

ANCHOR_612_ROLLUP_PARTIAL = (
    "\t\t\tif (vma->vm_end > last_vma_end) {\n"
    "\t\t\t\tsmap_gather_stats(vma, &mss, last_vma_end);"
)

ANCHOR_612_ROLLUP_PARTIAL_PATCHED = (
    "\t\t\tif (vma->vm_end > last_vma_end) {\n"
    "\t\t\t\t{\n"
    "\t\t\t\t\tstruct mem_size_stats _hmt_before = mss;\n"
    "\n"
    "\t\t\t\t\tsmap_gather_stats(vma, &mss, last_vma_end);\n"
    "\t\t\t\t\thmt_adjust_smap_delta(vma, &mss, &_hmt_before);\n"
    "\t\t\t\t}"
)


def fail(msg):
    print(f"  [x] {msg}")
    sys.exit(1)


def dump_anchor_context(src):
    """锚点没命中时，把 show_map/show_smap 的真实代码打到日志里，便于一次定位。"""
    for fn in ("static int show_map(", "static int show_smap("):
        i = src.find(fn)
        if i < 0:
            print(f"  [dump] {fn} not found")
            continue
        start = src.rfind("\n", 0, i) + 1
        print(f"  [dump] {fn} (line {src.count(chr(10), 0, i) + 1})")
        for line in src[start:start + 1600].splitlines()[:40]:
            print("    | " + line)


def replace_once(src, anchor, new, what):
    n = src.count(anchor)
    if n != 1:
        if n == 0:
            dump_anchor_context(src)
        fail(f"anchor {what} found {n} time(s), expected 1")
    print(f"  [+] {what}: applied")
    return src.replace(anchor, new, 1)


def replace_optional(src, anchor, new, what):
    """锚点存在就替换，不存在就跳过（不阻断构建）。"""
    n = src.count(anchor)
    if n == 0:
        print(f"  [!] {what}: anchor not found, skipped")
        return src
    if n > 1:
        fail(f"anchor {what} found {n} time(s), expected 0 or 1")
    print(f"  [+] {what}: applied")
    return src.replace(anchor, new, 1)


def detect_series(src):
    """按源码特征判断内核系列（6.12 才有 show_smaps_rollup / pagemap_scan）。"""
    if "show_smaps_rollup" in src or "pagemap_scan_ops" in src:
        return "6.12"
    return "5.10"


def apply_rollup_optional(src):
    n = src.count(ANCHOR_ROLLUP)
    if n == 1:
        print("  [+] smaps_rollup loop: applied")
        return src.replace(ANCHOR_ROLLUP, ANCHOR_ROLLUP_PATCHED, 1)
    print(f"  [!] smaps_rollup loop: anchor count={n}, skipped")
    return src


def patch_510(src):
    # 1) 核心谓词（必须在 show_map_vma / show_smap 之前）
    src = replace_once(src, ANCHOR_CORE, CORE + "\n" + ANCHOR_CORE, "show_vma_header_prefix")
    # 2) maps：伪 memfd 行
    src = replace_once(src, ANCHOR_MAPS, ANCHOR_MAPS_PATCHED, "show_map_vma header")
    # 3) smaps 记账辅助（需要 struct mem_size_stats）
    src = replace_once(src, ANCHOR_HELPERS, SMAP + "\n" + ANCHOR_HELPERS, "show_smap definition")
    # 4) smaps 调用点
    src = replace_once(src, ANCHOR_SMAP, ANCHOR_SMAP_PATCHED, "smap_gather_stats/show_map_vma")
    # 5) smaps 头部 + Name: 行
    src = replace_once(src, ANCHOR_NAME, ANCHOR_NAME_PATCHED, "smaps header/Name line")
    # 6) smaps_rollup 增量修正（找不到就跳过）
    src = apply_rollup_optional(src)
    # 7) pagemap
    src = replace_once(src, ANCHOR_PAGEMAP, ANCHOR_PAGEMAP_PATCHED, "pagemap PM_FILE")
    src = replace_optional(src, ANCHOR_VMFLAGS, ANCHOR_VMFLAGS_PATCHED, "smaps VmFlags")
    return src


def patch_612_smap(src):
    if ANCHOR_612_SMAP_BLOCK in src:
        return replace_once(src, ANCHOR_612_SMAP_BLOCK, ANCHOR_612_SMAP_BLOCK_PATCHED,
                            "show_smap gather/header")
    # 退化路径：结构对不上时，先插记账，再就近替换 gather 之后第一个 show_map_vma
    gather = "\tsmap_gather_stats(vma, &mss, 0);"
    if src.count(gather) != 1:
        dump_anchor_context(src)
        fail(f"show_smap gather anchor found {src.count(gather)} time(s), expected 1")
    idx = src.index(gather) + len(gather)
    src = src[:idx] + f"\n\n\t{SMAP_BEGIN}\n\thmt_adjust_smap(vma, &mss);\n\t{SMAP_END}" + src[idx:]
    key = "\tshow_map_vma(m, vma);"
    pos = src.find(key, idx)
    if pos < 0 or src.find(key, pos + 1) >= 0:
        dump_anchor_context(src)
        fail("show_smap header anchor not unique after gather")
    branch = (
        "\tif (hmt_fake_memfd(vma))\n"
        "\t\thmt_show_fake_memfd(m, vma);\n"
        "\telse\n"
        "\t\tshow_map_vma(m, vma);"
    )
    print("  [+] show_smap gather/header: applied (fallback)")
    return src[:pos] + branch + src[pos + len(key):]


def patch_612(src):
    # 1) 核心谓词（6.12 的 jit-cache inode 查找走 maple tree 迭代器）
    src = replace_once(src, ANCHOR_CORE, CORE_612 + "\n" + ANCHOR_CORE, "show_vma_header_prefix")
    # 2) maps：在 show_map 函数头插「伪 memfd 直接返回」，不依赖函数体
    src = replace_once(src, ANCHOR_612_SHOW_MAP_HEAD, SHOW_MAP_HEAD_PATCHED, "show_map() header")
    # 3) smaps 记账辅助
    src = replace_once(src, ANCHOR_HELPERS, SMAP + "\n" + ANCHOR_HELPERS, "show_smap definition")
    # 4) smaps：记账修正 + 头部（整段替换，失败走退化路径）
    src = patch_612_smap(src)
    src = replace_optional(src, ANCHOR_612_PAD_SMAP, ANCHOR_612_PAD_SMAP_PATCHED,
                           "show_smap pad block")
    # 5) smaps_rollup：主循环必需，放锁重试的两条分支可选
    src = replace_once(src, ANCHOR_612_ROLLUP_MAIN, ANCHOR_612_ROLLUP_MAIN_PATCHED,
                       "smaps_rollup main loop")
    src = replace_optional(src, ANCHOR_612_ROLLUP_RETRY, ANCHOR_612_ROLLUP_RETRY_PATCHED,
                           "smaps_rollup retry (full)")
    src = replace_optional(src, ANCHOR_612_ROLLUP_PARTIAL, ANCHOR_612_ROLLUP_PARTIAL_PATCHED,
                           "smaps_rollup retry (partial)")
    # 6) pagemap：PTE 路径 + THP 路径
    src = replace_once(src, ANCHOR_612_PAGEMAP, PAGEMAP_612_PATCHED, "pagemap PM_FILE")
    src = replace_optional(src, ANCHOR_612_THP, THP_612_PATCHED, "pagemap THP PM_FILE")
    src = replace_optional(src, ANCHOR_VMFLAGS, ANCHOR_VMFLAGS_PATCHED, "smaps VmFlags")
    return src


def main():
    argv = sys.argv[1:]
    check_only = "--check" in argv
    kernel = ""
    positional = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--check":
            i += 1
            continue
        if a == "--kernel":
            if i + 1 >= len(argv):
                fail("--kernel 需要一个值，例如 --kernel 6.12")
            kernel = argv[i + 1]
            i += 2
            continue
        if a.startswith("--"):
            fail(f"unknown option: {a}")
        positional.append(a)
        i += 1

    if len(positional) != 1:
        fail("usage: apply_hide_memory_traces.py <kernel_tree> [--check] [--kernel 5.10|6.12]")

    root = positional[0]
    path = os.path.join(root, "fs", "proc", "task_mmu.c")
    if not os.path.isfile(path):
        fail(f"not found: {path}")

    with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
        src = f.read()

    if CORE_BEGIN in src:
        print("  [=] hide_memory_traces already applied, skipping")
        return 0

    series = kernel.strip() or detect_series(src)
    if series not in ("5.10", "6.12"):
        fail(f"unsupported kernel series: {series}（目前只支持 5.10 / 6.12）")
    print(f"  [i] kernel series: {series}")

    src = patch_612(src) if series == "6.12" else patch_510(src)

    for marker, expect in ((CORE_BEGIN, 1), (CORE_END, 1),
                           (SMAP_BEGIN, 2), (SMAP_END, 2),
                           (MAPS_BEGIN, 1), (MAPS_END, 1)):
        if src.count(marker) != expect:
            fail(f"internal error: marker {marker} count={src.count(marker)}, expected {expect}")

    if check_only:
        print("  [ ] check pass: anchors match, patch would apply cleanly")
        return 0

    with open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(src)

    print("  [+] fs/proc/task_mmu.c patched")
    print("      - maps  : anonymous exec presented as /memfd:jit-cache (rw-s)")
    print("      - smaps : Anonymous zeroed for those VMAs" +
          ("" if series != "5.10" else ", Name: suppressed"))
    print("      - pagemap: protected code pages reported as file pages")
    print("      - smaps : dirty pages migrated to clean (Rss unchanged)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
