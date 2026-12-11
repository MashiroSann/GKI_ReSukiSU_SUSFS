// SPDX-License-Identifier: GPL-2.0
/*
 * 判定与呈现逻辑。与源码版逐行等价，只是把文件作用域换成模块作用域。
 */
#include "hmt.h"

/* 本应始终与文件内容一致的代码页：文件映射 + 可执行 + 只读挂载 */
bool hmt_is_code_vma(const struct vm_area_struct *vma)
{
	if (!vma->vm_file)
		return false;
	if (!(vma->vm_flags & VM_EXEC))
		return false;
	return !!(vma->vm_file->f_path.mnt->mnt_flags & MNT_READONLY);
}

/*
 * 匿名 + 可执行 + 普通 anon 段：没有 vm_file、没有 vm_ops，
 * 也不是栈/堆 —— 就是运行时 mmap(PROT_EXEC) 出来的代码。
 */
bool hmt_fake_memfd(const struct vm_area_struct *vma)
{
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
	/* brk 堆（正常不可执行，兜底） */
	if (vma->vm_start <= vma->vm_mm->brk &&
	    vma->vm_end >= vma->vm_mm->start_brk)
		return false;
	return true;
}

static bool hmt_is_jitcache_file(const struct file *file)
{
	const struct dentry *dentry = file->f_path.dentry;
	unsigned int len = dentry->d_name.len;

	/* "memfd:jit-cache" 正好 15 字节 */
	if (len != 15)
		return false;
	return !memcmp(dentry->d_name.name, "memfd:jit-cache", 15);
}

/*
 * 复用本进程真实 jit-cache 的 inode：让伪段在观测面上是同一个 inode
 * 的另一段窗口，distinct inode 计数不会异常。
 * 6.12 没有 mm->mmap / vm_next，用 maple tree 的 VMA 迭代器。
 */
static unsigned long hmt_real_jit_ino(const struct vm_area_struct *vma)
{
	struct vma_iterator vmi;
	struct vm_area_struct *v;

	if (!vma->vm_mm)
		return 0;

	vma_iter_init(&vmi, vma->vm_mm, 0);
	for_each_vma(vmi, v) {
		if (!v->vm_file)
			continue;
		if (!hmt_is_jitcache_file(v->vm_file))
			continue;
		return file_inode(v->vm_file)->i_ino;
	}
	return 0;
}

unsigned long hmt_fake_ino(const struct vm_area_struct *vma)
{
	unsigned long ino = hmt_real_jit_ino(vma);

	return ino ? ino : HMT_FAKE_INO;
}

/* pagemap：宣告为文件页，比对型检测器据该位整页跳过 */
bool hmt_report_file(const struct vm_area_struct *vma)
{
	return hmt_is_code_vma(vma) || hmt_fake_memfd(vma);
}

/*
 * 直接打印一条伪 memfd 的 maps 行。
 * 呈现为 ART 可写缓冲窗口：去掉 EXEC/MAYEXEC -> rw-s，名字不带 (deleted)。
 */
void hmt_show_fake_memfd(struct seq_file *m, const struct vm_area_struct *vma)
{
	vm_flags_t flags = (vma->vm_flags & ~(VM_EXEC | VM_MAYEXEC)) | VM_MAYSHARE;

	if (!hmt_sym.show_vma_header_prefix) {
		seq_printf(m, "%08lx-%08lx rw-s 00000000 00:01 %08lx /memfd:jit-cache\n",
			   vma->vm_start, vma->vm_end, hmt_fake_ino(vma));
		return;
	}

	hmt_sym.show_vma_header_prefix(m, vma->vm_start, vma->vm_end, flags,
				       HMT_WBUF_PGOFF, MKDEV(0, 1),
				       hmt_fake_ino(vma));
	seq_pad(m, ' ');
	seq_puts(m, "/memfd:jit-cache");
	seq_putc(m, '\n');
}

/* 伪 memfd 段：Anonymous 归零、dirty 迁移成 clean、换出页归零 */
static void hmt_fake_memfd_smap(struct hmt_mss *mss)
{
	if (mss->private_dirty) {
		mss->private_clean += mss->private_dirty;
		mss->private_dirty = 0;
	}
	if (mss->shared_dirty) {
		mss->shared_clean += mss->shared_dirty;
		mss->shared_dirty = 0;
	}
	mss->anonymous = 0;
	mss->swap = 0;
	mss->swap_pss = 0;
}

/*
 * smaps：把 dirty 迁移到 clean、同步扣减 Anonymous。Rss 不变，
 * 因此不破坏任何求和校验。
 */
void hmt_adjust_smap(struct vm_area_struct *vma, struct hmt_mss *mss)
{
	unsigned long dirty;

	if (hmt_fake_memfd(vma)) {
		hmt_fake_memfd_smap(mss);
		return;
	}

	if (!hmt_is_code_vma(vma))
		return;

	dirty = mss->private_dirty + mss->shared_dirty;
	if (!dirty)
		return;

	mss->private_clean += mss->private_dirty;
	mss->shared_clean += mss->shared_dirty;
	mss->private_dirty = 0;
	mss->shared_dirty = 0;
	if (mss->anonymous >= dirty)
		mss->anonymous -= dirty;
}

/*
 * smaps_rollup 逐 VMA 累加到同一个 mss，不能对总量调用 hmt_adjust_smap
 * （那样会按最后一段的属性调整全部累计值）。这里用累加前后差值做增量修正。
 */
void hmt_adjust_delta(struct vm_area_struct *vma, struct hmt_mss *mss,
		      const struct hmt_mss *before)
{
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
}

/* SUSFS 的 SUS_MAP 标记：这类映射不参与 rollup 统计 */
bool hmt_sus_map_vma(const struct vm_area_struct *vma)
{
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
	if (vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))
		return true;
#endif
	return false;
}
