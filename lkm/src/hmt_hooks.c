// SPDX-License-Identifier: GPL-2.0
/*
 * proc 钩子：替换 file_operations 的函数指针，不写内核 text。
 *
 *   proc_pid_maps_operations.open   -> 传自定义 seq_operations（.show 换成我们）
 *   proc_pid_smaps_operations.open  -> 同上
 *
 * 传自定义 ops 的副作用：lock_vma_range() 会走 mmap_read_lock 快照
 * 而非 maps 原本的 RCU 路径。功能等价，且我们的判定要读 mm 字段，
 * 持有 mmap_lock 更安全。
 *
 * 非目标 VMA 一律透传给原实现，保证其余行为零差异。
 */
#include "hmt.h"

#define SEQ_PUT_DEC(str, val) \
	seq_put_decimal_ull_width(m, str, (val) << (PAGE_SHIFT - 10), 8)

/* 原实现，用于透传与回滚 */
static int (*orig_show_map)(struct seq_file *, void *);
static int (*orig_show_smap)(struct seq_file *, void *);
static int (*orig_maps_open)(struct inode *, struct file *);
static int (*orig_smaps_open)(struct inode *, struct file *);

/* 自己持有的 seq_operations 副本（运行时从内核结构体复制） */
static struct seq_operations hmt_maps_seq;
static struct seq_operations hmt_smaps_seq;

static void (*fn_show_smap_vma_flags)(struct seq_file *, struct vm_area_struct *);
static unsigned long (*fn_vma_kernel_pagesize)(struct vm_area_struct *);
static unsigned long (*fn_vma_mmu_pagesize)(struct vm_area_struct *);

static bool hmt_hooked;

static inline bool hmt_vma_data_pages(struct vm_area_struct *vma)
{
	return (vma->vm_flags & VM_SPECIAL) ? false : (vma_pages(vma) != 0);
}

/* ------------------------------------------------------------------ maps */

static int hmt_show_map(struct seq_file *m, void *v)
{
	struct vm_area_struct *vma = v;

	if (!hmt_fake_memfd(vma))
		return orig_show_map(m, v);

	hmt_show_fake_memfd(m, vma);
	return 0;
}

static int hmt_maps_open(struct inode *inode, struct file *file)
{
	return hmt_sym.do_maps_open(inode, file, &hmt_maps_seq);
}

/* ----------------------------------------------------------------- smaps */

static void hmt_emit_fake_vmflags(struct seq_file *m, struct vm_area_struct *vma)
{
	/* 伪装后的形态：rw-s，不再出现 ex / me */
	vm_flags_t f = (vma->vm_flags & ~(VM_EXEC | VM_MAYEXEC)) | VM_MAYSHARE;
	static const struct {
		vm_flags_t bit;
		const char *name;
	} mn[] = {
		{ VM_READ, "rd" },     { VM_WRITE, "wr" },   { VM_SHARED, "sh" },
		{ VM_MAYREAD, "mr" },  { VM_MAYWRITE, "mw" }, { VM_MAYSHARE, "ms" },
	};
	int i;

	seq_puts(m, "VmFlags: ");
	for (i = 0; i < ARRAY_SIZE(mn); i++)
		if (f & mn[i].bit) {
			seq_puts(m, mn[i].name);
			seq_putc(m, ' ');
		}
	seq_putc(m, '\n');
}

static int hmt_show_smap(struct seq_file *m, void *v)
{
	struct vm_area_struct *vma = v;
	struct hmt_mss mss = {};

	/* 非目标段整体交给原实现 */
	if (!hmt_fake_memfd(vma))
		return orig_show_smap(m, v);

	/* SUSFS 标记的映射整体跳过，与 show_map_vma 的过滤对齐 */
	if (hmt_sus_map_vma(vma))
		return 0;

	if (!hmt_vma_data_pages(vma))
		return orig_show_smap(m, v);

	hmt_sym.smap_gather_stats(vma, &mss, 0);
	hmt_adjust_smap(vma, &mss);

	hmt_show_fake_memfd(m, vma);

	SEQ_PUT_DEC("Size:           ", vma->vm_end - vma->vm_start);
	SEQ_PUT_DEC(" kB\nKernelPageSize: ",
		    fn_vma_kernel_pagesize ? fn_vma_kernel_pagesize(vma) : PAGE_SIZE);
	SEQ_PUT_DEC(" kB\nMMUPageSize:    ",
		    fn_vma_mmu_pagesize ? fn_vma_mmu_pagesize(vma) : PAGE_SIZE);
	seq_puts(m, " kB\n");

	hmt_sym.__show_smap(m, &mss, false);

	seq_printf(m, "THPeligible:    %8u\n",
		   !!thp_vma_allowable_orders(vma, vma->vm_flags,
					      TVA_SMAPS | TVA_ENFORCE_SYSFS,
					      THP_ORDERS_ALL));

	if (arch_pkeys_enabled())
		seq_printf(m, "ProtectionKey:  %8u\n", vma_pkey(vma));

	hmt_emit_fake_vmflags(m, vma);
	return 0;
}

static int hmt_smaps_open(struct inode *inode, struct file *file)
{
	return hmt_sym.do_maps_open(inode, file, &hmt_smaps_seq);
}

/* ------------------------------------------------------------- 安装/回滚 */

static int hmt_patch_open(struct file_operations *ops,
			  int (*new_open)(struct inode *, struct file *),
			  int (**saved)(struct inode *, struct file *))
{
	void *p;
	int ret;

	*saved = ops->open;
	p = (void *)new_open;
	ret = hmt_ro_write(&ops->open, &p, sizeof(p));
	if (ret)
		hmt_err("patch open(%px) failed: %d\n", new_open, ret);
	return ret;
}

static void hmt_restore_open(struct file_operations *ops,
			     int (*saved)(struct inode *, struct file *))
{
	void *p = (void *)saved;

	if (saved)
		hmt_ro_write(&ops->open, &p, sizeof(p));
}

int hmt_install_hooks(void)
{
	int ret;

	if (hmt_hooked)
		return 0;

	fn_show_smap_vma_flags = hmt_lookup("show_smap_vma_flags");
	fn_vma_kernel_pagesize = hmt_lookup("vma_kernel_pagesize");
	fn_vma_mmu_pagesize = hmt_lookup("vma_mmu_pagesize");

	/* --- maps --- */
	if (!hmt_sym.maps_ops || !hmt_sym.maps_seq) {
		hmt_err("maps ops not resolved\n");
		return -ENOENT;
	}
	memcpy(&hmt_maps_seq, hmt_sym.maps_seq, sizeof(hmt_maps_seq));
	orig_show_map = hmt_maps_seq.show;
	hmt_maps_seq.show = hmt_show_map;

	ret = hmt_patch_open(hmt_sym.maps_ops, hmt_maps_open, &orig_maps_open);
	if (ret)
		return ret;

	/* --- smaps --- */
	if (!hmt_sym.smaps_ops || !hmt_sym.smaps_seq ||
	    !hmt_sym.smap_gather_stats || !hmt_sym.__show_smap) {
		hmt_err("smaps ops not resolved, rolling back maps\n");
		hmt_restore_open(hmt_sym.maps_ops, orig_maps_open);
		return -ENOENT;
	}
	memcpy(&hmt_smaps_seq, hmt_sym.smaps_seq, sizeof(hmt_smaps_seq));
	orig_show_smap = hmt_smaps_seq.show;
	hmt_smaps_seq.show = hmt_show_smap;

	ret = hmt_patch_open(hmt_sym.smaps_ops, hmt_smaps_open, &orig_smaps_open);
	if (ret) {
		hmt_restore_open(hmt_sym.maps_ops, orig_maps_open);
		return ret;
	}

	hmt_hooked = true;
	hmt_info("hooks installed (maps=%px smaps=%px)\n",
		 orig_show_map, orig_show_smap);
	return 0;
}

void hmt_remove_hooks(void)
{
	if (!hmt_hooked)
		return;

	hmt_restore_open(hmt_sym.smaps_ops, orig_smaps_open);
	hmt_restore_open(hmt_sym.maps_ops, orig_maps_open);
	hmt_hooked = false;
	hmt_info("hooks removed\n");
}
