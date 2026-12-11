// SPDX-License-Identifier: GPL-2.0
/*
 * proc 钩子：只替换 seq_operations->show 这个数据指针，不动内核 text，
 * 也不换 file_operations.open。
 *
 * 为什么可行：
 *   pid_maps_open()/pid_smaps_open() 都走 do_maps_open() -> proc_maps_open()，
 *   proc_maps_open() 把调用方传进来的 ops 指针原样存进 seq_file->op，
 *   seq_read() 再通过 m->op->show 分派 —— 所以改 proc_pid_maps_op.show /
 *   proc_pid_smaps_op.show 就对所有读取方生效。
 *
 * 为什么不用 do_maps_open：它是 static，且在 6.12 被 inline 进了调用者，
 * kallsyms 里没有这个符号；而 proc_maps_private 带 __randomize_layout，
 * 模块无法自行分配。改数据是唯一不需要知道其布局的做法。
 *
 * 非目标 VMA 一律透传给原 show，保证其余行为零差异。
 */
#include "hmt.h"

#define SEQ_PUT_DEC(str, val) \
	seq_put_decimal_ull_width(m, str, (val) << (PAGE_SHIFT - 10), 8)

static int (*orig_show_map)(struct seq_file *, void *);
static int (*orig_show_smap)(struct seq_file *, void *);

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

	/* SUSFS 的 SUS_MAP 由 SUSFS 自己的 show_map hook 负责，这里不重复判定 */
	hmt_show_fake_memfd(m, vma);
	return 0;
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
		{ VM_READ, "rd" },     { VM_WRITE, "wr" },    { VM_SHARED, "sh" },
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
	unsigned long orders = 0;

	/* 非目标段整体交给原实现 */
	if (!hmt_fake_memfd(vma))
		return orig_show_smap(m, v);

	/* SUS_MAP 标记的映射整体跳过，与 show_map_vma 的过滤对齐 */
	if (hmt_sus_map_vma(vma))
		return 0;

	if (!hmt_vma_data_pages(vma))
		return orig_show_smap(m, v);

	hmt_sym.smap_gather_stats(vma, &mss, 0);
	hmt_adjust_smap(vma, &mss);

	hmt_show_fake_memfd(m, vma);

	SEQ_PUT_DEC("Size:           ", vma->vm_end - vma->vm_start);
	SEQ_PUT_DEC(" kB\nKernelPageSize: ", PAGE_SIZE);
	SEQ_PUT_DEC(" kB\nMMUPageSize:    ", PAGE_SIZE);
	seq_puts(m, " kB\n");

	hmt_sym.__show_smap(m, &mss, false);

	/*
	 * 走 kallsyms 里的 __thp_vma_allowable_orders，而不是 inline 版本的
	 * thp_vma_allowable_orders —— 后者会直接引用 huge_anon_orders_* 和
	 * transparent_hugepage_flags，这几个都没有导出，模块会加载失败。
	 */
	if (hmt_sym.thp_orders)
		orders = hmt_sym.thp_orders(vma, vma->vm_flags,
					    TVA_SMAPS | TVA_ENFORCE_SYSFS,
					    THP_ORDERS_ALL);
	seq_printf(m, "THPeligible:    %8u\n", !!orders);

	/* pkeys 在 arm64 上恒为关闭，与原实现一致地不输出 ProtectionKey */

	hmt_emit_fake_vmflags(m, vma);
	return 0;
}

/* ------------------------------------------------------------- 安装/回滚 */

static int hmt_patch_show(struct seq_operations *ops,
			  int (*new_show)(struct seq_file *, void *),
			  int (**saved)(struct seq_file *, void *))
{
	void *p;
	int ret;

	*saved = ops->show;
	p = (void *)new_show;
	ret = hmt_ro_write(&ops->show, &p, sizeof(p));
	if (ret)
		hmt_err("patch show(%px) failed: %d\n", new_show, ret);
	return ret;
}

static void hmt_restore_show(struct seq_operations *ops,
			     int (*saved)(struct seq_file *, void *))
{
	void *p = (void *)saved;

	if (saved)
		hmt_ro_write(&ops->show, &p, sizeof(p));
}

int hmt_install_hooks(void)
{
	int ret;

	if (hmt_hooked)
		return 0;

	ret = hmt_patch_show(hmt_sym.maps_seq, hmt_show_map, &orig_show_map);
	if (ret)
		return ret;

	ret = hmt_patch_show(hmt_sym.smaps_seq, hmt_show_smap, &orig_show_smap);
	if (ret) {
		hmt_restore_show(hmt_sym.maps_seq, orig_show_map);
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

	hmt_restore_show(hmt_sym.smaps_seq, orig_show_smap);
	hmt_restore_show(hmt_sym.maps_seq, orig_show_map);
	hmt_hooked = false;
	hmt_info("hooks removed\n");
}
