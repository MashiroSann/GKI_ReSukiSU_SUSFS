// SPDX-License-Identifier: GPL-2.0
/*
 * 符号解析与只读数据改写。
 *
 * kallsyms_lookup_name() 从 5.7 起不再导出，这里用 kprobe 反查它的地址，
 * 再借它把其余符号全部解析出来 —— 注意这些目标大多既没 EXPORT_SYMBOL、
 * 也不在 __ksymtab 里，只能走 kallsyms。
 */
#include "hmt.h"

struct hmt_syms hmt_sym;

static unsigned long (*hmt_kln)(const char *name);
static int (*hmt_set_memory_rw)(unsigned long addr, int numpages);
static int (*hmt_set_memory_ro)(unsigned long addr, int numpages);

static int hmt_bootstrap(void)
{
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
	};
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		hmt_err("register_kprobe(kallsyms_lookup_name) failed: %d\n", ret);
		return ret;
	}
	hmt_kln = (void *)kp.addr;
	unregister_kprobe(&kp);

	if (!hmt_kln) {
		hmt_err("kallsyms_lookup_name resolved to NULL\n");
		return -EINVAL;
	}
	return 0;
}

void *hmt_lookup(const char *name)
{
	return (void *)hmt_kln(name);
}

static void *sym(const char *name)
{
	void *a = hmt_lookup(name);

	if (!a)
		hmt_err("symbol not found: %s\n", name);
	return a;
}

int hmt_ro_write(void *dst, const void *src, size_t len)
{
	unsigned long start = (unsigned long)dst;
	unsigned long page_start = start & PAGE_MASK;
	unsigned long page_end = PAGE_ALIGN(start + len);
	int npages = (page_end - page_start) >> PAGE_SHIFT;
	int ret;

	if (!hmt_set_memory_rw || !hmt_set_memory_ro)
		return -EOPNOTSUPP;

	ret = hmt_set_memory_rw(page_start, npages);
	if (ret) {
		hmt_err("set_memory_rw(%lx,%d) failed: %d\n", page_start, npages, ret);
		return ret;
	}

	memcpy(dst, src, len);

	ret = hmt_set_memory_ro(page_start, npages);
	if (ret)
		hmt_err("set_memory_ro(%lx,%d) failed: %d\n", page_start, npages, ret);

	return ret;
}

int hmt_resolve_syms(void)
{
	int ret;

	ret = hmt_bootstrap();
	if (ret)
		return ret;

	hmt_set_memory_rw = sym("set_memory_rw");
	hmt_set_memory_ro = sym("set_memory_ro");
	if (!hmt_set_memory_rw || !hmt_set_memory_ro) {
		hmt_err("set_memory_rw/ro unavailable, cannot patch rodata\n");
		return -ENOENT;
	}

	hmt_sym.smap_gather_stats = sym("smap_gather_stats");
	hmt_sym.__show_smap = sym("__show_smap");
	hmt_sym.show_vma_header_prefix = sym("show_vma_header_prefix");
	hmt_sym.seq_pad = sym("seq_pad");
	hmt_sym.thp_orders = sym("__thp_vma_allowable_orders");

	hmt_sym.maps_seq = sym("proc_pid_maps_op");
	hmt_sym.smaps_seq = sym("proc_pid_smaps_op");

	if (!hmt_sym.maps_seq || !hmt_sym.smaps_seq) {
		hmt_err("proc maps seq_operations not found, refusing to hook\n");
		return -ENOENT;
	}
	if (!hmt_sym.smap_gather_stats || !hmt_sym.__show_smap ||
	    !hmt_sym.show_vma_header_prefix) {
		hmt_err("task_mmu helpers missing, refusing to hook\n");
		return -ENOENT;
	}
	/* seq_pad 缺失不影响正确性，只是排版退化，这里只告警 */
	if (!hmt_sym.seq_pad)
		hmt_err("seq_pad not found; falling back to single space\n");
	if (!hmt_sym.thp_orders)
		hmt_err("__thp_vma_allowable_orders not found; THPeligible will be 0\n");

	hmt_info("symbols resolved: maps_seq=%px smaps_seq=%px\n",
		 hmt_sym.maps_seq, hmt_sym.smaps_seq);
	return 0;
}
