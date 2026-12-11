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
static void *(*hmt_vmap)(struct page **pages, unsigned int count,
			 unsigned long flags, pgprot_t prot);
static void (*hmt_vunmap)(const void *addr);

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
	unsigned long offset = start & ~PAGE_MASK;

	/*
	 * 首选路径：用 vmap 建一个可写别名映射同一张物理页，直接改内容。
	 *
	 * 不能用 set_memory_rw 改 .rodata —— arm64 的 change_memory_common()
	 * 只接受 core kernel text 区间的地址，对 .rodata 直接返回 -EINVAL
	 * （实测：set_memory_rw(ffffffdcd1730000,1) failed: -22）。
	 *
	 * arm64 的 D-cache 是 PIPT，同一物理页经不同虚拟地址访问命中同一
	 * cache line，所以别名写完不需要额外刷 cache；.rodata 不可执行，
	 * 也无需 I-cache 同步。
	 */
	if (hmt_vmap && hmt_vunmap && offset + len <= PAGE_SIZE) {
		struct page *page = virt_to_page((void *)start);

		if (page) {
			void *alias = hmt_vmap(&page, 1, VM_MAP, PAGE_KERNEL);

			if (alias) {
				memcpy((u8 *)alias + offset, src, len);
				hmt_vunmap(alias);
				return 0;
			}
			hmt_err("vmap(%lx) failed, falling back\n", start);
		}
	}

	/* 退化路径：只对 core kernel text 有效 */
	if (!hmt_set_memory_rw || !hmt_set_memory_ro)
		return -EOPNOTSUPP;

	{
		unsigned long page_start = start & PAGE_MASK;
		unsigned long page_end = PAGE_ALIGN(start + len);
		int npages = (page_end - page_start) >> PAGE_SHIFT;
		int ret;

		ret = hmt_set_memory_rw(page_start, npages);
		if (ret) {
			hmt_err("set_memory_rw(%lx,%d) failed: %d\n",
				page_start, npages, ret);
			return ret;
		}

		memcpy(dst, src, len);

		ret = hmt_set_memory_ro(page_start, npages);
		if (ret)
			hmt_err("set_memory_ro(%lx,%d) failed: %d\n",
				page_start, npages, ret);
		return ret;
	}
}

int hmt_resolve_syms(void)
{
	int ret;

	ret = hmt_bootstrap();
	if (ret)
		return ret;

	hmt_set_memory_rw = hmt_lookup("set_memory_rw");
	hmt_set_memory_ro = hmt_lookup("set_memory_ro");
	hmt_vmap = hmt_lookup("vmap");
	hmt_vunmap = hmt_lookup("vunmap");

	if (!hmt_vmap || !hmt_vunmap) {
		hmt_err("vmap/vunmap unavailable, cannot patch rodata\n");
		return -ENOENT;
	}
	if (!hmt_set_memory_rw || !hmt_set_memory_ro)
		hmt_err("set_memory_rw/ro unavailable, vmap path only\n");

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
