// SPDX-License-Identifier: GPL-2.0
/*
 * 符号解析与只读数据改写。
 *
 * kallsyms_lookup_name() 从 5.7 起不再导出，这里用 kprobe 反查它的地址，
 * 再借它解析其余符号。所有目标符号都是 static 或 const，
 * 依赖 CONFIG_KALLSYMS_ALL=y（GKI 6.12 默认开启）。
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

static void *sym(const char *name)
{
	unsigned long a = hmt_kln(name);

	if (!a)
		hmt_err("symbol not found: %s\n", name);
	return (void *)a;
}

/* 供 hooks 查询额外符号；找不到返回 NULL，调用方自行降级 */
void *hmt_lookup(const char *name)
{
	return (void *)hmt_kln(name);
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

	hmt_sym.do_maps_open = sym("do_maps_open");
	hmt_sym.smap_gather_stats = sym("smap_gather_stats");
	hmt_sym.__show_smap = sym("__show_smap");
	hmt_sym.show_vma_header_prefix = sym("show_vma_header_prefix");
	hmt_sym.proc_mem_open = sym("proc_mem_open");
	hmt_sym.mmdrop = sym("mmdrop");

	hmt_sym.maps_ops = sym("proc_pid_maps_operations");
	hmt_sym.smaps_ops = sym("proc_pid_smaps_operations");
	hmt_sym.rollup_ops = sym("proc_pid_smaps_rollup_operations");
	hmt_sym.maps_seq = sym("proc_pid_maps_op");
	hmt_sym.smaps_seq = sym("proc_pid_smaps_op");

	if (!hmt_sym.do_maps_open || !hmt_sym.smaps_seq || !hmt_sym.rollup_ops) {
		hmt_err("core symbols missing, refusing to install hooks\n");
		return -ENOENT;
	}

	hmt_info("symbols resolved (maps_ops=%px smaps_ops=%px rollup_ops=%px)\n",
		 hmt_sym.maps_ops, hmt_sym.smaps_ops, hmt_sym.rollup_ops);
	return 0;
}
