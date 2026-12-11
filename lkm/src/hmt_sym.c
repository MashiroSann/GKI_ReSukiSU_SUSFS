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
/* 内核镜像的起止，用于判断目标地址是否落在 KIMAGE 区 */
static unsigned long hmt_stext;
static unsigned long hmt_end;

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
	/*
	 * 【已停用】
	 *
	 * arm64 上改内核 .rodata 的三条路全部走不通，实测记录：
	 *
	 *   1) set_memory_rw(addr,1)                      -> -EINVAL
	 *      change_memory_common() 只接受 core kernel text 区间。
	 *
	 *   2) virt_to_page() + vmap(PAGE_KERNEL)         -> vmap 失败并 dump 内核栈
	 *      .rodata 位于 KIMAGE_VADDR 区，不在 linear map，
	 *      virt_to_page() 拿到的 page 无效。
	 *
	 *   3) __pa_symbol() + __va() 的 linear map 别名   -> 写入触发 fault
	 *      STRICT_KERNEL_RWX 下该别名页同样被标为只读。
	 *      这一条直接把设备写进了无法开机的状态。
	 *
	 * 正确路径只有改 .text 的函数入口（aarch64_insn_patch_text 走 fixmap），
	 * 并用 __vmalloc_node_range + set_memory_x 分配 trampoline。
	 * 在把那条路完整实现并离线验证通过之前，这里一律拒绝写入 ——
	 * 宁可模块加载失败，也不能再碰内核内存。
	 */
	hmt_err("hmt_ro_write disabled (rodata patching unsupported on arm64)\n");
	return -EOPNOTSUPP;
}

int hmt_resolve_syms(void)
{
	int ret;

	ret = hmt_bootstrap();
	if (ret)
		return ret;

	hmt_set_memory_rw = hmt_lookup("set_memory_rw");
	hmt_set_memory_ro = hmt_lookup("set_memory_ro");

	hmt_stext = (unsigned long)hmt_lookup("_stext");
	hmt_end = (unsigned long)hmt_lookup("_end");
	if (!hmt_stext || !hmt_end) {
		hmt_err("_stext/_end unavailable, cannot locate kernel image\n");
		return -ENOENT;
	}
	hmt_info("kernel image: %lx-%lx\n", hmt_stext, hmt_end);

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
