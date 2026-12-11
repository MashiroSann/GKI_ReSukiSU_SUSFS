// SPDX-License-Identifier: GPL-2.0
/*
 * hide_memory_traces —— 可加载模块入口。
 *
 * 与源码补丁版的区别：不改 fs/proc/task_mmu.c，不随内核 Image 分发；
 * 由 KernelSU 模块在开机时 insmod，停用只需 rmmod。
 */
#include "hmt.h"
#include <linux/rcupdate.h>
#include <linux/delay.h>

static int __init hmt_init(void)
{
	int ret;

	hmt_info("v" HMT_VERSION " loading on kernel %u.%u.%u\n",
		 (LINUX_VERSION_CODE >> 16) & 0xff,
		 (LINUX_VERSION_CODE >> 8) & 0xff,
		 LINUX_VERSION_CODE & 0xff);

	ret = hmt_resolve_syms();
	if (ret) {
		hmt_err("symbol resolution failed: %d\n", ret);
		return ret;
	}

	ret = hmt_install_hooks();
	if (ret) {
		hmt_err("hook installation failed: %d\n", ret);
		return ret;
	}

	hmt_info("v" HMT_VERSION " ready\n");
	return 0;
}

static void __exit hmt_exit(void)
{
	hmt_remove_hooks();

	/*
	 * 指针已经换回原函数，但此刻仍可能有 CPU 停在 hmt_show_map/hmt_show_smap
	 * 里继续往下跑。maps 读路径在 rcu_read_lock 保护下，synchronize_rcu()
	 * 能把这类在途读者等干净；smaps 读路径持的是 mmap_read_lock，没有对应的
	 * 全局屏障，只能再给一段宽限期。
	 *
	 * 残余风险：极端时序下仍可能踩到已卸载的代码。停用本模块的推荐做法是
	 * 在管理器里禁用后重启，而不是热 rmmod。
	 */
	synchronize_rcu();
	msleep(100);

	hmt_info("unloaded\n");
}

module_init(hmt_init);
module_exit(hmt_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("hide_memory_traces: mask anonymous executable VMAs as ART jit-cache");
MODULE_VERSION(HMT_VERSION);
