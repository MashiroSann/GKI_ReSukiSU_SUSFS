// SPDX-License-Identifier: GPL-2.0
/*
 * hide_memory_traces —— 可加载模块入口。
 *
 * 与源码补丁版的区别：不改 fs/proc/task_mmu.c，不随内核 Image 分发；
 * 由 KernelSU 模块在开机时 insmod，停用只需 rmmod。
 */
#include "hmt.h"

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
	hmt_info("unloaded\n");
}

module_init(hmt_init);
module_exit(hmt_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("hide_memory_traces: mask anonymous executable VMAs as ART jit-cache");
MODULE_VERSION(HMT_VERSION);
