// SPDX-License-Identifier: GPL-2.0
/*
 * 最小 ARM64 函数入口 hook。
 *
 * 只为一件事服务：把 static 的 smap_gather_stats 换成我们的包装，
 * 从而同时修正 smaps 和 smaps_rollup 的记账（rollup 是 static 函数，
 * 通过 single_open 传函数指针，没有可改的全局数据）。
 *
 * 为什么不用 ftrace：目标内核 CONFIG_FUNCTION_TRACER=n，
 * ftrace_direct 这条路不存在。
 *
 * 实现要点：
 *  - 入口改 16 字节（4 条指令）：LDR x16,#8 ; BR x16 ; .quad hook
 *  - 被覆盖的 4 条指令搬到 trampoline，尾部再跳回 target+16
 *  - 覆盖前逐条检查 PC 相对指令（ADRP/ADR/B/BL/B.cond/CBZ/TBZ/LDR-literal），
 *    有命中就拒绝安装 —— 这些指令搬到别处执行会算错地址
 *  - 真正的写入走 aarch64_insn_patch_text，它负责改页属性与 icache 同步
 *  - CONFIG_ARM64_BTI_KERNEL=n，跳转目标不需要 BTI landing pad
 */
#include "hmt.h"

#define HMT_HOOK_INSN_CNT	4
#define HMT_HOOK_SIZE		(HMT_HOOK_INSN_CNT * 4)
#define HMT_TRAMP_SIZE		32

/* LDR x16, #8 */
#define A64_LDR_X16_8		0x58000050U
/* BR x16 */
#define A64_BR_X16		0xD61F0200U

static int (*fn_aarch64_patch)(void *addrs[], u32 insns[], int cnt);
static void *(*fn_module_alloc)(unsigned long size);
static void (*fn_module_memfree)(void *addr);

int hmt_hook_init(void)
{
	fn_aarch64_patch = hmt_lookup("aarch64_insn_patch_text");
	fn_module_alloc = hmt_lookup("module_alloc");
	fn_module_memfree = hmt_lookup("module_memfree");

	if (!fn_aarch64_patch || !fn_module_alloc || !fn_module_memfree) {
		hmt_err("hook backend unavailable (patch=%px alloc=%px free=%px)\n",
			fn_aarch64_patch, fn_module_alloc, fn_module_memfree);
		return -EOPNOTSUPP;
	}
	return 0;
}

/* 这条指令搬到别处执行会算错地址吗 */
static bool hmt_insn_is_pcrel(u32 insn)
{
	/* ADRP / ADR */
	if ((insn & 0x9F000000U) == 0x90000000U)
		return true;
	if ((insn & 0x9F000000U) == 0x10000000U)
		return true;
	/* B / BL */
	if ((insn & 0x7C000000U) == 0x14000000U)
		return true;
	if ((insn & 0x7C000000U) == 0x94000000U)
		return true;
	/* B.cond */
	if ((insn & 0xFF000010U) == 0x54000000U)
		return true;
	/* CBZ / CBNZ */
	if ((insn & 0x7E000000U) == 0x34000000U)
		return true;
	/* TBZ / TBNZ */
	if ((insn & 0x7E000000U) == 0x36000000U)
		return true;
	/* LDR (literal) / LDRSW (literal) */
	if ((insn & 0x3B000000U) == 0x18000000U)
		return true;
	/* LDR (literal, SIMD&FP) */
	if ((insn & 0x3B000000U) == 0x1C000000U)
		return true;
	return false;
}

int hmt_hook_install(struct hmt_hook *h, void *target, void *hook, void **orig)
{
	void *addrs[HMT_HOOK_INSN_CNT];
	u32 saved[HMT_HOOK_INSN_CNT];
	u32 patch[HMT_HOOK_INSN_CNT];
	u32 *tr;
	int i;

	if (!target || !hook || !orig)
		return -EINVAL;
	if (h->installed)
		return -EBUSY;

	memcpy(saved, target, HMT_HOOK_SIZE);
	for (i = 0; i < HMT_HOOK_INSN_CNT; i++) {
		if (hmt_insn_is_pcrel(saved[i])) {
			hmt_err("refuse to hook %px: pc-relative insn at +%d (0x%08x)\n",
				target, i * 4, saved[i]);
			return -EINVAL;
		}
	}

	tr = fn_module_alloc(HMT_TRAMP_SIZE);
	if (!tr) {
		hmt_err("module_alloc(%d) failed\n", HMT_TRAMP_SIZE);
		return -ENOMEM;
	}

	/* trampoline: 原 4 条指令，然后跳回 target+16 */
	memcpy(tr, saved, HMT_HOOK_SIZE);
	tr[4] = A64_LDR_X16_8;
	tr[5] = A64_BR_X16;
	*(u64 *)&tr[6] = (u64)target + HMT_HOOK_SIZE;

	/* 入口: 跳到 hook */
	patch[0] = A64_LDR_X16_8;
	patch[1] = A64_BR_X16;
	*(u64 *)&patch[2] = (u64)hook;

	for (i = 0; i < HMT_HOOK_INSN_CNT; i++)
		addrs[i] = (u8 *)target + i * 4;

	if (fn_aarch64_patch(addrs, patch, HMT_HOOK_INSN_CNT)) {
		hmt_err("aarch64_insn_patch_text(%px) failed\n", target);
		fn_module_memfree(tr);
		return -EIO;
	}

	h->target = target;
	h->hook = hook;
	h->tramp = tr;
	h->installed = true;
	memcpy(h->saved, saved, sizeof(saved));

	*orig = tr;
	hmt_info("hooked %px -> %px (tramp %px)\n", target, hook, tr);
	return 0;
}

void hmt_hook_remove(struct hmt_hook *h)
{
	void *addrs[HMT_HOOK_INSN_CNT];
	int i;

	if (!h || !h->installed)
		return;

	for (i = 0; i < HMT_HOOK_INSN_CNT; i++)
		addrs[i] = (u8 *)h->target + i * 4;

	if (fn_aarch64_patch(addrs, h->saved, HMT_HOOK_INSN_CNT))
		hmt_err("restore %px failed\n", h->target);

	if (h->tramp)
		fn_module_memfree(h->tramp);

	h->tramp = NULL;
	h->installed = false;
	hmt_info("unhooked %px\n", h->target);
}
