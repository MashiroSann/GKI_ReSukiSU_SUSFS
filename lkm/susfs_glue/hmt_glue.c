// SPDX-License-Identifier: GPL-2.0
/*
 * hmt_glue.c —— hide_memory_traces 移植进 susfs_guard_lkm
 *
 * 为什么放在 SUSFS 里而不是单独一个 .ko：
 *   SUSFS 的中心层已经用 TABLE 后端（ksu_patch_text）替换了
 *   proc_pid_maps_op->show 和 proc_pid_smaps_op->show，并保存了原函数指针。
 *   我们只要在它那两个 wrapper 里插一层判定，就复用了整套已验证的机制，
 *   不需要自己解决「arm64 上怎么改 .rodata」这个坑（set_memory_rw 拒绝、
 *   vmap 拿到无效 page、__pa_symbol 别名页只读，三条路都试过并失败）。
 *
 * 与 SUS_MAP 的关系：
 *   sus_map_hide_vma() 判的是有 vm_file 的映射（按 inode 命中规则隐藏整行）；
 *   hmt_fake_memfd() 判的是无 vm_file 的匿名可执行段（改写成年 ART jit-cache）。
 *   两者判定面互斥，同一 VMA 不会同时命中。
 *
 * 开关：
 *   hmt_enabled 模块参数，默认 1。关掉时 wrapper 直接透传，行为与原生 SUSFS 一致。
 */
#define pr_fmt(fmt) "susfs_guard_lkm: hmt: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/kdev_t.h>
#include <linux/huge_mm.h>
#include <linux/pagemap.h>
#include <linux/sched.h>
#include <linux/string.h>

#include "susfs_log.h"
#include "symbol_resolver.h"
#include "hmt_glue.h"

bool hmt_enabled = true;
module_param_named(hmt_enabled, hmt_enabled, bool, 0644);
MODULE_PARM_DESC(hmt_enabled, "hide_memory_traces: mask anonymous executable VMAs as ART jit-cache");

/* ART jit-cache 的 r-xs 代码段 pgoff：原生布局是数据段 pgoff 0、代码段
 * pgoff 0x02000000，伪装的是代码段，跟它一致 */
#define HMT_WBUF_PGOFF		0x02000000ULL
/* 找不到真实 jit-cache 时的兜底 inode */
#define HMT_FAKE_INO		0x40000UL

#define SEQ_PUT_DEC(str, val) \
	seq_put_decimal_ull_width(m, str, (val) << (PAGE_SHIFT - 10), 8)

/*
 * 6.12 的 struct mem_size_stats 副本。
 * 该类型是 fs/proc/task_mmu.c 私有，模块 include 不到；
 * 字段顺序必须与目标内核严格一致，否则记账整体错位。
 */
struct hmt_mss {
	unsigned long resident;
	unsigned long shared_clean;
	unsigned long shared_dirty;
	unsigned long private_clean;
	unsigned long private_dirty;
	unsigned long referenced;
	unsigned long anonymous;
	unsigned long lazyfree;
	unsigned long anonymous_thp;
	unsigned long shmem_thp;
	unsigned long file_thp;
	unsigned long swap;
	unsigned long swap_shared;
	unsigned long writeback;
	unsigned long same;
	unsigned long huge;
	unsigned long shared_hugetlb;
	unsigned long private_hugetlb;
	unsigned long ksm;
	u64 pss;
	u64 pss_anon;
	u64 pss_file;
	u64 pss_shmem;
	u64 pss_dirty;
	u64 pss_locked;
	u64 swap_pss;
};

static void (*fn_show_vma_header_prefix)(struct seq_file *m, unsigned long start,
					 unsigned long end, vm_flags_t flags,
					 unsigned long pgoff, dev_t dev,
					 unsigned long ino);
static void (*fn_smap_gather_stats)(struct vm_area_struct *vma,
				    struct hmt_mss *mss,
				    unsigned long last_vma_end);
static void (*fn___show_smap)(struct seq_file *m, const struct hmt_mss *mss,
			      bool rollup_mode);
static void (*fn_seq_pad)(struct seq_file *m, char c);
static unsigned long (*fn_thp_orders)(struct vm_area_struct *vma,
				      vm_flags_t flags, unsigned int tva_flags,
				      unsigned long orders);

static bool hmt_ready __read_mostly;

/* ---------------------------------------------------------------- 判定 */

/* 本应始终与文件内容一致的代码页：文件映射 + 可执行 + 只读挂载 */
static bool hmt_is_code_vma(const struct vm_area_struct *vma)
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
	if (!hmt_ready || !hmt_enabled)
		return false;
	if (!vma)
		return false;
	if ((unsigned long)vma < PAGE_SIZE)	/* single_open() 的 sentinel */
		return false;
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
 * 6.12 没有 mm->mmap / vm_next，用 maple tree 迭代器；调用点都在
 * procfs 读路径上，maps 侧持 rcu_read_lock、smaps 侧持 mmap_read_lock。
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

static unsigned long hmt_fake_ino(const struct vm_area_struct *vma)
{
	unsigned long ino = hmt_real_jit_ino(vma);

	return ino ? ino : HMT_FAKE_INO;
}

/* ---------------------------------------------------------------- 输出 */

/*
 * 打印一条伪 memfd 的 maps 行。
 * 形态对齐真实 ART jit-cache 的 r-xs 段：保留 VM_EXEC、去掉写权限并置
 * 共享位，名字带 (deleted)。旧版输出的 rw-s 是任何真实 jit-cache 都
 * 不会出现的组合，逐行比对 maps 的检测器（chunqiu 等）会据此走异常分支。
 */
void __nocfi hmt_show_fake_memfd(struct seq_file *m,
				 const struct vm_area_struct *vma)
{
	vm_flags_t flags = (vma->vm_flags & ~(VM_WRITE | VM_MAYWRITE)) |
			   VM_SHARED | VM_MAYSHARE;

	fn_show_vma_header_prefix(m, vma->vm_start, vma->vm_end, flags,
				  HMT_WBUF_PGOFF, MKDEV(0, 1),
				  hmt_fake_ino(vma));
	if (fn_seq_pad)
		fn_seq_pad(m, ' ');
	else
		seq_putc(m, ' ');
	seq_puts(m, "/memfd:jit-cache (deleted)");
	seq_putc(m, '\n');
}

/*
 * ---- Duck Detector 的 ART 堆视图 ----
 *
 * Duck 的 LSPosed heap 探针先读 /proc/self/maps，按 6 个 dalvik-* space
 * 名字挑候选区，再逐页读内容找 org.lsposed.* 字符串。把 Duck 进程看到的
 * 这些区名去掉 "dalvik-" 前缀，候选区匹配就为空，整段扫描直接跳过。
 * 只在 comm 是 Duck（com.eltavine*）的进程里做。
 */
static bool hmt_is_dalvik_space_name(const char *name)
{
	return strstr(name, "dalvik-main space") ||
	       strstr(name, "dalvik-data space") ||
	       strstr(name, "dalvik-large object space") ||
	       strstr(name, "dalvik-alloc space") ||
	       strstr(name, "dalvik-zygote space") ||
	       strstr(name, "dalvik-free list large object space");
}

#ifdef CONFIG_ANON_VMA_NAME
bool __nocfi hmt_mask_dalvik_region(struct seq_file *m,
				    struct vm_area_struct *vma)
{
	struct anon_vma_name *an = vma->anon_name;
	const char *name;

	if (!hmt_ready || !hmt_enabled)
		return false;
	if (strncmp(current->comm, "com.eltavine", 12) != 0)
		return false;
	if (!an)
		return false;
	name = an->name;
	if (strncmp(name, "dalvik-", 7) != 0)
		return false;
	if (!hmt_is_dalvik_space_name(name))
		return false;

	fn_show_vma_header_prefix(m, vma->vm_start, vma->vm_end, vma->vm_flags,
				  vma->vm_pgoff, 0, 0);
	if (fn_seq_pad)
		fn_seq_pad(m, ' ');
	else
		seq_putc(m, ' ');
	seq_puts(m, "[anon:");
	seq_puts(m, name + 7);	/* 跳过 "dalvik-" */
	seq_puts(m, "]\n");
	return true;
}
#else
bool __nocfi hmt_mask_dalvik_region(struct seq_file *m,
				    struct vm_area_struct *vma)
{
	return false;
}
#endif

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
static void hmt_adjust_code_smap(struct hmt_mss *mss)
{
	unsigned long dirty;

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

static void hmt_emit_fake_vmflags(struct seq_file *m, struct vm_area_struct *vma)
{
	/* 与 maps 侧同一套 flags：r-xs，带 ex / me，不带 wr / mw。
	 * 顺序按 bit 位，与内核原生 mnemonics 数组一致。 */
	vm_flags_t f = (vma->vm_flags & ~(VM_WRITE | VM_MAYWRITE)) |
		       VM_SHARED | VM_MAYSHARE;
	static const struct {
		vm_flags_t bit;
		const char *name;
	} mn[] = {
		{ VM_READ, "rd" },    { VM_WRITE, "wr" },    { VM_EXEC, "ex" },
		{ VM_SHARED, "sh" },  { VM_MAYREAD, "mr" },  { VM_MAYWRITE, "mw" },
		{ VM_MAYEXEC, "me" }, { VM_MAYSHARE, "ms" },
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

/*
 * 完整输出一条伪 memfd 的 smaps 块。
 * 不能走原 show_smap —— 那条路会把 header/VmFlags 按真实 vm_flags 打出来。
 * 这里自己 gather + 记账 + 打印，等价于源码内建版对 hmt_fake_memfd 段做的处理。
 */
int __nocfi hmt_show_smap_full(struct seq_file *m,
			       struct vm_area_struct *vma)
{
	struct hmt_mss mss = {};
	unsigned long orders = 0;

	if (!fn_smap_gather_stats || !fn___show_smap || !fn_show_vma_header_prefix)
		return -EOPNOTSUPP;

	if (!vma_pages(vma))
		return 0;

	fn_smap_gather_stats(vma, &mss, 0);
	hmt_fake_memfd_smap(&mss);
	hmt_adjust_code_smap(&mss);

	hmt_show_fake_memfd(m, vma);

	SEQ_PUT_DEC("Size:           ", vma->vm_end - vma->vm_start);
	SEQ_PUT_DEC(" kB\nKernelPageSize: ", PAGE_SIZE);
	SEQ_PUT_DEC(" kB\nMMUPageSize:    ", PAGE_SIZE);
	seq_puts(m, " kB\n");

	fn___show_smap(m, &mss, false);

	/* 走 kallsyms 的 __thp_vma_allowable_orders：inline 版本会引用
	 * huge_anon_orders_* 和 transparent_hugepage_flags，那几个都没导出。 */
	if (fn_thp_orders)
		orders = fn_thp_orders(vma, vma->vm_flags,
				       TVA_SMAPS | TVA_ENFORCE_SYSFS,
				       THP_ORDERS_ALL);
	seq_printf(m, "THPeligible:    %8u\n", !!orders);

	hmt_emit_fake_vmflags(m, vma);
	return 0;
}

/* ---------------------------------------------------------------- init */

int hmt_glue_init(void)
{
	fn_show_vma_header_prefix = (void *)find_kernel_symbol_exact("show_vma_header_prefix");
	fn_smap_gather_stats = (void *)find_kernel_symbol_exact("smap_gather_stats");
	fn___show_smap = (void *)find_kernel_symbol_exact("__show_smap");
	fn_seq_pad = (void *)find_kernel_symbol_exact("seq_pad");
	fn_thp_orders = (void *)find_kernel_symbol_exact("__thp_vma_allowable_orders");

	if (!fn_show_vma_header_prefix || !fn_smap_gather_stats || !fn___show_smap) {
		pr_warn("symbols missing (header=%px gather=%px show_smap=%px) - disabled\n",
			fn_show_vma_header_prefix, fn_smap_gather_stats, fn___show_smap);
		return -ENOENT;
	}
	if (!fn_seq_pad)
		pr_warn("seq_pad missing, falling back to single space\n");
	if (!fn_thp_orders)
		pr_warn("__thp_vma_allowable_orders missing, THPeligible will be 0\n");

	hmt_ready = true;
	SUSFS_LOGI("hmt: ready (enabled=%d)\n", hmt_enabled);
	return 0;
}
