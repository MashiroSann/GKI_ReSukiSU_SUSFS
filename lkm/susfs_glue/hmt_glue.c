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
#include <linux/uaccess.h>
#include <linux/file.h>
#include <linux/kprobes.h>
#include <asm/unistd.h>

#include "susfs_log.h"
#include "symbol_resolver.h"
#include "susfs_hooks.h"
#include "susfs_fp_hook.h"
#include "hmt_glue.h"

bool hmt_enabled = true;
module_param_named(hmt_enabled, hmt_enabled, bool, 0644);
MODULE_PARM_DESC(hmt_enabled, "hide_memory_traces: mask anonymous executable VMAs as ART jit-cache");

/* 分项开关（二分用）：anon-exec 伪装 / smaps 伪块 / write 关键词过滤各自可关 */
bool hmt_fake_exec = true;
module_param_named(hmt_fake_exec, hmt_fake_exec, bool, 0644);
MODULE_PARM_DESC(hmt_fake_exec, "hide_memory_traces: fake anonymous executable VMAs as jit-cache");

bool hmt_smap_fake = true;
module_param_named(hmt_smap_fake, hmt_smap_fake, bool, 0644);
MODULE_PARM_DESC(hmt_smap_fake, "hide_memory_traces: fake the smaps block for those VMAs");

bool hmt_write_kw = true;
module_param_named(hmt_write_kw, hmt_write_kw, bool, 0644);
MODULE_PARM_DESC(hmt_write_kw, "hide_memory_traces: scrub lsposed keywords on pipe writes");

bool hmt_debug;
module_param_named(hmt_debug, hmt_debug, bool, 0644);
MODULE_PARM_DESC(hmt_debug, "hide_memory_traces: print fake-line arguments (debug)");

/* ART jit-cache 的 r-xs 代码段 pgoff：原生布局是数据段 pgoff 0、代码段
 * pgoff 0x02000000，伪装的是代码段，跟它一致 */
#define HMT_WBUF_PGOFF		0x02000000ULL
/* 找不到真实 jit-cache 时的兜底 inode */
#define HMT_FAKE_INO		0x40000UL

/*
 * 6.12 的 show_smap 用的是 (val) >> 10：Size/PageSize 传进去的都是字节数。
 * 5.10 那版宏是 << (PAGE_SHIFT - 10)，只适用于以页为单位的计数；用在这里
 * 会把值放大 4 倍（实测 smaps 里伪段 Size 变成 7766016 kB 而不是 1896 kB）。
 */
#define SEQ_PUT_DEC(str, val) \
	seq_put_decimal_ull_width(m, str, (val) >> 10, 8)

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
static bool hmt_write_armed __read_mostly;

/* 只读状态给 WebUI 看；真正的开关仍是 hmt_enabled 模块参数 */
module_param_named(hmt_ready, hmt_ready, bool, 0444);
MODULE_PARM_DESC(hmt_ready, "hide_memory_traces core ready (read-only)");
module_param_named(hmt_write_armed, hmt_write_armed, bool, 0444);
MODULE_PARM_DESC(hmt_write_armed, "hide_memory_traces write keyword filter armed (read-only)");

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
	if (!hmt_ready || !hmt_enabled || !hmt_fake_exec)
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

static bool hmt_jitcache_kind(const struct file *file, bool *zygote)
{
	const struct dentry *dentry = file->f_path.dentry;
	unsigned int len = dentry->d_name.len;

	/* "memfd:jit-cache" 15 字节；"memfd:jit-zygote-cache" 22 字节 */
	if (len == 15 && !memcmp(dentry->d_name.name, "memfd:jit-cache", 15)) {
		*zygote = false;
		return true;
	}
	if (len == 22 && !memcmp(dentry->d_name.name, "memfd:jit-zygote-cache", 22)) {
		*zygote = true;
		return true;
	}
	return false;
}

/*
 * 复用本进程真实 jit-cache 的 inode：让伪段在观测面上是同一个 inode
 * 的另一段窗口，distinct inode 计数不会异常。优先应用自己的
 * memfd:jit-cache；没有时退回 zygote 的 memfd:jit-zygote-cache，
 * 名字也相应换成 dalvik-zygote-jit-code-cache。
 * 6.12 没有 mm->mmap / vm_next，用 maple tree 迭代器；调用点都在
 * procfs 读路径上，maps 侧持 rcu_read_lock、smaps 侧持 mmap_read_lock。
 */
static unsigned long hmt_real_jit_ino(const struct vm_area_struct *vma,
				      bool *zygote)
{
	struct vma_iterator vmi;
	struct vm_area_struct *v;
	unsigned long zygote_ino = 0;

	*zygote = false;
	if (!vma->vm_mm)
		return 0;

	vma_iter_init(&vmi, vma->vm_mm, 0);
	for_each_vma(vmi, v) {
		bool z;

		if (!v->vm_file)
			continue;
		if (!hmt_jitcache_kind(v->vm_file, &z))
			continue;
		if (!z)
			return file_inode(v->vm_file)->i_ino;
		if (!zygote_ino)
			zygote_ino = file_inode(v->vm_file)->i_ino;
	}
	if (zygote_ino) {
		*zygote = true;
		return zygote_ino;
	}
	return 0;
}

/*
 * 伪 jit-cache 段在 maps/smaps 里的 flags 视图，逐位对齐真机 r-xs 段：
 * rd ex sh mr mw me ms。不再从原 vma 的 vm_flags 派生，避免把
 * VM_ACCOUNT / VM_SOFTDIRTY 这类真实位带进 VmFlags 输出。
 */
static vm_flags_t hmt_fake_vm_flags(const struct vm_area_struct *vma)
{
	(void)vma;
	return VM_READ | VM_EXEC | VM_SHARED | VM_MAYREAD |
	       VM_MAYWRITE | VM_MAYEXEC | VM_MAYSHARE;
}

/*
 * 同 inode 的每个伪段 pgoff 各不相同（避免多个伪段 (inode,pgoff) 完全
 * 一样被计数类检测器抓住）。偏移仍落在真 jit-cache 代码半区
 * [0x2000000, 0x4000000) 内，保证 pgoff+size 不超过真实 memfd 大小。
 */
static unsigned long long hmt_fake_pgoff(const struct vm_area_struct *vma)
{
	unsigned long long pages =
		((unsigned long long)vma->vm_start >> PAGE_SHIFT) & 0x1FFULL;

	return HMT_WBUF_PGOFF + (pages << PAGE_SHIFT);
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
	vm_flags_t flags = hmt_fake_vm_flags(vma);
	unsigned long long pgoff = hmt_fake_pgoff(vma);
	const char *name = "[anon_shmem:dalvik-jit-code-cache]";
	unsigned long ino;
	bool zygote = false;
	size_t line_start = m->count;

	ino = hmt_real_jit_ino(vma, &zygote);
	if (!ino) {
		ino = HMT_FAKE_INO;
	} else if (zygote) {
		name = "[anon_shmem:dalvik-zygote-jit-code-cache]";
	}

	if (hmt_debug)
		pr_info("hmt dbg: start=%lx end=%lx vm_flags=%lx flags=%lx pgoff=%llx dev=%u ino=%lx\n",
			(unsigned long)vma->vm_start, (unsigned long)vma->vm_end,
			(unsigned long)vma->vm_flags, (unsigned long)flags,
			pgoff, (unsigned)MKDEV(0, 1), ino);

	/* 自己拼行头（与 show_vma_header_prefix 同格式）：
	 * 实测内核的 show_vma_header_prefix 在拿到 flags=0x1000fd /
	 * pgoff=0x2000000 / dev=1 / ino 时却打出 ---p 00:00 0，原因未明；
	 * 这里绕开该函数，直接用 seq_printf 打同一格式。 */
	seq_printf(m, "%08lx-%08lx %c%c%c%c %08llx %02x:%02x %lu ",
		   (unsigned long)vma->vm_start, (unsigned long)vma->vm_end,
		   (flags & VM_READ) ? 'r' : '-',
		   (flags & VM_WRITE) ? 'w' : '-',
		   (flags & VM_EXEC) ? 'x' : '-',
		   (flags & VM_MAYSHARE) ? 's' : 'p',
		   pgoff,
		   (unsigned int)MAJOR(MKDEV(0, 1)),
		   (unsigned int)MINOR(MKDEV(0, 1)),
		   ino);
	/* 对齐内核 show_vma_header_prefix()：seq_setwidth(72) + 一次 seq_pad，
	 * 名字从第 73 列开始。必须用有界循环：seq 缓冲写满时 seq_putc 不再
	 * 前进，若按 m->count < pad_to 无界循环会死循环（0cc99cc 卡死的根因）。 */
	while (m->count < line_start + 73 && m->count < m->size)
		seq_putc(m, ' ');
	seq_puts(m, name);
	seq_putc(m, '\n');
}

/*
 * ---- LSPosed 关键词过滤 ----
 *
 * LSPosed 在 zygote 里加载后，org.lsposed.* 类名随 fork 留进每个 app 的
 * dalvik 堆。Duck 等检测器读 /proc/self/maps 找 dalvik-* space 区，再用
 * write(pipe_fd, addr, len) 把堆内容搬进 pipe 扫描（PipeMemoryReader）。
 * 这里在 write 系统调用上过滤：源 buffer 落在 dalvik 区时，把内容里的
 * LSPosed 关键词等长改写后再交给 pipe。只改 pipe 里的副本，不动原内存。
 */
struct hmt_kw {
	const char *s;
	unsigned int len;
};

static const struct hmt_kw hmt_kw[] = {
	{ "lsposed",                sizeof("lsposed") - 1 },
	{ "org.lsposed",            sizeof("org.lsposed") - 1 },
	{ "de.robv.android.xposed", sizeof("de.robv.android.xposed") - 1 },
	{ "xposedbridge",           sizeof("xposedbridge") - 1 },
	{ "handlehookedmethod",     sizeof("handlehookedmethod") - 1 },
	{ "lsplant",                sizeof("lsplant") - 1 },
	{ "libxposed",              sizeof("libxposed") - 1 },
	{ "edxposed",               sizeof("edxposed") - 1 },
	{ "lspatch",                sizeof("lspatch") - 1 },
	{ "lsposed-bridge",         sizeof("lsposed-bridge") - 1 },
	{ "lsphooker_",             sizeof("lsphooker_") - 1 },
	{ "lsphooker",              sizeof("lsphooker") - 1 },
	/* 放最后：让 xposedbridge / de.robv.android.xposed 先于它匹配 */
	{ "xposed",                 sizeof("xposed") - 1 },
};

static inline char hmt_lc(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* 大小写不敏感地把命中的关键词整段改成 0x01；返回是否改过 */
static bool hmt_scrub_keywords(char *buf, size_t len)
{
	bool changed = false;
	size_t i;

	for (i = 0; i < len; i++) {
		unsigned int k;

		for (k = 0; k < ARRAY_SIZE(hmt_kw); k++) {
			unsigned int n = hmt_kw[k].len;
			unsigned int j;

			if (i + n > len)
				continue;
			for (j = 0; j < n; j++)
				if (hmt_lc(buf[i + j]) != hmt_kw[k].s[j])
					break;
			if (j != n)
				continue;
			memset(buf + i, 0x01, n);
			changed = true;
			i += n - 1;
			break;
		}
	}
	return changed;
}

static bool hmt_vma_is_dalvik(unsigned long addr)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	bool ok = false;

	if (!mm)
		return false;
	if (!mmap_read_trylock(mm))
		return false;
	vma = find_vma(mm, addr);
#ifdef CONFIG_ANON_VMA_NAME
	/* find_vma 返回“首个 vm_end > addr”的 VMA，不保证 addr 在它里面 */
	if (vma && addr >= vma->vm_start && vma->anon_name &&
	    strncmp(vma->anon_name->name, "dalvik-", 7) == 0)
		ok = true;
#endif
	mmap_read_unlock(mm);
	return ok;
}

#define HMT_WRITE_MAX	(64 * 1024)

/* AArch32 syscall 表里 write 是 4（arch/arm/tools/syscall.tbl），
 * 与原生 __NR_write 不同号，必须分别写清 */
#define HMT_COMPAT_NR_WRITE	4

static susfs_syscall_fn_t hmt_orig_write;
static susfs_syscall_fn_t hmt_orig_write_compat;

/*
 * write 的公共实现：fd/ubuf/count 由两个入口按各自 ABI 取好，
 * regs 原样传给 orig()（它自己从 regs 读参数）。
 * 原生与 compat 各有一条 orig 槽，wrapper 传入对应的那条。
 */
static long __nocfi noinline hmt_write_do(const struct pt_regs *regs,
					  susfs_syscall_fn_t orig,
					  int fd, unsigned long ubuf,
					  size_t count)
{
	struct fd f;
	char *tmp;
	loff_t pos;
	long ret;

	if (!orig)
		return -ENOSYS;
	if (!hmt_enabled || !hmt_write_kw || !count || count > HMT_WRITE_MAX)
		return orig(regs);

	f = fdget(fd);
	if (fd_empty(f))
		return orig(regs);
	if (!S_ISFIFO(file_inode(fd_file(f))->i_mode)) {
		fdput(f);
		return orig(regs);
	}
	if (!hmt_vma_is_dalvik(ubuf)) {
		fdput(f);
		return orig(regs);
	}

	tmp = kmalloc(count, GFP_KERNEL);
	if (!tmp) {
		fdput(f);
		return orig(regs);
	}
	if (copy_from_user(tmp, (const void __user *)ubuf, count)) {
		kfree(tmp);
		fdput(f);
		return orig(regs);
	}
	if (!hmt_scrub_keywords(tmp, count)) {
		kfree(tmp);
		fdput(f);
		return orig(regs);
	}

	/* FIFO 是 stream fd：原生 sys_write 对 stream 也不回写 f_pos，
	 * 所以这里用 fdget（非 fdget_pos）+ 本地 pos 即可；
	 * 若以后放宽 S_ISFIFO 判断，必须改回 fdget_pos 并写回 f_pos。 */
	pos = fd_file(f)->f_pos;
	ret = kernel_write(fd_file(f), tmp, count, &pos);
	fdput(f);
	kfree(tmp);
	return ret;
}

static long __nocfi noinline hmt_write_wrap(const struct pt_regs *regs)
{
	return hmt_write_do(regs, READ_ONCE(hmt_orig_write),
			    (int)regs->regs[0], regs->regs[1],
			    (size_t)regs->regs[2]);
}

static long __nocfi noinline hmt_write_wrap_compat(const struct pt_regs *regs)
{
	/* compat 参数是 32 位，先截断再进入公共实现 */
	return hmt_write_do(regs, READ_ONCE(hmt_orig_write_compat),
			    (int)(u32)regs->regs[0],
			    (unsigned long)(u32)regs->regs[1],
			    (size_t)(u32)regs->regs[2]);
}

static struct susfs_fp_hook hmt_write_hook = {
	.nr = __NR_write,
	.nr_compat = HMT_COMPAT_NR_WRITE,
	.name = "hmt/write",
	.sym = "__arm64_sys_write",
	.wrapper = hmt_write_wrap,
	.wrapper_compat = hmt_write_wrap_compat,
	.orig_slot = &hmt_orig_write,
	.orig_slot_compat = &hmt_orig_write_compat,
};

static struct susfs_hook hmt_write_reg = {
	.owner = "hmt",
	.name = "hmt/write",
	.target = SUSFS_HOOK_TARGET_FP,
	.fp = &hmt_write_hook,
};

/* 伪 jit-cache 段：对齐真机 r-xs 段——驻留页全记 Shared_Dirty，
 * Private_* / Shared_Clean / Anonymous / Swap 归零，Pss_Dirty 跟 Pss 一致。 */
static void hmt_fake_memfd_smap(struct hmt_mss *mss)
{
	unsigned long resident = mss->shared_clean + mss->shared_dirty +
				 mss->private_clean + mss->private_dirty;

	mss->shared_dirty = resident;
	mss->shared_clean = 0;
	mss->private_dirty = 0;
	mss->private_clean = 0;
	mss->anonymous = 0;
	mss->anonymous_thp = 0;
	mss->swap = 0;
	mss->swap_pss = 0;
	mss->pss_dirty = mss->pss;
	/* 伪段是 shmem 文件映射：PSS 归属从 anon 挪到 shmem（smaps_rollup 会打印） */
	mss->pss_shmem += mss->pss_anon;
	mss->pss_anon = 0;
}

/*
 * smaps_rollup 的合计走 smap_gather_stats() 逐个 VMA 累加，不走
 * proc_pid_smaps_op 的 show 包装。挂一个 kretprobe：每个 VMA 累加完，
 * 算出这个 VMA 对累加器的贡献（after - before），只把这份贡献做
 * hmt_fake_memfd_smap 变换再加回去，这样 rollup 的字段与伪 smaps 块
 * 求和一致（Anonymous、Private 与 Shared 系列等不再出现差额），也不会误改
 * 之前其它 VMA 的累计值。
 * 设备上 smap_gather_stats 的签名是 (vma, mss, last_vma_end)，
 * hmt_show_smap_full() 已经用同样两个参数调通过它。
 */
struct hmt_gather_args {
	struct vm_area_struct *vma;
	struct hmt_mss *mss;
	struct hmt_mss before;
	bool fake;
};

static void hmt_mss_delta(const struct hmt_mss *before, const struct hmt_mss *after,
			  struct hmt_mss *delta)
{
	const unsigned long *b = (const unsigned long *)before;
	const unsigned long *a = (const unsigned long *)after;
	unsigned long *d = (unsigned long *)delta;
	unsigned long i;

	for (i = 0; i < sizeof(struct hmt_mss) / sizeof(unsigned long); i++)
		d[i] = a[i] - b[i];
}

static void hmt_mss_apply_delta(struct hmt_mss *acc, const struct hmt_mss *before,
				const struct hmt_mss *contrib)
{
	unsigned long *x = (unsigned long *)acc;
	const unsigned long *b = (const unsigned long *)before;
	const unsigned long *c = (const unsigned long *)contrib;
	unsigned long i;

	for (i = 0; i < sizeof(struct hmt_mss) / sizeof(unsigned long); i++)
		x[i] = b[i] + c[i];
}

static int hmt_gather_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct hmt_gather_args *a = (struct hmt_gather_args *)ri->data;

	a->vma = (struct vm_area_struct *)regs->regs[0];
	a->mss = (struct hmt_mss *)regs->regs[1];
	a->fake = a->vma && a->mss && hmt_fake_memfd(a->vma);
	if (a->fake)
		memcpy(&a->before, a->mss, sizeof(a->before));
	return 0;
}

static int hmt_gather_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct hmt_gather_args *a = (struct hmt_gather_args *)ri->data;
	struct hmt_mss delta;

	if (!a->fake)
		return 0;
	hmt_mss_delta(&a->before, a->mss, &delta);
	hmt_fake_memfd_smap(&delta);
	hmt_mss_apply_delta(a->mss, &a->before, &delta);
	return 0;
}

static struct kretprobe hmt_gather_rp = {
	.kp.symbol_name = "smap_gather_stats",
	.entry_handler = hmt_gather_entry,
	.handler = hmt_gather_ret,
	.data_size = sizeof(struct hmt_gather_args),
	.maxactive = 64,
};
static bool hmt_gather_rp_armed;

static void hmt_emit_fake_vmflags(struct seq_file *m, struct vm_area_struct *vma)
{
	vm_flags_t f = hmt_fake_vm_flags(vma);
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

	hmt_show_fake_memfd(m, vma);

	/* 伪段是匿名 exec VMA（vm_file/vm_ops 均为 NULL，无 VM_PAD 位）：
	 * VMA_PAD_START(vma)==vm_end；vma_kernel_pagesize/vma_mmu_pagesize
	 * 在这种 VMA 上也等于 PAGE_SIZE，所以此处常量与原生 show_smap 等价。 */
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
	int rc;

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

	rc = register_kretprobe(&hmt_gather_rp);
	if (rc < 0) {
		pr_warn("smaps_rollup gather kretprobe not installed (%d)\n", rc);
	} else {
		hmt_gather_rp_armed = true;
		SUSFS_LOGI("hmt: smaps_rollup gather hook armed\n");
	}

	rc = susfs_hook_register(&hmt_write_reg);
	if (rc < 0) {
		pr_warn("write keyword filter not installed (%d)\n", rc);
	} else {
		hmt_write_armed = true;
		SUSFS_LOGI("hmt: write keyword filter armed\n");
	}

	SUSFS_LOGI("hmt: ready (enabled=%d)\n", hmt_enabled);
	return 0;
}

void hmt_glue_exit(void)
{
	if (hmt_gather_rp_armed) {
		unregister_kretprobe(&hmt_gather_rp);
		hmt_gather_rp_armed = false;
	}
	if (hmt_write_reg.backend != SUSFS_HOOK_BACKEND_NONE)
		susfs_hook_unregister(&hmt_write_reg);
	hmt_write_armed = false;
}
