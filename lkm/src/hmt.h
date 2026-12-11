/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hide_memory_traces —— LKM 版
 *
 * 把原先编译进 fs/proc/task_mmu.c 的 procfs 视图补丁搬到可加载模块：
 *   - 不修改内核源码，不随 Image 分发
 *   - 只改 seq_operations->show 这个数据指针，不换 file_operations.open
 *
 * 为什么改数据而不是换 open：
 *   pid_maps_open()/pid_smaps_open() 内部都走 do_maps_open() -> proc_maps_open()，
 *   而 do_maps_open 是 static 且被 inline 掉了（kallsyms 里查不到）；
 *   但 proc_maps_open 会把传入的 ops 指针原样存进 seq_file->op，
 *   所以直接替换 proc_pid_maps_op.show / proc_pid_smaps_op.show 即可全局生效。
 *
 * 目标形态（与源码版一致）：
 *   maps     匿名可执行段 ->  rw-s 00000000 00:01 <jit-cache ino> /memfd:jit-cache
 *   smaps    Anonymous/dirty 记账迁移为 clean，VmFlags 同步
 */
#ifndef _HMT_LKM_H
#define _HMT_LKM_H

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/kdev_t.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/set_memory.h>
#include <linux/vmalloc.h>
#include <linux/huge_mm.h>
#include <linux/pagemap.h>
#include <linux/pkeys.h>
#include <linux/version.h>

#define HMT_VERSION		"1.0.1"
#define HMT_TAG			"[hmt-lkm] "

#define hmt_info(fmt, ...)	pr_info(HMT_TAG fmt, ##__VA_ARGS__)
#define hmt_err(fmt, ...)	pr_err(HMT_TAG fmt, ##__VA_ARGS__)

/* ART jit-cache 可写缓冲窗口：pgoff 与原生一致为 0 */
#define HMT_WBUF_PGOFF		0ULL
/* 找不到真实 jit-cache 时的兜底 inode */
#define HMT_FAKE_INO		0x40000UL

/*
 * 6.12 的 struct mem_size_stats 副本。
 * 该结构体是 fs/proc/task_mmu.c 私有类型，模块无法 include，
 * 这里按字段顺序完整复制；布局必须与目标内核一致，否则记账会错位。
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

/* 函数入口 hook 描述 */
struct hmt_hook {
	void *target;
	void *hook;
	u32 *tramp;
	u32 saved[4];
	bool installed;
};

/* 运行时解析到的内核符号（全部走 kallsyms，不依赖 EXPORT） */
struct hmt_syms {
	void (*smap_gather_stats)(struct vm_area_struct *vma,
				  struct hmt_mss *mss, unsigned long last_vma_end);
	void (*__show_smap)(struct seq_file *m, const struct hmt_mss *mss,
			    bool rollup_mode);
	void (*show_vma_header_prefix)(struct seq_file *m, unsigned long start,
				       unsigned long end, vm_flags_t flags,
				       unsigned long pgoff, dev_t dev,
				       unsigned long ino);
	void (*seq_pad)(struct seq_file *m, char c);
	unsigned long (*thp_orders)(struct vm_area_struct *vma, vm_flags_t flags,
				    unsigned int tva_flags, unsigned long orders);
	struct seq_operations *maps_seq;
	struct seq_operations *smaps_seq;
	struct proc_ops *pagemap_ops;
};

extern struct hmt_syms hmt_sym;

/* hmt_sym.c */
int hmt_resolve_syms(void);
int hmt_ro_write(void *dst, const void *src, size_t len);
void *hmt_lookup(const char *name);

/* hmt_core.c */
bool hmt_fake_memfd(const struct vm_area_struct *vma);
bool hmt_is_code_vma(const struct vm_area_struct *vma);
bool hmt_report_file(const struct vm_area_struct *vma);
bool hmt_sus_map_vma(const struct vm_area_struct *vma);
unsigned long hmt_fake_ino(const struct vm_area_struct *vma);
void hmt_show_fake_memfd(struct seq_file *m, const struct vm_area_struct *vma);
void hmt_adjust_smap(struct vm_area_struct *vma, struct hmt_mss *mss);
void hmt_gather(struct vm_area_struct *vma, struct hmt_mss *mss,
		unsigned long last_vma_end);

/* hmt_hook.c */
int hmt_hook_init(void);
int hmt_hook_install(struct hmt_hook *h, void *target, void *hook, void **orig);
void hmt_hook_remove(struct hmt_hook *h);

/* hmt_hooks.c */
int hmt_install_hooks(void);
void hmt_remove_hooks(void);

#endif /* _HMT_LKM_H */
