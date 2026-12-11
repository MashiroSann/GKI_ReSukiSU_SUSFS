/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hide_memory_traces —— LKM 版
 *
 * 把原先编译进 fs/proc/task_mmu.c 的 procfs 视图补丁搬到可加载模块：
 *   - 不修改内核源码，不随 Image 分发
 *   - 通过替换 proc 的 file_operations 挂钩，运行时启用/停用
 *
 * 目标形态（与源码版一致）：
 *   maps     匿名可执行段 ->  rw-s 00000000 00:01 <jit-cache ino> /memfd:jit-cache
 *   smaps    Anonymous/dirty 记账迁移为 clean，VmFlags 同步
 *   rollup   三处累加点同步扣减，SUS_MAP 映射不参与统计
 *   pagemap  PM_FILE 位置位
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
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <linux/kdev_t.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/set_memory.h>
#include <linux/huge_mm.h>
#include <linux/pkeys.h>
#include <linux/version.h>
#include <linux/rmap.h>
#include <linux/swap.h>

#define HMT_VERSION		"1.0.0"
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

/* 运行时解析到的内核符号 */
struct hmt_syms {
	int (*do_maps_open)(struct inode *inode, struct file *file,
			    const struct seq_operations *ops);
	void (*smap_gather_stats)(struct vm_area_struct *vma,
				  struct hmt_mss *mss, unsigned long last_vma_end);
	void (*__show_smap)(struct seq_file *m, const struct hmt_mss *mss,
			    bool show_prot_none);
	void (*show_vma_header_prefix)(struct seq_file *m, unsigned long start,
				       unsigned long end, vm_flags_t flags,
				       unsigned long pgoff, dev_t dev,
				       unsigned long ino);
	struct mm_struct *(*proc_mem_open)(struct inode *inode, unsigned int mode);
	void (*mmdrop)(struct mm_struct *mm);
	struct file_operations *maps_ops;
	struct file_operations *smaps_ops;
	struct file_operations *rollup_ops;
	const struct seq_operations *maps_seq;
	const struct seq_operations *smaps_seq;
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
void hmt_adjust_delta(struct vm_area_struct *vma, struct hmt_mss *mss,
		      const struct hmt_mss *before);

/* hmt_hooks.c */
int hmt_install_hooks(void);
void hmt_remove_hooks(void);

#endif /* _HMT_LKM_H */
