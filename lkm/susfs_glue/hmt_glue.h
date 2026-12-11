/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hmt_glue.h —— hide_memory_traces 在 susfs_guard_lkm 内的接口。
 *
 * 只在两个地方被调用：
 *   sus_map_show_map_wrap()   —— maps 的 seq_operations.show
 *   sus_map_show_smap_wrap()  —— smaps 的 seq_operations.show
 */
#ifndef _HMT_GLUE_H
#define _HMT_GLUE_H

#include <linux/types.h>

struct seq_file;
struct vm_area_struct;

extern bool hmt_enabled;

int hmt_glue_init(void);

/* 这个 VMA 是不是要伪装成 ART jit-cache 的匿名可执行段 */
bool hmt_fake_memfd(const struct vm_area_struct *vma);

/* 打印一条伪 memfd 的 maps 行 */
void hmt_show_fake_memfd(struct seq_file *m, const struct vm_area_struct *vma);

/* 完整输出一条伪 memfd 的 smaps 块（含记账与 VmFlags） */
int hmt_show_smap_full(struct seq_file *m, struct vm_area_struct *vma);

#endif /* _HMT_GLUE_H */
