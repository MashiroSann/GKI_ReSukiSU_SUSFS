# GKI 6.12 内核的 vendor 依赖符号：为什么 Wi-Fi 会断

> 结论一句话：**stock 6.12.69 把 `rfkill` / `arc4` 编进 Image（`=y`），把
> `cfg80211` / `mac80211` 编成模块；我们必须复刻这个组合，否则 AnyKernel3
> 只换 Image 不带模块，vendor 的无线模块会因 Unknown symbol 起不来。**

## 现象

刷入自编 6.12.69 内核后：

- 设置里 Wi-Fi 开关打不开 / 打开后立刻关闭
- `dmesg` 出现 `cfg80211: Unknown symbol rfkill_register (err -2)`
- Wi-Fi HAL 崩溃：`Status 9`（`android.hardware.wifi@1.x` 服务死亡）
- `qca_cld3_*.ko` insmod 失败

## 判定链

1. `cfg80211.ko` 依赖 `rfkill_*`
2. `mac80211.ko` 依赖 `arc4_*`
3. `qca_cld3_*.ko`（vendor 的 WLAN 驱动）依赖 `cfg80211` / `mac80211`
4. 三者都是**模块**，不在 Image 里；它们的未定义符号只能由 Image 的
   `EXPORT_SYMBOL` 提供
5. 我们的 `gki_defconfig` 里 `CONFIG_RFKILL=m`、`CONFIG_CRYPTO_LIB_ARC4=m`
   → Image 里没有这些符号 → 第 1 步就断

## 证据（可复跑）

### 原厂 Image 是「两项内建 + 无线模块化」

从原厂 `boot.img`（`Linux version 6.12.69-android16-6-g0d80ee00f747-ab15461283-4k`，
`kleaf@build-host`）解出 `arch/arm64/boot/Image`，在其 `__ksymtab_strings`
（`EXPORT_SYMBOL` 的明文名字表）里检索：

```
[FOUND] rfkill_register          x1
[FOUND] rfkill_unregister        x1
[FOUND] rfkill_alloc             x1
[FOUND] rfkill_resume_polling    x1
[FOUND] rfkill_pause_polling     x1
[FOUND] arc4_setkey              x1
[FOUND] arc4_crypt               x1
[MISS ] cfg80211_dev_rename      x0
[MISS ] ieee80211_alloc_hw_nm    x0
```

`rfkill`/`arc4` 在 Image 内、`cfg80211`/`mac80211` 不在 —— 这就是 stock 的划分。

复跑方式（脚本见 `scripts/probe_boot_vendor_syms.py`）：

```bash
python3 scripts/probe_boot_vendor_syms.py <stock_boot.img> ./stock_re
```

### 我们编成 `=m` 时 Image 里没有这些符号

对自编内核的 `/proc/kallsyms` 转储（`grep -c`）：

```
rfkill_register   = 0
arc4_setkey       = 0
```

因为它们是模块且设备上没有对应的 `.ko` 文件。

## 排除项：与 SUSFS / hide_memory_traces / BakaSU 无关

- `clean_build=true`（不带 KernelSU / SUSFS / 任何可选补丁）的产物**同样断网**
- 换回原厂 `boot.img` 立即恢复
- 只替换 Image（不装任何模块）即复现，说明是 Image 自身的符号缺口

因此这是 **GKI 6.12 的模块拆分差异**，不是我们补丁引入的。

## 修复

`build.yml` 的「强制内建 vendor 依赖符号」步骤：

1. `CONFIG_RFKILL=y`
2. `CONFIG_CRYPTO_LIB_ARC4=y`，但要先给这个符号加 prompt：

   ```diff
    config CRYPTO_LIB_ARC4
   -	tristate
   +	tristate "ARC4 library support"
   ```

   原因：`CRYPTO_LIB_ARC4` 原本**没有 prompt**，只会被 `MAC80211` 之类 `select`
   成 `m`；defconfig 里直接写 `=y` 会被 kleaf 判成 `actual 'm', expected 'y'`。
   而直接改 `lib/crypto/Makefile` 成 `obj-y` 又会让 kleaf 找不到 `libarc4.ko`。

3. 从 `modules.bzl` 删除对应清单项：

   ```python
   '"lib/crypto/libarc4.ko"', '"net/rfkill/rfkill.ko"'
   ```

   kleaf 的模块清单是写死的 Starlark 数组，编成内建后清单仍期待 `.ko`，
   会报 `Unable to find lib/crypto/libarc4.ko`。

## 防回归

`build.yml` 的「构建产物自检」现在断言 Image 里存在：

```
rfkill_register rfkill_unregister rfkill_alloc
rfkill_resume_polling rfkill_pause_polling
arc4_setkey arc4_crypt
```

`android16` 缺失直接 fail；更早的 KMI 只告警（5.10/5.15 历史上没这个问题，
避免打断已验证的流水线）。

## 相关：SUSFS 6.12 的 smaps_rollup 缺口

同一批排查里发现的另一个 6.12 问题，与本问题无关但同属「GKI 6.12 结构变化」：

上游 `50_add_susfs_in_gki-android16-6.12.patch` 里 `show_smaps_rollup()` 的 hunk
按 6.6 形态书写（单分支 + `smap_gather_stats(priv, vma, &mss)` 三参数），而
android16-6.12 已改成 maple-tree 迭代 + case 1&2 / case 4 两分支 +
`smap_gather_stats(vma, &mss, last_vma_end)`，该 hunk 必然 reject。

结果：`show_map_vma` / `show_smap` / `pagemap_read` 三处有 `SUS_MAP` 过滤，
唯独 `show_smaps_rollup` 没有 —— 被隐藏的映射仍计入 rollup 的 Rss/Pss，
检测器拿 `smaps` 逐条求和与 `smaps_rollup` 一比就能反推出「有隐藏映射」。

修补见 `scripts/fix_susfs612_smaps_rollup.py`。
