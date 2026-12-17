# 尼康数码单反 AF-P 支持分析（富士通 FR 架构限定）

**Nikon DSLR AF-P Support Analysis — Fujitsu FR Architecture Edition**

本仓库记录对**富士通 FR（Fujitsu FR）架构**尼康数码单反固件的 AF-P 镜头支持分析，以及向 **D300**（FR 平台，1.11 固件）移植 AF-P DX 支持的方案与工具。

> 限定说明：仓库名中的 **Fujitsu FR** 是范围限定——可移植/落地目标只针对 FR 平台机型（D300/D300S/D600/D610/D4/D800/D800E/D800E/D810/D810A/Df 等）。D7100/D7200/D4S/D5300 等 ARM 主控机型只作为对照：其中 D600/D7100/D4/D4S/Df 的 **A 协处理器镜像是同族 TX19A（MIPS32 + MIPS16e）**，因与 A 侧改动直接相关而一并保留在对照分析中，但**不构成 ARM 机型的移植目标**。

---

## 一、结论摘要

1. **AF-P 支持是 2016-11/12 的 A 镜像批次引入的**
   - D600 A 1.02→1.03：修改 48,507 B + 插入 4,388 B（266 块）；D7100 A 1.03→1.04：插入 3,553 B（202 块）。
   - D7100 1.05 的 A 镜像与 1.04 完全相同；D600 1.04 的 A 与 1.03 完全相同。
   - 1.03 之前（D600 1.02 / D7100 1.03 / D300 1.11）**没有** AF-P 逻辑。
2. **A 镜像家族**：D600 / D7100 / D4 / D4S / Df 的 A 均为同一 TX19A 固件家族（1 MB，基址 `0xBFC00000`，MIPS16e 主体 + 32 位 MIPS 启动区）。D4 1.11 A 与 D600 1.03 A 均为 2016-11-29 构建，D7100 1.04 A 为 2016-12-28，D4S 1.33 A 为 2016-12-16，Df 1.02(03) A 为 2017-12-18。
3. **33 个共有改动函数**：D600 A 的 51 个「真实改动函数」（插入块落在已解码指令 ≥ 8 B）与 D7100 A 的 39 个做助记符 4-gram Dice 匹配，33 个在 D7100 中同源且同样被改（dice ≥ 0.55，其中 16 个 = 1.00）。这 33 个即 2016 批次 A 侧的落点。
4. **无法在 A 侧拆分 AF-P 与 E 型 LV 曝光修复**：D4 1.11 / D4S 1.33 / Df 1.02 的 A 镜像都已带 33 个函数的 new form（`work/d600a_form_classify.tsv`：D4 NEW 18 / OLD 0 / TIE 15；D4S NEW 16 / OLD 2 / TIE 15；Df NEW 20 / OLD 3 / TIE 10；对照 D7100 1.03 OLD 26/33）。D4 1.11 更新说明**没有** E 型 LV 曝光条目却带 new form，说明 E 型曝光修复很可能不在 A 侧（应在 B 镜像 / EXPEED 测光侧）。
5. **B 镜像 2016 批次候选**（D600 B 1.02→1.03）：`0x1E5940` / `0x1E9162`（新增 38 B 孪生函数，置 `0x68008EE0` bit11、清 `0x9E4538A7` bit2 并 `call 0x1C3356`）等是一组**全局状态位维护 + REALOS 事件通知**（`int 0x40` 服务封装），不是镜头串行协议；状态常量 `0x9E4538A7` 引用 1→16、`0x9E453A7C` 0→6、`0x9E453DF4` 2→15、`0x9E453DF7` 1→24。
6. **分工判断**：A 镜像偏「实时机构 / 接口时序」（状态块扩容、逐字节同步、命令字节+延时序列），B 镜像偏「系统状态 / UI / 测光」（全局事件标志、RTOS 通知）。
7. **D300 移植结论**：D300 A（512 KB FR，1.11）与 D300 B（7 MB FR，1.11）均为富士通 FR + Softune REALOS/FR；与 TX19A 指令集不兼容，**AF-P 逻辑不能二进制移植，必须按功能在 FR 上重写**。已给出 D300 固件注入方案（A/B 基址、安全洞穴、10 B 跳板、CRC-16 重算、`d300_patch.py`）。
8. **D300 A 首轮**：799 个 Ghidra 函数（`0x8096a–0xfecc4`），全量反汇编 213,657 条，`int 0x40`（REALOS 系统调用）1001 处；直接位操作 `0x3f8xx / 0x41cxx` 等控制寄存器；最大函数 `0x0a25e2`（5344 B）、`0x0b6d66`（4094 B）。
9. **TX19A 寻址破解**：Ghidra 把 4 字节 `addiu rX,-0xNNNN` 当成了 addiu，实际是 `LUI rX,0xNNNN`（高 16 位）。据此还原出 D600 A 的三段地址空间：Flash `0xBFC00000+`（代码+ROM 指针表 `0xBFCB7xxx–BBxxx`）、RAM `0xFFFF0000` 段（全局状态块 `0xFFFF48xx–0xFFFF56xx`，栈顶 `0xFFFFFFE0`）、外设 `0xFF00xxxx`。33 个共有函数都以 ROM 指针表（表中条目为 `0xFFFFxxxx` RAM 指针）为入口，共享读取 `0xFFFF4FAD`(32 函数)/`0xFFFF490F`(19)/`0xFFFF4944`(20)，并向 `0xFFFF551D/551E`(16/15 函数) 写共享状态。

---

## 二、仓库结构

```
firmware/    各机型解包后的 A 模块（子控制器固件，见 firmware/README.md）
docs/        分析报告（Markdown，按时间顺序阅读）
data/        函数清单 / 差分对照 / 形态分类等 TSV、TXT 数据
tools/       固件解包、bsdiff 差分、A 镜像分析、D300 注入等 Python 脚本
tools/ghidra_scripts/  Ghidra 定向反汇编脚本（FR / MIPS16）
```

### docs/

| 文件 | 内容 |
|---|---|
| `AF-P_support_analysis.md` | 最初从 D7100 1.03/1.04 入手的 AF-P 支持代码定位与差异说明 |
| `D300_AFP_porting_plan.md` | D300 移植 AF-P DX 的平台评估与五层施工方案（识别/控制/状态/提示/注入） |
| `D300_code_injection.md` | D300 固件插入代码方案（A/B 基址、安全洞穴、跳板、CRC、`d300_patch.py` 用法） |
| `Ghidra_FR_analysis_notes.md` | Ghidra 富士通 FR 模块环境与 D300/D600 B 镜像反汇编笔记 |
| `D600_AFP_diff_report.md` | D600 1.02→1.03（AF-P + AF-P DX 引入版）架构确认与 bsdiff 差分总览 |
| `D600_cluster_analysis_report.md` | D600 B `0x170000–0x178000` 簇函数分类（SAME/MOD/NEW）与 D300↔D600 指纹匹配 |
| `D600_deep_semantics_addendum.md` | 簇语义拆解修正：该簇实为存储卡/FAT 模块；列出更像 AF-P 的 B 侧新插入候选 |
| `D600A_image_analysis.md` | **主线报告**：D600 A（TX19A）1.02→1.03 全镜像分析、D7100 A 对照、33 个共有改动函数、形态分类、D300 A 首轮、B 侧候选核对、TX19A 全局寻址与 RAM/ROM 指针表（§1–§14） |
| `D600_AFP_diff_report.md` / `D600_cluster_analysis_report.md` / `D600_deep_semantics_addendum.md` | D600 B（FR 主控）差分、`0x170000–0x178000` 簇修正（实为存储卡/FAT）与 B 侧候选 |

### data/

| 文件 | 内容 |
|---|---|
| `d600a_vs_d7100a_all_changed.tsv` | D600 A 51 个真实改动函数 × D7100 A 全函数最佳同源（dice、插入字节、调用图分组） |
| `d600a_vs_d7100a_changed_funcs.tsv` | 33 个共有改动函数（第一版，0x4B000–0x5C000 区间） |
| `d600a_changed_funcs_all.tsv` | D600 A 全镜像改动函数（含 coded 插入字节） |
| `d7100a_changed_funcs.tsv` | D7100 A 1.04 改动函数 |
| `d600a_form_classify.tsv` | 33 个共有函数 ×（D7100 1.03/1.04、D4 1.11、D4S 1.33、Df 1.02）的新/旧形态判定 |
| `d300a_funcs.txt` | D300 A Ghidra 函数清单（799 个：起始地址,大小,名称） |
| `d300a_regions.tsv` | D300 A 按 `st rp,@-r15` 序言重建的区域（供调用图/外设聚类参考） |
| `d300_inrange_vs_d600.tsv` | D300 `0x170000–0x179000` 函数 vs D600 B 的指纹匹配 |
| `d600a_globals.tsv` | 33 个共有函数的 ROM 指针表地址与 RAM 地址解析清单（LUI/ADDIU 复原） |
| `a_clean_diffs.txt` | 33 个共有函数 1.02↔1.03 干净反汇编差分（含新增 `490F<3 && 4944==4` 门控与各新路径） |

### tools/

| 脚本 | 用途 |
|---|---|
| `nikon_fw.py` | 尼康固件容器（XOR + 目录）解包，校验 CRC-16 |
| `bsdiff_analyze.py` | bsdiff 补丁解析（ctrls/插入块/修改区统计） |
| `d300_patch.py` | D300 FR 固件补丁工具：FR 指令编解码、10 B 跳板、安全洞穴检查、CRC-16 重算、hook 安装（含 selftest） |
| `cluster_analysis.py` / `deep_semantics.py` | D600 B 函数切分/指纹匹配与语义深挖 |
| `a_func_inv.py` / `a_final_match.py` / `a_match_full.py` | MIPS16 A 镜像函数切分、改动清单、跨机型指纹匹配 |
| `a_m16_view.py` / `a_func_diff.py` | 查看插入块上下文、两个函数指令级对齐差分 |
| `a_form_classify.py` | 33 个共有函数的新/旧形态分类（`dice_new` vs `dice_old`） |
| `a_resolve.py` | TX19A LUI/ADDIU 全局寻址解析：把 `addiu rX,-0xNNNN` 当 LUI 复原 RAM(0xFFFF0000)/ROM 表地址 |
| `a_resolve2.py` / `a_resolve3.py` | 函数内符号执行 + ROM 指针表传播，统计 RAM 字段读写者 |
| `a_resolve4.py` | 按存储字节跨度（sb/sh/sw）统计目标字节的覆盖写入 |
| `tx19a_dis.py` | **TX19A 完整指令解码器**（16 位 ISA + EXTEND 32 位 + RRR/RR/SPECIAL 扩展，规则移植自 JollyRogerXP 的 TX19A IDA 插件） |
| `tx19a_ext.py` | 仅对 Ghidra `<undecoded>` 行补充解码的轻量版本 |
| `tx19a_census.py` | 含 TX 位操作(btst/bext/bclr/bset/bins)的 TX19A 符号执行 RAM 读写普查 |
| `tx19a_funcs.py` | 用 `tx19a_dis` 按函数起点重建干净反汇编（缓存 pkl） |
| `tx19a_diff.py` | 33 个共有改动函数 old↔new 干净指令级差分（对齐输出） |
| `d300a_graph.py` / `d300a_regions.py` | D300 A 调用图/外设页引用统计、序言重建区域 |
| `ghidra_scripts/DisasM16.java` | 用 Ghidra 上下文位 `ISA_MODE=1` 强制线性 MIPS16 反汇编（支持 TX19A 固件） |
| `ghidra_scripts/DisasRange.java` / `DumpFuncs.java` / `DumpFuncInsns.java` / `DumpRange.java` / `DumpStrings.java` | FR/MIPS 定向反汇编、函数清单、函数指令导出、字符串导出 |

---

10. **TX19A 扩展指令补齐**：Ghidra 对约 13% 指令输出 `<undecoded>`（`0x1F` SPECIAL 组 `btst/bclr/bset/bins/bext` 内存位操作、`0x1C` RRR、`0x1D` RR 组）；移植 IDA 插件规则得到 `tx19a_dis.py`。SPECIAL 16 位形式的基址寄存器固定是 **r30=s8/fp**，编译器用 `mov32r s8,rX` 装指针后做内存位读写——这解释了 `0xFFFF493E` 等字段此前“无字面偏移访问”的现象（实为 `bext bit3,0(s8)`）。

## 三、复现环境

- **Ghidra 11.3.2 + JDK 21**；FR 处理器模块来自 `simeonpilgrim/ghidra_fujitsu_fr`，语言 ID `Fujitsu:BE:32:FRn`。
- 常规 MIPS16 反汇编用自带 `MIPS:BE:32:default`，关键是把上下文位设成 `ISA_MODE`（不是 `ISAModeSwitch`），见 `DisasM16.java`。
- Python 3 + `bsdiff4`（`pip install bsdiff4`）。
- 固件来源：Nikon 官方下载中心 / 归档直链的 `F-D600-V1xxW.exe`、`F-D7100-V1xxW.exe`、`F-D300-V111W.exe`、`F-D4-V111W.exe` 等，经 `tools/nikon_fw.py` 解包后得到 A/B 模块。A 模块收录在 `firmware/`；B 模块（主控固件）见 Release 附件 [firmware-B](https://github.com/Pinksert/Nikon-DSLR-AF-P-Fujitsu-FR/releases/tag/firmware-B)。

---

## 四、相关仓库

- D300 固件解析：<https://github.com/Pinksert/D300-firmware-analysis>
- D300S 固件解析：<https://github.com/Pinksert/D300S-firmware-analysis>
- D300 1.10/1.11 电磁光圈（指令级比对）：<https://github.com/Pinksert/D300-electromagnetic-aperture-analysis>
- D200 / D90 固件解析：<https://github.com/Pinksert/D200-firmware-analysis> / <https://github.com/Pinksert/D90-firmware-analysis>

---

## 五、免责声明

本仓库内容仅供学习、互操作性与技术研究使用，请勿用于商业用途。
