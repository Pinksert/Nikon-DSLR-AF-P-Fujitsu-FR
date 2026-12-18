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
10. **TX19A 扩展指令补齐**：Ghidra 对约 13% 指令输出 `<undecoded>`（`0x1F` SPECIAL 组 `btst/bclr/bset/bins/bext` 内存位操作、`0x1C` RRR、`0x1D` RR 组）；移植 IDA 插件规则得到 `tx19a_dis.py`。SPECIAL 16 位形式的基址寄存器固定是 **r30=s8/fp**，编译器用 `mov32r s8,rX` 装指针后做内存位读写——这解释了 `0xFFFF493E` 等字段此前“无字面偏移访问”的现象（实为 `bext bit3,0(s8)`）。
11. **D300 B 镜头属性链 ↔ 同步表（外部导出静态复核通过）**：PTP `0xD0E0..0xD0E6` 七个镜头属性回调对应表项 123..129（`0x1CAE6C`，206 项）；有效性门控实际全部为 **`btsth 0x40`（`0x9F58D105` bit6）**，`0xD0E2` 由 bit5/bit4/bit3 组装输出 bit0/1/2（`LensID∈{64,95,9B,9D}` 时 `&0xFD`）。A↔B 同步：表1 `0x1CA778[37]=0x1CA934` 与表2 `0x1BC020[38]=0x1BC280` 均登记 `id=0x26 → 0x9F58D105, len=0x1E`，表驱动写者 `0x12E412..0x12E45C`（逆序拷贝写点 `0x12E45A`），回调 `0x12F40A` 比对/镜像 bit6 并置 `0x9F58DEE4=1`。
12. **D300 A ↔ D600 A 1.03 F 卡口镜头协议 1:1 对齐**：总线/引擎 `0x0A944C..0x0A95EE`（`0x0562/0x0566` 串行控制/数据），缓冲 `0x4562C/22/23/25/26/27` ↔ `0xFFFF5528/551D/551E`；**23 条旧命令**的 `tx_len/rx_len` 全部逐条核对一致（`d300a_command_table.tsv`）。D600 1.03 真正新增 **`0xB6`、`0xC8`、`0xEF` 三条**（`0xC8` 由 `0xbfc50fa4` 内部重算 AF-P 门控 `a2==1` 生成、`rx=8`，否则 `0xC2 rx=4`；`0xEF` 的 `buf[3]` 条件为 `0xFFFF4DCF bit2`）；D600 另有旧命令 `0x22/0x25/0x27/0x28`（`0x2C` 是命令 `0x28` 的 `rx_len`，不是命令），D300 独有 `0xDB`。1.03 新增门控为 **`0xFFFF490F >= 3 && 0xFFFF4944 == 4`**（不是 `<3`）；其中 **`0xFFFF490F` = 命令 `0x40 (tx1,rx7)` 回读 `rx[0]`**（散写表 `0xBFCC1060`，写者 `0xbfc527c0` 循环 `0xbfc52a5c..7e`），D300 A 等价字段 **`0x0003F7F5`**（散写表 `0x0E66B4`，`0x0A8922..0x0A894A`）；`0xFFFF4944` 由 `0xbfc50ab0` 复位清零，另由 `0xbfc526e0` 从 `u8[0xFFFF5565]` 拷贝写入（且 `0xbfc52590` 门控比较的是 `0xFFFF5565==4`）。
13. **D300 A 移植挂接点已定**：`0x0A7180`（`0xC2` 构造前 10 B 独立指令）、`0x0A719A`（`0xE7` 前 12 B）；最大 `0xFF` 洞穴 `0x0F5A31..0x0F8000`（9,679 B，另有 3 处 ≥2.9 KB）。移植门控为 **`u8[0x3F7F5] >= 3 && u8[0x3F824] == 4`**：`0x3F7F5`=D600 `0xFFFF490F`（`0x40.rx[0]`），`0x3F824`=D600 `0xFFFF4944`（已提交模式字节；三元映射 `0x45624/0x45669/0x3F824 ↔ 0xFFFF551F/0xFFFF5565/0xFFFF4944`，见结论 16 与 `docs/D300_AFP_stub_report.md` §7）。
14. **`0xEF` 帧 `buf[0..6]` 最终核定（原待办 1/2 完成）**：`buf[1]` 由 `0xBFC51238`（`0xEA` 构造器，非 `0xE7`）计算；`buf[2]=buf[1]`；`buf[3]=(u8[0xFFFF4DCF]&4)?1:2`（D300 默认 `0x02`）；`buf[4]=u8[0xFFFF492C]`（D300 默认 `0x00`；读取前先做 `0xFFFF492C bit2←0xFFFF493E bit5`、`bit0←(0xFFFF4FFF bit0==0 && 0xBFC4CB10()==1)`，`0xFFFF493E/4FFF` 只读）；`buf[5]=u8[0xFFFF492D]` 经 `BFINS a3,v0,4,2`（TX19A 手册 Table 4-19：`a3[4:2]←v0[2:0]`，不是 bit5:4）后清 bit0/bit1；`buf[6]=0`。`frbox d300-a` E2E：`0xF1.rx[7]=0x10`（0x3F7D3 bit4=1）→ `0x0A719A`，`buf=[E7,73], tx=2, rx=0, 0x3F803=0x73`；`rx[7]=0` 则 3 步跳 `0x0A8F52`，`buf/tx/rx=0`（详见 `docs/D300_AFP_export_v2_verification.md` §6 与导出 §4.9/§4.10）
15. **D300 A AF-P 最小 stub 已实现并用 frbox 验证**：`tools/d300_afp_stub.py` 在 `0x0F5A34` 写入 **358 B** 的 `0xEF/0xB6/0xC8` FR stub（`0x0F5A34..0x0F5B9A`），挂接 `0x0A719A`（E7→EF `0x0F5A54`）、`0x0A7180`（C2→C8 `0x0F5ACC`）、`0x0A8864`（C8 回读散写 `0x0F5B0C`）与 `0x0A6B5E`（B6 `0x0F5B52`），重算 CRC-16/XMODEM（`0x4F36→0xE38C`，MD5 `97ece1d8…`）。门控为 **`u8[0x3F7F5]>=3 && u8[0x3F824]==4`**（与 D600 `490F>=3 && 4944==4` 1:1 对应；三处 stub 均含第二条件）；`0xEF` 默认帧 `buf=[EF,EA结果,EA结果,02,00,18,00], tx=7, rx=0`（`buf[5]` bits4:2=110）；`0xC8` 回读 8 字节落 `3F812/3F813/45621/3F814/45680..45683`。`frbox` 通过真实 `0x40/0xC2/0xF1` 响应经 `0x0A8450` 驱动，**18/18 用例 PASS**（含 `arm_afp_commit`: 模拟 `0x0A9892` 的 `0x45624=4` 后运行真实 `0x0A82E2` 提交 `3F824=4`；新增 EF/C2/B6 的 `3F824!=4` 负例与 2 个 gate2 回归，非栈 RAM 与原版差异 0）。第二轮审计：挂接调用点 8 处 ABI 安全（详见 `docs/D300_AFP_stub_report.md` §6–§7、`data/d300_afp_frbox_results.json`、`data/d300_afp_hook_sites_audit.tsv`）。

16. **D300↔D600 状态字段三元映射考证（门控第二条件）**：复位函数 `0x0A6E1E` ↔ `0xbfc50ab0` 逐项吻合（D600: `0x5565=0, 0x4944=0, 0x551F=4`；D300: `0x45669=0, 0x3F824=0, 0x45624=4`）；拷贝链 `0xbfc52590` `551F→5565→4944` ↔ `0xA82E2` `45624→45669→3F824`（frbox 实测 `0x45624=4` 时 0x0A82E2 使 `45669=4,3F824=4`）；命令选择 `0xbfc50ed0` 读 `0x551F`（可先回填 `0x4944`）↔ `0x0A70E0` 读 `0x45624`（可先回填 `0x3F824`），按 `1/2/3/4` 选 `0x22/25/27/28`。故 `0x45624↔0xFFFF551F`、`0x45669↔0xFFFF5565`、`0x3F824↔0xFFFF4944`；D600 门控 `490F>=3 && 4944==4` 的 D300 等价为 `3F7F5>=3 && 3F824==4`。
---

## 二、仓库结构

```
firmware/    各机型解包后的 A/B 模块（A=子控制器，B=主控；含 MD5/SHA-256 清单，见 firmware/README.md）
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
| `D600A_image_analysis.md` | **主线报告**：D600 A（TX19A）1.02→1.03 全镜像分析、D7100 A 对照、33 个共有改动函数、形态分类、D300 A 首轮、B 侧候选核对、TX19A 寻址/位操作/干净差分、门控与全局字段（§1–§18，含 §18 对 `0xFFFF490F` 写者的更正） |
| `D600_AFP_diff_report.md` / `D600_cluster_analysis_report.md` / `D600_deep_semantics_addendum.md` | D600 B（FR 主控）差分、`0x170000–0x178000` 簇修正（实为存储卡/FAT）与 B 侧候选 |
| `D300_lens_struct_verification.md` | D300 B `0x9F58D105` 镜头结构外部导出（v1）复核 + 引用点全为读者排查 |
| `D300_AFP_export_v2_verification.md` | **D300 导出（v2→最新 376 行版）完整复核**：D300 B PTP 回调（门控 bit6）/同步表 `id=0x26`/写者/回调 0x12F40A、D300 A 与 D600 A 命令对照（23 旧 + 3 新：`0xB6/0xC8/0xEF`）、勘误 E1–E10（门控 `490F>=3`、`0x2C` 非命令、`0xEF` 常量 `0xFFFF4DCF` 等）、以及 §6 对第三版导出的增量核验：`0xEF` 帧 `buf[0..6]` 最终核定（`buf[2]=buf[1]`、`buf[4]=u8[0xFFFF492C]`、`buf[1]` 来自 `0xBFC51238`=`0xEA` 构造器、`buf[5]` 的 `BFINS a3,v0,4,2` 按 TX19A 手册 B-34 为 `a3[4:2]←v0[2:0]` 而非 bit5:4）与 `frbox d300-a` E2E 阴性/阳性结果一致性核对（两项原待办已完成） |
| `D300_AFP_emulator_export.md` / `D300_AFP_analysis_export_prev346.md` / `D300_AFP_analysis_export_latest.md` | 外部导出原文存档（v1 9.3 KB / 同步前 346 行版 / 已同步修正的最新 376 行版） |
| `D300_AFP_stub_report.md` | **D300 A AF-P 最小 stub 实现与 frbox 验证**：`0x0F5A34` 处 358 B `0xEF/0xB6/0xC8` stub、4 个挂接点与字节级补丁、门控 `3F7F5>=3 && 3F824==4`（§7 三元字段映射考证与决定性证据）、EF 默认策略、C8 回读表、CRC `0xE38C`、18 项 frbox 用例（含真实 `0x0A82E2` 提交链路与回归）与局限 |

| `D300_AFP_porting_guide.md` | **D300 移植总路线**：A 侧已完成的 0xEF/0xB6/0xC8 最小 stub 与挂接点、状态字段映射与门控、A 侧剩余（14 处门控/0xB6 状态机/C8 消费）、B 侧镜头识别 `0x9F58D105`/PTP/同步链路、分阶段施工顺序与 E 型光圈/刷写风险 |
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
| `d300_afp_frbox_results.json` | D300 A AF-P stub 的 frbox 端到端验证结果（18 用例：EF/C2/C8/B6、门控第二条件 3F824==4 正负例、集成 B6→EF、E7/C2 及 gate2 回归与原版 0 差异） |
| `a_clean_diffs.txt` | 33 个共有函数 1.02↔1.03 干净反汇编差分（含新增 `490F>=3 && 4944==4` 门控与各新路径；旧文档中 `<3` 为误读，已更正） |
| `d300a_command_table.tsv` | D300 A 23 条 F 卡口命令 × 构造点（cmd/tx/rx 存储 PC）× tx_len / rx_len（自动提取 + 反汇编核对） |
| `d600a_103_command_table.tsv` | D600 A 1.03 全部 31 个 `buf[0]` 写入（29 条带 tx/rx 的命令 + `0x11/0x14` 状态写）× 构造点/长度/1.02 是否存在/v2 导出逐行核对结果 |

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
| `d300_afp_stub.py` | D300 A AF-P stub 生成器：写入 `0x0F5A34` stub、挂接 `0x0A719A/0x0A7180/0x0A8864/0x0A6B5E`、重算 CRC-16/XMODEM |
| `d300_afp_frbox_verify.py` | frbox 端到端验证：真实 `0x40/0xC2/0xF1` 响应 → EF/E7/C8/C2/B6 断言（10 项） |
| `tx19a_dis.py` | **TX19A 完整指令解码器**（16 位 ISA + EXTEND 32 位 + RRR/RR/SPECIAL 扩展，规则移植自 JollyRogerXP 的 TX19A IDA 插件） |
| `tx19a_ext.py` | 仅对 Ghidra `<undecoded>` 行补充解码的轻量版本 |
| `tx19a_census.py` | 含 TX 位操作(btst/bext/bclr/bset/bins)的 TX19A 符号执行 RAM 读写普查 |
| `tx19a_funcs.py` | 用 `tx19a_dis` 按函数起点重建干净反汇编（缓存 pkl） |
| `tx19a_diff.py` | 33 个共有改动函数 old↔new 干净指令级差分（对齐输出） |
| `d300a_graph.py` / `d300a_regions.py` | D300 A 调用图/外设页引用统计、序言重建区域 |
| `ghidra_scripts/DisasM16.java` | 用 Ghidra 上下文位 `ISA_MODE=1` 强制线性 MIPS16 反汇编（支持 TX19A 固件） |
| `ghidra_scripts/DisasRange.java` / `DumpFuncs.java` / `DumpFuncInsns.java` / `DumpRange.java` / `DumpStrings.java` | FR/MIPS 定向反汇编、函数清单、函数指令导出、字符串导出 |

---

## 三、复现环境

- **Ghidra 11.3.2 + JDK 21**；FR 处理器模块来自 `simeonpilgrim/ghidra_fujitsu_fr`，语言 ID `Fujitsu:BE:32:FRn`。
- 常规 MIPS16 反汇编用自带 `MIPS:BE:32:default`，关键是把上下文位设成 `ISA_MODE`（不是 `ISAModeSwitch`），见 `DisasM16.java`。
- Python 3 + `bsdiff4`（`pip install bsdiff4`）。
- 固件来源：Nikon 官方下载中心 / 归档直链的 `F-D600-V1xxW.exe`、`F-D7100-V1xxW.exe`、`F-D300-V111W.exe`、`F-D4-V111W.exe` 等，经 `tools/nikon_fw.py` 解包后得到 A/B 模块，**全部收录在 `firmware/`**（20 个 `.bin`，约 170 MB，附 MD5/SHA-256 清单）。

---

## 四、相关仓库

- D300 固件解析：<https://github.com/Pinksert/D300-firmware-analysis>
- D300S 固件解析：<https://github.com/Pinksert/D300S-firmware-analysis>
- D300 1.10/1.11 电磁光圈（指令级比对）：<https://github.com/Pinksert/D300-electromagnetic-aperture-analysis>
- D200 / D90 固件解析：<https://github.com/Pinksert/D200-firmware-analysis> / <https://github.com/Pinksert/D90-firmware-analysis>

---

## 五、免责声明

本仓库内容仅供学习、互操作性与技术研究使用，请勿用于商业用途。
