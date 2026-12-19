# Nikon DSLR AF-P 支持分析（Fujitsu FR 架构限定）

**Nikon DSLR AF-P Support Analysis — Fujitsu FR Architecture Edition**

本仓库记录对**富士通 FR（Fujitsu FR）架构**尼康数码单反固件的 AF-P 镜头支持分析，以及向 **D300 1.11**（FR 平台）移植 AF-P DX 支持的协议对照、工具链与 `frbox` 仿真验证。

> **范围限定**：移植目标仅针对 Fujitsu FR 平台机型（D300 / D300S / D600 / D610 / D4 / D800 / D810 / Df 等）。D7100 / D4S 等仅作对照；其中 D600 / D7100 / D4 / D4S / Df 的 **A 协处理器均为同族 TX19A（MIPS32 + MIPS16e）**，与 D300 FR 指令集不兼容，**需按协议与状态机在 FR 上重写**。

## 固件准备与本地挂载

为精简仓库体积，`firmware/` 已从 Git 仓库移除。请自行通过 Nikon 官方下载归档解包（`tools/nikon_fw.py`）后，放置于仓库根目录 `firmware/`（已被 `.gitignore` 忽略）：

```bash
# 目录结构示例（放入仓库根目录，勿提交至 Git）
Nikon-DSLR-AF-P-Fujitsu-FR/
├── firmware/
│   ├── D300/A3000111.bin
│   ├── D600/1.03/a910010302.bin
│   └── ...
├── docs/
├── data/
└── tools/
```

运行 `frbox` 端到端验证时，也可直接通过 `--src` 指定本地 `A3000111.bin` 路径：

```bash
python3 tools/d300_afp_frbox_verify.py \
  --src firmware/D300/A3000111.bin \
  --frbox /path/to/D300-emulator-analysis/emu
```

## 核心结论速览

- **引入批次**：AF-P 支持于 **2016-11/12** A 镜像批次引入（D600 `1.02→1.03`、D7100 `1.03→1.04`）；33 个共有改动函数（TX19A，基址 `0xBFC00000`）构成核心落点。D4 1.11 / D4S 1.33 / Df 1.02 同样带有该批次 new form。
- **F 卡口协议 1:1 对齐**：D300 A `0x0560`（`0x0562/0x0566`）与 D600 A 1.03 的 **23 条旧命令** `tx_len/rx_len` 完全一致；AF-P 真正新增 **`0xEF (7/0)`、`0xB6 (3/0)`、`0xC8 (1/8)`** 三条命令。
- **AF-P 门控与字段映射**：D600 `0xFFFF490F >= 3 && 0xFFFF4944 == 4` ↔ D300 A **`u8[0x3F7F5] >= 3 && u8[0x3F824] == 4`**（`0x3F7F5 = 0x40.rx[0]`；三元映射 `0x45624/0x45669/0x3F824 ↔ 0xFFFF551F/0xFFFF5565/0xFFFF4944`）。
- **`0xEF` 帧最终布局（`tx=7, rx=0`）**：`buf[0]=0xEF`、`buf[1]` 来自 `0xEA` 构造器（D600 `0xBFC51238`）、`buf[2]=buf[1]`、`buf[3]=(0xFFFF4DCF&4)?1:2`（默认 `0x02`）、`buf[4]=u8[0xFFFF492C]`（默认 `0x00`）、`buf[5]=u8[0xFFFF492D]`（`BFINS bits 4:2`，默认 `0x18`）、`buf[6]=0x00`。
- **D300 A stub 与验证**：`tools/d300_afp_stub.py` 在 `0x0F5A34`（9,679 B 空闲洞穴）写入 **624 B** stub，挂接 `0x0A719A`（E7→EF）、`0x0A7180`（C2→C8）、`0x0A8864`（C8 散写）与 `0x0A6B5E`（B6），CRC-16/XMODEM **`0x4F36 → 0x8F75`**；`b6_stub` 已补 B6→C8 轮询状态机（独立槽 `0x45684..0x4568A`，避开 `0x45628`，`rx[6] bit0` 完成判据，10 次超时上限）；`frbox` 实测 **22/22 PASS**（含 `0x40→B6→C8 轮询→EF` 整链、B6 首次完成/传输出错/超时分支、完整 `0x0A6A30` 栈平衡与旧镜头回退非栈 RAM 0 差异）。
- **D300 B 侧镜头属性链与写路径**：PTP `0xD0E0..0xD0E6` 经 `0x1CAE6C` 读取 `0x9F58D105`（`bit6` 有效位），通过同步表 `id=0x26` 维护；frbox watchpoint 已定位写路径：任务 5 表项 `0x54C7C`→`0x12DFAE`→`0x12E1EC`（选 `0x1BC280` 到 `0x9F58D858`）→`0x12E326`→`0x12E412`（`0x12E45A` 逆序写 `0x9F58D123..0x9F58D105`）→`0x12E674`→`0x12F40A`（`0x12F416` 读回）；8/8 PASS，未修改 B 镜像（详见 `docs/D300_B_lens_writer_watchpoint.md`）。
- **门控结构对照**：`docs/D300_AFP_gate_mapping.md` / `data/d300a_gate_map.tsv` 对照 D600 1.03 的 14 个门控函数与 D300 A `0x0A6A30–0x0A9A00`：区间内匹配 4 个（`bfc506c8↔0x0A6A30`、`bfc50f70/bfc50fa4↔0x0A7160/0x0A7180`、`bfc50ffc↔0x0A8A98`、`bfc52e7c↔0x0A8C34`），其余 10 个在区间外/未定位；仍缺 `0x0A8A98`、`0x0A8C34` 入口门控。
- **物理层与待办**：底层串口为正逻辑、`LSBFIRST`、`SPI_MODE3`（`LCLK` 空闲高、上升沿采样），`RW/H/S` 低电平有效；`0xB6` 独立轮询状态机/计数器已入 stub（新槽 `0x45684..0x4568A`，不占 `0x45628`），B 侧 `0x9F58D105` 写路径已动态定位。后续重点：**实机抓取 D300 1.11 / AF-P 波形**（确认绝对时长、`0xEF` 默认常量 `buf[3..5]` 与 `0xC8 rx[4..7]` 语义）、追 `id=0x26` 30 B 同步包源端并做 B 侧 AF-P 分类、补 `0x0A8A98`/`0x0A8C34` 入口门控及区间外 10 个门控。

## 仓库目录与索引

```text
docs/                  分析报告、移植路线与验证记录
data/                  函数清单、命令表、差分与 frbox 验证 JSON/TSV
tools/                 固件解包、TX19A 解码、D300 stub 与 frbox 验证脚本
tools/ghidra_scripts/  Ghidra 定向反汇编脚本（FR / MIPS16）
```

### 核心文档（推荐阅读顺序）

| 文档 | 说明 |
| --- | --- |
| `docs/D300_AFP_porting_guide.md` | **移植总路线**：已完成 stub、剩余待办、B 侧同步与风险 |
| `docs/D300_AFP_stub_report.md` | **stub 与验证报告**：624 B 补丁、4 个挂接点、B6/C8 轮询状态机、22 项 `frbox` 结果与第五轮代码审计 |
| `docs/D300_AFP_export_v2_verification.md` | D300 A/B 全量核验、勘误 E1–E10 与 `0xEF` 位级确认 |
| `docs/D600A_image_analysis.md` | D600 A 1.02→1.03 全镜像差分、33 个共有改动函数与寻址破解 |
| `docs/D300_AFP_porting_plan.md` / `docs/D300_code_injection.md` | 早期五层移植规划与 FR 注入机制（洞穴/跳板/CRC） |
| `docs/AF-P_support_analysis.md` / `docs/Ghidra_FR_analysis_notes.md` | D7100 1.03/1.04 起点分析与 Ghidra FR 环境笔记 |
| `docs/D600_AFP_diff_report.md` / `D600_cluster_analysis_report.md` / `D600_deep_semantics_addendum.md` | D600 B 侧差分与存储卡/FAT 簇排误 |
| `docs/D300_lens_struct_verification.md` | D300 B `0x9F58D105` 镜头结构静态复核 |
| `docs/D300_B_lens_writer_watchpoint.md` | **B 侧写路径动态定位**：frbox watchpoint 追踪任务5→`0x12E412`(`0x12E45A`)→`0x12F40A`，8/8 PASS |
| `docs/D300_AFP_gate_mapping.md` | **A 侧门控结构对照**：D600 14 个门控 × D300 `0x0A6A30–0x0A9A00` 对应地址/缺失门控清单 |

> 其余 `D300_AFP_analysis_export_*.md` / `D300_AFP_emulator_export.md` 为历次外部导出存档。

### 关键数据与工具

| 类别 | 主要文件 |
| --- | --- |
| **命令与差分数据** | `data/d300a_command_table.tsv`、`data/d600a_103_command_table.tsv`、`data/a_clean_diffs.txt`、`data/d600a_vs_d7100a_all_changed.tsv`、`data/d600a_form_classify.tsv`、`data/d600a_globals.tsv` |
| **验证结果** | `data/d300_afp_frbox_results.json`（22/22 PASS）、`data/d300b_lens_watch_results.json`（8/8 PASS）、`data/d300a_gate_map.tsv` |
| **FR 注入与验证** | `tools/nikon_fw.py`、`tools/d300_patch.py`、`tools/d300_afp_stub.py`、`tools/d300_afp_frbox_verify.py`、`tools/d300b_lens_watch_verify.py` |
| **TX19A / 差分分析** | `tools/tx19a_dis.py`、`tools/tx19a_census.py`、`tools/tx19a_diff.py`、`tools/bsdiff_analyze.py`、`tools/a_resolve*.py` |
| **Ghidra 脚本** | `tools/ghidra_scripts/DisasM16.java`（`ISA_MODE=1`）、`DisasRange.java`、`DumpFuncs.java`、`DumpRange.java` |

## 复现环境

- **Python 3**（基础分析无需额外重依赖；差分脚本需 `pip install bsdiff4`）
- **Ghidra 11.3.2 + JDK 21** + `simeonpilgrim/ghidra_fujitsu_fr`（`Fujitsu:BE:32:FRn`）
- **MIPS16 反汇编**：自带 `MIPS:BE:32:default`，上下文位设 `ISA_MODE=1`（见 `DisasM16.java`）
- **FR 仿真**：`Pinksert/D300-emulator-analysis`（`frbox`）

## 相关仓库

- [D300-emulator-analysis](https://github.com/Pinksert/D300-emulator-analysis)（`frbox` FR 仿真器）
- [D300-firmware-analysis](https://github.com/Pinksert/D300-firmware-analysis) / [D300S-firmware-analysis](https://github.com/Pinksert/D300S-firmware-analysis)
- [D300-electromagnetic-aperture-analysis](https://github.com/Pinksert/D300-electromagnetic-aperture-analysis)
- [D200-firmware-analysis](https://github.com/Pinksert/D200-firmware-analysis) / [D90-firmware-analysis](https://github.com/Pinksert/D90-firmware-analysis)
- [lainy/NikonLens](https://github.com/lainy/NikonLens)（F 卡口串口握手物理层参考）

## 免责声明

本仓库内容仅供学习、硬件互操作性与技术研究使用，请勿用于商业用途。刷写修改版固件或直连卡口触点存在损坏机身与镜头风险，请务必做好双读备份与电气隔离。
