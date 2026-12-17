# D300 / D600 FR 固件：Ghidra 反汇编环境与 AF-P 候选代码定位

## 1. Ghidra 环境（已跑通）

- **JDK 21 + Ghidra 11.3.2** 解压到 **`D:/gh/`**（`D:/gh/jdk`、`D:/gh/ghidra`）。
  - 注意：原 `tools/ghidra_setup/` 在工作区的 `D7100固件` 中文路径下，Java 读取 jar 时路径会乱码（`D7100¹Ì¼þ`）导致 Ghidra 启动失败，必须放在纯 ASCII 路径。`tools/ghidra_setup/` 只保留了两个 zip。
- **Fujitsu FR 处理器模块**（来自 `tools/ghidra_fujitsu_fr`）复制到 `Ghidra/Processors/FujitsuFR`，并用 `support/sleigh -a` 编译出 `fr-n.sla` / `fr-8n.sla` → 语言 ID **`Fujitsu:BE:32:FRn`**。
- headless 调用模板（Git Bash）：
  ```bash
  export JAVA_HOME=/d/gh/jdk
  bash /d/gh/ghidra/support/analyzeHeadless /d/gh/proj D300 \
      -import /d/gh/in/B3000111.bin -processor Fujitsu:BE:32:FRn \
      -loader BinaryLoader -loader-baseAddr 0x40000 -overwrite
  ```
  后处理脚本放 `D:/gh/out`，用 `-scriptPath D:/gh/out -postScript <Script>.java <args>`。

## 2. D300 B（`B3000111.bin`）分析结果

- 全自动分析成功（约 6 分钟，`/d/gh/out/d300_b_analysis.log`）。
- **2561 个函数**，按基址 `0x40000` 加载；第一个函数入口 `0x4044e`（`FUN_0004044e`），与之前用 `LDI:32 + JMP/CALL` 目标统计推断的基址完全一致。
- 函数表：`work/ghidra/d300b_funcs.txt`（`地址,大小,名称`）。0x160000–0x190000 有 214 个函数；0x170000–0x179000 有 76 个函数。
- 最大函数：`0x485f8`(4832B)、`0x1ef2f6`(3798B)、`0x1ebe2e`(3700B)、**`0x1f29a8`(3398B)**（引用 `"AF / VR       :"`、`"LENS          :"`、`"FOCAL LENGTH  :"`、`" / VR-Off"`、`" / VR-On"`，是镜头信息显示/处理函数，反汇编已导出 `work/ghidra/d300_lensfunc.txt`）。
- 字符串/交叉引用脚本 `DumpStrings.java` 已验证可用（按正则输出字符串 + 引用来源 + 所属函数）。

## 3. D600 B 1.03（`b910103a.bin`）重要坑：自动分析在反编译阶段挂死

- 全自动分析 20 分钟未结束，日志停在：
  `WARN Decompiling 006800da, pcode error at 006800ba: Unable to resolve constructor` / `Nested delay slotted instruction not permitted`
- `jstack` 显示主线程在 `ParallelDecompiler.decompileFunctions` 等结果，多个 `Parallel Decompiler-pool-*` 线程卡死在 `DecompileProcess.readResponse` → **FR sleigh 模块对该处代码生成的 pcode 不合法，导致原生反编译器挂起**。
- 挂死地址 `0x6800da` 对应文件偏移 `0x6400da`（D600 B 该段为混合文本/数据的非代码区），属于错误识别出的“函数”。
- **绕过方案（已验证）**：`-noanalysis` 导入，再用 `DisasRange.java` 对指定地址区间执行 `DisassembleCommand` 并导出指令清单（不会触发全局反编译）。

## 4. D600 AF-P 候选簇反汇编初步观察

- 1.02→1.03 新增插入块集中在文件偏移 `0x134000–0x137000` → 运行地址 **`0x174000–0x177000`**（基址 `0x40000`）。
- 对 `0x170000–0x178000` 定向反汇编得到 12357 条指令（`work/ghidra/d600_afp_cluster.txt`）。
- 该区域代码特征：
  - 大量访问 RAM 固定地址（`0x64000000`、`0x6800bxxx` 附近），**不引用任何 UI/菜单字符串**；
  - 最大新增块 `0x1740fb`（251 B）是一个 16 项数组上的扫描循环（先正向找、再反向找“非 1/非 0”，再比较、回写），典型是**点阵/参数表/状态表处理**；
  - 其余插入块多为对 `LDI:32` 取函数地址 + `CALL`，说明是在既有控制函数里插入分支/调用新例程。
- 结论：D600 的 AF-P 代码是**底层控制例程**（FR，C 风格过程函数），与 D7100（ARM C++ 类 `CKRRCLensInfo` / `CTTLPDrawAfFrame`）结构完全不同，需要按函数级语义对齐，而不能照搬 D7100 的类方法。

## 5. 下一步（建议顺序）

1. **D600 B 1.02 同区反汇编**：对 `0x170000–0x178000` 同样做 `-noanalysis` 定向反汇编，与 1.03 逐函数对比，确认 0x174000 簇里哪些是 1.03 新增函数、哪些是旧函数插入分支（新插入块首地址已列出：`0x1740fb`、`0x17435c`、`0x175522`、`0x1756c0` 等）。
2. **D300 ↔ D600 函数指纹匹配**：用指令助记符序列（如 `st rp,@-r15; enter; ...`）为每个函数生成指纹，在 D300 的 2561 个函数里找 D600 新簇的同源函数；D300 `0x170000–0x179000` 有 76 个函数可先做对照。
3. **从 D300 自己的镜头函数倒推**：分析 `FUN_001f29a8` 读取的 RAM 全局与调用链，定位镜头信息解析/镜头类型判定/AF 模式状态机（对应 D7100 的 `CKRRCLensInfo` 与 AF 控制类）。
4. **落点注入**：确认 D300 要改的函数入口后，用 `work/d300_patch.py` 的 `apply-hook` 写入口 10 B 跳板（`ST r11,@-R15; LDI:32 r11,#洞穴; JMP @r11`），payload 放 B 镜像尾部 `0x50E60F–0x6FFFFD` 纯 FF 洞穴（推荐运行地址 `0x550000` 起），末尾 CRC-16 自动重算；先用语义等价 payload 验证刷写流程。

## 6. 复用工具

| 文件 | 用途 |
|---|---|
| `work/ghidra/scripts/DumpFuncs.java` | 导出函数表 `地址,大小,名字` |
| `work/ghidra/scripts/DumpStrings.java` | 正则检索字符串 + 交叉引用 + 所属函数 |
| `work/ghidra/scripts/DumpRange.java` | 导出指定地址区间指令（需已分析） |
| `work/ghidra/scripts/DisasRange.java` | 对未分析镜像定向反汇编并导出指令 |
| `work/ghidra/d300b_funcs.txt` | D300 B 2561 个函数表 |
| `work/ghidra/d600_afp_cluster.txt` | D600 1.03 `0x170000–0x178000` 反汇编（12357 条） |
| `work/ghidra/d300_lensfunc.txt` | D300 `FUN_001f29a8`（AF/VR/LENS/FOCAL LENGTH 显示函数）反汇编 |
| 项目库 `/d/gh/proj/D300` | 已分析的 D300 B Ghidra 工程（可继续 `-process`） |

原始日志在 `D:/gh/out/`（`d300_b_analysis.log`、`d600b103_analysis.log`、`d600_jstack.txt`）。
