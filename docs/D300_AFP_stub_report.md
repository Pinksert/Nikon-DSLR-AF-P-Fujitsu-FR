# D300 A（`A3000111.bin`）AF-P 最小 stub 实现与 frbox 验证

> 日期：2026-12-18
> 对象：`d300_repo/A3000111.bin`（Fujitsu FR，基址 `0x00080000`）
> 产物：`work/A3000111_afp.bin`（补丁镜像）、`work/d300_afp_stub.py`（生成器）、
> `work/d300_afp_frbox_verify.py`（frbox 验证）、`work/d300_afp_frbox_results.json`

---

## 1. 目标与总体方案

在 D300 A 的 `0xFF` 空闲区 `0x0F5A34..0x0F7FFF` 写入约 328 字节的 FR 机器码 stub，并通过
入口跳板挂到 D300 A 原有的 F 卡口命令构造/回读路径上，使 D300 A 获得 D600 A 1.03 的
三条 AF-P 新增命令的最小可用行为：

| 命令 | 行为 | 挂接点 |
|---|---|---|
| `0xEF` | 在 `0x3F7F5 >= 3` 门控成立时代替 `0xE7`：先调 `0x0A7202`（`0xEA` 构造器）取 `buf[1]`，再按 D300 默认策略构造 7 字节帧 | `0x0A719A`（E7 构造器入口）→ `0x0F5A54` |
| `0xC8` | 门控成立时代替 `0xC2`：构造 `tx=1, rx=8` 的回读命令；回读 8 字节用新增散写表落到 D300 字段 | `0x0A7180`（C2 构造器入口）→ `0x0F5AC2`；回读比较 `0x0A8864` → `0x0F5AF8` |
| `0xB6` | 门控成立时构造 `buf=[0xB6,0,0], tx=3, rx=0`，随后继续原流程的 `0x0A8F10` 门控调用 | `0x0A6B5E`（`0x0A6A30` mode `r4==4` 分支里的 `call 0x0A8F10`）→ `0x0F5B3E` |

**统一 AF-P 门控（D300 简化版）**：

```
u8[0x3F7F5] >= 3
```

- `0x3F7F5` 是 D600 `0xFFFF490F` 的 D300 1:1 等价字段：`0x40`（回读 7 字节）的 `rx[0]`，
  由原有散写表 `0x0E66B4[0] = 0x3F7F5` 写入（`0x0A8922..0x0A894C` 循环）。
- D600 门控的第二项 `u8[0xFFFF4944] == 4` 在 D300 没有对应字段（此前已确认 `0xFFFF4944`
  的写者为 `0xbfc50ab0` 复位清零与 `0xbfc526e0` 拷贝，D300 `0x3F81F..0x3F835` 无 `cmp #4`），
  故 D300 stub 只保留 `0x40.rx[0] >= 3` 这一项。这是本 stub 的**默认策略/简化**，需在实机上再标定。

**帧默认值（D300 无 D600 的 `0xFFFF4DCF / 0xFFFF492C / 0xFFFF492D`）**：

- `buf[3] = 0x02`（D600 为 `(u8[0xFFFF4DCF]&4)?1:2`，D300 默认未触发 → `2`）；
- `buf[4] = 0x00`（D600 为 `u8[0xFFFF492C]` 位更新后的值，D300 默认 `0`）；
- `buf[5] = 0x18`（bits4:2 位域：`BFINS a3,v0,4,2` 的 `v0[2:0]=110`，即默认 `v0=6`；
  依据 D600 选择规则 `u8[0xFFFF4FFF].bit0==0` 且 `[0xFFFF4828+0xB]&0xF==0` → `v0=6`；
  低 2 位由 `bclr bit0/bit1` 清零；若走 `v0=4` 则为 `0x10`）。

---

## 2. 镜像补丁明细

`work/d300_afp_stub.py` 执行（源镜像 CRC 必须为 `0x4F36`）：

| 位置（VA） | 原字节 | 处理 | 结果 |
|---|---|---|---|
| `0x0F5A34..` | `FF…`（0xFF 洞穴） | 写入 stub 区 328 字节 | 见下 |
| `0x0A719A`（12 B） | `9b46562c ce70 1660 9b4c5622` | `ST r12,@-R15; LDI:32 r12,#0x0F5A54; JMP @r12`（10B）+ NOP | E7 入口跳板 → `EF_STUB` |
| `0x0A7180`（10 B） | `cc20 9b4c562c 16c0 c010` | `ST r12,@-R15; LDI:32 r12,#0x0F5AC2; JMP @r12`（10B） | C2 入口跳板 → `C2/C8_STUB` |
| `0x0A8864`（6 B） | `cc21 aa10 e317`（`ldi8 0xc2,r1; cmp r1,r0; bne`） | `LDI:20 r12,#0x0F5AF8; JMP @r12` | 回读散写分发 → `SCAT_STUB` |
| `0x0A6B5E`（6 B） | `9bac8f10 971c`（`ldi20 r12,0xa8f10; call @r12`） | `LDI:20 r12,#0x0F5B3E; CALL @r12` | `0x0A6A30` mode `r4==4` 分支的 B6 挂接 |
| 文件末尾 2 B | `4F36` | 重新计算 CRC-16/XMODEM | `0x2A0A`（`binascii.crc_hqx(data[:-2],0)`） |

stub 区布局（`work/d300_afp_stub.py` 输出）：

| 标签 | VA | 说明 |
|---|---|---|
| `c8_table` | `0x0F5A34` | 8×u32 回读散写表：`3F812, 3F813, 45621, 3F814, 45680, 45681, 45682, 45683` |
| `ef_stub` | `0x0F5A54` | 门控；真 → 调 `0x0A7202`（保存/恢复 RP）→ 写 EF 帧 → `ret`；假 → 重放原 12 B + 跳 `0x0A71A6` |
| `c2c8_stub` | `0x0F5AC2` | 门控；真 → 写 C8（`tx=1,rx=8`）→ `ret`；假 → 重放原 10 B + 跳 `0x0A718A` |
| `scat_stub` | `0x0F5AF8` | 比较 `r0==0xC2` → 跳 `0x0A886A`；`==0xC8` → 复制 C2 回读循环并把表换为 `0x0F5A34`；其余 → 跳 `0x0A8898`（继续 C5 检查） |
| `b6_stub` | `0x0F5B3E` | 保存 RP；门控真 → 写 B6 帧；再 `call 0x0A8F10`；恢复 RP；`ret` 回 `0x0A6B64` |

`EF_STUB` 逐字节结果（真分支）：

```
buf[0]=0xEF, buf[1]=EA 构造结果, buf[2]=buf[1], buf[3]=0x02,
buf[4]=0x00, buf[5]=0x18, buf[6]=0x00; tx_len(0x45622)=7, rx_len(0x45623)=0
```

`C8` 真分支：`buf[0]=0xC8, tx_len=1, rx_len=8`；回读经 `0x0A8450` 的散写循环落到
`3F812←rx[0], 3F813←rx[1], 45621←rx[2], 3F814←rx[3], 45680←rx[4], 45681←rx[5],
45682←rx[6], 45683←rx[7]`。其中 `0x45680..0x45683` 是本 stub 在 D300 `0x45673` 之后新开的
4 个回读槽（D300 没有 D600 `0x5575 / 0x493A..0x493C` 的等价字段）。

---

## 3. frbox 端到端验证（真实镜头响应）

验证脚本：`work/d300_afp_frbox_verify.py`，使用本地 `D300-emulator-analysis/emu/fr_run.py`
（纯 Python FR 模拟器）。镜头响应不直接 poke 最终状态，而是写入 D300 自己的接收缓冲
（`0x45627`=回显命令、`0x45626`=长度、`0x4562C..`=响应字节）后运行固件自带的响应分发器
`0x0A8450`，由真实散写表落地：

- `0x40` 响应 `[0x04,0x11,0x22,0x33,0x44,0x55,0x66]` → `0x3F7F5=0x04` …
- `0xC2` 响应 `[0x60,0x60,0x01,0x05]` → `0x3F812=0x60, 0x3F813=0x60, 0x45621=0x01, 0x3F814=0x05`
- `0xF1` 响应 `rx[7]=0x10` → `0x3F7D3=0x10`（bit4=1）→ 进入 `0x0A8F10` 门控
  （`0x0A8F2E btsth 0x10,@r0`）→ `call:D 0x0A719A`（命中 EF/E7 hook）

结果（10/10 PASS，`work/d300_afp_frbox_results.json`）：

| 用例 | 输入 | 结果 |
|---|---|---|
| `EF_default_fields` | `0x40.rx[0]=0x04` | `buf=[EF,00,00,02,00,18,00]`, `tx=7, rx=0` |
| `EF_buf2_eq_buf1` | `0x40.rx[0]=0x04`，`0x3F81C=0x0A` → EA 构造 `buf[1]=3` | `buf=[EF,03,03,02,00,18,00]`, `tx=7, rx=0`（`buf[2]=buf[1]` 成立） |
| `EF_gate_below3_falls_back_to_E7` | `0x40.rx[0]=0x02`（门控假） | 原 `0xE7` 帧 `buf=[E7,72,…]`, `tx=2, rx=0` |
| `EF_gate_boundary_3_selects_EF` | `0x40.rx[0]=0x03`（边界） | `buf=[EF,00,00,02,00,18,00]`, `tx=7, rx=0` |
| `C2_gate_below3` | `0x3F7F5=0x02`，调用 `0x0A7180` | `buf0=0xC2, tx=1, rx=4` |
| `C8_gate_true` | `0x3F7F5=0x03`，调用 `0x0A7180` | `buf0=0xC8, tx=1, rx=8` |
| `C8_readback_scatter` | `0xC8` 响应 `10 11 12 13 14 15 16 17` 经 `0x0A8450` | `3F812=10,3F813=11,45621=12,3F814=13,45680=14,45681=15,45682=16,45683=17` |
| `C8_readback_absent_in_orig` | 原版 `A3000111.bin` 同输入 | 全部为 0（原版无 0xC8 分支，阴性对照） |
| `B6_gate_below3_no_frame` | `0x3F7F5=0x02`，`0x0A6A30` `r4=4` | 不写 B6，仍调用 `0x0A8F10`（stub 日志命中），停 `0x0A6B64` |
| `B6_gate_true_frame` | `0x3F7F5=0x03`，`0x0A6A30` `r4=4` | `buf=[B6,00,00]`, `tx=3, rx=0`，仍调用 `0x0A8F10` |

`frbox d300-a` 冷启动注入补丁镜像后 50,000 步仍停在 `0xFE510` 启动区附近，未破坏启动链；
`d300_patch.py check`：`stored_crc=0x2a0a calc_crc=0x2a0a ok=True`。

---

## 4. 复现命令

```bash
cd D:/Documents/Workbuddy/D7100固件/work
python d300_afp_stub.py                 # 生成 A3000111_afp.bin（重算 CRC-16/XMODEM）
python d300_afp_frbox_verify.py         # 运行 frbox 端到端验证（10 项断言）
python d300_patch.py check A3000111_afp.bin
```

## 5. 局限与待办

1. D300 门控仅为 `0x3F7F5 >= 3`，未复刻 D600 的 `0xFFFF4944 == 4` 条件（D300 无等价字段）；
   实机上需用真实 AF-P 镜头确认 `0x40.rx[0] >= 3` 是否足够区分。
2. `0xB6` stub 只做帧构造，不包含 D600 `0xBFC53500` 的 `0xFFFF5523=9`、`0xFFFF4525 bit0=1`、
   5ms/50ms 轮询 0xC8 的状态机；`0xC8` 轮询也无 D300 对应调度器。
3. C8 回读后 4 字节落在 D300 新增 RAM 槽 `0x45680..0x45683`，尚未接入蓝牙/PTP 等上层消费方。
4. `0xEF` 的 `buf[3]/buf[4]/buf[5]` 是 D300 默认策略常量，不是由真实机身状态动态计算；
   需要真实镜头实测后标定。
5. 均未在真实 D300 硬件上刷写验证（仅 frbox 指令级仿真 + 静态反汇编核对）。

---

## 6. 第二轮优化与回归验证（2026-12-18 晚）

### 6.1 生成器重构（输出字节不变）

- `work/d300_afp_stub.py`：
  - 去掉全局 `ORIG_BYTES`，`build_stubs(orig)` 改为显式传入源镜像字节；
  - 新增 `default_src()` 自动查找源镜像（`D300_A_IMAGE` 环境变量 → `../d300_repo/A3000111.bin` → `../firmware/D300/A3000111.bin`），
    新增 `--src/--out` 命令行参数，仓库 `tools/` 副本可直接运行；
- 重构后重新生成的 `A3000111_afp.bin` MD5 仍为 `b5caac523367e8eee68ca79d784407b3`（328 B stub、CRC `0x2A0A` 不变）。

### 6.2 挂接调用点静态审计（`data/d300_afp_hook_sites_audit.tsv`）

对 `0x0A719A`（5 个调用点：`0x0A7042 / 0x0A8AEE / 0x0A8B7A / 0x0A8F36 / 0x0A919E`）与
`0x0A7180`（3 个调用点：`0x0A706E / 0x0A8A62 / 0x0A8C44`）逐一检查返回后的指令：

- 所有调用点在调用后只使用 `r8–r11`（被调用者保存）或立即数重装 `r4/r12`，不依赖 `r0–r7/r12/r13`（caller-saved）；
- hook 路径只破坏 `r0/r1/r6/r12/r13`，`r8–r11` 未触碰，`r15` 经 `ST r12,@-R15` / `LD r12,@R15+` 成对平衡；
- `0x0A6B5E` 的 B6 替换保持 6 字节等长（`LDI:20 r12,#stub; CALL @r12`），返回后 `0x0A6B64` 立即重装 `r4/r12`；
- 结论：挂接点在 ABI 层面安全，无需额外保存寄存器。

### 6.3 frbox 新增集成/回归用例（13/13 PASS）

`work/d300_afp_frbox_verify.py` 新增三项：

| 用例 | 内容 | 结果 |
|---|---|---|
| `integrated_B6_then_EF` | 用真实 `0x40/C2/F1` 响应准备状态后，调用 `0x0A6A30`（`r4=4`）走完整 mode-4 路径：B6 stub → `0x0A8F10` 门控 → EF stub | `buf[0]` 写序列 `B6 → EA → EF`，最终 `buf=[EF,03,03,02,00,18,00], tx=7, rx=0`（231 步，停 `0x0A6B64`）✓ |
| `regression_E7_fallback_matches_stock` | 门控假（`0x40.rx[0]=0x02`）下补丁镜像与原版镜像跑同一 E7 路径，比较非栈区 RAM | 差异 0 字节 ✓（仅 0x7EFF4 栈槽残留暂存的 r12=0x0A719A，r15 已复原） |
| `regression_C2_fallback_matches_stock` | 门控假下补丁与原版跑 C2 路径比较非栈区 RAM | 差异 0 字节 ✓ |

### 6.4 D300 门控第二条件的进一步考证（仍未并入 gate）

- D600 0xFFFF5565 只有两个写者：`0xbfc50ab0`（复位清 0）与 `0xbfc53ef4`（`li v0,4; sb v0,0x5565; sb v0,0x551f`）；
  `0xbfc52590` 的 `0xbfc526e0` 把 `u8[0xFFFF5565]` 拷贝到 `u8[0xFFFF4944]`；`0xFFFF4944` 在 15 个函数中被读（14 个门控 + 1 个复位）。
- D300 中相似位置的 `0x45624`：`0x0A9892`（0x40 响应处理器）把 `0x45624=4` 并写 `0x45669=4`；
  但 `0x0A70E0` 用 `0x45624∈{1,2,3,4}` 选择 `0x22/0x25/0x27/0x28` 命令，`0x0A7DBE` 会 `add2 -1` 递减它——
  其语义更像 D600 的 **0xFFFF551F（重试/阶段计数）**，而不是 `0xFFFF4944`（模式字节）。
- 因此本 stub 不把 `0x45624==4` 加进门控，保持 `u8[0x3F7F5]>=3`；若后续实机确认 `0x45624` 对应可直接作为可选第二条件加入（stub 中仅多一条 `LDI20/LDUB/CMPI` 判断）。

### 6.5 验证结果文件

- `work/d300_afp_frbox_results.json` 已重新生成（13 个用例，全 PASS，`fails: []`）；
- 新增 `work/d300_afp_hook_sites_audit.tsv`（8 个调用点返回后的指令审计）。
