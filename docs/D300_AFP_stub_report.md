# D300 A（`A3000111.bin`）AF-P 最小 stub 实现与 frbox 验证

> 日期：2026-12-18（第三轮考证更新：stub 358 B / CRC `0xE38C` / 18 用例）
> 对象：`d300_repo/A3000111.bin`（Fujitsu FR，基址 `0x00080000`）
> 产物：`work/A3000111_afp.bin`（补丁镜像）、`work/d300_afp_stub.py`（生成器）、
> `work/d300_afp_frbox_verify.py`（frbox 验证）、`work/d300_afp_frbox_results.json`

---

## 1. 目标与总体方案

在 D300 A 的 `0xFF` 空闲区 `0x0F5A34..0x0F7FFF` 写入 358 字节的 FR 机器码 stub，并通过
入口跳板挂到 D300 A 原有的 F 卡口命令构造/回读路径上，使 D300 A 获得 D600 A 1.03 的
三条 AF-P 新增命令的最小可用行为：

| 命令 | 行为 | 挂接点 |
|---|---|---|
| `0xEF` | 在 `0x3F7F5 >= 3 && 0x3F824 == 4` 门控成立时代替 `0xE7`：先调 `0x0A7202`（`0xEA` 构造器）取 `buf[1]`，再按 D300 默认策略构造 7 字节帧 | `0x0A719A`（E7 构造器入口）→ `0x0F5A54` |
| `0xC8` | 门控成立时代替 `0xC2`：构造 `tx=1, rx=8` 的回读命令；回读 8 字节用新增散写表落到 D300 字段 | `0x0A7180`（C2 构造器入口）→ `0x0F5ACC`；回读比较 `0x0A8864` → `0x0F5B0C` |
| `0xB6` | 门控成立时构造 `buf=[0xB6,0,0], tx=3, rx=0`，随后继续原流程的 `0x0A8F10` 门控调用 | `0x0A6B5E`（`0x0A6A30` mode `r4==4` 分支里的 `call 0x0A8F10`）→ `0x0F5B52` |

**统一 AF-P 门控（与 D600 1.03 的 `u8[0xFFFF490F] >= 3 && u8[0xFFFF4944] == 4` 1:1 对应）**：

```
u8[0x3F7F5] >= 3 && u8[0x3F824] == 4
```

- `0x3F7F5` = D600 `0xFFFF490F` 的 D300 1:1 等价字段：`0x40`（回读 7 字节）的 `rx[0]`，
  由原有散写表 `0x0E66B4[0] = 0x3F7F5` 写入（`0x0A8922..0x0A894C` 循环）。
- `0x3F824` = D600 `0xFFFF4944` 的 D300 1:1 等价字段（已提交模式字节）：复位 `0x0A6E1E` 清 0；
  `0x0A82E2` 将 `0x45624 → 0x45669 → 0x3F824` 提交（对应 D600 `0xbfc52590` 把 `0xFFFF5565 → 0xFFFF4944`）。
  完整三元映射 `0x45624 / 0x45669 / 0x3F824 ↔ 0xFFFF551F / 0xFFFF5565 / 0xFFFF4944` 及证据见 §7。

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
| `0x0F5A34..` | `FF…`（0xFF 洞穴） | 写入 stub 区 358 字节（`0x0F5A34..0x0F5B9A`） | 见下 |
| `0x0A719A`（12 B） | `9b46562c ce70 1660 9b4c5622` | `ST r12,@-R15; LDI:32 r12,#0x0F5A54; JMP @r12`（10B）+ NOP | E7 入口跳板 → `EF_STUB` |
| `0x0A7180`（10 B） | `cc20 9b4c562c 16c0 c010` | `ST r12,@-R15; LDI:32 r12,#0x0F5ACC; JMP @r12`（10B） | C2 入口跳板 → `C2/C8_STUB` |
| `0x0A8864`（6 B） | `cc21 aa10 e317`（`ldi8 0xc2,r1; cmp r1,r0; bne`） | `LDI:20 r12,#0x0F5B0C; JMP @r12` | 回读散写分发 → `SCAT_STUB` |
| `0x0A6B5E`（6 B） | `9bac8f10 971c`（`ldi20 r12,0xa8f10; call @r12`） | `LDI:20 r12,#0x0F5B52; CALL @r12` | `0x0A6A30` mode `r4==4` 分支的 B6 挂接 |
| 文件末尾 2 B | `4F36` | 重新计算 CRC-16/XMODEM | `0xE38C`（`binascii.crc_hqx(data[:-2],0)`） |

stub 区布局（`work/d300_afp_stub.py` 输出）：

| 标签 | VA | 说明 |
|---|---|---|
| `c8_table` | `0x0F5A34` | 8×u32 回读散写表：`3F812, 3F813, 45621, 3F814, 45680, 45681, 45682, 45683` |
| `ef_stub` | `0x0F5A54` | 门控 `3F7F5>=3 && 3F824==4`；真 → 调 `0x0A7202`（保存/恢复 RP）→ 写 EF 帧 → `ret`；假 → 重放原 12 B + 跳 `0x0A71A6`（`ef_fallback` `0x0F5ABA`） |
| `c2c8_stub` | `0x0F5ACC` | 门控 `3F7F5>=3 && 3F824==4`；真 → 写 C8（`tx=1,rx=8`）→ `ret`；假 → 重放原 10 B + 跳 `0x0A718A`（`c2_fallback` `0x0F5AFC`） |
| `scat_stub` | `0x0F5B0C` | 比较 `r0==0xC2` → 跳 `0x0A886A`；`==0xC8` → 复制 C2 回读循环并把表换为 `0x0F5A34`；其余 → 跳 `0x0A8898`（继续 C5 检查） |
| `b6_stub` | `0x0F5B52` | 保存 RP；门控 `3F7F5>=3 && 3F824==4` 真 → 写 B6 帧（`b6_skip` `0x0F5B90`）；再 `call 0x0A8F10`；恢复 RP；`ret` 回 `0x0A6B64` |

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

结果（第一轮 10 项全 PASS；最新 18 项结果见 §7.3，`work/d300_afp_frbox_results.json`）：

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
`d300_patch.py check`：`stored_crc=0xe38c calc_crc=0xe38c ok=True`。

---

## 4. 复现命令

```bash
cd D:/Documents/Workbuddy/D7100固件/work
python d300_afp_stub.py                 # 生成 A3000111_afp.bin（重算 CRC-16/XMODEM）
python d300_afp_frbox_verify.py         # 运行 frbox 端到端验证（18 项断言）
python d300_patch.py check A3000111_afp.bin
```

## 5. 局限与待办

1. 门控已按 §7 考证补齐为 `u8[0x3F7F5] >= 3 && u8[0x3F824] == 4`；但 frbox 用例中 `0x3F824=4` 的提交是
   先模拟 `0x0A9892` 的 `0x45624=4` 赋值、再运行真实提交函数 `0x0A82E2`（`0x0A9892` 的完整路径需
   `0x0A7F10`/OS 响应状态，孤立仿真下返回值非 0）；仍需实机确认整个状态循环。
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

### 6.3 frbox 新增集成/回归用例（第二轮 13/13 PASS）

`work/d300_afp_frbox_verify.py` 新增三项：

| 用例 | 内容 | 结果 |
|---|---|---|
| `integrated_B6_then_EF` | 用真实 `0x40/C2/F1` 响应准备状态后，调用 `0x0A6A30`（`r4=4`）走完整 mode-4 路径：B6 stub → `0x0A8F10` 门控 → EF stub | `buf[0]` 写序列 `B6 → EA → EF`，最终 `buf=[EF,03,03,02,00,18,00], tx=7, rx=0`（231 步，停 `0x0A6B64`）✓ |
| `regression_E7_fallback_matches_stock` | 门控假（`0x40.rx[0]=0x02`）下补丁镜像与原版镜像跑同一 E7 路径，比较非栈区 RAM | 差异 0 字节 ✓（仅 0x7EFF4 栈槽残留暂存的 r12=0x0A719A，r15 已复原） |
| `regression_C2_fallback_matches_stock` | 门控假下补丁与原版跑 C2 路径比较非栈区 RAM | 差异 0 字节 ✓ |

### 6.4 D300 门控第二条件的进一步考证（第二轮时的中间结论；已由 §7 修正并并入 gate）

- D600 0xFFFF5565 只有两个写者：`0xbfc50ab0`（复位清 0）与 `0xbfc53ef4`（`li v0,4; sb v0,0x5565; sb v0,0x551f`）；
  `0xbfc52590` 的 `0xbfc526e0` 把 `u8[0xFFFF5565]` 拷贝到 `u8[0xFFFF4944]`；`0xFFFF4944` 在 15 个函数中被读（14 个门控 + 1 个复位）。
- D300 中相似位置的 `0x45624`：`0x0A9892`（0x40 响应处理器）把 `0x45624=4` 并写 `0x45669=4`；
  但 `0x0A70E0` 用 `0x45624∈{1,2,3,4}` 选择 `0x22/0x25/0x27/0x28` 命令，`0x0A7DBE` 会 `add2 -1` 递减它——
  其语义更像 D600 的 **0xFFFF551F（重试/阶段计数）**，而不是 `0xFFFF4944`（模式字节）。
- 因此本 stub 不把 `0x45624==4` 加进门控，保持 `u8[0x3F7F5]>=3`；若后续实机确认 `0x45624` 对应可直接作为可选第二条件加入（stub 中仅多一条 `LDI20/LDUB/CMPI` 判断）。

### 6.5 验证结果文件

- `work/d300_afp_frbox_results.json` 已重新生成（13 个用例，全 PASS，`fails: []`）；
- 新增 `work/d300_afp_hook_sites_audit.tsv`（8 个调用点返回后的指令审计）。


---

## 7. 第三轮考证：门控第二条件的精确字段映射与 stub 更新（2026-12-18 夜）

> 目标：查清 D600 门控第二项 `u8[0xFFFF4944] == 4` 在 D300 A 的 1:1 字段，修正 §6.4 的中间判断，
> 并把第二条件并入 stub、重跑 frbox 验证。

### 7.1 结论：D300 ↔ D600 状态字段三元映射（决定性证据）

| D600 A 1.03 | D300 A 1.11 | 复位值 | 置 4 的函数 | 提交/拷贝链 |
|---|---|---|---|---|
| `0xFFFF551F` | `0x45624` | 4（两机复位均置 4） | `0xbfc53ef4`（`sb 4,0x5565; sb 4,0x551f`） ↔ `0xA9892`（`sb 4,0x45669; sb 4,0x45624`，`0xA98E8/0xA98F0`） | 命令 `0x22/25/27/28` 选择输入；可被已提交值回填（见 3） |
| `0xFFFF5565` | `0x45669` | 0（两机复位均清 0） | 同上 | `0xbfc52590` 入口 `5565←551F` ↔ `0xA82E2` `45669←45624` |
| `0xFFFF4944` | `0x3F824` | 0（两机复位均清 0） | （由拷贝提交） | `0xbfc52590` 尾部 `4944←5565` ↔ `0xA82E2` `3F824←45669` |

1. **复位三元组逐项吻合**：
   - D600 `0xbfc50ab0`：`sb a3(=0),0x5565`（`0xbfc50adc`）、`sb a3(=0),0x4944`（`0xbfc50ae4`）、`li v1,4; sb v1,0x551f`（`0xbfc50b82`）。
   - D300 `0x0A6E1E`：`sb 0,0x45669`（`0x0A6E4E..52`）、`sb 0,0x3F824`（`0x0A6E54..58`）、`ldi:8 4; sb 0x45624`（`0x0A6EBE..C4`）。
2. **同源拷贝链**：
   - D600 表 `0xBFCBB20C`：`[+0x0C]=0xFFFF5565`、`[+0x10]=0xFFFF551F`、`[+0x1C]=0xFFFF4944`。`0xbfc52590` 入口 `lbu @0xFFFF551F; sb @0xFFFF5565`（`0xbfc525a8..AC`），尾部 `lbu @0xFFFF5565; sb @0xFFFF4944`（`0xbfc526DA..E0`）。
   - D300 `0xA82E2`：`ldub @0x45624; stb @0x45669`（`0xA8312..18`，`0x4562B==0` 路径）、`ldub @0x45669; stb @0x3F824`（`0xA83BE..C8`）。frbox 实测：`0x45624=4` 时调用 `0xA82E2` 得 `0x45669=4, 0x3F824=4`（62 步）；`0x45624=0, 0x45669=4` 时反被写成 0（拷贝方向 `45624→45669→3F824`）。
3. **命令选择函数同构**：
   - D600 `0xbfc50ed0`（表 `0xBFCBAFE4[0]=0xFFFF551F`、`[+8]=0xFFFF4944`）：若 `0xFFFF48D8 bit0==0 && *0xFFFF4944!=0` 则 `*0xFFFF551F=*0xFFFF4944`（`0xbfc50EFE..06`）；随后按 `1/2/3/4` 选 `0x22/0x25/0x27/0x28`。
   - D300 `0x0A70E0`：若 `0x3F15A bit1 && *0x3F824!=0` 则 `*0x45624=*0x3F824`（`0xA7104..0E`）；随后按 `1/2/3/4` 选 `0x22/0x25/0x27/0x28`（`0xA7112..0xA7148`）。
   - 两者只差条件标志位来源（`0xFFFF48D8 bit0` ↔ `0x3F15A bit1`）与字段地址，操作结构完全一致。
4. 于是 D600 门控 `u8[0xFFFF490F] >= 3 && u8[0xFFFF4944] == 4` 在 D300 为
   **`u8[0x3F7F5] >= 3 && u8[0x3F824] == 4`**；`0x45624` 是 D600 `0xFFFF551F`（中继/重试计数，会被 `0x0A7DBE` 递减），
   `0x45669` 是 `0xFFFF5565`（工作副本），`0x3F824` 才是 `0xFFFF4944`（已提交模式字节）。

### 7.2 stub 更新

- `work/d300_afp_stub.py`：EF / C2-C8 / B6 三处门控都追加第二条件
  （`ldi20 r1,#0x3F824; ldub r1,0; cmpi 4; bne <fallback/skip>`），与第一条件 `3F7F5 >= 3` 组合。
- stub 长度 328 → **358 B**（`0x0F5A34..0x0F5B9A`）；各标签地址见 §2 / `d300_afp_frbox_results.json`；
  CRC-16/XMODEM `0x2A0A → 0xE38C`；镜像 MD5 `97ece1d8f11296d56af32f0d736f8b0d`。
- 代码仍只破坏 `r0/r1/r6/r12/r13`（`r1` 原已作为门控临时寄存器），ABI 审计结论不变。

### 7.3 frbox 验证更新（18/18 PASS）

- 新增辅助 `arm_afp_commit(r)`：模拟 0x40 回读后 `0x0A9892` 的 `0x45624=4` 赋值，然后调用**真实**提交函数
  `0x0A82E2`，由它把 `0x45624 → 0x45669 → 0x3F824` 写成 4（`0xA82E2` 自身逻辑，非直接 poke 结果）。
  说明：未直接调用 `0x0A9892` 全路径，因为其前置 `0x0A7F10` 依赖 OS/中断状态，孤立仿真返回非 0 会跳过该分支。
- 用例更新/新增（`work/d300_afp_frbox_results.json`）：

| 用例 | 输入/条件 | 结果 |
|---|---|---|
| `EF_default_fields` / `EF_buf2_eq_buf1` | 0x40 rx[0]=0x04 + 提交 `3F824=4` | EF 默认帧 `[EF,00,00,02,00,18,00]`；`buf[1]=3` 时 `buf[2]=3` ✓ |
| `EF_gate_rx0_below3_falls_back_to_E7` | rx[0]=0x02，`3F824=4` | 回 E7（`buf[0]=E7, tx=2`）✓ |
| `EF_gate_boundary_3_selects_EF` | rx[0]=0x03，`3F824` 由 0x0A82E2 提交 `0x00→0x04` | 走 EF ✓ |
| `EF_gate_state_3F824_not4_falls_back_to_E7`（新） | rx[0]=0x04 但未提交 `3F824=0` | 回 E7 ✓ |
| `C2_gate_rx0_below3` / `C2_gate_state_3F824_not4`（新）/ `C8_gate_true` | `3F7F5/3F824` = `02/04`、`04/00`、`03/04` | 前两者 C2，最后 C8 ✓ |
| `B6_gate_rx0_below3_no_frame` / `B6_gate_state_3F824_not4_no_frame`（新）/ `B6_gate_true_frame` | 同上三类状态 | 仅 `03/04` 写 B6 帧，均继续 `0x0A8F10` ✓ |
| `integrated_B6_then_EF` | 0x40/C2/F1 响应 + 真实 `0x0A82E2` 提交 `3F824=4` → 0x0A6A30(r4=4) | 写序列 `B6→EA→EF`，最终 `[EF,03,03,02,00,18,00], tx=7` ✓ |
| `regression_E7_fallback_matches_stock` / `regression_C2_fallback_matches_stock` | 第一条件假，与原版同路径 | 非栈 RAM 差异 0 ✓ |
| `regression_E7_gate2_false_matches_stock`（新）/ `regression_C2_gate2_false_matches_stock`（新） | 第一条件真但 `3F824=0`（第二条件假），与原版同路径 | 非栈 RAM 差异 0 ✓ |

### 7.4 产物

| 文件 | 说明 |
|---|---|
| `work/d300_afp_stub.py` | 已加入第二门控条件 `u8[0x3F824]==4` 的生成器 |
| `work/d300_afp_frbox_verify.py` | 18 用例（含 `arm_afp_commit` 真实提交链路与 2 个 gate2 回归） |
| `work/A3000111_afp.bin` | 358 B stub、CRC `0xE38C`、MD5 `97ece1d8f11296d56af32f0d736f8b0d` |
| `work/d300_afp_frbox_results.json` | 18/18 PASS，含 `state_3F824_pre/state_3F824` 字段 |
