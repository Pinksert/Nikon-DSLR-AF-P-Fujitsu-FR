# D300 固件代码注入指南（Fujitsu FR）

对象：`A3000111.bin`（512 KiB + 2 B CRC）与 `B3000111.bin`（7 MiB）——尼康 D300 Ver.1.11 固件，明文，Fujitsu FR 大端。

---

## 0. 一句话结论

**已经可以往 D300 固件里插入代码**，做法是「入口 10 字节跳板 → 镜像尾部 0xFF 区（洞穴）→ 执行被覆盖的原指令 → 跳回」，CRC 由工具自动重算。
关键前提（本轮刚确认）：**运行地址 ≠ 文件偏移**，必须按镜像加基址：
- `A3000111.bin`：`运行时地址 = 文件偏移 + 0x80000`
- `B3000111.bin`：`运行时地址 = 文件偏移 + 0x40000`

工具：`work/d300_patch.py`（纯 Python，无依赖，已自检通过）。
已产出两个语义等价（不改任何行为）的试验补丁：
- `work/out/B3000111_hookdemo.bin`（hook `0x44e`，洞穴 `0x510000`，CRC 0x1297）
- `work/out/A3000111_hookdemo.bin`（hook `0x223e`，洞穴 `0x7f080`，CRC 0x3C21）

---

## 1. 地址映射是从哪里来的（之前卡住的点）

之前的假设“文件偏移 == 运行地址”不成立：启动区里有 406 处 `CALL 0x4044e..0x4be6c`，而 `0x152dc–0xafbf0` 在文件里是纯 0xFF，矛盾。

验证方法：扫描全镜像的 `LDI:32 rN,#imm32`（`9F8x`）+ 紧随的 `JMP/CALL @rN`（`970x/971x`）绝对跳转对，对候选基址做穷举，看“目标是否落在另一条合法函数起始（`17 81` = `ST RP,@-R15` 或 `0F xx` = `ENTER`）”。

| 镜像 | 基址 | 结果 |
|---|---|---|
| B | **0x40000** | 7616 个跳板对中，**全部**目标落在启动区（`0x40000–0x552DC`）或主代码区（`0x120000–0x267E14`），无一落入 0xFF 空洞；命中 1316 个 `17 81` 函数序言 + 396 个 `ENTER` |
| A | **0x80000** | 17 个跳板对：`0x80044→off 0x44`（A 代码起点，紧接头 0x40）、`0x804FA→0x4FA` 等全部落在自身代码区 |

交叉印证：
- B `off 0x0000`：`LDI:32 r0,#0x50000000`（外设）；`off 0x000C`：`LDI:32 r15,#0x8400`（栈顶）。栈顶 `0x8400 < 0x40000`，正好落在镜像映射区以下的片内 RAM。
- B `off 0x446`：`LDI:32 r0,#0x406F2; JMP @r0` → `0x406F2-0x40000 = 0x6F2`（启动区里的函数）。
- B `off 0x462`：`LDI:32 r13,#0x12090E; CALL @r13` → `0xE090E`（主代码区）。
- A `off 0x7C018`：`LDI:32 r13,#0x80044; CALL @r13` → `off 0x44`。

> 结论：写补丁时，`stub` / `LDI:32` 里填的是**加过基址的运行地址**；文件写入位置是**偏移**（工具里已分开处理）。

---

## 2. 镜像布局速查（B3000111.bin）

| 文件偏移 | 运行地址 | 大小 | 内容 |
|---|---|---|---|
| `0x00000–0x152DC` | `0x40000–0x552DC` | 86 KiB | 启动/初始化代码 |
| `0x152DC–0xAFBF0` | `0x552DC–0xEFBF0` | 618 KiB | 全 0xFF（镜像内空洞，不建议使用） |
| `0xAFBF0–0xE0000` | `0xEFBF0–0x120000` | — | 小参数块 + 空洞 |
| `0xE0000–0x227E14` | `0x120000–0x267E14` | 1.29 MiB | 主代码段 |
| `0x227E14–0x346330` | — | — | 空洞/数据表（`0x240000–0x330000` 为数据表） |
| `0x346330–0x470000` | — | — | 多语言 UI 文本（15 语言） |
| `0x470000–0x50E60F` | — | — | 资源；`0x4D0000–0x50E60F` 是 34 张 JPEG（SOI `FFD8` / EOI `FFD9`）|
| `0x50E60F–0x6FFFFD` | `0x54E60F–0x73FFFD` | **~1.9 MiB 全 0xFF** | **推荐洞穴区（未引用）** |
| `0x6FFFFE–0x6FFFFF` | — | 2 B | CRC-16/XMODEM（poly 0x1021, init 0, 大端；旧称 CCITT-FALSE 不准确） |

A3000111.bin：`0x00–0x3F` 文件头（`01 11` = Ver1.11），`0x44` 起代码，`0x7FBF8–0x7FFFF` 是**函数指针表**（不是洞穴，里面有 `0x80044`/`0x8xxxx`/`0xFE250` 之类的地址），`0x80000–0x80001` CRC。可用洞穴见 §5。

---

## 3. FR 指令编码速查（均已用镜像字节验证）

大端，16/32 位混合长度：**只有 `LDI:32`（6 B）和 `LDI:20`（4 B）是长指令，其余全部 2 B**。

| 指令 | 编码 | 例子 |
|---|---|---|
| `LDI:32 Rn,#imm32` | `9F8n` + 4B imm | `9f 80 50 00 00 00` = `LDI:32 r0,#0x50000000` |
| `LDI:20 Rn,#imm20` | `9Bn mmmm`（imm 高4位在 bit20-23） | `9b 0c 70 04` = `LDI:20 r12,#0x7004` |
| `LDI:8 Rn,#imm8` | `C0|(imm<<4)|n` | `c3 30` = `LDI:8 r0,#0x33` |
| `ST Rn,@-R15` | `17 0n` | `17 0b` = 压 r11 |
| `LD Rn,@R15+` | `07 0n` | `07 0b` = 弹 r11 |
| `ST RP,@-R15` / `LD RP,@R15+` | `17 81` / `07 81` | 函数序言/尾声常用 |
| `ST Rsrc,@Rbase` / `LD @Rbase,Rdst` | `14|(b<<4)|s` / `04|(b<<4)|d` | `14 c0` = `ST r12,@r0`?（见工具 `st_reg/ld_reg`） |
| `MOV Rsrc,Rdst` | `8B|(s<<4)|d` | |
| `JMP @Rn` / `CALL @Rn` | `970n` / `971n` | **非延迟**，随后字节即下一条指令 |
| `RET` / `RETI` | `9720` / `9730` | `rp` 由 `ST RP,@-R15` 保存 |
| `NOP` | `9FA0` | |
| `CALL label` (16 位相对) | `11010` + 11 位有符号 disp（×2） | 范围 ±1024 B |
| `Bcc label` (16 位相对) | `1110 cccc dddddddd`（8 位有符号 disp ×2） | `:D` 版 `1111` = 有延迟槽 |
| `JMP:D @Rn` / `CALL:D @Rn` / `RET:D` | `9F0n` / `9F1n` / `9F20` | 带 1 个延迟槽 |

注入只用**非延迟**形式（`970x/971x`），无需填 NOP 延迟槽。

---

## 4. 注入机制：10 字节入口跳板 + 洞穴

```
原函数入口 (target)                       洞穴 (cave, 尾部 0xFF 区)
┌──────────────────────────┐             ┌──────────────────────────────┐
│ 17 0B      ST  r11,@-R15 │ ──保存r11──▶│ 07 0B      LD  r11,@R15+     │ 恢复 r11
│ 9F 8B xx xx xx xx  LDI:32 r11,#cave_addr│ <payload>                   │ ← 你的代码
│ 97 0B      JMP @r11     │             │ <原入口被覆盖的指令 原样搬迁> │ ← 保持语义
└──────────────────────────┘             │ 9F 8B .. LDI:32 r11,#ret    │
（原入口前 10 B 被覆盖，                 │ 97 0B    JMP @r11           │ → 跳回 target+span
  span 按指令边界取 ≥10 B）              └──────────────────────────────┘
```

- 跳板固定 **10 字节**（2+6+2）。`span` = 从 target 起按指令边界向后取到 ≥10 字节（`LDI:20` 4 B、`LDI:32` 6 B 时自动补齐），被覆盖的原指令原样放进洞穴执行，保证演示补丁**行为完全不变**。
- 工具强制检查（`plan_hook`）：
  1. 被覆盖的原指令里**不能有分支/调用/返回**（`CALL`/`Bcc`/`JMP @`/`RET`），否则无法安全搬迁；
  2. 被覆盖的原指令**不能写 scratch 寄存器**（默认 `r11`，可用 `--reg` 换）；
  3. 不存在 16 位相对 `CALL/Bcc` 跳进被覆盖区间内部（`target < 目标 < target+span`）；
  4. 洞穴处必须有足够长的连续 0xFF。
- 你在 `payload` 里写任意 FR 机器码（工具不做汇编，支持 `--payload-hex` 直接喂字节；也可调用 `d300_patch.py` 里的 emitter 函数生成）。
- 要改动原函数语义（如 AF-P 适配），只需把 `payload` 换成你的逻辑；若你的逻辑要整体替换原函数，可以不 `JMP` 回去而是走自己的 `RET`（需自己保存/恢复 `RP`，即开头 `ST RP,@-R15`、结尾 `LD RP,@R15+; RET`，注意此时不要再用工具默认的 `ld_pop(reg)` 开头——见 §8）。

### 实测（语义等价 demo）

```
$ python work/d300_patch.py checkhook d300_repo/B3000111.bin --target 0x44e --cave 0x510000
target off 0x44e = addr 0x4044e, overwrite span 10 bytes  (4 insns)
   0x00044e  len 2  word 0x1781  17 81       ST RP,@-R15
   0x000450  len 4  word 0x9b0e  9b 0e 04 40 LDI:20 r14,#0x440
   0x000454  len 2  word 0xc120  c1 20       LDI:8 r0,#0x12
   0x000456  len 2  word 0x7080  70 80
stub      : 17 0b 9f 8b 00 55 00 00 97 0b      (LDI #0x550000 = 0x510000+0x40000)
cave      : off 0x510000 = addr 0x550000, free 0xFF bytes 0x1efffe
relative-branch conflicts: none

$ python work/d300_patch.py apply-hook d300_repo/B3000111.bin --target 0x44e --cave 0x510000 --out work/out/B3000111_hookdemo.bin
patched -> work/out/B3000111_hookdemo.bin  size=0x700000  new_crc=0x1297
  cave   : 07 0b 17 81 9b 0e 04 40 c1 20 70 80 9f 8b 00 04 04 58 97 0b
  span   : 10 bytes; resume at off 0x458 (addr 0x40458)
  crc ok : True
```

---

## 5. 洞穴选择

| 镜像 | 推荐洞穴（文件偏移） | 运行地址 | 大小 | 说明 |
|---|---|---|---|---|
| B | `0x510000` 起（区域 `0x50E60F–0x6FFFFD`） | `0x550000` 起 | ~1.9 MiB | 全 0xFF，所有绝对跳转都不指向这里，16 位相对也够不到，最安全 |
| A | `0x7F080` 起（区域 `0x7F080–0x7FBF8`） | `0xFF080` 起 | `0xB78` B | 文件尾部 0xFF 区，前有指针表，别越过 `0x7FBF8` |

**不要用**：
- B 的 `0x152DC–0xAFBF0`、`0xB0000–0xE0000` 等镜像中部 0xFF 洞：虽然是 FF 且没有绝对跳转指向，但可能是运行时缓冲区/对齐预留区，风险不明；
- B `0x4D0000–0x50E60F`：里面是 JPEG 图像流；
- A `0x7FBF8–0x7FFFF`：**是函数指针表**（值如 `0x00080044`、`0x000FE250`）；
- A 的 0x00 块（`0x72394` 等）与中段 FF 洞：同理不用。

---

## 6. 工具 `work/d300_patch.py` 用法

```
python work/d300_patch.py selftest                          # 编码/解码器/跳板/CRC 自检
python work/d300_patch.py check FILE                        # 大小、基址、CRC
python work/d300_patch.py caves FILE --min 256              # 列出 FF 空洞（打印偏移+地址）
python work/d300_patch.py addr FILE 0x44e                   # 偏移 → 运行地址
python work/d300_patch.py checkhook FILE --target T --cave C [--reg 11]
python work/d300_patch.py apply-hook FILE --target T --cave C --out OUT [--payload-hex HEX] [--reg 11]
python work/d300_patch.py plan --target T --cave C [--file FILE]   # 只看跳板字节
```

`apply-hook` 默认自动重算末尾 CRC-16；输出文件长度不变。`--payload-hex` 会插在洞穴里「恢复 r11 之后、原指令之前」执行，可用 `call_reg/ldi32/...` 等函数拼装。

---

## 7. 刷写与风险

- 补丁后的文件**必须改回** `A3000111.bin` / `B3000111.bin`，按 D300 官方升级流程放 CF 卡根目录刷写；不要改长度（偏移与 CRC 都按整文件计算）。
- CRC 已由工具重算并校验通过（`crc ok: True`）。但**是否存在 CRC 以外的签名/机型校验，未在真机验证**；仓库 README 也未记录有人刷过改过的镜像。
- 建议流程：先按 §4 的语义等价 demo（行为零变化）刷一次，验证“改过 CRC 的镜像能被相机接受”；再刷含实际逻辑的补丁。
- 风险自负：改固件可能变砖，保留原始 `A3000111.bin` / `B3000111.bin` 备份；D300 的 A/B 两个镜像分别刷，不要混用。

---

## 8. 下一步（AF-P 移植的落点）

本指南解决的是“**怎么往 D300 里塞代码**”。要真正移植 AF-P 支持，还需要在 D300 的 FR 代码里找到挂接点，推荐步骤：

1. 用 Ghidra（已准备 `tools/ghidra_setup/` 下的 JDK 21 + Ghidra 11.3.2 + `tools/ghidra_fujitsu_fr` 模块）加载 `B3000111.bin`，语言 `Fujitsu FR`，**基址 `0x40000`**；对 `A3000111.bin` 基址 `0x80000`。
2. 在反汇编里按 D7100 的 AF-P 逻辑找 D300 对应函数：
   - 镜头信息块处理（D7100 `CKRRCLensInfo::slot7`：镜头信息 0xA4/0xB8 字节、`memcpy` 到固定 RAM）；
   - 实时取景 AF 框绘制/闪烁（D7100 `CTTLPDrawAfFrame::slot4`：250 ms / 500 ms 状态机）；
   - AF 模式/对焦点选择（`CPTPCAfModeAtLiveView`、`CPTPCFocusAreaSelect`、`CPTPCEnableAFAreaPoint` 等）；
   - 镜头通信/马达驱动（D7100 A 模块 1.03→1.04 的 202 处插入，对应镜头接口时序）。
3. 选定挂接函数入口后用 `checkhook` 验证，再用 `apply-hook --payload-hex ...` 写入 FR 实现。示范 payload（无操作，仅验证通路）：
   `--payload-hex "c100 9fa0"`（`LDI:8 r0,#0` + `NOP`）。
4. 若要把整个函数替换成新实现：在洞穴入口自行 `ST RP,@-R15`，结束 `LD RP,@R15+; RET`，不要走工具默认的“恢复 r11 + 跳回原函数”。这需要给工具加一个 `--replace` 模式（可再加）。

> 目前已完成：地址映射、指令编码、注入工具、洞穴、语义等价 demo、CRC。未完成：D300 各候选函数的具体定位与 AF-P payload 本体。
